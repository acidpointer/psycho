//! On-disk form of one cached D3DX result, and the DDS file replayed from it.
//!
//! An entry is the exact texel content D3DX generated for one source buffer:
//! every mip level in packed order, level 0 first. On disk, identical leading
//! levels refer back to the source and only the suffix takes space. The header
//! binds the entry to the fingerprint, the source buffer and the layout. A
//! checksum of the reconstructed chain rejects torn or damaged files. Decoding
//! validates every length with checked arithmetic and never trusts a stored size.
//!
//! An entry is replayed as a DDS file holding its leading levels. Only
//! replayable layouts are stored: power-of-two dimensions with the complete
//! mip chain, the shape D3DX itself creates by default, so loading needs no
//! resize. How many levels the DDS supplies is recorded per entry: the
//! count with which the installed D3DX was seen to recreate the texture
//! exactly before the entry was saved. D3DX implementations differ here;
//! Microsoft's re-encodes block-compressed levels narrower than one block,
//! while Wine's copies them but rebuilds omitted levels differently. The
//! pixel-format table below is limited to fixed-block formats whose DDS
//! description D3DX maps back to the same `D3DFORMAT` (see the round-trip
//! test in `tests.rs`).

use xxhash_rust::xxh3::{xxh3_64, xxh3_64_with_seed};

/// Signature of the original full-chain format, still readable in place.
pub(super) const LEGACY: [u8; 8] = *b"PSYTXC\0\x03";
const MAGIC: [u8; 8] = *b"PSYTXC\0\x04";
/// Maximum expanded entry in the 32-bit process, matching the writer queue.
pub(super) const MAX_PAYLOAD: usize = 256 << 20;
const HEADER_LEN: usize = 80;
/// Largest encoded file, including an uncompressed chain and its header.
pub(super) const MAX_FILE: usize = MAX_PAYLOAD + HEADER_LEN;
const DDS_HEADER: usize = 128;
/// D3D9 caps texture dimensions far below this; larger values are corrupt.
const MAX_DIMENSION: u32 = 16_384;

const FORMAT_DXT1: u32 = u32::from_le_bytes(*b"DXT1");
const FORMAT_DXT2: u32 = u32::from_le_bytes(*b"DXT2");
const FORMAT_DXT3: u32 = u32::from_le_bytes(*b"DXT3");
const FORMAT_DXT4: u32 = u32::from_le_bytes(*b"DXT4");
const FORMAT_DXT5: u32 = u32::from_le_bytes(*b"DXT5");

/// DDS pixel-format flags.
const DDPF_ALPHAPIXELS: u32 = 0x1;
const DDPF_ALPHA: u32 = 0x2;
const DDPF_FOURCC: u32 = 0x4;
const DDPF_RGB: u32 = 0x40;
const DDPF_LUMINANCE: u32 = 0x2_0000;

/// How a cacheable `D3DFORMAT` is stored and described in a DDS file.
struct Format {
    /// Block edge in texels.
    edge: u32,
    /// Bytes per block.
    bytes: u32,
    /// DDS pixel format: flags, FourCC, bit count, R, G, B, A masks.
    dds: [u32; 7],
}

fn format(format: u32) -> Option<Format> {
    let fourcc = |bytes| Format {
        edge: 4,
        bytes,
        dds: [DDPF_FOURCC, format, 0, 0, 0, 0, 0],
    };
    let masks = |bytes, flags, r, g, b, a| Format {
        edge: 1,
        bytes,
        dds: [flags, 0, bytes * 8, r, g, b, a],
    };
    const RGB: u32 = DDPF_RGB;
    const RGBA: u32 = DDPF_RGB | DDPF_ALPHAPIXELS;
    Some(match format {
        FORMAT_DXT1 => fourcc(8),
        FORMAT_DXT2 | FORMAT_DXT3 | FORMAT_DXT4 | FORMAT_DXT5 => fourcc(16),
        // A8R8G8B8, X8R8G8B8, A8B8G8R8, X8B8G8R8.
        21 => masks(4, RGBA, 0xFF_0000, 0xFF00, 0xFF, 0xFF00_0000),
        22 => masks(4, RGB, 0xFF_0000, 0xFF00, 0xFF, 0),
        32 => masks(4, RGBA, 0xFF, 0xFF00, 0xFF_0000, 0xFF00_0000),
        33 => masks(4, RGB, 0xFF, 0xFF00, 0xFF_0000, 0),
        // R8G8B8.
        20 => masks(3, RGB, 0xFF_0000, 0xFF00, 0xFF, 0),
        // R5G6B5, X1R5G5B5, A1R5G5B5, A4R4G4B4, X4R4G4B4.
        23 => masks(2, RGB, 0xF800, 0x07E0, 0x001F, 0),
        24 => masks(2, RGB, 0x7C00, 0x03E0, 0x001F, 0),
        25 => masks(2, RGBA, 0x7C00, 0x03E0, 0x001F, 0x8000),
        26 => masks(2, RGBA, 0x0F00, 0x00F0, 0x000F, 0xF000),
        30 => masks(2, RGB, 0x0F00, 0x00F0, 0x000F, 0),
        // A8L8, L8, A8.
        51 => masks(2, DDPF_LUMINANCE | DDPF_ALPHAPIXELS, 0xFF, 0, 0, 0xFF00),
        50 => masks(1, DDPF_LUMINANCE, 0xFF, 0, 0, 0),
        28 => masks(1, DDPF_ALPHA, 0, 0, 0, 0xFF),
        _ => return None,
    })
}

/// Properties every level of a texture shares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Layout {
    pub format: u32,
    pub width: u32,
    pub height: u32,
    pub levels: u32,
}

/// Packed size of one level: `(row bytes, rows)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Rows {
    pub bytes: usize,
    pub count: usize,
}

impl Layout {
    /// Packed rows of every level, or `None` for an unrepresentable layout.
    pub fn rows(&self) -> Option<Vec<Rows>> {
        let Format { edge, bytes, .. } = format(self.format)?;
        let valid = (1..=MAX_DIMENSION).contains(&self.width)
            && (1..=MAX_DIMENSION).contains(&self.height)
            && (1..=self.full_chain()).contains(&self.levels);
        if !valid {
            return None;
        }
        (0..self.levels)
            .map(|level| {
                let (width, height) = self.level_size(level);
                let columns = width.div_ceil(edge).checked_mul(bytes)?;
                Some(Rows {
                    bytes: usize::try_from(columns).ok()?,
                    count: usize::try_from(height.div_ceil(edge)).ok()?,
                })
            })
            .collect()
    }

    /// Dimensions of `level`.
    pub fn level_size(&self, level: u32) -> (u32, u32) {
        ((self.width >> level).max(1), (self.height >> level).max(1))
    }

    /// Whether D3DX loads this layout from a DDS without generating texels.
    pub fn replayable(&self) -> bool {
        self.width.is_power_of_two()
            && self.height.is_power_of_two()
            && self.levels == self.full_chain()
            && self
                .rows()
                .and_then(|rows| payload_len(&rows))
                .is_some_and(|n| n <= MAX_PAYLOAD)
    }

    /// Leading levels at least one block wide and high. A replay supplying
    /// only these leaves the narrower block-compressed levels to D3DX.
    pub fn whole_block_levels(&self) -> u32 {
        let edge = format(self.format).map_or(1, |format| format.edge);
        (1..self.levels)
            .take_while(|&level| {
                let (width, height) = self.level_size(level);
                width >= edge && height >= edge
            })
            .count() as u32
            + 1
    }

    fn full_chain(&self) -> u32 {
        32 - self.width.max(self.height).leading_zeros()
    }
}

/// Total packed payload length of `rows`.
pub(super) fn payload_len(rows: &[Rows]) -> Option<usize> {
    rows.iter().try_fold(0usize, |total, level| {
        total.checked_add(level.bytes.checked_mul(level.count)?)
    })
}

/// What an entry was generated from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Source {
    pub fingerprint: u128,
    pub hash: u128,
    pub len: u32,
}

/// One texture's layout and packed texels.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Entry {
    pub layout: Layout,
    pub payload: Vec<u8>,
}

/// Decode straight into the replay DDS. The checksum covers every level,
/// even when D3DX must regenerate the smallest ones for exact replay.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Stored {
    pub layout: Layout,
    supplied: u32,
    shared: usize,
    replay_len: usize,
    bytes: Vec<u8>,
}

impl Stored {
    /// Exactly the levels verified by D3DX at creation.
    pub fn replay(&self) -> &[u8] {
        &self.bytes[..self.replay_len]
    }

    /// Full generated chain, without the DDS header.
    pub fn payload(&self) -> &[u8] {
        &self.bytes[DDS_HEADER..]
    }

    /// Full-chain files upgraded in the background can omit matching levels
    /// once the caller supplies the original source.
    pub fn replacement_prefix(&self, input: &[u8]) -> Option<usize> {
        if self.shared != 0 {
            return None;
        }
        let prefix = shared_prefix(self.layout, self.payload(), input);
        (prefix != 0).then_some(prefix)
    }

    /// Reuse the original verification when compacting an existing hit.
    pub fn repack(&self, source: Source, prefix: usize) -> Option<Vec<u8>> {
        encode(source, self.layout, self.payload(), self.supplied, prefix)
    }
}

/// Only complete levels that match the live DDS byte for byte can be omitted.
/// A different header, pitch, resize or conversion can stop reuse.
pub(super) fn shared_prefix(layout: Layout, payload: &[u8], input: &[u8]) -> usize {
    let Some(texels) = input
        .get(DDS_HEADER..)
        .filter(|_| input.starts_with(b"DDS "))
    else {
        return 0;
    };
    let mut prefix: usize = 0;
    for row in layout.rows().unwrap_or_default() {
        let Some(end) = row
            .bytes
            .checked_mul(row.count)
            .and_then(|n| prefix.checked_add(n))
        else {
            break;
        };
        if end > texels.len() || end > payload.len() || texels[prefix..end] != payload[prefix..end]
        {
            break;
        }
        prefix = end;
    }
    prefix
}

/// Version 4 keeps the source key and 80-byte framing of version 3. The
/// former u64 payload length now stores the decoded length and shared prefix
/// as two u32s. A short suffix is raw DEFLATE. An equal-sized one is literal.
/// Only the writer performs compression, after exact replay verification.
pub(super) fn encode(
    source: Source,
    layout: Layout,
    payload: &[u8],
    supplied: u32,
    prefix: usize,
) -> Option<Vec<u8>> {
    use sirocco::deflate::{Encoder, Flush, Level, TABLES_LEN};

    let suffix = payload.get(prefix..)?;
    // Both large allocations must be fallible in the 32-bit address space.
    // Write directly after the header so even literal blocks need one buffer.
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(HEADER_LEN.checked_add(suffix.len())?)
        .ok()?;
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&source.fingerprint.to_le_bytes());
    bytes.extend_from_slice(&source.hash.to_le_bytes());
    for value in [
        source.len,
        layout.format,
        layout.width,
        layout.height,
        layout.levels,
        payload.len() as u32,
        prefix as u32,
        supplied,
    ] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    let checksum = xxh3_64_with_seed(payload, xxh3_64(&bytes));
    bytes.extend_from_slice(&checksum.to_le_bytes());

    // Only use DEFLATE if it saves at least a quarter. Stop as soon as
    // the encoder fills that allowance and fall back to the literal suffix.
    let limit = suffix.len().checked_mul(3)? / 4;
    if limit > 0 {
        let mut tables = Vec::new();
        tables.try_reserve_exact(TABLES_LEN).ok()?;
        tables.resize(TABLES_LEN, 0u16);
        let mut encoder =
            Encoder::with_tables(sirocco::Format::Deflate, Level::FASTEST, &mut tables[..]);
        bytes.resize(HEADER_LEN + limit, 0);
        let result = encoder.compress(suffix, &mut bytes[HEADER_LEN..], Flush::Finish);
        if result.done {
            let len = result.output.len();
            bytes.truncate(HEADER_LEN + len);
            return Some(bytes);
        }
        bytes.truncate(HEADER_LEN);
    }
    bytes.extend_from_slice(suffix);
    Some(bytes)
}

/// A legacy file can be compacted without its original source. A later
/// successful hit can also remove matching DDS levels.
pub(super) fn upgrade(bytes: Vec<u8>, fingerprint: u128, hash: u128) -> Option<Vec<u8>> {
    if !bytes.starts_with(&LEGACY) {
        return None;
    }
    let source = Source {
        fingerprint,
        hash,
        len: u32::from_le_bytes(bytes.get(40..44)?.try_into().ok()?),
    };
    let stored = decode(source, bytes, &[])?;
    stored.repack(source, 0)
}

/// Validate layout and allocation size before expanding the stored suffix.
/// The exact source hash includes the caller's floating-point control state.
pub(super) fn decode(source: Source, bytes: Vec<u8>, input: &[u8]) -> Option<Stored> {
    let header = bytes.get(..HEADER_LEN)?;
    let field = |i| Some(u32::from_le_bytes(header.get(i..i + 4)?.try_into().ok()?));
    let stored = Source {
        fingerprint: u128::from_le_bytes(header[8..24].try_into().ok()?),
        hash: u128::from_le_bytes(header[24..40].try_into().ok()?),
        len: field(40)?,
    };
    let legacy = header[..8] == LEGACY;
    if (!legacy && header[..8] != MAGIC) || stored != source {
        return None;
    }
    let layout = Layout {
        format: field(44)?,
        width: field(48)?,
        height: field(52)?,
        levels: field(56)?,
    };
    let supplied = field(if legacy { 76 } else { 68 })?;
    // Version 3 did not checksum the replay count. Neither version can
    // legitimately specify any other count than the two verified shapes.
    if !layout.replayable()
        || (supplied != layout.levels && supplied != layout.whole_block_levels())
    {
        return None;
    }
    let rows = layout.rows()?;
    let expected = payload_len(&rows)?;
    if field(60)? as usize != expected {
        return None;
    }
    let shared = field(64)? as usize;
    let suffix = expected.checked_sub(shared)?;
    // Reject impossible source slices before reserving the decoded chain.
    let prefix = if shared == 0 {
        &[][..]
    } else {
        let texels = input.get(DDS_HEADER..DDS_HEADER + shared)?;
        let mut remaining = shared;
        for row in &rows {
            remaining = remaining.checked_sub(row.bytes.checked_mul(row.count)?)?;
            if remaining == 0 {
                break;
            }
        }
        if !input.starts_with(b"DDS ") || remaining != 0 {
            return None;
        }
        texels
    };
    let body = &bytes[HEADER_LEN..];
    if body.len() > suffix || legacy && (shared != 0 || body.len() != expected) {
        return None;
    }
    let mut dds = dds_header(layout, supplied, &rows, expected)?;
    dds.extend_from_slice(prefix);
    if body.len() == suffix {
        dds.extend_from_slice(body);
    } else {
        let start = dds.len();
        dds.resize(DDS_HEADER + expected, 0);
        let mut decoder = sirocco::inflate::Decoder::new(sirocco::Format::Deflate);
        let progress = decoder.decompress(body, &mut dds[start..], true).ok()?;
        if !progress.done || progress.consumed != body.len() || progress.output.len() != suffix {
            return None;
        }
    }
    let payload = &dds[DDS_HEADER..];
    let valid = if legacy {
        xxh3_64(payload) == u64::from_le_bytes(header[68..76].try_into().ok()?)
    } else {
        xxh3_64_with_seed(payload, xxh3_64(&header[..72]))
            == u64::from_le_bytes(header[72..80].try_into().ok()?)
    };
    if !valid {
        return None;
    }
    Some(Stored {
        layout,
        supplied,
        shared,
        replay_len: DDS_HEADER + payload_len(&rows[..supplied as usize])?,
        bytes: dds,
    })
}

/// A DDS file holding `entry`'s first `levels` levels, or `None` for an
/// unrepresentable layout, a payload of the wrong length, or a level count
/// outside the layout.
pub(super) fn dds(entry: &Entry, levels: u32) -> Option<Vec<u8>> {
    let layout = entry.layout;
    let rows = layout.rows()?;
    if payload_len(&rows)? != entry.payload.len() || !(1..=layout.levels).contains(&levels) {
        return None;
    }
    let payload = &entry.payload[..payload_len(&rows[..levels as usize])?];
    let mut bytes = dds_header(layout, levels, &rows, payload.len())?;
    bytes.extend_from_slice(payload);
    Some(bytes)
}

fn dds_header(layout: Layout, levels: u32, rows: &[Rows], capacity: usize) -> Option<Vec<u8>> {
    let Format { edge, dds, .. } = format(layout.format)?;
    // CAPS | HEIGHT | WIDTH | PIXELFORMAT | MIPMAPCOUNT, plus LINEARSIZE for
    // block-compressed formats or PITCH otherwise.
    let size_flag = if edge == 4 { 0x8_0000 } else { 0x8 };
    let top_size = if edge == 4 {
        rows[0].bytes * rows[0].count
    } else {
        rows[0].bytes
    };
    // TEXTURE, plus COMPLEX | MIPMAP when there is more than one level.
    let caps = if levels > 1 { 0x40_1008 } else { 0x1000 };
    let mut header = [0u32; 31];
    header[0] = 124;
    header[1] = 0x2_1007 | size_flag;
    header[2] = layout.height;
    header[3] = layout.width;
    header[4] = u32::try_from(top_size).ok()?;
    header[6] = levels;
    header[18] = 32;
    header[19..26].copy_from_slice(&dds);
    header[26] = caps;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(DDS_HEADER.checked_add(capacity)?)
        .ok()?;
    bytes.extend_from_slice(b"DDS ");
    for value in header {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Source, Entry) {
        let layout = Layout {
            format: FORMAT_DXT1,
            width: 8,
            height: 4,
            levels: 4,
        };
        // 8x4: 2x1 blocks; 4x2, 2x1, 1x1: one block each.
        let payload = (0..(16 + 8 + 8 + 8)).map(|byte| byte as u8).collect();
        let source = Source {
            fingerprint: 7,
            hash: 11,
            len: 13,
        };
        (source, Entry { layout, payload })
    }

    #[test]
    fn decoded_entry_equals_the_encoded_one() {
        let (source, entry) = sample();
        let decoded = decode(
            source,
            encode(source, entry.layout, &entry.payload, 1, 0).unwrap(),
            &[],
        )
        .unwrap();
        assert_eq!(decoded.payload(), entry.payload);
        assert_eq!(decoded.replay(), dds(&entry, 1).unwrap());
    }

    #[test]
    fn damaged_or_foreign_entries_are_rejected() {
        let (source, entry) = sample();
        let bytes = encode(source, entry.layout, &entry.payload, 1, 0).unwrap();

        let mut flipped = bytes.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert_eq!(decode(source, flipped, &[]), None);

        let truncated = bytes[..bytes.len() - 1].to_vec();
        assert_eq!(decode(source, truncated, &[]), None);

        for other in [
            Source {
                fingerprint: 8,
                ..source
            },
            Source { hash: 12, ..source },
            Source { len: 14, ..source },
        ] {
            assert_eq!(decode(other, bytes.clone(), &[]), None);
        }

        for supplied in [0, 2, 3, 5] {
            assert_eq!(
                decode(
                    source,
                    encode(source, entry.layout, &entry.payload, supplied, 0).unwrap(),
                    &[]
                ),
                None
            );
        }
    }

    #[test]
    fn legacy_replay_count_must_be_a_verified_shape() {
        // Captured from the version 3 writer (d750c9d2^), using sample().
        let mut bytes = vec![
            80, 83, 89, 84, 88, 67, 0, 3, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 11, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 13, 0, 0, 0, 68, 88, 84, 49, 8, 0, 0, 0, 4, 0,
            0, 0, 4, 0, 0, 0, 40, 0, 0, 0, 0, 0, 0, 0, 60, 146, 97, 19, 131, 153, 176, 205, 4, 0,
            0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
            23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39,
        ];
        let (source, entry) = sample();
        let original = decode(source, bytes.clone(), &[]).unwrap();
        assert_eq!(original.replay(), dds(&entry, 4).unwrap());
        bytes[76] = 2;
        assert!(decode(source, bytes.clone(), &[]).is_none());
        assert!(upgrade(bytes, source.fingerprint, source.hash).is_none());
    }
}
