//! On-disk form of one cached D3DX result, and the DDS file replayed from it.
//!
//! An entry is the exact texel content D3DX generated for one source buffer:
//! every mip level of one two-dimensional texture, rows packed without the
//! driver's pitch padding, level 0 first. The header binds the entry to the
//! fingerprint, the source buffer, and the layout; a payload checksum rejects
//! torn or damaged files. Decoding validates every length with checked
//! arithmetic and never trusts a stored size.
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

use xxhash_rust::xxh3::xxh3_64;

const MAGIC: [u8; 8] = *b"PSYTXC\0\x03";
const HEADER_LEN: usize = 80;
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
            && self.rows().is_some()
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

/// A decoded entry and the number of leading levels its replay supplies.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Stored {
    pub entry: Entry,
    pub supplied: u32,
}

/// Serialize `entry` for `source`; a replay supplies its first `supplied`
/// levels.
pub(super) fn encode(source: Source, entry: &Entry, supplied: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(HEADER_LEN + entry.payload.len());
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&source.fingerprint.to_le_bytes());
    bytes.extend_from_slice(&source.hash.to_le_bytes());
    bytes.extend_from_slice(&source.len.to_le_bytes());
    let layout = entry.layout;
    for value in [layout.format, layout.width, layout.height, layout.levels] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(&(entry.payload.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&xxh3_64(&entry.payload).to_le_bytes());
    bytes.extend_from_slice(&supplied.to_le_bytes());
    bytes.extend_from_slice(&entry.payload);
    bytes
}

/// Parse an entry generated from exactly `source`; `None` if the bytes are
/// damaged, truncated, from another source or fingerprint, or unreplayable.
pub(super) fn decode(source: Source, mut bytes: Vec<u8>) -> Option<Stored> {
    let header = bytes.get(..HEADER_LEN)?;
    let u32_at = |offset: usize| {
        let field = header.get(offset..offset + 4)?;
        Some(u32::from_le_bytes(field.try_into().ok()?))
    };
    let u64_at = |offset: usize| {
        let field = header.get(offset..offset + 8)?;
        Some(u64::from_le_bytes(field.try_into().ok()?))
    };
    let u128_at = |offset: usize| {
        let field = header.get(offset..offset + 16)?;
        Some(u128::from_le_bytes(field.try_into().ok()?))
    };
    let stored = Source {
        fingerprint: u128_at(8)?,
        hash: u128_at(24)?,
        len: u32_at(40)?,
    };
    if header[..8] != MAGIC || stored != source {
        return None;
    }
    let layout = Layout {
        format: u32_at(44)?,
        width: u32_at(48)?,
        height: u32_at(52)?,
        levels: u32_at(56)?,
    };
    let declared = usize::try_from(u64_at(60)?).ok()?;
    let checksum = u64_at(68)?;
    let supplied = u32_at(76)?;
    if !layout.replayable() || !(1..=layout.levels).contains(&supplied) {
        return None;
    }
    let expected = payload_len(&layout.rows()?)?;
    if declared != expected || bytes.len() != HEADER_LEN.checked_add(expected)? {
        return None;
    }
    if xxh3_64(&bytes[HEADER_LEN..]) != checksum {
        return None;
    }
    bytes.drain(..HEADER_LEN);
    Some(Stored {
        entry: Entry {
            layout,
            payload: bytes,
        },
        supplied,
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
    let mut bytes = Vec::with_capacity(4 + header.len() * 4 + payload.len());
    bytes.extend_from_slice(b"DDS ");
    for value in header {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    bytes.extend_from_slice(payload);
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
        let decoded = decode(source, encode(source, &entry, 2)).unwrap();
        assert_eq!((decoded.entry, decoded.supplied), (entry, 2));
    }

    #[test]
    fn damaged_or_foreign_entries_are_rejected() {
        let (source, entry) = sample();
        let bytes = encode(source, &entry, 2);

        let mut flipped = bytes.clone();
        *flipped.last_mut().unwrap() ^= 1;
        assert_eq!(decode(source, flipped), None);

        let truncated = bytes[..bytes.len() - 1].to_vec();
        assert_eq!(decode(source, truncated), None);

        for other in [
            Source {
                fingerprint: 8,
                ..source
            },
            Source { hash: 12, ..source },
            Source { len: 14, ..source },
        ] {
            assert_eq!(decode(other, bytes.clone()), None);
        }

        for supplied in [0, 5] {
            assert_eq!(decode(source, encode(source, &entry, supplied)), None);
        }
    }
}
