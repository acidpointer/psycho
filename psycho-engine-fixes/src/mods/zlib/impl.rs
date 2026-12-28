//! FNV's 32-bit z_stream adapter and transactional callsite installation.
//! TES owns one complete operation. The BSA reader refills compressed input
//! and repeatedly overwrites a bounded output buffer. Its z_stream alone
//! owns continuation state. Never free the engine's borrowed inline storage.
//! See docs/zlib_stream_ownership.md for the audited callers and lifetimes.

use std::{ffi::c_void, mem::MaybeUninit};

use anyhow::{Context, ensure};
use libpsycho::os::windows::{memory::read_bytes, winapi::patch_bytes};

use super::decoder::{self, Archive, Failure, Progress};

// zlib 1.x return codes and flush modes used by the audited engine callers.
const Z_OK: i32 = 0;
const Z_STREAM_END: i32 = 1;
const Z_STREAM_ERROR: i32 = -2;
const Z_DATA_ERROR: i32 = -3;
const Z_MEM_ERROR: i32 = -4;
const Z_BUF_ERROR: i32 = -5;
const Z_VERSION_ERROR: i32 = -6;
const Z_SYNC_FLUSH: i32 = 2;
const Z_FINISH: i32 = 4;

/// Whether TES and BSA inflate calls reach the replacement decoders.
pub(crate) fn hooks_are_live() -> bool {
    crate::mods::feature_probe::calls(GAME_TES_INFLATE, hook_tesfile_inflate as *const () as usize)
        && crate::mods::feature_probe::calls(
            GAME_BSA_INFLATE,
            hook_bsa_inflate as *const () as usize,
        )
}

/// Identifies a TES stream initialized by the complete-buffer hooks.
const TES_STREAM_MAGIC: u32 = u32::from_le_bytes(*b"PSTZ");

/// Identifies a stream initialized by the BSA hooks.
const ARCHIVE_STREAM_MAGIC: u32 = u32::from_le_bytes(*b"PSAZ");

/// Non-null marker used until an archive actually needs streaming state.
///
/// An aligned archive allocation cannot alias this value.
const PENDING_STREAM_STATE: usize = 1;
const _: () = assert!(std::mem::align_of::<Archive>() > PENDING_STREAM_STATE);

/// Default and preserved FNV archive output capacity.
///
/// When the first `avail_out` equals this value, the entry may be larger than
/// the buffer. Skip speculation to avoid decoding the first 128 KiB twice.
const NATIVE_ARCHIVE_OUTPUT_CAP: u32 = 0x20000;

// ============================================================================
// Game's z_stream layout (32-bit, 56 bytes)
// ============================================================================

#[repr(C)]
struct ZStream {
    next_in: *const u8,
    avail_in: u32,
    total_in: u32,
    next_out: *mut u8,
    avail_out: u32,
    total_out: u32,
    msg: *mut u8,
    state: *mut c_void,
    zalloc: *mut c_void,
    zfree: *mut c_void,
    opaque: *mut c_void,
    data_type: i32,
    adler: u32,
    reserved: u32,
}

// Keep the engine ABI independent of decoder implementation details.
const _: () = {
    assert!(std::mem::size_of::<ZStream>() == 56);
    assert!(std::mem::align_of::<ZStream>() == 4);
    assert!(std::mem::offset_of!(ZStream, state) == 0x1C);
    assert!(std::mem::offset_of!(ZStream, reserved) == 0x34);
};

// ============================================================================
// Fallout: New Vegas Runtime Addresses
// ============================================================================

// TESFile (ESP/ESM form records)
const GAME_TES_INFLATE_INIT: usize = 0x4742AC;
const GAME_TES_INFLATE: usize = 0x47434F;
const GAME_TES_INFLATE_END: [usize; 4] = [0x4742CA, 0x474388, 0x4743D5, 0x474419];

// BSA (CompressedArchiveFile)
const GAME_BSA_INFLATE_INIT: usize = 0xAFC537;
const GAME_BSA_INFLATE: usize = 0xAFC1F4;
const GAME_BSA_INFLATE_END: [usize; 3] = [0xAFC00E, 0xAFC21B, 0xAFC552];

/// Validate the ABI values supplied to zlib's `inflateInit_` entrypoint.
unsafe fn validate_init_args(version: *const u8, stream_size: i32) -> i32 {
    if version.is_null()
        || stream_size != std::mem::size_of::<ZStream>() as i32
        || unsafe { *version } != b'1'
    {
        Z_VERSION_ERROR
    } else {
        Z_OK
    }
}

/// Initialize public fields shared by the TES and archive proxy states.
fn initialize_public_stream(s: &mut ZStream, magic: u32) {
    s.state = PENDING_STREAM_STATE as *mut c_void;
    s.total_in = 0;
    s.total_out = 0;
    s.msg = std::ptr::null_mut();
    s.data_type = 2; // Z_UNKNOWN
    s.adler = 1;
    s.reserved = magic;
}

/// Borrow the disjoint buffers supplied by TESFile or CompressedArchiveFile.
/// The engine guarantees readable input and writable output for these lengths,
/// but its freshly allocated output may be uninitialized.
unsafe fn buffers(s: &mut ZStream) -> Result<(&[u8], &mut [MaybeUninit<u8>]), i32> {
    if s.next_in.is_null()
        || s.next_out.is_null()
        || s.avail_in > isize::MAX as u32
        || s.avail_out > isize::MAX as u32
    {
        return Err(Z_STREAM_ERROR);
    }
    Ok(unsafe {
        (
            std::slice::from_raw_parts(s.next_in, s.avail_in as usize),
            std::slice::from_raw_parts_mut(s.next_out.cast(), s.avail_out as usize),
        )
    })
}

/// Publish only verified deltas. The engine advances its compressed-file
/// cursor by the change in avail_in, including across split headers/trailers.
fn publish(s: &mut ZStream, progress: Progress) -> i32 {
    if progress.consumed > s.avail_in as usize || progress.produced > s.avail_out as usize {
        return Z_DATA_ERROR;
    }
    s.next_in = s.next_in.wrapping_add(progress.consumed);
    s.next_out = s.next_out.wrapping_add(progress.produced);
    s.avail_in -= progress.consumed as u32;
    s.avail_out -= progress.produced as u32;
    s.total_in = s.total_in.wrapping_add(progress.consumed as u32);
    s.total_out = s.total_out.wrapping_add(progress.produced as u32);
    s.adler = progress.adler;
    if progress.done {
        Z_STREAM_END
    } else if progress.consumed != 0 || progress.produced != 0 {
        Z_OK
    } else if s.avail_in == 0 || s.avail_out == 0 {
        Z_BUF_ERROR
    } else {
        // The native archive loop does not treat Z_BUF_ERROR as fatal.
        Z_DATA_ERROR
    }
}

/// A failed speculative decode never advances the engine's cursors.
unsafe fn complete_member(s: &mut ZStream) -> i32 {
    if s.avail_in == 0 || s.avail_out == 0 {
        return Z_STREAM_ERROR;
    }
    let (input, output) = match unsafe { buffers(s) } {
        Ok(pair) => pair,
        Err(code) => return code,
    };
    // Sirocco takes initialized bytes even when starting at position zero.
    output.fill(MaybeUninit::new(0));
    // SAFETY: the entire destination was initialized above.
    let output = unsafe { output.assume_init_mut() };
    match decoder::complete(input, output) {
        Ok(progress) => publish(s, progress),
        Err(Failure::Memory) => Z_MEM_ERROR,
        Err(Failure::Full) => Z_BUF_ERROR,
        Err(Failure::Data) => Z_DATA_ERROR,
    }
}

/// Take ownership only of storage allocated by Archive::allocate.
fn install_archive(s: &mut ZStream, allocation: Result<Box<Archive>, Failure>) -> i32 {
    match allocation {
        Ok(owner) => {
            s.state = Box::into_raw(owner).cast();
            Z_OK
        }
        Err(_) => {
            s.state = std::ptr::null_mut();
            s.msg = c"Psycho archive allocation failed"
                .as_ptr()
                .cast_mut()
                .cast();
            Z_MEM_ERROR
        }
    }
}

unsafe fn decompress_owned_stream(s: &mut ZStream) -> i32 {
    if s.state.is_null() {
        return Z_STREAM_ERROR;
    }
    if s.state as usize == PENDING_STREAM_STATE {
        let code = install_archive(s, Archive::allocate());
        if code != Z_OK {
            return code;
        }
    }
    // SAFETY: only install_archive can replace the pending sentinel with a
    // live pointer. Calls for this archive are serialized through inflateEnd.
    let archive = unsafe { &mut *s.state.cast::<Archive>() };
    let adler = s.adler;
    let (input, output) = match unsafe { buffers(s) } {
        Ok(pair) => pair,
        Err(code) => return code,
    };
    match archive.read(input, output, adler) {
        Ok(progress) => publish(s, progress),
        Err(_) => {
            s.msg = c"Invalid archive zlib member".as_ptr().cast_mut().cast();
            Z_DATA_ERROR
        }
    }
}

unsafe fn release_stream_decoder(strm: *mut ZStream) -> i32 {
    let Some(s) = (unsafe { strm.as_mut() }) else {
        return Z_STREAM_ERROR;
    };
    if s.reserved != ARCHIVE_STREAM_MAGIC {
        return Z_STREAM_ERROR;
    }
    let state = std::mem::replace(&mut s.state, std::ptr::null_mut());
    s.reserved = 0;
    if !state.is_null() && state as usize != PENDING_STREAM_STATE {
        // SAFETY: paired with Box::into_raw in install_archive. Clearing the
        // tag first makes a repeated end fail without a second drop.
        unsafe { drop(Box::from_raw(state.cast::<Archive>())) };
    }
    Z_OK
}

// ============================================================================
// TESFile hooks -- always one-shot
// ============================================================================

unsafe extern "C" fn hook_tesfile_inflate_init(
    strm: *mut ZStream,
    version: *const u8,
    stream_size: i32,
) -> i32 {
    let validation = unsafe { validate_init_args(version, stream_size) };
    if validation != Z_OK {
        return validation;
    }
    let Some(s) = (unsafe { strm.as_mut() }) else {
        return Z_STREAM_ERROR;
    };
    initialize_public_stream(s, TES_STREAM_MAGIC);
    Z_OK
}

unsafe extern "C" fn hook_tesfile_inflate(strm: *mut ZStream, _flush: i32) -> i32 {
    let Some(s) = (unsafe { strm.as_mut() }) else {
        return Z_STREAM_ERROR;
    };

    if s.reserved != TES_STREAM_MAGIC || s.state as usize != PENDING_STREAM_STATE {
        return Z_STREAM_ERROR;
    }

    unsafe { complete_member(s) }
}

unsafe extern "C" fn hook_tesfile_inflate_end(strm: *mut ZStream) -> i32 {
    let Some(s) = (unsafe { strm.as_mut() }) else {
        return Z_STREAM_ERROR;
    };
    if s.reserved != TES_STREAM_MAGIC {
        return Z_STREAM_ERROR;
    }
    s.state = std::ptr::null_mut();
    s.reserved = 0;
    Z_OK
}

// ============================================================================
// BSA hooks -- persistent streaming state
// ============================================================================

unsafe extern "C" fn hook_bsa_inflate_init(
    strm: *mut ZStream,
    version: *const u8,
    stream_size: i32,
) -> i32 {
    let validation = unsafe { validate_init_args(version, stream_size) };
    if validation != Z_OK {
        return validation;
    }
    let Some(s) = (unsafe { strm.as_mut() }) else {
        return Z_STREAM_ERROR;
    };
    initialize_public_stream(s, ARCHIVE_STREAM_MAGIC);
    Z_OK
}

unsafe extern "C" fn hook_bsa_inflate(strm: *mut ZStream, flush: i32) -> i32 {
    let Some(s) = (unsafe { strm.as_mut() }) else {
        return Z_STREAM_ERROR;
    };
    if s.reserved != ARCHIVE_STREAM_MAGIC {
        return Z_STREAM_ERROR;
    }

    // The BSA reader uses Z_SYNC_FLUSH. Sirocco cannot stop at a DEFLATE
    // block or tree boundary, so never claim support for those modes.
    if !matches!(flush, 0 | Z_SYNC_FLUSH | Z_FINISH) {
        return Z_STREAM_ERROR;
    }
    if s.avail_in == 0 || s.avail_out == 0 {
        return Z_BUF_ERROR;
    }
    // When the initial window is capped, skip a speculative attempt. A
    // fragmented smaller member restarts with a private decoder at byte zero.
    if s.state as usize == PENDING_STREAM_STATE
        && s.total_in == 0
        && s.total_out == 0
        && s.avail_out < NATIVE_ARCHIVE_OUTPUT_CAP
    {
        let code = unsafe { complete_member(s) };
        if matches!(code, Z_STREAM_END | Z_STREAM_ERROR) {
            return code;
        }
    }
    let code = unsafe { decompress_owned_stream(s) };
    if matches!(code, Z_DATA_ERROR | Z_MEM_ERROR) {
        log::error!("[ZLIB] BSA decompression failed ({code}), aborting member");
    }
    if code == Z_OK && flush == Z_FINISH {
        Z_BUF_ERROR
    } else {
        code
    }
}

unsafe extern "C" fn hook_bsa_inflate_end(strm: *mut ZStream) -> i32 {
    unsafe { release_stream_decoder(strm) }
}

// ============================================================================
// Installation
// ============================================================================

const STOCK_INFLATE_INIT: usize = 0x00B43FE0;
const STOCK_INFLATE: usize = 0x00B44000;
const STOCK_INFLATE_END: usize = 0x00B45DB0;

#[derive(Clone, Copy)]
struct CallPatch {
    address: usize,
    expected_target: usize,
    replacement: usize,
    label: &'static str,
}

/// Encode one complete x86 near-CALL instruction.
fn encode_relative_call(source: usize, target: usize) -> [u8; 5] {
    let displacement = target.wrapping_sub(source.wrapping_add(5)) as u32;
    let mut bytes = [0u8; 5];
    bytes[0] = 0xE8;
    bytes[1..].copy_from_slice(&displacement.to_le_bytes());
    bytes
}

/// Decode and validate one x86 near-CALL target from a five-byte snapshot.
fn relative_call_target(source: usize, bytes: &[u8]) -> anyhow::Result<usize> {
    ensure!(
        bytes.len() == 5,
        "CALL snapshot must contain exactly five bytes"
    );
    ensure!(
        bytes[0] == 0xE8,
        "expected CALL at 0x{source:08X}, found opcode 0x{:02X}",
        bytes[0]
    );
    let displacement = i32::from_le_bytes(bytes[1..5].try_into().expect("fixed CALL width"));
    Ok(source
        .wrapping_add(5)
        .wrapping_add_signed(displacement as isize))
}

/// Verify, apply, and if necessary roll back a connected callsite patch set.
fn replace_calls_transactionally(patches: &[CallPatch]) -> anyhow::Result<()> {
    replace_calls_transactionally_with(
        patches,
        |address| read_bytes(address as *const c_void, 5).map_err(anyhow::Error::from),
        |address, bytes| {
            unsafe { patch_bytes(address as *mut c_void, bytes) }.map_err(anyhow::Error::from)
        },
    )
}

/// Injectable transaction core used by rollback regression tests.
fn replace_calls_transactionally_with(
    patches: &[CallPatch],
    mut read: impl FnMut(usize) -> anyhow::Result<Vec<u8>>,
    mut write: impl FnMut(usize, &[u8]) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let originals = patches
        .iter()
        .map(|patch| {
            let bytes = read(patch.address)
                .with_context(|| format!("read {} at 0x{:08X}", patch.label, patch.address))?;
            let observed = relative_call_target(patch.address, &bytes)?;
            ensure!(
                observed == patch.expected_target,
                "{} target mismatch at 0x{:08X}: expected 0x{:08X}, found 0x{observed:08X}",
                patch.label,
                patch.address,
                patch.expected_target
            );
            Ok(bytes)
        })
        .collect::<anyhow::Result<Vec<_>>>()?;

    for (index, patch) in patches.iter().enumerate() {
        let replacement = encode_relative_call(patch.address, patch.replacement);
        if let Err(error) = write(patch.address, &replacement) {
            let mut rollback_failures = Vec::new();
            for rollback_index in (0..=index).rev() {
                if let Err(rollback_error) = write(
                    patches[rollback_index].address,
                    originals[rollback_index].as_slice(),
                ) {
                    rollback_failures.push(format!(
                        "0x{:08X}: {rollback_error}",
                        patches[rollback_index].address
                    ));
                }
            }

            if rollback_failures.is_empty() {
                return Err(error).with_context(|| {
                    format!(
                        "replace {} at 0x{:08X}; all writes rolled back",
                        patch.label, patch.address
                    )
                });
            }
            return Err(anyhow::anyhow!(
                "replace {} at 0x{:08X}: {error}; rollback failures: {}",
                patch.label,
                patch.address,
                rollback_failures.join(", ")
            ));
        }
    }

    Ok(())
}

fn install_game_hooks() -> anyhow::Result<()> {
    log::info!("[ZLIB] Installing decompression hooks (Sirocco)");

    let mut patches = Vec::with_capacity(11);
    patches.push(CallPatch {
        address: GAME_TES_INFLATE_INIT,
        expected_target: STOCK_INFLATE_INIT,
        replacement: hook_tesfile_inflate_init as *const () as usize,
        label: "TES inflateInit_",
    });
    patches.push(CallPatch {
        address: GAME_TES_INFLATE,
        expected_target: STOCK_INFLATE,
        replacement: hook_tesfile_inflate as *const () as usize,
        label: "TES inflate",
    });
    patches.extend(GAME_TES_INFLATE_END.map(|address| CallPatch {
        address,
        expected_target: STOCK_INFLATE_END,
        replacement: hook_tesfile_inflate_end as *const () as usize,
        label: "TES inflateEnd",
    }));
    patches.push(CallPatch {
        address: GAME_BSA_INFLATE_INIT,
        expected_target: STOCK_INFLATE_INIT,
        replacement: hook_bsa_inflate_init as *const () as usize,
        label: "BSA inflateInit_",
    });
    patches.push(CallPatch {
        address: GAME_BSA_INFLATE,
        expected_target: STOCK_INFLATE,
        replacement: hook_bsa_inflate as *const () as usize,
        label: "BSA inflate",
    });
    patches.extend(GAME_BSA_INFLATE_END.map(|address| CallPatch {
        address,
        expected_target: STOCK_INFLATE_END,
        replacement: hook_bsa_inflate_end as *const () as usize,
        label: "BSA inflateEnd",
    }));

    replace_calls_transactionally(&patches)?;

    log::info!("[ZLIB] Decompression hooks active (Sirocco)");
    Ok(())
}

/// Install the verified FNV zlib replacement callsites.
///
/// Installation must run once during the pre-CRT core startup phase, before
/// `TESFile` or `CompressedArchiveFile` can create a redirected stream. GECK is
/// intentionally excluded: the repository has no editor executable identity or
/// static callsite proof, and its previously listed addresses were unreachable
/// from core startup.
///
/// # Errors
///
/// Returns an error before writing if any callsite is not an original call to
/// FNV's audited zlib entrypoint. A write failure restores every instruction
/// snapshot; rollback failures are included in the returned error.
pub fn install_zlib_hooks() -> anyhow::Result<()> {
    install_game_hooks()
}

#[cfg(test)]
mod tests {
    use std::{
        cell::{Cell, RefCell as TestRefCell},
        collections::BTreeMap,
    };

    use super::*;

    const ZLIB_VERSION: &[u8] = b"1.2.1\0";

    /// Owns every allocation referenced by the embedded raw `ZStream`.
    struct TestStream {
        compressed: Vec<u8>,
        output: Vec<u8>,
        input_limit: usize,
        stream: ZStream,
    }

    // SAFETY: the vectors own stable heap allocations and the test moves the
    // complete owner between threads only after joining the previous user. No
    // hook call can overlap that move or another call for the same stream.
    unsafe impl Send for TestStream {}

    impl TestStream {
        /// Create and initialize a BSA-style stream with spare output room for
        /// consuming the trailer after the final payload byte is produced.
        fn new_bsa(payload: &[u8]) -> Self {
            Self::new_bsa_with_input_limit(payload, usize::MAX)
        }

        /// Create a stream whose compressed input is refilled in bounded chunks.
        fn new_bsa_with_input_limit(payload: &[u8], input_limit: usize) -> Self {
            let compressed = compress(payload);
            let mut output = vec![0; payload.len() + 64];
            let mut stream = empty_stream();
            stream.next_in = compressed.as_ptr();
            stream.avail_in = compressed.len().min(input_limit) as u32;
            stream.next_out = output.as_mut_ptr();
            stream.avail_out = output.len() as u32;

            let mut owned = Self {
                compressed,
                output,
                input_limit,
                stream,
            };
            assert_eq!(
                unsafe {
                    hook_bsa_inflate_init(
                        &mut owned.stream,
                        ZLIB_VERSION.as_ptr(),
                        std::mem::size_of::<ZStream>() as i32,
                    )
                },
                Z_OK
            );
            owned
        }

        /// Supply a fresh bounded output window, matching the archive reader's
        /// repeated refill/decompress loop.
        fn step(&mut self, output_limit: usize) -> i32 {
            if self.stream.avail_in == 0 && (self.stream.total_in as usize) < self.compressed.len()
            {
                let consumed = self.stream.total_in as usize;
                let remaining = self.compressed.len() - consumed;
                self.stream.next_in = unsafe { self.compressed.as_ptr().add(consumed) };
                self.stream.avail_in = remaining.min(self.input_limit) as u32;
            }

            let produced = self.stream.total_out as usize;
            let remaining = self.output.len() - produced;
            assert!(
                remaining > 0,
                "decoder exhausted the test output allocation"
            );

            self.stream.next_out = unsafe { self.output.as_mut_ptr().add(produced) };
            self.stream.avail_out = remaining.min(output_limit) as u32;
            unsafe { hook_bsa_inflate(&mut self.stream, Z_SYNC_FLUSH) }
        }

        /// Continue bounded decompression until the stream terminates.
        fn complete(&mut self, output_limit: usize) {
            for _ in 0..10_000 {
                match self.step(output_limit) {
                    Z_STREAM_END => return,
                    Z_OK | Z_BUF_ERROR => {}
                    code => panic!("inflate failed with {code}"),
                }
            }
            panic!("inflate did not terminate");
        }

        /// Return only bytes reported through the public zlib cursor.
        fn produced(&self) -> &[u8] {
            &self.output[..self.stream.total_out as usize]
        }

        /// Release the replacement decoder through the same hook as the game.
        fn end(&mut self) -> i32 {
            unsafe { hook_bsa_inflate_end(&mut self.stream) }
        }
    }

    impl Drop for TestStream {
        fn drop(&mut self) {
            if self.stream.reserved == ARCHIVE_STREAM_MAGIC {
                let _ = self.end();
            }
        }
    }

    fn empty_stream() -> ZStream {
        ZStream {
            next_in: std::ptr::null(),
            avail_in: 0,
            total_in: 0,
            next_out: std::ptr::null_mut(),
            avail_out: 0,
            total_out: 0,
            msg: std::ptr::null_mut(),
            state: std::ptr::null_mut(),
            zalloc: std::ptr::null_mut(),
            zfree: std::ptr::null_mut(),
            opaque: std::ptr::null_mut(),
            data_type: 0,
            adler: 0,
            reserved: 0,
        }
    }

    fn compress(payload: &[u8]) -> Vec<u8> {
        miniz_oxide::deflate::compress_to_vec_zlib(payload, 6)
    }

    fn payload(seed: u32, length: usize) -> Vec<u8> {
        let mut state = seed;
        (0..length)
            .map(|index| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                (state as u8) ^ (index as u8).wrapping_mul(31)
            })
            .collect()
    }

    #[test]
    fn zstream_layout_matches_32_bit_game_abi() {
        assert_eq!(std::mem::size_of::<ZStream>(), 56);
        assert_eq!(std::mem::align_of::<ZStream>(), 4);
        assert_eq!(std::mem::offset_of!(ZStream, state), 0x1C);
        assert_eq!(std::mem::offset_of!(ZStream, reserved), 0x34);
    }

    #[test]
    fn inflate_init_validates_version_and_stream_size_before_mutation() {
        let mut stream = empty_stream();
        let unsupported = b"2.0.0\0";

        assert_eq!(
            unsafe { hook_bsa_inflate_init(&mut stream, std::ptr::null(), 56) },
            Z_VERSION_ERROR
        );
        assert_eq!(stream.reserved, 0);
        assert_eq!(
            unsafe { hook_bsa_inflate_init(&mut stream, unsupported.as_ptr(), 56) },
            Z_VERSION_ERROR
        );
        assert_eq!(
            unsafe { hook_bsa_inflate_init(&mut stream, ZLIB_VERSION.as_ptr(), 55) },
            Z_VERSION_ERROR
        );
        assert_eq!(stream.reserved, 0);
    }

    #[test]
    fn fixed_external_zlib_member_decodes_with_exact_cursors() {
        // Standard zlib member for "hello". Keeping fixed bytes avoids testing
        // a decoder only against streams emitted by the same Rust backend.
        let compressed = [
            0x78, 0x9C, 0xCB, 0x48, 0xCD, 0xC9, 0xC9, 0x07, 0x00, 0x06, 0x2C, 0x02, 0x15,
        ];
        let mut output = [0u8; 5];

        assert_eq!(
            decoder::complete(&compressed, &mut output),
            Ok(Progress {
                consumed: compressed.len(),
                produced: output.len(),
                adler: 0x062c0215,
                done: true,
            })
        );
        assert_eq!(&output, b"hello");
    }

    #[test]
    fn complete_bsa_member_avoids_streaming_allocation() {
        let expected = payload(0x1020_3040, 12_345);
        let mut stream = TestStream::new_bsa(&expected);
        let output_limit = stream.output.len();

        assert_eq!(stream.step(output_limit), Z_STREAM_END);
        assert_eq!(stream.stream.state as usize, PENDING_STREAM_STATE);
        assert_eq!(stream.produced(), expected);
        assert_eq!(
            stream.stream.adler,
            u32::from_be_bytes(
                stream.compressed[stream.compressed.len() - 4..]
                    .try_into()
                    .unwrap()
            )
        );
        assert_eq!(stream.end(), Z_OK);
    }

    #[test]
    fn capped_large_bsa_member_skips_guaranteed_one_shot_miss() {
        let expected = payload(0x5566_AABB, NATIVE_ARCHIVE_OUTPUT_CAP as usize + 65_537);
        let mut stream = TestStream::new_bsa(&expected);

        assert_ne!(
            stream.step(NATIVE_ARCHIVE_OUTPUT_CAP as usize),
            Z_STREAM_END
        );
        assert_ne!(stream.stream.state as usize, PENDING_STREAM_STATE);
        stream.complete(NATIVE_ARCHIVE_OUTPUT_CAP as usize);
        assert_eq!(stream.produced(), expected);
        assert_eq!(stream.end(), Z_OK);
    }

    #[test]
    fn streaming_init_reports_memory_failure_without_panicking() {
        let mut stream = empty_stream();
        initialize_public_stream(&mut stream, ARCHIVE_STREAM_MAGIC);

        // SAFETY: null is the documented allocation failure input.
        let allocation = unsafe { Archive::initialize(std::ptr::null_mut()) };
        let result = install_archive(&mut stream, allocation);
        assert_eq!(result, Z_MEM_ERROR);
        assert!(stream.state.is_null());
        assert_eq!(stream.reserved, ARCHIVE_STREAM_MAGIC);
        assert_eq!(unsafe { hook_bsa_inflate_end(&mut stream) }, Z_OK);
    }

    #[test]
    fn incremental_compressed_input_refills_preserve_stream_state() {
        let expected = payload(0x7654_3210, 48_123);
        let mut stream = TestStream::new_bsa_with_input_limit(&expected, 17);

        stream.complete(131);

        assert_eq!(stream.produced(), expected);
        assert_eq!(stream.stream.total_in as usize, stream.compressed.len());
        assert_eq!(stream.end(), Z_OK);
    }

    #[test]
    fn native_archive_no_progress_case_is_promoted_to_data_error() {
        let mut stream = empty_stream();
        let stalled = || Progress {
            consumed: 0,
            produced: 0,
            adler: 1,
            done: false,
        };
        stream.avail_in = 12;
        stream.avail_out = 34;
        assert_eq!(publish(&mut stream, stalled()), Z_DATA_ERROR);
        stream.avail_in = 0;
        assert_eq!(publish(&mut stream, stalled()), Z_BUF_ERROR);
        stream.avail_in = 12;
        stream.avail_out = 0;
        assert_eq!(publish(&mut stream, stalled()), Z_BUF_ERROR);
    }

    #[test]
    fn archive_reuses_native_output_across_matches_refills_and_split_trailer() {
        let cap = NATIVE_ARCHIVE_OUTPUT_CAP as usize;
        // A repeating, incompressible prefix forces long-distance matches
        // across both the native buffer and the DEFLATE history window.
        let expected = payload(0x7321_abcd, 29_123).repeat(15);
        let mut archive = TestStream::new_bsa(&expected);
        let mut window = vec![0; cap];
        let mut actual = Vec::new();
        let input_len = archive.compressed.len();
        assert!(input_len < expected.len() / 2);
        archive.compressed.extend_from_slice(b"next");
        let stream = &mut archive.stream;
        stream.next_in = archive.compressed.as_ptr();
        stream.avail_in = 1;
        for _ in 0..1000 {
            let before = stream.total_in as usize;
            if stream.avail_in == 0 {
                let remaining = input_len - before;
                stream.avail_in = if remaining > 4 {
                    (remaining - 4).min(997) as u32
                } else if remaining > 1 {
                    1
                } else {
                    (remaining + 4) as u32
                };
            }
            window.fill(0xdb);
            stream.next_out = window.as_mut_ptr();
            stream.avail_out = cap as u32;
            let code = unsafe { hook_bsa_inflate(stream, Z_SYNC_FLUSH) };
            let produced = cap - stream.avail_out as usize;
            actual.extend_from_slice(&window[..produced]);
            assert_eq!(stream.total_out as usize, actual.len());
            assert_eq!(stream.next_out, window.as_mut_ptr().wrapping_add(produced));
            if code == Z_STREAM_END {
                assert_eq!(stream.total_in as usize, input_len);
                assert_eq!(
                    stream.next_in,
                    archive.compressed.as_ptr().wrapping_add(input_len)
                );
                assert_eq!(stream.avail_in, 4);
                assert_eq!(actual, expected);
                assert_eq!(
                    stream.adler.to_be_bytes(),
                    archive.compressed[input_len - 4..input_len]
                );
                return;
            }
            assert_eq!(code, Z_OK);
            assert!(stream.total_in as usize > before || produced > 0);
        }
        panic!("archive did not finish");
    }

    #[test]
    fn exact_window_waits_for_split_trailer_and_reports_partial_adler() {
        let cap = NATIVE_ARCHIVE_OUTPUT_CAP as usize;
        let expected = payload(0x0921_5146, cap);
        let mut archive = TestStream::new_bsa(&expected);
        let len = archive.compressed.len();
        archive.stream.avail_in = (len - 2) as u32;
        archive.input_limit = 1;

        assert_eq!(archive.step(cap), Z_OK);
        assert_eq!(archive.produced(), expected);
        assert_eq!(
            archive.stream.adler.to_be_bytes(),
            archive.compressed[len - 4..]
        );
        archive.complete(cap);
        assert_eq!(archive.produced(), expected);
        assert_eq!(archive.stream.total_in as usize, len);
    }

    #[test]
    fn tes_rejects_short_buffers_then_decodes_one_member_with_trailing_bytes() {
        let expected = b"nontrivial payload".repeat(4_000);
        let mut compressed = compress(&expected);
        let member_len = compressed.len();
        compressed.extend_from_slice(b"next");
        let mut output = vec![0; expected.len()];
        for (input_len, output_len, status) in [
            (member_len, 31, Z_BUF_ERROR),
            (member_len - 1, expected.len(), Z_DATA_ERROR),
            (compressed.len(), expected.len(), Z_STREAM_END),
        ] {
            let mut stream = empty_stream();
            assert_eq!(
                unsafe { hook_tesfile_inflate_init(&mut stream, ZLIB_VERSION.as_ptr(), 56) },
                Z_OK
            );
            stream.next_in = compressed.as_ptr();
            stream.avail_in = input_len as u32;
            stream.next_out = output.as_mut_ptr();
            stream.avail_out = output_len as u32;
            assert_eq!(unsafe { hook_tesfile_inflate(&mut stream, 0) }, status);
            if status == Z_STREAM_END {
                assert_eq!(output, expected);
                assert_eq!(stream.total_in as usize, member_len);
                assert_eq!(stream.avail_in, 4);
                assert_eq!(stream.total_out as usize, expected.len());
                assert_eq!(stream.avail_out, 0);
                assert_eq!(
                    stream.adler.to_be_bytes(),
                    compressed[member_len - 4..member_len]
                );
            } else {
                assert_eq!((stream.total_in, stream.total_out, stream.adler), (0, 0, 1));
                assert_eq!(stream.next_in, compressed.as_ptr());
                assert_eq!(stream.next_out, output.as_mut_ptr());
            }
            assert_eq!(unsafe { hook_tesfile_inflate_end(&mut stream) }, Z_OK);
        }
    }

    #[test]
    fn streaming_checksum_failure_is_fatal_after_multiple_windows() {
        let mut archive = TestStream::new_bsa(&b"archive record ".repeat(25_000));
        *archive.compressed.last_mut().unwrap() ^= 1;
        let cap = NATIVE_ARCHIVE_OUTPUT_CAP as usize;
        assert_eq!(archive.step(cap), Z_OK);
        assert_eq!(archive.step(cap), Z_OK);
        assert_eq!(archive.step(cap), Z_DATA_ERROR);
        assert_eq!(archive.end(), Z_OK);
        assert_eq!(archive.end(), Z_STREAM_ERROR);
    }

    #[test]
    fn persistent_decoder_can_cross_threads_sequentially() {
        let expected = payload(0x1357_2468, 24_000);
        let mut stream = TestStream::new_bsa(&expected);
        assert_ne!(stream.step(113), Z_STREAM_END);

        let (mut stream, actual) = std::thread::spawn(move || {
            stream.complete(113);
            let actual = stream.produced().to_vec();
            (stream, actual)
        })
        .join()
        .unwrap();

        assert_eq!(actual, expected);
        assert_eq!(stream.stream.total_in as usize, stream.compressed.len());
        assert_eq!(stream.end(), Z_OK);
    }

    #[test]
    fn interleaved_bsa_streams_keep_independent_state() {
        let expected_a = payload(0xA5A5_5A5A, 31_337);
        let expected_b = payload(0xC001_C0DE, 27_019);
        let mut stream_a = TestStream::new_bsa(&expected_a);
        let mut stream_b = TestStream::new_bsa(&expected_b);

        assert_eq!(stream_a.stream.state as usize, PENDING_STREAM_STATE);
        assert_eq!(stream_b.stream.state as usize, PENDING_STREAM_STATE);
        assert_ne!(stream_a.step(127), Z_STREAM_END);
        assert_ne!(stream_b.step(89), Z_STREAM_END);
        assert_ne!(stream_a.stream.state, stream_b.stream.state);
        let mut done_a = false;
        let mut done_b = false;
        for _ in 0..10_000 {
            if !done_a {
                done_a = stream_a.step(127) == Z_STREAM_END;
            }
            if !done_b {
                done_b = stream_b.step(89) == Z_STREAM_END;
            }
            if done_a && done_b {
                break;
            }
        }

        assert!(done_a && done_b);
        assert_eq!(stream_a.produced(), expected_a);
        assert_eq!(stream_b.produced(), expected_b);
        assert_eq!(stream_a.end(), Z_OK);
        assert_eq!(stream_b.end(), Z_OK);
    }

    #[test]
    fn tes_decoder_resets_at_each_complete_operation() {
        let expected_a = payload(0x1122_3344, 4_321);
        let expected_b = payload(0x5566_7788, 5_678);
        let compressed_a = compress(&expected_a);
        let compressed_b = compress(&expected_b);
        let mut output_a = vec![0; expected_a.len()];
        let mut output_b = vec![0; expected_b.len()];
        let mut stream_a = empty_stream();
        let mut stream_b = empty_stream();

        for (stream, input, output) in [
            (&mut stream_a, &compressed_a, &mut output_a),
            (&mut stream_b, &compressed_b, &mut output_b),
        ] {
            stream.next_in = input.as_ptr();
            stream.avail_in = input.len() as u32;
            stream.next_out = output.as_mut_ptr();
            stream.avail_out = output.len() as u32;
            assert_eq!(
                unsafe {
                    hook_tesfile_inflate_init(
                        stream,
                        ZLIB_VERSION.as_ptr(),
                        std::mem::size_of::<ZStream>() as i32,
                    )
                },
                Z_OK
            );
        }

        // Both init calls happen first. Resetting TLS in init would leave the
        // second operation dependent on the first operation's completed state.
        assert_eq!(
            unsafe { hook_tesfile_inflate(&mut stream_a, 0) },
            Z_STREAM_END
        );
        assert_eq!(
            unsafe { hook_tesfile_inflate(&mut stream_b, 0) },
            Z_STREAM_END
        );
        assert_eq!(output_a, expected_a);
        assert_eq!(output_b, expected_b);
        assert_eq!(unsafe { hook_tesfile_inflate_end(&mut stream_a) }, Z_OK);
        assert_eq!(unsafe { hook_tesfile_inflate_end(&mut stream_b) }, Z_OK);
    }

    #[test]
    fn checksum_corruption_is_rejected() {
        let expected = payload(0xDEAD_BEEF, 8_192);
        let mut stream = TestStream::new_bsa(&expected);
        let trailer = stream.compressed.last_mut().unwrap();
        *trailer ^= 0xFF;

        assert_eq!(
            unsafe { hook_bsa_inflate(&mut stream.stream, Z_FINISH) },
            Z_DATA_ERROR
        );
        assert_eq!(stream.end(), Z_OK);
    }

    #[test]
    fn repeated_inflate_end_does_not_double_drop_state() {
        let mut stream = TestStream::new_bsa(b"persistent stream ownership");
        assert_eq!(stream.end(), Z_OK);
        assert_eq!(stream.end(), Z_STREAM_ERROR);
        assert!(stream.stream.state.is_null());
        assert_eq!(stream.stream.reserved, 0);
    }

    #[test]
    fn call_encoding_round_trips_forward_and_backward_targets() {
        for (source, target) in [(0x1000, 0x7654_3210), (0x7654_3210, 0x1000)] {
            let bytes = encode_relative_call(source, target);
            assert_eq!(relative_call_target(source, &bytes).unwrap(), target);
        }
    }

    #[test]
    fn transaction_rejects_target_mismatch_before_any_write() {
        let patches = [CallPatch {
            address: 0x1000,
            expected_target: 0x2000,
            replacement: 0x3000,
            label: "test CALL",
        }];
        let writes = Cell::new(0usize);

        let result = replace_calls_transactionally_with(
            &patches,
            |_| Ok(encode_relative_call(0x1000, 0x2222).to_vec()),
            |_, _| {
                writes.set(writes.get() + 1);
                Ok(())
            },
        );

        assert!(result.is_err());
        assert_eq!(writes.get(), 0);
    }

    #[test]
    fn transaction_rolls_back_every_prior_call_after_write_failure() {
        let patches = [
            CallPatch {
                address: 0x1000,
                expected_target: 0x4000,
                replacement: 0x6000,
                label: "first test CALL",
            },
            CallPatch {
                address: 0x2000,
                expected_target: 0x5000,
                replacement: 0x7000,
                label: "second test CALL",
            },
        ];
        let originals = BTreeMap::from([
            (0x1000, encode_relative_call(0x1000, 0x4000).to_vec()),
            (0x2000, encode_relative_call(0x2000, 0x5000).to_vec()),
        ]);
        let memory = TestRefCell::new(originals.clone());
        let failed_once = Cell::new(false);

        let result = replace_calls_transactionally_with(
            &patches,
            |address| Ok(memory.borrow().get(&address).unwrap().clone()),
            |address, bytes| {
                if address == 0x2000 && !failed_once.replace(true) {
                    anyhow::bail!("injected write failure");
                }
                memory.borrow_mut().insert(address, bytes.to_vec());
                Ok(())
            },
        );

        assert!(result.is_err());
        assert_eq!(*memory.borrow(), originals);
    }
}
