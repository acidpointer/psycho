//! Independent, startup-only audio optimizations. The WAV reader owns
//! all I/O and the audio manager still publishes every voice under its lock.
//! Only private, synchronous work inside those frames changes. No per-sound
//! allocation, shared scratch, timers or callbacks. See docs/fnv_audio_research.md.

mod volume;

use crate::config::PerformanceConfig;
use anyhow::Result;
use core::arch::global_asm;
use libpsycho::os::windows::patch::{CodeSignature, OwnedCodePatch};
use std::sync::OnceLock;

const STEP: usize = 0x00AE_BE0B;
const SNAPSHOT: usize = 0x00AD_A715;

/// Called once by the core before any engine thread can enter these windows.
/// A mismatch or write failure leaves that optimization inactive. The patch
/// owner handles immediate rollback and successful writes live until exit.
pub(crate) fn install(performance: &PerformanceConfig) {
    if !crate::entry::has_pre_crt_startup_boundary() || crate::entry::is_initialized() {
        log::warn!("[AUDIO] Outside the pre-CRT barrier, skipping audio optimizations");
        return;
    }
    static STEP_CODE: OnceLock<[u8; 15]> = OnceLock::new();
    let pcm = performance
        .audio_wav_loading
        .then(|| install_pcm(STEP, STEP_CODE.get_or_init(|| step_code(STEP))));
    let voice = performance
        .audio_voice_updates
        .then(|| install_voice(|va| va));
    let levels = performance.audio_voice_updates.then(volume::install);
    for (name, result) in [
        ("WAV transfer", pcm),
        ("voice snapshot", voice),
        ("sound volume", levels),
    ] {
        match result {
            None => log::info!("[AUDIO] {name} optimization disabled by config"),
            Some(Ok(())) => log::info!("[AUDIO] {name} optimization active"),
            Some(Err(error)) => log::warn!("[AUDIO] {name} optimization unavailable ({error:#})"),
        }
    }
}

// Keep the first native byte of every span, including after mmioAdvance.
// Replace only the index increment with a CALL and jump to the native test.
fn step_code(site: usize) -> [u8; 15] {
    let mut code = [0x90; 15];
    code[0] = 0xe8;
    let delta = (&raw const psycho_wav_span as usize).wrapping_sub(site + 5);
    code[1..5].copy_from_slice(&delta.to_le_bytes());
    code[5..7].copy_from_slice(&[0xeb, 8]);
    code
}

fn install_pcm(site: usize, code: &'static [u8; 15]) -> Result<()> {
    const LOOP: &[u8; 45] = &[
        0x8b, 0x45, 0xe8, 0x89, 0x85, 0x0c, 0xff, 0xff, 0xff, 0xeb, 0x0f, 0x8b, 0x8d, 0x0c, 0xff,
        0xff, 0xff, 0x83, 0xc1, 0x01, 0x89, 0x8d, 0x0c, 0xff, 0xff, 0xff, 0x8b, 0x95, 0x0c, 0xff,
        0xff, 0xff, 0x3b, 0x55, 0xcc, 0x73, 0x62, 0x8b, 0x45, 0x94, 0x3b, 0x45, 0x98, 0x75, 0x35,
    ];
    const BYTE: &[u8; 37] = &[
        0x8b, 0x8d, 0x18, 0xfe, 0xff, 0xff, 0x8b, 0x91, 0xc8, 0x01, 0x00, 0x00, 0x8b, 0x85, 0x0c,
        0xff, 0xff, 0xff, 0x8b, 0x4d, 0x94, 0x8a, 0x09, 0x88, 0x0c, 0x02, 0x8b, 0x55, 0x94, 0x83,
        0xc2, 0x01, 0x89, 0x55, 0x94, 0xeb, 0x84,
    ];
    CodeSignature::new("WAV index", site - 11, &LOOP[..11]).verify()?;
    CodeSignature::new("WAV read bounds", site + 15, &LOOP[26..]).verify()?;
    CodeSignature::new("WAV transfer", site + 0x57, BYTE).verify()?;
    OwnedCodePatch::new("WAV increment", site, &LOOP[11..26], code).apply()?;
    Ok(())
}

// Private x86 fragment entered at the back edge with the original EBP.
// Open has already copied a byte and advanced pchNext. Its newly allocated
// PCM block and WinMM's input buffer are disjoint. Only consume the smaller
// of the remaining chunk and the readable span. Never advance the MMIO handle.
// The following native MOV/CMP overwrites EDX and flags. EAX/ECX are dead.
// Preserve ESI/EDI and rely on the Win32 ABI's clear direction flag.
unsafe extern "C" {
    static psycho_wav_span: u8;
}
global_asm!(
    ".text",
    ".p2align 4",
    ".globl {entry}",
    "{entry}:",
    "mov eax, [ebp-0xf4]",
    "inc eax",
    "mov edx, [ebp-0x34]",
    "sub edx, eax",
    "jbe 2f",
    "mov ecx, [ebp-0x68]",
    "sub ecx, [ebp-0x6c]",
    "jbe 2f",
    "cmp ecx, edx",
    "cmova ecx, edx",
    "push esi",
    "push edi",
    "mov esi, [ebp-0x6c]",
    "mov edi, [ebp-0x1e8]",
    "mov edi, [edi+0x1c8]",
    "add edi, eax",
    "add eax, ecx",
    "rep movsb",
    "mov [ebp-0x6c], esi",
    "pop edi",
    "pop esi",
    "2:",
    "mov [ebp-0xf4], eax",
    "ret",
    entry = sym psycho_wav_span,
);

const ORIGINAL: &[u8; 128] = include_bytes!("snapshot.bin");

// SetVoiceState builds a temporary BSSoundInfo at EBP-958, assigns it to
// EBP-704 and destroys the temporary. Its inline debug strings are empty.
// Retarget the native constructor's LEA and six scalar stores to the final
// object. Keep the two virtual getters and the x87 conversions. No temporary
// lifetime starts, so the enclosing unwind state stays 3 through the jump.
const fn direct_snapshot() -> [u8; 128] {
    let mut code = *ORIGINAL;
    let mut i = 0;
    let stores = [
        (0x715, 0x18),
        (0x726, 0),
        (0x72e, 4),
        (0x73a, 8),
        (0x746, 0xc),
        (0x752, 0x10),
        (0x75e, 0x14),
    ];
    while i < stores.len() {
        let (instruction, field) = stores[i];
        let dst = instruction - 0x715 + 2;
        let bytes = (field - 0x704i32).to_le_bytes();
        code[dst] = bytes[0];
        code[dst + 1] = bytes[1];
        code[dst + 2] = bytes[2];
        code[dst + 3] = bytes[3];
        i += 1;
    }
    let jump = 0x764 - 0x715;
    code[jump] = 0xeb;
    code[jump + 1] = (code.len() - jump - 2) as u8;
    code
}

fn install_voice(address: impl Fn(usize) -> usize) -> Result<()> {
    const DIRECT: [u8; 128] = direct_snapshot();
    // Verify the frame owners and all omitted assignment/destruction bodies.
    // Check the retained debug constructor through inline string setup,
    // stopping before its first absolute (relocated) position load.
    let guards: &[(usize, &'static [u8])] = &[
        (
            0xada643,
            &[
                0xc7, 0x45, 0xfc, 0x00, 0x00, 0x00, 0x00, 0x8d, 0x8d, 0xfc, 0xf8, 0xff, 0xff, 0xe8,
                0x9b, 0xe3, 0x00, 0x00, 0xc6, 0x45, 0xfc, 0x01, 0x8d, 0x8d, 0xac, 0xfd, 0xff, 0xff,
                0xe8, 0x0c, 0xe1, 0x00, 0x00, 0xc6, 0x45, 0xfc, 0x02, 0x8d, 0x8d, 0x5c, 0xfb, 0xff,
                0xff, 0xe8, 0xfd, 0xe0, 0x00, 0x00, 0xc6, 0x45, 0xfc, 0x03,
            ],
        ),
        (
            0xada6cb,
            &[
                0x8b, 0x45, 0x0c, 0x8b, 0x48, 0x14, 0x89, 0x8d, 0x7c, 0xf6, 0xff, 0xff, 0x8b, 0x55,
                0x0c, 0x8b, 0x42, 0x08, 0x89, 0x85, 0x78, 0xf6, 0xff, 0xff, 0x8b, 0x4d, 0x0c, 0x8b,
                0x51, 0x04, 0x89, 0x95, 0x74, 0xf6, 0xff, 0xff, 0x8b, 0x45, 0x0c, 0x8b, 0x10, 0x8b,
                0x4d, 0x0c, 0x8b, 0x42, 0x10, 0xff, 0xd0, 0xd9, 0x9d, 0x6c, 0xf6, 0xff, 0xff, 0x8b,
                0x4d, 0x0c, 0x8b, 0x11, 0x8b, 0x4d, 0x0c, 0x8b, 0x42, 0x04, 0xff, 0xd0, 0x88, 0x85,
                0x73, 0xf6, 0xff, 0xff,
            ],
        ),
        (0xae7920, include_bytes!("assignment.bin")),
        (0xae8770, include_bytes!("debug_init.bin")),
        (0xae8830, include_bytes!("debug_ops.bin")),
        (0xae8af0, include_bytes!("destroy.bin")),
    ];
    for &(va, bytes) in guards {
        CodeSignature::new("Audio snapshot owner", address(va), bytes).verify()?;
    }
    OwnedCodePatch::new("Audio snapshot", address(SNAPSHOT), ORIGINAL, &DIRECT).apply()?;
    Ok(())
}

/// Whether the WAV transfer call is in game code.
pub(crate) fn wav_is_live() -> bool {
    crate::mods::feature_probe::code_matches(STEP, &step_code(STEP))
}

/// Whether both voice optimizations are present in game code.
pub(crate) fn voice_is_live() -> bool {
    crate::mods::feature_probe::code_matches(SNAPSHOT, &direct_snapshot()) && volume::is_live()
}

#[cfg(test)]
mod tests;
