//! Fixed-size inverse-world copies for ShadowLightShader geometry setup.
//!
//! Both native argument lists and calls stay in place. Only the 16-DWORD
//! copy changes. No pass decisions, shared scratch, per-draw validation,
//! allocation or engine state. See docs/fnv_location_performance_static_audit.md.

use super::super::lighting_contract::branch;
use anyhow::{Result, ensure};
use core::arch::global_asm;
use libpsycho::os::windows::{
    hook::transaction::ModificationTransaction,
    patch::{CodeSignature, OwnedCodePatch},
};
use std::sync::OnceLock;

const LIGHT: usize = 0x00B7DB90;
const EYE: usize = 0x00B7DBE8;

// SUB ESP,64 / MOV EDI,ESP / MOV ECX,16 / LEA ESI,[ESP+offset] / REP MOVSD.
// The first call has already pushed three words. Both read the same local.
const ORIGINAL: [[u8; 16]; 2] = [
    [
        0x83, 0xec, 0x40, 0x8b, 0xfc, 0xb9, 16, 0, 0, 0, 0x8d, 0x74, 0x24, 0x7c, 0xf3, 0xa5,
    ],
    [
        0x83, 0xec, 0x40, 0x8b, 0xfc, 0xb9, 16, 0, 0, 0, 0x8d, 0x74, 0x24, 0x70, 0xf3, 0xa5,
    ],
];

/// Install both copies at the quiescent core barrier. The bridge and patch
/// storage remain resident. Preflight both sites before acquiring either one.
/// The transaction rolls back only owned writes on failure.
pub(super) fn install() -> Result<()> {
    ensure!(
        crate::entry::has_pre_crt_startup_boundary() && !crate::entry::is_initialized(),
        "Lighting matrix installation requires the pre-CRT barrier"
    );
    static CODE: OnceLock<[[u8; 16]; 2]> = OnceLock::new();
    static PATCHES: OnceLock<[OwnedCodePatch; 2]> = OnceLock::new();
    let sites = [LIGHT, EYE];
    let code = CODE.get_or_init(|| replacements(sites));
    let patches = PATCHES.get_or_init(|| descriptors(sites, code));
    apply(patches)?;
    log::info!("[OBJECT_LIGHTING] Fixed-size light and eye matrix copies active");
    Ok(())
}

fn replacements(sites: [usize; 2]) -> [[u8; 16]; 2] {
    let mut code = ORIGINAL;
    for (bytes, site) in code.iter_mut().zip(sites) {
        // Keep SUB/MOV, move the native LEA forward, then CALL and a 2-byte NOP.
        bytes.copy_within(10..14, 5);
        bytes[9..14].copy_from_slice(&branch(
            0xe8,
            site + 9,
            &raw const psycho_copy_lighting_matrix as usize,
        ));
        bytes[14..].copy_from_slice(&[0x66, 0x90]);
    }
    code
}

fn descriptors(sites: [usize; 2], code: &'static [[u8; 16]; 2]) -> [OwnedCodePatch; 2] {
    std::array::from_fn(|i| {
        OwnedCodePatch::new("Object lighting matrix", sites[i], &ORIGINAL[i], &code[i])
    })
}

fn apply(patches: &'static [OwnedCodePatch; 2]) -> Result<()> {
    // Guard the consuming argument setup and CALLs as well as both copies.
    let consumers: [&[u8]; 2] = [
        &[
            0x8b, 0x74, 0x24, 0x5c, 0x8b, 0x7c, 0x24, 0x64, 0x56, 0x57, 0x8b, 0xcd, 0xe8, 0xdf,
            0xae, 0xff, 0xff,
        ],
        &[
            0x8b, 0x7c, 0x24, 0x60, 0x8d, 0x43, 0x68, 0x50, 0x57, 0x8b, 0xcd, 0xe8, 0xe8, 0xb2,
            0xff, 0xff,
        ],
    ];
    for (patch, consumer) in patches.iter().zip(consumers) {
        patch.verify()?;
        CodeSignature::new("Lighting matrix consumer", patch.address() + 16, consumer).verify()?;
    }
    let mut transaction = ModificationTransaction::new();
    for patch in patches {
        transaction.apply_patch(patch)?;
    }
    transaction.commit();
    Ok(())
}

// Private x86 fragment, entered only by the two CALLs above. ESI and EDI
// address disjoint 64-byte stack ranges with no 16-byte alignment guarantee.
// MOVUPS copies bits without FP arithmetic. Both sites have dead
// volatile XMM state. Reproduce REP's integer results without changing flags.
// The return slot below the destination is reused by the next native PUSH.
// This is a private instruction label, not a C function. The native REP
// convention advances two registers that a Rust C function must preserve.
unsafe extern "C" {
    static psycho_copy_lighting_matrix: u8;
}
global_asm!(
    ".text",
    ".p2align 4",
    ".globl {entry}",
    "{entry}:",
    "movups xmm0, [esi]",
    "movups xmm1, [esi+16]",
    "movups xmm2, [esi+32]",
    "movups xmm3, [esi+48]",
    "movups [edi], xmm0",
    "movups [edi+16], xmm1",
    "movups [edi+32], xmm2",
    "movups [edi+48], xmm3",
    "lea esi, [esi+64]",
    "lea edi, [edi+64]",
    "mov ecx, 0",
    "ret",
    entry = sym psycho_copy_lighting_matrix,
);

/// Whether both fixed-size copy calls are in game code.
pub(super) fn is_live() -> bool {
    let code = replacements([LIGHT, EYE]);
    crate::mods::feature_probe::code_matches(LIGHT, &code[0])
        && crate::mods::feature_probe::code_matches(EYE, &code[1])
}

#[cfg(test)]
mod tests;
