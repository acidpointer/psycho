//! Native boundary of out-of-lock texture creation (FalloutNV 1.4.0.525).
//!
//! Five size-preserving patches, preflighted and applied in one transaction:
//!
//! - Three `CALL 0x00E68EF0` instructions inside the renderer source-data
//!   lock regions (`CreateSourceTexture`, the texture manager's Prepare and
//!   Precache) now call the claim-aware creators in `super`. The pixel-failure
//!   bridges begin at each return address and are untouched.
//! - `0x00E68F81` (`mov eax,[esi+0x38]; lea edi,[esi+0x18]`) asks how this
//!   thread is creating the texture. Native callers continue unchanged. An
//!   out-of-lock owner reads `+0x38` and `+0x3C` once and aborts unless both
//!   are zero, so the converter never runs out of lock. A rerun owner restores
//!   the failed fast path's fields and enters the converter at `0x00E68FD0`,
//!   exactly where the native fast-path failure branch leads.
//! - `0x00E68FD0` (`call 0x00A76640`, the converter entry) aborts an
//!   out-of-lock owner after a failed fast path. Otherwise it replays the call.
//!
//! An abort discards the unpublished object with the native deleting
//! destructor and returns NULL through Create's own register epilogue. No
//! reference or publication exists at either abort point.
//!
//! Bridges are JMP targets with the verified Create frame (`sub esp,0x28`,
//! then EBX, ESI, EBP, EDI saved), not callable functions. `pushad`/`popad`
//! protect every native register around the Rust queries; `push imm; ret`
//! resumes without clobbering a live register or the flags.

use std::{ffi::c_void, sync::LazyLock};

use anyhow::{Context, Result};
use libpsycho::{
    ffi::fnptr::FnPtr,
    os::windows::{hook::transaction::ModificationTransaction, patch::OwnedCodePatch},
};

use super::signatures;

/// `NiDX9SourceTextureData::Create(NiSourceTexture*, NiDX9Renderer*)`, cdecl.
pub(super) type CreateFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
type DeleteFn = unsafe extern "thiscall" fn(*mut c_void, u8) -> *mut c_void;
type GetRttiFn = unsafe extern "thiscall" fn(*mut c_void) -> *const c_void;

const CREATE: usize = 0x00E68EF0;
const DELETE_TEXTURE_DATA: usize = 0x00E68EA0;

/// Renderer singleton read by the Prepare and Precache lock regions.
pub(super) const RENDERER_SINGLETON: usize = 0x011F4748;
/// Source-data critical section inside the renderer.
pub(super) const SOURCE_DATA_LOCK_OFFSET: usize = 0x180;
/// Global fast-path enable byte tested by Create.
pub(super) const FAST_PATH_ENABLED: usize = 0x011F4509;
/// `NiSourceCubeMap` RTTI; Create dispatches these to the cube factory.
pub(super) const CUBE_MAP_RTTI: usize = 0x011F4454;

/// Native callers whose `CALL 0x00E68EF0` is redirected.
#[derive(Clone, Copy, Debug)]
pub(super) enum CallSite {
    /// `0x00E6DC5F`: the lock is `renderer + 0x180`, and `renderer` is the
    /// second argument.
    CreateSourceTexture,
    /// `0x00E90B68`: the lock is `[0x011F4748] + 0x180`.
    Prepare,
    /// `0x00E90CB3`: same singleton lock, separate creation path.
    Precache,
}

/// Call the native creator.
///
/// # Safety
/// Same contract as the native call site being replaced.
pub(super) unsafe fn create(texture: *mut c_void, renderer: *mut c_void) -> *mut c_void {
    let create = unsafe { FnPtr::<CreateFn>::from_address_unchecked(CREATE) };
    unsafe { create.as_fn()(texture, renderer) }
}

/// Delete an unpublished 2D texture-data object with the native destructor.
///
/// # Safety
/// `data` is the caller's constructed, unpublished object. It holds no D3D
/// texture (`+0x64`) and no palette (`+0x74`), as at both abort points.
pub(super) unsafe fn delete_texture_data(data: *mut c_void) {
    let delete = unsafe { FnPtr::<DeleteFn>::from_address_unchecked(DELETE_TEXTURE_DATA) };
    unsafe {
        delete.as_fn()(data, 1);
    }
}

/// Whether `texture`'s RTTI chain contains the cube-map class, read with
/// the native virtual `GetRTTI` and the parent link at `+0x04`, as Create
/// itself does at `0x00E68EFF`..`0x00E68F1C`.
///
/// # Safety
/// `texture` is a live NiObject.
pub(super) unsafe fn is_cube_map(texture: *mut c_void) -> bool {
    let vtable = unsafe { *texture.cast::<*const usize>() };
    let get_rtti = unsafe { FnPtr::<GetRttiFn>::from_address_unchecked(*vtable.add(2)) };
    let mut rtti = unsafe { get_rtti.as_fn()(texture) };
    while !rtti.is_null() {
        if rtti as usize == CUBE_MAP_RTTI {
            return true;
        }
        rtti = unsafe { *rtti.cast::<*const c_void>().add(1) };
    }
    false
}

static CALL_SITES: [(usize, [u8; 5], &str); 3] = [
    (
        0x00E6DC5F,
        [0xE8, 0x8C, 0xB2, 0xFF, 0xFF],
        "CreateSourceTexture creation call",
    ),
    (
        0x00E90B68,
        [0xE8, 0x83, 0x83, 0xFD, 0xFF],
        "Prepare creation call",
    ),
    (
        0x00E90CB3,
        [0xE8, 0x38, 0x82, 0xFD, 0xFF],
        "Precache creation call",
    ),
];
const MODE_SITE: (usize, &[u8], &str) = (
    0x00E68F81,
    &[0x8B, 0x46, 0x38, 0x8D, 0x7E, 0x18],
    "Create claim gate",
);
const CONVERTER_SITE: (usize, &[u8], &str) = (
    0x00E68FD0,
    &[0xE8, 0x6B, 0xD6, 0xC0, 0xFF],
    "Create converter entry",
);

fn relative(opcode: u8, site: usize, target: usize, length: usize) -> Vec<u8> {
    let mut bytes = vec![0x90; length];
    bytes[0] = opcode;
    bytes[1..5].copy_from_slice(&(target.wrapping_sub(site + 5) as u32).to_le_bytes());
    bytes
}

// Replacement bytes depend on this DLL's load address, so they are built once
// and leaked to satisfy the transaction's `'static` patch contract.
static PATCHES: LazyLock<[&'static OwnedCodePatch; 5]> = LazyLock::new(|| {
    let creators = [
        super::create_from_source_texture as *const () as usize,
        super::create_from_prepare as *const () as usize,
        super::create_from_precache as *const () as usize,
    ];
    let leak = |site: usize, original: &'static [u8], replacement: Vec<u8>, name| {
        &*Box::leak(Box::new(OwnedCodePatch::new(
            name,
            site,
            original,
            Box::leak(replacement.into_boxed_slice()),
        )))
    };
    let [first, second, third] = std::array::from_fn(|index| {
        let (site, original, name) = &CALL_SITES[index];
        leak(
            *site,
            original,
            relative(0xE8, *site, creators[index], 5),
            *name,
        )
    });
    let (mode_site, mode_original, mode_name) = MODE_SITE;
    let (converter_site, converter_original, converter_name) = CONVERTER_SITE;
    [
        // Bridges first: a call site redirected before its bridge would admit
        // an out-of-lock creation the bridge cannot yet abort.
        leak(
            mode_site,
            mode_original,
            relative(0xE9, mode_site, claim_gate_bridge as *const () as usize, 6),
            mode_name,
        ),
        leak(
            converter_site,
            converter_original,
            relative(
                0xE9,
                converter_site,
                converter_entry_bridge as *const () as usize,
                5,
            ),
            converter_name,
        ),
        first,
        second,
        third,
    ]
});

/// Verify every native contract and patch window without writing code.
pub(super) fn verify() -> Result<()> {
    for signature in signatures::ALL {
        signature.verify().with_context(|| signature.name())?;
    }
    for patch in PATCHES.iter() {
        patch.verify().with_context(|| patch.name())?;
    }
    Ok(())
}

/// Apply all five patches in dependency order; the caller owns commit.
pub(super) fn apply(transaction: &mut ModificationTransaction) -> Result<()> {
    for patch in PATCHES.iter() {
        transaction
            .apply_patch(patch)
            .with_context(|| patch.name())?;
    }
    Ok(())
}

/// Displaced bytes, then mode query: 0 native, 1 out-of-lock owner, 2 rerun.
/// Native mode resumes at `0x00E68F87` with EAX=`[esi+0x38]`, EDI=`esi+0x18`.
#[unsafe(naked)]
unsafe extern "C" fn claim_gate_bridge() {
    core::arch::naked_asm!(
        "mov eax, dword ptr [esi + 0x38]",
        "lea edi, [esi + 0x18]",
        "pushad",
        "push ebp",
        "push esi",
        "call {mode}",
        "add esp, 8",
        "cmp eax, 1",
        "je 3f",
        "cmp eax, 2",
        "je 4f",
        "popad",
        "push 0x00E68F87",
        "ret",
        // Out of lock: fast path only. Native `+0x38`/`+0x3C` checks jump to
        // the converter at 0x00E68FE9, so a non-zero value aborts instead.
        "3:",
        "popad",
        "test eax, eax",
        "jnz 5f",
        "mov ebx, dword ptr [esi + 0x3C]",
        "test ebx, ebx",
        "jnz 5f",
        "mov dword ptr [esp + 0x14], eax",
        "push 0x00E68F96",
        "ret",
        // Rerun: native `+0x38`/`+0x3C` dispatch, then skip the fast path that
        // already failed; 0x00E68FD0 is where its failure branch leads.
        "4:",
        "popad",
        "mov dword ptr [esp + 0x14], eax",
        "test eax, eax",
        "jnz 6f",
        "mov ebx, dword ptr [esi + 0x3C]",
        "test ebx, ebx",
        "jnz 6f",
        "mov ebx, dword ptr [esi + 0x34]",
        "push 0x00E68FD0",
        "ret",
        "6:",
        "push 0x00E68FE9",
        "ret",
        "5:",
        "pushad",
        "push ebp",
        "push esi",
        "call {abort}",
        "add esp, 8",
        "popad",
        "pop edi",
        "pop ebp",
        "pop esi",
        "pop ebx",
        "add esp, 0x28",
        "xor eax, eax",
        "ret",
        mode = sym super::bridge_mode,
        abort = sym super::bridge_abort_at_gate,
    );
}

/// Abort an out-of-lock owner at the converter entry; otherwise replay
/// `call 0x00A76640` (EAX is its result) and resume at `0x00E68FD5`.
#[unsafe(naked)]
unsafe extern "C" fn converter_entry_bridge() {
    core::arch::naked_asm!(
        "pushad",
        "push ebp",
        "push esi",
        "call {abort}",
        "add esp, 8",
        "test eax, eax",
        "popad",
        "jnz 2f",
        "mov eax, 0x00A76640",
        "call eax",
        "push 0x00E68FD5",
        "ret",
        "2:",
        "pop edi",
        "pop ebp",
        "pop esi",
        "pop ebx",
        "add esp, 0x28",
        "xor eax, eax",
        "ret",
        abort = sym super::bridge_abort_at_converter,
    );
}

/// Whether all three creation calls reach the out-of-lock creators.
///
/// The bridges are written in the same transaction before these calls, so
/// redirected calls imply live bridges.
pub(super) fn calls_are_live() -> bool {
    let creators = [
        super::create_from_source_texture as *const () as usize,
        super::create_from_prepare as *const () as usize,
        super::create_from_precache as *const () as usize,
    ];
    CALL_SITES
        .iter()
        .zip(creators)
        .all(|((site, _, _), creator)| crate::mods::feature_probe::calls(*site, creator))
}
