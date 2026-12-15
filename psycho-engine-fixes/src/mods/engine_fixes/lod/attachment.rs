//! Observe AddReference's existing-model path without changing scene ownership.
//!
//! This branch skips TES::AttachModel. Remember the selected parent before
//! dispatch and confirm the live child's parent after synchronous work or
//! during the native deferred drain. No native pointer is retained for reads.
//! Unknown providers keep the original counter gate. All sites roll back
//! independently of the existing handoff transaction.

use super::{
    native::{Site, word},
    state,
};
use libpsycho::{ffi::fnptr::FnPtr, os::windows::hook::transaction::ModificationTransaction};

type GetChild = unsafe extern "thiscall" fn(usize) -> usize;

// Exact call instructions are replayed in the bridges. Never bypass an
// unknown parent-selection, child-lookup or unlock provider.
static SELECT: Site = Site::new(
    "lod_existing_child",
    0x5493AF,
    &[0xE8, 0xEC, 0xE6, 0x37, 0],
    false,
);
static RESULT: Site = Site::new(
    "lod_existing_result",
    0x5493E3,
    &[0xE8, 0xE8, 0x68, 0xEF, 0xFF],
    false,
);
static DRAIN: Site = Site::new(
    "lod_queued_parent",
    0x549787,
    &[0xE8, 0x54, 0x83, 0xFF, 0xFF],
    false,
);

// Extend only the two ordinary start conditions. A zero-ready cell needs
// positive demand to enter the normal gate. Leave completion unchanged.
static ATTACH_START: Site = Site::new(
    "lod_attach_ready_zero",
    0x549537,
    &[0x7E, 0x2F, 0x8B, 0x8D, 4, 0xFF, 0xFF, 0xFF],
    false,
);
static UPDATE_START: Site = Site::new(
    "lod_update_ready_zero",
    0x5519B5,
    &[0x7E, 0x2F, 0x8B, 0x8D, 0xF8, 0xFE, 0xFF, 0xFF],
    false,
);

/// Only the exact native predicate can be supplemented by direct evidence.
/// Check before the ordinary inline detour takes ownership of its entry.
pub(super) fn native_gate() -> bool {
    unsafe {
        super::super::patching::verify_bytes(
            0x5495A0,
            &[
                0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0xFC, 0x0F, 0xBF, 0x88, 0xA8,
                0, 0, 0, 0x8B, 0x55, 0xFC, 0x0F, 0xBF, 0x82, 0xAA, 0, 0, 0, 0x33, 0xD2, 0x3B, 0xC8,
                0x0F, 0x9E, 0xC2, 0x8A, 0xC2, 0x8B, 0xE5, 0x5D, 0xC3,
            ],
        )
        .is_ok()
    }
}

/// Install after the normal handoff gate at the quiescent startup barrier.
pub(super) fn install() -> anyhow::Result<()> {
    // Verify both AddReference's return address and the frame slots consumed
    // below, including the two exact calls into the ordinary gate.
    for (address, bytes) in [
        (0x5484BF, &[0xE8, 0xBC, 3, 0, 0][..]),
        (0x5488A8, &[0x89, 0x8D, 4, 0xFF, 0xFF, 0xFF][..]),
        (
            0x5493BB,
            &[
                0x8B, 0x55, 0xEC, 0x52, 0x8B, 0x45, 8, 0x50, 0x8B, 0x8D, 4, 0xFF, 0xFF, 0xFF, 0xE8,
                0xE2, 2, 0, 0,
            ][..],
        ),
        (
            0x5493D0,
            &[
                0x8B, 0x4D, 0xEC, 0x51, 0x8B, 0x55, 8, 0x52, 0xE8, 0xF3, 0x17, 0, 0, 0x83, 0xC4, 8,
                0x8B, 0x4D, 8,
            ][..],
        ),
        (
            0x5496D8,
            &[
                0x8B, 0x4D, 8, 0xE8, 0xF0, 0x65, 0xEF, 0xFF, 0x89, 0x45, 0xFC, 0x83, 0x7D, 0xC, 0,
            ][..],
        ),
        (
            0x5496B0,
            &[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0xC, 0x89, 0x4D, 0xF8][..],
        ),
        (0x549784, &[0x8B, 0x4D, 0xF8][..]),
        (0x54AEC2, &[0x8D, 0x4D, 0xE0, 0xE8, 0x86, 0xE5, 0, 0][..]),
        (0x54AEFF, &[0xE8, 0xAC, 0xE7, 0xFF, 0xFF][..]),
        (
            0x549528,
            &[
                0x8B, 0x85, 4, 0xFF, 0xFF, 0xFF, 0x0F, 0xBF, 0x88, 0xAA, 0, 0, 0, 0x85, 0xC9, 0x7E,
                0x2F, 0x8B, 0x8D, 4, 0xFF, 0xFF, 0xFF, 0xE8, 0x5C, 0, 0, 0,
            ][..],
        ),
        (
            0x5519A6,
            &[
                0x8B, 0x95, 0xF8, 0xFE, 0xFF, 0xFF, 0x0F, 0xBF, 0x82, 0xAA, 0, 0, 0, 0x85, 0xC0,
                0x7E, 0x2F, 0x8B, 0x8D, 0xF8, 0xFE, 0xFF, 0xFF, 0xE8, 0xDE, 0x7B, 0xFF, 0xFF,
            ][..],
        ),
    ] {
        unsafe { super::super::patching::verify_bytes(address, bytes)? };
    }
    let mut tx = ModificationTransaction::new();
    SELECT.install(&mut tx, select as *const () as usize)?;
    RESULT.install(&mut tx, result as *const () as usize)?;
    DRAIN.install(&mut tx, drain as *const () as usize)?;
    ATTACH_START.install(&mut tx, attach_start as *const () as usize)?;
    UPDATE_START.install(&mut tx, update_start as *const () as usize)?;
    tx.commit();
    Ok(())
}

// Enter with the flags from TEST ready,ready and the native cell in
// EAX (attachment) or EDX (update). Preserve the original skip targets.
#[unsafe(naked)]
unsafe extern "C" fn attach_start() {
    core::arch::naked_asm!(
        "jg 2f",
        "jl 3f",
        "cmp word ptr [eax + 0xA8], 0",
        "jle 3f",
        "2:",
        "mov ecx, [ebp - 0xFC]",
        "push 0x54953F",
        "ret",
        "3:",
        "push 0x549568",
        "ret"
    );
}

#[unsafe(naked)]
unsafe extern "C" fn update_start() {
    core::arch::naked_asm!(
        "jg 2f",
        "jl 3f",
        "cmp word ptr [edx + 0xA8], 0",
        "jle 3f",
        "2:",
        "mov ecx, [ebp - 0x108]",
        "push 0x5519BD",
        "ret",
        "3:",
        "push 0x5519E6",
        "ret"
    );
}

// Preserve the native stack, registers and flags at the displaced call.
// Only the existing-child return from AddReference participates. Queued
// model loads already pass through the regular credit observer.
#[unsafe(naked)]
unsafe extern "C" fn select() {
    core::arch::naked_asm!(
        "pushfd", "cmp dword ptr [ebp + 4], 0x5484C4", "jne 2f",
        "pushad", "mov ecx, ebp", "call {}", "popad",
        "2:", "popfd", "push 0x5493B4", "push 0x8C7AA0", "ret", sym remember);
}

unsafe extern "fastcall" fn remember(frame: usize) {
    // AttachReference3D owns a non-null reference and its selected parent.
    // Use the native getter, which honors the calling thread's child override.
    unsafe {
        let reference = word(frame, 8);
        let cell = word(frame, -0xFC);
        let parent = word(frame, -0x14);
        if parent != 0 && word(reference, 0x40) == cell {
            let child = FnPtr::<GetChild>::from_address_unchecked(0x43FCD0).as_fn()(reference);
            state::expect_attachment(cell, reference, child, parent);
        }
    }
}

#[unsafe(naked)]
unsafe extern "C" fn result() {
    core::arch::naked_asm!(
        "pushfd", "cmp dword ptr [ebp + 4], 0x5484C4", "jne 2f", "popfd",
        "mov edx, ebp", "push 0x5493E8", "jmp {}",
        "2:", "popfd", "push 0x5493E8", "push 0x43FCD0", "ret", sym after_dispatch);
}

unsafe extern "fastcall" fn after_dispatch(reference: usize, frame: usize) -> usize {
    // The caller dereferences this same result immediately. A queued request
    // alone cannot pass. An already-parented child needs no further drain.
    unsafe {
        let child = FnPtr::<GetChild>::from_address_unchecked(0x43FCD0).as_fn()(reference);
        confirm(word(frame, -0xFC), reference, child, word(frame, -0x14));
        child
    }
}

#[unsafe(naked)]
unsafe extern "C" fn drain() {
    core::arch::naked_asm!(
        "pushfd", "cmp dword ptr [ebp + 0xC], 0", "je 2f",
        "cmp dword ptr [ebp + 4], 0x54AF04", "jne 3f",
        "2:", "pushad", "mov ecx, ebp", "call {}", "popad",
        "3:", "popfd", "push 0x54978C", "push 0x541AE0", "ret", sym before_unlock);
}

unsafe extern "fastcall" fn before_unlock(frame: usize) {
    // The deferred drain still holds its child smart pointer at [caller-20].
    // Compare it with the child actually used by PerformCellNodeAttach under
    // CellRefLock. A changed reference, child or null-parent detach cannot win.
    unsafe {
        let child = word(frame, -4);
        let reference = word(frame, 8);
        if word(frame, 0xC) == 0 {
            state::cancel_attachment(word(frame, -8), reference, child);
            return;
        }
        if child != 0
            && child == word(word(frame, 0), -0x20)
            && child == FnPtr::<GetChild>::from_address_unchecked(0x43FCD0).as_fn()(reference)
        {
            confirm(word(frame, -8), reference, child, word(frame, 0xC));
        }
    }
}

/// Validate only live pointers held by the dispatch or the locked drain.
pub(super) unsafe fn confirm(cell: usize, reference: usize, child: usize, parent: usize) {
    // Live reference and child from this invocation only. +18 is the native
    // NiAVObject parent getter (0x9611E0). Never chase ledger addresses.
    if child != 0
        && parent != 0
        && unsafe { word(reference, 0x40) == cell && word(child, 0x18) == parent }
    {
        state::confirm_attachment(cell, reference, child, parent);
    }
}
