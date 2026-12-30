//! Inline low-process list access and eligibility in the native SEH frame.
//! Keep the game clock, cursor, actor calls and removal list. No persistent
//! gameplay state. Elide only the checked accessors and integer division.
//! Failure rolls back only acquired writes. Successful patches last to exit.

use crate::mods::perf::native::direct_calls::{DirectCalls, Entry, continuations};
use core::arch::naked_asm;
use libpsycho::os::windows::hook::transaction::ModificationTransaction;
use libpsycho::os::windows::patch::OwnedCodePatch;
#[cfg(test)]
mod tests;
mod windows;

static CALLS: DirectCalls<1> = DirectCalls::new(windows::ENTRIES);

static LOOP: [OwnedCodePatch; 3] = windows::actor_loop(0);

continuations! {
    UPDATE_LOW = 0x96b050,
    AFTER_LOW = 0x96da4d,
}

// Keep both zero arguments, x87 state, the manager from the native frame,
// the original SEH owner, and its RET 8. The native timer still expires
// *after* the current entry. No duplicate cursor or clock.
#[unsafe(naked)]
unsafe extern "C" fn low_list() {
    naked_asm!(
        "push 0","push ecx","fldz","fstp dword ptr [esp]",
        "mov ecx,[ebp-0x20]","call dword ptr [{update}]",
        "jmp dword ptr [{after}]",update=sym UPDATE_LOW,after=sym AFTER_LOW,
    )
}

fn apply(
    delta: usize,
    calls: &'static DirectCalls<1>,
    body: &'static [OwnedCodePatch; 3],
) -> anyhow::Result<ModificationTransaction> {
    for patch in body {
        patch.verify()?;
    }
    let mut tx = ModificationTransaction::new();
    calls.apply(delta, windows::CONTRACTS, &mut tx)?;
    for patch in body {
        tx.apply_patch(patch)?;
    }
    Ok(tx)
}

/// Redirect the manager and specialize its loop as one startup transaction.
pub(in crate::mods::perf) fn install() -> anyhow::Result<()> {
    apply(0, &CALLS, &LOOP)?.commit();
    Ok(())
}

/// Require both the caller and all three native loop windows.
pub(in crate::mods::perf) fn is_live() -> bool {
    CALLS.live() && LOOP.iter().all(|p| p.is_applied())
}
