//! Inline low-process list access and eligibility in the native SEH frame.
//! Keep the game clock, cursor, actor calls and removal list. No persistent
//! gameplay state. Compute a conservative recent-hour interval once per scan.
//! Failure rolls back only acquired writes. Successful patches last to exit.

use crate::mods::perf::native::direct_calls::{DirectCalls, Entry, continuations};
use core::arch::naked_asm;
use libpsycho::os::windows::hook::transaction::ModificationTransaction;
use libpsycho::os::windows::patch::OwnedCodePatch;
use std::sync::OnceLock;
use wide::u32x4;

#[cfg(test)]
mod tests;
mod windows;

static CALLS: DirectCalls<1> = DirectCalls::new(windows::ENTRIES);

type ActorLoop = [OwnedCodePatch; 4];
static LOOP: OnceLock<ActorLoop> = OnceLock::new();

continuations! {
    UPDATE_LOW = 0x96b050,
    AFTER_LOW = 0x96da4d,
}

// ECX and EDX carry raw binary32 bits. EAX is the exclusive upper bound
// for current_bits - last_bits. Zero sends every entry through native x87.
extern "fastcall" fn recent_span(current: u32, elapsed: u32) -> u32 {
    // Both signs of zero compare equal in the native FCOMP.
    if elapsed & 0x7fff_ffff != 0 {
        return 0;
    }
    let exponent = current >> 23;
    let fraction = current & 0x7f_ffff;
    match exponent {
        128..=131 => {
            // For [2,4), [4,8), [8,16), [16,32) respectively, count
            // encodings per hour. Below the previous power of two the
            // spacing halves, so that part of the hour costs twice as many.
            let hour = u32x4::new([1 << 22, 1 << 21, 1 << 20, 1 << 19]);
            let span = hour + hour.saturating_sub(u32x4::splat(fraction));
            span.to_array()[(exponent - 128) as usize]
        }
        25..=127 => {
            // Let B be the power of two at the start of this exponent.
            // For last >= B/2 and current - last <= B, the difference
            // is exact on the B/2 grid. Its smallest step is 2^-126.
            // Each bound below is exclusive in binary32 encoding space.
            const STEPS: u32 = 1 << 23;
            let half_base = STEPS + fraction + 1;
            // The previous exponent has twice the steps per hour.
            // Equality at B is recent only when B is below one hour.
            let one_base = 2 * STEPS - fraction + u32::from(exponent < 127);
            half_base.min(one_base)
        }
        // At midnight only +0 matches. All other encodings fall back.
        _ => u32::from(current == 0),
    }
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
    body: &'static ActorLoop,
) -> anyhow::Result<ModificationTransaction> {
    windows::verify_loop(delta)?;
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
    static LIST: OnceLock<[u8; 0x4d]> = OnceLock::new();
    let body = LOOP.get_or_init(|| windows::actor_loop(0, &LIST));
    apply(0, &CALLS, body)?.commit();
    Ok(())
}

/// Require the caller, deadline setup and all scan windows.
pub(in crate::mods::perf) fn is_live() -> bool {
    CALLS.live()
        && LOOP
            .get()
            .is_some_and(|body| body.iter().all(|p| p.is_applied()))
}
