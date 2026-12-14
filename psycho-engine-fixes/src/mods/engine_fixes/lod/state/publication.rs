//! Bounded publication of the cell ledger's current handoff decision.
//!
//! The ledger serializes writers and invalidates cell identities before native
//! teardown. Geometry reads the address, mode and permission together
//! without taking the ledger lock. Capacity failure leaves no publication.
//! Native selection reads a decision only when the manager refreshes. A write
//! that starts or ends an ordinary veto therefore requests that refresh.
//! Rewrites that leave the veto unchanged request nothing.

use std::sync::{
    OnceLock,
    atomic::{AtomicU64, Ordering},
};

const CAPACITY: usize = 4096;
const PROBES: usize = 32;
pub(in super::super) const ORDINARY: u32 = 1;
pub(in super::super) const FORCED: u32 = 2;
struct Slot {
    decision: AtomicU64,
}
impl Slot {
    fn new() -> Self {
        Self {
            decision: AtomicU64::new(0),
        }
    }
}
static TABLE: OnceLock<Box<[Slot]>> = OnceLock::new();
static OVERFLOW: AtomicU64 = AtomicU64::new(0);

/// Allocate the table at the existing handoff hooks' installation boundary.
pub(in super::super) fn initialize() {
    TABLE.get_or_init(|| (0..CAPACITY).map(|_| Slot::new()).collect());
}

/// Count publications rejected by the bounded table.
pub(in super::super) fn overflow_count() -> u64 {
    OVERFLOW.load(Ordering::Relaxed)
}

fn slot(cell: usize, create: bool) -> Option<&'static Slot> {
    if cell == 0 {
        return None;
    }
    let table = TABLE.get()?;
    let start = (cell >> 4).wrapping_mul(0x9E3779B1) & (CAPACITY - 1);
    let mut empty = None;
    for offset in 0..PROBES {
        let slot = &table[(start + offset) & (CAPACITY - 1)];
        let key = slot.decision.load(Ordering::Acquire) as u32 as usize;
        if key == cell {
            return Some(slot);
        }
        if key == 0 {
            empty.get_or_insert(slot);
        }
    }
    if create { empty } else { None }
}

/// Publish under the ledger lock. No engine pointers are retained or followed.
pub(in super::super) fn publish(cell: usize, mode: u32, allowed: bool) {
    // Neutral cells use native selection. Holding their slots across detach
    // can exhaust an entire probe window before a live fade can publish.
    if mode == 0 {
        invalidate(cell);
        return;
    }
    let Some(slot) = slot(cell, true) else {
        OVERFLOW.fetch_add(1, Ordering::Relaxed);
        return;
    };
    // All callers use neutral/ordinary/forced (0/1/2); other classifications
    // retain neutral native behavior rather than being interpreted as a hide.
    let mode = if mode <= FORCED { mode } else { 0 };
    let decision = u64::from(cell as u32) | (u64::from(mode) << 32) | (u64::from(allowed) << 34);
    let previous = slot.decision.swap(decision, Ordering::AcqRel);
    // A reused empty slot holds 0 or a cleared word, neither of which vetoes.
    if vetoes(previous) != vetoes(decision) {
        super::super::refresh::request();
    }
}

/// Discard the decision before the ledger releases the cell identity.
pub(in super::super) fn invalidate(cell: usize) {
    if let Some(slot) = slot(cell, false)
        && vetoes(slot.decision.swap(0, Ordering::AcqRel))
    {
        super::super::refresh::request();
    }
}

/// Whether this decision makes selection keep LOD that native policy would hide.
fn vetoes(decision: u64) -> bool {
    decision as u32 != 0 && ((decision >> 32) & 3) as u32 == ORDINARY && decision & (1 << 34) == 0
}

/// Read one coherent lifecycle mode and retirement decision without locking.
pub(in super::super) fn snapshot(cell: usize) -> Option<(u32, bool)> {
    if cell == 0 {
        return None;
    }
    let table = TABLE.get()?;
    let start = (cell >> 4).wrapping_mul(0x9E3779B1) & (CAPACITY - 1);
    for offset in 0..PROBES {
        let decision = table[(start + offset) & (CAPACITY - 1)]
            .decision
            .load(Ordering::Acquire);
        if decision as u32 as usize == cell {
            // Use the same load for identity and verdict. A second load after
            // finding the slot could instead observe invalidation/address reuse.
            return Some((((decision >> 32) as u32) & 3, decision & (1 << 34) != 0));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mods::engine_fixes::lod::refresh::{take_for_test, test_lock};

    #[test]
    fn active_fade_recovers_after_a_full_probe_window_reopens() {
        use crate::mods::engine_fixes::lod::state;
        let _guard = test_lock();
        initialize();
        let stride = CAPACITY << 4;
        let mut words = [0u16; 0xAC / 2];
        words[0xAA / 2] = 1;
        let cell = words.as_mut_ptr() as usize;
        let owner = cell as *mut libc::c_void;
        let neighbor = |i: usize| cell.wrapping_add(i * stride);
        for i in 1..=PROBES {
            publish(neighbor(i), ORDINARY, false);
        }
        state::reconcile(cell, &[], 0);
        state::set_mode(cell, ORDINARY);
        // A fade that has already started skips the start splice on retry.
        // Its last enrollment can leave during the fade, yielding zero total.
        state::ready_gate(owner, 0, 1, true);
        assert_eq!(snapshot(cell), None);
        invalidate(neighbor(1));
        assert!(!state::ready_gate(owner, 0, 1, false));
        assert_eq!(snapshot(cell), None);
        assert!(state::ready_gate(owner, 0, 1, true));
        let verdict = snapshot(cell);
        state::discard_cell(cell);
        for i in 2..=PROBES {
            invalidate(neighbor(i));
        }
        take_for_test();
        assert_eq!(verdict, Some((ORDINARY, true)));
    }

    #[test]
    fn neutral_cells_cannot_crowd_out_an_ordinary_completion() {
        let _guard = test_lock();
        initialize();
        // Exercise one full probe window with different cell keys. Detached
        // cells have returned to native selection and need no verdict.
        let stride = CAPACITY << 4;
        for i in 1..=PROBES {
            publish(i * stride, ORDINARY, true);
            publish(i * stride, 0, true);
        }
        let active = (PROBES + 1) * stride;
        publish(active, ORDINARY, true);
        let verdict = snapshot(active);
        for i in 1..=PROBES + 1 {
            invalidate(i * stride);
        }
        assert_eq!(verdict, Some((ORDINARY, true)));
    }

    #[test]
    fn only_ordinary_veto_transitions_request_a_manager_refresh() {
        let _guard = test_lock();
        initialize();
        let cell = 0x7000;
        invalidate(cell);
        take_for_test();

        publish(cell, 0, false);
        assert!(!take_for_test(), "neutral mode cannot change selection");
        publish(cell, ORDINARY, true);
        assert!(
            !take_for_test(),
            "allowed ordinary mode cannot change selection"
        );
        publish(cell, ORDINARY, false);
        assert!(take_for_test(), "late pending membership must re-show LOD");
        publish(cell, ORDINARY, false);
        assert!(!take_for_test(), "unchanged veto requested another refresh");
        publish(cell, ORDINARY, true);
        assert!(take_for_test(), "ready membership must retire stale LOD");
        publish(cell, ORDINARY, false);
        take_for_test();
        publish(cell, FORCED, false);
        assert!(take_for_test(), "forced mode ends the ordinary veto");
        publish(cell, ORDINARY, false);
        take_for_test();
        invalidate(cell);
        assert!(take_for_test(), "teardown of a vetoed cell must refresh");
        invalidate(cell);
        assert!(!take_for_test());
        assert_eq!(snapshot(cell), None);
    }
}
