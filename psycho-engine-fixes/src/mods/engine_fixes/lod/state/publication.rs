//! Bounded publication of the cell ledger's current handoff decision.
//!
//! The ledger serializes writers and invalidates cell identities before native
//! teardown or reset. Geometry reads the address, mode and permission together
//! without taking the ledger lock. Capacity failure leaves no publication.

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
    let Some(slot) = slot(cell, true) else {
        OVERFLOW.fetch_add(1, Ordering::Relaxed);
        return;
    };
    // All callers use neutral/ordinary/forced (0/1/2); other classifications
    // retain neutral native behavior rather than being interpreted as a hide.
    let mode = if mode <= FORCED { mode } else { 0 };
    let decision = u64::from(cell as u32) | (u64::from(mode) << 32) | (u64::from(allowed) << 34);
    slot.decision.store(decision, Ordering::Release);
}

/// Discard the decision before the ledger releases the cell identity.
pub(in super::super) fn invalidate(cell: usize) {
    if let Some(slot) = slot(cell, false) {
        slot.decision.store(0, Ordering::Release);
    }
}

/// Clear publications at the worldspace boundary under the ledger lock.
pub(super) fn reset() {
    if let Some(table) = TABLE.get() {
        for slot in table {
            slot.decision.store(0, Ordering::Release);
        }
    }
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
