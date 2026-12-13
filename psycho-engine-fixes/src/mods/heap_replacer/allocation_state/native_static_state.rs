//! Exact allocation state for the native GameHeap Static Heap.
//!
//! GameHeap context slots `+0x0C`, `+0x18` and `+0x30` (contexts 0, 3, 9) hold
//! the only Static Heap, constructed at `0x00866F08` by `0x00AA7400` with vtable
//! `0x010A2884`. Its backing is one CRT block from `0x00AA4290`, so Windows-heap
//! validation cannot see the allocations inside it.
//!
//! The heap is append-only. Allocation (`0x00AA7530`) stores a four-byte size
//! header at the cursor and then advances the cursor past the payload. Free
//! (`0x00AA75E0`) is empty and size (`0x00AA7780`) reads the header. The only
//! other cursor writer is the constructor; the destructor runs at teardown.
//! Every block below the cursor is therefore issued, live, and immutable, and
//! its header was stored before the cursor that publishes it. No lock is needed
//! to walk below a cursor snapshot. Cost is linear in preceding blocks within a
//! 0x183800-byte region, paid only by cold guards whose pointer falls inside it.

use super::super::game_heap::HEAP_SINGLETON;
use super::{AllocationState, AllocationTier, InvalidAllocationReason};

const STATIC_HEAP_SLOT: usize = 0x0C;
const STATIC_HEAP_VTABLE: usize = 0x010A_2884;
const CAPACITY_OFFSET: usize = 0x04;
const BASE_OFFSET: usize = 0x0C;
const CURSOR_OFFSET: usize = 0x10;
const HEADER: usize = 4;

/// Classify `address` when it lies inside the native Static Heap region.
pub(super) fn state(address: usize) -> Option<AllocationState> {
    if address == 0 {
        return None;
    }
    // SAFETY: Supported executable process-lifetime GameHeap slot. A non-null
    // owner is the constructed Static Heap only when its vtable matches.
    let heap = unsafe { word(HEAP_SINGLETON + STATIC_HEAP_SLOT) };
    if heap == 0 || unsafe { word(heap) } != STATIC_HEAP_VTABLE {
        return None;
    }
    let (capacity, base, cursor) = unsafe {
        (
            word(heap + CAPACITY_OFFSET),
            word(heap + BASE_OFFSET),
            word(heap + CURSOR_OFFSET),
        )
    };
    let end = base.checked_add(capacity)?;
    if base == 0 || address < base || address >= end {
        return None;
    }
    // SAFETY: The native allocator stores every header below the published
    // cursor before advancing it, and its committed CRT block outlives play.
    // The walk requests only header addresses below that cursor.
    Some(classify(base, end, cursor, address, |header| unsafe {
        word(header)
    }))
}

/// Walk the immutable header chain below `cursor`; `read` returns the header
/// word at each requested address in `base..cursor`.
fn classify(
    base: usize,
    end: usize,
    cursor: usize,
    address: usize,
    mut read: impl FnMut(usize) -> usize,
) -> AllocationState {
    let unknown = invalid(InvalidAllocationReason::OwnedUnknown);
    if cursor < base || cursor > end {
        return unknown;
    }
    if address >= cursor {
        return invalid(InvalidAllocationReason::Unissued);
    }
    let mut header = base;
    while header < cursor {
        let Some(payload) = header.checked_add(HEADER) else {
            return unknown;
        };
        let size = read(header);
        let Some(next) = payload.checked_add(size) else {
            return unknown;
        };
        if size % 4 != 0 || next > cursor {
            return unknown;
        }
        if address < next {
            if address != payload {
                return invalid(InvalidAllocationReason::Interior {
                    allocation_start: payload,
                    offset: address.saturating_sub(payload),
                    usable_size: size,
                });
            }
            return AllocationState::Live {
                tier: AllocationTier::VanillaStatic,
                usable_size: size,
            };
        }
        header = next;
    }
    unknown
}

fn invalid(reason: InvalidAllocationReason) -> AllocationState {
    AllocationState::InvalidOwned {
        tier: AllocationTier::VanillaStatic,
        reason,
    }
}

unsafe fn word(address: usize) -> usize {
    unsafe { std::ptr::read_unaligned(address as *const u32) as usize }
}

#[cfg(test)]
mod tests;
