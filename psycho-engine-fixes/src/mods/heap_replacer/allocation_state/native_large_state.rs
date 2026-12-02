//! Cold, lock-held allocation snapshots for the native Default and File heaps.
//!
//! The engine retains these heap owners for the game lifetime. Their native
//! critical section serializes allocation, coalescing and page purge. Walk the
//! physical block chain from its authoritative first block: reservation membership
//! and plausible bytes before a pointer do not establish an allocation start.
//! Page queries only protect metadata reads; they never establish ownership.
//! Snapshots allocate nothing and retain the native lock through the caller's
//! field reads or mutation. Cost is linear in preceding native blocks, confined
//! to cold lifetime guards; allocation/free hot paths are unchanged.

use libc::c_void;
use libpsycho::os::windows::winapi::{
    BorrowedCriticalSection, CriticalSectionGuard, virtual_query,
};

use super::super::gheap::engine::addr::HEAP_SINGLETON;
use super::{AllocationState, AllocationTier, InvalidAllocationReason};

const HEAP_SLOTS: [usize; 2] = [0x110, 0x68];
const LOCK_OFFSET: usize = 0x20d8;
const SIZE_MASK: u32 = 0x0fff_ffff;
const FREE: u32 = 0x4000_0000;
const DECOMMITTED: u32 = 0x2000_0000;
const HEADER: usize = 8;

pub(super) struct NativeAllocation {
    pub state: AllocationState,
    _guard: CriticalSectionGuard,
}

/// Find the native owner, retaining its lock for all subsequent field access.
pub(super) fn acquire(address: usize) -> Option<NativeAllocation> {
    if address == 0 {
        return None;
    }
    for offset in HEAP_SLOTS {
        // SAFETY: Supported executable process-lifetime GameHeap slots, shared
        // with vanilla_large_heap's existing reservation accounting.
        let heap = unsafe { word(HEAP_SINGLETON + offset) };
        if let Some(snapshot) = unsafe { acquire_from_heap(heap, address) } {
            return Some(snapshot);
        }
    }
    None
}

/// The caller supplies a live, initialized native Default/File heap owner.
unsafe fn acquire_from_heap(heap: usize, address: usize) -> Option<NativeAllocation> {
    if heap == 0 {
        return None;
    }
    let section = unsafe {
        BorrowedCriticalSection::from_raw(heap.checked_add(LOCK_OFFSET)? as *mut c_void).ok()?
    };
    let guard = section.enter();
    // SAFETY: Native owner lifetime and lock protect these fields and its chain.
    let (base, capacity) = unsafe { (word(heap + 0x30), word(heap + 0x14)) };
    let end = base.checked_add(capacity)?;
    if base == 0 || address < base || address >= end {
        return None;
    }
    let state = unsafe { classify_locked(heap, base, capacity, address) };
    Some(NativeAllocation {
        state,
        _guard: guard,
    })
}

fn invalid(reason: InvalidAllocationReason) -> AllocationState {
    AllocationState::InvalidOwned {
        tier: AllocationTier::VanillaLarge,
        reason,
    }
}

unsafe fn classify_locked(
    heap: usize,
    base: usize,
    capacity: usize,
    address: usize,
) -> AllocationState {
    let unknown = invalid(InvalidAllocationReason::OwnedUnknown);
    let (bump, count, first, last) = unsafe {
        (
            word(heap + 0x24),
            word(heap + 0x34),
            word(heap + 0x38),
            word(heap + 0x3c),
        )
    };
    if bump > capacity || count > bump / (HEADER + 8) {
        return unknown;
    }
    if address >= base + bump {
        return invalid(InvalidAllocationReason::Unissued);
    }
    if count == 0 || first != base {
        return unknown;
    }
    let mut cursor = first;
    let mut previous = 0;
    let mut readable_end = 0;
    for index in 0..count {
        if cursor > base + bump - HEADER || !readable(cursor, HEADER, &mut readable_end) {
            return unknown;
        }
        let (back, flags) = unsafe { (word(cursor), word(cursor + 4) as u32) };
        let size = (flags & SIZE_MASK) as usize;
        let payload = cursor + HEADER;
        let Some(next) = payload.checked_add(size) else {
            return unknown;
        };
        if back != previous || size < 8 || size % 4 != 0 || next > base + bump {
            return unknown;
        }
        if (index + 1 == count) != (cursor == last) || (cursor == last && next != base + bump) {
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
            if flags & FREE != 0 {
                return invalid(InvalidAllocationReason::Free { usable_size: size });
            }
            if flags & DECOMMITTED != 0 || !readable(payload, size, &mut readable_end) {
                return invalid(InvalidAllocationReason::Uncommitted);
            }
            return AllocationState::Live {
                tier: AllocationTier::VanillaLarge,
                usable_size: size,
            };
        }
        previous = cursor;
        cursor = next;
    }
    unknown
}

// Cache only the ascending readable region within one native lock snapshot.
// Corrupt size words must not make a chain walk read a purged free-block page.
fn readable(start: usize, size: usize, cached_end: &mut usize) -> bool {
    let Some(end) = start.checked_add(size) else {
        return false;
    };
    let mut cursor = start;
    while end > *cached_end {
        cursor = cursor.max(*cached_end);
        let Ok(region) = virtual_query(cursor as *mut c_void) else {
            return false;
        };
        if !region.is_committed() || !region.is_accessible() {
            return false;
        }
        let Some(region_end) = (region.base_address as usize).checked_add(region.region_size)
        else {
            return false;
        };
        if region_end <= cursor {
            return false;
        }
        *cached_end = region_end;
    }
    true
}

unsafe fn word(address: usize) -> usize {
    unsafe { std::ptr::read_unaligned(address as *const u32) as usize }
}

#[cfg(test)]
mod tests;
