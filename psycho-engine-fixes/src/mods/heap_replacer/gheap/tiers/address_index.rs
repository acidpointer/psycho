//! Lock-free page ownership index for published medium extents. Writers hold
//! the encoded shard lock, roll back partial publication, and unmap on retirement.
//! Block consumers revalidate the extent under that same shard lock.

use std::sync::atomic::{AtomicU16, Ordering};

use libc::c_void;

pub(super) const SHARD_COUNT: usize = 4;
pub(super) const MAX_EXTENTS_PER_SHARD: usize = 256;
pub(super) const MAX_EXTENTS: usize = SHARD_COUNT * MAX_EXTENTS_PER_SHARD;
const EXTENT_ADDRESS_SHIFT: usize = 16;
const EXTENT_ADDRESS_SLOTS: usize = 1 << (32 - EXTENT_ADDRESS_SHIFT);
pub(super) const NO_EXTENT: u16 = u16::MAX;
const _: () = assert!(MAX_EXTENTS < NO_EXTENT as usize);

static ADDRESS_TO_EXTENT: [AtomicU16; EXTENT_ADDRESS_SLOTS] =
    [const { AtomicU16::new(NO_EXTENT) }; EXTENT_ADDRESS_SLOTS];

fn encode_owner(shard: usize, slot: u16) -> u16 {
    (shard * MAX_EXTENTS_PER_SHARD + slot as usize) as u16
}

fn decode_owner(encoded: u16) -> Option<(usize, u16)> {
    if encoded == NO_EXTENT {
        return None;
    }
    let encoded = encoded as usize;
    let shard = encoded / MAX_EXTENTS_PER_SHARD;
    let slot = (encoded % MAX_EXTENTS_PER_SHARD) as u16;
    (shard < SHARD_COUNT).then_some((shard, slot))
}

/// Return whether a range overlaps a published medium extent.
///
/// The pool's cold reservation path uses this to skip exact high-address
/// candidates already occupied by this tier. Publication is lock-free, so it
/// cannot create a pool/block lock cycle; a concurrent not-yet-published
/// extent is still rejected atomically by `VirtualAlloc`.
pub(super) fn range_overlaps_extent(base: usize, size: usize) -> bool {
    if size == 0 {
        return false;
    }
    let start = base >> EXTENT_ADDRESS_SHIFT;
    if start >= EXTENT_ADDRESS_SLOTS {
        return false;
    }
    let end = base.saturating_add(size - 1) >> EXTENT_ADDRESS_SHIFT;
    (start..=end.min(EXTENT_ADDRESS_SLOTS - 1))
        .any(|page| ADDRESS_TO_EXTENT[page].load(Ordering::Acquire) != NO_EXTENT)
}

/// Find a candidate owner. The caller revalidates it under the shard lock.
pub(super) fn owner_for_address(ptr: *const c_void) -> Option<(usize, u16)> {
    if ptr.is_null() {
        return None;
    }
    let page = (ptr as usize) >> EXTENT_ADDRESS_SHIFT;
    let encoded = ADDRESS_TO_EXTENT.get(page)?.load(Ordering::Acquire);
    decode_owner(encoded)
}

/// Publish an initialized extent while holding its shard lock.
pub(super) fn map_extent_address(shard: usize, slot: u16, base: *mut u8, size: usize) -> bool {
    let start = (base as usize) >> EXTENT_ADDRESS_SHIFT;
    let end = (base as usize).saturating_add(size - 1) >> EXTENT_ADDRESS_SHIFT;
    if end >= EXTENT_ADDRESS_SLOTS {
        return false;
    }
    let encoded = encode_owner(shard, slot);
    let mut claimed_end = start;
    for page in start..=end {
        if ADDRESS_TO_EXTENT[page]
            .compare_exchange(NO_EXTENT, encoded, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            for claimed in start..claimed_end {
                let _ = ADDRESS_TO_EXTENT[claimed].compare_exchange(
                    encoded,
                    NO_EXTENT,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
            return false;
        }
        claimed_end = page + 1;
    }
    true
}

/// Clear entries that still belong to the retiring extent's shard and slot.
pub(super) fn unmap_extent_address(shard: usize, slot: u16, base: *mut u8, size: usize) {
    let encoded = encode_owner(shard, slot);
    let start = (base as usize) >> EXTENT_ADDRESS_SHIFT;
    let end = (base as usize).saturating_add(size - 1) >> EXTENT_ADDRESS_SHIFT;
    for page in start..=end.min(EXTENT_ADDRESS_SLOTS - 1) {
        let _ = ADDRESS_TO_EXTENT[page].compare_exchange(
            encoded,
            NO_EXTENT,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }
}
