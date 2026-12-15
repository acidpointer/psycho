//! Cold allocation-state classification for standalone lifetime guards.
//!
//! Gheap exposes exact out-of-band state. The mode-3 mimalloc heap proves
//! exact committed block boundaries but not liveness, and classification runs
//! while its pages are held mapped against the engine release hook. Vanilla GameHeap small allocations
//! use SBM pools whose immutable geometry proves cell boundaries and whose
//! native lock stabilizes page commitment, counts, and free-list links.
//! Stable free-list head/backlinks identify individual free cells, but SBM has
//! no allocation bitmap. A remaining cell on a non-empty vanilla page is
//! therefore only structurally plausible; the engine guard must also validate
//! the object's fields before accepting it. Native Default/File allocations
//! use a physical block-chain snapshot under their own heap lock, and the
//! append-only Static Heap uses its immutable header chain. With the CRT
//! fallback's Windows heap, these are every native GameHeap provider.

use std::mem::size_of;
use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};

use libc::c_void;
use libpsycho::ffi::fnptr::FnPtr;

use super::{AllocatorMode, current_mode, gheap, heap_validate, mimalloc_heap};

#[cfg(test)]
pub(crate) mod native_fixture;
mod native_large_state;
pub(super) use native_large_state::install_native_checkpoints;
mod native_static_state;

const VANILLA_POOL_BY_HIGH_BYTE: usize = 0x011F_63B8;
const VANILLA_POOL_BASE_OFFSET: usize = 0x04;
const VANILLA_POOL_FREE_HEAD_OFFSET: usize = 0x08;
const VANILLA_POOL_LOCK_OFFSET: usize = 0x20;
const VANILLA_POOL_ITEM_SIZE_OFFSET: usize = 0x40;
const VANILLA_POOL_PAGE_COUNTS_OFFSET: usize = 0x48;
const VANILLA_POOL_ARENA_SIZE_OFFSET: usize = 0x50;
const VANILLA_POOL_PAGE_SIZE: usize = 0x1000;
const VANILLA_POOL_PAGE_UNCOMMITTED: u16 = u16::MAX;
const VANILLA_POOL_LOCK_ADDR: usize = gheap::engine::addr::SPIN_LOCK_ACQUIRE;
const ENGINE_WORD_SIZE: usize = 4;
const VALIDATION_LOCK_LABEL: &[u8] = b"Psycho lifetime validation\0";

type VanillaPoolLockFn = unsafe extern "thiscall" fn(*mut c_void, *const u8);

struct VanillaPoolSnapshot {
    lock: *mut u32,
}

impl VanillaPoolSnapshot {
    /// Lock the engine pool whose address came from the fixed ownership table.
    unsafe fn acquire(pool: usize) -> Option<Self> {
        let lock = pool.checked_add(VANILLA_POOL_LOCK_OFFSET)? as *mut u32;
        let acquire =
            unsafe { FnPtr::<VanillaPoolLockFn>::from_address_unchecked(VANILLA_POOL_LOCK_ADDR) }
                .as_fn();
        unsafe { acquire(lock.cast(), VALIDATION_LOCK_LABEL.as_ptr()) };
        Some(Self { lock })
    }
}

struct VanillaPoolCandidate {
    _snapshot: VanillaPoolSnapshot,
    address: usize,
    base: usize,
    free_head: usize,
    item_size: usize,
    page_counts: usize,
    arena_size: usize,
}

impl VanillaPoolCandidate {
    fn acquire(address: usize) -> Option<Self> {
        let table_entry =
            VANILLA_POOL_BY_HIGH_BYTE.checked_add((address >> 24) * ENGINE_WORD_SIZE)?;
        let pool = unsafe { read_owned_u32(table_entry) } as usize;
        if pool == 0 {
            return None;
        }
        let snapshot = unsafe { VanillaPoolSnapshot::acquire(pool)? };

        let base = unsafe { read_pool_u32(pool, VANILLA_POOL_BASE_OFFSET)? } as usize;
        let free_head = unsafe { read_pool_u32(pool, VANILLA_POOL_FREE_HEAD_OFFSET)? } as usize;
        let item_size = unsafe { read_pool_u32(pool, VANILLA_POOL_ITEM_SIZE_OFFSET)? } as usize;
        let page_counts = unsafe { read_pool_u32(pool, VANILLA_POOL_PAGE_COUNTS_OFFSET)? } as usize;
        let arena_size = unsafe { read_pool_u32(pool, VANILLA_POOL_ARENA_SIZE_OFFSET)? } as usize;
        let arena_end = base.checked_add(arena_size)?;
        if address < base || address >= arena_end {
            return None;
        }

        Some(Self {
            _snapshot: snapshot,
            address,
            base,
            free_head,
            item_size,
            page_counts,
            arena_size,
        })
    }

    fn state(&self) -> Option<AllocationState> {
        if self.item_size < ENGINE_WORD_SIZE
            || self.item_size > VANILLA_POOL_PAGE_SIZE
            || self.item_size % ENGINE_WORD_SIZE != 0
        {
            return Some(AllocationState::InvalidOwned {
                tier: AllocationTier::VanillaPool,
                reason: InvalidAllocationReason::OwnedUnknown,
            });
        }

        let arena_offset = self.address - self.base;
        let page_index = arena_offset / VANILLA_POOL_PAGE_SIZE;
        let page_offset = arena_offset % VANILLA_POOL_PAGE_SIZE;
        let cells_per_page = VANILLA_POOL_PAGE_SIZE / self.item_size;
        let cell_bytes_per_page = cells_per_page * self.item_size;
        let within_cell = page_offset % self.item_size;
        let cell_start = self.address - within_cell;

        if page_offset >= cell_bytes_per_page || within_cell != 0 {
            return Some(AllocationState::InvalidOwned {
                tier: AllocationTier::VanillaPool,
                reason: InvalidAllocationReason::Interior {
                    allocation_start: cell_start,
                    offset: within_cell,
                    usable_size: self.item_size,
                },
            });
        }

        if self.page_counts == 0 {
            return Some(AllocationState::InvalidOwned {
                tier: AllocationTier::VanillaPool,
                reason: InvalidAllocationReason::OwnedUnknown,
            });
        }
        let count_address = self
            .page_counts
            .checked_add(page_index * size_of::<u16>())?;
        let page_live = unsafe { ptr::read_unaligned(count_address as *const u16) } as usize;
        if page_live == usize::from(VANILLA_POOL_PAGE_UNCOMMITTED) {
            return Some(AllocationState::InvalidOwned {
                tier: AllocationTier::VanillaPool,
                reason: InvalidAllocationReason::Uncommitted,
            });
        }
        if page_live == 0 {
            return Some(AllocationState::InvalidOwned {
                tier: AllocationTier::VanillaPool,
                reason: InvalidAllocationReason::Free {
                    usable_size: self.item_size,
                },
            });
        }
        if page_live > cells_per_page {
            return Some(AllocationState::InvalidOwned {
                tier: AllocationTier::VanillaPool,
                reason: InvalidAllocationReason::OwnedUnknown,
            });
        }

        let previous_free = unsafe { read_owned_u32(self.address) } as usize;
        let linked_free = vanilla_free_list_contains(
            self.address,
            self.free_head,
            previous_free,
            self.base,
            self.arena_size,
            self.item_size,
            |cell| unsafe {
                vanilla_pool_cell_is_committed(
                    cell,
                    self.base,
                    self.arena_size,
                    self.item_size,
                    self.page_counts,
                )
            },
            |word| Some(unsafe { read_owned_u32(word) }),
        );
        classify_vanilla_pool_cell(
            self.address,
            self.base,
            self.arena_size,
            self.item_size,
            page_live,
            linked_free,
        )
    }

    fn read_words(
        &self,
        minimum_size: usize,
        offsets: &[usize],
        output: &mut [usize],
    ) -> Result<(), AllocationState> {
        let state = self.state().unwrap_or(AllocationState::Unowned);
        let AllocationState::Plausible { usable_size, .. } = state else {
            return Err(state);
        };
        if !valid_read_ranges(usable_size, minimum_size, offsets, output.len()) {
            return Err(state);
        }
        unsafe { read_owned_words(self.address, offsets, output) };
        Ok(())
    }
}

impl Drop for VanillaPoolSnapshot {
    fn drop(&mut self) {
        unsafe {
            let depth = ptr::read_volatile(self.lock.add(1));
            debug_assert!(depth != 0);
            if depth == 0 {
                return;
            }
            let remaining = depth - 1;
            ptr::write_volatile(self.lock.add(1), remaining);
            if remaining == 0 {
                compiler_fence(Ordering::Release);
                ptr::write_volatile(self.lock, 0);
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AllocationTier {
    GheapPool,
    GheapBlock,
    GheapVirtual,
    VanillaPool,
    VanillaLarge,
    VanillaStatic,
    WindowsHeap,
    Mimalloc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InvalidAllocationReason {
    Interior {
        allocation_start: usize,
        offset: usize,
        usable_size: usize,
    },
    Free {
        usable_size: usize,
    },
    Unissued,
    Uncommitted,
    OwnedUnknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AllocationState {
    /// Exact live allocation start proven by authoritative allocator metadata.
    Live {
        tier: AllocationTier,
        usable_size: usize,
    },
    /// Exact allocation boundary whose liveness the allocator cannot prove.
    ///
    /// Vanilla SBM pools and mimalloc pages keep no per-block allocation
    /// bitmap. A vanilla cell not identified as free by a stable free-list
    /// snapshot, or a committed mimalloc block start, still requires the
    /// engine guard to validate the object's fields.
    Plausible {
        tier: AllocationTier,
        usable_size: usize,
    },
    InvalidOwned {
        tier: AllocationTier,
        reason: InvalidAllocationReason,
    },
    Unowned,
}

/// Exact ownership state for cold engine-lifetime guards.
///
/// Unlike `msize`, this rejects interior, free, unissued, and uncommitted
/// pointers. It must not be added to allocator hot paths: pool and owned block
/// queries acquire allocator locks to read the authoritative side metadata.
fn gheap_allocation_state(ptr: *const c_void) -> AllocationState {
    if ptr.is_null() {
        return AllocationState::Unowned;
    }

    if let Some(info) = gheap::pool::ptr_info(ptr) {
        return classify_pool_info(info);
    }

    if let Some(size) = gheap::block::live_size_if_owned(ptr) {
        return match size {
            Some(usable_size) => AllocationState::Live {
                tier: AllocationTier::GheapBlock,
                usable_size,
            },
            None => AllocationState::InvalidOwned {
                tier: AllocationTier::GheapBlock,
                reason: InvalidAllocationReason::OwnedUnknown,
            },
        };
    }

    if let Some(size) = gheap::va_alloc::live_size_if_owned(ptr) {
        return match size {
            Some(usable_size) => AllocationState::Live {
                tier: AllocationTier::GheapVirtual,
                usable_size,
            },
            None => AllocationState::InvalidOwned {
                tier: AllocationTier::GheapVirtual,
                reason: InvalidAllocationReason::OwnedUnknown,
            },
        };
    }

    AllocationState::Unowned
}

fn classify_pool_info(info: gheap::pool::PoolPtrInfo) -> AllocationState {
    if info.committed && info.issued && info.offset == 0 && !info.is_free {
        return AllocationState::Live {
            tier: AllocationTier::GheapPool,
            usable_size: info.item_size as usize,
        };
    }
    let reason = if !info.committed {
        InvalidAllocationReason::Uncommitted
    } else if !info.issued {
        InvalidAllocationReason::Unissued
    } else if info.offset != 0 {
        InvalidAllocationReason::Interior {
            allocation_start: info.cell_start,
            offset: info.offset,
            usable_size: info.item_size as usize,
        }
    } else if info.is_free {
        InvalidAllocationReason::Free {
            usable_size: info.item_size as usize,
        }
    } else {
        InvalidAllocationReason::OwnedUnknown
    };
    AllocationState::InvalidOwned {
        tier: AllocationTier::GheapPool,
        reason,
    }
}

/// Classify a pointer against the mode-3 mimalloc heap.
///
/// The caller holds `mimalloc_heap::with_stable_pages` so page metadata and
/// any subsequent payload access cannot race a page release.
fn mimalloc_allocation_state(ptr: *const c_void) -> AllocationState {
    if ptr.is_null() {
        return AllocationState::Unowned;
    }
    match mimalloc_heap::block_state(ptr) {
        Some((usable_size, true)) => {
            return AllocationState::InvalidOwned {
                tier: AllocationTier::Mimalloc,
                reason: InvalidAllocationReason::Free { usable_size },
            };
        }
        Some((usable_size, false)) => {
            return AllocationState::Plausible {
                tier: AllocationTier::Mimalloc,
                usable_size,
            };
        }
        None => {}
    }
    if mimalloc_heap::owns_address(ptr) {
        return AllocationState::InvalidOwned {
            tier: AllocationTier::Mimalloc,
            reason: InvalidAllocationReason::OwnedUnknown,
        };
    }
    AllocationState::Unowned
}

/// Native GameHeap allocation dispatcher and its CRT fallback's `malloc`.
const NATIVE_PROVIDER_ENTRIES: [(usize, &[u8]); 2] = [
    (
        0x00AA_3E40,
        &[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x3C, 0x89, 0x4D, 0xD0],
    ),
    (
        0x00EC_D1C7,
        &[0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x56, 0x8B, 0x75, 0x08],
    ),
];

/// Whether classified owners cover every GameHeap allocation, so that
/// [`AllocationState::Unowned`] proves storage is not a live GameHeap object.
///
/// Modes 2 and 3 own the GameHeap and CRT entry points from the pre-CRT
/// barrier on, so their backend sees every GameHeap allocation. Native
/// modes classify all five native providers (SBM, Default, File, Static, and
/// the CRT heap behind `0x00AA4290`), but only while the native dispatcher and
/// CRT `malloc` are still the unmodified code those classifiers model. If
/// another component redirects either entry, allocations may come from an
/// unknown provider and callers need an ownership-independent check.
pub(crate) fn ownership_is_exhaustive() -> bool {
    match current_mode() {
        Some(AllocatorMode::GheapAndScrapHeap | AllocatorMode::Mimalloc) => true,
        Some(AllocatorMode::ScrapHeap | AllocatorMode::Disabled) => {
            NATIVE_PROVIDER_ENTRIES.iter().all(|(address, expected)| {
                // SAFETY: Supported executable text is mapped for the process
                // lifetime; a concurrent patch can only make this conservative.
                let actual =
                    unsafe { std::slice::from_raw_parts(*address as *const u8, expected.len()) };
                actual == *expected
            })
        }
        None => false,
    }
}

pub(crate) fn allocation_state(ptr: *const c_void) -> AllocationState {
    match current_mode() {
        Some(AllocatorMode::GheapAndScrapHeap) => gheap_allocation_state(ptr),
        Some(AllocatorMode::Mimalloc) => {
            mimalloc_heap::with_stable_pages(|| mimalloc_allocation_state(ptr))
        }
        Some(AllocatorMode::ScrapHeap | AllocatorMode::Disabled) => vanilla_allocation_state(ptr),
        None => AllocationState::Unowned,
    }
}

/// Read selected words while the same allocator proof that admits the
/// containing allocation remains valid.
///
/// Vanilla SBM classification and the read share one native pool-lock
/// snapshot, and mimalloc classification and the read share one stable-page
/// guard, preventing a completely free page from being purged between the
/// two operations. Exact gheap and Windows-heap allocations rely on the
/// calling engine guard's object-lifetime ownership after metadata validation.
pub(crate) fn read_allocation_words(
    ptr: usize,
    minimum_size: usize,
    offsets: &[usize],
    output: &mut [usize],
) -> Result<(), AllocationState> {
    match current_mode() {
        Some(AllocatorMode::GheapAndScrapHeap) => {
            let state = gheap_allocation_state(ptr as *const c_void);
            let AllocationState::Live { usable_size, .. } = state else {
                return Err(state);
            };
            if !valid_read_ranges(usable_size, minimum_size, offsets, output.len()) {
                return Err(state);
            }
            unsafe { read_owned_words(ptr, offsets, output) };
            Ok(())
        }
        Some(AllocatorMode::Mimalloc) => mimalloc_heap::with_stable_pages(|| {
            let state = mimalloc_allocation_state(ptr as *const c_void);
            let AllocationState::Plausible { usable_size, .. } = state else {
                return Err(state);
            };
            if !valid_read_ranges(usable_size, minimum_size, offsets, output.len()) {
                return Err(state);
            }
            // The stable-page guard keeps the committed block mapped.
            unsafe { read_owned_words(ptr, offsets, output) };
            Ok(())
        }),
        Some(AllocatorMode::ScrapHeap | AllocatorMode::Disabled) => {
            vanilla_allocation_words(ptr, minimum_size, offsets, output)
        }
        None => Err(AllocationState::Unowned),
    }
}

/// Run a cold mutation while the allocation proof that admitted `ptr` remains
/// valid.
///
/// Vanilla SBM and Default/File heaps keep their owner lock, and mimalloc its
/// stable-page guard, for the complete callback so a page cannot be purged
/// between validation and the mutation. Static Heap blocks are never freed. Exact gheap and Windows-heap
/// allocations rely on the caller's native lifetime ownership after metadata
/// validation.
///
/// # Safety
///
/// `ptr` must be the exact allocation start. The caller must own the native
/// object's lifetime for the complete callback and must ensure that writes made
/// by `operation` satisfy the allocation's engine layout and aliasing contract.
pub(crate) unsafe fn with_allocation_mut<R>(
    ptr: *mut c_void,
    minimum_size: usize,
    operation: impl FnOnce(*mut u8, usize, AllocationState) -> R,
) -> Result<R, AllocationState> {
    match current_mode() {
        Some(AllocatorMode::GheapAndScrapHeap) => {
            let state = gheap_allocation_state(ptr.cast_const());
            let AllocationState::Live { usable_size, .. } = state else {
                return Err(state);
            };
            if usable_size < minimum_size {
                return Err(state);
            }
            Ok(operation(ptr.cast(), usable_size, state))
        }
        Some(AllocatorMode::Mimalloc) => mimalloc_heap::with_stable_pages(|| {
            let state = mimalloc_allocation_state(ptr.cast_const());
            let AllocationState::Plausible { usable_size, .. } = state else {
                return Err(state);
            };
            if usable_size < minimum_size {
                return Err(state);
            }
            Ok(operation(ptr.cast(), usable_size, state))
        }),
        Some(AllocatorMode::ScrapHeap | AllocatorMode::Disabled) => unsafe {
            with_vanilla_allocation_mut(ptr, minimum_size, operation)
        },
        None => Err(AllocationState::Unowned),
    }
}

/// Validate and mutate a vanilla GameHeap allocation under its owning lock
/// when the pointer belongs to an SBM pool or native Default/File heap.
///
/// # Safety
///
/// `ptr` must be the exact allocation start and remain under the caller's
/// native lifetime ownership for the complete operation. The callback must
/// preserve the allocation's engine layout and aliasing contract.
unsafe fn with_vanilla_allocation_mut<R>(
    ptr: *mut c_void,
    minimum_size: usize,
    operation: impl FnOnce(*mut u8, usize, AllocationState) -> R,
) -> Result<R, AllocationState> {
    if let Some(candidate) = VanillaPoolCandidate::acquire(ptr as usize) {
        let state = candidate.state().unwrap_or(AllocationState::Unowned);
        let AllocationState::Plausible { usable_size, .. } = state else {
            return Err(state);
        };
        if usable_size < minimum_size {
            return Err(state);
        }
        // `candidate` owns the native pool snapshot until the callback returns.
        return Ok(operation(ptr.cast(), usable_size, state));
    }

    if let Some(snapshot) = native_large_state::acquire(ptr as usize) {
        let state = snapshot.state;
        let AllocationState::Live { usable_size, .. } = state else {
            return Err(state);
        };
        if usable_size < minimum_size {
            return Err(state);
        }
        return Ok(operation(ptr.cast(), usable_size, state));
    }

    // Static Heap blocks are never freed, so no lock is needed across the call.
    if let Some(state) = native_static_state::state(ptr as usize) {
        let AllocationState::Live { usable_size, .. } = state else {
            return Err(state);
        };
        if usable_size < minimum_size {
            return Err(state);
        }
        return Ok(operation(ptr.cast(), usable_size, state));
    }

    let usable_size = unsafe { heap_validate::native_mode_heap_validated_size(ptr.cast_const()) };
    if usable_size == usize::MAX {
        return Err(AllocationState::Unowned);
    }
    let state = AllocationState::Live {
        tier: AllocationTier::WindowsHeap,
        usable_size,
    };
    if usable_size < minimum_size {
        return Err(state);
    }
    Ok(operation(ptr.cast(), usable_size, state))
}

fn vanilla_allocation_state(ptr: *const c_void) -> AllocationState {
    if ptr.is_null() {
        return AllocationState::Unowned;
    }

    if let Some(state) = vanilla_pool_state(ptr) {
        return state;
    }

    if let Some(snapshot) = native_large_state::acquire(ptr as usize) {
        return snapshot.state;
    }

    if let Some(state) = native_static_state::state(ptr as usize) {
        return state;
    }

    let usable_size = unsafe { heap_validate::native_mode_heap_validated_size(ptr) };
    if usable_size != usize::MAX {
        return AllocationState::Live {
            tier: AllocationTier::WindowsHeap,
            usable_size,
        };
    }

    AllocationState::Unowned
}

fn vanilla_pool_state(ptr: *const c_void) -> Option<AllocationState> {
    let address = ptr as usize;
    VanillaPoolCandidate::acquire(address)?.state()
}

fn vanilla_allocation_words(
    ptr: usize,
    minimum_size: usize,
    offsets: &[usize],
    output: &mut [usize],
) -> Result<(), AllocationState> {
    if let Some(candidate) = VanillaPoolCandidate::acquire(ptr) {
        return candidate.read_words(minimum_size, offsets, output);
    }

    if let Some(snapshot) = native_large_state::acquire(ptr) {
        let state = snapshot.state;
        let AllocationState::Live { usable_size, .. } = state else {
            return Err(state);
        };
        if !valid_read_ranges(usable_size, minimum_size, offsets, output.len()) {
            return Err(state);
        }
        unsafe { read_owned_words(ptr, offsets, output) };
        return Ok(());
    }

    if let Some(state) = native_static_state::state(ptr) {
        let AllocationState::Live { usable_size, .. } = state else {
            return Err(state);
        };
        if !valid_read_ranges(usable_size, minimum_size, offsets, output.len()) {
            return Err(state);
        }
        unsafe { read_owned_words(ptr, offsets, output) };
        return Ok(());
    }

    let usable_size =
        unsafe { heap_validate::native_mode_heap_validated_size(ptr as *const c_void) };
    if usable_size == usize::MAX {
        return Err(AllocationState::Unowned);
    }
    let state = AllocationState::Live {
        tier: AllocationTier::WindowsHeap,
        usable_size,
    };
    if !valid_read_ranges(usable_size, minimum_size, offsets, output.len()) {
        return Err(state);
    }
    unsafe { read_owned_words(ptr, offsets, output) };
    Ok(())
}

fn valid_read_ranges(
    usable_size: usize,
    minimum_size: usize,
    offsets: &[usize],
    output_len: usize,
) -> bool {
    offsets.len() == output_len
        && usable_size >= minimum_size
        && offsets.iter().all(|offset| {
            offset
                .checked_add(ENGINE_WORD_SIZE)
                .is_some_and(|field_end| field_end <= minimum_size && field_end <= usable_size)
        })
}

/// Read fields while native lifetime or the held allocator lock keeps them
/// committed.
unsafe fn read_owned_words(base: usize, offsets: &[usize], output: &mut [usize]) {
    for (offset, slot) in offsets.iter().zip(output) {
        let address = base + offset;
        *slot = unsafe { read_owned_u32(address) as usize };
    }
}

fn classify_vanilla_pool_cell(
    address: usize,
    base: usize,
    arena_size: usize,
    item_size: usize,
    page_live: usize,
    linked_free: bool,
) -> Option<AllocationState> {
    let arena_end = base.checked_add(arena_size)?;
    if address < base || address >= arena_end || item_size == 0 {
        return None;
    }

    let page_offset = (address - base) % VANILLA_POOL_PAGE_SIZE;
    let cells_per_page = VANILLA_POOL_PAGE_SIZE / item_size;
    if cells_per_page == 0 {
        return Some(AllocationState::InvalidOwned {
            tier: AllocationTier::VanillaPool,
            reason: InvalidAllocationReason::OwnedUnknown,
        });
    }
    let within_cell = page_offset % item_size;
    let cell_start = address - within_cell;
    if page_offset >= cells_per_page * item_size || within_cell != 0 {
        return Some(AllocationState::InvalidOwned {
            tier: AllocationTier::VanillaPool,
            reason: InvalidAllocationReason::Interior {
                allocation_start: cell_start,
                offset: within_cell,
                usable_size: item_size,
            },
        });
    }
    if page_live == 0 || linked_free {
        return Some(AllocationState::InvalidOwned {
            tier: AllocationTier::VanillaPool,
            reason: InvalidAllocationReason::Free {
                usable_size: item_size,
            },
        });
    }
    if page_live > cells_per_page {
        return Some(AllocationState::InvalidOwned {
            tier: AllocationTier::VanillaPool,
            reason: InvalidAllocationReason::OwnedUnknown,
        });
    }
    Some(AllocationState::Plausible {
        tier: AllocationTier::VanillaPool,
        usable_size: item_size,
    })
}

fn vanilla_free_list_contains(
    address: usize,
    free_head: usize,
    previous_free: usize,
    base: usize,
    arena_size: usize,
    item_size: usize,
    mut is_committed_cell: impl FnMut(usize) -> bool,
    mut read_word: impl FnMut(usize) -> Option<u32>,
) -> bool {
    if previous_free == 0 {
        return free_head == address;
    }
    if !is_exact_pool_cell(previous_free, base, arena_size, item_size)
        || !is_committed_cell(previous_free)
    {
        return false;
    }
    previous_free
        .checked_add(ENGINE_WORD_SIZE)
        .and_then(&mut read_word)
        .is_some_and(|next| next as usize == address)
}

fn is_exact_pool_cell(address: usize, base: usize, arena_size: usize, item_size: usize) -> bool {
    let Some(arena_end) = base.checked_add(arena_size) else {
        return false;
    };
    if address < base || address >= arena_end || item_size == 0 {
        return false;
    }
    let page_offset = (address - base) % VANILLA_POOL_PAGE_SIZE;
    let cells_per_page = VANILLA_POOL_PAGE_SIZE / item_size;
    cells_per_page != 0 && page_offset < cells_per_page * item_size && page_offset % item_size == 0
}

/// Read pool metadata while its native lock is held.
unsafe fn read_pool_u32(pool: usize, offset: usize) -> Option<u32> {
    let address = pool.checked_add(offset)?;
    Some(unsafe { read_owned_u32(address) })
}

/// Return whether an exact pool cell belongs to a currently committed page.
///
/// The native pool lock must remain held. Purge unlinks every cell on a free
/// page, decommits the page, then publishes 0xFFFF in its count slot.
unsafe fn vanilla_pool_cell_is_committed(
    address: usize,
    base: usize,
    arena_size: usize,
    item_size: usize,
    page_counts: usize,
) -> bool {
    if page_counts == 0 || !is_exact_pool_cell(address, base, arena_size, item_size) {
        return false;
    }
    let page_index = (address - base) / VANILLA_POOL_PAGE_SIZE;
    let Some(count_address) = page_counts.checked_add(page_index * size_of::<u16>()) else {
        return false;
    };
    unsafe { ptr::read_unaligned(count_address as *const u16) != VANILLA_POOL_PAGE_UNCOMMITTED }
}

/// Read memory whose native owner or allocator metadata proves it committed.
unsafe fn read_owned_u32(address: usize) -> u32 {
    unsafe { ptr::read_unaligned(address as *const u32) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the verified supported FalloutNV.exe; executes native heap code under Wine"]
    fn native_provider_entries_match_the_supported_executable() {
        let image = native_fixture::NativeImage::load();
        for (address, expected) in NATIVE_PROVIDER_ENTRIES {
            // SAFETY: The fixture maps the relocated image until it drops.
            let actual = unsafe {
                std::slice::from_raw_parts(image.address(address).cast::<u8>(), expected.len())
            };
            assert_eq!(actual, expected, "entry 0x{address:08X}");
        }
    }

    #[test]
    fn mimalloc_classifier_distinguishes_live_freed_interior_and_foreign_memory() {
        use std::alloc::{GlobalAlloc, Layout, System};

        use super::super::game_heap::GameHeapBackend;

        mimalloc_heap::initialize();
        let ptr = unsafe { mimalloc_heap::MimallocHeap::alloc(40) };
        assert!(!ptr.is_null());
        let usable = unsafe { libmimalloc::mi_usable_size(ptr) };
        assert_eq!(
            mimalloc_heap::with_stable_pages(|| mimalloc_allocation_state(ptr)),
            AllocationState::Plausible {
                tier: AllocationTier::Mimalloc,
                usable_size: usable,
            }
        );
        let interior = unsafe { ptr.cast::<u8>().add(8) }.cast::<c_void>();
        assert_eq!(
            mimalloc_heap::with_stable_pages(|| mimalloc_allocation_state(interior)),
            AllocationState::InvalidOwned {
                tier: AllocationTier::Mimalloc,
                reason: InvalidAllocationReason::OwnedUnknown,
            }
        );

        let layout = Layout::from_size_align(40, 8).expect("valid layout");
        let foreign = unsafe { System.alloc(layout) };
        assert!(!foreign.is_null());
        assert_eq!(
            mimalloc_heap::with_stable_pages(|| mimalloc_allocation_state(foreign.cast())),
            AllocationState::Unowned
        );
        unsafe { System.dealloc(foreign, layout) };

        // A freed block stays mapped in the quarantine and is reported free.
        assert!(unsafe { mimalloc_heap::MimallocHeap::free_owned(ptr) });
        assert_eq!(
            mimalloc_heap::with_stable_pages(|| mimalloc_allocation_state(ptr)),
            AllocationState::InvalidOwned {
                tier: AllocationTier::Mimalloc,
                reason: InvalidAllocationReason::Free {
                    usable_size: usable,
                },
            }
        );
    }

    #[test]
    fn pool_classifier_distinguishes_exact_live_interior_and_free_cells() {
        use gheap::{pool, vanilla_large_heap};

        vanilla_large_heap::disable_default_tail_for_tests();
        assert!(pool::init());
        let ptr = pool::alloc(8);
        assert!(!ptr.is_null());
        assert_eq!(
            gheap_allocation_state(ptr),
            AllocationState::Live {
                tier: AllocationTier::GheapPool,
                usable_size: 8,
            }
        );
        assert_eq!(
            gheap_allocation_state(ptr.wrapping_byte_add(5)),
            AllocationState::InvalidOwned {
                tier: AllocationTier::GheapPool,
                reason: InvalidAllocationReason::Interior {
                    allocation_start: ptr as usize,
                    offset: 5,
                    usable_size: 8,
                },
            }
        );
        assert!(pool::free(ptr));
        assert_eq!(
            gheap_allocation_state(ptr),
            AllocationState::InvalidOwned {
                tier: AllocationTier::GheapPool,
                reason: InvalidAllocationReason::Free { usable_size: 8 },
            }
        );
    }

    #[test]
    fn vanilla_pool_geometry_accepts_exact_cells_on_nonempty_pages() {
        assert_eq!(
            classify_vanilla_pool_cell(0xD000_0018, 0xD000_0000, 0x40_0000, 12, 1, false),
            Some(AllocationState::Plausible {
                tier: AllocationTier::VanillaPool,
                usable_size: 12
            })
        );
    }

    #[test]
    fn vanilla_pool_geometry_rejects_observed_interior_offset() {
        assert_eq!(
            classify_vanilla_pool_cell(0xD0AC_000D, 0xD080_0000, 0x80_0000, 8, 1, false),
            Some(AllocationState::InvalidOwned {
                tier: AllocationTier::VanillaPool,
                reason: InvalidAllocationReason::Interior {
                    allocation_start: 0xD0AC_0008,
                    offset: 5,
                    usable_size: 8,
                },
            })
        );
    }

    #[test]
    fn vanilla_pool_geometry_rejects_cells_on_completely_free_pages() {
        assert_eq!(
            classify_vanilla_pool_cell(0xD000_0018, 0xD000_0000, 0x40_0000, 12, 0, false),
            Some(AllocationState::InvalidOwned {
                tier: AllocationTier::VanillaPool,
                reason: InvalidAllocationReason::Free { usable_size: 12 },
            })
        );
    }

    #[test]
    fn vanilla_pool_geometry_rejects_free_head_on_mixed_page() {
        assert_eq!(
            classify_vanilla_pool_cell(0xD000_0018, 0xD000_0000, 0x40_0000, 12, 1, true),
            Some(AllocationState::InvalidOwned {
                tier: AllocationTier::VanillaPool,
                reason: InvalidAllocationReason::Free { usable_size: 12 },
            })
        );
    }

    #[test]
    fn vanilla_free_list_recognizes_head_and_verified_predecessor() {
        let base = 0xD000_0000;
        let cell = base + 0x18;
        let previous = base + 0x0C;

        assert!(vanilla_free_list_contains(
            cell,
            cell,
            0,
            base,
            0x40_0000,
            12,
            |_| true,
            |_| None,
        ));
        assert!(vanilla_free_list_contains(
            cell,
            previous,
            previous,
            base,
            0x40_0000,
            12,
            |_| true,
            |address| (address == previous + ENGINE_WORD_SIZE).then_some(cell as u32),
        ));
        assert!(!vanilla_free_list_contains(
            cell,
            previous,
            previous,
            base,
            0x40_0000,
            12,
            |_| true,
            |_| Some(0),
        ));
        assert!(!vanilla_free_list_contains(
            cell,
            previous,
            previous,
            base,
            0x40_0000,
            12,
            |_| false,
            |_| panic!("uncommitted predecessor must not be read"),
        ));
    }

    #[test]
    fn vanilla_page_sentinel_rejects_uncommitted_cells() {
        let base = 0xD000_0000;
        let counts = [1u16, VANILLA_POOL_PAGE_UNCOMMITTED];

        assert!(unsafe {
            vanilla_pool_cell_is_committed(
                base + 0x18,
                base,
                2 * VANILLA_POOL_PAGE_SIZE,
                12,
                counts.as_ptr() as usize,
            )
        });
        assert!(!unsafe {
            vanilla_pool_cell_is_committed(
                base + VANILLA_POOL_PAGE_SIZE + 0x18,
                base,
                2 * VANILLA_POOL_PAGE_SIZE,
                12,
                counts.as_ptr() as usize,
            )
        });
    }
}
