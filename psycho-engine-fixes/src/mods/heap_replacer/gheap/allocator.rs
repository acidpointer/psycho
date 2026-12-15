//! Game heap allocator: pure size-based dispatch.
//!
//!   size == 0                    -> 8-byte pool cell (vanilla GameHeap)
//!   1 <= size <= 3584            -> pool (size-class, NVHR mheap style)
//!   3585 <= size <= 16 MB        -> block (variable-size, NVHR dheap style)
//!   size > 16 MB                 -> va_alloc (direct VirtualAlloc)
//!   pool capacity exhaustion     -> exact-size block spill extent
//!   exact spill resource failure -> native cleanup/retry
//!   all remaining tiers fail     -> native cleanup/retry, then NULL
//!
//! Tier dispatch is size-only. After every owned tier fails, the lifecycle
//! controller runs the engine's proven synchronous cleanup/retry policy. It
//! invokes stages directly rather than calling the GameHeap trampoline, so the
//! vanilla CRT escape cannot recurse through Psycho's CRT hooks.
//!
//! Zombie safety:
//!   pool - out-of-band freelist; freed cell bytes are untouched.
//!   block - cell metadata sits in a separate `Vec<Cell>`, user data is
//!           not overwritten on free.
//!   va_alloc - MEM_DECOMMIT / MEM_RELEASE on free; no zombie, but huge
//!              allocations have fewer stale-reader patterns anyway.

use libc::c_void;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use super::super::game_heap::GameHeapBackend;
use super::vas::{VAS_CRITICAL_REMAINING, VAS_EMERGENCY_REMAINING, current_free_vas};

// ---------------------------------------------------------------------------
// VAS diagnostics (watchdog reads HEADROOM)
// ---------------------------------------------------------------------------

static HEADROOM: AtomicUsize = AtomicUsize::new(0);

pub fn calibrate_thresholds(baseline: usize) {
    if baseline == 0 {
        return;
    }
    let Some(free_vas) = current_free_vas() else {
        log::warn!("[VAS] Baseline calibration skipped: VirtualQuery walk failed");
        return;
    };
    HEADROOM.store(free_vas, Ordering::Release);
    log::info!(
        "[VAS] Virtual address space baseline: {}MB committed, {}MB free (warn below {}MB, critical below {}MB)",
        baseline / 1024 / 1024,
        free_vas / 1024 / 1024,
        VAS_CRITICAL_REMAINING / 1024 / 1024,
        VAS_EMERGENCY_REMAINING / 1024 / 1024,
    );
}

pub fn get_headroom() -> usize {
    HEADROOM.load(Ordering::Acquire)
}

// ---------------------------------------------------------------------------
// Block tier overflow diagnostic
// ---------------------------------------------------------------------------

/// Count of medium allocations that fell from `block` to `va_alloc`
/// because the block tier was full. Rate-limited to power-of-two
/// reporting so save-load bursts don't spam the log.
static BLOCK_OVERFLOW_COUNT: AtomicU64 = AtomicU64::new(0);
/// Count of pool-class requests for which neither the primary pool nor its
/// exact-size spill tier could supply storage. Successful spill allocations
/// are normal tier service and deliberately do not increment this counter.
static POOL_EXACT_FAILURE_COUNT: AtomicU64 = AtomicU64::new(0);

#[cold]
fn log_pool_failure(size: usize) {
    let n = POOL_EXACT_FAILURE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        log::warn!(
            "[ALLOC] pool and exact spill unavailable: size={} total={} (entering native recovery)",
            size,
            n,
        );
    }
}

#[cold]
fn log_block_overflow(size: usize) {
    let n = BLOCK_OVERFLOW_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        log::warn!(
            "[ALLOC] block tier overflow: size={} total={} (falling through to va_alloc)",
            size,
            n,
        );
    }
}

pub fn block_overflow_count() -> u64 {
    BLOCK_OVERFLOW_COUNT.load(Ordering::Relaxed)
}

// ---------------------------------------------------------------------------
// Alloc / Free / Msize / Realloc
// ---------------------------------------------------------------------------

/// Allocate `size` bytes. Pure size-based tier dispatch; game state
/// is not consulted. See module docs for tier boundaries.
#[inline]
pub unsafe fn alloc(size: usize) -> *mut c_void {
    let pointer = unsafe { alloc_once(size) };
    if !pointer.is_null() {
        return pointer;
    }
    unsafe { super::memory_lifecycle::recover_allocation(|| alloc_once(size)) }
}

/// Perform one allocator-tier attempt without engine cleanup.
///
/// This is the retry primitive used by the lifecycle controller. It must stay
/// free of engine calls so cleanup-triggered nested allocations fail closed
/// instead of recursively entering another destruction transaction.
#[inline]
unsafe fn alloc_once(size: usize) -> *mut c_void {
    let size = if size == 0 {
        // Ghidra: vanilla GameHeap::Allocate (0x00AA3E40) rounds any
        // request below 9 bytes up to 8 after the SBM is initialized.
        // NIF geometry load uses some non-NULL zero-length arrays as
        // "present" markers; returning NULL changes later Havok logic.
        8
    } else {
        size
    };

    if size <= super::geometry::POOL_MAX_SIZE {
        let ptr = super::pool::alloc(size);
        if !ptr.is_null() {
            return ptr;
        }

        if let Some((class_index, item_size)) = super::pool::class_for_size(size) {
            let ptr = super::block::alloc_pool_spill(class_index, item_size);
            if !ptr.is_null() {
                return ptr;
            }
        }

        // Mixing this request into a variable extent recreates the long-lived
        // fragmentation pattern exact spill is designed to remove. Both exact
        // tiers failed, so enter the existing cleanup/retry controller.
        log_pool_failure(size);
        return null_mut();
    }

    if size <= super::block::BLOCK_MAX_ALLOC {
        let ptr = super::block::alloc(size);
        if !ptr.is_null() {
            return ptr;
        }
        // Medium alloc that could not fit in the block tier. Rare in
        // practice; logged rate-limited so we can tell if the tier
        // cap needs bumping.
        log_block_overflow(size);
    }

    let ptr = super::va_alloc::alloc(size);
    if !ptr.is_null() {
        return ptr;
    }

    // The lifecycle controller owns recovery and retry. Never call the
    // GameHeap trampoline from here: its CRT escape re-enters this allocator.
    null_mut()
}

/// gheap as the mode-2 [`GameHeapBackend`].
///
/// The ownership domain is the reserved address range of the pool, block, and
/// direct-VA tiers. Shared routing for foreign pointers lives in `game_heap`.
pub(crate) struct Gheap;

impl GameHeapBackend for Gheap {
    // The 32-bit CRT requires eight-byte alignment. GameHeap itself can
    // still use the native four-byte strides of the 12, 20 and 28 B classes.
    const CRT_SIZE_GRANULARITY: usize = 8;

    #[inline]
    unsafe fn alloc(size: usize) -> *mut c_void {
        unsafe { alloc(size) }
    }

    #[inline]
    fn owned_size(ptr: *const c_void) -> Option<usize> {
        super::pool::size_if_owned(ptr)
            .or_else(|| super::block::size_of(ptr))
            .or_else(|| super::va_alloc::size_of(ptr))
    }

    #[inline]
    fn resize_source_size(ptr: *const c_void) -> Option<usize> {
        super::pool::resize_source_size_if_owned(ptr)
            .or_else(|| super::block::size_of(ptr))
            .or_else(|| super::va_alloc::size_of(ptr))
    }

    #[inline]
    unsafe fn free_owned(ptr: *mut c_void) -> bool {
        super::pool::free(ptr)
            || super::block::free_if_owned(ptr).is_some()
            || unsafe { super::va_alloc::free(ptr) }
    }
}
