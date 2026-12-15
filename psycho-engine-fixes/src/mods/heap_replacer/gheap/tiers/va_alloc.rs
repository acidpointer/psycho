//! Direct OS allocator tier for allocations larger than the block tier.
//!
//! Pools handle requests through 3584 bytes and 16 MB blocks handle medium
//! requests. This module handles requests above 16 MB, including transient
//! texture-file and decompression buffers. CRT entrypoints use the same size
//! dispatch; mimalloc is only an ownership fallback for pointers created
//! before the hooks became active.
//!
//! The rationale is straightforward. On 32-bit with LAA we have ~4 GB
//! of user VA, most of which is already reserved by the game image,
//! loaded DLLs, and the baseline runtime before our code even starts.
//! A legitimate multi-megabyte allocation request (texture, mesh, audio, or
//! BSA decompression buffer) can fail even while total free VAS is substantial
//! when no single free hole is large enough.
//!
//! Previous crash traces confirm this: worker-thread allocations of
//! 5.6 MB and 21 MB (both legitimate texture loads) failed after
//! engine init fragmented VA, our allocator returned NULL, and the
//! game's internal calloc wrapper dereferenced NULL.
//!
//! Routing huge allocations through a direct `VirtualAlloc` side table gives
//! them an exact-size lane. `free`, `msize`, and `realloc` route through a
//! small side table, and failure is clearly OS-level rather than internal
//! block fragmentation.
//!
//! ## Ownership
//!
//! - Allocation: `VirtualAlloc(NULL, rounded, MEM_RESERVE|MEM_COMMIT)`.
//!   The kernel picks the placement with first-fit-from-lowest. Each
//!   block is sized exactly to the request (page-rounded).
//! - Tracking: a `Mutex<Vec<Block>>` keeps mappings in base order. Only
//!   allocation and release move entries, never the mapped bytes.
//! - Free: `VirtualFree(ptr, 0, MEM_RELEASE)` returns the VA to the
//!   OS immediately. No internal freelist, no deferred cleanup.
//!
//! Unlike an early reservation, nothing is held beyond actual live
//! use. Peak VA footprint is bounded by the game's live huge-object
//! working set, which is typically a few hundred MB at most during
//! texture-heavy scene loads.
//!
//! ## Dispatch cost
//!
//! `free`, `msize`, and `realloc` check pool and block ownership first. Only
//! pointers outside those tiers reach this side table. One atomic range
//! check rejects misses outside the live mappings. Possible hits use
//! one `Mutex` and a binary search over a small `Vec`. The full mapping
//! belongs to this tier. Only its exact base can be resized or released.
//!
//! ## Logging
//!
//! Silent on success. `ERROR` only on allocation failure. The
//! allocator's existing OOM paths surface counters via `live_count()`
//! and `live_bytes()`.

use std::ptr::null_mut;
use std::sync::LazyLock;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use libc::c_void;

use libpsycho::os::windows::winapi::{virtual_release, virtual_reserve_commit};

/// OS page granularity. `VirtualAlloc` rounds up to this anyway; we
/// track the rounded size for accurate `msize` and accounting.
const PAGE_SIZE: usize = 0x1000;

#[derive(Clone, Copy)]
struct Block {
    base: usize,
    size: usize,
}

static BLOCKS: LazyLock<Mutex<Vec<Block>>> = LazyLock::new(|| Mutex::new(Vec::new()));

static ALLOC_COUNT: AtomicU64 = AtomicU64::new(0);
static FREE_COUNT: AtomicU64 = AtomicU64::new(0);
static ALLOC_FAIL_COUNT: AtomicU64 = AtomicU64::new(0);
// Disjoint live mappings in a 32-bit process cannot total 4 GiB (the
// process image alone excludes part of that space). Keep the byte count
// and the rejection range within the previous eight-byte budget.
const _: () = assert!(usize::BITS == 32);
static TOTAL_VAS_BYTES: AtomicU32 = AtomicU32::new(0);
static LIVE_RANGE: AtomicU32 = AtomicU32::new(0);
static PEAK_VAS_BYTES: AtomicU64 = AtomicU64::new(0);
static MAX_ALLOCATION_BYTES: AtomicU64 = AtomicU64::new(0);

// One word holds the first and last 64 KiB regions touched by the live
// mappings. Only the table lock's owner publishes, before returning a
// new mapping or after successful release. Gaps always go to the table.
fn publish_range(blocks: &[Block]) {
    let range = match (blocks.first(), blocks.last()) {
        (Some(first), Some(last)) => {
            // VirtualAlloc returns nonzero, allocation-granularity-aligned
            // bases. The last byte fits even for the highest mapping.
            let end = last.base + (last.size - 1);
            (first.base >> 16) | (end & 0xffff_0000)
        }
        _ => 0,
    };
    LIVE_RANGE.store(range as u32, Ordering::Release);
}

#[inline]
fn may_contain(target: usize) -> bool {
    let range = LIVE_RANGE.load(Ordering::Acquire);
    let region = (target >> 16) as u32;
    range != 0 && region >= (range & 0xffff) && region <= (range >> 16)
}

/// Allocate and track a page-rounded direct mapping. Returns NULL on failure.
pub fn alloc(size: usize) -> *mut c_void {
    let Some(rounded) = size
        .checked_add(PAGE_SIZE - 1)
        .map(|size| size & !(PAGE_SIZE - 1))
    else {
        log::error!("[VA] alloc size overflow: size={}", size);
        return null_mut();
    };

    // Previous code had a "first-chance from reserved large-alloc sub-range"
    // fast path backed by the arena.rs unified reservation. That reservation
    // is gone with the pool/block redesign, so all allocations now take the
    // direct VirtualAlloc path.

    // Second-chance: raw VirtualAlloc. OS picks placement with
    // first-fit-from-lowest. May fail if VA is fragmented.
    let ptr = unsafe { virtual_reserve_commit(None, rounded) };

    if ptr.is_null() {
        let fails = ALLOC_FAIL_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
        // Failures cascade during OOM recovery (each retry logs once).
        // Gate on powers of two so we see 1, 2, 4, 8, 16... instead of
        // dozens per second while the game retries.
        if fails.is_power_of_two() {
            if let Some(vas) = super::vas::sample() {
                log::warn!(
                    "[VA] alloc failed: size={} rounded={} total_fails={} live={} live_bytes={}MB free={}MB largest=0x{:08x}+{}MB",
                    size,
                    rounded,
                    fails,
                    live_count(),
                    live_bytes() / 1024 / 1024,
                    vas.total_free / super::vas::MB,
                    vas.largest_base,
                    vas.largest_free / super::vas::MB,
                );
            } else {
                log::warn!(
                    "[VA] alloc failed: size={} rounded={} total_fails={} live={} live_bytes={}MB",
                    size,
                    rounded,
                    fails,
                    live_count(),
                    live_bytes() / 1024 / 1024,
                );
            }
        }
        return null_mut();
    }

    let block = Block {
        base: ptr as usize,
        size: rounded,
    };
    let total = {
        let mut blocks = match BLOCKS.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        if blocks.try_reserve(1).is_ok() {
            let at = blocks.partition_point(|b| b.base < block.base);
            blocks.insert(at, block);
            let previous = TOTAL_VAS_BYTES.fetch_add(rounded as u32, Ordering::Relaxed);
            publish_range(&blocks);
            Some(previous as u64 + rounded as u64)
        } else {
            None
        }
    };
    let Some(total) = total else {
        log::error!(
            "[VA] tracking allocation failed: base=0x{:08x} size={}",
            block.base,
            block.size,
        );
        if let Err(e) = unsafe { virtual_release(ptr) } {
            log::error!(
                "[VA] tracking rollback VirtualFree failed: base=0x{:08x} err={:?}",
                block.base,
                e,
            );
        }
        return null_mut();
    };
    ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
    PEAK_VAS_BYTES.fetch_max(total, Ordering::Relaxed);
    MAX_ALLOCATION_BYTES.fetch_max(rounded as u64, Ordering::Relaxed);
    ptr
}

// Live mappings are disjoint. Only the last base at or below the target
// can own it, and subtraction avoids constructing a one-past pointer.
fn containing_block(blocks: &[Block], target: usize) -> Option<usize> {
    let index = blocks
        .partition_point(|b| b.base <= target)
        .checked_sub(1)?;
    let block = blocks[index];
    (target - block.base < block.size).then_some(index)
}

/// Release an exact base. Consume invalid interior frees without forwarding
/// them to a foreign allocator. Return false only for unowned pointers.
///
/// # Safety
/// Standard C free contract: the pointer must not be concurrently
/// freed by another thread.
pub unsafe fn free(ptr: *mut c_void) -> bool {
    let target = ptr.addr();
    if !may_contain(target) {
        return false;
    }

    let mut blocks = match BLOCKS.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let Some(idx) = containing_block(&blocks, target) else {
        return false;
    };
    let b = blocks[idx];
    if b.base != target {
        return true;
    }

    // Raw VirtualAlloc block: full release returns VA to OS.
    if let Err(e) = unsafe { virtual_release(ptr) } {
        log::error!(
            "[VA] VirtualFree failed: base=0x{:08x} size={} err={:?}",
            b.base,
            b.size,
            e,
        );
        return true;
    }
    blocks.remove(idx);
    TOTAL_VAS_BYTES.fetch_sub(b.size as u32, Ordering::Relaxed);
    publish_range(&blocks);
    drop(blocks);
    FREE_COUNT.fetch_add(1, Ordering::Relaxed);
    true
}

/// Return the page-rounded base size, zero for an owned interior, or
/// `None` for a foreign address.
pub fn size_of(ptr: *const c_void) -> Option<usize> {
    live_size_if_owned(ptr).map(Option::unwrap_or_default)
}

/// Return exact live size for a pointer in a direct-VA allocation.
///
/// `None` means the address is not owned. `Some(None)` identifies an interior
/// address in a live reservation; `Some(Some(size))` identifies its exact
/// allocation base.
pub fn live_size_if_owned(ptr: *const c_void) -> Option<Option<usize>> {
    if !may_contain(ptr.addr()) {
        return None;
    }
    let target = ptr as usize;
    let blocks = match BLOCKS.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    let b = blocks[containing_block(&blocks, target)?];
    Some((target == b.base).then_some(b.size))
}

/// Current count of live blocks.
pub fn live_count() -> usize {
    match BLOCKS.lock() {
        Ok(g) => g.len(),
        Err(p) => p.into_inner().len(),
    }
}

/// Total bytes currently held by live blocks.
pub fn live_bytes() -> u64 {
    u64::from(TOTAL_VAS_BYTES.load(Ordering::Relaxed))
}

pub fn peak_live_bytes() -> u64 {
    PEAK_VAS_BYTES.load(Ordering::Relaxed)
}

pub fn max_allocation_bytes() -> u64 {
    MAX_ALLOCATION_BYTES.load(Ordering::Relaxed)
}

pub fn alloc_count() -> u64 {
    ALLOC_COUNT.load(Ordering::Relaxed)
}

pub fn free_count() -> u64 {
    FREE_COUNT.load(Ordering::Relaxed)
}

pub fn fail_count() -> u64 {
    ALLOC_FAIL_COUNT.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::black_box;
    use std::sync::Barrier;
    use std::time::{Duration, Instant};

    const ROUNDS: usize = 5;
    const ITERATIONS: usize = 100_000;
    const BUFFER_SIZE: usize = 21 * 1024 * 1024;

    #[test]
    fn gheap_direct_va_interiors_stay_owned_without_releasing_the_base() {
        use super::super::super::game_heap::{GameHeapBackend, crt};
        use super::super::allocator::Gheap;

        // End within a 64 KiB region. A one-past address here cannot be
        // another mapping's base and must pass through the range filter.
        let base = unsafe { Gheap::alloc(BUFFER_SIZE + 1) };
        let capacity = BUFFER_SIZE + PAGE_SIZE;
        assert!(!base.is_null());
        unsafe { base.cast::<u8>().write(0x5a) };
        for offset in [1, PAGE_SIZE, capacity - 1] {
            let interior = base.wrapping_byte_add(offset);
            assert_eq!(Gheap::owned_size(interior), Some(0));
            assert_eq!(Gheap::resize_source_size(interior), Some(0));
            assert!(unsafe { crt::hook_realloc::<Gheap>(interior, 16) }.is_null());
            assert!(unsafe { crt::hook_recalloc::<Gheap>(interior, 1, 16) }.is_null());
            assert!(unsafe { Gheap::free_owned(interior) });
            assert_eq!(Gheap::owned_size(base), Some(capacity));
            assert_eq!(unsafe { base.cast::<u8>().read() }, 0x5a);
        }
        let outside = base.wrapping_byte_add(capacity);
        assert_eq!(size_of(outside), None);
        assert!(!unsafe { free(outside) });
        assert!(unsafe { Gheap::free_owned(base) });
    }

    #[test]
    fn concurrent_direct_mappings_keep_their_ownership_until_release() {
        let start = Barrier::new(2);
        let exercise = || {
            start.wait();
            for _ in 0..16 {
                let pointer = alloc(BUFFER_SIZE);
                assert!(!pointer.is_null());
                assert_eq!(size_of(pointer), Some(BUFFER_SIZE));
                let interior = pointer.cast::<u8>().wrapping_add(1).cast();
                assert_eq!(live_size_if_owned(interior), Some(None));
                assert_eq!(size_of(interior), Some(0));
                assert!(unsafe { free(pointer) });
            }
        };
        std::thread::scope(|scope| {
            let first = scope.spawn(&exercise);
            let second = scope.spawn(&exercise);
            first.join().expect("first direct-VA worker");
            second.join().expect("second direct-VA worker");
        });
    }

    fn time_lookup(threads: usize, foreign: usize, owned: Option<usize>) -> Duration {
        let start = Barrier::new(threads + 1);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        for _ in 0..ITERATIONS {
                            let base = black_box(owned.unwrap_or(foreign));
                            black_box(size_of(base as *const c_void));
                            black_box(live_size_if_owned((base + 1) as *const c_void));
                            black_box(unsafe { free(black_box(foreign) as *mut c_void) });
                        }
                    })
                })
                .collect();
            let beginning = Instant::now();
            start.wait();
            for handle in handles {
                handle.join().expect("lookup worker");
            }
            beginning.elapsed()
        })
    }

    #[test]
    #[ignore = "benchmarks the process-wide direct-VA table; run alone in release mode"]
    fn benchmark_va_ownership_queries() {
        let foreign = Box::new(0u32);
        let foreign_address = (&*foreign as *const u32).addr();
        let mut owned = Vec::new();
        assert_eq!(live_count(), 0);
        for live in [0, 1, 16] {
            while owned.len() < live {
                let pointer = alloc(BUFFER_SIZE);
                assert!(!pointer.is_null());
                owned.push(pointer);
            }
            let last = owned.last().map(|pointer| pointer.addr());
            assert_eq!(size_of(foreign_address as *const c_void), None);
            assert_eq!(live_size_if_owned(foreign_address as *const c_void), None);
            assert!(!unsafe { free(foreign_address as *mut c_void) });
            if let Some(base) = last {
                assert_eq!(size_of(base as *const c_void), Some(BUFFER_SIZE));
                assert_eq!(live_size_if_owned((base + 1) as *const c_void), Some(None));
                assert_eq!(
                    live_size_if_owned(base as *const c_void),
                    Some(Some(BUFFER_SIZE))
                );
            }

            for threads in [1, 4] {
                let mut durations = [Duration::ZERO; ROUNDS];
                for duration in &mut durations {
                    *duration = time_lookup(threads, foreign_address, last);
                }
                durations.sort_unstable();
                let calls = (threads * ITERATIONS * 3) as f64;
                std::println!(
                    "VA lookup: {live} live, {threads} threads, {:.2} ns/query median ({:.2} to {:.2})",
                    durations[ROUNDS / 2].as_nanos() as f64 / calls,
                    durations[0].as_nanos() as f64 / calls,
                    durations[ROUNDS - 1].as_nanos() as f64 / calls,
                );
            }
        }
        for pointer in owned {
            assert!(unsafe { free(pointer) });
            assert_eq!(live_size_if_owned(pointer), None);
        }
        assert_eq!(live_count(), 0);
    }
}
