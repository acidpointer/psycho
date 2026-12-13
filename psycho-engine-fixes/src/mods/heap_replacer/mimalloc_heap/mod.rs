//! Mode-3 game heap: mimalloc owns every GameHeap and CRT allocation.
//!
//! # Engine contract
//!
//! Free pool pages are decommitted only by
//! `MemoryPool::FreeUnusedPagesForAllPools` (`0x00AA7030`), called from
//! `MemoryLevelManager::EndMemoryFree`, main-thread OOM stage 6, and the
//! cell-transition teardown, all on the main thread. Mode 3 disables
//! mimalloc's automatic and immediate purging and decommits free pages only
//! from the replaced `0x00AA7030`.
//!
//! Engine threads also read objects after another owner freed them (see
//! [`quarantine`]). Mode 2 tolerates this because gheap never writes a freed
//! cell, reuses cells FIFO, and rejects double frees through out-of-band
//! links. Mode 3 keeps the same guarantees:
//!
//! - a freed block keeps every byte in the [`quarantine`] for at least two
//!   AI-thread joins, and after that until the retention budget releases it,
//!   oldest first, like gheap's free reservoir;
//! - a second free is ignored, whether the block is still quarantined (exact
//!   set lookup) or already back in mimalloc (keyed free-list link);
//! - free-list links are keyed (`MI_ENCODE_FREELIST`), so a stale write over a
//!   released block truncates its page's free list instead of redirecting the
//!   next allocation. mimalloc reports each such event to [`on_mimalloc_error`].
//!
//! # Ownership
//!
//! The ownership domain is every reserved mimalloc arena plus any direct OS
//! page mimalloc maps when no arena can grow. An exact committed block start
//! is retired; any other in-domain address is logged and ignored, because
//! pushing an interior address on a mimalloc free list would corrupt the
//! heap. Lifetime guards see a quarantined or free block as freed and any
//! other block start as
//! [`AllocationState::Plausible`](super::allocation_state::AllocationState),
//! validating object fields as with vanilla pools.
//!
//! Classification reads page metadata. [`with_stable_pages`] holds pages
//! mapped for the duration of a cold guard query; the release hook only
//! purges when no such query is running, so a guard never races a decommit.
//!
//! # Failure and performance
//!
//! A failed allocation first releases aged quarantined blocks, then every
//! quarantined block, and then runs the shared engine recovery lifecycle,
//! whose stage 6 reaches `0x00AA7030`. Allocation is `mi_malloc` plus one
//! store that clears the first word. Free is one page-map lookup, one link
//! decode, and one sharded lock; `mi_free` of an aged block runs outside it.

pub(crate) mod quarantine;

use std::ptr::null_mut;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};

use libc::{c_int, c_long, c_void};
use libmimalloc::{
    mi_collect, mi_is_in_heap_region, mi_malloc, mi_option_arena_eager_commit,
    mi_option_arena_purge_immediate_size, mi_option_arena_purge_mult, mi_option_arena_reserve,
    mi_option_purge_decommits, mi_option_purge_delay, mi_option_retry_on_oom, mi_option_set,
    mi_psycho_arenas_contain, mi_psycho_block_query, mi_psycho_block_start_size, mi_register_error,
};
use libpsycho::os::windows::hook::inline::inlinehook::InlineHookContainer;
use libpsycho::os::windows::hook::replacement::ReplacementHookContainer;
use parking_lot::{Once, RwLock};

use super::game_heap::GameHeapBackend;
use super::gheap::memory_lifecycle;
use quarantine::Drain;
pub(crate) use quarantine::QuarantineStats;

/// Native entry of `MemoryPool::FreeUnusedPagesForAllPools` (cdecl, no
/// arguments). Its prologue is proven by the allocator manifest.
pub const PAGE_RELEASE_ADDR: usize = 0x00AA7030;

pub type PageReleaseFn = unsafe extern "C" fn();

/// Replacement for the vanilla pool page release; it never chains.
pub static PAGE_RELEASE_HOOK: LazyLock<ReplacementHookContainer<PageReleaseFn>> =
    LazyLock::new(ReplacementHookContainer::new);

/// Arena reservation step. Mimalloc doubles it after every eight arenas and
/// falls back to 32 MiB and then to direct OS pages when VAS is fragmented.
const ARENA_RESERVE_KIB: c_long = 64 * 1024;
/// Purge delay far beyond any session (about 11.6 days). With a multiplier of
/// one, scheduled purges never expire on their own; `mi_collect(true)` from
/// the release hook forces them. A negative delay would disable forced purges.
const PURGE_DELAY_MS: c_long = 1_000_000_000;
/// Largest KiB count mimalloc accepts; disables purging on the freeing thread.
const NEVER_PURGE_IMMEDIATELY_KIB: c_long = c_long::MAX;
/// Vanilla GameHeap rounds requests up to its smallest 8-byte pool cell.
const MIN_ALLOCATION: usize = 8;

static INIT: Once = Once::new();
/// Readers are cold lifetime-guard queries; the page-release hook is the only
/// writer and never waits for it.
static STABLE_PAGES: RwLock<()> = RwLock::new(());
static INVALID_FREES: AtomicU64 = AtomicU64::new(0);
static RELEASES: AtomicU64 = AtomicU64::new(0);
static DEFERRED_RELEASES: AtomicU64 = AtomicU64::new(0);
static CORRUPTION_REPORTS: AtomicU64 = AtomicU64::new(0);
static OTHER_ERROR_REPORTS: AtomicU64 = AtomicU64::new(0);
/// mimalloc's error code for corrupted metadata such as a bad free-list link.
const EFAULT: c_int = 14;

/// Apply the mode-3 page policy. Must run before the first mimalloc
/// allocation so every arena and scheduled purge follows it.
pub fn initialize() {
    INIT.call_once(|| unsafe {
        mi_option_set(mi_option_purge_delay, PURGE_DELAY_MS);
        mi_option_set(mi_option_arena_purge_mult, 1);
        mi_option_set(mi_option_arena_purge_immediate_size, NEVER_PURGE_IMMEDIATELY_KIB);
        // Vanilla decommits released pool pages (MEM_DECOMMIT).
        mi_option_set(mi_option_purge_decommits, 1);
        mi_option_set(mi_option_arena_eager_commit, 0);
        mi_option_set(mi_option_arena_reserve, ARENA_RESERVE_KIB);
        // Exhaustion is handled by the engine recovery lifecycle, not by
        // mimalloc sleeping inside the allocation.
        mi_option_set(mi_option_retry_on_oom, 0);
        mi_register_error(Some(on_mimalloc_error), std::ptr::null_mut());
        quarantine::initialize();
        log::info!(
            "[MIMALLOC_HEAP] Game heap ready: {}MB arena steps, pages released only at engine memory-release points; freed blocks up to {}MB stay readable for at least {} AI cycles and until {}MB of later frees push them out (quarantine up to {} blocks / {}MB)",
            ARENA_RESERVE_KIB / 1024,
            quarantine::MAX_QUARANTINED_BLOCK >> 20,
            quarantine::MIN_AGE_EPOCHS,
            quarantine::RETAIN_BYTES >> 20,
            quarantine::SHARDS * quarantine::SHARD_CAPACITY,
            quarantine::HARD_BYTES >> 20,
        );
    });
}

/// mimalloc as the mode-3 [`GameHeapBackend`].
pub(crate) struct MimallocHeap;

impl GameHeapBackend for MimallocHeap {
    #[inline]
    unsafe fn alloc(size: usize) -> *mut c_void {
        let size = size.max(MIN_ALLOCATION);
        let ptr = unsafe { mi_malloc(size) };
        if !ptr.is_null() {
            return unsafe { clear_free_link(ptr) };
        }
        unsafe { alloc_after_failure(size) }
    }

    #[inline]
    fn owned_size(ptr: *const c_void) -> Option<usize> {
        match unsafe { mi_psycho_block_start_size(ptr) } {
            0 if domain_contains(ptr) => Some(0),
            0 => None,
            size => Some(size),
        }
    }

    #[inline]
    unsafe fn free_owned(ptr: *mut c_void) -> bool {
        let mut holds_free_link = false;
        let size = unsafe { mi_psycho_block_query(ptr, &mut holds_free_link) };
        if size != 0 {
            if holds_free_link {
                quarantine::report_double_free(ptr);
            } else {
                unsafe { quarantine::retire(ptr, size) };
            }
            return true;
        }
        if domain_contains(ptr) {
            log_invalid_free(ptr);
            return true;
        }
        false
    }
}

/// Clear the first word of a new block.
///
/// mimalloc leaves the popped free-list link there. Clearing it means a block
/// whose owner never writes its first word is not mistaken for a free block
/// when it is released. Vanilla pool cells are also handed out with a zero
/// first word (`0x00AA6E00` stores it on free).
///
/// # Safety
///
/// `ptr` is a new mimalloc block of at least [`MIN_ALLOCATION`] bytes.
#[inline]
unsafe fn clear_free_link(ptr: *mut c_void) -> *mut c_void {
    unsafe { ptr.cast::<usize>().write(0) };
    ptr
}

/// Retry a failed allocation after releasing quarantined memory, then
/// through the engine's recovery lifecycle.
///
/// Aged blocks go first. Young blocks are released only when that was not
/// enough: an allocation failure is a certain crash, a stale reader only a
/// possible one. Engine recovery frees more objects into the quarantine, so
/// each of its retries drains again.
#[cold]
unsafe fn alloc_after_failure(size: usize) -> *mut c_void {
    // mimalloc rejects requests above PTRDIFF_MAX before touching memory
    // (`alloc-generic.c`), so no release can satisfy them.
    if size > isize::MAX as usize {
        return null_mut();
    }
    for which in [Drain::Aged, Drain::All] {
        let released = quarantine::drain(which);
        if released == 0 {
            continue;
        }
        let ptr = unsafe { mi_malloc(size) };
        log::warn!(
            "[MIMALLOC_HEAP] Allocation of {} bytes failed; released {} quarantined blocks ({}), retry {}",
            size,
            released,
            if which == Drain::Aged { "aged" } else { "all" },
            if ptr.is_null() { "failed" } else { "succeeded" },
        );
        if !ptr.is_null() {
            return unsafe { clear_free_link(ptr) };
        }
    }
    let ptr = unsafe {
        memory_lifecycle::recover_allocation(|| {
            quarantine::drain(Drain::All);
            mi_malloc(size)
        })
    };
    if ptr.is_null() {
        return ptr;
    }
    unsafe { clear_free_link(ptr) }
}

/// mimalloc error callback; counts only, because it runs inside allocator
/// calls. `EFAULT` is a corrupted free-list link that mimalloc truncated.
unsafe extern "C" fn on_mimalloc_error(code: c_int, _arg: *mut c_void) {
    if code == EFAULT {
        CORRUPTION_REPORTS.fetch_add(1, Ordering::Relaxed);
    } else {
        OTHER_ERROR_REPORTS.fetch_add(1, Ordering::Relaxed);
    }
}

/// Whether `ptr` lies in memory mimalloc reserved, including direct OS
/// pages mimalloc maps when no arena can grow. Cold: scans the arena table.
#[cold]
fn domain_contains(ptr: *const c_void) -> bool {
    unsafe { mi_psycho_arenas_contain(ptr) || mi_is_in_heap_region(ptr) }
}

#[cold]
fn log_invalid_free(ptr: *mut c_void) {
    let count = INVALID_FREES.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        log::error!(
            "[MIMALLOC_HEAP] Invalid free ignored: ptr={:p} is not a block start (total={})",
            ptr,
            count,
        );
    }
}

/// Usable size of the block that starts exactly at `ptr`, and whether the
/// block is free: quarantined, or holding a mimalloc free-list link.
///
/// Callers must hold [`with_stable_pages`]. Cold: may take a shard lock.
pub(crate) fn block_state(ptr: *const c_void) -> Option<(usize, bool)> {
    let mut holds_free_link = false;
    match unsafe { mi_psycho_block_query(ptr, &mut holds_free_link) } {
        0 => None,
        size => Some((size, holds_free_link || quarantine::contains(ptr))),
    }
}

/// Whether `ptr` lies inside the mode-3 ownership domain.
pub(crate) fn owns_address(ptr: *const c_void) -> bool {
    domain_contains(ptr)
}

/// Run a cold ownership query while no page can be purged.
pub(crate) fn with_stable_pages<R>(query: impl FnOnce() -> R) -> R {
    let _pages = STABLE_PAGES.read();
    query()
}

/// Native `AILinearTaskThreadManager::WaitForThreads` (fastcall, manager in
/// `ecx`). It waits for both AI Linear Task threads and is called only from
/// the main loop (`0x0086EE4E`); see [`quarantine`].
pub const AI_JOIN_ADDR: usize = super::gheap::statics::AI_THREAD_JOIN_ADDR;

pub type AiJoinFn = unsafe extern "fastcall" fn(manager: *mut c_void);

/// Mode-3 detour of the AI join; it advances the quarantine epoch.
pub static AI_JOIN_HOOK: LazyLock<InlineHookContainer<AiJoinFn>> =
    LazyLock::new(InlineHookContainer::new);

/// Mode-3 detour of `AILinearTaskThreadManager::WaitForThreads`.
///
/// After the native join no AI Linear Task is running, so the quarantine
/// epoch advances here. New mimalloc corruption reports are logged from this
/// main-thread point because the error callback cannot log.
///
/// # Safety
///
/// Called by the engine with the native fastcall ABI and manager pointer.
pub unsafe extern "fastcall" fn hook_ai_thread_join(manager: *mut c_void) {
    if let Ok(original) = AI_JOIN_HOOK.original() {
        unsafe { original(manager) };
    }
    quarantine::advance_epoch();
    log_new_corruption_reports();
}

fn log_new_corruption_reports() {
    static LOGGED: AtomicU64 = AtomicU64::new(0);
    let reports = CORRUPTION_REPORTS.load(Ordering::Relaxed);
    let logged = LOGGED.load(Ordering::Relaxed);
    if reports == logged {
        return;
    }
    LOGGED.store(reports, Ordering::Relaxed);
    // Log at the first report and whenever the total crosses a power of two.
    if logged == 0 || reports.ilog2() > logged.ilog2() {
        log::error!(
            "[MIMALLOC_HEAP] Stale write over a freed block detected; its free list was truncated instead of handing out the overwritten address (total={})",
            reports,
        );
    }
}

/// Replacement for `MemoryPool::FreeUnusedPagesForAllPools` (`0x00AA7030`).
///
/// The vanilla body walks SBM pools that mode 3 never constructs, so it is
/// replaced rather than chained.
pub unsafe extern "C" fn hook_release_unused_pages() {
    release_unused_pages();
}

/// Return free pages to the OS at an engine memory-release point.
///
/// Skipped when a lifetime guard is inspecting mimalloc metadata on another
/// thread, or recursively on this one; free pages then stay committed until
/// the next release point, as they would between vanilla release points.
pub(crate) fn release_unused_pages() {
    let Some(_pages) = STABLE_PAGES.try_write() else {
        DEFERRED_RELEASES.fetch_add(1, Ordering::Relaxed);
        return;
    };
    unsafe { mi_collect(true) };
    RELEASES.fetch_add(1, Ordering::Relaxed);
}

/// Release-point counters for the console report: completed and deferred.
pub(crate) fn release_counts() -> (u64, u64) {
    (
        RELEASES.load(Ordering::Relaxed),
        DEFERRED_RELEASES.load(Ordering::Relaxed),
    )
}

/// Count of rejected in-domain frees.
pub(crate) fn invalid_free_count() -> u64 {
    INVALID_FREES.load(Ordering::Relaxed)
}

/// mimalloc error reports: corrupted free-list links and other errors.
pub(crate) fn error_counts() -> (u64, u64) {
    (
        CORRUPTION_REPORTS.load(Ordering::Relaxed),
        OTHER_ERROR_REPORTS.load(Ordering::Relaxed),
    )
}

/// Quarantine occupancy and protection counters.
pub(crate) fn quarantine_stats() -> QuarantineStats {
    quarantine::stats()
}

#[cfg(test)]
mod tests {
    use std::alloc::{GlobalAlloc, Layout, System};

    use libpsycho::os::windows::winapi::virtual_query;

    use super::super::game_heap::{self, crt as crt_inline};
    use super::super::heap_validate;
    use super::*;

    unsafe fn alloc(size: usize) -> *mut u8 {
        let ptr = unsafe { MimallocHeap::alloc(size) };
        assert!(!ptr.is_null(), "mimalloc game heap allocate({size})");
        ptr.cast()
    }

    fn is_committed(ptr: *mut u8) -> bool {
        virtual_query(ptr.cast())
            .expect("VirtualQuery on an arena address")
            .is_committed()
    }

    #[test]
    fn zero_size_returns_distinct_minimum_blocks() {
        initialize();
        let first = unsafe { alloc(0) };
        let second = unsafe { alloc(0) };
        assert_ne!(first, second);
        assert!(unsafe { game_heap::msize::<MimallocHeap>(first.cast()) } >= MIN_ALLOCATION);
        unsafe {
            game_heap::free::<MimallocHeap>(first.cast());
            game_heap::free::<MimallocHeap>(second.cast());
        }
    }

    #[test]
    fn interior_frees_are_ignored_without_corrupting_the_free_list() {
        initialize();
        const SIZE: usize = 64;
        let block = unsafe { alloc(SIZE) };
        unsafe { block.write_bytes(0xA5, SIZE) };
        let interior = unsafe { block.add(16) };
        assert_eq!(MimallocHeap::owned_size(interior.cast()), Some(0));

        let rejected = invalid_free_count();
        unsafe {
            game_heap::free::<MimallocHeap>(interior.cast());
            crt_inline::hook_free::<MimallocHeap>(interior.cast());
        }
        assert!(invalid_free_count() >= rejected + 2);

        // A pushed interior address would be handed out by the next
        // same-class allocations and overlap the still-live block.
        let others: Vec<*mut u8> = (0..4096).map(|_| unsafe { alloc(SIZE) }).collect();
        assert!(
            others
                .iter()
                .all(|&other| other != block && other != interior)
        );
        let contents = unsafe { std::slice::from_raw_parts(block, SIZE) };
        assert!(contents.iter().all(|&byte| byte == 0xA5));

        for other in others {
            unsafe { game_heap::free::<MimallocHeap>(other.cast()) };
        }
        unsafe { game_heap::free::<MimallocHeap>(block.cast()) };
    }

    #[test]
    fn resize_preserves_contents_and_keeps_interior_pointers_alive() {
        initialize();
        let block = unsafe { alloc(24) };
        for index in 0..24 {
            unsafe { block.add(index).write(index as u8) };
        }
        let usable = unsafe { game_heap::msize::<MimallocHeap>(block.cast()) };
        assert!(usable >= 24);
        assert_eq!(
            unsafe { game_heap::realloc::<MimallocHeap>(block.cast(), usable) },
            block.cast()
        );

        let interior = unsafe { block.add(8) };
        assert!(unsafe { game_heap::realloc::<MimallocHeap>(interior.cast(), 4096) }.is_null());
        assert!(
            unsafe { crt_inline::hook_realloc::<MimallocHeap>(interior.cast(), 4096) }.is_null()
        );
        assert!(
            unsafe { crt_inline::hook_recalloc::<MimallocHeap>(interior.cast(), 2, 2048) }
                .is_null()
        );

        let grown = unsafe { game_heap::realloc::<MimallocHeap>(block.cast(), 4096) }.cast::<u8>();
        assert!(!grown.is_null());
        assert!(unsafe { game_heap::msize::<MimallocHeap>(grown.cast()) } >= 4096);
        for index in 0..24 {
            assert_eq!(unsafe { grown.add(index).read() }, index as u8);
        }

        let zeroed = unsafe { crt_inline::hook_recalloc::<MimallocHeap>(grown.cast(), 2, 4096) }
            .cast::<u8>();
        assert!(!zeroed.is_null());
        assert_eq!(unsafe { zeroed.read() }, 0);
        let tail = unsafe { std::slice::from_raw_parts(zeroed.add(4096), 4096) };
        assert!(tail.iter().all(|&byte| byte == 0));

        assert!(unsafe { crt_inline::hook_realloc::<MimallocHeap>(zeroed.cast(), 0) }.is_null());
    }

    #[test]
    fn windows_heap_pointers_route_back_to_their_heap() {
        initialize();
        heap_validate::init_heap_cache();
        let layout = Layout::from_size_align(48, 8).expect("valid layout");
        let foreign = unsafe { System.alloc(layout) };
        assert!(!foreign.is_null());

        assert_eq!(MimallocHeap::owned_size(foreign.cast()), None);
        assert!(unsafe { game_heap::msize::<MimallocHeap>(foreign.cast()) } >= 48);
        assert!(unsafe { crt_inline::hook_msize::<MimallocHeap>(foreign.cast()) } >= 48);
        // Released through the owning Windows heap, not mimalloc.
        unsafe { game_heap::free::<MimallocHeap>(foreign.cast()) };
    }

    #[test]
    fn freed_pages_stay_committed_until_an_engine_release_point() {
        initialize();
        // Above the 4 MiB 32-bit immediate-purge threshold, so the default
        // policy would decommit on free.
        const SIZE: usize = 8 << 20;
        let block = unsafe { alloc(SIZE) };
        unsafe { block.write_bytes(0x5A, SIZE) };
        let probe = unsafe { block.add(SIZE / 2) };

        let _serial = QUARANTINE_TESTS.lock();
        unsafe { game_heap::free::<MimallocHeap>(block.cast()) };
        assert!(is_committed(probe), "free must not return pages to the OS");
        assert!(MimallocHeap::owned_size(probe.cast()).is_some());
        // The quarantine keeps the block itself; release it to mimalloc.
        quarantine::drain(Drain::All);
        assert!(
            is_committed(probe),
            "a drain must not return pages to the OS"
        );

        let (released, _) = release_counts();
        unsafe { hook_release_unused_pages() };
        assert!(release_counts().0 > released);
        assert!(
            !is_committed(probe),
            "engine release point decommits free pages"
        );
        assert_eq!(
            MimallocHeap::owned_size(probe.cast()),
            Some(0),
            "released arena memory stays in the ownership domain"
        );
    }

    /// Serializes tests that drain the quarantine or advance its epoch, so
    /// they cannot release another test's quarantined block.
    static QUARANTINE_TESTS: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

    fn allocate_many(size: usize) -> Vec<*mut u8> {
        (0..4096).map(|_| unsafe { alloc(size) }).collect()
    }

    fn free_all(blocks: Vec<*mut u8>) {
        for block in blocks {
            unsafe { game_heap::free::<MimallocHeap>(block.cast()) };
        }
    }

    fn has_duplicates(blocks: &[*mut u8]) -> bool {
        let mut sorted = blocks.to_vec();
        sorted.sort_unstable();
        sorted.windows(2).any(|pair| pair[0] == pair[1])
    }

    #[test]
    fn freed_blocks_keep_every_byte_and_are_not_reused_while_quarantined() {
        initialize();
        let _serial = QUARANTINE_TESTS.lock();
        const SIZE: usize = 96;
        let block = unsafe { alloc(SIZE) };
        unsafe { block.write_bytes(0xC3, SIZE) };
        unsafe { game_heap::free::<MimallocHeap>(block.cast()) };

        let others = allocate_many(SIZE);
        assert!(!others.contains(&block), "a quarantined block was reused");
        let contents = unsafe { std::slice::from_raw_parts(block, SIZE) };
        assert!(
            contents.iter().all(|&byte| byte == 0xC3),
            "a stale reader must still see the freed object"
        );
        assert!(matches!(block_state(block.cast()), Some((_, true))));
        free_all(others);
    }

    #[test]
    fn blocks_leave_the_quarantine_only_after_two_ai_joins() {
        initialize();
        let _serial = QUARANTINE_TESTS.lock();
        let block = unsafe { alloc(48) };
        unsafe { game_heap::free::<MimallocHeap>(block.cast()) };

        quarantine::drain(Drain::Aged);
        assert!(quarantine::contains(block.cast()), "young block released");
        unsafe { hook_ai_thread_join(std::ptr::null_mut()) };
        quarantine::drain(Drain::Aged);
        assert!(
            quarantine::contains(block.cast()),
            "released after one AI join"
        );
        unsafe { hook_ai_thread_join(std::ptr::null_mut()) };
        quarantine::drain(Drain::Aged);
        assert!(!quarantine::contains(block.cast()), "aged block kept");
        assert!(
            matches!(block_state(block.cast()), Some((_, true))),
            "a released block is still classified as free"
        );
    }

    #[test]
    fn aged_blocks_stay_readable_while_under_the_retention_budget() {
        initialize();
        let _serial = QUARANTINE_TESTS.lock();
        quarantine::drain(Drain::All);
        const SIZE: usize = 72;
        let block = unsafe { alloc(SIZE) };
        unsafe { block.write_bytes(0x6B, SIZE) };
        unsafe { game_heap::free::<MimallocHeap>(block.cast()) };

        for _ in 0..16 {
            unsafe { hook_ai_thread_join(std::ptr::null_mut()) };
        }
        let others = allocate_many(SIZE);
        assert!(quarantine::contains(block.cast()), "aged block released");
        assert!(!others.contains(&block), "an aged block was reused");
        let contents = unsafe { std::slice::from_raw_parts(block, SIZE) };
        assert!(
            contents.iter().all(|&byte| byte == 0x6B),
            "a stale reader must still see the freed object"
        );
        free_all(others);
        quarantine::drain(Drain::All);
    }

    #[test]
    fn over_budget_releases_the_oldest_aged_block_and_keeps_young_ones() {
        initialize();
        let _serial = QUARANTINE_TESTS.lock();
        quarantine::drain(Drain::All);
        const SIZE: usize = 1 << 20;
        let oldest = unsafe { alloc(SIZE) };
        unsafe { game_heap::free::<MimallocHeap>(oldest.cast()) };
        for _ in 0..quarantine::MIN_AGE_EPOCHS {
            unsafe { hook_ai_thread_join(std::ptr::null_mut()) };
        }

        // Enough young blocks to exceed the budget but not the hard limit.
        let count = quarantine::RETAIN_BYTES / SIZE + 8;
        assert!(count * SIZE < quarantine::HARD_BYTES);
        let young: Vec<*mut u8> = (0..count).map(|_| unsafe { alloc(SIZE) }).collect();
        let early = quarantine::stats().early_releases;
        free_all(young.clone());
        unsafe { hook_ai_thread_join(std::ptr::null_mut()) };

        assert!(
            !quarantine::contains(oldest.cast()),
            "the aged block stayed over budget"
        );
        assert!(
            young
                .iter()
                .all(|&block| quarantine::contains(block.cast())),
            "a young block was released under the hard limit"
        );
        assert_eq!(quarantine::stats().early_releases, early);
        quarantine::drain(Drain::All);
    }

    #[test]
    fn double_free_of_a_quarantined_block_is_ignored() {
        initialize();
        let _serial = QUARANTINE_TESTS.lock();
        const SIZE: usize = 200;
        let ignored = quarantine::stats().double_frees;
        let block = unsafe { alloc(SIZE) };
        unsafe {
            game_heap::free::<MimallocHeap>(block.cast());
            crt_inline::hook_free::<MimallocHeap>(block.cast());
        }
        assert_eq!(quarantine::stats().double_frees, ignored + 1);

        quarantine::drain(Drain::All);
        let blocks = allocate_many(SIZE);
        assert!(!has_duplicates(&blocks), "one block was handed out twice");
        free_all(blocks);
    }

    #[test]
    fn double_free_of_a_released_block_is_ignored() {
        initialize();
        let _serial = QUARANTINE_TESTS.lock();
        const SIZE: usize = 264;
        let block = unsafe { alloc(SIZE) };
        unsafe { game_heap::free::<MimallocHeap>(block.cast()) };
        quarantine::drain(Drain::All);
        assert!(!quarantine::contains(block.cast()));

        let ignored = quarantine::stats().double_frees;
        unsafe { game_heap::free::<MimallocHeap>(block.cast()) };
        assert_eq!(quarantine::stats().double_frees, ignored + 1);
        quarantine::drain(Drain::All);

        let blocks = allocate_many(SIZE);
        assert!(!has_duplicates(&blocks), "one block was handed out twice");
        free_all(blocks);
    }

    #[test]
    fn stale_write_over_a_released_block_cannot_redirect_allocation() {
        initialize();
        let _serial = QUARANTINE_TESTS.lock();
        const SIZE: usize = 328;
        static mut DECOY: [u8; 512] = [0; 512];
        let decoy = &raw mut DECOY as *mut u8;
        let block = unsafe { alloc(SIZE) };
        unsafe { game_heap::free::<MimallocHeap>(block.cast()) };
        quarantine::drain(Drain::All);

        let (caught, _) = error_counts();
        // A use-after-free write over the released block's link.
        unsafe { block.cast::<usize>().write(decoy as usize) };
        let blocks = allocate_many(SIZE);
        assert!(
            !blocks.contains(&decoy),
            "allocation returned the stale-written address"
        );
        assert!(
            blocks
                .iter()
                .all(|&ptr| matches!(block_state(ptr.cast()), Some((_, false)))),
            "every allocation is a live mimalloc block"
        );
        assert!(error_counts().0 > caught, "the corrupted link was reported");
        free_all(blocks);
    }

    #[test]
    fn release_point_defers_while_a_guard_inspects_pages() {
        initialize();
        let (_, deferred) = release_counts();
        with_stable_pages(|| unsafe { hook_release_unused_pages() });
        assert!(release_counts().1 > deferred);
    }
}
