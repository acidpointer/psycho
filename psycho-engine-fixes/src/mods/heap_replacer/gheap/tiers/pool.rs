//! Size-class pool allocator for small allocations.
//!
//! Adapted from NVHR's mheap with one critical divergence: each size
//! class is split into 1 MB slabs that reserve lazily. Free dispatch
//! stays O(1) via `addr_to_pool[ptr >> POOL_ALIGN_BITS]`. A slab is committed
//! when first used and never decommits while it remains active.
//!
//! # Why lazy reservation
//!
//! Heavy TTW modlists consume ~2.3 GB of VA before our code runs.
//! Pre-reserving even 512 MB at heap-create time leaves the game with
//! less contiguous VA than its own init + DirectX texture pools need
//! (observed: deferred-init largest-hole of 8-13 MB vs 89 MB required
//! for coc LOD textures). Every VA byte we reserve at startup is one
//! byte the game cannot use during its init.
//!
//! Lazy subpools move per-class VA into the allocator's own lifetime:
//! if a size class is never used, no VA is reserved. If a class is used
//! early, only its first 1 MB slab is reserved. More slabs appear
//! as actual demand grows, matching vanilla SBM's grow-on-demand
//! contract without paying the old 512 MB first-touch cost.
//!
//! # Lifecycle
//!
//! - `PoolHeap::create()` expands size-class descriptors into 1 MB
//!   base subpools plus dormant exact-size overflow descriptors and builds
//!   the `size_to_class` lookup. It does not call `VirtualAlloc`.
//! - `PoolHeap::alloc(size)` dispatches to a size class, starts from a
//!   per-class hint, and tries that class's subpools. If the selected
//!   subpool is still `POOL_STATE_NOT_INIT`, a CAS transitions it to
//!   `POOL_STATE_INITING`, the winning thread scans `addr_to_pool` from
//!   high addresses downward for a free slot, maps user and link VA, and
//!   publishes `POOL_STATE_INIT`. Losers busy-wait. Each subpool is at most
//!   1 MB, and the first `grow` in the same allocation exposes all of it, so
//!   each range uses one `MEM_RESERVE | MEM_COMMIT` call. If that call fails
//!   for any reason other than an occupied address, the range is reserved
//!   only and `grow` commits it lazily as before.
//! - Subsequent allocs skip the ensure-init path (single Acquire load).
//! - A subpool exposes user memory in 1 MB chunks. Virgin cells are handed
//!   out by a monotonically increasing index; only returned cells enter the
//!   FIFO reuse queue. This keeps refill constant-work instead of constructing
//!   a link for every cell in the new chunk.
//!
//! # Zombie safety
//!
//! The free list is stored out-of-band in a separate array of link records.
//! Freed cells are NOT written to. Every byte of a freed allocation stays
//! readable for stale readers (AI, IO, Havok) until the cell is reused by a
//! new allocation. Link pages are committed with the corresponding user
//! prefix, but virgin entries are never touched or linked.
//!
//! # Dispatch
//!
//! `pool_from_addr` checks `addr_to_pool` (lazily populated) and then
//! verifies the pool is `POOL_STATE_INIT` before trusting `base/end`
//! pointers. Lookups for pointers in not-yet-inited pool ranges are
//! treated as "not ours" and fall through to block/va_alloc dispatch.
//!
//! # Concurrency
//!
//! - Hot path (already-inited pool): Acquire load + existing per-pool
//!   spinlock. No extra lock.
//! - Init path (first alloc for a subpool): global `init_lock`
//!   serialises the `addr_to_pool` scan + `VirtualAlloc` + slot claim
//!   sequence. Only paid once per subpool for the lifetime of the
//!   process.

use super::geometry::{NUM_POOL_CLASSES, POOL_DESC, POOL_MAX_SIZE, PoolDesc};

use std::cell::UnsafeCell;
use std::ptr::{self, null_mut};
use std::sync::Mutex;
use std::sync::atomic::{
    AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

use libc::c_void;
use libpsycho::os::windows::winapi::virtual_release;

use super::mapping;

// Per-pool lifecycle states. Enables lazy VA reservation: the pool
// transitions NotInit -> Initing -> Init on success. Resource failures are
// retryable on the watchdog generation; structural failures are permanent.
// This avoids poisoning a descriptor forever after transient VAS pressure.
const POOL_STATE_NOT_INIT: u8 = 0;
const POOL_STATE_INITING: u8 = 1;
const POOL_STATE_INIT: u8 = 2;
const POOL_STATE_RETRYABLE: u8 = 3;
const POOL_STATE_PERMANENT: u8 = 4;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Reservation alignment. One independently reserved slab is also the commit
/// unit, eliminating the multi-megabyte uncommitted tails observed after long
/// transition-heavy sessions.
pub const POOL_ALIGN: usize = 0x0010_0000; // 1 MB
const POOL_ALIGN_BITS: u32 = 20;
const POOL_SUBPOOL_SIZE: u32 = POOL_ALIGN as u32;

/// Extra exact-size capacity available after a class's normal reservation is
/// full. Descriptors are free until first use. The 8-byte class gets a larger
/// share because real large-modlist loads exceed eight million tiny cells;
/// every other class retains five lazy overflow slabs.
const DEFAULT_OVERFLOW_SUBPOOLS: usize = 5;
const TINY_CELL_OVERFLOW_SUBPOOLS: usize = 16;

/// Soft diagnostic threshold for overflow reservations. It must not reject a
/// class solely because unrelated classes happened to reserve first.
const OVERFLOW_RESERVATION_SOFT_LIMIT: usize = 256 * 1024 * 1024;

static OVERFLOW_USER_RESERVED_BYTES: AtomicUsize = AtomicUsize::new(0);
static OVERFLOW_METADATA_RESERVED_BYTES: AtomicUsize = AtomicUsize::new(0);
static OVERFLOW_REFUSALS: AtomicU64 = AtomicU64::new(0);
static RESERVATION_RETRY_GENERATION: AtomicU32 = AtomicU32::new(1);

const CLASS_STATE_EXHAUSTED: u32 = 1;
const CLASS_STATE_GENERATION_STEP: u32 = 2;

/// Growth unit. Each time a pool runs out of committed virgin cells and has
/// no returned cell to reuse, it commits one more block.
const POOL_BLOCK_SIZE: usize = 0x0010_0000; // 1 MB

/// Size-to-pool lookup length. Index = `(size + 3) >> 2`.
const SIZE_LOOKUP_LEN: usize = (POOL_MAX_SIZE >> 2) + 1;

/// Address-to-pool lookup length. Covers 4 GB of user VA at 1 MB
/// granularity, more than the 3 GB LAA ceiling needs.
const ADDR_LOOKUP_LEN: usize = 4096;

const NO_CLASS: u8 = u8::MAX;
const NO_POOL: u16 = u16::MAX;

#[cold]
fn log_overflow_refusal(class_index: u8, item_size: u32, free_vas: usize) {
    let count = OVERFLOW_REFUSALS.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        log::warn!(
            "[POOL] Refused an overflow allocation for class #{} ({}B): vas_pressure, {}MB free, {} total refused",
            class_index,
            item_size,
            free_vas / super::vas::MB,
            count,
        );
    }
}

// ---------------------------------------------------------------------------
// Pool descriptors (static)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReserveResult {
    Ready,
    Retryable,
    Permanent,
}

enum GrowResult {
    Grown,
    Full,
    CommitFailed,
}

enum PoolAllocResult {
    Allocated(*mut u8),
    Full,
    CommitFailed,
}

enum InitResult {
    Ready,
    Unavailable,
    ResourceFailure,
}

enum ClassAllocResult {
    Allocated(*mut c_void),
    Exhausted,
    ResourceFailure,
}

const fn subpool_count_for(max_size: u32) -> usize {
    let full = max_size / POOL_SUBPOOL_SIZE;
    let extra = if max_size.is_multiple_of(POOL_SUBPOOL_SIZE) {
        0
    } else {
        1
    };
    (full + extra) as usize
}

/// Count the concrete subpools expanded from `POOL_DESC`.
const fn count_base_pools() -> usize {
    let mut n = 0usize;
    let mut i = 0;
    while i < POOL_DESC.len() {
        n += subpool_count_for(POOL_DESC[i].max_size);
        i += 1;
    }
    n
}

const NUM_BASE_POOLS: usize = NUM_POOL_CLASSES;
const NUM_BASE_SUBPOOLS: usize = count_base_pools();

const fn overflow_subpool_count(class_index: usize) -> usize {
    if class_index == 0 {
        TINY_CELL_OVERFLOW_SUBPOOLS
    } else {
        DEFAULT_OVERFLOW_SUBPOOLS
    }
}

const fn count_overflow_pools() -> usize {
    let mut count = 0usize;
    let mut class_index = 0usize;
    while class_index < NUM_BASE_POOLS {
        count += overflow_subpool_count(class_index);
        class_index += 1;
    }
    count
}

const NUM_OVERFLOW_SUBPOOLS: usize = count_overflow_pools();
const NUM_TOTAL_POOLS: usize = NUM_BASE_SUBPOOLS + NUM_OVERFLOW_SUBPOOLS;
const _: () = assert!(NUM_TOTAL_POOLS < NO_POOL as usize);

// ---------------------------------------------------------------------------
// FreeLink: out-of-band returned-cell list node
// ---------------------------------------------------------------------------

/// One entry in the pool's freed-cell array. Each cell position has a
/// corresponding `FreeLink`, but virgin cells are handed out by index and
/// never linked. The `next` field only forms a list of cells that were
/// actually returned by the game.
///
/// State encoding:
/// - `next == NULL`: issued and allocated, not on the free list
/// - `next == FREE_LINK_TAIL`: free and at the tail of the freelist
/// - otherwise: free and linked to the next freelist node
///
/// Virgin entries are also zero-filled, but `next_virgin_cell` excludes them
/// from live/free classification until the corresponding cell is issued.
///
/// The link array is completely disjoint from user cell memory, so
/// freeing a cell does not touch the cell's bytes.
#[repr(C)]
struct FreeLink {
    next: *mut FreeLink,
}

/// Invalid aligned pointer used as the freelist tail marker.
///
/// A NULL `next` marks an allocated cell. Without a distinct tail marker,
/// a double-free of the tail cell is indistinguishable from freeing an
/// allocated cell and can create a self-loop, eventually handing the same
/// cell out twice.
const FREE_LINK_TAIL: *mut FreeLink = std::ptr::dangling_mut::<FreeLink>();

#[derive(Copy, Clone, Debug)]
pub struct PoolPtrInfo {
    pub pool_index: u16,
    pub item_size: u32,
    pub cell_index: usize,
    pub cell_start: usize,
    pub offset: usize,
    pub committed: bool,
    pub issued: bool,
    pub is_free: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolTaskPinResult {
    NotOwned,
    Rejected(i32),
    Pinned(i32),
}

#[derive(Clone, Copy, Default)]
pub struct PoolClassUsage {
    pub class_index: u8,
    pub item_size: u32,
    pub live_cells: usize,
    pub committed_bytes: usize,
    pub reserved_bytes: usize,
}

// ---------------------------------------------------------------------------
// Pool
// ---------------------------------------------------------------------------

struct Pool {
    item_size: u32,
    max_size: u32,
    max_cell_count: u32,
    class_index: u8,
    subpool_index: u8,
    subpool_count: u8,
    overflow: bool,

    /// VA reservation base (POOL_ALIGN-aligned). NULL until `state`
    /// reaches `POOL_STATE_INIT` (lazy reservation).
    base: UnsafeCell<*mut u8>,
    /// End of the committed prefix within the reservation. NULL until lazy
    /// initialization completes.
    committed_end: UnsafeCell<*mut u8>,
    /// End of reservation (base + max_size). NULL until lazy init.
    end: UnsafeCell<*mut u8>,

    /// Reserved out-of-band link array (one `FreeLink` per possible cell).
    /// Pages are committed with the matching user-memory prefix. NULL until
    /// lazy initialization.
    cell_links: UnsafeCell<*mut FreeLink>,
    /// Head of the list containing only cells returned by `free`.
    free_head: UnsafeCell<*mut FreeLink>,
    /// Tail of the returned-cell list. FIFO reuse spreads allocations across
    /// the released working set instead of immediately recycling the most
    /// recently destroyed engine object.
    free_tail: UnsafeCell<*mut FreeLink>,
    /// First cell never returned to the game. All lower indices have been
    /// issued at least once and therefore have meaningful link state.
    next_virgin_cell: UnsafeCell<u32>,
    /// Number of complete cells backed by committed user and metadata pages.
    committed_cell_count: UnsafeCell<u32>,
    /// The user reservation was committed when it was created. `grow` then
    /// publishes the same prefix without another commit call.
    user_precommitted: UnsafeCell<bool>,
    /// The link reservation was committed when it was created.
    metadata_precommitted: UnsafeCell<bool>,

    /// Diagnostics: live cell count.
    live_cells: AtomicU32,
    /// Commit high-water mark in bytes (distance from base to committed_end).
    committed_bytes: AtomicU32,
    /// Committed out-of-band `FreeLink` metadata.
    metadata_bytes: AtomicU32,

    /// Pool index (for diagnostics).
    index: u16,

    /// Per-pool lifecycle state. Start: `POOL_STATE_NOT_INIT`. First
    /// alloc flips NotInit -> Initing -> Init (or Failed). Checked
    /// on every alloc and on every `pool_from_addr` lookup so that
    /// not-yet-inited pools don't match spurious pointers.
    state: AtomicU8,

    /// Watchdog generation in which the most recent retryable reservation
    /// failure occurred. Prevents a failed class from rescanning VAS on every
    /// allocation request.
    retry_generation: AtomicU32,

    /// Per-pool spinlock. Normal alloc/free and pool refill are constant-work
    /// under this lock; refill performs bounded VirtualAlloc calls but never
    /// walks every cell in a committed chunk.
    /// Lazy-init winner also holds the global `INIT_LOCK` to serialise
    /// addr_to_pool claim + VirtualAlloc against other pools' init.
    lock: AtomicU32,
}

// SAFETY: Descriptor fields are immutable after publication. The winning
// initializer writes reservation bounds and storage before the release store
// of INIT. All later commit and queue mutations take the pool lock, and
// telemetry counters are atomic. The bounds remain immutable after INIT.
unsafe impl Send for Pool {}
unsafe impl Sync for Pool {}

struct PoolLock<'a>(&'a AtomicU32);

impl Drop for PoolLock<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.store(0, Ordering::Release);
    }
}

impl Pool {
    const fn empty() -> Self {
        Self {
            item_size: 0,
            max_size: 0,
            max_cell_count: 0,
            class_index: 0,
            subpool_index: 0,
            subpool_count: 0,
            overflow: false,
            base: UnsafeCell::new(ptr::null_mut()),
            committed_end: UnsafeCell::new(ptr::null_mut()),
            end: UnsafeCell::new(ptr::null_mut()),
            cell_links: UnsafeCell::new(ptr::null_mut()),
            free_head: UnsafeCell::new(ptr::null_mut()),
            free_tail: UnsafeCell::new(ptr::null_mut()),
            next_virgin_cell: UnsafeCell::new(0),
            committed_cell_count: UnsafeCell::new(0),
            user_precommitted: UnsafeCell::new(false),
            metadata_precommitted: UnsafeCell::new(false),
            live_cells: AtomicU32::new(0),
            committed_bytes: AtomicU32::new(0),
            metadata_bytes: AtomicU32::new(0),
            index: 0,
            state: AtomicU8::new(POOL_STATE_NOT_INIT),
            retry_generation: AtomicU32::new(0),
            lock: AtomicU32::new(0),
        }
    }

    /// Populate an unpublished descriptor before reserving any subpool memory.
    fn assign_descriptor(
        &mut self,
        pool_idx: u16,
        class_idx: u8,
        desc: &PoolDesc,
        subpool_idx: u8,
        subpool_count: u8,
        overflow: bool,
    ) {
        let max_size = if overflow {
            POOL_SUBPOOL_SIZE
        } else {
            let used_before = subpool_idx as u32 * POOL_SUBPOOL_SIZE;
            desc.max_size
                .saturating_sub(used_before)
                .min(POOL_SUBPOOL_SIZE)
        };
        self.item_size = desc.item_size;
        self.max_size = max_size;
        self.max_cell_count = max_size / desc.item_size;
        self.class_index = class_idx;
        self.subpool_index = subpool_idx;
        self.subpool_count = subpool_count;
        self.overflow = overflow;
        self.index = pool_idx;
    }

    #[inline]
    fn is_inited(&self) -> bool {
        self.state.load(Ordering::Acquire) == POOL_STATE_INIT
    }

    #[inline]
    fn acquire(&self) -> PoolLock<'_> {
        loop {
            if self
                .lock
                .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return PoolLock(&self.lock);
            }
            while self.lock.load(Ordering::Relaxed) != 0 {
                std::hint::spin_loop();
            }
        }
    }

    /// Install the reservation selected by the heap before it publishes slots.
    ///
    /// `user_committed` and `metadata_committed` report whether each complete
    /// mapping was committed when reserved.
    ///
    /// SAFETY: The caller owns the pool's INITING state and both mappings.
    /// No allocation or lookup may access the storage before INIT is published.
    unsafe fn install_reservation(
        &self,
        base: *mut u8,
        links: *mut FreeLink,
        user_committed: bool,
        metadata_committed: bool,
    ) {
        unsafe {
            *self.base.get() = base;
            *self.committed_end.get() = base;
            *self.end.get() = base.add(self.max_size as usize);
            *self.cell_links.get() = links;
            *self.user_precommitted.get() = user_committed;
            *self.metadata_precommitted.get() = metadata_committed;
        }
        // Empty descriptors already have an empty queue and zero committed
        // counters. Reservation failures occur before this operation.
    }

    /// Convert a FreeLink pointer (inside cell_links array) to the
    /// matching user cell address inside the pool's VA range.
    #[inline]
    unsafe fn link_to_cell(&self, link: *mut FreeLink) -> *mut u8 {
        let links = unsafe { *self.cell_links.get() };
        let link_idx = (link as usize - links as usize) / std::mem::size_of::<FreeLink>();
        unsafe { (*self.base.get()).add(link_idx * self.item_size as usize) }
    }

    /// Convert a user cell address to the matching `FreeLink` pointer.
    #[inline]
    unsafe fn cell_to_link(&self, cell: *mut u8) -> *mut FreeLink {
        let base = unsafe { *self.base.get() };
        let cell_idx = (cell as usize - base as usize) / self.item_size as usize;
        unsafe { (*self.cell_links.get()).add(cell_idx) }
    }

    /// Commit one more `POOL_BLOCK_SIZE` prefix from the reservation.
    /// Caller holds the pool lock.
    ///
    /// Metadata pages are committed before the matching user pages. State is
    /// published only after both commits succeed, so a failed user commit can
    /// be retried safely. A range committed with its reservation needs no call;
    /// the prefix and counters advance on the same schedule. Virgin cells need
    /// no initialization: committed metadata pages are zero-filled and a zero
    /// link becomes the live-cell state when its virgin cell is issued.
    unsafe fn grow(&self) -> GrowResult {
        let (block_start, end) = unsafe { (*self.committed_end.get(), *self.end.get()) };
        if block_start >= end {
            return GrowResult::Full;
        }

        let remaining = end as usize - block_start as usize;
        let commit_size = remaining.min(POOL_BLOCK_SIZE);
        let new_committed_end = unsafe { block_start.add(commit_size) };
        let committed_user_bytes =
            new_committed_end as usize - unsafe { *self.base.get() } as usize;
        let committed_cell_count =
            (committed_user_bytes / self.item_size as usize).min(self.max_cell_count as usize);
        let metadata_required =
            (committed_cell_count * std::mem::size_of::<FreeLink>()).div_ceil(0x1000) * 0x1000;
        let metadata_committed = self.metadata_bytes.load(Ordering::Relaxed) as usize;

        if metadata_required > metadata_committed && !unsafe { *self.metadata_precommitted.get() } {
            let metadata_delta = metadata_required - metadata_committed;
            let metadata_start = unsafe {
                ((*self.cell_links.get()) as *mut u8).add(metadata_committed) as *const c_void
            };
            let metadata_commit = unsafe { mapping::commit(metadata_start, metadata_delta) };
            if metadata_commit.is_null() {
                log::error!(
                    "[POOL] Metadata commit failed: pool={} item_size={} addr=0x{:08x} size={}",
                    self.index,
                    self.item_size,
                    metadata_start as usize,
                    metadata_delta,
                );
                return GrowResult::CommitFailed;
            }
        }
        if metadata_required > metadata_committed {
            self.metadata_bytes
                .store(metadata_required as u32, Ordering::Relaxed);
        }

        if !unsafe { *self.user_precommitted.get() }
            && unsafe { mapping::commit(block_start as *const c_void, commit_size) }.is_null()
        {
            log::error!(
                "[POOL] Commit failed: pool={} item_size={} addr=0x{:08x} size={}",
                self.index,
                self.item_size,
                block_start as usize,
                commit_size,
            );
            return GrowResult::CommitFailed;
        }

        unsafe {
            *self.committed_end.get() = new_committed_end;
            *self.committed_cell_count.get() = committed_cell_count as u32;
        }
        self.committed_bytes
            .fetch_add(commit_size as u32, Ordering::Relaxed);

        GrowResult::Grown
    }

    /// Fast path allocation. Reuse returned cells in release order before
    /// advancing through the committed virgin-cell prefix.
    ///
    /// SAFETY: The caller has acquired INIT and holds the pool lock.
    unsafe fn alloc(&self) -> PoolAllocResult {
        let head = unsafe { *self.free_head.get() };
        let cell = if !head.is_null() {
            unsafe {
                let next = (*head).next;
                *self.free_head.get() = if next == FREE_LINK_TAIL {
                    *self.free_tail.get() = null_mut();
                    null_mut()
                } else {
                    next
                };
                (*head).next = null_mut();
                self.link_to_cell(head)
            }
        } else {
            let virgin = unsafe { &mut *self.next_virgin_cell.get() };
            if *virgin >= unsafe { *self.committed_cell_count.get() } {
                match unsafe { self.grow() } {
                    GrowResult::Grown => {}
                    GrowResult::Full => return PoolAllocResult::Full,
                    GrowResult::CommitFailed => return PoolAllocResult::CommitFailed,
                }
            }
            if *virgin >= unsafe { *self.committed_cell_count.get() } {
                return PoolAllocResult::Full;
            }
            let cell_index = *virgin as usize;
            *virgin += 1;
            unsafe { (*self.base.get()).add(cell_index * self.item_size as usize) }
        };

        self.live_cells.fetch_add(1, Ordering::Relaxed);
        PoolAllocResult::Allocated(cell)
    }

    /// Fast path free: append a cell to the returned-cell queue. No writes to
    /// cell data.
    ///
    /// # Known latent crash: BSTreeNode C0000417
    ///
    /// Immediate LIFO reuse is NVHR-style and matches vanilla SBM, but the
    /// game's PDD processing order does not match that assumption for
    /// BSTreeNode/NiRefObject chains. Observed crash chain (exactly the
    /// pattern in analysis/ghidra/output/memory/havok_gc_thread_analysis.txt
    /// and memory note project_bstreenode_crash_chain.md):
    ///
    ///   1. Cell transition queues BSTreeNode to PDD NiNode queue.
    ///   2. Per-frame PDD (10-20 entries/frame) plus the optional periodic
    ///      Stage 4 drain the queue. Stage 4 can free a child
    ///      NiRefObject before the parent BSTreeNode is processed within
    ///      the same Stage 4 call.
    ///   3. Because this freelist is LIFO with zero reuse cooldown, the
    ///      very next alloc for the same size class pops the just-freed
    ///      cell and the caller writes new content into it.
    ///   4. Parent BSTreeNode destructor (via FUN_00CFCC2C) walks its
    ///      child list, dereferences the overwritten cell -> RefCount:0
    ///      or garbage vtable -> CRT invalid-parameter fastfail (C0000417)
    ///      around 0x00EC7C62.
    ///
    /// Confirmed repro: 2026-04-18 18:22, Playtime 4:56 (~47 min real
    /// time), CrashLogger 2026-04-18-18-32-08.log. Stack classes:
    /// BSTreeNode (refcount=0), BSTreeModel, BSFadeNode "RockCanyon12".
    /// Model: "\WastelandUndergrowth01.spt". Trigger: [OOM] Stage 4 ->
    /// 5: done=1 freed=704KB at 15:32:07.240, crash 982 ms later at
    /// 15:32:08.222.
    ///
    /// # Why this was not caught sooner
    ///
    /// The latent bug dates from commit 35a326b ("grand allocator re-write")
    /// which replaced slab.rs with pool.rs and dropped the zombie-safety
    /// mechanism. The prior slab had a narrower DESTRUCTION_FREEZE flag
    /// that skipped cold-list reuse during Stage 5 (cell unload). Before
    /// the slab, an even older design used a 2-epoch quarantine that
    /// protected this exact chain (see memory note
    /// project_bstreenode_crash_chain.md and project_epoch_quarantine.md).
    ///
    /// The crash is probabilistic: it needs Stage 4 to free a child and
    /// the very next alloc (same size class, same thread) to land on
    /// that cell before the parent is processed. Earlier runs on this
    /// new pool either ran shorter in real time or crashed first on
    /// other paths (d3d9 coc texture-load, Havok watchdog UAF, Havok
    /// AI Linear Task Thread 2 UAF). Each of those masked this crash
    /// by killing the process first. Once the masking crashes were
    /// removed, this one surfaced on a 47-minute stress run.
    ///
    /// # Known latent crash 2: JIP DoQueuedReferenceHook ragdoll NULL-bone
    ///
    /// Second instance of the same zombie-reuse family, different game
    /// code path. Observed 2026-04-18 19:36, Playtime 1:29 (ragdoll-
    /// heavy cell burst), CrashLogger.2026-04-18-19-36-18.log. Thread:
    /// main. EIP=0x00A6DF48, ESI=0x00000034, read fault at 0x34.
    ///
    /// Call chain:
    ///   main loop -> 0x0086E89C -> 0x00C3DD8E
    ///     -> jip_nvse DoQueuedReferenceHook
    ///       -> 0x0045211D -> 0x0056F8D4 -> 0x00931443 -> 0x00C7D866
    ///         -> 0x00C796F7 (Havok quaternion setup)
    ///           -> 0x00A6DF48 (FLD float ptr [ESI] with ESI=0x34)
    ///
    /// Stack classes: bhkRagdollController, bhkWorldM, Character "Enclave
    /// Soldier" (FormID 06023376) with NEED_TO_CHANGE_PROCESS flag,
    /// QueuedCharacter for same FormID. Pre-existing Ghidra analysis at
    /// analysis/ghidra/output/crash/crash_00A6DF48_analysis.txt.
    ///
    /// Mechanism from the decompiled caller FUN_00c79680 at +0x77:
    ///
    ///   FUN_00c74dd0(&local_80,
    ///                (float *)(*(int *)(local_94 +
    ///                          *(int *)(local_90 + 0xa4)) + 0x34));
    ///
    /// The ragdoll's bone-array entry (`*(int *)(local_94 + base)`) was
    /// NULL -- freed by our pool and reused (cell overwritten with new
    /// content) while the parent queued-reference was still holding a
    /// pointer to the array slot. Adding 0x34 to NULL gave ESI=0x34;
    /// the downstream FLD [ESI] took the AV.
    ///
    /// Correlates with a 10-second cascade of mid-size pool exhausts
    /// (2048 B, 3072 B, 3584 B) that started ~10 s before the crash,
    /// increasing the reuse-rate for those classes. Ragdoll bone data
    /// lives in this size range.
    ///
    /// # Known latent crash 3: Process::LowProcess dead-actor
    ///
    /// Third instance. 2026-04-18 17:47, 2:22 play, Giant Soldier Ant
    /// with HAVOK_DEATH + NEED_TO_CHANGE_PROCESS. Crash inside a replaced
    /// LowProcess virtual while walking a process-migration pointer chain;
    /// same pattern (parent still referencing freed-and-reused child).
    /// CrashLogger.2026-04-18-17-47-55.log.
    ///
    /// # Current status
    ///
    /// A general reuse cooldown or epoch quarantine conflicts with the
    /// allocator's bounded pool budget and has no proven engine epoch. A
    /// scoped PDD freeze experiment was removed after playtesting showed it
    /// could hang the game faster. FIFO keeps immediate capacity reuse and
    /// untouched zombie bytes while maximizing reuse distance within the
    /// class; specific engine guards remain responsible for stale pointers
    /// that outlive the complete returned-cell queue.
    ///
    /// SAFETY: The caller holds the lock and has validated the exact cell
    /// start in the committed, issued prefix.
    unsafe fn free(&self, cell: *mut u8) -> bool {
        let link = unsafe { self.cell_to_link(cell) };
        unsafe {
            // Double-free guard: free cells always have either a real
            // next pointer or FREE_LINK_TAIL. Allocated cells are the
            // only cells with NULL next.
            if !(*link).next.is_null() {
                log::error!(
                    "[POOL] Double-free ignored: pool={} cell={:p}",
                    self.index,
                    cell,
                );
                return false;
            }
            (*link).next = FREE_LINK_TAIL;
            if (*self.free_head.get()).is_null() {
                *self.free_head.get() = link;
            } else {
                let tail = *self.free_tail.get();
                debug_assert!(!tail.is_null());
                (*tail).next = link;
            }
            *self.free_tail.get() = link;
        }
        self.live_cells.fetch_sub(1, Ordering::Relaxed);
        true
    }

    /// Return true if `addr` is inside this pool's reservation.
    ///
    /// SAFETY: The caller has acquired INIT for this pool.
    #[inline]
    unsafe fn contains(&self, addr: *const c_void) -> bool {
        let a = addr as usize;
        unsafe { a >= *self.base.get() as usize && a < *self.end.get() as usize }
    }

    /// Inspect one pool cell while the caller holds `self.lock`.
    unsafe fn ptr_info_locked(&self, addr: *const c_void) -> Option<PoolPtrInfo> {
        if !unsafe { self.contains(addr) } {
            return None;
        }

        let addr = addr as usize;
        let base = unsafe { *self.base.get() } as usize;
        let cell_offset = addr - base;
        let cell_index = cell_offset / self.item_size as usize;
        if cell_index >= self.max_cell_count as usize {
            return None;
        }

        let cell_start = base + cell_index * self.item_size as usize;
        let committed = cell_index < unsafe { *self.committed_cell_count.get() } as usize;
        let issued = cell_index < unsafe { *self.next_virgin_cell.get() } as usize;
        let link = unsafe { (*self.cell_links.get()).add(cell_index) };
        Some(PoolPtrInfo {
            pool_index: self.index,
            item_size: self.item_size,
            cell_index,
            cell_start,
            offset: addr - cell_start,
            committed,
            issued,
            // Never inspect metadata for an unissued cell. Its page is
            // committed, but it has not yet become allocator-visible state.
            is_free: issued && unsafe { !(*link).next.is_null() },
        })
    }

    unsafe fn pin_task_refcount_locked(&self, task: *mut c_void) -> PoolTaskPinResult {
        let Some(info) = (unsafe { self.ptr_info_locked(task) }) else {
            return PoolTaskPinResult::Rejected(0);
        };
        if !info.committed
            || !info.issued
            || info.offset != 0
            || info.item_size < 12
            || info.is_free
        {
            return PoolTaskPinResult::Rejected(0);
        }

        let refcount = unsafe { &*((info.cell_start + 8) as *const AtomicI32) };
        let mut current = refcount.load(Ordering::Acquire);
        loop {
            if current <= 0 || current == i32::MAX {
                return PoolTaskPinResult::Rejected(current);
            }
            match refcount.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return PoolTaskPinResult::Pinned(current),
                Err(observed) => current = observed,
            }
        }
    }

    unsafe fn tombstone_free_cell(
        &self,
        ptr: *mut c_void,
        vtable: usize,
        refcount: i32,
    ) -> Option<PoolPtrInfo> {
        let info = unsafe { self.ptr_info_locked(ptr)? };
        if !info.committed || !info.issued || info.offset != 0 || info.item_size < 12 {
            return None;
        }
        if !info.is_free {
            return None;
        }

        unsafe {
            ptr::write_unaligned(info.cell_start as *mut usize, vtable);
            ptr::write_unaligned((info.cell_start + 8) as *mut i32, refcount);
        }

        Some(info)
    }
}

// ---------------------------------------------------------------------------
// PoolHeap: singleton
// ---------------------------------------------------------------------------

pub struct PoolHeap {
    pools: [Pool; NUM_TOTAL_POOLS],
    /// First concrete subpool index for each size class.
    class_start: [u16; NUM_BASE_POOLS],
    /// Number of concrete subpools for each size class.
    class_count: [u8; NUM_BASE_POOLS],
    /// Allocation starts here for each class. Updated on successful
    /// alloc/free so hot paths avoid walking full subpools.
    class_hint: [AtomicU8; NUM_BASE_POOLS],
    /// Per-class bounded-capacity refusals. Updated only on failure.
    class_exhaustions: [AtomicU64; NUM_BASE_POOLS],
    /// Versioned per-class exhaustion cache. Bit zero is the cached failure;
    /// upper bits change on every free or retry generation. A failure CAS can
    /// therefore never overwrite a concurrent free notification.
    class_state: [AtomicU32; NUM_BASE_POOLS],
    /// size_to_class[(size + 3) >> 2] = class index, or NO_CLASS if size
    /// exceeds POOL_MAX_SIZE. Filled at heap create; independent of
    /// per-subpool reservation state.
    size_to_class: [u8; SIZE_LOOKUP_LEN],
    /// addr_to_pool[ptr >> POOL_ALIGN_BITS] = pool index, or NO_POOL
    /// if no pool actually reserved that slot. Populated lazily by
    /// `lazy_init_pool` as individual pools come online; entries are
    /// guarded by `INIT_LOCK`.
    ///
    /// Uses `AtomicU16` so readers on the alloc/free hot path can load
    /// without locking. Writers (lazy init) hold `INIT_LOCK` to
    /// serialise slot claims.
    addr_to_pool: [AtomicU16; ADDR_LOOKUP_LEN],
    /// Serialises the "scan free slots + VirtualAlloc + claim slots"
    /// sequence across concurrent lazy-init attempts on different
    /// pools. Not taken on the alloc/free hot paths -- only on the
    /// first alloc for a not-yet-inited size class.
    init_lock: Mutex<()>,
}

unsafe impl Send for PoolHeap {}
unsafe impl Sync for PoolHeap {}

impl PoolHeap {
    /// Create the heap shell. Assigns subpool descriptors and the
    /// size_to_class lookup, but does NOT reserve any VA. Individual
    /// subpools reserve their VA lazily on first alloc via
    /// `ensure_pool_inited` / `lazy_init_pool`. This keeps our startup
    /// VA footprint near zero, matching vanilla SBM's grow-on-demand
    /// behaviour instead of stealing the game's working budget.
    fn create() -> Option<Box<Self>> {
        let mut heap = Box::new(PoolHeap {
            pools: std::array::from_fn(|_| Pool::empty()),
            class_start: [NO_POOL; NUM_BASE_POOLS],
            class_count: [0; NUM_BASE_POOLS],
            class_hint: std::array::from_fn(|_| AtomicU8::new(0)),
            class_exhaustions: std::array::from_fn(|_| AtomicU64::new(0)),
            class_state: std::array::from_fn(|_| AtomicU32::new(0)),
            size_to_class: [NO_CLASS; SIZE_LOOKUP_LEN],
            addr_to_pool: std::array::from_fn(|_| AtomicU16::new(NO_POOL)),
            init_lock: Mutex::new(()),
        });

        // Expand normal class capacity and append dormant overflow
        // descriptors. No descriptor reserves VA until first use.
        let mut pool_idx = 0usize;
        for (class_idx, desc) in POOL_DESC.iter().enumerate() {
            let base_count = subpool_count_for(desc.max_size);
            let count = base_count + overflow_subpool_count(class_idx);
            heap.class_start[class_idx] = pool_idx as u16;
            heap.class_count[class_idx] = count as u8;
            for subpool_idx in 0..count {
                let Some(pool) = heap.pools.get_mut(pool_idx) else {
                    log::error!(
                        "[POOL] Descriptor expansion exceeded {} configured pools",
                        NUM_TOTAL_POOLS
                    );
                    return None;
                };
                pool.assign_descriptor(
                    pool_idx as u16,
                    class_idx as u8,
                    desc,
                    subpool_idx as u8,
                    count as u8,
                    subpool_idx >= base_count,
                );
                pool_idx += 1;
            }
        }

        if pool_idx != NUM_TOTAL_POOLS {
            log::error!(
                "[POOL] Descriptor expansion produced {} pools, expected {}",
                pool_idx,
                NUM_TOTAL_POOLS
            );
            return None;
        }

        // Build size_to_class lookup.
        // Independent of reservation state; populated once at create().
        for (class_idx, desc) in POOL_DESC.iter().enumerate() {
            let upper = (desc.item_size as usize >> 2).min(SIZE_LOOKUP_LEN - 1);
            let mut i = upper;
            while i > 0 && heap.size_to_class[i] == NO_CLASS {
                heap.size_to_class[i] = class_idx as u8;
                i -= 1;
            }
            if i == 0 && heap.size_to_class[0] == NO_CLASS {
                heap.size_to_class[0] = class_idx as u8;
            }
        }

        log::info!(
            "[POOL] Pool allocator ready: {} size classes, {} base + {} overflow subpools up to {}MB (overflow soft cap {}MB), 0MB reserved upfront",
            NUM_BASE_POOLS,
            NUM_BASE_SUBPOOLS,
            NUM_OVERFLOW_SUBPOOLS,
            POOL_ALIGN / 1024 / 1024,
            OVERFLOW_RESERVATION_SOFT_LIMIT / 1024 / 1024,
        );

        Some(heap)
    }

    /// First-alloc hook. Ensures pool at `idx` is in `INIT` state.
    ///
    /// Fast path: a single `Acquire` load; no lock taken if already
    /// initialised. Slow path (first alloc for this subpool) takes the
    /// global `init_lock` while it scans slots + `VirtualAlloc`s +
    /// claims `addr_to_pool` entries. Concurrent initialisers on
    /// DIFFERENT pools spin-wait; after one pool finishes, the next
    /// proceeds.
    fn ensure_pool_inited(&self, idx: usize) -> InitResult {
        let state = self.pools[idx].state.load(Ordering::Acquire);
        match state {
            POOL_STATE_INIT => InitResult::Ready,
            POOL_STATE_PERMANENT => InitResult::Unavailable,
            POOL_STATE_RETRYABLE
                if self.pools[idx].retry_generation.load(Ordering::Relaxed)
                    == RESERVATION_RETRY_GENERATION.load(Ordering::Acquire) =>
            {
                InitResult::ResourceFailure
            }
            _ => self.lazy_init_pool(idx),
        }
    }

    #[cold]
    fn lazy_init_pool(&self, idx: usize) -> InitResult {
        loop {
            let state = self.pools[idx].state.load(Ordering::Acquire);
            let retry_generation = RESERVATION_RETRY_GENERATION.load(Ordering::Acquire);
            match state {
                POOL_STATE_INIT => return InitResult::Ready,
                POOL_STATE_PERMANENT => return InitResult::Unavailable,
                POOL_STATE_RETRYABLE
                    if self.pools[idx].retry_generation.load(Ordering::Relaxed)
                        == retry_generation =>
                {
                    return InitResult::ResourceFailure;
                }
                POOL_STATE_INITING => {
                    while self.pools[idx].state.load(Ordering::Acquire) == POOL_STATE_INITING {
                        std::hint::spin_loop();
                    }
                    continue;
                }
                POOL_STATE_NOT_INIT | POOL_STATE_RETRYABLE => {}
                _ => return InitResult::Unavailable,
            }

            match self.pools[idx].state.compare_exchange(
                state,
                POOL_STATE_INITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(_) => continue,
            }
        }

        let result = self.do_reserve(idx);
        let state = match result {
            ReserveResult::Ready => POOL_STATE_INIT,
            ReserveResult::Retryable => {
                self.pools[idx].retry_generation.store(
                    RESERVATION_RETRY_GENERATION.load(Ordering::Acquire),
                    Ordering::Relaxed,
                );
                POOL_STATE_RETRYABLE
            }
            ReserveResult::Permanent => POOL_STATE_PERMANENT,
        };
        self.pools[idx].state.store(state, Ordering::Release);
        match result {
            ReserveResult::Ready => InitResult::Ready,
            ReserveResult::Retryable => InitResult::ResourceFailure,
            ReserveResult::Permanent => InitResult::Unavailable,
        }
    }

    /// Reserve user VA and freed-cell metadata for pool `idx`. Caller must
    /// have just transitioned the pool to `POOL_STATE_INITING`.
    /// Takes `init_lock` for addr_to_pool coordination.
    fn do_reserve(&self, idx: usize) -> ReserveResult {
        let _guard = match self.init_lock.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };

        let pool = &self.pools[idx];
        let item_size = pool.item_size;
        let max_size = pool.max_size;
        let max_cell_count = pool.max_cell_count;
        let class_index = pool.class_index;
        let subpool_index = pool.subpool_index;
        let subpool_count = pool.subpool_count;
        let overflow = pool.overflow;
        let metadata_reserved_bytes =
            (max_cell_count as usize * std::mem::size_of::<FreeLink>()).div_ceil(0x1000) * 0x1000;

        if overflow {
            let overflow_user = OVERFLOW_USER_RESERVED_BYTES.load(Ordering::Relaxed);
            let overflow_metadata = OVERFLOW_METADATA_RESERVED_BYTES.load(Ordering::Relaxed);
            let overflow_total = overflow_user.saturating_add(overflow_metadata);
            let reservation_bytes = (max_size as usize).saturating_add(metadata_reserved_bytes);
            if overflow_total < OVERFLOW_RESERVATION_SOFT_LIMIT
                && overflow_total.saturating_add(reservation_bytes)
                    >= OVERFLOW_RESERVATION_SOFT_LIMIT
            {
                log::warn!(
                    "[POOL] Overflow reservation above its soft cap: {}MB in use, {}MB requested, cap {}MB",
                    overflow_total / 1024 / 1024,
                    reservation_bytes / 1024 / 1024,
                    OVERFLOW_RESERVATION_SOFT_LIMIT / 1024 / 1024,
                );
            }

            if let Err(free_vas) = super::vas::check_overflow_headroom(reservation_bytes) {
                log_overflow_refusal(class_index, item_size, free_vas);
                return ReserveResult::Retryable;
            }
        }

        let slots_needed = (max_size as usize).div_ceil(POOL_ALIGN);
        if slots_needed == 0 {
            log::error!(
                "[POOL] #{} item_size={} max_size={} < POOL_ALIGN",
                idx,
                item_size,
                max_size,
            );
            return ReserveResult::Permanent;
        }

        let mut reserved_base: *mut u8 = ptr::null_mut();
        let mut claim_slot: usize = 0;
        let mut default_tail_backing = false;
        let mut user_committed = false;

        // High-fit scan. The game, Havok, and D3D still make their own
        // contiguous VA reservations during streaming. Keeping gheap's
        // pool slabs high avoids consuming low/mid holes first.
        //
        // Leave slot 0 unused (NULL-looking pointers) and leave the
        // top slot unused so `base + max_size` stays representable
        // on 32-bit targets instead of wrapping to zero.
        if slots_needed + 1 >= ADDR_LOOKUP_LEN {
            log::error!(
                "[POOL] #{} lazy reserve failed: item_size={} max_size={}MB (reservation too large)",
                idx,
                item_size,
                max_size / 1024 / 1024,
            );
            return ReserveResult::Permanent;
        }

        // Reserve metadata before consuming a user range. The first grow()
        // commits every link page of a 1 MB subpool in this same allocation,
        // so one combined call replaces reserve plus commit. A commit failure
        // falls back to the reserve-only path and grow()'s lazy commit.
        let mut metadata_committed = true;
        let mut metadata_ptr = unsafe { mapping::reserve_commit(None, metadata_reserved_bytes) };
        if metadata_ptr.is_null() {
            metadata_committed = false;
            metadata_ptr = unsafe { mapping::reserve(None, metadata_reserved_bytes) };
        }
        if metadata_ptr.is_null() {
            log::error!(
                "[POOL] #{} link metadata reservation failed ({} KB)",
                idx,
                metadata_reserved_bytes / 1024,
            );
            return ReserveResult::Retryable;
        }

        let adopted = super::vanilla_large_heap::try_alloc_default_tail(
            max_size as usize,
            POOL_ALIGN,
            "pool",
            false,
        );
        if !adopted.is_null() {
            let adopted_addr = adopted as usize;
            let slot = adopted_addr >> POOL_ALIGN_BITS;
            let aligned = adopted_addr.is_multiple_of(POOL_ALIGN);
            let in_range = slot + slots_needed <= ADDR_LOOKUP_LEN;
            let mut clear = aligned && in_range;
            if clear {
                for s in slot..slot + slots_needed {
                    if self.addr_to_pool[s].load(Ordering::Relaxed) != NO_POOL {
                        clear = false;
                        break;
                    }
                }
            }
            if clear {
                reserved_base = adopted as *mut u8;
                claim_slot = slot;
                default_tail_backing = true;
            } else {
                log::error!(
                    "[POOL] #{} adopted Default-tail range rejected: base=0x{:08x} aligned={} slot={} slots_needed={} in_range={}",
                    idx,
                    adopted_addr,
                    aligned,
                    slot,
                    slots_needed,
                    in_range,
                );
            }
        }

        if reserved_base.is_null() {
            let mut slot: usize = ADDR_LOOKUP_LEN - slots_needed - 1;
            while slot > 0 {
                let mut clear = true;
                for s in slot..slot + slots_needed {
                    if self.addr_to_pool[s].load(Ordering::Relaxed) != NO_POOL {
                        clear = false;
                        break;
                    }
                }
                if clear
                    && super::address_index::range_overlaps_extent(
                        slot * POOL_ALIGN,
                        max_size as usize,
                    )
                {
                    clear = false;
                }
                if clear {
                    // The first grow() commits the whole subpool in this same
                    // allocation. An occupied candidate fails the combined
                    // call exactly as it fails a reservation; only another
                    // failure, such as the commit limit, retries reserve-only.
                    let hint = (slot * POOL_ALIGN) as *const c_void;
                    let mut committed = true;
                    let mut ptr = unsafe { mapping::reserve_commit(Some(hint), max_size as usize) };
                    if ptr.is_null() && !mapping::last_failure_was_address_conflict() {
                        committed = false;
                        ptr = unsafe { mapping::reserve(Some(hint), max_size as usize) };
                    }
                    if !ptr.is_null() && (ptr as usize) == slot * POOL_ALIGN {
                        reserved_base = ptr as *mut u8;
                        claim_slot = slot;
                        user_committed = committed;
                        break;
                    }
                    if !ptr.is_null() {
                        let _ = unsafe { virtual_release(ptr) };
                    }
                }
                slot -= 1;
            }
        }

        if reserved_base.is_null() {
            log::error!(
                "[POOL] #{} lazy reserve failed: item_size={} max_size={}MB (all scanned slots taken)",
                idx,
                item_size,
                max_size / 1024 / 1024,
            );
            let _ = unsafe { virtual_release(metadata_ptr) };
            return ReserveResult::Retryable;
        }

        // SAFETY: This thread owns INITING and both complete reservations.
        unsafe {
            pool.install_reservation(
                reserved_base,
                metadata_ptr.cast(),
                user_committed,
                metadata_committed,
            )
        };

        // Claim addr_to_pool slots. Readers on the hot path will see
        // our writes once state flips to INIT (Release pair in
        // `lazy_init_pool` with an Acquire load in `is_inited`).
        for s in claim_slot..claim_slot + slots_needed {
            self.addr_to_pool[s].store(idx as u16, Ordering::Relaxed);
        }

        if overflow {
            OVERFLOW_USER_RESERVED_BYTES.fetch_add(max_size as usize, Ordering::Relaxed);
            OVERFLOW_METADATA_RESERVED_BYTES.fetch_add(metadata_reserved_bytes, Ordering::Relaxed);
        }

        log::trace!(
            "[POOL] class #{} ({}B) subpool {}/{} (#{}) created: {}MB at 0x{:08x}..0x{:08x}, {}KB metadata, {}, overflow {}",
            class_index,
            item_size,
            subpool_index + 1,
            subpool_count,
            idx,
            max_size / 1024 / 1024,
            reserved_base as usize,
            reserved_base as usize + max_size as usize,
            metadata_reserved_bytes / 1024,
            if default_tail_backing {
                "default-tail"
            } else {
                "virtualalloc"
            },
            overflow,
        );

        ReserveResult::Ready
    }

    #[inline]
    fn pool_from_addr(&self, addr: *const c_void) -> Option<&Pool> {
        let slot = (addr as usize) >> POOL_ALIGN_BITS;
        if slot >= ADDR_LOOKUP_LEN {
            return None;
        }
        let p = self.addr_to_pool[slot].load(Ordering::Acquire);
        if p == NO_POOL {
            return None;
        }
        if p as usize >= NUM_TOTAL_POOLS {
            return None;
        }
        let pool = &self.pools[p as usize];
        // addr_to_pool may be populated before state reaches INIT, but
        // we only want to match inited pools (otherwise base/end might
        // still be NULL).
        if !pool.is_inited() {
            return None;
        }
        // Slot ownership is a coarse filter; verify the address falls
        // inside the pool's actual reservation (the slot could also
        // straddle the last POOL_ALIGN boundary beyond pool->end).
        if unsafe { pool.contains(addr) } {
            Some(pool)
        } else {
            None
        }
    }

    fn alloc_from_pool(&self, pool_idx: usize) -> PoolAllocResult {
        match self.ensure_pool_inited(pool_idx) {
            InitResult::Ready => {}
            InitResult::Unavailable => return PoolAllocResult::Full,
            InitResult::ResourceFailure => return PoolAllocResult::CommitFailed,
        }
        let pool = &self.pools[pool_idx];
        let _lock = pool.acquire();
        unsafe { pool.alloc() }
    }

    fn alloc_from_class(&self, class_idx: usize) -> ClassAllocResult {
        let start = self.class_start[class_idx] as usize;
        let count = self.class_count[class_idx] as usize;
        if count == 0 {
            return ClassAllocResult::Exhausted;
        }

        let mut hint = self.class_hint[class_idx].load(Ordering::Relaxed) as usize;
        if hint >= count {
            hint = 0;
        }

        for step in 0..count {
            let subpool_idx = (hint + step) % count;
            match self.alloc_from_pool(start + subpool_idx) {
                PoolAllocResult::Allocated(ptr) => {
                    self.class_hint[class_idx].store(subpool_idx as u8, Ordering::Relaxed);
                    return ClassAllocResult::Allocated(ptr as *mut c_void);
                }
                PoolAllocResult::Full => {}
                PoolAllocResult::CommitFailed => return ClassAllocResult::ResourceFailure,
            }
        }

        ClassAllocResult::Exhausted
    }

    pub fn alloc(&self, size: usize) -> *mut c_void {
        if size > POOL_MAX_SIZE {
            return null_mut();
        }
        let idx = (size + 3) >> 2;
        let class_idx = self.size_to_class[idx];
        if class_idx == NO_CLASS {
            return null_mut();
        }

        let class_idx_u = class_idx as usize;
        let class_state = self.class_state[class_idx_u].load(Ordering::Acquire);
        if class_state & CLASS_STATE_EXHAUSTED != 0 {
            return self.record_class_failure(size, class_idx_u, "cached");
        }
        let reason = match self.alloc_from_class(class_idx_u) {
            ClassAllocResult::Allocated(ptr) => return ptr,
            ClassAllocResult::Exhausted => "capacity",
            ClassAllocResult::ResourceFailure => "resource",
        };
        let _ = self.class_state[class_idx_u].compare_exchange(
            class_state,
            class_state | CLASS_STATE_EXHAUSTED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.record_class_failure(size, class_idx_u, reason)
    }

    #[inline]
    fn class_for_size(&self, size: usize) -> Option<(u8, u32)> {
        if size > POOL_MAX_SIZE {
            return None;
        }
        let class_index = self.size_to_class[(size + 3) >> 2];
        if class_index == NO_CLASS {
            return None;
        }
        Some((class_index, POOL_DESC[class_index as usize].item_size))
    }

    #[cold]
    fn record_class_failure(
        &self,
        size: usize,
        class_idx: usize,
        reason: &'static str,
    ) -> *mut c_void {
        let class_failures = self.class_exhaustions[class_idx].fetch_add(1, Ordering::Relaxed) + 1;
        if class_failures.is_power_of_two() {
            let total_failures = self.total_exhaustions();
            log::warn!(
                "[POOL] Refused {}B allocation from class #{} ({}B): {} ({} failures for this class, {} total)",
                size,
                class_idx,
                POOL_DESC[class_idx].item_size,
                reason,
                class_failures,
                total_failures,
            );
        }
        null_mut()
    }

    pub fn free(&self, ptr: *mut c_void) -> bool {
        let pool = match self.pool_from_addr(ptr as *const c_void) {
            Some(p) => p,
            None => return false,
        };
        let class_idx = pool.class_index as usize;
        let subpool_idx = pool.subpool_index;
        let freed = {
            let _lock = pool.acquire();
            match unsafe { pool.ptr_info_locked(ptr) } {
                Some(info) if info.committed && info.issued && info.offset == 0 => unsafe {
                    pool.free(info.cell_start as *mut u8)
                },
                Some(info) => {
                    log::error!(
                        "[POOL] Invalid free ignored: pool={} ptr={:p} offset={} committed={} issued={}",
                        info.pool_index,
                        ptr,
                        info.offset,
                        info.committed,
                        info.issued,
                    );
                    false
                }
                None => false,
            }
        };
        if !freed {
            return true;
        }
        self.class_hint[class_idx].store(subpool_idx, Ordering::Relaxed);
        Self::mark_class_available(&self.class_state[class_idx]);
        true
    }

    fn allow_reservation_retries(&self) {
        RESERVATION_RETRY_GENERATION.fetch_add(1, Ordering::AcqRel);
        for state in &self.class_state {
            Self::mark_class_available(state);
        }
    }

    fn mark_class_available(state: &AtomicU32) {
        let mut current = state.load(Ordering::Relaxed);
        loop {
            let next = current.wrapping_add(CLASS_STATE_GENERATION_STEP) & !CLASS_STATE_EXHAUSTED;
            match state.compare_exchange_weak(current, next, Ordering::Release, Ordering::Relaxed) {
                Ok(_) => return,
                Err(actual) => current = actual,
            }
        }
    }

    #[inline]
    fn size_if_owned(&self, ptr: *const c_void) -> Option<usize> {
        self.pool_from_addr(ptr).map(|pool| pool.item_size as usize)
    }

    pub fn ptr_info(&self, ptr: *const c_void) -> Option<PoolPtrInfo> {
        let pool = self.pool_from_addr(ptr)?;
        let _lock = pool.acquire();
        unsafe { pool.ptr_info_locked(ptr) }
    }

    pub fn pin_task_refcount(&self, task: *mut c_void) -> PoolTaskPinResult {
        let Some(pool) = self.pool_from_addr(task) else {
            return PoolTaskPinResult::NotOwned;
        };
        let _lock = pool.acquire();
        unsafe { pool.pin_task_refcount_locked(task) }
    }

    pub fn tombstone_free_cell(
        &self,
        ptr: *mut c_void,
        vtable: usize,
        refcount: i32,
    ) -> Option<PoolPtrInfo> {
        let pool = self.pool_from_addr(ptr)?;
        let _lock = pool.acquire();
        unsafe { pool.tombstone_free_cell(ptr, vtable, refcount) }
    }

    pub fn committed_bytes(&self) -> usize {
        self.pools
            .iter()
            .map(|p| p.committed_bytes.load(Ordering::Relaxed) as usize)
            .sum()
    }

    pub fn reserved_bytes(&self) -> usize {
        self.pools
            .iter()
            .filter(|p| p.is_inited())
            .map(|p| p.max_size as usize)
            .sum()
    }

    pub fn metadata_bytes(&self) -> usize {
        self.pools
            .iter()
            .map(|p| p.metadata_bytes.load(Ordering::Relaxed) as usize)
            .sum()
    }

    pub fn metadata_reserved_bytes(&self) -> usize {
        self.pools
            .iter()
            .filter(|p| p.is_inited())
            .map(|p| {
                (p.max_cell_count as usize * std::mem::size_of::<FreeLink>()).div_ceil(0x1000)
                    * 0x1000
            })
            .sum()
    }

    pub fn live_cells(&self) -> usize {
        self.pools
            .iter()
            .map(|p| p.live_cells.load(Ordering::Relaxed) as usize)
            .sum()
    }

    pub fn class_usage(&self) -> [PoolClassUsage; NUM_BASE_POOLS] {
        let mut usage = std::array::from_fn(|class_index| PoolClassUsage {
            class_index: class_index as u8,
            item_size: POOL_DESC[class_index].item_size,
            ..PoolClassUsage::default()
        });
        for pool in &self.pools {
            if !pool.is_inited() {
                continue;
            }
            let class = &mut usage[pool.class_index as usize];
            class.live_cells += pool.live_cells.load(Ordering::Relaxed) as usize;
            class.committed_bytes += pool.committed_bytes.load(Ordering::Relaxed) as usize;
            class.reserved_bytes += pool.max_size as usize;
        }
        usage
    }

    fn total_exhaustions(&self) -> u64 {
        self.class_exhaustions
            .iter()
            .map(|count| count.load(Ordering::Relaxed))
            .sum()
    }
}

// ---------------------------------------------------------------------------
// Global singleton
// ---------------------------------------------------------------------------

use std::sync::OnceLock;
static HEAP: OnceLock<Box<PoolHeap>> = OnceLock::new();

pub fn init() -> bool {
    match PoolHeap::create() {
        Some(h) => {
            let _ = HEAP.set(h);
            true
        }
        None => false,
    }
}

#[inline]
pub fn alloc(size: usize) -> *mut c_void {
    match HEAP.get() {
        Some(h) => h.alloc(size),
        None => null_mut(),
    }
}

/// Return the exact class selected by the production pool lookup.
///
/// This is used only after that class refuses an allocation, allowing the
/// block tier to preserve exact-size placement without duplicating the size
/// table or class boundaries.
#[inline]
pub(crate) fn class_for_size(size: usize) -> Option<(u8, u32)> {
    HEAP.get().and_then(|heap| heap.class_for_size(size))
}

#[inline]
pub fn free(ptr: *mut c_void) -> bool {
    match HEAP.get() {
        Some(h) => h.free(ptr),
        None => false,
    }
}

/// Resolve pool ownership and usable size with one address-directory lookup.
#[inline]
pub(crate) fn size_if_owned(ptr: *const c_void) -> Option<usize> {
    HEAP.get().and_then(|heap| heap.size_if_owned(ptr))
}

#[inline]
pub fn ptr_info(ptr: *const c_void) -> Option<PoolPtrInfo> {
    HEAP.get().and_then(|h| h.ptr_info(ptr))
}

/// Read a freed cell's first word while its slab excludes allocator reuse.
///
/// # Safety
///
/// The native object contract must supply an initialized first word in any
/// freed cell that the caller asks this function to inspect.
pub(super) unsafe fn free_cell_first_word(ptr: *mut c_void, item_size: u32) -> Option<usize> {
    let slab = HEAP.get()?.pool_from_addr(ptr.cast_const())?;
    let _lock = slab.acquire();
    let info = unsafe { slab.ptr_info_locked(ptr.cast_const()) }?;
    if !info.committed
        || !info.issued
        || info.offset != 0
        || !info.is_free
        || info.item_size != item_size
        || (item_size as usize) < size_of::<usize>()
    {
        return None;
    }

    #[cfg(test)]
    model_task_read_test::try_reuse(ptr);
    // The issued, committed cell remains free under the same allocator lock.
    Some(unsafe { ptr.cast::<usize>().read_unaligned() })
}

#[cfg(test)]
pub(super) mod model_task_read_test {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static REUSE_TARGET: Cell<*mut c_void> = const { Cell::new(null_mut()) };
    }

    pub fn schedule_reuse(ptr: *mut c_void) {
        REUSE_TARGET.set(ptr);
    }

    // Exercise the actual pool reuse path at a fixed point in the guard's
    // read, without making the test wait on the lock it is inspecting.
    pub fn try_reuse(ptr: *mut c_void) {
        if ptr != REUSE_TARGET.replace(null_mut()) {
            return;
        }
        let heap = HEAP.get().expect("test pool");
        let pool = heap.pool_from_addr(ptr).expect("test cell's pool");
        if pool
            .lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let _lock = PoolLock(&pool.lock);
        let PoolAllocResult::Allocated(cell) = (unsafe { pool.alloc() }) else {
            panic!("the returned model-task cell must be available");
        };
        assert_eq!(cell.cast::<c_void>(), ptr);
        unsafe { cell.cast::<usize>().write_unaligned(0) };
    }
}

pub fn pin_task_refcount(task: *mut c_void) -> PoolTaskPinResult {
    HEAP.get()
        .map(|heap| heap.pin_task_refcount(task))
        .unwrap_or(PoolTaskPinResult::NotOwned)
}

pub fn tombstone_free_cell(ptr: *mut c_void, vtable: usize, refcount: i32) -> Option<PoolPtrInfo> {
    HEAP.get()
        .and_then(|h| h.tombstone_free_cell(ptr, vtable, refcount))
}

pub fn committed_bytes() -> usize {
    HEAP.get().map(|h| h.committed_bytes()).unwrap_or(0)
}

pub fn reserved_bytes() -> usize {
    HEAP.get().map(|h| h.reserved_bytes()).unwrap_or(0)
}

pub fn metadata_bytes() -> usize {
    HEAP.get().map(|h| h.metadata_bytes()).unwrap_or(0)
}

pub fn metadata_reserved_bytes() -> usize {
    HEAP.get().map(|h| h.metadata_reserved_bytes()).unwrap_or(0)
}

pub fn live_cells() -> usize {
    HEAP.get().map(|h| h.live_cells()).unwrap_or(0)
}

pub fn class_usage() -> [PoolClassUsage; NUM_BASE_POOLS] {
    HEAP.get()
        .map(|heap| heap.class_usage())
        .unwrap_or_else(|| {
            std::array::from_fn(|class_index| PoolClassUsage {
                class_index: class_index as u8,
                item_size: POOL_DESC[class_index].item_size,
                ..PoolClassUsage::default()
            })
        })
}

pub fn exhaust_count() -> u64 {
    HEAP.get().map(|heap| heap.total_exhaustions()).unwrap_or(0)
}

/// Permit one retry of subpool reservations that failed from transient VAS
/// or commit pressure. Called by the low-frequency watchdog, never from the
/// allocation hot path.
pub fn allow_reservation_retries() {
    if let Some(heap) = HEAP.get() {
        heap.allow_reservation_retries();
    }
}

pub fn overflow_user_reserved_bytes() -> usize {
    OVERFLOW_USER_RESERVED_BYTES.load(Ordering::Relaxed)
}

pub fn overflow_metadata_reserved_bytes() -> usize {
    OVERFLOW_METADATA_RESERVED_BYTES.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

    #[test]
    #[ignore = "reserves address space throughout the test process; run alone"]
    fn pool_overflow_revalidates_live_vas_headroom() {
        use super::super::vas::{
            VAS_CRITICAL_REMAINING, count_region_queries, sample, test_support::AddressReservations,
        };

        super::super::vanilla_large_heap::disable_default_tail_for_tests();
        let heap = PoolHeap::create().expect("pool heap shell");
        let size = 448;
        let (class, item_size) = heap.class_for_size(size).expect("size class");
        let start = heap.class_start[class as usize] as usize;
        let base_slabs = subpool_count_for(POOL_DESC[class as usize].max_size);
        let slab_cells = heap.pools[start + base_slabs].max_cell_count as usize;
        let base_cells = heap.pools[start..start + base_slabs]
            .iter()
            .map(|pool| pool.max_cell_count as usize)
            .sum::<usize>();
        let mut cells = Vec::with_capacity(base_cells + 2 * slab_cells);
        for _ in 0..base_cells {
            let pointer = heap.alloc(size);
            assert!(!pointer.is_null());
            cells.push(pointer);
        }
        let before = heap.reserved_bytes();
        let map = sample().expect("process map before overflow growth");
        assert!(map.largest_free > VAS_CRITICAL_REMAINING + 3 * POOL_ALIGN);

        let ((), queries) = count_region_queries(|| {
            for _ in 0..2 * slab_cells {
                let pointer = heap.alloc(size);
                assert_eq!(heap.size_if_owned(pointer), Some(item_size as usize));
                cells.push(pointer);
            }
        });
        assert_eq!(heap.reserved_bytes() - before, 2 * POOL_ALIGN);

        let mut pressure = AddressReservations(Vec::new());
        let pressured_map = pressure.reduce_free_vas_to(VAS_CRITICAL_REMAINING);
        assert!(pressured_map.largest_free >= 2 * POOL_ALIGN);
        let (refused, refusal_queries) = count_region_queries(|| heap.alloc(size));
        assert!(refused.is_null());
        assert!(refusal_queries > 1, "refusal must check total free VAS");
        assert_eq!(heap.reserved_bytes() - before, 2 * POOL_ALIGN);
        for pointer in cells {
            assert!(heap.free(pointer));
        }
        assert_eq!(
            queries, 2,
            "one live VAS query should admit each overflow slab"
        );
    }

    /// Allocate every cell of the first slab in `size`'s class and write each
    /// one, returning the cells and the `VirtualAlloc` calls made.
    fn fill_first_slab(
        heap: &PoolHeap,
        size: usize,
    ) -> (Vec<*mut c_void>, super::super::mapping::MappingCalls) {
        let (class, item_size) = heap.class_for_size(size).expect("size class");
        let start = heap.class_start[class as usize] as usize;
        let cells = heap.pools[start].max_cell_count as usize;
        super::super::mapping::count_mapping_calls(|| {
            (0..cells)
                .map(|_| {
                    let pointer = heap.alloc(size);
                    assert!(!pointer.is_null());
                    unsafe { pointer.cast::<u8>().write_bytes(0xa5, item_size as usize) };
                    pointer
                })
                .collect()
        })
    }

    #[test]
    fn first_slab_maps_and_commits_user_and_metadata_once_each() {
        super::super::vanilla_large_heap::disable_default_tail_for_tests();
        let heap = PoolHeap::create().expect("pool heap shell");
        let (cells, calls) = fill_first_slab(&heap, 448);
        assert_eq!(heap.reserved_bytes(), POOL_ALIGN);
        assert_eq!(heap.committed_bytes(), POOL_BLOCK_SIZE);
        // Failed exact-address candidates depend on the process map; every
        // successful call creates one complete committed range.
        assert_eq!(calls.succeeded, 2);
        for pointer in cells {
            assert!(heap.free(pointer));
        }
    }

    #[test]
    fn commit_limit_failure_keeps_lazy_pool_commit() {
        super::super::vanilla_large_heap::disable_default_tail_for_tests();
        let heap = PoolHeap::create().expect("pool heap shell");
        let (cells, calls) =
            super::super::mapping::with_commit_limit_failures(|| fill_first_slab(&heap, 448));
        assert_eq!(heap.reserved_bytes(), POOL_ALIGN);
        assert_eq!(heap.committed_bytes(), POOL_BLOCK_SIZE);
        // Reserve and later commit both ranges, as before the combined path.
        assert_eq!(calls.succeeded, 4);
        for pointer in cells {
            assert!(heap.free(pointer));
        }
    }

    #[test]
    fn rejects_out_of_range_sizes_before_class_lookup() {
        super::super::vanilla_large_heap::disable_default_tail_for_tests();
        let heap = PoolHeap::create().expect("pool heap shell");
        let largest = heap.alloc(POOL_MAX_SIZE);
        assert!(!largest.is_null());
        assert!(heap.free(largest));
        assert!(heap.class_for_size(POOL_MAX_SIZE).is_some());
        for size in [POOL_MAX_SIZE + 1, usize::MAX - 2, usize::MAX] {
            assert!(heap.alloc(size).is_null());
            assert_eq!(heap.class_for_size(size), None);
        }
    }

    #[test]
    fn first_small_class_allocation_reserves_only_its_commit_unit() {
        super::super::vanilla_large_heap::disable_default_tail_for_tests();
        let heap = PoolHeap::create().expect("pool heap shell");
        let allocation = heap.alloc(POOL_MAX_SIZE);
        assert!(!allocation.is_null());
        assert_eq!(heap.committed_bytes(), POOL_BLOCK_SIZE);
        assert_eq!(heap.reserved_bytes(), POOL_BLOCK_SIZE);
        assert!(heap.free(allocation));
    }

    #[test]
    fn concurrent_first_use_publishes_one_pool_with_distinct_cells() {
        super::super::vanilla_large_heap::disable_default_tail_for_tests();
        let heap = PoolHeap::create().expect("pool heap shell");
        let start = Barrier::new(4);
        let cells = thread::scope(|scope| {
            let workers = std::array::from_fn::<_, 4, _>(|_| {
                scope.spawn(|| {
                    start.wait();
                    heap.alloc(POOL_MAX_SIZE) as usize
                })
            });
            workers.map(|worker| worker.join().expect("allocation worker"))
        });

        for (i, &address) in cells.iter().enumerate() {
            assert_ne!(address, 0);
            assert!(!cells[..i].contains(&address));
            let info = heap
                .ptr_info(address as *const c_void)
                .expect("published cell");
            assert_eq!(info.offset, 0);
            assert!(info.committed && info.issued && !info.is_free);
        }
        assert_eq!(heap.reserved_bytes(), POOL_BLOCK_SIZE);
        assert_eq!(heap.committed_bytes(), POOL_BLOCK_SIZE);

        for address in cells {
            let pointer = address as *mut u8;
            unsafe { pointer.write(0xa5) };
            assert!(heap.free(pointer.cast()));
            assert_eq!(unsafe { pointer.read() }, 0xa5);
        }
    }

    #[test]
    fn returned_cells_are_reused_in_release_order() {
        super::super::vanilla_large_heap::disable_default_tail_for_tests();
        let heap = PoolHeap::create().expect("pool heap shell");
        let first = heap.alloc(448);
        let second = heap.alloc(448);
        assert!(!first.is_null());
        assert!(!second.is_null());
        assert_ne!(first, second);

        assert!(heap.free(first));
        assert!(heap.free(second));

        assert_eq!(heap.alloc(448), first);
        assert_eq!(heap.alloc(448), second);
    }
}
