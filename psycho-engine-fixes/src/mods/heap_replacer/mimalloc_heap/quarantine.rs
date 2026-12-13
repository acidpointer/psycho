//! Zombie quarantine for mode-3 frees.
//!
//! # Purpose
//!
//! Engine threads keep using objects after another owner freed them. The AI
//! Linear Task threads are proven readers of this kind:
//! `MiddleHighProcess::Update` (`0x0091BC60`) re-reads its own vtable at
//! `0x0091C6C9` after the loop that may release the process. gheap (mode 2)
//! survives such readers because a freed cell keeps every byte until it is
//! reused, and its out-of-band links reject a second free. mimalloc writes its
//! free-list link into the first word on free and reuses the block LIFO. This
//! quarantine restores the gheap contract for mode 3: a freed block keeps all
//! of its bytes and stays out of mimalloc for as long as the retention budget
//! allows, and never for less than the proven AI window.
//!
//! gheap's window is its free reservoir: freed cells are reused in release
//! order, and a large mode-2 session held about 167 MiB of reclaimable free
//! cells (`docs/gheap_large_modlist_compatibility.md`). A mode-3 session that
//! released blocks right after two AI joins (about two frames) still crashed
//! in a stress test, so the window is now budget-sized like gheap's.
//!
//! # Behavior
//!
//! - Blocks up to [`MAX_QUARANTINED_BLOCK`] (gheap's zombie-readable tiers)
//!   enter a FIFO instead of `mi_free`. Larger blocks are released at once,
//!   as gheap's direct-VA tier releases them.
//! - The epoch advances when `AILinearTaskThreadManager::WaitForThreads`
//!   (`0x008C7990`, called only from the main loop at `0x0086EE4E`) has joined
//!   both AI Linear Task threads. A block is aged after [`MIN_AGE_EPOCHS`]
//!   joins: every AI task that was running when it was freed, and the whole
//!   next AI cycle, have completed.
//! - Aging only makes a block eligible. Blocks stay quarantined until the
//!   quarantine exceeds [`RETAIN_BYTES`] or a shard ring is full; then the
//!   oldest aged blocks are released first, by later frees into the same
//!   shard and by the epoch tick. Under the budget nothing is released, so a
//!   freed block stays readable for as long as the budget lasts.
//! - Above [`HARD_BYTES`], or when a shard ring is full of young blocks, the
//!   oldest block is released even if young and counted as an early release.
//!   That happens only in free bursts larger than the headroom, such as load
//!   screens, where no AI cycle runs. Memory recovery may drain everything;
//!   allocation success outranks retention.
//! - A second free of a quarantined block is found in the shard's set and
//!   ignored. Blocks already released are recognized by their keyed
//!   mimalloc link in [`super`] before they reach this module.
//!
//! # Concurrency and cost
//!
//! Delaying reuse is the protection and also the cost: allocations come from
//! memory that is no longer in cache, and up to [`RETAIN_BYTES`] of freed
//! blocks stay committed on top of the live heap, as gheap's free reservoir
//! does. The ring capacity bounds the block count and the metadata. The
//! offline backend benchmark, which never runs an AI cycle and so keeps every
//! ring full, measures the steady state. See `docs/mimalloc_game_heap.md`.
//! Prefetching the next released block and selecting shards by page did not
//! reduce the cost.
//!
//! Blocks map to one of [`SHARDS`] shards by address hash, so every free of
//! the same block meets the same shard lock regardless of thread. A shard
//! holds a ring and an open-addressed set, both preallocated, so the free
//! path never allocates. `mi_free` runs after the shard lock is released, so
//! no allocator call happens under it. The global byte count is folded in
//! steps of [`ACCOUNTING_STEP`] to keep a contended atomic off most frees;
//! its error is at most `SHARDS * ACCOUNTING_STEP`.
//!
//! # Failure
//!
//! Without the metadata (allocation failed at initialization) blocks are
//! released immediately, which is mode 3's unprotected behavior; this is
//! logged once.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicIsize, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use libc::c_void;
use libmimalloc::mi_free;
use parking_lot::Mutex;

/// Largest block kept readable after free: gheap's block-tier limit.
pub(super) const MAX_QUARANTINED_BLOCK: usize = 16 * 1024 * 1024;
/// Completed AI joins before a freed block may return to mimalloc.
pub(super) const MIN_AGE_EPOCHS: u32 = 2;
/// Quarantined bytes kept before aged blocks are released, oldest first.
pub(super) const RETAIN_BYTES: usize = 64 * 1024 * 1024;
/// Quarantined bytes above which young blocks are released too. The headroom
/// over [`RETAIN_BYTES`] absorbs free bursts while no AI cycle runs.
pub(super) const HARD_BYTES: usize = 96 * 1024 * 1024;

const SHARD_BITS: u32 = 6;
pub(super) const SHARDS: usize = 1 << SHARD_BITS;
/// Ring capacity per shard; 524,288 blocks in total. This bounds retention
/// of small blocks and the metadata (12-byte entries plus a 4-byte set slot
/// at load one half: about 10 MiB, allocated once).
pub(super) const SHARD_CAPACITY: usize = 8192;
const SET_BITS: u32 = 14;
/// Set slots per shard; the load factor never exceeds one half.
const SET_SLOTS: usize = 1 << SET_BITS;
const SET_MASK: usize = SET_SLOTS - 1;
const EMPTY: usize = 0;
/// Shard byte changes are folded into the global count in these steps.
const ACCOUNTING_STEP: isize = 64 * 1024;
/// Most blocks one free releases, bounding the work under one shard lock.
const RELEASE_BATCH: usize = 16;
/// Most blocks one epoch tick releases across all shards.
const TICK_RELEASE_LIMIT: usize = 1024;

static QUARANTINE: OnceLock<Quarantine> = OnceLock::new();
static EPOCH: AtomicU32 = AtomicU32::new(0);
static TICK_CURSOR: AtomicUsize = AtomicUsize::new(0);
static DOUBLE_FREES: AtomicU64 = AtomicU64::new(0);
static EARLY_RELEASES: AtomicU64 = AtomicU64::new(0);
static UNPROTECTED_RELEASES: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct Entry {
    ptr: usize,
    size: u32,
    epoch: u32,
}

const NO_ENTRY: Entry = Entry {
    ptr: EMPTY,
    size: 0,
    epoch: 0,
};

struct Shard {
    ring: Box<[Entry]>,
    head: usize,
    len: usize,
    set: Box<[usize]>,
    /// Bytes not yet folded into [`Quarantine::bytes`].
    unreported: isize,
}

#[repr(align(64))]
struct ShardSlot(Mutex<Shard>);

struct Quarantine {
    shards: Box<[ShardSlot]>,
    bytes: AtomicIsize,
}

/// Which quarantined blocks a drain releases.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Drain {
    Aged,
    All,
}

/// Quarantine counters for the console report.
pub(crate) struct QuarantineStats {
    pub(crate) bytes: usize,
    pub(crate) blocks: usize,
    pub(crate) epoch: u32,
    pub(crate) double_frees: u64,
    pub(crate) early_releases: u64,
    pub(crate) unprotected_releases: u64,
}

/// Released pointers collected under a shard lock and freed after it.
struct Released {
    ptrs: [usize; RELEASE_BATCH],
    len: usize,
}

impl Released {
    const fn new() -> Self {
        Self {
            ptrs: [EMPTY; RELEASE_BATCH],
            len: 0,
        }
    }

    fn is_full(&self) -> bool {
        self.len == RELEASE_BATCH
    }

    fn push(&mut self, ptr: usize) {
        self.ptrs[self.len] = ptr;
        self.len += 1;
    }

    /// Return every collected block to mimalloc. Call without a shard lock.
    fn free_all(&mut self) {
        for &ptr in &self.ptrs[..self.len] {
            unsafe { mi_free(ptr as *mut c_void) };
        }
        self.len = 0;
    }
}

/// Address hash: the top bits select the shard, the next bits the set slot.
#[inline]
fn hash(ptr: usize) -> (usize, usize) {
    let mixed = ((ptr as u32) >> 3).wrapping_mul(0x9E37_79B1);
    let shard = (mixed >> (32 - SHARD_BITS)) as usize;
    let slot = (mixed >> (32 - SHARD_BITS - SET_BITS)) as usize & SET_MASK;
    (shard, slot)
}

#[inline]
fn is_aged(entry_epoch: u32, now: u32) -> bool {
    now.wrapping_sub(entry_epoch) >= MIN_AGE_EPOCHS
}

/// Whether the oldest block of a shard leaves the quarantine: aged blocks
/// once the budget is exceeded, any block above the hard limit.
#[inline]
fn must_release(aged: bool, total: usize) -> bool {
    (aged && total > RETAIN_BYTES) || total > HARD_BYTES
}

impl Shard {
    fn new() -> Self {
        Self {
            ring: vec![NO_ENTRY; SHARD_CAPACITY].into_boxed_slice(),
            head: 0,
            len: 0,
            set: vec![EMPTY; SET_SLOTS].into_boxed_slice(),
            unreported: 0,
        }
    }

    /// Insert `ptr`; false when it is already quarantined.
    fn insert(&mut self, ptr: usize, mut slot: usize) -> bool {
        loop {
            match self.set[slot] {
                EMPTY => {
                    self.set[slot] = ptr;
                    return true;
                }
                present if present == ptr => return false,
                _ => slot = (slot + 1) & SET_MASK,
            }
        }
    }

    fn contains(&self, ptr: usize, mut slot: usize) -> bool {
        loop {
            match self.set[slot] {
                EMPTY => return false,
                present if present == ptr => return true,
                _ => slot = (slot + 1) & SET_MASK,
            }
        }
    }

    /// Remove `ptr` with backward-shift deletion, which keeps every probe
    /// chain intact without tombstones.
    fn remove(&mut self, ptr: usize) {
        let mut hole = hash(ptr).1;
        while self.set[hole] != ptr {
            if self.set[hole] == EMPTY {
                // Every ring entry is in the set; absence is unreachable.
                debug_assert!(false, "quarantined block missing from set");
                return;
            }
            hole = (hole + 1) & SET_MASK;
        }
        let mut probe = hole;
        loop {
            self.set[hole] = EMPTY;
            loop {
                probe = (probe + 1) & SET_MASK;
                let candidate = self.set[probe];
                if candidate == EMPTY {
                    return;
                }
                let home = hash(candidate).1;
                // Stay when `home` lies cyclically in (hole, probe].
                let stays = if hole <= probe {
                    hole < home && home <= probe
                } else {
                    hole < home || home <= probe
                };
                if !stays {
                    self.set[hole] = candidate;
                    hole = probe;
                    break;
                }
            }
        }
    }

    fn push(&mut self, entry: Entry) {
        debug_assert!(self.len < SHARD_CAPACITY);
        let tail = (self.head + self.len) % SHARD_CAPACITY;
        self.ring[tail] = entry;
        self.len += 1;
        self.unreported += entry.size as isize;
    }

    fn front(&self) -> Option<Entry> {
        (self.len != 0).then(|| self.ring[self.head])
    }

    /// Remove the oldest block from the ring and the set.
    fn pop(&mut self) -> Entry {
        let entry = self.ring[self.head];
        self.head = (self.head + 1) % SHARD_CAPACITY;
        self.len -= 1;
        self.unreported -= entry.size as isize;
        self.remove(entry.ptr);
        entry
    }

    /// Fold the local byte delta into the global count once it is large.
    fn report(&mut self, bytes: &AtomicIsize, force: bool) {
        if force || self.unreported.abs() >= ACCOUNTING_STEP {
            bytes.fetch_add(self.unreported, Ordering::Relaxed);
            self.unreported = 0;
        }
    }
}

impl Quarantine {
    fn new() -> Self {
        Self {
            shards: (0..SHARDS)
                .map(|_| ShardSlot(Mutex::new(Shard::new())))
                .collect(),
            bytes: AtomicIsize::new(0),
        }
    }

    fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed).max(0) as usize
    }
}

/// Allocate the quarantine metadata. Must run before the hooks go live.
pub(super) fn initialize() {
    QUARANTINE.get_or_init(Quarantine::new);
}

/// Quarantine `ptr`, an exact mimalloc block start of `size` usable bytes
/// that does not hold a free-list link.
///
/// # Safety
///
/// `ptr` must be a block start obtained from mimalloc whose owner released
/// it. It is passed to `mi_free` once it leaves the quarantine.
pub(super) unsafe fn retire(ptr: *mut c_void, size: usize) {
    if size > MAX_QUARANTINED_BLOCK {
        unsafe { mi_free(ptr) };
        return;
    }
    let Some(quarantine) = QUARANTINE.get() else {
        unprotected_release(ptr);
        return;
    };

    let address = ptr as usize;
    let now = EPOCH.load(Ordering::Relaxed);
    let (shard_index, slot) = hash(address);
    let mut released = Released::new();
    {
        let mut shard = quarantine.shards[shard_index].0.lock();
        if !shard.insert(address, slot) {
            drop(shard);
            report_double_free(ptr);
            return;
        }
        if shard.len == SHARD_CAPACITY {
            let oldest = shard.pop();
            count_early(oldest.epoch, now);
            released.push(oldest.ptr);
        }
        shard.push(Entry {
            ptr: address,
            // MAX_QUARANTINED_BLOCK fits in u32.
            size: size as u32,
            epoch: now,
        });
        shard.report(&quarantine.bytes, false);
        while !released.is_full() {
            let Some(oldest) = shard.front() else { break };
            let total = quarantine.bytes();
            let aged = is_aged(oldest.epoch, now);
            if !must_release(aged, total) {
                break;
            }
            shard.pop();
            if !aged {
                EARLY_RELEASES.fetch_add(1, Ordering::Relaxed);
            }
            released.push(oldest.ptr);
            shard.report(&quarantine.bytes, false);
        }
    }
    released.free_all();
}

/// Whether `ptr` is currently quarantined. Cold: takes the shard lock.
pub(super) fn contains(ptr: *const c_void) -> bool {
    let Some(quarantine) = QUARANTINE.get() else {
        return false;
    };
    let (shard_index, slot) = hash(ptr as usize);
    quarantine.shards[shard_index]
        .0
        .lock()
        .contains(ptr as usize, slot)
}

/// Release quarantined blocks to mimalloc; returns how many were released.
///
/// Used by allocation-failure recovery, where allocation success outranks
/// zombie retention.
pub(super) fn drain(which: Drain) -> usize {
    let Some(quarantine) = QUARANTINE.get() else {
        return 0;
    };
    let now = EPOCH.load(Ordering::Relaxed);
    let mut total = 0;
    for slot in quarantine.shards.iter() {
        loop {
            let mut released = Released::new();
            {
                let mut shard = slot.0.lock();
                while !released.is_full() {
                    let Some(oldest) = shard.front() else { break };
                    if which == Drain::Aged && !is_aged(oldest.epoch, now) {
                        break;
                    }
                    shard.pop();
                    released.push(oldest.ptr);
                }
                shard.report(&quarantine.bytes, true);
            }
            total += released.len;
            let more = released.is_full();
            released.free_all();
            if !more {
                break;
            }
        }
    }
    total
}

/// Advance the epoch after the AI threads joined (`0x008C7990`, see
/// [`super::hook_ai_thread_join`]), then release aged blocks while the
/// quarantine exceeds [`RETAIN_BYTES`].
///
/// Main thread only. Contended shards are skipped; their own frees release
/// aged blocks too. Work per tick is bounded by [`TICK_RELEASE_LIMIT`], and
/// a rotating start spreads it over the shards.
pub(super) fn advance_epoch() {
    let now = EPOCH.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    let Some(quarantine) = QUARANTINE.get() else {
        return;
    };
    let start = TICK_CURSOR.fetch_add(1, Ordering::Relaxed);
    let mut budget = TICK_RELEASE_LIMIT;
    for offset in 0..SHARDS {
        if budget == 0 || quarantine.bytes() <= RETAIN_BYTES {
            break;
        }
        let slot = &quarantine.shards[(start + offset) % SHARDS];
        let mut released = Released::new();
        if let Some(mut shard) = slot.0.try_lock() {
            while !released.is_full() && released.len < budget {
                let Some(oldest) = shard.front() else { break };
                if !is_aged(oldest.epoch, now) || quarantine.bytes() <= RETAIN_BYTES {
                    break;
                }
                shard.pop();
                released.push(oldest.ptr);
                shard.report(&quarantine.bytes, false);
            }
            shard.report(&quarantine.bytes, true);
        }
        budget -= released.len;
        released.free_all();
    }
}

/// Count and report a second free of a block that is already free.
#[cold]
pub(super) fn report_double_free(ptr: *mut c_void) {
    let count = DOUBLE_FREES.fetch_add(1, Ordering::Relaxed) + 1;
    if count.is_power_of_two() {
        log::error!(
            "[MIMALLOC_HEAP] Double free ignored: ptr={:p} is already free (total={})",
            ptr,
            count,
        );
    }
}

#[cold]
fn unprotected_release(ptr: *mut c_void) {
    if UNPROTECTED_RELEASES.fetch_add(1, Ordering::Relaxed) == 0 {
        log::error!("[MIMALLOC_HEAP] Quarantine unavailable: freed blocks are reused immediately");
    }
    unsafe { mi_free(ptr) };
}

#[inline]
fn count_early(entry_epoch: u32, now: u32) {
    if !is_aged(entry_epoch, now) {
        EARLY_RELEASES.fetch_add(1, Ordering::Relaxed);
    }
}

pub(super) fn stats() -> QuarantineStats {
    let (bytes, blocks) = QUARANTINE.get().map_or((0, 0), |quarantine| {
        let blocks = quarantine.shards.iter().map(|slot| slot.0.lock().len).sum();
        (quarantine.bytes(), blocks)
    });
    QuarantineStats {
        bytes,
        blocks,
        epoch: EPOCH.load(Ordering::Relaxed),
        double_frees: DOUBLE_FREES.load(Ordering::Relaxed),
        early_releases: EARLY_RELEASES.load(Ordering::Relaxed),
        unprotected_releases: UNPROTECTED_RELEASES.load(Ordering::Relaxed),
    }
}
