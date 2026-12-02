//! Safe wrappers for reading game globals and calling game functions.
//!
//! Every function here encapsulates the unsafe pointer-from-integer cast
//! and volatile/atomic reads. Callers never touch raw addresses directly.
//!
//! Functions that call game code (OOM stages, FindCellToUnload, etc.) are
//! marked unsafe because they have thread/phase preconditions that the
//! compiler cannot verify.

#![allow(dead_code)]

use std::sync::atomic::{AtomicU32, Ordering};

use libc::c_void;

use libpsycho::ffi::fnptr::FnPtr;
use libpsycho::os::windows::winapi::{self, BorrowedHandle, WaitResult};

use super::super::types;
use super::addr;

static IO_BARRIER_LAYOUT_FAILURES: AtomicU32 = AtomicU32::new(0);
static IO_BARRIER_TIMEOUTS: AtomicU32 = AtomicU32::new(0);
const IO_BARRIER_LABEL: &[u8] = b"Psycho memory lifecycle\0";

type EngineSpinLockFn = unsafe extern "thiscall" fn(*mut c_void, *const u8);
type EngineSpinUnlockFn = unsafe extern "fastcall" fn(*mut c_void);

/// Exclusive IO dequeue barrier used by coordinated engine destruction.
///
/// The native reentrant lock at `IOManager+0x20` prevents a worker from
/// starting another task while the current iterations are drained. Dropping
/// the guard performs the native lock's proven counter/owner release sequence.
struct IoDequeueBarrier {
    lock: Option<*mut u32>,
}

impl Drop for IoDequeueBarrier {
    fn drop(&mut self) {
        let Some(lock) = self.lock else {
            return;
        };
        let release =
            unsafe { FnPtr::<EngineSpinUnlockFn>::from_address_unchecked(addr::SPIN_LOCK_RELEASE) }
                .as_fn();
        unsafe { release(lock.cast()) };
    }
}

// ---------------------------------------------------------------------------
// Game state reads (all safe -- reading from known static addresses)
// ---------------------------------------------------------------------------

/// True when the game is in a loading screen (save load, fast travel, coc).
/// Simple volatile read. No edge detection overhead on the hot path.
/// Loading transitions are logged by the watchdog thread instead.
/// WARNING: includes console/menu state. Use is_real_loading() for
/// loading detection that doesn't fire on console open/close.
#[inline]
pub fn is_loading() -> bool {
    unsafe { *(addr::LOADING_FLAG as *const u8) != 0 }
}

/// True only during actual cell data loading (not console/menu/pause).
/// Calls FUN_00702360 directly, bypassing the IsMenuMode check in LOADING_FLAG.
/// Ghidra-validated: LOADING_FLAG = FUN_00702360() || FUN_00709bc0().
/// FUN_00709bc0 checks console/menu state -> causes false loading transitions.
pub fn is_real_loading() -> bool {
    let is_real_loading =
        unsafe { FnPtr::<types::IsRealLoadingFn>::from_address_unchecked(addr::IS_REAL_LOADING) }
            .as_fn();
    unsafe { is_real_loading() }
}

/// HeapCompact stages. The game's HeapCompact dispatcher at Phase 6
/// reads the trigger field and runs stages 0..=N, then resets to 0.
///
/// Stage 0: Texture cache flush (NiDX9SourceTextureData purge)
/// Stage 1: Geometry cache flush (NiDX9RenderedTexture purge)
/// Stage 2: Menu cleanup (InterfaceManager release)
/// Stage 3: Havok GC (hkMemorySystem garbage collect)
/// Stage 4: PDD purge (ProcessManager lock + full deferred destruction)
/// Stage 5: Cell unloading (FindCellToUnload) -- DANGEROUS: deadlocks
///          during fast travel and loading screens. Never use from
///          pressure relief.
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HeapCompactStage {
    TextureCache = 0,
    GeometryCache = 1,
    MenuCleanup = 2,
    HavokGC = 3,
    PddPurge = 4,
    CellUnload = 5,
}

/// Read the current HeapCompact trigger value.
pub fn heap_compact_trigger_value() -> u32 {
    unsafe { *(addr::HEAP_COMPACT_TRIGGER as *const u32) }
}

/// Signal HeapCompact to run stages 0..=stage on the next frame.
/// This is a raw trigger write; callers must avoid downgrading a stronger
/// pending trigger when that distinction matters.
pub fn signal_heap_compact(stage: HeapCompactStage) {
    unsafe {
        let trigger = addr::HEAP_COMPACT_TRIGGER as *mut u32;
        trigger.write_volatile(stage as u32);
    }
}

/// PDD skip mask bits. When set, the corresponding queue is SKIPPED
/// during full PDD drain (FUN_00868d70). Checked by FUN_00869180.
pub mod pdd_skip {
    pub const NINODE: u32 = 0x10;
    pub const FORM: u32 = 0x08;
    pub const TEXTURE: u32 = 0x04;
    pub const ANIM: u32 = 0x02;
    pub const GENERIC: u32 = 0x01;
    pub const LAST: u32 = 0x20;
}

/// Set the PDD skip mask. Queues with matching bits are SKIPPED
/// by the next full PDD drain (stage 4). Reset after PDD completes.
pub fn set_pdd_skip_mask(mask: u32) {
    unsafe {
        let p = addr::PDD_SKIP_MASK as *mut u32;
        p.write_volatile(mask);
    }
}

/// Read the current PDD skip mask.
pub fn pdd_skip_mask() -> u32 {
    unsafe { *(addr::PDD_SKIP_MASK as *const u32) }
}

/// Get the loading state counter as an atomic reference. Incremented to
/// suppress NVSE PLChangeEvent dispatch during our destruction protocol.
pub fn loading_state_counter() -> &'static std::sync::atomic::AtomicI32 {
    unsafe { &*(addr::LOADING_STATE_COUNTER as *const std::sync::atomic::AtomicI32) }
}

/// Get the game manager pointer (DataHandler). Returns None if null.
/// Passed to FindCellToUnload.
pub fn game_manager() -> Option<*mut c_void> {
    let ptr = unsafe { *(addr::GAME_MANAGER as *const *mut c_void) };
    if ptr.is_null() { None } else { Some(ptr) }
}

/// Check if BSTaskManagerThread has a pending cell load in progress.
/// Returns true if busy (handle != -1), false if idle.
pub fn is_bst_cell_load_pending() -> bool {
    unsafe {
        let tes = *(addr::TES_SINGLETON as *const *const u8);
        if tes.is_null() {
            return true; // assume busy if singleton not available
        }
        let handle = *(tes.add(addr::TES_PENDING_CELL_LOAD_OFFSET) as *const i32);
        handle != -1
    }
}

// ---------------------------------------------------------------------------
// PDD queue diagnostics
// ---------------------------------------------------------------------------

/// Which PDD queue to query.
pub enum PddQueue {
    NiNode,
    Form,
    Generic,
    Anim,
    Texture,
}

/// Read the entry count of a PDD queue (u16 at base + 0x0A).
pub fn pdd_queue_count(queue: PddQueue) -> u16 {
    let base = match queue {
        PddQueue::NiNode => addr::NINODE_QUEUE,
        PddQueue::Form => addr::FORM_QUEUE,
        PddQueue::Generic => addr::GENERIC_QUEUE,
        PddQueue::Anim => addr::ANIM_QUEUE,
        PddQueue::Texture => addr::TEXTURE_QUEUE,
    };
    unsafe { *((base + addr::PDD_QUEUE_COUNT_OFFSET) as *const u16) }
}

// ---------------------------------------------------------------------------
// Thread identification
// ---------------------------------------------------------------------------

/// Check if the current thread is the game's main thread by comparing
/// thread IDs through the engine's own GetCurrentThreadId wrapper and
/// the main thread ID stored in the TES object.
/// Stored main thread ID. Set ONLY from on_pre_ai (game main loop Phase 7).
/// This is the ONE place we are 100% certain is the main thread.
static MAIN_THREAD_ID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Set main thread ID. Called ONCE from on_pre_ai (first frame tick).
/// on_pre_ai is a hook inside the game's main loop -- guaranteed main thread.
pub fn set_main_thread_id() {
    let tid = libpsycho::os::windows::winapi::get_current_thread_id();
    let prev = MAIN_THREAD_ID.swap(tid, std::sync::atomic::Ordering::Release);
    if prev == 0 {
        log::info!("[THREAD] Main thread id {} confirmed at on_pre_ai", tid);
    } else if prev != tid {
        log::error!(
            "[THREAD] Main thread ID changed: {} -> {} (should never happen)",
            prev,
            tid,
        );
    }
}

#[inline]
pub fn main_thread_id_is_set() -> bool {
    MAIN_THREAD_ID.load(std::sync::atomic::Ordering::Acquire) != 0
}

/// Check if current thread is main. Simple OS thread ID comparison.
/// Returns false until on_pre_ai sets the ID (first frame tick).
/// Before that: all frees go to mi_free (QUARANTINE_ACTIVE is also false).
pub fn is_main_thread_by_tid() -> bool {
    let main_tid = MAIN_THREAD_ID.load(std::sync::atomic::Ordering::Acquire);
    if main_tid == 0 {
        return false;
    }
    libpsycho::os::windows::winapi::get_current_thread_id() == main_tid
}

// ---------------------------------------------------------------------------
// BSTaskManagerThread semaphore management (OOM Stage 8)
// ---------------------------------------------------------------------------

/// Release BSTaskManagerThread semaphores if the current thread owns them.
///
/// Mirrors vanilla OOM Stage 8 (FUN_00866a90 case 8) but validates the
/// IOManager thread-array layout before each call:
///   [io+0x4c] = thread count (whatever BSTaskManager_ctor was given)
///   [io+0x50] = ptr to count*4 bytes of BSTaskManagerThread*
/// Vanilla hardcodes indices 0 and 1, which is unsafe when count==1
/// (single IO worker on lower core counts). FUN_00866da0 dereferences
/// [array + idx*4] with no bounds check -- we hit AV at 0x0044ddc0
/// because the OOB read picked up a NULL slot.
///
/// Returns `true` if any semaphore was released.
///
/// # Safety
/// Calls game code. Safe to call from any thread during OOM recovery.
pub unsafe fn release_bstask_sems_if_owned() -> bool {
    let io_manager = match unsafe { *(addr::IO_MANAGER_SINGLETON as *const *mut c_void) } {
        ptr if !ptr.is_null() => ptr,
        _ => {
            log::error!("[BSTASK] IOManager singleton is null, cannot release semaphores");
            return false;
        }
    };

    // Validate thread-array layout. Bail out cleanly on anything weird --
    // we are in OOM recovery, the worst we can do is take down the game.
    let thread_count =
        unsafe { *((io_manager as *const u8).add(addr::IO_THREAD_COUNT_OFFSET) as *const u32) };
    if !(1..=8).contains(&thread_count) {
        log::error!(
            "[BSTASK] implausible thread count {}, skipping release",
            thread_count
        );
        return false;
    }
    let thread_array = unsafe {
        *((io_manager as *const u8).add(addr::IO_THREAD_ARRAY_OFFSET) as *const *const *mut c_void)
    };
    if thread_array.is_null() {
        log::error!("[BSTASK] IOManager thread array is null, skipping release");
        return false;
    }

    let get_owner =
        unsafe { FnPtr::<types::BstaskGetOwnerFn>::from_address_unchecked(addr::BSTASK_GET_OWNER) }
            .as_fn();
    let release_sem = unsafe {
        FnPtr::<types::BstaskReleaseSemFn>::from_address_unchecked(addr::BSTASK_RELEASE_SEM)
    }
    .as_fn();
    let signal_idle = unsafe {
        FnPtr::<types::BstaskSignalIdleFn>::from_address_unchecked(addr::BSTASK_SIGNAL_IDLE)
    }
    .as_fn();

    let current_tid = libpsycho::os::windows::winapi::get_current_thread_id();
    let mut released = false;

    for idx in 0..thread_count {
        // Read slot directly. If a teardown nulled it (or the slot never
        // existed), skip -- FUN_00866da0 has no NULL guard internally.
        let slot = unsafe { *thread_array.add(idx as usize) };
        if slot.is_null() {
            continue;
        }

        let owner = unsafe { get_owner(io_manager, idx) };
        if owner != current_tid {
            continue;
        }

        log::debug!(
            "[BSTASK] Thread {} semaphore owned by current thread, releasing...",
            idx
        );
        unsafe { release_sem(io_manager, idx) };
        unsafe { signal_idle(io_manager, idx) };
        released = true;
    }

    released
}

// ---------------------------------------------------------------------------
// OOM recovery -- game stage executor
// ---------------------------------------------------------------------------

/// Raw FFI call to the game's OOM stage executor (FUN_00866a90).
///
/// Returns `(next_stage, give_up)`. Does not call `mi_collect`.
///
/// # Safety
/// Calls game code.
pub unsafe fn run_single_oom_stage(stage: i32) -> (i32, bool) {
    let heap_singleton = addr::HEAP_SINGLETON as *mut c_void;
    let primary_heap = unsafe {
        let p = (heap_singleton as *const u8).add(addr::HEAP_PRIMARY_OFFSET) as *const *mut c_void;
        *p
    };

    let oom_exec =
        unsafe { FnPtr::<types::OomStageExecFn>::from_address_unchecked(addr::OOM_STAGE_EXEC) }
            .as_fn();

    let mut done: u8 = 0;
    let next = unsafe { oom_exec(heap_singleton, primary_heap, stage, &mut done) };

    (next, done != 0)
}

/// Invoke the captured native OOM stage provider without re-entering Psycho's
/// stage-8 guard.
///
/// # Safety
/// Stages 0 through 6 require the main thread and the complete native
/// destruction transaction: IO dequeue barrier, drained AI/Havok task groups,
/// and paired pre/post scene ownership. The caller must preserve those
/// conditions for the complete retry sequence.
unsafe fn run_original_oom_stage(stage: i32) -> i32 {
    let heap_singleton = addr::HEAP_SINGLETON as *mut c_void;
    let primary_heap = unsafe {
        *((heap_singleton as *const u8).add(addr::HEAP_PRIMARY_OFFSET) as *const *mut c_void)
    };
    let Ok(original) = super::super::statics::OOM_STAGE_EXEC_HOOK.original() else {
        return stage + 1;
    };
    let mut done = 0u8;
    unsafe { original(heap_singleton, primary_heap, stage, &mut done) }
}

// ---------------------------------------------------------------------------
// Cell management -- destruction protocol helpers
// ---------------------------------------------------------------------------

/// Set/clear the TLS cell unload flag. Must bracket FindCellToUnload calls.
///
/// value=0: cell unload in progress (suppresses NVSE PLChangeEvent dispatch
///          via TLS+0x298 flag). Without this, NVSE plugins receive events
///          for partially-torn-down actors during cell unload --> crash.
/// value=1: cell unload done (re-enables event dispatch).
///
/// The game's HeapCompact stage 5 and CellTransitionHandler both call this.
/// Safety: must be called on the main thread.
pub unsafe fn set_tls_cleanup_flag(value: u8) {
    let set_flag = unsafe {
        FnPtr::<types::SetTlsCleanupFlagFn>::from_address_unchecked(addr::SET_TLS_CLEANUP_FLAG)
    }
    .as_fn();
    unsafe { set_flag(value) };
}

/// Process pending cleanup queue after cell unloading.
///
/// This is the critical step vanilla stage 5 does AFTER FindCellToUnload.
/// FindCellToUnload only marks cells and queues async work in the
/// ProcessManager. This function EXECUTES that work -- destroys NiNode
/// hierarchies, releases textures, decrements refcounts, and queues
/// resulting objects into PDD. Without this call, cell unload frees
/// almost nothing.
///
/// flush=0 for normal cleanup after cell unload.
///
/// Safety: must be called on the main thread with GAME_MANAGER valid.
pub unsafe fn process_pending_cleanup(manager: *mut c_void, flush: u8) {
    let process = unsafe {
        FnPtr::<types::ProcessPendingCleanupFn>::from_address_unchecked(
            addr::PROCESS_PENDING_CLEANUP,
        )
    }
    .as_fn();
    unsafe { process(manager, flush) };
}

/// Try to find and unload one loaded cell. Returns true if a cell was
/// unloaded, false if none remain eligible.
///
/// Safety: must be called on the main thread. Modifies unsynchronized
/// cell arrays in the game manager.
pub unsafe fn find_cell_to_unload(manager: *mut c_void) -> bool {
    let find = unsafe {
        FnPtr::<types::FindCellToUnloadFn>::from_address_unchecked(addr::FIND_CELL_TO_UNLOAD)
    }
    .as_fn();
    (unsafe { find(manager) } & 0xFF) != 0
}

/// Pause the native IOManager workers and invalidate scene/renderer ownership
/// for safe destruction. Returns an opaque 12-byte state buffer that must be
/// passed to `post_destruction_restore`.
///
/// Safety: must be called on the main thread.
unsafe fn pre_destruction_setup() -> [u8; 12] {
    let setup = unsafe {
        FnPtr::<types::PreDestructionSetupFn>::from_address_unchecked(addr::PRE_DESTRUCTION_SETUP)
    }
    .as_fn();
    let mut state = [0u8; 12];
    unsafe { setup(state.as_mut_ptr() as *mut c_void, 1, 1, 1) };
    state
}

/// Restore scene/renderer ownership and resume the native IOManager workers.
///
/// Safety: must be called after pre_destruction_setup on the main thread.
unsafe fn post_destruction_restore(state: &mut [u8; 12]) {
    let restore = unsafe {
        FnPtr::<types::PostDestructionRestoreFn>::from_address_unchecked(
            addr::POST_DESTRUCTION_RESTORE,
        )
    }
    .as_fn();
    unsafe { restore(state.as_mut_ptr() as *mut c_void) };
}

/// Run the standard deferred cleanup sequence (PDD + async flush + cleanup).
/// The param byte comes from state[5] of the pre_destruction_setup output.
///
/// Safety: must be called between pre/post_destruction on the main thread.
unsafe fn deferred_cleanup_small(param: u8) {
    let cleanup = unsafe {
        FnPtr::<types::DeferredCleanupSmallFn>::from_address_unchecked(addr::DEFERRED_CLEANUP_SMALL)
    }
    .as_fn();
    unsafe { cleanup(param) };
}

/// Havok garbage collect (FUN_00c459d0).
///
/// force=true forces full collection. This operates on the Havok memory
/// system, NOT the physics world. Safe to call without holding the
/// Havok world lock.
pub unsafe fn havok_gc(force: u8) {
    let collect =
        unsafe { FnPtr::<types::HavokGcFn>::from_address_unchecked(addr::HAVOK_GC) }.as_fn();
    unsafe { collect(force) };
}

/// PDD purge (FUN_00868d70).
///
/// Purges all deferred destruction queues. try_lock=true means it will
/// skip if the process manager lock is already held.
pub unsafe fn pdd_purge() {
    let purge =
        unsafe { FnPtr::<types::PDDFn>::from_address_unchecked(super::super::statics::PDD_ADDR) }
            .as_fn();
    unsafe { purge(0) }; // blocking purge
}

/// StopHavok_DRAINAI (FUN_008324e0, mode=0).
///
/// Drains PPL Concurrency Runtime task groups used by IOManager to dispatch
/// AI Linear Task Thread work. This is the vanilla game's mechanism for
/// ensuring no AI physics tasks are in-flight before cell destruction.
///
/// Must be called from the main thread before Stage 5 cell unload.
/// Without this drain, IOManager tasks dispatch to AI Linear Task Threads
/// which access freed Havok collision shapes -> crash at 0x00C94DA5.
///
/// See: analysis/ghidra/output/memory/vanilla_ai_io_drain.txt
unsafe fn stop_havok_drain() {
    let stop = unsafe {
        FnPtr::<types::HavokStopStartFn>::from_address_unchecked(
            super::super::statics::HAVOK_STOP_START_ADDR,
        )
    }
    .as_fn();
    unsafe { stop(0) };
}

/// StartHavok (FUN_008324e0, mode=1).
///
/// Restarts Havok simulation after destruction. Must be paired with a
/// prior `stop_havok_drain()` call. Called on the main thread after
/// `post_destruction_restore()` so the world is unlocked before the
/// simulation resumes stepping.
unsafe fn start_havok() {
    let start = unsafe {
        FnPtr::<types::HavokStopStartFn>::from_address_unchecked(
            super::super::statics::HAVOK_STOP_START_ADDR,
        )
    }
    .as_fn();
    unsafe { start(1) };
}

/// Prevent new IO dequeues and wait for active BSTaskManagerThread iterations.
///
/// Probes each thread's iter_sem (BSTaskManagerThread+0x1C) with a zero-
/// timeout WaitForSingleObject. WAIT_TIMEOUT means the thread is processing a
/// task. `wait_limit_ms` is one aggregate budget shared by every worker and
/// the background-clone thread. Zero performs a nonblocking acquisition.
///
/// Must be called from the main thread before Stage 5 cell unload.
/// Without this barrier, IO threads and BackgroundCloneThread read
/// freed cell data -> UAF crash (see crash_root_cause_io_thread_uaf.md).
///
/// # Safety
///
/// The executable identity and IOManager layouts must match the validated
/// addresses in [`addr`]. The caller must be the main thread and must retain
/// the returned guard across the complete destruction transaction.
unsafe fn acquire_io_dequeue_barrier(wait_limit_ms: u32) -> Option<IoDequeueBarrier> {
    let io_mgr = unsafe { *(addr::IO_MANAGER_SINGLETON as *const *mut c_void) };
    if io_mgr.is_null() {
        return Some(IoDequeueBarrier { lock: None });
    }

    let lock = unsafe {
        (io_mgr.cast::<u8>())
            .add(addr::IO_DEQUEUE_LOCK_OFFSET)
            .cast::<u32>()
    };
    let acquire =
        unsafe { FnPtr::<EngineSpinLockFn>::from_address_unchecked(addr::SPIN_LOCK_ACQUIRE) }
            .as_fn();
    unsafe { acquire(lock.cast(), IO_BARRIER_LABEL.as_ptr()) };
    let barrier = IoDequeueBarrier { lock: Some(lock) };

    let thread_count =
        unsafe { *((io_mgr as *const u8).add(addr::IO_THREAD_COUNT_OFFSET) as *const u32) };
    if !(1..=8).contains(&thread_count) {
        IO_BARRIER_LAYOUT_FAILURES.fetch_add(1, Ordering::Relaxed);
        log::error!(
            "[IO_BARRIER] Implausible IO worker count {}, skipping worker barrier",
            thread_count
        );
        return None;
    }

    let thread_array = unsafe {
        *((io_mgr as *const u8).add(addr::IO_THREAD_ARRAY_OFFSET) as *const *const *mut c_void)
    };
    if thread_array.is_null() {
        IO_BARRIER_LAYOUT_FAILURES.fetch_add(1, Ordering::Relaxed);
        log::error!("[IO_BARRIER] IO worker array is null, skipping worker barrier");
        return None;
    }

    let mut wait_budget_ms = wait_limit_ms;
    for index in 0..thread_count {
        let thread = unsafe { *thread_array.add(index as usize) };
        if !thread.is_null()
            && !unsafe { wait_for_bstask_thread(thread, Some(index), &mut wait_budget_ms) }
        {
            return None;
        }
    }

    if !unsafe { wait_for_background_clone_thread(&mut wait_budget_ms) } {
        return None;
    }
    Some(barrier)
}

unsafe fn wait_for_background_clone_thread(wait_budget_ms: &mut u32) -> bool {
    let model_loader = unsafe { *(addr::MODEL_LOADER as *const *mut c_void) };
    if model_loader.is_null() {
        return true;
    }
    let thread = unsafe { *((model_loader as *const u8).add(0x28) as *const *mut c_void) };
    if thread.is_null() {
        true
    } else {
        unsafe { wait_for_bstask_thread(thread, None, wait_budget_ms) }
    }
}

unsafe fn wait_for_bstask_thread(
    thread: *mut c_void,
    index: Option<u32>,
    wait_budget_ms: &mut u32,
) -> bool {
    let sem_raw = unsafe {
        *((thread as *const u8).add(addr::BST_ITER_SEM_HANDLE_OFFSET) as *const *mut c_void)
    };
    if sem_raw.is_null() {
        return false;
    }
    let Ok(sem) = (unsafe { BorrowedHandle::from_raw(sem_raw) }) else {
        return false;
    };

    let mut waited = 0u32;
    loop {
        match winapi::wait_for_single_object(sem, 0) {
            WaitResult::Signaled => {
                let _ = winapi::release_semaphore(sem, 1);
                break;
            }
            WaitResult::Timeout => {
                if *wait_budget_ms == 0 {
                    if waited == 0 {
                        return false;
                    }
                    IO_BARRIER_TIMEOUTS.fetch_add(1, Ordering::Relaxed);
                    match index {
                        Some(index) => log::warn!(
                            "[IO_BARRIER] Worker {} still busy after aggregate wait budget expired; memory cleanup deferred",
                            index,
                        ),
                        None => log::warn!(
                            "[IO_BARRIER] Background clone thread still busy after aggregate wait budget expired; memory cleanup deferred"
                        ),
                    }
                    return false;
                }
                waited += 1;
                *wait_budget_ms -= 1;
                winapi::sleep(1);
            }
            _ => return false,
        }
    }

    if waited > 0 {
        match index {
            Some(index) => {
                log::debug!("[IO_BARRIER] Worker {} idle after {}ms", index, waited)
            }
            None => log::debug!(
                "[IO_BARRIER] Background clone thread idle after {}ms",
                waited
            ),
        }
    }
    true
}

pub fn io_barrier_diagnostic_counts() -> (u64, u64) {
    (
        u64::from(IO_BARRIER_LAYOUT_FAILURES.load(Ordering::Relaxed)),
        u64::from(IO_BARRIER_TIMEOUTS.load(Ordering::Relaxed)),
    )
}

/// Owns the IO barrier and the native scene/Havok teardown interval.
pub(crate) struct Destruction {
    _io_barrier: IoDequeueBarrier,
    state: Option<[u8; 12]>,
}

impl Destruction {
    /// Drain background work and enter the native destruction interval.
    ///
    /// # Safety
    /// The caller owns the recovery transaction on the engine main thread.
    pub(crate) unsafe fn begin(wait_limit_ms: u32) -> Option<Self> {
        let io_barrier = unsafe { acquire_io_dequeue_barrier(wait_limit_ms)? };
        unsafe { stop_havok_drain() };
        let state = unsafe { pre_destruction_setup() };
        Some(Self {
            _io_barrier: io_barrier,
            state: Some(state),
        })
    }

    /// Run the captured stage provider while the engine is quiescent.
    ///
    /// # Safety
    /// The interval is active and `stage` is a native main-thread stage.
    pub(crate) unsafe fn run_oom_stage(&self, stage: i32) -> i32 {
        debug_assert!(self.state.is_some());
        unsafe { run_original_oom_stage(stage) }
    }

    /// Run the deferred cleanup sequence using the native setup byte.
    pub(crate) fn cleanup_deferred(&self) {
        if let Some(state) = &self.state {
            unsafe { deferred_cleanup_small(state[5]) };
        }
    }

    /// Restore scene state and restart Havok. The IO guard remains owned
    /// until drop so callers can finish the transaction's diagnostics.
    pub(crate) fn restore(&mut self) {
        if let Some(mut state) = self.state.take() {
            unsafe { post_destruction_restore(&mut state) };
            unsafe { start_havok() };
        }
    }
}

impl Drop for Destruction {
    fn drop(&mut self) {
        self.restore();
    }
}
