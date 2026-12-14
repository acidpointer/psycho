//! Coordinated engine-memory lifecycle and final allocation recovery.
//!
//! Repeated cell transitions can leave native scene, texture, PDD, async, and
//! model-loader ownership under process VAS pressure. This module consumes a
//! proven pressure request through one native Begin/Free/End transaction. It
//! does not run a periodic or unconditional post-load PDD purge.
//!
//! Final main-thread allocator failure calls the native stage executor with
//! the IO barrier and native scene setup active. The existing call order has
//! no verified AI/Havok barrier. Workers retain the native stage-8
//! publish/wait/retry contract. A process-wide owner prevents cleanup
//! allocations from recursively entering another destruction transaction.

use std::ptr::null_mut;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use libc::c_void;

use super::block;
use super::engine::globals::{self, Destruction};
use super::engine::recovery_log;

static PRESSURE_REQUEST: AtomicU64 = AtomicU64::new(0);
static PRESSURE_HANDLED: AtomicU64 = AtomicU64::new(0);
static RECOVERY_OWNER_THREAD: AtomicU32 = AtomicU32::new(0);

/// Publish a pressure generation for main-thread native memory reclamation.
pub(crate) fn request_pressure(generation: u64) {
    PRESSURE_REQUEST.fetch_max(generation, Ordering::Release);
}

/// Consume pending pressure reclamation at Phase 10.
///
/// The caller is the established main-thread maintenance hook. Existing
/// behavior defers cleanup while the player's heartbeat sound handle is active.
pub(crate) fn on_main_thread_frame() {
    if !globals::is_main_thread_by_tid() {
        return;
    }

    let pressure = PRESSURE_REQUEST.load(Ordering::Acquire);
    let pressure_pending = pressure > PRESSURE_HANDLED.load(Ordering::Acquire);
    if !pressure_pending || globals::heartbeat_handle_blocks_pressure() {
        return;
    }

    if unsafe { run_native_memory_free("vas-pressure") } {
        PRESSURE_HANDLED.store(pressure, Ordering::Release);
    }
}

/// Recover one final allocator failure through the native retry lifecycle.
///
/// # Safety
/// `retry` attempts the original GameHeap request once without entering
/// native recovery. It must return null or an allocation with the requested
/// ownership and alignment.
pub(crate) unsafe fn recover_allocation(retry: impl FnMut() -> *mut c_void) -> *mut c_void {
    if !globals::main_thread_id_is_set() {
        return null_mut();
    }

    let thread = libpsycho::os::windows::winapi::get_current_thread_id();
    let owner = RECOVERY_OWNER_THREAD.load(Ordering::Acquire);
    if owner == thread {
        return null_mut();
    }
    if !globals::is_main_thread_by_tid() {
        let sample = recovery_log::audio_retry(thread);
        let result = unsafe { recover_worker_allocation(retry) };
        if let Some(sample) = sample {
            sample.finish();
        }
        return result;
    }
    if RECOVERY_OWNER_THREAD
        .compare_exchange(0, thread, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return null_mut();
    }

    let result = unsafe { recover_main_allocation(retry) };
    RECOVERY_OWNER_THREAD.store(0, Ordering::Release);
    result
}

/// Run one externally requested native OOM stage under the same destruction
/// barriers as Psycho's owned retry sequence.
///
/// This covers native GameHeap and HeapCompact callers that reach the shared
/// stage executor independently of gheap allocation. One stage gets one
/// complete barrier transaction because the native caller may stop retrying as
/// soon as its next allocation succeeds.
///
/// # Safety
///
/// The caller must be the main-thread shared OOM-stage hook, and `call` must
/// invoke the captured native stage provider with its original valid ABI and
/// arguments. The native stage may inspect and destroy engine-owned objects.
pub(crate) unsafe fn run_guarded_oom_stage(stage: i32, call: impl FnOnce() -> i32) -> Option<i32> {
    let thread = libpsycho::os::windows::winapi::get_current_thread_id();
    if RECOVERY_OWNER_THREAD
        .compare_exchange(0, thread, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return None;
    }
    let sample = recovery_log::native_stage(stage);
    let result = unsafe { run_guarded_oom_stage_owned(call) };
    if let Some(sample) = sample
        && result.is_some()
    {
        sample.finish();
    }
    RECOVERY_OWNER_THREAD.store(0, Ordering::Release);
    result
}

unsafe fn run_guarded_oom_stage_owned(call: impl FnOnce() -> i32) -> Option<i32> {
    let _destruction = unsafe { Destruction::begin(500)? };
    let next = call();
    let _ = block::retire_empty_after_engine_cleanup();
    Some(next)
}

unsafe fn recover_main_allocation(mut retry: impl FnMut() -> *mut c_void) -> *mut c_void {
    let sample = recovery_log::main_retry();
    let Some(mut destruction) = (unsafe { Destruction::begin(500) }) else {
        return null_mut();
    };

    let mut stage = 0i32;
    let mut result = null_mut();
    while stage <= 6 {
        stage = unsafe { destruction.run_oom_stage(stage) };
        result = retry();
        if !result.is_null() {
            break;
        }
    }
    let retired = block::retire_empty_after_engine_cleanup();
    if result.is_null() && retired.slots_retired > 0 {
        result = retry();
    }
    destruction.restore();
    if let Some(sample) = sample {
        sample.finish();
    }

    if retired.slots_retired > 0 {
        log::warn!(
            "[OOM] Native recovery released medium extents: retired={}/{} reserved={}MB committed={}MB failures={}",
            retired.slots_retired,
            retired.eligible_slots,
            retired.reserved_bytes / super::vas::MB,
            retired.committed_bytes / super::vas::MB,
            retired.release_failures,
        );
    }
    result
}

unsafe fn recover_worker_allocation(mut retry: impl FnMut() -> *mut c_void) -> *mut c_void {
    let mut stage = 8i32;
    loop {
        let (next, done) = unsafe { globals::run_single_oom_stage(stage) };
        let result = retry();
        if !result.is_null() {
            return result;
        }
        if done || next > 8 {
            return null_mut();
        }
        stage = next;
    }
}

unsafe fn run_native_memory_free(reason: &'static str) -> bool {
    let thread = libpsycho::os::windows::winapi::get_current_thread_id();
    if RECOVERY_OWNER_THREAD
        .compare_exchange(0, thread, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    let result = unsafe { run_native_memory_free_owned(reason) };
    RECOVERY_OWNER_THREAD.store(0, Ordering::Release);
    result
}

unsafe fn run_native_memory_free_owned(reason: &'static str) -> bool {
    // Transition pressure is preventative, not an allocation emergency. Never
    // add a frame hitch waiting for active streaming; preserve the request and
    // retry at a later Phase 10 when all native workers are already idle.
    let Some(mut destruction) = (unsafe { Destruction::begin(0) }) else {
        return false;
    };

    let sample = recovery_log::pressure_cleanup();
    destruction.cleanup_deferred();
    let retired = block::retire_empty_after_engine_cleanup();
    destruction.restore();
    sample.finish();

    log::info!(
        "[MEMORY] Native reclamation complete: reason={} retired={}/{} extents reserved={}MB committed={}MB failures={}",
        reason,
        retired.slots_retired,
        retired.eligible_slots,
        retired.reserved_bytes / super::vas::MB,
        retired.committed_bytes / super::vas::MB,
        retired.release_failures,
    );
    true
}
