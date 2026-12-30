//! Engine lifecycle hooks installed with a GameHeap replacement.
//!
//! The GameHeap entry points themselves live in `game_heap`. Frame-level
//! orchestration here is limited to things that are not allocator-state
//! dependent:
//!   - main-thread id capture on the first Phase 7 frame
//!   - vanilla per-frame PDD drain pass-through
//!   - optional legacy full PDD drain (10 s cooldown)
//!   - coordinated native reclamation under proven process VAS pressure
//!   - AI start / AI join sync flags
//!   - native OOM retry with safe BSTaskManagerThread semaphore release
//!
//! The common post-threads continuation services preventive pressure.
//! An outstanding linear dispatch vetoes admission even if a frame branch
//! skipped its wait. Native scene setup does not join AI jobs.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::{mem::size_of, ptr};

use libc::c_void;
use libpsycho::os::windows::winapi::is_readable_ptr;

use super::engine::{globals, memory_check};
use super::game_guard;
use super::hang::{self, Site};
use super::pressure::PressureRelief;
use super::statics;

/// Phase 7: per-frame queue drain (before AI_START).
///
/// Orchestration is intentionally minimal and game-state-free. The
/// allocator tiers are always "active"; there is no loading / menu /
/// console branching here.
pub unsafe extern "C" fn hook_per_frame_queue_drain() {
    hang::phase7_enter();

    // Capture the main thread id on the first Phase 7 frame. Cheap to
    // call every frame since it short-circuits once set.
    globals::set_main_thread_id();

    // Vanilla per-frame PDD drain. Skip if any queue has a NULL buffer
    // (memcpy(NULL) crash defence).
    if let Ok(original) = statics::PER_FRAME_QUEUE_DRAIN_HOOK.original() {
        if !pdd_queues_have_valid_buffers() {
            log::warn!("[PDD] Queue buffer is NULL, skipping drain this frame");
            hang::mark_main(Site::Phase7Exit);
            return;
        }

        unsafe { original() };
    }

    // Optional legacy full PDD drain. Ghidra shows full PDD drains whole
    // queues while vanilla per-frame PDD drains small fixed budgets. The
    // old always-on 10 s purge is therefore too aggressive for gheap
    // reuse semantics and is now opt-in only.
    maybe_drain_pdd();
    hang::mark_main(Site::Phase7Exit);
}

/// Cooldown gate + optional direct PDD purge on a 10 s cadence.
fn maybe_drain_pdd() {
    const STAGE4_COOLDOWN_MS: u64 = 10_000;
    static LAST_STAGE4_MS: AtomicU64 = AtomicU64::new(0);
    static DISABLED_LOGGED: AtomicBool = AtomicBool::new(false);

    let enabled = crate::config::get_config()
        .map(|c| c.memory.gheap_periodic_pdd_purge)
        .unwrap_or(false);
    if !enabled {
        if !DISABLED_LOGGED.swap(true, Ordering::Relaxed) {
            log::debug!(
                "[PDD] Periodic blocking purge off (only the game's per-frame deferred cleanup runs)"
            );
        }
        return;
    }

    let now = libpsycho::os::windows::winapi::get_tick_count() as u64;
    let last = LAST_STAGE4_MS.load(Ordering::Relaxed);
    if now.saturating_sub(last) < STAGE4_COOLDOWN_MS {
        return;
    }
    if LAST_STAGE4_MS
        .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }

    // Full blocking PDD purge, no Havok involvement, no PPL drain.
    unsafe { globals::pdd_purge() };
    PERIODIC_PURGES.fetch_add(1, Ordering::Relaxed);
}

/// Periodic blocking purges completed this session.
static PERIODIC_PURGES: AtomicU64 = AtomicU64::new(0);

/// Live periodic purge and purges it ran, for the dashboard.
pub(crate) fn periodic_purge_evidence() -> crate::mods::feature_probe::Evidence {
    let enabled = crate::config::get_config().is_ok_and(|c| c.memory.gheap_periodic_pdd_purge);
    crate::mods::feature_probe::Evidence::counted(
        enabled && statics::PER_FRAME_QUEUE_DRAIN_HOOK.is_enabled(),
        PERIODIC_PURGES.load(Ordering::Relaxed),
    )
}

/// Phase 10: post-render maintenance (before AI_JOIN).
pub unsafe extern "thiscall" fn hook_main_loop_maintenance(this: *mut c_void) {
    hang::phase10_enter();

    if let Ok(original) = statics::MAIN_LOOP_MAINTENANCE_HOOK.original() {
        unsafe { original(this) };
        hang::mark_main_site(Site::PostSwapReturned);
    }
    if let Some(pr) = PressureRelief::instance() {
        pr.calibrate_baseline();
    }

    {
        super::vanilla_large_heap::run_once();
        super::vanilla_large_heap::poll_default_tail_contract();
    }
    hang::mark_main(Site::Phase10Exit);
}

/// Main::OnIdle calls this once after non-render-safe AI updates.
/// Finish delayed scripts, native task queues and menu work before testing
/// eligibility. No other caller of the native routine is redirected.
pub unsafe extern "thiscall" fn hook_post_threads(this: *mut c_void) {
    let Ok(original) = statics::POST_THREADS_HOOK.original() else {
        return;
    };
    hang::mark_main_site(Site::PostThreads);
    unsafe { original(this) };
    hang::mark_main_site(Site::PostThreadsReturned);
    if let Some(pressure) = PressureRelief::instance() {
        pressure.relieve_pending_vas_pressure();
    }
}

/// Reconcile stale serialized radio forms at the load boundary. The caller at
/// `0x00836AF0` checks the first wrapper pointer immediately after this call;
/// when it is NULL, vanilla destroys the wrapper and unlinks its list node.
/// Keeping validation here removes two IsBadReadPtr probes from every active
/// station update while preserving the engine's own ownership protocol.
pub unsafe extern "thiscall" fn hook_radio_station_resolve(
    station: *mut c_void,
    load_context: *mut c_void,
) {
    if let Ok(original) = statics::RADIO_STATION_RESOLVE_HOOK.original() {
        unsafe { original(station, load_context) };
    }

    if station.is_null() || !unsafe { is_readable_ptr(station.cast_const(), size_of::<usize>()) } {
        return;
    }

    let form = unsafe { ptr::read_unaligned(station.cast::<*mut c_void>()) };
    let Some(reason) = (unsafe { invalid_radio_form(form) }) else {
        return;
    };

    unsafe { ptr::write_unaligned(station.cast::<*mut c_void>(), ptr::null_mut()) };

    static STALE_STATIONS: AtomicU64 = AtomicU64::new(0);
    let count = STALE_STATIONS.fetch_add(1, Ordering::Relaxed) + 1;
    if crate::mods::diagnostics::should_log_power_of_two(count) {
        let station_pool = super::pool::ptr_info(station.cast_const());
        let form_pool = super::pool::ptr_info(form.cast_const());
        log::warn!(
            "[RADIO] Stale station removed during load reconciliation: reason={} station=0x{:08X} form=0x{:08X} station_pool={:?} form_pool={:?} total={}",
            reason,
            station as usize,
            form as usize,
            station_pool,
            form_pool,
            count,
        );
    }
}

#[inline]
unsafe fn invalid_radio_form(form: *mut c_void) -> Option<&'static str> {
    const FNV_TEXT: std::ops::Range<usize> = 0x0040_0000..0x00E0_0000;
    const FNV_RDATA: std::ops::Range<usize> = 0x0100_0000..0x0110_0000;

    if form.is_null() {
        return None;
    }
    if (form as usize) & (size_of::<usize>() - 1) != 0 {
        return Some("form-unaligned");
    }
    if !unsafe { is_readable_ptr(form.cast_const(), 0x10) } {
        return Some("form-unreadable");
    }

    let vtable = unsafe { ptr::read_unaligned(form.cast::<usize>()) };
    if !FNV_RDATA.contains(&vtable) {
        return Some("form-vtable");
    }
    let first_method = unsafe { ptr::read_unaligned(vtable as *const usize) };
    if !FNV_TEXT.contains(&first_method) {
        return Some("form-method");
    }
    None
}

/// Phase 8: AI thread dispatch. Sets AI_ACTIVE flag before dispatching.
pub unsafe extern "fastcall" fn hook_ai_thread_start(mgr: *mut c_void) {
    hang::ai_start_enter();
    game_guard::set_ai_active();
    if let Ok(original) = statics::AI_THREAD_START_HOOK.original() {
        unsafe { original(mgr) };
    }
}

/// AI_JOIN: AI threads completed, so the game can safely leave the
/// AI-active guard state.
pub unsafe extern "fastcall" fn hook_ai_thread_join(mgr: *mut c_void) {
    hang::ai_join_enter();
    if let Ok(original) = statics::AI_THREAD_JOIN_HOOK.original() {
        unsafe { original(mgr) };
        game_guard::clear_ai_active();
    }
}

// ---- IOManager pause and resume hooks ----

pub unsafe extern "fastcall" fn hook_io_manager_pause(this: *mut c_void) {
    game_guard::mark_io_pause();
    if let Ok(original) = statics::IO_MANAGER_PAUSE_HOOK.original() {
        unsafe { original(this) };
    }
}

pub unsafe extern "fastcall" fn hook_io_manager_resume(this: *mut c_void) {
    game_guard::io_resume_enter();
    if let Ok(original) = statics::IO_MANAGER_RESUME_HOOK.original() {
        unsafe { original(this) };
    }
    game_guard::mark_io_resume();
}

/// Check if PDD queues with pending items have valid buffer pointers.
fn pdd_queues_have_valid_buffers() -> bool {
    const BUFFER_OFFSET: usize = 0x04;
    let queues = [
        super::engine::addr::NINODE_QUEUE,
        super::engine::addr::FORM_QUEUE,
        super::engine::addr::GENERIC_QUEUE,
        super::engine::addr::ANIM_QUEUE,
        super::engine::addr::TEXTURE_QUEUE,
    ];
    for &base in &queues {
        let count =
            unsafe { *((base + super::engine::addr::PDD_QUEUE_COUNT_OFFSET) as *const u16) };
        if count == 0 {
            continue;
        }
        let buf = unsafe { *((base + BUFFER_OFFSET) as *const usize) };
        if buf == 0 {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// OOM Stage 8 hook (HeapCompact)
// ---------------------------------------------------------------------------

pub unsafe extern "thiscall" fn hook_oom_stage_exec(
    heap_singleton: *mut c_void,
    primary_heap: *mut c_void,
    stage: i32,
    done: *mut u8,
) -> i32 {
    if (0..=6).contains(&stage) {
        // Retail writes the allow-system-allocation byte before dispatch,
        // including paths that perform no cleanup. Direct callers consume
        // the next pass. CheckMemoryLevel instead increments its own index.
        unsafe { *done = 1 };
        if !globals::is_main_thread_by_tid() {
            unsafe { memory_check::request(heap_singleton) };
            return stage + 1;
        }
        if !memory_check::refused()
            && let Ok(original) = statics::OOM_STAGE_EXEC_HOOK.original()
            && let Some(next) = unsafe {
                super::memory_lifecycle::run_guarded_oom_stage(stage, || {
                    original(heap_singleton, primary_heap, stage, done)
                })
            }
        {
            return next;
        }
        unsafe { memory_check::defer(heap_singleton) };
        return stage + 1;
    }

    if stage != 8 {
        if let Ok(original) = statics::OOM_STAGE_EXEC_HOOK.original() {
            return unsafe { original(heap_singleton, primary_heap, stage, done) };
        }
        return stage + 1;
    }

    unsafe { memory_check::request(heap_singleton) };
    if globals::is_main_thread_by_tid() {
        unsafe { *done = 1 };
        return stage + 1;
    }

    if unsafe { globals::claim_worker_retry() } {
        if !unsafe { super::engine::globals::worker_retry_delay() } {
            log::error!("[BSTASK] Iteration handoff failed, stopping native recovery");
            unsafe { *done = 1 };
            return stage + 1;
        }
        return stage;
    }

    unsafe { *done = 1 };
    stage + 1
}
