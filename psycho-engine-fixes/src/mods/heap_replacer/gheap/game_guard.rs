//! AI, IOManager and recovery state used by hang diagnostics.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

// ---------------------------------------------------------------------------
// AI dispatch marker
// ---------------------------------------------------------------------------

static AI_ACTIVE: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn set_ai_active() {
    AI_ACTIVE.store(true, Ordering::Release);
}

#[inline]
pub fn clear_ai_active() {
    AI_ACTIVE.store(false, Ordering::Release);
}

#[inline]
pub fn is_ai_active() -> bool {
    AI_ACTIVE.load(Ordering::Acquire)
}

// ---------------------------------------------------------------------------
// IOManager pause/resume marker
// ---------------------------------------------------------------------------

// Diagnostic only. Nested Begin/End calls must not clear the outer pause.
static IO_PAUSE_CALLS: AtomicU64 = AtomicU64::new(0);
static IO_RESUME_CALLS: AtomicU64 = AtomicU64::new(0);
static IO_PAUSE_DEPTH: AtomicU32 = AtomicU32::new(0);

/// Count both native pauses and the outer Gheap reservation.
pub(super) fn mark_io_pause() {
    IO_PAUSE_CALLS.fetch_add(1, Ordering::Relaxed);
    IO_PAUSE_DEPTH.fetch_add(1, Ordering::Relaxed);
}

/// Count entry separately so a stalled native resume remains visible.
pub(super) fn io_resume_enter() {
    IO_RESUME_CALLS.fetch_add(1, Ordering::Relaxed);
}

/// Close one observed pause after native resume returns.
pub(super) fn mark_io_resume() {
    let _ = IO_PAUSE_DEPTH.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |depth| {
        depth.checked_sub(1)
    });
}

/// Approximate counts for stale heartbeat reports, never used for admission.
pub(super) fn io_snapshot() -> (u64, u64, bool) {
    (
        IO_PAUSE_CALLS.load(Ordering::Relaxed),
        IO_RESUME_CALLS.load(Ordering::Relaxed),
        IO_PAUSE_DEPTH.load(Ordering::Relaxed) != 0,
    )
}

/// A successful acquisition of the main recovery owner starts one trace.
#[repr(u8)]
pub(super) enum Reason {
    Pressure,
    Allocation,
    NativeStage,
}

// Single writer under RECOVERY_OWNER_THREAD. Keep the last boundary in one
// word so a watchdog sample never mixes owners. No engine reads on a stall.
static ACTIVE: AtomicU64 = AtomicU64::new(0);

/// Current operation within an exceptional main-thread recovery.
#[repr(u8)]
pub(super) enum Boundary {
    Admission,
    Setup,
    Cleanup,
    Retry,
    Retirement,
    Restore,
    Resume,
    Released,
}

/// Record the owner and reason only after excluding recursive attempts.
/// The top 16 bits are a wrapping generation retained across idle periods.
pub(super) fn begin(thread: u32, reason: Reason, stage: u8) {
    let generation = (ACTIVE.load(Ordering::Relaxed) >> 48).wrapping_add(1);
    ACTIVE.store(
        (generation << 48)
            | (u64::from(thread) << 16)
            | ((reason as u64) << 12)
            | (u64::from(stage) << 8)
            | Boundary::Admission as u64,
        Ordering::Relaxed,
    );
}

/// Record an entered boundary without taking locks or sampling a clock.
pub(super) fn mark(site: Boundary) {
    let value = ACTIVE.load(Ordering::Relaxed);
    ACTIVE.store((value & !0xff) | site as u64, Ordering::Relaxed);
}

/// Track repeated native stages inside a single allocation retry.
pub(super) fn stage(stage: i32) {
    let value = ACTIVE.load(Ordering::Relaxed);
    ACTIVE.store(
        (value & !0xfff) | ((stage as u64 & 15) << 8) | Boundary::Cleanup as u64,
        Ordering::Relaxed,
    );
}

/// Clear the active owner after the guard has fully unwound.
pub(super) fn end() {
    ACTIVE.fetch_and(0xffff << 48, Ordering::Relaxed);
}

/// Called only by stale heartbeat reporting.
pub(super) fn report_stall() {
    let value = ACTIVE.load(Ordering::Relaxed);
    let owner = (value >> 16) as u32;
    if owner == 0 {
        return;
    }
    let reason = match (value >> 12) & 15 {
        x if x == Reason::Pressure as u64 => "pressure",
        x if x == Reason::Allocation as u64 => "allocation",
        _ => "native-stage",
    };
    let site = [
        "admission",
        "setup",
        "cleanup",
        "retry",
        "retirement",
        "restore",
        "resume",
        "released",
    ]
    .get(value as u8 as usize)
    .copied()
    .unwrap_or("unknown");
    log::warn!(
        "[HANG] recovery={} owner={} reason={} stage={} waiting_in={}",
        value >> 48,
        owner,
        reason,
        (value >> 8) & 15,
        site
    );
}
