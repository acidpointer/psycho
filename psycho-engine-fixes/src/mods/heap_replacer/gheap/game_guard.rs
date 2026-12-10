//! AI and IOManager call state used by hang diagnostics.

use std::sync::atomic::{AtomicBool, Ordering};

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

/// Last observed pause request, cleared when the resume call returns.
/// Diagnostic only. This flag does not prove worker quiescence.
static IO_PAUSE_REQUESTED: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn mark_io_pause() {
    IO_PAUSE_REQUESTED.store(true, Ordering::Release);
}

#[inline]
pub fn mark_io_resume() {
    IO_PAUSE_REQUESTED.store(false, Ordering::Release);
}

#[inline]
pub fn io_pause_requested() -> bool {
    IO_PAUSE_REQUESTED.load(Ordering::Acquire)
}
