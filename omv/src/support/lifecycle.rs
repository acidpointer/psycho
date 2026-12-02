//! Shared graphics lifecycle publications. Writers keep their established callback order.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

static RENDER_EPOCH: AtomicU32 = AtomicU32::new(1);

/// Return the current serialized render epoch.
pub(crate) fn render_epoch() -> u32 {
    RENDER_EPOCH.load(Ordering::Acquire)
}

pub(crate) fn advance_render_epoch(epoch: &AtomicU32) {
    epoch.fetch_add(1, Ordering::AcqRel);
}

pub(crate) fn finish_render_epoch() {
    advance_render_epoch(&RENDER_EPOCH);
}

pub(crate) const DEFERRED_INSTALL_NOT_STARTED: u8 = 0;
pub(crate) const DEFERRED_INSTALL_IN_PROGRESS: u8 = 1;
pub(crate) const DEFERRED_INSTALL_COMPLETE: u8 = 2;

pub(crate) static DEFERRED_INSTALL_STATE: AtomicU8 = AtomicU8::new(DEFERRED_INSTALL_NOT_STARTED);

pub(crate) struct DeferredInstallAttempt<'a> {
    state: &'a AtomicU8,
    completed: bool,
}

impl DeferredInstallAttempt<'_> {
    pub(crate) fn complete(mut self) {
        self.state
            .store(DEFERRED_INSTALL_COMPLETE, Ordering::Release);
        self.completed = true;
    }
}

impl Drop for DeferredInstallAttempt<'_> {
    fn drop(&mut self) {
        if !self.completed {
            // Every DeferredInit installer is idempotent or re-enables its
            // prepared hook. Resetting the gate permits recovery from a
            // transient mailbox, device, or worker-spawn failure without ever
            // publishing a partial attempt as complete.
            self.state
                .store(DEFERRED_INSTALL_NOT_STARTED, Ordering::Release);
        }
    }
}

pub(crate) fn begin_deferred_install(
    state: &AtomicU8,
) -> Result<Option<DeferredInstallAttempt<'_>>, &'static str> {
    match state.compare_exchange(
        DEFERRED_INSTALL_NOT_STARTED,
        DEFERRED_INSTALL_IN_PROGRESS,
        Ordering::AcqRel,
        Ordering::Acquire,
    ) {
        Ok(_) => Ok(Some(DeferredInstallAttempt {
            state,
            completed: false,
        })),
        Err(DEFERRED_INSTALL_COMPLETE) => Ok(None),
        Err(_) => Err("deferred graphics hook installation is already in progress"),
    }
}

/// Return whether DeferredInit completed every essential graphics owner.
///
/// xNVSE may issue presentation messages during loading or after a failed
/// initialization attempt. This acquire load is the sole admission check for
/// the message-owned presentation path; no render state is reachable before
/// the complete DeferredInit publication.
pub(crate) fn deferred_graphics_ready() -> bool {
    DEFERRED_INSTALL_STATE.load(Ordering::Acquire) == DEFERRED_INSTALL_COMPLETE
}

static MASTER_EFFECTS_ENABLED: AtomicBool = AtomicBool::new(true);

pub(crate) fn effects_enabled() -> bool {
    MASTER_EFFECTS_ENABLED.load(Ordering::Acquire)
}

#[inline]

pub(crate) fn publish_effects_enabled(enabled: bool) {
    MASTER_EFFECTS_ENABLED.store(enabled, Ordering::Release);
}

static UNDERWATER_PUBLICATION_HOOK_READY: AtomicBool = AtomicBool::new(false);

static DEPTH_STAGE_HOOK_MASK: AtomicU8 = AtomicU8::new(0);

/// Return whether native underwater classification can be published safely.
pub(crate) fn underwater_publication_hook_ready() -> bool {
    UNDERWATER_PUBLICATION_HOOK_READY.load(Ordering::Acquire)
}

/// Return an exact diagnostic label for native depth-stage entry ownership.
pub(crate) fn depth_stage_hooks_status_label() -> &'static str {
    match DEPTH_STAGE_HOOK_MASK.load(Ordering::Acquire) {
        0 => "detached",
        0b1111 => "attached",
        _ => "partial",
    }
}

pub(crate) fn publish_underwater_ready(ready: bool) {
    UNDERWATER_PUBLICATION_HOOK_READY.store(ready, Ordering::Release);
}

pub(crate) fn publish_depth_stage_mask(mask: u8) {
    DEPTH_STAGE_HOOK_MASK.store(mask, Ordering::Release);
}

static DEVICE_GENERATION: AtomicU32 = AtomicU32::new(1);

pub(crate) fn d3d_device_generation() -> u32 {
    DEVICE_GENERATION.load(Ordering::Acquire)
}
pub(crate) fn next_device_generation() -> u32 {
    let mut current = DEVICE_GENERATION.load(Ordering::Acquire);
    loop {
        let next = current.wrapping_add(1).max(1);
        match DEVICE_GENERATION.compare_exchange_weak(
            current,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return next,
            Err(observed) => current = observed,
        }
    }
}

pub(crate) static WORLD_REQUIREMENTS: AtomicU32 = AtomicU32::new(0);
pub(crate) const REQUIRE_DIRECTIONAL_SHADOWS: u32 = 1 << 3;
/// Request post-Deferred directional maps for world-space haze shadowing.
/// Uses the existing requirements word; no static owner or startup touch is added.
pub(crate) fn needs_directional_shadows() -> bool {
    WORLD_REQUIREMENTS.load(Ordering::Acquire) & REQUIRE_DIRECTIONAL_SHADOWS != 0
}

pub(crate) static MENU_DIAGNOSTICS_STATE: AtomicU32 = AtomicU32::new(0);
pub(crate) const MENU_DIAGNOSTICS_ACTIVE_BIT: u32 = 1;
pub(crate) fn menu_diagnostics_active() -> bool {
    MENU_DIAGNOSTICS_STATE.load(Ordering::Relaxed) & MENU_DIAGNOSTICS_ACTIVE_BIT != 0
}
