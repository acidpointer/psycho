//! Ownership of FNV third-person framing globals and desired distance.
//!
//! The framing writer runs at configuration or camera-update boundaries. It
//! captures one native baseline and restores only values it still owns. A
//! contended update remains pending for the next boundary.
//!
//! The shoulder side is the configured `fOverShoulderPosX` multiplied by the
//! blended shoulder sign from `aim_framing`. Each camera update may publish a
//! new side through [`apply_shoulder`], which writes only while the live value
//! is still Atom's last publication and records it as owned, so restoration
//! stays exact and a configuration reconcile keeps the current shoulder.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use super::{CONFIG, ThirdPersonConfig, external_owner_active, native};

static FRAMING_CONTRACT_ACTIVE: AtomicBool = AtomicBool::new(false);
static FRAMING_DIRTY: AtomicBool = AtomicBool::new(true);
static FRAMING: FramingStore = FramingStore::new();

pub(super) fn admitted() -> bool {
    FRAMING_CONTRACT_ACTIVE.load(Ordering::Acquire)
}

pub(super) fn request_update() {
    FRAMING_DIRTY.store(true, Ordering::Release);
}

pub(super) fn admit() {
    FRAMING_CONTRACT_ACTIVE.store(true, Ordering::Release);
    request_update();
    reconcile();
}

struct FramingStore {
    borrowed: AtomicBool,
    state: UnsafeCell<FramingState>,
}

// Framing reconciliation is game-thread work. The lease still makes an
// unexpected overlapping MCM/camera callback fail closed without exposing two
// mutable references to the captured native baseline.
unsafe impl Sync for FramingStore {}

impl FramingStore {
    const fn new() -> Self {
        Self {
            borrowed: AtomicBool::new(false),
            state: UnsafeCell::new(FramingState::new()),
        }
    }

    fn with_state<R>(&self, operation: impl FnOnce(&mut FramingState) -> R) -> Option<R> {
        self.borrowed
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        struct Release<'a>(&'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::Release);
            }
        }
        let release = Release(&self.borrowed);
        // SAFETY: the successful compare-exchange is the only mutable lease.
        let result = operation(unsafe { &mut *self.state.get() });
        drop(release);
        Some(result)
    }

    fn reconcile(&self, config: ThirdPersonConfig, requested: bool) -> Option<bool> {
        self.with_state(|state| state.reconcile(config, requested))
    }
}

#[derive(Clone, Copy)]
struct FramingState {
    active: bool,
    baseline: native::NativeFraming,
    last_written: native::NativeFraming,
    shoulder: f32,
}

impl FramingState {
    const fn new() -> Self {
        let empty = native::NativeFraming {
            minimum_distance: 0.0,
            maximum_distance: 0.0,
            vanity_maximum_distance: 0.0,
            side_offset: 0.0,
            height_offset: 0.0,
        };
        Self {
            active: false,
            baseline: empty,
            last_written: empty,
            shoulder: 1.0,
        }
    }

    fn reconcile(&mut self, config: ThirdPersonConfig, requested: bool) -> bool {
        if !requested {
            if self.active {
                unsafe { native::restore_framing(self.baseline, self.last_written) };
                self.active = false;
            }
            return true;
        }

        let desired = native::NativeFraming {
            minimum_distance: config.minimum_distance(),
            maximum_distance: config.maximum_distance(),
            vanity_maximum_distance: config.maximum_distance(),
            side_offset: config.side_offset() * self.shoulder,
            height_offset: config.height_offset(),
        };
        if !self.active {
            let Some(baseline) = (unsafe { native::read_framing() }) else {
                return false;
            };
            if !unsafe { native::write_framing(desired) }
                || !unsafe { native::write_desired_distance(config.start_distance()) }
            {
                unsafe { native::restore_framing(baseline, desired) };
                return false;
            }
            self.baseline = baseline;
            self.last_written = desired;
            self.active = true;
            return true;
        }

        if !unsafe { native::write_framing(desired) } {
            return false;
        }
        self.last_written = desired;
        if let Some(distance) = unsafe { native::desired_distance() } {
            let clamped = distance.clamp(config.minimum_distance(), config.maximum_distance());
            if clamped.to_bits() != distance.to_bits() {
                let _ = unsafe { native::write_desired_distance(clamped) };
            }
        }
        true
    }

    fn apply_shoulder(&mut self, config: ThirdPersonConfig, shoulder: f32) {
        if !shoulder.is_finite() {
            return;
        }
        self.shoulder = shoulder.clamp(-1.0, 1.0);
        if !self.active {
            return;
        }
        let side = config.side_offset() * self.shoulder;
        if side.to_bits() == self.last_written.side_offset.to_bits() {
            return;
        }
        if unsafe { native::write_owned_side_offset(self.last_written.side_offset, side) } {
            self.last_written.side_offset = side;
        }
    }
}

/// Publish this camera update's blended shoulder side.
///
/// Runs at the camera-update boundary after framing reconciliation. Contention
/// or a foreign owner leaves the native value untouched for this frame.
pub(super) fn apply_shoulder(shoulder: f32) {
    if !FRAMING_CONTRACT_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let config = CONFIG.load();
    if !config.framing_enabled() || external_owner_active() {
        return;
    }
    let _ = FRAMING.with_state(|state| state.apply_shoulder(config, shoulder));
}

pub(super) fn reconcile() {
    if !FRAMING_DIRTY.load(Ordering::Acquire) || !FRAMING_DIRTY.swap(false, Ordering::AcqRel) {
        return;
    }
    if !FRAMING_CONTRACT_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let config = CONFIG.load();
    let requested = config.framing_enabled() && !external_owner_active();
    if FRAMING.reconcile(config, requested) != Some(true) {
        FRAMING_DIRTY.store(true, Ordering::Release);
    }
}
