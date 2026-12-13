//! Combat framing: aim dolly, shoulder swap, and eased collision recovery.
//!
//! Purpose: give FNV's third-person camera the over-the-shoulder behavior of a
//! modern action game while keeping every native collision decision intact.
//!
//! Ownership and seams:
//!
//! - **Aim dolly.** While the player aims, the requested chase distance is
//!   shortened along FNV's exact pivot-to-camera ray before the native solver
//!   `PlayerCharacter::UpdateChaseCamera @0x0094A0C0` runs. The solver then
//!   casts and clips the shorter segment itself, so the dolly can only move
//!   the camera into space the native cast proves clear. Its persistent chase
//!   distance follows a shrinking request immediately (`len <= persistent`)
//!   and grows back at `fChase3rdPersonZUnitsPerSecond` (`0x011CD288`, default
//!   300 units/s).
//! - **Eased recovery.** After the solver clips the camera toward the player,
//!   its persistent distance re-expands linearly with an abrupt start and
//!   stop. [`ChaseRecovery`] presents that re-expansion through a critically
//!   damped follower that never exceeds the native result. Every presented
//!   point lies on the segment the native cast just cleared, so easing can
//!   only keep the camera closer to the player, never inside geometry. A new
//!   contraction is honored on the same frame.
//! - **Shoulder.** The native shoulder offset is `fOverShoulderPosX`
//!   (`0x011CDC5C`). It translates the camera rig and the collision pivot
//!   together inside `UpdateCamera`, so FNV's own cast keeps covering the
//!   shifted camera. Framing ownership (`framing.rs`) already owns that value;
//!   the swap only blends its sign through a critically damped spring.
//!
//! The swap choice persists for the process lifetime; temporal state resets
//! at every ownership boundary without animating, so a menu or load never
//! replays a transition. Nothing here allocates, locks, or logs.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::camera::spring::DampedSpring;
use crate::input::InputFrame;

use super::Vec3;

/// Dolly response; critically damped, about 0.35 s to settle.
const DOLLY_FREQUENCY: f32 = 10.0;
/// Shoulder swap response; critically damped, about 0.45 s to settle.
const SHOULDER_FREQUENCY: f32 = 9.0;
const CRITICAL: f32 = 1.0;
/// Smallest distance multiplier the dolly may request.
const MIN_DISTANCE_SCALE: f32 = 0.40;
/// Recovery follower frequency (rad/s), critically damped.
const RECOVERY_FREQUENCY: f32 = 10.0;
/// A native result this much shorter than requested is a collision clip.
const CLIP_EPSILON: f32 = 1.0;
/// Recovery hands back to the native result within this distance.
const RECOVERY_SETTLE: f32 = 0.05;
/// A pivot jump this large is a teleport or cut, not motion.
const PIVOT_CUT_DISTANCE: f32 = 200.0;
const MAX_STEP_SECONDS: f32 = 0.1;

/// Process-lifetime shoulder choice: `false` keeps the configured side.
static SHOULDER_SWAPPED: AtomicBool = AtomicBool::new(false);
/// Hook-owned recovery follower for the active ownership epoch.
static CHASE_RECOVERY: RecoveryCell = RecoveryCell::new();

/// Forget the recovery follower at an ownership or lifecycle boundary.
pub(super) fn reset_chase_recovery() {
    CHASE_RECOVERY.reset();
}

/// Resolve one native chase result through the shared follower.
pub(super) fn resolve_chase_recovery(
    pivot: Vec3,
    requested: f32,
    native: f32,
    delta_seconds: f32,
) -> f32 {
    CHASE_RECOVERY.resolve(pivot, requested, native, delta_seconds)
}

/// Shoulder-swap binding selected by `Camera:iShoulderKey`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShoulderBinding {
    /// No binding; the configured shoulder is fixed.
    Off,
    /// A DirectInput mouse button index (2 is the middle button).
    Mouse(u8),
    /// A DirectInput keyboard scancode.
    Key(u8),
}

impl ShoulderBinding {
    /// Largest accepted MCM list index.
    pub const MAX_INDEX: u8 = 10;

    /// Map the MCM list index to a binding.
    ///
    /// Order matches the shipped `Shoulder Key` list: Off, Middle Mouse,
    /// Mouse 4, Mouse 5, Q, X, C, Z, B, G, H. DirectInput numbers mouse buttons
    /// from zero (left, right, middle, X1, X2) and keys by `DIK_*` scancode.
    pub const fn from_index(index: u8) -> Self {
        match index {
            1 => Self::Mouse(2),
            2 => Self::Mouse(3),
            3 => Self::Mouse(4),
            4 => Self::Key(0x10),
            5 => Self::Key(0x2D),
            6 => Self::Key(0x2E),
            7 => Self::Key(0x2C),
            8 => Self::Key(0x30),
            9 => Self::Key(0x22),
            10 => Self::Key(0x23),
            _ => Self::Off,
        }
    }

    /// Return whether the bound control is currently held in `frame`.
    pub fn is_down(self, frame: &InputFrame) -> bool {
        match self {
            Self::Off => false,
            Self::Mouse(button) => frame.mouse().buttons_down() & (1 << button) != 0,
            Self::Key(scancode) => frame.key_down(scancode),
        }
    }
}

/// One framing step's inputs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FramingInput {
    /// Engine seconds since the previous accepted camera frame.
    pub delta_seconds: f32,
    /// Effective third-person aim (physical ADS or settled process aim).
    pub aiming: bool,
    /// Whether the shoulder binding is held.
    pub swap_held: bool,
    /// Whether gameplay owns input; edges outside gameplay never swap.
    pub gameplay: bool,
}

/// One framing step's outputs.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FramingOutput {
    /// Multiplier for the native requested chase distance, in `[0.4, 1]`.
    pub distance_scale: f32,
    /// Shoulder side in `[-1, 1]`; `1` is the configured side.
    pub shoulder: f32,
}

impl FramingOutput {
    /// Neutral framing: native distance and the configured shoulder.
    pub const NEUTRAL: Self = Self {
        distance_scale: 1.0,
        shoulder: 1.0,
    };
}

/// Temporal aim-dolly and shoulder state for one ownership epoch.
#[derive(Clone, Copy, Debug)]
pub struct FramingDynamics {
    dolly: DampedSpring,
    shoulder: DampedSpring,
    swap_held: bool,
    seeded: bool,
}

impl Default for FramingDynamics {
    fn default() -> Self {
        Self::new()
    }
}

impl FramingDynamics {
    /// An unseeded state; its first step snaps to the current targets.
    pub const fn new() -> Self {
        Self {
            dolly: DampedSpring::new(),
            shoulder: DampedSpring::new(),
            swap_held: false,
            seeded: false,
        }
    }

    /// Forget temporal history at an ownership boundary.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Advance one accepted camera frame.
    ///
    /// `aim_zoom` is the fraction of chase distance removed at full aim. A
    /// rising edge of the binding while gameplay owns input toggles the
    /// process-lifetime shoulder choice; the first step after a reset only
    /// records the held state, so a key held across a menu never swaps.
    pub fn update(&mut self, input: FramingInput, aim_zoom: f32) -> FramingOutput {
        let aim_zoom = if aim_zoom.is_finite() {
            aim_zoom.clamp(0.0, 1.0 - MIN_DISTANCE_SCALE)
        } else {
            0.0
        };
        if self.seeded && input.gameplay && input.swap_held && !self.swap_held {
            SHOULDER_SWAPPED.fetch_xor(true, Ordering::Relaxed);
        }
        self.swap_held = input.swap_held;
        let dolly_target = if input.aiming { aim_zoom } else { 0.0 };
        let shoulder_target = if SHOULDER_SWAPPED.load(Ordering::Relaxed) {
            -1.0
        } else {
            1.0
        };
        let dt = input.delta_seconds;
        if !self.seeded {
            self.dolly.reset_to(dolly_target);
            self.shoulder.reset_to(shoulder_target);
            self.seeded = true;
        } else if dt.is_finite() && dt > 0.0 {
            let dt = dt.min(MAX_STEP_SECONDS);
            self.dolly
                .advance(dolly_target, DOLLY_FREQUENCY, CRITICAL, dt);
            self.shoulder
                .advance(shoulder_target, SHOULDER_FREQUENCY, CRITICAL, dt);
        }
        FramingOutput {
            distance_scale: (1.0 - self.dolly.position()).clamp(MIN_DISTANCE_SCALE, 1.0),
            shoulder: self.shoulder.position().clamp(-1.0, 1.0),
        }
    }
}

/// Shorten a requested camera endpoint along FNV's pivot-to-camera ray.
///
/// The result is never longer than the request and never shorter than
/// `floor` (or the request itself when that is already shorter). Degenerate
/// or non-finite geometry returns `None` so the hook chains native values.
pub fn compose_aim_dolly(desired: Vec3, pivot: Vec3, scale: f32, floor: f32) -> Option<Vec3> {
    if !desired.is_finite() || !pivot.is_finite() || !scale.is_finite() || !floor.is_finite() {
        return None;
    }
    if scale >= 1.0 {
        return Some(desired);
    }
    let ray = desired - pivot;
    let length = ray.length();
    if !length.is_finite() || length <= f32::EPSILON {
        return None;
    }
    let target = (length * scale.max(MIN_DISTANCE_SCALE))
        .max(floor.max(0.0))
        .min(length);
    let composed = pivot + ray * (target / length);
    composed.is_finite().then_some(composed)
}

/// Eased presentation of the native chase distance after a collision clip.
///
/// The state is scalar distance along the current native ray, so it composes
/// with any shoulder, pivot, or follow geometry the native solver produced.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct ChaseRecovery {
    distance: f32,
    velocity: f32,
    recovering: bool,
    valid: bool,
}

impl ChaseRecovery {
    /// An unseeded follower; its first resolve presents the native result.
    pub const fn new() -> Self {
        Self {
            distance: 0.0,
            velocity: 0.0,
            recovering: false,
            valid: false,
        }
    }

    /// Return whether an eased re-expansion is in progress.
    pub const fn recovering(&self) -> bool {
        self.recovering
    }

    /// Return the distance to present for this frame.
    ///
    /// `requested` is the length Atom asked the solver for and `native` the
    /// length it produced. A native result at or below the presented one is
    /// adopted immediately; one shorter than requested marks a collision clip.
    /// Re-expansion after a clip is eased and never exceeds `native`; any
    /// other growth (zoom, dolly release) stays native.
    pub fn resolve(&mut self, requested: f32, native: f32, delta_seconds: f32) -> f32 {
        if !requested.is_finite() || !native.is_finite() || native <= 0.0 {
            *self = Self::new();
            return native;
        }
        let dt = if delta_seconds.is_finite() && delta_seconds > 0.0 {
            delta_seconds.min(MAX_STEP_SECONDS)
        } else {
            0.0
        };
        let clipped = native < requested - CLIP_EPSILON;
        if !self.valid || native <= self.distance {
            self.distance = native;
            self.velocity = 0.0;
            self.recovering = clipped;
            self.valid = true;
            return native;
        }
        if !self.recovering || dt == 0.0 {
            if !self.recovering {
                self.distance = native;
                self.velocity = 0.0;
            }
            return self.distance.min(native);
        }
        let (distance, velocity) =
            critically_damped(self.distance, self.velocity, native, RECOVERY_FREQUENCY, dt);
        if native - distance <= RECOVERY_SETTLE || !distance.is_finite() {
            self.distance = native;
            self.velocity = 0.0;
            self.recovering = clipped;
        } else {
            self.distance = distance.min(native);
            self.velocity = velocity.max(0.0);
        }
        self.distance
    }
}

/// Exact critically damped step toward `target` (frame-partition invariant).
fn critically_damped(
    position: f32,
    velocity: f32,
    target: f32,
    frequency: f32,
    dt: f32,
) -> (f32, f32) {
    let offset = position - target;
    let decay = (-frequency * dt).exp();
    let linear = velocity + frequency * offset;
    let next_offset = (offset + linear * dt) * decay;
    let next_velocity = (velocity - frequency * linear * dt) * decay;
    (target + next_offset, next_velocity)
}

/// Process-lifetime storage for the hook-owned recovery follower.
///
/// Only the follow detour (main thread, inside `UpdateCamera`) and the reset
/// boundary touch it. Atomics provide `Sync` without a lock.
struct RecoveryCell {
    distance: AtomicU32,
    velocity: AtomicU32,
    flags: AtomicU32,
    pivot: [AtomicU32; 3],
}

const RECOVERY_VALID: u32 = 1;
const RECOVERY_ACTIVE: u32 = 2;

impl RecoveryCell {
    const fn new() -> Self {
        Self {
            distance: AtomicU32::new(0),
            velocity: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            pivot: [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)],
        }
    }

    /// Forget the follower; the next resolve presents the native result.
    fn reset(&self) {
        self.flags.store(0, Ordering::Relaxed);
    }

    /// Resolve one native chase result and persist the follower.
    fn resolve(&self, pivot: Vec3, requested: f32, native: f32, delta_seconds: f32) -> f32 {
        let flags = self.flags.load(Ordering::Relaxed);
        let previous_pivot = Vec3::new(
            f32::from_bits(self.pivot[0].load(Ordering::Relaxed)),
            f32::from_bits(self.pivot[1].load(Ordering::Relaxed)),
            f32::from_bits(self.pivot[2].load(Ordering::Relaxed)),
        );
        let jump = (pivot - previous_pivot).length();
        // A non-finite jump is treated as a cut.
        let cut = flags & RECOVERY_VALID == 0 || jump.is_nan() || jump > PIVOT_CUT_DISTANCE;
        let mut follower = if cut {
            ChaseRecovery::new()
        } else {
            ChaseRecovery {
                distance: f32::from_bits(self.distance.load(Ordering::Relaxed)),
                velocity: f32::from_bits(self.velocity.load(Ordering::Relaxed)),
                recovering: flags & RECOVERY_ACTIVE != 0,
                valid: true,
            }
        };
        let presented = follower.resolve(requested, native, delta_seconds);
        self.distance
            .store(follower.distance.to_bits(), Ordering::Relaxed);
        self.velocity
            .store(follower.velocity.to_bits(), Ordering::Relaxed);
        for (slot, value) in self.pivot.iter().zip([pivot.x, pivot.y, pivot.z]) {
            slot.store(value.to_bits(), Ordering::Relaxed);
        }
        self.flags.store(
            if follower.valid { RECOVERY_VALID } else { 0 }
                | if follower.recovering {
                    RECOVERY_ACTIVE
                } else {
                    0
                },
            Ordering::Relaxed,
        );
        presented
    }
}

#[cfg(test)]
mod tests {
    use super::{ChaseRecovery, critically_damped};

    #[test]
    fn critically_damped_step_is_partition_invariant_and_never_overshoots() {
        let mut coarse = (0.0, 0.0);
        let mut fine = (0.0, 0.0);
        for _ in 0..10 {
            coarse = critically_damped(coarse.0, coarse.1, 100.0, 10.0, 0.02);
        }
        for _ in 0..40 {
            fine = critically_damped(fine.0, fine.1, 100.0, 10.0, 0.005);
            assert!(fine.0 <= 100.0);
        }
        assert!((coarse.0 - fine.0).abs() < 1.0e-2);
    }

    #[test]
    fn recovery_never_passes_native_and_hands_back_exactly() {
        let mut recovery = ChaseRecovery::new();
        assert_eq!(recovery.resolve(170.0, 170.0, 1.0 / 60.0), 170.0);
        // A wall clips the camera to 60 units: honored immediately.
        assert_eq!(recovery.resolve(170.0, 60.0, 1.0 / 60.0), 60.0);
        assert!(recovery.recovering());
        let mut native = 60.0_f32;
        let mut presented = 60.0_f32;
        let mut previous_step = 0.0_f32;
        let mut steps = 0;
        while recovery.recovering() && steps < 600 {
            native = (native + 300.0 / 60.0).min(170.0);
            let next = recovery.resolve(170.0, native, 1.0 / 60.0);
            assert!(next <= native && next >= presented);
            previous_step = next - presented;
            presented = next;
            steps += 1;
        }
        assert_eq!(presented, 170.0);
        assert!(previous_step < 300.0 / 60.0, "the stop must be eased");
        assert!(steps < 120, "recovery must finish: {steps}");
    }
}
