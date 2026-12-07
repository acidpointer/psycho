//! Third-person look routing and bounded yaw and pitch continuity.
//!
//! Callers reduce native ownership and observed rotation to values before
//! applying this policy. It allocates nothing and never writes engine state.

use super::super::movement::wrap_angle;
use super::ownership::{MAX_DT, OwnershipState};

/// Maximum finite view pitch for the native third-person representation.
pub(super) const MAX_VIEW_PITCH: f32 = 1.553_343;
/// Tolerance for comparing a logical view angle with its native representation.
pub(super) const VIEW_MATCH_EPSILON: f32 = 0.000_1;
const TRANSIENT_HEADING_HOLD_SECONDS: f32 = 0.12;

/// One ownership observation consumed by third-person yaw continuity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeadingContinuityEvent {
    /// Stable normal third person refreshed the durable yaw.
    Stable,
    /// Controls or input context interrupted otherwise valid third person.
    SoftGap,
    /// Another view owner or missing retained identity requires immediate handoff.
    HardOwner,
}

/// Bounded policy for retaining the native camera-only yaw representation.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct HeadingContinuity {
    soft_seconds: f32,
}

impl HeadingContinuity {
    /// Construct a policy with no retained interruption history.
    pub const fn new() -> Self {
        Self { soft_seconds: 0.0 }
    }

    /// Advance one observation and return whether the existing yaw may remain.
    ///
    /// Stable state resets the grace interval. Soft gaps retain yaw for at
    /// most 120 ms. Hard ownership, negative time, or non-finite time revokes
    /// it immediately.
    pub fn advance(&mut self, event: HeadingContinuityEvent, delta_seconds: f32) -> bool {
        if !delta_seconds.is_finite() || delta_seconds < 0.0 {
            self.soft_seconds = 0.0;
            return false;
        }
        match event {
            HeadingContinuityEvent::Stable => {
                self.soft_seconds = 0.0;
                true
            }
            HeadingContinuityEvent::SoftGap => {
                self.soft_seconds = (self.soft_seconds
                    + delta_seconds.min(TRANSIENT_HEADING_HOLD_SECONDS + MAX_DT))
                .min(TRANSIENT_HEADING_HOLD_SECONDS + MAX_DT);
                self.soft_seconds <= TRANSIENT_HEADING_HOLD_SECONDS
            }
            HeadingContinuityEvent::HardOwner => {
                self.soft_seconds = 0.0;
                false
            }
        }
    }
}

/// Native route selected for one final look delta.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LookRoute {
    /// Atom advances the logical camera axis without writing Actor rotation.
    CameraOnly,
    /// The chained native Actor-rotation route remains the sole owner.
    NativeOnly,
    /// Native Actor rotation runs and Atom copies its result afterwards.
    NativeAndSynchronize,
}

/// Select vertical-look ownership from the published camera state.
///
/// Explore free orbit is camera-only. Combat and a current aim request must
/// retain Actor pitch so character presentation, crosshair direction, and
/// gameplay aim remain coupled. Non-owned states always remain native.
pub const fn vertical_look_route(
    ownership: OwnershipState,
    movement_enabled: bool,
    aim_requested: bool,
) -> LookRoute {
    if !movement_enabled {
        return LookRoute::NativeOnly;
    }
    match ownership {
        OwnershipState::Explore if !aim_requested => LookRoute::CameraOnly,
        OwnershipState::Explore | OwnershipState::Combat => LookRoute::NativeAndSynchronize,
        OwnershipState::Native | OwnershipState::Acquire | OwnershipState::Release => {
            LookRoute::NativeOnly
        }
    }
}

/// Select horizontal-look ownership from the published camera state.
///
/// Explore orbit remains camera-only until native aim begins. AIM and Combat
/// must let FNV rotate the Actor because its horizontal look routine derives
/// absolute body yaw from the adjusted camera heading. Atom then adopts that
/// raw Actor result and restores the same camera-only offset invariant.
pub const fn horizontal_look_route(
    ownership: OwnershipState,
    movement_enabled: bool,
    aim_requested: bool,
) -> LookRoute {
    vertical_look_route(ownership, movement_enabled, aim_requested)
}

/// Return the immediate Actor-yaw handoff required by AIM or Combat.
///
/// The target is the existing logical world-view heading. Applying it before
/// native `UpdateCamera`, followed by camera-offset compensation, aligns the
/// character without rotating the view. Camera-only Explore and native-owned
/// epochs never receive an Actor write.
pub fn actor_heading_handoff_target(
    route: LookRoute,
    actor_heading: f32,
    logical_heading: f32,
) -> Option<f32> {
    if route != LookRoute::NativeAndSynchronize
        || !actor_heading.is_finite()
        || !logical_heading.is_finite()
    {
        return None;
    }
    let target = wrap_angle(logical_heading);
    (wrap_angle(target - actor_heading).abs() > VIEW_MATCH_EPSILON).then_some(target)
}

/// Adopt the raw Actor yaw produced by FNV's native horizontal-look setter.
///
/// The setter at `0x00931D30` reads adjusted camera heading, adds the input
/// delta, and publishes the result as absolute Actor yaw. Reading adjusted
/// heading again here would add the old camera offset twice.
pub fn logical_heading_after_native_look(actor_heading: f32) -> Option<f32> {
    actor_heading.is_finite().then(|| wrap_angle(actor_heading))
}

/// Advance finite logical camera pitch within FNV's established view limit.
pub fn advance_logical_pitch(current: f32, delta: f32) -> Option<f32> {
    (current.is_finite() && delta.is_finite())
        .then(|| (current + delta).clamp(-MAX_VIEW_PITCH, MAX_VIEW_PITCH))
}

/// Advance ownership of Actor rotX and request one neutral handoff to Explore.
///
/// Native aim/Combat pitch may legitimately move the character. The first
/// subsequent camera-only Explore frame requests presentation-pitch cleanup
/// while retaining Atom's logical camera pitch; the caller may apply that
/// cleanup through its active recovery envelope. A nonzero live Actor value
/// keeps requesting cleanup, so an intervening native UI epoch cannot erase
/// the handoff merely by clearing temporal state. Native-owned states never
/// modify engine state.
pub fn advance_actor_pitch_ownership(
    native_pitch_owned: &mut bool,
    route: LookRoute,
    observed_actor_pitch: f32,
) -> bool {
    match route {
        LookRoute::NativeAndSynchronize => {
            *native_pitch_owned = true;
            false
        }
        LookRoute::CameraOnly => {
            let pending_handoff = core::mem::take(native_pitch_owned);
            pending_handoff
                || (observed_actor_pitch.is_finite()
                    && observed_actor_pitch.abs() > VIEW_MATCH_EPSILON)
        }
        LookRoute::NativeOnly => {
            *native_pitch_owned = false;
            false
        }
    }
}

/// Derive the camera-only offset that preserves one logical world heading.
///
/// FNV's adjusted heading is `base + player[0x6E4]`. Actor facing changes
/// during camera-relative locomotion, and native camera helpers can also alter
/// the offset. Removing the observed old offset recovers the current base;
/// adding this returned value makes the next native adjusted heading equal the
/// logical camera heading without feeding locomotion back into the view.
pub fn compensated_camera_heading_offset(
    native_adjusted_heading: f32,
    current_offset: f32,
    logical_heading: f32,
) -> Option<f32> {
    if !native_adjusted_heading.is_finite()
        || !current_offset.is_finite()
        || !logical_heading.is_finite()
    {
        return None;
    }
    let base_heading = wrap_angle(native_adjusted_heading - current_offset);
    Some(wrap_angle(logical_heading - base_heading))
}

pub(super) const RECENTER_INPUT_CHANGE_RADIANS: f32 = 0.017_453_293;
const RECENTER_FADE_START: f32 = 1.221_730_5;
const RECENTER_FADE_END: f32 = 1.431_17;

/// One held input direction and the world travel direction it owned when
/// camera recentering began.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct RecenterIntent {
    local_input_heading: f32,
    world_travel_heading: f32,
}

impl RecenterIntent {
    pub(super) fn new(local_input_heading: f32, world_travel_heading: f32) -> Option<Self> {
        (local_input_heading.is_finite() && world_travel_heading.is_finite()).then_some(Self {
            local_input_heading: wrap_angle(local_input_heading),
            world_travel_heading: wrap_angle(world_travel_heading),
        })
    }

    pub(super) const fn travel_heading(self) -> f32 {
        self.world_travel_heading
    }

    /// Retain the travel heading only while the same local input is held.
    pub(super) fn heading_for(self, local_input_heading: f32) -> Option<f32> {
        let input_held = local_input_heading.is_finite()
            && wrap_angle(local_input_heading - self.local_input_heading).abs()
                <= RECENTER_INPUT_CHANGE_RADIANS;
        input_held.then_some(self.world_travel_heading)
    }
}

/// Fade automatic recentering as the view approaches vertical.
pub(super) fn recenter_horizon_weight(pitch: f32) -> f32 {
    if !pitch.is_finite() {
        return 0.0;
    }
    let weight = ((RECENTER_FADE_END - pitch.abs()) / (RECENTER_FADE_END - RECENTER_FADE_START))
        .clamp(0.0, 1.0);
    weight * weight * (3.0 - 2.0 * weight)
}
