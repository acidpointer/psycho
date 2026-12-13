//! ESP-less third-person framing, follow, motion, 360 locomotion, and aim.
//!
//! Atom owns output only in stable normal third person. VATS, POV changes,
//! free camera, menus, disabled controls, furniture, scripted animation,
//! death/ragdoll, loading, missing world state, and explicit external owners
//! revoke the complete output set in the same update. One subsequent stable
//! native frame seeds a new ownership epoch before Atom can write again.
//!
//! Native capabilities are installed in independent transactions from xNVSE
//! `DeferredInit`, and all behavior defaults off. Hook paths retain no engine
//! pointer, allocate no memory, perform no I/O, emit no routine log, and fail
//! to the live chained predecessor if their fixed nonblocking state lease is
//! unavailable.

mod aim_framing;
mod diagnostics;
mod framing;
mod hooks;
mod look;
mod motion;
mod native;
mod ownership;
mod presentation;
mod ray;
mod scope;
mod targeting;
mod zoom;

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::OnceLock;

use libnvse::api::player_controls::PlayerControlsReader;
use thiserror::Error;

use motion::MotionInput;

pub use super::aim::{AimAngles, ViewRay, converge_angles, third_person_view_ray, view_direction};
pub use super::follow::{FollowSolver, SpringAxis, Vec3};
pub use super::movement::{
    FacingPolicy, MovementIntent, MovementOutput, camera_relative_heading, remap_movement,
    step_heading, wrap_angle,
};
pub use super::third_person_config::{ThirdPersonConfig, ThirdPersonConfigError};
pub use aim_framing::{
    ChaseRecovery, FramingDynamics, FramingInput, FramingOutput, ShoulderBinding, compose_aim_dolly,
};
pub use look::{
    HeadingContinuity, HeadingContinuityEvent, LookRoute, actor_heading_handoff_target,
    advance_actor_pitch_ownership, advance_logical_pitch, compensated_camera_heading_offset,
    horizontal_look_route, logical_heading_after_native_look, vertical_look_route,
};
pub use ownership::{
    CellObservation, NativeHandoffGuard, OwnershipInput, OwnershipMachine, OwnershipState,
    OwnershipTransition, WorldGapDecision, WorldGapGuard, resolve_cell_observation,
};
pub use presentation::{axial_follow_offset, compose_follow_camera};
pub use targeting::{
    ViewReachInterval, reticle_and_convergence_admission, view_cast_no_hit_outputs,
    view_reach_interval,
};
pub use zoom::linear_zoom_delta;

pub(crate) use diagnostics::log_diagnostics_summary;
pub(crate) use ray::{
    encounter_collision_available, encounter_ground, encounter_has_cover, encounter_room,
};
pub(crate) use scope::{
    CameraUpdateScope, MovementScope, enter_camera_update_scope, enter_movement_scope,
    fallback_camera_pitch, fallback_movement_override, leave_camera_update_scope,
    leave_movement_scope, movement_override, scoped_camera_heading, scoped_camera_pitch,
    scoped_follow_offset, scoped_framing, scoped_motion_offset,
};
pub(crate) use targeting::{prepare_spawn, prepare_view_cast};

use super::third_person_config::ConfigStore;
use look::{MAX_VIEW_PITCH, RecenterIntent, VIEW_MATCH_EPSILON, recenter_horizon_weight};
use motion::MotionGenerator;
use ownership::{MAX_DT, bounded_delta};
use presentation::{camera_motion_to_world, dropped_axial_units};
use scope::{
    CAMERA_SCOPE_FOLLOW_ACTIVE, CAMERA_SCOPE_FRAMING_ACTIVE, CAMERA_SCOPE_MOTION_ACTIVE,
    CAMERA_SCOPE_VIEW_ACTIVE, FacingCallScope, clear_camera_scope, clear_movement_scope,
    invalidate_safe_pitch,
};
use targeting::CombatAimSample;

const EXTERNAL_OWNER_CAPACITY: usize = 8;
const COMBAT_GRACE_SECONDS: f32 = 0.65;
const COMBAT_RECOVERY_SECONDS: f32 = 0.35;
const HIP_FIRE_HOLD_SECONDS: f32 = 0.80;
const HIP_FIRE_HOLD_MAX_SECONDS: f32 = 1.40;
const HIP_FIRE_CADENCE_MARGIN_SECONDS: f32 = 0.18;
const HIP_FIRE_GRAPH_BRIDGE_SECONDS: f32 = 0.35;
const HIP_FIRE_PROCESS_AIM_SETTLE_SECONDS: f32 = 0.12;
const HIP_FIRE_RELEASE_RETRY_SECONDS: f32 = 0.75;
/// Presentation lifetime retained around native combat intent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum CombatPresentationPhase {
    #[default]
    Relaxed,
    Active,
    Grace,
    Recover,
}

/// Fixed-size post-combat posture envelope advanced once per input frame.
///
/// Atom never extends an engine attack action or starts an animation. The
/// envelope owns only camera/facing policy: native combat remains active while
/// firing, a quiet interval absorbs repeated shots, and Explore facing resumes
/// through a bounded recovery weight instead of at the action-end boundary.
#[derive(Clone, Copy, Debug, Default)]
struct CombatPresentation {
    phase: CombatPresentationPhase,
    phase_seconds: f32,
}

/// Debounced ownership of one third-person unaimed-fire pose session.
///
/// Native input and attack actions start or refresh the session. For replaced
/// animation graphs, a changed Attack-family signature may bridge only the
/// first 350 ms after native fire ends; a persistent loop is never activity.
/// A bounded cadence-adaptive quiet interval then spans follow-up shots, after
/// which Atom requests one complete native false-aim reconciliation back to
/// locomotion. The state never drives sequence weights, requests true aim, or
/// restarts an attack animation.
#[derive(Clone, Copy, Debug, Default)]
struct HipFirePresentation {
    active: bool,
    quiet_seconds: f32,
    hold_seconds: f32,
}

/// Identity of one natural hip-fire timeout awaiting native relaxation.
#[derive(Clone, Copy)]
struct HipFireReleaseCommand {
    player: u32,
    frame_id: u32,
    epoch: u32,
}

impl HipFirePresentation {
    const fn new() -> Self {
        Self {
            active: false,
            quiet_seconds: 0.0,
            hold_seconds: HIP_FIRE_HOLD_SECONDS,
        }
    }

    fn reset(&mut self) {
        *self = Self::new();
    }

    fn advance(
        &mut self,
        requested: bool,
        presentation_valid: bool,
        delta_seconds: f32,
        frame_advanced: bool,
    ) {
        if !frame_advanced {
            return;
        }
        if !presentation_valid {
            self.reset();
            return;
        }
        if requested {
            if self.active && self.quiet_seconds > 0.0 {
                // Learn the observed gap between authored shots. This keeps a
                // modded burst or low-FPS automatic loop inside one pose epoch
                // without imposing a long release on ordinary weapons.
                let observed_hold = self.quiet_seconds * 2.0 + HIP_FIRE_CADENCE_MARGIN_SECONDS;
                self.hold_seconds = self
                    .hold_seconds
                    .max(observed_hold)
                    .min(HIP_FIRE_HOLD_MAX_SECONDS);
            } else if !self.active {
                self.hold_seconds = HIP_FIRE_HOLD_SECONDS;
            }
            self.active = true;
            self.quiet_seconds = 0.0;
            return;
        }
        if !self.active {
            return;
        }
        let dt = if delta_seconds.is_finite() && delta_seconds > 0.0 {
            delta_seconds.min(MAX_DT)
        } else {
            0.0
        };
        self.quiet_seconds = (self.quiet_seconds + dt).min(self.hold_seconds + MAX_DT);
        if self.quiet_seconds >= self.hold_seconds {
            self.reset();
        }
    }

    const fn active(self) -> bool {
        self.active
    }
}

impl CombatPresentation {
    const fn new() -> Self {
        Self {
            phase: CombatPresentationPhase::Relaxed,
            phase_seconds: 0.0,
        }
    }

    fn reset(&mut self) {
        *self = Self::new();
    }

    fn advance(
        &mut self,
        requested: bool,
        presentation_valid: bool,
        delta_seconds: f32,
        frame_advanced: bool,
    ) {
        if !presentation_valid {
            self.reset();
            return;
        }
        if requested {
            self.phase = CombatPresentationPhase::Active;
            self.phase_seconds = 0.0;
            return;
        }
        if self.phase == CombatPresentationPhase::Active {
            self.phase = CombatPresentationPhase::Grace;
            self.phase_seconds = 0.0;
            return;
        }
        if !frame_advanced {
            return;
        }
        let dt = if delta_seconds.is_finite() && delta_seconds > 0.0 {
            delta_seconds.min(MAX_DT)
        } else {
            0.0
        };
        match self.phase {
            CombatPresentationPhase::Grace => {
                self.phase_seconds += dt;
                if self.phase_seconds >= COMBAT_GRACE_SECONDS {
                    self.phase = CombatPresentationPhase::Recover;
                    self.phase_seconds -= COMBAT_GRACE_SECONDS;
                }
            }
            CombatPresentationPhase::Recover => {
                self.phase_seconds += dt;
                if self.phase_seconds >= COMBAT_RECOVERY_SECONDS {
                    self.reset();
                }
            }
            CombatPresentationPhase::Relaxed | CombatPresentationPhase::Active => {}
        }
    }

    fn owns_combat_facing(self) -> bool {
        matches!(
            self.phase,
            CombatPresentationPhase::Active | CombatPresentationPhase::Grace
        )
    }

    fn recovering(self) -> bool {
        self.phase == CombatPresentationPhase::Recover
    }

    fn recovery_weight(self) -> f32 {
        if !self.recovering() {
            return 0.0;
        }
        let relaxed = (self.phase_seconds / COMBAT_RECOVERY_SECONDS).clamp(0.0, 1.0);
        let smooth = relaxed * relaxed * (3.0 - 2.0 * relaxed);
        1.0 - smooth
    }
}

/// Record one owned-epoch release before its temporal state is discarded.
fn mark_release_from(
    previous: OwnershipState,
    class: Option<diagnostics::ReleaseClass>,
    state: &RuntimeState,
) {
    let Some(class) = class else {
        return;
    };
    if !previous.is_owned() {
        return;
    }
    let Some(dropped) = dropped_axial_units(
        state.retained_follow_offset,
        state.view_yaw,
        state.view_pitch,
    ) else {
        return;
    };
    diagnostics::mark_release(class, dropped);
}

static CONFIG: ConfigStore = ConfigStore::new();
static CONTROLS: OnceLock<PlayerControlsReader> = OnceLock::new();
static RUNTIME: RuntimeStore = RuntimeStore::new();
static HOOKS_ACTIVE: AtomicBool = AtomicBool::new(false);
static FOLLOW_ACTIVE: AtomicBool = AtomicBool::new(false);
static MOVEMENT_ACTIVE: AtomicBool = AtomicBool::new(false);
static MOTION_GENERATOR_ACTIVE: AtomicBool = AtomicBool::new(false);
static MOTION_POSITION_ACTIVE: AtomicBool = AtomicBool::new(false);
static ZOOM_ACTIVE: AtomicBool = AtomicBool::new(false);
static HIP_FIRE_POSE_ADMITTED: AtomicBool = AtomicBool::new(false);
// Published only for the active player and consumed at animation-transition
// frequency. Release/acquire ordering prevents a new graph from observing a
// stale player token across a lifecycle or ownership boundary.
static HIP_FIRE_POSE_ACTIVE: AtomicBool = AtomicBool::new(false);
static HIP_FIRE_POSE_PLAYER: AtomicU32 = AtomicU32::new(0);
// The inverse native conversion can yield fractional DirectInput wheel units.
// One f32 bit pattern is sufficient for the bounded [-0.5, 0.5] remainder and is
// lock-free on the supported 32-bit target. Contention fails to native input.
static ZOOM_RESIDUAL: AtomicU32 = AtomicU32::new(0.0_f32.to_bits());
static RESET_REQUESTED: AtomicBool = AtomicBool::new(false);
static RESET_GENERATION: AtomicU32 = AtomicU32::new(0);
// The native +0x6E4 offset is already the durable yaw representation. This
// token prevents fail-native callbacks from clearing it during an internal
// stable-third-person admission gap of any duration. Only a proven camera
// owner or explicit lifecycle reset invalidates it.
static HEADING_HOLD_PLAYER: AtomicU32 = AtomicU32::new(0);
static HEADING_HOLD_RESET_GENERATION: AtomicU32 = AtomicU32::new(0);
static HEADING_HOLD_YAW: AtomicU32 = AtomicU32::new(0);
static HEADING_HOLD_COMBAT: AtomicBool = AtomicBool::new(false);
// Nonzero only while Atom has published a camera-only +0x6E4 heading offset
// for this exact PlayerCharacter. The marker deliberately survives temporal
// resets: a POV/menu/lifecycle boundary must return the persistent engine
// field to native actor/view coupling before Atom may forget its ownership.
static CAMERA_HEADING_OFFSET_PLAYER: AtomicU32 = AtomicU32::new(0);
static EXTERNAL_OWNERS: [AtomicU32; EXTERNAL_OWNER_CAPACITY] =
    [const { AtomicU32::new(0) }; EXTERNAL_OWNER_CAPACITY];

/// Failure to validate or install Atom's third-person system.
#[derive(Debug, Error)]
pub(crate) enum ThirdPersonInstallError {
    /// The fixed FNV data contract was unavailable.
    #[error(transparent)]
    Native(#[from] native::NativeContractError),
    /// Deferred initialization attempted to replace an established reader.
    #[error("third-person control-state reader was already initialized")]
    ReaderAlreadyInitialized,
}

/// Captured predecessor addresses for startup diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ThirdPersonHookStatus {
    pub(crate) zoom_predecessor: Option<usize>,
    pub(crate) camera_heading_predecessor: Option<usize>,
    pub(crate) camera_pitch_predecessor: Option<usize>,
    pub(crate) follow_predecessor: Option<usize>,
    pub(crate) motion_position_predecessor: Option<usize>,
    pub(crate) movement_scope_predecessor: Option<usize>,
    pub(crate) player_movement_predecessor: Option<usize>,
    pub(crate) reticle_predecessor: Option<usize>,
    pub(crate) spawn_predecessor: Option<usize>,
    pub(crate) hip_fire_pose_predecessor: Option<usize>,
    pub(crate) reticle_admitted: bool,
    pub(crate) aim_admitted: bool,
    pub(crate) framing_admitted: bool,
    pub(crate) motion_admitted: bool,
    pub(crate) hip_fire_pose_admitted: bool,
}

/// Return one coherent copy of the current MCM-owned settings.
pub fn current_config() -> ThirdPersonConfig {
    CONFIG.load()
}

pub(crate) fn publish_config(config: ThirdPersonConfig) {
    let previous = CONFIG.load();
    CONFIG.publish(config);
    if previous.zoom_step() != config.zoom_step() {
        clear_zoom_residual();
    }
    if previous.follow_enabled() != config.follow_enabled()
        || previous.movement_enabled() != config.movement_enabled()
        || previous.framing_enabled() != config.framing_enabled()
        || previous.motion_enabled() != config.motion_enabled()
    {
        // Enabling is also a discontinuity: a solver that was dormant while
        // another capability owned the epoch must seed from current native
        // state instead of resuming old follow or facing history.
        request_reset();
    }
    framing::request_update();
    framing::reconcile();
}

/// Enable or disable fixed third-person runtime-path counters.
pub(crate) fn configure_diagnostics(enabled: bool) {
    diagnostics::configure(enabled);
}

/// Clear third-person counters at the start of a telemetry epoch.
pub(crate) fn reset_diagnostics() {
    diagnostics::reset();
}

/// Validate shared native state and independently install third-person groups.
pub(crate) fn install_native_system(
    controls: PlayerControlsReader,
) -> Result<ThirdPersonHookStatus, ThirdPersonInstallError> {
    native::validate_data_contract()?;
    CONTROLS
        .set(controls)
        .map_err(|_| ThirdPersonInstallError::ReaderAlreadyInitialized)?;

    let follow_predecessor = match hooks::install_follow() {
        Ok(predecessor) => {
            FOLLOW_ACTIVE.store(true, Ordering::Release);
            Some(predecessor)
        }
        Err(error) => {
            log::warn!(
                "[CAMERA] Third-person follow is unavailable: {error:#}. Camera-relative movement remains independently eligible"
            );
            None
        }
    };
    let movement_predecessors = match hooks::install_movement() {
        Ok(predecessors) => {
            MOVEMENT_ACTIVE.store(true, Ordering::Release);
            Some(predecessors)
        }
        Err(error) => {
            log::warn!(
                "[CAMERA] Camera-relative movement is unavailable: {error:#}. Third-person follow remains independently eligible"
            );
            None
        }
    };
    let aim_predecessors = movement_predecessors.and_then(|_| match hooks::install_aim() {
        Ok(predecessors) => Some(predecessors),
        Err(error) => {
            log::warn!(
                "[AIM] Third-person convergence is unavailable: {error:#}. Native aiming remains active"
            );
            None
        }
    });
    let reticle_admitted = aim_predecessors.is_some_and(|value| value.reticle_admitted);
    let aim_admitted = aim_predecessors.is_some_and(|value| value.aim_admitted);
    targeting::publish_admission(reticle_admitted, aim_admitted);
    // Preserve the accepted follow/movement/aim transaction order. Fine zoom
    // is a new independent capability and is appended after those established
    // DeferredInit operations so its failure cannot perturb their admission.
    let zoom_predecessor = match native::validate_zoom_contract() {
        Ok(()) => match hooks::install_zoom() {
            Ok(predecessor) => {
                ZOOM_ACTIVE.store(true, Ordering::Release);
                Some(predecessor)
            }
            Err(error) => {
                log::warn!(
                    "[CAMERA] Fine third-person zoom is unavailable: {error:#}. Native wheel distance remains active"
                );
                None
            }
        },
        Err(error) => {
            log::warn!(
                "[CAMERA] Fine third-person zoom is unavailable: {error:#}. Native wheel distance remains active"
            );
            None
        }
    };
    let motion_admitted = match native::validate_motion_contract() {
        Ok(()) => {
            MOTION_GENERATOR_ACTIVE.store(true, Ordering::Release);
            true
        }
        Err(error) => {
            log::warn!(
                "[CAMERA] Third-person gait motion is unavailable: {error:#}. Follow and movement remain independently available"
            );
            false
        }
    };
    let motion_position_predecessor = if motion_admitted {
        match native::validate_motion_position_contract() {
            Ok(()) => match hooks::install_motion_position() {
                Ok(predecessor) => {
                    MOTION_POSITION_ACTIVE.store(true, Ordering::Release);
                    Some(predecessor)
                }
                Err(error) => {
                    log::warn!(
                        "[CAMERA] Third-person motion translation is unavailable: {error:#}. Render bob remains available"
                    );
                    None
                }
            },
            Err(error) => {
                log::warn!(
                    "[CAMERA] Third-person motion translation is unavailable: {error:#}. Render bob remains available"
                );
                None
            }
        }
    } else {
        None
    };
    let framing_admitted = match native::validate_framing_contract() {
        Ok(()) => {
            framing::admit();
            true
        }
        Err(error) => {
            log::warn!(
                "[CAMERA] Third-person framing is unavailable: {error:#}. Native distance and shoulder settings remain active"
            );
            false
        }
    };
    // Append the independent presentation adapter after every established
    // camera transaction. Its LazyLock is first touched here at DeferredInit;
    // it adds no loader-time TLS, worker, import, or parser ownership.
    let hip_fire_pose_predecessor = match native::validate_hip_fire_pose_contract() {
        Ok(()) => match hooks::install_hip_fire_pose() {
            Ok(predecessor) => {
                HIP_FIRE_POSE_ADMITTED.store(true, Ordering::Release);
                Some(predecessor)
            }
            Err(error) => {
                log::warn!(
                    "[AIM] Hip-fire pose smoothing is unavailable: {error:#}. Native animations remain active"
                );
                None
            }
        },
        Err(error) => {
            log::warn!(
                "[AIM] Hip-fire pose smoothing is unavailable: {error:#}. Native animations remain active"
            );
            None
        }
    };
    HOOKS_ACTIVE.store(
        follow_predecessor.is_some()
            || motion_admitted
            || motion_position_predecessor.is_some()
            || movement_predecessors.is_some()
            || hip_fire_pose_predecessor.is_some(),
        Ordering::Release,
    );
    Ok(ThirdPersonHookStatus {
        zoom_predecessor,
        camera_heading_predecessor: movement_predecessors.map(|value| value.camera_heading),
        camera_pitch_predecessor: movement_predecessors.map(|value| value.camera_pitch),
        follow_predecessor,
        motion_position_predecessor,
        movement_scope_predecessor: movement_predecessors.map(|value| value.movement_scope),
        player_movement_predecessor: movement_predecessors.map(|value| value.player_movement),
        reticle_predecessor: aim_predecessors.map(|value| value.reticle),
        spawn_predecessor: aim_predecessors.map(|value| value.spawn),
        hip_fire_pose_predecessor,
        reticle_admitted,
        aim_admitted,
        framing_admitted,
        motion_admitted,
        hip_fire_pose_admitted: hip_fire_pose_predecessor.is_some(),
    })
}

/// Assert or release an explicit external third-person owner.
///
/// `owner_token` must be a stable nonzero identifier selected by the external
/// provider. Up to eight simultaneous owners are tracked without allocation.
/// Repeated assertions are idempotent; releasing an absent token returns
/// `false`. While any token is present, this subsystem performs no follow,
/// movement, facing, zoom conversion, or aim writes. External
/// DLLs should use [`crate::AtomCamera_SetExternalOwner`] to cover both Atom
/// camera systems through the stable C ABI.
pub fn set_external_owner(owner_token: u32, active: bool) -> bool {
    if owner_token == 0 {
        return false;
    }
    let accepted = if active {
        EXTERNAL_OWNERS
            .iter()
            .any(|slot| slot.load(Ordering::Acquire) == owner_token)
            || EXTERNAL_OWNERS.iter().any(|slot| {
                slot.compare_exchange(0, owner_token, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            })
    } else {
        let mut found = false;
        for slot in &EXTERNAL_OWNERS {
            if slot
                .compare_exchange(owner_token, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                found = true;
            }
        }
        found
    };
    if accepted {
        framing::request_update();
        request_reset();
    }
    accepted
}

/// Remap one live player animation request while a hip-fire session owns it.
///
/// This is called only by the chained morph-entry detour. Pointer and
/// ADS validation remain in the native boundary; every rejected context keeps
/// the exact requested group and chains its predecessor unchanged.
pub(super) fn remap_hip_fire_animation(anim_data: *mut c_void, group: u16) -> u16 {
    if !HIP_FIRE_POSE_ACTIVE.load(Ordering::Acquire) {
        return group;
    }
    let player = HIP_FIRE_POSE_PLAYER.load(Ordering::Relaxed) as usize as *mut c_void;
    if unsafe { native::hip_fire_anim_data_owned(anim_data, player) } {
        native::hip_fire_animation_group(group, true)
    } else {
        group
    }
}

/// Return the latest bounded third-person render-only gait rotation.
///
/// This composes onto the live predecessor camera, so another camera mod's
/// base transform remains authoritative. A nonblocking runtime lease and a
/// same-frame native ownership recheck make contention or a POV/menu handoff
/// fail to the exact native render.
pub(super) fn render_camera_pose() -> Option<super::CameraPose> {
    if !HOOKS_ACTIVE.load(Ordering::Acquire)
        || !MOTION_GENERATOR_ACTIVE.load(Ordering::Acquire)
        || external_owner_active()
    {
        return None;
    }
    let config = CONFIG.load();
    if !config.motion_enabled() || (config.motion_strength() == 0.0 && config.hit_motion() == 0.0) {
        return None;
    }
    let controls = *CONTROLS.get()?;
    let player = native::player();
    if !unsafe { native::render_owner_allows(player, controls) } {
        return None;
    }
    RUNTIME
        .with_mut(|runtime| {
            let current_frame = input_frame_id();
            if !runtime.ownership.state().is_owned()
                || runtime.player != pointer_word(player)
                || current_frame == 0
                || (runtime.last_frame_id != current_frame
                    && runtime.last_frame_id.wrapping_add(1) != current_frame)
                || !runtime.render_motion_rotation.is_finite()
            {
                return None;
            }
            let rotation = runtime.render_motion_rotation;
            Some(super::CameraPose::new(
                [0.0; 3],
                [rotation.x, rotation.y, rotation.z],
            ))
        })
        .flatten()
}

fn publish_hip_fire_pose(player: *mut c_void, active: bool) {
    if active {
        HIP_FIRE_POSE_PLAYER.store(pointer_word(player), Ordering::Relaxed);
        HIP_FIRE_POSE_ACTIVE.store(true, Ordering::Release);
    } else {
        HIP_FIRE_POSE_ACTIVE.store(false, Ordering::Release);
        HIP_FIRE_POSE_PLAYER.store(0, Ordering::Relaxed);
    }
}

/// Invalidate all third-person temporal state at a lifecycle boundary.
pub(crate) fn request_reset() {
    RESET_GENERATION.fetch_add(1, Ordering::AcqRel);
    RESET_REQUESTED.store(true, Ordering::Release);
    invalidate_safe_pitch();
    invalidate_heading_hold();
    clear_camera_scope();
    clear_movement_scope();
    clear_zoom_residual();
    aim_framing::reset_chase_recovery();
    publish_hip_fire_pose(core::ptr::null_mut(), false);
    if RUNTIME.with_mut(RuntimeState::reset).is_some() {
        RESET_REQUESTED.store(false, Ordering::Release);
    }
}

/// Convert one normal third-person wheel read to the configured linear step.
pub(crate) fn refine_zoom_wheel(native_delta: i32) -> i32 {
    if native_delta == 0 || !ZOOM_ACTIVE.load(Ordering::Acquire) {
        return native_delta;
    }
    let Some(controls) = CONTROLS.get().copied() else {
        clear_zoom_residual();
        return native_delta;
    };
    let config = CONFIG.load();
    if !config.enabled() || external_owner_active() {
        clear_zoom_residual();
        return native_delta;
    }

    // This hook owns only the exact axis-3 read in normal UpdateCamera. A
    // fresh observation is still required because a menu, VATS, POV, or
    // loading transition may happen before the ownership machine advances.
    let frame = unsafe { native::observe(core::ptr::null_mut(), controls) };
    if !frame.hard_valid {
        clear_zoom_residual();
        return native_delta;
    }
    if frame.weapon_out
        && (!config.drawn_360() || frame.combat_intent)
        && unsafe { native::fighting_control_disabled(frame.player, controls) }
    {
        clear_zoom_residual();
        return native_delta;
    }
    let Some(sample) = (unsafe { native::zoom_sample(native_delta) }) else {
        clear_zoom_residual();
        return native_delta;
    };

    let residual_bits = ZOOM_RESIDUAL.load(Ordering::Acquire);
    let mut residual = f64::from(f32::from_bits(residual_bits));
    let Some(adjusted) = linear_zoom_delta(
        native_delta,
        sample.desired_distance,
        sample.multiplier,
        config.zoom_step(),
        &mut residual,
    ) else {
        clear_zoom_residual();
        return native_delta;
    };
    if ZOOM_RESIDUAL
        .compare_exchange(
            residual_bits,
            (residual as f32).to_bits(),
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        // A concurrent owner changed the accumulated state. Passing the raw
        // value preserves native behavior without overwriting its progress.
        return native_delta;
    }
    adjusted
}

pub(crate) fn consume_horizontal_heading(player: *mut c_void, delta: f32) -> bool {
    if !HOOKS_ACTIVE.load(Ordering::Acquire)
        || !MOVEMENT_ACTIVE.load(Ordering::Acquire)
        || !delta.is_finite()
    {
        return false;
    }
    let consumed = RUNTIME
        .with_mut(|runtime| {
            let Some((frame, config)) = runtime.refresh(player) else {
                return false;
            };
            let route = horizontal_look_route(
                runtime.ownership.state(),
                config.movement_enabled(),
                runtime.motion_aiming,
            );
            // Follow-only and native-owned modes preserve the complete FNV
            // path. AIM/Combat also stays native so body yaw is authoritative;
            // observe_native_horizontal_heading synchronizes the logical view
            // after the setter has run.
            if route != LookRoute::CameraOnly || frame.player != player {
                return false;
            }
            runtime.view_yaw = wrap_angle(runtime.view_yaw + delta);
            if delta.abs() > 0.000_001 {
                runtime.manual_idle_seconds = 0.0;
                runtime.recenter_speed = 0.0;
                runtime.recenter_intent = None;
            }
            true
        })
        .unwrap_or(false);
    let consumed = consumed || consume_retained_horizontal_heading(player, delta);
    diagnostics::mark_heading(consumed);
    consumed
}

fn consume_retained_horizontal_heading(player: *mut c_void, delta: f32) -> bool {
    if !heading_hold_matches(player) || HEADING_HOLD_COMBAT.load(Ordering::Relaxed) {
        return false;
    }
    let held = f32::from_bits(HEADING_HOLD_YAW.load(Ordering::Relaxed));
    if !held.is_finite() {
        invalidate_heading_hold();
        return false;
    }
    let heading = wrap_angle(held + delta);
    if !unsafe { synchronize_owned_camera_heading(player, heading) } {
        invalidate_heading_hold();
        return false;
    }
    HEADING_HOLD_YAW.store(heading.to_bits(), Ordering::Relaxed);
    let _ = RUNTIME.with_mut(|runtime| {
        if runtime.player == pointer_word(player) {
            runtime.view_yaw = heading;
            if delta.abs() > 0.000_001 {
                runtime.manual_idle_seconds = 0.0;
                runtime.recenter_speed = 0.0;
                runtime.recenter_intent = None;
            }
        }
    });
    true
}

/// Refresh logical heading after native AIM/Combat updates Actor rotZ.
pub(crate) fn observe_native_horizontal_heading(player: *mut c_void) {
    if !HOOKS_ACTIVE.load(Ordering::Acquire) || !MOVEMENT_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let logical_heading = RUNTIME
        .with_mut(|runtime| {
            let (frame, config) = runtime.refresh(player)?;
            let route = horizontal_look_route(
                runtime.ownership.state(),
                config.movement_enabled(),
                runtime.motion_aiming,
            );
            if route != LookRoute::NativeAndSynchronize
                || !frame.hard_valid
                || frame.player != player
            {
                return None;
            }
            let heading = logical_heading_after_native_look(frame.actor_yaw)?;
            if wrap_angle(heading - runtime.view_yaw).abs() > 0.000_001 {
                runtime.manual_idle_seconds = 0.0;
                runtime.recenter_speed = 0.0;
                runtime.recenter_intent = None;
            }
            runtime.view_yaw = heading;
            Some(heading)
        })
        .flatten();
    if logical_heading
        .is_some_and(|heading| unsafe { !synchronize_owned_camera_heading(player, heading) })
    {
        request_reset();
    }
}

/// Prepare Atom's persistent camera-only heading for native horizontal look.
///
/// A proven Combat or native-owner call folds the effective adjusted heading
/// into raw Actor yaw and clears `+0x6E4`. An internal fail-native gap retains
/// the offset because it does not transfer ownership of the visible view.
pub(crate) fn prepare_native_horizontal_heading(player: *mut c_void) {
    // A fail-native input callback during an internal third-person admission
    // gap must not turn that gap into a camera-owner transition. Combat still
    // needs the explicit fold because FNV's native look setter begins from the
    // adjusted heading and immediately writes Actor yaw.
    if heading_hold_matches(player) && !HEADING_HOLD_COMBAT.load(Ordering::Relaxed) {
        diagnostics::mark_heading_hold();
        return;
    }
    let _ = release_owned_camera_heading(player);
}

pub(crate) fn consume_vertical_heading(player: *mut c_void, delta: f32) -> bool {
    if !HOOKS_ACTIVE.load(Ordering::Acquire)
        || !MOVEMENT_ACTIVE.load(Ordering::Acquire)
        || !delta.is_finite()
    {
        return false;
    }
    RUNTIME
        .with_mut(|runtime| {
            let Some((frame, config)) = runtime.refresh(player) else {
                return false;
            };
            let route = vertical_look_route(
                runtime.ownership.state(),
                config.movement_enabled(),
                runtime.motion_aiming,
            );
            if route != LookRoute::CameraOnly || frame.player != player {
                return false;
            }
            let Some(pitch) = advance_logical_pitch(runtime.view_pitch, delta) else {
                return false;
            };
            runtime.view_pitch = pitch;
            if delta.abs() > 0.000_001 {
                // Any manual orbit input owns the complete view. Vertical look
                // must cancel a pending horizontal recenter just as yaw does.
                runtime.manual_idle_seconds = 0.0;
                runtime.recenter_speed = 0.0;
                runtime.recenter_intent = None;
            }
            true
        })
        .unwrap_or(false)
}

/// Join free-orbit camera pitch to Actor pitch before native AIM look runs.
///
/// FNV's incremental vertical setter starts from Actor rotX. On the initial
/// sampled AIM frame that value still belongs to Explore while the logical
/// camera may be looking far above or below it. Publishing the logical angle
/// first makes the chained delta operate on the displayed direction instead
/// of snapping the camera back to stale character pitch.
pub(crate) fn prepare_native_vertical_heading(player: *mut c_void) {
    if !HOOKS_ACTIVE.load(Ordering::Acquire) || !MOVEMENT_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let target = RUNTIME
        .with_mut(|runtime| {
            let (frame, config) = runtime.refresh(player)?;
            let route = vertical_look_route(
                runtime.ownership.state(),
                config.movement_enabled(),
                runtime.motion_aiming,
            );
            if route != LookRoute::NativeAndSynchronize
                || !frame.hard_valid
                || frame.player != player
                || !runtime.view_pitch.is_finite()
                || (frame.pitch - runtime.view_pitch).abs() <= VIEW_MATCH_EPSILON
            {
                return None;
            }
            Some(runtime.view_pitch)
        })
        .flatten();
    let Some(target) = target else {
        return;
    };
    let actual = unsafe { native::invoke_actor_pitch_setter(player, target) };
    if !actual.is_some_and(|pitch| adopt_owned_actor_pitch(player, pitch)) {
        request_reset();
    }
}

/// Refresh logical pitch after the native Combat route updates Actor rotX.
pub(crate) fn observe_native_vertical_heading(player: *mut c_void) {
    if !HOOKS_ACTIVE.load(Ordering::Acquire) || !MOVEMENT_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let _ = RUNTIME.with_mut(|runtime| {
        let Some((frame, config)) = runtime.refresh(player) else {
            return;
        };
        let route = vertical_look_route(
            runtime.ownership.state(),
            config.movement_enabled(),
            runtime.motion_aiming,
        );
        if route == LookRoute::NativeAndSynchronize && frame.hard_valid && frame.player == player {
            let _ =
                advance_actor_pitch_ownership(&mut runtime.native_pitch_owned, route, frame.pitch);
            runtime.view_pitch = frame.pitch.clamp(-MAX_VIEW_PITCH, MAX_VIEW_PITCH);
        }
    });
}

struct RuntimeStore {
    borrowed: AtomicBool,
    state: UnsafeCell<RuntimeState>,
}

// `borrowed` is the exclusive lease for `state`. Every read or write follows
// a successful acquire transition and the guard publishes release on return.
// Contention never blocks: the caller chains native behavior instead.
unsafe impl Sync for RuntimeStore {}

impl RuntimeStore {
    const fn new() -> Self {
        Self {
            borrowed: AtomicBool::new(false),
            state: UnsafeCell::new(RuntimeState::new()),
        }
    }

    fn with_mut<R>(&self, operation: impl FnOnce(&mut RuntimeState) -> R) -> Option<R> {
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
        let result = operation(unsafe { &mut *self.state.get() });
        drop(release);
        Some(result)
    }
}

struct RuntimeState {
    ownership: OwnershipMachine,
    native_handoff: NativeHandoffGuard,
    world_gap: WorldGapGuard,
    heading_handoff_required: bool,
    heading_continuity: HeadingContinuity,
    combat_presentation: CombatPresentation,
    hip_fire_presentation: HipFirePresentation,
    hip_fire_pose_published: bool,
    hip_fire_release_pending: bool,
    hip_fire_release_seconds: f32,
    hip_fire_graph_signature: u32,
    hip_fire_graph_bridge_seconds: f32,
    hip_fire_process_aim_seconds: f32,
    hip_fire_process_aim_blocked: bool,
    motion_aiming: bool,
    player: u32,
    cell: u32,
    last_frame_id: u32,
    view_yaw: f32,
    view_pitch: f32,
    follow: FollowSolver,
    motion: MotionGenerator,
    motion_offset: Vec3,
    retained_follow_offset: Vec3,
    retained_motion_offset: Vec3,
    retained_spatial_flags: u32,
    retained_framing: FramingOutput,
    framing: FramingDynamics,
    framing_frame: u32,
    render_motion_rotation: Vec3,
    last_camera_frame: u32,
    manual_idle_seconds: f32,
    recenter_speed: f32,
    recenter_intent: Option<RecenterIntent>,
    movement_input_heading: Option<f32>,
    actor_turn_speed: f32,
    last_movement_heading: f32,
    last_movement_magnitude: f32,
    native_pitch_owned: bool,
    combat_aim: CombatAimSample,
}

impl RuntimeState {
    const fn new() -> Self {
        Self {
            ownership: OwnershipMachine::new(),
            native_handoff: NativeHandoffGuard::new(),
            world_gap: WorldGapGuard::new(),
            heading_handoff_required: true,
            heading_continuity: HeadingContinuity::new(),
            combat_presentation: CombatPresentation::new(),
            hip_fire_presentation: HipFirePresentation::new(),
            hip_fire_pose_published: false,
            hip_fire_release_pending: false,
            hip_fire_release_seconds: 0.0,
            hip_fire_graph_signature: 0,
            hip_fire_graph_bridge_seconds: HIP_FIRE_GRAPH_BRIDGE_SECONDS + MAX_DT,
            hip_fire_process_aim_seconds: 0.0,
            hip_fire_process_aim_blocked: false,
            motion_aiming: false,
            player: 0,
            cell: 0,
            last_frame_id: 0,
            view_yaw: 0.0,
            view_pitch: 0.0,
            follow: FollowSolver::new(),
            motion: MotionGenerator::new(),
            motion_offset: Vec3::new(0.0, 0.0, 0.0),
            retained_follow_offset: Vec3::new(0.0, 0.0, 0.0),
            retained_motion_offset: Vec3::new(0.0, 0.0, 0.0),
            retained_spatial_flags: 0,
            retained_framing: FramingOutput::NEUTRAL,
            framing: FramingDynamics::new(),
            framing_frame: 0,
            render_motion_rotation: Vec3::new(0.0, 0.0, 0.0),
            last_camera_frame: 0,
            manual_idle_seconds: 0.0,
            recenter_speed: 0.0,
            recenter_intent: None,
            movement_input_heading: None,
            actor_turn_speed: 0.0,
            last_movement_heading: 0.0,
            last_movement_magnitude: 0.0,
            native_pitch_owned: false,
            combat_aim: CombatAimSample::EMPTY,
        }
    }

    fn reset(&mut self) {
        *self = Self::new();
        presentation::reset_recovery();
        aim_framing::reset_chase_recovery();
    }

    fn clear_hip_fire_pose(&mut self) {
        self.hip_fire_presentation.reset();
        if self.hip_fire_pose_published {
            publish_hip_fire_pose(core::ptr::null_mut(), false);
            self.hip_fire_pose_published = false;
        }
        self.hip_fire_release_pending = false;
        self.hip_fire_release_seconds = 0.0;
        self.hip_fire_graph_signature = 0;
        self.hip_fire_graph_bridge_seconds = HIP_FIRE_GRAPH_BRIDGE_SECONDS + MAX_DT;
        self.hip_fire_process_aim_seconds = 0.0;
        self.hip_fire_process_aim_blocked = false;
        self.motion_aiming = false;
    }

    fn reconcile_hip_fire_pose(
        &mut self,
        player: *mut c_void,
        requested: bool,
        natural_release: bool,
        release_allowed: bool,
        delta_seconds: f32,
    ) {
        if requested {
            self.hip_fire_release_pending = false;
            self.hip_fire_release_seconds = 0.0;
            if self.hip_fire_pose_published {
                return;
            }

            // Publish before the entry morph so any nested native animation
            // request observes one coherent session. Explicit transitions call
            // the captured predecessor and therefore do not recurse through the
            // Atom detour themselves.
            publish_hip_fire_pose(player, true);
            self.hip_fire_pose_published = true;
            if let native::HipFireTransition::Morph { anim_data, group } =
                unsafe { native::hip_fire_transition_group(player, true) }
            {
                let _ = unsafe { hooks::morph_hip_fire_group(anim_data, group) };
            }
            return;
        }

        if self.hip_fire_pose_published {
            // Stop remapping before any native relaxation. ADS and hard-owner
            // handoffs deliberately do not synthesize a false aim edge; only
            // expiry of Atom's own quiet interval requests reconciliation.
            publish_hip_fire_pose(core::ptr::null_mut(), false);
            self.hip_fire_pose_published = false;
            self.hip_fire_release_pending = natural_release && release_allowed;
            self.hip_fire_release_seconds = 0.0;
        }
        if !release_allowed {
            self.hip_fire_release_pending = false;
            self.hip_fire_release_seconds = 0.0;
        }
        if !self.hip_fire_release_pending {
            return;
        }

        let dt = if delta_seconds.is_finite() && delta_seconds > 0.0 {
            delta_seconds.min(MAX_DT)
        } else {
            0.0
        };
        self.hip_fire_release_seconds =
            (self.hip_fire_release_seconds + dt).min(HIP_FIRE_RELEASE_RETRY_SECONDS + MAX_DT);
        if self.hip_fire_release_seconds >= HIP_FIRE_RELEASE_RETRY_SECONDS {
            self.hip_fire_release_pending = false;
            self.hip_fire_release_seconds = 0.0;
        }
    }

    fn take_hip_fire_release_command(
        &mut self,
        frame: native::NativeFrame,
    ) -> Option<HipFireReleaseCommand> {
        if !self.hip_fire_release_pending {
            return None;
        }
        self.hip_fire_release_pending = false;
        Some(HipFireReleaseCommand {
            player: pointer_word(frame.player),
            frame_id: frame.frame_id,
            epoch: self.ownership.epoch(),
        })
    }

    fn complete_hip_fire_release(&mut self, command: HipFireReleaseCommand, invoked: bool) {
        if self.player == command.player
            && self.last_frame_id == command.frame_id
            && self.ownership.epoch() == command.epoch
        {
            if invoked {
                self.hip_fire_release_seconds = 0.0;
            } else if !self.hip_fire_presentation.active() {
                // A transient native precondition may clear on the next
                // camera frame. Restore the bounded request only while this
                // is still the same completed hip-fire session.
                self.hip_fire_release_pending = true;
            }
        }
    }

    fn clear_temporal(&mut self) {
        clear_zoom_residual();
        presentation::reset_recovery();
        self.follow = FollowSolver::new();
        self.heading_continuity = HeadingContinuity::new();
        self.combat_presentation.reset();
        self.clear_hip_fire_pose();
        self.motion.reset();
        self.motion_offset = Vec3::default();
        self.retained_follow_offset = Vec3::default();
        self.retained_motion_offset = Vec3::default();
        self.retained_spatial_flags = 0;
        self.retained_framing = FramingOutput::NEUTRAL;
        self.framing.reset();
        self.framing_frame = 0;
        aim_framing::reset_chase_recovery();
        self.render_motion_rotation = Vec3::default();
        self.last_camera_frame = 0;
        self.manual_idle_seconds = 0.0;
        self.recenter_speed = 0.0;
        self.recenter_intent = None;
        self.movement_input_heading = None;
        self.actor_turn_speed = 0.0;
        self.last_movement_magnitude = 0.0;
        self.native_pitch_owned = false;
        self.combat_aim = CombatAimSample::default();
    }

    fn seed(&mut self, frame: native::NativeFrame) {
        self.player = pointer_word(frame.player);
        self.cell = pointer_word(frame.cell);
        self.view_yaw = frame.camera_heading;
        self.view_pitch = frame.pitch.clamp(-MAX_VIEW_PITCH, MAX_VIEW_PITCH);
        self.follow.reset(frame.pivot);
        self.clear_temporal_after_follow_seed();
    }

    fn clear_temporal_after_follow_seed(&mut self) {
        clear_zoom_residual();
        presentation::reset_recovery();
        self.last_camera_frame = 0;
        self.heading_continuity = HeadingContinuity::new();
        self.combat_presentation.reset();
        self.clear_hip_fire_pose();
        self.motion.reset();
        self.motion_offset = Vec3::default();
        self.retained_follow_offset = Vec3::default();
        self.retained_motion_offset = Vec3::default();
        self.retained_spatial_flags = 0;
        self.retained_framing = FramingOutput::NEUTRAL;
        self.framing.reset();
        self.framing_frame = 0;
        aim_framing::reset_chase_recovery();
        self.render_motion_rotation = Vec3::default();
        self.manual_idle_seconds = 0.0;
        self.recenter_speed = 0.0;
        self.recenter_intent = None;
        self.movement_input_heading = None;
        self.actor_turn_speed = 0.0;
        self.last_movement_heading = 0.0;
        self.last_movement_magnitude = 0.0;
        self.native_pitch_owned = false;
        self.combat_aim = CombatAimSample::default();
    }

    fn refresh(
        &mut self,
        expected_player: *mut c_void,
    ) -> Option<(native::NativeFrame, ThirdPersonConfig)> {
        if RESET_REQUESTED.swap(false, Ordering::AcqRel) {
            self.reset();
        }
        let controls = *CONTROLS.get()?;
        let config = CONFIG.load();
        let frame = unsafe { native::observe(expected_player, controls) };
        let external_owner = external_owner_active();
        let native_combat = frame.weapon_out && frame.combat_intent;
        let immediate_combat = frame.weapon_out && (!config.drawn_360() || native_combat);
        let fighting_owner = immediate_combat
            && unsafe { native::fighting_control_disabled(frame.player, controls) };
        let enabled = runtime_camera_enabled(config);
        let frame_advanced = frame.frame_id != self.last_frame_id;
        let presentation_valid = enabled
            && frame.hard_valid
            && frame.stable_third_person
            && frame.world_ready
            && frame.weapon_out
            && !frame.native_owner
            && !external_owner
            && !fighting_owner;
        let ranged_weapon =
            presentation_valid && unsafe { native::hip_fire_weapon_supported(frame.player) };
        let native_hip_fire = frame_advanced && native::hip_fire_requested(frame.combat_intent);
        if frame_advanced {
            if native_hip_fire {
                self.hip_fire_graph_bridge_seconds = 0.0;
            } else {
                self.hip_fire_graph_bridge_seconds = (self.hip_fire_graph_bridge_seconds
                    + bounded_delta(frame.delta_seconds))
                .min(HIP_FIRE_GRAPH_BRIDGE_SECONDS + MAX_DT);
            }
        }
        let graph_bridge_active =
            self.hip_fire_graph_bridge_seconds <= HIP_FIRE_GRAPH_BRIDGE_SECONDS;
        let graph_signature = (frame_advanced
            && ranged_weapon
            && graph_bridge_active
            && (native_hip_fire || self.hip_fire_presentation.active()))
        .then(|| unsafe { native::hip_fire_attack_sequence_signature(frame.player) })
        .flatten();
        let graph_attack_edge = graph_bridge_active
            && graph_signature.is_some_and(|signature| signature != self.hip_fire_graph_signature);
        if let Some(signature) = graph_signature {
            self.hip_fire_graph_signature = signature;
        } else if frame_advanced && self.hip_fire_presentation.active() {
            self.hip_fire_graph_signature = 0;
        }
        // Graph changes can bridge a replacement animation's admission edge,
        // but only close to real input/process fire. The hard time bound also
        // guarantees release if a provider churns sequence objects or slots.
        let hip_fire_activity = ranged_weapon && (native_hip_fire || graph_attack_edge);
        let physical_aim = unsafe { native::player_aim_input_requested(frame.player) };
        let process_aim = unsafe { native::player_process_aiming(frame.player) };
        if frame_advanced {
            if hip_fire_activity || self.hip_fire_presentation.active() {
                // Some animation controllers can retain IsAiming after
                // automatic fire. Quarantine that process bit until it clears
                // or a real aim input proves a new ADS transition.
                self.hip_fire_process_aim_blocked = true;
            } else if !process_aim || physical_aim {
                self.hip_fire_process_aim_blocked = false;
            }
            if !ranged_weapon
                || physical_aim
                || hip_fire_activity
                || self.hip_fire_presentation.active()
                || self.hip_fire_process_aim_blocked
            {
                self.hip_fire_process_aim_seconds = 0.0;
            } else if process_aim {
                let dt = bounded_delta(frame.delta_seconds);
                self.hip_fire_process_aim_seconds = (self.hip_fire_process_aim_seconds + dt)
                    .min(HIP_FIRE_PROCESS_AIM_SETTLE_SECONDS);
            } else {
                self.hip_fire_process_aim_seconds = 0.0;
            }
        }
        let settled_process_aim = process_aim
            && !self.hip_fire_process_aim_blocked
            && !self.hip_fire_presentation.active()
            && !hip_fire_activity
            && self.hip_fire_process_aim_seconds >= HIP_FIRE_PROCESS_AIM_SETTLE_SECONDS;
        self.motion_aiming = physical_aim || settled_process_aim;
        let hip_fire_context_valid = ranged_weapon && !physical_aim && !settled_process_aim;
        let hip_fire_was_active = self.hip_fire_presentation.active();
        self.hip_fire_presentation.advance(
            hip_fire_activity,
            hip_fire_context_valid,
            frame.delta_seconds,
            frame_advanced,
        );
        let natural_hip_fire_release = frame_advanced
            && hip_fire_was_active
            && !self.hip_fire_presentation.active()
            && hip_fire_context_valid
            && presentation_valid
            && !hip_fire_activity;
        // Keep camera-facing Combat active through the complete debounced
        // weapon-ready session. Its grace/fade and recovery may begin only
        // after the posture owner releases, otherwise Explore movement can
        // rotate the body while the graph still visibly presents Combat.
        self.combat_presentation.advance(
            native_combat
                || self.hip_fire_presentation.active()
                || self.hip_fire_release_pending
                || natural_hip_fire_release,
            presentation_valid,
            frame.delta_seconds,
            frame_advanced,
        );
        let combat_presentation = self.combat_presentation;
        let hip_fire_presentation = self.hip_fire_presentation;
        let combat = frame.weapon_out
            && (!config.drawn_360()
                || self.combat_presentation.owns_combat_facing()
                || self.hip_fire_presentation.active()
                || self.hip_fire_release_pending
                || natural_hip_fire_release);
        let player_word = pointer_word(frame.player);
        let observed_cell = pointer_word(frame.cell);
        let proven_view_owner = frame.rejection.owns_heading() || external_owner || fighting_owner;
        // Continuous exterior-grid crossings swap the parent-cell token while
        // every owner predicate stays clear. Adopting that swap keeps the
        // follow solver and retained composition alive across the border;
        // loads, player swaps, and owner takeovers still revoke below.
        match resolve_cell_observation(
            self.cell,
            observed_cell,
            self.ownership.state().is_owned() || self.ownership.state() == OwnershipState::Acquire,
            frame.stable_third_person,
            !proven_view_owner,
            self.player == player_word && player_word != 0,
        ) {
            CellObservation::Adopt(cell) => {
                self.cell = cell;
                self.ownership.adopt_cell(cell);
            }
            CellObservation::Revoke => {}
        }
        // A missing capability pointer is not evidence that another camera
        // owner took the view. Retain the established player/cell epoch while
        // stable third person still identifies the same player. Capability
        // entry points continue to require `frame.hard_valid` independently.
        let retained_view_identity = self.ownership.state().is_owned()
            && player_word != 0
            && self.player == player_word
            && self.cell != 0
            && frame.stable_third_person
            && !proven_view_owner
            && (observed_cell == 0 || observed_cell == self.cell);
        let ownership_cell = if observed_cell != 0 {
            observed_cell
        } else if retained_view_identity {
            self.cell
        } else {
            0
        };
        // World-validity gaps never prove a visible owner. Holding the epoch
        // across short gaps keeps the retained composition continuous; the
        // guard defers to genuine owners and releases once a gap persists.
        let gap_decision = self.world_gap.advance(
            self.ownership.state().is_owned(),
            proven_view_owner,
            frame.world_valid,
            if frame_advanced {
                bounded_delta(frame.delta_seconds)
            } else {
                0.0
            },
        );
        let ownership_world_ready =
            frame.world_ready || retained_view_identity || gap_decision == WorldGapDecision::Hold;
        let native_state_clear = enabled
            && frame.stable_third_person
            && player_word != 0
            && ownership_cell != 0
            && !proven_view_owner;
        let handoff_delta = if frame_advanced {
            frame.delta_seconds
        } else {
            0.0
        };
        let handoff_ready = self
            .native_handoff
            .advance(native_state_clear, handoff_delta);
        let native_owner = proven_view_owner || !handoff_ready;
        let release_kind = if proven_view_owner {
            Some(diagnostics::ReleaseClass::OwnerPredicate)
        } else if self.player != player_word || (observed_cell != 0 && self.cell != observed_cell) {
            Some(diagnostics::ReleaseClass::IdentitySwap)
        } else if gap_decision == WorldGapDecision::ReleasePersisted {
            Some(diagnostics::ReleaseClass::WorldGapPersisted)
        } else {
            None
        };
        let input = OwnershipInput::new(
            enabled,
            frame.stable_third_person,
            native_owner,
            ownership_world_ready,
            combat,
            ownership_cell,
        );

        if frame.frame_id != self.last_frame_id {
            let transition = self.ownership.advance(input);
            self.last_frame_id = frame.frame_id;
            if transition.begins_acquire() {
                self.seed(frame);
                // Acquisition clears prior temporal state, but the combat
                // edge belongs to this newly seeded epoch and must survive the
                // seed so a fast tap cannot be lost before native admission.
                self.combat_presentation = combat_presentation;
                self.hip_fire_presentation = hip_fire_presentation;
            } else if transition.current() == OwnershipState::Release {
                mark_release_from(transition.previous(), release_kind, &*self);
                self.native_handoff.reset();
                self.clear_temporal();
            }
        } else if self.ownership.state().is_owned()
            && (native_owner
                || self.player != player_word
                || (observed_cell != 0 && self.cell != observed_cell))
        {
            // Loading can swap the player or parent cell between native calls
            // that share an input-frame id. Revoke immediately instead of
            // waiting for the next normal classifier advance.
            mark_release_from(
                self.ownership.state(),
                release_kind.or(Some(diagnostics::ReleaseClass::IdentitySwap)),
                self,
            );
            self.ownership.force_release();
            self.native_handoff.reset();
            self.clear_temporal();
        }
        if frame_advanced {
            let hip_fire_animation_supported = HIP_FIRE_POSE_ADMITTED.load(Ordering::Acquire)
                && unsafe { native::hip_fire_is_animation_supported(frame.player) };
            let hip_fire_pose_requested = self.ownership.state().is_owned()
                && hip_fire_context_valid
                && hip_fire_animation_supported
                && self.hip_fire_presentation.active();
            let hip_fire_release_allowed = self.ownership.state().is_owned()
                && presentation_valid
                && hip_fire_context_valid
                && hip_fire_animation_supported;
            self.reconcile_hip_fire_pose(
                frame.player,
                hip_fire_pose_requested,
                natural_hip_fire_release,
                hip_fire_release_allowed,
                frame.delta_seconds,
            );
        }
        self.update_heading_handoff(
            frame,
            config,
            frame_advanced,
            external_owner || fighting_owner,
            combat,
        );
        diagnostics::mark_observation(
            if external_owner {
                native::NativeRejection::ExternalOwner
            } else if fighting_owner {
                native::NativeRejection::DisabledControls
            } else {
                frame.rejection
            },
            self.ownership.state().is_owned(),
        );
        Some((frame, config))
    }

    fn update_heading_handoff(
        &mut self,
        frame: native::NativeFrame,
        config: ThirdPersonConfig,
        frame_advanced: bool,
        hard_owner: bool,
        combat: bool,
    ) {
        let atom_view_requested =
            config.movement_enabled() && MOVEMENT_ACTIVE.load(Ordering::Acquire);
        // Camera feature admission and camera ownership are different
        // contracts. Rough terrain can temporarily remove the mover,
        // collision owner, controller, or active 3D and must fail that frame's
        // follow/movement work, but none of those gaps transfers visible yaw
        // to another camera. Keep +0x6E4 durable until an explicit native or
        // registered external owner actually takes the view.
        // Never create a retained heading from default RuntimeState data while
        // native acquisition/handoff is still in progress. Internal gaps may
        // continue only a token published by an actually owned Explore or
        // Combat epoch for this same player and reset generation.
        let retained_heading_owned = self.ownership.state().is_owned()
            || (self.player == pointer_word(frame.player) && heading_hold_matches(frame.player));
        let heading_storage_valid = atom_view_requested
            && retained_heading_owned
            && frame.stable_third_person
            && pointer_word(frame.player) != 0
            && self.player == pointer_word(frame.player)
            && frame.camera_heading.is_finite()
            && frame.camera_heading_offset.is_finite()
            && frame.delta_seconds.is_finite()
            && frame.delta_seconds >= 0.0;
        let event = if !heading_storage_valid || hard_owner || frame.rejection.owns_heading() {
            HeadingContinuityEvent::HardOwner
        } else {
            HeadingContinuityEvent::Stable
        };
        let continuity_delta = if frame_advanced {
            frame.delta_seconds
        } else {
            0.0
        };
        self.heading_handoff_required = !self.heading_continuity.advance(event, continuity_delta);

        if self.heading_handoff_required {
            invalidate_heading_hold();
        } else {
            publish_heading_hold(frame.player, self.view_yaw, combat);
        }
    }

    fn prepare_camera_frame(&mut self, player: *mut c_void) -> Option<PreparedCameraFrame> {
        let (frame, config) = self.refresh(player)?;
        if !self.ownership.state().is_owned() || !frame.hard_valid || frame.player != player {
            return None;
        }

        let follow_enabled = config.follow_enabled() && FOLLOW_ACTIVE.load(Ordering::Acquire);
        let movement_enabled = config.movement_enabled() && MOVEMENT_ACTIVE.load(Ordering::Acquire);
        let framing_enabled = config.framing_enabled() && framing::admitted();
        let motion_enabled =
            config.motion_enabled() && MOTION_GENERATOR_ACTIVE.load(Ordering::Acquire);
        let motion_position_enabled =
            motion_enabled && MOTION_POSITION_ACTIVE.load(Ordering::Acquire);
        let hip_fire_release = self.take_hip_fire_release_command(frame);
        if !follow_enabled
            && !movement_enabled
            && !framing_enabled
            && !motion_enabled
            && hip_fire_release.is_none()
        {
            return None;
        }

        let motion_sample = self.advance_camera_temporal(
            frame,
            config,
            follow_enabled,
            movement_enabled,
            motion_enabled,
        );

        let aim_requested = self.motion_aiming;
        let vertical_route =
            vertical_look_route(self.ownership.state(), movement_enabled, aim_requested);
        let neutralize_actor_pitch = advance_actor_pitch_ownership(
            &mut self.native_pitch_owned,
            vertical_route,
            frame.pitch,
        );
        // Releasing combat ownership must never synthesize Actor pitch. FNV's
        // native look route owns the last combat value; Explore only clears it
        // at its existing ownership edge. Interpolating this scalar made the
        // body look down and rotate against the camera after the quiet timer.
        let actor_pitch_write = if neutralize_actor_pitch {
            Some(PreparedActorPitchWrite {
                target: 0.0,
                adopt_result: false,
            })
        } else if vertical_route == LookRoute::NativeAndSynchronize
            && (frame.pitch - self.view_pitch).abs() > VIEW_MATCH_EPSILON
        {
            Some(PreparedActorPitchWrite {
                target: self.view_pitch,
                adopt_result: true,
            })
        } else {
            None
        };
        let horizontal_route =
            horizontal_look_route(self.ownership.state(), movement_enabled, aim_requested);
        let align_actor_heading =
            actor_heading_handoff_target(horizontal_route, frame.actor_yaw, self.view_yaw);

        let follow_offset = if follow_enabled {
            let solved = self.follow.position() - frame.pivot;
            // FNV already translates the camera with the player. Publishing
            // unconstrained world-space spring lag moves the camera sideways
            // when the player strafes, so locomotion visibly steers the view
            // even though logical yaw is unchanged. Restrict follow response
            // to the current view axis: it may vary chase distance but cannot
            // change yaw or pitch. Native collision still receives the exact
            // player pivot and complete desired-camera segment.
            axial_follow_offset(solved, self.view_yaw, self.view_pitch)?
        } else {
            Vec3::default()
        };
        if !self.view_yaw.is_finite()
            || !self.view_pitch.is_finite()
            || !follow_offset.is_finite()
            || !self.motion_offset.is_finite()
        {
            return None;
        }

        let framing = framing_enabled.then(|| self.advance_framing(frame, config));
        let mut flags = 0;
        if movement_enabled {
            flags |= CAMERA_SCOPE_VIEW_ACTIVE;
        }
        if framing.is_some() && FOLLOW_ACTIVE.load(Ordering::Acquire) {
            // Aim dolly and eased recovery run inside the native follow call.
            flags |= CAMERA_SCOPE_FRAMING_ACTIVE;
        }
        if follow_enabled {
            flags |= CAMERA_SCOPE_FOLLOW_ACTIVE;
        }
        if motion_position_enabled {
            flags |= CAMERA_SCOPE_MOTION_ACTIVE;
        }
        // These are the last complete spatial contributions. A feature-only
        // observation gap may reuse axial follow with the next native ray and
        // procedural motion with the next completed native position.
        self.retained_follow_offset = follow_offset;
        self.retained_motion_offset = self.motion_offset;
        self.retained_spatial_flags = flags
            & (CAMERA_SCOPE_FOLLOW_ACTIVE
                | CAMERA_SCOPE_MOTION_ACTIVE
                | CAMERA_SCOPE_FRAMING_ACTIVE);
        self.retained_framing = framing.unwrap_or(FramingOutput::NEUTRAL);
        Some(PreparedCameraFrame {
            flags,
            frame_id: frame.frame_id,
            heading: self.view_yaw,
            pitch: self.view_pitch,
            align_actor_heading,
            actor_pitch_write,
            follow_offset,
            motion_offset: self.motion_offset,
            motion_sample,
            hip_fire_release,
            framing,
            dolly_floor: config.minimum_distance(),
        })
    }

    /// Advance aim dolly and shoulder blend once per native camera frame.
    fn advance_framing(
        &mut self,
        frame: native::NativeFrame,
        config: ThirdPersonConfig,
    ) -> FramingOutput {
        if self.framing_frame == frame.frame_id {
            return self.retained_framing;
        }
        let delta_seconds = if self.framing_frame == 0 {
            0.0
        } else {
            bounded_delta(frame.delta_seconds)
        };
        self.framing_frame = frame.frame_id;
        let gameplay =
            crate::input::latest_action_header().context() == crate::input::ActionContext::Gameplay;
        let swap_held = ShoulderBinding::from_index(config.shoulder_key())
            .is_down(&crate::input::latest_input_frame());
        self.framing.update(
            FramingInput {
                delta_seconds,
                aiming: self.motion_aiming,
                swap_held,
                gameplay,
            },
            config.aim_zoom(),
        )
    }

    fn advance_camera_temporal(
        &mut self,
        frame: native::NativeFrame,
        config: ThirdPersonConfig,
        follow_enabled: bool,
        movement_enabled: bool,
        motion_enabled: bool,
    ) -> Option<super::NativeMotionCarrier> {
        if self.last_camera_frame == frame.frame_id {
            return None;
        }

        // Follow-only mode leaves native actor/view coupling intact. Copy the
        // current adjusted heading every frame so follow axes never retain the
        // acquisition-time direction after native look.
        if !movement_enabled {
            self.view_yaw = frame.camera_heading;
            self.view_pitch = frame.pitch.clamp(-MAX_VIEW_PITCH, MAX_VIEW_PITCH);
        }

        let dt = bounded_delta(frame.delta_seconds);
        self.manual_idle_seconds = (self.manual_idle_seconds + dt).min(60.0);
        if follow_enabled
            && movement_enabled
            && config.auto_center()
            && self.ownership.state() == OwnershipState::Explore
            && !self.combat_presentation.recovering()
            && self.manual_idle_seconds >= config.center_delay()
            && self.last_movement_magnitude > 0.05
        {
            let recenter_weight = recenter_horizon_weight(self.view_pitch);
            if recenter_weight > 0.0 {
                // Latch input identity and world travel together. Movement
                // then uses the same world heading while this camera turn is
                // active, so a held diagonal cannot be steered by the changing
                // view basis or diverge from Actor facing.
                if self.recenter_intent.is_none()
                    && let Some(local_heading) = self.movement_input_heading
                {
                    self.recenter_intent =
                        RecenterIntent::new(local_heading, self.last_movement_heading);
                    if self.recenter_intent.is_some() {
                        diagnostics::mark_recenter_started();
                    }
                }
                if let Some(recenter) = self.recenter_intent {
                    self.view_yaw = step_heading(
                        self.view_yaw,
                        recenter.travel_heading(),
                        &mut self.recenter_speed,
                        config.center_speed_radians() * recenter_weight,
                        config.center_speed_radians() * 5.0 * recenter_weight,
                        dt,
                    );
                }
            } else {
                self.recenter_speed = 0.0;
                self.recenter_intent = None;
                // A pole-suppressed view must not accumulate a hidden target
                // and execute it as soon as the player lowers the camera.
                // Returning to an admissible pitch earns a fresh full delay.
                self.manual_idle_seconds = 0.0;
                diagnostics::mark_recenter_suppressed();
            }
        } else {
            self.recenter_speed = 0.0;
            if !config.auto_center()
                || self.ownership.state() != OwnershipState::Explore
                || self.combat_presentation.recovering()
                || self.last_movement_magnitude <= 0.05
            {
                self.recenter_intent = None;
            }
        }

        // Recenter must complete before advancing follow. Both outputs are
        // then copied into one immutable scope publication for every native
        // heading and collision query in this UpdateCamera invocation.
        if follow_enabled {
            self.follow
                .advance(frame.pivot, self.view_yaw, frame.delta_seconds, config);
        }
        let motion_observation =
            motion_enabled.then(|| unsafe { native::motion_sample(frame.player) });
        let mut shared_motion = None;
        if motion_enabled {
            match motion_observation {
                Some(native::MotionObservation::Sample(sample)) => {
                    shared_motion = Some(sample);
                    let Some(distance) = (unsafe { native::desired_distance() }) else {
                        self.last_camera_frame = frame.frame_id;
                        return shared_motion;
                    };
                    if dt <= 0.0 {
                        self.last_camera_frame = frame.frame_id;
                        return shared_motion;
                    }
                    let velocity = sample.relative_velocity();
                    let local = self.motion.update(
                        dt,
                        MotionInput {
                            velocity: Vec3::new(velocity[0], velocity[1], velocity[2]),
                            locomotion: sample.locomotion(),
                            directional_locomotion: sample.directional_locomotion(),
                            // Hip fire and weapon-ready locomotion still need
                            // visible body-coupled motion. Physical ADS owns
                            // suppression immediately; a mod-retained process
                            // aim byte is ignored during the debounced session.
                            aiming: self.motion_aiming,
                            desired_distance: distance,
                            // SAFETY: `frame.player` is the live receiver of
                            // this UpdateCamera invocation on the main thread.
                            weapon: unsafe { super::native::player_weapon_profile(frame.player) },
                            shot_sequence: super::player_shot_sequence(),
                            projectiles: super::latest_shot_projectiles(),
                            view_yaw: self.view_yaw,
                            hits: super::hit::latest_mailbox(),
                        },
                        config,
                    );
                    self.render_motion_rotation = self.motion.render_rotation();
                    self.motion_offset =
                        camera_motion_to_world(local, self.view_yaw).unwrap_or_default();
                }
                Some(native::MotionObservation::Unsupported) => {
                    self.motion.reset();
                    self.motion_offset = Vec3::default();
                    self.render_motion_rotation = Vec3::default();
                }
                Some(native::MotionObservation::Unavailable) | None => {
                    // A missing controller sample is not a camera-owner
                    // transition. Freeze the last finite pose for this one
                    // scope instead of exposing native identity as a snap.
                }
            }
        } else {
            self.motion.reset();
            self.motion_offset = Vec3::default();
            self.render_motion_rotation = Vec3::default();
        }
        self.last_camera_frame = frame.frame_id;
        shared_motion
    }
}

#[derive(Clone, Copy)]
struct PreparedCameraFrame {
    flags: u32,
    frame_id: u32,
    heading: f32,
    pitch: f32,
    align_actor_heading: Option<f32>,
    actor_pitch_write: Option<PreparedActorPitchWrite>,
    follow_offset: Vec3,
    motion_offset: Vec3,
    motion_sample: Option<super::NativeMotionCarrier>,
    hip_fire_release: Option<HipFireReleaseCommand>,
    framing: Option<FramingOutput>,
    dolly_floor: f32,
}

#[derive(Clone, Copy)]
struct PreparedActorPitchWrite {
    target: f32,
    adopt_result: bool,
}

fn runtime_camera_enabled(config: ThirdPersonConfig) -> bool {
    (config.follow_enabled() && FOLLOW_ACTIVE.load(Ordering::Acquire))
        || (config.movement_enabled() && MOVEMENT_ACTIVE.load(Ordering::Acquire))
        || (config.framing_enabled() && framing::admitted())
        || (config.motion_enabled() && MOTION_GENERATOR_ACTIVE.load(Ordering::Acquire))
        || HIP_FIRE_POSE_ADMITTED.load(Ordering::Acquire)
}

fn external_owner_active() -> bool {
    EXTERNAL_OWNERS
        .iter()
        .any(|slot| slot.load(Ordering::Acquire) != 0)
}

fn publish_heading_hold(player: *mut c_void, view_yaw: f32, combat: bool) {
    if !view_yaw.is_finite() {
        invalidate_heading_hold();
        return;
    }
    HEADING_HOLD_PLAYER.store(0, Ordering::Release);
    HEADING_HOLD_RESET_GENERATION
        .store(RESET_GENERATION.load(Ordering::Acquire), Ordering::Relaxed);
    HEADING_HOLD_YAW.store(view_yaw.to_bits(), Ordering::Relaxed);
    HEADING_HOLD_COMBAT.store(combat, Ordering::Relaxed);
    HEADING_HOLD_PLAYER.store(pointer_word(player), Ordering::Release);
}

fn invalidate_heading_hold() {
    HEADING_HOLD_PLAYER.store(0, Ordering::Release);
    HEADING_HOLD_RESET_GENERATION.store(0, Ordering::Relaxed);
    HEADING_HOLD_YAW.store(0, Ordering::Relaxed);
    HEADING_HOLD_COMBAT.store(false, Ordering::Relaxed);
}

fn heading_hold_matches(player: *mut c_void) -> bool {
    let player = pointer_word(player);
    if player == 0
        || HEADING_HOLD_PLAYER.load(Ordering::Acquire) != player
        || HEADING_HOLD_RESET_GENERATION.load(Ordering::Relaxed)
            != RESET_GENERATION.load(Ordering::Acquire)
    {
        return false;
    }
    true
}

fn retained_explore_heading(player: *mut c_void) -> Option<f32> {
    if !heading_hold_matches(player) || HEADING_HOLD_COMBAT.load(Ordering::Relaxed) {
        return None;
    }
    let heading = f32::from_bits(HEADING_HOLD_YAW.load(Ordering::Relaxed));
    heading.is_finite().then_some(heading)
}

fn adopt_owned_actor_pitch(player: *mut c_void, pitch: f32) -> bool {
    if !pitch.is_finite() {
        return false;
    }
    RUNTIME
        .with_mut(|runtime| {
            if runtime.player != pointer_word(player) || !runtime.ownership.state().is_owned() {
                return false;
            }
            runtime.view_pitch = pitch.clamp(-MAX_VIEW_PITCH, MAX_VIEW_PITCH);
            true
        })
        .unwrap_or(false)
}

unsafe fn synchronize_owned_camera_heading(player: *mut c_void, logical_heading: f32) -> bool {
    let Some(offset) = (unsafe { native::synchronize_camera_heading(player, logical_heading) })
    else {
        return false;
    };
    record_owned_camera_heading_offset(player, offset);
    true
}

fn record_owned_camera_heading_offset(player: *mut c_void, offset: f32) {
    let player = pointer_word(player);
    if offset.abs() > VIEW_MATCH_EPSILON {
        CAMERA_HEADING_OFFSET_PLAYER.store(player, Ordering::Release);
    } else if CAMERA_HEADING_OFFSET_PLAYER.load(Ordering::Acquire) == player {
        CAMERA_HEADING_OFFSET_PLAYER.store(0, Ordering::Release);
    }
}

fn release_owned_camera_heading(player: *mut c_void) -> bool {
    let player_word = pointer_word(player);
    if player_word == 0 || CAMERA_HEADING_OFFSET_PLAYER.load(Ordering::Acquire) != player_word {
        return true;
    }
    let Some(_facing_scope) = FacingCallScope::enter() else {
        return false;
    };
    if !unsafe { native::fold_camera_heading_offset_into_actor(player) } {
        return false;
    }
    let _ = CAMERA_HEADING_OFFSET_PLAYER.compare_exchange(
        player_word,
        0,
        Ordering::AcqRel,
        Ordering::Acquire,
    );
    true
}

fn clear_zoom_residual() {
    ZOOM_RESIDUAL.store(0.0_f32.to_bits(), Ordering::Release);
}

fn input_frame_id() -> u32 {
    crate::input::latest_action_header().frame_id()
}

fn pointer_word(pointer: *mut c_void) -> u32 {
    pointer as usize as u32
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
