//! Generation-scoped camera and mover outputs for synchronous native calls.
//!
//! A single publisher at a time prepares an immutable output snapshot. Thread,
//! native receiver, and lifecycle generation bind consumers to that invocation.
//! Reset revokes ownership without recycling an in-flight preparation slot.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use libpsycho::os::windows::winapi::get_current_thread_id;

use super::look::{MAX_VIEW_PITCH, RECENTER_INPUT_CHANGE_RADIANS, VIEW_MATCH_EPSILON};
use super::ownership::MAX_DT;
use super::{
    CONFIG, FacingPolicy, HEADING_HOLD_COMBAT, HEADING_HOLD_YAW, HOOKS_ACTIVE,
    MOTION_POSITION_ACTIVE, MOVEMENT_ACTIVE, MovementIntent, MovementOutput, OwnershipState,
    RESET_GENERATION, RUNTIME, Vec3, adopt_owned_actor_pitch, diagnostics, framing,
    heading_hold_matches, input_frame_id, invalidate_heading_hold, native, pointer_word,
    record_owned_camera_heading_offset, release_owned_camera_heading, request_reset,
    retained_explore_heading, step_heading, synchronize_owned_camera_heading, wrap_angle,
};

const SCOPE_IDLE: u32 = 0;
const SCOPE_PREPARING: u32 = 1;
const SCOPE_ACTIVE: u32 = 2;
pub(super) const CAMERA_SCOPE_VIEW_ACTIVE: u32 = 1 << 0;
pub(super) const CAMERA_SCOPE_FOLLOW_ACTIVE: u32 = 1 << 1;
pub(super) const CAMERA_SCOPE_MOTION_ACTIVE: u32 = 1 << 2;
const CAMERA_SCOPE_RETAINED_VIEW: u32 = 1 << 3;
pub(super) const CAMERA_SCOPE_FRAMING_ACTIVE: u32 = 1 << 4;

// 0 is idle, 1 is being prepared, and 2 is an active UpdateCamera scope.
// Payload publication precedes the release store of 2. The global vtable
// detour additionally checks the owner thread and player, so a compatible
// concurrent caller cannot observe another camera update's logical state.
static CAMERA_SCOPE_STATE: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_COUNTER: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_GENERATION: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_PLAYER: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_THREAD: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_FLAGS: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_HEADING: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_PITCH: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_FOLLOW_X: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_FOLLOW_Y: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_FOLLOW_Z: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_MOTION_X: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_MOTION_Y: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_MOTION_Z: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_DOLLY_SCALE: AtomicU32 = AtomicU32::new(0);
static CAMERA_SCOPE_DOLLY_FLOOR: AtomicU32 = AtomicU32::new(0);
// A persistent logical heading already survives an internal scope miss in
// PlayerCharacter +0x6E4. Pitch has no equivalent native field, so retain one
// last-safe value only for the same player, thread, reset generation, and Atom
// input frame. Native ownership rejection invalidates this snapshot.
static SAFE_PITCH_VALID: AtomicBool = AtomicBool::new(false);
static SAFE_PITCH_PLAYER: AtomicU32 = AtomicU32::new(0);
static SAFE_PITCH_THREAD: AtomicU32 = AtomicU32::new(0);
static SAFE_PITCH_FRAME: AtomicU32 = AtomicU32::new(0);
static SAFE_PITCH_RESET_GENERATION: AtomicU32 = AtomicU32::new(0);
static SAFE_PITCH_VALUE: AtomicU32 = AtomicU32::new(0);

static MOVEMENT_SCOPE_STATE: AtomicU32 = AtomicU32::new(0);
static MOVEMENT_SCOPE_COUNTER: AtomicU32 = AtomicU32::new(0);
static MOVEMENT_SCOPE_GENERATION: AtomicU32 = AtomicU32::new(0);
static MOVEMENT_SCOPE_MOVER: AtomicU32 = AtomicU32::new(0);
static MOVEMENT_SCOPE_THREAD: AtomicU32 = AtomicU32::new(0);
static FACING_CALL_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Identity token for one complete native `UpdateCamera` invocation.
///
/// The generation prevents an old guard from clearing a newer reentrant
/// scope after a lifecycle reset revoked the old publication.
#[derive(Clone, Copy)]
pub(crate) struct CameraUpdateScope {
    generation: u32,
    player: u32,
    thread: u32,
    motion_sample: Option<super::super::NativeMotionCarrier>,
}

impl CameraUpdateScope {
    /// Return the already-validated locomotion carrier for post-update reuse.
    pub(crate) const fn motion_sample(self) -> Option<super::super::NativeMotionCarrier> {
        self.motion_sample
    }
}

/// Prepare and publish one immutable snapshot for a native camera update.
pub(crate) fn enter_camera_update_scope(player: *mut c_void) -> Option<CameraUpdateScope> {
    framing::reconcile();
    if !HOOKS_ACTIVE.load(Ordering::Acquire) || player.is_null() {
        return None;
    }
    let reset_generation = RESET_GENERATION.load(Ordering::Acquire);
    if CAMERA_SCOPE_STATE
        .compare_exchange(
            SCOPE_IDLE,
            SCOPE_PREPARING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return None;
    }
    let generation = CAMERA_SCOPE_COUNTER
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let owner_thread = get_current_thread_id();
    CAMERA_SCOPE_GENERATION.store(generation, Ordering::Relaxed);
    CAMERA_SCOPE_THREAD.store(owner_thread, Ordering::Relaxed);

    let prepared = RUNTIME.with_mut(|runtime| {
        let prepared = runtime.prepare_camera_frame(player);
        (
            prepared,
            runtime.heading_handoff_required,
            runtime.view_pitch,
            runtime.retained_follow_offset,
            runtime.retained_motion_offset,
            runtime.retained_spatial_flags,
            (
                runtime.retained_framing.distance_scale,
                CONFIG.load().minimum_distance(),
            ),
        )
    });
    let Some(prepared) = prepared else {
        // RuntimeStore contention is fail-native for this callback, but it
        // does not prove an ownership transition. The current offset remains
        // paired with the still-live logical view until the owner can decide.
        clear_preparing_camera_scope(generation, owner_thread);
        return None;
    };
    let (
        prepared,
        heading_handoff_required,
        retained_pitch,
        retained_follow_offset,
        retained_motion_offset,
        retained_spatial_flags,
        retained_dolly,
    ) = prepared;
    let Some(mut prepared) = prepared else {
        // Feature admission and view ownership are independent. A transient
        // mover, collision, process, or active-3D gap cannot run follow or
        // movement, but the current callback has already proven that no real
        // camera owner took over. Publish the last complete view axes, axial
        // follow input, and post-solve motion so UpdateCamera cannot expose an
        // intervening native pose as a one-frame position or angle snap.
        if heading_handoff_required {
            let _ = release_owned_camera_heading(player);
            invalidate_safe_pitch();
            clear_preparing_camera_scope(generation, owner_thread);
            return None;
        }
        return activate_retained_view_scope(
            player,
            retained_pitch,
            retained_follow_offset,
            retained_motion_offset,
            retained_spatial_flags,
            retained_dolly,
            generation,
            owner_thread,
            reset_generation,
        );
    };
    if let Some(command) = prepared.hip_fire_release {
        // Actor::AimWeapon can reenter Atom's animation detour, so invoke it
        // only after releasing RuntimeStore. Identity and generation checks
        // prevent a queued relaxation from crossing a player, reset, or
        // camera-scope boundary.
        let invoked = pointer_word(player) == command.player
            && RESET_GENERATION.load(Ordering::Acquire) == reset_generation
            && CAMERA_SCOPE_STATE.load(Ordering::Acquire) == SCOPE_PREPARING
            && CAMERA_SCOPE_GENERATION.load(Ordering::Relaxed) == generation
            && CAMERA_SCOPE_THREAD.load(Ordering::Relaxed) == owner_thread
            && unsafe { native::release_hip_fire_pose(player) };
        let _ = RUNTIME.with_mut(|runtime| {
            runtime.complete_hip_fire_release(command, invoked);
        });
    }
    let actor_heading_succeeded = prepared.align_actor_heading.is_none_or(|target| {
        let Some(_facing_scope) = FacingCallScope::enter() else {
            return false;
        };
        if !unsafe { native::invoke_actor_yaw_setter(player, target) } {
            return false;
        }
        unsafe { native::raw_actor_yaw(player) }
            .is_some_and(|actual| wrap_angle(actual - target).abs() <= VIEW_MATCH_EPSILON)
    });
    let actor_pitch_succeeded = prepared.actor_pitch_write.is_none_or(|write| {
        let Some(actual) = (unsafe { native::invoke_actor_pitch_setter(player, write.target) })
        else {
            return false;
        };
        if write.adopt_result {
            prepared.pitch = actual.clamp(-MAX_VIEW_PITCH, MAX_VIEW_PITCH);
            adopt_owned_actor_pitch(player, prepared.pitch)
        } else {
            (actual - write.target).abs() <= VIEW_MATCH_EPSILON
        }
    });
    let view_active = prepared.flags & CAMERA_SCOPE_VIEW_ACTIVE != 0;
    let heading_handoff_succeeded = if view_active {
        unsafe { synchronize_owned_camera_heading(player, prepared.heading) }
    } else {
        release_owned_camera_heading(player)
    };
    let native_writes_succeeded =
        actor_heading_succeeded && actor_pitch_succeeded && heading_handoff_succeeded;
    if !native_writes_succeeded {
        request_reset();
        clear_preparing_camera_scope(generation, owner_thread);
        return None;
    }
    if RESET_GENERATION.load(Ordering::Acquire) != reset_generation
        || CAMERA_SCOPE_STATE.load(Ordering::Acquire) != SCOPE_PREPARING
        || CAMERA_SCOPE_GENERATION.load(Ordering::Relaxed) != generation
        || CAMERA_SCOPE_THREAD.load(Ordering::Relaxed) != owner_thread
    {
        return None;
    }
    CAMERA_SCOPE_PLAYER.store(pointer_word(player), Ordering::Relaxed);
    CAMERA_SCOPE_FLAGS.store(prepared.flags, Ordering::Relaxed);
    CAMERA_SCOPE_HEADING.store(prepared.heading.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_PITCH.store(prepared.pitch.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_FOLLOW_X.store(prepared.follow_offset.x.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_FOLLOW_Y.store(prepared.follow_offset.y.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_FOLLOW_Z.store(prepared.follow_offset.z.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_MOTION_X.store(prepared.motion_offset.x.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_MOTION_Y.store(prepared.motion_offset.y.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_MOTION_Z.store(prepared.motion_offset.z.to_bits(), Ordering::Relaxed);
    let dolly_scale = prepared
        .framing
        .map_or(1.0, |framing| framing.distance_scale);
    CAMERA_SCOPE_DOLLY_SCALE.store(dolly_scale.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_DOLLY_FLOOR.store(prepared.dolly_floor.to_bits(), Ordering::Relaxed);
    let active = CAMERA_SCOPE_STATE
        .compare_exchange(
            SCOPE_PREPARING,
            SCOPE_ACTIVE,
            Ordering::Release,
            Ordering::Relaxed,
        )
        .is_ok();
    let scope = CameraUpdateScope {
        generation,
        player: pointer_word(player),
        thread: owner_thread,
        motion_sample: prepared.motion_sample,
    };
    if !active || RESET_GENERATION.load(Ordering::Acquire) != reset_generation {
        if active {
            leave_camera_update_scope(scope);
        } else {
            clear_preparing_camera_scope(generation, owner_thread);
        }
        return None;
    }
    if view_active {
        publish_safe_pitch(player, owner_thread, prepared.frame_id, prepared.pitch);
    } else {
        invalidate_safe_pitch();
    }
    if let Some(framing) = prepared.framing {
        // Native UpdateCamera reads fOverShoulderPosX after this boundary.
        framing::apply_shoulder(framing.shoulder);
    }
    Some(scope)
}

/// Release exactly the camera scope represented by `scope`.
pub(crate) fn leave_camera_update_scope(scope: CameraUpdateScope) {
    if CAMERA_SCOPE_STATE.load(Ordering::Acquire) == SCOPE_ACTIVE
        && CAMERA_SCOPE_GENERATION.load(Ordering::Relaxed) == scope.generation
        && CAMERA_SCOPE_PLAYER.load(Ordering::Relaxed) == scope.player
        && CAMERA_SCOPE_THREAD.load(Ordering::Relaxed) == scope.thread
    {
        clear_camera_scope();
    }
}

// Eight parameters mirror the immutable scope identity the native callbacks
// publish; splitting them into structs would obscure the per-field atomic
// publication this module documents.
#[allow(clippy::too_many_arguments)]
fn activate_retained_view_scope(
    player: *mut c_void,
    pitch: f32,
    follow_offset: Vec3,
    motion_offset: Vec3,
    spatial_flags: u32,
    dolly: (f32, f32),
    generation: u32,
    owner_thread: u32,
    reset_generation: u32,
) -> Option<CameraUpdateScope> {
    let Some(heading) = retained_explore_heading(player) else {
        clear_preparing_camera_scope(generation, owner_thread);
        return None;
    };
    if !pitch.is_finite()
        || !follow_offset.is_finite()
        || !motion_offset.is_finite()
        || !unsafe { synchronize_owned_camera_heading(player, heading) }
        || RESET_GENERATION.load(Ordering::Acquire) != reset_generation
        || CAMERA_SCOPE_STATE.load(Ordering::Acquire) != SCOPE_PREPARING
        || CAMERA_SCOPE_GENERATION.load(Ordering::Relaxed) != generation
        || CAMERA_SCOPE_THREAD.load(Ordering::Relaxed) != owner_thread
    {
        invalidate_heading_hold();
        clear_preparing_camera_scope(generation, owner_thread);
        return None;
    }

    CAMERA_SCOPE_PLAYER.store(pointer_word(player), Ordering::Relaxed);
    CAMERA_SCOPE_FLAGS.store(
        CAMERA_SCOPE_RETAINED_VIEW
            | spatial_flags
                & (CAMERA_SCOPE_FOLLOW_ACTIVE
                    | CAMERA_SCOPE_MOTION_ACTIVE
                    | CAMERA_SCOPE_FRAMING_ACTIVE),
        Ordering::Relaxed,
    );
    CAMERA_SCOPE_DOLLY_SCALE.store(dolly.0.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_DOLLY_FLOOR.store(dolly.1.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_HEADING.store(heading.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_PITCH.store(
        pitch.clamp(-MAX_VIEW_PITCH, MAX_VIEW_PITCH).to_bits(),
        Ordering::Relaxed,
    );
    CAMERA_SCOPE_FOLLOW_X.store(follow_offset.x.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_FOLLOW_Y.store(follow_offset.y.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_FOLLOW_Z.store(follow_offset.z.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_MOTION_X.store(motion_offset.x.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_MOTION_Y.store(motion_offset.y.to_bits(), Ordering::Relaxed);
    CAMERA_SCOPE_MOTION_Z.store(motion_offset.z.to_bits(), Ordering::Relaxed);
    let active = CAMERA_SCOPE_STATE
        .compare_exchange(
            SCOPE_PREPARING,
            SCOPE_ACTIVE,
            Ordering::Release,
            Ordering::Relaxed,
        )
        .is_ok();
    let scope = CameraUpdateScope {
        generation,
        player: pointer_word(player),
        thread: owner_thread,
        motion_sample: None,
    };
    if !active || RESET_GENERATION.load(Ordering::Acquire) != reset_generation {
        if active {
            leave_camera_update_scope(scope);
        } else {
            clear_preparing_camera_scope(generation, owner_thread);
        }
        return None;
    }
    diagnostics::mark_heading_hold();
    Some(scope)
}

/// Return the scoped logical heading for this player and owner thread.
pub(crate) fn scoped_camera_heading(player: *mut c_void) -> Option<f32> {
    if !camera_scope_matches(player)
        || CAMERA_SCOPE_FLAGS.load(Ordering::Relaxed)
            & (CAMERA_SCOPE_VIEW_ACTIVE | CAMERA_SCOPE_RETAINED_VIEW)
            == 0
    {
        return None;
    }
    let heading = f32::from_bits(CAMERA_SCOPE_HEADING.load(Ordering::Relaxed));
    heading.is_finite().then_some(heading)
}

/// Return the scoped logical pitch for this player and owner thread.
pub(crate) fn scoped_camera_pitch(player: *mut c_void) -> Option<f32> {
    if !camera_scope_matches(player)
        || CAMERA_SCOPE_FLAGS.load(Ordering::Relaxed)
            & (CAMERA_SCOPE_VIEW_ACTIVE | CAMERA_SCOPE_RETAINED_VIEW)
            == 0
    {
        return None;
    }
    let pitch = f32::from_bits(CAMERA_SCOPE_PITCH.load(Ordering::Relaxed));
    pitch.is_finite().then_some(pitch)
}

/// Return the last logical pitch only for an internal same-frame scope miss.
///
/// A completed native-owner observation invalidates this snapshot. The strict
/// identity checks prevent an old camera epoch from overriding POV, menu,
/// loading, player, or thread transitions.
pub(crate) fn fallback_camera_pitch(player: *mut c_void) -> Option<f32> {
    if !SAFE_PITCH_VALID.load(Ordering::Acquire)
        || !fallback_pitch_identity_matches(
            CameraSnapshotIdentity {
                player: SAFE_PITCH_PLAYER.load(Ordering::Relaxed),
                thread: SAFE_PITCH_THREAD.load(Ordering::Relaxed),
                frame: SAFE_PITCH_FRAME.load(Ordering::Relaxed),
                generation: SAFE_PITCH_RESET_GENERATION.load(Ordering::Relaxed),
            },
            CameraSnapshotIdentity {
                player: pointer_word(player),
                thread: get_current_thread_id(),
                frame: input_frame_id(),
                generation: RESET_GENERATION.load(Ordering::Acquire),
            },
        )
        || !CONFIG.load().movement_enabled()
    {
        return None;
    }
    let pitch = f32::from_bits(SAFE_PITCH_VALUE.load(Ordering::Relaxed));
    if pitch.is_finite() {
        diagnostics::mark_pitch_hold();
        Some(pitch)
    } else {
        None
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CameraSnapshotIdentity {
    player: u32,
    thread: u32,
    frame: u32,
    generation: u32,
}

fn fallback_pitch_identity_matches(
    published: CameraSnapshotIdentity,
    current: CameraSnapshotIdentity,
) -> bool {
    current.player != 0 && published == current
}

/// Return the scoped axial-follow displacement for the active camera update.
pub(crate) fn scoped_follow_offset(player: *mut c_void) -> Option<Vec3> {
    if !camera_scope_matches(player)
        || CAMERA_SCOPE_FLAGS.load(Ordering::Relaxed) & CAMERA_SCOPE_FOLLOW_ACTIVE == 0
    {
        return None;
    }
    let follow = Vec3::new(
        f32::from_bits(CAMERA_SCOPE_FOLLOW_X.load(Ordering::Relaxed)),
        f32::from_bits(CAMERA_SCOPE_FOLLOW_Y.load(Ordering::Relaxed)),
        f32::from_bits(CAMERA_SCOPE_FOLLOW_Z.load(Ordering::Relaxed)),
    );
    follow.is_finite().then_some(follow)
}

/// Aim-dolly request for the active update's native follow call.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct ScopedFraming {
    /// Requested chase-distance multiplier in `[0.4, 1]`.
    pub(crate) distance_scale: f32,
    /// Configured minimum chase distance; the dolly never requests less.
    pub(crate) floor: f32,
}

/// Return the scoped framing request, or `None` when framing does not own
/// this update's follow call.
pub(crate) fn scoped_framing(player: *mut c_void) -> Option<ScopedFraming> {
    if !camera_scope_matches(player)
        || CAMERA_SCOPE_FLAGS.load(Ordering::Relaxed) & CAMERA_SCOPE_FRAMING_ACTIVE == 0
    {
        return None;
    }
    let framing = ScopedFraming {
        distance_scale: f32::from_bits(CAMERA_SCOPE_DOLLY_SCALE.load(Ordering::Relaxed)),
        floor: f32::from_bits(CAMERA_SCOPE_DOLLY_FLOOR.load(Ordering::Relaxed)),
    };
    (framing.distance_scale.is_finite() && framing.floor.is_finite()).then_some(framing)
}

/// Return the scoped post-solve motion displacement for the active update.
pub(crate) fn scoped_motion_offset(player: *mut c_void) -> Option<Vec3> {
    if !MOTION_POSITION_ACTIVE.load(Ordering::Acquire)
        || !camera_scope_matches(player)
        || CAMERA_SCOPE_FLAGS.load(Ordering::Relaxed) & CAMERA_SCOPE_MOTION_ACTIVE == 0
    {
        return None;
    }
    let motion = Vec3::new(
        f32::from_bits(CAMERA_SCOPE_MOTION_X.load(Ordering::Relaxed)),
        f32::from_bits(CAMERA_SCOPE_MOTION_Y.load(Ordering::Relaxed)),
        f32::from_bits(CAMERA_SCOPE_MOTION_Z.load(Ordering::Relaxed)),
    );
    motion.is_finite().then_some(motion)
}

/// Identity token for one native player-mover update invocation.
#[derive(Clone, Copy)]
pub(crate) struct MovementScope {
    generation: u32,
    mover: u32,
    thread: u32,
}

/// Admit one native player-mover call and return its exact identity token.
pub(crate) fn enter_movement_scope(mover: *mut c_void) -> Option<MovementScope> {
    if !HOOKS_ACTIVE.load(Ordering::Acquire)
        || !MOVEMENT_ACTIVE.load(Ordering::Acquire)
        || mover.is_null()
    {
        return None;
    }
    let reset_generation = RESET_GENERATION.load(Ordering::Acquire);
    if MOVEMENT_SCOPE_STATE
        .compare_exchange(
            SCOPE_IDLE,
            SCOPE_PREPARING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return None;
    }
    let generation = MOVEMENT_SCOPE_COUNTER
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let owner_thread = get_current_thread_id();
    let mover_word = pointer_word(mover);
    MOVEMENT_SCOPE_GENERATION.store(generation, Ordering::Relaxed);
    MOVEMENT_SCOPE_MOVER.store(mover_word, Ordering::Relaxed);
    MOVEMENT_SCOPE_THREAD.store(owner_thread, Ordering::Relaxed);

    let player = native::player();
    let admitted = RUNTIME
        .with_mut(|runtime| {
            let Some((frame, config)) = runtime.refresh(player) else {
                return false;
            };
            runtime.ownership.state().is_owned()
                && frame.hard_valid
                && config.movement_enabled()
                && frame.mover == mover
        })
        .unwrap_or(false);
    if !admitted {
        clear_preparing_movement_scope(generation, owner_thread);
        return None;
    }
    let active = MOVEMENT_SCOPE_STATE.load(Ordering::Acquire) == SCOPE_PREPARING
        && MOVEMENT_SCOPE_GENERATION.load(Ordering::Relaxed) == generation
        && MOVEMENT_SCOPE_THREAD.load(Ordering::Relaxed) == owner_thread
        && MOVEMENT_SCOPE_STATE
            .compare_exchange(
                SCOPE_PREPARING,
                SCOPE_ACTIVE,
                Ordering::Release,
                Ordering::Relaxed,
            )
            .is_ok();
    let scope = MovementScope {
        generation,
        mover: mover_word,
        thread: owner_thread,
    };
    if !active || RESET_GENERATION.load(Ordering::Acquire) != reset_generation {
        if active {
            clear_movement_scope();
        } else {
            clear_preparing_movement_scope(generation, owner_thread);
        }
        return None;
    }
    Some(scope)
}

/// Release exactly the movement scope represented by `scope`.
pub(crate) fn leave_movement_scope(scope: MovementScope) {
    if MOVEMENT_SCOPE_STATE.load(Ordering::Acquire) == SCOPE_ACTIVE
        && MOVEMENT_SCOPE_GENERATION.load(Ordering::Relaxed) == scope.generation
        && MOVEMENT_SCOPE_MOVER.load(Ordering::Relaxed) == scope.mover
        && MOVEMENT_SCOPE_THREAD.load(Ordering::Relaxed) == scope.thread
    {
        clear_movement_scope();
    }
}

/// Build one complete camera-relative player movement transaction.
///
/// The virtual wrapper receives PlayerMover's finalized vector and complete
/// flags together, before it consumes either. Facing and compensation are
/// therefore derived from the same owned world heading and post-turn yaw,
/// while the complete engine-authored flags pass through unchanged.
pub(crate) fn movement_override(
    actor: *mut c_void,
    native_movement: Vec3,
    flags: u32,
    dt: f32,
) -> Option<MovementOutput> {
    if actor.is_null()
        || !native_movement.is_finite()
        || !dt.is_finite()
        || dt < 0.0
        || !movement_scope_matches()
    {
        return None;
    }
    let prepared = RUNTIME.with_mut(|runtime| {
        let (frame, config) = runtime.refresh(actor)?;
        if !runtime.ownership.state().is_owned()
            || !frame.hard_valid
            || !config.movement_enabled()
            || frame.player != actor
            || pointer_word(frame.mover) != MOVEMENT_SCOPE_MOVER.load(Ordering::Relaxed)
        {
            return None;
        }
        let (policy, recovery_weight) = if runtime.ownership.state() == OwnershipState::Combat {
            runtime.recenter_intent = None;
            (FacingPolicy::Combat, 0.0)
        } else {
            (
                FacingPolicy::Explore,
                runtime.combat_presentation.recovery_weight(),
            )
        };
        let live_intent = MovementIntent::new(native_movement, flags, runtime.view_yaw, policy);
        let live_movement_heading = live_intent.movement_heading();
        let movement_input_heading =
            live_movement_heading.map(|_| wrap_angle(native_movement.x.atan2(native_movement.y)));
        let input_changed = match (runtime.movement_input_heading, movement_input_heading) {
            (Some(previous), Some(current)) => {
                wrap_angle(current - previous).abs() > RECENTER_INPUT_CHANGE_RADIANS
            }
            (None, None) => false,
            _ => true,
        };
        if input_changed {
            runtime.manual_idle_seconds = 0.0;
            runtime.recenter_speed = 0.0;
            runtime.recenter_intent = None;
        }
        runtime.movement_input_heading = movement_input_heading;
        let movement_heading = match (policy, runtime.recenter_intent, movement_input_heading) {
            (FacingPolicy::Explore, Some(recenter), Some(local)) => {
                recenter.heading_for(local).or(live_movement_heading)
            }
            _ => live_movement_heading,
        };
        let intent = movement_heading.map_or(live_intent, |heading| {
            MovementIntent::with_world_heading(
                native_movement,
                flags,
                runtime.view_yaw,
                policy,
                heading,
            )
        });
        if let Some(heading) = movement_heading {
            runtime.last_movement_heading = heading;
            runtime.last_movement_magnitude = native_movement.horizontal_length();
        } else {
            runtime.last_movement_magnitude = 0.0;
            runtime.recenter_intent = None;
        }
        let facing_target = if recovery_weight > 0.0 {
            movement_heading.map(|heading| {
                wrap_angle(heading + wrap_angle(runtime.view_yaw - heading) * recovery_weight)
            })
        } else {
            intent.facing_target()
        };
        let mut next_turn_speed = runtime.actor_turn_speed;
        let facing = facing_target.map(|target| {
            step_heading(
                frame.actor_yaw,
                target,
                &mut next_turn_speed,
                config.turn_speed_radians(),
                config.turn_speed_radians() * 6.0,
                dt.clamp(0.0, MAX_DT),
            )
        });
        Some(PreparedMovement {
            intent,
            facing,
            logical_heading: runtime.view_yaw,
            next_turn_speed,
            player: runtime.player,
            epoch: runtime.ownership.epoch(),
        })
    })??;
    let actual_actor_yaw =
        apply_movement_heading(actor, prepared.facing, prepared.logical_heading)?;
    let output = prepared.intent.resolve(actual_actor_yaw);
    let _ = RUNTIME.with_mut(|runtime| {
        if runtime.ownership.state().is_owned()
            && runtime.ownership.epoch() == prepared.epoch
            && runtime.player == prepared.player
        {
            runtime.actor_turn_speed = prepared.next_turn_speed;
        }
    });
    Some(output)
}

fn apply_movement_heading(
    actor: *mut c_void,
    facing: Option<f32>,
    logical_heading: f32,
) -> Option<f32> {
    let old_actor_yaw = unsafe { native::raw_actor_yaw(actor) }?;
    let old_camera_offset = unsafe { native::raw_camera_heading_offset(actor) }?;
    let _facing_scope = if facing.is_some() {
        Some(FacingCallScope::enter()?)
    } else {
        None
    };
    if facing.is_some_and(|target| unsafe { !native::invoke_actor_yaw_setter(actor, target) }) {
        return None;
    }
    let actual_actor_yaw = unsafe { native::raw_actor_yaw(actor) };
    if let Some(actual_actor_yaw) = actual_actor_yaw
        && unsafe { synchronize_owned_camera_heading(actor, logical_heading) }
    {
        return Some(actual_actor_yaw);
    }

    // Actor yaw and camera offset form one visible-heading transaction. A
    // partial failure restores both values; only a failed rollback escalates
    // to a lifecycle reset.
    let actor_restored = if facing.is_some() {
        if !unsafe { native::invoke_actor_yaw_setter(actor, old_actor_yaw) } {
            false
        } else {
            unsafe { native::raw_actor_yaw(actor) }.is_some_and(|actual| {
                wrap_angle(actual - old_actor_yaw).abs() <= VIEW_MATCH_EPSILON
            })
        }
    } else {
        true
    };
    let offset_restored = unsafe { native::write_camera_heading_offset(actor, old_camera_offset) };
    if actor_restored && offset_restored {
        record_owned_camera_heading_offset(actor, old_camera_offset);
    } else {
        request_reset();
    }
    None
}

#[derive(Clone, Copy)]
struct PreparedMovement {
    intent: MovementIntent,
    facing: Option<f32>,
    logical_heading: f32,
    next_turn_speed: f32,
    player: u32,
    epoch: u32,
}

pub(super) struct FacingCallScope;

impl FacingCallScope {
    pub(super) fn enter() -> Option<Self> {
        FACING_CALL_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for FacingCallScope {
    fn drop(&mut self) {
        FACING_CALL_ACTIVE.store(false, Ordering::Release);
    }
}

/// Build a stateless camera-relative request during a retained yaw gap.
///
/// Actor facing and temporal animation history remain untouched. The next
/// admitted stateful sample resumes their normal bounded convergence.
pub(crate) fn fallback_movement_override(
    actor: *mut c_void,
    native_movement: Vec3,
    flags: u32,
) -> Option<MovementOutput> {
    if !native_movement.is_finite() || !movement_scope_matches() || !heading_hold_matches(actor) {
        return None;
    }
    let view_yaw = f32::from_bits(HEADING_HOLD_YAW.load(Ordering::Relaxed));
    let actor_yaw = unsafe { native::raw_actor_yaw(actor)? };
    let policy = if HEADING_HOLD_COMBAT.load(Ordering::Relaxed) {
        FacingPolicy::Combat
    } else {
        FacingPolicy::Explore
    };
    if !view_yaw.is_finite() {
        return None;
    }
    let recenter_heading = if policy == FacingPolicy::Explore {
        // A feature-only observation gap may retain an existing recenter
        // transaction, but it cannot mutate or reseed one. If the runtime
        // lease is unavailable, chain native unchanged instead of rebuilding
        // movement from a camera basis that may currently be turning.
        let snapshot = RUNTIME.with_mut(|runtime| {
            if runtime.player != pointer_word(actor) {
                return Err(());
            }
            let local_heading = (native_movement.horizontal_length() > f32::EPSILON)
                .then(|| wrap_angle(native_movement.x.atan2(native_movement.y)));
            Ok(runtime
                .recenter_intent
                .zip(local_heading)
                .and_then(|(recenter, local)| recenter.heading_for(local)))
        })?;
        snapshot.ok()?
    } else {
        None
    };
    diagnostics::mark_heading_hold();
    let intent = recenter_heading.map_or_else(
        || MovementIntent::new(native_movement, flags, view_yaw, policy),
        |heading| {
            MovementIntent::with_world_heading(native_movement, flags, view_yaw, policy, heading)
        },
    );
    Some(intent.resolve(actor_yaw))
}

fn camera_scope_matches(player: *mut c_void) -> bool {
    CAMERA_SCOPE_STATE.load(Ordering::Acquire) == SCOPE_ACTIVE
        && CAMERA_SCOPE_PLAYER.load(Ordering::Relaxed) == pointer_word(player)
        && CAMERA_SCOPE_THREAD.load(Ordering::Relaxed) == get_current_thread_id()
}

pub(super) fn clear_camera_scope() {
    let state = CAMERA_SCOPE_STATE.load(Ordering::Acquire);
    if state != SCOPE_ACTIVE {
        // Only the preparation owner may recycle PREPARING. A concurrent reset
        // revokes it through RESET_GENERATION, and the owner performs cleanup
        // before returning. Recycling here could let stale payload overwrite
        // a newer reentrant scope.
        return;
    }
    if CAMERA_SCOPE_STATE
        .compare_exchange(
            SCOPE_ACTIVE,
            SCOPE_PREPARING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    // SCOPE_PREPARING blocks a new publisher while old payload is cleared.
    // The final release store is the only transition that makes the slot
    // available for another complete scope.
    CAMERA_SCOPE_PLAYER.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_THREAD.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_FLAGS.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_HEADING.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_PITCH.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_FOLLOW_X.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_FOLLOW_Y.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_FOLLOW_Z.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_MOTION_X.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_MOTION_Y.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_MOTION_Z.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_DOLLY_SCALE.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_DOLLY_FLOOR.store(0, Ordering::Relaxed);
    CAMERA_SCOPE_STATE.store(SCOPE_IDLE, Ordering::Release);
}

fn clear_preparing_camera_scope(generation: u32, thread: u32) {
    if CAMERA_SCOPE_STATE.load(Ordering::Acquire) == SCOPE_PREPARING
        && CAMERA_SCOPE_GENERATION.load(Ordering::Relaxed) == generation
        && CAMERA_SCOPE_THREAD.load(Ordering::Relaxed) == thread
    {
        CAMERA_SCOPE_PLAYER.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_THREAD.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_FLAGS.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_HEADING.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_PITCH.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_FOLLOW_X.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_FOLLOW_Y.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_FOLLOW_Z.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_MOTION_X.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_MOTION_Y.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_MOTION_Z.store(0, Ordering::Relaxed);
        CAMERA_SCOPE_STATE.store(SCOPE_IDLE, Ordering::Release);
    }
}

fn movement_scope_matches() -> bool {
    MOVEMENT_SCOPE_STATE.load(Ordering::Acquire) == SCOPE_ACTIVE
        && MOVEMENT_SCOPE_THREAD.load(Ordering::Relaxed) == get_current_thread_id()
}

pub(super) fn clear_movement_scope() {
    let state = MOVEMENT_SCOPE_STATE.load(Ordering::Acquire);
    if state != SCOPE_ACTIVE {
        // See clear_camera_scope: RESET_GENERATION revokes preparation without
        // allowing a second publisher to reuse the slot prematurely.
        return;
    }
    if MOVEMENT_SCOPE_STATE
        .compare_exchange(
            SCOPE_ACTIVE,
            SCOPE_PREPARING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    MOVEMENT_SCOPE_MOVER.store(0, Ordering::Relaxed);
    MOVEMENT_SCOPE_THREAD.store(0, Ordering::Relaxed);
    MOVEMENT_SCOPE_STATE.store(SCOPE_IDLE, Ordering::Release);
}

fn clear_preparing_movement_scope(generation: u32, thread: u32) {
    if MOVEMENT_SCOPE_STATE.load(Ordering::Acquire) == SCOPE_PREPARING
        && MOVEMENT_SCOPE_GENERATION.load(Ordering::Relaxed) == generation
        && MOVEMENT_SCOPE_THREAD.load(Ordering::Relaxed) == thread
    {
        MOVEMENT_SCOPE_MOVER.store(0, Ordering::Relaxed);
        MOVEMENT_SCOPE_THREAD.store(0, Ordering::Relaxed);
        MOVEMENT_SCOPE_STATE.store(SCOPE_IDLE, Ordering::Release);
    }
}

fn publish_safe_pitch(player: *mut c_void, thread: u32, frame_id: u32, pitch: f32) {
    if !pitch.is_finite() {
        invalidate_safe_pitch();
        return;
    }
    SAFE_PITCH_VALID.store(false, Ordering::Release);
    SAFE_PITCH_PLAYER.store(pointer_word(player), Ordering::Relaxed);
    SAFE_PITCH_THREAD.store(thread, Ordering::Relaxed);
    SAFE_PITCH_FRAME.store(frame_id, Ordering::Relaxed);
    SAFE_PITCH_RESET_GENERATION.store(RESET_GENERATION.load(Ordering::Acquire), Ordering::Relaxed);
    SAFE_PITCH_VALUE.store(pitch.to_bits(), Ordering::Relaxed);
    SAFE_PITCH_VALID.store(true, Ordering::Release);
}

pub(super) fn invalidate_safe_pitch() {
    SAFE_PITCH_VALID.store(false, Ordering::Release);
    SAFE_PITCH_PLAYER.store(0, Ordering::Relaxed);
    SAFE_PITCH_THREAD.store(0, Ordering::Relaxed);
    SAFE_PITCH_FRAME.store(0, Ordering::Relaxed);
    SAFE_PITCH_RESET_GENERATION.store(0, Ordering::Relaxed);
    SAFE_PITCH_VALUE.store(0, Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::{CameraSnapshotIdentity, fallback_pitch_identity_matches};

    #[test]
    fn pitch_fallback_is_limited_to_the_exact_player_thread_frame_and_epoch() {
        let identity = CameraSnapshotIdentity {
            player: 0x10_0000,
            thread: 7,
            frame: 42,
            generation: 3,
        };
        assert!(fallback_pitch_identity_matches(identity, identity));
        for (field, changed) in [
            CameraSnapshotIdentity {
                player: identity.player + 1,
                ..identity
            },
            CameraSnapshotIdentity {
                thread: identity.thread + 1,
                ..identity
            },
            CameraSnapshotIdentity {
                frame: identity.frame + 1,
                ..identity
            },
            CameraSnapshotIdentity {
                generation: identity.generation + 1,
                ..identity
            },
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                !fallback_pitch_identity_matches(identity, changed),
                "identity field {field} admitted a stale pitch"
            );
        }
        let null_player = CameraSnapshotIdentity {
            player: 0,
            ..identity
        };
        assert!(!fallback_pitch_identity_matches(null_player, null_player));
    }
}
