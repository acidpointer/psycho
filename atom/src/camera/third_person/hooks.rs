//! Deferred, ownership-aware third-person native hooks.
//!
//! The supported runtime defines the calling contracts. Direct-call hooks
//! validate the live instruction and executable target, then capture that target
//! as a typed predecessor so compatible earlier owners remain in the chain.
//! Follow, final-position motion, and movement/facing are independent
//! rollback-capable transactions. An unchainable owner at one seam therefore
//! disables only that capability, never the others. Object selection through
//! the native reticle cast is independently useful and safe to admit. Optional
//! projectile convergence
//! joins it only when the spawn call still targets vanilla, because an
//! uncoordinated launch transformation cannot compose safely. The hip-fire
//! pose adapter is a separate chained animation-entry capability and changes
//! only paired group IDs for the admitted live player.
//!
//! Detour predecessor fallbacks to vanilla addresses are unreachable by
//! construction (containers initialize before enabling) and are never an
//! admission path around failed hook preparation. Vanilla helper bodies and
//! surrounding caller instructions are not runtime admission invariants.

use core::ffi::c_void;
use std::sync::LazyLock;

use libpsycho::os::windows::hook::{
    callsite::{Rel32CallHookContainer, Rel32CallHookError},
    inline::{errors::InlineHookError, inlinehook::InlineHookContainer},
    pointer::{PointerSlotHookContainer, PointerSlotHookError},
    transaction::ModificationTransaction,
};
use thiserror::Error;

use super::{AimAngles, Vec3};
use crate::integrity;

const PLAYER_HEADING_SLOT: usize = 0x0108_ACF8;
const CAMERA_PITCH_CALLSITE: usize = 0x0094_AE94;
const ZOOM_CALLSITE: usize = 0x0094_59BB;
const FOLLOW_CALLSITE: usize = 0x0094_B7D2;
const MOTION_POSITION_CALLSITE: usize = 0x0094_BB6A;
const MOVEMENT_SCOPE_ENTRY: usize = 0x009E_9E50;
const PLAYER_MOVEMENT_SLOT: usize = 0x0108_AC8C;
const RETICLE_CALLSITE: usize = 0x0070_C130;
const SPAWN_CALLSITE: usize = 0x0052_45BD;
const MORPH_GROUP_ENTRY: usize = 0x0049_48C0;

const NATIVE_PLAYER_HEADING: usize = 0x0095_3F20;
const NATIVE_PLAYER_PITCH: usize = 0x0093_1D70;
const NATIVE_MOUSE_GETTER: usize = 0x00A2_39E0;
const NATIVE_FOLLOW: usize = 0x0094_A0C0;
const NATIVE_POSITION_SETTER: usize = 0x0044_0460;
const NATIVE_PLAYER_MOVEMENT: usize = 0x008A_62B0;
const NATIVE_RETICLE: usize = 0x0063_1D60;
const NATIVE_SPAWN: usize = 0x009B_CA60;

type PlayerHeadingFn = unsafe extern "thiscall" fn(*mut c_void, u8) -> f32;
type PlayerPitchFn = unsafe extern "thiscall" fn(*mut c_void) -> f32;
type MouseGetterFn = unsafe extern "thiscall" fn(*mut c_void, u32) -> i32;
type FollowFn = unsafe extern "thiscall" fn(*mut c_void, *mut Vec3, *const Vec3, u8);
type CameraPositionFn = unsafe extern "thiscall" fn(*mut c_void, *const Vec3);
type PlayerMoverUpdateFn = unsafe extern "thiscall" fn(*mut c_void, f32);
type PlayerMovementFn =
    unsafe extern "thiscall" fn(*mut c_void, f32, *mut Vec3, u32) -> *mut c_void;
type ViewCasterFn = unsafe extern "thiscall" fn(
    *mut c_void,
    *mut Vec3,
    *mut Vec3,
    f32,
    *mut f32,
    *mut u8,
) -> *mut c_void;
type SpawnFn = unsafe extern "C" fn(
    *mut c_void,
    *mut c_void,
    *mut c_void,
    *mut c_void,
    Vec3,
    f32,
    f32,
    *mut c_void,
    *mut c_void,
    u32,
    u32,
    f32,
    f32,
    *mut c_void,
) -> *mut c_void;
type MorphGroupFn = unsafe extern "thiscall" fn(*mut c_void, u16, i32) -> *mut c_void;

static CAMERA_HEADING_HOOK: PointerSlotHookContainer<PlayerHeadingFn> =
    PointerSlotHookContainer::new();
static CAMERA_PITCH_HOOK: Rel32CallHookContainer<PlayerPitchFn> = Rel32CallHookContainer::new();
static ZOOM_HOOK: Rel32CallHookContainer<MouseGetterFn> = Rel32CallHookContainer::new();
static FOLLOW_HOOK: Rel32CallHookContainer<FollowFn> = Rel32CallHookContainer::new();
static MOTION_POSITION_HOOK: Rel32CallHookContainer<CameraPositionFn> =
    Rel32CallHookContainer::new();
static MOVEMENT_SCOPE_HOOK: LazyLock<InlineHookContainer<PlayerMoverUpdateFn>> =
    LazyLock::new(InlineHookContainer::new);
static PLAYER_MOVEMENT_HOOK: PointerSlotHookContainer<PlayerMovementFn> =
    PointerSlotHookContainer::new();
static RETICLE_HOOK: Rel32CallHookContainer<ViewCasterFn> = Rel32CallHookContainer::new();
static SPAWN_HOOK: Rel32CallHookContainer<SpawnFn> = Rel32CallHookContainer::new();
static HIP_FIRE_POSE_HOOK: LazyLock<InlineHookContainer<MorphGroupFn>> =
    LazyLock::new(InlineHookContainer::new);

/// Failure to validate or install the required third-person hook group.
#[derive(Debug, Error)]
pub(crate) enum HookInstallError {
    /// A required direct call could not be captured or enabled.
    #[error(transparent)]
    Callsite(#[from] Rel32CallHookError),
    /// The PlayerCharacter adjusted-heading vtable slot could not be chained.
    #[error(transparent)]
    Pointer(#[from] PointerSlotHookError),
    /// A required native function entry could not be chained.
    #[error(transparent)]
    Inline(#[from] InlineHookError),
}

/// Captured live targets for the inseparable movement/facing capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct MovementPredecessors {
    pub(super) camera_heading: usize,
    pub(super) camera_pitch: usize,
    pub(super) movement_scope: usize,
    pub(super) player_movement: usize,
}

/// Captured live targets and independent reticle/convergence admission result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct AimPredecessors {
    pub(super) reticle: usize,
    pub(super) spawn: usize,
    pub(super) reticle_admitted: bool,
    pub(super) aim_admitted: bool,
}

/// Install linear wheel-distance conversion at the normal camera read only.
pub(super) fn install_zoom() -> Result<usize, HookInstallError> {
    unsafe {
        ZOOM_HOOK.init(
            "Atom third-person fine zoom",
            ZOOM_CALLSITE as *mut c_void,
            zoom_detour,
        )?;
    }
    let predecessor = ZOOM_HOOK.predecessor_address()?;
    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&ZOOM_HOOK)?;
    transaction.commit();
    Ok(predecessor)
}

/// Install the native-collision follow capability independently.
pub(super) fn install_follow() -> Result<usize, HookInstallError> {
    unsafe {
        FOLLOW_HOOK.init(
            "Atom third-person collision input",
            FOLLOW_CALLSITE as *mut c_void,
            follow_detour,
        )?;
    }
    let predecessor = FOLLOW_HOOK.predecessor_address()?;
    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&FOLLOW_HOOK)?;
    transaction.commit();
    Ok(predecessor)
}

/// Install post-solve positional motion independently from axial follow.
pub(super) fn install_motion_position() -> Result<usize, HookInstallError> {
    unsafe {
        MOTION_POSITION_HOOK.init(
            "Atom third-person presentation position",
            MOTION_POSITION_CALLSITE as *mut c_void,
            motion_position_detour,
        )?;
    }
    let predecessor = MOTION_POSITION_HOOK.predecessor_address()?;
    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&MOTION_POSITION_HOOK)?;
    transaction.commit();
    Ok(predecessor)
}

/// Install logical view axes, mover scope, and request as one capability.
pub(super) fn install_movement() -> Result<MovementPredecessors, HookInstallError> {
    unsafe {
        CAMERA_HEADING_HOOK.init(
            "Atom third-person adjusted heading",
            PLAYER_HEADING_SLOT as *mut *mut c_void,
            camera_heading_detour,
        )?;
        CAMERA_PITCH_HOOK.init(
            "Atom third-person camera pitch",
            CAMERA_PITCH_CALLSITE as *mut c_void,
            camera_pitch_detour,
        )?;
        MOVEMENT_SCOPE_HOOK.init(
            "Atom player movement scope",
            MOVEMENT_SCOPE_ENTRY as *mut c_void,
            movement_scope_detour,
        )?;
        PLAYER_MOVEMENT_HOOK.init(
            "Atom complete player movement",
            PLAYER_MOVEMENT_SLOT as *mut *mut c_void,
            player_movement_detour,
        )?;
    }

    let predecessors = MovementPredecessors {
        camera_heading: CAMERA_HEADING_HOOK.predecessor_address()?,
        camera_pitch: CAMERA_PITCH_HOOK.predecessor_address()?,
        movement_scope: MOVEMENT_SCOPE_HOOK.original()? as *const () as usize,
        player_movement: PLAYER_MOVEMENT_HOOK.predecessor_address()?,
    };
    let mut transaction = ModificationTransaction::new();
    transaction.enable_pointer(&CAMERA_HEADING_HOOK)?;
    transaction.enable_callsite(&CAMERA_PITCH_HOOK)?;
    transaction.enable_inline(&MOVEMENT_SCOPE_HOOK)?;
    transaction.enable_pointer(&PLAYER_MOVEMENT_HOOK)?;
    transaction.commit();
    integrity::register_inline("Atom player movement scope", &MOVEMENT_SCOPE_HOOK);
    Ok(predecessors)
}

/// Admit camera-correct object selection, then optional projectile convergence.
pub(super) fn install_aim() -> Result<AimPredecessors, HookInstallError> {
    let combat_ray_admitted = match super::ray::validate_combat_ray_contract() {
        Ok(()) => true,
        Err(error) => {
            log::warn!(
                "[AIM] Muzzle convergence is unavailable: {error:#}. Camera-correct interaction remains available"
            );
            false
        }
    };
    unsafe {
        RETICLE_HOOK.init(
            "Atom third-person reticle ray",
            RETICLE_CALLSITE as *mut c_void,
            reticle_detour,
        )?;
        SPAWN_HOOK.init(
            "Atom third-person muzzle convergence",
            SPAWN_CALLSITE as *mut c_void,
            spawn_detour,
        )?;
    }
    let predecessors = AimPredecessors {
        reticle: RETICLE_HOOK.predecessor_address()?,
        spawn: SPAWN_HOOK.predecessor_address()?,
        reticle_admitted: false,
        aim_admitted: false,
    };
    let (reticle_admitted, native_spawn_admitted) = super::reticle_and_convergence_admission(
        predecessors.reticle == NATIVE_RETICLE,
        predecessors.spawn == NATIVE_SPAWN,
    );
    let aim_admitted = native_spawn_admitted && combat_ray_admitted;
    if !reticle_admitted {
        return Ok(predecessors);
    }

    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&RETICLE_HOOK)?;
    if aim_admitted {
        transaction.enable_callsite(&SPAWN_HOOK)?;
    }
    transaction.commit();
    Ok(AimPredecessors {
        reticle_admitted,
        aim_admitted,
        ..predecessors
    })
}

/// Install the ranged hip-fire animation-group adapter independently.
///
/// FNV's morph entry remains the transition owner. The detour changes only a
/// paired group ID and calls the captured predecessor once, leaving kNVSE's
/// internal sequence lookup and transition hooks in their established chain.
pub(super) fn install_hip_fire_pose() -> Result<usize, HookInstallError> {
    unsafe {
        HIP_FIRE_POSE_HOOK.init(
            "Atom third-person hip-fire pose",
            MORPH_GROUP_ENTRY as *mut c_void,
            hip_fire_pose_detour,
        )?;
    }
    let predecessor = HIP_FIRE_POSE_HOOK.original()? as *const () as usize;
    let mut transaction = ModificationTransaction::new();
    transaction.enable_inline(&HIP_FIRE_POSE_HOOK)?;
    transaction.commit();
    integrity::register_inline("Atom third-person hip-fire pose", &HIP_FIRE_POSE_HOOK);
    Ok(predecessor)
}

/// Request one native crossfade through the already captured morph chain.
///
/// # Safety
///
/// `anim_data` and `group` must be the synchronous values selected from the
/// live player graph by `native::hip_fire_transition_group`.
pub(super) unsafe fn morph_hip_fire_group(anim_data: *mut c_void, group: u16) -> bool {
    let Ok(predecessor) = HIP_FIRE_POSE_HOOK.original() else {
        return false;
    };
    !unsafe { predecessor(anim_data, group, -1) }.is_null()
}

unsafe extern "thiscall" fn zoom_detour(owner: *mut c_void, axis: u32) -> i32 {
    let predecessor = ZOOM_HOOK
        .original()
        .unwrap_or_else(|_| native_mouse_getter());
    let native_delta = unsafe { predecessor(owner, axis) };
    if axis == 3 {
        super::refine_zoom_wheel(native_delta)
    } else {
        native_delta
    }
}

unsafe extern "thiscall" fn hip_fire_pose_detour(
    anim_data: *mut c_void,
    group: u16,
    sequence_type: i32,
) -> *mut c_void {
    let Ok(predecessor) = HIP_FIRE_POSE_HOOK.original() else {
        return core::ptr::null_mut();
    };
    let group = super::remap_hip_fire_animation(anim_data, group);
    unsafe { predecessor(anim_data, group, sequence_type) }
}

unsafe extern "thiscall" fn camera_heading_detour(player: *mut c_void, adjusted: u8) -> f32 {
    let predecessor = CAMERA_HEADING_HOOK
        .original()
        .unwrap_or_else(|_| native_player_heading());
    let native = unsafe { predecessor(player, adjusted) };
    let overridden = super::scoped_camera_heading(player);
    super::diagnostics::mark_camera_heading(overridden.is_some());
    overridden.unwrap_or(native)
}

unsafe extern "thiscall" fn camera_pitch_detour(player: *mut c_void) -> f32 {
    let predecessor = CAMERA_PITCH_HOOK
        .original()
        .unwrap_or_else(|_| native_player_pitch());
    let native = unsafe { predecessor(player) };
    super::scoped_camera_pitch(player)
        .or_else(|| super::fallback_camera_pitch(player))
        .unwrap_or(native)
}

unsafe extern "thiscall" fn follow_detour(
    player: *mut c_void,
    desired: *mut Vec3,
    pivot: *const Vec3,
    mode: u8,
) {
    super::diagnostics::mark_follow_call();
    let predecessor = FOLLOW_HOOK.original().unwrap_or_else(|_| native_follow());
    let Some((desired_value, pivot_value)) =
        (unsafe { desired.as_ref() }).zip(unsafe { pivot.as_ref() })
    else {
        unsafe { predecessor(player, desired, pivot, mode) };
        return;
    };
    let requested = *desired_value;
    let pivot_value = *pivot_value;
    if !desired_value.is_finite() || !pivot_value.is_finite() {
        super::aim_framing::reset_chase_recovery();
        unsafe { predecessor(player, desired, pivot, mode) };
        return;
    }
    let follow_offset = super::scoped_follow_offset(player);
    let framing = super::scoped_framing(player);
    if follow_offset.is_none() && framing.is_none() {
        super::aim_framing::reset_chase_recovery();
        unsafe { predecessor(player, desired, pivot, mode) };
        if let Some(resolved) = (unsafe { desired.as_ref() }).copied() {
            super::diagnostics::mark_follow_collision(
                player as usize as u32,
                requested - pivot_value,
                resolved - pivot_value,
            );
        }
        return;
    }
    if let Some(follow_offset) = follow_offset {
        super::diagnostics::mark_follow_offset(follow_offset);
    }

    // Keep both the player-root pivot and native ray direction exact. Follow
    // and the aim dolly may alter only distance; procedural translation is
    // applied after FNV's persistent chase-distance solver at the final
    // position callsite.
    let followed = match follow_offset {
        Some(offset) => super::compose_follow_camera(requested, pivot_value, offset),
        None => Some(requested),
    };
    let Some(followed) = followed else {
        super::aim_framing::reset_chase_recovery();
        unsafe { predecessor(player, desired, pivot, mode) };
        if let Some(resolved) = (unsafe { desired.as_ref() }).copied() {
            super::diagnostics::mark_follow_collision(
                player as usize as u32,
                requested - pivot_value,
                resolved - pivot_value,
            );
        }
        return;
    };
    // A degenerate dolly keeps the follow request; it never blocks follow.
    let request = framing
        .and_then(|framing| {
            super::compose_aim_dolly(followed, pivot_value, framing.distance_scale, framing.floor)
        })
        .unwrap_or(followed);

    let mut adjusted_desired = request;
    unsafe { predecessor(player, &mut adjusted_desired, pivot, mode) };
    super::diagnostics::mark_follow_collision(
        player as usize as u32,
        request - pivot_value,
        adjusted_desired - pivot_value,
    );
    if framing.is_some() {
        adjusted_desired =
            unsafe { ease_chase_recovery(pivot_value, request, adjusted_desired, mode) };
    } else {
        super::aim_framing::reset_chase_recovery();
    }
    unsafe { desired.write(adjusted_desired) };
}

/// Present the native chase result through the eased recovery follower.
///
/// The presented point stays on the native pivot-to-camera segment and is
/// never farther than the native result, so it is inside space the native
/// cast just cleared. A snap request (`mode != 0`) restarts the follower.
///
/// # Safety
///
/// Called only from `follow_detour` on the main thread inside `UpdateCamera`.
unsafe fn ease_chase_recovery(pivot: Vec3, request: Vec3, native: Vec3, mode: u8) -> Vec3 {
    if mode != 0 {
        super::aim_framing::reset_chase_recovery();
    }
    let ray = native - pivot;
    let native_length = ray.length();
    let requested_length = (request - pivot).length();
    if !native.is_finite() || !native_length.is_finite() || native_length <= f32::EPSILON {
        super::aim_framing::reset_chase_recovery();
        return native;
    }
    let presented = super::aim_framing::resolve_chase_recovery(
        pivot,
        requested_length,
        native_length,
        unsafe { super::native::seconds_passed() },
    );
    if !presented.is_finite() || presented >= native_length {
        return native;
    }
    let eased = pivot + ray * (presented.max(0.0) / native_length);
    if eased.is_finite() { eased } else { native }
}

unsafe extern "thiscall" fn motion_position_detour(camera: *mut c_void, position: *const Vec3) {
    let predecessor = MOTION_POSITION_HOOK
        .original()
        .unwrap_or_else(|_| native_position_setter());
    let Some(native_position) = (unsafe { position.as_ref() }).copied() else {
        unsafe { predecessor(camera, position) };
        return;
    };
    let player = super::native::player();
    let Some(motion) = super::scoped_motion_offset(player) else {
        unsafe { predecessor(camera, position) };
        return;
    };
    let Some(candidate) = super::presentation::resolve_motion_endpoint(
        native_position,
        motion,
        super::presentation::CameraMotionClearance::Clear,
    ) else {
        unsafe { predecessor(camera, position) };
        return;
    };
    if candidate == native_position {
        unsafe { predecessor(camera, position) };
        return;
    }
    let Some(clearance) =
        (unsafe { super::native::camera_motion_clearance(player, native_position, candidate) })
    else {
        unsafe { predecessor(camera, position) };
        return;
    };
    // Recovery memory rate-limits re-expansion after a clipped frame so a
    // grazing obstruction clearing cannot step the presented position.
    let Some(resolved) = super::presentation::resolve_motion_endpoint_with_recovery(
        native_position,
        motion,
        clearance,
        unsafe { super::native::seconds_passed() },
    ) else {
        unsafe { predecessor(camera, position) };
        return;
    };
    unsafe { predecessor(camera, &resolved) };
}

unsafe extern "thiscall" fn movement_scope_detour(mover: *mut c_void, dt: f32) {
    let predecessor = MOVEMENT_SCOPE_HOOK
        .original()
        .unwrap_or_else(|_| native_movement_scope());
    let guard = MovementScopeGuard::enter(mover);
    super::diagnostics::mark_movement_scope(guard.active());
    unsafe { predecessor(mover, dt) };
    drop(guard);
}

struct MovementScopeGuard {
    scope: Option<super::MovementScope>,
}

impl MovementScopeGuard {
    fn enter(mover: *mut c_void) -> Self {
        Self {
            scope: super::enter_movement_scope(mover),
        }
    }

    fn active(&self) -> bool {
        self.scope.is_some()
    }
}

impl Drop for MovementScopeGuard {
    fn drop(&mut self) {
        if let Some(scope) = self.scope.take() {
            super::leave_movement_scope(scope);
        }
    }
}

unsafe extern "thiscall" fn player_movement_detour(
    actor: *mut c_void,
    dt: f32,
    movement: *mut Vec3,
    flags: u32,
) -> *mut c_void {
    let predecessor = PLAYER_MOVEMENT_HOOK
        .original()
        .unwrap_or_else(|_| native_player_movement());
    let Some(native) = (unsafe { movement.as_ref() }) else {
        super::diagnostics::mark_movement(false);
        return unsafe { predecessor(actor, dt, movement, flags) };
    };
    let Some(output) = super::movement_override(actor, *native, flags, dt) else {
        if let Some(output) = super::fallback_movement_override(actor, *native, flags) {
            super::diagnostics::mark_movement(true);
            let mut transformed = output.vector();
            return unsafe { predecessor(actor, dt, &mut transformed, output.flags()) };
        }
        super::diagnostics::mark_movement(false);
        // A movement miss is not a camera-owner transition. Chaining native
        // unchanged must not fold or clear Atom's persistent view heading.
        return unsafe { predecessor(actor, dt, movement, flags) };
    };
    super::diagnostics::mark_movement(true);
    let mut transformed = output.vector();
    unsafe { predecessor(actor, dt, &mut transformed, output.flags()) }
}

unsafe extern "thiscall" fn reticle_detour(
    caster: *mut c_void,
    origin: *mut Vec3,
    direction: *mut Vec3,
    max_distance: f32,
    out_distance: *mut f32,
    out_alternate_hit: *mut u8,
) -> *mut c_void {
    let predecessor = RETICLE_HOOK.original().unwrap_or_else(|_| native_reticle());
    let Some((origin_value, direction_value)) =
        (unsafe { origin.as_ref() }).zip(unsafe { direction.as_ref() })
    else {
        return unsafe {
            predecessor(
                caster,
                origin,
                direction,
                max_distance,
                out_distance,
                out_alternate_hit,
            )
        };
    };
    if !direction_value.is_finite() {
        return unsafe {
            predecessor(
                caster,
                origin,
                direction,
                max_distance,
                out_distance,
                out_alternate_hit,
            )
        };
    }
    if out_distance.is_null() || out_alternate_hit.is_null() {
        return unsafe {
            predecessor(
                caster,
                origin,
                direction,
                max_distance,
                out_distance,
                out_alternate_hit,
            )
        };
    }
    let Some(prepared) = super::prepare_view_cast(*origin_value, max_distance) else {
        return unsafe {
            predecessor(
                caster,
                origin,
                direction,
                max_distance,
                out_distance,
                out_alternate_hit,
            )
        };
    };
    // The exact native caller reuses these stack locals after ViewCaster to
    // publish InterfaceManager's crosshair world point. Passing temporaries
    // corrects collision selection only; it leaves actor/weapon aim and any
    // compatible downstream convergence owner on the old vanilla ray. Keep
    // the corrected values in the caller-owned locals for that whole chain.
    unsafe {
        origin.write(prepared.origin());
        direction.write(prepared.direction());
    }
    let Some(cast_distance) = prepared.cast_distance() else {
        unsafe { clear_view_cast_outputs(out_distance, out_alternate_hit) };
        return core::ptr::null_mut();
    };
    let mut selected = unsafe {
        predecessor(
            caster,
            origin,
            direction,
            cast_distance,
            out_distance,
            out_alternate_hit,
        )
    };
    let distance = unsafe { out_distance.as_ref() }.copied();
    let accepted_distance =
        distance.filter(|value| !selected.is_null() && prepared.accepts_hit(*value));
    if !selected.is_null() && accepted_distance.is_none() {
        // Match ViewCaster's researched no-hit outputs exactly. An object or
        // obstruction between the remote camera and the player's native
        // reach sphere may block the cursor ray, but it is never activatable.
        unsafe { clear_view_cast_outputs(out_distance, out_alternate_hit) };
        selected = core::ptr::null_mut();
    }
    selected
}

/// Publish the exact no-hit values initialized by FNV ViewCaster 0x00631D60.
///
/// # Safety
///
/// Both pointers must be the non-null caller-owned outputs from the admitted
/// InterfaceManager callsite.
unsafe fn clear_view_cast_outputs(out_distance: *mut f32, out_alternate_hit: *mut u8) {
    let (distance, alternate) = super::view_cast_no_hit_outputs();
    unsafe {
        out_distance.write(distance);
        out_alternate_hit.write(alternate);
    }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn spawn_detour(
    projectile: *mut c_void,
    source: *mut c_void,
    controller: *mut c_void,
    weapon: *mut c_void,
    position: Vec3,
    rotation_z: f32,
    rotation_x: f32,
    opaque: *mut c_void,
    live_target: *mut c_void,
    always_hit: u32,
    ignore_gravity: u32,
    angular_z: f32,
    angular_x: f32,
    cell: *mut c_void,
) -> *mut c_void {
    let predecessor = SPAWN_HOOK.original().unwrap_or_else(|_| native_spawn());
    let prepared = super::prepare_spawn(
        projectile,
        source,
        weapon,
        AimAngles::new(rotation_z, rotation_x),
    );
    let (position, rotation_z, rotation_x) = prepared
        .map(|(muzzle, angles)| (muzzle, angles.yaw(), angles.pitch()))
        .unwrap_or((position, rotation_z, rotation_x));
    unsafe {
        predecessor(
            projectile,
            source,
            controller,
            weapon,
            position,
            rotation_z,
            rotation_x,
            opaque,
            live_target,
            always_hit,
            ignore_gravity,
            angular_z,
            angular_x,
            cell,
        )
    }
}

fn native_player_heading() -> PlayerHeadingFn {
    unsafe { core::mem::transmute(NATIVE_PLAYER_HEADING) }
}

fn native_player_pitch() -> PlayerPitchFn {
    unsafe { core::mem::transmute(NATIVE_PLAYER_PITCH) }
}

fn native_mouse_getter() -> MouseGetterFn {
    unsafe { core::mem::transmute(NATIVE_MOUSE_GETTER) }
}

fn native_follow() -> FollowFn {
    unsafe { core::mem::transmute(NATIVE_FOLLOW) }
}

fn native_position_setter() -> CameraPositionFn {
    unsafe { core::mem::transmute(NATIVE_POSITION_SETTER) }
}

fn native_movement_scope() -> PlayerMoverUpdateFn {
    unsafe { core::mem::transmute(MOVEMENT_SCOPE_ENTRY) }
}

fn native_player_movement() -> PlayerMovementFn {
    unsafe { core::mem::transmute(NATIVE_PLAYER_MOVEMENT) }
}

fn native_reticle() -> ViewCasterFn {
    unsafe { core::mem::transmute(NATIVE_RETICLE) }
}

fn native_spawn() -> SpawnFn {
    unsafe { core::mem::transmute(NATIVE_SPAWN) }
}
