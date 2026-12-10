//! Stack-owned, synchronous FNV world rays for muzzle convergence and encounters.
//! The engine owns the live TES and Havok world. This module copies the hit
//! fraction and body presence before returning and retains no engine pointer.

use core::ffi::c_void;

use libpsycho::os::windows::memory::{validate_memory_access, validate_memory_range};

use super::Vec3;
use super::native::{
    NativeContractError, encounter_view, is_engine_pointer, player, validate_data_contract,
};

const TES_PTR: usize = 0x011D_EA10;
const PICK_DATA_CONSTRUCTOR: usize = 0x004A_3C20;
const PICK_DATA_SET_FROM: usize = 0x004A_3DA0;
const PICK_DATA_SET_TO: usize = 0x004A_3EB0;
const TES_PICK_OBJECT: usize = 0x0045_8420;
const PLAYER_COLLISION_FILTER: usize = 0x0093_1ED0;
const PICK_DATA_FILTER: usize = 0x024;
const PICK_DATA_HIT_FRACTION: usize = 0x040;
const PICK_DATA_HIT_BODY: usize = 0x080;
const PICK_DATA_FAILED: usize = 0x0AC;
const PICK_DATA_SIZE: usize = 0x0B0;
const PROJECTILE_COLLISION_LAYER: u32 = 6;
const EXTERIOR_COLLISION_WORLD: usize = 0x0045_1010;
// Native PlaceAtMe sets collision group 3 and layer 0x26 at 0x005C50DE.
const PLACEMENT_COLLISION_FILTER: u32 = 0x0003_0026;

type PickDataConstructorFn =
    unsafe extern "thiscall" fn(*mut NativePickData) -> *mut NativePickData;
type PickDataPointFn = unsafe extern "thiscall" fn(*mut NativePickData, *const Vec3);
type PlayerCollisionFilterFn = unsafe extern "thiscall" fn(*mut c_void, *mut u32) -> *mut u32;
type TesPickObjectFn = unsafe extern "thiscall" fn(*mut c_void, *mut NativePickData) -> *mut c_void;

/// Stack-owned FNV `bhkPickData` used by one synchronous world ray.
///
/// The engine constructor initializes its input/output bases and collector
/// pointers. The type is opaque here because Atom needs only the researched
/// collision filter, hit fraction, and failure fields.
#[repr(C, align(16))]
struct NativePickData {
    bytes: [u8; PICK_DATA_SIZE],
}

/// Validate the synchronous projectile-layer ray.
///
/// This contract is independent of the interaction ViewCaster. A failure may
/// disable projectile convergence without taking camera-correct object
/// selection away from the user.
pub(super) fn validate_combat_ray_contract() -> Result<(), NativeContractError> {
    validate_memory_range(TES_PTR as *const c_void, size_of::<*mut c_void>())?;
    for address in [
        PICK_DATA_CONSTRUCTOR,
        PICK_DATA_SET_FROM,
        PICK_DATA_SET_TO,
        TES_PICK_OBJECT,
        PLAYER_COLLISION_FILTER,
    ] {
        validate_memory_access(address as *mut c_void)?;
    }
    Ok(())
}

fn validate_placement_ray_contract() -> Result<(), NativeContractError> {
    validate_combat_ray_contract()?;
    validate_memory_access(EXTERIOR_COLLISION_WORLD as *mut c_void)?;
    Ok(())
}

/// Return the first projectile-layer collision distance along a camera ray.
///
/// The ray uses the live player's collision group with the layer replaced by
/// FNV's projectile layer. This matches native group exclusion, so the camera
/// ray cannot select the firing player's own controller or biped. A clear ray
/// returns `maximum_distance`; any malformed native output fails closed.
///
/// # Safety
///
/// [`validate_combat_ray_contract`] must have succeeded. `player` must be the
/// current live player supplied by the admitted projectile spawn callback,
/// and the call must run synchronously on the game thread.
pub(super) unsafe fn combat_ray_distance(
    source: *mut c_void,
    origin: Vec3,
    direction: Vec3,
    maximum_distance: f32,
) -> Option<f32> {
    if source != player()
        || !is_engine_pointer(source)
        || !origin.is_finite()
        || !direction.is_finite()
        || !maximum_distance.is_finite()
        || maximum_distance <= 0.0
    {
        return None;
    }
    let endpoint = origin + direction * maximum_distance;
    let tes = tes();
    if !endpoint.is_finite() || !is_engine_pointer(tes) {
        return None;
    }
    let mut player_filter = 0_u32;
    let returned_filter = unsafe { player_collision_filter()(source, &mut player_filter) };
    if returned_filter != &mut player_filter {
        return None;
    }

    let filter = (player_filter & 0xFFFF_0000) | PROJECTILE_COLLISION_LAYER;
    let (fraction, _) = unsafe { pick_fraction(tes, origin, endpoint, filter) }?;
    Some(maximum_distance * fraction)
}

unsafe fn pick_fraction(
    tes: *mut c_void,
    from: Vec3,
    to: Vec3,
    filter: u32,
) -> Option<(f32, bool)> {
    let mut pick = NativePickData {
        bytes: [0; PICK_DATA_SIZE],
    };
    if unsafe { pick_data_constructor()(&mut pick) } != &mut pick {
        return None;
    }
    unsafe {
        pick_data_set_from()(&mut pick, &from);
        pick_data_set_to()(&mut pick, &to);
    }
    unsafe {
        pick.bytes
            .as_mut_ptr()
            .add(PICK_DATA_FILTER)
            .cast::<u32>()
            .write_unaligned(filter);
    }

    let _ = unsafe { tes_pick_object()(tes, &mut pick) };
    let failed = unsafe { pick.bytes.as_ptr().add(PICK_DATA_FAILED).read() } != 0;
    let fraction = unsafe {
        pick.bytes
            .as_ptr()
            .add(PICK_DATA_HIT_FRACTION)
            .cast::<f32>()
            .read_unaligned()
    };
    if failed || !fraction.is_finite() || !(0.0..=1.0).contains(&fraction) {
        return None;
    }
    // The native PlaceAtMe caller tests the body at output base +0x50.
    let body = unsafe {
        pick.bytes
            .as_ptr()
            .add(PICK_DATA_HIT_BODY)
            .cast::<u32>()
            .read_unaligned()
    };
    Some((fraction, body != 0))
}

/// Cast against the exterior placement layer used by native PlaceAtMe.
/// Return a fraction only for a usable query. A clear segment returns one.
fn placement_ray_fraction(from: Vec3, to: Vec3) -> Option<f32> {
    let world: unsafe extern "C" fn() -> *mut c_void =
        unsafe { core::mem::transmute(EXTERIOR_COLLISION_WORLD) };
    let tes = tes();
    if !from.is_finite()
        || !to.is_finite()
        || !is_engine_pointer(tes)
        || !is_engine_pointer(unsafe { world() })
    {
        return None;
    }
    let (fraction, hit) = unsafe { pick_fraction(tes, from, to, PLACEMENT_COLLISION_FILTER) }?;
    Some(if hit { fraction } else { 1.0 })
}

fn pick_data_constructor() -> PickDataConstructorFn {
    unsafe { core::mem::transmute(PICK_DATA_CONSTRUCTOR) }
}

fn pick_data_set_from() -> PickDataPointFn {
    unsafe { core::mem::transmute(PICK_DATA_SET_FROM) }
}

fn pick_data_set_to() -> PickDataPointFn {
    unsafe { core::mem::transmute(PICK_DATA_SET_TO) }
}

fn player_collision_filter() -> PlayerCollisionFilterFn {
    unsafe { core::mem::transmute(PLAYER_COLLISION_FILTER) }
}

fn tes_pick_object() -> TesPickObjectFn {
    unsafe { core::mem::transmute(TES_PICK_OBJECT) }
}

fn tes() -> *mut c_void {
    unsafe { core::ptr::read_volatile(TES_PTR as *const *mut c_void) }
}

/// Validate the existing camera collision route for encounter preflight.
pub(crate) fn encounter_collision_available() -> bool {
    validate_data_contract().is_ok() && validate_placement_ray_contract().is_ok()
}

/// Check cover at several heights from the committed gameplay camera.
///
/// The caller admits the collision route at DeferredInit and calls this only
/// on the FNV game thread while the player and destination cells are attached.
pub(crate) fn encounter_has_cover(point: Vec3) -> bool {
    let Some((player, camera, _)) = encounter_view() else {
        return false;
    };
    cover_from(player, camera, point)
}

fn cover_from(player: *mut std::ffi::c_void, camera: Vec3, point: Vec3) -> bool {
    [48.0, 112.0, 192.0].into_iter().all(|height| {
        let offset = point + Vec3::new(0.0, 0.0, height) - camera;
        // Stop before the destination so the anchor itself cannot count as cover.
        let distance = offset.length() - 192.0;
        distance > 0.0
            && unsafe { combat_ray_distance(player, camera, offset.normalized(), distance) }
                .is_some_and(|hit| hit < distance)
    })
}

/// Find the first collision surface below a point in an attached cell.
/// Placement separately validates the surface against the native navmesh.
pub(crate) fn encounter_ground(start: Vec3, depth: f32) -> Option<Vec3> {
    let descent = Vec3::new(0.0, 0.0, -depth);
    let hit = placement_ray_fraction(start, start + descent)?;
    (hit < 1.0).then_some(start + descent * hit)
}

/// Recheck physical clearance and keep the whole actor out of the live view.
pub(crate) fn encounter_room(point: Vec3, radius: f32, height: f32) -> bool {
    let Some((player, camera, forward)) = encounter_view() else {
        return false;
    };
    let clear = |from, offset| {
        placement_ray_fraction(from, from + offset).is_some_and(|fraction| fraction >= 1.0)
    };
    let low = point + Vec3::new(0.0, 0.0, 24.0);
    let middle = point + Vec3::new(0.0, 0.0, height * 0.5);
    if !clear(low, Vec3::new(0.0, 0.0, height))
        || ![(1.0, 0.0), (-1.0, 0.0), (0.0, 1.0), (0.0, -1.0)]
            .into_iter()
            .all(|(x, y)| clear(middle, Vec3::new(x * radius, y * radius, 0.0)))
    {
        return false;
    }
    let center = middle - camera;
    let facing = center.x * forward.x + center.y * forward.y + center.z * forward.z;
    // The entire actor must be behind the camera plane, with a margin for
    // camera movement between the gameplay tick and rendering.
    if facing < -(radius.hypot(height * 0.5) + 128.0) {
        return true;
    }
    if !cover_from(player, camera, point) {
        return false;
    }
    let approach = point - camera;
    let across = Vec3::new(-approach.y, approach.x, 0.0).normalized() * radius;
    [-1.0, 1.0].into_iter().all(|side| {
        [48.0, height].into_iter().all(|level| {
            let offset = point + across * side + Vec3::new(0.0, 0.0, level) - camera;
            let distance = offset.length() - radius.max(192.0);
            distance > 0.0
                && unsafe {
                    combat_ray_distance(player, camera, offset.normalized(), distance)
                        .is_some_and(|hit| hit < distance)
                }
        })
    })
}
