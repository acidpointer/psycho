//! Reticle reach and projectile convergence for an admitted camera epoch.
//!
//! FNV owns the casts, range, and spread. The reticle keeps native eye reach
//! while projectile convergence uses the rendered ray and shares its resolved
//! depth only within the same owner, input frame, and view.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, Ordering};

use super::{
    AimAngles, RUNTIME, Vec3, ViewRay, converge_angles, native, pointer_word,
    runtime_camera_enabled, third_person_view_ray, view_direction,
};

static RETICLE_ACTIVE: AtomicBool = AtomicBool::new(false);
static CONVERGENCE_ACTIVE: AtomicBool = AtomicBool::new(false);

pub(super) fn publish_admission(reticle: bool, convergence: bool) {
    RETICLE_ACTIVE.store(reticle, Ordering::Release);
    CONVERGENCE_ACTIVE.store(convergence, Ordering::Release);
}

/// Select independently safe reticle and projectile-convergence capabilities.
///
/// A native reticle call is sufficient to align crosshair object selection.
/// Projectile convergence additionally requires the native spawn call, but an
/// existing spawn owner must never disable the otherwise independent reticle.
pub const fn reticle_and_convergence_admission(
    reticle_is_native: bool,
    spawn_is_native: bool,
) -> (bool, bool) {
    let reticle_admitted = reticle_is_native;
    let convergence_admitted = reticle_admitted && spawn_is_native;
    (reticle_admitted, convergence_admitted)
}

/// Portion of a rendered cursor ray inside native player activation reach.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ViewReachInterval {
    entry: f32,
    exit: f32,
}

impl ViewReachInterval {
    /// Return the first nonnegative ray distance inside player reach.
    pub const fn entry(self) -> f32 {
        self.entry
    }

    /// Return the last ray distance inside player reach.
    pub const fn exit(self) -> f32 {
        self.exit
    }

    /// Return whether a native hit distance lies inside player reach.
    pub fn accepts_hit(self, distance: f32) -> bool {
        const REACH_EPSILON: f32 = 0.01;
        distance.is_finite()
            && distance + REACH_EPSILON >= self.entry
            && distance <= self.exit + REACH_EPSILON
    }
}

/// Intersect a unit cursor ray with the native eye-centered activation sphere.
///
/// `None` means the rendered cursor does not enter player reach or any input
/// is invalid. Returned distances are measured from `camera_origin`, so a far
/// third-person camera may cast farther without extending the player's world
/// activation radius.
pub fn view_reach_interval(
    native_eye: Vec3,
    camera_origin: Vec3,
    direction: Vec3,
    reach: f32,
) -> Option<ViewReachInterval> {
    if !native_eye.is_finite()
        || !camera_origin.is_finite()
        || !direction.is_finite()
        || !reach.is_finite()
        || reach <= 0.0
        || (direction.length_squared() - 1.0).abs() > 0.001
    {
        return None;
    }
    let camera_from_eye = camera_origin - native_eye;
    let projection = camera_from_eye.x.mul_add(
        direction.x,
        camera_from_eye
            .y
            .mul_add(direction.y, camera_from_eye.z * direction.z),
    );
    let discriminant = projection.mul_add(
        projection,
        reach.mul_add(reach, -camera_from_eye.length_squared()),
    );
    if !discriminant.is_finite() || discriminant < 0.0 {
        return None;
    }
    let radius = discriminant.sqrt();
    let entry = (-projection - radius).max(0.0);
    let exit = -projection + radius;
    (exit.is_finite() && exit > entry).then_some(ViewReachInterval { entry, exit })
}

/// Exact scalar outputs initialized by FNV ViewCaster on a no-hit result.
pub const fn view_cast_no_hit_outputs() -> (f32, u8) {
    (f32::MAX, 0)
}

/// Immutable view-ray sample paired with one ownership epoch and input frame.
#[derive(Clone, Copy)]
pub(crate) struct ViewCastPrepared {
    origin: Vec3,
    direction: Vec3,
    reach_start: f32,
    reach_end: f32,
}

impl ViewCastPrepared {
    pub(crate) const fn origin(self) -> Vec3 {
        self.origin
    }

    pub(crate) const fn direction(self) -> Vec3 {
        self.direction
    }

    pub(crate) fn cast_distance(self) -> Option<f32> {
        (self.reach_end.is_finite() && self.reach_end > 0.0).then_some(self.reach_end)
    }

    pub(crate) fn accepts_hit(self, distance: f32) -> bool {
        ViewReachInterval {
            entry: self.reach_start,
            exit: self.reach_end,
        }
        .accepts_hit(distance)
    }
}

pub(crate) fn prepare_view_cast(origin: Vec3, max_distance: f32) -> Option<ViewCastPrepared> {
    if !RETICLE_ACTIVE.load(Ordering::Acquire)
        || !origin.is_finite()
        || !max_distance.is_finite()
        || max_distance <= 0.0
    {
        return None;
    }
    let player = native::player();
    RUNTIME.with_mut(|runtime| {
        let (frame, config) = runtime.refresh(player)?;
        if !runtime.ownership.state().is_owned()
            || !frame.hard_valid
            || !runtime_camera_enabled(config)
            || frame.player != player
        {
            return None;
        }
        let camera_origin = unsafe { native::render_camera_origin()? };
        let ray =
            third_person_view_ray(origin, camera_origin, runtime.view_yaw, runtime.view_pitch)?;
        // Preserve native player reach rather than extending it by camera
        // distance. Only the portion of the rendered cursor ray inside the
        // native eye-centered reach sphere may publish a selected reference.
        let direction = ray.direction();
        let interval = view_reach_interval(origin, ray.origin(), direction, max_distance);
        let (reach_start, reach_end) = interval
            .map(|interval| (interval.entry(), interval.exit()))
            .unwrap_or((0.0, 0.0));
        Some(ViewCastPrepared {
            origin: ray.origin(),
            direction,
            reach_start,
            reach_end,
        })
    })?
}

pub(crate) fn prepare_spawn(
    projectile: *mut c_void,
    source: *mut c_void,
    weapon: *mut c_void,
    native_final: AimAngles,
) -> Option<(Vec3, AimAngles)> {
    if !CONVERGENCE_ACTIVE.load(Ordering::Acquire) || source != native::player() {
        return None;
    }

    // Establish current ownership before touching weapon, projectile,
    // skeleton, or node memory. The interaction ViewCaster is deliberately
    // absent: its eye-sphere result is reach-limited and cannot be a ballistic
    // target for a distant shoulder camera.
    let request = RUNTIME.with_mut(|runtime| {
        let (frame, config) = runtime.refresh(source)?;
        if !runtime.ownership.state().is_owned()
            || !frame.hard_valid
            || !config.movement_enabled()
            || frame.player != source
        {
            return None;
        }
        let origin = unsafe { native::render_camera_origin()? };
        let direction = view_direction(runtime.view_yaw, runtime.view_pitch)?;
        Some(CombatAimRequest {
            origin,
            direction,
            player: pointer_word(source),
            frame_id: frame.frame_id,
            epoch: runtime.ownership.epoch(),
            cached: runtime.combat_aim,
        })
    })??;

    let range = unsafe { native::admitted_projectile_range(projectile, weapon)? };
    let (muzzle, native_base) = unsafe { native::real_muzzle(source, weapon)? };
    let distance = if request.cached.matches(request, range) {
        request.cached.distance
    } else {
        let distance = unsafe {
            super::ray::combat_ray_distance(source, request.origin, request.direction, range)?
        };
        let sample = CombatAimSample {
            valid: true,
            origin: request.origin,
            direction: request.direction,
            distance,
            range,
            player: request.player,
            frame_id: request.frame_id,
            epoch: request.epoch,
        };
        // Shotguns and other multi-projectile attacks invoke the launch seam
        // repeatedly in one input frame. Publish the immutable depth after the
        // engine ray returns so every pellet shares one collision query while
        // retaining its independently sampled native spread.
        let _ = RUNTIME.with_mut(|runtime| {
            if runtime.ownership.state().is_owned()
                && runtime.ownership.epoch() == request.epoch
                && runtime.player == request.player
                && runtime.last_frame_id == request.frame_id
            {
                runtime.combat_aim = sample;
            }
        });
        distance
    };
    let ray = ViewRay::from_parts(request.origin, request.direction);
    let target = ray.point_at(distance)?;
    let angles = converge_angles(muzzle, target, native_base, native_final)?;
    Some((muzzle, angles))
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct CombatAimSample {
    valid: bool,
    origin: Vec3,
    direction: Vec3,
    distance: f32,
    range: f32,
    player: u32,
    frame_id: u32,
    epoch: u32,
}

impl CombatAimSample {
    pub(super) const EMPTY: Self = Self {
        valid: false,
        origin: Vec3::new(0.0, 0.0, 0.0),
        direction: Vec3::new(0.0, 0.0, 0.0),
        distance: 0.0,
        range: 0.0,
        player: 0,
        frame_id: 0,
        epoch: 0,
    };

    fn matches(self, request: CombatAimRequest, range: f32) -> bool {
        self.valid
            && self.player == request.player
            && self.frame_id == request.frame_id
            && self.epoch == request.epoch
            && self.origin == request.origin
            && self.direction == request.direction
            && self.range.to_bits() == range.to_bits()
            && self.distance.is_finite()
            && (0.0..=range).contains(&self.distance)
    }
}

#[derive(Clone, Copy)]
struct CombatAimRequest {
    origin: Vec3,
    direction: Vec3,
    player: u32,
    frame_id: u32,
    epoch: u32,
    cached: CombatAimSample,
}
