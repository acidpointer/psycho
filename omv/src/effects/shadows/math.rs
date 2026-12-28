//! Allocation-free shadow-camera math with D3D9 row-vector conventions.
//!
//! The engine submits camera-relative object transforms. Every matrix produced
//! here therefore consumes camera-relative world positions as well. Absolute
//! camera translation is used only for texel-grid stabilization, matching the
//! NVR contract without exposing large world coordinates to shader math.

use super::contract::{CascadeSplit, ClipmapRect, NVR_CASCADE_RESOLUTION};

const MIN_VECTOR_LENGTH_SQUARED: f32 = 1.0e-8;
const POINT_NEAR_PLANE: f32 = 0.1;
const SUN_YAW_QUANTUM_RADIANS: f32 = core::f32::consts::PI / 180.0;
const SUN_PITCH_QUANTUM_RADIANS: f32 = core::f32::consts::PI / 720.0;
const SUN_SMOOTHING_FACTOR: f32 = 0.1;
const SUN_SMOOTHING_MAX_ANGLE_RADIANS: f32 = 5.0 * core::f32::consts::PI / 180.0;

/// Stabilize the native sky direction before any cascade consumes it.
///
/// NVR quantizes yaw to one degree and pitch to one quarter degree, then
/// blends small changes by one tenth. Applying the result to the entire map
/// family is important: independently moving the always-current near cascade
/// while distant cascades retain an older direction produces a visible seam.
/// Large discontinuities bypass smoothing so weather or time jumps cannot
/// spend many frames casting shadows from a stale direction.
pub(super) fn stabilize_sun_direction(
    previous: Option<[f32; 3]>,
    current: [f32; 3],
) -> Option<[f32; 3]> {
    let current = normalized(current)?;
    let yaw = current[1].atan2(current[0]);
    let horizontal = (current[0] * current[0] + current[1] * current[1]).sqrt();
    let pitch = current[2].atan2(horizontal);
    let yaw = (yaw / SUN_YAW_QUANTUM_RADIANS).round() * SUN_YAW_QUANTUM_RADIANS;
    let pitch = (pitch / SUN_PITCH_QUANTUM_RADIANS).round() * SUN_PITCH_QUANTUM_RADIANS;
    let quantized = [
        pitch.cos() * yaw.cos(),
        pitch.cos() * yaw.sin(),
        pitch.sin(),
    ];

    let Some(previous) = previous.and_then(normalized) else {
        return Some(quantized);
    };
    let angle = dot3(previous, quantized).clamp(-1.0, 1.0).acos();
    if angle > SUN_SMOOTHING_MAX_ANGLE_RADIANS {
        return Some(quantized);
    }
    normalized(add3(
        scale3(previous, 1.0 - SUN_SMOOTHING_FACTOR),
        scale3(quantized, SUN_SMOOTHING_FACTOR),
    ))
}

/// Select one complete directional-map generation target for world volumes.
///
/// A retained family must finish a quantized native target before admitting
/// the next small change. The existing per-map sun vectors track completion;
/// no new history or allocation is needed. Large native discontinuities keep
/// the existing immediate-update policy. Surface-only shadows retain their
/// established smoothing, and invalid native directions fail admission.
pub(super) fn directional_generation_sun(
    previous: Option<[f32; 3]>,
    cascade_suns: [[f32; 3]; 4],
    current: [f32; 3],
    world_volumes: bool,
) -> Option<[f32; 3]> {
    if !world_volumes {
        return stabilize_sun_direction(previous, current);
    }
    let target = stabilize_sun_direction(None, current)?;
    let Some(previous) = previous.filter(|value| normalized(*value).is_some()) else {
        return Some(target);
    };
    let angle = dot3(normalized(previous)?, target).clamp(-1.0, 1.0).acos();
    if angle <= SUN_SMOOTHING_MAX_ANGLE_RADIANS
        && cascade_suns.into_iter().any(|cached| {
            super::contract::sun_projection_needs_refresh(cached, previous, NVR_CASCADE_RESOLUTION)
        })
    {
        return Some(previous);
    }
    Some(target)
}

/// Pure camera data required to construct directional shadow cascades.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct ShadowCamera {
    /// Native perspective near plane.
    pub(super) near: f32,
    /// Native perspective far plane.
    pub(super) far: f32,
    /// Left frustum slope in camera space.
    pub(super) frustum_left: f32,
    /// Right frustum slope in camera space.
    pub(super) frustum_right: f32,
    /// Bottom frustum slope in camera space.
    pub(super) frustum_bottom: f32,
    /// Top frustum slope in camera space.
    pub(super) frustum_top: f32,
    /// World-space camera-forward unit vector.
    pub(super) forward: [f32; 3],
    /// World-space camera-up unit vector.
    pub(super) up: [f32; 3],
    /// World-space camera-right unit vector.
    pub(super) right: [f32; 3],
    /// Absolute world translation used only by stable texel rounding.
    pub(super) translation: [f32; 3],
    /// NVR tangent-ratio expansion for a narrower-than-default world FOV.
    pub(super) fov_compensation: f32,
}

impl ShadowCamera {
    fn valid(self) -> bool {
        let scalars = [
            self.near,
            self.far,
            self.frustum_left,
            self.frustum_right,
            self.frustum_bottom,
            self.frustum_top,
        ];
        scalars.into_iter().all(f32::is_finite)
            && self.forward.into_iter().all(f32::is_finite)
            && self.up.into_iter().all(f32::is_finite)
            && self.right.into_iter().all(f32::is_finite)
            && self.translation.into_iter().all(f32::is_finite)
            && self.fov_compensation.is_finite()
            && self.fov_compensation >= 1.0
            && self.near >= 0.0
            && self.far > self.near
            && self.frustum_right > self.frustum_left
            && self.frustum_top > self.frustum_bottom
            && normalized(self.forward).is_some()
            && normalized(self.up).is_some()
            && normalized(self.right).is_some()
    }
}

/// Inward planes of one captured shadow consumer. Prepare once per view,
/// outside the light loop. The four extra planes cut off false positives
/// where an influence sphere crosses adjacent sides but misses their edge.
pub(super) struct PointDemand {
    origin: [f64; 3],
    planes: [[f64; 3]; 9],
}

impl PointDemand {
    /// Unknown projections must retain full demand. No far plane is used.
    pub(super) fn new(view: ShadowCamera) -> Option<Self> {
        if !view.valid() {
            return None;
        }
        let right = view.right.map(f64::from);
        let up = view.up.map(f64::from);
        let forward = view.forward.map(f64::from);
        let left = std::array::from_fn(|i| right[i] - f64::from(view.frustum_left) * forward[i]);
        let right = std::array::from_fn(|i| f64::from(view.frustum_right) * forward[i] - right[i]);
        let bottom = std::array::from_fn(|i| up[i] - f64::from(view.frustum_bottom) * forward[i]);
        let top = std::array::from_fn(|i| f64::from(view.frustum_top) * forward[i] - up[i]);
        // Every visible point satisfies any positive sum of two inward
        // inequalities. Normalize after addition for sphere support.
        let sum = |a: [f64; 3], b: [f64; 3]| std::array::from_fn(|i| a[i] + b[i]);
        let mut planes = [
            forward,
            left,
            right,
            bottom,
            top,
            sum(left, bottom),
            sum(left, top),
            sum(right, bottom),
            sum(right, top),
        ];
        for plane in &mut planes {
            let length = plane.iter().map(|v| v * v).sum::<f64>().sqrt();
            if !length.is_finite() || length <= 0. {
                return None;
            }
            *plane = plane.map(|v| v / length);
        }
        Some(Self {
            origin: view.translation.map(f64::from),
            planes,
        })
    }

    /// Test the complete volume of both consumers in camera-relative space.
    pub(super) fn reaches(&self, position: [f32; 3], radius: f32) -> bool {
        let relative: [f64; 3] = std::array::from_fn(|i| f64::from(position[i]) - self.origin[i]);
        let radius = f64::from(radius);
        if !relative.into_iter().all(f64::is_finite) || !radius.is_finite() || radius <= 0. {
            return true;
        }
        // Retain the outward float reconstruction allowance of each view.
        let error = (relative.into_iter().map(f64::abs).sum::<f64>() + radius)
            * f64::from(f32::EPSILON)
            * 32.;
        self.planes.iter().all(|plane| {
            let distance = (0..3).map(|i| relative[i] * plane[i]).sum::<f64>();
            distance >= -(radius + error)
        })
    }
}

/// Camera-relative bounding sphere used by cascade and cube culling.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Sphere {
    /// Camera-relative center.
    pub(super) center: [f32; 3],
    /// Nonnegative world-space radius.
    pub(super) radius: f32,
}

/// Conservative camera-relative planes for a cube face's scissored refresh.
pub(super) struct PointFaceScissor {
    planes: [([f32; 4], f32); 4],
    roundoff_scale: f32,
    translation_error: f32,
}

impl PointFaceScissor {
    /// Widen the scissor by two texels for D3D9 raster-center and rounding
    /// coverage, matching the guard used to project changed caster bounds.
    pub(super) fn new(
        rect: ClipmapRect,
        resolution: u32,
        world_to_shadow: [[f32; 4]; 4],
    ) -> Option<Self> {
        if rect.left >= rect.right
            || rect.top >= rect.bottom
            || rect.right > resolution
            || rect.bottom > resolution
            || (rect.left == 0
                && rect.top == 0
                && rect.right == resolution
                && rect.bottom == resolution)
        {
            return None;
        }
        let scale = 2.0 / resolution as f32;
        let left = ((rect.left as f32 - 2.0) * scale - 1.0).max(-1.0);
        let right = ((rect.right as f32 + 2.0) * scale - 1.0).min(1.0);
        let bottom = (1.0 - (rect.bottom as f32 + 2.0) * scale).max(-1.0);
        let top = (1.0 - (rect.top as f32 - 2.0) * scale).min(1.0);
        let column = |index: usize| world_to_shadow.map(|row| row[index]);
        let (x, y, w) = (column(0), column(1), column(3));
        let x_lower = sub4(x, w.map(|value| value * left));
        let x_upper = sub4(w.map(|value| value * right), x);
        let y_lower = sub4(y, w.map(|value| value * bottom));
        let y_upper = sub4(w.map(|value| value * top), y);
        let with_length = |plane: [f32; 4]| (plane, length3([plane[0], plane[1], plane[2]]));
        // The homogeneous translation multiplies 1, never the caster
        // coordinate. Bound it separately, before cancellation with XYZ.
        let epsilon = 16.0 * f32::EPSILON;
        let roundoff_scale = [x, y, w]
            .iter()
            .flat_map(|column| &column[..3])
            .map(|v| v.abs())
            .sum::<f32>()
            * epsilon;
        let translation_error = (x[3].abs() + y[3].abs() + w[3].abs()) * epsilon;
        (roundoff_scale + translation_error)
            .is_finite()
            .then_some(Self {
                planes: [x_lower, x_upper, y_lower, y_upper].map(with_length),
                roundoff_scale,
                translation_error,
            })
    }

    /// A visible point must satisfy each homogeneous side inequality.
    /// A negative maximum over the entire sphere proves exclusion even if
    /// part of the sphere is behind the eye. No division by W is involved.
    pub(super) fn excludes(&self, sphere: Sphere) -> bool {
        let magnitude = sphere.center.map(f32::abs).into_iter().fold(1.0, f32::max);
        let guard = self.roundoff_scale * (magnitude + sphere.radius) + self.translation_error;
        self.planes.iter().any(|&([a, b, c, d], length)| {
            let support = dot3([a, b, c], sphere.center) + d + length * sphere.radius;
            support.is_finite() && support < -guard
        })
    }
}

/// Camera-relative axis-aligned bounds for a set of animated casters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct ActorBounds {
    /// Inclusive lower world-space corner.
    pub(super) min: [f32; 3],
    /// Inclusive upper world-space corner.
    pub(super) max: [f32; 3],
}

/// Stable light projection and culling planes for one directional cascade.
#[derive(Clone, Copy, Debug)]
pub(super) struct CascadeProjection {
    /// Camera-relative world-to-light clip transform, in D3D row-major form.
    pub(super) world_to_shadow: [[f32; 4]; 4],
    /// Camera-relative center of the stabilized receiver-coverage sphere.
    pub(super) center: [f32; 3],
    /// Quantized bounding-sphere radius used by the orthographic projection.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) radius: f32,
    /// Unpadded receiver sphere used to decide whether a retained map still
    /// covers the current camera slice.
    pub(super) receiver_radius: f32,
    planes: [[f32; 4]; 6],
}

/// Caster-fitted actor projection and its cheap receiver-side XY remap.
#[derive(Clone, Copy, Debug)]
pub(super) struct ActorProjection {
    /// Complete projection used while drawing animated caster geometry.
    pub(super) projection: CascadeProjection,
    /// UV scale followed by UV offset in the parent cascade's texture domain.
    pub(super) uv_scale_offset: [f32; 4],
}

impl CascadeProjection {
    /// Prove an enclosing actor sphere's entire AABB survives this map's
    /// hardware clipping, including the normally pancaked near depth plane.
    /// Shared actor maps require this stronger contract than root admission.
    pub(super) fn fully_contains_actor_sphere(self, sphere: Sphere) -> bool {
        if !sphere.center.into_iter().all(f32::is_finite)
            || !sphere.radius.is_finite()
            || sphere.radius < 0.0
        {
            return false;
        }
        for corner in 0..8 {
            let position = [
                sphere.center[0]
                    + if corner & 1 == 0 {
                        -sphere.radius
                    } else {
                        sphere.radius
                    },
                sphere.center[1]
                    + if corner & 2 == 0 {
                        -sphere.radius
                    } else {
                        sphere.radius
                    },
                sphere.center[2]
                    + if corner & 4 == 0 {
                        -sphere.radius
                    } else {
                        sphere.radius
                    },
                1.0,
            ];
            let clip = transform4(position, self.world_to_shadow);
            if !clip.into_iter().all(f32::is_finite)
                || clip[3] != 1.0
                || clip[0].abs() >= 1.0
                || clip[1].abs() >= 1.0
                || clip[2] <= 0.0
                || clip[2] >= 1.0
            {
                return false;
            }
        }
        true
    }

    /// Retain light-space depth while adopting a newer quantized XY origin.
    ///
    /// Scrolling may preserve old EVSM moments only when their encoded depth
    /// remains unchanged. Camera motion parallel to the light therefore stays
    /// in the retained matrix until the guard volume mandates a full rebuild;
    /// perpendicular movement changes only the two atlas coordinates.
    pub(super) fn with_xy_origin_from(mut self, desired: [[f32; 4]; 4]) -> Option<Self> {
        if !self
            .world_to_shadow
            .iter()
            .flatten()
            .all(|value| value.is_finite())
            || !desired.iter().flatten().all(|value| value.is_finite())
        {
            return None;
        }
        for (retained_row, desired_row) in self.world_to_shadow.iter().zip(desired.iter()).take(3) {
            for (retained, desired) in retained_row.iter().zip(desired_row) {
                if (*retained - *desired).abs() > 1.0e-5 {
                    return None;
                }
            }
        }
        if (self.world_to_shadow[3][3] - desired[3][3]).abs() > 1.0e-5 {
            return None;
        }
        self.world_to_shadow[3][0] = desired[3][0];
        self.world_to_shadow[3][1] = desired[3][1];
        self.planes = extract_d3d_frustum_planes(self.world_to_shadow)?;
        Some(self)
    }

    /// Crop a full cascade projection to one exact destination texel band.
    ///
    /// The returned projection maps the requested rectangle to the complete
    /// strip render target. Light-space Z is untouched, so its resolved EVSM
    /// moments can be copied beside retained overlap without reinterpretation.
    pub(super) fn cropped_to_texel_rect(self, rect: ClipmapRect, resolution: u32) -> Option<Self> {
        if resolution == 0
            || rect.left >= rect.right
            || rect.top >= rect.bottom
            || rect.right > resolution
            || rect.bottom > resolution
        {
            return None;
        }
        let inverse_resolution = 1.0 / resolution as f32;
        let minimum = [
            rect.left as f32 * 2.0 * inverse_resolution - 1.0,
            1.0 - rect.bottom as f32 * 2.0 * inverse_resolution,
        ];
        let maximum = [
            rect.right as f32 * 2.0 * inverse_resolution - 1.0,
            1.0 - rect.top as f32 * 2.0 * inverse_resolution,
        ];
        let mut crop = [
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [0.0, 0.0, 0.0, 1.0],
        ];
        for axis in 0..2 {
            let extent = maximum[axis] - minimum[axis];
            if !extent.is_finite() || extent <= f32::EPSILON {
                return None;
            }
            crop[axis][axis] = 2.0 / extent;
            crop[3][axis] = -(maximum[axis] + minimum[axis]) / extent;
        }
        let world_to_shadow = multiply4(self.world_to_shadow, crop);
        Some(Self {
            world_to_shadow,
            planes: extract_d3d_frustum_planes(world_to_shadow)?,
            ..self
        })
    }

    /// Keep this map's transform but cull casters to one texel rectangle.
    ///
    /// A scissored band rasterized with the complete transform produces the
    /// same texels as the complete map. Only casters whose bounds can reach
    /// the band need to be submitted, so the band's planes replace the culling
    /// planes while the rasterization transform stays unchanged.
    pub(super) fn culled_to_texel_rect(self, rect: ClipmapRect, resolution: u32) -> Option<Self> {
        let band = self.cropped_to_texel_rect(rect, resolution)?;
        Some(Self {
            planes: band.planes,
            ..self
        })
    }

    /// Return the texels one camera-relative caster sphere can write.
    ///
    /// Generation clamps only light-space Z, so geometry inside the sphere
    /// rasterizes inside the projected XY extent of the sphere's AABB. A
    /// two-texel guard covers D3D9 raster centers, supersample placement,
    /// and the rounding of a tile-cropped transform, as for point regions.
    /// `Err(())` reports a non-finite projection; `Ok(None)` means the
    /// footprint lies wholly outside the map.
    pub(super) fn caster_texel_rect(
        self,
        sphere: Sphere,
        resolution: u32,
    ) -> Result<Option<ClipmapRect>, ()> {
        if resolution == 0
            || !sphere.radius.is_finite()
            || sphere.radius < 0.0
            || !sphere.center.into_iter().all(f32::is_finite)
        {
            return Err(());
        }
        let mut minimum = [f32::INFINITY; 2];
        let mut maximum = [f32::NEG_INFINITY; 2];
        for corner in 0..8 {
            let offset = |bit: usize| {
                if corner & bit == 0 {
                    -sphere.radius
                } else {
                    sphere.radius
                }
            };
            let projected = transform4(
                [
                    sphere.center[0] + offset(1),
                    sphere.center[1] + offset(2),
                    sphere.center[2] + offset(4),
                    1.0,
                ],
                self.world_to_shadow,
            );
            if !projected.into_iter().all(f32::is_finite) || projected[3] <= f32::EPSILON {
                return Err(());
            }
            let texel = [
                (projected[0] / projected[3] * 0.5 + 0.5) * resolution as f32,
                (0.5 - projected[1] / projected[3] * 0.5) * resolution as f32,
            ];
            for axis in 0..2 {
                minimum[axis] = minimum[axis].min(texel[axis]);
                maximum[axis] = maximum[axis].max(texel[axis]);
            }
        }
        let extent = resolution as f32;
        let lower = |value: f32| (value - 2.0).floor().clamp(0.0, extent) as u32;
        let upper = |value: f32| (value + 2.0).ceil().clamp(0.0, extent) as u32;
        let rect = ClipmapRect {
            left: lower(minimum[0]),
            top: lower(minimum[1]),
            right: upper(maximum[0]),
            bottom: upper(maximum[1]),
        };
        Ok((rect.left < rect.right && rect.top < rect.bottom).then_some(rect))
    }

    /// Legacy camera-slice sphere retained only for regression-test controls.
    ///
    /// Production selection is view-depth based; tests keep this accessor to
    /// demonstrate why the rejected sphere-distance contract clipped walls.
    #[cfg(test)]
    pub(super) const fn receiver_sphere(self) -> [f32; 4] {
        [
            self.center[0],
            self.center[1],
            self.center[2],
            self.receiver_radius,
        ]
    }

    /// Return whether a camera-relative caster sphere intersects the light frustum.
    ///
    /// NVR enables light-frustum planes 1 through 5 (`0b11_1110`) and leaves
    /// plane 0, its near plane, disabled. OMV's D3D extraction stores that
    /// same near plane at index 4. Casters upstream of the light eye remain
    /// valid because the generation vertex shader pancakes their projected Z
    /// onto the near plane; rejecting them here clips long shadows at the map
    /// and horizon boundaries before the shader can apply that contract.
    pub(super) fn contains(self, sphere: Sphere) -> bool {
        sphere.radius.is_finite()
            && sphere.radius >= 0.0
            && sphere.center.into_iter().all(f32::is_finite)
            && self.planes.iter().enumerate().all(|(index, plane)| {
                if index == 4 {
                    return true;
                }
                dot3([plane[0], plane[1], plane[2]], sphere.center) + plane[3] >= -sphere.radius
            })
    }

    /// Crop this light-space projection to animated caster bounds.
    ///
    /// Static cascades require a wide clipmap because their casters fill the
    /// view volume. Animated actors generally occupy a small fraction of that
    /// area, so rasterizing the same empty 2048-square target every frame is
    /// pure bandwidth. This post-projection crop encloses the complete AABB,
    /// adds a four-texel bilinear/rounding guard, and leaves light-space depth
    /// unchanged. The consumer receives the resulting matrix with the actor
    /// texture, so this is a resolution redistribution rather than a change to
    /// the actor's geometry or shadow shape.
    pub(super) fn cropped_to_actor_bounds(
        self,
        bounds: ActorBounds,
        resolution: u32,
    ) -> Option<ActorProjection> {
        if resolution == 0
            || !bounds.min.into_iter().all(f32::is_finite)
            || !bounds.max.into_iter().all(f32::is_finite)
            || (0..3).any(|axis| bounds.max[axis] < bounds.min[axis])
        {
            return None;
        }
        let mut minimum = [f32::INFINITY; 2];
        let mut maximum = [f32::NEG_INFINITY; 2];
        for x in [bounds.min[0], bounds.max[0]] {
            for y in [bounds.min[1], bounds.max[1]] {
                for z in [bounds.min[2], bounds.max[2]] {
                    let projected = transform4([x, y, z, 1.0], self.world_to_shadow);
                    if !projected.into_iter().all(f32::is_finite)
                        || projected[3].abs() <= f32::EPSILON
                    {
                        return None;
                    }
                    for axis in 0..2 {
                        let value = projected[axis] / projected[3];
                        minimum[axis] = minimum[axis].min(value);
                        maximum[axis] = maximum[axis].max(value);
                    }
                }
            }
        }

        // Four output texels cover bilinear support, sub-texel skin motion,
        // and D3D9 half-texel placement. Convert that guard to the original
        // clip domain before constructing the post-projection crop.
        let guard = 8.0 / resolution as f32;
        for axis in 0..2 {
            minimum[axis] = (minimum[axis] - guard).max(-1.0);
            maximum[axis] = (maximum[axis] + guard).min(1.0);
            if maximum[axis] - minimum[axis] <= f32::EPSILON {
                return None;
            }
        }
        let mut crop = [
            [1.0, 0.0, 0.0, 0.0],
            [0.0, 1.0, 0.0, 0.0],
            [0.0, 0.0, 1.0, 0.0],
            [0.0, 0.0, 0.0, 1.0],
        ];
        for axis in 0..2 {
            let extent = maximum[axis] - minimum[axis];
            crop[axis][axis] = 2.0 / extent;
            crop[3][axis] = -(maximum[axis] + minimum[axis]) / extent;
        }
        let world_to_shadow = multiply4(self.world_to_shadow, crop);
        let planes = extract_d3d_frustum_planes(world_to_shadow)?;
        Some(ActorProjection {
            projection: Self {
                world_to_shadow,
                planes,
                ..self
            },
            // Convert the NDC post-transform to a direct parent-UV to actor-UV
            // affine map. Doing this once on the CPU removes NDC conversion
            // and Z revalidation from every full-resolution receiver sample.
            uv_scale_offset: [
                crop[0][0],
                crop[1][1],
                (crop[3][0] + 1.0 - crop[0][0]) * 0.5,
                (1.0 - crop[1][1] - crop[3][1]) * 0.5,
            ],
        })
    }
}

/// Return the receiver-owned gameplay maps for one animated caster bound.
///
/// Surface-only ownership follows receiver view-depth intervals, including
/// the adjacent five-percent blend shell. When world-space atmosphere consumes
/// the maps, admit every intersecting light frustum instead: view depth cannot
/// reject an offscreen caster whose shadow crosses the volume. `world_maps`
/// pairs each retained projection with its origin relative to the bound's
/// camera origin. Invalid bounds/origins conservatively admit all three actor
/// maps. The fourth map's LOD profile deliberately excludes actors.
pub(super) fn dynamic_caster_cascade_mask(
    splits: [CascadeSplit; 4],
    camera_forward: [f32; 3],
    bound: Sphere,
    world_maps: Option<&[(CascadeProjection, [f32; 3]); 4]>,
) -> u8 {
    if !bound.center.into_iter().all(f32::is_finite)
        || !bound.radius.is_finite()
        || bound.radius < 0.0
    {
        return 0b0111;
    }
    if let Some(maps) = world_maps {
        let mut mask = 0;
        for (index, (projection, origin)) in maps[..3].iter().enumerate() {
            if !origin.iter().copied().all(f32::is_finite) {
                return 0b0111;
            }
            let relative = Sphere {
                center: std::array::from_fn(|axis| bound.center[axis] - origin[axis]),
                radius: bound.radius,
            };
            if !relative.center.into_iter().all(f32::is_finite) {
                return 0b0111;
            }
            if projection.contains(relative) {
                mask |= 1 << index;
            }
        }
        return mask;
    }
    let Some(forward) = normalized(camera_forward) else {
        return 0b0111;
    };
    let center_depth = dot3(bound.center, forward);
    let minimum_depth = center_depth - bound.radius;
    let maximum_depth = center_depth + bound.radius;
    for (index, split) in splits[..3].iter().copied().enumerate() {
        if minimum_depth < split.far && maximum_depth > split.near {
            let mut mask = 1 << index;
            let blend_width = (split.far * 0.05).min((split.far - split.near) * 0.5);
            if index < 2 && maximum_depth > split.far - blend_width {
                mask |= 1 << (index + 1);
            }
            return mask;
        }
    }
    0
}

/// View-projection data for one D3D cube-map face.
#[derive(Clone, Copy, Debug)]
pub(super) struct PointCubeView {
    /// Canonical face direction in NVR/D3D face order.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) direction: [f32; 3],
    /// Stable up vector paired with the face direction.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) up: [f32; 3],
    /// Camera-relative world-to-light clip transform.
    pub(super) world_to_shadow: [[f32; 4]; 4],
}

/// Build a camera-centered, stable orthographic clipmap for one depth slice.
///
/// NVR fits a sphere around the oriented view slice. That is spatially tight,
/// but every camera yaw moves the sphere center and therefore invalidates all
/// cached maps. OMV instead bounds the slice by a sphere centered on the
/// camera. Its radius covers the far-plane corner for every orientation, so
/// yaw and pitch do not move either the map footprint or its texel grid. Only
/// translation, FOV, split distance, or sun motion can require new static
/// work. Projection translation remains rounded in shadow-texel space with
/// ties-to-even behavior.
pub(super) fn cascade_projection(
    camera: ShadowCamera,
    split: CascadeSplit,
    sun_direction: [f32; 3],
    resolution: u32,
) -> Option<CascadeProjection> {
    if !camera.valid()
        || resolution == 0
        || !split.near.is_finite()
        || !split.far.is_finite()
        || split.near < camera.near
        || split.far <= split.near
        || split.far > camera.far
    {
        return None;
    }
    let sun = normalized(sun_direction)?;
    // Camera::valid already proves all basis vectors. They intentionally do
    // not participate in the clipmap footprint: orientation independence is
    // what converts fast camera motion from four map redraws into zero.
    let max_horizontal = camera.frustum_left.abs().max(camera.frustum_right.abs());
    let max_vertical = camera.frustum_bottom.abs().max(camera.frustum_top.abs());
    let corner_scale = (1.0 + max_horizontal * max_horizontal + max_vertical * max_vertical).sqrt();
    let receiver_radius = (split.far * corner_scale * 16.0).ceil() / 16.0;
    if !receiver_radius.is_finite() || receiver_radius <= 0.0 {
        return None;
    }
    let center = [0.0; 3];
    // A small producer guard band lets a cached map remain valid through
    // ordinary camera translation/rotation. Without it, equal-radius receiver
    // and map spheres can never contain one another after any movement, which
    // forces either a full redraw or stale, angle-dependent coverage. NVR's
    // independent tangent-ratio expansion is then applied for aiming/zoom;
    // conflating these two margins made zoom change distant map coverage.
    let radius = receiver_radius * camera.fov_compensation * 1.06;

    // FNV's sky vector points from the scene toward the sun. The light camera
    // therefore sits one cascade radius along that vector and looks back at
    // the slice center. Reversing this sign flips the light-space depth axis
    // and makes the receiver compare against the wrong caster ordering.
    let light_eye = add3(center, scale3(sun, radius));
    let stable_up = if length_squared3(cross3([0.0, 0.0, 1.0], sun)) <= MIN_VECTOR_LENGTH_SQUARED {
        [0.0, 1.0, 0.0]
    } else {
        [0.0, 0.0, 1.0]
    };
    let view = look_at_rh(light_eye, center, stable_up)?;
    let mut projection =
        orthographic_off_center_rh(-radius, radius, -radius, radius, 0.0, radius * 2.0)?;

    // Geometry translations are camera-relative. Projecting the camera-
    // relative location of absolute world origin makes the map grid stable in
    // absolute world space, exactly as NVR's rounding matrix intended.
    let provisional = multiply4(view, projection);
    let origin = transform4(
        [
            -camera.translation[0],
            -camera.translation[1],
            -camera.translation[2],
            1.0,
        ],
        provisional,
    );
    let half_resolution = resolution as f32 * 0.5;
    let shadow_x = origin[0] * half_resolution;
    let shadow_y = origin[1] * half_resolution;
    let offset_x = (bankers_round(shadow_x) - shadow_x) / half_resolution;
    let offset_y = (bankers_round(shadow_y) - shadow_y) / half_resolution;
    projection[3][0] += offset_x;
    projection[3][1] += offset_y;

    let world_to_shadow = multiply4(view, projection);
    let planes = extract_d3d_frustum_planes(world_to_shadow)?;
    Some(CascadeProjection {
        world_to_shadow,
        center,
        radius,
        receiver_radius,
        planes,
    })
}

/// Build all six 90-degree radial-depth cube views in D3D face order.
pub(super) fn point_cube_views(
    light_position: [f32; 3],
    radius: f32,
) -> Option<[PointCubeView; 6]> {
    if !light_position.into_iter().all(f32::is_finite)
        || !radius.is_finite()
        || radius <= POINT_NEAR_PLANE
    {
        return None;
    }
    let faces = [
        ([1.0, 0.0, 0.0], [0.0, 1.0, 0.0]),
        ([-1.0, 0.0, 0.0], [0.0, 1.0, 0.0]),
        ([0.0, 1.0, 0.0], [0.0, 0.0, 1.0]),
        ([0.0, -1.0, 0.0], [0.0, 0.0, -1.0]),
        ([0.0, 0.0, -1.0], [0.0, 1.0, 0.0]),
        ([0.0, 0.0, 1.0], [0.0, 1.0, 0.0]),
    ];
    let projection =
        perspective_fov_rh(core::f32::consts::FRAC_PI_2, 1.0, POINT_NEAR_PLANE, radius)?;
    let mut output = [PointCubeView {
        direction: [0.0; 3],
        up: [0.0; 3],
        world_to_shadow: [[0.0; 4]; 4],
    }; 6];
    for (index, (direction, up)) in faces.into_iter().enumerate() {
        let view = look_at_rh(light_position, add3(light_position, direction), up)?;
        output[index] = PointCubeView {
            direction,
            up,
            world_to_shadow: multiply4(view, projection),
        };
    }
    Some(output)
}

/// Camera-relative affine transform retained with each prepared caster.
/// The fourth column is constant, so only the twelve varying floats travel
/// through the ordered cube batch.
#[derive(Clone, Copy, Default)]
pub(super) struct CasterWorld([[f32; 3]; 4]);

impl CasterWorld {
    /// Restore the exact row-vector c0..c3 layout for the generation shaders.
    pub(super) fn rows(self) -> [[f32; 4]; 4] {
        let mut rows = self.0.map(|[x, y, z]| [x, y, z, 0.0]);
        rows[3][3] = 1.0;
        rows
    }
}

/// Convert an engine `NiTransform` to the row-vector D3D world matrix used by
/// NVR, subtracting the camera origin from translation for float precision.
pub(super) fn camera_relative_world_matrix(
    rotation: [[f32; 3]; 3],
    translation: [f32; 3],
    scale: f32,
    camera_translation: [f32; 3],
) -> Option<CasterWorld> {
    if !rotation.iter().flatten().all(|value| value.is_finite())
        || !translation.into_iter().all(f32::is_finite)
        || !camera_translation.into_iter().all(f32::is_finite)
        || !scale.is_finite()
        || scale <= 0.0
    {
        return None;
    }
    Some(CasterWorld([
        [
            rotation[0][0] * scale,
            rotation[1][0] * scale,
            rotation[2][0] * scale,
        ],
        [
            rotation[0][1] * scale,
            rotation[1][1] * scale,
            rotation[2][1] * scale,
        ],
        [
            rotation[0][2] * scale,
            rotation[1][2] * scale,
            rotation[2][2] * scale,
        ],
        [
            translation[0] - camera_translation[0],
            translation[1] - camera_translation[1],
            translation[2] - camera_translation[2],
        ],
    ]))
}

fn look_at_rh(eye: [f32; 3], at: [f32; 3], up: [f32; 3]) -> Option<[[f32; 4]; 4]> {
    let z = normalized(sub3(eye, at))?;
    let x = normalized(cross3(up, z))?;
    let y = cross3(z, x);
    Some([
        [x[0], y[0], z[0], 0.0],
        [x[1], y[1], z[1], 0.0],
        [x[2], y[2], z[2], 0.0],
        [-dot3(x, eye), -dot3(y, eye), -dot3(z, eye), 1.0],
    ])
}

fn orthographic_off_center_rh(
    left: f32,
    right: f32,
    bottom: f32,
    top: f32,
    near: f32,
    far: f32,
) -> Option<[[f32; 4]; 4]> {
    let width = right - left;
    let height = top - bottom;
    let depth = near - far;
    if ![left, right, bottom, top, near, far, width, height, depth]
        .into_iter()
        .all(f32::is_finite)
        || width <= 0.0
        || height <= 0.0
        || depth >= 0.0
    {
        return None;
    }
    Some([
        [2.0 / width, 0.0, 0.0, 0.0],
        [0.0, 2.0 / height, 0.0, 0.0],
        [0.0, 0.0, 1.0 / depth, 0.0],
        [
            (left + right) / (left - right),
            (top + bottom) / (bottom - top),
            near / depth,
            1.0,
        ],
    ])
}

fn perspective_fov_rh(fov_y: f32, aspect: f32, near: f32, far: f32) -> Option<[[f32; 4]; 4]> {
    if ![fov_y, aspect, near, far].into_iter().all(f32::is_finite)
        || fov_y <= 0.0
        || fov_y >= core::f32::consts::PI
        || aspect <= 0.0
        || near <= 0.0
        || far <= near
    {
        return None;
    }
    let y = 1.0 / (fov_y * 0.5).tan();
    let x = y / aspect;
    let depth = near - far;
    Some([
        [x, 0.0, 0.0, 0.0],
        [0.0, y, 0.0, 0.0],
        [0.0, 0.0, far / depth, -1.0],
        [0.0, 0.0, near * far / depth, 0.0],
    ])
}

fn extract_d3d_frustum_planes(matrix: [[f32; 4]; 4]) -> Option<[[f32; 4]; 6]> {
    let column = |index: usize| {
        [
            matrix[0][index],
            matrix[1][index],
            matrix[2][index],
            matrix[3][index],
        ]
    };
    let x = column(0);
    let y = column(1);
    let z = column(2);
    let w = column(3);
    let raw = [
        add4(w, x),
        sub4(w, x),
        add4(w, y),
        sub4(w, y),
        z,
        sub4(w, z),
    ];
    let mut planes = [[0.0; 4]; 6];
    for (index, plane) in raw.into_iter().enumerate() {
        let length = length3([plane[0], plane[1], plane[2]]);
        if !length.is_finite() || length <= f32::EPSILON {
            return None;
        }
        planes[index] = plane.map(|value| value / length);
    }
    Some(planes)
}

fn multiply4(left: [[f32; 4]; 4], right: [[f32; 4]; 4]) -> [[f32; 4]; 4] {
    let mut output = [[0.0; 4]; 4];
    for row in 0..4 {
        for column in 0..4 {
            output[row][column] = (0..4)
                .map(|index| left[row][index] * right[index][column])
                .sum();
        }
    }
    output
}

fn transform4(vector: [f32; 4], matrix: [[f32; 4]; 4]) -> [f32; 4] {
    std::array::from_fn(|column| (0..4).map(|row| vector[row] * matrix[row][column]).sum())
}

fn bankers_round(value: f32) -> f32 {
    let floor = value.floor();
    let fraction = value - floor;
    if fraction < 0.5 {
        floor
    } else if fraction > 0.5 || floor.rem_euclid(2.0) != 0.0 {
        floor + 1.0
    } else {
        floor
    }
}

fn normalized(value: [f32; 3]) -> Option<[f32; 3]> {
    let length_squared = length_squared3(value);
    if !length_squared.is_finite() || length_squared <= MIN_VECTOR_LENGTH_SQUARED {
        return None;
    }
    Some(scale3(value, length_squared.sqrt().recip()))
}

fn length3(value: [f32; 3]) -> f32 {
    length_squared3(value).sqrt()
}

/// Squared distance for a world-space displacement.
pub(super) fn length_squared3(value: [f32; 3]) -> f32 {
    dot3(value, value)
}

fn dot3(left: [f32; 3], right: [f32; 3]) -> f32 {
    left[0] * right[0] + left[1] * right[1] + left[2] * right[2]
}

fn cross3(left: [f32; 3], right: [f32; 3]) -> [f32; 3] {
    [
        left[1] * right[2] - left[2] * right[1],
        left[2] * right[0] - left[0] * right[2],
        left[0] * right[1] - left[1] * right[0],
    ]
}

fn add3(left: [f32; 3], right: [f32; 3]) -> [f32; 3] {
    std::array::from_fn(|index| left[index] + right[index])
}

fn sub3(left: [f32; 3], right: [f32; 3]) -> [f32; 3] {
    std::array::from_fn(|index| left[index] - right[index])
}

fn scale3(value: [f32; 3], scale: f32) -> [f32; 3] {
    value.map(|component| component * scale)
}

fn add4(left: [f32; 4], right: [f32; 4]) -> [f32; 4] {
    std::array::from_fn(|index| left[index] + right[index])
}

fn sub4(left: [f32; 4], right: [f32; 4]) -> [f32; 4] {
    std::array::from_fn(|index| left[index] - right[index])
}

const _: () = assert!(NVR_CASCADE_RESOLUTION == 2_048);
