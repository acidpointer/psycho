//! Pure receiver visibility, contact depth, and point-light presentation equations.

use super::*;

/// Reject temporal reuse when only contact-receiver depth is available.
///
/// Equal receiver depth proves only that both frames contain the same wall or
/// ground plane. It cannot prove that the screen-depth ray hit the same
/// occluder. Blending such history leaves a dark trail after forward movement
/// or a fast yaw and delays a newly detected shadow. OMV therefore uses the
/// current ray estimate and stabilizes it spatially within the same frame.
pub(in crate::effects::shadows) fn contact_history_visibility(
    current_visibility: f32,
    current_depth: f32,
    history_visibility: f32,
    history_depth: f32,
    history_valid: bool,
) -> Option<f32> {
    if ![
        current_visibility,
        current_depth,
        history_visibility,
        history_depth,
    ]
    .into_iter()
    .all(f32::is_finite)
        || current_depth <= 0.0
    {
        return None;
    }
    let current = current_visibility.clamp(0.0, 1.0);
    let _ = (history_visibility, history_depth, history_valid);
    Some(current)
}

/// Match contact evidence only when both samples own the same receiver.
///
/// The relative tolerance grows only with distance and retains a two-unit
/// floor for near geometry and FP16 depth quantization. Spatial and temporal
/// contact filtering use this same boundary so neither can bridge an edge.
pub(in crate::effects::shadows) fn contact_depths_match(
    receiver_depth: f32,
    sample_depth: f32,
) -> bool {
    if !receiver_depth.is_finite()
        || !sample_depth.is_finite()
        || receiver_depth <= 0.0
        || sample_depth <= 0.0
    {
        return false;
    }
    let tolerance = (receiver_depth * 0.0025).max(2.0);
    (sample_depth - receiver_depth).abs() <= tolerance
}

/// Encode a linear contact-receiver depth for the half-float work targets.
///
/// The returned value is the exact scalar stored in the G channel. Keeping
/// this transform as a pure contract lets tests exercise representability and
/// reprojection at distances well beyond binary16's 65,504 finite limit.
pub(in crate::effects::shadows) fn contact_depth_key(linear_depth: f32) -> Option<f32> {
    if !linear_depth.is_finite() || linear_depth <= 0.0 || linear_depth > CONTACT_DEPTH_KEY_RANGE {
        return None;
    }
    Some(linear_depth / CONTACT_DEPTH_KEY_RANGE)
}

/// Decode a contact key back to linear view depth.
pub(in crate::effects::shadows) fn contact_depth_from_key(key: f32) -> Option<f32> {
    if !key.is_finite() || !(0.0..=1.0).contains(&key) || key == 0.0 {
        return None;
    }
    Some(key * CONTACT_DEPTH_KEY_RANGE)
}

/// Resolve the full-resolution scene-depth texel addressed by a point sample.
///
/// Contact generation runs at half resolution. Its interpolated UV therefore
/// often lies on a full-resolution texel boundary; reconstruction must use
/// the center of the texel whose depth value the point sampler actually read.
pub(in crate::effects::shadows) fn point_sampled_texel_center(
    uv: [f32; 2],
    dimensions: [u32; 2],
) -> Option<[f32; 2]> {
    if dimensions.into_iter().any(|value| value == 0)
        || !uv.into_iter().all(f32::is_finite)
        || uv.into_iter().any(|value| !(0.0..1.0).contains(&value))
    {
        return None;
    }
    Some(std::array::from_fn(|axis| {
        let extent = dimensions[axis] as f32;
        ((uv[axis] * extent).floor() + 0.5) / extent
    }))
}

/// Bound quantization error while extrapolating a rasterized receiver plane.
///
/// Device depth is affine over one triangle, but every sampled value is
/// quantized. A gradient inferred from immediate neighbours can accumulate one
/// depth level of uncertainty per extrapolated pixel. A fixed one-level test
/// consequently classifies distant planar walls as detached occluders. The
/// returned bound grows only with the sampled footprint and the actual depth
/// precision reported by the provider.
pub(in crate::effects::shadows) fn contact_plane_raw_epsilon(
    geometric_epsilon: f32,
    sample_offset_pixels: [f32; 2],
    depth_levels: f32,
) -> Option<f32> {
    if !geometric_epsilon.is_finite()
        || geometric_epsilon < 0.0
        || !sample_offset_pixels.into_iter().all(f32::is_finite)
        || !depth_levels.is_finite()
        || depth_levels < 1.0
    {
        return None;
    }
    let quantization =
        (2.0 + sample_offset_pixels[0].abs() + sample_offset_pixels[1].abs()) / depth_levels;
    Some(geometric_epsilon.max(quantization))
}

/// Depth-aware contact visibility for one full-resolution receiver.
///
/// Only samples whose encoded depth owns that receiver may contribute. This
/// remains the CPU oracle for the compositor's same-frame bilateral weights.
pub(in crate::effects::shadows) fn contact_bilateral_visibility(
    receiver_depth: f32,
    samples: [[f32; 3]; 4],
) -> Option<f32> {
    if !receiver_depth.is_finite()
        || receiver_depth <= 0.0
        || !samples.iter().flatten().all(|value| value.is_finite())
        || samples.iter().any(|sample| sample[2] < 0.0)
    {
        return None;
    }
    let mut weighted_visibility = 0.0;
    let mut accepted_weight = 0.0;
    for [visibility, depth, weight] in samples {
        if contact_depths_match(receiver_depth, depth) {
            weighted_visibility += visibility.clamp(0.0, 1.0) * weight;
            accepted_weight += weight;
        }
    }
    (accepted_weight > 0.0).then(|| (weighted_visibility / accepted_weight).clamp(0.0, 1.0))
}

/// Resolve a deferred shadow-mask footprint without crossing receiver depth.
///
/// Each tuple is `(visibility, linear_depth, bilinear_weight)`. Directional,
/// contact, and local-light masks all use this ownership rule: reducing the
/// expensive visibility pass to half resolution is safe only when the final
/// reconstruction cannot import a shadow from a different wall or silhouette.
/// No history participates, so fast camera motion cannot leave a delayed mask.
pub(in crate::effects::shadows) fn deferred_mask_visibility(
    receiver_depth: f32,
    samples: [(f32, f32, f32); 4],
) -> Option<f32> {
    if !receiver_depth.is_finite()
        || receiver_depth <= 0.0
        || !samples
            .iter()
            .flat_map(|sample| [sample.0, sample.1, sample.2])
            .all(f32::is_finite)
        || samples.iter().any(|sample| sample.2 < 0.0)
    {
        return None;
    }
    let mut visibility = 0.0;
    let mut weight = 0.0;
    for (sample_visibility, sample_depth, sample_weight) in samples {
        if contact_depths_match(receiver_depth, sample_depth) {
            visibility += sample_visibility.clamp(0.0, 1.0) * sample_weight;
            weight += sample_weight;
        }
    }
    (weight > 0.0).then(|| (visibility / weight).clamp(0.0, 1.0))
}

/// Recover one receiver-depth key after additive local-light batches overlap.
///
/// Every scissored batch samples the same scene-depth texel, so its RGB light
/// energy may be added while alpha accumulates `(depth_key, batch_count)`.
/// Dividing the two keeps the receiver identity invariant under batching. A
/// raw additive depth key would instead scale with overlap count and reject a
/// perfectly valid receiver in the deferred compositor.
pub(in crate::effects::shadows) fn deferred_point_depth_key(
    accumulated_depth_key: f32,
    accumulated_batch_count: f32,
) -> Option<f32> {
    if !accumulated_depth_key.is_finite()
        || accumulated_depth_key < 0.0
        || !accumulated_batch_count.is_finite()
        || accumulated_batch_count <= 0.0
    {
        return None;
    }
    let key = accumulated_depth_key / accumulated_batch_count;
    key.is_finite().then_some(key)
}

/// Return whether a directional receiver requires the normal-offset retry.
///
/// This pure policy mirrors the shader branch so a completely self-shadowed
/// receiver cannot silently fall outside the executable regression suite.
pub(in crate::effects::shadows) fn directional_receiver_bias_is_required(
    initial_visibility: f32,
) -> bool {
    initial_visibility.is_finite() && initial_visibility < 0.98
}

/// Fixed screen-space workload for exact deferred shadow receivers.
///
/// Every output pixel owns an independent directional and local-light value.
/// This is intentionally full resolution: a reduced mask cannot encode two
/// surfaces or two visibility values that fall inside one 2x2 output block.
/// The plan owns no temporal history.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) struct DeferredReceiverPlan {
    /// Width of every visibility target.
    pub(in crate::effects::shadows) width: u32,
    /// Height of every visibility target.
    pub(in crate::effects::shadows) height: u32,
    /// Pixels which may execute directional EVSM/actor sampling.
    pub(in crate::effects::shadows) directional_pixels: u64,
    /// Pixels which may execute local-light cube sampling.
    pub(in crate::effects::shadows) point_pixels: u64,
    /// Temporal pixels retained between frames; always zero by contract.
    pub(in crate::effects::shadows) history_pixels: u64,
    /// Full-resolution pixels which sample a caster map.
    pub(in crate::effects::shadows) full_resolution_shadow_map_samples: u64,
}

impl DeferredReceiverPlan {
    /// Build the exact full-resolution receiver plan for a non-empty target.
    pub(in crate::effects::shadows) fn new(width: u32, height: u32) -> Option<Self> {
        if width == 0 || height == 0 {
            return None;
        }
        let pixels = u64::from(width) * u64::from(height);
        Some(Self {
            width,
            height,
            directional_pixels: pixels,
            point_pixels: pixels,
            history_pixels: 0,
            full_resolution_shadow_map_samples: pixels,
        })
    }
}

/// NVR contact-ray scale for one reconstructed view-space receiver.
pub(in crate::effects::shadows) fn contact_ray_scale(
    view_position: [f32; 3],
    camera_far: f32,
) -> Option<f32> {
    if !view_position.into_iter().all(f32::is_finite)
        || !camera_far.is_finite()
        || camera_far <= 0.0
        || view_position[2] <= 0.0
    {
        return None;
    }
    let radial_depth = view_position
        .into_iter()
        .map(|value| value * value)
        .sum::<f32>()
        .sqrt();
    Some((radial_depth / camera_far).clamp(0.0001, 1.0).powf(0.6))
}

/// Classify one screen-depth ray hit against its receiver plane.
///
/// A true blocker must be behind the marched point but separated from the
/// receiver plane. A depth sample from the receiver itself is self-occlusion,
/// which otherwise becomes a large camera-dependent patch on planar walls.
pub(in crate::effects::shadows) fn contact_sample_is_occluder(
    receiver: [f32; 3],
    receiver_normal: [f32; 3],
    marched: [f32; 3],
    sampled_scene: [f32; 3],
    thickness: f32,
) -> bool {
    if !receiver
        .into_iter()
        .chain(receiver_normal)
        .chain(marched)
        .chain(sampled_scene)
        .chain([thickness])
        .all(f32::is_finite)
        || thickness <= 0.0
    {
        return false;
    }
    let normal_length = receiver_normal
        .into_iter()
        .map(|value| value * value)
        .sum::<f32>()
        .sqrt();
    if !normal_length.is_finite() || normal_length <= 1.0e-6 {
        return false;
    }
    let plane_distance = (0..3)
        .map(|axis| (sampled_scene[axis] - receiver[axis]) * receiver_normal[axis] / normal_length)
        .sum::<f32>()
        .abs();
    let plane_epsilon = (receiver[2].abs() * 1.0e-5).max(0.5);
    let delta = marched[2] - sampled_scene[2];
    delta > 0.01 && delta < thickness && plane_distance > plane_epsilon
}

/// Return whether a directional-map projection lies inside its complete clip volume.
pub(in crate::effects::shadows) fn directional_projection_is_sampleable(ndc: [f32; 3]) -> bool {
    ndc.into_iter().all(f32::is_finite)
        && (-1.0..=1.0).contains(&ndc[0])
        && (-1.0..=1.0).contains(&ndc[1])
        && (0.0..=1.0).contains(&ndc[2])
}

/// Fixed fragment workload of the full-resolution contact producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::effects::shadows) struct ContactConsumerWork {
    /// Additional fullscreen draw count before the shared compositor.
    pub(in crate::effects::shadows) passes: u32,
    /// Executed scene-depth reads per output pixel.
    pub(in crate::effects::shadows) texture_samples: u32,
}

/// Return the contact pass topology paired with the embedded shaders.
pub(in crate::effects::shadows) const fn contact_consumer_work() -> ContactConsumerWork {
    ContactConsumerWork {
        passes: 1,
        // Receiver depth, two light-opposed plane neighbours, and four NVR
        // ray taps. The same-frame cross filter runs inside the already-owned
        // source compositor instead of writing a second fullscreen target.
        texture_samples: 7,
    }
}

/// Native directional-light energy which competes with a replacement point light.
///
/// The values remain in Fallout's native light-color domain. Point accumulation
/// consumes `NiLight::Diff * Dimmer` in that same domain, so decoding only the
/// sun as linear RGB would make the relative-energy comparison inconsistent.
/// The final ratio is dimensionless and is applied to the linearized framebuffer.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(in crate::effects::shadows) struct SunCompetition {
    direction: [f32; 3],
    color: [f32; 3],
    daylight: f32,
}

impl SunCompetition {
    /// Validate and normalize one native sun snapshot.
    ///
    /// Small negative weather-interpolation residue is clamped to zero. Invalid
    /// vectors or non-finite values are rejected rather than reaching shader
    /// constants; callers should fall back to [`SunCompetition::default`], which
    /// preserves the established nighttime point-shadow equation.
    pub(in crate::effects::shadows) fn from_native(
        direction: [f32; 3],
        color: [f32; 3],
        daylight: f32,
    ) -> Option<Self> {
        if !direction
            .into_iter()
            .chain(color)
            .chain([daylight])
            .all(f32::is_finite)
        {
            return None;
        }
        let length_squared = direction.into_iter().map(|axis| axis * axis).sum::<f32>();
        if !length_squared.is_finite() || length_squared <= 1.0e-8 {
            return None;
        }
        let inverse_length = length_squared.sqrt().recip();
        Some(Self {
            direction: direction.map(|axis| axis * inverse_length),
            color: color.map(|channel| channel.max(0.0)),
            daylight: daylight.clamp(0.0, 1.0),
        })
    }

    /// Return the two pixel-constant rows consumed by the exterior compositor.
    pub(in crate::effects::shadows) fn shader_constants(self) -> [[f32; 4]; 2] {
        [
            [
                self.direction[0],
                self.direction[1],
                self.direction[2],
                self.daylight,
            ],
            [self.color[0], self.color[1], self.color[2], 0.0],
        ]
    }

    fn receiver_energy(self, normal: [f32; 3]) -> Option<[f32; 3]> {
        if self.daylight <= 0.0 || self.color.into_iter().all(|channel| channel <= 0.0) {
            return Some([0.0; 3]);
        }
        if !normal.into_iter().all(f32::is_finite) {
            return None;
        }
        let length_squared = normal.into_iter().map(|axis| axis * axis).sum::<f32>();
        if !length_squared.is_finite() || length_squared <= 1.0e-8 {
            return None;
        }
        let inverse_length = length_squared.sqrt().recip();
        let facing = normal
            .into_iter()
            .zip(self.direction)
            .map(|(axis, sun)| axis * inverse_length * sun)
            .sum::<f32>()
            .clamp(0.0, 1.0);
        Some(self.color.map(|channel| channel * self.daylight * facing))
    }
}

/// Apply cube-proven dynamic occlusion without a directional-light owner.
///
/// The accumulator's absolute point-light estimate cannot be calibrated to
/// Fallout's material shaders, but its deficit and total use the same analytic
/// scale. Their per-channel ratio is therefore the stable quantity transferred
/// to native scene radiance. Darkness zero is exact identity; darkness one and
/// complete occlusion may reach black. The surface share is bounded to one
/// linear white so a saturated highlight retains its excess radiance.
pub(in crate::effects::shadows) fn point_only_shadow_radiance(
    source_linear: [f32; 3],
    receiver: bool,
    point_total: [f32; 3],
    point_deficit: [f32; 3],
    point_darkness: f32,
) -> Option<[f32; 3]> {
    if !source_linear
        .into_iter()
        .chain(point_total)
        .chain(point_deficit)
        .chain([point_darkness])
        .all(f32::is_finite)
        || source_linear.into_iter().any(|channel| channel < 0.0)
    {
        return None;
    }
    if !receiver {
        return Some(source_linear);
    }
    let darkness = point_darkness.clamp(0.0, 1.0);
    let shadowed = std::array::from_fn(|axis| {
        let total = point_total[axis].max(0.0);
        let occluded_fraction = if total > 1.0e-5 {
            (point_deficit[axis].max(0.0) / total).clamp(0.0, 1.0)
        } else {
            0.0
        };
        source_linear[axis] * (1.0 - darkness * occluded_fraction).clamp(0.0, 1.0)
    });
    Some(preserve_point_highlights(source_linear, shadowed))
}

/// Apply exterior dynamic occlusion while preserving competing native sunlight.
///
/// The accumulator estimates selected point-light energy and its cube-proven
/// occluded subset on one matched scale. Native directional color, daylight,
/// and the receiver's Lambert term provide a competing direct-light estimate:
///
/// `point_share * occluded_share = point_total / (point_total + sun) * deficit / point_total`
///
/// which reduces to `deficit / (point_total + sun)`. At night, on a sun
/// backface, or when native sky data is unavailable, `sun` is exactly zero and
/// this function is identical to [`point_only_shadow_radiance`]. This is not a
/// sun-visibility estimate: without directional maps OMV cannot determine
/// whether geometry outside the screen blocks the native sun.
pub(in crate::effects::shadows) fn exterior_point_shadow_radiance(
    source_linear: [f32; 3],
    receiver: bool,
    receiver_normal: [f32; 3],
    sun: SunCompetition,
    point_total: [f32; 3],
    point_deficit: [f32; 3],
    point_darkness: f32,
) -> Option<[f32; 3]> {
    let baseline = point_only_shadow_radiance(
        source_linear,
        receiver,
        point_total,
        point_deficit,
        point_darkness,
    )?;
    if !receiver {
        return Some(baseline);
    }
    let sun_energy = sun.receiver_energy(receiver_normal)?;
    if sun_energy.into_iter().all(|channel| channel <= 0.0) {
        return Some(baseline);
    }

    let darkness = point_darkness.clamp(0.0, 1.0);
    let shadowed = std::array::from_fn(|axis| {
        let total = point_total[axis].max(0.0);
        let occluded_fraction = if total > 1.0e-5 {
            (point_deficit[axis].max(0.0) / (total + sun_energy[axis]).max(1.0e-5)).clamp(0.0, 1.0)
        } else {
            0.0
        };
        source_linear[axis] * (1.0 - darkness * occluded_fraction).clamp(0.0, 1.0)
    });
    Some(preserve_point_highlights(source_linear, shadowed))
}

/// Keep the over-white residual at the source hue. Only the common RGB
/// component can transition a point-light receiver to full HDR protection.
fn preserve_point_highlights(source: [f32; 3], shadowed: [f32; 3]) -> [f32; 3] {
    let peak = source.into_iter().fold(1.0_f32, f32::max);
    let common = source.into_iter().fold(f32::INFINITY, f32::min);
    let share = (1.0 - hdr_protection(common)) / peak;
    std::array::from_fn(|axis| shadowed[axis] + (source[axis] - shadowed[axis]) * (1.0 - share))
}

fn hdr_protection(energy: f32) -> f32 {
    let t = ((energy - 1.0) / 0.15).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Directional composition retains the peak-based HDR safeguard.
fn preserve_hdr_source(source_linear: [f32; 3], shadowed: [f32; 3]) -> [f32; 3] {
    let peak = source_linear.into_iter().fold(0.0_f32, f32::max);
    let emitter = hdr_protection(peak);
    std::array::from_fn(|axis| shadowed[axis] + (source_linear[axis] - shadowed[axis]) * emitter)
}

/// Compose shadow-owned radiance while preserving unrelated source energy.
///
/// `receiver` is false for clear/far-sky pixels. Directional visibility owns a
/// multiplicative surface term. `point_total` identifies the source-owned
/// local-light model, and `point_deficit` is the subset proven occluded by a
/// cube. Interiors transfer only the dimensionless deficit/total fraction to
/// native radiance. At maximum darkness a fully occluded ordinary receiver may
/// reach zero. Common over-white RGB energy protects bright lamp cores.
/// Exteriors retain source-owned local energy after directional attenuation so
/// a Pip-Boy or lamp cannot be shadowed by the sun. HDR energy transitions to
/// full source preservation between one and 1.15, avoiding a hard temporal
/// discontinuity while remaining stricter than NVR's "re-add values above
/// one" rule.
pub(in crate::effects::shadows) fn source_owned_shadow_radiance(
    source_linear: [f32; 3],
    receiver: bool,
    scene: SceneKind,
    directional_visibility: f32,
    directional_darkness: f32,
    point_total: [f32; 3],
    point_deficit: [f32; 3],
    point_darkness: f32,
) -> Option<[f32; 3]> {
    if !source_linear
        .into_iter()
        .chain(point_total)
        .chain(point_deficit)
        .chain([directional_visibility, directional_darkness, point_darkness])
        .all(f32::is_finite)
        || source_linear.into_iter().any(|channel| channel < 0.0)
    {
        return None;
    }
    if !receiver {
        return Some(source_linear);
    }
    if scene == SceneKind::Interior {
        return point_only_shadow_radiance(
            source_linear,
            true,
            point_total,
            point_deficit,
            point_darkness,
        );
    }
    let directional =
        1.0 - directional_darkness.clamp(0.0, 1.0) * (1.0 - directional_visibility.clamp(0.0, 1.0));
    let shadowed: [f32; 3] = std::array::from_fn(|axis| {
        // The native framebuffer is the authority for how much energy exists.
        // Capping both estimates prevents an approximate replacement-light
        // model from subtracting ambient or creating energy.
        let owned_local = point_total[axis].max(0.0).min(source_linear[axis]);
        let deficit = point_deficit[axis].max(0.0).min(owned_local);
        let mixed = (source_linear[axis] * directional + owned_local * (1.0 - directional)
            - deficit * point_darkness.clamp(0.0, 1.0))
        .max(0.0);
        if directional_darkness > 0.0 {
            // Analytic NVR point attenuation is an estimate, while the native
            // framebuffer is authoritative. An overestimate may remove local
            // energy down to the sun-only result, never through that result
            // into ambient/emissive ownership.
            mixed.max(source_linear[axis] * directional)
        } else {
            mixed
        }
    });
    Some(preserve_hdr_source(source_linear, shadowed))
}

/// Apply NVR's receiver-side normal offset before directional projection.
///
/// Grazing surfaces need a larger offset than faces aimed at the sun. This is
/// a receiver correction, not a producer depth bias: a global map-space bias
/// cannot preserve the same world-space separation across four cascade radii.
pub(in crate::effects::shadows) fn directional_receiver_position(
    position: [f32; 3],
    normal: [f32; 3],
    sun_direction: [f32; 3],
) -> Option<[f32; 3]> {
    if !position.into_iter().all(f32::is_finite)
        || !normal.into_iter().all(f32::is_finite)
        || !sun_direction.into_iter().all(f32::is_finite)
    {
        return None;
    }
    let normalize = |value: [f32; 3]| {
        let length_squared = value.into_iter().map(|axis| axis * axis).sum::<f32>();
        (length_squared.is_finite() && length_squared > 1.0e-12)
            .then(|| value.map(|axis| axis / length_squared.sqrt()))
    };
    let normal = normalize(normal)?;
    let sun = normalize(sun_direction)?;
    let facing = normal
        .into_iter()
        .zip(sun)
        .map(|(left, right)| left * right)
        .sum::<f32>();
    let scale = (1.0 - facing).clamp(0.0, 1.0);
    Some(std::array::from_fn(|axis| {
        position[axis] + normal[axis] * scale
    }))
}

/// Return whether a sampled hardware depth belongs to rendered geometry.
///
/// Fallout clears ordinary and reversed world-depth targets to opposite
/// endpoints. Linearizing either endpoint fabricates a far-plane position;
/// treating that position as geometry fabricates a far-plane receiver and can
/// turn sky or disocclusion pixels into false shadows.
pub(in crate::effects::shadows) fn depth_sample_is_geometry(
    raw_depth: f32,
    endpoint_epsilon: f32,
) -> bool {
    raw_depth.is_finite()
        && endpoint_epsilon.is_finite()
        && endpoint_epsilon > 0.0
        && endpoint_epsilon < 0.5
        && raw_depth > endpoint_epsilon
        && raw_depth < 1.0 - endpoint_epsilon
}

/// Return whether light rotation has displaced a cached projection by more
/// than half a shadow texel.
///
/// For a cascade sphere of radius `r`, the chord between two unit light
/// vectors moves an extremal caster by at most `chord * r`. One texel spans
/// `2r / resolution`, so the radius cancels and the half-texel threshold is
/// exactly `chord > 1 / resolution`. Comparing with the light direction that
/// owns each cached map prevents small per-frame changes from accumulating
/// forever against a newer, unrelated direction.
pub(in crate::effects::shadows) fn sun_projection_needs_refresh(
    cached_direction: [f32; 3],
    current_direction: [f32; 3],
    resolution: u32,
) -> bool {
    if resolution == 0
        || !cached_direction.into_iter().all(f32::is_finite)
        || !current_direction.into_iter().all(f32::is_finite)
    {
        return true;
    }
    let normalize = |value: [f32; 3]| {
        let length_squared = value.into_iter().map(|axis| axis * axis).sum::<f32>();
        (length_squared.is_finite() && length_squared > 1.0e-12)
            .then(|| value.map(|axis| axis / length_squared.sqrt()))
    };
    let (Some(cached), Some(current)) = (normalize(cached_direction), normalize(current_direction))
    else {
        return true;
    };
    let chord_squared = cached
        .into_iter()
        .zip(current)
        .map(|(left, right)| (left - right) * (left - right))
        .sum::<f32>();
    chord_squared > (1.0 / resolution as f32).powi(2)
}

/// Decide whether one retained cascade can still cover the current receiver.
///
/// `cached_center` and `current_center` are absolute world-space sphere
/// centers. The cached radius includes its producer guard band, while
/// `current_receiver_radius` is the unguarded sphere containing the current
/// frustum slice. The map remains usable only when it contains that complete
/// slice and its light direction has drifted by no more than half a texel.
pub(in crate::effects::shadows) fn retained_cascade_needs_refresh(
    cached_center: [f32; 3],
    cached_radius: f32,
    current_center: [f32; 3],
    current_receiver_radius: f32,
    cached_sun: [f32; 3],
    current_sun: [f32; 3],
    resolution: u32,
) -> bool {
    if !cached_center.into_iter().all(f32::is_finite)
        || !current_center.into_iter().all(f32::is_finite)
        || !cached_radius.is_finite()
        || !current_receiver_radius.is_finite()
        || cached_radius <= 0.0
        || current_receiver_radius <= 0.0
    {
        return true;
    }
    let center_delta = cached_center
        .into_iter()
        .zip(current_center)
        .map(|(cached, current)| (cached - current) * (cached - current))
        .sum::<f32>()
        .sqrt();
    // Preserve one percent of the producer guard for floating-point and
    // half-texel boundary uncertainty. It is not an extra reuse margin.
    center_delta + current_receiver_radius > cached_radius * 0.99
        || sun_projection_needs_refresh(cached_sun, current_sun, resolution)
}

/// Urgency of one retained-cascade refresh.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(in crate::effects::shadows) struct RetainedCascadeRefresh {
    /// The current receiver no longer fits in the cached projection.
    pub(in crate::effects::shadows) mandatory: bool,
    /// The map is still safe to sample but should be refreshed soon.
    pub(in crate::effects::shadows) quality: bool,
}

/// Classify retained-map refresh work without conflating validity and quality.
///
/// Receiver containment is mandatory; approaching the guard edge and a
/// half-texel sun drift are quality work which may be distributed across
/// presentations. This preserves valid coverage while preventing camera yaw
/// from submitting four expensive maps in one frame.
#[allow(clippy::too_many_arguments)]
pub(in crate::effects::shadows) fn retained_cascade_refresh(
    cached_center: [f32; 3],
    cached_radius: f32,
    current_center: [f32; 3],
    current_receiver_radius: f32,
    cached_sun: [f32; 3],
    current_sun: [f32; 3],
    resolution: u32,
) -> RetainedCascadeRefresh {
    if !cached_center.into_iter().all(f32::is_finite)
        || !current_center.into_iter().all(f32::is_finite)
        || !cached_radius.is_finite()
        || !current_receiver_radius.is_finite()
        || cached_radius <= 0.0
        || current_receiver_radius <= 0.0
    {
        return RetainedCascadeRefresh {
            mandatory: true,
            quality: false,
        };
    }
    let center_delta = cached_center
        .into_iter()
        .zip(current_center)
        .map(|(cached, current)| (cached - current) * (cached - current))
        .sum::<f32>()
        .sqrt();
    let extent = center_delta + current_receiver_radius;
    let mandatory = extent > cached_radius * 0.99;
    // Start a bounded refresh while roughly half of the six-percent producer
    // guard is still available. That gives the scheduler several presentation
    // epochs to update all four maps before any cached projection becomes
    // unsafe, even during a fast camera yaw.
    let approaches_guard = extent > cached_radius * 0.965;
    let sun_drift = sun_projection_needs_refresh(cached_sun, current_sun, resolution);
    RetainedCascadeRefresh {
        mandatory,
        quality: !mandatory && (approaches_guard || sun_drift),
    }
}

/// Admit one directional receiver only inside the published cascade range.
///
/// Native sky meshes may write a finite, non-clear depth, so rejecting depth
/// endpoints alone is insufficient. The linearized receiver must also be a
/// finite positive point strictly inside the outer cascade split.
pub(in crate::effects::shadows) fn shadow_receiver_is_valid(
    raw_depth: f32,
    view_depth: f32,
    outer_cascade_far: f32,
    endpoint_epsilon: f32,
) -> bool {
    depth_sample_is_geometry(raw_depth, endpoint_epsilon)
        && view_depth.is_finite()
        && outer_cascade_far.is_finite()
        && view_depth > 0.0
        && outer_cascade_far > 0.0
        && view_depth < outer_cascade_far
}

/// Classify native opaque-world depth independently of shadow distance.
///
/// FNV sky meshes can write a finite depth at the camera far plane. The
/// shared opaque-world convention treats the last 1.5 percent of view depth
/// as sky/background, matching OMV sun visibility and keeping a Pip-Boy or
/// point light from turning finite-depth sky into a receiver.
pub(in crate::effects::shadows) fn shadow_receiver_is_world_surface(
    raw_depth: f32,
    view_depth: f32,
    camera_far: f32,
    endpoint_epsilon: f32,
) -> bool {
    depth_sample_is_geometry(raw_depth, endpoint_epsilon)
        && view_depth.is_finite()
        && camera_far.is_finite()
        && view_depth > 0.0
        && camera_far > 0.0
        && view_depth < camera_far * 0.985
}

/// Bound NVR's screen-depth contact ray to the live camera depth range.
///
/// Contact evidence is independent of cascade partitioning and remains useful
/// beyond the last map. The camera far plane is the largest reconstructable
/// depth; clamping to a near split (roughly 212 units at defaults) made the
/// configured 180,000-unit effect functionally disappear.
pub(in crate::effects::shadows) fn effective_contact_distance(
    configured_distance: f32,
    camera_far: f32,
) -> Option<f32> {
    if !configured_distance.is_finite()
        || !camera_far.is_finite()
        || configured_distance <= 0.0
        || camera_far <= 0.0
    {
        return None;
    }
    Some(configured_distance.min(camera_far))
}

/// Combine map and contact evidence without coupling their distance ranges.
pub(in crate::effects::shadows) fn directional_contact_visibility(
    view_depth: f32,
    outer_map_distance: f32,
    map_visibility: f32,
    contact_visibility: Option<f32>,
) -> Option<f32> {
    if ![view_depth, outer_map_distance, map_visibility]
        .into_iter()
        .all(f32::is_finite)
        || view_depth <= 0.0
        || outer_map_distance <= 0.0
        || contact_visibility.is_some_and(|value| !value.is_finite())
    {
        return None;
    }
    let map = if view_depth < outer_map_distance {
        map_visibility.clamp(0.0, 1.0)
    } else {
        1.0
    };
    Some(contact_visibility.map_or(map, |contact| map.min(contact.clamp(0.0, 1.0))))
}

/// Cumulative screen-depth ray positions emitted by modern NVR.
///
/// NVR advances its second sample from the first, then carries that position
/// into the next pair. The four actual comparisons are therefore at one,
/// three, six, and ten base steps, not one through four. Keeping these values
/// in the native upload contract makes the shader behavior directly testable.
pub(in crate::effects::shadows) const fn nvr_contact_sample_offsets() -> [f32; 4] {
    [1.0, 3.0, 6.0, 10.0]
}

/// Weight point-shadow subtraction without changing analytic light energy.
///
/// The compositor divides occluded energy by total local-light energy. Exact
/// origin rejection, discovery, and influence-edge fades therefore belong only
/// to the occluded numerator; multiplying the denominator by the same value
/// cancels the fade and recreates a hard shadow boundary. The outer envelope
/// starts at 80% of the native receiver radius and reaches zero at its edge.
pub(in crate::effects::shadows) fn local_light_shadow_weight(
    normalized_receiver_distance: f32,
    discovery_weight: f32,
) -> Option<f32> {
    if !normalized_receiver_distance.is_finite()
        || !discovery_weight.is_finite()
        || normalized_receiver_distance < 0.0
        || !(0.0..=1.0).contains(&discovery_weight)
    {
        return None;
    }
    if normalized_receiver_distance <= 1.0e-6 {
        return Some(0.0);
    }
    let edge = ((1.0 - normalized_receiver_distance) / 0.2).clamp(0.0, 1.0);
    let edge = edge * edge * (3.0 - 2.0 * edge);
    Some(edge * discovery_weight)
}

/// Model the point accumulator's energy ownership for one scalar channel.
///
/// Native direct-light energy is the denominator used by the compositor and
/// must not be faded with OMV's presentation weight. Only cube-proven
/// occluded energy belongs in the subtractable numerator. Keeping this oracle
/// numeric prevents a fade from appearing correct in source while cancelling
/// out of `deficit / total` at runtime.
pub(in crate::effects::shadows) fn local_light_shadow_energy(
    contribution: f32,
    visibility: f32,
    shadow_weight: f32,
) -> Option<(f32, f32)> {
    if ![contribution, visibility, shadow_weight]
        .into_iter()
        .all(f32::is_finite)
        || contribution < 0.0
        || !(0.0..=1.0).contains(&visibility)
        || !(0.0..=1.0).contains(&shadow_weight)
    {
        return None;
    }
    Some((
        contribution,
        contribution * (1.0 - visibility) * shadow_weight,
    ))
}

/// Merge retained world depth with an optional animated caster depth.
///
/// A point-light shadow map represents the nearest occluder on each light ray,
/// not the nearest animated occluder. `None` therefore preserves static depth
/// exactly. This is the CPU oracle for the point-cube pixel shader and for the
/// publication sequencing contract below.
pub(in crate::effects::shadows) fn point_caster_depth(
    static_depth: f32,
    animated_depth: Option<f32>,
) -> Option<f32> {
    if !static_depth.is_finite() || !(0.0..=1.0).contains(&static_depth) {
        return None;
    }
    match animated_depth {
        Some(animated) if animated.is_finite() && (0.0..=1.0).contains(&animated) => {
            Some(static_depth.min(animated))
        }
        Some(_) => None,
        None => Some(static_depth),
    }
}

/// Evaluate one normalized point-shadow depth comparison.
///
/// The bias is receiver-owned and scales with normalized cube distance in the
/// shader. Invalid values fail closed instead of silently manufacturing a lit
/// or shadowed receiver in tests which model the production equation.
pub(in crate::effects::shadows) fn point_shadow_visibility(
    caster_depth: f32,
    receiver_depth: f32,
    normalized_bias: f32,
) -> Option<f32> {
    if ![caster_depth, receiver_depth, normalized_bias]
        .into_iter()
        .all(f32::is_finite)
        || !(0.0..=1.0).contains(&caster_depth)
        || !(0.0..=1.0).contains(&receiver_depth)
        || normalized_bias < 0.0
    {
        return None;
    }
    if caster_depth <= 0.0 || caster_depth >= 1.0 {
        return Some(1.0);
    }
    Some(
        if caster_depth + normalized_bias * receiver_depth >= receiver_depth {
            1.0
        } else {
            0.0
        },
    )
}

/// Advance one physical cube slot's admission transition.
///
/// Stable identities retain their original start time across publication.
/// Replacing a slot starts at zero shadow weight; the consumer carries the
/// returned start time forward and evaluates later presentation frames. Native
/// scene lighting remains untouched while the new occlusion fades in.
pub(in crate::effects::shadows) fn point_shadow_transition(
    previous_identity: usize,
    previous_start_millis: u64,
    identity: usize,
    now_millis: u64,
    duration_millis: u64,
) -> Option<(usize, u64, f32)> {
    if identity == 0 {
        return None;
    }
    let start = if previous_identity == identity {
        previous_start_millis.min(now_millis)
    } else {
        now_millis
    };
    let weight = point_shadow_elapsed_weight(start, now_millis, duration_millis);
    Some((identity, start, weight))
}

fn point_shadow_elapsed_weight(start_millis: u64, now_millis: u64, duration_millis: u64) -> f32 {
    let start = start_millis.min(now_millis);
    let elapsed = now_millis.saturating_sub(start);
    // A zero duration is a valid defensive input even though persisted values
    // are sanitized above zero. Treat it as an immediate transition instead
    // of dividing by zero or requiring every future caller to duplicate the
    // same guard.
    let t = if duration_millis == 0 {
        1.0
    } else {
        (elapsed as f32 / duration_millis as f32).clamp(0.0, 1.0)
    };
    t * t * (3.0 - 2.0 * t)
}

/// Evaluate all frame-local presentation fades for one retained point cube.
///
/// Cube production may remain idle for a stationary practical light, so its
/// transition must advance at consumer cadence. Discovery distance is also
/// camera-relative and belongs to the current consumer frame rather than the
/// older camera which last refreshed or republished the cube. The producer's
/// last completed transition sample is a lower bound: a consumer clock sample
/// must not make already visible occlusion disappear. Native light energy
/// remains immediate; this weight affects only cube-proven occlusion.
pub(in crate::effects::shadows) fn point_shadow_presentation_weight(
    relative_position: [f32; 3],
    radius: f32,
    camera_forward: [f32; 3],
    max_distance: f32,
    producer_transition_fade: f32,
    transition_start_millis: u64,
    now_millis: u64,
    duration_millis: u64,
) -> Option<f32> {
    let discovery =
        point_light_distance_fade(relative_position, radius, camera_forward, max_distance)?;
    let elapsed_transition =
        point_shadow_elapsed_weight(transition_start_millis, now_millis, duration_millis);
    Some(discovery * elapsed_transition.max(producer_transition_fade.clamp(0.0, 1.0)))
}
