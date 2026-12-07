//! Copy native light inputs and build bounded consumer records for a coherent epoch.

use super::*;

pub(super) unsafe fn capture_shadow(
    shadow_scene_light: *mut u8,
    device_identity: usize,
) -> Option<CapturedShadow> {
    if device_identity == 0 {
        return None;
    }
    validate_memory_range_for_epoch(
        capture_validation_epoch(),
        shadow_scene_light.cast(),
        SHADOW_SCENE_LIGHT_SIZE,
    )
    .ok()?;
    if unsafe { read_at_unchecked::<u8>(shadow_scene_light, SHADOW_POSITIONAL_OFFSET) } == 0 {
        return None;
    }
    let native_light =
        unsafe { read_at_unchecked::<*mut u8>(shadow_scene_light, SHADOW_NATIVE_LIGHT_OFFSET) };
    validate_memory_range_for_epoch(
        capture_validation_epoch(),
        native_light.cast(),
        NATIVE_LIGHT_SIZE,
    )
    .ok()?;
    let rendered_texture =
        unsafe { read_at_unchecked::<*mut u8>(shadow_scene_light, SHADOW_RENDERED_TEXTURE_OFFSET) };

    // One whole-record validation above proves all three contiguous matrices.
    // Copy each with one unaligned aggregate load and validate finiteness;
    // the former implementation issued 48 VirtualQuery calls per shadow.
    let shadow_matrix =
        unsafe { read_matrix4_unchecked(shadow_scene_light, SHADOW_MATRIX_OFFSET)? };
    let shadow_view_matrix =
        unsafe { read_matrix4_unchecked(shadow_scene_light, SHADOW_VIEW_MATRIX_OFFSET)? };
    let shadow_projection_matrix =
        unsafe { read_matrix4_unchecked(shadow_scene_light, SHADOW_PROJECTION_MATRIX_OFFSET)? };
    let retention_span = crate::graphics_diagnostics::span(
        crate::graphics_diagnostics::Interval::NativeShadowRetention,
    );
    let resolved = unsafe { resolve_texture_chain(rendered_texture)? };
    if resolved.device_identity != device_identity {
        return None;
    }
    let texture = unsafe { Texture9::retain_raw(resolved.raw_texture).ok()? };
    drop(retention_span);
    Some(CapturedShadow {
        native_light_identity: native_light as usize,
        shadow: LocalShadow {
            values: LocalShadowValues {
                _shadow_matrix: shadow_matrix,
                shadow_view_matrix,
                shadow_projection_matrix,
                format: resolved.format,
            },
            _texture: LocalShadowTexture::from_native(&texture),
            _device_identity: device_identity,
        },
    })
}

/// Copy the manager-owned local-light inventory into one reusable scalar frame.
///
/// # Safety
///
/// Must run inside the serialized common-shadow transaction while the manager,
/// its linked list, and every referenced light remain alive.
pub(crate) unsafe fn capture_scene_light_frame(
    diagnostics_active: bool,
    _refresh_after_native_prefix: bool,
    scene_identity: unsafe fn() -> Option<(usize, u8)>,
) -> Option<SceneLightFrameLease> {
    let render_epoch = crate::lifecycle::render_epoch();
    let device_identity = crate::backend::d3d_device_ptr()? as usize;
    let device_generation = crate::lifecycle::d3d_device_generation();
    let (cell_identity, scene_kind) = unsafe { scene_identity() }?;
    let mut frame = {
        let mut staging = STAGING.try_lock()?;
        staging
            .scene_frame
            .take()
            .or_else(|| staging.spare_scene_frame.take())?
    };
    frame.clear();
    frame.render_epoch = render_epoch;
    frame.device_identity = device_identity;
    frame.device_generation = device_generation;
    frame.cell_identity = cell_identity;
    frame.scene_kind = scene_kind;

    record_diagnostic(&CAPTURE_TRAVERSALS, 1, diagnostics_active);
    let traversal_span = crate::graphics_diagnostics::span(
        crate::graphics_diagnostics::Interval::SceneLightTraversal,
    );
    let getter: ShadowSceneManagerGetterFn = unsafe { transmute(SHADOW_SCENE_MANAGER_GETTER_ADDR) };
    let manager = unsafe { getter(0) };
    if (manager as usize) >= 0x1_0000 {
        let cached_count = unsafe { read_at_unchecked::<u32>(manager, SCENE_LIGHT_COUNT_OFFSET) };
        let node = unsafe { read_at_unchecked::<*mut u8>(manager, SCENE_LIGHT_LIST_OFFSET) };
        unsafe {
            capture_scene_light_frame_chain(
                &mut frame,
                node,
                cached_count as usize,
                diagnostics_active,
            );
        }
    }
    drop(traversal_span);
    crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::SceneLightTraversal, 1);
    Some(SceneLightFrameLease { frame: Some(frame) })
}

/// Fill a canonical frame from the manager's null-terminated light chain.
///
/// # Safety
///
/// `node` must belong to the current serialized common-shadow transaction.
/// Every reachable list node, `ShadowSceneLight`, and native light must remain
/// alive until this bounded traversal returns.
unsafe fn capture_scene_light_frame_chain(
    frame: &mut SceneLightFrame,
    mut node: *mut u8,
    cached_count: usize,
    diagnostics_active: bool,
) {
    frame.clear();
    let mut scanned = 0usize;
    while !node.is_null() && scanned < MAX_SCENE_LIGHT_SCAN {
        let next = unsafe { read_at_unchecked::<*mut u8>(node, LIST_NODE_NEXT_OFFSET) };
        let shadow_scene_light =
            unsafe { read_at_unchecked::<*mut u8>(node, LIST_NODE_VALUE_OFFSET) };
        if !shadow_scene_light.is_null()
            && let Some(light) = unsafe { capture_scene_light_record(shadow_scene_light) }
        {
            frame.lights[frame.count] = light;
            frame.count += 1;
        }
        node = next;
        scanned += 1;
    }
    frame.complete = node.is_null();
    if !frame.complete {
        let overflow = cached_count
            .saturating_sub(scanned)
            .max(1)
            .min(u32::MAX as usize) as u32;
        record_diagnostic(&OVERFLOW_LIGHTS, overflow, diagnostics_active);
        if !OVERFLOW_WARNED.swap(true, Ordering::Relaxed) {
            log::warn!(
                "[ATMOSPHERE LOCAL] Scene light chain exceeded {MAX_SCENE_LIGHT_SCAN} nodes; publishing the bounded prefix for screen-space local lights"
            );
        }
    } else {
        OVERFLOW_WARNED.store(false, Ordering::Relaxed);
    }
}

/// Copy source-owned scalar fields without applying any consumer policy.
///
/// # Safety
///
/// `shadow_scene_light` and its native light must remain live for the current
/// common-shadow transaction.
unsafe fn capture_scene_light_record(shadow_scene_light: *mut u8) -> Option<SceneLight> {
    let native_light =
        unsafe { read_at_unchecked::<*mut u8>(shadow_scene_light, SHADOW_NATIVE_LIGHT_OFFSET) };
    // The manager's scene chain is the source inventory. A source-off light is
    // rejected by its zero radiance below; `APP_CULLED` at `NiAVObject +0x30`
    // is a transient culling result and cannot remove a live scene light.
    if native_light.is_null() {
        return None;
    }
    let light = SceneLight {
        native_light_identity: native_light as usize,
        effect_type: unsafe {
            read_at_unchecked::<u8>(native_light, NATIVE_LIGHT_EFFECT_TYPE_OFFSET)
        },
        ambient: unsafe { read_at_unchecked::<u8>(shadow_scene_light, SHADOW_AMBIENT_OFFSET) } != 0,
        position: unsafe { read_vec3_unchecked(native_light, NATIVE_LIGHT_POSITION_OFFSET) },
        diffuse: unsafe { read_vec3_unchecked(native_light, NATIVE_LIGHT_COLOR_OFFSET) },
        dimmer: unsafe { read_at_unchecked(native_light, NATIVE_LIGHT_DIMMER_OFFSET) },
        radius: unsafe { read_at_unchecked(native_light, NATIVE_LIGHT_RADIUS_OFFSET) },
        lod_dimmer: unsafe { read_at_unchecked(shadow_scene_light, SHADOW_TRANSITION_OFFSET) },
        fade: unsafe { read_at_unchecked(shadow_scene_light, SHADOW_FADE_OFFSET) },
    };
    (light.native_light_identity != 0
        && light.position.into_iter().all(f32::is_finite)
        && light.diffuse.into_iter().all(f32::is_finite)
        && light.dimmer.is_finite()
        && light.radius.is_finite()
        && light.radius > 0.1)
        .then_some(light)
}

#[cfg(test)]
pub(super) struct SceneLightCapture {
    pub(super) ranked: [Option<RankedSceneLight>; LOCAL_LIGHT_CAPACITY],
    terrain_lights: [Option<RankedTerrainSceneLight>; TERRAIN_LIGHT_CAPACITY],
}

#[cfg(test)]
impl Default for SceneLightCapture {
    fn default() -> Self {
        Self {
            ranked: [None; LOCAL_LIGHT_CAPACITY],
            terrain_lights: [None; TERRAIN_LIGHT_CAPACITY],
        }
    }
}

/// Capture the complete bounded manager light chain owned by the render transaction.
///
/// Fallout's native consumers follow `ShadowSceneNode + 0xB4` until the null
/// terminator. The cached count at `+0xBC` is advisory and can lag the linked
/// chain while another graphics replacement owns native shadow staging. Using
/// it as a loop bound drops every atmosphere light when the cache is zero.
///
/// # Safety
///
/// `node` must be the first node of the scene manager chain owned by the
/// current common-shadow transaction. Every reachable node and light record
/// must remain alive until this bounded traversal returns.
#[cfg(test)]
pub(super) unsafe fn capture_scene_light_chain(
    node: *mut u8,
    cached_count: usize,
    camera: Option<crate::backend::CameraFrame>,
    capture_atmosphere: bool,
    capture_terrain: bool,
    diagnostics_active: bool,
) -> SceneLightCapture {
    let mut frame = SceneLightFrame::default();
    unsafe {
        capture_scene_light_frame_chain(&mut frame, node, cached_count, diagnostics_active);
    }
    let mut capture = SceneLightCapture::default();
    if capture_atmosphere && let Some(camera) = camera {
        capture.ranked = select_atmosphere_lights(&frame, camera, diagnostics_active);
    }
    if capture_terrain {
        capture.terrain_lights = select_terrain_lights(&frame, camera);
    }
    capture
}

pub(super) fn select_atmosphere_lights(
    frame: &SceneLightFrame,
    camera: crate::backend::CameraFrame,
    diagnostics_active: bool,
) -> [Option<RankedSceneLight>; LOCAL_LIGHT_CAPACITY] {
    let mut ranked = [None; LOCAL_LIGHT_CAPACITY];
    for source in frame.lights().iter().copied() {
        let Some(light) = atmosphere_scene_light(source, camera) else {
            continue;
        };
        record_diagnostic(&SCENE_LIGHTS, 1, diagnostics_active);
        insert_ranked_light(&mut ranked, light);
    }
    ranked
}

fn atmosphere_scene_light(
    source: SceneLight,
    camera: crate::backend::CameraFrame,
) -> Option<RankedSceneLight> {
    if !source.is_point() {
        return None;
    }
    let color = source
        .diffuse
        .map(|component| (component * source.dimmer).max(0.0));
    if !color.into_iter().all(f32::is_finite) || color.iter().all(|component| *component <= 0.0) {
        return None;
    }
    let values = LocalLightValues {
        position: source.position,
        color,
        radius: source.radius,
    };
    let score = scene_light_score(values, camera)?;
    Some(RankedSceneLight {
        native_light_identity: source.native_light_identity,
        values,
        score,
    })
}

pub(super) fn select_terrain_lights(
    frame: &SceneLightFrame,
    camera: Option<crate::backend::CameraFrame>,
) -> [Option<RankedTerrainSceneLight>; TERRAIN_LIGHT_CAPACITY] {
    let mut ranked = [None; TERRAIN_LIGHT_CAPACITY];
    for source in frame.lights().iter().copied() {
        let light = TerrainSceneLight {
            native_light_identity: source.native_light_identity,
            point: source.is_point(),
            ambient: source.ambient,
            relative_position: source.position,
            radius: source.radius,
            diffuse: source.diffuse,
            dimmer: source.dimmer,
            lod_dimmer: source.lod_dimmer,
            fade: source.fade,
        };
        if terrain_light_is_eligible(light) {
            insert_ranked_terrain_light(&mut ranked, light, camera);
        }
    }
    ranked
}

#[cfg(test)]
pub(super) unsafe fn capture_terrain_scene_light(
    shadow_scene_light: *mut u8,
) -> Option<TerrainSceneLight> {
    if unsafe { read_at_unchecked::<u16>(shadow_scene_light, SHADOW_ACTIVE_STATE_OFFSET) }
        == SHADOW_INACTIVE_STATE
    {
        return None;
    }
    let native_light =
        unsafe { read_at_unchecked::<*mut u8>(shadow_scene_light, SHADOW_NATIVE_LIGHT_OFFSET) };
    // The manager's scene chain is the source inventory. A source-off light is
    // rejected by its zero radiance below; `APP_CULLED` at `NiAVObject +0x30`
    // is a transient culling result and cannot remove a live scene light.
    if native_light.is_null() {
        return None;
    }
    let light = TerrainSceneLight {
        native_light_identity: native_light as usize,
        point: unsafe { read_at_unchecked::<u8>(shadow_scene_light, SHADOW_POSITIONAL_OFFSET) }
            != 0,
        ambient: unsafe { read_at_unchecked::<u8>(shadow_scene_light, SHADOW_AMBIENT_OFFSET) } != 0,
        relative_position: unsafe {
            read_vec3_unchecked(native_light, NATIVE_LIGHT_POSITION_OFFSET)
        },
        radius: unsafe { read_at_unchecked(native_light, NATIVE_LIGHT_RADIUS_OFFSET) },
        diffuse: unsafe { read_vec3_unchecked(native_light, NATIVE_LIGHT_COLOR_OFFSET) },
        dimmer: unsafe { read_at_unchecked(native_light, NATIVE_LIGHT_DIMMER_OFFSET) },
        lod_dimmer: unsafe { read_at_unchecked(shadow_scene_light, SHADOW_TRANSITION_OFFSET) },
        fade: unsafe { read_at_unchecked(shadow_scene_light, SHADOW_FADE_OFFSET) },
    };
    terrain_light_is_eligible(light).then_some(light)
}

pub(super) fn terrain_light_is_eligible(light: TerrainSceneLight) -> bool {
    light.native_light_identity != 0
        && light.point
        && !light.ambient
        && valid_light_scalars(
            light.relative_position,
            light.diffuse,
            light.dimmer,
            light.lod_dimmer,
            light.radius,
        )
        && light
            .diffuse
            .into_iter()
            .any(|component| component * light.dimmer > LIGHT_COMPONENT_MIN)
}

fn terrain_light_normalized_distance_squared(
    light: TerrainSceneLight,
    camera: Option<crate::backend::CameraFrame>,
) -> Option<f32> {
    // Close terrain is camera-local. Rank by normalized light-sphere distance
    // so a nearby portable light cannot be displaced by manager list order.
    let camera = camera?;
    if !camera.available || !camera.world_transform.available {
        return None;
    }
    let delta = [
        light.relative_position[0] - camera.world_transform.translation[0],
        light.relative_position[1] - camera.world_transform.translation[1],
        light.relative_position[2] - camera.world_transform.translation[2],
    ];
    let distance_squared = dot3(delta, delta);
    let radius_squared = light.radius * light.radius;
    let score = distance_squared / radius_squared;
    score.is_finite().then_some(score)
}

pub(super) fn insert_ranked_terrain_light(
    ranked: &mut [Option<RankedTerrainSceneLight>; TERRAIN_LIGHT_CAPACITY],
    light: TerrainSceneLight,
    camera: Option<crate::backend::CameraFrame>,
) {
    if ranked
        .iter()
        .flatten()
        .any(|current| current.light.native_light_identity == light.native_light_identity)
    {
        return;
    }
    let candidate = RankedTerrainSceneLight {
        light,
        normalized_distance_squared: terrain_light_normalized_distance_squared(light, camera),
    };
    let insert_at = ranked.iter().position(|current| {
        current.is_none_or(|current| terrain_light_precedes(candidate, current))
    });
    let Some(insert_at) = insert_at else {
        return;
    };
    for index in (insert_at + 1..TERRAIN_LIGHT_CAPACITY).rev() {
        ranked[index] = ranked[index - 1];
    }
    ranked[insert_at] = Some(candidate);
}

fn terrain_light_precedes(
    candidate: RankedTerrainSceneLight,
    current: RankedTerrainSceneLight,
) -> bool {
    match (
        candidate.normalized_distance_squared,
        current.normalized_distance_squared,
    ) {
        (Some(candidate_score), Some(current_score)) => {
            candidate_score < current_score
                || (candidate_score == current_score
                    && candidate.light.native_light_identity < current.light.native_light_identity)
        }
        (Some(_), None) => true,
        (None, Some(_)) | (None, None) => false,
    }
}

pub(crate) fn scene_light_score(
    values: LocalLightValues,
    camera: crate::backend::CameraFrame,
) -> Option<f32> {
    let transform = camera.world_transform;
    if !camera.available || !transform.available {
        return None;
    }
    let delta = [
        values.position[0] - transform.translation[0],
        values.position[1] - transform.translation[1],
        values.position[2] - transform.translation[2],
    ];
    let forward = [
        transform.rotation[0][0],
        transform.rotation[1][0],
        transform.rotation[2][0],
    ];
    let distance_squared = dot3(delta, delta);
    let forward_distance = dot3(delta, forward);
    if !distance_squared.is_finite()
        || !forward_distance.is_finite()
        || forward_distance + values.radius <= 0.0
    {
        return None;
    }
    let luminance = values.color[0] * 0.2126 + values.color[1] * 0.7152 + values.color[2] * 0.0722;
    let radius_squared = values.radius * values.radius;
    let score = luminance * radius_squared / distance_squared.max(radius_squared * 0.0625);
    (score.is_finite() && score > 0.0).then_some(score)
}

pub(super) fn insert_ranked_light(
    ranked: &mut [Option<RankedSceneLight>; LOCAL_LIGHT_CAPACITY],
    candidate: RankedSceneLight,
) {
    if ranked
        .iter()
        .flatten()
        .any(|light| light.native_light_identity == candidate.native_light_identity)
    {
        return;
    }
    let insert_at = ranked.iter().position(|current| {
        current.is_none_or(|current| {
            candidate.score > current.score
                || (candidate.score == current.score
                    && candidate.native_light_identity < current.native_light_identity)
        })
    });
    let Some(insert_at) = insert_at else {
        return;
    };
    for index in (insert_at + 1..LOCAL_LIGHT_CAPACITY).rev() {
        ranked[index] = ranked[index - 1];
    }
    ranked[insert_at] = Some(candidate);
}

#[cfg(test)]
pub(super) fn build_epoch(
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
    ranked: [Option<RankedSceneLight>; LOCAL_LIGHT_CAPACITY],
    shadows: [Option<CapturedShadow>; NATIVE_SHADOW_CAPACITY],
    diagnostics_active: bool,
) -> LocalLightEpoch {
    build_scene_epoch(
        render_epoch,
        device_identity,
        device_generation,
        ranked,
        shadows,
        None,
        diagnostics_active,
    )
}

pub(super) fn build_scene_epoch(
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
    ranked: [Option<RankedSceneLight>; LOCAL_LIGHT_CAPACITY],
    mut shadows: [Option<CapturedShadow>; NATIVE_SHADOW_CAPACITY],
    mut point_frame: Option<VolumetricPointLightFrame>,
    diagnostics_active: bool,
) -> LocalLightEpoch {
    let slots = std::array::from_fn(|index| {
        let light = ranked[index]?;
        let matching_point = point_frame.as_ref().and_then(|frame| {
            frame.lights.iter().position(|point| {
                point
                    .as_ref()
                    .is_some_and(|point| point.identity == light.native_light_identity)
            })
        });
        let point_shadow = matching_point.and_then(|index| {
            let frame = point_frame.as_mut()?;
            let point = frame.lights[index].take()?;
            if !point.cube_radius.is_finite()
                || point.cube_radius < light.values.radius
                || !point.receiver_bias.is_finite()
                || point.receiver_bias < 0.0
                || !point.shadow_weight.is_finite()
                || !(0.0..=1.0).contains(&point.shadow_weight)
            {
                return None;
            }
            Some(LocalShadow {
                values: LocalShadowValues::omv_cube(
                    point.cube_radius,
                    point.receiver_bias,
                    point.shadow_weight,
                ),
                _texture: LocalShadowTexture::from_base(point.texture),
                _device_identity: frame.device_identity,
            })
        });
        let matching_native_shadow = shadows.iter().position(|shadow| {
            shadow
                .as_ref()
                .is_some_and(|shadow| shadow.native_light_identity == light.native_light_identity)
        });
        let native_shadow = matching_native_shadow
            .and_then(|index| shadows[index].take().map(|entry| entry.shadow));
        let shadow = point_shadow.or(native_shadow);
        if shadow.is_some() {
            record_diagnostic(&SHADOWED_LIGHTS, 1, diagnostics_active);
        }
        Some(LocalVolumetricLight {
            native_light_identity: light.native_light_identity,
            values: light.values,
            shadow,
        })
    });
    LocalLightEpoch {
        render_epoch,
        device_identity,
        device_generation,
        slots,
    }
}

/// Publish native shadow ownership without selecting Atmosphere's light list.
///
/// Scalar values are deliberately absent from this identity-only carrier. The
/// presentation consumer selects the shared source frame first and joins these
/// optional resources afterward.
pub(super) fn build_shadow_resource_epoch(
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
    mut shadows: [Option<CapturedShadow>; NATIVE_SHADOW_CAPACITY],
) -> LocalLightEpoch {
    let slots = std::array::from_fn(|index| {
        let captured = shadows.get_mut(index)?.take()?;
        Some(LocalVolumetricLight {
            native_light_identity: captured.native_light_identity,
            values: LocalLightValues {
                position: [0.0; 3],
                color: [0.0; 3],
                radius: 0.0,
            },
            shadow: Some(captured.shadow),
        })
    });
    LocalLightEpoch {
        render_epoch,
        device_identity,
        device_generation,
        slots,
    }
}

#[cfg(test)]
fn build_shadow_point_epoch(
    mut frame: VolumetricPointLightFrame,
    diagnostics_active: bool,
) -> LocalLightEpoch {
    let slots = std::array::from_fn(|index| {
        // Shadows already owns the stable nearest-light selection. Preserving
        // that order keeps both effects on one inventory and avoids a second
        // camera-dependent rank that could silently discard a valid cube.
        let point = frame.lights.get_mut(index)?.take()?;
        if point.identity == 0 {
            return None;
        }
        record_diagnostic(&SCENE_LIGHTS, 1, diagnostics_active);
        record_diagnostic(&SHADOWED_LIGHTS, 1, diagnostics_active);
        Some(LocalVolumetricLight {
            native_light_identity: point.identity,
            values: LocalLightValues {
                position: point.position,
                color: point.color,
                radius: point.receiver_radius,
            },
            shadow: Some(LocalShadow {
                values: LocalShadowValues::omv_cube(
                    point.cube_radius,
                    point.receiver_bias,
                    point.shadow_weight,
                ),
                _texture: LocalShadowTexture::from_base(point.texture),
                _device_identity: frame.device_identity,
            }),
        })
    });
    LocalLightEpoch {
        render_epoch: frame.render_epoch,
        device_identity: frame.device_identity,
        device_generation: frame.device_generation,
        slots,
    }
}

/// Admit a shadow-owned point frame at the atmosphere presentation boundary.
///
/// Shadow production and opaque-world presentation are adjacent but distinct
/// engine transactions, so the producer contract explicitly permits the same
/// render epoch or its immediate successor. Device identity and reset
/// generation remain exact because the epoch retains default-pool COM objects.
#[cfg(test)]
pub(crate) fn shadow_point_epoch_for_consumer(
    frame: VolumetricPointLightFrame,
    device_identity: usize,
    device_generation: u32,
    render_epoch: u32,
) -> Option<LocalLightEpoch> {
    let epoch_usable =
        render_epoch == frame.render_epoch || render_epoch == frame.render_epoch.wrapping_add(1);
    if frame.device_identity != device_identity
        || frame.device_generation != device_generation
        || !epoch_usable
    {
        return None;
    }
    Some(build_shadow_point_epoch(frame, diagnostics_active()))
}

/// Select a raw source light with a supplied consumer camera for shipped-HLSL
/// behavior validation.
///
/// The helper uses the production source-to-Atmosphere adapter and deliberately
/// has no shadow resource. The image test therefore covers both consumer-owned
/// camera admission and scalar survival when optional resources expire.
#[cfg(test)]
pub(crate) fn source_epoch_for_shader_behavior(
    values: LocalLightValues,
    consumer_camera: crate::backend::CameraFrame,
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
) -> LocalLightEpoch {
    source_lights_epoch_for_shader_behavior(
        &[values],
        consumer_camera,
        render_epoch,
        device_identity,
        device_generation,
    )
}

/// Run controlled scalar inventories through production ranking and joining.
/// Identities follow slice order, permitting camera/rank transitions in the
/// actual atmosphere consumer without a replacement selection algorithm.
#[cfg(test)]
pub(crate) fn source_lights_epoch_for_shader_behavior(
    values: &[LocalLightValues],
    consumer_camera: crate::backend::CameraFrame,
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
) -> LocalLightEpoch {
    let mut source = SceneLightFrame {
        render_epoch,
        device_identity,
        device_generation,
        complete: true,
        ..SceneLightFrame::default()
    };
    assert!(values.len() <= source.lights.len());
    for (index, values) in values.iter().enumerate() {
        source.lights[index] = SceneLight {
            native_light_identity: index + 1,
            effect_type: NATIVE_POINT_LIGHT_TYPE,
            position: values.position,
            diffuse: values.color,
            dimmer: 1.0,
            radius: values.radius,
            ..SceneLight::default()
        };
    }
    source.count = values.len();
    let ranked = select_atmosphere_lights(&source, consumer_camera, false);
    build_scene_epoch(
        render_epoch,
        device_identity,
        device_generation,
        ranked,
        std::array::from_fn(|_| None),
        None,
        false,
    )
}

/// Drive a complete camera-independent manager observation through the
/// production source mailbox for final shipped-HLSL behavior validation.
///
/// The source has no shadow-route ownership because scalar enumeration must
/// survive disabled, external, special, and tail-only shadow paths.
#[cfg(test)]
pub(crate) fn common_source_epoch_for_shader_behavior(
    visible_values: LocalLightValues,
    consumer_camera: crate::backend::CameraFrame,
    source_render_epoch: u32,
    consumer_render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
) -> Option<LocalLightEpoch> {
    const CELL_IDENTITY: usize = 0xC311;
    const SCENE_KIND: u8 = 2;

    fn lease(
        values: LocalLightValues,
        render_epoch: u32,
        device_identity: usize,
        device_generation: u32,
    ) -> SceneLightFrameLease {
        let mut frame = {
            let mut staging = STAGING.lock();
            staging
                .scene_frame
                .take()
                .or_else(|| staging.spare_scene_frame.take())
                .expect("the fixed behavior-test source pool must contain a frame")
        };
        frame.clear();
        frame.render_epoch = render_epoch;
        frame.device_identity = device_identity;
        frame.device_generation = device_generation;
        frame.cell_identity = CELL_IDENTITY;
        frame.scene_kind = SCENE_KIND;
        frame.complete = true;
        frame.lights[0] = SceneLight {
            native_light_identity: 1,
            effect_type: NATIVE_POINT_LIGHT_TYPE,
            position: values.position,
            diffuse: values.color,
            dimmer: 1.0,
            radius: values.radius,
            ..SceneLight::default()
        };
        frame.count = 1;
        SceneLightFrameLease { frame: Some(frame) }
    }

    let _serialized = MAILBOX_TEST.lock();
    {
        let mut staging = STAGING.lock();
        staging.clear_scene_light_publication();
    }
    *PUBLISHED.lock() = None;

    let _ = publish_scene_light_frame(lease(
        visible_values,
        source_render_epoch,
        device_identity,
        device_generation,
    ));

    let mut consumed = None;
    let _ = try_build_atmosphere_epoch_for_scene(
        &mut consumed,
        consumer_camera,
        device_identity,
        device_generation,
        consumer_render_epoch,
        CELL_IDENTITY,
        SCENE_KIND,
        crate::effects::shadows::volumetric_point_lights,
    );
    {
        let mut staging = STAGING.lock();
        staging.clear_scene_light_publication();
    }
    consumed
}

pub(super) fn capture_requested(atmosphere: bool, terrain: bool) -> bool {
    atmosphere || terrain
}

#[inline]
pub(super) fn diagnostics_active() -> bool {
    DIAGNOSTICS_ACTIVE.load(Ordering::Relaxed)
}

#[inline]
pub(super) fn record_diagnostic(counter: &AtomicU32, value: u32, active: bool) {
    if active {
        counter.fetch_add(value, Ordering::Relaxed);
    }
}

#[cfg(test)]
pub(super) fn scene_scan_capacity(atmosphere: bool, terrain: bool) -> usize {
    if atmosphere || terrain {
        MAX_SCENE_LIGHT_SCAN
    } else {
        0
    }
}

pub(super) fn shadow_capture_requested(atmosphere: bool, shadow_hook_ready: bool) -> bool {
    atmosphere && shadow_hook_ready
}

pub(super) fn terrain_epoch_is_current(
    published_render_epoch: u32,
    published_device_identity: usize,
    published_device_generation: u32,
    current_render_epoch: u32,
    current_device_identity: usize,
    current_device_generation: u32,
) -> bool {
    published_render_epoch == current_render_epoch
        && published_device_identity != 0
        && published_device_identity == current_device_identity
        && published_device_generation != 0
        && published_device_generation == current_device_generation
}

pub(super) fn publish_terrain_lights(
    render_epoch: u32,
    device_identity: usize,
    device_generation: u32,
    lights: &[TerrainSceneLight],
) -> bool {
    let version = TERRAIN_PUBLICATION_VERSION.load(Ordering::Acquire);
    if version & 1 != 0
        || TERRAIN_PUBLICATION_VERSION
            .compare_exchange(
                version,
                version.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
    {
        return false;
    }

    for (index, light) in lights.iter().take(TERRAIN_LIGHT_CAPACITY).enumerate() {
        TERRAIN_PUBLICATION_IDENTITIES[index].store(light.native_light_identity, Ordering::Relaxed);
        let flags = u32::from(light.point) | (u32::from(light.ambient) << 1);
        TERRAIN_PUBLICATION_FLAGS[index].store(flags, Ordering::Relaxed);
        let components = [
            light.relative_position[0],
            light.relative_position[1],
            light.relative_position[2],
            light.radius,
            light.diffuse[0],
            light.diffuse[1],
            light.diffuse[2],
            light.dimmer,
            light.lod_dimmer,
            light.fade,
        ];
        let base = index * TERRAIN_LIGHT_COMPONENTS_PER_ENTRY;
        for (component, value) in components.into_iter().enumerate() {
            TERRAIN_PUBLICATION_COMPONENTS[base + component]
                .store(value.to_bits(), Ordering::Relaxed);
        }
    }
    TERRAIN_PUBLICATION_COUNT.store(
        lights.len().min(TERRAIN_LIGHT_CAPACITY) as u32,
        Ordering::Relaxed,
    );
    TERRAIN_PUBLICATION_RENDER_EPOCH.store(render_epoch, Ordering::Relaxed);
    TERRAIN_PUBLICATION_DEVICE.store(device_identity, Ordering::Relaxed);
    TERRAIN_PUBLICATION_DEVICE_GENERATION.store(device_generation, Ordering::Relaxed);
    let next = version.wrapping_add(2).max(2);
    TERRAIN_PUBLICATION_VERSION.store(next, Ordering::Release);
    true
}

pub(super) fn clear_terrain_publication() {
    let _ = publish_terrain_lights(0, 0, 0, &[]);
}

pub(super) fn load_terrain_publication_light(index: usize) -> TerrainSceneLight {
    let base = index * TERRAIN_LIGHT_COMPONENTS_PER_ENTRY;
    let component = |offset: usize| {
        f32::from_bits(TERRAIN_PUBLICATION_COMPONENTS[base + offset].load(Ordering::Relaxed))
    };
    let flags = TERRAIN_PUBLICATION_FLAGS[index].load(Ordering::Relaxed);
    TerrainSceneLight {
        native_light_identity: TERRAIN_PUBLICATION_IDENTITIES[index].load(Ordering::Relaxed),
        point: flags & 1 != 0,
        ambient: flags & 2 != 0,
        relative_position: [component(0), component(1), component(2)],
        radius: component(3),
        diffuse: [component(4), component(5), component(6)],
        dimmer: component(7),
        lod_dimmer: component(8),
        fade: component(9),
    }
}

fn dot3(a: [f32; 3], b: [f32; 3]) -> f32 {
    a[0] * b[0] + a[1] * b[1] + a[2] * b[2]
}

unsafe fn read_at_unchecked<T: Copy>(base: *mut u8, offset: usize) -> T {
    unsafe { base.add(offset).cast::<T>().read_unaligned() }
}

unsafe fn read_vec3_unchecked(base: *mut u8, offset: usize) -> [f32; 3] {
    [
        unsafe { read_at_unchecked(base, offset) },
        unsafe { read_at_unchecked(base, offset + 4) },
        unsafe { read_at_unchecked(base, offset + 8) },
    ]
}

unsafe fn resolve_texture_chain(rendered_texture: *mut u8) -> Option<ResolvedTexture> {
    validate_memory_range_for_epoch(
        capture_validation_epoch(),
        rendered_texture.cast(),
        RENDERED_TEXTURE_SIZE,
    )
    .ok()?;
    let texture = unsafe {
        read_at_unchecked::<*mut u8>(rendered_texture, RENDERED_TEXTURE_TEXTURE_ZERO_OFFSET)
    };
    validate_memory_range_for_epoch(capture_validation_epoch(), texture.cast(), NI_TEXTURE_SIZE)
        .ok()?;
    let renderer_data =
        unsafe { read_at_unchecked::<*mut u8>(texture, NI_TEXTURE_RENDERER_DATA_OFFSET) };
    validate_memory_range_for_epoch(
        capture_validation_epoch(),
        renderer_data.cast(),
        DX9_TEXTURE_DATA_SIZE,
    )
    .ok()?;
    let raw_texture = unsafe {
        read_at_unchecked::<*mut c_void>(renderer_data, DX9_TEXTURE_DATA_BASE_TEXTURE_OFFSET)
    };
    validate_com_texture(raw_texture)?;
    let description = unsafe { raw_texture_2d_description(raw_texture).ok()? };
    let desc = description.level_zero;
    if description.level_count != 1
        || desc.Type != D3DRTYPE_TEXTURE
        || desc.Width != 1024
        || desc.Height != 1024
        || desc.Pool != D3DPOOL_DEFAULT
        || desc.Usage & USAGE_RENDER_TARGET == 0
    {
        return None;
    }
    let format = texture_format(desc.Format)?;
    Some(ResolvedTexture {
        raw_texture,
        device_identity: description.device_identity,
        format,
    })
}

fn texture_format(format: D3DFORMAT) -> Option<ShadowTextureFormat> {
    if format == D3DFMT_R32F {
        Some(ShadowTextureFormat::R32F)
    } else if format == D3DFMT_A8R8G8B8 {
        Some(ShadowTextureFormat::A8R8G8B8)
    } else {
        REJECTED_FORMATS.fetch_add(1, Ordering::Relaxed);
        None
    }
}

fn validate_com_texture(texture: *mut c_void) -> Option<()> {
    validate_memory_range_for_epoch(
        capture_validation_epoch(),
        texture.cast_const(),
        size_of::<usize>(),
    )
    .ok()?;
    let vtable = unsafe { texture.cast::<*const c_void>().read_unaligned() };
    validate_memory_range_for_epoch(capture_validation_epoch(), vtable, COM_TEXTURE_VTABLE_BYTES)
        .ok()?;
    Some(())
}

pub(super) unsafe fn read_matrix4_unchecked(base: *mut u8, offset: usize) -> Option<[[f32; 4]; 4]> {
    let matrix = unsafe { base.add(offset).cast::<[[f32; 4]; 4]>().read_unaligned() };
    matrix
        .iter()
        .flatten()
        .all(|value| value.is_finite())
        .then_some(matrix)
}

pub(super) fn valid_light_scalars(
    position: [f32; 3],
    color: [f32; 3],
    dimmer: f32,
    transition: f32,
    radius: f32,
) -> bool {
    position.into_iter().all(f32::is_finite)
        && color
            .into_iter()
            .all(|value| value.is_finite() && value >= 0.0)
        && dimmer.is_finite()
        && dimmer >= 0.0
        && transition.is_finite()
        && transition >= 0.0
        && radius.is_finite()
        && radius > 0.0
}

pub(super) fn log_capture_error(message: &'static str) {
    if CAPTURE_LOGS.fetch_add(1, Ordering::Relaxed) < MAX_CAPTURE_LOGS {
        log::warn!("[ATMOSPHERE LOCAL] {message}");
    }
}
