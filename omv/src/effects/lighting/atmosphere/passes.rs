//! Submit the atmosphere depth, integration, shaft, and composition passes.
//! The outer effect owns scheduling, device reset, and texture lifetimes.

use super::*;

pub(super) fn log_composition_gate(
    last_gate: &mut Option<FogCompositionGate>,
    gate_logs: &mut u32,
    gate: FogCompositionGate,
    integration_draws: u64,
    composition_draws: u64,
    debug_draws: u64,
) {
    if !log::log_enabled!(log::Level::Debug) {
        return;
    }
    if *last_gate == Some(gate) || *gate_logs >= 32 {
        return;
    }
    *last_gate = Some(gate);
    *gate_logs += 1;
    log::debug!(
        "[ATMOSPHERE] Fog composition gate: {}, transfer={}, integration_draws={}, compose_draws={}, debug_draws={}",
        gate.label(),
        SOURCE_TRANSFER.label(),
        integration_draws,
        composition_draws,
        debug_draws,
    );
}

pub(super) fn draw_depth_reduce(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    targets: &AtmosphereTargets,
    desc: &D3DSURFACE_DESC,
    frame: AtmosphereFrame,
    depth: DepthTexture,
) -> Direct3DResult<()> {
    draw_depth_reduce_to(
        device,
        shader,
        &targets.depth.surface,
        targets.width,
        targets.height,
        desc,
        frame,
        depth,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_depth_reduce_to(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    surface: &Surface9,
    width: u32,
    height: u32,
    desc: &D3DSURFACE_DESC,
    frame: AtmosphereFrame,
    depth: DepthTexture,
) -> Direct3DResult<()> {
    bind_target(device, surface, width, height)?;
    unsafe {
        device.set_raw_base_texture(0, depth.as_ptr())?;
    }
    set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                desc.Width as f32,
                desc.Height as f32,
                1.0 / desc.Width.max(1) as f32,
                1.0 / desc.Height.max(1) as f32,
            ],
            [
                width as f32,
                height as f32,
                1.0 / width as f32,
                1.0 / height as f32,
            ],
            [
                frame.camera.near_z,
                frame.camera.far_z,
                frame.depth.world_projection.reversed_depth_f32(),
                frame.distance_bound,
            ],
            [
                frame.camera.frustum_left,
                frame.camera.frustum_right,
                frame.camera.frustum_bottom,
                frame.camera.frustum_top,
            ],
        ],
    )?;
    device.set_pixel_shader(shader)?;
    draw_quad(device, width, height)
}

/// Preserve the complete quarter-cell interval with the least depth work.
/// Returns whether a draw was submitted. Quarter atmosphere depth is already
/// the exact required input; half depth combines all four neighboring packets.
/// A missing optional program retains the released full-depth reduction.
#[allow(clippy::too_many_arguments)]
pub(super) fn draw_world_field_depth(
    device: &Device9Ref<'_>,
    programs: &PixelPrograms,
    targets: &AtmosphereTargets,
    field: &ShaftTargets,
    desc: &D3DSURFACE_DESC,
    frame: AtmosphereFrame,
    depth: DepthTexture,
) -> Direct3DResult<bool> {
    if targets.scale == SHAFT_TARGET_SCALE {
        return Ok(false);
    }
    if let Some(shader) = programs.secondary() {
        draw_interval_reduce_to(
            device,
            shader,
            targets,
            &field.radial.surface,
            field.width,
            field.height,
        )?;
    } else {
        draw_depth_reduce_to(
            device,
            programs,
            &field.radial.surface,
            field.width,
            field.height,
            desc,
            frame,
            depth,
        )?;
    }
    Ok(true)
}

/// Reduce the GPU-authored half-resolution FP16 interval without decoding it.
pub(super) fn draw_interval_reduce_to(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    targets: &AtmosphereTargets,
    output: &Surface9,
    width: u32,
    height: u32,
) -> Direct3DResult<()> {
    bind_target(device, output, width, height)?;
    device.set_texture(0, &targets.depth.texture)?;
    set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                targets.width as f32,
                targets.height as f32,
                targets.inv_width,
                targets.inv_height,
            ],
            [
                width as f32,
                height as f32,
                1.0 / width as f32,
                1.0 / height as f32,
            ],
        ],
    )?;
    device.set_pixel_shader(shader)?;
    draw_quad(device, width, height)
}

pub(super) fn draw_shaft_mask(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    atmosphere: &AtmosphereTargets,
    shafts: &ShaftTargets,
    frame: AtmosphereFrame,
) -> Direct3DResult<()> {
    bind_target(device, &shafts.mask.surface, shafts.width, shafts.height)?;
    device.set_texture(0, &atmosphere.depth.texture)?;
    set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
    device.set_pixel_shader_constant_f(42, &[[0.0; 4]])?;
    // The combined mask program shares integration's s0/c0/c1 ABI.
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                atmosphere.width as f32,
                atmosphere.height as f32,
                atmosphere.inv_width,
                atmosphere.inv_height,
            ],
            [0.0, 0.0, 0.0, frame.distance_bound],
        ],
    )?;
    device.set_pixel_shader(shader)?;
    draw_quad(device, shafts.width, shafts.height)
}

pub(super) fn draw_shaft_radial(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    shafts: &ShaftTargets,
    light: DirectionalLight,
    settings: AtmosphereSettings,
) -> Direct3DResult<()> {
    bind_target(device, &shafts.radial.surface, shafts.width, shafts.height)?;
    device.set_texture(0, &shafts.mask.texture)?;
    set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                shafts.width as f32,
                shafts.height as f32,
                shafts.inv_width,
                shafts.inv_height,
            ],
            [
                light.projection.uv[0],
                light.projection.uv[1],
                light.projection.projection_fade,
                settings.shaft_strength,
            ],
        ],
    )?;
    device.set_pixel_shader(shader)?;
    draw_quad(device, shafts.width, shafts.height)
}

/// Isotropic/HG mixture weight for the directional source. Both lobes are
/// normalized; selecting the reciprocal HG peak bounds the mixed peak below
/// two while preserving a nonzero off-axis carrier. Computed once per pass.
fn directional_phase_mix_weight(anisotropy: f32) -> f32 {
    let magnitude = finite(anisotropy, 0.58).clamp(-0.8, 0.9).abs();
    let remainder = 1.0 - magnitude;
    remainder * remainder / (1.0 + magnitude)
}

// Native point-light batches share one anisotropy. Keep the normalized phase
// and its HG coefficients out of the pixel shader's per-segment hot path.
pub(super) fn local_phase_control(anisotropy: f32) -> [f32; 4] {
    let g = finite(anisotropy, 0.58).clamp(-0.8, 0.9);
    [
        directional_phase_mix_weight(g),
        1.0 - g * g,
        1.0 + g * g,
        -2.0 * g,
    ]
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum IntegrationPass {
    Near,
    Far,
    WorldField,
    Paired,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_integration(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    targets: &AtmosphereTargets,
    density_noise: &Texture9,
    shaft_visibility: &Texture9,
    sun_disk: Option<&crate::backend::NativeSunDisk>,
    world_shadows: Option<&shadows::VolumetricDirectionalFrame>,
    frame: AtmosphereFrame,
    settings: AtmosphereSettings,
    contributions: AtmosphereContributions,
    shaft_ready: bool,
    world_field: Option<&ShaftTargets>,
    pass: IntegrationPass,
) -> Direct3DResult<()> {
    let field_draw = pass == IntegrationPass::WorldField;
    let far_layer = pass == IntegrationPass::Far;
    let field = world_field.filter(|_| field_draw);
    let width = field.map_or(targets.width, |field| field.width);
    let height = field.map_or(targets.height, |field| field.height);
    bind_target(
        device,
        if let Some(field) = field {
            &field.mask.surface
        } else if far_layer {
            &targets.far_atmosphere.surface
        } else {
            &targets.near_atmosphere.surface
        },
        width,
        height,
    )?;
    if pass == IntegrationPass::Paired {
        // Both existing outputs have identical dimensions, format and sample
        // mode. Clear all sampler aliases before either becomes an attachment.
        device.set_render_target(1, &targets.far_atmosphere.surface)?;
        device.set_render_state(D3DRS_COLORWRITEENABLE1, COLOR_WRITE_ALL)?;
    }
    device.set_texture(
        0,
        field.map_or(&targets.depth.texture, |field| {
            if targets.scale == SHAFT_TARGET_SCALE {
                &targets.depth.texture
            } else {
                &field.radial.texture
            }
        }),
    )?;
    device.set_texture(1, density_noise)?;
    device.set_texture(2, shaft_visibility)?;
    if !field_draw {
        if far_layer {
            device.set_texture(4, &targets.near_atmosphere.texture)?;
            set_sampler_filter(device, 4, D3DTEXF_POINT.0 as u32)?;
        } else {
            // The near texture is RT0 for this pass; never leave it bound.
            device.clear_texture(4)?;
        }
    }
    bind_authored_sun(device, sun_disk, 15, 3)?;
    if field_draw {
        bind_world_shadows(device, world_shadows, settings.shaft_strength)?;
    }
    device.set_pixel_shader_constant_f(
        42,
        &[[
            if world_field.is_some() { 1.0 } else { 0.0 },
            settings.shaft_strength,
            settings.world_shadow_sample_count() as f32,
            0.0,
        ]],
    )?;
    device.set_pixel_shader_constant_f(
        43,
        &[world_field.map_or([0.0; 4], |field| {
            [
                field.width as f32,
                field.height as f32,
                field.inv_width,
                field.inv_height,
            ]
        })],
    )?;
    set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
    set_sampler_filter(device, 1, D3DTEXF_LINEAR.0 as u32)?;
    set_sampler_filter(
        device,
        2,
        if world_field.is_some() {
            D3DTEXF_POINT.0 as u32
        } else {
            D3DTEXF_LINEAR.0 as u32
        },
    )?;
    device.set_sampler_state(1, D3DSAMP_ADDRESSU, D3DTADDRESS_WRAP.0 as u32)?;
    device.set_sampler_state(1, D3DSAMP_ADDRESSV, D3DTADDRESS_WRAP.0 as u32)?;
    let view_to_world = view_to_world_rows(frame.camera);
    let light = contributions.light;
    let world_direction = light.map_or([0.0; 3], |light| light.world_direction);
    let sun_color = light.map_or([0.0; 3], |light| light.linear_color);
    let sun_disk_delta = light.map_or([0.0; 3], |light| light.linear_disk_delta);
    let radiance_scale = light.map_or(0.0, |light| light.radiance_scale);
    let fog_density = if settings.fog_enabled {
        settings.height_density
    } else {
        0.0
    };
    let noise_amount = if settings.fog_enabled {
        settings.noise_amount
    } else {
        0.0
    };
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                width as f32,
                height as f32,
                1.0 / width as f32,
                1.0 / height as f32,
            ],
            [
                frame.camera.near_z,
                frame.camera.far_z,
                frame.depth.world_projection.reversed_depth_f32(),
                frame.distance_bound,
            ],
            [
                frame.camera.frustum_left,
                frame.camera.frustum_right,
                frame.camera.frustum_bottom,
                frame.camera.frustum_top,
            ],
            view_to_world[0],
            view_to_world[1],
            view_to_world[2],
            [
                base_medium_density(settings, contributions),
                if contributions.fog { fog_density } else { 0.0 },
                settings.height_falloff,
                settings.base_height,
            ],
            [
                settings.max_distance,
                settings.effective_scattering_albedo(contributions.fog),
                if contributions.fog { noise_amount } else { 0.0 },
                settings.noise_scale,
            ],
            [
                contributions.medium_color[0],
                contributions.medium_color[1],
                contributions.medium_color[2],
                if contributions.fog { 1.0 } else { 0.0 },
            ],
            [1.0, 1.0, 0.0, if far_layer { 1.0 } else { 0.0 }],
            [
                settings.lighting_intensity,
                settings.anisotropy,
                settings.sun_disk_boost,
                if contributions.lighting_ready() {
                    1.0
                } else {
                    0.0
                },
            ],
            [
                world_direction[0],
                world_direction[1],
                world_direction[2],
                if shaft_ready { 1.0 } else { 0.0 },
            ],
            [sun_color[0], sun_color[1], sun_color[2], radiance_scale],
            [sun_disk_delta[0], sun_disk_delta[1], sun_disk_delta[2], 0.0],
            [
                settings.lighting_medium_density,
                settings.effective_scattering_albedo(contributions.fog),
                directional_phase_mix_weight(settings.anisotropy),
                0.0,
            ],
        ],
    )?;
    device.set_pixel_shader(shader)?;
    let result = draw_quad(device, width, height);
    if pass == IntegrationPass::Paired {
        // Local additions and composition write one target at a time. Detach
        // RT1 before any later pass samples either completed atmosphere layer.
        let detached = device.clear_render_target(1);
        result?;
        detached?;
        Ok(())
    } else {
        result
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ScissorRect {
    pub(super) left: i32,
    pub(super) top: i32,
    pub(super) right: i32,
    pub(super) bottom: i32,
}

impl ScissorRect {
    pub(super) const fn pixels(self) -> u64 {
        (self.right - self.left) as u64 * (self.bottom - self.top) as u64
    }

    fn union(self, other: Self) -> Self {
        Self {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LocalLightBatch {
    indices: [u8; LOCAL_LIGHT_BATCH_SIZE],
    pub(super) count: u8,
    scissor: ScissorRect,
}

impl LocalLightBatch {
    const EMPTY: Self = Self {
        indices: [0; LOCAL_LIGHT_BATCH_SIZE],
        count: 0,
        scissor: ScissorRect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
    };
}

#[derive(Clone, Copy)]
struct LocalLightBatchPlan {
    batches: [LocalLightBatch; LOCAL_LIGHT_RENDER_CAPACITY],
    pub(super) len: usize,
}

impl LocalLightBatchPlan {
    fn batches(&self) -> impl Iterator<Item = LocalLightBatch> + '_ {
        self.batches[..self.len].iter().copied()
    }
}

#[derive(Clone, Copy)]
pub(super) struct UsableLocalLight {
    pub(super) values: crate::fnv_local_lights::LocalLightValues,
    #[cfg(test)]
    pub(super) shadow: Option<crate::fnv_local_lights::LocalShadowBinding>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum LocalShadowMode {
    None,
    #[cfg(test)]
    NativeProjected,
    #[cfg(test)]
    OmvCube,
}

pub(super) fn local_light_scissor(
    camera: crate::backend::CameraFrame,
    width: u32,
    height: u32,
    world_position: [f32; 3],
    radius: f32,
    max_distance: f32,
) -> Option<ScissorRect> {
    if !camera.available
        || !camera.world_transform.available
        || width == 0
        || height == 0
        || !world_position.into_iter().all(f32::is_finite)
        || !radius.is_finite()
        || radius <= 0.0
        || !max_distance.is_finite()
        || max_distance <= 0.0
    {
        return None;
    }
    let transform = camera.world_transform;
    if !transform.scale.is_finite() || transform.scale.abs() <= 0.000001 {
        return None;
    }
    let delta = [
        world_position[0] - transform.translation[0],
        world_position[1] - transform.translation[1],
        world_position[2] - transform.translation[2],
    ];
    let center_distance = dot3(delta, delta).sqrt();
    if !center_distance.is_finite() || center_distance - radius >= max_distance {
        return None;
    }
    let inverse_scale = transform.scale.recip();
    let forward = [
        transform.rotation[0][0],
        transform.rotation[1][0],
        transform.rotation[2][0],
    ];
    let up = [
        transform.rotation[0][1],
        transform.rotation[1][1],
        transform.rotation[2][1],
    ];
    let right = [
        transform.rotation[0][2],
        transform.rotation[1][2],
        transform.rotation[2][2],
    ];
    let center = [
        dot3(delta, right) * inverse_scale,
        dot3(delta, up) * inverse_scale,
        dot3(delta, forward) * inverse_scale,
    ];
    let view_radius = radius * inverse_scale.abs();
    if !center.into_iter().all(f32::is_finite)
        || !view_radius.is_finite()
        || center[2] + view_radius <= 0.0
    {
        return None;
    }
    if center[2] - view_radius <= camera.near_z.max(0.0) {
        return Some(ScissorRect {
            left: 0,
            top: 0,
            right: width as i32,
            bottom: height as i32,
        });
    }

    let frustum_width = camera.frustum_right - camera.frustum_left;
    let frustum_height = camera.frustum_top - camera.frustum_bottom;
    if !frustum_width.is_finite()
        || !frustum_height.is_finite()
        || frustum_width <= 0.000001
        || frustum_height <= 0.000001
    {
        return None;
    }
    let mut min_uv = [f32::INFINITY; 2];
    let mut max_uv = [f32::NEG_INFINITY; 2];
    for x_sign in [-1.0f32, 1.0] {
        for y_sign in [-1.0f32, 1.0] {
            for z_sign in [-1.0f32, 1.0] {
                let z = center[2] + z_sign * view_radius;
                let projected_x = (center[0] + x_sign * view_radius) / z;
                let projected_y = (center[1] + y_sign * view_radius) / z;
                let uv = [
                    (projected_x - camera.frustum_left) / frustum_width,
                    (camera.frustum_top - projected_y) / frustum_height,
                ];
                if !uv.into_iter().all(f32::is_finite) {
                    return None;
                }
                min_uv[0] = min_uv[0].min(uv[0]);
                min_uv[1] = min_uv[1].min(uv[1]);
                max_uv[0] = max_uv[0].max(uv[0]);
                max_uv[1] = max_uv[1].max(uv[1]);
            }
        }
    }
    if max_uv[0] < 0.0 || max_uv[1] < 0.0 || min_uv[0] > 1.0 || min_uv[1] > 1.0 {
        return None;
    }
    let left = (min_uv[0].clamp(0.0, 1.0) * width as f32).floor() as i32 - 1;
    let top = (min_uv[1].clamp(0.0, 1.0) * height as f32).floor() as i32 - 1;
    let right = (max_uv[0].clamp(0.0, 1.0) * width as f32).ceil() as i32 + 1;
    let bottom = (max_uv[1].clamp(0.0, 1.0) * height as f32).ceil() as i32 + 1;
    let rect = ScissorRect {
        left: left.clamp(0, width as i32),
        top: top.clamp(0, height as i32),
        right: right.clamp(0, width as i32),
        bottom: bottom.clamp(0, height as i32),
    };
    (rect.left < rect.right && rect.top < rect.bottom).then_some(rect)
}

/// Schedule spatially neighboring lights without increasing compiled shader work.
///
/// The constants are the exact instruction decomposition of the shipped
/// `ps_3_0` variants: `shared + light_count * per_light`. They are asserted
/// against compiler output below. Comparing the union against separate
/// scissors therefore keeps batching from turning empty screen space into a
/// larger static fragment-instruction workload.
fn local_light_batch_plan(
    lights: &[Option<UsableLocalLight>; LOCAL_LIGHT_RENDER_CAPACITY],
    count: usize,
    camera: crate::backend::CameraFrame,
    width: u32,
    height: u32,
    max_distance: f32,
    quality_index: usize,
    cube_shadowed: bool,
) -> LocalLightBatchPlan {
    let count = count.min(LOCAL_LIGHT_RENDER_CAPACITY);
    let mut scissors = [None; LOCAL_LIGHT_RENDER_CAPACITY];
    let mut visible = [u8::MAX; LOCAL_LIGHT_RENDER_CAPACITY];
    let mut visible_len = 0usize;
    for index in 0..count {
        let Some(light) = lights[index] else {
            continue;
        };
        let Some(scissor) = local_light_scissor(
            camera,
            width,
            height,
            light.values.position,
            light.values.radius,
            max_distance,
        ) else {
            continue;
        };
        scissors[index] = Some(scissor);
        visible[visible_len] = index as u8;
        visible_len += 1;
    }

    // Selection order is camera distance, not screen position. This fixed
    // insertion sort places neighboring scissors together without allocation.
    for index in 1..visible_len {
        let value = visible[index];
        let Some(rectangle) = scissors[value as usize] else {
            continue;
        };
        let key = (
            i64::from(rectangle.left) + i64::from(rectangle.right),
            i64::from(rectangle.top) + i64::from(rectangle.bottom),
        );
        let mut insertion = index;
        while insertion > 0 {
            let Some(previous) = scissors[visible[insertion - 1] as usize] else {
                break;
            };
            let previous_key = (
                i64::from(previous.left) + i64::from(previous.right),
                i64::from(previous.top) + i64::from(previous.bottom),
            );
            if previous_key <= key {
                break;
            }
            visible[insertion] = visible[insertion - 1];
            insertion -= 1;
        }
        visible[insertion] = value;
    }

    let work = |rectangle: ScissorRect, light_count: u8| {
        rectangle.pixels()
            * local_light_shader_instruction_work(
                quality_index,
                cube_shadowed,
                usize::from(light_count),
            )
    };
    let mut plan = LocalLightBatchPlan {
        batches: [LocalLightBatch::EMPTY; LOCAL_LIGHT_RENDER_CAPACITY],
        len: 0,
    };
    let mut current = LocalLightBatch::EMPTY;
    for source in visible.into_iter().take(visible_len) {
        let Some(rectangle) = scissors[source as usize] else {
            continue;
        };
        if current.count == 0 {
            current.indices[0] = source;
            current.count = 1;
            current.scissor = rectangle;
            continue;
        }
        let combined_scissor = current.scissor.union(rectangle);
        let combined_count = current.count + 1;
        let combined_work = work(combined_scissor, combined_count);
        let separate_work = work(current.scissor, current.count) + work(rectangle, 1);
        if usize::from(combined_count) <= LOCAL_LIGHT_BATCH_SIZE && combined_work <= separate_work {
            current.indices[current.count as usize] = source;
            current.count = combined_count;
            current.scissor = combined_scissor;
        } else {
            plan.batches[plan.len] = current;
            plan.len += 1;
            current = LocalLightBatch {
                indices: [source, 0, 0, 0],
                count: 1,
                scissor: rectangle,
            };
        }
    }
    if current.count != 0 {
        plan.batches[plan.len] = current;
        plan.len += 1;
    }
    plan
}

pub(super) fn local_light_shader_instruction_work(
    quality_index: usize,
    cube_shadowed: bool,
    light_count: usize,
) -> u64 {
    // Exact compiled instruction counts. The optimizer's common-subexpression
    // and constant folding are not perfectly linear across batch widths, so a
    // per-width table keeps the scissor planner identical to the bytecode
    // instead of approximating it.
    let counts = match (quality_index.min(2), cube_shadowed) {
        (0, false) => [393, 657, 921, 1185],
        (1 | 2, false) => [427, 723, 1020, 1317],
        (0, true) => [477, 823, 1169, 1515],
        (1 | 2, true) => [507, 880, 1253, 1626],
        _ => [507, 880, 1253, 1626],
    };
    counts[light_count.clamp(1, 4) - 1]
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_local_lights(
    device: &Device9Ref<'_>,
    pipeline: &LocalLightPipeline,
    targets: &AtmosphereTargets,
    density_noise: &Texture9,
    frame: AtmosphereFrame,
    settings: AtmosphereSettings,
    lights: &[Option<UsableLocalLight>; LOCAL_LIGHT_RENDER_CAPACITY],
) -> Direct3DResult<LocalLightDrawStats> {
    // Volumetric local lighting is a screen-space glow. It never consumes a
    // point-shadow cube or a native projected map: shadow-map silhouettes
    // crossing a light volume produced detached spherical caps, rings and
    // cascades, and made the volume flicker as geometry moved between the
    // camera and the emitter. Surface point shadows remain unchanged.
    let light_count = lights.iter().flatten().count();
    let quality = settings.local_shader_index();
    let plan = local_light_batch_plan(
        lights,
        light_count,
        frame.camera,
        targets.width,
        targets.height,
        settings.max_distance,
        quality,
        false,
    );
    if plan.len == 0 {
        return Ok(LocalLightDrawStats::default());
    }

    // Layers are independent FP16 outputs. Keep the original additive
    // order within each layer, while retaining depth, noise, and blend state
    // for the whole plan. Neither layer is sampled by these draws.
    bind_target(
        device,
        &targets.near_atmosphere.surface,
        targets.width,
        targets.height,
    )?;
    bind_local_light_inputs(device, targets, density_noise)?;
    let mut constants = local_light_common_constants(targets, frame, settings);
    device.set_pixel_shader_constant_f(0, &constants[..8])?;
    device.set_pixel_shader_constant_f(21, &constants[21..22])?;
    device.set_pixel_shader_constant_f(16, &constants[16..17])?;
    let mut drawn_lights = 0;
    for scheduled in plan.batches() {
        drawn_lights += u32::from(scheduled.count);
        draw_planned_local_batch(
            device,
            pipeline,
            targets,
            quality,
            settings.local_lights_intensity,
            lights,
            scheduled,
            &mut constants,
        )?;
    }

    bind_color_target(
        device,
        &targets.far_atmosphere.surface,
        targets.width,
        targets.height,
    )?;
    constants[16][1] = 1.0;
    device.set_pixel_shader_constant_f(16, &constants[16..17])?;
    for scheduled in plan.batches() {
        draw_planned_local_batch(
            device,
            pipeline,
            targets,
            quality,
            settings.local_lights_intensity,
            lights,
            scheduled,
            &mut constants,
        )?;
    }
    Ok(LocalLightDrawStats {
        draws: (plan.len as u32) * 2,
        lights: drawn_lights,
    })
}

#[allow(clippy::too_many_arguments)]
fn draw_planned_local_batch(
    device: &Device9Ref<'_>,
    pipeline: &LocalLightPipeline,
    targets: &AtmosphereTargets,
    quality: usize,
    intensity: f32,
    lights: &[Option<UsableLocalLight>; LOCAL_LIGHT_RENDER_CAPACITY],
    batch: LocalLightBatch,
    constants: &mut [[f32; 4]; 22],
) -> Direct3DResult<()> {
    let count = usize::from(batch.count);
    for (index, source) in batch.indices[..count].iter().enumerate() {
        let light = lights[usize::from(*source)].ok_or_else(direct3d_failure)?;
        write_batched_light_constants(constants, index, light.values, intensity);
    }
    device.set_pixel_shader_constant_f(8, &constants[8..16])?;
    device.set_pixel_shader(pipeline.shader(quality, LocalShadowMode::None, count))?;
    let scissor = batch.scissor;
    device.set_scissor_rect(scissor.left, scissor.top, scissor.right, scissor.bottom)?;
    draw_quad(device, targets.width, targets.height)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct LocalLightDrawStats {
    pub(super) draws: u32,
    pub(super) lights: u32,
}

pub(super) fn local_light_draw_count(shadowless_count: usize, shadowed_count: usize) -> u32 {
    2 * (shadowless_count.saturating_add(shadowed_count) as u32)
}

#[cfg(test)]
pub(super) fn union_scissor(current: Option<ScissorRect>, next: ScissorRect) -> ScissorRect {
    current.map_or(next, |current| current.union(next))
}

pub(super) fn write_batched_light_constants(
    constants: &mut [[f32; 4]; 22],
    index: usize,
    values: crate::fnv_local_lights::LocalLightValues,
    intensity: f32,
) {
    debug_assert!(index < 4);
    constants[8 + index] = [
        values.position[0],
        values.position[1],
        values.position[2],
        values.radius,
    ];
    constants[12 + index] = [values.color[0], values.color[1], values.color[2], intensity];
}

fn local_light_common_constants(
    targets: &AtmosphereTargets,
    frame: AtmosphereFrame,
    settings: AtmosphereSettings,
) -> [[f32; 4]; 22] {
    let contributions = resolve_contributions(frame, settings);
    let fog_active = contributions.fog;
    let view_to_world = view_to_world_rows(frame.camera);
    let debug_mode = match settings.lighting_debug_view() {
        6 => 1.0,
        7 => 2.0,
        8 => 3.0,
        _ => 0.0,
    };
    let height_density = if fog_active {
        settings.height_density
    } else {
        0.0
    };
    let noise_amount = if fog_active {
        settings.noise_amount
    } else {
        0.0
    };
    let mut constants = [[0.0f32; 4]; 22];
    constants[0] = [
        targets.width as f32,
        targets.height as f32,
        targets.inv_width,
        targets.inv_height,
    ];
    constants[1] = [
        frame.camera.near_z,
        frame.camera.far_z,
        frame.depth.world_projection.reversed_depth_f32(),
        frame.distance_bound,
    ];
    constants[2] = [
        frame.camera.frustum_left,
        frame.camera.frustum_right,
        frame.camera.frustum_bottom,
        frame.camera.frustum_top,
    ];
    constants[3] = view_to_world[0];
    constants[4] = view_to_world[1];
    constants[5] = view_to_world[2];
    constants[6] = [
        settings.effective_uniform_density(fog_active),
        height_density,
        settings.height_falloff,
        settings.base_height,
    ];
    constants[7] = [
        settings.max_distance,
        settings.effective_scattering_albedo(fog_active),
        noise_amount,
        settings.noise_scale,
    ];
    constants[16][2] = settings.anisotropy;
    constants[16][3] = debug_mode;
    constants[21] = local_phase_control(settings.anisotropy);
    constants
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn draw_local_light_batch(
    device: &Device9Ref<'_>,
    pipeline: &LocalLightPipeline,
    targets: &AtmosphereTargets,
    density_noise: &Texture9,
    frame: AtmosphereFrame,
    settings: AtmosphereSettings,
    lights: &[Option<UsableLocalLight>; 4],
    batch_size: usize,
    shadow_mode: LocalShadowMode,
    scissor: ScissorRect,
) -> Direct3DResult<LocalLightDrawStats> {
    debug_assert!((1..=4).contains(&batch_size));
    debug_assert!(shadow_mode != LocalShadowMode::NativeProjected || batch_size == 1);
    let mut constants = local_light_common_constants(targets, frame, settings);

    for (index, usable) in lights.iter().take(batch_size).flatten().enumerate() {
        write_batched_light_constants(
            &mut constants,
            index,
            usable.values,
            settings.local_lights_intensity,
        );
    }

    let shadows = lights.map(|usable| usable.and_then(|usable| usable.shadow));
    match (shadow_mode, shadows[0]) {
        #[cfg(test)]
        (LocalShadowMode::NativeProjected, Some(shadow))
            if shadow.values.format != crate::fnv_local_lights::ShadowTextureFormat::OmvCube =>
        {
            constants[16][0] = shadow.values.format.bias();
            constants[17..21].copy_from_slice(&shadow.values._shadow_matrix);
        }
        #[cfg(test)]
        (LocalShadowMode::OmvCube, Some(_)) => {
            for (index, shadow) in shadows.iter().take(batch_size).enumerate() {
                let Some((cube_radius, receiver_bias, shadow_weight)) =
                    shadow.and_then(|shadow| shadow.values.omv_cube_contract())
                else {
                    return Ok(LocalLightDrawStats::default());
                };
                // All OMV cubes normally share one menu-owned receiver bias.
                // Taking the maximum remains conservative if a publication
                // straddles a runtime setting transition. The shader consumes
                // the reciprocal bias factor so its per-segment comparison
                // needs no division, and the inverse radius so normalized
                // distance is a multiply.
                constants[16][0] = constants[16][0].max(receiver_bias);
                constants[17][index] = 1.0 / cube_radius.max(f32::MIN_POSITIVE);
                constants[18][index] = shadow_weight;
            }
            let bias = constants[16][0].clamp(0.0, 0.999);
            constants[16][0] = 1.0 / (1.0 - bias);
        }
        (LocalShadowMode::None, None) if shadows[..batch_size].iter().all(Option::is_none) => {}
        _ => return Ok(LocalLightDrawStats::default()),
    }
    let shader = pipeline.shader(settings.local_shader_index(), shadow_mode, batch_size);
    bind_local_light_batch(
        device,
        &targets.near_atmosphere.surface,
        targets,
        density_noise,
        &shadows,
        scissor,
        shader,
        &constants,
    )?;
    draw_quad(device, targets.width, targets.height)?;

    // The inputs are depth, density noise, and (in the legacy test routes)
    // shadow maps. Neither light output is sampled. Retain the blend,
    // shader, and input bindings while switching to the far layer.
    bind_color_target(
        device,
        &targets.far_atmosphere.surface,
        targets.width,
        targets.height,
    )?;
    device.set_scissor_rect(scissor.left, scissor.top, scissor.right, scissor.bottom)?;
    constants[16][1] = 1.0;
    device.set_pixel_shader_constant_f(16, &constants[16..17])?;
    draw_quad(device, targets.width, targets.height)?;

    Ok(LocalLightDrawStats {
        draws: 2,
        lights: batch_size as u32,
    })
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn bind_local_light_batch(
    device: &Device9Ref<'_>,
    target: &Surface9,
    targets: &AtmosphereTargets,
    density_noise: &Texture9,
    shadows: &[Option<crate::fnv_local_lights::LocalShadowBinding>; 4],
    scissor: ScissorRect,
    shader: &PixelShader9,
    constants: &[[f32; 4]; 22],
) -> Direct3DResult<()> {
    // Detach inherited targets and sampler aliases before binding the batch.
    bind_target(device, target, targets.width, targets.height)?;
    bind_local_light_inputs(device, targets, density_noise)?;
    if let Some(shadow) = shadows[0] {
        unsafe { device.set_raw_base_texture(2, shadow.texture)? };
        set_sampler_filter(device, 2, D3DTEXF_POINT.0 as u32)?;
        device.set_sampler_state(2, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
        device.set_sampler_state(2, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
        device.set_sampler_state(2, D3DSAMP_ADDRESSW, D3DTADDRESS_CLAMP.0 as u32)?;
    } else {
        crate::render_state::clear_sampler(device, 2)?;
    }
    for (index, shadow) in shadows.iter().enumerate().skip(1) {
        let stage = 2 + index as u32;
        if let Some(shadow) = shadow {
            unsafe { device.set_raw_base_texture(stage, shadow.texture)? };
            set_sampler_filter(device, stage, D3DTEXF_POINT.0 as u32)?;
            device.set_sampler_state(stage, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
            device.set_sampler_state(stage, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
            device.set_sampler_state(stage, D3DSAMP_ADDRESSW, D3DTADDRESS_CLAMP.0 as u32)?;
        } else {
            crate::render_state::clear_sampler(device, stage)?;
        }
    }
    device.set_scissor_rect(scissor.left, scissor.top, scissor.right, scissor.bottom)?;
    device.set_pixel_shader_constant_f(0, constants)?;
    device.set_pixel_shader(shader)
}

fn bind_local_light_inputs(
    device: &Device9Ref<'_>,
    targets: &AtmosphereTargets,
    density_noise: &Texture9,
) -> Direct3DResult<()> {
    device.set_texture(0, &targets.depth.texture)?;
    device.set_texture(1, density_noise)?;
    set_sampler_filter(device, 0, D3DTEXF_POINT.0 as u32)?;
    set_sampler_filter(device, 1, D3DTEXF_LINEAR.0 as u32)?;
    device.set_sampler_state(1, D3DSAMP_ADDRESSU, D3DTADDRESS_WRAP.0 as u32)?;
    device.set_sampler_state(1, D3DSAMP_ADDRESSV, D3DTADDRESS_WRAP.0 as u32)?;
    device.set_render_state(D3DRS_ALPHABLENDENABLE, 1)?;
    device.set_render_state(D3DRS_SRCBLEND, D3DBLEND_ONE.0 as u32)?;
    device.set_render_state(D3DRS_DESTBLEND, D3DBLEND_ONE.0 as u32)?;
    device.set_render_state(D3DRS_BLENDOP, D3DBLENDOP_ADD.0 as u32)?;
    device.set_render_state(D3DRS_COLORWRITEENABLE, 0x07)?;
    device.set_render_state(D3DRS_SCISSORTESTENABLE, 1)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_composition(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    world_target: &Surface9,
    desc: &D3DSURFACE_DESC,
    targets: &AtmosphereTargets,
    world_color: &Texture9,
    depth: DepthTexture,
    frame: AtmosphereFrame,
    debug_acceptance: bool,
) -> Direct3DResult<()> {
    bind_target(device, world_target, desc.Width, desc.Height)?;
    device.set_texture(0, world_color)?;
    unsafe {
        device.set_raw_base_texture(1, depth.as_ptr())?;
    }
    device.set_texture(2, &targets.depth.texture)?;
    device.set_texture(3, &targets.near_atmosphere.texture)?;
    device.set_texture(4, &targets.far_atmosphere.texture)?;
    for sampler in 0..=4 {
        set_sampler_filter(device, sampler, D3DTEXF_POINT.0 as u32)?;
    }
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                desc.Width as f32,
                desc.Height as f32,
                1.0 / desc.Width.max(1) as f32,
                1.0 / desc.Height.max(1) as f32,
            ],
            [
                targets.width as f32,
                targets.height as f32,
                targets.inv_width,
                targets.inv_height,
            ],
            [
                frame.camera.near_z,
                frame.camera.far_z,
                frame.depth.world_projection.reversed_depth_f32(),
                frame.distance_bound,
            ],
            [
                frame.camera.frustum_left,
                frame.camera.frustum_right,
                frame.camera.frustum_bottom,
                frame.camera.frustum_top,
            ],
            [
                targets.scale as f32,
                64.0,
                0.02,
                if debug_acceptance { 1.0 } else { 0.0 },
            ],
        ],
    )?;
    device.set_pixel_shader(shader)?;
    draw_quad(device, desc.Width, desc.Height)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_debug(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    world_target: &Surface9,
    desc: &D3DSURFACE_DESC,
    targets: &AtmosphereTargets,
    world_color: &Texture9,
    frame: AtmosphereFrame,
    debug_view: i32,
    integration_ready: bool,
    settings: AtmosphereSettings,
    contributions: AtmosphereContributions,
    shaft_ready: bool,
    shaft_targets: Option<&ShaftTargets>,
    neutral_visibility: &Texture9,
) -> Direct3DResult<()> {
    bind_target(device, world_target, desc.Width, desc.Height)?;
    device.set_texture(0, world_color)?;
    device.set_texture(1, &targets.depth.texture)?;
    device.set_texture(2, &targets.far_atmosphere.texture)?;
    device.set_texture(
        3,
        shaft_targets.map_or(neutral_visibility, |targets| &targets.mask.texture),
    )?;
    device.set_texture(
        4,
        shaft_targets.map_or(neutral_visibility, |targets| &targets.radial.texture),
    )?;
    set_sampler_filter(device, 0, D3DTEXF_LINEAR.0 as u32)?;
    set_sampler_filter(device, 1, D3DTEXF_POINT.0 as u32)?;
    set_sampler_filter(device, 2, D3DTEXF_LINEAR.0 as u32)?;
    set_sampler_filter(device, 3, D3DTEXF_LINEAR.0 as u32)?;
    set_sampler_filter(device, 4, D3DTEXF_LINEAR.0 as u32)?;
    let sun_disk = (contributions.lighting_ready() && settings.sun_disk_boost > 0.0)
        .then(|| crate::backend::native_sun_disk(frame.camera))
        .flatten();
    bind_authored_sun(device, sun_disk.as_ref(), 12, 5)?;
    let view_to_world = view_to_world_rows(frame.camera);
    let light = contributions.light;
    let direction = light.map_or([0.0; 3], |light| light.world_direction);
    let color = light.map_or([0.0; 3], |light| light.linear_color);
    let disk_delta = light.map_or([0.0; 3], |light| light.linear_disk_delta);
    let radiance_scale = light.map_or(0.0, |light| light.radiance_scale);
    device.set_pixel_shader_constant_f(
        0,
        &[
            [
                desc.Width as f32,
                desc.Height as f32,
                1.0 / desc.Width.max(1) as f32,
                1.0 / desc.Height.max(1) as f32,
            ],
            [
                targets.width as f32,
                targets.height as f32,
                targets.inv_width,
                targets.inv_height,
            ],
            [
                frame.distance_bound,
                debug_view as f32,
                if frame.camera.world_transform.available {
                    1.0
                } else {
                    0.0
                },
                if integration_ready { 1.0 } else { 0.0 },
            ],
            [
                frame.camera.frustum_left,
                frame.camera.frustum_right,
                frame.camera.frustum_bottom,
                frame.camera.frustum_top,
            ],
            view_to_world[0],
            view_to_world[1],
            view_to_world[2],
            [
                settings.anisotropy,
                settings.lighting_intensity,
                settings.sun_disk_boost,
                if contributions.lighting_ready() {
                    1.0
                } else {
                    0.0
                },
            ],
            [
                direction[0],
                direction[1],
                direction[2],
                if shaft_ready { 1.0 } else { 0.0 },
            ],
            [color[0], color[1], color[2], radiance_scale],
            [disk_delta[0], disk_delta[1], disk_delta[2], 0.0],
            [
                settings.lighting_medium_density,
                settings.effective_scattering_albedo(contributions.fog),
                directional_phase_mix_weight(settings.anisotropy),
                0.0,
            ],
        ],
    )?;
    device.set_pixel_shader(shader)?;
    draw_quad(device, desc.Width, desc.Height)
}

pub(super) fn view_to_world_rows(camera: crate::backend::CameraFrame) -> [[f32; 4]; 3] {
    let transform = camera.world_transform;
    if !transform.available {
        return [[0.0; 4]; 3];
    }
    [
        [
            transform.rotation[0][2] * transform.scale,
            transform.rotation[0][1] * transform.scale,
            transform.rotation[0][0] * transform.scale,
            transform.translation[0],
        ],
        [
            transform.rotation[1][2] * transform.scale,
            transform.rotation[1][1] * transform.scale,
            transform.rotation[1][0] * transform.scale,
            transform.translation[1],
        ],
        [
            transform.rotation[2][2] * transform.scale,
            transform.rotation[2][1] * transform.scale,
            transform.rotation[2][0] * transform.scale,
            transform.translation[2],
        ],
    ]
}

/// Bind retained same-device directional maps using the existing receiver ABI.
/// Missing publication explicitly clears every sampler and disables the branch.
fn bind_world_shadows(
    device: &Device9Ref<'_>,
    maps: Option<&shadows::VolumetricDirectionalFrame>,
    strength: f32,
) -> Direct3DResult<()> {
    device.set_pixel_shader_constant_f(42, &[[maps.is_some() as u8 as f32, strength, 0.0, 0.0]])?;
    for stage in 4..=6 {
        if let Some(maps) = maps {
            // Safety: each pointer is an owned COM reference from the matching
            // device publication, retained throughout both serialized draws.
            unsafe {
                device.set_raw_base_texture(stage, maps.textures[(stage - 4) as usize].as_raw())?;
            }
        } else {
            crate::render_state::clear_sampler(device, stage)?;
        }
        set_sampler_filter(device, stage, D3DTEXF_LINEAR.0 as u32)?;
        device.set_sampler_state(stage, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)?;
        device.set_sampler_state(stage, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
        device.set_sampler_state(stage, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
        device.set_sampler_state(stage, D3DSAMP_SRGBTEXTURE, 0)?;
    }
    let Some(maps) = maps else {
        return Ok(());
    };
    for (index, matrix) in maps.matrices.iter().enumerate() {
        device.set_pixel_shader_constant_f((18 + index * 4) as u32, matrix)?;
    }
    device.set_pixel_shader_constant_f(
        34,
        &[
            maps.splits,
            [0.5 / 2048.0, 1.0 - 0.5 / 2048.0, 0.75 / 2048.0, 0.0],
            std::array::from_fn(|index| u8::from(maps.actor_mask & (1 << index) != 0) as f32),
        ],
    )?;
    device.set_pixel_shader_constant_f(37, &maps.actor_crops)?;
    device.set_pixel_shader_constant_f(
        40,
        &[
            [0.5 / 1024.0, 1.0 - 0.5 / 1024.0, 0.0, 0.0],
            maps.splits.map(|split| split * 0.05),
        ],
    )
}

/// Bind native disk coverage for a single consuming pass. A missing disk
/// removes only its enhancement; directional medium scattering remains live.
fn bind_authored_sun(
    device: &Device9Ref<'_>,
    disk: Option<&crate::backend::NativeSunDisk>,
    register: u32,
    sampler: u32,
) -> Direct3DResult<()> {
    let constants = if let Some(disk) = disk {
        disk.bind(device, sampler)?;
        disk.screen_to_texture
    } else {
        crate::render_state::clear_sampler(device, sampler)?;
        [[0.0; 4]; 3]
    };
    set_sampler_filter(device, sampler, D3DTEXF_LINEAR.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
    device.set_sampler_state(sampler, D3DSAMP_SRGBTEXTURE, 0)?;
    device.set_pixel_shader_constant_f(register, &constants)
}
