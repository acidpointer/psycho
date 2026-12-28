//! End-to-end D3D9 behavior gates for world volumetric lighting.
//!
//! The fixture exercises the complete shipped depth-reduce, shaft-mask,
//! radial-shaft, local-light, integration, and HDR-composition paths.
//! Assertions are on final GPU pixels, never on mirrored CPU equations or
//! shader source.

use super::{
    AtmosphereBytecode, AtmosphereDrawOutcome, AtmosphereEffect, AtmosphereSettings,
    IntegrationPass, LIGHTING_DEBUG_BASE,
};
use crate::{
    backend::{
        AtmosphereFrame, CameraFrame, CameraTransformFrame, DepthFrame, DepthProjectionFrame,
        DepthProvider, DepthTexture, EnvironmentFrame, MaterialStateFrame, NativeSkyFrame,
        SunFrame, UnderwaterFrame,
    },
    config::{
        AtmosphereQuality, DirectionalOcclusionSource, VolumetricFogConfig,
        VolumetricLightingConfig,
    },
    effects::shadows::{VolumetricPointLight, VolumetricPointLightFrame},
    fnv_local_lights::{
        LocalLightEpoch, LocalLightValues, common_source_epoch_for_shader_behavior,
        shadow_point_epoch_for_consumer, source_epoch_for_shader_behavior,
        source_lights_epoch_for_shader_behavior,
    },
};
use libpsycho::os::windows::{
    directx9::{
        CubeTexture9, D3DCLEAR_TARGET, D3DCUBEMAP_FACE_NEGATIVE_X, D3DCUBEMAP_FACE_NEGATIVE_Y,
        D3DCUBEMAP_FACE_NEGATIVE_Z, D3DCUBEMAP_FACE_POSITIVE_X, D3DCUBEMAP_FACE_POSITIVE_Y,
        D3DCUBEMAP_FACE_POSITIVE_Z, D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_A8R8G8B8,
        D3DFMT_A16B16G16R16F, D3DFMT_R32F, D3DPOOL_MANAGED, Device9, Device9Ref, PixelShader9,
        Texture9, create_direct3d9,
    },
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};

const TEST_SIZE: u32 = 64;
const FRAME_EPOCH: u64 = 19;

mod sun_work;
use sun_work::{sun_work_adjacent_fp16, sun_work_readback};

fn raster_device() -> Device9 {
    let window = [
        get_active_window(),
        get_foreground_window(),
        get_desktop_window().unwrap_or(std::ptr::null_mut()),
    ]
    .into_iter()
    .find(|window| !window.is_null())
    .expect("Wine must expose a window for atmosphere shader validation");
    let direct3d = create_direct3d9().expect("D3D9 runtime");
    direct3d
        .create_windowed_device(window, TEST_SIZE, TEST_SIZE, D3DDEVTYPE_HAL)
        .or_else(|_| {
            direct3d.create_windowed_device(window, TEST_SIZE, TEST_SIZE, D3DDEVTYPE_NULLREF)
        })
        .expect("HAL or NULLREF D3D9 device")
}

fn settings(lighting_enabled: bool) -> AtmosphereSettings {
    AtmosphereSettings {
        fog_enabled: false,
        lighting_enabled,
        density: 0.0,
        height_density: 0.0,
        height_falloff: 0.000_08,
        base_height: 0.0,
        max_distance: 120_000.0,
        scattering_albedo: 1.0,
        noise_amount: 0.0,
        noise_scale: 0.000_35,
        noise_speed: 0.0,
        temporal_stability: 0.0,
        debug_view: 0,
        quality: AtmosphereQuality::High,
        lighting_intensity: 0.95,
        lighting_medium_density: 0.000_002_5,
        anisotropy: VolumetricLightingConfig::default().anisotropy,
        shaft_strength: VolumetricLightingConfig::default().shaft_strength,
        sun_disk_boost: VolumetricLightingConfig::default().sun_disk_boost,
        shaft_quality: AtmosphereQuality::High,
        directional_occlusion: DirectionalOcclusionSource::Cascades,
        local_lights_enabled: false,
        local_lights_intensity: 0.0,
        local_lights_quality: AtmosphereQuality::High,
    }
}

fn frame(depth: &Texture9, sun_direction: [f32; 3]) -> AtmosphereFrame {
    let camera = CameraFrame {
        near_z: 5.0,
        far_z: 200_000.0,
        aspect_ratio: 1.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -1.0,
        frustum_top: 1.0,
        world_transform: CameraTransformFrame {
            translation: [0.0, 0.0, 250.0],
            available: true,
            ..CameraTransformFrame::default()
        },
        available: true,
    };
    let projection = DepthProjectionFrame {
        camera,
        reversed_depth: Some(true),
        depth_function: Some(7),
        source_surface: depth.as_raw_base_texture() as usize,
        sampled_depth_bits: 24,
        image: Default::default(),
    };
    AtmosphereFrame {
        camera,
        depth: DepthFrame::from_textures(
            DepthProvider::FalloutNewVegas,
            DepthTexture::new(depth.as_raw_base_texture()),
            None,
            projection,
            DepthProjectionFrame::default(),
            FRAME_EPOCH,
        ),
        environment: EnvironmentFrame::default(),
        underwater: UnderwaterFrame {
            frame_epoch: FRAME_EPOCH,
            hook_available: true,
            known: true,
            underwater: false,
        },
        sun: SunFrame {
            screen_x: 0.5,
            screen_y: 0.5,
            available: true,
            daylight: 0.4252,
        },
        sky: Some(NativeSkyFrame {
            sky_upper: [0.2, 0.3, 0.6],
            sky_lower: [0.4, 0.45, 0.55],
            horizon: [0.65, 0.6, 0.5],
            // FNV can leave the Reloaded-derived sky color candidates
            // black even though the native exterior/daylight contract is
            // valid. The shipped effect must not disappear in that frame.
            sun_light: [0.0; 3],
            sun_disk: [0.0; 3],
            sun_direction,
            daylight: 0.4252,
            game_hour: 18.0,
            is_exterior: true,
            reversed_depth: true,
        }),
        material_state: MaterialStateFrame {
            exterior_known: true,
            is_exterior: true,
        },
        frame_epoch: FRAME_EPOCH,
        distance_bound: 120_000.0,
    }
}

fn raw_depth(device: &Device9Ref<'_>, blocker: bool) -> Texture9 {
    let depth = device
        .create_texture(TEST_SIZE, TEST_SIZE, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .expect("lockable raw-depth texture");
    let mut pixels = vec![0xFF00_0000u32; (TEST_SIZE * TEST_SIZE) as usize];
    if blocker {
        for y in 25..39usize {
            for x in 29..35usize {
                pixels[y * TEST_SIZE as usize + x] = 0xFF40_0000;
            }
        }
    }
    depth
        .write_level0_argb(TEST_SIZE, TEST_SIZE, &pixels)
        .expect("raw-depth pixels");
    depth
}

fn clear_target(device: &Device9Ref<'_>, texture: &Texture9) {
    let surface = texture.surface_level(0).expect("HDR surface");
    device.set_render_target(0, &surface).expect("HDR target");
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
        .expect("clear HDR target");
}

fn render(
    effect: &mut AtmosphereEffect,
    device: &Device9Ref<'_>,
    world_color: &Texture9,
    sun_direction: [f32; 3],
    blocker: bool,
    lighting_enabled: bool,
) -> (AtmosphereDrawOutcome, Vec<[f32; 4]>) {
    render_settings(
        effect,
        device,
        world_color,
        sun_direction,
        blocker,
        settings(lighting_enabled),
    )
}

fn render_settings(
    effect: &mut AtmosphereEffect,
    device: &Device9Ref<'_>,
    world_color: &Texture9,
    sun_direction: [f32; 3],
    blocker: bool,
    config: AtmosphereSettings,
) -> (AtmosphereDrawOutcome, Vec<[f32; 4]>) {
    let depth = raw_depth(device, blocker);
    let output = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR atmosphere output");
    clear_target(device, &output);
    let output_surface = output.surface_level(0).expect("HDR output surface");
    let desc = output_surface.desc().expect("HDR output description");
    device
        .begin_scene()
        .expect("begin atmosphere behavior draw");
    let outcome = effect
        .draw(
            device,
            &output_surface,
            &desc,
            frame(&depth, sun_direction),
            Some(world_color),
            config,
            false,
            false,
            None,
        )
        .expect("complete atmosphere behavior draw");
    device.end_scene().expect("end atmosphere behavior draw");
    let staging = device
        .create_system_memory_surface(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR readback surface");
    device
        .copy_render_target_data(&output_surface, &staging)
        .expect("HDR atmosphere readback");
    let pixels = staging.read_rgba16f().expect("HDR atmosphere pixels");
    (outcome, pixels)
}

/// Compose an FP16 sky target along the (0, 4, 3) center ray of the sky fixture.
pub(in crate::effects) fn compose_day_sky(
    device: &Device9Ref<'_>,
    source: &Texture9,
    sky: NativeSkyFrame,
    environment: EnvironmentFrame,
    settings: AtmosphereSettings,
) -> Vec<[f32; 4]> {
    let desc = source.surface_level(0).unwrap().desc().unwrap();
    let (w, h) = (desc.Width, desc.Height);
    let depth = device
        .create_texture(w, h, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .unwrap();
    depth
        .write_level0_argb(w, h, &vec![0xff000000; (w * h) as usize])
        .unwrap();
    let mut scene = frame(&depth, sky.sun_direction);
    scene.sky = Some(sky);
    scene.sun.daylight = sky.daylight;
    scene.environment = environment;
    scene.camera.world_transform.rotation = [[0.0, 0.0, 1.0], [0.8, -0.6, 0.0], [0.6, 0.8, 0.0]];
    scene.depth.world_projection.camera = scene.camera;
    let mut effect =
        AtmosphereEffect::create_from_bytecode(device, &AtmosphereBytecode::compile().unwrap())
            .unwrap();
    let target = device
        .create_render_target_texture(w, h, D3DFMT_A16B16G16R16F)
        .unwrap();
    clear_target(device, &target);
    device.begin_scene().unwrap();
    let result = effect
        .draw(
            device,
            &target.surface_level(0).unwrap(),
            &desc,
            scene,
            Some(source),
            settings,
            false,
            false,
            None,
        )
        .unwrap();
    device.end_scene().unwrap();
    assert_eq!(result, AtmosphereDrawOutcome::ComposedWithLighting);
    sun_work_readback(device, &target)
}

fn luminance(pixel: [f32; 4]) -> f32 {
    pixel[0] * 0.2126 + pixel[1] * 0.7152 + pixel[2] * 0.0722
}

fn mean_luminance(pixels: &[[f32; 4]]) -> f32 {
    pixels.iter().copied().map(luminance).sum::<f32>() / pixels.len() as f32
}

fn total_luminance(pixels: &[[f32; 4]]) -> f32 {
    pixels.iter().copied().map(luminance).sum()
}

fn luminance_centroid_x(pixels: &[[f32; 4]]) -> f32 {
    let baseline = pixels
        .iter()
        .copied()
        .map(luminance)
        .fold(f32::INFINITY, f32::min);
    let mut weighted_x = 0.0;
    let mut weight = 0.0;
    for (index, pixel) in pixels.iter().copied().enumerate() {
        let value = (luminance(pixel) - baseline).max(0.0);
        weighted_x += (index % TEST_SIZE as usize) as f32 * value;
        weight += value;
    }
    weighted_x / weight.max(0.000_001)
}

/// Compare the optimized world field against frozen shipped bytecode,
/// using production binding/reduction/integration and FP16 readback.
#[test]
fn orthographic_world_field_preserves_shipped_gpu_pixels() {
    qualify_world_field(false, false, false, false);
}

#[test]
fn directional_quality_owns_world_field_sampling_independently_of_fog() {
    qualify_world_field(false, true, false, false);
}

#[test]
#[ignore = "explicit production world-field GPU benchmark"]
fn benchmark_world_field_ray_reuse() {
    qualify_world_field(true, false, false, false);
}

#[test]
fn sun_work_specialized_field_preserves_current_gpu_pixels() {
    qualify_world_field(false, false, true, false);
}

#[test]
fn sun_work_pass_graph_preserves_composed_gpu_pixels() {
    qualify_world_field(false, false, true, true);
}

#[test]
#[ignore = "explicit complete sunlight GPU pass benchmark"]
fn benchmark_sun_pass_graph() {
    qualify_world_field(true, false, true, true);
}

fn qualify_world_field(
    benchmark: bool,
    quality_gate: bool,
    current_oracle: bool,
    pass_graph: bool,
) {
    use super::{
        AtmosphereTargets, SHAFT_MASK_SHADER, ShaftTargets, bind_pipeline_state, bind_target,
        draw_composition, draw_depth_reduce_to, draw_integration, draw_quad,
        draw_world_field_depth, resolve_contributions, world_field_shader_source,
        world_field_uses_uniform_medium,
    };
    use crate::effects::shadows::{self, VolumetricDirectionalFrame};
    use libpsycho::os::windows::directx9::{D3DFMT_G16R16F, D3DRS_SCISSORTESTENABLE};

    if benchmark {
        libpsycho::logger::Logger::new()
            .with_level(log::LevelFilter::Info)
            .init()
            .unwrap();
    }
    let mut totals = [0.0f64; 2];
    let size = if benchmark { 1024 } else { TEST_SIZE };
    let owner = raster_device();
    let device = owner.as_ref();
    let optimized =
        crate::shaders::compile_hlsl_source("world-field:production", &world_field_shader_source())
            .expect("production field bytecode");
    let mut baseline_source = b"#define OMV_WORLD_FIELD 1\n".to_vec();
    baseline_source.extend_from_slice(if current_oracle {
        include_bytes!("../../../../../shaders/tests/atmosphere_integrate_sun_work_baseline.hlsl")
            as &[u8]
    } else {
        include_bytes!(
            "../../../../../shaders/tests/atmosphere_integrate_orthographic_baseline.hlsl"
        ) as &[u8]
    });
    baseline_source.extend_from_slice(SHAFT_MASK_SHADER);
    let baseline =
        crate::shaders::compile_hlsl_source("world-field:frozen-baseline", &baseline_source)
            .expect("frozen shipped field bytecode");
    for code in [&baseline, &optimized] {
        assert_eq!(code[0], 0xFFFF_0300);
        let mut offset = 1;
        let mut loops = 0;
        let mut branches = 0;
        while code[offset] as u16 != 0xFFFF {
            let token = code[offset];
            let opcode = token as u16;
            if opcode == 0xFFFE {
                offset += 1 + ((token >> 16) & 0x7FFF) as usize;
                continue;
            }
            let length = ((token >> 24) & 0xF) as usize;
            assert!(
                !matches!(opcode, 25 | 26 | 30 | 91 | 92),
                "volume shaders must not contain calls, labels or quad derivatives"
            );
            match opcode {
                27 => loops += 1,
                29 => loops -= 1,
                40 | 41 => branches += 1,
                43 => branches -= 1,
                _ => {}
            }
            assert!(loops >= 0 && branches >= 0);
            for (index, operand) in code[offset + 1..offset + 1 + length]
                .iter()
                .copied()
                .enumerate()
            {
                // DEF immediates and DCL semantic tokens are not registers.
                if (matches!(opcode, 48 | 81 | 82) && index > 0)
                    || (opcode == 31 && index == 0)
                    || operand & 0x8000_0000 == 0
                {
                    continue;
                }
                let kind = ((operand >> 28) & 7) | ((operand >> 8) & 0x18);
                let register = operand & 0x7FF;
                match kind {
                    0 => assert!(register < 32, "ps_3_0 temporary overflow"),
                    2 => assert!(register < 224, "ps_3_0 constant overflow"),
                    10 => assert!(register <= 6, "world field sampler budget"),
                    _ => {}
                }
            }
            offset += 1 + length;
            assert!(offset < code.len(), "world shader END token");
        }
        assert_eq!((loops, branches), (0, 0));
    }
    let programs = [
        device.create_pixel_shader(&baseline).unwrap(),
        device.create_pixel_shader(&optimized).unwrap(),
    ];
    let clear_code = crate::shaders::compile_hlsl_source(
        "shadow_far_clear:fixture",
        include_bytes!("../../../../../shaders/embedded/shadow_far_clear.hlsl"),
    )
    .unwrap();
    let clear = device.create_pixel_shader(&clear_code).unwrap();
    let atlas = device
        .create_render_target_texture(4096, 4096, D3DFMT_A16B16G16R16F)
        .unwrap();
    let actors = device
        .create_render_target_texture(2048, 1024, D3DFMT_G16R16F)
        .unwrap();
    let far_actor = device
        .create_render_target_texture(1024, 1024, D3DFMT_G16R16F)
        .unwrap();
    device.begin_scene().unwrap();
    bind_pipeline_state(&device).unwrap();
    for (texture, width, height, value) in [
        (
            &atlas,
            4096,
            4096,
            shadows::directional_fixture_moments(0.2).unwrap(),
        ),
        (&actors, 2048, 1024, [0.15, 1.0, 0.0, 0.0]),
        (&far_actor, 1024, 1024, [0.15, 1.0, 0.0, 0.0]),
    ] {
        bind_target(&device, &texture.surface_level(0).unwrap(), width, height).unwrap();
        device.set_pixel_shader(&clear).unwrap();
        device.set_pixel_shader_constant_f(0, &[value]).unwrap();
        draw_quad(&device, width, height).unwrap();
    }
    // Thin unoccluded strips and quadrant boundaries exercise filtered
    // EVSM input without introducing a substitute shadow equation.
    bind_target(&device, &atlas.surface_level(0).unwrap(), 4096, 4096).unwrap();
    device
        .set_pixel_shader_constant_f(0, &[shadows::directional_fixture_moments(1.0).unwrap()])
        .unwrap();
    device.set_render_state(D3DRS_SCISSORTESTENABLE, 1).unwrap();
    for x in [512, 1024, 2047, 3072] {
        device.set_scissor_rect(x, 0, x + 4, 4096).unwrap();
        draw_quad(&device, 4096, 4096).unwrap();
    }
    device.set_render_state(D3DRS_SCISSORTESTENABLE, 0).unwrap();
    device.end_scene().unwrap();

    let bytecode = AtmosphereBytecode::compile().unwrap();
    let effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode).unwrap();
    let field = ShaftTargets::create(&device, size / 4, size / 4).unwrap();
    let color = device
        .create_texture(size, size, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
        .unwrap();
    color
        .write_level0_argb(size, size, &vec![0xff80_90a0; (size * size) as usize])
        .unwrap();
    let composed = device
        .create_render_target_texture(size, size, D3DFMT_A16B16G16R16F)
        .unwrap();
    let readback = device
        .create_system_memory_surface(field.width, field.height, D3DFMT_A16B16G16R16F)
        .unwrap();
    let mut strongest_blockage = 0.0f32;
    for quality in [
        AtmosphereQuality::Performance,
        AtmosphereQuality::High,
        AtmosphereQuality::Ultra,
    ] {
        let scale = if pass_graph && quality == AtmosphereQuality::Performance {
            4
        } else {
            2
        };
        let targets = AtmosphereTargets::create(&device, size, size, scale).unwrap();
        for (case, sun) in [
            [0.4, 0.3, 0.866_025_4],
            [0.0, 0.0, 1.0],
            [1.0, 0.0, 0.0],
            [0.4, 0.3, 0.866_025_4],
            [0.0, 0.0, 1.0],
            [0.4, 0.3, 0.866_025_4],
            [0.4, 0.3, 0.866_025_4],
        ]
        .into_iter()
        // The additional preset/clamped cases compare against the current
        // released shader, not the earlier orthographic research oracle.
        .take(if current_oracle { 7 } else { 5 })
        .enumerate()
        {
            for blocker in [false, true] {
                let depth = if benchmark {
                    let texture = device
                        .create_texture(size, size, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
                        .unwrap();
                    let mut pixels = vec![0xFF00_0000; (size * size) as usize];
                    if blocker {
                        // Mixed near/far endpoints in every 4x4 field cell.
                        for y in 0..size {
                            for x in (0..size).step_by(4) {
                                pixels[(y * size + x) as usize] = 0xFF40_0000;
                            }
                        }
                    }
                    texture.write_level0_argb(size, size, &pixels).unwrap();
                    texture
                } else {
                    raw_depth(&device, blocker)
                };
                let mut frame = frame(&depth, sun);
                frame.sky.as_mut().unwrap().sun_light = [1.0, 0.9, 0.8];
                if case == 1 {
                    frame.camera.world_transform.translation = [4096.0, -2048.0, 512.0];
                    frame.camera.world_transform.rotation =
                        [[0.0, -1.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, 1.0]];
                }
                let (matrices, splits) = if case >= 3 {
                    let camera_origin = frame.camera.world_transform.translation;
                    let origins = std::array::from_fn(|index| {
                        [
                            camera_origin[0]
                                + if case == 3 { -1200.0 } else { 1200.0 } * (index + 1) as f32,
                            camera_origin[1] + 128.0 * index as f32,
                            camera_origin[2],
                        ]
                    });
                    let mut suns = [sun; 4];
                    suns[1] = [0.405, 0.295, 0.866];
                    suns[2] = [0.395, 0.305, 0.866];
                    shadows::directional_retained_shader_fixture(frame.camera, suns, origins)
                        .unwrap()
                } else {
                    shadows::directional_shader_fixture(frame.camera, sun).unwrap()
                };
                for matrix in matrices {
                    assert_eq!(
                        [matrix[0][3], matrix[1][3], matrix[2][3], matrix[3][3]],
                        [0.0, 0.0, 0.0, 1.0]
                    );
                }
                let maps = VolumetricDirectionalFrame {
                    device_identity: device.as_raw() as usize,
                    sun_direction: sun,
                    textures: [
                        atlas.retain_base_texture(),
                        actors.retain_base_texture(),
                        far_actor.retain_base_texture(),
                    ],
                    matrices,
                    splits,
                    actor_crops: [[1.0, 1.0, 0.0, 0.0]; 3],
                    actor_mask: if blocker { 0b0111 } else { 0 },
                };
                let mut settings = settings(true);
                settings.quality = quality;
                settings.shaft_quality = if quality_gate {
                    match quality {
                        AtmosphereQuality::Performance => AtmosphereQuality::High,
                        AtmosphereQuality::High => AtmosphereQuality::Ultra,
                        AtmosphereQuality::Ultra => AtmosphereQuality::Performance,
                    }
                } else {
                    quality
                };
                if case == 2 {
                    settings.fog_enabled = true;
                    settings.height_density = 0.000_01;
                    settings.noise_amount = 0.15;
                }
                if case >= 5 {
                    settings.fog_enabled = true;
                    settings.height_density = 0.000_003;
                    settings.height_falloff = if case == 6 { 0.01 } else { 0.000_06 };
                    settings.noise_amount = 0.18;
                }
                let contributions = resolve_contributions(frame, settings);
                let desc = depth.surface_level(0).unwrap().desc().unwrap();
                let mut outputs = Vec::new();
                for (program_index, shader) in programs.iter().enumerate() {
                    let shader = if program_index == 1
                        && !world_field_uses_uniform_medium(settings, contributions)
                    {
                        // This case must execute the real general production
                        // program, just as the device pipeline selects it.
                        &effect.shaft_pipeline.as_ref().unwrap().mask_shader as &PixelShader9
                    } else {
                        shader
                    };
                    // The reference requests the selected directional tier
                    // through both controls. Changing only Fog Quality must
                    // leave the directional field's actual GPU pixels alone.
                    let mut draw_settings = settings;
                    if quality_gate && program_index == 0 {
                        draw_settings.quality = draw_settings.shaft_quality;
                    }
                    let draw_field = || {
                        draw_integration(
                            &device,
                            shader,
                            &targets,
                            &effect.density_noise,
                            &effect.neutral_visibility,
                            None,
                            Some(&maps),
                            frame,
                            draw_settings,
                            contributions,
                            false,
                            Some(&field),
                            IntegrationPass::WorldField,
                        )
                        .unwrap();
                    };
                    let draw_graph = || {
                        if pass_graph {
                            let depth_shader: &PixelShader9 = if scale == 4 {
                                &effect.depth_reduce_quarter_shader
                            } else {
                                &effect.depth_reduce_half_shader
                            };
                            draw_depth_reduce_to(
                                &device,
                                depth_shader,
                                &targets.depth.surface,
                                targets.width,
                                targets.height,
                                &desc,
                                frame,
                                frame.depth.texture.unwrap(),
                            )
                            .unwrap();
                        }
                        if pass_graph && program_index == 1 {
                            draw_world_field_depth(
                                &device,
                                &effect.depth_reduce_quarter_shader,
                                &targets,
                                &field,
                                &desc,
                                frame,
                                frame.depth.texture.unwrap(),
                            )
                            .unwrap();
                        } else {
                            draw_depth_reduce_to(
                                &device,
                                &effect.depth_reduce_quarter_shader,
                                &field.radial.surface,
                                field.width,
                                field.height,
                                &desc,
                                frame,
                                frame.depth.texture.unwrap(),
                            )
                            .unwrap();
                        }
                        draw_field();
                        if pass_graph {
                            let programs = &effect.integrate_shaders[draw_settings.shader_index()];
                            let draw_layer = |shader: &PixelShader9, pass| {
                                draw_integration(
                                    &device,
                                    shader,
                                    &targets,
                                    &effect.density_noise,
                                    &field.mask.texture,
                                    None,
                                    Some(&maps),
                                    frame,
                                    draw_settings,
                                    contributions,
                                    false,
                                    Some(&field),
                                    pass,
                                )
                                .unwrap();
                            };
                            if program_index == 0 {
                                draw_layer(programs, IntegrationPass::Near);
                                draw_layer(programs, IntegrationPass::Far);
                            } else {
                                draw_layer(programs.secondary().unwrap(), IntegrationPass::Paired);
                            }
                            draw_composition(
                                &device,
                                &effect.compose_shader,
                                &composed.surface_level(0).unwrap(),
                                &desc,
                                &targets,
                                &color,
                                frame.depth.texture.unwrap(),
                                frame,
                                0.0,
                                false,
                            )
                            .unwrap();
                        }
                    };
                    device.begin_scene().unwrap();
                    bind_pipeline_state(&device).unwrap();
                    draw_graph();
                    device.end_scene().unwrap();
                    device
                        .copy_render_target_data(&field.mask.surface, &readback)
                        .unwrap();
                    let mut pixels = readback.read_rgba16f().unwrap();
                    for pixel in &pixels {
                        strongest_blockage = strongest_blockage.max(pixel[0]).max(pixel[1]);
                    }
                    if pass_graph {
                        pixels.extend(sun_work_readback(&device, &targets.near_atmosphere.texture));
                        pixels.extend(sun_work_readback(&device, &targets.far_atmosphere.texture));
                        pixels.extend(sun_work_readback(&device, &composed));
                    }
                    outputs.push(pixels);
                    if benchmark {
                        let mut times = Vec::new();
                        for round in 0..4 {
                            let mut timer =
                                libpsycho::os::windows::directx9::GpuTimer9::new(&device).unwrap();
                            device.begin_scene().unwrap();
                            timer.begin().unwrap();
                            for _ in 0..8 {
                                if pass_graph {
                                    draw_graph();
                                } else {
                                    draw_field();
                                }
                            }
                            timer.end().unwrap();
                            device.end_scene().unwrap();
                            let deadline =
                                std::time::Instant::now() + std::time::Duration::from_secs(10);
                            let seconds = loop {
                                if let Some(seconds) = timer.poll_seconds(true).unwrap() {
                                    break seconds;
                                }
                                assert!(
                                    std::time::Instant::now() < deadline,
                                    "field benchmark timeout"
                                );
                                std::thread::yield_now();
                            };
                            if round != 0 {
                                times.push(seconds / 8.0);
                            }
                        }
                        times.sort_by(f64::total_cmp);
                        totals[program_index] += times[1];
                    }
                }
                let field_end = (field.width * field.height) as usize;
                for (pixel_index, (reference, actual)) in
                    outputs[0].iter().zip(&outputs[1]).enumerate()
                {
                    for channel in 0..4 {
                        assert!(reference[channel].is_finite() && actual[channel].is_finite());
                        let matches = if pass_graph && pixel_index >= field_end {
                            // Colored layers/composition span larger exponents than
                            // field blockage. Bound their quantized output by one
                            // FP16 storage step; the field keeps its original gate.
                            sun_work_adjacent_fp16(reference[channel], actual[channel])
                        } else {
                            (reference[channel] - actual[channel]).abs() <= 0.000_061_035_156
                        };
                        assert!(
                            matches,
                            "orthographic optimization changed field pixels: quality={quality:?}, case={case}, blocker={blocker}, reference={reference:?}, actual={actual:?}"
                        );
                    }
                }
            }
        }
    }
    if benchmark {
        let ratio = totals[1] / totals[0];
        log::info!(
            "[ATMOSPHERE BENCH] Sun path: complete_graph={pass_graph}, all tiers/angles/actors/noise, retained maps: baseline_seconds={:.6}, candidate_seconds={:.6}, GPU ratio={ratio:.6}",
            totals[0],
            totals[1]
        );
        libpsycho::logger::Logger::shutdown();
        assert!(
            ratio < 0.95,
            "world field GPU work did not improve: {ratio}"
        );
    }
    assert!(
        strongest_blockage > 0.0001,
        "A/B fixture never exercised world shadow blockage"
    );
}

/// Same shipped integration workload and settings, measured by D3D9 GPU
/// queries. Kept explicit because device timing is not a portable CI gate.
#[test]
#[ignore = "explicit production GPU integration benchmark"]
fn benchmark_shared_sky_depth_layer() {
    use super::{
        AtmosphereTargets, bind_pipeline_state, draw_depth_reduce_to, draw_integration,
        resolve_contributions,
    };
    use libpsycho::{logger::Logger, os::windows::directx9::GpuTimer9};
    Logger::new()
        .with_level(log::LevelFilter::Info)
        .init()
        .unwrap();
    let owner = raster_device();
    let device = owner.as_ref();
    let bytecode = AtmosphereBytecode::compile().unwrap();
    let effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode).unwrap();
    let targets = AtmosphereTargets::create(&device, 1024, 1024, 2).unwrap();
    let mut source = b"#define ATMOSPHERE_SAMPLE_COUNT 12\n".to_vec();
    source.extend_from_slice(include_bytes!(
        "../../../../../shaders/tests/atmosphere_integrate_orthographic_baseline.hlsl"
    ));
    let code =
        crate::shaders::compile_hlsl_source("integration:released-benchmark", &source).unwrap();
    let reference = device.create_pixel_shader(&code).unwrap();
    let depth = raw_depth(&device, false);
    let frame = frame(&depth, [1.0, 0.0, 0.0]);
    let mut settings = settings(true);
    settings.fog_enabled = true;
    settings.height_density = 0.000_002_5;
    settings.noise_amount = 0.18;
    settings.anisotropy = 0.0;
    let contributions = resolve_contributions(frame, settings);
    let desc = depth.surface_level(0).unwrap().desc().unwrap();
    device.begin_scene().unwrap();
    bind_pipeline_state(&device).unwrap();
    draw_depth_reduce_to(
        &device,
        &effect.depth_reduce_half_shader,
        &targets.depth.surface,
        targets.width,
        targets.height,
        &desc,
        frame,
        frame.depth.texture.unwrap(),
    )
    .unwrap();
    draw_integration(
        &device,
        &effect.integrate_shaders[1],
        &targets,
        &effect.density_noise,
        &effect.neutral_visibility,
        None,
        None,
        frame,
        settings,
        contributions,
        false,
        None,
        IntegrationPass::Near,
    )
    .unwrap();
    device.end_scene().unwrap();
    let mut samples = [Vec::new(), Vec::new()];
    for round in 0..4 {
        for (index, program) in [&reference, &effect.integrate_shaders[1]]
            .into_iter()
            .enumerate()
        {
            let mut timer = GpuTimer9::new(&device).unwrap();
            device.begin_scene().unwrap();
            timer.begin().unwrap();
            for _ in 0..16 {
                draw_integration(
                    &device,
                    program,
                    &targets,
                    &effect.density_noise,
                    &effect.neutral_visibility,
                    None,
                    None,
                    frame,
                    settings,
                    contributions,
                    false,
                    None,
                    IntegrationPass::Far,
                )
                .unwrap();
            }
            timer.end().unwrap();
            device.end_scene().unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            let seconds = loop {
                if let Some(seconds) = timer.poll_seconds(true).unwrap() {
                    break seconds;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "GPU benchmark timed out"
                );
                std::thread::yield_now();
            };
            if round != 0 {
                samples[index].push(seconds / 16.0);
            }
        }
    }
    for values in &mut samples {
        values.sort_by(f64::total_cmp);
    }
    let before = samples[0][1];
    let after = samples[1][1];
    log::info!(
        "[ATMOSPHERE BENCH] Shared sky far layer: released={:.6} ms, corrected={:.6} ms, ratio={:.6}; 512x512 high tier",
        before * 1000.0,
        after * 1000.0,
        after / before
    );
    Logger::shutdown();
    assert!(
        after < before * 0.75,
        "shared-layer reuse did not meet the benchmark reduction: before={before}, after={after}"
    );
}

#[test]
fn shared_depth_layer_reuse_preserves_production_gpu_pixels() {
    use super::{
        AtmosphereTargets, bind_pipeline_state, draw_depth_reduce_to, draw_integration,
        resolve_contributions,
    };
    let owner = raster_device();
    let device = owner.as_ref();
    let bytecode = AtmosphereBytecode::compile().unwrap();
    let effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode).unwrap();
    let targets = AtmosphereTargets::create(&device, TEST_SIZE, TEST_SIZE, 2).unwrap();
    let staging = device
        .create_system_memory_surface(targets.width, targets.height, D3DFMT_A16B16G16R16F)
        .unwrap();
    for (index, quality, samples) in [
        (0, AtmosphereQuality::Performance, 8),
        (1, AtmosphereQuality::High, 12),
        (2, AtmosphereQuality::Ultra, 20),
    ] {
        let mut source = format!("#define ATMOSPHERE_SAMPLE_COUNT {samples}\n").into_bytes();
        source.extend_from_slice(include_bytes!(
            "../../../../../shaders/tests/atmosphere_integrate_orthographic_baseline.hlsl"
        ));
        let code =
            crate::shaders::compile_hlsl_source("integration:released-reference", &source).unwrap();
        let reference = device.create_pixel_shader(&code).unwrap();
        for mixed in [false, true] {
            let depth = raw_depth(&device, mixed);
            let frame = frame(&depth, [1.0, 0.0, 0.0]);
            let mut settings = settings(true);
            settings.quality = quality;
            settings.fog_enabled = true;
            settings.height_density = 0.000_002_5;
            settings.noise_amount = 0.18;
            // At g=0 the released and corrected normalized phase are both
            // exactly isotropic. Compare only the layer-reuse change.
            settings.anisotropy = 0.0;
            let contributions = resolve_contributions(frame, settings);
            let desc = depth.surface_level(0).unwrap().desc().unwrap();
            device.begin_scene().unwrap();
            bind_pipeline_state(&device).unwrap();
            draw_depth_reduce_to(
                &device,
                &effect.depth_reduce_half_shader,
                &targets.depth.surface,
                targets.width,
                targets.height,
                &desc,
                frame,
                frame.depth.texture.unwrap(),
            )
            .unwrap();
            draw_integration(
                &device,
                &effect.integrate_shaders[index],
                &targets,
                &effect.density_noise,
                &effect.neutral_visibility,
                None,
                None,
                frame,
                settings,
                contributions,
                false,
                None,
                IntegrationPass::Near,
            )
            .unwrap();
            device.end_scene().unwrap();
            let mut outputs = Vec::new();
            for program in [&reference, &effect.integrate_shaders[index]] {
                device.begin_scene().unwrap();
                bind_pipeline_state(&device).unwrap();
                draw_integration(
                    &device,
                    program,
                    &targets,
                    &effect.density_noise,
                    &effect.neutral_visibility,
                    None,
                    None,
                    frame,
                    settings,
                    contributions,
                    false,
                    None,
                    IntegrationPass::Far,
                )
                .unwrap();
                device.end_scene().unwrap();
                device
                    .copy_render_target_data(&targets.far_atmosphere.surface, &staging)
                    .unwrap();
                outputs.push(staging.read_rgba16f().unwrap());
            }
            for (before, after) in outputs[0].iter().zip(&outputs[1]) {
                for channel in 0..4 {
                    assert!(after[channel].is_finite());
                    assert!(
                        (before[channel] - after[channel]).abs() <= 0.000_061_035_156,
                        "layer reuse changed medium: quality={quality:?}, mixed={mixed}, before={before:?}, after={after:?}"
                    );
                }
            }
        }
    }
}

/// Compare the new calibration with the retained production calibration.
/// Both execute identical depth reduction and shipped integration bytecode;
/// only settings differ. These are intentional design inputs, not captures.
#[test]
fn calibrated_medium_preserves_low_air_and_clears_elevated_views() {
    use super::{
        AtmosphereTargets, bind_pipeline_state, draw_depth_reduce_to, draw_integration,
        resolve_contributions,
    };
    let owner = raster_device();
    let device = owner.as_ref();
    let bytecode = AtmosphereBytecode::compile().unwrap();
    let effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode).unwrap();
    for (index, quality) in [
        AtmosphereQuality::Performance,
        AtmosphereQuality::High,
        AtmosphereQuality::Ultra,
    ]
    .into_iter()
    .enumerate()
    {
        for mixed in [false, true] {
            let depth = raw_depth(&device, mixed);
            let desc = depth.surface_level(0).unwrap().desc().unwrap();
            for height in [250.0, 40_000.0] {
                let mut frame = frame(&depth, [1.0, 0.0, 0.0]);
                frame.camera.world_transform.translation[2] = height;
                frame.depth.world_projection.camera = frame.camera;
                let mut current = AtmosphereSettings::from_config(
                    VolumetricFogConfig::default(),
                    VolumetricLightingConfig::default(),
                );
                current.quality = quality;
                // Isolate calibration from heterogeneity and screen visibility.
                // The separate production regressions exercise those paths.
                current.noise_amount = 0.0;
                current.local_lights_enabled = false;
                let scale = current.target_scale(false);
                let targets =
                    AtmosphereTargets::create(&device, TEST_SIZE, TEST_SIZE, scale).unwrap();
                let staging = device
                    .create_system_memory_surface(
                        targets.width,
                        targets.height,
                        D3DFMT_A16B16G16R16F,
                    )
                    .unwrap();
                let reducer = if scale == 4 {
                    &effect.depth_reduce_quarter_shader
                } else {
                    &effect.depth_reduce_half_shader
                };
                let mut previous = current;
                previous.lighting_medium_density = 0.000_002_5;
                previous.height_density = 0.000_002_5;
                previous.height_falloff = 0.00008;
                previous.lighting_intensity = 0.95;
                let mut outputs = Vec::new();
                for settings in [previous, current] {
                    let contributions = resolve_contributions(frame, settings);
                    device.begin_scene().unwrap();
                    bind_pipeline_state(&device).unwrap();
                    draw_depth_reduce_to(
                        &device,
                        reducer,
                        &targets.depth.surface,
                        targets.width,
                        targets.height,
                        &desc,
                        frame,
                        frame.depth.texture.unwrap(),
                    )
                    .unwrap();
                    draw_integration(
                        &device,
                        &effect.integrate_shaders[index],
                        &targets,
                        &effect.density_noise,
                        &effect.neutral_visibility,
                        None,
                        None,
                        frame,
                        settings,
                        contributions,
                        false,
                        None,
                        IntegrationPass::Near,
                    )
                    .unwrap();
                    device.end_scene().unwrap();
                    device
                        .copy_render_target_data(&targets.near_atmosphere.surface, &staging)
                        .unwrap();
                    outputs.push(staging.read_rgba16f().unwrap());
                }
                let center = (targets.height / 2 * targets.width + targets.width / 2) as usize;
                let old = outputs[0][center];
                let new = outputs[1][center];
                assert!(
                    outputs[1]
                        .iter()
                        .all(|pixel| pixel.iter().all(|value| value.is_finite())
                            && (0.0..=1.0).contains(&pixel[3]))
                );
                for x in 0..targets.width {
                    let i = (targets.height / 2 * targets.width + x) as usize;
                    assert!(
                        outputs[1][i][3] >= outputs[0][i][3] - 0.015,
                        "calibration over-thickened a low-air ray: quality={quality:?}, mixed={mixed}, height={height}, old={:?}, new={:?}",
                        outputs[0][i],
                        outputs[1][i]
                    );
                }
                if height > 30_000.0 && !mixed {
                    assert!(
                        new[3] > old[3] + 0.025,
                        "elevated transmission did not improve: quality={quality:?}, old={old:?}, new={new:?}"
                    );
                } else if height < 30_000.0 {
                    assert!(
                        (new[3] - old[3]).abs() < 0.015,
                        "low-air depth changed: quality={quality:?}, old={old:?}, new={new:?}"
                    );
                    assert!(
                        (luminance(new) / luminance(old) - 1.0).abs() < 0.05,
                        "low-air lighting changed: quality={quality:?}, old={old:?}, new={new:?}"
                    );
                }
            }
        }
    }
}
/// Qualify calibration modes through the complete production atmosphere
/// draw, including mixed-depth upsampling, composition, and source alpha.
#[test]
fn calibration_modes_preserve_final_composition_and_source_alpha() {
    let owner = raster_device();
    let device = owner.as_ref();
    let bytecode = AtmosphereBytecode::compile().unwrap();
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode).unwrap();
    let source = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    device
        .set_render_target(0, &source.surface_level(0).unwrap())
        .unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x7F203040, 1.0, 0)
        .unwrap();
    let output = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    let surface = output.surface_level(0).unwrap();
    let memory = device
        .create_system_memory_surface(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    for quality in [
        AtmosphereQuality::Performance,
        AtmosphereQuality::High,
        AtmosphereQuality::Ultra,
    ] {
        for (fog, lighting) in [(true, true), (true, false), (false, true)] {
            for mixed in [false, true] {
                let depth = raw_depth(&device, mixed);
                for height in [250.0, 40_000.0] {
                    let mut frame = frame(&depth, [1.0, 0.0, 0.0]);
                    frame.camera.world_transform.translation[2] = height;
                    frame.depth.world_projection.camera = frame.camera;
                    let mut current = AtmosphereSettings::from_config(
                        VolumetricFogConfig::default(),
                        VolumetricLightingConfig::default(),
                    );
                    current.fog_enabled = fog;
                    current.lighting_enabled = lighting;
                    current.local_lights_enabled = false;
                    current.quality = quality;
                    current.shaft_quality = quality;
                    let mut previous = current;
                    previous.lighting_medium_density = 0.0000025;
                    previous.height_density = 0.0000025;
                    previous.height_falloff = 0.00008;
                    for settings in [previous, current] {
                        device.begin_scene().unwrap();
                        let outcome = effect
                            .draw(
                                &device,
                                &surface,
                                &surface.desc().unwrap(),
                                frame,
                                Some(&source),
                                settings,
                                false,
                                false,
                                None,
                            )
                            .unwrap();
                        device.end_scene().unwrap();
                        assert!(matches!(
                            outcome,
                            AtmosphereDrawOutcome::ComposedWithLighting
                                | AtmosphereDrawOutcome::Composed
                        ));
                        device.copy_render_target_data(&surface, &memory).unwrap();
                        let pixels = memory.read_rgba16f().unwrap();
                        assert!(
                            pixels
                                .iter()
                                .all(|p| p.iter().all(|v| v.is_finite() && *v >= 0.0)
                                    && (p[3] - 127.0 / 255.0).abs() < 0.001),
                            "composition damaged source alpha: quality={quality:?}, fog={fog}, lighting={lighting}, mixed={mixed}, height={height}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn screen_space_atmosphere_integrates_both_layers_in_one_draw() {
    let owner = raster_device();
    let device = owner.as_ref();
    let bytecode = AtmosphereBytecode::compile().unwrap();
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode).unwrap();
    let mrt_count = effect.render_target_count;
    assert!(mrt_count >= 2);
    let source = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    device
        .set_render_target(0, &source.surface_level(0).unwrap())
        .unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x80406080, 1.0, 0)
        .unwrap();
    let output = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    let surface = output.surface_level(0).unwrap();
    let desc = surface.desc().unwrap();

    for quality in [
        AtmosphereQuality::Performance,
        AtmosphereQuality::High,
        AtmosphereQuality::Ultra,
    ] {
        for (fog, lighting) in [(true, false), (false, true), (true, true)] {
            for mixed in [false, true] {
                let depth = raw_depth(&device, mixed);
                let mut frame = frame(&depth, [1.0, 0.0, 0.0]);
                frame.sky.as_mut().unwrap().sun_light = [1.0, 0.9, 0.8];
                let mut config = settings(lighting);
                config.directional_occlusion = DirectionalOcclusionSource::ScreenSpace;
                config.quality = quality;
                config.fog_enabled = fog;
                config.height_density = 0.000_003;
                config.noise_amount = 0.18;
                let mut render = |target_count| {
                    effect.render_target_count = target_count;
                    let before = effect.integration_draws;
                    let shafts_before = effect.shaft_draws;
                    device.begin_scene().unwrap();
                    let outcome = effect
                        .draw(
                            &device,
                            &surface,
                            &desc,
                            frame,
                            Some(&source),
                            config,
                            false,
                            false,
                            None,
                        )
                        .unwrap();
                    device.end_scene().unwrap();
                    assert!(outcome.drew());
                    (
                        effect.integration_draws - before,
                        effect.shaft_draws - shafts_before,
                        sun_work_readback(&device, &output),
                    )
                };
                let (sequential_draws, shafts, reference) = render(1);
                let (paired_draws, paired_shafts, paired) = render(mrt_count);
                assert_eq!(shafts, if lighting { 2 } else { 0 });
                assert_eq!(paired_shafts, shafts);
                assert_eq!(sequential_draws, 2);
                assert_eq!(paired_draws, 1);
                for (reference, paired) in reference.into_iter().zip(paired) {
                    for (before, after) in reference.into_iter().zip(paired) {
                        assert!(
                            sun_work_adjacent_fp16(before, after),
                            "{quality:?}, fog={fog}, lighting={lighting}, mixed={mixed}: {before} -> {after}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn shipped_sun_reduces_forward_glare_and_preserves_off_axis_haze() {
    let config: crate::config::PsychoGraphicsConfig =
        toml::from_str(include_str!("../../../../../config/omv.toml")).unwrap();
    let effects = config.graphics.embedded_effects;
    let tuned =
        AtmosphereSettings::from_config(effects.volumetric_fog, effects.volumetric_lighting);
    let owner = raster_device();
    let device = owner.as_ref();
    let bytecode = AtmosphereBytecode::compile().unwrap();
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode).unwrap();
    let scene = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    clear_target(&device, &scene);
    let previous = AtmosphereSettings {
        lighting_intensity: 0.95,
        ..tuned
    };
    for direction in [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [-1.0, 0.0, 0.0]] {
        let [before, after] = [previous, tuned].map(|settings| {
            let (_, pixels) =
                render_settings(&mut effect, &device, &scene, direction, false, settings);
            assert!(pixels.iter().flatten().all(|x| x.is_finite()));
            mean_luminance(&pixels)
        });
        assert!(
            after > 0.75 * before && after < before,
            "{direction:?}: {before} -> {after}"
        );
    }
}

#[test]
fn default_directional_scattering_is_bounded_and_visible_away_from_sun() {
    let owner = raster_device();
    let device = owner.as_ref();
    let bytecode = AtmosphereBytecode::compile().unwrap();
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode).unwrap();
    let scene = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    clear_target(&device, &scene);
    let mut means = Vec::new();
    for direction in [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [-1.0, 0.0, 0.0]] {
        let (_, pixels) = render(&mut effect, &device, &scene, direction, false, true);
        let peak = pixels.iter().copied().map(luminance).fold(0.0f32, f32::max);
        means.push(mean_luminance(&pixels));
        assert!(
            peak <= 0.30,
            "default haze exceeded the uniform-medium single-scattering energy budget: {peak}"
        );
    }
    assert!(
        means.iter().all(|mean| *mean > 0.05),
        "default rays lost their off-axis scattering carrier: {means:?}"
    );
}

#[test]
fn exterior_directional_medium_and_godrays_survive_the_complete_shipped_gpu_path() {
    let owner = raster_device();
    let device = owner.as_ref();
    device
        .direct3d()
        .expect("D3D9 interface")
        .check_default_render_target_texture_support(D3DFMT_A16B16G16R16F)
        .expect("HDR atmosphere targets");
    let bytecode = AtmosphereBytecode::compile().expect("shipped atmosphere bytecode");
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode)
        .expect("production atmosphere pipeline");
    let world_color = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR world color");
    clear_target(&device, &world_color);

    let (disabled_outcome, disabled) = render(
        &mut effect,
        &device,
        &world_color,
        [1.0, 0.0, 0.0],
        false,
        false,
    );
    assert_eq!(
        disabled_outcome,
        AtmosphereDrawOutcome::NoVisibleContribution
    );
    assert!(
        disabled.iter().all(|pixel| luminance(*pixel) <= 0.000_001),
        "disabled directional lighting changed final HDR pixels"
    );

    let (open_outcome, open) = render(
        &mut effect,
        &device,
        &world_color,
        [1.0, 0.0, 0.0],
        false,
        true,
    );
    assert_eq!(open_outcome, AtmosphereDrawOutcome::ComposedWithLighting);
    let open_mean = mean_luminance(&open);
    assert!(
        open_mean > 0.05,
        "exterior directional medium produced no visible HDR scattering: {open_mean}"
    );
    let surrounding_mean = open
        .iter()
        .enumerate()
        .filter(|(index, _)| {
            let x = index % TEST_SIZE as usize;
            let y = index / TEST_SIZE as usize;
            x.abs_diff(32) >= 8 || y.abs_diff(32) >= 8
        })
        .map(|(_, pixel)| luminance(*pixel))
        .sum::<f32>()
        / (TEST_SIZE * TEST_SIZE - 15 * 15) as f32;
    assert!(
        surrounding_mean > 0.05,
        "only the sun lobe changed; the exterior medium stayed black: {surrounding_mean}"
    );

    let (_, blocked) = render(
        &mut effect,
        &device,
        &world_color,
        [1.0, 0.0, 0.0],
        true,
        true,
    );
    let strongest_sky_occlusion = open
        .iter()
        .zip(&blocked)
        .enumerate()
        .filter(|(index, _)| {
            let x = index % TEST_SIZE as usize;
            let y = index / TEST_SIZE as usize;
            !(29..35).contains(&x) || !(25..39).contains(&y)
        })
        .map(|(_, (open, blocked))| luminance(*open) - luminance(*blocked))
        .fold(0.0f32, f32::max);
    assert!(
        strongest_sky_occlusion > 0.02,
        "geometry created no blocker-shaped godray contrast outside its own pixels: {strongest_sky_occlusion}"
    );

    let shifted_direction = [0.894_427_2, 0.0, 0.447_213_6];
    let (_, shifted) = render(
        &mut effect,
        &device,
        &world_color,
        shifted_direction,
        false,
        true,
    );
    let center_x = luminance_centroid_x(&open);
    let shifted_x = luminance_centroid_x(&shifted);
    assert!(
        shifted_x > center_x + 3.0,
        "moving the native sun did not move the rendered volumetric lobe: center={center_x}, shifted={shifted_x}"
    );
}

/// The owner reported godrays vanishing a few degrees after the sun leaves
/// the screen. Visible blockers still define the wedge on the side away from
/// an offscreen forward sun, so the complete screen-space path must keep it.
#[test]
fn screen_space_godrays_continue_after_the_sun_leaves_the_viewport() {
    let owner = raster_device();
    let device = owner.as_ref();
    let bytecode = AtmosphereBytecode::compile().expect("shipped atmosphere bytecode");
    let mut effect = AtmosphereEffect::create_from_bytecode(&device, &bytecode)
        .expect("production atmosphere pipeline");
    let world_color = device
        .create_render_target_texture(TEST_SIZE, TEST_SIZE, D3DFMT_A16B16G16R16F)
        .expect("HDR world color");
    clear_target(&device, &world_color);

    // The fixture frustum spans +/-1 at unit depth (90 degrees), so a right
    // component `offset` projects the sun to u = 0.5 + 0.5 * offset. Offsets
    // above one lie beyond the right viewport edge; 4.0 is 76 degrees from
    // the view axis and 31 degrees past the edge.
    let mut strongest = Vec::new();
    for offset in [1.0f32, 1.3, 2.0, 4.0] {
        let length = (1.0 + offset * offset).sqrt();
        let direction = [1.0 / length, 0.0, offset / length];
        let (outcome, open) = render(&mut effect, &device, &world_color, direction, false, true);
        assert_eq!(outcome, AtmosphereDrawOutcome::ComposedWithLighting);
        let (_, blocked) = render(&mut effect, &device, &world_color, direction, true, true);
        let mut wedge = 0.0f32;
        let mut sunward = 0.0f32;
        for (index, (open, blocked)) in open.iter().zip(&blocked).enumerate() {
            let x = index % TEST_SIZE as usize;
            let y = index / TEST_SIZE as usize;
            let contrast = luminance(*open) - luminance(*blocked);
            assert!(contrast.is_finite());
            if x < 29 && (25..39).contains(&y) {
                wedge = wedge.max(contrast);
            }
            if x >= 40 {
                sunward = sunward.max(contrast.abs());
            }
        }
        assert!(
            sunward <= 0.002,
            "blocker shadow escaped toward the offscreen sun: offset={offset}, contrast={sunward}"
        );
        strongest.push(wedge);
    }
    assert!(
        strongest.iter().all(|contrast| *contrast > 0.02),
        "godray wedge vanished after the sun left the viewport: {strongest:?}"
    );
}

mod local_lights;
