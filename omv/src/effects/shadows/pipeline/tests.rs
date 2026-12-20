mod cube_generation;

use super::{
    CUBE_FACES, LocalLightConsumerTargets, PointResources, PublishedPointLight,
    ShadowProductionStage, bind_fullscreen_state, cascade_split_change_mask,
    consumer_selection_spheres, copy_consumer_source, directional_no_work_state_changed,
    directional_refresh_work, prepare_local_light_accumulation, projection_materially_changed,
    publish_static_point_face, remember_first_production_failure,
    requested_point_resource_capacity, set_point_clamp_sampler, set_viewport,
    translate_shadow_matrix,
};

use crate::effects::shadows::{
    contract::{
        CascadeDirty, CascadeScheduler, LightScissorRect, NVR_CASCADE_RESOLUTION,
        cascade_sphere_selection, clipmap_texel_delta, practical_cascade_splits,
    },
    math::{ShadowCamera, cascade_projection},
    shaders::CUBE_PIXEL_SOURCE,
};
use libpsycho::os::windows::{
    directx9::{
        D3DCLEAR_TARGET, D3DCULL_NONE, D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_R32F, D3DFVF_XYZ,
        D3DPT_TRIANGLELIST, D3DRS_ALPHABLENDENABLE, D3DRS_COLORWRITEENABLE, D3DRS_CULLMODE,
        D3DRS_ZENABLE, D3DRS_ZWRITEENABLE, Device9, Device9Ref, RECT, ShadowConsumerState9,
        ShadowProducerState9, Surface9, create_direct3d9,
    },
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};
use std::cell::Cell;

#[test]
fn point_resource_capacity_follows_actual_selected_demand() {
    assert_eq!(requested_point_resource_capacity(false, 12, 7), 0);
    assert_eq!(requested_point_resource_capacity(true, 12, 0), 0);
    assert_eq!(requested_point_resource_capacity(true, 12, 3), 3);
    assert_eq!(requested_point_resource_capacity(true, 2, 7), 2);
}

#[test]
fn producer_cleanup_does_not_overwrite_the_first_failure_stage() {
    let mut failure = None;
    remember_first_production_failure(&mut failure, ShadowProductionStage::PointAnimated(1, 4));
    remember_first_production_failure(&mut failure, ShadowProductionStage::RestoreNativeJournal);
    remember_first_production_failure(&mut failure, ShadowProductionStage::EndScene);
    remember_first_production_failure(&mut failure, ShadowProductionStage::RestoreD3dState);

    assert_eq!(failure, Some(ShadowProductionStage::PointAnimated(1, 4)));
}

#[test]
fn retained_stationary_lamp_uses_consumer_time_for_its_reveal() {
    let light = PublishedPointLight {
        receiver_radius: 512.0,
        transition_start_millis: 10_000,
        ..PublishedPointLight::default()
    };

    assert_eq!(
        light.presentation_weight([0.0; 3], [0.0, 1.0, 0.0], 8_000.0, 10_000, 750),
        Some(0.0)
    );
    let middle = light
        .presentation_weight([0.0; 3], [0.0, 1.0, 0.0], 8_000.0, 10_375, 750)
        .expect("midpoint presentation");
    assert!(
        (middle - 0.5).abs() < 1.0e-6,
        "a retained practical-light cube reused its producer-time weight"
    );
    let retiring = light
        .presentation_weight([0.0, 8_312.0, 0.0], [0.0, 1.0, 0.0], 8_000.0, 10_750, 750)
        .expect("discovery retirement midpoint");
    assert!(
        (retiring - 0.5).abs() < 1.0e-6,
        "a stationary lamp did not retire continuously at the current camera distance"
    );
    assert_eq!(
        light.presentation_weight([0.0, 8_513.0, 0.0], [0.0, 1.0, 0.0], 8_000.0, 10_750, 750,),
        Some(0.0),
        "a lamp outside discovery coverage retained stale occlusion"
    );
}

#[test]
fn consumer_transition_cannot_erase_producer_visible_occlusion() {
    let light = PublishedPointLight {
        receiver_radius: 512.0,
        producer_transition_fade: 0.65,
        transition_start_millis: 10_000,
        ..PublishedPointLight::default()
    };

    let consumer_weight = light
        .presentation_weight([0.0; 3], [0.0, 1.0, 0.0], 8_000.0, 10_000, 750)
        .expect("consumer presentation");
    assert!(
        consumer_weight >= light.producer_transition_fade,
        "consumer transition erased producer-visible occlusion: producer={}, consumer={consumer_weight}",
        light.producer_transition_fade
    );
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PositionVertex {
    position: [f32; 3],
}

fn raster_test_device() -> Device9 {
    let window = [
        get_active_window(),
        get_foreground_window(),
        get_desktop_window().unwrap_or(std::ptr::null_mut()),
    ]
    .into_iter()
    .find(|window| !window.is_null())
    .expect("Wine must expose a window for D3D9 raster validation");
    let direct3d = create_direct3d9().expect("D3D9 runtime");
    direct3d
        .create_windowed_device(window, 4, 4, D3DDEVTYPE_HAL)
        .or_else(|_| direct3d.create_windowed_device(window, 4, 4, D3DDEVTYPE_NULLREF))
        .expect("HAL or NULLREF D3D9 device")
}

fn read_r32f(device: &Device9Ref<'_>, surface: &Surface9) -> Vec<f32> {
    let desc = surface.desc().expect("render-target description");
    let staging = device
        .create_system_memory_surface(desc.Width, desc.Height, desc.Format)
        .expect("system-memory readback surface");
    device
        .copy_render_target_data(surface, &staging)
        .expect("render-target readback");
    staging.read_r32f().expect("R32F pixels")
}

#[test]
fn shared_actor_conversion_preserves_actual_multisample_generation() {
    use super::super::shaders::{
        ACTOR_DEPTH_PIXEL_SOURCE, ACTOR_REPROJECT_SOURCE, DIRECTIONAL_VERTEX_SOURCE,
    };
    use libpsycho::os::windows::directx9::{D3DFMT_A16B16G16R16F, D3DMULTISAMPLE_4_SAMPLES};
    let owner = raster_test_device();
    let device = owner.as_ref();
    let vertex_code = crate::shaders::compile_hlsl_source_target(
        "actor-reference.vs",
        DIRECTIONAL_VERTEX_SOURCE,
        "vs_3_0",
    )
    .unwrap();
    let pixel_code = crate::shaders::compile_hlsl_source_target(
        "actor-reference.ps",
        ACTOR_DEPTH_PIXEL_SOURCE,
        "ps_3_0",
    )
    .unwrap();
    let convert_code = crate::shaders::compile_hlsl_source_target(
        "actor-convert.ps",
        ACTOR_REPROJECT_SOURCE,
        "ps_3_0",
    )
    .unwrap();
    let vertex = device.create_vertex_shader(&vertex_code).unwrap();
    let pixel = device.create_pixel_shader(&pixel_code).unwrap();
    let convert = device.create_pixel_shader(&convert_code).unwrap();
    let generation = device
        .create_render_target_surface(
            32,
            32,
            D3DFMT_A16B16G16R16F,
            D3DMULTISAMPLE_4_SAMPLES,
            0,
            false,
        )
        .unwrap();
    let baseline = device
        .create_render_target_texture(32, 32, D3DFMT_A16B16G16R16F)
        .unwrap();
    let shared = device
        .create_render_target_texture(32, 32, D3DFMT_A16B16G16R16F)
        .unwrap();
    let published = device
        .create_render_target_texture(64, 32, D3DFMT_A16B16G16R16F)
        .unwrap();
    let read = |surface: &Surface9| {
        let desc = surface.desc().unwrap();
        let staging = device
            .create_system_memory_surface(desc.Width, desc.Height, desc.Format)
            .unwrap();
        device.copy_render_target_data(surface, &staging).unwrap();
        staging.read_rgba16f().unwrap()
    };
    for depth in [0.02, 0.2, 0.7, 0.95] {
        device.begin_scene().unwrap();
        for (path, target) in [&baseline, &shared].into_iter().enumerate() {
            bind_fullscreen_state(&device).unwrap();
            device.set_render_target(0, &generation).unwrap();
            set_viewport(&device, 0, 0, 32, 32).unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
                .unwrap();
            device.set_fvf(D3DFVF_XYZ).unwrap();
            device.set_vertex_shader(&vertex).unwrap();
            device.set_pixel_shader(&pixel).unwrap();
            let identity = [
                [1.0, 0.0, 0.0, 0.0],
                [0.0, 1.0, 0.0, 0.0],
                [0.0, 0.0, 1.0, 0.0],
                [0.0, 0.0, 0.0, 1.0],
            ];
            let mut projection = identity;
            if path == 1 {
                projection[2][2] = 0.5;
                projection[3][2] = 0.1;
            }
            device.set_vertex_shader_constant_f(0, &identity).unwrap();
            device.set_vertex_shader_constant_f(4, &projection).unwrap();
            device.set_vertex_shader_constant_f(8, &[[0.0; 4]]).unwrap();
            device.set_pixel_shader_constant_f(0, &[[0.0; 4]]).unwrap();
            let triangle = [
                PositionVertex {
                    position: [-0.73, -0.71, depth],
                },
                PositionVertex {
                    position: [0.77, -0.62, depth],
                },
                PositionVertex {
                    position: [-0.21, 0.83, depth],
                },
            ];
            unsafe { device.draw_primitive_up(D3DPT_TRIANGLELIST, 1, &triangle) }.unwrap();
            device
                .stretch_rect(
                    &generation,
                    None,
                    &target.surface_level(0).unwrap(),
                    None,
                    super::D3DTEXF_NONE,
                )
                .unwrap();
        }
        bind_fullscreen_state(&device).unwrap();
        device
            .set_render_target(0, &published.surface_level(0).unwrap())
            .unwrap();
        set_viewport(&device, 0, 0, 64, 32).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
            .unwrap();
        super::publish_shared_actor_distribution(
            &device,
            &convert,
            &shared,
            &published.surface_level(0).unwrap(),
            32,
            32,
            [2.0, -0.2],
        )
        .unwrap();
        crate::render_state::clear_sampler(&device, 0).unwrap();
        device.end_scene().unwrap();
        let reference = read(&baseline.surface_level(0).unwrap());
        let actual = read(&published.surface_level(0).unwrap());
        assert!(
            reference
                .iter()
                .any(|pixel| pixel[1] > 0.0 && pixel[1] < 1.0),
            "MSAA coverage was not exercised"
        );
        for y in 0..32 {
            for x in 0..32 {
                let a = actual[y * 64 + x + 32];
                let r = reference[y * 32 + x];
                assert!(
                    (a[0] - r[0]).abs() <= 0.001 && a[1] == r[1],
                    "shared depth/coverage mismatch at {x},{y}: {r:?}, {a:?}"
                );
                assert_eq!(
                    actual[y * 64 + x],
                    [0.0; 4],
                    "packed neighboring map changed"
                );
            }
        }
    }
}

#[test]
#[ignore = "explicit shared actor generation GPU benchmark"]
fn benchmark_shared_actor_generation_graph() {
    use super::super::shaders::{
        ACTOR_DEPTH_PIXEL_SOURCE, ACTOR_REPROJECT_SOURCE, DIRECTIONAL_VERTEX_SOURCE,
    };
    use libpsycho::os::windows::directx9::{
        D3DFMT_D24S8, D3DFMT_G16R16F, D3DMULTISAMPLE_4_SAMPLES, GpuTimer9,
    };
    libpsycho::logger::Logger::new()
        .with_level(log::LevelFilter::Info)
        .init()
        .unwrap();
    let owner = raster_test_device();
    let device = owner.as_ref();
    let size = 1024;
    let vertex = device
        .create_vertex_shader(
            &crate::shaders::compile_hlsl_source_target(
                "actor-graph.vs",
                DIRECTIONAL_VERTEX_SOURCE,
                "vs_3_0",
            )
            .unwrap(),
        )
        .unwrap();
    let pixel = device
        .create_pixel_shader(
            &crate::shaders::compile_hlsl_source_target(
                "actor-graph.ps",
                ACTOR_DEPTH_PIXEL_SOURCE,
                "ps_3_0",
            )
            .unwrap(),
        )
        .unwrap();
    let conversion = device
        .create_pixel_shader(
            &crate::shaders::compile_hlsl_source_target(
                "actor-graph-convert.ps",
                ACTOR_REPROJECT_SOURCE,
                "ps_3_0",
            )
            .unwrap(),
        )
        .unwrap();
    let generation = device
        .create_render_target_surface(
            size,
            size,
            D3DFMT_G16R16F,
            D3DMULTISAMPLE_4_SAMPLES,
            0,
            false,
        )
        .unwrap();
    let depth = device
        .create_depth_stencil_surface(size, size, D3DFMT_D24S8, D3DMULTISAMPLE_4_SAMPLES, 0, true)
        .unwrap();
    let scratch = device
        .create_render_target_texture(size, size, D3DFMT_G16R16F)
        .unwrap();
    let scratch_surface = scratch.surface_level(0).unwrap();
    let packed = device
        .create_render_target_texture(size * 2, size, D3DFMT_G16R16F)
        .unwrap();
    let packed_surface = packed.surface_level(0).unwrap();
    let far = device
        .create_render_target_texture(size, size, D3DFMT_G16R16F)
        .unwrap();
    let far_surface = far.surface_level(0).unwrap();
    let identity = [
        [1.0, 0.0, 0.0, 0.0],
        [0.0, 1.0, 0.0, 0.0],
        [0.0, 0.0, 1.0, 0.0],
        [0.0, 0.0, 0.0, 1.0],
    ];
    let triangle = [
        PositionVertex {
            position: [-0.73, -0.71, 0.5],
        },
        PositionVertex {
            position: [0.77, -0.62, 0.5],
        },
        PositionVertex {
            position: [-0.21, 0.83, 0.5],
        },
    ];
    for submissions in [1, 32, 128] {
        let generate = || {
            bind_fullscreen_state(&device).unwrap();
            device.set_render_target(0, &generation).unwrap();
            device.set_depth_stencil_surface(Some(&depth)).unwrap();
            set_viewport(&device, 0, 0, size, size).unwrap();
            device
                .clear_attachments(
                    (super::D3DCLEAR_TARGET | super::D3DCLEAR_ZBUFFER | super::D3DCLEAR_STENCIL)
                        as u32,
                    0,
                    1.0,
                    0,
                )
                .unwrap();
            super::render::configure_generation_state(&device).unwrap();
            device.set_fvf(D3DFVF_XYZ).unwrap();
            device.set_vertex_shader(&vertex).unwrap();
            device.set_pixel_shader(&pixel).unwrap();
            device.set_vertex_shader_constant_f(0, &identity).unwrap();
            device.set_vertex_shader_constant_f(4, &identity).unwrap();
            device.set_vertex_shader_constant_f(8, &[[0.0; 4]]).unwrap();
            device.set_pixel_shader_constant_f(0, &[[0.0; 4]]).unwrap();
            for _ in 0..submissions {
                unsafe { device.draw_primitive_up(D3DPT_TRIANGLELIST, 1, &triangle) }.unwrap();
            }
        };
        let draw = |shared: bool| {
            for target in 0..if shared { 1 } else { 3 } {
                generate();
                device
                    .stretch_rect(
                        &generation,
                        None,
                        if !shared && target == 2 {
                            &far_surface
                        } else {
                            &scratch_surface
                        },
                        None,
                        super::D3DTEXF_NONE,
                    )
                    .unwrap();
                if !shared {
                    let rect = RECT {
                        left: (target * size) as i32,
                        top: 0,
                        right: ((target + 1) * size) as i32,
                        bottom: size as i32,
                    };
                    if target < 2 {
                        device
                            .stretch_rect(
                                &scratch_surface,
                                None,
                                &packed_surface,
                                Some(&rect),
                                super::D3DTEXF_NONE,
                            )
                            .unwrap();
                    }
                }
            }
            if shared {
                for target in 0..3 {
                    super::publish_shared_actor_distribution(
                        &device,
                        &conversion,
                        &scratch,
                        if target < 2 {
                            &packed_surface
                        } else {
                            &far_surface
                        },
                        if target < 2 { target * size } else { 0 },
                        size,
                        [1.0, 0.0],
                    )
                    .unwrap();
                }
                crate::render_state::clear_sampler(&device, 0).unwrap();
            }
        };
        let mut medians = [0.0; 2];
        for (variant, shared) in [false, true].into_iter().enumerate() {
            let mut samples = Vec::new();
            for round in 0..4 {
                let mut timer = GpuTimer9::new(&device).unwrap();
                device.begin_scene().unwrap();
                timer.begin().unwrap();
                for _ in 0..8 {
                    draw(shared);
                }
                timer.end().unwrap();
                device.end_scene().unwrap();
                let started = std::time::Instant::now();
                let seconds = loop {
                    if let Some(value) = timer.poll_seconds(true).unwrap() {
                        break value;
                    }
                    assert!(started.elapsed().as_secs() < 10, "actor GPU timer timeout");
                    std::thread::yield_now();
                };
                if round != 0 {
                    samples.push(seconds / 8.0);
                }
            }
            samples.sort_by(f64::total_cmp);
            medians[variant] = samples[1];
        }
        log::info!(
            "[SHADOWS] Actor graph submissions={submissions} independent_ms={:.4} shared_ms={:.4}",
            medians[0] * 1000.0,
            medians[1] * 1000.0
        );
    }
    libpsycho::logger::Logger::shutdown();
}

#[test]
fn animated_region_restore_preserves_untouched_point_texels() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    let resources = PointResources::create(&device, 1, 8).unwrap();
    let retained = resources.static_surface(0, 0).unwrap();
    let published = resources.point_surface(0, 0).unwrap();
    set_viewport(&device, 0, 0, 8, 8).unwrap();
    device.set_depth_stencil_surface(None).unwrap();
    device.set_render_target(0, retained).unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x0040_0000, 1.0, 0)
        .unwrap();
    device.set_render_target(0, published).unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x00c0_0000, 1.0, 0)
        .unwrap();
    let region = RECT {
        left: 2,
        top: 1,
        right: 6,
        bottom: 5,
    };
    super::restore_static_point_region(&device, retained, published, region).unwrap();
    let pixels = read_r32f(&device, published);
    for y in 0..8 {
        for x in 0..8 {
            let expected = if (2..6).contains(&x) && (1..5).contains(&y) {
                64.0 / 255.0
            } else {
                192.0 / 255.0
            };
            assert!(
                (pixels[y * 8 + x] - expected).abs() < 0.001,
                "regional restore changed ({x},{y}): {}",
                pixels[y * 8 + x]
            );
        }
    }
}

#[test]
fn moving_cube_reuses_neutral_faces_and_clears_old_depth() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    let size = 16;
    let resources = PointResources::create(&device, 1, size).unwrap();
    let target = resources.point_surface(0, 2).unwrap();
    let sentinel = device
        .create_render_target_texture(size, size, D3DFMT_R32F)
        .unwrap()
        .surface_level(0)
        .unwrap();
    let mut wrote = false;

    resources
        .prepare_moving_face(&device, 0, 2, false, &mut wrote)
        .unwrap();
    assert!(wrote);
    assert!(read_r32f(&device, target).iter().all(|&depth| depth == 1.0));

    device.set_depth_stencil_surface(None).unwrap();
    device.set_render_target(0, &sentinel).unwrap();
    wrote = false;
    resources
        .prepare_moving_face(&device, 0, 2, false, &mut wrote)
        .unwrap();
    assert!(!wrote, "a second empty moving face issued another clear");
    assert_eq!(device.render_target(0).unwrap().as_raw(), sentinel.as_raw());
    assert!(read_r32f(&device, target).iter().all(|&depth| depth == 1.0));

    resources
        .prepare_moving_face(&device, 0, 2, true, &mut wrote)
        .unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0xFF40_0000, 1.0, 0)
        .unwrap();
    assert!(read_r32f(&device, target).iter().all(|&depth| depth < 0.5));

    wrote = false;
    resources
        .prepare_moving_face(&device, 0, 2, false, &mut wrote)
        .unwrap();
    assert!(wrote, "a formerly occupied face needs a new neutral clear");
    assert!(read_r32f(&device, target).iter().all(|&depth| depth == 1.0));

    resources
        .begin_static_refresh(&device, 0, 2, super::PointActorRegion::Full, true)
        .unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0xFF40_0000, 1.0, 0)
        .unwrap();
    wrote = false;
    assert!(
        resources
            .prepare_moving_face(&device, 0, 2, false, &mut wrote)
            .unwrap()
    );
    assert!(wrote);
    assert!(read_r32f(&device, target).iter().all(|&depth| depth == 1.0));

    resources
        .begin_static_refresh(&device, 0, 2, super::PointActorRegion::Full, false)
        .unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0xFF40_0000, 1.0, 0)
        .unwrap();
    resources
        .publish_static_region(
            &device,
            0,
            2,
            RECT {
                left: 0,
                top: 0,
                right: size as i32,
                bottom: size as i32,
            },
        )
        .unwrap();
    wrote = false;
    assert!(
        resources
            .prepare_moving_face(&device, 0, 2, false, &mut wrote)
            .unwrap()
    );
    assert!(wrote);
    assert!(read_r32f(&device, target).iter().all(|&depth| depth == 1.0));
}

#[test]
#[ignore = "explicit D3D9 point-face clear and publication GPU benchmark"]
fn benchmark_static_point_face_publication() {
    use libpsycho::os::windows::directx9::GpuTimer9;
    libpsycho::logger::Logger::new()
        .with_level(log::LevelFilter::Info)
        .init()
        .unwrap();
    let owner = raster_test_device();
    let device = owner.as_ref();
    let resolution = 512;
    let resources = PointResources::create(&device, 1, resolution).unwrap();
    for region in [
        super::PointActorRegion::Full,
        super::PointActorRegion::Rect(super::ClipmapRect {
            left: 64,
            top: 64,
            right: 128,
            bottom: 128,
        }),
    ] {
        let rect = region.rect(resolution).unwrap();
        let mut samples = [Vec::new(), Vec::new()];
        // Alternate order and discard the first pair. Time the six actual
        // target clears and optional publication transfers without casters.
        for round in 0..8 {
            for sampled in [round % 2 != 0, round % 2 == 0] {
                let mut timer = GpuTimer9::new(&device).unwrap();
                device.begin_scene().unwrap();
                timer.begin().unwrap();
                for _ in 0..8 {
                    for face in 0..6 {
                        device
                            .set_render_state(super::D3DRS_SCISSORTESTENABLE, 0)
                            .unwrap();
                        resources
                            .begin_static_refresh(&device, 0, face, region, sampled)
                            .unwrap();
                        if !sampled {
                            super::restore_static_point_region(
                                &device,
                                resources.static_surface(0, face).unwrap(),
                                resources.point_surface(0, face).unwrap(),
                                rect,
                            )
                            .unwrap();
                        }
                    }
                }
                timer.end().unwrap();
                device.end_scene().unwrap();
                let start = std::time::Instant::now();
                let seconds = loop {
                    if let Some(elapsed) = timer.poll_seconds(true).unwrap() {
                        break elapsed;
                    }
                    assert!(start.elapsed().as_secs() < 10);
                    std::thread::yield_now();
                };
                if round != 0 {
                    samples[usize::from(sampled)].push(seconds * 1000.0 / 8.0);
                }
            }
        }
        let [backed, direct] = samples.map(|mut times| {
            times.sort_by(f64::total_cmp);
            times[times.len() / 2]
        });
        log::info!(
            "[SHADOWS] Six static face clears, region width {}: copied {backed:.4} ms, direct {direct:.4} ms",
            rect.right - rect.left
        );
    }
    libpsycho::logger::Logger::shutdown();
}

#[test]
fn static_refresh_scissor_excludes_changes_beyond_the_light_volume() {
    let matrix = super::point_cube_views([0.0; 3], 512.0).unwrap()[0].world_to_shadow;
    let footprint = |bounds: &[[f32; 4]]| {
        super::point_bounds_region(bounds, [0.0; 3], 512.0, matrix, [0.0; 3], 0, 512)
            .rect(512)
            .map(|r| (r.left, r.top, r.right, r.bottom))
    };
    let local = [128.0, 50.0, 16.0, 8.0];
    let remote = [2048.0, -1024.0, -1200.0, 128.0];
    let crossing = [516.0, 0.0, 0.0, 8.0];
    let local_rect = footprint(&[local]).unwrap();
    assert_eq!(footprint(&[local, remote]), Some(local_rect));
    assert!(footprint(&[remote]).is_none());
    assert!(footprint(&[crossing]).is_some());
}

#[test]
fn scoped_static_refresh_preserves_complete_depth_for_first_actor_and_departure() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    let resources = PointResources::create(&device, 1, 8).unwrap();
    let sampled = resources.point_surface(0, 2).unwrap();
    let backing = resources.static_surface(0, 2).unwrap();
    device.set_depth_stencil_surface(None).unwrap();
    for (target, color) in [(sampled, 0x0040_0000), (backing, 0x00C0_0000)] {
        device.set_render_target(0, target).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, color, 1.0, 0)
            .unwrap();
    }

    let region = super::PointActorRegion::Rect(super::ClipmapRect {
        left: 2,
        top: 1,
        right: 5,
        bottom: 7,
    });
    resources
        .begin_static_refresh(&device, 0, 2, region, true)
        .unwrap();
    resources.save_static_backing(&device, 0, 2).unwrap();
    let expected = read_r32f(&device, sampled);
    for y in 0..8 {
        for x in 0..8 {
            let depth = if (2..5).contains(&x) && (1..7).contains(&y) {
                1.0
            } else {
                64.0 / 255.0
            };
            assert!((expected[y * 8 + x] - depth).abs() < 0.001);
        }
    }
    assert_eq!(read_r32f(&device, backing), expected);

    let actor = RECT {
        left: 1,
        top: 3,
        right: 7,
        bottom: 6,
    };
    device
        .set_render_state(super::D3DRS_SCISSORTESTENABLE, 0)
        .unwrap();
    device.set_render_target(0, sampled).unwrap();
    device
        .clear_attachment_rect(&actor, D3DCLEAR_TARGET as u32, 0, 1.0, 0)
        .unwrap();
    assert_ne!(read_r32f(&device, sampled), expected);
    super::restore_static_point_region(&device, backing, sampled, actor).unwrap();
    assert_eq!(read_r32f(&device, sampled), expected);
}

#[test]
fn point_resources_cache_every_face_with_the_matching_cube_owner() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    let resources = PointResources::create(&device, 2, 4).expect("point resources");

    assert_eq!(resources.point_surfaces.len(), 12);
    assert_eq!(resources.static_surfaces.len(), 12);
    for light in 0..2 {
        for (face, cube_face) in CUBE_FACES.into_iter().enumerate() {
            let queried_point = resources.cube_owners().0[light]
                .surface(cube_face, 0)
                .expect("published face query");
            let queried_static = resources.cube_owners().1[light]
                .surface(cube_face, 0)
                .expect("static face query");
            assert_eq!(
                resources
                    .point_surface(light, face)
                    .expect("cached published face")
                    .as_raw(),
                queried_point.as_raw()
            );
            assert_eq!(
                resources
                    .static_surface(light, face)
                    .expect("cached static face")
                    .as_raw(),
                queried_static.as_raw()
            );
        }
    }
}

#[test]
fn same_quality_point_resource_growth_preserves_existing_cube_maps() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    let mut resources = PointResources::create(&device, 1, 4).expect("point resources");
    let point_identity = resources
        .point_surface(0, 0)
        .expect("initial published face")
        .as_raw();
    let static_identity = resources
        .static_surface(0, 0)
        .expect("initial static face")
        .as_raw();
    device
        .set_render_target(
            0,
            resources
                .point_surface(0, 0)
                .expect("initial published target"),
        )
        .expect("bind initial published target");
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x0040_0000, 1.0, 0)
        .expect("seed retained point depth");

    resources.grow(&device, 2).expect("grow point resources");

    assert_eq!(resources.cube_owners().0.len(), 2);
    assert_eq!(resources.cube_owners().1.len(), 2);
    assert_eq!(resources.point_surfaces.len(), 12);
    assert_eq!(resources.static_surfaces.len(), 12);
    assert_eq!(
        resources
            .point_surface(0, 0)
            .expect("retained published face")
            .as_raw(),
        point_identity
    );
    assert_eq!(
        resources
            .static_surface(0, 0)
            .expect("retained static face")
            .as_raw(),
        static_identity
    );
    let retained = read_r32f(
        &device,
        resources
            .point_surface(0, 0)
            .expect("retained published depth"),
    );
    assert!(
        retained
            .iter()
            .all(|depth| (depth - 64.0 / 255.0).abs() < 0.01),
        "same-quality growth discarded the existing point map: {retained:?}"
    );
    resources.point_surface(1, 5).expect("new published face");
    resources.static_surface(1, 5).expect("new static face");
}

#[test]
fn point_accumulation_clears_departed_coverage_from_both_mrt_targets() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    let deficit = device
        .create_render_target_texture(4, 4, D3DFMT_R32F)
        .expect("deficit test target");
    let total = device
        .create_render_target_texture(4, 4, D3DFMT_R32F)
        .expect("total test target");
    let targets = LocalLightConsumerTargets {
        deficit_surface: deficit.surface_level(0).expect("deficit surface"),
        deficit,
        total_surface: total.surface_level(0).expect("total surface"),
        total,
        width: 4,
        height: 4,
        initialized: Cell::new(false),
        previous_coverage: Cell::new(None),
    };
    device
        .set_render_target(0, &targets.deficit_surface)
        .expect("deficit MRT binding");
    device
        .set_render_target(1, &targets.total_surface)
        .expect("total MRT binding");

    let previous = LightScissorRect {
        left: 0,
        top: 0,
        right: 2,
        bottom: 2,
    };
    prepare_local_light_accumulation(&device, &targets).expect("initial full clear");
    device
        .clear_attachment_rect(
            &RECT {
                left: 0,
                top: 0,
                right: 2,
                bottom: 2,
            },
            D3DCLEAR_TARGET as u32,
            0x00ff_0000,
            1.0,
            0,
        )
        .expect("first-frame point data");
    targets.previous_coverage.set(Some(previous));

    // Mark a texel in the gap between coverage rectangles. Readback
    // distinguishes a redundant MRT write from an untouched pixel.
    device
        .clear_attachment_rect(
            &RECT {
                left: 3,
                top: 0,
                right: 4,
                bottom: 1,
            },
            D3DCLEAR_TARGET as u32,
            0x0080_0000,
            1.0,
            0,
        )
        .expect("instrument the clear footprint");

    let current = LightScissorRect {
        left: 2,
        top: 1,
        right: 4,
        bottom: 3,
    };
    prepare_local_light_accumulation(&device, &targets).expect("clear last successful coverage");
    device
        .clear_attachment_rect(
            &RECT {
                left: 2,
                top: 1,
                right: 4,
                bottom: 3,
            },
            D3DCLEAR_TARGET as u32,
            0x00ff_0000,
            1.0,
            0,
        )
        .expect("second-frame point data");

    let deficit_pixels = read_r32f(&device, &targets.deficit_surface);
    let total_pixels = read_r32f(&device, &targets.total_surface);
    assert_eq!(deficit_pixels, total_pixels, "MRT clear ownership diverged");
    for y in 0..4 {
        for x in 0..4 {
            let expected = if (2..4).contains(&x) && (1..3).contains(&y) {
                1.0
            } else if x == 3 && y == 0 {
                128.0 / 255.0
            } else {
                0.0
            };
            assert!(
                (deficit_pixels[y * 4 + x] - expected).abs() <= f32::EPSILON,
                "stale point accumulation at ({x}, {y}): {:?}",
                deficit_pixels
            );
        }
    }

    targets.previous_coverage.set(Some(current));
    targets.invalidate();
    prepare_local_light_accumulation(&device, &targets).expect("post-failure full clear");
    device
        .clear_attachment_rect(
            &RECT {
                left: 0,
                top: 3,
                right: 1,
                bottom: 4,
            },
            D3DCLEAR_TARGET as u32,
            0x00ff_0000,
            1.0,
            0,
        )
        .expect("recovered point data");
    let recovered_deficit = read_r32f(&device, &targets.deficit_surface);
    let recovered_total = read_r32f(&device, &targets.total_surface);
    assert_eq!(recovered_deficit, recovered_total);
    for y in 0..4 {
        for x in 0..4 {
            let expected = if x == 0 && y == 3 { 1.0 } else { 0.0 };
            assert!(
                (recovered_deficit[y * 4 + x] - expected).abs() <= f32::EPSILON,
                "interrupted-frame data survived recovery at ({x}, {y}): {:?}",
                recovered_deficit
            );
        }
    }
}

#[test]
fn point_only_source_copy_preserves_pixels_outside_receiver_coverage() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    let source = device
        .create_render_target_texture(4, 4, D3DFMT_R32F)
        .expect("point-only source texture");
    let destination = device
        .create_render_target_texture(4, 4, D3DFMT_R32F)
        .expect("point-only destination texture");
    let source_surface = source.surface_level(0).expect("point-only source surface");
    let destination_surface = destination
        .surface_level(0)
        .expect("point-only destination surface");
    device
        .set_render_target(0, &source_surface)
        .expect("bind point-only source");
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x00ff_0000, 1.0, 0)
        .expect("seed point-only source");
    device
        .set_render_target(0, &destination_surface)
        .expect("bind point-only destination");
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x0040_0000, 1.0, 0)
        .expect("seed point-only destination");

    let coverage = LightScissorRect {
        left: 1,
        top: 1,
        right: 3,
        bottom: 3,
    };
    copy_consumer_source(
        &device,
        &source_surface,
        &destination_surface,
        Some(coverage),
    )
    .expect("copy point-only source coverage");

    let pixels = read_r32f(&device, &destination_surface);
    for y in 0..4 {
        for x in 0..4 {
            let expected = if (1..3).contains(&x) && (1..3).contains(&y) {
                1.0
            } else {
                64.0 / 255.0
            };
            assert!(
                (pixels[y * 4 + x] - expected).abs() < 0.01,
                "point-only source copy overwrote ({x}, {y}) outside {coverage:?}: {pixels:?}"
            );
        }
    }
}

#[test]
fn local_shadow_silhouette_has_coverage_between_lit_and_blocked_receivers() {
    for reversed in [false, true] {
        verify_local_shadow_edge(reversed);
    }
}

fn verify_local_shadow_edge(reversed: bool) {
    use super::super::shaders::{point_accumulation_source, point_only_composite_source};
    use libpsycho::os::windows::directx9::D3DFMT_A16B16G16R16F;
    let owner = raster_test_device();
    let device = owner.as_ref();
    const SIZE: u32 = 32;
    let surface_texture = |format| {
        device
            .create_render_target_texture(SIZE, SIZE, format)
            .unwrap()
    };
    let depth = surface_texture(D3DFMT_R32F);
    let source = surface_texture(D3DFMT_A16B16G16R16F);
    let deficit = surface_texture(D3DFMT_A16B16G16R16F);
    let total = surface_texture(D3DFMT_A16B16G16R16F);
    let output = surface_texture(D3DFMT_R32F);
    let clear = |surface: &Surface9, size, color| {
        device.set_render_target(0, surface).unwrap();
        set_viewport(&device, 0, 0, size, size).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, color, 1.0, 0)
            .unwrap();
    };
    bind_fullscreen_state(&device).unwrap();
    let cube = device
        .create_cube_render_target_texture(256, D3DFMT_R32F)
        .unwrap();
    for face in CUBE_FACES {
        clear(&cube.surface(face, 0).unwrap(), 256, 0xffffffff);
    }
    // A hard blocker ends halfway across the occupied negative-Z face.
    // The shipped receiver reads radial depth, reconstructs its floor
    // normal, and publishes real FP16 deficit, total and receiver keys.
    // The last bound face is negative Z. A sloped silhouette crosses
    // several raster rows. Leave the farther half of each row clear.
    for y in 0..256 {
        device
            .clear_attachment_rect(
                &RECT {
                    left: 0,
                    top: y,
                    right: 128 + (y - 128) / 3,
                    bottom: y + 1,
                },
                D3DCLEAR_TARGET as u32,
                0x000a0000,
                1.0,
                0,
            )
            .unwrap();
    }
    clear(&source.surface_level(0).unwrap(), SIZE, 0xff808080);
    clear(
        &depth.surface_level(0).unwrap(),
        SIZE,
        if reversed { 0x007f0000 } else { 0x00800000 },
    );
    device
        .clear_attachment_rect(
            &RECT {
                left: 0,
                top: 0,
                right: 32,
                bottom: 4,
            },
            D3DCLEAR_TARGET as u32,
            if reversed { 0 } else { 0xffffffff },
            1.0,
            0,
        )
        .unwrap();
    let program = |name, src: Vec<u8>| {
        device
            .create_pixel_shader(
                &crate::shaders::compile_hlsl_source_target(name, &src, "ps_3_0").unwrap(),
            )
            .unwrap()
    };
    let receiver = program("point-silhouette-receiver", point_accumulation_source(1));
    let compose = program("point-silhouette-compose", point_only_composite_source());
    let size = SIZE as f32;
    device
        .set_render_target(0, &deficit.surface_level(0).unwrap())
        .unwrap();
    device
        .set_render_target(1, &total.surface_level(0).unwrap())
        .unwrap();
    device.set_texture(0, &depth).unwrap();
    device.set_cube_texture(1, &cube).unwrap();
    for sampler in [0, 1] {
        set_point_clamp_sampler(&device, sampler).unwrap();
    }
    device
        .set_pixel_shader_constant_f(
            0,
            &[
                [size, size, 1.0 / size, 1.0 / size],
                super::point_depth_constants([5000.0, 995.0, 5.0, 1000.0], f32::from(reversed)),
                super::point_frustum_constants([-0.2, 0.2, -0.2, 0.2]),
                [1.0, 0.0, 0.0, 0.0],
                [0.0, 1.0, 0.0, 0.0],
                [0.0, 0.0, 1.0, 0.0],
                [0.0, 1.0, 0.018, 256.0],
                [0.0, 0.0, 0.0, 100.0],
            ],
        )
        .unwrap();
    device
        .set_pixel_shader_constant_f(19, &[[1.0, 1.0, 1.0, 0.0]])
        .unwrap();
    device
        .set_pixel_shader_constant_f(31, &[[100.0, 1.0, 0.0, 0.0]])
        .unwrap();
    device.set_pixel_shader(&receiver).unwrap();
    device.begin_scene().unwrap();
    super::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
    device.clear_render_target(1).unwrap();
    device
        .set_render_target(0, &output.surface_level(0).unwrap())
        .unwrap();
    for (sampler, texture) in [(0, &source), (1, &depth), (3, &deficit), (6, &total)] {
        device.set_texture(sampler, texture).unwrap();
        set_point_clamp_sampler(&device, sampler).unwrap();
    }
    device.set_pixel_shader_constant_f(23, &[[0.0; 4]]).unwrap();
    device
        .set_pixel_shader_constant_f(26, &[[1.0 / 65536.0, 0.0, 0.0, 0.0]])
        .unwrap();
    device
        .set_pixel_shader_constant_f(31, &[[0.0; 4], [1.0, 1.0, 0.0, 0.0]])
        .unwrap();
    device.set_pixel_shader(&compose).unwrap();
    super::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
    device.end_scene().unwrap();
    let image = read_r32f(&device, &output.surface_level(0).unwrap());
    let lit = 128.0 / 255.0;
    assert!(
        image[..3 * 32].iter().all(|v| (v - lit).abs() < 0.002),
        "sky acquired shadow"
    );
    for row in image.chunks_exact(32).skip(10).take(12) {
        assert!(
            row.iter().filter(|&&v| v < 0.002).count() >= 9,
            "lost blocker: {row:?}"
        );
        assert!(
            row.iter().filter(|&&v| (v - lit).abs() < 0.002).count() >= 9,
            "lost lit floor: {row:?}"
        );
        assert!(
            row.iter().any(|&v| v > 0.02 && v < lit - 0.02),
            "binary floor silhouette: {row:?}"
        );
    }
    // Render the same final pixels through two separated light regions.
    // A sentinel in the gap proves the draw skips it on the real device.
    let regions = [
        Some(LightScissorRect {
            left: 0,
            top: 2,
            right: 19,
            bottom: 22,
        }),
        Some(LightScissorRect {
            left: 24,
            top: 8,
            right: 32,
            bottom: 30,
        }),
    ];
    let plan = super::point_consumer_plan(regions, 2);
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x00400000, 1.0, 0)
        .unwrap();
    device.begin_scene().unwrap();
    super::draw_point_composite(&device, plan, plan.coverage().unwrap(), SIZE, SIZE).unwrap();
    device.end_scene().unwrap();
    let sparse = read_r32f(&device, &output.surface_level(0).unwrap());
    for (i, pixel) in sparse.into_iter().enumerate() {
        let (x, y) = (i as u32 % SIZE, i as u32 / SIZE);
        let covered = regions
            .iter()
            .flatten()
            .any(|r| (r.left..r.right).contains(&x) && (r.top..r.bottom).contains(&y));
        let expected = if covered { image[i] } else { 64.0 / 255.0 };
        assert!(
            (pixel - expected).abs() < 0.002,
            "sparse composition at ({x},{y}): {pixel} vs {expected}"
        );
    }
}

/// Render one magnified diagonal cube-texel edge through the shipped point
/// accumulator and return each receiver pixel's occluded fraction.
///
/// The cube face holds a 1:3 sloped blocker edge at 64 texels while the
/// 128-pixel receiver spans about 13 face texels, so each cube texel covers
/// roughly ten screen pixels. This is the reported pixelated-border case:
/// a magnified local-light silhouette on a planar receiver.
fn magnified_point_edge_fractions(reversed: bool) -> Vec<Option<f32>> {
    use super::super::shaders::point_accumulation_source;
    use libpsycho::os::windows::directx9::D3DFMT_A16B16G16R16F;
    let owner = raster_test_device();
    let device = owner.as_ref();
    const SIZE: u32 = 128;
    const FACE: u32 = 64;
    let surface_texture = |format| {
        device
            .create_render_target_texture(SIZE, SIZE, format)
            .unwrap()
    };
    let depth = surface_texture(D3DFMT_R32F);
    let deficit = surface_texture(D3DFMT_A16B16G16R16F);
    let total = surface_texture(D3DFMT_A16B16G16R16F);
    bind_fullscreen_state(&device).unwrap();
    let cube = device
        .create_cube_render_target_texture(FACE, D3DFMT_R32F)
        .unwrap();
    for face in CUBE_FACES {
        device
            .set_render_target(0, &cube.surface(face, 0).unwrap())
            .unwrap();
        set_viewport(&device, 0, 0, FACE, FACE).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0xffffffff, 1.0, 0)
            .unwrap();
    }
    // The last bound face is negative Z, which owns the receiver directions.
    for y in 0..FACE as i32 {
        device
            .clear_attachment_rect(
                &RECT {
                    left: 0,
                    top: y,
                    right: 32 + (y - 32) / 3,
                    bottom: y + 1,
                },
                D3DCLEAR_TARGET as u32,
                0x000a0000,
                1.0,
                0,
            )
            .unwrap();
    }
    device
        .set_render_target(0, &depth.surface_level(0).unwrap())
        .unwrap();
    set_viewport(&device, 0, 0, SIZE, SIZE).unwrap();
    device
        .clear_attachments(
            D3DCLEAR_TARGET as u32,
            if reversed { 0x007f0000 } else { 0x00800000 },
            1.0,
            0,
        )
        .unwrap();
    let receiver = device
        .create_pixel_shader(
            &crate::shaders::compile_hlsl_source_target(
                "point-magnified-edge",
                &point_accumulation_source(1),
                "ps_3_0",
            )
            .unwrap(),
        )
        .unwrap();
    device
        .set_render_target(0, &deficit.surface_level(0).unwrap())
        .unwrap();
    device
        .set_render_target(1, &total.surface_level(0).unwrap())
        .unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
        .unwrap();
    device.set_texture(0, &depth).unwrap();
    device.set_cube_texture(1, &cube).unwrap();
    for sampler in [0, 1] {
        set_point_clamp_sampler(&device, sampler).unwrap();
    }
    let size = SIZE as f32;
    device
        .set_pixel_shader_constant_f(
            0,
            &[
                [size, size, 1.0 / size, 1.0 / size],
                super::point_depth_constants([5000.0, 995.0, 5.0, 1000.0], f32::from(reversed)),
                super::point_frustum_constants([-0.2, 0.2, -0.2, 0.2]),
                [1.0, 0.0, 0.0, 0.0],
                [0.0, 1.0, 0.0, 0.0],
                [0.0, 0.0, 1.0, 0.0],
                [f32::from(reversed), 1.0, 0.018, FACE as f32],
                [0.0, 0.0, 0.0, 100.0],
            ],
        )
        .unwrap();
    device
        .set_pixel_shader_constant_f(19, &[[1.0, 1.0, 1.0, 0.0]])
        .unwrap();
    device
        .set_pixel_shader_constant_f(31, &[[100.0, 1.0, 0.0, 0.0]])
        .unwrap();
    device.set_pixel_shader(&receiver).unwrap();
    device.begin_scene().unwrap();
    super::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
    device.end_scene().unwrap();
    device.clear_render_target(1).unwrap();
    let read = |texture: &libpsycho::os::windows::directx9::Texture9| {
        let surface = texture.surface_level(0).unwrap();
        let staging = device
            .create_system_memory_surface(SIZE, SIZE, D3DFMT_A16B16G16R16F)
            .unwrap();
        device.copy_render_target_data(&surface, &staging).unwrap();
        staging.read_rgba16f().unwrap()
    };
    let deficit = read(&deficit);
    let total = read(&total);
    deficit
        .into_iter()
        .zip(total)
        .map(|(deficit, total)| (total[0] > 0.0).then(|| deficit[0] / total[0]))
        .collect()
}

#[test]
fn magnified_point_shadow_edge_is_filtered_instead_of_texel_stepped() {
    const SIZE: usize = 128;
    for reversed in [false, true] {
        let fractions = magnified_point_edge_fractions(reversed);
        let lit = fractions.iter().flatten().filter(|f| **f < 0.01).count();
        let blocked = fractions.iter().flatten().filter(|f| **f > 0.99).count();
        // The filter must keep the full shadow interior and the full lit
        // floor; softening only the silhouette band is acceptable.
        assert!(lit > SIZE * SIZE / 4, "lost lit receiver ({lit})");
        assert!(
            blocked > SIZE * SIZE / 4,
            "lost blocker interior ({blocked})"
        );
        let mut steepest = 0.0f32;
        let mut partial = 0usize;
        for y in 0..SIZE {
            for x in 0..SIZE {
                let Some(center) = fractions[y * SIZE + x] else {
                    continue;
                };
                if center > 0.02 && center < 0.98 {
                    partial += 1;
                }
                for (nx, ny) in [(x + 1, y), (x, y + 1)] {
                    if nx < SIZE
                        && ny < SIZE
                        && let Some(neighbor) = fractions[ny * SIZE + nx]
                    {
                        steepest = steepest.max((neighbor - center).abs());
                    }
                }
            }
        }
        // A cube texel spans about ten receiver pixels. Percentage-closer
        // filtering spreads each silhouette over that footprint; a hard
        // single-texel compare jumps from lit to fully blocked in one pixel.
        assert!(
            steepest <= 0.3,
            "reversed={reversed}: texel-stepped silhouette, adjacent jump {steepest}"
        );
        assert!(
            partial >= SIZE * 4,
            "reversed={reversed}: only {partial} filtered silhouette pixels"
        );
    }
}

#[test]
fn point_cube_gpu_path_publishes_static_depth_and_merges_the_matching_direction() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    let static_cube = device
        .create_cube_render_target_texture(4, D3DFMT_R32F)
        .expect("static cube");
    let published_cube = device
        .create_cube_render_target_texture(4, D3DFMT_R32F)
        .expect("published cube");

    for (face, face_type) in CUBE_FACES.into_iter().enumerate() {
        let surface = static_cube.surface(face_type, 0).expect("static face");
        device
            .set_render_target(0, &surface)
            .expect("static target");
        let red = match face {
            // The test vertex publishes `toLight = +X`; D3D cube sampling
            // must apply the receiver's (-X, -Y, +Z) transform and select
            // NEGATIVE_X. POSITIVE_X is deliberately farther so the old,
            // untransformed lookup produces a measurably wrong result.
            0 => 0x00C0_0000,
            1 => 0x0040_0000,
            _ => 0x00FF_0000,
        };
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, red, 1.0, 0)
            .expect("static face clear");
    }

    let static_surface = static_cube
        .surface(CUBE_FACES[1], 0)
        .expect("negative-X static face");
    let published_surface = published_cube
        .surface(CUBE_FACES[4], 0)
        .expect("published test face");
    publish_static_point_face(&device, &static_surface, &published_surface)
        .expect("static publication");
    let static_pixels = read_r32f(&device, &published_surface);
    assert!(
        static_pixels
            .iter()
            .all(|depth| (depth - 64.0 / 255.0).abs() < 0.01),
        "static-only publication produced neutral or corrupted depth: {static_pixels:?}"
    );

    const TEST_VERTEX: &[u8] = br#"
float4 LightVector : register(c0);
struct Input { float4 position : POSITION; };
struct Output {
    float4 position : POSITION;
    float3 lightVector : TEXCOORD0;
    float2 uv : TEXCOORD1;
};
Output Main(Input input) {
    Output output;
    output.position = input.position;
    output.lightVector = LightVector.xyz;
    output.uv = 0.0f;
    return output;
}
"#;
    let vertex_bytecode = crate::shaders::compile_hlsl_source_target(
        "shadow_cube_execution_test.vs",
        TEST_VERTEX,
        "vs_3_0",
    )
    .expect("test vertex shader");
    let pixel_bytecode = crate::shaders::compile_hlsl_source_target(
        "shadow_cube_execution_test.ps",
        CUBE_PIXEL_SOURCE,
        "ps_3_0",
    )
    .expect("production cube pixel shader");
    let vertex_shader = device
        .create_vertex_shader(&vertex_bytecode)
        .expect("vertex shader object");
    let pixel_shader = device
        .create_pixel_shader(&pixel_bytecode)
        .expect("pixel shader object");

    device
        .set_render_target(0, &published_surface)
        .expect("published target");
    device
        .set_depth_stencil_surface(None)
        .expect("no depth surface");
    set_viewport(&device, 0, 0, 4, 4).expect("test viewport");
    device.set_fvf(D3DFVF_XYZ).expect("position FVF");
    device
        .set_vertex_shader(&vertex_shader)
        .expect("test vertex program");
    device
        .set_pixel_shader(&pixel_shader)
        .expect("production cube program");
    device
        .set_vertex_shader_constant_f(0, &[[1.0, 0.0, 0.0, 0.0]])
        .expect("light vector");
    device
        .set_pixel_shader_constant_f(0, &[[0.0, 0.0, 2.0, 1.0]])
        .expect("radial-depth contract");
    device
        .set_cube_texture(1, &static_cube)
        .expect("static cube sampler");
    set_point_clamp_sampler(&device, 1).expect("point cube sampler");
    device
        .set_render_state(D3DRS_ZENABLE, 0)
        .expect("disable depth test");
    device
        .set_render_state(D3DRS_ZWRITEENABLE, 0)
        .expect("disable depth writes");
    device
        .set_render_state(D3DRS_ALPHABLENDENABLE, 0)
        .expect("disable blending");
    device
        .set_render_state(D3DRS_COLORWRITEENABLE, 0xF)
        .expect("enable color writes");
    device
        .set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)
        .expect("disable culling");
    let triangle = [
        PositionVertex {
            position: [-1.0, -1.0, 0.5],
        },
        PositionVertex {
            position: [-1.0, 3.0, 0.5],
        },
        PositionVertex {
            position: [3.0, -1.0, 0.5],
        },
    ];
    device.begin_scene().expect("begin raster test");
    unsafe {
        device
            .draw_primitive_up(D3DPT_TRIANGLELIST, 1, &triangle)
            .expect("actor-depth draw");
    }
    device.end_scene().expect("end raster test");

    let merged = read_r32f(&device, &published_surface);
    assert!(
        merged
            .iter()
            .all(|depth| (depth - 64.0 / 255.0).abs() < 0.02),
        "actor merge sampled the wrong cube direction or erased static depth: {merged:?}"
    );
}

#[test]
fn shadow_state_journals_restore_their_extended_constant_ranges() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    assert_eq!(ShadowProducerState9::TEXTURE_STAGE_COUNT, 16);
    assert_eq!(ShadowProducerState9::SAMPLER_COUNT, 2);
    assert_eq!(ShadowProducerState9::STREAM_COUNT, 16);
    assert_eq!(ShadowProducerState9::VERTEX_CONSTANT_COUNT, 146);
    assert_eq!(ShadowProducerState9::PIXEL_CONSTANT_COUNT, 1);
    assert_eq!(ShadowConsumerState9::TEXTURE_STAGE_COUNT, 13);
    assert_eq!(ShadowConsumerState9::SAMPLER_COUNT, 13);
    assert_eq!(ShadowConsumerState9::STREAM_COUNT, 1);
    assert_eq!(ShadowConsumerState9::VERTEX_CONSTANT_COUNT, 0);
    assert_eq!(ShadowConsumerState9::PIXEL_CONSTANT_COUNT, 43);

    let expected = [[0.125, 0.25, 0.5, 1.0]];
    device
        .set_pixel_shader_constant_f(42, &expected)
        .expect("last point-metadata constant");
    device
        .set_render_state(D3DRS_ZENABLE, 1)
        .expect("initial depth state");
    let journal = ShadowConsumerState9::capture(&device).expect("consumer state journal");
    device
        .set_pixel_shader_constant_f(42, &[[9.0; 4]])
        .expect("mutated point metadata");
    device
        .set_render_state(D3DRS_ZENABLE, 0)
        .expect("mutated depth state");
    journal.restore(&device).expect("consumer state restore");

    let mut restored = [[0.0; 4]];
    device
        .pixel_shader_constant_f(42, &mut restored)
        .expect("restored point metadata");
    assert_eq!(restored, expected);
    assert_eq!(device.render_state(D3DRS_ZENABLE).expect("depth state"), 1);
}

#[test]
fn extending_shadow_distance_refreshes_every_changed_nvr_interval() {
    let base = practical_cascade_splits(5.0, 28_000.0, 6_000.0, 0.9).expect("base splits");
    let extended = practical_cascade_splits(5.0, 28_000.0, 20_000.0, 0.9).expect("extended splits");
    assert_eq!(cascade_split_change_mask(base, extended), 0b1111);
}

#[test]
fn travel_refresh_keeps_receiver_coverage_during_streamed_root_changes() {
    // The existing camera fixture and shipped default split policy feed
    // the actual map constructor, work classifier, and scheduler. No
    // native pointers or reconstructed projection formula participate.
    let camera = ShadowCamera {
        near: 5.0,
        far: 28_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5625,
        frustum_top: 0.5625,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [10_000.0, -4_000.0, 800.0],
        fov_compensation: 1.0,
    };
    let sun = [0.4, 0.3, 0.866_025_4];
    let splits = practical_cascade_splits(camera.near, camera.far, 6_000.0, 0.9).unwrap();
    let cached =
        splits.map(|split| cascade_projection(camera, split, sun, NVR_CASCADE_RESOLUTION).unwrap());
    let spheres = cached.map(|projection| {
        [
            projection.center[0],
            projection.center[1],
            projection.center[2],
            projection.radius,
        ]
    });
    let mut scheduler = CascadeScheduler::default();
    scheduler.commit(scheduler.plan_at_millis(CascadeDirty::all(), 0));

    let dropped = ShadowCamera {
        translation: [
            camera.translation[0],
            camera.translation[1],
            camera.translation[2] - cached[0].radius * 0.25,
        ],
        ..camera
    };
    let requested = splits
        .map(|split| cascade_projection(dropped, split, sun, NVR_CASCADE_RESOLUTION).unwrap());
    let (mandatory, quality) = directional_refresh_work(
        false,
        CascadeDirty::from_mask(0b0100),
        None,
        0,
        spheres,
        [camera.translation; 4],
        [sun; 4],
        requested,
        dropped.translation,
        sun,
    );
    assert!(
        scheduler
            .plan_refreshes_at_millis(mandatory, quality, 1, None)
            .render[0],
        "a streamed outer-root change suppressed the mandatory near-map rebuild after a vertical drop"
    );

    // Cover a near-map guard crossing, an outer-map guard crossing, and
    // a discontinuity outside the complete retained volume. Both signs
    // exercise climbing and falling; all axes exercise ordinary travel.
    for distance in [
        cached[0].radius * 0.25,
        cached[3].radius * 0.25,
        cached[3].radius * 2.0,
    ] {
        for axis in 0..3 {
            for sign in [-1.0, 1.0] {
                let mut moved = camera;
                moved.translation[axis] += distance * sign;
                let requested = splits.map(|split| {
                    cascade_projection(moved, split, sun, NVR_CASCADE_RESOLUTION).unwrap()
                });
                let (coverage_dirty, _) = directional_refresh_work(
                    false,
                    CascadeDirty::none(),
                    None,
                    0,
                    spheres,
                    [camera.translation; 4],
                    [sun; 4],
                    requested,
                    moved.translation,
                    sun,
                );
                assert!(coverage_dirty.contains(0));
                for root_mask in 0..16 {
                    for profile_dirty in [
                        None,
                        Some(CascadeDirty::none()),
                        Some(CascadeDirty::from_mask(
                            (root_mask << 1 | root_mask >> 3) & 0b1111,
                        )),
                    ] {
                        let (mandatory, quality) = directional_refresh_work(
                            false,
                            CascadeDirty::from_mask(root_mask),
                            profile_dirty,
                            0,
                            spheres,
                            [camera.translation; 4],
                            [sun; 4],
                            requested,
                            moved.translation,
                            sun,
                        );
                        let plan = scheduler.plan_refreshes_at_millis(mandatory, quality, 1, None);
                        for index in 0..4 {
                            assert_eq!(
                                mandatory.contains(index),
                                coverage_dirty.contains(index)
                                    || root_mask & (1 << index) != 0
                                    || profile_dirty.is_some_and(|dirty| dirty.contains(index)),
                                "validity work expanded beyond the changed or expired maps"
                            );
                            if coverage_dirty.contains(index) {
                                assert!(
                                    plan.render[index],
                                    "travel retained an expired cascade: axis={axis}, sign={sign}, distance={distance}, roots={root_mask:04b}, profile={profile_dirty:?}, cascade={index}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }
    // Idle maps still require zero work; the validity fix must not turn
    // every presentation into four full atlas redraws.
    let (mandatory, quality) = directional_refresh_work(
        false,
        CascadeDirty::none(),
        None,
        0,
        spheres,
        [camera.translation; 4],
        [sun; 4],
        cached,
        camera.translation,
        sun,
    );
    assert_eq!(
        scheduler
            .plan_refreshes_at_millis(mandatory, quality, 1, None)
            .render,
        [false; 4]
    );
    for root_mask in 0..16 {
        let (mandatory, quality) = directional_refresh_work(
            false,
            CascadeDirty::from_mask(root_mask),
            None,
            0,
            spheres,
            [camera.translation; 4],
            [sun; 4],
            cached,
            camera.translation,
            sun,
        );
        assert_eq!(
            scheduler
                .plan_refreshes_at_millis(mandatory, quality, 1, None)
                .render,
            std::array::from_fn(|index| root_mask & (1 << index) != 0),
            "regional streaming dirtied stationary unrelated maps"
        );
    }
}

#[test]
fn projection_cache_ignores_subpixel_jitter_but_accumulates_real_changes() {
    let base = [5.0, 28_000.0, -1.0, 1.0, -0.5625, 0.5625];
    let mut jittered = base;
    let horizontal_half_pixel = (base[3] - base[2]) * 0.5 / 1920.0;
    let vertical_half_pixel = (base[5] - base[4]) * -0.5 / 1080.0;
    jittered[2] += horizontal_half_pixel;
    jittered[3] += horizontal_half_pixel;
    jittered[4] += vertical_half_pixel;
    jittered[5] += vertical_half_pixel;
    assert!(!projection_materially_changed(base, jittered));

    let mut changed_fov = base;
    changed_fov[2] -= 0.01;
    changed_fov[3] += 0.01;
    assert!(projection_materially_changed(base, changed_fov));

    let mut changed_lens = base;
    changed_lens[2] += 0.01;
    changed_lens[3] += 0.01;
    assert!(projection_materially_changed(base, changed_lens));
    assert!(projection_materially_changed(base, [f32::NAN; 6]));
}

#[test]
fn cached_cascade_matrix_rebases_from_map_origin_to_current_camera() {
    let matrix = [
        [2.0, 3.0, 5.0, 7.0],
        [11.0, 13.0, 17.0, 19.0],
        [23.0, 29.0, 31.0, 37.0],
        [41.0, 43.0, 47.0, 53.0],
    ];
    assert_eq!(
        translate_shadow_matrix(matrix, [4.0, 5.0, 6.0], [4.0, 5.0, 6.0]),
        matrix
    );

    let adjusted = translate_shadow_matrix(matrix, [11.0, 18.0, 35.0], [10.0, 20.0, 32.0]);
    for column in 0..4 {
        let expected = matrix[3][column] + matrix[0][column] - 2.0 * matrix[1][column]
            + 3.0 * matrix[2][column];
        assert_eq!(adjusted[3][column], expected);
    }
    assert_eq!(adjusted[..3], matrix[..3]);
}

#[test]
fn interior_no_work_path_ignores_dormant_exterior_state() {
    assert!(!directional_no_work_state_changed(
        false,
        CascadeDirty::all(),
        0,
        None,
    ));
    assert!(directional_no_work_state_changed(
        true,
        CascadeDirty::all(),
        0,
        Some(0),
    ));
    assert!(directional_no_work_state_changed(
        true,
        CascadeDirty::none(),
        0,
        None,
    ));
}

#[test]
fn translated_clipmap_delta_matches_receiver_texel_motion() {
    let retained_camera = ShadowCamera {
        near: 5.0,
        far: 28_000.0,
        frustum_left: -1.2,
        frustum_right: 1.2,
        frustum_bottom: -0.7,
        frustum_top: 0.7,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [12_345.0, -4_321.0, 800.0],
        fov_compensation: 1.0,
    };
    let desired_camera = ShadowCamera {
        translation: [12_537.0, -4_257.0, 832.0],
        ..retained_camera
    };
    let split = practical_cascade_splits(5.0, 28_000.0, 6_000.0, 0.9).expect("cascade profile")[0];
    let sun = [0.4, 0.3, 0.866_025_4];
    let retained = cascade_projection(retained_camera, split, sun, NVR_CASCADE_RESOLUTION)
        .expect("retained projection");
    let requested = cascade_projection(desired_camera, split, sun, NVR_CASCADE_RESOLUTION)
        .expect("desired projection");
    let desired_in_retained_origin = translate_shadow_matrix(
        requested.world_to_shadow,
        retained_camera.translation,
        desired_camera.translation,
    );
    let delta = clipmap_texel_delta(
        retained.world_to_shadow,
        desired_in_retained_origin,
        NVR_CASCADE_RESOLUTION,
    )
    .expect("stable projection must move by whole texels");
    assert_ne!(delta, [0, 0]);

    // A fixed camera-relative point expressed in the retained origin
    // moves by exactly the copy offset. This proves the D3D top-left Y
    // convention as well as the source-to-destination sign.
    let point = [0.0_f32, 0.0, 0.0, 1.0];
    let project = |matrix: [[f32; 4]; 4]| {
        std::array::from_fn::<_, 4, _>(|column| {
            (0..4)
                .map(|row| point[row] * matrix[row][column])
                .sum::<f32>()
        })
    };
    let old = project(retained.world_to_shadow);
    let new = project(desired_in_retained_origin);
    let half = NVR_CASCADE_RESOLUTION as f32 * 0.5;
    let observed = [
        ((new[0] - old[0]) * half).round() as i32,
        (-(new[1] - old[1]) * half).round() as i32,
    ];
    assert_eq!(observed, delta);
    assert!(
        retained
            .with_xy_origin_from(desired_in_retained_origin)
            .is_some()
    );
}

#[test]
fn taa_lens_jitter_cannot_move_a_directional_cascade_boundary() {
    let base = ShadowCamera {
        near: 5.0,
        far: 353_840.0,
        frustum_left: -1.791_67,
        frustum_right: 1.791_67,
        frustum_bottom: -0.75,
        frustum_top: 0.75,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [-72_987.38, -80_610.17, 13_890.36],
        fov_compensation: 1.0,
    };
    // This is the scale and direction of the changing frustum centers in
    // the supplied 3440x1440 runtime trace. It changes only projection
    // jitter; camera pose and FOV remain identical.
    let jittered = ShadowCamera {
        frustum_left: base.frustum_left + 0.000_45,
        frustum_right: base.frustum_right + 0.000_45,
        frustum_bottom: base.frustum_bottom - 0.000_35,
        frustum_top: base.frustum_top - 0.000_35,
        ..base
    };
    let splits = practical_cascade_splits(base.near, base.far, 6_000.0, 0.9)
        .expect("runtime cascade profile");
    let sun = [0.4, 0.3, 0.866_025_4];

    // Negative control: feeding the rendered (jittered) lens directly to
    // cascade construction moves a world-space boundary even though the
    // producer atlas was built with the restored lens.
    let raw_base = splits.map(|split| {
        cascade_projection(base, split, sun, 2_048)
            .expect("base cascade")
            .receiver_sphere()
    });
    let raw_jittered = splits.map(|split| {
        cascade_projection(jittered, split, sun, 2_048)
            .expect("jittered cascade")
            .receiver_sphere()
    });
    let first_boundary = raw_base[0][1] + raw_base[0][3];
    let jittered_boundary = raw_jittered[0][1] + raw_jittered[0][3];
    let receiver = [
        (raw_base[0][0] + raw_jittered[0][0]) * 0.5,
        (first_boundary + jittered_boundary) * 0.5,
        (raw_base[0][2] + raw_jittered[0][2]) * 0.5,
    ];
    assert_ne!(
        cascade_sphere_selection(receiver, raw_base).map(|selection| selection.cascade),
        cascade_sphere_selection(receiver, raw_jittered).map(|selection| selection.cascade),
        "negative control did not place the receiver across the moving boundary"
    );

    let selected_base =
        consumer_selection_spheres(base, splits, sun).expect("base consumer cascade family");
    let selected_jittered = consumer_selection_spheres(jittered, splits, sun)
        .expect("jittered consumer cascade family");
    assert_eq!(
        cascade_sphere_selection(receiver, selected_base).map(|selection| selection.cascade),
        cascade_sphere_selection(receiver, selected_jittered).map(|selection| selection.cascade),
        "TAA lens jitter moved the live cascade/blend boundary across a static receiver"
    );
}

#[test]
fn directional_shadow_composition_preserves_gpu_pixels() {
    use super::super::shaders::directional_composite_source;
    use libpsycho::os::windows::directx9::D3DFMT_A16B16G16R16F;
    let owner = raster_test_device();
    let device = owner.as_ref();
    let size = 63;
    let target = device
        .create_render_target_texture(size, size, D3DFMT_A16B16G16R16F)
        .unwrap();
    let target = target.surface_level(0).unwrap();
    let readback = device
        .create_system_memory_surface(size, size, D3DFMT_A16B16G16R16F)
        .unwrap();
    let source = device.create_dynamic_rgba32f_texture(size, size).unwrap();
    source
        .write_discard(&vec![[0.8, 0.7, 0.6, 0.5]; (size * size) as usize])
        .unwrap();
    let depth = device.create_dynamic_rgba32f_texture(size, size).unwrap();
    let pixels: Vec<_> = (0..size * size)
        .map(|i| {
            let x = i % size;
            let y = i / size;
            let distance = 30.0 + (x / 8) as f32 * 24.0 + y as f32 * 0.5;
            let depth = if (x + y) % 39 == 0 {
                0.0
            } else {
                (5000.0 / distance - 5.0) / 995.0
            };
            [depth; 4]
        })
        .collect();
    depth.write_discard(&pixels).unwrap();
    let atlas = device.create_dynamic_rgba32f_texture(size, size).unwrap();
    let moments: Vec<_> = (0..size * size)
        .map(|i| {
            let depth = 0.08 + 0.7 * (i % size) as f32 / size as f32;
            super::evsm4_moments(depth, true).unwrap()
        })
        .collect();
    atlas.write_discard(&moments).unwrap();
    let code = crate::shaders::compile_hlsl_source_target(
        "directional-compose:readback",
        &directional_composite_source(),
        "ps_3_0",
    )
    .unwrap();
    let shader = device.create_pixel_shader(&code).unwrap();
    device.begin_scene().unwrap();
    device.set_render_target(0, &target).unwrap();
    bind_fullscreen_state(&device).unwrap();
    set_viewport(&device, 0, 0, size, size).unwrap();
    for (stage, texture) in [source.texture(), depth.texture(), atlas.texture()]
        .into_iter()
        .enumerate()
    {
        device.set_texture(stage as u32, texture).unwrap();
        set_point_clamp_sampler(&device, stage as u32).unwrap();
    }
    super::set_linear_clamp_sampler(&device, 2).unwrap();
    let inv = 1.0 / size as f32;
    device
        .set_pixel_shader_constant_f(
            0,
            &[
                [size as f32, size as f32, inv, inv],
                [5000.0, 995.0, 5.0, 1000.0],
                [-1.0, 1.0, -1.0, 1.0],
                [1.0, 0.0, 0.0, 0.0],
                [0.0, 1.0, 0.0, 0.0],
                [0.0, 0.0, 1.0, 0.0],
            ],
        )
        .unwrap();
    for i in 0..4 {
        device
            .set_pixel_shader_constant_f(
                6 + i * 4,
                &[
                    [0.004, 0.0, 0.0, 0.0],
                    [0.0, 0.004, 0.0, 0.0],
                    [0.0, 0.0, 0.004, 0.0],
                    [0.0, 0.0, 0.0, 1.0],
                ],
            )
            .unwrap();
    }
    device
        .set_pixel_shader_constant_f(
            22,
            &[
                [64.0, 128.0, 192.0, 256.0],
                [1.0, 1.0, 0.75, 0.0],
                [3.2, 6.4, 9.6, 12.8],
                [inv, 1.0 - inv, inv, 0.0],
                [0.00001, 0.0, 0.0, 0.0],
                [0.8, 0.0, 0.6, 0.0],
                [0.0; 4],
            ],
        )
        .unwrap();
    device.set_pixel_shader_constant_f(33, &[[0.0; 4]]).unwrap();
    device.set_pixel_shader(&shader).unwrap();
    super::draw_quad(&device, 0, 0, size, size).unwrap();
    device.end_scene().unwrap();
    device.copy_render_target_data(&target, &readback).unwrap();
    let pixels = readback.read_rgba16f().unwrap();
    assert!(
        pixels
            .iter()
            .all(|p| p[3] == 0.5 && p.iter().all(|v| v.is_finite()))
    );
    // Lit, penumbra, and fully blocked receivers from the previous compositor.
    for ((x, y), reference) in [((24, 1), 0.7998), ((10, 11), 0.4875), ((62, 62), 0.4258)] {
        let value = pixels[y * size as usize + x][0];
        assert!(
            (value - reference).abs() <= 0.002,
            "{x},{y}: {value} vs {reference}"
        );
    }
}

/// Generate one cascade-shaped map through the production depth-only path.
///
/// `bands` is `None` for one complete region in one scene. Otherwise each band
/// is a separate scene that submits only triangles overlapping it, as band
/// culling does, and other depth surfaces are bound between scenes as later
/// producer and engine passes do. Publication converts the accumulated depth
/// once, exactly as the final rebuild step does.
fn generate_directional_regions(bands: Option<u32>) -> Vec<[f32; 4]> {
    use super::super::contract::directional_rebuild_band;
    use super::super::shaders::{
        DIRECTIONAL_MOMENTS_PIXEL_SOURCE, DIRECTIONAL_PIXEL_SOURCE, DIRECTIONAL_VERTEX_SOURCE,
    };
    use super::directional_maps::{
        begin_directional_generation_region, convert_directional_depth,
        end_directional_generation_region,
    };
    use libpsycho::os::windows::directx9::{D3DFMT_A16B16G16R16F, D3DFMT_D24S8};
    const SIZE: u32 = 64;
    let owner = raster_test_device();
    let device = owner.as_ref();
    let compile = |name, source, target| {
        crate::shaders::compile_hlsl_source_target(name, source, target).unwrap()
    };
    let vertex = device
        .create_vertex_shader(&compile("band.vs", DIRECTIONAL_VERTEX_SOURCE, "vs_3_0"))
        .unwrap();
    let pixel = device
        .create_pixel_shader(&compile("band.ps", DIRECTIONAL_PIXEL_SOURCE, "ps_3_0"))
        .unwrap();
    let conversion = device
        .create_pixel_shader(&compile(
            "band-moments.ps",
            DIRECTIONAL_MOMENTS_PIXEL_SOURCE,
            "ps_3_0",
        ))
        .unwrap();
    let target = super::DirectionalDepthTarget::create(&device, SIZE, SIZE).unwrap();
    let foreign_depth = device
        .create_depth_stencil_surface(
            SIZE,
            SIZE,
            D3DFMT_D24S8,
            libpsycho::os::windows::directx9::D3DMULTISAMPLE_NONE,
            0,
            true,
        )
        .unwrap();
    let published = device
        .create_render_target_texture(SIZE, SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    // A wide far caster spans every band. A near caster lies only in the
    // second band, so it is culled from later bands that still submit the far
    // caster across it. A slanted caster crosses three band boundaries with
    // partially covered edge texels.
    let triangles: [[[f32; 3]; 3]; 3] = [
        [[-0.95, -0.9, 0.8], [0.95, -0.95, 0.8], [0.1, 0.97, 0.8]],
        [[-0.6, 0.45, 0.2], [0.55, 0.43, 0.2], [-0.05, 0.05, 0.2]],
        [[-0.8, 0.7, 0.3], [0.3, -0.85, 0.6], [0.85, 0.2, 0.45]],
    ];
    let identity = [
        [1.0, 0.0, 0.0, 0.0],
        [0.0, 1.0, 0.0, 0.0],
        [0.0, 0.0, 1.0, 0.0],
        [0.0, 0.0, 0.0, 1.0],
    ];
    let full = super::ClipmapRect {
        left: 0,
        top: 0,
        right: SIZE,
        bottom: SIZE,
    };
    let regions: Vec<super::ClipmapRect> = match bands {
        None => vec![full],
        Some(count) => (0..count)
            .map(|band| directional_rebuild_band(band, SIZE).unwrap())
            .collect(),
    };
    for region in regions {
        device.begin_scene().unwrap();
        if bands.is_some() {
            device
                .set_depth_stencil_surface(Some(&foreign_depth))
                .unwrap();
        }
        begin_directional_generation_region(&device, &target, full, region).unwrap();
        device.set_fvf(D3DFVF_XYZ).unwrap();
        device.set_vertex_shader(&vertex).unwrap();
        device.set_pixel_shader(&pixel).unwrap();
        device.set_vertex_shader_constant_f(0, &identity).unwrap();
        device.set_vertex_shader_constant_f(4, &identity).unwrap();
        device.set_vertex_shader_constant_f(8, &[[0.0; 4]]).unwrap();
        device.set_pixel_shader_constant_f(0, &[[0.0; 4]]).unwrap();
        // NDC row bounds of the region, matching the band culling planes.
        let region_top = 1.0 - region.top as f32 * 2.0 / SIZE as f32;
        let region_bottom = 1.0 - region.bottom as f32 * 2.0 / SIZE as f32;
        // Submit the admitted casters in their original order as one draw.
        // Primitive order inside a draw is preserved by D3D9, and a single
        // submission keeps the fixture independent of the runtime's
        // per-call upload of caller-owned vertices.
        let admitted: Vec<PositionVertex> = triangles
            .iter()
            .filter(|triangle| {
                let top = triangle
                    .iter()
                    .map(|vertex| vertex[1])
                    .fold(f32::MIN, f32::max);
                let bottom = triangle
                    .iter()
                    .map(|vertex| vertex[1])
                    .fold(f32::MAX, f32::min);
                bottom <= region_top && top >= region_bottom
            })
            .flatten()
            .map(|&position| PositionVertex { position })
            .collect();
        unsafe {
            device.draw_primitive_up(D3DPT_TRIANGLELIST, admitted.len() as u32 / 3, &admitted)
        }
        .unwrap();
        // Wine's d3d9 runtime drops every other caster draw when user-pointer
        // draws of consecutive bands are adjacent. A zero-area triangle covers
        // no sample, so separating them leaves the generated image unchanged.
        // Production casters are engine vertex-buffer draws.
        let separator = [PositionVertex { position: [0.0; 3] }; 3];
        unsafe { device.draw_primitive_up(D3DPT_TRIANGLELIST, 1, &separator) }.unwrap();
        end_directional_generation_region(&device).unwrap();
        device.end_scene().unwrap();
    }
    let surface = published.surface_level(0).unwrap();
    device.begin_scene().unwrap();
    convert_directional_depth(&device, &conversion, &target, full, &surface, SIZE, 0, 0).unwrap();
    device.end_scene().unwrap();
    let staging = device
        .create_system_memory_surface(SIZE, SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    device.copy_render_target_data(&surface, &staging).unwrap();
    staging.read_rgba16f().unwrap()
}

#[test]
fn depth_only_generation_keeps_four_raster_samples_per_texel() {
    let map = generate_directional_regions(None);
    let far = super::evsm4_moments(1.0, true).unwrap();
    let caster = super::evsm4_moments(0.8, true).unwrap();
    // Texels touched only by the wide far caster are an exact sample mean of
    // caster and far moments. Every coverage count from zero to four must
    // occur along its edges, which a single raster sample per texel cannot
    // produce, and each must carry the caster's exact depth distribution.
    let mut coverage_levels = [0usize; 5];
    for texel in &map {
        let fraction = (texel[0] - far[0]) / (caster[0] - far[0]);
        let samples = (fraction * 4.0).round();
        if !(0.0..=4.0).contains(&samples) {
            continue;
        }
        let expected: [f32; 4] =
            std::array::from_fn(|i| far[i] + (caster[i] - far[i]) * samples / 4.0);
        if texel
            .iter()
            .zip(expected)
            .all(|(actual, expected)| (actual - expected).abs() <= expected.abs() * 2.0e-3)
        {
            coverage_levels[samples as usize] += 1;
        }
    }
    assert!(
        coverage_levels.iter().all(|&count| count > 0),
        "far-caster coverage levels 0..=4 observed {coverage_levels:?}"
    );
}

#[test]
fn sliced_directional_rebuild_publishes_the_complete_map_exactly() {
    use super::super::contract::DIRECTIONAL_REBUILD_BANDS;
    let complete = generate_directional_regions(None);
    let sliced = generate_directional_regions(Some(DIRECTIONAL_REBUILD_BANDS));
    let mut distinct = complete.clone();
    distinct.sort_by(|left, right| left.partial_cmp(right).unwrap());
    distinct.dedup();
    assert!(
        distinct.len() > 8,
        "fixture must exercise far fill, three depths, and multisampled edges"
    );
    for (index, (expected, actual)) in complete.iter().zip(&sliced).enumerate() {
        assert_eq!(
            expected.map(f32::to_bits),
            actual.map(f32::to_bits),
            "sliced texel {} {} differs from the complete rebuild",
            index % 64,
            index / 64
        );
    }
}

/// A moved static caster patched through the production strip path must
/// leave the published quadrant identical to a complete rebuild.
///
/// The cascade uses the production projection builder, so patch rectangles
/// come from the production footprint and region code. Only the root
/// traversal is replaced by triangle submissions in camera-relative space.
#[test]
fn patched_directional_cascade_matches_complete_rebuild() {
    use super::super::contract::{CascadeSplit, ClipmapRect, DirectionalPatchRegion};
    use super::super::math::Sphere;
    use super::super::shaders::{
        DIRECTIONAL_MOMENTS_PIXEL_SOURCE, DIRECTIONAL_PIXEL_SOURCE, DIRECTIONAL_VERTEX_SOURCE,
    };
    use super::directional_maps::{
        begin_directional_generation_region, convert_directional_depth,
        end_directional_generation_region, render_directional_rect,
    };
    use libpsycho::os::windows::directx9::D3DFMT_A16B16G16R16F;
    const SIZE: u32 = 64;
    const ATLAS: u32 = SIZE * 2;
    const QUADRANT: [u32; 2] = [SIZE, SIZE];
    let camera = ShadowCamera {
        near: 1.0,
        far: 100_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -1.0,
        frustum_top: 1.0,
        translation: [0.0; 3],
        fov_compensation: 1.0,
        forward: [0.0, 1.0, 0.0],
        right: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
    };
    // A zenith sun makes light-space X/Y the world X/Y axes, so the fixture
    // can place casters by map position and depth.
    let projection = cascade_projection(
        camera,
        CascadeSplit {
            near: 1.0,
            far: 100.0,
        },
        [0.0, 0.0, 1.0],
        SIZE,
    )
    .unwrap();
    let radius = projection.radius;
    let world = |[x, y, depth]: [f32; 3]| [x * radius, y * radius, radius - 2.0 * radius * depth];
    let far = [[-0.95, -0.9, 0.8], [0.95, -0.95, 0.8], [0.1, 0.97, 0.8]].map(world);
    let slanted = [[-0.8, 0.7, 0.3], [0.3, -0.85, 0.6], [0.85, 0.2, 0.45]].map(world);
    let near_before = [[-0.5, 0.42, 0.2], [-0.28, 0.4, 0.2], [-0.41, 0.22, 0.2]].map(world);
    let near_after = near_before.map(|[x, y, z]| [x + 0.2 * radius, y - 0.45 * radius, z]);
    let scene = |near: [[f32; 3]; 3]| {
        [far, near, slanted]
            .into_iter()
            .flatten()
            .map(|position| PositionVertex { position })
            .collect::<Vec<_>>()
    };
    let (before, after) = (scene(near_before), scene(near_after));

    let owner = raster_test_device();
    let device = owner.as_ref();
    let compile = |name, source, target| {
        crate::shaders::compile_hlsl_source_target(name, source, target).unwrap()
    };
    let vertex = device
        .create_vertex_shader(&compile("patch.vs", DIRECTIONAL_VERTEX_SOURCE, "vs_3_0"))
        .unwrap();
    let pixel = device
        .create_pixel_shader(&compile("patch.ps", DIRECTIONAL_PIXEL_SOURCE, "ps_3_0"))
        .unwrap();
    let conversion = device
        .create_pixel_shader(&compile(
            "patch-moments.ps",
            DIRECTIONAL_MOMENTS_PIXEL_SOURCE,
            "ps_3_0",
        ))
        .unwrap();
    let generation = super::DirectionalDepthTarget::create(&device, SIZE, SIZE).unwrap();
    let horizontal = super::DirectionalDepthTarget::create(&device, SIZE, 8).unwrap();
    let vertical = super::DirectionalDepthTarget::create(&device, 8, SIZE).unwrap();
    let identity = [
        [1.0, 0.0, 0.0, 0.0],
        [0.0, 1.0, 0.0, 0.0],
        [0.0, 0.0, 1.0, 0.0],
        [0.0, 0.0, 0.0, 1.0],
    ];
    let draw_casters = |world_to_shadow: [[f32; 4]; 4], casters: &[PositionVertex]| {
        device.set_fvf(D3DFVF_XYZ).unwrap();
        device.set_vertex_shader(&vertex).unwrap();
        device.set_pixel_shader(&pixel).unwrap();
        device.set_vertex_shader_constant_f(0, &identity).unwrap();
        device
            .set_vertex_shader_constant_f(4, &world_to_shadow)
            .unwrap();
        device.set_vertex_shader_constant_f(8, &[[0.0; 4]]).unwrap();
        device.set_pixel_shader_constant_f(0, &[[0.0; 4]]).unwrap();
        unsafe { device.draw_primitive_up(D3DPT_TRIANGLELIST, casters.len() as u32 / 3, casters) }
            .unwrap();
        // Wine's d3d9 runtime drops alternate adjacent user-pointer caster
        // draws; a zero-area triangle covers no sample.
        let separator = [PositionVertex { position: [0.0; 3] }; 3];
        unsafe { device.draw_primitive_up(D3DPT_TRIANGLELIST, 1, &separator) }.unwrap();
    };
    let full = ClipmapRect {
        left: 0,
        top: 0,
        right: SIZE,
        bottom: SIZE,
    };
    let complete = |casters: &[PositionVertex]| {
        let atlas = device
            .create_render_target_texture(ATLAS, ATLAS, D3DFMT_A16B16G16R16F)
            .unwrap();
        let surface = atlas.surface_level(0).unwrap();
        device.begin_scene().unwrap();
        device.set_render_target(0, &surface).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
            .unwrap();
        begin_directional_generation_region(&device, &generation, full, full).unwrap();
        draw_casters(projection.world_to_shadow, casters);
        end_directional_generation_region(&device).unwrap();
        convert_directional_depth(
            &device,
            &conversion,
            &generation,
            full,
            &surface,
            ATLAS,
            QUADRANT[0],
            QUADRANT[1],
        )
        .unwrap();
        device.end_scene().unwrap();
        (atlas, surface)
    };
    let read = |surface: &Surface9| {
        let staging = device
            .create_system_memory_surface(ATLAS, ATLAS, D3DFMT_A16B16G16R16F)
            .unwrap();
        device.copy_render_target_data(surface, &staging).unwrap();
        staging.read_rgba16f().unwrap()
    };

    let mut region = DirectionalPatchRegion::default();
    for triangle in [near_before, near_after] {
        let center: [f32; 3] = std::array::from_fn(|axis| {
            triangle.iter().map(|vertex| vertex[axis]).sum::<f32>() / 3.0
        });
        let bound = triangle
            .iter()
            .map(|vertex| {
                (0..3)
                    .map(|axis| (vertex[axis] - center[axis]).powi(2))
                    .sum::<f32>()
                    .sqrt()
            })
            .fold(0.0, f32::max);
        let sphere = Sphere {
            center,
            radius: bound,
        };
        assert!(projection.contains(sphere));
        region.add(projection.caster_texel_rect(sphere, SIZE).unwrap().unwrap());
    }
    assert!(region.is_economical(SIZE, 8), "{region:?}");

    let (_patched, patched_surface) = complete(&before);
    device.begin_scene().unwrap();
    for rect in region.rects().iter().copied() {
        render_directional_rect(
            &device,
            &conversion,
            [&horizontal, &vertical],
            projection,
            SIZE,
            rect,
            &patched_surface,
            ATLAS,
            QUADRANT,
            |tile| {
                draw_casters(tile.world_to_shadow, &after);
                Ok(())
            },
        )
        .unwrap();
    }
    device.end_scene().unwrap();
    let patched = read(&patched_surface);
    let original = read(&complete(&before).1);
    let expected = read(&complete(&after).1);

    let quadrant = |map: &[[f32; 4]]| {
        (0..SIZE)
            .flat_map(|y| (0..SIZE).map(move |x| (x, y)))
            .map(|(x, y)| map[((QUADRANT[1] + y) * ATLAS + QUADRANT[0] + x) as usize])
            .collect::<Vec<_>>()
    };
    let (patched, original, expected) =
        (quadrant(&patched), quadrant(&original), quadrant(&expected));
    let moved = original
        .iter()
        .zip(&expected)
        .filter(|(left, right)| left.map(f32::to_bits) != right.map(f32::to_bits))
        .count();
    assert!(
        moved > 16,
        "the fixture must move a visible caster ({moved} texels)"
    );
    for (index, (expected, actual)) in expected.iter().zip(&patched).enumerate() {
        assert_eq!(
            expected.map(f32::to_bits),
            actual.map(f32::to_bits),
            "patched texel {} {} differs from the complete rebuild",
            index as u32 % SIZE,
            index as u32 / SIZE
        );
    }
}

/// Production exterior sun receiver chain at the owner's 3440x1440 output.
///
/// Inputs are generated on the GPU in production formats: R32F scene depth of
/// a ground plane with pillars and sky, an FP16 EVSM4 atlas with partially
/// shadowed regions, and FP16 scene color. Times are medians of repeated
/// draws on the local adapter; they rank passes, not game frame rates.
#[test]
#[ignore = "explicit exterior sun receiver GPU benchmark"]
fn benchmark_exterior_sun_receiver_chain() {
    use super::super::contract::nvr_contact_sample_offsets;
    use super::super::shaders::{CONTACT_SOURCE, directional_composite_source};
    use libpsycho::os::windows::directx9::{
        D3DFMT_A16B16G16R16F, D3DFMT_G16R16F, D3DFMT_R32F, GpuTimer9,
    };
    libpsycho::logger::Logger::new()
        .with_level(log::LevelFilter::Info)
        .init()
        .unwrap();
    const WIDTH: u32 = 3440;
    const HEIGHT: u32 = 1440;
    let (near, far, height) = (5.0f32, 353_840.0f32, 120.0f32);
    let frustum = [-1.19f32, 1.19, -0.5, 0.5];
    let splits = [600.0f32, 1500.0, 3000.0, 6000.0];
    let owner = raster_test_device();
    let device = owner.as_ref();
    let compile = |name: &str, source: &[u8]| {
        let code = crate::shaders::compile_hlsl_source_target(name, source, "ps_3_0").unwrap();
        device.create_pixel_shader(&code).unwrap()
    };
    let depth_fill = compile(
        "bench-depth",
        b"float4 Scene : register(c0); float4 Frustum : register(c1);
        float4 Main(float2 uv : TEXCOORD0) : COLOR0 {
            float rx = lerp(Frustum.x, Frustum.y, uv.x);
            float ry = lerp(Frustum.w, Frustum.z, uv.y);
            float d = 1.0e9f;
            if (ry < -0.0001f) d = Scene.z / -ry;
            [unroll] for (int i = 0; i < 6; ++i) {
                float pd = 400.0f * pow(1.7f, i);
                float px = (i % 2 == 0 ? -0.35f : 0.3f) * pd;
                float y = ry * pd;
                if (abs(rx * pd - px) < 0.06f * pd && y > -Scene.z && y < 250.0f) d = min(d, pd);
            }
            if (d > Scene.y) return 1.0f;
            return (Scene.y - Scene.x * Scene.y / d) / (Scene.y - Scene.x);
        }",
    );
    let atlas_fill = compile(
        "bench-atlas",
        b"float4 Control : register(c0);
        float4 M(float d) { float n = d * 2.0f - 1.0f; float2 w = float2(exp(5.54f * n), -exp(-5.0f * n)); return float4(w, w * w); }
        float4 Main(float2 uv : TEXCOORD0) : COLOR0 {
            float pattern = sin(uv.x * 157.0f) * sin(uv.y * 131.0f);
            return pattern > Control.x ? M(0.3f) : M(1.0f);
        }",
    );
    let copy = compile(
        "bench-copy",
        b"sampler2D S : register(s0); float4 Main(float2 uv : TEXCOORD0) : COLOR0 { return tex2Dlod(S, float4(uv, 0, 0)); }",
    );
    let contact = compile("bench-contact", CONTACT_SOURCE);
    let composite = compile("bench-composite", &directional_composite_source());
    let target = |w, h, format| {
        let texture = device.create_render_target_texture(w, h, format).unwrap();
        let surface = texture.surface_level(0).unwrap();
        (texture, surface)
    };
    let (depth, depth_surface) = target(WIDTH, HEIGHT, D3DFMT_R32F);
    let (source, source_surface) = target(WIDTH, HEIGHT, D3DFMT_A16B16G16R16F);
    let (_output, output_surface) = target(WIDTH, HEIGHT, D3DFMT_A16B16G16R16F);
    let (atlas, atlas_surface) = target(4096, 4096, D3DFMT_A16B16G16R16F);
    let (contact_map, contact_surface) = target(WIDTH / 2, HEIGHT / 2, D3DFMT_G16R16F);
    let fill = |surface: &Surface9,
                w: u32,
                h: u32,
                shader: &super::PixelShader9,
                constants: &[[f32; 4]]| {
        device.begin_scene().unwrap();
        bind_fullscreen_state(&device).unwrap();
        device.set_render_target(0, surface).unwrap();
        set_viewport(&device, 0, 0, w, h).unwrap();
        device.set_pixel_shader(shader).unwrap();
        device.set_pixel_shader_constant_f(0, constants).unwrap();
        super::draw_quad(&device, 0, 0, w, h).unwrap();
        device.end_scene().unwrap();
    };
    fill(
        &depth_surface,
        WIDTH,
        HEIGHT,
        &depth_fill,
        &[[near, far, height, 0.0], frustum],
    );
    device.begin_scene().unwrap();
    device.set_render_target(0, &source_surface).unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0xff80_7060, 1.0, 0)
        .unwrap();
    device.end_scene().unwrap();

    let time = |label: &str, draw: &dyn Fn()| -> f64 {
        let mut samples = Vec::new();
        for round in 0..5 {
            let mut timer = GpuTimer9::new(&device).unwrap();
            device.begin_scene().unwrap();
            timer.begin().unwrap();
            for _ in 0..8 {
                draw();
            }
            timer.end().unwrap();
            device.end_scene().unwrap();
            let started = std::time::Instant::now();
            let seconds = loop {
                if let Some(value) = timer.poll_seconds(true).unwrap() {
                    break value;
                }
                assert!(started.elapsed().as_secs() < 20, "GPU timer timeout");
                std::thread::yield_now();
            };
            if round != 0 {
                samples.push(seconds / 8.0);
            }
        }
        samples.sort_by(f64::total_cmp);
        let ms = samples[samples.len() / 2] * 1000.0;
        log::info!("[SHADOWS] Sun receiver pass={label} ms={ms:.4}");
        ms
    };
    let full_copy = || {
        bind_fullscreen_state(&device).unwrap();
        device.set_render_target(0, &output_surface).unwrap();
        set_viewport(&device, 0, 0, WIDTH, HEIGHT).unwrap();
        device.set_pixel_shader(&copy).unwrap();
        device.set_texture(0, &source).unwrap();
        set_point_clamp_sampler(&device, 0).unwrap();
        super::draw_quad(&device, 0, 0, WIDTH, HEIGHT).unwrap();
    };
    let screen = [
        WIDTH as f32,
        HEIGHT as f32,
        1.0 / WIDTH as f32,
        1.0 / HEIGHT as f32,
    ];
    let linearize = [near * far, far - near, near, far];
    let contact_pass = || {
        bind_fullscreen_state(&device).unwrap();
        device.set_render_target(0, &contact_surface).unwrap();
        set_viewport(&device, 0, 0, WIDTH / 2, HEIGHT / 2).unwrap();
        device.set_pixel_shader(&contact).unwrap();
        device.set_texture(0, &depth).unwrap();
        set_point_clamp_sampler(&device, 0).unwrap();
        device
            .set_pixel_shader_constant_f(0, &[screen, linearize, frustum])
            .unwrap();
        let sun = [0.3f32, 0.85, 0.4];
        let length = (sun[0] * sun[0] + sun[1] * sun[1] + sun[2] * sun[2]).sqrt();
        device
            .set_pixel_shader_constant_f(
                6,
                &[
                    [0.0, 180_000.0, 2_000.0, 20.0],
                    [sun[0] / length, sun[1] / length, sun[2] / length, 0.0],
                    nvr_contact_sample_offsets(),
                    [1.0 / 16_777_216.0, 0.0, 0.0, 0.0],
                ],
            )
            .unwrap();
        super::draw_quad(&device, 0, 0, WIDTH / 2, HEIGHT / 2).unwrap();
    };
    let composite_pass = |contact_enabled: f32| {
        bind_fullscreen_state(&device).unwrap();
        device.set_render_target(0, &output_surface).unwrap();
        set_viewport(&device, 0, 0, WIDTH, HEIGHT).unwrap();
        device.set_pixel_shader(&composite).unwrap();
        device.set_texture(0, &source).unwrap();
        device.set_texture(1, &depth).unwrap();
        device.set_texture(2, &atlas).unwrap();
        device.set_texture(7, &contact_map).unwrap();
        super::set_linear_clamp_sampler(&device, 0).unwrap();
        set_point_clamp_sampler(&device, 1).unwrap();
        super::set_linear_clamp_sampler(&device, 2).unwrap();
        super::set_linear_clamp_sampler(&device, 7).unwrap();
        device
            .set_pixel_shader_constant_f(
                0,
                &[
                    screen,
                    linearize,
                    frustum,
                    [1.0, 0.0, 0.0, 0.0],
                    [0.0, 1.0, 0.0, 0.0],
                    [0.0, 0.0, 1.0, 0.0],
                ],
            )
            .unwrap();
        for (index, split) in splits.iter().enumerate() {
            let r = split * 1.25;
            let c = split * 0.5;
            device
                .set_pixel_shader_constant_f(
                    (6 + index * 4) as u32,
                    &[
                        [1.0 / r, 0.0, 0.0, 0.0],
                        [0.0, 0.0, -0.5 / r, 0.0],
                        [0.0, 1.0 / r, 0.0, 0.0],
                        [0.0, -c / r, 0.5, 1.0],
                    ],
                )
                .unwrap();
        }
        let texel = 1.0 / 2048.0;
        device
            .set_pixel_shader_constant_f(
                22,
                &[
                    splits,
                    [0.0, 1.0, 0.75, 0.0],
                    splits.map(|split| split * 0.05),
                    [0.5 * texel, 1.0 - 0.5 * texel, 0.75 * texel, 0.0],
                    [1.0 / 65_536.0, 0.0, 0.0, 0.0],
                    [0.3 / 1.03, 0.85 / 1.03, 0.4 / 1.03, 0.0],
                    [0.0; 4],
                    [0.0; 4],
                    [0.0; 4],
                    [0.0; 4],
                    [0.5 / 1024.0, 1.0 - 0.5 / 1024.0, 0.0, 0.0],
                    [contact_enabled, 0.0, 0.0, 0.0],
                    [0.0, 0.75, 0.0, 0.0],
                ],
            )
            .unwrap();
        super::draw_quad(&device, 0, 0, WIDTH, HEIGHT).unwrap();
    };
    let stretch = || {
        crate::render_state::copy_exact_color_surface_region(
            &device,
            &source_surface,
            &output_surface,
            None,
        )
        .unwrap();
    };
    time("reference fullscreen copy shader", &full_copy);
    time("source capture copy", &stretch);
    time("contact half-res", &contact_pass);
    for (label, threshold) in [("lit", 2.0f32), ("mixed", 0.3), ("shadowed", -2.0)] {
        fill(
            &atlas_surface,
            4096,
            4096,
            &atlas_fill,
            &[[threshold, 0.0, 0.0, 0.0]],
        );
        time(&format!("composite {label} with contact"), &|| {
            composite_pass(1.0)
        });
        time(&format!("composite {label} without contact"), &|| {
            composite_pass(0.0)
        });
    }
    libpsycho::logger::Logger::shutdown();
}
