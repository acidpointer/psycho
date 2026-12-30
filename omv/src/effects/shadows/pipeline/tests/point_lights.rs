//! Exercise local cube publication, receiver coverage and final scene color
//! through the production D3D9 resources and compiled shadow programs.

use super::super::{
    self as pipeline, CUBE_FACES, LocalLightConsumerTargets, copy_consumer_source,
    prepare_local_light_accumulation, publish_static_point_face,
};
use super::*;
use crate::effects::shadows::{contract::LightScissorRect, shaders::CUBE_PIXEL_SOURCE};
use libpsycho::os::windows::directx9::PixelShader9;
use std::cell::Cell;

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
    pipeline::restore_static_point_region(&device, retained, published, region).unwrap();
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
        .begin_static_refresh(&device, 0, 2, pipeline::PointActorRegion::Full, true)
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
        .begin_static_refresh(&device, 0, 2, pipeline::PointActorRegion::Full, false)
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
        pipeline::PointActorRegion::Full,
        pipeline::PointActorRegion::Rect(pipeline::ClipmapRect {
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
                            .set_render_state(pipeline::D3DRS_SCISSORTESTENABLE, 0)
                            .unwrap();
                        resources
                            .begin_static_refresh(&device, 0, face, region, sampled)
                            .unwrap();
                        if !sampled {
                            pipeline::restore_static_point_region(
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
    let matrix = pipeline::point_cube_views([0.0; 3], 512.0).unwrap()[0].world_to_shadow;
    let footprint = |bounds: &[[f32; 4]]| {
        pipeline::point_bounds_region(bounds, [0.0; 3], 512.0, matrix, [0.0; 3], 0, 512)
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

    let region = pipeline::PointActorRegion::Rect(pipeline::ClipmapRect {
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
        .set_render_state(pipeline::D3DRS_SCISSORTESTENABLE, 0)
        .unwrap();
    device.set_render_target(0, sampled).unwrap();
    device
        .clear_attachment_rect(&actor, D3DCLEAR_TARGET as u32, 0, 1.0, 0)
        .unwrap();
    assert_ne!(read_r32f(&device, sampled), expected);
    pipeline::restore_static_point_region(&device, backing, sampled, actor).unwrap();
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
    use crate::effects::shadows::shaders::{
        point_accumulation_source, point_only_composite_source,
    };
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
                pipeline::point_depth_constants([5000.0, 995.0, 5.0, 1000.0], f32::from(reversed)),
                pipeline::point_frustum_constants([-0.2, 0.2, -0.2, 0.2]),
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
    pipeline::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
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
    pipeline::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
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
    let plan = pipeline::point_consumer_plan(regions, 2);
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x00400000, 1.0, 0)
        .unwrap();
    device.begin_scene().unwrap();
    pipeline::draw_point_composite(&device, plan, plan.coverage().unwrap(), SIZE, SIZE).unwrap();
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

    // Use the actual accumulated silhouette to compare differently colored
    // surfaces under identical visibility. The color cases come from the
    // shadow compositor's HDR and emission contracts. Source alpha is unrelated.
    let night = program(
        "point-silhouette-night",
        crate::effects::shadows::shaders::exterior_point_only_composite_source(),
    );
    device
        .set_pixel_shader_constant_f(6, &[[0.; 4]; 2])
        .unwrap();
    check_surface_contrast::<SIZE>(&device, [&compose, &night], &image, lit);
}

// Keep the depth and both accumulated light targets bound from the edge draw.
fn check_surface_contrast<const SIZE: u32>(
    device: &Device9Ref<'_>,
    shaders: [&PixelShader9; 2],
    image: &[f32],
    lit: f32,
) {
    use libpsycho::os::windows::directx9::D3DFMT_A16B16G16R16F;
    const DARKNESS: f32 = 0.902_829_1; // Shipped interior preset.
    let lamp = [3.0_f32, 2.0, 1.2].map(|value| value.powf(1.0 / 2.2));
    let colors = [[1.0, 0.8, 0.6], [1.03, 0.9, 0.7], [2.5, 1.2, 0.4], lamp];
    let surfaces: Vec<_> = (0..SIZE * SIZE)
        .map(|i| {
            let [r, g, b] = colors[(i / SIZE) as usize % colors.len()];
            [r, g, b, 0.5]
        })
        .collect();
    let hdr = device.create_dynamic_rgba32f_texture(SIZE, SIZE).unwrap();
    hdr.write_discard(&surfaces).unwrap();
    let shaded = device
        .create_render_target_texture(SIZE, SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    let target = shaded.surface_level(0).unwrap();
    device.set_render_target(0, &target).unwrap();
    device.set_texture(0, hdr.texture()).unwrap();
    device
        .set_pixel_shader_constant_f(32, &[[1., DARKNESS, 0., 0.]])
        .unwrap();
    let readback = device
        .create_system_memory_surface(SIZE, SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    for shader in shaders {
        device.set_pixel_shader(shader).unwrap();
        device.begin_scene().unwrap();
        pipeline::draw_quad(device, 0, 0, SIZE, SIZE).unwrap();
        device.end_scene().unwrap();
        device.copy_render_target_data(&target, &readback).unwrap();
        let pixels = readback.read_rgba16f().unwrap();
        // Compare the loss of linear light against the white surface under
        // the same fully blocked cube. A hot channel must neither cancel the
        // silhouette nor lose its excess radiance.
        for y in 10..22 {
            let start = y * SIZE as usize;
            let blocked = image[start..start + SIZE as usize]
                .iter()
                .position(|&v| v < 0.002)
                .unwrap()
                + start;
            let open = image[start..start + SIZE as usize]
                .iter()
                .position(|&v| (v - lit).abs() < 0.002)
                .unwrap()
                + start;
            let original = surfaces[blocked];
            let shadow = pixels[blocked];
            for channel in 0..4 {
                assert!((pixels[open][channel] - original[channel]).abs() < 0.002);
            }
            assert_eq!(shadow[3], original[3]);
            if y % colors.len() == 3 {
                for channel in 0..3 {
                    assert!(
                        (shadow[channel] - original[channel]).abs() < 0.002,
                        "lost HDR lamp {shadow:?}"
                    );
                }
                continue;
            }
            assert!(
                shadow[0] < original[0] - 0.002,
                "lost projected shadow at {original:?}: {shadow:?}"
            );
            // One FP16 step near 2.5 expands to about 0.013 in linear light.
            let loss = original[0].powf(2.2) - shadow[0].powf(2.2);
            assert!(
                (loss - DARKNESS).abs() < 0.025,
                "lost contrast at {original:?}: {loss}"
            );
            for channel in 1..3 {
                assert!(
                    (shadow[channel] / original[channel] - shadow[0] / original[0]).abs() < 0.002,
                    "neutral shadow changed hue {shadow:?}"
                );
            }
        }
    }
}

/// Rasterize the front neck of Characters/Head/HeadHuman.NIF. The six
/// triangles meeting at vertex 141 span the change of slope below the chin.
/// Only depth reaches the shadow receiver. Use a constant source so a change
/// in shadow contrast cannot come from albedo, normals or the material shader.
#[test]
fn grazing_point_shadow_preserves_continuity_across_the_neck() {
    use crate::effects::shadows::shaders::{
        point_accumulation_source, point_only_composite_source,
    };
    use libpsycho::os::windows::directx9::{D3DFMT_A16B16G16R16F, ScreenVertex};

    // HeadMale vertex indices 113, 114, 133, 141, 127, 281, 264.
    let positions = [
        [0.003203, 3.218441, -6.142204],
        [0.538301, 3.130266, -6.050308],
        [0.615107, 2.862908, -4.354134],
        [0.003202, 2.966279, -4.412018],
        [0.003202, 3.236299, -3.235695],
        [-0.615111, 2.862908, -4.354134],
        [-0.538304, 3.130267, -6.050308],
    ];
    let indices = [1, 0, 3, 3, 2, 1, 2, 3, 4, 4, 3, 5, 6, 5, 3, 3, 0, 6];
    const SIZE: u32 = 96;
    const HALF: f32 = SIZE as f32 / 2.0;
    const SLOPE: f32 = 0.04;
    let owner = raster_test_device();
    let device = owner.as_ref();
    let texture = |format| {
        device
            .create_render_target_texture(SIZE, SIZE, format)
            .unwrap()
    };
    let depth = texture(D3DFMT_R32F);
    let source = texture(D3DFMT_A16B16G16R16F);
    let deficit = texture(D3DFMT_A16B16G16R16F);
    let total = texture(D3DFMT_A16B16G16R16F);
    let output = texture(D3DFMT_A16B16G16R16F);
    let staging = device
        .create_system_memory_surface(SIZE, SIZE, D3DFMT_A16B16G16R16F)
        .unwrap();
    let program = |name, src: &[u8]| {
        device
            .create_pixel_shader(
                &crate::shaders::compile_hlsl_source_target(name, src, "ps_3_0").unwrap(),
            )
            .unwrap()
    };
    let upload = program(
        "neck-depth",
        b"float4 Main(float2 uv:TEXCOORD0):COLOR0{return uv.xxxx;}",
    );
    let receiver = program("neck-point", &point_accumulation_source(1));
    let compose = program("neck-compose", &point_only_composite_source());
    bind_fullscreen_state(&device).unwrap();
    let cube = device
        .create_cube_render_target_texture(256, D3DFMT_R32F)
        .unwrap();
    // Hold all four PCF taps behind the same blocker throughout the sweep.
    for face in CUBE_FACES {
        device
            .set_render_target(0, &cube.surface(face, 0).unwrap())
            .unwrap();
        set_viewport(&device, 0, 0, 256, 256).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0x000a0000, 1.0, 0)
            .unwrap();
    }
    device
        .set_render_target(0, &source.surface_level(0).unwrap())
        .unwrap();
    set_viewport(&device, 0, 0, SIZE, SIZE).unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0xff808080, 1.0, 0)
        .unwrap();
    for sampler in [0, 1, 3, 6] {
        set_point_clamp_sampler(&device, sampler).unwrap();
    }
    for reversed in [false, true] {
        // Look along -Y from (0,43,-4.5). Interpolate device depth linearly
        // in screen space on the rasterizer's integer sample centers.
        let z = pipeline::point_depth_constants([5000.0, 995.0, 5.0, 1000.0], f32::from(reversed));
        let vertices = indices.map(|i| {
            let [x, y, h] = positions[i];
            let d = 43.0 - y;
            let scale = HALF / (SLOPE * d);
            ScreenVertex::new(
                HALF - 0.5 + x * scale,
                HALF - 0.5 - (h + 4.5) * scale,
                (z[0] / d - z[2]) / z[1],
                0.0,
            )
        });
        device
            .set_render_target(0, &depth.surface_level(0).unwrap())
            .unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
            .unwrap();
        device.set_pixel_shader(&upload).unwrap();
        device.begin_scene().unwrap();
        // SAFETY: bind_fullscreen_state selected the ScreenVertex FVF.
        unsafe { device.draw_primitive_up(D3DPT_TRIANGLELIST, 6, &vertices) }.unwrap();
        device.end_scene().unwrap();
        let render = |angle: f32| {
            let (sin, cos) = angle.to_radians().sin_cos();
            device
                .set_render_target(0, &deficit.surface_level(0).unwrap())
                .unwrap();
            device
                .set_render_target(1, &total.surface_level(0).unwrap())
                .unwrap();
            device.set_texture(0, &depth).unwrap();
            device.set_cube_texture(1, &cube).unwrap();
            let n = SIZE as f32;
            device
                .set_pixel_shader_constant_f(
                    0,
                    &[
                        [n, n, 1.0 / n, 1.0 / n],
                        z,
                        pipeline::point_frustum_constants([-SLOPE, SLOPE, -SLOPE, SLOPE]),
                        [1.0, 0.0, 0.0, 0.0],
                        [0.0, 1.0, 0.0, 0.0],
                        [0.0, 0.0, 1.0, 0.0],
                        [0.0, 1.0, 0.02460025, 256.0],
                        [0.0, 30.0 * sin, 40.0 - 30.0 * cos, 100.0],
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
            pipeline::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
            device.clear_render_target(1).unwrap();
            device
                .set_render_target(0, &output.surface_level(0).unwrap())
                .unwrap();
            for (slot, t) in [(0, &source), (1, &depth), (3, &deficit), (6, &total)] {
                device.set_texture(slot, t).unwrap();
            }
            device.set_pixel_shader_constant_f(23, &[[0.0; 4]]).unwrap();
            device
                .set_pixel_shader_constant_f(26, &[[1.0 / 65536.0, 0.0, 0.0, 0.0]])
                .unwrap();
            device
                .set_pixel_shader_constant_f(31, &[[0.0; 4], [1.0, 0.9028291, 0.0, 0.0]])
                .unwrap();
            device.set_pixel_shader(&compose).unwrap();
            pipeline::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
            device.end_scene().unwrap();
            for slot in [0, 1, 3, 6] {
                device.clear_texture(slot).unwrap();
            }
            device
                .copy_render_target_data(&output.surface_level(0).unwrap(), &staging)
                .unwrap();
            let image = staging.read_rgba16f().unwrap();
            // Two pairs straddling the crease, well inside the mesh.
            [(40, 39), (40, 56), (55, 39), (55, 56)].map(|(x, y)| image[y * SIZE as usize + x][0])
        };
        let front = render(0.0);
        let back = render(180.0);
        let overhead = render(90.0);
        assert!(
            front.iter().all(|&v| v < 0.2),
            "lost frontal shadow {front:?}"
        );
        assert!(
            back.iter().all(|&v| (v - 128.0 / 255.0).abs() < 0.002),
            "shadowed backface {back:?}"
        );
        // At grazing incidence the crease must retain less than a tenth
        // of the full contrast between a blocked and an unlit surface.
        let limit = (back[0] - front[0]) * 0.1;
        for [upper, lower] in [[0, 1], [2, 3]] {
            assert!(
                (overhead[upper] - overhead[lower]).abs() < limit,
                "reversed={reversed}, front {front:?}, back {back:?}, overhead {overhead:?}"
            );
        }
        // Move through both triangles' terminators. A narrower step that
        // simply moves the pop to a different angle must also fail.
        let mut previous = front;
        for angle in (2..=110).step_by(2) {
            let current = render(angle as f32);
            for (old, new) in previous.into_iter().zip(current) {
                assert!(
                    (old - new).abs() < limit,
                    "reversed={reversed}, angle={angle}, {old} -> {new}"
                );
            }
            previous = current;
        }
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
    use crate::effects::shadows::shaders::point_accumulation_source;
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
                pipeline::point_depth_constants([5000.0, 995.0, 5.0, 1000.0], f32::from(reversed)),
                pipeline::point_frustum_constants([-0.2, 0.2, -0.2, 0.2]),
                [1.0, 0.0, 0.0, 0.0],
                [0.0, 1.0, 0.0, 0.0],
                [0.0, 0.0, 1.0, 0.0],
                [0.0, 1.0, 0.018, FACE as f32],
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
    pipeline::draw_quad(&device, 0, 0, SIZE, SIZE).unwrap();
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
