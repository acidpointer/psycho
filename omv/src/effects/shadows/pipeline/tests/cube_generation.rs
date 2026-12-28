//! Execute the cube generation programs on the producer's R32F and D24S8
//! surfaces. The retained general shaders are the pixel oracle. Timings cover
//! only the specified raster workload, excluding engine traversal and draws.

use super::super::{PointActorRegion, point_cube_views};
use super::*;
use crate::effects::shadows::{
    math::camera_relative_world_matrix,
    render::{self, CasterSubset, GenerationPrograms},
    shaders::ShadowBytecode,
};
use libpsycho::os::windows::directx9::{D3DFVF_TEX1, D3DRS_SCISSORTESTENABLE, GpuTimer9};

#[derive(Clone, Copy, Debug)]
enum Pass {
    Opaque,
    Cutout,
    Merge,
    Repair(f32),
    Eye,
    Corner,
}

fn programs(device: &Device9Ref<'_>) -> [GenerationPrograms; 2] {
    let mut code = ShadowBytecode::compile().unwrap();
    let specialized = GenerationPrograms::create(device, &code).unwrap();
    assert!(specialized.point_specializations.is_some());
    code.point_specializations = None;
    [
        GenerationPrograms::create(device, &code).unwrap(),
        specialized,
    ]
}

fn draw_cube(
    device: &Device9Ref<'_>,
    resources: &PointResources,
    pass: Pass,
    programs: &GenerationPrograms,
    scoped: bool,
) {
    let light = [16.0, -32.0, 4.0];
    let radius = 512.0;
    let world = camera_relative_world_matrix(
        [[1., 0., 0.], [0., 1., 0.], [0., 0., 1.]],
        light,
        1.,
        [0.; 3],
    )
    .unwrap();
    let views = point_cube_views(light, radius).unwrap();
    let data = [
        0.,
        f32::from(matches!(pass, Pass::Cutout)),
        radius,
        f32::from(matches!(pass, Pass::Merge)),
    ];
    for (face, view) in views.iter().enumerate() {
        resources
            .begin_static_refresh(device, 0, face, PointActorRegion::Full, true)
            .unwrap();
        let repair = match pass {
            Pass::Repair(offset) => Some((128., offset)),
            Pass::Eye => Some((32., 80.)),
            _ => None,
        };
        if let Some((depth, offset)) = repair
            && scoped
        {
            let center: [f32; 3] =
                std::array::from_fn(|i| light[i] + view.direction[i] * depth + view.up[i] * offset);
            let region = super::super::point_bounds_region(
                &[[center[0], center[1], center[2], 64.]],
                light,
                radius,
                view.world_to_shadow,
                [0.; 3],
                face,
                resources.resolution,
            );
            assert!(matches!(region, PointActorRegion::Rect(_)));
            resources
                .begin_static_refresh(device, 0, face, region, true)
                .unwrap();
        }
        if matches!(pass, Pass::Merge) {
            resources.bind_static_cube(device, 1, 0).unwrap();
            set_point_clamp_sampler(device, 1).unwrap();
        }
        render::configure_generation_state(device).unwrap();
        device.set_fvf(D3DFVF_XYZ | D3DFVF_TEX1).unwrap();
        let subset = if matches!(pass, Pass::Merge) {
            CasterSubset::DynamicMerge
        } else {
            CasterSubset::Static
        };
        render::begin_point_face(
            device,
            programs,
            view.world_to_shadow,
            [light[0], light[1], light[2], radius],
            subset,
            matches!(pass, Pass::Cutout),
        )
        .unwrap();
        // A sloped triangle extends across each face border. Submit the
        // farther layer second to exercise hardware depth rejection.
        for (layer, distance) in [128., 160., 192., 224.].into_iter().enumerate() {
            let [a, b, c] = view.direction;
            let right = [
                b * view.up[2] - c * view.up[1],
                c * view.up[0] - a * view.up[2],
                a * view.up[1] - b * view.up[0],
            ];
            if matches!(pass, Pass::Corner) && scoped {
                let sphere = crate::effects::shadows::math::Sphere {
                    center: std::array::from_fn(|i| light[i] + 96. * (right[i] + view.up[i])),
                    radius: if layer < 2 { 72. } else { 86. },
                };
                if render::point_leaf_faces(sphere, light, 1 << face, false) == 0 {
                    continue;
                }
            }
            let triangle = [[-200., -200.], [0., 240.], [200., -200.]].map(|[x, y]| {
                // Four triangles reach the projected tangent within a texel.
                // Every vertex stays inside the 64-unit sphere.
                let (x, y, z) = if let Pass::Repair(offset) = pass {
                    let u = x * (55.4 / 200.);
                    let sign = if layer & 1 == 0 { 1. } else { -1. };
                    let v = if y > 0. { 55.4 * sign } else { 0. };
                    if layer < 2 {
                        (u, v + offset, 96.)
                    } else {
                        (v, u + offset, 96.)
                    }
                } else if matches!(pass, Pass::Eye) {
                    // Inside the eye-crossing sphere, close to its visible tangent.
                    if y > 0. {
                        (0., 20., 54.)
                    } else {
                        (x * 0.21, 65., 60.)
                    }
                } else if matches!(pass, Pass::Corner) {
                    // Two misses followed by two layers inside the seam.
                    (
                        65. + x * 0.025,
                        if y > 0. { 70. } else { 60. },
                        if layer < 2 { 50. } else { 72. },
                    )
                } else {
                    (x, y, distance + 0.125 * x)
                };
                let p: [f32; 3] =
                    std::array::from_fn(|i| view.direction[i] * z + view.up[i] * y + right[i] * x);
                [p[0], p[1], p[2], x / 400. + 0.5, y / 440. + 0.5]
            });
            device
                .set_vertex_shader_constant_f(0, &world.rows())
                .unwrap();
            if subset != CasterSubset::Static || programs.point_specializations.is_none() {
                device.set_vertex_shader_constant_f(8, &[data]).unwrap();
            }
            device.set_pixel_shader_constant_f(0, &[data]).unwrap();
            unsafe {
                device
                    .draw_primitive_up(D3DPT_TRIANGLELIST, 1, &triangle)
                    .unwrap()
            };
        }
        if repair.is_some() {
            device.set_render_state(D3DRS_SCISSORTESTENABLE, 0).unwrap();
        }
    }
}

#[test]
fn point_face_specializations_preserve_radial_depth() {
    use crate::config::DynamicShadowQuality as Quality;
    let owner = raster_test_device();
    let device = owner.as_ref();
    let shaders = programs(&device);
    let alpha = device.create_argb_render_target_texture(2, 2).unwrap();
    device.set_depth_stencil_surface(None).unwrap();
    device
        .set_render_target(0, &alpha.surface_level(0).unwrap())
        .unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x32000000, 1., 0)
        .unwrap();
    device
        .clear_attachment_rect(
            &RECT {
                left: 1,
                top: 0,
                right: 2,
                bottom: 2,
            },
            D3DCLEAR_TARGET as u32,
            0x33000000,
            1.,
            0,
        )
        .unwrap();
    for tier in [Quality::Performance, Quality::High, Quality::Ultra] {
        let resources = PointResources::create(&device, 1, tier.cube_resolution()).unwrap();
        for face in 0..6 {
            resources
                .begin_static_refresh(&device, 0, face, PointActorRegion::Full, false)
                .unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, 0xff500000, 1., 0)
                .unwrap();
        }
        device.set_texture(0, &alpha).unwrap();
        render::configure_alpha_sampler(&device).unwrap();
        for pass in [
            Pass::Opaque,
            Pass::Cutout,
            Pass::Merge,
            Pass::Repair(0.),
            Pass::Repair(-89.),
            Pass::Repair(112.),
            Pass::Corner,
            Pass::Eye,
        ] {
            let draw = |shaders: &GenerationPrograms, scoped| {
                device.begin_scene().unwrap();
                draw_cube(&device, &resources, pass, shaders, scoped);
                device.end_scene().unwrap();
                (0..6)
                    .map(|face| read_r32f(&device, resources.point_surface(0, face).unwrap()))
                    .collect::<Vec<_>>()
            };
            let expected = draw(&shaders[0], false);
            let actual = draw(&shaders[1], true);
            for (face, (before, after)) in expected.iter().zip(actual).enumerate() {
                assert!(before.iter().any(|&d| d < 0.30) && before.contains(&1.));
                if matches!(pass, Pass::Merge) {
                    assert!(before.iter().any(|&d| (d - 80. / 255.).abs() < 0.0001));
                    assert!(before.iter().all(|&d| d == 1. || d <= 0.314));
                }
                if let Some((i, (a, b))) = before
                    .iter()
                    .zip(after)
                    .enumerate()
                    .find(|(_, (a, b))| !a.is_finite() || *a != b)
                {
                    let size = tier.cube_resolution() as usize;
                    panic!(
                        "{tier:?} {pass:?} face {face} at ({}, {}) expected {a} got {b}",
                        i % size,
                        i / size
                    );
                }
            }
        }
    }
}

#[test]
#[ignore = "explicit D3D9 cube shader GPU benchmark"]
fn benchmark_point_face_specializations() {
    let owner = raster_test_device();
    let device = owner.as_ref();
    let resources = PointResources::create(&device, 1, 512).unwrap();
    let shaders = programs(&device);
    let times = measure_pair(&device, |variant| {
        draw_cube(&device, &resources, Pass::Opaque, &shaders[variant], false);
    });
    for (label, ms) in ["general", "specialized"].into_iter().zip(times) {
        println!("{label} six 512 faces, four layers, ms {ms:.4?}");
    }
}

#[test]
#[ignore = "explicit D3D9 static backing transfer benchmark"]
fn benchmark_point_actor_backups() {
    use crate::effects::shadows::contract::{
        PointFaceOperation, PointMapCache, PointMapSignature, PointStaticFaceCache,
    };
    let owner = raster_test_device();
    let device = owner.as_ref();
    let resources = PointResources::create(&device, 1, 512).unwrap();
    // Initialize every sampled face through the real depth producer.
    let shaders = programs(&device);
    device.begin_scene().unwrap();
    draw_cube(&device, &resources, Pass::Opaque, &shaders[1], false);
    device.end_scene().unwrap();
    let lights = [PointMapSignature {
        fixture_root: 0,
        identity: 1,
        position: [0.; 3],
        radius: 512.,
        caster_signature: 42,
    }];
    let initial = PointMapCache::default().plan_with_static_faces_and_delta(
        PointStaticFaceCache::default(),
        lights,
        [[12; 6]],
        [0],
        [0],
        1,
    );
    let broad = initial.next.plan_with_static_faces_and_delta(
        initial.next_static_faces,
        lights,
        [[12; 6]],
        [53],
        [53],
        1,
    );
    let mut refined = broad;
    refined.refine_actor_coverage(0, 5);
    let transfers = [broad, refined].map(|plan| {
        (0..6)
            .filter(|&face| {
                plan.face_operations(0, face)
                    .contains(&Some(PointFaceOperation::SaveStaticBacking))
            })
            .collect::<Vec<_>>()
    });
    let times = measure_pair(&device, |variant| {
        for &face in &transfers[variant] {
            resources.save_static_backing(&device, 0, face).unwrap();
        }
    });
    for (faces, ms) in transfers.iter().zip(times) {
        println!("{} static 512 face backups, ms {ms:.5?}", faces.len());
    }
}

fn measure_pair(device: &Device9Ref<'_>, draw: impl Fn(usize)) -> [Vec<f64>; 2] {
    let mut times = [Vec::new(), Vec::new()];
    for round in 0..12 {
        for variant in [round % 2, 1 - round % 2] {
            let mut timer = GpuTimer9::new(device).unwrap();
            device.begin_scene().unwrap();
            timer.begin().unwrap();
            for _ in 0..8 {
                draw(variant);
            }
            timer.end().unwrap();
            device.end_scene().unwrap();
            let start = std::time::Instant::now();
            loop {
                if let Some(seconds) = timer.poll_seconds(true).unwrap() {
                    if round >= 2 {
                        times[variant].push(seconds * 1000. / 8.);
                    }
                    break;
                }
                assert!(start.elapsed().as_secs() < 10);
                std::thread::yield_now();
            }
        }
    }
    for sample in &mut times {
        sample.sort_by(f64::total_cmp);
    }
    times
}

#[test]
fn point_face_specializations_bound_repair_area() {
    // An enclosing sphere at two radii has a 30-degree angular radius.
    // Its guarded footprint fits in 302 square on a 512-square face.
    let light = [16., -32., 4.];
    let origin = [4096., 2048., -4096.];
    let views = point_cube_views(light, 512.).unwrap();
    for (face, view) in views.iter().enumerate() {
        let footprint = |distance: f32| {
            let center: [f32; 3] =
                std::array::from_fn(|i| light[i] + origin[i] + view.direction[i] * distance);
            super::super::point_bounds_region(
                &[[center[0], center[1], center[2], 64.]],
                [
                    light[0] + origin[0],
                    light[1] + origin[1],
                    light[2] + origin[2],
                ],
                512.,
                view.world_to_shadow,
                origin,
                face,
                512,
            )
            .rect(512)
            .unwrap()
        };
        let near = footprint(64.);
        assert_eq!(
            (near.left, near.top, near.right, near.bottom),
            (0, 0, 512, 512)
        );
        let rect = footprint(128.);
        assert!(rect.left <= 108 && rect.top <= 108 && rect.right >= 404 && rect.bottom >= 404);
        let area = (rect.right - rect.left) * (rect.bottom - rect.top);
        assert!(area <= 302 * 302, "{area} texels on face {face}");
    }
}

#[test]
fn point_work_view_corners_defer_invisible_cubes() {
    use super::super::PointDemand;
    let view = ShadowCamera {
        near: 5.,
        far: 28000.,
        frustum_left: -1.,
        frustum_right: 1.,
        frustum_bottom: -1.,
        frustum_top: 1.,
        forward: [1., 0., 0.],
        up: [0., 0., 1.],
        right: [0., 1., 0.],
        translation: [10000., -4000., 800.],
        fov_compensation: 1.,
    };
    let demand = PointDemand::new(view).unwrap();
    for y in [-1., 1.] {
        for z in [-1., 1.] {
            // Distance to each side is 96/sqrt(2), but to the shared
            // edge it is 96*sqrt(2/3). A radius of 72 fits in the gap.
            let p = [10128., -4000. + 224. * y, 800. + 224. * z];
            assert!(demand.reaches(p, 79.));
            assert!(!demand.reaches(p, 72.));
        }
    }
}

#[test]
fn point_work_leaf_corner_mask_keeps_seams_and_rejects_misses() {
    use crate::effects::shadows::math::Sphere;
    for light in [[0.; 3], [2048., -4096., 512.]] {
        for (face, view) in point_cube_views(light, 512.).unwrap().iter().enumerate() {
            let center =
                std::array::from_fn(|i| light[i] + if view.direction[i] == 0. { 96. } else { 0. });
            let faces =
                |radius| render::point_leaf_faces(Sphere { center, radius }, light, 63, false);
            assert_ne!(faces(79.) & (1 << face), 0);
            assert_eq!(faces(72.).count_ones(), 2);
            assert_eq!(faces(72.) & (1 << face), 0);
        }
    }
}

#[test]
fn point_work_scoped_draws_are_translation_invariant() {
    use crate::effects::shadows::math::{PointFaceScissor, Sphere};
    for light in [[0.; 3], [4096., -4096., 2048.]] {
        for view in point_cube_views(light, 512.).unwrap() {
            let scissor = PointFaceScissor::new(
                super::super::ClipmapRect {
                    left: 224,
                    right: 288,
                    top: 224,
                    bottom: 288,
                },
                512,
                view.world_to_shadow,
            )
            .unwrap();
            let at = |up, depth| Sphere {
                center: std::array::from_fn(|i| {
                    light[i] + view.direction[i] * depth + view.up[i] * up
                }),
                radius: 8.,
            };
            assert!(!scissor.excludes(at(24., 128.)));
            assert!(scissor.excludes(at(64., 128.)), "light {light:?}");
            assert!(scissor.excludes(at(10., 4.)));
            assert!(!scissor.excludes(at(5., 4.)));
        }
    }
}

#[test]
fn point_work_eye_straddling_repairs_keep_visible_side() {
    let light = [16., -32., 4.];
    for (face, view) in point_cube_views(light, 512.).unwrap().iter().enumerate() {
        let center: [f32; 3] =
            std::array::from_fn(|i| light[i] + view.direction[i] * 32. + view.up[i] * 80.);
        let rect = super::super::point_bounds_region(
            &[[center[0], center[1], center[2], 64.]],
            light,
            512.,
            view.world_to_shadow,
            [0.; 3],
            face,
            512,
        )
        .rect(512)
        .unwrap();
        assert_eq!((rect.left, rect.top, rect.right), (0, 0, 512));
        // The complete sphere is above Y/W = 1/3 because
        // 80 - 32/3 > 64*sqrt(1 + 1/9). Allow the raster guard.
        assert!(rect.bottom <= 174, "height {}", rect.bottom);
    }
}
