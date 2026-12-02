//! D3D9 readback harness for the shipped local-light pixel shader.
//!
//! Native-capture tests provide the exact values that production uploads.
//! Rendering them through the real shader closes the behavior contract
//! without introducing a source-text or implementation-mirroring oracle.

use super::{
    LOCAL_LIGHT_SHADER, bind_pipeline_state, bind_target, draw_quad, set_sampler_filter,
    view_to_world_rows, write_batched_light_constants,
};
use crate::{backend::CameraFrame, fnv_local_lights::LocalLightValues};
use libpsycho::os::windows::{
    directx9::{
        D3DCLEAR_TARGET, D3DCUBEMAP_FACE_NEGATIVE_X, D3DCUBEMAP_FACE_NEGATIVE_Y,
        D3DCUBEMAP_FACE_NEGATIVE_Z, D3DCUBEMAP_FACE_POSITIVE_X, D3DCUBEMAP_FACE_POSITIVE_Y,
        D3DCUBEMAP_FACE_POSITIVE_Z, D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_G16R16F,
        D3DFMT_R32F, D3DTEXF_POINT, Device9, Device9Ref, Surface9, create_direct3d9,
    },
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};

const TEST_SIZE: u32 = 8;

struct ShaderCase {
    quality: crate::config::AtmosphereQuality,
    anisotropy: f32,
    far_layer: bool,
    shadow_weight: f32,
    native_depth: Option<u8>,
    baseline: bool,
    segment_baseline: bool,
    legacy_shadow_constants: bool,
    top_cap_cube: bool,
    sample_override: Option<u32>,
}

impl Default for ShaderCase {
    fn default() -> Self {
        Self {
            quality: crate::config::AtmosphereQuality::High,
            anisotropy: 0.0,
            far_layer: false,
            shadow_weight: 1.0,
            native_depth: None,
            baseline: false,
            segment_baseline: false,
            legacy_shadow_constants: false,
            top_cap_cube: false,
            sample_override: None,
        }
    }
}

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

fn read_r32f(device: &Device9Ref<'_>, surface: &Surface9, width: u32, height: u32) -> Vec<f32> {
    let staging = device
        .create_system_memory_surface(width, height, D3DFMT_R32F)
        .expect("local-light readback surface");
    device
        .copy_render_target_data(surface, &staging)
        .expect("local-light render-target readback");
    staging.read_r32f().expect("local-light R32F pixels")
}

fn render_with_cubes(
    values: [LocalLightValues; 4],
    camera: CameraFrame,
    cube_depths: [Option<u8>; 4],
    batch_size: usize,
) -> Vec<f32> {
    render_with_cubes_and_phase(values, camera, cube_depths, batch_size, 0.0, false, 1.0)
}

fn render_with_cubes_and_phase(
    values: [LocalLightValues; 4],
    camera: CameraFrame,
    cube_depths: [Option<u8>; 4],
    batch_size: usize,
    anisotropy: f32,
    far_layer: bool,
    shadow_weight: f32,
) -> Vec<f32> {
    render_case(
        values,
        camera,
        cube_depths,
        batch_size,
        ShaderCase {
            anisotropy,
            far_layer,
            shadow_weight,
            ..ShaderCase::default()
        },
    )
}

fn render_case(
    values: [LocalLightValues; 4],
    camera: CameraFrame,
    cube_depths: [Option<u8>; 4],
    batch_size: usize,
    case: ShaderCase,
) -> Vec<f32> {
    render_case_sized(
        values,
        camera,
        cube_depths,
        batch_size,
        case,
        TEST_SIZE,
        TEST_SIZE,
    )
}

fn render_case_sized(
    values: [LocalLightValues; 4],
    camera: CameraFrame,
    cube_depths: [Option<u8>; 4],
    batch_size: usize,
    case: ShaderCase,
    width: u32,
    height: u32,
) -> Vec<f32> {
    let owner = raster_device();
    let device = owner.as_ref();
    let depth = device
        .create_render_target_texture(width, height, D3DFMT_G16R16F)
        .expect("encoded-depth texture");
    let depth_surface = depth.surface_level(0).expect("encoded-depth surface");
    device
        .set_render_target(0, &depth_surface)
        .expect("encoded-depth target");
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0x00FF_FF00, 1.0, 0)
        .expect("far encoded depth");

    let output = device
        .create_render_target_texture(width, height, D3DFMT_R32F)
        .expect("local-light output texture");
    let output_surface = output.surface_level(0).expect("local-light output surface");
    let (samples, noise) = match case.quality {
        crate::config::AtmosphereQuality::Performance => (4, false),
        crate::config::AtmosphereQuality::High => (6, true),
        crate::config::AtmosphereQuality::Ultra => (10, true),
    };
    let samples = case.sample_override.unwrap_or(samples);
    let shadow_mode = if case.native_depth.is_some() {
        1
    } else if cube_depths[..batch_size].iter().any(Option::is_some) {
        2
    } else {
        0
    };
    let mut shader_source = format!(
            "#define LOCAL_LIGHT_SAMPLE_COUNT {samples}\n#define LOCAL_LIGHT_BATCH_SIZE {batch_size}\n#define LOCAL_LIGHT_USE_NOISE {}\n#define LOCAL_LIGHT_SHADOW_MODE {shadow_mode}\n", u8::from(noise),
        ).into_bytes();
    shader_source.extend_from_slice(if case.segment_baseline {
        include_bytes!("../../../../shaders/tests/atmosphere_local_light_segment_baseline.hlsl")
    } else if case.baseline {
        include_bytes!("../../../../shaders/tests/atmosphere_local_light_report_baseline.hlsl")
    } else {
        LOCAL_LIGHT_SHADER
    });
    let bytecode = crate::shaders::compile_hlsl_source_target(
        "atmosphere_local_light_behavior.ps",
        &shader_source,
        "ps_3_0",
    )
    .expect("shipped local-light shader bytecode");
    let shader = device
        .create_pixel_shader(&bytecode)
        .expect("shipped local-light shader object");

    bind_pipeline_state(&device).expect("local-light fixed state");
    bind_target(&device, &output_surface, width, height).expect("local-light output target");
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
        .expect("clear local-light output");
    device.set_texture(0, &depth).expect("encoded-depth input");
    let density_noise = super::create_density_noise(&device).unwrap();
    device.set_texture(1, &density_noise).unwrap();
    set_sampler_filter(&device, 0, D3DTEXF_POINT.0 as u32).expect("depth point sampling");
    let shadow_cubes = cube_depths.map(|cube_depth| {
        cube_depth.map(|depth| {
            let cube = device
                .create_cube_render_target_texture(TEST_SIZE, D3DFMT_R32F)
                .expect("OMV radial-depth test cube");
            for face in [
                D3DCUBEMAP_FACE_POSITIVE_X,
                D3DCUBEMAP_FACE_NEGATIVE_X,
                D3DCUBEMAP_FACE_POSITIVE_Y,
                D3DCUBEMAP_FACE_NEGATIVE_Y,
                D3DCUBEMAP_FACE_POSITIVE_Z,
                D3DCUBEMAP_FACE_NEGATIVE_Z,
            ] {
                let face_depth = if case.top_cap_cube && face == D3DCUBEMAP_FACE_POSITIVE_Y {
                    96
                } else {
                    depth
                };
                let surface = cube.surface(face, 0).expect("radial-depth cube face");
                device
                    .set_render_target(0, &surface)
                    .expect("radial-depth cube target");
                device
                    .clear_attachments(D3DCLEAR_TARGET as u32, u32::from(face_depth) << 16, 1.0, 0)
                    .expect("constant radial-depth cube face");
            }
            cube
        })
    });
    bind_target(&device, &output_surface, width, height)
        .expect("restore local-light output target");
    device
        .set_texture(0, &depth)
        .expect("restore encoded-depth input");
    for (index, cube) in shadow_cubes.iter().enumerate().take(batch_size) {
        let Some(cube) = cube else {
            continue;
        };
        device
            .set_cube_texture((2 + index) as u32, cube)
            .expect("OMV radial-depth cube input");
        set_sampler_filter(&device, (2 + index) as u32, D3DTEXF_POINT.0 as u32)
            .expect("cube point sampling");
    }
    let native_shadow = case.native_depth.map(|depth| {
        let texture = device
            .create_texture(
                TEST_SIZE,
                TEST_SIZE,
                1,
                0,
                libpsycho::os::windows::directx9::D3DFMT_A8R8G8B8,
                libpsycho::os::windows::directx9::D3DPOOL_MANAGED,
            )
            .unwrap();
        texture
            .write_level0_argb(
                TEST_SIZE,
                TEST_SIZE,
                &vec![u32::from(depth) << 16; (TEST_SIZE * TEST_SIZE) as usize],
            )
            .unwrap();
        device.set_texture(2, &texture).unwrap();
        set_sampler_filter(&device, 2, D3DTEXF_POINT.0 as u32).unwrap();
        texture
    });

    let view_to_world = view_to_world_rows(camera);
    let mut constants = [[0.0f32; 4]; 22];
    constants[0] = [
        width as f32,
        height as f32,
        1.0 / width as f32,
        1.0 / height as f32,
    ];
    constants[1] = [camera.near_z, camera.far_z, 0.0, 1_000.0];
    constants[2] = [
        camera.frustum_left,
        camera.frustum_right,
        camera.frustum_bottom,
        camera.frustum_top,
    ];
    constants[3..6].copy_from_slice(&view_to_world);
    constants[6] = [
        0.000_002,
        0.0,
        0.000_08,
        camera.world_transform.translation[2],
    ];
    constants[7] = [1_000.0, 1.0, 0.0, 1.0];
    for (index, value) in values.into_iter().enumerate().take(batch_size) {
        write_batched_light_constants(&mut constants, index, value, 1.0);
        constants[17][index] = if case.legacy_shadow_constants {
            value.radius
        } else {
            1.0 / value.radius.max(f32::MIN_POSITIVE)
        };
    }
    if cube_depths[..batch_size].iter().any(Option::is_some) {
        constants[16][0] = if case.legacy_shadow_constants {
            0.018
        } else {
            1.0 / (1.0 - 0.018)
        };
    }
    constants[16][2] = case.anisotropy;
    constants[16][1] = f32::from(case.far_layer);
    constants[18] = [case.shadow_weight; 4];
    constants[21] = super::local_phase_control(case.anisotropy);
    if native_shadow.is_some() {
        constants[16][0] = crate::fnv_local_lights::ShadowTextureFormat::A8R8G8B8.bias();
        constants[17..21].copy_from_slice(&[
            [0.0; 4],
            [0.0; 4],
            [0.005, 0.0, 0.0, 0.0],
            [0.0, 0.0, 0.0, 1.0],
        ]);
    }
    device
        .set_pixel_shader_constant_f(0, &constants)
        .expect("local-light constants");
    device
        .set_pixel_shader(&shader)
        .expect("shipped local-light shader");
    device
        .begin_scene()
        .expect("begin local-light behavior draw");
    draw_quad(&device, width, height).expect("local-light behavior draw");
    device.end_scene().expect("end local-light behavior draw");
    read_r32f(&device, &output_surface, width, height)
}

fn shell_camera() -> CameraFrame {
    CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        frustum_left: -0.55,
        frustum_right: 0.55,
        frustum_bottom: -0.55,
        frustum_top: 0.55,
        world_transform: crate::backend::CameraTransformFrame {
            available: true,
            ..crate::backend::CameraTransformFrame::default()
        },
        available: true,
        ..CameraFrame::default()
    }
}

fn render_radial_test(
    quality: crate::config::AtmosphereQuality,
    samples: u32,
    segment_baseline: bool,
    top_cap_cube: bool,
) -> Vec<f32> {
    let values = LocalLightValues {
        position: [64.0, 0.0, 0.0],
        color: [1.0; 3],
        radius: 32.0,
    };
    render_case_sized(
        [values; 4],
        shell_camera(),
        [Some(128), None, None, None],
        1,
        ShaderCase {
            quality,
            segment_baseline,
            legacy_shadow_constants: segment_baseline,
            top_cap_cube,
            sample_override: Some(samples),
            ..ShaderCase::default()
        },
        256,
        256,
    )
}

fn normalized_max_error(candidate: &[f32], reference: &[f32]) -> f32 {
    let peak = reference.iter().copied().fold(0.0f32, f32::max).max(1.0e-9);
    candidate
        .iter()
        .zip(reference)
        .map(|(candidate, reference)| {
            assert!(candidate.is_finite() && reference.is_finite());
            (candidate - reference).abs()
        })
        .fold(0.0f32, f32::max)
        / peak
}

/// A radial caster shell is the volume shadow geometry that produced the
/// reported streetlight rings: one cube depth, evaluated at the six
/// integration probes, used to classify whole segments. Dense execution of
/// the same shipped shader converges to the true covered fraction. The
/// frozen production shader must still show the coarse-shell error, and the
/// corrected shader must converge at every quality tier.
#[test]
fn radial_caster_shell_matches_dense_execution_at_every_quality() {
    for (quality, samples) in [
        (crate::config::AtmosphereQuality::Performance, 4),
        (crate::config::AtmosphereQuality::High, 6),
        (crate::config::AtmosphereQuality::Ultra, 10),
    ] {
        for top_cap in [false, true] {
            let dense = render_radial_test(quality, 64, true, top_cap);
            let corrected_dense = render_radial_test(quality, 64, false, top_cap);
            let frozen = render_radial_test(quality, samples, true, top_cap);
            let corrected = render_radial_test(quality, samples, false, top_cap);
            let frozen_error = normalized_max_error(&frozen, &dense);
            let corrected_error = normalized_max_error(&corrected, &corrected_dense);
            let converged_error = normalized_max_error(&corrected_dense, &dense);
            println!(
                "quality={quality:?} top_cap={top_cap} samples={samples} frozen_error={frozen_error:.4} corrected_error={corrected_error:.4} converged_error={converged_error:.4}"
            );
            assert!(
                frozen_error > 0.10,
                "the frozen shader no longer demonstrates the coarse radial shell: quality={quality:?} top_cap={top_cap} error={frozen_error}"
            );
            assert!(
                corrected_error < if top_cap { 0.25 } else { 0.05 },
                "the corrected shader does not converge to dense execution: quality={quality:?} top_cap={top_cap} error={corrected_error}"
            );
            assert!(
                converged_error < 0.08,
                "the corrected dense limit disagrees with the frozen dense limit: quality={quality:?} top_cap={top_cap} error={converged_error}"
            );
            assert!(
                corrected_error < frozen_error * 0.6,
                "the corrected shader did not materially reduce the shell error: quality={quality:?} top_cap={top_cap} frozen={frozen_error} corrected={corrected_error}"
            );
        }
    }
}

#[test]
fn research_light_sphere_profile() {
    let values = LocalLightValues {
        position: [64.0, 0.0, 0.0],
        color: [1.0; 3],
        radius: 32.0,
    };
    let camera = CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -1.0,
        frustum_top: 1.0,
        world_transform: crate::backend::CameraTransformFrame {
            available: true,
            ..crate::backend::CameraTransformFrame::default()
        },
        available: true,
        ..CameraFrame::default()
    };
    let row = render_case_sized(
        [values; 4],
        camera,
        [None; 4],
        1,
        ShaderCase::default(),
        257,
        1,
    );
    let peak = row.iter().copied().fold(0.0f32, f32::max);
    let mut line = String::new();
    for (x, value) in row.iter().enumerate() {
        if x % 8 == 0 || x > 185 {
            line.push_str(&format!("{x}:{:.6} ", value / peak));
        }
    }
    println!("peak={peak} {line}");
}

#[test]
fn native_projected_shadow_is_evaluated_at_each_integrated_segment() {
    let values = LocalLightValues {
        position: [100.0, 0.0, 0.0],
        color: [1.0; 3],
        radius: 32.0,
    };
    let camera = CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        frustum_left: -0.1,
        frustum_right: 0.1,
        frustum_bottom: -0.1,
        frustum_top: 0.1,
        world_transform: crate::backend::CameraTransformFrame {
            available: true,
            ..crate::backend::CameraTransformFrame::default()
        },
        available: true,
        ..CameraFrame::default()
    };
    for quality in [
        crate::config::AtmosphereQuality::Performance,
        crate::config::AtmosphereQuality::High,
        crate::config::AtmosphereQuality::Ultra,
    ] {
        let open: f32 = render_case(
            [values; 4],
            camera,
            [None; 4],
            1,
            ShaderCase {
                quality,
                native_depth: Some(255),
                ..ShaderCase::default()
            },
        )
        .iter()
        .sum();
        let blocked: f32 = render_case(
            [values; 4],
            camera,
            [None; 4],
            1,
            ShaderCase {
                quality,
                native_depth: Some(128),
                ..ShaderCase::default()
            },
        )
        .iter()
        .sum();
        let baseline: f32 = render_case(
            [values; 4],
            camera,
            [None; 4],
            1,
            ShaderCase {
                quality,
                native_depth: Some(128),
                baseline: true,
                ..ShaderCase::default()
            },
        )
        .iter()
        .sum();
        assert!(
            open > 0.001 && baseline > open * 0.9,
            "the frozen shader did not exhibit whole-ray classification: {baseline} vs {open}"
        );
        assert!(
            blocked > open * 0.3 && blocked < open * 0.7,
            "the half-interval native blocker did not bound scattering: tier={quality:?}, blocked={blocked}, open={open}"
        );
    }
}

#[test]
fn constant_density_air_preserves_frozen_open_shader_pixels() {
    let values = LocalLightValues {
        position: [100.0, 0.0, 0.0],
        color: [1.0; 3],
        radius: 32.0,
    };
    let camera = CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        frustum_left: -0.1,
        frustum_right: 0.1,
        frustum_bottom: -0.1,
        frustum_top: 0.1,
        world_transform: crate::backend::CameraTransformFrame {
            available: true,
            ..crate::backend::CameraTransformFrame::default()
        },
        available: true,
        ..CameraFrame::default()
    };
    for quality in [
        crate::config::AtmosphereQuality::Performance,
        crate::config::AtmosphereQuality::High,
        crate::config::AtmosphereQuality::Ultra,
    ] {
        for batch in [1, 4] {
            for cubes in [[None; 4], [Some(255); 4]] {
                let reference = render_case(
                    [values; 4],
                    camera,
                    cubes,
                    batch,
                    ShaderCase {
                        quality,
                        baseline: true,
                        ..ShaderCase::default()
                    },
                );
                let actual = render_case(
                    [values; 4],
                    camera,
                    cubes,
                    batch,
                    ShaderCase {
                        quality,
                        ..ShaderCase::default()
                    },
                );
                assert!(reference.iter().sum::<f32>() > 0.001);
                for (before, after) in reference.iter().zip(actual) {
                    assert!(
                        (before - after).abs() <= 0.000_001,
                        "uniform-medium optimization changed isotropic open pixels: tier={quality:?}, batch={batch}, before={before}, after={after}"
                    );
                }
            }
        }
    }
}

fn render_with_cube(
    values: LocalLightValues,
    camera: CameraFrame,
    cube_depth: Option<u8>,
) -> Vec<f32> {
    render_with_cubes([values; 4], camera, [cube_depth, None, None, None], 1)
}

/// Render one production-captured local light through the shipped HLSL.
pub(crate) fn render(values: LocalLightValues, camera: CameraFrame) -> Vec<f32> {
    render_with_cube(values, camera, None)
}

#[test]
fn omv_point_cube_occludes_ray_segments_without_a_radial_light_floor() {
    let values = LocalLightValues {
        position: [100.0, 0.0, 0.0],
        color: [1.0, 0.7, 0.35],
        radius: 32.0,
    };
    let camera = CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        frustum_left: -0.1,
        frustum_right: 0.1,
        frustum_bottom: -0.1,
        frustum_top: 0.1,
        world_transform: crate::backend::CameraTransformFrame {
            available: true,
            ..crate::backend::CameraTransformFrame::default()
        },
        available: true,
        ..CameraFrame::default()
    };
    let visible = render_with_cube(values, camera, Some(255));
    let occluded = render_with_cube(values, camera, Some(32));
    let visible_energy: f32 = visible.iter().sum();
    let occluded_energy: f32 = occluded.iter().sum();
    let original_energy: f32 = render_case(
        [values; 4],
        camera,
        [Some(32); 4],
        1,
        ShaderCase {
            baseline: true,
            ..ShaderCase::default()
        },
    )
    .iter()
    .sum();
    assert!(
        original_energy > visible_energy * 0.4,
        "the frozen original did not reproduce its artificial brightness floor: original={original_energy}, open={visible_energy}"
    );
    assert!(
        visible_energy > 0.001,
        "the exact shadow-selected light produced no volume: {visible:?}"
    );
    assert!(
        occluded_energy < visible_energy * 0.3,
        "a small enclosed lit interval illuminated the whole ray: visible={visible_energy}, occluded={occluded_energy}"
    );
}

#[test]
fn local_phase_stays_within_two_isotropic_units() {
    let values = LocalLightValues {
        position: [100.0, 0.0, 0.0],
        color: [1.0, 0.7, 0.35],
        radius: 32.0,
    };
    let camera = CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        frustum_left: -0.01,
        frustum_right: 0.01,
        frustum_bottom: -0.01,
        frustum_top: 0.01,
        world_transform: crate::backend::CameraTransformFrame {
            available: true,
            ..crate::backend::CameraTransformFrame::default()
        },
        available: true,
        ..CameraFrame::default()
    };
    let isotropic = render_with_cubes([values; 4], camera, [None; 4], 1);
    for anisotropy in [-0.8, 0.58, 0.9] {
        let directional =
            render_with_cubes_and_phase([values; 4], camera, [None; 4], 1, anisotropy, false, 1.0);
        for (reference, actual) in isotropic.iter().zip(directional) {
            assert!(actual.is_finite() && actual >= 0.0);
            assert!(
                actual <= reference * 2.0 + 0.000_01,
                "local phase exceeded its angular-energy bound: g={anisotropy}, isotropic={reference}, actual={actual}"
            );
        }
    }
}

#[test]
fn shared_depth_far_local_pixels_do_no_duplicate_integration() {
    let values = LocalLightValues {
        position: [100.0, 0.0, 0.0],
        color: [1.0; 3],
        radius: 32.0,
    };
    let camera = CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        frustum_left: -0.1,
        frustum_right: 0.1,
        frustum_bottom: -0.1,
        frustum_top: 0.1,
        world_transform: crate::backend::CameraTransformFrame {
            available: true,
            ..crate::backend::CameraTransformFrame::default()
        },
        available: true,
        ..CameraFrame::default()
    };
    let near =
        render_with_cubes_and_phase([values; 4], camera, [Some(255); 4], 4, 0.58, false, 1.0);
    assert!(near.iter().sum::<f32>() > 0.001);
    let far = render_with_cubes_and_phase([values; 4], camera, [Some(255); 4], 4, 0.58, true, 1.0);
    assert!(
        far.iter().all(|value| *value == 0.0),
        "an unused equal-depth far layer repeated local integration"
    );
}

#[test]
fn cube_shadow_fade_changes_occlusion_without_fading_the_emitter() {
    let values = LocalLightValues {
        position: [100.0, 0.0, 0.0],
        color: [1.0; 3],
        radius: 32.0,
    };
    let camera = CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        frustum_left: -0.1,
        frustum_right: 0.1,
        frustum_bottom: -0.1,
        frustum_top: 0.1,
        world_transform: crate::backend::CameraTransformFrame {
            available: true,
            ..crate::backend::CameraTransformFrame::default()
        },
        available: true,
        ..CameraFrame::default()
    };
    let open = render_with_cubes([values; 4], camera, [Some(255); 4], 4);
    let blocked = render_with_cubes([values; 4], camera, [Some(32); 4], 4);
    for weight in [0.0, 0.5] {
        let faded =
            render_with_cubes_and_phase([values; 4], camera, [Some(32); 4], 4, 0.0, false, weight);
        for ((open, blocked), actual) in open.iter().zip(&blocked).zip(faded) {
            let expected = open * (1.0 - weight) + blocked * weight;
            assert!(
                (actual - expected).abs() <= 0.000_01,
                "cube fade changed source radiance or ignored occlusion weight: weight={weight}, expected={expected}, actual={actual}"
            );
        }
    }
}

#[test]
fn four_cube_shadowed_lights_match_individual_shipped_hlsl_contributions() {
    let values = LocalLightValues {
        position: [100.0, 0.0, 0.0],
        color: [1.0, 0.7, 0.35],
        radius: 32.0,
    };
    let camera = CameraFrame {
        near_z: 1.0,
        far_z: 1_000.0,
        frustum_left: -0.1,
        frustum_right: 0.1,
        frustum_bottom: -0.1,
        frustum_top: 0.1,
        world_transform: crate::backend::CameraTransformFrame {
            available: true,
            ..crate::backend::CameraTransformFrame::default()
        },
        available: true,
        ..CameraFrame::default()
    };
    let depths = [255, 32, 160, 64];
    let individual_energy: f32 = depths
        .into_iter()
        .map(|depth| {
            render_with_cube(values, camera, Some(depth))
                .into_iter()
                .sum::<f32>()
        })
        .sum();
    let batched_energy: f32 = render_with_cubes([values; 4], camera, depths.map(Some), 4)
        .into_iter()
        .sum();
    let relative_error = (batched_energy - individual_energy).abs() / individual_energy;
    assert!(
        relative_error <= 0.02,
        "a four-light cube-shadow batch changed shipped HLSL output: individual={individual_energy}, batch={batched_energy}, relative_error={relative_error}"
    );
}
