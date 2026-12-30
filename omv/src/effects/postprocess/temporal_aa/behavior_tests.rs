//! Real-device execution of the shipped TAA graph and recursive histories.
//!
//! Inputs exercise the documented raw-depth/color/lens ABI, independently of
//! the resolve equations. Affine view-ray radiance is a feature-design oracle:
//! raster samples come from the actual CameraFrame lens and a fixed output
//! lens defines the expected image. It is not a substitute for a gameplay
//! capture or a reproduction of the owner's metallic-roof scene. Upload and
//! readback are test-only; production never synchronizes for these images.

use super::*;
use crate::backend::{
    CameraTransformFrame, DepthImageFrame, DepthProjectionFrame, DepthProvider, DepthTexture,
};
use crate::fnv_world_pipeline::temporal_jitter_pixels;
use libpsycho::os::windows::{
    directx9::{
        D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, Device9, DynamicRgba32fTexture9, create_direct3d9,
    },
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};

const WIDTH: u32 = 64;
const HEIGHT: u32 = 32;
// This only transfers supplied texels into the FP16 world target. Neither
// the temporal algorithm nor its oracle is implemented by this shader.
const TRANSFER: &[u8] = b"sampler2D Input : register(s0); float4 Main(float2 uv : TEXCOORD0) : COLOR0 { return tex2Dlod(Input, float4(uv,0,0)); }";

fn camera() -> CameraFrame {
    CameraFrame {
        near_z: 5.0,
        far_z: 1000.0,
        aspect_ratio: WIDTH as f32 / HEIGHT as f32,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5,
        frustum_top: 0.5,
        world_transform: CameraTransformFrame {
            rotation: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
            translation: [0.0; 3],
            scale: 1.0,
            available: true,
        },
        available: true,
    }
}

fn device() -> Device9 {
    let window = [
        get_active_window(),
        get_foreground_window(),
        get_desktop_window().unwrap_or(std::ptr::null_mut()),
    ]
    .into_iter()
    .find(|window| !window.is_null())
    .expect("D3D9 test window");
    create_direct3d9()
        .expect("D3D9")
        .create_windowed_device(window, WIDTH, HEIGHT, D3DDEVTYPE_HAL)
        .or_else(|_| {
            create_direct3d9().expect("D3D9").create_windowed_device(
                window,
                WIDTH,
                HEIGHT,
                D3DDEVTYPE_NULLREF,
            )
        })
        .expect("real D3D9 device")
}

struct Harness {
    owner: Device9,
    effect: TemporalAaEffect,
    world: Surface9,
    upload: DynamicRgba32fTexture9,
    depth: DynamicRgba32fTexture9,
    transfer: PixelShader9,
    epoch: u64,
}

impl Harness {
    fn new(mrt: bool) -> Self {
        let owner = device();
        let d = owner.as_ref();
        let bytecode = TemporalAaBytecode::compile().expect("production TAA bytecode");
        let mrt_shader = mrt.then(|| {
            assert!(d.simultaneous_render_target_count().unwrap() >= 2);
            assert!(d.supports_independent_mrt_bit_depths().unwrap());
            d.create_pixel_shader(&bytecode.resolve_mrt)
                .expect("MRT shader")
        });
        // Construct only device ownership, avoiding process compiler globals
        // shared with other concurrently running tests.
        let effect = TemporalAaEffect {
            shader: d.create_pixel_shader(&bytecode.resolve).unwrap(),
            mrt_shader,
            depth_key_shader: d.create_pixel_shader(&bytecode.depth_key).unwrap(),
            targets: None,
            render_target_count: d.simultaneous_render_target_count().unwrap().clamp(1, 4),
            previous_camera: None,
            history_index: 0,
            history_valid: false,
            failed_target: None,
            target_retry_frames: 0,
            input_copies: 0,
        };
        let world = d
            .create_render_target_texture(WIDTH, HEIGHT, D3DFMT_A16B16G16R16F)
            .unwrap();
        let upload = d.create_dynamic_rgba32f_texture(WIDTH, HEIGHT).unwrap();
        let depth = d.create_dynamic_rgba32f_texture(WIDTH, HEIGHT).unwrap();
        let transfer = d
            .create_pixel_shader(
                &shaders::compile_hlsl_source("taa-test-transfer", TRANSFER).unwrap(),
            )
            .unwrap();
        Self {
            owner,
            effect,
            world: world.surface_level(0).unwrap(),
            upload,
            depth,
            transfer,
            epoch: 0,
        }
    }

    fn transfer(&self, input: &Texture9, output: &Surface9) {
        let d = self.owner.as_ref();
        d.set_depth_stencil_surface(None).unwrap();
        for slot in 1..self.effect.render_target_count {
            d.clear_render_target(slot).unwrap();
        }
        bind_pipeline_state(&d).unwrap();
        let desc = output.desc().unwrap();
        bind_target(&d, output, &desc).unwrap();
        d.set_texture(0, input).unwrap();
        d.set_sampler_state(0, D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32)
            .unwrap();
        d.set_sampler_state(0, D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32)
            .unwrap();
        d.set_pixel_shader(&self.transfer).unwrap();
        d.begin_scene().unwrap();
        draw_quad(&d, &desc).unwrap();
        d.end_scene().unwrap();
        crate::render_state::clear_sampler(&d, 0).unwrap();
    }

    fn frame(
        &mut self,
        pixels: &[[f32; 4]],
        raw_depth: &[f32],
        rendered: CameraFrame,
        output: CameraFrame,
        reversed: bool,
        settings: config::TemporalAaConfig,
    ) -> Vec<[f32; 4]> {
        self.epoch += 1;
        self.upload.write_discard(pixels).unwrap();
        self.depth
            .write_discard(
                &raw_depth
                    .iter()
                    .map(|depth| [*depth, 0.0, 0.0, 1.0])
                    .collect::<Vec<_>>(),
            )
            .unwrap();
        let surface = self.world.clone();
        self.transfer(self.upload.texture(), &surface);
        let desc = surface.desc().unwrap();
        let d = self.owner.as_ref();
        let depth = DepthFrame::from_textures(
            DepthProvider::FalloutNewVegas,
            DepthTexture::new(self.depth.texture().as_raw_base_texture()),
            None,
            DepthProjectionFrame {
                camera: rendered,
                reversed_depth: Some(reversed),
                sampled_depth_bits: 24,
                image: DepthImageFrame {
                    color_surface: surface.as_raw() as usize,
                    allocation_extent: [WIDTH, HEIGHT],
                    sampled_extent: [WIDTH, HEIGHT],
                    viewport: [0, 0, WIDTH as u16, HEIGHT as u16],
                },
                ..Default::default()
            },
            Default::default(),
            self.epoch,
        );
        d.begin_scene().unwrap();
        self.effect
            .draw(
                &d,
                &surface,
                &desc,
                depth,
                output,
                TemporalAaConfig::from_config(settings),
            )
            .unwrap();
        d.end_scene().unwrap();
        if desc.MultiSampleType != D3DMULTISAMPLE_NONE {
            let resolved = d
                .create_render_target_texture(WIDTH, HEIGHT, desc.Format)
                .unwrap()
                .surface_level(0)
                .unwrap();
            d.stretch_rect(&surface, None, &resolved, None, D3DTEXF_NONE)
                .unwrap();
            return self.read(&resolved);
        }
        self.read(&surface)
    }

    fn read(&self, surface: &Surface9) -> Vec<[f32; 4]> {
        let d = self.owner.as_ref();
        let staging = d
            .create_system_memory_surface(WIDTH, HEIGHT, D3DFMT_A16B16G16R16F)
            .unwrap();
        d.copy_render_target_data(surface, &staging).unwrap();
        staging.read_rgba16f().unwrap()
    }

    fn keys(&self) -> Vec<[f32; 4]> {
        let d = self.owner.as_ref();
        let output = d
            .create_render_target_texture(WIDTH, HEIGHT, D3DFMT_A16B16G16R16F)
            .unwrap();
        let surface = output.surface_level(0).unwrap();
        self.transfer(
            &self.effect.targets.as_ref().unwrap().depth_key_history[self.effect.history_index]
                .texture,
            &surface,
        );
        self.read(&surface)
    }
}

fn affine_samples(lens: CameraFrame) -> Vec<[f32; 4]> {
    (0..WIDTH * HEIGHT)
        .map(|index| {
            let u = (index % WIDTH) as f32 / WIDTH as f32 + 0.5 / WIDTH as f32;
            let v = (index / WIDTH) as f32 / HEIGHT as f32 + 0.5 / HEIGHT as f32;
            // Color is a fixed affine function of the native view ray. Changing
            // the actual production lens changes sampling, not this radiance.
            let x = lens.frustum_left + u * (lens.frustum_right - lens.frustum_left);
            let y = lens.frustum_top + v * (lens.frustum_bottom - lens.frustum_top);
            [
                0.5 + x * 0.25,
                0.5 + y * 0.25,
                0.25,
                if index % 2 == 0 { 0.25 } else { 0.75 },
            ]
        })
        .collect()
}

/// High-frequency radiance authored in the fixed output-pixel plane.
///
/// A half-pixel-phase checker: every 1x1 pixel box average is `0.5`, while the
/// one-sample-per-pixel raster only ever holds `0.1` or `0.9`, so the box
/// average can only be recovered by accumulating differently jittered samples.
fn far_field_radiance(x: f64, y: f64) -> f64 {
    let checker = ((x + 0.5).floor() + (y + 0.5).floor()) % 2.0;
    0.1 + 0.8 * checker
}

/// Supersampled box-filtered reference for [`far_field_radiance`].
fn far_field_reference() -> Vec<f64> {
    (0..WIDTH * HEIGHT)
        .map(|index| {
            let pixel_x = (index % WIDTH) as f64;
            let pixel_y = (index / WIDTH) as f64;
            let mut sum = 0.0;
            for sub_y in 0..16 {
                for sub_x in 0..16 {
                    sum += far_field_radiance(
                        pixel_x + (sub_x as f64 + 0.5) / 16.0,
                        pixel_y + (sub_y as f64 + 0.5) / 16.0,
                    );
                }
            }
            sum / 256.0
        })
        .collect()
}

#[test]
fn fixed_grid_affine_radiance_is_invariant_over_jitter_and_history_weights() {
    let output = camera();
    let expected = affine_samples(output);
    for mrt in [false, true] {
        for reversed in [false, true] {
            // A symmetric sharpening kernel has zero residual on an affine ramp.
            for (weight, sharpness) in [(0.0, 0.0), (0.9, 0.0), (0.0, 1.0)] {
                let mut h = Harness::new(mrt);
                let settings = config::TemporalAaConfig {
                    history_weight: weight,
                    sharpness,
                    ..Default::default()
                };
                let depths = vec![0.5; (WIDTH * HEIGHT) as usize];
                h.frame(&expected, &depths, output, output, reversed, settings);
                for jitter in [[0.45, -0.35], [-0.4, 0.3], [0.2, 0.4], [-0.35, -0.4]] {
                    let rendered = output.with_pixel_jitter(jitter, WIDTH, HEIGHT).unwrap();
                    let input = affine_samples(rendered);
                    let image = h.frame(&input, &depths, rendered, output, reversed, settings);
                    for y in 2..HEIGHT - 2 {
                        for x in 2..WIDTH - 2 {
                            let index = (y * WIDTH + x) as usize;
                            for channel in 0..3 {
                                assert!(
                                    (image[index][channel] - expected[index][channel]).abs()
                                        <= 0.001,
                                    "fixed-grid mismatch: mrt={mrt} reversed={reversed} weight={weight} sharpness={sharpness} jitter={jitter:?} pixel={x},{y} channel={channel}: {} expected {}",
                                    image[index][channel],
                                    expected[index][channel]
                                );
                            }
                            assert_eq!(image[index][3], input[index][3], "engine alpha changed");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn temporal_world_texture_avoids_input_copy_and_matches_standalone_surface() {
    for mrt in [false, true] {
        let mut direct = Harness::new(mrt);
        let mut copied = Harness::new(mrt);
        let standalone = |h: &Harness| {
            h.owner
                .as_ref()
                .create_render_target_surface(
                    WIDTH,
                    HEIGHT,
                    D3DFMT_A16B16G16R16F,
                    D3DMULTISAMPLE_NONE,
                    0,
                    false,
                )
                .unwrap()
        };
        copied.world = standalone(&copied);
        let texture = direct.world.clone();
        let output = camera();
        let depths = vec![0.5; (WIDTH * HEIGHT) as usize];
        for (i, jitter) in [[0.0, 0.0], [0.4, -0.3], [-0.35, 0.4], [0.2, 0.1]]
            .into_iter()
            .enumerate()
        {
            // Change backing without changing extent or losing history.
            if i == 2 {
                direct.world = standalone(&direct);
            } else if i == 3 {
                direct.world = texture.clone();
            }
            let rendered = output.with_pixel_jitter(jitter, WIDTH, HEIGHT).unwrap();
            let pixels = affine_samples(rendered);
            let draw = |h: &mut Harness| {
                h.frame(
                    &pixels,
                    &depths,
                    rendered,
                    output,
                    false,
                    Default::default(),
                )
            };
            assert_eq!(draw(&mut direct), draw(&mut copied));
            assert_eq!(direct.keys(), copied.keys());
        }
        assert_eq!(copied.effect.input_copies, 4);
        assert_eq!(direct.effect.input_copies, 1);
    }
}

#[test]
fn mrt_and_two_pass_images_match_for_geometry_sky_invalid_and_alpha() {
    let mut ordinary = Harness::new(false);
    let mut mrt = Harness::new(true);
    let output = camera();
    for reversed in [false, true] {
        ordinary.effect.invalidate_history();
        mrt.effect.invalidate_history();
        for jitter in [[0.0, 0.0], [0.4, -0.3], [-0.35, 0.4]] {
            let rendered = output.with_pixel_jitter(jitter, WIDTH, HEIGHT).unwrap();
            let pixels = affine_samples(rendered);
            let depths: Vec<_> = (0..WIDTH * HEIGHT)
                .map(|index| match (index % WIDTH) / 16 {
                    0 => {
                        if reversed {
                            0.0
                        } else {
                            1.0
                        }
                    }
                    1 => 0.5,
                    2 => -1.0,
                    _ => f32::NAN,
                })
                .collect();
            let a = ordinary.frame(
                &pixels,
                &depths,
                rendered,
                output,
                reversed,
                Default::default(),
            );
            let b = mrt.frame(
                &pixels,
                &depths,
                rendered,
                output,
                reversed,
                Default::default(),
            );
            assert_eq!(a, b, "MRT color differs from fallback");
            assert_eq!(ordinary.keys(), mrt.keys(), "MRT keys differ from fallback");
            for (pixel, input) in a.iter().zip(&pixels) {
                assert!(pixel.iter().all(|value| value.is_finite()));
                assert_eq!(pixel[3], input[3]);
            }
        }
    }
}

#[test]
fn shipped_world_settings_reduce_thin_geometry_sampling_error() {
    // An authored one-pixel slanted wire on a constant-depth plane isolates
    // coverage sampling from camera reprojection. Pixel-area coverage is the
    // independent design oracle; neither input nor oracle implements TAA.
    let output = camera();
    let covered = |x: f64, y: f64| (x - 0.33 * y - 26.25).abs() < 0.5;
    let reference: Vec<f64> = (0..WIDTH * HEIGHT)
        .map(|i| {
            let x = (i % WIDTH) as f64;
            let y = (i / WIDTH) as f64;
            let hits = (0..256)
                .filter(|s| {
                    covered(
                        x + (s % 16) as f64 / 16.0 + 0.03125,
                        y + (s / 16) as f64 / 16.0 + 0.03125,
                    )
                })
                .count();
            0.8 - 0.6 * hits as f64 / 256.0
        })
        .collect();
    for mrt in [false, true] {
        for reversed in [false, true] {
            let mut h = Harness::new(mrt);
            let mut raw_error = 0.0;
            let mut resolved_error = 0.0;
            let mut minimum = 1.0f32;
            for iteration in 0..64 {
                let jitter = [[0.45, -0.35], [-0.4, 0.3], [0.2, 0.4], [-0.35, -0.4]][iteration % 4];
                let rendered = output.with_pixel_jitter(jitter, WIDTH, HEIGHT).unwrap();
                let pixels: Vec<_> = (0..WIDTH * HEIGHT)
                    .map(|i| {
                        let u = (i % WIDTH) as f32 / WIDTH as f32 + 0.5 / WIDTH as f32;
                        let v = (i / WIDTH) as f32 / HEIGHT as f32 + 0.5 / HEIGHT as f32;
                        let ray_x = rendered.frustum_left
                            + (rendered.frustum_right - rendered.frustum_left) * u;
                        let ray_y = rendered.frustum_top
                            + (rendered.frustum_bottom - rendered.frustum_top) * v;
                        let x = (ray_x - output.frustum_left)
                            / (output.frustum_right - output.frustum_left)
                            * WIDTH as f32;
                        let y = (output.frustum_top - ray_y)
                            / (output.frustum_top - output.frustum_bottom)
                            * HEIGHT as f32;
                        let value = if covered(f64::from(x), f64::from(y)) {
                            0.2
                        } else {
                            0.8
                        };
                        [value, value, value, 0.5]
                    })
                    .collect();
                let image = h.frame(
                    &pixels,
                    &vec![0.5; pixels.len()],
                    rendered,
                    output,
                    reversed,
                    config::TemporalAaConfig::default(),
                );
                if iteration < 32 {
                    continue;
                }
                for y in 4..HEIGHT - 4 {
                    for x in 4..WIDTH - 4 {
                        let i = (y * WIDTH + x) as usize;
                        raw_error += (f64::from(pixels[i][0]) - reference[i]).abs();
                        resolved_error += (f64::from(image[i][0]) - reference[i]).abs();
                        minimum = minimum.min(image[i][0]);
                        assert!(image[i].iter().all(|v| v.is_finite()));
                        assert_eq!(image[i][3], 0.5);
                    }
                }
            }
            assert!(
                resolved_error < raw_error,
                "TAA increased thin-wire area error: MRT={mrt}, reversed={reversed}, raw={raw_error}, resolved={resolved_error}"
            );
            assert!(minimum < 0.5, "TAA erased the wire instead of resolving it");
        }
    }
}

#[test]
fn opaque_depth_break_keeps_a_still_silhouette_stable_through_projection_jitter() {
    check_still_silhouette(false);
}

#[test]
fn sky_silhouette_stays_stable_through_projection_jitter() {
    check_still_silhouette(true);
}

fn check_still_silhouette(sky: bool) {
    for slope in [0.0, -0.5, 0.5] {
        for mrt in [false, true] {
            for reversed in [false, true] {
                check_opaque_silhouette(slope, 0.0, mrt, reversed, sky);
            }
        }
    }
}

#[test]
fn opaque_silhouette_tracks_slow_camera_strafe() {
    for pixels_per_frame in [-0.125, 0.125] {
        for mrt in [false, true] {
            for reversed in [false, true] {
                check_opaque_silhouette(0.0, pixels_per_frame, mrt, reversed, false);
            }
        }
    }
}

fn check_opaque_silhouette(
    slope: f32,
    pixels_per_frame: f32,
    mrt: bool,
    reversed: bool,
    sky: bool,
) {
    let mut output = camera();
    let edge = 31.5;
    let foreground_z = 12.0;
    let depths = [foreground_z, if sky { output.far_z } else { 240.0 }]
        .map(|z| output.far_z * (z - output.near_z) / (z * (output.far_z - output.near_z)));
    let color = [0.125, 0.875];
    let contrast = f64::from(color[1] - color[0]);
    let mut h = Harness::new(mrt);
    let mut minimum_error = f64::INFINITY;
    let mut maximum_error = f64::NEG_INFINITY;
    let mut mean_error = 0.0;
    let mut raw_minimum_error = f64::INFINITY;
    let mut raw_maximum_error = f64::NEG_INFINITY;
    for phase in 1..=128 {
        let edge_displacement = pixels_per_frame * phase as f32;
        let expected_edge = edge + edge_displacement;
        output.world_transform.translation[2] =
            -edge_displacement * foreground_z * (output.frustum_right - output.frustum_left)
                / WIDTH as f32;
        let rendered = output
            .with_pixel_jitter(temporal_jitter_pixels(phase, 1.0), WIDTH, HEIGHT)
            .unwrap();
        let (pixels, depth): (Vec<_>, Vec<_>) = (0..WIDTH * HEIGHT)
            .map(|i| {
                let u = (i % WIDTH) as f32 / WIDTH as f32 + 0.5 / WIDTH as f32;
                let ray =
                    rendered.frustum_left + (rendered.frustum_right - rendered.frustum_left) * u;
                let x = (ray - output.frustum_left) / (output.frustum_right - output.frustum_left)
                    * WIDTH as f32;
                let v = (i / WIDTH) as f32 / HEIGHT as f32 + 0.5 / HEIGHT as f32;
                let ray_y =
                    rendered.frustum_top + (rendered.frustum_bottom - rendered.frustum_top) * v;
                let y = (output.frustum_top - ray_y) / (output.frustum_top - output.frustum_bottom)
                    * HEIGHT as f32;
                let material = usize::from(x >= expected_edge + slope * (y - 16.5));
                let value = color[material];
                let depth = if reversed {
                    1.0 - depths[material]
                } else {
                    depths[material]
                };
                let d24 = ((f64::from(depth) * 16_777_215.0).round() / 16_777_215.0) as f32;
                ([value, value, value, 0.5], d24)
            })
            .unzip();
        let image = h.frame(
            &pixels,
            &depth,
            rendered,
            output,
            reversed,
            Default::default(),
        );
        if phase <= 64 {
            continue;
        }
        // Integrate foreground coverage across a row. The projection
        // fixes its true width independently of the reconstruction.
        let row_start = (WIDTH * HEIGHT / 2) as usize;
        let row_end = row_start + WIDTH as usize;
        let row = &image[row_start..row_end];
        let coverage_error = |row: &[[f32; 4]]| {
            row.iter()
                .map(|pixel| (f64::from(color[1]) - f64::from(pixel[0])) / contrast)
                .sum::<f64>()
                - f64::from(expected_edge)
        };
        let error = coverage_error(row);
        let raw_error = coverage_error(&pixels[row_start..row_end]);
        minimum_error = minimum_error.min(error);
        maximum_error = maximum_error.max(error);
        mean_error += error / 64.0;
        raw_minimum_error = raw_minimum_error.min(raw_error);
        raw_maximum_error = raw_maximum_error.max(raw_error);
        assert!(row.iter().all(|pixel| pixel[3] == 0.5));
        // Pixels outside the transition keep their full contrast.
        assert!((row[expected_edge.floor() as usize - 2][0] - color[0]).abs() <= 1.0 / 1024.0);
        assert!((row[expected_edge.ceil() as usize + 1][0] - color[1]).abs() <= 1.0 / 1024.0);
    }
    let (max_wobble, max_mean_error) = if pixels_per_frame == 0.0 {
        (0.2, 0.05)
    } else {
        // During a strafe, halve the variation of the raw raster and keep
        // the mean edge position within a fifth of a pixel of coverage.
        ((raw_maximum_error - raw_minimum_error) * 0.5, 0.2)
    };
    assert!(
        maximum_error - minimum_error <= max_wobble && mean_error.abs() <= max_mean_error,
        "opaque silhouette lost coverage or wobbled across jitter phases: sky={sky}, slope={slope}, speed={pixels_per_frame}, MRT={mrt}, reversed={reversed}, min={minimum_error}, max={maximum_error}, mean={mean_error}, wobble limit={max_wobble}"
    );
}

/// A still camera on a constant-depth far plane carrying above-Nyquist radiance
/// must converge to the box-filtered image. The shipped jitter sequence is the
/// only new information each frame, so per-frame aliased samples must be
/// accumulated rather than shown; this is the owner-reported far-field crawl.
#[test]
fn far_field_detail_stays_temporally_stable_under_the_shipped_jitter() {
    let output = camera();
    let reference = far_field_reference();
    for mrt in [false, true] {
        for reversed in [false, true] {
            let mut h = Harness::new(mrt);
            let raw_depth = if reversed {
                99.0 / 199.0
            } else {
                100.0 / 199.0
            };
            let depths = vec![raw_depth; (WIDTH * HEIGHT) as usize];
            let settings = config::TemporalAaConfig {
                sharpness: 0.0,
                ..Default::default()
            };
            let mut previous: Option<Vec<[f32; 4]>> = None;
            let mut raw_previous: Option<Vec<[f32; 4]>> = None;
            let mut instability = 0.0_f64;
            let mut raw_instability = 0.0_f64;
            let mut instability_samples = 0_usize;
            let mut last = Vec::new();
            for iteration in 0..64_u64 {
                let jitter = temporal_jitter_pixels(iteration + 1, 1.0);
                let rendered = output.with_pixel_jitter(jitter, WIDTH, HEIGHT).unwrap();
                let pixels: Vec<_> = (0..WIDTH * HEIGHT)
                    .map(|index| {
                        let u = (index % WIDTH) as f32 / WIDTH as f32 + 0.5 / WIDTH as f32;
                        let v = (index / WIDTH) as f32 / HEIGHT as f32 + 0.5 / HEIGHT as f32;
                        let ray_x = rendered.frustum_left
                            + (rendered.frustum_right - rendered.frustum_left) * u;
                        let ray_y = rendered.frustum_top
                            + (rendered.frustum_bottom - rendered.frustum_top) * v;
                        let x = (ray_x - output.frustum_left)
                            / (output.frustum_right - output.frustum_left)
                            * WIDTH as f32;
                        let y = (output.frustum_top - ray_y)
                            / (output.frustum_top - output.frustum_bottom)
                            * HEIGHT as f32;
                        let value = far_field_radiance(f64::from(x), f64::from(y)) as f32;
                        [value, value, value, 0.5]
                    })
                    .collect();
                let image = h.frame(&pixels, &depths, rendered, output, reversed, settings);
                if iteration >= 32 {
                    if let Some(previous) = previous.as_ref() {
                        for (current, prior) in image.iter().zip(previous) {
                            instability += (f64::from(current[0]) - f64::from(prior[0])).abs();
                        }
                    }
                    if let Some(raw_previous) = raw_previous.as_ref() {
                        for (current, prior) in pixels.iter().zip(raw_previous) {
                            raw_instability += (f64::from(current[0]) - f64::from(prior[0])).abs();
                        }
                        instability_samples += image.len();
                    }
                }
                previous = Some(image.clone());
                raw_previous = Some(pixels);
                last = image;
                assert!(
                    last.iter()
                        .all(|pixel| pixel.iter().all(|value| value.is_finite()))
                );
            }
            let samples = instability_samples.max(1) as f64;
            let instability = instability / samples;
            let raw_instability = raw_instability / samples;
            let mut error = 0.0_f64;
            let mut error_samples = 0_usize;
            for y in 4..HEIGHT - 4 {
                for x in 4..WIDTH - 4 {
                    let index = (y * WIDTH + x) as usize;
                    error += (f64::from(last[index][0]) - reference[index]).abs();
                    error_samples += 1;
                }
            }
            let error = error / error_samples as f64;
            assert!(
                instability < raw_instability * 0.05,
                "far-field detail crawls: MRT={mrt} reversed={reversed} instability={instability} raw={raw_instability}"
            );
            assert!(
                error < 0.02,
                "far-field detail did not converge: MRT={mrt} reversed={reversed} error={error}"
            );
        }
    }
}

#[test]
fn sharpening_never_creates_a_peak_outside_current_radiance_bounds() {
    for mrt in [false, true] {
        let mut h = Harness::new(mrt);
        let output = camera();
        let mut pixels = vec![[0.0, 0.0, 0.0, 0.5]; (WIDTH * HEIGHT) as usize];
        let index = (HEIGHT / 2 * WIDTH + WIDTH / 2) as usize;
        pixels[index] = [1.0, 0.5, 0.25, 0.5];
        let depth = vec![0.5; pixels.len()];
        let settings = config::TemporalAaConfig {
            history_weight: 0.0,
            sharpness: 1.0,
            clamp_strength: 2.0,
            ..Default::default()
        };
        h.frame(&pixels, &depth, output, output, false, settings);
        let image = h.frame(&pixels, &depth, output, output, false, settings);
        for channel in 0..3 {
            assert!(
                image[index][channel] <= pixels[index][channel],
                "sharpening invented radiance: {} > {}",
                image[index][channel],
                pixels[index][channel]
            );
        }
        assert_eq!(image[index][3], 0.5);
    }
}

#[test]
fn failed_copy_invalidates_the_recursive_history() {
    let mut h = Harness::new(false);
    let output = camera();
    let pixels = affine_samples(output);
    h.frame(
        &pixels,
        &vec![0.5; pixels.len()],
        output,
        output,
        false,
        Default::default(),
    );
    let other = Harness::new(false);
    let foreign = other.world.clone();
    let desc = foreign.desc().unwrap();
    let depth = DepthFrame::from_textures(
        DepthProvider::FalloutNewVegas,
        DepthTexture::new(h.depth.texture().as_raw_base_texture()),
        None,
        DepthProjectionFrame {
            camera: output,
            reversed_depth: Some(false),
            ..Default::default()
        },
        Default::default(),
        h.epoch + 1,
    );
    // A real cross-device surface is invalid for sampling and copy-back.
    // No mocked HRESULT or production failure injection is used.
    assert!(
        h.effect
            .draw(
                &h.owner.as_ref(),
                &foreign,
                &desc,
                depth,
                output,
                TemporalAaConfig::from_config(Default::default())
            )
            .is_err()
    );
    assert!(
        !h.effect.history_valid,
        "failed GPU transaction left history admissible"
    );
}

#[test]
fn camera_motion_tracks_world_radiance_and_sky_ignores_translation() {
    for mrt in [false, true] {
        for reversed in [false, true] {
            for sky in [false, true] {
                let mut h = Harness::new(mrt);
                let previous = camera();
                let settings = config::TemporalAaConfig {
                    history_weight: 0.98,
                    sharpness: 0.0,
                    clamp_strength: 2.0,
                    ..Default::default()
                };
                // Plane at z=10: standard D3D perspective depth is 100/199.
                let raw = if sky {
                    if reversed { 0.0 } else { 1.0 }
                } else if reversed {
                    99.0 / 199.0
                } else {
                    100.0 / 199.0
                };
                let depth = vec![raw; (WIDTH * HEIGHT) as usize];
                h.frame(
                    &affine_samples(previous),
                    &depth,
                    previous,
                    previous,
                    reversed,
                    settings,
                );
                let mut current = previous;
                // Native camera basis columns are forward/up/right; identity's
                // world Z is the screen-horizontal direction, not world X.
                current.world_transform.translation = [0.0, 0.0, 0.625];
                let mut expected = affine_samples(current);
                if !sky {
                    for pixel in &mut expected {
                        pixel[0] += 0.625 / 10.0 * 0.25;
                    }
                }
                let image = h.frame(&expected, &depth, current, current, reversed, settings);
                for y in 2..HEIGHT - 2 {
                    for x in 3..WIDTH - 3 {
                        let index = (y * WIDTH + x) as usize;
                        assert!(
                            (image[index][0] - expected[index][0]).abs() < 0.001,
                            "camera displacement incorrect: sky={sky} reversed={reversed} actual={} expected={}",
                            image[index][0],
                            expected[index][0]
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn history_filter_cannot_mix_sky_into_foreground_radiance() {
    for mrt in [false, true] {
        for reversed in [false, true] {
            let mut h = Harness::new(mrt);
            let previous = camera();
            let geometry = if reversed {
                99.0 / 199.0
            } else {
                100.0 / 199.0
            };
            let sky = if reversed { 0.0 } else { 1.0 };
            let settings = config::TemporalAaConfig {
                history_weight: 0.98,
                sharpness: 0.0,
                ..Default::default()
            };
            let old_color: Vec<_> = (0..WIDTH * HEIGHT)
                .map(|i| {
                    if i % WIDTH < WIDTH / 2 {
                        [0.5, 0.5, 0.5, 0.5]
                    } else {
                        [1.0, 1.0, 1.0, 0.5]
                    }
                })
                .collect();
            let old_depth: Vec<_> = (0..WIDTH * HEIGHT)
                .map(|i| if i % WIDTH < WIDTH / 2 { geometry } else { sky })
                .collect();
            h.frame(
                &old_color, &old_depth, previous, previous, reversed, settings,
            );
            let mut current = previous;
            current.world_transform.translation[2] = 0.078125;
            let pixels: Vec<_> = (0..WIDTH * HEIGHT)
                .map(|i| {
                    if i % WIDTH == WIDTH / 2 - 2 {
                        [1.0, 1.0, 1.0, 0.5]
                    } else {
                        [0.5, 0.5, 0.5, 0.5]
                    }
                })
                .collect();
            let image = h.frame(
                &pixels,
                &vec![geometry; pixels.len()],
                current,
                current,
                reversed,
                settings,
            );
            for y in 2..HEIGHT - 2 {
                let i = (y * WIDTH + WIDTH / 2 - 1) as usize;
                assert!(
                    (image[i][0] - 0.5).abs() < 0.001,
                    "bilinear sky leaked into geometry: {}",
                    image[i][0]
                );
            }
        }
    }
}

#[test]
fn newly_exposed_wall_rejects_opaque_foreground_history() {
    let previous = camera();
    let wall_z = 240.0;
    let settings = config::TemporalAaConfig {
        sharpness: 0.0,
        ..Default::default()
    };
    for mrt in [false, true] {
        for reversed in [false, true] {
            let depths = [12.0, wall_z].map(|z| {
                let d = previous.far_z * (z - previous.near_z)
                    / (z * (previous.far_z - previous.near_z));
                let d = if reversed { 1.0 - d } else { d };
                ((f64::from(d) * 16_777_215.0).round() / 16_777_215.0) as f32
            });
            // A bright opaque edge retreats one column. The adjacent bright
            // pixel keeps the variance clip from hiding a wrong history read.
            let frame = |edge| {
                (0..WIDTH * HEIGHT)
                    .map(|i| {
                        let layer = usize::from(i % WIDTH >= edge);
                        let value = [0.875, 0.125][layer];
                        ([value, value, value, 0.5], depths[layer])
                    })
                    .unzip::<_, _, Vec<_>, Vec<_>>()
            };
            let x = WIDTH / 2 - 1;
            let (old, old_depth) = frame(x + 1);
            let (new, new_depth) = frame(x);
            let mut h = Harness::new(mrt);
            // Vary the previous wall's share of the bilinear color, including
            // an exact pixel center where its matching key has zero weight.
            for share in [0.0, 0.125, 0.75] {
                h.effect.invalidate_history();
                h.frame(&old, &old_depth, previous, previous, reversed, settings);
                let mut current = previous;
                current.world_transform.translation[2] =
                    share * wall_z * (previous.frustum_right - previous.frustum_left)
                        / WIDTH as f32;
                let image = h.frame(&new, &new_depth, current, current, reversed, settings);
                for y in 1..HEIGHT - 1 {
                    let i = (y * WIDTH + x) as usize;
                    assert!(
                        (image[i][0] - new[i][0]).abs() <= 1.0 / 1024.0,
                        "foreground trail: wall share={share} MRT={mrt} reversed={reversed} pixel={:?}",
                        image[i]
                    );
                }
            }
        }
    }
}

#[test]
fn rotated_camera_keeps_world_affine_radiance_aligned() {
    for mrt in [false, true] {
        for reversed in [false, true] {
            let mut h = Harness::new(mrt);
            let previous = camera();
            let depth = vec![
                if reversed {
                    99.0 / 199.0
                } else {
                    100.0 / 199.0
                };
                (WIDTH * HEIGHT) as usize
            ];
            let settings = config::TemporalAaConfig {
                history_weight: 0.98,
                sharpness: 0.0,
                ..Default::default()
            };
            h.frame(
                &affine_samples(previous),
                &depth,
                previous,
                previous,
                reversed,
                settings,
            );
            let mut current = previous;
            let (s, c) = 0.1_f32.sin_cos();
            current.world_transform.rotation = [[1.0, 0.0, 0.0], [0.0, c, -s], [0.0, s, c]];
            // Radiance is affine in world right/up, evaluated at each current ray.
            let expected: Vec<_> = affine_samples(current)
                .into_iter()
                .map(|mut p| {
                    let x = (p[0] - 0.5) * 4.0;
                    let y = (p[1] - 0.5) * 4.0;
                    p[0] = 0.5 + 0.25 * (c * x + s * y);
                    p[1] = 0.5 + 0.25 * (c * y - s * x);
                    p
                })
                .collect();
            let image = h.frame(&expected, &depth, current, current, reversed, settings);
            for y in 5..HEIGHT - 5 {
                for x in 5..WIDTH - 5 {
                    let i = (y * WIDTH + x) as usize;
                    for channel in 0..3 {
                        assert!(
                            (image[i][channel] - expected[i][channel]).abs() < 0.001,
                            "rotated world radiance moved: {} expected {}",
                            image[i][channel],
                            expected[i][channel]
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn appearing_and_disappearing_sky_radiance_does_not_leave_history_trails() {
    for mrt in [false, true] {
        for reversed in [false, true] {
            let mut h = Harness::new(mrt);
            let camera = camera();
            let depth = vec![if reversed { 0.0 } else { 1.0 }; (WIDTH * HEIGHT) as usize];
            for radiance in [0.0, 1.0, 0.0, 0.02, 0.02] {
                let pixels = vec![[radiance, radiance, radiance, 0.5]; depth.len()];
                let image = h.frame(
                    &pixels,
                    &depth,
                    camera,
                    camera,
                    reversed,
                    Default::default(),
                );
                for pixel in image {
                    assert!(
                        (pixel[0] - radiance).abs() < 0.0001,
                        "stale sky radiance persisted"
                    );
                }
            }
        }
    }
}

#[test]
fn unavailable_or_degenerate_projection_skips_without_overwriting_world_color() {
    let mut h = Harness::new(false);
    let camera = camera();
    let pixels = affine_samples(camera);
    let original = h.frame(
        &pixels,
        &vec![0.5; pixels.len()],
        camera,
        camera,
        false,
        Default::default(),
    );
    let surface = h.world.clone();
    let desc = surface.desc().unwrap();
    let mut invalid = camera;
    invalid.frustum_right = invalid.frustum_left;
    let depth = DepthFrame::from_textures(
        DepthProvider::FalloutNewVegas,
        DepthTexture::new(h.depth.texture().as_raw_base_texture()),
        None,
        DepthProjectionFrame {
            camera,
            reversed_depth: Some(false),
            ..Default::default()
        },
        Default::default(),
        h.epoch + 1,
    );
    let d = h.owner.as_ref();
    d.begin_scene().unwrap();
    let resolved = h
        .effect
        .draw(
            &d,
            &surface,
            &desc,
            depth,
            invalid,
            TemporalAaConfig::from_config(Default::default()),
        )
        .unwrap();
    d.end_scene().unwrap();
    assert!(!resolved, "degenerate output lens was admitted");
    assert!(!h.effect.history_valid);
    assert_eq!(h.read(&surface), original);
    assert!(
        !h.effect
            .draw(
                &d,
                &surface,
                &desc,
                DepthFrame::default(),
                camera,
                TemporalAaConfig::from_config(Default::default())
            )
            .unwrap()
    );
}

#[test]
fn invalid_numeric_settings_do_not_poison_recursive_color_history() {
    for mrt in [false, true] {
        let mut h = Harness::new(mrt);
        let output = camera();
        let pixels = affine_samples(output);
        let depth = vec![0.5; pixels.len()];
        h.frame(&pixels, &depth, output, output, false, Default::default());
        let invalid = config::TemporalAaConfig {
            history_weight: f32::NAN,
            clamp_strength: f32::INFINITY,
            sharpness: f32::NAN,
            jitter_scale: f32::NAN,
            ..Default::default()
        };
        let image = h.frame(&pixels, &depth, output, output, false, invalid);
        assert!(
            image.iter().flatten().all(|value| value.is_finite()),
            "invalid config reached history"
        );
        for (actual, expected) in image
            .iter()
            .zip(&pixels)
            .skip(2 * WIDTH as usize)
            .take((HEIGHT - 4) as usize * WIDTH as usize)
        {
            assert!(
                (actual[0] - expected[0]).abs() < 0.001,
                "invalid settings corrupted finite radiance: {} expected {}",
                actual[0],
                expected[0]
            );
        }
        assert!(
            TemporalAaConfig::from_config(invalid)
                .jitter_scale()
                .is_finite(),
            "invalid setting poisons native projection admission"
        );
        let image = h.frame(&pixels, &depth, output, output, false, Default::default());
        assert!(
            image.iter().flatten().all(|value| value.is_finite()),
            "bad config persisted into history"
        );
    }
}

/// High-frequency radiance in the fixed output plane, authored near Nyquist so
/// it can only be resolved by accumulating differently jittered samples.
fn resolution_target(x: f32, y: f32) -> f64 {
    0.1 + 0.8 * ((((x * 16.0 + 0.5).floor() + (y * 16.0 + 0.5).floor()) % 2.0) as f64)
}

/// Mean frame-to-frame change of the resolved interior over a slow camera roll.
///
/// A resolving pixel keeps accumulating history and changes only with the true
/// sub-pixel camera motion; a pixel whose history is rejected falls back to its
/// per-frame aliased sample and changes with the jitter phase, which is the
/// visible jitter this measures.
fn resolved_instability(depth: &[f32], roll_per_frame: f32) -> f64 {
    let output = camera();
    let mut harness = Harness::new(false);
    let mut instability = 0.0;
    let mut samples = 0.0;
    let mut previous: Option<Vec<[f32; 4]>> = None;
    for iteration in 0..96u64 {
        let (s, c) = (roll_per_frame * iteration as f32).sin_cos();
        let mut current = output;
        current.world_transform.rotation = [[1.0, 0.0, 0.0], [0.0, c, -s], [0.0, s, c]];
        let rendered = current
            .with_pixel_jitter(temporal_jitter_pixels(iteration + 1, 1.0), WIDTH, HEIGHT)
            .expect("valid jitter");
        let pixels: Vec<[f32; 4]> = (0..WIDTH * HEIGHT)
            .map(|index| {
                let u = (index % WIDTH) as f32 / WIDTH as f32 + 0.5 / WIDTH as f32;
                let v = (index / WIDTH) as f32 / HEIGHT as f32 + 0.5 / HEIGHT as f32;
                let x =
                    rendered.frustum_left + (rendered.frustum_right - rendered.frustum_left) * u;
                let y = rendered.frustum_top + (rendered.frustum_bottom - rendered.frustum_top) * v;
                let value = resolution_target(c * x + s * y, c * y - s * x) as f32;
                [value, value, value, 0.5]
            })
            .collect();
        let image = harness.frame(
            &pixels,
            depth,
            rendered,
            current,
            false,
            config::TemporalAaConfig {
                sharpness: 0.0,
                ..Default::default()
            },
        );
        if iteration >= 64 {
            if let Some(previous) = previous.as_ref() {
                for y in 4..HEIGHT - 4 {
                    for x in 4..WIDTH - 4 {
                        let index = (y * WIDTH + x) as usize;
                        instability +=
                            (f64::from(image[index][0]) - f64::from(previous[index][0])).abs();
                        samples += 1.0;
                    }
                }
            }
        }
        previous = Some(image);
    }
    instability / samples
}

/// A sloped surface under a slowly rotating camera must keep accumulating
/// history. The pre-change resolver compared the single reprojected depth key
/// against every contributing bilinear history-key texel, so any slope steeper
/// than the flat-surface tolerance rejected history outright and kept showing
/// the aliased per-frame sample, i.e. visible jitter at mid and short range.
/// The flat surface is the in-run control: a sloped result may not materially
/// exceed it. Measured flat `0.0044`; slopes `1..8` were `0.029`-`0.033` before
/// this change and `0.005` after.
#[test]
fn sloped_surface_history_survives_camera_motion() {
    let near = camera().near_z;
    let far = camera().far_z;
    let plane = |slope: f32| -> Vec<f32> {
        // Standard D3D depth for a plane whose view depth grows with screen x,
        // kept inside the near plane so this isolates depth agreement from the
        // invalid-depth early-out.
        (0..WIDTH * HEIGHT)
            .map(|index| {
                let x = (index % WIDTH) as f32;
                let z = 6.0 + slope * x;
                far * (z - near) / (z * (far - near))
            })
            .collect()
    };
    let flat = resolved_instability(&plane(0.0), 0.0005);
    assert!(flat < 0.01, "flat history control is unstable: {flat}");
    for slope in [1.0_f32, 2.0, 4.0, 8.0] {
        let sloped = resolved_instability(&plane(slope), 0.0005);
        assert!(
            sloped < flat * 3.0 + 0.002,
            "sloped surface rejected history and jittered: slope={slope} sloped={sloped} flat={flat}"
        );
    }
}

// TEMPORARY PROBE (removed before handoff).
#[derive(Clone, Copy)]
enum ProbeLayer {
    Foreground,
    Background,
    Sky,
}

// Layer coordinates in output pixels: fg x, bg x, y.
fn probe_scene(xf: f64, xb: f64, y: f64, sky_value: f64) -> (f64, ProbeLayer) {
    let xf = xf.rem_euclid(64.0);
    if xf < 22.0 + 0.35 * (y - 16.0) || (xf - 40.0 - 0.12 * (y - 16.0)).abs() < 0.35 {
        return (0.12, ProbeLayer::Foreground);
    }
    if y < 7.0 {
        return (sky_value, ProbeLayer::Sky);
    }
    let line = (xb / 5.3).rem_euclid(1.0) < 0.12 || (y / 3.7).rem_euclid(1.0) < 0.15;
    (if line { 0.25 } else { 0.75 }, ProbeLayer::Background)
}

fn probe_run(
    speed: f64,
    yaw: bool,
    sky_value: f64,
    settings: config::TemporalAaConfig,
) -> [f64; 14] {
    let mut h = Harness::new(true);
    let base = camera();
    let fz = 12.0f32;
    let fw = base.frustum_right - base.frustum_left;
    let fh = base.frustum_top - base.frustum_bottom;
    let to_d = |z: f32| base.far_z * (z - base.near_z) / (z * (base.far_z - base.near_z));
    let quant = |d: f32| ((f64::from(d) * 16_777_215.0).round() / 16_777_215.0) as f32;
    let tm = |v: f64| v / (1.0 + v);
    let mut prev_err: Option<Vec<f64>> = None;
    let mut pprev_err: Option<Vec<f64>> = None;
    let mut pprev_raw: Option<Vec<f64>> = None;
    let mut prev_raw: Option<Vec<f64>> = None;
    let mut prev_tm: Option<Vec<f64>> = None;
    let (mut tev, mut mae, mut rtev, mut rmae, mut ttev, mut tmae) = (0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    let mut n = 0.0;
    let mut cats = [0.0f64; 4];
    let mut rcats = [0.0f64; 4];
    let mut catn = [0.0f64; 4];
    for t in 1..=176u64 {
        let mut output = base;
        let disp = speed * t as f64;
        let theta = if yaw {
            (disp * f64::from(fw) / f64::from(WIDTH)) as f32
        } else {
            0.0
        };
        let (st, ct) = theta.sin_cos();
        if yaw {
            output.world_transform.rotation = [[ct, 0.0, -st], [0.0, 1.0, 0.0], [st, 0.0, ct]];
        } else {
            output.world_transform.translation[2] = -(disp as f32) * fz * fw / WIDTH as f32;
        }
        // view ray (vx, vy) at depth 1 -> layer coordinates in output pixels.
        let coords = |vx: f64, vy: f64| -> (f64, f64, f64) {
            if yaw {
                let (st, ct) = (f64::from(st), f64::from(ct));
                let w0 = ct - st * vx;
                let w2 = st + ct * vx;
                let tx = w2 / w0;
                let ty = vy / w0;
                let x = (tx - f64::from(base.frustum_left)) / f64::from(fw) * f64::from(WIDTH);
                let y = (f64::from(base.frustum_top) - ty) / f64::from(fh) * f64::from(HEIGHT);
                (x, x, y)
            } else {
                let x = (vx - f64::from(base.frustum_left)) / f64::from(fw) * f64::from(WIDTH);
                let y = (f64::from(base.frustum_top) - vy) / f64::from(fh) * f64::from(HEIGHT);
                (x - disp, x - disp * 12.0 / 240.0, y)
            }
        };
        let rendered = output
            .with_pixel_jitter(temporal_jitter_pixels(t, 1.0), WIDTH, HEIGHT)
            .unwrap();
        let (pixels, depth): (Vec<_>, Vec<_>) = (0..WIDTH * HEIGHT)
            .map(|i| {
                let u = ((i % WIDTH) as f64 + 0.5) / f64::from(WIDTH);
                let v = ((i / WIDTH) as f64 + 0.5) / f64::from(HEIGHT);
                let rx = f64::from(rendered.frustum_left)
                    + f64::from(rendered.frustum_right - rendered.frustum_left) * u;
                let ry = f64::from(rendered.frustum_top)
                    + f64::from(rendered.frustum_bottom - rendered.frustum_top) * v;
                let (xf, xb, y) = coords(rx, ry);
                let (value, layer) = probe_scene(xf, xb, y, sky_value);
                let d = match layer {
                    ProbeLayer::Foreground => quant(to_d(12.0)),
                    ProbeLayer::Background => quant(to_d(240.0)),
                    ProbeLayer::Sky => 1.0,
                };
                let value = value as f32;
                ([value, value, value, 0.5], d)
            })
            .unzip();
        let image = h.frame(&pixels, &depth, rendered, output, false, settings);
        let mut err = Vec::new();
        let mut raw = Vec::new();
        let mut terr = Vec::new();
        let mut cat = Vec::new();
        for y in 3..HEIGHT - 3 {
            for x in 3..WIDTH - 3 {
                let i = (y * WIDTH + x) as usize;
                let mut r = 0.0;
                let mut rt = 0.0;
                let mut layers = [false; 3];
                for s in 0..64 {
                    let px = f64::from(x) + (s % 8) as f64 / 8.0 + 0.0625;
                    let py = f64::from(y) + (s / 8) as f64 / 8.0 + 0.0625;
                    let vx = f64::from(base.frustum_left) + px / f64::from(WIDTH) * f64::from(fw);
                    let vy = f64::from(base.frustum_top) - py / f64::from(HEIGHT) * f64::from(fh);
                    let (xf, xb, yy) = coords(vx, vy);
                    let (v, l) = probe_scene(xf, xb, yy, sky_value);
                    layers[l as usize] = true;
                    r += v / 64.0;
                    rt += tm(v) / 64.0;
                }
                err.push(f64::from(image[i][0]) - r);
                raw.push(f64::from(pixels[i][0]) - r);
                terr.push(tm(f64::from(image[i][0])) - rt);
                let count = layers.iter().filter(|v| **v).count();
                cat.push(if count > 1 && layers[2] {
                    3
                } else if count > 1 {
                    0
                } else if layers[1] {
                    1
                } else {
                    2
                });
            }
        }
        if std::env::var("PROBE_TRACE").is_ok()
            && yaw
            && speed == 1.3
            && sky_value == 1.0
            && (100..=130).contains(&t)
        {
            for (px, py) in [(50u32, 20u32), (30, 12)] {
                let k = ((py - 3) * (WIDTH - 6) + (px - 3)) as usize;
                let i = (py * WIDTH + px) as usize;
                println!(
                    "TRACE ({px},{py}) t={t} out={:.3} ref={:.3} raw={:.3} cat={}",
                    image[i][0],
                    f64::from(image[i][0]) - err[k],
                    pixels[i][0],
                    cat[k]
                );
            }
        }
        if t > 48 {
            let p = prev_err.as_ref().unwrap();
            let pr = prev_raw.as_ref().unwrap();
            let pt = prev_tm.as_ref().unwrap();
            for k in 0..err.len() {
                if let (Some(pp), Some(ppr)) = (pprev_err.as_ref(), pprev_raw.as_ref()) {
                    cats[cat[k]] += (err[k] - 2.0 * p[k] + pp[k]).abs();
                    rcats[cat[k]] += (raw[k] - 2.0 * pr[k] + ppr[k]).abs();
                }
                catn[cat[k]] += 1.0;
                tev += (err[k] - p[k]).abs();
                rtev += (raw[k] - pr[k]).abs();
                ttev += (terr[k] - pt[k]).abs();
                mae += err[k].abs();
                rmae += raw[k].abs();
                tmae += terr[k].abs();
                n += 1.0;
            }
        }
        pprev_err = prev_err.take();
        pprev_raw = prev_raw.take();
        prev_err = Some(err);
        prev_raw = Some(raw);
        prev_tm = Some(terr);
    }
    [
        tev / n,
        mae / n,
        ttev / n,
        tmae / n,
        rtev / n,
        rmae / n,
        cats[0] / catn[0].max(1.0),
        cats[1] / catn[1].max(1.0),
        cats[2] / catn[2].max(1.0),
        cats[3] / catn[3].max(1.0),
        rcats[0] / catn[0].max(1.0),
        rcats[1] / catn[1].max(1.0),
        rcats[2] / catn[2].max(1.0),
        rcats[3] / catn[3].max(1.0),
    ]
}

#[test]
#[ignore]
fn taa_probe_metrics() {
    let variant = std::env::var("PROBE_VARIANT").unwrap_or_default();
    let settings = config::TemporalAaConfig::default();
    let mut total = [0.0f64; 3];
    for sky in [1.0, 4.0] {
        for (yaw, speed) in [
            (false, 0.0),
            (false, 0.125),
            (false, 0.4),
            (false, 1.3),
            (false, 3.7),
            (true, 0.125),
            (true, 0.4),
            (true, 1.3),
            (true, 3.7),
        ] {
            let m = probe_run(speed, yaw, sky, settings);
            total[0] += m[6] + m[7] + m[9];
            total[1] += m[1];
            total[2] += m[3];
            println!(
                "PROBE {variant} sky={sky} {} {speed}: mae={:.4} tm_mae={:.4} raw_mae={:.4} | J geo={:.4}/{:.4} tex={:.4}/{:.4} flat={:.4}/{:.4} sky={:.4}/{:.4}",
                if yaw { "yaw" } else { "strafe" },
                m[1],
                m[3],
                m[5],
                m[6],
                m[10],
                m[7],
                m[11],
                m[8],
                m[12],
                m[9],
                m[13]
            );
        }
    }
    println!(
        "PROBE {variant} TOTAL jitter={:.4} mae={:.4} tm_mae={:.4}",
        total[0], total[1], total[2]
    );
}

#[test]
fn msaa4_temporal_color_and_alpha_survive_native_resolve() {
    for mrt in [false, true] {
        let mut direct = Harness::new(mrt);
        let mut multisampled = Harness::new(mrt);
        multisampled.world = multisampled
            .owner
            .as_ref()
            .create_render_target_surface(
                WIDTH,
                HEIGHT,
                D3DFMT_A16B16G16R16F,
                libpsycho::os::windows::directx9::D3DMULTISAMPLE_4_SAMPLES,
                0,
                false,
            )
            .unwrap();
        let output = camera();
        let depths = vec![0.5; (WIDTH * HEIGHT) as usize];
        for jitter in [[0.0, 0.0], [0.4, -0.3], [-0.35, 0.4]] {
            let rendered = output.with_pixel_jitter(jitter, WIDTH, HEIGHT).unwrap();
            let pixels = affine_samples(rendered);
            let draw = |h: &mut Harness| {
                h.frame(
                    &pixels,
                    &depths,
                    rendered,
                    output,
                    false,
                    Default::default(),
                )
            };
            let expected = draw(&mut direct);
            let actual = draw(&mut multisampled);
            for (a, b) in actual.iter().zip(expected) {
                assert_eq!(*a, b);
            }
            assert_eq!(direct.keys(), multisampled.keys());
        }
    }
}
