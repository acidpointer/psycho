//! Controlled sky design regressions through the production D3D9 native pairs.
//!
//! The native vertex/pixel templates and frame-constant preparation execute
//! unchanged. Test-owned geometry and authored RGBA inputs specify the intended
//! brightness/detail behavior; they are not reconstructed gameplay captures.
//! Each test owns its device and readback resources; there is no runtime state.

use super::*;
use libpsycho::os::windows::{directx9::*, winapi::get_desktop_window};

const SIZE: u32 = 32;

#[repr(C)]
#[derive(Clone, Copy)]
struct CloudVertex {
    position: [f32; 4],
    uv: [f32; 4],
    color: [f32; 4],
}

struct Harness {
    owner: Device9,
    vertex: VertexShader9,
    pixel: PixelShader9,
    declaration: VertexDeclaration9,
    first: Texture9,
    second: Texture9,
    output: Texture9,
    staging: Surface9,
    normals: bool,
    pixel_kind: usize,
    elevation: f32,
    visibility: f32,
}

fn frame() -> crate::backend::NativeSkyFrame {
    crate::backend::NativeSkyFrame {
        sky_upper: [0.3, 0.45, 0.7],
        sky_lower: [0.4, 0.5, 0.65],
        horizon: [0.6, 0.55, 0.5],
        sun_light: [0.8, 0.7, 0.5],
        sun_disk: [0.8, 0.7, 0.5],
        sun_direction: [0.0, 0.0, 1.0],
        daylight: 1.0,
        game_hour: 12.0,
        is_exterior: true,
        reversed_depth: true,
    }
}

impl Harness {
    fn new(normals: bool, quantized: bool) -> Self {
        Self::pair(
            VS_CLOUDS,
            if normals { PS_CLOUD_NORMALS } else { PS_CLOUDS },
            quantized,
        )
    }

    fn pair(vertex_index: usize, pixel_kind: usize, quantized: bool) -> Self {
        let owner = create_direct3d9()
            .unwrap()
            .create_windowed_device(get_desktop_window().unwrap(), SIZE, SIZE, D3DDEVTYPE_HAL)
            .unwrap();
        let device = owner.as_ref();
        let code = |index: usize| {
            let template = &TEMPLATES[index];
            crate::shaders::compile_hlsl_source_target(
                template.label,
                &template_source(template),
                template_profile(template),
            )
            .unwrap()
        };
        let vertex = device.create_vertex_shader(&code(vertex_index)).unwrap();
        let pixel = device.create_pixel_shader(&code(pixel_kind)).unwrap();
        let element = |offset, kind, usage| D3DVERTEXELEMENT9 {
            Stream: 0,
            Offset: offset,
            Type: kind,
            Method: 0,
            Usage: usage,
            UsageIndex: 0,
        };
        let declaration = device
            .create_vertex_declaration(&[
                element(0, D3DDECLTYPE_FLOAT4.0 as u8, D3DDECLUSAGE_POSITION.0 as u8),
                element(
                    16,
                    D3DDECLTYPE_FLOAT4.0 as u8,
                    D3DDECLUSAGE_TEXCOORD.0 as u8,
                ),
                element(32, D3DDECLTYPE_FLOAT4.0 as u8, D3DDECLUSAGE_COLOR.0 as u8),
                D3DVERTEXELEMENT9 {
                    Stream: 0xFF,
                    Type: D3DDECLTYPE_UNUSED.0 as u8,
                    ..Default::default()
                },
            ])
            .unwrap();
        let input = || {
            device
                .create_texture(SIZE, SIZE, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)
                .unwrap()
        };
        let first = input();
        let second = input();
        let format = if quantized {
            D3DFMT_A8R8G8B8
        } else {
            D3DFMT_A16B16G16R16F
        };
        let output = device
            .create_render_target_texture(SIZE, SIZE, format)
            .unwrap();
        let staging = device
            .create_system_memory_surface(SIZE, SIZE, format)
            .unwrap();
        Self {
            owner,
            vertex,
            pixel,
            declaration,
            first,
            second,
            output,
            staging,
            normals: pixel_kind == PS_CLOUD_NORMALS,
            pixel_kind,
            elevation: 0.0,
            visibility: 1.0,
        }
    }

    fn image(&self, first: &[u32], second: &[u32]) {
        self.first.write_level0_argb(SIZE, SIZE, first).unwrap();
        self.second.write_level0_argb(SIZE, SIZE, second).unwrap();
    }

    fn draw(
        &self,
        frame: crate::backend::NativeSkyFrame,
        brightness: f32,
        blend: f32,
    ) -> Vec<[f32; 4]> {
        self.draw_with_transparency(frame, brightness, blend, 1.0)
    }

    fn draw_with_transparency(
        &self,
        frame: crate::backend::NativeSkyFrame,
        brightness: f32,
        blend: f32,
        transparency: f32,
    ) -> Vec<[f32; 4]> {
        let settings = NativeSkySettings::from(crate::config::NativeSkyConfig {
            cloud_brightness: brightness,
            cloud_transparency: transparency,
            cloud_normals: self.normals,
            sunset_red: 0.0,
            sunset_green: 0.0,
            sunset_blue: 0.0,
            ..Default::default()
        });
        self.draw_settings(frame, settings, blend)
    }

    fn draw_settings(
        &self,
        frame: crate::backend::NativeSkyFrame,
        settings: NativeSkySettings,
        blend: f32,
    ) -> Vec<[f32; 4]> {
        self.draw_environment(
            frame,
            settings,
            blend,
            crate::backend::EnvironmentFrame::default(),
        )
    }

    fn draw_environment(
        &self,
        frame: crate::backend::NativeSkyFrame,
        settings: NativeSkySettings,
        blend: f32,
        environment: crate::backend::EnvironmentFrame,
    ) -> Vec<[f32; 4]> {
        let device = self.owner.as_ref();
        device.set_depth_stencil_surface(None).unwrap();
        for slot in 1..device.simultaneous_render_target_count().unwrap().min(4) {
            device.clear_render_target(slot).unwrap();
        }
        for (state, value) in [
            (D3DRS_ZENABLE, 0),
            (D3DRS_ZWRITEENABLE, 0),
            (D3DRS_STENCILENABLE, 0),
            (D3DRS_ALPHATESTENABLE, 0),
            (D3DRS_ALPHABLENDENABLE, 0),
            (D3DRS_CULLMODE, D3DCULL_NONE.0 as u32),
            (D3DRS_FOGENABLE, 0),
            (D3DRS_SCISSORTESTENABLE, 0),
            (D3DRS_COLORWRITEENABLE, 15),
            (D3DRS_SRGBWRITEENABLE, 0),
            (D3DRS_MULTISAMPLEANTIALIAS, 0),
            (D3DRS_MULTISAMPLEMASK, u32::MAX),
        ] {
            device.set_render_state(state, value).unwrap();
        }
        for stage in 0..=1 {
            for (state, value) in [
                (D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32),
                (D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32),
                (D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32),
                (D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32),
                (D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32),
                (D3DSAMP_SRGBTEXTURE, 0),
            ] {
                device.set_sampler_state(stage, state, value).unwrap();
            }
        }
        device
            .set_render_target(0, &self.output.surface_level(0).unwrap())
            .unwrap();
        device
            .set_viewport(&D3DVIEWPORT9 {
                X: 0,
                Y: 0,
                Width: SIZE,
                Height: SIZE,
                MinZ: 0.0,
                MaxZ: 1.0,
            })
            .unwrap();
        device.set_texture(0, &self.first).unwrap();
        device.set_texture(1, &self.second).unwrap();
        device.set_vertex_shader(&self.vertex).unwrap();
        device.set_pixel_shader(&self.pixel).unwrap();
        device.set_vertex_declaration(&self.declaration).unwrap();
        device
            .set_vertex_shader_constant_f(
                0,
                &[
                    [1.0, 0.0, 0.0, 0.0],
                    [
                        0.0,
                        1.0,
                        0.0,
                        if self.pixel_kind == PS_ATMOSPHERE {
                            -4.0
                        } else {
                            0.0
                        },
                    ],
                    [0.0, 0.0, 1.0, 0.0],
                    [0.0, 0.0, 0.0, 1.0],
                    [1.0, 1.0, 1.0, self.visibility],
                    [0.0; 4],
                    [0.0; 4],
                ],
            )
            .unwrap();
        device
            .set_vertex_shader_constant_f(12, &[[0.0; 4]])
            .unwrap();
        if self.pixel_kind == PS_STARS {
            // Model row 2 and eye height drive the native 17-unit horizon fade.
            device.set_vertex_shader_constant_f(7, &[[0.0; 4]]).unwrap();
            device
                .set_vertex_shader_constant_f(10, &[[0.0, 0.0, self.elevation, 0.0]])
                .unwrap();
        }
        device
            .set_pixel_shader_constant_f(4, &[[blend, 1.0, 0.0, 0.0]])
            .unwrap();
        upload_constants(
            &device,
            prepare_sky_frame(frame, settings, environment).constants,
            if self.pixel_kind == PS_STARS { 5 } else { 3 },
        )
        .unwrap();
        let vertex = |x, y, u, v| CloudVertex {
            // The atmosphere's real vertex shader publishes mesh position as
            // the eye ray. This translated plane has nonzero horizontal rays
            // at every pixel while its MVP still covers the whole target.
            position: if self.pixel_kind == PS_ATMOSPHERE {
                [x, y + 4.0, self.elevation, 1.0]
            } else {
                [x, y, 1.0, 1.0]
            },
            uv: [u, v, 0.0, 0.0],
            color: [1.0, 0.0, 0.0, 1.0],
        };
        let quad = [
            vertex(-1.0, 1.0, 0.0, 0.0),
            vertex(1.0, 1.0, 1.0, 0.0),
            vertex(-1.0, -1.0, 0.0, 1.0),
            vertex(1.0, -1.0, 1.0, 1.0),
        ];
        device.begin_scene().unwrap();
        // SAFETY: Four initialized declaration-matching vertices remain alive
        // through the synchronous two-primitive triangle-strip submission.
        unsafe {
            device
                .draw_primitive_up(D3DPT_TRIANGLESTRIP, 2, &quad)
                .unwrap();
        }
        device.end_scene().unwrap();
        device
            .copy_render_target_data(&self.output.surface_level(0).unwrap(), &self.staging)
            .unwrap();
        if self.staging.desc().unwrap().Format == D3DFMT_A8R8G8B8 {
            self.staging.read_rgba8().unwrap()
        } else {
            self.staging.read_rgba16f().unwrap()
        }
    }
}

#[test]
fn night_stars_gain_visibility_and_keep_the_horizon_fade() {
    let shipped = shipped_graphics();
    let settings = NativeSkySettings::from(shipped.graphics.native_sky);
    let mut scene = frame();
    scene.daylight = 0.0;
    scene.game_hour = 22.5;
    for offset in [0, VS_FORWARD_OFFSET] {
        let mut h = Harness::pair(VS_STARS + offset, PS_STARS, false);
        h.image(
            &[0x80404040; (SIZE * SIZE) as usize],
            &[0; (SIZE * SIZE) as usize],
        );
        h.elevation = 17.0;
        let full = h.draw_settings(scene, settings, 0.0)[0];
        h.elevation = 8.5;
        let half = h.draw_settings(scene, settings, 0.0)[0];
        h.elevation = 0.0;
        let horizon = h.draw_settings(scene, settings, 0.0)[0];
        assert!((0.65..0.85).contains(&full[3]), "{full:?}");
        assert!((half[3] * 2.0 - full[3]).abs() < 0.001);
        assert_eq!(horizon[3], 0.0);
    }
}

#[test]
fn night_stars_keep_a_bright_floor_between_twinkle_peaks() {
    let settings = NativeSkySettings::from(crate::config::NativeSkyConfig::default());
    let mut scene = frame();
    scene.daylight = 0.0;
    scene.game_hour = 0.0;
    for offset in [0, VS_FORWARD_OFFSET] {
        let mut h = Harness::pair(VS_STARS + offset, PS_STARS, false);
        h.elevation = 17.0;
        let minimum = |color| {
            h.image(
                &[color; (SIZE * SIZE) as usize],
                &[0; (SIZE * SIZE) as usize],
            );
            let image = h.draw_settings(scene, settings, 0.0);
            assert!(image.iter().flatten().all(|v| v.is_finite()));
            image.iter().map(|p| p[0]).fold(f32::INFINITY, f32::min)
        };
        let dim = minimum(0xFF404040);
        let bright = minimum(0xFFC0C0C0);
        assert!(
            (0.25..0.28).contains(&dim) && bright > 1.0,
            "{dim} {bright}"
        );
        assert_eq!(minimum(0xFF000000), 0.0);
    }
}

#[test]
fn night_lower_sky_separates_from_dark_ridges_and_keeps_weather_endpoints() {
    let settings = NativeSkySettings::from(crate::config::NativeSkyConfig {
        atmosphere_thickness: 0.7068965,
        sun_strength: 0.0,
        ..Default::default()
    });
    let mut scene = frame();
    // Isolate sky shape with the same dark color at all three control points.
    scene.sky_upper = [0.05, 0.07, 0.10];
    scene.sky_lower = scene.sky_upper;
    scene.horizon = scene.sky_upper;
    for offset in [0, VS_FORWARD_OFFSET] {
        let mut h = Harness::pair(VS_ATMOSPHERE + offset, PS_ATMOSPHERE, false);
        let mut sample = |elevation, daylight| {
            h.elevation = elevation;
            scene.daylight = daylight;
            h.draw_settings(scene, settings, 0.0)[(SIZE * SIZE / 2 + SIZE / 2) as usize]
        };
        let day = sample(0.6, 1.0);
        let dusk = sample(0.6, 0.5);
        let night = sample(0.6, 0.0);
        assert!(night[1] - day[1] > 5.0 / 255.0, "{day:?} {night:?}");
        assert!(day[1] < dusk[1] && dusk[1] < night[1]);
        assert!(night[0] < night[1] && night[1] < night[2]);
        for elevation in [0.0, 64.0] {
            let endpoint = sample(elevation, 0.0);
            for i in 0..3 {
                assert!((endpoint[i] - day[i]).abs() < 1.2 / 255.0, "{endpoint:?}");
            }
        }
    }
}

#[test]
fn geometric_horizon_reaches_weather_target_in_both_depth_modes() {
    // The approved design boundary is the native horizon RGB, which is also
    // the terrain endpoint once the frame owner selects the active fog color.
    // These are explicit color-control fixtures, not captured scene constants.
    for reversed in [false, true] {
        let h = Harness::pair(
            VS_ATMOSPHERE + if reversed { 0 } else { VS_FORWARD_OFFSET },
            PS_ATMOSPHERE,
            false,
        );
        let mut scene = frame();
        scene.reversed_depth = reversed;
        let settings = NativeSkySettings::from(crate::config::NativeSkyConfig {
            sun_strength: 0.0,
            ..Default::default()
        });
        for pixel in h.draw_settings(scene, settings, 0.0) {
            for (actual, target) in pixel[..3].iter().zip(scene.horizon) {
                assert!(
                    (*actual - target).abs() <= 1.2 / 255.0,
                    "horizon does not reach weather target: {pixel:?}, target={:?}",
                    scene.horizon
                );
            }
            assert_eq!(pixel[3], 1.0);
        }
    }
}

#[test]
fn shipped_low_sun_keeps_the_weather_gradient_outside_the_core() {
    let shipped = shipped_graphics();
    let tuned = NativeSkySettings::from(shipped.graphics.native_sky);
    let previous = NativeSkySettings::from(crate::config::NativeSkyConfig::default());
    let mut scene = frame();
    scene.sun_direction = [0.0, 4.0 / 17.0_f32.sqrt(), 1.0 / 17.0_f32.sqrt()];
    for offset in [0, VS_FORWARD_OFFSET] {
        let mut h = Harness::pair(VS_ATMOSPHERE + offset, PS_ATMOSPHERE, false);
        h.elevation = 1.0;
        let [before, after] = [previous, tuned].map(|settings| {
            let sky = h.draw_settings(scene, settings, 0.0);
            let clear = h.draw_settings(
                scene,
                NativeSkySettings {
                    sun_strength: 0.0,
                    ..settings
                },
                0.0,
            );
            let center = (SIZE * SIZE / 2 + SIZE / 2) as usize;
            let edge = center + 14;
            // Compare the warm excess against each profile's own weather sky.
            [
                sky[center][0] - clear[center][0],
                sky[edge][0] - clear[edge][0],
                clear[edge][2] - clear[edge][0],
            ]
        });
        assert!(
            after[0] > 0.0 && after[0] < before[0],
            "{before:?} -> {after:?}"
        );
        assert!(
            after[1] >= 0.0 && after[1] < before[1] * 0.5,
            "{before:?} -> {after:?}"
        );
        assert!(after[2] > before[2], "{before:?} -> {after:?}");
        assert!(after[1] <= after[0] * 0.05, "solar wing {after:?}");
    }
}

// Decoded samples from DNWeathers.bsa textures/sky/sun.dds: center
// (512,512), inner halo (550,512), outer halo (600,512), and transparent
// border (100,100). Black is an additional authored boundary input.
// No texture asset is redistributed.
const SOLAR_SAMPLES: [u32; 5] = [0xFFE6DBBD, 0x9A6D6554, 0x753C372C, 0x40000000, 0x00FF0000];

#[test]
fn shipped_solar_glare_keeps_tint_and_coverage_with_less_peak_energy() {
    let shipped = shipped_graphics();
    let h = Harness::pair(VS_CELESTIAL, PS_CELESTIAL_SUN, false);
    let mut image = vec![0xC0FFFFFF; (SIZE * SIZE) as usize];
    image[1..=3].copy_from_slice(&SOLAR_SAMPLES[..3]);
    h.image(&image, &image);
    let mut scene = frame();
    scene.sun_direction = [0.0, 4.0 / 17.0_f32.sqrt(), 1.0 / 17.0_f32.sqrt()];
    let [before, after] = [
        crate::config::NativeSkyConfig::default(),
        shipped.graphics.native_sky,
    ]
    .map(|config| h.draw_settings(scene, NativeSkySettings::from(config), 0.0));
    assert!(after[0][0] > 1.0, "white peak lost HDR headroom");
    for (a, b) in before.iter().zip(&after).take(4) {
        assert_eq!(a[3], b[3]);
        assert!(b[0] < a[0] && b[0] > b[1] && b[1] > b[2], "{a:?} -> {b:?}");
    }
}

#[test]
fn selected_solar_color_controls_disk_without_changing_authored_coverage() {
    let h = Harness::pair(VS_CELESTIAL, PS_CELESTIAL_SUN, false);
    let image: Vec<_> = (0..SIZE * SIZE)
        .map(|i| match i % SIZE / 8 {
            0 => 0x40000000,
            1 => 0x80606060,
            2 => 0xC0A0A0A0,
            _ => 0xFFFFFFFF,
        })
        .collect();
    h.image(&image, &image);
    let mut scene = frame();
    scene.sun_light = [0.3, 0.8, 0.5];
    scene.sun_disk = [0.9, 0.6, 0.3];
    let draw = |disk| {
        h.draw_settings(
            scene,
            NativeSkySettings::from(crate::config::NativeSkyConfig {
                use_sun_disk_color: disk,
                sunset_red: 0.0,
                sunset_green: 0.0,
                sunset_blue: 0.0,
                ..Default::default()
            }),
            0.0,
        )
    };
    let light = draw(false);
    let disk = draw(true);
    assert!(
        light.iter().zip(&disk).any(|(a, b)| a[..3] != b[..3]),
        "the selected solar source did not affect the sun disk"
    );
    for (index, (a, b)) in light.iter().zip(&disk).enumerate() {
        assert_eq!(a[3], b[3], "solar tint changed native coverage");
        if index % (SIZE as usize) < 8 {
            assert_eq!(b[..3], [0.0; 3], "black authored texel became an emitter");
        }
        assert!(b.iter().all(|v| v.is_finite()));
    }
}

#[test]
fn exterior_fog_owns_the_horizon_with_native_and_zero_thickness_fallbacks() {
    let mut h = Harness::pair(VS_ATMOSPHERE, PS_ATMOSPHERE, false);
    let mut scene = frame();
    scene.sun_direction = [0.0, 1.0, 0.0];
    let environment = crate::backend::EnvironmentFrame {
        fog_available: true,
        fog_color: [0.7, 0.65, 0.55],
        ..Default::default()
    };
    for exterior in [false, true] {
        scene.is_exterior = exterior;
        for thickness in [f32::from_bits(1), 0.7068965, 8.0] {
            let settings = NativeSkySettings::from(crate::config::NativeSkyConfig {
                atmosphere_thickness: thickness,
                sun_strength: 8.0,
                ..Default::default()
            });
            let target = if exterior {
                environment.fog_color
            } else {
                scene.horizon
            };
            for pixel in h.draw_environment(scene, settings, 0.0, environment) {
                assert!(pixel.iter().all(|v| v.is_finite()));
                for (actual, expected) in pixel[..3].iter().zip(target) {
                    assert!(
                        (*actual - expected).abs() < 1.2 / 255.0,
                        "fog boundary was repainted: {pixel:?}, target={target:?}"
                    );
                }
            }
        }
    }
    scene.sky_upper = [0.2; 3];
    scene.sky_lower = [0.2; 3];
    let settings = NativeSkySettings::from(crate::config::NativeSkyConfig {
        atmosphere_thickness: 0.0,
        ..Default::default()
    });
    for pixel in h.draw_environment(scene, settings, 0.0, environment) {
        assert!(pixel[..3].iter().all(|v| (*v - 0.2).abs() < 1.2 / 255.0));
    }
    scene = frame();
    let settings = NativeSkySettings::from(crate::config::NativeSkyConfig {
        sun_strength: 0.0,
        ..Default::default()
    });
    let mut previous_red = 1.0;
    for elevation in [0.0, 0.05, 0.1, 0.2, 0.5, 1.0, 4.0, 64.0] {
        h.elevation = elevation;
        let image = h.draw_settings(scene, settings, 0.0);
        let red = image[(SIZE * SIZE / 2 + SIZE / 2) as usize][0];
        assert!(
            red <= previous_red,
            "horizon gradient folded at {elevation}"
        );
        assert!(image.iter().flatten().all(|v| v.is_finite()));
        previous_red = red;
    }
    assert!((previous_red - scene.sky_upper[0]).abs() < 1.2 / 255.0);
}

#[test]
fn authored_solar_samples_retain_native_visibility_and_missing_color_fallback() {
    let mut h = Harness::pair(VS_CELESTIAL, PS_CELESTIAL_SUN, false);
    let input: Vec<_> = (0..SIZE * SIZE)
        .map(|i| SOLAR_SAMPLES[(i % SIZE / 7) as usize])
        .collect();
    h.image(&input, &input);
    let mut scene = frame();
    scene.sun_light = [0.0; 3];
    scene.sun_disk = [0.0; 3];
    let settings = NativeSkySettings::from(crate::config::NativeSkyConfig::default());
    for visibility in [0.0, 0.4, 1.0] {
        h.visibility = visibility;
        let image = h.draw_settings(scene, settings, 0.0);
        for (actual, encoded) in image.iter().zip(&input) {
            let channels = [
                ((encoded >> 16) & 255) as f32,
                ((encoded >> 8) & 255) as f32,
                (encoded & 255) as f32,
            ];
            for (value, authored) in actual[..3].iter().zip(channels) {
                assert!((*value - authored / 255.0).abs() < 0.002);
            }
            let alpha = ((encoded >> 24) & 255) as f32 / 255.0;
            assert!((actual[3] - alpha * visibility).abs() < 0.001);
        }
    }
}

#[test]
fn missing_sun_color_retains_ambient_flat_cloud_detail() {
    let h = Harness::new(false, false);
    let ramp: Vec<_> = (0..SIZE * SIZE)
        .map(|index| {
            let v = 96 + index % SIZE * 3;
            (224 << 24) | (v << 16) | (v << 8) | v
        })
        .collect();
    h.image(&ramp, &ramp);
    let mut scene = frame();
    scene.sun_direction = [1.0, 0.0, 0.0];
    scene.sun_light = scene.sky_upper;
    let ambient = h.draw(scene, 1.0, 0.0);
    scene.sun_light = [0.0; 3];
    scene.sun_disk = [0.0; 3];
    let missing = h.draw(scene, 1.0, 0.0);
    // Full coverage suppresses the separate solar-scattering term. A missing
    // optional sun candidate must leave the same existing ambient tint.
    for (reference, actual) in ambient.iter().zip(&missing) {
        for channel in 0..3 {
            assert!(
                (reference[channel] - actual[channel]).abs() < 0.002,
                "missing sun erased ambient detail: reference={reference:?}, actual={actual:?}"
            );
        }
    }
}

#[test]
fn cloud_brightness_is_one_linear_gain_with_unchanged_alpha() {
    for normals in [false, true] {
        let h = Harness::new(normals, false);
        let image = vec![0xBFB0_C0D0; (SIZE * SIZE) as usize];
        h.image(&image, &image);
        let mut scene = frame();
        scene.sun_direction = [0.866_025_4, 0.0, 0.5];
        let anchor = h.draw(scene, 1.0, 0.0);
        for gain in [0.0, 0.25, 0.5, 1.5, 2.0] {
            let output = h.draw(scene, gain, 0.0);
            for (a, b) in anchor.iter().zip(&output) {
                assert!((a[3] - b[3]).abs() < 0.001);
                for channel in 0..3 {
                    let expected = linearize_color([a[channel]; 3])[0] * gain;
                    let actual = linearize_color([b[channel]; 3])[0];
                    assert!(
                        (expected - actual).abs() < 0.006 * expected.max(1.0),
                        "brightness changed lighting: normals={normals}, gain={gain}, expected={expected}, actual={actual}"
                    );
                }
            }
        }
    }
}

#[test]
fn cloud_blending_preserves_authored_coverage_and_quantized_detail() {
    for normals in [false, true] {
        for quantized in [false, true] {
            let h = Harness::new(normals, quantized);
            let ramp: Vec<_> = (0..SIZE * SIZE)
                .map(|index| {
                    let x = index % SIZE;
                    let v = 48 + x * 4;
                    (192 << 24) | (v << 16) | (v << 8) | v
                })
                .collect();
            let second = vec![0x6000_0000; ramp.len()];
            h.image(&ramp, &second);
            for blend in [0.0, 0.25, 0.5, 0.75, 1.0] {
                let output = h.draw(frame(), 0.5, blend);
                let expected_alpha = (192.0 * (1.0 - blend) + 96.0 * blend) / 255.0;
                for p in &output {
                    assert!(p.iter().all(|v| v.is_finite() && *v >= 0.0));
                    assert!((p[3] - expected_alpha).abs() <= 1.0 / 255.0);
                }
                // The black-texture fallback retains RGB while alpha blends.
                // Flat textures carry authored RGB detail; normal-mode RGB has
                // another meaning and is deliberately not given that oracle.
                if !normals {
                    let row = &output[(SIZE * 16) as usize..(SIZE * 17) as usize];
                    assert!(row[27][0] > row[4][0] + 1.0 / 255.0);
                }
            }
        }
    }
}

#[test]
fn bright_ambient_cannot_make_direct_cloud_light_negative() {
    let h = Harness::new(true, false);
    let image = vec![0xBFBB_BBFF; (SIZE * SIZE) as usize];
    h.image(&image, &image);
    let mut scene = frame();
    scene.sky_upper = [3.0; 3];
    scene.sky_lower = [3.0; 3];
    scene.horizon = [3.0; 3];
    scene.sun_direction = [0.0, 0.0, -1.0];
    scene.sun_light = [0.0; 3];
    let ambient = h.draw(scene, 1.0, 0.0);
    scene.sun_light = [1.0; 3];
    let lit = h.draw(scene, 1.0, 0.0);
    let center = (SIZE * SIZE / 2 + SIZE / 2) as usize;
    for channel in 0..3 {
        assert!(
            lit[center][channel] + 0.002 >= ambient[center][channel],
            "direct sunlight subtracted cloud light: ambient={:?}, lit={:?}",
            ambient[center],
            lit[center]
        );
    }
}

#[test]
fn bright_cloud_detail_survives_production_final_tone_in_unorm() {
    use crate::{
        backend::FrameInputs,
        config::{AdaptiveToneConfig, EmbeddedEffectsConfig},
        effects::blooming_hdr::{BloomingHdrEffect, FinalColorShaderBytecode},
        render_state::RenderTargetSlots,
        shaders::EmbeddedEffectKind,
    };

    let h = Harness::new(false, false);
    let ramp: Vec<_> = (0..SIZE * SIZE)
        .map(|index| {
            let v = 176 + (index % SIZE) * 2;
            (191 << 24) | (v << 16) | (v << 8) | v
        })
        .collect();
    h.image(&ramp, &ramp);
    let row = (SIZE * 16) as usize;
    let device = h.owner.as_ref();
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.enabled = false;
    config.color_grade.color_grading_enabled = false;
    config.color_grade.lut_enabled = false;
    config.color_grade.deband_enabled = false;
    config.color_grade.film_grain_enabled = false;
    config.color_grade.vignette_enabled = false;
    config.color_grade.halation_enabled = false;
    config.color_grade.chromatic_aberration_enabled = false;
    let mut source = crate::shaders::merge_embedded_sources_with_luts_and_adaptive(
        &config,
        &AdaptiveToneConfig::default(),
        &[],
        &[],
        Vec::new(),
    )
    .into_iter()
    .find(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
    .unwrap();
    source.enabled = true;
    let mut effect = BloomingHdrEffect::create(
        &device,
        &FinalColorShaderBytecode::prepare().unwrap(),
        RenderTargetSlots::query(&device).unwrap(),
    )
    .unwrap();
    let output = device
        .create_render_target_texture(SIZE, SIZE, D3DFMT_A8R8G8B8)
        .unwrap();
    let surface = output.surface_level(0).unwrap();
    let memory = device
        .create_system_memory_surface(SIZE, SIZE, D3DFMT_A8R8G8B8)
        .unwrap();
    for elevation in [0.0f32, 0.5, 1.0] {
        let mut scene = frame();
        scene.sun_direction = [(1.0 - elevation * elevation).sqrt(), 0.0, elevation];
        for transparency in [
            1.0,
            crate::config::NativeSkyConfig::default().cloud_transparency,
        ] {
            let clouds = h.draw_with_transparency(scene, 2.0, 0.0, transparency);
            if elevation == 1.0 {
                assert!(
                    clouds[row + 27][0] > 1.0,
                    "fixture must exercise sky headroom"
                );
            }
            device.begin_scene().unwrap();
            assert!(
                effect
                    .draw(
                        &device,
                        &surface,
                        &surface.desc().unwrap(),
                        &FrameInputs::default(),
                        None,
                        Some(&source),
                        None,
                        &h.output,
                        0,
                        1.0 / 60.0,
                        false,
                        false
                    )
                    .unwrap()
            );
            device.end_scene().unwrap();
            device.copy_render_target_data(&surface, &memory).unwrap();
            let pixels = memory.read_rgba8().unwrap();
            assert!(
                pixels
                    .iter()
                    .flatten()
                    .all(|value| value.is_finite() && (0.0..=1.0).contains(value))
            );
            assert!(
                pixels[row + 27][0] > pixels[row + 4][0] + 1.0 / 255.0,
                "final tone erased bright cloud detail: dark={:?}, bright={:?}",
                pixels[row + 4],
                pixels[row + 27]
            );
        }
    }
}

#[test]
fn low_sun_colored_cloud_blends_retain_detail_at_shipped_transparency() {
    for normals in [false, true] {
        let h = Harness::new(normals, false);
        let first: Vec<_> = (0..SIZE * SIZE)
            .map(|i| {
                let x = i % SIZE;
                (192 << 24) | ((112 + x * 3) << 16) | ((100 + x * 2) << 8) | 96
            })
            .collect();
        let second: Vec<_> = (0..SIZE * SIZE)
            .map(|i| {
                let x = i % SIZE;
                (128 << 24) | ((80 + x * 2) << 16) | ((128 + x * 3) << 8) | 144
            })
            .collect();
        h.image(&first, &second);
        for elevation in [0.0f32, 0.5, 1.0] {
            let mut scene = frame();
            scene.sun_direction = [(1.0 - elevation * elevation).sqrt(), 0.0, elevation];
            for transparency in [
                1.0,
                crate::config::NativeSkyConfig::default().cloud_transparency,
            ] {
                for blend in [0.0, 0.25, 0.5, 0.75, 1.0] {
                    let anchor = h.draw_with_transparency(scene, 1.0, blend, transparency);
                    let half = h.draw_with_transparency(scene, 0.5, blend, transparency);
                    for (a, b) in anchor.iter().zip(&half) {
                        assert!(a.iter().all(|value| value.is_finite() && *value >= 0.0));
                        assert!((a[3] - b[3]).abs() < 0.001);
                        for channel in 0..3 {
                            let expected = linearize_color([a[channel]; 3])[0] * 0.5;
                            let actual = linearize_color([b[channel]; 3])[0];
                            assert!((expected - actual).abs() < 0.006 * expected.max(1.0));
                        }
                    }
                    if !normals {
                        let row = (SIZE * 16) as usize;
                        assert!(
                            anchor[row + 27][1] > anchor[row + 4][1] + 1.0 / 255.0,
                            "low-sun blend erased authored contrast: elevation={elevation}, blend={blend}, transparency={transparency}"
                        );
                    }
                }
            }
        }
    }
}

fn rgb(values: [u8; 3]) -> [f32; 3] {
    values.map(|v| f32::from(v) / 255.0)
}

// PleasantWeather1, NAM0 column 4 in the installed DNWeathers weather records.
// The test varies the view independently of the weather's color samples.
fn daylight_weather() -> crate::backend::NativeSkyFrame {
    crate::backend::NativeSkyFrame {
        sky_upper: rgb([58, 113, 181]),
        sky_lower: rgb([157, 188, 206]),
        horizon: rgb([198, 218, 223]),
        sun_light: rgb([255, 227, 170]),
        sun_disk: rgb([255, 224, 153]),
        sun_direction: [0.8, 0.0, 0.6],
        ..frame()
    }
}

fn cloudy_weather() -> crate::backend::NativeSkyFrame {
    // CloudyWeather1, same NAM0 column. A pale sky should stay nearly neutral.
    crate::backend::NativeSkyFrame {
        sky_upper: rgb([204, 215, 210]),
        sky_lower: rgb([181, 201, 204]),
        sun_light: rgb([150, 153, 101]),
        horizon: rgb([184, 209, 209]),
        ..daylight_weather()
    }
}

fn shipped_graphics() -> crate::config::PsychoGraphicsConfig {
    toml::from_str(include_str!("../../../../config/omv.toml")).unwrap()
}

#[test]
fn daylight_weather_survives_world_scattering() {
    use crate::effects::atmosphere::{
        AtmosphereSettings, directional_shader_behavior::compose_day_sky,
    };
    let shipped = shipped_graphics().graphics;
    let effects = shipped.embedded_effects;
    let mut h = Harness::pair(VS_ATMOSPHERE, PS_ATMOSPHERE, false);
    h.elevation = 3.0;
    let center = (SIZE * SIZE / 2 + SIZE / 2) as usize;
    let render = |scene, fog_color, fog_end| {
        let environment = crate::backend::EnvironmentFrame {
            fog_available: true,
            fog_color,
            fog_start: -500.0,
            fog_end,
            ..Default::default()
        };
        let native = h.draw_environment(
            scene,
            NativeSkySettings::from(shipped.native_sky),
            0.0,
            environment,
        )[center];
        let result = compose_day_sky(
            &h.owner.as_ref(),
            &h.output,
            scene,
            environment,
            AtmosphereSettings::from_config(effects.volumetric_fog, effects.volumetric_lighting),
        )[center];
        (native, result)
    };
    let scene = daylight_weather();
    let (native, result) = render(scene, rgb([252; 3]), 175_000.0);
    let spread = scene.sky_upper[2] - scene.sky_upper[0];
    assert!(
        result[0] < result[1] && result[1] < result[2] && result[2] - result[0] >= 0.5 * spread,
        "authored {:?}, sky {native:?}, composed {result:?}",
        scene.sky_upper
    );

    let cloudy = cloudy_weather();
    let (native, result) = render(cloudy, rgb([179, 199, 202]), 115_000.0);
    for pixel in [native, result] {
        assert!((pixel[2] - pixel[0]).abs() <= 23.0 / 255.0, "{pixel:?}");
    }
}

#[test]
fn daylight_weather_keeps_a_compact_disc_and_subdued_glare() {
    let tuned = NativeSkySettings::from(shipped_graphics().graphics.native_sky);
    let scene = daylight_weather();
    // Decoded center and diagonal wing of sunglare.dds, plus sun.dds samples above.
    let glare = [0xd3c6bea5, 0x331b1915];
    for (kind, samples) in [(1, &glare[..]), (0, &SOLAR_SAMPLES[..3])] {
        let (vs, ps) = replacement_templates(1, 1, kind, false, true).unwrap();
        let h = Harness::pair(vs, ps, false);
        let input: Vec<_> = samples
            .iter()
            .copied()
            .cycle()
            .take((SIZE * SIZE) as usize)
            .collect();
        h.image(&input, &input);
        let draw = |settings| h.draw_settings(scene, settings, 0.0);
        let old = draw(NativeSkySettings {
            glare_strength: 0.35,
            ..tuned
        });
        let new = draw(tuned);
        for i in 0..samples.len() {
            assert_eq!(old[i][3], new[i][3]);
        }
        if kind == 0 {
            assert!(
                new[0][0] > 0.95 && new[1][0] < new[0][0] * 0.4,
                "{:?}",
                &new[..3]
            );
        } else {
            assert!(
                new[0][0] > new[1][0] && new[1][0] > 0.0 && new[1][0] < old[1][0] * 0.4,
                "{:?} -> {:?}",
                &old[..2],
                &new[..2]
            );
        }
    }
}

#[test]
fn daylight_weather_keeps_flat_cloud_detail_and_coverage() {
    let h = Harness::new(false, false);
    let settings = NativeSkySettings::from(shipped_graphics().graphics.native_sky);
    // DNWeathers center rows, test19.dds (50%, 60%) and CloudyWeather1's
    // sky1_alt.dds (20%, 50%). Detail should survive either zenith hue.
    for (weather, samples) in [
        (daylight_weather(), [0x659c9c9cu32, 0x8ad5d5d5]),
        (cloudy_weather(), [0x67939393, 0x85c0c0c0]),
    ] {
        let input: Vec<_> = samples
            .into_iter()
            .cycle()
            .take((SIZE * SIZE) as usize)
            .collect();
        h.image(&input, &input);
        let image = h.draw_settings(weather, settings, 0.0);
        for i in 0..2 {
            assert!((image[i][3] - (input[i] >> 24) as f32 / 255.0).abs() < 0.001);
        }
        assert!(
            image[1][1] - image[0][1] > ((samples[1] & 255) - (samples[0] & 255)) as f32 / 255.0,
            "{:?}",
            &image[..2]
        );
    }
}
