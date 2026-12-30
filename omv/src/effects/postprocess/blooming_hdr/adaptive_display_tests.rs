//! Controlled visual regressions through the shipped D3D9 final-color path.
//!
//! These fixtures are authorized visual-effect design inputs, not reconstructed
//! gameplay captures. The production compiler, constants, resources, history,
//! samplers and composition execute on the Wine D3D9 device; only input images
//! and elapsed frame intervals are supplied by the tests.

use super::*;
use crate::{config::EmbeddedEffectsConfig, shaders::EmbeddedEffectKind};
use libpsycho::os::windows::{directx9::*, winapi::get_desktop_window};

struct Harness {
    effect: BloomingHdrEffect,
    source: ScreenShaderSource,
    bloom: Option<ScreenShaderSource>,
    lut: Option<LutAsset>,
    input: Texture9,
    output: Texture9,
    readback: Surface9,
    owner: Device9,
    width: u32,
    height: u32,
}

impl Harness {
    fn new(width: u32, height: u32, adaptive: AdaptiveToneConfig) -> Self {
        let owner = create_direct3d9()
            .unwrap()
            .create_windowed_device(get_desktop_window().unwrap(), width, height, D3DDEVTYPE_HAL)
            .unwrap();
        let device = owner.as_ref();
        let mut config = EmbeddedEffectsConfig::default();
        config.blooming_hdr.enabled = false;
        config.color_grade.color_grading_enabled = false;
        config.color_grade.lut_enabled = false;
        config.color_grade.deband_enabled = false;
        config.color_grade.film_grain_enabled = false;
        config.color_grade.vignette_enabled = false;
        config.color_grade.halation_enabled = false;
        config.color_grade.chromatic_aberration_enabled = false;
        let mut source = shaders::merge_embedded_sources_with_luts_and_adaptive(
            &config,
            &adaptive,
            &[],
            &[],
            Vec::new(),
        )
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
        .unwrap();
        source.enabled = true;
        let effect = BloomingHdrEffect::create(
            &device,
            &FinalColorShaderBytecode::prepare().unwrap(),
            RenderTargetSlots::query(&device).unwrap(),
        )
        .unwrap();
        assert!(
            effect.adaptive_pipeline.is_some(),
            "test requires FP16 adaptation"
        );
        let input =
            create_argb_texture(&device, width, height, &vec![0; (width * height) as usize])
                .unwrap();
        let output = device
            .create_render_target_texture(width, height, D3DFMT_A16B16G16R16F)
            .unwrap();
        let readback = device
            .create_system_memory_surface(width, height, D3DFMT_A16B16G16R16F)
            .unwrap();
        Self {
            effect,
            source,
            bloom: None,
            lut: None,
            input,
            output,
            readback,
            owner,
            width,
            height,
        }
    }

    fn image(&self, pixels: &[u32]) {
        self.input
            .write_level0_argb(self.width, self.height, pixels)
            .unwrap();
    }

    // Only the input generator is test-owned. All subsequent metering, history,
    // grading, LUT, response filtering, and output conversion remain shipped.
    fn highlight_ramp(&mut self, color: [f32; 3], start: f32, end: f32) {
        let device = self.owner.as_ref();
        self.input = hlsl_fill_ramp(&device, self.width, self.height, color, start, end);
    }

    fn unorm_output(&mut self) {
        let device = self.owner.as_ref();
        self.output = device
            .create_render_target_texture(self.width, self.height, D3DFMT_A8R8G8B8)
            .unwrap();
        self.readback = device
            .create_system_memory_surface(self.width, self.height, D3DFMT_A8R8G8B8)
            .unwrap();
    }

    fn option(&mut self, key: &str, value: ShaderOptionValue) {
        let index = self
            .source
            .options
            .iter()
            .position(|o| o.key == key)
            .unwrap();
        match value {
            ShaderOptionValue::Float(v) => self.source.set_option_float(index, v).unwrap(),
            ShaderOptionValue::Integer(v) => self.source.set_option_integer(index, v).unwrap(),
            ShaderOptionValue::Bool(v) => self.source.set_option_bool(index, v).unwrap(),
        }
    }

    fn frame(&mut self, continuous: bool, seconds: f32) {
        self.frame_with_inputs(continuous, seconds, &FrameInputs::default(), false);
    }

    fn frame_with_inputs(
        &mut self,
        continuous: bool,
        seconds: f32,
        inputs: &FrameInputs,
        first_person_aa: bool,
    ) {
        let device = self.owner.as_ref();
        let surface = self.output.surface_level(0).unwrap();
        device.begin_scene().unwrap();
        assert!(
            self.effect
                .draw(
                    &device,
                    &surface,
                    &surface.desc().unwrap(),
                    inputs,
                    self.bloom.as_ref(),
                    Some(&self.source),
                    self.lut.as_ref(),
                    &self.input,
                    0,
                    seconds,
                    continuous,
                    first_person_aa,
                )
                .unwrap()
        );
        device.end_scene().unwrap();
    }

    fn pixels(&self) -> Vec<[f32; 4]> {
        self.owner
            .as_ref()
            .copy_render_target_data(&self.output.surface_level(0).unwrap(), &self.readback)
            .unwrap();
        if self.readback.desc().unwrap().Format == D3DFMT_A8R8G8B8 {
            self.readback.read_rgba8().unwrap()
        } else {
            self.readback.read_rgba16f().unwrap()
        }
    }

    fn history(&self) -> [f32; 4] {
        let device = self.owner.as_ref();
        let surface = self
            .effect
            .adaptive_history
            .as_ref()
            .unwrap()
            .current_texture()
            .surface_level(0)
            .unwrap();
        let memory = device
            .create_system_memory_surface(ADAPTIVE_RESPONSE_WIDTH, 1, D3DFMT_A16B16G16R16F)
            .unwrap();
        device.copy_render_target_data(&surface, &memory).unwrap();
        let pixels = memory.read_rgba16f().unwrap();
        let mut state = pixels[0];
        state[1] += pixels[1][1];
        state
    }
}

fn hlsl_fill_ramp(
    device: &Device9Ref<'_>,
    width: u32,
    height: u32,
    color: [f32; 3],
    start: f32,
    end: f32,
) -> Texture9 {
    hlsl_input(
        device,
        width,
        height,
        b"float4 Color:register(c0);float4 Range:register(c1);\
          float4 Main(float2 uv:TEXCOORD0):COLOR0{\
          return float4(Color.rgb*(Range.x+Range.y*uv.x),Color.a);}",
        &[
            [color[0], color[1], color[2], 0.5],
            [start, end - start, 0.0, 0.0],
        ],
    )
}

fn hlsl_input(
    device: &Device9Ref<'_>,
    width: u32,
    height: u32,
    source: &[u8],
    constants: &[[f32; 4]],
) -> Texture9 {
    let input = device
        .create_render_target_texture(width, height, D3DFMT_A16B16G16R16F)
        .unwrap();
    let fill = device
        .create_pixel_shader(
            &shaders::compile_hlsl_source_target("adaptive_highlight_input.hlsl", source, "ps_3_0")
                .unwrap(),
        )
        .unwrap();
    bind_pipeline_state(device).unwrap();
    device.clear_texture(7).unwrap();
    bind_target(
        device,
        &input.surface_level(0).unwrap(),
        width,
        height,
        RenderTargetSlots::query(device).unwrap(),
    )
    .unwrap();
    device.set_pixel_shader(&fill).unwrap();
    device.set_pixel_shader_constant_f(0, constants).unwrap();
    device.begin_scene().unwrap();
    draw_quad(device, width, height).unwrap();
    device.end_scene().unwrap();
    input
}

fn assert_highlight_detail(pixels: &[[f32; 4]], width: usize, context: &str) {
    let row = &pixels[..width];
    assert!(
        luma(row[width - 1]) > luma(row[width / 2]) && luma(row[width / 2]) > luma(row[0]),
        "highlight levels collapsed ({context}): {:?}, {:?}, {:?}",
        row[0],
        row[width / 2],
        row[width - 1]
    );
    for pair in row.windows(2) {
        assert!(
            luma(pair[1]) + 0.001 >= luma(pair[0]),
            "ramp folded ({context}): {pair:?}"
        );
    }
    for p in pixels {
        assert!(p.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v)));
        assert!(
            (p[3] - 0.5).abs() <= 1.0 / 255.0,
            "alpha changed ({context})"
        );
    }
}

#[test]
fn bloom_contract_zero_intensity_preserves_over_white_and_skips_blur() {
    let mut h = Harness::new(
        65,
        35,
        AdaptiveToneConfig {
            auto_exposure_enabled: false,
            tone_mapper_mode: ToneMapperMode::Neutral,
            ..AdaptiveToneConfig::default()
        },
    );
    h.highlight_ramp([1.0; 3], 1.01, 1.85);
    h.frame(false, 1.0 / 60.0);
    let baseline = h.pixels();
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.bloom_intensity = 0.0;
    config.blooming_hdr.dither = 0.0;
    h.bloom = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
    h.frame(false, 1.0 / 60.0);
    assert!(
        h.pixels() == baseline,
        "zero intensity changed the fixed-tone highlight ramp"
    );
    assert!(
        h.effect.targets.is_none(),
        "zero intensity allocated a blur"
    );
}

#[test]
fn bloom_contract_uses_the_native_depth_viewport() {
    use crate::backend::DepthImageFrame;
    let mut h = Harness::new(64, 32, AdaptiveToneConfig::legacy_disabled());
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.dither = 0.0;
    h.bloom = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
    h.image(&vec![0x7FBCBCBC; 64 * 32]);
    h.frame(false, 1.0 / 60.0);
    let baseline = h.pixels();
    let mut depth_pixels = vec![0xFF808080; 80 * 48];
    for row in depth_pixels.chunks_exact_mut(80).skip(8).take(32) {
        row[8..72].fill(0xFF000000);
    }
    let depth = create_argb_texture(&h.owner.as_ref(), 80, 48, &depth_pixels).unwrap();
    let mut frame = FrameInputs::default();
    frame.first_person_rendered = true;
    frame.depth.first_person_texture = DepthTexture::new(depth.as_raw_base_texture());
    frame.depth.first_person_projection.reversed_depth = Some(true);
    frame.depth.first_person_projection.image = DepthImageFrame {
        sampled_extent: [80, 48],
        allocation_extent: [80, 48],
        viewport: [8, 8, 64, 32],
        ..DepthImageFrame::default()
    };
    h.frame_with_inputs(false, 1.0 / 60.0, &frame, false);
    assert!(
        h.pixels() == baseline,
        "coverage outside the viewport affected Bloom"
    );
}

#[test]
fn bloom_contract_halation_is_independent_of_bloom() {
    let mut h = Harness::new(65, 35, AdaptiveToneConfig::legacy_disabled());
    h.option("halation_enabled", ShaderOptionValue::Bool(true));
    let mut input = vec![0x7F242424; 65 * 35];
    for row in input.chunks_exact_mut(65) {
        row[26..39].fill(0x7FFFFFFF);
    }
    h.image(&input);
    h.frame(false, 1.0 / 60.0);
    let baseline = h.pixels();
    assert!(baseline[24][0] > baseline[24][2]);
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.bloom_intensity = 0.0;
    config.blooming_hdr.bright_threshold = 0.95;
    config.blooming_hdr.soft_knee = 0.02;
    config.blooming_hdr.radius_pixels = 0.5;
    config.blooming_hdr.dither = 0.0;
    h.bloom = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
    h.frame(false, 1.0 / 60.0);
    assert!(h.pixels() == baseline, "Bloom controls reshaped Halation");
}

#[test]
fn bloom_contract_multiscale_retains_a_moving_one_pixel_highlight() {
    let mut h = Harness::new(128, 64, AdaptiveToneConfig::legacy_disabled());
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.debug_bloom = true;
    config.blooming_hdr.dither = 0.0;
    config.blooming_hdr.bright_threshold = 0.62;
    config.blooming_hdr.soft_knee = 0.02;
    let mut energy = [[0.0_f32; 4]; 2];
    for (mode, measurements) in energy.iter_mut().enumerate() {
        config.blooming_hdr.multiscale = mode == 1;
        h.bloom = shaders::merge_embedded_sources(&config, Vec::new())
            .into_iter()
            .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
        for (phase, measurement) in measurements.iter_mut().enumerate() {
            let mut input = vec![0x7F202020; 128 * 64];
            input[(32 + phase) * 128 + 64 + phase] = 0x7FFFFFFF;
            h.image(&input);
            h.frame(false, 1.0 / 60.0);
            let output = h.pixels();
            assert!(output.iter().all(|p| (p[3] - 127.0 / 255.0).abs() < 0.001));
            *measurement = output.iter().map(|p| p[0]).sum();
        }
    }
    assert!(
        energy[0][0] > 4.0 * energy[0][1],
        "fixture must expose a legacy phase-dependent response: {energy:?}"
    );
    let [first, ..] = energy[1];
    assert!(
        first > 1.0,
        "multiscale extraction lost the impulse: {energy:?}"
    );
    assert!(
        energy[1].iter().all(|e| (e - first).abs() < first * 0.025),
        "moving the donor changed glow energy: {energy:?}"
    );
}

#[test]
fn bloom_contract_multiscale_is_normalized_on_an_odd_image() {
    let mut h = Harness::new(73, 49, AdaptiveToneConfig::legacy_disabled());
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.multiscale = true;
    config.blooming_hdr.debug_bloom = true;
    config.blooming_hdr.dither = 0.0;
    h.image(&vec![0x7FC4BBA7; 73 * 49]);
    let mut levels = Vec::new();
    for (radius, wide) in [(0.5, 0.0), (2.8, 0.24), (7.0, 1.0)] {
        config.blooming_hdr.radius_pixels = radius;
        config.blooming_hdr.atmosphere = wide;
        h.bloom = shaders::merge_embedded_sources(&config, Vec::new())
            .into_iter()
            .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
        h.frame(false, 1.0 / 60.0);
        let output = h.pixels();
        let center = output[24 * 73 + 36];
        assert!(
            (0.05..0.95).contains(&center[0]),
            "fixture must exercise a non-clipped glow"
        );
        assert!(
            output
                .iter()
                .all(|p| p.iter().zip(center).all(|(a, b)| (a - b).abs() < 0.002)),
            "constant source changed at the image border for {radius}, {wide}"
        );
        levels.push(center[0]);
    }
    assert!(
        levels.iter().all(|v| (v - levels[0]).abs() < 0.002),
        "band mixing changed constant glow energy: {levels:?}"
    );

    // Exercise the same field through the real non-diagnostic writer and its
    // fixed tone variant. A constant moderate highlight must brighten, retain
    // its channel ordering, and keep the original alpha.
    h.option(
        "tone_mapper_mode",
        ShaderOptionValue::Integer(ToneMapperMode::Neutral.index()),
    );
    h.bloom = None;
    h.frame(false, 1.0 / 60.0);
    let baseline = h.pixels()[24 * 73 + 36];
    config.blooming_hdr.debug_bloom = false;
    h.bloom = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
    h.frame(false, 1.0 / 60.0);
    let composed = h.pixels()[24 * 73 + 36];
    assert!(
        composed[0] > baseline[0] + 0.002,
        "normal compose lost the multiscale glow"
    );
    assert!(composed[0] > composed[1] && composed[1] > composed[2]);
    assert_eq!(composed[3], baseline[3]);
}

#[test]
fn graded_colors_keep_hue_and_luminance_at_triple_saturation() {
    let mut h = Harness::new(64, 32, AdaptiveToneConfig::legacy_disabled());
    h.option("color_grading_enabled", ShaderOptionValue::Bool(true));
    for key in [
        "exposure",
        "contrast",
        "vibrance",
        "temperature",
        "tint",
        "black_fade",
        "highlight_rolloff",
    ] {
        h.option(key, ShaderOptionValue::Float(0.0));
    }
    h.option("strength", ShaderOptionValue::Float(1.0));
    let swatches = [0x7F807870, 0x7FC08040, 0x7F204080, 0x7F808080];
    h.image(&swatches.repeat(64 * 32 / 4));
    h.option("saturation", ShaderOptionValue::Float(1.0));
    h.frame(false, 1.0 / 60.0);
    let baseline = h.pixels();
    h.option("saturation", ShaderOptionValue::Float(3.0));
    h.frame(false, 1.0 / 60.0);
    let boosted = h.pixels();
    for (i, (&a, &b)) in baseline.iter().zip(&boosted).enumerate() {
        let chroma = |p: [f32; 4]| p[0] - p[2];
        assert!((luma(a) - luma(b)).abs() < 0.002, "{a:?} -> {b:?}");
        assert_eq!(a[3], b[3]);
        if i % 4 == 0 {
            assert!(
                (chroma(b) - 3.0 * chroma(a)).abs() < 0.002,
                "{a:?} -> {b:?}"
            );
        } else if i % 4 == 3 {
            assert_eq!(a, b);
        } else {
            assert!(chroma(b).abs() > chroma(a).abs());
            assert!(
                ((b[0] - b[1]) * chroma(a) - (a[0] - a[1]) * chroma(b)).abs() < 0.002,
                "{a:?} -> {b:?}"
            );
        }
    }
}

fn mojave_light_bands<const N: usize>(bands: [u32; N], inputs: &FrameInputs) -> [[f32; 3]; N] {
    mojave_light_sequence(bands, [inputs])[0]
}

fn grade_harness(width: u32, height: u32, lut_file: Option<&str>) -> Harness {
    let mut shipped: crate::config::PsychoGraphicsConfig =
        toml::from_str(include_str!("../../../../config/omv.toml")).unwrap();
    let effects = &mut shipped.graphics.embedded_effects;
    if let Some(file) = lut_file {
        effects.color_grade.lut_file_id = crate::luts::stable_file_id(file);
    }
    let mut h = Harness::new(width, height, shipped.graphics.adaptive_tone);
    h.lut = crate::luts::shipped_luts_for_test()
        .into_iter()
        .find(|lut| lut.id == effects.color_grade.lut_file_id);
    let lut = h.lut.as_ref().unwrap();
    for source in shaders::merge_embedded_sources_with_luts_and_adaptive(
        effects,
        &shipped.graphics.adaptive_tone,
        std::slice::from_ref(&lut.display_name),
        &[lut.id],
        Vec::new(),
    ) {
        match source.embedded_effect_kind() {
            Some(EmbeddedEffectKind::BloomingHdr) => h.bloom = Some(source),
            Some(EmbeddedEffectKind::ColorGrade) => h.source = source,
            _ => {}
        }
    }
    h
}

fn mojave_light_sequence<const N: usize, const F: usize>(
    bands: [u32; N],
    frames: [&FrameInputs; F],
) -> [[[f32; 3]; N]; F] {
    let mut h = grade_harness(N as u32 * 32, 64, Some(crate::luts::MOJAVE_LIGHT_FILE));
    // Average the inner 16x16 pixels of each band to exclude edge taps
    // and keep individual grain samples from deciding the grade's hue.
    let scanline = bands.map(|color| [color; 32]).concat();
    h.image(&scanline.repeat(64));
    frames.map(|inputs| {
        h.frame_with_inputs(false, 1.0 / 60.0, inputs, false);
        let pixels = h.pixels();
        std::array::from_fn(|band| {
            let mut rgb = [0.0; 3];
            for row in pixels.chunks_exact(scanline.len()).skip(24).take(16) {
                for pixel in &row[band * 32 + 8..band * 32 + 24] {
                    for i in 0..3 {
                        rgb[i] += pixel[i] * 255.0 / 256.0;
                    }
                }
            }
            rgb
        })
    })
}

pub(super) fn exterior_grade_frame(daylight: f32) -> FrameInputs {
    let mut frame = FrameInputs::default();
    frame.material_state.exterior_known = true;
    frame.material_state.is_exterior = true;
    // Only the native exterior and daylight fields feed final color.
    frame.sky = Some(crate::backend::NativeSkyFrame {
        sky_upper: [0.0; 3],
        sky_lower: [0.0; 3],
        horizon: [0.0; 3],
        sun_light: [0.0; 3],
        sun_disk: [0.0; 3],
        sun_direction: [0.0, 0.0, 1.0],
        daylight,
        game_hour: 0.0,
        is_exterior: true,
        reversed_depth: true,
    });
    frame
}

#[test]
fn multiscale_daylight_separates_clouds_from_emissive_white() {
    let mut h = Harness::new(128, 64, AdaptiveToneConfig::legacy_disabled());
    let shipped: crate::config::PsychoGraphicsConfig =
        toml::from_str(include_str!("../../../../config/omv.toml")).unwrap();
    let mut effects = shipped.graphics.embedded_effects;
    effects.blooming_hdr.debug_bloom = true;
    h.bloom = shaders::merge_embedded_sources(&effects, Vec::new())
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
    let mut input = vec![0xFFCCD7D2; 128 * 64];
    for row in input.chunks_exact_mut(128) {
        row[64..].fill(0xFFFFFFFF);
    }
    h.image(&input);
    let mut render = |frame| {
        h.frame_with_inputs(false, 1.0 / 60.0, &frame, false);
        h.pixels()
    };
    let day = render(exterior_grade_frame(1.0));
    let night = render(exterior_grade_frame(0.0));
    let mut interior = exterior_grade_frame(1.0);
    interior.material_state.is_exterior = false;
    assert!(
        render(interior) == night,
        "night and interior bloom diverged"
    );
    let mut unknown = exterior_grade_frame(1.0);
    unknown.material_state.exterior_known = false;
    assert!(
        render(unknown) == night,
        "unknown location had daylight bloom"
    );
    let mut missing = exterior_grade_frame(1.0);
    missing.sky = None;
    missing.sun.available = true;
    missing.sun.daylight = 1.0;
    assert!(render(missing) == night, "bloom followed the projected sun");
    let cloud = day[32 * 128 + 24][1];
    let white = day[32 * 128 + 104][1];
    assert!(white > 0.5 && cloud < white * 0.5, "{cloud} {white}");
}

#[test]
fn shipped_grade_matches_mojave_natural_across_environments() {
    let mut interior = FrameInputs::default();
    interior.material_state.exterior_known = true;
    interior.material_state.is_exterior = false;
    let frames = [
        exterior_grade_frame(1.0),
        exterior_grade_frame(0.0),
        interior,
    ];
    let render = |file| {
        let mut h = grade_harness(64, 32, file);
        let row = [0xFF0E1115, 0xFF313131, 0xFFCCD7D2, 0xFFFFE8A0]
            .map(|color| [color; 16])
            .concat();
        h.image(&row.repeat(32));
        frames.each_ref().map(|frame| {
            h.frame_with_inputs(false, 1.0 / 60.0, frame, false);
            h.pixels()
        })
    };
    let selected = render(Some("01_mojave_natural.cube"));
    let default = render(None);
    for (actual, expected) in default.iter().zip(&selected) {
        assert!(
            actual == expected,
            "default render differs from Mojave Natural"
        );
    }
}

#[test]
fn mojave_light_daylight_preserves_midtone_spacing_and_pale_sky_detail() {
    // Neutral Mojave Light lattice steps and the CloudyWeather1 daytime
    // lower/upper colors. These probe the display grade, not native HDR.
    let bands = [
        0xFF000000, 0xFF313131, 0xFF525252, 0xFF737373, 0xFFB5C9CC, 0xFFCCD7D2, 0xFF3A71B5,
        0xFFFFE099,
    ];
    let mut projected = exterior_grade_frame(1.0);
    projected.sun.available = true;
    projected.sun.daylight = 1.0;
    let mut missing = exterior_grade_frame(1.0);
    missing.sky = None;
    missing.sun.available = true;
    missing.sun.daylight = 1.0;
    // Compare projection changes on successive draws with resident resources.
    let mut missing_away = exterior_grade_frame(0.0);
    missing_away.sky = None;
    let [twilight, day, facing_sun, fallback, no_sky] = mojave_light_sequence(
        bands,
        [
            &exterior_grade_frame(0.5),
            &exterior_grade_frame(1.0),
            &projected,
            &missing_away,
            &missing,
        ],
    );
    assert_eq!(day, facing_sun);
    assert_eq!(fallback, no_sky);
    let [black, shade, lower, upper, horizon, cloud, blue, sun] = day;
    assert!(
        shade[1] - 49.0 <= (fallback[1][1] - 49.0) * 0.5 && upper[1] - lower[1] >= 26.0,
        "day {day:?}, twilight {twilight:?}, fallback {fallback:?}"
    );
    assert!(black.iter().all(|&v| v < 2.0) && shade[1] > 49.0);
    // Keep the gray steps at 82 and 115 close to their source brightness
    // while retaining some of the preset's shadow lift below them.
    assert!(
        shade[1] >= 55.0 && lower[1] >= 82.0 && upper[1] >= 110.0,
        "{day:?}"
    );
    for i in 1..=5 {
        assert!(day[i][1] < twilight[i][1] && twilight[i][1] < fallback[i][1]);
    }
    assert!(cloud[1] - horizon[1] >= 8.0 && cloud[1] < 215.0, "{day:?}");
    assert!(blue[0] < blue[1] && blue[1] < blue[2]);
    assert!(sun[0] > sun[1] && sun[1] > sun[2] && sun[0] < 255.0);
}

#[test]
fn mojave_light_night_keeps_unlit_rock_dark_after_adaptation() {
    // Controlled display inputs from the rail cut at 00:40. These are
    // sampled output colors, not a reconstruction of native lighting.
    let mut h = grade_harness(32, 32, Some(crate::luts::MOJAVE_LIGHT_FILE));
    let night = exterior_grade_frame(0.0);
    let frame = |h: &mut Harness, continuous| {
        h.frame_with_inputs(continuous, 1.0 / 20.0, &night, false);
    };
    let mean = |h: &Harness| h.pixels().into_iter().map(luma).sum::<f32>() * (255.0 / 1024.0);
    h.image(&[0xFF161A1E; 1024]); // ballast
    frame(&mut h, false);
    h.image(&[0xFF0E1115; 1024]); // shaded rock
    for _ in 0..20 {
        frame(&mut h, true);
    }
    let transient = h.history()[2];
    for _ in 0..300 {
        frame(&mut h, true);
    }
    let settled = mean(&h);
    let ev = h.history()[2];
    h.option("auto_exposure_enabled", ShaderOptionValue::Bool(false));
    frame(&mut h, false);
    let fixed = mean(&h);
    h.option("lut_enabled", ShaderOptionValue::Bool(false));
    frame(&mut h, false);
    let without_lut = mean(&h);
    assert!(transient < 0.0 && ev.abs() < 0.01);
    assert!((fixed - settled).abs() < 0.5);
    assert!(
        settled > without_lut && settled <= 1.5 * without_lut,
        "{settled} vs {without_lut}"
    );
}

#[test]
fn mojave_light_night_preserves_rail_detail_and_lamp_color() {
    // Dark rail, shaded rock, gravel, scrub, and the warm lamp control.
    let bands = [
        0xFF000000, 0xFF0A0C0F, 0xFF0E1115, 0xFF161A1E, 0xFF201F1C, 0xFFFFE8A0,
    ];
    let mut missing = exterior_grade_frame(0.0);
    missing.sky = None;
    let mut invalid = exterior_grade_frame(f32::NAN);
    invalid.sun.available = true;
    invalid.sun.daylight = 1.0;
    let [night, dawn, twilight, fallback, invalid_sky] = mojave_light_sequence(
        bands,
        [
            &exterior_grade_frame(0.0),
            &exterior_grade_frame(0.25),
            &exterior_grade_frame(0.5),
            &missing,
            &invalid,
        ],
    );
    assert_eq!(fallback, invalid_sky);
    assert!(night[0].iter().all(|&v| v < 2.0));
    for i in 1..=3 {
        assert!(night[i][1] < dawn[i][1] && dawn[i][1] < twilight[i][1]);
        assert!(night[i][1] <= 0.85 * fallback[i][1]);
        assert!(night[i][1] - night[i - 1][1] >= 5.0);
    }
    assert!(night[4][0] > night[4][2]);
    for i in 0..3 {
        assert!((night[5][i] - fallback[5][i]).abs() < 1.0);
    }
}

#[test]
fn mojave_light_interior_limits_shadow_lift_and_preserves_lamps() {
    let mut interior = exterior_grade_frame(1.0);
    interior.material_state.is_exterior = false;
    let mut unknown = exterior_grade_frame(1.0);
    unknown.material_state.exterior_known = false;
    unknown.material_state.is_exterior = false;
    // Keep the unadjusted exterior baseline independent of night grading.
    let mut outside = exterior_grade_frame(0.0);
    outside.sky = None;
    // Display probes from the tunnel ceiling, wall, walkway and fire.
    // The screenshot does not supply the pre-grade framebuffer.
    let bands = [
        0xFF000000, 0xFF0C0D10, 0xFF171922, 0xFF1D2029, 0xFF845640, 0xFFFFE8A0,
    ];
    // The cell state takes precedence over a lingering outdoor sky.
    let [outside, inside, unresolved, indoors_without_sky] = mojave_light_sequence(
        bands,
        [
            &outside,
            &interior,
            &unknown,
            &FrameInputs {
                material_state: interior.material_state,
                ..Default::default()
            },
        ],
    );
    assert_eq!(inside, indoors_without_sky);
    let [black, ceiling, wall, path, fire, lamp] = inside;
    assert!(black.iter().all(|&v| v < 2.0));
    assert!(ceiling[1] > 0.0 && wall[1] > ceiling[1] && path[1] > wall[1]);
    // Leave at least a quarter of the baseline shadow lift out of interiors.
    for i in 1..=3 {
        let source = ((bands[i] >> 8) & 255) as f32;
        let lift = inside[i][1] - source;
        assert!(unresolved[i][1] >= outside[i][1]);
        assert!(
            lift > 0.0 && lift <= 0.75 * (outside[i][1] - source),
            "{inside:?} vs {outside:?}"
        );
    }
    for color in [fire, lamp] {
        assert!(color[0] > color[1] && color[1] > color[2], "{color:?}");
    }
    for i in 0..3 {
        assert!(
            fire[i] >= 0.95 * outside[4][i],
            "{fire:?} vs {:?}",
            outside[4]
        );
        assert!(
            (lamp[i] - outside[5][i]).abs() < 1.0,
            "{lamp:?} vs {:?}",
            outside[5]
        );
    }
}

#[test]
fn mojave_light_separates_low_exterior_tones_without_lifting_black() {
    let mut exterior = FrameInputs::default();
    exterior.material_state = crate::backend::MaterialStateFrame {
        exterior_known: true,
        is_exterior: true,
    };
    // The first neutral lattice steps span the low code values of the
    // reported road and hills. These are display targets, not a scene replay.
    let bands = mojave_light_bands(
        [
            0xFF000000, 0xFF101010, 0xFF191919, 0xFF212121, 0xFF313131, 0xFF423A32, 0xFF203040,
            0xFFFFE8A0, 0xFF525252, 0xFF737373,
        ],
        &exterior,
    );
    let [
        black,
        low,
        road,
        hill,
        shade,
        warm,
        cool,
        lamp,
        lower_mid,
        upper_mid,
    ] = bands;
    // Keep at least 60% of a four-step midtone interval after the lift.
    assert!(
        upper_mid[1] - lower_mid[1] >= 20.0,
        "{lower_mid:?} {upper_mid:?}"
    );
    assert!(black.iter().all(|&v| v < 2.0), "{black:?}");
    assert!(road[1] >= 38.0 && shade[1] >= 70.0, "{road:?} {shade:?}");
    assert!(
        road[1] - low[1] >= 12.0 && hill[1] - road[1] >= 11.0,
        "{bands:?}"
    );
    assert!((3.0..=10.0).contains(&(shade[2] - shade[0])), "{shade:?}");
    assert!(warm[0] > warm[1] && warm[1] > warm[2], "{warm:?}");
    assert!(cool[2] > cool[1] && cool[1] > cool[0], "{cool:?}");
    assert!(
        lamp[0] < 255.0 && lamp[0] > lamp[1] && lamp[1] > lamp[2],
        "{lamp:?}"
    );
}

#[test]
fn mojave_light_preserves_dim_earth_and_foliage_under_cool_shade() {
    let mut exterior = FrameInputs::default();
    exterior.material_state = crate::backend::MaterialStateFrame {
        exterior_known: true,
        is_exterior: true,
    };
    exterior.sun.daylight = 0.0;
    // Close, low-chroma colors at the bottom of the display ramp.
    let bands = mojave_light_bands(
        [
            0xFF101010, 0xFF13110F, 0xFF10120F, 0xFF0E1114, 0xFF25211D, 0xFF201F1E,
        ],
        &exterior,
    );
    let [neutral, earth, foliage, cool, pool, stone] = bands;
    assert!(
        earth[0] - earth[2] >= 6.0 && foliage[1] - foliage[2] >= 4.0,
        "{bands:?}"
    );
    assert!(
        pool[0] - pool[2] >= 12.0 && stone[0] > stone[2],
        "{bands:?}"
    );
    assert!(cool[2] > cool[1] && cool[1] > cool[0]);
    assert!((neutral[2] - neutral[0]).abs() < 3.0, "{neutral:?}");
}

#[test]
fn mojave_light_limits_chroma_on_already_saturated_brick() {
    let mut exterior = FrameInputs::default();
    exterior.material_state = crate::backend::MaterialStateFrame {
        exterior_known: true,
        is_exterior: true,
    };
    exterior.sun.daylight = 0.0;
    let bands = mojave_light_bands([0xFF302010, 0xFF402818, 0xFF503020, 0xFF603828], &exterior);
    // Keep the warm hue and at least the original proportion of blue
    // after expanding luminance, including on the darkest brick.
    for (pixel, ratio) in
        bands
            .into_iter()
            .zip([16.0 / 48.0, 24.0 / 64.0, 32.0 / 80.0, 40.0 / 96.0])
    {
        assert!(pixel[0] > pixel[1] && pixel[1] > pixel[2]);
        assert!(pixel[2] / pixel[0] >= ratio, "{bands:?}");
    }
}

#[test]
fn mojave_light_preserves_olive_green_and_neutral_midtones() {
    // Olive is LUT grid point (9, 10, 5).
    let [olive, gray, shade, earth, sun] = mojave_light_bands(
        [0xFF4A5229, 0xFF808080, 0xFF212121, 0xFF392921, 0xFFE6AD84],
        &FrameInputs::default(),
    );
    assert!(
        olive[1] - olive[0] >= 8.0 && olive[1] - olive[2] >= 41.0,
        "{olive:?}"
    );
    for channel in gray {
        assert!((channel - gray[1]).abs() <= 2.0, "{gray:?}");
    }
    assert!(shade[2] >= shade[0] && shade[1] >= 33.0, "{shade:?}");
    for warm in [earth, sun] {
        assert!(
            warm[0] > warm[1] && warm[1] > warm[2] && warm[0] < 255.0,
            "{warm:?}"
        );
    }
}

#[test]
#[ignore = "process-wide fullscreen stream budget, run with --test-threads=1"]
fn warm_vertex_uploads_shipped_bloom() {
    use crate::render_state::{VERTEX_UPLOADS, release_fullscreen_stream};
    use std::sync::atomic::Ordering::Relaxed;
    let shipped: crate::config::PsychoGraphicsConfig =
        toml::from_str(include_str!("../../../../config/omv.toml")).unwrap();
    let mut h = Harness::new(96, 64, AdaptiveToneConfig::legacy_disabled());
    h.bloom = shaders::merge_embedded_sources(&shipped.graphics.embedded_effects, Vec::new())
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
    h.image(&vec![0x7FFFE8A0; 96 * 64]);
    release_fullscreen_stream();
    VERTEX_UPLOADS.store(0, Relaxed);
    h.frame(false, 1.0 / 60.0);
    let cold = VERTEX_UPLOADS.swap(0, Relaxed);
    let reference = h.pixels();
    h.frame(true, 1.0 / 60.0);
    let warm = VERTEX_UPLOADS.swap(0, Relaxed);
    assert_eq!(h.pixels(), reference);
    release_fullscreen_stream();
    h.frame(false, 1.0 / 60.0);
    assert_eq!(VERTEX_UPLOADS.load(Relaxed), cold);
    assert_eq!(h.pixels(), reference);
    assert!(cold > 0);
    assert_eq!(warm, 0, "cold uploads: {cold}");
}

#[test]
fn shipped_bloom_profile_adds_a_warm_halo_without_lifting_ambient_midtone() {
    let mut h = Harness::new(96, 64, AdaptiveToneConfig::legacy_disabled());
    let shipped: crate::config::PsychoGraphicsConfig =
        toml::from_str(include_str!("../../../../config/omv.toml")).unwrap();
    h.bloom = shaders::merge_embedded_sources(&shipped.graphics.embedded_effects, Vec::new())
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
    let mut input = vec![0x7F626262; 96 * 64];
    for row in input.chunks_exact_mut(96).skip(24).take(16) {
        row[40..56].fill(0x7FFFE8A0);
    }
    h.image(&input);
    h.frame(false, 1.0 / 60.0);
    let output = h.pixels();
    let midtone = 98.0 / 255.0;
    let colors = |x: usize| output[32 * 96 + x];
    let halo = colors(38);
    // The previous distributed look is the minimum local halo. Its
    // broad spill is the upper bound, even with the owner's stronger core.
    assert!(
        halo[0] > 0.4722 && colors(32)[0] < 0.397,
        "{halo:?}, {:?}",
        colors(32)
    );
    assert!(
        halo[0] > midtone + 0.015,
        "warm light produced no halo: {halo:?}"
    );
    assert!(
        halo[0] > halo[1] && halo[1] > halo[2],
        "halo lost its warm source color: {halo:?}"
    );
    assert!(
        (colors(24)[0] - midtone).abs() < 0.006,
        "glow lifted unrelated midtones"
    );
    assert!((halo[3] - 127.0 / 255.0).abs() < 0.001);
}

#[test]
fn bloom_debug_bypasses_final_noise_with_and_without_optics() {
    let mut h = Harness::new(65, 35, AdaptiveToneConfig::legacy_disabled());
    h.image(&vec![0x7FCACACA; 65 * 35]);
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.debug_bloom = true;
    h.bloom = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr));
    h.option("film_grain_enabled", ShaderOptionValue::Bool(true));
    h.frame(true, 1.0 / 60.0);
    let debug = h.pixels();
    h.option(
        "chromatic_aberration_enabled",
        ShaderOptionValue::Bool(true),
    );
    h.frame(true, 1.0 / 60.0);
    assert!(
        h.pixels() == debug,
        "the optical writer added noise to the Bloom debug bypass"
    );
}

#[test]
fn default_film_grain_is_subtle_and_unbiased_in_unorm8_output() {
    let mut h = Harness::new(257, 109, AdaptiveToneConfig::legacy_disabled());
    h.unorm_output();
    h.image(&vec![0x7F808080; 257 * 109]);
    h.option("film_grain_enabled", ShaderOptionValue::Bool(true));
    h.frame(true, 1.0 / 60.0);
    let plain = h.pixels();
    let delta: Vec<f32> = plain.iter().map(|p| p[0] * 255.0 - 128.0).collect();
    let rms = (delta.iter().map(|v| v * v).sum::<f32>() / delta.len() as f32).sqrt();
    let mean = delta.iter().sum::<f32>() / delta.len() as f32;
    assert!(
        (0.5..=1.1).contains(&rms),
        "default grain RMS = {rms} code values"
    );
    assert!(mean.abs() < 0.15, "default grain bias = {mean} code values");
    assert!(
        plain
            .iter()
            .all(|p| p[0] == p[1] && p[1] == p[2] && p[3] == 127.0 / 255.0)
    );
    h.option(
        "chromatic_aberration_enabled",
        ShaderOptionValue::Bool(true),
    );
    h.frame(true, 1.0 / 60.0);
    assert_eq!(
        h.pixels(),
        plain,
        "optical displacement altered output noise on flat input"
    );
}

#[test]
fn deferred_dither_retains_the_original_flatness_gate_and_alpha() {
    let mut h = Harness::new(257, 109, AdaptiveToneConfig::legacy_disabled());
    h.unorm_output();
    h.image(
        &(0..257 * 109)
            .map(|i| {
                if i % 257 < 128 {
                    0x7F333333
                } else {
                    0x7FCCCCCC
                }
            })
            .collect::<Vec<_>>(),
    );
    h.option("deband_enabled", ShaderOptionValue::Bool(true));
    h.frame(true, 1.0 / 60.0);
    let plain = h.pixels();
    h.option(
        "chromatic_aberration_enabled",
        ShaderOptionValue::Bool(true),
    );
    h.frame(true, 1.0 / 60.0);
    let optical = h.pixels();
    // Entire central onset region has zero optical offset, so both final
    // writers must emit the same edge-gated dither and preserve source alpha.
    for y in 40..70 {
        for x in 100..157 {
            assert_eq!(
                optical[y * 257 + x],
                plain[y * 257 + x],
                "dither gate changed at {x},{y}"
            );
        }
    }
    assert!(optical.iter().all(|p| p[3] == 127.0 / 255.0));
}

#[test]
fn finishing_keeps_monochrome_grain_monochrome_with_chromatic_aberration() {
    // The approved finishing contract adds display noise after channel
    // displacement. A neutral input isolates that contract without claiming
    // to reconstruct the owner's Capital Wasteland screenshots.
    let mut h = Harness::new(257, 109, AdaptiveToneConfig::legacy_disabled());
    h.unorm_output();
    h.image(&vec![0x7F606060; 257 * 109]);
    h.option("film_grain_enabled", ShaderOptionValue::Bool(true));
    h.option("film_grain", ShaderOptionValue::Float(0.3544631));
    h.option(
        "chromatic_aberration_enabled",
        ShaderOptionValue::Bool(true),
    );
    h.option("chromatic_aberration", ShaderOptionValue::Float(3.038874));
    h.frame(true, 1.0 / 60.0);
    let pixels = h.pixels();
    let coloured = pixels
        .iter()
        .filter(|p| p[0] != p[1] || p[1] != p[2])
        .count();
    assert_eq!(
        coloured, 0,
        "channel displacement coloured {coloured} grain pixels"
    );
    assert!(
        pixels
            .iter()
            .any(|p| (p[0] - 96.0 / 255.0).abs() > 1.0 / 255.0)
    );
    assert!(
        pixels
            .iter()
            .all(|p| (p[3] - 127.0 / 255.0).abs() < 1.0 / 255.0)
    );
}

#[test]
fn chromatic_aberration_preserves_the_central_subject() {
    let mut h = Harness::new(257, 109, AdaptiveToneConfig::legacy_disabled());
    h.unorm_output();
    let pixels: Vec<u32> = (0..257 * 109)
        .map(|i| {
            if i % 257 > 128 {
                0x7FCCCCCC
            } else {
                0x7F333333
            }
        })
        .collect();
    h.image(&pixels);
    h.option(
        "chromatic_aberration_enabled",
        ShaderOptionValue::Bool(true),
    );
    h.option("chromatic_aberration", ShaderOptionValue::Float(8.0));
    h.frame(true, 1.0 / 60.0);
    let output = h.pixels();
    for y in 40..70 {
        for x in 120..138 {
            let p = output[y * 257 + x];
            assert_eq!(p[0], p[1], "central red fringe at {x},{y}");
            assert_eq!(p[1], p[2], "central blue fringe at {x},{y}");
        }
    }
    assert!(
        output.iter().any(|p| p[0] != p[1] || p[1] != p[2]),
        "peripheral lens effect vanished"
    );
}

#[test]
fn first_person_companion_preserves_world_beyond_its_edge_footprint_and_alpha() {
    use crate::backend::DepthTexture;
    let mut h = Harness::new(73, 57, AdaptiveToneConfig::legacy_disabled());
    h.unorm_output();
    h.option("color_grading_enabled", ShaderOptionValue::Bool(true));
    for key in [
        "exposure",
        "contrast",
        "vibrance",
        "temperature",
        "tint",
        "black_fade",
        "highlight_rolloff",
    ] {
        h.option(key, ShaderOptionValue::Float(0.0));
    }
    h.option("saturation", ShaderOptionValue::Float(1.0));
    let input: Vec<u32> = (0..73 * 57)
        .map(|i| {
            let x = i % 73;
            let y = i / 73;
            let rgb = if x > y + 6 { 0x00CCCCCC } else { 0x00333333 };
            (((32 + (x + y) % 160) as u32) << 24) | rgb
        })
        .collect();
    h.image(&input);
    let depth = create_argb_texture(
        &h.owner.as_ref(),
        73,
        57,
        &(0..73 * 57)
            .map(|i| if i % 73 >= 36 { 0xFF808080 } else { 0xFF000000 })
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let mut frame = FrameInputs::default();
    frame.first_person_rendered = true;
    // This owned texture remains live through the production draw/readback.
    frame.depth.first_person_texture = DepthTexture::new(depth.as_raw_base_texture());
    h.frame_with_inputs(true, 1.0 / 60.0, &frame, false);
    let baseline = h.pixels();
    h.frame_with_inputs(true, 1.0 / 60.0, &frame, true);
    let resolved = h.pixels();
    let changed = resolved
        .iter()
        .zip(&baseline)
        .enumerate()
        .filter(|(i, (a, b))| i % 73 >= 36 && a[..3] != b[..3])
        .count();
    assert!(changed > 0, "first-person diagonal received no spatial AA");
    for (i, (actual, original)) in resolved.iter().zip(&baseline).enumerate() {
        assert_eq!(actual[3], original[3], "source alpha changed at {i}");
        if i % 73 < 35 {
            assert_eq!(actual, original, "world pixel changed at {i}");
        }
        assert!(
            actual
                .iter()
                .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
        );
    }
    frame.depth.first_person_texture = None;
    h.frame_with_inputs(true, 1.0 / 60.0, &frame, true);
    assert_eq!(
        h.pixels(),
        baseline,
        "missing coverage changed display color"
    );
    frame.depth.first_person_texture = DepthTexture::new(depth.as_raw_base_texture());
    h.option("color_grading_enabled", ShaderOptionValue::Bool(false));
    h.frame_with_inputs(true, 1.0 / 60.0, &frame, true);
    assert_eq!(
        h.pixels(),
        resolved,
        "AA depends on a creative grading family"
    );
}

#[test]
fn first_person_silhouette_filters_both_sides_with_a_bounded_footprint() {
    use crate::backend::DepthTexture;
    let mut h = Harness::new(73, 57, AdaptiveToneConfig::legacy_disabled());
    h.unorm_output();
    h.option("color_grading_enabled", ShaderOptionValue::Bool(true));
    for key in [
        "exposure",
        "contrast",
        "vibrance",
        "temperature",
        "tint",
        "black_fade",
        "highlight_rolloff",
    ] {
        h.option(key, ShaderOptionValue::Float(0.0));
    }
    h.option("saturation", ShaderOptionValue::Float(1.0));
    let width = 73usize;
    for (slope, offset) in [(0.2, 28.15), (0.45, 20.35), (0.8, 9.65)] {
        let inside = |x: f64, y: f64| x > offset + slope * y;
        let input: Vec<_> = (0..73 * 57)
            .map(|i| {
                if inside((i % width) as f64 + 0.5, (i / width) as f64 + 0.5) {
                    0x7F333333
                } else {
                    0x7FCCCCCC
                }
            })
            .collect();
        let mask: Vec<_> = (0..73 * 57)
            .map(|i| {
                if inside((i % width) as f64 + 0.5, (i / width) as f64 + 0.5) {
                    0xFF808080
                } else {
                    0xFF000000
                }
            })
            .collect();
        h.image(&input);
        let depth = create_argb_texture(&h.owner.as_ref(), 73, 57, &mask).unwrap();
        let mut frame = FrameInputs::default();
        frame.first_person_rendered = true;
        frame.depth.first_person_texture = DepthTexture::new(depth.as_raw_base_texture());
        h.frame_with_inputs(true, 1.0 / 60.0, &frame, false);
        let baseline = h.pixels();
        h.frame_with_inputs(true, 1.0 / 60.0, &frame, true);
        let resolved = h.pixels();
        let mut outside_changed = 0;
        let mut original_error = 0.0;
        let mut resolved_error = 0.0;
        for y in 4..53 {
            for x in 4..69 {
                let i = y * width + x;
                // Pixel area is an independent geometry oracle. It neither
                // calls nor duplicates FXAA; 16x16 coverage integrates the
                // explicitly authored silhouette inside the display pixel.
                let coverage = (0..256)
                    .filter(|s| {
                        inside(
                            x as f64 + (s % 16) as f64 / 16.0 + 0.03125,
                            y as f64 + (s / 16) as f64 / 16.0 + 0.03125,
                        )
                    })
                    .count() as f64
                    / 256.0;
                let reference = 0.8 - coverage * 0.6;
                original_error += (f64::from(baseline[i][0]) - reference).abs();
                resolved_error += (f64::from(resolved[i][0]) - reference).abs();
                assert_eq!(resolved[i][3], baseline[i][3]);
                if mask[i] == 0xFF000000 {
                    let touching = [i - 1, i + 1, i - width, i + width]
                        .into_iter()
                        .any(|n| mask[n] != 0xFF000000);
                    if touching {
                        outside_changed += usize::from(resolved[i] != baseline[i]);
                    } else {
                        assert_eq!(
                            resolved[i], baseline[i],
                            "AA escaped its one-pixel footprint"
                        );
                    }
                }
            }
        }
        assert!(
            outside_changed > 0,
            "only the covered side of the silhouette received AA"
        );
        assert!(
            resolved_error < original_error,
            "silhouette error grew: slope={slope}, original={original_error}, resolved={resolved_error}"
        );
    }
}

#[test]
fn colored_highlights_retain_detail_in_fixed_automatic_and_quantized_output() {
    let mut h = Harness::new(
        512,
        8,
        AdaptiveToneConfig {
            auto_exposure_enabled: false,
            ..AdaptiveToneConfig::default()
        },
    );
    for quantized in [false, true] {
        if quantized {
            h.unorm_output();
        }
        for mode in [ToneMapperMode::Neutral, ToneMapperMode::Automatic] {
            h.option("tone_mapper_mode", ShaderOptionValue::Integer(mode.index()));
            for color in [
                [0.25, 0.5, 1.0],
                [0.25, 1.0, 1.0],
                [1.0, 0.5, 0.25],
                [1.0; 3],
            ] {
                h.highlight_ramp(color, 1.0, 4.0);
                h.frame(false, 1.0 / 60.0);
                assert_highlight_detail(
                    &h.pixels(),
                    512,
                    &format!("initial {mode:?}, UNORM={quantized}, color={color:?}"),
                );
                for _ in 0..180 {
                    h.frame(true, 1.0 / 60.0);
                }
                let pixels = h.pixels();
                assert_highlight_detail(&pixels, 512, "settled response");
                if !quantized {
                    for p in &pixels {
                        assert!((p[1] / p[0] - color[1] / color[0]).abs() < 0.01);
                        assert!((p[2] / p[0] - color[2] / color[0]).abs() < 0.01);
                    }
                }
            }
        }
    }
}

#[test]
fn positive_analytic_contrast_retains_dark_texture_and_exact_black() {
    let mut h = Harness::new(256, 8, AdaptiveToneConfig::legacy_disabled());
    h.option("color_grading_enabled", ShaderOptionValue::Bool(true));
    h.option("strength", ShaderOptionValue::Float(1.0));
    for key in [
        "exposure",
        "vibrance",
        "temperature",
        "tint",
        "black_fade",
        "highlight_rolloff",
    ] {
        h.option(key, ShaderOptionValue::Float(0.0));
    }
    h.option("saturation", ShaderOptionValue::Float(1.0));
    h.image(
        &(0..256 * 8)
            .map(|i| 0xFF000000 | ((i % 256) as u32 * 0x010101))
            .collect::<Vec<_>>(),
    );
    for contrast in [0.045, 0.5] {
        h.option("contrast", ShaderOptionValue::Float(contrast));
        h.frame(false, 1.0 / 60.0);
        let image = h.pixels();
        assert_eq!(image[0], [0.0, 0.0, 0.0, 1.0], "contrast lifted black");
        // The disabled tone mapper intentionally clamps over-white contrast.
        // This boundary checks the shadow half; highlight shoulder behavior
        // has its own FP16/UNORM regressions below.
        for x in 1..128 {
            assert!(
                image[x][0] > image[x - 1][0],
                "contrast erased texture step {x}: {:?} -> {:?}",
                image[x - 1],
                image[x]
            );
        }
    }
}

#[test]
fn analytic_grading_preserves_over_white_detail_at_saved_and_full_strength() {
    let mut h = Harness::new(
        512,
        8,
        AdaptiveToneConfig {
            auto_exposure_enabled: false,
            ..AdaptiveToneConfig::default()
        },
    );
    h.highlight_ramp([1.0; 3], 1.0, 4.0);
    h.option("color_grading_enabled", ShaderOptionValue::Bool(true));
    for strength in [0.68, 1.0] {
        h.option("strength", ShaderOptionValue::Float(strength));
        h.frame(false, 1.0 / 60.0);
        assert_highlight_detail(&h.pixels(), 512, "analytic grading FP16");
    }
    h.unorm_output();
    h.frame(false, 1.0 / 60.0);
    assert_highlight_detail(&h.pixels(), 512, "analytic grading UNORM");
}

#[test]
fn display_luts_preserve_over_white_detail_at_full_lut_strength() {
    let mut h = Harness::new(
        512,
        8,
        AdaptiveToneConfig {
            auto_exposure_enabled: false,
            ..AdaptiveToneConfig::default()
        },
    );
    h.option("strength", ShaderOptionValue::Float(1.0));
    h.option("lut_enabled", ShaderOptionValue::Bool(true));
    h.option("lut_strength", ShaderOptionValue::Float(1.0));
    for name in ["00_neutral.cube", "01_mojave_natural.cube"] {
        h.lut = crate::luts::shipped_luts_for_test()
            .into_iter()
            .find(|lut| lut.file_name == name);
        assert!(h.lut.is_some());
        h.highlight_ramp([1.0; 3], 1.0, 4.0);
        h.frame(false, 1.0 / 60.0);
        assert_highlight_detail(&h.pixels(), 512, name);
    }
    h.unorm_output();
    h.frame(false, 1.0 / 60.0);
    assert_highlight_detail(&h.pixels(), 512, "Mojave Natural UNORM");
}

#[test]
fn highlights_beyond_old_table_domain_remain_ordered_and_match_fixed_mapping() {
    let mut h = Harness::new(
        512,
        8,
        AdaptiveToneConfig {
            tone_mapper_strength: 3.0,
            tone_mapper_mode: ToneMapperMode::Neutral,
            ..AdaptiveToneConfig::default()
        },
    );
    h.highlight_ramp([0.25, 0.5, 1.0], 4.0, 16.0);
    h.frame(false, 1.0 / 60.0);
    let filtered = h.pixels();
    assert_highlight_detail(&filtered, 512, "4..16 filtered FP16");
    h.option("auto_exposure_enabled", ShaderOptionValue::Bool(false));
    h.frame(false, 1.0 / 60.0);
    let fixed = h.pixels();
    assert_highlight_detail(&fixed, 512, "4..16 fixed FP16");
    for (a, b) in filtered.iter().zip(&fixed) {
        for c in 0..3 {
            assert!((a[c] - b[c]).abs() < 0.002);
        }
    }
    h.unorm_output();
    for mode in [ToneMapperMode::Neutral, ToneMapperMode::Automatic] {
        h.option("tone_mapper_mode", ShaderOptionValue::Integer(mode.index()));
        for frame in 0..180 {
            h.frame(frame != 0, 1.0 / 60.0);
        }
        assert_highlight_detail(&h.pixels(), 512, "4..16 UNORM");
    }
}

#[test]
fn active_highlights_preserve_sky_brightness_at_every_strength_and_coverage() {
    let mut h = Harness::new(
        64,
        64,
        AdaptiveToneConfig {
            auto_exposure_enabled: false,
            ..AdaptiveToneConfig::default()
        },
    );
    for strength in [0.1, 0.6761261, 1.0, 3.0] {
        h.option("tone_mapper_strength", ShaderOptionValue::Float(strength));
        let mut previous: Option<[f32; 4]> = None;
        for bright_rows in [1, 8, 16] {
            h.input = hlsl_input(
                &h.owner.as_ref(),
                64,
                64,
                b"float4 Coverage:register(c0);\
                  float4 Main(float2 uv:TEXCOORD0):COLOR0{\
                  float value=uv.y<Coverage.x?2.0:(uv.y<0.5?0.8:0.3);\
                  return float4(value.xxx,0.5);}",
                &[[bright_rows as f32 / 64.0, 0.0, 0.0, 0.0]],
            );
            for frame in 0..180 {
                h.frame(frame != 0, 1.0 / 60.0);
            }
            let output = h.pixels();
            let sky = output[64 * 24];
            let ground = output[64 * 48];
            assert!(h.history()[3] > 0.99);
            assert!(
                luma(sky) >= 0.8 - 1.0 / 255.0,
                "active shoulder dulled sky: {sky:?}"
            );
            assert!(luma(ground) < 0.3);
            assert!(luma(sky) / luma(ground) > 0.8 / 0.3);
            if let Some(old) = previous {
                assert!((old[0] - sky[0]).abs() < 0.001);
            }
            previous = Some(sky);
        }
    }
}

fn luma(pixel: [f32; 4]) -> f32 {
    pixel[0] * 0.2126 + pixel[1] * 0.7152 + pixel[2] * 0.0722
}

#[test]
fn mixed_views_retain_bright_sky_dark_ground_and_stable_tone() {
    let mut h = Harness::new(
        64,
        64,
        AdaptiveToneConfig {
            auto_exposure_enabled: false,
            tone_mapper_strength: 0.6761261,
            ..AdaptiveToneConfig::default()
        },
    );
    let mut previous: Option<(f32, f32)> = None;
    for sky_rows in [48, 32, 26] {
        let pixels: Vec<_> = (0..64 * 64)
            .map(|i| {
                if i / 64 < sky_rows {
                    0xFFCCCCCC
                } else {
                    0xFF4D4D4D
                }
            })
            .collect();
        h.image(&pixels);
        for frame in 0..360 {
            h.frame(frame != 0, 1.0 / 60.0);
        }
        let result = h.pixels();
        let sky = luma(result[0]);
        let ground = luma(*result.last().unwrap());
        assert!(
            sky >= 0.80 - 1.0 / 255.0,
            "sky became dull at {sky_rows}/64 coverage: {sky}"
        );
        assert!(ground < 77.0 / 255.0, "ground was lifted: {ground}");
        assert!(
            sky / ground > 204.0 / 77.0,
            "brightness separation was compressed"
        );
        if let Some((old_sky, old_ground)) = previous {
            assert!(
                (sky - old_sky).abs() < 2.0 / 255.0 && (ground - old_ground).abs() < 2.0 / 255.0,
                "sky occupancy changed the settled rendering"
            );
        }
        previous = Some((sky, ground));
    }
}

#[test]
fn horizon_crossing_old_sample_row_does_not_jump_meter() {
    let mut h = Harness::new(
        256,
        256,
        AdaptiveToneConfig {
            tone_mapper_mode: ToneMapperMode::Off,
            ..AdaptiveToneConfig::default()
        },
    );
    let mut means = Vec::new();
    for sky_rows in [95, 97] {
        let pixels: Vec<_> = (0..256 * 256)
            .map(|i| {
                if i / 256 < sky_rows {
                    0xFFCCCCCC
                } else {
                    0xFF333333
                }
            })
            .collect();
        h.image(&pixels);
        h.frame(false, 1.0 / 60.0);
        means.push(h.history()[1]);
    }
    assert!(
        (means[1] - means[0]).abs() < 0.10,
        "two rows of camera coverage caused a large exposure step: {means:?}"
    );
}

#[test]
fn looking_toward_ground_does_not_dim_existing_bright_surfaces() {
    for quantized in [false, true] {
        for (range, speed) in [(0.75, 1.0), (0.4189329, 0.4819511), (3.0, 1.0)] {
            let mut h = Harness::new(
                64,
                64,
                AdaptiveToneConfig {
                    exposure_range_ev: range,
                    adaptation_speed: speed,
                    tone_mapper_strength: 0.6761261,
                    ..AdaptiveToneConfig::default()
                },
            );
            if quantized {
                h.unorm_output();
            }
            let image = |sky_rows| {
                (0..64 * 64)
                    .map(|i| {
                        if i / 64 < sky_rows {
                            0xFFB3B3B3
                        } else {
                            0xFF4D4D4D
                        }
                    })
                    .collect::<Vec<_>>()
            };
            h.image(&image(48));
            h.frame(false, 1.0 / 60.0);
            let anchor = h.pixels()[0];
            for sky_rows in [26, 16, 8] {
                h.image(&image(sky_rows));
                let mut strongest_response = 0.0f32;
                for _ in 0..90 {
                    h.frame(true, 1.0 / 60.0);
                    let pixels = h.pixels();
                    strongest_response = strongest_response.min(h.history()[2]);
                    assert!(pixels.iter().flatten().all(|value| value.is_finite()));
                    assert!(
                        (luma(pixels[0]) - luma(anchor)).abs() < 2.0 / 255.0,
                        "ground coverage dimmed unchanged sky: rows={sky_rows}, range={range}, speed={speed}, quantized={quantized}, anchor={anchor:?}, sky={:?}, history={:?}",
                        pixels[0],
                        h.history()
                    );
                }
                assert!(
                    strongest_response < -0.035,
                    "fixture did not exercise negative adaptation: {strongest_response}"
                );
            }
        }
    }
}

#[test]
fn negative_adaptation_retains_bright_gradients_hue_and_dark_response() {
    for quantized in [false, true] {
        for mode in [
            ToneMapperMode::Off,
            ToneMapperMode::Neutral,
            ToneMapperMode::Automatic,
        ] {
            for strength in [0.0, 0.65, 3.0] {
                let mut h = Harness::new(
                    256,
                    32,
                    AdaptiveToneConfig {
                        exposure_range_ev: 3.0,
                        tone_mapper_mode: mode,
                        tone_mapper_strength: strength,
                        ..AdaptiveToneConfig::default()
                    },
                );
                if quantized {
                    h.unorm_output();
                }
                // The top strip contains an unchanged display gradient. Dark
                // ground below it drives strong negative temporal adaptation.
                let image: Vec<_> = (0..256 * 32)
                    .map(|i| {
                        let v = if i / 256 < 4 { i % 256 } else { 26 };
                        0x7F000000 | (v << 16) | (v << 8) | v
                    })
                    .collect();
                h.image(&image);
                h.frame(false, 1.0 / 60.0);
                let neutral = h.pixels();
                h.image(&vec![0x7FCCCCCC; 256 * 32]);
                h.frame(false, 1.0 / 60.0);
                h.image(&image);
                for _ in 0..30 {
                    h.frame(true, 1.0 / 60.0);
                }
                assert!(
                    h.history()[2] < -0.5,
                    "fixture did not exercise strong adaptation"
                );
                let active = h.pixels();
                for pair in active[..256].windows(2) {
                    assert!(
                        pair[1][0] >= pair[0][0],
                        "bright relief folded the response: {pair:?}"
                    );
                }
                // Protect the wider bright range, including less intense sky
                // and colored surfaces, without flattening its gradient.
                for index in 179..256 {
                    assert!(
                        (active[index][0] - neutral[index][0]).abs() < 2.0 / 255.0,
                        "bright gradient changed during negative adaptation: index={index}, active={:?}, neutral={:?}",
                        active[index],
                        neutral[index]
                    );
                }
                assert!(
                    active[77][0] < neutral[77][0] - 0.005,
                    "protection removed the dark adaptation response"
                );
                assert!(active.iter().all(|p| {
                    p.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v))
                        && (p[3] - 127.0 / 255.0).abs() < 0.001
                }));
            }
        }
    }
    // A channel peak, rather than luminance, owns the scalar display response.
    // Thus saturated bright artwork retains its color ratios as well as value.
    for color in [
        0x7FB3B3B3, 0x7FBFBFBF, 0x7FCC8050, 0x7F809ACC, 0x7FB38050, 0x7F809AB3,
    ] {
        let mut h = Harness::new(64, 64, AdaptiveToneConfig::default());
        h.image(&vec![color; 64 * 64]);
        h.frame(false, 1.0 / 60.0);
        let anchor = h.pixels()[0];
        let image: Vec<_> = (0..64 * 64)
            .map(|i| if i / 64 < 16 { color } else { 0x7F333333 })
            .collect();
        h.image(&image);
        for _ in 0..30 {
            h.frame(true, 1.0 / 60.0);
        }
        assert!(h.history()[2] < -0.1);
        let current = h.pixels()[0];
        for channel in 0..3 {
            assert!((current[channel] - anchor[channel]).abs() < 2.0 / 255.0);
        }
    }
}

#[test]
fn negative_adaptation_keeps_over_range_shoulder_and_sky_stable() {
    let mut h = Harness::new(64, 64, AdaptiveToneConfig::default());
    let fill = |h: &Harness, rows: f32| {
        hlsl_input(
            &h.owner.as_ref(),
            64,
            64,
            b"float4 Coverage:register(c0);float4 Main(float2 uv:TEXCOORD0):COLOR0{\
          float value=uv.y<0.0625?2.0:(uv.y<Coverage.x?0.8:0.3);\
          return float4(value.xxx,0.5);}",
            &[[rows / 64.0, 0.0, 0.0, 0.0]],
        )
    };
    h.input = fill(&h, 48.0);
    for frame in 0..180 {
        h.frame(frame != 0, 1.0 / 60.0);
    }
    let anchor = h.pixels();
    assert!(h.history()[3] > 0.99);
    for rows in [26.0, 16.0, 8.0] {
        h.input = fill(&h, rows);
        let mut most_negative = 0.0f32;
        for _ in 0..60 {
            h.frame(true, 1.0 / 60.0);
            most_negative = most_negative.min(h.history()[2]);
            assert!(
                h.history()[3] > 0.99,
                "negative gain released highlight headroom"
            );
            let pixels = h.pixels();
            for index in [0, 64 * 6] {
                assert!(
                    (pixels[index][0] - anchor[index][0]).abs() < 2.0 / 255.0,
                    "unchanged highlight changed with framing: rows={rows}, anchor={:?}, current={:?}",
                    anchor[index],
                    pixels[index]
                );
            }
        }
        assert!(most_negative < -0.035);
    }
}

#[test]
fn every_strength_is_monotonic_hue_safe_and_matches_fixed_fallback() {
    let mut h = Harness::new(256, 8, AdaptiveToneConfig::default());
    let gradient: Vec<_> = (0..256 * 8)
        .map(|i| {
            let v = i % 256;
            0x7F000000 | (v << 16) | (v << 8) | v
        })
        .collect();
    h.image(&gradient);
    for strength in [0.0, 0.1, 0.65, 1.0, 2.0, 3.0] {
        h.option("tone_mapper_strength", ShaderOptionValue::Float(strength));
        h.option(
            "tone_mapper_mode",
            ShaderOptionValue::Integer(ToneMapperMode::Neutral.index()),
        );
        // Active exposure with neutral mode must still apply the fixed curve.
        h.frame(false, 1.0 / 60.0);
        let adaptive = h.pixels();
        if strength > 0.0 {
            h.option("auto_exposure_enabled", ShaderOptionValue::Bool(false));
            h.frame(false, 1.0 / 60.0);
            let fixed = h.pixels();
            for (a, b) in adaptive.iter().zip(&fixed) {
                assert!(
                    (a[0] - b[0]).abs() < 0.002,
                    "filtered curve diverged from fixed at {strength}: {a:?} {b:?}"
                );
            }
            h.option("auto_exposure_enabled", ShaderOptionValue::Bool(true));
        }
        assert_eq!(adaptive[0][0], 0.0);
        for pair in adaptive[..256].windows(2) {
            assert!(
                pair[1][0] >= pair[0][0],
                "curve folded at strength {strength}: {pair:?}"
            );
        }
        for p in &adaptive {
            assert!(p.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v)));
            assert!((p[3] - 127.0 / 255.0).abs() < 0.001, "alpha changed");
        }
        if strength == 0.0 {
            assert!((adaptive[204][0] - 0.80).abs() < 0.001);
        } else {
            assert!(adaptive[77][0] < 77.0 / 255.0 && adaptive[204][0] > 0.80);
        }
    }
    h.option("tone_mapper_strength", ShaderOptionValue::Float(3.0));
    for argb in [0xFF99BBFF, 0xFFFF8844, 0xFF22FF33] {
        h.image(&vec![argb; 256 * 8]);
        h.frame(false, 1.0 / 60.0);
        let output = h.pixels()[0];
        let input = [
            (argb >> 16 & 255) as f32,
            (argb >> 8 & 255) as f32,
            (argb & 255) as f32,
        ];
        assert!((output[1] / output[0] - input[1] / input[0]).abs() < 0.01);
        assert!((output[2] / output[0] - input[2] / input[0]).abs() < 0.01);
    }
}

#[test]
fn exposure_history_is_bounded_converges_and_survives_black_and_gaps() {
    let mut h = Harness::new(32, 32, AdaptiveToneConfig::default());
    let mut at_one_second = Vec::new();
    for hz in [30, 60, 120, 144] {
        h.image(&vec![0xFF4D4D4D; 32 * 32]);
        h.frame(false, 1.0 / hz as f32);
        assert_eq!(h.history()[2], 0.0, "first image must seed neutrally");
        h.image(&vec![0xFFCCCCCC; 32 * 32]);
        for _ in 0..hz {
            h.frame(true, 1.0 / hz as f32);
        }
        let ev = h.history()[2];
        assert!(ev > 0.0 && ev <= 0.75, "unexpected bright transition: {ev}");
        at_one_second.push(ev);
        for _ in 0..hz * 14 {
            h.frame(true, 1.0 / hz as f32);
        }
        assert!(
            h.history()[2].abs() < 0.01,
            "settled view retained exposure: {:?}",
            h.history()
        );
        h.image(&vec![0xFF4D4D4D; 32 * 32]);
        for _ in 0..hz {
            h.frame(true, 1.0 / hz as f32);
        }
        assert!(h.history()[2] < 0.0 && h.history()[2] >= -0.75);
        let held = h.history();
        h.image(&vec![0xFF000000; 32 * 32]);
        h.frame(true, 1.0 / hz as f32);
        assert_eq!(&h.history()[1..], &held[1..]);
        assert_eq!(h.pixels()[0][0], 0.0);
        h.frame(false, 1.0 / hz as f32);
        assert_eq!(h.history()[2], 0.0);
        h.image(&vec![0xFF808080; 32 * 32]);
        h.frame(true, 1.0 / hz as f32);
        assert_eq!(h.history()[2], 0.0, "black/gap seeded stale adaptation");
    }
    let low = at_one_second.iter().copied().fold(f32::INFINITY, f32::min);
    let high = at_one_second
        .iter()
        .copied()
        .fold(f32::NEG_INFINITY, f32::max);
    assert!(
        high - low < 0.03,
        "frame-rate dependent exposure: {at_one_second:?}"
    );
}

#[test]
fn saved_slow_speed_settles_to_neutral_in_dark_views() {
    let mut h = Harness::new(
        32,
        32,
        AdaptiveToneConfig {
            exposure_range_ev: 0.4189329,
            adaptation_speed: 0.4819511,
            ..AdaptiveToneConfig::default()
        },
    );
    for speed in [0.4819511, 0.1, 4.0] {
        h.option("adaptation_speed", ShaderOptionValue::Float(speed));
        h.image(&vec![0xFFCCCCCC; 32 * 32]);
        h.frame(false, 1.0 / 60.0);
        h.image(&vec![0xFF333333; 32 * 32]);
        for _ in 0..(60.0 * 22.0 / speed) as u32 {
            h.frame(true, 1.0 / 60.0);
        }
        assert!(
            h.history()[2].abs() < 0.01,
            "FP16 history left a persistent correction at speed {speed}: {:?}",
            h.history()
        );
    }
}

#[test]
fn over_range_highlights_drive_only_shoulder_and_release_smoothly() {
    let mut h = Harness::new(
        64,
        32,
        AdaptiveToneConfig {
            auto_exposure_enabled: false,
            ..AdaptiveToneConfig::default()
        },
    );
    // FP16 render target is a real production input format. Populate the input
    // with a compiled constant shader to exercise values beyond UNORM8 white.
    let device = h.owner.as_ref();
    h.input = device
        .create_render_target_texture(64, 32, D3DFMT_A16B16G16R16F)
        .unwrap();
    let fill = device.create_pixel_shader(&shaders::compile_hlsl_source_target(
        "adaptive_test_input.hlsl", b"float4 Value:register(c0); float4 Main(float2 uv:TEXCOORD0):COLOR0{return Value;}", "ps_3_0",
    ).unwrap()).unwrap();
    let fill_input = |h: &Harness, value: f32| {
        let device = h.owner.as_ref();
        bind_pipeline_state(&device).unwrap();
        device.clear_texture(7).unwrap();
        bind_target(
            &device,
            &h.input.surface_level(0).unwrap(),
            64,
            32,
            RenderTargetSlots::query(&device).unwrap(),
        )
        .unwrap();
        device.set_pixel_shader(&fill).unwrap();
        device
            .set_pixel_shader_constant_f(0, &[[value, value, value, 1.0]])
            .unwrap();
        device.begin_scene().unwrap();
        draw_quad(&device, 64, 32).unwrap();
        device.end_scene().unwrap();
    };
    fill_input(&h, 0.8);
    h.frame(false, 1.0 / 60.0);
    fill_input(&h, 1.5);
    h.frame(true, 1.0 / 60.0);
    let onset = h.history()[3];
    assert!(onset > 0.0 && onset < 0.1);
    for _ in 0..180 {
        h.frame(true, 1.0 / 60.0);
    }
    let settled = h.history()[3];
    assert!(settled > 0.45 && settled < 0.55);
    let pixel = h.pixels()[0];
    assert!(
        pixel[0] > 0.9 && pixel[0] < 1.0,
        "over-white detail clipped: {pixel:?}"
    );
    fill_input(&h, 0.8);
    h.frame(true, 1.0 / 60.0);
    let release = h.history()[3];
    assert!(release < settled && release > settled - 0.02);
    for _ in 0..600 {
        h.frame(true, 1.0 / 60.0);
    }
    assert!(h.history()[3] < 0.001);
    assert!(h.pixels()[0][0] >= 0.8);
}

#[test]
fn bloom_and_creative_finishing_remain_bounded_and_independent() {
    let mut h = Harness::new(
        65,
        35,
        AdaptiveToneConfig {
            auto_exposure_enabled: false,
            ..AdaptiveToneConfig::default()
        },
    );
    let mut config = EmbeddedEffectsConfig::default();
    config.blooming_hdr.bloom_intensity = 1.5;
    config.blooming_hdr.highlight_shoulder = 0.0;
    config.blooming_hdr.bright_threshold = 0.4;
    config.blooming_hdr.dither = 0.0;
    let mut bloom = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .find(|s| s.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr))
        .unwrap();
    bloom.enabled = true;
    h.bloom = Some(bloom);
    // Actual extraction, blur and composition create the over-range input.
    h.image(&vec![0xFFFFFFFF; 65 * 35]);
    for frame in 0..180 {
        h.frame(frame != 0, 1.0 / 60.0);
    }
    assert!(
        h.history()[3] > 0.0,
        "Bloom failed to engage automatic headroom"
    );
    let output = h.pixels();
    assert!(output.iter().all(|p| p[0] > 0.9 && p[0] < 1.0));

    h.lut = crate::luts::shipped_luts_for_test().into_iter().next();
    h.option("lut_enabled", ShaderOptionValue::Bool(true));
    h.option("color_grading_enabled", ShaderOptionValue::Bool(true));
    h.option("halation_enabled", ShaderOptionValue::Bool(true));
    h.option("vignette_enabled", ShaderOptionValue::Bool(true));
    let mut pixels = vec![0xFF4D4D4D; 65 * 35];
    pixels[..65 * 14].fill(0xFFCCCCCC);
    h.image(&pixels);
    h.frame(false, 1.0 / 60.0);
    let graded = h.pixels();
    assert!(
        graded
            .iter()
            .flatten()
            .all(|v| v.is_finite() && (0.0..=1.0).contains(v))
    );
    assert!(luma(graded[32]) > luma(graded[65 * 34 + 32]));
    h.bloom = None;
    h.option("strength", ShaderOptionValue::Float(0.0));
    h.frame(false, 1.0 / 60.0);
    let independent = h.pixels();
    assert!(luma(independent[32]) > 0.8 && luma(independent[65 * 34 + 32]) < 77.0 / 255.0);
    // Unsupported adaptation falls back to the same fixed curve, with creative
    // grading still independently disabled. Exercise the actual fallback route.
    h.effect.adaptive_pipeline = None;
    h.frame(false, 1.0 / 60.0);
    let fallback = h.pixels();
    for (a, b) in independent.iter().zip(&fallback) {
        assert!((a[0] - b[0]).abs() < 0.002);
    }
}

#[test]
fn disabled_path_allocates_no_meter_and_resize_restarts_neutrally() {
    let mut h = Harness::new(
        32,
        32,
        AdaptiveToneConfig {
            auto_exposure_enabled: false,
            tone_mapper_mode: ToneMapperMode::Off,
            ..AdaptiveToneConfig::default()
        },
    );
    let surface = h.output.surface_level(0).unwrap();
    assert!(
        !h.effect
            .draw(
                &h.owner.as_ref(),
                &surface,
                &surface.desc().unwrap(),
                &FrameInputs::default(),
                None,
                Some(&h.source),
                None,
                &h.input,
                0,
                1.0 / 60.0,
                false,
                false
            )
            .unwrap()
    );
    assert!(h.effect.adaptive_history.is_none());
    assert!(
        h.effect
            .adaptive_pipeline
            .as_ref()
            .unwrap()
            .resources
            .targets
            .is_none()
    );
    h.option("auto_exposure_enabled", ShaderOptionValue::Bool(true));
    h.image(&vec![0xFF333333; 32 * 32]);
    h.frame(false, 1.0 / 60.0);
    h.image(&vec![0xFFCCCCCC; 32 * 32]);
    for _ in 0..20 {
        h.frame(true, 1.0 / 60.0);
    }
    assert!(h.history()[2] > 0.0);
    let device = h.owner.as_ref();
    h.width = 33;
    h.height = 17;
    h.input = create_argb_texture(&device, 33, 17, &vec![0xFF4D4D4D; 33 * 17]).unwrap();
    h.output = device
        .create_render_target_texture(33, 17, D3DFMT_A16B16G16R16F)
        .unwrap();
    h.readback = device
        .create_system_memory_surface(33, 17, D3DFMT_A16B16G16R16F)
        .unwrap();
    h.frame(true, 1.0 / 60.0);
    assert_eq!(h.history()[2], 0.0);
    assert!((h.pixels()[0][0] - 77.0 / 255.0).abs() < 0.001);
}

#[test]
fn over_range_ramp_retains_detail_through_full_response_domain() {
    let mut h = Harness::new(512, 8, AdaptiveToneConfig::default());
    let device = h.owner.as_ref();
    h.input = device
        .create_render_target_texture(512, 8, D3DFMT_A16B16G16R16F)
        .unwrap();
    let fill = device
        .create_pixel_shader(
            &shaders::compile_hlsl_source_target(
                "adaptive_test_ramp.hlsl",
                b"float4 Main(float2 uv:TEXCOORD0):COLOR0{return float4((uv.x*4.0).xxx,1.0);}",
                "ps_3_0",
            )
            .unwrap(),
        )
        .unwrap();
    bind_pipeline_state(&device).unwrap();
    bind_target(
        &device,
        &h.input.surface_level(0).unwrap(),
        512,
        8,
        RenderTargetSlots::query(&device).unwrap(),
    )
    .unwrap();
    device.set_pixel_shader(&fill).unwrap();
    device.begin_scene().unwrap();
    draw_quad(&device, 512, 8).unwrap();
    device.end_scene().unwrap();
    for strength in [0.0001, 0.1, 0.65, 1.0, 2.0, 3.0] {
        h.option("tone_mapper_strength", ShaderOptionValue::Float(strength));
        h.option(
            "tone_mapper_mode",
            ShaderOptionValue::Integer(ToneMapperMode::Neutral.index()),
        );
        h.option("auto_exposure_enabled", ShaderOptionValue::Bool(true));
        h.frame(false, 1.0 / 60.0);
        let automatic = h.pixels();
        h.option("auto_exposure_enabled", ShaderOptionValue::Bool(false));
        h.frame(false, 1.0 / 60.0);
        let fixed = h.pixels();
        for pair in automatic[..512].windows(2) {
            assert!(
                pair[1][0] + 0.001 >= pair[0][0],
                "over-range curve folded at {strength}: {pair:?}"
            );
        }
        for (a, b) in automatic.iter().zip(&fixed) {
            assert!(a.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v)));
            assert!(
                (a[0] - b[0]).abs() < 0.002,
                "over-range lookup error at {strength}: {a:?} {b:?}"
            );
        }
        if strength >= 0.1 {
            assert!(
                automatic[127][0] < automatic[255][0] && automatic[255][0] < automatic[511][0],
                "highlight levels collapsed at {strength}"
            );
        }
    }
}
