//! DOF shader compilation, work budgets, and reconstruction regressions.

use super::{
    COC_SHADER, DILATE_SHADER, FAR_GATHER_SHADER, FOCUS_SHADER, NEAR_GATHER_SHADER,
    NEAR_SMOOTH_SHADER, NEAR_TILE_SHADER, PREFILTER_SHADER, compose_shader_source,
    gather_shader_source, layer_aware_source, soft_filter_shader_source,
};

fn bilinear_sample(image: &[[f32; 5]; 4], x: f32, y: f32) -> f32 {
    let x = x.clamp(0.0, 4.0);
    let y = y.clamp(0.0, 3.0);
    let x0 = x.floor() as usize;
    let y0 = y.floor() as usize;
    let x1 = (x0 + 1).min(4);
    let y1 = (y0 + 1).min(3);
    let fx = x - x0 as f32;
    let fy = y - y0 as f32;
    let top = image[y0][x0] + (image[y0][x1] - image[y0][x0]) * fx;
    let bottom = image[y1][x0] + (image[y1][x1] - image[y1][x0]) * fx;
    top + (bottom - top) * fy
}

fn collapsed_axis(coordinate: f32) -> [(f32, f32); 2] {
    let base = coordinate.floor();
    let phase = (coordinate - base).clamp(0.0, 1.0);
    let low_weight = 0.75 - phase * 0.5;
    let high_weight = 0.25 + phase * 0.5;
    [
        (base - 1.0 + (0.5 - phase * 0.25) / low_weight, low_weight),
        (base + 1.0 + (phase * 0.25) / high_weight, high_weight),
    ]
}

fn original_near_kernel(image: &[[f32; 5]; 4], x: f32, y: f32) -> f32 {
    let weights = [0.25, 0.5, 0.25];
    let mut result = 0.0;
    for (row, y_weight) in weights.into_iter().enumerate() {
        for (column, x_weight) in weights.into_iter().enumerate() {
            result += bilinear_sample(image, x + column as f32 - 1.0, y + row as f32 - 1.0)
                * x_weight
                * y_weight;
        }
    }
    result
}

fn collapsed_near_kernel(image: &[[f32; 5]; 4], x: f32, y: f32) -> f32 {
    let mut result = 0.0;
    for (sample_y, y_weight) in collapsed_axis(y) {
        for (sample_x, x_weight) in collapsed_axis(x) {
            result += bilinear_sample(image, sample_x, sample_y) * x_weight * y_weight;
        }
    }
    result
}

fn shader_metrics(name: &str, source: &[u8]) -> (usize, usize) {
    const COMMENT: u16 = 0xfffe;
    const END: u16 = 0xffff;
    const TEXLD: u16 = 66;
    const TEXLDD: u16 = 93;
    const TEXLDL: u16 = 95;
    let bytecode = crate::shaders::compile_hlsl_source_target(name, source, "ps_3_0")
        .expect("DOF shader bytecode");
    assert_eq!(bytecode[0], 0xffff_0300);
    let mut instructions = 0;
    let mut textures = 0;
    let mut offset = 1usize;
    while offset < bytecode.len() {
        let token = bytecode[offset];
        let opcode = token as u16;
        if opcode == END {
            return (instructions, textures);
        }
        if opcode == COMMENT {
            offset += 1 + ((token >> 16) & 0x7fff) as usize;
            continue;
        }
        instructions += 1;
        textures += usize::from(matches!(opcode, TEXLD | TEXLDD | TEXLDL));
        offset += 1 + ((token >> 24) & 0x0f) as usize;
    }
    panic!("DOF shader bytecode has no END token");
}

#[test]
fn all_depth_of_field_shader_variants_compile() {
    for (name, source) in [
        ("dof_focus.hlsl", FOCUS_SHADER),
        ("dof_coc.hlsl", COC_SHADER),
        ("dof_prefilter.hlsl", PREFILTER_SHADER),
        ("dof_near_tile.hlsl", NEAR_TILE_SHADER),
        ("dof_near_dilate.hlsl", DILATE_SHADER),
        ("dof_near_smooth.hlsl", NEAR_SMOOTH_SHADER),
    ] {
        crate::shaders::assert_hlsl_compiles(name, source, "ps_3_0");
    }

    for (name, source, work) in [
        (
            "dof_far_gather.hlsl",
            FAR_GATHER_SHADER,
            // Legacy kernels now exclude protected centers and donors.
            [(280, 234, 26, 13), (500, 425, 50, 25), (715, 615, 74, 37)],
        ),
        (
            "dof_near_gather.hlsl",
            NEAR_GATHER_SHADER,
            // The two extra texture sites execute at most four times in the
            // small-footprint loop. The wide gather is skipped below 2 px.
            [(268, 250, 29, 29), (432, 396, 53, 53), (600, 548, 77, 77)],
        ),
    ] {
        for (tap_count, (round_budget, soft_budget, legacy_reads, layer_reads)) in
            [12, 24, 36].into_iter().zip(work)
        {
            for (soft, budget) in [(false, round_budget), (true, soft_budget)] {
                let variant = gather_shader_source(source, tap_count, soft);
                let layers = layer_aware_source(&variant);
                for (source, expected_reads) in [(&variant, legacy_reads), (&layers, layer_reads)] {
                    let (instructions, textures) = shader_metrics(name, source);
                    assert!(
                        instructions <= budget,
                        "{name} ({tap_count}, soft={soft}, reads={expected_reads}): {instructions} instructions, limit {budget}"
                    );
                    assert_eq!(
                        textures, expected_reads,
                        "{name} ({tap_count}, soft={soft}) texture work"
                    );
                }
            }
        }
    }

    for tap_count in [5, 9, 13] {
        for near in [false, true] {
            let variant = soft_filter_shader_source(tap_count, near);
            crate::shaders::assert_hlsl_compiles(
                &format!(
                    "dof_soft_filter.hlsl:{tap_count}:{}",
                    if near { "near" } else { "far" }
                ),
                &variant,
                "ps_3_0",
            );
        }
    }

    for high_quality in [false, true] {
        let variant = compose_shader_source(high_quality);
        crate::shaders::assert_hlsl_compiles(
            if high_quality {
                "dof_compose.hlsl:high"
            } else {
                "dof_compose.hlsl:balanced"
            },
            &variant,
            "ps_3_0",
        );
    }
}

#[test]
fn four_sample_near_upsample_matches_the_original_nine_sample_kernel() {
    let image = [
        [0.0, 0.1, 0.8, 0.3, 1.0],
        [0.9, 0.2, 0.4, 0.7, 0.1],
        [0.3, 1.0, 0.0, 0.6, 0.5],
        [0.8, 0.4, 0.9, 0.2, 0.7],
    ];
    for y in [-0.25, 0.0, 0.25, 0.75, 1.5, 2.25, 3.0, 3.25] {
        for x in [-0.25, 0.0, 0.25, 0.75, 1.5, 2.25, 3.75, 4.0, 4.25] {
            let original = original_near_kernel(&image, x, y);
            let collapsed = collapsed_near_kernel(&image, x, y);
            assert!(
                (original - collapsed).abs() <= 1.0e-5,
                "kernel mismatch at ({x}, {y}): original={original}, collapsed={collapsed}"
            );
        }
    }
}

#[test]
fn gathers_preserve_near_far_and_border_pixels_at_each_quality() {
    use super::*;
    use crate::backend::{CameraFrame, DepthFrame, DepthImageFrame, DepthProjectionFrame};
    use libpsycho::os::windows::{
        directx9::{D3DDEVTYPE_HAL, create_direct3d9},
        winapi::get_desktop_window,
    };

    let width = 159;
    let height = 107;
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), width, height, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let source = device
        .create_dynamic_rgba32f_texture(width, height)
        .unwrap();
    let depth = device
        .create_dynamic_rgba32f_texture(width, height)
        .unwrap();
    let mut color_pixels = Vec::new();
    let mut depth_pixels = Vec::new();
    let camera = CameraFrame {
        near_z: 5.0,
        far_z: 200_000.0,
        available: true,
        ..Default::default()
    };
    for y in 0..height {
        for x in 0..width {
            color_pixels.push([
                (x % 9) as f32 / 8.0,
                (y % 7) as f32 / 6.0,
                ((x + 3 * y) % 11) as f32 / 10.0,
                0.625,
            ]);
            let view_depth = match (x / 12 + y / 19) % 5 {
                0 => 250.0,
                1 => 420.0,
                2 => 800.0,
                3 => 1500.0,
                _ => 20_000.0,
            };
            let raw = (camera.near_z * camera.far_z / view_depth - camera.near_z)
                / (camera.far_z - camera.near_z);
            depth_pixels.push([raw; 4]);
        }
    }
    source.write_discard(&color_pixels).unwrap();
    depth.write_discard(&depth_pixels).unwrap();
    let inputs = FrameInputs {
        camera,
        depth: DepthFrame {
            texture: DepthTexture::new(depth.texture().as_raw_base_texture()),
            world_projection: DepthProjectionFrame {
                camera,
                reversed_depth: Some(true),
                image: DepthImageFrame {
                    sampled_extent: [width, height],
                    viewport: [0, 0, width as u16, height as u16],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let output = EffectTarget::create(&device, width, height, D3DFMT_A16B16G16R16F).unwrap();
    let desc = output.surface.desc().unwrap();
    let staging = device
        .create_system_memory_surface(width, height, desc.Format)
        .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let mut effect = loop {
        if let Some(effect) = DepthOfFieldEffect::create(&device).unwrap() {
            break effect;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "DOF compilation timed out"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    };

    let mut config = DepthOfFieldConfig {
        focus_mode: DofFocusMode::Manual,
        respect_vanilla_dof: false,
        manual_focus_distance: 800.0,
        focus_range: 0.55,
        far_focus_range: 0.70,
        near_strength: 0.35,
        far_strength: 0.25,
        near_radius_pixels: 180.0,
        far_radius_pixels: 220.0,
        distant_blur_strength: 0.25,
        distant_blur_end: 55_172.29,
        sky_blur_strength: 0.05,
        softness: 0.9517241,
        ..Default::default()
    };
    // Red-channel probes captured from the previous shipped gather shaders.
    // The four probes cover near blur, focus, far blur, and an odd-size border.
    for (quality, style, expected) in [
        (
            DofQuality::Balanced,
            DofBlurStyle::Round,
            [0.2020, 0.8628, 0.2539, 0.6201],
        ),
        (
            DofQuality::Balanced,
            DofBlurStyle::Soft,
            [0.2395, 0.8589, 0.2727, 0.6216],
        ),
        (
            DofQuality::High,
            DofBlurStyle::Round,
            [0.2207, 0.8623, 0.2634, 0.6182],
        ),
        (
            DofQuality::High,
            DofBlurStyle::Soft,
            [0.2566, 0.8594, 0.2854, 0.6201],
        ),
        (
            DofQuality::Ultra,
            DofBlurStyle::Round,
            [0.2268, 0.8623, 0.2639, 0.6177],
        ),
        (
            DofQuality::Ultra,
            DofBlurStyle::Soft,
            [0.2537, 0.8608, 0.2844, 0.6191],
        ),
    ] {
        config.quality = quality;
        config.blur_style = style;
        device.begin_scene().unwrap();
        let drew = effect
            .draw(
                &device,
                &output.surface,
                &desc,
                &inputs,
                config,
                source.texture(),
                1,
                1.0 / 60.0,
                false,
                false,
                ViewmodelFocus::Unprotected,
                DofImage {
                    origin: [0; 2],
                    extent: [width, height],
                    attachment_extent: [width, height],
                },
            )
            .unwrap();
        assert!(drew);
        device.end_scene().unwrap();
        device
            .copy_render_target_data(&output.surface, &staging)
            .unwrap();
        let pixels = staging.read_rgba16f().unwrap();
        assert!(
            pixels
                .iter()
                .all(|p| p[3] == 0.625 && p.iter().all(|v| v.is_finite()))
        );
        for ((x, y), reference) in [(1, 3), (25, 17), (38, 8), (158, 105)]
            .into_iter()
            .zip(expected)
        {
            let actual = pixels[y * width as usize + x][0];
            assert!(
                (actual - reference).abs() <= 0.002,
                "{quality:?} {style:?} {x},{y}: {actual} vs {reference}"
            );
        }
    }
}

#[test]
fn optimized_dof_variants_stay_within_production_work_budgets() {
    for (name, source, instruction_budget, texture_budget) in [
        ("dof_focus.hlsl", FOCUS_SHADER.to_vec(), 480, 11),
        // A jittered or rescaled color footprint can read three additional
        // world depths. One-to-one CoC and ADS retain their original reads.
        ("dof_coc.hlsl", COC_SHADER.to_vec(), 228, 6),
        (
            "dof_prefilter:layers",
            layer_aware_source(PREFILTER_SHADER),
            110,
            9,
        ),
        (
            "dof_soft_filter:ultra:far",
            soft_filter_shader_source(13, false),
            232,
            13,
        ),
        (
            "dof_soft_filter:ultra:near",
            soft_filter_shader_source(13, true),
            92,
            14,
        ),
        ("dof_near_dilate", DILATE_SHADER.to_vec(), 48, 3),
        ("dof_near_smooth", NEAR_SMOOTH_SHADER.to_vec(), 53, 5),
        // Two texture instructions in the bounded fallback loop may run
        // four times. Directional coverage adds only arithmetic to the
        // ordinary reconstruction and leaves its sample count intact.
        (
            "dof_compose:balanced",
            compose_shader_source(false),
            276,
            14,
        ),
        ("dof_compose:high", compose_shader_source(true), 409, 18),
    ] {
        let (instructions, textures) = shader_metrics(name, &source);
        assert!(
            instructions <= instruction_budget,
            "{name} grew to {instructions} instructions, limit {instruction_budget}"
        );
        assert!(
            textures <= texture_budget,
            "{name} grew to {textures} texture operations"
        );
    }
}
