use super::{
    COMPOSE_SHADER, DEBUG_SHADER, DEPTH_REDUCE_SHADER, INTEGRATE_SHADER, LOCAL_LIGHT_SHADER,
    SHAFT_MASK_SHADER, depth_reduce_shader_source, integration_shader_source,
    local_light_cube_shader_source, local_light_shader_instruction_work, local_light_shader_source,
    shaft_mask_shader_source, shaft_radial_shader_source, view_to_world_rows,
};
use crate::backend::{CameraFrame, CameraTransformFrame};

#[test]
fn world_field_reduces_the_released_instruction_budget() {
    let code = crate::shaders::compile_hlsl_source("world-field:work", &shaft_mask_shader_source())
        .unwrap();
    let count = instruction_count(&code);
    assert!(
        count < 1415,
        "world field did not reduce released work: {count}"
    );
}

fn instruction_count(bytecode: &[u32]) -> usize {
    const COMMENT: u16 = 0xfffe;
    const END: u16 = 0xffff;
    let mut offset = 1;
    let mut count = 0;
    while offset < bytecode.len() {
        let token = bytecode[offset];
        match token as u16 {
            END => return count,
            COMMENT => offset += 1 + ((token >> 16) & 0x7fff) as usize,
            _ => {
                offset += 1 + ((token >> 24) & 0x0f) as usize;
                count += 1;
            }
        }
    }
    panic!("shader bytecode has no END token");
}

#[test]
fn atmosphere_foundation_shaders_compile() {
    for scale in [2, 4] {
        let source = if scale == 2 {
            DEPTH_REDUCE_SHADER.to_vec()
        } else {
            depth_reduce_shader_source(scale)
        };
        crate::shaders::assert_hlsl_compiles(
            &format!("atmosphere_depth_reduce.hlsl:{scale}"),
            &source,
            "ps_3_0",
        );
    }
    for samples in [8, 12, 20] {
        let (instructions, textures, bytes) = match samples {
            8 => (825, 16, 13228),
            12 => (934, 20, 14916),
            _ => (1152, 28, 18292),
        };
        crate::shaders::assert_pixel_shader_budget(
            &format!("atmosphere_integrate.hlsl:{samples}"),
            &integration_shader_source(samples),
            instructions,
            textures,
            bytes,
        );
    }
    crate::shaders::assert_hlsl_compiles("atmosphere_shaft_mask.hlsl", SHAFT_MASK_SHADER, "ps_3_0");
    crate::shaders::assert_pixel_shader_budget(
        "atmosphere_shaft_mask.hlsl:world-field",
        &shaft_mask_shader_source(),
        1414,
        13,
        21172,
    );
    for samples in [24, 40, 56] {
        crate::shaders::assert_pixel_shader_budget(
            &format!("atmosphere_shaft_radial.hlsl:{samples}"),
            &shaft_radial_shader_source(samples),
            // The viewport clip adds 13 per-pixel tokens outside the march.
            126,
            1,
            2036,
        );
    }
    for (samples, noise) in [(4, false), (6, true), (10, true)] {
        for batch_size in 1..=4 {
            crate::shaders::assert_hlsl_compiles(
                &format!("atmosphere_local_light.hlsl:{samples}:shadowless:batch={batch_size}"),
                &local_light_shader_source(samples, batch_size, noise, false),
                "ps_3_0",
            );
        }
        crate::shaders::assert_hlsl_compiles(
            &format!("atmosphere_local_light.hlsl:{samples}:shadowed"),
            &local_light_shader_source(samples, 1, noise, true),
            "ps_3_0",
        );
        for batch_size in 1..=4 {
            crate::shaders::assert_hlsl_compiles(
                &format!("atmosphere_local_light.hlsl:{samples}:cube-shadowed:batch={batch_size}"),
                &local_light_cube_shader_source(samples, batch_size, noise),
                "ps_3_0",
            );
        }
    }
    crate::shaders::assert_pixel_shader_budget(
        "atmosphere_compose.hlsl",
        COMPOSE_SHADER,
        325,
        14,
        5_600,
    );
    crate::shaders::assert_hlsl_compiles("atmosphere_debug.hlsl", DEBUG_SHADER, "ps_3_0");
}

#[test]
fn atmosphere_composition_uses_depth_matched_near_and_far_layers() {
    let integrate = std::str::from_utf8(INTEGRATE_SHADER).expect("integration shader source");
    let compose = std::str::from_utf8(COMPOSE_SHADER).expect("composition shader source");
    assert!(integrate.contains("lerp(encodedDepth.x, encodedDepth.y"));
    assert!(compose.contains("sampler2D NearAtmosphere : register(s3)"));
    assert!(compose.contains("sampler2D FarAtmosphere : register(s4)"));
    assert!(compose.contains("clamp(fullDistance, nearest, farthest)"));
    assert!(!compose.contains("abs(fullDistance - nearest)"));
    assert!(compose.contains("return float4(encodedOutput, source.a)"));
}

#[test]
fn local_light_shader_has_independent_shadowless_and_shadow_resource_contracts() {
    let source = std::str::from_utf8(LOCAL_LIGHT_SHADER).expect("local-light shader source");
    assert!(source.contains("ReducedDepth : register(s0)"));
    assert!(source.contains("DensityNoise : register(s1)"));
    assert!(source.contains("NativeShadow : register(s2)"));
    assert!(source.contains("OmvShadowCube0 : register(s2)"));
    assert!(source.contains("OmvShadowCube3 : register(s5)"));
    assert!(source.contains("#if LOCAL_LIGHT_SHADOW_MODE == 1"));
    assert!(source.contains("LocalPositionRadius0 : register(c8)"));
    assert!(source.contains("LocalPositionRadius3 : register(c11)"));
    assert!(source.contains("LocalColorIntensity0 : register(c12)"));
    assert!(source.contains("LocalColorIntensity3 : register(c15)"));
    assert!(source.contains("LocalControl : register(c16)"));
    assert!(source.contains("ShadowMatrix0 : register(c17)"));
    assert!(source.contains("ShadowMatrix3 : register(c20)"));
    assert!(source.contains("dot(ShadowMatrix0, homogeneous)"));
    assert!(source.contains("0.5f * shadowPosition.x / shadowPosition.w + 0.5f"));
    assert!(source.contains("0.5f - 0.5f * shadowPosition.y / shadowPosition.w"));
    assert!(source.contains("shadowPosition.z < shadowDepth + LocalControl.x"));
    assert!(source.contains("#else\n\treturn 1.0f;\n#endif"));
    assert!(source.contains("sampleIndex < LOCAL_LIGHT_SAMPLE_COUNT"));
    assert!(source.contains("#if LOCAL_LIGHT_BATCH_SIZE >= 4"));
    assert!(source.contains("result += IntegrateLocalLight("));
    assert!(!source.contains("[localIndex]"));
    assert!(!source.contains("for (int localIndex"));
    assert!(source.contains("return float3(0.10f, 0.55f, 1.0f)"));
    assert!(source.contains("lerp(shadowed, visible, debugVisibility)"));
    assert!(source.contains("scattering / (scattering + 0.01f)"));
    assert!(source.contains("cameraTransmittance *= stepTransmittance"));
    assert!(!source.contains("pow(denominator"));
    assert!(!source.contains("frameIndex"));
    assert!(!source.contains("FrameIndex"));
    for (samples, noise) in [(4, false), (6, true), (10, true)] {
        for batch_size in 1..=4 {
            let variant =
                String::from_utf8(local_light_shader_source(samples, batch_size, noise, false))
                    .expect("local-light variant");
            assert!(variant.starts_with(&format!(
                    "#define LOCAL_LIGHT_SAMPLE_COUNT {samples}\n#define LOCAL_LIGHT_BATCH_SIZE {batch_size}\n#define LOCAL_LIGHT_USE_NOISE {}\n#define LOCAL_LIGHT_SHADOW_MODE 0\n#define LOCAL_LIGHT_SCREEN_SPACE 1\n",
                    u8::from(noise),
                )));
        }
        let shadowed = String::from_utf8(local_light_shader_source(samples, 1, noise, true))
            .expect("shadowed local-light variant");
        assert!(shadowed.starts_with(&format!(
                "#define LOCAL_LIGHT_SAMPLE_COUNT {samples}\n#define LOCAL_LIGHT_BATCH_SIZE 1\n#define LOCAL_LIGHT_USE_NOISE {}\n#define LOCAL_LIGHT_SHADOW_MODE 1\n#define LOCAL_LIGHT_SCREEN_SPACE 0\n",
                u8::from(noise),
            )));
        for batch_size in 1..=4 {
            let cube =
                String::from_utf8(local_light_cube_shader_source(samples, batch_size, noise))
                    .expect("cube-shadowed local-light variant");
            assert!(cube.starts_with(&format!(
                    "#define LOCAL_LIGHT_SAMPLE_COUNT {samples}\n#define LOCAL_LIGHT_BATCH_SIZE {batch_size}\n#define LOCAL_LIGHT_USE_NOISE {}\n#define LOCAL_LIGHT_SHADOW_MODE 2\n#define LOCAL_LIGHT_SCREEN_SPACE 0\n",
                    u8::from(noise),
                )));
        }
    }
}

#[test]
fn batched_local_light_bytecode_stays_within_the_ps3_budget() {
    let mut observed = Vec::new();
    for (quality_index, samples, noise) in [(0, 4, false), (1, 6, true), (2, 10, true)] {
        let single = crate::shaders::compile_hlsl_source_target(
            "local-light-single-budget",
            &local_light_shader_source(samples, 1, noise, false),
            "ps_3_0",
        )
        .expect("single local-light shader");
        assert_local_shader_resources(&single, 1, noise, 0);
        observed.push((quality_index, false, 1, instruction_count(&single) as u64));
        assert!(
            single.len() * 4 <= 12_288,
            "single shader grew to {} bytes",
            single.len() * 4,
        );
        for batch_size in 1..=4 {
            let cube = crate::shaders::compile_hlsl_source_target(
                "local-light-cube-shadow-budget",
                &local_light_cube_shader_source(samples, batch_size, noise),
                "ps_3_0",
            )
            .expect("cube-shadowed local-light shader");
            assert_local_shader_resources(&cube, batch_size, noise, 2);
            observed.push((
                quality_index,
                true,
                batch_size,
                instruction_count(&cube) as u64,
            ));
            assert!(
                cube.len() * 4 <= 32_768,
                "cube-shadowed batch {batch_size} grew to {} bytes",
                cube.len() * 4,
            );
        }
        for batch_size in 2..=4 {
            let batch = crate::shaders::compile_hlsl_source_target(
                "local-light-batch-budget",
                &local_light_shader_source(samples, batch_size, noise, false),
                "ps_3_0",
            )
            .expect("batched local-light shader");
            assert_local_shader_resources(&batch, batch_size, noise, 0);
            observed.push((
                quality_index,
                false,
                batch_size,
                instruction_count(&batch) as u64,
            ));
            assert!(
                batch.len() * 4 <= 32_768,
                "batch {batch_size} grew to {} bytes",
                batch.len() * 4
            );
            assert!(
                batch.len() <= single.len() * batch_size,
                "batch {batch_size} grew from {} to {} bytes",
                single.len() * 4,
                batch.len() * 4,
            );
        }
        let native = crate::shaders::compile_hlsl_source_target(
            "local-light-native-shadow-budget",
            &local_light_shader_source(samples, 1, noise, true),
            "ps_3_0",
        )
        .expect("native-shadowed local-light shader");
        assert_local_shader_resources(&native, 1, noise, 1);
        assert!(native.len() * 4 <= 12_288, "native shadow bytecode budget");
        assert!(
            instruction_count(&native) <= 560,
            "native shadow instruction budget: {}",
            instruction_count(&native)
        );
    }
    assert!(
        observed.iter().all(|&(quality, cube, batch, count)| count
            == local_light_shader_instruction_work(quality, cube, batch)),
        "compiled batching work differs from the scheduling costs: {observed:?}"
    );
}

/// Check compiled operands and flow, alongside the exact scheduling model.
/// These are support gates for the GPU image tests, not image or timing oracles.
fn assert_local_shader_resources(code: &[u32], batch: usize, noise: bool, shadow: u32) {
    assert_eq!(code[0], 0xFFFF_0300);
    let sampler_limit = match shadow {
        2 => batch as u32 + 1,
        1 => 2,
        _ => 1,
    };
    let mut offset = 1;
    let mut loops = 0i32;
    let mut branches = 0i32;
    let mut textures = 0;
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
            "local volumes must not contain calls, labels or quad derivatives"
        );
        textures += usize::from(matches!(opcode, 66 | 93 | 95));
        match opcode {
            27 => loops += 1,
            29 => loops -= 1,
            40 | 41 => branches += 1,
            43 => branches -= 1,
            _ => {}
        }
        assert!(
            (0..=1).contains(&loops) && (0..=24).contains(&branches),
            "local volume flow budget: loops={loops}, branches={branches}"
        );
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
                10 => assert!(register <= sampler_limit, "local sampler budget"),
                _ => {}
            }
        }
        offset += 1 + length;
        assert!(offset < code.len(), "local shader END token");
    }
    assert_eq!((loops, branches), (0, 0));
    assert_eq!(
        textures,
        1 + batch * (usize::from(noise) + usize::from(shadow != 0)),
        "local static texture instruction budget"
    );
}

#[test]
fn atmosphere_vendor_coverage_disable_magic_is_exact() {
    assert_eq!(super::AMD_ALPHA_TO_COVERAGE_OFF, 0x304D_3241);
}

#[test]
fn view_to_world_rows_map_d3d_axes_to_game_rotation_columns() {
    let camera = CameraFrame {
        world_transform: CameraTransformFrame {
            rotation: [[1.0, 2.0, 3.0], [4.0, 5.0, 6.0], [7.0, 8.0, 9.0]],
            translation: [10.0, 20.0, 30.0],
            scale: 2.0,
            available: true,
        },
        ..CameraFrame::default()
    };

    assert_eq!(
        view_to_world_rows(camera),
        [
            [6.0, 4.0, 2.0, 10.0],
            [12.0, 10.0, 8.0, 20.0],
            [18.0, 16.0, 14.0, 30.0],
        ]
    );
}
