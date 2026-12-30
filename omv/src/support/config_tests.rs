use super::{
    AdaptiveToneConfig, AtmosphereQuality, BloomingHdrConfig, ColorGradeConfig, DiagnosticsConfig,
    DirectionalOcclusionSource, DynamicShadowQuality, EmbeddedEffectsConfig, GraphicsMenuConfig,
    MotionBlurConfig, MotionBlurQuality, NativePbrConfig, NativeShadowsConfig,
    PsychoGraphicsConfig, ToneMapperMode, VolumetricFogConfig, VolumetricLightingConfig,
    parse_native_shadows_config, parse_versioned_config, sanitize_frame_pacing_update_interval_ms,
    save_adaptive_tone_config, save_color_grade_config, save_diagnostics_config,
    save_embedded_effect_config, save_native_shadows_config,
};
use toml_edit::DocumentMut;

#[test]
fn unversioned_config_is_permanent_legacy_schema_zero() {
    let config = parse_versioned_config("[graphics]\nscreen_space_shaders = false\n")
        .expect("legacy config");
    assert!(!config.graphics.screen_space_shaders);
    assert_eq!(config.config_schema_version, super::CONFIG_SCHEMA_VERSION);
}

#[test]
fn current_config_schema_loads_and_future_schema_fails_closed() {
    let current = parse_versioned_config(
        "config_schema_version = 1\n[graphics]\nscreen_space_shaders = false\n",
    )
    .expect("current config");
    assert_eq!(current.config_schema_version, 1);

    let future = parse_versioned_config("config_schema_version = 999\n")
        .expect_err("future config must not be guessed");
    assert!(future.to_string().contains("newer"));
}

#[test]
fn native_shadows_are_one_machine_level_effect_with_location_and_quality_controls() {
    assert_eq!(super::CONFIG_SCHEMA_VERSION, 1);
    let defaults = NativeShadowsConfig::default();
    assert!(defaults.enabled);
    assert!(defaults.exterior_enabled);
    assert!(defaults.interior_enabled);
    assert!(!defaults.sun_shadows);
    assert_eq!(defaults.dynamic_shadow_quality, DynamicShadowQuality::High);
    assert_eq!(defaults.dynamic_shadow_quality.cube_resolution(), 512);
    assert_eq!(defaults.dynamic_shadow_fade_seconds, 0.75);
    assert_eq!(defaults.exterior_darkness, 0.75);
    assert_eq!(defaults.exterior_distance, 6_000.0);
    assert_eq!(defaults.cascade_split_lambda, 0.9);
    assert!(defaults.contact_shadows);
    assert_eq!(defaults.contact_distance, 180_000.0);
    assert_eq!(defaults.contact_ray_distance, 2_000.0);
    assert_eq!(defaults.interior_darkness, 0.65);
    assert_eq!(defaults.interior_shadowed_lights, 12);
    assert_eq!(defaults.interior_light_radius_multiplier, 1.5);
    assert_eq!(defaults.interior_light_draw_distance, 8_000.0);
    assert_eq!(defaults.interior_receiver_bias, 0.018);

    let legacy = parse_native_shadows_config(
        "config_schema_version = 1\n[graphics]\nscreen_space_shaders = true\n",
    )
    .expect("schema-one config without shadows table");
    assert_eq!(legacy, defaults);

    let expected = NativeShadowsConfig {
        enabled: true,
        exterior_enabled: false,
        interior_enabled: true,
        ..defaults
    };
    let mut document = DocumentMut::new();
    save_native_shadows_config(&mut document, &expected);
    let value: toml::Value = toml::from_str(&document.to_string()).expect("shadow TOML");
    let table = value["graphics"]["native_shadows"]
        .as_table()
        .expect("native-shadows table");
    for key in [
        "enabled",
        "exterior_enabled",
        "interior_enabled",
        "exterior_darkness",
        "exterior_distance",
        "cascade_split_lambda",
        "contact_shadows",
        "contact_distance",
        "contact_ray_distance",
        "interior_darkness",
        "interior_shadowed_lights",
        "interior_light_radius_multiplier",
        "interior_light_draw_distance",
        "interior_receiver_bias",
        "sun_shadows",
        "dynamic_shadow_quality",
        "dynamic_shadow_fade_seconds",
        "debug_logging",
    ] {
        assert!(
            table.contains_key(key),
            "missing native shadow control {key}"
        );
    }
    assert_eq!(table.len(), 18);
    let decoded =
        parse_native_shadows_config(&document.to_string()).expect("saved deferred shadow config");
    assert_eq!(decoded, expected);

    let startup: PsychoGraphicsConfig =
        toml::from_str(&document.to_string()).expect("shadow table is ignored by startup config");
    let embedded =
        toml::to_string(&startup.graphics.embedded_effects).expect("frozen preset payload");
    assert!(!embedded.contains("native_shadows"));
    assert!(!embedded.contains("exterior_enabled"));
    assert!(!embedded.contains("interior_enabled"));
    assert!(!embedded.contains("sun_shadows"));
    let shipped = parse_native_shadows_config(include_str!("../../config/omv.toml"))
        .expect("shipped shadow config");
    assert_eq!(
        shipped,
        NativeShadowsConfig {
            dynamic_shadow_quality: DynamicShadowQuality::Performance,
            interior_shadowed_lights: 16,
            interior_darkness: 0.902_829_1,
            interior_light_draw_distance: 12_907.76,
            interior_receiver_bias: 0.024_600_25,
            exterior_darkness: 0.788_437_9,
            exterior_distance: 3_430.504,
            cascade_split_lambda: 1.0,
            contact_distance: 166_524.0,
            contact_ray_distance: 2_015.498,
            ..defaults
        }
    );

    // The released detached table had fourteen fields. Schema one uses
    // struct defaults for appended optional controls, so existing working
    // files opt into neither experimental work nor a migration path.
    let released_table = parse_native_shadows_config(
            "config_schema_version = 1\n[graphics.native_shadows]\nenabled = true\nexterior_enabled = true\ninterior_enabled = true\nexterior_darkness = 0.75\nexterior_distance = 6000.0\ncascade_split_lambda = 0.9\ncontact_shadows = true\ncontact_distance = 180000.0\ncontact_ray_distance = 2000.0\ninterior_darkness = 0.65\ninterior_shadowed_lights = 12\ninterior_light_radius_multiplier = 1.5\ninterior_light_draw_distance = 8000.0\ninterior_receiver_bias = 0.018\n",
        )
        .expect("released fourteen-field shadow table");
    assert_eq!(released_table, defaults);

    for (spelling, quality, resolution, index) in [
        ("performance", DynamicShadowQuality::Performance, 256, 0),
        ("high", DynamicShadowQuality::High, 512, 1),
        ("ultra", DynamicShadowQuality::Ultra, 1024, 2),
    ] {
        let parsed = parse_native_shadows_config(&format!(
                "config_schema_version = 1\n[graphics.native_shadows]\ndynamic_shadow_quality = \"{spelling}\"\n"
            ))
            .expect("bounded dynamic-shadow quality");
        assert_eq!(parsed.dynamic_shadow_quality, quality);
        assert_eq!(quality.cube_resolution(), resolution);
        assert_eq!(quality.index(), index);
        assert_eq!(DynamicShadowQuality::from_index(index), quality);
        assert_eq!(quality.config_value(), spelling);
    }
    assert_eq!(
        DynamicShadowQuality::from_index(i32::MAX),
        DynamicShadowQuality::High
    );

    let future = parse_native_shadows_config(
        "config_schema_version = 999\n[graphics.native_shadows]\nenabled = true\n",
    )
    .expect_err("future shadow schema must fail closed");
    assert!(future.to_string().contains("newer"));

    let sanitized = NativeShadowsConfig {
        exterior_darkness: f32::NAN,
        exterior_distance: f32::INFINITY,
        cascade_split_lambda: -1.0,
        contact_distance: 0.0,
        contact_ray_distance: 50_000.0,
        interior_darkness: 2.0,
        interior_shadowed_lights: 99,
        interior_light_radius_multiplier: 0.0,
        interior_light_draw_distance: -10.0,
        interior_receiver_bias: f32::NAN,
        dynamic_shadow_fade_seconds: -1.0,
        ..defaults
    }
    .sanitized();
    assert_eq!(sanitized.exterior_darkness, defaults.exterior_darkness);
    assert_eq!(sanitized.exterior_distance, defaults.exterior_distance);
    assert_eq!(sanitized.cascade_split_lambda, 0.0);
    assert_eq!(sanitized.contact_distance, 1_000.0);
    assert_eq!(sanitized.contact_ray_distance, 8_000.0);
    assert_eq!(sanitized.interior_darkness, 1.0);
    assert_eq!(sanitized.interior_shadowed_lights, 12);
    assert_eq!(sanitized.interior_light_radius_multiplier, 0.5);
    assert_eq!(sanitized.interior_light_draw_distance, 1_000.0);
    assert_eq!(
        sanitized.interior_receiver_bias,
        defaults.interior_receiver_bias
    );
    assert_eq!(sanitized.dynamic_shadow_fade_seconds, 0.05);

    let non_finite_fade = NativeShadowsConfig {
        dynamic_shadow_fade_seconds: f32::NAN,
        ..defaults
    }
    .sanitized();
    assert_eq!(
        non_finite_fade.dynamic_shadow_fade_seconds,
        defaults.dynamic_shadow_fade_seconds
    );
}

#[test]
fn native_shadows_do_not_enter_the_startup_config_value_graph() {
    let startup = parse_versioned_config(
        "config_schema_version = 1\n[graphics.native_shadows]\nenabled = false\n",
    )
    .expect("schema-one startup config");
    let staged = toml::to_string(&startup).expect("serialized startup value graph");
    assert!(
        !staged.contains("native_shadows"),
        "shadow config must be owned by the deferred loader, not the startup graph"
    );
}

#[test]
fn adaptive_tone_is_schema_one_current_look_data_with_strict_bounds() {
    assert_eq!(super::CONFIG_SCHEMA_VERSION, 1);
    let defaults = AdaptiveToneConfig::default();
    assert!(defaults.auto_exposure_enabled);
    assert_eq!(defaults.exposure_range_ev, 0.75);
    assert_eq!(defaults.adaptation_speed, 1.0);
    assert_eq!(defaults.tone_mapper_mode, ToneMapperMode::Automatic);
    assert_eq!(defaults.tone_mapper_strength, 0.65);
    assert_eq!(ToneMapperMode::from_index(-1), ToneMapperMode::Off);
    assert_eq!(ToneMapperMode::from_index(99), ToneMapperMode::Off);

    let sanitized = AdaptiveToneConfig {
        auto_exposure_enabled: false,
        exposure_range_ev: f32::NAN,
        adaptation_speed: 99.0,
        tone_mapper_mode: ToneMapperMode::Neutral,
        tone_mapper_strength: -99.0,
    }
    .sanitized();
    assert!(!sanitized.auto_exposure_enabled);
    assert_eq!(sanitized.exposure_range_ev, 0.75);
    assert_eq!(sanitized.adaptation_speed, 4.0);
    assert_eq!(sanitized.tone_mapper_mode, ToneMapperMode::Neutral);
    assert_eq!(sanitized.tone_mapper_strength, 0.0);

    let widened = AdaptiveToneConfig {
        auto_exposure_enabled: true,
        exposure_range_ev: 99.0,
        adaptation_speed: -99.0,
        tone_mapper_mode: ToneMapperMode::Automatic,
        tone_mapper_strength: 99.0,
    }
    .sanitized();
    assert_eq!(
        widened.exposure_range_ev,
        AdaptiveToneConfig::MAX_EXPOSURE_RANGE_EV
    );
    assert_eq!(
        widened.adaptation_speed,
        AdaptiveToneConfig::MIN_ADAPTATION_SPEED
    );
    assert_eq!(
        widened.tone_mapper_strength,
        AdaptiveToneConfig::MAX_TONE_MAPPER_STRENGTH
    );

    let encoded = toml::to_string(&sanitized).expect("serialize adaptive tone");
    let decoded: AdaptiveToneConfig = toml::from_str(&encoded).expect("deserialize adaptive tone");
    assert_eq!(decoded, sanitized);

    let legacy: PsychoGraphicsConfig =
        toml::from_str("config_schema_version = 1\n[graphics]\nscreen_space_shaders = true\n")
            .expect("schema-one config without adaptive table");
    assert_eq!(legacy.graphics.adaptive_tone, defaults);
}

#[test]
fn adaptive_tone_disk_table_round_trips_every_field() {
    let expected = AdaptiveToneConfig {
        auto_exposure_enabled: false,
        exposure_range_ev: 1.25,
        adaptation_speed: 1.75,
        tone_mapper_mode: ToneMapperMode::Neutral,
        tone_mapper_strength: 0.42,
    };
    let mut document = DocumentMut::new();
    save_adaptive_tone_config(&mut document, &expected);
    let value: toml::Value = toml::from_str(&document.to_string()).expect("saved adaptive TOML");
    let table = value["graphics"]["adaptive_tone"]
        .as_table()
        .expect("adaptive-tone table");
    assert_eq!(table.len(), 5);

    let decoded: PsychoGraphicsConfig =
        toml::from_str(&document.to_string()).expect("saved working config");
    assert_eq!(decoded.graphics.adaptive_tone, expected);

    let shipped: PsychoGraphicsConfig =
        toml::from_str(include_str!("../../config/omv.toml")).expect("shipped OMV config");
    assert_eq!(
        shipped.graphics.adaptive_tone,
        AdaptiveToneConfig {
            exposure_range_ev: 0.484_071_7,
            adaptation_speed: 0.481_951_1,
            tone_mapper_strength: 0.676_126_1,
            ..AdaptiveToneConfig::default()
        }
    );
}

#[test]
fn legacy_pbr_profile_migrates_to_terrain_only() {
    let config: NativePbrConfig = toml::from_str(
        r#"
metallicness = 0.2
roughness_scale = 0.82
light_scale = 1.15
ambient_scale = 1.1
albedo_saturation = 1.02
"#,
    )
    .expect("legacy native PBR config must remain readable");

    assert_eq!(config.object_roughness_scale, 1.0);
    assert_eq!(config.object_light_scale, 1.0);
    assert_eq!(config.object_ambient_scale, 1.0);
    assert_eq!(config.object_albedo_saturation, 1.0);
    assert_eq!(config.terrain_metallicness, 0.2);
    assert_eq!(config.terrain_roughness_scale, 0.82);
    assert_eq!(config.terrain_light_scale, 1.15);
    assert_eq!(config.terrain_ambient_scale, 1.1);
    assert_eq!(config.terrain_albedo_saturation, 1.02);
}

#[test]
fn distant_detail_strength_migrates_to_blend_range() {
    let config = NativePbrConfig {
        terrain_lod_noise_scale: 4.0,
        ..NativePbrConfig::default()
    }
    .sanitized();

    assert_eq!(config.terrain_lod_noise_scale, 1.0);
}

#[test]
fn atmosphere_values_are_bounded_on_load() {
    let mut config = EmbeddedEffectsConfig::default();
    config.volumetric_fog.max_distance = f32::INFINITY;
    config.volumetric_fog.scattering_albedo = 4.0;
    config.volumetric_fog.debug_view = 99;
    config.volumetric_lighting.anisotropy = -5.0;
    config.volumetric_lighting.max_distance = f32::INFINITY;
    config.volumetric_lighting.shaft_strength = 9.0;
    config.volumetric_lighting.local_lights_intensity = f32::INFINITY;
    config.volumetric_lighting.debug_view = 99;
    config.volumetric_lighting.temporal_stability = f32::NAN;
    config.blooming_hdr.bloom_intensity = f32::INFINITY;
    config.blooming_hdr.bright_threshold = -5.0;
    config.blooming_hdr.saturation = f32::NAN;
    config.color_grade.exposure = f32::INFINITY;
    config.color_grade.saturation = -3.0;
    config.color_grade.deband = f32::NAN;
    config.color_grade.chromatic_aberration = f32::NAN;
    config.sunshafts.medium_response = f32::NAN;
    config.sunshafts.sun_sample_px = 99;

    let config = config.sanitized();

    assert_eq!(config.volumetric_fog.max_distance, 120_000.0);
    assert_eq!(config.volumetric_fog.scattering_albedo, 1.0);
    assert_eq!(config.volumetric_fog.debug_view, 8);
    assert_eq!(config.volumetric_lighting.anisotropy, -0.8);
    assert_eq!(config.volumetric_lighting.max_distance, 120_000.0);
    assert_eq!(config.volumetric_lighting.shaft_strength, 1.0);
    assert_eq!(config.volumetric_lighting.local_lights_intensity, 1.5);
    assert_eq!(config.volumetric_lighting.debug_view, 8);
    assert_eq!(config.volumetric_lighting.temporal_stability, 0.9);
    assert_eq!(config.blooming_hdr.bloom_intensity, 0.34);
    assert_eq!(config.blooming_hdr.bright_threshold, 0.25);
    assert_eq!(config.blooming_hdr.saturation, 0.92);
    assert_eq!(config.color_grade.exposure, 0.0);
    assert_eq!(config.color_grade.saturation, 0.0);
    assert_eq!(config.color_grade.deband, 0.55);
    assert_eq!(config.color_grade.chromatic_aberration, 3.038_874);
    assert_eq!(config.sunshafts.medium_response, 1.0);
    assert_eq!(config.sunshafts.sun_sample_px, 48);
}

#[test]
fn every_color_grade_value_is_sanitized_and_legacy_configs_default() {
    let config = ColorGradeConfig {
        enabled: false,
        strength: f32::NAN,
        color_grading_enabled: false,
        exposure: -99.0,
        contrast: 99.0,
        saturation: f32::NAN,
        vibrance: -99.0,
        temperature: f32::INFINITY,
        tint: -99.0,
        black_fade: 99.0,
        highlight_rolloff: f32::NAN,
        lut_enabled: false,
        lut_file_id: 42,
        lut_strength: 99.0,
        environment_response: -99.0,
        deband_enabled: false,
        deband: f32::NAN,
        film_grain_enabled: false,
        film_grain: 99.0,
        film_grain_size: f32::NAN,
        vignette_enabled: false,
        vignette: -99.0,
        halation_enabled: false,
        halation: f32::INFINITY,
        chromatic_aberration_enabled: false,
        chromatic_aberration: f32::INFINITY,
        debug_split: true,
    }
    .sanitized();
    assert!(!config.enabled);
    assert_eq!(config.strength, 0.68);
    assert_eq!(config.exposure, -1.5);
    assert_eq!(config.contrast, 0.5);
    assert_eq!(config.saturation, 0.98);
    assert_eq!(config.vibrance, -1.0);
    assert_eq!(config.temperature, 0.015);
    assert_eq!(config.tint, -1.0);
    assert_eq!(config.black_fade, 1.0);
    assert_eq!(config.highlight_rolloff, 0.16);
    assert_eq!(config.lut_file_id, 42);
    assert_eq!(config.lut_strength, 1.0);
    assert_eq!(config.environment_response, 0.0);
    assert_eq!(config.deband, 0.55);
    assert_eq!(config.film_grain, 2.0);
    assert_eq!(config.film_grain_size, 1.743_985);
    assert_eq!(config.vignette, 0.0);
    assert_eq!(config.halation, 0.209_262_6);
    assert_eq!(config.chromatic_aberration, 3.038_874);
    assert!(config.debug_split);

    let defaults: ColorGradeConfig = toml::from_str("").expect("legacy color config");
    assert_eq!(defaults.strength, ColorGradeConfig::default().strength);
    assert_eq!(defaults.lut_file_id, 97_154_384);
}

#[test]
fn color_grade_config_round_trips_every_field() {
    let expected = ColorGradeConfig {
        enabled: false,
        strength: 0.11,
        color_grading_enabled: false,
        exposure: -0.22,
        contrast: 0.33,
        saturation: 1.44,
        vibrance: -0.55,
        temperature: 0.66,
        tint: -0.77,
        black_fade: 0.88,
        highlight_rolloff: 0.99,
        lut_enabled: false,
        lut_file_id: 4,
        lut_strength: 0.12,
        environment_response: 0.23,
        deband_enabled: false,
        deband: 0.34,
        film_grain_enabled: false,
        film_grain: 0.45,
        film_grain_size: 0.91,
        vignette_enabled: false,
        vignette: 0.56,
        halation_enabled: false,
        halation: 0.67,
        chromatic_aberration_enabled: false,
        chromatic_aberration: 0.78,
        debug_split: true,
    };
    let encoded = toml::to_string(&expected).expect("serialize color grade");
    let actual: ColorGradeConfig = toml::from_str(&encoded).expect("deserialize color grade");
    assert_eq!(actual.enabled, expected.enabled);
    assert_eq!(actual.strength, expected.strength);
    assert_eq!(actual.color_grading_enabled, expected.color_grading_enabled);
    assert_eq!(actual.exposure, expected.exposure);
    assert_eq!(actual.contrast, expected.contrast);
    assert_eq!(actual.saturation, expected.saturation);
    assert_eq!(actual.vibrance, expected.vibrance);
    assert_eq!(actual.temperature, expected.temperature);
    assert_eq!(actual.tint, expected.tint);
    assert_eq!(actual.black_fade, expected.black_fade);
    assert_eq!(actual.highlight_rolloff, expected.highlight_rolloff);
    assert_eq!(actual.lut_enabled, expected.lut_enabled);
    assert_eq!(actual.lut_file_id, expected.lut_file_id);
    assert_eq!(actual.lut_strength, expected.lut_strength);
    assert_eq!(actual.environment_response, expected.environment_response);
    assert_eq!(actual.deband_enabled, expected.deband_enabled);
    assert_eq!(actual.deband, expected.deband);
    assert_eq!(actual.film_grain_enabled, expected.film_grain_enabled);
    assert_eq!(actual.film_grain, expected.film_grain);
    assert_eq!(actual.film_grain_size, expected.film_grain_size);
    assert_eq!(actual.vignette_enabled, expected.vignette_enabled);
    assert_eq!(actual.vignette, expected.vignette);
    assert_eq!(actual.halation_enabled, expected.halation_enabled);
    assert_eq!(actual.halation, expected.halation);
    assert_eq!(
        actual.chromatic_aberration_enabled,
        expected.chromatic_aberration_enabled
    );
    assert_eq!(actual.chromatic_aberration, expected.chromatic_aberration);
    assert_eq!(actual.debug_split, expected.debug_split);
}

#[test]
fn color_grade_disk_document_persists_every_field() {
    let expected = ColorGradeConfig {
        enabled: false,
        strength: 0.11,
        color_grading_enabled: false,
        exposure: -0.22,
        contrast: 0.33,
        saturation: 1.44,
        vibrance: -0.55,
        temperature: 0.66,
        tint: -0.77,
        black_fade: 0.88,
        highlight_rolloff: 0.99,
        lut_enabled: false,
        lut_file_id: 4,
        lut_strength: 0.12,
        environment_response: 0.23,
        deband_enabled: false,
        deband: 0.34,
        film_grain_enabled: false,
        film_grain: 0.45,
        film_grain_size: 0.91,
        vignette_enabled: false,
        vignette: 0.56,
        halation_enabled: false,
        halation: 0.67,
        chromatic_aberration_enabled: false,
        chromatic_aberration: 0.78,
        debug_split: true,
    };
    let mut document: DocumentMut = "[graphics.embedded_effects.color_grade]\nlut_preset = 4\n"
        .parse()
        .expect("legacy document");
    save_color_grade_config(&mut document, &expected);
    let text = document.to_string();
    let value: toml::Value = toml::from_str(&text).expect("saved TOML value");
    let table = value["graphics"]["embedded_effects"]["color_grade"]
        .as_table()
        .expect("color-grade table");
    assert_eq!(table.len(), 27);
    assert!(!table.contains_key("lut_preset"));

    let decoded: PsychoGraphicsConfig = toml::from_str(&text).expect("saved menu document");
    assert_eq!(
        toml::to_string(&decoded.graphics.embedded_effects.color_grade)
            .expect("serialize decoded grade"),
        toml::to_string(&expected).expect("serialize expected grade")
    );
}

#[test]
fn shipped_color_grade_uses_mojave_natural() {
    let shipped: PsychoGraphicsConfig =
        toml::from_str(include_str!("../../config/omv.toml")).expect("shipped OMV config");
    let expected = ColorGradeConfig {
        contrast: 0.0,
        saturation: 1.0,
        vibrance: 0.18,
        temperature: -0.12,
        tint: 0.0,
        highlight_rolloff: 0.30,
        lut_file_id: crate::luts::stable_file_id("01_mojave_natural.cube"),
        lut_strength: 1.0,
        chromatic_aberration_enabled: false,
        ..ColorGradeConfig::default()
    };
    assert_eq!(
        toml::to_string(&shipped.graphics.embedded_effects.color_grade)
            .expect("serialize shipped grade"),
        toml::to_string(&expected).expect("serialize default grade")
    );
    assert_eq!(expected.film_grain, 0.12);
    assert_eq!(expected.film_grain_size, 1.743_985);
    assert_eq!(expected.halation, 0.209_262_6);
    assert_eq!(expected.chromatic_aberration, 0.4);
}

#[test]
fn deprecated_frame_pacing_cadence_key_remains_backward_compatible() {
    let legacy: DiagnosticsConfig =
        toml::from_str("").expect("legacy diagnostics config must remain readable");
    assert_eq!(legacy.frame_pacing_update_interval_ms, 500);

    let instant: DiagnosticsConfig =
        toml::from_str("frame_pacing_update_interval_ms = 0").expect("instant diagnostics");
    assert_eq!(instant.frame_pacing_update_interval_ms, 0);

    let shipped: PsychoGraphicsConfig =
        toml::from_str(include_str!("../../config/omv.toml")).expect("shipped OMV config");
    assert_eq!(
        shipped.diagnostics.frame_pacing_update_interval_ms,
        DiagnosticsConfig::default().frame_pacing_update_interval_ms
    );
    assert_eq!(sanitize_frame_pacing_update_interval_ms(1), 50);
    assert_eq!(sanitize_frame_pacing_update_interval_ms(99_999), 2_000);
}

#[test]
fn deprecated_frame_pacing_cadence_key_is_preserved_on_save() {
    let mut menu = GraphicsMenuConfig::default();
    menu.frame_pacing_update_interval_ms = 0;
    let mut document = DocumentMut::new();
    save_diagnostics_config(&mut document, &menu);
    assert_eq!(
        document["diagnostics"]["frame_pacing_update_interval_ms"].as_integer(),
        Some(0)
    );

    menu.frame_pacing_update_interval_ms = 99_999;
    save_diagnostics_config(&mut document, &menu);
    assert_eq!(
        document["diagnostics"]["frame_pacing_update_interval_ms"].as_integer(),
        Some(2_000)
    );
}

#[test]
fn shipped_bloom_profile_and_legacy_fallback_are_distinct() {
    let shipped: PsychoGraphicsConfig =
        toml::from_str(include_str!("../../config/omv.toml")).expect("shipped OMV config");
    let actual = shipped.graphics.embedded_effects.blooming_hdr;
    let fallback = BloomingHdrConfig::default();
    let expected = BloomingHdrConfig {
        bloom_intensity: 0.766_051_6,
        bright_threshold: 0.66,
        radius_pixels: 3.4,
        soft_knee: 0.18,
        exposure_bias: 0.08,
        atmosphere: 0.12,
        warmth: 0.0,
        saturation: 1.0,
        multiscale: true,
        ..fallback
    };
    assert_eq!(actual.bloom_intensity, expected.bloom_intensity);
    assert_eq!(actual.bright_threshold, expected.bright_threshold);
    assert_eq!(actual.radius_pixels, expected.radius_pixels);
    assert_eq!(actual.soft_knee, expected.soft_knee);
    assert_eq!(actual.exposure_bias, expected.exposure_bias);
    assert_eq!(actual.highlight_shoulder, expected.highlight_shoulder);
    assert_eq!(actual.saturation, expected.saturation);
    assert_eq!(actual.warmth, expected.warmth);
    assert_eq!(actual.shadow_lift, expected.shadow_lift);
    assert_eq!(actual.dither, expected.dither);
    assert_eq!(actual.atmosphere, expected.atmosphere);
    assert_eq!(actual.multiscale, expected.multiscale);
    assert!(!fallback.multiscale);
    assert!(actual.bright_threshold >= 0.60);
    assert!((0.85..=1.0).contains(&actual.saturation));
    assert!(actual.warmth <= 0.20);
    assert!(ColorGradeConfig::default().lut_strength <= 0.45);
    assert!(ColorGradeConfig::default().chromatic_aberration_enabled);
}

#[test]
fn calibrated_fog_default_is_subtle_and_explicit_values_are_preserved() {
    let defaults = VolumetricFogConfig::default();
    assert_eq!(defaults.density, 0.0);
    assert_eq!(defaults.height_density, 0.000003);

    let mut explicit = defaults;
    explicit.height_density = 0.00002;
    assert_eq!(explicit.sanitized().height_density, 0.00002);

    explicit.height_density = f32::NAN;
    assert_eq!(explicit.sanitized().height_density, 0.000003);
}

#[test]
fn local_volumetric_light_options_round_trip_and_keep_low_end_quality_explicit() {
    let config = VolumetricLightingConfig {
        local_lights_enabled: false,
        local_lights_intensity: 3.25,
        local_lights_quality: AtmosphereQuality::Performance,
        ..VolumetricLightingConfig::default()
    };
    let encoded = toml::to_string(&config).expect("serialize local volumetric lighting");
    let decoded: VolumetricLightingConfig =
        toml::from_str(&encoded).expect("deserialize local volumetric lighting");
    assert!(!decoded.local_lights_enabled);
    assert_eq!(decoded.local_lights_intensity, 3.25);
    assert_eq!(decoded.local_lights_quality, AtmosphereQuality::Performance);

    let defaults: VolumetricLightingConfig = toml::from_str("").expect("legacy config defaults");
    assert!(defaults.local_lights_enabled);
    assert_eq!(defaults.local_lights_intensity, 1.5);
    assert_eq!(defaults.local_lights_quality, AtmosphereQuality::High);

    // The removed admission fade stays an inert schema-one field: it loads
    // from an existing working config, sanitizes, and remains outside the
    // frozen visual-preset payload that generic serialization produces.
    let explicit: VolumetricLightingConfig =
        toml::from_str("local_lights_fade_seconds = 2.25").expect("legacy fade value");
    assert_eq!(explicit.local_lights_fade_seconds, 2.25);
    let encoded = toml::to_string(&explicit).expect("serialize lighting");
    assert!(!encoded.contains("local_lights_fade_seconds"));
    let shipped: VolumetricLightingConfig =
        toml::from_str(include_str!("../../config/omv.toml")).expect("shipped OMV config");
    assert_eq!(shipped.local_lights_fade_seconds, 0.75);
}

#[test]
fn directional_occlusion_defaults_to_screen_space_and_stays_out_of_presets() {
    let defaults: VolumetricLightingConfig = toml::from_str("").expect("legacy lighting defaults");
    assert_eq!(
        defaults.directional_occlusion,
        DirectionalOcclusionSource::ScreenSpace
    );
    assert_eq!(
        DirectionalOcclusionSource::from_index(i32::MAX),
        DirectionalOcclusionSource::ScreenSpace
    );
    assert_eq!(
        DirectionalOcclusionSource::from_index(1),
        DirectionalOcclusionSource::Cascades
    );
    assert_eq!(
        DirectionalOcclusionSource::from_index(2),
        DirectionalOcclusionSource::Off
    );

    // The control is excluded from the frozen schema-one preset payload;
    // only the explicit TOML writer persists it.
    let explicit = VolumetricLightingConfig {
        directional_occlusion: DirectionalOcclusionSource::Cascades,
        ..VolumetricLightingConfig::default()
    };
    let encoded = toml::to_string(&explicit).expect("serialize lighting");
    assert!(!encoded.contains("directional_occlusion"));

    let shipped: VolumetricLightingConfig =
        toml::from_str(include_str!("../../config/omv.toml")).expect("shipped OMV config");
    assert_eq!(
        shipped.directional_occlusion,
        DirectionalOcclusionSource::ScreenSpace
    );
}

#[test]
fn motion_blur_controls_are_sanitized_defaulted_and_saved_exactly() {
    let tuned_default = MotionBlurConfig::default();
    assert!(tuned_default.enabled);
    assert_eq!(tuned_default.quality, MotionBlurQuality::High);
    assert_eq!(tuned_default.shutter_angle, 180.0);
    assert_eq!(tuned_default.max_blur_pixels, 36.0);
    assert_eq!(tuned_default.minimum_velocity_pixels, 0.15);
    assert_eq!(tuned_default.first_person_strength, 0.2);
    let shipped: PsychoGraphicsConfig =
        toml::from_str(include_str!("../../config/omv.toml")).expect("shipped OMV config");
    assert_eq!(
        shipped.graphics.embedded_effects.motion_blur,
        MotionBlurConfig {
            enabled: false,
            ..tuned_default
        }
    );

    let sanitized = MotionBlurConfig {
        enabled: true,
        quality: MotionBlurQuality::Ultra,
        shutter_angle: f32::NAN,
        max_blur_pixels: 999.0,
        minimum_velocity_pixels: -4.0,
        first_person_strength: f32::INFINITY,
    }
    .sanitized();
    assert!(sanitized.enabled);
    assert_eq!(sanitized.quality, MotionBlurQuality::Ultra);
    assert_eq!(sanitized.shutter_angle, 180.0);
    assert_eq!(sanitized.max_blur_pixels, 48.0);
    assert_eq!(sanitized.minimum_velocity_pixels, 0.0);
    assert_eq!(sanitized.first_person_strength, 0.2);

    let expected = MotionBlurConfig {
        enabled: true,
        quality: MotionBlurQuality::Performance,
        shutter_angle: 270.0,
        max_blur_pixels: 31.5,
        minimum_velocity_pixels: 0.75,
        first_person_strength: 0.4,
    };
    let mut effects = EmbeddedEffectsConfig::default();
    effects.motion_blur = expected;
    let mut document = DocumentMut::new();
    save_embedded_effect_config(&mut document, &effects);
    let decoded: PsychoGraphicsConfig =
        toml::from_str(&document.to_string()).expect("saved motion-blur config");
    assert_eq!(decoded.graphics.embedded_effects.motion_blur, expected);

    let compatibility: MotionBlurConfig =
        toml::from_str("first_person_strength = 0.9").expect("schema-one motion-blur config");
    assert_eq!(compatibility.first_person_strength, 0.9);
    assert!(compatibility.enabled);

    let mut compatibility_document =
        "[graphics.embedded_effects.motion_blur]\nfirst_person_strength = 0.9\n"
            .parse::<DocumentMut>()
            .expect("schema-one editable config");
    save_embedded_effect_config(&mut compatibility_document, &effects);
    assert_eq!(
            compatibility_document["graphics"]["embedded_effects"]["motion_blur"]
                ["first_person_strength"]
                .as_float()
                .map(|value| value as f32),
            Some(0.4),
            "saving must preserve the frozen schema-one leaf"
        );
}
