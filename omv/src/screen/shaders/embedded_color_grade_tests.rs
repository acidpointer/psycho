use super::{
    EmbeddedEffectKind, ShaderOptionValue, ShaderPhase, color_grade_source,
    embedded_effect_sources, motion_blur_source, sync_adaptive_tone_config,
    sync_color_grade_config, sync_motion_blur_config,
};
use crate::config::{
    AdaptiveToneConfig, ColorGradeConfig, EmbeddedEffectsConfig, MotionBlurConfig,
    MotionBlurQuality, ToneMapperMode,
};

#[test]
fn color_grade_menu_schema_covers_every_config_field_and_lut_name() {
    let names = ["Neutral", "Mojave Natural", "User Look"].map(str::to_owned);
    let ids = [11, ColorGradeConfig::default().lut_file_id, 33];
    let source = color_grade_source(
        &ColorGradeConfig::default(),
        &AdaptiveToneConfig::legacy_disabled(),
        &names,
        &ids,
    );
    let keys: Vec<&str> = source
        .options
        .iter()
        .map(|option| option.key.as_str())
        .collect();
    assert_eq!(
        keys,
        [
            "strength",
            "color_grading_enabled",
            "exposure",
            "contrast",
            "saturation",
            "vibrance",
            "temperature",
            "tint",
            "black_fade",
            "highlight_rolloff",
            "lut_enabled",
            "lut_file",
            "lut_strength",
            "environment_response",
            "deband_enabled",
            "deband",
            "film_grain_enabled",
            "film_grain",
            "film_grain_size",
            "vignette_enabled",
            "vignette",
            "halation_enabled",
            "halation",
            "chromatic_aberration_enabled",
            "chromatic_aberration",
            "debug_split",
            "auto_exposure_enabled",
            "exposure_range_ev",
            "adaptation_speed",
            "tone_mapper_mode",
            "tone_mapper_strength",
        ]
    );
    let lut = source
        .options
        .iter()
        .find(|option| option.key == "lut_file")
        .expect("LUT selector");
    assert_eq!(lut.choices.as_deref(), Some(names.as_slice()));
    assert_eq!(lut.choice_ids.as_deref(), Some(ids.as_slice()));
    assert_eq!(lut.min, 0.0);
    assert_eq!(lut.max, 2.0);
    assert!(matches!(lut.value, ShaderOptionValue::Integer(1)));
    let grain = source
        .options
        .iter()
        .find(|option| option.key == "film_grain")
        .expect("film grain strength");
    assert_eq!(grain.min, 0.0);
    assert_eq!(grain.max, 2.0);
    let grain_size = source
        .options
        .iter()
        .find(|option| option.key == "film_grain_size")
        .expect("film grain size");
    assert_eq!(grain_size.min, 0.3);
    assert_eq!(grain_size.max, 3.0);
    let chromatic = source
        .options
        .iter()
        .find(|option| option.key == "chromatic_aberration")
        .expect("chromatic strength");
    assert_eq!(chromatic.min, 0.0);
    assert_eq!(chromatic.max, 12.0);
}

#[test]
fn adaptive_tone_menu_schema_and_sync_round_trip_every_setting() {
    let expected = AdaptiveToneConfig {
        auto_exposure_enabled: false,
        exposure_range_ev: 1.25,
        adaptation_speed: 1.75,
        tone_mapper_mode: ToneMapperMode::Neutral,
        tone_mapper_strength: 0.42,
    };
    let source = color_grade_source(&ColorGradeConfig::default(), &expected, &[], &[]);
    let mode = source
        .options
        .iter()
        .find(|option| option.key == "tone_mapper_mode")
        .expect("tone-mapper selector");
    assert_eq!(
        mode.choices
            .as_deref()
            .expect("tone-mapper choices")
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["Off", "Neutral", "Automatic"]
    );
    assert!(matches!(mode.value, ShaderOptionValue::Integer(1)));
    let exposure_range = source
        .options
        .iter()
        .find(|option| option.key == "exposure_range_ev")
        .expect("exposure range");
    assert_eq!(exposure_range.min, 0.0);
    assert_eq!(
        exposure_range.max,
        AdaptiveToneConfig::MAX_EXPOSURE_RANGE_EV
    );
    let adaptation_speed = source
        .options
        .iter()
        .find(|option| option.key == "adaptation_speed")
        .expect("adaptation speed");
    assert_eq!(
        adaptation_speed.min,
        AdaptiveToneConfig::MIN_ADAPTATION_SPEED
    );
    assert_eq!(
        adaptation_speed.max,
        AdaptiveToneConfig::MAX_ADAPTATION_SPEED
    );
    let tone_strength = source
        .options
        .iter()
        .find(|option| option.key == "tone_mapper_strength")
        .expect("tone strength");
    assert_eq!(tone_strength.min, 0.0);
    assert_eq!(
        tone_strength.max,
        AdaptiveToneConfig::MAX_TONE_MAPPER_STRENGTH
    );

    let mut actual = AdaptiveToneConfig::default();
    sync_adaptive_tone_config(std::slice::from_ref(&source), &mut actual);
    assert_eq!(actual, expected);
}

#[test]
fn color_grade_menu_sync_round_trips_every_setting() {
    let expected = ColorGradeConfig {
        enabled: false,
        strength: 0.01,
        color_grading_enabled: false,
        exposure: -1.25,
        contrast: -0.35,
        saturation: 1.77,
        vibrance: -0.42,
        temperature: -0.67,
        tint: 0.31,
        black_fade: 0.91,
        highlight_rolloff: 0.83,
        lut_enabled: false,
        lut_file_id: 44,
        lut_strength: 0.73,
        environment_response: 0.62,
        deband_enabled: false,
        deband: 0.51,
        film_grain_enabled: false,
        film_grain: 0.44,
        film_grain_size: 0.66,
        vignette_enabled: false,
        vignette: 0.36,
        halation_enabled: false,
        halation: 0.28,
        chromatic_aberration_enabled: false,
        chromatic_aberration: 0.19,
        debug_split: true,
    };
    let names = ["A", "B", "C", "D", "E"].map(str::to_owned);
    let ids = [40, 41, 42, 43, 44];
    let source = color_grade_source(
        &expected,
        &AdaptiveToneConfig::legacy_disabled(),
        &names,
        &ids,
    );
    let mut actual = ColorGradeConfig::default();
    sync_color_grade_config(&source, &mut actual);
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
fn lut_selector_tracks_stable_file_id_across_catalog_reordering() {
    let mut config = ColorGradeConfig {
        lut_file_id: 300,
        ..ColorGradeConfig::default()
    };
    let names = ["Alpha", "Bravo", "Charlie"].map(str::to_owned);
    let source = color_grade_source(
        &config,
        &AdaptiveToneConfig::legacy_disabled(),
        &names,
        &[100, 200, 300],
    );
    let selector = source
        .options
        .iter()
        .find(|option| option.key == "lut_file")
        .expect("LUT selector");
    assert!(matches!(selector.value, ShaderOptionValue::Integer(2)));

    let reordered_names = ["Charlie", "Alpha", "Bravo"].map(str::to_owned);
    let mut reordered = color_grade_source(
        &config,
        &AdaptiveToneConfig::legacy_disabled(),
        &reordered_names,
        &[300, 100, 200],
    );
    let selector_index = reordered
        .options
        .iter()
        .position(|option| option.key == "lut_file")
        .expect("reordered LUT selector");
    assert!(matches!(
        reordered.options[selector_index].value,
        ShaderOptionValue::Integer(0)
    ));
    reordered
        .set_option_integer(selector_index, 2)
        .expect("select Bravo");
    sync_color_grade_config(&reordered, &mut config);
    assert_eq!(config.lut_file_id, 200);
}

#[test]
fn final_color_phase_and_order_put_spatial_aa_before_bloom_and_grade() {
    let sources = embedded_effect_sources(&EmbeddedEffectsConfig::default());
    let final_kinds: Vec<EmbeddedEffectKind> = sources
        .iter()
        .filter(|source| source.phase() == ShaderPhase::FinalImageSpace)
        .filter_map(|source| source.embedded_effect_kind())
        .collect();
    assert_eq!(
        final_kinds,
        [
            EmbeddedEffectKind::FastFxaa,
            EmbeddedEffectKind::Nfaa,
            EmbeddedEffectKind::Axaa,
            EmbeddedEffectKind::Dlaa,
            EmbeddedEffectKind::Smaa,
            EmbeddedEffectKind::BloomingHdr,
            EmbeddedEffectKind::ColorGrade,
        ]
    );
    assert!(EmbeddedEffectKind::BloomingHdr.is_final_color());
    assert!(EmbeddedEffectKind::ColorGrade.is_final_color());
    assert!(!EmbeddedEffectKind::FastFxaa.is_final_color());
}

#[test]
fn motion_blur_menu_schema_round_trips_every_active_control() {
    let expected = MotionBlurConfig {
        enabled: true,
        quality: MotionBlurQuality::Ultra,
        shutter_angle: 315.0,
        max_blur_pixels: 42.0,
        minimum_velocity_pixels: 1.25,
        first_person_strength: 0.2,
    };
    let source = motion_blur_source(&expected);
    let schema: Vec<(&str, f32, f32)> = source
        .options
        .iter()
        .map(|option| (option.key.as_str(), option.min, option.max))
        .collect();
    assert_eq!(
        schema,
        [
            ("quality", 0.0, 2.0),
            ("shutter_angle", 0.0, 360.0),
            ("max_blur_pixels", 0.0, 48.0),
            ("minimum_velocity_pixels", 0.0, 2.0),
        ]
    );
    assert!(matches!(
        source.options[0].value,
        ShaderOptionValue::Integer(2)
    ));
    let quality_choices: Vec<&str> = source.options[0]
        .choices
        .as_deref()
        .expect("quality choices")
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(quality_choices, ["Performance", "High", "Ultra"]);

    let mut actual = MotionBlurConfig::default();
    sync_motion_blur_config(&source, &mut actual);
    assert_eq!(actual, expected);
}

#[test]
fn third_person_motion_blur_metadata_stays_after_dof_and_before_final_color() {
    let sources = embedded_effect_sources(&EmbeddedEffectsConfig::default());
    let dof = sources
        .iter()
        .position(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::DepthOfField))
        .expect("depth of field");
    let motion_blur = sources
        .iter()
        .position(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::MotionBlur))
        .expect("motion blur");
    let final_color = sources
        .iter()
        .position(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::FastFxaa))
        .expect("final color phase");
    assert!(dof < motion_blur);
    assert_eq!(
        sources[motion_blur].phase(),
        ShaderPhase::ScenePostImageSpace
    );
    assert_eq!(sources[final_color].phase(), ShaderPhase::FinalImageSpace);
}
