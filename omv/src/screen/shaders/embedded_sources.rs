//! Menu metadata and shader-constant bindings for the built-in passes.

use super::*;

pub(super) fn volumetric_fog_source(config: &VolumetricFogConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::VolumetricFog,
        "Volumetric Fog",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::VolumetricFog),
        vec![
            float_option(
                "density",
                "Distance density",
                config.density,
                0.0,
                0.001,
                3,
                0,
            ),
            float_option(
                "height_density",
                "Height density",
                config.height_density,
                0.0,
                0.001,
                3,
                1,
            ),
            float_option(
                "height_falloff",
                "Height falloff",
                config.height_falloff,
                0.000001,
                0.01,
                3,
                2,
            ),
            float_option(
                "base_height",
                "Base world height",
                config.base_height,
                -100_000.0,
                100_000.0,
                3,
                3,
            ),
            float_option(
                "max_distance",
                "Maximum distance",
                config.max_distance,
                1_000.0,
                250_000.0,
                4,
                0,
            ),
            float_option(
                "scattering_albedo",
                "Scattering albedo",
                config.scattering_albedo,
                0.0,
                1.0,
                4,
                1,
            ),
            float_option(
                "noise_amount",
                "Density variation",
                config.noise_amount,
                0.0,
                1.0,
                4,
                2,
            ),
            float_option(
                "noise_scale",
                "Noise world scale",
                config.noise_scale,
                0.000001,
                0.05,
                4,
                3,
            ),
            float_option(
                "noise_speed",
                "Noise speed",
                config.noise_speed,
                0.0,
                1.0,
                5,
                0,
            ),
            float_option(
                "temporal_stability",
                "Temporal stability",
                config.temporal_stability,
                0.0,
                0.98,
                5,
                1,
            ),
            integer_choice_option(
                "quality",
                "Quality",
                config.quality.index(),
                &["Performance", "High", "Ultra"],
                5,
                2,
            ),
            integer_choice_option(
                "debug_view",
                "Debug view",
                config.debug_view,
                &[
                    "Off",
                    "Nearest depth",
                    "Depth span",
                    "World height",
                    "Source alpha",
                    "HDR range",
                    "Optical depth / transmittance",
                    "Integrated scattering",
                    "Bilateral acceptance",
                ],
                5,
                3,
            ),
        ],
    )
}

pub(crate) fn reset_volumetric_fog_defaults(source: &mut ScreenShaderSource) -> bool {
    if source.embedded_effect_kind() != Some(EmbeddedEffectKind::VolumetricFog) {
        return false;
    }

    let enabled = source.enabled;
    let mut defaults = volumetric_fog_source(&VolumetricFogConfig::default());
    defaults.enabled = enabled;
    *source = defaults;
    true
}

pub(super) fn volumetric_lighting_source(config: &VolumetricLightingConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::VolumetricLighting,
        "Volumetric Lighting",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::VolumetricLighting),
        vec![
            float_option("intensity", "Intensity", config.intensity, 0.0, 8.0, 3, 0),
            float_option(
                "medium_density",
                "Lighting medium density",
                config.medium_density,
                0.0,
                0.001,
                3,
                1,
            ),
            float_option(
                "max_distance",
                "Maximum distance",
                config.max_distance,
                1_000.0,
                250_000.0,
                3,
                2,
            ),
            float_option(
                "anisotropy",
                "Anisotropy",
                config.anisotropy,
                -0.8,
                0.9,
                3,
                3,
            ),
            float_option(
                "shaft_strength",
                "Shaft visibility strength",
                config.shaft_strength,
                0.0,
                1.0,
                4,
                0,
            ),
            float_option(
                "sun_disk_boost",
                "Sun disk boost",
                config.sun_disk_boost,
                0.0,
                8.0,
                4,
                1,
            ),
            integer_choice_option(
                "shaft_quality",
                "Shaft quality",
                config.shaft_quality.index(),
                &["Performance", "High", "Ultra"],
                4,
                2,
            ),
            integer_choice_option(
                "directional_occlusion",
                "Directional occlusion",
                config.directional_occlusion.index(),
                &["Screen space", "World cascades", "Off"],
                7,
                0,
            ),
            bool_option(
                "local_lights_enabled",
                "Enable screen-space local lights",
                config.local_lights_enabled,
                5,
                0,
            ),
            float_option(
                "local_lights_intensity",
                "Local-light intensity",
                config.local_lights_intensity,
                0.0,
                4.0,
                5,
                1,
            ),
            integer_choice_option(
                "local_lights_quality",
                "Local-light quality",
                config.local_lights_quality.index(),
                &["Performance", "High", "Ultra"],
                5,
                2,
            ),
            integer_choice_option(
                "debug_view",
                "Debug view",
                config.debug_view,
                &[
                    "Off",
                    "Shaft mask",
                    "Shaft visibility",
                    "Phase response",
                    "Directional scattering",
                    "Combined acceptance",
                    "Local-light bounds",
                    "Local attenuation",
                    "Local scattering",
                ],
                5,
                3,
            ),
        ],
    )
}

pub(super) fn temporal_aa_source(config: &TemporalAaConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::TemporalAa,
        "Temporal AA",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::TemporalAa),
        vec![
            float_option(
                "history_weight",
                "History weight",
                config.history_weight,
                0.0,
                0.98,
                3,
                0,
            ),
            float_option(
                "clamp_strength",
                "Clamp strength",
                config.clamp_strength,
                0.25,
                2.0,
                3,
                1,
            ),
            float_option("sharpness", "Sharpness", config.sharpness, 0.0, 1.0, 3, 2),
            float_option(
                "jitter_scale",
                "Jitter scale",
                config.jitter_scale,
                0.0,
                1.5,
                3,
                3,
            ),
        ],
    )
}

pub(super) fn fast_fxaa_source(config: &FastFxaaConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::FastFxaa,
        "Fast FXAA",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::FastFxaa),
        vec![
            float_option(
                "edge_threshold",
                "Edge threshold",
                config.edge_threshold,
                0.03,
                0.20,
                3,
                0,
            ),
            float_option(
                "reduce",
                "Direction reduce",
                config.reduce,
                0.05,
                0.60,
                3,
                1,
            ),
            float_option("span", "Maximum span", config.span, 1.0, 8.0, 3, 2),
            float_option("blend", "Blend", config.blend, 0.0, 1.0, 3, 3),
        ],
    )
}

pub(super) fn nfaa_source(config: &NfaaConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::Nfaa,
        "NFAA",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::Nfaa),
        vec![
            float_option("aa_power", "AA power", config.aa_power, 1.0, 32.0, 3, 0),
            float_option(
                "mask_adjust",
                "Mask adjust",
                config.mask_adjust,
                0.0,
                2.0,
                3,
                1,
            ),
            integer_choice_option(
                "debug_view",
                "Debug view",
                config.debug_view,
                &["Off", "Edge mask", "Normals"],
                3,
                2,
            ),
        ],
    )
}

pub(super) fn axaa_source(config: &AxaaConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::Axaa,
        "AXAA",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::Axaa),
        Vec::new(),
    )
}

pub(super) fn dlaa_source(config: &DlaaConfig) -> ScreenShaderSource {
    embedded_pipeline_source(
        EmbeddedEffectKind::Dlaa,
        "DLAA",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::Dlaa),
        vec![integer_choice_option(
            "debug_view",
            "Debug view",
            config.debug_view,
            &["Off", "Edge mask A", "Edge mask B"],
            3,
            0,
        )],
        2,
    )
}

pub(super) fn smaa_source(config: &SmaaConfig) -> ScreenShaderSource {
    embedded_pipeline_source(
        EmbeddedEffectKind::Smaa,
        "SMAA 1x",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::Smaa),
        vec![
            integer_choice_option(
                "edge_detection",
                "Edge detection",
                config.edge_detection,
                &["Luma", "Color"],
                3,
                0,
            ),
            float_option("threshold", "Threshold", config.threshold, 0.02, 0.30, 3, 1),
            float_option(
                "corner_rounding",
                "Corner rounding",
                config.corner_rounding,
                0.0,
                100.0,
                4,
                0,
            ),
            integer_choice_option(
                "debug_view",
                "Debug view",
                config.debug_view,
                &["Off", "Edges", "Blend weights"],
                4,
                1,
            ),
        ],
        3,
    )
}

pub(super) fn fast_ao_source(config: &FastAoConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::FastAmbientOcclusion,
        "Fast Ambient Occlusion",
        config.enabled,
        crate::config::EmbeddedEffectsConfig::phase_for_kind(
            EmbeddedEffectKind::FastAmbientOcclusion,
        ),
        vec![
            float_option("strength", "Strength", config.strength, 0.0, 8.0, 3, 0),
            float_option(
                "radius_scale",
                "Radius scale",
                config.radius_scale,
                8.0,
                260.0,
                3,
                1,
            ),
            float_option(
                "max_radius_pixels",
                "Max radius",
                config.max_radius_pixels,
                1.0,
                48.0,
                3,
                2,
            ),
            float_option(
                "range_scale",
                "Range scale",
                config.range_scale,
                0.006,
                0.2,
                3,
                3,
            ),
            bool_option("debug_depth", "Debug depth view", config.debug_depth, 4, 0),
            bool_option(
                "depth_reversed",
                "Reversed depth",
                config.depth_reversed,
                4,
                1,
            ),
            float_option(
                "min_ambient",
                "Min ambient",
                config.min_ambient,
                0.05,
                0.75,
                4,
                2,
            ),
            float_option(
                "luminance_protection",
                "Luma protect",
                config.luminance_protection,
                0.0,
                1.0,
                4,
                3,
            ),
            float_option("stability", "Stability", config.stability, 0.0, 1.0, 5, 0),
            float_option(
                "first_person_mask",
                "1P mask",
                config.first_person_mask,
                0.0,
                1.0,
                5,
                1,
            ),
            float_option("fog_fade", "Fog fade", config.fog_fade, 0.0, 1.0, 5, 2),
        ],
    )
}

pub(super) fn contact_ao_source(config: &ContactAoConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::ContactAmbientOcclusion,
        "Contact Ambient Occlusion",
        config.enabled,
        crate::config::EmbeddedEffectsConfig::phase_for_kind(
            EmbeddedEffectKind::ContactAmbientOcclusion,
        ),
        vec![
            float_option("strength", "Strength", config.strength, 0.0, 5.0, 3, 0),
            float_option(
                "radius_pixels",
                "Radius px",
                config.radius_pixels,
                1.0,
                14.0,
                3,
                1,
            ),
            float_option(
                "range_scale",
                "Range scale",
                config.range_scale,
                0.003,
                0.08,
                3,
                2,
            ),
            float_option(
                "bias_scale",
                "Bias scale",
                config.bias_scale,
                0.0,
                0.001,
                3,
                3,
            ),
            bool_option(
                "depth_reversed",
                "Reversed depth",
                config.depth_reversed,
                4,
                1,
            ),
            float_option(
                "min_ambient",
                "Min ambient",
                config.min_ambient,
                0.2,
                0.95,
                4,
                2,
            ),
            float_option("stability", "Stability", config.stability, 0.0, 1.0, 4, 3),
            float_option(
                "first_person_mask",
                "1P mask",
                config.first_person_mask,
                0.0,
                1.0,
                5,
                0,
            ),
            float_option("fog_fade", "Fog fade", config.fog_fade, 0.0, 1.0, 5, 1),
        ],
    )
}

pub(super) fn blooming_hdr_source(config: &BloomingHdrConfig) -> ScreenShaderSource {
    let mut multiscale = bool_option("multiscale", "Multiscale bloom", config.multiscale, 3, 0);
    multiscale.binding = None; // Selects the CPU pass schedule, not an option lane.
    embedded_source(
        EmbeddedEffectKind::BloomingHdr,
        "Bloom and HDR",
        config.enabled,
        crate::config::EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::BloomingHdr),
        vec![
            float_option(
                "bloom_intensity",
                "Bloom intensity",
                config.bloom_intensity,
                0.0,
                1.5,
                3,
                0,
            ),
            float_option(
                "bright_threshold",
                "Bright threshold",
                config.bright_threshold,
                0.25,
                0.95,
                3,
                1,
            ),
            float_option(
                "radius_pixels",
                "Spread",
                config.radius_pixels,
                0.5,
                7.0,
                3,
                2,
            ),
            float_option("soft_knee", "Soft knee", config.soft_knee, 0.02, 0.65, 3, 3),
            float_option(
                "exposure_bias",
                "Bloom exposure",
                config.exposure_bias,
                -0.5,
                0.5,
                4,
                0,
            ),
            float_option(
                "highlight_shoulder",
                "Bloom blend",
                config.highlight_shoulder,
                0.0,
                1.0,
                4,
                1,
            ),
            float_option(
                "saturation",
                "Bloom saturation",
                config.saturation,
                0.0,
                1.5,
                4,
                2,
            ),
            float_option("warmth", "Bloom warmth", config.warmth, -1.0, 1.0, 4, 3),
            float_option(
                "shadow_lift",
                "Bloom lift",
                config.shadow_lift,
                0.0,
                1.0,
                5,
                0,
            ),
            float_option("dither", "Dither", config.dither, 0.0, 1.0, 5, 1),
            bool_option("debug_bloom", "Debug bloom", config.debug_bloom, 5, 2),
            float_option(
                "atmosphere",
                "Atmosphere",
                config.atmosphere,
                0.0,
                1.0,
                5,
                3,
            ),
            multiscale,
        ],
    )
}

pub(super) fn color_grade_source(
    config: &ColorGradeConfig,
    adaptive_tone: &AdaptiveToneConfig,
    lut_names: &[String],
    lut_ids: &[u32],
) -> ScreenShaderSource {
    let selected_lut = lut_ids
        .iter()
        .position(|id| *id == config.lut_file_id)
        .unwrap_or(0) as i32;
    embedded_source(
        EmbeddedEffectKind::ColorGrade,
        "Final Color Pipeline",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::ColorGrade),
        vec![
            float_option(
                "strength",
                "Master strength",
                config.strength,
                0.0,
                1.0,
                10,
                0,
            ),
            bool_option(
                "color_grading_enabled",
                "Color grading",
                config.color_grading_enabled,
                15,
                0,
            ),
            float_option(
                "exposure",
                "Brightness (EV)",
                config.exposure,
                -1.5,
                1.5,
                10,
                1,
            ),
            float_option("contrast", "Contrast", config.contrast, -0.5, 0.5, 10, 2),
            float_option(
                "saturation",
                "Saturation",
                config.saturation,
                0.0,
                ColorGradeConfig::MAX_SATURATION,
                10,
                3,
            ),
            float_option("vibrance", "Vibrance", config.vibrance, -1.0, 1.0, 11, 0),
            float_option(
                "temperature",
                "Temperature",
                config.temperature,
                -1.0,
                1.0,
                11,
                1,
            ),
            float_option("tint", "Green / magenta", config.tint, -1.0, 1.0, 11, 2),
            float_option(
                "black_fade",
                "Black fade",
                config.black_fade,
                0.0,
                1.0,
                11,
                3,
            ),
            float_option(
                "highlight_rolloff",
                "Highlight rolloff",
                config.highlight_rolloff,
                0.0,
                1.0,
                12,
                0,
            ),
            bool_option("lut_enabled", "LUT", config.lut_enabled, 15, 1),
            integer_choice_option_owned(
                "lut_file",
                "LUT file",
                selected_lut,
                lut_names,
                lut_ids,
                12,
                1,
            ),
            float_option(
                "lut_strength",
                "LUT strength",
                config.lut_strength,
                0.0,
                1.0,
                12,
                2,
            ),
            float_option(
                "environment_response",
                "Native environment response",
                config.environment_response,
                0.0,
                1.0,
                12,
                3,
            ),
            bool_option("deband_enabled", "Debanding", config.deband_enabled, 15, 2),
            float_option(
                "deband",
                "Debanding strength",
                config.deband,
                0.0,
                1.0,
                13,
                0,
            ),
            bool_option(
                "film_grain_enabled",
                "Film grain",
                config.film_grain_enabled,
                15,
                3,
            ),
            float_option(
                "film_grain",
                "Film grain strength",
                config.film_grain,
                0.0,
                2.0,
                13,
                1,
            ),
            float_option(
                "film_grain_size",
                "Film grain size",
                config.film_grain_size,
                0.3,
                3.0,
                14,
                1,
            ),
            bool_option(
                "vignette_enabled",
                "Vignette",
                config.vignette_enabled,
                16,
                0,
            ),
            float_option(
                "vignette",
                "Vignette strength",
                config.vignette,
                0.0,
                1.0,
                13,
                2,
            ),
            bool_option(
                "halation_enabled",
                "Halation",
                config.halation_enabled,
                16,
                1,
            ),
            float_option(
                "halation",
                "Halation strength",
                config.halation,
                0.0,
                1.0,
                13,
                3,
            ),
            bool_option(
                "chromatic_aberration_enabled",
                "Chromatic aberration",
                config.chromatic_aberration_enabled,
                16,
                2,
            ),
            float_option(
                "chromatic_aberration",
                "Chromatic aberration pixels",
                config.chromatic_aberration,
                0.0,
                12.0,
                16,
                3,
            ),
            bool_option(
                "debug_split",
                "Before / after split",
                config.debug_split,
                14,
                0,
            ),
            bool_option(
                "auto_exposure_enabled",
                "Auto exposure",
                adaptive_tone.auto_exposure_enabled,
                19,
                0,
            ),
            float_option(
                "exposure_range_ev",
                "Exposure range EV",
                adaptive_tone.exposure_range_ev,
                0.0,
                AdaptiveToneConfig::MAX_EXPOSURE_RANGE_EV,
                19,
                1,
            ),
            float_option(
                "adaptation_speed",
                "Adaptation speed",
                adaptive_tone.adaptation_speed,
                AdaptiveToneConfig::MIN_ADAPTATION_SPEED,
                AdaptiveToneConfig::MAX_ADAPTATION_SPEED,
                19,
                2,
            ),
            integer_choice_option(
                "tone_mapper_mode",
                "Tone mapping",
                adaptive_tone.tone_mapper_mode.index(),
                &["Off", "Neutral", "Automatic"],
                19,
                3,
            ),
            float_option(
                "tone_mapper_strength",
                "Tone strength",
                adaptive_tone.tone_mapper_strength,
                0.0,
                AdaptiveToneConfig::MAX_TONE_MAPPER_STRENGTH,
                20,
                0,
            ),
        ],
    )
}

pub(super) fn sunshafts_source(config: &SunshaftsConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::Sunshafts,
        "Sun Shafts",
        config.enabled,
        crate::config::EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::Sunshafts),
        vec![
            float_option("intensity", "Intensity", config.intensity, 0.0, 2.5, 3, 0),
            float_option("exposure", "Exposure", config.exposure, 0.0, 2.8, 3, 1),
            float_option("decay", "Decay", config.decay, 0.65, 1.035, 3, 2),
            float_option("density", "Ray contrast", config.density, 0.20, 1.35, 3, 3),
            float_option("force", "Force", config.force, 0.0, 4.0, 4, 0),
            float_option(
                "bright_threshold",
                "Sun source response",
                config.bright_threshold,
                0.28,
                0.95,
                4,
                2,
            ),
            float_option("warmth", "Warmth", config.warmth, 0.0, 1.0, 4, 3),
            float_option(
                "first_person_occlusion",
                "1P occlusion",
                config.first_person_occlusion,
                0.0,
                1.0,
                5,
                0,
            ),
            float_option(
                "sun_falloff",
                "Sun falloff",
                config.sun_falloff,
                0.16,
                1.20,
                5,
                1,
            ),
            bool_option(
                "depth_reversed",
                "Reversed depth",
                config.depth_reversed,
                5,
                2,
            ),
            bool_option("debug_mask", "Debug mask", config.debug_mask, 5, 3),
            integer_option(
                "sun_sample_px",
                "Ray jitter",
                config.sun_sample_px,
                2,
                48,
                7,
                0,
            ),
            float_option(
                "medium_response",
                "Fog visibility gain",
                config.medium_response,
                0.0,
                2.0,
                7,
                2,
            ),
            float_option(
                "occlusion_softness",
                "Occlusion softness",
                config.occlusion_softness,
                0.0,
                0.75,
                7,
                3,
            ),
        ],
    )
}

pub(super) fn depth_of_field_source(config: &DepthOfFieldConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::DepthOfField,
        "Depth of Field",
        config.enabled,
        crate::config::EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::DepthOfField),
        vec![
            bool_option(
                "respect_vanilla_dof",
                "Respect native DOF",
                config.respect_vanilla_dof,
                15,
                0,
            ),
            integer_choice_option(
                "focus_mode",
                "Focus mode",
                config.focus_mode.index(),
                &["Auto", "Manual"],
                15,
                1,
            ),
            integer_choice_option(
                "quality",
                "Quality",
                config.quality.index(),
                &["Balanced", "High", "Ultra"],
                15,
                2,
            ),
            integer_choice_option(
                "blur_style",
                "Blur style",
                config.blur_style.index(),
                &["Round", "Soft"],
                15,
                3,
            ),
            float_option(
                "manual_focus_distance",
                "Manual focus distance",
                config.manual_focus_distance,
                0.1,
                2_000_000.0,
                16,
                0,
            ),
            float_option(
                "focus_sample_radius",
                "Focus sample radius",
                config.focus_sample_radius,
                0.0,
                0.50,
                16,
                1,
            ),
            float_option(
                "focus_cluster_tolerance",
                "Focus cluster tolerance",
                config.focus_cluster_tolerance,
                0.001,
                4.0,
                16,
                2,
            ),
            float_option(
                "focus_deadband",
                "Autofocus hysteresis",
                config.focus_deadband,
                0.0,
                1.0,
                16,
                3,
            ),
            float_option(
                "focus_near_seconds",
                "Near focus seconds",
                config.focus_near_seconds,
                0.001,
                10.0,
                17,
                0,
            ),
            float_option(
                "focus_far_seconds",
                "Far focus seconds",
                config.focus_far_seconds,
                0.001,
                10.0,
                17,
                1,
            ),
            float_option(
                "focus_range",
                "Near focus falloff",
                config.focus_range,
                0.001,
                16.0,
                17,
                2,
            ),
            float_option(
                "far_focus_range",
                "Far focus falloff",
                config.far_focus_range,
                0.001,
                16.0,
                20,
                1,
            ),
            float_option(
                "near_strength",
                "Near strength",
                config.near_strength,
                0.0,
                8.0,
                17,
                3,
            ),
            float_option(
                "far_strength",
                "Far strength",
                config.far_strength,
                0.0,
                8.0,
                18,
                0,
            ),
            float_option(
                "near_radius_pixels",
                "Near radius at 1080p",
                config.near_radius_pixels,
                0.0,
                256.0,
                18,
                1,
            ),
            float_option(
                "far_radius_pixels",
                "Far radius at 1080p",
                config.far_radius_pixels,
                0.0,
                512.0,
                18,
                2,
            ),
            float_option(
                "first_person_strength",
                "First-person strength",
                config.first_person_strength,
                0.0,
                4.0,
                18,
                3,
            ),
            float_option(
                "distant_blur_strength",
                "Distant blur strength",
                config.distant_blur_strength,
                0.0,
                8.0,
                19,
                0,
            ),
            float_option(
                "distant_blur_start",
                "Distant blur start",
                config.distant_blur_start,
                0.1,
                2_000_000.0,
                19,
                1,
            ),
            float_option(
                "distant_blur_end",
                "Distant blur end",
                config.distant_blur_end,
                0.2,
                4_000_000.0,
                19,
                2,
            ),
            float_option(
                "sky_blur_strength",
                "Sky blur strength",
                config.sky_blur_strength,
                0.0,
                1.0,
                19,
                3,
            ),
            float_option(
                "softness",
                "Soft blur amount",
                config.softness,
                0.0,
                1.0,
                20,
                0,
            ),
        ],
    )
}

pub(super) fn motion_blur_source(config: &MotionBlurConfig) -> ScreenShaderSource {
    embedded_source(
        EmbeddedEffectKind::MotionBlur,
        "Motion Blur",
        config.enabled,
        EmbeddedEffectsConfig::phase_for_kind(EmbeddedEffectKind::MotionBlur),
        vec![
            integer_choice_option(
                "quality",
                "Quality",
                config.quality.index(),
                &["Performance", "High", "Ultra"],
                21,
                0,
            ),
            float_option(
                "shutter_angle",
                "Shutter angle",
                config.shutter_angle,
                0.0,
                360.0,
                21,
                1,
            ),
            float_option(
                "max_blur_pixels",
                "Maximum blur pixels",
                config.max_blur_pixels,
                0.0,
                48.0,
                21,
                2,
            ),
            float_option(
                "minimum_velocity_pixels",
                "Minimum velocity pixels",
                config.minimum_velocity_pixels,
                0.0,
                2.0,
                21,
                3,
            ),
        ],
    )
}

fn embedded_source(
    kind: EmbeddedEffectKind,
    name: &str,
    enabled: bool,
    phase: ShaderPhase,
    options: Vec<ShaderOption>,
) -> ScreenShaderSource {
    let mut source = ScreenShaderSource {
        kind: ScreenShaderSourceKind::EmbeddedEffect(kind),
        name: name.to_owned(),
        path: PathBuf::from("<embedded>"),
        config_path: PathBuf::from(crate::config::CONFIG_PATH),
        shader_id: None,
        shader_version: None,
        source_revision: 0,
        bytecode: None,
        enabled,
        phase,
        pass_count: MIN_SHADER_PASSES,
        options,
        option_constants: Vec::new(),
        shader_error: None,
        config_error: None,
        shader_stamp: FileStamp::default(),
        config_stamp: FileStamp::default(),
    };
    source.rebuild_option_constants();
    source
}

fn embedded_pipeline_source(
    kind: EmbeddedEffectKind,
    name: &str,
    enabled: bool,
    phase: ShaderPhase,
    options: Vec<ShaderOption>,
    pass_count: u32,
) -> ScreenShaderSource {
    let mut source = embedded_source(kind, name, enabled, phase, options);
    source.pass_count = sanitize_pass_count(pass_count);
    source
}

fn float_option(
    key: &str,
    label: &str,
    value: f32,
    min: f32,
    max: f32,
    register: u32,
    component: usize,
) -> ShaderOption {
    option(
        key,
        label,
        ShaderOptionValue::Float(value),
        min,
        max,
        register,
        component,
    )
}

fn integer_option(
    key: &str,
    label: &str,
    value: i32,
    min: i32,
    max: i32,
    register: u32,
    component: usize,
) -> ShaderOption {
    option(
        key,
        label,
        ShaderOptionValue::Integer(value),
        min as f32,
        max as f32,
        register,
        component,
    )
}

fn integer_choice_option(
    key: &str,
    label: &str,
    value: i32,
    choices: &'static [&'static str],
    register: u32,
    component: usize,
) -> ShaderOption {
    let mut option = integer_option(
        key,
        label,
        value,
        0,
        choices.len().saturating_sub(1) as i32,
        register,
        component,
    );
    option.choices = Some(choices.iter().map(|choice| (*choice).to_owned()).collect());
    option
}

fn integer_choice_option_owned(
    key: &str,
    label: &str,
    value: i32,
    choices: &[String],
    choice_ids: &[u32],
    register: u32,
    component: usize,
) -> ShaderOption {
    debug_assert_eq!(choices.len(), choice_ids.len());
    let mut option = integer_option(
        key,
        label,
        value,
        0,
        choices.len().saturating_sub(1) as i32,
        register,
        component,
    );
    option.choices = Some(choices.to_vec());
    option.choice_ids = Some(choice_ids.to_vec());
    option
}

fn bool_option(
    key: &str,
    label: &str,
    value: bool,
    register: u32,
    component: usize,
) -> ShaderOption {
    option(
        key,
        label,
        ShaderOptionValue::Bool(value),
        0.0,
        1.0,
        register,
        component,
    )
}

fn option(
    key: &str,
    label: &str,
    value: ShaderOptionValue,
    min: f32,
    max: f32,
    register: u32,
    component: usize,
) -> ShaderOption {
    ShaderOption {
        key: key.to_owned(),
        label: label.to_owned(),
        value,
        min,
        max,
        choices: None,
        choice_ids: None,
        binding: Some(ConstantBinding {
            register,
            component,
        }),
        constant: Some(format!("c{}.{}", register, component_name(component))),
    }
}
