//! Working-look TOML writes preserve the existing document and publish a revision.

use super::*;
use toml_edit::{DocumentMut, value};

/// Persists the working look and returns the exact bytes published for conflict tracking.
pub(crate) fn save_menu_config(
    config: &GraphicsMenuConfig,
    current_shadows: impl FnOnce() -> NativeShadowsConfig,
) -> Result<crate::file_io::TextRevision> {
    let path = Path::new(CONFIG_PATH);
    let (content, working_exists) = match fs::read_to_string(path) {
        Ok(content) => (content, true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (
            fs::read_to_string(DEFAULT_CONFIG_PATH)
                .unwrap_or_else(|_| include_str!("../../config/omv.toml").to_owned()),
            false,
        ),
        Err(err) => {
            return Err(err).with_context(|| format!("failed to read {}", path.display()));
        }
    };
    let mut doc = if content.trim().is_empty() {
        DocumentMut::new()
    } else {
        content
            .parse::<DocumentMut>()
            .with_context(|| format!("failed to parse {}", path.display()))?
    };

    doc["config_schema_version"] = value(i64::from(CONFIG_SCHEMA_VERSION));
    doc["graphics"]["screen_space_shaders"] = value(config.screen_space_shaders);
    if let Some(graphics) = doc["graphics"].as_table_mut() {
        graphics.remove("imgui_menu");
    }
    doc["graphics"]["menu_toggle_key"] = value(config.menu_toggle_key as i64);
    doc["graphics"]["shader_scan_interval_ms"] =
        value(config.shader_scan_interval_ms.min(i64::MAX as u64) as i64);
    doc["graphics"]["depth_provider"] = value(config.depth_provider.config_value());
    doc["graphics"]["msaa_samples"] = value(Msaa::requested() as i64);
    save_adaptive_tone_config(&mut doc, &config.adaptive_tone);
    save_embedded_effect_config(&mut doc, &config.embedded_effects);
    // The render-thread value graph deliberately excludes Shadows. The
    // persistence worker reads its coherent post-Deferred atomic snapshot.
    save_native_shadows_config(&mut doc, &current_shadows());
    save_native_sky_config(&mut doc, &config.native_sky);
    doc["graphics"]["native_pbr"]["enabled"] = value(config.native_pbr.enabled);
    if let Some(native_pbr) = doc["graphics"]["native_pbr"].as_table_mut() {
        native_pbr.remove("terrain_enabled");
        native_pbr.remove("close_terrain_enabled");
        native_pbr.remove("terrain_fade_enabled");
        native_pbr.remove("terrain_lod_enabled");
        native_pbr.remove("object_default");
        native_pbr.remove("object_rain");
        native_pbr.remove("object_night");
        native_pbr.remove("object_night_rain");
        native_pbr.remove("object_interior");
        native_pbr.remove("terrain_default");
        native_pbr.remove("terrain_rain");
        native_pbr.remove("terrain_night");
        native_pbr.remove("terrain_night_rain");
    }
    doc["graphics"]["native_pbr"]["debug_log_draws"] = value(config.native_pbr.debug_log_draws);
    doc["graphics"]["native_pbr"]["object_roughness_scale"] =
        value(config.native_pbr.object_roughness_scale as f64);
    doc["graphics"]["native_pbr"]["object_light_scale"] =
        value(config.native_pbr.object_light_scale as f64);
    doc["graphics"]["native_pbr"]["object_ambient_scale"] =
        value(config.native_pbr.object_ambient_scale as f64);
    doc["graphics"]["native_pbr"]["object_albedo_saturation"] =
        value(config.native_pbr.object_albedo_saturation as f64);
    doc["graphics"]["native_pbr"]["terrain_metallicness"] =
        value(config.native_pbr.terrain_metallicness as f64);
    doc["graphics"]["native_pbr"]["terrain_roughness_scale"] =
        value(config.native_pbr.terrain_roughness_scale as f64);
    doc["graphics"]["native_pbr"]["terrain_light_scale"] =
        value(config.native_pbr.terrain_light_scale as f64);
    doc["graphics"]["native_pbr"]["terrain_ambient_scale"] =
        value(config.native_pbr.terrain_ambient_scale as f64);
    doc["graphics"]["native_pbr"]["terrain_albedo_saturation"] =
        value(config.native_pbr.terrain_albedo_saturation as f64);
    doc["graphics"]["native_pbr"]["terrain_lod_noise_scale"] =
        value(finite_clamp(config.native_pbr.terrain_lod_noise_scale, 1.0, 0.0, 1.0) as f64);
    doc["graphics"]["native_pbr"]["terrain_lod_noise_tile"] =
        value(config.native_pbr.terrain_lod_noise_tile as f64);
    if let Some(native_pbr) = doc["graphics"]["native_pbr"].as_table_mut() {
        native_pbr.remove("experimental_shader_replacement");
        native_pbr.remove("require_vanilla_prologues");
        native_pbr.remove("metallicness");
        native_pbr.remove("roughness_scale");
        native_pbr.remove("light_scale");
        native_pbr.remove("ambient_scale");
        native_pbr.remove("albedo_saturation");
    }
    save_diagnostics_config(&mut doc, config);

    let updated = doc.to_string();
    if working_exists && updated == content {
        return Ok(crate::file_io::TextRevision::of(content.as_bytes()));
    }

    crate::file_io::atomic_write_text(path, &updated)?;
    Ok(crate::file_io::TextRevision::of(updated.as_bytes()))
}

pub(super) fn save_adaptive_tone_config(doc: &mut DocumentMut, config: &AdaptiveToneConfig) {
    let config = config.sanitized();
    doc["graphics"]["adaptive_tone"]["auto_exposure_enabled"] = value(config.auto_exposure_enabled);
    doc["graphics"]["adaptive_tone"]["exposure_range_ev"] = value(config.exposure_range_ev as f64);
    doc["graphics"]["adaptive_tone"]["adaptation_speed"] = value(config.adaptation_speed as f64);
    doc["graphics"]["adaptive_tone"]["tone_mapper_mode"] =
        value(config.tone_mapper_mode.config_value());
    doc["graphics"]["adaptive_tone"]["tone_mapper_strength"] =
        value(config.tone_mapper_strength as f64);
}

pub(super) fn save_native_shadows_config(doc: &mut DocumentMut, config: &NativeShadowsConfig) {
    let config = config.sanitized();
    doc["graphics"]["native_shadows"]["enabled"] = value(config.enabled);
    doc["graphics"]["native_shadows"]["exterior_enabled"] = value(config.exterior_enabled);
    doc["graphics"]["native_shadows"]["interior_enabled"] = value(config.interior_enabled);
    doc["graphics"]["native_shadows"]["exterior_darkness"] = value(config.exterior_darkness as f64);
    doc["graphics"]["native_shadows"]["exterior_distance"] = value(config.exterior_distance as f64);
    doc["graphics"]["native_shadows"]["cascade_split_lambda"] =
        value(config.cascade_split_lambda as f64);
    doc["graphics"]["native_shadows"]["contact_shadows"] = value(config.contact_shadows);
    doc["graphics"]["native_shadows"]["contact_distance"] = value(config.contact_distance as f64);
    doc["graphics"]["native_shadows"]["contact_ray_distance"] =
        value(config.contact_ray_distance as f64);
    doc["graphics"]["native_shadows"]["interior_darkness"] = value(config.interior_darkness as f64);
    doc["graphics"]["native_shadows"]["interior_shadowed_lights"] =
        value(config.interior_shadowed_lights as i64);
    doc["graphics"]["native_shadows"]["interior_light_radius_multiplier"] =
        value(config.interior_light_radius_multiplier as f64);
    doc["graphics"]["native_shadows"]["interior_light_draw_distance"] =
        value(config.interior_light_draw_distance as f64);
    doc["graphics"]["native_shadows"]["interior_receiver_bias"] =
        value(config.interior_receiver_bias as f64);
    // Append new detached-table controls after the released schema-one
    // sequence. The table is not preset-owned and is parsed only after
    // DeferredInit, but stable ordering still keeps diffs and recovery saves
    // predictable for existing users.
    doc["graphics"]["native_shadows"]["sun_shadows"] = value(config.sun_shadows);
    doc["graphics"]["native_shadows"]["dynamic_shadow_quality"] =
        value(config.dynamic_shadow_quality.config_value());
    doc["graphics"]["native_shadows"]["dynamic_shadow_fade_seconds"] =
        value(config.dynamic_shadow_fade_seconds as f64);
    doc["graphics"]["native_shadows"]["debug_logging"] = value(config.debug_logging);
}

pub(super) fn save_diagnostics_config(doc: &mut DocumentMut, config: &GraphicsMenuConfig) {
    doc["diagnostics"]["debug_log"] = value(config.debug_log);
    doc["diagnostics"]["frame_pacing_update_interval_ms"] = value(i64::from(
        sanitize_frame_pacing_update_interval_ms(config.frame_pacing_update_interval_ms),
    ));
}

fn save_native_sky_config(doc: &mut DocumentMut, config: &NativeSkyConfig) {
    doc["graphics"]["native_sky"]["enabled"] = value(config.enabled);
    doc["graphics"]["native_sky"]["atmosphere_thickness"] =
        value(config.atmosphere_thickness as f64);
    doc["graphics"]["native_sky"]["sun_influence"] = value(config.sun_influence as f64);
    doc["graphics"]["native_sky"]["sun_strength"] = value(config.sun_strength as f64);
    doc["graphics"]["native_sky"]["glare_strength"] = value(config.glare_strength as f64);
    doc["graphics"]["native_sky"]["star_strength"] = value(config.star_strength as f64);
    doc["graphics"]["native_sky"]["star_twinkle"] = value(config.star_twinkle as f64);
    doc["graphics"]["native_sky"]["cloud_transparency"] = value(config.cloud_transparency as f64);
    doc["graphics"]["native_sky"]["cloud_brightness"] = value(config.cloud_brightness as f64);
    doc["graphics"]["native_sky"]["cloud_normals"] = value(config.cloud_normals);
    doc["graphics"]["native_sky"]["use_sun_disk_color"] = value(config.use_sun_disk_color);
    doc["graphics"]["native_sky"]["sunset_red"] = value(config.sunset_red as f64);
    doc["graphics"]["native_sky"]["sunset_green"] = value(config.sunset_green as f64);
    doc["graphics"]["native_sky"]["sunset_blue"] = value(config.sunset_blue as f64);
    doc["graphics"]["native_sky"]["sky_multiplier"] = value(config.sky_multiplier as f64);
}

pub(super) fn save_embedded_effect_config(doc: &mut DocumentMut, config: &EmbeddedEffectsConfig) {
    let fog = &config.volumetric_fog;
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["enabled"] = value(fog.enabled);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["quality"] =
        value(fog.quality.config_value());
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["density"] = value(fog.density as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["height_density"] =
        value(fog.height_density as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["height_falloff"] =
        value(fog.height_falloff as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["base_height"] =
        value(fog.base_height as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["max_distance"] =
        value(fog.max_distance as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["scattering_albedo"] =
        value(fog.scattering_albedo as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["noise_amount"] =
        value(fog.noise_amount as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["noise_scale"] =
        value(fog.noise_scale as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["noise_speed"] =
        value(fog.noise_speed as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["temporal_stability"] =
        value(fog.temporal_stability as f64);
    doc["graphics"]["embedded_effects"]["volumetric_fog"]["debug_view"] =
        value(fog.debug_view as i64);

    let lighting = &config.volumetric_lighting;
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["enabled"] = value(lighting.enabled);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["intensity"] =
        value(lighting.intensity as f64);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["medium_density"] =
        value(lighting.medium_density as f64);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["max_distance"] =
        value(lighting.max_distance as f64);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["anisotropy"] =
        value(lighting.anisotropy as f64);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["shaft_strength"] =
        value(lighting.shaft_strength as f64);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["sun_disk_boost"] =
        value(lighting.sun_disk_boost as f64);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["shaft_quality"] =
        value(lighting.shaft_quality.config_value());
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["directional_occlusion"] =
        value(lighting.directional_occlusion.config_value());
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["local_lights_enabled"] =
        value(lighting.local_lights_enabled);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["local_lights_intensity"] =
        value(lighting.local_lights_intensity as f64);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["local_lights_quality"] =
        value(lighting.local_lights_quality.config_value());
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["temporal_stability"] =
        value(lighting.temporal_stability as f64);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["debug_view"] =
        value(lighting.debug_view as i64);
    doc["graphics"]["embedded_effects"]["volumetric_lighting"]["local_lights_fade_seconds"] =
        value(lighting.local_lights_fade_seconds as f64);

    let fast_fxaa = &config.fast_fxaa;
    doc["graphics"]["embedded_effects"]["fast_fxaa"]["enabled"] = value(fast_fxaa.enabled);
    doc["graphics"]["embedded_effects"]["fast_fxaa"]["edge_threshold"] =
        value(fast_fxaa.edge_threshold as f64);
    doc["graphics"]["embedded_effects"]["fast_fxaa"]["reduce"] = value(fast_fxaa.reduce as f64);
    doc["graphics"]["embedded_effects"]["fast_fxaa"]["span"] = value(fast_fxaa.span as f64);
    doc["graphics"]["embedded_effects"]["fast_fxaa"]["blend"] = value(fast_fxaa.blend as f64);

    let nfaa = &config.nfaa;
    doc["graphics"]["embedded_effects"]["nfaa"]["enabled"] = value(nfaa.enabled);
    doc["graphics"]["embedded_effects"]["nfaa"]["aa_power"] = value(nfaa.aa_power as f64);
    doc["graphics"]["embedded_effects"]["nfaa"]["mask_adjust"] = value(nfaa.mask_adjust as f64);
    doc["graphics"]["embedded_effects"]["nfaa"]["debug_view"] = value(nfaa.debug_view as i64);

    doc["graphics"]["embedded_effects"]["axaa"]["enabled"] = value(config.axaa.enabled);
    doc["graphics"]["embedded_effects"]["dlaa"]["enabled"] = value(config.dlaa.enabled);
    doc["graphics"]["embedded_effects"]["dlaa"]["debug_view"] =
        value(config.dlaa.debug_view as i64);

    let smaa = &config.smaa;
    doc["graphics"]["embedded_effects"]["smaa"]["enabled"] = value(smaa.enabled);
    if let Some(smaa_table) = doc["graphics"]["embedded_effects"]["smaa"].as_table_mut() {
        smaa_table.remove("max_search_steps");
    }
    doc["graphics"]["embedded_effects"]["smaa"]["edge_detection"] =
        value(smaa.edge_detection as i64);
    doc["graphics"]["embedded_effects"]["smaa"]["threshold"] = value(smaa.threshold as f64);
    doc["graphics"]["embedded_effects"]["smaa"]["corner_rounding"] =
        value(smaa.corner_rounding as f64);
    doc["graphics"]["embedded_effects"]["smaa"]["debug_view"] = value(smaa.debug_view as i64);

    let taa = &config.temporal_aa;
    doc["graphics"]["embedded_effects"]["temporal_aa"]["enabled"] = value(taa.enabled);
    doc["graphics"]["embedded_effects"]["temporal_aa"]["history_weight"] =
        value(taa.history_weight as f64);
    doc["graphics"]["embedded_effects"]["temporal_aa"]["clamp_strength"] =
        value(taa.clamp_strength as f64);
    doc["graphics"]["embedded_effects"]["temporal_aa"]["sharpness"] = value(taa.sharpness as f64);
    doc["graphics"]["embedded_effects"]["temporal_aa"]["jitter_scale"] =
        value(taa.jitter_scale as f64);
    let fast = &config.fast_ao;
    doc["graphics"]["embedded_effects"]["fast_ao"]["enabled"] = value(fast.enabled);
    doc["graphics"]["embedded_effects"]["fast_ao"]["strength"] = value(fast.strength as f64);
    doc["graphics"]["embedded_effects"]["fast_ao"]["radius_scale"] =
        value(fast.radius_scale as f64);
    doc["graphics"]["embedded_effects"]["fast_ao"]["max_radius_pixels"] =
        value(fast.max_radius_pixels as f64);
    doc["graphics"]["embedded_effects"]["fast_ao"]["range_scale"] = value(fast.range_scale as f64);
    doc["graphics"]["embedded_effects"]["fast_ao"]["debug_depth"] = value(fast.debug_depth);
    doc["graphics"]["embedded_effects"]["fast_ao"]["depth_reversed"] = value(fast.depth_reversed);
    doc["graphics"]["embedded_effects"]["fast_ao"]["min_ambient"] = value(fast.min_ambient as f64);
    doc["graphics"]["embedded_effects"]["fast_ao"]["luminance_protection"] =
        value(fast.luminance_protection as f64);
    doc["graphics"]["embedded_effects"]["fast_ao"]["stability"] = value(fast.stability as f64);
    doc["graphics"]["embedded_effects"]["fast_ao"]["first_person_mask"] =
        value(fast.first_person_mask as f64);
    doc["graphics"]["embedded_effects"]["fast_ao"]["fog_fade"] = value(fast.fog_fade as f64);

    let contact = &config.contact_ao;
    doc["graphics"]["embedded_effects"]["contact_ao"]["enabled"] = value(contact.enabled);
    doc["graphics"]["embedded_effects"]["contact_ao"]["strength"] = value(contact.strength as f64);
    doc["graphics"]["embedded_effects"]["contact_ao"]["radius_pixels"] =
        value(contact.radius_pixels as f64);
    doc["graphics"]["embedded_effects"]["contact_ao"]["range_scale"] =
        value(contact.range_scale as f64);
    doc["graphics"]["embedded_effects"]["contact_ao"]["bias_scale"] =
        value(contact.bias_scale as f64);
    doc["graphics"]["embedded_effects"]["contact_ao"]["depth_reversed"] =
        value(contact.depth_reversed);
    doc["graphics"]["embedded_effects"]["contact_ao"]["min_ambient"] =
        value(contact.min_ambient as f64);
    doc["graphics"]["embedded_effects"]["contact_ao"]["stability"] =
        value(contact.stability as f64);
    doc["graphics"]["embedded_effects"]["contact_ao"]["first_person_mask"] =
        value(contact.first_person_mask as f64);
    doc["graphics"]["embedded_effects"]["contact_ao"]["fog_fade"] = value(contact.fog_fade as f64);

    let bloom = &config.blooming_hdr;
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["enabled"] = value(bloom.enabled);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["bloom_intensity"] =
        value(bloom.bloom_intensity as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["bright_threshold"] =
        value(bloom.bright_threshold as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["radius_pixels"] =
        value(bloom.radius_pixels as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["soft_knee"] =
        value(bloom.soft_knee as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["exposure_bias"] =
        value(bloom.exposure_bias as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["highlight_shoulder"] =
        value(bloom.highlight_shoulder as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["saturation"] =
        value(bloom.saturation as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["warmth"] = value(bloom.warmth as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["shadow_lift"] =
        value(bloom.shadow_lift as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["dither"] = value(bloom.dither as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["debug_bloom"] = value(bloom.debug_bloom);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["atmosphere"] =
        value(bloom.atmosphere as f64);
    doc["graphics"]["embedded_effects"]["blooming_hdr"]["multiscale"] = value(bloom.multiscale);

    save_color_grade_config(doc, &config.color_grade);

    let sun = &config.sunshafts;
    doc["graphics"]["embedded_effects"]["sunshafts"]["enabled"] = value(sun.enabled);
    doc["graphics"]["embedded_effects"]["sunshafts"]["intensity"] = value(sun.intensity as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["exposure"] = value(sun.exposure as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["decay"] = value(sun.decay as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["density"] = value(sun.density as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["force"] = value(sun.force as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["bright_threshold"] =
        value(sun.bright_threshold as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["warmth"] = value(sun.warmth as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["first_person_occlusion"] =
        value(sun.first_person_occlusion as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["sun_falloff"] = value(sun.sun_falloff as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["depth_reversed"] = value(sun.depth_reversed);
    doc["graphics"]["embedded_effects"]["sunshafts"]["debug_mask"] = value(sun.debug_mask);
    doc["graphics"]["embedded_effects"]["sunshafts"]["sun_sample_px"] =
        value(sun.sun_sample_px as i64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["glare_radius"] =
        value(sun.glare_radius as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["medium_response"] =
        value(sun.medium_response as f64);
    doc["graphics"]["embedded_effects"]["sunshafts"]["occlusion_softness"] =
        value(sun.occlusion_softness as f64);

    let dof = &config.depth_of_field;
    doc["graphics"]["embedded_effects"]["depth_of_field"]["enabled"] = value(dof.enabled);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["respect_vanilla_dof"] =
        value(dof.respect_vanilla_dof);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["focus_mode"] =
        value(dof.focus_mode.config_value());
    doc["graphics"]["embedded_effects"]["depth_of_field"]["quality"] =
        value(dof.quality.config_value());
    doc["graphics"]["embedded_effects"]["depth_of_field"]["blur_style"] =
        value(dof.blur_style.config_value());
    doc["graphics"]["embedded_effects"]["depth_of_field"]["manual_focus_distance"] =
        value(dof.manual_focus_distance as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["focus_sample_radius"] =
        value(dof.focus_sample_radius as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["focus_cluster_tolerance"] =
        value(dof.focus_cluster_tolerance as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["focus_deadband"] =
        value(dof.focus_deadband as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["focus_near_seconds"] =
        value(dof.focus_near_seconds as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["focus_far_seconds"] =
        value(dof.focus_far_seconds as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["focus_range"] =
        value(dof.focus_range as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["far_focus_range"] =
        value(dof.far_focus_range as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["near_strength"] =
        value(dof.near_strength as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["far_strength"] =
        value(dof.far_strength as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["near_radius_pixels"] =
        value(dof.near_radius_pixels as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["far_radius_pixels"] =
        value(dof.far_radius_pixels as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["first_person_strength"] =
        value(dof.first_person_strength as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["distant_blur_strength"] =
        value(dof.distant_blur_strength as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["distant_blur_start"] =
        value(dof.distant_blur_start as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["distant_blur_end"] =
        value(dof.distant_blur_end as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["sky_blur_strength"] =
        value(dof.sky_blur_strength as f64);
    doc["graphics"]["embedded_effects"]["depth_of_field"]["softness"] = value(dof.softness as f64);

    let motion_blur = &config.motion_blur;
    doc["graphics"]["embedded_effects"]["motion_blur"]["enabled"] = value(motion_blur.enabled);
    doc["graphics"]["embedded_effects"]["motion_blur"]["quality"] =
        value(motion_blur.quality.config_value());
    doc["graphics"]["embedded_effects"]["motion_blur"]["shutter_angle"] =
        value(motion_blur.shutter_angle as f64);
    doc["graphics"]["embedded_effects"]["motion_blur"]["max_blur_pixels"] =
        value(motion_blur.max_blur_pixels as f64);
    doc["graphics"]["embedded_effects"]["motion_blur"]["minimum_velocity_pixels"] =
        value(motion_blur.minimum_velocity_pixels as f64);
    // Keep the frozen schema-1 leaf even though the render path deliberately
    // ignores it. Removing it would force config and preset migration during
    // NVSEPlugin_Load, which is an established compatibility-sensitive phase.
    doc["graphics"]["embedded_effects"]["motion_blur"]["first_person_strength"] =
        value(motion_blur.first_person_strength as f64);
}

pub(super) fn save_color_grade_config(doc: &mut DocumentMut, grade: &ColorGradeConfig) {
    if let Some(table) = doc["graphics"]["embedded_effects"]["color_grade"].as_table_mut() {
        table.remove("lut_preset");
    }
    doc["graphics"]["embedded_effects"]["color_grade"]["enabled"] = value(grade.enabled);
    doc["graphics"]["embedded_effects"]["color_grade"]["strength"] = value(grade.strength as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["color_grading_enabled"] =
        value(grade.color_grading_enabled);
    doc["graphics"]["embedded_effects"]["color_grade"]["exposure"] = value(grade.exposure as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["contrast"] = value(grade.contrast as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["saturation"] =
        value(grade.saturation as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["vibrance"] = value(grade.vibrance as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["temperature"] =
        value(grade.temperature as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["tint"] = value(grade.tint as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["black_fade"] =
        value(grade.black_fade as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["highlight_rolloff"] =
        value(grade.highlight_rolloff as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["lut_enabled"] = value(grade.lut_enabled);
    doc["graphics"]["embedded_effects"]["color_grade"]["lut_file_id"] =
        value(grade.lut_file_id as i64);
    doc["graphics"]["embedded_effects"]["color_grade"]["lut_strength"] =
        value(grade.lut_strength as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["environment_response"] =
        value(grade.environment_response as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["deband_enabled"] =
        value(grade.deband_enabled);
    doc["graphics"]["embedded_effects"]["color_grade"]["deband"] = value(grade.deband as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["film_grain_enabled"] =
        value(grade.film_grain_enabled);
    doc["graphics"]["embedded_effects"]["color_grade"]["film_grain"] =
        value(grade.film_grain as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["film_grain_size"] =
        value(grade.film_grain_size as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["vignette_enabled"] =
        value(grade.vignette_enabled);
    doc["graphics"]["embedded_effects"]["color_grade"]["vignette"] = value(grade.vignette as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["halation_enabled"] =
        value(grade.halation_enabled);
    doc["graphics"]["embedded_effects"]["color_grade"]["halation"] = value(grade.halation as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["chromatic_aberration_enabled"] =
        value(grade.chromatic_aberration_enabled);
    doc["graphics"]["embedded_effects"]["color_grade"]["chromatic_aberration"] =
        value(grade.chromatic_aberration as f64);
    doc["graphics"]["embedded_effects"]["color_grade"]["debug_split"] = value(grade.debug_split);
}
