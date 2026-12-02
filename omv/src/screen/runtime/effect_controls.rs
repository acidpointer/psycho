//! Edit effect settings and shader options through the OMV workbench.

use super::*;

pub(super) fn draw_global_config(
    ui: &mut psycho_imgui::Ui<'_>,
    config: &mut GraphicsMenuConfig,
    depth_status: backend::DepthResolveStatus,
) -> bool {
    let mut changed = false;

    let heading = cstring("GENERAL");
    ui.separator_text(&heading);
    ui.text_colored(
        MENU_MUTED_TEXT,
        &cstring("Workbench access, effect ownership, and asset refresh behavior."),
    );

    changed |= draw_config_checkbox(
        ui,
        "Enable OMV graphics",
        "global.screen_space_shaders",
        &mut config.screen_space_shaders,
    );

    // Session-only performance profiler: not part of the saved config, never
    // armed by default, and the checkbox is the only activation path. The
    // disabled instrumentation is one relaxed load per entry point.
    ui.separator_text(&cstring("PROFILING"));
    let mut profiler_active = crate::graphics_diagnostics::profiler_active();
    if ui.checkbox(
        &cstring("Performance profiler##global.profiler"),
        &mut profiler_active,
    ) {
        crate::graphics_diagnostics::set_profiler_active(profiler_active);
    }
    ui.text_colored(
        MENU_MUTED_TEXT,
        &cstring("Session-only; evidence lines appear in the log."),
    );

    changed |= draw_menu_keybind_control(ui, &mut config.menu_toggle_key);

    changed |= draw_depth_provider_config(ui, &mut config.depth_provider, depth_status);

    ui.separator_text(&cstring("ADVANCED"));
    let mut scan_interval = config.shader_scan_interval_ms.clamp(50, 5_000) as i32;
    if draw_int_slider(
        ui,
        "Shader hot-reload scan (ms)",
        "global.shader_scan_interval_ms",
        &mut scan_interval,
        50,
        5_000,
    ) {
        config.shader_scan_interval_ms = scan_interval.clamp(50, 5_000) as u64;
        changed = true;
    }

    changed
}

fn draw_config_checkbox(
    ui: &mut psycho_imgui::Ui<'_>,
    label: &str,
    id: &str,
    value: &mut bool,
) -> bool {
    let checkbox = cstring(format!("{label}##{id}"));
    ui.checkbox(&checkbox, value)
}

fn draw_menu_keybind_control(ui: &mut psycho_imgui::Ui<'_>, key: &mut u32) -> bool {
    let mut changed = false;
    let pending_key = PENDING_MENU_TOGGLE_KEY.swap(0, Ordering::AcqRel);
    if pending_key != 0 {
        *key = sanitize_menu_toggle_key(pending_key);
        changed = true;
    }

    let normalized = sanitize_menu_toggle_key(*key);
    if normalized != *key {
        *key = normalized;
        changed = true;
    }

    let label = cstring("Menu key");
    ui.text(&label);
    ui.same_line();

    let key_text = cstring(virtual_key_label(*key));
    ui.text_colored(MENU_GOOD_TEXT, &key_text);
    ui.same_line();

    if MENU_KEY_CAPTURE_ACTIVE.load(Ordering::Acquire) {
        let listening = cstring("Listening...");
        ui.text_colored(MENU_WARN_TEXT, &listening);
        ui.same_line();

        let cancel = cstring("Cancel##global.menu_toggle_key.cancel");
        if ui.button(&cancel) {
            MENU_KEY_CAPTURE_ACTIVE.store(false, Ordering::Release);
            PENDING_MENU_TOGGLE_KEY.store(0, Ordering::Release);
        }
    } else {
        let change = cstring("Change##global.menu_toggle_key.capture");
        if ui.button(&change) {
            PENDING_MENU_TOGGLE_KEY.store(0, Ordering::Release);
            MENU_KEY_CAPTURE_ACTIVE.store(true, Ordering::Release);
        }
        ui.same_line();

        let reset = cstring("Reset##global.menu_toggle_key.reset");
        if ui.button(&reset) && *key != DEFAULT_MENU_TOGGLE_KEY {
            *key = DEFAULT_MENU_TOGGLE_KEY;
            changed = true;
        }
    }

    changed
}

fn draw_depth_provider_config(
    ui: &mut psycho_imgui::Ui<'_>,
    depth_provider: &mut DepthProviderConfig,
    status: backend::DepthResolveStatus,
) -> bool {
    let provider_name = match depth_provider {
        DepthProviderConfig::None => "Disabled",
        DepthProviderConfig::FalloutNewVegas => "OMV",
        DepthProviderConfig::DepthResolve => "Depth Resolve",
    };
    ui.separator_text(&cstring("DEPTH SOURCE"));
    ui.text_colored(
        MENU_MUTED_TEXT,
        &cstring(format!("Current: {provider_name}")),
    );
    if status.route == backend::DepthResolveRouteStatus::Unavailable
        && *depth_provider != DepthProviderConfig::None
    {
        ui.text_colored(
            MENU_ERROR_TEXT,
            &cstring("Depth effects are unavailable. See Issues in Diagnostics."),
        );
    }

    let mut changed = false;
    let none = cstring("Disabled##global.depth_provider.none");
    if ui.button(&none) && *depth_provider != DepthProviderConfig::None {
        *depth_provider = DepthProviderConfig::None;
        changed = true;
    }
    ui.same_line();
    let fnv = cstring("OMV##global.depth_provider.fnv");
    if ui.button(&fnv) && *depth_provider != DepthProviderConfig::FalloutNewVegas {
        *depth_provider = DepthProviderConfig::FalloutNewVegas;
        changed = true;
    }
    ui.same_line();
    let external = cstring("Depth Resolve##global.depth_provider.depth_resolve");
    if ui.button(&external) && *depth_provider != DepthProviderConfig::DepthResolve {
        *depth_provider = DepthProviderConfig::DepthResolve;
        changed = true;
    }

    changed
}

pub(super) fn draw_native_pbr_config(
    ui: &mut psycho_imgui::Ui<'_>,
    config: &mut crate::config::NativePbrConfig,
    status: pbr::NativePbrRuntimeStatus,
) -> bool {
    let heading = cstring("PBR MATERIALS");
    ui.separator_text(&heading);
    let subtitle = cstring("Native material response for terrain, architecture, and objects.");
    ui.text_colored(MENU_MUTED_TEXT, &subtitle);

    let preparation_active = matches!(
        status.preparation.phase,
        pbr::PbrPreparationPhase::Inventory
            | pbr::PbrPreparationPhase::Compiling
            | pbr::PbrPreparationPhase::CreatingResources
            | pbr::PbrPreparationPhase::Failed
    );
    let contract_degraded = status.active_contracts_failed
        || status.land_lod_contract_failed
        || status.terrain_fade_contract_failed
        || status.close_terrain_contract_failed;
    if preparation_active || status.block_reason.is_some() || (config.enabled && contract_degraded)
    {
        let (status_color, status_text) = native_pbr_status_summary(status);
        ui.text_colored(status_color, &cstring(status_text));
    }
    if status.preparation.phase == pbr::PbrPreparationPhase::Failed {
        let retry = cstring("Retry local shader preparation##native_pbr.retry");
        if ui.button(&retry) {
            pbr::retry_preparation();
        }
    }
    ui.separator();

    let mut changed = false;
    changed |= draw_config_checkbox(ui, "Enable PBR", "native_pbr.enabled", &mut config.enabled);

    if config.enabled {
        let section = cstring("OBJECT MATERIAL");
        ui.separator_text(&section);
        changed |= draw_float_slider(
            ui,
            "Roughness",
            "native_pbr.object_roughness_scale",
            &mut config.object_roughness_scale,
            0.05,
            4.0,
        );
        changed |= draw_float_slider(
            ui,
            "Light",
            "native_pbr.object_light_scale",
            &mut config.object_light_scale,
            0.0,
            4.0,
        );
        changed |= draw_float_slider(
            ui,
            "Ambient",
            "native_pbr.object_ambient_scale",
            &mut config.object_ambient_scale,
            0.0,
            4.0,
        );
        changed |= draw_float_slider(
            ui,
            "Material saturation",
            "native_pbr.object_albedo_saturation",
            &mut config.object_albedo_saturation,
            0.0,
            2.0,
        );
        let section = cstring("TERRAIN MATERIAL");
        ui.separator_text(&section);
        changed |= draw_float_slider(
            ui,
            "Metal response",
            "native_pbr.terrain_metallicness",
            &mut config.terrain_metallicness,
            0.0,
            1.0,
        );
        changed |= draw_float_slider(
            ui,
            "Roughness",
            "native_pbr.terrain_roughness_scale",
            &mut config.terrain_roughness_scale,
            0.05,
            4.0,
        );
        changed |= draw_float_slider(
            ui,
            "Light",
            "native_pbr.terrain_light_scale",
            &mut config.terrain_light_scale,
            0.0,
            4.0,
        );
        changed |= draw_float_slider(
            ui,
            "Ambient",
            "native_pbr.terrain_ambient_scale",
            &mut config.terrain_ambient_scale,
            0.0,
            4.0,
        );
        changed |= draw_float_slider(
            ui,
            "Material saturation",
            "native_pbr.terrain_albedo_saturation",
            &mut config.terrain_albedo_saturation,
            0.0,
            2.0,
        );
        let section = cstring("DISTANT TERRAIN DETAIL");
        ui.separator_text(&section);
        let scope = cstring(
            "Affects TerrainFade and LandLOD only; close terrain keeps native layer detail.",
        );
        ui.text_colored(MENU_MUTED_TEXT, &scope);
        changed |= draw_float_slider(
            ui,
            "Detail strength",
            "native_pbr.terrain_lod_noise_scale",
            &mut config.terrain_lod_noise_scale,
            0.0,
            1.0,
        );
        changed |= draw_float_slider(
            ui,
            "Detail tiling",
            "native_pbr.terrain_lod_noise_tile",
            &mut config.terrain_lod_noise_tile,
            0.05,
            16.0,
        );
    }

    changed
}

fn native_pbr_status_summary(status: pbr::NativePbrRuntimeStatus) -> ([f32; 4], String) {
    let any_shader_failure = status.active_contracts_failed
        || status.land_lod_contract_failed
        || status.terrain_fade_contract_failed
        || status.close_terrain_contract_failed;
    let any_resource_ready = status.object_resources_ready != 0
        || status.land_lod_resources_ready != 0
        || status.terrain_fade_resources_ready != 0
        || status.close_terrain_resources_ready != 0;
    match status.preparation.phase {
        pbr::PbrPreparationPhase::Inventory => {
            (MENU_WARN_TEXT, "Checking the local shader cache".to_owned())
        }
        pbr::PbrPreparationPhase::Compiling => (
            MENU_WARN_TEXT,
            "Compiling missing shaders locally".to_owned(),
        ),
        pbr::PbrPreparationPhase::CreatingResources => {
            (MENU_WARN_TEXT, "Preparing graphics resources".to_owned())
        }
        pbr::PbrPreparationPhase::Failed => (
            MENU_ERROR_TEXT,
            format!(
                "Local shader preparation failed for {} variant(s)",
                status.preparation.failed
            ),
        ),
        _ if status.block_reason.is_some() => (
            MENU_WARN_TEXT,
            format!("Blocked: {}", status.block_reason.unwrap_or("unknown")),
        ),
        _ if status.installed && status.shader_enabled && any_shader_failure => {
            (MENU_WARN_TEXT, "Active with fallback".to_owned())
        }
        _ if status.installed && status.shader_enabled && !any_resource_ready => {
            (MENU_WARN_TEXT, "Preparing graphics resources".to_owned())
        }
        _ if status.installed && status.shader_enabled => (MENU_GOOD_TEXT, "Active".to_owned()),
        _ => (MENU_MUTED_TEXT, "Disabled".to_owned()),
    }
}

pub(super) fn draw_native_sky_config(
    ui: &mut psycho_imgui::Ui<'_>,
    config: &mut crate::config::NativeSkyConfig,
    status: sky::NativeSkyStatus,
) -> bool {
    let heading = cstring("NATIVE SKY");
    ui.separator_text(&heading);
    let subtitle = cstring("Atmosphere, celestial light, clouds, stars, and Mojave sunsets.");
    ui.text_colored(MENU_MUTED_TEXT, &subtitle);
    if status.failed
        || !status.installed
        || (status.enabled && status.created.max(status.compiled) != status.total)
    {
        let (status_color, status_text) = native_sky_status_summary(status);
        ui.text_colored(status_color, &cstring(status_text));
    }
    ui.separator();

    let mut changed = false;
    changed |= draw_config_checkbox(ui, "Enable sky", "native_sky.enabled", &mut config.enabled);
    if !config.enabled {
        return changed;
    }

    let section = cstring("ATMOSPHERE AND SUN");
    ui.separator_text(&section);
    changed |= draw_float_slider(
        ui,
        "Atmosphere",
        "native_sky.atmosphere",
        &mut config.atmosphere_thickness,
        0.0,
        8.0,
    );
    changed |= draw_float_slider(
        ui,
        "Sun spread",
        "native_sky.sun_influence",
        &mut config.sun_influence,
        0.05,
        8.0,
    );
    changed |= draw_float_slider(
        ui,
        "Sun strength",
        "native_sky.sun_strength",
        &mut config.sun_strength,
        0.0,
        8.0,
    );
    changed |= draw_float_slider(
        ui,
        "Sun glare",
        "native_sky.glare_strength",
        &mut config.glare_strength,
        0.0,
        8.0,
    );
    changed |= draw_float_slider(
        ui,
        "Sky brightness",
        "native_sky.sky_multiplier",
        &mut config.sky_multiplier,
        0.0,
        4.0,
    );
    let section = cstring("CLOUD LAYER");
    ui.separator_text(&section);
    changed |= draw_float_slider(
        ui,
        "Cloud opacity",
        "native_sky.cloud_transparency",
        &mut config.cloud_transparency,
        0.05,
        1.0,
    );
    changed |= draw_float_slider(
        ui,
        "Cloud brightness",
        "native_sky.cloud_brightness",
        &mut config.cloud_brightness,
        0.0,
        4.0,
    );
    changed |= draw_config_checkbox(
        ui,
        "Normal-map clouds",
        "native_sky.cloud_normals",
        &mut config.cloud_normals,
    );
    let section = cstring("STARS AND SUNSET");
    ui.separator_text(&section);
    changed |= draw_float_slider(
        ui,
        "Star strength",
        "native_sky.star_strength",
        &mut config.star_strength,
        0.0,
        8.0,
    );
    changed |= draw_float_slider(
        ui,
        "Star twinkle",
        "native_sky.star_twinkle",
        &mut config.star_twinkle,
        0.0,
        8.0,
    );
    changed |= draw_config_checkbox(
        ui,
        "Weather sun color",
        "native_sky.use_sun_disk_color",
        &mut config.use_sun_disk_color,
    );
    changed |= draw_float_slider(
        ui,
        "Sunset red",
        "native_sky.sunset_red",
        &mut config.sunset_red,
        0.0,
        4.0,
    );
    changed |= draw_float_slider(
        ui,
        "Sunset green",
        "native_sky.sunset_green",
        &mut config.sunset_green,
        0.0,
        4.0,
    );
    changed |= draw_float_slider(
        ui,
        "Sunset blue",
        "native_sky.sunset_blue",
        &mut config.sunset_blue,
        0.0,
        4.0,
    );
    changed
}

fn native_sky_status_summary(status: sky::NativeSkyStatus) -> ([f32; 4], String) {
    if status.failed {
        (MENU_ERROR_TEXT, "Shader error".to_owned())
    } else if status.enabled && status.created == status.total {
        (MENU_GOOD_TEXT, "Active".to_owned())
    } else if status.enabled {
        (MENU_WARN_TEXT, "Preparing graphics resources".to_owned())
    } else if status.installed {
        (MENU_MUTED_TEXT, "Disabled".to_owned())
    } else {
        (MENU_WARN_TEXT, "Hook unavailable".to_owned())
    }
}

pub(super) fn draw_feature_list(
    ui: &mut psycho_imgui::Ui<'_>,
    config: &GraphicsMenuConfig,
    native_shadows: &crate::config::NativeShadowsConfig,
    sources: &[ScreenShaderSource],
    selected_item: &mut MenuSelection,
) {
    let heading = cstring("SETTINGS");
    ui.separator_text(&heading);
    if ui.selectable(
        &cstring("General##general_select"),
        *selected_item == MenuSelection::General,
    ) {
        *selected_item = MenuSelection::General;
    }

    let heading = cstring("ENGINE FEATURES");
    ui.separator_text(&heading);
    let shadows_label = cstring(configured_feature_label(
        "Shadows",
        "native_shadows_select",
        native_shadows.enabled,
    ));
    if ui.selectable(
        &shadows_label,
        *selected_item == MenuSelection::NativeShadows,
    ) {
        *selected_item = MenuSelection::NativeShadows;
    }
    let pbr_label = cstring(configured_feature_label(
        "PBR Materials",
        "native_pbr_select",
        config.native_pbr.enabled,
    ));
    if ui.selectable(&pbr_label, *selected_item == MenuSelection::NativePbr) {
        *selected_item = MenuSelection::NativePbr;
    }
    let sky_label = cstring(configured_feature_label(
        "Native Sky",
        "native_sky_select",
        config.native_sky.enabled,
    ));
    if ui.selectable(&sky_label, *selected_item == MenuSelection::NativeSky) {
        *selected_item = MenuSelection::NativeSky;
    }

    let heading = cstring("BUILT-IN EFFECTS");
    ui.separator_text(&heading);
    let mut embedded_count = 0usize;
    for (index, source) in sources.iter().enumerate() {
        if !source.is_embedded_effect() {
            continue;
        }
        if source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade) {
            for panel in FinishingPanel::ALL {
                let label = cstring(configured_feature_label(
                    panel.title(),
                    &format!("finishing_{panel:?}"),
                    panel.is_enabled(source),
                ));
                if ui.selectable(&label, *selected_item == MenuSelection::Finishing(panel)) {
                    *selected_item = MenuSelection::Finishing(panel);
                }
            }
            embedded_count += FinishingPanel::ALL.len();
            continue;
        }
        embedded_count += 1;
        let label = cstring(shader_list_label(source, index));
        if ui.selectable(&label, *selected_item == MenuSelection::Shader(index)) {
            *selected_item = MenuSelection::Shader(index);
        }
    }
    if embedded_count == 0 {
        let empty = cstring("No embedded effects");
        ui.text_colored(MENU_MUTED_TEXT, &empty);
    }

    let heading = cstring("MOD SHADERS");
    ui.separator_text(&heading);
    let mut external_count = 0usize;
    for (index, source) in sources.iter().enumerate() {
        if !source.is_external_file() {
            continue;
        }
        external_count += 1;
        let label = cstring(shader_list_label(source, index));
        if ui.selectable(&label, *selected_item == MenuSelection::Shader(index)) {
            *selected_item = MenuSelection::Shader(index);
        }
    }
    if external_count == 0 {
        let empty = cstring(format!("No .hlsl files in {}", crate::shaders::SHADER_DIR));
        ui.text_colored(MENU_MUTED_TEXT, &empty);
    }
}

pub(super) fn draw_native_shadows_config(
    ui: &mut psycho_imgui::Ui<'_>,
    config: &mut crate::config::NativeShadowsConfig,
) -> bool {
    ui.separator_text(&cstring("SHADOWS"));
    ui.text_colored(
        MENU_MUTED_TEXT,
        &cstring("Dynamic point-light shadows with independent exterior and interior control."),
    );
    ui.text_colored(
        MENU_MUTED_TEXT,
        &cstring(format!(
            "{} point cubes retain colored local-light occlusion and moving actors.",
            config.dynamic_shadow_quality.cube_resolution()
        )),
    );
    ui.separator();

    let mut changed = false;
    changed |= draw_config_checkbox(
        ui,
        "Enable shadows",
        "native_shadows.enabled",
        &mut config.enabled,
    );
    if !config.enabled {
        return changed;
    }

    ui.separator_text(&cstring("DYNAMIC SHADOWS"));
    changed |= draw_config_checkbox(
        ui,
        "Exterior dynamic shadows",
        "native_shadows.exterior_enabled",
        &mut config.exterior_enabled,
    );
    if config.exterior_enabled {
        changed |= draw_float_slider(
            ui,
            "Exterior darkness",
            "native_shadows.exterior_darkness",
            &mut config.exterior_darkness,
            0.0,
            1.0,
        );
    }
    changed |= draw_config_checkbox(
        ui,
        "Interior dynamic shadows",
        "native_shadows.interior_enabled",
        &mut config.interior_enabled,
    );
    if config.interior_enabled {
        changed |= draw_float_slider(
            ui,
            "Interior darkness",
            "native_shadows.interior_darkness",
            &mut config.interior_darkness,
            0.0,
            1.0,
        );
    }
    if config.exterior_enabled || config.interior_enabled {
        ui.text_colored(
            MENU_MUTED_TEXT,
            &cstring("At 1.0, complete dynamic occlusion may reach black."),
        );
    }
    if config.exterior_enabled || config.interior_enabled {
        let section = cstring("LOCAL LIGHTS");
        ui.separator_text(&section);
        ui.text_colored(
            MENU_MUTED_TEXT,
            &cstring("Shared point-shadow quality for interior lights, exterior practicals, and the Pip-Boy."),
        );
        let quality_labels = ["Performance (256)", "High (512)", "Ultra (1024)"];
        let quality_label = cstring("Quality##native_shadows.dynamic_shadow_quality");
        let quality_preview =
            cstring(quality_labels[config.dynamic_shadow_quality.index().clamp(0, 2) as usize]);
        if ui.begin_combo(&quality_label, &quality_preview) {
            for (index, quality) in quality_labels.into_iter().enumerate() {
                let item = cstring(format!(
                    "{quality}##native_shadows.dynamic_shadow_quality.{index}"
                ));
                if ui.selectable(&item, config.dynamic_shadow_quality.index() == index as i32) {
                    config.dynamic_shadow_quality =
                        crate::config::DynamicShadowQuality::from_index(index as i32);
                    changed = true;
                }
            }
            ui.end_combo();
        }
        ui.text_colored(
            MENU_MUTED_TEXT,
            &cstring("At 16 lights, point maps use 48.25 MiB, 193 MiB, or 772 MiB by tier."),
        );
        changed |= draw_float_slider(
            ui,
            "Fade time (seconds)",
            "native_shadows.dynamic_shadow_fade_seconds",
            &mut config.dynamic_shadow_fade_seconds,
            0.05,
            5.0,
        );
        ui.text_colored(
            MENU_MUTED_TEXT,
            &cstring("Shared reveal time for newly admitted exterior and interior shadows."),
        );
        changed |= draw_int_slider(
            ui,
            "Shadowed lights",
            "native_shadows.interior_shadowed_lights",
            &mut config.interior_shadowed_lights,
            1,
            16,
        );
        changed |= draw_float_slider(
            ui,
            "Light draw distance",
            "native_shadows.interior_light_draw_distance",
            &mut config.interior_light_draw_distance,
            1_000.0,
            20_000.0,
        );
        changed |= draw_float_slider(
            ui,
            "Receiver bias",
            "native_shadows.interior_receiver_bias",
            &mut config.interior_receiver_bias,
            0.0,
            0.1,
        );
    }

    let section = cstring("SUN SHADOWS - EXPERIMENTAL");
    ui.separator_text(&section);
    ui.text_colored(
        MENU_MUTED_TEXT,
        &cstring("Optional four-cascade EVSM4 sun shadows; disabled by default."),
    );
    changed |= draw_config_checkbox(
        ui,
        "Enable experimental sun shadows",
        "native_shadows.sun_shadows",
        &mut config.sun_shadows,
    );
    if config.sun_shadows {
        if config.exterior_enabled {
            ui.text_colored(
                MENU_MUTED_TEXT,
                &cstring("Sun and exterior dynamic shadows share Exterior darkness."),
            );
        } else {
            changed |= draw_float_slider(
                ui,
                "Exterior darkness",
                "native_shadows.exterior_darkness",
                &mut config.exterior_darkness,
                0.0,
                1.0,
            );
        }
        changed |= draw_float_slider(
            ui,
            "Shadow distance",
            "native_shadows.exterior_distance",
            &mut config.exterior_distance,
            1_000.0,
            20_000.0,
        );
        changed |= draw_float_slider(
            ui,
            "Cascade distribution",
            "native_shadows.cascade_split_lambda",
            &mut config.cascade_split_lambda,
            0.0,
            1.0,
        );
        changed |= draw_config_checkbox(
            ui,
            "Contact shadows",
            "native_shadows.contact_shadows",
            &mut config.contact_shadows,
        );
        if config.contact_shadows {
            changed |= draw_float_slider(
                ui,
                "Contact distance",
                "native_shadows.contact_distance",
                &mut config.contact_distance,
                1_000.0,
                250_000.0,
            );
            changed |= draw_float_slider(
                ui,
                "Contact ray length",
                "native_shadows.contact_ray_distance",
                &mut config.contact_ray_distance,
                50.0,
                8_000.0,
            );
        }
    }
    ui.separator_text(&cstring("DIAGNOSTICS"));
    changed |= draw_config_checkbox(
        ui,
        "Lightweight shadow log",
        "native_shadows.debug_logging",
        &mut config.debug_logging,
    );
    ui.text_colored(
        MENU_MUTED_TEXT,
        &cstring("Aggregated producer counts, at most once per second."),
    );
    changed
}

/// Record the exact effective shadow configuration after an ImGui publication.
///
/// This is deliberately called only when the Shadows panel changed, never from
/// the render hooks or the pre-Deferred atomic configuration path.
pub(super) fn log_shadow_menu_settings(
    config: crate::config::NativeShadowsConfig,
    graphics_master_enabled: bool,
) {
    let config = config.sanitized();
    log::debug!(
        "[SHADOWS] Menu settings published (active={}, effect={}, exterior_dynamic={}, interior_dynamic={}, dynamic_quality={:?}, cube_resolution={}, dynamic_fade_seconds={:.3}, sun_experimental={}, exterior_darkness={:.3}, exterior_distance={:.1}, cascade_lambda={:.3}, contact={}, contact_distance={:.1}, contact_ray_distance={:.1}, interior_darkness={:.3}, shadowed_lights={}, light_distance={:.1}, receiver_bias={:.5}, debug_log={})",
        graphics_master_enabled && config.enabled,
        config.enabled,
        config.exterior_enabled,
        config.interior_enabled,
        config.dynamic_shadow_quality,
        config.dynamic_shadow_quality.cube_resolution(),
        config.dynamic_shadow_fade_seconds,
        config.sun_shadows,
        config.exterior_darkness,
        config.exterior_distance,
        config.cascade_split_lambda,
        config.contact_shadows,
        config.contact_distance,
        config.contact_ray_distance,
        config.interior_darkness,
        config.interior_shadowed_lights,
        config.interior_light_draw_distance,
        config.interior_receiver_bias,
        config.debug_logging,
    );
}

pub(super) fn configured_feature_label(name: &str, id: &str, enabled: bool) -> String {
    feature_list_label(name, id, if enabled { "ON" } else { "OFF" })
}

pub(super) fn feature_list_label(name: &str, id: impl std::fmt::Display, status: &str) -> String {
    format!("[{status}] {}##{id}", name.trim())
}

pub(super) fn draw_shader_details(
    ui: &mut psycho_imgui::Ui<'_>,
    source: &mut ScreenShaderSource,
    finishing_panel: Option<FinishingPanel>,
) -> bool {
    let mut changed = false;
    let name = cstring(finishing_panel.map_or_else(
        || shader_display_name(source),
        |panel| panel.title().to_owned(),
    ));
    ui.separator_text(&name);

    if let Some(description) = finishing_panel
        .map(FinishingPanel::description)
        .or_else(|| embedded_effect_description(source.embedded_effect_kind()))
    {
        ui.text_colored(MENU_MUTED_TEXT, &cstring(description));
    }

    if finishing_panel == Some(FinishingPanel::ToneMapping) {
        if !source.enabled {
            ui.text_colored(
                MENU_WARN_TEXT,
                &cstring("Final Output is disabled, so tone mapping is currently bypassed."),
            );
        }
    } else if let Some(key) = finishing_panel.and_then(FinishingPanel::enabled_key) {
        if let Some(option_index) = source.options.iter().position(|option| option.key == key) {
            let mut enabled = matches!(
                source.options[option_index].value,
                ShaderOptionValue::Bool(true)
            );
            let enabled_label = cstring(format!("Enabled##{}.{}", source.name, key));
            if ui.checkbox(&enabled_label, &mut enabled) {
                if let Err(err) = source.set_option_bool(option_index, enabled) {
                    source.config_error = Some(format!("{err:#}"));
                } else {
                    changed = true;
                }
            }
            if !source.enabled {
                ui.text_colored(
                    MENU_WARN_TEXT,
                    &cstring("Final Output is disabled, so this effect is currently bypassed."),
                );
            }
        }
    } else {
        let mut enabled = source.enabled;
        let enabled_name =
            if source.embedded_effect_kind() == Some(EmbeddedEffectKind::VolumetricLighting) {
                "Directional sun lighting"
            } else {
                "Enabled"
            };
        let enabled_label = cstring(format!("{enabled_name}##{}.enabled", source.name));
        if ui.checkbox(&enabled_label, &mut enabled) {
            if let Err(err) = source.set_enabled(enabled) {
                source.config_error = Some(format!("{err:#}"));
            } else {
                changed = true;
            }
        }
    }

    if source.is_external_file() {
        let path_text = cstring(format!("External shader: {}", source.path.display()));
        ui.text_wrapped(&path_text);
        let config_text = cstring(format!("Config: {}", source.config_path.display()));
        ui.text_wrapped(&config_text);
    }
    if matches!(
        source.embedded_effect_kind(),
        Some(
            EmbeddedEffectKind::FastFxaa
                | EmbeddedEffectKind::Nfaa
                | EmbeddedEffectKind::Axaa
                | EmbeddedEffectKind::Dlaa
                | EmbeddedEffectKind::Smaa
                | EmbeddedEffectKind::TemporalAa
        )
    ) {
        let warning = cstring(
            "Enable one AA effect at a time. Stacking is supported for comparison but softens the image and adds cost.",
        );
        ui.text_colored(MENU_WARN_TEXT, &warning);
    }

    if let Some(error) = &source.shader_error {
        let text = cstring(format!("Shader error: {error}"));
        ui.text_colored(MENU_ERROR_TEXT, &text);
    }
    if let Some(error) = &source.config_error {
        let text = cstring(format!("Config error: {error}"));
        ui.text_colored(MENU_ERROR_TEXT, &text);
    }

    ui.spacing();
    if source.is_external_file() {
        let pass_heading = cstring("PASS SCHEDULE");
        ui.separator_text(&pass_heading);
        let mut pass_count = source.pass_count as i32;
        if draw_int_slider(
            ui,
            "Passes",
            &format!("{}.passes", source.name),
            &mut pass_count,
            1,
            8,
        ) {
            let pass_count = pass_count.clamp(1, 8) as u32;
            if let Err(err) = source.set_pass_count(pass_count) {
                source.config_error = Some(format!("{err:#}"));
            } else {
                changed = true;
            }
        }
    }

    if source.embedded_effect_kind() == Some(EmbeddedEffectKind::DepthOfField) {
        ui.spacing();
        let preset_heading = cstring("VISUAL PROFILES");
        ui.separator_text(&preset_heading);
        let hybrid = cstring("OMV Hybrid##dof_preset_hybrid");
        if ui.button(&hybrid) {
            changed |=
                shaders::apply_depth_of_field_preset(source, shaders::DepthOfFieldPreset::Hybrid);
        }
        ui.same_line();
        let eye = cstring("Eye Focus##dof_preset_eye");
        if ui.button(&eye) {
            changed |=
                shaders::apply_depth_of_field_preset(source, shaders::DepthOfFieldPreset::Eye);
        }
        ui.same_line();
        let souls = cstring("Souls Far DOF##dof_preset_souls");
        if ui.button(&souls) {
            changed |= shaders::apply_depth_of_field_preset(
                source,
                shaders::DepthOfFieldPreset::SoulsSoft,
            );
        }
    }

    if source.embedded_effect_kind() == Some(EmbeddedEffectKind::VolumetricFog) {
        ui.spacing();
        let calibration_heading = cstring("FOG CALIBRATION");
        ui.separator_text(&calibration_heading);
        let reset = cstring("Reset calibrated fog defaults##volumetric_fog.reset");
        if ui.button(&reset) {
            changed |= shaders::reset_volumetric_fog_defaults(source);
        }
    }

    ui.spacing();
    let option_heading = cstring("TUNING CONTROLS");
    ui.separator_text(&option_heading);
    if source.options.is_empty() {
        let text = cstring("No dynamic options");
        ui.text_colored(MENU_MUTED_TEXT, &text);
        return changed;
    }

    for option_index in 0..source.options.len() {
        let option = source.options[option_index].clone();
        if finishing_panel.is_some_and(|panel| !panel.owns_option(option.key.as_str())) {
            continue;
        }
        if source.embedded_effect_kind() == Some(EmbeddedEffectKind::VolumetricLighting)
            && option.key == "local_lights_enabled"
        {
            ui.spacing();
            let heading = cstring("LOCAL LIGHTS");
            ui.separator_text(&heading);
            ui.text_colored(
                MENU_MUTED_TEXT,
                &cstring("Adds nearby scene lights to volumetric scattering."),
            );
        }
        if source.embedded_effect_kind() == Some(EmbeddedEffectKind::DepthOfField) {
            if !depth_of_field_option_visible(source, option.key.as_str()) {
                continue;
            }
            if let Some(section) = depth_of_field_option_section(option.key.as_str()) {
                ui.spacing();
                let heading = cstring(section.to_ascii_uppercase());
                ui.separator_text(&heading);
            }
        }

        match option.value {
            ShaderOptionValue::Float(value) => {
                let mut value = value;
                let atmosphere_density = matches!(
                    (source.embedded_effect_kind(), option.key.as_str()),
                    (
                        Some(EmbeddedEffectKind::VolumetricFog),
                        "density" | "height_density"
                    ) | (
                        Some(EmbeddedEffectKind::VolumetricLighting),
                        "medium_density"
                    )
                );
                let value_changed = if atmosphere_density {
                    draw_atmosphere_density_control(
                        ui,
                        option.label.as_str(),
                        &format!("{}.{}", source.name, option.key),
                        &mut value,
                        option.max,
                    )
                } else {
                    draw_float_slider(
                        ui,
                        option.label.as_str(),
                        &format!("{}.{}", source.name, option.key),
                        &mut value,
                        option.min,
                        option.max,
                    )
                };
                if value_changed {
                    if let Err(err) = source.set_option_float(option_index, value) {
                        source.config_error = Some(format!("{err:#}"));
                    } else {
                        changed = true;
                    }
                }
            }
            ShaderOptionValue::Integer(value) => {
                let selected = if let Some(choices) = option.choices.as_ref() {
                    let label =
                        cstring(format!("{}##{}.{}", option.label, source.name, option.key));
                    let preview = choices
                        .get(value.max(0) as usize)
                        .map(String::as_str)
                        .unwrap_or("No LUT files found");
                    let preview = cstring(preview);
                    let mut selected = None;
                    if ui.begin_combo(&label, &preview) {
                        for (choice_index, choice) in choices.iter().enumerate() {
                            let choice_label = cstring(format!(
                                "{}##{}.{}.{}",
                                choice, source.name, option.key, choice_index
                            ));
                            if ui.selectable(&choice_label, value == choice_index as i32) {
                                selected = Some(choice_index as i32);
                            }
                        }
                        ui.end_combo();
                    }
                    selected
                } else {
                    let mut value = value;
                    let (min, max) = integer_option_bounds(&option);
                    draw_int_slider(
                        ui,
                        option.label.as_str(),
                        &format!("{}.{}", source.name, option.key),
                        &mut value,
                        min,
                        max,
                    )
                    .then_some(value)
                };

                if let Some(value) = selected {
                    if let Err(err) = source.set_option_integer(option_index, value) {
                        source.config_error = Some(format!("{err:#}"));
                    } else {
                        changed = true;
                    }
                }
            }
            ShaderOptionValue::Bool(value) => {
                let mut value = value;
                let label = cstring(format!("{}##{}.{}", option.label, source.name, option.key));
                if ui.checkbox(&label, &mut value) {
                    if let Err(err) = source.set_option_bool(option_index, value) {
                        source.config_error = Some(format!("{err:#}"));
                    } else {
                        changed = true;
                    }
                }
            }
        }
    }

    changed
}

fn depth_of_field_option_visible(source: &ScreenShaderSource, key: &str) -> bool {
    let focus_mode = source
        .options
        .iter()
        .find(|option| option.key == "focus_mode")
        .and_then(|option| match &option.value {
            ShaderOptionValue::Integer(value) => Some(*value),
            _ => None,
        })
        .unwrap_or(0);
    let blur_style = source
        .options
        .iter()
        .find(|option| option.key == "blur_style")
        .and_then(|option| match &option.value {
            ShaderOptionValue::Integer(value) => Some(*value),
            _ => None,
        })
        .unwrap_or(1);

    match key {
        "manual_focus_distance" => focus_mode == 1,
        "focus_sample_radius"
        | "focus_cluster_tolerance"
        | "focus_deadband"
        | "focus_near_seconds"
        | "focus_far_seconds" => focus_mode == 0,
        "softness" => blur_style == 1,
        _ => true,
    }
}

fn depth_of_field_option_section(key: &str) -> Option<&'static str> {
    match key {
        "respect_vanilla_dof" => Some("Pipeline"),
        "focus_mode" => Some("Focus"),
        "focus_range" => Some("Optical blur"),
        "distant_blur_strength" => Some("Distant / Souls blur"),
        "softness" => Some("Reconstruction"),
        _ => None,
    }
}

fn draw_float_slider(
    ui: &mut psycho_imgui::Ui<'_>,
    label: &str,
    id: &str,
    value: &mut f32,
    min: f32,
    max: f32,
) -> bool {
    let label = cstring(label);
    let id = cstring(id);
    let step = float_control_step(min, max);
    let logarithmic = min > 0.0 && max / min >= 1_000.0;
    ui.precise_float(&label, &id, value, min, max, step, step * 10.0, logarithmic)
}

fn draw_atmosphere_density_control(
    ui: &mut psycho_imgui::Ui<'_>,
    label: &str,
    id: &str,
    value: &mut f32,
    max: f32,
) -> bool {
    const MIN_NONZERO_DENSITY: f32 = 0.0000001;

    let mut changed = false;
    let zero = cstring(format!("Zero##{id}.zero"));
    if ui.button(&zero) && *value != 0.0 {
        *value = 0.0;
        changed = true;
    }
    ui.same_line();

    let mut nonzero = if *value > 0.0 {
        *value
    } else {
        MIN_NONZERO_DENSITY
    };
    let label = cstring(label);
    let control_id = cstring(id);
    if ui.precise_float(
        &label,
        &control_id,
        &mut nonzero,
        MIN_NONZERO_DENSITY,
        max.max(MIN_NONZERO_DENSITY),
        MIN_NONZERO_DENSITY,
        0.000001,
        true,
    ) {
        *value = nonzero;
        changed = true;
    }
    changed
}

fn draw_int_slider(
    ui: &mut psycho_imgui::Ui<'_>,
    label: &str,
    id: &str,
    value: &mut i32,
    min: i32,
    max: i32,
) -> bool {
    let label = cstring(label);
    let id = cstring(id);
    let fast_step = if max.saturating_sub(min) <= 10 { 1 } else { 10 };
    ui.precise_int(&label, &id, value, min, max, fast_step)
}

fn float_control_step(min: f32, max: f32) -> f32 {
    let span = (max - min).abs();
    if !span.is_finite() || span <= f32::EPSILON {
        return 0.001;
    }

    let exponent = (span / 1_000.0).log10().floor();
    10.0_f32.powf(exponent).max(f32::EPSILON)
}

fn integer_option_bounds(option: &crate::shaders::ShaderOption) -> (i32, i32) {
    let min = finite_i32(option.min.round());
    let max = finite_i32(option.max.round());
    if min <= max { (min, max) } else { (max, min) }
}

fn finite_i32(value: f32) -> i32 {
    if !value.is_finite() {
        return 0;
    }

    value.clamp(i32::MIN as f32, i32::MAX as f32) as i32
}

pub(super) fn shader_counts(sources: &[ScreenShaderSource]) -> (usize, usize, usize, usize) {
    let mut enabled_count = 0usize;
    let mut error_count = 0usize;
    let mut scene_count = 0usize;
    let mut final_count = 0usize;

    for source in sources {
        if source.enabled {
            enabled_count += 1;
        }
        if shader_has_error(source) {
            error_count += 1;
        }
        match source.phase() {
            ShaderPhase::ScenePreImageSpace | ShaderPhase::ScenePostImageSpace => scene_count += 1,
            ShaderPhase::FinalImageSpace => final_count += 1,
        }
    }

    (enabled_count, error_count, scene_count, final_count)
}

fn shader_list_label(source: &ScreenShaderSource, index: usize) -> String {
    let status = if shader_has_error(source) {
        "ERR"
    } else if source.enabled {
        "ON"
    } else {
        "OFF"
    };
    feature_list_label(
        &shader_display_name(source),
        format_args!("shader_select_{index}"),
        status,
    )
}

pub(super) fn shader_display_name(source: &ScreenShaderSource) -> String {
    if source.is_embedded_effect() {
        return source.name.clone();
    }

    let stem = source.name.trim_start_matches(|character: char| {
        character.is_ascii_digit() || matches!(character, '_' | '-' | '.' | ' ')
    });
    let mut display = String::new();
    for word in stem.split(['_', '-', '.']).filter(|word| !word.is_empty()) {
        if !display.is_empty() {
            display.push(' ');
        }
        if word
            .chars()
            .all(|character| !character.is_ascii_lowercase())
        {
            display.push_str(word);
            continue;
        }
        let mut characters = word.chars();
        if let Some(first) = characters.next() {
            display.extend(first.to_uppercase());
            display.extend(characters);
        }
    }
    if display.is_empty() {
        source.name.clone()
    } else {
        display
    }
}

fn embedded_effect_description(kind: Option<EmbeddedEffectKind>) -> Option<&'static str> {
    match kind {
        Some(EmbeddedEffectKind::FastAmbientOcclusion) => {
            Some("Broad ambient grounding for terrain, structures, and world geometry.")
        }
        Some(EmbeddedEffectKind::ContactAmbientOcclusion) => {
            Some("Fine contact shadows for creases, intersections, and close geometry.")
        }
        Some(EmbeddedEffectKind::VolumetricFog) => {
            Some("Depth-aware exterior fog with height and natural local variation.")
        }
        Some(EmbeddedEffectKind::VolumetricLighting) => {
            Some("Depth-aware sun and local-light scattering for exterior scenes.")
        }
        Some(EmbeddedEffectKind::BloomingHdr) => {
            Some("Quarter-resolution atmospheric highlight bloom fused with final color output.")
        }
        Some(EmbeddedEffectKind::ColorGrade) => {
            Some("Display-referred grading, bundled OMV LUTs, debanding, grain, and film finish.")
        }
        Some(EmbeddedEffectKind::Sunshafts) => {
            Some("Depth-aware exterior god rays driven by the native sun contract.")
        }
        Some(EmbeddedEffectKind::DepthOfField) => {
            Some("Optical near focus, cinematic far blur, and soft Souls-style depth.")
        }
        Some(EmbeddedEffectKind::MotionBlur) => Some(
            "Depth-aware camera shutter blur with cut rejection and isolated first-person motion.",
        ),
        Some(EmbeddedEffectKind::FastFxaa) => Some("Low-cost single-pass edge smoothing."),
        Some(EmbeddedEffectKind::Nfaa) => {
            Some("Normal-filter edge smoothing with mask and normal debug views.")
        }
        Some(EmbeddedEffectKind::Axaa) => {
            Some("Adaptive single-pass edge smoothing with bounded directional taps.")
        }
        Some(EmbeddedEffectKind::Dlaa) => Some("Two-pass directionally localized anti-aliasing."),
        Some(EmbeddedEffectKind::Smaa) => Some("Reference SMAA 1x"),
        Some(EmbeddedEffectKind::TemporalAa) => Some(
            "World-only temporal resolve with engine projection jitter; first-person and UI stay unjittered.",
        ),
        None => None,
    }
}

pub(super) fn shader_has_error(source: &ScreenShaderSource) -> bool {
    source.shader_error.is_some()
        || source.config_error.is_some()
        || (source.bytecode.is_none() && source.is_external_file())
}

pub(super) fn set_all_sources_enabled(sources: &mut [ScreenShaderSource], enabled: bool) -> bool {
    let mut changed = false;
    for source in sources {
        let source_changed = source.enabled != enabled;
        if let Err(err) = source.set_enabled(enabled) {
            source.config_error = Some(format!("{err:#}"));
        } else if source_changed {
            changed = true;
        }
    }
    changed
}

pub(super) fn clamp_menu_selection(
    sources: &[ScreenShaderSource],
    selected_item: &mut MenuSelection,
) {
    match *selected_item {
        MenuSelection::Shader(index) if index >= sources.len() => {
            *selected_item = MenuSelection::General;
        }
        MenuSelection::Finishing(_)
            if !sources.iter().any(|source| {
                source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade)
            }) =>
        {
            *selected_item = MenuSelection::General;
        }
        _ => {}
    }
}
