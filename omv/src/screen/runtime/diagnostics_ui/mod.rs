//! Draw the OMV diagnostics view from frame pacing and already-collected device information.

use super::*;

mod gpu_chart;

/// Horizontal gap between cards; the deck theme's item spacing.
const CARD_GAP: f32 = 10.0;

pub(super) fn draw_diagnostics_tab(
    ui: &mut psycho_imgui::Ui<'_>,
    menu_config: &GraphicsMenuConfig,
    sources: &[ScreenShaderSource],
    frame_pacing: &FramePacingSnapshot,
    feature_status: EngineFeatureStatus,
    gpu_diagnostics: Option<&GpuDiagnosticsProfile>,
) -> bool {
    let diagnostics = ui.child(&cstring("graphics_diagnostics"), 0.0, 0.0, false);
    if !diagnostics.is_visible() {
        return false;
    }

    // system_profile() performs its bounded process query once and then returns
    // a lock-free static reference. Keep even that first query behind the
    // visible Diagnostics child so ordinary gameplay and other menu tabs never
    // pay for environment presentation.
    let system_profile = libpsycho::hardware::system_profile();
    let environment = &system_profile.runtime;
    let environment_issue = system_profile
        .issues
        .iter()
        .find(|issue| issue.component == libpsycho::hardware::HardwareComponent::Runtime)
        .map(|issue| issue.message.as_str());
    draw_system_at_a_glance(ui, gpu_diagnostics, environment, environment_issue);
    draw_frame_pacing_panel(ui, frame_pacing);
    draw_diagnostics_issues(ui, menu_config, sources, feature_status);
    false
}

/// Show failures that affect the requested look, with a route to recovery.
/// Disabled features, ordinary preparation and per-draw fallbacks are not
/// failures. This read-only view consumes existing production status and never
/// probes hook owners, prepares resources or changes settings.
fn draw_diagnostics_issues(
    ui: &mut psycho_imgui::Ui<'_>,
    config: &GraphicsMenuConfig,
    sources: &[ScreenShaderSource],
    status: EngineFeatureStatus,
) {
    if !config.screen_space_shaders {
        return;
    }
    let shader_failed = sources
        .iter()
        .any(|source| source.enabled && shader_has_error(source));
    let depth_failed = config.depth_provider != DepthProviderConfig::None
        && status.depth.route == backend::DepthResolveRouteStatus::Unavailable;
    let pbr_failed = config.native_pbr.enabled
        && (status.pbr.preparation.phase == pbr::PbrPreparationPhase::Failed
            || status.pbr.block_reason.is_some()
            || status.pbr.active_contracts_failed
            || status.pbr.land_lod_contract_failed
            || status.pbr.terrain_fade_contract_failed
            || status.pbr.close_terrain_contract_failed);
    let sky_failed = config.native_sky.enabled && (status.sky.failed || !status.sky.installed);
    if !(shader_failed || depth_failed || pbr_failed || sky_failed) {
        return;
    }

    menu_section(ui, "ISSUES");
    for source in sources
        .iter()
        .filter(|source| source.enabled && shader_has_error(source))
    {
        ui.text_colored(MENU_ERROR_TEXT, &cstring(shader_display_name(source)));
        ui.text_wrapped(&cstring(
            "Shader or settings error. Open this effect in Customize for details.",
        ));
    }
    if depth_failed {
        ui.text_colored(MENU_ERROR_TEXT, &cstring("Depth unavailable"));
        ui.text_wrapped(&cstring(status.depth.reason));
        ui.text_wrapped(&cstring("Review Depth Source in Customize > General."));
    }
    if pbr_failed {
        ui.text_colored(MENU_ERROR_TEXT, &cstring("PBR materials incomplete"));
        ui.text_wrapped(&cstring(
            "Open Customize > PBR Materials for details and retry.",
        ));
    }
    if sky_failed {
        ui.text_colored(MENU_ERROR_TEXT, &cstring("Native Sky unavailable"));
        ui.text_wrapped(&cstring("Open Customize > Native Sky for details."));
    }
}

fn draw_system_at_a_glance(
    ui: &mut psycho_imgui::Ui<'_>,
    diagnostics: Option<&GpuDiagnosticsProfile>,
    environment: &libpsycho::hardware::RuntimeInfo,
    environment_issue: Option<&str>,
) {
    menu_section(ui, "SYSTEM AT A GLANCE");

    let available_width = ui.content_region_available_width().max(1.0);
    // Two cards read as one system summary on ordinary workbench widths. Stack
    // them before either card becomes narrow enough to clip common GPU names
    // or Wine version strings.
    let summary_cards_stacked = available_width < 640.0;
    let summary_card_width = if summary_cards_stacked {
        available_width
    } else {
        (available_width - CARD_GAP) / 2.0
    };
    let (gpu_name, gpu_detail, gpu_accent) = gpu_diagnostics_card(diagnostics);
    draw_diagnostics_summary_card(
        ui,
        "system_gpu",
        "GPU",
        &gpu_name,
        &gpu_detail,
        gpu_accent,
        summary_card_width,
    );
    if !summary_cards_stacked {
        ui.same_line();
    }
    let (environment_name, environment_detail, environment_accent) =
        environment_diagnostics_card(environment, environment_issue);
    draw_diagnostics_summary_card(
        ui,
        "system_environment",
        "ENVIRONMENT",
        &environment_name,
        &environment_detail,
        environment_accent,
        summary_card_width,
    );
}

pub(super) fn gpu_diagnostics_card(
    diagnostics: Option<&GpuDiagnosticsProfile>,
) -> (String, String, [f32; 4]) {
    let Some(diagnostics) = diagnostics else {
        return (
            "Detecting...".to_owned(),
            "GPU information".to_owned(),
            MENU_MUTED_TEXT,
        );
    };
    let report = match diagnostics {
        Ok(report) => report,
        Err(_) => {
            return (
                "Unavailable".to_owned(),
                "GPU information unavailable".to_owned(),
                MENU_MUTED_TEXT,
            );
        }
    };

    match report.gpu_identity() {
        libpsycho::hardware::D3d9ProfileGpuIdentity::DxvkPhysicalDevice(identity) => (
            identity.description.clone(),
            "DXVK / Vulkan".to_owned(),
            MENU_GOOD_TEXT,
        ),
        libpsycho::hardware::D3d9ProfileGpuIdentity::Direct3D9Adapter(identity) => (
            identity.description.clone(),
            "Direct3D 9".to_owned(),
            MENU_GOOD_TEXT,
        ),
        libpsycho::hardware::D3d9ProfileGpuIdentity::UnverifiedDirect3D9Adapter { .. } => (
            "Physical GPU unavailable".to_owned(),
            "D3D9 compatibility fallback".to_owned(),
            MENU_WARN_TEXT,
        ),
    }
}

pub(super) fn environment_runtime_label(
    runtime: &libpsycho::hardware::RuntimeInfo,
) -> &'static str {
    match runtime.compatibility {
        libpsycho::hardware::CompatibilityRuntime::NativeWindows => "Native Windows",
        libpsycho::hardware::CompatibilityRuntime::Wine => "Wine",
        libpsycho::hardware::CompatibilityRuntime::Proton => "Proton",
    }
}

fn environment_diagnostics_card(
    runtime: &libpsycho::hardware::RuntimeInfo,
    issue: Option<&str>,
) -> (String, String, [f32; 4]) {
    if issue.is_some() {
        return (
            "Detection incomplete".to_owned(),
            "Environment information unavailable".to_owned(),
            MENU_MUTED_TEXT,
        );
    }
    (
        environment_runtime_label(runtime).to_owned(),
        environment_runtime_card_detail(runtime),
        MENU_ACCENT_TEXT,
    )
}

pub(super) fn environment_runtime_card_detail(
    runtime: &libpsycho::hardware::RuntimeInfo,
) -> String {
    if runtime.compatibility == libpsycho::hardware::CompatibilityRuntime::NativeWindows {
        return "Native runtime".to_owned();
    }

    let mut parts = Vec::with_capacity(2);
    parts.push(
        runtime
            .wine
            .as_ref()
            .and_then(|wine| wine.version.as_deref())
            .map_or_else(
                || "Wine version unavailable".to_owned(),
                |version| format!("Wine {version}"),
            ),
    );
    if let Some(host) = environment_host_label(runtime) {
        parts.push(host);
    }
    parts.join(" // ")
}

fn environment_host_label(runtime: &libpsycho::hardware::RuntimeInfo) -> Option<String> {
    let wine = runtime.wine.as_ref()?;
    match (wine.host_system.as_deref(), wine.host_release.as_deref()) {
        (Some(system), Some(release)) => Some(format!("{system} {release}")),
        (Some(system), None) => Some(system.to_owned()),
        (None, Some(release)) => Some(release.to_owned()),
        (None, None) => None,
    }
}

fn draw_frame_pacing_panel(ui: &mut psycho_imgui::Ui<'_>, frame_pacing: &FramePacingSnapshot) {
    menu_section(ui, "FRAME PACING");
    if frame_pacing.samples().len() > 1 {
        let label = cstring("##frame_pacing");
        let warning_label = cstring("60 FPS");
        let critical_label = cstring("30 FPS");
        let suffix = cstring(" ms");
        let chart = psycho_imgui::TelemetryChart {
            values: frame_pacing.samples(),
            scale_min: 0.0,
            scale_max: frame_pacing.scale_max,
            width: 0.0,
            height: 190.0,
            warning_threshold: FRAME_BUDGET_60_MS,
            critical_threshold: FRAME_BUDGET_30_MS,
            danger_below: false,
            sample_interval_seconds: 0.0,
            impulse_from_zero: false,
            color_by_threshold: true,
            line_color: MENU_ACCENT_TEXT,
            fill_color: [
                MENU_ACCENT_TEXT[0],
                MENU_ACCENT_TEXT[1],
                MENU_ACCENT_TEXT[2],
                0.12,
            ],
            warning_label: &warning_label,
            critical_label: &critical_label,
            value_suffix: &suffix,
        };
        ui.telemetry_chart(&label, &chart);
    } else {
        let collecting = cstring("Collecting frame times...");
        ui.text_colored(MENU_MUTED_TEXT, &collecting);
    }
    crate::graphics_diagnostics::with_live_gpu_chart(|chart| gpu_chart::draw(ui, chart));
    if frame_pacing.sample_count < 2 {
        return;
    }

    menu_section(ui, "AT A GLANCE");
    let available_width = ui.content_region_available_width().max(1.0);
    // Reflow the existing cards rather than forcing narrow windows to scroll
    // horizontally. The dashboard remains the only scrolling surface.
    let columns = if available_width >= 600.0 {
        3
    } else if available_width >= 400.0 {
        2
    } else {
        1
    };
    let card_width = (available_width - CARD_GAP * (columns - 1) as f32) / columns as f32;
    draw_diagnostics_metric_card(
        ui,
        "frame_live",
        "CURRENT",
        &format!("{:.1} FPS", frame_pacing.fps),
        &format!("{:.2} ms", frame_pacing.live_ms),
        frame_time_color(frame_pacing.live_ms),
        card_width,
    );
    if columns >= 2 {
        ui.same_line();
    }
    draw_diagnostics_metric_card(
        ui,
        "frame_average",
        "AVERAGE",
        &format!("{:.1} FPS", frame_pacing.average_fps),
        &format!(
            "{:.2} ms over {:.1} s",
            frame_pacing.average_ms, frame_pacing.history_seconds
        ),
        frame_time_color(frame_pacing.average_ms),
        card_width,
    );
    if columns == 3 {
        ui.same_line();
    }
    draw_diagnostics_metric_card(
        ui,
        "frame_low",
        "1% LOW",
        &format!("{:.1} FPS", frame_pacing.one_percent_low_fps),
        "Slow-frame threshold",
        frame_time_color(frame_pacing.p99_ms),
        card_width,
    );

    menu_section(ui, "FRAME-TIME SHAPE");
    draw_diagnostics_metric_card(
        ui,
        "frame_typical",
        "TYPICAL",
        &format!("{:.2} ms", frame_pacing.p50_ms),
        "Median frame time",
        frame_time_color(frame_pacing.p50_ms),
        card_width,
    );
    if columns >= 2 {
        ui.same_line();
    }
    draw_diagnostics_metric_card(
        ui,
        "frame_slow_edge",
        "SLOW FRAMES",
        &format!("P95  {:.2} ms", frame_pacing.p95_ms),
        &format!("P99  {:.2} ms", frame_pacing.p99_ms),
        frame_time_color(frame_pacing.p99_ms),
        card_width,
    );
    if columns == 3 {
        ui.same_line();
    }
    draw_diagnostics_metric_card(
        ui,
        "frame_worst",
        "WORST FRAME",
        &format!("{:.2} ms", frame_pacing.worst_ms),
        &format!("{} recent frames", frame_pacing.sample_count),
        frame_time_color(frame_pacing.worst_ms),
        card_width,
    );

    let paired_cards = available_width >= 400.0;
    let half_width = if paired_cards {
        (available_width - CARD_GAP) / 2.0
    } else {
        available_width
    };
    draw_diagnostics_metric_card(
        ui,
        "frame_jitter",
        "JITTER",
        &format!("{:.2} ms", frame_pacing.jitter_ms),
        "Frame-to-frame change",
        frame_time_color(frame_pacing.jitter_ms),
        half_width,
    );
    if paired_cards {
        ui.same_line();
    }
    draw_diagnostics_metric_card(
        ui,
        "frame_mad",
        "VARIATION",
        &format!("{:.2} ms", frame_pacing.median_absolute_deviation_ms),
        "Typical spread",
        frame_time_color(frame_pacing.median_absolute_deviation_ms),
        half_width,
    );

    menu_section(ui, "TARGET DELIVERY");
    draw_diagnostics_metric_card(
        ui,
        "budget_60",
        "60 FPS TARGET",
        &format!("{:.1}% ON TIME", frame_pacing.budget_60_hit_percent),
        "Within 16.67 ms",
        budget_hit_color(frame_pacing.budget_60_hit_percent),
        half_width,
    );
    if paired_cards {
        ui.same_line();
    }
    draw_diagnostics_metric_card(
        ui,
        "budget_30",
        "30 FPS TARGET",
        &format!("{:.1}% ON TIME", frame_pacing.budget_30_hit_percent),
        "Within 33.33 ms",
        budget_hit_color(frame_pacing.budget_30_hit_percent),
        half_width,
    );

    if frame_pacing.off_scale_samples > 0 {
        ui.text_colored(
            MENU_ERROR_TEXT,
            &cstring(format!(
                "{} frame{} above the {:.0} ms chart scale.",
                frame_pacing.off_scale_samples,
                if frame_pacing.off_scale_samples == 1 {
                    ""
                } else {
                    "s"
                },
                frame_pacing.scale_max,
            )),
        );
    }
    draw_spike_summary(ui, frame_pacing);
}

fn draw_diagnostics_metric_card(
    ui: &mut psycho_imgui::Ui<'_>,
    id: &str,
    title: &str,
    value: &str,
    detail: &str,
    accent: [f32; 4],
    width: f32,
) {
    draw_diagnostics_card(ui, id, title, value, detail, accent, width, false);
    // Keep statistical definitions available without turning every card into
    // a paragraph. The displayed values still use the original pacing data.
    let help = match id {
        "frame_low" => Some("FPS calculated from the 99th-percentile frame time."),
        "frame_jitter" => Some("95th-percentile change between consecutive frame times."),
        "frame_mad" => Some("Median absolute deviation from the median frame time."),
        _ => None,
    };
    if let Some(help) = help {
        ui.hover_help(&cstring(help));
    }
}

fn draw_diagnostics_summary_card(
    ui: &mut psycho_imgui::Ui<'_>,
    id: &str,
    title: &str,
    value: &str,
    detail: &str,
    accent: [f32; 4],
    width: f32,
) {
    draw_diagnostics_card(ui, id, title, value, detail, accent, width, true);
}

/// Deck value card. Only a status color draws a status dot; a card whose
/// value can exceed its width (GPU names, Wine versions) repeats it in hover
/// help so a clipped value stays readable.
#[allow(clippy::too_many_arguments)]
fn draw_diagnostics_card(
    ui: &mut psycho_imgui::Ui<'_>,
    id: &str,
    title: &str,
    value: &str,
    detail: &str,
    accent: [f32; 4],
    width: f32,
    long_value: bool,
) {
    ui.stat_tile(
        &cstring(format!("diagnostics_card_{id}")),
        &cstring(title),
        &cstring(value),
        &cstring(detail),
        if is_status_color(accent) {
            accent
        } else {
            MENU_NONE
        },
        width,
        0.0,
    );
    if long_value {
        ui.hover_help(&cstring(format!("{value}\n{detail}")));
    }
}

fn draw_spike_summary(ui: &mut psycho_imgui::Ui<'_>, frame_pacing: &FramePacingSnapshot) {
    let spikes = frame_pacing.spikes;
    menu_section(ui, "PACING EVENTS");
    if spikes.total_slow == 0 && spikes.total_fast == 0 {
        ui.text_colored(MENU_GOOD_TEXT, &cstring("No significant pacing events."));
        return;
    }

    let latest = spikes.latest.map_or_else(
        || "Unavailable".to_owned(),
        |event| {
            format!(
                "{} / {:.2} ms / {:.1} s ago",
                event.direction.label(),
                event.frame_ms,
                event.age_ms * 0.001,
            )
        },
    );
    let largest_slow = spikes.largest_slow.map_or_else(
        || "--".to_owned(),
        |event| format!("{:+.2} ms", event.delta_ms),
    );
    let largest_fast = spikes.largest_fast.map_or_else(
        || "--".to_owned(),
        |event| format!("{:+.2} ms", event.delta_ms),
    );
    ui.text_colored(
        MENU_WARN_TEXT,
        &cstring(format!(
            "{} slow event{} / {} fast event{}",
            spikes.total_slow,
            if spikes.total_slow == 1 { "" } else { "s" },
            spikes.total_fast,
            if spikes.total_fast == 1 { "" } else { "s" },
        )),
    );
    ui.label_value(&cstring("Latest"), &cstring(latest), MENU_MUTED_TEXT);
    ui.label_value(
        &cstring("Largest slowdown"),
        &cstring(largest_slow),
        MENU_WARN_TEXT,
    );
    ui.label_value(
        &cstring("Largest speedup"),
        &cstring(largest_fast),
        MENU_MUTED_TEXT,
    );
    if let Some(periodic) = spikes.periodic {
        ui.text_colored(
            MENU_ERROR_TEXT,
            &cstring(format!(
                "Repeating {} event every {:.2} s / {} repeats",
                periodic.direction.label(),
                periodic.interval_ms * 0.001,
                periodic.repeats,
            )),
        );
    }
}

pub(super) fn frame_time_color(frame_ms: f32) -> [f32; 4] {
    if frame_ms > FRAME_BUDGET_30_MS {
        MENU_ERROR_TEXT
    } else if frame_ms > FRAME_BUDGET_60_MS {
        MENU_WARN_TEXT
    } else {
        MENU_GOOD_TEXT
    }
}

fn budget_hit_color(hit_percent: f32) -> [f32; 4] {
    if hit_percent >= 99.0 {
        MENU_GOOD_TEXT
    } else if hit_percent >= 90.0 {
        MENU_WARN_TEXT
    } else {
        MENU_ERROR_TEXT
    }
}
