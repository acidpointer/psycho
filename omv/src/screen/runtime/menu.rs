//! Compose the graphics workbench tabs and return actions to the runtime owner.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MenuTab {
    Configuration,
    Presets,
    Diagnostics,
}

impl Default for MenuTab {
    fn default() -> Self {
        Self::Configuration
    }
}

pub(super) fn diagnostics_should_be_active(
    menu_open: bool,
    imgui_ready: bool,
    tab: MenuTab,
    tab_content_visible: bool,
) -> bool {
    menu_open && imgui_ready && tab == MenuTab::Diagnostics && tab_content_visible
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MenuSelection {
    General,
    NativeShadows,
    NativePbr,
    NativeSky,
    Finishing(FinishingPanel),
    Shader(usize),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FinishingPanel {
    FinalOutput,
    AutoExposure,
    ToneMapping,
    ColorGrading,
    Lut,
    Debanding,
    FilmGrain,
    Vignette,
    Halation,
    ChromaticAberration,
}

impl FinishingPanel {
    pub(super) const ALL: [Self; 10] = [
        Self::FinalOutput,
        Self::AutoExposure,
        Self::ToneMapping,
        Self::ColorGrading,
        Self::Lut,
        Self::Debanding,
        Self::FilmGrain,
        Self::Vignette,
        Self::Halation,
        Self::ChromaticAberration,
    ];

    pub(super) fn title(self) -> &'static str {
        match self {
            Self::FinalOutput => "Final Output",
            Self::AutoExposure => "Auto Exposure",
            Self::ToneMapping => "Tone Mapping",
            Self::ColorGrading => "Color Grading",
            Self::Lut => "LUT",
            Self::Debanding => "Debanding",
            Self::FilmGrain => "Film Grain",
            Self::Vignette => "Vignette",
            Self::Halation => "Halation",
            Self::ChromaticAberration => "Chromatic Aberration",
        }
    }

    pub(super) fn description(self) -> &'static str {
        match self {
            Self::FinalOutput => {
                "Master control and before/after preview for OMV's fused final-color pipeline."
            }
            Self::AutoExposure => {
                "Smooth center-weighted eye adaptation with a restrained correction range."
            }
            Self::ToneMapping => {
                "Photographic display mapping with smooth automatic scene modulation."
            }
            Self::ColorGrading => {
                "Exposure, contrast, color balance, saturation, and highlight shaping."
            }
            Self::Lut => "Creative color transform with bundled or installed LUT assets.",
            Self::Debanding => "Subtle dithering that smooths visible gradients and color bands.",
            Self::FilmGrain => "Fine animated texture that reduces sterile digital uniformity.",
            Self::Vignette => {
                "Gentle edge darkening that guides attention toward the image center."
            }
            Self::Halation => "Warm highlight bloom inspired by light scattering through film.",
            Self::ChromaticAberration => {
                "Controlled color separation near the frame edges, measured in pixels."
            }
        }
    }

    pub(super) fn enabled_key(self) -> Option<&'static str> {
        match self {
            Self::FinalOutput => None,
            Self::AutoExposure => Some("auto_exposure_enabled"),
            Self::ToneMapping => None,
            Self::ColorGrading => Some("color_grading_enabled"),
            Self::Lut => Some("lut_enabled"),
            Self::Debanding => Some("deband_enabled"),
            Self::FilmGrain => Some("film_grain_enabled"),
            Self::Vignette => Some("vignette_enabled"),
            Self::Halation => Some("halation_enabled"),
            Self::ChromaticAberration => Some("chromatic_aberration_enabled"),
        }
    }

    pub(super) fn owns_option(self, key: &str) -> bool {
        match self {
            Self::FinalOutput => matches!(key, "strength" | "debug_split"),
            Self::AutoExposure => matches!(key, "exposure_range_ev" | "adaptation_speed"),
            Self::ToneMapping => matches!(key, "tone_mapper_mode" | "tone_mapper_strength"),
            Self::ColorGrading => matches!(
                key,
                "exposure"
                    | "contrast"
                    | "saturation"
                    | "vibrance"
                    | "temperature"
                    | "tint"
                    | "black_fade"
                    | "highlight_rolloff"
            ),
            Self::Lut => matches!(key, "lut_file" | "lut_strength" | "environment_response"),
            Self::Debanding => key == "deband",
            Self::FilmGrain => matches!(key, "film_grain" | "film_grain_size"),
            Self::Vignette => key == "vignette",
            Self::Halation => key == "halation",
            Self::ChromaticAberration => key == "chromatic_aberration",
        }
    }

    pub(super) fn is_enabled(self, source: &ScreenShaderSource) -> bool {
        if self == Self::FinalOutput {
            return source.enabled;
        }
        if self == Self::ToneMapping {
            let mode_enabled = source.options.iter().any(|option| {
                option.key == "tone_mapper_mode"
                    && matches!(option.value, ShaderOptionValue::Integer(value) if value != 0)
            });
            let strength_enabled = source.options.iter().any(|option| {
                option.key == "tone_mapper_strength"
                    && matches!(option.value, ShaderOptionValue::Float(value) if value > 1.0e-5)
            });
            return source.enabled && mode_enabled && strength_enabled;
        }
        source.enabled
            && self.enabled_key().is_some_and(|key| {
                source.options.iter().any(|option| {
                    option.key == key && matches!(option.value, ShaderOptionValue::Bool(true))
                })
            })
    }
}

#[derive(Clone, Copy)]
pub(super) struct EngineFeatureStatus {
    pub(super) pbr: pbr::NativePbrRuntimeStatus,
    pub(super) sky: sky::NativeSkyStatus,
    pub(super) depth: backend::DepthResolveStatus,
}

/// Owned active-device profile retained for the lifetime of one D3D9 device.
///
/// Required D3D9 failures are cached as displayable text. Optional DXVK
/// enrichment issues remain inside a successful D3D9 profile, so neither kind
/// of failure is retried every diagnostics frame.
pub(super) type GpuDiagnosticsProfile =
    Result<libpsycho::hardware::D3d9DeviceProfileReport, String>;

impl Default for MenuSelection {
    fn default() -> Self {
        Self::General
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum MenuAction {
    #[default]
    None,
    ReloadFiles,
    KeepCurrentLook,
    RefreshPresets,
    CreatePreset,
    PublishPresetVersion,
    ActivatePreset(usize),
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct MenuFrameResult {
    pub(super) changed: bool,
    pub(super) action: MenuAction,
    pub(super) diagnostics_visible: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct MenuToolbarResult {
    pub(super) action: MenuAction,
}

#[derive(Clone, Copy)]
pub(super) struct MenuPersistenceView<'a> {
    pub(super) external_change: bool,
    pub(super) reloading: bool,
    pub(super) error: Option<&'a str>,
}

pub(super) const MENU_MUTED_TEXT: [f32; 4] = [0.56, 0.62, 0.67, 1.0];
pub(super) const MENU_GOOD_TEXT: [f32; 4] = [0.35, 0.88, 0.78, 1.0];
pub(super) const MENU_WARN_TEXT: [f32; 4] = [0.95, 0.70, 0.30, 1.0];
pub(super) const MENU_ERROR_TEXT: [f32; 4] = [1.0, 0.40, 0.35, 1.0];
pub(super) const MENU_ACCENT_TEXT: [f32; 4] = [0.58, 0.86, 0.96, 1.0];
pub(super) const MENU_SAVE_BUTTON: [f32; 4] = [0.10, 0.42, 0.29, 1.0];
pub(super) const MENU_SAVE_BUTTON_HOVERED: [f32; 4] = [0.14, 0.61, 0.39, 1.0];
pub(super) const MENU_SAVE_BUTTON_ACTIVE: [f32; 4] = [0.08, 0.74, 0.44, 1.0];
const MENU_RELOAD_BUTTON: [f32; 4] = [0.43, 0.27, 0.08, 1.0];
const MENU_RELOAD_BUTTON_HOVERED: [f32; 4] = [0.67, 0.42, 0.10, 1.0];
const MENU_RELOAD_BUTTON_ACTIVE: [f32; 4] = [0.86, 0.54, 0.12, 1.0];

pub(super) fn draw_pbr_preparation_window(
    ui: &mut psycho_imgui::Ui<'_>,
    status: pbr::PbrPreparationStatus,
) {
    ui.set_next_window_centered(
        0.42,
        0.22,
        460.0,
        170.0,
        620.0,
        240.0,
        psycho_imgui::Condition::Always,
    );
    let title = cstring("OH MY VEGAS // LOCAL SHADER PREPARATION");
    let window = ui.window(&title, None);
    if !window.is_visible() {
        return;
    }

    let stage = match status.phase {
        pbr::PbrPreparationPhase::Inventory => "Checking the local shader cache",
        pbr::PbrPreparationPhase::Compiling => "Compiling missing shaders locally",
        pbr::PbrPreparationPhase::CreatingResources => "Creating Direct3D shader resources",
        pbr::PbrPreparationPhase::Ready => "Ready",
        pbr::PbrPreparationPhase::Failed => "Preparation failed",
        pbr::PbrPreparationPhase::Disabled => "Disabled",
    };
    ui.text_wrapped(&cstring(
        "OMV ships shader source only. This preparation runs after an install or shader change; later launches reuse the verified local cache.",
    ));
    ui.separator();
    ui.text_colored(MENU_ACCENT_TEXT, &cstring(stage));

    let (completed, total, detail) = match status.phase {
        pbr::PbrPreparationPhase::Inventory => (
            status.bytecode_ready,
            status.total,
            format!(
                "{} valid cache entries found",
                status.cache_hits.max(status.bytecode_ready)
            ),
        ),
        pbr::PbrPreparationPhase::Compiling => (
            status.compiled,
            status.cache_misses.max(1),
            format!(
                "{} compiled; {} cache hits; {} missing",
                status.compiled, status.cache_hits, status.cache_misses
            ),
        ),
        pbr::PbrPreparationPhase::CreatingResources => (
            status.resources_ready,
            status.total,
            format!(
                "{} verified bytecode entries; {} D3D resources",
                status.bytecode_ready, status.resources_ready
            ),
        ),
        _ => (
            status.bytecode_ready,
            status.total,
            format!("{} ready; {} failed", status.bytecode_ready, status.failed),
        ),
    };
    let fraction = if total == 0 {
        0.0
    } else {
        (completed as f32 / total as f32).clamp(0.0, 1.0)
    };
    ui.progress_bar(
        fraction,
        ui.content_region_available_width().max(1.0),
        0.0,
        &cstring(format!("{completed}/{total}")),
    );
    ui.text_colored(MENU_MUTED_TEXT, &cstring(detail));
}

pub(super) fn draw_shader_menu(
    ui: &mut psycho_imgui::Ui<'_>,
    menu_config: &mut GraphicsMenuConfig,
    native_shadows: &mut crate::config::NativeShadowsConfig,
    sources: &mut [ScreenShaderSource],
    preset_ui: &mut PresetUiState,
    active_tab: &mut MenuTab,
    selected_item: &mut MenuSelection,
    sidebar_width: &mut f32,
    frame_pacing: &FramePacingSnapshot,
    feature_status: EngineFeatureStatus,
    gpu_diagnostics: Option<&GpuDiagnosticsProfile>,
    persistence: MenuPersistenceView<'_>,
) -> MenuFrameResult {
    ui.set_next_window_centered(
        0.86,
        0.88,
        780.0,
        520.0,
        1280.0,
        900.0,
        psycho_imgui::Condition::FirstUseEver,
    );

    let title = cstring("Oh My Vegas - Graphics");
    let window = ui.window(&title, None);
    if !window.is_visible() {
        return MenuFrameResult::default();
    }

    let mut result = MenuFrameResult::default();
    result.action =
        draw_shader_menu_toolbar(ui, persistence.external_change, persistence.error).action;

    // Reload owns the whole working look, including detached shadow state.
    if persistence.reloading {
        ui.text_wrapped(&cstring(
            "Reloading files from disk. Editing resumes when the reload finishes.",
        ));
        return MenuFrameResult::default();
    }
    let tabs = ui.tab_bar(&cstring("graphics_workbench_tabs"));
    if !tabs.is_visible() {
        return result;
    }

    {
        let presets = ui.tab_item(&cstring("Presets##workbench_presets"));
        if presets.is_visible() {
            *active_tab = MenuTab::Presets;
            if let Some(action) = preset_ui.draw_presets_tab(ui) {
                result.action = action;
            }
        }
    }

    {
        let configuration = ui.tab_item(&cstring("Customize##workbench_configuration"));
        if configuration.is_visible() {
            *active_tab = MenuTab::Configuration;
            preset_ui.draw_profile_actions(ui);
            if preset_ui.has_open_editor() {
                if let Some(action) = preset_ui.draw_preset_manager(ui) {
                    result.action = action;
                }
            } else {
                result.changed |= draw_configuration_tab(
                    ui,
                    menu_config,
                    native_shadows,
                    sources,
                    selected_item,
                    sidebar_width,
                    feature_status,
                );
            }
        }
    }

    {
        let diagnostics = ui.tab_item(&cstring("Diagnostics##workbench_diagnostics"));
        if diagnostics.is_visible() {
            *active_tab = MenuTab::Diagnostics;
            result.diagnostics_visible = true;
            result.changed |= draw_diagnostics_tab(
                ui,
                menu_config,
                sources,
                frame_pacing,
                feature_status,
                gpu_diagnostics,
            );
        }
    }

    result
}

fn draw_shader_menu_toolbar(
    ui: &mut psycho_imgui::Ui<'_>,
    external_change: bool,
    menu_config_error: Option<&str>,
) -> MenuToolbarResult {
    let mut result = MenuToolbarResult::default();
    let frame_rate = ui.frame_rate();
    let (frame_rate_color, frame_rate_text) = if frame_rate.is_finite() && frame_rate > 0.0 {
        (
            frame_time_color(1_000.0 / frame_rate),
            format!("{frame_rate:.1} FPS"),
        )
    } else {
        (MENU_MUTED_TEXT, "-- FPS".to_owned())
    };

    {
        let header = ui.child_static(&cstring("graphics_workbench_header"), 0.0, 46.0, true);
        if header.is_visible() {
            ui.panel_background([0.22, 0.90, 0.72, 0.82]);
            ui.text_colored(MENU_ACCENT_TEXT, &cstring("OH MY VEGAS"));
            ui.same_line();
            ui.text_colored(MENU_MUTED_TEXT, &cstring("GRAPHICS"));
            ui.same_line();
            ui.text_colored(frame_rate_color, &cstring(frame_rate_text));
        }
    }

    if external_change {
        result.action = draw_external_change_panel(ui).action;
    }

    if let Some(error) = menu_config_error {
        ui.text_colored(MENU_ERROR_TEXT, &cstring(error));
    }

    result
}

fn draw_external_change_panel(ui: &mut psycho_imgui::Ui<'_>) -> MenuToolbarResult {
    let mut result = MenuToolbarResult::default();
    let panel = ui.child_static(&cstring("graphics_external_changes"), 0.0, 128.0, true);
    if panel.is_visible() {
        ui.panel_background([0.95, 0.70, 0.30, 0.82]);
        ui.text_colored(MENU_WARN_TEXT, &cstring("FILES CHANGED OUTSIDE THE GAME"));
        ui.text_wrapped(&cstring(
            "Automatic saving is paused so OMV cannot overwrite an external edit. Load those files, or explicitly keep the look currently visible in game.",
        ));
        if ui.button_colored(
            &cstring("Reload Files from Disk##config_reload_external"),
            MENU_RELOAD_BUTTON,
            MENU_RELOAD_BUTTON_HOVERED,
            MENU_RELOAD_BUTTON_ACTIVE,
        ) {
            result.action = MenuAction::ReloadFiles;
        }
        ui.same_line();
        if ui.button_colored(
            &cstring("Keep In-Game Look##config_keep_current"),
            MENU_SAVE_BUTTON,
            MENU_SAVE_BUTTON_HOVERED,
            MENU_SAVE_BUTTON_ACTIVE,
        ) {
            result.action = MenuAction::KeepCurrentLook;
        }
    }
    result
}

fn draw_configuration_tab(
    ui: &mut psycho_imgui::Ui<'_>,
    menu_config: &mut GraphicsMenuConfig,
    native_shadows: &mut crate::config::NativeShadowsConfig,
    sources: &mut [ScreenShaderSource],
    selected_item: &mut MenuSelection,
    sidebar_width: &mut f32,
    feature_status: EngineFeatureStatus,
) -> bool {
    let mut changed = false;
    clamp_menu_selection(sources, selected_item);
    let available_width = ui.content_region_available_width().max(1.0);
    let available_height = ui.content_region_available_height().max(1.0);
    let min_sidebar_width = 190.0;
    let max_sidebar_width = (available_width - 360.0).max(min_sidebar_width);
    *sidebar_width = (*sidebar_width).clamp(min_sidebar_width, max_sidebar_width);

    {
        let item_list = cstring("graphics_feature_list");
        let child = ui.child(&item_list, *sidebar_width, 0.0, true);
        if child.is_visible() {
            draw_feature_list(ui, menu_config, native_shadows, sources, selected_item);
        }
    }

    ui.same_line();
    ui.vertical_splitter(
        &cstring("##graphics_feature_splitter"),
        sidebar_width,
        min_sidebar_width,
        max_sidebar_width,
        available_height,
    );
    ui.same_line();

    {
        let item_details = cstring("graphics_feature_details");
        let child = ui.child(&item_details, 0.0, 0.0, true);
        if child.is_visible() {
            match *selected_item {
                MenuSelection::General => {
                    changed |= draw_global_config(ui, menu_config, feature_status.depth);
                    let sources_changed = draw_render_stack_config(ui, sources);
                    if sources_changed {
                        shaders::sync_embedded_effect_config(
                            sources,
                            &mut menu_config.embedded_effects,
                        );
                    }
                    changed |= sources_changed;
                }
                MenuSelection::NativePbr => {
                    changed |=
                        draw_native_pbr_config(ui, &mut menu_config.native_pbr, feature_status.pbr);
                }
                MenuSelection::NativeShadows => {
                    changed |= draw_native_shadows_config(ui, native_shadows);
                }
                MenuSelection::NativeSky => {
                    changed |=
                        draw_native_sky_config(ui, &mut menu_config.native_sky, feature_status.sky);
                }
                MenuSelection::Finishing(panel) => {
                    if let Some(source) = sources.iter_mut().find(|source| {
                        source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade)
                    }) {
                        let source_changed = draw_shader_details(ui, source, Some(panel));
                        if source_changed {
                            shaders::sync_embedded_effect_config(
                                sources,
                                &mut menu_config.embedded_effects,
                            );
                            shaders::sync_adaptive_tone_config(
                                sources,
                                &mut menu_config.adaptive_tone,
                            );
                        }
                        changed |= source_changed;
                    }
                }
                MenuSelection::Shader(index) => {
                    if let Some(source) = sources.get_mut(index) {
                        let is_embedded = source.is_embedded_effect();
                        let source_changed = draw_shader_details(ui, source, None);
                        if source_changed && is_embedded {
                            shaders::sync_embedded_effect_config(
                                sources,
                                &mut menu_config.embedded_effects,
                            );
                            shaders::sync_adaptive_tone_config(
                                sources,
                                &mut menu_config.adaptive_tone,
                            );
                        }
                        changed |= source_changed;
                    }
                }
            }
        }
    }

    changed
}

fn draw_render_stack_config(
    ui: &mut psycho_imgui::Ui<'_>,
    sources: &mut [ScreenShaderSource],
) -> bool {
    let (enabled_count, error_count, scene_count, final_count) = shader_counts(sources);
    ui.separator_text(&cstring("EFFECT STACK"));
    let summary = cstring(format!(
        "{} effects, {} enabled, {} scene, {} final, {} issue{}",
        sources.len(),
        enabled_count,
        scene_count,
        final_count,
        error_count,
        if error_count == 1 { "" } else { "s" }
    ));
    ui.text_colored(MENU_MUTED_TEXT, &summary);

    let mut changed = false;
    let enable_all = cstring("Enable all");
    if ui.button(&enable_all) {
        changed |= set_all_sources_enabled(sources, true);
    }
    ui.same_line();
    let disable_all = cstring("Disable all");
    if ui.button(&disable_all) {
        changed |= set_all_sources_enabled(sources, false);
    }

    changed
}

pub(super) fn draw_labeled_input_text(
    ui: &mut psycho_imgui::Ui<'_>,
    label: &str,
    id: &str,
    buffer: &mut [u8],
) -> bool {
    ui.text_colored(MENU_MUTED_TEXT, &cstring(label));
    let _width = ui.push_item_width(-1.0);
    ui.input_text(&cstring(id), buffer)
}

pub(super) fn draw_labeled_input_text_multiline(
    ui: &mut psycho_imgui::Ui<'_>,
    label: &str,
    id: &str,
    buffer: &mut [u8],
    height: f32,
) -> bool {
    ui.text_colored(MENU_MUTED_TEXT, &cstring(label));
    let _width = ui.push_item_width(-1.0);
    ui.input_text_multiline(&cstring(id), buffer, height)
}
