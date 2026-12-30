//! Compose the graphics workbench pages and return actions to the runtime owner.
//!
//! The workbench uses the shared Psycho deck theme and widgets
//! (`psycho_imgui::deck`) with OMV's green accent ramp: a banner with the
//! frame rate and a close control, a sidebar of pages, and page content.
//! Drawing runs on the serialized render thread inside the Present state
//! transaction; it allocates only short label strings per drawn item.

use super::*;
use psycho_imgui::deck::{DeckAccent, rgb};

/// Workbench pages, in sidebar order. The workbench opens on Presets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MenuTab {
    Presets,
    Configuration,
    Diagnostics,
}

impl Default for MenuTab {
    fn default() -> Self {
        Self::Presets
    }
}

impl MenuTab {
    const ALL: [Self; 3] = [Self::Presets, Self::Configuration, Self::Diagnostics];

    /// Sidebar label; unique inside the sidebar child.
    fn label(self) -> &'static str {
        match self {
            Self::Presets => "Presets",
            Self::Configuration => "Customize",
            Self::Diagnostics => "Diagnostics",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Self::Presets => "Choose a look, or save the current look as a preset.",
            Self::Configuration => "Tune engine features and effects. Changes apply immediately.",
            Self::Diagnostics => "Frame pacing, GPU time by effect and system details.",
        }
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
                "Brightness in EV, contrast, color balance, saturation and highlights."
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
    pub(super) msaa: Option<crate::config::Msaa>,
    pub(super) changed: bool,
    pub(super) action: MenuAction,
    pub(super) diagnostics_visible: bool,
    /// The banner's close control was clicked; the runtime closes the menu
    /// exactly as the toggle key does.
    pub(super) close_requested: bool,
}

#[derive(Clone, Copy, Debug, Default)]
struct MenuToolbarResult {
    pub(super) action: MenuAction,
    pub(super) close_requested: bool,
}

#[derive(Clone, Copy)]
pub(super) struct MenuPersistenceView<'a> {
    pub(super) external_change: bool,
    pub(super) reloading: bool,
    pub(super) error: Option<&'a str>,
}

/// OMV's deck accent ramp: leaf green in place of the dashboard's amber.
/// Each step is a monotone lightness step on the deck panel, like the amber
/// ramp it replaces. It is hue-separated from the status green (`GOOD`), and
/// status is always paired with a word or a mark.
pub(super) const MENU_ACCENT_RAMP: DeckAccent = DeckAccent {
    full: rgb(139, 203, 122),
    mid: rgb(98, 141, 89),
    low: rgb(60, 82, 58),
};

// Deck palette; keep in step with `psycho-imgui/src/deck_widgets.cpp`. Text
// colors carry text; the accent ramp carries data and selection; GOOD, WARN
// and ERROR carry state only.
pub(super) const MENU_TEXT: [f32; 4] = [0.925, 0.910, 0.882, 1.0];
pub(super) const MENU_MUTED_TEXT: [f32; 4] = [0.627, 0.612, 0.584, 1.0];
pub(super) const MENU_FAINT_TEXT: [f32; 4] = [0.420, 0.412, 0.392, 1.0];
pub(super) const MENU_GOOD_TEXT: [f32; 4] = [0.247, 0.710, 0.435, 1.0];
pub(super) const MENU_WARN_TEXT: [f32; 4] = [0.933, 0.541, 0.341, 1.0];
pub(super) const MENU_ERROR_TEXT: [f32; 4] = [0.851, 0.251, 0.247, 1.0];
pub(super) const MENU_ACCENT_TEXT: [f32; 4] = MENU_ACCENT_RAMP.full;
/// No color: deck widgets and panels draw no status mark.
pub(super) const MENU_NONE: [f32; 4] = [0.0; 4];
pub(super) const MENU_SAVE_BUTTON: [f32; 4] = MENU_ACCENT_RAMP.low;
pub(super) const MENU_SAVE_BUTTON_HOVERED: [f32; 4] = rgb(79, 111, 73);
pub(super) const MENU_SAVE_BUTTON_ACTIVE: [f32; 4] = MENU_ACCENT_RAMP.mid;
const MENU_RELOAD_BUTTON: [f32; 4] = [0.122, 0.133, 0.149, 1.0];
const MENU_RELOAD_BUTTON_HOVERED: [f32; 4] = [0.165, 0.180, 0.200, 1.0];
const MENU_RELOAD_BUTTON_ACTIVE: [f32; 4] = [0.200, 0.216, 0.240, 1.0];

/// Whether a color states a status; only those earn a status mark.
pub(super) fn is_status_color(color: [f32; 4]) -> bool {
    [MENU_GOOD_TEXT, MENU_WARN_TEXT, MENU_ERROR_TEXT].contains(&color)
}

/// Section break inside a page: small tracked capitals with a hairline.
pub(super) fn menu_section(ui: &mut psycho_imgui::Ui<'_>, title: &str) {
    ui.spacing();
    ui.section_title(&cstring(title.to_uppercase()));
}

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
    let window = ui.deck_window(c"omv_shader_preparation");
    if !window.is_visible() {
        return;
    }
    ui.page_title(c"Oh My Vegas", c"Local shader preparation");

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
    ui.spacing();
    ui.text(&cstring(stage));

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

    let window = ui.deck_window(c"Oh My Vegas Graphics Workbench");
    if !window.is_visible() {
        return MenuFrameResult::default();
    }

    let mut result = MenuFrameResult::default();
    let toolbar = draw_shader_menu_toolbar(ui, persistence.external_change, persistence.error);
    result.action = toolbar.action;
    result.close_requested = toolbar.close_requested;

    // Reload owns the whole working look, including detached shadow state.
    if persistence.reloading {
        ui.text_wrapped(&cstring(
            "Reloading files from disk. Editing resumes when the reload finishes.",
        ));
        return MenuFrameResult {
            close_requested: toolbar.close_requested,
            ..MenuFrameResult::default()
        };
    }

    let available_width = ui.content_region_available_width().max(1.0);
    let nav_width = (available_width * 0.16).clamp(150.0, 200.0);
    {
        let nav = ui.child_static(c"graphics_workbench_nav", nav_width, 0.0, true);
        if nav.is_visible() {
            ui.panel_background(MENU_NONE);
            for tab in MenuTab::ALL {
                if ui.nav_item(&cstring(tab.label()), *active_tab == tab) {
                    *active_tab = tab;
                }
            }
            ui.spacing();
            ui.spacing();
            ui.text_wrapped_colored(
                MENU_FAINT_TEXT,
                &cstring(format!(
                    "{} opens and closes this menu.",
                    virtual_key_label(menu_config.menu_toggle_key)
                )),
            );
        }
    }
    ui.same_line();

    let page = ui.child(c"graphics_workbench_page", 0.0, 0.0, false);
    if !page.is_visible() {
        return result;
    }
    ui.page_title(
        &cstring(active_tab.label()),
        &cstring(active_tab.subtitle()),
    );
    match *active_tab {
        MenuTab::Presets => {
            if let Some(action) = preset_ui.draw_presets_tab(ui) {
                result.action = action;
            }
        }
        MenuTab::Configuration => {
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
                    &mut result.msaa,
                );
            }
        }
        MenuTab::Diagnostics => {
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
        (MENU_NONE, "-- FPS".to_owned())
    };
    result.close_requested = ui.deck_banner(
        c"Oh My Vegas",
        c"Graphics presets, effects and diagnostics",
        &cstring(frame_rate_text),
        frame_rate_color,
    );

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
        ui.panel_background(MENU_WARN_TEXT);
        ui.text_colored(MENU_WARN_TEXT, &cstring("Files changed outside the game"));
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
    msaa: &mut Option<crate::config::Msaa>,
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
                    changed |= draw_global_config(ui, menu_config, feature_status.depth, msaa);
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
    menu_section(ui, "Effect stack");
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
