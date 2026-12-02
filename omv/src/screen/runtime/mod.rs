//! Screen-space shader runtime and in-game menu.
//!
//! Configuration changes are committed at xNVSE's serialized
//! `OnFramePresent` service boundary. The master switch owns more than
//! shader dispatch: it publishes an empty scene requirement set, makes the
//! resident native replacement hook passive, and releases visual device
//! resources while retaining the menu. Provider selection remains independent
//! from shareable visual presets. Provider capability also owns AO
//! timing: coherent first-person depth permits the normal scene-pre mask,
//! while world-only depth moves AO to the completed, still-bound world target
//! before first-person color composition.
//!
//! Motion blur has a stricter camera-dependent owner. In exact first person,
//! it consumes completed world color immediately after `RenderWorldSceneGraph`
//! and before native `RenderFirstPerson`; that native draw is the foreground
//! mask. One epoch- and target-exact retry is allowed at first-person entry,
//! but a missed deadline is never moved to image space. Exact third person
//! keeps the existing scene-post route and packed world-depth history. Unknown
//! camera mode rejects both routes and resets temporal continuity.
//!
//! Each native image-space phase executes through a two-texture color graph.
//! The engine target is copied once at phase entry, intermediate effects
//! alternate renderable textures, and the last predicted writer targets the
//! engine surface directly. Phase admission predicts the per-frame
//! drawing-stage count from the same per-effect contracts the draw
//! re-evaluates, so a predicted rejection never costs a copy; the bounded
//! fallback commit remains only for an unexpectedly failed writer. This
//! replaces the former copy-before-every-effect feedback loop without changing
//! shader order, equations, formats, or sampler contracts.
//!
//! Automatic display adaptation reuses the existing presentation-callback clock.
//! Its timing gate stays DOF-only during plugin/data loading and opens for
//! adaptive final color at DeferredInit; render callbacks consume only a
//! nonblocking, already-recorded interval and continuity bit.
//!
//! Configuration changes also publish immutable per-phase execution plans.
//! Render callbacks retain those plans through allocation-free `Arc` clones,
//! so they visit only passes owned by the active native boundary and use
//! precomputed logical-writer and source-pass totals.
//!
//! Diagnostics owns one lazy `libpsycho` GPU profile per D3D9 device identity.
//! The query starts from Fallout's live device only while the Diagnostics tab
//! is active. On DXVK it follows that device's Vulkan interop handle to the
//! physical renderer because Fallout New Vegas's DXVK profile intentionally
//! substitutes an AMD D3D9 identity for NVIDIA hardware. The result retains no
//! COM or Vulkan handle, and failures are cached to keep recurring menu frames
//! free of driver capability probes.
//!
//! The same Diagnostics view reads libpsycho's process-cached compatibility
//! profile only after its scrollable child is visible. GPU and environment
//! identities are summarized in responsive cards. The dashboard keeps frame
//! pacing and actionable failures; technical inventories are not UI content.
//! This presentation is diagnostic only and never changes graphics policy or
//! serializes machine-local identity into presets.
//!
//! DeferredInit may replace an unsafe initial depth request with one compatible
//! producer for the current session. The runtime publishes that effective
//! provider to every consumer and reports the reason in the menu; optional
//! depth capability can never prevent unrelated OMV services from starting.
//!
//! Embedded screen-effect HLSL compilation is process-owned. Configuration
//! starts bounded background preparation, while render callbacks poll immutable
//! bytecode and create only D3D device objects. A separate route-specific bit
//! keeps first-person motion blur inadmissible until DeferredInit has selected
//! the provider and is ready to install its resident hooks.
//!
//! # Pre-Deferred runtime boundary
//!
//! [`configure`] first-touches the global runtime and starts its established
//! workers from `NVSEPlugin_Load`. `RuntimeSettings`, `ScreenShaderRuntime`, and
//! anything stored in or started by `ScreenShaderRuntime::configure` therefore
//! participate in the startup compatibility footprint even when code appears
//! render-only. Do not add a deferred engine route's settings, owner, atomic
//! publication, worker, or admission transition to these paths.
//!
//! Keep deferred feature state in its feature module. Load it at DeferredInit,
//! publish it through passive post-Deferred state, and pass a local coherent
//! snapshot into ImGui. Native Shadows is the reference pattern and is guarded
//! by `startup::deferred_install_tests::shadow_state_is_absent_from_every_pre_deferred_value_owner`.

mod color_targets;

mod present;

mod menu;
use menu::{
    EngineFeatureStatus, FinishingPanel, GpuDiagnosticsProfile, MENU_ACCENT_TEXT, MENU_ERROR_TEXT,
    MENU_GOOD_TEXT, MENU_MUTED_TEXT, MENU_SAVE_BUTTON, MENU_SAVE_BUTTON_ACTIVE,
    MENU_SAVE_BUTTON_HOVERED, MENU_WARN_TEXT, MenuAction, MenuFrameResult, MenuPersistenceView,
    MenuSelection, MenuTab, diagnostics_should_be_active, draw_labeled_input_text,
    draw_labeled_input_text_multiline, draw_pbr_preparation_window, draw_shader_menu,
};

mod effect_controls;
use effect_controls::{
    clamp_menu_selection, draw_feature_list, draw_global_config, draw_native_pbr_config,
    draw_native_shadows_config, draw_native_sky_config, draw_shader_details,
    log_shadow_menu_settings, set_all_sources_enabled, shader_counts, shader_display_name,
    shader_has_error,
};
#[cfg(test)]
use effect_controls::{configured_feature_label, feature_list_label};

mod diagnostics_ui;
use diagnostics_ui::{draw_diagnostics_tab, frame_time_color};
#[cfg(test)]
use diagnostics_ui::{
    environment_runtime_card_detail, environment_runtime_label, gpu_diagnostics_card,
};

mod window_input;
mod workbench;

mod look_session;

mod draw_passes;

mod scene_callbacks;

mod phase_plan;
use phase_plan::{
    AppliedShaderPhases, BackbufferCopy, CompiledExecutionPlan, CompiledPass, PhaseColorGraph,
    PreparedScenePhaseTarget, SceneInputRequirements, ScenePhaseTarget,
    adaptive_tone_timing_needed, image_description, update_native_dof_query_needed,
    update_temporal_present_services_needed,
};
#[cfg(test)]
use phase_plan::{PhaseColorLocation, next_phase_color_location};

mod frame_pacing;
use frame_pacing::{
    FRAME_BUDGET_30_MS, FRAME_BUDGET_60_MS, FramePacing, FramePacingSnapshot,
    PERFORMANCE_COUNTER_FREQUENCY, PresentFrameTiming, record_continuous_present_interval,
};

mod preset_workbench;
use preset_workbench::PresetUiState;
#[cfg(test)]
use preset_workbench::PresetUiView;

use std::{
    ffi::{CString, c_void},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
    time::Instant,
};

#[cfg(test)]
use crate::graphics_diagnostics::phase_color_copy_counters;
use crate::graphics_diagnostics::{PHASE_FALLBACK_COLOR_COMMITS, PHASE_INITIAL_COLOR_COPIES};
#[cfg(test)]
use crate::lifecycle::menu_diagnostics_active;
use crate::lifecycle::{MENU_DIAGNOSTICS_ACTIVE_BIT, MENU_DIAGNOSTICS_STATE, effects_enabled};
use libpsycho::os::windows::{
    directx9::{
        D3DCULL_NONE, D3DFORMAT, D3DRS_ALPHABLENDENABLE, D3DRS_ALPHATESTENABLE,
        D3DRS_COLORWRITEENABLE, D3DRS_CULLMODE, D3DRS_ZENABLE, D3DRS_ZWRITEENABLE,
        D3DSAMP_ADDRESSU, D3DSAMP_ADDRESSV, D3DSAMP_MAGFILTER, D3DSAMP_MINFILTER,
        D3DSAMP_MIPFILTER, D3DSURFACE_DESC, D3DTA_TEXTURE, D3DTADDRESS_CLAMP, D3DTEXF_LINEAR,
        D3DTEXF_NONE, D3DTEXF_POINT, D3DTOP_SELECTARG1, D3DTSS_ALPHAARG1, D3DTSS_ALPHAOP,
        D3DTSS_COLORARG1, D3DTSS_COLOROP, D3DVIEWPORT9, Device9Ref, Direct3DError as WindowsError,
        Direct3DResult, PixelShader9, ScreenVertex, Surface9, Texture9, direct3d_failure,
    },
    winapi::{
        get_active_window, is_window, query_performance_counter, query_performance_frequency,
    },
};
use parking_lot::Mutex;

use crate::{
    asset_scanner::AssetScanner,
    backend::{self, DepthFrame, DepthProvider},
    config::{DepthProviderConfig, GraphicsMenuConfig},
    current_look::{
        AutosaveCoordinator, CurrentLookEvent, CurrentLookOperation, CurrentLookService,
        CurrentLookSnapshot,
    },
    effects::{
        ambient_occlusion, anti_aliasing, atmosphere, blooming_hdr, depth_of_field, motion_blur,
        pbr, sky, sunshafts, temporal_aa,
    },
    luts,
    presets::{
        PresetActiveState, PresetCatalog, PresetEvent, PresetKey, PresetPublishRequest,
        PresetService, suggest_next_patch_version,
    },
    render_state::{RenderAttachments, RenderTargetSlots, copy_scene_color_for_sampling},
    shaders::{self, EmbeddedEffectKind, ScreenShaderSource, ShaderOptionValue, ShaderPhase},
};

const FIRST_OPTION_REGISTER: u32 = 3;
const ENVIRONMENT_REGISTER: u32 = 6;
const SUN_REGISTER: u32 = 8;
const COLOR_WRITE_ALL: u32 = 0x0F;
const WM_KEYDOWN: u32 = 0x0100;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_KEYUP: u32 = 0x0101;
const WM_SYSKEYUP: u32 = 0x0105;
const WM_CHAR: u32 = 0x0102;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_MOUSEHWHEEL: u32 = 0x020E;
const DEFAULT_MENU_TOGGLE_KEY: u32 = 0x2D;
const VK_ESCAPE: usize = 0x1B;

static RUNTIME: LazyLock<Mutex<ScreenShaderRuntime>> =
    LazyLock::new(|| Mutex::new(ScreenShaderRuntime::default()));
static MENU_OPEN: AtomicBool = AtomicBool::new(false);
static IMGUI_READY: AtomicBool = AtomicBool::new(false);
static MENU_TOGGLE_KEY: AtomicU32 = AtomicU32::new(DEFAULT_MENU_TOGGLE_KEY);
static MENU_KEY_CAPTURE_ACTIVE: AtomicBool = AtomicBool::new(false);
static PENDING_MENU_TOGGLE_KEY: AtomicU32 = AtomicU32::new(0);
static CURRENT_LOOK_FLUSH_REQUEST: AtomicBool = AtomicBool::new(false);
static NATIVE_DOF_QUERY_NEEDED: AtomicBool = AtomicBool::new(false);
static PRESENT_FRAME_TIMING_NEEDED: AtomicBool = AtomicBool::new(false);
static FNV_SCENE_REQUIREMENTS: AtomicU32 = AtomicU32::new(0);
static FNV_FIRST_PERSON_MOTION_BLUR_ADMITTED: AtomicBool = AtomicBool::new(false);
static FNV_FIRST_PERSON_MOTION_BLUR_PENDING_EPOCH: AtomicU32 = AtomicU32::new(0);
static FNV_FIRST_PERSON_MOTION_BLUR_PENDING_TARGET: AtomicUsize = AtomicUsize::new(0);
static PRESENT_APPLY_BUSY: AtomicU32 = AtomicU32::new(0);
static PRESENT_FINISH_BUSY: AtomicU32 = AtomicU32::new(0);
static SCENE_PHASE_BUSY: AtomicU32 = AtomicU32::new(0);
static WORLD_COLOR_BUSY: AtomicU32 = AtomicU32::new(0);
static RESET_BUSY: AtomicU32 = AtomicU32::new(0);
const FNV_REQUIRE_WORLD_DEPTH: u32 = 1 << 0;
const FNV_REQUIRE_FIRST_PERSON_DEPTH: u32 = 1 << 1;
const FNV_REQUIRE_WORLD_COLOR: u32 = 1 << 2;
const MENU_DIAGNOSTICS_SESSION_INCREMENT: u32 = 2;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct FirstPersonMotionBlurRetryToken {
    epoch: u32,
    target: usize,
}

impl FirstPersonMotionBlurRetryToken {
    fn matches(
        self,
        epoch: u32,
        rendered_texture_target: usize,
        current_target: usize,
        third_person_view: Option<bool>,
    ) -> bool {
        self.target != 0
            && self.epoch == epoch
            && self.target == rendered_texture_target
            && self.target == current_target
            && third_person_view == Some(false)
    }
}

fn first_person_motion_blur_retry_token() -> FirstPersonMotionBlurRetryToken {
    // The target is the publication word: arming writes the epoch first and
    // then releases the nonzero target, while clearing releases target zero.
    let target = FNV_FIRST_PERSON_MOTION_BLUR_PENDING_TARGET.load(Ordering::Acquire);
    FirstPersonMotionBlurRetryToken {
        epoch: FNV_FIRST_PERSON_MOTION_BLUR_PENDING_EPOCH.load(Ordering::Relaxed),
        target,
    }
}

fn arm_first_person_motion_blur_retry(epoch: u32, target: usize) {
    if target == 0 {
        return;
    }
    FNV_FIRST_PERSON_MOTION_BLUR_PENDING_EPOCH.store(epoch, Ordering::Relaxed);
    FNV_FIRST_PERSON_MOTION_BLUR_PENDING_TARGET.store(target, Ordering::Release);
}

fn clear_first_person_motion_blur_retry() {
    FNV_FIRST_PERSON_MOTION_BLUR_PENDING_TARGET.store(0, Ordering::Release);
    FNV_FIRST_PERSON_MOTION_BLUR_PENDING_EPOCH.store(0, Ordering::Relaxed);
}

#[derive(Clone, Copy, Default)]
struct RuntimeLockTelemetry {
    present_apply: u32,
    present_finish: u32,
    scene_phase: u32,
    world_color: u32,
    reset: u32,
}

impl RuntimeLockTelemetry {
    fn has_rejections(self) -> bool {
        self.present_apply | self.present_finish | self.scene_phase | self.world_color | self.reset
            != 0
    }
}

fn diagnostics_state_transition(state: u32, active: bool) -> Option<u32> {
    if (state & MENU_DIAGNOSTICS_ACTIVE_BIT != 0) == active {
        return None;
    }
    Some(if active {
        state.wrapping_add(MENU_DIAGNOSTICS_SESSION_INCREMENT) | MENU_DIAGNOSTICS_ACTIVE_BIT
    } else {
        state & !MENU_DIAGNOSTICS_ACTIVE_BIT
    })
}

fn set_menu_diagnostics_active(active: bool) {
    let mut state = MENU_DIAGNOSTICS_STATE.load(Ordering::Acquire);
    loop {
        let Some(next) = diagnostics_state_transition(state, active) else {
            return;
        };
        match MENU_DIAGNOSTICS_STATE.compare_exchange_weak(
            state,
            next,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(current) => state = current,
        }
    }
    pbr::set_menu_diagnostics_active(active);
    // The user dashboard no longer consumes local-light counters or fog
    // calibration. Preserve their production owners and error accounting,
    // but do not request successful-work telemetry that has no visible reader.
    crate::fnv_local_lights::set_diagnostics_active(false);
    crate::fnv_world_pipeline::set_diagnostics_active(false);
}

/// Configure only the runtime work established in the accepted load baseline.
///
/// This function executes during `NVSEPlugin_Load`. Do not publish settings or
/// admission for a newly added deferred route here or indirectly through
/// `ScreenShaderRuntime::configure`; defer both to `startup::install_deferred_hooks`.
pub(crate) fn configure(settings: RuntimeSettings) {
    // This runs from NVSEPlugin_Load. Keep the focused FNV world owner dormant
    // until DeferredInit; see graphics_fnv_atmosphere_startup_crash_errata.md.
    PERFORMANCE_COUNTER_FREQUENCY.store(
        query_performance_frequency().unwrap_or(0).max(0),
        Ordering::Release,
    );
    MENU_TOGGLE_KEY.store(
        sanitize_menu_toggle_key(settings.menu_toggle_key),
        Ordering::Release,
    );
    crate::lifecycle::publish_effects_enabled(settings.menu_config.screen_space_shaders);
    update_native_dof_query_needed(&settings.menu_config);
    // Preserve the established plugin-load preparation contract. These
    // process-owned requests predate the first-person route and are not the
    // new startup owner introduced by that route.
    service_enabled_effect_preparation(settings.menu_config);
    let mut runtime = RUNTIME.lock();
    runtime.configure(settings);
}

/// Publish the effective DeferredInit depth producer to runtime consumers.
///
/// This updates only the in-memory menu model. Configuration loading has
/// already completed, so choosing a safe session fallback does not perform
/// file I/O or implicitly rewrite the user's configuration during startup.
pub(crate) fn apply_initial_depth_activation(
    activation: backend::InitialDepthActivation,
) -> GraphicsMenuConfig {
    let mut runtime = RUNTIME.lock();
    runtime.settings.depth_provider = activation.active;
    runtime.settings.menu_config.depth_provider = activation.active.config();
    // Only the new first-person route is staged. Existing scene requirements
    // retain their established publication behavior, while this admission
    // cannot become reachable before its resident hooks are installed.
    runtime.first_person_motion_blur_admission_ready = true;
    runtime.startup_depth_provider_request =
        activation.fallback.map(|_| activation.requested.config());
    // Adaptive timing remains closed throughout plugin/data loading. Open the
    // reused Present-time service only now, at DeferredInit, immediately
    // before the resident render-hook group can become reachable.
    update_temporal_present_services_needed(&runtime.settings.menu_config);
    runtime.publish_fnv_scene_requirements();
    if let Some(fallback) = activation.fallback {
        let message = format!(
            "Configured depth provider '{}' was not activated: {}.",
            activation.requested.label(),
            fallback.message(),
        );
        log::warn!("[FNV] {message}");
        runtime.menu_config_error = Some(message);
    }
    runtime.settings.menu_config
}

/// Make the staged first-person route passive after DeferredInit fails.
///
/// Some detours may already be resident when a later installer returns an
/// error. Clearing only this new gate preserves every pre-existing scene-input
/// contract and lets a later retry reopen admission through
/// [`apply_initial_depth_activation`].
pub(crate) fn abandon_deferred_first_person_motion_blur_admission() {
    let mut runtime = RUNTIME.lock();
    runtime.first_person_motion_blur_admission_ready = false;
    update_native_dof_query_needed(&runtime.settings.menu_config);
    runtime.publish_fnv_scene_requirements();
}

/// Start background preparation for every configured screen-effect family.
///
/// This function performs only idempotent worker-start requests. Compiler and
/// cache work executes behind the process-wide background serialization gate;
/// no focused world owner is initialized from this plugin-load path.
fn service_enabled_effect_preparation(config: GraphicsMenuConfig) {
    if !config.screen_space_shaders {
        return;
    }
    let effects = config.embedded_effects;
    if effects.fast_ao.enabled || effects.contact_ao.enabled {
        ambient_occlusion::service_preparation();
    }
    if effects.volumetric_fog.enabled
        || effects.volumetric_lighting.enabled
        || effects.volumetric_lighting.local_lights_enabled
    {
        atmosphere::service_preparation();
    }
    if effects.temporal_aa.enabled {
        temporal_aa::service_preparation();
    }
    if effects.sunshafts.enabled {
        sunshafts::service_preparation();
    }
    if effects.blooming_hdr.enabled || effects.color_grade.enabled {
        blooming_hdr::service_preparation();
    }
    if effects.fast_fxaa.enabled
        || effects.nfaa.enabled
        || effects.axaa.enabled
        || effects.dlaa.enabled
        || effects.smaa.enabled
    {
        anti_aliasing::service_preparation();
    }
    if effects.depth_of_field.enabled {
        depth_of_field::service_present_frame();
    }
    if effects.motion_blur.enabled && effects.motion_blur.shutter_angle > f32::EPSILON {
        motion_blur::service_present_frame();
    }
}

pub(crate) fn prepare_for_game_load() {
    clear_first_person_motion_blur_retry();
    MENU_OPEN.store(false, Ordering::Release);
    MENU_KEY_CAPTURE_ACTIVE.store(false, Ordering::Release);
    PENDING_MENU_TOGGLE_KEY.store(0, Ordering::Release);
    CURRENT_LOOK_FLUSH_REQUEST.store(true, Ordering::Release);
    set_menu_diagnostics_active(false);
    crate::input::set_menu_input_blocked(false);
}

#[cfg(test)]
#[path = "tests/load_transition_tests.rs"]
mod load_transition_tests;

#[cfg(test)]
#[path = "tests/render_callback_io_tests.rs"]
mod render_callback_io_tests;

pub(crate) fn needs_native_dof_query() -> bool {
    NATIVE_DOF_QUERY_NEEDED.load(Ordering::Acquire)
}

#[inline]
pub(crate) fn present_services_required() -> bool {
    present_services_required_for(
        effects_enabled(),
        MENU_OPEN.load(Ordering::Acquire),
        IMGUI_READY.load(Ordering::Acquire),
    )
}

/// Return whether the OMV in-game menu is currently open.
#[inline]
pub(crate) fn menu_open() -> bool {
    MENU_OPEN.load(Ordering::Acquire)
}

fn present_services_required_for(
    effects_enabled: bool,
    menu_open: bool,
    imgui_ready: bool,
) -> bool {
    effects_enabled || menu_open || !imgui_ready
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AmbientOcclusionBoundary {
    AfterWorldBeforeFirstPerson,
    ScenePreImageSpace,
}

fn ambient_occlusion_boundary(provider: DepthProvider) -> AmbientOcclusionBoundary {
    if provider.supplies_world_depth() && !provider.supplies_first_person_depth() {
        AmbientOcclusionBoundary::AfterWorldBeforeFirstPerson
    } else {
        AmbientOcclusionBoundary::ScenePreImageSpace
    }
}

fn ambient_occlusion_allowed_at_scene_pre(provider: DepthProvider) -> bool {
    ambient_occlusion_boundary(provider) == AmbientOcclusionBoundary::ScenePreImageSpace
}

/// Stable slot for the per-phase predicted drawing-stage counts.
const fn phase_slot(phase: ShaderPhase) -> usize {
    match phase {
        ShaderPhase::ScenePreImageSpace => 0,
        ShaderPhase::ScenePostImageSpace => 1,
        ShaderPhase::FinalImageSpace => 2,
    }
}

pub(crate) unsafe fn apply_present_frame(
    device_ptr: *mut c_void,
    hwnd_hint: *mut c_void,
    loading_screen: bool,
) {
    let Some(mut runtime) = RUNTIME.try_lock() else {
        PRESENT_APPLY_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    runtime.begin_render_epoch(crate::lifecycle::render_epoch());

    if crate::fnv_world_pipeline::config_publish_pending() {
        crate::fnv_world_pipeline::publish_config(runtime.settings.menu_config);
    }

    let _present_span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::PresentFrameTotal);
    let result = unsafe { runtime.apply_present_frame(device_ptr, hwnd_hint, loading_screen) };
    if let Err(err) = result {
        runtime.log_frame_error(&err);
    }
}

/// Composite AO on the active world target for a world-only depth provider.
///
/// A provider without first-person depth cannot mask weapons or hands if AO is
/// composed at the later image-space boundary. The post-world hook invokes
/// this entry while the completed world surface is still RT0. Native
/// first-person rendering then overwrites world AO without OMV pre-binding an
/// engine texture whose activation and ownership belong to the callee.
pub(crate) unsafe fn apply_fnv_ao_after_world(device_ptr: *mut c_void) {
    if !effects_enabled() {
        return;
    }
    let Some(mut runtime) = RUNTIME.try_lock() else {
        SCENE_PHASE_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    runtime.begin_render_epoch(crate::lifecycle::render_epoch());

    let _ao_span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::WorldAoAfterWorld);
    let result = unsafe { runtime.apply_ambient_occlusion_after_world(device_ptr) };
    if !runtime.ambient_occlusion_after_world_applied {
        // A missing snapshot, target rejection, or device error must break AO
        // temporal continuity. Otherwise the next successful external frame
        // would reproject history across color/depth that AO never consumed.
        runtime.reset_missed_world_only_ao_history();
    }
    if let Err(err) = result {
        runtime.log_frame_error(&err);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FirstPersonMotionBlurOutcome {
    /// The boundary advanced temporal state and can no longer be retried.
    Consumed,
    /// Coherent world depth was the only missing input before the deadline.
    Retryable,
    /// Camera mode, target, configuration, or lifecycle rejected this route.
    Rejected,
}

fn current_render_target_identity(device_ptr: *mut c_void) -> Option<usize> {
    let device = unsafe { Device9Ref::from_raw_void(device_ptr) }?;
    device
        .render_target(0)
        .ok()
        .map(|surface| surface.as_raw() as usize)
        .filter(|target| *target != 0)
}

/// Apply first-person motion blur to completed world color before native hands.
///
/// This entry is called only after the world pipeline, world-color capture,
/// and optional world-only AO have completed. It never blocks on runtime
/// ownership. A busy runtime or missing coherent world-depth snapshot arms one
/// exact epoch/RT0 retry; every other rejection fails closed for this frame.
///
/// # Safety
///
/// `device_ptr` must be Fallout's live D3D9 device while the completed world
/// target is still bound at `RenderWorldSceneGraph` return.
pub(crate) unsafe fn apply_fnv_motion_blur_after_world(device_ptr: *mut c_void) {
    if !FNV_FIRST_PERSON_MOTION_BLUR_ADMITTED.load(Ordering::Acquire)
        || backend::fnv_third_person_view() != Some(false)
    {
        clear_first_person_motion_blur_retry();
        return;
    }

    let epoch = crate::lifecycle::render_epoch();
    let Some(target) = current_render_target_identity(device_ptr) else {
        clear_first_person_motion_blur_retry();
        return;
    };
    let Some(mut runtime) = RUNTIME.try_lock() else {
        SCENE_PHASE_BUSY.fetch_add(1, Ordering::Relaxed);
        arm_first_person_motion_blur_retry(epoch, target);
        return;
    };
    runtime.begin_render_epoch(epoch);

    let _mb_span = crate::graphics_diagnostics::span(
        crate::graphics_diagnostics::Interval::FirstPersonMotionBlur,
    );
    let result = unsafe { runtime.apply_first_person_motion_blur_after_world(device_ptr, target) };
    match result {
        Ok(FirstPersonMotionBlurOutcome::Retryable) => {
            arm_first_person_motion_blur_retry(epoch, target)
        }
        Ok(FirstPersonMotionBlurOutcome::Consumed | FirstPersonMotionBlurOutcome::Rejected) => {
            clear_first_person_motion_blur_retry()
        }
        Err(err) => {
            clear_first_person_motion_blur_retry();
            runtime.log_frame_error(&err);
        }
    }
}

/// Return whether the pending first-person retry still names this engine call.
///
/// Matching requires the current epoch, exact first-person mode, current RT0,
/// and the `RenderFirstPerson` argument's color surface to identify one object.
/// The function is read-only and performs no allocation or logging.
pub(crate) fn fnv_motion_blur_retry_matches(
    device_ptr: *mut c_void,
    rendered_texture: *mut c_void,
) -> bool {
    if !FNV_FIRST_PERSON_MOTION_BLUR_ADMITTED.load(Ordering::Acquire) {
        return false;
    }
    let provider = backend::active_depth_provider();
    let rendered_texture_target =
        backend::rendered_texture_color_surface(provider, rendered_texture)
            .map(|surface| surface as usize)
            .unwrap_or(0);
    let current_target = current_render_target_identity(device_ptr).unwrap_or(0);
    first_person_motion_blur_retry_token().matches(
        crate::lifecycle::render_epoch(),
        rendered_texture_target,
        current_target,
        backend::fnv_third_person_view(),
    )
}

/// Return whether an exact pending retry still lacks coherent world depth.
///
/// A busy depth owner is treated as unavailable so the existing capture path
/// gets one chance to use its same-stage epoch cache before the deadline.
pub(crate) fn fnv_motion_blur_retry_needs_world_depth() -> bool {
    let token = first_person_motion_blur_retry_token();
    if token.target == 0 || token.epoch != crate::lifecycle::render_epoch() {
        return false;
    }
    match backend::try_depth_frame(backend::active_depth_provider(), token.epoch) {
        backend::DepthAccess::Ready(frame) => !frame.is_available(),
        backend::DepthAccess::Busy => true,
    }
}

/// Consume the one pending retry before native first-person rendering starts.
///
/// The token is cleared before runtime ownership is attempted. Therefore a
/// second busy lock, missing input, or D3D error cannot defer first-person work
/// into a later image-space boundary or another frame.
///
/// # Safety
///
/// The pointers must be the live values received at `RenderFirstPerson` entry,
/// before the original engine function changes render-target ownership.
pub(crate) unsafe fn retry_fnv_motion_blur_before_first_person(
    device_ptr: *mut c_void,
    rendered_texture: *mut c_void,
) {
    if !fnv_motion_blur_retry_matches(device_ptr, rendered_texture) {
        clear_first_person_motion_blur_retry();
        return;
    }
    let target = first_person_motion_blur_retry_token().target;
    clear_first_person_motion_blur_retry();

    let Some(mut runtime) = RUNTIME.try_lock() else {
        SCENE_PHASE_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    runtime.begin_render_epoch(crate::lifecycle::render_epoch());
    if let Err(err) =
        unsafe { runtime.apply_first_person_motion_blur_after_world(device_ptr, target) }
    {
        runtime.log_frame_error(&err);
    }
}

/// Close the first-person motion-blur deadline without performing work.
///
/// Call this immediately before every path that enters native
/// `RenderFirstPerson`, including master-off and retry-rejection paths.
pub(crate) fn close_fnv_motion_blur_deadline() {
    clear_first_person_motion_blur_retry();
}

pub(crate) unsafe fn apply_fnv_scene_pre_image_space(
    device_ptr: *mut c_void,
    source_rendered_texture: *mut c_void,
) {
    clear_first_person_motion_blur_retry();
    if !effects_enabled() {
        return;
    }
    let Some(mut runtime) = RUNTIME.try_lock() else {
        SCENE_PHASE_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    runtime.begin_render_epoch(crate::lifecycle::render_epoch());

    let _phase_span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::ScenePrePhase);
    let result = unsafe {
        runtime.apply_scene_phase(
            device_ptr,
            ShaderPhase::ScenePreImageSpace,
            ScenePhaseTarget::RenderedTextureSource(source_rendered_texture),
        )
    };
    if let Err(err) = result {
        runtime.log_frame_error(&err);
    }
}

pub(crate) unsafe fn apply_fnv_scene_post_image_space(
    device_ptr: *mut c_void,
    native_dof_active: bool,
) {
    clear_first_person_motion_blur_retry();
    if !effects_enabled() {
        return;
    }
    let Some(mut runtime) = RUNTIME.try_lock() else {
        SCENE_PHASE_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    runtime.begin_render_epoch(crate::lifecycle::render_epoch());

    runtime.native_dof_active_this_frame = native_dof_active;
    let _phase_span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::ScenePostPhase);
    let result = unsafe {
        runtime.apply_scene_phase(
            device_ptr,
            ShaderPhase::ScenePostImageSpace,
            ScenePhaseTarget::CurrentRenderTarget,
        )
    };
    if let Err(err) = result {
        runtime.log_frame_error(&err);
    }
}

pub(crate) unsafe fn apply_fnv_final_image_space(device_ptr: *mut c_void) {
    clear_first_person_motion_blur_retry();
    if !effects_enabled() {
        return;
    }
    let Some(mut runtime) = RUNTIME.try_lock() else {
        SCENE_PHASE_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    runtime.begin_render_epoch(crate::lifecycle::render_epoch());

    let _phase_span =
        crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::FinalPhase);
    let result = unsafe {
        runtime.apply_scene_phase(
            device_ptr,
            ShaderPhase::FinalImageSpace,
            ScenePhaseTarget::CurrentRenderTarget,
        )
    };
    if let Err(err) = result {
        runtime.log_frame_error(&err);
    }
}

pub(crate) unsafe fn capture_fnv_world_color(device_ptr: *mut c_void) {
    let Some(mut runtime) = RUNTIME.try_lock() else {
        WORLD_COLOR_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };
    runtime.begin_render_epoch(crate::lifecycle::render_epoch());

    let result = unsafe { runtime.capture_fnv_world_color(device_ptr) };
    if let Err(err) = result {
        runtime.log_world_color_error(&err);
    }
}

pub(crate) fn needs_fnv_depth_capture(slot: backend::DepthResolveSlot) -> bool {
    let requirements = FNV_SCENE_REQUIREMENTS.load(Ordering::Acquire);
    match slot {
        backend::DepthResolveSlot::World => requirements & FNV_REQUIRE_WORLD_DEPTH != 0,
        backend::DepthResolveSlot::FirstPerson => {
            requirements & FNV_REQUIRE_FIRST_PERSON_DEPTH != 0
        }
    }
}

pub(crate) fn needs_fnv_world_color_capture() -> bool {
    FNV_SCENE_REQUIREMENTS.load(Ordering::Acquire) & FNV_REQUIRE_WORLD_COLOR != 0
}

/// Return whether an enabled screen-space source needs a native scene boundary.
///
/// This is intentionally derived from the published input bitset instead of
/// the global visual master. A user may leave the master enabled while
/// disabling every effect; in that state there is no consumer that justifies
/// retaining OMV's depth-stage entry jumps.
pub(crate) fn needs_fnv_scene_hooks() -> bool {
    FNV_SCENE_REQUIREMENTS.load(Ordering::Acquire) != 0
}

pub(crate) unsafe fn try_release_device_resources(device_ptr: *mut c_void) -> bool {
    // A Reset attempt ends ownership of any target identity even if another
    // runtime owner prevents immediate resource teardown.
    clear_first_person_motion_blur_retry();
    let Some(mut runtime) = RUNTIME.try_lock() else {
        RESET_BUSY.fetch_add(1, Ordering::Relaxed);
        return false;
    };
    if !crate::fnv_world_pipeline::try_release_device_resources_after(device_ptr, || {
        crate::fnv_local_lights::try_release_device_resources_after(device_ptr as usize, || {
            backend::try_reset_depth_resources()
        })
    }) {
        RESET_BUSY.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    runtime.release_if_device(device_ptr);
    true
}

#[derive(Clone, Copy)]
pub(crate) struct PresentFrameStart {
    performance_counter: Option<i64>,
    production_instant: Option<Instant>,
}

pub(crate) fn present_frame_started_at() -> PresentFrameStart {
    PresentFrameStart {
        performance_counter: query_performance_counter().ok(),
        production_instant: PRESENT_FRAME_TIMING_NEEDED
            .load(Ordering::Acquire)
            .then(Instant::now),
    }
}

pub(crate) unsafe fn finish_present_frame(
    render_epoch: u32,
    present_started_at: PresentFrameStart,
) {
    // xNVSE invokes this boundary after every legal first-person phase but
    // before the later driver Present. Clear the lock-free token even when
    // frame-timing services are disabled or the runtime lock is busy.
    clear_first_person_motion_blur_retry();
    record_continuous_present_interval(present_started_at.performance_counter, render_epoch);

    if !PRESENT_FRAME_TIMING_NEEDED.load(Ordering::Acquire) {
        return;
    }
    let Some(mut runtime) = RUNTIME.try_lock() else {
        PRESENT_FINISH_BUSY.fetch_add(1, Ordering::Relaxed);
        return;
    };

    runtime.begin_render_epoch(render_epoch);
    runtime.finish_present_frame(render_epoch, present_started_at.production_instant);
}

fn runtime_lock_telemetry() -> RuntimeLockTelemetry {
    RuntimeLockTelemetry {
        present_apply: PRESENT_APPLY_BUSY.load(Ordering::Relaxed),
        present_finish: PRESENT_FINISH_BUSY.load(Ordering::Relaxed),
        scene_phase: SCENE_PHASE_BUSY.load(Ordering::Relaxed),
        world_color: WORLD_COLOR_BUSY.load(Ordering::Relaxed),
        reset: RESET_BUSY.load(Ordering::Relaxed),
    }
}

pub(crate) fn handle_window_message(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> Option<isize> {
    let menu_open = MENU_OPEN.load(Ordering::Acquire);
    if menu_open
        && MENU_KEY_CAPTURE_ACTIVE.load(Ordering::Acquire)
        && (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN)
    {
        if wparam == VK_ESCAPE {
            MENU_KEY_CAPTURE_ACTIVE.store(false, Ordering::Release);
        } else if let Some(key) = valid_virtual_key(wparam) {
            PENDING_MENU_TOGGLE_KEY.store(key, Ordering::Release);
            MENU_KEY_CAPTURE_ACTIVE.store(false, Ordering::Release);
        }
        return Some(0);
    }

    let toggle_key = MENU_TOGGLE_KEY.load(Ordering::Acquire) as usize;
    if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN) && wparam == toggle_key {
        let open = !menu_open;
        MENU_OPEN.store(open, Ordering::Release);
        set_menu_diagnostics_active(false);
        crate::input::set_menu_input_blocked(open);
        if !open {
            MENU_KEY_CAPTURE_ACTIVE.store(false, Ordering::Release);
            PENDING_MENU_TOGGLE_KEY.store(0, Ordering::Release);
            CURRENT_LOOK_FLUSH_REQUEST.store(true, Ordering::Release);
        }
        return Some(0);
    }

    if !menu_open || !IMGUI_READY.load(Ordering::Acquire) {
        return None;
    }

    // SAFETY: This is the HWND/message packet forwarded by the window-proc detour.
    let handled = unsafe { psycho_imgui::wndproc(hwnd, msg, wparam, lparam) };
    if handled != 0 || is_input_message(msg) {
        return Some(1);
    }

    None
}

/// Frozen value copied into the global runtime during `NVSEPlugin_Load`.
///
/// Do not add deferred engine-feature settings here. Doing so also widens the
/// global runtime and persistence payloads reachable from startup. Use a
/// detached feature-owned post-Deferred snapshot instead.
#[derive(Clone, Copy)]
pub(crate) struct RuntimeSettings {
    pub(crate) menu_config: GraphicsMenuConfig,
    pub(crate) depth_provider: DepthProvider,
    pub(crate) menu_toggle_key: u32,
    pub(crate) shader_scan_interval_ms: u64,
}

impl Default for RuntimeSettings {
    fn default() -> Self {
        let menu_config = GraphicsMenuConfig::default();
        Self {
            menu_config,
            depth_provider: DepthProvider::from_config(menu_config.depth_provider),
            menu_toggle_key: sanitize_menu_toggle_key(menu_config.menu_toggle_key),
            shader_scan_interval_ms: menu_config.shader_scan_interval_ms,
        }
    }
}

/// Build the disk snapshot without persisting an automatic startup fallback.
///
/// The live menu must show the effective producer so diagnostics and switch
/// controls are truthful. Persistence instead retains the user's original
/// request until a different provider is explicitly and successfully selected
/// in the menu.
fn persistence_menu_config(
    mut live: GraphicsMenuConfig,
    startup_request: Option<DepthProviderConfig>,
) -> GraphicsMenuConfig {
    if let Some(requested) = startup_request {
        live.depth_provider = requested;
    }
    live
}

/// Global runtime owner first constructed and configured before DeferredInit.
///
/// Its large render-only portion does not make its layout startup-neutral.
/// Do not add a deferred route's config or owner here; keep that state in the
/// feature module and first publish it from DeferredInit.
struct ScreenShaderRuntime {
    settings: RuntimeSettings,
    sources: Vec<ScreenShaderSource>,
    /// Whether DeferredInit may expose the new first-person motion-blur route.
    ///
    /// Existing scene-input publication remains unchanged. This narrow gate
    /// prevents config parsed at plugin load from activating callbacks whose
    /// resident hook group is not installed until DeferredInit.
    first_person_motion_blur_admission_ready: bool,
    device_ptr: usize,
    compiled: Option<Vec<CompiledPass>>,
    execution_plan: Option<CompiledExecutionPlan>,
    ambient_occlusion: Option<ambient_occlusion::AmbientOcclusionEffect>,
    anti_aliasing: Option<anti_aliasing::AntiAliasingEffect>,
    blooming_hdr: Option<blooming_hdr::BloomingHdrEffect>,
    final_color_shaders: Option<Arc<blooming_hdr::FinalColorShaderBytecode>>,
    color_luts: luts::LutCatalog,
    sunshafts: Option<sunshafts::SunshaftsEffect>,
    depth_of_field: Option<depth_of_field::DepthOfFieldEffect>,
    depth_of_field_creation_failed: bool,
    motion_blur: Option<motion_blur::MotionBlurEffect>,
    motion_blur_creation_failed: bool,
    motion_blur_temporal: motion_blur::MotionBlurTemporalState,
    prepared_motion_blur_frame: Option<motion_blur::PreparedMotionBlurFrame>,
    first_person_motion_blur_target: usize,
    final_color_copy: Option<BackbufferCopy>,
    final_color_scratch: Option<BackbufferCopy>,
    scene_pre_color_copy: Option<BackbufferCopy>,
    scene_pre_color_scratch: Option<BackbufferCopy>,
    scene_post_color_copy: Option<BackbufferCopy>,
    scene_post_color_scratch: Option<BackbufferCopy>,
    world_color_copy: Option<BackbufferCopy>,
    world_color_source_target: usize,
    render_target_slots: Option<RenderTargetSlots>,
    gpu_diagnostics: Option<GpuDiagnosticsProfile>,
    imgui: Option<psycho_imgui::Dx9Context>,
    imgui_hwnd: usize,
    imgui_needs_device_objects: bool,
    active_menu_tab: MenuTab,
    menu_diagnostics_visible: bool,
    selected_menu_item: MenuSelection,
    menu_sidebar_width: f32,
    present_timing: PresentFrameTiming,
    frame_pacing: FramePacing,
    asset_scanner: Option<AssetScanner>,
    current_look_service: Option<CurrentLookService>,
    current_look_autosave: AutosaveCoordinator,
    preset_ui: PresetUiState,
    shader_catalog_generation: u64,
    lut_catalog_generation: u64,
    render_epoch: u32,
    frame_index: u32,
    last_depth_available: Option<bool>,
    last_fog_available: Option<bool>,
    last_sun_available: Option<bool>,
    error_logs: u32,
    imgui_error_logs: u32,
    menu_config_error: Option<String>,
    startup_depth_provider_request: Option<DepthProviderConfig>,
    scene_apply_logs: u32,
    scene_target_logs: u32,
    world_color_capture_logs: u32,
    world_color_captured_this_frame: bool,
    ambient_occlusion_after_world_applied: bool,
    world_only_ao_info_logged: bool,
    applied_phases: AppliedShaderPhases,
    native_dof_active_this_frame: bool,
    /// Per-phase predicted drawing-stage count from phase admission. The
    /// color graph consumes it so a predicted rejection leaves the last
    /// drawing stage targeting the engine surface directly. `None` falls
    /// back to the configuration-derived planned count.
    predicted_drawing_stages: [Option<u32>; 3],
}

#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(std::mem::size_of::<ScreenShaderRuntime>() == 0x3cf0);
    assert!(std::mem::offset_of!(ScreenShaderRuntime, preset_ui) == 0x0710);
    assert!(std::mem::offset_of!(ScreenShaderRuntime, current_look_service) == 0x0700);
    assert!(std::mem::offset_of!(ScreenShaderRuntime, current_look_autosave) == 0x3b68);
};

impl Default for ScreenShaderRuntime {
    fn default() -> Self {
        let default_settings = RuntimeSettings::default();
        Self {
            settings: default_settings,
            sources: Vec::new(),
            first_person_motion_blur_admission_ready: false,
            device_ptr: 0,
            compiled: None,
            execution_plan: None,
            ambient_occlusion: None,
            anti_aliasing: None,
            blooming_hdr: None,
            final_color_shaders: None,
            color_luts: luts::LutCatalog::default(),
            sunshafts: None,
            depth_of_field: None,
            depth_of_field_creation_failed: false,
            motion_blur: None,
            motion_blur_creation_failed: false,
            motion_blur_temporal: motion_blur::MotionBlurTemporalState::default(),
            prepared_motion_blur_frame: None,
            first_person_motion_blur_target: 0,
            final_color_copy: None,
            final_color_scratch: None,
            scene_pre_color_copy: None,
            scene_pre_color_scratch: None,
            scene_post_color_copy: None,
            scene_post_color_scratch: None,
            world_color_copy: None,
            world_color_source_target: 0,
            render_target_slots: None,
            gpu_diagnostics: None,
            imgui: None,
            imgui_hwnd: 0,
            imgui_needs_device_objects: false,
            active_menu_tab: MenuTab::default(),
            menu_diagnostics_visible: false,
            selected_menu_item: MenuSelection::default(),
            menu_sidebar_width: 270.0,
            present_timing: PresentFrameTiming::default(),
            frame_pacing: FramePacing::default(),
            asset_scanner: None,
            current_look_service: None,
            current_look_autosave: AutosaveCoordinator::default(),
            preset_ui: PresetUiState::default(),
            shader_catalog_generation: 0,
            lut_catalog_generation: 0,
            render_epoch: 0,
            frame_index: 0,
            last_depth_available: None,
            last_fog_available: None,
            last_sun_available: None,
            error_logs: 0,
            imgui_error_logs: 0,
            menu_config_error: None,
            startup_depth_provider_request: None,
            scene_apply_logs: 0,
            scene_target_logs: 0,
            world_color_capture_logs: 0,
            world_color_captured_this_frame: false,
            ambient_occlusion_after_world_applied: false,
            world_only_ao_info_logged: false,
            applied_phases: AppliedShaderPhases::default(),
            native_dof_active_this_frame: false,
            predicted_drawing_stages: [None; 3],
        }
    }
}

impl ScreenShaderRuntime {
    fn begin_render_epoch(&mut self, render_epoch: u32) {
        if self.render_epoch == render_epoch {
            return;
        }
        self.render_epoch = render_epoch;
        self.applied_phases = AppliedShaderPhases::default();
        self.world_color_captured_this_frame = false;
        self.world_color_source_target = 0;
        self.ambient_occlusion_after_world_applied = false;
        self.native_dof_active_this_frame = false;
        self.first_person_motion_blur_target = 0;
        self.predicted_drawing_stages = [None; 3];
        // A token from an older epoch can never name a valid retry. Clear it
        // during lazy reconciliation as well as at Present completion so a
        // skipped callback cannot leak work into a later frame.
        clear_first_person_motion_blur_retry();
        self.frame_index = self.frame_index.wrapping_add(1);
    }

    /// Apply only configuration paths already admitted during plugin loading.
    ///
    /// This method is still pre-Deferred. It must not call a new engine-facing
    /// feature's settings publisher, force its lazy owner, start its worker, or
    /// change its route-admission bit. The deferred startup installer owns all
    /// of those transitions.
    fn configure(&mut self, settings: RuntimeSettings) {
        // Config parsing may describe the new route, but only DeferredInit can
        // admit it after selecting the provider and before installing hooks.
        self.first_person_motion_blur_admission_ready = false;
        let master_enabled = settings.menu_config.screen_space_shaders;
        pbr::configure_runtime_options(
            pbr::NativePbrSettings::from(settings.menu_config.native_pbr)
                .with_master_enabled(master_enabled),
        );
        sky::configure_runtime_options(
            sky::NativeSkySettings::from(settings.menu_config.native_sky)
                .with_master_enabled(master_enabled),
        );
        match self.asset_scanner.as_ref() {
            Some(scanner) => scanner.reconfigure(settings.shader_scan_interval_ms, master_enabled),
            None => match AssetScanner::start(settings.shader_scan_interval_ms, master_enabled) {
                Ok(scanner) => self.asset_scanner = Some(scanner),
                Err(err) => log::warn!("[SHADERS] Live asset scanner unavailable: {err:#}"),
            },
        }
        self.preset_ui.start_service();
        if self.current_look_service.is_none() {
            match CurrentLookService::start() {
                Ok(service) => self.current_look_service = Some(service),
                Err(err) => {
                    self.menu_config_error =
                        Some(format!("Current Look autosave unavailable: {err:#}"));
                }
            }
        }
        let external_sources = self
            .sources
            .iter()
            .filter(|source| source.is_external_file())
            .cloned()
            .collect();
        let (lut_names, lut_ids) = self.color_luts.choices();
        self.sources = shaders::merge_embedded_sources_with_luts_and_adaptive(
            &settings.menu_config.embedded_effects,
            &settings.menu_config.adaptive_tone,
            &lut_names,
            &lut_ids,
            external_sources,
        );
        self.settings = settings;
        self.startup_depth_provider_request = None;
        self.invalidate_compiled_shaders();
        self.current_look_autosave = AutosaveCoordinator::default();
        self.publish_fnv_scene_requirements();
    }

    fn ensure_imgui(&mut self, device: &Device9Ref<'_>, hwnd_hint: *mut c_void) {
        let Some(hwnd) = valid_hwnd(hwnd_hint).or_else(|| valid_hwnd(get_active_window())) else {
            return;
        };

        if self.imgui.is_some() && self.imgui_hwnd == hwnd as usize {
            return;
        }

        self.imgui = None;
        self.imgui_hwnd = hwnd as usize;
        self.active_menu_tab = MenuTab::default();
        self.menu_diagnostics_visible = false;
        IMGUI_READY.store(false, Ordering::Release);

        if let Err(err) = window_input::install_window_proc(hwnd) {
            self.log_imgui_error(format_args!("[IMGUI] WndProc hook failed: {err:#}"));
            return;
        }

        match unsafe { psycho_imgui::Dx9Context::new(hwnd, device.as_raw()) } {
            Ok(imgui) => {
                self.imgui = Some(imgui);
                self.imgui_needs_device_objects = false;
                IMGUI_READY.store(true, Ordering::Release);
                set_menu_diagnostics_active(false);
                log::info!("[IMGUI] In-game shader menu initialized");
            }
            Err(err) => {
                self.log_imgui_error(format_args!("[IMGUI] Init failed: {err}"));
            }
        }
    }

    fn ensure_shaders(&mut self, device: &Device9Ref<'_>) {
        if self.compiled.is_some() {
            return;
        }

        let mut passes = Vec::with_capacity(self.sources.len());
        for (source_index, source) in self.sources.iter().enumerate() {
            if source.is_embedded_effect() {
                passes.push(CompiledPass {
                    source_index,
                    shader: None,
                });
                continue;
            }

            let Some(bytecode) = source.bytecode() else {
                continue;
            };

            match device.create_pixel_shader(bytecode) {
                Ok(shader) => {
                    log::debug!("[SHADERS] Loaded screen pass '{}'", source.name);
                    passes.push(CompiledPass {
                        source_index,
                        shader: Some(shader),
                    });
                }
                Err(err) => {
                    log::warn!(
                        "[SHADERS] Failed to create pixel shader '{}': {err}",
                        source.name
                    );
                }
            }
        }

        if passes.is_empty() && self.has_enabled_shader() {
            log::warn!("[SHADERS] No valid screen-space pixel shaders were created");
        }

        self.install_compiled_shaders(passes);
    }

    /// Install device shaders and the immutable phase schedules that consume them.
    ///
    /// Phase schedules are rebuilt only after compilation, asset discovery, or
    /// a configuration edit. Render callbacks can therefore walk the exact
    /// pass set for their native boundary without rescanning every source.
    fn install_compiled_shaders(&mut self, passes: Vec<CompiledPass>) {
        self.execution_plan = Some(CompiledExecutionPlan::build(&self.sources, &passes));
        self.compiled = Some(passes);
    }

    fn rebuild_execution_plan(&mut self) {
        self.execution_plan = self
            .compiled
            .as_ref()
            .map(|passes| CompiledExecutionPlan::build(&self.sources, passes));
        // Configuration/catalog edits are the retirement boundary for an
        // idle screen graph. Keeping the master enabled must not pin its
        // full-resolution targets, histories or captured native bindings.
        // Native PBR/sky and world-owned effects have separate owners. Keep
        // compiled shaders so re-enabling only recreates disposable targets.
        if ![
            ShaderPhase::ScenePreImageSpace,
            ShaderPhase::ScenePostImageSpace,
            ShaderPhase::FinalImageSpace,
        ]
        .into_iter()
        .any(|phase| self.has_enabled_shader_for_phase(phase))
        {
            self.release_default_pool_resources();
        }
    }

    fn invalidate_compiled_shaders(&mut self) {
        self.compiled = None;
        self.execution_plan = None;
    }

    fn build_frame_inputs(
        &mut self,
        desc: &D3DSURFACE_DESC,
        phase: ShaderPhase,
    ) -> backend::FrameInputs {
        if !self.phase_needs_frame_inputs(phase) {
            return backend::FrameInputs::default();
        }

        let depth = self.current_depth_frame();
        let camera = if depth.world_projection.camera.available {
            depth.world_projection.camera
        } else {
            backend::camera_frame(self.settings.depth_provider, desc)
        };
        let atmosphere_visibility = crate::fnv_world_pipeline::atmosphere_visibility();
        let frame_inputs = backend::FrameInputs {
            camera,
            depth,
            environment: backend::environment_frame(self.settings.depth_provider),
            sun: backend::sun_frame(self.settings.depth_provider),
            sky: backend::native_sky_frame(),
            atmosphere_visibility: atmosphere_visibility.unwrap_or(0.0),
            atmosphere_available: atmosphere_visibility.is_some(),
            first_person_rendered: backend::fnv_first_person_rendered(),
            third_person_view: (phase == ShaderPhase::ScenePostImageSpace)
                .then(backend::fnv_third_person_view)
                .flatten(),
            material_state: backend::material_state_frame(),
        };
        self.log_frame_input_state(&frame_inputs);
        frame_inputs
    }

    fn bind_common_state(
        &self,
        device: &Device9Ref<'_>,
        backbuffer: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &backend::FrameInputs,
        scene_color: &Texture9,
    ) -> Direct3DResult<()> {
        let viewport = D3DVIEWPORT9 {
            X: 0,
            Y: 0,
            Width: desc.Width,
            Height: desc.Height,
            MinZ: 0.0,
            MaxZ: 1.0,
        };

        device.set_render_target(0, backbuffer)?;
        device.set_viewport(&viewport)?;
        device.clear_vertex_shader()?;
        device.set_fvf(ScreenVertex::FVF)?;
        device.set_render_state(D3DRS_CULLMODE, D3DCULL_NONE.0 as u32)?;
        device.set_render_state(D3DRS_ALPHABLENDENABLE, 0)?;
        device.set_render_state(D3DRS_ALPHATESTENABLE, 0)?;
        device.set_render_state(D3DRS_ZENABLE, 0)?;
        device.set_render_state(D3DRS_ZWRITEENABLE, 0)?;
        device.set_render_state(D3DRS_COLORWRITEENABLE, COLOR_WRITE_ALL)?;
        for sampler in [0, 1, 2, 3] {
            device.set_sampler_state(sampler, D3DSAMP_ADDRESSU, D3DTADDRESS_CLAMP.0 as u32)?;
            device.set_sampler_state(sampler, D3DSAMP_ADDRESSV, D3DTADDRESS_CLAMP.0 as u32)?;
            device.set_sampler_state(sampler, D3DSAMP_MINFILTER, D3DTEXF_LINEAR.0 as u32)?;
            device.set_sampler_state(sampler, D3DSAMP_MAGFILTER, D3DTEXF_LINEAR.0 as u32)?;
            device.set_sampler_state(sampler, D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32)?;
        }
        device.set_sampler_state(1, D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32)?;
        device.set_sampler_state(1, D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32)?;
        device.set_sampler_state(2, D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32)?;
        device.set_sampler_state(2, D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32)?;
        device.set_sampler_state(3, D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32)?;
        device.set_sampler_state(3, D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32)?;
        if let Some(depth_texture) = frame_inputs.depth.texture {
            unsafe {
                device.set_raw_base_texture(1, depth_texture.as_ptr())?;
            }
        } else {
            crate::render_state::clear_sampler(device, 1)?;
        }
        if let Some(depth_texture) = frame_inputs.depth.first_person_texture {
            unsafe {
                device.set_raw_base_texture(2, depth_texture.as_ptr())?;
            }
        } else {
            crate::render_state::clear_sampler(device, 2)?;
        }
        device.set_texture(3, self.sampler3_scene_color(scene_color))?;
        device.set_texture_stage_state(0, D3DTSS_COLOROP, D3DTOP_SELECTARG1.0 as u32)?;
        device.set_texture_stage_state(0, D3DTSS_COLORARG1, D3DTA_TEXTURE)?;
        device.set_texture_stage_state(0, D3DTSS_ALPHAOP, D3DTOP_SELECTARG1.0 as u32)?;
        device.set_texture_stage_state(0, D3DTSS_ALPHAARG1, D3DTA_TEXTURE)?;
        bind_depth_contract_constants(device, frame_inputs)?;

        Ok(())
    }

    fn has_enabled_shader(&self) -> bool {
        if !self.settings.menu_config.screen_space_shaders {
            return false;
        }

        self.sources.iter().any(|source| {
            source.enabled && (source.is_embedded_effect() || source.bytecode.is_some())
        })
    }

    fn has_enabled_shader_for_phase(&self, phase: ShaderPhase) -> bool {
        if !self.settings.menu_config.screen_space_shaders {
            return false;
        }

        self.sources.iter().any(|source| {
            source.enabled
                && source.phase() == phase
                && !source
                    .embedded_effect_kind()
                    .is_some_and(EmbeddedEffectKind::owns_world_boundary)
                && (source.is_embedded_effect() || source.bytecode.is_some())
        })
    }

    /// Count logical full-resolution writers in one phase.
    ///
    /// AO and Final Output each expose multiple menu sources but execute as one
    /// combined pipeline. External shader `pass_count` entries remain distinct
    /// writers. This plan is configuration-derived and intentionally counts a
    /// dynamically rejected effect: if such a later stage produces no output,
    /// the color graph performs one final safety commit.
    #[cfg(test)]
    fn phase_logical_stage_count(
        &self,
        phase: ShaderPhase,
        ambient_occlusion_allowed: bool,
        motion_blur_allowed: bool,
    ) -> u32 {
        self.execution_plan.as_ref().map_or(0, |plan| {
            plan.phase(phase)
                .logical_stages(ambient_occlusion_allowed, motion_blur_allowed)
        })
    }

    fn fnv_scene_input_requirements(&self) -> SceneInputRequirements {
        if !self.settings.depth_provider.supplies_world_depth()
            || !self.settings.menu_config.screen_space_shaders
        {
            return SceneInputRequirements::default();
        }

        let mut requirements = self
            .sources
            .iter()
            .filter(|source| {
                source.enabled
                    && !source
                        .embedded_effect_kind()
                        .is_some_and(EmbeddedEffectKind::owns_world_boundary)
                    && (source.is_embedded_effect() || source.bytecode.is_some())
            })
            .fold(SceneInputRequirements::default(), |requirements, source| {
                let source_requirements = SceneInputRequirements::for_source(source);
                requirements.union(source_requirements)
            });
        requirements.first_person_depth |= self.first_person_aa_requested();
        if !self.settings.depth_provider.supplies_first_person_depth() {
            // External Depth Resolve 1.31 is world-only. A hidden OMV
            // first-person capture would violate exclusive producer
            // selection, so consumers receive an explicitly absent input.
            requirements.first_person_depth = false;
        }
        requirements
    }

    fn publish_fnv_scene_requirements(&self) {
        let requirements = self.fnv_scene_input_requirements();
        let mut bits = 0;
        if requirements.world_depth {
            bits |= FNV_REQUIRE_WORLD_DEPTH;
        }
        if requirements.first_person_depth {
            bits |= FNV_REQUIRE_FIRST_PERSON_DEPTH;
        }
        if requirements.world_color {
            bits |= FNV_REQUIRE_WORLD_COLOR;
        }
        FNV_SCENE_REQUIREMENTS.store(bits, Ordering::Release);
        FNV_FIRST_PERSON_MOTION_BLUR_ADMITTED
            .store(self.first_person_motion_blur_admitted(), Ordering::Release);
        // Configuration/provider publication is a route transition. A token
        // captured under the previous contract must never survive it, even if
        // the new settings independently admit motion blur as well.
        clear_first_person_motion_blur_retry();
    }

    fn phase_needs_frame_inputs(&self, phase: ShaderPhase) -> bool {
        if let Some(plan) = self.execution_plan.as_ref() {
            return plan.phase(phase).needs_frame_inputs;
        }
        self.sources.iter().any(|source| {
            source.enabled
                && source.phase() == phase
                && match source.embedded_effect_kind() {
                    None => source.bytecode.is_some(),
                    Some(kind) if kind.owns_world_boundary() => false,
                    Some(
                        EmbeddedEffectKind::FastFxaa
                        | EmbeddedEffectKind::Nfaa
                        | EmbeddedEffectKind::Axaa
                        | EmbeddedEffectKind::Dlaa
                        | EmbeddedEffectKind::Smaa,
                    ) => false,
                    Some(_) => true,
                }
        })
    }

    fn has_drawable_shader(&self) -> bool {
        if !self.settings.menu_config.screen_space_shaders {
            return false;
        }

        self.execution_plan.as_ref().is_some_and(|plan| {
            plan.scene_pre.has_drawable_passes()
                || plan.scene_post.has_drawable_passes()
                || plan.final_image.has_drawable_passes()
        })
    }

    fn has_drawable_shader_for_phase(&self, phase: ShaderPhase) -> bool {
        if !self.settings.menu_config.screen_space_shaders {
            return false;
        }

        self.execution_plan
            .as_ref()
            .is_some_and(|plan| plan.phase(phase).has_drawable_passes())
    }

    fn release_if_device(&mut self, device_ptr: *mut c_void) {
        if self.device_ptr == 0 || self.device_ptr == device_ptr as usize {
            self.release_device_resources();
        }
    }

    fn finish_present_frame(&mut self, render_epoch: u32, present_started_at: Option<Instant>) {
        let depth_of_field_active = self.settings.menu_config.screen_space_shaders
            && self
                .settings
                .menu_config
                .embedded_effects
                .depth_of_field
                .enabled;
        let adaptive_tone_active = adaptive_tone_timing_needed(&self.settings.menu_config);
        let timing_active = depth_of_field_active || adaptive_tone_active;
        if !timing_active {
            self.present_timing.pause();
            return;
        }

        let Some(now) = present_started_at else {
            self.present_timing.invalidate_origin();
            return;
        };

        self.present_timing
            .record_frame_at(now, render_epoch, timing_active);
    }

    fn release_for_new_device(&mut self) {
        set_menu_diagnostics_active(false);
        self.release_device_resources();
        self.imgui = None;
        self.imgui_hwnd = 0;
        self.render_target_slots = None;
        self.gpu_diagnostics = None;
        IMGUI_READY.store(false, Ordering::Release);
        self.device_ptr = 0;
    }

    fn release_device_resources(&mut self) {
        set_menu_diagnostics_active(false);
        self.release_visual_resources();
        crate::render_state::release_fullscreen_stream();
        if let Some(imgui) = self.imgui.as_mut() {
            imgui.invalidate_device_objects();
            self.imgui_needs_device_objects = true;
        }
    }

    /// Release every visual resource without destroying the in-game menu.
    ///
    /// This is the master-off teardown path. It intentionally does not call
    /// `EvictManagedResources`: that D3D9 API is device-global and could evict
    /// resources owned by Fallout New Vegas or another plugin.
    fn release_visual_resources(&mut self) {
        self.invalidate_compiled_shaders();
        self.release_default_pool_resources();
    }

    fn release_default_pool_resources(&mut self) {
        clear_first_person_motion_blur_retry();
        self.final_color_copy = None;
        self.final_color_scratch = None;
        self.scene_pre_color_copy = None;
        self.scene_pre_color_scratch = None;
        self.scene_post_color_copy = None;
        self.scene_post_color_scratch = None;
        self.world_color_copy = None;
        self.world_color_source_target = 0;
        self.ambient_occlusion = None;
        self.anti_aliasing = None;
        self.blooming_hdr = None;
        self.sunshafts = None;
        self.depth_of_field = None;
        self.depth_of_field_creation_failed = false;
        self.motion_blur = None;
        self.motion_blur_creation_failed = false;
        self.motion_blur_temporal.reset();
        self.prepared_motion_blur_frame = None;
        self.first_person_motion_blur_target = 0;
        self.world_color_captured_this_frame = false;
    }

    fn log_frame_error(&mut self, err: &WindowsError) {
        if self.error_logs < 8 {
            log::warn!("[SHADERS] Screen-space pass skipped: {err}");
            self.error_logs += 1;
        }
    }

    fn log_imgui_error(&mut self, message: std::fmt::Arguments<'_>) {
        if self.imgui_error_logs < 8 {
            log::warn!("{message}");
            self.imgui_error_logs += 1;
        }
    }

    fn log_world_color_error(&mut self, err: &WindowsError) {
        if self.error_logs < 8 {
            log::warn!("[FNV] World color capture skipped: {err}");
            self.error_logs += 1;
        }
    }
}

#[cfg(test)]
#[path = "tests/runtime_performance_tests.rs"]
mod performance_tests;

#[cfg(test)]
#[path = "tests/runtime_profile_tests.rs"]
mod profile_tests;

fn valid_hwnd(hwnd: *mut c_void) -> Option<*mut c_void> {
    if is_window(hwnd) { Some(hwnd) } else { None }
}

fn sanitize_menu_toggle_key(key: u32) -> u32 {
    if valid_virtual_key(key as usize).is_some() {
        key
    } else {
        DEFAULT_MENU_TOGGLE_KEY
    }
}

fn valid_virtual_key(value: usize) -> Option<u32> {
    (1..=255).contains(&value).then_some(value as u32)
}

fn virtual_key_label(key: u32) -> String {
    match key {
        0x08 => "Backspace".to_owned(),
        0x09 => "Tab".to_owned(),
        0x0D => "Enter".to_owned(),
        0x10 => "Shift".to_owned(),
        0x11 => "Ctrl".to_owned(),
        0x12 => "Alt".to_owned(),
        0x13 => "Pause".to_owned(),
        0x14 => "Caps Lock".to_owned(),
        0x1B => "Esc".to_owned(),
        0x20 => "Space".to_owned(),
        0x21 => "Page Up".to_owned(),
        0x22 => "Page Down".to_owned(),
        0x23 => "End".to_owned(),
        0x24 => "Home".to_owned(),
        0x25 => "Left".to_owned(),
        0x26 => "Up".to_owned(),
        0x27 => "Right".to_owned(),
        0x28 => "Down".to_owned(),
        0x2C => "Print Screen".to_owned(),
        0x2D => "Insert".to_owned(),
        0x2E => "Delete".to_owned(),
        0x30..=0x39 | 0x41..=0x5A => (key as u8 as char).to_string(),
        0x5B => "Left Win".to_owned(),
        0x5C => "Right Win".to_owned(),
        0x5D => "App Menu".to_owned(),
        0x60..=0x69 => format!("Numpad {}", key - 0x60),
        0x6A => "Numpad *".to_owned(),
        0x6B => "Numpad +".to_owned(),
        0x6C => "Separator".to_owned(),
        0x6D => "Numpad -".to_owned(),
        0x6E => "Numpad .".to_owned(),
        0x6F => "Numpad /".to_owned(),
        0x70..=0x87 => format!("F{}", key - 0x6F),
        0x90 => "Num Lock".to_owned(),
        0x91 => "Scroll Lock".to_owned(),
        0xA0 => "Left Shift".to_owned(),
        0xA1 => "Right Shift".to_owned(),
        0xA2 => "Left Ctrl".to_owned(),
        0xA3 => "Right Ctrl".to_owned(),
        0xA4 => "Left Alt".to_owned(),
        0xA5 => "Right Alt".to_owned(),
        0xBA => ";".to_owned(),
        0xBB => "=".to_owned(),
        0xBC => ",".to_owned(),
        0xBD => "-".to_owned(),
        0xBE => ".".to_owned(),
        0xBF => "/".to_owned(),
        0xC0 => "`".to_owned(),
        0xDB => "[".to_owned(),
        0xDC => "\\".to_owned(),
        0xDD => "]".to_owned(),
        0xDE => "'".to_owned(),
        _ => format!("VK 0x{key:02X}"),
    }
}

fn is_input_message(msg: u32) -> bool {
    matches!(
        msg,
        WM_KEYDOWN
            | WM_SYSKEYDOWN
            | WM_KEYUP
            | WM_SYSKEYUP
            | WM_CHAR
            | WM_MOUSEMOVE
            | WM_LBUTTONDOWN
            | WM_LBUTTONUP
            | WM_RBUTTONDOWN
            | WM_RBUTTONUP
            | WM_MBUTTONDOWN
            | WM_MBUTTONUP
            | WM_MOUSEWHEEL
            | WM_MOUSEHWHEEL
    )
}

fn text_buffer(buffer: &[u8]) -> &str {
    let length = buffer
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(buffer.len());
    std::str::from_utf8(&buffer[..length]).unwrap_or_default()
}

fn write_text_buffer(buffer: &mut [u8], text: &str) {
    buffer.fill(0);
    let mut length = text.len().min(buffer.len().saturating_sub(1));
    while !text.is_char_boundary(length) {
        length -= 1;
    }
    buffer[..length].copy_from_slice(&text.as_bytes()[..length]);
}

fn cstring(text: impl AsRef<str>) -> CString {
    let mut bytes = text.as_ref().as_bytes().to_vec();
    for byte in &mut bytes {
        if *byte == 0 {
            *byte = b' ';
        }
    }
    bytes.push(0);

    unsafe { CString::from_vec_with_nul_unchecked(bytes) }
}

fn runtime_error(message: &'static str) -> WindowsError {
    log::warn!("{message}");
    direct3d_failure()
}

fn bind_depth_contract_constants(
    device: &Device9Ref<'_>,
    frame_inputs: &backend::FrameInputs,
) -> Direct3DResult<()> {
    let world = frame_inputs.depth.world_projection;
    let first_person = frame_inputs.depth.first_person_projection;
    let world_camera = if world.camera.available {
        world.camera
    } else {
        frame_inputs.camera
    };
    device.set_pixel_shader_constant_f(
        11,
        &[
            [
                world.reversed_depth_f32(),
                first_person.reversed_depth_f32(),
                world_camera.available_f32(),
                first_person.camera.available_f32(),
            ],
            [
                world_camera.frustum_left,
                world_camera.frustum_right,
                world_camera.frustum_bottom,
                world_camera.frustum_top,
            ],
            [
                first_person.camera.near_z,
                first_person.camera.far_z,
                first_person.camera.aspect_ratio,
                0.0,
            ],
            [
                first_person.camera.frustum_left,
                first_person.camera.frustum_right,
                first_person.camera.frustum_bottom,
                first_person.camera.frustum_top,
            ],
        ],
    )
}

fn fullscreen_quad(desc: &D3DSURFACE_DESC) -> [ScreenVertex; 4] {
    let width = desc.Width as f32;
    let height = desc.Height as f32;

    [
        ScreenVertex::new(-0.5, -0.5, 0.0, 0.0),
        ScreenVertex::new(width - 0.5, -0.5, 1.0, 0.0),
        ScreenVertex::new(-0.5, height - 0.5, 0.0, 1.0),
        ScreenVertex::new(width - 0.5, height - 0.5, 1.0, 1.0),
    ]
}
