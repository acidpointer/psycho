use super::{
    MENU_KEY_CAPTURE_ACTIVE, MENU_OPEN, NATIVE_DOF_QUERY_NEEDED, PENDING_MENU_TOGGLE_KEY,
    PRESENT_FRAME_TIMING_NEEDED, RUNTIME, RuntimeSettings,
    abandon_deferred_first_person_motion_blur_admission, apply_initial_depth_activation, configure,
    menu_diagnostics_active, prepare_for_game_load, set_menu_diagnostics_active,
};
use std::sync::atomic::Ordering;

#[test]
fn game_load_releases_all_workbench_input_ownership() {
    MENU_OPEN.store(true, Ordering::Release);
    MENU_KEY_CAPTURE_ACTIVE.store(true, Ordering::Release);
    PENDING_MENU_TOGGLE_KEY.store(0x41, Ordering::Release);
    set_menu_diagnostics_active(true);
    crate::input::set_menu_input_blocked_for_test(true);

    prepare_for_game_load();

    assert!(!MENU_OPEN.load(Ordering::Acquire));
    assert!(!MENU_KEY_CAPTURE_ACTIVE.load(Ordering::Acquire));
    assert_eq!(PENDING_MENU_TOGGLE_KEY.load(Ordering::Acquire), 0);
    assert!(!menu_diagnostics_active());
    assert!(!crate::input::menu_input_blocked_for_test());
}

/// The accepted plugin-load boundary executes for real: configuration
/// performs only its plugin-load bookkeeping, the staged adaptive Present
/// clock and first-person admission gate stay closed, the DeferredInit
/// activation opens both, and failure abandonment clears only the new
/// gate. Every embedded family is disabled in the staged settings so this
/// execution does not spawn compile workers; their worker-start behavior
/// is covered by the dedicated effect suites.
#[test]
fn nvse_configuration_preserves_preparation_and_stages_only_new_admission() {
    let master_before = crate::lifecycle::effects_enabled();
    let timing_before = PRESENT_FRAME_TIMING_NEEDED.load(Ordering::Acquire);
    let dof_before = NATIVE_DOF_QUERY_NEEDED.load(Ordering::Acquire);
    let settings = staged_only_new_admission_settings();

    configure(settings.clone());

    // The plugin-load configuration must keep the staged admission gate
    // closed while preparation bookkeeping runs.
    assert!(!RUNTIME.lock().first_person_motion_blur_admission_ready);
    assert!(!PRESENT_FRAME_TIMING_NEEDED.load(Ordering::Acquire));

    // DeferredInit activation opens both the staged admission gate and
    // the adaptive Present clock.
    apply_initial_depth_activation(crate::backend::InitialDepthActivation {
        requested: crate::backend::DepthProvider::FalloutNewVegas,
        active: crate::backend::DepthProvider::FalloutNewVegas,
        fallback: None,
    });
    assert!(RUNTIME.lock().first_person_motion_blur_admission_ready);
    assert!(PRESENT_FRAME_TIMING_NEEDED.load(Ordering::Acquire));

    // A failed installer pass must clear only the new gate; the Present
    // clock re-evaluates from the staged configuration, which keeps it
    // open only for the configured DOF/adaptive consumers.
    abandon_deferred_first_person_motion_blur_admission();
    assert!(!RUNTIME.lock().first_person_motion_blur_admission_ready);
    // With first-person DOF disabled in the staged settings, the
    // re-evaluation closes the clock again; with DOF enabled it stays.
    assert_eq!(
        PRESENT_FRAME_TIMING_NEEDED.load(Ordering::Acquire),
        settings.menu_config.embedded_effects.depth_of_field.enabled
    );

    crate::lifecycle::publish_effects_enabled(master_before);
    PRESENT_FRAME_TIMING_NEEDED.store(timing_before, Ordering::Release);
    NATIVE_DOF_QUERY_NEEDED.store(dof_before, Ordering::Release);
}

/// Plugin-load settings with every embedded family disabled while
/// adaptive tone timing is still warranted: this isolates the staged
/// Present-clock admission from worker-start behavior.
fn staged_only_new_admission_settings() -> RuntimeSettings {
    let mut settings = RuntimeSettings::default();
    settings.menu_config.screen_space_shaders = true;
    let effects = &mut settings.menu_config.embedded_effects;
    effects.fast_ao.enabled = false;
    effects.contact_ao.enabled = false;
    effects.volumetric_fog.enabled = false;
    effects.volumetric_lighting.enabled = false;
    effects.volumetric_lighting.local_lights_enabled = false;
    effects.temporal_aa.enabled = false;
    effects.sunshafts.enabled = false;
    effects.blooming_hdr.enabled = false;
    effects.color_grade.enabled = true;
    effects.fast_fxaa.enabled = false;
    effects.nfaa.enabled = false;
    effects.axaa.enabled = false;
    effects.dlaa.enabled = false;
    effects.smaa.enabled = false;
    effects.depth_of_field.enabled = false;
    effects.motion_blur.enabled = false;
    settings.menu_config.adaptive_tone.auto_exposure_enabled = true;
    settings.menu_config.adaptive_tone.exposure_range_ev = 1.0;
    settings
}
