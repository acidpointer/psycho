use super::{
    DofCreationStatus, PhaseColorLocation, ScreenShaderRuntime, next_phase_color_location,
    present_services_required_for,
};
use crate::{backend, shaders};
use libpsycho::os::windows::{
    directx9::{D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_A8R8G8B8, Device9, create_direct3d9},
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};

#[test]
fn phase_color_graph_alternates_intermediates_and_finishes_on_engine() {
    assert_eq!(
        next_phase_color_location(PhaseColorLocation::Primary, true),
        PhaseColorLocation::Scratch,
    );
    assert_eq!(
        next_phase_color_location(PhaseColorLocation::Scratch, true),
        PhaseColorLocation::Primary,
    );
    assert_eq!(
        next_phase_color_location(PhaseColorLocation::Primary, false),
        PhaseColorLocation::Engine,
    );
    assert_eq!(
        next_phase_color_location(PhaseColorLocation::Scratch, false),
        PhaseColorLocation::Engine,
    );
}

fn simulate_phase_color_chain(initial: i32, planned_draws: &[bool]) -> (i32, bool) {
    // Production predicts the per-frame drawing-stage count from the same
    // per-effect admission the draw re-evaluates. Only stages expected to
    // draw consume a color location and decrement the remaining count, so
    // a predicted rejection leaves the last drawing stage targeting the
    // engine surface directly instead of forcing a fallback copy.
    let mut remaining = planned_draws.iter().filter(|draw| **draw).count() as i32;
    let mut primary = initial;
    let mut scratch = 0;
    let mut engine = initial;
    let mut current = PhaseColorLocation::Primary;
    let mut any_draw = false;
    for (stage, should_draw) in planned_draws.iter().copied().enumerate() {
        let input = match current {
            PhaseColorLocation::Primary => primary,
            PhaseColorLocation::Scratch => scratch,
            PhaseColorLocation::Engine => engine,
        };
        let output = next_phase_color_location(current, remaining > 1);
        if should_draw {
            // Distinct affine transforms make reordering, duplication, or
            // sampling a stale target observable in the final integer.
            let value = input * (stage as i32 + 2) + stage as i32 + 1;
            match output {
                PhaseColorLocation::Primary => primary = value,
                PhaseColorLocation::Scratch => scratch = value,
                PhaseColorLocation::Engine => engine = value,
            }
            current = output;
            any_draw = true;
            remaining -= 1;
        }
    }
    let fallback_commit = any_draw && current != PhaseColorLocation::Engine;
    if fallback_commit {
        engine = match current {
            PhaseColorLocation::Primary => primary,
            PhaseColorLocation::Scratch => scratch,
            PhaseColorLocation::Engine => engine,
        };
    }
    (engine, fallback_commit)
}

fn sequential_color_chain(initial: i32, draws: &[bool]) -> i32 {
    draws
        .iter()
        .copied()
        .enumerate()
        .fold(initial, |value, (stage, draws)| {
            if draws {
                value * (stage as i32 + 2) + stage as i32 + 1
            } else {
                value
            }
        })
}

#[test]
fn phase_color_graph_preserves_order_across_dynamic_rejection() {
    for draws in [
        [true, true, true],
        [true, false, true],
        [false, true, true],
        [false, false, false],
    ] {
        let (actual, fallback_commit) = simulate_phase_color_chain(7, &draws);
        assert_eq!(actual, sequential_color_chain(7, &draws));
        // Only an unexpectedly failed stage may leave a drawn result
        // offscreen. Predicted rejections are excluded from the count, so
        // a rejected tail can never force the bounded fallback copy.
        assert!(!fallback_commit);
    }

    let tail_rejected = [true, false];
    let (actual, fallback_commit) = simulate_phase_color_chain(7, &tail_rejected);
    assert_eq!(actual, sequential_color_chain(7, &tail_rejected));
    assert!(!fallback_commit);
}

#[test]
fn disabled_master_keeps_only_the_live_menu_boundary() {
    assert!(!present_services_required_for(false, false, true));
    assert!(present_services_required_for(false, true, true));
    assert!(present_services_required_for(false, false, false));
    assert!(present_services_required_for(true, false, true));
}

#[test]
fn rejected_depth_effects_exit_before_device_creation() {
    let owner = pipeline_test_device();
    let device = owner.as_ref();
    let mut runtime = ScreenShaderRuntime::default();
    runtime.device_ptr = device.as_raw() as usize;

    let output = device
        .create_render_target_texture(8, 8, D3DFMT_A8R8G8B8)
        .unwrap();
    let output_surface = output.surface_level(0).unwrap();
    let desc = output_surface.desc().unwrap();
    let scene_color = device
        .create_render_target_texture(8, 8, D3DFMT_A8R8G8B8)
        .unwrap();
    // Default frame inputs carry no depth texture and no sun, so every
    // depth-consuming pipeline must reject before any device work.
    let frame_inputs = backend::FrameInputs::default();

    let applied = runtime
        .draw_ambient_occlusion_pipeline(
            &device,
            &output_surface,
            &desc,
            &frame_inputs,
            &scene_color,
            None,
            None,
        )
        .unwrap();
    assert!(!applied);
    assert!(runtime.ambient_occlusion.is_none());

    let sun_source = shaders::merge_embedded_sources(
        &crate::config::EmbeddedEffectsConfig::default(),
        Vec::new(),
    )
    .into_iter()
    .find(|source| {
        source.embedded_effect_kind() == Some(crate::shaders::EmbeddedEffectKind::Sunshafts)
    })
    .expect("embedded sunshafts source for the rejection preflight");
    let applied = runtime
        .draw_sunshafts_pipeline(
            &device,
            &output_surface,
            &desc,
            &frame_inputs,
            &scene_color,
            &sun_source,
        )
        .unwrap();
    assert!(!applied);
    assert!(runtime.sunshafts.is_none());

    let applied = runtime
        .draw_depth_of_field_pipeline(
            &device,
            &output_surface,
            &desc,
            &frame_inputs,
            &scene_color,
            crate::effects::depth_of_field::DofImage {
                origin: [0; 2],
                extent: [desc.Width, desc.Height],
                attachment_extent: [desc.Width, desc.Height],
            },
        )
        .unwrap();
    assert!(!applied);
    assert!(runtime.depth_of_field.is_none());
    assert_eq!(runtime.dof_creation, DofCreationStatus::Pending);

    let applied = runtime
        .draw_motion_blur_pipeline(&device, &output_surface, &desc, &frame_inputs, &scene_color)
        .unwrap();
    assert!(!applied);
    assert!(runtime.motion_blur.is_none());
    assert!(runtime.prepared_motion_blur_frame.is_none());
}

fn pipeline_test_device() -> Device9 {
    let window = [
        get_active_window(),
        get_foreground_window(),
        get_desktop_window().unwrap_or(std::ptr::null_mut()),
    ]
    .into_iter()
    .find(|window| !window.is_null())
    .expect("Wine must expose a window for D3D9 state validation");
    let direct3d = create_direct3d9().expect("D3D9 runtime");
    direct3d
        .create_windowed_device(window, 8, 8, D3DDEVTYPE_HAL)
        .or_else(|_| direct3d.create_windowed_device(window, 8, 8, D3DDEVTYPE_NULLREF))
        .expect("HAL or NULLREF D3D9 device")
}
