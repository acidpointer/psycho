//! Offline execution of phase admission and its actual D3D color-copy budget.
//! Uses shipped sources, compilation, scheduling and drawing on a HAL device.
//! No native game objects or substitute effect implementations are involved.

use super::*;
use libpsycho::os::windows::{directx9::*, winapi::get_desktop_window};

// These executions share production phase-work counters/publication.
pub(super) static RUNTIME_EXECUTION: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Execute the shipped SMAA -> Bloom/grade -> CA/deband graph while changing
/// scene color and toggling SMAA. The native binary supports a zero RT0 color
/// mask; that state must neither suppress AA nor become OMV's output contract.
#[test]
fn smaa_finishing_refreshes_frames_with_native_color_writes_disabled() {
    execute_smaa_finishing_transaction(0, false);
}

/// Finishing owns s8 for pre-grade deband input. Its transaction must restore
/// all touched samplers, including originally empty slots and native s8 data.
#[test]
fn smaa_finishing_restores_native_sampler_bindings_and_states() {
    execute_smaa_finishing_transaction(15, true);
}

fn execute_smaa_finishing_transaction(native_mask: u32, check_samplers: bool) {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), 32, 24, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    crate::render_state::release_fullscreen_stream();
    let target = device.render_target(0).unwrap();
    let desc = target.desc().unwrap();
    let readback = device
        .create_system_memory_surface(desc.Width, desc.Height, desc.Format)
        .unwrap();
    let native_texture = device
        .create_render_target_texture(4, 4, D3DFMT_A8R8G8B8)
        .unwrap();

    anti_aliasing::service_preparation();
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    while !anti_aliasing::preparation_ready() && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(anti_aliasing::preparation_ready());
    let mut config = crate::config::EmbeddedEffectsConfig::default();
    config.smaa.enabled = true;
    config.blooming_hdr.enabled = true;
    config.color_grade.enabled = true;
    config.color_grade.chromatic_aberration_enabled = true;
    config.color_grade.deband_enabled = true;
    assert!(config.color_grade.deband > 0.0);
    assert!(config.color_grade.chromatic_aberration > 0.0);
    let bytecode = Arc::new(blooming_hdr::FinalColorShaderBytecode::prepare().unwrap());
    let mut runtimes = [
        ScreenShaderRuntime::default(),
        ScreenShaderRuntime::default(),
    ];
    for runtime in &mut runtimes {
        runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
            .into_iter()
            .filter(|source| {
                matches!(
                    source.embedded_effect_kind(),
                    Some(EmbeddedEffectKind::Smaa)
                        | Some(EmbeddedEffectKind::BloomingHdr)
                        | Some(EmbeddedEffectKind::ColorGrade)
                )
            })
            .collect();
        runtime.final_color_shaders = Some(bytecode.clone());
        runtime.ensure_shaders(&device);
    }
    let phase = ShaderPhase::FinalImageSpace;
    let sampler_states = [
        (D3DSAMP_ADDRESSU, D3DTADDRESS_WRAP.0 as u32),
        (D3DSAMP_ADDRESSV, D3DTADDRESS_WRAP.0 as u32),
        (D3DSAMP_MINFILTER, D3DTEXF_POINT.0 as u32),
        (D3DSAMP_MAGFILTER, D3DTEXF_POINT.0 as u32),
        (D3DSAMP_MIPFILTER, D3DTEXF_NONE.0 as u32),
        (D3DSAMP_SRGBTEXTURE, 0),
    ];
    for (epoch, color, smaa_enabled) in [
        (1, 0xFF30_4050, true),
        (2, 0xFF80_A0C0, true),
        (3, 0xFF30_4050, false),
        (4, 0xFF80_A0C0, true),
    ] {
        let mut images = Vec::new();
        for (index, runtime) in runtimes.iter_mut().enumerate() {
            for source in &mut runtime.sources {
                if source.embedded_effect_kind() == Some(EmbeddedEffectKind::Smaa) {
                    source.enabled = smaa_enabled;
                }
            }
            runtime.rebuild_execution_plan();
            runtime.begin_render_epoch(epoch);
            // These engine-side inputs never alias an OMV target. Alternate
            // empty/occupied native slots, including s8, across frames.
            for sampler in 0..=8 {
                if (sampler + epoch) % 2 == 0 {
                    device.set_texture(sampler, &native_texture).unwrap();
                } else {
                    device.clear_texture(sampler).unwrap();
                }
                for (state, value) in sampler_states {
                    device.set_sampler_state(sampler, state, value).unwrap();
                }
            }
            let native_bindings: Vec<_> =
                (0..=8).map(|sampler| device.texture_raw(sampler)).collect();
            device.set_render_target(0, &target).unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, color, 1.0, 0)
                .unwrap();
            // The control executes the identical graph/history/settings with
            // writable native color, providing a same-frame finishing oracle.
            let mask = if index == 0 && epoch > 1 {
                native_mask
            } else {
                15
            };
            device
                .set_render_state(D3DRS_COLORWRITEENABLE, mask)
                .unwrap();
            let slots = runtime.render_target_slots(&device).unwrap();
            let attachments = RenderAttachments::capture(&device, slots).unwrap();
            let journal = crate::render_state::capture_screen_transaction(&device).unwrap();
            device.begin_scene().unwrap();
            slots.prepare_target_change(&device).unwrap();
            let result = runtime.draw_passes(
                &device,
                &target,
                &desc,
                phase,
                &backend::FrameInputs::default(),
            );
            crate::render_state::finish_screen_transaction(&device, &attachments, result, &journal)
                .unwrap();
            device.end_scene().unwrap();
            assert_eq!(device.render_state(D3DRS_COLORWRITEENABLE).unwrap(), mask);
            device.copy_render_target_data(&target, &readback).unwrap();
            images.push(readback.read_rgba8().unwrap().to_vec());
            if index == 0 && smaa_enabled {
                // SMAA precedes finishing and preserves a flat input exactly.
                // Observe its actual graph output, before Bloom/grade noise.
                let scratch = runtime.phase_color_scratch(phase).unwrap();
                scratch.readback_into(&device, &readback).unwrap();
                let expected = [
                    ((color >> 16) & 255) as f32 / 255.0,
                    ((color >> 8) & 255) as f32 / 255.0,
                    (color & 255) as f32 / 255.0,
                ];
                for pixel in readback.read_rgba8().unwrap() {
                    assert!(
                        (0..3).all(|c| (pixel[c] - expected[c]).abs() <= 1.0 / 255.0),
                        "epoch {epoch}: SMAA retained stale color {pixel:?}; current scene {expected:?}"
                    );
                }
            }
            if index == 0 && check_samplers {
                for sampler in (0..=8).rev() {
                    assert_eq!(
                        device.texture_raw(sampler),
                        native_bindings[sampler as usize],
                        "epoch {epoch}: leaked texture at s{sampler}"
                    );
                    for (state, value) in sampler_states {
                        assert_eq!(
                            device.sampler_state(sampler, state).unwrap(),
                            value,
                            "epoch {epoch}: leaked sampler state at s{sampler}"
                        );
                    }
                }
            }
        }
        for (actual, reference) in images[0].iter().zip(&images[1]) {
            assert!(
                actual
                    .iter()
                    .zip(reference)
                    .all(|(a, b)| (a - b).abs() <= 1.0 / 255.0 + f32::EPSILON),
                "epoch {epoch}: final image differs from current-frame finishing reference"
            );
        }
    }
}

struct RestoreMenu(bool);

impl Drop for RestoreMenu {
    fn drop(&mut self) {
        MENU_OPEN.store(self.0, Ordering::Release);
    }
}

/// Present must still draw the actual configuration UI when optional scene
/// metadata is unavailable. An offline device has no native renderer singleton;
/// this exercises the real failure boundary without inventing engine objects.
#[test]
fn disabled_depth_keeps_menu_visible_when_scene_metadata_is_unavailable() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let window = get_desktop_window().unwrap();
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(window, 1920, 1200, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let target = device.back_buffer(0, 0).unwrap();
    let desc = target.desc().unwrap();
    let readback = device
        .create_system_memory_surface(desc.Width, desc.Height, desc.Format)
        .unwrap();
    let mut runtime = ScreenShaderRuntime::default();
    runtime.device_ptr = device.as_raw() as usize;
    runtime.imgui_hwnd = window as usize;
    // SAFETY: the window and device outlive this context; all calls stay on
    // this test's device thread, serialized with the other runtime executions.
    runtime.imgui =
        Some(unsafe { psycho_imgui::Dx9Context::new(window, device.as_raw()).unwrap() });
    runtime.settings.menu_config.native_pbr.enabled = false;
    runtime
        .settings
        .menu_config
        .embedded_effects
        .depth_of_field
        .enabled = false;
    runtime
        .settings
        .menu_config
        .embedded_effects
        .motion_blur
        .enabled = false;
    runtime.sources = shaders::merge_embedded_sources(
        &crate::config::EmbeddedEffectsConfig::default(),
        Vec::new(),
    )
    .into_iter()
    .filter(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
    .collect();
    runtime.sources[0].enabled = true;
    let _menu = RestoreMenu(MENU_OPEN.swap(true, Ordering::AcqRel));
    for provider in [DepthProvider::FalloutNewVegas, DepthProvider::None] {
        runtime.settings.depth_provider = provider;
        for _ in 0..2 {
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, 0xFF000000, 1.0, 0)
                .unwrap();
            device.begin_scene().unwrap();
            // SAFETY: the live device/window remain owned above. Only native
            // scene metadata is unavailable; the production accessor checks it.
            let result = unsafe { runtime.apply_present_frame(device.as_raw(), window, false) };
            device.end_scene().unwrap();
            assert_eq!(result.is_err(), provider == DepthProvider::None);
        }
        device.copy_render_target_data(&target, &readback).unwrap();
        assert!(
            readback
                .read_rgba8()
                .unwrap()
                .iter()
                .any(|pixel| pixel[..3].iter().any(|v| *v > 0.0)),
            "configuration menu disappeared for {provider:?}"
        );
    }
}

/// ImGui consumes the current RT0; Present must explicitly select the
/// swapchain even when an offscreen effect target remains bound on entry.
#[test]
fn present_menu_draws_to_swapchain_and_restores_offscreen_attachments() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let window = get_desktop_window().unwrap();
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(window, 1920, 1200, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let target = device.back_buffer(0, 0).unwrap();
    let desc = target.desc().unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0xFF000000, 1.0, 0)
        .unwrap();
    let scratch = device
        .create_render_target_texture(1920, 1080, desc.Format)
        .unwrap();
    let scratch_surface = scratch.surface_level(0).unwrap();
    device.set_depth_stencil_surface(None).unwrap();
    device.set_render_target(0, &scratch_surface).unwrap();
    let mut runtime = ScreenShaderRuntime::default();
    runtime.device_ptr = device.as_raw() as usize;
    runtime.imgui_hwnd = window as usize;
    // SAFETY: live window/device owners above outlive the context; this
    // serialized test retains all D3D and ImGui calls on their owning thread.
    runtime.imgui =
        Some(unsafe { psycho_imgui::Dx9Context::new(window, device.as_raw()).unwrap() });
    runtime.settings.menu_config.screen_space_shaders = false;
    runtime.settings.depth_provider = DepthProvider::None;
    let _menu = RestoreMenu(MENU_OPEN.swap(true, Ordering::AcqRel));
    for _ in 0..2 {
        device.begin_scene().unwrap();
        // SAFETY: the device and HWND are live for this Present call.
        let result = unsafe { runtime.apply_present_frame(device.as_raw(), window, false) };
        device.end_scene().unwrap();
        result.unwrap();
    }
    assert_eq!(
        device.render_target(0).unwrap().as_raw(),
        scratch_surface.as_raw()
    );
    let viewport = device.viewport().unwrap();
    assert_eq!((viewport.Width, viewport.Height), (1920, 1080));
    let readback = device
        .create_system_memory_surface(desc.Width, desc.Height, desc.Format)
        .unwrap();
    device.copy_render_target_data(&target, &readback).unwrap();
    assert!(
        readback
            .read_rgba8()
            .unwrap()
            .iter()
            .any(|pixel| pixel[..3].iter().any(|v| *v > 0.0)),
        "menu rendered into an offscreen effect target instead of the swapchain"
    );
}

#[test]
fn idle_master_skips_present_catalog_queries() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let _menu = RestoreMenu(MENU_OPEN.swap(false, Ordering::AcqRel));
    let window = get_desktop_window().unwrap();
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(window, 128, 96, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let mut runtime = ScreenShaderRuntime::default();
    let config = &mut runtime.settings.menu_config;
    config.screen_space_shaders = true;
    config.native_pbr.enabled = false;
    config.embedded_effects.blooming_hdr.enabled = false;
    config.embedded_effects.color_grade.enabled = false;
    config.embedded_effects.depth_of_field.enabled = false;
    config.embedded_effects.motion_blur.enabled = false;
    runtime.settings.depth_provider = DepthProvider::FalloutNewVegas;
    runtime.device_ptr = device.as_raw() as usize;
    runtime.imgui_hwnd = window as usize;
    // SAFETY: the serialized context is dropped before the device on this thread.
    runtime.imgui =
        Some(unsafe { psycho_imgui::Dx9Context::new(window, device.as_raw()).unwrap() });
    // SAFETY: this thread retains the live window and HAL device throughout Present.
    unsafe { runtime.apply_present_frame(device.as_raw(), window, false) }.unwrap();
    assert!(runtime.imgui.is_some());
    assert_eq!(runtime.present_catalog_queries, 0);
    runtime
        .settings
        .menu_config
        .embedded_effects
        .color_grade
        .enabled = true;
    unsafe { runtime.apply_present_frame(device.as_raw(), window, false) }.unwrap();
    assert_eq!(runtime.present_catalog_queries, 1);
}

#[test]
fn packaged_cas_skips_world_color_until_a_sampler_three_consumer_loads() {
    let Some(_workspace) = crate::test_workspace::isolated(
        "runtime::performance_tests::packaged_cas_skips_world_color_until_a_sampler_three_consumer_loads",
    ) else {
        return;
    };
    let dir = std::path::Path::new(shaders::SHADER_DIR);
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(
        dir.join("01_depth_aware_cas.hlsl"),
        include_bytes!("../../../../shaders/runtime/01_depth_aware_cas.hlsl"),
    )
    .unwrap();
    std::fs::write(
        dir.join("01_depth_aware_cas.toml"),
        include_bytes!("../../../../shaders/runtime/01_depth_aware_cas.toml"),
    )
    .unwrap();
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), 32, 24, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let world = device
        .create_render_target_texture(32, 24, D3DFMT_A16B16G16R16F)
        .unwrap();
    let surface = world.surface_level(0).unwrap();
    device.set_render_target(0, &surface).unwrap();
    let mut runtime = ScreenShaderRuntime::default();
    runtime.settings.menu_config.screen_space_shaders = true;
    runtime
        .settings
        .menu_config
        .embedded_effects
        .temporal_aa
        .enabled = false;
    runtime.settings.depth_provider = DepthProvider::FalloutNewVegas;
    runtime.deferred_scene_admission_ready = true;
    let mut capture = |count| {
        runtime.sources = shaders::scan_screen_shaders(&runtime.sources)
            .unwrap()
            .sources;
        assert_eq!(runtime.sources.len(), count);
        for source in &runtime.sources {
            assert!(
                source.enabled && source.bytecode().is_some(),
                "{:?}",
                source.shader_error
            );
        }
        runtime.publish_fnv_scene_requirements();
        assert!(needs_fnv_depth_capture(backend::DepthResolveSlot::World));
        assert!(needs_fnv_depth_capture(
            backend::DepthResolveSlot::FirstPerson
        ));
        // SAFETY: the device and FP16 world target are live on this thread.
        unsafe { runtime.capture_fnv_world_color(device.as_raw()) }.unwrap();
        (
            needs_fnv_world_color_capture(),
            runtime.world_color_captured_this_frame,
            runtime.world_color_copy.is_some(),
        )
    };
    let cas_only = capture(1);
    // Load another shipped pixel shader through the same loose shader catalog.
    // Its coverage-mask fetch exercises the public s3 binding.
    std::fs::write(
        dir.join("sunshafts_blur.hlsl"),
        include_bytes!("../../../../shaders/embedded/sunshafts_blur.hlsl"),
    )
    .unwrap();
    assert_eq!(capture(2), (true, true, true));
    assert_eq!(cas_only, (false, false, false));
}

#[test]
fn idle_master_releases_neutral_screen_depth_requests() {
    let Some(_workspace) = crate::test_workspace::isolated(
        "runtime::performance_tests::idle_master_releases_neutral_screen_depth_requests",
    ) else {
        return;
    };
    use EmbeddedEffectKind::*;
    let mut runtime = ScreenShaderRuntime::default();
    runtime.settings.menu_config.screen_space_shaders = true;
    runtime.settings.depth_provider = DepthProvider::FalloutNewVegas;
    runtime.deferred_scene_admission_ready = true;
    let mut demand = |config: crate::config::EmbeddedEffectsConfig, kind| {
        runtime.settings.menu_config.embedded_effects = config;
        runtime.sources = shaders::merge_embedded_sources(&config, Vec::new());
        runtime
            .sources
            .retain(|s| s.embedded_effect_kind() == Some(kind));
        assert!(runtime.sources[0].enabled);
        runtime.publish_fnv_scene_requirements();
        (
            needs_fnv_depth_capture(backend::DepthResolveSlot::World),
            needs_fnv_depth_capture(backend::DepthResolveSlot::FirstPerson),
        )
    };
    let mut config = crate::config::EmbeddedEffectsConfig::default();
    config.temporal_aa.enabled = false;
    config.fast_ao.enabled = true;
    config.contact_ao.enabled = true;
    config.sunshafts.enabled = true;
    config.depth_of_field.enabled = true;
    config.motion_blur.enabled = true;
    let families = [
        FastAmbientOcclusion,
        ContactAmbientOcclusion,
        Sunshafts,
        DepthOfField,
        MotionBlur,
    ];
    let active = families.map(|kind| demand(config, kind));
    assert_eq!(&active[..4], &[(true, true); 4]);
    assert_eq!(active[4], (true, false));
    config.fast_ao.strength = 0.0;
    config.contact_ao.strength = 0.0;
    config.sunshafts.intensity = 0.0;
    config.depth_of_field.near_radius_pixels = 0.0;
    config.depth_of_field.far_radius_pixels = 0.0;
    config.motion_blur.shutter_angle = 0.0;
    assert_eq!(
        families.map(|kind| demand(config, kind)),
        [(false, false); 5]
    );
    config.sunshafts.intensity = 1.0;
    config.sunshafts.first_person_occlusion = 0.0;
    assert_eq!(demand(config, Sunshafts), (true, false));
    config.sunshafts.first_person_occlusion = 0.0005;
    assert_eq!(demand(config, Sunshafts), (true, true));
}

#[test]
fn empty_screen_graph_does_not_request_depth_captures() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    // Backing readiness is provider-owned. Per-frame capture demand still
    // follows the actual source publication used by the scene hooks.
    let previous = FNV_SCENE_REQUIREMENTS.load(Ordering::Acquire);
    struct RestorePublication(u32);
    impl Drop for RestorePublication {
        fn drop(&mut self) {
            FNV_SCENE_REQUIREMENTS.store(self.0, Ordering::Release);
        }
    }
    let _restore = RestorePublication(previous);
    let mut runtime = ScreenShaderRuntime::default();
    runtime.settings.menu_config.screen_space_shaders = true;
    runtime.settings.depth_provider = DepthProvider::FalloutNewVegas;
    runtime.sources = shaders::merge_embedded_sources(
        &crate::config::EmbeddedEffectsConfig::default(),
        Vec::new(),
    );
    for source in &mut runtime.sources {
        source.enabled = false;
    }
    runtime.publish_fnv_scene_requirements();
    for slot in [
        backend::DepthResolveSlot::World,
        backend::DepthResolveSlot::FirstPerson,
    ] {
        assert!(!needs_fnv_depth_capture(slot));
    }
    runtime
        .sources
        .iter_mut()
        .find(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
        .unwrap()
        .enabled = true;
    runtime.publish_fnv_scene_requirements();
    assert!(!needs_fnv_depth_capture(backend::DepthResolveSlot::World));
    runtime
        .sources
        .iter_mut()
        .find(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::DepthOfField))
        .unwrap()
        .enabled = true;
    runtime.publish_fnv_scene_requirements();
    assert!(needs_fnv_depth_capture(backend::DepthResolveSlot::World));
    runtime.settings.menu_config.screen_space_shaders = false;
    runtime.publish_fnv_scene_requirements();
    assert!(!needs_fnv_depth_capture(backend::DepthResolveSlot::World));
}

#[test]
fn inactive_final_color_sub_effects_submit_no_color_copy() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), 32, 24, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let target = device.render_target(0).unwrap();
    let desc = target.desc().unwrap();
    let mut config = crate::config::EmbeddedEffectsConfig::default();
    config.color_grade.enabled = true;
    config.color_grade.color_grading_enabled = false;
    config.color_grade.lut_enabled = false;
    config.color_grade.deband_enabled = false;
    config.color_grade.film_grain_enabled = false;
    config.color_grade.vignette_enabled = false;
    config.color_grade.halation_enabled = false;
    config.color_grade.chromatic_aberration_enabled = false;
    let mut runtime = ScreenShaderRuntime::default();
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .filter(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
        .collect();
    runtime.final_color_shaders = Some(Arc::new(
        blooming_hdr::FinalColorShaderBytecode::prepare().unwrap(),
    ));
    runtime.ensure_shaders(&device);
    let frame = backend::FrameInputs::default();
    let phase = ShaderPhase::FinalImageSpace;
    let before = PHASE_INITIAL_COLOR_COPIES.load(Ordering::Relaxed);
    device.begin_scene().unwrap();
    if runtime.phase_has_applicable_work(phase, &desc, &frame) {
        runtime
            .ensure_phase_color_copy(&device, &desc, phase)
            .unwrap();
        runtime
            .draw_passes(&device, &target, &desc, phase, &frame)
            .unwrap();
    } else {
        runtime.maintain_rejected_phase_state(phase, &frame);
    }
    device.end_scene().unwrap();
    assert_eq!(
        PHASE_INITIAL_COLOR_COPIES.load(Ordering::Relaxed) - before,
        0
    );
    assert!(runtime.final_color_copy.is_none());
    assert!(runtime.blooming_hdr.is_none());

    // A LUT-only selection with no loaded asset has the same zero-work
    // contract as disabled sub-effects. Resolve availability at admission.
    config.color_grade.lut_enabled = true;
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .filter(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
        .collect();
    runtime.invalidate_compiled_shaders();
    runtime.ensure_shaders(&device);
    assert!(!runtime.phase_has_applicable_work(phase, &desc, &frame));

    // An independent finishing effect must still submit its real shader.
    // Uniform input makes its expected output independent of sample offsets.
    config.color_grade.lut_enabled = false;
    config.color_grade.chromatic_aberration_enabled = true;
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .filter(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
        .collect();
    runtime.invalidate_compiled_shaders();
    runtime.ensure_shaders(&device);
    assert!(runtime.phase_has_applicable_work(phase, &desc, &frame));
    runtime.render_target_slots(&device).unwrap();
    runtime
        .ensure_phase_color_copy(&device, &desc, phase)
        .unwrap();
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0xFF808080, 1.0, 0)
        .unwrap();
    device.begin_scene().unwrap();
    runtime
        .draw_passes(&device, &target, &desc, phase, &frame)
        .unwrap();
    device.end_scene().unwrap();
    assert_eq!(
        PHASE_INITIAL_COLOR_COPIES.load(Ordering::Relaxed) - before,
        1
    );
    let readback = device
        .create_system_memory_surface(32, 24, desc.Format)
        .unwrap();
    device.copy_render_target_data(&target, &readback).unwrap();
    for pixel in readback.read_rgba8().unwrap() {
        for value in &pixel[..3] {
            assert!((*value - 128.0 / 255.0).abs() <= 1.0 / 255.0);
        }
    }

    // Disabling the last screen effect must retire its actual GPU owners,
    // even when the master switch remains on. Re-enabling must recreate them
    // through the same drawing path rather than retain a disabled history.
    for source in &mut runtime.sources {
        source.enabled = false;
    }
    runtime.rebuild_execution_plan();
    assert!(runtime.final_color_copy.is_none());
    assert!(runtime.final_color_scratch.is_none());
    assert!(runtime.blooming_hdr.is_none());
    for source in &mut runtime.sources {
        source.enabled = true;
    }
    runtime.rebuild_execution_plan();
    runtime
        .ensure_phase_color_copy(&device, &desc, phase)
        .unwrap();
    device.begin_scene().unwrap();
    runtime
        .draw_passes(&device, &target, &desc, phase, &frame)
        .unwrap();
    device.end_scene().unwrap();
    device.copy_render_target_data(&target, &readback).unwrap();
    for pixel in readback.read_rgba8().unwrap() {
        for value in &pixel[..3] {
            assert!((*value - 128.0 / 255.0).abs() <= 1.0 / 255.0);
        }
    }
}

/// A dynamically rejected tail stage must not force the bounded fallback copy.
///
/// Scene admission predicts the per-frame drawing-stage count from the same
/// per-effect contracts the draw re-evaluates. With color-grade work drawing
/// and spatial AA planned but not prepared, the grade stage is the only
/// drawing stage and must target the engine surface directly: exactly one
/// phase color copy, no fallback commit, and the grade result on the target.
#[test]
fn rejected_tail_stage_leaves_the_last_drawing_stage_on_the_engine_surface() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), 32, 24, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let target = device.render_target(0).unwrap();
    let desc = target.desc().unwrap();
    let mut config = crate::config::EmbeddedEffectsConfig::default();
    config.color_grade.enabled = true;
    config.color_grade.color_grading_enabled = false;
    config.color_grade.lut_enabled = false;
    config.color_grade.deband_enabled = false;
    config.color_grade.film_grain_enabled = false;
    config.color_grade.vignette_enabled = false;
    config.color_grade.halation_enabled = false;
    config.color_grade.chromatic_aberration_enabled = true;
    config.fast_fxaa.enabled = true;
    let mut runtime = ScreenShaderRuntime::default();
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .filter(|source| {
            matches!(
                source.embedded_effect_kind(),
                Some(EmbeddedEffectKind::ColorGrade) | Some(EmbeddedEffectKind::FastFxaa)
            )
        })
        .collect();
    for source in &mut runtime.sources {
        source.enabled = true;
    }
    runtime.final_color_shaders = Some(Arc::new(
        blooming_hdr::FinalColorShaderBytecode::prepare().unwrap(),
    ));
    runtime.ensure_shaders(&device);
    // The planned spatial-AA stage rejects because its process preparation is
    // inactive in this binary. If that ever changes, this assertion fails
    // loudly instead of silently weakening the rejected-tail coverage.
    assert!(!anti_aliasing::preparation_ready());
    let frame = backend::FrameInputs::default();
    let phase = ShaderPhase::FinalImageSpace;
    let initial_before = PHASE_INITIAL_COLOR_COPIES.load(Ordering::Relaxed);
    let fallback_before = PHASE_FALLBACK_COLOR_COMMITS.load(Ordering::Relaxed);
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0xFF808080, 1.0, 0)
        .unwrap();
    device.begin_scene().unwrap();
    assert!(runtime.phase_has_applicable_work(phase, &desc, &frame));
    runtime.render_target_slots(&device).unwrap();
    runtime
        .ensure_phase_color_copy(&device, &desc, phase)
        .unwrap();
    runtime
        .draw_passes(&device, &target, &desc, phase, &frame)
        .unwrap();
    device.end_scene().unwrap();
    assert_eq!(
        PHASE_INITIAL_COLOR_COPIES.load(Ordering::Relaxed) - initial_before,
        1
    );
    assert_eq!(
        PHASE_FALLBACK_COLOR_COMMITS.load(Ordering::Relaxed) - fallback_before,
        0
    );
    let readback = device
        .create_system_memory_surface(32, 24, desc.Format)
        .unwrap();
    device.copy_render_target_data(&target, &readback).unwrap();
    for pixel in readback.read_rgba8().unwrap() {
        for value in &pixel[..3] {
            assert!((*value - 128.0 / 255.0).abs() <= 1.0 / 255.0);
        }
    }
}

/// The reported stale-image defect: spatial AA never bound its own viewport,
/// so on letterboxed frames its passes inherited the native Y-offset viewport
/// and rendered the SMAA offset in pixels too low onto the cropped-size graph
/// and scratch targets. The top rows kept the previous frame's content and
/// the finish rectangle copy published it. This test drives the real
/// letterboxed final-phase path with SMAA over two frames with different
/// scene content and requires every frame to match a fresh same-frame
/// reference drawn on an image-sized target.
#[test]
fn smaa_letterboxed_phase_matches_a_fresh_reference_every_frame() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), 32, 24, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    // Production releases the persistent fullscreen stream on every device
    // change (release_for_new_device); tests create raw devices without the
    // backend publication that bumps the generation, so mirror the reset
    // contract here before any fullscreen submission.
    crate::render_state::release_fullscreen_stream();
    let target = device.render_target(0).unwrap();
    let desc = target.desc().unwrap();

    anti_aliasing::service_preparation();
    let deadline = Instant::now() + std::time::Duration::from_secs(30);
    while !anti_aliasing::preparation_ready() && Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(anti_aliasing::preparation_ready());

    let mut config = crate::config::EmbeddedEffectsConfig::default();
    config.smaa.enabled = true;
    let mut runtime = ScreenShaderRuntime::default();
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .filter(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::Smaa))
        .collect();
    assert_eq!(runtime.sources.len(), 1);
    runtime.sources[0].enabled = true;
    runtime.ensure_shaders(&device);
    runtime.render_target_slots(&device).unwrap();
    let phase = ShaderPhase::FinalImageSpace;

    // Letterboxed image viewport with a Y offset on the full target: the
    // shipped laptop geometry in miniature.
    let image_viewport = D3DVIEWPORT9 {
        X: 0,
        Y: 2,
        Width: 32,
        Height: 20,
        MinZ: 0.0,
        MaxZ: 1.0,
    };
    let image_desc = D3DSURFACE_DESC {
        Width: 32,
        Height: 20,
        ..desc.clone()
    };
    let image_target = device
        .create_render_target_texture(32, 20, desc.Format)
        .unwrap();
    let image_surface = image_target.surface_level(0).unwrap();
    let readback = device
        .create_system_memory_surface(32, 24, desc.Format)
        .unwrap();
    let image_readback = device
        .create_system_memory_surface(32, 20, desc.Format)
        .unwrap();

    let draw_frame = |runtime: &mut ScreenShaderRuntime, frame_color: u32| {
        // Letterboxed production draw on the full target: the native engine
        // clears the whole surface black and renders scene content only
        // inside the image rectangle.
        device.set_render_target(0, &target).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, 0, 1.0, 0)
            .unwrap();
        device
            .clear_attachment_rect(
                &RECT {
                    left: 0,
                    top: 2,
                    right: 32,
                    bottom: 22,
                },
                D3DCLEAR_TARGET as u32,
                frame_color,
                1.0,
                0,
            )
            .unwrap();
        device.set_viewport(&image_viewport).unwrap();
        device.begin_scene().unwrap();
        runtime
            .draw_passes(
                &device,
                &target,
                &desc,
                phase,
                &backend::FrameInputs::default(),
            )
            .unwrap();
        device.end_scene().unwrap();
        device.copy_render_target_data(&target, &readback).unwrap();
        let pixels = readback.read_rgba8().unwrap();

        // Fresh same-frame reference on the image-sized target.
        device.set_render_target(0, &image_surface).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, frame_color, 1.0, 0)
            .unwrap();
        device
            .set_viewport(&D3DVIEWPORT9 {
                X: 0,
                Y: 0,
                Width: 32,
                Height: 20,
                MinZ: 0.0,
                MaxZ: 1.0,
            })
            .unwrap();
        device.begin_scene().unwrap();
        runtime
            .draw_passes(
                &device,
                &image_surface,
                &image_desc,
                phase,
                &backend::FrameInputs::default(),
            )
            .unwrap();
        device.end_scene().unwrap();
        device
            .copy_render_target_data(&image_surface, &image_readback)
            .unwrap();
        let reference = image_readback.read_rgba8().unwrap();
        (pixels, reference)
    };

    for frame in 0..2u32 {
        let frame_color = if frame == 0 { 0xFF30_4050 } else { 0xFF80_A0C0 };
        let (pixels, reference) = draw_frame(&mut runtime, frame_color);
        // The letterbox bars must stay untouched.
        for pixel in pixels[..2 * 32].iter().chain(&pixels[22 * 32..]) {
            assert_eq!(
                &pixel[..3],
                &[0.0, 0.0, 0.0],
                "SMAA letterboxed draw modified native letterbox pixels"
            );
        }
        // Every image pixel must match the fresh same-frame reference; a
        // stale or shifted band cannot.
        let mismatch = pixels[2 * 32..22 * 32]
            .iter()
            .zip(&reference)
            .enumerate()
            .find(|(_, (actual, expected))| {
                actual
                    .iter()
                    .zip(expected.iter())
                    .any(|(a, b)| (a - b).abs() > 1.0 / 255.0 + f32::EPSILON)
            });
        if let Some((index, (actual, expected))) = mismatch {
            let (x, y) = (index % 32, index / 32);
            panic!(
                "frame {frame}: SMAA letterboxed output diverged at ({x},{y}): actual {:?} expected {:?}; actual row0 {:?}; expected row0 {:?}",
                actual,
                expected,
                &pixels[2 * 32..2 * 32 + 4],
                &reference[..4],
            );
        }
    }
}

/// The menu releases visual resources inside the active Present transaction.
/// Exercise that shipped boundary on a real device, including draw failure.
#[test]
fn present_restores_native_state_after_visual_resource_release() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), 32, 24, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let target = device.render_target(0).unwrap();
    let depth = device.depth_stencil_surface().unwrap();
    let replacement = device
        .create_render_target_texture(16, 12, D3DFMT_A8R8G8B8)
        .unwrap();
    let viewport = D3DVIEWPORT9 {
        X: 2,
        Y: 3,
        Width: 24,
        Height: 18,
        MinZ: 0.125,
        MaxZ: 0.875,
    };
    let mut runtime = ScreenShaderRuntime::default();
    for fail_draw in [false, true] {
        device.set_viewport(&viewport).unwrap();
        device.set_scissor_rect(3, 4, 20, 19).unwrap();
        device.set_render_state(D3DRS_SCISSORTESTENABLE, 1).unwrap();
        device.set_render_state(D3DRS_ZWRITEENABLE, 1).unwrap();
        let result = runtime.with_present_state(&device, |runtime| {
            device.set_depth_stencil_surface(None)?;
            device.set_render_target(0, &replacement.surface_level(0)?)?;
            device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
            device.set_render_state(D3DRS_ZWRITEENABLE, 0)?;
            // This is the same teardown called by the master-off menu edit.
            runtime.release_visual_resources();
            if fail_draw {
                Err(direct3d_failure())
            } else {
                Ok(())
            }
        });
        assert_eq!(
            result.is_err(),
            fail_draw,
            "menu retirement must retain restoration state"
        );
        assert_eq!(device.render_target(0).unwrap().as_raw(), target.as_raw());
        assert_eq!(
            device
                .depth_stencil_surface()
                .unwrap()
                .as_ref()
                .map(Surface9::as_raw),
            depth.as_ref().map(Surface9::as_raw)
        );
        let restored = device.viewport().unwrap();
        assert_eq!(
            (
                restored.X,
                restored.Y,
                restored.Width,
                restored.Height,
                restored.MinZ,
                restored.MaxZ
            ),
            (
                viewport.X,
                viewport.Y,
                viewport.Width,
                viewport.Height,
                viewport.MinZ,
                viewport.MaxZ
            )
        );
        let scissor = device.scissor_rect().unwrap();
        assert_eq!(
            (scissor.left, scissor.top, scissor.right, scissor.bottom),
            (3, 4, 20, 19)
        );
        assert_eq!(device.render_state(D3DRS_SCISSORTESTENABLE).unwrap(), 1);
        assert_eq!(device.render_state(D3DRS_ZWRITEENABLE).unwrap(), 1);
    }
}

/// Disabling user-facing Bloom while Halation stays enabled must keep the
/// fused final-color pipeline drawing correct output through the real
/// letterboxed phase path: every frame with a moving camera must produce a
/// fresh image (no stale reuse), the toggle must change the output, and the
/// re-enable cycle must not strand stale state. This drives the real phase
/// graph through both configurations on one device.
#[test]
fn disabling_bloom_keeps_the_final_color_output_current() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), 32, 24, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let target = device.render_target(0).unwrap();
    let desc = target.desc().unwrap();
    let readback = device
        .create_system_memory_surface(32, 24, desc.Format)
        .unwrap();

    let mut config = crate::config::EmbeddedEffectsConfig::default();
    config.blooming_hdr.enabled = true;
    config.color_grade.enabled = true;
    config.color_grade.halation_enabled = true;
    config.color_grade.chromatic_aberration_enabled = true;
    let mut runtime = ScreenShaderRuntime::default();
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .filter(|source| {
            matches!(
                source.embedded_effect_kind(),
                Some(EmbeddedEffectKind::BloomingHdr) | Some(EmbeddedEffectKind::ColorGrade)
            )
        })
        .collect();
    for source in &mut runtime.sources {
        source.enabled = true;
    }
    runtime.final_color_shaders = Some(Arc::new(
        blooming_hdr::FinalColorShaderBytecode::prepare().unwrap(),
    ));
    runtime.ensure_shaders(&device);
    runtime.render_target_slots(&device).unwrap();
    let phase = ShaderPhase::FinalImageSpace;

    // Letterboxed image viewport on the full target: the shipped laptop
    // geometry (1920x1079 image on a 1920x1200 backbuffer) in miniature.
    let image_viewport = D3DVIEWPORT9 {
        X: 0,
        Y: 0,
        Width: 32,
        Height: 20,
        MinZ: 0.0,
        MaxZ: 1.0,
    };

    let draw_frame = |runtime: &mut ScreenShaderRuntime, epoch: u32, step: u32| {
        runtime.begin_render_epoch(epoch);
        let angle = 0.01 * step as f32;
        let frame = backend::FrameInputs {
            camera: backend::CameraFrame {
                near_z: 5.0,
                far_z: 3500.0,
                aspect_ratio: 32.0 / 20.0,
                frustum_left: -0.8,
                frustum_right: 0.8,
                frustum_bottom: -0.6,
                frustum_top: 0.6,
                world_transform: backend::CameraTransformFrame {
                    rotation: [
                        [1.0, 0.0, 0.0],
                        [0.0, angle.cos(), angle.sin()],
                        [0.0, -angle.sin(), angle.cos()],
                    ],
                    translation: [3.0, 5.0, 7.0],
                    scale: 1.0,
                    available: true,
                },
                available: true,
            },
            environment: backend::EnvironmentFrame {
                fog_color: [0.4, 0.4, 0.45],
                fog_start: 100.0,
                fog_end: 3000.0,
                fog_power: 1.0,
                fog_available: true,
            },
            sun: backend::SunFrame {
                screen_x: 0.6,
                screen_y: 0.3,
                available: true,
                daylight: 0.9,
            },
            ..backend::FrameInputs::default()
        };
        device.set_viewport(&image_viewport).unwrap();
        if runtime.phase_has_applicable_work(phase, &desc, &frame) {
            runtime
                .ensure_phase_color_copy(&device, &desc, phase)
                .unwrap();
            device.begin_scene().unwrap();
            runtime
                .draw_passes(&device, &target, &desc, phase, &frame)
                .unwrap();
            device.end_scene().unwrap();
        }
        device.copy_render_target_data(&target, &readback).unwrap();
        readback.read_rgba8().unwrap().to_vec()
    };

    let before_a = draw_frame(&mut runtime, 1, 1);
    let before_b = draw_frame(&mut runtime, 2, 2);

    // Disable user-facing Bloom; Halation must keep the pipeline alive.
    for source in &mut runtime.sources {
        if source.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr) {
            source.enabled = false;
        }
    }
    runtime.rebuild_execution_plan();
    let after_a = draw_frame(&mut runtime, 3, 3);
    let after_b = draw_frame(&mut runtime, 4, 4);

    // Re-enable once more: the reported cycle must not strand stale state.
    for source in &mut runtime.sources {
        if source.embedded_effect_kind() == Some(EmbeddedEffectKind::BloomingHdr) {
            source.enabled = true;
        }
    }
    runtime.rebuild_execution_plan();
    let reenabled = draw_frame(&mut runtime, 5, 5);

    assert_ne!(
        before_a, before_b,
        "a moving camera must refresh the composed image"
    );
    assert_ne!(
        after_a, after_b,
        "a moving camera must refresh the composed image after the Bloom toggle"
    );
    assert_ne!(
        before_b, after_a,
        "the Bloom toggle must change the composed output"
    );
    assert_ne!(
        after_b, reenabled,
        "re-enabling Bloom must change the composed output again"
    );
}

/// The phase color graph owns the full-resolution feedback copy: one drawn
/// final phase copies the engine target exactly once, no planned effect may
/// copy on its own, and rejected stages must not force the safety commit.
/// This drives the real pass loop with a drawn color grade on a device.
#[test]
fn phase_graph_copies_once_per_drawn_final_phase() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), 32, 24, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let target = device.render_target(0).unwrap();
    let desc = target.desc().unwrap();
    let mut config = crate::config::EmbeddedEffectsConfig::default();
    config.color_grade.enabled = true;
    config.color_grade.color_grading_enabled = false;
    config.color_grade.lut_enabled = false;
    config.color_grade.deband_enabled = false;
    config.color_grade.film_grain_enabled = false;
    config.color_grade.vignette_enabled = false;
    config.color_grade.halation_enabled = false;
    config.color_grade.chromatic_aberration_enabled = true;
    let mut runtime = ScreenShaderRuntime::default();
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .filter(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
        .collect();
    for source in &mut runtime.sources {
        source.enabled = true;
    }
    runtime.final_color_shaders = Some(Arc::new(
        blooming_hdr::FinalColorShaderBytecode::prepare().unwrap(),
    ));
    runtime.ensure_shaders(&device);
    let frame = backend::FrameInputs::default();
    let phase = ShaderPhase::FinalImageSpace;

    let before_initial = PHASE_INITIAL_COLOR_COPIES.load(Ordering::Relaxed);
    let before_fallback = PHASE_FALLBACK_COLOR_COMMITS.load(Ordering::Relaxed);
    device
        .clear_attachments(D3DCLEAR_TARGET as u32, 0xFF808080, 1.0, 0)
        .unwrap();
    device.begin_scene().unwrap();
    assert!(runtime.phase_has_applicable_work(phase, &desc, &frame));
    runtime.render_target_slots(&device).unwrap();
    runtime
        .ensure_phase_color_copy(&device, &desc, phase)
        .unwrap();
    runtime
        .draw_passes(&device, &target, &desc, phase, &frame)
        .unwrap();
    device.end_scene().unwrap();

    assert_eq!(
        PHASE_INITIAL_COLOR_COPIES.load(Ordering::Relaxed) - before_initial,
        1,
        "one drawn phase must copy the engine target exactly once"
    );
    assert_eq!(
        PHASE_FALLBACK_COLOR_COMMITS.load(Ordering::Relaxed) - before_fallback,
        0,
        "a drawn planned stage must not force the fallback safety commit"
    );
}

/// A loading screen must block the FinalImageSpace gameplay fallback while
/// menu and resource servicing continue. This drives the real Present path
/// with a drawable color-grade source on a device and observes the phase-color
/// copy counters: the loading screen submits no final-phase copy and returns
/// success. The gameplay-side final fallback cannot execute offline because
/// `DepthProvider::None` composition requires native scene metadata; that
/// half's copy-once contract is covered by `phase_graph_copies_once_per_drawn_final_phase`
/// and `rejected_tail_stage_leaves_the_last_drawing_stage_on_the_engine_surface`.
#[test]
fn loading_screen_blocks_final_fallback_but_services_menu_resources() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let window = get_desktop_window().unwrap();
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(window, 128, 96, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let mut runtime = ScreenShaderRuntime::default();
    runtime.device_ptr = device.as_raw() as usize;
    runtime.imgui_hwnd = window as usize;
    // SAFETY: live window/device owners above outlive the context; this
    // serialized test retains all D3D and ImGui calls on their owning thread.
    runtime.imgui =
        Some(unsafe { psycho_imgui::Dx9Context::new(window, device.as_raw()).unwrap() });
    runtime.settings.depth_provider = DepthProvider::None;
    runtime.settings.menu_config.screen_space_shaders = false;
    let mut config = crate::config::EmbeddedEffectsConfig::default();
    config.color_grade.enabled = true;
    config.color_grade.color_grading_enabled = false;
    config.color_grade.lut_enabled = false;
    config.color_grade.deband_enabled = false;
    config.color_grade.film_grain_enabled = false;
    config.color_grade.vignette_enabled = false;
    config.color_grade.halation_enabled = false;
    config.color_grade.chromatic_aberration_enabled = true;
    runtime
        .settings
        .menu_config
        .embedded_effects
        .depth_of_field
        .enabled = false;
    runtime
        .settings
        .menu_config
        .embedded_effects
        .motion_blur
        .enabled = false;
    runtime.sources = shaders::merge_embedded_sources(&config, Vec::new())
        .into_iter()
        .filter(|source| source.embedded_effect_kind() == Some(EmbeddedEffectKind::ColorGrade))
        .collect();
    assert!(!runtime.sources.is_empty());
    runtime.sources[0].enabled = true;
    runtime.rebuild_execution_plan();
    let _menu = RestoreMenu(MENU_OPEN.swap(true, Ordering::AcqRel));

    let before_initial = PHASE_INITIAL_COLOR_COPIES.load(Ordering::Relaxed);
    let before_fallback = PHASE_FALLBACK_COLOR_COMMITS.load(Ordering::Relaxed);
    device.begin_scene().unwrap();
    // SAFETY: the device and HWND are live for this Present call.
    unsafe { runtime.apply_present_frame(device.as_raw(), window, true) }.unwrap();
    device.end_scene().unwrap();
    assert_eq!(
        PHASE_INITIAL_COLOR_COPIES.load(Ordering::Relaxed) - before_initial,
        0,
        "the loading screen must not apply the gameplay final fallback"
    );
    assert_eq!(
        PHASE_FALLBACK_COLOR_COMMITS.load(Ordering::Relaxed) - before_fallback,
        0,
        "the loading screen must not commit any phase-color fallback"
    );
}

/// The first-person motion-blur boundary must preflight before every GPU
/// transaction. With the staged admission gate closed, the real boundary
/// rejects without reading engine state, without capturing attachments, and
/// without allocating any color copy; the admitted-chain ordering beyond
/// that gate requires resident engine state and stays documented in the
/// first-person motion-blur contract.
#[test]
fn first_person_motion_blur_preflights_before_gpu_work() {
    let _execution = RUNTIME_EXECUTION
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    let window = get_desktop_window().unwrap();
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(window, 32, 24, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let mut runtime = ScreenShaderRuntime::default();
    runtime.device_ptr = device.as_raw() as usize;
    runtime.settings.menu_config.screen_space_shaders = false;

    let copies_before = phase_color_copy_counters();
    // SAFETY: the device is owned by `owner` on this test thread; the
    // admission gate is closed, so the boundary must reject before any
    // engine-state read or GPU transaction.
    let outcome =
        unsafe { runtime.apply_first_person_motion_blur_after_world(device.as_raw(), 0xdead) };
    assert!(matches!(
        outcome.unwrap(),
        FirstPersonMotionBlurOutcome::Rejected
    ));
    assert!(runtime.first_person_motion_blur_target == 0);
    assert!(runtime.motion_blur.is_none());
    assert!(runtime.world_color_copy.is_none());
    let counters = phase_color_copy_counters();
    assert_eq!(counters.initial, copies_before.initial);
}
