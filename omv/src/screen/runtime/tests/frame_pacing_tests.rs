use super::{
    FRAME_BUDGET_30_MS, FRAME_BUDGET_60_MS, FRAME_PACING_AGGREGATE_UPDATE_INTERVAL_MS,
    FRAME_PACING_CHART_POINTS, FRAME_PACING_HISTORY, FRAME_PACING_SPIKE_MEMORY,
    FRAME_PACING_SPIKE_WARMUP_SAMPLES, FramePacing, MENU_DIAGNOSTICS_ACTIVE_BIT,
    MENU_DIAGNOSTICS_SESSION_INCREMENT, MenuTab, PresentFrameTiming, ScreenShaderRuntime,
    SpikeDirection, adaptive_tone_timing_needed, copy_latest_frame_times,
    diagnostics_should_be_active, diagnostics_state_transition, frame_pacing_chart_scale,
    gpu_diagnostics_card, persistence_menu_config, present_interval_ms,
};
use libpsycho::os::windows::{
    directx9::{
        D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_A16B16G16R16F, Device9, create_direct3d9,
    },
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};
use std::time::{Duration, Instant};

fn assert_close(actual: f32, expected: f32) {
    assert!(
        (actual - expected).abs() < 0.001,
        "expected {expected}, got {actual}"
    );
}

#[test]
fn snapshot_reports_developer_facing_distribution_and_budget_metrics() {
    let mut pacing = FramePacing::default();
    for frame_ms in 1..=100 {
        pacing.record_sample(frame_ms as f32);
    }
    pacing.publish_snapshot();

    let snapshot = pacing.snapshot();
    assert_eq!(snapshot.sample_count, 100);
    assert!(!snapshot.samples().is_empty());
    assert!(snapshot.samples().iter().all(|sample| sample.is_finite()));
    assert_close(snapshot.average_ms, 50.5);
    assert_close(snapshot.p50_ms, 50.0);
    assert_close(snapshot.p95_ms, 95.0);
    assert_close(snapshot.p99_ms, 99.0);
    assert_close(snapshot.worst_ms, 100.0);
    assert_close(snapshot.jitter_ms, 1.0);
    assert_close(snapshot.average_fps, 1000.0 / 50.5);
    assert_close(snapshot.one_percent_low_fps, 1000.0 / 99.0);
    assert_close(snapshot.budget_60_hit_percent, 16.0);
    assert_close(snapshot.budget_30_hit_percent, 33.0);
    assert!(snapshot.scale_max >= FRAME_BUDGET_30_MS);
    assert_eq!(snapshot.off_scale_samples, 0);
}

#[test]
fn histogram_overflow_does_not_clip_reported_percentiles() {
    let mut pacing = FramePacing::default();
    for _ in 0..100 {
        pacing.record_sample(1_000.0);
    }
    pacing.publish_snapshot();

    let snapshot = pacing.snapshot();
    assert_close(snapshot.p50_ms, 1_000.0);
    assert_close(snapshot.p95_ms, 1_000.0);
    assert_close(snapshot.p99_ms, 1_000.0);
    assert_close(snapshot.worst_ms, 1_000.0);
    assert_close(snapshot.jitter_ms, 0.0);
}

#[test]
fn adaptive_scale_preserves_normal_detail_and_exposes_an_isolated_hitch() {
    let mut pacing = FramePacing::default();
    for _ in 0..(FRAME_PACING_HISTORY - 1) {
        pacing.record_sample(10.0);
    }
    pacing.record_sample(250.0);
    pacing.publish_snapshot();

    let snapshot = pacing.snapshot();
    assert_close(snapshot.p50_ms, 10.0);
    assert_close(snapshot.p99_ms, 10.0);
    assert_close(snapshot.worst_ms, 250.0);
    assert_close(snapshot.scale_max, 35.0);
    assert!(snapshot.scale_max < snapshot.worst_ms);
    assert_eq!(snapshot.off_scale_samples, 1);
    assert_close(snapshot.jitter_ms, 0.0);
    assert!(snapshot.budget_60_hit_percent > 99.0);
    assert!(snapshot.budget_30_hit_percent > 99.0);
}

#[test]
fn displayed_metrics_hold_long_enough_to_read() {
    let mut pacing = FramePacing::default();
    pacing.record_sample(10.0);
    pacing.record_sample(10.0);
    let initial = pacing.snapshot();

    for _ in 0..10 {
        pacing.record_sample(20.0);
    }
    let held = pacing.snapshot();
    assert_eq!(held.samples(), initial.samples());
    assert_close(held.average_ms, initial.average_ms);

    for _ in 0..15 {
        pacing.record_sample(20.0);
    }
    let refreshed = pacing.snapshot();
    assert!(refreshed.samples().len() > held.samples().len());
    assert!(refreshed.average_ms > held.average_ms);
}

#[test]
fn aggregate_metrics_use_a_fixed_readable_update_cadence() {
    let mut pacing = FramePacing::default();
    pacing.record_sample(10.0);
    pacing.record_sample(10.0);
    let held = pacing.snapshot();

    pacing.record_sample(30.0);
    for _ in 0..10 {
        pacing.record_sample(20.0);
    }
    assert_close(pacing.snapshot().average_ms, held.average_ms);
    pacing.record_sample(20.0);
    assert!(pacing.snapshot().average_ms > held.average_ms);
    assert_eq!(FRAME_PACING_AGGREGATE_UPDATE_INTERVAL_MS, 250);
}

#[test]
fn raw_chart_preserves_each_present_interval_and_persistent_jitter() {
    let mut pacing = FramePacing::default();
    for _ in 0..50 {
        pacing.record_sample(10.0);
        pacing.record_sample(20.0);
    }

    let snapshot = pacing.snapshot();
    let chart_min = snapshot
        .samples()
        .iter()
        .copied()
        .min_by(f32::total_cmp)
        .expect("chart minimum");
    let chart_max = snapshot
        .samples()
        .iter()
        .copied()
        .max_by(f32::total_cmp)
        .expect("chart maximum");
    assert_close(chart_min, 10.0);
    assert_close(chart_max, 20.0);
    assert_close(snapshot.jitter_ms, 10.0);
}

#[test]
fn raw_chart_keeps_the_latest_240_frames_in_order() {
    let mut samples = [0.0f32; 300];
    for (index, sample) in samples.iter_mut().enumerate() {
        *sample = (index + 1) as f32;
    }
    let mut chart = [0.0f32; FRAME_PACING_CHART_POINTS];
    let chart_count = copy_latest_frame_times(&samples, &mut chart);

    assert_eq!(chart_count, FRAME_PACING_CHART_POINTS);
    assert_close(chart[0], 61.0);
    assert_close(chart[chart_count - 1], 300.0);
}

#[test]
fn chart_scale_has_stable_budget_aware_tiers() {
    assert_close(frame_pacing_chart_scale(16.0), 35.0);
    assert_close(frame_pacing_chart_scale(33.0), 50.0);
    assert_close(frame_pacing_chart_scale(50.0), 75.0);
    assert_close(frame_pacing_chart_scale(90.0), 100.0);
    assert!(frame_pacing_chart_scale(0.0) >= FRAME_BUDGET_30_MS);
}

#[test]
fn a_single_long_hitch_is_one_cadence_bucket_event() {
    let mut pacing = FramePacing::default();
    for _ in 0..20 {
        pacing.record_sample(10.0);
    }
    pacing.record_sample(250.0);
    pacing.publish_snapshot();

    let chart = pacing.snapshot();
    assert_eq!(
        chart
            .samples()
            .iter()
            .filter(|frame_ms| **frame_ms >= 250.0)
            .count(),
        1,
        "one long frame must not be drawn as several separate hitches"
    );
    assert!(
        chart.samples().iter().all(|frame_ms| *frame_ms > 0.0),
        "time buckets without a completed frame must retain the last observed cadence"
    );
}

#[test]
fn raw_chart_preserves_short_slow_and_fast_excursions() {
    let mut pacing = FramePacing::default();
    for _ in 0..40 {
        pacing.record_sample(16.0);
    }
    pacing.record_sample(48.0);
    pacing.record_sample(7.0);
    pacing.publish_snapshot();

    let snapshot = pacing.snapshot();
    assert!(snapshot.samples().contains(&48.0));
    assert!(snapshot.samples().contains(&7.0));
    assert_close(snapshot.worst_ms, 48.0);
}

#[test]
fn stable_quantized_cadence_does_not_create_spike_events() {
    let mut pacing = FramePacing::default();
    for _ in 0..80 {
        pacing.record_sample(16.0);
        pacing.record_sample(17.0);
    }
    pacing.publish_snapshot();

    let spikes = pacing.snapshot().spikes;
    assert_eq!(spikes.total_slow, 0);
    assert_eq!(spikes.total_fast, 0);
}

#[test]
fn retained_spike_analysis_separates_direction_severity_and_periodicity() {
    let mut pacing = FramePacing::default();
    for _ in 0..40 {
        pacing.record_sample(16.0);
    }
    for _ in 0..6 {
        for _ in 0..59 {
            pacing.record_sample(16.0);
        }
        pacing.record_sample(52.0);
    }
    pacing.record_sample(6.0);
    pacing.record_sample(90.0);
    pacing.publish_snapshot();

    let spikes = pacing.snapshot().spikes;
    assert!(spikes.total_slow >= 7);
    assert!(spikes.total_fast >= 1);
    assert_eq!(
        spikes.latest.expect("latest spike").direction,
        SpikeDirection::Slow
    );
    assert!(spikes.largest_slow.expect("largest slow spike").frame_ms >= 90.0);
    assert!(spikes.largest_fast.expect("largest fast spike").frame_ms <= 6.0);
    let periodic = spikes.periodic.expect("periodic slow spikes");
    assert_eq!(periodic.direction, SpikeDirection::Slow);
    assert!((900.0..=1_100.0).contains(&periodic.interval_ms));
    assert!(periodic.repeats >= 5);
}

#[test]
fn sustained_frame_rate_shift_is_one_episode_not_one_spike_per_frame() {
    let mut pacing = FramePacing::default();
    for _ in 0..60 {
        pacing.record_sample(16.0);
    }
    for _ in 0..60 {
        pacing.record_sample(33.0);
    }
    pacing.publish_snapshot();

    let spikes = pacing.snapshot().spikes;
    assert_eq!(spikes.total_slow, 1);
    assert_eq!(pacing.spike_count, 1);
    assert!(spikes.periodic.is_none());
}

#[test]
fn rare_session_extreme_survives_spike_ring_rollover() {
    let mut pacing = FramePacing {
        baseline_ms: 16.0,
        baseline_samples: FRAME_PACING_SPIKE_WARMUP_SAMPLES,
        ..FramePacing::default()
    };
    pacing.session_elapsed_ms = 1_000.0;
    pacing.record_spike_event(90.0, 74.0);
    pacing.last_spike_direction = None;

    for index in 0..FRAME_PACING_SPIKE_MEMORY {
        pacing.session_elapsed_ms = 2_000.0 + index as f64 * 1_000.0;
        pacing.record_spike_event(30.0, 14.0);
        pacing.last_spike_direction = None;
    }

    let spikes = pacing.spike_summary();
    assert_eq!(pacing.spike_count, FRAME_PACING_SPIKE_MEMORY);
    assert!(spikes.total_slow as usize > pacing.spike_count);
    assert_eq!(
        spikes.largest_slow.expect("session slow extreme").frame_ms,
        90.0
    );
}

#[test]
fn distribution_uses_a_bounded_ten_second_time_window() {
    let mut pacing = FramePacing::default();
    for _ in 0..1_000 {
        pacing.record_sample(20.0);
    }
    pacing.publish_snapshot();

    let snapshot = pacing.snapshot();
    assert_eq!(snapshot.sample_count, 500);
    assert_close(snapshot.history_seconds, 10.0);
    assert_close(snapshot.average_ms, 20.0);
    assert_eq!(snapshot.samples().len(), FRAME_PACING_CHART_POINTS);
}

#[test]
fn ring_snapshot_is_chronological_and_fixed_to_the_latest_frames() {
    let mut pacing = FramePacing::default();
    for frame_ms in 1..=(FRAME_PACING_HISTORY + 2) {
        pacing.record_sample(frame_ms as f32);
    }

    let mut samples = [0.0; FRAME_PACING_HISTORY];
    let count = pacing.copy_chronological_samples(&mut samples);
    assert_eq!(count, FRAME_PACING_HISTORY);
    assert_close(samples[0], 3.0);
    assert_close(samples[count - 1], (FRAME_PACING_HISTORY + 2) as f32);
}

#[test]
fn invalid_samples_cannot_poison_the_timeline() {
    let mut pacing = FramePacing::default();
    pacing.record_sample(f32::NAN);
    pacing.record_sample(f32::INFINITY);
    pacing.record_sample(-1.0);
    pacing.record_sample(10.0);

    let snapshot = pacing.snapshot();
    assert_eq!(snapshot.samples(), &[10.0]);
    assert!(snapshot.fps.is_finite());
    assert!(snapshot.live_ms.is_finite());
    assert!(snapshot.average_ms.is_finite());
    assert!(snapshot.jitter_ms.is_finite());
    assert!(FRAME_BUDGET_60_MS < FRAME_BUDGET_30_MS);
}

#[test]
fn diagnostics_state_advances_session_only_on_reactivation() {
    assert_eq!(diagnostics_state_transition(0, false), None);
    let first_active = diagnostics_state_transition(0, true).expect("first activation");
    assert_eq!(first_active & MENU_DIAGNOSTICS_ACTIVE_BIT, 1);
    assert_eq!(first_active / MENU_DIAGNOSTICS_SESSION_INCREMENT, 1);
    assert_eq!(diagnostics_state_transition(first_active, true), None);

    let inactive = diagnostics_state_transition(first_active, false).expect("deactivation");
    assert_eq!(inactive & MENU_DIAGNOSTICS_ACTIVE_BIT, 0);
    let second_active = diagnostics_state_transition(inactive, true).expect("second activation");
    assert_eq!(second_active / MENU_DIAGNOSTICS_SESSION_INCREMENT, 2);
}

#[test]
fn diagnostics_collection_follows_the_diagnostics_tab_only() {
    assert!(!diagnostics_should_be_active(
        true,
        true,
        MenuTab::Configuration,
        true,
    ));
    assert!(diagnostics_should_be_active(
        true,
        true,
        MenuTab::Diagnostics,
        true,
    ));
    assert!(!diagnostics_should_be_active(
        false,
        true,
        MenuTab::Diagnostics,
        true,
    ));
    assert!(!diagnostics_should_be_active(
        true,
        false,
        MenuTab::Diagnostics,
        true,
    ));
    assert!(!diagnostics_should_be_active(
        true,
        true,
        MenuTab::Diagnostics,
        false,
    ));
}

#[test]
fn present_intervals_are_collected_without_a_menu_gate() {
    let mut pacing = FramePacing::default();
    let frame_ms = present_interval_ms(1_000, 1, Some(1_010), 2, true, 1_000)
        .expect("interval")
        .expect("valid interval");
    pacing.capture_sample(frame_ms);
    pacing.publish_snapshot();

    assert_eq!(pacing.snapshot().samples(), &[10.0]);
}

#[test]
fn skipped_present_callback_cannot_become_a_fake_long_frame() {
    assert_close(
        present_interval_ms(1_000, 10, Some(1_016), 11, true, 1_000)
            .expect("interval")
            .expect("valid interval"),
        16.0,
    );
    assert_eq!(
        present_interval_ms(1_016, 11, Some(1_048), 13, true, 1_000),
        Some(Err(()))
    );
    assert_close(
        present_interval_ms(1_048, 13, Some(1_064), 14, true, 1_000)
            .expect("interval")
            .expect("valid interval"),
        16.0,
    );
}

#[test]
fn consecutive_presentation_callbacks_reconstruct_exact_interval_metrics() {
    let mut pacing = FramePacing::default();
    for (previous, previous_epoch, current, current_epoch) in [
        (1_000, 30, 1_010, 31),
        (1_010, 31, 1_030, 32),
        (1_030, 32, 1_035, 33),
    ] {
        let frame_ms = present_interval_ms(
            previous,
            previous_epoch,
            Some(current),
            current_epoch,
            true,
            1_000,
        )
        .expect("interval")
        .expect("valid interval");
        pacing.record_sample(frame_ms);
    }
    pacing.publish_snapshot();

    let mut raw = [0.0; FRAME_PACING_HISTORY];
    let raw_count = pacing.copy_chronological_samples(&mut raw);
    assert_eq!(raw_count, 3);
    for (actual, expected) in raw[..raw_count].iter().zip([10.0, 20.0, 5.0]) {
        assert_close(*actual, expected);
    }

    let snapshot = pacing.snapshot();
    assert_eq!(snapshot.sample_count, 3);
    assert_eq!(snapshot._rejected_intervals, 0);
    assert_close(snapshot.average_ms, 35.0 / 3.0);
    assert_close(snapshot.p50_ms, 10.0);
    assert_close(snapshot.p95_ms, 20.0);
    assert_close(snapshot.p99_ms, 20.0);
    assert_close(snapshot.worst_ms, 20.0);
    assert_close(snapshot.jitter_ms, 15.0);
}

#[test]
fn a_discontinuous_presentation_origin_cannot_leak_into_the_next_interval() {
    assert_eq!(
        present_interval_ms(1_000, 20, Some(1_016), 21, false, 1_000),
        Some(Err(()))
    );
    assert_eq!(
        present_interval_ms(0, 21, Some(1_080), 23, true, 1_000),
        None,
        "the successful callback after a failure only establishes an origin"
    );
    assert_close(
        present_interval_ms(1_080, 23, Some(1_096), 24, true, 1_000)
            .expect("interval")
            .expect("valid interval"),
        16.0,
    );
}

#[test]
fn diagnostics_storage_and_snapshot_work_have_fixed_small_bounds() {
    assert_eq!(FRAME_PACING_HISTORY, 2_048);
    assert_eq!(FRAME_PACING_CHART_POINTS, 240);
    assert_eq!(super::FRAME_PACING_SPIKE_MEMORY, 64);
    assert_eq!(super::FRAME_PACING_HISTOGRAM_BINS, 4_096);
    assert!(std::mem::size_of::<FramePacing>() <= 16 * 1024);
}

#[test]
fn production_frame_delta_is_independent_of_menu_diagnostics() {
    let mut timing = PresentFrameTiming::default();
    let start = Instant::now();
    timing.record_frame_at(start, 40, true);
    timing.record_frame_at(start + Duration::from_millis(20), 41, true);
    assert_close(timing.frame_seconds(), 0.020);

    timing.record_frame_at(start + Duration::from_millis(30), 42, false);
    assert_close(timing.frame_seconds(), 1.0 / 60.0);
}

#[test]
fn production_frame_delta_rejects_a_missing_present_callback() {
    let mut timing = PresentFrameTiming::default();
    let start = Instant::now();
    timing.record_frame_at(start, 100, true);
    timing.record_frame_at(start + Duration::from_millis(20), 101, true);
    assert_close(timing.frame_seconds(), 0.020);

    timing.record_frame_at(start + Duration::from_millis(70), 103, true);
    assert_close(timing.frame_seconds(), 1.0 / 60.0);

    timing.record_frame_at(start + Duration::from_millis(90), 104, true);
    assert_close(timing.frame_seconds(), 0.020);
}

#[test]
fn production_frame_sample_marks_only_consecutive_present_epochs_continuous() {
    let mut timing = PresentFrameTiming::default();
    let start = Instant::now();
    assert!(!timing.sample().continuous);

    timing.record_frame_at(start, 10, true);
    assert!(!timing.sample().continuous);
    timing.record_frame_at(start + Duration::from_millis(16), 11, true);
    let sample = timing.sample();
    assert!(sample.continuous);
    assert_close(sample.seconds, 0.016);

    timing.record_frame_at(start + Duration::from_millis(48), 13, true);
    assert!(!timing.sample().continuous);
    timing.record_frame_at(start + Duration::from_millis(64), 14, true);
    assert!(timing.sample().continuous);
}

#[test]
fn adaptive_present_timing_has_exact_zero_work_gates() {
    let mut config = crate::config::GraphicsMenuConfig::default();
    assert!(adaptive_tone_timing_needed(&config));

    config.adaptive_tone.auto_exposure_enabled = true;
    config.adaptive_tone.exposure_range_ev = 0.0;
    config.adaptive_tone.tone_mapper_mode = crate::config::ToneMapperMode::Off;
    assert!(!adaptive_tone_timing_needed(&config));

    config.adaptive_tone.tone_mapper_mode = crate::config::ToneMapperMode::Automatic;
    assert!(adaptive_tone_timing_needed(&config));
    config.adaptive_tone.tone_mapper_strength = 0.0;
    assert!(!adaptive_tone_timing_needed(&config));

    config.adaptive_tone.tone_mapper_strength = 0.65;
    config.embedded_effects.color_grade.strength = 0.0;
    assert!(adaptive_tone_timing_needed(&config));
    config.screen_space_shaders = false;
    assert!(!adaptive_tone_timing_needed(&config));
}

#[test]
fn failed_optional_dxvk_identity_never_labels_d3d9_compatibility_as_physical() {
    use libpsycho::hardware::{
        D3d9Capabilities, D3d9DeviceKind, D3d9DeviceProfile, D3d9DeviceProfileReport,
        D3d9FeatureFlags, D3d9FormatFeatures, GpuIdentity, ShaderModel,
    };

    let diagnostics = Ok(D3d9DeviceProfileReport {
        profile: D3d9DeviceProfile {
            adapter_ordinal: 0,
            device_kind: D3d9DeviceKind::Hardware,
            behavior_flags: 0,
            identity: GpuIdentity {
                description: "Spoofable D3D9 adapter".to_owned(),
                driver: "d3d9.dll".to_owned(),
                device_name: r"\\.\DISPLAY1".to_owned(),
                driver_version: 0,
                vendor_id: 0x1002,
                device_id: 0x73df,
                subsystem_id: 0,
                revision: 0,
                device_identifier: 0,
                whql_level: 0,
            },
            dxvk_physical_identity: None,
            capabilities: D3d9Capabilities {
                features: D3d9FeatureFlags::empty(),
                max_texture_width: 0,
                max_texture_height: 0,
                max_volume_extent: 0,
                max_anisotropy: 0,
                max_simultaneous_render_targets: 0,
                max_simultaneous_textures: 0,
                max_texture_blend_stages: 0,
                max_vertex_streams: 0,
                max_vertex_stream_stride: 0,
                vertex_shader_model: ShaderModel { major: 0, minor: 0 },
                pixel_shader_model: ShaderModel { major: 0, minor: 0 },
                max_vertex_shader_constants: 0,
            },
            format_features: D3d9FormatFeatures::empty(),
            approximate_available_texture_memory_bytes: 0,
        },
        dxvk_physical_identity_issue: Some("injected interop failure".to_owned()),
    });

    let (title, detail, accent) = gpu_diagnostics_card(Some(&diagnostics));
    assert_eq!(title, "Physical GPU unavailable");
    assert!(detail.contains("D3D9 compatibility fallback"));
    assert_eq!(accent, super::MENU_WARN_TEXT);
}

#[test]
fn autosave_preserves_the_requested_provider_during_a_startup_fallback() {
    use crate::config::{DepthProviderConfig, GraphicsMenuConfig};

    let mut live = GraphicsMenuConfig::default();
    live.depth_provider = DepthProviderConfig::DepthResolve;
    let persisted = persistence_menu_config(live, Some(DepthProviderConfig::FalloutNewVegas));
    assert_eq!(
        persisted.depth_provider,
        DepthProviderConfig::FalloutNewVegas
    );
    assert_eq!(live.depth_provider, DepthProviderConfig::DepthResolve);
}

#[test]
fn compatibility_runtime_summary_separates_proton_wine_and_windows() {
    use libpsycho::hardware::{CompatibilityRuntime, RuntimeInfo, WineInfo};

    let proton = RuntimeInfo {
        compatibility: CompatibilityRuntime::Proton,
        wine: Some(WineInfo {
            version: Some("10.0".to_owned()),
            build_id: Some("proton-build".to_owned()),
            host_system: Some("Linux".to_owned()),
            host_release: Some("6.14".to_owned()),
        }),
        steam_compat_data_path_present: true,
        steam_app_id: Some("22380".to_owned()),
    };
    assert_eq!(super::environment_runtime_label(&proton), "Proton");
    assert_eq!(
        super::environment_runtime_card_detail(&proton),
        "Wine 10.0 // Linux 6.14"
    );

    let wine = RuntimeInfo {
        compatibility: CompatibilityRuntime::Wine,
        wine: Some(WineInfo {
            version: None,
            build_id: None,
            host_system: Some("FreeBSD".to_owned()),
            host_release: None,
        }),
        steam_compat_data_path_present: false,
        steam_app_id: None,
    };
    assert_eq!(super::environment_runtime_label(&wine), "Wine");
    assert_eq!(
        super::environment_runtime_card_detail(&wine),
        "Wine version unavailable // FreeBSD"
    );

    let windows = RuntimeInfo {
        compatibility: CompatibilityRuntime::NativeWindows,
        wine: None,
        steam_compat_data_path_present: false,
        steam_app_id: None,
    };
    assert_eq!(super::environment_runtime_label(&windows), "Native Windows");
    assert_eq!(
        super::environment_runtime_card_detail(&windows),
        "Native runtime"
    );
}

#[test]
fn every_effect_badge_uses_one_separator_space() {
    for (status, expected) in [
        ("ON", "[ON] Effect Name##effect"),
        ("OFF", "[OFF] Effect Name##effect"),
        ("ERR", "[ERR] Effect Name##effect"),
    ] {
        assert_eq!(
            super::feature_list_label("  Effect Name  ", "effect", status),
            expected
        );
    }
}

/// The first-person motion-blur color copy reuses the established FP16
/// world-color owner instead of the LDR scene-post graph slot. This
/// executes the real target-creation path on a device with an FP16 world
/// description and verifies the allocated slot, format, and identity: the
/// old shared-slot defect recreated a 3440x1440 texture every frame.
#[test]
fn first_person_motion_blur_cannot_ping_pong_the_scene_post_target_format() {
    let owner = motion_blur_target_test_device();
    let device = owner.as_ref();
    let mut runtime = ScreenShaderRuntime::default();
    runtime.device_ptr = device.as_raw() as usize;

    let world = device
        .create_render_target_texture(8, 8, D3DFMT_A16B16G16R16F)
        .unwrap();
    let world_surface = world.surface_level(0).unwrap();
    let world_desc = world_surface.desc().unwrap();

    runtime
        .ensure_first_person_motion_blur_color_copy(&device, &world_desc)
        .unwrap();
    let copy = runtime.world_color_copy.as_ref().expect("world color copy");
    assert!(
        copy.matches(&world_desc),
        "first-person motion blur must reuse the FP16 world-color owner"
    );
    let allocated = copy.sampleable().as_raw();
    // The LDR scene-post slot and every other phase slot must stay empty.
    assert!(runtime.scene_post_color_copy.is_none());
    assert!(runtime.scene_pre_color_copy.is_none());
    assert!(runtime.final_color_copy.is_none());

    // A second call with the same description must not recreate the
    // texture: the ping-pong defect allocated a fresh copy every frame.
    runtime
        .ensure_first_person_motion_blur_color_copy(&device, &world_desc)
        .unwrap();
    assert_eq!(
        runtime
            .world_color_copy
            .as_ref()
            .unwrap()
            .sampleable()
            .as_raw(),
        allocated,
        "first-person motion blur recreated the color copy for a matching frame"
    );
}

fn motion_blur_target_test_device() -> Device9 {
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
