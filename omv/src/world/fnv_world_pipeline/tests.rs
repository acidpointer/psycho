#[test]
fn reliability_dump_requires_debug_logging() {
    let Some(_workspace) = crate::test_workspace::isolated(
        "fnv_world_pipeline::tests::reliability_dump_requires_debug_logging",
    ) else {
        return;
    };
    libpsycho::logger::Logger::new()
        .with_file_rotating("world-log.log")
        .with_level(log::LevelFilter::Debug)
        .init()
        .unwrap();
    log::set_max_level(log::LevelFilter::Info);
    super::PRIMARY_ATTEMPTS.store(1, std::sync::atomic::Ordering::Relaxed);
    super::PRESENTS.store(599, std::sync::atomic::Ordering::Relaxed);
    super::finish_present(1);
    log::info!("end normal logging");
    log::set_max_level(log::LevelFilter::Debug);
    super::PRESENTS.store(1199, std::sync::atomic::Ordering::Relaxed);
    super::finish_present(2);
    libpsycho::logger::Logger::shutdown();
    let text = std::fs::read_to_string("world-log.log").unwrap();
    let (normal, debug) = text.split_once("end normal logging").unwrap();
    assert!(!normal.contains("Reliability:"), "{normal}");
    assert!(debug.contains("Reliability:"), "{debug}");
}

#[test]
fn directional_lighting_only_requests_world_shadow_maps_for_explicit_cascades() {
    let mut menu = crate::config::GraphicsMenuConfig::default();
    // Shipped screen-space occlusion must not force the cascade producer.
    assert_eq!(
        super::WorldEffectsConfig::from_menu(menu).requirements() & (1 << 3),
        0
    );
    menu.embedded_effects
        .volumetric_lighting
        .directional_occlusion = crate::config::DirectionalOcclusionSource::Cascades;
    assert_ne!(
        super::WorldEffectsConfig::from_menu(menu).requirements() & (1 << 3),
        0
    );
    // A fog-only medium still activates cascades when the user opts in.
    menu.embedded_effects.volumetric_lighting.medium_density = 0.0;
    menu.embedded_effects.volumetric_fog.density = 0.00001;
    assert_ne!(
        super::WorldEffectsConfig::from_menu(menu).requirements() & (1 << 3),
        0
    );
    menu.embedded_effects.volumetric_lighting.enabled = false;
    assert_eq!(
        super::WorldEffectsConfig::from_menu(menu).requirements() & (1 << 3),
        0
    );
}

#[test]
fn volumetric_lighting_defaults_to_screen_space_without_the_cascade_producer() {
    // The shipped directional volumetric light must not force the native
    // four-cascade EVSM producer on its own. Only an explicit world-cascade
    // occlusion choice may set the directional world-shadow requirement.
    let menu = crate::config::GraphicsMenuConfig::default();
    assert_eq!(
        super::WorldEffectsConfig::from_menu(menu).requirements() & (1 << 3),
        0,
        "default volumetric lighting must not request the cascade producer"
    );
}

use super::{
    CONFIG_GENERATION, CONFIG_MAILBOX, EpochState, FnvWorldPipelineRuntime,
    TemporalProjectionOverride, WorldEffectsConfig, publish_config, record_pre_alpha_outcome,
    reliability_activity_present, retry_target_matches, temporal_jitter_pixels,
};
use crate::{
    backend::{CameraFrame, CameraTransformFrame, DepthProvider, ProviderMarkerCounters},
    config::GraphicsMenuConfig,
    effects::{atmosphere::AtmosphereDrawOutcome, temporal_aa::TargetDescription},
};
use libpsycho::os::windows::directx9::D3DFMT_A8R8G8B8;
use std::sync::atomic::Ordering;

#[test]
fn prepared_shadow_color_survives_atmosphere_input_selection() {
    use libpsycho::os::windows::{
        directx9::{D3DCLEAR_TARGET, D3DDEVTYPE_HAL, D3DFMT_A16B16G16R16F, create_direct3d9},
        winapi::get_desktop_window,
    };
    let owner = create_direct3d9()
        .unwrap()
        .create_windowed_device(get_desktop_window().unwrap(), 16, 12, D3DDEVTYPE_HAL)
        .unwrap();
    let device = owner.as_ref();
    let native = device
        .create_render_target_texture(16, 12, D3DFMT_A16B16G16R16F)
        .unwrap();
    let native_surface = native.surface_level(0).unwrap();
    let desc = native_surface.desc().unwrap();
    let scratch = super::WorldColorCopy::create(&device, &desc).unwrap();
    let clear = |surface, color| {
        device.set_render_target(0, surface).unwrap();
        device
            .clear_attachments(D3DCLEAR_TARGET as u32, color, 1.0, 0)
            .unwrap();
    };
    clear(&scratch.surface, 0x80_2080ff);
    clear(&native_surface, 0x40_ffffff);
    let readback = device
        .create_system_memory_surface(desc.Width, desc.Height, desc.Format)
        .unwrap();
    let read = |surface: &libpsycho::os::windows::directx9::Surface9| {
        device.copy_render_target_data(surface, &readback).unwrap();
        readback.read_rgba16f().unwrap()
    };
    let shadowed = read(&scratch.surface);
    let native_before = read(&native_surface);
    let mut runtime = FnvWorldPipelineRuntime {
        world_color: Some(scratch.clone()),
        ..Default::default()
    };
    runtime
        .ensure_atmosphere_color(&device, &native_surface, &desc, Some(&scratch))
        .unwrap();
    assert_eq!(read(&scratch.surface), shadowed);
    assert_eq!(read(&native_surface), native_before);
    let target = native_surface.as_raw() as usize;
    scratch
        .commit_if_bound(&device, scratch.surface.as_raw() as usize)
        .unwrap();
    assert_eq!(read(&native_surface), native_before);
    scratch.commit_if_bound(&device, target).unwrap();
    assert_eq!(
        read(&native_surface),
        shadowed,
        "skipping atmosphere must preserve opaque shadows and alpha"
    );
}

#[test]
fn a_busy_local_light_owner_retains_the_last_complete_epoch_within_its_grace() {
    use crate::fnv_local_lights::PublishedEpochAccess;
    // A two-increment-old epoch is stale on an ordinary read.
    assert!(!super::local_epoch_retained(
        true,
        2,
        PublishedEpochAccess::Empty
    ));
    assert!(!super::local_epoch_retained(
        true,
        2,
        PublishedEpochAccess::Ready
    ));
    // A busy producer or publication owner preserves the last complete
    // epoch instead of popping every visible local light.
    assert!(super::local_epoch_retained(
        true,
        2,
        PublishedEpochAccess::Busy
    ));
    assert!(super::local_epoch_retained(
        true,
        super::LOCAL_LIGHT_EPOCH_BUSY_GRACE,
        PublishedEpochAccess::Busy
    ));
    // The grace is bounded and never crosses a device change.
    assert!(!super::local_epoch_retained(
        true,
        super::LOCAL_LIGHT_EPOCH_BUSY_GRACE + 1,
        PublishedEpochAccess::Busy
    ));
    assert!(!super::local_epoch_retained(
        false,
        1,
        PublishedEpochAccess::Busy
    ));
    // A missing/stale producer observation gets a slightly wider bounded
    // hold so one missed transaction cannot blank every volume.
    assert!(super::local_epoch_retained(
        true,
        2,
        PublishedEpochAccess::Unavailable
    ));
    assert!(super::local_epoch_retained(
        true,
        super::LOCAL_LIGHT_EPOCH_UNAVAILABLE_GRACE,
        PublishedEpochAccess::Unavailable
    ));
    assert!(!super::local_epoch_retained(
        true,
        super::LOCAL_LIGHT_EPOCH_UNAVAILABLE_GRACE + 1,
        PublishedEpochAccess::Unavailable
    ));
    assert!(!super::local_epoch_retained(
        false,
        1,
        PublishedEpochAccess::Unavailable
    ));
}

#[test]
fn production_atmosphere_defaults_request_coherent_world_inputs() {
    let config = WorldEffectsConfig::from_menu(GraphicsMenuConfig::default());
    assert!(config.requires_world_depth());
    assert!(config.requires_world_color());
}

#[test]
fn production_fog_requests_coherent_depth_and_color() {
    let mut menu = GraphicsMenuConfig::default();
    menu.depth_provider = crate::config::DepthProviderConfig::FalloutNewVegas;
    menu.embedded_effects.volumetric_fog.enabled = true;
    let config = WorldEffectsConfig::from_menu(menu);
    assert_eq!(config.depth_provider, DepthProvider::FalloutNewVegas);
    assert!(config.requires_world_depth());
    assert!(config.requires_world_color());
}

#[test]
fn production_lighting_requests_coherent_depth_and_color() {
    let mut menu = GraphicsMenuConfig::default();
    menu.depth_provider = crate::config::DepthProviderConfig::FalloutNewVegas;
    menu.embedded_effects.volumetric_fog.enabled = false;
    menu.embedded_effects.volumetric_lighting.enabled = true;
    let config = WorldEffectsConfig::from_menu(menu);
    assert_eq!(config.depth_provider, DepthProvider::FalloutNewVegas);
    assert!(config.requires_world_depth());
    assert!(config.requires_world_color());
}

#[test]
fn external_provider_supplies_world_effects_and_temporal_inputs() {
    let mut menu = GraphicsMenuConfig::default();
    menu.depth_provider = crate::config::DepthProviderConfig::DepthResolve;
    menu.embedded_effects.temporal_aa.enabled = true;
    let config = WorldEffectsConfig::from_menu(menu);

    assert_eq!(config.depth_provider, DepthProvider::DepthResolve);
    assert!(config.temporal_aa_enabled());
    assert!(config.requires_world_depth());
    assert!(config.requires_world_color());
}

#[test]
fn provider_handoff_invalidates_the_in_progress_render_epoch() {
    let mut runtime = FnvWorldPipelineRuntime::default();
    runtime.config.depth_provider = DepthProvider::FalloutNewVegas;
    runtime.epoch.epoch = 17;
    runtime.epoch.target = 0x1234;

    runtime.synchronize_depth_provider(DepthProvider::DepthResolve);

    assert_eq!(runtime.config.depth_provider, DepthProvider::DepthResolve);
    assert_eq!(runtime.epoch.epoch, 0);
    assert_eq!(runtime.epoch.target, 0);

    // Re-observing the same provider is not a handoff and must not discard
    // work already started for the current producer.
    runtime.epoch.epoch = 18;
    runtime.synchronize_depth_provider(DepthProvider::DepthResolve);
    assert_eq!(runtime.epoch.epoch, 18);
}

#[test]
fn reliability_log_remains_active_for_physical_markers_without_world_effects() {
    assert!(!reliability_activity_present(
        0,
        ProviderMarkerCounters::default()
    ));
    assert!(reliability_activity_present(
        0,
        ProviderMarkerCounters {
            external_allowed: 1,
            ..ProviderMarkerCounters::default()
        }
    ));
    assert!(reliability_activity_present(
        1,
        ProviderMarkerCounters::default()
    ));
}

#[test]
fn local_lights_request_world_inputs_without_directional_sun_lighting() {
    let mut menu = GraphicsMenuConfig::default();
    menu.depth_provider = crate::config::DepthProviderConfig::FalloutNewVegas;
    menu.embedded_effects.volumetric_lighting.enabled = false;
    menu.embedded_effects
        .volumetric_lighting
        .local_lights_enabled = true;
    let config = WorldEffectsConfig::from_menu(menu);

    assert!(config.requires_world_depth());
    assert!(config.requires_world_color());
}

#[test]
fn temporal_jitter_is_bounded_and_covers_every_quadrant() {
    let samples: Vec<[f32; 2]> = (1..=32)
        .map(|index| temporal_jitter_pixels(index, 1.0))
        .collect();
    assert!(
        samples.iter().all(|sample| {
            (-0.5..=0.5).contains(&sample[0]) && (-0.5..=0.5).contains(&sample[1])
        })
    );
    // The R2 sequence carries no directional bias at longer prefixes.
    let long: Vec<[f32; 2]> = (1..=256)
        .map(|index| temporal_jitter_pixels(index, 1.0))
        .collect();
    let sum = long.iter().fold([0.0f32; 2], |acc, sample| {
        [acc[0] + sample[0], acc[1] + sample[1]]
    });
    let mean = [sum[0] / long.len() as f32, sum[1] / long.len() as f32];
    assert!(
        mean[0].abs() < 0.02 && mean[1].abs() < 0.02,
        "jitter carries a directional bias: {mean:?}"
    );
    for (positive_x, positive_y) in [(true, true), (true, false), (false, true), (false, false)] {
        assert!(
            samples
                .iter()
                .any(|sample| (sample[0] >= 0.0) == positive_x && (sample[1] >= 0.0) == positive_y),
            "subpixel quadrant {positive_x},{positive_y} is never sampled"
        );
    }
    // A zero or non-finite scale degrades to a centered no-op rather than
    // poisoning the projection jitter.
    assert_eq!(temporal_jitter_pixels(7, 0.0), [0.0, 0.0]);
    assert!(
        temporal_jitter_pixels(7, f32::NAN)
            .iter()
            .all(|value| *value == 0.0)
    );
}

#[test]
fn idle_master_releases_unused_atmosphere_light_capture() {
    let Some(_workspace) = crate::test_workspace::isolated(
        "fnv_world_pipeline::tests::idle_master_releases_unused_atmosphere_light_capture",
    ) else {
        return;
    };
    let mut menu = GraphicsMenuConfig::default();
    menu.screen_space_shaders = true;
    menu.depth_provider = DepthProvider::FalloutNewVegas.config();
    menu.embedded_effects.volumetric_fog.enabled = false;
    menu.embedded_effects.volumetric_lighting.enabled = false;
    menu.embedded_effects
        .volumetric_lighting
        .local_lights_enabled = true;
    let capture = |menu| {
        assert!(publish_config(menu));
        crate::fnv_local_lights::atmosphere_capture_enabled()
    };
    assert!(capture(menu));
    menu.embedded_effects
        .volumetric_lighting
        .local_lights_intensity = 0.0;
    assert!(!capture(menu));
    menu.embedded_effects
        .volumetric_lighting
        .local_lights_intensity = 1.0;
    menu.embedded_effects.volumetric_lighting.medium_density = 0.0;
    assert!(!capture(menu));
    menu.embedded_effects.volumetric_fog.enabled = true;
    menu.embedded_effects.volumetric_fog.density = 0.00001;
    assert!(capture(menu));
    menu.screen_space_shaders = false;
    assert!(!capture(menu));
}

#[test]
fn busy_config_mailbox_keeps_the_last_complete_generation() {
    let mailbox = CONFIG_MAILBOX.try_lock().expect("config mailbox");
    let generation = CONFIG_GENERATION.load(Ordering::Acquire);
    assert!(!publish_config(GraphicsMenuConfig::default()));
    assert_eq!(CONFIG_GENERATION.load(Ordering::Acquire), generation);
    drop(mailbox);
    assert!(publish_config(GraphicsMenuConfig::default()));
    assert_ne!(CONFIG_GENERATION.load(Ordering::Acquire), generation);
}

#[test]
fn retry_requires_the_same_epoch_and_exact_world_target() {
    assert!(retry_target_matches(7, 7, 0x1234, 0x1234, 0x1234));
    assert!(!retry_target_matches(7, 6, 0x1234, 0x1234, 0x1234));
    assert!(!retry_target_matches(7, 7, 0x1234, 0x5678, 0x1234));
    assert!(!retry_target_matches(7, 7, 0x1234, 0x1234, 0x5678));
    assert!(!retry_target_matches(7, 7, 0, 0, 0));
}

#[test]
fn jittered_projection_survives_camera_restore_for_the_exact_retry_transaction() {
    let target = TargetDescription {
        width: 1920,
        height: 1080,
        format: D3DFMT_A8R8G8B8,
    };
    let restored_camera = CameraFrame {
        near_z: 5.0,
        far_z: 1000.0,
        aspect_ratio: 16.0 / 9.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5,
        frustum_top: 0.5,
        world_transform: CameraTransformFrame {
            rotation: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
            translation: [0.0; 3],
            scale: 1.0,
            available: true,
        },
        available: true,
    };
    let jittered_camera = restored_camera
        .with_pixel_jitter([0.5, -0.25], target.width, target.height)
        .expect("valid jittered projection");
    let projection = TemporalProjectionOverride {
        epoch: 7,
        target_surface: 0x1234,
        target,
        rendered_camera: jittered_camera,
        output_camera: restored_camera,
    };

    let retry_cameras = projection
        .cameras_for(7, 0x1234, target)
        .expect("matching retry projection");
    assert_eq!(
        retry_cameras.rendered.frustum_left,
        jittered_camera.frustum_left
    );
    assert_eq!(
        retry_cameras.output.frustum_left,
        restored_camera.frustum_left
    );
    assert_ne!(
        retry_cameras.rendered.frustum_left,
        retry_cameras.output.frustum_left
    );
    let shadow_camera = projection
        .shadow_generation_camera(7, jittered_camera)
        .expect("matching shadow generation epoch");
    assert_eq!(shadow_camera.frustum_left, restored_camera.frustum_left);
    assert_ne!(shadow_camera.frustum_left, jittered_camera.frustum_left);
    let shadow_depth_camera = projection
        .shadow_depth_camera(7, 0x1234, target, jittered_camera)
        .expect("depth-producing shadow camera");
    assert_eq!(
        shadow_depth_camera.frustum_left,
        jittered_camera.frustum_left
    );
    assert_ne!(
        shadow_depth_camera.frustum_left,
        restored_camera.frustum_left
    );
    // A view-space point on the optical axis is rasterized at this U by
    // the off-centre camera. Reconstructing the same depth sample through
    // the restored camera displaces the point laterally, so its shadow
    // appears to chase the camera. The routed camera reconstructs the
    // original point exactly; this is the numerical regression, while the
    // field assertions above diagnose which transaction was selected.
    let rendered_u = -jittered_camera.frustum_left
        / (jittered_camera.frustum_right - jittered_camera.frustum_left);
    let reconstruct_x = |camera: CameraFrame, depth: f32| {
        (camera.frustum_left + (camera.frustum_right - camera.frustum_left) * rendered_u) * depth
    };
    assert!(reconstruct_x(shadow_depth_camera, 500.0).abs() < 1.0e-5);
    assert!(
        reconstruct_x(restored_camera, 500.0).abs() > 0.1,
        "negative control did not expose restored-camera depth drift"
    );
    assert!(
        projection
            .shadow_generation_camera(8, jittered_camera)
            .is_none()
    );
    assert!(
        projection
            .shadow_depth_camera(8, 0x1234, target, jittered_camera)
            .is_none()
    );
    assert!(projection.cameras_for(8, 0x1234, target).is_none());
    assert!(projection.cameras_for(7, 0x5678, target).is_none());
    assert!(
        projection
            .cameras_for(
                7,
                0x1234,
                TargetDescription {
                    width: 1280,
                    ..target
                },
            )
            .is_none()
    );
}

#[test]
fn shadow_projection_keeps_the_depth_lens_but_uses_the_live_native_pose() {
    let target = TargetDescription {
        width: 1920,
        height: 1080,
        format: D3DFMT_A8R8G8B8,
    };
    let captured = CameraFrame {
        near_z: 5.0,
        far_z: 1000.0,
        aspect_ratio: 16.0 / 9.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5,
        frustum_top: 0.5,
        world_transform: CameraTransformFrame {
            rotation: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
            translation: [100.0, 200.0, 300.0],
            scale: 1.0,
            available: true,
        },
        available: true,
    };
    let rendered = captured
        .with_pixel_jitter([0.5, -0.25], target.width, target.height)
        .expect("valid rendered lens");
    let live_output = CameraFrame {
        far_z: 900.0,
        frustum_left: -1.2,
        frustum_right: 1.2,
        frustum_bottom: -0.6,
        frustum_top: 0.6,
        world_transform: CameraTransformFrame {
            translation: [104.0, 198.0, 301.0],
            ..captured.world_transform
        },
        ..captured
    };
    let live = live_output
        .with_pixel_jitter([0.5, -0.25], target.width, target.height)
        .expect("valid current rendered lens");
    let projection = TemporalProjectionOverride {
        epoch: 7,
        target_surface: 0x1234,
        target,
        rendered_camera: rendered,
        output_camera: captured,
    };

    let depth_camera = projection
        .shadow_depth_camera(7, 0x1234, target, live)
        .expect("matching depth transaction");
    assert_eq!(
        depth_camera.frustum_left, rendered.frustum_left,
        "depth reconstruction must retain the lens which rasterized the depth surface"
    );
    assert_eq!(depth_camera.far_z, rendered.far_z);
    assert_ne!(
        depth_camera.frustum_left, live.frustum_left,
        "a later effect's live lens must not be attached to already-rasterized depth"
    );
    assert_eq!(
        depth_camera.world_transform.translation, live.world_transform.translation,
        "the pre-world TAA snapshot must not make depth reconstruction trail the live native pose"
    );
    let generation_camera = projection
        .shadow_generation_camera(7, live)
        .expect("matching generation transaction");
    assert_eq!(
        generation_camera.frustum_left, captured.frustum_left,
        "shadow generation must retain the current transaction's unjittered output lens"
    );
    assert_eq!(generation_camera.far_z, captured.far_z);
    assert_ne!(
        generation_camera.frustum_left, live_output.frustum_left,
        "a nested effect's lens must not move the shadow projection"
    );
    assert_eq!(
        generation_camera.world_transform.translation, live.world_transform.translation,
        "the unjittered cascade lens and live native pose are one current producer camera"
    );
}

#[test]
fn skipped_pre_alpha_attempt_remains_eligible_for_complete_world_fallback() {
    let mut epoch = EpochState::default();
    record_pre_alpha_outcome(&mut epoch, AtmosphereDrawOutcome::Skipped);

    assert!(!epoch.atmosphere_complete);
    assert!(!epoch.atmosphere_drew);

    record_pre_alpha_outcome(&mut epoch, AtmosphereDrawOutcome::NoVisibleContribution);
    assert!(epoch.atmosphere_complete);
    assert!(!epoch.atmosphere_drew);

    record_pre_alpha_outcome(&mut epoch, AtmosphereDrawOutcome::ComposedWithLighting);
    assert!(epoch.atmosphere_complete);
    assert!(epoch.atmosphere_drew);
}
