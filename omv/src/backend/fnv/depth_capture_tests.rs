use libpsycho::os::windows::{
    directx9::{
        D3DDEVTYPE_HAL, D3DDEVTYPE_NULLREF, D3DFMT_A8R8G8B8, D3DFMT_D15S1, D3DFMT_D16,
        D3DFMT_D24S8, D3DFMT_D32, D3DSURFACE_DESC, Device9, create_direct3d9,
    },
    winapi::{get_active_window, get_desktop_window, get_foreground_window},
};

use super::{
    AlphaCoverageMode, D3DERR_NOTAVAILABLE_CODE, DepthProjectionFrame, DepthResolveRouteKind,
    DepthResolveSlot, DepthResolveStage, FnvDepthResolve, FnvDepthTarget,
    NVAPI_UNREGISTERED_RESOURCE, ResolvedDepthCapture, alpha_coverage_mode_from_raw,
    decode_third_person_view, nvapi_depth_copy_needs_registration, nvapi_stage_uses_alias,
    resz_failure_requires_fallback, sampled_depth_bits, select_depth_resolve_route,
    underwater_frame_for_publication,
};

const TEMPORAL_TEST_SIZE: u32 = 64;

fn raster_device() -> Device9 {
    let window = [
        get_active_window(),
        get_foreground_window(),
        get_desktop_window().unwrap_or(std::ptr::null_mut()),
    ]
    .into_iter()
    .find(|window| !window.is_null())
    .expect("Wine must expose a window for TAA depth validation");
    let direct3d = create_direct3d9().expect("D3D9 runtime");
    direct3d
        .create_windowed_device(
            window,
            TEMPORAL_TEST_SIZE,
            TEMPORAL_TEST_SIZE,
            D3DDEVTYPE_HAL,
        )
        .or_else(|_| {
            direct3d.create_windowed_device(
                window,
                TEMPORAL_TEST_SIZE,
                TEMPORAL_TEST_SIZE,
                D3DDEVTYPE_NULLREF,
            )
        })
        .expect("HAL or NULLREF D3D9 device")
}

fn capture(texture_ptr: usize, frame_epoch: u64, width: u32, height: u32) -> ResolvedDepthCapture {
    ResolvedDepthCapture {
        texture_ptr,
        projection: DepthProjectionFrame {
            source_surface: texture_ptr,
            image: crate::backend::DepthImageFrame {
                color_surface: texture_ptr,
                allocation_extent: [width, height],
                sampled_extent: [width, height],
                viewport: [0, 0, width as u16, height as u16],
            },
            ..DepthProjectionFrame::default()
        },
        frame_epoch,
        stage: DepthResolveStage::CoherentWorld,
        width,
        height,
    }
}

#[test]
fn first_person_capture_requires_matching_epoch_and_size() {
    let mut resolve = FnvDepthResolve {
        frame_epoch: 7,
        world_capture: capture(1, 7, 1920, 1080),
        first_person_capture: capture(2, 6, 1920, 1080),
        ..FnvDepthResolve::default()
    };

    assert!(resolve.depth_frame().first_person_texture.is_none());

    resolve.first_person_capture = capture(2, 7, 1280, 720);
    assert!(resolve.depth_frame().first_person_texture.is_none());

    resolve.first_person_capture = capture(2, 7, 1920, 1080);
    let frame = resolve.depth_frame();
    assert!(frame.first_person_texture.is_some());
    assert_eq!(frame.first_person_projection.source_surface, 2);
    assert_eq!(frame.capture_epoch, 7);
}

#[test]
fn physical_depth_cache_requires_exact_stage_source_epoch_and_dimensions() {
    let capture = capture(0x1234, 7, 1920, 1080);
    assert!(capture.matches_physical_source(
        7,
        DepthResolveStage::CoherentWorld,
        0x1234,
        1920,
        1080,
    ));
    assert!(!capture.matches_physical_source(
        7,
        DepthResolveStage::PreAlphaWorld,
        0x1234,
        1920,
        1080,
    ));
    assert!(!capture.matches_physical_source(
        8,
        DepthResolveStage::CoherentWorld,
        0x1234,
        1920,
        1080,
    ));
    assert!(!capture.matches_physical_source(
        7,
        DepthResolveStage::CoherentWorld,
        0x5678,
        1920,
        1080,
    ));
    assert!(!capture.matches_physical_source(
        7,
        DepthResolveStage::CoherentWorld,
        0x1234,
        1280,
        720,
    ));
}

#[test]
fn physical_depth_cache_rejects_a_different_camera_or_depth_convention() {
    let mut capture = capture(0x1234, 7, 1920, 1080);
    capture.projection.reversed_depth = Some(true);
    capture.projection.camera.near_z = 5.0;
    capture.projection.camera.far_z = 100_000.0;
    let mut different_camera = capture.projection;
    different_camera.camera.frustum_left = -1.25;
    assert!(!capture.matches_complete_source(
        7,
        DepthResolveStage::CoherentWorld,
        0x1234,
        1920,
        1080,
        different_camera,
    ));
    let mut different_convention = capture.projection;
    different_convention.reversed_depth = Some(false);
    assert!(!capture.matches_complete_source(
        7,
        DepthResolveStage::CoherentWorld,
        0x1234,
        1920,
        1080,
        different_convention,
    ));
}

#[test]
fn first_person_capture_is_available_without_world_capture() {
    let resolve = FnvDepthResolve {
        frame_epoch: 7,
        first_person_capture: capture(2, 7, 1920, 1080),
        ..FnvDepthResolve::default()
    };

    let frame = resolve.depth_frame();
    assert!(frame.texture.is_none());
    assert!(frame.first_person_texture.is_some());
    assert_eq!(frame.first_person_projection.source_surface, 2);
    assert_eq!(frame.capture_epoch, 7);
}

#[test]
fn exact_alias_capture_can_publish_a_temporal_epoch_without_a_private_target() {
    let resolve = FnvDepthResolve {
        device_ptr: 0x5678,
        frame_epoch: 7,
        temporal_depth_proven: true,
        world_capture: capture(0x1234, 7, 1920, 1080),
        world_target: None,
        ..FnvDepthResolve::default()
    };

    assert_eq!(
        resolve.temporal_depth_epoch(0x5678_usize as *mut core::ffi::c_void, 1920, 1080,),
        Some(7),
        "an exact NvAPI source alias owns current pixels even though no private INTZ target exists"
    );
    assert_eq!(
        resolve.temporal_depth_epoch(0x5678_usize as *mut core::ffi::c_void, 1280, 720),
        None
    );
}

#[test]
fn persistent_resz_target_authorizes_only_the_matching_next_taa_epoch() {
    let device = raster_device();
    let desc = D3DSURFACE_DESC {
        Width: TEMPORAL_TEST_SIZE,
        Height: TEMPORAL_TEST_SIZE,
        ..D3DSURFACE_DESC::default()
    };
    let target =
        FnvDepthTarget::create(&device.as_ref(), &desc).expect("persistent OMV INTZ target");
    let mut resolve = FnvDepthResolve {
        device_ptr: device.as_raw() as usize,
        frame_epoch: 7,
        temporal_depth_proven: true,
        world_capture: capture(0x1234, 7, TEMPORAL_TEST_SIZE, TEMPORAL_TEST_SIZE),
        world_target: Some(target),
        ..FnvDepthResolve::default()
    };

    // The production pre-world query advances the snapshot epoch before
    // testing the persistent depth resource needed by the jittered frame.
    resolve.begin_epoch(8);

    assert_eq!(
        resolve.temporal_depth_epoch(device.as_raw(), TEMPORAL_TEST_SIZE, TEMPORAL_TEST_SIZE,),
        Some(8),
        "a proven OMV RESZ target must authorize the next jittered world render"
    );
    assert_eq!(
        resolve.temporal_depth_epoch(
            (device.as_raw() as usize + 4) as *mut core::ffi::c_void,
            TEMPORAL_TEST_SIZE,
            TEMPORAL_TEST_SIZE,
        ),
        None,
        "a different D3D device cannot reuse temporal depth"
    );
    assert_eq!(
        resolve.temporal_depth_epoch(device.as_raw(), TEMPORAL_TEST_SIZE / 2, TEMPORAL_TEST_SIZE,),
        None,
        "a resized world target must prime a new temporal sequence"
    );

    resolve.invalidate_capture(DepthResolveSlot::World);
    assert_eq!(
        resolve.temporal_depth_epoch(device.as_raw(), TEMPORAL_TEST_SIZE, TEMPORAL_TEST_SIZE,),
        None,
        "a failed world capture must revoke persistent temporal readiness"
    );
}

#[test]
fn advancing_epoch_invalidates_both_captures() {
    let mut resolve = FnvDepthResolve {
        frame_epoch: 7,
        world_capture: capture(1, 7, 1920, 1080),
        first_person_capture: capture(2, 7, 1920, 1080),
        ..FnvDepthResolve::default()
    };

    resolve.begin_epoch(8);

    assert_eq!(resolve.frame_epoch, 8);
    assert!(!resolve.depth_frame().is_available());
}

#[test]
fn underwater_classification_requires_the_current_epoch() {
    let current = underwater_frame_for_publication(7, 7, true, true);
    assert!(current.known);
    assert!(current.underwater);
    assert_eq!(current.frame_epoch, 7);

    let stale = underwater_frame_for_publication(8, 7, true, true);
    assert!(!stale.known);
    assert_eq!(stale.frame_epoch, 7);
}

#[test]
fn fallback_above_water_value_is_published_without_an_engine_pointer() {
    let frame = underwater_frame_for_publication(11, 11, false, true);
    assert!(frame.known);
    assert!(!frame.underwater);
    assert_eq!(frame.frame_epoch, 11);
}

#[test]
fn native_alpha_coverage_vendor_ids_map_exactly() {
    assert_eq!(alpha_coverage_mode_from_raw(0), AlphaCoverageMode::None);
    assert_eq!(alpha_coverage_mode_from_raw(1), AlphaCoverageMode::Nvidia);
    assert_eq!(alpha_coverage_mode_from_raw(2), AlphaCoverageMode::Amd);
    assert_eq!(alpha_coverage_mode_from_raw(3), AlphaCoverageMode::None);
}

#[test]
fn native_camera_mode_accepts_only_engine_boolean_values() {
    assert_eq!(decode_third_person_view(0), Some(false));
    assert_eq!(decode_third_person_view(1), Some(true));
    assert_eq!(decode_third_person_view(2), None);
    assert_eq!(decode_third_person_view(u8::MAX), None);
}

#[test]
fn intz_precision_tracks_the_resolved_source_depth_format() {
    assert_eq!(sampled_depth_bits(D3DFMT_D15S1), 15);
    assert_eq!(sampled_depth_bits(D3DFMT_D16), 16);
    assert_eq!(sampled_depth_bits(D3DFMT_D24S8), 24);
    assert_eq!(sampled_depth_bits(D3DFMT_D32), 24);
    assert_eq!(sampled_depth_bits(D3DFMT_A8R8G8B8), 24);
}

#[test]
fn depth_route_prefers_native_nvapi_alias_then_resz_and_fails_closed() {
    assert_eq!(
        select_depth_resolve_route(true, true),
        DepthResolveRouteKind::Nvapi
    );
    assert_eq!(
        select_depth_resolve_route(false, true),
        DepthResolveRouteKind::Nvapi
    );
    assert_eq!(
        select_depth_resolve_route(true, false),
        DepthResolveRouteKind::Resz
    );
    assert_eq!(
        select_depth_resolve_route(false, false),
        DepthResolveRouteKind::Unavailable
    );
}

#[test]
fn only_an_operational_resz_capability_rejection_requests_fallback() {
    assert!(resz_failure_requires_fallback(
        DepthResolveRouteKind::Resz,
        D3DERR_NOTAVAILABLE_CODE
    ));
    assert!(!resz_failure_requires_fallback(
        DepthResolveRouteKind::Resz,
        i32::MIN
    ));
    assert!(!resz_failure_requires_fallback(
        DepthResolveRouteKind::Nvapi,
        D3DERR_NOTAVAILABLE_CODE
    ));
}

#[test]
fn nvapi_copies_only_the_snapshot_that_must_survive_later_depth_writes() {
    assert!(nvapi_stage_uses_alias(DepthResolveStage::PreAlphaWorld));
    assert!(!nvapi_stage_uses_alias(DepthResolveStage::CoherentWorld));
    assert!(nvapi_stage_uses_alias(DepthResolveStage::FirstPerson));
}

#[test]
fn nvapi_depth_copy_retries_only_the_unregistered_resource_status() {
    assert!(nvapi_depth_copy_needs_registration(
        NVAPI_UNREGISTERED_RESOURCE
    ));
    assert!(!nvapi_depth_copy_needs_registration(0));
    assert!(!nvapi_depth_copy_needs_registration(-1));
}
