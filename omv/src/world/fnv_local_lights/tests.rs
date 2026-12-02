use super::{
    CaptureSlot, LIST_NODE_NEXT_OFFSET, LIST_NODE_VALUE_OFFSET, LOCAL_LIGHT_CAPACITY,
    LocalLightEpoch, LocalLightValues, MAILBOX_TEST, MAIN_RENDER_FIRST_RETURN,
    MAIN_RENDER_ROOT_RETURN, MAIN_WRAPPER_DIRECT_RETURN, MAIN_WRAPPER_HELPER_RETURN,
    MAIN_WRAPPER_NESTED_RETURN, MAX_SCENE_LIGHT_SCAN, NATIVE_AV_FLAGS_OFFSET,
    NATIVE_LIGHT_COLOR_OFFSET, NATIVE_LIGHT_DIMMER_OFFSET, NATIVE_LIGHT_EFFECT_TYPE_OFFSET,
    NATIVE_LIGHT_POSITION_OFFSET, NATIVE_LIGHT_RADIUS_OFFSET, NATIVE_LIGHT_SIZE,
    NATIVE_POINT_LIGHT_TYPE, PUBLISHED, PublishedEpochAccess, RankedSceneLight,
    RenderLocalShadowFn, SCREENSHOT_RENDER_RETURN, SHADOW_ACTIVE_STATE_OFFSET,
    SHADOW_AMBIENT_OFFSET, SHADOW_FADE_OFFSET, SHADOW_INACTIVE_STATE, SHADOW_MATRIX_OFFSET,
    SHADOW_NATIVE_LIGHT_OFFSET, SHADOW_POSITIONAL_OFFSET, SHADOW_SCENE_LIGHT_SIZE,
    SHADOW_TRANSITION_OFFSET, STAGING, SceneLight, SceneLightFrameLease, ShadowDispatcherVariant,
    ShadowInvocation, ShadowRenderContext, ShadowTextureFormat, StagingEpoch,
    TERRAIN_LIGHT_CAPACITY, TerrainRenderSnapshot, TerrainSceneLight, WRAPPED_RENDER_RETURN,
    WorldLightEpochFn, authoritative_light_invocation, build_epoch, capture_requested,
    capture_scene_light_chain, capture_terrain_scene_light, classify_capture_slot,
    classify_shadow_invocation, hook_render_local_shadow, hook_world_light_variant_a,
    hook_world_light_variant_b, hook_world_light_variant_c, insert_ranked_light,
    insert_ranked_terrain_light, publish_scene_light_frame, read_matrix4_unchecked,
    record_diagnostic, scene_light_score, scene_scan_capacity, shadow_capture_requested,
    terrain_epoch_is_current, terrain_light_is_eligible, try_build_atmosphere_epoch_for_scene,
    try_take_published, valid_light_scalars,
};
use crate::backend::{CameraFrame, CameraTransformFrame};
use std::{
    mem::size_of,
    sync::atomic::{AtomicU32, Ordering},
};

#[test]
fn shadow_detours_use_the_executable_proven_x86_abis() {
    let _: WorldLightEpochFn = hook_world_light_variant_a;
    let _: WorldLightEpochFn = hook_world_light_variant_b;
    let _: WorldLightEpochFn = hook_world_light_variant_c;
    let _: RenderLocalShadowFn = hook_render_local_shadow;
}

unsafe fn write_at<T: Copy>(buffer: &mut [u8], offset: usize, value: T) {
    assert!(offset + size_of::<T>() <= buffer.len());
    unsafe {
        buffer
            .as_mut_ptr()
            .add(offset)
            .cast::<T>()
            .write_unaligned(value)
    };
}

fn empty_epoch(render_epoch: u32, device_identity: usize) -> LocalLightEpoch {
    LocalLightEpoch {
        render_epoch,
        device_identity,
        device_generation: 0,
        slots: std::array::from_fn(|_| None),
    }
}

fn camera() -> CameraFrame {
    CameraFrame {
        near_z: 1.0,
        far_z: 100_000.0,
        aspect_ratio: 16.0 / 9.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -1.0,
        frustum_top: 1.0,
        world_transform: CameraTransformFrame {
            rotation: [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]],
            translation: [0.0; 3],
            scale: 1.0,
            available: true,
        },
        available: true,
    }
}

fn ranked(identity: usize, x: f32, intensity: f32) -> RankedSceneLight {
    let values = LocalLightValues {
        position: [x, 0.0, 0.0],
        color: [intensity; 3],
        radius: 128.0,
    };
    RankedSceneLight {
        native_light_identity: identity,
        values,
        score: scene_light_score(values, camera()).expect("visible local light"),
    }
}

fn classified_invocation(
    variant: ShadowDispatcherVariant,
    dispatcher_return: usize,
    owner_return: usize,
    parent_return: usize,
) -> ShadowInvocation {
    let parent_frame = [0usize, parent_return];
    let owner_frame = [parent_frame.as_ptr() as usize, owner_return];
    let dispatcher_frame = [owner_frame.as_ptr() as usize, dispatcher_return];
    let branch_frame = [dispatcher_frame.as_ptr() as usize, 0usize];
    unsafe { classify_shadow_invocation(variant, branch_frame.as_ptr() as usize) }
}

#[test]
fn shadow_publication_accepts_main_and_rejects_special_and_screenshot_callers() {
    let main = classified_invocation(
        ShadowDispatcherVariant::A,
        MAIN_RENDER_FIRST_RETURN,
        MAIN_RENDER_ROOT_RETURN,
        0,
    );
    assert_eq!(main.variant, ShadowDispatcherVariant::A);
    assert_eq!(main.context, ShadowRenderContext::Main);
    assert!(authoritative_light_invocation(main));

    let special = classified_invocation(
        ShadowDispatcherVariant::A,
        WRAPPED_RENDER_RETURN,
        0x0045_3E02,
        0,
    );
    assert_eq!(special.context, ShadowRenderContext::Special);
    assert!(!authoritative_light_invocation(special));

    let nested_dispatcher_special = classified_invocation(
        ShadowDispatcherVariant::A,
        MAIN_RENDER_FIRST_RETURN,
        0x0045_3EF3,
        0,
    );
    assert_eq!(
        nested_dispatcher_special.context,
        ShadowRenderContext::Special
    );
    assert!(!authoritative_light_invocation(nested_dispatcher_special));

    let screenshot =
        classified_invocation(ShadowDispatcherVariant::A, SCREENSHOT_RENDER_RETURN, 0, 0);
    assert_eq!(screenshot.context, ShadowRenderContext::Screenshot);
    assert!(!authoritative_light_invocation(screenshot));
    assert!(!authoritative_light_invocation(ShadowInvocation {
        variant: ShadowDispatcherVariant::Unknown,
        context: ShadowRenderContext::Main,
    }));
}

#[test]
fn only_the_86ff70_wrapper_chain_is_an_authoritative_light_owner() {
    let direct = classified_invocation(
        ShadowDispatcherVariant::A,
        WRAPPED_RENDER_RETURN,
        MAIN_WRAPPER_DIRECT_RETURN,
        0,
    );
    assert_eq!(direct.context, ShadowRenderContext::Special);
    assert!(!authoritative_light_invocation(direct));

    let nested = classified_invocation(
        ShadowDispatcherVariant::A,
        WRAPPED_RENDER_RETURN,
        MAIN_WRAPPER_NESTED_RETURN,
        MAIN_RENDER_ROOT_RETURN,
    );
    assert_eq!(nested.context, ShadowRenderContext::Main);
    assert!(authoritative_light_invocation(nested));

    let helper = classified_invocation(
        ShadowDispatcherVariant::A,
        WRAPPED_RENDER_RETURN,
        MAIN_WRAPPER_HELPER_RETURN,
        0,
    );
    assert_eq!(helper.context, ShadowRenderContext::Special);
    assert!(!authoritative_light_invocation(helper));

    let nested_offscreen = classified_invocation(
        ShadowDispatcherVariant::A,
        WRAPPED_RENDER_RETURN,
        MAIN_WRAPPER_NESTED_RETURN,
        0x0045_3EF3,
    );
    assert_eq!(nested_offscreen.context, ShadowRenderContext::Special);
    assert!(!authoritative_light_invocation(nested_offscreen));
}

#[test]
fn bulk_shadow_matrix_copy_preserves_all_values_and_rejects_nonfinite_data() {
    let mut record = [0u8; SHADOW_SCENE_LIGHT_SIZE];
    for index in 0..16 {
        unsafe {
            write_at(
                &mut record,
                SHADOW_MATRIX_OFFSET + index * size_of::<f32>(),
                index as f32 + 0.25,
            );
        }
    }
    let matrix = unsafe { read_matrix4_unchecked(record.as_mut_ptr(), SHADOW_MATRIX_OFFSET) }
        .expect("finite bulk matrix");
    assert_eq!(matrix[0][0], 0.25);
    assert_eq!(matrix[3][3], 15.25);

    unsafe {
        write_at(
            &mut record,
            SHADOW_MATRIX_OFFSET + 7 * size_of::<f32>(),
            f32::NAN,
        );
    }
    assert!(unsafe { read_matrix4_unchecked(record.as_mut_ptr(), SHADOW_MATRIX_OFFSET) }.is_none());
}

fn terrain_light(identity: usize, x: f32, radius: f32) -> TerrainSceneLight {
    TerrainSceneLight {
        native_light_identity: identity,
        point: true,
        ambient: false,
        relative_position: [x, 0.0, 0.0],
        radius,
        diffuse: [1.0; 3],
        dimmer: 1.0,
        lod_dimmer: 1.0,
        fade: 1.0,
    }
}

#[test]
fn light_scalar_validation_rejects_every_nonfinite_or_nonphysical_boundary() {
    assert!(valid_light_scalars(
        [1.0, 2.0, 3.0],
        [2.0, 1.0, 0.0],
        1.0,
        0.5,
        256.0,
    ));
    assert!(!valid_light_scalars(
        [f32::NAN, 2.0, 3.0],
        [1.0; 3],
        1.0,
        1.0,
        1.0,
    ));
    assert!(!valid_light_scalars(
        [1.0; 3],
        [-1.0, 1.0, 1.0],
        1.0,
        1.0,
        1.0,
    ));
    assert!(!valid_light_scalars([1.0; 3], [1.0; 3], -1.0, 1.0, 1.0,));
    assert!(!valid_light_scalars([1.0; 3], [1.0; 3], 1.0, -1.0, 1.0,));
    assert!(!valid_light_scalars([1.0; 3], [1.0; 3], 1.0, 1.0, 0.0,));
}

#[test]
fn scene_chain_beyond_the_legacy_cap_keeps_later_lights() {
    const LAST_LIGHT: usize = 600;
    let mut nodes: Vec<[u8; LIST_NODE_VALUE_OFFSET + size_of::<*mut u8>()]> = (0..=LAST_LIGHT)
        .map(|_| [0u8; LIST_NODE_VALUE_OFFSET + size_of::<*mut u8>()])
        .collect();
    let mut scene_lights = vec![[0u8; SHADOW_SCENE_LIGHT_SIZE]; LAST_LIGHT + 1];
    let mut native_lights = vec![[0u8; NATIVE_LIGHT_SIZE]; LAST_LIGHT + 1];
    let node_ptrs: Vec<*mut u8> = nodes.iter_mut().map(|node| node.as_mut_ptr()).collect();
    let scene_light_ptrs: Vec<*mut u8> = scene_lights
        .iter_mut()
        .map(|light| light.as_mut_ptr())
        .collect();
    let native_light_ptrs: Vec<*mut u8> = native_lights
        .iter_mut()
        .map(|light| light.as_mut_ptr())
        .collect();
    for index in 0..=LAST_LIGHT {
        unsafe {
            write_at(
                &mut scene_lights[index],
                SHADOW_NATIVE_LIGHT_OFFSET,
                native_light_ptrs[index],
            );
            write_at(
                &mut native_lights[index],
                NATIVE_LIGHT_EFFECT_TYPE_OFFSET,
                NATIVE_POINT_LIGHT_TYPE,
            );
            write_at(
                &mut native_lights[index],
                NATIVE_LIGHT_POSITION_OFFSET,
                100.0 + index as f32,
            );
            if index == LAST_LIGHT {
                write_at(&mut native_lights[index], NATIVE_LIGHT_COLOR_OFFSET, 1.0f32);
            }
            write_at(
                &mut native_lights[index],
                NATIVE_LIGHT_DIMMER_OFFSET,
                1.0f32,
            );
            write_at(
                &mut native_lights[index],
                NATIVE_LIGHT_RADIUS_OFFSET,
                16.0f32,
            );
            write_at(
                &mut nodes[index],
                LIST_NODE_VALUE_OFFSET,
                scene_light_ptrs[index],
            );
            if index + 1 < nodes.len() {
                write_at(
                    &mut nodes[index],
                    LIST_NODE_NEXT_OFFSET,
                    node_ptrs[index + 1],
                );
            }
        }
    }
    let capture = unsafe {
        capture_scene_light_chain(
            node_ptrs[0],
            nodes.len(),
            Some(camera()),
            true,
            false,
            false,
        )
    };
    assert_eq!(
        capture.ranked.iter().flatten().count(),
        1,
        "a light beyond the former 512-node cap was not captured"
    );
    assert_eq!(
        capture.ranked[0]
            .expect("the later light must rank")
            .native_light_identity,
        native_lights[LAST_LIGHT].as_ptr() as usize,
    );
}

#[test]
fn transient_source_gap_preserves_the_cached_atmosphere_epoch() {
    let _test = MAILBOX_TEST.lock();
    {
        let mut staging = STAGING.lock();
        staging.clear_scene_light_publication();
    }
    let mut destination = Some(empty_epoch(41, 0x1234));
    let access = try_build_atmosphere_epoch_for_scene(
        &mut destination,
        camera(),
        0x1234,
        7,
        42,
        0xC311,
        2,
        crate::effects::shadows::volumetric_point_lights,
    );
    assert_eq!(access, PublishedEpochAccess::Unavailable);
    assert_eq!(
        destination.as_ref().map(|epoch| epoch.render_epoch),
        Some(41),
        "a missing source frame erased the last complete epoch"
    );
}

#[test]
fn incomplete_scene_frame_publishes_and_reaches_atmosphere() {
    const RENDER_EPOCH: u32 = 41;
    const DEVICE_IDENTITY: usize = 0x1234;
    const DEVICE_GENERATION: u32 = 7;
    const CELL_IDENTITY: usize = 0xC311;
    const SCENE_KIND: u8 = 2;

    let _test = MAILBOX_TEST.lock();
    let mut frame = {
        let mut staging = STAGING.lock();
        staging.clear_scene_light_publication();
        staging
            .scene_frame
            .take()
            .or_else(|| staging.spare_scene_frame.take())
            .expect("the fixed behavior-test source pool must contain a frame")
    };
    *PUBLISHED.lock() = None;
    frame.clear();
    frame.render_epoch = RENDER_EPOCH;
    frame.device_identity = DEVICE_IDENTITY;
    frame.device_generation = DEVICE_GENERATION;
    frame.cell_identity = CELL_IDENTITY;
    frame.scene_kind = SCENE_KIND;
    // A safety-cap hit is a bounded prefix, not an empty publication.
    frame.complete = false;
    frame.lights[0] = SceneLight {
        native_light_identity: 1,
        effect_type: NATIVE_POINT_LIGHT_TYPE,
        position: [100.0, 0.0, 0.0],
        diffuse: [1.0; 3],
        dimmer: 1.0,
        radius: 16.0,
        ..SceneLight::default()
    };
    frame.count = 1;
    assert!(
        publish_scene_light_frame(SceneLightFrameLease { frame: Some(frame) }),
        "an incomplete frame with a usable prefix was discarded"
    );

    let mut destination = None;
    let access = try_build_atmosphere_epoch_for_scene(
        &mut destination,
        camera(),
        DEVICE_IDENTITY,
        DEVICE_GENERATION,
        RENDER_EPOCH,
        CELL_IDENTITY,
        SCENE_KIND,
        crate::effects::shadows::volumetric_point_lights,
    );
    assert_eq!(access, PublishedEpochAccess::Ready);
    assert_eq!(
        destination.expect("bounded source frame").light_count(),
        1,
        "the atmosphere consumer rejected the bounded prefix"
    );

    let mut staging = STAGING.lock();
    staging.clear_scene_light_publication();
    *PUBLISHED.lock() = None;
}

#[test]
fn terrain_consumer_keeps_scene_capture_active_without_volumetric_lighting() {
    assert!(!capture_requested(false, false));
    assert!(capture_requested(true, false));
    assert!(capture_requested(false, true));
    assert!(capture_requested(true, true));

    assert!(!shadow_capture_requested(false, true));
    assert!(!shadow_capture_requested(true, false));
    assert!(shadow_capture_requested(true, true));

    assert_eq!(scene_scan_capacity(false, false), 0);
    assert_eq!(scene_scan_capacity(false, true), MAX_SCENE_LIGHT_SCAN);
    assert_eq!(scene_scan_capacity(true, false), MAX_SCENE_LIGHT_SCAN);
    assert_eq!(scene_scan_capacity(true, true), MAX_SCENE_LIGHT_SCAN);
}

#[test]
fn terrain_mailbox_filters_unusable_lights_before_ranking() {
    let valid = terrain_light(0x20000, 1.0, 128.0);
    assert!(terrain_light_is_eligible(valid));

    let mut directional = valid;
    directional.point = false;
    assert!(!terrain_light_is_eligible(directional));

    let mut ambient = valid;
    ambient.ambient = true;
    assert!(!terrain_light_is_eligible(ambient));

    let mut dark = valid;
    dark.diffuse = [0.0; 3];
    assert!(!terrain_light_is_eligible(dark));
}

#[test]
fn terrain_epoch_rejects_stale_frames_and_foreign_devices() {
    assert!(terrain_epoch_is_current(7, 0x1234, 2, 7, 0x1234, 2));
    assert!(!terrain_epoch_is_current(6, 0x1234, 2, 7, 0x1234, 2));
    assert!(!terrain_epoch_is_current(7, 0x5678, 2, 7, 0x1234, 2));
    assert!(!terrain_epoch_is_current(7, 0x1234, 1, 7, 0x1234, 2));
    assert!(!terrain_epoch_is_current(7, 0, 0, 7, 0, 0));
}

#[test]
fn terrain_render_snapshot_reuses_only_an_exact_publication_epoch() {
    let mut snapshot = TerrainRenderSnapshot::default();
    assert!(!snapshot.matches(8, 11, 0x1234, 2));

    snapshot.valid = true;
    snapshot.version = 8;
    snapshot.render_epoch = 11;
    snapshot.device_identity = 0x1234;
    snapshot.device_generation = 2;
    assert!(snapshot.matches(8, 11, 0x1234, 2));
    assert!(!snapshot.matches(10, 11, 0x1234, 2));
    assert!(!snapshot.matches(8, 12, 0x1234, 2));
    assert!(!snapshot.matches(8, 11, 0x5678, 2));
    assert!(!snapshot.matches(8, 11, 0x1234, 3));
}

#[test]
fn terrain_snapshot_copies_active_scene_lights_without_using_app_culling() {
    let mut scene_light = [0u8; SHADOW_SCENE_LIGHT_SIZE];
    let mut native_light = [0u8; NATIVE_LIGHT_SIZE];
    unsafe {
        write_at(&mut scene_light, SHADOW_ACTIVE_STATE_OFFSET, 0u16);
        write_at(&mut scene_light, SHADOW_POSITIONAL_OFFSET, 1u8);
        write_at(&mut scene_light, SHADOW_AMBIENT_OFFSET, 0u8);
        write_at(
            &mut scene_light,
            SHADOW_NATIVE_LIGHT_OFFSET,
            native_light.as_mut_ptr(),
        );
        write_at(&mut scene_light, SHADOW_TRANSITION_OFFSET, 0.5f32);
        write_at(&mut scene_light, SHADOW_FADE_OFFSET, 0.75f32);
        write_at(&mut native_light, NATIVE_AV_FLAGS_OFFSET, 0u8);
        write_at(&mut native_light, NATIVE_LIGHT_POSITION_OFFSET, 1.0f32);
        write_at(&mut native_light, NATIVE_LIGHT_POSITION_OFFSET + 4, 2.0f32);
        write_at(&mut native_light, NATIVE_LIGHT_POSITION_OFFSET + 8, 3.0f32);
        write_at(&mut native_light, NATIVE_LIGHT_COLOR_OFFSET, 0.25f32);
        write_at(&mut native_light, NATIVE_LIGHT_COLOR_OFFSET + 4, 0.5f32);
        write_at(&mut native_light, NATIVE_LIGHT_COLOR_OFFSET + 8, 1.0f32);
        write_at(&mut native_light, NATIVE_LIGHT_DIMMER_OFFSET, 2.0f32);
        write_at(&mut native_light, NATIVE_LIGHT_RADIUS_OFFSET, 128.0f32);
    }

    let captured = unsafe { capture_terrain_scene_light(scene_light.as_mut_ptr()) }
        .expect("active point light snapshot");
    assert_eq!(
        captured.native_light_identity,
        native_light.as_ptr() as usize
    );
    assert!(captured.point);
    assert!(!captured.ambient);
    assert_eq!(captured.relative_position, [1.0, 2.0, 3.0]);
    assert_eq!(captured.diffuse, [0.25, 0.5, 1.0]);
    assert_eq!(captured.dimmer, 2.0);
    assert_eq!(captured.lod_dimmer, 0.5);
    assert_eq!(captured.fade, 0.75);
    assert_eq!(captured.radius, 128.0);

    // APP_CULLED is a transient scene-graph culling result. It must not
    // remove a live light whose manager record and radiance are valid.
    unsafe { write_at(&mut native_light, NATIVE_AV_FLAGS_OFFSET, 1u8) };
    assert!(
        unsafe { capture_terrain_scene_light(scene_light.as_mut_ptr()) }.is_some(),
        "APP_CULLED removed a live terrain light"
    );

    unsafe {
        write_at(
            &mut scene_light,
            SHADOW_ACTIVE_STATE_OFFSET,
            SHADOW_INACTIVE_STATE,
        )
    };
    assert!(unsafe { capture_terrain_scene_light(scene_light.as_mut_ptr()) }.is_none());
    unsafe {
        write_at(&mut scene_light, SHADOW_ACTIVE_STATE_OFFSET, 0u16);
        write_at(&mut native_light, NATIVE_LIGHT_DIMMER_OFFSET, 0.0f32);
    }
    assert!(
        unsafe { capture_terrain_scene_light(scene_light.as_mut_ptr()) }.is_none(),
        "a zero-dimmer light was captured"
    );
}

#[test]
fn scene_light_chain_copies_app_culled_lights_and_rejects_dark_ones() {
    let mut scene_light = [0u8; SHADOW_SCENE_LIGHT_SIZE];
    let mut native_light = [0u8; NATIVE_LIGHT_SIZE];
    let mut list_node = [0u8; LIST_NODE_VALUE_OFFSET + size_of::<*mut u8>()];
    unsafe {
        write_at(
            &mut list_node,
            LIST_NODE_NEXT_OFFSET,
            std::ptr::null_mut::<u8>(),
        );
        write_at(
            &mut list_node,
            LIST_NODE_VALUE_OFFSET,
            scene_light.as_mut_ptr(),
        );
        write_at(
            &mut scene_light,
            SHADOW_NATIVE_LIGHT_OFFSET,
            native_light.as_mut_ptr(),
        );
        write_at(&mut native_light, NATIVE_AV_FLAGS_OFFSET, 1u8);
        write_at(
            &mut native_light,
            NATIVE_LIGHT_EFFECT_TYPE_OFFSET,
            NATIVE_POINT_LIGHT_TYPE,
        );
        write_at(&mut native_light, NATIVE_LIGHT_POSITION_OFFSET, 100.0f32);
        write_at(&mut native_light, NATIVE_LIGHT_COLOR_OFFSET, 1.0f32);
        write_at(&mut native_light, NATIVE_LIGHT_COLOR_OFFSET + 4, 0.5f32);
        write_at(&mut native_light, NATIVE_LIGHT_COLOR_OFFSET + 8, 0.25f32);
        write_at(&mut native_light, NATIVE_LIGHT_DIMMER_OFFSET, 1.0f32);
        write_at(&mut native_light, NATIVE_LIGHT_RADIUS_OFFSET, 64.0f32);
    }
    let capture = unsafe {
        capture_scene_light_chain(
            list_node.as_mut_ptr(),
            1,
            Some(camera()),
            true,
            false,
            false,
        )
    };
    assert_eq!(
        capture.ranked.iter().flatten().count(),
        1,
        "APP_CULLED removed a live scene light from the canonical frame"
    );
    unsafe {
        write_at(&mut native_light, NATIVE_LIGHT_DIMMER_OFFSET, 0.0f32);
    }
    let capture = unsafe {
        capture_scene_light_chain(
            list_node.as_mut_ptr(),
            1,
            Some(camera()),
            true,
            false,
            false,
        )
    };
    assert_eq!(
        capture.ranked.iter().flatten().count(),
        0,
        "a zero-radiance light reached the frame"
    );
}

#[test]
fn stale_native_caches_keep_interior_light_visible_through_the_shipped_shader() {
    let _test = MAILBOX_TEST.lock();
    *PUBLISHED.lock() = None;

    fn captured_pixels(
        camera_translation: [f32; 3],
        native_position: [f32; 3],
        transition: f32,
    ) -> Vec<f32> {
        let mut scene_light = [0u8; SHADOW_SCENE_LIGHT_SIZE];
        let mut native_light = [0u8; NATIVE_LIGHT_SIZE];
        let mut list_node = [0u8; LIST_NODE_VALUE_OFFSET + size_of::<*mut u8>()];
        unsafe {
            write_at(
                &mut list_node,
                LIST_NODE_NEXT_OFFSET,
                std::ptr::null_mut::<u8>(),
            );
            write_at(
                &mut list_node,
                LIST_NODE_VALUE_OFFSET,
                scene_light.as_mut_ptr(),
            );
            // OMV's replacement path skips the native prefix which owns
            // these cached ShadowSceneLight fields. The source NiLight is
            // enabled, so stale shadow inactivity must not remove it from
            // atmosphere pixels.
            write_at(
                &mut scene_light,
                SHADOW_ACTIVE_STATE_OFFSET,
                SHADOW_INACTIVE_STATE,
            );
            write_at(&mut scene_light, SHADOW_POSITIONAL_OFFSET, 0u8);
            write_at(&mut scene_light, SHADOW_AMBIENT_OFFSET, 0u8);
            write_at(
                &mut scene_light,
                SHADOW_NATIVE_LIGHT_OFFSET,
                native_light.as_mut_ptr(),
            );
            write_at(&mut scene_light, SHADOW_TRANSITION_OFFSET, transition);
            write_at(&mut native_light, NATIVE_AV_FLAGS_OFFSET, 0u8);
            write_at(
                &mut native_light,
                NATIVE_LIGHT_EFFECT_TYPE_OFFSET,
                NATIVE_POINT_LIGHT_TYPE,
            );
            for (index, component) in native_position.into_iter().enumerate() {
                write_at(
                    &mut native_light,
                    NATIVE_LIGHT_POSITION_OFFSET + index * size_of::<f32>(),
                    component,
                );
            }
            write_at(&mut native_light, NATIVE_LIGHT_COLOR_OFFSET, 1.0f32);
            write_at(&mut native_light, NATIVE_LIGHT_COLOR_OFFSET + 4, 0.6f32);
            write_at(&mut native_light, NATIVE_LIGHT_COLOR_OFFSET + 8, 0.3f32);
            write_at(&mut native_light, NATIVE_LIGHT_DIMMER_OFFSET, 1.25f32);
            write_at(&mut native_light, NATIVE_LIGHT_RADIUS_OFFSET, 32.0f32);
        }
        let mut camera = camera();
        camera.world_transform.translation = camera_translation;
        let capture = unsafe {
            capture_scene_light_chain(list_node.as_mut_ptr(), 0, Some(camera), true, false, false)
        };
        assert!(
            capture.ranked[0].is_some(),
            "linked interior light must survive stale manager and prefix caches"
        );

        const RENDER_EPOCH: u32 = 41;
        const DEVICE_IDENTITY: usize = 0x1234;
        const DEVICE_GENERATION: u32 = 7;
        *PUBLISHED.lock() = Some(build_epoch(
            RENDER_EPOCH.wrapping_sub(1),
            DEVICE_IDENTITY,
            DEVICE_GENERATION,
            capture.ranked,
            std::array::from_fn(|_| None),
            false,
        ));
        let mut consumed = None;
        assert_eq!(
            try_take_published(&mut consumed, DEVICE_IDENTITY),
            PublishedEpochAccess::Ready,
            "the live capture must reach the atmosphere publication mailbox"
        );
        let consumed = consumed.expect("complete local-light publication");
        assert!(
            consumed.is_current(DEVICE_IDENTITY, DEVICE_GENERATION, RENDER_EPOCH),
            "the preceding common-shadow publication must pass world-boundary admission"
        );
        assert!(
            !consumed.is_current(
                DEVICE_IDENTITY,
                DEVICE_GENERATION,
                RENDER_EPOCH.wrapping_add(1),
            ),
            "a two-boundary-old scalar publication must be rejected"
        );
        let captured = consumed
            .lights()
            .next()
            .expect("current publication must retain the captured interior light");
        crate::effects::atmosphere::local_light_shader_behavior::render(captured.values, camera)
    }

    let assert_visible_center = |label: &str, pixels: Vec<f32>| {
        let center = pixels[3 * 8 + 3].max(pixels[4 * 8 + 4]);
        let corner = pixels[0].max(pixels[7]);
        assert!(
            center > 0.0001,
            "{label} produced no rendered volumetric light: {pixels:?}"
        );
        assert!(
            center > corner + 0.0001,
            "{label} was not centered on the captured lamp: {pixels:?}"
        );
    };
    let assert_black = |label: &str, pixels: Vec<f32>| {
        assert!(
            pixels.iter().all(|pixel| pixel.abs() <= 0.000_001),
            "{label} negative control unexpectedly produced light: {pixels:?}"
        );
    };

    let native_color = [1.25, 0.75, 0.375];
    let mut translated_camera = camera();
    translated_camera.world_transform.translation = [10_000.0, 20_000.0, 3_000.0];
    assert_black(
        "geometry-only scene offset added to atmosphere",
        crate::effects::atmosphere::local_light_shader_behavior::render(
            LocalLightValues {
                position: [20_100.0, 40_000.0, 6_000.0],
                color: native_color,
                radius: 32.0,
            },
            translated_camera,
        ),
    );
    assert_black(
        "radiance multiplied by zero native transition",
        crate::effects::atmosphere::local_light_shader_behavior::render(
            LocalLightValues {
                position: [100.0, 0.0, 0.0],
                color: [0.0; 3],
                radius: 32.0,
            },
            camera(),
        ),
    );

    // The rejected candidate added ShadowSceneNode+0x1E4 even though the
    // NiLight and camera already share a world basis, moving the lamp far
    // from its actual ray and producing an entirely black frame.
    assert_visible_center(
        "shared NiAVObject world position",
        captured_pixels(
            [10_000.0, 20_000.0, 3_000.0],
            [10_100.0, 20_000.0, 3_000.0],
            1.0,
        ),
    );

    // OMV's replacement path does not run the native prefix that owns
    // +0xD0. A zero/stale transition must not erase valid direct radiance.
    assert_visible_center(
        "unowned native transition",
        captured_pixels([0.0; 3], [100.0, 0.0, 0.0], 0.0),
    );
}

#[test]
fn ati_shadow_bias_covers_one_red_channel_quantization_step() {
    assert_eq!(ShadowTextureFormat::R32F.bias(), 0.001_171_875);
    assert_eq!(ShadowTextureFormat::A8R8G8B8.bias(), 1.0 / 255.0);
    assert!(ShadowTextureFormat::A8R8G8B8.bias() > ShadowTextureFormat::R32F.bias());
}

#[test]
fn a_new_staging_epoch_clears_slot_identity_without_allocation() {
    let mut staging = StagingEpoch {
        render_epoch: u32::MAX,
        device_identity: 0x1234,
        seen_slots: 0x0f,
        ..StagingEpoch::default()
    };
    staging.begin(0, 0x5678, 3);
    assert_eq!(staging.render_epoch, 0);
    assert_eq!(staging.device_identity, 0x5678);
    assert_eq!(staging.device_generation, 3);
    assert_eq!(staging.seen_slots, 0);
    assert!(staging.shadows.iter().all(Option::is_none));
}

#[test]
fn native_slots_beyond_the_fixed_budget_are_overflow_not_epoch_corruption() {
    assert_eq!(classify_capture_slot(-1), CaptureSlot::Invalid);
    for slot in 0..4 {
        assert_eq!(
            classify_capture_slot(slot),
            CaptureSlot::Retained(slot as usize)
        );
    }
    assert_eq!(classify_capture_slot(4), CaptureSlot::Overflow);
    assert_eq!(classify_capture_slot(5), CaptureSlot::Overflow);
    assert_eq!(classify_capture_slot(i32::MAX), CaptureSlot::Overflow);
}

#[test]
fn scene_ranking_is_bounded_deterministic_and_rejects_fully_behind_lights() {
    let mut lights = [None; LOCAL_LIGHT_CAPACITY];
    insert_ranked_light(&mut lights, ranked(3, 400.0, 1.0));
    insert_ranked_light(&mut lights, ranked(2, 100.0, 1.0));
    insert_ranked_light(&mut lights, ranked(1, 100.0, 1.0));
    insert_ranked_light(&mut lights, ranked(1, 50.0, 8.0));

    let identities: Vec<_> = lights
        .iter()
        .flatten()
        .map(|light| light.native_light_identity)
        .collect();
    assert_eq!(identities, [1, 2, 3]);
    let behind = LocalLightValues {
        position: [-512.0, 0.0, 0.0],
        color: [1.0; 3],
        radius: 64.0,
    };
    assert!(scene_light_score(behind, camera()).is_none());
}

#[test]
fn terrain_ranking_keeps_a_relevant_light_after_raw_node_sixty_four() {
    let mut lights = [None; TERRAIN_LIGHT_CAPACITY];
    for index in 0..TERRAIN_LIGHT_CAPACITY {
        insert_ranked_terrain_light(
            &mut lights,
            terrain_light(0x20000 + index * 4, 10_000.0 + index as f32, 32.0),
            Some(camera()),
        );
    }
    let omitted_without_full_scan = 0x50000;
    insert_ranked_terrain_light(
        &mut lights,
        terrain_light(omitted_without_full_scan, 1.0, 256.0),
        Some(camera()),
    );

    let identities: Vec<_> = lights
        .iter()
        .flatten()
        .map(|ranked| ranked.light.native_light_identity)
        .collect();
    assert_eq!(identities.len(), TERRAIN_LIGHT_CAPACITY);
    assert_eq!(identities[0], omitted_without_full_scan);
    assert!(!identities.contains(&(0x20000 + (TERRAIN_LIGHT_CAPACITY - 1) * 4)));
}

#[test]
fn zero_native_shadow_slots_still_build_a_complete_visible_light_epoch() {
    let mut lights = [None; LOCAL_LIGHT_CAPACITY];
    insert_ranked_light(&mut lights, ranked(7, 100.0, 2.0));
    let epoch = build_epoch(42, 0x1234, 3, lights, std::array::from_fn(|_| None), false);

    assert_eq!(epoch.render_epoch, 42);
    assert_eq!(epoch.device_identity, 0x1234);
    assert_eq!(epoch.device_generation, 3);
    assert_eq!(epoch.light_count(), 1);
    assert!(!epoch.lights().next().expect("light").has_shadow());
}

#[test]
fn closed_menu_skips_optional_light_telemetry() {
    let counter = AtomicU32::new(0);
    record_diagnostic(&counter, 3, false);
    assert_eq!(counter.load(Ordering::Relaxed), 0);
    record_diagnostic(&counter, 3, true);
    assert_eq!(counter.load(Ordering::Relaxed), 3);
}

#[test]
fn busy_consumer_preserves_the_last_complete_epoch_and_empty_publication_replaces_it() {
    let _test = MAILBOX_TEST.lock();
    *PUBLISHED.lock() = None;
    let mut cached = Some(empty_epoch(u32::MAX, 0x1234));
    let published_guard = PUBLISHED.lock();
    assert_eq!(
        try_take_published(&mut cached, 0x1234),
        PublishedEpochAccess::Busy,
    );
    assert_eq!(
        cached.as_ref().map(|epoch| epoch.render_epoch),
        Some(u32::MAX)
    );
    drop(published_guard);

    *PUBLISHED.lock() = Some(empty_epoch(0, 0x1234));
    assert_eq!(
        try_take_published(&mut cached, 0x1234),
        PublishedEpochAccess::Ready,
    );
    let cached = cached.expect("explicit empty epoch remains a complete publication");
    assert_eq!(cached.render_epoch, 0);
    assert_eq!(cached.light_count(), 0);
}

#[test]
fn foreign_device_publication_cannot_leave_a_stale_cached_epoch() {
    let _test = MAILBOX_TEST.lock();
    *PUBLISHED.lock() = Some(empty_epoch(8, 0x5678));
    let mut cached = Some(empty_epoch(7, 0x1234));
    assert_eq!(
        try_take_published(&mut cached, 0x1234),
        PublishedEpochAccess::Empty,
    );
    assert!(cached.is_none());
}
