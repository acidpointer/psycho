mod native_submission;
mod point_cache;
mod projection;

use super::contract::{
    ActorOverlayProjectionPlan, AlphaCasterMode, CASCADE_COUNT, CascadeDirty, CascadeScheduler,
    CascadeSphereSelection, CasterAdmission, CasterPolicy, DeferredReceiverPlan,
    DirectionalRootSetSignature, HookAction, NVR_CASCADE_RESOLUTION, NVR_POINT_DRAW_DISTANCE,
    NVR_POINT_LIGHT_COUNT, NVR_POINT_RADIUS_MULTIPLIER, PointFaceOperation, PointLightCandidate,
    PointMapCache, PointMapSignature, PointStaticFaceCache, ProducerResourcePlan, SceneKind,
    ShadowConsumerWorkPlan, ShadowFramePlan, ShadowMapUpdate, ShadowPublicationIdentity,
    ShadowSettings, SkinIndexEncoding, SunCompetition, TransactionState, TraversalBudget,
    actor_overlay_edge_visibility, actor_overlay_projection_plan, alpha_caster_mode,
    cascade_minimum_caster_radius, cascade_sphere_selection, clipmap_texel_delta,
    complete_bounded_count, composite_shadow_factor, consumer_has_shadow_work,
    contact_consumer_work, depth_sample_is_geometry, directional_actor_root_is_active,
    directional_caster_work, directional_contact_visibility, directional_form_type_is_enabled,
    directional_receiver_position, directional_root_set_dirty, dismember_partition_is_renderable,
    effective_contact_distance, evsm4_moments, evsm4_visibility, exterior_point_shadow_radiance,
    interior_shadow_factor, local_light_shadow_energy, local_light_shadow_weight,
    manager_light_chain_is_complete, nvr_contact_sample_offsets, point_caster_depth,
    point_caster_inventory_is_complete, point_caster_minimum_radius, point_consumer_plan,
    point_light_distance_fade, point_light_influence_is_eligible, point_light_radii,
    point_only_shadow_radiance, point_shadow_presentation_weight, point_shadow_transition,
    point_shadow_visibility, practical_cascade_splits, publication_epoch_is_usable,
    publication_identity_is_usable, retained_cascade_refresh, select_point_lights,
    select_point_lights_stable, shadow_receiver_is_valid, skinned_position_reference,
    snap_shadow_center, source_owned_shadow_radiance, sphere_intersects_cube_face,
    sphere_intersects_point_light, terrain_lod_shadow_z,
};
use super::engine::{
    EngineCallAbi, FNV_EXE_SHA256, GeometryKind, HookSiteContract, NativeBound, NativeLayout,
    ShadowGenerationAbi, read_world_bound,
};
use super::math::{
    ActorBounds, ShadowCamera, Sphere, cascade_projection, dynamic_caster_cascade_mask,
    point_cube_views, stabilize_sun_direction,
};
use super::pipeline::ShadowPipeline;
use super::render::{mapped_cull_mode, rebase_bone_rows};

#[test]
fn retained_shadow_frame_has_a_literal_zero_work_transcript() {
    let plan = ShadowFramePlan::from_updates([ShadowMapUpdate::Reuse; CASCADE_COUNT], 0, 0);

    assert!(!plan.requires_d3d_transaction());
    assert_eq!(plan.map_draw_count(), 0);
    assert_eq!(plan.clear_count(), 0);
    assert_eq!(plan.resolve_count(), 0);
    assert_eq!(plan.copy_count(), 0);
    assert_eq!(plan.sampler_unbind_count(), 0);
}

#[test]
fn directional_translation_is_strip_bounded_and_preserves_every_texel_owner() {
    let update = ShadowMapUpdate::scroll(37, -23, NVR_CASCADE_RESOLUTION)
        .expect("bounded clipmap translation");
    let ShadowMapUpdate::Scroll(scroll) = update else {
        panic!("translation must select scrolling work");
    };

    assert_eq!(scroll.overlap().area(), 2_011 * 2_025);
    assert_eq!(
        scroll.exposed().iter().map(|rect| rect.area()).sum::<u64>(),
        u64::from(NVR_CASCADE_RESOLUTION).pow(2) - scroll.overlap().area(),
    );
    assert!(
        scroll
            .exposed()
            .iter()
            .all(|rect| rect.width() <= 64 || rect.height() <= 64)
    );

    let plan = ShadowFramePlan::from_updates(
        [
            update,
            ShadowMapUpdate::Reuse,
            ShadowMapUpdate::Reuse,
            ShadowMapUpdate::Reuse,
        ],
        0,
        0,
    );
    assert!(plan.requires_d3d_transaction());
    assert_eq!(plan.map_draw_count(), scroll.exposed().len() as u32);
    assert_eq!(plan.resolve_count(), scroll.exposed().len() as u32);
    assert_eq!(plan.copy_count(), 2 + scroll.exposed().len() as u32);
    assert!(plan.directional_written_pixels() < u64::from(NVR_CASCADE_RESOLUTION).pow(2) / 16);
}

#[test]
fn scrolling_overlap_and_bands_partition_every_destination_texel_exactly_once() {
    for [delta_x, delta_y] in [[3, 2], [3, -2], [-3, 2], [-3, -2], [0, 2], [-3, 0]] {
        let ShadowMapUpdate::Scroll(scroll) =
            ShadowMapUpdate::scroll(delta_x, delta_y, 8).expect("valid test scroll")
        else {
            panic!("small translation must scroll");
        };
        let source = scroll.source_overlap();
        let destination = scroll.overlap();
        assert_eq!(source.width(), destination.width());
        assert_eq!(source.height(), destination.height());
        assert_eq!(destination.left as i32 - source.left as i32, delta_x);
        assert_eq!(destination.top as i32 - source.top as i32, delta_y);

        let mut ownership = [[0_u8; 8]; 8];
        for row in ownership
            .iter_mut()
            .take(destination.bottom as usize)
            .skip(destination.top as usize)
        {
            for owner in row
                .iter_mut()
                .take(destination.right as usize)
                .skip(destination.left as usize)
            {
                *owner += 1;
            }
        }
        for rect in scroll.exposed() {
            for row in ownership
                .iter_mut()
                .take(rect.bottom as usize)
                .skip(rect.top as usize)
            {
                for owner in row
                    .iter_mut()
                    .take(rect.right as usize)
                    .skip(rect.left as usize)
                {
                    *owner += 1;
                }
            }
        }
        assert!(ownership.iter().flatten().all(|owner| *owner == 1));
    }
}

#[test]
fn oversized_or_degenerate_clipmap_motion_rebuilds_instead_of_corrupting_overlap() {
    assert_eq!(
        ShadowMapUpdate::scroll(65, 0, NVR_CASCADE_RESOLUTION),
        Some(ShadowMapUpdate::Rebuild),
    );
    assert_eq!(
        ShadowMapUpdate::scroll(0, 0, NVR_CASCADE_RESOLUTION),
        Some(ShadowMapUpdate::Reuse),
    );
    assert_eq!(ShadowMapUpdate::scroll(1, 1, 0), None);
}

#[test]
fn clipmap_delta_accepts_only_exact_same_basis_texel_motion() {
    let retained = [
        [1.0, 0.0, 0.0, 0.0],
        [0.0, 1.0, 0.0, 0.0],
        [0.0, 0.0, 1.0, 0.0],
        [0.0, 0.0, 0.0, 1.0],
    ];
    let mut desired = retained;
    desired[3][0] = 37.0 / 1_024.0;
    desired[3][1] = 23.0 / 1_024.0;
    assert_eq!(
        clipmap_texel_delta(retained, desired, NVR_CASCADE_RESOLUTION),
        Some([37, -23])
    );

    desired[0][0] += 0.01;
    assert_eq!(
        clipmap_texel_delta(retained, desired, NVR_CASCADE_RESOLUTION),
        None,
        "a changed light basis cannot reinterpret retained EVSM moments"
    );
}

#[test]
fn point_sampler_unbinds_exist_only_when_a_cube_face_is_scheduled() {
    let idle = ShadowFramePlan::from_updates([ShadowMapUpdate::Reuse; CASCADE_COUNT], 0, 0);
    let one_face = ShadowFramePlan::from_updates([ShadowMapUpdate::Reuse; CASCADE_COUNT], 1, 0);

    assert_eq!(idle.sampler_unbind_count(), 0);
    assert_eq!(one_face.sampler_unbind_count(), 16);
}

#[test]
fn copied_actor_bounds_cover_each_intersected_cube_direction() {
    let bounds = [[10.0, 0.0, 0.0, 1.0], [-10.0, 0.0, 0.0, 1.0]];
    let faces = super::native::point_light_dynamic_faces_from_bounds(&bounds, [0.0; 3], 64.0);
    assert_ne!(faces & 0b00_0001, 0, "+X actor missing from cube coverage");
    assert_ne!(faces & 0b00_0010, 0, "-X actor missing from cube coverage");
}

#[test]
fn actors_outside_a_point_lights_finite_volume_schedule_no_cube_work() {
    let distant_actor = [[1_000.0, 0.0, 0.0, 1.0]];
    let faces =
        super::native::point_light_dynamic_faces_from_bounds(&distant_actor, [0.0; 3], 64.0);

    assert_eq!(
        faces, 0,
        "angular cube-face coverage admitted an actor which cannot intersect the finite light"
    );
}

#[test]
fn selected_point_lights_require_a_complete_canonical_root_inventory() {
    assert!(point_caster_inventory_is_complete(0, false));
    assert!(point_caster_inventory_is_complete(12, true));
    assert!(
        !point_caster_inventory_is_complete(1, false),
        "a partial inventory could cache a cube face without its occluding wall"
    );
}

#[test]
fn terminated_manager_light_chain_ignores_a_stale_cached_count() {
    assert!(
        manager_light_chain_is_complete(2, 1, false, 2),
        "a terminating native chain was rejected only because its cached count lagged"
    );
    assert!(
        manager_light_chain_is_complete(1, 2, false, 2),
        "a terminating native chain was rejected only because its cached count led"
    );
    assert!(
        !manager_light_chain_is_complete(2, 2, true, 2),
        "an over-limit or cyclic chain was certified from a bounded prefix"
    );
}

#[test]
fn native_traversal_limits_reject_the_first_unvisited_element() {
    let mut budget = TraversalBudget::new(2);
    assert!(budget.claim());
    assert!(budget.claim());
    assert!(
        !budget.claim(),
        "a bounded walk certified an unvisited native element as complete"
    );

    assert_eq!(complete_bounded_count(2, 2), Some(2));
    assert_eq!(
        complete_bounded_count(3, 2),
        None,
        "a native array count was truncated instead of rejecting partial shadow work"
    );
}

#[test]
fn consumer_retains_a_complete_publication_for_the_next_scene_pre_epoch() {
    assert!(publication_epoch_is_usable(41, 41));
    assert!(
        publication_epoch_is_usable(41, 42),
        "the common shadow producer runs before the outer world transaction and must remain consumable at its next pre-alpha boundary"
    );
    assert!(publication_epoch_is_usable(u32::MAX, 0));
    assert!(!publication_epoch_is_usable(41, 43));
    assert!(!publication_epoch_is_usable(42, 41));
}

#[test]
fn common_producer_does_not_require_the_later_world_context() {
    let pipeline = ShadowPipeline::default();
    let identity = pipeline
        .current_publication_identity(SceneKind::Exterior, 0)
        .expect("the common producer precedes RenderWorldSceneGraph");
    assert_eq!(identity.transaction, 0);
    assert_eq!(identity.scene, SceneKind::Exterior);
}

#[test]
fn nonzero_receiver_transaction_requires_every_exact_owner() {
    let publication = ShadowPublicationIdentity {
        render_epoch: 41,
        transaction: 9,
        scene: SceneKind::Exterior,
        invocation: 0,
        color_surface: 0x1111,
        depth_surface: 0x2222,
        device_generation: 3,
    };
    assert!(publication_identity_is_usable(publication, publication));
    assert!(!publication_identity_is_usable(
        ShadowPublicationIdentity {
            transaction: 0,
            ..publication
        },
        publication,
    ));
    for consumer in [
        ShadowPublicationIdentity {
            transaction: 10,
            ..publication
        },
        ShadowPublicationIdentity {
            invocation: 1,
            ..publication
        },
        ShadowPublicationIdentity {
            color_surface: 0x3333,
            ..publication
        },
        ShadowPublicationIdentity {
            depth_surface: 0x4444,
            ..publication
        },
        ShadowPublicationIdentity {
            device_generation: 4,
            ..publication
        },
    ] {
        assert!(!publication_identity_is_usable(publication, consumer));
    }
}

#[test]
fn nested_world_context_restores_the_exact_outer_receiver() {
    let mut pipeline = ShadowPipeline::default();
    let camera = crate::backend::CameraFrame::default();
    let outer = pipeline.begin_world_context(0x1000, 0x2000, 0x3000, camera, camera);
    let outer_identity = pipeline
        .current_publication_identity(SceneKind::Exterior, 0)
        .expect("outer world context");
    let inner = pipeline.begin_world_context(0x4000, 0x5000, 0x6000, camera, camera);
    let inner_identity = pipeline
        .current_publication_identity(SceneKind::Exterior, 0)
        .expect("inner world context");
    assert_ne!(inner_identity.transaction, outer_identity.transaction);
    assert_eq!(inner_identity.color_surface, 0x4000);
    pipeline.end_world_context(inner);
    assert_eq!(
        pipeline.current_publication_identity(SceneKind::Exterior, 0),
        Some(outer_identity),
    );
    pipeline.end_world_context(outer);
    assert_eq!(
        pipeline
            .current_publication_identity(SceneKind::Exterior, 0)
            .expect("producer identity after receiver closes")
            .transaction,
        0,
    );
}

#[test]
fn receiver_workload_is_full_resolution_and_non_temporal() {
    let plan = DeferredReceiverPlan::new(3_440, 1_440).expect("ultrawide receiver plan");
    let output_pixels = 3_440_u64 * 1_440;
    assert_eq!((plan.width, plan.height), (3_440, 1_440));
    assert_eq!(plan.directional_pixels, output_pixels);
    assert_eq!(plan.point_pixels, output_pixels);
    assert_eq!(plan.history_pixels, 0);
}

#[test]
fn actor_crop_optimization_never_fails_the_shadow_transaction() {
    assert_eq!(
        actor_overlay_projection_plan(false, false, false, false),
        ActorOverlayProjectionPlan::NoWork,
    );
    assert_eq!(
        actor_overlay_projection_plan(true, false, true, true),
        ActorOverlayProjectionPlan::NoWork,
        "a depth-scheduled actor outside the retained projection has no overlay work",
    );
    for (bounds_valid, crop_valid) in [(false, false), (true, false)] {
        assert_eq!(
            actor_overlay_projection_plan(true, true, bounds_valid, crop_valid),
            ActorOverlayProjectionPlan::FullProjection,
            "invalid optional crop data must fall back to the complete cascade projection",
        );
    }
    assert_eq!(
        actor_overlay_projection_plan(true, true, true, true),
        ActorOverlayProjectionPlan::Cropped,
    );
}

#[test]
fn empty_interior_publication_performs_no_depth_or_color_transaction() {
    assert!(!consumer_has_shadow_work(false, 0));
    assert!(consumer_has_shadow_work(false, 1));
    assert!(consumer_has_shadow_work(true, 0));

    let no_visible_points = point_consumer_plan([None; NVR_POINT_LIGHT_COUNT], 12);
    assert!(no_visible_points.is_empty());
    assert_eq!(
        ShadowConsumerWorkPlan::new(false, no_visible_points),
        None,
        "selected but fully offscreen point lights admitted a color transaction"
    );
    let directional = ShadowConsumerWorkPlan::new(true, no_visible_points)
        .expect("directional composition remains visible without local lights");
    assert!(directional.has_directional_work());
    assert!(!directional.has_point_work());
}

#[test]
fn expensive_receiver_visibility_is_full_resolution_and_never_temporal() {
    let plan = DeferredReceiverPlan::new(3_440, 1_440).expect("ultrawide receiver plan");
    let output_pixels = 3_440_u64 * 1_440;

    assert_eq!(plan.width, 3_440);
    assert_eq!(plan.height, 1_440);
    assert_eq!(plan.directional_pixels, output_pixels);
    assert_eq!(plan.point_pixels, output_pixels);
    assert_eq!(
        plan.history_pixels, 0,
        "shadow masks must not trail the camera"
    );
    assert_eq!(plan.full_resolution_shadow_map_samples, output_pixels);
}

#[test]
fn native_shadow_scene_light_layout_and_geometry_list_lifetime_are_explicit() {
    assert_eq!(NativeLayout::SHADOW_SCENE_LIGHT_GEOMETRY_LIST, 0xE0);
    assert_eq!(NativeLayout::SHADOW_SCENE_LIGHT_POINT, 0xF4);
    assert_eq!(NativeLayout::SHADOW_SCENE_LIGHT_AMBIENT, 0xF5);
    assert_eq!(NativeLayout::SHADOW_SCENE_LIGHT_SOURCE, 0xF8);
    assert_eq!(NativeLayout::SHADOW_SCENE_LIGHT_RENDER_TARGET, 0x10C);
    assert_eq!(NativeLayout::SHADOW_SCENE_LIGHT_ENABLED, 0x110);
    assert_eq!(NativeLayout::SHADOW_SCENE_LIGHT_SIZE, 0x250);
    assert!(NativeLayout::SHADOW_GEOMETRY_LIST_VALID_ONLY_DURING_COMMON_PREFIX_EPOCH);
}

#[test]
fn generation_draw_calls_and_register_ranges_match_nvr_abi() {
    assert_eq!(GeometryKind::TriStrips.render_address(), 0x00E7_4840);
    assert_eq!(GeometryKind::TriShape.render_address(), 0x00E7_45A0);
    assert_eq!(GeometryKind::Skinned.render_address(), 0x00E6_D310);
    assert_eq!(ShadowGenerationAbi::CALCULATE_BONE_MATRICES, 0x00E6_FE30);
    assert_eq!(ShadowGenerationAbi::WORLD_ROWS, 0..4);
    assert_eq!(ShadowGenerationAbi::VIEW_PROJECTION_ROWS, 4..8);
    assert_eq!(ShadowGenerationAbi::GEOMETRY_DATA, 8);
    assert_eq!(ShadowGenerationAbi::BONE_ROWS, 9..63);
    assert_eq!(ShadowGenerationAbi::SPEEDTREE_ROWS, 63..140);
    assert_eq!(ShadowGenerationAbi::TERRAIN_LOD_ROWS, 140..146);
    assert_eq!(ShadowGenerationAbi::DIFFUSE_SAMPLER, 0);
}

#[test]
fn dynamic_and_experimental_sun_admission_are_independent() {
    let dynamic_exterior_only = ShadowSettings {
        enabled: true,
        exterior_enabled: true,
        interior_enabled: false,
        sun_shadows: false,
    };
    assert!(dynamic_exterior_only.point_enabled_for(SceneKind::Exterior));
    assert!(!dynamic_exterior_only.directional_enabled_for(SceneKind::Exterior));
    assert!(dynamic_exterior_only.enabled_for(SceneKind::BehavesLikeExterior));
    assert!(!dynamic_exterior_only.enabled_for(SceneKind::Interior));

    let interior_only = ShadowSettings {
        enabled: true,
        exterior_enabled: false,
        interior_enabled: true,
        sun_shadows: false,
    };
    assert!(!interior_only.enabled_for(SceneKind::Exterior));
    assert!(interior_only.enabled_for(SceneKind::Interior));
    assert!(
        !ShadowSettings {
            enabled: false,
            ..interior_only
        }
        .enabled_for(SceneKind::Interior)
    );

    let sun_only = ShadowSettings {
        enabled: true,
        exterior_enabled: false,
        interior_enabled: false,
        sun_shadows: true,
    };
    assert!(!sun_only.point_enabled_for(SceneKind::Exterior));
    assert!(sun_only.directional_enabled_for(SceneKind::Exterior));
    assert!(sun_only.directional_enabled_for(SceneKind::BehavesLikeExterior));
    assert!(!sun_only.directional_enabled_for(SceneKind::Interior));
    assert!(sun_only.enabled_for(SceneKind::Exterior));
    assert!(!sun_only.enabled_for(SceneKind::Interior));
}

#[test]
fn exterior_visibility_and_interior_local_light_deficit_have_distinct_semantics() {
    let darkness = 0.75;
    let exterior = composite_shadow_factor(SceneKind::Exterior, 0.8, 0.4, darkness)
        .expect("finite exterior factor");
    assert!((exterior - 0.55).abs() < 0.000_001);
    assert_eq!(interior_shadow_factor(0.0, 0.0, darkness), Some(1.0));
    assert_eq!(interior_shadow_factor(0.75, 0.75, darkness), Some(1.0));
    assert_eq!(interior_shadow_factor(0.0, 1.0, darkness), Some(0.25));
    assert_eq!(interior_shadow_factor(0.25, 0.75, darkness), Some(0.625));
    assert!(composite_shadow_factor(SceneKind::Interior, 0.0, 0.0, darkness).is_none());
    assert!(interior_shadow_factor(f32::NAN, 1.0, darkness).is_none());
    assert!(composite_shadow_factor(SceneKind::Exterior, f32::NAN, 1.0, darkness).is_none());
}

#[test]
fn common_hook_has_exactly_one_prefix_or_one_replacement_tail_path() {
    let settings = ShadowSettings::default();
    let native = settings.hook_action(SceneKind::Exterior, false, true);
    assert_eq!(native, HookAction::NativePrefix);
    assert_eq!(native.native_prefix_calls(), 1);
    assert_eq!(native.explicit_tail_calls(), 0);

    let replacement = settings.hook_action(SceneKind::Exterior, true, true);
    assert_eq!(replacement, HookAction::ReplacementThenTail);
    assert_eq!(replacement.native_prefix_calls(), 0);
    assert_eq!(replacement.explicit_tail_calls(), 1);

    let disabled_scene = ShadowSettings {
        interior_enabled: false,
        ..settings
    }
    .hook_action(SceneKind::Interior, true, true);
    assert_eq!(disabled_scene, HookAction::TailOnly);
    assert_eq!(disabled_scene.native_prefix_calls(), 0);
    assert_eq!(disabled_scene.explicit_tail_calls(), 1);
    let disabled_while_preparing = ShadowSettings {
        interior_enabled: false,
        ..settings
    }
    .hook_action(SceneKind::Interior, true, false);
    assert_eq!(disabled_while_preparing, HookAction::TailOnly);

    let unavailable = settings.hook_action(SceneKind::Exterior, true, false);
    assert_eq!(unavailable, HookAction::NativePrefix);
    for action in [
        native,
        replacement,
        disabled_scene,
        disabled_while_preparing,
        unavailable,
    ] {
        assert_eq!(
            action.native_prefix_calls() + action.explicit_tail_calls(),
            1,
            "the native tail is already included by the native prefix"
        );
    }
}

#[test]
fn stable_main_view_refreshes_only_invalid_cascades() {
    let mut scheduler = CascadeScheduler::default();
    let first = scheduler.plan_at_millis(CascadeDirty::all(), 0);
    assert_eq!(first.render, [true; CASCADE_COUNT]);
    scheduler.commit(first);

    for now_millis in [16, 32, 33, 1_000] {
        let stable = scheduler.plan_at_millis(CascadeDirty::none(), now_millis);
        assert_eq!(stable.render, [false; CASCADE_COUNT]);
        scheduler.commit(stable);
    }

    let near_only = scheduler.plan_at_millis(CascadeDirty::from_mask(1), 100);
    assert_eq!(near_only.render, [true, false, false, false]);
    scheduler.commit(near_only);
    let lod_only = scheduler.plan_at_millis(CascadeDirty::from_mask(1 << 3), 101);
    assert_eq!(lod_only.render, [false, false, false, true]);
}

#[test]
fn late_presentations_do_not_create_wall_clock_shadow_work() {
    let mut scheduler = CascadeScheduler::default();
    let initial = scheduler.plan_at_millis(CascadeDirty::all(), 0);
    scheduler.commit(initial);

    let late = scheduler.plan_at_millis(CascadeDirty::none(), 70);
    assert_eq!(late.render, [false; CASCADE_COUNT]);
    scheduler.commit(late);
    let recovered = scheduler.plan_at_millis(CascadeDirty::from_mask(0b0100), 99);
    assert_eq!(recovered.render, [false, false, true, false]);
}

#[test]
fn directional_work_scales_with_invalidations_not_elapsed_time() {
    let mut scheduler = CascadeScheduler::default();
    let initial = scheduler.plan_at_millis(CascadeDirty::all(), 0);
    scheduler.commit(initial);
    let mut stationary_maps = 0;
    let mut animated_near_static_maps = 0;
    let mut animated_near_overlays = 0;
    for frame in 1..=120 {
        stationary_maps += scheduler
            .plan_at_millis(CascadeDirty::none(), frame * 8)
            .render
            .into_iter()
            .filter(|render| *render)
            .count();
        let work = directional_caster_work(1, 1, true);
        let near =
            scheduler.plan_at_millis(CascadeDirty::from_mask(work.static_map_mask), frame * 8);
        animated_near_static_maps += near.render.into_iter().filter(|render| *render).count();
        animated_near_overlays += usize::from(work.actor_overlay_mask & 1 != 0);
        scheduler.commit(near);
    }
    assert_eq!(stationary_maps, 0);
    assert_eq!(animated_near_static_maps, 0);
    assert_eq!(animated_near_overlays, 120);
}

#[test]
fn cascade_caster_threshold_matches_nvr_pixel_coverage_policy() {
    let radius = 2_048.0;
    assert_eq!(
        cascade_minimum_caster_radius(0, radius, NVR_CASCADE_RESOLUTION),
        Some(1.0)
    );
    assert_eq!(
        cascade_minimum_caster_radius(1, radius, NVR_CASCADE_RESOLUTION),
        Some(1.0)
    );
    assert_eq!(
        cascade_minimum_caster_radius(2, radius, NVR_CASCADE_RESOLUTION),
        Some(10.0)
    );
    assert_eq!(
        cascade_minimum_caster_radius(3, radius, NVR_CASCADE_RESOLUTION),
        Some(10.0)
    );
    assert!(cascade_minimum_caster_radius(4, radius, NVR_CASCADE_RESOLUTION).is_none());
    assert!(cascade_minimum_caster_radius(0, f32::NAN, NVR_CASCADE_RESOLUTION).is_none());
    assert!(cascade_minimum_caster_radius(0, radius, 0).is_none());
}

#[test]
fn directional_form_profiles_match_modern_nvr_defaults() {
    const ACTIVATOR: u8 = 0x15;
    const APPARATUS_COMPATIBILITY: u8 = 0xFE;
    const BOOK: u8 = 0x19;
    const CONTAINER: u8 = 0x1B;
    const DOOR: u8 = 0x1C;
    const MISC: u8 = 0x1F;
    const STATIC: u8 = 0x20;
    const STATIC_COLLECTION: u8 = 0x21;
    const MOVABLE_STATIC: u8 = 0x22;
    const TREE: u8 = 0x25;
    const FURNITURE: u8 = 0x27;
    const NPC: u8 = 0x2A;
    const CREATURE: u8 = 0x2B;
    const LEVELED_CREATURE: u8 = 0x2C;
    const LAND: u8 = 0x42;

    let exact_profiles = [
        (ACTIVATOR, [true, true, true, false]),
        (APPARATUS_COMPATIBILITY, [false; CASCADE_COUNT]),
        (BOOK, [true, true, false, false]),
        (CONTAINER, [true, true, true, false]),
        (DOOR, [true; CASCADE_COUNT]),
        (MISC, [true; CASCADE_COUNT]),
        (STATIC, [true; CASCADE_COUNT]),
        (STATIC_COLLECTION, [true; CASCADE_COUNT]),
        (MOVABLE_STATIC, [true; CASCADE_COUNT]),
        (TREE, [true; CASCADE_COUNT]),
        (FURNITURE, [true, true, true, false]),
        (NPC, [true, true, true, false]),
        (CREATURE, [true, true, true, false]),
        (LEVELED_CREATURE, [true, true, true, false]),
        (LAND, [false; CASCADE_COUNT]),
    ];
    for (form, expected) in exact_profiles {
        for (cascade, expected) in expected.into_iter().enumerate() {
            assert_eq!(
                directional_form_type_is_enabled(cascade, form),
                expected,
                "form {form:#04x}, cascade {cascade}"
            );
        }
    }
    assert!(!directional_form_type_is_enabled(CASCADE_COUNT, STATIC));
}

#[test]
fn contact_depth_rejects_clear_endpoints_and_non_finite_samples() {
    let epsilon = 1.0 / 65_536.0;
    assert!(!depth_sample_is_geometry(0.0, epsilon));
    assert!(!depth_sample_is_geometry(1.0, epsilon));
    assert!(!depth_sample_is_geometry(f32::NAN, epsilon));
    assert!(depth_sample_is_geometry(0.25, epsilon));
    assert!(depth_sample_is_geometry(0.75, epsilon));
}

#[test]
fn contact_distance_reaches_camera_depth_independently_of_cascade_partition() {
    assert_eq!(
        effective_contact_distance(180_000.0, 28_000.0),
        Some(28_000.0)
    );
    assert_eq!(effective_contact_distance(2_000.0, 28_000.0), Some(2_000.0));
    assert!(effective_contact_distance(f32::NAN, 28_000.0).is_none());
    assert!(effective_contact_distance(2_000.0, 0.0).is_none());
}

#[test]
fn sun_stabilization_quantizes_and_smooths_only_small_motion() {
    fn direction(yaw_degrees: f32, pitch_degrees: f32) -> [f32; 3] {
        let yaw = yaw_degrees.to_radians();
        let pitch = pitch_degrees.to_radians();
        [
            pitch.cos() * yaw.cos(),
            pitch.cos() * yaw.sin(),
            pitch.sin(),
        ]
    }

    let quantized = stabilize_sun_direction(None, direction(12.49, 7.12))
        .expect("a finite sky direction is valid");
    let expected = direction(12.0, 7.0);
    assert!(
        quantized
            .into_iter()
            .zip(expected)
            .all(|(actual, expected)| (actual - expected).abs() < 0.000_001)
    );

    let previous = direction(0.0, 0.0);
    let smoothed = stabilize_sun_direction(Some(previous), direction(4.0, 0.0))
        .expect("small changes are smoothed");
    let smoothed_yaw = smoothed[1].atan2(smoothed[0]).to_degrees();
    assert!((smoothed_yaw - 0.4).abs() < 0.001);

    let jumped = stabilize_sun_direction(Some(previous), direction(10.0, 0.0))
        .expect("large changes remain valid");
    let jumped_yaw = jumped[1].atan2(jumped[0]).to_degrees();
    assert!((jumped_yaw - 10.0).abs() < 0.000_01);
    assert!(stabilize_sun_direction(None, [f32::NAN, 0.0, 0.0]).is_none());
}

#[test]
fn sun_work_generation_latches_one_quantized_target_until_all_maps_complete() {
    use super::math::directional_generation_sun;
    let previous = [1.0, 0.0, 0.0];
    let direction = |angle: f32| {
        let angle = angle.to_radians();
        [angle.cos(), angle.sin(), 0.0]
    };
    let first = direction(1.0);
    let first_target = stabilize_sun_direction(None, first).unwrap();
    let target = directional_generation_sun(Some(previous), [previous; 4], first, true).unwrap();
    assert_eq!(
        target, first_target,
        "interpolated sun targets repeatedly redraw the same map family"
    );
    let partial = [first_target, previous, previous, previous];
    let next = direction(2.0);
    assert_eq!(
        directional_generation_sun(Some(target), partial, next, true),
        Some(target),
        "an incomplete family chased another generation target"
    );
    assert_eq!(
        directional_generation_sun(Some(target), [target; 4], next, true),
        stabilize_sun_direction(None, next),
        "a completed family ignored the new native sun target"
    );
    let jump = direction(10.0);
    assert_eq!(
        directional_generation_sun(Some(target), partial, jump, true),
        stabilize_sun_direction(None, jump),
        "a weather/time jump retained the stale target"
    );
    assert_eq!(
        directional_generation_sun(Some(previous), partial, next, false),
        stabilize_sun_direction(Some(previous), next),
        "surface-only smoothing changed"
    );
    assert!(
        directional_generation_sun(Some(target), partial, [f32::NAN, 0.0, 0.0], true).is_none()
    );
}

#[test]
fn practical_splits_are_contiguous_monotonic_and_match_nvr_quality_defaults() {
    let splits =
        practical_cascade_splits(5.0, 28_000.0, 6_000.0, 0.9).expect("valid Fallout camera");
    assert_eq!(splits[0].near, 15.0);
    assert!((splits[CASCADE_COUNT - 1].far - 6_005.0).abs() < 0.01);
    for (index, split) in splits.iter().enumerate() {
        assert!(split.near.is_finite() && split.far.is_finite());
        assert!(split.far > split.near);
        if index > 0 {
            assert!((split.near - splits[index - 1].far).abs() < 0.001);
        }
    }
    assert!(practical_cascade_splits(0.0, f32::NAN, 6_000.0, 0.9).is_none());
    assert!(practical_cascade_splits(20.0, 10.0, 6_000.0, 0.9).is_none());
}

#[test]
fn every_shadow_distance_uses_nvrs_exact_practical_partition() {
    let short = practical_cascade_splits(5.0, 28_000.0, 1_000.0, 0.9).expect("short shadow range");
    let default =
        practical_cascade_splits(5.0, 28_000.0, 6_000.0, 0.9).expect("default shadow range");
    let extended =
        practical_cascade_splits(5.0, 28_000.0, 20_000.0, 0.9).expect("extended shadow range");

    assert!(short[0].far < default[0].far);
    assert!(
        extended[0].far > default[0].far,
        "NVR derives every split from the configured range; a private near anchor creates non-NVR cascade transitions"
    );
    assert!(
        extended[2].far > 4_000.0,
        "the actor-capable far cascade must expand instead of stranding all distant actors in the LOD-only profile"
    );
    assert!((short[3].far - 1_005.0).abs() < 0.01);
    assert!((extended[3].far - 20_005.0).abs() < 0.01);
}

#[test]
fn receiver_selection_chooses_the_smallest_current_slice_and_blends_outward() {
    let spheres = [
        [100.0, 0.0, 0.0, 100.0],
        [300.0, 0.0, 0.0, 240.0],
        [900.0, 0.0, 0.0, 700.0],
        [2_500.0, 0.0, 0.0, 2_000.0],
    ];
    assert_eq!(
        cascade_sphere_selection([50.0, 0.0, 0.0], spheres),
        Some(CascadeSphereSelection {
            cascade: 0,
            next: None,
            blend: 0.0,
        })
    );
    let overlap = cascade_sphere_selection([195.0, 0.0, 0.0], spheres)
        .expect("receiver in near-to-middle blend shell");
    assert_eq!(overlap.cascade, 0);
    assert_eq!(overlap.next, Some(1));
    assert!((overlap.blend - 0.5).abs() < 0.001);
    assert_eq!(
        cascade_sphere_selection([420.0, 120.0, 0.0], spheres)
            .expect("off-axis receiver belongs to middle sphere")
            .cascade,
        1
    );
    assert!(cascade_sphere_selection([10_000.0, 0.0, 0.0], spheres).is_none());
}

#[test]
fn contact_filter_is_fused_into_the_existing_compositor() {
    let work = contact_consumer_work();
    assert_eq!(work.passes, 1);
    assert_eq!(work.texture_samples, 7);
}

#[test]
fn final_shadow_composition_uses_distinct_directional_and_local_identities() {
    let source = [0.8, 0.6, 0.4];
    let clear = source_owned_shadow_radiance(
        source,
        false,
        SceneKind::Exterior,
        0.0,
        1.0,
        [1.0; 3],
        [1.0; 3],
        1.0,
    )
    .expect("finite clear pixel");
    assert_eq!(clear, source);
    let receiver = source_owned_shadow_radiance(
        source,
        true,
        SceneKind::Exterior,
        0.5,
        0.8,
        [0.1; 3],
        [0.1; 3],
        0.5,
    )
    .expect("finite receiver");
    // The analytic local estimate would produce [0.47, 0.35, 0.23]. That is
    // below the native surface's directional-only lower bound and therefore
    // owns ambient energy it cannot identify.
    assert!((receiver[0] - 0.48).abs() < 1.0e-6);
    assert!((receiver[1] - 0.36).abs() < 1.0e-6);
    assert!((receiver[2] - 0.24).abs() < 1.0e-6);
}

#[test]
fn interior_composition_subtracts_only_rgb_energy_proven_occluded() {
    let source = [0.8, 0.7, 0.6];
    let result = source_owned_shadow_radiance(
        source,
        true,
        SceneKind::Interior,
        1.0,
        0.0,
        [0.4, 0.2, 0.0],
        [0.4, 0.2, 0.0],
        0.5,
    )
    .expect("finite local-light receiver");
    assert_eq!(result, [0.4, 0.35, 0.6]);
    let emitter = [3.0, 2.0, 1.2];
    assert_eq!(
        source_owned_shadow_radiance(
            emitter,
            true,
            SceneKind::Interior,
            0.0,
            1.0,
            [1.0; 3],
            [1.0; 3],
            1.0,
        ),
        Some(emitter)
    );
}

#[test]
fn nighttime_exterior_uses_the_same_full_range_as_interior_dynamic_shadows() {
    let source = [0.8, 0.7, 0.6];
    let fully_occluded = exterior_point_shadow_radiance(
        source,
        true,
        [0.0, 0.0, 1.0],
        SunCompetition::default(),
        [0.3; 3],
        [0.3; 3],
        1.0,
    )
    .expect("finite nighttime exterior receiver");
    assert_eq!(fully_occluded, [0.0; 3]);
    assert_eq!(
        exterior_point_shadow_radiance(
            source,
            true,
            [0.0, 0.0, 1.0],
            SunCompetition::default(),
            [0.3; 3],
            [0.3; 3],
            0.0,
        ),
        Some(source),
        "zero darkness must be exact identity"
    );
    assert_eq!(
        exterior_point_shadow_radiance(
            source,
            false,
            [0.0; 3],
            SunCompetition::default(),
            [0.3; 3],
            [0.3; 3],
            1.0,
        ),
        Some(source),
        "clear and sky pixels must not be darkened"
    );
}

#[test]
fn native_sun_competes_with_dynamic_occlusion_only_on_sun_facing_exteriors() {
    let source = [0.8, 0.7, 0.6];
    let total = [0.25; 3];
    let sun =
        SunCompetition::from_native([0.0, 0.0, 2.0], [1.0; 3], 1.0).expect("finite native sun");

    let rejected_global_attenuation = point_only_shadow_radiance(source, true, total, total, 1.0)
        .expect("finite rejected compositor");
    assert_eq!(rejected_global_attenuation, [0.0; 3]);

    let sun_facing =
        exterior_point_shadow_radiance(source, true, [0.0, 0.0, 1.0], sun, total, total, 1.0)
            .expect("finite sun-facing receiver");
    assert_eq!(sun_facing, source.map(|channel| channel * 0.8));
    assert!(
        sun_facing
            .into_iter()
            .zip(rejected_global_attenuation)
            .all(|(corrected, rejected)| corrected > rejected),
        "negative control did not reproduce sunlight being globally attenuated"
    );

    let back_facing =
        exterior_point_shadow_radiance(source, true, [0.0, 0.0, -1.0], sun, total, total, 1.0)
            .expect("finite back-facing receiver");
    assert_eq!(back_facing, rejected_global_attenuation);
}

#[test]
fn sunlight_competition_is_weather_colored_monotonic_and_finite() {
    let source = [1.0; 3];
    let point = [0.25; 3];
    let colored = SunCompetition::from_native([0.0, 0.0, 1.0], [1.0, 0.25, 0.0], 1.0)
        .expect("finite colored sun");
    let result =
        exterior_point_shadow_radiance(source, true, [0.0, 0.0, 1.0], colored, point, point, 1.0)
            .expect("finite colored competition");
    assert_eq!(result, [0.8, 0.5, 0.0]);
    assert!(
        result
            .into_iter()
            .all(|channel| (0.0..=1.0).contains(&channel))
    );

    let half_daylight =
        SunCompetition::from_native([0.0, 0.0, 1.0], [1.0; 3], 0.5).expect("finite sunset");
    let full_daylight =
        SunCompetition::from_native([0.0, 0.0, 1.0], [1.0; 3], 1.0).expect("finite midday");
    let sunset = exterior_point_shadow_radiance(
        source,
        true,
        [0.0, 0.0, 1.0],
        half_daylight,
        point,
        point,
        1.0,
    )
    .expect("finite sunset receiver");
    let midday = exterior_point_shadow_radiance(
        source,
        true,
        [0.0, 0.0, 1.0],
        full_daylight,
        point,
        point,
        1.0,
    )
    .expect("finite midday receiver");
    assert!(
        midday
            .into_iter()
            .zip(sunset)
            .all(|(day, dusk)| day >= dusk)
    );

    assert!(SunCompetition::from_native([0.0; 3], [1.0; 3], 1.0).is_none());
    assert!(SunCompetition::from_native([0.0, 0.0, 1.0], [f32::NAN; 3], 1.0).is_none());
}

#[test]
fn interior_darkness_controls_occluded_fraction_not_analytic_light_scale() {
    let source = [0.8, 0.7, 0.6];
    let bright_estimate = source_owned_shadow_radiance(
        source,
        true,
        SceneKind::Interior,
        1.0,
        0.0,
        [0.8, 0.6, 0.4],
        [0.4, 0.3, 0.2],
        0.5,
    )
    .expect("finite bright-light estimate");
    let dim_estimate = source_owned_shadow_radiance(
        source,
        true,
        SceneKind::Interior,
        1.0,
        0.0,
        [0.2, 0.15, 0.1],
        [0.1, 0.075, 0.05],
        0.5,
    )
    .expect("finite dim-light estimate");

    assert_eq!(
        bright_estimate, dim_estimate,
        "equal cube-proven occluded fractions must obey the same darkness setting regardless of the replacement light estimate's absolute scale"
    );
    assert_eq!(bright_estimate, [0.6, 0.525, 0.45000002]);
    let fully_occluded = source_owned_shadow_radiance(
        source,
        true,
        SceneKind::Interior,
        1.0,
        0.0,
        [0.2; 3],
        [0.2; 3],
        1.0,
    )
    .expect("finite fully occluded receiver");
    assert_eq!(
        fully_occluded, [0.0; 3],
        "maximum dynamic darkness must permit a fully occluded LDR receiver to reach black"
    );
}

#[test]
fn cascade_center_is_stable_for_sub_texel_camera_motion() {
    let radius = 512.0;
    let texel = radius * 2.0 / NVR_CASCADE_RESOLUTION as f32;
    let base = snap_shadow_center([10.21, -4.13, 80.0], radius, NVR_CASCADE_RESOLUTION)
        .expect("valid cascade");
    let moved = snap_shadow_center(
        [10.21 + texel * 0.24, -4.13 - texel * 0.24, 80.0],
        radius,
        NVR_CASCADE_RESOLUTION,
    )
    .expect("valid moved cascade");
    assert_eq!(base, moved);
    assert!(snap_shadow_center([0.0; 3], 0.0, NVR_CASCADE_RESOLUTION).is_none());
}

#[test]
fn shadow_receivers_reject_native_sky_and_out_of_range_geometry() {
    assert!(shadow_receiver_is_valid(
        0.5,
        2_000.0,
        8_000.0,
        1.0 / 65_536.0
    ));
    assert!(!shadow_receiver_is_valid(
        0.0,
        2_000.0,
        8_000.0,
        1.0 / 65_536.0
    ));
    assert!(!shadow_receiver_is_valid(
        1.0,
        2_000.0,
        8_000.0,
        1.0 / 65_536.0
    ));
    assert!(!shadow_receiver_is_valid(
        0.5,
        8_000.0,
        8_000.0,
        1.0 / 65_536.0
    ));
    assert!(!shadow_receiver_is_valid(
        0.5,
        20_000.0,
        8_000.0,
        1.0 / 65_536.0
    ));
    assert!(!shadow_receiver_is_valid(
        0.5,
        f32::NAN,
        8_000.0,
        1.0 / 65_536.0
    ));
}

#[test]
fn contact_evidence_remains_active_beyond_the_last_directional_map() {
    let rejected = if 10_000.0 < 6_000.0 {
        0.3_f32.min(0.2)
    } else {
        1.0
    };
    assert_eq!(rejected, 1.0);
    assert_eq!(
        directional_contact_visibility(10_000.0, 6_000.0, 0.3, Some(0.2)),
        Some(0.2)
    );
    assert_eq!(
        directional_contact_visibility(2_000.0, 6_000.0, 0.3, Some(0.8)),
        Some(0.3)
    );
}

#[test]
fn contact_ray_uses_nvrs_cumulative_depth_comparison_positions() {
    let offsets = nvr_contact_sample_offsets();
    assert_eq!(offsets, [1.0, 3.0, 6.0, 10.0]);
    assert!(offsets.windows(2).all(|pair| pair[0] < pair[1]));
    let total_weight = offsets.into_iter().map(|offset| 1.0 / offset).sum::<f32>();
    assert!((total_weight - 1.6).abs() < 1.0e-6);
}

#[test]
fn nearby_opaque_lamp_cage_retains_cube_proven_occlusion() {
    assert_eq!(
        local_light_shadow_weight(0.0, 1.0),
        Some(0.0),
        "the singular light-origin ray became subtractable shadow energy"
    );
    let weight = local_light_shadow_weight(0.01, 1.0).expect("finite nearby receiver");
    assert!(
        weight > 0.99,
        "a radius-wide source guard suppressed the valid cage shadow: {weight}"
    );
}

#[test]
fn point_shadow_presentation_fades_do_not_cancel_from_the_ratio() {
    assert_eq!(local_light_shadow_weight(0.0, 1.0), Some(0.0));
    assert_eq!(local_light_shadow_weight(1.0, 1.0), Some(0.0));
    assert_eq!(local_light_shadow_weight(0.5, 0.0), Some(0.0));
    let middle = local_light_shadow_weight(0.5, 0.5).expect("valid weight");
    assert!((middle - 0.5).abs() < 1.0e-6);

    let hidden = local_light_shadow_energy(0.8, 0.0, middle).expect("finite energy");
    let visible = local_light_shadow_energy(0.8, 1.0, middle).expect("finite energy");
    assert_eq!(
        hidden.0, 0.8,
        "presentation fade changed native light energy"
    );
    assert_eq!(visible.0, hidden.0);
    assert!((hidden.1 - 0.4).abs() < 1.0e-6);
    assert_eq!(visible.1, 0.0);
}

#[test]
fn point_cube_publishes_the_nearest_static_or_animated_caster() {
    let wall = 0.30;
    assert_eq!(
        point_caster_depth(wall, None),
        Some(wall),
        "a static-only face became an empty animated-only shadow map"
    );
    assert_eq!(
        point_caster_depth(wall, Some(0.50)),
        Some(wall),
        "an actor behind a wall replaced the nearer wall depth"
    );
    assert_eq!(
        point_caster_depth(wall, Some(0.20)),
        Some(0.20),
        "an actor in front of a wall failed to cast"
    );
    assert_eq!(point_caster_depth(1.0, Some(0.20)), Some(0.20));

    let far_receiver = 0.60;
    let wall_visibility =
        point_shadow_visibility(wall, far_receiver, 0.001).expect("finite wall comparison");
    assert_eq!(
        wall_visibility, 0.0,
        "a wall failed to occlude its far side"
    );
    let surface_visibility =
        point_shadow_visibility(wall, wall, 0.001).expect("finite surface comparison");
    assert_eq!(surface_visibility, 1.0, "the wall shadowed its own surface");
}

#[test]
fn replaced_point_cube_fades_in_without_restarting_each_publication() {
    let first = point_shadow_transition(0, 0, 0x1000, 10_000, 250).expect("new light");
    assert_eq!(first, (0x1000, 10_000, 0.0));
    let middle =
        point_shadow_transition(first.0, first.1, 0x1000, 10_125, 250).expect("stable light");
    assert!((middle.2 - 0.5).abs() < 1.0e-6);
    let complete =
        point_shadow_transition(middle.0, middle.1, 0x1000, 10_250, 250).expect("completed light");
    assert_eq!(complete.2, 1.0);
    let replacement = point_shadow_transition(complete.0, complete.1, 0x2000, 10_251, 250)
        .expect("replacement light");
    assert_eq!(replacement, (0x2000, 10_251, 0.0));

    let longer = point_shadow_transition(first.0, first.1, 0x1000, 10_250, 750)
        .expect("configurable transition");
    assert!(
        longer.2 < complete.2,
        "a longer configured duration must slow the same elapsed fade"
    );
    assert_eq!(
        point_shadow_transition(0, 0, 0x3000, 1, 0),
        Some((0x3000, 1, 1.0)),
        "a defensive zero duration must remain finite and immediate"
    );
}

#[test]
fn stationary_lamp_transition_advances_without_producer_republication() {
    let first = point_shadow_transition(0, 0, 0x1000, 10_000, 750).expect("new lamp");
    let consumer_weight = point_shadow_presentation_weight(
        [0.0, 0.0, 0.0],
        512.0,
        [0.0, 1.0, 0.0],
        NVR_POINT_DRAW_DISTANCE,
        first.2,
        first.1,
        10_375,
        750,
    )
    .expect("consumer weight");

    assert!(
        (consumer_weight - 0.5).abs() < 1.0e-6,
        "a stationary lamp froze at its producer weight instead of advancing on the consumer frame"
    );
}

#[test]
fn animated_actors_never_redraw_static_directional_geometry() {
    let mut scheduler = CascadeScheduler::default();
    let initial = scheduler.plan_at_millis(CascadeDirty::all(), 0);
    scheduler.commit(initial);
    let work = directional_caster_work(0b0111, 0b0111, true);
    assert_eq!(work.actor_overlay_mask, 0b0111);
    assert_eq!(
        work.static_map_mask, 0,
        "a populated exterior redraws complete middle/far terrain and buildings every frame"
    );
    let plan = scheduler.plan_at_millis(CascadeDirty::from_mask(work.static_map_mask), 8);
    assert_eq!(plan.render, [false; 4]);

    let overflow = directional_caster_work(0b0111, 0b0111, false);
    assert_eq!(overflow.actor_overlay_mask, 0);
    assert_eq!(overflow.static_map_mask, 0b0111);
}

#[test]
fn application_culled_player_does_not_schedule_an_empty_actor_overlay() {
    assert!(directional_actor_root_is_active(true, 0));
    assert!(
        !directional_actor_root_is_active(true, 1),
        "first-person app-culling still scheduled a 2048x2048 four-sample actor map"
    );
    assert!(!directional_actor_root_is_active(false, 0));
}

#[test]
fn actor_crossing_outer_cascades_invalidates_departed_and_arrived_maps() {
    let work = directional_caster_work(0b0010, 0b0100, true);
    assert_eq!(work.actor_overlay_mask, 0b0100);

    assert_eq!(
        work.static_map_mask, 0,
        "actor departure/arrival must clear private actor maps, not rebuild static geometry"
    );
}

#[test]
fn point_shadow_distance_retires_continuously_before_admission_ends() {
    let radius = 512.0;
    let max_distance = 8_000.0;
    let forward = [0.0, 1.0, 0.0];
    let inside = point_light_distance_fade(
        [0.0, max_distance + radius - 1.0, 0.0],
        radius,
        forward,
        max_distance,
    )
    .expect("finite inside sample");
    let outside = point_light_distance_fade(
        [0.0, max_distance + radius + 1.0, 0.0],
        radius,
        forward,
        max_distance,
    )
    .expect("finite outside sample");
    assert!(
        inside < 0.01 && outside == 0.0 && (inside - outside).abs() < 0.01,
        "one unit of camera motion changes point-shadow weight from {inside} to {outside}"
    );
}

#[test]
fn point_cube_generation_never_exceeds_native_receiver_coverage() {
    assert_eq!(
        point_light_radii(400.0, 1.5),
        Some((400.0, 400.0)),
        "legacy generation headroom admitted casters outside every valid receiver ray"
    );
    assert_eq!(
        point_light_radii(400.0, 0.5),
        Some((400.0, 400.0)),
        "the compatibility multiplier may not truncate native receiver lighting"
    );
    assert!(point_light_radii(f32::NAN, 1.5).is_none());
    assert_eq!(
        point_light_radii(400.0, f32::INFINITY),
        Some((400.0, 400.0)),
        "compatibility-only radius data changed active rendering"
    );
}

#[test]
fn point_cube_slots_survive_distance_order_changes_without_redrawing() {
    let mut first_order = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    first_order[0] = PointMapSignature {
        fixture_root: 0,
        identity: 0x1000,
        position: [-32.0, 0.0, 0.0],
        radius: 512.0,
        caster_signature: 1,
    };
    first_order[1] = PointMapSignature {
        fixture_root: 0,
        identity: 0x2000,
        position: [32.0, 0.0, 0.0],
        radius: 512.0,
        caster_signature: 2,
    };
    let first = PointMapCache::default().plan(first_order, [0; NVR_POINT_LIGHT_COUNT], 2);

    // Crossing the midpoint reverses nearest-first order without changing
    // either light or either cached cube. Slot ownership, not sort position,
    // must remain stable or ordinary movement regenerates twelve cube faces.
    let mut reversed = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    reversed[0] = first_order[1];
    reversed[1] = first_order[0];
    let moved = first.next.plan(reversed, [0; NVR_POINT_LIGHT_COUNT], 2);
    assert_eq!(
        moved.render_faces[..2],
        [0, 0],
        "camera-only nearest-order changes discarded two valid static cube maps"
    );
    assert_eq!(moved.published[0].identity, first_order[0].identity);
    assert_eq!(moved.published[1].identity, first_order[1].identity);
}

#[test]
fn pip_boy_light_insertion_preserves_cube_and_metadata_ownership() {
    let mut initial = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    for (index, signature) in initial.iter_mut().enumerate() {
        *signature = PointMapSignature {
            fixture_root: 0,
            identity: 0x1000 + index,
            position: [index as f32 * 10.0, 1.0, 2.0],
            radius: 300.0 + index as f32,
            caster_signature: 0xA000 + index as u64,
        };
    }
    let first = PointMapCache::default().plan(initial, [0; NVR_POINT_LIGHT_COUNT], 12);

    // Model a carried light entering nearest-first source order and displacing
    // only the former twelfth candidate. Retained physical slots must keep
    // their cube owners while every published metadata tuple follows the
    // source index assigned to that same slot.
    let mut with_pip_boy = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    with_pip_boy[0] = PointMapSignature {
        fixture_root: 0,
        identity: 0xBEEF,
        position: [3.0, 4.0, 5.0],
        radius: 640.0,
        caster_signature: 0xCAFE,
    };
    with_pip_boy[1..].copy_from_slice(&initial[..NVR_POINT_LIGHT_COUNT - 1]);
    let inserted = first
        .next
        .plan(with_pip_boy, [0; NVR_POINT_LIGHT_COUNT], 12);

    let mut published_identities = [0usize; NVR_POINT_LIGHT_COUNT];
    for slot in 0..NVR_POINT_LIGHT_COUNT {
        let source = inserted
            .source_index(slot)
            .expect("occupied physical cube slot");
        assert_eq!(
            inserted.published[slot], with_pip_boy[source],
            "slot {slot} mixed one cube owner with another light's metadata"
        );
        published_identities[slot] = inserted.published[slot].identity;
        if inserted.published[slot].identity == 0xBEEF {
            assert_eq!(inserted.render_faces[slot], 0x3f);
        } else {
            assert_eq!(
                inserted.render_faces[slot], 0,
                "Pip-Boy admission unnecessarily rebuilt retained cube slot {slot}"
            );
        }
    }
    published_identities.sort_unstable();
    assert!(
        published_identities
            .windows(2)
            .all(|pair| pair[0] != pair[1]),
        "two physical slots claimed the same selected light"
    );
}

#[test]
fn newly_streamed_root_invalidates_every_cached_directional_map() {
    let mut scheduler = CascadeScheduler::default();
    let initial = scheduler.plan_at_millis(CascadeDirty::all(), 0);
    scheduler.commit(initial);

    let mut previous = [DirectionalRootSetSignature::EMPTY; CASCADE_COUNT];
    for signature in &mut previous {
        signature.include(0x1000, 0x15);
    }
    let mut current = previous;
    for signature in &mut current {
        signature.include(0x2000, 0x24);
    }
    let dirty = directional_root_set_dirty(Some(previous), Some(current));
    let streamed = scheduler.plan_at_millis(dirty, 1);
    assert_eq!(
        streamed.render, [true; CASCADE_COUNT],
        "new exterior geometry remained invisible to all cached shadow maps"
    );

    assert_eq!(
        directional_root_set_dirty(Some(current), Some(current)),
        CascadeDirty::none(),
        "an unchanged root set destroyed directional-map reuse"
    );
    assert_eq!(
        directional_root_set_dirty(Some(current), None),
        CascadeDirty::all(),
        "root-cache overflow retained maps whose complete caster set is unknown"
    );
}

#[test]
fn changing_a_lod_only_root_does_not_invalidate_near_static_maps() {
    let mut previous = [DirectionalRootSetSignature::EMPTY; CASCADE_COUNT];
    let mut current = [DirectionalRootSetSignature::EMPTY; CASCADE_COUNT];
    for cascade in 0..CASCADE_COUNT {
        previous[cascade].include(0x1000, 0x15);
        current[cascade].include(0x1000, 0x15);
        if cascade >= 2 {
            previous[cascade].include(0x9000, 0x400);
            current[cascade].include(0x9000, 0x401);
        }
    }

    assert_eq!(
        directional_root_set_dirty(Some(previous), Some(current)),
        CascadeDirty::from_mask(0b1100),
        "a far-LOD transform change forced near and middle world redraws"
    );
}

#[test]
fn caster_policy_rejects_every_known_nvr_hazard_without_forcing_flags() {
    let policy = CasterPolicy::quality_default();
    let accepted = CasterAdmission::default();
    assert!(policy.admit(accepted).is_ok());

    let rejected = [
        CasterAdmission {
            form_casts_shadows: false,
            ..accepted
        },
        CasterAdmission {
            app_culled: true,
            ..accepted
        },
        CasterAdmission {
            refraction: true,
            ..accepted
        },
        CasterAdmission {
            fire_refraction: true,
            ..accepted
        },
        CasterAdmission {
            decal: true,
            ..accepted
        },
        CasterAdmission {
            dynamic_decal: true,
            ..accepted
        },
        CasterAdmission {
            fade_alpha: 0.74,
            ..accepted
        },
        CasterAdmission {
            bound_radius: 0.49,
            ..accepted
        },
        CasterAdmission {
            within_frustum: false,
            ..accepted
        },
        CasterAdmission {
            within_multibound: false,
            ..accepted
        },
    ];
    for candidate in rejected {
        assert!(policy.admit(candidate).is_err());
    }
    assert!(!policy.force_engine_cast_shadow_flag);
    assert!(!policy.first_person_player);
    assert!(policy.third_person_player);
}

#[test]
fn evsm4_reference_is_finite_bounded_and_preserves_alpha_cutout_edges() {
    let opaque_occluder = evsm4_moments(0.35, true).expect("finite opaque moments");
    let transparent = evsm4_moments(0.35, false);
    assert!(
        transparent.is_none(),
        "alpha below 0.5 must not write a caster"
    );

    let in_front =
        evsm4_visibility(opaque_occluder, 0.30, 0.01, 0.2).expect("finite front visibility");
    let behind =
        evsm4_visibility(opaque_occluder, 0.60, 0.01, 0.2).expect("finite shadow visibility");
    assert!((0.0..=1.0).contains(&in_front));
    assert!((0.0..=1.0).contains(&behind));
    assert!(in_front > 0.99);
    assert!(behind < 0.05);
    assert!(evsm4_moments(f32::NAN, true).is_none());
    assert!(evsm4_visibility(opaque_occluder, f32::INFINITY, 0.0, 0.0).is_none());
}

#[test]
fn actor_overlay_filter_preserves_subpixel_silhouette_coverage() {
    let samples = [0.0, 0.01, 0.25, 0.5, 1.0].map(|coverage| {
        actor_overlay_edge_visibility(0.35, 0.60, coverage).expect("finite actor edge sample")
    });
    assert!(
        samples[0] > 0.999,
        "an empty actor texel must be completely neutral"
    );
    assert!(
        samples[1] > 0.90,
        "one-percent actor coverage became a fully dark rectangular projection"
    );
    assert!(
        samples.windows(2).all(|pair| pair[0] + 0.001 >= pair[1]),
        "actor shadow coverage must darken monotonically instead of producing EVSM edge blocks"
    );
    assert!(samples[4] < 0.05, "a fully covered actor failed to occlude");
}

#[test]
fn terrain_lod_shadow_vertex_uses_the_native_geomorphed_height() {
    assert_eq!(
        terrain_lod_shadow_z(80.0, 20.0, 0.25, false, 15.0),
        Some(35.0),
        "the shadow caster ignored the terrain LOD morph and projected a different far silhouette"
    );
    assert_eq!(
        terrain_lod_shadow_z(80.0, 20.0, 0.25, true, 15.0),
        Some(20.0),
        "the loaded-cell land drop must be applied after geomorphing"
    );
}

#[test]
fn resource_plan_keeps_default_dynamic_exteriors_free_of_experimental_sun_work() {
    let dynamic_exterior = ProducerResourcePlan::quality_default(SceneKind::Exterior, 1920, 1080)
        .expect("valid dynamic exterior backbuffer");
    assert_eq!(dynamic_exterior.cascade_count, 0);
    assert_eq!(dynamic_exterior.directional_texture_count, 0);
    assert_eq!(dynamic_exterior.atlas_resolution, 0);
    assert_eq!(dynamic_exterior.directional_samples, 0);
    assert!(!dynamic_exterior.evsm4);
    assert_eq!(
        dynamic_exterior.point_light_count,
        NVR_POINT_LIGHT_COUNT as u32
    );
    assert_eq!(dynamic_exterior.point_cube_texture_count, 24);
    assert_eq!(dynamic_exterior.estimated_bytes, 201_809_920);

    let sun_settings = ShadowSettings {
        sun_shadows: true,
        ..ShadowSettings::default()
    };
    let exterior =
        ProducerResourcePlan::for_settings(sun_settings, SceneKind::Exterior, 1920, 1080)
            .expect("valid experimental sun backbuffer");
    assert_eq!(exterior.cascade_resolution, NVR_CASCADE_RESOLUTION);
    assert_eq!(exterior.cascade_count, CASCADE_COUNT as u32);
    assert_eq!(
        exterior.directional_texture_count, 6,
        "the atlas, full/strip resolves, and two actor maps must be included"
    );
    assert_eq!(
        exterior.actor_overlay_fullscreen_merge_draws, 0,
        "animated actors must be sampled as a separate map instead of merging every 2048x2048 texel"
    );
    assert_eq!(exterior.atlas_resolution, NVR_CASCADE_RESOLUTION * 2);
    assert_eq!(
        exterior.directional_samples, 4,
        "NVR custom quality uses four coverage samples; receiver filtering cannot recover a thin caster missed during generation"
    );
    assert_eq!(exterior.directional_channels, 4);
    assert_eq!(exterior.directional_channel_bits, 16);
    assert!(exterior.evsm4);
    assert_eq!(exterior.actor_channels, 2);
    assert_eq!(exterior.actor_samples, 4);
    assert_eq!(exterior.actor_resolution, NVR_CASCADE_RESOLUTION / 2);
    assert!(
        exterior.actor_generation_bytes <= u64::from(NVR_CASCADE_RESOLUTION / 2).pow(2) * 4 * 4,
        "presentation-rate actor generation still writes a full 2048-square 4x-MSAA target"
    );
    assert_eq!(
        exterior.actor_generation_bytes * 8,
        u64::from(NVR_CASCADE_RESOLUTION).pow(2) * 8 * 4,
        "caster fitting must cut the former full-size EVSM4 actor write traffic by eight"
    );
    assert_eq!(
        exterior.receiver_filter_samples, 3,
        "one bilinear center plus two symmetric transition-only taps bound receiver work"
    );
    assert_eq!(exterior.point_light_count, NVR_POINT_LIGHT_COUNT as u32);
    assert_eq!(
        exterior.point_cube_texture_count,
        (NVR_POINT_LIGHT_COUNT * 2) as u32,
        "each published point cube needs an immutable-static backing cube"
    );
    assert_eq!(
        exterior.estimated_bytes, 640_020_480,
        "the resource contract omitted a quality-preserving shadow resource"
    );
    assert!(exterior.estimated_bytes <= 664 * 1024 * 1024);
    assert_eq!(exterior.fallback_estimated_bytes, 669_380_608);
    assert!(exterior.fallback_estimated_bytes < exterior.nvr_equivalent_estimated_bytes);
    assert!(exterior.combined_estimated_bytes <= 664 * 1024 * 1024);
    assert!(exterior.nvr_equivalent_estimated_bytes >= 896 * 1024 * 1024);

    let interior = ProducerResourcePlan::quality_default(SceneKind::Interior, 1920, 1080)
        .expect("valid interior backbuffer");
    assert_eq!(interior.cascade_count, 0);
    assert_eq!(interior.directional_texture_count, 0);
    assert_eq!(interior.point_light_count, NVR_POINT_LIGHT_COUNT as u32);
    assert_eq!(interior.point_cube_resolution, 512);
    assert_eq!(interior.point_cube_texture_count, 24);
    assert_eq!(interior.estimated_bytes, 201_809_920);
    assert_eq!(interior.fallback_estimated_bytes, interior.estimated_bytes);
    assert!(interior.estimated_bytes <= 208 * 1024 * 1024);
    assert_eq!(
        interior.combined_estimated_bytes, dynamic_exterior.combined_estimated_bytes,
        "default dynamic-only branches retain one shared point resource family"
    );

    let sun_only = ShadowSettings {
        enabled: true,
        exterior_enabled: false,
        interior_enabled: false,
        sun_shadows: true,
    };
    let sun_only = ProducerResourcePlan::for_settings(sun_only, SceneKind::Exterior, 1920, 1080)
        .expect("valid sun-only resource plan");
    assert_eq!(sun_only.point_light_count, 0);
    assert_eq!(sun_only.point_cube_texture_count, 0);
    assert_eq!(sun_only.point_cube_resolution, 0);
    assert_eq!(sun_only.point_resource_estimated_bytes, 0);
    assert_eq!(sun_only.cascade_count, CASCADE_COUNT as u32);
}

#[test]
fn dynamic_quality_tiers_share_exact_point_resource_and_fill_contracts() {
    use crate::config::DynamicShadowQuality;

    let settings = ShadowSettings::default();
    let tiers = [
        (DynamicShadowQuality::Performance, 256, 38_010_880),
        (DynamicShadowQuality::High, 512, 152_043_520),
        (DynamicShadowQuality::Ultra, 1024, 608_174_080),
    ];
    let mut previous_face_pixels = None;
    for (quality, resolution, point_bytes) in tiers {
        let exterior = ProducerResourcePlan::for_settings_and_dynamic_quality(
            settings,
            quality,
            SceneKind::Exterior,
            1920,
            1080,
        )
        .expect("valid exterior dynamic-shadow plan");
        let interior = ProducerResourcePlan::for_settings_and_dynamic_quality(
            settings,
            quality,
            SceneKind::Interior,
            1920,
            1080,
        )
        .expect("valid interior dynamic-shadow plan");

        assert_eq!(exterior.point_cube_resolution, resolution);
        assert_eq!(interior.point_cube_resolution, resolution);
        assert_eq!(exterior.point_resource_estimated_bytes, point_bytes);
        assert_eq!(interior.point_resource_estimated_bytes, point_bytes);
        assert_eq!(exterior.point_cube_texture_count, 24);
        assert_eq!(interior.point_cube_texture_count, 24);

        let face_pixels = u64::from(resolution).pow(2);
        if let Some(previous) = previous_face_pixels {
            assert_eq!(face_pixels, previous * 4);
        }
        previous_face_pixels = Some(face_pixels);
    }
}

#[test]
fn producer_transaction_restores_every_state_class_it_mutates() {
    let required = [
        TransactionState::RenderTargets,
        TransactionState::DepthStencil,
        TransactionState::Viewport,
        TransactionState::Shaders,
        TransactionState::VertexDeclarationOrFvf,
        TransactionState::Streams,
        TransactionState::Indices,
        TransactionState::Textures,
        TransactionState::Samplers,
        TransactionState::RenderStates,
        TransactionState::SkinCalculationCache,
        TransactionState::EngineRendererCache,
    ];
    let plan =
        ProducerResourcePlan::quality_default(SceneKind::Exterior, 1920, 1080).expect("plan");
    for state in required {
        assert!(
            plan.transaction.restores(state),
            "missing restoration for {state:?}"
        );
    }
    assert_eq!(plan.transaction.begin_scene_calls, 1);
    assert_eq!(plan.transaction.end_scene_calls_after_success, 1);
    assert_eq!(plan.transaction.end_scene_calls_after_begin_failure, 0);
}
