use super::*;

#[test]
fn reattaching_a_light_rebuilds_only_its_own_cube() {
    let mut lights = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    for (index, light) in lights[..2].iter_mut().enumerate() {
        light.identity = index + 1;
        light.radius = 512.;
        light.fixture_root = 11 + index;
    }
    let faces = [[1; 6]; NVR_POINT_LIGHT_COUNT];
    let mut cache = PointMapCache::default();
    let mut backing = PointStaticFaceCache::default();
    for (owner, expected) in [(11, 63), (11, 0), (12, 63), (0, 63), (0, 0)] {
        lights[0].fixture_root = owner;
        let plan =
            cache.plan_with_static_faces(backing, lights, faces, [0; NVR_POINT_LIGHT_COUNT], 2);
        assert_eq!(plan.render_faces[0], expected, "owner {owner}");
        assert_eq!(plan.published_map(0).fixture_root, owner);
        if cache.identities()[1] != 0 {
            assert_eq!(plan.render_faces[1], 0);
        }
        cache = plan.next;
        backing = plan.next_static_faces;
    }
}

#[test]
fn equal_distance_point_lights_are_retained_with_a_stable_total_order() {
    let mut candidates = [PointLightCandidate::EMPTY; 16];
    for (index, candidate) in candidates.iter_mut().enumerate() {
        *candidate = PointLightCandidate {
            identity: 100 + index as u32,
            distance_squared: if index < 14 { 25.0 } else { 100.0 },
            radius: 512.0,
        };
    }
    candidates.swap(2, 11);
    let selected = select_point_lights(&candidates);
    assert_eq!(selected.len(), NVR_POINT_LIGHT_COUNT);
    assert_eq!(
        selected.identities(),
        [100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111]
    );
    assert_eq!(selected.produced_count(), selected.consumer_count());
}

#[test]
fn point_admission_ignores_the_broken_native_flag_and_preserves_cube_overflow_energy() {
    let mut candidates = Vec::new();
    for identity in 1..=14 {
        candidates.push(PointLightCandidate {
            identity,
            distance_squared: identity as f32,
            radius: 512.0,
        });
    }
    candidates.extend([
        PointLightCandidate {
            identity: 101,
            distance_squared: 0.5,
            radius: 512.0,
        },
        PointLightCandidate {
            identity: 102,
            distance_squared: 13.5,
            radius: 512.0,
        },
    ]);

    let selected = select_point_lights(&candidates);
    assert_eq!(
        selected.identities(),
        [101, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
    );
    assert_eq!(selected.unshadowed_len(), 4);
    assert_eq!(selected.unshadowed_identities()[..4], [12, 13, 102, 14]);
    assert_eq!(selected.produced_count(), 12);
    assert_eq!(selected.consumer_count(), 12);
}

#[test]
fn point_caster_bounds_are_tested_against_the_light_volume() {
    assert!(sphere_intersects_point_light(
        [10.0, 0.0, 0.0],
        4.0,
        [0.0; 3],
        6.0
    ));
    assert!(!sphere_intersects_point_light(
        [10.1, 0.0, 0.0],
        4.0,
        [0.0; 3],
        6.0
    ));
    assert!(!sphere_intersects_point_light(
        [f32::NAN, 0.0, 0.0],
        1.0,
        [0.0; 3],
        4.0
    ));
    assert!(!sphere_intersects_point_light(
        [0.0; 3], -1.0, [0.0; 3], 4.0
    ));
}

#[test]
fn point_caster_bounds_are_conservatively_culled_per_cube_face() {
    assert!(sphere_intersects_cube_face([10.0, 0.0, 0.0], 0.0, 0));
    assert!(!sphere_intersects_cube_face([10.0, 0.0, 0.0], 0.0, 1));
    assert!(sphere_intersects_cube_face([10.0, 10.0, 0.0], 0.0, 0));
    assert!(sphere_intersects_cube_face([10.0, 10.0, 0.0], 0.0, 2));
    assert!(!sphere_intersects_cube_face([10.0, 10.1, 0.0], 0.0, 0));
    assert!(sphere_intersects_cube_face([0.0, 0.0, -10.0], 0.0, 4));
    assert!(sphere_intersects_cube_face([0.0, 0.0, 10.0], 0.0, 5));
    // A sphere crossing the light origin belongs to every touched face.
    for face in 0..6 {
        assert!(sphere_intersects_cube_face([0.0; 3], 1.0, face));
    }
    assert!(!sphere_intersects_cube_face([f32::NAN, 0.0, 0.0], 1.0, 0));
    assert!(!sphere_intersects_cube_face([1.0, 0.0, 0.0], 1.0, 6));
}

#[test]
fn point_light_discovery_preserves_nvr_radius_and_distance_without_view_culling() {
    assert_eq!(NVR_POINT_RADIUS_MULTIPLIER, 1.5);
    assert_eq!(NVR_POINT_DRAW_DISTANCE, 8_000.0);
    let forward = [0.0, 1.0, 0.0];
    assert!(point_light_influence_is_eligible(
        [0.0, 100.0, 0.0],
        512.0,
        forward,
        8_000.0,
    ));
    assert!(point_light_influence_is_eligible(
        [0.0, -100.0, 0.0],
        512.0,
        forward,
        8_000.0,
    )); // the camera lies inside this light
    assert!(point_light_influence_is_eligible(
        [0.0, -1_000.0, 0.0],
        100.0,
        forward,
        8_000.0,
    )); // retained cubes must not inherit NVR's frame-local forward shortcut
    assert!(point_light_influence_is_eligible(
        [0.0, 7_700.0, 0.0],
        512.0,
        forward,
        8_000.0,
    )); // an influence volume overlapping the draw boundary remains relevant
    assert!(point_light_influence_is_eligible(
        [0.0, 100.0, 0.0],
        9_000.0,
        forward,
        8_000.0,
    )); // a containing room light is not rejected merely because it is large
    assert!(!point_light_influence_is_eligible(
        [0.0, 100.0, 0.0],
        10.0,
        forward,
        8_000.0,
    ));
}

#[test]
fn point_light_shadow_admission_is_invariant_under_camera_rotation() {
    let position = [0.0, 1_000.0, 0.0];
    let radius = 256.0;
    let facing = point_light_influence_is_eligible(
        position,
        radius,
        [0.0, 1.0, 0.0],
        NVR_POINT_DRAW_DISTANCE,
    );
    let turned_away = point_light_influence_is_eligible(
        position,
        radius,
        [0.0, -1.0, 0.0],
        NVR_POINT_DRAW_DISTANCE,
    );
    assert_eq!(
        facing, turned_away,
        "a camera yaw changed the selected room-light set and invalidated whole shadow groups"
    );
    assert!(facing, "the finite nearby influence must remain eligible");
}

#[test]
fn retained_shadow_maps_do_not_capture_frame_local_application_culling() {
    let candidate = CasterAdmission {
        app_culled: true,
        ..CasterAdmission::default()
    };
    assert!(
        CasterPolicy::quality_default()
            .admit_retained(candidate)
            .is_ok(),
        "a retained omnidirectional/static map omitted casters based on an unrelated camera view"
    );
}

#[test]
fn point_light_capacity_boundary_has_bounded_selection_hysteresis() {
    let mut initial = Vec::new();
    for identity in 1..=NVR_POINT_LIGHT_COUNT as u32 {
        initial.push(PointLightCandidate {
            identity,
            distance_squared: (identity as f32 * 10.0).powi(2),
            radius: 256.0,
        });
    }
    initial.push(PointLightCandidate {
        identity: 99,
        distance_squared: 120.25_f32.powi(2),
        radius: 256.0,
    });
    let previous = select_point_lights_stable(&initial, [0; NVR_POINT_LIGHT_COUNT]).identities();
    assert_eq!(previous[NVR_POINT_LIGHT_COUNT - 1], 12);

    let mut moved = initial;
    moved[NVR_POINT_LIGHT_COUNT - 1].distance_squared = 120.2_f32.powi(2);
    moved[NVR_POINT_LIGHT_COUNT].distance_squared = 120.0_f32.powi(2);
    let current = select_point_lights_stable(&moved, previous).identities();
    assert!(
        current.contains(&12),
        "a sub-unit move exchanged the twelfth cube owner and forced a six-face light blink"
    );
}

#[test]
fn point_cube_cache_pairs_metadata_and_refreshes_only_changed_lights() {
    let mut current = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    for (index, light) in current.iter_mut().enumerate() {
        *light = PointMapSignature {
            fixture_root: 0,
            identity: index + 1,
            position: [index as f32 * 32.0, 0.0, 0.0],
            radius: 512.0,
            caster_signature: 0x1000 + index as u64,
        };
    }
    let mut dynamic_faces = [0_u8; NVR_POINT_LIGHT_COUNT];
    let first = PointMapCache::default().plan(current, dynamic_faces, NVR_POINT_LIGHT_COUNT);
    assert_eq!(first.render_faces, [0x3f; NVR_POINT_LIGHT_COUNT]);
    assert_eq!(first.static_faces, [0x3f; NVR_POINT_LIGHT_COUNT]);

    let stable = first
        .next
        .plan(current, dynamic_faces, NVR_POINT_LIGHT_COUNT);
    assert_eq!(stable.render_faces, [0; NVR_POINT_LIGHT_COUNT]);
    assert_eq!(stable.static_faces, [0; NVR_POINT_LIGHT_COUNT]);

    let periodic = stable
        .next
        .plan(current, dynamic_faces, NVR_POINT_LIGHT_COUNT);
    assert_eq!(
        periodic.render_faces, [0; NVR_POINT_LIGHT_COUNT],
        "an unchanged light/map pair must remain immutable; a timer-driven cube carousel makes static interior shadows step at a cadence unrelated to presentation"
    );

    let mut sub_threshold = current;
    sub_threshold[4].position[0] += 0.125;
    let retained = periodic
        .next
        .plan(sub_threshold, dynamic_faces, NVR_POINT_LIGHT_COUNT);
    assert_eq!(
        retained.render_faces[4], 0x3f,
        "any source movement must rebuild one coherent current-origin cube"
    );
    assert_eq!(
        retained.published[4], sub_threshold[4],
        "the current source was paired with a retained older map origin"
    );

    let mut moved = sub_threshold;
    moved[4].position[0] += 0.25;
    let refreshed = retained
        .next
        .plan(moved, dynamic_faces, NVR_POINT_LIGHT_COUNT);
    assert_eq!(refreshed.render_faces[4], 0x3f);
    assert_eq!(refreshed.static_faces[4], 0);
    assert_eq!(refreshed.direct_faces[4], 0x3f);
    assert_eq!(refreshed.published[4], moved[4]);

    dynamic_faces[2] = 1 << 4;
    let animated = refreshed
        .next
        .plan(moved, dynamic_faces, NVR_POINT_LIGHT_COUNT);
    assert!(
        animated.render_faces[2] == 1 << 4,
        "a stationary point light containing a skinned actor must refresh at presentation cadence; otherwise the body shadow freezes or steps independently of animation"
    );
    assert_eq!(animated.static_faces[2], 0);
    assert_eq!(animated.dynamic_draw_faces[2], 1 << 4);
    assert!(
        animated.render_faces[1] == 0,
        "dynamic actor correction must not invalidate unrelated cached static cubes"
    );

    dynamic_faces[2] = 1 << 1;
    let crossed = animated
        .next
        .plan(moved, dynamic_faces, NVR_POINT_LIGHT_COUNT);
    assert_eq!(
        crossed.render_faces[2],
        (1 << 4) | (1 << 1),
        "both sides of a cube-face crossing must refresh or the old side retains an actor ghost"
    );
    assert_eq!(crossed.static_faces[2], 0);
    assert_eq!(crossed.dynamic_draw_faces[2], 1 << 1);

    let departed = crossed
        .next
        .plan(moved, [0; NVR_POINT_LIGHT_COUNT], NVR_POINT_LIGHT_COUNT);
    assert_eq!(
        departed.render_faces[2],
        1 << 1,
        "the actor's final occupied face must be restored from immutable geometry"
    );
    assert_eq!(departed.static_faces[2], 0);
    assert_eq!(
        departed.dynamic_draw_faces[2], 0,
        "an abandoned face must receive the static copy but no actor submission"
    );
}

#[test]
fn moving_point_source_does_not_copy_an_old_static_projection() {
    let mut signatures = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    signatures[0] = PointMapSignature {
        fixture_root: 0,
        identity: 0x1234,
        position: [0.0; 3],
        radius: 512.0,
        caster_signature: 1,
    };
    let initial = PointMapCache::default().plan(signatures, [0; NVR_POINT_LIGHT_COUNT], 1);
    signatures[0].position[0] = 0.375;
    let moved = initial.next.plan(signatures, [0; NVR_POINT_LIGHT_COUNT], 1);
    assert_eq!(moved.render_faces[0], 0x3f);
    for face in 0..6 {
        assert_eq!(
            moved.face_operations(0, face),
            [Some(PointFaceOperation::RebuildPublished), None, None]
        );
    }

    let static_copies = (0..6)
        .flat_map(|face| moved.face_operations(0, face))
        .flatten()
        .filter(|operation| *operation == PointFaceOperation::PublishStatic)
        .count();
    assert_eq!(
        static_copies, 0,
        "a moving source copied six faces generated from an older projection"
    );

    signatures[0].position[0] = 0.0;
    let returned = moved.next.plan(signatures, [0; NVR_POINT_LIGHT_COUNT], 1);
    assert_eq!(returned.direct_faces[0], 0x3f);
    assert_eq!(returned.published[0], signatures[0]);
}

#[test]
fn stationary_actor_keeps_retained_faces_and_only_changes_refresh() {
    let mut signatures = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    signatures[0] = PointMapSignature {
        fixture_root: 0,
        identity: 0x77,
        position: [0.0; 3],
        radius: 512.0,
        caster_signature: 1,
    };
    let static_faces = [[1_u64; 6]; NVR_POINT_LIGHT_COUNT];
    let no_delta = [0_u8; NVR_POINT_LIGHT_COUNT];
    let mut face_two = [0_u8; NVR_POINT_LIGHT_COUNT];
    face_two[0] = 1 << 2;

    // New light with an actor covering face 2: the complete footprint renders.
    let initial = PointMapCache::default().plan_with_static_faces_and_delta(
        PointStaticFaceCache::default(),
        signatures,
        static_faces,
        face_two,
        face_two,
        1,
    );
    assert_ne!(initial.render_faces[0], 0);

    // Idle actor: the full footprint is retained, but the empty delta means no
    // face re-renders.
    let idle = initial.next.plan_with_static_faces_and_delta(
        initial.next_static_faces,
        signatures,
        static_faces,
        face_two,
        no_delta,
        1,
    );
    assert_eq!(
        idle.render_faces[0], 0,
        "a stationary actor re-rendered its retained faces"
    );

    // Pose changed: the delta covers face 2 and merges into the retained map.
    let posed = idle.next.plan_with_static_faces_and_delta(
        idle.next_static_faces,
        signatures,
        static_faces,
        face_two,
        face_two,
        1,
    );
    assert_eq!(
        posed.face_operations(0, 2),
        [
            None,
            Some(PointFaceOperation::PublishStatic),
            Some(PointFaceOperation::MergeAnimated),
        ]
    );

    // Actor left face 2: the empty footprint still carries the delta for the
    // abandoned face, which restores retained static depth.
    let departed = posed.next.plan_with_static_faces_and_delta(
        posed.next_static_faces,
        signatures,
        static_faces,
        no_delta,
        face_two,
        1,
    );
    assert_eq!(
        departed.face_operations(0, 2),
        [None, Some(PointFaceOperation::PublishStatic), None],
        "abandoned actor face was not restored to retained static depth"
    );
}

#[test]
fn static_only_point_faces_publish_without_copying_and_restore_departing_actors() {
    let light = [PointMapSignature {
        fixture_root: 0,
        identity: 1,
        position: [0.0; 3],
        radius: 512.0,
        caster_signature: 1,
    }];
    let mut faces = [[1; 6]];
    let initial = PointMapCache::default().plan_with_static_faces_and_delta(
        PointStaticFaceCache::default(),
        light,
        faces,
        [0],
        [0],
        1,
    );
    use PointFaceOperation::{
        MergeAnimated, PublishStatic, RefreshSampledStatic, SaveStaticBacking,
    };
    let static_only = [Some(RefreshSampledStatic), None, None];
    for face in 0..6 {
        assert_eq!(initial.face_operations(0, face), static_only);
    }
    assert_eq!(initial.scoped_static_faces, [0]);
    let mut tagged = initial;
    tagged.tag_static_roots(Some(1));
    let all_changed = tagged.next.plan_with_static_faces_and_delta(
        tagged.next_static_faces,
        light,
        [[2; 6]],
        [0],
        [0],
        1,
    );
    assert_eq!(all_changed.scoped_static_faces, [0x3f]);
    assert!(tagged.next_static_faces.owns_root_epoch(0, Some(1)));
    assert!(!tagged.next_static_faces.owns_root_epoch(0, Some(2)));
    faces[0][2] += 1;
    let changed = initial.next.plan_with_static_faces_and_delta(
        initial.next_static_faces,
        light,
        faces,
        [0],
        [0],
        1,
    );
    assert_eq!(changed.render_faces, [4]);
    assert_eq!(changed.face_operations(0, 2), static_only);
    let entered = changed.next.plan_with_static_faces_and_delta(
        changed.next_static_faces,
        light,
        faces,
        [4],
        [4],
        1,
    );
    assert_eq!(entered.render_faces, [4]);
    assert_eq!(
        entered.static_faces,
        [0],
        "unchanged scenery was submitted again on actor entry"
    );
    assert_eq!(
        entered.face_operations(0, 2),
        [None, Some(SaveStaticBacking), Some(MergeAnimated)]
    );
    let departed = entered.next.plan_with_static_faces_and_delta(
        entered.next_static_faces,
        light,
        faces,
        [0],
        [4],
        1,
    );
    assert_eq!(
        departed.face_operations(0, 2),
        [None, Some(PublishStatic), None]
    );

    // Two sources can exchange nearest-order indices with the same coverage
    // at each input index. The physical slot must still erase its old actor.
    let other = PointMapSignature {
        fixture_root: 0,
        identity: 2,
        ..light[0]
    };
    let pair = PointMapCache::default().plan_with_static_faces_and_delta(
        PointStaticFaceCache::default(),
        [light[0], other],
        [faces[0]; 2],
        [4, 0],
        [4, 0],
        2,
    );
    let reordered = pair.next.plan_with_static_faces_and_delta(
        pair.next_static_faces,
        [other, light[0]],
        [faces[0]; 2],
        [4, 0],
        [0, 0],
        2,
    );
    assert_eq!(
        reordered.face_operations(0, 2),
        [None, Some(PublishStatic), None]
    );
    assert_eq!(
        reordered.face_operations(1, 2),
        [None, Some(SaveStaticBacking), Some(MergeAnimated)]
    );

    // An offscreen slot never commits a planned write. On return the sampled
    // face must catch up in full before becoming the first actor's backup.
    faces[0][2] += 1;
    let mut hidden = changed.next.plan_with_static_faces_and_delta(
        changed.next_static_faces,
        light,
        faces,
        [4],
        [4],
        1,
    );
    hidden.defer_unobserved([false], changed.next, changed.next_static_faces);
    let visible = hidden.next.plan_with_static_faces_and_delta(
        hidden.next_static_faces,
        light,
        faces,
        [4],
        [4],
        1,
    );
    assert_eq!(visible.scoped_static_faces, [0]);
    assert_eq!(
        visible.face_operations(0, 2),
        [
            Some(RefreshSampledStatic),
            Some(SaveStaticBacking),
            Some(MergeAnimated)
        ]
    );
}

#[test]
fn every_dirty_point_face_seeds_the_published_cube_from_static_depth() {
    let mut signatures = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    signatures[0] = PointMapSignature {
        fixture_root: 0,
        identity: 0x1234,
        position: [0.0; 3],
        radius: 512.0,
        caster_signature: 1,
    };

    let initial = PointMapCache::default().plan(signatures, [0; NVR_POINT_LIGHT_COUNT], 1);
    assert_eq!(
        initial.face_operations(0, 0),
        [
            Some(PointFaceOperation::RefreshStatic),
            Some(PointFaceOperation::PublishStatic),
            None,
        ]
    );

    let mut animated_faces = [0; NVR_POINT_LIGHT_COUNT];
    animated_faces[0] = 1 << 2;
    let animated = initial.next.plan(signatures, animated_faces, 1);
    assert_eq!(
        animated.face_operations(0, 2),
        [
            None,
            Some(PointFaceOperation::PublishStatic),
            Some(PointFaceOperation::MergeAnimated),
        ],
        "animated refresh replaced the complete map instead of merging into it"
    );

    let departed = animated
        .next
        .plan(signatures, [0; NVR_POINT_LIGHT_COUNT], 1);
    assert_eq!(
        departed.face_operations(0, 2),
        [None, Some(PointFaceOperation::PublishStatic), None],
        "departed actor face was not restored to retained world depth"
    );
    assert_eq!(departed.face_operations(0, 6), [None; 3]);
    assert_eq!(
        departed.face_operations(NVR_POINT_LIGHT_COUNT, 0),
        [None; 3]
    );
}

#[test]
fn point_cube_cache_invalidates_changed_static_caster_geometry() {
    let mut signatures = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    signatures[0] = PointMapSignature {
        fixture_root: 0,
        identity: 0x1234,
        position: [0.0; 3],
        radius: 512.0,
        caster_signature: 0xAABB,
    };
    let initial = PointMapCache::default().plan(signatures, [0; NVR_POINT_LIGHT_COUNT], 1);
    let stable = initial.next.plan(signatures, [0; NVR_POINT_LIGHT_COUNT], 1);
    assert_eq!(stable.render_faces[0], 0);

    signatures[0].caster_signature = 0xCCDD;
    let changed = stable.next.plan(signatures, [0; NVR_POINT_LIGHT_COUNT], 1);
    assert_eq!(
        changed.static_faces[0], 0x3f,
        "a moved door or streamed geometry retained a stale immutable point cube"
    );
}

#[test]
fn point_cube_cache_localizes_static_changes_only_with_an_exact_projection() {
    let mut signatures = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    signatures[0] = PointMapSignature {
        fixture_root: 0,
        identity: 0x1234,
        position: [0.0; 3],
        radius: 512.0,
        caster_signature: 0xAABB,
    };
    let mut faces = [[0_u64; 6]; NVR_POINT_LIGHT_COUNT];
    faces[0] = [10, 20, 30, 40, 50, 60];

    let initial = PointMapCache::default().plan_with_static_faces(
        PointStaticFaceCache::default(),
        signatures,
        faces,
        [0; NVR_POINT_LIGHT_COUNT],
        1,
    );
    assert_eq!(initial.static_faces[0], 0x3f);

    let stable = initial.next.plan_with_static_faces(
        initial.next_static_faces,
        signatures,
        faces,
        [0; NVR_POINT_LIGHT_COUNT],
        1,
    );
    assert_eq!(stable.render_faces[0], 0);

    signatures[0].caster_signature = 0xCCDD;
    faces[0][0] += 1;
    let localized = stable.next.plan_with_static_faces(
        stable.next_static_faces,
        signatures,
        faces,
        [0; NVR_POINT_LIGHT_COUNT],
        1,
    );
    assert_eq!(localized.static_faces[0], 1);
    assert_eq!(localized.render_faces[0], 1);

    signatures[0].position[0] += 0.125;
    signatures[0].caster_signature = 0xEEFF;
    faces[0][1] += 1;
    let moved_projection = localized.next.plan_with_static_faces(
        localized.next_static_faces,
        signatures,
        faces,
        [0; NVR_POINT_LIGHT_COUNT],
        1,
    );
    assert_eq!(
        moved_projection.direct_faces[0], 0x3f,
        "source movement did not rebuild the complete current projection"
    );
    assert_eq!(moved_projection.static_faces[0], 0);
}

#[test]
fn unchanged_static_root_set_reuses_retained_per_light_signatures() {
    let mut signatures = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    signatures[0] = PointMapSignature {
        fixture_root: 0,
        identity: 0x1234,
        position: [0.0; 3],
        radius: 512.0,
        caster_signature: 0xAABB,
    };
    let mut faces = [[0_u64; 6]; NVR_POINT_LIGHT_COUNT];
    faces[0] = [10, 20, 30, 40, 50, 60];
    let initial = PointMapCache::default().plan_with_static_faces(
        PointStaticFaceCache::default(),
        signatures,
        faces,
        [0; NVR_POINT_LIGHT_COUNT],
        1,
    );

    let mut current = signatures[0];
    current.caster_signature = 0;
    assert_eq!(
        initial
            .next
            .retained_static_signatures(initial.next_static_faces, current),
        Some((0xAABB, faces[0]))
    );
    current.position[0] += 0.30;
    assert_eq!(
        initial
            .next
            .retained_static_signatures(initial.next_static_faces, current),
        None,
        "a projection-changed light skipped the regional static-root scan"
    );
}

#[test]
fn point_static_face_cache_follows_physical_light_identity_across_reordering() {
    let mut current = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    current[0] = PointMapSignature {
        fixture_root: 0,
        identity: 0x1000,
        position: [0.0; 3],
        radius: 128.0,
        caster_signature: 10,
    };
    current[1] = PointMapSignature {
        fixture_root: 0,
        identity: 0x2000,
        position: [64.0, 0.0, 0.0],
        radius: 128.0,
        caster_signature: 20,
    };
    let mut faces = [[0_u64; 6]; NVR_POINT_LIGHT_COUNT];
    faces[0] = [1, 2, 3, 4, 5, 6];
    faces[1] = [11, 12, 13, 14, 15, 16];
    let initial = PointMapCache::default().plan_with_static_faces(
        PointStaticFaceCache::default(),
        current,
        faces,
        [0; NVR_POINT_LIGHT_COUNT],
        2,
    );

    let mut reordered = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    reordered[0] = current[1];
    reordered[1] = current[0];
    let mut reordered_faces = [[0_u64; 6]; NVR_POINT_LIGHT_COUNT];
    reordered_faces[0] = faces[1];
    reordered_faces[1] = faces[0];
    let stable = initial.next.plan_with_static_faces(
        initial.next_static_faces,
        reordered,
        reordered_faces,
        [0; NVR_POINT_LIGHT_COUNT],
        2,
    );

    assert_eq!(stable.render_faces[..2], [0, 0]);
    assert_eq!(stable.source_index(0), Some(1));
    assert_eq!(stable.source_index(1), Some(0));
}

#[test]
fn point_cube_deferral_retains_physical_epochs_and_rebuilds_before_reveal() {
    let mut sources = [PointMapSignature::EMPTY; NVR_POINT_LIGHT_COUNT];
    sources[0] = PointMapSignature {
        fixture_root: 0,
        identity: 1,
        position: [0.0; 3],
        radius: 128.0,
        caster_signature: 10,
    };
    let mut faces = [[0; 6]; NVR_POINT_LIGHT_COUNT];
    faces[0] = [1, 2, 3, 4, 5, 6];
    let mut initial = PointMapCache::default().plan_with_static_faces(
        PointStaticFaceCache::default(),
        sources,
        faces,
        [0; NVR_POINT_LIGHT_COUNT],
        1,
    );
    initial.tag_static_roots(Some(100));
    assert!(initial.map_is_valid(0));
    faces[0][2] += 1;
    sources[0].caster_signature = 11;
    let mut deferred = initial.next.plan_with_static_faces(
        initial.next_static_faces,
        sources,
        faces,
        [8; NVR_POINT_LIGHT_COUNT],
        1,
    );
    deferred.tag_static_roots(Some(101));
    deferred.defer_unobserved(
        [false; NVR_POINT_LIGHT_COUNT],
        initial.next,
        initial.next_static_faces,
    );
    assert_eq!(deferred.render_faces[0], 0);
    assert!(!deferred.map_is_valid(0));
    assert!(
        deferred
            .next
            .static_roots_match(deferred.next_static_faces, sources[0], Some(100))
    );
    assert!(
        !deferred
            .next
            .static_roots_match(deferred.next_static_faces, sources[0], Some(101))
    );
    let visible = deferred.next.plan_with_static_faces(
        deferred.next_static_faces,
        sources,
        faces,
        [8; NVR_POINT_LIGHT_COUNT],
        1,
    );
    assert_eq!(visible.static_faces[0], 4);
    assert_eq!(visible.render_faces[0], 12);
    assert!(visible.map_is_valid(0));
    sources[0].position[0] += 1.0;
    let mut moved = visible.next.plan_with_static_faces(
        visible.next_static_faces,
        sources,
        faces,
        [0; NVR_POINT_LIGHT_COUNT],
        1,
    );
    moved.defer_unobserved(
        [false; NVR_POINT_LIGHT_COUNT],
        visible.next,
        visible.next_static_faces,
    );
    assert!(!moved.map_is_valid(0));
    assert!(
        !moved
            .next
            .static_roots_match(moved.next_static_faces, sources[0], Some(100))
    );
    let revealed = moved.next.plan_with_static_faces(
        moved.next_static_faces,
        sources,
        faces,
        [0; NVR_POINT_LIGHT_COUNT],
        1,
    );
    assert_eq!(revealed.render_faces[0], 0x3f);
    assert_eq!(revealed.static_faces[0], 0x3f);
    assert!(revealed.map_is_valid(0));
}

#[test]
fn point_work_empty_actor_bounds_avoid_static_transfers() {
    // The root covers four faces. Collection leaves two occupied faces,
    // as in point_work_leaf_corner_mask_keeps_seams_and_rejects_misses.
    let light = [PointMapSignature {
        fixture_root: 0,
        identity: 1,
        position: [0.; 3],
        radius: 512.,
        caster_signature: 42,
    }];
    let faces = [[12; 6]];
    let broad = 0b11_0101;
    let occupied = 0b00_0101_u8;
    let initial = PointMapCache::default().plan_with_static_faces_and_delta(
        PointStaticFaceCache::default(),
        light,
        faces,
        [0],
        [0],
        1,
    );
    let mut entered = initial.next.plan_with_static_faces_and_delta(
        initial.next_static_faces,
        light,
        faces,
        [broad],
        [broad],
        1,
    );
    entered.refine_actor_coverage(0, occupied);
    let copies = |plan: &super::super::contract::PointMapPlan<1>| {
        (0..6)
            .flat_map(|face| plan.face_operations(0, face))
            .flatten()
            .filter(|op| {
                matches!(
                    op,
                    PointFaceOperation::SaveStaticBacking | PointFaceOperation::PublishStatic
                )
            })
            .count()
    };
    assert_eq!(copies(&entered), occupied.count_ones() as usize);
    let idle = entered.next.plan_with_static_faces_and_delta(
        entered.next_static_faces,
        light,
        faces,
        [broad],
        [0],
        1,
    );
    assert!(!idle.requires_draw());
    // Now a real caster reaches one of those faces. The sampled scenery
    // must still be saved before any merge, even after an idle publication.
    let changed = idle.next.plan_with_static_faces_and_delta(
        idle.next_static_faces,
        light,
        faces,
        [broad],
        [16],
        1,
    );
    assert!(
        changed
            .face_operations(0, 4)
            .contains(&Some(PointFaceOperation::SaveStaticBacking))
    );
    let departed = changed.next.plan_with_static_faces_and_delta(
        changed.next_static_faces,
        light,
        faces,
        [0],
        [broad],
        1,
    );
    assert_eq!(copies(&departed), 3);
}

#[test]
fn point_work_stopped_light_rebuilds_only_overwritten_scenery() {
    let mut light = [PointMapSignature {
        fixture_root: 0,
        identity: 1,
        position: [0.; 3],
        radius: 512.,
        caster_signature: 42,
    }];
    let faces = [[12; 6]];
    let broad = 0b11_0101;
    let occupied = 0b00_0101;
    let initial = PointMapCache::default().plan_with_static_faces_and_delta(
        PointStaticFaceCache::default(),
        light,
        faces,
        [broad],
        [broad],
        1,
    );
    light[0].position[0] = 16.;
    let mut moved = initial.next.plan_with_static_faces_and_delta(
        initial.next_static_faces,
        light,
        faces,
        [broad],
        [broad],
        1,
    );
    moved.refine_actor_coverage(0, occupied);
    assert_eq!(moved.direct_faces, [63]);
    let stopped = moved.next.plan_with_static_faces_and_delta(
        moved.next_static_faces,
        light,
        faces,
        [broad],
        [0],
        1,
    );
    assert_eq!(stopped.static_caster_faces(0), occupied);
    assert_eq!(stopped.animated_caster_faces(0), broad);
    assert!(
        stopped
            .face_operations(0, 4)
            .contains(&Some(PointFaceOperation::SaveStaticBacking))
    );
    // A backing refresh after a direct actor must never scope to a delta.
    assert_eq!(stopped.scoped_static_faces, [0]);
}
