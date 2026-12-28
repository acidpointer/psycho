use super::{
    DirectionalRoot, NativeBound, PointLight, PointLightSelection, PointStaticSignatures,
    PointStaticSpatialIndex, collect_point_actor_face_masks, directional_root_set_signatures,
    point_light_dynamic_faces_from_bounds, point_static_root_set_signature, push_directional_root,
    retained_object_state_signature,
};

/// Test shim: fixtures use the renderer's fixed world minimum rather than a
/// per-light projected minimum.
fn point_scene_static_signatures(
    roots: &[DirectionalRoot],
    position: [f32; 3],
    radius: f32,
) -> PointStaticSignatures {
    super::point_scene_static_signatures(roots, position, radius, 0.5)
}

/// Test shim: fixtures use the renderer's fixed world minimum.
fn collect_point_static_face_masks_for_light(
    roots: &[DirectionalRoot],
    position: [f32; 3],
    radius: f32,
    light: usize,
    masks: &mut [[u8; super::POINT_LIGHT_CAPACITY]],
) -> Option<PointStaticSignatures> {
    super::collect_point_static_face_masks_for_light(roots, position, radius, 0.5, light, masks)
}

fn point(identity: usize, distance_squared: f32) -> PointLight {
    PointLight {
        identity,
        position: [0.0; 3],
        relative_position: [0.0; 3],
        color: [1.0; 3],
        receiver_radius: 512.0,
        cube_radius: 512.0,
        distance_squared,
        offscreen: false,
    }
}

#[test]
fn fixture_join_follows_the_anchor_to_the_reference_and_respects_actor_ownership() {
    use super::{LightAncestor, PointFixtures};

    // Installed light block 2 is under anchor 1, a sibling of mesh node 8.
    // Block IDs are offset by one to reserve zero for detached sources.
    let fixture = DirectionalRoot {
        root: 1,
        form_type: None,
        is_land: false,
        is_lod: false,
        world_state: 0,
        world_bound: None,
    };
    let mut fixtures = PointFixtures::new();
    for source in 0..2 {
        fixtures.ancestors.push(LightAncestor {
            node: 2,
            source,
            depth: 0,
        });
        fixtures.ancestors.push(LightAncestor {
            node: 1,
            source,
            depth: 1,
        });
    }
    let (_, owners) = fixtures.match_roots(&[fixture]);
    assert_eq!(&owners[..3], &[1, 1, 0]);
    let actor = DirectionalRoot {
        root: 2,
        form_type: Some(0x2A),
        ..fixture
    };
    for roots in [[actor, fixture], [fixture, actor]] {
        assert_eq!(
            fixtures.match_roots(&roots).1,
            [0; super::POINT_LIGHT_CAPACITY]
        );
    }
}

#[test]
fn visible_far_lights_win_cube_slots_from_nearer_offscreen_lights() {
    // Twelve nearer lamps sit behind the camera; two farther lamps are in
    // view. Distance-only ranking gave every cube to the hidden lamps.
    let mut selection = PointLightSelection::with_shadow_limit(12);
    for identity in 1..=12 {
        selection.insert(PointLight {
            offscreen: true,
            ..point(identity, identity as f32)
        });
    }
    selection.insert(point(201, 400.0));
    selection.insert(point(202, 300.0));
    let shadowed: Vec<_> = selection
        .shadowed()
        .iter()
        .map(|light| light.identity)
        .collect();
    assert_eq!(shadowed, [202, 201, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
}

#[test]
fn view_relevance_rejects_only_spheres_wholly_outside_the_frustum() {
    use crate::effects::shadows::contract::point_light_sphere_reaches_view as reaches;
    let frustum = [-0.75, 0.75, -0.5, 0.5];
    // In front, behind, enclosing the camera, and just beyond a side plane.
    assert!(reaches([0.0, 0.0, 1_000.0], 100.0, frustum));
    assert!(!reaches([0.0, 0.0, -1_000.0], 100.0, frustum));
    assert!(reaches([0.0, 0.0, -50.0], 100.0, frustum));
    assert!(!reaches([2_000.0, 0.0, 1_000.0], 100.0, frustum));
    // The guard band admits a sphere about to cross the right edge.
    let edge = 750.0 + 100.0 * (1.0f32 + 0.75 * 0.75).sqrt() * 1.1;
    assert!(reaches([edge, 0.0, 1_000.0], 100.0, frustum));
    // Invalid inputs never lower priority.
    assert!(reaches([f32::NAN, 0.0, 0.0], 100.0, frustum));
}

#[test]
fn runtime_selection_keeps_the_nearest_stable_cube_subset() {
    let mut selection = PointLightSelection::with_shadow_limit(12);
    for identity in 1..=14 {
        selection.insert(point(identity, identity as f32));
    }
    selection.insert(point(101, 0.5));
    selection.insert(point(102, 13.5));
    selection.insert(point(1, 0.0));

    let shadowed: [usize; 12] = std::array::from_fn(|index| {
        selection
            .shadowed()
            .iter()
            .nth(index)
            .expect("full shadow set")
            .identity
    });
    assert_eq!(shadowed, [101, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
}

#[test]
fn configured_cube_budget_reduces_faces_without_redrawing_native_energy() {
    let mut selection = PointLightSelection::with_shadow_limit(4);
    for identity in 1..=8 {
        selection.insert(point(identity, identity as f32));
    }
    assert_eq!(selection.shadowed().len(), 4);
    let shadowed: Vec<_> = selection
        .shadowed()
        .iter()
        .map(|light| light.identity)
        .collect();
    assert_eq!(shadowed, [1, 2, 3, 4]);
}

#[test]
fn actor_face_masks_preserve_each_selected_light_union_without_allocation() {
    let mut selection = PointLightSelection::with_shadow_limit(2);
    let mut first = point(1, 1.0);
    first.position = [0.0, 0.0, 0.0];
    first.cube_radius = 64.0;
    selection.insert(first);
    let mut second = point(2, 2.0);
    second.position = [96.0, 0.0, 0.0];
    second.cube_radius = 48.0;
    selection.insert(second);

    let bounds = [
        [24.0, 0.0, 0.0, 4.0],
        [72.0, 12.0, 0.0, 8.0],
        [512.0, 0.0, 0.0, 4.0],
    ];
    let mut masks = Vec::with_capacity(bounds.len());
    let capacity = masks.capacity();
    let unions = collect_point_actor_face_masks(
        &bounds,
        selection.shadowed(),
        [true; super::POINT_LIGHT_CAPACITY],
        &mut masks,
    )
    .expect("fixed actor-mask capacity");
    assert_eq!(masks.len(), bounds.len());
    assert_eq!(masks.capacity(), capacity);
    for (source, light) in selection.shadowed().iter().enumerate() {
        let mask_union = masks
            .iter()
            .fold(0_u8, |union, masks| union | masks[source]);
        assert_eq!(mask_union, unions[source]);
        assert_eq!(
            mask_union,
            point_light_dynamic_faces_from_bounds(&bounds, light.position, light.cube_radius,)
        );
    }
}

#[test]
fn directional_root_cache_preserves_profiles_and_never_grows_in_the_hot_path() {
    let actor = DirectionalRoot {
        root: 1,
        form_type: Some(0x2A),
        is_land: false,
        is_lod: false,
        world_state: 0,
        world_bound: None,
    };
    assert!(actor.enabled_for(0));
    assert!(actor.enabled_for(2));
    assert!(!actor.enabled_for(3));

    let lod = DirectionalRoot {
        root: 2,
        form_type: None,
        is_land: true,
        is_lod: true,
        world_state: 0,
        world_bound: None,
    };
    assert!(!lod.enabled_for(1));
    assert!(lod.enabled_for(2));

    let mut roots = Vec::with_capacity(1);
    assert!(push_directional_root(
        &mut roots,
        actor.node(),
        actor.form_type,
        actor.is_land,
        actor.is_lod,
        actor.world_state,
        actor.world_bound,
    ));
    assert!(!push_directional_root(
        &mut roots,
        lod.node(),
        lod.form_type,
        lod.is_land,
        lod.is_lod,
        lod.world_state,
        lod.world_bound,
    ));
    assert_eq!(roots.len(), 1);
    assert_eq!(roots.capacity(), 1);
}

#[test]
fn directional_root_signature_is_order_independent_and_profile_complete() {
    let actor = DirectionalRoot {
        root: 0x1000,
        form_type: Some(0x2A),
        is_land: false,
        is_lod: false,
        world_state: 0,
        world_bound: None,
    };
    let land_lod = DirectionalRoot {
        root: 0x2000,
        form_type: None,
        is_land: true,
        is_lod: true,
        world_state: 0,
        world_bound: None,
    };
    assert_eq!(
        directional_root_set_signatures(&[actor, land_lod]),
        directional_root_set_signatures(&[land_lod, actor]),
    );
    assert_ne!(
        directional_root_set_signatures(&[actor]),
        directional_root_set_signatures(&[actor, land_lod]),
    );
    assert_eq!(
        directional_root_set_signatures(&[land_lod]),
        directional_root_set_signatures(&[land_lod, actor]),
        "an animated actor entering the root list invalidated every static cascade"
    );
    assert_ne!(
        directional_root_set_signatures(&[actor]),
        directional_root_set_signatures(&[DirectionalRoot {
            form_type: None,
            ..actor
        }]),
    );
    let form_with_bit_five = DirectionalRoot {
        root: 0x3000,
        form_type: Some(0x20),
        is_land: false,
        is_lod: false,
        world_state: 0,
        world_bound: None,
    };
    assert_ne!(
        directional_root_set_signatures(&[form_with_bit_five]),
        directional_root_set_signatures(&[DirectionalRoot {
            form_type: None,
            ..form_with_bit_five
        }]),
        "form bits must not alias the separate no-form profile discriminator"
    );

    assert_ne!(
        directional_root_set_signatures(&[land_lod]),
        directional_root_set_signatures(&[DirectionalRoot {
            world_state: 0xDEAD_BEEF,
            ..land_lod
        }]),
        "a moved static root retained directional moments from its old transform"
    );
}

#[test]
fn retained_static_signature_detects_rotation_without_bound_change() {
    let bound = NativeBound {
        center: [10.0, 20.0, 30.0],
        radius: 64.0,
    };
    let identity = [
        1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0, 10.0, 20.0, 30.0, 1.0,
    ];
    let rotated = [
        0.0, -1.0, 0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 1.0, 10.0, 20.0, 30.0, 1.0,
    ];
    assert_ne!(
        retained_object_state_signature(Some(bound), identity),
        retained_object_state_signature(Some(bound), rotated),
        "a rotating door or movable caster reused moments from its previous orientation"
    );
}

#[test]
fn directional_regional_identity_ignores_changes_outside_retained_maps() {
    use crate::effects::shadows::math::{ShadowCamera, cascade_projection};
    let camera = ShadowCamera {
        near: 1.0,
        far: 100_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -1.0,
        frustum_top: 1.0,
        translation: [0.0; 3],
        fov_compensation: 1.0,
        forward: [0.0, 1.0, 0.0],
        right: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
    };
    let projection = cascade_projection(
        camera,
        super::super::contract::CascadeSplit {
            near: 1.0,
            far: 1000.0,
        },
        [0.4, 0.3, 0.866_025_4],
        2048,
    )
    .unwrap();
    let near = DirectionalRoot {
        root: 0x1000,
        form_type: None,
        is_land: false,
        is_lod: false,
        world_state: 11,
        world_bound: Some([
            projection.center[0],
            projection.center[1],
            projection.center[2],
            64.0,
        ]),
    };
    let far = DirectionalRoot {
        root: 0x2000,
        world_bound: Some([100_000.0, 0.0, 0.0, 64.0]),
        ..near
    };
    let changed = DirectionalRoot {
        world_state: 12,
        ..far
    };
    // The retained full-inventory production function demonstrates the
    // original defect: a root outside every map changes all identities.
    assert_ne!(
        directional_root_set_signatures(&[near, far]),
        directional_root_set_signatures(&[near, changed])
    );
    let maps = [Some((projection, [0.0; 3], 0.0)); 4];
    let retained = super::regional_directional_root_set_signatures(&[near, far], maps);
    assert_eq!(
        retained,
        super::regional_directional_root_set_signatures(&[near, changed], maps)
    );
    assert_ne!(
        retained,
        super::regional_directional_root_set_signatures(
            &[
                DirectionalRoot {
                    world_state: 12,
                    ..near
                },
                changed
            ],
            maps
        )
    );
    // Crossing into the retained volume must invalidate it immediately.
    assert_ne!(
        retained,
        super::regional_directional_root_set_signatures(
            &[
                near,
                DirectionalRoot {
                    world_bound: near.world_bound,
                    ..changed
                }
            ],
            maps
        )
    );
    assert_ne!(
        retained,
        super::regional_directional_root_set_signatures(
            &[
                near,
                DirectionalRoot {
                    world_bound: None,
                    ..changed
                }
            ],
            maps
        )
    );
}

#[test]
fn point_static_signature_ignores_roots_outside_the_light_volume() {
    let near = DirectionalRoot {
        root: 0x1000,
        form_type: None,
        is_land: false,
        is_lod: false,
        world_state: 11,
        world_bound: Some([10.0, 0.0, 0.0, 2.0]),
    };
    let far = DirectionalRoot {
        root: 0x2000,
        form_type: None,
        is_land: false,
        is_lod: false,
        world_state: 22,
        world_bound: Some([1_000.0, 0.0, 0.0, 2.0]),
    };
    let moved_far = DirectionalRoot {
        world_state: 33,
        ..far
    };
    let baseline = point_scene_static_signatures(&[near, far], [0.0; 3], 64.0).cube;
    assert_eq!(
        baseline,
        point_scene_static_signatures(&[near, moved_far], [0.0; 3], 64.0).cube,
    );
    assert_ne!(
        baseline,
        point_scene_static_signatures(&[near, moved_far], [950.0, 0.0, 0.0], 64.0).cube,
    );
}

#[test]
fn point_static_root_identity_changes_only_with_immutable_caster_inputs() {
    let fixture = DirectionalRoot {
        root: 0x1000,
        form_type: Some(0x20),
        is_land: false,
        is_lod: false,
        world_state: 11,
        world_bound: Some([10.0, 0.0, 0.0, 2.0]),
    };
    let actor = DirectionalRoot {
        root: 0x2000,
        form_type: Some(0x2A),
        is_land: false,
        is_lod: false,
        world_state: 22,
        world_bound: Some([20.0, 0.0, 0.0, 2.0]),
    };
    let baseline = point_static_root_set_signature(&[fixture, actor]);
    assert_eq!(
        baseline,
        point_static_root_set_signature(&[actor, fixture]),
        "root-list order changed the retained static identity"
    );
    assert_eq!(
        baseline,
        point_static_root_set_signature(&[
            fixture,
            DirectionalRoot {
                world_state: 99,
                ..actor
            },
        ]),
        "animated actor pose dirtied immutable point-cube signatures"
    );
    assert_ne!(
        baseline,
        point_static_root_set_signature(&[
            DirectionalRoot {
                world_state: 12,
                ..fixture
            },
            actor,
        ]),
        "an immutable caster transform change reused stale point signatures"
    );
}

#[test]
fn point_static_signature_excludes_landscape_self_occluders() {
    let landscape = DirectionalRoot {
        root: 0x1000,
        form_type: None,
        is_land: true,
        is_lod: false,
        world_state: 11,
        world_bound: Some([0.0, 0.0, -4.0, 64.0]),
    };
    let fixture = DirectionalRoot {
        root: 0x2000,
        form_type: Some(0x20),
        is_land: false,
        is_lod: false,
        world_state: 22,
        world_bound: Some([8.0, 0.0, 0.0, 2.0]),
    };
    let empty = point_scene_static_signatures(&[], [0.0; 3], 64.0);
    let fixture_only = point_scene_static_signatures(&[fixture], [0.0; 3], 64.0);

    assert_eq!(
        point_scene_static_signatures(&[landscape], [0.0; 3], 64.0),
        empty,
        "a shallow landscape depression became a hard point-cube self-occluder"
    );
    assert_eq!(
        point_scene_static_signatures(&[landscape, fixture], [0.0; 3], 64.0),
        fixture_only,
        "excluding landscape self-shadowing also changed ordinary object ownership"
    );
}

#[test]
fn point_static_face_signatures_localize_one_sided_caster_changes() {
    let positive_x = DirectionalRoot {
        root: 0x1000,
        form_type: None,
        is_land: false,
        is_lod: false,
        world_state: 11,
        world_bound: Some([10.0, 0.0, 0.0, 2.0]),
    };
    let baseline = point_scene_static_signatures(&[positive_x], [0.0; 3], 64.0);
    let moved = point_scene_static_signatures(
        &[DirectionalRoot {
            world_state: 22,
            ..positive_x
        }],
        [0.0; 3],
        64.0,
    );

    assert_ne!(baseline.cube, moved.cube);
    assert_ne!(baseline.faces[0], moved.faces[0]);
    assert_eq!(
        baseline.faces[1..],
        moved.faces[1..],
        "a +X-only caster invalidated unrelated cube directions"
    );
}

#[test]
fn sub_threshold_static_roots_are_excluded_from_point_signatures() {
    let tiny = DirectionalRoot {
        root: 0x1000,
        form_type: None,
        is_land: false,
        is_lod: false,
        world_state: 11,
        world_bound: Some([10.0, 0.0, 0.0, 0.1]),
    };
    let drawable = DirectionalRoot {
        root: 0x2000,
        world_state: 22,
        world_bound: Some([10.0, 0.0, 0.0, 2.0]),
        ..tiny
    };
    // A root whose valid bound is below the renderer's per-geometry minimum
    // can never submit a caster, so it contributes nothing to the retained
    // static signature and cannot churn a cached face.
    assert_eq!(
        point_scene_static_signatures(&[tiny], [0.0; 3], 64.0),
        point_scene_static_signatures(&[], [0.0; 3], 64.0)
    );
    assert_ne!(
        point_scene_static_signatures(&[drawable], [0.0; 3], 64.0),
        point_scene_static_signatures(&[], [0.0; 3], 64.0)
    );
}

#[test]
fn object_lod_roots_are_excluded_from_point_signatures() {
    let lod = DirectionalRoot {
        root: 0x1000,
        form_type: None,
        is_land: false,
        is_lod: true,
        world_state: 5,
        world_bound: Some([0.0, 0.0, 0.0, 4_096.0]),
    };
    // A churning object-LOD bound must not invalidate every retained cube
    // face; the point path excludes it like landscape.
    assert_eq!(
        point_scene_static_signatures(&[lod], [0.0; 3], 64.0),
        point_scene_static_signatures(&[], [0.0; 3], 64.0)
    );
}

#[test]
fn point_static_root_masks_match_the_signature_face_ownership() {
    let positive_x = DirectionalRoot {
        root: 0x1000,
        form_type: None,
        is_land: false,
        is_lod: false,
        world_state: 11,
        world_bound: Some([10.0, 0.0, 0.0, 2.0]),
    };
    let missing_bound = DirectionalRoot {
        root: 0x2000,
        world_state: 22,
        world_bound: None,
        ..positive_x
    };
    let roots = [positive_x, missing_bound];
    let mut masks = vec![[0_u8; super::POINT_LIGHT_CAPACITY]; roots.len()];
    let indexed =
        collect_point_static_face_masks_for_light(&roots, [0.0; 3], 64.0, 3, masks.as_mut_slice())
            .expect("root-aligned mask capacity");

    assert_eq!(
        indexed,
        point_scene_static_signatures(&roots, [0.0; 3], 64.0)
    );
    assert_eq!(masks[0][3], 1 << 0);
    assert_eq!(masks[1][3], super::ALL_CUBE_FACES);
    assert!(masks.iter().all(|root| {
        root.iter()
            .enumerate()
            .all(|(light, faces)| light == 3 || *faces == 0)
    }));
}

#[test]
fn point_static_planning_visits_only_influence_candidates() {
    let roots: Vec<_> = (0..super::DIRECTIONAL_ROOT_CACHE_CAPACITY)
        .map(|index| DirectionalRoot {
            root: index + 1,
            form_type: Some(0x20),
            is_land: false,
            is_lod: false,
            world_state: index as u32,
            world_bound: Some([index as f32 * 128.0, 0.0, 0.0, 1.0]),
        })
        .collect();
    let mut masks = vec![[0_u8; super::POINT_LIGHT_CAPACITY]; roots.len()];
    let mut spatial = PointStaticSpatialIndex::with_capacity();
    assert!(spatial.rebuild(roots.as_slice()));
    let mut visited = 0_usize;
    let mut expected = 0_usize;

    for light in 0..super::POINT_LIGHT_CAPACITY {
        let position = [light as f32 * 262_144.0, 0.0, 0.0];
        let radius = 256.0;
        expected += roots
            .iter()
            .copied()
            .filter(|root| root.intersects_point_light(position, radius))
            .count();
        spatial
            .collect_face_masks_for_light_with_observer(
                roots.as_slice(),
                position,
                radius,
                0.5,
                light,
                masks.as_mut_slice(),
                |_| visited += 1,
            )
            .expect("root-aligned mask capacity");
    }

    assert_eq!(
        visited, expected,
        "point planning classified roots outside every selected light's finite influence"
    );

    // Fill the shared list, then force a second light onto the original
    // spatial walk. No truncated list may hide a caster from that light.
    spatial
        .signatures_for_light(&roots, 0, [0.0; 3], 4_194_304.0, 0.5)
        .expect("complete root inventory");
    assert_eq!(spatial.caster_indices(0).unwrap().len(), roots.len());
    let next = spatial.signatures_for_light(&roots, 1, [0.0; 3], 256.0, 0.5);
    assert_eq!(
        next,
        Some(super::point_scene_static_signatures(
            &roots, [0.0; 3], 256.0, 0.5
        ))
    );
    assert_eq!(spatial.caster_indices(1), None);
    assert_eq!(spatial.caster_indices(0).unwrap().len(), roots.len());
}

#[test]
fn point_static_spatial_masks_match_the_exhaustive_caster_contract() {
    let bounded = DirectionalRoot {
        root: 0x1000,
        form_type: Some(0x20),
        is_land: false,
        is_lod: false,
        world_state: 11,
        world_bound: Some([16.0, 0.0, 0.0, 2.0]),
    };
    let roots = [
        bounded,
        DirectionalRoot {
            root: 0x2000,
            world_state: 12,
            world_bound: None,
            ..bounded
        },
        DirectionalRoot {
            root: 0x3000,
            world_state: 13,
            world_bound: Some([4_096.0, 0.0, 0.0, 2.0]),
            ..bounded
        },
        DirectionalRoot {
            root: 0x4000,
            is_land: true,
            world_state: 14,
            world_bound: Some([0.0, 0.0, 0.0, 32.0]),
            ..bounded
        },
        DirectionalRoot {
            root: 0x5000,
            form_type: Some(0x2A),
            world_state: 0,
            world_bound: Some([8.0, 0.0, 0.0, 2.0]),
            ..bounded
        },
        DirectionalRoot {
            root: 0x6000,
            world_state: 15,
            world_bound: Some([f32::NAN, 0.0, 0.0, 2.0]),
            ..bounded
        },
    ];
    let mut exhaustive_masks = vec![[0_u8; super::POINT_LIGHT_CAPACITY]; roots.len()];
    let exhaustive = collect_point_static_face_masks_for_light(
        &roots,
        [0.0; 3],
        64.0,
        2,
        exhaustive_masks.as_mut_slice(),
    )
    .expect("root-aligned exhaustive masks");

    let mut spatial = PointStaticSpatialIndex::with_capacity();
    let capacities = spatial.capacities();
    assert!(spatial.rebuild(&roots));
    let mut spatial_masks = vec![[0_u8; super::POINT_LIGHT_CAPACITY]; roots.len()];
    let indexed = spatial
        .collect_face_masks_for_light(&roots, [0.0; 3], 64.0, 0.5, 2, spatial_masks.as_mut_slice())
        .expect("root-aligned indexed masks");

    assert_eq!(indexed, exhaustive);
    assert_eq!(
        spatial.signatures_for_light(&roots, 2, [0.0; 3], 64.0, 0.5),
        Some(exhaustive)
    );
    // The bounded caster precedes the unbounded tail. The missing bound
    // must survive even when the light moves away from the bounded root.
    assert_eq!(spatial.caster_indices(2), Some(&[0, 1][..]));
    spatial
        .signatures_for_light(&roots, 0, [4096.0, 0.0, 0.0], 64.0, 0.5)
        .unwrap();
    assert_eq!(spatial.caster_indices(0), Some(&[2, 1][..]));
    assert_eq!(spatial.caster_indices(2), Some(&[0, 1][..]));
    assert_eq!(spatial.caster_indices(1), None);
    let sorted = spatial.sort_items;
    assert!(spatial.rebuild(&roots));
    assert_eq!(spatial.caster_indices(2), None);
    assert_eq!(
        spatial.signatures_for_light(&roots, 2, [0.0; 3], 64.0, 0.5),
        Some(exhaustive)
    );
    assert_eq!(
        spatial.sort_items, sorted,
        "unchanged bounds repeated the spatial sort"
    );
    assert_eq!(spatial_masks, exhaustive_masks);
    assert_eq!(spatial.capacities(), capacities);
}

#[test]
fn point_spatial_reuse_tracks_live_identities_bounds_and_membership() {
    let mut roots: Vec<_> = (0..256)
        .map(|i| DirectionalRoot {
            root: i + 1,
            form_type: Some(0x20),
            is_land: false,
            is_lod: false,
            world_state: i as u32,
            world_bound: Some([i as f32 * 128., 0., 0., 2.]),
        })
        .collect();
    let mut index = PointStaticSpatialIndex::with_capacity();
    let mut check = |roots: &[DirectionalRoot]| {
        assert!(index.rebuild(roots));
        for (source, x) in [0., 128., 3968., 32768.].into_iter().enumerate() {
            let position = [x, 0., 0.];
            assert_eq!(
                index.signatures_for_light(roots, source, position, 64., 0.5),
                Some(point_scene_static_signatures(roots, position, 64.))
            );
        }
        index.sort_items
    };
    let initial = check(&roots);
    roots[0].root += 256;
    roots[0].world_state += 1;
    assert_eq!(check(&roots), initial);
    // The last leaf is in a different dirty word from its ancestors.
    // A larger radius must reach the far query, then leave it again.
    roots[255].world_bound = Some([32640., 0., 0., 100.]);
    assert_eq!(check(&roots), initial);
    roots[255].world_bound = Some([32640., 0., 0., 2.]);
    assert_eq!(check(&roots), initial);
    roots.swap(0, 31);
    check(&roots);
    roots[31].world_bound = None;
    roots[1].is_land = true;
    roots[0].form_type = Some(0x2a);
    check(&roots);
    roots[20].world_bound = Some([1., 0., 0., 2.]);
    check(&roots);
    roots.truncate(16);
    check(&roots);
}

#[test]
fn point_spatial_refit_tracks_both_extremes_and_invalidates_replay() {
    let mut roots: Vec<_> = (0..32)
        .map(|i| DirectionalRoot {
            root: i + 1,
            form_type: Some(0x20),
            is_land: false,
            is_lod: false,
            world_state: i as u32,
            world_bound: Some([i as f32 * 128., 0., 0., 2.]),
        })
        .collect();
    // A tie outside the moved leaves must not cause a global resort.
    roots[13].world_bound = roots[12].world_bound;
    let mut index = PointStaticSpatialIndex::with_capacity();
    assert!(index.rebuild(&roots));
    let sorted = index.sort_items;
    let mut check = |roots: &[DirectionalRoot]| {
        assert!(index.rebuild(roots));
        assert_eq!(index.caster_indices(0), None);
        let mut fresh = PointStaticSpatialIndex::with_capacity();
        assert!(fresh.rebuild(roots));
        for (x, radius) in [
            (-96., 16.),
            (0., 16.),
            (128., 16.),
            (3968., 16.),
            (4064., 16.),
            (0., 16384.),
        ] {
            let position = [x, 0., 0.];
            assert_eq!(
                index.signatures_for_light(roots, 0, position, radius, 0.5),
                Some(point_scene_static_signatures(roots, position, radius))
            );
            fresh
                .signatures_for_light(roots, 0, position, radius, 0.5)
                .unwrap();
            assert_eq!(index.caster_indices(0), fresh.caster_indices(0));
        }
        let visits = core::mem::take(&mut index.refit_visits);
        (index.sort_items, visits)
    };
    roots[0].world_bound = Some([-96., 0., 0., 2.]);
    roots[31].world_bound = Some([3968., 0., 0., 100.]);
    assert_eq!(check(&roots).0, sorted);
    roots[31].world_bound = Some([3968., 0., 0., 2.]);
    // Four leaves. One changed leaf only needs its parent and the root.
    assert_eq!(check(&roots), (sorted, 3));
    roots[0].world_bound = Some([-128., 0., 0., 2.]);
    roots[1].world_bound = None;
    check(&roots);
    roots[1].world_bound = Some([128., 0., 0., 2.]);
    let before_tie = check(&roots).0;
    roots[7].world_bound = roots[8].world_bound;
    assert!(check(&roots).0 > before_tie);
    roots[8].world_bound = Some([1024., 8192., 0., 2.]);
    check(&roots);
    roots[8].world_bound = Some([1024., 0., 0., 2.]);
    roots.swap(0, 31);
    check(&roots);
    roots[0].world_bound = Some([f32::MAX, 0., 0., f32::MAX]);
    check(&roots);
    roots[0].world_bound = None;
    check(&roots);
    roots[0].world_bound = Some([3968., 0., 0., 2.]);
    check(&roots);
}

#[test]
fn point_spatial_omits_object_lod_even_with_missing_or_changing_bounds() {
    let root = DirectionalRoot {
        root: 1,
        form_type: Some(0x20),
        is_land: false,
        is_lod: false,
        world_state: 0,
        world_bound: Some([0., 0., 0., 32.]),
    };
    let mut roots = [
        root,
        DirectionalRoot {
            is_lod: true,
            root: 2,
            ..root
        },
        DirectionalRoot {
            is_lod: true,
            root: 3,
            world_bound: None,
            ..root
        },
    ];
    let mut index = PointStaticSpatialIndex::with_capacity();
    for radius in [32., 8192.] {
        roots[1].world_bound = Some([0., 0., 0., radius]);
        assert!(index.rebuild(&roots));
        for query in [64., f32::NAN] {
            let mut visits = Vec::new();
            index
                .try_visit_light_candidates(&roots, [0.; 3], query, |i| {
                    visits.push(i);
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert_eq!(visits, [0]);
        }
        assert_eq!(index.sort_items, 1);
    }
    roots[2].is_lod = false;
    assert!(index.rebuild(&roots));
    index
        .signatures_for_light(&roots, 0, [0.; 3], 64., 0.5)
        .unwrap();
    assert_eq!(index.caster_indices(0), Some(&[0, 2][..]));
}

#[test]
fn point_static_face_signatures_dirty_departed_and_arrived_directions() {
    let positive_x = DirectionalRoot {
        root: 0x1000,
        form_type: None,
        is_land: false,
        is_lod: false,
        world_state: 11,
        world_bound: Some([10.0, 0.0, 0.0, 2.0]),
    };
    let positive_y = DirectionalRoot {
        world_bound: Some([0.0, 10.0, 0.0, 2.0]),
        ..positive_x
    };
    let previous = point_scene_static_signatures(&[positive_x], [0.0; 3], 64.0);
    let current = point_scene_static_signatures(&[positive_y], [0.0; 3], 64.0);
    let changed = (0..6).fold(0_u8, |mask, face| {
        mask | (u8::from(previous.faces[face] != current.faces[face]) << face)
    });

    assert_eq!(
        changed, 0b00_0101,
        "moving one caster did not invalidate exactly its departed +X and arrived +Y faces"
    );
}

/// A changed static root must dirty exactly the light-space texels it can
/// write: both footprints of a moved root, nothing for a root outside the
/// map or below the caster minimum, and no scoping for an unbounded root.
#[test]
fn directional_root_changes_patch_only_their_light_space_footprints() {
    use super::{DirectionalRootChange, diff_static_directional_roots, directional_change_region};
    use crate::effects::shadows::math::{ShadowCamera, Sphere, cascade_projection};
    const RESOLUTION: u32 = 2048;
    let camera = ShadowCamera {
        near: 1.0,
        far: 100_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -1.0,
        frustum_top: 1.0,
        translation: [0.0; 3],
        fov_compensation: 1.0,
        forward: [0.0, 1.0, 0.0],
        right: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
    };
    let projection = cascade_projection(
        camera,
        super::super::contract::CascadeSplit {
            near: 1.0,
            far: 1000.0,
        },
        [0.4, 0.3, 0.866_025_4],
        RESOLUTION,
    )
    .unwrap();
    let root = |identity: usize, state: u32, bound: Option<[f32; 4]>| DirectionalRoot {
        root: identity,
        form_type: None,
        is_land: false,
        is_lod: false,
        world_state: state,
        world_bound: bound,
    };
    let still = root(0x1000, 1, Some([10.0, 20.0, 0.0, 40.0]));
    let moved_before = root(0x2000, 2, Some([200.0, -150.0, 30.0, 25.0]));
    let moved_after = root(0x2000, 3, Some([260.0, -90.0, 30.0, 25.0]));
    let outside_before = root(0x3000, 4, Some([90_000.0, 0.0, 0.0, 25.0]));
    let outside_after = root(0x3000, 5, Some([90_100.0, 0.0, 0.0, 25.0]));
    let tiny_before = root(0x4000, 6, Some([-100.0, 50.0, 0.0, 0.25]));
    let tiny_after = root(0x4000, 7, Some([-90.0, 50.0, 0.0, 0.25]));
    let previous = [still, moved_before, outside_before, tiny_before];
    let current = [still, moved_after, outside_after, tiny_after];

    let mut changes: Vec<DirectionalRootChange> = Vec::with_capacity(16);
    let mut sorted = Vec::with_capacity(16);
    let mut aligned = previous;
    assert!(diff_static_directional_roots(
        &mut aligned,
        &current,
        &mut sorted,
        &mut changes,
        16
    ));
    assert_eq!(changes.len(), 3, "only changed roots are reported");
    let region =
        directional_change_region(&changes, 0, (projection, [0.0; 3], 1.0), RESOLUTION).unwrap();

    // The traversal order changed: the merge path must find the same roots.
    let mut reordered = [tiny_before, outside_before, still, moved_before];
    let shuffled = [moved_after, tiny_after, still, outside_after];
    assert!(diff_static_directional_roots(
        &mut reordered,
        &shuffled,
        &mut sorted,
        &mut changes,
        16
    ));
    assert_eq!(changes.len(), 3);
    assert_eq!(
        directional_change_region(&changes, 0, (projection, [0.0; 3], 1.0), RESOLUTION),
        Some(region)
    );
    // The current snapshot keeps its traversal order for the next diff.
    assert_eq!(shuffled[0].root, 0x2000);

    // Every texel either footprint of the moved root rasterizes into lies in
    // the region; the outside and sub-minimum roots contribute nothing.
    let texel = |point: [f32; 3]| {
        let m = projection.world_to_shadow;
        let column = |axis: usize| {
            point[0] * m[0][axis] + point[1] * m[1][axis] + point[2] * m[2][axis] + m[3][axis]
        };
        [
            (column(0) * 0.5 + 0.5) * RESOLUTION as f32,
            (0.5 - column(1) * 0.5) * RESOLUTION as f32,
        ]
    };
    let mut covered_area = 0_u64;
    for rect in region.rects() {
        covered_area += rect.area();
    }
    for bound in [moved_before.world_bound, moved_after.world_bound].map(Option::unwrap) {
        assert!(projection.contains(Sphere {
            center: [bound[0], bound[1], bound[2]],
            radius: bound[3],
        }));
        for step in 0..64 {
            let angle = step as f32 * core::f32::consts::TAU / 64.0;
            for elevation in [-1.0_f32, -0.5, 0.0, 0.5, 1.0] {
                let ring = (1.0 - elevation * elevation).sqrt();
                let point = [
                    bound[0] + bound[3] * ring * angle.cos(),
                    bound[1] + bound[3] * ring * angle.sin(),
                    bound[2] + bound[3] * elevation,
                ];
                let [x, y] = texel(point);
                assert!(
                    region.rects().iter().any(|rect| {
                        x >= rect.left as f32
                            && x <= rect.right as f32
                            && y >= rect.top as f32
                            && y <= rect.bottom as f32
                    }),
                    "footprint texel {x} {y} escaped {region:?}"
                );
            }
        }
    }
    let footprint_texels = (2.0 * 25.0 * RESOLUTION as f32 / (2.0 * projection.radius)).ceil();
    assert!(
        covered_area <= 4 * ((footprint_texels as u64 + 8).pow(2)),
        "region must stay near the two footprints, covered {covered_area}"
    );
    assert!(region.is_economical(RESOLUTION, super::super::contract::MAX_CLIPMAP_STRIP_WIDTH));

    // A changed root without a bound cannot be scoped.
    let unbounded = [root(0x2000, 9, None)];
    let mut aligned = [moved_before];
    assert!(diff_static_directional_roots(
        &mut aligned,
        &unbounded,
        &mut sorted,
        &mut changes,
        16
    ));
    assert_eq!(
        directional_change_region(&changes, 0, (projection, [0.0; 3], 1.0), RESOLUTION),
        None
    );

    // Overflowing the change capacity reports an unscoped difference.
    let mut aligned = previous;
    assert!(!diff_static_directional_roots(
        &mut aligned,
        &current,
        &mut sorted,
        &mut changes,
        2
    ));
}

#[test]
#[ignore = "explicit moving-light spatial planning CPU benchmark"]
fn benchmark_moving_light_spatial_planning() {
    use std::{hint::black_box, time::Instant};
    // Same full inventory and influence radius as the candidate-visit budget.
    // Permute positions to exercise the unsorted input path.
    let mut roots: Vec<_> = (0..super::DIRECTIONAL_ROOT_CACHE_CAPACITY)
        .map(|i| DirectionalRoot {
            root: i + 1,
            form_type: Some(0x20),
            is_land: false,
            is_lod: false,
            world_state: i as u32,
            world_bound: Some([
                ((i * 7919) % super::DIRECTIONAL_ROOT_CACHE_CAPACITY) as f32 * 128.,
                0.,
                0.,
                1.,
            ]),
        })
        .collect();
    let mut index = PointStaticSpatialIndex::with_capacity();
    for (changing, reorder) in [(false, false), (true, false), (true, true)] {
        let mut times = Vec::new();
        for round in 0..12 {
            let start = Instant::now();
            for frame in 0..16 {
                if changing {
                    if reorder {
                        // Force a full partition on each streaming reorder.
                        roots.swap(0, 1);
                    } else {
                        roots[0].world_bound = Some([-(frame as f32), 0., 0., 1.]);
                    }
                }
                assert!(index.rebuild(black_box(&roots)));
                for source in 0..super::POINT_LIGHT_CAPACITY {
                    let position = [source as f32 * 262144. + frame as f32, 0., 0.];
                    black_box(
                        index
                            .signatures_for_light(&roots, source, position, 256., 0.5)
                            .unwrap(),
                    );
                }
            }
            if round >= 2 {
                times.push(start.elapsed().as_secs_f64() * 1000. / 16.);
            }
        }
        times.sort_by(f64::total_cmp);
        println!(
            "Spatial refresh and signatures changing={changing} reorder={reorder}, ms/frame {times:.4?}"
        );
    }
}

// Exercise the collector at its binary input boundary. xNVSE provides the
// cell and base form layouts. GameObjects.h gives TESObjectREFR (0x68) and
// RenderState through niNode (+0x14). No engine callbacks are involved.
fn with_cell_inventory(
    count: usize,
    scattered: bool,
    run: impl FnOnce(&mut [libnvse::TESObjectCELL], *mut [u8; super::NativeLayout::NI_NODE_SIZE]),
) {
    use libnvse::{TESForm, TESObjectCELL};
    // Both bindings contain only integer, float and raw pointer fields.
    // Null cell state also excludes the separate landscape branch.
    let mut cells: Vec<TESObjectCELL> = (0..count.div_ceil(super::MAX_CELL_REFERENCES))
        .map(|_| unsafe { core::mem::zeroed() })
        .collect();
    let mut forms: Vec<TESForm> = (0..count).map(|_| unsafe { core::mem::zeroed() }).collect();
    let mut entries: Vec<_> = (0..count).map(|_| cells[0].objectList.m_listHead).collect();
    let mut refs = vec![[0u8; 0x68]; count];
    let mut render = vec![[0u8; 0x18]; count];
    let mut nodes = vec![[0u8; super::NativeLayout::NI_NODE_SIZE]; count];
    let mut bounds = vec![
        NativeBound {
            center: [10., 20., 30.],
            radius: 64.
        };
        count
    ];
    let first_node = nodes.as_mut_ptr();
    // Finish writing each backing record before passing its pointer on.
    // All storage stays fixed until the callback returns. Fields of the
    // opaque records use the same unaligned ABI as the native reader.
    for j in 0..count {
        forms[j].typeID = 0x20;
        bounds[j].center[0] = j as f32;
        unsafe {
            let node = first_node.add(j).cast::<u8>();
            node.add(0x20)
                .cast::<*mut NativeBound>()
                .write_unaligned(&raw mut bounds[j]);
            node.add(0x68)
                .cast::<[f32; 13]>()
                .write_unaligned([1., 0., 0., 0., 1., 0., 0., 0., 1., j as f32, 20., 30., 1.]);
            let data = render[j].as_mut_ptr();
            data.add(0x14).cast::<*mut u8>().write_unaligned(node);
            let reference = refs[j].as_mut_ptr();
            reference
                .add(0x20)
                .cast::<*mut TESForm>()
                .write_unaligned(&raw mut forms[j]);
            reference.add(0x64).cast::<*mut u8>().write_unaligned(data);
        }
    }
    let links = entries.as_mut_ptr();
    for i in 0..count {
        let entry = unsafe { &mut *links.add(i) };
        // Same full-inventory permutation as benchmark_moving_light_spatial_planning.
        let j = if scattered { i * 7919 % count } else { i };
        entry.data = refs[j].as_mut_ptr().cast();
        if i + 1 < count && (i + 1) % super::MAX_CELL_REFERENCES != 0 {
            entry.next = unsafe { links.add(i + 1) };
        }
        if i % super::MAX_CELL_REFERENCES == 0 {
            cells[i / super::MAX_CELL_REFERENCES].objectList.m_listHead = *entry;
        }
    }
    run(&mut cells, first_node)
}

#[test]
fn cell_inventory_preserves_order_and_observes_changes_between_collections() {
    with_cell_inventory(67, false, |cells, nodes| {
        let cell = (&raw mut cells[0]).cast();
        // The first list entry is inline. The rest are linked in index order.
        let second = cells[0].objectList.m_listHead.next;
        let flags = unsafe { (*second).data.cast::<u8>().add(8).cast::<u32>() };
        unsafe {
            flags.write_unaligned(super::FORM_NOT_CAST_SHADOWS);
            let third = (*second).next;
            (*third)
                .data
                .cast::<u8>()
                .add(0x64)
                .cast::<*mut u8>()
                .write_unaligned(core::ptr::null_mut());
            let bound = |i: usize| {
                nodes
                    .add(i)
                    .cast::<u8>()
                    .add(0x20)
                    .cast::<*mut NativeBound>()
            };
            bound(3).write_unaligned(core::ptr::null_mut());
            (*bound(4).read_unaligned()).radius = -1.;
            let actor = (*third.add(3)).data.cast::<u8>();
            let base = super::read::<*mut libnvse::TESForm>(actor, 0x20);
            (*base).typeID = 0x2A;
        }
        let mut roots = Vec::with_capacity(65);
        assert!(unsafe { super::collect_cell_directional_roots(cell, &mut roots) });
        assert_eq!(roots.len(), 65);
        for (root, index) in roots.iter().zip([0].into_iter().chain(3..67)) {
            assert_eq!(root.node(), unsafe { nodes.add(index).cast() });
            assert_eq!(
                root.world_sphere(),
                (index != 3 && index != 4).then_some([index as f32, 20., 30., 64.])
            );
        }
        assert!(roots[3].is_dynamic_actor());
        assert_eq!(roots[3].world_state_hash(), 0);
        // A later cell must not revisit earlier roots. Rotate a static
        // caster without moving its bound, then append the same list again.
        let previous = roots[32].world_state_hash();
        let transform = unsafe { nodes.add(34).cast::<u8>().add(0x68).cast::<f32>() };
        unsafe { transform.write_unaligned(-1.) };
        let mut combined = Vec::with_capacity(130);
        combined.extend_from_slice(&roots);
        assert!(unsafe { super::collect_cell_directional_roots(cell, &mut combined) });
        assert_eq!(combined[32].world_state_hash(), previous);
        assert_ne!(combined[65 + 32].world_state_hash(), previous);
        unsafe { flags.write_unaligned(0) };
        roots.clear();
        assert!(!unsafe { super::collect_cell_directional_roots(cell, &mut roots) });
    })
}

#[test]
#[ignore = "explicit loaded-cell shadow discovery CPU benchmark"]
fn benchmark_cell_inventory() {
    use std::{hint::black_box, time::Instant};
    let count = super::DIRECTIONAL_ROOT_CACHE_CAPACITY;
    for scattered in [false, true] {
        with_cell_inventory(count, scattered, |cells, _| {
            let mut roots = Vec::with_capacity(count);
            let mut times = Vec::new();
            for round in 0..12 {
                let start = Instant::now();
                for _ in 0..16 {
                    roots.clear();
                    for cell in &mut *cells {
                        assert!(unsafe {
                            super::collect_cell_directional_roots(
                                black_box(core::ptr::from_mut(cell).cast()),
                                &mut roots,
                            )
                        });
                    }
                    assert_eq!(black_box(&roots).len(), count);
                }
                if round >= 2 {
                    times.push(start.elapsed().as_secs_f64() * 1000. / 16.);
                }
            }
            times.sort_by(f64::total_cmp);
            println!("cell inventory scattered={scattered} ms {times:.3?}");
        });
    }
}
