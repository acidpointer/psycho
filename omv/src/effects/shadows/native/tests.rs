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
    }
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
    let index_capacity = spatial.indices.capacity();
    let node_capacity = spatial.nodes.capacity();
    assert!(spatial.rebuild(&roots));
    let mut spatial_masks = vec![[0_u8; super::POINT_LIGHT_CAPACITY]; roots.len()];
    let indexed = spatial
        .collect_face_masks_for_light(&roots, [0.0; 3], 64.0, 0.5, 2, spatial_masks.as_mut_slice())
        .expect("root-aligned indexed masks");

    assert_eq!(indexed, exhaustive);
    assert_eq!(
        spatial.signatures_for_light(&roots, [0.0; 3], 64.0, 0.5),
        Some(exhaustive)
    );
    assert_eq!(spatial_masks, exhaustive_masks);
    assert_eq!(spatial.indices.capacity(), index_capacity);
    assert_eq!(spatial.nodes.capacity(), node_capacity);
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
