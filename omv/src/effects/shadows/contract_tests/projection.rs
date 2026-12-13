use super::*;

#[test]
fn cascade_projection_contains_its_source_slice_and_rejects_distant_bounds() {
    let camera = ShadowCamera {
        near: 5.0,
        far: 28_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5625,
        frustum_top: 0.5625,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [12_000.0, -2_000.0, 800.0],
        fov_compensation: 1.0,
    };
    let split =
        practical_cascade_splits(camera.near, camera.far, 6_000.0, 0.9).expect("cascade splits")[1];
    let projection = cascade_projection(camera, split, [0.4, 0.3, 0.866], 2_048)
        .expect("stable cascade projection");

    let slice_midpoint = (split.near + split.far) * 0.5;
    assert!(projection.contains(Sphere {
        center: [slice_midpoint, 0.0, 0.0],
        radius: 16.0,
    }));
    assert!(!projection.contains(Sphere {
        center: [-20_000.0, 0.0, 0.0],
        radius: 1.0,
    }));
    assert!(projection.radius.is_finite() && projection.radius > 0.0);
    assert!(
        projection
            .world_to_shadow
            .iter()
            .flatten()
            .all(|value| value.is_finite())
    );
}

#[test]
fn directional_caster_upstream_of_the_receiver_is_pancaked_instead_of_culled() {
    let camera = ShadowCamera {
        near: 5.0,
        far: 28_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5625,
        frustum_top: 0.5625,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [0.0; 3],
        fov_compensation: 1.0,
    };
    let split = practical_cascade_splits(camera.near, camera.far, 6_000.0, 0.9).expect("splits")[3];
    let sun = [0.4, 0.3, 0.866_025_4];
    let projection =
        cascade_projection(camera, split, sun, NVR_CASCADE_RESOLUTION).expect("LOD projection");

    // This caster is directly upstream of the receiver along the light ray.
    // Its vertices are deliberately beyond the light camera's near plane,
    // where NVR disables plane zero and the vertex shader clamps projected Z.
    // Rejecting it on the CPU creates the hard horizon bands in the report.
    let upstream = Sphere {
        center: std::array::from_fn(|axis| {
            projection.center[axis] + sun[axis] * projection.radius * 1.5
        }),
        radius: 8.0,
    };
    assert!(
        projection.contains(upstream),
        "the CPU near plane clipped an upstream caster before vertex-depth pancaking"
    );
}

#[test]
fn rotating_the_camera_cannot_move_a_directional_cache_footprint() {
    let forward = ShadowCamera {
        near: 5.0,
        far: 28_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5625,
        frustum_top: 0.5625,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [10_000.0, -4_000.0, 300.0],
        fov_compensation: 1.0,
    };
    let yawed = ShadowCamera {
        forward: [0.0, 1.0, 0.0],
        right: [-1.0, 0.0, 0.0],
        ..forward
    };
    let split =
        practical_cascade_splits(forward.near, forward.far, 6_000.0, 0.9).expect("splits")[2];
    let sun = [0.4, 0.3, 0.866_025_4];
    let first = cascade_projection(forward, split, sun, NVR_CASCADE_RESOLUTION)
        .expect("forward projection");
    let second =
        cascade_projection(yawed, split, sun, NVR_CASCADE_RESOLUTION).expect("yawed projection");

    assert_eq!(
        first.receiver_sphere(),
        second.receiver_sphere(),
        "camera yaw moved the retained static-map footprint and forced redraw/flicker"
    );
    assert_eq!(
        first.world_to_shadow, second.world_to_shadow,
        "camera yaw moved the stable shadow texel grid"
    );
}

#[test]
fn fast_camera_yaw_schedules_zero_static_cascade_pixels() {
    let forward = ShadowCamera {
        near: 5.0,
        far: 28_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5625,
        frustum_top: 0.5625,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [10_000.0, -4_000.0, 300.0],
        fov_compensation: 1.0,
    };
    let yawed = ShadowCamera {
        forward: [-1.0, 0.0, 0.0],
        right: [0.0, -1.0, 0.0],
        ..forward
    };
    let splits = practical_cascade_splits(forward.near, forward.far, 6_000.0, 0.9)
        .expect("practical split family");
    let sun = [0.4, 0.3, 0.866_025_4];
    let mut mandatory = 0_u8;
    let mut quality = 0_u8;
    for (index, split) in splits.into_iter().enumerate() {
        let cached = cascade_projection(forward, split, sun, NVR_CASCADE_RESOLUTION)
            .expect("cached clipmap");
        let current =
            cascade_projection(yawed, split, sun, NVR_CASCADE_RESOLUTION).expect("yawed clipmap");
        let refresh = retained_cascade_refresh(
            cached.center,
            cached.radius,
            current.center,
            current.receiver_radius,
            sun,
            sun,
            NVR_CASCADE_RESOLUTION,
        );
        mandatory |= u8::from(refresh.mandatory) << index;
        quality |= u8::from(refresh.quality) << index;
    }
    let mut scheduler = CascadeScheduler::default();
    scheduler.commit(scheduler.plan_at_millis(CascadeDirty::all(), 0));
    let plan = scheduler.plan_refreshes_at_millis(
        CascadeDirty::from_mask(mandatory),
        CascadeDirty::from_mask(quality),
        1,
        None,
    );
    assert_eq!(plan.render, [false; CASCADE_COUNT]);
    let submitted_pixels = plan.render.into_iter().filter(|render| *render).count() as u64
        * u64::from(NVR_CASCADE_RESOLUTION).pow(2);
    assert_eq!(
        submitted_pixels, 0,
        "camera-only yaw submitted static shadow-map pixels"
    );
}

#[test]
fn fitted_actor_map_encloses_the_caster_and_preserves_static_texel_density() {
    let camera = ShadowCamera {
        near: 5.0,
        far: 28_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5625,
        frustum_top: 0.5625,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [0.0; 3],
        fov_compensation: 1.0,
    };
    let split = practical_cascade_splits(camera.near, camera.far, 6_000.0, 0.9).expect("splits")[0];
    let static_projection = cascade_projection(
        camera,
        split,
        [0.4, 0.3, 0.866_025_4],
        NVR_CASCADE_RESOLUTION,
    )
    .expect("static projection");
    let bounds = ActorBounds {
        min: [24.0, -12.0, -4.0],
        max: [64.0, 12.0, 84.0],
    };
    let actor_projection = static_projection
        .cropped_to_actor_bounds(bounds, NVR_CASCADE_RESOLUTION / 2)
        .expect("fitted actor projection");
    let actor_projection = actor_projection.projection;

    for x in [bounds.min[0], bounds.max[0]] {
        for y in [bounds.min[1], bounds.max[1]] {
            for z in [bounds.min[2], bounds.max[2]] {
                let point = [x, y, z, 1.0];
                let projected: [f32; 4] = std::array::from_fn(|column| {
                    point
                        .into_iter()
                        .zip(actor_projection.world_to_shadow)
                        .map(|(value, row)| value * row[column])
                        .sum()
                });
                assert!(projected[0].abs() <= projected[3] + 0.001);
                assert!(projected[1].abs() <= projected[3] + 0.001);
            }
        }
    }

    for world_axis in 0..3 {
        let static_scale = (static_projection.world_to_shadow[world_axis][0].powi(2)
            + static_projection.world_to_shadow[world_axis][1].powi(2))
        .sqrt()
            * NVR_CASCADE_RESOLUTION as f32;
        let actor_scale = (actor_projection.world_to_shadow[world_axis][0].powi(2)
            + actor_projection.world_to_shadow[world_axis][1].powi(2))
        .sqrt()
            * (NVR_CASCADE_RESOLUTION / 2) as f32;
        assert!(
            actor_scale + 0.001 >= static_scale,
            "actor fitting reduced light-space samples along world axis {world_axis}"
        );
    }
}

#[test]
fn grazing_directional_receivers_use_nvrs_world_space_normal_offset() {
    let position = [100.0, -20.0, 8.0];
    let overhead = directional_receiver_position(position, [0.0, 0.0, 1.0], [0.0, 0.0, 1.0])
        .expect("overhead receiver");
    assert_eq!(overhead, position);

    let grazing = directional_receiver_position(position, [0.0, 0.0, 1.0], [1.0, 0.0, 0.1])
        .expect("grazing receiver");
    assert!(grazing[2] - position[2] > 0.9);
    assert_eq!(grazing[0], position[0]);
    assert!(directional_receiver_position(position, [0.0; 3], [1.0, 0.0, 0.0]).is_none());
}

#[test]
fn animated_actor_admission_matches_surface_and_world_consumers() {
    let camera = ShadowCamera {
        near: 5.0,
        far: 28_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5625,
        frustum_top: 0.5625,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [0.0; 3],
        fov_compensation: 1.0,
    };
    let splits = practical_cascade_splits(camera.near, camera.far, 6_000.0, 0.9)
        .expect("NVR cascade partition");
    let sun = [0.4, 0.3, 0.866_025_4];
    let first = cascade_projection(camera, splits[0], sun, NVR_CASCADE_RESOLUTION)
        .expect("near projection");
    let mut projections = [first; CASCADE_COUNT];
    for index in 1..CASCADE_COUNT {
        projections[index] = cascade_projection(camera, splits[index], sun, NVR_CASCADE_RESOLUTION)
            .expect("cascade projection");
    }
    let offscreen_actor = Sphere {
        center: [-100.0, 0.0, 0.0],
        radius: 32.0,
    };
    assert!(projections[0].contains(offscreen_actor));
    assert_ne!(
        dynamic_caster_cascade_mask(
            splits,
            camera.forward,
            offscreen_actor,
            Some(&projections.map(|projection| (projection, [0.0; 3]))),
        ) & 1,
        0,
        "a light-frustum caster must remain eligible behind the view camera"
    );
    let maps = projections.map(|projection| (projection, [0.0; 3]));
    for forward in [
        [1.0, 0.0, 0.0],
        [-1.0, 0.0, 0.0],
        [0.0, 1.0, 0.0],
        [0.0, 0.0, 1.0],
    ] {
        assert_eq!(
            dynamic_caster_cascade_mask(splits, forward, offscreen_actor, Some(&maps)),
            0b0111,
            "world-space rays require overlapping actor maps regardless of camera rotation"
        );
    }
    // Cached projections and bounds must meet in the generation origin even
    // after the consuming camera translates without refreshing the atlas.
    let translated_origin = [1024.0, -512.0, 256.0];
    let translated_bound = Sphere {
        center: std::array::from_fn(|axis| offscreen_actor.center[axis] + translated_origin[axis]),
        radius: offscreen_actor.radius,
    };
    assert_eq!(
        dynamic_caster_cascade_mask(
            splits,
            camera.forward,
            translated_bound,
            Some(&projections.map(|projection| (projection, translated_origin)))
        ),
        0b0111,
    );
    assert_eq!(
        dynamic_caster_cascade_mask(
            splits,
            camera.forward,
            Sphere {
                center: [1_000_000.0, 0.0, 0.0],
                radius: 1.0
            },
            Some(&maps)
        ),
        0,
        "world admission must not schedule actor overlays outside every light frustum"
    );
    assert_eq!(
        dynamic_caster_cascade_mask(
            splits,
            camera.forward,
            Sphere {
                center: [f32::NAN, 0.0, 0.0],
                radius: 1.0
            },
            Some(&maps)
        ),
        0b0111,
    );
    let mut invalid_maps = maps;
    invalid_maps[0].1[0] = f32::NAN;
    assert_eq!(
        dynamic_caster_cascade_mask(splits, camera.forward, offscreen_actor, Some(&invalid_maps)),
        0b0111
    );
    let near_actor = Sphere {
        center: projections[0].center,
        radius: 32.0,
    };
    assert_eq!(
        dynamic_caster_cascade_mask(splits, camera.forward, near_actor, None),
        0b0001,
        "a near actor must use its private overlay instead of rebuilding two nested outer static maps every frame"
    );
    let beyond_near_split = Sphere {
        center: [splits[0].far * 1.1, 0.0, 0.0],
        radius: 1.0,
    };
    assert_eq!(
        dynamic_caster_cascade_mask(splits, camera.forward, beyond_near_split, None) & 0b0001,
        0,
        "clipmap guard coverage was mistaken for view-depth cascade ownership"
    );
    let middle_actor = Sphere {
        center: [splits[1].far * 0.9, 0.0, 0.0],
        radius: 32.0,
    };
    let mask = dynamic_caster_cascade_mask(splits, camera.forward, middle_actor, None);
    assert_ne!(
        mask & (1 << 1),
        0,
        "a moving middle-distance actor kept its old pose"
    );
    assert_eq!(
        mask & 0b0001,
        0,
        "a middle-distance actor cannot invalidate a near map which cannot select its receiver"
    );
    assert_eq!(
        mask & (1 << 3),
        0,
        "NVR's LOD profile does not contain actors"
    );
}

#[test]
fn cascade_projection_preserves_nvr_zoom_compensation() {
    let base = ShadowCamera {
        near: 5.0,
        far: 28_000.0,
        frustum_left: -1.0,
        frustum_right: 1.0,
        frustum_bottom: -0.5625,
        frustum_top: 0.5625,
        forward: [1.0, 0.0, 0.0],
        up: [0.0, 0.0, 1.0],
        right: [0.0, 1.0, 0.0],
        translation: [0.0; 3],
        fov_compensation: 1.0,
    };
    let split = crate::effects::shadows::contract::CascadeSplit {
        near: 15.0,
        far: 1_000.0,
    };
    let sun = [0.4, 0.2, 0.894_427_2];
    let normal = cascade_projection(base, split, sun, NVR_CASCADE_RESOLUTION)
        .expect("normal FOV projection");
    let zoomed = cascade_projection(
        ShadowCamera {
            fov_compensation: 2.25,
            ..base
        },
        split,
        sun,
        NVR_CASCADE_RESOLUTION,
    )
    .expect("zoom-compensated projection");
    assert!((zoomed.receiver_radius - normal.receiver_radius).abs() < 0.001);
    assert!((zoomed.radius / normal.radius - 2.25).abs() < 0.001);
}

#[test]
fn point_cube_views_cover_all_six_axes_with_non_degenerate_up_vectors() {
    let views = point_cube_views([10.0, -3.0, 5.0], 512.0).expect("cube views");
    let directions = views.map(|view| view.direction);
    assert_eq!(
        directions,
        [
            [1.0, 0.0, 0.0],
            [-1.0, 0.0, 0.0],
            [0.0, 1.0, 0.0],
            [0.0, -1.0, 0.0],
            [0.0, 0.0, -1.0],
            [0.0, 0.0, 1.0],
        ]
    );
    for view in views {
        let dot = view.direction[0] * view.up[0]
            + view.direction[1] * view.up[1]
            + view.direction[2] * view.up[2];
        assert!(dot.abs() < 0.0001);
        assert!(
            view.world_to_shadow
                .iter()
                .flatten()
                .all(|value| value.is_finite())
        );
    }
    assert!(point_cube_views([0.0; 3], 0.05).is_none());
}

#[test]
fn point_caster_minimum_radius_scales_with_light_radius_and_keeps_the_floor() {
    // Small interior light: the projected half-texel is below the fixed floor,
    // so the renderer's world minimum is unchanged.
    assert_eq!(point_caster_minimum_radius(512.0, 512), 0.5);
    assert_eq!(point_caster_minimum_radius(256.0, 1024), 0.5);
    // Large-radius light: a half-texel at the light radius dominates, so
    // sub-texel casters are dropped from both the signature and the render.
    let large = point_caster_minimum_radius(12_000.0, 512);
    assert!(large > 0.5);
    assert!((large - 0.5 * 12_000.0 / 512.0).abs() < 1.0e-3);
    // Invalid inputs fall back to the fixed world minimum.
    assert_eq!(point_caster_minimum_radius(f32::NAN, 512), 0.5);
    assert_eq!(point_caster_minimum_radius(100.0, 0), 0.5);
    assert_eq!(point_caster_minimum_radius(0.0, 512), 0.5);
}
