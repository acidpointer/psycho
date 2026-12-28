//! Prepare bounded caster inventories and generate a complete shadow publication.

use super::*;

impl ShadowResources {
    /// Prepare one borrowed caster snapshot and point-map plan before D3D work.
    ///
    /// Native owners remain live only for this serialized common-shadow call.
    /// `points` must be selected from its fresh pre-tail scene light lease.
    /// All vectors retain their existing reserved capacity
    /// and must be returned with `restore` before the native tail resumes.
    pub(super) unsafe fn prepare_shadow_inputs(
        &mut self,
        scene: NativeScene,
        points: PointLightSet,
        directional: bool,
        demand_cameras: Option<[CameraFrame; 2]>,
        active_cache: PointMapCache,
        active_static_faces: PointStaticFaceCache,
        retained_root_signature: Option<u64>,
    ) -> PreparedShadowInputs {
        self.production_stage = ShadowProductionStage::PointLightInputs;
        let mut prepared = PreparedShadowInputs {
            roots: core::mem::take(&mut self.directional_roots),
            roots_complete: false,
            directional_signatures: None,
            actor_bounds: core::mem::take(&mut self.point_actor_bounds),
            actor_roots: core::mem::take(&mut self.point_actor_roots),
            actor_face_masks: core::mem::take(&mut self.point_actor_face_masks),
            actor_bounds_complete: false,
            static_spatial: core::mem::take(&mut self.point_static_spatial),
            spatial_complete: false,
            points: PointMapPlan::empty(),
            static_root_signature: None,
        };
        let has_points = points.len() != 0;
        // Either unknown consumer keeps the whole selection demanded.
        let views = demand_cameras
            .filter(|_| has_points)
            .and_then(|[first, second]| {
                Some([
                    PointDemand::new(shadow_camera(first)?)?,
                    PointDemand::new(shadow_camera(second)?)?,
                ])
            });
        let demanded = std::array::from_fn(|source| {
            let (Some(point), Some(views)) = (points.get(source), views.as_ref()) else {
                return true;
            };
            let radius = point.cube_radius.max(point.receiver_radius);
            views
                .iter()
                .any(|view| view.reaches(point.position, radius))
        });
        let source_identities =
            std::array::from_fn(|index| points.get(index).map_or(0, |point| point.identity));
        let previous_sources =
            previous_point_sources(&self.point_source_identities_last, source_identities);
        prepared.roots_complete = !(directional || has_points)
            || unsafe { native::collect_directional_roots(scene, &mut prepared.roots) };
        prepared.directional_signatures = (directional && prepared.roots_complete)
            .then(|| self.regional_directional_signatures(prepared.roots.as_slice()));
        prepared.actor_bounds_complete = !(directional || has_points)
            || (prepared.roots_complete
                && unsafe {
                    native::collect_point_actor_bounds(
                        prepared.roots.as_slice(),
                        &mut prepared.actor_bounds,
                        &mut prepared.actor_roots,
                    )
                });
        let mut current = [PointMapSignature::EMPTY; POINT_LIGHT_CAPACITY];
        let mut current_static_faces = [[0_u64; 6]; POINT_LIGHT_CAPACITY];
        let mut dynamic_faces = [0_u8; POINT_LIGHT_CAPACITY];
        let prepared_dynamic_faces = prepared
            .actor_bounds_complete
            .then(|| {
                native::collect_point_actor_face_masks(
                    prepared.actor_bounds.as_slice(),
                    &points,
                    demanded,
                    &mut prepared.actor_face_masks,
                )
            })
            .flatten();
        if prepared_dynamic_faces.is_none() {
            prepared.actor_bounds_complete = false;
        }
        // Actor pose delta. A face re-submits actor geometry only when a
        // covering actor's pose changed, entered, or left. The complete current
        // footprint (`prepared_dynamic_faces`) still drives which faces submit
        // actor geometry; this delta drives which faces actually re-render.
        let mut dynamic_dirty_faces =
            if prepared_dynamic_faces.is_some() && prepared.actor_bounds_complete {
                let mut current_actors = core::mem::take(&mut self.actor_pose_scratch);
                current_actors.clear();
                for (actor_index, root) in prepared.actor_roots.iter().enumerate() {
                    let masks = prepared
                        .actor_face_masks
                        .get(actor_index)
                        .copied()
                        .unwrap_or([0; POINT_LIGHT_CAPACITY]);
                    // `actor_face_delta` reads the fingerprint only to dirty the
                    // faces an actor currently covers. An actor outside every
                    // selected light covers none, and entering or leaving a light
                    // is already detected by its mask change, so hashing its
                    // complete skeleton would be unobservable work.
                    let fingerprint = if masks.iter().any(|&faces| faces != 0) {
                        unsafe {
                            render::actor_pose_fingerprint(
                                root.node(),
                                &mut self.actor_fingerprint_stack,
                            )
                        }
                    } else {
                        0
                    };
                    current_actors.push(RetainedActorPose {
                        root: root.node() as usize,
                        fingerprint,
                        masks,
                    });
                }
                current_actors.sort_unstable_by_key(|actor| actor.root);
                // The preceding transaction already sorted its actor poses.
                let retained = core::mem::take(&mut self.retained_actor_pose);
                let dirty_faces = actor_face_delta(&retained, &current_actors, previous_sources);
                self.retained_actor_pose = current_actors;
                self.actor_pose_scratch = retained;
                dirty_faces
            } else {
                self.retained_actor_pose.clear();
                [super::super::contract::ALL_CUBE_FACES; POINT_LIGHT_CAPACITY]
            };
        // A light that becomes camera-observable after being deferred must
        // redraw its actor coverage once, because its retained faces were frozen
        // while it was not demanded.
        for index in 0..points.len().min(POINT_LIGHT_CAPACITY) {
            if demanded[index]
                && !previous_sources[index]
                    .is_some_and(|previous| self.point_demanded_last[previous])
            {
                dynamic_dirty_faces[index] |= prepared_dynamic_faces
                    .map_or(super::super::contract::ALL_CUBE_FACES, |faces| faces[index]);
            }
        }
        self.point_demanded_last = demanded;
        self.point_source_identities_last = source_identities;
        let previous_root_signature = self.root_signature_non_lod;
        let mut fixture_roots = [0; POINT_LIGHT_CAPACITY];
        let current_static_root_signature = has_points.then(|| {
            // SAFETY: selection and root capture belong to this live pre-tail call.
            let ((all, non_lod), owners) =
                unsafe { self.point_fixtures.resolve(&points, &prepared.roots) };
            fixture_roots = owners;
            // Opt-in churn attribution: how often the scene-wide static root set
            // changed, with and without object-LOD roots. A stable non-LOD hash
            // beside a churning all-roots hash implicates the LOD root.
            if self.root_signature_all != Some(all) {
                self.debug_log.root_all_changed = self.debug_log.root_all_changed.saturating_add(1);
            }
            if self.root_signature_non_lod != Some(non_lod) {
                self.debug_log.root_nolod_changed =
                    self.debug_log.root_nolod_changed.saturating_add(1);
            }
            self.root_signature_all = Some(all);
            self.root_signature_non_lod = Some(non_lod);
            // The reuse gate covers exactly the point-caster root set, which
            // excludes object LOD, so a churning LOD bound cannot force a
            // per-frame regional rescan.
            non_lod
        });
        let can_reuse_static_signatures = current_static_root_signature == retained_root_signature;
        // Region-scoped static refresh: identify exactly which static roots
        // changed since the last transaction. The union of their old and new
        // world bounds scopes the static re-render to the neighborhood whose
        // depth can actually differ, instead of re-rasterizing the whole face.
        // Missing bounds, overflow or an uncommitted baseline require full
        // repair. Point-free frames cannot supply a point-map baseline.
        self.changed_static_bounds.clear();
        self.changed_static_full = true;
        if !has_points {
            self.retained_static_roots.clear();
            self.root_signature_non_lod = None;
        } else {
            let mut current = core::mem::take(&mut self.static_root_scratch);
            let snapshot = |out: &mut Vec<RetainedStaticRoot>| {
                out.clear();
                for root in prepared
                    .roots
                    .iter()
                    .copied()
                    .filter(|root| !root.is_land && !root.is_lod && !root.is_dynamic_actor())
                {
                    out.push(RetainedStaticRoot {
                        root: root.node() as usize,
                        profile: root.signature_profile(),
                        world_state: root.world_state_hash(),
                        bound: root.world_sphere(),
                    });
                }
            };
            snapshot(&mut current);
            let mut retained = core::mem::take(&mut self.retained_static_roots);
            let mut changed = core::mem::take(&mut self.changed_static_bounds);
            let mut full = retained_root_signature.is_none()
                || previous_root_signature != retained_root_signature
                || (!current.is_empty() && retained.is_empty());
            // Aligned entries can only take the equality branch below. On
            // streaming frames sort both copies and restore traversal order
            // afterwards without allocating a third inventory.
            let reordered = !full
                && (current.len() != retained.len()
                    || current.iter().zip(&retained).any(|(a, b)| a.root != b.root));
            if reordered {
                current.sort_unstable_by_key(|entry| entry.root);
                retained.sort_unstable_by_key(|entry| entry.root);
            }
            let (mut retained_index, mut current_index) = (0_usize, 0_usize);
            while !full && (retained_index < retained.len() || current_index < current.len()) {
                if retained_index < retained.len()
                    && (current_index == current.len()
                        || retained[retained_index].root < current[current_index].root)
                {
                    match retained[retained_index].bound {
                        Some(bound) => changed.push(bound),
                        None => full = true,
                    }
                    retained_index += 1;
                } else if current_index < current.len()
                    && (retained_index == retained.len()
                        || current[current_index].root < retained[retained_index].root)
                {
                    match current[current_index].bound {
                        Some(bound) => changed.push(bound),
                        None => full = true,
                    }
                    current_index += 1;
                } else {
                    if retained[retained_index].world_state != current[current_index].world_state
                        || retained[retained_index].profile != current[current_index].profile
                    {
                        match (retained[retained_index].bound, current[current_index].bound) {
                            (Some(old), Some(new)) => {
                                changed.push(old);
                                changed.push(new);
                            }
                            _ => full = true,
                        }
                    }
                    retained_index += 1;
                    current_index += 1;
                }
                if changed.len() > MAX_CHANGED_STATIC_BOUNDS {
                    full = true;
                    changed.clear();
                    break;
                }
            }
            if reordered {
                snapshot(&mut current);
            }
            self.retained_static_roots = current;
            self.static_root_scratch = retained;
            self.changed_static_bounds = changed;
            self.changed_static_full = full;
        }
        let mut spatial_attempted = false;
        let mut spatial_complete = false;
        // Cube-face resolution owns the per-light projected caster minimum.
        let point_resolution = self.points.as_ref().map_or(0, |points| points.resolution);
        for (index, point) in points.iter().enumerate() {
            let current_dynamic_faces = prepared_dynamic_faces
                .map_or(super::super::contract::ALL_CUBE_FACES, |faces| faces[index]);
            let mut signature = PointMapSignature {
                identity: point.identity,
                fixture_root: fixture_roots[index],
                position: point.position,
                radius: point.cube_radius,
                caster_signature: 0,
            };
            // Opt-in moving-light attribution: classify a projection change as
            // position, radius, or both. `moving_lights` in the summary counts
            // exact-projection rejections; this separates real motion from a
            // radius-only change (for example an animated or flickering source).
            if demanded[index]
                && let Some(retained) = active_cache.retained_signature(point.identity)
            {
                let position_changed =
                    retained.position.map(f32::to_bits) != signature.position.map(f32::to_bits);
                let radius_changed = retained.radius.to_bits() != signature.radius.to_bits();
                match (position_changed, radius_changed) {
                    (true, true) => {
                        self.debug_log.moving_both = self.debug_log.moving_both.saturating_add(1);
                    }
                    (true, false) => {
                        self.debug_log.moving_position =
                            self.debug_log.moving_position.saturating_add(1);
                    }
                    (false, true) => {
                        self.debug_log.moving_radius =
                            self.debug_log.moving_radius.saturating_add(1);
                    }
                    (false, false) => {}
                }
            }
            let minimum_radius = super::super::contract::point_caster_minimum_radius(
                point.cube_radius,
                point_resolution,
            );
            let retained = retained_static_signatures_for_source(
                active_cache,
                active_static_faces,
                signature,
                current_static_root_signature,
                can_reuse_static_signatures,
                demanded[index],
            );
            let (cube_signature, face_signatures) = retained.unwrap_or_else(|| {
                // Keep admitted root indices in source order for generation.
                // An incomplete index still uses the exhaustive scan.
                if !spatial_attempted {
                    spatial_complete = prepared.static_spatial.rebuild(prepared.roots.as_slice());
                    spatial_attempted = true;
                }
                let current = spatial_complete
                    .then(|| {
                        prepared.static_spatial.signatures_for_light(
                            prepared.roots.as_slice(),
                            index,
                            point.position,
                            point.cube_radius,
                            minimum_radius,
                        )
                    })
                    .flatten()
                    .unwrap_or_else(|| {
                        native::point_scene_static_signatures(
                            prepared.roots.as_slice(),
                            point.position,
                            point.cube_radius,
                            minimum_radius,
                        )
                    });
                (current.cube, current.faces)
            });
            signature.caster_signature = cube_signature;
            current[index] = signature;
            current_static_faces[index] = face_signatures;
            if demanded[index] {
                dynamic_faces[index] = current_dynamic_faces;
            }
        }
        prepared.points = active_cache.plan_with_static_faces_and_delta(
            active_static_faces,
            current,
            current_static_faces,
            dynamic_faces,
            dynamic_dirty_faces,
            points.len(),
        );
        prepared
            .points
            .tag_static_roots(current_static_root_signature);
        prepared
            .points
            .defer_unobserved(demanded, active_cache, active_static_faces);
        prepared.spatial_complete = spatial_complete;
        prepared.static_root_signature = current_static_root_signature;
        prepared
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn draw_maps(
        &mut self,
        device: &Device9Ref<'_>,
        identity: ShadowPublicationIdentity,
        scene: NativeScene,
        camera: CameraFrame,
        shadow_camera: ShadowCamera,
        points: PointLightSet,
        scheduler: &mut CascadeScheduler,
        last_scene: &mut Option<SceneKind>,
        last_sun: &mut Option<[f32; 3]>,
        last_frustum: &mut Option<[f32; 6]>,
        last_directional_profile: &mut Option<[f32; 2]>,
        last_dynamic_cascade_mask: &mut u8,
        last_directional_roots: &mut Option<[DirectionalRootSetSignature; CASCADE_COUNT]>,
        point_cache: &mut PointMapCache,
        point_cell_identity: &mut usize,
        point_static_faces: &mut PointStaticFaceCache,
        point_static_root_signature: &mut Option<u64>,
        point_transition_identities: &mut [usize; POINT_LIGHT_CAPACITY],
        point_transition_starts: &mut [u64; POINT_LIGHT_CAPACITY],
        now_millis: u64,
        settings: NativeShadowsSettings,
        prepared: &PreparedShadowInputs,
    ) -> Direct3DResult<Option<PublishedFrame>> {
        clear_auxiliary_targets(device, self.render_target_count)?;
        // Only a snapshot staged by this transaction may become the baseline.
        self.directional_root_pending_valid = false;
        let directional = settings.directional_enabled_for(scene.kind);
        let point_lights = settings.point_enabled_for(scene.kind);
        let sun_competition = capture_sun_competition(scene.kind, directional, point_lights);
        let mut actor_overlay_mask = 0_u8;
        // One cell/root snapshot owns static invalidation, directional actor
        // overlays, and point-light actor coverage. Rewalking every selected
        // light's potentially 8,192-entry geometry list was the dominant CPU
        // cost in light-heavy exteriors and interiors.
        let directional_roots = &prepared.roots;
        let roots_complete = prepared.roots_complete;
        if directional {
            self.production_stage = ShadowProductionStage::DirectionalInputs;
            let sky = backend::native_sky_frame().ok_or_else(direct3d_failure)?;
            let sun = directional_generation_sun(
                *last_sun,
                self.cascade_suns,
                sky.sun_direction,
                crate::lifecycle::needs_directional_shadows(),
            )
            .ok_or_else(direct3d_failure)?;
            let frustum = camera_signature(camera);
            let directional_profile = [settings.exterior_distance, settings.cascade_split_lambda];
            let splits = practical_cascade_splits(
                camera.near_z,
                camera.far_z,
                settings.exterior_distance,
                settings.cascade_split_lambda,
            )
            .ok_or_else(direct3d_failure)?;
            let first_projection =
                cascade_projection(shadow_camera, splits[0], sun, NVR_CASCADE_RESOLUTION)
                    .ok_or_else(direct3d_failure)?;
            let mut projections = [first_projection; CASCADE_COUNT];
            for index in 1..CASCADE_COUNT {
                projections[index] =
                    cascade_projection(shadow_camera, splits[index], sun, NVR_CASCADE_RESOLUTION)
                        .ok_or_else(direct3d_failure)?;
            }
            // Collect once so actor bounds can route near animation to the
            // independent overlay and invalidate only intersecting outer maps.
            // The same cache is then reused by every submitted map; it never
            // survives the engine-owned common-shadow transaction.
            let current_root_signature = prepared.directional_signatures;
            let world_admission = crate::lifecycle::needs_directional_shadows();
            let dynamic_cascade_mask = if roots_complete && prepared.actor_bounds_complete {
                let requested_maps =
                    world_admission.then(|| projections.map(|projection| (projection, [0.0; 3])));
                let mut mask = native::directional_dynamic_cascade_mask(
                    prepared.actor_roots.as_slice(),
                    splits,
                    shadow_camera.forward,
                    camera.world_transform.translation,
                    requested_maps.as_ref(),
                );
                // Skipped or scrolled maps may retain a different generation
                // origin. Keep their actor work until the actual rendered map
                // family is known, then select overlays against that family.
                if world_admission
                    && let Some(retained) = actor_world_maps(
                        self.cascade_projections,
                        self.cascade_origins,
                        camera.world_transform.translation,
                    )
                {
                    mask |= native::directional_dynamic_cascade_mask(
                        prepared.actor_roots.as_slice(),
                        splits,
                        shadow_camera.forward,
                        camera.world_transform.translation,
                        Some(&retained),
                    );
                }
                mask
            } else {
                // The complete overflow visitor cannot cheaply precompute
                // actor bounds. Conservatively refresh all actor-capable maps.
                0b0111
            };
            let caster_work = directional_caster_work(
                *last_dynamic_cascade_mask,
                dynamic_cascade_mask,
                roots_complete,
            );
            let frustum_changed = last_frustum
                .is_none_or(|previous| projection_materially_changed(previous, frustum));
            let root_dirty =
                directional_root_set_dirty(*last_directional_roots, current_root_signature);
            let invalidating_change = *last_scene != Some(scene.kind) || frustum_changed;
            let profile_dirty =
                (*last_directional_profile != Some(directional_profile)).then(|| {
                    CascadeDirty::from_mask(cascade_split_change_mask(self.cascade_splits, splits))
                });
            let retained_maps =
                directional_map_identity(self.cascade_projections, self.cascade_origins);
            // A changed static root can alter only its own light-space
            // footprint. Patch those texels of a valid retained map instead of
            // rebuilding the whole cascade: animated, physics-driven, and
            // streamed references otherwise rebuild a map every presentation.
            let changes_known = roots_complete
                && reserve_root_snapshot(
                    &mut self.directional_root_pending,
                    directional_roots.len(),
                )
                && reserve_root_snapshot(
                    &mut self.directional_root_sorted,
                    directional_roots.len(),
                )
                && native::snapshot_static_directional_roots(
                    directional_roots.as_slice(),
                    &mut self.directional_root_pending,
                )
                && {
                    self.directional_root_pending_valid = true;
                    self.directional_root_baseline_valid
                }
                && native::diff_static_directional_roots(
                    &mut self.directional_root_baseline,
                    &self.directional_root_pending,
                    &mut self.directional_root_sorted,
                    &mut self.directional_root_changes,
                    MAX_DIRECTIONAL_ROOT_CHANGES,
                );
            let mut patches = [None; CASCADE_COUNT];
            if changes_known && !invalidating_change {
                for (index, patch) in patches.iter_mut().enumerate() {
                    if !root_dirty.contains(index)
                        || profile_dirty.is_some_and(|dirty| dirty.contains(index))
                        || !scheduler.cascade_is_valid(index)
                    {
                        continue;
                    }
                    let Some(projection) = self.cascade_projections[index] else {
                        continue;
                    };
                    let Some(minimum_radius) = cascade_minimum_caster_radius(
                        index,
                        projection.radius,
                        NVR_CASCADE_RESOLUTION,
                    ) else {
                        continue;
                    };
                    *patch = native::directional_change_region(
                        &self.directional_root_changes,
                        index,
                        (projection, self.cascade_origins[index], minimum_radius),
                        NVR_CASCADE_RESOLUTION,
                    )
                    .filter(|region| {
                        region.is_economical(NVR_CASCADE_RESOLUTION, MAX_CLIPMAP_STRIP_WIDTH)
                    });
                }
            }
            let patched_mask = patches
                .iter()
                .enumerate()
                .filter(|(_, patch)| patch.is_some())
                .fold(0_u8, |mask, (index, _)| mask | (1 << index));
            let root_dirty = root_dirty.without(patched_mask);
            let (mandatory_dirty, quality_dirty) = directional_refresh_work(
                invalidating_change,
                root_dirty,
                profile_dirty,
                caster_work.static_map_mask,
                self.cascade_spheres,
                self.cascade_origins,
                self.cascade_suns,
                projections,
                camera.world_transform.translation,
                sun,
            );
            // A sliced quality rebuild owns the shared generation target across
            // presentations. Mandatory work rebuilds through that target, and
            // band culling needs the complete root snapshot; either discards
            // the partial image. The retained map was never touched.
            if !mandatory_dirty.is_empty() || !roots_complete {
                self.cancel_directional_rebuild();
            }
            let in_progress = self.directional_rebuild_cascade();
            let mut plan = scheduler.plan_refreshes_at_millis(
                mandatory_dirty,
                quality_dirty,
                now_millis,
                in_progress,
            );
            if in_progress.is_some_and(|cascade| !plan.render[cascade]) {
                // The retained map no longer needs this refresh.
                self.cancel_directional_rebuild();
            }
            // A surviving quality rebuild keeps its partially generated bands
            // current with the same patches; otherwise a root changing every
            // presentation would discard it before it could publish.
            if let Some(job) = self
                .directional
                .as_ref()
                .and_then(|directional| directional.rebuild)
            {
                let job_map = (job.projection, job.origin, job.minimum_radius);
                let signature = native::directional_root_set_signature(
                    directional_roots.as_slice(),
                    job.cascade,
                    Some(job_map),
                );
                if signature != job.roots {
                    let region = changes_known
                        .then(|| {
                            native::directional_change_region(
                                &self.directional_root_changes,
                                job.cascade,
                                job_map,
                                NVR_CASCADE_RESOLUTION,
                            )
                        })
                        .flatten()
                        .filter(|region| {
                            region.is_economical(NVR_CASCADE_RESOLUTION, MAX_CLIPMAP_STRIP_WIDTH)
                        });
                    match region {
                        Some(region) => unsafe {
                            self.patch_directional_rebuild(
                                device,
                                scene,
                                directional_roots.as_slice(),
                                &region,
                                signature,
                            )?
                        },
                        None => self.cancel_directional_rebuild(),
                    }
                }
            }
            for (index, patch) in patches.iter().enumerate() {
                // A mandatory cascade is rebuilt completely below.
                if let Some(region) = patch
                    && !mandatory_dirty.contains(index)
                {
                    self.production_stage = ShadowProductionStage::StaticCascade(index as u8);
                    unsafe {
                        self.patch_directional_cascade(
                            device,
                            scene,
                            index,
                            directional_roots.as_slice(),
                            region,
                        )?
                    };
                }
            }
            // Cell and reference lists are identical for every due cascade.
            // Apply each map's form profile from the scalar metadata gathered
            // above. A capacity overflow uses the complete visitor below; it
            // never drops casters or allocates in this render transaction.
            let render_result = (|| -> Direct3DResult<()> {
                for index in 0..CASCADE_COUNT {
                    if plan.render[index] {
                        self.production_stage = ShadowProductionStage::StaticCascade(index as u8);
                        crate::graphics_diagnostics::add(
                            crate::graphics_diagnostics::Counter::ShadowCascade,
                            1,
                        );
                        let requested_projection = projections[index];
                        if self.directional_rebuild_cascade() == Some(index) {
                            let job = self
                                .directional
                                .as_ref()
                                .and_then(|directional| directional.rebuild)
                                .ok_or_else(direct3d_failure)?;
                            // The job's map must still contain the current
                            // receiver slice; otherwise publishing it would
                            // expose uncovered receivers until the next
                            // mandatory rebuild.
                            let job_center: [f32; 3] = std::array::from_fn(|axis| {
                                job.origin[axis] + job.projection.center[axis]
                            });
                            let current_center: [f32; 3] = std::array::from_fn(|axis| {
                                camera.world_transform.translation[axis]
                                    + requested_projection.center[axis]
                            });
                            let coverage = retained_cascade_refresh(
                                job_center,
                                job.projection.radius,
                                current_center,
                                requested_projection.receiver_radius,
                                job.sun,
                                job.sun,
                                NVR_CASCADE_RESOLUTION,
                            );
                            let published = if coverage.mandatory || job.split != splits[index] {
                                self.cancel_directional_rebuild();
                                None
                            } else {
                                unsafe {
                                    self.continue_directional_rebuild(
                                        device,
                                        scene,
                                        directional_roots.as_slice(),
                                    )?
                                }
                            };
                            let Some(job) = published else {
                                // The retained map stays published unchanged.
                                plan.render[index] = false;
                                continue;
                            };
                            self.cascade_matrices[index] = job.projection.world_to_shadow;
                            self.cascade_projections[index] = Some(job.projection);
                            self.cascade_origins[index] = job.origin;
                            self.cascade_spheres[index] = [
                                job.projection.center[0],
                                job.projection.center[1],
                                job.projection.center[2],
                                job.projection.radius,
                            ];
                            self.cascade_splits[index] = job.split;
                            self.cascade_suns[index] = job.sun;
                            continue;
                        }
                        let minimum_radius = cascade_minimum_caster_radius(
                            index,
                            requested_projection.radius,
                            NVR_CASCADE_RESOLUTION,
                        )
                        .ok_or_else(direct3d_failure)?;
                        let retained_projection = self.cascade_projections[index];
                        let update = if roots_complete
                            && !mandatory_dirty.contains(index)
                            && self.cascade_suns[index] == sun
                            && let Some(retained) = retained_projection
                        {
                            // Compare both transforms in the retained map's
                            // coordinate origin. Stable clipmaps differ by an
                            // exact integer XY translation; their light-space
                            // depth is deliberately kept in the old domain.
                            let desired = translate_shadow_matrix(
                                requested_projection.world_to_shadow,
                                self.cascade_origins[index],
                                camera.world_transform.translation,
                            );
                            clipmap_texel_delta(
                                retained.world_to_shadow,
                                desired,
                                NVR_CASCADE_RESOLUTION,
                            )
                            .and_then(|delta| {
                                ShadowMapUpdate::scroll(delta[0], delta[1], NVR_CASCADE_RESOLUTION)
                            })
                            .unwrap_or(ShadowMapUpdate::Rebuild)
                        } else {
                            ShadowMapUpdate::Rebuild
                        };

                        let projection = match (update, retained_projection) {
                            (ShadowMapUpdate::Scroll(scroll), Some(retained)) => {
                                let desired = translate_shadow_matrix(
                                    requested_projection.world_to_shadow,
                                    self.cascade_origins[index],
                                    camera.world_transform.translation,
                                );
                                let mut scrolled = retained
                                    .with_xy_origin_from(desired)
                                    .ok_or_else(direct3d_failure)?;
                                let stored = self.cascade_spheres[index];
                                let stored_absolute: [f32; 3] = std::array::from_fn(|axis| {
                                    self.cascade_origins[index][axis] + stored[axis]
                                });
                                let toward_camera: [f32; 3] = std::array::from_fn(|axis| {
                                    camera.world_transform.translation[axis] - stored_absolute[axis]
                                });
                                let parallel = dot3(toward_camera, sun);
                                let perpendicular: [f32; 3] = std::array::from_fn(|axis| {
                                    toward_camera[axis] - sun[axis] * parallel
                                });
                                scrolled.center =
                                    std::array::from_fn(|axis| stored[axis] + perpendicular[axis]);
                                scrolled.receiver_radius = requested_projection.receiver_radius;
                                unsafe {
                                    self.draw_directional_scroll(
                                        device,
                                        scene,
                                        index,
                                        scrolled,
                                        self.cascade_origins[index],
                                        minimum_radius,
                                        directional_roots.as_slice(),
                                        roots_complete && index < 3,
                                        scroll,
                                    )?
                                };
                                scrolled
                            }
                            (ShadowMapUpdate::Rebuild, Some(_))
                                if roots_complete
                                    && !mandatory_dirty.contains(index)
                                    && quality_dirty.contains(index)
                                    && scheduler.cascade_is_valid(index) =>
                            {
                                // The retained map still covers every
                                // receiver. Spread its replacement over
                                // several presentations instead of paying a
                                // complete four-sample cascade in this one.
                                unsafe {
                                    self.start_directional_rebuild(
                                        device,
                                        scene,
                                        index,
                                        requested_projection,
                                        camera.world_transform.translation,
                                        sun,
                                        splits[index],
                                        minimum_radius,
                                        directional_roots.as_slice(),
                                    )?
                                };
                                plan.render[index] = false;
                                continue;
                            }
                            (ShadowMapUpdate::Reuse, _) => {
                                // Pure light-axis translation does not expose
                                // an XY texel. Retain the valid depth volume;
                                // its guard will request a complete rebuild if
                                // that motion becomes material.
                                plan.render[index] = false;
                                continue;
                            }
                            _ => {
                                unsafe {
                                    self.draw_directional_map(
                                        device,
                                        scene,
                                        index,
                                        requested_projection,
                                        camera.world_transform.translation,
                                        minimum_radius,
                                        roots_complete.then_some(directional_roots.as_slice()),
                                        roots_complete && index < 3,
                                    )?
                                };
                                requested_projection
                            }
                        };
                        // A cached atlas quadrant and its projection are one
                        // immutable result. Replacing only the matrix on skipped
                        // cadence frames samples old moments through a new
                        // transform, producing neutral or displaced shadows while
                        // wasting CPU on a projection that cannot be rendered.
                        // The consumer rebases this retained transform from the
                        // generation origin to the current camera instead.
                        self.cascade_matrices[index] = projection.world_to_shadow;
                        self.cascade_projections[index] = Some(projection);
                        if !matches!(update, ShadowMapUpdate::Scroll(_)) {
                            self.cascade_origins[index] = camera.world_transform.translation;
                        }
                        self.cascade_spheres[index] = [
                            projection.center[0],
                            projection.center[1],
                            projection.center[2],
                            projection.radius,
                        ];
                        self.cascade_splits[index] = splits[index];
                        self.cascade_suns[index] = sun;
                    }
                }
                // Outer overlays are copied first only to keep the historical
                // near-last ordering deterministic. Every result now leaves
                // the reusable resolve immediately for its packed persistent
                // slot, so no later overlay can overwrite a published map.
                // Without optional shared scratch, the far texture doubles
                // as the same-size MSAA resolve. Near/middle first and far
                // last keep that complete fallback's publication intact.
                let overlay_work = if world_admission && prepared.actor_bounds_complete {
                    let maps = actor_world_maps(
                        self.cascade_projections,
                        self.cascade_origins,
                        camera.world_transform.translation,
                    )
                    .ok_or_else(direct3d_failure)?;
                    native::directional_dynamic_cascade_mask(
                        prepared.actor_roots.as_slice(),
                        splits,
                        shadow_camera.forward,
                        camera.world_transform.translation,
                        Some(&maps),
                    )
                } else {
                    caster_work.actor_overlay_mask
                };
                let mut actor_projections = [None; 3];
                let mut actor_crops = [[1.0, 1.0, 0.0, 0.0]; 3];
                for index in 0..3 {
                    if overlay_work & (1 << index) == 0 {
                        continue;
                    }
                    let static_projection =
                        self.cascade_projections[index].ok_or_else(direct3d_failure)?;
                    self.production_stage = ShadowProductionStage::ActorBounds(index as u8);
                    let actor_bounds = if prepared.actor_bounds_complete {
                        native::directional_actor_bounds(
                            prepared.actor_roots.as_slice(),
                            index,
                            static_projection,
                            self.cascade_origins[index],
                        )
                    } else {
                        native::DirectionalActorBounds::FullProjection
                    };
                    let (actor_projection, actor_crop) = match actor_bounds {
                        native::DirectionalActorBounds::NoWork => continue,
                        native::DirectionalActorBounds::Croppable(bounds) => {
                            if let Some(cropped) = static_projection
                                .cropped_to_actor_bounds(bounds, ACTOR_MAP_RESOLUTION)
                            {
                                (cropped.projection, cropped.uv_scale_offset)
                            } else {
                                (static_projection, [1.0, 1.0, 0.0, 0.0])
                            }
                        }
                        native::DirectionalActorBounds::FullProjection => {
                            (static_projection, [1.0, 1.0, 0.0, 0.0])
                        }
                    };
                    actor_projections[index] = Some(actor_projection);
                    actor_crops[index] = actor_crop;
                }
                let mut suppliers = [0_usize, 1, 2];
                let mut map_data = [[1.0, 0.0]; 3];
                let original_crops = actor_crops;
                if prepared.actor_bounds_complete
                    && self.actor_reproject_pixel.is_some()
                    && self
                        .directional
                        .as_ref()
                        .is_some_and(|directional| directional.actor_shared_resolve.is_some())
                {
                    for target in 0..3 {
                        let Some(target_projection) = actor_projections[target] else {
                            continue;
                        };
                        for supplier in 0..3 {
                            if supplier == target {
                                continue;
                            }
                            let Some(shared_projection) = actor_projections[supplier] else {
                                continue;
                            };
                            if self.cascade_suns[target].map(f32::to_bits)
                                != self.cascade_suns[supplier].map(f32::to_bits)
                                || !actor_map_is_at_least_as_dense(
                                    shared_projection,
                                    target_projection,
                                )
                                || (actor_map_is_at_least_as_dense(
                                    target_projection,
                                    shared_projection,
                                ) && supplier > target)
                                || !native::actor_maps_have_same_complete_casters(
                                    prepared.actor_roots.as_slice(),
                                    (
                                        target,
                                        self.cascade_projections[target]
                                            .ok_or_else(direct3d_failure)?,
                                        self.cascade_origins[target],
                                    ),
                                    (
                                        supplier,
                                        self.cascade_projections[supplier]
                                            .ok_or_else(direct3d_failure)?,
                                        self.cascade_origins[supplier],
                                    ),
                                )
                            {
                                continue;
                            }
                            if let Some((crop, depth)) = actor_map_binding(
                                self.cascade_projections[target].ok_or_else(direct3d_failure)?,
                                self.cascade_origins[target],
                                shared_projection,
                                self.cascade_origins[supplier],
                            ) {
                                suppliers[target] = supplier;
                                actor_crops[target] = crop;
                                map_data[target] = depth;
                                break;
                            }
                        }
                    }
                    // A supplier may itself share a denser map. Resolve the
                    // bounded three-entry chain before publishing texture IDs.
                    for target in 0..3 {
                        let mut supplier = suppliers[target];
                        for _ in 0..3 {
                            supplier = suppliers[supplier];
                        }
                        if supplier != target && supplier != suppliers[target] {
                            if let Some((crop, depth)) = actor_map_binding(
                                self.cascade_projections[target].ok_or_else(direct3d_failure)?,
                                self.cascade_origins[target],
                                actor_projections[supplier].ok_or_else(direct3d_failure)?,
                                self.cascade_origins[supplier],
                            ) {
                                suppliers[target] = supplier;
                                actor_crops[target] = crop;
                                map_data[target] = depth;
                            } else {
                                suppliers[target] = target;
                                actor_crops[target] = original_crops[target];
                                map_data[target] = [1.0, 0.0];
                            }
                        }
                    }
                }
                for index in [1_usize, 0, 2] {
                    let Some(actor_projection) = actor_projections[index] else {
                        continue;
                    };
                    if suppliers[index] == index {
                        self.production_stage = ShadowProductionStage::ActorOverlay(index as u8);
                        unsafe {
                            let bindings: [Option<[f32; 2]>; 3] = std::array::from_fn(|target| {
                                (actor_projections[target].is_some() && suppliers[target] == index)
                                    .then_some(map_data[target])
                            });
                            self.draw_directional_actor_overlay(
                                device,
                                scene,
                                index,
                                actor_projection,
                                self.cascade_origins[index],
                                if prepared.actor_bounds_complete {
                                    prepared.actor_roots.as_slice()
                                } else {
                                    directional_roots.as_slice()
                                },
                                (bindings.iter().flatten().count() > 1).then_some(&bindings),
                            )?
                        };
                    }
                    self.actor_crops[index] = actor_crops[index];
                    actor_overlay_mask |= 1 << index;
                }
                Ok(())
            })();
            render_result?;
            scheduler.commit(plan);
            if plan.render[0] {
                // Equal to the current sun except when this presentation
                // published a sliced rebuild generated with an earlier one.
                self.cascade_sun = self.cascade_suns[0];
            }
            *last_sun = Some(sun);
            *last_directional_profile = Some(directional_profile);
            *last_dynamic_cascade_mask = dynamic_cascade_mask;
            // Signatures depend only on the roots and the retained projections.
            // Reuse the prepared ones when no map was rebuilt or scrolled.
            *last_directional_roots = roots_complete.then(|| {
                prepared
                    .directional_signatures
                    .filter(|_| {
                        directional_map_identity(self.cascade_projections, self.cascade_origins)
                            == retained_maps
                    })
                    .unwrap_or_else(|| {
                        self.regional_directional_signatures(directional_roots.as_slice())
                    })
            });
            if frustum_changed {
                // Keep the last materially distinct projection as the
                // comparison anchor. Updating this on every sub-pixel jitter
                // would let a slowly changing FOV remain forever inside the
                // per-frame dead band instead of accumulating to a rebuild.
                *last_frustum = Some(frustum);
            }
        }

        if !directional {
            // Without directional maps nothing advances a partial rebuild.
            // The next directional scene starts from a complete invalidation.
            self.cancel_directional_rebuild();
        }

        // Local sources remain part of native scene lighting outdoors too.
        // Omitting their cubes made the Pip-Boy and practical lights cast no
        // shadow whenever a directional atlas was active. Selection is still
        // capped by the same user-owned budget and unchanged cubes are cached.
        self.production_stage = ShadowProductionStage::PointCasterInputs;
        if !point_caster_inventory_is_complete(points.len(), roots_complete) {
            return Err(direct3d_failure());
        }
        let mut plan = prepared.points;
        let point_draw_result = unsafe {
            self.draw_point_maps(
                device,
                scene,
                camera,
                &points,
                PointCasterIndex {
                    roots: directional_roots.as_slice(),
                    static_spatial: prepared
                        .spatial_complete
                        .then_some(&prepared.static_spatial),
                    actor_roots: prepared.actor_roots.as_slice(),
                    actor_face_masks: prepared.actor_face_masks.as_slice(),
                    actor_bounds_complete: prepared.actor_bounds_complete,
                },
                &mut plan,
            )
        };
        point_draw_result?;
        *point_cache = plan.next;
        *point_static_faces = plan.next_static_faces;
        *point_static_root_signature = prepared.static_root_signature;
        *point_cell_identity = scene.point_domain;
        let point_map_metadata = plan.published;

        // Location identity participates in directional dirty detection. It
        // advances for interiors too, so the retained atlas is neutralized and
        // rebuilt when the next exterior becomes active.
        *last_scene = Some(scene.kind);
        let mut published_points = [PublishedPointLight::default(); POINT_LIGHT_CAPACITY];
        for slot in 0..points.len() {
            let source = plan.source_index(slot).ok_or_else(direct3d_failure)?;
            let point = points.get(source).ok_or_else(direct3d_failure)?;
            let map = point_map_metadata[slot];
            let (transition_identity, transition_start, transition_weight) =
                point_shadow_transition(
                    point_transition_identities[slot],
                    point_transition_starts[slot],
                    map.identity,
                    now_millis,
                    settings.dynamic_shadow_fade_millis(),
                )
                .ok_or_else(direct3d_failure)?;
            point_transition_identities[slot] = transition_identity;
            point_transition_starts[slot] = transition_start;
            published_points[slot] = PublishedPointLight {
                map_valid: plan.map_is_valid(slot),
                identity: point.identity,
                position: map.position,
                color: point.color,
                receiver_radius: point.receiver_radius,
                cube_radius: map.radius,
                receiver_bias: settings.interior_receiver_bias,
                producer_transition_fade: transition_weight,
                transition_start_millis: transition_start,
            };
        }
        for slot in points.len()..POINT_LIGHT_CAPACITY {
            point_transition_identities[slot] = 0;
            point_transition_starts[slot] = now_millis;
        }
        // Native nodes never cross the common-prefix lifetime boundary. Only
        // the allocation is retained for the next serialized invocation.
        Ok(Some(PublishedFrame {
            identity,
            scene: scene.kind,
            directional,
            sun_direction: self.cascade_sun,
            matrices: self.cascade_matrices,
            matrix_origins: self.cascade_origins,
            actor_crops: self.actor_crops,
            actor_overlay_mask,
            splits: self.cascade_splits,
            points: published_points,
            point_count: points.len(),
            sun_competition,
        }))
    }
}

/// Reconcile the two source lists before comparing per-light observations.
fn previous_point_sources(
    previous: &[usize; POINT_LIGHT_CAPACITY],
    current: [usize; POINT_LIGHT_CAPACITY],
) -> [Option<usize>; POINT_LIGHT_CAPACITY] {
    if *previous == current {
        return std::array::from_fn(Some);
    }
    current.map(|identity| {
        (identity != 0)
            .then(|| previous.iter().position(|&source| source == identity))
            .flatten()
    })
}

/// Compare sorted actor poses and return the dirty mask for each selected light.
fn actor_face_delta(
    retained: &[RetainedActorPose],
    current_actors: &[RetainedActorPose],
    previous_sources: [Option<usize>; POINT_LIGHT_CAPACITY],
) -> [u8; POINT_LIGHT_CAPACITY] {
    let mut dynamic_dirty_faces = [0; POINT_LIGHT_CAPACITY];
    let (mut retained_index, mut current_index) = (0_usize, 0_usize);
    while retained_index < retained.len() || current_index < current_actors.len() {
        if retained_index < retained.len()
            && (current_index == current_actors.len()
                || retained[retained_index].root < current_actors[current_index].root)
        {
            // Departed actor: erase each retained silhouette this frame.
            for (source, &previous) in previous_sources.iter().enumerate() {
                if let Some(previous) = previous {
                    dynamic_dirty_faces[source] |= retained[retained_index].masks[previous];
                }
            }
            retained_index += 1;
            continue;
        }
        if current_index < current_actors.len()
            && (retained_index == retained.len()
                || current_actors[current_index].root < retained[retained_index].root)
        {
            // New actor: submit every face it now covers.
            for (dirty, mask) in dynamic_dirty_faces
                .iter_mut()
                .zip(current_actors[current_index].masks)
            {
                *dirty |= mask;
            }
            current_index += 1;
            continue;
        }
        // Same actor: refresh faces whose coverage changed or whose pose
        // changed.
        let previous = retained[retained_index];
        let current = current_actors[current_index];
        for (source, &previous_source) in previous_sources.iter().enumerate() {
            let previous_faces = previous_source.map_or(0, |index| previous.masks[index]);
            let current_faces = current.masks[source];
            dynamic_dirty_faces[source] |= previous_faces ^ current_faces;
            if previous.fingerprint != current.fingerprint {
                dynamic_dirty_faces[source] |= current_faces;
            }
        }
        retained_index += 1;
        current_index += 1;
    }
    dynamic_dirty_faces
}

/// Reuse a known static signature, or leave a deferred light's caster set unobserved.
fn retained_static_signatures_for_source(
    cache: PointMapCache,
    faces: PointStaticFaceCache,
    light: PointMapSignature,
    roots: Option<u64>,
    can_reuse: bool,
    demanded: bool,
) -> Option<(u64, [u64; 6])> {
    (can_reuse && cache.static_roots_match(faces, light, roots))
        .then(|| cache.retained_static_signatures(faces, light))
        .flatten()
        .or_else(|| (!demanded).then_some((u64::MAX, [u64::MAX; 6])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point_light(identity: usize) -> PointMapSignature {
        PointMapSignature {
            fixture_root: 0,
            identity,
            position: [0.0; 3],
            radius: 512.0,
            caster_signature: 11,
        }
    }

    fn actor(masks: [u8; 2]) -> RetainedActorPose {
        let mut faces = [0; POINT_LIGHT_CAPACITY];
        faces[..2].copy_from_slice(&masks);
        RetainedActorPose {
            root: 1,
            fingerprint: 2,
            masks: faces,
        }
    }

    #[test]
    fn unhashed_actor_outside_every_light_still_dirties_entry_and_exit() {
        let sources = std::array::from_fn(|index| (index < 2).then_some(index));
        let outside = RetainedActorPose {
            fingerprint: 0,
            ..actor([0, 0])
        };
        let inside = actor([0b0000_0101, 0]);
        let entered = actor_face_delta(&[outside], &[inside], sources);
        assert_eq!(entered[..2], [0b0000_0101, 0]);
        let departed = actor_face_delta(&[inside], &[outside], sources);
        assert_eq!(departed[..2], [0b0000_0101, 0]);
        // An actor outside every light changes no face, whatever its pose.
        assert_eq!(
            actor_face_delta(&[outside], &[outside], sources),
            [0; POINT_LIGHT_CAPACITY]
        );
    }

    #[test]
    fn stationary_reordered_lights_reuse_actor_cubes() {
        let lights = [point_light(1), point_light(2)];
        let faces = [[12; 6]; 2];
        let poses = [actor([1, 4])];
        let initial = PointMapCache::default().plan_with_static_faces_and_delta(
            PointStaticFaceCache::default(),
            lights,
            faces,
            [1, 4],
            [1, 4],
            2,
        );
        let current = [actor([4, 1])];
        let mut previous_ids = [0; POINT_LIGHT_CAPACITY];
        previous_ids[..2].copy_from_slice(&[lights[0].identity, lights[1].identity]);
        let mut current_ids = previous_ids;
        current_ids.swap(0, 1);
        let previous_sources = previous_point_sources(&previous_ids, current_ids);
        let dirty = actor_face_delta(&poses, &current, previous_sources);
        let next = initial.next.plan_with_static_faces_and_delta(
            initial.next_static_faces,
            [lights[1], lights[0]],
            faces,
            [4, 1],
            [dirty[0], dirty[1]],
            2,
        );
        assert!(next.map_is_valid(0) && next.map_is_valid(1));
        assert!(
            !next.requires_draw(),
            "reordering published exact projections scheduled shadow draws"
        );

        let changed = [RetainedActorPose {
            fingerprint: 3,
            ..current[0]
        }];
        let changed_faces = actor_face_delta(&poses, &changed, previous_sources);
        assert_eq!(
            &changed_faces[..2],
            &[4, 1],
            "a changed pose redraws only covered faces"
        );
        let departed = actor_face_delta(&poses, &[], previous_sources);
        assert_eq!(
            &departed[..2],
            &[4, 1],
            "departure still restores old silhouettes"
        );
    }

    #[test]
    fn unchanged_static_cube_survives_an_unobserved_frame() {
        let light = point_light(1);
        let faces = [[12; 6]];
        let roots = Some(13);
        let mut initial = PointMapCache::default().plan_with_static_faces_and_delta(
            PointStaticFaceCache::default(),
            [light],
            faces,
            [0],
            [0],
            1,
        );
        initial.tag_static_roots(roots);
        let (cube_signature, face_signatures) = retained_static_signatures_for_source(
            initial.next,
            initial.next_static_faces,
            light,
            roots,
            true,
            false,
        )
        .unwrap();
        let mut deferred = initial.next.plan_with_static_faces_and_delta(
            initial.next_static_faces,
            [PointMapSignature {
                caster_signature: cube_signature,
                ..light
            }],
            [face_signatures],
            [0],
            [0],
            1,
        );
        deferred.tag_static_roots(roots);
        deferred.defer_unobserved([false], initial.next, initial.next_static_faces);
        let next = deferred.next.plan_with_static_faces_and_delta(
            deferred.next_static_faces,
            [light],
            faces,
            [0],
            [0],
            1,
        );
        assert!(
            !next.requires_draw(),
            "an unchanged light redrew its six faces after deferral"
        );
        assert!(next.map_is_valid(0));
    }
}
