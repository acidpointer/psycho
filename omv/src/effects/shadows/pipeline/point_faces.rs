//! Submit the planned face updates while retaining static and animated cube coverage.

use super::*;
use crate::effects::shadows::math::PointFaceScissor;

impl ShadowResources {
    pub(super) unsafe fn draw_point_maps(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        points: &PointLightSet,
        casters: PointCasterIndex<'_>,
        plan: PointMapPlan<POINT_LIGHT_CAPACITY>,
    ) -> Direct3DResult<()> {
        if !plan.requires_draw() {
            return Ok(());
        }
        let point_resolution = self
            .points
            .as_ref()
            .ok_or_else(direct3d_failure)?
            .resolution;
        // A captured engine state may have any prior texture bound. D3D9
        // rejects a cube face as a render target while that cube aliases a
        // sampler, so unbind every pixel sampler inside the state-blocked
        // transaction before touching either persistent cube family.
        for sampler in 0..16 {
            crate::render_state::clear_sampler(device, sampler)?;
        }
        for index in 0..points.len() {
            if !plan.cube_needs_draw(index) {
                continue;
            }
            self.debug_log.dirty_lights = self.debug_log.dirty_lights.saturating_add(1);
            let moving = plan.cube_moves(index);
            if moving {
                self.debug_log.moving_lights = self.debug_log.moving_lights.saturating_add(1);
            }
            let source = plan.source_index(index).ok_or_else(direct3d_failure)?;
            let point = points.get(source).ok_or_else(direct3d_failure)?;
            let views = point_cube_views(point.relative_position, point.cube_radius)
                .ok_or_else(direct3d_failure)?;
            // One hierarchy walk per light, reused across every dirty face, so a
            // moved light and a scoped static refresh no longer re-traverse the
            // same subtrees once per face. The per-light projected minimum is
            // shared by the signature and the render so they stay identical.
            let minimum_radius = super::super::contract::point_caster_minimum_radius(
                point.cube_radius,
                point_resolution,
            );
            let scope_static = !self.changed_static_full
                && !self.changed_static_bounds.is_empty()
                && self
                    .point_static_faces
                    .owns_root_epoch(index, self.point_static_root_signature);
            let static_regions: [PointActorRegion; 6] = std::array::from_fn(|face| {
                if !plan.face_refreshes_static(index, face) {
                    return PointActorRegion::Empty;
                }
                // Deferred faces may have missed earlier changed bounds and
                // cannot refresh using this transaction's delta alone.
                if scope_static
                    && plan.face_can_scope_static_refresh(index, face)
                    && let PointActorRegion::Rect(rect) = point_bounds_region(
                        &self.changed_static_bounds,
                        point.position,
                        point.cube_radius,
                        views[face].world_to_shadow,
                        camera.world_transform.translation,
                        face,
                        point_resolution,
                    )
                {
                    return PointActorRegion::Rect(rect);
                }
                PointActorRegion::Full
            });
            let static_faces = plan.static_caster_faces(index);
            if static_faces != 0 {
                let scissors = std::array::from_fn(|face| match static_regions[face] {
                    PointActorRegion::Rect(rect) => {
                        PointFaceScissor::new(rect, point_resolution, views[face].world_to_shadow)
                    }
                    _ => None,
                });
                unsafe {
                    self.collect_point_static_casters(
                        device,
                        scene,
                        camera,
                        point,
                        casters.roots,
                        casters.static_spatial,
                        source,
                        minimum_radius,
                        static_faces,
                        scissors.iter().any(Option::is_some).then_some(&scissors),
                    )?
                }
            }
            let actor_faces = plan.animated_caster_faces(index);
            if actor_faces != 0 {
                let dynamic_roots = if casters.actor_bounds_complete {
                    casters.actor_roots
                } else {
                    casters.roots
                };
                let dynamic_masks = casters
                    .actor_bounds_complete
                    .then_some(casters.actor_face_masks);
                unsafe {
                    self.collect_point_dynamic_casters(
                        device,
                        scene,
                        camera,
                        point,
                        dynamic_roots,
                        dynamic_masks,
                        source,
                        minimum_radius,
                        actor_faces,
                    )?
                };
            }
            // Bounds schedule conservative work. Only prepared records can
            // actually write depth. Never read a previous light's records.
            let static_coverage = if static_faces != 0 {
                self.static_caster_records.coverage()
            } else {
                0
            };
            let actor_coverage = if actor_faces != 0 {
                self.dynamic_caster_records.coverage()
            } else {
                0
            };
            for face in 0..6 {
                if !plan.face_needs_draw(index, face) {
                    continue;
                }
                device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
                let has_static = static_coverage & (1 << face) != 0;
                let has_actors = actor_coverage & (1 << face) != 0;
                let current_region = if !has_actors {
                    PointActorRegion::Empty
                } else if moving {
                    // Direct writes are unscissored. The first stationary
                    // update must seed complete backing on actor faces.
                    PointActorRegion::Full
                } else if casters.actor_bounds_complete {
                    point_actor_region(
                        casters.actor_roots,
                        casters.actor_face_masks,
                        source,
                        views[face].world_to_shadow,
                        camera.world_transform.translation,
                        face,
                        point_resolution,
                    )
                } else {
                    PointActorRegion::Full
                };
                let previous_region = self
                    .points
                    .as_ref()
                    .ok_or_else(direct3d_failure)?
                    .actor_region(index, face);
                let static_region = static_regions[face];
                for operation in plan.face_operations(index, face).into_iter().flatten() {
                    match operation {
                        PointFaceOperation::RebuildPublished => {
                            self.production_stage =
                                ShadowProductionStage::PointDirect(index as u8, face as u8);
                            let cleared = self
                                .points
                                .as_ref()
                                .ok_or_else(direct3d_failure)?
                                .prepare_moving_face(
                                    device,
                                    index,
                                    face,
                                    has_static || has_actors,
                                    &mut self.point_texture_writes_started,
                                )?;
                            if cleared {
                                self.debug_log.rebuilt_faces =
                                    self.debug_log.rebuilt_faces.saturating_add(1);
                                crate::graphics_diagnostics::add(
                                    crate::graphics_diagnostics::Counter::ShadowFaceStatic,
                                    1,
                                );
                            }
                            if has_static {
                                unsafe {
                                    self.submit_point_static_face(
                                        device,
                                        scene,
                                        camera,
                                        point,
                                        views[face].world_to_shadow,
                                        face,
                                    )?
                                };
                            }
                            if has_actors {
                                unsafe {
                                    self.submit_point_dynamic_face(
                                        device,
                                        scene,
                                        camera,
                                        point,
                                        views[face].world_to_shadow,
                                        face,
                                        false,
                                    )?
                                };
                            }
                        }
                        PointFaceOperation::RefreshStatic
                        | PointFaceOperation::RefreshSampledStatic => {
                            self.debug_log.refresh_faces =
                                self.debug_log.refresh_faces.saturating_add(1);
                            self.production_stage =
                                ShadowProductionStage::PointStatic(index as u8, face as u8);
                            crate::graphics_diagnostics::add(
                                crate::graphics_diagnostics::Counter::ShadowFaceStatic,
                                1,
                            );
                            self.point_texture_writes_started = true;
                            self.points
                                .as_ref()
                                .ok_or_else(direct3d_failure)?
                                .begin_static_refresh(
                                    device,
                                    index,
                                    face,
                                    static_region,
                                    operation == PointFaceOperation::RefreshSampledStatic,
                                )?;
                            // Even an empty refresh must clear departed depth.
                            if !has_static {
                                continue;
                            }
                            unsafe {
                                self.submit_point_static_face(
                                    device,
                                    scene,
                                    camera,
                                    point,
                                    views[face].world_to_shadow,
                                    face,
                                )?
                            };
                        }
                        PointFaceOperation::SaveStaticBacking => {
                            self.production_stage =
                                ShadowProductionStage::PointPublish(index as u8, face as u8);
                            self.point_texture_writes_started = true;
                            self.points
                                .as_ref()
                                .ok_or_else(direct3d_failure)?
                                .save_static_backing(device, index, face)?;
                        }
                        PointFaceOperation::PublishStatic => {
                            // The prior sampled face already holds backing
                            // depth outside the old actor and changed static
                            // regions. The new actor scissor still governs
                            // the merge below.
                            let dirty_region = static_region.union(previous_region);
                            let restore_region = if plan.face_can_reuse_static_pixels(index, face) {
                                dirty_region
                            } else {
                                dirty_region.union(current_region)
                            };
                            let Some(rect) = restore_region.rect(point_resolution) else {
                                continue;
                            };
                            self.debug_log.publish_faces =
                                self.debug_log.publish_faces.saturating_add(1);
                            self.production_stage =
                                ShadowProductionStage::PointPublish(index as u8, face as u8);
                            self.point_texture_writes_started = true;
                            self.points
                                .as_ref()
                                .ok_or_else(direct3d_failure)?
                                .publish_static_region(device, index, face, rect)?;
                        }
                        PointFaceOperation::MergeAnimated => {
                            // The face now holds static depth. No current actor
                            // pixels need a target or Z clear on an empty merge.
                            let Some(rect) = current_region.rect(point_resolution) else {
                                continue;
                            };
                            self.debug_log.merge_faces =
                                self.debug_log.merge_faces.saturating_add(1);
                            crate::graphics_diagnostics::add(
                                crate::graphics_diagnostics::Counter::ShadowFaceDynamic,
                                1,
                            );
                            self.production_stage =
                                ShadowProductionStage::PointAnimated(index as u8, face as u8);
                            self.point_texture_writes_started = true;
                            let point_resources =
                                self.points.as_ref().ok_or_else(direct3d_failure)?;
                            point_resources.bind_published_face(device, index, face)?;
                            // The reusable D3D depth surface contains only
                            // this actor pass. The pixel shader therefore
                            // merges actor and retained static radial depths.
                            device.clear_attachment_rect(
                                &rect,
                                D3DCLEAR_ZBUFFER as u32 | D3DCLEAR_STENCIL as u32,
                                0,
                                1.0,
                                0,
                            )?;
                            device.set_scissor_rect(
                                rect.left,
                                rect.top,
                                rect.right,
                                rect.bottom,
                            )?;
                            device.set_render_state(D3DRS_SCISSORTESTENABLE, 1)?;
                            point_resources.bind_static_cube(device, 1, index)?;
                            set_point_clamp_sampler(device, 1)?;
                            unsafe {
                                self.submit_point_dynamic_face(
                                    device,
                                    scene,
                                    camera,
                                    point,
                                    views[face].world_to_shadow,
                                    face,
                                    true,
                                )?
                            };
                        }
                    }
                }
                device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
                self.points
                    .as_mut()
                    .ok_or_else(direct3d_failure)?
                    .remember_actor_region(index, face, current_region);
            }
        }
        Ok(())
    }

    /// Collect immutable point casters once for every dirty face of one light.
    ///
    /// # Safety
    ///
    /// `scene`, `point`, and every root must remain live for the common-shadow
    /// transaction.
    unsafe fn collect_point_static_casters(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        point: &native::PointLight,
        roots: &[DirectionalRoot],
        static_spatial: Option<&native::PointStaticSpatialIndex>,
        source: usize,
        minimum_radius: f32,
        requested_faces: u8,
        scissors: Option<&[Option<PointFaceScissor>; 6]>,
    ) -> Direct3DResult<()> {
        self.static_caster_records.clear();
        let programs = &self.programs;
        let scratch = &mut self.scratch;
        let records = &mut self.static_caster_records;
        let cached = static_spatial.and_then(|spatial| spatial.caster_indices(source));
        let mut collect_candidate = |root_index: usize| -> Direct3DResult<()> {
            let root = roots[root_index];
            if cached.is_none()
                && !root.is_point_static_caster(point.position, point.cube_radius, minimum_radius)
            {
                return Ok(());
            }
            unsafe {
                render::collect_point_casters(
                    device,
                    programs,
                    scene.renderer,
                    camera.world_transform.translation,
                    scene.first_person_root,
                    point.relative_position,
                    point.cube_radius,
                    minimum_radius,
                    root.node(),
                    root.is_land,
                    root.is_lod,
                    CasterSubset::Static,
                    scratch,
                    records,
                    requested_faces,
                    scissors,
                )
            }
        };
        if let Some(indices) = cached {
            for &index in indices {
                collect_candidate(usize::from(index))?;
            }
        } else if let Some(spatial) = static_spatial {
            spatial.try_visit_light_candidates(
                roots,
                point.position,
                point.cube_radius,
                &mut collect_candidate,
            )?;
        } else {
            for root_index in 0..roots.len() {
                collect_candidate(root_index)?;
            }
        }
        Ok(())
    }

    /// Collect animated point casters once for every dirty face of one light.
    ///
    /// A root is pre-filtered by the light volume; the per-face filter is the
    /// collected record mask, which is the same predicate the per-face path uses.
    ///
    /// # Safety
    ///
    /// `scene`, `point`, and all `roots` must belong to the active serialized
    /// common-shadow transaction.
    unsafe fn collect_point_dynamic_casters(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        point: &native::PointLight,
        roots: &[DirectionalRoot],
        actor_face_masks: Option<&[[u8; POINT_LIGHT_CAPACITY]]>,
        source: usize,
        minimum_radius: f32,
        requested_faces: u8,
    ) -> Direct3DResult<()> {
        self.dynamic_caster_records.clear();
        let programs = &self.programs;
        let scratch = &mut self.scratch;
        let records = &mut self.dynamic_caster_records;
        for (root_index, root) in roots.iter().copied().enumerate() {
            let touches_light = actor_face_masks
                .and_then(|masks| masks.get(root_index))
                .and_then(|masks| masks.get(source))
                .map_or_else(
                    || root.intersects_point_light(point.position, point.cube_radius),
                    |faces| *faces != 0,
                );
            if !root.is_dynamic_actor()
                || !unsafe { root.is_active_dynamic_actor() }
                || !touches_light
            {
                continue;
            }
            unsafe {
                render::collect_point_casters(
                    device,
                    programs,
                    scene.renderer,
                    camera.world_transform.translation,
                    scene.first_person_root,
                    point.relative_position,
                    point.cube_radius,
                    minimum_radius,
                    root.node(),
                    root.is_land,
                    root.is_lod,
                    CasterSubset::DynamicDirect,
                    scratch,
                    records,
                    requested_faces,
                    None,
                )?
            };
        }
        Ok(())
    }

    /// Submit the collected immutable records for one point-cube face.
    ///
    /// # Safety
    ///
    /// The face target/depth/viewport must already be bound; records must come
    /// from a collection in this transaction.
    #[allow(clippy::too_many_arguments)]
    unsafe fn submit_point_static_face(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        point: &native::PointLight,
        world_to_shadow: [[f32; 4]; 4],
        face: usize,
    ) -> Direct3DResult<()> {
        render::configure_generation_state(device)?;
        render::begin_point_face(
            device,
            &self.programs,
            world_to_shadow,
            [
                point.relative_position[0],
                point.relative_position[1],
                point.relative_position[2],
                point.cube_radius,
            ],
            CasterSubset::Static,
        )?;
        unsafe {
            render::submit_point_casters(
                device,
                &self.programs,
                scene.renderer,
                camera.world_transform.translation,
                scene.first_person_root,
                point.relative_position,
                point.cube_radius,
                face,
                CasterSubset::Static,
                &mut self.scratch,
                &self.static_caster_records,
            )
        }
    }

    /// Submit the collected animated records for one point-cube face.
    ///
    /// # Safety
    ///
    /// The face target/depth/viewport and any retained-cube sampler must already
    /// be bound; records must come from a collection in this transaction.
    #[allow(clippy::too_many_arguments)]
    unsafe fn submit_point_dynamic_face(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        camera: CameraFrame,
        point: &native::PointLight,
        world_to_shadow: [[f32; 4]; 4],
        face: usize,
        merge_static: bool,
    ) -> Direct3DResult<()> {
        let subset = if merge_static {
            CasterSubset::DynamicMerge
        } else {
            CasterSubset::DynamicDirect
        };
        render::configure_generation_state(device)?;
        render::begin_point_face(
            device,
            &self.programs,
            world_to_shadow,
            [
                point.relative_position[0],
                point.relative_position[1],
                point.relative_position[2],
                point.cube_radius,
            ],
            subset,
        )?;
        unsafe {
            render::submit_point_casters(
                device,
                &self.programs,
                scene.renderer,
                camera.world_transform.translation,
                scene.first_person_root,
                point.relative_position,
                point.cube_radius,
                face,
                subset,
                &mut self.scratch,
                &self.dynamic_caster_records,
            )
        }
    }
}
