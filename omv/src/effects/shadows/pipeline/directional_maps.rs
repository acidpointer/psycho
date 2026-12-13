//! Render, convert, and refresh retained directional maps and actor overlays.
//!
//! Static cascades rasterize caster depth only into a 2x supersampled INTZ
//! target and convert each 2x2 sample block into one FP16 EVSM4 texel.
//! Animated actors keep their four-sample coverage overlays.

use super::*;

impl ShadowResources {
    pub(super) unsafe fn draw_directional_map(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        cascade: usize,
        projection: CascadeProjection,
        camera_translation: [f32; 3],
        minimum_radius: f32,
        cached_roots: Option<&[DirectionalRoot]>,
        exclude_dynamic_actors: bool,
    ) -> Direct3DResult<()> {
        // The complete rebuild overwrites the shared generation target, so a
        // partially generated quality rebuild can no longer be published.
        self.cancel_directional_rebuild();
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        begin_directional_generation_region(
            device,
            &directional.directional_generation,
            full_directional_map(),
            full_directional_map(),
        )?;
        render::begin_directional_map(device, &self.programs, projection.world_to_shadow, false)?;
        let mut draw_result = Ok(());
        let mut draw_root = |root: *mut u8, is_land: bool, is_lod: bool| {
            if draw_result.is_ok() {
                draw_result = unsafe {
                    render::draw_directional_root(
                        device,
                        &self.programs,
                        scene.renderer,
                        projection,
                        camera_translation,
                        scene.first_person_root,
                        root,
                        is_land,
                        is_lod,
                        minimum_radius,
                        false,
                        &mut self.scratch,
                    )
                };
            }
        };
        if let Some(roots) = cached_roots {
            for root in roots.iter().copied().filter(|root| {
                root.enabled_for(cascade) && !(exclude_dynamic_actors && root.is_dynamic_actor())
            }) {
                draw_root(root.node(), root.is_land, root.is_lod);
            }
        } else {
            let complete = unsafe {
                // Capacity overflow is rare and intentionally preserves the
                // old complete bounded visitor instead of reallocating or
                // accepting a partial shadow map.
                native::visit_directional_roots(scene, cascade, |root, is_land, is_lod| {
                    draw_root(root, is_land, is_lod);
                })
            };
            if !complete {
                return Err(direct3d_failure());
            }
        }
        draw_result?;
        end_directional_generation_region(device)?;
        self.copy_cascade_to_atlas(device, cascade)
    }

    /// Regenerate the changed texels of one published cascade in place.
    ///
    /// `region` comes from `native::directional_change_region` for this
    /// cascade's retained projection, origin, and minimum radius, so every
    /// texel outside it already equals a complete rebuild from `roots`.
    /// Inside it, each tile re-rasterizes every current caster and converts
    /// straight into the published quadrant. A failure leaves each texel with
    /// complete-map content of either scene; the caller's uncommitted root
    /// baseline then repeats the patch in the next transaction.
    pub(super) unsafe fn patch_directional_cascade(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        cascade: usize,
        roots: &[DirectionalRoot],
        region: &DirectionalPatchRegion,
    ) -> Direct3DResult<()> {
        let projection = self.cascade_projections[cascade].ok_or_else(direct3d_failure)?;
        let filter = StaticRootFilter {
            cascade,
            generation_origin: self.cascade_origins[cascade],
            minimum_radius: cascade_minimum_caster_radius(
                cascade,
                projection.radius,
                NVR_CASCADE_RESOLUTION,
            )
            .ok_or_else(direct3d_failure)?,
            // Patches require a complete root snapshot, which routes animated
            // actors to their overlays exactly as complete rebuilds do.
            exclude_dynamic_actors: cascade < 3,
        };
        let culling = projection
            .culled_to_texel_rect(region.bounds(), NVR_CASCADE_RESOLUTION)
            .ok_or_else(direct3d_failure)?;
        let mut admitted = core::mem::take(&mut self.directional_root_sorted);
        admit_patch_roots(roots, filter, culling, &mut admitted);
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        let (atlas_x, atlas_y) = cascade_origin(cascade);
        let programs = &self.programs;
        let scratch = &mut self.scratch;
        let mut result = Ok(());
        for rect in region.rects().iter().copied() {
            if result.is_err() {
                break;
            }
            result = render_directional_rect(
                device,
                &self.directional_moments_pixel,
                [&directional.horizontal_strip, &directional.vertical_strip],
                projection,
                NVR_CASCADE_RESOLUTION,
                rect,
                &directional.atlas_surface,
                ATLAS_RESOLUTION,
                [atlas_x, atlas_y],
                |tile_projection| unsafe {
                    draw_static_directional_roots(
                        device,
                        programs,
                        scene,
                        tile_projection.world_to_shadow,
                        tile_projection,
                        filter,
                        &admitted,
                        scratch,
                    )
                },
            );
        }
        self.directional_root_sorted = admitted;
        result
    }

    /// Bring the in-progress rebuild's completed bands up to date.
    ///
    /// `region` comes from `native::directional_change_region` for the job's
    /// projection, origin, and minimum radius. Completed rows inside it are
    /// re-rasterized from `roots` with the job's complete transform and band
    /// scissor, exactly as a rebuild step would; later steps rasterize the
    /// remaining rows from the then-current roots. `signature` is the job's
    /// admitted static root set for `roots` and replaces the captured one, so
    /// the next step continues the job instead of discarding it. The job is
    /// taken before any D3D call, so an error discards it.
    pub(super) unsafe fn patch_directional_rebuild(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        roots: &[DirectionalRoot],
        region: &DirectionalPatchRegion,
        signature: DirectionalRootSetSignature,
    ) -> Direct3DResult<()> {
        let Some(mut job) = self
            .directional
            .as_mut()
            .and_then(|directional| directional.rebuild.take())
        else {
            return Err(direct3d_failure());
        };
        let completed_rows = directional_rebuild_band(job.completed_bands, NVR_CASCADE_RESOLUTION)
            .map_or(NVR_CASCADE_RESOLUTION, |band| band.top);
        let filter = StaticRootFilter {
            cascade: job.cascade,
            generation_origin: job.origin,
            minimum_radius: job.minimum_radius,
            exclude_dynamic_actors: job.cascade < 3,
        };
        let region = region.above(completed_rows);
        if !region.is_empty() {
            let culling = job
                .projection
                .culled_to_texel_rect(region.bounds(), NVR_CASCADE_RESOLUTION)
                .ok_or_else(direct3d_failure)?;
            let mut admitted = core::mem::take(&mut self.directional_root_sorted);
            admit_patch_roots(roots, filter, culling, &mut admitted);
            // SAFETY: the caller's roots are live for this common-shadow epoch.
            let result = unsafe {
                self.rasterize_rebuild_patch(device, scene, job, filter, &region, &admitted)
            };
            self.directional_root_sorted = admitted;
            result?;
        }
        job.roots = signature;
        self.directional
            .as_mut()
            .ok_or_else(direct3d_failure)?
            .rebuild = Some(job);
        Ok(())
    }

    /// Re-rasterize `region` of the generation target for one rebuild job.
    #[allow(clippy::too_many_arguments)]
    unsafe fn rasterize_rebuild_patch(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        job: DirectionalRebuildJob,
        filter: StaticRootFilter,
        region: &DirectionalPatchRegion,
        roots: &[DirectionalRoot],
    ) -> Direct3DResult<()> {
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        for rect in region.rects().iter().copied() {
            let culling = job
                .projection
                .culled_to_texel_rect(rect, NVR_CASCADE_RESOLUTION)
                .ok_or_else(direct3d_failure)?;
            begin_directional_generation_region(
                device,
                &directional.directional_generation,
                full_directional_map(),
                rect,
            )?;
            unsafe {
                draw_static_directional_roots(
                    device,
                    &self.programs,
                    scene,
                    job.projection.world_to_shadow,
                    culling,
                    filter,
                    roots,
                    &mut self.scratch,
                )?
            };
            end_directional_generation_region(device)?;
        }
        Ok(())
    }

    /// Discard any partially generated quality rebuild.
    ///
    /// The published atlas quadrant was never written by the partial work, so
    /// the retained map and its metadata remain a valid publication.
    pub(super) fn cancel_directional_rebuild(&mut self) {
        if let Some(directional) = self.directional.as_mut() {
            directional.rebuild = None;
        }
    }

    /// Cascade whose quality rebuild is partially generated, if any.
    pub(super) fn directional_rebuild_cascade(&self) -> Option<usize> {
        self.directional
            .as_ref()
            .and_then(|directional| directional.rebuild)
            .map(|job| job.cascade)
    }

    /// Start a quality-only rebuild and rasterize its first band.
    ///
    /// Only a map that still covers every receiver may use this path; the
    /// caller keeps publishing the retained map until the final step.
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn start_directional_rebuild(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        cascade: usize,
        projection: CascadeProjection,
        origin: [f32; 3],
        sun: [f32; 3],
        split: CascadeSplit,
        minimum_radius: f32,
        roots: &[DirectionalRoot],
    ) -> Direct3DResult<()> {
        let job = DirectionalRebuildJob {
            cascade,
            projection,
            origin,
            sun,
            split,
            minimum_radius,
            roots: native::directional_root_set_signature(
                roots,
                cascade,
                Some((projection, origin, minimum_radius)),
            ),
            completed_bands: 0,
        };
        self.directional
            .as_mut()
            .ok_or_else(direct3d_failure)?
            .rebuild = Some(job);
        let published = unsafe { self.continue_directional_rebuild(device, scene, roots)? };
        // One band can never complete a multi-band job.
        debug_assert!(published.is_none());
        Ok(())
    }

    /// Advance the in-progress quality rebuild by one presentation step.
    ///
    /// Returns the job after its final step converted the generation depth
    /// into the atlas; the caller must then replace that cascade's projection
    /// metadata with the job's values. Returns `None` while bands remain or
    /// when the job was discarded because the static roots it admits changed.
    /// The job is taken before any D3D call, so an error also discards it.
    pub(super) unsafe fn continue_directional_rebuild(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        roots: &[DirectionalRoot],
    ) -> Direct3DResult<Option<DirectionalRebuildJob>> {
        let Some(mut job) = self
            .directional
            .as_mut()
            .and_then(|directional| directional.rebuild.take())
        else {
            return Ok(None);
        };
        // Bands from different static scenes would publish a mixed map.
        if native::directional_root_set_signature(
            roots,
            job.cascade,
            Some((job.projection, job.origin, job.minimum_radius)),
        ) != job.roots
        {
            return Ok(None);
        }
        let Some(band) = directional_rebuild_band(job.completed_bands, NVR_CASCADE_RESOLUTION)
        else {
            self.copy_cascade_to_atlas(device, job.cascade)?;
            return Ok(Some(job));
        };
        // Cull with the band but rasterize with the complete map transform:
        // every depth sample is then produced by the same vertex math, draw
        // order, and raster positions as a single-presentation rebuild.
        let culling = job
            .projection
            .culled_to_texel_rect(band, NVR_CASCADE_RESOLUTION)
            .ok_or_else(direct3d_failure)?;
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        begin_directional_generation_region(
            device,
            &directional.directional_generation,
            full_directional_map(),
            band,
        )?;
        render::begin_directional_map(
            device,
            &self.programs,
            job.projection.world_to_shadow,
            false,
        )?;
        // Quality rebuilds require a complete root snapshot, which already
        // routes animated actors to their independent overlays.
        let exclude_dynamic_actors = job.cascade < 3;
        for root in roots.iter().copied().filter(|root| {
            root.enabled_for(job.cascade) && !(exclude_dynamic_actors && root.is_dynamic_actor())
        }) {
            unsafe {
                render::draw_directional_root(
                    device,
                    &self.programs,
                    scene.renderer,
                    culling,
                    job.origin,
                    scene.first_person_root,
                    root.node(),
                    root.is_land,
                    root.is_lod,
                    job.minimum_radius,
                    false,
                    &mut self.scratch,
                )?
            };
        }
        end_directional_generation_region(device)?;
        job.completed_bands += 1;
        self.directional
            .as_mut()
            .ok_or_else(direct3d_failure)?
            .rebuild = Some(job);
        Ok(None)
    }

    /// Assemble one translated cascade in unpublished scratch storage.
    ///
    /// The old overlap and every exposed band cover the scratch map exactly.
    /// Publication is a single final copy, so any failed clear, draw,
    /// conversion, or state mutation leaves the currently sampled atlas quadrant intact.
    #[allow(clippy::too_many_arguments)]
    pub(super) unsafe fn draw_directional_scroll(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        cascade: usize,
        projection: CascadeProjection,
        generation_origin: [f32; 3],
        minimum_radius: f32,
        roots: &[DirectionalRoot],
        exclude_dynamic_actors: bool,
        scroll: ClipmapScroll,
    ) -> Direct3DResult<()> {
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        let (atlas_x, atlas_y) = cascade_origin(cascade);
        let source_overlap = offset_rect(scroll.source_overlap(), atlas_x, atlas_y);
        let destination_overlap = d3d_rect(scroll.overlap());
        crate::render_state::clear_sampler(device, 0)?;
        device.stretch_rect(
            &directional.atlas_surface,
            Some(&source_overlap),
            &directional.directional_moments_surface,
            Some(&destination_overlap),
            D3DTEXF_NONE,
        )?;

        let programs = &self.programs;
        let scratch = &mut self.scratch;
        for rect in scroll.exposed().iter().copied() {
            render_directional_rect(
                device,
                &self.directional_moments_pixel,
                [&directional.horizontal_strip, &directional.vertical_strip],
                projection,
                NVR_CASCADE_RESOLUTION,
                rect,
                &directional.directional_moments_surface,
                NVR_CASCADE_RESOLUTION,
                [0, 0],
                |strip_projection| unsafe {
                    draw_static_directional_roots(
                        device,
                        programs,
                        scene,
                        strip_projection.world_to_shadow,
                        strip_projection,
                        StaticRootFilter {
                            cascade,
                            generation_origin,
                            minimum_radius,
                            exclude_dynamic_actors,
                        },
                        roots,
                        scratch,
                    )
                },
            )?;
        }

        let atlas_destination = RECT {
            left: atlas_x as i32,
            top: atlas_y as i32,
            right: (atlas_x + NVR_CASCADE_RESOLUTION) as i32,
            bottom: (atlas_y + NVR_CASCADE_RESOLUTION) as i32,
        };
        device.stretch_rect(
            &directional.directional_moments_surface,
            None,
            &directional.atlas_surface,
            Some(&atlas_destination),
            D3DTEXF_NONE,
        )?;
        Ok(())
    }

    /// Render animated actors for one cascade into the reusable resolve.
    ///
    /// The static atlas excludes these roots, so a changing player/NPC pose
    /// cannot leave a ghost. A caster-fitted 1024 four-sample target
    /// concentrates samples on occupied light space rather than shading the
    /// empty extent of a full static cascade.
    pub(super) unsafe fn draw_directional_actor_overlay(
        &mut self,
        device: &Device9Ref<'_>,
        scene: NativeScene,
        cascade: usize,
        projection: CascadeProjection,
        camera_translation: [f32; 3],
        roots: &[DirectionalRoot],
        shared_bindings: Option<&[Option<[f32; 2]>; 3]>,
    ) -> Direct3DResult<()> {
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        device.set_render_target(0, &directional.directional_actor_generation_surface)?;
        device.set_depth_stencil_surface(Some(&directional.directional_actor_depth))?;
        set_viewport(device, 0, 0, ACTOR_MAP_RESOLUTION, ACTOR_MAP_RESOLUTION)?;
        // RG stores `(depth * coverage, coverage)`. A black multisample clear
        // is therefore an exact neutral distribution, while resolve and
        // bilinear filtering preserve partial silhouette coverage linearly.
        // Hardware-zero EVSM4 was not closed under either operation and made
        // tiny actor edge coverage expand into the rectangular artifacts in
        // the 2026-08-13 actor captures.
        device.clear_attachments(
            D3DCLEAR_TARGET as u32 | D3DCLEAR_ZBUFFER as u32 | D3DCLEAR_STENCIL as u32,
            0,
            1.0,
            0,
        )?;
        render::configure_generation_state(device)?;
        render::begin_directional_map(device, &self.programs, projection.world_to_shadow, true)?;
        for root in roots
            .iter()
            .copied()
            .filter(|root| unsafe { root.is_active_dynamic_actor() } && root.enabled_for(cascade))
        {
            unsafe {
                render::draw_directional_root(
                    device,
                    &self.programs,
                    scene.renderer,
                    projection,
                    camera_translation,
                    scene.first_person_root,
                    root.node(),
                    false,
                    false,
                    0.0,
                    true,
                    &mut self.scratch,
                )?
            };
        }
        if let Some(bindings) = shared_bindings {
            let (texture, surface) = directional
                .actor_shared_resolve
                .as_ref()
                .ok_or_else(direct3d_failure)?;
            crate::render_state::clear_sampler(device, 0)?;
            device.stretch_rect(
                &directional.directional_actor_generation_surface,
                None,
                surface,
                None,
                D3DTEXF_NONE,
            )?;
            for (target, conversion) in bindings.iter().copied().enumerate() {
                let Some([scale, offset]) = conversion else {
                    continue;
                };
                let (destination, x) = if target < 2 {
                    (
                        &directional.actor_near_middle_surface,
                        target as u32 * ACTOR_MAP_RESOLUTION,
                    )
                } else {
                    (&directional.actor_far_surface, 0)
                };
                publish_shared_actor_distribution(
                    device,
                    self.actor_reproject_pixel
                        .as_ref()
                        .ok_or_else(direct3d_failure)?,
                    texture,
                    destination,
                    x,
                    ACTOR_MAP_RESOLUTION,
                    [scale, offset],
                )?;
            }
            crate::render_state::clear_sampler(device, 0)?;
            return Ok(());
        }
        // Resolve once and copy the complete actor distribution into its
        // persistent packed slot. A full 2048x2048 static/actor merge every
        // frame was substantially more work than selecting the nearer moments
        // only at visible receivers.
        crate::render_state::clear_sampler(device, 0)?;
        // A shared group can publish the far slot before a later independent
        // near/middle draw. Keep that far publication out of resolve scratch.
        // Without the optional scratch, sharing is disabled and the original
        // near/middle/far order still makes the far surface safe to reuse.
        let resolve_surface = if cascade < 2 {
            directional
                .actor_shared_resolve
                .as_ref()
                .map_or(&directional.actor_far_surface, |(_, surface)| surface)
        } else {
            &directional.actor_far_surface
        };
        device.stretch_rect(
            &directional.directional_actor_generation_surface,
            None,
            resolve_surface,
            None,
            D3DTEXF_NONE,
        )?;
        let (destination, destination_rect) = match cascade {
            0 | 1 => {
                let left = cascade as i32 * ACTOR_MAP_RESOLUTION as i32;
                (
                    &directional.actor_near_middle_surface,
                    Some(RECT {
                        left,
                        top: 0,
                        right: left + ACTOR_MAP_RESOLUTION as i32,
                        bottom: ACTOR_MAP_RESOLUTION as i32,
                    }),
                )
            }
            // The full-surface resolve above is already the persistent far
            // publication. Avoid a redundant self-copy, which D3D9 does not
            // define and which would add another 1024-square transfer.
            2 => return Ok(()),
            _ => return Err(direct3d_failure()),
        };
        device.stretch_rect(
            resolve_surface,
            None,
            destination,
            destination_rect.as_ref(),
            D3DTEXF_NONE,
        )?;
        Ok(())
    }

    /// Publish the completed static generation depth into its atlas slot.
    ///
    /// The conversion writes the quadrant directly: every static caster has
    /// already been rasterized, so a failure before this point leaves the
    /// previously sampled quadrant intact, and no intermediate resolve or
    /// copy of the FP16 moments is needed.
    fn copy_cascade_to_atlas(
        &mut self,
        device: &Device9Ref<'_>,
        cascade: usize,
    ) -> Direct3DResult<()> {
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        let (x, y) = cascade_origin(cascade);
        convert_directional_depth(
            device,
            &self.directional_moments_pixel,
            &directional.directional_generation,
            full_directional_map(),
            &directional.atlas_surface,
            ATLAS_RESOLUTION,
            x,
            y,
        )
    }
}

/// The complete texel rectangle of one static cascade map.
pub(super) const fn full_directional_map() -> ClipmapRect {
    ClipmapRect {
        left: 0,
        top: 0,
        right: NVR_CASCADE_RESOLUTION,
        bottom: NVR_CASCADE_RESOLUTION,
    }
}

/// Prepare one rectangle of a depth-only static caster target.
///
/// `extent` is the map-texel rectangle that the caster projection maps onto
/// NDC; it always starts at the target origin. `region` is the part of it to
/// regenerate: its supersampled depth and stencil are cleared and scissoring
/// stays enabled on it, so caster draws cannot touch samples outside it. A
/// complete rebuild passes the whole map; a sliced rebuild passes one band
/// per presentation, and samples outside the band keep the depth generated by
/// earlier presentations. Generation state is configured here with color
/// writes disabled, so callers must not reconfigure it before drawing.
pub(super) fn begin_directional_generation_region(
    device: &Device9Ref<'_>,
    target: &DirectionalDepthTarget,
    extent: ClipmapRect,
    region: ClipmapRect,
) -> Direct3DResult<()> {
    if extent.left != 0
        || extent.top != 0
        || extent.right > target.width
        || extent.bottom > target.height
        || region.right > extent.right
        || region.bottom > extent.bottom
        || region.area() == 0
    {
        return Err(direct3d_failure());
    }
    let scale = DIRECTIONAL_DEPTH_SUPERSAMPLING;
    device.set_render_target(0, &target.color)?;
    device.set_depth_stencil_surface(Some(&target.depth_surface))?;
    // A stale scissor from an earlier pass must not clip the clear.
    device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
    set_viewport(device, 0, 0, extent.right * scale, extent.bottom * scale)?;
    let rect = RECT {
        left: (region.left * scale) as i32,
        top: (region.top * scale) as i32,
        right: (region.right * scale) as i32,
        bottom: (region.bottom * scale) as i32,
    };
    device.clear_attachment_rect(
        &rect,
        D3DCLEAR_ZBUFFER as u32 | D3DCLEAR_STENCIL as u32,
        0,
        1.0,
        0,
    )?;
    render::configure_generation_state(device)?;
    // Static casters produce hardware depth only.
    device.set_render_state(D3DRS_COLORWRITEENABLE, 0)?;
    device.set_render_state(D3DRS_SCISSORTESTENABLE, 1)?;
    device.set_scissor_rect(rect.left, rect.top, rect.right, rect.bottom)
}

/// Close a region opened by [`begin_directional_generation_region`].
pub(super) fn end_directional_generation_region(device: &Device9Ref<'_>) -> Direct3DResult<()> {
    device.set_render_state(D3DRS_SCISSORTESTENABLE, 0)?;
    device.set_render_state(D3DRS_COLORWRITEENABLE, 0xF)
}

/// Root admission shared by every static directional caster submission.
#[derive(Clone, Copy)]
pub(super) struct StaticRootFilter {
    cascade: usize,
    /// Camera translation the map's camera-relative transform was built at.
    generation_origin: [f32; 3],
    minimum_radius: f32,
    exclude_dynamic_actors: bool,
}

/// Collect the static roots a patch can reach, once for all of its tiles.
///
/// `culling` carries the planes of the patch's bounding texel slab. Every
/// tile slab lies inside it, so a root rejected here is also rejected by each
/// tile's culling; unbounded or non-finite roots stay admitted, matching the
/// generation traversal. `admitted` must already have room for `roots`.
fn admit_patch_roots(
    roots: &[DirectionalRoot],
    filter: StaticRootFilter,
    culling: CascadeProjection,
    admitted: &mut Vec<DirectionalRoot>,
) {
    admitted.clear();
    admitted.extend(roots.iter().copied().filter(|root| {
        root.enabled_for(filter.cascade)
            && !(filter.exclude_dynamic_actors && root.is_dynamic_actor())
            && root.world_sphere().is_none_or(|bound| {
                let sphere = super::super::math::Sphere {
                    center: std::array::from_fn(|axis| {
                        bound[axis] - filter.generation_origin[axis]
                    }),
                    radius: bound[3],
                };
                !sphere.center.into_iter().all(f32::is_finite) || culling.contains(sphere)
            })
    }));
}

/// Bind the static caster program and submit every admitted root.
///
/// `raster` is the transform the vertex shader rasterizes with; `culling`
/// supplies the frustum planes, which may be narrower than `raster` for a
/// scissored band.
///
/// # Safety
///
/// Every root must be a live native root of the current common-shadow epoch.
#[allow(clippy::too_many_arguments)]
unsafe fn draw_static_directional_roots(
    device: &Device9Ref<'_>,
    programs: &GenerationPrograms,
    scene: NativeScene,
    raster: [[f32; 4]; 4],
    culling: CascadeProjection,
    filter: StaticRootFilter,
    roots: &[DirectionalRoot],
    scratch: &mut render::TraversalScratch,
) -> Direct3DResult<()> {
    render::begin_directional_map(device, programs, raster, false)?;
    for root in roots.iter().copied().filter(|root| {
        root.enabled_for(filter.cascade)
            && !(filter.exclude_dynamic_actors && root.is_dynamic_actor())
    }) {
        unsafe {
            render::draw_directional_root(
                device,
                programs,
                scene.renderer,
                culling,
                filter.generation_origin,
                scene.first_person_root,
                root.node(),
                root.is_land,
                root.is_lod,
                filter.minimum_radius,
                false,
                scratch,
            )?
        };
    }
    Ok(())
}

/// Regenerate one texel rectangle of a `resolution`-square cascade through
/// the strip targets.
///
/// `strips` are the horizontal (map-wide) and vertical (map-tall) depth
/// strips. The rectangle is split along whichever strip axis needs fewer
/// tiles; a single-strip rectangle, such as an exposed scroll band, is one
/// tile. Each tile rasterizes with `projection` cropped to exactly that tile,
/// which leaves light-space depth unchanged, and `draw` submits the casters
/// with the cropped projection. The tile's moments are written at
/// `destination_origin + tile` in `destination`, a `destination_size`-square
/// render target.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_directional_rect(
    device: &Device9Ref<'_>,
    conversion: &PixelShader9,
    strips: [&DirectionalDepthTarget; 2],
    projection: CascadeProjection,
    resolution: u32,
    rect: ClipmapRect,
    destination: &Surface9,
    destination_size: u32,
    destination_origin: [u32; 2],
    mut draw: impl FnMut(CascadeProjection) -> Direct3DResult<()>,
) -> Direct3DResult<()> {
    let [horizontal, vertical] = strips;
    if rect.left >= rect.right
        || rect.top >= rect.bottom
        || rect.right > resolution
        || rect.bottom > resolution
        || horizontal.height == 0
        || vertical.width == 0
        || rect.width() > horizontal.width
        || rect.height() > vertical.height
    {
        return Err(direct3d_failure());
    }
    let rows = rect.height().div_ceil(horizontal.height);
    let columns = rect.width().div_ceil(vertical.width);
    let (strip, tiles) = if rows < columns {
        (horizontal, rows)
    } else {
        (vertical, columns)
    };
    for index in 0..tiles {
        let tile = if rows < columns {
            ClipmapRect {
                top: rect.top + index * strip.height,
                bottom: (rect.top + (index + 1) * strip.height).min(rect.bottom),
                ..rect
            }
        } else {
            ClipmapRect {
                left: rect.left + index * strip.width,
                right: (rect.left + (index + 1) * strip.width).min(rect.right),
                ..rect
            }
        };
        // The cropped projection maps the tile onto the whole raster extent,
        // which is the strip's top-left `tile`-sized corner.
        let tile_projection = projection
            .cropped_to_texel_rect(tile, resolution)
            .ok_or_else(direct3d_failure)?;
        let strip_region = ClipmapRect {
            left: 0,
            top: 0,
            right: tile.width(),
            bottom: tile.height(),
        };
        begin_directional_generation_region(device, strip, strip_region, strip_region)?;
        draw(tile_projection)?;
        end_directional_generation_region(device)?;
        convert_directional_depth(
            device,
            conversion,
            strip,
            strip_region,
            destination,
            destination_size,
            destination_origin[0] + tile.left,
            destination_origin[1] + tile.top,
        )?;
    }
    Ok(())
}

/// Convert supersampled caster depth into FP16 EVSM4 moments.
///
/// Each texel of `region` (map texels of `source`) receives the mean moments
/// of the 2x2 depth samples beneath it and is written at the same offset from
/// `(destination_x, destination_y)` in `destination`, a single-sample
/// `destination_size`-square render target. The depth texture is detached as
/// depth before sampling and unbound afterwards, so the next caster pass can
/// attach it again without a read/write hazard.
#[allow(clippy::too_many_arguments)]
pub(super) fn convert_directional_depth(
    device: &Device9Ref<'_>,
    shader: &PixelShader9,
    source: &DirectionalDepthTarget,
    region: ClipmapRect,
    destination: &Surface9,
    destination_size: u32,
    destination_x: u32,
    destination_y: u32,
) -> Direct3DResult<()> {
    if region.right > source.width
        || region.bottom > source.height
        || region.area() == 0
        || destination_x
            .checked_add(region.right)
            .is_none_or(|right| right > destination_size)
        || destination_y
            .checked_add(region.bottom)
            .is_none_or(|bottom| bottom > destination_size)
    {
        return Err(direct3d_failure());
    }
    bind_fullscreen_state(device)?;
    device.set_render_target(0, destination)?;
    set_viewport(device, 0, 0, destination_size, destination_size)?;
    device.set_texture(0, &source.depth)?;
    set_point_clamp_sampler(device, 0)?;
    device.set_pixel_shader(shader)?;
    let inverse_width = 1.0 / source.width as f32;
    let inverse_height = 1.0 / source.height as f32;
    // Output texel `i` is centered at `(i + 0.5) / width`; its depth samples
    // are centered half a supersampled texel to either side.
    let half_sample = 0.5 / DIRECTIONAL_DEPTH_SUPERSAMPLING as f32;
    device.set_pixel_shader_constant_f(
        0,
        &[[
            half_sample * inverse_width,
            half_sample * inverse_height,
            0.0,
            0.0,
        ]],
    )?;
    let vertex = |x: u32, y: u32| {
        ScreenVertex::new(
            (destination_x + x) as f32 - 0.5,
            (destination_y + y) as f32 - 0.5,
            x as f32 * inverse_width,
            y as f32 * inverse_height,
        )
    };
    let quad = [
        vertex(region.left, region.top),
        vertex(region.right, region.top),
        vertex(region.left, region.bottom),
        vertex(region.right, region.bottom),
    ];
    let draw = unsafe { crate::render_state::draw_fullscreen_quad(device, &quad) };
    let unbind = crate::render_state::clear_sampler(device, 0);
    draw.and(unbind)
}
