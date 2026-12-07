//! Render, resolve, and refresh retained directional maps and actor overlays.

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
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        device.set_render_target(0, &directional.directional_generation_surface)?;
        device.set_depth_stencil_surface(Some(&directional.directional_depth))?;
        set_viewport(device, 0, 0, NVR_CASCADE_RESOLUTION, NVR_CASCADE_RESOLUTION)?;
        device.clear_attachments(D3DCLEAR_ZBUFFER as u32 | D3DCLEAR_STENCIL as u32, 0, 1.0, 0)?;
        draw_evsm_far_clear(
            device,
            &self.far_clear_pixel,
            NVR_CASCADE_RESOLUTION,
            NVR_CASCADE_RESOLUTION,
        )?;
        // The clear helper temporarily detaches depth for its transformed
        // full-screen vertices. Reattach the already-cleared matching depth
        // surface before any geometry writes moments.
        device.set_depth_stencil_surface(Some(&directional.directional_depth))?;
        render::configure_generation_state(device)?;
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
        self.copy_cascade_to_atlas(device, cascade)
    }

    /// Assemble one translated cascade in unpublished scratch storage.
    ///
    /// The old overlap and every exposed band cover the scratch map exactly.
    /// Publication is a single final copy, so any failed clear, draw, resolve,
    /// or state mutation leaves the currently sampled atlas quadrant intact.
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

        for rect in scroll.exposed().iter().copied() {
            let horizontal = rect.width() > MAX_CLIPMAP_STRIP_WIDTH;
            let strip = if horizontal {
                &directional.horizontal_strip
            } else {
                &directional.vertical_strip
            };
            debug_assert!(rect.width() <= strip.width && rect.height() <= strip.height);
            let strip_projection = projection
                .cropped_to_texel_rect(rect, NVR_CASCADE_RESOLUTION)
                .ok_or_else(direct3d_failure)?;
            device.set_render_target(0, &strip.generation_surface)?;
            device.set_depth_stencil_surface(Some(&strip.depth))?;
            set_viewport(device, 0, 0, rect.width(), rect.height())?;
            device.clear_attachments(
                D3DCLEAR_ZBUFFER as u32 | D3DCLEAR_STENCIL as u32,
                0,
                1.0,
                0,
            )?;
            draw_evsm_far_clear(device, &self.far_clear_pixel, rect.width(), rect.height())?;
            device.set_depth_stencil_surface(Some(&strip.depth))?;
            render::configure_generation_state(device)?;
            render::begin_directional_map(
                device,
                &self.programs,
                strip_projection.world_to_shadow,
                false,
            )?;
            for root in roots.iter().copied().filter(|root| {
                root.enabled_for(cascade) && !(exclude_dynamic_actors && root.is_dynamic_actor())
            }) {
                unsafe {
                    render::draw_directional_root(
                        device,
                        &self.programs,
                        scene.renderer,
                        strip_projection,
                        generation_origin,
                        scene.first_person_root,
                        root.node(),
                        root.is_land,
                        root.is_lod,
                        minimum_radius,
                        false,
                        &mut self.scratch,
                    )?
                };
            }
            crate::render_state::clear_sampler(device, 0)?;
            device.stretch_rect(
                &strip.generation_surface,
                None,
                &strip.moments_surface,
                None,
                D3DTEXF_NONE,
            )?;
            let strip_source = RECT {
                left: 0,
                top: 0,
                right: rect.width() as i32,
                bottom: rect.height() as i32,
            };
            let scratch_destination = d3d_rect(rect);
            device.stretch_rect(
                &strip.moments_surface,
                Some(&strip_source),
                &directional.directional_moments_surface,
                Some(&scratch_destination),
                D3DTEXF_NONE,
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

    /// Publish one completed generation map into its persistent atlas slot.
    ///
    /// Filtering at generation time touched every 2048x2048 texel twice even
    /// when only a small on-screen region sampled the map. The consumer now
    /// performs a bounded stable kernel at visible receivers, so this exact
    /// GPU copy is the only full-map publication work.
    fn copy_cascade_to_atlas(
        &mut self,
        device: &Device9Ref<'_>,
        cascade: usize,
    ) -> Direct3DResult<()> {
        let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
        let (x, y) = cascade_origin(cascade);
        crate::render_state::clear_sampler(device, 0)?;
        // D3D9 resolves a multisampled render target only through a full-size
        // StretchRect into a single-sample surface of the same format. Keep
        // this explicit intermediate separate from the quadrant copy; a
        // partial resolve is not a portable D3D9 operation.
        device.stretch_rect(
            &directional.directional_generation_surface,
            None,
            &directional.directional_moments_surface,
            None,
            D3DTEXF_NONE,
        )?;
        let destination = RECT {
            left: x as i32,
            top: y as i32,
            right: (x + NVR_CASCADE_RESOLUTION) as i32,
            bottom: (y + NVR_CASCADE_RESOLUTION) as i32,
        };
        device.stretch_rect(
            &directional.directional_moments_surface,
            None,
            &directional.atlas_surface,
            Some(&destination),
            D3DTEXF_NONE,
        )?;
        Ok(())
    }
}
