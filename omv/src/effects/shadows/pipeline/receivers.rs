//! Apply a complete shadow publication to the matching opaque scene target.

use super::*;

impl ShadowResources {
    pub(super) unsafe fn consume(
        &mut self,
        device: Device9Ref<'_>,
        context: ActiveWorldContext,
        mut publication: PublishedFrame,
        now_millis: u64,
        settings: NativeShadowsSettings,
        full_color_target: impl FnOnce(&D3DSURFACE_DESC) -> Option<Surface9>,
    ) -> Direct3DResult<ShadowComposite> {
        // Atmosphere may request maps while surface sun shadows stay disabled.
        // Mask only this copied consumer publication; the atlas remains available.
        publication.directional &= settings.sun_shadows;
        if !consumer_has_shadow_work(publication.directional, publication.point_count) {
            return Ok(ShadowComposite::Skipped);
        }
        let provider = backend::active_depth_provider();
        let source = device.render_target(0)?;
        let desc = source.desc()?;
        if desc.Width == 0 || desc.Height == 0 {
            return Ok(ShadowComposite::Skipped);
        }
        if source.as_raw() as usize != context.color_surface {
            return Ok(ShadowComposite::Skipped);
        }
        let camera = context.depth_camera;
        if !camera.world_transform.available {
            return Ok(ShadowComposite::Skipped);
        }
        let point_plan =
            point_consumer_plan_for_frame(publication, camera, desc.Width, desc.Height)
                .ok_or_else(direct3d_failure)?;
        let Some(work) = ShadowConsumerWorkPlan::new(publication.directional, point_plan) else {
            // Point-light selection is view-invariant for producer stability,
            // but a point-only publication with no visible receiver pixels is
            // a mathematical color no-op. Stop before depth acquisition,
            // target allocation, and the 243-call consumer state journal.
            return Ok(ShadowComposite::Skipped);
        };
        let depth = match unsafe {
            backend::resolve_scene_depth(
                provider,
                device.as_raw().cast(),
                Some(context.rendered_texture as *mut c_void),
                DepthResolveSlot::World,
                DepthResolveStage::PreAlphaWorld,
                Some(context.depth_camera),
                "FNV shadows before alpha and atmosphere",
                context.render_epoch,
            )
        } {
            DepthResolveOutcome::Resolved { depth, .. } => depth,
            DepthResolveOutcome::Busy | DepthResolveOutcome::Rejected => {
                return Ok(ShadowComposite::Skipped);
            }
        };
        let Some(depth_texture) = depth.texture else {
            return Ok(ShadowComposite::Skipped);
        };
        if depth.world_projection.reversed_depth.is_none() {
            return Ok(ShadowComposite::Skipped);
        }
        if depth.world_projection.source_surface != context.depth_surface {
            return Ok(ShadowComposite::Skipped);
        }
        let recreate = self
            .consumer
            .as_ref()
            .is_none_or(|targets| !targets.matches(&desc));
        if recreate {
            self.consumer = Some(ConsumerTargets::create(&device, &desc)?);
        }
        self.consumer
            .as_mut()
            .ok_or_else(direct3d_failure)?
            .ensure_branch(
                &device,
                work.has_point_work(),
                publication.directional && settings.contact_shadows,
                &desc,
            )?;
        let targets = self.consumer.as_ref().ok_or_else(direct3d_failure)?;
        let slots = RenderTargetSlots::from_reported_count(self.render_target_count);
        let attachments = RenderAttachments::capture(&device, slots)?;
        let d3d_state = capture_exact_render_state(|| ShadowConsumerState9::capture(&device))?;
        // Only the directional branch writes a complete frame. The alternate
        // texture has the native color format but cannot carry MSAA samples.
        let staged = if work.has_directional_work() && desc.MultiSampleType == D3DMULTISAMPLE_NONE {
            full_color_target(&desc).filter(|target| target.as_raw() != source.as_raw())
        } else {
            None
        };
        let draw_result = {
            let _gpu = crate::graphics_diagnostics::gpu_span(
                &device,
                crate::graphics_diagnostics::GpuPass::ShadowComposite,
            );
            self.draw_consumer(
                &device,
                &source,
                staged.as_ref().unwrap_or(&source),
                &desc,
                depth,
                depth_texture.as_ptr(),
                camera,
                publication,
                now_millis,
                work,
                targets,
                settings,
            )
        };
        if draw_result.is_err() {
            targets.invalidate_point_accumulation();
        }
        finish_exact_render_transaction(&device, &attachments, draw_result, || {
            d3d_state.restore(&device)
        })?;
        Ok(if staged.is_some() {
            ShadowComposite::Staged
        } else {
            ShadowComposite::Native
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_consumer(
        &self,
        device: &Device9Ref<'_>,
        source: &Surface9,
        output: &Surface9,
        desc: &D3DSURFACE_DESC,
        depth: DepthFrame,
        depth_texture: *mut c_void,
        camera: CameraFrame,
        publication: PublishedFrame,
        now_millis: u64,
        work: ShadowConsumerWorkPlan,
        targets: &ConsumerTargets,
        settings: NativeShadowsSettings,
    ) -> Direct3DResult<()> {
        clear_auxiliary_targets(device, self.render_target_count)?;
        bind_fullscreen_state(device)?;
        let common = consumer_camera_constants(desc, depth, camera);
        let mut matrices = publication.matrices;
        for index in 0..CASCADE_COUNT {
            matrices[index] = translate_shadow_matrix(
                matrices[index],
                camera.world_transform.translation,
                publication.matrix_origins[index],
            );
        }
        let splits = publication.cascade_splits();

        let mut point_camera = common;
        point_camera[1] = point_depth_constants(common[1], common[6][0]);
        point_camera[2] = point_frustum_constants(common[2]);
        if work.has_point_work() {
            let mut constants = point_camera;
            constants[6] = [
                // Depth direction is folded into c1. Only the fused
                // directional compositor subtracts absolute point energy.
                f32::from(publication.directional),
                0.0,
                settings.interior_receiver_bias,
                self.points
                    .as_ref()
                    .ok_or_else(direct3d_failure)?
                    .resolution as f32,
            ];
            targets.bind_point_outputs(device)?;
            let plan = work.points();
            let view = shadow_camera(camera).ok_or_else(direct3d_failure)?;
            let current_coverage = plan.coverage();
            targets.prepare_point_accumulation(device)?;
            // Reconstruct depth and the edge-aware normal inside the same
            // scissored draw that consumes the cubes. The equations are
            // identical to the former geometry pass, but its full-resolution
            // FP16 write/read pair and render-target transition disappear.
            unsafe { device.set_raw_base_texture(0, depth_texture)? };
            set_point_clamp_sampler(device, 0)?;
            device.set_pixel_shader_constant_f(0, &constants)?;
            let mut drew_batch = false;
            for draw in plan.draws() {
                let point_pixel = match draw.count {
                    0 | 1 => &self.point_pixel_one,
                    2..=6 => &self.point_pixel_six,
                    _ => &self.point_pixel_twelve,
                };
                device.set_pixel_shader(point_pixel)?;
                let mut positions = [[0.0; 4]; POINT_CONSUMER_BATCH_SIZE];
                let mut colors = [[0.0; 4]; POINT_CONSUMER_BATCH_SIZE];
                let mut metadata = [[0.0; 4]; POINT_CONSUMER_BATCH_SIZE];
                for (slot, index) in draw
                    .indices
                    .into_iter()
                    .take(draw.count as usize)
                    .enumerate()
                {
                    let light = publication.points[index as usize];
                    let relative: [f32; 3] = std::array::from_fn(|axis| {
                        light.position[axis] - camera.world_transform.translation[axis]
                    });
                    positions[slot] = [relative[0], relative[1], relative[2], light.cube_radius];
                    colors[slot] = [light.color[0], light.color[1], light.color[2], 0.0];
                    let shadow_fade = light
                        .presentation_weight(
                            relative,
                            view.forward,
                            settings.interior_light_draw_distance,
                            now_millis,
                            settings.dynamic_shadow_fade_millis(),
                        )
                        .ok_or_else(direct3d_failure)?;
                    metadata[slot] = [light.receiver_radius, shadow_fade, 0.0, 0.0];
                    self.points
                        .as_ref()
                        .ok_or_else(direct3d_failure)?
                        .bind_published_cube(device, (slot + 1) as u32, index as usize)?;
                    set_point_clamp_sampler(device, (slot + 1) as u32)?;
                }
                device.set_scissor_rect(
                    draw.scissor.left as i32,
                    draw.scissor.top as i32,
                    draw.scissor.right as i32,
                    draw.scissor.bottom as i32,
                )?;
                device.set_render_state(D3DRS_SCISSORTESTENABLE, 1)?;
                device.set_pixel_shader_constant_f(
                    6,
                    &[{
                        let mut control = constants[6];
                        control[1] = draw.count as f32;
                        control
                    }],
                )?;
                device.set_pixel_shader_constant_f(7, &positions)?;
                device.set_pixel_shader_constant_f(19, &colors)?;
                device.set_pixel_shader_constant_f(31, &metadata)?;
                device.set_render_state(D3DRS_ALPHABLENDENABLE, drew_batch as u32)?;
                if drew_batch {
                    device.set_render_state(D3DRS_SRCBLEND, D3DBLEND_ONE.0 as u32)?;
                    device.set_render_state(D3DRS_DESTBLEND, D3DBLEND_ONE.0 as u32)?;
                    device.set_render_state(D3DRS_BLENDOP, D3DBLENDOP_ADD.0 as u32)?;
                }
                targets.draw_point_batch(device)?;
                drew_batch = true;
            }
            targets.finish_point_accumulation(device, current_coverage)?;
        }

        let contact_distance =
            effective_contact_distance(settings.contact_distance, camera.far_z).unwrap_or(0.0);
        let contact_enabled = targets.contact_available(
            publication.directional && settings.contact_shadows && contact_distance > 0.0,
        );
        if contact_enabled {
            targets.draw_contact(
                device,
                &self.contact_pixel,
                camera,
                publication.sun_direction,
                depth,
                depth_texture,
                &common[..3],
                contact_distance,
                settings.contact_ray_distance,
            )?;
        }

        // Source-owned composition is necessary for two distinct identities:
        // directional neutral is one, while local-deficit neutral is zero.
        // A scene copy lets one pass preserve sky/HDR emitters and combine both
        // terms without an illegal read/write alias or two incompatible blends.
        for sampler in 0..=8 {
            crate::render_state::clear_sampler(device, sampler)?;
        }
        let point_only_coverage = (!work.has_directional_work())
            .then(|| work.points().coverage())
            .flatten();
        targets.capture_source(device, source, point_only_coverage)?;
        device.set_render_target(0, output)?;
        set_viewport(device, 0, 0, desc.Width, desc.Height)?;
        device.set_pixel_shader(
            match (
                publication.directional,
                publication.scene,
                work.has_point_work(),
            ) {
                (true, _, false) => &self.directional_composite_pixel,
                (true, _, true) => &self.composite_pixel,
                (false, SceneKind::Interior, true) => &self.point_only_composite_pixel,
                (false, _, true) => &self.exterior_point_only_composite_pixel,
                (false, _, false) => return Err(direct3d_failure()),
            },
        )?;
        targets.bind_source(device)?;
        unsafe { device.set_raw_base_texture(1, depth_texture)? };
        set_linear_clamp_sampler(device, 0)?;
        set_point_clamp_sampler(device, 1)?;
        if publication.directional {
            let directional = self.directional.as_ref().ok_or_else(direct3d_failure)?;
            device.set_texture(2, &directional.atlas)?;
            set_linear_clamp_sampler(device, 2)?;
            if publication.actor_overlay_mask & 0b011 != 0 {
                device.set_texture(3, &directional.actor_near_middle_moments)?;
                set_linear_clamp_sampler(device, 3)?;
            }
            if publication.actor_overlay_mask & 0b100 != 0 {
                device.set_texture(4, &directional.actor_far_moments)?;
                set_linear_clamp_sampler(device, 4)?;
            }
        }
        if work.has_point_work() {
            targets.bind_point_inputs(device, publication.directional)?;
        }
        if contact_enabled {
            targets.bind_contact_input(device)?;
        }
        let point_darkness = if publication.scene == SceneKind::Interior {
            settings.interior_darkness
        } else {
            settings.exterior_darkness
        };
        let composite_constants = if publication.directional {
            &common[..6]
        } else if publication.scene == SceneKind::Interior {
            &point_camera[..2]
        } else {
            &point_camera[..6]
        };
        device.set_pixel_shader_constant_f(0, composite_constants)?;
        if publication.directional {
            for (index, matrix) in matrices.iter().enumerate() {
                device.set_pixel_shader_constant_f((6 + index * 4) as u32, matrix)?;
            }
            device.set_pixel_shader_constant_f(
                22,
                &[
                    splits,
                    [
                        depth.world_projection.reversed_depth_f32(),
                        1.0,
                        settings.exterior_darkness,
                        0.0,
                    ],
                    [
                        splits[0] * 0.05,
                        splits[1] * 0.05,
                        splits[2] * 0.05,
                        splits[3] * 0.05,
                    ],
                    [
                        0.5 / NVR_CASCADE_RESOLUTION as f32,
                        1.0 - 0.5 / NVR_CASCADE_RESOLUTION as f32,
                        0.75 / NVR_CASCADE_RESOLUTION as f32,
                        0.0,
                    ],
                ],
            )?;
            device.set_pixel_shader_constant_f(
                27,
                &[[
                    publication.sun_direction[0],
                    publication.sun_direction[1],
                    publication.sun_direction[2],
                    0.0,
                ]],
            )?;
            device.set_pixel_shader_constant_f(
                28,
                &[std::array::from_fn(|index| {
                    u8::from(publication.actor_overlay_mask & (1 << index) != 0) as f32
                })],
            )?;
            device.set_pixel_shader_constant_f(29, &publication.actor_crops)?;
            device.set_pixel_shader_constant_f(
                32,
                &[[
                    0.5 / ACTOR_MAP_RESOLUTION as f32,
                    1.0 - 0.5 / ACTOR_MAP_RESOLUTION as f32,
                    0.0,
                    0.0,
                ]],
            )?;
            device.set_pixel_shader_constant_f(
                33,
                &[[contact_enabled as u8 as f32, 0.0, 0.0, 0.0]],
            )?;
            device.set_pixel_shader_constant_f(
                34,
                &[[work.has_point_work() as u8 as f32, point_darkness, 0.0, 0.0]],
            )?;
        }
        device.set_pixel_shader_constant_f(
            23,
            &[[
                depth.world_projection.reversed_depth_f32(),
                publication.directional as u8 as f32,
                settings.exterior_darkness,
                0.0,
            ]],
        )?;
        device.set_pixel_shader_constant_f(26, &[[1.0 / 65_536.0, 0.0, 0.0, 0.0]])?;
        if !publication.directional {
            if publication.scene != SceneKind::Interior {
                device.set_pixel_shader_constant_f(
                    6,
                    &publication.sun_competition.shader_constants(),
                )?;
            }
            device.set_pixel_shader_constant_f(31, &[[0.0; 4]])?;
            device.set_pixel_shader_constant_f(
                32,
                &[[work.has_point_work() as u8 as f32, point_darkness, 0.0, 0.0]],
            )?;
        }
        device.set_render_state(D3DRS_ALPHABLENDENABLE, 0)?;
        device.set_render_state(D3DRS_COLORWRITEENABLE, 0xF)?;
        if let Some(coverage) = point_only_coverage {
            draw_point_composite(device, work.points(), coverage, desc.Width, desc.Height)?;
        } else {
            draw_quad(device, 0, 0, desc.Width, desc.Height)?;
        }
        Ok(())
    }
}
