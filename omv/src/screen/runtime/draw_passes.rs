//! Apply the compiled effect stack and commit its color graph within a single image phase.

use super::*;

impl ScreenShaderRuntime {
    pub(super) fn phase_has_applicable_work(
        &mut self,
        phase: ShaderPhase,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &backend::FrameInputs,
    ) -> bool {
        self.prepared_motion_blur_frame = None;
        if phase == ShaderPhase::ScenePostImageSpace {
            self.dof_stage_admitted = false;
        }
        let Some(phase_plan) = self
            .execution_plan
            .as_ref()
            .map(|plan| plan.phase(phase))
            .cloned()
        else {
            return false;
        };
        if phase_plan.motion_blur_source.is_some() {
            let config = self.settings.menu_config.embedded_effects.motion_blur;
            match motion_blur::view_from_camera_mode(frame_inputs.third_person_view) {
                Some(motion_blur::MotionBlurView::ThirdPersonWorld)
                    if motion_blur::should_prepare(frame_inputs, config) =>
                {
                    let prepared = self.motion_blur_temporal.prepare_frame(
                        desc,
                        frame_inputs,
                        config,
                        motion_blur::MotionBlurView::ThirdPersonWorld,
                    );
                    if !self.motion_blur_creation_failed
                        && (self.motion_blur.is_some() || motion_blur::preparation_ready())
                    {
                        self.prepared_motion_blur_frame = prepared;
                    }
                }
                Some(motion_blur::MotionBlurView::FirstPersonWorld) => {
                    // The legal first-person boundary has already expired.
                    // Preserve the post-world temporal sample, but never turn
                    // a missed or consumed early pass into a late blur.
                }
                Some(motion_blur::MotionBlurView::ThirdPersonWorld) | None => {
                    self.motion_blur_temporal.reset();
                }
            }
        }
        if self.final_color_shaders.is_none()
            && (phase_plan.bloom_source.is_some() || phase_plan.color_grade_source.is_some())
            && blooming_hdr::preparation_ready()
        {
            self.final_color_shaders = blooming_hdr::prepared_bytecode();
        }

        let fast_ao = phase_plan.fast_ao_source.as_deref();
        let contact_ao = phase_plan.contact_ao_source.as_deref();
        let ambient_occlusion_allowed =
            ambient_occlusion_allowed_at_scene_pre(self.settings.depth_provider);
        let mut ao_checked = false;
        let mut final_color_checked = false;
        let mut predicted_stages = 0u32;

        // Admission evaluates every planned family instead of stopping at the
        // first one: the color graph needs the per-frame drawing-stage count
        // so a predicted rejection never forces the bounded fallback commit.
        for pass in phase_plan.passes(ambient_occlusion_allowed).iter() {
            let source = pass.source.as_ref();
            match source.embedded_effect_kind() {
                Some(
                    EmbeddedEffectKind::FastAmbientOcclusion
                    | EmbeddedEffectKind::ContactAmbientOcclusion,
                ) => {
                    if ambient_occlusion_allowed && !ao_checked {
                        ao_checked = true;
                        if (self.ambient_occlusion.is_some()
                            || ambient_occlusion::preparation_ready())
                            && ambient_occlusion::should_draw(frame_inputs, fast_ao, contact_ao)
                        {
                            predicted_stages += 1;
                        }
                    }
                }
                Some(EmbeddedEffectKind::Sunshafts) => {
                    if (self.sunshafts.is_some() || sunshafts::preparation_ready())
                        && sunshafts::should_draw(frame_inputs, source)
                    {
                        predicted_stages += 1;
                    }
                }
                Some(EmbeddedEffectKind::DepthOfField) => {
                    if (self.depth_of_field.is_some()
                        || (self.dof_creation.can_create(self.render_epoch)
                            && depth_of_field::preparation_ready()))
                        && depth_of_field::should_draw(
                            frame_inputs,
                            self.settings.menu_config.embedded_effects.depth_of_field,
                            self.native_dof_active_this_frame,
                        )
                    {
                        self.dof_stage_admitted = true;
                        predicted_stages += 1;
                    }
                }
                Some(EmbeddedEffectKind::MotionBlur) => {
                    if self.prepared_motion_blur_frame.is_some_and(|frame| {
                        self.motion_blur
                            .as_ref()
                            .is_none_or(|effect| effect.has_applicable_work(frame))
                    }) {
                        predicted_stages += 1;
                    }
                }
                Some(kind) if kind.is_final_color() => {
                    if !final_color_checked {
                        final_color_checked = true;
                        if (self.blooming_hdr.is_some() || self.final_color_shaders.is_some())
                            && (blooming_hdr::FinalColorWorkPlan::from_sources_with_lut_available(
                                phase_plan.bloom_source.as_deref(),
                                phase_plan.color_grade_source.as_deref(),
                                Self::selected_final_color_lut(
                                    &self.color_luts,
                                    phase_plan.color_grade_source.as_deref(),
                                )
                                .is_some(),
                            )
                            .has_work()
                                || self.first_person_aa_active(frame_inputs))
                        {
                            predicted_stages += 1;
                        }
                    }
                }
                Some(
                    EmbeddedEffectKind::FastFxaa
                    | EmbeddedEffectKind::Nfaa
                    | EmbeddedEffectKind::Axaa
                    | EmbeddedEffectKind::Dlaa
                    | EmbeddedEffectKind::Smaa,
                ) => {
                    if self.anti_aliasing.is_some() || anti_aliasing::preparation_ready() {
                        predicted_stages += 1;
                    }
                }
                // External sub-passes each alternate one graph location, so
                // they count individually exactly like the draw loop.
                None => predicted_stages += source.pass_count.max(1),
                Some(_) => predicted_stages += 1,
            }
        }

        self.predicted_drawing_stages[phase_slot(phase)] = Some(predicted_stages);
        predicted_stages > 0
    }

    pub(super) fn maintain_rejected_phase_state(
        &mut self,
        phase: ShaderPhase,
        frame_inputs: &backend::FrameInputs,
    ) {
        let phase_plan = self
            .execution_plan
            .as_ref()
            .map(|plan| plan.phase(phase))
            .cloned();
        let fast_ao = phase_plan
            .as_ref()
            .and_then(|plan| plan.fast_ao_source.as_deref());
        let contact_ao = phase_plan
            .as_ref()
            .and_then(|plan| plan.contact_ao_source.as_deref());
        if (fast_ao.is_some() || contact_ao.is_some())
            && !ambient_occlusion::family_selected(fast_ao, contact_ao)
            && let Some(effect) = self.ambient_occlusion.as_mut()
        {
            effect.reset_history();
        }

        let dof_enabled = phase_plan
            .as_ref()
            .is_some_and(|plan| plan.depth_of_field_source.is_some());
        if dof_enabled {
            let config = self.settings.menu_config.embedded_effects.depth_of_field;
            if let Some(effect) = self.depth_of_field.as_mut() {
                effect.note_skipped(config, self.native_dof_active_this_frame);
            }
        }

        let motion_blur_enabled = phase_plan
            .as_ref()
            .is_some_and(|plan| plan.motion_blur_source.is_some());
        let motion_blur_view = motion_blur::view_from_camera_mode(frame_inputs.third_person_view);
        if !motion_blur_enabled
            || motion_blur_view.is_none()
            || (motion_blur_view == Some(motion_blur::MotionBlurView::ThirdPersonWorld)
                && !motion_blur::should_prepare(
                    frame_inputs,
                    self.settings.menu_config.embedded_effects.motion_blur,
                ))
        {
            self.motion_blur_temporal.reset();
            self.prepared_motion_blur_frame = None;
        }
        if phase_plan
            .as_ref()
            .is_some_and(|plan| plan.bloom_source.is_some() || plan.color_grade_source.is_some())
            && let Some(effect) = self.blooming_hdr.as_mut()
        {
            // The early no-work gate bypasses draw_final_color_pipeline, so
            // retire its adaptive history at the same skipped-frame boundary.
            effect.note_skipped();
        }
    }

    pub(super) fn reset_missed_world_only_ao_history(&mut self) {
        if let Some(effect) = self.ambient_occlusion.as_mut() {
            effect.reset_history();
        }
    }

    pub(super) fn draw_passes(
        &mut self,
        device: &Device9Ref<'_>,
        backbuffer: &Surface9,
        desc: &D3DSURFACE_DESC,
        phase: ShaderPhase,
        frame_inputs: &backend::FrameInputs,
    ) -> Direct3DResult<()> {
        // The caller supplies the native image viewport before any OMV target
        // binding resets it. Keep every shader in image-local coordinates;
        // presentation bars never enter filtering or temporal inputs.
        let image = device.viewport()?;
        if image.Width == 0
            || image.Height == 0
            || image
                .X
                .checked_add(image.Width)
                .is_none_or(|x| x > desc.Width)
            || image
                .Y
                .checked_add(image.Height)
                .is_none_or(|y| y > desc.Height)
        {
            return Err(runtime_error("[SHADERS] Invalid native image viewport"));
        }
        let native_rect = libpsycho::os::windows::directx9::RECT {
            left: image.X as i32,
            top: image.Y as i32,
            right: (image.X + image.Width) as i32,
            bottom: (image.Y + image.Height) as i32,
        };
        let cropped = image.X != 0
            || image.Y != 0
            || image.Width != desc.Width
            || image.Height != desc.Height;
        // Letterbox evidence: which frames compose into a sub-rectangle and
        // when that rectangle changes, for the wrong-rectangle bug class.
        crate::graphics_diagnostics::note_image_rect(
            cropped,
            image.X,
            image.Y,
            image.Width,
            image.Height,
        );
        let dof_image = depth_of_field::DofImage {
            origin: [image.X, image.Y],
            extent: [image.Width, image.Height],
            attachment_extent: [desc.Width, desc.Height],
        };
        let image_desc = image_description(desc, &image);
        let desc = &image_desc;
        let ambient_occlusion_allowed =
            ambient_occlusion_allowed_at_scene_pre(self.settings.depth_provider);
        let Some(phase_plan) = self
            .execution_plan
            .as_ref()
            .map(|plan| plan.phase(phase))
            .cloned()
        else {
            return Ok(());
        };
        let motion_blur_allowed = self.prepared_motion_blur_frame.is_some();
        let enabled_count =
            phase_plan.source_passes(ambient_occlusion_allowed, motion_blur_allowed);
        if enabled_count == 0 {
            return Ok(());
        }

        if self.compiled.is_none() {
            return Ok(());
        }
        self.ensure_phase_color_copy(device, desc, phase)?;

        let Some(copy) = self.phase_color_copy(phase).cloned() else {
            return Ok(());
        };
        let Some(scratch) = self.phase_color_scratch(phase).cloned() else {
            return Ok(());
        };
        if self.compiled.is_none() {
            return Ok(());
        }

        // D3D9 cannot sample the active engine target. Copy it once, then
        // alternate full-resolution effects between the two graph textures.
        // The final planned stage writes directly to the engine target.
        if cropped {
            copy.capture_for_sampling(
                device,
                backbuffer,
                Some(&native_rect),
                self.sampler3_scene_color(copy.sampleable()),
            )?;
        } else {
            self.copy_phase_color_for_sampling(device, backbuffer, &copy)?;
        }
        PHASE_INITIAL_COLOR_COPIES.fetch_add(1, Ordering::Relaxed);
        let mut color_graph = PhaseColorGraph::new(copy, scratch, cropped.then_some(native_rect));
        // The predicted drawing-stage count makes the final drawing stage
        // target the engine surface directly; the planned count remains the
        // fallback when this phase was admitted on an older epoch path.
        let mut stages_remaining =
            self.predicted_drawing_stages[phase_slot(phase)].unwrap_or_else(|| {
                phase_plan.logical_stages(ambient_occlusion_allowed, motion_blur_allowed)
            });
        let planned_passes = phase_plan.passes(ambient_occlusion_allowed);

        let pass_count = enabled_count as f32;
        let quad = fullscreen_quad(desc);
        let depth_available = if frame_inputs.depth.is_available() {
            1.0
        } else {
            0.0
        };
        let mut pass_index = 0u32;
        let mut ambient_occlusion_drawn = false;
        let mut final_color_drawn = false;

        for planned_pass in planned_passes.iter() {
            // Admission can reject planned tail stages. Once its last drawing
            // stage has finished, the engine surface cannot be sampled again.
            // Newly prepared work is admitted on the next frame.
            if stages_remaining == 0 {
                break;
            }
            let pass_position = planned_pass.compiled_position;
            let source = planned_pass.source.as_ref();

            if matches!(
                source.embedded_effect_kind(),
                Some(
                    EmbeddedEffectKind::FastAmbientOcclusion
                        | EmbeddedEffectKind::ContactAmbientOcclusion
                )
            ) {
                let source_pass_count = source.pass_count.max(1);
                if !ambient_occlusion_drawn {
                    let (output, output_location) =
                        color_graph.output(backbuffer, stages_remaining > 1);
                    let input = color_graph.input_texture();
                    // Profile skip behaves exactly like an effect with no
                    // work: the graph commits a non-drawing stage.
                    let drew = !crate::graphics_diagnostics::family_skipped(
                        crate::graphics_diagnostics::Family::AmbientOcclusion,
                    ) && self.draw_ambient_occlusion_pipeline(
                        device,
                        &output,
                        desc,
                        frame_inputs,
                        &input,
                        phase_plan.fast_ao_source.as_deref(),
                        phase_plan.contact_ao_source.as_deref(),
                    )?;
                    color_graph.commit(output_location, drew);
                    if drew {
                        crate::graphics_diagnostics::note_family_draw(
                            crate::graphics_diagnostics::Family::MotionBlur,
                        );
                    }
                    if drew {
                        crate::graphics_diagnostics::note_family_draw(
                            crate::graphics_diagnostics::Family::AmbientOcclusion,
                        );
                    }
                    // A profile-skipped stage consumes its predicted slot so the last real
                    // stage still writes the engine target instead of a fallback commit.
                    if drew
                        || crate::graphics_diagnostics::family_skipped(
                            crate::graphics_diagnostics::Family::AmbientOcclusion,
                        )
                    {
                        stages_remaining = stages_remaining.saturating_sub(1);
                    }
                    ambient_occlusion_drawn = true;
                }
                pass_index = pass_index.saturating_add(source_pass_count);
                continue;
            }

            if matches!(
                source.embedded_effect_kind(),
                Some(kind) if kind.is_final_color()
            ) {
                let source_pass_count = source.pass_count.max(1);
                if !final_color_drawn {
                    let (output, output_location) =
                        color_graph.output(backbuffer, stages_remaining > 1);
                    let input = color_graph.input_texture();
                    // Profile skip behaves exactly like an effect with no
                    // work: the graph commits a non-drawing stage.
                    let drew = !crate::graphics_diagnostics::family_skipped(
                        crate::graphics_diagnostics::Family::FinalColor,
                    ) && self.draw_final_color_pipeline(
                        device,
                        &output,
                        desc,
                        frame_inputs,
                        &input,
                        phase_plan.bloom_source.as_deref(),
                        phase_plan.color_grade_source.as_deref(),
                    )?;
                    color_graph.commit(output_location, drew);
                    if drew {
                        crate::graphics_diagnostics::note_family_draw(
                            crate::graphics_diagnostics::Family::FinalColor,
                        );
                    }
                    // A profile-skipped stage consumes its predicted slot so the last real
                    // stage still writes the engine target instead of a fallback commit.
                    if drew
                        || crate::graphics_diagnostics::family_skipped(
                            crate::graphics_diagnostics::Family::FinalColor,
                        )
                    {
                        stages_remaining = stages_remaining.saturating_sub(1);
                    }
                    final_color_drawn = true;
                }
                pass_index = pass_index.saturating_add(source_pass_count);
                continue;
            }

            if source.embedded_effect_kind() == Some(EmbeddedEffectKind::Sunshafts) {
                let (output, output_location) =
                    color_graph.output(backbuffer, stages_remaining > 1);
                let input = color_graph.input_texture();
                // Profile skip behaves exactly like an effect with no work.
                let drew = !crate::graphics_diagnostics::family_skipped(
                    crate::graphics_diagnostics::Family::Sunshafts,
                ) && self.draw_sunshafts_pipeline(
                    device,
                    &output,
                    desc,
                    frame_inputs,
                    &input,
                    source,
                )?;
                color_graph.commit(output_location, drew);
                if drew {
                    crate::graphics_diagnostics::note_family_draw(
                        crate::graphics_diagnostics::Family::Sunshafts,
                    );
                }
                // A profile-skipped stage consumes its predicted slot so the last real
                // stage still writes the engine target instead of a fallback commit.
                if drew
                    || crate::graphics_diagnostics::family_skipped(
                        crate::graphics_diagnostics::Family::Sunshafts,
                    )
                {
                    stages_remaining = stages_remaining.saturating_sub(1);
                }
                pass_index = pass_index.saturating_add(source.pass_count.max(1));
                continue;
            }

            if source.embedded_effect_kind() == Some(EmbeddedEffectKind::DepthOfField) {
                let source_pass_count = source.pass_count.max(1);
                let admitted = self.predicted_drawing_stages[phase_slot(phase)].is_none()
                    || self.dof_stage_admitted;
                if !admitted {
                    if let Some(effect) = self.depth_of_field.as_mut() {
                        effect.note_skipped(
                            self.settings.menu_config.embedded_effects.depth_of_field,
                            self.native_dof_active_this_frame,
                        );
                    }
                    pass_index = pass_index.saturating_add(source_pass_count);
                    continue;
                }
                let (output, output_location) =
                    color_graph.output(backbuffer, stages_remaining > 1);
                let input = color_graph.input_texture();
                // Profile skip behaves exactly like an effect with no work.
                let drew = !crate::graphics_diagnostics::family_skipped(
                    crate::graphics_diagnostics::Family::DepthOfField,
                ) && self
                    .draw_depth_of_field_pipeline(
                        device,
                        &output,
                        desc,
                        frame_inputs,
                        &input,
                        dof_image,
                    )
                    .or_else(|error| {
                        // Earlier effects may already have written the ping-pong
                        // chain. Commit that image before unwinding a failed draw.
                        if let Err(fallback_error) = color_graph.finish(device, backbuffer) {
                            log::warn!("[DOF] Could not restore phase color: {fallback_error}");
                        }
                        Err(error)
                    })?;
                color_graph.commit(output_location, drew);
                if drew {
                    crate::graphics_diagnostics::note_family_draw(
                        crate::graphics_diagnostics::Family::DepthOfField,
                    );
                }
                // A profile-skipped stage consumes its predicted slot so the last real
                // stage still writes the engine target instead of a fallback commit.
                stages_remaining = stages_remaining.saturating_sub(1);
                pass_index = pass_index.saturating_add(source_pass_count);
                continue;
            }

            if source.embedded_effect_kind() == Some(EmbeddedEffectKind::MotionBlur) {
                if !motion_blur_allowed {
                    // First-person motion blur is absent from this graph, not
                    // a dynamically failed writer. Keeping both counters
                    // unchanged makes the preceding active effect select RT0
                    // directly and preserves external-pass indices.
                    continue;
                }
                let source_pass_count = source.pass_count.max(1);
                let (output, output_location) =
                    color_graph.output(backbuffer, stages_remaining > 1);
                let input = color_graph.input_texture();
                // Profile skip behaves exactly like an effect with no work.
                let drew = !crate::graphics_diagnostics::family_skipped(
                    crate::graphics_diagnostics::Family::MotionBlur,
                ) && self.draw_motion_blur_pipeline(
                    device,
                    &output,
                    desc,
                    frame_inputs,
                    &input,
                )?;
                color_graph.commit(output_location, drew);
                // A profile-skipped stage consumes its predicted slot so the last real
                // stage still writes the engine target instead of a fallback commit.
                let motion_blur_skipped = crate::graphics_diagnostics::family_skipped(
                    crate::graphics_diagnostics::Family::MotionBlur,
                );
                if drew || motion_blur_skipped {
                    stages_remaining = stages_remaining.saturating_sub(1);
                }
                if drew {
                    crate::graphics_diagnostics::note_family_draw(
                        crate::graphics_diagnostics::Family::MotionBlur,
                    );
                }
                pass_index = pass_index.saturating_add(source_pass_count);
                continue;
            }

            if matches!(
                source.embedded_effect_kind(),
                Some(
                    EmbeddedEffectKind::FastFxaa
                        | EmbeddedEffectKind::Nfaa
                        | EmbeddedEffectKind::Axaa
                        | EmbeddedEffectKind::Dlaa
                        | EmbeddedEffectKind::Smaa
                )
            ) {
                let (output, output_location) =
                    color_graph.output(backbuffer, stages_remaining > 1);
                let input = color_graph.input_texture();
                // Profile skip behaves exactly like an effect with no work.
                let drew = !crate::graphics_diagnostics::family_skipped(
                    crate::graphics_diagnostics::Family::AntiAliasing,
                ) && self
                    .draw_anti_aliasing_pipeline(device, &output, desc, &input, source)?;
                color_graph.commit(output_location, drew);
                if drew {
                    crate::graphics_diagnostics::note_family_draw(
                        crate::graphics_diagnostics::Family::AntiAliasing,
                    );
                    let variant_counter = match source.embedded_effect_kind() {
                        Some(EmbeddedEffectKind::FastFxaa) => {
                            crate::graphics_diagnostics::Counter::AaFastFxaa
                        }
                        Some(EmbeddedEffectKind::Nfaa) => {
                            crate::graphics_diagnostics::Counter::AaNfaa
                        }
                        Some(EmbeddedEffectKind::Axaa) => {
                            crate::graphics_diagnostics::Counter::AaAxaa
                        }
                        Some(EmbeddedEffectKind::Dlaa) => {
                            crate::graphics_diagnostics::Counter::AaDlaa
                        }
                        _ => crate::graphics_diagnostics::Counter::AaSmaa,
                    };
                    crate::graphics_diagnostics::add(variant_counter, 1);
                }
                // A profile-skipped stage consumes its predicted slot so the last real
                // stage still writes the engine target instead of a fallback commit.
                if drew
                    || crate::graphics_diagnostics::family_skipped(
                        crate::graphics_diagnostics::Family::AntiAliasing,
                    )
                {
                    stages_remaining = stages_remaining.saturating_sub(1);
                }
                pass_index = pass_index.saturating_add(source.pass_count.max(1));
                continue;
            }

            let Some(shader) = self
                .compiled
                .as_ref()
                .and_then(|passes| passes.get(pass_position))
                .and_then(|pass| pass.shader.as_ref())
                .cloned()
            else {
                continue;
            };

            let _gpu = crate::graphics_diagnostics::gpu_span(
                device,
                crate::graphics_diagnostics::GpuPass::ExternalShaders,
            );
            for _ in 0..source.pass_count {
                let (output, output_location) =
                    color_graph.output(backbuffer, stages_remaining > 1);
                let input = color_graph.input_texture();
                self.bind_common_state(device, &output, desc, frame_inputs, &input)?;
                device.set_texture(0, &input)?;
                device.set_pixel_shader(&shader)?;
                device.set_pixel_shader_constant_f(
                    0,
                    &[
                        [
                            desc.Width as f32,
                            desc.Height as f32,
                            1.0 / desc.Width as f32,
                            1.0 / desc.Height as f32,
                        ],
                        [
                            self.frame_index as f32,
                            pass_index as f32,
                            pass_count,
                            depth_available,
                        ],
                        [
                            frame_inputs.camera.near_z,
                            frame_inputs.camera.far_z,
                            frame_inputs.camera.aspect_ratio,
                            frame_inputs.depth.provider_id(),
                        ],
                    ],
                )?;
                if !source.option_constants.is_empty() {
                    device.set_pixel_shader_constant_f(
                        FIRST_OPTION_REGISTER,
                        &source.option_constants,
                    )?;
                }
                device.set_pixel_shader_constant_f(
                    ENVIRONMENT_REGISTER,
                    &[[
                        frame_inputs.environment.fog_start,
                        frame_inputs.environment.fog_end,
                        frame_inputs.environment.fog_power,
                        frame_inputs.environment.fog_available_f32(),
                    ]],
                )?;
                device.set_pixel_shader_constant_f(
                    SUN_REGISTER,
                    &[[
                        frame_inputs.sun.screen_x,
                        frame_inputs.sun.screen_y,
                        frame_inputs.sun.available_f32(),
                        frame_inputs.sun.daylight,
                    ]],
                )?;
                bind_depth_contract_constants(device, frame_inputs)?;

                log::trace!(
                    "[SHADERS] Drawing '{}' screen pass '{}'",
                    phase.label(),
                    source.name
                );
                unsafe {
                    crate::render_state::draw_fullscreen_quad(device, &quad)?;
                }
                color_graph.commit(output_location, true);
                stages_remaining = stages_remaining.saturating_sub(1);
                pass_index += 1;
            }
        }

        color_graph.finish(device, backbuffer)
    }

    pub(super) fn draw_ambient_occlusion_pipeline(
        &mut self,
        device: &Device9Ref<'_>,
        output: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &backend::FrameInputs,
        scene_color: &Texture9,
        fast_source: Option<&ScreenShaderSource>,
        contact_source: Option<&ScreenShaderSource>,
    ) -> Direct3DResult<bool> {
        let _span =
            crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::AoPipeline);
        if !ambient_occlusion::should_draw(frame_inputs, fast_source, contact_source) {
            if !ambient_occlusion::family_selected(fast_source, contact_source)
                && let Some(effect) = self.ambient_occlusion.as_mut()
            {
                effect.reset_history();
            }
            return Ok(false);
        }
        if self.ambient_occlusion.is_none() {
            let Some(effect) = ambient_occlusion::AmbientOcclusionEffect::create(device)? else {
                return Ok(false);
            };
            self.ambient_occlusion = Some(effect);
            log::info!("[AO] Engine-side pipeline initialized");
        }

        let Some(effect) = self.ambient_occlusion.as_mut() else {
            return Ok(false);
        };
        let _gpu = crate::graphics_diagnostics::gpu_span(
            device,
            crate::graphics_diagnostics::GpuPass::AmbientOcclusion,
        );
        effect.draw(
            device,
            output,
            desc,
            frame_inputs,
            fast_source,
            contact_source,
            scene_color,
            self.frame_index,
        )?;
        Ok(true)
    }

    fn draw_anti_aliasing_pipeline(
        &mut self,
        device: &Device9Ref<'_>,
        output: &Surface9,
        desc: &D3DSURFACE_DESC,
        scene_color: &Texture9,
        source: &ScreenShaderSource,
    ) -> Direct3DResult<bool> {
        let _span =
            crate::graphics_diagnostics::span(crate::graphics_diagnostics::Interval::AaPipeline);
        if self.anti_aliasing.is_none() {
            let Some(effect) = anti_aliasing::AntiAliasingEffect::create(device)? else {
                return Ok(false);
            };
            self.anti_aliasing = Some(effect);
            log::info!("[AA] Embedded spatial AA pipelines initialized");
        }
        let Some(effect) = self.anti_aliasing.as_mut() else {
            return Ok(false);
        };
        let _gpu = crate::graphics_diagnostics::gpu_span(
            device,
            crate::graphics_diagnostics::GpuPass::SpatialAa,
        );
        effect.draw(device, output, desc, source, scene_color)?;
        Ok(true)
    }

    /// Resolve the same LUT ownership for phase admission and actual drawing.
    /// A selected but missing asset cannot justify a full-resolution color copy.
    fn selected_final_color_lut<'a>(
        catalog: &'a luts::LutCatalog,
        color_grade_source: Option<&ScreenShaderSource>,
    ) -> Option<&'a luts::LutAsset> {
        let index = color_grade_source?.options.iter().find_map(|option| {
            if option.key == "lut_file" {
                match option.value {
                    ShaderOptionValue::Integer(index) => Some(index),
                    _ => None,
                }
            } else {
                None
            }
        })?;
        catalog.selected(index)
    }

    fn draw_final_color_pipeline(
        &mut self,
        device: &Device9Ref<'_>,
        output: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &backend::FrameInputs,
        scene_color: &Texture9,
        bloom_source: Option<&ScreenShaderSource>,
        color_grade_source: Option<&ScreenShaderSource>,
    ) -> Direct3DResult<bool> {
        let _span = crate::graphics_diagnostics::span(
            crate::graphics_diagnostics::Interval::FinalColorPipeline,
        );
        let selected_lut = Self::selected_final_color_lut(&self.color_luts, color_grade_source);
        let work = blooming_hdr::FinalColorWorkPlan::from_sources_with_lut_available(
            bloom_source,
            color_grade_source,
            selected_lut.is_some(),
        );
        let first_person_aa = self.first_person_aa_active(frame_inputs);
        if !work.has_work() && !first_person_aa {
            if let Some(effect) = self.blooming_hdr.as_mut() {
                effect.note_skipped();
            }
            return Ok(false);
        }
        if self.blooming_hdr.is_none() {
            let Some(shaders) = self.final_color_shaders.as_ref() else {
                return Ok(false);
            };
            let render_target_slots = self
                .render_target_slots
                .ok_or_else(|| runtime_error("[SHADERS] Missing D3D render-target capabilities"))?;
            self.blooming_hdr = Some(blooming_hdr::BloomingHdrEffect::create(
                device,
                shaders,
                render_target_slots,
            )?);
            log::info!("[FINAL_COLOR] Bloom/color-grade pipeline initialized");
        }

        let Some(effect) = self.blooming_hdr.as_mut() else {
            return Ok(false);
        };
        let timing = self.present_timing.sample();
        let _gpu = crate::graphics_diagnostics::gpu_span(
            device,
            crate::graphics_diagnostics::GpuPass::FinalColor,
        );
        effect.draw(
            device,
            output,
            desc,
            frame_inputs,
            bloom_source,
            color_grade_source,
            selected_lut,
            scene_color,
            self.frame_index,
            timing.seconds,
            timing.continuous,
            first_person_aa,
        )
    }

    // The existing final-color owner supplies the world-TAA companion. Keep
    // its master bypass authoritative and avoid a second resolve when any
    // explicit spatial AA is enabled. No additional render owner is needed.
    pub(super) fn first_person_aa_requested(&self) -> bool {
        let effects = &self.settings.menu_config.embedded_effects;
        effects.temporal_aa.enabled
            && effects.color_grade.enabled
            && effects.color_grade.strength > 1.0e-5
            && !effects.fast_fxaa.enabled
            && !effects.nfaa.enabled
            && !effects.axaa.enabled
            && !effects.dlaa.enabled
            && !effects.smaa.enabled
    }

    fn first_person_aa_active(&self, frame_inputs: &backend::FrameInputs) -> bool {
        self.first_person_aa_requested()
            && frame_inputs.first_person_rendered
            && frame_inputs.depth.first_person_texture.is_some()
    }

    pub(super) fn draw_sunshafts_pipeline(
        &mut self,
        device: &Device9Ref<'_>,
        output: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &backend::FrameInputs,
        scene_color: &Texture9,
        source: &ScreenShaderSource,
    ) -> Direct3DResult<bool> {
        let _span = crate::graphics_diagnostics::span(
            crate::graphics_diagnostics::Interval::SunshaftsPipeline,
        );
        if !sunshafts::should_draw(frame_inputs, source) {
            return Ok(false);
        }
        if self.sunshafts.is_none() {
            let Some(effect) = sunshafts::SunshaftsEffect::create(device)? else {
                return Ok(false);
            };
            self.sunshafts = Some(effect);
            log::info!("[SUNSHAFTS] Engine-side pipeline initialized");
        }

        let Some(effect) = self.sunshafts.as_mut() else {
            return Ok(false);
        };
        let _gpu = crate::graphics_diagnostics::gpu_span(
            device,
            crate::graphics_diagnostics::GpuPass::Sunshafts,
        );
        effect.draw(
            device,
            output,
            desc,
            frame_inputs,
            source,
            scene_color,
            self.frame_index,
        )
    }

    pub(super) fn draw_depth_of_field_pipeline(
        &mut self,
        device: &Device9Ref<'_>,
        output: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &backend::FrameInputs,
        scene_color: &Texture9,
        dof_image: depth_of_field::DofImage,
    ) -> Direct3DResult<bool> {
        let _span = crate::graphics_diagnostics::span(
            crate::graphics_diagnostics::Interval::DepthOfFieldPipeline,
        );
        let config = self.settings.menu_config.embedded_effects.depth_of_field;
        let native_dof_active = self.native_dof_active_this_frame;
        if !depth_of_field::should_draw(frame_inputs, config, native_dof_active) {
            if let Some(effect) = self.depth_of_field.as_mut() {
                effect.note_skipped(config, native_dof_active);
            }
            return Ok(false);
        }
        if self.depth_of_field.is_none() {
            if !self.dof_creation.can_create(self.render_epoch) {
                return Ok(false);
            }
            match depth_of_field::DepthOfFieldEffect::create(device) {
                Ok(Some(effect)) => {
                    self.depth_of_field = Some(effect);
                    log::info!("[DOF] Engine-side pipeline initialized");
                }
                Ok(None) => return Ok(false),
                Err(depth_of_field::DofCreationError::Unsupported) => {
                    self.dof_creation = DofCreationStatus::Unsupported;
                    log::warn!("[DOF] Required shader or render-target capability unavailable");
                    return Ok(false);
                }
                Err(depth_of_field::DofCreationError::Device(error)) => {
                    self.dof_creation =
                        DofCreationStatus::RetryAt(self.render_epoch.wrapping_add(60) as u8);
                    log::warn!("[DOF] Device setup failed, will retry: {error}");
                    return Ok(false);
                }
            }
        }

        let timing = self.present_timing.sample();
        let render_epoch = self.render_epoch;
        let Some(effect) = self.depth_of_field.as_mut() else {
            return Ok(false);
        };
        // SAFETY: DOF runs only in the serialized FNV scene-post callback.
        // The current epoch records completion of native first-person drawing.
        let viewmodel_focus = if frame_inputs.first_person_rendered
            && frame_inputs.depth.provider == backend::DepthProvider::FalloutNewVegas
        {
            match unsafe { backend::fnv_first_person_aiming() } {
                Some(true) => depth_of_field::ViewmodelFocus::Aiming,
                Some(false) => depth_of_field::ViewmodelFocus::Unprotected,
                None => depth_of_field::ViewmodelFocus::Protected,
            }
        } else {
            depth_of_field::ViewmodelFocus::Unprotected
        };
        let _gpu = crate::graphics_diagnostics::gpu_span(
            device,
            crate::graphics_diagnostics::GpuPass::DepthOfField,
        );
        effect.draw(
            device,
            output,
            desc,
            frame_inputs,
            config,
            scene_color,
            render_epoch,
            timing.seconds,
            timing.continuous,
            native_dof_active,
            viewmodel_focus,
            dof_image,
        )
    }

    pub(super) fn draw_motion_blur_pipeline(
        &mut self,
        device: &Device9Ref<'_>,
        output: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &backend::FrameInputs,
        scene_color: &Texture9,
    ) -> Direct3DResult<bool> {
        let _span = crate::graphics_diagnostics::span(
            crate::graphics_diagnostics::Interval::MotionBlurPipeline,
        );
        let Some(frame) = self.prepared_motion_blur_frame.take() else {
            return Ok(false);
        };
        self.draw_motion_blur_frame(device, output, desc, frame_inputs, scene_color, frame)
    }

    pub(super) fn draw_motion_blur_frame(
        &mut self,
        device: &Device9Ref<'_>,
        output: &Surface9,
        desc: &D3DSURFACE_DESC,
        frame_inputs: &backend::FrameInputs,
        scene_color: &Texture9,
        frame: motion_blur::PreparedMotionBlurFrame,
    ) -> Direct3DResult<bool> {
        if self.motion_blur_creation_failed {
            return Ok(false);
        }
        if self.motion_blur.is_none() {
            match motion_blur::MotionBlurEffect::create(device) {
                Ok(Some(effect)) => {
                    self.motion_blur = Some(effect);
                    log::info!("[MOTION_BLUR] Camera reprojection pipeline initialized");
                }
                Ok(None) => return Ok(false),
                Err(err) => {
                    self.motion_blur_creation_failed = true;
                    return Err(err);
                }
            }
        }

        let Some(effect) = self.motion_blur.as_ref() else {
            return Ok(false);
        };
        let requires_color_copy = effect.requires_color_copy(desc, frame);
        let Some(effect) = self.motion_blur.as_mut() else {
            return Ok(false);
        };
        let _gpu = crate::graphics_diagnostics::gpu_span(
            device,
            crate::graphics_diagnostics::GpuPass::MotionBlur,
        );
        effect.draw(
            device,
            output,
            desc,
            frame_inputs,
            requires_color_copy.then_some(scene_color),
            frame,
        )?;
        Ok(requires_color_copy)
    }

    pub(super) fn log_frame_input_state(&mut self, frame_inputs: &backend::FrameInputs) {
        let depth_available = frame_inputs.depth.is_available();
        let fog_available = frame_inputs.environment.fog_available;
        let sun_available = frame_inputs.sun.available;
        if self.last_depth_available == Some(depth_available)
            && self.last_fog_available == Some(fog_available)
            && self.last_sun_available == Some(sun_available)
        {
            return;
        }

        self.last_depth_available = Some(depth_available);
        self.last_fog_available = Some(fog_available);
        self.last_sun_available = Some(sun_available);
        log::debug!(
            "[SHADERS] Frame inputs: depth={} (provider={}, epoch={}, near={:.3}, far={:.3}), fog={} (rgb={:.4},{:.4},{:.4}, start={:.3}, end={:.3}, power={:.3}), sun={} (uv={:.3},{:.3}, daylight={:.3})",
            if depth_available {
                "available"
            } else {
                "missing"
            },
            frame_inputs.depth.provider_id(),
            frame_inputs.depth.capture_epoch,
            frame_inputs.camera.near_z,
            frame_inputs.camera.far_z,
            if fog_available {
                "available"
            } else {
                "missing"
            },
            frame_inputs.environment.fog_color[0],
            frame_inputs.environment.fog_color[1],
            frame_inputs.environment.fog_color[2],
            frame_inputs.environment.fog_start,
            frame_inputs.environment.fog_end,
            frame_inputs.environment.fog_power,
            if sun_available {
                "available"
            } else {
                "missing"
            },
            frame_inputs.sun.screen_x,
            frame_inputs.sun.screen_y,
            frame_inputs.sun.daylight
        );
    }

    pub(super) fn current_depth_frame(&self) -> DepthFrame {
        let provider = self.settings.depth_provider;
        backend::depth_frame(provider)
    }
}
