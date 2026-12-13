//! Apply effects and capture color at their native world and image-space boundaries.

use super::*;

impl ScreenShaderRuntime {
    pub(super) unsafe fn apply_first_person_motion_blur_after_world(
        &mut self,
        device_ptr: *mut c_void,
        expected_target: usize,
    ) -> Direct3DResult<FirstPersonMotionBlurOutcome> {
        let config = self.settings.menu_config.embedded_effects.motion_blur;
        if !self.first_person_motion_blur_admitted()
            || backend::fnv_third_person_view() != Some(false)
            || expected_target == 0
        {
            return Ok(FirstPersonMotionBlurOutcome::Rejected);
        }
        if self.first_person_motion_blur_target != 0 {
            return Ok(FirstPersonMotionBlurOutcome::Rejected);
        }

        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Ok(FirstPersonMotionBlurOutcome::Rejected);
        };
        if self.device_ptr != device_ptr as usize {
            self.release_for_new_device();
            self.device_ptr = device_ptr as usize;
        }
        let render_target = match device.render_target(0) {
            Ok(render_target) => render_target,
            Err(err) => {
                self.release_default_pool_resources();
                return Err(err);
            }
        };
        if render_target.as_raw() as usize != expected_target {
            return Ok(FirstPersonMotionBlurOutcome::Rejected);
        }
        let desc = render_target.desc()?;
        if desc.Width == 0 || desc.Height == 0 {
            return Ok(FirstPersonMotionBlurOutcome::Rejected);
        }

        let frame_inputs = self.build_first_person_motion_blur_inputs(&desc);
        if !frame_inputs.depth.is_available()
            || frame_inputs.depth.world_projection.reversed_depth.is_none()
        {
            // Depth publication is separately nonblocking. The exact
            // RenderFirstPerson-entry retry is allowed to ask that producer
            // once more; no other missing input can become valid safely.
            return Ok(FirstPersonMotionBlurOutcome::Retryable);
        }
        if !motion_blur::should_prepare(&frame_inputs, config) {
            self.motion_blur_temporal.reset();
            self.consume_first_person_motion_blur(expected_target);
            return Ok(FirstPersonMotionBlurOutcome::Consumed);
        }

        let prepared = self.motion_blur_temporal.prepare_frame(
            &desc,
            &frame_inputs,
            config,
            motion_blur::MotionBlurView::FirstPersonWorld,
        );
        // Temporal preflight is the consumption point. First, stationary,
        // cut, and below-threshold frames intentionally perform no GPU work,
        // but must not get a second temporal sample at the retry boundary.
        self.consume_first_person_motion_blur(expected_target);
        let Some(frame) = prepared else {
            return Ok(FirstPersonMotionBlurOutcome::Consumed);
        };
        if self.motion_blur_creation_failed || !motion_blur::preparation_ready() {
            return Ok(FirstPersonMotionBlurOutcome::Consumed);
        }
        if self.motion_blur.is_none() {
            match motion_blur::MotionBlurEffect::create(&device) {
                Ok(Some(effect)) => {
                    self.motion_blur = Some(effect);
                    log::info!("[MOTION_BLUR] Camera reprojection pipeline initialized");
                }
                Ok(None) => return Ok(FirstPersonMotionBlurOutcome::Consumed),
                Err(err) => {
                    self.motion_blur_creation_failed = true;
                    return Err(err);
                }
            }
        }
        if crate::graphics_diagnostics::family_skipped(
            crate::graphics_diagnostics::Family::MotionBlur,
        ) {
            // Profile skip after temporal consumption behaves exactly like a
            // frame with no drawable motion blur: no color copy, no draw.
            return Ok(FirstPersonMotionBlurOutcome::Consumed);
        }
        let should_draw = self
            .motion_blur
            .as_ref()
            .is_some_and(|effect| effect.requires_color_copy(&desc, frame));
        if !should_draw {
            return Ok(FirstPersonMotionBlurOutcome::Consumed);
        }

        self.ensure_first_person_motion_blur_color_copy(&device, &desc)?;
        let Some(color_copy) = self.world_color_copy.clone() else {
            return Err(runtime_error(
                "[MOTION_BLUR] Missing color copy at the post-world boundary",
            ));
        };
        let render_target_slots = self.render_target_slots(&device)?;
        let attachments = RenderAttachments::capture(&device, render_target_slots)?;
        let state = crate::render_state::capture_screen_transaction(&device)?;

        let draw_result = (|| {
            // RT0 is already the validated completed-world target. Detach
            // native MRT/depth attachments before the fullscreen transaction,
            // copy the final world color (including early AO), and restore the
            // entire native state before RenderFirstPerson can observe it.
            render_target_slots.prepare_target_change(&device)?;
            self.copy_phase_color_for_sampling(&device, &render_target, &color_copy)?;
            PHASE_INITIAL_COLOR_COPIES.fetch_add(1, Ordering::Relaxed);
            self.draw_motion_blur_frame(
                &device,
                &render_target,
                &desc,
                &frame_inputs,
                color_copy.sampleable(),
                frame,
            )
            .map(|_| ())
        })();

        crate::render_state::finish_screen_transaction(&device, &attachments, draw_result, &state)?;
        crate::graphics_diagnostics::note_family_draw(
            crate::graphics_diagnostics::Family::MotionBlur,
        );
        Ok(FirstPersonMotionBlurOutcome::Consumed)
    }

    pub(super) fn first_person_motion_blur_admitted(&self) -> bool {
        let config = self.settings.menu_config.embedded_effects.motion_blur;
        self.deferred_scene_admission_ready
            && self.settings.menu_config.screen_space_shaders
            && self.settings.depth_provider.supplies_world_depth()
            && motion_blur::requires_depth(config)
            && self.sources.iter().any(|source| {
                source.enabled
                    && source.embedded_effect_kind() == Some(EmbeddedEffectKind::MotionBlur)
            })
    }

    fn consume_first_person_motion_blur(&mut self, target: usize) {
        self.first_person_motion_blur_target = target;
    }

    fn build_first_person_motion_blur_inputs(
        &self,
        desc: &D3DSURFACE_DESC,
    ) -> backend::FrameInputs {
        let depth = self.current_depth_frame();
        let camera = if depth.world_projection.camera.available {
            depth.world_projection.camera
        } else {
            backend::camera_frame(self.settings.depth_provider, desc)
        };
        backend::FrameInputs {
            camera,
            depth,
            third_person_view: Some(false),
            ..backend::FrameInputs::default()
        }
    }

    pub(super) unsafe fn apply_ambient_occlusion_after_world(
        &mut self,
        device_ptr: *mut c_void,
    ) -> Direct3DResult<()> {
        if crate::graphics_diagnostics::family_skipped(
            crate::graphics_diagnostics::Family::AmbientOcclusion,
        ) {
            // Profile skip behaves exactly like AO with no work this frame:
            // the caller's not-applied handling breaks temporal continuity.
            return Ok(());
        }
        if ambient_occlusion_boundary(self.settings.depth_provider)
            != AmbientOcclusionBoundary::AfterWorldBeforeFirstPerson
            || self.ambient_occlusion_after_world_applied
        {
            return Ok(());
        }

        let phase = ShaderPhase::ScenePreImageSpace;
        if !self.sources.iter().any(|source| {
            source.enabled
                && source.phase() == phase
                && matches!(
                    source.embedded_effect_kind(),
                    Some(
                        EmbeddedEffectKind::FastAmbientOcclusion
                            | EmbeddedEffectKind::ContactAmbientOcclusion
                    )
                )
        }) {
            return Ok(());
        }

        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Ok(());
        };
        if self.device_ptr != device_ptr as usize {
            self.release_for_new_device();
            self.device_ptr = device_ptr as usize;
        }
        self.ensure_shaders(&device);
        let Some(phase_plan) = self
            .execution_plan
            .as_ref()
            .map(|plan| plan.phase(phase))
            .cloned()
        else {
            return Ok(());
        };
        let fast_source = phase_plan.fast_ao_source.as_deref();
        let contact_source = phase_plan.contact_ao_source.as_deref();
        if fast_source.is_none() && contact_source.is_none() {
            return Ok(());
        }
        if self.ambient_occlusion.is_none() && !ambient_occlusion::preparation_ready() {
            return Ok(());
        }

        let Some(prepared_target) =
            self.prepare_scene_phase_target(&device, ScenePhaseTarget::CurrentRenderTarget)?
        else {
            return Ok(());
        };
        let desc = *prepared_target.desc();
        let frame_inputs = self.build_frame_inputs(&desc, phase);
        if !ambient_occlusion::should_draw(&frame_inputs, fast_source, contact_source) {
            return Ok(());
        }

        self.ensure_phase_color_copy(&device, &desc, phase)?;
        let Some(color_copy) = self.phase_color_copy(phase).cloned() else {
            return Err(runtime_error(
                "[AO] Missing scene-pre color copy at the post-world boundary",
            ));
        };
        let render_target_slots = self.render_target_slots(&device)?;
        let attachments = RenderAttachments::capture(&device, render_target_slots)?;
        let state = crate::render_state::capture_screen_transaction(&device)?;

        let draw_result = (|| {
            // RenderWorldSceneGraph has returned, so RT0 is the completed
            // world color that the existing world pipeline and capture path
            // have already validated. Drawing there avoids guessing about the
            // BSRenderedTexture argument that RenderFirstPerson activates only
            // after entering its own native target transaction.
            render_target_slots.prepare_target_change(&device)?;
            let render_target = unsafe { prepared_target.bind(&device)? };
            self.copy_phase_color_for_sampling(&device, &render_target, &color_copy)?;
            PHASE_INITIAL_COLOR_COPIES.fetch_add(1, Ordering::Relaxed);
            self.draw_ambient_occlusion_pipeline(
                &device,
                &render_target,
                &desc,
                &frame_inputs,
                color_copy.sampleable(),
                fast_source,
                contact_source,
            )
            .map(|_| ())
        })();

        crate::render_state::finish_screen_transaction(&device, &attachments, draw_result, &state)?;
        self.ambient_occlusion_after_world_applied = true;
        crate::graphics_diagnostics::note_family_draw(
            crate::graphics_diagnostics::Family::AmbientOcclusion,
        );
        if !self.world_only_ao_info_logged {
            log::debug!("[AO] World-only-provider AO is drawing on the active post-world target");
            self.world_only_ao_info_logged = true;
        } else if self.scene_apply_logs < 8 {
            log::debug!("[AO] Applied world-only-provider AO to the active post-world target");
            self.scene_apply_logs += 1;
        }
        Ok(())
    }

    pub(super) unsafe fn apply_scene_phase(
        &mut self,
        device_ptr: *mut c_void,
        phase: ShaderPhase,
        target: ScenePhaseTarget,
    ) -> Direct3DResult<()> {
        if self.applied_phases.is_applied(phase)
            || self.settings.depth_provider == DepthProvider::None
        {
            return Ok(());
        }

        self.poll_asset_scanner();
        if !self.has_enabled_shader_for_phase(phase) {
            return Ok(());
        }

        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Ok(());
        };

        if self.device_ptr != device_ptr as usize {
            self.release_for_new_device();
            self.device_ptr = device_ptr as usize;
        }

        self.ensure_shaders(&device);
        if !self.has_drawable_shader_for_phase(phase) {
            return Ok(());
        }

        let Some(prepared_target) = self.prepare_scene_phase_target(&device, target)? else {
            return Ok(());
        };
        let desc = *prepared_target.desc();
        let image = prepared_target.image_viewport()?;
        let image_desc = image_description(&desc, &image);
        let frame_inputs = self.build_frame_inputs(&image_desc, phase);
        if phase == ShaderPhase::ScenePreImageSpace
            && ambient_occlusion_boundary(self.settings.depth_provider)
                == AmbientOcclusionBoundary::AfterWorldBeforeFirstPerson
            && !self.ambient_occlusion_after_world_applied
        {
            // The post-world callback is nonblocking. If its runtime lock was
            // busy, this later serialized boundary is the first safe place to
            // invalidate history, even when another scene-pre pass will draw.
            self.reset_missed_world_only_ao_history();
        }
        if !self.phase_has_applicable_work(phase, &image_desc, &frame_inputs) {
            self.maintain_rejected_phase_state(phase, &frame_inputs);
            self.applied_phases.mark_applied(phase);
            return Ok(());
        }
        let render_target_slots = self.render_target_slots(&device)?;
        let attachments = RenderAttachments::capture(&device, render_target_slots)?;
        let state = crate::render_state::capture_screen_transaction(&device)?;

        let draw_result = (|| {
            // The engine attachments can differ in size or multisample mode
            // from the rendered-texture source used by scene-pre effects.
            // Detach them before switching RT0; the transaction restores the
            // exact native set even if selection or drawing fails.
            render_target_slots.prepare_target_change(&device)?;
            let render_target = unsafe { prepared_target.bind(&device)? };
            device.set_viewport(&image)?;
            self.draw_passes(&device, &render_target, &desc, phase, &frame_inputs)
        })();

        crate::render_state::finish_screen_transaction(&device, &attachments, draw_result, &state)?;

        self.applied_phases.mark_applied(phase);
        if self.scene_apply_logs < 8 {
            log::debug!(
                "[SHADERS] Applied '{}' screen-space shaders at FNV scene boundary",
                phase.label()
            );
            self.scene_apply_logs += 1;
        }
        Ok(())
    }

    fn prepare_scene_phase_target(
        &mut self,
        device: &Device9Ref<'_>,
        target: ScenePhaseTarget,
    ) -> Direct3DResult<Option<PreparedScenePhaseTarget>> {
        match target {
            ScenePhaseTarget::CurrentRenderTarget => {
                let surface = match device.render_target(0) {
                    Ok(surface) => surface,
                    Err(err) => {
                        self.release_default_pool_resources();
                        return Err(err);
                    }
                };
                let desc = surface.desc()?;
                if desc.Width == 0 || desc.Height == 0 {
                    return Ok(None);
                }
                Ok(Some(PreparedScenePhaseTarget::Current { surface, desc }))
            }
            ScenePhaseTarget::RenderedTextureSource(rendered_texture) => {
                let Some(surface) = backend::rendered_texture_color_surface(
                    self.settings.depth_provider,
                    rendered_texture,
                ) else {
                    self.log_scene_target_skip(
                        "[SHADERS] Scene-pre source rendered texture has no readable color surface",
                    );
                    return Ok(None);
                };

                let desc = unsafe { Surface9::raw_desc(surface)? };
                if desc.Width == 0 || desc.Height == 0 {
                    self.log_scene_target_skip(
                        "[SHADERS] Scene-pre source rendered texture has an empty color surface",
                    );
                    return Ok(None);
                }

                Ok(Some(PreparedScenePhaseTarget::RenderedTexture {
                    surface,
                    desc,
                }))
            }
        }
    }

    fn log_scene_target_skip(&mut self, message: &'static str) {
        if self.scene_target_logs < 8 {
            log::warn!("{message}");
            self.scene_target_logs += 1;
        }
    }

    pub(super) unsafe fn capture_fnv_world_color(
        &mut self,
        device_ptr: *mut c_void,
    ) -> Direct3DResult<()> {
        // Recheck the publication under the runtime lock without rescanning
        // external bytecode on every captured frame.
        if !needs_fnv_world_color_capture() {
            return Ok(());
        }

        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Ok(());
        };

        if self.device_ptr != device_ptr as usize {
            self.release_for_new_device();
            self.device_ptr = device_ptr as usize;
        }

        let render_target = match device.render_target(0) {
            Ok(render_target) => render_target,
            Err(err) => {
                self.release_default_pool_resources();
                return Err(err);
            }
        };
        let desc = render_target.desc()?;
        if desc.Width == 0 || desc.Height == 0 {
            return Ok(());
        }

        self.ensure_world_color_copy(&device, &desc)?;
        let Some(copy) = self.world_color_copy.as_ref() else {
            return Ok(());
        };

        copy.capture(&device, &render_target)?;
        self.world_color_captured_this_frame = true;
        self.world_color_source_target = render_target.as_raw() as usize;
        if self.world_color_capture_logs < 8 {
            log::debug!(
                "[FNV] Captured world color before first-person: {}x{}",
                desc.Width,
                desc.Height
            );
            self.world_color_capture_logs += 1;
        }

        Ok(())
    }
}
