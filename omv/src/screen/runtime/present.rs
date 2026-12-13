//! Apply final-image-space work at Present and restore the captured device state.

use super::*;

impl ScreenShaderRuntime {
    pub(super) unsafe fn apply_present_frame(
        &mut self,
        device_ptr: *mut c_void,
        hwnd_hint: *mut c_void,
        loading_screen: bool,
    ) -> Direct3DResult<()> {
        self.poll_asset_scanner();
        self.poll_preset_service();
        self.service_current_look();

        let Some(device) = (unsafe { Device9Ref::from_raw_void(device_ptr) }) else {
            return Ok(());
        };

        if self.device_ptr != device_ptr as usize {
            self.release_for_new_device();
            self.device_ptr = device_ptr as usize;
        }

        if self.settings.menu_config.screen_space_shaders {
            let effects = &self.settings.menu_config.embedded_effects;
            if self.final_color_shaders.is_none()
                && (effects.blooming_hdr.enabled || effects.color_grade.enabled)
            {
                #[cfg(test)]
                {
                    self.present_catalog_queries += 1;
                }
                self.final_color_shaders = blooming_hdr::prepared_bytecode();
            }
            if self.settings.menu_config.native_pbr.enabled {
                pbr::service_present_frame();
            }
            if self
                .settings
                .menu_config
                .embedded_effects
                .depth_of_field
                .enabled
            {
                depth_of_field::service_present_frame();
            }
            let motion_blur_config = self.settings.menu_config.embedded_effects.motion_blur;
            if motion_blur_config.enabled && motion_blur_config.shutter_angle > f32::EPSILON {
                motion_blur::service_present_frame();
            }
        }

        self.ensure_imgui(&device, hwnd_hint);

        let menu_open = MENU_OPEN.load(Ordering::Acquire);
        if menu_open {
            // Marks sampled frames whose present servicing included menu
            // drawing, so perf summaries can be interpreted accordingly.
            crate::graphics_diagnostics::add(crate::graphics_diagnostics::Counter::MenuFrame, 1);
        }
        // Status scans the template catalog and reads device resource counts.
        // Only the closed-menu preparation overlay consumes this snapshot.
        let preparation_overlay = (!menu_open
            && self.imgui.is_some()
            && self.settings.menu_config.screen_space_shaders
            && self.settings.menu_config.native_pbr.enabled)
            .then(|| {
                #[cfg(test)]
                {
                    self.present_catalog_queries += 1;
                }
                pbr::preparation_status()
            })
            .filter(|status| status.active());
        // xNVSE reports loading-screen presentation explicitly. FinalImageSpace
        // is a gameplay fallback when no depth-stage route exists, so applying
        // it to a loading screen would reuse scene assumptions across an
        // unrelated engine target. Menu/resource servicing remains allowed.
        let can_apply_at_present =
            !loading_screen && self.settings.depth_provider == DepthProvider::None;
        let has_shader_work = can_apply_at_present
            && !self.applied_phases.is_applied(ShaderPhase::FinalImageSpace)
            && self.has_enabled_shader_for_phase(ShaderPhase::FinalImageSpace);
        if !menu_open && !has_shader_work && preparation_overlay.is_none() {
            return Ok(());
        }

        if has_shader_work {
            self.ensure_shaders(&device);
        }

        let has_drawable_shader = self.has_drawable_shader();
        if !menu_open && !has_drawable_shader && preparation_overlay.is_none() {
            return Ok(());
        }

        // Scene metadata belongs to optional effect work. Preserve its error
        // for the caller, but never let it bypass the configuration overlay.
        let shader_target = (|| -> Direct3DResult<_> {
            if has_shader_work && has_drawable_shader {
                let backbuffer = match device.back_buffer(0, 0) {
                    Ok(backbuffer) => backbuffer,
                    Err(err) => {
                        self.release_default_pool_resources();
                        return Err(err);
                    }
                };
                let desc = backbuffer.desc()?;
                if desc.Width == 0 || desc.Height == 0 {
                    return Ok(None);
                }
                let image = backend::fnv_image_space_viewport(backbuffer.as_raw().cast(), &desc)
                    .map_err(runtime_error)?;
                let image_desc = image_description(&desc, &image);
                let frame_inputs =
                    self.build_frame_inputs(&image_desc, ShaderPhase::FinalImageSpace);
                if self.phase_has_applicable_work(
                    ShaderPhase::FinalImageSpace,
                    &image_desc,
                    &frame_inputs,
                ) {
                    Ok(Some((backbuffer, desc, frame_inputs, image)))
                } else {
                    self.maintain_rejected_phase_state(ShaderPhase::FinalImageSpace, &frame_inputs);
                    Ok(None)
                }
            } else {
                Ok(None)
            }
        })();

        if !menu_open && preparation_overlay.is_none() && shader_target.is_err() {
            // With no overlay to service, retain the cheap failed-preflight
            // exit instead of capturing state for an empty transaction.
            return shader_target.map(|_| ());
        }
        if matches!(shader_target, Ok(None)) && !menu_open && preparation_overlay.is_none() {
            if has_shader_work {
                self.applied_phases
                    .mark_applied(ShaderPhase::FinalImageSpace);
            }
            return Ok(());
        }

        let render_target_slots = self.render_target_slots(&device)?;
        self.with_present_state(&device, |runtime| {
            let draw_result = match shader_target {
                Ok(Some((backbuffer, desc, frame_inputs, image))) => render_target_slots
                    .prepare_target_change(&device)
                    .and_then(|()| {
                        device.set_viewport(&image)?;
                        runtime.draw_passes(
                            &device,
                            &backbuffer,
                            &desc,
                            ShaderPhase::FinalImageSpace,
                            &frame_inputs,
                        )
                    }),
                Ok(None) => Ok(()),
                Err(err) => Err(err),
            };
            let menu_result = if menu_open || preparation_overlay.is_some() {
                // ImGui sets draw state and its viewport, but does not bind
                // RT0. A cropped graph commits by StretchRect and can leave
                // its scratch attachment bound. UI always owns the swapchain,
                // independent of depth availability and the last effect target.
                (|| {
                    let backbuffer = device.back_buffer(0, 0)?;
                    render_target_slots.prepare_target_change(&device)?;
                    device.set_render_target(0, &backbuffer)?;
                    if let Some(pbr_preparation) = preparation_overlay {
                        runtime.draw_pbr_preparation(pbr_preparation)
                    } else {
                        runtime.draw_menu()
                    }
                })()
            } else {
                Ok(())
            };
            draw_result.and(menu_result)
        })?;
        if has_shader_work {
            self.applied_phases
                .mark_applied(ShaderPhase::FinalImageSpace);
        }

        Ok(())
    }

    /// Execute presentation drawing and menu resource retirement inside the
    /// same native-state transaction. Only the serialized render thread calls
    /// this; state restoration runs even when drawing returns an error.
    pub(super) fn with_present_state(
        &mut self,
        device: &Device9Ref<'_>,
        draw: impl FnOnce(&mut Self) -> Direct3DResult<()>,
    ) -> Direct3DResult<()> {
        let slots = self.render_target_slots(device)?;
        let attachments = RenderAttachments::capture(device, slots)?;
        let state = crate::render_state::capture_screen_transaction(device)?;
        let result = draw(self);
        crate::render_state::finish_screen_transaction(device, &attachments, result, &state)
    }
}
