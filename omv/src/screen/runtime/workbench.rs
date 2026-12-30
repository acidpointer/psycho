//! Apply workbench actions and publish settings through the existing runtime boundaries.

use super::*;

impl ScreenShaderRuntime {
    fn ensure_gpu_diagnostics_profile(&mut self) {
        if self.gpu_diagnostics.is_some() || self.device_ptr == 0 {
            return;
        }

        // Hardware detection must start from Fallout's live device: adapter
        // zero is not necessarily the rendering GPU on hybrid systems or
        // under DXVK device filtering. This one-time query runs only after the
        // Diagnostics tab becomes active, never in an ordinary Present.
        let Some(device) = (unsafe { Device9Ref::from_raw_void(self.device_ptr as *mut c_void) })
        else {
            return;
        };
        self.gpu_diagnostics = Some(
            libpsycho::hardware::d3d9_device_profile_report(&device)
                .map_err(|error| error.to_string()),
        );
    }

    pub(super) fn draw_menu(&mut self) -> Direct3DResult<()> {
        let diagnostics_active = diagnostics_should_be_active(
            true,
            IMGUI_READY.load(Ordering::Acquire),
            self.active_menu_tab,
            self.menu_diagnostics_visible,
        );
        set_menu_diagnostics_active(diagnostics_active);
        if diagnostics_active {
            self.ensure_gpu_diagnostics_profile();
        }

        // Capture only this machine-level feature before ImGui mutates the
        // working configuration. A change-specific snapshot lets us emit one
        // useful publication record without logging unrelated slider edits.
        let mut native_shadows = crate::effects::shadows::runtime_config();
        let shadow_settings_before = native_shadows;
        let gpu_diagnostics = self.gpu_diagnostics.as_ref();
        let Some(imgui) = self.imgui.as_mut() else {
            return Ok(());
        };
        if self.imgui_needs_device_objects && imgui.create_device_objects() {
            self.imgui_needs_device_objects = false;
        }

        let menu_frame = {
            let frame_pacing = if diagnostics_active {
                self.frame_pacing.snapshot_for_ui()
            } else {
                FramePacingSnapshot::default()
            };
            let feature_status = EngineFeatureStatus {
                pbr: pbr::runtime_status(),
                sky: sky::runtime_status(),
                depth: backend::depth_resolve_status(self.settings.depth_provider),
            };
            let mut ui = imgui.new_frame(true);
            draw_shader_menu(
                &mut ui,
                &mut self.settings.menu_config,
                &mut native_shadows,
                &mut self.sources,
                &mut self.preset_ui,
                &mut self.active_menu_tab,
                &mut self.selected_menu_item,
                &mut self.menu_sidebar_width,
                &frame_pacing,
                feature_status,
                gpu_diagnostics,
                MenuPersistenceView {
                    external_change: self.current_look_autosave.has_external_change(),
                    reloading: self.current_look_autosave.is_reloading(),
                    error: self.menu_config_error.as_deref(),
                },
            )
        };

        self.menu_diagnostics_visible = menu_frame.diagnostics_visible;
        set_menu_diagnostics_active(diagnostics_should_be_active(
            true,
            IMGUI_READY.load(Ordering::Acquire),
            self.active_menu_tab,
            self.menu_diagnostics_visible,
        ));
        imgui.render();
        self.apply_menu_frame(menu_frame, shadow_settings_before, native_shadows);
        Ok(())
    }

    /// Commit the native workbench result at the same serialized Present
    /// boundary used by drawing. Offline UI tests execute this exact handler.
    pub(super) fn apply_menu_frame(
        &mut self,
        menu_frame: MenuFrameResult,
        shadow_settings_before: crate::config::NativeShadowsConfig,
        native_shadows: crate::config::NativeShadowsConfig,
    ) {
        if menu_frame.close_requested {
            close_menu();
        }
        if self.current_look_autosave.is_reloading() {
            return;
        }
        if let Some(msaa) = menu_frame.msaa {
            // Native admission runs after teardown. This edit needs no shader
            // preparation, schedule rebuild or creative preset update.
            msaa.request();
            self.current_look_autosave.note_change(Instant::now());
        }
        if menu_frame.changed {
            self.menu_config_error = None;
            self.apply_menu_config_change();
            if shadow_settings_before != native_shadows {
                crate::effects::shadows::configure_runtime_options(
                    crate::effects::shadows::NativeShadowsSettings::from(native_shadows),
                );
                log_shadow_menu_settings(
                    native_shadows,
                    self.settings.menu_config.screen_space_shaders,
                );
            }
            self.current_look_autosave.note_change(Instant::now());
            self.refresh_active_preset_status();
        }
        match menu_frame.action {
            MenuAction::None => {}
            MenuAction::ReloadFiles => self.reload_current_look_from_disk(),
            MenuAction::KeepCurrentLook => self.keep_current_look_over_external_files(),
            MenuAction::RefreshPresets => self.refresh_presets(),
            MenuAction::CreatePreset => self.create_preset_from_current(),
            MenuAction::PublishPresetVersion => self.publish_active_preset_version(),
            MenuAction::ActivatePreset(index) => self.activate_preset(index),
        }
    }

    pub(super) fn draw_pbr_preparation(
        &mut self,
        status: pbr::PbrPreparationStatus,
    ) -> Direct3DResult<()> {
        let Some(imgui) = self.imgui.as_mut() else {
            return Ok(());
        };
        if self.imgui_needs_device_objects && imgui.create_device_objects() {
            self.imgui_needs_device_objects = false;
        }

        {
            let mut ui = imgui.new_frame(false);
            draw_pbr_preparation_window(&mut ui, status);
        }
        imgui.render();
        Ok(())
    }

    pub(super) fn apply_menu_config_change(&mut self) {
        let master_enabled = self.settings.menu_config.screen_space_shaders;
        service_enabled_effect_preparation(self.settings.menu_config);
        // Menu edits mutate source enablement, phases, and pass counts in
        // place. Rebuild the immutable schedule without recreating unchanged
        // device shaders; source-file discovery still invalidates both.
        self.rebuild_execution_plan();
        crate::lifecycle::publish_effects_enabled(master_enabled);
        let requested_provider =
            DepthProvider::from_config(self.settings.menu_config.depth_provider);
        let provider_changed = requested_provider != self.settings.depth_provider;
        match backend::switch_depth_provider(requested_provider) {
            Ok(_) => {
                self.settings.depth_provider = requested_provider;
                if provider_changed {
                    // An explicit successful menu selection supersedes any
                    // request retained from a startup-only compatibility
                    // fallback and may be persisted normally.
                    self.startup_depth_provider_request = None;
                }
            }
            Err(reason) => {
                // Keep configuration and the physical producer identical.
                // Persisting a rejected selection would make the next launch
                // fail before hooks are installed and would conceal that the
                // previous provider is still active.
                self.settings.menu_config.depth_provider = self.settings.depth_provider.config();
                self.menu_config_error = Some(format!(
                    "Depth provider switch rejected: {reason}. The previous provider remains active."
                ));
                log::warn!(
                    "[FNV] Depth producer switch to {} rejected: {reason}",
                    requested_provider.label()
                );
            }
        }
        self.settings.menu_toggle_key =
            sanitize_menu_toggle_key(self.settings.menu_config.menu_toggle_key);
        self.settings.menu_config.menu_toggle_key = self.settings.menu_toggle_key;
        self.settings.shader_scan_interval_ms = self.settings.menu_config.shader_scan_interval_ms;
        if let Some(scanner) = self.asset_scanner.as_ref() {
            scanner.reconfigure(self.settings.shader_scan_interval_ms, master_enabled);
        }
        MENU_TOGGLE_KEY.store(self.settings.menu_toggle_key, Ordering::Release);
        update_temporal_present_services_needed(&self.settings.menu_config);
        if !adaptive_tone_timing_needed(&self.settings.menu_config)
            && let Some(effect) = self.blooming_hdr.as_mut()
        {
            effect.note_skipped();
        }
        crate::fnv_world_pipeline::publish_config(self.settings.menu_config);
        self.publish_fnv_scene_requirements();
        pbr::configure_runtime_options(
            pbr::NativePbrSettings::from(self.settings.menu_config.native_pbr)
                .with_master_enabled(master_enabled),
        );
        sky::configure_runtime_options(
            sky::NativeSkySettings::from(self.settings.menu_config.native_sky)
                .with_master_enabled(master_enabled),
        );
        if !master_enabled {
            // Keep the ImGui owner alive so the same menu can re-enable OMV.
            // All visual default-pool and managed shader resources are
            // disposable and are recreated lazily on the next enabled frame.
            self.release_visual_resources();
            crate::fnv_world_pipeline::request_visual_resource_release();
        } else if !self
            .settings
            .menu_config
            .embedded_effects
            .depth_of_field
            .enabled
        {
            self.depth_of_field = None;
            self.dof_creation = DofCreationStatus::Pending;
        }
        let motion_blur = self.settings.menu_config.embedded_effects.motion_blur;
        if !master_enabled
            || !motion_blur.enabled
            || motion_blur.shutter_angle <= f32::EPSILON
            || motion_blur.max_blur_pixels <= f32::EPSILON
        {
            self.motion_blur = None;
            self.motion_blur_creation_failed = false;
            self.motion_blur_temporal.reset();
            self.prepared_motion_blur_frame = None;
            self.first_person_motion_blur_target = 0;
        }
    }

    pub(super) fn record_active_preset_state(&mut self) {
        self.preset_ui.session().state_dirty = true;
    }

    pub(super) fn service_active_preset_state(&mut self) {
        if self.current_look_autosave.is_settled() {
            self.preset_ui.service_active_preset_state();
        }
    }

    pub(super) fn refresh_active_preset_status(&mut self) {
        self.preset_ui.refresh_active_preset_status(
            &self.settings.menu_config,
            &self.sources,
            &self.color_luts,
        );
    }

    pub(super) fn refresh_presets(&mut self) {
        if let Some(scanner) = self.asset_scanner.as_ref() {
            scanner.request_scan();
        }
        self.preset_ui.refresh_presets();
    }

    pub(super) fn create_preset_from_current(&mut self) {
        self.preset_ui.create_preset_from_current(
            &mut self.settings.menu_config,
            &self.sources,
            &self.color_luts,
        );
    }

    pub(super) fn publish_active_preset_version(&mut self) {
        self.preset_ui.publish_active_preset_version(
            &mut self.settings.menu_config,
            &self.sources,
            &self.color_luts,
        );
    }

    pub(super) fn activate_preset(&mut self, index: usize) {
        let Some(activation) = self.preset_ui.prepare_activation(index) else {
            return;
        };
        let result = activation.document.apply(
            &mut self.settings.menu_config,
            &mut self.sources,
            &self.color_luts,
        );
        match result {
            Ok(()) => {
                if activation.document.is_default_family() {
                    // Explicit default activation also ends local debugging.
                    // Shared presets keep these machine/session preferences.
                    self.settings.menu_config.debug_log = false;
                    self.settings.menu_config.native_pbr.debug_log_draws = false;
                    let mut shadows = crate::effects::shadows::runtime_config();
                    if shadows.debug_logging {
                        shadows.debug_logging = false;
                        crate::effects::shadows::configure_runtime_options(shadows.into());
                    }
                    if crate::graphics_diagnostics::profiler_active() {
                        crate::graphics_diagnostics::set_profiler_active(false);
                    }
                    log::set_max_level(log::LevelFilter::Info);
                }
                let external_sources = self
                    .sources
                    .iter()
                    .filter(|source| source.is_external_file())
                    .cloned()
                    .collect();
                let (lut_names, lut_ids) = self.color_luts.choices();
                self.sources = shaders::merge_embedded_sources_with_luts_and_adaptive(
                    &self.settings.menu_config.embedded_effects,
                    &self.settings.menu_config.adaptive_tone,
                    &lut_names,
                    &lut_ids,
                    external_sources,
                );
                self.invalidate_compiled_shaders();
                self.apply_menu_config_change();
                // A preset is a template copied into the Current Look. Its
                // file is never mounted as a live layer and activation does
                // not require a separate user-facing save step.
                self.current_look_autosave
                    .note_immediate_change(Instant::now());
                self.preset_ui.finish_activation(activation);
                self.menu_config_error = None;
            }
            Err(err) => self.preset_ui.activation_failed(&err),
        }
    }
}
