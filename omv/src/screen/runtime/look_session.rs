//! Reconcile asynchronous asset and Current Look updates at the runtime boundary.

use super::*;

impl ScreenShaderRuntime {
    pub(super) fn poll_asset_scanner(&mut self) {
        let Some(scanner) = self.asset_scanner.as_ref() else {
            return;
        };
        let Some(mut snapshot) = scanner.try_take_latest() else {
            return;
        };

        // Preserve live embedded edits that may still be inside the autosave
        // debounce window before rebuilding dynamic source options. Background
        // discoveries are committed in one render tick without file I/O here.
        shaders::sync_embedded_effect_config(
            &self.sources,
            &mut self.settings.menu_config.embedded_effects,
        );
        shaders::sync_adaptive_tone_config(
            &self.sources,
            &mut self.settings.menu_config.adaptive_tone,
        );

        let old_count = self.sources.len();
        let shader_resources_changed = snapshot.shader_generation != self.shader_catalog_generation;
        let lut_resources_changed = snapshot.lut_generation != self.lut_catalog_generation;
        if !shader_resources_changed && !lut_resources_changed {
            return;
        }

        shaders::preserve_external_runtime_config(&self.sources, &mut snapshot.external_sources);
        if lut_resources_changed {
            self.color_luts = snapshot.color_luts;
            self.blooming_hdr = None;
            self.lut_catalog_generation = snapshot.lut_generation;
            log::info!(
                "[LUT] Live LUT catalog: {} file(s)",
                self.color_luts.assets.len()
            );
        }
        if shader_resources_changed {
            self.invalidate_compiled_shaders();
            self.shader_catalog_generation = snapshot.shader_generation;
        }
        let (lut_names, lut_ids) = self.color_luts.choices();
        self.sources = shaders::merge_embedded_sources_with_luts_and_adaptive(
            &self.settings.menu_config.embedded_effects,
            &self.settings.menu_config.adaptive_tone,
            &lut_names,
            &lut_ids,
            snapshot.external_sources,
        );
        self.rebuild_execution_plan();
        if let Some(service) = self.current_look_service.as_ref()
            && let Err(err) = service.track_sources(&self.sources)
        {
            self.menu_config_error = Some(format!(
                "Could not monitor external shader settings: {err:#}"
            ));
        }
        self.publish_fnv_scene_requirements();
        let new_count = self.sources.len();
        if old_count != new_count {
            log::info!("[SHADERS] Live shader list: {new_count} shader(s)");
        }
        self.refresh_active_preset_status();
    }

    pub(super) fn poll_preset_service(&mut self) {
        self.preset_ui.poll_preset_service(
            &self.settings.menu_config,
            &self.sources,
            &self.color_luts,
        );
        self.reconcile_saved_preset_state();
    }

    /// Services the Current Look worker without performing file I/O or waiting
    /// on the render thread.
    ///
    /// Snapshot cloning happens only after the debounce coordinator grants one
    /// revision. This keeps slider drags allocation-free between changes and
    /// prevents a stale worker completion from clearing newer live edits.
    pub(super) fn service_current_look(&mut self) {
        let events = self
            .current_look_service
            .as_ref()
            .map(CurrentLookService::try_take_events)
            .unwrap_or_default();
        for event in events {
            match event {
                CurrentLookEvent::Saved { revision } => {
                    self.current_look_autosave
                        .save_succeeded(revision, Instant::now());
                    self.menu_config_error = None;
                    if !self.current_look_autosave.is_dirty() {
                        self.record_active_preset_state();
                    }
                }
                CurrentLookEvent::Reloaded {
                    menu_config,
                    sources,
                } => {
                    self.settings.menu_config = menu_config;
                    let external_sources = sources
                        .into_iter()
                        .filter(ScreenShaderSource::is_external_file)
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
                    self.current_look_autosave.reload_succeeded();
                    self.refresh_active_preset_status();
                    self.record_active_preset_state();
                    self.menu_config_error = None;
                }
                CurrentLookEvent::ExternalChange { blocked_revision } => {
                    self.current_look_autosave
                        .external_change_detected(blocked_revision);
                }
                CurrentLookEvent::Error { operation, message } => match operation {
                    CurrentLookOperation::Save(revision) => {
                        self.current_look_autosave
                            .save_failed(revision, Instant::now());
                        self.menu_config_error =
                            Some(format!("Could not autosave Current Look: {message}"));
                    }
                    CurrentLookOperation::Reload => {
                        self.current_look_autosave.reload_failed();
                        self.menu_config_error =
                            Some(format!("Could not reload external file changes: {message}"));
                    }
                    CurrentLookOperation::Monitor => {
                        self.menu_config_error =
                            Some(format!("Could not monitor Current Look files: {message}"));
                    }
                },
            }
        }

        if CURRENT_LOOK_FLUSH_REQUEST.swap(false, Ordering::AcqRel) {
            self.current_look_autosave.flush_pending(Instant::now());
        }
        self.service_active_preset_state();
        if !self.current_look_autosave.has_pending_deadline() {
            return;
        }
        let Some(revision) = self.current_look_autosave.take_due_save(Instant::now()) else {
            return;
        };
        self.queue_current_look_save(revision, false);
    }

    fn queue_current_look_save(&mut self, revision: u64, overwrite_external: bool) {
        shaders::sync_embedded_effect_config(
            &self.sources,
            &mut self.settings.menu_config.embedded_effects,
        );
        shaders::sync_adaptive_tone_config(
            &self.sources,
            &mut self.settings.menu_config.adaptive_tone,
        );
        let menu_config = persistence_menu_config(
            self.settings.menu_config,
            self.startup_depth_provider_request,
        );
        let snapshot = CurrentLookSnapshot::capture(revision, menu_config, &self.sources);
        let result = self
            .current_look_service
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Current Look worker is unavailable"))
            .and_then(|service| service.save(snapshot, overwrite_external));
        if let Err(err) = result {
            self.current_look_autosave
                .save_failed(revision, Instant::now());
            self.menu_config_error =
                Some(format!("Could not queue Current Look autosave: {err:#}"));
        }
    }

    pub(super) fn reload_current_look_from_disk(&mut self) {
        if !self.current_look_autosave.begin_reload() {
            return;
        }
        self.preset_ui.supersede_restoration();
        let result = self
            .current_look_service
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Current Look worker is unavailable"))
            .and_then(|service| service.reload(&self.sources));
        if let Err(err) = result {
            self.current_look_autosave.reload_failed();
            self.menu_config_error = Some(format!("Could not queue Current Look reload: {err:#}"));
        }
    }

    pub(super) fn keep_current_look_over_external_files(&mut self) {
        let Some(revision) = self.current_look_autosave.begin_external_overwrite() else {
            return;
        };
        self.queue_current_look_save(revision, true);
    }

    pub(super) fn reconcile_saved_preset_state(&mut self) {
        self.preset_ui.reconcile_saved_preset_state(
            self.shader_catalog_generation != 0 && self.lut_catalog_generation != 0,
            &self.settings.menu_config,
            &self.sources,
            &self.color_luts,
        );
    }
}
