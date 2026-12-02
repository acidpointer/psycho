//! Own preset selection, activation metadata, background publication, and authoring controls.

use super::*;

pub(super) struct ActivePreset {
    pub(super) key: PresetKey,
    pub(super) name: String,
    pub(super) version: String,
    pub(super) payload_revision: u64,
    pub(super) built_in: bool,
    pub(super) modified: bool,
}

/// Render-only profile transaction state. It is allocated on the first Present
/// service, never by configure or the plugin-load preset worker.
#[derive(Default)]
pub(super) struct ProfileSession {
    publication: Option<PendingProfilePublication>,
    active_source: Option<(std::path::PathBuf, u64)>,
    user_has_chosen: bool,
    catalog_ready: bool,
    pub(super) refresh_pending: bool,
    pub(super) state_error: Option<String>,
    pub(super) state_dirty: bool,
    pub(super) state_in_flight: bool,
    state_retry: Option<Instant>,
    pub(super) creator: Option<Box<ProfileCreator>>,
}

struct PendingProfilePublication {
    pub(super) key: PresetKey,
    pub(super) payload_revision: u64,
    pub(super) published: bool,
    owns_activation: bool,
}

pub(super) struct ProfileCreator {
    pub(super) name: [u8; 321],
    pub(super) author: [u8; 321],
    pub(super) description: [u8; 2049],
}

/// Reuse the former pending-key slot without widening the startup-owned runtime.
/// The pointer is null at plugin load; its pointee is owned only by Present.
#[repr(C)]
pub(super) struct ProfileSessionSlot {
    pub(super) session: Option<Box<ProfileSession>>,
    reserved: [u8; std::mem::size_of::<Option<PresetKey>>()
        - std::mem::size_of::<Option<Box<ProfileSession>>>()],
}

impl Default for ProfileSessionSlot {
    fn default() -> Self {
        Self {
            session: None,
            reserved: [0; std::mem::size_of::<Option<PresetKey>>()
                - std::mem::size_of::<Option<Box<ProfileSession>>>()],
        }
    }
}

const _: () =
    assert!(std::mem::size_of::<ProfileSessionSlot>() == std::mem::size_of::<Option<PresetKey>>());
const _: () = assert!(
    std::mem::align_of::<ProfileSessionSlot>() == std::mem::align_of::<Option<PresetKey>>()
);

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum PresetUiView {
    #[default]
    Closed,
    Manager,
    Update,
    Create,
}

// The field order below reproduces the verified 32-bit pre-change Rust layout.
// Equal-size replacement fields alone are insufficient: Rust's niche-based
// reordering moved the old active and saved-state slots during this change.
#[repr(C)]
pub(super) struct PresetUiState {
    pub(super) selected: Option<usize>,
    pub(super) session: ProfileSessionSlot,
    pub(super) pending_saved_state: Option<PresetActiveState>,
    pub(super) active: Option<ActivePreset>,
    pub(super) filter: [u8; 96],
    pub(super) service: Option<PresetService>,
    pub(super) catalog: PresetCatalog,
    notice: Option<String>,
    pub(super) error: Option<String>,
    catalog_page: usize,
    pub(super) saved_state_loaded: bool,
    pub(super) create_pending: bool,
    pub(super) update_pending: bool,
    show_technical_details: bool,
    pub(super) view: PresetUiView,
    // Retain the established startup buffers and offsets. Render-time editors
    // use the deferred creator's full UTF-8 capacity instead.
    create_name: [u8; 81],
    create_version: [u8; 65],
    create_author: [u8; 81],
    create_description: [u8; 513],
    pub(super) update_version: [u8; 65],
}

// Verified against the pre-change supported-target executable's DWARF layout.
#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(std::mem::size_of::<PresetUiState>() == 0x450);
    assert!(std::mem::offset_of!(PresetUiState, session) == 0x08);
    assert!(std::mem::offset_of!(PresetUiState, pending_saved_state) == 0x20);
    assert!(std::mem::offset_of!(PresetUiState, active) == 0x48);
    assert!(std::mem::offset_of!(PresetUiState, filter) == 0x88);
    assert!(std::mem::offset_of!(PresetUiState, service) == 0xe8);
    assert!(std::mem::offset_of!(PresetUiState, create_name) == 0x129);
    assert!(std::mem::offset_of!(PresetUiState, update_version) == 0x40d);
};

impl Default for PresetUiState {
    fn default() -> Self {
        let mut state = Self {
            service: None,
            catalog: PresetCatalog::default(),
            selected: None,
            session: ProfileSessionSlot::default(),
            pending_saved_state: None,
            saved_state_loaded: false,
            active: None,
            catalog_page: 0,
            filter: [0; 96],
            create_name: [0; 81],
            create_version: [0; 65],
            create_author: [0; 81],
            create_description: [0; 513],
            update_version: [0; 65],
            create_pending: false,
            update_pending: false,
            view: PresetUiView::Closed,
            show_technical_details: false,
            notice: None,
            error: None,
        };
        write_text_buffer(&mut state.create_version, "1.0.0");
        state
    }
}

pub(super) struct PresetActivation {
    pub(super) document: crate::presets::PresetDocument,
    pub(super) source: Option<(std::path::PathBuf, u64)>,
    pub(super) active: ActivePreset,
}

impl PresetUiState {
    pub(super) fn has_open_editor(&self) -> bool {
        self.view != PresetUiView::Closed
    }

    pub(super) fn start_service(&mut self) {
        if self.service.is_none() {
            match PresetService::start() {
                Ok(service) => self.service = Some(service),
                Err(err) => self.error = Some(format!("Preset catalog unavailable: {err:#}")),
            }
        }
    }

    pub(super) fn poll_preset_service(
        &mut self,
        config: &GraphicsMenuConfig,
        sources: &[ScreenShaderSource],
        color_luts: &luts::LutCatalog,
    ) {
        let events = self
            .service
            .as_ref()
            .map(PresetService::try_take_events)
            .unwrap_or_default();
        for event in events {
            match event {
                PresetEvent::Catalog(catalog) => {
                    let selected_key = self
                        .selected
                        .and_then(|index| self.catalog.entries.get(index))
                        .and_then(|entry| entry.key());
                    self.catalog = catalog;
                    self.session().catalog_ready = true;
                    if self.pending_saved_state.is_some() {
                        self.saved_state_loaded = true;
                    }
                    if self.session().refresh_pending {
                        self.session().refresh_pending = false;
                        self.notice = Some("Preset catalog refreshed.".to_owned());
                    }
                    let published = self
                        .session()
                        .publication
                        .as_ref()
                        .filter(|publication| publication.published)
                        .map(|publication| {
                            (
                                publication.key.clone(),
                                publication.payload_revision,
                                publication.owns_activation,
                            )
                        });
                    let preferred = published
                        .as_ref()
                        .filter(|(_, _, owns)| *owns)
                        .map(|(key, _, _)| key)
                        .or(selected_key.as_ref());
                    self.selected = preferred
                        .and_then(|key| {
                            self.catalog
                                .entries
                                .iter()
                                .position(|entry| entry.key().as_ref() == Some(key))
                        })
                        .or_else(|| (!self.catalog.entries.is_empty()).then_some(0));
                    if let Some((key, revision, owns_activation)) = published {
                        let was_update = self.update_pending;
                        let entry = self
                            .catalog
                            .entries
                            .iter()
                            .find(|entry| entry.key().as_ref() == Some(&key))
                            .filter(|entry| {
                                entry.error.is_none()
                                    && entry
                                        .document
                                        .as_ref()
                                        .and_then(|document| document.payload_revision().ok())
                                        == Some(revision)
                            })
                            .cloned();
                        self.finish_publication();
                        match entry {
                            Some(entry) => {
                                if owns_activation {
                                    self.active = Some(ActivePreset {
                                        key,
                                        name: entry.display_name.clone(),
                                        version: entry.version.clone(),
                                        payload_revision: revision,
                                        built_in: entry.built_in,
                                        modified: false,
                                    });
                                    self.session().active_source =
                                        entry.path.clone().map(|path| (path, entry.content_hash));
                                    self.refresh_active_preset_status(config, sources, color_luts);
                                    self.suggest_update_version(&entry.version);
                                    self.session().state_dirty = true;
                                }
                                if !was_update {
                                    self.clear_create_form();
                                }
                                self.view = PresetUiView::Closed;
                                let verb = if was_update { "Updated" } else { "Created" };
                                self.notice = Some(format!(
                                    "{verb} {} {}.{}",
                                    entry.display_name,
                                    entry.version,
                                    if owns_activation {
                                        " Later live edits are preserved."
                                    } else {
                                        " Your current preset is unchanged."
                                    }
                                ));
                                self.error = None;
                            }
                            None => {
                                self.error = Some("Preset was written, but the refreshed catalog could not verify it. Resolve catalog issues and refresh; your current look is unchanged.".to_owned());
                                self.notice = None;
                            }
                        }
                    }
                    self.refresh_active_preset_status(config, sources, color_luts);
                }
                PresetEvent::Published(key) => {
                    if let Some(publication) = self.session().publication.as_mut()
                        && publication.key == key
                    {
                        publication.published = true;
                        self.notice = Some("Preset written; refreshing the catalog".to_owned());
                    }
                }
                PresetEvent::ActiveState(state) => {
                    if !self.session().user_has_chosen {
                        self.pending_saved_state = state;
                        self.saved_state_loaded = true;
                    }
                }
                PresetEvent::PublicationError(error) => {
                    self.finish_publication();
                    self.error = Some(error);
                    self.notice = None;
                }
                PresetEvent::CatalogError(error) => {
                    self.session().refresh_pending = false;
                    if self
                        .session()
                        .publication
                        .as_ref()
                        .is_some_and(|publication| publication.published)
                    {
                        self.finish_publication();
                        self.error = Some(format!(
                            "Preset was written, but catalog refresh failed: {error}"
                        ));
                    } else {
                        self.error = Some(error);
                    }
                    self.notice = None;
                }
                PresetEvent::StateRecorded => {
                    let session = self.session();
                    session.state_in_flight = false;
                    session.state_retry = None;
                    let error = session.state_error.take();
                    if error.is_some() && self.error == error {
                        self.error = None;
                    }
                }
                PresetEvent::StateError(error) => {
                    let session = self.session();
                    session.state_in_flight = false;
                    session.state_dirty = true;
                    session.state_retry = Some(Instant::now() + std::time::Duration::from_secs(2));
                    session.state_error = Some(error.clone());
                    self.error = Some(error);
                }
                PresetEvent::Error(error) => self.error = Some(error),
            }
        }
    }

    pub(super) fn reconcile_saved_preset_state(
        &mut self,
        catalogs_ready: bool,
        config: &GraphicsMenuConfig,
        sources: &[ScreenShaderSource],
        color_luts: &luts::LutCatalog,
    ) {
        if self.session().user_has_chosen {
            self.pending_saved_state = None;
            self.saved_state_loaded = false;
            return;
        }
        if !self.saved_state_loaded || !self.session().catalog_ready || !catalogs_ready {
            return;
        }
        self.saved_state_loaded = false;
        let Some(state) = self.pending_saved_state.clone() else {
            self.active = None;
            return;
        };
        let key = state.key();
        let Some(entry) = self
            .catalog
            .entries
            .iter()
            .find(|entry| entry.key().as_ref() == Some(&key))
        else {
            self.active = None;
            self.error = Some("Previously active preset is no longer installed".to_owned());
            return;
        };
        let entry_name = entry.display_name.clone();
        let entry_version = entry.version.clone();
        let entry_built_in = entry.built_in;
        let Some(document) = entry.document.as_ref() else {
            self.active = None;
            self.error = entry.error.clone();
            return;
        };
        let expected_revision = match state.payload_revision() {
            Ok(revision) => revision,
            Err(err) => {
                self.active = None;
                self.error = Some(format!("{err:#}"));
                return;
            }
        };
        let document_revision = match document.payload_revision() {
            Ok(revision) => revision,
            Err(err) => {
                self.active = None;
                self.error = Some(format!("{err:#}"));
                return;
            }
        };
        if document_revision != expected_revision {
            self.active = None;
            self.error =
                Some("Previously active preset changed without a version change".to_owned());
            return;
        }
        let modified = !document
            .matches_current(config, sources, color_luts)
            .unwrap_or(false);
        let source = entry.path.clone().map(|path| (path, entry.content_hash));
        self.session().active_source = source;
        self.active = Some(ActivePreset {
            key,
            name: entry_name,
            version: entry_version.clone(),
            payload_revision: document_revision,
            built_in: entry_built_in,
            modified,
        });
        self.pending_saved_state = None;
        self.suggest_update_version(&entry_version);
    }

    pub(super) fn refresh_active_preset_status(
        &mut self,
        config: &GraphicsMenuConfig,
        sources: &[ScreenShaderSource],
        color_luts: &luts::LutCatalog,
    ) {
        let Some(active) = self.active.as_ref() else {
            return;
        };
        let key = active.key.clone();
        let modified = self
            .catalog
            .entries
            .iter()
            .find(|entry| entry.key().as_ref() == Some(&key))
            .filter(|entry| self.source_matches(entry))
            .and_then(|entry| entry.document.as_ref())
            .and_then(|document| document.matches_current(config, sources, color_luts).ok())
            .is_none_or(|matches| !matches);
        if let Some(active) = self.active.as_mut() {
            active.modified = modified;
        }
    }

    pub(super) fn service_active_preset_state(&mut self) {
        let session = self.session();
        if !session.state_dirty
            || session.state_in_flight
            || session
                .state_retry
                .is_some_and(|deadline| deadline > Instant::now())
        {
            return;
        }
        let state = self
            .active
            .as_ref()
            .map(|active| PresetActiveState::new(&active.key, active.payload_revision));
        let result = self
            .service
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("preset worker is unavailable"))
            .and_then(|service| service.record_active_state(state));
        let session = self.session();
        match result {
            Ok(()) => {
                session.state_dirty = false;
                session.state_in_flight = true;
            }
            Err(err) => {
                session.state_retry = Some(Instant::now() + std::time::Duration::from_secs(2));
                let error = format!("Could not record active preset: {err:#}");
                session.state_error = Some(error.clone());
                self.error = Some(error);
            }
        }
    }

    pub(super) fn refresh_presets(&mut self) {
        let result = self
            .service
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("preset worker is unavailable"))
            .and_then(PresetService::request_refresh);
        match result {
            Ok(()) => {
                self.session().refresh_pending = true;
                self.notice = Some("Refreshing preset catalog".to_owned());
                self.error = None;
            }
            Err(err) => {
                self.error = Some(format!("{err:#}"));
                self.notice = None;
            }
        }
    }

    pub(super) fn create_preset_from_current(
        &mut self,
        config: &mut GraphicsMenuConfig,
        sources: &[ScreenShaderSource],
        color_luts: &luts::LutCatalog,
    ) {
        shaders::sync_embedded_effect_config(sources, &mut config.embedded_effects);
        if self.create_pending || self.update_pending {
            return;
        }
        let name = text_buffer(&self.creator().name).to_owned();
        let version = text_buffer(&self.create_version).to_owned();
        let author = text_buffer(&self.creator().author).to_owned();
        let description = text_buffer(&self.creator().description).to_owned();
        let result = PresetPublishRequest::capture(
            &name,
            &version,
            &author,
            &description,
            config,
            sources,
            color_luts,
        )
        .and_then(|request| {
            let identity = request.identity()?;
            self.service
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("preset worker is unavailable"))?
                .request_publish(request)?;
            Ok(identity)
        });
        match result {
            Ok((key, payload_revision)) => {
                self.supersede_restoration();
                self.session().publication = Some(PendingProfilePublication {
                    key,
                    payload_revision,
                    published: false,
                    owns_activation: true,
                });
                self.create_pending = true;
                self.notice = Some("Creating preset in the background".to_owned());
                self.error = None;
            }
            Err(err) => {
                self.error = Some(format!("{err:#}"));
                self.notice = None;
            }
        }
    }

    pub(super) fn publish_active_preset_version(
        &mut self,
        config: &mut GraphicsMenuConfig,
        sources: &[ScreenShaderSource],
        color_luts: &luts::LutCatalog,
    ) {
        if self.create_pending || self.update_pending {
            return;
        }
        if let Some(reason) = self.update_unavailable() {
            self.error = Some(reason.to_owned());
            return;
        }
        shaders::sync_embedded_effect_config(sources, &mut config.embedded_effects);
        let result = (|| {
            let active = self
                .active
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("activate a preset before publishing an update"))?;
            if active.built_in {
                anyhow::bail!(
                    "the built-in preset family is read-only; save the current configuration as a new preset"
                );
            }
            if !active.modified {
                anyhow::bail!("change the active preset before publishing a new version");
            }
            let (source, source_path, source_content_hash) = self
                .catalog
                .entries
                .iter()
                .find(|entry| entry.key().as_ref() == Some(&active.key))
                .filter(|entry| self.source_matches(entry))
                .and_then(|entry| {
                    Some((
                        entry.document.as_ref()?.clone(),
                        entry.path.as_ref()?.clone(),
                        entry.content_hash,
                    ))
                })
                .ok_or_else(|| anyhow::anyhow!("the active preset is no longer available"))?;
            let version = text_buffer(&self.update_version);
            let request = PresetPublishRequest::capture_new_version(
                &source,
                &source_path,
                source_content_hash,
                version,
                config,
                sources,
                color_luts,
            )?;
            let identity = request.identity()?;
            self.service
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("preset worker is unavailable"))?
                .request_publish(request)?;
            Ok::<_, anyhow::Error>(identity)
        })();
        match result {
            Ok((key, payload_revision)) => {
                self.supersede_restoration();
                self.session().publication = Some(PendingProfilePublication {
                    key,
                    payload_revision,
                    published: false,
                    owns_activation: true,
                });
                self.update_pending = true;
                self.notice =
                    Some("Updating the preset file atomically in the background".to_owned());
                self.error = None;
            }
            Err(err) => {
                self.error = Some(format!("{err:#}"));
                self.notice = None;
            }
        }
    }

    pub(super) fn prepare_activation(&mut self, index: usize) -> Option<PresetActivation> {
        let Some(entry) = self.catalog.entries.get(index) else {
            return None;
        };
        let Some(document) = entry.document.clone() else {
            self.error = entry.error.clone();
            self.notice = None;
            return None;
        };
        let name = entry.display_name.clone();
        let version = entry.version.clone();
        let built_in = entry.built_in;
        let source = entry.path.clone().map(|path| (path, entry.content_hash));
        let key = document.key();
        let payload_revision = match document.payload_revision() {
            Ok(revision) => revision,
            Err(err) => {
                self.error = Some(format!("Could not activate preset: {err:#}"));
                self.notice = None;
                return None;
            }
        };
        Some(PresetActivation {
            document,
            source,
            active: ActivePreset {
                key,
                name,
                version,
                payload_revision,
                built_in,
                modified: false,
            },
        })
    }

    pub(super) fn finish_activation(&mut self, activation: PresetActivation) {
        let PresetActivation { active, source, .. } = activation;
        self.supersede_restoration();
        self.session().active_source = source;
        self.suggest_update_version(&active.version);
        self.session().state_dirty = true;
        self.error = None;
        self.notice = Some(format!("Using {} {} now.", active.name, active.version));
        self.active = Some(active);
    }

    pub(super) fn activation_failed(&mut self, error: &anyhow::Error) {
        self.error = Some(format!("Could not activate preset: {error:#}"));
        self.notice = None;
    }

    /// Show authoring actions beside both the library and the effect editor.
    pub(super) fn draw_profile_actions(&mut self, ui: &mut psycho_imgui::Ui<'_>) {
        let current = self.active.as_ref().map_or_else(
            || "Current look: Custom".to_owned(),
            |active| {
                format!(
                    "Current look: {} {}{}",
                    active.name,
                    active.version,
                    if active.modified { " (edited)" } else { "" }
                )
            },
        );
        ui.text_wrapped_colored(MENU_ACCENT_TEXT, &cstring(current));
        if ui.button_colored(
            &cstring("Update Preset##profile_update"),
            MENU_SAVE_BUTTON,
            MENU_SAVE_BUTTON_HOVERED,
            MENU_SAVE_BUTTON_ACTIVE,
        ) {
            if self.active.as_ref().is_none_or(|active| active.built_in) {
                if let Some(name) = self.active.as_ref().map(|active| {
                    format!("{} Copy", active.name.chars().take(75).collect::<String>())
                }) && text_buffer(&self.creator().name).is_empty()
                {
                    write_text_buffer(&mut self.creator().name, &name);
                }
                self.view = PresetUiView::Create;
            } else {
                self.view = PresetUiView::Update;
            }
        }
        ui.same_line();
        if ui.button(&cstring("Create a New Preset##profile_create")) {
            self.view = PresetUiView::Create;
        }
        if let Some(reason) = self.update_unavailable() {
            ui.text_wrapped_colored(MENU_MUTED_TEXT, &cstring(reason));
        }
        if let Some(error) = self.error.as_deref() {
            ui.text_wrapped_colored(MENU_ERROR_TEXT, &cstring(error));
        } else if let Some(notice) = self.notice.as_deref() {
            ui.text_wrapped_colored(MENU_GOOD_TEXT, &cstring(notice));
        }
        ui.separator();
    }

    pub(super) fn draw_presets_tab(&mut self, ui: &mut psycho_imgui::Ui<'_>) -> Option<MenuAction> {
        self.draw_profile_actions(ui);
        match self.view {
            PresetUiView::Closed => self.draw_preset_library(ui),
            PresetUiView::Manager | PresetUiView::Update | PresetUiView::Create => {
                self.draw_preset_manager(ui)
            }
        }
    }

    fn draw_preset_library(&mut self, ui: &mut psycho_imgui::Ui<'_>) -> Option<MenuAction> {
        let mut action = None;
        ui.text_colored(MENU_ACCENT_TEXT, &cstring("Choose a Look"));
        ui.text_colored(
            MENU_MUTED_TEXT,
            &cstring(
                "Browse installed presets and apply one whenever you want a different atmosphere.",
            ),
        );
        if ui.button(&cstring("Manage Presets##preset_manage")) {
            self.view = PresetUiView::Manager;
        }

        let available_width = ui.content_region_available_width().max(1.0);
        let list_width = (available_width * 0.38).clamp(280.0, 430.0);
        {
            let list = ui.child(&cstring("preset_catalog"), list_width, 0.0, true);
            if list.is_visible() {
                if draw_labeled_input_text(
                    ui,
                    "Search presets",
                    "##preset_filter",
                    &mut self.filter,
                ) {
                    self.catalog_page = 0;
                }
                if ui.button(&cstring("Refresh##preset_refresh")) {
                    action = Some(MenuAction::RefreshPresets);
                }
                ui.same_line();
                ui.text_colored(
                    MENU_MUTED_TEXT,
                    &cstring(format!("{} installed", self.catalog.entries.len())),
                );
                ui.separator();

                let filter = text_buffer(&self.filter).to_ascii_lowercase();
                const PAGE_SIZE: usize = 100;
                let matching_count = self
                    .catalog
                    .entries
                    .iter()
                    .filter(|entry| filter.is_empty() || entry.search_key.contains(&filter))
                    .count();
                let page_count = matching_count.div_ceil(PAGE_SIZE).max(1);
                self.catalog_page = self.catalog_page.min(page_count - 1);
                if page_count > 1 {
                    if self.catalog_page > 0 && ui.button(&cstring("Previous##preset_page")) {
                        self.catalog_page -= 1;
                    }
                    if self.catalog_page > 0 {
                        ui.same_line();
                    }
                    ui.text_colored(
                        MENU_MUTED_TEXT,
                        &cstring(format!("Page {} / {}", self.catalog_page + 1, page_count)),
                    );
                    if self.catalog_page + 1 < page_count {
                        ui.same_line();
                        if ui.button(&cstring("Next##preset_page")) {
                            self.catalog_page += 1;
                        }
                    }
                } else if matching_count == 0 {
                    ui.text_colored(MENU_MUTED_TEXT, &cstring("No presets match this search."));
                }

                let first_match = self.catalog_page * PAGE_SIZE;
                let mut visible_match = 0usize;
                for (index, entry) in self.catalog.entries.iter().enumerate() {
                    if !filter.is_empty() && !entry.search_key.contains(&filter) {
                        continue;
                    }
                    if visible_match < first_match {
                        visible_match += 1;
                        continue;
                    }
                    if visible_match >= first_match + PAGE_SIZE {
                        break;
                    }
                    visible_match += 1;
                    let active = self.active.as_ref().is_some_and(|active| {
                        entry.key().as_ref() == Some(&active.key) && self.source_matches(entry)
                    });
                    let status = if active {
                        "  (In use)"
                    } else if entry.error.is_some() {
                        "  (Unavailable)"
                    } else if entry.built_in {
                        "  (Included)"
                    } else {
                        ""
                    };
                    let label = cstring(format!(
                        "{}  {}{status}##preset_{index}",
                        entry.display_name, entry.version
                    ));
                    if ui.selectable(&label, self.selected == Some(index)) {
                        self.selected = Some(index);
                        self.show_technical_details = false;
                    }
                }
            }
        }

        ui.same_line();
        {
            let details = ui.child(&cstring("preset_details"), 0.0, 0.0, true);
            if details.is_visible() {
                if let Some(index) = self.selected {
                    if let Some(entry) = self.catalog.entries.get(index) {
                        let display_name = entry.display_name.clone();
                        let version = entry.version.clone();
                        let author = entry.author.clone();
                        let description = entry.description.clone();
                        let error = entry.error.clone();
                        let selected_key = entry.key();
                        let created_with = entry
                            .document
                            .as_ref()
                            .map(|document| document.metadata.created_with.clone());
                        let source = entry.path.as_ref().map_or_else(
                            || "Compiled into OMV".to_owned(),
                            |path| path.display().to_string(),
                        );
                        let activatable = entry.document.is_some() && error.is_none();
                        let selected_is_active = self
                            .active
                            .as_ref()
                            .is_some_and(|active| selected_key.as_ref() == Some(&active.key));
                        let active_is_modified = selected_is_active
                            && self.active.as_ref().is_some_and(|active| active.modified);

                        ui.separator_text(&cstring("ABOUT THIS LOOK"));
                        ui.text_colored(MENU_ACCENT_TEXT, &cstring(&display_name));
                        ui.label_value(
                            &cstring("Author"),
                            &cstring(if author.is_empty() {
                                "Unknown"
                            } else {
                                &author
                            }),
                            MENU_MUTED_TEXT,
                        );
                        ui.text_wrapped(&cstring(if description.is_empty() {
                            "No description supplied."
                        } else {
                            &description
                        }));

                        if let Some(error) = error {
                            ui.text_colored(MENU_ERROR_TEXT, &cstring(error));
                        } else if selected_is_active && !active_is_modified {
                            ui.text_colored(MENU_GOOD_TEXT, &cstring("Currently in use"));
                        } else if activatable {
                            let use_label = if selected_is_active {
                                "Reset to Preset##preset_activate"
                            } else {
                                "Use This Preset##preset_activate"
                            };
                            if active_is_modified {
                                ui.text_colored(
                                    MENU_WARN_TEXT,
                                    &cstring(
                                        "Your current look started here, but now contains live changes.",
                                    ),
                                );
                            }
                            if ui.button_colored(
                                &cstring(use_label),
                                MENU_SAVE_BUTTON,
                                MENU_SAVE_BUTTON_HOVERED,
                                MENU_SAVE_BUTTON_ACTIVE,
                            ) {
                                action = Some(MenuAction::ActivatePreset(index));
                            }
                        }

                        let technical_details_label = if self.show_technical_details {
                            "Hide Details##preset_technical_details"
                        } else {
                            "Details##preset_technical_details"
                        };
                        if ui.button(&cstring(technical_details_label)) {
                            self.show_technical_details = !self.show_technical_details;
                        }
                        if self.show_technical_details {
                            ui.label_value(
                                &cstring("Version"),
                                &cstring(if version.is_empty() { "-" } else { &version }),
                                MENU_GOOD_TEXT,
                            );
                            ui.text_colored(MENU_MUTED_TEXT, &cstring(format!("File: {source}")));
                            if let Some(created_with) = created_with {
                                ui.label_value(
                                    &cstring("Created with"),
                                    &cstring(format!("OMV {}", created_with.omv_version)),
                                    MENU_MUTED_TEXT,
                                );
                                let dirty = if created_with.git_dirty == Some(true) {
                                    " (dirty working tree)"
                                } else {
                                    ""
                                };
                                ui.label_value(
                                    &cstring("Git commit"),
                                    &cstring(format!("{}{dirty}", created_with.git_commit)),
                                    MENU_MUTED_TEXT,
                                );
                                ui.label_value(
                                    &cstring("Git branch"),
                                    &cstring(&created_with.git_branch),
                                    MENU_MUTED_TEXT,
                                );
                                ui.label_value(
                                    &cstring("Git tag"),
                                    &cstring(if created_with.git_tag.is_empty() {
                                        "None"
                                    } else {
                                        &created_with.git_tag
                                    }),
                                    MENU_MUTED_TEXT,
                                );
                            }
                        }
                    }
                } else {
                    ui.text_colored(
                        MENU_MUTED_TEXT,
                        &cstring("Choose a preset on the left to learn more."),
                    );
                }
            }
        }
        action
    }

    pub(super) fn draw_preset_manager(
        &mut self,
        ui: &mut psycho_imgui::Ui<'_>,
    ) -> Option<MenuAction> {
        if ui.button(&cstring("Back##preset_manager_close")) {
            self.view = PresetUiView::Closed;
            return None;
        }
        if self.create_pending || self.update_pending {
            ui.text_wrapped(&cstring("Publishing the captured look. Your live look can still be customized; this form resumes after publication."));
            return None;
        }
        match self.view {
            PresetUiView::Closed => {}
            PresetUiView::Manager => {
                ui.separator_text(&cstring("Manage Presets"));
                ui.text_wrapped(&cstring("Update your active user preset, or create an independent preset from the current look."));
            }
            PresetUiView::Update => {
                ui.separator_text(&cstring("Update Preset"));
                if let Some(active) = self.active.as_ref() {
                    ui.text_wrapped(&cstring(format!("Publish your current look as a newer version of {} {}. Its filename and family stay the same.", active.name, active.version)));
                }
                draw_labeled_input_text(
                    ui,
                    "New version",
                    "##preset_update_version",
                    &mut self.update_version,
                );
                if let Some(reason) = self.update_unavailable() {
                    ui.text_wrapped(&cstring(reason));
                } else if ui.button_colored(
                    &cstring("Update Preset & Keep Using It##preset_publish_version"),
                    MENU_SAVE_BUTTON,
                    MENU_SAVE_BUTTON_HOVERED,
                    MENU_SAVE_BUTTON_ACTIVE,
                ) {
                    return Some(MenuAction::PublishPresetVersion);
                }
            }
            PresetUiView::Create => {
                ui.separator_text(&cstring("Create a New Preset"));
                ui.text_wrapped(&cstring("Save the current look as an independent preset. Names and authors allow 80 characters; descriptions allow 512 characters and line breaks."));
                draw_labeled_input_text(ui, "Name", "##preset_name", &mut self.creator().name);
                draw_labeled_input_text(
                    ui,
                    "Version",
                    "##preset_version",
                    &mut self.create_version,
                );
                draw_labeled_input_text(
                    ui,
                    "Author",
                    "##preset_author",
                    &mut self.creator().author,
                );
                draw_labeled_input_text_multiline(
                    ui,
                    "Description",
                    "##preset_description",
                    &mut self.creator().description,
                    72.0,
                );
                if self.create_pending || self.update_pending {
                    ui.text_wrapped(&cstring("Publishing preset..."));
                } else if ui.button_colored(
                    &cstring("Create Preset & Use It##preset_create"),
                    MENU_SAVE_BUTTON,
                    MENU_SAVE_BUTTON_HOVERED,
                    MENU_SAVE_BUTTON_ACTIVE,
                ) {
                    return Some(MenuAction::CreatePreset);
                }
            }
        }
        None
    }

    fn source_matches(&self, entry: &crate::presets::PresetCatalogEntry) -> bool {
        match self
            .session
            .session
            .as_ref()
            .and_then(|session| session.active_source.as_ref())
        {
            Some((path, revision)) => {
                entry.path.as_ref() == Some(path) && entry.content_hash == *revision
            }
            None => entry.path.is_none() && entry.built_in,
        }
    }

    pub(super) fn update_unavailable(&self) -> Option<&'static str> {
        if self.create_pending || self.update_pending {
            return Some("Wait for the current publication to finish.");
        }
        let Some(active) = self.active.as_ref() else {
            return Some("This is a custom look. Create a new preset to keep it.");
        };
        if active.built_in {
            return Some("OMV Default is read-only. Create a user copy to keep your changes.");
        }
        if !self.catalog.entries.iter().any(|entry| {
            entry.key().as_ref() == Some(&active.key)
                && self.source_matches(entry)
                && entry.error.is_none()
        }) {
            return Some(
                "The active preset file changed or is unavailable. Reactivate it or create a new preset before updating.",
            );
        }
        if !active.modified {
            return Some("No preset changes to publish. Customize the look first.");
        }
        None
    }

    pub(super) fn session(&mut self) -> &mut ProfileSession {
        self.session
            .session
            .get_or_insert_with(|| Box::new(ProfileSession::default()))
    }

    pub(super) fn creator(&mut self) -> &mut ProfileCreator {
        self.session().creator.get_or_insert_with(|| {
            Box::new(ProfileCreator {
                name: [0; 321],
                author: [0; 321],
                description: [0; 2049],
            })
        })
    }

    pub(super) fn supersede_restoration(&mut self) {
        self.pending_saved_state = None;
        self.saved_state_loaded = false;
        let session = self.session();
        session.user_has_chosen = true;
        if let Some(publication) = session.publication.as_mut() {
            publication.owns_activation = false;
        }
    }

    fn finish_publication(&mut self) {
        self.session().publication = None;
        self.create_pending = false;
        self.update_pending = false;
    }

    fn clear_create_form(&mut self) {
        self.create_name.fill(0);
        self.create_author.fill(0);
        self.create_description.fill(0);
        self.create_version.fill(0);
        write_text_buffer(&mut self.create_version, "1.0.0");
        if let Some(creator) = self.session().creator.as_mut() {
            creator.name.fill(0);
            creator.author.fill(0);
            creator.description.fill(0);
        }
    }

    fn suggest_update_version(&mut self, version: &str) {
        let next_version = suggest_next_patch_version(version);
        write_text_buffer(&mut self.update_version, &next_version);
    }
}
