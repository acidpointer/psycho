//! ATOM loot policy and scavenging history.
//!
//! Native adapters own source identity, protections, inventory provenance,
//! publication timing and mutation. This module consumes copied facts and
//! returns decisions. It owns no game pointers, hooks, or process-global state.

use libnvse::api::messaging::{NVSEMessage, NVSEMessageType};

mod campaign;
mod config;
mod director;
mod generation;
mod manager;
mod native;
mod native_memory;
mod owners;
mod policy;
mod protection;
mod receipt;
mod session;
mod source;
mod wire;

pub use campaign::Campaign;
pub use config::{
    LootConfig, LootConfigError, LootItem, LootPreset, LootRates, LootSource, Percent,
    current_config,
};
pub use director::{Director, DirectorSettings, Exposure, ScavengeCategory};
pub use manager::{LootManager, SlotRequest};
pub use policy::{
    Candidate, Chance, Decision, LootPolicy, Opportunity, RollKey, Slot, Stack, StackKind,
};
pub use protection::{is_protected_item, is_protected_reference};
pub use session::with_campaign;
pub(crate) use session::{mark_cosave_ready, stage};
pub use source::SourceKey;

/// Report dependencies and install Loot's native adapters during DeferredInit.
pub(crate) fn initialize(rules_path: &std::path::Path) {
    if !session::cosave_ready() {
        log::warn!(target: "LOOT", "ATOM cannot save loot history. Fallout controls loot this session.");
        return;
    }
    if let Err(error) = protection::initialize(rules_path) {
        log::warn!(target: "LOOT", "ATOM could not load its loot protections. Fallout controls loot this session. {error}");
        return;
    }
    native::install();
}

/// Apply a validated settings snapshot for subsequent native publication.
pub(crate) fn publish_config(settings: LootConfig, report_unchanged: bool) {
    if let Some(previous) = config::publish(settings, report_unchanged) {
        if previous.enabled()
            && previous.director_enabled()
            && (!settings.enabled() || !settings.director_enabled())
        {
            session::retire_menu_stock();
        }
        native::reset_progress();
    }
}

/// Serialize the campaign with the current native menu capability.
pub(crate) fn save() -> Option<Vec<u8>> {
    session::save(native::menu_available())
}

/// Forward session transitions and report native progress at a save boundary.
pub(crate) fn handle_message(message: &NVSEMessage) {
    match message.get_type() {
        NVSEMessageType::PreLoadGame => native::reset_progress(),
        NVSEMessageType::NewGame if session::is_restoring() != Some(true) => {
            native::reset_progress();
        }
        NVSEMessageType::SaveGame if current_config().is_some_and(LootConfig::enabled) => {
            native::report_progress();
        }
        _ => {}
    }
    let menu_available =
        message.get_type() == NVSEMessageType::PostLoadGame && native::menu_available();
    session::handle_message(message, menu_available);
}
