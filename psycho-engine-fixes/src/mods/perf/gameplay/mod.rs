//! Install the independent gameplay optimizations in startup order. Only
//! the script index and path search need admission after plugin loading.
//! A rejected hook leaves that operation native.

use crate::{config::PerformanceConfig, events::EngineEvent};

pub(super) mod low_process;
mod on_hit;
mod pathing;
mod post_load;

/// Install enabled gameplay patches at the existing pre-CRT barrier.
pub(crate) fn install(config: &PerformanceConfig) {
    if config.post_load_reconciliation_prepass {
        if let Err(error) = post_load::install_post_load_reconciliation_prepass() {
            log::warn!("[POST_LOAD] Reconciliation prepass disabled: {error:#}");
        }
    } else {
        log::info!("[POST_LOAD] Reconciliation prepass disabled by config");
    }

    if config.on_hit_with_index {
        if let Err(error) = on_hit::install() {
            log::warn!("[ON_HIT_WITH] Index unavailable, retaining native searches ({error:#})");
        }
    } else {
        log::info!("[ON_HIT_WITH] Index disabled by config");
    }

    if config.pathing_search {
        if let Err(error) = pathing::install() {
            log::warn!("[PATHING] Keeping native request searches ({error:#})");
        }
    }
}

/// Publish supported searches after late plugins have initialized.
pub(super) fn observe_event(event: EngineEvent) {
    on_hit::observe_event(event);
    pathing::observe_event(event);
}

pub(super) use on_hit::evidence as index_evidence;
pub(super) use pathing::is_live as pathing_is_live;
pub(super) use post_load::is_live as prepass_is_live;
