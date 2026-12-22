//! Core patches on the TES::RunScripts path. The load prepass invokes that
//! runner before the load owner returns. Only the OnHitWith caller needs
//! main-thread admission. The switches and their failure paths are independent.

use crate::config::PerformanceConfig;

mod on_hit;
mod post_load;

/// Install enabled script patches at the existing pre-CRT barrier.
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
}

pub(super) use on_hit::{evidence as index_evidence, observe_event};
pub(super) use post_load::is_live as prepass_is_live;
