//! Core-owned inverse-world preparation and argument passing for object lighting.
//! The two optimizations have independent signatures and transactions. Neither
//! needs a per-frame owner, shared mutable scratch or teardown work.
//! The independent light membership index is scoped to one native fence.

use crate::config::PerformanceConfig;

mod inverse_world_index_setup;
mod matrix_copies;
pub(super) mod membership;

/// Whether the inverse-world index optimization is in game code.
pub(crate) fn index_setup_is_live() -> bool {
    inverse_world_index_setup::is_live()
}

/// Whether the fixed-size matrix copies are in game code.
pub(crate) fn matrix_copies_are_live() -> bool {
    matrix_copies::is_live()
}

/// Apply each enabled optimization independently at the pre-CRT barrier.
/// A failed preflight leaves that operation native and permits the other.
pub(crate) fn install(performance: &PerformanceConfig) {
    if performance.light_membership_index {
        if let Err(error) = membership::install() {
            log::warn!("[LIGHT_MEMBERSHIP] Index unavailable, native search retained ({error:#})");
        }
    }
    if performance.inverse_world_index_setup {
        if let Err(error) = inverse_world_index_setup::install() {
            log::warn!(
                "[INVERSE_WORLD_INDEX] Index optimization unavailable; existing engine code retained: {error:#}"
            );
        }
    } else {
        log::info!("[INVERSE_WORLD_INDEX] Index optimization disabled by config");
    }

    if performance.lighting_matrix_copies {
        if let Err(error) = matrix_copies::install() {
            log::warn!("[OBJECT_LIGHTING] Matrix copy installation stopped: {error:#}");
        }
    } else {
        log::info!("[OBJECT_LIGHTING] Matrix copy optimization disabled by config");
    }
}
