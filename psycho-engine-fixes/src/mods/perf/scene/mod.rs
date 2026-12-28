//! Core startup policy for native scene operations. Each switch owns an
//! independent preflight and failure path. Neither needs runtime publication.

pub(super) mod root_admission;
pub(super) mod updates;

/// Install enabled scene features at the pre-CRT barrier. A conflict in one
/// feature leaves the other eligible and never prevents engine startup.
pub(crate) fn install(performance: &crate::config::PerformanceConfig) {
    if performance.scene_root_admission {
        if let Err(error) = root_admission::install() {
            log::warn!(
                "[SCENE_ROOT_ADMISSION] Single-search admission unavailable; existing engine code retained: {error:#}"
            );
        }
    } else {
        log::info!("[SCENE_ROOT_ADMISSION] Single-search admission disabled by config");
    }

    if performance.scene_updates {
        if let Err(error) = updates::install() {
            log::warn!("[SCENE_UPDATES] Scene update optimizations unavailable: {error:#}");
        }
    } else {
        log::info!("[SCENE_UPDATES] Disabled by config");
    }
}
