//! Reduce per-object render command setup and pass-list work on both native
//! rendering paths. Each complete window is independently valid with all
//! other sites stock. Patches live until exit and keep all engine calls,
//! TLS ownership, queue selection and synchronization in the game.
//!
//! No hot-path DLL calls, persistent pointers or per-frame storage. See the
//! render pass section of docs/fnv_location_performance_static_audit.md.

mod shader_windows;
pub(super) mod streams;
mod windows;

use libpsycho::os::windows::patch::OwnedCodePatch;

static SITES: [OwnedCodePatch; 3] = windows::windows(0);
static SHADERS: [OwnedCodePatch; 5] = shader_windows::shader_windows(0);

/// Install once at the serialized pre-CRT barrier. A conflict must never
/// overwrite the existing code or prevent an independent optimization.
pub(crate) fn install(config: &crate::config::PerformanceConfig) {
    if !crate::entry::has_pre_crt_startup_boundary() || crate::entry::is_initialized() {
        log::warn!("[RENDER_PASSES] Outside pre-CRT startup, leaving render code unchanged");
        return;
    }
    for (tag, enabled, sites) in [
        ("RENDER_PASSES", config.render_passes, SITES.as_slice()),
        ("SHADER_SETUP", config.shader_setup, SHADERS.as_slice()),
    ] {
        if enabled {
            let active = apply_sites(sites);
            log::info!(
                "[{tag}] {active}/{} native render optimizations active",
                sites.len()
            );
        } else {
            log::info!("[{tag}] Disabled by config");
        }
    }
}

fn apply_sites(sites: &[OwnedCodePatch]) -> usize {
    let mut active = 0;
    for &site in sites {
        // Every window returns directly to native code at the same boundary.
        // No cross-window rollback is needed. apply checks the entire original
        // before writing and accepts an exact existing replacement.
        match site.apply() {
            Ok(_) => active += 1,
            Err(error) => log::warn!(
                "[RENDER_PASSES] {} unavailable at {:#010X}, continuing with other sites ({error})",
                site.name(),
                site.address()
            ),
        }
    }
    active
}

/// The dashboard reports full coverage only while every replacement is present.
pub(super) fn is_live() -> bool {
    SITES.iter().all(|site| site.is_applied())
}

/// Check constant scans and light staging independently of batch processing.
pub(super) fn shaders_live() -> bool {
    SHADERS.iter().all(|site| site.is_applied())
}

#[cfg(test)]
mod tests;
