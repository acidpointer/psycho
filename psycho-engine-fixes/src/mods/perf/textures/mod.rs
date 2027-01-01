//! Texture-loading interventions around `NiDX9SourceTextureData`.
//!
//! - `creation`: runs the 2D creation fast path outside the renderer's
//!   source-data lock, so loading threads create textures concurrently.
//! - `cache`: reuses stored D3DX results instead of regenerating texels.
//!
//! The shared loader establishes the pointer and length contract before
//! either optional feature runs. Their individual failures stay independent.

mod cache;
mod creation;
mod loader;

use crate::config::PerformanceConfig;

pub(super) use cache::is_live as cache_is_live;
pub(super) use creation::evidence as creation_evidence;

/// Repair the engine's DDS arguments even with both optimizations off.
/// A changed loader cannot safely supply a slice to the cache.
pub(crate) fn install(performance: &PerformanceConfig) {
    if let Err(error) = loader::install() {
        log::warn!(
            "[TEXTURE_CREATION] DDS length correction unavailable, leaving texture loading native: {error:#}"
        );
        return;
    }
    if performance.parallel_texture_creation {
        if let Err(error) = creation::install() {
            log::warn!(
                "[TEXTURE_CREATION] Parallel creation unavailable; native locked creation retained: {error:#}"
            );
        }
    } else {
        log::info!("[TEXTURE_CREATION] Parallel creation disabled by config");
    }

    if performance.texture_cache {
        let settings =
            std::path::absolute(&performance.texture_cache_path).map(|root| cache::Settings {
                root,
                budget: u64::from(performance.texture_cache_limit_mib) << 20,
            });
        let installed = settings
            .map_err(anyhow::Error::from)
            .and_then(cache::install);
        if let Err(error) = installed {
            log::warn!(
                "[TEXTURE_CACHE] Unavailable; textures are generated on every load: {error:#}"
            );
        }
    } else {
        log::info!("[TEXTURE_CACHE] Disabled by config");
    }
}
