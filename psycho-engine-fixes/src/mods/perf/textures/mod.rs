//! Texture-loading interventions around `NiDX9SourceTextureData`.
//!
//! - `creation`: runs the 2D creation fast path outside the renderer's
//!   source-data lock, so loading threads create textures concurrently.
//! - `cache`: reuses stored D3DX results instead of regenerating texels.
//!
//! The two are configured and installed independently. Each owns disjoint
//! patch windows; `creation`'s `LoadFromFilename` signature excludes the
//! D3DX call that `cache` redirects, so either may install first.

mod cache;
mod creation;

pub(super) use cache::is_live as cache_is_live;
pub(crate) use cache::{Settings as TextureCacheSettings, install as install_texture_cache};
pub(super) use creation::evidence as creation_evidence;
pub(crate) use creation::install as install_parallel_texture_creation;
