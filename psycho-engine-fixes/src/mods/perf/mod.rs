//! Core-owned performance interventions and lifecycle routing.
//!
//! Each subsystem owns its installation/failure policy. Startup prepares enabled
//! interventions; the two lighting candidates publish admission at
//! DeferredInit without code writes and retain process-lifetime bridge storage.
//! Per-operation ownership and work budgets are documented in their modules.

mod inverse_world_index_setup;
mod light_property_scores;
mod lighting_contract;
mod mt_rendering;
mod multibound;
mod occlusion_planes;
mod post_load;
mod radio;
mod rng;
mod scene_light_scan;
mod scene_root_admission;
mod textures;

pub(crate) use inverse_world_index_setup::install as install_inverse_world_index_setup;
pub(crate) use light_property_scores::install as install_light_property_score_reuse;
pub(crate) use mt_rendering::install as install_mt_rendering;
pub(crate) use multibound::{
    install_multibound_frustum_tests, install_multibound_loop_bookkeeping,
    install_multibound_vertex_setup,
};
pub(crate) use occlusion_planes::dashboard_counters as occlusion_dashboard_counters;
pub(crate) use occlusion_planes::install as install_occlusion_planes;
pub(crate) use scene_light_scan::install as install_scene_light_sequential_scan;
pub(crate) use scene_root_admission::install as install_scene_root_admission;
pub(crate) use textures::{
    TextureCacheSettings, install_parallel_texture_creation, install_texture_cache,
};

pub use post_load::install_post_load_reconciliation_prepass;
pub use radio::install_radio_scan_fix;
pub use rng::install_rng_hook;

/// Routes engine lifecycle events to performance subsystems.
///
/// Radio uses DeferredInit for optional native policy optimization. Its queries
/// finish inside each scan; frame and teardown events require no radio work.
/// The lighting candidates publish admission at DeferredInit without code writes.
pub(crate) fn observe_event(kind: u32, frame_phase: i32) {
    radio::observe_event(kind);
    light_property_scores::observe_event(kind);
    scene_light_scan::observe_event(kind);
    occlusion_planes::observe_event(kind, frame_phase);
}
