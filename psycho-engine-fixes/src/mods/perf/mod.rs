//! Core-owned performance interventions and lifecycle routing.
//!
//! Each subsystem owns its installation/failure policy. Startup prepares enabled
//! interventions; light scoring and enumeration publish admission at the
//! lifecycle `Ready` event without code writes and retain process-lifetime
//! bridge storage.
//! Per-operation ownership and work budgets are documented in their modules.

use crate::mods::feature_probe::{Evidence, Probe};

mod gameplay;
mod light_property_scores;
mod lighting_contract;
mod mt_rendering;
mod multibound;
mod object_lighting;
mod occlusion_planes;
mod radio;
mod render_passes;
mod rng;
mod scene;
mod scene_light_scan;
mod textures;

pub(crate) use light_property_scores::install as install_light_property_score_reuse;
pub(crate) use mt_rendering::install as install_mt_rendering;
pub(crate) use multibound::{
    install_multibound_frustum_tests, install_multibound_loop_bookkeeping,
    install_multibound_vertex_setup,
};
pub(crate) use object_lighting::install as install_object_lighting;
pub(crate) use occlusion_planes::dashboard_counters as occlusion_dashboard_counters;
pub(crate) use occlusion_planes::install as install_occlusion_planes;
pub(crate) use scene::install as install_scene;
pub(crate) use scene_light_scan::install as install_scene_light_sequential_scan;
pub(crate) use textures::{
    TextureCacheSettings, install_parallel_texture_creation, install_texture_cache,
};

pub(crate) use gameplay::install as install_gameplay_patches;
pub use radio::install_radio_scan_fix;
pub(crate) use render_passes::install as install_render_passes;
pub use rng::install_rng_hook;

/// Routes native lifecycle events to performance subsystems.
///
/// Radio uses `Ready` for optional native policy optimization. Its queries
/// finish inside each scan; frame and teardown events require no radio work.
/// Light scoring and enumeration publish admission at `Ready` without code writes.
pub(crate) fn observe_event(event: crate::events::EngineEvent) {
    radio::observe_event(event);
    light_property_scores::observe_event(event);
    scene_light_scan::observe_event(event);
    object_lighting::membership::observe_event(event);
    occlusion_planes::observe_event(event);
    gameplay::observe_event(event);
}

// Dashboard evidence for every performance switch. Patch features report
// whether their replacement bytes are in game code; hook features report hook
// activation; admission-gated features report the module's own readiness. See
// `crate::mods::feature_evidence` for the threading and cost contract.

macro_rules! perf {
    ($field:ident, $live:expr) => {
        Probe {
            key: concat!("performance.", stringify!($field)),
            configured: |config| config.performance.$field,
            evidence: || Evidence::live($live()),
        }
    };
}

pub(crate) static PROBES: &[Probe] = &[
    perf!(mt_rendering, mt_rendering::is_live),
    perf!(rng, rng::is_live),
    perf!(zlib, crate::mods::zlib::hooks_are_live),
    Probe {
        key: "performance.parallel_texture_creation",
        configured: |config| config.performance.parallel_texture_creation,
        evidence: textures::creation_evidence,
    },
    perf!(texture_cache, textures::cache_is_live),
    perf!(audio_wav_loading, crate::mods::audio::wav_is_live),
    perf!(audio_voice_updates, crate::mods::audio::voice_is_live),
    perf!(post_load_reconciliation_prepass, gameplay::prepass_is_live),
    perf!(light_property_score_reuse, light_property_scores::is_live),
    perf!(scene_light_sequential_scan, scene_light_scan::is_live),
    perf!(multibound_frustum_tests, multibound::frustum_is_live),
    perf!(multibound_vertex_setup, multibound::vertex_setup_is_live),
    perf!(
        multibound_loop_bookkeeping,
        multibound::loop_bookkeeping_is_live
    ),
    perf!(scene_root_admission, scene::root_admission::is_live),
    perf!(
        inverse_world_index_setup,
        object_lighting::index_setup_is_live
    ),
    perf!(
        lighting_matrix_copies,
        object_lighting::matrix_copies_are_live
    ),
    perf!(light_membership_index, object_lighting::membership::is_live),
    Probe {
        key: "performance.occlusion_planes",
        configured: |config| config.performance.occlusion_planes,
        evidence: occlusion_planes::evidence,
    },
    Probe {
        key: "performance.on_hit_with_index",
        configured: |config| config.performance.on_hit_with_index,
        evidence: gameplay::index_evidence,
    },
    Probe {
        key: "engine_fixes.radio_fix",
        configured: |config| config.engine_fixes.radio_fix,
        evidence: || Evidence::live(radio::is_live()),
    },
    perf!(render_passes, render_passes::is_live),
    perf!(shader_setup, render_passes::shaders_live),
    perf!(pathing_search, gameplay::pathing_is_live),
    perf!(scene_updates, scene::updates::is_live),
];
