//! Runtime collection and injection of occlusion planes.
//!
//! Fallout: New Vegas has no authored occlusion data for many exterior cells.
//! This module derives conservative oriented rectangles per opaque, unskinned
//! static geometry of the current cell and injects `BSOcclusionPlane` objects
//! into the engine's native occluder list, reusing the engine's own authored
//! `XOCP` creation path. Triangle support limits each rectangle; thin or
//! irregular faces keep conservative one-sided admission. Content-matched local
//! mesh analysis is reused independently of world transform and native policy.
//! Disk data never authorizes a world placement. Loaded-neighborhood records
//! require fresh live source validation before neighbor admission.
//!
//! # Ownership
//!
//! The module owns one native reference per injected plane and one reference to
//! its containing BSPortalGraph. It unlinks its own nodes before releasing the
//! planes and releases the graph outside the publication lock. It never clears
//! an authored list. Authored occluders and rooms remain engine-owned.
//!
//! # Lifecycle
//!
//! The pre-CRT barrier prepares publication, camera and static visibility
//! hooks. Engine ready verifies native contracts, publishes synchronization
//! and loads the cache. The single-thread draw can reject static roots using
//! prepared occluders without changing the native culler. Only normal
//! main-thread presentation drives the cell/graph identity
//! check; a new cell must be stable before it replaces the current planes. On a
//! transition the runtime rebuilds and then retries a bounded settle window, so
//! references whose 3D attaches after the first frame are still collected; a
//! retry whose generated set is unchanged keeps the existing planes. Capture,
//! coverage and completion yield across frames under a soft work target. One
//! mesh, one face or a native call can exceed it. Incomplete source scans retain
//! cold retries. Missing native objects are repaired from desired records without
//! repeating geometry work. Native mutation stays atomic during each
//! rebuild. Loading/unknown phases and world-lifetime events cancel the world
//! epoch without touching engine memory. The next normal presentation cleans
//! the retained graph before looking up a player or cell. Each collection
//! slice receives the current cell afresh under its native reference-list lock.
//!
//! # Failure behavior
//!
//! A signature/publication failure prevents activation. A stale cache is
//! regenerated; failed plane allocations leave the admitted subset owned and
//! schedule periodic desired-set repair. See docs/fnv_runtime_occlusion_plane_implementation_plan.md.

mod cache;
mod camera_guard;
mod contract;
mod data;
mod exact;
mod native_list;
mod raw;
mod runtime;
mod runtime_generate;
#[cfg(test)]
#[path = "tests.rs"]
mod tests;
mod visibility;
pub(super) use visibility::PARENT as EXTERIOR_PARENT;

use crate::config::PerformanceConfig;

/// Record configuration and serialize native publication at the pre-CRT
/// barrier. Cache and world access wait for engine ready and normal gameplay.
pub(crate) fn install(performance: &PerformanceConfig) {
    let mut enabled = performance.occlusion_planes;
    if enabled && let Err(error) = native_list::install() {
        log::error!("[OCCLUSION_PLANES] Native publication contract unavailable: {error:#}");
        enabled = false;
    }
    if enabled && let Err(error) = camera_guard::install() {
        log::warn!("[OCCLUSION_PLANES] Camera-scoped extraction unavailable: {error:#}");
    }
    if enabled
        && !performance.mt_rendering
        && let Err(error) = visibility::install()
    {
        log::warn!("[OCCLUSION_PLANES] Keeping native static traversal ({error:#})");
    }
    runtime::configure(
        enabled,
        performance.occlusion_planes_max_per_cell,
        performance.occlusion_planes_grid_radius,
        &performance.occlusion_planes_cache_path,
        performance.occlusion_planes_debug_log,
    );
}

/// Route one native lifecycle event to the occlusion-plane runtime.
pub(crate) fn observe_event(event: crate::events::EngineEvent) {
    runtime::observe_event(event);
}

/// Read the occlusion-plane runtime counters for the dashboard.
pub(crate) fn dashboard_counters() -> runtime::DashboardCounters {
    runtime::dashboard_counters()
}

/// Dashboard events count whole static subtrees omitted during main draws.
pub(super) fn evidence() -> crate::mods::feature_probe::Evidence {
    crate::mods::feature_probe::Evidence::counted(
        runtime::dashboard_counters().ready != 0,
        visibility::rejected(),
    )
}
