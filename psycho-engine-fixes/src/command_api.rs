//! Command ABI for late host adapters.
//!
//! The xNVSE helper owns command registration. The core owns command behavior
//! and returns text through a caller-owned buffer so no allocation crosses DLLs.
//! Dashboard queries likewise use an exact-version, fixed-width snapshot. ABI
//! revisions preserve published prefixes, while exact version and size checks
//! make mixed helper/core installations fail unavailable.

use std::{mem::size_of, ptr};

use libmimalloc::process_info::MiMallocProcessInfo;

use crate::mods::{
    engine_fixes, feature_evidence,
    heap_replacer::{
        AllocatorMode, current_mode,
        gheap::{allocator, block, pool, va_alloc, vas, watchdog},
        mem_report, mem_stats, requested_mode,
    },
};

const COMMAND_INFO: u32 = 1;

#[derive(Clone, Copy)]
enum Command {
    Info,
}

impl Command {
    fn from_id(id: u32) -> Option<Self> {
        match id {
            COMMAND_INFO => Some(Self::Info),
            _ => None,
        }
    }

    fn run(self) -> CommandResponse {
        match self {
            Self::Info => {
                let mut report = mem_report::detailed_report();
                engine_fixes::append_diagnostic_report(&mut report);
                CommandResponse::text(report)
            }
        }
    }
}

struct CommandResponse {
    text: String,
}

impl CommandResponse {
    fn text(text: String) -> Self {
        Self { text }
    }

    unsafe fn write_to(self, output: &mut CommandOutput) {
        let bytes = self.text.as_bytes();
        output.written = bytes.len();
        output.flags = 0;
        output.result = 0.0;

        if !output.text.is_null() && output.text_len > 0 {
            let copy_len = bytes.len().min(output.text_len);
            unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), output.text, copy_len) };
        }
    }
}

/// Caller-owned output buffer for `PsychoEngineFixes_RunCommand`.
///
/// `written` is always the full response length, even when `text_len` is too
/// small and the text is truncated.
#[repr(C)]
pub struct CommandOutput {
    pub text: *mut u8,
    pub text_len: usize,
    pub written: usize,
    pub result: f64,
    pub flags: u32,
}

/// Exact dashboard structure revision shared with the late-bound helper.
pub const DASHBOARD_ABI_VERSION: u32 = 7;

pub const DASHBOARD_FLAG_CORE_READY: u32 = 1 << 0;
pub const DASHBOARD_FLAG_PRE_CRT_BOUNDARY: u32 = 1 << 1;
pub const DASHBOARD_FLAG_VAS_VALID: u32 = 1 << 2;
pub const DASHBOARD_FLAG_BLOCK_SAMPLE_VALID: u32 = 1 << 3;
pub const DASHBOARD_FLAG_PROCESS_SAMPLE_VALID: u32 = 1 << 4;
/// gheap pool, metadata, block and direct-VA fields describe live tiers (mode 2).
pub const DASHBOARD_FLAG_GHEAP_TIERS: u32 = 1 << 5;
/// `scrap_live_bytes` describes the replacement scrap heap (modes 1, 2, 3).
pub const DASHBOARD_FLAG_SCRAP_HEAP: u32 = 1 << 6;
/// The `vas_map_*` fields hold a completed dashboard walk.
pub const DASHBOARD_FLAG_VAS_MAP_VALID: u32 = 1 << 7;
/// The `feature_*` fields hold a live feature sample.
pub const DASHBOARD_FLAG_FEATURES_VALID: u32 = 1 << 8;

/// Address-space map cells; see `vas::OccupancyMap`.
pub const DASHBOARD_VAS_MAP_CELLS: usize = vas::MAP_CELLS;
/// Feature slots; see `crate::mods::feature_evidence`.
pub const DASHBOARD_FEATURE_CAPACITY: usize = feature_evidence::CAPACITY;
const FEATURE_WORDS: usize = DASHBOARD_FEATURE_CAPACITY.div_ceil(64);

const DASHBOARD_REFRESH_VAS: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct DashboardHeader {
    struct_size: u32,
    abi_version: u32,
}

/// Versioned, caller-owned dashboard snapshot.
///
/// Every field is a fixed-width scalar so no Rust allocation, pointer, or
/// enum representation crosses the helper/core DLL boundary.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DashboardSnapshot {
    pub struct_size: u32,
    pub abi_version: u32,
    pub flags: u32,
    pub allocator_mode: u32,
    pub sample_time_ms: u64,
    pub process_sample_time_ms: u64,
    pub vas_sample_time_ms: u64,
    pub process_rss_bytes: u64,
    pub process_peak_rss_bytes: u64,
    pub process_commit_bytes: u64,
    pub process_peak_commit_bytes: u64,
    pub process_page_faults: u64,
    pub vas_free_bytes: u64,
    pub vas_largest_hole_bytes: u64,
    pub vas_committed_bytes: u64,
    pub vas_reserved_bytes: u64,
    pub vas_holes: u64,
    pub pool_live_cells: u64,
    pub pool_committed_bytes: u64,
    pub pool_reserved_bytes: u64,
    pub pool_metadata_bytes: u64,
    pub pool_metadata_reserved_bytes: u64,
    pub block_slots: u64,
    pub block_live_allocations: u64,
    pub block_live_bytes: u64,
    pub block_committed_bytes: u64,
    pub direct_live_bytes: u64,
    pub direct_peak_bytes: u64,
    pub direct_max_allocation_bytes: u64,
    pub scrap_live_bytes: u64,
    pub pool_exhaustions: u64,
    pub block_overflows: u64,
    pub block_failures: u64,
    pub direct_allocations: u64,
    pub direct_frees: u64,
    pub direct_failures: u64,
    pub save_attempts: u64,
    pub save_commits: u64,
    pub save_aborts: u64,
    pub save_rejections: u64,
    pub task_dispatches: u64,
    pub task_rejections: u64,
    pub task_release_guards: u64,
    pub task_tombstones: u64,
    pub io_workers: u64,
    pub io_transactions: u64,
    pub io_contentions: u64,
    pub io_fallbacks: u64,
    pub lod_demands: u64,
    pub lod_early_demands: u64,
    pub lod_retained_demands: u64,
    pub lod_current_cells: u64,
    pub lod_current_references: u64,
    pub lod_stale_retirements_prevented: u64,
    pub speedtree_materializations: u64,
    pub speedtree_completions: u64,
    pub speedtree_materialization_contentions: u64,
    pub speedtree_compute_transactions: u64,
    pub speedtree_compute_contentions: u64,
    pub speedtree_waiters: u64,
    pub speedtree_max_materialization_wait_us: u64,
    pub speedtree_max_compute_wait_us: u64,
    /// Invalid encounter-zone forms rejected before changed-form RTTI.
    pub encounter_zone_load_rejections: u64,
    /// Invalid encounter-zone results rejected by the shared resolver hook.
    pub encounter_zone_access_rejections: u64,
    /// Exact encounter-zone sources removed or cleared at runtime.
    pub encounter_zone_repairs: u64,
    /// False-predicate retirements sent through the canonical native remover.
    pub cell_render_forced_cleanups: u64,
    /// Post-install replacements of the active retirement dispatch block.
    pub cell_render_patch_ownership_losses: u64,
    /// Occlusion planes: configured (1) or off (0).
    pub occlusion_configured: u64,
    /// Occlusion planes: activated at the lifecycle `Ready` event (1) or not (0).
    pub occlusion_ready: u64,
    /// Occlusion planes: a cell walk is in flight (1) or idle (0).
    pub occlusion_generation_running: u64,
    /// Occlusion planes: configured loaded-grid radius.
    pub occlusion_grid_radius: u64,
    /// Occlusion planes: shared injected-plane budget.
    pub occlusion_max_per_cell: u64,
    /// Occlusion planes: planes currently tracked in the engine list.
    pub occlusion_tracked_planes: u64,
    /// Occlusion planes: tracked planes the engine admitted for the camera.
    pub occlusion_active_planes: u64,
    /// Occlusion planes: cells in the persistent plane cache.
    pub occlusion_cached_cells: u64,
    /// Occlusion planes: current cell kind (0 none, 1 interior, 2 exterior).
    pub occlusion_cell_kind: u64,
    /// Occlusion planes: interior cell `FormID` (0 for exterior).
    pub occlusion_cell_form_id: u64,
    /// Occlusion planes: exterior cell grid X (sign-extended).
    pub occlusion_cell_x: i64,
    /// Occlusion planes: exterior cell grid Y (sign-extended).
    pub occlusion_cell_y: i64,
    /// Occlusion planes: exterior worldspace `FormID` (0 for interior).
    pub occlusion_worldspace_form_id: u64,
    /// Occlusion planes: completed cell rebuilds this session.
    pub occlusion_rebuilds: u64,
    /// Occlusion planes: wall time of the last completed generation (ms).
    pub occlusion_last_generation_ms: u64,
    /// Occlusion planes: planes created this session.
    pub occlusion_planes_created: u64,
    /// Occlusion planes: planes removed this session.
    pub occlusion_planes_removed: u64,
    /// Occlusion planes: rebuilds served from the persistent cache.
    pub occlusion_cache_hits: u64,
    /// Occlusion planes: candidates offered to the last rebuild.
    pub occlusion_last_candidates: u64,
    /// Occlusion planes: planes selected by the last rebuild.
    pub occlusion_last_selected: u64,
    /// Occlusion planes: planes created by the last rebuild.
    pub occlusion_last_created: u64,
    /// Occlusion planes: planes removed by the last rebuild.
    pub occlusion_last_removed: u64,
    /// Occlusion planes: last rebuild came from the cache (1) or regenerated (0).
    pub occlusion_last_from_cache: u64,
    /// Mode the config asked for (`u32::MAX` until startup decides). It differs
    /// from `allocator_mode` after an allocator fallback.
    pub requested_allocator_mode: u32,
    /// Features described by the `feature_*` fields.
    pub feature_count: u32,
    pub vas_largest_hole_base: u64,
    pub vas_second_hole_bytes: u64,
    pub vas_commit_private_bytes: u64,
    pub vas_commit_mapped_bytes: u64,
    pub vas_commit_image_bytes: u64,
    pub vas_regions: u64,
    pub vas_map_sample_time_ms: u64,
    /// Largest free range of the map's own walk.
    pub vas_map_largest_base: u64,
    pub vas_map_largest_bytes: u64,
    /// Share of each 32 MiB cell (0..=255) per state; see `vas::OccupancyMap`.
    pub vas_map_free: [u8; DASHBOARD_VAS_MAP_CELLS],
    pub vas_map_reserved: [u8; DASHBOARD_VAS_MAP_CELLS],
    pub vas_map_private: [u8; DASHBOARD_VAS_MAP_CELLS],
    pub vas_map_other: [u8; DASHBOARD_VAS_MAP_CELLS],
    /// Bit `i` set: the startup config enabled feature `i`.
    pub feature_configured: [u64; FEATURE_WORDS],
    /// Bit `i` set: feature `i` is present in the process now.
    pub feature_live: [u64; FEATURE_WORDS],
    /// Bit `i` set: `feature_events[i]` is a real activity count.
    pub feature_counted: [u64; FEATURE_WORDS],
    /// Cumulative interventions or work per feature this session.
    pub feature_events: [u64; DASHBOARD_FEATURE_CAPACITY],
}

const _: () = assert!(size_of::<DashboardSnapshot>() == 2112);

impl Default for DashboardSnapshot {
    fn default() -> Self {
        Self {
            struct_size: size_of::<Self>() as u32,
            abi_version: DASHBOARD_ABI_VERSION,
            flags: 0,
            allocator_mode: u32::MAX,
            sample_time_ms: 0,
            process_sample_time_ms: 0,
            vas_sample_time_ms: 0,
            process_rss_bytes: 0,
            process_peak_rss_bytes: 0,
            process_commit_bytes: 0,
            process_peak_commit_bytes: 0,
            process_page_faults: 0,
            vas_free_bytes: 0,
            vas_largest_hole_bytes: 0,
            vas_committed_bytes: 0,
            vas_reserved_bytes: 0,
            vas_holes: 0,
            pool_live_cells: 0,
            pool_committed_bytes: 0,
            pool_reserved_bytes: 0,
            pool_metadata_bytes: 0,
            pool_metadata_reserved_bytes: 0,
            block_slots: 0,
            block_live_allocations: 0,
            block_live_bytes: 0,
            block_committed_bytes: 0,
            direct_live_bytes: 0,
            direct_peak_bytes: 0,
            direct_max_allocation_bytes: 0,
            scrap_live_bytes: 0,
            pool_exhaustions: 0,
            block_overflows: 0,
            block_failures: 0,
            direct_allocations: 0,
            direct_frees: 0,
            direct_failures: 0,
            save_attempts: 0,
            save_commits: 0,
            save_aborts: 0,
            save_rejections: 0,
            task_dispatches: 0,
            task_rejections: 0,
            task_release_guards: 0,
            task_tombstones: 0,
            io_workers: 0,
            io_transactions: 0,
            io_contentions: 0,
            io_fallbacks: 0,
            lod_demands: 0,
            lod_early_demands: 0,
            lod_retained_demands: 0,
            lod_current_cells: 0,
            lod_current_references: 0,
            lod_stale_retirements_prevented: 0,
            speedtree_materializations: 0,
            speedtree_completions: 0,
            speedtree_materialization_contentions: 0,
            speedtree_compute_transactions: 0,
            speedtree_compute_contentions: 0,
            speedtree_waiters: 0,
            speedtree_max_materialization_wait_us: 0,
            speedtree_max_compute_wait_us: 0,
            encounter_zone_load_rejections: 0,
            encounter_zone_access_rejections: 0,
            encounter_zone_repairs: 0,
            cell_render_forced_cleanups: 0,
            cell_render_patch_ownership_losses: 0,
            occlusion_configured: 0,
            occlusion_ready: 0,
            occlusion_generation_running: 0,
            occlusion_grid_radius: 0,
            occlusion_max_per_cell: 0,
            occlusion_tracked_planes: 0,
            occlusion_active_planes: 0,
            occlusion_cached_cells: 0,
            occlusion_cell_kind: 0,
            occlusion_cell_form_id: 0,
            occlusion_cell_x: 0,
            occlusion_cell_y: 0,
            occlusion_worldspace_form_id: 0,
            occlusion_rebuilds: 0,
            occlusion_last_generation_ms: 0,
            occlusion_planes_created: 0,
            occlusion_planes_removed: 0,
            occlusion_cache_hits: 0,
            occlusion_last_candidates: 0,
            occlusion_last_selected: 0,
            occlusion_last_created: 0,
            occlusion_last_removed: 0,
            occlusion_last_from_cache: 0,
            requested_allocator_mode: u32::MAX,
            feature_count: 0,
            vas_largest_hole_base: 0,
            vas_second_hole_bytes: 0,
            vas_commit_private_bytes: 0,
            vas_commit_mapped_bytes: 0,
            vas_commit_image_bytes: 0,
            vas_regions: 0,
            vas_map_sample_time_ms: 0,
            vas_map_largest_base: 0,
            vas_map_largest_bytes: 0,
            vas_map_free: [0; DASHBOARD_VAS_MAP_CELLS],
            vas_map_reserved: [0; DASHBOARD_VAS_MAP_CELLS],
            vas_map_private: [0; DASHBOARD_VAS_MAP_CELLS],
            vas_map_other: [0; DASHBOARD_VAS_MAP_CELLS],
            feature_configured: [0; FEATURE_WORDS],
            feature_live: [0; FEATURE_WORDS],
            feature_counted: [0; FEATURE_WORDS],
            feature_events: [0; DASHBOARD_FEATURE_CAPACITY],
        }
    }
}

/// Run a diagnostic/control command requested by a host adapter.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PsychoEngineFixes_RunCommand(
    command: u32,
    output: *mut CommandOutput,
) -> i32 {
    if output.is_null() {
        return 0;
    }

    if !crate::entry::is_initialized() {
        return 0;
    }

    let Some(command) = Command::from_id(command) else {
        return 0;
    };

    unsafe { command.run().write_to(&mut *output) };
    1
}

/// Fill a structured diagnostics snapshot for an already-loaded host adapter.
///
/// This may be called from the helper's background sampling thread. It does no
/// engine mutation and never waits for the gheap block lock.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PsychoEngineFixes_QueryDashboard(
    output: *mut DashboardSnapshot,
) -> i32 {
    if output.is_null() || !crate::entry::is_initialized() {
        return 0;
    }

    // Read only the mandatory prefix before accepting the caller's advertised
    // storage size. This keeps malformed or older callers from making us read
    // the entire version-1 payload merely to reject it.
    let header = unsafe { ptr::read(output.cast::<DashboardHeader>()) };
    if !dashboard_header_supported(&header) {
        return 0;
    }

    let mode = current_mode();
    let process = dashboard_process_snapshot(mode);
    let engine = engine_fixes::dashboard_counters();
    let occlusion = crate::mods::perf::occlusion_dashboard_counters();
    let mut snapshot = DashboardSnapshot {
        flags: DASHBOARD_FLAG_CORE_READY,
        allocator_mode: mode.map_or(u32::MAX, |mode| u32::from(mode.config_value())),
        requested_allocator_mode: requested_mode()
            .map_or(u32::MAX, |mode| u32::from(mode.config_value())),
        sample_time_ms: u64::from(libpsycho::os::windows::winapi::get_tick_count()),
        pool_live_cells: pool::live_cells() as u64,
        pool_committed_bytes: pool::committed_bytes() as u64,
        pool_reserved_bytes: pool::reserved_bytes() as u64,
        pool_metadata_bytes: pool::metadata_bytes() as u64,
        pool_metadata_reserved_bytes: pool::metadata_reserved_bytes() as u64,
        direct_live_bytes: va_alloc::live_bytes(),
        direct_peak_bytes: va_alloc::peak_live_bytes(),
        direct_max_allocation_bytes: va_alloc::max_allocation_bytes(),
        scrap_live_bytes: mem_stats::global().scrap_heap_allocated(),
        pool_exhaustions: pool::exhaust_count(),
        block_overflows: allocator::block_overflow_count(),
        block_failures: block::fail_count(),
        direct_allocations: va_alloc::alloc_count(),
        direct_frees: va_alloc::free_count(),
        direct_failures: va_alloc::fail_count(),
        save_attempts: engine.save_attempts,
        save_commits: engine.save_commits,
        save_aborts: engine.save_aborts,
        save_rejections: engine.save_rejections,
        task_dispatches: engine.task_dispatches,
        task_rejections: engine.task_rejections,
        task_release_guards: engine.task_release_guards,
        task_tombstones: engine.task_tombstones,
        io_workers: engine.io_workers,
        io_transactions: engine.io_transactions,
        io_contentions: engine.io_contentions,
        io_fallbacks: engine.io_fallbacks,
        lod_demands: engine.lod_demands,
        lod_early_demands: engine.lod_early_demands,
        lod_retained_demands: engine.lod_retained_demands,
        lod_current_cells: engine.lod_current_cells,
        lod_current_references: engine.lod_current_references,
        lod_stale_retirements_prevented: engine.lod_stale_retirements_prevented,
        speedtree_materializations: engine.speedtree_materializations,
        speedtree_completions: engine.speedtree_completions,
        speedtree_materialization_contentions: engine.speedtree_materialization_contentions,
        speedtree_compute_transactions: engine.speedtree_compute_transactions,
        speedtree_compute_contentions: engine.speedtree_compute_contentions,
        speedtree_waiters: engine.speedtree_waiters,
        speedtree_max_materialization_wait_us: engine.speedtree_max_materialization_wait_us,
        speedtree_max_compute_wait_us: engine.speedtree_max_compute_wait_us,
        encounter_zone_load_rejections: engine.encounter_zone_load_rejections,
        encounter_zone_access_rejections: engine.encounter_zone_access_rejections,
        encounter_zone_repairs: engine.encounter_zone_repairs,
        cell_render_forced_cleanups: engine.cell_render_forced_cleanups,
        cell_render_patch_ownership_losses: engine.cell_render_patch_ownership_losses,
        occlusion_configured: occlusion.configured,
        occlusion_ready: occlusion.ready,
        occlusion_generation_running: occlusion.generation_running,
        occlusion_grid_radius: occlusion.grid_radius,
        occlusion_max_per_cell: occlusion.max_per_cell,
        occlusion_tracked_planes: occlusion.tracked,
        occlusion_active_planes: occlusion.active,
        occlusion_cached_cells: occlusion.cached_cells,
        occlusion_cell_kind: occlusion.cell_kind,
        occlusion_cell_form_id: occlusion.cell_form_id,
        occlusion_cell_x: occlusion.cell_x,
        occlusion_cell_y: occlusion.cell_y,
        occlusion_worldspace_form_id: occlusion.worldspace_form_id,
        occlusion_rebuilds: occlusion.rebuilds,
        occlusion_last_generation_ms: occlusion.last_generation_ms,
        occlusion_planes_created: occlusion.planes_created,
        occlusion_planes_removed: occlusion.planes_removed,
        occlusion_cache_hits: occlusion.cache_hits,
        occlusion_last_candidates: occlusion.last_candidates,
        occlusion_last_selected: occlusion.last_selected,
        occlusion_last_created: occlusion.last_created,
        occlusion_last_removed: occlusion.last_removed,
        occlusion_last_from_cache: occlusion.last_from_cache,
        ..DashboardSnapshot::default()
    };

    if let Some(process) = process {
        snapshot.flags |= DASHBOARD_FLAG_PROCESS_SAMPLE_VALID;
        snapshot.process_sample_time_ms = process.sample_time_ms;
        snapshot.process_rss_bytes = process.rss;
        snapshot.process_peak_rss_bytes = process.peak_rss;
        snapshot.process_commit_bytes = process.commit;
        snapshot.process_peak_commit_bytes = process.peak_commit;
        snapshot.process_page_faults = process.page_faults;
    }

    if crate::entry::has_pre_crt_startup_boundary() {
        snapshot.flags |= DASHBOARD_FLAG_PRE_CRT_BOUNDARY;
    }
    if let Some((summary, sampled_at_ms)) = vas::cached() {
        snapshot.flags |= DASHBOARD_FLAG_VAS_VALID;
        snapshot.vas_sample_time_ms = u64::from(sampled_at_ms);
        snapshot.vas_free_bytes = summary.total_free as u64;
        snapshot.vas_largest_hole_bytes = summary.largest_free as u64;
        snapshot.vas_committed_bytes = summary.total_commit as u64;
        snapshot.vas_reserved_bytes = summary.total_reserve as u64;
        snapshot.vas_holes = u64::from(summary.holes);
        snapshot.vas_largest_hole_base = summary.largest_base as u64;
        snapshot.vas_second_hole_bytes = summary.second_free as u64;
        snapshot.vas_commit_private_bytes = summary.commit_private as u64;
        snapshot.vas_commit_mapped_bytes = summary.commit_mapped as u64;
        snapshot.vas_commit_image_bytes =
            summary.commit_image.saturating_add(summary.commit_unknown) as u64;
        snapshot.vas_regions = u64::from(summary.regions);
    }
    if let Some(map) = vas::cached_map() {
        snapshot.flags |= DASHBOARD_FLAG_VAS_MAP_VALID;
        snapshot.vas_map_sample_time_ms = u64::from(map.sampled_at_ms);
        snapshot.vas_map_largest_base = map.largest_base as u64;
        snapshot.vas_map_largest_bytes = map.largest_free as u64;
        snapshot.vas_map_free = map.free;
        snapshot.vas_map_reserved = map.reserved;
        snapshot.vas_map_private = map.private;
        snapshot.vas_map_other = map.other;
    }
    if let Ok(config) = crate::config::get_config() {
        let features = feature_evidence::sample(config);
        snapshot.flags |= DASHBOARD_FLAG_FEATURES_VALID;
        snapshot.feature_count = features.count;
        snapshot.feature_configured = features.configured;
        snapshot.feature_live = features.live;
        snapshot.feature_counted = features.counted;
        snapshot.feature_events = features.events;
    }
    // Allocator fields are meaningful only for the committed mode that owns them.
    let gheap = mode == Some(AllocatorMode::GheapAndScrapHeap);
    if mode.is_some_and(|mode| mode != AllocatorMode::Disabled) {
        snapshot.flags |= DASHBOARD_FLAG_SCRAP_HEAP;
    }
    if gheap {
        snapshot.flags |= DASHBOARD_FLAG_GHEAP_TIERS;
    }
    if let Some(blocks) = block::try_snapshot().filter(|_| gheap) {
        snapshot.flags |= DASHBOARD_FLAG_BLOCK_SAMPLE_VALID;
        snapshot.block_slots = blocks.slots as u64;
        snapshot.block_live_allocations = blocks.live_allocations as u64;
        snapshot.block_live_bytes = blocks.live_bytes as u64;
        snapshot.block_committed_bytes = blocks.committed_bytes as u64;
    }

    unsafe { ptr::write(output, snapshot) };
    1
}

/// Run an expensive dashboard refresh on the helper's sampling worker.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PsychoEngineFixes_RequestDashboardRefresh(kind: u32) -> i32 {
    if !crate::entry::is_initialized() || kind != DASHBOARD_REFRESH_VAS {
        return 0;
    }

    i32::from(vas::refresh_for_dashboard().is_some())
}

/// Config key of dashboard feature `index`, as UTF-8 without a terminator.
///
/// Writes the key length to `len` and returns a pointer to static core data
/// that stays valid for the process lifetime, or null past the last feature.
/// Feature ids index the `feature_*` snapshot fields.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PsychoEngineFixes_FeatureKey(index: u32, len: *mut u32) -> *const u8 {
    if len.is_null() || !crate::entry::is_initialized() {
        return ptr::null();
    }
    let Some(key) = feature_evidence::key(index as usize) else {
        return ptr::null();
    };
    // Keys are short literals; the length always fits.
    unsafe { len.write(key.len() as u32) };
    key.as_ptr()
}

/// Longest helper log message accepted, in bytes. Longer text is truncated.
const HOST_LOG_MAX_TEXT_BYTES: usize = 4096;
/// Longest helper log target accepted, in bytes. Longer targets are truncated.
const HOST_LOG_MAX_TARGET_BYTES: usize = 128;

/// Write one log record from a host adapter into the core log.
///
/// The helper DLL has no log file of its own; its diagnostics belong next to
/// the core's so a single log explains a session. `level` uses the `log`
/// crate's numbering (1 = error through 5 = trace). Both strings are
/// caller-owned UTF-8 slices; invalid bytes are replaced. Callable from any
/// thread. Returns 1 when the record was handed to the core logger and 0 when
/// it was rejected or filtered out.
///
/// # Safety
/// Each non-null pointer must be readable for its stated length for the
/// duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn PsychoEngineFixes_LogMessage(
    level: u32,
    target: *const u8,
    target_len: u32,
    text: *const u8,
    text_len: u32,
) -> i32 {
    let Some(level) = host_log_level(level) else {
        return 0;
    };
    if level > log::max_level() {
        return 0;
    }
    let (Some(target), Some(text)) = (
        unsafe { host_log_str(target, target_len, HOST_LOG_MAX_TARGET_BYTES) },
        unsafe { host_log_str(text, text_len, HOST_LOG_MAX_TEXT_BYTES) },
    ) else {
        return 0;
    };

    log::logger().log(
        &log::Record::builder()
            .level(level)
            .target(&target)
            .args(format_args!("{text}"))
            .build(),
    );
    1
}

fn host_log_level(level: u32) -> Option<log::Level> {
    match level {
        1 => Some(log::Level::Error),
        2 => Some(log::Level::Warn),
        3 => Some(log::Level::Info),
        4 => Some(log::Level::Debug),
        5 => Some(log::Level::Trace),
        _ => None,
    }
}

/// Borrow a caller-owned byte slice as text, truncated to `max` bytes.
///
/// # Safety
/// A non-null `ptr` must be readable for `len` bytes.
unsafe fn host_log_str(ptr: *const u8, len: u32, max: usize) -> Option<String> {
    let len = usize::try_from(len).ok()?.min(max);
    if len == 0 {
        return Some(String::new());
    }
    if ptr.is_null() {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn dashboard_process_snapshot(mode: Option<AllocatorMode>) -> Option<watchdog::ProcessSnapshot> {
    if mode == Some(AllocatorMode::GheapAndScrapHeap) {
        return watchdog::process_snapshot();
    }

    let process = MiMallocProcessInfo::get();
    Some(watchdog::ProcessSnapshot {
        sample_time_ms: u64::from(libpsycho::os::windows::winapi::get_tick_count()),
        rss: process.get_current_rss() as u64,
        peak_rss: process.get_peak_rss() as u64,
        commit: process.get_current_commit() as u64,
        peak_commit: process.get_peak_commit() as u64,
        page_faults: process.get_page_faults() as u64,
    })
}

fn dashboard_header_supported(header: &DashboardHeader) -> bool {
    header.struct_size as usize >= size_of::<DashboardSnapshot>()
        && header.abi_version == DASHBOARD_ABI_VERSION
}

#[cfg(test)]
mod tests {
    use super::{
        DASHBOARD_ABI_VERSION, DashboardHeader, DashboardSnapshot, HOST_LOG_MAX_TEXT_BYTES,
        PsychoEngineFixes_LogMessage, dashboard_header_supported,
    };
    use std::{mem::size_of, sync::Mutex};

    #[test]
    fn dashboard_abi_requires_matching_version_and_complete_storage() {
        let snapshot = DashboardSnapshot::default();
        let valid = DashboardHeader {
            struct_size: snapshot.struct_size,
            abi_version: snapshot.abi_version,
        };
        assert!(dashboard_header_supported(&valid));

        let mut old = valid;
        old.struct_size -= 8;
        assert!(!dashboard_header_supported(&old));

        let mut future = valid;
        future.abi_version = DASHBOARD_ABI_VERSION + 1;
        assert!(!dashboard_header_supported(&future));
        assert_eq!(
            snapshot.struct_size as usize,
            size_of::<DashboardSnapshot>()
        );
    }

    struct CaptureLogger(Mutex<Vec<(log::Level, String, String)>>);

    impl log::Log for CaptureLogger {
        fn enabled(&self, _: &log::Metadata<'_>) -> bool {
            true
        }

        fn log(&self, record: &log::Record<'_>) {
            // Other tests in this binary log in parallel; keep only ours.
            if !record.target().starts_with(TEST_TARGET) {
                return;
            }
            self.0.lock().unwrap().push((
                record.level(),
                record.target().to_owned(),
                record.args().to_string(),
            ));
        }

        fn flush(&self) {}
    }

    static CAPTURE: CaptureLogger = CaptureLogger(Mutex::new(Vec::new()));
    const TEST_TARGET: &str = "psycho_engine_fixes_helper::log_test";

    #[test]
    fn helper_log_records_reach_the_core_logger() {
        // This is the only test in the core binary that installs a logger.
        log::set_logger(&CAPTURE).expect("install capture logger");
        log::set_max_level(log::LevelFilter::Info);
        let target = TEST_TARGET;
        let text = "[DASHBOARD] Ready";
        let call = |level: u32, target: &str, text: &[u8]| unsafe {
            PsychoEngineFixes_LogMessage(
                level,
                target.as_ptr(),
                target.len() as u32,
                text.as_ptr(),
                text.len() as u32,
            )
        };

        assert_eq!(call(3, target, text.as_bytes()), 1);
        // Above the core's level, an unknown level, and a null non-empty
        // slice are all rejected without reaching the logger.
        assert_eq!(call(4, target, b"debug"), 0);
        assert_eq!(call(9, target, b"bogus"), 0);
        assert_eq!(
            unsafe { PsychoEngineFixes_LogMessage(2, std::ptr::null(), 4, text.as_ptr(), 1) },
            0
        );
        // Oversized text is truncated and invalid UTF-8 is replaced.
        let long = vec![b'x'; HOST_LOG_MAX_TEXT_BYTES + 10];
        assert_eq!(call(2, target, &long), 1);
        assert_eq!(call(1, target, b"bad \xFF byte"), 1);

        let records = CAPTURE.0.lock().unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(
            records[0],
            (log::Level::Info, target.to_owned(), text.to_owned())
        );
        assert_eq!(records[1].0, log::Level::Warn);
        assert_eq!(records[1].2.len(), HOST_LOG_MAX_TEXT_BYTES);
        assert_eq!(records[2].0, log::Level::Error);
        assert_eq!(records[2].2, "bad \u{FFFD} byte");
    }
}
