//! Late-bound ABI calls into `psycho_engine_fixes.dll`.
//!
//! The helper is loaded by xNVSE after the game is already running. It must not
//! load or initialize the core DLL. Every call below is optional and resolves a
//! single named export only when the helper actually needs it.

use core::{
    ffi::c_void,
    mem::size_of,
    sync::atomic::{AtomicUsize, Ordering},
};

use libpsycho::{
    ffi::fnptr::FnPtr,
    os::windows::winapi::{get_module_handle_w, get_proc_address},
};

const CORE_DLL: &str = "psycho_engine_fixes.dll";
const QUERY_DASHBOARD_EXPORT: &str = "PsychoEngineFixes_QueryDashboard";
const REQUEST_DASHBOARD_REFRESH_EXPORT: &str = "PsychoEngineFixes_RequestDashboardRefresh";
const LOG_MESSAGE_EXPORT: &str = "PsychoEngineFixes_LogMessage";
const FEATURE_KEY_EXPORT: &str = "PsychoEngineFixes_FeatureKey";

pub(crate) const DASHBOARD_ABI_VERSION: u32 = 7;
pub(crate) const DASHBOARD_FLAG_CORE_READY: u32 = 1 << 0;
pub(crate) const DASHBOARD_FLAG_PRE_CRT_BOUNDARY: u32 = 1 << 1;
pub(crate) const DASHBOARD_FLAG_VAS_VALID: u32 = 1 << 2;
pub(crate) const DASHBOARD_FLAG_BLOCK_SAMPLE_VALID: u32 = 1 << 3;
pub(crate) const DASHBOARD_FLAG_PROCESS_SAMPLE_VALID: u32 = 1 << 4;
pub(crate) const DASHBOARD_FLAG_GHEAP_TIERS: u32 = 1 << 5;
pub(crate) const DASHBOARD_FLAG_SCRAP_HEAP: u32 = 1 << 6;
pub(crate) const DASHBOARD_FLAG_VAS_MAP_VALID: u32 = 1 << 7;
pub(crate) const DASHBOARD_FLAG_FEATURES_VALID: u32 = 1 << 8;
pub(crate) const DASHBOARD_VAS_MAP_CELLS: usize = 128;
/// Address bytes per map cell; 128 cells tile the 4 GiB space.
pub(crate) const DASHBOARD_VAS_MAP_CELL_BYTES: u64 = 1 << 25;
pub(crate) const DASHBOARD_FEATURE_CAPACITY: usize = 96;
const FEATURE_WORDS: usize = DASHBOARD_FEATURE_CAPACITY.div_ceil(64);
pub(crate) const DASHBOARD_REFRESH_VAS: u32 = 1;

type QueryDashboardFn = unsafe extern "system" fn(output: *mut DashboardSnapshot) -> i32;
type RequestDashboardRefreshFn = unsafe extern "system" fn(kind: u32) -> i32;
type LogMessageFn = unsafe extern "system" fn(
    level: u32,
    target: *const u8,
    target_len: u32,
    text: *const u8,
    text_len: u32,
) -> i32;
type FeatureKeyFn = unsafe extern "system" fn(index: u32, len: *mut u32) -> *const u8;

static QUERY_DASHBOARD: AtomicUsize = AtomicUsize::new(0);
static REQUEST_DASHBOARD_REFRESH: AtomicUsize = AtomicUsize::new(0);
static LOG_MESSAGE: AtomicUsize = AtomicUsize::new(0);
static FEATURE_KEY: AtomicUsize = AtomicUsize::new(0);

/// Exact mirror of the core's version-7 plain-data dashboard ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct DashboardSnapshot {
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
    pub occlusion_configured: u64,
    pub occlusion_ready: u64,
    pub occlusion_generation_running: u64,
    pub occlusion_grid_radius: u64,
    pub occlusion_max_per_cell: u64,
    pub occlusion_tracked_planes: u64,
    pub occlusion_active_planes: u64,
    pub occlusion_cached_cells: u64,
    pub occlusion_cell_kind: u64,
    pub occlusion_cell_form_id: u64,
    pub occlusion_cell_x: i64,
    pub occlusion_cell_y: i64,
    pub occlusion_worldspace_form_id: u64,
    pub occlusion_rebuilds: u64,
    pub occlusion_last_generation_ms: u64,
    pub occlusion_planes_created: u64,
    pub occlusion_planes_removed: u64,
    pub occlusion_cache_hits: u64,
    pub occlusion_last_candidates: u64,
    pub occlusion_last_selected: u64,
    pub occlusion_last_created: u64,
    pub occlusion_last_removed: u64,
    pub occlusion_last_from_cache: u64,
    pub requested_allocator_mode: u32,
    pub feature_count: u32,
    pub vas_largest_hole_base: u64,
    pub vas_second_hole_bytes: u64,
    pub vas_commit_private_bytes: u64,
    pub vas_commit_mapped_bytes: u64,
    pub vas_commit_image_bytes: u64,
    pub vas_regions: u64,
    pub vas_map_sample_time_ms: u64,
    pub vas_map_largest_base: u64,
    pub vas_map_largest_bytes: u64,
    pub vas_map_free: [u8; DASHBOARD_VAS_MAP_CELLS],
    pub vas_map_reserved: [u8; DASHBOARD_VAS_MAP_CELLS],
    pub vas_map_private: [u8; DASHBOARD_VAS_MAP_CELLS],
    pub vas_map_other: [u8; DASHBOARD_VAS_MAP_CELLS],
    pub feature_configured: [u64; FEATURE_WORDS],
    pub feature_live: [u64; FEATURE_WORDS],
    pub feature_counted: [u64; FEATURE_WORDS],
    pub feature_events: [u64; DASHBOARD_FEATURE_CAPACITY],
}

const _: () = assert!(size_of::<DashboardSnapshot>() == 2112);

impl Default for DashboardSnapshot {
    fn default() -> Self {
        // SAFETY: every field is an integer or an integer array, for which the
        // all-zero bit pattern is a valid value.
        unsafe { core::mem::zeroed() }
    }
}

impl DashboardSnapshot {
    fn request() -> Self {
        Self {
            struct_size: size_of::<Self>() as u32,
            abi_version: DASHBOARD_ABI_VERSION,
            allocator_mode: u32::MAX,
            requested_allocator_mode: u32::MAX,
            ..Self::default()
        }
    }

    /// Whether `flag` is set.
    pub(crate) fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }
}

/// What the core observed for one feature in a snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct FeatureSample {
    pub configured: bool,
    pub live: bool,
    /// Cumulative activity, when the feature's module counts it.
    pub events: Option<u64>,
}

impl DashboardSnapshot {
    /// Feature `index` of this snapshot, or `None` past `feature_count`.
    pub(crate) fn feature(&self, index: usize) -> Option<FeatureSample> {
        if !self.has(DASHBOARD_FLAG_FEATURES_VALID)
            || index >= (self.feature_count as usize).min(DASHBOARD_FEATURE_CAPACITY)
        {
            return None;
        }
        let bit = |mask: &[u64; FEATURE_WORDS]| mask[index / 64] >> (index % 64) & 1 != 0;
        Some(FeatureSample {
            configured: bit(&self.feature_configured),
            live: bit(&self.feature_live),
            events: bit(&self.feature_counted).then_some(self.feature_events[index]),
        })
    }
}

/// Config keys of the core's dashboard features, in feature-id order.
///
/// Empty when the core is absent or predates the export. Keys point into the
/// core's static data, which stays loaded for the process lifetime; they are
/// copied here so no borrowed pointer outlives this call.
pub(crate) fn feature_keys() -> Vec<String> {
    let Some(function) = resolve_feature_key() else {
        return Vec::new();
    };
    let mut keys = Vec::new();
    for index in 0..DASHBOARD_FEATURE_CAPACITY as u32 {
        let mut len = 0u32;
        let ptr = unsafe { function(index, &mut len) };
        if ptr.is_null() || len as usize > 128 {
            break;
        }
        // SAFETY: the core returns a pointer to `len` bytes of static UTF-8.
        let bytes = unsafe { core::slice::from_raw_parts(ptr, len as usize) };
        keys.push(String::from_utf8_lossy(bytes).into_owned());
    }
    keys
}

/// Query a structured snapshot without loading or initializing the core DLL.
pub(crate) fn query_dashboard() -> Option<DashboardSnapshot> {
    let function = resolve_query_dashboard()?;
    let mut snapshot = DashboardSnapshot::request();
    if unsafe { function(&mut snapshot) } == 0 {
        return None;
    }
    (snapshot.abi_version == DASHBOARD_ABI_VERSION
        && snapshot.struct_size as usize >= size_of::<DashboardSnapshot>())
    .then_some(snapshot)
}

pub(crate) fn has_dashboard_api() -> bool {
    resolve_query_dashboard().is_some() && resolve_request_dashboard_refresh().is_some()
}

pub(crate) fn request_dashboard_refresh(kind: u32) -> bool {
    let Some(function) = resolve_request_dashboard_refresh() else {
        return false;
    };
    unsafe { function(kind) != 0 }
}

/// Write one record into the core log. Returns false when the core is absent,
/// predates this export, or filtered the record out.
pub(crate) fn log_message(level: log::Level, target: &str, text: &str) -> bool {
    let Some(function) = resolve_log_message() else {
        return false;
    };
    // `log::Level` is numbered 1 (error) through 5 (trace), matching the
    // core export's contract.
    let level = level as u32;
    let target_len = u32::try_from(target.len()).unwrap_or(u32::MAX);
    let text_len = u32::try_from(text.len()).unwrap_or(u32::MAX);
    unsafe { function(level, target.as_ptr(), target_len, text.as_ptr(), text_len) != 0 }
}

fn resolve_feature_key() -> Option<FeatureKeyFn> {
    let ptr = resolve_cached(&FEATURE_KEY, FEATURE_KEY_EXPORT)?;

    unsafe { FnPtr::<FeatureKeyFn>::from_raw(ptr as *mut c_void) }
        .ok()
        .map(|function| function.as_fn())
}

fn resolve_log_message() -> Option<LogMessageFn> {
    let ptr = resolve_cached(&LOG_MESSAGE, LOG_MESSAGE_EXPORT)?;

    unsafe { FnPtr::<LogMessageFn>::from_raw(ptr as *mut c_void) }
        .ok()
        .map(|function| function.as_fn())
}

fn resolve_query_dashboard() -> Option<QueryDashboardFn> {
    let ptr = resolve_cached(&QUERY_DASHBOARD, QUERY_DASHBOARD_EXPORT)?;

    unsafe { FnPtr::<QueryDashboardFn>::from_raw(ptr as *mut c_void) }
        .ok()
        .map(|function| function.as_fn())
}

fn resolve_request_dashboard_refresh() -> Option<RequestDashboardRefreshFn> {
    let ptr = resolve_cached(&REQUEST_DASHBOARD_REFRESH, REQUEST_DASHBOARD_REFRESH_EXPORT)?;

    unsafe { FnPtr::<RequestDashboardRefreshFn>::from_raw(ptr as *mut c_void) }
        .ok()
        .map(|function| function.as_fn())
}

fn resolve_cached(cache: &AtomicUsize, export_name: &str) -> Option<usize> {
    let cached = cache.load(Ordering::Acquire);
    if cached != 0 {
        return Some(cached);
    }

    // Use GetModuleHandle only. If the core was not loaded by syringe,
    // the helper must stay passive instead of loading it from the xNVSE path.
    let module = get_module_handle_w(Some(CORE_DLL)).ok()?;
    let proc = get_proc_address(module, export_name).ok()? as usize;

    cache.store(proc, Ordering::Release);
    Some(proc)
}

#[cfg(test)]
mod tests {
    use super::{DASHBOARD_ABI_VERSION, DashboardSnapshot};
    use std::mem::size_of;

    #[test]
    fn dashboard_request_advertises_exact_storage() {
        let request = DashboardSnapshot::request();
        assert_eq!(request.abi_version, DASHBOARD_ABI_VERSION);
        assert_eq!(request.struct_size as usize, size_of::<DashboardSnapshot>());
    }
}
