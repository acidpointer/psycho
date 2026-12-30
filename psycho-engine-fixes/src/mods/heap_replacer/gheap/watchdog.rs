//! Background memory telemetry thread.
//!
//! Polls process memory periodically, tracks growth rate via integer EMA,
//! and emits diagnostic logs.
//!
//! The watchdog does NOT call havok_gc or mi_collect. An earlier design
//! ran them on this thread under the assumption that havok_gc only
//! touched hkMemorySystem and not the physics world; a crash in AI
//! Linear Task Thread state ruled that out. FUN_00c459d0 takes the
//! Havok critical section and then calls into entity / broadphase
//! helpers that the main thread is mutating concurrently -- so off
//! the main thread it races with the physics step and frees objects
//! the stepper is walking.
//!
//! The watchdog never performs engine cleanup or allocator mutation. A
//! detailed sample that proves pressure or excess empty retention publishes an atomic
//! request. The post-threads frame continuation may then release only
//! fully empty allocator-owned VirtualAlloc blocks.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};

use libmimalloc::process_info::MiMallocProcessInfo;

use super::engine::globals;
use super::hang::HangReporter;
use super::pressure::PressureRelief;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Poll interval in milliseconds.
///
/// `mi_process_info` reaches Windows process accounting APIs
/// (`GetProcessTimes` / `GetProcessMemoryInfo`). Polling it at 250ms
/// caused visible 1-3ms frame hitches on high-FPS playthroughs. Keep
/// this watchdog on a diagnostics cadence instead of a frame-pacing
/// cadence.
const POLL_MS: u32 = 5_000;

/// Detailed allocator/VAS diagnostics interval (every N polls).
///
/// The five-second poll keeps growth tracking and failed-reservation retry
/// state responsive. Full process-map walks, allocator snapshots, sorting, and
/// log writes are support telemetry and stay off the frame-pacing cadence.
const DETAIL_INTERVAL: u32 = 12;

/// Human-facing summary interval. One summary accompanies each detailed poll.
const INFO_SUMMARY_INTERVAL: u32 = DETAIL_INTERVAL;

/// Growth thresholds as fraction of headroom (available_vas - baseline).
/// Proportional thresholds adapt to any modpack size:
///   Light (headroom=2596MB): normal=779, aggressive=1298, critical=1817
///   Heavy (headroom=1960MB): normal=588, aggressive=980, critical=1372
///
/// Fallback absolute values used when headroom is not yet calibrated.
const NORMAL_GROWTH_PCT: f64 = 0.30;
const AGGRESSIVE_GROWTH_PCT: f64 = 0.50;
const CRITICAL_GROWTH_PCT: f64 = 0.70;

/// Absolute fallback thresholds before headroom is calibrated.
const NORMAL_GROWTH_FALLBACK: usize = 500 * 1024 * 1024;
const CRITICAL_GROWTH_FALLBACK: usize = 1200 * 1024 * 1024;

/// During loading, lower all thresholds by this amount.
const LOADING_THRESHOLD_REDUCTION: usize = 200 * 1024 * 1024; // 200MB

/// Fallback absolute threshold (bytes) used when baseline is not yet
/// calibrated. Prevents a blind spot during early gameplay before
/// Phase 10 runs calibration. Normal gameplay commit is ~800MB-1.2GB;
/// 2GB is high enough to avoid false positives during startup but low
/// enough to catch pathological early spikes.
const FALLBACK_ABSOLUTE_THRESHOLD: usize = 2 * 1024 * 1024 * 1024; // 2GB

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum PressureState {
    Normal = 0,
    Watch = 1,
    High = 2,
}

// ---------------------------------------------------------------------------
// Shared atomic state (read by main thread, written by watchdog)
// ---------------------------------------------------------------------------

/// Smoothed commit growth rate in bytes/second (can be negative).
static GROWTH_RATE: AtomicI32 = AtomicI32::new(0);

/// Last commit sample for rate computation.
static LAST_COMMIT: AtomicUsize = AtomicUsize::new(0);
static COMMIT_STATE: AtomicUsize = AtomicUsize::new(PressureState::Normal as usize);
static FREE_VAS_STATE: AtomicUsize = AtomicUsize::new(PressureState::Normal as usize);
static HOLE_STATE: AtomicUsize = AtomicUsize::new(PressureState::Normal as usize);
static LAST_POOL_EXHAUST: AtomicU64 = AtomicU64::new(0);
static LAST_BLOCK_OVERFLOW: AtomicU64 = AtomicU64::new(0);
static LAST_BLOCK_FAILURE: AtomicU64 = AtomicU64::new(0);
static LAST_VA_FAILURE: AtomicU64 = AtomicU64::new(0);

static PROCESS_SAMPLE_GENERATION: AtomicU32 = AtomicU32::new(0);
static PROCESS_SAMPLE_TIME_MS: AtomicU64 = AtomicU64::new(0);
static PROCESS_RSS: AtomicU64 = AtomicU64::new(0);
static PROCESS_PEAK_RSS: AtomicU64 = AtomicU64::new(0);
static PROCESS_COMMIT: AtomicU64 = AtomicU64::new(0);
static PROCESS_PEAK_COMMIT: AtomicU64 = AtomicU64::new(0);
static PROCESS_PAGE_FAULTS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Default)]
pub(crate) struct ProcessSnapshot {
    pub sample_time_ms: u64,
    pub rss: u64,
    pub peak_rss: u64,
    pub commit: u64,
    pub peak_commit: u64,
    pub page_faults: u64,
}

pub(crate) fn process_snapshot() -> Option<ProcessSnapshot> {
    for _ in 0..3 {
        let before = PROCESS_SAMPLE_GENERATION.load(Ordering::Acquire);
        if before == 0 || before & 1 != 0 {
            continue;
        }
        let snapshot = ProcessSnapshot {
            sample_time_ms: PROCESS_SAMPLE_TIME_MS.load(Ordering::Relaxed),
            rss: PROCESS_RSS.load(Ordering::Relaxed),
            peak_rss: PROCESS_PEAK_RSS.load(Ordering::Relaxed),
            commit: PROCESS_COMMIT.load(Ordering::Relaxed),
            peak_commit: PROCESS_PEAK_COMMIT.load(Ordering::Relaxed),
            page_faults: PROCESS_PAGE_FAULTS.load(Ordering::Relaxed),
        };
        if PROCESS_SAMPLE_GENERATION.load(Ordering::Acquire) == before {
            return Some(snapshot);
        }
    }
    None
}

pub(crate) fn publish_process_snapshot(info: &MiMallocProcessInfo) {
    PROCESS_SAMPLE_GENERATION.fetch_add(1, Ordering::AcqRel);
    PROCESS_SAMPLE_TIME_MS.store(
        u64::from(libpsycho::os::windows::winapi::get_tick_count()),
        Ordering::Relaxed,
    );
    PROCESS_RSS.store(info.get_current_rss() as u64, Ordering::Relaxed);
    PROCESS_PEAK_RSS.store(info.get_peak_rss() as u64, Ordering::Relaxed);
    PROCESS_COMMIT.store(info.get_current_commit() as u64, Ordering::Relaxed);
    PROCESS_PEAK_COMMIT.store(info.get_peak_commit() as u64, Ordering::Relaxed);
    PROCESS_PAGE_FAULTS.store(info.get_page_faults() as u64, Ordering::Relaxed);
    PROCESS_SAMPLE_GENERATION.fetch_add(1, Ordering::Release);
}

// ---------------------------------------------------------------------------
// Public API (called from main thread)
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Watchdog thread
// ---------------------------------------------------------------------------

/// Background memory watchdog.
///
/// Spawns a thread that polls mimalloc commit, tracks growth rate,
/// and sets atomic flags for the main thread to consume at Phase 7.
/// Also performs periodic diagnostic logging (RSS, commit, faults).
pub struct Watchdog {
    run: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Spawn the watchdog thread. Returns a handle that stops the
    /// thread on drop.
    pub(crate) fn start(report_hang: HangReporter) -> Self {
        let run = Arc::new(AtomicBool::new(true));
        let run_clone = run.clone();

        let handle = match thread::Builder::new()
            .name("gheap-watchdog".into())
            .spawn(move || watchdog_loop(run_clone, report_hang))
        {
            Ok(handle) => Some(handle),
            Err(err) => {
                run.store(false, Ordering::Release);
                log::error!("[MEM] Failed to spawn watchdog thread: {err}");
                None
            }
        };

        if handle.is_some() {
            log::info!(
                "[MEM] Memory watchdog started (reports RAM, commit and virtual-address pressure)"
            );
        }
        log::debug!(
            "[MEM] Watchdog config: poll every {}ms, detailed report every {}ms, growth thresholds {}% / {}% / {}% of headroom",
            POLL_MS,
            POLL_MS * DETAIL_INTERVAL,
            (NORMAL_GROWTH_PCT * 100.0) as u32,
            (AGGRESSIVE_GROWTH_PCT * 100.0) as u32,
            (CRITICAL_GROWTH_PCT * 100.0) as u32,
        );

        Self { run, handle }
    }

    /// Return whether the watchdog thread was created successfully.
    pub fn is_running(&self) -> bool {
        self.handle.is_some()
    }
}

fn log_allocator_events() {
    let pool_exhaust = super::pool::exhaust_count();
    let block_overflow = super::allocator::block_overflow_count();
    let block_fail = super::block::fail_count();
    let va_fail = super::va_alloc::fail_count();
    let new_pool_exhaust =
        pool_exhaust.saturating_sub(LAST_POOL_EXHAUST.swap(pool_exhaust, Ordering::AcqRel));
    let new_block_overflow =
        block_overflow.saturating_sub(LAST_BLOCK_OVERFLOW.swap(block_overflow, Ordering::AcqRel));
    let new_block_fail =
        block_fail.saturating_sub(LAST_BLOCK_FAILURE.swap(block_fail, Ordering::AcqRel));
    let new_va_fail = va_fail.saturating_sub(LAST_VA_FAILURE.swap(va_fail, Ordering::AcqRel));

    if new_pool_exhaust == 0 && new_block_overflow == 0 && new_block_fail == 0 && new_va_fail == 0 {
        return;
    }

    log::warn!(
        "[MEM] Allocator fallbacks: pool exhausted +{} ({} total), block overflowed +{} ({} total), block failed +{} ({} total), virtual allocation failed +{} ({} total)",
        new_pool_exhaust,
        pool_exhaust,
        new_block_overflow,
        block_overflow,
        new_block_fail,
        block_fail,
        new_va_fail,
        va_fail,
    );
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.run.store(false, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn watchdog_loop(run: Arc<AtomicBool>, report_hang: HangReporter) {
    let mut poll_count: u32 = 0;
    let mut prev_rate: i32 = 0;

    loop {
        if !run.load(Ordering::Acquire) {
            return;
        }

        libpsycho::os::windows::winapi::sleep(POLL_MS);
        {
            poll_count = poll_count.wrapping_add(1);
            super::pool::allow_reservation_retries();

            let info = MiMallocProcessInfo::get();
            publish_process_snapshot(&info);
            let commit = info.get_current_commit();

            // --- Rate tracking ---
            let prev_commit = LAST_COMMIT.swap(commit, Ordering::Relaxed);
            let first_sample = prev_commit == 0;
            let rate_sample = if !first_sample {
                let delta = commit as i64 - prev_commit as i64;
                (delta * 1000 / POLL_MS as i64) as i32
            } else {
                0
            };

            // Integer EMA: rate = (3 * sample + 7 * prev) / 10
            let smoothed = (3i64 * rate_sample as i64 + 7i64 * prev_rate as i64) / 10;
            prev_rate = smoothed as i32;
            GROWTH_RATE.store(prev_rate, Ordering::Relaxed);

            // --- Diagnostic logging ---
            super::engine::recovery_log::report_recoveries();
            log_diagnostics(poll_count, &info, report_hang);
        }
    }
}

#[cfg(test)]
pub(super) fn replay_stale_poll() {
    super::hang::replay_stale_frame();
    let info = MiMallocProcessInfo::get();
    for poll in [1, 2] {
        log_diagnostics(poll, &info, |_, age| {
            super::hang::log_stale_snapshot(age, format_args!(""), format_args!(""));
        });
    }
}

fn log_diagnostics(poll_count: u32, info: &MiMallocProcessInfo, report_hang: HangReporter) {
    // Check the heartbeat on the existing five-second poll. A transition
    // can stall and the process can exit between minute-long detail polls.
    super::hang::log_if_main_stale(report_hang);

    if !poll_count.is_multiple_of(DETAIL_INTERVAL) {
        return;
    }

    let vas = super::vas::sample();
    log_pressure(
        info.get_current_commit(),
        vas.map(|summary| summary.total_free),
    );

    log::debug!(
        "[MEM] RAM {} (peak {}), commit {} of the 32-bit limit (peak {}), page faults {:.1}/s, CPU {:.0}%",
        info.memory_usage_human(),
        info.peak_memory_usage_human(),
        info.virtual_memory_usage_human(),
        libpsycho::common::helpers::format_bytes(info.get_peak_commit()),
        info.page_fault_rate_per_second(),
        info.cpu_efficiency_percent(),
    );

    let rate = GROWTH_RATE.load(Ordering::Relaxed);
    // Derive capacity and occupancy from the same per-slab observations.
    let mut class_usage = super::pool::class_usage();
    let pool_reserved = class_usage.iter().map(|c| c.reserved_bytes).sum::<usize>();
    let pool_reserved_mb = pool_reserved / super::vas::MB;
    let pool_mb = class_usage.iter().map(|c| c.committed_bytes).sum::<usize>() / super::vas::MB;
    let pool_live = class_usage.iter().map(|c| c.live_cells).sum::<usize>();
    let live_bytes = class_usage.iter().map(|c| c.live_bytes()).sum::<usize>();
    let empty_slabs = class_usage.iter().map(|c| c.empty_slabs).sum::<usize>();
    let pool_metadata_mb = super::pool::metadata_bytes() / 1024 / 1024;
    let pool_metadata_reserved_mb = super::pool::metadata_reserved_bytes() / 1024 / 1024;
    let pool_overflow_user_mb = super::pool::overflow_user_reserved_bytes() / 1024 / 1024;
    let pool_overflow_metadata_mb = super::pool::overflow_metadata_reserved_bytes() / 1024 / 1024;
    let blocks = super::block::try_snapshot();
    let block_sample = if blocks.is_some() { "fresh" } else { "miss" };
    if let Some(vas) = vas
        && let Some(pressure) = PressureRelief::instance()
    {
        pressure.observe_vas(
            vas.total_free,
            vas.largest_free,
            blocks
                .as_ref()
                .map(|blocks| blocks.reclaimable_reserved_bytes),
        );
    }
    if let Some(sample) = &blocks {
        log::debug!(
            "[MEM] Occupied block reservation slack in KiB: variable {}, exact spill {}, large rounding {}, oversized reuse {}",
            sample.variable_slack_bytes / 1024,
            sample.exact_slack_bytes / 1024,
            sample.large_rounding_bytes / 1024,
            sample.large_oversized_bytes / 1024,
        );
    }
    let blocks = blocks.unwrap_or_default();
    let va_live = super::va_alloc::live_bytes() / 1024 / 1024;
    let va_peak = super::va_alloc::peak_live_bytes() / 1024 / 1024;
    let va_max = super::va_alloc::max_allocation_bytes() / 1024 / 1024;
    log::debug!(
        "[MEM] Pool: {}MB committed for game cells, {}/{}MB metadata, {}MB reserved, {} live cells (overflow {}MB user + {}MB metadata) | Blocks: {} total ({} virtualalloc, {} default-tail, {} empty, {} partial), {}/{}MB live/committed, {}MB reclaimable ({}MB committed), {}MB stranded, {} allocations, sample {} | VA: {}/{}MB live/peak, {}MB max | Growth {}/s",
        pool_mb,
        pool_metadata_mb,
        pool_metadata_reserved_mb,
        pool_reserved_mb,
        pool_live,
        pool_overflow_user_mb,
        pool_overflow_metadata_mb,
        blocks.slots,
        blocks.virtual_alloc_slots,
        blocks.default_tail_slots,
        blocks.empty_virtual_alloc_slots,
        blocks.partially_live_slots,
        blocks.live_bytes / 1024 / 1024,
        blocks.committed_bytes / 1024 / 1024,
        blocks.reclaimable_reserved_bytes / 1024 / 1024,
        blocks.reclaimable_committed_bytes / 1024 / 1024,
        blocks.stranded_committed_bytes / 1024 / 1024,
        blocks.live_allocations,
        block_sample,
        va_live,
        va_peak,
        va_max,
        format_rate(rate),
    );
    class_usage.sort_unstable_by_key(|usage| std::cmp::Reverse(usage.live_cells));
    log::debug!(
        "[MEM] Top size classes: #{} {}B has {} live ({}MB committed, {}MB reserved); #{} {}B has {} live ({}MB committed, {}MB reserved); #{} {}B has {} live ({}MB committed, {}MB reserved); #{} {}B has {} live ({}MB committed, {}MB reserved)",
        class_usage[0].class_index,
        class_usage[0].item_size,
        class_usage[0].live_cells,
        class_usage[0].committed_bytes / 1024 / 1024,
        class_usage[0].reserved_bytes / 1024 / 1024,
        class_usage[1].class_index,
        class_usage[1].item_size,
        class_usage[1].live_cells,
        class_usage[1].committed_bytes / 1024 / 1024,
        class_usage[1].reserved_bytes / 1024 / 1024,
        class_usage[2].class_index,
        class_usage[2].item_size,
        class_usage[2].live_cells,
        class_usage[2].committed_bytes / 1024 / 1024,
        class_usage[2].reserved_bytes / 1024 / 1024,
        class_usage[3].class_index,
        class_usage[3].item_size,
        class_usage[3].live_cells,
        class_usage[3].committed_bytes / 1024 / 1024,
        class_usage[3].reserved_bytes / 1024 / 1024,
    );
    class_usage.sort_unstable_by_key(|usage| std::cmp::Reverse(usage.unused_bytes()));
    log::debug!(
        "[MEM] Most unused pool capacity in KiB: {}B {}, {}B {}, {}B {}, {}B {}",
        class_usage[0].item_size,
        class_usage[0].unused_bytes() / 1024,
        class_usage[1].item_size,
        class_usage[1].unused_bytes() / 1024,
        class_usage[2].item_size,
        class_usage[2].unused_bytes() / 1024,
        class_usage[3].item_size,
        class_usage[3].unused_bytes() / 1024,
    );
    log_allocator_events();

    if let Some(vas) = vas {
        // Keep total commit for pressure thresholds and emit its Win32 type
        // partition only for attribution. Mapped files and loaded images are
        // real VAS consumers, but treating them as allocator-private growth
        // would send later investigation toward the wrong owner.
        log::debug!(
            "[VAS] {}MB free; largest hole 0x{:08x}+{}MB, second 0x{:08x}+{}MB; reserved {}MB, committed {}MB (private {}MB, mapped {}MB, image {}MB, unknown {}MB); {} regions, {} holes",
            vas.total_free / super::vas::MB,
            vas.largest_base,
            vas.largest_free / super::vas::MB,
            vas.second_base,
            vas.second_free / super::vas::MB,
            vas.total_reserve / super::vas::MB,
            vas.total_commit / super::vas::MB,
            vas.commit_private / super::vas::MB,
            vas.commit_mapped / super::vas::MB,
            vas.commit_image / super::vas::MB,
            vas.commit_unknown / super::vas::MB,
            vas.regions,
            vas.holes,
        );
        log_largest_hole_pressure(vas);

        if poll_count.is_multiple_of(INFO_SUMMARY_INTERVAL) {
            let block_summary = if block_sample == "fresh" {
                format!(
                    "{} blocks, {}MB reclaimable, {}MB pinned by oversized reuse",
                    blocks.slots,
                    blocks.reclaimable_reserved_bytes / super::vas::MB,
                    blocks.large_oversized_bytes / super::vas::MB,
                )
            } else {
                "block statistics unavailable".into()
            };
            log::info!(
                "[MEM] Commit {} (peak {}), pool {}/{}MB ({}MB live capacity, {}MB unused, {} empty slabs), {}, {}MB virtual memory live, largest free {}MB, total free {}MB, growth {}/s",
                info.virtual_memory_usage_human(),
                libpsycho::common::helpers::format_bytes(info.get_peak_commit()),
                pool_mb,
                pool_reserved_mb,
                live_bytes / super::vas::MB,
                (pool_reserved - live_bytes) / super::vas::MB,
                empty_slabs,
                block_summary,
                va_live,
                vas.largest_free / super::vas::MB,
                vas.total_free / super::vas::MB,
                format_rate(rate),
            );
        }
    }
}

fn log_pressure(commit: usize, free_vas: Option<usize>) -> Option<PressureState> {
    let Some(pr) = PressureRelief::instance() else {
        return None;
    };

    let baseline = pr.baseline_commit();
    let loading = globals::is_loading();
    let headroom = super::allocator::get_headroom();

    let (growth, normal_thresh, high_thresh) = if baseline > 0 && headroom > 0 {
        let reduction = if loading {
            LOADING_THRESHOLD_REDUCTION
        } else {
            0
        };
        let g = commit.saturating_sub(baseline);
        let normal = ((headroom as f64 * NORMAL_GROWTH_PCT) as usize).saturating_sub(reduction);
        let high = ((headroom as f64 * CRITICAL_GROWTH_PCT) as usize).saturating_sub(reduction);
        (g, normal, high)
    } else if baseline > 0 {
        let reduction = if loading {
            LOADING_THRESHOLD_REDUCTION
        } else {
            0
        };
        (
            commit.saturating_sub(baseline),
            NORMAL_GROWTH_FALLBACK.saturating_sub(reduction),
            CRITICAL_GROWTH_FALLBACK.saturating_sub(reduction),
        )
    } else {
        let reduction = if loading {
            LOADING_THRESHOLD_REDUCTION
        } else {
            0
        };
        let normal_abs = FALLBACK_ABSOLUTE_THRESHOLD.saturating_sub(reduction);
        (commit, normal_abs, normal_abs + 500 * 1024 * 1024)
    };

    let free_state = free_vas.map(|free_vas| {
        let free_state = classify_free_vas(free_vas);
        log_state_change(
            &FREE_VAS_STATE,
            free_state,
            || {
                log::info!(
                    "[MEM] Free virtual memory recovered: {}MB available",
                    free_vas / 1024 / 1024,
                )
            },
            || log::info!("[MEM] Free virtual memory watch: {}MB available", free_vas / 1024 / 1024,),
            || {
                log::warn!(
                    "[MEM] Free virtual memory low: only {}MB left. Large texture or cell-loading allocations may fail; expect stutter or a crash on load.",
                    free_vas / 1024 / 1024,
                )
            },
        );
        free_state
    });

    let commit_state = classify_commit_growth(growth, normal_thresh, high_thresh);
    let rate = GROWTH_RATE.load(Ordering::Relaxed);
    log_state_change(
        &COMMIT_STATE,
        commit_state,
        || {
            log::info!(
                "[MEM] Commit pressure recovered: {}MB committed, {}MB growth since start",
                commit / 1024 / 1024,
                growth / 1024 / 1024,
            )
        },
        || {
            log::info!(
                "[MEM] Commit pressure watch: {}MB committed, {}MB growth since start, rate {}/s",
                commit / 1024 / 1024,
                growth / 1024 / 1024,
                format_rate(rate),
            )
        },
        || {
            log::warn!(
                "[MEM] Commit pressure high: {}MB committed, {}MB growth since start, rate {}/s. Memory is filling toward the 32-bit limit; expect stutter and failed texture loads. If the game crashes, try memory.allocator = 1.",
                commit / 1024 / 1024,
                growth / 1024 / 1024,
                format_rate(rate),
            )
        },
    );
    free_state
}

fn log_largest_hole_pressure(vas: super::vas::Summary) -> PressureState {
    let old = state_from_usize(HOLE_STATE.load(Ordering::Acquire));
    let state = classify_largest_hole(vas.largest_free, old);
    log_state_change(
        &HOLE_STATE,
        state,
        || {
            log::info!(
                "[MEM] Virtual memory defragmented: largest free block {}MB of {}MB total",
                vas.largest_free / super::vas::MB,
                vas.total_free / super::vas::MB,
            )
        },
        || {
            log::info!(
                "[MEM] Virtual memory fragmentation watch: largest free block {}MB of {}MB total",
                vas.largest_free / super::vas::MB,
                vas.total_free / super::vas::MB,
            )
        },
        || {
            log::warn!(
                "[MEM] Virtual memory badly fragmented: largest free block only {}MB of {}MB total. Large texture or D3D allocations may fail.",
                vas.largest_free / super::vas::MB,
                vas.total_free / super::vas::MB,
            )
        },
    );
    state
}

fn classify_free_vas(free_vas: usize) -> PressureState {
    if free_vas <= super::vas::VAS_EMERGENCY_REMAINING {
        PressureState::High
    } else if free_vas <= super::vas::VAS_CRITICAL_REMAINING {
        PressureState::Watch
    } else {
        PressureState::Normal
    }
}

fn classify_commit_growth(growth: usize, normal: usize, high: usize) -> PressureState {
    if growth >= high {
        PressureState::High
    } else if growth >= normal && GROWTH_RATE.load(Ordering::Relaxed) > 0 {
        PressureState::Watch
    } else {
        PressureState::Normal
    }
}

fn classify_largest_hole(largest: usize, old: PressureState) -> PressureState {
    if largest <= 96 * super::vas::MB {
        PressureState::High
    } else if largest <= super::vas::CRITICAL_LARGEST_HOLE
        || (old != PressureState::Normal && largest <= 160 * super::vas::MB)
    {
        PressureState::Watch
    } else {
        PressureState::Normal
    }
}

fn log_state_change(
    state: &AtomicUsize,
    new: PressureState,
    normal: impl FnOnce(),
    watch: impl FnOnce(),
    high: impl FnOnce(),
) {
    let old = state.swap(new as usize, Ordering::AcqRel);
    if old == new as usize {
        return;
    }

    match new {
        PressureState::Normal => normal(),
        PressureState::Watch => watch(),
        PressureState::High => high(),
    }
}

fn state_from_usize(value: usize) -> PressureState {
    match value {
        1 => PressureState::Watch,
        2 => PressureState::High,
        _ => PressureState::Normal,
    }
}

fn format_rate(bytes_per_sec: i32) -> String {
    let abs = bytes_per_sec.unsigned_abs();
    let sign = if bytes_per_sec < 0 { "-" } else { "+" };
    if abs >= 1024 * 1024 {
        format!("{}{}MB", sign, abs / 1024 / 1024)
    } else if abs >= 1024 {
        format!("{}{}KB", sign, abs / 1024)
    } else {
        format!("{}{}B", sign, abs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_established_high_vas_states_request_emergency_relief() {
        assert!(matches!(
            classify_free_vas(super::super::vas::VAS_EMERGENCY_REMAINING + 1),
            PressureState::Watch
        ));
        assert!(matches!(
            classify_free_vas(super::super::vas::VAS_EMERGENCY_REMAINING),
            PressureState::High
        ));
        assert!(matches!(
            classify_largest_hole(97 * super::super::vas::MB, PressureState::Normal),
            PressureState::Watch
        ));
        assert!(matches!(
            classify_largest_hole(96 * super::super::vas::MB, PressureState::Normal),
            PressureState::High
        ));
    }
}
