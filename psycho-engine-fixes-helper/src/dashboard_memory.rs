//! Memory page and memory-health rating.
//!
//! The page follows the allocator mode the core actually committed. Process
//! and address-space data exist in every mode; scrap-heap capacity exists only
//! when Psycho's scrap heap runs (modes 1-3); gheap tier data only in mode 2.
//! The core sets a validity flag for each group, and a group without its flag
//! is not drawn, so no page shows numbers its mode cannot produce.
//!
//! Render-thread only. Reads one copied snapshot; never calls the core.

use psycho_imgui::{
    Ui,
    deck::{Meter, Segment, VasMap},
};

use crate::{
    dashboard_ui::{
        ACCENT, ACCENT_LOW, ACCENT_MID, ERROR, FAINT, GOOD, History, MUTED, NONE, TEXT, WARN,
        activity_color, alert_color, bytes, card_width, compact_count, cstring, draw_value_help,
        history_delta_color, history_delta_label, hover_help, metric_card, notice_card,
        padded_history_bounds, page_heading, sample_age_seconds, section, telemetry_card,
        tier_bar_help,
    },
    engine_fixes::{
        DASHBOARD_FLAG_GHEAP_TIERS, DASHBOARD_FLAG_PROCESS_SAMPLE_VALID, DASHBOARD_FLAG_SCRAP_HEAP,
        DASHBOARD_FLAG_VAS_MAP_VALID, DASHBOARD_FLAG_VAS_VALID, DASHBOARD_VAS_MAP_CELL_BYTES,
        DashboardSnapshot,
    },
};

const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
/// Usable 32-bit address space of a large-address-aware process.
const ADDRESS_SPACE: u64 = 4 * GIB;
// One amber ramp for "how used": the same steps as the occupancy map.
const PRIVATE: [f32; 4] = ACCENT;
const MAPPED: [f32; 4] = ACCENT_MID;
const IMAGE: [f32; 4] = ACCENT_LOW;

/// Allocator mode as the core reports it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mode {
    Vanilla,
    Scrap,
    Gheap,
    Mimalloc,
    /// Not committed yet, or a value this helper does not know.
    Starting,
}

impl Mode {
    pub(crate) fn from_raw(value: u32) -> Self {
        match value {
            0 => Self::Vanilla,
            1 => Self::Scrap,
            2 => Self::Gheap,
            3 => Self::Mimalloc,
            _ => Self::Starting,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Vanilla => "Vanilla",
            Self::Scrap => "Scrap heap",
            Self::Gheap => "Full gheap",
            Self::Mimalloc => "mimalloc",
            Self::Starting => "Starting",
        }
    }

    pub(crate) fn summary(self) -> &'static str {
        match self {
            Self::Vanilla => "Game heaps unchanged",
            Self::Scrap => "Psycho scrap heap",
            Self::Gheap => "gheap + scrap heap",
            Self::Mimalloc => "mimalloc + scrap heap",
            Self::Starting => "Waiting for startup",
        }
    }
}

/// Address-space headroom rating for large asset loads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MemoryHealth {
    Stable,
    Watch,
    Critical,
    Unknown,
}

impl MemoryHealth {
    pub(crate) fn from_snapshot(snapshot: &DashboardSnapshot) -> Self {
        if !snapshot.has(DASHBOARD_FLAG_VAS_VALID) {
            return Self::Unknown;
        }
        if snapshot.vas_largest_hole_bytes < 128 * MIB {
            Self::Critical
        } else if snapshot.vas_largest_hole_bytes < 384 * MIB || snapshot.vas_free_bytes < 512 * MIB
        {
            Self::Watch
        } else {
            Self::Stable
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Stable => "Stable",
            Self::Watch => "Watch",
            Self::Critical => "Critical",
            Self::Unknown => "Unknown",
        }
    }

    pub(crate) fn color(self) -> [f32; 4] {
        match self {
            Self::Stable => GOOD,
            Self::Watch => WARN,
            Self::Critical | Self::Unknown => ERROR,
        }
    }

    pub(crate) fn detail(self, snapshot: &DashboardSnapshot) -> String {
        match self {
            Self::Unknown => "VAS walk unavailable".to_owned(),
            _ => format!("Largest opening {}", bytes(snapshot.vas_largest_hole_bytes)),
        }
    }

    pub(crate) fn guidance(self) -> &'static str {
        match self {
            Self::Stable => {
                "Address-space shape is healthy for ordinary streaming. Keep watching the largest opening on extreme texture lists."
            }
            Self::Watch => {
                "The process is becoming fragmented. Large texture or model allocations have less contiguous room even when total free space looks adequate."
            }
            Self::Critical => {
                "The largest contiguous opening is below Psycho's critical threshold. A large texture/model allocation may fail before total memory is exhausted."
            }
            Self::Unknown => {
                "The current VirtualQuery address-space sample is unavailable. Memory health cannot be rated safely."
            }
        }
    }
}

/// Rolling memory trends kept by the dashboard runtime.
#[derive(Default)]
pub(crate) struct MemoryTrends {
    pub commit: History,
    pub largest_hole: History,
}

impl MemoryTrends {
    pub(crate) fn push(&mut self, core: &DashboardSnapshot) {
        if core.has(DASHBOARD_FLAG_PROCESS_SAMPLE_VALID) {
            self.commit
                .push(core.process_commit_bytes as f32 / MIB as f32);
        }
        if core.has(DASHBOARD_FLAG_VAS_VALID) {
            self.largest_hole
                .push(core.vas_largest_hole_bytes as f32 / MIB as f32);
        }
    }
}

fn share(part: u64, whole: u64) -> f32 {
    if whole == 0 {
        0.0
    } else {
        (part as f64 / whole as f64).clamp(0.0, 1.0) as f32
    }
}

/// Address-space meters: free, largest opening, committed.
pub(crate) fn draw_vas_meters(ui: &mut Ui<'_>, core: &DashboardSnapshot) {
    let health = MemoryHealth::from_snapshot(core);
    let width = card_width(ui, 3, 180.0);
    let valid = core.has(DASHBOARD_FLAG_VAS_VALID);
    let value = |bytes_value: u64| {
        if valid {
            bytes(bytes_value)
        } else {
            "--".to_owned()
        }
    };
    let marks_none = [-1.0; 2];
    let meters = [
        (
            "meter_free",
            share(core.vas_free_bytes, ADDRESS_SPACE),
            ACCENT,
            value(core.vas_free_bytes),
            "of 4 GiB",
            "FREE ADDRESS SPACE",
            format!("{} free ranges", core.vas_holes),
            marks_none,
            "All unused ranges added together inside New Vegas' 32-bit virtual address space. Fragmentation can make this look healthy even when no large opening remains.",
        ),
        (
            "meter_hole",
            share(core.vas_largest_hole_bytes, GIB),
            if valid { health.color() } else { FAINT },
            value(core.vas_largest_hole_bytes),
            "on a 1 GiB scale",
            "LARGEST OPENING",
            if valid {
                format!("{}. Ticks mark 128 and 384 MiB", health.label())
            } else {
                "No address-space sample yet".to_owned()
            },
            [0.125, 0.375],
            "The largest single unused address range, on a 1 GiB scale. It predicts whether one large texture or model can still fit better than total free bytes. Watch below 384 MiB, critical below 128 MiB.",
        ),
        (
            "meter_commit",
            share(core.vas_committed_bytes, ADDRESS_SPACE),
            ACCENT,
            value(core.vas_committed_bytes),
            "of 4 GiB",
            "COMMITTED",
            format!("{} reserved, not committed", value(core.vas_reserved_bytes)),
            marks_none,
            "Address ranges with storage promised by Windows, out of the 4 GiB space. Reserved ranges hold address space without RAM or page file.",
        ),
    ];
    for (index, (id, fraction, color, value, unit, label, caption, marks, help)) in
        meters.into_iter().enumerate()
    {
        if index != 0 {
            ui.same_line();
        }
        let value = cstring(value);
        let unit = cstring(if valid { unit } else { "" });
        let label = cstring(label);
        let caption = cstring(caption);
        ui.meter(
            &cstring(id),
            &Meter {
                fraction: if valid { fraction } else { 0.0 },
                color,
                value: &value,
                unit: &unit,
                label: &label,
                caption: &caption,
                marks,
                width,
                height: 0.0,
            },
        );
        hover_help(ui, help);
    }
}

/// The 4 GiB occupancy map with its legend. Returns true when the reader
/// asked for a fresh walk.
pub(crate) fn draw_vas_map(ui: &mut Ui<'_>, core: &DashboardSnapshot) -> bool {
    if core.has(DASHBOARD_FLAG_VAS_MAP_VALID) {
        ui.vas_map(
            c"##vas_map",
            &VasMap {
                free: &core.vas_map_free,
                reserved: &core.vas_map_reserved,
                private: &core.vas_map_private,
                other: &core.vas_map_other,
                columns: 16,
                cell_bytes: DASHBOARD_VAS_MAP_CELL_BYTES,
                largest_base: core.vas_map_largest_base,
                largest_bytes: core.vas_map_largest_bytes,
                height: 0.0,
            },
        );
        hover_help(
            ui,
            "Each square is 32 MiB of the game's 4 GiB address space, filled from the bottom by how much of it is used. Outlined squares hold the largest free opening.",
        );
    } else {
        ui.text_colored(
            MUTED,
            &cstring("The address-space map appears after the first walk."),
        );
    }
    let refresh = ui.button(c"Refresh map");
    hover_help(
        ui,
        "Walks the game's complete 32-bit address map now, on the dashboard's worker thread.",
    );
    if core.has(DASHBOARD_FLAG_VAS_MAP_VALID) {
        ui.same_line();
        ui.text_colored(
            FAINT,
            &cstring(format!(
                "Walked {} s ago",
                sample_age_seconds(core.vas_map_sample_time_ms)
            )),
        );
    }
    refresh
}

/// Commit breakdown by Win32 memory type.
fn draw_commit_breakdown(ui: &mut Ui<'_>, core: &DashboardSnapshot) {
    let private = cstring(bytes(core.vas_commit_private_bytes));
    let mapped = cstring(bytes(core.vas_commit_mapped_bytes));
    let image = cstring(bytes(core.vas_commit_image_bytes));
    ui.stacked_bar(
        c"##commit_types",
        &[
            Segment {
                value: core.vas_commit_private_bytes as f32,
                color: PRIVATE,
                label: c"Private",
                detail: &private,
            },
            Segment {
                value: core.vas_commit_mapped_bytes as f32,
                color: MAPPED,
                label: c"Mapped files",
                detail: &mapped,
            },
            Segment {
                value: core.vas_commit_image_bytes as f32,
                color: IMAGE,
                label: c"Executable images",
                detail: &image,
            },
        ],
        0.0,
        22.0,
    );
    hover_help(
        ui,
        "Committed address space by kind. Private is heap and allocator memory; mapped files include shared sections; images are the loaded EXE and DLLs.",
    );
}

fn draw_process(ui: &mut Ui<'_>, core: &DashboardSnapshot) {
    if !core.has(DASHBOARD_FLAG_PROCESS_SAMPLE_VALID) {
        ui.text_colored(MUTED, &cstring("Process counters are unavailable."));
        return;
    }
    let width = card_width(ui, 4, 140.0);
    for (index, (id, label, value, caption, color, help)) in [
        (
            "process_commit",
            "COMMIT",
            core.process_commit_bytes,
            format!("Peak {}", bytes(core.process_peak_commit_bytes)),
            NONE,
            "Memory Windows has promised to back for this game with RAM or the page file. It includes more than what is physically in RAM right now.",
        ),
        (
            "process_rss",
            "RESIDENT (RSS)",
            core.process_rss_bytes,
            format!("Peak {}", bytes(core.process_peak_rss_bytes)),
            NONE,
            "Resident Set Size: the game's memory currently held in physical RAM. It can be lower than process commit because some committed pages are not resident.",
        ),
        (
            "process_second",
            "SECOND OPENING",
            core.vas_second_hole_bytes,
            "Next home for a big load".to_owned(),
            NONE,
            "The second-largest free address range: where the next big allocation goes once the largest opening is used.",
        ),
        (
            "process_faults",
            "PAGE FAULTS",
            core.process_page_faults,
            "This session".to_owned(),
            NONE,
            "Times the game touched memory not yet in its working set. Rapid growth during play usually means paging.",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        if index != 0 {
            ui.same_line();
        }
        let value = match id {
            "process_faults" => compact_count(value),
            "process_second" if !core.has(DASHBOARD_FLAG_VAS_VALID) => "--".to_owned(),
            _ => bytes(value),
        };
        metric_card(ui, id, label, &value, color, caption, width, help);
    }
}

fn draw_trends(ui: &mut Ui<'_>, trends: &MemoryTrends) {
    let width = card_width(ui, 2, 260.0);
    let (commit_min, commit_max) = padded_history_bounds(&trends.commit, 64.0, 0.0);
    telemetry_card(
        ui,
        "commit_chart_card",
        "PROCESS COMMIT",
        trends.commit.last().map_or_else(
            || "Collecting...".to_owned(),
            |value| format!("{value:.0} MiB"),
        ),
        history_delta_label(trends.commit.delta()),
        history_delta_color(trends.commit.delta(), false),
        &trends.commit,
        commit_min,
        commit_max,
        f32::NAN,
        f32::NAN,
        false,
        ACCENT,
        [ACCENT[0], ACCENT[1], ACCENT[2], 0.12],
        "",
        "",
        "Committed process memory. Rising is normal during loading; sustained growth needs attention.",
        width,
    );
    ui.same_line();
    let hole_max = trends.largest_hole.max().unwrap_or(512.0).max(512.0) * 1.08;
    telemetry_card(
        ui,
        "vas_chart_card",
        "LARGEST VAS OPENING",
        trends.largest_hole.last().map_or_else(
            || "Collecting...".to_owned(),
            |value| format!("{value:.0} MiB"),
        ),
        history_delta_label(trends.largest_hole.delta()),
        history_delta_color(trends.largest_hole.delta(), true),
        &trends.largest_hole,
        0.0,
        hole_max,
        384.0,
        128.0,
        true,
        ACCENT,
        [ACCENT[0], ACCENT[1], ACCENT[2], 0.12],
        "WATCH 384 MiB",
        "CRITICAL 128 MiB",
        "Contiguous headroom for large texture and model mappings. Higher is safer.",
        width,
    );
}

fn draw_allocator(ui: &mut Ui<'_>, core: &DashboardSnapshot) {
    let active = Mode::from_raw(core.allocator_mode);
    let requested = Mode::from_raw(core.requested_allocator_mode);
    let width = card_width(ui, 2, 220.0);
    metric_card(
        ui,
        "allocator_mode",
        "ALLOCATOR MODE",
        active.name(),
        NONE,
        active.summary(),
        width,
        "The allocator Psycho committed at startup. This page shows only the data that mode produces.",
    );
    ui.same_line();
    let fell_back = active != Mode::Starting && requested != Mode::Starting && active != requested;
    if fell_back {
        metric_card(
            ui,
            "allocator_fallback",
            "FALLBACK",
            requested.name(),
            WARN,
            format!("requested; running {}", active.name()),
            width,
            "The config asked for another allocator, but it could not install and startup fell back. The core log explains why.",
        );
    } else if core.has(DASHBOARD_FLAG_SCRAP_HEAP) {
        metric_card(
            ui,
            "scrap_heap",
            "SCRAP HEAP REGIONS",
            &bytes(core.scrap_live_bytes),
            NONE,
            "Short-lived frame and load memory",
            width,
            "Region capacity held by Psycho's scrap heap for short-lived temporary memory used during loading and frame work. Complete retired regions are discarded together.",
        );
    } else {
        metric_card(
            ui,
            "allocator_requested",
            "REQUESTED",
            requested.name(),
            NONE,
            "Matches the running mode",
            width,
            "The allocator the config asked for.",
        );
    }
    if fell_back && core.has(DASHBOARD_FLAG_SCRAP_HEAP) {
        draw_value_help(
            ui,
            "Scrap heap regions",
            bytes(core.scrap_live_bytes),
            TEXT,
            "Region capacity held by Psycho's scrap heap for short-lived temporary memory used during loading and frame work.",
        );
    }
}

fn draw_gheap(ui: &mut Ui<'_>, core: &DashboardSnapshot) {
    section(ui, "gheap tiers");
    tier_bar_help(
        ui,
        "Cell pools",
        core.pool_committed_bytes,
        core.pool_reserved_bytes,
        format!("{} live cells.", core.pool_live_cells),
        ACCENT,
        "Fixed-size storage for small game objects. Psycho groups equal-size allocations so common object creation and destruction stay fast.",
    );
    tier_bar_help(
        ui,
        "Pool metadata",
        core.pool_metadata_bytes,
        core.pool_metadata_reserved_bytes,
        "Out-of-band zombie-safe freelists.".to_owned(),
        ACCENT,
        "Bookkeeping kept outside game objects: which small cells exist, are free, or remain readable for stale-pointer protection.",
    );
    if core.has(crate::engine_fixes::DASHBOARD_FLAG_BLOCK_SAMPLE_VALID) {
        tier_bar_help(
            ui,
            "Block heap",
            core.block_live_bytes,
            core.block_committed_bytes,
            format!(
                "{} allocations across {} slots.",
                core.block_live_allocations, core.block_slots
            ),
            ACCENT,
            "Storage for medium-sized allocations that do not fit a small fixed-size pool. Slots are independent 16 MiB regions.",
        );
    } else {
        ui.text_colored(
            MUTED,
            &cstring("Block heap was busy; its row returns on the next sample."),
        );
    }
    tier_bar_help(
        ui,
        "Direct VA",
        core.direct_live_bytes,
        core.direct_peak_bytes.max(core.direct_live_bytes),
        format!(
            "Largest request {}.",
            bytes(core.direct_max_allocation_bytes)
        ),
        ACCENT,
        "Very large allocations mapped directly through Windows virtual memory instead of passing through a small or medium heap. The bar's end is the session peak.",
    );

    section(ui, "Fallbacks and failures");
    for (label, value, color, help) in [
        (
            "Pool exhaustion fallbacks",
            core.pool_exhaustions,
            activity_color(core.pool_exhaustions),
            "A small-object pool had no immediately available cell, so Psycho served the request through a larger fallback tier. Occasional events are recoverable.",
        ),
        (
            "Block-tier overflows",
            core.block_overflows,
            activity_color(core.block_overflows),
            "A medium allocation could not fit in the existing block slots and had to use another supported allocation path.",
        ),
        (
            "Block reserve/commit failures",
            core.block_failures,
            alert_color(core.block_failures),
            "Windows refused to reserve address space or back pages for a medium block. Any nonzero count is important in a memory-related bug report.",
        ),
        (
            "Direct VA failures",
            core.direct_failures,
            alert_color(core.direct_failures),
            "Windows could not map one very large allocation. This usually means insufficient contiguous address space, not simply low free RAM.",
        ),
    ] {
        draw_value_help(ui, label, value, color, help);
    }
    draw_value_help(
        ui,
        "Direct VA lifecycle",
        format!(
            "{} alloc / {} free",
            core.direct_allocations, core.direct_frees
        ),
        MUTED,
        "How many very large direct mappings Psycho created and released this session. The difference is the currently live mapping count.",
    );
}

/// Draw the Memory page. Returns true when a VAS walk was requested.
pub(crate) fn draw_memory_page(
    ui: &mut Ui<'_>,
    core: Option<&DashboardSnapshot>,
    trends: &MemoryTrends,
) -> bool {
    let Some(core) = core else {
        page_heading(ui, "Memory", "Waiting for core telemetry.");
        ui.text_colored(
            ERROR,
            &cstring("Structured memory telemetry is unavailable."),
        );
        return false;
    };
    let mode = Mode::from_raw(core.allocator_mode);
    page_heading(
        ui,
        "Memory",
        match mode {
            Mode::Gheap => "Address space, process memory and every gheap tier.",
            Mode::Scrap | Mode::Mimalloc => "Address space, process memory and the scrap heap.",
            Mode::Vanilla | Mode::Starting => "Address space and process memory.",
        },
    );
    draw_allocator(ui, core);

    section(ui, "32-bit address space");
    draw_vas_meters(ui, core);
    let refresh = draw_vas_map(ui, core);
    if core.has(DASHBOARD_FLAG_VAS_VALID) {
        ui.spacing();
        draw_commit_breakdown(ui, core);
    }

    section(ui, "Process");
    draw_process(ui, core);
    ui.spacing();
    draw_trends(ui, trends);

    match mode {
        Mode::Gheap if core.has(DASHBOARD_FLAG_GHEAP_TIERS) => draw_gheap(ui, core),
        Mode::Mimalloc => {
            ui.spacing();
            notice_card(
                ui,
                "mimalloc_note",
                "mimalloc owns the game heap in this mode. Psycho does not sample mimalloc's internal tiers; the process and address-space data above cover its footprint.",
                NONE,
            );
        }
        Mode::Vanilla => {
            ui.spacing();
            notice_card(
                ui,
                "vanilla_note",
                "The game's own heaps run in this mode. Only process and address-space data exist; switch allocator in Configuration to use Psycho's heaps.",
                MUTED,
            );
        }
        _ => {}
    }
    refresh
}

#[cfg(test)]
mod tests {
    use super::{MemoryTrends, draw_memory_page};
    use crate::{dashboard_ui::render_text, engine_fixes::*};

    /// The flags the core publishes for a committed mode.
    fn snapshot(mode: u32, requested: u32) -> DashboardSnapshot {
        let mut flags = DASHBOARD_FLAG_CORE_READY
            | DASHBOARD_FLAG_VAS_VALID
            | DASHBOARD_FLAG_VAS_MAP_VALID
            | DASHBOARD_FLAG_PROCESS_SAMPLE_VALID;
        if mode != 0 {
            flags |= DASHBOARD_FLAG_SCRAP_HEAP;
        }
        if mode == 2 {
            flags |= DASHBOARD_FLAG_GHEAP_TIERS | DASHBOARD_FLAG_BLOCK_SAMPLE_VALID;
        }
        let mut core = DashboardSnapshot {
            flags,
            allocator_mode: mode,
            requested_allocator_mode: requested,
            vas_free_bytes: 900 << 20,
            vas_largest_hole_bytes: 420 << 20,
            vas_map_largest_base: 0x4000_0000,
            vas_map_largest_bytes: 420 << 20,
            pool_committed_bytes: 300 << 20,
            pool_reserved_bytes: 512 << 20,
            scrap_live_bytes: 64 << 20,
            ..DashboardSnapshot::default()
        };
        core.vas_map_free[32..45].fill(255);
        core.vas_map_private[0..32].fill(200);
        core
    }

    fn page(core: &DashboardSnapshot) -> String {
        let trends = MemoryTrends::default();
        render_text(1400.0, 6_000.0, |ui| {
            draw_memory_page(ui, Some(core), &trends);
        })
    }

    #[test]
    fn each_allocator_mode_draws_only_the_data_it_produces() {
        for (mode, gheap, scrap, note) in [
            (0, false, false, Some("game's own heaps")),
            (1, false, true, None),
            (2, true, true, None),
            (3, false, true, Some("mimalloc owns the game heap")),
        ] {
            let text = page(&snapshot(mode, mode));
            assert!(
                text.contains("FREE ADDRESS SPACE"),
                "mode {mode}: VAS meters"
            );
            assert!(text.contains("COMMIT"), "mode {mode}: process cards");
            assert_eq!(
                text.contains("GHEAP TIERS"),
                gheap,
                "mode {mode}: gheap tiers"
            );
            assert_eq!(text.contains("Cell pools"), gheap, "mode {mode}: pool bar");
            assert_eq!(
                text.contains("SCRAP HEAP REGIONS"),
                scrap,
                "mode {mode}: scrap heap"
            );
            if let Some(note) = note {
                assert!(text.contains(note), "mode {mode}: {note}");
            }
            assert!(
                !text.contains("requested; running"),
                "mode {mode}: no fallback"
            );
        }
    }

    #[test]
    fn allocator_fallback_names_the_requested_and_running_modes() {
        let text = page(&snapshot(0, 2));
        assert!(text.contains("FALLBACK"));
        assert!(text.contains("Full gheap"));
        assert!(text.contains("requested; running Vanilla"));
        assert!(!text.contains("GHEAP TIERS"));
    }

    #[test]
    fn missing_samples_hide_their_numbers() {
        let mut core = snapshot(2, 2);
        core.flags &= !(DASHBOARD_FLAG_VAS_MAP_VALID | DASHBOARD_FLAG_VAS_VALID);
        let text = page(&core);
        assert!(text.contains("appears after the first walk"));
        assert!(
            !text.contains("Mapped files"),
            "commit breakdown needs a VAS sample"
        );
        assert!(text.contains("--"), "meters show no value without a sample");
    }
}
