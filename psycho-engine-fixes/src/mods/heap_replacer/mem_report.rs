//! Console reporting for the selected allocator. This cold path reads the
//! runtime snapshots and may enumerate the process virtual address space.

use std::fmt::Write as _;

use libmimalloc::process_info::MiMallocProcessInfo;
use libpsycho::common::helpers::format_bytes;

use super::gheap::{block, pool, va_alloc, vas};
use super::{AllocatorMode, current_mode, mimalloc_heap, scrap_heap};

/// Build the detailed console report for the currently active allocator.
///
/// This is a cold diagnostics path and may enumerate the process VAS.
pub(crate) fn detailed_report() -> String {
    match current_mode() {
        Some(AllocatorMode::GheapAndScrapHeap) => gheap_report(),
        Some(AllocatorMode::Mimalloc) => mimalloc_report(),
        Some(AllocatorMode::ScrapHeap) => scrap_heap_report(),
        Some(AllocatorMode::Disabled) | None => vanilla_report(),
    }
}

fn vanilla_report() -> String {
    let mut r = String::with_capacity(256);

    push_report_title(&mut r);
    push_value(&mut r, "Allocator", "Vanilla game heap");
    push_value(&mut r, "Memory health", "Managed by the game");

    push_section(&mut r, "Memory");
    r.push_str("  Psycho heap replacement is disabled.\n");
    r.push_str("  Engine fixes below remain independent.\n");

    r
}

fn gheap_report() -> String {
    let mut r = String::with_capacity(1280);

    let pool_commit = pool::committed_bytes();
    let pool_metadata = pool::metadata_bytes();
    let pool_metadata_reserved = pool::metadata_reserved_bytes();
    let pool_reserved = pool::reserved_bytes();
    let blocks = block::snapshot();
    let va_live = va_alloc::live_bytes() as usize;
    let gheap_total = gheap_owned_bytes();
    let scrap = scrap_heap::snapshot();

    push_report_title(&mut r);
    push_value(&mut r, "Allocator", "gheap + scrap heap");
    push_memory_health(&mut r);

    push_section(&mut r, "Memory");
    push_value(&mut r, "gheap total", format_bytes(gheap_total));
    push_value(
        &mut r,
        "Cell pools",
        format!(
            "{} live / {} reserved",
            format_bytes(pool_commit),
            format_bytes(pool_reserved),
        ),
    );
    push_value(
        &mut r,
        "Pool metadata",
        format!(
            "{} live / {} reserved",
            format_bytes(pool_metadata),
            format_bytes(pool_metadata_reserved),
        ),
    );
    push_value(
        &mut r,
        "Block heap",
        format!(
            "{} live / {} commit / {} slots",
            format_bytes(blocks.live_bytes),
            format_bytes(blocks.committed_bytes),
            blocks.slots
        ),
    );
    push_value(
        &mut r,
        "Block reclaimable",
        format!(
            "{} reserve / {} commit / {} slots",
            format_bytes(blocks.reclaimable_reserved_bytes),
            format_bytes(blocks.reclaimable_committed_bytes),
            blocks.empty_virtual_alloc_slots,
        ),
    );
    push_value(
        &mut r,
        "Block stranded",
        format!(
            "{} commit / {} partial slots",
            format_bytes(blocks.stranded_committed_bytes),
            blocks.partially_live_slots,
        ),
    );
    push_value(
        &mut r,
        "Large blocks",
        format!(
            "{} / {} live",
            format_bytes(va_live),
            va_alloc::live_count()
        ),
    );
    push_value(
        &mut r,
        "Scrap heap",
        format!(
            "{} / {} regions",
            format_bytes(scrap.live_bytes),
            scrap.regions
        ),
    );
    push_value(
        &mut r,
        "Combined",
        format_bytes(gheap_total.saturating_add(scrap.live_bytes)),
    );

    push_section(&mut r, "Activity");
    push_value(&mut r, "Pool cells", format!("{} live", pool::live_cells()));
    push_value(
        &mut r,
        "Direct allocs",
        format!(
            "{} made / {} freed / {} failed",
            va_alloc::alloc_count(),
            va_alloc::free_count(),
            va_alloc::fail_count(),
        ),
    );
    push_scrap_activity(&mut r, &scrap);
    let overflow_user = pool::overflow_user_reserved_bytes();
    let overflow_metadata = pool::overflow_metadata_reserved_bytes();
    if overflow_user != 0 || overflow_metadata != 0 {
        push_value(
            &mut r,
            "Overflow reserve",
            format!(
                "{} user / {} meta",
                format_bytes(overflow_user),
                format_bytes(overflow_metadata),
            ),
        );
    }

    push_address_space(&mut r);

    r
}

fn mimalloc_report() -> String {
    let mut r = String::with_capacity(1024);
    let process = MiMallocProcessInfo::get();
    let scrap = scrap_heap::snapshot();
    let (releases, deferred_releases) = mimalloc_heap::release_counts();

    push_report_title(&mut r);
    push_value(&mut r, "Allocator", "mimalloc + scrap heap");
    push_memory_health(&mut r);

    push_section(&mut r, "Memory");
    push_value(
        &mut r,
        "Process commit",
        format!(
            "{} / peak {}",
            format_bytes(process.get_current_commit()),
            format_bytes(process.get_peak_commit()),
        ),
    );
    push_value(
        &mut r,
        "Working set",
        format!(
            "{} / peak {}",
            format_bytes(process.get_current_rss()),
            format_bytes(process.get_peak_rss()),
        ),
    );
    push_value(
        &mut r,
        "Scrap heap",
        format!(
            "{} / {} regions",
            format_bytes(scrap.live_bytes),
            scrap.regions
        ),
    );

    push_section(&mut r, "Activity");
    push_value(
        &mut r,
        "Page releases",
        format!("{releases} done / {deferred_releases} deferred"),
    );
    push_value(&mut r, "Invalid frees", mimalloc_heap::invalid_free_count());
    push_scrap_activity(&mut r, &scrap);

    let quarantine = mimalloc_heap::quarantine_stats();
    let (corruptions, other_errors) = mimalloc_heap::error_counts();
    push_section(&mut r, "Freed memory");
    push_value(
        &mut r,
        "Quarantine",
        format!(
            "{} in {} blocks, AI cycle {}",
            format_bytes(quarantine.bytes),
            quarantine.blocks,
            quarantine.epoch,
        ),
    );
    push_value(&mut r, "Double frees", quarantine.double_frees);
    push_value(
        &mut r,
        "Early releases",
        quarantine.early_releases + quarantine.unprotected_releases,
    );
    push_value(
        &mut r,
        "Stale writes",
        format!("{corruptions} (other allocator errors {other_errors})"),
    );

    push_address_space(&mut r);

    r
}

fn push_memory_health(r: &mut String) {
    if let Some(s) = vas::sample() {
        if s.largest_free < vas::CRITICAL_LARGEST_HOLE {
            push_value(r, "Memory health", "WARNING");
            push_value(r, "Largest VAS", format_bytes(s.largest_free));
            r.push_str("  Large texture or model loads may fail.\n");
        } else {
            push_value(r, "Memory health", "OK");
            push_value(r, "Largest VAS", format_bytes(s.largest_free));
        }
    } else {
        push_value(r, "Memory health", "VAS sample unavailable");
    }
}

fn push_scrap_activity(r: &mut String, scrap: &scrap_heap::ScrapSnapshot) {
    push_value(
        r,
        "Scrap activity",
        format!(
            "{} allocs / {} IDs / {} active",
            scrap.live_allocs, scrap.identities, scrap.active_identities
        ),
    );
    push_value(
        r,
        "Scrap reserve",
        format!(
            "{} used / {} usable / {} total, peak {}",
            scrap.reserve_in_use_regions,
            scrap.reserve_usable_regions,
            scrap.reserve_total_regions,
            scrap.reserve_high_water_regions,
        ),
    );
    push_value(
        r,
        "Scrap overflow",
        format!(
            "{} live / {} made / {} failed",
            scrap.dynamic_live_regions, scrap.dynamic_allocations, scrap.dynamic_failures,
        ),
    );
    push_value(
        r,
        "Scrap safety",
        format!(
            "{} reserve misses / {} retired / {} final failures",
            scrap.reserve_misses, scrap.reserve_retired_regions, scrap.final_failures,
        ),
    );
}

fn push_address_space(r: &mut String) {
    if let Some(s) = vas::sample() {
        push_section(r, "Address space");
        push_value(r, "Free total", format_bytes(s.total_free));
        push_value(
            r,
            "Largest hole",
            format!("{} at {:08X}", format_bytes(s.largest_free), s.largest_base),
        );
        push_value(r, "Committed", format_bytes(s.total_commit));
        push_value(
            r,
            "Commit classes",
            format!(
                "{} private / {} mapped / {} image / {} unknown",
                format_bytes(s.commit_private),
                format_bytes(s.commit_mapped),
                format_bytes(s.commit_image),
                format_bytes(s.commit_unknown),
            ),
        );
        push_value(r, "Reserved", format_bytes(s.total_reserve));
        push_value(r, "Free holes", s.holes);
    }
}

fn scrap_heap_report() -> String {
    let s = scrap_heap::snapshot();
    let mut r = String::with_capacity(512);

    push_report_title(&mut r);
    push_value(&mut r, "Allocator", "Scrap heap only");
    push_value(&mut r, "Memory health", "OK");

    push_section(&mut r, "Memory");
    push_value(&mut r, "Scrap heap", format_bytes(s.live_bytes));
    push_value(&mut r, "Regions", s.regions);
    push_value(&mut r, "Live allocs", s.live_allocs);
    push_value(
        &mut r,
        "Identities",
        format!("{} total / {} active", s.identities, s.active_identities),
    );
    push_value(
        &mut r,
        "Reserve",
        format!(
            "{} used / {} usable / {} total, peak {}",
            s.reserve_in_use_regions,
            s.reserve_usable_regions,
            s.reserve_total_regions,
            s.reserve_high_water_regions,
        ),
    );
    push_value(
        &mut r,
        "Dynamic regions",
        format!(
            "{} live / {} made / {} failed",
            s.dynamic_live_regions, s.dynamic_allocations, s.dynamic_failures,
        ),
    );
    push_value(
        &mut r,
        "Reserve safety",
        format!(
            "{} misses / {} retired / {} protection failures",
            s.reserve_misses, s.reserve_retired_regions, s.reserve_protection_failures,
        ),
    );
    push_value(
        &mut r,
        "OOM recovery",
        format!(
            "{} attempts / {} regions reclaimed / {} final failures",
            s.reclaim_attempts, s.reclaimed_regions, s.final_failures,
        ),
    );
    if s.dynamic_failures != 0 {
        push_value(
            &mut r,
            "Last failure",
            format!(
                "tick={} tid={} heap={:08X} size={} align={} capacity={} error={}",
                s.last_failure_tick,
                s.last_failure_thread_id,
                s.last_failure_sheap_id,
                s.last_failure_size,
                s.last_failure_align,
                s.last_failure_capacity,
                s.last_failure_error,
            ),
        );
    }
    r.push_str("  Main game heap remains vanilla.\n");
    r
}
fn push_report_title(out: &mut String) {
    out.push_str("============================================\n");
    out.push_str("            PSYCHO ENGINE FIXES\n");
    out.push_str("============================================\n");
}

fn push_section(out: &mut String, title: &str) {
    out.push('\n');
    out.push_str(title);
    out.push('\n');
    out.push_str("--------------------------------------------\n");
}

fn push_value(out: &mut String, label: &str, value: impl std::fmt::Display) {
    let _ = writeln!(out, "  {label:<18}{value}");
}

fn gheap_owned_bytes() -> usize {
    pool::committed_bytes()
        .saturating_add(pool::metadata_bytes())
        .saturating_add(block::committed_bytes())
        .saturating_add(va_alloc::live_bytes() as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use scrap_heap::runtime::Runtime;

    #[test]
    fn scrap_heap_report_tracks_owned_regions() {
        let runtime = Runtime::get_instance();
        // ScrapHeap treats the address solely as an identity for this heap.
        let mut identity = 0u8;
        let heap = std::ptr::from_mut(&mut identity).cast();
        let pointer = runtime.alloc(heap, 64, 8);
        assert!(!pointer.is_null());
        let report = scrap_heap_report();
        assert!(
            report
                .lines()
                .any(|line| line.split_whitespace().eq(["Regions", "1"]))
        );
        assert!(
            report
                .lines()
                .any(|line| line.split_whitespace().eq(["Live", "allocs", "1"]))
        );

        runtime.free(heap, pointer);
        runtime.purge(heap);
        let report = scrap_heap_report();
        assert!(
            report
                .lines()
                .any(|line| line.split_whitespace().eq(["Regions", "0"]))
        );
        assert!(
            report
                .lines()
                .any(|line| line.split_whitespace().eq(["Live", "allocs", "0"]))
        );
    }
}
