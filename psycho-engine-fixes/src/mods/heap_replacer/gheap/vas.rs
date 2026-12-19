//! Runtime VAS telemetry for gheap.
//!
//! `GlobalMemoryStatusEx` nominally reports process VAS, but under Proton/Wine
//! it can disagree with the regions that `VirtualAlloc` can actually use. The
//! crashes we care about are also often fragmentation failures: DirectX or a
//! texture load needs one large contiguous hole. This module walks the process
//! with `VirtualQuery` to measure both total free VAS and the largest holes.
//!
//! A sample is all-or-nothing: any failed query aborts the walk and leaves the
//! previous cached sample intact. Publishing a partial map would make
//! admission and diagnostics report false headroom. Committed ranges are also
//! partitioned by Win32 memory type so allocator-private growth can be
//! distinguished from mapped files and loaded images.
//!
//! The full walk is intentionally cold. The watchdog runs it at its detailed
//! cadence, allocation failure telemetry is power-of-two gated, and dashboard
//! refresh uses a single-flight flag. Consumers needing frame-safe telemetry
//! should use [`cached`] rather than [`sample`].
//!
//! The dashboard refresh also folds the same walk into an [`OccupancyMap`]:
//! 128 equal cells over the 4 GiB space with the share of each cell that is
//! free, reserved, private-committed or other-committed. Only that refresh
//! builds the map; every other caller walks exactly as before.

use libc::c_void;

use std::sync::atomic::{AtomicBool, Ordering};

use libpsycho::os::windows::winapi::{
    MemoryBasicInformation, MemoryState, MemoryType, get_tick_count, virtual_query,
};
use parking_lot::RwLock;

/// Bytes in one mebibyte, used for VAS thresholds and log formatting.
pub const MB: usize = 1024 * 1024;

/// Largest-hole size below which large asset loads receive a warning.
///
/// This is a diagnostic threshold, not an allocation-admission guarantee.
pub const CRITICAL_LARGEST_HOLE: usize = 128 * MB;

// Skip the permanently invalid low page range and the top 64 KiB sentinel
// area. These bounds cover the usable 32-bit process map without wrapping the
// final VirtualQuery step.
const VA_START: usize = 0x0001_0000;
const VA_LIMIT: usize = 0xffff_0000;

static LAST_SAMPLE: RwLock<Option<CachedSummary>> = RwLock::new(None);
static DASHBOARD_REFRESHING: AtomicBool = AtomicBool::new(false);
static LAST_MAP: RwLock<Option<OccupancyMap>> = RwLock::new(None);

/// Cells in the dashboard occupancy map.
pub const MAP_CELLS: usize = 128;
/// Address bytes per map cell; the cells tile the full 4 GiB space.
pub const MAP_CELL_BYTES: usize = 1 << 25;
const _: () = assert!((MAP_CELLS as u64) * (MAP_CELL_BYTES as u64) == 1 << 32);

/// Share of each address-space cell per state, scaled to 0..=255.
///
/// Shares of one cell sum to at most 255. The remainder is address space no
/// walk visits: the first and last 64 KiB, and unknown Win32 states.
#[derive(Clone, Copy, Debug)]
pub struct OccupancyMap {
    pub free: [u8; MAP_CELLS],
    pub reserved: [u8; MAP_CELLS],
    pub private: [u8; MAP_CELLS],
    pub other: [u8; MAP_CELLS],
    /// Largest free range of the same walk, so the map can mark it exactly.
    pub largest_base: usize,
    pub largest_free: usize,
    /// `GetTickCount` when the walk completed.
    pub sampled_at_ms: u32,
}

/// Byte totals per cell and state while a walk is in progress.
struct MapBuilder([[u32; 4]; MAP_CELLS]);

impl MapBuilder {
    const FREE: usize = 0;
    const RESERVED: usize = 1;
    const PRIVATE: usize = 2;
    const OTHER: usize = 3;

    fn add(&mut self, base: usize, size: usize, state: usize) {
        let end = base.saturating_add(size);
        let mut at = base;
        while at < end {
            let cell = at / MAP_CELL_BYTES;
            let cell_end = (cell + 1).saturating_mul(MAP_CELL_BYTES).min(end);
            // `cell_end - at` never exceeds one cell (32 MiB), so it fits.
            self.0[cell][state] += (cell_end - at) as u32;
            at = cell_end;
        }
    }

    fn finish(&self, summary: &Summary) -> OccupancyMap {
        let share = |bytes: u32| ((u64::from(bytes) * 255) / MAP_CELL_BYTES as u64) as u8;
        let column = |state: usize| std::array::from_fn(|cell| share(self.0[cell][state]));
        OccupancyMap {
            free: column(Self::FREE),
            reserved: column(Self::RESERVED),
            private: column(Self::PRIVATE),
            other: column(Self::OTHER),
            largest_base: summary.largest_base,
            largest_free: summary.largest_free,
            sampled_at_ms: get_tick_count(),
        }
    }
}

/// Complete classification of one successful 32-bit process VAS walk.
#[derive(Clone, Copy, Debug, Default)]
pub struct Summary {
    /// Sum of all `MEM_FREE` ranges.
    pub total_free: usize,
    /// Sum of all `MEM_RESERVE` ranges.
    pub total_reserve: usize,
    /// Sum of all `MEM_COMMIT` ranges.
    pub total_commit: usize,
    /// Committed `MEM_PRIVATE` bytes, including allocator-owned mappings.
    pub commit_private: usize,
    /// Committed `MEM_MAPPED` bytes, such as mapped files or shared sections.
    pub commit_mapped: usize,
    /// Committed `MEM_IMAGE` bytes occupied by executable images.
    pub commit_image: usize,
    /// Committed bytes with an unrecognized Win32 memory type.
    pub commit_unknown: usize,
    /// Base address of the largest free range.
    pub largest_base: usize,
    /// Size of the largest free range.
    pub largest_free: usize,
    /// Base address of the second-largest free range.
    pub second_base: usize,
    /// Size of the second-largest free range.
    pub second_free: usize,
    /// Number of `VirtualQuery` regions visited.
    pub regions: u32,
    /// Number of regions classified as free holes.
    pub holes: u32,
}

#[derive(Clone, Copy)]
struct CachedSummary {
    summary: Summary,
    sampled_at_ms: u32,
}

fn next_region_address(current: usize, base: usize, size: usize) -> Option<usize> {
    let next = base.saturating_add(size.max(0x1000));
    (next > current).then_some(next)
}

#[cfg(test)]
thread_local! {
    static QUERY_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn count_region_queries<T>(f: impl FnOnce() -> T) -> (T, u32) {
    QUERY_COUNT.set(0);
    let result = f();
    (result, QUERY_COUNT.get())
}

#[cfg(test)]
pub(super) mod test_support {
    use super::*;
    use libpsycho::os::windows::winapi::{virtual_release, virtual_reserve};

    const RESERVATION_ALIGNMENT: usize = 64 * 1024;

    /// Owns real process VA reservations for standalone pressure tests.
    pub(in crate::mods::heap_replacer::gheap) struct AddressReservations(pub Vec<*mut c_void>);

    impl AddressReservations {
        pub(in crate::mods::heap_replacer::gheap) fn reduce_free_vas_to(
            &mut self,
            limit: usize,
        ) -> Summary {
            let mut map = sample().expect("initial process map");
            while map.total_free > limit {
                let excess = map.total_free - limit;
                let mut size = excess
                    .next_multiple_of(RESERVATION_ALIGNMENT)
                    .min(map.largest_free & !(RESERVATION_ALIGNMENT - 1));
                loop {
                    assert!(
                        size >= RESERVATION_ALIGNMENT,
                        "unable to reserve VAS headroom"
                    );
                    let pointer = unsafe { virtual_reserve(None, size) };
                    if !pointer.is_null() {
                        self.0.push(pointer);
                        break;
                    }
                    size = (size / 2) & !(RESERVATION_ALIGNMENT - 1);
                }
                let next = sample().expect("process map after reservation");
                assert!(
                    next.total_free < map.total_free,
                    "reservation must reduce free VAS"
                );
                map = next;
            }
            map
        }
    }

    impl Drop for AddressReservations {
        fn drop(&mut self) {
            for pointer in self.0.drain(..) {
                let _ = unsafe { virtual_release(pointer) };
            }
        }
    }
}

#[inline]
fn query_region(addr: usize) -> Option<MemoryBasicInformation> {
    #[cfg(test)]
    QUERY_COUNT.set(QUERY_COUNT.get() + 1);
    virtual_query(addr as *mut c_void).ok()
}

/// Walk and classify the usable 32-bit process address space.
///
/// Returns `None` if a `VirtualQuery` call fails or reports no forward
/// progress. A failed walk does not overwrite the last complete cached sample.
pub fn sample() -> Option<Summary> {
    walk(|_, _, _| {})
}

/// [`sample`], reporting each classified region to `visit` as
/// `(base, size, MapBuilder state)`.
#[inline]
fn walk(mut visit: impl FnMut(usize, usize, usize)) -> Option<Summary> {
    let mut summary = Summary::default();
    let mut addr = VA_START;

    while addr < VA_LIMIT {
        // Do not publish partial totals: they could admit a reservation based
        // on free VAS that was never actually enumerated.
        let info = query_region(addr)?;
        summary.regions = summary.regions.saturating_add(1);

        let base = info.base_address as usize;
        let size = info.region_size;
        match info.memory_state() {
            MemoryState::Free => {
                visit(base, size, MapBuilder::FREE);
                summary.total_free = summary.total_free.saturating_add(size);
                summary.holes = summary.holes.saturating_add(1);
                if size > summary.largest_free {
                    summary.second_free = summary.largest_free;
                    summary.second_base = summary.largest_base;
                    summary.largest_free = size;
                    summary.largest_base = base;
                } else if size > summary.second_free {
                    summary.second_free = size;
                    summary.second_base = base;
                }
            }
            MemoryState::Reserve => {
                visit(base, size, MapBuilder::RESERVED);
                summary.total_reserve = summary.total_reserve.saturating_add(size);
            }
            MemoryState::Commit => {
                summary.total_commit = summary.total_commit.saturating_add(size);
                let state = match info.memory_type() {
                    MemoryType::Private => MapBuilder::PRIVATE,
                    _ => MapBuilder::OTHER,
                };
                visit(base, size, state);
                match info.memory_type() {
                    MemoryType::Private => {
                        summary.commit_private = summary.commit_private.saturating_add(size);
                    }
                    MemoryType::Mapped => {
                        summary.commit_mapped = summary.commit_mapped.saturating_add(size);
                    }
                    MemoryType::Image => {
                        summary.commit_image = summary.commit_image.saturating_add(size);
                    }
                    MemoryType::Unknown(_) => {
                        summary.commit_unknown = summary.commit_unknown.saturating_add(size);
                    }
                }
            }
            // Preserve forward progress for future Windows states while
            // excluding unknown bytes from trusted free/commit totals.
            MemoryState::Unknown(_) => {}
        }

        // A defensive page-size step prevents malformed or emulated zero-size
        // results from hanging the watchdog. Non-increasing addresses end the
        // sample without publishing wrapped data.
        addr = next_region_address(addr, base, size)?;
    }

    *LAST_SAMPLE.write() = Some(CachedSummary {
        summary,
        sampled_at_ms: get_tick_count(),
    });
    Some(summary)
}

/// Return the latest completed VAS walk without waiting or refreshing it.
///
/// The second value is the wrapping `GetTickCount` timestamp at publication.
/// Returns `None` rather than blocking when a writer currently owns the cache.
pub fn cached() -> Option<(Summary, u32)> {
    let cached = *LAST_SAMPLE.try_read()?;
    cached.map(|sample| (sample.summary, sample.sampled_at_ms))
}

/// Perform the dashboard's explicitly requested VAS refresh.
///
/// Concurrent refresh requests share the cached result instead of starting
/// parallel process-map walks. If the new walk fails, the last complete sample
/// is returned when available.
pub fn refresh_for_dashboard() -> Option<Summary> {
    if DASHBOARD_REFRESHING
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return cached().map(|(summary, _)| summary);
    }

    let mut map = MapBuilder([[0; 4]; MAP_CELLS]);
    let refreshed = walk(|base, size, state| map.add(base, size, state));
    if let Some(summary) = &refreshed {
        *LAST_MAP.write() = Some(map.finish(summary));
    }
    DASHBOARD_REFRESHING.store(false, Ordering::Release);
    refreshed.or_else(|| cached().map(|(summary, _)| summary))
}

/// Return the latest dashboard occupancy map without waiting.
pub fn cached_map() -> Option<OccupancyMap> {
    *LAST_MAP.try_read()?
}

/// Free VAS threshold below which CRITICAL logging fires.
pub const VAS_CRITICAL_REMAINING: usize = 400 * 1024 * 1024;

/// Free VAS threshold below which EMERGENCY logging fires.
pub const VAS_EMERGENCY_REMAINING: usize = 200 * 1024 * 1024;

/// Sum the process's actual free address-space holes.
///
/// `GlobalMemoryStatusEx::ullAvailVirtual` is documented as process VAS, but
/// Proton/Wine can report a value that diverges by gigabytes from the regions
/// VirtualAlloc can actually use. Reservation policy must use the same
/// VirtualQuery walk that diagnoses fragmentation.
pub fn current_free_vas() -> Option<usize> {
    sample().map(|summary| summary.total_free)
}

/// Check live headroom for pool overflow or exact-spill growth.
///
/// A previously observed hole supplies a probe address. If one live query
/// cannot prove enough headroom, scan the full map. A refusal carries the
/// measured free bytes. An unavailable sample retains the existing allowance.
pub(super) fn check_overflow_headroom(reservation_bytes: usize) -> Result<(), usize> {
    if let Some(required) = overflow_free_threshold(reservation_bytes).checked_add(1)
        && let Some((hint, _)) = cached()
        && let Some(probe) = headroom_probe_address(hint, required)
        && let Some(region) = query_region(probe)
        && region.is_free()
        && region.contains_range(probe, required)
    {
        return Ok(());
    }
    check_reservation_sample(current_free_vas(), reservation_bytes)
}

fn headroom_probe_address(hint: Summary, required: usize) -> Option<usize> {
    let start = hint.largest_base.max(VA_START);
    let end = hint
        .largest_base
        .checked_add(hint.largest_free)?
        .min(VA_LIMIT);
    let slack = end.checked_sub(start)?.checked_sub(required)?;
    // Pool slabs grow down from high addresses and block extents can grow
    // from below. Leave room for either boundary of the hole to move.
    Some(start + slack / 2)
}

fn check_reservation_sample(
    free_vas: Option<usize>,
    reservation_bytes: usize,
) -> Result<(), usize> {
    match free_vas {
        Some(free) if free <= overflow_free_threshold(reservation_bytes) => Err(free),
        _ => Ok(()),
    }
}

fn overflow_free_threshold(reservation_bytes: usize) -> usize {
    VAS_CRITICAL_REMAINING.saturating_add(reservation_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overflow_reservation_preserves_process_vas_headroom() {
        let reservation = 12 * MB;
        let minimum = VAS_CRITICAL_REMAINING + reservation;

        assert_eq!(
            check_reservation_sample(Some(minimum), reservation),
            Err(minimum)
        );
        assert_eq!(
            check_reservation_sample(Some(minimum + 1), reservation),
            Ok(())
        );
    }

    #[test]
    fn unavailable_vas_sample_does_not_create_a_false_oom() {
        assert_eq!(check_reservation_sample(None, 12 * MB), Ok(()));
    }

    #[test]
    fn dashboard_map_shows_a_real_reservation_and_bounded_shares() {
        use libpsycho::os::windows::winapi::{virtual_release, virtual_reserve};

        // 96 MiB always spans at least two whole 32 MiB cells, which this test
        // owns exclusively while the reservation lives.
        let size = 96 * MB;
        let base = unsafe { virtual_reserve(None, size) };
        assert!(!base.is_null(), "reserve test range");
        let summary = refresh_for_dashboard().expect("VirtualQuery walk");
        let map = cached_map().expect("dashboard map");
        unsafe { virtual_release(base) }.expect("release test range");

        let start = (base as usize).div_ceil(MAP_CELL_BYTES);
        let end = (base as usize + size) / MAP_CELL_BYTES;
        assert!(end - start >= 2);
        for cell in start..end {
            assert_eq!(map.reserved[cell], 255, "cell {cell} is wholly reserved");
            assert_eq!(map.free[cell] + map.private[cell] + map.other[cell], 0);
        }
        for cell in 0..MAP_CELLS {
            let shares = [
                map.free[cell],
                map.reserved[cell],
                map.private[cell],
                map.other[cell],
            ];
            assert!(
                shares.iter().map(|&s| u32::from(s)).sum::<u32>() <= 255,
                "cell {cell}"
            );
        }
        // Each cell rounds down by under 1/255 of 32 MiB.
        let cell = MAP_CELL_BYTES as u64;
        let free = map
            .free
            .iter()
            .map(|&s| u64::from(s) * cell / 255)
            .sum::<u64>();
        let total = summary.total_free as u64;
        assert!(free <= total);
        assert!(total - free <= MAP_CELLS as u64 * (cell / 255 + 1));
        assert_eq!(map.largest_free, summary.largest_free);
    }

    #[test]
    fn query_walk_requires_forward_progress() {
        assert_eq!(next_region_address(0x1000, 0x1000, 0), Some(0x2000));
        assert_eq!(next_region_address(0x3000, 0x1000, 0x1000), None);
    }
}
