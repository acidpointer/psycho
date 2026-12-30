//! Memory pressure relief for the game heap.
//!
//! Pressure detection is handled by the watchdog thread (watchdog.rs).
//! This module provides:
//!   - baseline commit calibration;
//!   - an allocation-free watchdog-to-main-thread pressure mailbox; and
//!   - a single acknowledgement after successful cleanup.
//!
//! # Hook positions
//!
//!   Phase 10 calibrates the baseline. Only the post-threads continuation
//!   consumes requests, after the original task and menu processing.

use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

// ---------------------------------------------------------------------------
// PressureRelief
// ---------------------------------------------------------------------------

/// Tracks baseline commit.
///
/// Pressure detection is handled by the watchdog thread. This struct keeps the
/// baseline commit used for threshold computation.
pub struct PressureRelief {
    /// Commit at first tick. Used by watchdog for threshold computation.
    baseline_commit: AtomicUsize,
    sequence: AtomicU64,
    pending: AtomicU64,
    request_total_free: AtomicUsize,
    request_largest_free: AtomicUsize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PressureRequest {
    generation: u64,
    total_free: usize,
    largest_free: usize,
}

impl PressureRelief {
    fn new() -> Self {
        log::info!("[PRESSURE] Memory pressure tracking started");

        Self {
            baseline_commit: AtomicUsize::new(0),
            sequence: AtomicU64::new(0),
            pending: AtomicU64::new(0),
            request_total_free: AtomicUsize::new(0),
            request_largest_free: AtomicUsize::new(0),
        }
    }

    /// Get the calibrated baseline commit (0 if not yet calibrated).
    pub fn baseline_commit(&self) -> usize {
        self.baseline_commit.load(Ordering::Relaxed)
    }

    /// Measure baseline commit on first tick (main loop started, mods loaded).
    pub fn calibrate_baseline(&self) {
        if self.baseline_commit.load(Ordering::Relaxed) != 0 {
            return;
        }
        let commit = libmimalloc::process_info::MiMallocProcessInfo::get().get_current_commit();
        self.baseline_commit.store(commit, Ordering::Release);

        // Now that we know baseline, calculate VAS crisis thresholds
        // based on available VAS (from VirtualQuery at startup).
        super::allocator::calibrate_thresholds(commit);

        log::info!(
            "[PRESSURE] Baseline commit {}MB (growth is measured from here)",
            commit / 1024 / 1024,
        );
    }

    /// Request coordinated cleanup for emergency pressure or excess empty
    /// retention. Empty extents may consume at most the free headroom above
    /// the existing 400 MiB warning floor. Below the existing contiguous-hole
    /// warning floor, any empty reservation is worth returning to the OS.
    ///
    /// A missed allocator snapshot is unknown, never zero. Emergency handling
    /// remains independent of allocator sampling. The watchdog alone calls this
    /// at its detailed cadence, bounding cleanup requests to one per minute.
    pub(crate) fn observe_vas(
        &self,
        total_free: usize,
        largest_free: usize,
        reclaimable_reserved: Option<usize>,
    ) {
        let emergency = total_free <= super::vas::VAS_EMERGENCY_REMAINING
            || largest_free <= 96 * super::vas::MB;
        let excess_retention = reclaimable_reserved.is_some_and(|empty| {
            empty > 0
                && (empty > total_free.saturating_sub(super::vas::VAS_CRITICAL_REMAINING)
                    || largest_free <= super::vas::CRITICAL_LARGEST_HOLE)
        });
        if emergency || excess_retention {
            self.publish_vas_pressure(total_free, largest_free);
        } else if reclaimable_reserved.is_some() {
            // A complete healthy sample supersedes even a deferred request.
            self.pending.store(0, Ordering::Release);
        }
    }

    // The watchdog is the sole producer. Invalidate the old generation
    // before replacing either value. The consumer never spins on the writer.
    fn publish_vas_pressure(&self, total_free: usize, largest_free: usize) {
        let generation = self
            .sequence
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        self.pending.store(0, Ordering::SeqCst);
        self.request_total_free.store(total_free, Ordering::SeqCst);
        self.request_largest_free
            .store(largest_free, Ordering::SeqCst);
        self.pending.store(generation, Ordering::SeqCst);
    }

    fn pending_request(&self) -> Option<PressureRequest> {
        let generation = self.pending.load(Ordering::Acquire);
        if generation == 0 {
            return None;
        }
        let request = PressureRequest {
            generation,
            total_free: self.request_total_free.load(Ordering::SeqCst),
            largest_free: self.request_largest_free.load(Ordering::SeqCst),
        };
        (self.pending.load(Ordering::SeqCst) == generation).then_some(request)
    }

    fn acknowledge(&self, request: PressureRequest) {
        // Never erase a new sample published during native cleanup.
        let _ = self.pending.compare_exchange(
            request.generation,
            0,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Called on the main frame continuation after native post-thread work.
    pub(super) fn relieve_pending_vas_pressure(&self) {
        if let Some(request) = self.pending_request()
            && super::memory_lifecycle::try_pressure_cleanup()
        {
            self.acknowledge(request);
        }
    }

    /// Get the global singleton (lazily initialized).
    pub fn instance() -> Option<&'static Self> {
        static INSTANCE: LazyLock<Option<PressureRelief>> =
            LazyLock::new(|| Some(PressureRelief::new()));
        INSTANCE.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_capacity_requests_relief_before_emergency() {
        let pressure = PressureRelief::new();
        let mb = super::super::vas::MB;
        // Fresh November 6 production samples: the former High-only watchdog
        // never published for any of these total-free / largest-hole pairs.
        pressure.observe_vas(969 * mb, 637 * mb, Some(38 * mb));
        assert_eq!(pressure.pending_request(), None);
        for (free, hole, empty) in [(406, 309, 314), (472, 283, 326), (422, 283, 304)] {
            pressure.observe_vas(free * mb, hole * mb, Some(empty * mb));
            let request = pressure.pending_request().expect("excess empty retention");
            assert_eq!(request.total_free, free * mb);
            pressure.acknowledge(request);
        }
        pressure.observe_vas(422 * mb, 283 * mb, Some(0));
        pressure.observe_vas(422 * mb, 283 * mb, None);
        assert_eq!(pressure.pending_request(), None);
        pressure.observe_vas(180 * mb, 80 * mb, None);
        assert!(pressure.pending_request().is_some());
    }

    #[test]
    fn deferred_pressure_survives_a_missed_sample_but_clears_on_recovery() {
        let pressure = PressureRelief::new();
        let mb = super::super::vas::MB;
        pressure.observe_vas(406 * mb, 309 * mb, Some(314 * mb));
        let pending = pressure.pending_request().unwrap();
        pressure.observe_vas(969 * mb, 637 * mb, None);
        assert_eq!(pressure.pending_request(), Some(pending));
        pressure.observe_vas(969 * mb, 637 * mb, Some(38 * mb));
        assert_eq!(pressure.pending_request(), None);
    }

    #[test]
    fn mailbox_keeps_the_latest_unhandled_vas_sample() {
        let pressure = PressureRelief::new();
        assert_eq!(pressure.pending_request(), None);

        pressure.publish_vas_pressure(180 * super::super::vas::MB, 80 * super::super::vas::MB);
        let first = pressure.pending_request().unwrap();
        pressure.publish_vas_pressure(43 * super::super::vas::MB, super::super::vas::MB);

        pressure.acknowledge(first);
        let request = pressure.pending_request().expect("pending request");
        assert_eq!(request.generation, 2);
        assert_eq!(request.total_free, 43 * super::super::vas::MB);
        assert_eq!(request.largest_free, super::super::vas::MB);

        pressure.acknowledge(request);
        assert_eq!(pressure.pending_request(), None);
    }
}
