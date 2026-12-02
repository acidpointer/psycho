//! ScrapHeap region-capacity accounting. Region acquisition and release update
//! the same process-wide counter read by the runtime snapshot and dashboard.
//! The counter is diagnostic and uses relaxed ordering.

use std::sync::atomic::{AtomicU64, Ordering};

/// Process-wide accounting for owned ScrapHeap region capacity.
pub struct MemStats {
    // -- scrap_heap counters --
    scrap_heap_allocated: AtomicU64,
}

/// Global singleton.
static INSTANCE: MemStats = MemStats::new();

impl MemStats {
    const fn new() -> Self {
        Self {
            scrap_heap_allocated: AtomicU64::new(0),
        }
    }

    // -- scrap_heap (written by region alloc/free) --

    /// Add newly owned ScrapHeap region capacity.
    #[inline]
    pub fn scrap_heap_add(&self, size: u64) {
        self.scrap_heap_allocated.fetch_add(size, Ordering::Relaxed);
    }

    /// Remove released ScrapHeap region capacity.
    #[inline]
    pub fn scrap_heap_sub(&self, size: u64) {
        self.scrap_heap_allocated.fetch_sub(size, Ordering::Relaxed);
    }

    /// Return region capacity currently owned by all ScrapHeap identities.
    pub fn scrap_heap_allocated(&self) -> u64 {
        self.scrap_heap_allocated.load(Ordering::Relaxed)
    }
}

/// Return the process-wide memory-statistics instance.
pub fn global() -> &'static MemStats {
    &INSTANCE
}
