//! Per-scan reuse of teleport-door enumeration across radio queries.
//!
//! # Purpose
//!
//! One periodic radio scan (`iRadioUpdateInterval`, 250 ms in the observed
//! game) runs one native door-graph search per station that needs a path,
//! about 31 in the supplied interior session. Every expansion of a search node
//! walks its cell's complete reference list under the native cell lock to
//! find teleport doors; an exterior node walks the worldspace persistent
//! cell, which holds every persistent reference of the worldspace. The
//! searches of one scan expand largely the same cells around the player, so
//! the same lists were walked once per search.
//!
//! # Behavior and ownership
//!
//! The outermost synchronous scan leases the memo. The first expansion of a
//! cell in that scan enumerates it natively and records the appended doors in
//! order; later expansions of that cell in the same scan iterate the record.
//! A door's teleport extra-data pointer is recorded the first time the native
//! lookup runs for it. Door flags, the linked-cell and position virtual calls,
//! costs, node creation, and neighbor order stay live and per query.
//!
//! The memo holds door and extra pointers only for the lease, which ends when
//! the outermost scan returns; the next scan starts empty, so no answer, door
//! list, or pointer outlives one scan. The native search already holds the
//! same door pointers without the cell lock for a whole query (its nodes keep
//! them until destruction), and the scanner holds station references across
//! all queries of a scan. Reuse inside one synchronous main-thread scan relies
//! on that same lifetime.
//!
//! A reference-list or extra-data change made by another thread while the scan
//! runs is seen by later searches of the same scan as of the cell's first
//! enumeration, not at their own expansion. Natively such a change is equally
//! unordered with respect to the scan; the next scan sees it.
//!
//! # Failure and cost
//!
//! A contended lease (a scan on another thread) or a record that would exceed
//! [`MAX_DOORS`] falls back to native enumeration for that expansion. Storage is
//! retained between scans, so steady-state scans allocate nothing. Lookup is
//! one hash probe per expansion.

use parking_lot::{Mutex, MutexGuard};
use rustc_hash::FxBuildHasher;
use std::collections::HashMap;

/// Bound on recorded doors per scan; far above the doors of all worldspaces.
const MAX_DOORS: usize = 1 << 20;

static MEMO: Mutex<ScanMemo> = Mutex::new(ScanMemo {
    cells: HashMap::with_hasher(FxBuildHasher),
    doors: Vec::new(),
});

#[derive(Clone, Copy)]
struct Door {
    door: usize,
    /// Native extra-data lookup result for type 0x2B; zero until first lookup.
    extra: usize,
}

/// Enumerated teleport doors of every cell expanded in the leased scan.
pub(in crate::mods::perf::radio) struct ScanMemo {
    /// Cell address to the start and length of its doors in `doors`.
    cells: HashMap<usize, (u32, u32), FxBuildHasher>,
    doors: Vec<Door>,
}

/// Exclusive use of the memo for one outermost scan; clears it on drop.
pub(in crate::mods::perf::radio) struct MemoLease(MutexGuard<'static, ScanMemo>);

impl MemoLease {
    /// Lease the memo without blocking; `None` when another scan holds it.
    pub(in crate::mods::perf::radio) fn acquire() -> Option<Self> {
        MEMO.try_lock().map(Self)
    }

    /// Pointer published in the scan context while this lease is alive.
    pub(in crate::mods::perf::radio) fn as_ptr(&mut self) -> *mut ScanMemo {
        &mut *self.0
    }
}

impl Drop for MemoLease {
    fn drop(&mut self) {
        self.0.cells.clear();
        self.0.doors.clear();
    }
}

impl ScanMemo {
    /// Recorded doors of `cell` in this scan: start index and count.
    pub(super) fn range(&self, cell: usize) -> Option<(u32, u32)> {
        self.cells.get(&cell).copied()
    }

    /// Record the `count` doors native enumeration appended for `cell`.
    /// Returns `None`, recording nothing, when the bound would be exceeded.
    ///
    /// # Safety
    /// `doors` must point to `count` readable door pointers.
    pub(super) unsafe fn record(
        &mut self,
        cell: usize,
        doors: *const usize,
        count: u32,
    ) -> Option<(u32, u32)> {
        let start = self.doors.len();
        if start + count as usize > MAX_DOORS {
            return None;
        }
        // SAFETY: the caller proves `count` readable elements.
        let appended = unsafe { std::slice::from_raw_parts(doors, count as usize) };
        self.doors
            .extend(appended.iter().map(|&door| Door { door, extra: 0 }));
        // MAX_DOORS fits in u32.
        let range = (start as u32, count);
        self.cells.insert(cell, range);
        Some(range)
    }

    /// Door pointer and recorded extra pointer (zero if not looked up yet).
    pub(super) fn door(&self, index: u32) -> (usize, usize) {
        let door = self.doors[index as usize];
        (door.door, door.extra)
    }

    pub(super) fn set_extra(&mut self, index: u32, extra: usize) {
        self.doors[index as usize].extra = extra;
    }
}
