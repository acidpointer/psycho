//! Cell-local identity ledger, distinct from native list and task ownership.
//!
//! List observers acquire this lock inside CellRefLock; counter enrollment
//! and lifecycle splices also publish before their actual native stores.
//! Readers never call native code while holding the ledger lock. Enrollment is
//! reserved before its native counter store and bound at list publication.
//! Physical-only members and retained reload members cannot manufacture ready
//! credits. Reset overlap and incomplete identity coverage block retirement.
//! A failed survivor snapshot ends native reset execution but retains recovery
//! debt. Later locked reconciliation may exempt only observed pre-reset members;
//! unknown or ambiguous new members cannot be reclassified as old survivors.
//! Only cell reload and destruction end a cell epoch. Distant blocks can be
//! unloaded independently of the cells whose references they represent.
//! Geometry uses the separate atomic coverage publication instead of this lock.

use std::{
    collections::HashMap,
    fmt::Write as _,
    hash::BuildHasherDefault,
    sync::{
        LazyLock,
        atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
    },
};

use parking_lot::Mutex;
use rustc_hash::FxHasher;

use crate::mods::diagnostics::{Stopwatch, should_log_power_of_two, update_max_u64};

pub(super) mod publication;

const TRACE_CAPACITY: usize = 256;
const TRACE_REPORT_LIMIT: usize = 32;

type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;

const EVENT_INSERT: u32 = 1;
const EVENT_REMOVE: u32 = 2;
const EVENT_READY: u32 = 3;
const EVENT_STALE_READY: u32 = 4;
const EVENT_GATE_ALLOW: u32 = 5;
const EVENT_GATE_BLOCK: u32 = 6;
const EVENT_UNCERTAIN: u32 = 7;
const EVENT_RELOAD: u32 = 8;
const EVENT_TEARDOWN: u32 = 9;
const EVENT_WORLDSPACE_RESET: u32 = 10;

#[derive(Clone, Copy)]
struct ReferenceState {
    ready: bool,
    pending_since: u32,
    physical: usize,
    enrolled: bool,
    exempt: bool,
    instance: u64,
    reload_candidate: bool,
}

#[derive(Clone, Copy)]
struct TransitionCounts {
    native_total: i16,
    native_ready: i16,
    tracked: usize,
    ready: usize,
}

// Borrowed address tokens. Only an active native caller supplies readable
// pointers. A later confirmed parent can cover one missing native increment.
#[derive(Clone, Copy)]
struct DirectAttachment {
    child: usize,
    parent: usize,
    confirmed: bool,
}

/// InitItem keeps the physical member. A provider may replace it or change
/// its enrollment, so compare both the instance and its role across the call.
#[derive(PartialEq)]
pub(super) struct DisableIdentity {
    generation: u64,
    instance: u64,
    enrolled: bool,
}

// A native VWD decrement precedes the lock and can reenter before the
// actual list mutation. Only the same uninterrupted removal may pair it.
#[derive(PartialEq)]
struct Decrement {
    frame: usize,
    reference: usize,
    after: i16,
}

struct CellState {
    generation: u64,
    certain: bool,
    uncertain_since: Option<u32>,
    ready_count: usize,
    references: FxHashMap<usize, ReferenceState>,
    direct: FxHashMap<usize, DirectAttachment>,
    decrement: Option<Decrement>,
    exempt_removals: usize,
    // Map each live AddReference frame to its reference and counter epoch.
    reservations: FxHashMap<usize, (usize, u64)>,
    resetting: bool,
    reload_recovery: bool,
    next_instance: u64,
    mode: u32,
    publications: usize,
    membership_verified: bool,
    #[cfg(test)]
    retirement_visits: std::cell::Cell<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReadyResult {
    Published,
    Duplicate,
    Stale,
}

impl CellState {
    fn new(generation: u64) -> Self {
        Self {
            generation,
            // A sidecar created from a counter/mode event has not observed the
            // whole physical list. Even zero totals need a locked empty-list
            // reconciliation before they can authorize retirement.
            certain: false,
            uncertain_since: None,
            ready_count: 0,
            references: FxHashMap::default(),
            direct: FxHashMap::default(),
            decrement: None,
            exempt_removals: 0,
            reservations: FxHashMap::default(),
            resetting: false,
            reload_recovery: false,
            next_instance: 0,
            mode: 0,
            publications: 0,
            membership_verified: false,
            #[cfg(test)]
            retirement_visits: std::cell::Cell::new(0),
        }
    }

    fn mark_uncertain(&mut self, now: u32) {
        self.decrement = None;
        self.membership_verified = false;
        if self.certain || self.uncertain_since.is_none() {
            self.uncertain_since = Some(now);
        }
        self.certain = false;
    }

    fn remove_reference(&mut self, reference: usize, now: u32) -> bool {
        self.membership_verified = false;
        self.direct.remove(&reference);
        match self.references.remove(&reference) {
            Some(reference) => {
                if reference.ready {
                    self.ready_count = self.ready_count.saturating_sub(1);
                }
                true
            }
            None => {
                self.mark_uncertain(now);
                false
            }
        }
    }

    fn publish_ready(&mut self, reference: usize) -> ReadyResult {
        if self.resetting {
            return ReadyResult::Stale;
        }
        // A later native credit supersedes the direct proof without counting twice.
        self.direct.remove(&reference);
        let Some(reference) = self.references.get_mut(&reference) else {
            return ReadyResult::Stale;
        };
        if !reference.enrolled || reference.physical != 1 || reference.instance == 0 {
            return ReadyResult::Stale;
        }
        if reference.ready {
            return ReadyResult::Duplicate;
        }
        reference.ready = true;
        self.ready_count += 1;
        ReadyResult::Published
    }

    fn ready_identity(&self, reference: usize) -> Option<(u64, u64)> {
        let entry = self.references.get(&reference)?;
        (!self.resetting && entry.enrolled && entry.physical == 1 && entry.instance != 0)
            .then_some((self.generation, entry.instance))
    }

    fn current_ready(&mut self, reference: usize, identity: Option<(u64, u64)>) -> ReadyResult {
        if self.ready_identity(reference) != identity || identity.is_none() {
            return ReadyResult::Stale;
        }
        self.publish_ready(reference)
    }

    fn membership_counts(&self) -> (usize, usize) {
        (self.references.len(), self.ready_count)
    }

    fn permits_hide(&mut self, total: i16, ready: i16) -> bool {
        if ready < 0 || !self.allows_retirement(total) {
            return false;
        }
        // Directly attached children never ran the native increment. Only
        // confirmed, still-enrolled instances can cover a native shortfall.
        let missing = self.ready_count.saturating_sub(ready as usize);
        // The complete-membership check above excludes every pending proof.
        // A native ready event also removes its proof, so this is O(1).
        self.direct.len() >= missing
    }

    fn allows_retirement(&mut self, native_total: i16) -> bool {
        // These states already forbid retirement. Insertion calls this policy
        // repeatedly, so counting all members first creates quadratic work in
        // precisely the incomplete epochs that cannot use its result.
        if !self.certain
            || self.resetting
            || self.reload_recovery
            || !self.reservations.is_empty()
            || self.publications != 0
            || self.decrement.is_some()
            || native_total < 0
            || self.ready_count != native_total as usize + self.exempt_removals
        {
            return false;
        }
        // UpdateManagedNodes repeats the gate. Reuse only a successful
        // membership check, never the native counts or the transition guards
        // above. Enrollment, removal, reload and uncertainty invalidate it.
        if !self.membership_verified {
            let mut enrolled = 0;
            let valid = self.references.values().all(|r| {
                #[cfg(test)]
                self.retirement_visits.set(self.retirement_visits.get() + 1);
                if r.physical != 1 {
                    return false;
                }
                if r.enrolled {
                    enrolled += 1;
                    r.ready
                } else {
                    r.exempt
                }
            });
            self.membership_verified = valid && enrolled == self.ready_count;
        }
        self.membership_verified
    }

    fn reserve(&mut self, invocation: usize, reference: usize, now: u32) {
        self.decrement = None;
        if self
            .reservations
            .insert(invocation, (reference, self.generation))
            .is_some()
        {
            self.mark_uncertain(now);
        }
    }

    fn publish(&mut self, invocation: usize, reference: usize, enrolled_path: bool, now: u32) {
        self.decrement = None;
        self.membership_verified = false;
        let reserved = if enrolled_path {
            self.reservations.remove(&invocation)
        } else {
            None
        };
        let enrolled = reserved == Some((reference, self.generation));
        if reserved.is_some() && !enrolled {
            self.mark_uncertain(now);
        }
        self.direct.remove(&reference);
        if let Some(existing) = self.references.get_mut(&reference) {
            existing.physical = existing.physical.saturating_add(1);
            // A first-match list removal cannot identify which duplicate owns
            // the old enrollment/credit. Revoke this identity alone; preserve
            // independent known credits until complete recovery or reload.
            if existing.ready {
                self.ready_count = self.ready_count.saturating_sub(1);
            }
            existing.ready = false;
            existing.enrolled = false;
            existing.exempt = false;
            existing.instance = 0;
            // A new occurrence cannot inherit the old reload exemption.
            existing.reload_candidate = false;
            self.mark_uncertain(now);
            return;
        }
        self.next_instance = self.next_instance.wrapping_add(1).max(1);
        self.references.insert(
            reference,
            ReferenceState {
                ready: false,
                pending_since: now,
                physical: 1,
                enrolled,
                // A stale reservation proves neither current enrollment nor
                // exemption. Only an unreserved insertion can be exempt.
                exempt: reserved.is_none(),
                instance: self.next_instance,
                reload_candidate: false,
            },
        );
    }

    fn disable_identity(&self, reference: usize) -> Option<DisableIdentity> {
        let entry = self.references.get(&reference)?;
        if self.resetting
            || self.reload_recovery
            || self.decrement.is_some()
            || self.publications != 0
            || !self.reservations.is_empty()
            || entry.physical != 1
            || entry.enrolled == entry.exempt
        {
            return None;
        }
        Some(DisableIdentity {
            generation: self.generation,
            instance: entry.instance,
            enrolled: entry.enrolled,
        })
    }

    fn retire_enrollment(
        &mut self,
        reference: usize,
        identity: Option<DisableIdentity>,
        total: i16,
        now: u32,
    ) {
        if identity.is_none() || self.disable_identity(reference) != identity {
            self.mark_uncertain(now);
            return;
        }
        self.direct.remove(&reference);
        let Some(entry) = self.references.get_mut(&reference) else {
            self.mark_uncertain(now);
            return;
        };
        if entry.exempt {
            if total >= 0 {
                self.exempt_removals += 1;
            } else {
                self.mark_uncertain(now);
            }
            return;
        }
        self.membership_verified = false;
        if entry.ready {
            self.ready_count = self.ready_count.saturating_sub(1);
        }
        entry.ready = false;
        entry.enrolled = false;
        entry.exempt = true;
    }

    fn begin_decrement(&mut self, frame: usize, reference: usize, before: i16, after: i16) {
        // An exempt occurrence can leave before the first locked inventory.
        // Keep the evidence, but require reconciliation before retirement.
        // AddReference can also reserve the replacement before removing its
        // own old occurrence. The reservation still blocks the gate.
        if self.decrement.take().is_some()
            || self.resetting
            || self.reload_recovery
            || self.publications != 0
            || self.reservations.len() > 1
            || self
                .reservations
                .values()
                .next()
                .is_some_and(|&pending| pending != (reference, self.generation))
            || after < 0
            || after.checked_add(1) != Some(before)
            || !self
                .references
                .get(&reference)
                .is_some_and(|r| r.physical == 1 && r.exempt && !r.enrolled && !r.ready)
        {
            return;
        }
        self.decrement = Some(Decrement {
            frame,
            reference,
            after,
        });
    }

    fn finish_removal(
        &mut self,
        frame: usize,
        reference: usize,
        counts: (usize, usize),
        total: i16,
        now: u32,
    ) {
        if self.decrement.take()
            == Some(Decrement {
                frame,
                reference,
                after: total,
            })
            && counts == (1, 0)
        {
            // The physical member had no enrollment to retire. Only the
            // sidecar owes this difference, until the next counter reset.
            self.exempt_removals += 1;
        }
        self.physical_remove(reference, counts.0, counts.1, now);
    }

    fn physical_remove(&mut self, reference: usize, before: usize, after: usize, now: u32) {
        if before != after.saturating_add(1) || before == 0 {
            self.mark_uncertain(now);
            return;
        }
        let Some(entry) = self.references.get_mut(&reference) else {
            self.mark_uncertain(now);
            return;
        };
        if entry.physical != before {
            self.mark_uncertain(now);
            return;
        }
        if after == 0 {
            self.remove_reference(reference, now);
        } else {
            entry.physical = after;
            self.mark_uncertain(now);
        }
    }

    fn revoke_direct(&mut self, reference: usize, proof: DirectAttachment) {
        if proof.confirmed
            && let Some(entry) = self.references.get_mut(&reference)
        {
            entry.ready = false;
            self.ready_count = self.ready_count.saturating_sub(1);
            self.membership_verified = false;
        }
    }

    fn detach_direct(&mut self) {
        for (reference, proof) in std::mem::take(&mut self.direct) {
            self.revoke_direct(reference, proof);
        }
    }

    fn begin_reload(&mut self, generation: u64) {
        self.membership_verified = false;
        self.direct.clear();
        self.decrement = None;
        self.exempt_removals = 0;
        self.generation = generation;
        self.resetting = true;
        self.reload_recovery = false;
        self.ready_count = 0;
        // The enrollment store precedes CellRefLock. Keep outstanding
        // invocations until their own prepend returns, even across reset.
        for entry in self.references.values_mut() {
            entry.ready = false;
            entry.enrolled = false;
            entry.exempt = false;
            entry.reload_candidate = true;
        }
    }

    fn reconcile(&mut self, members: &[usize], total: i16) {
        if self.resetting || !self.reservations.is_empty() || self.publications != 0 || total < 0 {
            return;
        }
        if self.reload_recovery {
            // A delayed snapshot no longer owns the native reload transaction.
            // Only members seen before that reset can acquire its exemption.
            // New observed enrollment/exemption and ready credits stay intact;
            // an unknown member or unexplained new removal remains uncertain.
            if members
                .iter()
                .any(|address| !self.references.contains_key(address))
                || self.references.iter().any(|(address, entry)| {
                    !entry.reload_candidate
                        && (entry.physical != 1
                            || !(entry.enrolled || entry.exempt)
                            || members.binary_search(address).is_err())
                })
            {
                return;
            }
            self.references.retain(|address, entry| {
                !entry.reload_candidate || members.binary_search(address).is_ok()
            });
            for entry in self
                .references
                .values_mut()
                .filter(|entry| entry.reload_candidate)
            {
                entry.physical = 0;
                entry.ready = false;
                entry.exempt = true;
                entry.instance = 0;
            }
            for &address in members {
                // Membership was checked above without releasing the ledger.
                if let Some(entry) = self.references.get_mut(&address)
                    && entry.reload_candidate
                {
                    entry.physical += 1;
                }
            }
            for entry in self.references.values_mut() {
                entry.reload_candidate = false;
            }
            self.ready_count = self.references.values().filter(|entry| entry.ready).count();
            self.reload_recovery = false;
        }
        if self.references.len() == members.len()
            && self.references.iter().all(|(address, r)| {
                r.physical == 1
                    && (r.enrolled || r.exempt)
                    && members.binary_search(address).is_ok()
            })
            && self.references.values().filter(|r| r.enrolled).count()
                == total as usize + self.exempt_removals
        {
            self.certain = true;
        }
    }

    // Members are sorted actual list identities, collected under CellRefLock.
    fn finish_reload(&mut self, members: &[usize], now: u32) {
        self.references
            .retain(|address, _| members.binary_search(address).is_ok());
        for entry in self.references.values_mut() {
            entry.physical = 0;
        }
        for &address in members {
            let entry = self.references.entry(address).or_insert(ReferenceState {
                ready: false,
                pending_since: now,
                physical: 0,
                enrolled: false,
                exempt: true,
                instance: 0,
                reload_candidate: false,
            });
            entry.physical += 1;
            // Preserve new publications made during the locked transaction.
            // A duplicate that lost its old identity is no longer a survivor.
            if entry.reload_candidate {
                entry.exempt = true;
            }
            entry.reload_candidate = false;
        }
        self.resetting = false;
        self.reload_recovery = false;
        self.certain = self
            .references
            .values()
            .all(|r| r.physical == 1 && (r.enrolled || r.exempt));
    }

    fn reload_snapshot_failed(&mut self, now: u32) {
        // The failure is observed immediately before native unlock, after the
        // loop has finished. Keeping resetting=true would prohibit all future
        // reconciliation. Recovery debt still denies retirement and old credits.
        self.resetting = false;
        self.reload_recovery = true;
        self.mark_uncertain(now);
    }
}

#[derive(Default)]
struct Ledger {
    next_generation: u64,
    cells: FxHashMap<usize, CellState>,
    reference_count: usize,
}

impl Ledger {
    fn generation(&mut self) -> u64 {
        self.next_generation = self.next_generation.wrapping_add(1).max(1);
        self.next_generation
    }

    fn teardown(&mut self, cell: usize) -> Option<CellState> {
        let state = self.cells.remove(&cell)?;
        let (tracked, _) = state.membership_counts();
        self.reference_count = self.reference_count.saturating_sub(tracked);
        Some(state)
    }

    fn cell_mut(&mut self, cell: usize) -> &mut CellState {
        if !self.cells.contains_key(&cell) {
            let generation = self.generation();
            self.cells.insert(cell, CellState::new(generation));
        }
        self.cells.get_mut(&cell).expect("LOD cell was inserted")
    }
}

static LEDGER: LazyLock<Mutex<Ledger>> = LazyLock::new(|| Mutex::new(Ledger::default()));
static TRACE_ENABLED: AtomicBool = AtomicBool::new(false);

static MEMBERSHIP_INSERTS: AtomicU64 = AtomicU64::new(0);
static MEMBERSHIP_REMOVALS: AtomicU64 = AtomicU64::new(0);
static MEMBERSHIP_MISMATCHES: AtomicU64 = AtomicU64::new(0);
static READY_PUBLICATIONS: AtomicU64 = AtomicU64::new(0);
static DUPLICATE_PUBLICATIONS: AtomicU64 = AtomicU64::new(0);
static STALE_PUBLICATIONS: AtomicU64 = AtomicU64::new(0);
static GATES_ALLOWED: AtomicU64 = AtomicU64::new(0);
static GATES_BLOCKED: AtomicU64 = AtomicU64::new(0);
static GATE_DISAGREEMENTS: AtomicU64 = AtomicU64::new(0);
static STALE_RETIREMENTS_PREVENTED: AtomicU64 = AtomicU64::new(0);
static UNCERTAIN_CELLS: AtomicU64 = AtomicU64::new(0);
static CELL_RELOADS: AtomicU64 = AtomicU64::new(0);
static CELL_TEARDOWNS: AtomicU64 = AtomicU64::new(0);
static WORLDSPACE_RESETS: AtomicU64 = AtomicU64::new(0);
static CURRENT_CELLS: AtomicUsize = AtomicUsize::new(0);
static CURRENT_REFERENCES: AtomicUsize = AtomicUsize::new(0);
static PEAK_CELLS: AtomicUsize = AtomicUsize::new(0);
static PEAK_REFERENCES: AtomicUsize = AtomicUsize::new(0);
static MAX_LOCK_US: AtomicU64 = AtomicU64::new(0);
static LOCK_SAMPLES: AtomicU64 = AtomicU64::new(0);

/// Capture the current enrolled instance before the native ready increment.
pub(super) fn ready_identity(cell: usize, reference: usize) -> Option<(u64, u64)> {
    let ledger = LEDGER.lock();
    let state = ledger.cells.get(&cell)?;
    state.ready_identity(reference)
}

/// Remember only a pending, unique enrollment from AddReference's existing-3D
/// branch. Removal, replacement, reload and detach all invalidate this token.
pub(super) fn expect_attachment(cell: usize, reference: usize, child: usize, parent: usize) {
    let mut ledger = LEDGER.lock();
    let Some(state) = ledger.cells.get_mut(&cell) else {
        return;
    };
    if state.ready_identity(reference).is_none()
        || state.references.get(&reference).is_none_or(|r| r.ready)
    {
        return;
    }
    state.direct.remove(&reference);
    if child != 0 && parent != 0 && state.direct.try_reserve(1).is_ok() {
        state.direct.insert(
            reference,
            DirectAttachment {
                child,
                parent,
                confirmed: false,
            },
        );
    }
}

/// The native caller still owns the child and its observed parent. No native
/// call or pointer traversal occurs under the ledger lock.
pub(super) fn confirm_attachment(cell: usize, reference: usize, child: usize, parent: usize) {
    let mut ledger = LEDGER.lock();
    let Some(state) = ledger.cells.get_mut(&cell) else {
        return;
    };
    if state.resetting {
        return;
    }
    let Some(proof) = state.direct.get_mut(&reference) else {
        return;
    };
    if proof.confirmed || proof.child != child || proof.parent != parent {
        return;
    }
    let Some(entry) = state.references.get_mut(&reference) else {
        return;
    };
    if entry.ready || !entry.enrolled || entry.physical != 1 || entry.instance == 0 {
        return;
    }
    entry.ready = true;
    proof.confirmed = true;
    state.ready_count += 1;
    publish_permission(cell, state);
}

/// The native null-parent branch detached this exact child under CellRefLock.
pub(super) fn cancel_attachment(cell: usize, reference: usize, child: usize) {
    let mut ledger = LEDGER.lock();
    if let Some(state) = ledger.cells.get_mut(&cell)
        && state
            .direct
            .get(&reference)
            .is_some_and(|proof| proof.child == child)
        && let Some(proof) = state.direct.remove(&reference)
    {
        state.revoke_direct(reference, proof);
        publish_permission(cell, state);
    }
}

/// Report whether physical reconciliation is needed, without calling the engine.
pub(super) fn needs_reconciliation(cell: usize) -> bool {
    LEDGER
        .lock()
        .cells
        .get(&cell)
        .is_some_and(|s| !s.certain && !s.resetting)
}

fn mutate(cell: usize, event: u32, reference: usize, action: impl FnOnce(&mut CellState, u32)) {
    if cell == 0 {
        return;
    }
    let now = if TRACE_ENABLED.load(Ordering::Acquire) {
        libpsycho::os::windows::winapi::get_tick_count()
    } else {
        0
    };
    let timer = lock_timer();
    let mut ledger = LEDGER.lock();
    let state = ledger.cell_mut(cell);
    if !state.certain && TRACE_ENABLED.load(Ordering::Acquire) {
        state.uncertain_since.get_or_insert(now);
    }
    let previous = state.references.len();
    let was_certain = state.certain;
    let previous_mode = state.mode;
    action(state, now);
    let (current, ready) = state.membership_counts();
    // Only the transition to neutral has a slot to release. Avoid a full
    // probe window for each reference loaded before the first fade.
    if previous_mode != 0 || state.mode != 0 {
        publish_permission(cell, state);
    }
    let generation = state.generation;
    let counts = TransitionCounts {
        native_total: super::read_cell_counter(
            cell as *mut libc::c_void,
            super::CELL_VWD_TOTAL_OFFSET,
        )
        .unwrap_or(i16::MIN),
        native_ready: super::read_cell_counter(
            cell as *mut libc::c_void,
            super::CELL_VWD_READY_OFFSET,
        )
        .unwrap_or(i16::MIN),
        tracked: current,
        ready,
    };
    let uncertain = was_certain && !state.certain;
    ledger.reference_count = ledger
        .reference_count
        .saturating_sub(previous)
        .saturating_add(current);
    publish_sizes(ledger.cells.len(), ledger.reference_count);
    drop(ledger);
    finish_lock_timer(timer);
    if uncertain {
        MEMBERSHIP_MISMATCHES.fetch_add(1, Ordering::Relaxed);
        UNCERTAIN_CELLS.fetch_add(1, Ordering::Relaxed);
        trace_record(EVENT_UNCERTAIN, cell, reference, generation, counts);
    }
    if event != 0 {
        trace_record(event, cell, reference, generation, counts);
    }
}

fn publish_permission(cell: usize, state: &mut CellState) {
    // Every publisher is invoked with a live native cell. Reading its two
    // counters does not enter the engine or reverse the cell/ledger lock order.
    let total = super::read_cell_counter(cell as *mut libc::c_void, super::CELL_VWD_TOTAL_OFFSET)
        .unwrap_or(i16::MIN);
    let ready = super::read_cell_counter(cell as *mut libc::c_void, super::CELL_VWD_READY_OFFSET)
        .unwrap_or(i16::MIN);
    publication::publish(cell, state.mode, state.permits_hide(total, ready));
}

/// Publish ordinary, forced or reverse lifecycle mode before native flag writes.
pub(super) fn set_mode(cell: usize, mode: u32) {
    mutate(cell, 0, 0, |state, _| {
        if mode == 0 {
            state.detach_direct();
        }
        state.mode = mode;
    });
}

/// Block coverage before a physical append whose provider may reenter the engine.
pub(super) fn publication_begin(cell: usize) {
    mutate(cell, 0, 0, |state, _| {
        state.publications = state.publications.saturating_add(1)
    });
}

/// End an unproven append without granting retirement permission.
pub(super) fn publication_failed(cell: usize, canonical_frame: Option<usize>) {
    mutate(cell, 0, 0, |state, now| {
        // The failed invocation has ended. A later disabled insertion can
        // reuse its frame without ever executing the enrollment store.
        if let Some(frame) = canonical_frame {
            state.reservations.remove(&frame);
        }
        state.publications = state.publications.saturating_sub(1);
        state.mark_uncertain(now);
    });
}

/// Reserve an insertion invocation before its native enrollment store.
pub(super) fn reserve(cell: usize, reference: usize, invocation: usize) {
    mutate(cell, 0, reference, |state, now| {
        state.reserve(invocation, reference, now)
    });
}

/// Bind a native publication to its reservation, or record a physical-only member.
pub(super) fn publish(cell: usize, reference: usize, invocation: usize, canonical: bool) {
    mutate(cell, EVENT_INSERT, reference, |state, now| {
        state.publish(invocation, reference, canonical, now);
        state.publications = state.publications.saturating_sub(1);
    });
    MEMBERSHIP_INSERTS.fetch_add(1, Ordering::Relaxed);
}

/// Capture the unique member before calling the native decrement provider.
pub(super) fn disable_identity(cell: usize, reference: usize) -> Option<DisableIdentity> {
    LEDGER.lock().cells.get(&cell)?.disable_identity(reference)
}

/// InitItem decrements after resolving an enable parent even if AddReference
/// skipped enrollment. That exact decrement changes demand, never readiness.
pub(super) fn retire_enrollment(
    cell: usize,
    reference: usize,
    identity: Option<DisableIdentity>,
    total: i16,
) {
    mutate(cell, EVENT_REMOVE, reference, |state, now| {
        state.retire_enrollment(reference, identity, total, now)
    });
}

/// Only a complete inventory under CellRefLock can replace duplicate scans.
pub(super) fn unique_member(cell: usize, reference: usize) -> bool {
    LEDGER.lock().cells.get(&cell).is_some_and(|state| {
        state.certain
            && !state.resetting
            && state.publications == 0
            && state
                .references
                .get(&reference)
                .is_some_and(|r| r.physical == 1)
    })
}

/// Revoke published coverage before an exempt native counter decrement.
pub(super) fn begin_decrement(
    cell: usize,
    frame: usize,
    reference: usize,
    before: i16,
    after: i16,
) {
    let mut ledger = LEDGER.lock();
    if let Some(state) = ledger.cells.get_mut(&cell) {
        state.begin_decrement(frame, reference, before, after);
        if state.decrement.is_some() && state.mode != 0 {
            publish_permission(cell, state);
        }
    }
}

/// Observe the locked native first-match physical mutation.
pub(super) fn physical_remove(
    cell: usize,
    frame: usize,
    reference: usize,
    counts: (usize, usize),
    total: i16,
) {
    mutate(cell, EVENT_REMOVE, reference, |state, now| {
        state.finish_removal(frame, reference, counts, total, now)
    });
    MEMBERSHIP_REMOVALS.fetch_add(1, Ordering::Relaxed);
}

/// Invalidate ready tokens before the actual locked native reload stores.
pub(super) fn begin_reload(cell: usize) {
    if cell == 0 {
        return;
    }
    super::metrics::invalidate_cell(cell, false);
    let mut ledger = LEDGER.lock();
    let generation = ledger.generation();
    ledger.cell_mut(cell).begin_reload(generation);
    let state = ledger.cell_mut(cell);
    publish_permission(cell, state);
    CELL_RELOADS.fetch_add(1, Ordering::Relaxed);
}

/// Complete a native reload using its actual locked surviving list.
pub(super) fn finish_reload(cell: usize, members: &[usize]) {
    mutate(cell, EVENT_RELOAD, 0, |state, now| {
        state.finish_reload(members, now)
    });
}

/// End the native reload execution phase after an incomplete survivor snapshot.
/// Ordinary retirement remains blocked until locked identity recovery succeeds.
pub(super) fn reload_snapshot_failed(cell: usize) {
    mutate(cell, EVENT_UNCERTAIN, 0, |state, now| {
        state.reload_snapshot_failed(now)
    });
}

/// Restore certainty only from complete physical identity and enrollment evidence.
pub(super) fn reconcile(cell: usize, members: &[usize], total: i16) {
    mutate(cell, 0, 0, |state, _| state.reconcile(members, total));
}

pub(crate) struct Snapshot {
    pub direct_confirmed: usize,
    pub direct_pending: usize,
    pub exempt_removals: usize,
    pub trace_enabled: bool,
    pub membership_inserts: u64,
    pub membership_removals: u64,
    pub membership_mismatches: u64,
    pub ready_publications: u64,
    pub duplicate_publications: u64,
    pub stale_publications: u64,
    pub gates_allowed: u64,
    pub gates_blocked: u64,
    pub gate_disagreements: u64,
    pub stale_retirements_prevented: u64,
    pub uncertain_cells: u64,
    pub current_uncertain_cells: usize,
    pub oldest_uncertain_ms: Option<u32>,
    pub cell_reloads: u64,
    pub cell_teardowns: u64,
    pub worldspace_resets: u64,
    pub current_cells: usize,
    pub current_references: usize,
    pub peak_cells: usize,
    pub peak_references: usize,
    pub oldest_pending_ms: Option<u32>,
    pub max_lock_us: Option<u64>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct DashboardCounters {
    pub current_cells: usize,
    pub current_references: usize,
    pub stale_retirements_prevented: u64,
}

pub(super) fn configure_trace(enabled: bool) {
    TRACE_ENABLED.store(enabled, Ordering::Release);
}

pub(super) fn observe_ready(
    cell: *mut libc::c_void,
    reference: *mut libc::c_void,
    native_total: i16,
    native_ready: i16,
    identity: Option<(u64, u64)>,
) -> bool {
    if cell.is_null() || reference.is_null() {
        return false;
    }

    let timer = lock_timer();
    let cell_address = cell as usize;
    let reference_address = reference as usize;
    let mut stale = false;
    let mut duplicate = false;
    let (generation, tracked, ready) = {
        let mut ledger = LEDGER.lock();
        let Some(state) = ledger.cells.get_mut(&cell_address) else {
            drop(ledger);
            finish_lock_timer(timer);
            record_stale_ready(
                cell_address,
                reference_address,
                0,
                TransitionCounts {
                    native_total,
                    native_ready,
                    tracked: 0,
                    ready: 0,
                },
            );
            return false;
        };
        let result = state.current_ready(reference_address, identity);
        match result {
            ReadyResult::Published => {}
            ReadyResult::Duplicate => duplicate = true,
            ReadyResult::Stale => stale = true,
        }
        publish_permission(cell_address, state);
        let (tracked, ready) = state.membership_counts();
        (state.generation, tracked, ready)
    };
    finish_lock_timer(timer);

    if stale {
        record_stale_ready(
            cell_address,
            reference_address,
            generation,
            TransitionCounts {
                native_total,
                native_ready,
                tracked,
                ready,
            },
        );
    } else if duplicate {
        DUPLICATE_PUBLICATIONS.fetch_add(1, Ordering::Relaxed);
        trace_record(
            EVENT_READY,
            cell_address,
            reference_address,
            generation,
            TransitionCounts {
                native_total,
                native_ready,
                tracked,
                ready,
            },
        );
    } else {
        READY_PUBLICATIONS.fetch_add(1, Ordering::Relaxed);
        trace_record(
            EVENT_READY,
            cell_address,
            reference_address,
            generation,
            TransitionCounts {
                native_total,
                native_ready,
                tracked,
                ready,
            },
        );
    }
    !stale && !duplicate
}

fn record_stale_ready(cell: usize, reference: usize, generation: u64, counts: TransitionCounts) {
    let count = STALE_PUBLICATIONS.fetch_add(1, Ordering::Relaxed) + 1;
    log_sampled(
        count,
        format_args!(
            "[LOD] Ignored a stale ready notification: cell 0x{cell:08X}, ref 0x{reference:08X}, generation {generation}, native {}/{}, count {count}",
            counts.native_total, counts.native_ready,
        ),
    );
    trace_record(EVENT_STALE_READY, cell, reference, generation, counts);
}

pub(super) fn ready_gate(
    cell: *mut libc::c_void,
    native_total: i16,
    native_ready: i16,
    vanilla: bool,
) -> bool {
    if cell.is_null() {
        GATES_BLOCKED.fetch_add(1, Ordering::Relaxed);
        return false;
    }

    let timer = lock_timer();
    let cell_address = cell as usize;
    let (allowed, generation, tracked, ready) = {
        let mut ledger = LEDGER.lock();
        let Some(state) = ledger.cells.get_mut(&cell_address) else {
            drop(ledger);
            finish_lock_timer(timer);
            record_gate(
                cell_address,
                0,
                TransitionCounts {
                    native_total,
                    native_ready,
                    tracked: 0,
                    ready: 0,
                },
                false,
                vanilla,
            );
            return false;
        };
        let (tracked, ready) = state.membership_counts();
        // The direct path is installed only with an exact signed comparison
        // as predecessor. A veto despite sufficient counters remains binding.
        let allowed = (vanilla || native_ready < native_total)
            && state.permits_hide(native_total, native_ready);
        // A running fade skips the start splice. Retry a missing slot only
        // after fresh validation under the writer lock. The completion splice
        // still requires a published, allowed ordinary decision.
        if allowed
            && state.mode == publication::ORDINARY
            && publication::snapshot(cell_address).is_none()
        {
            publication::publish(cell_address, state.mode, true);
        }
        (allowed, state.generation, tracked, ready)
    };
    finish_lock_timer(timer);

    record_gate(
        cell_address,
        generation,
        TransitionCounts {
            native_total,
            native_ready,
            tracked,
            ready,
        },
        allowed,
        vanilla,
    );
    allowed
}

fn record_gate(
    cell: usize,
    generation: u64,
    counts: TransitionCounts,
    allowed: bool,
    vanilla: bool,
) {
    if allowed {
        GATES_ALLOWED.fetch_add(1, Ordering::Relaxed);
    } else {
        GATES_BLOCKED.fetch_add(1, Ordering::Relaxed);
    }
    if allowed != vanilla {
        GATE_DISAGREEMENTS.fetch_add(1, Ordering::Relaxed);
        if vanilla && !allowed {
            STALE_RETIREMENTS_PREVENTED.fetch_add(1, Ordering::Relaxed);
        }
    }
    trace_record(
        if allowed {
            EVENT_GATE_ALLOW
        } else {
            EVENT_GATE_BLOCK
        },
        cell,
        0,
        generation,
        counts,
    );
}

pub(super) fn mark_uncertain(cell: *mut libc::c_void, native_total: i16, native_ready: i16) {
    if cell.is_null() {
        return;
    }

    let timer = lock_timer();
    let now = if TRACE_ENABLED.load(Ordering::Acquire) {
        libpsycho::os::windows::winapi::get_tick_count()
    } else {
        0
    };
    let cell_address = cell as usize;
    let (generation, tracked, ready, cells, references) = {
        let mut ledger = LEDGER.lock();
        let (generation, tracked, ready) = {
            let state = ledger.cell_mut(cell_address);
            state.mark_uncertain(now);
            publish_permission(cell_address, state);
            let (tracked, ready) = state.membership_counts();
            (state.generation, tracked, ready)
        };
        (
            generation,
            tracked,
            ready,
            ledger.cells.len(),
            ledger.reference_count,
        )
    };
    finish_lock_timer(timer);

    let count = UNCERTAIN_CELLS.fetch_add(1, Ordering::Relaxed) + 1;
    log_sampled(
        count,
        format_args!(
            "[LOD] Cell membership uncertain after a transition that could not be verified: cell 0x{cell_address:08X}, generation {generation}, count {count}"
        ),
    );
    publish_sizes(cells, references);
    trace_record(
        EVENT_UNCERTAIN,
        cell_address,
        0,
        generation,
        TransitionCounts {
            native_total,
            native_ready,
            tracked,
            ready,
        },
    );
}

/// Remove the address before native teardown and discard any reentrant
/// observations before the deleting destructor can free the storage.
/// The second pass uses only the opaque key, never the destroyed cell.
pub(super) fn discard_cell(cell: usize) -> u64 {
    let mut ledger = LEDGER.lock();
    if !ledger.cells.contains_key(&cell) {
        return 0;
    }
    publication::invalidate(cell);
    let removed = ledger.teardown(cell);
    publish_sizes(ledger.cells.len(), ledger.reference_count);
    // The removed maps can be large. Free them outside the shared lock.
    drop(ledger);
    removed.map_or(0, |state| state.generation)
}

/// End this cell's lifetime before either branch of the native destructor.
pub(super) fn teardown_cell(cell: *mut libc::c_void, native_total: i16, native_ready: i16) {
    if cell.is_null() {
        return;
    }

    let timer = lock_timer();
    let cell_address = cell as usize;
    super::metrics::invalidate_cell(cell_address, true);
    let generation = discard_cell(cell_address);
    finish_lock_timer(timer);

    CELL_TEARDOWNS.fetch_add(1, Ordering::Relaxed);
    trace_record(
        EVENT_TEARDOWN,
        cell_address,
        0,
        generation,
        TransitionCounts {
            native_total,
            native_ready,
            tracked: 0,
            ready: 0,
        },
    );
}

/// The manager switch at 0x6FCB39 publishes the new manager before unloading
/// the old one. This event owns no cell generation, even on a full grid reload.
pub(super) fn observe_manager_unload() {
    WORLDSPACE_RESETS.fetch_add(1, Ordering::Relaxed);
    trace_record(
        EVENT_WORLDSPACE_RESET,
        0,
        0,
        0,
        TransitionCounts {
            native_total: i16::MIN,
            native_ready: i16::MIN,
            tracked: 0,
            ready: 0,
        },
    );
}

pub(super) fn snapshot() -> Snapshot {
    let trace = TRACE_ENABLED.load(Ordering::Acquire);
    let now = if trace {
        libpsycho::os::windows::winapi::get_tick_count()
    } else {
        0
    };
    let (
        oldest_pending_ms,
        current_uncertain_cells,
        oldest_uncertain_ms,
        direct_confirmed,
        direct_pending,
        exempt_removals,
    ) = {
        let ledger = LEDGER.lock();
        let pending = trace
            .then(|| {
                ledger
                    .cells
                    .values()
                    .flat_map(|cell| cell.references.values())
                    .filter(|reference| reference.enrolled && !reference.ready)
                    .map(|reference| now.wrapping_sub(reference.pending_since))
                    .max()
            })
            .flatten();
        let uncertain = ledger.cells.values().filter(|cell| !cell.certain).count();
        let age = trace
            .then(|| {
                ledger
                    .cells
                    .values()
                    .filter(|cell| !cell.certain)
                    .filter_map(|cell| cell.uncertain_since.map(|time| now.wrapping_sub(time)))
                    .max()
            })
            .flatten();
        let mut confirmed = 0;
        let mut waiting = 0;
        let mut removals = 0;
        for cell in ledger.cells.values() {
            removals += cell.exempt_removals;
            for proof in cell.direct.values() {
                confirmed += usize::from(proof.confirmed);
                waiting += usize::from(!proof.confirmed);
            }
        }
        (pending, uncertain, age, confirmed, waiting, removals)
    };

    Snapshot {
        direct_confirmed,
        direct_pending,
        exempt_removals,
        trace_enabled: TRACE_ENABLED.load(Ordering::Acquire),
        membership_inserts: MEMBERSHIP_INSERTS.load(Ordering::Relaxed),
        membership_removals: MEMBERSHIP_REMOVALS.load(Ordering::Relaxed),
        membership_mismatches: MEMBERSHIP_MISMATCHES.load(Ordering::Relaxed),
        ready_publications: READY_PUBLICATIONS.load(Ordering::Relaxed),
        duplicate_publications: DUPLICATE_PUBLICATIONS.load(Ordering::Relaxed),
        stale_publications: STALE_PUBLICATIONS.load(Ordering::Relaxed),
        gates_allowed: GATES_ALLOWED.load(Ordering::Relaxed),
        gates_blocked: GATES_BLOCKED.load(Ordering::Relaxed),
        gate_disagreements: GATE_DISAGREEMENTS.load(Ordering::Relaxed),
        stale_retirements_prevented: STALE_RETIREMENTS_PREVENTED.load(Ordering::Relaxed),
        uncertain_cells: UNCERTAIN_CELLS.load(Ordering::Relaxed),
        current_uncertain_cells,
        oldest_uncertain_ms,
        cell_reloads: CELL_RELOADS.load(Ordering::Relaxed),
        cell_teardowns: CELL_TEARDOWNS.load(Ordering::Relaxed),
        worldspace_resets: WORLDSPACE_RESETS.load(Ordering::Relaxed),
        current_cells: CURRENT_CELLS.load(Ordering::Relaxed),
        current_references: CURRENT_REFERENCES.load(Ordering::Relaxed),
        peak_cells: PEAK_CELLS.load(Ordering::Relaxed),
        peak_references: PEAK_REFERENCES.load(Ordering::Relaxed),
        oldest_pending_ms,
        max_lock_us: (LOCK_SAMPLES.load(Ordering::Relaxed) != 0)
            .then(|| MAX_LOCK_US.load(Ordering::Relaxed)),
    }
}

pub(super) fn dashboard_counters() -> DashboardCounters {
    DashboardCounters {
        current_cells: CURRENT_CELLS.load(Ordering::Relaxed),
        current_references: CURRENT_REFERENCES.load(Ordering::Relaxed),
        stale_retirements_prevented: STALE_RETIREMENTS_PREVENTED.load(Ordering::Relaxed),
    }
}

fn publish_sizes(cells: usize, references: usize) {
    CURRENT_CELLS.store(cells, Ordering::Relaxed);
    CURRENT_REFERENCES.store(references, Ordering::Relaxed);
    update_max_usize(&PEAK_CELLS, cells);
    update_max_usize(&PEAK_REFERENCES, references);
}

fn update_max_usize(slot: &AtomicUsize, value: usize) {
    let mut current = slot.load(Ordering::Relaxed);
    while value > current {
        match slot.compare_exchange_weak(current, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return,
            Err(observed) => current = observed,
        }
    }
}

fn lock_timer() -> Option<Stopwatch> {
    TRACE_ENABLED.load(Ordering::Relaxed).then(Stopwatch::start)
}

fn finish_lock_timer(timer: Option<Stopwatch>) {
    if let Some(elapsed) = timer.and_then(Stopwatch::elapsed_us) {
        update_max_u64(&MAX_LOCK_US, elapsed);
        LOCK_SAMPLES.fetch_add(1, Ordering::Relaxed);
    }
}

fn log_sampled(count: u64, arguments: std::fmt::Arguments<'_>) {
    if should_log_power_of_two(count) {
        log::warn!("{}", arguments);
    }
}

struct TraceEntry {
    sequence: AtomicUsize,
    event: AtomicU32,
    cell: AtomicUsize,
    reference: AtomicUsize,
    generation: AtomicU64,
    tracked: AtomicUsize,
    ready: AtomicUsize,
    native_total: AtomicU32,
    native_ready: AtomicU32,
    tick: AtomicU32,
    thread: AtomicU32,
}

impl TraceEntry {
    const fn new() -> Self {
        Self {
            sequence: AtomicUsize::new(0),
            event: AtomicU32::new(0),
            cell: AtomicUsize::new(0),
            reference: AtomicUsize::new(0),
            generation: AtomicU64::new(0),
            tracked: AtomicUsize::new(0),
            ready: AtomicUsize::new(0),
            native_total: AtomicU32::new(0),
            native_ready: AtomicU32::new(0),
            tick: AtomicU32::new(0),
            thread: AtomicU32::new(0),
        }
    }
}

static TRACE_SEQUENCE: AtomicUsize = AtomicUsize::new(1);
static TRACE: [TraceEntry; TRACE_CAPACITY] = [const { TraceEntry::new() }; TRACE_CAPACITY];

fn trace_record(
    event: u32,
    cell: usize,
    reference: usize,
    generation: u64,
    counts: TransitionCounts,
) {
    if !TRACE_ENABLED.load(Ordering::Relaxed) {
        return;
    }

    let sequence = TRACE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let entry = &TRACE[sequence % TRACE_CAPACITY];
    entry.sequence.store(0, Ordering::Relaxed);
    entry.event.store(event, Ordering::Relaxed);
    entry.cell.store(cell, Ordering::Relaxed);
    entry.reference.store(reference, Ordering::Relaxed);
    entry.generation.store(generation, Ordering::Relaxed);
    entry.tracked.store(counts.tracked, Ordering::Relaxed);
    entry.ready.store(counts.ready, Ordering::Relaxed);
    entry
        .native_total
        .store(u32::from(counts.native_total as u16), Ordering::Relaxed);
    entry
        .native_ready
        .store(u32::from(counts.native_ready as u16), Ordering::Relaxed);
    entry.tick.store(
        libpsycho::os::windows::winapi::get_tick_count(),
        Ordering::Relaxed,
    );
    entry.thread.store(
        libpsycho::os::windows::winapi::get_current_thread_id(),
        Ordering::Relaxed,
    );
    entry.sequence.store(sequence, Ordering::Release);
}

pub(super) fn append_trace_report(out: &mut String) {
    if !TRACE_ENABLED.load(Ordering::Acquire) {
        return;
    }

    let end = TRACE_SEQUENCE.load(Ordering::Acquire);
    let start = end.saturating_sub(TRACE_REPORT_LIMIT);
    out.push_str("\nLOD trace (latest)\n");
    out.push_str("--------------------------------------------\n");
    for sequence in start..end {
        if sequence == 0 {
            continue;
        }
        let entry = &TRACE[sequence % TRACE_CAPACITY];
        if entry.sequence.load(Ordering::Acquire) != sequence {
            continue;
        }
        let _ = writeln!(
            out,
            "  #{} {}  cell {:08X}",
            sequence,
            event_name(entry.event.load(Ordering::Relaxed)),
            entry.cell.load(Ordering::Relaxed),
        );
        let _ = writeln!(
            out,
            "    ref {:08X}  generation {}",
            entry.reference.load(Ordering::Relaxed),
            entry.generation.load(Ordering::Relaxed),
        );
        let _ = writeln!(
            out,
            "    native {}/{}  tracked {}/{}",
            entry.native_total.load(Ordering::Relaxed) as u16 as i16,
            entry.native_ready.load(Ordering::Relaxed) as u16 as i16,
            entry.tracked.load(Ordering::Relaxed),
            entry.ready.load(Ordering::Relaxed),
        );
        let _ = writeln!(
            out,
            "    tick {}  thread {}",
            entry.tick.load(Ordering::Relaxed),
            entry.thread.load(Ordering::Relaxed),
        );
    }
}

fn event_name(event: u32) -> &'static str {
    match event {
        EVENT_INSERT => "insert",
        EVENT_REMOVE => "remove",
        EVENT_READY => "ready",
        EVENT_STALE_READY => "stale-ready",
        EVENT_GATE_ALLOW => "gate-allow",
        EVENT_GATE_BLOCK => "gate-block",
        EVENT_UNCERTAIN => "uncertain",
        EVENT_RELOAD => "reload",
        EVENT_TEARDOWN => "teardown",
        EVENT_WORLDSPACE_RESET => "worldspace-reset",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::{CellState, Ledger, ReadyResult};
    use std::cell::Cell;

    fn observed_empty(generation: u64) -> CellState {
        let mut cell = CellState::new(generation);
        cell.reconcile(&[], 0);
        cell
    }

    // These inputs follow the observed canonical reserve/store/publication
    // boundary. The assertions execute the same ledger methods as the hooks.
    fn enrolled(cell: &mut CellState, frame: usize, reference: usize, now: u32) {
        cell.reserve(frame, reference, now);
        cell.publish(frame, reference, true, now);
    }

    #[test]
    fn reload_snapshot_does_not_exempt_an_ambiguous_new_occurrence() {
        let mut cell = observed_empty(1);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        cell.begin_reload(2);
        // A prepend during the recursive locked transaction revoked the old
        // survivor identity. One first-match removal cannot restore it.
        enrolled(&mut cell, 0x9000, 0x1000, 11);
        cell.physical_remove(0x1000, 2, 1, 12);
        cell.finish_reload(&[0x1000], 13);
        cell.reconcile(&[0x1000], 0);
        assert!(!cell.allows_retirement(0));
        cell.begin_reload(3);
        cell.finish_reload(&[0x1000], 14);
        assert!(cell.allows_retirement(0));
    }

    #[test]
    fn reload_cannot_turn_an_in_flight_enrollment_into_an_exemption() {
        let mut cell = observed_empty(1);
        // AddReference reserves before CellRefLock. The locked reset and
        // survivor observation can precede the eventual list prepend.
        cell.reserve(0x8000, 0x1000, 10);
        cell.begin_reload(2);
        cell.finish_reload(&[], 11);
        assert!(!cell.allows_retirement(0));
        cell.publish(0x8000, 0x1000, true, 12);
        cell.reconcile(&[0x1000], 0);
        assert!(!cell.allows_retirement(0));
        assert!(cell.ready_identity(0x1000).is_none());
        cell.physical_remove(0x1000, 1, 0, 13);
        cell.reconcile(&[], 0);
        assert!(cell.allows_retirement(0));
    }

    #[test]
    fn failed_prepend_cannot_lend_its_enrollment_to_a_reused_frame() {
        let _guard = super::super::refresh::test_lock();
        // The Rust observers read only the signed counter words at A8/AA.
        // Supply the zero counters after rollback directly to that boundary.
        let mut words = [0u16; 0xAC / 2];
        let cell = words.as_mut_ptr() as usize;
        super::reserve(cell, 0x1000, 0x8000);
        super::publication_begin(cell);
        super::publication_failed(cell, Some(0x8000));
        super::publication_begin(cell);
        super::publish(cell, 0x1000, 0x8000, true);
        let identity = super::ready_identity(cell, 0x1000);
        super::discard_cell(cell);
        assert_eq!(identity, None);
    }

    // Exercise the production observers with the two native counter words.
    // The caller keeps the storage alive through ledger teardown.
    fn enroll_one(words: &[Cell<u16>; 0xAC / 2], reference: usize) -> usize {
        let cell = words.as_ptr() as usize;
        super::reserve(cell, reference, 0x8000);
        words[0xA8 / 2].set(1);
        super::publication_begin(cell);
        super::publish(cell, reference, 0x8000, true);
        super::reconcile(cell, &[reference], 1);
        cell
    }

    #[test]
    #[ignore = "requires the supported FalloutNV.exe fixture"]
    fn direct_attachment_covers_native_deficit_only_after_parenting() {
        use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
        let _guard = super::super::refresh::test_lock();
        let image = NativeImage::load();
        type Getter = unsafe extern "thiscall" fn(usize) -> usize;
        type Gate = unsafe extern "thiscall" fn(usize) -> u8;
        let parent: Getter = unsafe { std::mem::transmute(image.address(0x9611e0)) };
        let native: Gate = unsafe { std::mem::transmute(image.address(0x5495a0)) };
        let words = std::array::from_fn(|_| Cell::new(0));
        let child = [const { Cell::new(0usize) }; 7];
        let object = child.as_ptr() as usize;
        let reference_words = [const { Cell::new(0usize) }; 17];
        let reference = reference_words.as_ptr() as usize;
        let cell = enroll_one(&words, reference);
        reference_words[16].set(cell);
        let owner = cell as *mut libc::c_void;
        let verdict = || super::ready_gate(owner, 1, 0, unsafe { native(cell) != 0 });
        let confirm =
            || unsafe { super::super::attachment::confirm(cell, reference, object, 0x2000) };
        super::expect_attachment(cell, reference, object, 0x2000);
        confirm();
        assert!(!verdict());
        assert_eq!(unsafe { parent(object) }, 0);
        child[6].set(0x2000);
        assert_eq!(unsafe { parent(object) }, 0x2000);
        assert_eq!(unsafe { native(cell) }, 0);
        reference_words[16].set(0);
        confirm();
        assert!(!verdict());
        reference_words[16].set(cell);
        confirm();
        confirm();
        assert!(verdict());
        assert!(!super::ready_gate(owner, 1, 1, false));
        super::cancel_attachment(cell, reference, object);
        assert!(!verdict());
        super::expect_attachment(cell, reference, object, 0x2000);
        confirm();
        assert!(verdict());
        super::set_mode(cell, 0);
        assert!(!verdict());
        confirm();
        assert!(!verdict());
        super::discard_cell(cell);
    }

    #[test]
    fn direct_proof_cannot_follow_reuse_or_duplicate_a_normal_credit() {
        let _guard = super::super::refresh::test_lock();
        let words = std::array::from_fn(|_| Cell::new(0));
        let cell = enroll_one(&words, 1);
        let owner = cell as *mut libc::c_void;
        let confirm = || super::confirm_attachment(cell, 1, 2, 3);
        super::expect_attachment(cell, 1, 2, 3);
        super::physical_remove(cell, 7, 1, (1, 0), 0);
        enroll_one(&words, 1);
        confirm();
        assert!(!super::ready_gate(owner, 1, 0, false));
        super::expect_attachment(cell, 1, 4, 3);
        confirm();
        assert!(!super::ready_gate(owner, 1, 0, false));
        super::confirm_attachment(cell, 1, 4, 3);
        assert!(super::ready_gate(owner, 1, 0, false));
        let id = super::ready_identity(cell, 1);
        words[0xAA / 2].set(1);
        super::observe_ready(owner, 1 as *mut _, 1, 1, id);
        assert!(super::ready_gate(owner, 1, 1, true));
        assert!(!super::ready_gate(owner, 1, 0, false));
        super::begin_reload(cell);
        super::finish_reload(cell, &[1]);
        super::confirm_attachment(cell, 1, 4, 3);
        assert!(!super::ready_gate(owner, 1, 0, false));
        super::discard_cell(cell);
    }

    #[test]
    fn ready_gate_rejects_a_provider_result_older_than_the_counters() {
        let _guard = super::super::refresh::test_lock();
        let words = std::array::from_fn(|_| Cell::new(0));
        let cell = enroll_one(&words, 0x1000);
        let owner = cell as *mut libc::c_void;
        let token = super::ready_identity(cell, 0x1000);
        words[0xAA / 2].set(1);
        assert!(super::observe_ready(owner, 0x1000 as *mut _, 1, 1, token));
        let short = super::ready_gate(owner, 1, 0, true);
        assert!(super::ready_gate(owner, 1, 2, true));
        assert!(!super::ready_gate(owner, 1, 2, false));
        super::discard_cell(cell);
        assert!(!short);
    }

    #[test]
    fn stable_ready_gate_reuses_verified_membership_until_it_changes() {
        let mut cell = observed_empty(1);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        cell.publish_ready(0x1000);
        assert!(cell.allows_retirement(1));
        cell.retirement_visits.set(0);
        assert!(cell.allows_retirement(1));
        assert_eq!(cell.retirement_visits.get(), 0);
        // A late enrollment must block even if the old native total is read.
        enrolled(&mut cell, 0x9000, 0x2000, 11);
        assert!(!cell.allows_retirement(1));
        assert!(!cell.allows_retirement(2));
        cell.publish_ready(0x2000);
        assert!(cell.allows_retirement(2));
    }

    #[test]
    fn manager_unload_preserves_live_cell_handoff_until_teardown() {
        use super::publication::{self, ORDINARY};
        let _guard = super::super::refresh::test_lock();
        publication::initialize();
        let words = std::array::from_fn(|_| Cell::new(0));
        let reference = 0x1000;
        let cell = enroll_one(&words, reference);
        let owner = cell as *mut libc::c_void;
        super::set_mode(cell, ORDINARY);
        let token = super::ready_identity(cell, reference).unwrap();
        super::observe_manager_unload();
        assert_eq!(publication::snapshot(cell), Some((ORDINARY, false)));
        assert!(!super::ready_gate(owner, 1, 1, true));
        assert_eq!(super::ready_identity(cell, reference), Some(token));
        words[0xAA / 2].set(1);
        assert!(super::observe_ready(
            owner,
            reference as *mut _,
            1,
            1,
            Some(token)
        ));
        super::observe_manager_unload();
        assert!(super::ready_gate(owner, 1, 1, true));
        assert_eq!(publication::snapshot(cell), Some((ORDINARY, true)));
        super::set_mode(cell, 0);
        assert_eq!(publication::snapshot(cell), None);
        assert_eq!(super::ready_identity(cell, reference), Some(token));
        super::set_mode(cell, ORDINARY);
        assert_eq!(publication::snapshot(cell), Some((ORDINARY, true)));
        super::teardown_cell(owner, 1, 1);
        assert_eq!(publication::snapshot(cell), None);
        assert_eq!(super::ready_identity(cell, reference), None);
        assert!(!super::ready_gate(owner, 1, 1, true));
    }

    #[test]
    fn known_credit_survives_membership_uncertainty() {
        let mut cell = observed_empty(17);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        cell.mark_uncertain(20);
        assert_eq!(cell.publish_ready(0x1000), ReadyResult::Published);
        assert_eq!(cell.ready_count, 1);
        assert!(!cell.allows_retirement(1));
        cell.reconcile(&[0x1000], 1);
        assert!(cell.allows_retirement(1));
    }

    #[test]
    fn observed_empty_epoch_preserves_native_zero_total_readiness() {
        assert!(observed_empty(19).allows_retirement(0));
    }

    #[test]
    fn interrupted_disable_cannot_retire_a_reused_reference() {
        let mut cell = observed_empty(1);
        cell.publish(8, 2, true, 0);
        let identity = cell.disable_identity(2);
        cell.physical_remove(2, 1, 0, 1);
        enrolled(&mut cell, 9, 2, 1);
        cell.retire_enrollment(2, identity, 0, 2);
        cell.reconcile(&[2], 0);
        assert!(!cell.permits_hide(0, 1));
        cell.reconcile(&[2], 1);
        assert!(!cell.permits_hide(1, 1));
        cell.publish_ready(2);
        assert!(cell.permits_hide(1, 1));
    }

    #[test]
    fn exempt_removal_before_first_gate_requires_complete_reconciliation() {
        let mut cell = CellState::new(1);
        enrolled(&mut cell, 7, 1, 0);
        cell.publish(8, 2, true, 0);
        cell.begin_decrement(9, 2, 1, 0);
        cell.finish_removal(9, 2, (1, 0), 0, 1);
        cell.publish_ready(1);
        assert!(!cell.permits_hide(0, 1));
        cell.reconcile(&[1, 3], 0);
        assert!(!cell.permits_hide(0, 1));
        cell.reconcile(&[1], 0);
        assert!(cell.permits_hide(0, 1));
    }

    #[test]
    fn same_cell_reenrollment_after_exemption_waits_for_new_model() {
        let mut cell = observed_empty(1);
        enrolled(&mut cell, 7, 1, 0);
        cell.publish_ready(1);
        cell.publish(8, 2, true, 0);
        // AddReference reserves +1 before removing the old, exempt occurrence.
        cell.reserve(9, 2, 1);
        cell.begin_decrement(10, 2, 2, 1);
        cell.finish_removal(10, 2, (1, 0), 1, 1);
        assert!(!cell.permits_hide(1, 1));
        cell.publish(9, 2, true, 1);
        assert!(!cell.permits_hide(1, 1));
        cell.publish_ready(2);
        assert!(cell.permits_hide(1, 2));
    }

    #[test]
    fn only_a_paired_exempt_decrement_can_explain_a_short_total() {
        for (frame, after, expected) in [(8, 1, true), (9, 1, false), (8, 0, false)] {
            let mut cell = observed_empty(1);
            for r in 1..=3 {
                enrolled(&mut cell, r, r, 0);
            }
            cell.retire_enrollment(3, cell.disable_identity(3), 2, 1);
            cell.publish_ready(1);
            cell.publish_ready(2);
            assert!(cell.permits_hide(2, 2));
            cell.begin_decrement(8, 3, 2, after);
            assert!(!cell.permits_hide(1, 2));
            cell.finish_removal(frame, 3, (1, 0), 1, 2);
            assert_eq!(cell.permits_hide(1, 2), expected);
            assert!(!cell.permits_hide(1, 1));
            assert!(!cell.permits_hide(-1, 2));
            cell.begin_reload(2);
            cell.finish_reload(&[], 3);
            assert!(cell.permits_hide(0, 0));
        }
    }

    #[test]
    fn exact_physical_removal_preserves_other_ready_credit() {
        let mut cell = observed_empty(7);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        enrolled(&mut cell, 0x8000, 0x2000, 11);
        assert_eq!(cell.publish_ready(0x1000), ReadyResult::Published);
        assert_eq!(cell.publish_ready(0x2000), ReadyResult::Published);
        assert!(cell.allows_retirement(2));
        cell.physical_remove(0x1000, 1, 0, 20);
        assert!(cell.certain);
        assert_eq!((cell.references.len(), cell.ready_count), (1, 1));
        assert!(cell.allows_retirement(1));
    }

    #[test]
    fn missing_removal_blocks_retirement_without_revoking_known_identity() {
        let mut cell = observed_empty(9);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        cell.physical_remove(0x2000, 0, 0, 25);
        assert!(!cell.certain);
        assert_eq!(cell.uncertain_since, Some(25));
        assert!(!cell.allows_retirement(1));
        assert_eq!(cell.publish_ready(0x1000), ReadyResult::Published);
        cell.reconcile(&[0x1000, 0x2000], 1);
        assert!(!cell.allows_retirement(1));
        cell.reconcile(&[0x1000], 1);
        assert!(cell.allows_retirement(1));
    }

    #[test]
    fn duplicate_occurrences_cannot_transfer_old_credit_after_first_match_removal() {
        let mut cell = observed_empty(11);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        assert_eq!(cell.publish_ready(0x1000), ReadyResult::Published);
        assert_eq!(cell.publish_ready(0x1000), ReadyResult::Duplicate);
        enrolled(&mut cell, 0x9000, 0x1000, 30);
        assert_eq!(cell.ready_count, 0);
        assert!(cell.ready_identity(0x1000).is_none());
        cell.physical_remove(0x1000, 2, 1, 31);
        cell.reconcile(&[0x1000], 1);
        assert!(!cell.allows_retirement(1));
        assert_eq!(cell.publish_ready(0x1000), ReadyResult::Stale);
        cell.physical_remove(0x1000, 1, 0, 32);
        enrolled(&mut cell, 0x8000, 0x1000, 33);
        cell.publish_ready(0x1000);
        cell.reconcile(&[0x1000], 1);
        assert!(cell.allows_retirement(1));
    }

    #[test]
    fn retirement_requires_exact_native_enrollment_and_all_ready_credits() {
        let mut cell = observed_empty(13);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        assert!(!cell.allows_retirement(1));
        assert_eq!(cell.publish_ready(0x1000), ReadyResult::Published);
        assert!(!cell.allows_retirement(-1));
        assert!(!cell.allows_retirement(0));
        assert!(!cell.allows_retirement(2));
        assert!(cell.allows_retirement(1));
    }

    #[test]
    fn reservation_blocks_same_cell_reenrollment_and_old_token() {
        let mut cell = observed_empty(21);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        let old = cell.ready_identity(0x1000);
        cell.publish_ready(0x1000);
        cell.reserve(0x9000, 0x1000, 20);
        assert!(!cell.allows_retirement(1));
        cell.physical_remove(0x1000, 1, 0, 21);
        assert!(!cell.allows_retirement(0));
        cell.publish(0x9000, 0x1000, true, 22);
        assert_ne!(cell.ready_identity(0x1000), old);
        assert_eq!(cell.current_ready(0x1000, old), ReadyResult::Stale);
        let current = cell.ready_identity(0x1000);
        assert_eq!(cell.current_ready(0x1000, current), ReadyResult::Published);
        assert!(cell.allows_retirement(1));
    }

    #[test]
    fn physical_only_and_disabled_members_do_not_manufacture_ready_credits() {
        let mut cell = observed_empty(23);
        cell.publish(0x8000, 0x1000, false, 10);
        assert!(cell.allows_retirement(0));
        assert_eq!(cell.publish_ready(0x1000), ReadyResult::Stale);
        enrolled(&mut cell, 0x8000, 0x2000, 11);
        cell.publish_ready(0x2000);
        cell.retire_enrollment(0x2000, cell.disable_identity(0x2000), 0, 12);
        assert_eq!((cell.references.len(), cell.ready_count), (2, 0));
        assert!(cell.allows_retirement(0));
        assert!(cell.ready_identity(0x2000).is_none());
    }

    #[test]
    fn reload_retains_actual_survivors_and_rejects_overlapping_old_ready() {
        let mut cell = observed_empty(25);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        enrolled(&mut cell, 0x8000, 0x2000, 11);
        let old = cell.ready_identity(0x1000);
        cell.begin_reload(26);
        assert!(!cell.allows_retirement(0));
        assert_eq!(cell.current_ready(0x1000, old), ReadyResult::Stale);
        cell.finish_reload(&[0x1000], 12);
        assert_eq!(cell.references.len(), 1);
        assert_eq!(cell.ready_count, 0);
        assert!(cell.allows_retirement(0));
        assert_eq!(cell.current_ready(0x1000, old), ReadyResult::Stale);
        assert!(cell.ready_identity(0x1000).is_none());
    }

    #[test]
    fn in_flight_publication_and_counter_mismatch_prevent_recovery() {
        let mut cell = observed_empty(27);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        cell.mark_uncertain(11);
        cell.publications = 1;
        cell.reconcile(&[0x1000], 1);
        assert!(!cell.certain);
        cell.publications = 0;
        cell.reconcile(&[0x1000], 2);
        assert!(!cell.certain);
        cell.reconcile(&[0x1000], 1);
        assert!(cell.certain);
    }
    #[test]
    fn teardown_and_address_reuse_reject_old_epoch_tokens() {
        let mut ledger = Ledger::default();
        enrolled(ledger.cell_mut(0x4000), 0x8000, 0x1000, 10);
        let old = ledger.cell_mut(0x4000).ready_identity(0x1000);
        let previous = ledger.teardown(0x4000).unwrap().generation;
        enrolled(ledger.cell_mut(0x4000), 0x8000, 0x1000, 11);
        let cell = ledger.cell_mut(0x4000);
        assert_ne!(cell.generation, previous);
        assert_eq!(cell.current_ready(0x1000, old), ReadyResult::Stale);
        assert!(!cell.allows_retirement(1));
    }

    #[test]
    fn unobserved_zero_counter_cannot_authorize_retirement() {
        let mut cell = CellState::new(31);
        assert!(!cell.allows_retirement(0));
        cell.reconcile(&[], 0);
        assert!(cell.allows_retirement(0));
    }

    #[test]
    fn failed_reload_snapshot_finishes_execution_and_permits_recovery() {
        let mut cell = observed_empty(25);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        let old = cell.ready_identity(0x1000);
        cell.begin_reload(26);
        cell.reload_snapshot_failed(12);
        assert!(!cell.resetting, "native reset has returned from its loop");
        assert!(!cell.allows_retirement(0));
        assert_eq!(cell.current_ready(0x1000, old), ReadyResult::Stale);
        cell.reconcile(&[0x1000], 0);
        assert!(cell.allows_retirement(0));
        assert!(cell.ready_identity(0x1000).is_none());
    }

    #[test]
    fn delayed_reload_recovery_preserves_new_current_epoch_credit() {
        let mut cell = observed_empty(25);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        cell.begin_reload(26);
        cell.reload_snapshot_failed(12);
        enrolled(&mut cell, 0x9000, 0x2000, 13);
        let current = cell.ready_identity(0x2000);
        assert_eq!(cell.current_ready(0x2000, current), ReadyResult::Published);
        assert!(!cell.allows_retirement(1));
        cell.reconcile(&[0x1000, 0x2000], 1);
        assert_eq!(cell.ready_count, 1);
        assert_eq!(cell.ready_identity(0x2000), current);
        assert!(cell.allows_retirement(1));
        assert!(cell.ready_identity(0x1000).is_none());
    }

    #[test]
    fn delayed_reload_recovery_cannot_exempt_unknown_or_reinserted_members() {
        let mut cell = observed_empty(25);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        cell.begin_reload(26);
        cell.reload_snapshot_failed(12);
        cell.reconcile(&[0x1000, 0x2000], 0);
        assert!(cell.reload_recovery);
        assert!(!cell.allows_retirement(0));
        enrolled(&mut cell, 0x9000, 0x1000, 13);
        cell.physical_remove(0x1000, 2, 1, 14);
        cell.reconcile(&[0x1000], 1);
        assert!(cell.reload_recovery);
        assert!(!cell.allows_retirement(1));
        // A later real reload supplies a new exemption transaction, not a
        // timeout or a fabricated credit for the ambiguous insertion.
        cell.begin_reload(27);
        cell.reload_snapshot_failed(15);
        cell.reconcile(&[0x1000], 0);
        assert!(cell.allows_retirement(0));
        assert_eq!(cell.ready_count, 0);
    }

    #[test]
    fn blocked_retirement_does_not_scan_membership() {
        let mut cell = observed_empty(27);
        enrolled(&mut cell, 0x8000, 0x1000, 10);
        enrolled(&mut cell, 0x9000, 0x2000, 11);
        cell.mark_uncertain(12);
        cell.retirement_visits.set(0);
        assert!(!cell.allows_retirement(2));
        assert_eq!(cell.retirement_visits.get(), 0);
        cell.reconcile(&[0x1000, 0x2000], 2);
        cell.reserve(0xA000, 0x3000, 13);
        assert!(!cell.allows_retirement(2));
        assert_eq!(cell.retirement_visits.get(), 0);
    }
}
