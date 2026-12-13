//! Fixed-capacity per-texture claims for out-of-lock texture creation.
//!
//! A claim records that one thread is running the native fast path for one
//! `NiSourceTexture` without the renderer source-data lock. Claim allocation,
//! rerun admission, and rerun completion run only while the caller holds that
//! lock, so allocation needs no compare-and-swap. Out of lock, only the
//! claimant moves its own `OUT_OF_LOCK` slot: the native abort bridge on its
//! thread marks it `ABORTED`, or `finish` frees it.
//!
//! Slot states:
//!
//! - `FREE`: unused.
//! - `OUT_OF_LOCK`: the owner is running the fast path without the lock.
//! - `ABORTED`: the fast path reached a converter entry. The native object was
//!   discarded, and its four failure-written fields are saved for the rerun.
//! - `RERUNNING`: a thread holding the lock is running the converter in its
//!   place.
//!
//! Every free bumps the slot generation before clearing it. A ticket pairs a
//! slot with its generation, so neither a waiter nor the claimant can mistake
//! a reused slot for its own claim. Readers take one snapshot of each slot's
//! state and act on that snapshot alone.
//!
//! Waits happen only when two threads ask for the same texture at once. A
//! waiter spins briefly, then blocks on a process-wide condition variable;
//! state changes out of `OUT_OF_LOCK` notify it only while a waiter is
//! registered. std's Windows `Mutex`/`Condvar` use `WaitOnAddress`, which the
//! core already imports. Scans cover at most `SLOT_COUNT` slots and never
//! allocate.

use std::{
    sync::{
        Condvar, Mutex, PoisonError,
        atomic::{AtomicU32, AtomicUsize, Ordering, fence},
    },
    time::Duration,
};

/// Simultaneous out-of-lock creations. Creating threads are the main thread,
/// the IO task workers, the loading-menu thread, and NIF loaders; a full table
/// keeps the remaining requests on the native locked path.
pub(super) const SLOT_COUNT: usize = 16;

const FREE: u32 = 0;
const OUT_OF_LOCK: u32 = 1;
const ABORTED: u32 = 2;
const RERUNNING: u32 = 3;

/// Bounded re-check interval for a blocked waiter. Notification is the wake
/// path; the timeout only bounds the cost of an unforeseen missed wake.
const WAIT_RECHECK: Duration = Duration::from_millis(10);

/// Native fields a failed fast path can leave changed on its object:
/// `+0x0C`, `+0x10`, `+0x68`, and the byte at `+0x6D` (widened).
pub(super) type SavedFields = [u32; 4];

/// One slot at one generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Ticket {
    index: usize,
    generation: u32,
}

/// The claim state of one texture, as seen while holding the lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Claim {
    /// Another thread runs the fast path out of lock.
    OutOfLock(Ticket),
    /// The fast path aborted; the next lock holder reruns the converter.
    Aborted(usize),
    /// The calling thread itself owns this out-of-lock or rerun claim.
    OwnedByCaller(usize),
}

/// Why the native bridge observed this creation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mode {
    /// No claim of the calling thread covers this texture.
    Native,
    /// The calling thread runs this texture's fast path out of lock.
    OutOfLock(usize),
    /// The calling thread reruns this texture's converter under the lock.
    Rerun(SavedFields),
}

struct Slot {
    texture: AtomicUsize,
    owner: AtomicU32,
    state: AtomicU32,
    generation: AtomicU32,
    saved: [AtomicU32; 4],
}

/// One consistent reading of a non-free slot for a given texture.
struct Snapshot {
    index: usize,
    generation: u32,
    state: u32,
    owner: u32,
}

impl Slot {
    const fn new() -> Self {
        Self {
            texture: AtomicUsize::new(0),
            owner: AtomicU32::new(0),
            state: AtomicU32::new(FREE),
            generation: AtomicU32::new(0),
            saved: [const { AtomicU32::new(0) }; 4],
        }
    }
}

/// Restores a claim owner hidden by `ClaimTable::hide_owner`.
pub(super) struct HiddenOwner<'a> {
    slot: &'a Slot,
    caller: u32,
}

impl Drop for HiddenOwner<'_> {
    fn drop(&mut self) {
        self.slot.owner.store(self.caller, Ordering::Release);
    }
}

pub(super) struct ClaimTable {
    slots: [Slot; SLOT_COUNT],
    waiters: AtomicU32,
    gate: Mutex<()>,
    changed: Condvar,
}

impl ClaimTable {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { Slot::new() }; SLOT_COUNT],
            waiters: AtomicU32::new(0),
            gate: Mutex::new(()),
            changed: Condvar::new(),
        }
    }

    /// The slot holding `texture`, read once. The generation is read first: a
    /// free in between changes it, which settles any wait on this snapshot.
    fn snapshot(&self, texture: usize) -> Option<Snapshot> {
        self.slots.iter().enumerate().find_map(|(index, slot)| {
            let generation = slot.generation.load(Ordering::Acquire);
            let state = slot.state.load(Ordering::Acquire);
            // A free clears the texture before the state, and a claim stores
            // the texture before the state, so a matching texture read after
            // a non-free state belongs to this generation or a later one.
            (state != FREE && slot.texture.load(Ordering::Acquire) == texture).then(|| Snapshot {
                index,
                generation,
                state,
                owner: slot.owner.load(Ordering::Acquire),
            })
        })
    }

    /// Current claim on `texture`. The caller must hold the source-data lock,
    /// so no claim or rerun can start concurrently; a slot may only leave
    /// `OUT_OF_LOCK` meanwhile.
    pub(super) fn find(&self, texture: usize, caller: u32) -> Option<Claim> {
        let snapshot = self.snapshot(texture)?;
        Some(match snapshot.state {
            // Any lock holder, including the claimant itself, reruns an abort.
            ABORTED => Claim::Aborted(snapshot.index),
            OUT_OF_LOCK if snapshot.owner != caller => Claim::OutOfLock(Ticket {
                index: snapshot.index,
                generation: snapshot.generation,
            }),
            // The caller's own fast path, or a rerun: a rerun runs under the
            // lock the caller now holds, so only its own thread observes it.
            _ => Claim::OwnedByCaller(snapshot.index),
        })
    }

    /// Claim `texture` for an out-of-lock fast path. The caller must hold the
    /// source-data lock and must have seen no claim for `texture`.
    pub(super) fn claim(&self, texture: usize, caller: u32) -> Option<Ticket> {
        let (index, slot) = self
            .slots
            .iter()
            .enumerate()
            .find(|(_, slot)| slot.state.load(Ordering::Acquire) == FREE)?;
        let generation = slot.generation.load(Ordering::Acquire);
        slot.texture.store(texture, Ordering::Relaxed);
        slot.owner.store(caller, Ordering::Relaxed);
        slot.state.store(OUT_OF_LOCK, Ordering::Release);
        Some(Ticket { index, generation })
    }

    /// Bridge query: how the calling thread is creating `texture`.
    pub(super) fn mode(&self, texture: usize, caller: u32) -> Mode {
        let Some(snapshot) = self.snapshot(texture) else {
            return Mode::Native;
        };
        if snapshot.owner != caller {
            return Mode::Native;
        }
        match snapshot.state {
            OUT_OF_LOCK => Mode::OutOfLock(snapshot.index),
            RERUNNING => Mode::Rerun(
                self.slots[snapshot.index]
                    .saved
                    .each_ref()
                    .map(|field| field.load(Ordering::Acquire)),
            ),
            _ => Mode::Native,
        }
    }

    /// Record an aborted fast path. Called on the claimant's own thread while
    /// its slot is `OUT_OF_LOCK`.
    pub(super) fn abort(&self, index: usize, saved: SavedFields) {
        let slot = &self.slots[index];
        for (field, value) in slot.saved.iter().zip(saved) {
            field.store(value, Ordering::Relaxed);
        }
        slot.state.store(ABORTED, Ordering::Release);
        self.notify();
    }

    /// End the claimant's out-of-lock call. Returns `true` and frees the slot
    /// when the claim is still the caller's `OUT_OF_LOCK` claim at `ticket`'s
    /// generation, meaning the native call completed without an abort.
    /// Returns `false` after an abort, whatever happened to the slot since:
    /// another lock holder may already be rerunning, or have freed it.
    pub(super) fn finish(&self, ticket: Ticket, caller: u32) -> bool {
        let slot = &self.slots[ticket.index];
        // Only the claimant moves an OUT_OF_LOCK slot, so these reads cannot
        // race with a transition that would invalidate the decision.
        let completed = slot.generation.load(Ordering::Acquire) == ticket.generation
            && slot.state.load(Ordering::Acquire) == OUT_OF_LOCK
            && slot.owner.load(Ordering::Acquire) == caller;
        if completed {
            self.release(ticket.index);
        }
        completed
    }

    /// Admit the caller as the rerunner of an aborted claim. The caller must
    /// hold the source-data lock.
    pub(super) fn begin_rerun(&self, index: usize, caller: u32) {
        let slot = &self.slots[index];
        slot.owner.store(caller, Ordering::Relaxed);
        slot.state.store(RERUNNING, Ordering::Release);
    }

    /// Hide the caller's own claim from `mode` until the guard drops, so a
    /// nested same-texture Create on this thread runs natively. The caller
    /// must hold the source-data lock and own claim `index`; while hidden,
    /// other threads see an `OUT_OF_LOCK` claim of another owner and wait.
    pub(super) fn hide_owner(&self, index: usize, caller: u32) -> HiddenOwner<'_> {
        let slot = &self.slots[index];
        slot.owner.store(0, Ordering::Release);
        HiddenOwner { slot, caller }
    }

    /// Free a claim. The generation changes before anything else, so every
    /// ticket on the old generation is settled even if the slot is reused.
    pub(super) fn release(&self, index: usize) {
        let slot = &self.slots[index];
        slot.generation.fetch_add(1, Ordering::AcqRel);
        slot.texture.store(0, Ordering::Release);
        slot.owner.store(0, Ordering::Release);
        slot.state.store(FREE, Ordering::Release);
        self.notify();
    }

    fn settled(&self, ticket: Ticket) -> bool {
        let slot = &self.slots[ticket.index];
        slot.generation.load(Ordering::Acquire) != ticket.generation
            || slot.state.load(Ordering::Acquire) != OUT_OF_LOCK
    }

    /// Block until the claim behind `ticket` is freed or leaves `OUT_OF_LOCK`.
    pub(super) fn wait(&self, ticket: Ticket) {
        for _ in 0..256 {
            if self.settled(ticket) {
                return;
            }
            std::hint::spin_loop();
        }
        let mut guard = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        self.waiters.fetch_add(1, Ordering::SeqCst);
        // Pairs with the fence in `notify`: either the notifier sees this
        // waiter, or this check sees the notifier's state change.
        fence(Ordering::SeqCst);
        while !self.settled(ticket) {
            guard = self
                .changed
                .wait_timeout(guard, WAIT_RECHECK)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        self.waiters.fetch_sub(1, Ordering::SeqCst);
    }

    /// Wake blocked waiters after a state change out of `OUT_OF_LOCK` or a
    /// free. Costs one fence and one load when nobody waits.
    fn notify(&self) {
        fence(Ordering::SeqCst);
        if self.waiters.load(Ordering::SeqCst) != 0 {
            // Taking the gate orders this wake after a waiter's registration
            // and check, which happen while it holds the gate.
            drop(self.gate.lock().unwrap_or_else(PoisonError::into_inner));
            self.changed.notify_all();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Barrier, mpsc},
        thread,
    };

    use super::*;

    const TEXTURE: usize = 0x1000;

    fn waiter(table: &Arc<ClaimTable>, ticket: Ticket) -> mpsc::Receiver<()> {
        let (done_tx, done_rx) = mpsc::channel();
        let table = Arc::clone(table);
        thread::spawn(move || {
            table.wait(ticket);
            done_tx.send(()).expect("report wake");
        });
        done_rx
    }

    #[test]
    fn completed_claim_is_freed_and_wakes_a_blocked_waiter() {
        let table = Arc::new(ClaimTable::new());
        let ticket = table.claim(TEXTURE, 1).expect("free slot");
        assert_eq!(table.mode(TEXTURE, 1), Mode::OutOfLock(ticket.index));
        let Some(Claim::OutOfLock(seen)) = table.find(TEXTURE, 2) else {
            panic!("second thread must see an out-of-lock claim");
        };
        let done = waiter(&table, seen);
        // Long enough for the waiter to pass its spin phase and block.
        assert!(done.recv_timeout(Duration::from_millis(100)).is_err());
        assert!(table.finish(ticket, 1));
        done.recv_timeout(Duration::from_secs(5))
            .expect("finish wakes the waiter");
        assert_eq!(table.find(TEXTURE, 2), None);
        assert_eq!(table.mode(TEXTURE, 1), Mode::Native);
    }

    #[test]
    fn abort_wakes_a_blocked_waiter_and_keeps_the_claim_for_a_rerun() {
        let table = Arc::new(ClaimTable::new());
        let ticket = table.claim(TEXTURE, 1).expect("free slot");
        let Some(Claim::OutOfLock(seen)) = table.find(TEXTURE, 2) else {
            panic!("second thread must see an out-of-lock claim");
        };
        let done = waiter(&table, seen);
        assert!(done.recv_timeout(Duration::from_millis(100)).is_err());
        table.abort(ticket.index, [0; 4]);
        done.recv_timeout(Duration::from_secs(5))
            .expect("abort wakes the waiter");
        assert_eq!(table.find(TEXTURE, 2), Some(Claim::Aborted(ticket.index)));
    }

    #[test]
    fn claimant_sees_its_abort_after_a_waiter_starts_the_rerun() {
        let table = ClaimTable::new();
        let ticket = table.claim(TEXTURE, 1).expect("free slot");
        table.abort(ticket.index, [0; 4]);
        table.begin_rerun(ticket.index, 2);
        assert!(
            !table.finish(ticket, 1),
            "a taken-over abort is not success"
        );
        assert_eq!(table.mode(TEXTURE, 2), Mode::Rerun([0; 4]));
    }

    #[test]
    fn claimant_sees_its_abort_after_the_rerun_freed_and_reused_the_slot() {
        let table = ClaimTable::new();
        let ticket = table.claim(TEXTURE, 1).expect("free slot");
        table.abort(ticket.index, [0; 4]);
        table.begin_rerun(ticket.index, 2);
        table.release(ticket.index);
        let reused = table.claim(TEXTURE, 3).expect("free slot");
        assert_eq!(reused.index, ticket.index);
        assert!(!table.finish(ticket, 1));
        assert_eq!(table.mode(TEXTURE, 3), Mode::OutOfLock(reused.index));
    }

    #[test]
    fn abort_hands_saved_fields_to_exactly_one_rerunner() {
        let table = ClaimTable::new();
        let ticket = table.claim(TEXTURE, 1).expect("free slot");
        let saved = [64, 32, 7, 1];
        table.abort(ticket.index, saved);
        assert_eq!(table.mode(TEXTURE, 1), Mode::Native);
        assert_eq!(table.find(TEXTURE, 1), Some(Claim::Aborted(ticket.index)));
        assert_eq!(table.find(TEXTURE, 2), Some(Claim::Aborted(ticket.index)));

        table.begin_rerun(ticket.index, 2);
        assert_eq!(table.mode(TEXTURE, 2), Mode::Rerun(saved));
        assert_eq!(table.mode(TEXTURE, 1), Mode::Native);
        assert_eq!(
            table.find(TEXTURE, 2),
            Some(Claim::OwnedByCaller(ticket.index))
        );
        table.release(ticket.index);
        assert_eq!(table.find(TEXTURE, 1), None);
    }

    #[test]
    fn nested_same_texture_creation_is_native_while_the_owner_is_hidden() {
        let table = ClaimTable::new();
        let ticket = table.claim(TEXTURE, 1).expect("free slot");
        assert_eq!(
            table.find(TEXTURE, 1),
            Some(Claim::OwnedByCaller(ticket.index))
        );
        {
            let _hidden = table.hide_owner(ticket.index, 1);
            assert_eq!(table.mode(TEXTURE, 1), Mode::Native);
            assert!(matches!(table.find(TEXTURE, 2), Some(Claim::OutOfLock(_))));
        }
        assert_eq!(table.mode(TEXTURE, 1), Mode::OutOfLock(ticket.index));
        assert!(table.finish(ticket, 1));
    }

    #[test]
    fn stale_ticket_is_settled_after_its_slot_is_reclaimed() {
        let table = ClaimTable::new();
        let ticket = table.claim(TEXTURE, 1).expect("free slot");
        let Some(Claim::OutOfLock(seen)) = table.find(TEXTURE, 2) else {
            panic!("second thread must see an out-of-lock claim");
        };
        assert!(table.finish(ticket, 1));
        assert_eq!(
            table.claim(TEXTURE + 4, 3).map(|t| t.index),
            Some(ticket.index)
        );
        table.wait(seen);
        assert_eq!(table.find(TEXTURE, 2), None);
    }

    #[test]
    fn full_table_refuses_claims_until_a_slot_is_freed() {
        let table = ClaimTable::new();
        let claimed: Vec<_> = (0..SLOT_COUNT)
            .map(|offset| table.claim(TEXTURE + offset * 4, 1).expect("free slot"))
            .collect();
        assert_eq!(table.claim(TEXTURE + SLOT_COUNT * 4, 1), None);
        assert!(table.finish(claimed[3], 1));
        assert_eq!(
            table.claim(TEXTURE + SLOT_COUNT * 4, 1).map(|t| t.index),
            Some(claimed[3].index)
        );
    }

    #[test]
    fn concurrent_claimants_and_waiters_never_share_or_lose_a_claim() {
        // Allocation is serialized by the native lock; model that lock with a
        // mutex. Real threads claim, wait on each other's textures, and finish.
        const THREADS: u32 = 8;
        const ROUNDS: usize = 2_000;
        let table = Arc::new(ClaimTable::new());
        let lock = Arc::new(Mutex::new(()));
        let start = Arc::new(Barrier::new(THREADS as usize));
        let workers: Vec<_> = (0..THREADS)
            .map(|thread_id| {
                let (table, lock, start) =
                    (Arc::clone(&table), Arc::clone(&lock), Arc::clone(&start));
                thread::spawn(move || {
                    let caller = thread_id + 1;
                    start.wait();
                    for round in 0..ROUNDS {
                        // Two threads share each texture, so waits really occur.
                        let texture = 0x10_0000 + ((thread_id / 2) as usize) * 0x1_0000 + round * 4;
                        let ticket = loop {
                            let held = lock.lock().expect("lock");
                            match table.find(texture, caller) {
                                None => break table.claim(texture, caller).expect("free slot"),
                                Some(Claim::OutOfLock(other)) => {
                                    drop(held);
                                    table.wait(other);
                                }
                                Some(claim) => panic!("unexpected claim {claim:?}"),
                            }
                        };
                        assert_eq!(table.mode(texture, caller), Mode::OutOfLock(ticket.index));
                        assert!(table.finish(ticket, caller));
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("worker");
        }
        assert!(
            (0..SLOT_COUNT)
                .all(|index| { table.slots[index].state.load(Ordering::Acquire) == FREE })
        );
        assert_eq!(table.waiters.load(Ordering::Acquire), 0);
    }
}
