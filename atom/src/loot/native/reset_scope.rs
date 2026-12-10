//! Share a verified full container rebuild within one native reset invocation.
//!
//! The reset owner keeps the proof on its stack. Only its gameplay thread
//! reads it. Nested native resets temporarily replace the current scope.

use std::cell::Cell;
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicU32, Ordering};

use libpsycho::os::windows::winapi::get_current_thread_id;

use crate::loot::SourceKey;
use crate::loot::session::load_epoch;

static GAME_THREAD: AtomicU32 = AtomicU32::new(0);
static ACTIVE: AtomicPtr<Scope> = AtomicPtr::new(ptr::null_mut());

struct Scope {
    owner: usize,
    epoch: u32,
    refill: Cell<Option<(usize, SourceKey)>>,
}

struct Guard<'scope> {
    _scope: &'scope Scope,
    previous: *mut Scope,
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        ACTIVE.store(self.previous, Ordering::Relaxed);
    }
}

/// The reset proof available for a native owner and its current inventory.
pub(super) enum Proof {
    Outside,
    Unverified,
    Rebuilt(SourceKey),
}

/// Admit the DeferredInit thread after the complete hook set is installed.
pub(super) fn enable() {
    GAME_THREAD.store(get_current_thread_id(), Ordering::Release);
}

fn on_gameplay_thread() -> bool {
    let thread = GAME_THREAD.load(Ordering::Acquire);
    thread != 0 && thread == get_current_thread_id()
}

/// Give one native ResetInventory call a stack-owned proof, even in partial mode.
pub(super) fn during_reset(owner: usize, reset: impl FnOnce()) {
    if !on_gameplay_thread() {
        return reset();
    }
    let scope = Scope {
        owner,
        epoch: load_epoch(),
        refill: Cell::new(None),
    };
    let previous = ACTIVE.swap(ptr::from_ref(&scope).cast_mut(), Ordering::Relaxed);
    let _guard = Guard {
        _scope: &scope,
        previous,
    };
    reset();
}

fn with_owner<T>(owner: usize, action: impl FnOnce(&Scope) -> T) -> Option<T> {
    if !on_gameplay_thread() {
        return None;
    }
    // SAFETY: Only this thread publishes the pointer. Its guard restores the
    // previous value before the borrowed scope leaves the native call.
    let scope = unsafe { ACTIVE.load(Ordering::Relaxed).as_ref() }?;
    (scope.owner == owner).then(|| action(scope))
}

/// Check whether the full-branch getter can start a fresh generation.
pub(super) fn awaiting_rebuild(owner: usize) -> bool {
    with_owner(owner, |scope| {
        scope.epoch == load_epoch() && scope.refill.get().is_none()
    }) == Some(true)
}

/// Publish the attached Data and generation proved by the full-branch getter.
pub(super) fn confirm(owner: usize, data: usize, key: SourceKey) {
    with_owner(owner, |scope| {
        if scope.epoch == load_epoch() {
            scope.refill.set(Some((data, key)));
        }
    });
}

/// Separate ordinary generation from a reset with missing or verified proof.
pub(super) fn proof(owner: usize, data: usize) -> Proof {
    with_owner(owner, |scope| match scope.refill.get() {
        Some((rebuilt, key)) if rebuilt == data && scope.epoch == load_epoch() => {
            Proof::Rebuilt(key)
        }
        _ => Proof::Unverified,
    })
    .unwrap_or(Proof::Outside)
}
