//! Own the first signal read and the final reset in CheckMemoryLevel.
//! The retail loop ignores both the stage result and the output byte.
//! Its recursive critical section serializes callers, but does not exclude
//! worker publications. Preserve refused work and concurrent requests across
//! the reset without changing the loop's inclusive stage limit.
//!
//! Only mode 2 installs the callsites. A zero signal costs one native read
//! and no writes. No worker ever waits for the checking thread.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

use libpsycho::os::windows::hook::{
    callsite::Rel32CallHookContainer, transaction::ModificationTransaction,
};

use super::globals;
use crate::mods::heap_replacer::gheap::game_guard;

type SignalFn = unsafe extern "thiscall" fn(*mut c_void) -> u32;
static READ: Rel32CallHookContainer<SignalFn> = Rel32CallHookContainer::new();
static RESET: Rel32CallHookContainer<SignalFn> = Rel32CallHookContainer::new();

const CHECKING: u32 = 1;
const REFUSED: u32 = 2;
const REPUBLISHED: u32 = 4;
static CHECK: AtomicU32 = AtomicU32::new(0);

/// Prepare the paired accesses inside the native manager lock. Only the
/// verified getter and resetter have the required side effects.
///
/// # Safety
/// Delta must relocate the entire supported image before any caller runs.
pub(crate) unsafe fn prepare(delta: usize) -> anyhow::Result<()> {
    for (site, target, name, hook, bridge) in [
        (
            0x8780a4usize,
            0x878110usize,
            "memory_check_read",
            &READ,
            begin as SignalFn,
        ),
        (
            0x8780f3,
            0x878130,
            "memory_check_reset",
            &RESET,
            finish as SignalFn,
        ),
    ] {
        unsafe { hook.init(name, site.wrapping_add(delta) as *mut c_void, bridge)? };
        anyhow::ensure!(
            hook.predecessor_address()? == target.wrapping_add(delta),
            "{name}: unexpected signal provider"
        );
    }
    Ok(())
}

/// Both callsites must share the stage hook's installation transaction.
pub(crate) fn enable(transaction: &mut ModificationTransaction) -> anyhow::Result<()> {
    transaction.enable_callsite(&RESET)?;
    transaction.enable_callsite(&READ)?;
    Ok(())
}

// The getter and resetter use MemoryManager + 0x134, an aligned DWORD.
unsafe fn signal(heap: *mut c_void) -> *mut AtomicU32 {
    unsafe { heap.byte_add(0x134).cast() }
}

unsafe extern "thiscall" fn begin(heap: *mut c_void) -> u32 {
    let Ok(read) = READ.original() else { return 0 };
    let limit = unsafe { read(heap) };
    if limit == 0 || !globals::is_main_thread_by_tid() || game_guard::is_ai_active() {
        return 0;
    }
    // A nested loading callback must not acknowledge its caller's work.
    if CHECK
        .compare_exchange(0, CHECKING, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return 0;
    }
    limit
}

unsafe extern "thiscall" fn finish(heap: *mut c_void) -> u32 {
    // A refused batch never owned the reset. The caller ignores EAX.
    if CHECK.load(Ordering::Acquire) & REFUSED == 0
        && let Ok(reset) = RESET.original()
    {
        unsafe { reset(heap) };
    }
    // A worker marks a live batch BEFORE raising the signal. Either this
    // exchange observes that mark or the worker writes after the reset.
    let pending = unsafe { &*signal(heap) };
    if CHECK.swap(0, Ordering::AcqRel) & REPUBLISHED != 0 {
        pending.fetch_max(6, Ordering::Release);
    }
    pending.load(Ordering::Acquire)
}

/// Publish a complete main-thread recovery, including through a racing reset.
///
/// # Safety
/// The hook received the engine's live MemoryManager as ECX.
pub(crate) unsafe fn request(heap: *mut c_void) {
    let _ = CHECK.fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
        (state & CHECKING != 0).then_some(state | REPUBLISHED)
    });
    unsafe { &*signal(heap) }.fetch_max(6, Ordering::Release);
}

/// Stop spending admission time after the first refusal in a native check.
pub(crate) fn refused() -> bool {
    CHECK.load(Ordering::Acquire) & REFUSED != 0
}

/// Keep the current signal pending. Independent allocation callers have no
/// enclosing reset and must publish a fresh request themselves.
///
/// # Safety
/// The hook received the engine's live MemoryManager as ECX.
pub(crate) unsafe fn defer(heap: *mut c_void) {
    if CHECK
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |state| {
            (state & CHECKING != 0).then_some(state | REFUSED)
        })
        .is_err()
    {
        unsafe { request(heap) };
    }
}

// The retail fixture has installed the paired callsites into its private
// image. Exercise both bridges with a new worker publication between the
// native read and reset, then let the following check acknowledge it.
#[cfg(test)]
pub(super) unsafe fn verify_reset(heap: *mut c_void) {
    unsafe {
        assert_eq!(begin(heap), 6);
        assert_eq!(begin(heap), 0, "nested check consumed the outer request");
        let owner = heap as usize;
        std::thread::spawn(move || request(owner as *mut c_void))
            .join()
            .unwrap();
        assert_eq!(finish(heap), 6);
        assert_eq!(begin(heap), 6);
        assert_eq!(finish(heap), 0);
        assert_eq!(begin(heap), 0);
    }
}
