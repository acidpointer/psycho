//! Try-only admission to Gheap destruction. A retail worker takes its
//! iteration semaphore before GetNext takes the manager lock. Reserve every
//! semaphore in that order and keep it until the outer native resume.
//! The serialized main-thread recovery owner enters destruction. Stage 8
//! workers yield only their own gate. No allocation or waits while holding
//! a partial reservation set.

use super::addr;
use crate::mods::heap_replacer::gheap::{game_guard, statics};
use libpsycho::ffi::fnptr::FnPtr;
use libpsycho::os::windows::winapi::{
    self, BorrowedCriticalSection, BorrowedHandle, CriticalSectionGuard, WaitResult,
};
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

static LAYOUT_FAILURES: AtomicU32 = AtomicU32::new(0);
static TIMEOUTS: AtomicU32 = AtomicU32::new(0);

pub(super) fn diagnostic_counts() -> (u64, u64) {
    (
        LAYOUT_FAILURES.load(Ordering::Relaxed).into(),
        TIMEOUTS.load(Ordering::Relaxed).into(),
    )
}

#[cfg(test)]
#[path = "io_tests.rs"]
mod io_tests;

#[inline]
pub(super) fn io_address(va: usize) -> usize {
    #[cfg(test)]
    return va.wrapping_add(io_tests::DELTA.get());
    #[cfg(not(test))]
    va
}

type Method = unsafe extern "fastcall" fn(*mut c_void);
type TryLock = unsafe extern "fastcall" fn(*mut c_void) -> u8;

// Field drop order matters. EndMemoryFree has returned before any of these
// drop. Release both locks before returning the tokens to the native workers.
pub(super) struct IoDequeueBarrier {
    _dequeue: DequeueLock,
    _havok: CriticalSectionGuard,
    _pause: OuterPause,
}

struct DequeueLock(*mut c_void);

impl Drop for DequeueLock {
    fn drop(&mut self) {
        let unlock =
            unsafe { FnPtr::<Method>::from_address_unchecked(io_address(addr::SPIN_LOCK_RELEASE)) }
                .as_fn();
        unsafe { unlock(self.0) };
    }
}

struct OuterPause(*mut u8);

impl Drop for OuterPause {
    fn drop(&mut self) {
        // Native outermost resume decrements depth, wakes each start
        // semaphore, returns each iteration token, and runs the clone
        // callback. A nested owner still present inherits that obligation.
        let resume = unsafe {
            FnPtr::<Method>::from_address_unchecked(io_address(statics::IO_MANAGER_RESUME_ADDR))
        }
        .as_fn();
        game_guard::mark(game_guard::Boundary::Resume);
        unsafe { resume(self.0.cast()) };
        game_guard::mark(game_guard::Boundary::Released);
    }
}

enum Refusal {
    Busy,
    Invalid,
    Nested,
}

// The kernel token is authoritative. The native +18 count is only a
// bookkeeping field and the retail fast poll does not even decrement it.
struct Reservation {
    handle: BorrowedHandle,
    count: *mut AtomicU32,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        if winapi::release_semaphore(self.handle, 1).is_err() {
            LAYOUT_FAILURES.fetch_add(1, Ordering::Relaxed);
            log::error!(
                "[IO_BARRIER] Failed to return a reserved iteration token, cleanup refused"
            );
        }
    }
}

unsafe fn reserve(thread: *mut u8, tid: u32) -> Result<Reservation, Refusal> {
    if thread.is_null() {
        return Err(Refusal::Invalid);
    }
    let owner = unsafe { thread.add(addr::BST_THREAD_ID).cast::<u32>().read() };
    let start = unsafe {
        thread
            .add(addr::BST_START_HANDLE)
            .cast::<*mut c_void>()
            .read()
    };
    let raw = unsafe {
        thread
            .add(addr::BST_ITER_SEM_HANDLE_OFFSET)
            .cast::<*mut c_void>()
            .read()
    };
    // Includes the native clone self exception. Never enter a transaction
    // which the paired native resume would skip or wake twice.
    if owner == 0 || owner == tid || start.is_null() || start == raw {
        return Err(Refusal::Invalid);
    }
    let handle = unsafe { BorrowedHandle::from_raw(raw) }.map_err(|_| Refusal::Invalid)?;
    match winapi::wait_for_single_object(handle, 0) {
        WaitResult::Signaled => Ok(Reservation {
            handle,
            count: unsafe { thread.add(addr::BST_SEM_COUNT_OFFSET).cast() },
        }),
        WaitResult::Timeout => Err(Refusal::Busy),
        _ => Err(Refusal::Invalid),
    }
}

/// # Safety
/// The serialized recovery owner is on the main thread. The engine owns
/// the manager, fixed worker array, ModelLoader and handles through restore.
pub(super) unsafe fn acquire_io_dequeue_barrier(wait_limit_ms: u32) -> Option<IoDequeueBarrier> {
    let start = if wait_limit_ms == 0 {
        0
    } else {
        winapi::get_tick_count()
    };
    let mut remaining = wait_limit_ms;
    loop {
        match unsafe { try_acquire() } {
            Ok(guard) => return Some(guard),
            Err(Refusal::Nested) => return None,
            Err(Refusal::Invalid) => {
                LAYOUT_FAILURES.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Err(Refusal::Busy) if wait_limit_ms == 0 => return None,
            Err(Refusal::Busy) => {
                if remaining == 0 || winapi::get_tick_count().wrapping_sub(start) >= wait_limit_ms {
                    TIMEOUTS.fetch_add(1, Ordering::Relaxed);
                    return None;
                }
                remaining -= 1;
                winapi::sleep(1);
            }
        }
    }
}

unsafe fn try_acquire() -> Result<IoDequeueBarrier, Refusal> {
    let manager = unsafe { *(io_address(addr::IO_MANAGER_SINGLETON) as *const *mut u8) };
    if manager.is_null() || unsafe { manager.add(addr::IO_STOPPING).read_volatile() } != 0 {
        return Err(Refusal::Invalid);
    }
    // The paired native sleep/wake routines use aligned interlocked LONGs.
    let depth = unsafe { &*manager.add(addr::IO_PAUSE_DEPTH).cast::<AtomicU32>() };
    let paused = unsafe { &*manager.add(addr::IO_PAUSED_WORKERS).cast::<AtomicU32>() };
    let lock = unsafe {
        manager
            .add(addr::IO_DEQUEUE_LOCK_OFFSET)
            .cast::<AtomicU32>()
    };
    let tid = winapi::get_current_thread_id();
    if unsafe { (*lock).load(Ordering::Acquire) } == tid || depth.load(Ordering::Acquire) != 0 {
        return Err(Refusal::Nested);
    }
    if paused.load(Ordering::Acquire) != 0 {
        return Err(Refusal::Busy);
    }

    let count = unsafe {
        manager
            .add(addr::IO_THREAD_COUNT_OFFSET)
            .cast::<usize>()
            .read()
    };
    let workers = unsafe {
        manager
            .add(addr::IO_THREAD_ARRAY_OFFSET)
            .cast::<*mut *mut u8>()
            .read()
    };
    if !(1..=8).contains(&count) || workers.is_null() {
        return Err(Refusal::Invalid);
    }
    let loader = unsafe { *(io_address(addr::MODEL_LOADER) as *const *mut u8) };
    let clone = if loader.is_null() {
        std::ptr::null_mut()
    } else {
        unsafe {
            loader
                .add(addr::MODEL_LOADER_CLONE)
                .cast::<*mut u8>()
                .read()
        }
    };
    let pause_cb = unsafe { manager.add(addr::IO_PAUSE_CALLBACK).cast::<usize>().read() };
    let resume_cb = unsafe { manager.add(addr::IO_RESUME_CALLBACK).cast::<usize>().read() };
    let expected = if clone.is_null() {
        (0, 0)
    } else {
        (
            io_address(addr::CLONE_PAUSE),
            io_address(addr::CLONE_RESUME),
        )
    };
    if (pause_cb, resume_cb) != expected {
        return Err(Refusal::Invalid);
    }

    let mut tokens: [Option<Reservation>; 9] = [const { None }; 9];
    for (index, slot) in tokens[..count].iter_mut().enumerate() {
        let worker = unsafe { workers.add(index).read() };
        if worker.is_null()
            || unsafe { worker.add(addr::BST_MANAGER).cast::<*mut u8>().read() } != manager
        {
            return Err(Refusal::Invalid);
        }
        *slot = Some(unsafe { reserve(worker, tid)? });
    }
    if !clone.is_null() {
        tokens[count] = Some(unsafe { reserve(clone, tid)? });
    }

    let section = unsafe {
        BorrowedCriticalSection::from_raw(io_address(addr::HAVOK_UPDATE_SECTION) as *mut c_void)
    }
    .map_err(|_| Refusal::Invalid)?;
    let havok = section.try_enter().ok_or(Refusal::Busy)?;
    let try_lock =
        unsafe { FnPtr::<TryLock>::from_address_unchecked(io_address(addr::SPIN_LOCK_TRY)) }
            .as_fn();
    if unsafe { try_lock(lock.cast()) } == 0 {
        return Err(Refusal::Busy);
    }
    let dequeue = DequeueLock(lock.cast());

    // Commit only after every fallible acquisition. This is the outer
    // 0xC3E750 pause, with successful zero-time waits replacing 0x4424F0.
    // Native BeginMemoryFree still clears 0x1202DF0 and increments depth
    // 1 -> 2, so it cannot wait on our tokens. End unwinds 2 -> 1.
    if paused.load(Ordering::Acquire) != 0
        || depth
            .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        return Err(Refusal::Busy);
    }
    for token in tokens.into_iter().flatten() {
        // Match 0x4424FA once per successful kernel wait. From here the
        // native resume owns this token, including the optional clone.
        unsafe { (*token.count).fetch_sub(1, Ordering::AcqRel) };
        std::mem::forget(token);
    }
    paused.fetch_add(count as u32, Ordering::Release);
    // Native resume is hooked. Account for the outer pause as well as the
    // nested Begin/End pair. Leave start wakes to resume so a suspended
    // stage-8 worker is not explicitly woken into the destruction interval.
    game_guard::mark_io_pause();
    Ok(IoDequeueBarrier {
        _dequeue: dequeue,
        _havok: havok,
        _pause: OuterPause(manager),
    })
}

// Stage 8 runs inside an iteration. Its native 0x866DE0 waits on START,
// which can stay empty indefinitely or wake on an unrelated submission.
// Give the main thread the same 1 ms retry window, then reacquire the
// iteration token before any task code can run. Never consume a queue wake.
pub(super) unsafe fn worker_retry_delay() -> bool {
    let manager = unsafe { *(io_address(addr::IO_MANAGER_SINGLETON) as *const *mut u8) };
    if !manager.is_null() {
        let count = unsafe {
            manager
                .add(addr::IO_THREAD_COUNT_OFFSET)
                .cast::<usize>()
                .read()
        };
        let workers = unsafe {
            manager
                .add(addr::IO_THREAD_ARRAY_OFFSET)
                .cast::<*mut *mut u8>()
                .read()
        };
        let tid = winapi::get_current_thread_id();
        let lock = unsafe {
            &*manager
                .add(addr::IO_DEQUEUE_LOCK_OFFSET)
                .cast::<AtomicU32>()
        };
        let havok = unsafe {
            BorrowedCriticalSection::from_raw(io_address(addr::HAVOK_UPDATE_SECTION) as *mut c_void)
        };
        // A worker inside GetNext must not wait for a pause owner that
        // needs the dequeue lock. It cannot admit cleanup while it owns Q.
        if (1..=8).contains(&count)
            && !workers.is_null()
            && lock.load(Ordering::Acquire) != tid
            && havok.is_ok_and(|section| section.current_thread_depth() == 0)
        {
            for index in 0..count {
                let worker = unsafe { workers.add(index).read() };
                if worker.is_null()
                    || unsafe { worker.add(addr::BST_THREAD_ID).cast::<u32>().read() } != tid
                {
                    continue;
                }
                return unsafe { yield_iteration(worker) };
            }
        }
    }
    winapi::sleep(1);
    true
}

unsafe fn yield_iteration(worker: *mut u8) -> bool {
    let raw = unsafe {
        worker
            .add(addr::BST_ITER_SEM_HANDLE_OFFSET)
            .cast::<*mut c_void>()
            .read()
    };
    let Ok(gate) = (unsafe { BorrowedHandle::from_raw(raw) }) else {
        return false;
    };
    let count = unsafe { &*worker.add(addr::BST_SEM_COUNT_OFFSET).cast::<AtomicU32>() };
    if winapi::release_semaphore(gate, 1).is_err() {
        return false;
    }
    count.fetch_add(1, Ordering::AcqRel);
    #[cfg(test)]
    while io_tests::HOLD_YIELD.load(Ordering::Acquire) != 0 {
        winapi::sleep(1);
    }
    winapi::sleep(1);
    // Only a real pause owner can delay reentry. The worker cannot time
    // out and continue into a task while destruction owns its token.
    if !matches!(
        winapi::wait_for_single_object(gate, u32::MAX),
        WaitResult::Signaled
    ) {
        return false;
    }
    count.fetch_sub(1, Ordering::AcqRel);
    true
}
