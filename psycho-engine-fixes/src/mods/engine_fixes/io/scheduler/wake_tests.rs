//! Run the retail worker start methods against real kernel semaphores.
//! Only the private image is instrumented, never a running game.

use super::*;
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use libpsycho::os::windows::winapi::{self, WaitResult};
use std::{mem::transmute, thread, time::Instant};

type WorkerMethod = unsafe extern "thiscall" fn(usize);

static HOLD: AtomicBool = AtomicBool::new(false);
static RELEASED: AtomicBool = AtomicBool::new(false);
static NATIVE_RELEASES: AtomicU32 = AtomicU32::new(0);

// Deschedule the first sender after the real kernel release, before
// BSSemaphore::Signal can increment the native shadow count.
unsafe extern "system" fn observe_release(handle: *mut c_void, count: i32, prev: *mut i32) -> i32 {
    let Ok(sem) = (unsafe { BorrowedHandle::from_raw(handle) }) else {
        return 0;
    };
    if !prev.is_null() || winapi::release_semaphore(sem, count).is_err() {
        return 0;
    }
    NATIVE_RELEASES.fetch_add(1, Ordering::Relaxed);
    after_release();
    1
}

pub(super) fn after_release() {
    if !RELEASED.swap(true, Ordering::AcqRel) {
        while HOLD.load(Ordering::Acquire) {
            thread::yield_now();
        }
    }
}

#[test]
#[ignore = "requires the verified retail PE and an isolated Wine test process"]
fn retail_worker_start_notifications() {
    let _lock = WORKER_TEST.lock();
    let image = NativeImage::load();
    unsafe {
        prepare_start_signal((image.address(NATIVE_WAKE) as usize).wrapping_sub(NATIVE_WAKE))
            .unwrap()
    };
    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&START_SIGNAL).unwrap();
    // FF 15 [relocated ReleaseSemaphore import]. Both worker methods
    // are zero-argument thiscalls with the worker in ECX.
    let (wake, wait): (WorkerMethod, WorkerMethod) = unsafe {
        let site = image.address(0x442562).cast::<u8>();
        assert_eq!(std::slice::from_raw_parts(site, 2), [0xff, 0x15]);
        let import = site.add(2).cast::<*mut *const ()>().read_unaligned();
        import.write(observe_release as *const ());
        (
            transmute(image.address(NATIVE_WAKE)),
            transmute(image.address(0x4424c0)),
        )
    };
    let pause: WorkerMethod = unsafe { transmute(image.address(0x446f70)) };
    let resume: WorkerMethod = unsafe { transmute(image.address(0x446ff0)) };
    for slot in [&PRIMARY_WORKER, &SUPPLEMENTAL_WORKER] {
        for (consume_first, transition) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let start = winapi::create_semaphore(0, i32::MAX).unwrap();
            let gate = winapi::create_semaphore(1, 1).unwrap();
            let mut worker = [0usize; 0x34 / 4];
            worker[4] = start.as_ptr() as usize;
            worker[5] = i32::MAX as usize;
            worker[6] = 1;
            worker[7] = gate.as_ptr() as usize;
            worker[8] = 1;
            let receiver = worker.as_mut_ptr() as usize;
            slot.store(receiver, Ordering::Release);
            RELEASED.store(false, Ordering::Release);
            HOLD.store(true, Ordering::Release);
            let sender = thread::spawn(move || unsafe { wake(receiver) });
            let deadline = Instant::now() + std::time::Duration::from_secs(3);
            while !RELEASED.load(Ordering::Acquire) && !sender.is_finished() {
                if Instant::now() > deadline {
                    HOLD.store(false, Ordering::Release);
                    sender.join().unwrap();
                    panic!("first sender stalled");
                }
                thread::yield_now();
            }
            assert!(
                RELEASED.load(Ordering::Acquire),
                "first sender failed to release"
            );
            // When the worker consumed the first token it needs a fresh
            // wake. Otherwise the outstanding token must cover both calls.
            if consume_first {
                unsafe { wait(receiver) };
            }
            let between = worker[3] as i32;
            if transition {
                // Both native methods signal start. They must also take
                // and return the separate binary iteration gate exactly once.
                unsafe { pause(receiver) };
                unsafe { resume(receiver) };
            } else {
                unsafe { wake(receiver) };
            }
            HOLD.store(false, Ordering::Release);
            sender.join().unwrap();
            slot.store(0, Ordering::Release);
            let sem = unsafe { BorrowedHandle::from_raw(start.as_ptr()).unwrap() };
            let pending = winapi::wait_for_single_object(sem, 0);
            let excess = winapi::wait_for_single_object(sem, 0);
            winapi::close_handle(start).unwrap();
            let iteration = unsafe { BorrowedHandle::from_raw(gate.as_ptr()).unwrap() };
            let returned = winapi::wait_for_single_object(iteration, 0);
            winapi::close_handle(gate).unwrap();
            assert!(matches!(returned, WaitResult::Signaled));
            assert_eq!(worker[6], 1);
            assert!(
                matches!(pending, WaitResult::Signaled),
                "lost wake, shadow between sends {between}, final {}",
                worker[3]
            );
            assert!(
                matches!(excess, WaitResult::Timeout),
                "duplicate wake, shadow between sends {between}, final {}",
                worker[3]
            );
            assert_eq!(worker[3], 1);
        }
    }
    // A different worker still reaches the original native signal.
    let before = NATIVE_RELEASES.load(Ordering::Relaxed);
    let start = winapi::create_semaphore(0, i32::MAX).unwrap();
    let mut other = [0usize; 0x34 / 4];
    other[4] = start.as_ptr() as usize;
    other[5] = i32::MAX as usize;
    unsafe { wake(other.as_mut_ptr() as usize) };
    assert_eq!(NATIVE_RELEASES.load(Ordering::Relaxed), before + 1);
    assert_eq!(other[3], 1);
    winapi::close_handle(start).unwrap();
    assert_eq!(START_FAILURES.load(Ordering::Relaxed), 0);
}
