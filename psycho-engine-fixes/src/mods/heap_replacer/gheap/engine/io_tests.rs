//! Disposable i686 fixture for the retail pause/dequeue race. Observe
//! kernel waits in the private image and synchronize the stage-8 yield.
//! Never enter the game's executable entry point or run a game session.

use super::*;
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use libpsycho::os::windows::guarded_memory::ThreadLocalSlot;
use std::{cell::Cell, mem::transmute, sync::atomic::AtomicUsize, time::Duration};

thread_local! {
    pub(super) static DELTA: Cell<usize> = const { Cell::new(0) };
}

// The supervisor holds the supplemental worker immediately after it
// yields its gate, without changing the wait or handing out a foreign token.
pub(super) static HOLD_YIELD: AtomicU32 = AtomicU32::new(0);

static GATE: AtomicUsize = AtomicUsize::new(0);
static POLL: AtomicU32 = AtomicU32::new(u32::MAX);
static MAIN: AtomicU32 = AtomicU32::new(0);
static MAIN_WAIT: AtomicU32 = AtomicU32::new(0);
static SPINS: AtomicU32 = AtomicU32::new(0);

// Capture the watchdog's actual output in this isolated test process.
struct Reports(std::sync::Mutex<Vec<String>>);
static REPORTS: Reports = Reports(std::sync::Mutex::new(Vec::new()));

impl log::Log for Reports {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }
    fn log(&self, record: &log::Record<'_>) {
        self.0.lock().unwrap().push(record.args().to_string());
    }
    fn flush(&self) {}
}

fn check_stale_frame_report(manager: usize) {
    use crate::mods::heap_replacer::gheap::watchdog;

    log::set_logger(&REPORTS).unwrap();
    log::set_max_level(log::LevelFilter::Warn);
    watchdog::replay_stale_poll();
    let output = REPORTS.0.lock().unwrap();
    assert_eq!(
        output
            .iter()
            .filter(|line| line.contains("load_depth=0") && line.contains("loading=false"))
            .count(),
        1,
        "{output:?}"
    );
    let owner = winapi::get_current_thread_id();
    assert!(
        output.iter().any(
            |line| line.contains(&format!("[HANG_LOAD] manager=0x{manager:08X}"))
                && line.contains(&format!("dequeue_tid={owner} paused_workers=1"))
        ),
        "missing native queue state: {output:?}"
    );
}

unsafe extern "system" fn observe_wait(handle: *mut c_void, timeout: u32) -> u32 {
    let gate = GATE.load(Ordering::Acquire) == handle as usize;
    let main = winapi::get_current_thread_id() == MAIN.load(Ordering::Acquire);
    if main && gate && timeout == u32::MAX {
        MAIN_WAIT.store(1, Ordering::Release);
    }
    let Ok(sem) = (unsafe { BorrowedHandle::from_raw(handle) }) else {
        return u32::MAX;
    };
    let status = match winapi::wait_for_single_object(sem, timeout) {
        WaitResult::Signaled => 0,
        WaitResult::Timeout => 0x102,
        WaitResult::Abandoned => 0x80,
        WaitResult::Failed(_) => u32::MAX,
    };
    if gate && !main && timeout == 0 {
        POLL.store(status, Ordering::Release);
    }
    if main && gate {
        MAIN_WAIT.store(0, Ordering::Release);
    }
    status
}

unsafe extern "system" fn observe_sleep(ms: u32) {
    if winapi::get_current_thread_id() != MAIN.load(Ordering::Acquire) {
        SPINS.fetch_add(1, Ordering::Relaxed);
    }
    winapi::sleep(ms);
}

#[test]
#[ignore = "requires the verified retail PE and an isolated Wine test process"]
fn retail_pause_dequeue_progress() {
    const CHILD: &str = "PSYCHO_PAUSE_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["retail_pause_dequeue_progress", "--ignored", "--nocapture"])
            .env(CHILD, "1")
            .spawn()
            .unwrap();
        for _ in 0..1000 {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "retail pause fixture failed: {status}");
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        panic!("fixture timeout without a confirmed cycle");
    }

    let image = NativeImage::load();
    DELTA.set((image.address(0x400000) as usize).wrapping_sub(0x400000));
    MAIN.store(winapi::get_current_thread_id(), Ordering::Release);
    // Both calls are FF 15 [relocated kernel IAT slot]. Observe the
    // worker's real zero-wait result and the spin lock's backoff.
    for (site, observer) in [
        (0xc41169, observe_wait as *const ()),
        (0x40fca7, observe_sleep as *const ()),
    ] {
        unsafe {
            let call = image.address(site).cast::<u8>();
            assert_eq!(std::slice::from_raw_parts(call, 2), [0xff, 0x15]);
            let iat = call.add(2).cast::<*mut *const ()>().read_unaligned();
            iat.write(observer);
        }
    }
    type Section = unsafe extern "fastcall" fn(*mut c_void);
    let init: Section = unsafe { transmute(image.address(0x44fae0)) };
    let destroy: Section = unsafe { transmute(image.address(0x44fb00)) };
    unsafe { init(image.address(addr::HAVOK_UPDATE_SECTION)) };
    let slot = ThreadLocalSlot::allocate().unwrap();
    let tls = [0, slot.index()];
    let buckets = [0usize; 10];
    // IOManager allocates 120 counters separately from the map heads.
    let counts = [0u32; 120];
    let mut manager = [0usize; 0x84 / 4];
    let mut worker = [0usize; 0x34 / 4];
    let start = winapi::create_semaphore(0, i32::MAX).unwrap();
    let gate = winapi::create_semaphore(1, 1).unwrap();
    let manager_ptr = manager.as_mut_ptr() as usize;
    let thread = worker.as_mut_ptr() as usize;
    let workers = [thread];
    worker[0] = image.address(0x10c1740) as usize;
    worker[4] = start.as_ptr() as usize;
    worker[5] = i32::MAX as usize;
    worker[6] = 1;
    worker[7] = gate.as_ptr() as usize;
    worker[8] = 1;
    worker[12] = manager_ptr;
    manager[0] = image.address(0x10c1604) as usize;
    manager[2] = buckets.len();
    manager[3] = buckets.as_ptr() as usize;
    manager[5] = tls.as_ptr() as usize;
    manager[0x4c / 4] = 1;
    manager[0x50 / 4] = workers.as_ptr() as usize;
    manager[0x54 / 4] = counts.as_ptr() as usize;
    GATE.store(worker[7], Ordering::Release);
    type WorkerMethod = unsafe extern "fastcall" fn(usize);
    unsafe {
        image
            .address(addr::IO_MANAGER_SINGLETON)
            .cast::<usize>()
            .write(manager_ptr);
        image.address(addr::MODEL_LOADER).cast::<usize>().write(0);
        let update: WorkerMethod = transmute(image.address(0xc410b0));
        let start_worker: WorkerMethod = transmute(image.address(0x442600));
        let pause: WorkerMethod = transmute(image.address(0xc3e310));
        let resume: WorkerMethod = transmute(image.address(0xc3e340));
        let (ready, launched) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        let worker_thread = std::thread::spawn(move || {
            // Native GetNext fetches the per-thread iterator and publishes
            // three hazard pointers while traversing the empty bucket heads.
            let mut hazards = [0usize; 3];
            let mut iterator = [
                manager_ptr,
                hazards.as_mut_ptr() as usize,
                hazards.as_mut_ptr().add(1) as usize,
                hazards.as_mut_ptr().add(2) as usize,
                0,
                0,
            ];
            slot.set(iterator.as_mut_ptr().cast()).unwrap();
            ready.send(winapi::get_current_thread_id()).unwrap();
            wait.recv().unwrap();
            update(thread);
            slot.set(std::ptr::null_mut()).unwrap();
        });
        worker[2] = launched.recv().unwrap() as usize;
        assert_ne!(worker[2], 0);
        // A nested external pause cannot transfer ownership to us.
        pause(manager_ptr);
        assert!(acquire_io_dequeue_barrier(0).is_none());
        refused_native_check(&image);
        assert_eq!(&manager[17..19], &[1, 1]);
        resume(manager_ptr);
        let barrier = acquire_io_dequeue_barrier(0).expect("idle manager");
        assert_eq!(manager[8], MAIN.load(Ordering::Acquire) as usize);
        go.send(()).unwrap();
        start_worker(thread);
        while POLL.load(Ordering::Acquire) == u32::MAX {
            winapi::sleep(1);
        }
        // Finish exactly this scan. The worker checks stopping at the next
        // outer iteration, after it has returned its iteration semaphore.
        (manager_ptr as *mut u8).add(0x40).write_volatile(1);
        if POLL.load(Ordering::Acquire) == 0 {
            std::thread::spawn(move || {
                while MAIN_WAIT.load(Ordering::Acquire) == 0 {
                    winapi::sleep(1);
                }
                let spins = SPINS.load(Ordering::Acquire);
                winapi::sleep(100);
                if MAIN_WAIT.load(Ordering::Acquire) != 0 && SPINS.load(Ordering::Acquire) > spins {
                    eprintln!(
                        "cycle: main owns +20, waiting on +1C, worker acquired +1C and continues retail GetNext lock backoff"
                    );
                    std::process::exit(91);
                }
            });
        }
        pause(manager_ptr);
        assert_eq!(manager[0x44 / 4], 1);
        assert_eq!(POLL.load(Ordering::Acquire), 0x102);
        assert_eq!(manager[8], MAIN.load(Ordering::Acquire) as usize);
        check_stale_frame_report(manager_ptr);
        resume(manager_ptr);
        drop(barrier);
        worker_thread.join().unwrap();
        assert_eq!(&manager[8..10], &[0, 0]);
        assert_eq!(&manager[0x44 / 4..0x4c / 4], &[0, 0]);
        let sem = BorrowedHandle::from_raw(gate.as_ptr()).unwrap();
        assert!(matches!(
            winapi::wait_for_single_object(sem, 0),
            WaitResult::Signaled
        ));
        winapi::release_semaphore(sem, 1).unwrap();
    }
    unsafe { two_workers_and_clone(&image) };
    unsafe { destroy(image.address(addr::HAVOK_UPDATE_SECTION)) };
    winapi::close_handle(gate).unwrap();
    winapi::close_handle(start).unwrap();
}

// Execute CheckMemoryLevel with its real recursive section and stage
// dispatcher. A pre-existing native pause prevents all destruction.
unsafe fn refused_native_check(image: &NativeImage) {
    use crate::mods::heap_replacer::{
        game_heap::HEAP_SINGLETON,
        gheap::{engine::memory_check, hooks, statics},
    };
    use libpsycho::os::windows::hook::transaction::ModificationTransaction;
    unsafe {
        let init: Method = transmute(image.address(0x44fae0));
        let destroy: Method = transmute(image.address(0x44fb00));
        let check: unsafe extern "thiscall" fn(*mut c_void, u32) =
            transmute(image.address(0x878080));
        let mut manager = [0usize; 5 + 6];
        let section = manager.as_mut_ptr().add(5).cast();
        init(section);
        super::super::set_main_thread_id();
        statics::OOM_STAGE_EXEC_HOOK
            .init(
                "fixture_stage",
                image.address(addr::OOM_STAGE_EXEC),
                hooks::hook_oom_stage_exec,
            )
            .unwrap();
        let mut transaction = ModificationTransaction::new();
        transaction
            .enable_inline(&statics::OOM_STAGE_EXEC_HOOK)
            .unwrap();
        memory_check::prepare(DELTA.get()).unwrap();
        memory_check::enable(&mut transaction).unwrap();
        let signal = image.address(addr::HEAP_COMPACT_TRIGGER).cast::<u32>();
        signal.write(6);
        for idle in [1, 0] {
            check(manager.as_mut_ptr().cast(), idle);
            assert_eq!(signal.read_volatile(), 6, "refused native stages lost");
        }
        memory_check::verify_reset(image.address(HEAP_SINGLETON));
        let mut allow = 0;
        let next = hooks::hook_oom_stage_exec(
            image.address(HEAP_SINGLETON),
            std::ptr::null_mut(),
            5,
            &mut allow,
        );
        assert_eq!((next, allow, signal.read_volatile()), (6, 1, 6));
        drop(transaction);
        destroy(section);
    }
}

// Exercise a real stage-8 handoff on the supplemental worker. A queued
// submission can wake its start semaphore even while the pause is held.
unsafe fn two_workers_and_clone(image: &NativeImage) {
    let mut manager = [0usize; 0x84 / 4];
    let mut loader = [0usize; 0x2c / 4];
    let mut threads = [[0usize; 0x34 / 4]; 3];
    let mut handles = Vec::new();
    let mut workers = [0usize; 3];
    let ptr = manager.as_mut_ptr() as usize;
    for (index, thread) in threads.iter_mut().enumerate() {
        let start = winapi::create_semaphore(0, i32::MAX).unwrap();
        let gate = winapi::create_semaphore(1, 1).unwrap();
        thread[4] = start.as_ptr() as usize;
        thread[5] = i32::MAX as usize;
        thread[6] = 1;
        thread[7] = gate.as_ptr() as usize;
        thread[8] = 1;
        thread[12] = ptr;
        workers[index] = thread.as_mut_ptr() as usize;
        handles.extend([start, gate]);
    }
    manager[0x4c / 4] = 2;
    manager[0x50 / 4] = workers.as_ptr() as usize;
    manager[0x7c / 4] = image.address(addr::CLONE_PAUSE) as usize;
    manager[0x80 / 4] = image.address(addr::CLONE_RESUME) as usize;
    loader[0x28 / 4] = workers[2];
    let delta = DELTA.get();
    let (ready, ids) = std::sync::mpsc::channel();
    let (taken, started) = std::sync::mpsc::channel();
    let (resumed, progress) = std::sync::mpsc::channel();
    let (finish, done) = std::sync::mpsc::channel();
    unsafe {
        image
            .address(addr::IO_MANAGER_SINGLETON)
            .cast::<usize>()
            .write(ptr);
        image
            .address(addr::MODEL_LOADER)
            .cast::<usize>()
            .write(loader.as_mut_ptr() as usize);
        let take: Method = transmute(image.address(0x442510));
        let give: Method = transmute(image.address(0x442530));
        let wake: Method = transmute(image.address(0x442600));
        let pause: Method = transmute(image.address(0xc3e310));
        let resume: Method = transmute(image.address(0xc3e340));
        let try_lock: TryLock = transmute(image.address(addr::SPIN_LOCK_TRY));
        let unlock: Method = transmute(image.address(addr::SPIN_LOCK_RELEASE));
        let havok =
            BorrowedCriticalSection::from_raw(image.address(addr::HAVOK_UPDATE_SECTION)).unwrap();
        std::thread::scope(|scope| {
            let mut parked = Vec::new();
            for index in [0, 2] {
                let ready = ready.clone();
                parked.push(scope.spawn(move || {
                    ready
                        .send((index, winapi::get_current_thread_id()))
                        .unwrap();
                    std::thread::park();
                }));
            }
            let (go, wait) = std::sync::mpsc::channel();
            let supplemental = workers[1];
            let heap =
                image.address(crate::mods::heap_replacer::game_heap::HEAP_SINGLETON) as usize;
            let counter = super::super::retry_counter();
            counter.write(0);
            let task = scope.spawn(move || {
                DELTA.set(delta);
                ready.send((1, winapi::get_current_thread_id())).unwrap();
                wait.recv().unwrap();
                let lock = (ptr as *mut u8).add(addr::IO_DEQUEUE_LOCK_OFFSET).cast();
                take(supplemental as *mut c_void);
                assert_ne!(try_lock(lock), 0);
                taken.send(()).unwrap();
                let mut stop = 0;
                let stage = crate::mods::heap_replacer::gheap::hooks::hook_oom_stage_exec;
                assert_eq!(
                    stage(heap as *mut c_void, std::ptr::null_mut(), 8, &mut stop),
                    8
                );
                assert_eq!(stop, 0);
                unlock(lock);
                give(supplemental as *mut c_void);
                resumed.send(()).unwrap();
                wait.recv().unwrap();
                take(supplemental as *mut c_void);
                taken.send(()).unwrap();
                assert_eq!(
                    stage(heap as *mut c_void, std::ptr::null_mut(), 8, &mut stop),
                    8
                );
                assert_eq!(stop, 0);
                resumed.send(()).unwrap();
                done.recv().unwrap();
                give(supplemental as *mut c_void);
            });
            for _ in 0..3 {
                let (index, tid) = ids.recv().unwrap();
                threads[index][2] = tid as usize;
            }
            // Contention must never block preventive cleanup. Exercise the native
            // lock both recursively and with a different owner.
            let lock = ptr + addr::IO_DEQUEUE_LOCK_OFFSET;
            assert_ne!(try_lock(lock as *mut c_void), 0);
            assert!(acquire_io_dequeue_barrier(0).is_none());
            assert_eq!(manager[9], 1);
            unlock(lock as *mut c_void);
            for physics in [false, true] {
                let (signal, wait) = std::sync::mpsc::channel();
                let section = image.address(addr::HAVOK_UPDATE_SECTION) as usize;
                let owner = scope.spawn(move || {
                    let guard = if physics {
                        Some(
                            BorrowedCriticalSection::from_raw(section as *mut c_void)
                                .unwrap()
                                .enter(),
                        )
                    } else {
                        assert_ne!(try_lock(lock as *mut c_void), 0);
                        None
                    };
                    signal.send(()).unwrap();
                    std::thread::park();
                    if guard.is_none() {
                        unlock(lock as *mut c_void);
                    }
                });
                wait.recv().unwrap();
                assert!(acquire_io_dequeue_barrier(0).is_none());
                owner.thread().unpark();
                owner.join().unwrap();
                assert_eq!(havok.current_thread_depth(), 0);
            }
            // Busy last gate must roll back both earlier reservations.
            take(workers[2] as *mut c_void);
            assert!(acquire_io_dequeue_barrier(0).is_none());
            give(workers[2] as *mut c_void);
            assert_eq!(havok.current_thread_depth(), 0);
            assert_eq!(&manager[8..10], &[0, 0]);
            assert_eq!(&manager[17..19], &[0, 0]);

            go.send(()).unwrap();
            started.recv().unwrap();
            // With no queued submission the worker must not need another
            // wake while still owning the dequeue lock.
            if progress.recv_timeout(Duration::from_secs(1)).is_err() {
                assert_eq!(manager[8], threads[1][2]);
                assert!(acquire_io_dequeue_barrier(0).is_none());
                eprintln!("stage 8 retained the dequeue lock while waiting for unrelated work");
                std::process::exit(93);
            }
            assert_eq!(counter.read_volatile(), 1);
            HOLD_YIELD.store(1, Ordering::Release);
            go.send(()).unwrap();
            let gate = BorrowedHandle::from_raw(handles[3].as_ptr()).unwrap();
            started.recv().unwrap();
            let barrier = acquire_io_dequeue_barrier(500).expect("stage 8 yielded");
            pause(ptr as *mut c_void);
            assert_eq!(havok.current_thread_depth(), 1);
            assert_eq!(&manager[17..19], &[2, 2]);
            assert!(acquire_io_dequeue_barrier(0).is_none());
            for handle in handles.iter().skip(1).step_by(2) {
                assert!(matches!(
                    winapi::wait_for_single_object(
                        BorrowedHandle::from_raw(handle.as_ptr()).unwrap(),
                        0
                    ),
                    WaitResult::Timeout
                ));
            }
            // Retail stage 0 resets the count unconditionally. Exercise
            // its non-main branch to exclude renderer and scene calls.
            let mut os = [0u32; 5];
            os[4] = threads[1][2] as u32;
            let os_ptr = image.address(addr::TES_OBJECT).cast::<*mut u32>();
            let previous = os_ptr.replace(os.as_mut_ptr());
            let stage: crate::mods::heap_replacer::gheap::types::OomStageExecFn =
                transmute(image.address(addr::OOM_STAGE_EXEC));
            let mut allow = 0;
            assert_eq!(
                stage(heap as *mut c_void, std::ptr::null_mut(), 0, &mut allow),
                1
            );
            os_ptr.write(previous);
            assert_eq!(allow, 1);
            assert_eq!(counter.read_volatile(), 0);
            HOLD_YIELD.store(0, Ordering::Release);
            wake(supplemental as *mut c_void);
            if progress.recv_timeout(Duration::from_millis(100)).is_ok() {
                eprintln!("worker escaped while cleanup still owns its iteration token");
                std::process::exit(92);
            }
            resume(ptr as *mut c_void);
            drop(barrier);
            progress.recv_timeout(Duration::from_secs(1)).unwrap();
            assert!(matches!(
                winapi::wait_for_single_object(gate, 0),
                WaitResult::Timeout
            ));
            finish.send(()).unwrap();
            task.join().unwrap();
            let after_retry = counter.read_volatile();
            // The submission wake survives stage 8 and is available for
            // the next native outer iteration.
            assert!(matches!(
                winapi::wait_for_single_object(
                    BorrowedHandle::from_raw(handles[2].as_ptr()).unwrap(),
                    0
                ),
                WaitResult::Signaled
            ));
            assert_eq!(threads[1][6], 1);
            for parked in parked {
                parked.thread().unpark();
            }
            assert_eq!(after_retry, 0, "worker overwrote the native stage-0 reset");
            assert_eq!(havok.current_thread_depth(), 0);
            assert_eq!(&manager[8..10], &[0, 0]);
            assert_eq!(&manager[17..19], &[0, 0]);
            for handle in handles.iter().skip(1).step_by(2) {
                let sem = BorrowedHandle::from_raw(handle.as_ptr()).unwrap();
                assert!(matches!(
                    winapi::wait_for_single_object(sem, 0),
                    WaitResult::Signaled
                ));
                winapi::release_semaphore(sem, 1).unwrap();
            }
        });
    }
    for handle in handles {
        winapi::close_handle(handle).unwrap();
    }
}
