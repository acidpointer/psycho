//! Worker phase observations for the stale heartbeat. Each worker is the
//! sole writer of its two slots. Only the watchdog reads engine memory,
//! using guarded copies. Observations never decide task ownership or progress.

use libpsycho::os::windows::guarded_memory::read_current_process_memory;
use std::{
    ffi::c_void,
    fmt,
    sync::atomic::{AtomicUsize, Ordering},
};

/// One writer per worker. Keep their stores on separate cache lines.
#[repr(align(64))]
pub(super) struct Tasks {
    run: AtomicUsize,
    finish: AtomicUsize,
}

impl Tasks {
    /// Start without an active invocation.
    pub(super) const fn new() -> Self {
        Self {
            run: AtomicUsize::new(0),
            finish: AtomicUsize::new(0),
        }
    }

    /// Observe a run invocation while the worker owns its task reference.
    pub(super) fn run(&self, task: *mut c_void, call: impl FnOnce()) {
        observe(&self.run, task, call);
    }

    /// Observe finish, including the native queue removal.
    pub(super) fn finish(&self, task: *mut c_void, call: impl FnOnce()) {
        observe(&self.finish, task, call);
    }
}

// The native worker holds its reference across both calls and releases
// it at 0xC412A4. Publish only a numeric address during the call. Restore
// an enclosing invocation if the same worker enters the phase recursively.
fn observe(slot: &AtomicUsize, task: *mut c_void, call: impl FnOnce()) {
    let outer = slot.load(Ordering::Relaxed);
    slot.store(task as usize, Ordering::Release);
    call();
    slot.store(outer, Ordering::Release);
}

fn word(address: usize) -> Option<usize> {
    let mut bytes = [0; 4];
    read_current_process_memory(address, &mut bytes).ok()?;
    Some(usize::from_le_bytes(bytes))
}

impl fmt::Display for Tasks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut empty = true;
        for (phase, slot, offset) in [("run", &self.run, 4), ("finish", &self.finish, 8)] {
            let task = slot.load(Ordering::Acquire);
            if task == 0 {
                continue;
            }
            if !empty {
                f.write_str(",")?;
            }
            empty = false;
            // 0xC3FC80 and 0xC3FCA0 use vtable +4 and +8. Sampling
            // cannot pin the object. Discard changes across copies.
            let table = word(task);
            let entry = table
                .filter(|&v| v != 0)
                .and_then(|v| v.checked_add(offset))
                .and_then(word);
            if word(task) != table || slot.load(Ordering::Acquire) != task {
                write!(f, "{phase}:changed")?;
            } else if let (Some(table), Some(entry)) = (table, entry) {
                write!(f, "{phase}:0x{task:08X}/0x{table:08X}/0x{entry:08X}")?;
            } else {
                write!(f, "{phase}:0x{task:08X}/unreadable")?;
            }
        }
        if empty { f.write_str("none") } else { Ok(()) }
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires the verified retail PE and an isolated Wine test process"]
fn retail_exterior_task_report() {
    use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
    use std::{mem::transmute, ptr};

    let image = NativeImage::load();
    // Use the real ExteriorCellLoaderTask constructor to establish the
    // concrete dispatch table. This test only observes the task. No game
    // world is present, so it never requests cell loading or attachment.
    type Construct =
        unsafe extern "thiscall" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
    type Destroy = unsafe extern "thiscall" fn(*mut c_void);
    let construct: Construct = unsafe { transmute(image.address(0x527c00)) };
    let destroy: Destroy = unsafe { transmute(image.address(0x527c70)) };
    let mut storage = [0u64; 4];
    // The two arguments are stored verbatim. The non-deleting destructor
    // accepts a null payload through the null-free path at 0xAA4069.
    let task = unsafe {
        construct(
            storage.as_mut_ptr().cast(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    let table = image.address(0x102d028) as usize;
    let tasks = Tasks::new();
    for (phase, entry) in [("run", 0x527cb0), ("finish", 0x527ce0)] {
        let report = std::thread::scope(|scope| {
            let mut report = String::new();
            let sample = || report = scope.spawn(|| tasks.to_string()).join().unwrap();
            if phase == "run" {
                tasks.run(task, sample);
            } else {
                tasks.finish(task, sample);
            }
            report
        });
        assert_eq!(
            report,
            format!(
                "{phase}:0x{:08X}/0x{table:08X}/0x{:08X}",
                task as usize,
                image.address(entry) as usize
            )
        );
        assert_eq!(tasks.to_string(), "none");
    }
    unsafe { destroy(task) };
}
