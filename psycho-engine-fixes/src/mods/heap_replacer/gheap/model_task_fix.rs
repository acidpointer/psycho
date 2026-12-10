//! Guard for the model-loader LockFreeStringMap task destructor.
//!
//! Stress testing found FUN_00446B50 dispatching task vtable slot +0x1c
//! to FUN_00449A50 after the target object was already freed. The object
//! was an 80-byte gheap pool cell whose LockFreeStringMap holder field
//! at +0x14 contained 1, so the vanilla destructor called
//! FUN_00559450(1) and faulted reading address 1.
//!
//! The guard reads free-cell metadata and the vtable under the same pool lock.
//! Normal live destructors still run through vanilla. The native caller owns
//! the identity passed to the hook.

use std::sync::atomic::{AtomicU64, Ordering};

use libc::c_void;

use super::{pool, statics};

const MODEL_TASK_VTABLE: usize = 0x0101_7138;
const MODEL_TASK_DTOR_VTABLE: usize = 0x0101_72DC;
const MODEL_TASK_POOL_SIZE: u32 = 80;

static STALE_MODEL_TASK_DTORS: AtomicU64 = AtomicU64::new(0);

pub unsafe extern "thiscall" fn hook_model_task_dtor(this: *mut c_void, flags: u32) -> *mut c_void {
    // Native destructor callers supply the pointer to an initialized task.
    if unsafe { is_stale_model_task(this) } {
        log_skip(this, flags);
        return this;
    }

    match statics::MODEL_TASK_DTOR_HOOK.original() {
        Ok(original) => unsafe { original(this, flags) },
        Err(e) => {
            log::error!(
                "[MODEL_TASK] FUN_00449A50 original trampoline missing: {:?}",
                e
            );
            this
        }
    }
}

unsafe fn is_stale_model_task(this: *mut c_void) -> bool {
    matches!(
        unsafe { pool::free_cell_first_word(this, MODEL_TASK_POOL_SIZE) },
        Some(MODEL_TASK_VTABLE | MODEL_TASK_DTOR_VTABLE)
    )
}

fn log_skip(this: *mut c_void, flags: u32) {
    let n = STALE_MODEL_TASK_DTORS.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        log::warn!(
            "[MODEL_TASK] skipped stale LockFreeStringMap<Model*> destructor total={} this=0x{:08x} flags=0x{:x} state=free",
            n,
            this as usize,
            flags,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_model_task_classification_excludes_pool_reuse() {
        super::super::vanilla_large_heap::disable_default_tail_for_tests();
        assert!(pool::init());
        let ptr = pool::alloc(MODEL_TASK_POOL_SIZE as usize);
        assert!(!ptr.is_null());
        unsafe { ptr.cast::<usize>().write_unaligned(MODEL_TASK_VTABLE) };
        assert!(!unsafe { is_stale_model_task(ptr) });
        assert!(pool::free(ptr));

        pool::model_task_read_test::schedule_reuse(ptr);
        let stale = unsafe { is_stale_model_task(ptr) };
        let cell = pool::ptr_info(ptr).expect("model-task cell");
        if !cell.is_free {
            assert!(pool::free(ptr));
        }
        assert!(stale, "a reused cell changed the stale destructor decision");
        assert!(cell.is_free);
    }
}
