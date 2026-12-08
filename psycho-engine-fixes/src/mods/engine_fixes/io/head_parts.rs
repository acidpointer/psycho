//! Breaks the model-cache to head-part wait in native cleanup. The IO
//! transaction installs this before publishing two workers. Cleanup still
//! owns both native locks for every slot mutation and model eviction.

use std::ffi::c_void;

use libpsycho::{
    ffi::fnptr::FnPtr,
    os::windows::hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
};

use super::super::patching::verify_bytes;

const MODEL_LOADER_SLOT: usize = 0x011C_3B3C;
const ENTER_MODEL_CACHE: usize = 0x004A_AEF0;
const LEAVE_MODEL_CACHE: usize = 0x004A_AF10;
const ENTER_CRITICAL_SECTION: usize = 0x0045_38A0;
const LEAVE_CRITICAL_SECTION: usize = 0x0045_38C0;
const TRY_CRITICAL_SECTION: usize = 0x0044_B130;
const CLEANUP_HEAD_PART_ENTER: usize = 0x004A_AE8B;

type EnterCriticalSection = unsafe extern "thiscall" fn(*mut c_void, u32);
type LockOperation = unsafe extern "thiscall" fn(*mut c_void);
type TryCriticalSection = unsafe extern "thiscall" fn(*mut c_void) -> u8;

static HEAD_PART_ENTER: Rel32CallHookContainer<EnterCriticalSection> =
    Rel32CallHookContainer::new();

/// Installs the cleanup callsite as part of the quiescent parallel IO transaction.
pub(super) fn install(transaction: &mut ModificationTransaction) -> anyhow::Result<()> {
    unsafe {
        // Cleanup enters the current ModelLoader's map lock, then passes the
        // head-part critical section in ECX and a zero stack argument.
        verify_bytes(
            0x004A_AE79,
            &[
                0x8B, 0x0D, 0x3C, 0x3B, 0x1C, 0x01, 0xE8, 0x6C, 0x00, 0x00, 0x00, 0x6A, 0x00, 0xB9,
                0xF0, 0x5C, 0x1C, 0x01, 0xE8, 0x10, 0x8A, 0xFA, 0xFF,
            ],
        )?;
        // The native epilogue releases exactly one acquisition of each lock.
        verify_bytes(
            0x004A_AED7,
            &[
                0xB9, 0xF0, 0x5C, 0x1C, 0x01, 0xE8, 0xDF, 0x89, 0xFA, 0xFF, 0x8B, 0x0D, 0x3C, 0x3B,
                0x1C, 0x01, 0xE8, 0x24, 0x00, 0x00, 0x00,
            ],
        )?;
        // The native try wrapper takes ECX and returns success in AL.
        verify_bytes(
            TRY_CRITICAL_SECTION,
            &[
                0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08, 0x89, 0x4D, 0xF8, 0x8B, 0x45, 0xF8, 0x50, 0xFF,
                0x15, 0xB0, 0xF1, 0xFD, 0x00, 0xF7, 0xD8, 0x1B, 0xC0, 0xF7, 0xD8, 0x88, 0x45, 0xFF,
                0x8A, 0x45, 0xFF, 0x8B, 0xE5, 0x5D, 0xC3,
            ],
        )?;
        HEAD_PART_ENTER.init(
            "io_head_part_cleanup_enter",
            CLEANUP_HEAD_PART_ENTER as *mut c_void,
            enter_for_cleanup,
        )?;
    }
    transaction.enable_callsite(&HEAD_PART_ENTER)?;
    Ok(())
}

unsafe extern "thiscall" fn enter_for_cleanup(head_parts: *mut c_void, reserved: u32) {
    // SAFETY: the verified native caller holds its ModelLoader map lock.
    // These wrappers operate on the same process-lifetime owners and the
    // native epilogue balances the acquisitions on return.
    unsafe {
        let try_enter =
            FnPtr::<TryCriticalSection>::from_address_unchecked(TRY_CRITICAL_SECTION).as_fn();
        if try_enter(head_parts) != 0 {
            return;
        }

        let loader = (MODEL_LOADER_SLOT as *const *mut c_void).read();
        let leave_cache = FnPtr::<LockOperation>::from_address_unchecked(LEAVE_MODEL_CACHE).as_fn();
        let enter_cache = FnPtr::<LockOperation>::from_address_unchecked(ENTER_MODEL_CACHE).as_fn();
        let enter_head =
            FnPtr::<EnterCriticalSection>::from_address_unchecked(ENTER_CRITICAL_SECTION).as_fn();
        let leave_head =
            FnPtr::<LockOperation>::from_address_unchecked(LEAVE_CRITICAL_SECTION).as_fn();

        loop {
            // Let the FaceGen worker finish its cache lookup while cleanup
            // waits. Drop the head-part lock before waiting for the cache.
            leave_cache(loader);
            enter_head(head_parts, reserved);
            leave_head(head_parts);
            enter_cache(loader);
            if try_enter(head_parts) != 0 {
                return;
            }
        }
    }
}
