//! Recycle DrawScene's two private pointer lists after the stage-21 wait.
//!
//! Native cleanup locks the shared node pool once per leaf. Reverse each
//! finished list privately and publish it with one native lock acquisition.
//! Only these two callers own the complete list after the worker has finished.

use anyhow::{Result, ensure};
use libpsycho::os::windows::{
    hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
    patch::CodeSignature,
};
use std::{ffi::c_void, ptr};

const CLEAR: usize = 0x004E_D900;
const FREE_HEAD: usize = 0x011C_5F58;
const POOL_LOCK: usize = 0x011C_5F80;
const SITES: [usize; 2] = [0x0087_410D, 0x0087_4115];
static HOOKS: [Rel32CallHookContainer<Clear>; 2] = [const { Rel32CallHookContainer::new() }; 2];

type Lock = unsafe extern "thiscall" fn(*mut c_void, u32);
type Unlock = unsafe extern "thiscall" fn(*mut c_void);

#[repr(C)]
#[derive(Default)]
struct List {
    head: *mut Node,
    tail: *mut Node,
    count: u32,
}

#[repr(C)]
#[derive(Default)]
struct Node {
    next: *mut Node,
    prev: *mut Node,
    item: *mut c_void,
}

type Clear = unsafe extern "thiscall" fn(*mut List);

/// Install both calls together at the MT owner's quiescent pre-CRT boundary.
/// The stage wait, ECX stack slots and original direct calls must all match.
pub(super) fn install() -> Result<()> {
    CodeSignature::new(
        "DrawScene post-wait clears",
        0x0087_40FA,
        &[
            0x6A, 0x15, 0x6A, 0x01, 0xE8, 0x6D, 0x68, 0xC7, 0xFF, 0x8B, 0xC8, 0xE8, 0x26, 0xF0,
            0x32, 0x00, 0x8D, 0x4D, 0xA8, 0xE8, 0xEE, 0x97, 0xC7, 0xFF, 0x8D, 0x4D, 0xBC, 0xE8,
            0xE6, 0x97, 0xC7, 0xFF,
        ],
    )
    .verify()?;
    // The core admits only the supported fixed-base executable.
    ensure!(
        unsafe { native_release(0) },
        "scene-list release path changed"
    );
    let mut transaction = ModificationTransaction::new();
    for (hook, site) in HOOKS.iter().zip(SITES) {
        // Both sites supply a live stack list in ECX, with no stack arguments.
        unsafe { hook.init("DrawScene list clear", site as *mut c_void, clear)? };
        transaction.enable_callsite(hook)?;
    }
    transaction.commit();
    Ok(())
}

unsafe extern "thiscall" fn clear(list: *mut List) {
    unsafe { clear_at(list, 0) }
}

// The image delta is zero in the game. The offline harness relocates the
// same executable, including both absolute pool operands in the release code.
#[inline]
unsafe fn clear_at(list: *mut List, delta: usize) {
    // Later startup code can replace a nested release after hook installation.
    // Honor that ownership before touching even the first node.
    if !unsafe { native_release(delta) } {
        let original: Clear = unsafe { std::mem::transmute(delta.wrapping_add(CLEAR)) };
        unsafe { original(list) };
        return;
    }

    // The worker has completed its last list read. The nodes remain private
    // until publication. Items are borrowed scene pointers, never dereferenced.
    let first = unsafe { (*list).head };
    let mut current = first;
    let mut reversed = ptr::null_mut();
    while !current.is_null() {
        unsafe {
            let next = (*current).next;
            (*current).item = ptr::null_mut();
            (*current).prev = ptr::null_mut();
            (*current).next = reversed;
            reversed = current;
            current = next;
        }
    }

    if !first.is_null() {
        // Match 0x0045CEE0's lock ABI and prepend order. Only the splice
        // shares memory with other pool users. Never touch nodes after unlock.
        let lock: Lock = unsafe { std::mem::transmute(delta.wrapping_add(0x0040_FBF0)) };
        let unlock: Unlock = unsafe { std::mem::transmute(delta.wrapping_add(0x0040_FBA0)) };
        let mutex = delta.wrapping_add(POOL_LOCK) as *mut c_void;
        let head = delta.wrapping_add(FREE_HEAD) as *mut *mut Node;
        unsafe {
            lock(mutex, 0);
            (*first).next = *head;
            *head = reversed;
            unlock(mutex);
        }
    }
    unsafe { list.write(List::default()) };
}

// Compare the three bypassed bodies in the mapped image without allocating.
// Keep calling the engine's actual lock functions, just as pool pop does.
#[inline]
unsafe fn native_release(delta: usize) -> bool {
    const REMOVE_ALL: [u8; 84] = [
        0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x0C, 0x89, 0x4D, 0xF4, 0x8B, 0x45, 0xF4, 0x8B, 0x08, 0x89,
        0x4D, 0xFC, 0x83, 0x7D, 0xFC, 0x00, 0x74, 0x1C, 0x8B, 0x55, 0xFC, 0x89, 0x55, 0xF8, 0x8B,
        0x45, 0xFC, 0x8B, 0x08, 0x89, 0x4D, 0xFC, 0x8B, 0x55, 0xF8, 0x52, 0x8B, 0x4D, 0xF4, 0xE8,
        0xAF, 0x70, 0xFB, 0xFF, 0xEB, 0xDE, 0x8B, 0x45, 0xF4, 0xC7, 0x40, 0x08, 0x00, 0x00, 0x00,
        0x00, 0x8B, 0x4D, 0xF4, 0xC7, 0x01, 0x00, 0x00, 0x00, 0x00, 0x8B, 0x55, 0xF4, 0xC7, 0x42,
        0x04, 0x00, 0x00, 0x00, 0x00, 0x8B, 0xE5, 0x5D, 0xC3,
    ];
    const FREE_NODE: [u8; 38] = [
        0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0x08, 0xC7, 0x40, 0x08, 0x00, 0x00,
        0x00, 0x00, 0x8B, 0x4D, 0x08, 0x51, 0x8B, 0x4D, 0xFC, 0x83, 0xC1, 0x08, 0xE8, 0xE0, 0x84,
        0xFB, 0xFF, 0x8B, 0xE5, 0x5D, 0xC2, 0x04, 0x00,
    ];
    const PUSH: [u8; 72] = [
        0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08, 0x89, 0x4D, 0xF8, 0x6A, 0x00, 0xB9, 0x80, 0x5F, 0x1C,
        0x01, 0xE8, 0xFB, 0x2C, 0xFB, 0xFF, 0x8B, 0x45, 0x08, 0x89, 0x45, 0xFC, 0x8B, 0x4D, 0xFC,
        0xC7, 0x41, 0x04, 0x00, 0x00, 0x00, 0x00, 0x8B, 0x55, 0xFC, 0xA1, 0x58, 0x5F, 0x1C, 0x01,
        0x89, 0x02, 0x8B, 0x4D, 0xFC, 0x89, 0x0D, 0x58, 0x5F, 0x1C, 0x01, 0xB9, 0x80, 0x5F, 0x1C,
        0x01, 0xE8, 0x7E, 0x2C, 0xFB, 0xFF, 0x8B, 0xE5, 0x5D, 0xC2, 0x04, 0x00,
    ];
    let mut push = PUSH;
    if delta != 0 {
        let lock = delta.wrapping_add(POOL_LOCK).to_le_bytes();
        let head = delta.wrapping_add(FREE_HEAD).to_le_bytes();
        push[12..16].copy_from_slice(&lock);
        push[41..45].copy_from_slice(&head);
        push[52..56].copy_from_slice(&head);
        push[57..61].copy_from_slice(&lock);
    }
    // These fixed .text regions remain readable throughout the image lifetime.
    let matches = |address, bytes: &[u8]| unsafe {
        std::slice::from_raw_parts(delta.wrapping_add(address) as *const u8, bytes.len()) == bytes
    };
    matches(CLEAR, &REMOVE_ALL) && matches(0x004A_49E0, &FREE_NODE) && matches(0x0045_CEE0, &push)
}

#[cfg(test)]
#[path = "scene_lists_tests.rs"]
mod tests;
