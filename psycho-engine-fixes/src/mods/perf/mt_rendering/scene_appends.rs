//! Batch the node-pool lock for DrawScene's scene-list appends.
//!
//! Purpose: DrawScene `0x00873200` appends every leaf of every loaded cell,
//! plus LOD and interior roots, to its stack lists through
//! `AddTail` `0x004ED8C0`. Each append pops one node through `0x0049FA80` ->
//! `0x0043A010`, which takes and releases the shared pool lock `0x011C5F80`,
//! then links it with `0x00559A70`. This runs on the render thread before the
//! MT worker is dispatched, once per leaf and frame.
//!
//! Behavior: every direct `AddTail` call in DrawScene, including the calls in
//! the terrain-routing windows, goes to `append`. It takes the node from a
//! per-thread stash of free-list nodes and links it exactly as `AddTail`
//! does: item from the caller's pointer, `next` null, `prev` the old tail,
//! old tail's `next` or the list head, tail, count + 1. An empty stash takes
//! up to `BATCH` nodes from the free head under one native lock acquisition
//! (`0x0040FBF0`/`0x0040FBA0`, so any lock tweak is honored), calling the
//! native grow `0x0043A080` under the lock when the pool is empty, as pop
//! does. Lists, nodes and the release path stay native.
//!
//! Ownership: a stash belongs to one thread id through `SLOTS`. Nodes in a
//! stash are off the free list and private to that thread; at most `BATCH`
//! per slot remain there between frames, and the pool grows for other users
//! as it already does. A thread without a slot uses the original call.
//!
//! Failure: installation checks each site's original direct call and skips a
//! diverted one. Before each refill the four bypassed bodies are compared
//! with the supported image; any later change routes that append, and every
//! later one until the bodies match again, through the original entry.
//!
//! Performance: one lock round trip per `BATCH` appends instead of per
//! append; no allocation, no new lock, no logging on the hot path.
//!
//! Contract: `docs/fnv_mt_rendering.md`, "DrawScene list appends".

use anyhow::{Result, ensure};
use libpsycho::os::windows::{
    hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
    winapi::get_current_thread_id,
};
use std::{
    ffi::c_void,
    ptr,
    sync::atomic::{AtomicPtr, AtomicU32, Ordering::Relaxed},
};

const APPEND: usize = 0x004E_D8C0;
const NODE_ALLOC: usize = 0x0049_FA80;
const POP: usize = 0x0043_A010;
const LINK: usize = 0x0055_9A70;
const GROW: usize = 0x0043_A080;
const LOCK: usize = 0x0040_FBF0;
const UNLOCK: usize = 0x0040_FBA0;
const FREE_HEAD: usize = 0x011C_5F58;
const POOL_LOCK: usize = 0x011C_5F80;

/// Nodes taken per lock round trip.
pub(super) const BATCH: usize = 32;

/// Direct `call 0x004ED8C0` sites in DrawScene. `0x00873719` and
/// `0x008734BD` are inside the terrain-routing windows; the cell loop's
/// native sites `0x00873714`/`0x00873725` no longer exist once that patch is
/// applied.
const SITES: [usize; 24] = [
    0x0087_3425,
    0x0087_3453,
    0x0087_34BD,
    0x0087_34EB,
    0x0087_3519,
    0x0087_3719,
    0x0087_3752,
    0x0087_3763,
    0x0087_37BC,
    0x0087_37EA,
    0x0087_3963,
    0x0087_3974,
    0x0087_3A79,
    0x0087_3A8A,
    0x0087_3C71,
    0x0087_3C8E,
    0x0087_3D7D,
    0x0087_3D9A,
    0x0087_3E2D,
    0x0087_3E5D,
    0x0087_3E8B,
    0x0087_3EB9,
    0x0087_3F2E,
    0x0087_3F3C,
];

pub(super) type Append = unsafe extern "thiscall" fn(*mut List, *const *mut c_void);
type Lock = unsafe extern "thiscall" fn(*mut c_void, u32);
type Unlock = unsafe extern "thiscall" fn(*mut c_void);
type Grow = unsafe extern "C" fn();

static HOOKS: [Rel32CallHookContainer<Append>; SITES.len()] =
    [const { Rel32CallHookContainer::new() }; SITES.len()];

#[cfg(test)]
pub(super) static DELTA: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[repr(C)]
#[derive(Default)]
pub(super) struct List {
    pub(super) head: *mut Node,
    pub(super) tail: *mut Node,
    pub(super) count: u32,
}

#[repr(C)]
#[derive(Default)]
pub(super) struct Node {
    pub(super) next: *mut Node,
    pub(super) prev: *mut Node,
    pub(super) item: *mut c_void,
}

/// A thread's private chain of free-list nodes. Only the owner touches
/// `head`, so relaxed accesses suffice.
struct Slot {
    owner: AtomicU32,
    head: AtomicPtr<Node>,
}

static SLOTS: [Slot; 4] = [const {
    Slot {
        owner: AtomicU32::new(0),
        head: AtomicPtr::new(ptr::null_mut()),
    }
}; 4];

/// Install every unchanged site at the MT owner's quiescent pre-CRT barrier,
/// after the terrain-routing windows. Returns the number of hooked sites.
pub(super) fn install() -> Result<usize> {
    ensure!(unsafe { native_bodies(0) }, "AddTail path changed");
    let mut transaction = ModificationTransaction::new();
    let mut hooked = 0;
    for (hook, site) in HOOKS.iter().zip(SITES) {
        // Each site passes the list in ECX and one item pointer on the stack.
        if unsafe { hook.init("DrawScene list append", site as *mut c_void, append) }.is_err() {
            continue;
        }
        if hook.predecessor_address().ok() != Some(APPEND) {
            continue;
        }
        transaction.enable_callsite(hook)?;
        hooked += 1;
    }
    ensure!(hooked > 0, "no unchanged DrawScene append site");
    transaction.commit();
    Ok(hooked)
}

#[inline]
fn delta() -> usize {
    #[cfg(test)]
    return DELTA.load(Relaxed);
    #[cfg(not(test))]
    0
}

pub(super) unsafe extern "thiscall" fn append(list: *mut List, item: *const *mut c_void) {
    unsafe { append_at(list, item, delta()) }
}

/// `delta` relocates the supported addresses for the offline image.
pub(super) unsafe fn append_at(list: *mut List, item: *const *mut c_void, delta: usize) {
    let node = match slot() {
        Some(slot) => {
            let mut node = slot.head.load(Relaxed);
            if node.is_null() {
                node = unsafe { refill(delta) };
            }
            if !node.is_null() {
                slot.head.store(unsafe { (*node).next }, Relaxed);
            }
            node
        }
        None => ptr::null_mut(),
    };
    if node.is_null() {
        let original: Append = unsafe { std::mem::transmute(delta.wrapping_add(APPEND)) };
        return unsafe { original(list, item) };
    }
    // The caller owns the list for the call; the node is private until
    // linked. `item` is the caller's local, read once as AddTail does.
    unsafe {
        (*node).item = *item;
        (*node).next = ptr::null_mut();
        let tail = (*list).tail;
        (*node).prev = tail;
        if tail.is_null() {
            (*list).head = node;
        } else {
            (*tail).next = node;
        }
        (*list).tail = node;
        (*list).count = (*list).count.wrapping_add(1);
    }
}

/// The calling thread's stash, claiming a free slot on first use.
#[inline]
fn slot() -> Option<&'static Slot> {
    let id = get_current_thread_id();
    if let Some(slot) = SLOTS.iter().find(|slot| slot.owner.load(Relaxed) == id) {
        return Some(slot);
    }
    SLOTS
        .iter()
        .find(|slot| slot.owner.compare_exchange(0, id, Relaxed, Relaxed).is_ok())
}

/// Detach up to `BATCH` nodes from the free head under one native lock.
/// Returns null, without locking, if a bypassed body changed.
#[cold]
unsafe fn refill(delta: usize) -> *mut Node {
    if !unsafe { native_bodies(delta) } {
        return ptr::null_mut();
    }
    let lock: Lock = unsafe { std::mem::transmute(delta.wrapping_add(LOCK)) };
    let unlock: Unlock = unsafe { std::mem::transmute(delta.wrapping_add(UNLOCK)) };
    let grow: Grow = unsafe { std::mem::transmute(delta.wrapping_add(GROW)) };
    let mutex = delta.wrapping_add(POOL_LOCK) as *mut c_void;
    let head = delta.wrapping_add(FREE_HEAD) as *mut *mut Node;
    unsafe {
        lock(mutex, 0);
        // As pop: an empty pool grows under the lock.
        if (*head).is_null() {
            grow();
        }
        let first = *head;
        let mut last = first;
        for _ in 1..BATCH {
            let next = (*last).next;
            if next.is_null() {
                break;
            }
            last = next;
        }
        *head = (*last).next;
        (*last).next = ptr::null_mut();
        unlock(mutex);
        first
    }
}

// Compare the bypassed AddTail, node allocation, pop and link bodies in the
// mapped image without allocating. Pop holds the pool's absolute operands.
#[inline]
unsafe fn native_bodies(delta: usize) -> bool {
    const APPEND_CODE: [u8; 49] = [
        0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08, 0x89, 0x4D, 0xF8, 0x8B, 0x4D, 0xF8, 0xE8, 0xAF, 0x21,
        0xFB, 0xFF, 0x89, 0x45, 0xFC, 0x8B, 0x45, 0xFC, 0x8B, 0x4D, 0x08, 0x8B, 0x11, 0x89, 0x50,
        0x08, 0x8B, 0x45, 0xFC, 0x50, 0x8B, 0x4D, 0xF8, 0xE8, 0x85, 0xC1, 0x06, 0x00, 0x8B, 0xE5,
        0x5D, 0xC2, 0x04, 0x00,
    ];
    const NODE_ALLOC_CODE: [u8; 22] = [
        0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x4D, 0xFC, 0x83, 0xC1, 0x08, 0xE8, 0x7E,
        0xA5, 0xF9, 0xFF, 0x8B, 0xE5, 0x5D, 0xC3,
    ];
    const POP_CODE: [u8; 103] = [
        0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08, 0x89, 0x4D, 0xF8, 0x6A, 0x00, 0xB9, 0x80, 0x5F, 0x1C,
        0x01, 0xE8, 0xCB, 0x5B, 0xFD, 0xFF, 0x83, 0x3D, 0x58, 0x5F, 0x1C, 0x01, 0x00, 0x75, 0x05,
        0xE8, 0x4D, 0x00, 0x00, 0x00, 0xA1, 0x58, 0x5F, 0x1C, 0x01, 0x89, 0x45, 0xFC, 0x8B, 0x0D,
        0x58, 0x5F, 0x1C, 0x01, 0x8B, 0x11, 0x89, 0x15, 0x58, 0x5F, 0x1C, 0x01, 0x8B, 0x45, 0xFC,
        0xC7, 0x40, 0x08, 0x00, 0x00, 0x00, 0x00, 0x8B, 0x4D, 0xFC, 0xC7, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x8B, 0x55, 0xFC, 0xC7, 0x42, 0x04, 0x00, 0x00, 0x00, 0x00, 0xB9, 0x80, 0x5F, 0x1C,
        0x01, 0xE8, 0x30, 0x5B, 0xFD, 0xFF, 0x8B, 0x45, 0xFC, 0x8B, 0xE5, 0x5D, 0xC3,
    ];
    const LINK_CODE: [u8; 88] = [
        0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0x08, 0xC7, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x8B, 0x4D, 0x08, 0x8B, 0x55, 0xFC, 0x8B, 0x42, 0x04, 0x89, 0x41, 0x04, 0x8B, 0x4D,
        0xFC, 0x83, 0x79, 0x04, 0x00, 0x74, 0x0D, 0x8B, 0x55, 0xFC, 0x8B, 0x42, 0x04, 0x8B, 0x4D,
        0x08, 0x89, 0x08, 0xEB, 0x08, 0x8B, 0x55, 0xFC, 0x8B, 0x45, 0x08, 0x89, 0x02, 0x8B, 0x4D,
        0xFC, 0x8B, 0x55, 0x08, 0x89, 0x51, 0x04, 0x8B, 0x45, 0xFC, 0x8B, 0x48, 0x08, 0x83, 0xC1,
        0x01, 0x8B, 0x55, 0xFC, 0x89, 0x4A, 0x08, 0x8B, 0xE5, 0x5D, 0xC2, 0x04, 0x00,
    ];
    let mut pop = POP_CODE;
    if delta != 0 {
        let lock = delta.wrapping_add(POOL_LOCK).to_le_bytes();
        let head = delta.wrapping_add(FREE_HEAD).to_le_bytes();
        for (at, value) in [
            (12, lock),
            (23, head),
            (36, head),
            (45, head),
            (53, head),
            (87, lock),
        ] {
            pop[at..at + 4].copy_from_slice(&value);
        }
    }
    // These fixed .text regions remain readable throughout the image lifetime.
    let matches = |address, bytes: &[u8]| unsafe {
        std::slice::from_raw_parts(delta.wrapping_add(address) as *const u8, bytes.len()) == bytes
    };
    matches(APPEND, &APPEND_CODE)
        && matches(NODE_ALLOC, &NODE_ALLOC_CODE)
        && matches(POP, &pop)
        && matches(LINK, &LINK_CODE)
}

#[cfg(test)]
#[path = "scene_appends_tests.rs"]
pub(super) mod tests;
