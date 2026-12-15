//! Supply compound visibility snapshots from bounded, process-owned storage.
//!
//! Only the allocation and matching free inside the two verified native helpers
//! change. Native code still owns the current frustum, mask copying, predicate,
//! child dispatch and unwind behavior. Each outstanding save owns a distinct
//! slot until restore releases it. Exhaustion, larger snapshots and changed
//! providers take the original calls. No storage is tied to thread lifetime.

use crate::mods::heap_replacer::scrap_heap as scrap;
use anyhow::{Result, ensure};
use libpsycho::os::windows::hook::{
    callsite::Rel32CallHookContainer, transaction::ModificationTransaction,
};
use std::{
    cell::UnsafeCell,
    ffi::c_void,
    sync::atomic::{AtomicBool, Ordering},
};

const ALLOC_SITE: usize = 0xc49080;
const FREE_SITE: usize = 0xc4918b;
static ALLOC: Rel32CallHookContainer<scrap::SheapAllocFn> = Rel32CallHookContainer::new();
static FREE: Rel32CallHookContainer<scrap::SheapFreeFn> = Rel32CallHookContainer::new();

// Limits bound the static footprint and worst-case probe count. Neither is
// an engine limit. The alignment isolates claims and masks between threads.
type Masks = [u32; 128];
#[repr(C, align(64))]
struct Slot {
    masks: UnsafeCell<Masks>,
    busy: AtomicBool,
}

// SAFETY: only a successful acquire can expose the cell. The paired native
// free publishes the slot after the last read. No Rust references to the
// contents escape and no slot is reclaimed by age, frame or thread exit.
unsafe impl Sync for Slot {}
static SLOTS: [Slot; 32] = [const {
    Slot {
        masks: UnsafeCell::new([0; 128]),
        busy: AtomicBool::new(false),
    }
}; 32];

fn claim(heap: *mut c_void) -> Option<*mut c_void> {
    // Separate the starting points of different thread-local heap identities.
    let start = (heap as usize).wrapping_mul(0x9e3779b9) >> 27;
    for offset in 0..SLOTS.len() {
        let slot = &SLOTS[(start + offset) % SLOTS.len()];
        if !slot.busy.load(Ordering::Relaxed)
            && slot
                .busy
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            return Some(slot.masks.get().cast());
        }
    }
    None
}

fn owner(ptr: *mut c_void) -> Option<&'static Slot> {
    let offset = (ptr as usize).wrapping_sub(SLOTS.as_ptr() as usize);
    let slot = SLOTS.get(offset / size_of::<Slot>())?;
    (slot.masks.get().cast() == ptr).then_some(slot)
}

#[cfg(test)]
pub(super) static DELTA: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[inline(always)]
fn address(va: usize) -> usize {
    #[cfg(test)]
    let va = va.wrapping_add(DELTA.load(Ordering::Relaxed));
    va
}

// The process image remains readable. Read the exact unaligned displacement
// without caching code across later startup changes.
#[repr(C, packed)]
struct Branch {
    opcode: u8,
    rel: usize,
}
unsafe fn targets(site: usize, opcode: u8, target: usize) -> bool {
    let branch = unsafe { (address(site) as *const Branch).read_volatile() };
    branch.opcode == opcode && branch.rel == target.wrapping_sub(address(site) + 5)
}

unsafe fn own_heap() -> bool {
    unsafe {
        targets(
            scrap::SHEAP_ALLOC_ADDR,
            0xe9,
            scrap::hook_alloc as *const () as usize,
        ) && targets(
            scrap::SHEAP_FREE_ADDR,
            0xe9,
            scrap::hook_free as *const () as usize,
        ) && targets(
            scrap::SHEAP_GET_THREAD_LOCAL_ADDR,
            0xe9,
            scrap::hook_get_thread_local as *const () as usize,
        )
    }
}

// ECX = thread heap, EDX unused, stack = byte count and alignment, RET 8.
// This is a private temporary. Only the native mask loop and local restore
// receive its pointer. The predicate and children never receive the pointer.
unsafe extern "fastcall" fn allocate(
    heap: *mut c_void,
    edx: *mut c_void,
    size: usize,
    align: usize,
) -> *mut c_void {
    if !heap.is_null()
        && (4..=size_of::<Masks>()).contains(&size)
        && align == 4
        && unsafe {
            own_heap()
                && targets(0xc4f042, 0xe8, address(0xc49100))
                && (address(0xc49100) as *const u32).read_volatile() == 0x83ec8b55
                && targets(FREE_SITE, 0xe8, release as *const () as usize)
        }
        && let Some(ptr) = claim(heap)
    {
        return ptr;
    }
    let original: scrap::SheapAllocFn =
        unsafe { std::mem::transmute(address(scrap::SHEAP_ALLOC_ADDR)) };
    unsafe { original(heap, edx, size, align) }
}

// ECX = heap, stack = exact pointer produced by save, RET 4. Select by
// ownership even if the current culler, capacity or provider has changed.
unsafe extern "fastcall" fn release(heap: *mut c_void, edx: *mut c_void, ptr: *mut c_void) {
    if let Some(slot) = owner(ptr) {
        slot.busy.store(false, Ordering::Release);
        return;
    }
    let original: scrap::SheapFreeFn =
        unsafe { std::mem::transmute(address(scrap::SHEAP_FREE_ADDR)) };
    unsafe { original(heap, edx, ptr) }
}

/// Install under the loop owner's quiescent startup barrier after full helper
/// verification. Publish release first, so partial activation cannot lend slots
/// without an owner. All detours and storage remain resident for the session.
pub(super) fn install() -> Result<()> {
    // The only native caller keeps the snapshot in one private local and
    // consumes it on both the rejection and the normal callback exit.
    libpsycho::os::windows::patch::CodeSignature::new(
        "compound predicate bracket",
        address(0xc4eff7),
        &[
            0x8b, 0x4d, 0xf4, 0x8b, 0x89, 0xc0, 0x00, 0x00, 0x00, 0xe8, 0x4b, 0xa0, 0xff, 0xff,
            0x89, 0x45, 0xf8, 0x8b, 0x55, 0x08, 0x52, 0x8b, 0x45, 0xf4, 0x8b, 0x88, 0xc0, 0x00,
            0x00, 0x00, 0xe8, 0x86, 0xa1, 0xff, 0xff, 0x0f, 0xb6, 0xc8, 0x85, 0xc9, 0x74, 0x14,
            0x8b, 0x55, 0xf4, 0x52, 0x8b, 0x45, 0x08, 0x8b, 0x10, 0x8b, 0x4d, 0x08, 0x8b, 0x82,
            0xd4, 0x00, 0x00, 0x00, 0xff, 0xd0, 0x8b, 0x4d, 0xf8, 0x51, 0x8b, 0x55, 0xf4, 0x8b,
            0x8a, 0xc0, 0x00, 0x00, 0x00, 0xe8, 0xb9, 0xa0, 0xff, 0xff,
        ],
    )
    .verify()?;
    ensure!(
        unsafe { own_heap() },
        "Psycho ScrapHeap providers unavailable"
    );
    unsafe {
        FREE.init(
            "compound mask release",
            address(FREE_SITE) as *mut _,
            release,
        )?;
        ALLOC.init(
            "compound mask allocation",
            address(ALLOC_SITE) as *mut _,
            allocate,
        )?;
    }
    ensure!(
        FREE.predecessor_address()? == address(scrap::SHEAP_FREE_ADDR)
            && ALLOC.predecessor_address()? == address(scrap::SHEAP_ALLOC_ADDR),
        "changed mask allocator calls"
    );
    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&FREE)?;
    transaction.enable_callsite(&ALLOC)?;
    transaction.commit();
    Ok(())
}
