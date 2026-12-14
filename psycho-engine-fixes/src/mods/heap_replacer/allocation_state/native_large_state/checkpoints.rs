//! Sparse entry points into the native Default/File block chains.
//!
//! Only the locked walk publishes live headers. Native allocation can split
//! free blocks or append, but cannot move a live header. BaseFree removes its
//! entry under the owner lock before marking it free, merging or trimming.
//! Both owners live until shutdown. No payload, field value or size is cached.
//! A 64 KiB direct-mapped table covers a 1 GiB window at 64 KiB granularity.
//! The lock orders reads and invalidation. A collision between owners loses
//! only a shortcut. Lookups compare the full address, including the bucket.

use std::sync::atomic::{AtomicUsize, Ordering};

use libpsycho::os::windows::{
    hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
    patch::CodeSignature,
};

const SHIFT: usize = 16;
const VTABLE: usize = 0x010A_28FC;
const FREE_CALL: usize = 0x00AA_9942;
const ADD_FREE: usize = 0x00AA_9D30;
type AddFree = unsafe extern "thiscall" fn(usize, usize);
static FREE: Rel32CallHookContainer<AddFree> = Rel32CallHookContainer::new();
static OWNER_VTABLE: AtomicUsize = AtomicUsize::new(0);
static HEADERS: [AtomicUsize; 1 << 14] = [const { AtomicUsize::new(0) }; 1 << 14];

fn slot(bucket: usize) -> &'static AtomicUsize {
    &HEADERS[bucket % HEADERS.len()]
}

#[cfg(test)]
pub(super) fn restore_free_for_test() {
    FREE.disable().unwrap();
}

// The executable-backed offline test relocates the same code and vtable.
// SAFETY: The supported image must be resident for the hook's entire lifetime
// and no native worker may be executing the callsite during publication.
pub(super) unsafe fn install(image: usize) -> anyhow::Result<()> {
    let at = |va: usize| image + (va - 0x0040_0000);
    CodeSignature::new(
        "BaseFree",
        at(0x00AA_98F0),
        &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x0c, 0x89, 0x4d, 0xf4],
    )
    .verify()?;
    CodeSignature::new(
        "BaseFree locked block and coalesce",
        at(FREE_CALL - 7),
        &[
            0x8b, 0x55, 0xfc, 0x52, 0x8b, 0x4d, 0xf4, 0xe8, 0xe9, 0x03, 0, 0, 0x8b, 0x45, 0xfc,
            0x50, 0x8b, 0x4d, 0xf4, 0xe8, 0x7d, 0x02, 0, 0,
        ],
    )
    .verify()?;
    CodeSignature::new(
        "AddBlockToFreeList",
        at(ADD_FREE),
        &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x1c, 0x89, 0x4d, 0xe8],
    )
    .verify()?;
    // ECX is AbstractHeap*, with one physical header on the stack (ret 4).
    unsafe {
        FREE.init(
            "native_heap_before_free",
            at(FREE_CALL) as *mut _,
            before_free,
        )?
    };
    anyhow::ensure!(
        FREE.predecessor_address()? == at(ADD_FREE),
        "native free target changed"
    );
    let mut transaction = ModificationTransaction::new();
    transaction.enable_callsite(&FREE)?;
    transaction.commit();
    OWNER_VTABLE.store(at(VTABLE), Ordering::Release);
    Ok(())
}

unsafe extern "thiscall" fn before_free(heap: usize, header: usize) {
    let slot = slot(header >> SHIFT);
    if slot.load(Ordering::Relaxed) == header {
        // A competing owner can at most lose a shortcut in the same bucket.
        slot.store(0, Ordering::Relaxed);
    }
    // The immutable predecessor is published by init before the CALL can
    // reach this function and remains valid for the lifetime of the image.
    let original = FREE.original().expect("published native free predecessor");
    unsafe { original(heap, header) };
}

/// The caller holds the native owner lock. Retire the fast path permanently
/// if the supported deallocation route or our callsite has changed.
pub(super) unsafe fn available(heap: usize) -> bool {
    let table = OWNER_VTABLE.load(Ordering::Acquire);
    if table == 0 || unsafe { super::word(heap) } != table {
        return false;
    }
    let at = |va: usize| table - (VTABLE - va);
    let call = at(FREE_CALL);
    // SAFETY: Fixed code and vtable in the admitted process-lifetime image.
    let intact = unsafe {
        super::word(table + 12) == at(0x00AA_7B40)
            && super::word(at(0x00AA_7B40)) == 0x51ec_8b55
            && *(at(0x00AA_7B56) as *const u8) == 0xe8
            && super::word(at(0x00AA_7B57)) == 0x1d95
            && super::word(at(0x00AA_98F0)) == 0x83ec_8b55
            && *(call as *const u8) == 0xe8
            && (call + 5).wrapping_add(super::word(call + 1)) == before_free as *const () as usize
    };
    if !intact {
        OWNER_VTABLE.store(0, Ordering::Release);
    }
    intact
}

/// Select a previously proven start in this or the preceding bucket.
pub(super) fn nearest(first: usize, address: usize) -> Option<usize> {
    let bucket = address >> SHIFT;
    (bucket.saturating_sub(1)..=bucket).rev().find_map(|i| {
        let header = slot(i).load(Ordering::Relaxed);
        (header >> SHIFT == i && first < header && header <= address).then_some(header)
    })
}

/// Publish at most one live block per bucket per ascending walk.
pub(super) fn remember(header: usize, published: &mut Option<usize>) {
    let bucket = header >> SHIFT;
    if *published != Some(bucket) {
        slot(bucket).store(header, Ordering::Relaxed);
        *published = Some(bucket);
    }
}
