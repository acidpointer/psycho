//! Inline hooks for the CRT allocator implementations linked into FalloutNV.exe.
//!
//! Every hook is generic over the active [`GameHeapBackend`], so modes 2 and
//! 3 share one routing policy. Dispatch on each hook:
//!   1. The backend's ownership domain -- new allocations created after
//!      hooks activated land here, so most frees hit this path.
//!   2. Mimalloc -- a defensive cross-domain route for pointers created by
//!      Psycho's mimalloc-backed subsystems while gheap is the backend.
//!   3. Original CRT trampoline (FREE_HOOK.original, etc.) -- pre-hook
//!      allocations that the game made before we installed hooks still
//!      live in the game's original msvcrt heap. They must be freed
//!      via the original CRT functions, NOT via our allocator or
//!      the game-heap trampoline.
//!   4. heap_validate fallback -- last-resort HeapValidate walk across
//!      all process heaps for pointers we can't identify.
//!
//! Only the storage request is rounded for CRT alignment. Copy and zero
//! ranges use the original size and the source's validated usable bytes.

use std::ptr::null_mut;
use std::sync::LazyLock;

use libc::c_void;
use libmimalloc::{mi_free, mi_is_in_heap_region, mi_realloc, mi_recalloc, mi_usable_size};
use libpsycho::os::windows::{
    hook::inline::inlinehook::InlineHookContainer,
    types::{CallocFn, FreeFn, MallocFn, MsizeFn, ReallocFn, RecallocFn},
};

use super::super::heap_validate;
use super::{self as game_heap, GameHeapBackend};

// ---- Addresses ----

pub const MALLOC_ADDR_1: usize = 0x00ECD1C7;
pub const MALLOC_ADDR_2: usize = 0x00ED0CDF;
pub const CALLOC_ADDR_1: usize = 0x00EDDD7D;
pub const CALLOC_ADDR_2: usize = 0x00ED0D24;
pub const REALLOC_ADDR_1: usize = 0x00ECCF5D;
pub const REALLOC_ADDR_2: usize = 0x00ED0D70;
pub const RECALLOC_ADDR_1: usize = 0x00EE1700;
pub const RECALLOC_ADDR_2: usize = 0x00ED0DBE;
pub const MSIZE_ADDR: usize = 0x00ECD31F;
pub const FREE_ADDR: usize = 0x00ECD291;

// ---- Hook statics ----

pub static MALLOC_HOOK_1: LazyLock<InlineHookContainer<MallocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static MALLOC_HOOK_2: LazyLock<InlineHookContainer<MallocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static CALLOC_HOOK_1: LazyLock<InlineHookContainer<CallocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static CALLOC_HOOK_2: LazyLock<InlineHookContainer<CallocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static REALLOC_HOOK_1: LazyLock<InlineHookContainer<ReallocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static REALLOC_HOOK_2: LazyLock<InlineHookContainer<ReallocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static RECALLOC_HOOK_1: LazyLock<InlineHookContainer<RecallocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static RECALLOC_HOOK_2: LazyLock<InlineHookContainer<RecallocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static MSIZE_HOOK: LazyLock<InlineHookContainer<MsizeFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static FREE_HOOK: LazyLock<InlineHookContainer<FreeFn>> =
    LazyLock::new(InlineHookContainer::new);

// ---------------------------------------------------------------------------
// Ownership checks
// ---------------------------------------------------------------------------

#[inline]
fn is_mimalloc_ptr(ptr: *const c_void) -> bool {
    unsafe { mi_is_in_heap_region(ptr) }
}

// ---------------------------------------------------------------------------
// Hook implementations
// ---------------------------------------------------------------------------

pub unsafe extern "C" fn hook_malloc<B: GameHeapBackend>(size: usize) -> *mut c_void {
    let Some(size) = size.checked_next_multiple_of(B::CRT_SIZE_GRANULARITY) else {
        return null_mut();
    };
    unsafe { B::alloc(size) }
}

pub unsafe extern "C" fn hook_calloc<B: GameHeapBackend>(count: usize, size: usize) -> *mut c_void {
    let Some(total) = count.checked_mul(size) else {
        return null_mut();
    };
    // The game CRT attempts an allocation even when the product is zero.
    let ptr = unsafe { hook_malloc::<B>(total) };
    if !ptr.is_null() {
        unsafe { std::ptr::write_bytes(ptr as *mut u8, 0, total) };
    }
    ptr
}

pub unsafe extern "C" fn hook_realloc<B: GameHeapBackend>(
    ptr: *mut c_void,
    size: usize,
) -> *mut c_void {
    if ptr.is_null() {
        return unsafe { hook_malloc::<B>(size) };
    }
    if size == 0 {
        unsafe { hook_free::<B>(ptr) };
        return null_mut();
    }

    if let Some(old_size) = B::resize_source_size(ptr) {
        return unsafe { resize_owned::<B>(ptr, old_size, size, false) };
    }

    // Defensive cross-domain mimalloc pointer.
    if is_mimalloc_ptr(ptr as *const c_void) {
        return unsafe { mi_realloc(ptr, size) };
    }

    // Pre-hook CRT pointer: must go through the original CRT
    // realloc, NOT our allocator and NOT the game-heap trampoline.
    if let Ok(orig) = REALLOC_HOOK_1.original() {
        return unsafe { orig(ptr, size) };
    }

    let result = unsafe { heap_validate::heap_validated_realloc(ptr, size) };
    if !result.is_null() {
        return result;
    }
    log::error!("realloc({:p}, {}): no heap owns this pointer", ptr, size);
    null_mut()
}

pub unsafe extern "C" fn hook_recalloc<B: GameHeapBackend>(
    ptr: *mut c_void,
    count: usize,
    size: usize,
) -> *mut c_void {
    let new_total = match count.checked_mul(size) {
        Some(t) => t,
        None => return null_mut(),
    };

    if ptr.is_null() {
        if new_total == 0 {
            return null_mut();
        }
        return unsafe { hook_calloc::<B>(1, new_total) };
    }

    if new_total == 0 {
        unsafe { hook_free::<B>(ptr) };
        return null_mut();
    }

    if let Some(old_size) = B::resize_source_size(ptr) {
        return unsafe { resize_owned::<B>(ptr, old_size, new_total, true) };
    }

    // Mimalloc path.
    if is_mimalloc_ptr(ptr as *const c_void) {
        return unsafe { mi_recalloc(ptr, count, size) };
    }

    // Pre-hook CRT: original _recalloc.
    if let Ok(orig) = RECALLOC_HOOK_1.original() {
        return unsafe { orig(ptr, count, size) };
    }

    null_mut()
}

// The caller owns the validated source for the duration of the resize.
// A zero usable size identifies a rejected address in the backend domain.
unsafe fn resize_owned<B: GameHeapBackend>(
    ptr: *mut c_void,
    old_size: usize,
    size: usize,
    recalloc: bool,
) -> *mut c_void {
    if old_size == 0 {
        return null_mut();
    }
    // GameHeap and CRT share a backend. A GameHeap cell passed to the
    // CRT may require relocation even when shrinking. Keep recalloc's
    // existing allocate-copy-zero policy for all nonzero sizes.
    if !recalloc && size <= old_size && ptr.addr().is_multiple_of(B::CRT_SIZE_GRANULARITY) {
        return ptr;
    }
    let dest = unsafe { hook_malloc::<B>(size) };
    if dest.is_null() {
        return null_mut();
    }
    let copied = old_size.min(size);
    unsafe {
        std::ptr::copy_nonoverlapping(ptr.cast::<u8>(), dest.cast::<u8>(), copied);
        if recalloc && size > copied {
            dest.cast::<u8>().add(copied).write_bytes(0, size - copied);
        }
        game_heap::free::<B>(ptr);
    }
    dest
}

pub unsafe extern "C" fn hook_msize<B: GameHeapBackend>(ptr: *mut c_void) -> usize {
    if ptr.is_null() {
        return 0;
    }

    if let Some(size) = B::owned_size(ptr as *const c_void) {
        return size;
    }

    if is_mimalloc_ptr(ptr as *const c_void) {
        return unsafe { mi_usable_size(ptr as *const c_void) };
    }

    // Pre-hook CRT pointer.
    if let Ok(orig) = MSIZE_HOOK.original() {
        let sz = unsafe { orig(ptr) };
        if sz != usize::MAX {
            return sz;
        }
    }

    let sz = unsafe { heap_validate::heap_validated_size(ptr as *const c_void) };
    if sz != usize::MAX {
        return sz;
    }

    0
}

pub unsafe extern "C" fn hook_free<B: GameHeapBackend>(ptr: *mut c_void) {
    if ptr.is_null() {
        return;
    }

    if unsafe { B::free_owned(ptr) } {
        return;
    }

    // Defensive cross-domain mimalloc pointer.
    if is_mimalloc_ptr(ptr as *const c_void) {
        unsafe { mi_free(ptr) };
        return;
    }

    // Pre-hook CRT pointer -- must go through CRT's original free.
    if let Ok(orig) = FREE_HOOK.original() {
        unsafe { orig(ptr) };
        return;
    }

    if unsafe { heap_validate::heap_validated_free(ptr) } {
        return;
    }

    log::error!("free({:p}): no heap owns this pointer", ptr);
}

#[cfg(test)]
mod tests {
    use super::super::super::gheap::{allocator::Gheap, pool, vanilla_large_heap};
    use super::*;

    #[test]
    fn gheap_crt_alignment_survives_reuse_and_resize() {
        vanilla_large_heap::disable_default_tail_for_tests();
        assert!(pool::init());
        for size in 1..=32 {
            for _ in 0..2 {
                let mut pointers = unsafe {
                    [
                        hook_malloc::<Gheap>(size),
                        hook_calloc::<Gheap>(1, size),
                        hook_realloc::<Gheap>(null_mut(), size),
                        hook_recalloc::<Gheap>(null_mut(), 1, size),
                    ]
                };
                for (i, ptr) in pointers.iter_mut().enumerate() {
                    assert!(!ptr.is_null());
                    assert_eq!(ptr.addr() % 8, 0, "entry {i}, size {size}");
                    unsafe { ptr.cast::<u8>().write_bytes(0xa5, size) };
                    let capacity = unsafe { hook_msize::<Gheap>(*ptr) };
                    assert!(capacity >= size);
                    let grown = capacity + 4;
                    *ptr = unsafe {
                        if i % 2 == 0 {
                            hook_realloc::<Gheap>(*ptr, grown)
                        } else {
                            hook_recalloc::<Gheap>(*ptr, 1, grown)
                        }
                    };
                    assert!(!ptr.is_null());
                    assert_eq!(ptr.addr() % 8, 0, "growth to {grown}");
                    let bytes = ptr.cast::<u8>();
                    assert!(
                        unsafe { std::slice::from_raw_parts(bytes, size) }
                            .iter()
                            .all(|&v| v == 0xa5)
                    );
                    if i % 2 != 0 {
                        assert_eq!(
                            unsafe { bytes.add(capacity).cast::<[u8; 4]>().read() },
                            [0; 4]
                        );
                    }
                    assert_eq!(unsafe { hook_realloc::<Gheap>(*ptr, size) }, *ptr);
                }
                for ptr in pointers {
                    unsafe { hook_free::<Gheap>(ptr) };
                }
            }
        }
    }

    #[test]
    fn gheap_crt_rounding_overflow_keeps_the_source_live() {
        vanilla_large_heap::disable_default_tail_for_tests();
        assert!(pool::init());
        let ptr = unsafe { hook_malloc::<Gheap>(16) };
        assert!(!ptr.is_null());
        unsafe { ptr.cast::<u8>().write(0x5a) };
        assert!(unsafe { hook_realloc::<Gheap>(ptr, usize::MAX) }.is_null());
        assert!(unsafe { hook_recalloc::<Gheap>(ptr, 1, usize::MAX) }.is_null());
        assert_eq!(unsafe { ptr.cast::<u8>().read() }, 0x5a);
        unsafe { hook_free::<Gheap>(ptr) };
    }

    #[test]
    fn zero_size_calloc_returns_owned_memory() {
        vanilla_large_heap::disable_default_tail_for_tests();
        assert!(pool::init());
        for (count, size) in [(0, 16), (16, 0), (0, 0)] {
            let ptr = unsafe { hook_calloc::<Gheap>(count, size) };
            assert!(!ptr.is_null(), "calloc({count}, {size}) returned null");
            assert!(unsafe { hook_msize::<Gheap>(ptr) } >= 1);
            unsafe { hook_free::<Gheap>(ptr) };
        }

        let ptr = unsafe { hook_calloc::<Gheap>(4, 4) };
        assert!(!ptr.is_null());
        assert_eq!(
            unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), 16) },
            &[0u8; 16]
        );
        unsafe { hook_free::<Gheap>(ptr) };
        assert!(unsafe { hook_calloc::<Gheap>(usize::MAX, 2) }.is_null());
    }
}
