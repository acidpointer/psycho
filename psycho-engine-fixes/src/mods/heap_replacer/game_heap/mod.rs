//! Game-heap backend contract and the native GameHeap entry points.
//!
//! Allocator modes 2 and 3 replace the same native surface: the GameHeap
//! allocate, free, size, and reallocate entries plus the statically linked CRT
//! allocation functions ([`crt`]). This module owns that surface: the entry
//! addresses, their trampolines, and the native GameHeap instance. One
//! routing policy serves both modes; a [`GameHeapBackend`] supplies only its
//! storage operations and ownership domain.
//!
//! Routing order for a pointer reaching a free, size, or resize entry:
//!
//! 1. the active backend's ownership domain;
//! 2. a mimalloc block outside that domain (Psycho-owned CRT pointers in
//!    mode 2; unreachable in mode 3, where mimalloc is the backend);
//! 3. the native provider behind the hooked entry, for pointers created
//!    before activation;
//! 4. the Windows heap that owns the pointer.
//!
//! Ownership is decided by address domain, not by validity. A backend owns
//! interior, freed, or never-issued addresses inside its domain. A fast size
//! query may report slab capacity, so resize checks the source separately.
//! Never forward a rejected in-domain pointer to a foreign provider.
//!
//! Routing adds no global lock. Pool resize validates under one slab lock
//! and releases it before allocating or copying.

use std::ptr::null_mut;
use std::sync::LazyLock;

use libc::c_void;
use libmimalloc::{mi_free, mi_is_in_heap_region, mi_usable_size};
use libpsycho::os::windows::hook::inline::inlinehook::InlineHookContainer;

use super::heap_validate;

pub(crate) mod crt;

/// DAT_011F6238: the global MemoryHeap object (2053 xrefs, 1156 functions).
/// The hooked GameHeap entries receive it as the thiscall `this`, and the
/// native provider trampolines are called on it.
pub(crate) const HEAP_SINGLETON: usize = 0x011F6238;

pub const ALLOC_ADDR: usize = 0x00AA3E40;
pub const FREE_ADDR: usize = 0x00AA4060;
pub const MSIZE_ADDR: usize = 0x00AA44C0;
pub const REALLOC_ADDR_1: usize = 0x00AA4150;
pub const REALLOC_ADDR_2: usize = 0x00AA4200;

/// GameHeap::Allocate (thiscall, this = heap singleton).
pub type AllocFn = unsafe extern "thiscall" fn(*mut c_void, usize) -> *mut c_void;
/// GameHeap::Reallocate (thiscall).
pub type ReallocFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, usize) -> *mut c_void;
/// GameHeap::Reallocate overload at 0x00AA4200 with three trailing context arguments.
pub type ReallocWithContextFn =
    unsafe extern "thiscall" fn(*mut c_void, *mut c_void, usize, u32, u32, u32) -> *mut c_void;
/// GameHeap::Msize (thiscall).
pub type MsizeFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void) -> usize;
/// GameHeap::Free (thiscall).
pub type FreeFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);

pub static ALLOC_HOOK: LazyLock<InlineHookContainer<AllocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static FREE_HOOK: LazyLock<InlineHookContainer<FreeFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static MSIZE_HOOK: LazyLock<InlineHookContainer<MsizeFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static REALLOC_HOOK_1: LazyLock<InlineHookContainer<ReallocFn>> =
    LazyLock::new(InlineHookContainer::new);
pub static REALLOC_HOOK_2: LazyLock<InlineHookContainer<ReallocWithContextFn>> =
    LazyLock::new(InlineHookContainer::new);

/// Storage operations of one complete GameHeap replacement.
///
/// Implementations are stateless type markers so every native entry point
/// is monomorphized for its backend and carries no runtime dispatch.
pub(crate) trait GameHeapBackend: 'static {
    /// Request granularity needed for CRT alignment. Backends that already
    /// align every result can accept the original byte count.
    const CRT_SIZE_GRANULARITY: usize = 1;

    /// Allocate `size` bytes.
    ///
    /// Zero-sized requests return a distinct minimum allocation, matching the
    /// vanilla GameHeap. On exhaustion the backend runs the shared engine
    /// recovery lifecycle before returning null.
    ///
    /// # Safety
    ///
    /// Callable from any engine thread once the backend runtime is ready.
    unsafe fn alloc(size: usize) -> *mut c_void;

    /// Return the usable size when `ptr` lies inside the backend's domain.
    ///
    /// The pool fast path reports class size without checking liveness.
    /// `None` means another provider owns the pointer.
    fn owned_size(ptr: *const c_void) -> Option<usize>;

    /// Validate a resize source before returning it in place or copying it.
    /// Keep invalid owned addresses in-domain with `Some(0)`.
    fn resize_source_size(ptr: *const c_void) -> Option<usize> {
        Self::owned_size(ptr)
    }

    /// Release `ptr` when it lies inside the backend's domain.
    ///
    /// Returns `false` only for pointers outside the domain. An in-domain
    /// address that is not a live allocation start is logged and ignored.
    ///
    /// # Safety
    ///
    /// A valid allocation start must not be used after this call.
    unsafe fn free_owned(ptr: *mut c_void) -> bool;
}

/// Release a pointer received by the GameHeap free entry.
///
/// # Safety
///
/// `ptr` must be null or a pointer the engine is releasing exactly once.
pub(crate) unsafe fn free<B: GameHeapBackend>(ptr: *mut c_void) {
    if ptr.is_null() || unsafe { B::free_owned(ptr) } {
        return;
    }

    if unsafe { mi_is_in_heap_region(ptr) } {
        unsafe { mi_free(ptr) };
        return;
    }

    if let Ok(original) = FREE_HOOK.original() {
        unsafe { original(HEAP_SINGLETON as *mut c_void, ptr) };
        return;
    }

    unsafe { heap_validate::heap_validated_free(ptr) };
}

/// Return the usable size reported by the GameHeap size entry, or zero.
///
/// # Safety
///
/// `ptr` must be null or a pointer the caller may query without racing its
/// release.
pub(crate) unsafe fn msize<B: GameHeapBackend>(ptr: *mut c_void) -> usize {
    if ptr.is_null() {
        return 0;
    }

    if let Some(size) = B::owned_size(ptr) {
        return size;
    }

    if unsafe { mi_is_in_heap_region(ptr) } {
        return unsafe { mi_usable_size(ptr) };
    }

    if let Ok(original) = MSIZE_HOOK.original() {
        let size = unsafe { original(HEAP_SINGLETON as *mut c_void, ptr) };
        if size != 0 {
            return size;
        }
    }
    let size = unsafe { heap_validate::heap_validated_size(ptr) };
    if size != usize::MAX {
        return size;
    }
    0
}

/// Resize through the GameHeap reallocate entries.
///
/// Shrinking an owned allocation returns it unchanged. Growth allocates from
/// the backend, copies the old usable bytes, and releases the old pointer.
/// On failure the original allocation is preserved and null is returned. An
/// in-domain pointer that is not an allocation start cannot be resized.
///
/// # Safety
///
/// The caller must own any live source throughout the resize. Foreign
/// pointers must satisfy the original provider's contract. Gheap rejects
/// invalid addresses inside a mapped slab before accessing payload bytes.
pub(crate) unsafe fn realloc<B: GameHeapBackend>(ptr: *mut c_void, new_size: usize) -> *mut c_void {
    if ptr.is_null() {
        return unsafe { B::alloc(new_size) };
    }
    if new_size == 0 {
        unsafe { free::<B>(ptr) };
        return null_mut();
    }

    let old_size = match B::resize_source_size(ptr) {
        Some(0) => return null_mut(),
        Some(old_size) if new_size <= old_size => return ptr,
        Some(old_size) => old_size,
        None => match unsafe { msize::<B>(ptr) } {
            0 => return null_mut(),
            old_size => old_size,
        },
    };

    let new_ptr = unsafe { B::alloc(new_size) };
    if !new_ptr.is_null() {
        unsafe {
            std::ptr::copy_nonoverlapping(
                ptr as *const u8,
                new_ptr as *mut u8,
                old_size.min(new_size),
            );
            free::<B>(ptr);
        }
    }
    new_ptr
}

/// GameHeap::Allocate entry (thiscall).
pub unsafe extern "thiscall" fn hook_alloc<B: GameHeapBackend>(
    _this: *mut c_void,
    size: usize,
) -> *mut c_void {
    unsafe { B::alloc(size) }
}

/// GameHeap::Free entry (thiscall).
pub unsafe extern "thiscall" fn hook_free<B: GameHeapBackend>(
    _this: *mut c_void,
    ptr: *mut c_void,
) {
    unsafe { free::<B>(ptr) }
}

/// GameHeap::Size entry (thiscall).
pub unsafe extern "thiscall" fn hook_msize<B: GameHeapBackend>(
    _this: *mut c_void,
    ptr: *mut c_void,
) -> usize {
    unsafe { msize::<B>(ptr) }
}

/// GameHeap::Reallocate overload at 0x00AA4150.
pub unsafe extern "thiscall" fn hook_realloc_without_context<B: GameHeapBackend>(
    _this: *mut c_void,
    ptr: *mut c_void,
    new_size: usize,
) -> *mut c_void {
    unsafe { realloc::<B>(ptr, new_size) }
}

/// Resize through the 0x00AA4200 overload, which cleans up five stack arguments.
///
/// # Safety
///
/// A non-null pointer must name a live allocation accepted by the game heap.
pub unsafe extern "thiscall" fn hook_realloc<B: GameHeapBackend>(
    _this: *mut c_void,
    ptr: *mut c_void,
    new_size: usize,
    _file: u32,
    _line: u32,
    _function: u32,
) -> *mut c_void {
    unsafe { realloc::<B>(ptr, new_size) }
}

#[cfg(test)]
mod tests {
    use core::{arch::asm, ptr::null_mut};

    use super::*;
    use crate::mods::heap_replacer::gheap::{allocator::Gheap, pool, vanilla_large_heap};
    use crate::mods::heap_replacer::mimalloc_heap::{self, MimallocHeap};

    /// Define a caller of `hook_realloc::<$backend>` that pushes the native
    /// caller's five stack arguments and restores the caller's stack even if
    /// the detour used the wrong cleanup.
    macro_rules! context_realloc {
        ($name:ident, $backend:ty) => {
            unsafe fn $name(ptr: *mut c_void, size: usize) -> (*mut c_void, bool) {
                let result;
                let balanced: u32;
                unsafe {
                    asm!(
                        "push esi",
                        "sub esp, 8",
                        "mov esi, esp",
                        "push 0",
                        "push 0",
                        "push 0",
                        "push edx",
                        "push eax",
                        "call {realloc}",
                        "cmp esp, esi",
                        "sete dl",
                        "movzx edx, dl",
                        "mov esp, esi",
                        "add esp, 8",
                        "pop esi",
                        realloc = sym hook_realloc::<$backend>,
                        inlateout("eax") ptr => result,
                        inlateout("edx") size => balanced,
                        in("ecx") null_mut::<c_void>(),
                        clobber_abi("C"),
                    );
                }
                (result, balanced != 0)
            }
        };
    }

    context_realloc!(gheap_context_realloc, Gheap);
    context_realloc!(mimalloc_context_realloc, MimallocHeap);

    /// Grow, shrink, fail, and release through one context realloc entry.
    /// Returns the final grown pointer, released by the last call.
    fn exercise_context_realloc(
        context_realloc: unsafe fn(*mut c_void, usize) -> (*mut c_void, bool),
    ) -> *mut c_void {
        let (ptr, balanced) = unsafe { context_realloc(null_mut(), 16) };
        assert!(
            balanced,
            "realloc did not clean up all five stack arguments"
        );
        assert!(!ptr.is_null());
        unsafe { ptr.cast::<u8>().write_bytes(0xa5, 16) };

        let (grown, balanced) = unsafe { context_realloc(ptr, 32) };
        assert!(balanced);
        assert!(!grown.is_null());
        assert_eq!(
            unsafe { core::slice::from_raw_parts(grown.cast::<u8>(), 16) },
            &[0xa5; 16]
        );

        assert_eq!(unsafe { context_realloc(grown, 8) }, (grown, true));
        assert_eq!(
            unsafe { context_realloc(grown, usize::MAX) },
            (null_mut(), true)
        );
        assert_eq!(unsafe { grown.cast::<u8>().read() }, 0xa5);
        assert_eq!(unsafe { context_realloc(grown, 0) }, (null_mut(), true));
        grown
    }

    #[test]
    fn pool_resize_rejects_non_live_starts_without_disturbing_the_owner() {
        vanilla_large_heap::disable_default_tail_for_tests();
        assert!(pool::init());
        let ptr = pool::alloc(1280);
        assert!(!ptr.is_null());
        unsafe { ptr.cast::<u8>().write_bytes(0x5a, 1280) };
        let interior = ptr.wrapping_byte_add(4);
        let virgin = ptr.wrapping_byte_add(1280);
        assert!(!pool::ptr_info(virgin).unwrap().issued);
        // Small requests exercise the old return-in-place decision without
        // reading from an unissued or freed address.
        let invalid = unsafe { hook_realloc_without_context::<Gheap>(null_mut(), interior, 4) };
        let unissued = unsafe { crt::hook_realloc::<Gheap>(virgin, 4) };
        let copied = unsafe { crt::hook_recalloc::<Gheap>(interior, 1, 4) };
        assert!(!pool::ptr_info(ptr).unwrap().is_free);
        assert_eq!(unsafe { ptr.cast::<u32>().read() }, 0x5a5a5a5a);
        assert!(pool::free(ptr));
        let freed = unsafe { crt::hook_realloc::<Gheap>(ptr, 4) };
        assert_eq!([invalid, unissued, copied, freed], [null_mut(); 4]);
        assert!(pool::ptr_info(ptr).unwrap().is_free);
    }

    #[test]
    fn live_pool_recalloc_preserves_source_and_zeroes_growth() {
        vanilla_large_heap::disable_default_tail_for_tests();
        assert!(pool::init());
        let ptr = pool::alloc(96);
        assert!(!ptr.is_null());
        unsafe { ptr.cast::<u8>().write_bytes(0xa5, 96) };
        let grown = unsafe { crt::hook_recalloc::<Gheap>(ptr, 2, 96) };
        assert!(!grown.is_null());
        let bytes = unsafe { core::slice::from_raw_parts(grown.cast::<u8>(), 192) };
        assert_eq!(&bytes[..96], &[0xa5; 96]);
        assert_eq!(&bytes[96..], &[0; 96]);
        unsafe { crt::hook_free::<Gheap>(grown) };
    }

    #[test]
    fn gheap_context_realloc_preserves_stack_and_allocation() {
        vanilla_large_heap::disable_default_tail_for_tests();
        assert!(pool::init());
        let released = exercise_context_realloc(gheap_context_realloc);
        assert!(pool::ptr_info(released.cast_const()).unwrap().is_free);
    }

    #[test]
    fn mimalloc_context_realloc_preserves_stack_and_allocation() {
        mimalloc_heap::initialize();
        exercise_context_realloc(mimalloc_context_realloc);
    }
}
