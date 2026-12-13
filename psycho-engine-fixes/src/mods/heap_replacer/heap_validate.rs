//! Heap pointer validation for safe cross-heap routing.
//!
//! When multiple CRT heaps coexist (game's embedded CRT, system CRT,
//! plugin CRTs), freeing a pointer through the wrong heap causes
//! corruption. Mode 2 caches process heap handles before publishing its
//! hooks. Lifetime-guard installers fill the same snapshot during core
//! startup, before the game's CRT heap exists, so the native allocator modes'
//! classifier also checks heaps created after it.

use std::sync::OnceLock;

use libc::c_void;
use libpsycho::os::windows::winapi;

/// Cached list of process heap handles, populated once.
static HEAP_HANDLES: OnceLock<Vec<isize>> = OnceLock::new();

fn process_heap_handles() -> &'static [isize] {
    HEAP_HANDLES.get_or_init(|| {
        let heaps = winapi::get_process_heaps();

        log::debug!(
            "[HEAP] Cached {} process heap handles for pointer checks",
            heaps.len()
        );

        heaps
    })
}

/// Populate the cache before installing the mode-2 allocator hooks.
pub fn init_heap_cache() {
    process_heap_handles();
}

/// Free a pointer through the correct Windows heap.
/// Returns true if freed successfully, false if no heap owns it.
pub unsafe fn heap_validated_free(ptr: *mut c_void) -> bool {
    let heaps = match HEAP_HANDLES.get() {
        Some(h) => h,
        None => return false,
    };

    if let Some(heap) = winapi::find_owning_heap(heaps, ptr as *const c_void) {
        return unsafe { winapi::heap_free(heap, ptr) };
    }

    false
}

/// Get the size of a pointer through the correct Windows heap.
/// Returns usize::MAX if no heap owns it.
pub unsafe fn heap_validated_size(ptr: *const c_void) -> usize {
    if ptr.is_null() {
        return usize::MAX;
    }

    if let Some(heap) = winapi::find_owning_heap(process_heap_handles(), ptr) {
        return unsafe { winapi::heap_size(heap, ptr) };
    }

    usize::MAX
}

/// Windows-heap ownership step of the native allocator modes' classifier.
/// Returns usize::MAX if no current process heap owns it.
///
/// The cached snapshot is taken during core startup at the GetStartupInfoA
/// barrier (`0x00ECC372`). The game's own CRT creates its heap afterwards in
/// `_heap_init` (`0x00ECC3CB`), and later plugins may create more heaps. A
/// cache miss therefore re-enumerates the process heaps and validates only
/// handles the snapshot lacks. This is for cold lifetime guards: a miss
/// allocates one handle list, and HeapValidate is expensive. Mode 2's
/// foreign-pointer paths keep the unchanged snapshot.
pub unsafe fn native_mode_heap_validated_size(ptr: *const c_void) -> usize {
    let size = unsafe { heap_validated_size(ptr) };
    if size != usize::MAX || ptr.is_null() {
        return size;
    }

    let cached = process_heap_handles();
    let current = winapi::get_process_heaps();
    let late_heaps: Vec<isize> = current
        .into_iter()
        .filter(|heap| !cached.contains(heap))
        .collect();
    match winapi::find_owning_heap(&late_heaps, ptr) {
        Some(heap) => unsafe { winapi::heap_size(heap, ptr) },
        None => usize::MAX,
    }
}

/// Realloc a pointer through the correct Windows heap.
/// Returns null if no heap owns the original pointer.
pub unsafe fn heap_validated_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    let heaps = match HEAP_HANDLES.get() {
        Some(h) => h,
        None => return std::ptr::null_mut(),
    };

    if let Some(heap) = winapi::find_owning_heap(heaps, ptr as *const c_void) {
        return unsafe { winapi::heap_realloc(heap, ptr, size) };
    }

    std::ptr::null_mut()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_validates_a_live_crt_allocation_without_startup_cache() {
        let ptr = unsafe { libc::malloc(128) };
        assert!(!ptr.is_null());
        let size = unsafe { heap_validated_size(ptr.cast_const()) };
        unsafe { libc::free(ptr) };
        assert_ne!(size, usize::MAX);
        assert!(size >= 128);
    }
}
