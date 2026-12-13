//#![no_std]
// Copyright 2019 Octavian Oncescu

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;

extern crate libc;

pub mod heap;
pub mod process_info;

#[cfg(feature = "extended")]
mod extended;
#[cfg(feature = "extended")]
pub use extended::*;

unsafe extern "C" {
    /// Allocate zero-initialized `size` bytes.
    ///
    /// Returns a pointer to newly allocated zero-initialized memory, or null if
    /// out of memory.
    pub fn mi_zalloc(size: usize) -> *mut c_void;

    /// Allocate `size` bytes.
    ///
    /// Returns pointer to the allocated memory or null if out of memory.
    /// Returns a unique pointer if called with `size` 0.
    pub fn mi_malloc(size: usize) -> *mut c_void;

    /// Re-allocate memory to `newsize` bytes.
    ///
    /// Return pointer to the allocated memory or null if out of memory. If null
    /// is returned, the pointer `p` is not freed. Otherwise the original
    /// pointer is either freed or returned as the reallocated result (in case
    /// it fits in-place with the new size).
    ///
    /// If `p` is null, it behaves as [`mi_malloc`]. If `newsize` is larger than
    /// the original `size` allocated for `p`, the bytes after `size` are
    /// uninitialized.
    pub fn mi_realloc(p: *mut c_void, newsize: usize) -> *mut c_void;

    /// Allocate `size` bytes aligned by `alignment`, initialized to zero.
    ///
    /// Return pointer to the allocated memory or null if out of memory.
    ///
    /// Returns a unique pointer if called with `size` 0.
    pub fn mi_zalloc_aligned(size: usize, alignment: usize) -> *mut c_void;

    /// Allocate `size` bytes aligned by `alignment`.
    ///
    /// Return pointer to the allocated memory or null if out of memory.
    ///
    /// Returns a unique pointer if called with `size` 0.
    pub fn mi_malloc_aligned(size: usize, alignment: usize) -> *mut c_void;

    /// Re-allocate memory to `newsize` bytes, aligned by `alignment`.
    ///
    /// Return pointer to the allocated memory or null if out of memory. If null
    /// is returned, the pointer `p` is not freed. Otherwise the original
    /// pointer is either freed or returned as the reallocated result (in case
    /// it fits in-place with the new size).
    ///
    /// If `p` is null, it behaves as [`mi_malloc_aligned`]. If `newsize` is
    /// larger than the original `size` allocated for `p`, the bytes after
    /// `size` are uninitialized.
    pub fn mi_realloc_aligned(p: *mut c_void, newsize: usize, alignment: usize) -> *mut c_void;

    /// Free previously allocated memory.
    ///
    /// The pointer `p` must have been allocated before (or be null).
    pub fn mi_free(p: *mut c_void);

    /// Return the usable size of the block that starts exactly at `p`, or 0.
    ///
    /// Zero means `p` is outside every mimalloc page, beyond the page's
    /// committed blocks, or inside a block. A free block start also returns
    /// its size; this is a boundary query, not a liveness query. Any pointer
    /// value is accepted. Defined by Psycho's `c_src/psycho_static.c`.
    pub fn mi_psycho_block_start_size(p: *const c_void) -> usize;

    /// Return the usable size of the block that starts exactly at `p`, or 0,
    /// and store whether the block's first word is a valid keyed free-list
    /// link of its page.
    ///
    /// A block mimalloc holds as free always reports a link unless a stale
    /// write replaced it. An allocated block reports one only when its first
    /// word happens to decode to the page's NULL marker or a block start in
    /// the committed capacity. The answer is a snapshot. Requires
    /// `MI_ENCODE_FREELIST`. Defined by Psycho's `c_src/psycho_static.c`.
    pub fn mi_psycho_block_query(p: *const c_void, holds_free_link: *mut bool) -> usize;

    /// Return whether `p` lies inside any arena reserved by this process.
    ///
    /// Arena ranges remain reserved for the process lifetime. The query scans
    /// the arena table, so call it only after `mi_psycho_block_start_size`
    /// rejected `p`. Defined by Psycho's `c_src/psycho_static.c`.
    pub fn mi_psycho_arenas_contain(p: *const c_void) -> bool;
}

/// Global allocator using mimalloc.
///
/// Use this as the global allocator for your application:
///
/// ```rust
/// use libmimalloc::MiMalloc;
///
/// #[global_allocator]
/// static GLOBAL: MiMalloc = MiMalloc;
/// ```
pub struct MiMalloc;

unsafe impl GlobalAlloc for MiMalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        (unsafe { mi_malloc_aligned(layout.size(), layout.align()) }) as *mut u8
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        unsafe { mi_free(ptr as *mut c_void) };
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        (unsafe { mi_zalloc_aligned(layout.size(), layout.align()) }) as *mut u8
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        (unsafe { mi_realloc_aligned(ptr as *mut c_void, new_size, layout.align()) }) as *mut u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_frees_memory_malloc() {
        let ptr = unsafe { mi_malloc_aligned(8, 8) } as *mut u8;
        unsafe { mi_free(ptr as *mut c_void) };
    }

    #[test]
    fn it_frees_memory_zalloc() {
        let ptr = unsafe { mi_zalloc_aligned(8, 8) } as *mut u8;
        unsafe { mi_free(ptr as *mut c_void) };
    }

    #[test]
    fn it_frees_memory_realloc() {
        let ptr = unsafe { mi_malloc_aligned(8, 8) } as *mut u8;
        let ptr = unsafe { mi_realloc_aligned(ptr as *mut c_void, 8, 8) } as *mut u8;
        unsafe { mi_free(ptr as *mut c_void) };
    }
}
