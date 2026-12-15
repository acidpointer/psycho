//! Exercise the supported image's actual pointer list, pool and lock in isolation.

use super::*;
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use libpsycho::os::windows::{hook::callsite::Rel32CallHook, winapi::get_current_thread_id};
use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering::Relaxed};

static ENTRIES: AtomicUsize = AtomicUsize::new(0);
type Release = unsafe extern "thiscall" fn(*mut List, *mut Node);
static RELEASE: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

unsafe extern "thiscall" fn forward_release(list: *mut List, node: *mut Node) {
    // The test thread installs this hook only while the fixture is mapped.
    let original: Release = unsafe { std::mem::transmute(RELEASE.load(Relaxed)) };
    unsafe { original(list, node) }
}

// The lock calls its GetCurrentThreadId wrapper once per entry, before retrying.
unsafe extern "C" fn counted_thread_id() -> u32 {
    ENTRIES.fetch_add(1, Relaxed);
    get_current_thread_id()
}

#[test]
#[ignore = "requires the supported FalloutNV.exe fixture"]
fn scene_list_recycles_native_nodes_in_one_lock() {
    let image = NativeImage::load();
    let delta = (image.address(0x400000) as usize).wrapping_sub(0x400000);
    let counter = unsafe {
        Rel32CallHook::new(
            "count pool entries",
            image.address(0x40fc03),
            counted_thread_id as unsafe extern "C" fn() -> u32,
        )
        .unwrap()
    };
    counter.enable().unwrap();
    type Append = unsafe extern "thiscall" fn(*mut List, *const *mut c_void);
    // All routine addresses belong to the fingerprinted, relocated x86 image.
    let append: Append = unsafe { std::mem::transmute(image.address(0x4ed8c0)) };
    let release: Release = unsafe { std::mem::transmute(image.address(0x4a49e0)) };
    let native: Clear = unsafe { std::mem::transmute(image.address(0x4ed900)) };
    let pool = image.address(0x11c5f58).cast::<*mut Node>();
    let mut list = List::default();
    // Seed via the native release path so no process-owned pool growth is needed.
    let mut nodes = Vec::from_iter((0..4097).map(|_| Node::default()));
    for node in &mut nodes {
        unsafe { release(&mut list, node) };
    }
    let mut payload = 123u32;
    let item = (&raw mut payload).cast::<c_void>();
    for count in [0, 1, 4096, 4097, 2] {
        for optimized in [false, true] {
            let mut order = Vec::new();
            for _ in 0..count {
                unsafe { append(&mut list, &item) };
                order.push(list.tail);
                assert_eq!(unsafe { (*list.tail).item }, item);
            }
            assert_eq!(list.count, count);
            let remainder = unsafe { *pool };
            ENTRIES.store(0, Relaxed);
            if optimized {
                unsafe { clear_at(&mut list, delta) };
            } else {
                unsafe { native(&mut list) };
            }
            let entries = ENTRIES.load(Relaxed);
            assert!(list.head.is_null() && list.tail.is_null() && list.count == 0);
            assert_eq!(payload, 123);
            let mut cursor = unsafe { *pool };
            for expected in order.into_iter().rev() {
                assert_eq!(cursor, expected);
                unsafe {
                    assert!((*cursor).prev.is_null() && (*cursor).item.is_null());
                    cursor = (*cursor).next;
                }
            }
            assert_eq!(cursor, remainder);
            assert_eq!(
                entries,
                if optimized { count.min(1) } else { count } as usize
            );
        }
    }
    // A later change inside RemoveAll must route through the original chain.
    // Forward each node to the real routine, then observe its lock entries.
    let forward = unsafe {
        Rel32CallHook::new(
            "forward release",
            image.address(0x4ed92c),
            forward_release as Release,
        )
        .unwrap()
    };
    RELEASE.store(forward.original() as *mut c_void, Relaxed);
    forward.enable().unwrap();
    unsafe {
        append(&mut list, &item);
        append(&mut list, &item);
        ENTRIES.store(0, Relaxed);
        clear_at(&mut list, delta);
    }
    forward.disable().unwrap();
    RELEASE.store(ptr::null_mut(), Relaxed);
    assert_eq!(ENTRIES.load(Relaxed), 2);
    assert!(list.head.is_null() && list.tail.is_null() && list.count == 0);
    counter.disable().unwrap();
}
