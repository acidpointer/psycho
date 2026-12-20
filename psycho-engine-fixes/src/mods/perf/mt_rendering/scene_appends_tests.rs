//! Compare batched appends with the supported image's own `AddTail`.
//!
//! The fixture maps FalloutNV.exe privately with real kernel32 imports. The
//! native pool, lock, grow and release run unchanged; only `append_at`
//! replaces the `AddTail` call.

use super::*;
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use libpsycho::os::windows::hook::callsite::Rel32CallHook;
use std::{
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Instant,
};

static ENTRIES: AtomicUsize = AtomicUsize::new(0);
static LINKS: AtomicUsize = AtomicUsize::new(0);
static LINK_ORIGINAL: AtomicUsize = AtomicUsize::new(0);

// The native lock calls its GetCurrentThreadId wrapper once per entry.
unsafe extern "C" fn counted_thread_id() -> u32 {
    ENTRIES.fetch_add(1, Relaxed);
    get_current_thread_id()
}

type Link = unsafe extern "thiscall" fn(*mut List, *mut Node);
unsafe extern "thiscall" fn forward_link(list: *mut List, node: *mut Node) {
    LINKS.fetch_add(1, Relaxed);
    let original: Link = unsafe { std::mem::transmute(LINK_ORIGINAL.load(Relaxed)) };
    unsafe { original(list, node) }
}

/// Drop every stash: their nodes belong to a fixture that is about to unmap.
pub(in super::super) fn reset_stashes() {
    for slot in &SLOTS {
        slot.head.store(ptr::null_mut(), Relaxed);
        slot.owner.store(0, Relaxed);
    }
}

struct Fixture {
    image: NativeImage,
    delta: usize,
    nodes: Vec<Node>,
}

impl Fixture {
    fn new(count: usize) -> Self {
        reset_stashes();
        let image = NativeImage::load();
        let delta = (image.address(0x400000) as usize).wrapping_sub(0x400000);
        DELTA.store(delta, Relaxed);
        let mut nodes = Vec::from_iter((0..count).map(|_| Node::default()));
        let mut scratch = List::default();
        for node in &mut nodes {
            unsafe { self::release(&image, &mut scratch, node) };
        }
        Self {
            image,
            delta,
            nodes,
        }
    }

    fn native(&self) -> Append {
        unsafe { std::mem::transmute(self.image.address(APPEND)) }
    }

    fn clear(&self, list: &mut List) {
        type Clear = unsafe extern "thiscall" fn(*mut List);
        let clear: Clear = unsafe { std::mem::transmute(self.image.address(0x4ed900)) };
        unsafe { clear(list) };
    }

    fn free_nodes(&self) -> usize {
        let mut cursor = unsafe { *self.image.address(FREE_HEAD).cast::<*mut Node>() };
        let mut count = 0;
        while !cursor.is_null() {
            count += 1;
            cursor = unsafe { (*cursor).next };
        }
        count
    }

    fn owns(&self, node: *mut Node) -> bool {
        self.nodes.as_ptr_range().contains(&node.cast_const())
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        reset_stashes();
    }
}

unsafe fn release(image: &NativeImage, list: *mut List, node: *mut Node) {
    type Release = unsafe extern "thiscall" fn(*mut List, *mut Node);
    let release: Release = unsafe { std::mem::transmute(image.address(0x4a49e0)) };
    unsafe { release(list, node) };
}

fn stashed() -> usize {
    SLOTS
        .iter()
        .map(|slot| {
            let mut cursor = slot.head.load(Relaxed);
            let mut count = 0;
            while !cursor.is_null() {
                count += 1;
                cursor = unsafe { (*cursor).next };
            }
            count
        })
        .sum()
}

/// Head-to-tail items, checking every `prev`/`next` pair and the count.
fn walk(list: &List) -> Vec<(*mut Node, *mut c_void)> {
    let mut seen = Vec::new();
    let mut previous = ptr::null_mut();
    let mut cursor = list.head;
    while !cursor.is_null() {
        unsafe {
            assert_eq!((*cursor).prev, previous);
            seen.push((cursor, (*cursor).item));
            previous = cursor;
            cursor = (*cursor).next;
        }
    }
    assert_eq!(list.tail, previous);
    assert_eq!(list.count as usize, seen.len());
    seen
}

#[test]
#[ignore = "requires the supported FalloutNV.exe fixture"]
fn batched_appends_build_native_lists() {
    const SEEDED: usize = 600;
    let fixture = Fixture::new(SEEDED);
    let counter = unsafe {
        Rel32CallHook::new(
            "count pool lock entries",
            fixture.image.address(0x40fc03),
            counted_thread_id as unsafe extern "C" fn() -> u32,
        )
        .unwrap()
    };
    counter.enable().unwrap();
    let native = fixture.native();
    let mut items = [0u32; 200];
    for count in [0usize, 1, 31, 32, 33, 200] {
        let mut native_list = List::default();
        let mut batched = List::default();
        ENTRIES.store(0, Relaxed);
        for item in &mut items[..count] {
            let item = (item as *mut u32).cast::<c_void>();
            unsafe { native(&mut native_list, &item) };
        }
        assert_eq!(ENTRIES.swap(0, Relaxed), count);
        let before = stashed();
        for item in &mut items[..count] {
            let item = (item as *mut u32).cast::<c_void>();
            unsafe { append_at(&mut batched, &item, fixture.delta) };
        }
        // One lock entry per refill of up to BATCH nodes.
        let refills = ENTRIES.swap(0, Relaxed);
        assert_eq!(refills, (count.saturating_sub(before)).div_ceil(BATCH));
        let expected: Vec<_> = walk(&native_list)
            .into_iter()
            .map(|(_, item)| item)
            .collect();
        let actual = walk(&batched);
        assert_eq!(
            actual.iter().map(|(_, item)| *item).collect::<Vec<_>>(),
            expected
        );
        // Batched nodes come from the native pool and never alias a live node.
        for (node, _) in &actual {
            assert!(fixture.owns(*node));
            assert!(walk(&native_list).iter().all(|(other, _)| other != node));
        }
        fixture.clear(&mut native_list);
        fixture.clear(&mut batched);
        assert_eq!(fixture.free_nodes() + stashed(), SEEDED, "nodes conserved");
    }
    counter.disable().unwrap();
}

#[test]
#[ignore = "requires the supported FalloutNV.exe fixture"]
fn changed_add_tail_uses_the_original_chain() {
    let fixture = Fixture::new(64);
    // A later hook inside AddTail changes a bypassed body.
    let forward = unsafe {
        Rel32CallHook::new(
            "forward link",
            fixture.image.address(0x4ed8e6),
            forward_link as Link,
        )
        .unwrap()
    };
    LINK_ORIGINAL.store(forward.original() as usize, Relaxed);
    forward.enable().unwrap();
    let mut list = List::default();
    let mut item = 7u32;
    let item = (&raw mut item).cast::<c_void>();
    LINKS.store(0, Relaxed);
    for _ in 0..3 {
        unsafe { append_at(&mut list, &item, fixture.delta) };
    }
    assert_eq!(LINKS.load(Relaxed), 3);
    assert_eq!(stashed(), 0);
    assert_eq!(walk(&list).len(), 3);
    forward.disable().unwrap();
    fixture.clear(&mut list);
    assert_eq!(fixture.free_nodes(), 64);
}

#[test]
#[ignore = "requires the supported FalloutNV.exe fixture; prints timings"]
fn scene_append_benchmark() {
    const N: usize = 4096;
    let fixture = Fixture::new(N + 2 * BATCH);
    let native = fixture.native();
    let mut item = 1u32;
    let item = (&raw mut item).cast::<c_void>();
    let mut times = [[0f64; 9]; 2];
    for round in 0..9 {
        for side in [round % 2, 1 - round % 2] {
            let mut list = List::default();
            let start = Instant::now();
            for _ in 0..N {
                if side == 0 {
                    unsafe { native(&mut list, &item) };
                } else {
                    unsafe { append_at(&mut list, &item, fixture.delta) };
                }
            }
            times[side][round] = start.elapsed().as_secs_f64() * 1e9 / N as f64;
            assert_eq!(list.count as usize, N);
            fixture.clear(&mut list);
        }
    }
    for (values, variant) in times.iter_mut().zip(["vanilla", "psycho"]) {
        values.sort_by(f64::total_cmp);
        println!(
            "DrawScene append {variant} {:.2} ns/append ({:.2}..{:.2})",
            values[4], values[2], values[6]
        );
    }
}
