//! Run DrawScene's actual partition windows in the supported image.
//!
//! The fixture maps FalloutNV.exe privately. Each window runs from a
//! synthetic DrawScene frame and appends through the native pointer list and
//! node pool. Only the windows' continuations are replaced with `ret`, so
//! each case returns to the harness where DrawScene would continue its loop.

use super::*;
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use std::ffi::c_void;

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

/// Synthetic frame in bytes: EBP sits above every local the windows touch.
const FRAME: usize = 0x200;
const EBP: usize = 0x180;
const TASK: usize = 0x58;
const MAIN: usize = 0x44;
const COMMON: usize = 0x38;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Target {
    Task,
    Main,
    Common,
}

/// Call `entry` with EBP pointing into `frame`. The window ends at a `ret`.
unsafe fn run(entry: *mut c_void, ebp: *mut u8) {
    // SAFETY: the window reads and writes only EBP-relative locals inside
    // `frame` and calls the native thiscall append, which returns with `ret 4`
    // after its one pushed argument. EBP is saved and restored around it.
    unsafe {
        core::arch::asm!(
            "push ebp",
            "mov ebp, edx",
            "call eax",
            "pop ebp",
            inout("eax") entry => _,
            inout("edx") ebp => _,
            clobber_abi("C"),
        );
    }
}

/// The frame is a `u32` buffer, so every EBP-relative local is 4-aligned.
fn local<T>(frame: &mut [u32], offset: usize) -> *mut T {
    frame[(EBP - offset) / 4..].as_mut_ptr().cast()
}

/// Run one window and report which DrawScene list received `item`.
fn route(image: &NativeImage, entry: usize, setup: impl Fn(&mut [u32])) -> Target {
    let mut frame = vec![0u32; FRAME / 4];
    setup(&mut frame);
    let ebp = frame[EBP / 4..].as_mut_ptr().cast::<u8>();
    unsafe { run(image.address(entry), ebp) };
    let lists = [
        (Target::Task, TASK),
        (Target::Main, MAIN),
        (Target::Common, COMMON),
    ]
    .map(|(target, offset)| (target, unsafe { local::<List>(&mut frame, offset).read() }));
    let filled: Vec<_> = lists.iter().filter(|(_, list)| list.count != 0).collect();
    assert_eq!(filled.len(), 1, "exactly one list receives the leaf");
    let (target, list) = filled[0];
    assert_eq!(list.count, 1);
    assert_eq!(list.head, list.tail);
    // Every case appends the same sentinel pointer through its local.
    assert_eq!(unsafe { (*list.tail).item }, SENTINEL as *mut c_void);
    *target
}

const SENTINEL: usize = 0x5157_1EAF;

fn cell(image: &NativeImage, cell: u32, slot: u32) -> Target {
    route(image, 0x0087_36F3, |frame| unsafe {
        local::<u32>(frame, 0x128).write(cell);
        local::<u32>(frame, 0x130).write(slot);
        local::<usize>(frame, 0x140).write(SENTINEL);
    })
}

fn land_lod(image: &NativeImage) -> Target {
    route(image, 0x0087_34B6, |frame| unsafe {
        local::<usize>(frame, 0x4C).write(SENTINEL);
    })
}

#[test]
#[ignore = "requires the supported FalloutNV.exe fixture"]
fn terrain_leaves_take_the_single_threaded_list() {
    let image = NativeImage::load();
    let delta = (image.address(0x400000) as usize).wrapping_sub(0x400000);
    verify_context(delta).unwrap();
    // Return to the harness at each window's native continuation.
    for (name, address, original) in [
        ("cell leaf continuation", 0x0087_372A, 0xE9),
        ("LODRoot child 1 fetch", 0x0087_34C2, 0x6A),
    ] {
        let original: &'static [u8] = Box::leak(Box::new([original]));
        OwnedCodePatch::new(name, image.address(address) as usize, original, &[0xC3])
            .apply()
            .unwrap()
            .unwrap();
    }
    // Seed the native pool through its own release path, so AddTail never
    // grows it through the engine allocator.
    type Release = unsafe extern "thiscall" fn(*mut List, *mut Node);
    let release: Release = unsafe { std::mem::transmute(image.address(0x4a49e0)) };
    super::super::scene_appends::tests::reset_stashes();
    let mut nodes = Vec::from_iter((0..256).map(|_| Node::default()));
    let mut scratch = List::default();
    for node in &mut nodes {
        unsafe { release(&mut scratch, node) };
    }

    let slots = [0, 1, 2, 3, 4, 5, 6, 7];
    let parity = |i: u32| {
        if i % 2 == 1 {
            Target::Task
        } else {
            Target::Main
        }
    };
    // Unchanged code: terrain shares the occlusion-frustum lists. This is the
    // MT-only path that the owner's report isolates.
    for i in 0..4 {
        for slot in slots {
            assert_eq!(
                cell(&image, i, slot),
                parity(i),
                "native cell {i} slot {slot}"
            );
        }
    }
    assert_eq!(land_lod(&image), Target::Task);

    for patch in [
        land_lod_patch(image.address(LAND_LOD_ADDRESS) as usize),
        cell_land_patch(image.address(CELL_LAND_ADDRESS) as usize),
    ] {
        patch.apply().unwrap().unwrap();
    }
    for i in 0..4 {
        for slot in slots {
            let expected = if slot == 2 { Target::Common } else { parity(i) };
            assert_eq!(
                cell(&image, i, slot),
                expected,
                "patched cell {i} slot {slot}"
            );
        }
    }
    assert_eq!(land_lod(&image), Target::Common);

    // The shipped DrawScene append hook owns both windows' AddTail calls.
    use super::super::scene_appends;
    scene_appends::DELTA.store(delta, std::sync::atomic::Ordering::Relaxed);
    let hooks = [CELL_LAND_ADDRESS + 38, LAND_LOD_ADDRESS + 3].map(|site| unsafe {
        let hook = libpsycho::os::windows::hook::callsite::Rel32CallHook::new(
            "DrawScene append",
            image.address(site),
            scene_appends::append as scene_appends::Append,
        )
        .unwrap();
        assert_eq!(hook.predecessor_address(), image.address(0x4ed8c0) as usize);
        hook.enable().unwrap();
        hook
    });
    for i in 0..4 {
        for slot in slots {
            let expected = if slot == 2 { Target::Common } else { parity(i) };
            assert_eq!(
                cell(&image, i, slot),
                expected,
                "batched cell {i} slot {slot}"
            );
        }
    }
    assert_eq!(land_lod(&image), Target::Common);
    for hook in &hooks {
        hook.disable().unwrap();
    }
    scene_appends::tests::reset_stashes();
    drop(nodes);
}
