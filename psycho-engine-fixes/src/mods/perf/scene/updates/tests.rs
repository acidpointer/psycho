//! Run the supported PE's full downward pass and native virtual dispatch on
//! fixed backing storage. Only the private image and its inputs are modified.

use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use std::time::Instant;

type Node = [usize; 0xac / 4];
type Update = unsafe extern "thiscall" fn(*mut Node, *mut [u32; 3], u32);

struct Tree {
    root: Vec<Node>,
    children: Vec<Node>,
    slots: Vec<usize>,
    bounds: Vec<[f32; 4]>,
}

impl Tree {
    fn new(image: &NativeImage, count: u16, flags: usize, scattered: bool) -> Self {
        let n = usize::from(count);
        let mut node = [0; 0xac / 4];
        node[0] = image.address(0x109b5ac) as usize;
        for word in [0, 4, 8, 12] {
            node[0x34 / 4 + word] = 1f32.to_bits() as usize;
        }
        let mut roots = vec![node];
        let root = &mut roots[0];
        let mut children = vec![node; n];
        let mut bounds = vec![[0.; 4]; n + 1];
        let mut slots = Vec::with_capacity(n);
        root[0x30 / 4] = flags;
        root[0x58 / 4] = 3.25f32.to_bits() as usize;
        root[0x20 / 4] = bounds[0].as_mut_ptr() as usize;
        for (i, child) in children.iter_mut().enumerate() {
            child[0x18 / 4] = root.as_mut_ptr() as usize;
            child[0x58 / 4] = (i as f32 + 1.).to_bits() as usize;
            slots.push(child.as_mut_ptr() as usize);
        }
        if scattered {
            // Same nodes and traversal for each timing. Vary only placement
            // relative to the slot array, using a fixed permutation.
            let mut state = 1u32;
            for i in (1..n).rev() {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                slots.swap(i, state as usize % (i + 1));
            }
        }
        root[0xa0 / 4] = slots.as_mut_ptr() as usize;
        root[0xa4 / 4] = n | n << 16;
        root[0xa8 / 4] = n;
        Self {
            root: roots,
            children,
            slots,
            bounds,
        }
    }

    fn run(&mut self, image: &NativeImage, rounds: usize) -> f64 {
        // SAFETY: PE32 thiscall, caller holds the image, root, slot array,
        // children and preallocated bounds fixed through every recursive call.
        // No collision objects, controllers, allocation or live game state.
        let update: Update = unsafe { std::mem::transmute(image.address(0xa5dd70)) };
        let mut data = [0; 3];
        let start = Instant::now();
        for _ in 0..rounds {
            unsafe { update(self.root.as_mut_ptr(), &mut data, 0) };
        }
        start.elapsed().as_secs_f64() * 1e9 / rounds as f64
    }
}

/// Address the production windows at the private image's load base.
pub(super) fn relocated(image: &NativeImage) -> (&'static super::Windows, usize) {
    let delta = (image.address(0x400000) as usize).wrapping_sub(0x400000);
    // ModificationTransaction requires static descriptors. Leak only one
    // immutable descriptor set per explicit test, never the PE mapping.
    super::IMAGE_DELTA.set(delta);
    let call = Box::leak(Box::new(super::call_bytes(delta)));
    (Box::leak(Box::new(super::windows(delta, call))), delta)
}

#[test]
#[ignore = "requires the supported FalloutNV.exe offline fixture"]
fn scene_updates_match_native() {
    let image = NativeImage::load();
    let (sites, delta) = relocated(&image);
    for flags in [
        0,
        1 << 13,
        1 << 19,
        (1 << 19) | (1 << 13) | 1,
        (1 << 19) | 1,
    ] {
        for n in [0, 1, 3, 4, 5, 6, 33, u16::MAX] {
            let mut tree = Tree::new(&image, n, flags, false);
            tree.bounds[0] = [2., -1., 4., 8.];
            // Rotate and scale the parent. Include inheritance, holes,
            // missing and signed-zero bounds, then seed and merge in order.
            let parent = &mut tree.root[0];
            parent[0x34 / 4] = 0;
            parent[0x38 / 4] = (-1f32).to_bits() as usize;
            parent[0x40 / 4] = 1f32.to_bits() as usize;
            parent[0x44 / 4] = 0;
            parent[0x64 / 4] = 0.625f32.to_bits() as usize;
            for (i, child) in tree.children.iter_mut().enumerate() {
                if i % 7 == 1 {
                    tree.slots[i] = 0;
                    parent[0xa8 / 4] -= 1;
                    child[0x18 / 4] = 0;
                }
                if i % 3 == 2 {
                    child[0x30 / 4] = 1 << 9;
                }
                child[0x5c / 4] = (-0.375f32).to_bits() as usize;
                child[0x64 / 4] = 1.3f32.to_bits() as usize;
                if i != 0 {
                    let bound = &mut tree.bounds[i + 1];
                    *bound = [
                        i as f32,
                        (i % 9) as f32,
                        3.5,
                        if i < 4 { -0. } else { 1.25 },
                    ];
                    child[0x20 / 4] = bound.as_mut_ptr() as usize;
                }
            }
            let input = (tree.root[0], tree.children.clone(), tree.bounds.clone());
            tree.run(&image, 1);
            let expected = (tree.root[0], tree.children.clone(), tree.bounds.clone());
            tree.root[0] = input.0;
            tree.children.copy_from_slice(&input.1);
            tree.bounds.copy_from_slice(&input.2);
            let _installed = super::apply(sites, delta).unwrap();
            tree.run(&image, 1);
            assert_eq!(tree.root[0], expected.0);
            for (actual, native) in tree.children.iter().zip(&expected.1) {
                assert_eq!(actual, native);
            }
            for (actual, native) in tree.bounds.iter().zip(expected.2) {
                assert_eq!(actual.map(f32::to_bits), native.map(f32::to_bits));
            }
        }
    }
}

#[test]
#[ignore = "requires the supported FalloutNV.exe offline fixture"]
fn scene_updates_benchmark() {
    let image = NativeImage::load();
    let (sites, delta) = relocated(&image);
    for (count, scattered, merge) in [
        (1, false, false),
        (32, false, false),
        (1024, true, false),
        (65535, false, false),
        (65535, true, false),
        (1024, true, true),
    ] {
        let mut tree = Tree::new(&image, count, 1 << 19, scattered);
        if merge {
            // A positive first bound switches the rest of the traversal to
            // the untouched merge loop. Exercise the same transforms there.
            for (i, child) in tree.children.iter_mut().enumerate() {
                let bound = &mut tree.bounds[i + 1];
                *bound = [i as f32, 0., 0., 1.];
                child[0x20 / 4] = bound.as_mut_ptr() as usize;
            }
        }
        let rounds = 262144 / usize::from(count);
        let mut samples = [[0.; 9]; 2];
        for i in 0..9 {
            for j in 0..2 {
                let k = (i + j) % 2;
                let _installed = (k == 1).then(|| super::apply(sites, delta).unwrap());
                tree.run(&image, 1);
                samples[k][i] = tree.run(&image, rounds);
                assert_eq!(tree.children[0][0x8c / 4], 4.25f32.to_bits() as usize);
                assert_eq!(
                    tree.children[usize::from(count) - 1][0x8c / 4],
                    (3.25 + f32::from(count)).to_bits() as usize
                );
            }
        }
        for (label, mut times) in ["native", "patched"].into_iter().zip(samples) {
            times.sort_by(f64::total_cmp);
            println!(
                "{count} scattered={scattered} merge={merge} {label} ns/traversal {times:.1?}"
            );
        }
    }
}

#[test]
#[ignore = "requires the supported FalloutNV.exe offline fixture"]
fn scene_updates_respect_existing_code() {
    let image = NativeImage::load();
    let (sites, delta) = relocated(&image);
    let previous = sites[0].patch.apply().unwrap().unwrap();
    // Emulate a second owner acquiring the same code. Undo only new writes.
    drop(super::apply(sites, delta).unwrap());
    assert!(sites[0].patch.is_applied());
    previous.restore().unwrap();

    // A conflict in a replaced body, math provider or the shared CRT
    // must veto even the first window. Never execute the altered code.
    for address in [
        0xa5de75, 0x62c279, 0x62c2bc, 0x43f8e3, 0x4b459e, 0x416870, 0x408840, 0x40884a, 0x408860,
        0xec6cde, 0xec6d77, 0xed5abb,
    ] {
        let changed = image.address(address).cast::<u8>();
        // SAFETY: writable, isolated mapping with no concurrent readers.
        let original = unsafe { changed.replace(0xcc) };
        assert!(super::apply(sites, delta).is_err());
        assert_eq!(unsafe { changed.replace(original) }, 0xcc);
        assert!(sites.iter().all(|site| !site.patch.is_applied()));
    }
}

#[test]
#[ignore = "requires the supported FalloutNV.exe offline fixture"]
fn scene_late_entry_and_changed_bound_operand_reject_full_activation() {
    let image = NativeImage::load();
    let (sites, delta) = relocated(&image);
    let patch = super::apply(sites, delta).unwrap();
    let entry = image.address(0x62c250).cast::<u8>();
    // Conflicting bytes are examined only, never executed.
    let original = unsafe { entry.replace(0xcc) };
    let stale = super::live(sites, delta);
    unsafe { entry.write(original) };
    drop(patch);
    let operand = image.address(0xa5de32).cast::<u8>();
    let original = unsafe { operand.replace(0) };
    let accepted = super::apply(sites, delta).is_ok();
    unsafe { operand.write(original) };
    assert!(!stale, "a replaced entry still reports active");
    assert!(!accepted, "the fallback bound operand was ignored");
}
