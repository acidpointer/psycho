//! Offline timings of actual BSBatchRenderer registration and spare cleanup.
//! The owned PE mapping supplies the original map, lock and list operations.
//! No renderer, graphics device or game entry point is initialized.

use super::super::pass_pool;
use super::{DELTA, Get, HOOKS, install, lookup};
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use libpsycho::os::windows::patch::OwnedCodePatch;
use std::{ptr, time::Instant};

type Register = unsafe extern "thiscall" fn(*mut usize, *const usize, usize);
type Reset = unsafe extern "thiscall" fn(*mut usize);
const N: usize = 512;

#[test]
#[ignore = "requires the supported FalloutNV.exe"]
fn render_pass_benchmark() {
    let image = NativeImage::load();
    let delta = (image.address(0x400000) as usize).wrapping_sub(0x400000);
    DELTA.store(delta, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(install().unwrap(), HOOKS.len());
    for hook in &HOOKS {
        hook.disable().unwrap();
    }
    check_lookup(&image);
    // All function addresses belong to the fingerprinted relocated x86 image.
    let register: Register = unsafe { std::mem::transmute(image.address(0xb99c90)) };
    let reset: Reset = unsafe { std::mem::transmute(image.address(0xb63e90)) };
    let pool = image.address(0x11c5f58).cast::<usize>();
    let lock = image.address(0x11c5f80).cast::<[u32; 2]>();
    let mut nodes = vec![[0usize; 3]; N + 1];
    let mut group = [0usize; 26];
    let mut renderer = [0usize; 38];
    let mut buckets = [0usize; 37];
    let mut items = [[0usize; 3]; 16];
    let mut geometry = [0usize; 48];
    let mut shader = [0usize; 12];
    let mut alpha = [0usize; 7];
    // NiAlphaProperty flags from both RoadChunk03 geometries.
    alpha[6] = 0x12ec;
    shader[10] = 1f32.to_bits() as usize;
    shader[11] = 1f32.to_bits() as usize;
    geometry[0x9c / 4] = alpha.as_mut_ptr() as usize;
    geometry[0xa8 / 4] = shader.as_mut_ptr() as usize;
    let records: Vec<_> = (0..=N)
        .map(|_| [geometry.as_mut_ptr() as usize, 0x13eusize, 0, 0])
        .collect();
    renderer[2] = group.as_mut_ptr() as usize;
    renderer[3] = image.address(0x106cf68) as usize;
    renderer[4] = buckets.len();
    renderer[5] = buckets.as_mut_ptr() as usize;
    // Keys spaced one table length apart are a controlled collision workload.
    for (i, item) in items.iter_mut().enumerate() {
        let key = 0x13e + 37 * i;
        let bucket = &mut buckets[key % 37];
        *item = [*bucket, key, i];
        *bucket = item.as_mut_ptr() as usize;
    }
    let first = nodes.as_mut_ptr();
    // Exercise the native alpha-test prepend path with the same collision
    // chain, comparing the entire group and every node at the same address.
    renderer[6] = items.len();
    let record = [geometry.as_ptr() as usize, 0x0100013eusize, 0, 0];
    let mut prepend = || {
        group.fill(0);
        for (i, node) in nodes.iter_mut().enumerate() {
            let next = if i == N {
                0
            } else {
                first.wrapping_add(i + 1) as usize
            };
            *node = [next, 0, 0];
        }
        nodes[0] = [0, 0, record.as_ptr() as usize];
        group[16..20].copy_from_slice(&[
            first as usize,
            first as usize,
            first.wrapping_add(1) as usize,
            1,
        ]);
        group[25] = 1;
        for _ in 0..N {
            unsafe { register(renderer.as_mut_ptr(), record.as_ptr(), 0) };
        }
        (group, nodes.clone())
    };
    let expected = prepend();
    assert_eq!(expected.0[5 * 3 + 4], N + 1);
    HOOKS[0].enable().unwrap();
    assert_eq!(prepend(), expected);
    HOOKS[0].disable().unwrap();
    group.fill(0);
    nodes.fill([0; 3]);
    for (i, node) in nodes.iter_mut().take(N).enumerate() {
        node[0] = first.wrapping_add(i + 1) as usize;
    }
    let mut list = [0usize; 5];
    for depth in [1, 4, 16] {
        renderer[6] = depth;
        buckets[0x13e % 37] = items[depth - 1].as_mut_ptr() as usize;
        let mut run = || {
            // One active entry keeps this a warm registration. All further
            // nodes are available from the real bucket's local spare chain.
            nodes[0] = [0, 0, records[0].as_ptr() as usize];
            group[1] = first as usize;
            group[2] = first as usize;
            group[3] = first.wrapping_add(1) as usize;
            group[4] = 1;
            group[25] = 1;
            for record in &records[1..] {
                unsafe { register(renderer.as_mut_ptr(), record.as_ptr(), 0) };
            }
        };
        time(&format!("register depth={depth}"), N, &mut run, |enabled| {
            if enabled {
                HOOKS[0].enable().unwrap();
            } else {
                HOOKS[0].disable().unwrap();
            }
        });
        assert_eq!(group[2], first.wrapping_add(N) as usize);
        assert_eq!((group[3], group[4], group[25]), (0, N + 1, N + 1));
        for (i, node) in nodes.iter().enumerate() {
            assert_eq!(node[2], records[i].as_ptr() as usize);
            if i > 0 {
                assert_eq!(node[1], first.wrapping_add(i - 1) as usize);
            }
            if i < N {
                assert_eq!(node[0], first.wrapping_add(i + 1) as usize);
            }
        }
    }
    // Recycle the same chain in alternating directions. The native helper
    // clears previous links and leaves each borrowed payload intact.
    unsafe {
        assert_eq!(pool.read(), 0);
    }
    // Only the absolute operands differ in this relocated image. Retain the
    // two short signatures for the lifetime required by OwnedCodePatch.
    let start = image.address(0xb63eb0).cast::<u8>();
    let code = Box::leak(Box::new(pass_pool::recycle(pool as usize)));
    let original = unsafe { std::slice::from_raw_parts(start, code.len()) };
    let patch = OwnedCodePatch::new(
        "fixture reset",
        start as usize,
        Box::leak(original.to_vec().into_boxed_slice()),
        code,
    );
    check_reset(&image, patch, reset, pool, lock);
    let mut applied = None;
    list[3] = first as usize;
    time(
        "reset",
        N + 1,
        || unsafe {
            reset(list.as_mut_ptr());
            list[3] = pool.replace(0);
        },
        |enabled| {
            if enabled {
                applied = patch.apply().unwrap();
                assert!(applied.is_some());
            } else {
                applied.take().unwrap().restore().unwrap();
            }
        },
    );
    unsafe {
        assert_eq!(lock.read(), [0, 0]);
        let mut cursor = list[3] as *mut [usize; 3];
        let reverse = cursor != first;
        for i in 0..=N {
            let j = if reverse { N - i } else { i };
            assert_eq!(cursor, first.add(j));
            assert_eq!((*cursor)[1], 0);
            assert_eq!((*cursor)[2], records[j].as_ptr() as usize);
            cursor = (*cursor)[0] as *mut _;
        }
        assert!(cursor.is_null());
        list[3] = 0;
        reset(list.as_mut_ptr());
        assert_eq!(pool.read(), ptr::null_mut::<usize>() as usize);
    }
}

fn check_lookup(image: &NativeImage) {
    let native: Get = unsafe { std::mem::transmute(image.address(0x853130)) };
    let mut buckets = [0usize; 37];
    let mut entries = [[0usize; 3]; 4];
    for count in [37, 7] {
        buckets.fill(0);
        let map = [
            image.address(0x106cf68) as usize,
            count,
            buckets.as_ptr() as usize,
            entries.len(),
        ];
        for (i, key) in [0, count, usize::MAX, count].into_iter().enumerate() {
            let head = &mut buckets[key % count];
            entries[i] = [*head, key, i + 1];
            *head = entries[i].as_ptr() as usize;
        }
        for key in [0, count, usize::MAX, count * 2, 2] {
            let query = |get: Get| {
                let mut value = 0xdeadbeef;
                let found = unsafe { get(map.as_ptr(), key, &mut value) };
                (found, value)
            };
            assert_eq!(query(lookup), query(native));
        }
    }
}

fn check_reset(
    image: &NativeImage,
    patch: OwnedCodePatch,
    reset: Reset,
    pool: *mut usize,
    lock: *mut [u32; 2],
) {
    type Enter = unsafe extern "thiscall" fn(*mut [u32; 2], usize);
    type Leave = unsafe extern "thiscall" fn(*mut [u32; 2]);
    // Compare every link, payload, lock word and the live tail at the same
    // addresses. Also call with the native lock already held by the caller.
    unsafe {
        let enter: Enter = std::mem::transmute(image.address(0x40fbf0));
        let leave: Leave = std::mem::transmute(image.address(0x40fba0));
        let mut data = vec![[0usize; 3]; N + 3];
        let base = data.as_mut_ptr();
        for n in [0, 1, 2, N + 1] {
            for nested in [false, true] {
                let mut run = || {
                    data.fill([0; 3]);
                    for (i, node) in data[..=n].iter_mut().enumerate() {
                        let next = if i < n { base.add(i + 1) as usize } else { 0 };
                        *node = [next, base.add(i.saturating_sub(1)) as usize, 42 + i];
                    }
                    let mut list = [0, base as usize, base as usize, data[0][0], 1];
                    pool.write(base.add(n + 1) as usize);
                    if nested {
                        enter(lock, 0);
                    }
                    reset(list.as_mut_ptr());
                    let state = (data.clone(), list, pool.replace(0), lock.read());
                    if nested {
                        leave(lock);
                    }
                    assert_eq!(lock.read(), [0, 0]);
                    state
                };
                let expected = run();
                let applied = patch.apply().unwrap().unwrap();
                assert_eq!(run(), expected);
                applied.restore().unwrap();
            }
        }
    }
}

fn time(label: &str, count: usize, mut run: impl FnMut(), mut change: impl FnMut(bool)) {
    let mut times = [[0.; 9]; 2];
    let mut enabled = false;
    for round in 0..9 {
        for side in [round % 2, 1 - round % 2] {
            if enabled != (side == 1) {
                enabled = !enabled;
                change(enabled);
            }
            for _ in 0..20 {
                run();
            }
            let start = Instant::now();
            for _ in 0..2000 {
                run();
            }
            times[side][round] = start.elapsed().as_secs_f64() * 1e9 / (count * 2000) as f64;
        }
    }
    if enabled {
        change(false);
    }
    for (values, variant) in times.iter_mut().zip(["vanilla", "psycho"]) {
        values.sort_by(f64::total_cmp);
        println!(
            "{label} {variant} {:.2} ns/entry ({:.2}..{:.2})",
            values[4], values[2], values[6]
        );
    }
}
