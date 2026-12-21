//! Offline PE32 comparison. Execute the native culler, NiNode recursion,
//! compound predicate and snapshot helpers. No renderer or game entry point.

use crate::mods::heap_replacer::{
    allocation_state::native_fixture::NativeImage, scrap_heap as scrap,
};
use libpsycho::os::windows::hook::callsite::Rel32CallHook;
use libpsycho::os::windows::{hook::replacement::ReplacementHook, winapi::get_current_thread_id};
use std::{
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    time::Instant,
};
type Predicate = unsafe extern "thiscall" fn(*mut usize, *const usize) -> u8;
static PREDICATE: AtomicUsize = AtomicUsize::new(0);
static VISITS: AtomicUsize = AtomicUsize::new(0);
static ACCEPTED: AtomicUsize = AtomicUsize::new(0);

unsafe extern "thiscall" fn observe(compound: *mut usize, obj: *const usize) -> u8 {
    // The fixture keeps the native function mapped until observation ends.
    let test: Predicate = unsafe { std::mem::transmute(PREDICATE.load(Relaxed)) };
    let result = unsafe { test(compound, obj) };
    VISITS.fetch_add(1, Relaxed);
    ACCEPTED.fetch_add(result as usize, Relaxed);
    result
}

type Visit = unsafe extern "thiscall" fn(*mut usize, *const usize);
const CHILDREN: usize = 10_000;

type Side = unsafe extern "thiscall" fn(*const f32, *const f32) -> i32;
static SIDE: AtomicUsize = AtomicUsize::new(0);
static PLANES: AtomicUsize = AtomicUsize::new(0);
static CONTAINED: AtomicUsize = AtomicUsize::new(0);

unsafe extern "thiscall" fn observe_side(sphere: *const f32, plane: *const f32) -> i32 {
    // Forward to the original x87 classifier in the same private image.
    let side: Side = unsafe { std::mem::transmute(SIDE.load(Relaxed)) };
    let result = unsafe { side(sphere, plane) };
    PLANES.fetch_add(1, Relaxed);
    if result == 1 {
        CONTAINED.fetch_add(1, Relaxed);
    }
    result
}

#[test]
#[ignore = "requires the fingerprinted FalloutNV.exe fixture"]
fn compound_mask_benchmark() {
    let image = NativeImage::load();
    // Warm thread entry from MemoryManager+114 (AA38CD, AA47E0, AA42E0).
    // AA57B0 sets the buffer base/cursor, end and last-allocation fields.
    let mut backing = vec![0usize; 0x10000 / 4];
    let base = backing.as_mut_ptr() as usize;
    let mut heap = [base, base, base + 0x10000, 0];
    let id = get_current_thread_id() as usize;
    let mut entry = [0, id, heap.as_mut_ptr() as usize];
    let mut buckets = [0usize; 37];
    buckets[id % 37] = entry.as_mut_ptr() as usize;
    let map = image.address(0x11f6238 + 0x114).cast::<[usize; 4]>();
    unsafe {
        map.write([
            image.address(0x10a2618) as usize,
            37,
            buckets.as_mut_ptr() as usize,
            1,
        ]);
    }
    let expected = snapshots(&image);
    let original = outcomes(&image);
    let original_runs = run_outcomes(&image);
    let original_random = random_outcomes(&image);
    exercise(&image, "vanilla", 0);
    occluders(&image, "vanilla", false);
    assert_eq!(heap, [base, base, base + 0x10000, 0]);

    // Publish the actual three Psycho entrypoints only in this private image.
    scrap::initialize_runtime().unwrap();
    unsafe {
        let get = ReplacementHook::new(
            "get",
            image.address(scrap::SHEAP_GET_THREAD_LOCAL_ADDR),
            scrap::hook_get_thread_local as scrap::SheapGetThreadLocalFn,
        )
        .unwrap();
        let alloc = ReplacementHook::new(
            "alloc",
            image.address(scrap::SHEAP_ALLOC_ADDR),
            scrap::hook_alloc as scrap::SheapAllocFn,
        )
        .unwrap();
        let free = ReplacementHook::new(
            "free",
            image.address(scrap::SHEAP_FREE_ADDR),
            scrap::hook_free as scrap::SheapFreeFn,
        )
        .unwrap();
        get.enable().unwrap();
        alloc.enable().unwrap();
        free.enable().unwrap();
        exercise(&image, "Psycho allocator", 0);
        super::mask_storage::DELTA.store(
            (image.address(0x400000) as usize).wrapping_sub(0x400000),
            std::sync::atomic::Ordering::Relaxed,
        );
        super::mask_storage::install().unwrap();
        assert_eq!(snapshots(&image), expected);
        saturation(&image);
        exercise(&image, "Psycho storage only", 0);
        occluders(&image, "Psycho storage only", false);
        for signature in [super::CULLER, super::BASE_FRUSTUM] {
            libpsycho::os::windows::patch::CodeSignature::new(
                signature.name(),
                image.address(signature.address()) as usize,
                signature.expected(),
            )
            .verify()
            .unwrap();
        }
        for patch in [
            super::restore_patch(image.address(super::RESTORE_PATCH.address()) as usize),
            super::sphere_patch(image.address(super::SPHERE_PATCH.address()) as usize),
            super::bound_patch(image.address(super::BOUND_PATCH.address()) as usize),
            super::save_patch(image.address(super::SAVE_PATCH.address()) as usize),
        ] {
            patch.apply().unwrap().unwrap();
        }
        // The fixture is rebased. Relocate the three new absolute return
        // PCs just like the original PE loader does for image addresses.
        for (operand, pc) in [
            (0xc49127, 0xc4f047),
            (0xc49160, 0xc4f005),
            (0xc492ff, 0xc4f01a),
        ] {
            let slot = image.address(operand).cast::<usize>();
            assert_eq!(slot.read_unaligned(), pc);
            slot.write_unaligned(image.address(pc) as usize);
        }
        libpsycho::os::windows::winapi::flush_instructions_cache(image.address(0xc490a3), 0x2cd)
            .unwrap();
        assert_eq!(snapshots(&image), expected);
        saturation(&image);
        let patched = outcomes(&image);
        assert_eq!(patched.len(), original.len());
        for (i, pair) in patched.iter().zip(&original).enumerate() {
            assert_eq!(pair.0, pair.1, "bound case {i}");
        }
        let runs = run_outcomes(&image);
        assert_eq!(runs.len(), original_runs.len());
        for (i, pair) in runs.iter().zip(&original_runs).enumerate() {
            assert_eq!(pair.0, pair.1, "shared plane case {i}");
        }
        let random = random_outcomes(&image);
        assert_eq!(random.len(), original_random.len());
        for (i, pair) in random.iter().zip(&original_random).enumerate() {
            assert_eq!(pair.0, pair.1, "random operand case {i}");
        }
        // Capacity above the slot limit exercises the patched loops
        // with the actual ScrapHeap allocator for every node.
        exercise(&image, "Psycho mask loops", 129);
        exercise(&image, "Psycho full", 0);
        rejected_snapshots(&image);
        occluders(&image, "Psycho full", true);
        assert_eq!(scrap::snapshot().live_allocs, 0);
        free.disable().unwrap();
        alloc.disable().unwrap();
        get.disable().unwrap();
    }
}

// A rejection by camera plane 1 after plane 0 cleared a bit needs only
// the base mask. Observe writes in the actual scratch pool after release.
fn rejected_snapshots(image: &NativeImage) {
    use super::mask_storage::inspect_snapshots;
    let visit: Visit = unsafe { std::mem::transmute(image.address(0xc4ee90)) };
    let mut culler = [0usize; 64];
    culler[0] = image.address(0x101e2ec) as usize;
    let mut compound = [0usize; 44];
    culler[0xc0 / 4] = compound.as_mut_ptr() as usize;
    let program = [[7usize, 2, 3], [0, 0, 0], [2, 0, 0], [3, 0, 0]];
    compound[6] = program.as_ptr() as usize;
    compound[12] = 1f32.to_bits() as usize;
    compound[17] = 1f32.to_bits() as usize;
    compound[36] = 3;
    let mut root = [0usize; 44];
    root[0] = image.address(0x109b5ac) as usize;
    for count in [3, 31, 127] {
        let mut records = vec![[0usize; 25]; count + 1];
        for record in &mut records {
            record[0] = 1f32.to_bits() as usize;
            record[24] = 1;
        }
        compound[2] = records.as_mut_ptr() as usize;
        compound[4] = records.len();
        compound[9] = count;
        let before = records.clone();
        for (program_len, y, expected) in [
            (program.len(), 4., Some(count)),
            (program.len(), -4., Some(0)),
            // C4EF21 bypasses the entire bracket for zero. A negative
            // length enters it but skips the operand program at C49268.
            (0, 4., None),
            (usize::MAX, 4., Some(count)),
        ] {
            compound[10] = program_len;
            let sphere = [4f32, y, 0., 1.];
            root[8] = sphere.as_ptr() as usize;
            inspect_snapshots(|words| words.fill(u32::MAX));
            unsafe { visit(culler.as_mut_ptr(), root.as_ptr()) };
            assert_eq!(compound[36], 3);
            assert_eq!(records, before);
            let mut copies = Vec::new();
            inspect_snapshots(|words| {
                if words[0] == 3 {
                    copies.push(words[1..].iter().filter(|&&mask| mask != u32::MAX).count());
                }
            });
            assert_eq!(
                copies,
                expected.as_slice(),
                "program={program_len}, camera Y={y}"
            );
        }
    }
}

fn exercise(image: &NativeImage, label: &str, min_capacity: usize) {
    let visit: Visit = unsafe { std::mem::transmute(image.address(0xc4ee90)) };
    PREDICATE.store(image.address(0xc491a0) as usize, Relaxed);
    let observation = unsafe {
        Rel32CallHook::new(
            "count native predicates",
            image.address(0xc4f015),
            observe as Predicate,
        )
        .unwrap()
    };
    let mut culler = [0usize; 64];
    culler[0] = image.address(0x101e2ec) as usize;
    let mut compound = [0usize; 44];
    culler[0xc0 / 4] = compound.as_mut_ptr() as usize;
    // Tag 7 tests frustum zero and branches to true/false terminals.
    let program = [[7usize, 2, 3], [0, 0, 0], [2, 0, 0], [3, 0, 0]];
    compound[6] = program.as_ptr() as usize;
    compound[10] = program.len();
    let bound = [4f32.to_bits() as usize, 0, 0, 1f32.to_bits() as usize];
    let mut root = [0usize; 44];
    root[0] = image.address(0x109b5ac) as usize;
    root[8] = bound.as_ptr() as usize;
    let leaves = vec![root; CHILDREN];
    let children: Vec<_> = leaves.iter().map(|node| node.as_ptr()).collect();
    root[0xa0 / 4] = children.as_ptr() as usize;
    root[0xa4 / 4] = CHILDREN | (CHILDREN << 16);
    for count in [3, 31, 127] {
        let mut records = vec![[0usize; 25]; min_capacity.max(count + 1)];
        for record in &mut records {
            record[0] = 1f32.to_bits() as usize;
            record[24] = 1;
        }
        compound[2] = records.as_mut_ptr() as usize;
        compound[4] = records.len();
        compound[9] = count;
        compound[12] = 1f32.to_bits() as usize;
        compound[36] = 1;
        let before = records.clone();
        // Count actual predicate calls and admissions outside the timer.
        // A sphere outside the base plane must reject the whole subtree.
        observation.enable().unwrap();
        let outside = [(-4f32).to_bits() as usize, 0, 0, 1f32.to_bits() as usize];
        for (sphere, visits, accepted) in [(&outside, 1, 0), (&bound, CHILDREN + 1, CHILDREN + 1)] {
            root[8] = sphere.as_ptr() as usize;
            unsafe { visit(culler.as_mut_ptr(), root.as_ptr()) };
            assert_eq!(VISITS.swap(0, Relaxed), visits);
            assert_eq!(ACCEPTED.swap(0, Relaxed), accepted);
            assert_eq!(compound[36], 1);
            assert_eq!(records, before);
        }
        observation.disable().unwrap();
        time_visits(label, "accepted", count, || unsafe {
            visit(culler.as_mut_ptr(), root.as_ptr())
        });
        assert_eq!(compound[36], 1);
        assert_eq!(records, before);

        // The parent intersects the camera plane. Reverse its normal so
        // every leaf is outside while the tag-7 operand stays unchanged.
        let enclosing = [0f32, 0., 0., 10.];
        root[8] = enclosing.as_ptr() as usize;
        compound[12] = (-1f32).to_bits() as usize;
        observation.enable().unwrap();
        unsafe { visit(culler.as_mut_ptr(), root.as_ptr()) };
        observation.disable().unwrap();
        assert_eq!(VISITS.swap(0, Relaxed), CHILDREN + 1);
        assert_eq!(ACCEPTED.swap(0, Relaxed), 1);
        time_visits(label, "rejected leaves", count, || unsafe {
            visit(culler.as_mut_ptr(), root.as_ptr())
        });
        assert_eq!(compound[36], 1);
        assert_eq!(records, before);
    }
}

fn time_visits(label: &str, case: &str, count: usize, mut run: impl FnMut()) {
    for _ in 0..3 {
        run();
    }
    let mut times = [0.; 9];
    for t in &mut times {
        let start = Instant::now();
        for _ in 0..8 {
            run();
        }
        *t = start.elapsed().as_secs_f64() * 1000. / 8.;
    }
    times.sort_by(f64::total_cmp);
    println!(
        "{label}, {case}, {} masks, {} nodes: {:.3} ms ({:.3}..{:.3})",
        count + 1,
        CHILDREN + 1,
        times[4],
        times[2],
        times[6]
    );
}

type Save = unsafe extern "thiscall" fn(*const usize) -> *mut usize;
type Restore = unsafe extern "thiscall" fn(*mut usize, *mut usize);

// Save on one receiver, restore on another, as allowed by the live +C0
// reload. Include count truncation, high bits, partial prefixes and >512 B.
fn snapshots(image: &NativeImage) -> Vec<usize> {
    let save: Save = unsafe { std::mem::transmute(image.address(0xc49050)) };
    let restore: Restore = unsafe { std::mem::transmute(image.address(0xc49100)) };
    let mut result = Vec::new();
    for (cap, count) in [
        (1, 0),
        (4, 1),
        (4, 4),
        (32, 31),
        (128, 127),
        (129, 128),
        (8, usize::MAX),
        (8, i32::MAX as usize),
    ] {
        let mut source = [0usize; 44];
        let mut input = vec![[0usize; 25]; cap];
        for (i, record) in input.iter_mut().enumerate() {
            record[24] = 0xfe02_0000 + i;
        }
        source[2] = input.as_ptr() as usize;
        source[4] = cap;
        source[9] = count;
        source[36] = 0xa5a5a5a5;
        let mut target = source;
        let mut output = vec![[0x1234usize; 25]; cap];
        target[2] = output.as_mut_ptr() as usize;
        target[36] = 0;
        unsafe {
            let ptr = save(source.as_ptr());
            restore(target.as_mut_ptr(), ptr);
        }
        result.push(target[36]);
        result.extend(output.into_iter().flatten());
    }
    result
}

fn saturation(image: &NativeImage) {
    let save: Save = unsafe { std::mem::transmute(image.address(0xc49050)) };
    let restore: Restore = unsafe { std::mem::transmute(image.address(0xc49100)) };
    // Two simultaneous native traversals retain 40 distinct snapshots.
    // Both own twenty live saves until the depth and fallback are checked.
    let barrier = std::sync::Barrier::new(3);
    std::thread::scope(|scope| {
        for worker in 0..2 {
            let barrier = &barrier;
            scope.spawn(move || {
                let mut state = [0usize; 44];
                state[4] = 4;
                let mut held = Vec::new();
                for i in 0..20 {
                    let mask = worker * 20 + i + 1;
                    state[36] = mask;
                    held.push((mask, unsafe { save(state.as_ptr()) }));
                }
                barrier.wait();
                barrier.wait();
                for (mask, ptr) in held.into_iter().rev() {
                    state[36] = 0;
                    unsafe { restore(state.as_mut_ptr(), ptr) };
                    assert_eq!(state[36], mask);
                }
            });
        }
        barrier.wait();
        let live = scrap::snapshot().live_allocs;
        barrier.wait();
        assert_eq!(live, 8);
    });
    assert_eq!(scrap::snapshot().live_allocs, 0);
}

// Compare the complete native bound predicate and its live masks. Tag 8
// can reject immediately or continue to tag 7 and either terminal. Include
// empty, sparse and high masks and both tangent positions for every plane.
fn outcomes(image: &NativeImage) -> Vec<(u8, usize, usize, usize)> {
    let test: Predicate = unsafe { std::mem::transmute(image.address(0xc491a0)) };
    let sphere = [4f32, 0., 0., 1.];
    let mut object = [0usize; 44];
    object[8] = sphere.as_ptr() as usize;
    let mut result = Vec::new();
    let mut compound = [0usize; 44];
    let mut records = [[0usize; 25]; 2];
    compound[2] = records.as_mut_ptr() as usize;
    compound[4] = records.len();
    compound[9] = records.len();
    for tag in [8usize, 7, 2, 3, 0] {
        let program = [
            [tag, 2, 4],
            [0, 0, 0],
            [7, 5, 4],
            [1, 0, 0],
            [3, 0, 0],
            [2, 0, 0],
        ];
        compound[6] = program.as_ptr() as usize;
        compound[10] = program.len();
        for mask in (0..64).chain([0x80000000, usize::MAX]) {
            for index in 0..6 {
                for distance in [4f32, 1., 0., -1., -4.] {
                    for (i, record) in records.iter_mut().enumerate() {
                        for plane in 0..6 {
                            record[plane * 4] = 1f32.to_bits() as usize;
                            let offset = if plane == index { 4. - distance } else { 0. };
                            record[plane * 4 + 3] = offset.to_bits() as usize;
                        }
                        record[24] = if i == 0 { mask } else { 63 };
                    }
                    let visible = unsafe { test(compound.as_mut_ptr(), object.as_ptr()) };
                    result.push((visible, records[0][24], records[1][24], compound[36]));
                }
            }
        }
    }
    result
}

// Run the real predicate from a common call frame with the same x87 state.
// FXSAVE includes control, status, tags, instruction/data pointers and MXCSR.
// Restore the thread environment before any assertion or allocation.
#[inline(never)]
fn classify(
    test: Predicate,
    compound: &mut [usize; 44],
    object: &[usize; 44],
    control: u16,
) -> (u8, [u8; 32]) {
    #[repr(align(16))]
    struct State([u8; 512]);
    let mut saved = State([0; 512]);
    let mut result = State([0; 512]);
    // FNINIT leaves the previous timer's SSE sticky flags in MXCSR.
    let mxcsr = 0x1f80u32;
    let visible;
    unsafe {
        core::arch::asm!(
            "fxsave [{saved}]", "fninit", "fldcw [{control}]", "ldmxcsr [{mxcsr}]",
            saved = in(reg) saved.0.as_mut_ptr(), control = in(reg) &control,
            mxcsr = in(reg) &mxcsr,
        );
        visible = test(compound.as_mut_ptr(), object.as_ptr());
        core::arch::asm!(
            "fxsave [{result}]", "fxrstor [{saved}]",
            result = in(reg) result.0.as_mut_ptr(), saved = in(reg) saved.0.as_ptr(),
            clobber_abi("C"),
        );
    }
    (visible, result.0[..32].try_into().unwrap())
}

// Exercise a shared plane, misses in each coefficient, a disabled front
// plane, and calls through a different tag between two occluders. If a
// shortcut incorrectly consumes a later plane the second mask or terminal
// changes. The unmasked divide exception is safe for this division-free path.
fn run_outcomes(image: &NativeImage) -> Vec<(u8, [usize; 3], [u8; 32])> {
    let test: Predicate = unsafe { std::mem::transmute(image.address(0xc491a0)) };
    let sphere = [4f32, 4., 4., 1.];
    let mut object = [0usize; 44];
    object[8] = sphere.as_ptr() as usize;
    let mut result = Vec::new();
    let mut compound = [0usize; 44];
    let mut records = [[0usize; 25]; 3];
    compound[2] = records.as_mut_ptr() as usize;
    compound[4] = records.len();
    compound[9] = records.len();
    for tag in [7usize, 8] {
        let program = [
            [8, 2, 6],
            [0, 0, 0],
            [tag, 4, 6],
            [1, 0, 0],
            [8, 7, 6],
            [2, 0, 0],
            [3, 0, 0],
            [2, 0, 0],
        ];
        compound[6] = program.as_ptr() as usize;
        compound[10] = program.len();
        for control in [0x027f, 0x027b, 0x007f, 0x0b7f] {
            for d in [3f32, 4., 5., 8.] {
                for second in [
                    [1., 0., 0., d],
                    [2., 0., 0., d],
                    [1., 1., 0., d],
                    [1., 0., 1., d],
                    [1., 0., 0., f32::from_bits(3f32.to_bits() - 1)],
                ] {
                    for masks in [
                        [3, 3, 3],
                        [1, 0, 1],
                        [1, 2, 1],
                        [2, 1, 1],
                        [3, usize::MAX, 3],
                    ] {
                        for (i, record) in records.iter_mut().enumerate() {
                            let plane = if i == 1 { second } else { [1., 0., 0., d] };
                            record[..4].copy_from_slice(&plane.map(|f| f.to_bits() as usize));
                            record[4] = 1f32.to_bits() as usize;
                            record[24] = masks[i];
                        }
                        let (visible, fp) = classify(test, &mut compound, &object, control);
                        result.push((visible, records.each_ref().map(|r| r[24]), fp));
                    }
                }
            }
        }
    }
    result
}

// Deterministic operands across magnitudes, signs, zeros, denormals,
// infinities and NaN, under every precision and rounding mode. Occluder
// chains share a front plane in some cases so the bound window's reuse runs
// too. Every result, all three masks and the x87/SSE state must match the
// native classifier. Only zero-divide is unmasked: the path never divides.
fn random_outcomes(image: &NativeImage) -> Vec<(u8, [usize; 3], [u8; 32])> {
    let test: Predicate = unsafe { std::mem::transmute(image.address(0xc491a0)) };
    let special = [
        0f32,
        -0.,
        1.,
        -1.,
        0.5,
        f32::MIN_POSITIVE,
        f32::from_bits(1),
        -f32::from_bits(0x0040_0000),
        1e-20,
        1e20,
        -3e38,
        f32::MAX,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::NAN,
    ];
    let mut seed = 0x9e37_79b9u32;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };
    let value = move |next: &mut dyn FnMut() -> u32| {
        let r = next();
        match r % 8 {
            0 => special[(r >> 8) as usize % special.len()],
            1 => f32::from_bits(next()),
            _ => ((r >> 8) as i32 as f32) / 65536.,
        }
    };
    let mut sphere = [0f32; 4];
    let mut object = [0usize; 44];
    object[8] = sphere.as_ptr() as usize;
    let mut result = Vec::new();
    let mut compound = [0usize; 44];
    let mut records = [[0usize; 25]; 3];
    compound[2] = records.as_mut_ptr() as usize;
    compound[4] = records.len();
    compound[9] = records.len();
    let program = [
        [8, 2, 6],
        [0, 0, 0],
        [8, 4, 6],
        [1, 0, 0],
        [8, 7, 6],
        [2, 0, 0],
        [3, 0, 0],
        [2, 0, 0],
    ];
    compound[6] = program.as_ptr() as usize;
    compound[10] = program.len();
    for case in 0..6000 {
        let control = [0x027f, 0x007f, 0x037f, 0x067f, 0x0a7f, 0x0e7b][case % 6];
        for v in &mut sphere {
            *v = value(&mut next);
        }
        let shared = next() % 2 == 0;
        let front: [usize; 4] = std::array::from_fn(|_| value(&mut next).to_bits() as usize);
        for record in &mut records {
            for word in &mut record[..24] {
                *word = value(&mut next).to_bits() as usize;
            }
            if shared {
                record[..4].copy_from_slice(&front);
            }
            record[24] = match next() % 4 {
                0 => usize::MAX,
                1 => 1,
                _ => (next() % 64) as usize,
            };
        }
        let (visible, fp) = classify(test, &mut compound, &object, control);
        result.push((visible, records.each_ref().map(|r| r[24]), fp));
    }
    result
}

// Execute the actual unlinked occluder builder, program compiler and culler.
// The warm buffers avoid measuring construction, resizing or plane generation.
fn occluders(image: &NativeImage, label: &str, inlined: bool) {
    type Init = unsafe extern "thiscall" fn(*mut usize) -> *mut usize;
    type Set = unsafe extern "thiscall" fn(*mut usize, *const f32);
    type Compile = unsafe extern "thiscall" fn(*mut usize);
    // The native constructor touches the private image's ref-object count.
    // No pointer to this image or a scene persists past this test.
    let init: Init = unsafe { std::mem::transmute(image.address(0xc335d0)) };
    let size: Set = unsafe { std::mem::transmute(image.address(0x416a30)) };
    let position: Set = unsafe { std::mem::transmute(image.address(0x4169f0)) };
    let rotation: Set = unsafe { std::mem::transmute(image.address(0x416a70)) };
    let append: Visit = unsafe { std::mem::transmute(image.address(0xc47d20)) };
    let begin: Compile = unsafe { std::mem::transmute(image.address(0xc47a00)) };
    let end: Compile = unsafe { std::mem::transmute(image.address(0xc47ae0)) };
    let compile: Compile = unsafe { std::mem::transmute(image.address(0xc49850)) };
    SIDE.store(image.address(0x4b6100) as usize, Relaxed);
    let observer = (!inlined).then(|| unsafe {
        Rel32CallHook::new(
            "count native occluder plane tests",
            image.address(0xc4a7ef),
            observe_side as Side,
        )
        .unwrap()
    });
    let visit: Visit = unsafe { std::mem::transmute(image.address(0xc4ee90)) };
    let mut root = [0usize; 44];
    root[0] = image.address(0x109b5ac) as usize;
    let sphere = [0., 256., 0., 200f32];
    root[8] = sphere.as_ptr() as usize;
    let bounds: Vec<_> = (0..CHILDREN)
        .map(|i| [(i % 100) as f32 - 50., 256., (i / 100) as f32 - 50., 1.])
        .collect();
    let leaves: Vec<_> = bounds
        .iter()
        .map(|b| {
            let mut leaf = root;
            leaf[8] = b.as_ptr() as usize;
            leaf
        })
        .collect();
    let children: Vec<_> = leaves.iter().map(|leaf| leaf.as_ptr()).collect();
    root[40] = children.as_ptr() as usize;
    root[41] = CHILDREN | (CHILDREN << 16);
    let mut culler = [0usize; 64];
    culler[0] = image.address(0x101e2ec) as usize;
    for (count, row) in [(4, 16), (32, 16), (128, 16), (128, 1)] {
        let mut compound = [0usize; 44];
        let mut records = vec![[0usize; 25]; count + 4];
        let mut program = vec![[0usize; 3]; count * 2 + 10];
        compound[2] = records.as_mut_ptr() as usize;
        compound[4] = records.len();
        compound[6] = program.as_mut_ptr() as usize;
        compound[8] = program.len();
        culler[48] = compound.as_mut_ptr() as usize;
        unsafe {
            begin(compound.as_mut_ptr());
        }
        for i in 0..count {
            let mut plane = [0usize; 0xfc / 4];
            unsafe {
                let ptr = init(plane.as_mut_ptr());
                size(ptr, [64., 64.].as_ptr());
                position(
                    ptr,
                    [
                        (i % 16) as f32 * 128. - 960.,
                        1024. + (i / row) as f32 * 128.,
                        0.,
                    ]
                    .as_ptr(),
                );
                rotation(ptr, [1., 0., 0., 0., 1., 0., 0., 0., 1.].as_ptr());
                append(compound.as_mut_ptr(), ptr);
            }
        }
        assert_eq!((compound[9], compound[10]), (count, 2 * count + 1));
        unsafe {
            end(compound.as_mut_ptr());
            compile(compound.as_mut_ptr());
        }
        let before = records.clone();
        // Every bound is in front. Count the native classifications
        // outside the timer for both repeated and unique front planes.
        // The shipped sphere window inlines the classifier, so only the
        // native windows still expose its call to the observer.
        if let Some(observer) = &observer {
            observer.enable().unwrap();
            unsafe { visit(culler.as_mut_ptr(), root.as_ptr()) };
            observer.disable().unwrap();
            let calls = PLANES.swap(0, Relaxed);
            println!("{label} {count} occluders, {calls} calls");
            assert_eq!(calls, (CHILDREN + 1) * count);
            assert_eq!(CONTAINED.swap(0, Relaxed), 0);
        } else {
            unsafe { visit(culler.as_mut_ptr(), root.as_ptr()) };
        }
        assert_eq!(before, records);
        let mut times = [0.; 7];
        for t in &mut times {
            let start = Instant::now();
            for _ in 0..2 {
                unsafe { visit(culler.as_mut_ptr(), root.as_ptr()) };
            }
            *t = start.elapsed().as_secs_f64() * 500.;
        }
        times.sort_by(f64::total_cmp);
        assert_eq!(before, records);
        println!(
            "{label} {count} occluders median {:.3} ms ({:.3}..{:.3})",
            times[3], times[1], times[5]
        );
    }
}
