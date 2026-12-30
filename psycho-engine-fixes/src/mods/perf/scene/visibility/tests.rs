//! Execute retail fragments in a private PE32 image with native inputs and
//! observe their real output boundaries before gameplay or graphics submission.
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use crate::mods::perf::native::direct_calls::{
    DirectCalls,
    test_support::{compare, retarget, stop, trap_calls},
};
use core::arch::naked_asm;
use std::time::Instant;
type Visit = unsafe extern "thiscall" fn(*mut usize, *mut usize);
static SEEN: std::sync::Mutex<Vec<usize>> = std::sync::Mutex::new(Vec::new());
// Test-only terminal observer of the actual object's OnVisible boundary.
unsafe extern "thiscall" fn visible(object: *mut usize, culler: *mut usize) {
    let mut seen = SEEN.lock().unwrap();
    seen.push(unsafe { *object.add(1) });
    seen.push(unsafe { *culler.add(35) });
}

fn scene(img: &NativeImage, rounds: usize) -> Vec<usize> {
    let va = |a| img.address(a) as usize;
    let mut culler = [0usize; 64];
    culler[0] = va(0x101e2ec);
    let mut vt = [0usize; 54];
    vt[53] = visible as Visit as usize;
    let mut nodes = [[0usize; 44]; 8];
    let mut bounds = [[0f32; 4]; 8];
    let mut children = [0usize; 9];
    for (i, n) in nodes.iter_mut().enumerate() {
        n[0] = vt.as_ptr() as usize;
        n[1] = i;
        bounds[i] = [[-2., -1., 0., 1., 2., f32::NAN, 1., 0.][i], 0., 0., 1.];
        n[8] = bounds[i].as_ptr() as usize;
        children[i] = n.as_mut_ptr() as usize;
    }
    nodes[6][12] = 1;
    nodes[7][8] = 0;
    let mut root = [0usize; 44];
    root[0] = va(0x109b5ac);
    root[8] = bounds[0].as_ptr() as usize;
    root[40] = children.as_ptr() as usize;
    root[41] = children.len() * 0x10001;
    let visit: Visit =
        unsafe { std::mem::transmute(img.address(0x109b680).cast::<usize>().read()) };
    let base: Visit = unsafe { std::mem::transmute(img.address(0xa69640)) };
    for plane in 0..6 {
        culler[11 + 4 * plane] = 1f32.to_bits() as usize;
    }
    for mask in 0..64 {
        // Alternate full and sparse masks, including a zero-mask bypass.
        culler[35] = mask | if mask % 2 == 0 { 0 } else { 0x80000000 };
        let original_mask = culler[35];
        unsafe { visit(root.as_mut_ptr(), culler.as_mut_ptr()) };
        for obj in &mut nodes {
            unsafe { base(culler.as_mut_ptr(), obj.as_mut_ptr()) };
        }
        assert_eq!(culler[35], original_mask);
    }
    // Tangency, unordered and extreme values must give the same callbacks
    // on both sphere routes, including masks with only a high bit set.
    let saved = bounds[0];
    for radius in [1., -1., 0., -0., f32::INFINITY, f32::NAN, f32::from_bits(1)] {
        for x in [
            1.,
            -1.,
            f32::from_bits(1f32.to_bits() - 1),
            f32::from_bits(1f32.to_bits() + 1),
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
            0.,
            -0.,
            f32::from_bits(1),
        ] {
            bounds[0] = [x, 0., 0., radius];
            std::hint::black_box(&bounds);
            for mask in [1, 0x80000000, 63] {
                culler[35] = mask;
                unsafe { base(culler.as_mut_ptr(), nodes[0].as_mut_ptr()) };
                assert_eq!(culler[35], mask);
                unsafe { visit(root.as_mut_ptr(), culler.as_mut_ptr()) };
                assert_eq!(culler[35], mask);
            }
        }
    }
    bounds[0] = saved;
    // Exercise each coordinate, rounding around the plane, and signed zero.
    for i in 0..6 {
        let index = 11 + 4 * i;
        culler[index..index + 4].copy_from_slice(&[
            0.25f32.to_bits() as usize,
            (-0.5f32).to_bits() as usize,
            1f32.to_bits() as usize,
            (0.5f32 * i as f32).to_bits() as usize,
        ]);
    }
    for (i, b) in bounds.iter_mut().enumerate() {
        b[1] = i as f32 * 0.25;
        b[2] = f32::from_bits(1f32.to_bits() + i as u32);
    }
    bounds[4][3] = -0.0;
    std::hint::black_box(&bounds);
    for mask in 0..64 {
        culler[35] = mask;
        unsafe { visit(root.as_mut_ptr(), culler.as_mut_ptr()) };
        assert_eq!(culler[35], mask);
    }
    for (entry, exit) in [
        (0xb4e552, 0xb4e55e),
        (0xb4e9d8, 0xb4e9e4),
        (0xb4ea03, 0xb4ea0f),
    ] {
        stop(img, exit, &[0xc3]);
        unsafe {
            fade(
                va(entry),
                root.as_mut_ptr() as usize,
                culler.as_mut_ptr() as usize,
            )
        };
    }
    let multi: Visit =
        unsafe { std::mem::transmute(img.address(0x10c1de8).cast::<usize>().read()) };
    let mut shape = [0usize; 32];
    shape[0] = va(0x101e980 - 0x9c);
    shape[7..10].fill(1f32.to_bits() as usize);
    let mut owner = [0usize; 4];
    owner[3] = shape.as_mut_ptr() as usize;
    let mut group = [0usize; 48];
    group[40] = root[40];
    group[41] = root[41];
    group[42] = children.len();
    group[43] = owner.as_mut_ptr() as usize;
    group[44] = 1;
    culler[35] = 63;
    for mode in 0..=4 {
        for cache in 0..=3 {
            shape[2] = cache;
            culler[36] = mode;
            unsafe { multi(group.as_mut_ptr(), culler.as_mut_ptr()) };
            assert_eq!(culler[36], mode);
            SEEN.lock().unwrap().push(shape[2]);
        }
    }
    culler[36] = 0;
    let result = std::mem::take(&mut *SEEN.lock().unwrap());
    assert!(!result.is_empty());
    culler[35] = 63;
    for plane in 0..6 {
        culler[11 + 4 * plane..15 + 4 * plane].copy_from_slice(&[1f32.to_bits() as usize, 0, 0, 0]);
    }
    let mut batch = vec![nodes[0]; 8192];
    let ptrs: Vec<_> = batch.iter_mut().map(|n| n.as_mut_ptr() as usize).collect();
    root[40] = ptrs.as_ptr() as usize;
    root[41] = ptrs.len() * 0x10001;
    for reject in [0, 5] {
        // All earlier planes intersect. The selected plane rejects.
        for plane in 0..6 {
            culler[11 + plane * 4] = if plane == reject {
                1f32.to_bits() as usize
            } else {
                0
            };
            culler[12 + plane * 4] = if plane == reject {
                0
            } else {
                1f32.to_bits() as usize
            };
        }
        let now = Instant::now();
        for _ in 0..rounds {
            unsafe { visit(root.as_mut_ptr(), culler.as_mut_ptr()) };
        }
        println!("scene {reject} {:?} for {rounds} x 8192", now.elapsed());
        assert!(SEEN.lock().unwrap().is_empty());
    }
    // Isolate traversal and APP_CULLED without dispatch or sphere work.
    for child in &mut batch {
        child[12] = 1;
    }
    std::hint::black_box(&batch);
    let now = Instant::now();
    for _ in 0..rounds {
        unsafe { visit(root.as_mut_ptr(), culler.as_mut_ptr()) };
    }
    println!("culled {:?} for {rounds} x 8192", now.elapsed());
    assert!(SEEN.lock().unwrap().is_empty());
    result
}

// Enter each direct fade branch at the native argument load. The same
// culler is supplied in both verified stack slots. Exit before owner cleanup.
#[unsafe(naked)]
unsafe extern "C" fn fade(entry: usize, node: usize, culler: usize) {
    naked_asm!(
        "pushad",
        "sub esp,40",
        "mov esi,[esp+80]",
        "mov eax,[esp+84]",
        "mov [esp+0x18],eax",
        "mov [esp+0x20],eax",
        "call dword ptr [esp+76]",
        "add esp,40",
        "popad",
        "ret"
    )
}

#[test]
#[ignore = "requires the fingerprinted FalloutNV.exe fixture"]
fn node_visibility_matches_native() {
    let img = NativeImage::load();
    let seen = scene(&img, 20);
    for redirected in [false, true] {
        let patched = NativeImage::load();
        let delta = patched.address(0x400000) as usize - 0x400000;
        // No caller survives from the preceding private image.
        unsafe {
            super::relocate_exits(delta);
        }

        // An early replacement of the same thiscall operation is eligible.
        let slot = patched.address(0x109b680).cast::<usize>();
        let predecessor = patched.address(0xc46f60) as usize;
        if redirected {
            unsafe { slot.write(predecessor) };
        }
        if redirected {
            retarget(&patched, &super::windows::ENTRIES);
        }
        let calls = Box::leak(Box::new(DirectCalls::new(super::windows::ENTRIES)));
        let code = super::apply(delta, calls).unwrap();
        let hooks = Box::leak(Box::new(std::array::from_fn(|_| {
            libpsycho::os::windows::hook::pointer::PointerSlotHookContainer::new()
        })));

        trap_calls(&patched, &super::windows::ENTRIES);
        // A different real visitor arrives between the barrier and Ready.
        let later = patched.address(0x10c1de8).cast::<usize>();
        let ordinary = patched.address(0xa5dbe0) as usize;
        if redirected {
            unsafe { later.write(ordinary) };
        }
        let nodes = super::publish(delta, hooks).unwrap();
        if !redirected {
            assert_eq!(scene(&patched, 1), seen);
            continue;
        }
        compare(&img, &patched, seen.clone(), scene);
        // Replacing NiNode again after publication changes actual child delivery.
        unsafe { slot.write(predecessor) };
        let remaining = super::recover(delta, super::ALL_SLOTS);
        assert_eq!(scene(&patched, 1), seen);
        // A second writer gets no further exchanges. A change to a neighboring
        // method disqualifies that slot even on its first replacement.
        let acquired = unsafe { slot.read() };
        let multi = unsafe { later.read() };
        let neighbor = unsafe { later.add(1) };
        let method = unsafe { neighbor.read() };
        unsafe {
            slot.write(ordinary);
            later.write(ordinary);
            neighbor.write(predecessor);
        }
        super::recover(delta, remaining);
        assert_eq!(unsafe { slot.read() }, ordinary);
        assert_eq!(unsafe { later.read() }, ordinary);
        unsafe {
            slot.write(acquired);
            later.write(multi);
            neighbor.write(method);
        }
        drop(nodes);
        assert_eq!(unsafe { slot.read() }, predecessor);
        assert_eq!(unsafe { later.read() }, ordinary);
        drop(code);
    }
}
