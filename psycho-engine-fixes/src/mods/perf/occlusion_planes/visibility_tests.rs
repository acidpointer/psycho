//! Standalone PE32 exercise of the exterior NiNode path and the engine's
//! own occluder builder, compiler and visibility predicate.
use super::*;
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use libpsycho::os::windows::hook::callsite::Rel32CallHook;
use libpsycho::os::windows::winapi::get_current_thread_id;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

type Visit = unsafe extern "thiscall" fn(*mut usize, *const usize);
static NATIVE: AtomicUsize = AtomicUsize::new(0);
static VISIBLE: AtomicUsize = AtomicUsize::new(0);

// Observe actual OnVisible dispatch and forward the call in the private image.
unsafe extern "thiscall" fn observe(node: *mut usize, culler: *const usize) {
    VISIBLE.fetch_or(unsafe { *node.add(1) }, Relaxed);
    let native: Visit = unsafe { std::mem::transmute(NATIVE.load(Relaxed)) };
    unsafe { native(node, culler) }
}

fn children(node: &mut [usize], values: &[usize]) {
    node[40] = values.as_ptr() as usize;
    node[41] = values.len() * 0x10001;
}

#[test]
#[ignore = "requires the fingerprinted FalloutNV.exe fixture"]
fn exterior_static_visibility() {
    for count in [1, 128] {
        exercise(count);
    }
}

fn exercise(count: usize) {
    let image = NativeImage::load();
    let va = |a| image.address(a) as usize;
    // Native PrethreadOpList uses MemoryManager's per-thread scrap heap.
    let mut backing = vec![0usize; 0x10000 / 4];
    let base = backing.as_mut_ptr() as usize;
    let mut heap = [base, base, base + 0x10000, 0];
    let id = get_current_thread_id() as usize;
    let mut entry = [0, id, heap.as_mut_ptr() as usize];
    let mut buckets = [0usize; 37];
    buckets[id % 37] = entry.as_mut_ptr() as usize;
    unsafe {
        image
            .address(0x11f6238 + 0x114)
            .cast::<[usize; 4]>()
            .write([va(0x10a2618), 37, buckets.as_mut_ptr() as usize, 1]);
    }
    type Init = unsafe extern "thiscall" fn(*mut usize) -> *mut usize;
    type Set = unsafe extern "thiscall" fn(*mut usize, *const f32);
    type Compile = unsafe extern "thiscall" fn(*mut usize);
    type Test = unsafe extern "thiscall" fn(*mut usize, *const usize) -> u8;
    let init: Init = unsafe { std::mem::transmute(va(0xc335d0)) };
    let size: Set = unsafe { std::mem::transmute(va(0x416a30)) };
    let position: Set = unsafe { std::mem::transmute(va(0x4169f0)) };
    let rotation: Set = unsafe { std::mem::transmute(va(0x416a70)) };
    let append: Visit = unsafe { std::mem::transmute(va(0xc47d20)) };
    let begin: Compile = unsafe { std::mem::transmute(va(0xc47a00)) };
    let end: Compile = unsafe { std::mem::transmute(va(0xc47ae0)) };
    let compile: Compile = unsafe { std::mem::transmute(va(0xc49850)) };
    let predicate: Test = unsafe { std::mem::transmute(va(0xc491a0)) };
    let visit: Visit = unsafe { std::mem::transmute(va(0xa5dbe0)) };
    let mut ssn = [0usize; 128];
    let compound = ssn.as_mut_ptr().wrapping_add(0x138 / 4);
    let mut records = vec![[0usize; 25]; count + 4];
    let mut program = vec![[0usize; 3]; 2 * count + 10];
    let mut planes = vec![[0usize; 0xfc / 4]; count];
    unsafe {
        *compound.add(2) = records.as_mut_ptr() as usize;
        *compound.add(4) = records.len();
        *compound.add(6) = program.as_mut_ptr() as usize;
        *compound.add(8) = program.len();
        begin(compound);
        // Only the last plane hides the center root.
        for (i, plane) in planes.iter_mut().enumerate() {
            let p = init(plane.as_mut_ptr());
            size(p, [64., 64.].as_ptr());
            position(p, [-128. * (count - 1 - i) as f32, 1024., 0.].as_ptr());
            rotation(p, [1., 0., 0., 0., 1., 0., 0., 0., 1.].as_ptr());
            append(compound, p);
        }
        end(compound);
        compile(compound);
    }
    let mut vt = unsafe { image.address(0x109b5ac).cast::<[usize; 55]>().read() };
    NATIVE.store(vt[53], Relaxed);
    vt[53] = observe as *const () as usize;
    let bound = [0., 1024., 0., 4096f32];
    let mut node = [0usize; 44];
    node[0] = va(0x109b5ac);
    node[8] = bound.as_ptr() as usize;
    let mut roots = [node; 4];
    let bounds = [
        [0., 2048., 0., 1f32],
        [0., 256., 0., 1.],
        [1024., 2048., 0., 1.],
        [0., 2048., 0., 200.],
    ];
    for (i, root) in roots.iter_mut().enumerate() {
        root[0] = vt.as_ptr() as usize;
        root[1] = 1 << i;
        root[8] = bounds[i].as_ptr() as usize;
        let before = records.clone();
        let accepted = unsafe { predicate(compound, root.as_ptr()) };
        records.copy_from_slice(&before);
        assert_eq!(accepted, u8::from(i != 0));
    }
    let mut land = roots[0];
    land[1] = 16;
    let mut slot = node;
    let members = roots.each_mut().map(|r| r.as_mut_ptr() as usize);
    children(&mut slot, &members);
    let mut cell = node;
    let slots = [0, 0, land.as_ptr() as usize, slot.as_ptr() as usize];
    children(&mut cell, &slots);
    let mut group = node;
    let cells = [cell.as_ptr() as usize];
    children(&mut group, &cells);
    let groups = [0, 0, 0, group.as_mut_ptr() as usize];
    ssn[8] = node[8];
    ssn[0x1dc / 4] = 1;
    children(&mut ssn, &groups);
    let mut camera = [0usize; 64];
    let mut culler = [0usize; 64];
    culler[0] = va(0x101e2ec);
    culler[3] = camera.as_ptr() as usize;
    unsafe { visit(ssn.as_mut_ptr(), culler.as_ptr()) }
    assert_eq!(VISIBLE.swap(0, Relaxed), 31);
    assert_eq!(heap, [base, base, base + 0x10000, 0]);
    verify(va).unwrap();
    // Replay the live Ready mismatch in this private image. Only the
    // displacement changed. Never execute this call or follow its target.
    if count == 128 {
        unsafe {
            image
                .address(0xb5fbe8)
                .cast::<[u8; 4]>()
                .write([0x44, 0x01, 0xba, 0x09])
        };
        verify(va).unwrap();
    }
    let hook = unsafe {
        Rel32CallHook::new("static children", image.address(CHILD), child as Cull).unwrap()
    };
    NATIVE_CULL.store(hook.original() as Object, Relaxed);
    let frame = allocate(unsafe { std::mem::transmute(va(0x4b6100)) }).unwrap();
    STORAGE.store(frame, Relaxed);
    OWNER.store(id as u32, Relaxed);
    unsafe { capture(&mut *frame, compound.cast()) };
    assert_eq!(unsafe { (*frame).cones.len() }, count);
    let prior = rejected();
    let before = records.clone();
    hook.enable().unwrap();
    let scene = ssn.as_mut_ptr();
    let process = culler.as_mut_ptr();
    let eye = camera.as_mut_ptr() as Object;
    // The cell group has its own native entry. Exercise it directly as
    // well as through the singleton, without assuming a wrapper's behavior.
    let group_node = groups[3] as *mut usize;
    let draw = || unsafe {
        scoped(frame, scene.cast(), eye, process.cast(), || {
            visit(if count == 128 { group_node } else { scene }, process)
        })
    };
    draw();
    assert_eq!(
        VISIBLE.swap(0, Relaxed),
        30,
        "fully hidden static reached OnVisible"
    );
    assert_eq!(rejected() - prior, 1);
    // An identical node tree outside scene slot 3 must stay visible.
    let mut unrelated = group;
    unsafe {
        scoped(frame, scene.cast(), eye, process.cast(), || {
            visit(unrelated.as_mut_ptr(), process)
        });
    }
    assert_eq!(VISIBLE.swap(0, Relaxed), 31);
    // Detach the cell group after the draw starts. An old address alone
    // no longer authorizes culling even if that node is visited again.
    unsafe {
        scoped(frame, scene.cast(), eye, process.cast(), || {
            let extent = scene.add(0xa4 / 4);
            let previous = extent.replace(0);
            visit(group_node, process);
            extent.write(previous);
        });
    }
    assert_eq!(VISIBLE.swap(0, Relaxed), 31);
    assert_eq!(rejected() - prior, 1);
    for mode in [1, 3] {
        unsafe { process.add(36).write(mode) };
        draw();
        assert_eq!(VISIBLE.swap(0, Relaxed), 31);
    }
    unsafe { process.add(36).write(0) };
    for offset in [0x8c, 0xf4] {
        unsafe {
            eye.byte_add(offset)
                .cast::<u32>()
                .write(1.0f32.to_bits() | 1)
        };
        draw();
        assert_eq!(VISIBLE.swap(0, Relaxed), 31);
        unsafe { eye.byte_add(offset).cast::<u32>().write(0) };
    }
    unsafe { scene.add(0x1dc / 4).write(0) };
    draw();
    assert_eq!(VISIBLE.swap(0, Relaxed), 31);
    unsafe { scene.add(0x1dc / 4).write(1) };
    unsafe { (members[0] as *mut usize).add(12).write(0x800) };
    draw();
    assert_eq!(VISIBLE.swap(0, Relaxed), 31);
    unsafe { (members[0] as *mut usize).add(12).write(0) };
    draw();
    assert_eq!(VISIBLE.swap(0, Relaxed), 30);
    assert_eq!(rejected() - prior, 2);
    // Face away. The live camera rejects both rear roots and the terrain
    // control. No plane hit should be attributed to an off-screen bound.
    unsafe {
        process
            .add(0x2c / 4)
            .cast::<[f32; 4]>()
            .write([0., -1., 0., -512.]);
        process.add(0x8c / 4).write(1);
    }
    draw();
    assert_eq!(VISIBLE.swap(0, Relaxed), 2);
    assert_eq!(rejected() - prior, 2);
    assert_eq!(unsafe { process.add(0x8c / 4).read() }, 1);
    unsafe { process.add(0x8c / 4).write(0) };
    assert_eq!(records, before);
    // The patched child site sees other passes, even on the main thread.
    unsafe { visit(scene, process) };
    assert_eq!(VISIBLE.swap(0, Relaxed), 31);
    assert_eq!(rejected() - prior, 2);
    hook.disable().unwrap();
    OWNER.store(0, Relaxed);
    STORAGE.store(std::ptr::null_mut(), Relaxed);
    unsafe { drop(Box::from_raw(frame)) };
}
