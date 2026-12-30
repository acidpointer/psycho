//! Use the exterior occluders prepared by the engine on the single-thread
//! draw path. Capture a bounded prefix of independent, mandatory tests while
//! the compiler owns the arrays. Only values cross into the draw. The native
//! camera, order, masks and recursion stay intact for every surviving root.
//!
//! The engine-ready thread owns the scratch buffer for process lifetime.
//! Admission expires on the next camera update, draw or world transition.
//! No allocation, list walk or native mask write occurs per object.

use super::{
    contract::{NODE_CHILD_BASE, NODE_CHILD_COUNT},
    raw::{read_ptr, read_ptr_at, read_u8_at, read_u16_at, read_u32_at},
};
use crate::mods::{feature_probe, perf::multibound};
use anyhow::{Result, ensure};
use core::{
    arch::{naked_asm, x86::*},
    cell::Cell,
    ffi::c_void,
    ptr,
    sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering::*},
};
use libpsycho::os::windows::{
    hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
    patch::CodeSignature,
    winapi::get_current_thread_id,
};

type Object = *mut c_void;
type Compile = unsafe extern "thiscall" fn(Object);
type Draw = unsafe extern "C" fn(Object, Object, Object);
type Cull = unsafe extern "thiscall" fn(Object, Object);
type Side = unsafe extern "thiscall" fn(*const f32, *const f32) -> i32;
const COMPILE: usize = 0xb5f45b;
const DRAW: usize = 0x87415b;
const CHILD: usize = 0xa5dc1e;
const SCENE: usize = 0x11f91c8;
const LIMIT: usize = 256; // Maximum generated plane budget.
static COMPILER: Rel32CallHookContainer<Compile> = Rel32CallHookContainer::new();
static ACCUMULATE: Rel32CallHookContainer<Draw> = Rel32CallHookContainer::new();
static CHILDREN: Rel32CallHookContainer<Cull> = Rel32CallHookContainer::new();
static NATIVE_CULL: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static OWNER: AtomicU32 = AtomicU32::new(0);
static STORAGE: AtomicPtr<Frame> = AtomicPtr::new(ptr::null_mut());
static PENDING: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
pub(in crate::mods::perf) static PARENT: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static REJECTED: AtomicU64 = AtomicU64::new(0);

struct Cone {
    // Transpose the four sides for a single SIMD screen.
    sides: [__m128; 4],
    planes: [[f32; 4]; 5],
}

struct Frame {
    cones: Vec<Cone>,
    side: Side,
    origin: [f32; 3],
    scene: Object,
    culler: Object,
    depth: Cell<u8>,
    rejected: Cell<u32>,
}

// Safety: C49850 has just compiled the singleton's own array. +28 excludes
// its three appended terminals. A false edge to tag 3 rejects unconditionally.
// Only follow true edges, stopping before any room, union or partial record.
unsafe fn capture(frame: &mut Frame, compound: Object) {
    frame.cones.clear();
    let words = compound.cast::<usize>();
    let word = |i: usize| unsafe { words.add(i).read() };
    let records = word(2) as *const u8;
    let ops = word(6) as *const [usize; 3];
    let count = word(10);
    if unsafe { read_u8_at(compound, 0) } != 1
        || count == 0
        || records.is_null()
        || ops.is_null()
        || count.saturating_add(3) > word(8)
        || word(9) > word(4)
        || count > isize::MAX as usize / 12
        || word(9) > isize::MAX as usize / 100
    {
        return;
    }
    frame.origin = unsafe { compound.byte_add(0x94).cast::<[f32; 3]>().read() };
    if !frame.origin.iter().all(|v| v.is_finite()) {
        return;
    }
    let mut pc = word(11);
    for _ in 0..LIMIT {
        if pc >= count - 1 {
            break;
        }
        // Only the first word of the operand is initialized.
        let [tag, next, fail] = unsafe { ops.add(pc).read() };
        if tag != 8 || fail != count + 2 || next <= pc {
            break;
        }
        let index = unsafe { ops.add(pc + 1).cast::<usize>().read() };
        if index >= word(9) {
            break;
        }
        let record = unsafe { records.add(index * 100) };
        // C33870 initializes plane 0 and sides 2..5, clearing bit 1.
        // Never treat a joined plane with an omitted side as a wall.
        if unsafe { record.add(96).cast::<u32>().read() } != 0x3d {
            break;
        }
        let planes: [[f32; 4]; 5] =
            [0, 2, 3, 4, 5].map(|i| unsafe { record.cast::<[f32; 4]>().add(i).read() });
        if planes.iter().flatten().all(|x| x.is_finite()) {
            let sides = [0, 1, 2, 3].map(|i| unsafe {
                _mm_setr_ps(planes[1][i], planes[2][i], planes[3][i], planes[4][i])
            });
            frame.cones.push(Cone { sides, planes });
        }
        pc = next;
    }
}

// A694E0 already rejects off-screen roots. Avoid scanning occluders for
// these. A borderline result here always falls through to native culling.
// Safety: the caller matched the main BSCullingProcess and normal mode.
// Its inline camera mask is inherited from the current parent.
unsafe fn in_view(culler: Object, [x, y, z, r]: [f32; 4]) -> bool {
    let mut mask = unsafe { read_u32_at(culler, 0x8c) } & 0x3f;
    while mask != 0 {
        let offset = 0x2c + 16 * mask.trailing_zeros() as usize;
        let [a, b, c, d] = unsafe { culler.byte_add(offset).cast::<[f32; 4]>().read() };
        if x * a + y * b + z * c - d <= -r {
            return false;
        }
        mask &= mask - 1;
    }
    true
}

// A rounding difference in the SIMD screen can only leave work for vanilla.
// C4A790 requires classification 1 on every active plane. Confirm all five
// using its exact x87 callee, on private values, before skipping anything.
fn hidden(frame: &Frame, sphere: [f32; 4]) -> bool {
    if sphere[3] <= 0. || !sphere.iter().all(|x| x.is_finite()) {
        return false;
    }
    // SAFETY: SSE is part of the i686 Windows target. The verified native
    // classifier reads one four-float sphere and one four-float plane.
    unsafe {
        let [x, y, z, r] = sphere.map(|v| _mm_set1_ps(v));
        for cone in &frame.cones {
            let [a, b, c, d] = cone.sides;
            let xy = _mm_add_ps(_mm_mul_ps(x, a), _mm_mul_ps(y, b));
            let distances = _mm_sub_ps(_mm_add_ps(xy, _mm_mul_ps(z, c)), d);
            if _mm_movemask_ps(_mm_cmpgt_ps(distances, r)) == 15
                && cone
                    .planes
                    .iter()
                    .all(|p| (frame.side)(sphere.as_ptr(), p.as_ptr()) == 1)
            {
                return true;
            }
        }
    }
    false
}

// The hook at A5DC1E sees EDI = parent, ESI = index, ECX = child and one
// stack argument (culler). Unrelated nodes pay one comparison and tail jump.
#[unsafe(naked)]
unsafe extern "thiscall" fn child(_object: Object, _culler: Object) {
    naked_asm!(
        "cmp edi, [{parent}]", "jne 2f",
        "mov edx, esi", "jmp {route}",
        "2:", "jmp dword ptr [{original}]",
        parent = sym PARENT, route = sym route, original = sym NATIVE_CULL,
    );
}

// Safety: the primary scene is live for this draw. Match the engine's
// GetAt(3) at 87351E, including the extent check. The returned address
// is only an identity. Never walk it or dispatch a child ourselves.
unsafe fn cell_group(scene: Object) -> Object {
    if unsafe { read_u16_at(scene, NODE_CHILD_COUNT) } <= 3 {
        return ptr::null_mut();
    }
    let children = unsafe { read_ptr_at(scene, NODE_CHILD_BASE) };
    if children.is_null() {
        return ptr::null_mut();
    }
    unsafe { read_ptr_at(children, 3 * size_of::<Object>()) }
}

// Both ABIs pop the single stack argument. The extra index occupies EDX.
// Only the owner can read Frame, with shared access throughout recursion.
unsafe extern "fastcall" fn route(object: Object, index: usize, culler: Object) {
    let native: Cull = unsafe { core::mem::transmute(NATIVE_CULL.load(Acquire)) };
    if get_current_thread_id() != OWNER.load(Acquire) {
        return unsafe { native(object, culler) };
    }
    let frame = unsafe { &*STORAGE.load(Acquire) };
    let depth = frame.depth.get();
    let parent = PARENT.load(Relaxed);
    if culler != frame.culler
        || (depth == 0 && unsafe { cell_group(frame.scene) } != parent)
        || (depth == 1 && index != 3)
        || unsafe { read_u32_at(culler, 0x90) } != 0
        || !unsafe { read_ptr_at(culler, 0xc0) }.is_null()
    {
        return unsafe { native(object, culler) };
    }
    if depth == 2 {
        // Preserve app-cull, always-visible and precomputed-visibility flags.
        if unsafe { read_u32_at(object, 0x30) } & 0x1801 == 0 {
            let bound = unsafe { read_ptr_at(object, 0x20) };
            if !bound.is_null() {
                let sphere = unsafe { bound.cast::<[f32; 4]>().read() };
                if unsafe { in_view(culler, sphere) } && hidden(frame, sphere) {
                    frame.rejected.set(frame.rejected.get().saturating_add(1));
                    return;
                }
            }
        }
        return unsafe { native(object, culler) };
    }
    // Cell group[i] -> cell[3] -> ordinary reference roots.
    // Only the native NiNode traversal of this exact child can advance.
    frame.depth.set(depth + 1);
    PARENT.store(object, Release);
    unsafe { native(object, culler) };
    PARENT.store(parent, Release);
    frame.depth.set(depth);
}

/// Forget the previous compilation before camera admission or world teardown.
pub(super) fn invalidate() {
    PENDING.store(ptr::null_mut(), Release);
}

unsafe extern "thiscall" fn compile(compound: Object) {
    // SAFETY: the hook owns an exact C49850 thiscall and remains installed.
    let original: Compile = unsafe { core::mem::transmute(0xc49850usize) };
    unsafe { original(compound) };
    if get_current_thread_id() != OWNER.load(Acquire) || !PARENT.load(Acquire).is_null() {
        return;
    }
    let scene = unsafe { read_ptr(SCENE) };
    if scene.is_null() || scene.wrapping_byte_add(0x138) != compound {
        return;
    }
    // No native calls in capture. Only this main-thread producer borrows
    // scratch mutably, and never while a draw has published its parent.
    let frame = unsafe { &mut *STORAGE.load(Acquire) };
    unsafe { capture(frame, compound) };
    PENDING.store(
        if frame.cones.is_empty() {
            ptr::null_mut()
        } else {
            scene
        },
        Release,
    );
}

// Safety: DrawScene owns camera, culler and singleton for this synchronous
// accumulation. Match the live perspective eye, never reuse the older view
// planes. A camera turn at the same eye leaves the occluder pyramids valid.
unsafe fn scoped(
    frame: *mut Frame,
    scene: Object,
    camera: Object,
    culler: Object,
    draw: impl FnOnce(),
) {
    if scene.is_null()
        || camera.is_null()
        || culler.is_null()
        || unsafe { read_ptr_at(culler, 0xc) } != camera
        || unsafe { read_u8_at(scene, 0x1dc) } == 0
        || unsafe { read_u8_at(camera, 0xf4) } != 0
        || unsafe { camera.byte_add(0x8c).cast::<[f32; 3]>().read() } != unsafe { (*frame).origin }
    {
        return draw();
    }
    // The caller above NiNode need not be the stock SSN call. Require the
    // actual group as EDI in the checked loop, on this exact main culler.
    let group = unsafe { cell_group(scene) };
    if group.is_null() {
        return draw();
    }
    unsafe {
        (*frame).scene = scene;
        (*frame).culler = culler;
    }
    PARENT.store(group, Release);
    draw();
    PARENT.store(ptr::null_mut(), Release);
    let count = unsafe { (*frame).rejected.replace(0) };
    if count != 0 {
        REJECTED.fetch_add(u64::from(count), Relaxed);
    }
    unsafe {
        (*frame).culler = ptr::null_mut();
        (*frame).scene = ptr::null_mut();
    }
}

unsafe extern "C" fn accumulate(camera: Object, root: Object, culler: Object) {
    // SAFETY: installation requires this exact cdecl predecessor.
    let original: Draw = unsafe { core::mem::transmute(0xb6bee0usize) };
    let draw = || unsafe { original(camera, root, culler) };
    if get_current_thread_id() != OWNER.load(Acquire) || !PARENT.load(Acquire).is_null() {
        return draw();
    }
    let scene = PENDING.swap(ptr::null_mut(), AcqRel);
    if scene.is_null()
        || scene != unsafe { read_ptr(SCENE) }
        || culler.is_null()
        || unsafe { read_ptr_at(culler, 0) } as usize != 0x101e2ec
    {
        return draw();
    }
    let tes = unsafe { read_ptr(super::contract::TES_SINGLETON) };
    if tes.is_null() || !unsafe { read_ptr_at(tes, 0x34) }.is_null() {
        return draw();
    }
    unsafe { scoped(STORAGE.load(Acquire), scene, camera, culler, draw) };
}

fn verify(va: impl Fn(usize) -> usize) -> Result<()> {
    for (site, bytes) in [
        (
            0x87414f,
            &[
                0x8b, 0x4d, 0xf0, 0x51, 0x8b, 0x55, 0xdc, 0x52, 0x8b, 0x45, 0xe8, 0x50,
            ][..],
        ),
        (0x874160, &[0x83, 0xc4, 0x0c]),
        (0xb5f453, &[0x81, 0xc7, 0x38, 1, 0, 0, 0x8b, 0xcf]),
        // Verify the EDI parent and ESI index at their definitions.
        (
            0xa5dbe0,
            &[
                0x57, 0x8b, 0xf9, 0x8b, 0x47, 0x20, 0x85, 0xc0, 0x74, 0x41, 0xd9, 0xee, 0xd8, 0x58,
                0x0c, 0xdf, 0xe0, 0xf6, 0xc4, 0x44, 0x7b, 0x35, 0x53, 0x0f, 0xb7, 0x9f, 0xa6, 0, 0,
                0, 0x56, 0x33, 0xf6, 0x85, 0xdb, 0x76, 0x24, 0x55,
            ],
        ),
        (
            0xa5dc06,
            &[
                0x8b, 0x6c, 0x24, 0x14, 0x8d, 0x9b, 0, 0, 0, 0, 0x8b, 0x87, 0xa0, 0, 0, 0, 0x8b,
                0x0c, 0xb0, 0x85, 0xc9, 0x74, 6, 0x55,
            ],
        ),
        (0xa5dc23, &[0x46, 0x3b, 0xf3, 0x72, 0xe8]),
        (
            0xa59e00,
            &[
                0xf6, 0x41, 0x30, 1, 0x75, 0x11, 0x8b, 0x44, 0x24, 4, 0x8b, 0x10, 0x89, 0x4c, 0x24,
                4, 0x8b, 0xc8, 0x8b, 0x42, 0x44, 0xff, 0xe0, 0xc2, 4, 0,
            ],
        ),
    ] {
        CodeSignature::new("Exterior static visibility", va(site), bytes).verify()?;
    }
    ensure!(
        unsafe { read_ptr(va(0x101e2ec + 0x44)) } as usize == va(0xc4ee90),
        "unexpected culler"
    );
    multibound::verify_plane_math(va(0x4b6100))
}

/// Preflight all three original calls before changing any instruction.
pub(super) fn install() -> Result<()> {
    ensure!(
        crate::entry::has_pre_crt_startup_boundary() && !crate::entry::is_initialized(),
        "static visibility requires the pre-CRT barrier"
    );
    verify(|va| va)?;
    for (site, target) in [(COMPILE, 0xc49850), (DRAW, 0xb6bee0), (CHILD, 0xa59e00)] {
        ensure!(
            feature_probe::calls(site, target),
            "changed visibility call at {site:#x}"
        );
    }
    // SAFETY: verified compiler and Cull are thiscall, accumulation cdecl.
    unsafe {
        COMPILER.init("exterior compiler", COMPILE as Object, compile)?;
        ACCUMULATE.init("exterior draw", DRAW as Object, accumulate)?;
        CHILDREN.init("exterior child", CHILD as Object, child)?;
    }
    NATIVE_CULL.store(CHILDREN.original()? as Object, Release);
    let mut tx = ModificationTransaction::new();
    tx.enable_callsite(&COMPILER)?;
    tx.enable_callsite(&ACCUMULATE)?;
    tx.enable_callsite(&CHILDREN)?;
    tx.commit();
    Ok(())
}

fn allocate(side: Side) -> Result<*mut Frame> {
    let mut cones = Vec::new();
    cones.try_reserve_exact(LIMIT)?;
    Ok(Box::into_raw(Box::new(Frame {
        cones,
        side,
        origin: [0.; 3],
        scene: ptr::null_mut(),
        culler: ptr::null_mut(),
        depth: Cell::new(0),
        rejected: Cell::new(0),
    })))
}

/// Recheck late ownership before publishing process-lifetime main-thread scratch.
pub(super) fn publish() -> Result<()> {
    if !CHILDREN.is_enabled() || unsafe { read_u8_at(0x11f94b4 as Object, 0) } != 0 {
        return Ok(());
    }
    verify(|va| va)?;
    for (site, target) in [
        (COMPILE, compile as Object),
        (DRAW, accumulate as Object),
        (CHILD, child as Object),
    ] {
        ensure!(
            feature_probe::calls(site, target as usize),
            "lost visibility call at {site:#x}"
        );
    }
    STORAGE.store(
        allocate(unsafe { core::mem::transmute::<usize, Side>(0x4b6100) })?,
        Release,
    );
    OWNER.store(get_current_thread_id(), Release);
    log::info!("[OCCLUSION_PLANES] Single-thread exterior static culling enabled");
    Ok(())
}

/// Count actual static roots skipped in this process, independently of cache hits.
pub(super) fn rejected() -> u64 {
    REJECTED.load(Relaxed)
}

#[cfg(test)]
#[path = "visibility_tests.rs"]
mod tests;
