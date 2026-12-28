//! Differential execution of the retail math entry points, including the
//! engine's own callers. Only the isolated image and this thread's x87 state
//! are used. No game startup or engine-owned object graph is required.

use super::tests::relocated;
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use std::{arch::asm, hint::black_box, time::Instant};

type Point = [f32; 3];
type Transform = [f32; 13];
type Product = unsafe extern "thiscall" fn(*const f32, *mut f32, *const f32) -> *mut f32;
type Equal = unsafe extern "cdecl" fn(*const Point, *const Point, f32) -> u8;
type Abs = unsafe extern "cdecl" fn(f32) -> f32;

fn control() -> u16 {
    let mut word = 0u16;
    unsafe { asm!("fnstcw [{p}]", p = in(reg) &mut word, options(nostack)) };
    word
}

// Compare the sticky exception flags and x87 stack depth. Discard the
// condition codes, which do not survive a call in this ABI.
fn status() -> u32 {
    let word: u16;
    unsafe { asm!("fnstsw ax","fnclex",out("ax") word,options(nostack)) };
    u32::from(word & 0x387f)
}

struct Restore(u16);

impl Drop for Restore {
    fn drop(&mut self) {
        // SAFETY: restore the caller's control word on this test thread.
        unsafe { asm!("fnclex", "fldcw [{p}]", p = in(reg) &self.0, options(nostack)) };
    }
}

fn observe(image: &NativeImage) -> Vec<u32> {
    // The scalar wrappers take cdecl arguments and return ST(0) and AL.
    let abs: Abs = unsafe { std::mem::transmute(image.address(0x408840)) };
    let equal: Equal = unsafe { std::mem::transmute(image.address(0x49e2f0)) };
    let mut bits = Vec::new();
    let _restore = Restore(control());
    for precision in [0, 0x200, 0x300] {
        for rounding in [0, 0x400, 0x800, 0xc00] {
            // All exceptions masked. Exercise every defined precision and
            // rounding selection. No Rust floating arithmetic supplies an oracle.
            let word: u16 = 0x7f | precision | rounding;
            unsafe { asm!("fnclex", "fldcw [{p}]", p = in(reg) &word, options(nostack)) };
            for x in [
                0.,
                -0.,
                1.,
                -3.25,
                f32::MIN_POSITIVE,
                f32::from_bits(1),
                f32::from_bits(0x807fffff),
                f32::MAX,
                f32::MIN,
                f32::INFINITY,
                f32::NEG_INFINITY,
                f32::from_bits(0xffc12345),
                f32::from_bits(0x7f812345),
            ] {
                status();
                bits.push(unsafe { abs(x) }.to_bits());
                bits.push(status());
                for epsilon in [
                    0.,
                    1.,
                    1f32.next_down(),
                    1f32.next_up(),
                    f32::INFINITY,
                    f32::NAN,
                ] {
                    for axis in 0..3 {
                        let mut a = [0.; 3];
                        a[axis] = x;
                        bits.push(unsafe { equal(&a, &[0.; 3], epsilon) }.into());
                    }
                }
            }
            // Products have ECX=left, hidden result and right on the stack,
            // RET 8. Compare the entire backing store, including both sources,
            // unused words and aliases, against the unmodified PE.
            for address in [0x4b4500, 0x43f8d0, 0x62c250] {
                let product: Product = unsafe { std::mem::transmute(image.address(address)) };
                for out in [0, 1, 13, 25, 26] {
                    for special in [
                        -0.,
                        1.125,
                        f32::MIN,
                        f32::from_bits(1),
                        f32::INFINITY,
                        f32::from_bits(0x7fc12345),
                        f32::from_bits(0xff812345),
                        f32::MIN_POSITIVE,
                    ] {
                        let a: Transform = [
                            0.8, -0.6, 0., 0.6, 0.8, 0., 0., 0., 1., -23.1, 13.125, 37., 1.3,
                        ];
                        let b: Transform = [
                            0., -1., special, 1., 0., 0., 0., 0., 1., 16.7, 5.45, -2.75, 0.75,
                        ];
                        let mut scaled = a;
                        scaled[12] = special;
                        scaled[9..12].fill(0.);
                        let mut tiny = b;
                        tiny[9..12].fill(0.5);
                        // Cancellation can produce a subnormal without any
                        // subnormal operand. This exercises the final reload.
                        let mut cancel: Transform = [
                            1.,
                            0.,
                            0.,
                            0.,
                            1.,
                            0.,
                            0.,
                            0.,
                            1.,
                            -f32::MIN_POSITIVE,
                            0.,
                            0.,
                            1.,
                        ];
                        let mut adjacent = cancel;
                        adjacent[9] = f32::MIN_POSITIVE.next_up();
                        cancel[10] = special;
                        let dense = [
                            0.75, -0.4330127, 0.5, 0.649519, 0.625, -0.4330127, -0.125, 0.649519,
                            0.75, 0.125, 27.25, -8.5, 1.01,
                        ];
                        for (left, right) in [
                            (a, b),
                            (b, a),
                            (scaled, tiny),
                            (dense, dense),
                            (cancel, adjacent),
                        ] {
                            let mut data = [left, right, [42.; 13]];
                            let base = data.as_mut_ptr().cast::<f32>();
                            let dest = base.wrapping_add(out);
                            status();
                            assert_eq!(unsafe { product(base, dest, base.add(13)) }, dest);
                            bits.push(status());
                            bits.extend(data.into_iter().flatten().map(f32::to_bits));
                        }
                    }
                }
            }
            assert_eq!(control(), word);
        }
    }
    bits
}

#[test]
#[ignore = "requires the supported FalloutNV.exe offline fixture"]
fn scene_math_matches_native() {
    let image = NativeImage::load();
    let (sites, delta) = relocated(&image);
    let native = observe(&image);
    let patch = super::apply(sites, delta).unwrap();
    let actual = observe(&image);
    assert_eq!(actual.len(), native.len());
    for (i, (got, want)) in actual.into_iter().zip(&native).enumerate() {
        assert_eq!(got, *want, "output word {i}");
    }
    drop(patch);
    assert_eq!(observe(&image), native);
}

#[test]
#[ignore = "explicit CPU benchmark with the supported FalloutNV.exe"]
fn scene_math_benchmark() {
    let image = NativeImage::load();
    let (sites, delta) = relocated(&image);
    let equal: Equal = unsafe { std::mem::transmute(image.address(0x49e2f0)) };
    let a: Transform = [
        0.8, -0.6, 0., 0.6, 0.8, 0., 0., 0., 1., -23.1, 13.125, 37., 1.3,
    ];
    let b: Transform = [0., -1., 0., 1., 0., 0., 0., 0., 1., 16.7, 5.45, -2.75, 0.75];
    let mut out = [0f32; 13];
    for (label, address) in [
        ("vectors", 0),
        ("rotate", 0x4b4500),
        ("matrix", 0x43f8d0),
        ("transform", 0x62c250),
    ] {
        let mut times = [[0.; 9]; 2];
        for round in 0..9 {
            for j in 0..2 {
                let k = (j + round) % 2;
                let _patch = (k == 1).then(|| super::apply(sites, delta).unwrap());
                // Time the short matrix paths for several milliseconds too.
                let calls = if address == 0 { 65536 } else { 524288 };
                let start = Instant::now();
                if address == 0 {
                    let v = [0.75, -16., 0.];
                    let w = [0.75, -16., 0.00001];
                    for _ in 0..calls {
                        black_box(unsafe { equal(&v, &w, 0.0001) });
                    }
                } else {
                    let product: Product = unsafe { std::mem::transmute(image.address(address)) };
                    for _ in 0..calls {
                        unsafe { product(a.as_ptr(), out.as_mut_ptr(), b.as_ptr()) };
                        black_box(&out);
                    }
                }
                times[k][round] = start.elapsed().as_secs_f64() * 1e9 / calls as f64;
            }
        }
        for (kind, mut sample) in ["native", "patched"].into_iter().zip(times) {
            sample.sort_by(f64::total_cmp);
            println!("{label} {kind} ns/call {sample:.2?}");
        }
    }
}

// Instrument the verified PE's position-independent prologues after patch
// activation. Record the actual return PC, then run the original provider
// with its original registers, flags, arguments and stack. No substitute math.
#[test]
#[ignore = "requires the supported FalloutNV.exe offline fixture"]
fn scene_late_providers_retain_native_callers() {
    // Change only one part of the finite magnitude path at a time. The
    // control word routine is called twice. Its last caller restores it.
    for (entry, len, caller) in [
        (0x408860, 7, 0x40884f),
        (0xec6cde, 5, 0x408872),
        (0xec6d77, 8, 0x408872),
        (0xed5abb, 5, 0xec6d8f),
    ] {
        check_late_providers(entry, len, caller);
    }
}

fn check_late_providers(float_entry: usize, prefix_len: usize, float_caller: usize) {
    use crate::mods::perf::lighting_contract::branch;
    use libpsycho::os::windows::winapi::{
        flush_instructions_cache, virtual_alloc_rwx, virtual_release,
    };
    let image = NativeImage::load();
    let (sites, delta) = relocated(&image);
    let patch = super::apply(sites, delta).unwrap();
    let providers = [
        (float_entry, prefix_len),
        (0x476a80, 7),
        (0x416870, 7),
        (0x4a3760, 6),
        (0x439e90, 6),
    ];
    let mut pcs = [0usize; 5];
    let scratch = virtual_alloc_rwx(32 * pcs.len()).unwrap();
    let mut saved = Vec::new();
    for (i, (address, len)) in providers.into_iter().enumerate() {
        let entry = image.address(address).cast::<u8>();
        let code = scratch.cast::<u8>().wrapping_add(32 * i);
        // Save EAX, capture the return address, then restore EAX. The
        // finite branch is inside the CRT frame, entered via JNE.
        let mut bytes = if address == 0xec6d77 {
            vec![0x50, 0x8b, 0x45, 4, 0xa3] // [EBP+4]
        } else {
            vec![0x50, 0x8b, 0x44, 0x24, 4, 0xa3] // [ESP+4] after PUSH
        };
        bytes.extend_from_slice((&raw mut pcs[i] as usize).to_le_bytes().as_slice());
        bytes.push(0x58);
        let prefix = unsafe { std::slice::from_raw_parts(entry, len) }.to_vec();
        bytes.extend_from_slice(&prefix);
        bytes.extend(branch(
            0xe9,
            code as usize + bytes.len(),
            entry as usize + len,
        ));
        assert!(bytes.len() <= 32);
        let jump = branch(0xe9, entry as usize, code as usize);
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), code, bytes.len());
            std::ptr::copy_nonoverlapping(jump.as_ptr(), entry, 5);
        }
        flush_instructions_cache(code.cast(), bytes.len()).unwrap();
        flush_instructions_cache(entry.cast(), 5).unwrap();
        saved.push((entry, prefix));
    }
    let live = super::live(sites, delta);
    let abs: Abs = unsafe { std::mem::transmute(image.address(0x408840)) };
    let prod: Product = unsafe { std::mem::transmute(image.address(0x62c250)) };
    let a: Transform = [1., 0., 0., 0., 1., 0., 0., 0., 1., 1., 2., 3., 1.];
    let mut out = [0.; 13];
    let magnitude = unsafe { abs(-2.) };
    unsafe { prod(a.as_ptr(), out.as_mut_ptr(), a.as_ptr()) };
    // The point constructor is also called by scale and addition. Capture
    // the last caller, then verify the rotation caller separately.
    let summed = unsafe { (&raw const pcs[2]).read_volatile() };
    let composed = out;
    let rotate: Product = unsafe { std::mem::transmute(image.address(0x4b4500)) };
    unsafe { rotate(a.as_ptr(), out.as_mut_ptr(), a.as_ptr()) };
    for (entry, prefix) in saved {
        unsafe {
            std::ptr::copy_nonoverlapping(prefix.as_ptr(), entry, 5);
        }
        flush_instructions_cache(entry.cast(), 5).unwrap();
    }
    unsafe { virtual_release(scratch) }.unwrap();
    let callers = unsafe { (&raw const pcs).read_volatile() };
    assert!(super::live(sites, delta));
    drop(patch);
    assert_eq!(
        callers.map(|pc| if pc == 0 { 0 } else { pc.wrapping_sub(delta) }),
        [float_caller, 0x62c266, 0x4b45a3, 0x62c2b8, 0x62c2cb]
    );
    assert_eq!(summed.wrapping_sub(delta), 0x439ee1);
    let mut native = [0.; 13];
    unsafe { prod(a.as_ptr(), native.as_mut_ptr(), a.as_ptr()) };
    assert_eq!(composed, native);
    unsafe { rotate(a.as_ptr(), native.as_mut_ptr(), a.as_ptr()) };
    assert_eq!(out, native);
    assert_eq!(magnitude, unsafe { abs(-2.) });
    assert!(
        !live,
        "dashboard reported changed dependencies as fully active"
    );
}
