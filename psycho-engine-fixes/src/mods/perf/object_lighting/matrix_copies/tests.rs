//! Run only the two native argument setups and the ordinary eye call in a
//! private PE mapping. Each timed batch includes one frame setup and a shared
//! loop. All code changes and warmups are outside timing.

use super::{EYE, LIGHT};
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use core::{arch::naked_asm, ffi::c_void, ptr};
use libpsycho::os::windows::winapi::{
    flush_instructions_cache, get_proc_address, load_system_library_w,
};
use std::time::Instant;

const DIFFUSE: u32 = 0x13e;
const SPECULAR: u32 = 0x172;
const MATRIX: [f32; 16] = [
    0., 1., 0., 0., -1., 0., 0., 0., 0., 0., 1., 0., 7., -3., 2., 1.,
];

// S is ESP immediately after CALL, including its return address. Both native
// fragments start with SUB ESP,64. The light call already pushed three words,
// so its inverse matrix starts at S+0x3c instead of S+0x30. The ordinary eye
// callee reads EBX+0x68+0x30 and the pass ID, never the shader receiver.
//
// Safety: the fixture supplies nonzero rounds, the bounded fragment and tail,
// a complete source, writable capture storage and valid native eye globals.
#[unsafe(naked)]
unsafe extern "C" fn run(
    site: *mut c_void,
    rounds: u32,
    matrix: *const f32,
    pushed: usize,
    pass: u32,
    geometry: *const f32,
    capture: *mut f32,
) {
    naked_asm!(
        "push ebp",
        "mov ebp, esp",
        "push ebx",
        "push esi",
        "push edi",
        "sub esp, 0x80",
        "mov esi, [ebp+16]",
        "lea edi, [esp+0x2c]",
        "mov ecx, 16",
        "rep movsd",
        "mov eax, [ebp+24]",
        "mov [esp+0x1c], eax",
        "mov ebx, [ebp+28]",
        "mov edx, [ebp+32]",
        "sub esp, [ebp+20]",
        "2:",
        "call dword ptr [ebp+8]",
        "dec dword ptr [ebp+12]",
        "jnz 2b",
        "lea esp, [ebp-12]",
        "pop edi",
        "pop esi",
        "pop ebx",
        "pop ebp",
        "ret",
    );
}

fn write_code(image: &NativeImage, va: usize, bytes: &[u8]) {
    let site = image.address(va);
    // The single fixture thread owns the RWX mapping and is between calls.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), site.cast(), bytes.len()) };
    flush_instructions_cache(site, bytes.len()).unwrap();
}

fn sample(
    image: &NativeImage,
    site: usize,
    pass: u32,
    rounds: u32,
    matrix: &[f32; 16],
) -> ([f32; 16], f64) {
    let mut capture = [0.; 16];
    let mut geometry = [0f32; 39];
    geometry[0x98 / 4] = 1.;
    let pushed = if site == LIGHT { 12 } else { 0 };
    let entry = image.address(site);
    let start = Instant::now();
    unsafe {
        run(
            entry,
            rounds,
            matrix.as_ptr(),
            pushed,
            pass,
            geometry.as_ptr(),
            capture.as_mut_ptr(),
        )
    };
    (
        capture,
        start.elapsed().as_secs_f64() * 1e9 / f64::from(rounds),
    )
}

fn check_copy(image: &NativeImage, site: usize) {
    // At the argument boundary, copy out the entire by-value matrix to EDX,
    // then release the native argument space and return to the fixture.
    let tail = site + 16;
    let saved = unsafe { image.address(tail).cast::<[u8; 15]>().read() };
    write_code(
        image,
        tail,
        &[
            0x89, 0xe6, 0x89, 0xd7, 0xb9, 16, 0, 0, 0, 0xf3, 0xa5, 0x83, 0xc4, 64, 0xc3,
        ],
    );
    let lanes = std::array::from_fn(|i| f32::from_bits(0x80000000 | (i as u32 * 0x08123456)));
    let (copy, _) = sample(image, site, DIFFUSE, 1, &lanes);
    assert_eq!(copy.map(f32::to_bits), lanes.map(f32::to_bits));
    write_code(image, tail, &saved);
}

fn eye(image: &NativeImage, pass: u32, rounds: u32) -> ([f32; 4], f64) {
    let mut vertex = [0u32, 0, u32::from(pass == SPECULAR)];
    let mut pixel = [0u32; 3];
    let output = image.address(0x11fd894).cast::<[f32; 4]>();
    // The relocated native callee only reads the enabled bytes at +8. These
    // local entries remain live until the isolated call returns.
    unsafe {
        image
            .address(0x11febfc)
            .cast::<*mut u32>()
            .write(vertex.as_mut_ptr());
        image
            .address(0x11fec44)
            .cast::<*mut u32>()
            .write(pixel.as_mut_ptr());
        image
            .address(0x11fa2a0)
            .cast::<[f32; 3]>()
            .write([1., 2., 3.]);
        output.write([-1.; 4]);
    }
    let (_, time) = sample(image, EYE, pass, rounds, &MATRIX);
    (unsafe { output.read() }, time)
}

fn fixture() -> NativeImage {
    let image = NativeImage::load();
    let d3dx = load_system_library_w("d3dx9_38.dll").unwrap();
    let transform = get_proc_address(d3dx, "D3DXVec3TransformCoord").unwrap();
    unsafe {
        image
            .address(0xfdf414)
            .cast::<*mut c_void>()
            .write(transform)
    };
    // RET immediately after the native eye call. The original call and its
    // callee (including RET 0x48) execute unchanged.
    write_code(&image, EYE + 32, &[0xc3]);
    image
}

fn optimize(image: &NativeImage) -> &'static [[u8; 16]; 2] {
    let sites = [LIGHT, EYE].map(|va| image.address(va) as usize);
    // As in the core, the descriptors live for this process. No references
    // to the mapping survive its owner, only the numeric patch addresses.
    let code = Box::leak(Box::new(super::replacements(sites)));
    let patches = Box::leak(Box::new(super::descriptors(sites, code)));
    super::apply(patches).unwrap();
    code
}

#[test]
#[ignore = "requires the supported FalloutNV.exe and D3DX9_38"]
fn matrix_arguments() {
    let image = fixture();
    for site in [LIGHT, EYE] {
        check_copy(&image, site);
    }
    let original = [DIFFUSE, SPECULAR].map(|pass| eye(&image, pass, 1).0);
    assert_eq!(original[0], [-1.; 4]);
    assert_ne!(original[1], original[0]);
    optimize(&image);
    for site in [LIGHT, EYE] {
        check_copy(&image, site);
    }
    for (pass, expected) in [DIFFUSE, SPECULAR].into_iter().zip(original) {
        assert_eq!(
            eye(&image, pass, 1).0.map(f32::to_bits),
            expected.map(f32::to_bits)
        );
    }
}

fn compare(image: &NativeImage, code: &[[u8; 16]; 2], name: &str, measure: impl Fn(u32) -> f64) {
    const PAIRS: usize = 15;
    const ROUNDS: u32 = 1_000_000;
    let mut results = [[0.; PAIRS]; 2];
    for pair in 0..PAIRS {
        for index in [pair % 2, 1 - pair % 2] {
            let variant = [&super::ORIGINAL, code][index];
            for (site, bytes) in [LIGHT, EYE].into_iter().zip(variant) {
                write_code(image, site, bytes);
            }
            measure(20_000);
            results[index][pair] = measure(ROUNDS);
        }
    }
    let mut savings: [f64; PAIRS] = std::array::from_fn(|i| results[0][i] - results[1][i]);
    savings.sort_by(f64::total_cmp);
    let [vanilla, psycho] = results.map(|mut times| {
        times.sort_by(f64::total_cmp);
        times[PAIRS / 2]
    });
    println!(
        "{name:20} vanilla {vanilla:6.2} ns  Psycho {psycho:6.2} ns  {:+.1}% time  paired saving {:.2} ns (IQR {:.2}..{:.2})",
        100. * (psycho / vanilla - 1.),
        savings[PAIRS / 2],
        savings[PAIRS / 4],
        savings[3 * PAIRS / 4]
    );
}

#[test]
#[ignore = "release benchmark with supported FalloutNV.exe and D3DX9_38"]
fn matrix_benchmark() {
    let image = fixture();
    let code = optimize(&image);
    for (pass, name) in [(DIFFUSE, "eye disabled"), (SPECULAR, "eye enabled")] {
        compare(&image, code, name, |n| eye(&image, pass, n).1);
    }
    for (site, name) in [(LIGHT, "light copy only"), (EYE, "eye copy only")] {
        // Stop before either consumer for the two isolated copy measurements.
        write_code(&image, site + 16, &[0x83, 0xc4, 64, 0xc3]);
        compare(&image, code, name, |n| {
            sample(&image, site, DIFFUSE, n, &MATRIX).1
        });
    }
}
