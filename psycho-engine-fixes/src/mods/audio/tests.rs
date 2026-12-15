//! Run the retail transfer and snapshot instructions in a private image.
//! Stop at the native refill, completion or debug branch, before device I/O
//! or manager publication. No engine entrypoint, thread or audio device runs.

use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use core::{arch::naked_asm, ffi::c_void};
use libpsycho::os::windows::winapi::flush_instructions_cache;
use std::{path::PathBuf, time::Instant};

// Both fragments use EBP-relative locals, balanced pushes and ordinary calls.
// Keep the same frame address for both sides, including the inline string pointers.
// Safety: the caller supplies nonzero rounds, a live frame covering all offsets
// and a private instruction range with RET installed at each exit.
#[unsafe(naked)]
unsafe extern "C" fn run(entry: *mut c_void, frame: *mut u32, rounds: u32) {
    naked_asm!(
        "push ebp",
        "mov ebp, [esp+12]",
        "2:",
        "call dword ptr [esp+8]",
        "dec dword ptr [esp+16]",
        "jnz 2b",
        "pop ebp",
        "ret",
    );
}

fn fixture() -> NativeImage {
    let image = NativeImage::load();
    for exit in [0xaebe2d, 0xaebe87, 0xada795] {
        let p = image.address(exit);
        // SAFETY: the fixture alone owns this mapping, before the first call.
        unsafe { p.cast::<u8>().write(0xc3) };
        flush_instructions_cache(p, 1).unwrap();
    }
    image
}

// Safety: follow run's contract with EBP four words before the end of frame.
unsafe fn sample(image: &NativeImage, start: usize, frame: &mut [u32], rounds: u32) -> f64 {
    let entry = image.address(start);
    let ebp = frame.as_mut_ptr().wrapping_add(frame.len() - 4);
    let time = Instant::now();
    // SAFETY: private callers initialize exactly the native fields described
    // below. The loop exits at RET without retaining the frame or its buffers.
    unsafe { run(entry, ebp, rounds) };
    time.elapsed().as_secs_f64() * 1e9 / f64::from(rounds)
}

#[test]
#[ignore = "requires the supported image and base PCM extracts"]
fn pcm_transfer() {
    let root = PathBuf::from(std::env::var_os("PSYCHO_AUDIO_PCM").unwrap());
    for (name, len, hash) in [
        ("minigun", 267406, 0xfe92a0ee7fbd78a0),
        ("gatling", 168218, 0xbc13a57b4bf3091e),
        ("distant", 150070, 0x4ef0559988252277),
    ] {
        let image = fixture();
        let data = std::fs::read(root.join(format!("{name}.pcm"))).unwrap();
        assert_eq!(data.len(), len);
        assert_eq!(
            data.iter()
                .fold(0xcbf29ce484222325u64, |v, b| (v ^ u64::from(*b))
                    .wrapping_mul(0x100000001b3)),
            hash
        );
        let mut out = vec![0xa5; len + 2];
        let mut sound = [0u32; 0x230 / 4];
        let mut frame = [0u32; 0x200 / 4 + 4];
        const BP: usize = 0x200 / 4;
        let mut transfer = |count: usize, available: usize, offset: usize| {
            assert!(count <= len && available <= len && offset <= available.min(count));
            out.fill(0xa5);
            sound[0x1c8 / 4] = out.as_mut_ptr().wrapping_add(1) as u32;
            frame[BP - 0x1e8 / 4] = sound.as_ptr() as u32;
            frame[BP - 0x34 / 4] = count as u32;
            frame[BP - 0x6c / 4] = data.as_ptr().wrapping_add(offset) as u32;
            frame[BP - 0x68 / 4] = data.as_ptr().wrapping_add(available) as u32;
            frame[BP - 0xf4 / 4] = offset as u32;
            let entry = if offset == 0 { 0xaebe00 } else { 0xaebe1a };
            // SAFETY: the checked ranges fit both live buffers. The fixture
            // returns before a refill or any further use of the sound.
            let ns = unsafe { sample(&image, entry, &mut frame, 1) };
            let n = count.min(available);
            assert_eq!(frame[BP - 0xf4 / 4] as usize, n);
            assert_eq!(frame[BP - 0x6c / 4], data.as_ptr().wrapping_add(n) as u32);
            assert_eq!(&out[1 + offset..1 + n], &data[offset..n]);
            assert!(out[..1 + offset].iter().all(|&b| b == 0xa5));
            assert!(out[1 + n..].iter().all(|&b| b == 0xa5));
            ns
        };
        let mut measure = || {
            for n in [0, 1, 2, 4095, 4096, len - 1, len] {
                transfer(n, len, 0);
                transfer(len, n, 0);
                transfer(len, len, n);
            }
            distribution(|| transfer(len, len, 0))
        };
        let native = measure();
        let site = image.address(super::STEP) as usize;
        super::install_pcm(site, Box::leak(Box::new(super::step_code(site)))).unwrap();
        let optimized = measure();
        println!("{name} ns p25/50/75 {native:?} -> {optimized:?}");
    }
}

fn distribution(mut sample: impl FnMut() -> f64) -> [f64; 3] {
    let mut times = [0.; 15];
    for ns in &mut times {
        *ns = sample();
    }
    times.sort_by(f64::total_cmp);
    [times[3], times[7], times[11]]
}

#[test]
#[ignore = "requires the supported image"]
fn voice_snapshot() {
    let image = fixture();
    let mut frame = [0u32; 0xe70 / 4 + 4];
    const BP: usize = 0xe70 / 4;
    let mut sound = [0u32; 0x230 / 4];
    sound[0] = image.address(0x10a3bf4) as u32;
    // SAFETY: native BSGameSound::Init initializes fields of this caller-owned
    // sound without allocation. The real Win32 vtable supplies both getters.
    let init: unsafe extern "thiscall" fn(*mut u32) =
        unsafe { core::mem::transmute(image.address(0xae95e0)) };
    unsafe { init(sound.as_mut_ptr()) };
    // Retain a single EBP address so the two inline string pointers can
    // be compared bit for bit. Poison all locals before *each* execution.
    let mut capture = |sound: &mut [u32; 0x230 / 4]| {
        let mut states = Vec::new();
        for (id, flags, duration, playing) in [
            (0, 0, 0, false),
            (1, 0x4a010001, 4178, true),
            (2, 0x42010002, 2628, false),
        ] {
            sound[1] = id;
            sound[2] = flags;
            sound[4] = if playing { 0x920 } else { 0x900 };
            sound[5] = duration;
            frame[..BP].fill(0xa5a5a5a5);
            frame[BP + 3] = sound.as_ptr() as u32;
            // SAFETY: the initialized object and stack cover both getters
            // and all three native locals up to the debug branch.
            unsafe { sample(&image, 0xada643, &mut frame, 1) };
            assert_eq!(frame[BP - 1], 3);
            let start = BP - 0x704 / 4;
            states.push(frame[start..start + 0x254 / 4].to_vec());
        }
        // SAFETY: same live frame and sound, reinitialized by each native pass.
        let times = distribution(|| unsafe { sample(&image, 0xada643, &mut frame, 100_000) });
        (states, times)
    };
    let (expected, native) = capture(&mut sound);
    super::install_voice(|va| image.address(va) as usize).unwrap();
    let (actual, optimized) = capture(&mut sound);
    assert_eq!(actual, expected);
    println!("voice ns p25/50/75 {native:?} -> {optimized:?}");
}
