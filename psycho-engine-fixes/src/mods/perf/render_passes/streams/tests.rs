//! Execute retail fragments in a private PE32 image with native inputs and
//! observe their real output boundaries before gameplay or graphics submission.
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use crate::mods::perf::native::direct_calls::test_support::{compare, retarget, stop, trap_calls};
use core::arch::naked_asm;
use std::time::Instant;

// Preserve caller registers, provide the five fragment input conventions,
// and capture AL before each engine continuation. Pack E pushes EDI.
#[unsafe(naked)]
unsafe extern "C" fn pack(
    entry: usize,
    owner: usize,
    geo: usize,
    input: usize,
    count: usize,
) -> u8 {
    naked_asm!(
        "pushad",
        "sub esp,48",
        "2:",
        "mov ebp,[esp+88]",
        "mov esi,ebp",
        "mov edi,ebp",
        "mov ecx,ebp",
        "cmp dword ptr [esp+96],0",
        "je 3f",
        "mov esi,[esp+92]",
        "3:",
        "call dword ptr [esp+84]",
        "dec dword ptr [esp+100]",
        "jnz 2b",
        "mov [esp+76],eax",
        "add esp,48",
        "popad",
        "ret",
    )
}

fn geometry(img: &NativeImage, rounds: usize) -> Vec<u8> {
    geometry_with_flags(img, rounds, 0x4000)
}

fn geometry_with_flags(img: &NativeImage, rounds: usize, clean: u16) -> Vec<u8> {
    let mut out = vec![];
    // Execute PrepareGeometryPacket through its actual clean return. Stop
    // only at the repack boundary, returning 2 + the saved cached byte so
    // even forced repacks expose the validator's decision before GPU work.
    type Prepare = unsafe extern "thiscall" fn(
        *const usize,
        *const usize,
        *const u16,
        usize,
        usize,
        u32,
    ) -> u8;
    let prepare: Prepare = unsafe { std::mem::transmute(img.address(0xe71fe0)) };
    stop(
        img,
        0xe72037,
        &[
            0x8a, 0x44, 0x24, 0x34, 0x04, 0x02, 0x5f, 0x5e, 0x83, 0xc4, 0x24, 0xc2, 0x14, 0x00,
        ],
    );
    let renderer = [0usize; 0x8c4 / 4];
    let mut source = [0u16; 32];
    source[7] = clean;
    let packet =
        |geo, source, force| unsafe { prepare(renderer.as_ptr(), geo, source, 0, 0, force) };
    let mut geo = [0usize; 21];
    let mut owner = [0usize; 16];
    let mut chip = [0usize; 3];
    let mut bad = [0usize; 3];
    chip[2] = 1;
    let good = chip.as_mut_ptr() as usize;
    let invalid = bad.as_mut_ptr() as usize;
    let raw = geo.as_mut_ptr().cast_const();
    let ptr = raw as usize;
    assert_eq!(packet(std::ptr::null(), source.as_ptr(), 0), 0);
    assert_eq!(packet(raw, std::ptr::null(), 0), 0);
    for i in [3, 7, 13] {
        owner[i] = ptr;
    }
    for (i, (a, end)) in [
        (0xe6d799, 0xe6d7a8),
        (0xe71fe0, 0xe72037),
        (0xe72987, 0xe72993),
        (0xe72ad1, 0xe72adb),
        (0xe74cd0, 0xe74cdb),
        (0xe7cad6, 0xe7cae1),
    ]
    .into_iter()
    .enumerate()
    {
        if i != 1 {
            stop(img, end, if i == 4 { &[0x5f, 0xc3] } else { &[0xc3] });
        }
        let input = usize::from(matches!(i, 0 | 5));
        let entry = img.address(a) as usize;
        let skip = match i {
            0 => Some(0xe6da56),
            5 => Some(0xe7cae9),
            _ => None,
        };
        if let Some(skip) = skip {
            stop(img, skip, &[0xb0, 0x7f, 0xc3]); // AL marks the native skip
            let geometry = if i == 5 { 0 } else { ptr };
            assert_eq!(unsafe { pack(entry, 0, geometry, input, 1) }, 0x7f);
        }
        let run = |count| {
            if i == 1 {
                let mut result = 0;
                for _ in 0..count {
                    result = packet(raw, source.as_ptr(), 0);
                }
                match result {
                    1 => 1,
                    2 => 0,
                    other => panic!("unexpected packet result {other}"),
                }
            } else {
                unsafe { pack(entry, owner.as_ptr() as usize, ptr, input, count) }
            }
        };
        for (streams, expected) in [
            (&[][..], 0),
            (&[0], 0),
            (&[invalid], 0),
            (&[good, 0], 0),
            (&[good, invalid], 0),
            (&[good, good, invalid], 0),
            (&[good, good, good, 0], 0),
            (&[good, good, good, good], 1),
            (&[good, good], 1),
            (&[good], 1),
        ] {
            geo[8] = streams.len();
            geo[10] = streams.as_ptr() as usize;
            std::hint::black_box(&geo);
            let result = run(1);
            assert_eq!(result, expected, "{i} {streams:?}");
            out.push(result);
            if i == 1 {
                assert_eq!(packet(raw, source.as_ptr(), 1), 2 + expected);
                let mut dirty = source;
                dirty[7] ^= 0x1000;
                assert_eq!(packet(raw, dirty.as_ptr(), 0), 2 + expected);
            }
            if expected == 1 {
                // Retire a buffer and republish it without changing either
                // the chip address or the stream array between calls.
                for live in [0, 1] {
                    chip[2] = live;
                    std::hint::black_box(&chip);
                    assert_eq!(run(1), live as u8);
                }
            }
            if matches!(i, 1 | 3) && expected == 1 && streams.len() <= 2 {
                let now = Instant::now();
                assert_eq!(run(rounds * 50000), 1);
                println!(
                    "VB {i} {} {:?} for {rounds} x 50000",
                    streams.len(),
                    now.elapsed()
                );
            }
        }
    }
    out
}

#[test]
#[ignore = "requires the fingerprinted FalloutNV.exe fixture"]
fn vertex_stream_validation_matches_native() {
    let img = NativeImage::load();
    let valid = geometry(&img, 20);
    for (redirected, clean) in [(false, 0x4000), (true, 0x5000), (true, 0x4000)] {
        let patched = NativeImage::load();
        let delta = patched.address(0x400000) as usize - 0x400000;
        // No caller survives from the preceding private image.
        unsafe {
            super::relocate_exits(delta);
        }

        if redirected {
            retarget(&patched, &super::windows::ENTRIES);
        }
        if clean != 0x4000 {
            // Change the caller's own clean value (MOV EDX,0x4000).
            // It must still decide which packets return and which repack.
            stop(&patched, 0xe72024, &u32::from(clean).to_le_bytes());
        }
        let calls = Box::leak(Box::new(super::validators(delta)));
        let mut code = libpsycho::os::windows::hook::transaction::ModificationTransaction::new();
        // A changed opcode or argument setup still refuses the whole group.
        let e = &super::windows::ENTRIES[5];
        for offset in [0, e.original.len() - 5] {
            stop(&patched, e.start + offset, &[0x90]);
            assert!(
                calls
                    .apply(delta, super::windows::CONTRACTS, &mut code)
                    .is_err()
            );
            stop(&patched, e.start + offset, &[e.original[offset]]);
        }
        calls
            .apply(delta, super::windows::CONTRACTS, &mut code)
            .unwrap();
        trap_calls(&patched, &super::windows::ENTRIES);
        if clean != 0x4000 {
            assert_eq!(geometry_with_flags(&patched, 1, clean), valid);
        } else if redirected {
            compare(&img, &patched, valid.clone(), geometry);
        } else {
            assert_eq!(geometry(&patched, 1), valid);
        }
        drop(code);
    }
}
