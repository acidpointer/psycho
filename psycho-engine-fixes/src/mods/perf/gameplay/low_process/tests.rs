//! Execute retail fragments in a private PE32 image with native inputs and
//! observe their real output boundaries before gameplay or graphics submission.
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use crate::mods::perf::native::direct_calls::{
    DirectCalls,
    test_support::{compare, retarget, stop, trap_calls},
};
use core::arch::naked_asm;
use std::time::Instant;
// EBP locals and arguments of 96B050. The native exits return EAX to
// this wrapper. Each iteration overwrites the same object and process slots.
#[unsafe(naked)]
unsafe extern "C" fn scan(
    entry: usize,
    manager: usize,
    start: usize,
    end: usize,
    no_timer: usize,
) -> usize {
    naked_asm!(
        "push ebp",
        "sub esp,0x90",
        "lea ebp,[esp+0x70]",
        "mov eax,[ebp+0x2c]",
        "mov [ebp-0x6c],eax",
        "mov eax,[ebp+0x30]",
        "mov [ebp-0x3c],eax",
        "mov eax,[ebp+0x34]",
        "mov [ebp-0x24],eax",
        "mov eax,[ebp+0x38]",
        "mov [ebp+0xc],eax",
        "mov byte ptr [ebp-0x35],0",
        "mov dword ptr [ebp-0x14],0", // current game hour
        "mov dword ptr [ebp+8],0",    // zero elapsed time
        "mov dword ptr [ebp-0x1c],0",
        "mov dword ptr [ebp-0x18],0",
        "call dword ptr [ebp+0x28]",
        "add esp,0x90",
        "pop ebp",
        "ret",
    )
}

fn actors(img: &NativeImage, rounds: usize) -> Vec<usize> {
    let va = |a| img.address(a) as usize;
    stop(img, 0x96b380, &[0x8b, 0x45, 0xc4, 0xc3]); // next index
    stop(img, 0x96b24a, &[0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3]); // removal
    stop(img, 0x96b367, &[0x33, 0xc0, 0xc3]); // initialize time
    // Execute the real x87 store, elapsed-hour and delta tests. Observe the
    // rounded last hour at the update boundary, before virtual dispatch.
    stop(img, 0x96b2e2, &[0x8b, 0x45, 0xb8, 0xc3]);
    stop(img, 0x96b298, &[0xb8, 0xfe, 0xff, 0xff, 0xff, 0xc3]); // reset package
    unsafe { img.address(0x11e0e34).cast::<u8>().write(0) };
    let mut process = [0usize; 12];
    process[10] = 3;
    process[8] = 7.25f32.to_bits() as usize;
    let mut mob = [0usize; 36];
    let mut list = vec![0usize; 16384];
    let mut mgr = [0usize; 14];
    mgr[2] = list.as_ptr() as usize;
    mgr[12] = list.len();
    let run = |start, end, nt| unsafe { scan(va(0x96b180), mgr.as_ptr() as usize, start, end, nt) };
    let mut result = vec![];
    for i in 0..13 {
        result.push(run(i, 30, 0));
    }
    list[0] = mob.as_ptr() as usize;
    result.push(run(0, 1, 1));
    mob[26] = process.as_ptr() as usize;
    mob[33] = 1 << 24;
    for flags in [0, 0x20, 0x800, 0x200000, 0x200820] {
        mob[2] = flags;
        result.push(run(0, 1, 1));
    }
    mob[2] = 0;
    mob[33] = 0;
    result.push(run(0, 1, 1));
    process[10] = 2;
    std::hint::black_box(&process);
    result.push(run(0, 1, 1));
    process[10] = 3;
    process[8] = (-1.0f32).to_bits() as usize;
    mob[33] = 1 << 24;
    assert_eq!(run(0, 1, 1), usize::MAX - 1);
    // Traverse a full array of distinct loading objects with a base process.
    let mut objects = vec![mob; list.len()];
    for (i, obj) in objects.iter_mut().enumerate() {
        obj[2] = 0x200000;
        list[(i * 257) % 16384] = obj.as_ptr() as usize;
    }
    // Expiry on a populated entry must reload the actual object after QPC.
    // Observe both the native local index and the cursor saved on the backedge.
    for start in [0, 1, 5, 16380, 16383] {
        result.push(run(start, list.len(), 0));
        result.push(unsafe { img.address(0x11e0e30).cast::<usize>().read() });
    }
    let measure = |kind: &str, count: usize| {
        let now = Instant::now();
        for _ in 0..rounds * (list.len() / count) {
            assert_eq!(run(0, count, 1), count);
        }
        println!("low {kind} {:?} for {rounds} x 16384", now.elapsed());
    };
    measure("loading", list.len());
    // Each object now reaches its own process level and recent-hour test.
    // Keep both allocations fixed while the image borrows their addresses.
    process[8] = 0;
    let processes = vec![process; objects.len()];
    for (obj, proc) in objects.iter_mut().zip(&processes) {
        obj[2] = 0;
        obj[26] = proc.as_ptr() as usize;
    }
    measure("recent", list.len());
    measure("short", 16);
    // Expiry on the current actor must still publish the next cursor.
    assert_eq!(run(5, list.len(), 0), 6);
    assert_eq!(unsafe { img.address(0x11e0e30).cast::<usize>().read() }, 6);
    result
}

// Inspect the manager and zero arguments at the retail SEH function's entry.
// Capture before allocation. The original CALL and the bridge both unwind 8.
#[unsafe(naked)]
unsafe extern "C" fn low_entry(entry: usize) -> usize {
    naked_asm!(
        "push ebp",
        "sub esp,32",
        "lea ebp,[esp+32]",
        "mov dword ptr [ebp-32],123",
        "call dword ptr [ebp+8]",
        "mov esp,ebp",
        "pop ebp",
        "ret"
    )
}
fn manager(img: &NativeImage) {
    stop(
        img,
        0x96b050,
        &[
            0x89, 0xc8, 0x03, 0x44, 0x24, 4, 0x03, 0x44, 0x24, 8, 0xc2, 8, 0,
        ],
    );
    stop(img, 0x96da4d, &[0xc3]);
    assert_eq!(unsafe { low_entry(img.address(0x96da3d) as usize) }, 123);
}
#[test]
#[ignore = "requires the fingerprinted FalloutNV.exe fixture"]
fn low_process_actor_scan_matches_native() {
    let img = NativeImage::load();
    manager(&img);
    let before = actors(&img, 20);
    assert_eq!(&before[..6], &[1, 6, 6, 6, 6, 6]);
    assert_eq!(
        &before[13..21],
        &[
            1,
            7.25f32.to_bits() as usize,
            usize::MAX,
            usize::MAX,
            1,
            1,
            0,
            usize::MAX
        ]
    );
    assert_eq!(
        &before[21..],
        &[1, 1, 6, 6, 6, 6, 16381, 16381, 16384, 16384]
    );
    for redirected in [false, true] {
        let patched = NativeImage::load();
        let delta = patched.address(0x400000) as usize - 0x400000;
        // No caller survives from the preceding private image.
        unsafe {
            super::relocate_exits(delta);
        }

        if redirected {
            retarget(&patched, &super::windows::ENTRIES);
        }
        let calls = Box::leak(Box::new(DirectCalls::new(super::windows::ENTRIES)));
        let body = Box::leak(Box::new(super::windows::actor_loop(delta)));
        let code = super::apply(delta, calls, body).unwrap();
        trap_calls(&patched, &super::windows::ENTRIES);
        manager(&patched);
        if redirected {
            compare(&img, &patched, before.clone(), actors);
        } else {
            assert_eq!(actors(&patched, 1), before);
        }
        drop(code);
        assert!(super::apply(delta, calls, body).is_err());
        assert_eq!(actors(&patched, 1), before);
    }
}
