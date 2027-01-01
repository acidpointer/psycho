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
    current: f32,
    elapsed: f32,
    deadline_high: u32,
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
        "mov eax,[ebp+0x3c]",
        "mov [ebp-0x14],eax",
        "mov eax,[ebp+0x40]",
        "mov [ebp+8],eax",
        "mov dword ptr [ebp-0x1c],0",
        "mov eax,[ebp+0x44]",
        "mov [ebp-0x18],eax",
        "mov dword ptr [ebp-0x40],-1",
        "call dword ptr [ebp+0x28]",
        "add esp,0x90",
        "pop ebp",
        "ret",
    )
}

// Observe the high words written by the real QPC calls. The test frame
// starts both with -1, outside the nonnegative performance counter range.
fn timer_reads(img: &NativeImage, optimized: bool) {
    let slots = [0usize; 12];
    let mut manager = [0usize; 14];
    manager[2] = slots.as_ptr() as usize;
    manager[12] = slots.len();
    let sampled = |entry, start, end, sleeping| {
        // SAFETY: both paths return through the stops below. The list is
        // live and every entry is null, so there is no gameplay dispatch.
        (unsafe {
            scan(
                img.address(entry) as usize,
                manager.as_ptr() as usize,
                start,
                end,
                sleeping,
                0.,
                0.,
                u32::MAX,
            )
        }) != usize::MAX
    };
    stop(img, 0x96b114, &[0x8b, 0x45, 0xe8, 0xc3]); // deadline
    assert!(sampled(0x96b0c0, 0, 0, 0));
    assert_eq!(sampled(0x96b0c0, 0, 0, 1), !optimized);
    stop(img, 0x96b380, &[0x8b, 0x45, 0xc0, 0xc3]); // current counter
    assert!(!sampled(0x96b180, 0, 0, 0));
    assert!(!sampled(0x96b180, 5, 5, 0));
    assert!(!sampled(0x96b180, 1, 5, 0));
    for (start, end) in [(0, 1), (1, 6), (5, 6), (8, 11)] {
        assert_eq!(sampled(0x96b180, start, end, 0), !optimized);
        assert!(sampled(0x96b180, start, end + 1, 0));
        assert!(!sampled(0x96b180, start, end + 1, 1));
    }
}

// Exercise real engine mutations between visits to the same slot. The
// scan stops at the same native dispatch boundaries as actors() below.
fn revisit_slot(img: &NativeImage) {
    type SetHour = unsafe extern "thiscall" fn(*mut usize, f32);
    type SetRunsInLow = unsafe extern "thiscall" fn(*mut usize, u8);
    type Add = unsafe extern "thiscall" fn(*mut usize, *mut usize, u32);
    type Remove = unsafe extern "thiscall" fn(*mut usize, u32);

    let mut slots = [0usize; 4];
    let mut manager = [0usize; 17];
    manager[2] = slots.as_mut_ptr() as usize;
    // NiTArray capacity and size are adjacent u16s. Two insertions fit
    // without entering the native grow path or calling the game heap.
    manager[3] = slots.len() | (slots.len() << 16);
    let mut actors = [[0usize; 0x1c8 / 4]; 2];
    let mut processes = [[0usize; 0xb4 / 4]; 2];
    let process_ptrs = processes.each_mut().map(|process| {
        process[10] = 3;
        process.as_mut_ptr()
    });
    for (actor, process) in actors.iter_mut().zip(process_ptrs) {
        actor[26] = process as usize;
    }
    let visit = |manager: &[usize; 17]| {
        assert_eq!(manager[12], 2);
        // SAFETY: live manager, slots and processes. An expired deadline
        // at zero still processes that slot, then ends the scan.
        unsafe {
            scan(
                img.address(0x96b180) as usize,
                manager.as_ptr() as usize,
                0,
                2,
                0,
                7.5,
                0.,
                0,
            )
        }
    };
    // SAFETY: the fingerprinted PE32 methods use ECX for this and pop
    // their stack arguments. The process array begins at manager + 4.
    // These operations touch only the supplied records and slot storage.
    unsafe {
        let set_hour: SetHour = std::mem::transmute(img.address(0x693d50));
        let set_runs: SetRunsInLow = std::mem::transmute(img.address(0x80f7b0));
        let add: Add = std::mem::transmute(img.address(0x96a970));
        let remove: Remove = std::mem::transmute(img.address(0x96aa40));
        let array = manager.as_mut_ptr().add(1);
        let [first, second] = actors.each_mut().map(|a| a.as_mut_ptr());
        for actor in [first, second] {
            set_runs(actor, 1);
            add(array, actor, 3);
        }
        set_hour(process_ptrs[0], 7.25);
        set_hour(process_ptrs[1], 6.0);
        assert_eq!(visit(&manager), 1);
        set_hour(process_ptrs[0], 6.5);
        assert_eq!(visit(&manager), 6.5f32.to_bits() as usize);
        set_runs(first, 0);
        assert_eq!(visit(&manager), 0);

        // Removal fills slot zero with the tail. Reinsertion restores
        // the original length and backing pointer, but reverses the order.
        remove(array, 0);
        add(array, first, 3);
        assert_eq!(visit(&manager), 6.0f32.to_bits() as usize);
    }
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
    revisit_slot(img);
    let mut process = [0usize; 12];
    process[10] = 3;
    process[8] = 7.25f32.to_bits() as usize;
    let mut mob = [0usize; 36];
    let mut list = vec![0usize; 16384];
    let mut mgr = [0usize; 14];
    mgr[2] = list.as_ptr() as usize;
    mgr[12] = list.len();
    let run = |start, end, nt| unsafe {
        scan(
            va(0x96b180),
            mgr.as_ptr() as usize,
            start,
            end,
            nt,
            0.,
            0.,
            0,
        )
    };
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
    assert_eq!(run(0, 1, 0), usize::MAX - 1);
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

    // Retail Character (0x1c8) and LowProcess (0xb4) strides. Exercise
    // the ordinary timer path at every fifth index with a distant deadline
    // so both implementations complete the same amount of work.
    let mut characters = vec![[0usize; 0x1c8 / 4]; list.len()];
    let mut low = vec![[0usize; 0xb4 / 4]; list.len()];
    for (last, hour, count, no_timer) in [
        (7.25f32, 7.25, list.len(), 0),
        (7.25, 7.5, list.len(), 0),
        (7.25, 7.5, list.len(), 1),
        (7.25, 7.5, 1024, 0),
        (7.25, 7.5, 1024, 1),
        (0.25, 0.75, list.len(), 0),
        (0.5, 1.25, list.len(), 0),
    ] {
        for (i, (actor, state)) in characters.iter_mut().zip(&mut low).enumerate() {
            state[8] = last.to_bits() as usize;
            state[10] = 3;
            actor[26] = state.as_ptr() as usize;
            actor[33] = 1 << 24;
            list[(i * 257) % 16384] = actor.as_ptr() as usize;
        }
        let now = Instant::now();
        for _ in 0..rounds * (list.len() / count) {
            let end = unsafe {
                scan(
                    va(0x96b180),
                    mgr.as_ptr() as usize,
                    0,
                    count,
                    no_timer,
                    hour,
                    0.,
                    i32::MAX as u32,
                )
            };
            assert_eq!(end, count);
        }
        println!(
            "low last={last} hour={hour} count={count} no_timer={no_timer} {:?} for {rounds} x 16384",
            now.elapsed()
        );
        result.push(unsafe { img.address(0x11e0e30).cast::<usize>().read() });
    }
    list[0] = mob.as_ptr() as usize;
    // Suppressing low updates takes precedence even over a package reset.
    process[8] = (-1.0f32).to_bits() as usize;
    unsafe { img.address(0x11e0e34).cast::<u8>().write(1) };
    assert_eq!(run(0, 1, 1), 1);
    unsafe { img.address(0x11e0e34).cast::<u8>().write(0) };

    // Compare the native reset, update and next-cursor outcomes, including
    // exact equality away from midnight, wrap and elapsed-time overrides.
    for (last, current, elapsed) in [
        (7.25f32, 7.25, 0.),
        (7.25, 7.25, 1.),
        (7.25, 7.25, -0.),
        (7.25, 8., 0.),
        (7.25, 8.25f32.next_down(), 0.),
        (7.25, 8.25, 0.),
        (7.25, 8.25f32.next_up(), 0.),
        (7.25, 7.25f32.next_down(), 0.),
        (7.25, 7.5, 1.),
        (7.25, f32::NAN, 0.),
        (7.25, f32::INFINITY, 0.),
        // The binary32 store rounds this difference to exactly one.
        (f32::EPSILON / 4., 1., 0.),
        (f32::EPSILON / 2., 1., 0.),
        (0., 0.5, 0.),
        (0., -0., 0.),
        (23.75, 0.25, 0.),
        (-1., -1., 0.),
        (-0., -0., 0.),
        (f32::INFINITY, f32::INFINITY, 0.),
        (f32::from_bits(1), f32::from_bits(1), 0.),
        (f32::NAN, f32::NAN, 0.),
    ] {
        process[8] = last.to_bits() as usize;
        result.push(unsafe {
            scan(
                va(0x96b180),
                mgr.as_ptr() as usize,
                0,
                1,
                1,
                current,
                elapsed,
                0,
            )
        });
    }
    // Compare each boundary and its two binary32 neighbors with retail.
    // Include the lowest supported exponent, the first-hour spacing
    // changes and the exact one-hour cutoff for every daytime lane.
    let first = f32::from_bits(25 << 23);
    let below_two = 2.0f32.next_down();
    let early = [
        (first.next_down(), first / 2.),
        (first, first / 2.),
        (0.375, 0.125),
        (0.5, 0.25),
        (0.75, 0.25),
        (0.875, 0.375),
        (1., 0.5),
        (1.25, 0.5),
        (1.5f32.next_down(), 0.5),
        (1.5f32.next_up(), 0.5),
        (below_two, below_two - 1.),
    ];
    let hours = [
        1.25f32, 1.5, 1.75, 2., 2.25, 3., 4., 4.5, 5., 8., 8.25, 9., 16., 16.5, 17., 23.75, 32.,
    ];
    for (current, edge) in early.into_iter().chain(hours.map(|hour| (hour, hour - 1.))) {
        for last in [
            edge.next_down(),
            edge,
            edge.next_up(),
            current,
            current.next_up(),
        ] {
            process[8] = last.to_bits() as usize;
            // SAFETY: list[0] still names mob, which points to this process.
            unsafe {
                hour_exits(va(0x96b180), mgr.as_ptr() as usize, current, &mut result);
            }
        }
    }
    result
}

// The caller supplies an isolated scan with a live actor at slot zero and
// all native exits redirected. SUBSS with truncation skipped the retail
// update for 1.25 and next_up(0.25), so vary both controls independently.
unsafe fn hour_exits(entry: usize, manager: usize, current: f32, result: &mut Vec<usize>) {
    #[repr(align(16))]
    struct State([u8; 512]);
    let mut saved = State([0; 512]);
    for precision in [0x007fu16, 0x027f, 0x037f] {
        for rounding in [0, 0x400, 0x800, 0xc00] {
            let control = precision | rounding;
            for mxcsr in [0x1f80u32, 0x3f80, 0x5f80, 0x7f80] {
                // SAFETY: the aligned FXSAVE area holds the full x86 state.
                // Restore it before any allocation or assertion.
                let (exit, flags, simd) = unsafe {
                    core::arch::asm!(
                        "fxsave [{}]", "fninit", "fldcw [{}]", "ldmxcsr [{}]",
                        in(reg) saved.0.as_mut_ptr(), in(reg) &control, in(reg) &mxcsr,
                    );
                    let exit = scan(entry, manager, 0, 1, 1, current, 0., 0);
                    let status: u16;
                    let mut simd = 0u32;
                    core::arch::asm!(
                        "fnstsw ax", "stmxcsr [{}]", "fxrstor [{}]",
                        in(reg) &mut simd, in(reg) saved.0.as_ptr(),
                        out("ax") status, clobber_abi("C"),
                    );
                    // Compare exception flags and x87 stack depth. Condition
                    // codes are scratch, since a fast hit skips the comparisons.
                    (exit, status & 0x383f, simd)
                };
                result.extend([exit, flags as usize, simd as usize]);
            }
        }
    }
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
    timer_reads(&img, false);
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
        &before[21..31],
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
        let list = Box::leak(Box::new(std::sync::OnceLock::new()));
        let body = Box::leak(Box::new(super::windows::actor_loop(delta, list)));
        // Refuse changes to timing, the tail copy, register gate or age comparison.
        for address in [
            0x96b0c0, 0x96b0cb, 0x96b0cd, 0x96b14d, 0x96b163, 0x96b1d7, 0x96b25e, 0x96b262,
            0x96b2b1, 0x96b383,
        ] {
            let check = patched.address(address).cast::<u8>();
            // SAFETY: the private image is idle until the original is restored.
            let previous = unsafe { check.replace(0xcc) };
            assert!(super::apply(delta, calls, body).is_err());
            unsafe { check.write(previous) };
        }
        let code = super::apply(delta, calls, body).unwrap();
        trap_calls(&patched, &super::windows::ENTRIES);
        manager(&patched);
        timer_reads(&patched, true);
        if redirected {
            compare(&img, &patched, before.clone(), actors);
        } else {
            assert_eq!(actors(&patched, 1), before);
        }
        drop(code);
        timer_reads(&patched, false);
        assert!(super::apply(delta, calls, body).is_err());
        assert_eq!(actors(&patched, 1), before);
    }
}
