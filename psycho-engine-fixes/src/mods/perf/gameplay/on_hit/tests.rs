//! Execute the actual x86 OnHitWith form-list branch in a private relocated
//! image. The executable entry point, game startup and mod stack never run.

use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use std::{arch::naked_asm, time::Instant};

// Supply the frame at 5CA73E after successful argument extraction and FLST
// dispatch. The engine owns the entire loop, result, epilogue and return.
#[unsafe(naked)]
unsafe extern "C" fn evaluate(
    list: usize,
    entry: usize,
    owner: usize,
    container: usize,
    script: usize,
    locals: usize,
    result: *mut f64,
) -> u8 {
    naked_asm!(
        "push ebp",
        "mov ebp, esp",
        "sub esp, 0x14",
        "mov eax, [ebp + 8]",
        "mov [ebp - 4], eax",
        "jmp dword ptr [ebp + 12]",
    )
}

struct Evaluation {
    list: [usize; 8],
    forms: Vec<[usize; 2]>,
    weapons: Vec<usize>,
    actions: Vec<[usize; 2]>,
    links: Vec<[usize; 2]>,
    locals: [usize; 3],
}

impl Evaluation {
    fn new(image: &NativeImage, n: usize) -> Self {
        // TrapGasSCRIPT's inspected FLST contains 215 distinct WEAP forms.
        // Only their actual virtual predicate is used. Added action records
        // are prepended, giving reverse order after a full native pass.
        let mut e = Self {
            list: [0; 8],
            forms: vec![[0; 2]; n],
            weapons: vec![image.address(0x102c51c) as usize; n],
            actions: vec![[0; 2]; n],
            links: vec![[0; 2]; n],
            locals: [0; 3],
        };
        let mut next = 0;
        for i in (0..n).rev() {
            let key = e.weapons.as_mut_ptr().wrapping_add(i) as usize;
            e.forms[i] = [key, next];
            next = e.forms[i].as_mut_ptr() as usize;
            e.actions[i] = [key, 0];
        }
        for i in 0..n {
            e.links[i] = [e.actions[i].as_mut_ptr() as usize, e.locals[2]];
            e.locals[2] = e.links[i].as_mut_ptr() as usize;
        }
        e.list[6..].copy_from_slice(&e.forms[0]);
        e
    }

    fn run(&mut self, image: &NativeImage) -> f64 {
        let mut result = -1.0;
        // All records stay pinned during this synchronous evaluation. The
        // owner argument is tested for null only. Every key already exists.
        let ok = unsafe {
            evaluate(
                self.list.as_mut_ptr() as usize,
                image.address(0x5ca73e) as usize,
                self.list.as_ptr() as usize,
                0,
                0,
                self.locals.as_mut_ptr() as usize,
                &mut result,
            )
        };
        assert_eq!(ok, 1);
        result
    }

    fn median(&mut self, image: &NativeImage) -> u128 {
        let mut times = [0; 31];
        for t in &mut times {
            let start = Instant::now();
            for _ in 0..32 {
                assert_eq!(self.run(image), 0.0);
            }
            *t = start.elapsed().as_nanos() / 32;
        }
        times.sort_unstable();
        times[15]
    }
}

fn duplicates(image: &NativeImage) -> [f64; 2] {
    let mut e = Evaluation::new(image, 215);
    // The first action shadows a later duplicate. Both FLST occurrences
    // should use the same record even after reversing their flag states.
    e.forms[214][0] = e.actions[4][0];
    e.actions[214][0] = e.actions[4][0];
    e.actions[4][1] = 0x100;
    let clear = e.run(image);
    e.actions[214][1] = 0x100;
    e.actions[4][1] = 0;
    [clear, e.run(image)]
}

#[test]
#[ignore = "requires the supported FalloutNV.exe"]
fn on_hit_with_native_evaluation() {
    let image = NativeImage::load();
    let write = |va, bytes: &[u8]| {
        let ptr = image.address(va);
        unsafe { libpsycho::os::windows::memory::write_bytes(ptr, bytes) }.unwrap();
        libpsycho::os::windows::winapi::flush_instructions_cache(ptr, bytes.len()).unwrap();
    };
    let mut e = Evaluation::new(&image, 215);
    let native_duplicates = duplicates(&image);
    assert_eq!(native_duplicates, [0.0, 1.0]);
    let baseline = e.median(&image);
    e.actions[214][1] = 0x100;
    assert_eq!(e.run(&image), 1.0);
    e.actions[214][1] = 0;
    let address = |va| image.address(va) as usize;
    // The harness enters below ScriptRunManager. Set the enclosing depth
    // to the value at the observed first-level native call (5E265B).
    let depth = image.address(0x11caedc).cast::<u32>();
    unsafe { depth.write(1) };
    super::prepare(address).unwrap();
    let count = || super::evidence().events.unwrap();
    assert_eq!(e.run(&image), 0.0);
    assert_eq!(count(), 0);
    // Switch after pre-CRT preparation. This leaf returns AL=1 and pops
    // no arguments. Bytes beyond RET can be padding or the original tail.
    let predicate = 0x8d0360;
    write(predicate, &[0xb0, 1, 0xc3, 0xcc]);
    assert_eq!(e.run(&image), 0.0);
    e.actions[107][1] = 0x100;
    assert_eq!(e.run(&image), 1.0);
    e.actions[107][1] = 0;
    // The failed session had MOV EAX,ECX / RET followed by a NOP at
    // 6815C3. The old admission check rejected that first unreachable byte.
    write(0x6815c0, &[0x8b, 0xc1, 0xc3, 0x90]);
    assert_eq!(e.run(&image), 0.0);
    super::observe_event(super::EngineEvent::Ready);
    assert!(super::evidence().live);
    assert_eq!(e.run(&image), 0.0);
    assert_eq!(count(), 214);
    // The other MOV EAX,ECX encoding also returns before the NOP. Exercise
    // the exact body both in the native loop and after the Ready check.
    super::GET_ITEM.disable().unwrap();
    write(0x6815c0, &[0x89, 0xc8, 0xc3, 0x90]);
    assert_eq!(e.run(&image), 0.0);
    e.actions[110][1] = 0x100;
    assert_eq!(e.run(&image), 1.0);
    super::GET_ITEM.enable().unwrap();
    super::OWNER.store(0, super::Release);
    super::observe_event(super::EngineEvent::Ready);
    assert!(super::evidence().live, "GetItem 89 C8 C3 rejected at Ready");
    let before = count();
    assert_eq!(e.run(&image), 1.0);
    e.actions[110][1] = 0;
    assert_eq!(e.run(&image), 0.0);
    assert_eq!(count() - before, 110 + 214);
    write(predicate, include_bytes!("true.bin"));
    write(0x6815c0, include_bytes!("item.bin"));
    let indexed = e.median(&image);
    eprintln!("215 WEAP native {baseline} ns, indexed {indexed} ns");
    assert!(indexed < baseline);
    for pos in [0, 1, 107, 214] {
        let before = count();
        e.actions[pos][1] = 0x101;
        assert_eq!(e.run(&image), 1.0);
        assert_eq!(count() - before, pos as u64);
        e.actions[pos][1] = 1;
        assert_eq!(e.run(&image), 0.0);
    }

    assert_eq!(duplicates(&image), native_duplicates);
    for n in [1, 2, 32, 511, 512, 513] {
        let mut sample = Evaluation::new(&image, n);
        assert_eq!(sample.run(&image), 0.0);
        sample.actions[n - 1][1] = 0x100;
        assert_eq!(sample.run(&image), 1.0);
    }

    let mut sentinel = [0usize; 2];
    let mut e = Evaluation::new(&image, 215);
    e.forms[214][1] = sentinel.as_mut_ptr() as usize;
    let before = count();
    assert_eq!(e.run(&image), 0.0);
    assert_eq!(count() - before, 214);
    unsafe { depth.write(2) };
    let before = count();
    e.actions[210][1] = 0x100;
    assert_eq!(e.run(&image), 1.0);
    assert_eq!(count(), before);
    unsafe { depth.write(1) };
    // Pass a real missing key to the production selector. The allocating
    // suffix belongs to the engine and must start on that exact link.
    let mut missing = image.address(0x102c51c) as usize;
    e.forms[7][0] = &mut missing as *mut usize as usize;
    let (resume, n) = unsafe {
        super::prefix(
            e.list[6..].as_ptr() as usize,
            e.locals[2],
            address(0x8d0360),
        )
    };
    assert_eq!(n, 7);
    assert_eq!(resume, e.forms[7].as_ptr() as usize);

    // A non-weapon form with the real constant-false TESForm virtual uses
    // the native null action. The prefix must not consume that check.
    let mut other = Evaluation::new(&image, 32);
    other.weapons[9] = address(0x101c794);
    other.actions[9] = [0, 0x100];
    let before = count();
    assert_eq!(other.run(&image), 1.0);
    assert_eq!(count() - before, 9);
    other.actions[9][1] = 0;
    let before = count();
    assert_eq!(other.run(&image), 0.0);
    // The native null-action check and the final check still execute.
    // The clear run after the non-weapon must also use the index.
    let resumed = count() - before;

    // The existing reverse-order boundary case requires crossing 512
    // actions before finding the first form. Compare native results and
    // require actual skipped searches, including after the old limit.
    let mut long = Evaluation::new(&image, 513);
    super::GET_ITEM.disable().unwrap();
    let native_long = long.median(&image);
    long.actions[511][1] = 0x100;
    assert_eq!(long.run(&image), 1.0);
    super::GET_ITEM.enable().unwrap();
    let before = count();
    assert_eq!(long.run(&image), 1.0);
    let skipped_hit = count() - before;
    long.actions[511][1] = 0;
    let before = count();
    assert_eq!(long.run(&image), 0.0);
    let skipped_clear = count() - before;
    let indexed_long = long.median(&image);
    eprintln!("513 WEAP native {native_long} ns, indexed {indexed_long} ns");
    assert_eq!((resumed, skipped_hit, skipped_clear), (30, 511, 512));
    assert!(indexed_long < native_long);

    // A native check separates two indexed runs. GetNext must advance
    // from that check's link, including when the following form is a hit.
    let mut two_runs = Evaluation::new(&image, 2 * 513);
    for pos in [512, 513, 514, 1025] {
        two_runs.actions[pos][1] = 0x100;
        let before = count();
        assert_eq!(two_runs.run(&image), 1.0);
        assert_eq!(count() - before, (pos - usize::from(pos > 512)) as u64);
        two_runs.actions[pos][1] = 0;
    }

    // Busy scratch cannot stall the caller or change its cursor.
    let guard = super::SCRATCH.try_lock().unwrap();
    two_runs.actions[514][1] = 0x100;
    let before = count();
    assert_eq!(two_runs.run(&image), 1.0);
    assert_eq!(count(), before);
    drop(guard);

    // A first-level worker must still use the original engine loop.
    let mut worker = Evaluation::new(&image, 215);
    let entry = address(0x5ca73e);
    let before = count();
    std::thread::spawn(move || {
        let mut result = -1.0;
        let owner = worker.list.as_ptr() as usize;
        let locals = worker.locals.as_mut_ptr() as usize;
        // Keep all backing allocations alive in this thread through the call.
        let ok = unsafe { evaluate(owner, entry, owner, 0, 0, locals, &mut result) };
        assert_eq!((ok, result), (1, 0.0));
        drop(worker);
    })
    .join()
    .unwrap();
    assert_eq!(count(), before);

    // Switch the private engine to the independently verified shorter
    // accessors. Run both the complete native and the accelerated loops.
    super::GET_ITEM.disable().unwrap();
    for (va, _, leaves) in super::ACCESSORS {
        write(va, leaves[0]);
    }
    let mut e = Evaluation::new(&image, 215);
    let native_leaf = e.median(&image);
    assert_eq!(duplicates(&image), native_duplicates);
    super::GET_ITEM.enable().unwrap();
    let indexed_leaf = e.median(&image);
    eprintln!("215 WEAP short accessor {native_leaf} ns, indexed {indexed_leaf} ns");
    assert!(indexed_leaf < native_leaf);
    assert_eq!(duplicates(&image), native_duplicates);
    assert!(super::evidence().live);
    let before = count();
    assert_eq!(e.run(&image), 0.0);
    assert_eq!(count() - before, 214);
    // Same first opcode, opposite result. The engine must check its null
    // action immediately, even though the first weapon has a clear record.
    let mut reject = Evaluation::new(&image, 215);
    reject.actions[214] = [0, 0x100];
    let before = count();
    write(predicate, &[0xb0, 0, 0xc3]);
    assert!(!super::evidence().live);
    assert_eq!(reject.run(&image), 1.0);
    // MOV AL,1 alone proves nothing. This version continues and clears AL.
    write(predicate, &[0xb0, 1, 0x32, 0xc0, 0xc3]);
    assert_eq!(reject.run(&image), 1.0);
    assert_eq!(count(), before);
    write(predicate, &[0xb0, 1, 0xc3]);
    assert_eq!(e.run(&image), 0.0);
    assert_eq!(count() - before, 214);

    // Exercise every stock/short combination through the installed bridge.
    // Replace the entire unreachable remainder with padding. The native loop
    // still executes its last check, including the real accessors and predicate.
    let combinations = super::ACCESSORS
        .iter()
        .map(|(_, _, leaves)| 1 + leaves.len())
        .product::<usize>();
    for mut selection in 0..combinations {
        for (va, stock, leaves) in super::ACCESSORS {
            let choice = selection % (1 + leaves.len());
            selection /= 1 + leaves.len();
            let body = if choice == 0 {
                stock
            } else {
                leaves[choice - 1]
            };
            let mut code = vec![0x90; stock.len()];
            code[..body.len()].copy_from_slice(body);
            write(va, &code);
        }
        assert!(super::evidence().live);
        let before = count();
        assert_eq!(e.run(&image), 0.0);
        e.actions[110][1] = 0x100;
        assert_eq!(e.run(&image), 1.0);
        e.actions[110][1] = 0;
        assert_eq!(count() - before, 214 + 110);
    }

    // Mutate one byte at a time without executing corrupt code. This includes
    // the stock lookup's final RET operand at 5A9136 and the shorter lookup's
    // second exit. Both preparation and live admission must reject each edit.
    for (va, stock, leaves) in super::ACCESSORS {
        for body in std::iter::once(stock).chain(leaves.iter().copied()) {
            write(va, body);
            let range = super::NativeRange::new("script accessor", address(va), stock)
                .with_alternatives(leaves);
            range.prepare(&[]).unwrap();
            assert!(super::evidence().live);
            for (offset, byte) in body.iter().enumerate() {
                write(va + offset, &[byte ^ 1]);
                assert!(
                    !super::evidence().live,
                    "accepted change at {va:x}+{offset}"
                );
                assert!(range.prepare(&[]).is_err());
                write(va + offset, &[*byte]);
            }
        }
    }

    // A NOP before the return changes the verified body. The native call
    // remains executable. A later restoration must work without another Ready.
    super::OWNER.store(0, super::Release);
    write(0x6815c0, &[0x8b, 0xc1, 0x90, 0xc3]);
    super::observe_event(super::EngineEvent::Ready);
    assert!(!super::evidence().live);
    let before = count();
    e.actions[110][1] = 0x100;
    assert_eq!(e.run(&image), 1.0);
    assert_eq!(count(), before);
    write(0x6815c0, &[0x8b, 0xc1, 0xc3, 0x90]);
    assert!(super::evidence().live);
    assert_eq!(e.run(&image), 1.0);
    assert_eq!(count() - before, 110);
    super::OWNER.store(0, super::Release);
    super::GET_ITEM.disable().unwrap();
    assert_eq!(Evaluation::new(&image, 215).run(&image), 0.0);
}
