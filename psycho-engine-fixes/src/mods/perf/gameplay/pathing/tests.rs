//! Run the retail path map's GetFirst and GetNext on a private PE mapping.
//! The image loader never enters the game or loads the deployed mod stack.

use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use std::time::Instant;

// The TLS interface receives the bucket and two in/out addresses from
// 44C640. Both methods return AL and pop three arguments.
type Step = unsafe extern "thiscall" fn(*mut usize, usize, &mut usize, &mut usize) -> u8;

struct Bucket {
    first: Step,
    next: Step,
    index: usize,
    _keys: Vec<[usize; 37]>,
    nodes: Vec<[usize; 3]>,
    heads: [usize; 37],
    map: [usize; 8],
    slots: [usize; 3],
    interface: [usize; 9],
}

impl Bucket {
    fn new(image: &NativeImage, count: usize) -> Self {
        // The retail constructor supplies 37 buckets. Its hash is the raw
        // pointer modulo 37. These opaque keys collide without aliasing.
        let keys = vec![[0; 37]; count];
        let mut nodes = vec![[0; 3]; count];
        let mut head = 0;
        for (node, key) in nodes.iter_mut().zip(&keys).rev() {
            *node = [
                key.as_ptr() as usize,
                key.as_ptr().wrapping_add(1) as usize,
                head,
            ];
            head = node.as_ptr() as usize;
        }
        let index = keys[0].as_ptr() as usize % 37;
        let mut heads = [0; 37];
        heads[index] = head;
        // SAFETY: these two exact entries have Step's ABI. The image stays
        // mapped until all buckets have been dropped.
        let (first, next) = unsafe {
            (
                std::mem::transmute::<_, Step>(image.address(0x44ea60)),
                std::mem::transmute::<_, Step>(image.address(0x44eb80)),
            )
        };
        Self {
            first,
            next,
            index,
            _keys: keys,
            nodes,
            heads,
            map: [image.address(0x106d72c) as usize, 0, 37, 0, 12, 0, count, 0],
            slots: [0; 3],
            interface: [0; 9],
        }
    }

    fn bind(&mut self) {
        self.map[3] = self.heads.as_mut_ptr() as usize;
        self.interface[0] = self.map.as_mut_ptr() as usize;
        for (out, slot) in self.interface[1..4].iter_mut().zip(&mut self.slots) {
            *out = slot as *mut usize as usize;
        }
    }

    fn step(&mut self, step: Step, key: &mut usize, value: &mut usize) -> u8 {
        // SAFETY: bind sets the embedded addresses after the last move.
        // Only this thread operates on the private interface and its nodes.
        unsafe { step(self.interface.as_mut_ptr(), self.index, key, value) }
    }

    fn scan(&mut self) {
        let (mut key, mut value) = (0, 0);
        let mut step = self.first;
        for i in 0..self.nodes.len() {
            let ok = self.step(step, &mut key, &mut value);
            assert_eq!((ok, key, value), (1, self.nodes[i][0], self.nodes[i][1]));
            step = self.next;
        }
        assert_eq!(self.step(step, &mut key, &mut value), 0);
        assert_eq!(self.slots, [0; 3]);
    }

    fn elapsed(&mut self) -> u128 {
        self.bind();
        self.scan();
        let rounds = 1 + 16384 / self.nodes.len().pow(2);
        let start = Instant::now();
        for _ in 0..rounds {
            self.scan();
        }
        start.elapsed().as_nanos() / rounds as u128
    }
}

// Remove the last returned key between two real GetNext calls. Exercise
// both a completed removal and one that still needs native retirement.
fn check_removal(image: &NativeImage, marked: bool) {
    let mut bucket = Bucket::new(image, 4);
    bucket.bind();
    let (mut key, mut value) = (0, 0);
    assert_eq!(bucket.step(bucket.first, &mut key, &mut value), 1);
    assert_eq!(bucket.step(bucket.next, &mut key, &mut value), 1);
    assert_eq!(key, bucket.nodes[1][0]);
    let successor = bucket.nodes[1][2];
    if marked {
        bucket.nodes[1][2] |= 1;
    } else {
        bucket.nodes[0][2] = successor;
    }
    assert_eq!(bucket.step(bucket.next, &mut key, &mut value), 1);
    assert_eq!([key, value], bucket.nodes[2][..2]);
    assert_eq!(bucket.nodes[0][2], successor);
    assert_eq!(bucket.slots, [0; 3]);
    if marked {
        assert_eq!(bucket.nodes[1][1], 0);
        assert_eq!(
            bucket.interface[7..],
            [bucket.nodes[1].as_ptr() as usize, 1]
        );
    } else {
        assert_eq!(bucket.interface[7..], [0; 2]);
    }
    bucket.heads[bucket.index] = 0;
    assert_eq!(bucket.step(bucket.next, &mut key, &mut value), 0);
    assert_eq!(bucket.slots, [0; 3]);
}

// Replace a complete engine leaf in this test's private, idle image only.
fn write(image: &NativeImage, va: usize, bytes: &[u8]) {
    let ptr = image.address(va);
    unsafe { libpsycho::os::windows::memory::write_bytes(ptr, bytes) }.unwrap();
    libpsycho::os::windows::winapi::flush_instructions_cache(ptr, bytes.len()).unwrap();
}

#[test]
#[ignore = "requires supported FalloutNV.exe and a release build"]
fn retail_pathing_iteration() {
    let image = NativeImage::load();
    for marked in [false, true] {
        check_removal(&image, marked);
    }
    super::prepare(|va| image.address(va) as usize).unwrap();
    assert!(!super::is_live());
    check_removal(&image, true);
    // The guarded word getter reaches RET at +8. Replay its late installation.
    write(
        &image,
        0x559450,
        &[0x8b, 0xc1, 0x85, 0xc0, 0x74, 2, 0x8b, 0, 0xc3],
    );
    super::observe_event(super::EngineEvent::Ready);
    assert!(super::is_live(), "guarded word getter rejected at Ready");
    compare(&image, "guarded getter");

    // Exercise the same retail iterator with the other verified leaves,
    // including a marked node that has to run native cleanup.
    for (va, _, alternatives) in super::BODIES {
        for body in alternatives {
            write(&image, va, body);
            assert!(super::is_live(), "rejected leaf at {va:#x}");
        }
    }
    compare(&image, "short helpers");

    // Corrupt only the last byte of each admitted leaf on the idle image.
    // A mismatch must reject immediately, then recover without a restart.
    for (va, original, alternatives) in super::BODIES {
        for body in alternatives {
            write(&image, va + body.len() - 1, &[0xcc]);
            assert!(!super::is_live(), "accepted damaged leaf at {va:#x}");
            write(&image, va, original);
            assert!(super::is_live());
        }
    }
    compare(&image, "stock");
    super::CONTRACT.get().unwrap().hook.disable().unwrap();
}

fn compare(image: &NativeImage, label: &str) {
    let hook = &super::CONTRACT.get().unwrap().hook;
    for marked in [false, true] {
        hook.disable().unwrap();
        check_removal(image, marked);
        hook.enable().unwrap();
        check_removal(image, marked);
    }
    for n in [1, 8, 64, 256] {
        let mut bucket = Bucket::new(image, n);
        let mut native = [0; 21];
        let mut optimized = [0; 21];
        for (before, after) in native.iter_mut().zip(&mut optimized) {
            hook.disable().unwrap();
            assert!(!super::is_live());
            *before = bucket.elapsed();
            hook.enable().unwrap();
            assert!(super::is_live());
            *after = bucket.elapsed();
        }
        native.sort_unstable();
        optimized.sort_unstable();
        eprintln!(
            "{label}, {n} requests, median ns: native {} optimized {}",
            native[10], optimized[10]
        );
        if n >= 64 {
            assert!(
                optimized[10] * 2 < native[10],
                "heavy bucket must take less than half the time"
            );
        }
    }
}
