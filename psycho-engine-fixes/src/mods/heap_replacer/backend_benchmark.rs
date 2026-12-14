//! Offline game-heap comparisons and isolated gheap shard measurements.
//!
//! The backend comparison gives both backends the same seeded stream through the
//! production GameHeap allocate entry and `game_heap::free`, with the mimalloc
//! heap configured by its production page policy. Each run reports time per
//! allocate/free pair and the process-wide VAS deltas from `gheap::vas`.
//!
//! The size mix uses the live-cell totals reported by a mode-2 session log
//! (2026-12-11, `[MEM] Top size classes` and `Blocks` lines): 8/12/16/20-byte
//! cells dominate, the remaining pool cells average at most 112 bytes, and
//! medium blocks average about 18 KiB. The shape inside the remaining pool
//! range and the cross-thread free ratio are benchmark parameters, not engine
//! evidence. Results compare backend cost only; they are not FPS claims.
//!
//! Every test reserves process-wide allocator state, so run each alone:
//! `cargo test --release --target i686-pc-windows-gnu -p psycho-engine-fixes
//! backend_benchmark::<name> -- --ignored --nocapture --test-threads=1`.

use std::sync::Barrier;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use libc::c_void;

use super::game_heap::{self, GameHeapBackend};
use super::gheap::allocator::Gheap;
use super::gheap::{block, pool, vanilla_large_heap, vas};
use super::mimalloc_heap::{self, MimallocHeap};

/// Live allocations per worker. Four workers hold one quarter of the logged
/// 6.53 million live cells.
const LIVE_PER_THREAD: usize = 400_000;
/// Free-then-allocate replacements per worker after warmup.
const OPERATIONS_PER_THREAD: usize = 4_000_000;
/// One replacement in this many hands its freed pointer to another worker.
const CROSS_THREAD_PERIOD: u32 = 8;

/// Logged live counts: 8 B, 12 B, 16 B, 20 B, other pool cells, block cells.
const CLASS_WEIGHTS: [u32; 6] = [2_105_874, 982_272, 603_798, 540_953, 2_297_665, 9_082];
const POOL_TAIL_MIN: usize = 24;
const POOL_TAIL_COMMON_MAX: usize = 384;
const POOL_MAX: usize = 3584;
const MEDIUM_MAX: usize = 64 * 1024;

/// A production game-heap backend plus its standalone initialization.
trait Backend: GameHeapBackend {
    const NAME: &'static str;
    fn initialize();
}

impl Backend for Gheap {
    const NAME: &'static str = "gheap";

    fn initialize() {
        // The default-tail adopter reads native engine globals that do not
        // exist in a standalone test process.
        vanilla_large_heap::disable_default_tail_for_tests();
        assert!(pool::init(), "pool tier initialization");
        assert!(block::init(), "block tier initialization");
    }
}

impl Backend for MimallocHeap {
    const NAME: &'static str = "mimalloc";

    fn initialize() {
        mimalloc_heap::initialize();
    }
}

/// Deterministic xorshift generator so both backends see identical streams.
struct Stream(u32);

impl Stream {
    fn next(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: u32) -> u32 {
        ((u64::from(self.next()) * u64::from(bound)) >> 32) as u32
    }

    fn log_uniform(&mut self, min: usize, max: usize) -> usize {
        let unit = f64::from(self.next()) / f64::from(u32::MAX);
        let value = (min as f64) * ((max as f64) / (min as f64)).powf(unit);
        (value as usize).clamp(min, max)
    }

    fn size(&mut self) -> usize {
        let total: u32 = CLASS_WEIGHTS.iter().sum();
        let mut pick = self.below(total);
        let mut class = 0;
        while pick >= CLASS_WEIGHTS[class] {
            pick -= CLASS_WEIGHTS[class];
            class += 1;
        }
        match class {
            0 => 8,
            1 => 12,
            2 => 16,
            3 => 20,
            // Keep the remaining pool mean near the logged ceiling: almost all
            // of these requests stay below 384 bytes, with a thin tail.
            4 if self.below(100) != 0 => self.log_uniform(POOL_TAIL_MIN, POOL_TAIL_COMMON_MAX),
            4 => self.log_uniform(POOL_TAIL_COMMON_MAX, POOL_MAX),
            _ => self.log_uniform(POOL_MAX + 1, MEDIUM_MAX),
        }
    }
}

/// Touch both ends so demand commit and cache misses are part of the cost.
unsafe fn touch(pointer: *mut c_void, size: usize) {
    let bytes = pointer.cast::<u8>();
    unsafe {
        bytes.write_volatile(0xA5);
        bytes.add(size - 1).write_volatile(0x5A);
    }
}

unsafe fn fill<B: Backend>(stream: &mut Stream) -> Vec<*mut c_void> {
    (0..LIVE_PER_THREAD)
        .map(|_| {
            let size = stream.size();
            let pointer = unsafe { B::alloc(size) };
            assert!(
                !pointer.is_null(),
                "{} warmup allocation of {size}",
                B::NAME
            );
            unsafe { touch(pointer, size) };
            pointer
        })
        .collect()
}

/// Pointers handed between workers. Raw pointers are owned by exactly one
/// worker at a time; the sender never touches a pointer after sending it.
struct Foreign(*mut c_void);
// SAFETY: ownership of the allocation moves with the message.
unsafe impl Send for Foreign {}

unsafe fn churn<B: Backend>(
    stream: &mut Stream,
    slots: &mut [*mut c_void],
    outbox: &Sender<Foreign>,
    inbox: &Receiver<Foreign>,
) {
    for _ in 0..OPERATIONS_PER_THREAD {
        let index = stream.below(slots.len() as u32) as usize;
        let old = slots[index];
        if stream.below(CROSS_THREAD_PERIOD) == 0 {
            outbox
                .send(Foreign(old))
                .expect("cross-thread receiver alive");
        } else {
            unsafe { game_heap::free::<B>(old) };
        }
        while let Ok(Foreign(pointer)) = inbox.try_recv() {
            unsafe { game_heap::free::<B>(pointer) };
        }
        let size = stream.size();
        let pointer = unsafe { B::alloc(size) };
        assert!(!pointer.is_null(), "{} churn allocation of {size}", B::NAME);
        unsafe { touch(pointer, size) };
        slots[index] = pointer;
    }
}

struct Footprint {
    private_commit: isize,
    reserved: isize,
    largest_free: usize,
    regions: u32,
}

fn footprint(baseline: &vas::Summary) -> Footprint {
    let now = vas::sample().expect("VirtualQuery walk");
    Footprint {
        private_commit: now.commit_private as isize - baseline.commit_private as isize,
        reserved: (now.total_reserve + now.total_commit) as isize
            - (baseline.total_reserve + baseline.total_commit) as isize,
        largest_free: now.largest_free,
        regions: now.regions,
    }
}

fn report(label: &str, name: &str, footprint: &Footprint) {
    const MIB: f64 = 1024.0 * 1024.0;
    std::println!(
        "{name} {label}: private commit {:+.1} MiB, address space {:+.1} MiB, largest hole {:.1} MiB, {} regions",
        footprint.private_commit as f64 / MIB,
        footprint.reserved as f64 / MIB,
        footprint.largest_free as f64 / MIB,
        footprint.regions,
    );
}

fn run<B: Backend>(threads: usize) {
    let baseline = vas::sample().expect("VirtualQuery walk");
    B::initialize();

    let (senders, receivers): (Vec<_>, Vec<_>) = (0..threads).map(|_| channel()).unzip();
    let warm = Barrier::new(threads + 1);
    let measured = Barrier::new(threads + 1);
    let finished = Barrier::new(threads + 1);
    let release = Barrier::new(threads + 1);

    let elapsed = std::thread::scope(|scope| {
        for (worker, inbox) in receivers.into_iter().enumerate() {
            let outbox = senders[(worker + 1) % threads].clone();
            let (warm, measured, finished, release) = (&warm, &measured, &finished, &release);
            scope.spawn(move || {
                let mut stream =
                    Stream(0x9E37_79B9 ^ (worker as u32 + 1).wrapping_mul(0x85EB_CA6B));
                let mut slots = unsafe { fill::<B>(&mut stream) };
                warm.wait();
                measured.wait();
                unsafe { churn::<B>(&mut stream, &mut slots, &outbox, &inbox) };
                finished.wait();
                // Peers may still send until every worker finishes churn.
                release.wait();
                while let Ok(Foreign(pointer)) = inbox.try_recv() {
                    unsafe { game_heap::free::<B>(pointer) };
                }
                for pointer in slots {
                    unsafe { game_heap::free::<B>(pointer) };
                }
            });
        }
        warm.wait();
        report("after warmup", B::NAME, &footprint(&baseline));
        let start = Instant::now();
        measured.wait();
        finished.wait();
        let elapsed = start.elapsed();
        report("after churn", B::NAME, &footprint(&baseline));
        release.wait();
        elapsed
    });

    let pairs = (threads * OPERATIONS_PER_THREAD) as f64;
    std::println!(
        "{} {threads} thread(s): {:.1} ns per free+allocate pair, {:.2} s total",
        B::NAME,
        nanos(elapsed) / pairs,
        elapsed.as_secs_f64(),
    );
    report("after release", B::NAME, &footprint(&baseline));
}

fn nanos(duration: Duration) -> f64 {
    duration.as_nanos() as f64
}

#[test]
#[ignore = "benchmark; reserves process-wide gheap state; run alone in release mode"]
fn gheap_routing() {
    Gheap::initialize();
    block::benchmark::run();
}

#[test]
#[ignore = "benchmark; reserves process-wide gheap state; run alone in release mode"]
fn gheap_single_thread() {
    run::<Gheap>(1);
}

#[test]
#[ignore = "benchmark; reserves process-wide gheap state; run alone in release mode"]
fn gheap_four_threads() {
    run::<Gheap>(4);
}

#[test]
#[ignore = "benchmark; configures process-wide mimalloc options; run alone in release mode"]
fn mimalloc_single_thread() {
    run::<MimallocHeap>(1);
}

#[test]
#[ignore = "benchmark; configures process-wide mimalloc options; run alone in release mode"]
fn mimalloc_four_threads() {
    run::<MimallocHeap>(4);
}
