//! Standalone release comparison of the real pool and block dispatchers.
//! The sizes come from the TTW pool refusals, retention study and minimum
//! medium cell. Batch sizes and concurrency are controls, not a frame replay.
//! No engine globals are available. The caller initializes the tiers with
//! native tail adoption disabled. Run in a fresh process via gheap_routing.

use super::super::{pool, vas};
use super::*;
use std::cell::Cell;
use std::sync::{Barrier, mpsc};
use std::time::Instant;

const BATCH: usize = 3072;
const WARM_BATCHES: usize = 32;

#[derive(Clone, Copy, Default)]
struct Probes {
    locks: usize,
    nanos: u64,
}

thread_local! {
    static PROBES: Cell<Option<Probes>> = const { Cell::new(None) };
}

// Only the separate probe pass reads the clock inside the lock wrapper.
// Acquisition time includes uncontended lock and clock overhead.
pub(super) fn probe_start() -> Option<Instant> {
    PROBES.get().map(|_| Instant::now())
}

pub(super) fn probe_end(start: Instant) {
    let nanos = start.elapsed().as_nanos() as u64;
    let mut probes = PROBES.get().unwrap();
    probes.locks += 1;
    probes.nanos += nanos;
    PROBES.set(Some(probes));
}

pub(super) fn count_shard_locks<T>(f: impl FnOnce() -> T) -> (T, usize) {
    PROBES.set(Some(Probes::default()));
    let value = f();
    (value, PROBES.take().unwrap().locks)
}

#[derive(Clone, Copy, Debug)]
enum Path {
    Pool,
    Spill(u32),
    Medium,
}

impl Path {
    fn allocate(self) -> *mut c_void {
        match self {
            Self::Pool => pool::alloc(12),
            Self::Spill(size) => {
                let (class, item) = pool::class_for_size(size as usize).unwrap();
                alloc_pool_spill(class, item)
            }
            Self::Medium => alloc(MIN_CELL as usize),
        }
    }

    fn release(self, ptr: *mut c_void) {
        match self {
            Self::Pool => assert!(pool::free(ptr)),
            _ => assert_eq!(free_if_owned(ptr), Some(true)),
        }
    }
}

#[derive(Default)]
struct Samples {
    alloc: Vec<u64>,
    free: Vec<u64>,
    served: [usize; SHARD_COUNT],
    locks: usize,
}

fn tails(times: &mut [u64]) -> [u64; 4] {
    times.sort_unstable();
    [500, 990, 999, 1000].map(|p| times[(times.len() * p).div_ceil(1000) - 1])
}

fn measure(path: Path, workers: usize, probes: bool) {
    let (send, receive): (Vec<_>, Vec<_>) = (0..workers).map(|_| mpsc::sync_channel(1)).unzip();
    let barrier = &Barrier::new(workers);
    let before = snapshot().slots;
    let mut total = Samples::default();
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for (worker, inbox) in receive.into_iter().enumerate() {
            let out = &send[(worker + 1) % workers];
            handles.push(scope.spawn(move || {
                let mut samples = Samples {
                    alloc: Vec::with_capacity(BATCH * (WARM_BATCHES + 1)),
                    free: Vec::with_capacity(BATCH * (WARM_BATCHES + 1)),
                    ..Samples::default()
                };
                // Transfer exclusive ownership of the batch to the next worker.
                // The sender never accesses the exposed addresses after send.
                let mut batch = Vec::with_capacity(BATCH);
                for _ in 0..=WARM_BATCHES {
                    barrier.wait();
                    for _ in 0..BATCH {
                        PROBES.set(probes.then(Probes::default));
                        let start = Instant::now();
                        let ptr = path.allocate();
                        let elapsed = start.elapsed().as_nanos() as u64;
                        assert!(!ptr.is_null());
                        if let Some(p) = PROBES.take() {
                            samples.locks += p.locks;
                            samples.alloc.push(p.nanos);
                            samples.served[owner_for_address(ptr).unwrap().0] += 1;
                        } else {
                            samples.alloc.push(elapsed);
                        }
                        batch.push(ptr as usize);
                    }
                    out.send(batch).unwrap();
                    barrier.wait();
                    batch = inbox.recv().unwrap();
                    for addr in batch.drain(..) {
                        PROBES.set(probes.then(Probes::default));
                        let start = Instant::now();
                        path.release(addr as *mut c_void);
                        let elapsed = start.elapsed().as_nanos() as u64;
                        samples
                            .free
                            .push(PROBES.take().map_or(elapsed, |p| p.nanos));
                    }
                }
                samples
            }));
        }
        let mut cold = Vec::new();
        for handle in handles {
            let mut samples = handle.join().unwrap();
            cold.extend(samples.alloc.drain(..BATCH));
            total.alloc.append(&mut samples.alloc);
            total.free.append(&mut samples.free);
            total.locks += samples.locks;
            for (count, n) in total.served.iter_mut().zip(samples.served) {
                *count += n;
            }
        }
        if probes {
            std::println!(
                "{path:?} x{workers} probes/alloc={:.3} served={:?} lock ns alloc={:?} free={:?}",
                total.locks as f64 / total.free.len() as f64,
                total.served,
                tails(&mut total.alloc),
                tails(&mut total.free)
            );
        } else {
            std::println!(
                "{path:?} x{workers} ns first={} fill={:?} warm={:?} free={:?}",
                cold.chunks(BATCH).map(|batch| batch[0]).max().unwrap(),
                tails(&mut cold),
                tails(&mut total.alloc),
                tails(&mut total.free)
            );
        }
    });
    let end = snapshot();
    let map = vas::sample().unwrap();
    let padding = map.largest_base.next_multiple_of(COMMIT_CHUNK) - map.largest_base;
    std::println!(
        "new extents={} committed={} reclaimable={} aligned in largest hole={}",
        end.slots - before,
        end.committed_bytes,
        end.reclaimable_reserved_bytes,
        map.largest_free.saturating_sub(padding)
    );
    assert_eq!(end.live_allocations, 0);
    if matches!(path, Path::Medium) {
        // Every batch frees only after all workers finish filling. No
        // survivors or rounding slack can force a second growth wave.
        let live_bytes = workers * BATCH * MIN_CELL as usize;
        assert_eq!(end.slots - before, live_bytes.div_ceil(SMALL_EXTENT_SIZE));
    }
    assert_eq!(retire_empty_after_engine_cleanup().slots_retired, end.slots);
}

/// Compare first issue with the remaining virgin cells in each new extent.
/// Mapping, admission and metadata reservation are part of the first time.
#[test]
#[ignore = "benchmark; reserves process-wide gheap state; run alone in release mode"]
fn exact_spill_growth_latency() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    assert!(init());
    for (class, item) in [(1, 12), (21, 448)] {
        let cells = SMALL_EXTENT_SIZE / item as usize;
        let mut first = Vec::with_capacity(128);
        let mut rest = Vec::with_capacity(128);
        for _ in 0..128 {
            let start = Instant::now();
            let base = alloc_pool_spill(class, item);
            first.push(start.elapsed().as_nanos() as u64);
            assert!(!base.is_null());
            let start = Instant::now();
            for i in 1..cells {
                let ptr = alloc_pool_spill(class, item);
                assert_eq!(ptr, base.wrapping_byte_add(i * item as usize));
            }
            rest.push(start.elapsed().as_nanos() as u64);
            for i in 0..cells {
                let ptr = base.wrapping_byte_add(i * item as usize);
                assert_eq!(free_if_owned(ptr), Some(true));
            }
            assert_eq!(
                retire_empty_after_engine_cleanup().reserved_bytes,
                SMALL_EXTENT_SIZE
            );
        }
        std::println!(
            "{item} B, {cells} cells, 128 extents, ns [p50, p99, p99.9, max] first={:?} remainder={:?}",
            tails(&mut first),
            tails(&mut rest)
        );
    }
}

/// Compare local and remote frees, then collect probe costs separately.
pub(crate) fn run() {
    std::println!("ns [p50, p99, p99.9, max], {BATCH} per worker, {WARM_BATCHES} warm batches");
    for workers in [1, 4] {
        measure(Path::Pool, workers, false);
        for path in [Path::Spill(12), Path::Spill(448), Path::Medium] {
            measure(path, workers, false);
            measure(path, workers, true);
        }
    }
}
