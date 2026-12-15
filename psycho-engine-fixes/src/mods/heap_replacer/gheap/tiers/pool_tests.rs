//! Pool allocation, reuse, mapping and pressure tests using the production slabs.

use super::*;
use std::{sync::Barrier, thread};

thread_local! {
    pub(super) static FULL_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// Exercise real slab boundaries without allocating a pointer array for
// every intervening live cell. The test heap owns the mappings throughout.
fn fill_slabs(heap: &PoolHeap, size: usize, count: usize) -> Vec<usize> {
    let (class, _) = heap.class_for_size(size).unwrap();
    let start = heap.classes[class as usize].start as usize;
    heap.pools[start..start + count]
        .iter()
        .map(|slab| {
            let first = heap.alloc(size);
            assert!(!first.is_null());
            for _ in 1..slab.max_cell_count {
                assert!(!heap.alloc(size).is_null());
            }
            first as usize
        })
        .collect()
}

#[test]
fn sparse_returns_skip_full_slabs_in_circular_order() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().unwrap();
    let cells = fill_slabs(&heap, 80, 66);
    let reserved = heap.reserved_bytes();
    FULL_PROBES.set(0);
    for i in [0, 32, 65, 1] {
        assert!(heap.free(cells[i] as *mut c_void));
    }
    for i in [0, 1, 32, 65] {
        assert_eq!(heap.alloc(80) as usize, cells[i]);
    }
    assert_eq!(FULL_PROBES.get(), 0, "locked slabs already known full");
    // Defer the latest return in slab 1. After slab 31, cross two word
    // boundaries before wrapping to the lower index.
    for i in [31, 32, 65, 1] {
        assert!(heap.free(cells[i] as *mut c_void));
    }
    FULL_PROBES.set(0);
    for i in [31, 32, 65, 1] {
        assert_eq!(heap.alloc(80) as usize, cells[i]);
    }
    assert_eq!(heap.reserved_bytes(), reserved);
    assert_eq!(FULL_PROBES.get(), 0, "locked slabs already known full");
}

#[test]
fn gheap_saturated_class_skips_full_slab_locks_after_last_return() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().unwrap();
    let (class, _) = heap.class_for_size(448).unwrap();
    let count = heap.classes[class as usize].count as usize;
    let cells = fill_slabs(&heap, 448, count);
    assert!(heap.alloc(448).is_null());
    FULL_PROBES.set(0);
    for cell in cells {
        assert!(heap.free(cell as *mut c_void));
        assert_eq!(heap.alloc(448) as usize, cell);
        assert!(heap.alloc(448).is_null());
    }
    assert_eq!(FULL_PROBES.get(), 0);
}

#[test]
fn last_cell_races_and_cross_thread_returns_do_not_cache_exhaustion() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().unwrap();
    let (class, _) = heap.class_for_size(448).unwrap();
    let count = heap.classes[class as usize].count as usize;
    let cells = fill_slabs(&heap, 448, count);
    let gate = Barrier::new(2);
    for cell in cells {
        assert!(heap.free(cell as *mut c_void));
        let mut issued = thread::scope(|scope| {
            let workers = std::array::from_fn::<_, 2, _>(|_| {
                scope.spawn(|| {
                    gate.wait();
                    heap.alloc(448) as usize
                })
            });
            workers.map(|worker| worker.join().unwrap())
        });
        issued.sort_unstable();
        assert_eq!(issued, [0, cell]);
        assert!(heap.alloc(448).is_null());
        thread::scope(|scope| {
            scope.spawn(|| assert!(heap.free(cell as *mut c_void)));
        });
        assert_eq!(heap.alloc(448) as usize, cell);

        // With the exhaustion cache clear again, race a fresh failed
        // search against a return. No stale publication may hide that cell
        // once the return completes, whichever side won the first attempt.
        let issued = thread::scope(|scope| {
            scope.spawn(|| {
                gate.wait();
                assert!(heap.free(cell as *mut c_void));
            });
            gate.wait();
            heap.alloc(448)
        });
        let issued = if issued.is_null() {
            heap.alloc(448)
        } else {
            issued
        };
        assert_eq!(issued as usize, cell);
    }
}

#[test]
#[ignore = "benchmark; run alone in a release process"]
fn pool_slab_latency() {
    use std::time::Instant;
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().unwrap();
    for (size, count) in [(12, 13), (448, 13), (80, 66)] {
        let start = Instant::now();
        let cells = fill_slabs(&heap, size, count);
        let fill = start.elapsed();
        let reserved = heap.reserved_bytes();
        let first = cells[0] as *mut c_void;
        let last = cells[count - 1] as *mut c_void;
        let mut times = Vec::with_capacity(512);
        // Two returns separated by full slabs. The first allocation
        // consumes the older return. The next must reach the other slab.
        for _ in 0..512 {
            let start = Instant::now();
            for _ in 0..256 {
                assert!(heap.free(first));
                assert!(heap.free(last));
                assert_eq!(heap.alloc(size), first);
                assert_eq!(heap.alloc(size), last);
            }
            times.push(start.elapsed().as_nanos() / 256);
        }
        times.sort_unstable();
        assert_eq!(heap.reserved_bytes(), reserved);
        std::println!(
            "{size} B {count} slabs fill_us={} two returns and two allocations ns p50={} p99={} max={}",
            fill.as_micros(),
            times[255],
            times[506],
            times[511]
        );
    }
}

#[test]
#[ignore = "reserves address space throughout the test process; run alone"]
fn pool_overflow_revalidates_live_vas_headroom() {
    use super::super::vas::{
        VAS_CRITICAL_REMAINING, count_region_queries, sample, test_support::AddressReservations,
    };

    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    let size = 448;
    let (class, item_size) = heap.class_for_size(size).expect("size class");
    let start = heap.classes[class as usize].start as usize;
    let base_slabs = subpool_count_for(POOL_DESC[class as usize].max_size);
    let slab_cells = heap.pools[start + base_slabs].max_cell_count as usize;
    let base_cells = heap.pools[start..start + base_slabs]
        .iter()
        .map(|pool| pool.max_cell_count as usize)
        .sum::<usize>();
    let mut cells = Vec::with_capacity(base_cells + 2 * slab_cells);
    for _ in 0..base_cells {
        let pointer = heap.alloc(size);
        assert!(!pointer.is_null());
        cells.push(pointer);
    }
    let before = heap.reserved_bytes();
    let map = sample().expect("process map before overflow growth");
    assert!(map.largest_free > VAS_CRITICAL_REMAINING + 3 * POOL_ALIGN);

    let ((), queries) = count_region_queries(|| {
        for _ in 0..2 * slab_cells {
            let pointer = heap.alloc(size);
            assert_eq!(heap.size_if_owned(pointer), Some(item_size as usize));
            cells.push(pointer);
        }
    });
    assert_eq!(heap.reserved_bytes() - before, 2 * POOL_ALIGN);

    let mut pressure = AddressReservations(Vec::new());
    let pressured_map = pressure.reduce_free_vas_to(VAS_CRITICAL_REMAINING);
    assert!(pressured_map.largest_free >= 2 * POOL_ALIGN);
    let (refused, refusal_queries) = count_region_queries(|| heap.alloc(size));
    assert!(refused.is_null());
    assert!(refusal_queries > 1, "refusal must check total free VAS");
    assert_eq!(heap.reserved_bytes() - before, 2 * POOL_ALIGN);
    for pointer in cells {
        assert!(heap.free(pointer));
    }
    assert_eq!(
        queries, 2,
        "one live VAS query should admit each overflow slab"
    );
}

/// Allocate every cell of the first slab in `size`'s class and write each
/// one, returning the cells and the `VirtualAlloc` calls made.
fn fill_first_slab(
    heap: &PoolHeap,
    size: usize,
) -> (Vec<*mut c_void>, super::super::mapping::MappingCalls) {
    let (class, item_size) = heap.class_for_size(size).expect("size class");
    let start = heap.classes[class as usize].start as usize;
    let cells = heap.pools[start].max_cell_count as usize;
    super::super::mapping::count_mapping_calls(|| {
        (0..cells)
            .map(|_| {
                let pointer = heap.alloc(size);
                assert!(!pointer.is_null());
                unsafe { pointer.cast::<u8>().write_bytes(0xa5, item_size as usize) };
                pointer
            })
            .collect()
    })
}

#[test]
fn first_slab_maps_and_commits_user_and_metadata_once_each() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    let (cells, calls) = fill_first_slab(&heap, 448);
    assert_eq!(heap.reserved_bytes(), POOL_ALIGN);
    assert_eq!(heap.committed_bytes(), POOL_BLOCK_SIZE);
    // Failed exact-address candidates depend on the process map; every
    // successful call creates one complete committed range.
    assert_eq!(calls.succeeded, 2);
    for pointer in cells {
        assert!(heap.free(pointer));
    }
}

#[test]
fn commit_limit_failure_keeps_lazy_pool_commit() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    let (cells, calls) =
        super::super::mapping::with_commit_limit_failures(|| fill_first_slab(&heap, 448));
    assert_eq!(heap.reserved_bytes(), POOL_ALIGN);
    assert_eq!(heap.committed_bytes(), POOL_BLOCK_SIZE);
    // Reserve and later commit both ranges, as before the combined path.
    assert_eq!(calls.succeeded, 4);
    for pointer in cells {
        assert!(heap.free(pointer));
    }
}

#[test]
fn rejects_out_of_range_sizes_before_class_lookup() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    let largest = heap.alloc(POOL_MAX_SIZE);
    assert!(!largest.is_null());
    assert!(heap.free(largest));
    assert!(heap.class_for_size(POOL_MAX_SIZE).is_some());
    for size in [POOL_MAX_SIZE + 1, usize::MAX - 2, usize::MAX] {
        assert!(heap.alloc(size).is_null());
        assert_eq!(heap.class_for_size(size), None);
    }
}

#[test]
fn first_small_class_allocation_reserves_only_its_commit_unit() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    let allocation = heap.alloc(POOL_MAX_SIZE);
    assert!(!allocation.is_null());
    assert_eq!(heap.committed_bytes(), POOL_BLOCK_SIZE);
    assert_eq!(heap.reserved_bytes(), POOL_BLOCK_SIZE);
    assert!(heap.free(allocation));
}

#[test]
fn concurrent_first_use_publishes_one_pool_with_distinct_cells() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    let start = Barrier::new(4);
    let cells = thread::scope(|scope| {
        let workers = std::array::from_fn::<_, 4, _>(|_| {
            scope.spawn(|| {
                start.wait();
                heap.alloc(POOL_MAX_SIZE) as usize
            })
        });
        workers.map(|worker| worker.join().expect("allocation worker"))
    });

    for (i, &address) in cells.iter().enumerate() {
        assert_ne!(address, 0);
        assert!(!cells[..i].contains(&address));
        let info = heap
            .ptr_info(address as *const c_void)
            .expect("published cell");
        assert_eq!(info.offset, 0);
        assert!(info.committed && info.issued && !info.is_free);
    }
    assert_eq!(heap.reserved_bytes(), POOL_BLOCK_SIZE);
    assert_eq!(heap.committed_bytes(), POOL_BLOCK_SIZE);

    for address in cells {
        let pointer = address as *mut u8;
        unsafe { pointer.write(0xa5) };
        assert!(heap.free(pointer.cast()));
        assert_eq!(unsafe { pointer.read() }, 0xa5);
    }
}

#[test]
fn single_return_waits_one_allocation_when_committed_cells_remain() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    let first = heap.alloc(80);
    assert!(!first.is_null());
    unsafe { first.cast::<u32>().write(0x11223344) };
    assert!(heap.free(first));
    let next = heap.alloc(80);
    assert!(!next.is_null());
    assert_ne!(next, first);
    unsafe { next.cast::<u32>().write(0x55667788) };
    assert!(heap.ptr_info(first).unwrap().is_free);
    assert_eq!(unsafe { first.cast::<u32>().read() }, 0x11223344);
    assert_eq!(heap.alloc(80), first);
    assert_eq!(heap.reserved_bytes(), POOL_ALIGN);
    assert!(heap.free(first));
    assert!(heap.free(next));
}

#[test]
fn older_slab_return_precedes_latest_and_both_precede_growth() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    for size in [80, 96, 448] {
        let (older, _) = fill_first_slab(&heap, size);
        let (newer, _) = fill_first_slab(&heap, size);
        assert!(heap.free(older[0]));
        assert!(heap.free(newer[0]));
        let ((first, second), mappings) =
            super::super::mapping::count_mapping_calls(|| (heap.alloc(size), heap.alloc(size)));
        assert_eq!(first, older[0]);
        assert_eq!(second, newer[0]);
        assert_eq!(mappings.calls, 0);
        // A fresh return is the only spare cell. Reuse it even with
        // dormant descriptors available for this class.
        assert!(heap.free(first));
        let (only, mappings) = super::super::mapping::count_mapping_calls(|| heap.alloc(size));
        assert_eq!(only, first);
        assert_eq!(mappings.calls, 0);
        for cell in older.into_iter().chain(newer) {
            assert!(heap.free(cell));
        }
    }
}

#[test]
fn steady_demand_reuses_earlier_slabs_before_growth() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    let size = 448;
    let (class, _) = heap.class_for_size(size).expect("448-byte class");
    let (mut older, _) = fill_first_slab(&heap, size);
    let (mut newer, _) = fill_first_slab(&heap, size);
    let cells = older.len();
    assert_eq!(heap.reserved_bytes(), 2 * POOL_ALIGN);

    // Leave the latest return in the newer slab and drain the older
    // slab first. Peak demand stays at two slabs.
    for _ in 2..heap.classes[class as usize].count {
        for &cell in &older {
            assert!(heap.free(cell));
        }
        let last = *newer.last().expect("full slab");
        assert!(heap.free(last));
        for &expected in &older {
            assert_eq!(heap.alloc(size), expected);
        }
        assert_eq!(heap.alloc(size), last);
        std::mem::swap(&mut older, &mut newer);
    }
    assert_eq!(heap.live_cells(), 2 * cells);
    assert_eq!(heap.reserved_bytes(), 2 * POOL_ALIGN);
    let used = heap.class_usage()[class as usize];
    assert_eq!(used.live_bytes(), 2 * cells * size);
    assert_eq!(used.empty_slabs, 0);
    for cell in older.into_iter().chain(newer) {
        assert!(heap.free(cell));
    }
    let empty = heap.class_usage()[class as usize];
    assert_eq!(empty.empty_slabs, 2);
    assert_eq!(empty.unused_bytes(), 2 * POOL_ALIGN);
}

#[test]
fn duplicate_return_of_an_eighty_byte_cell_preserves_fifo_and_contents() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().unwrap();
    let first = heap.alloc(80);
    let second = heap.alloc(80);
    assert!(!first.is_null() && !second.is_null());
    assert_ne!(first, second);
    // The production pool owns the mapping through reuse. Its free links
    // are separate from the 80 readable bytes of each issued cell.
    unsafe { first.cast::<u8>().write_bytes(0xA5, 80) };
    assert!(heap.free(first));
    assert!(heap.free(first));
    assert!(heap.free(second));
    assert!(heap.free(first));
    assert_eq!(
        unsafe { std::slice::from_raw_parts(first.cast::<u8>(), 80) },
        &[0xA5; 80]
    );
    assert_eq!(heap.alloc(80), first);
    assert_eq!(heap.alloc(80), second);
    let next = heap.alloc(80);
    assert!(!next.is_null() && next != first && next != second);
}

#[test]
fn returned_cells_are_reused_in_release_order() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    let heap = PoolHeap::create().expect("pool heap shell");
    let first = heap.alloc(448);
    let second = heap.alloc(448);
    assert!(!first.is_null());
    assert!(!second.is_null());
    assert_ne!(first, second);

    assert!(heap.free(first));
    assert!(heap.free(second));

    assert_eq!(heap.alloc(448), first);
    assert_eq!(heap.alloc(448), second);
}
