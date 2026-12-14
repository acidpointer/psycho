//! Behavioral coverage for medium extents, exact spills and shard dispatch.

use super::super::super::game_heap;
use super::super::allocator::Gheap;
use super::super::mapping::{MappingCalls, count_mapping_calls, with_commit_limit_failures};
use super::super::vas::test_support::AddressReservations;
use super::*;

const TEST_BLOCK_SIZE: usize = 64 * 1024;

fn test_block(storage: &mut [u8]) -> Block {
    Block::try_new(
        storage.as_mut_ptr(),
        TEST_BLOCK_SIZE as u32,
        BlockBacking::VirtualAlloc,
        ExtentKind::Small,
        TEST_BLOCK_SIZE,
    )
    .expect("test block metadata")
}

#[test]
fn split_free_and_coalesce_restore_the_complete_block() {
    let mut storage = vec![0u8; TEST_BLOCK_SIZE];
    let mut block = test_block(&mut storage);
    let first = block.alloc(8 * 1024).expect("first allocation");
    let second = block.alloc(12 * 1024).expect("second allocation");
    let third = block.alloc(4 * 1024).expect("third allocation");
    let first_offset = block.cells[first as usize].offset;
    let second_offset = block.cells[second as usize].offset;
    let third_offset = block.cells[third as usize].offset;
    assert!(block.free(second_offset));
    assert!(block.free(first_offset));
    assert!(block.free(third_offset));
    assert!(!block.free(first_offset));
    assert!(block.is_empty());
    assert_eq!(block.live_bytes, 0);
    assert_eq!(block.largest_free(), Some(TEST_BLOCK_SIZE as u32));
}

#[test]
fn free_does_not_overwrite_zombie_payload() {
    let mut storage = vec![0u8; TEST_BLOCK_SIZE];
    let mut block = test_block(&mut storage);
    let cell = block.alloc(8 * 1024).expect("allocation");
    let offset = block.cells[cell as usize].offset as usize;
    let size = block.cells[cell as usize].size as usize;
    storage[offset..offset + size].fill(0xa5);
    assert!(block.free(offset as u32));
    assert!(
        storage[offset..offset + size]
            .iter()
            .all(|byte| *byte == 0xa5)
    );
}

#[test]
fn variable_churn_uses_fixed_metadata_and_restores_the_extent() {
    let mut storage = vec![0u8; TEST_BLOCK_SIZE];
    let mut block = test_block(&mut storage);
    let cell_capacity = block.cells.capacity();
    let retired_capacity = block.free_slots.capacity();
    let start_capacity = block.used_by_start.capacity();
    let head_capacity = block.free_heads.capacity();
    let bitmap_capacity = block.free_second_bitmap.capacity();
    let requests = [3585u32, 4097, 6145, 8193, 12_289, 16_385];

    for cycle in 0..32 {
        let mut allocations = Vec::new();
        for step in 0..requests.len() {
            let requested = requests[(cycle + step) % requests.len()];
            let Some(cell) = block.alloc(requested) else {
                break;
            };
            let offset = block.cells[cell as usize].offset;
            let usable = block.cells[cell as usize].size;
            assert!(usable >= requested);
            assert!(usable - requested < requested.div_ceil(32));
            allocations.push(offset);
        }
        for offset in allocations.into_iter().rev() {
            assert!(block.free(offset));
        }
        assert!(block.is_empty());
        assert_eq!(block.largest_free(), Some(TEST_BLOCK_SIZE as u32));
    }

    assert_eq!(block.cells.capacity(), cell_capacity);
    assert_eq!(block.free_slots.capacity(), retired_capacity);
    assert_eq!(block.used_by_start.capacity(), start_capacity);
    assert_eq!(block.free_heads.capacity(), head_capacity);
    assert_eq!(block.free_second_bitmap.capacity(), bitmap_capacity);
}

#[test]
fn every_variable_request_maps_to_a_guaranteed_fitting_class() {
    for requested in MIN_VARIABLE_REQUEST..=SMALL_EXTENT_SIZE as u32 {
        let rounded = round_variable_request(requested);
        assert!(rounded >= requested);
        assert!((rounded - requested) as u64 * (VARIABLE_SECOND_LEVELS as u64) < requested as u64);
        let (first, second) = variable_bin(rounded);
        assert_eq!(variable_bin_lower(first, second), rounded);
    }
}

#[test]
fn every_large_size_class_is_found_without_scanning_slots() {
    let mut heap = BlockHeap::without_default_tail();
    for large in 0..LARGE_AVAILABLE_BINS {
        let size = (large + LARGE_FIRST_UNIT) * EXTENT_GRANULARITY;
        let slot = heap.blocks.len() as u16;
        heap.blocks.push(Some(Block::new_large(
            null_mut(),
            size as u32,
            BlockBacking::VirtualAlloc,
            0,
        )));
        heap.add_availability(slot);
    }
    for large in 0..LARGE_AVAILABLE_BINS {
        let size = (large + LARGE_FIRST_UNIT) * EXTENT_GRANULARITY;
        let slot = heap
            .find_available(ExtentKind::Large, size as u32)
            .expect("large class available");
        assert_eq!(
            heap.blocks[slot as usize].as_ref().unwrap().size,
            size as u32
        );
    }
}

#[test]
fn definitely_foreign_page_does_not_require_a_shard_lock() {
    assert_eq!(owner_for_address(0x0001_0000usize as *const c_void), None);
}

#[test]
fn pressure_retirement_releases_only_empty_virtualalloc_extents() {
    fn reserved_block() -> Block {
        let base = unsafe { virtual_reserve(None, SMALL_EXTENT_SIZE) };
        assert!(!base.is_null());
        let committed = unsafe { virtual_commit(base.cast_const(), COMMIT_CHUNK) };
        assert_eq!(committed, base);
        Block::try_new(
            base.cast(),
            SMALL_EXTENT_SIZE as u32,
            BlockBacking::VirtualAlloc,
            ExtentKind::Small,
            COMMIT_CHUNK,
        )
        .expect("reserved block metadata")
    }

    let mut heap = BlockHeap::without_default_tail();
    let mut live = reserved_block();
    let live_cell = live.alloc(8 * 1024).expect("live allocation");
    let live_offset = live.cells[live_cell as usize].offset as usize;
    unsafe { live.base.add(live_offset).write_bytes(0xa5, 8 * 1024) };
    let live_base = live.base;
    heap.blocks.push(Some(live));
    assert!(map_extent_address(0, 0, live_base, SMALL_EXTENT_SIZE));
    heap.add_availability(0);

    let empty = reserved_block();
    let empty_base = empty.base;
    heap.blocks.push(Some(empty));
    assert!(map_extent_address(0, 1, empty_base, SMALL_EXTENT_SIZE));
    heap.add_availability(1);

    let mut default_storage = vec![0u8; TEST_BLOCK_SIZE];
    heap.blocks.push(Some(
        Block::try_new(
            default_storage.as_mut_ptr(),
            TEST_BLOCK_SIZE as u32,
            BlockBacking::DefaultHeapTail,
            ExtentKind::Small,
            TEST_BLOCK_SIZE,
        )
        .expect("default-tail test metadata"),
    ));
    heap.add_availability(2);

    let result = heap.retire_empty(0);
    assert_eq!(result.slots_retired, 1);
    assert_eq!(result.reserved_bytes, SMALL_EXTENT_SIZE);
    assert_eq!(
        virtual_query(empty_base.cast()).unwrap().memory_state(),
        MemoryState::Free,
    );
    let live = heap.blocks[0].as_ref().expect("live extent retained");
    assert!(unsafe {
        std::slice::from_raw_parts(live.base.add(live_offset), 8 * 1024)
            .iter()
            .all(|byte| *byte == 0xa5)
    });
    assert_eq!(heap.free_if_owned(0, live_base.cast()), Some(true));
    let cleanup = heap.retire_empty(0);
    assert_eq!(cleanup.slots_retired, 1);
    heap.blocks[2] = None;
}

#[test]
fn published_owner_fails_closed_after_extent_retirement() {
    let base = unsafe { virtual_reserve(None, SMALL_EXTENT_SIZE) };
    assert!(!base.is_null());
    let committed = unsafe { virtual_commit(base.cast_const(), COMMIT_CHUNK) };
    assert_eq!(committed, base);

    let mut heap = BlockHeap::without_default_tail();
    heap.blocks.push(Some(
        Block::try_new(
            base.cast(),
            SMALL_EXTENT_SIZE as u32,
            BlockBacking::VirtualAlloc,
            ExtentKind::Small,
            COMMIT_CHUNK,
        )
        .expect("retired block metadata"),
    ));
    assert!(map_extent_address(0, 0, base.cast(), SMALL_EXTENT_SIZE));
    heap.add_availability(0);
    assert_eq!(owner_for_address(base.cast()), Some((0, 0)));

    let retired = heap.retire_empty(0);
    assert_eq!(retired.slots_retired, 1);
    assert_eq!(heap.free_if_owned(0, base), Some(false));
}

#[test]
fn exact_spill_reuses_an_empty_extent_without_mixing_sizes() {
    let mut heap = BlockHeap::without_default_tail();
    let variable = heap.alloc(8 * 1024, 0);
    assert!(!variable.is_null());
    let (_, original_slot) = owner_for_address(variable).expect("owned variable allocation");
    assert_eq!(heap.free_if_owned(original_slot, variable), Some(true));

    let first = heap.alloc_exact(21, 448, 0);
    let second = heap.alloc_exact(21, 448, 0);
    assert!(!first.is_null());
    assert!(!second.is_null());
    let (_, exact_slot) = owner_for_address(first).expect("owned exact allocation");
    assert_eq!(exact_slot, original_slot);
    assert_eq!(owner_for_address(second), Some((0, exact_slot)));
    assert_eq!(heap.size_of(exact_slot, first), Some(448));

    let variable_after_conversion = heap.alloc(8 * 1024, 0);
    assert!(!variable_after_conversion.is_null());
    let (_, variable_slot) =
        owner_for_address(variable_after_conversion).expect("owned variable allocation");
    assert_ne!(variable_slot, exact_slot);
    let mut usage = BlockSnapshot::default();
    heap.accumulate_snapshot(&mut usage);
    assert_eq!(usage.exact_slack_bytes, SMALL_EXTENT_SIZE - 2 * 448);
    assert_eq!(usage.variable_slack_bytes, SMALL_EXTENT_SIZE - 8 * 1024);

    unsafe {
        first.cast::<u8>().write(0xa5);
        second.cast::<u8>().write(0x5a);
    }
    assert_eq!(heap.free_if_owned(exact_slot, first), Some(true));
    assert_eq!(heap.free_if_owned(exact_slot, second), Some(true));
    assert_eq!(heap.alloc_exact(21, 448, 0), first);
    assert_eq!(unsafe { first.cast::<u8>().read() }, 0xa5);
    assert_eq!(heap.alloc_exact(21, 448, 0), second);
    assert_eq!(unsafe { second.cast::<u8>().read() }, 0x5a);

    assert_eq!(heap.free_if_owned(exact_slot, first), Some(true));
    assert_eq!(heap.free_if_owned(exact_slot, second), Some(true));
    assert_eq!(
        heap.free_if_owned(variable_slot, variable_after_conversion),
        Some(true)
    );
    let cleanup = heap.retire_empty(0);
    assert_eq!(cleanup.slots_retired, 2);
}

#[test]
fn full_exact_extent_leaves_and_reenters_the_available_class_head() {
    const CLASS_INDEX: u8 = 33;
    const ITEM_SIZE: u32 = 3584;
    let mut heap = BlockHeap::without_default_tail();
    let capacity = SMALL_EXTENT_SIZE / ITEM_SIZE as usize;
    let mut first_extent = Vec::with_capacity(capacity);
    for _ in 0..capacity {
        let allocation = heap.alloc_exact(CLASS_INDEX, ITEM_SIZE, 0);
        assert!(!allocation.is_null());
        first_extent.push(allocation);
    }
    let (_, first_slot) = owner_for_address(first_extent[0]).expect("first exact extent");
    assert!(!heap.exact_linked[first_slot as usize]);

    let second_extent = heap.alloc_exact(CLASS_INDEX, ITEM_SIZE, 0);
    let (_, second_slot) = owner_for_address(second_extent).expect("second exact extent");
    assert_ne!(first_slot, second_slot);
    assert_eq!(heap.exact_head[CLASS_INDEX as usize], second_slot);

    let interior = first_extent[0].wrapping_byte_add(1);
    assert_eq!(heap.free_if_owned(first_slot, interior), Some(false));
    assert_eq!(
        heap.size_of(first_slot, first_extent[0]),
        Some(ITEM_SIZE as usize)
    );
    assert_eq!(heap.free_if_owned(first_slot, first_extent[0]), Some(true));
    assert_eq!(heap.free_if_owned(first_slot, first_extent[0]), Some(false));
    assert_eq!(heap.exact_head[CLASS_INDEX as usize], first_slot);
    assert_eq!(heap.alloc_exact(CLASS_INDEX, ITEM_SIZE, 0), first_extent[0]);

    for allocation in first_extent {
        assert_eq!(heap.free_if_owned(first_slot, allocation), Some(true));
    }
    assert_eq!(heap.free_if_owned(second_slot, second_extent), Some(true));
    let cleanup = heap.retire_empty(0);
    assert_eq!(cleanup.slots_retired, 2);
}

#[test]
fn request_sized_large_extent_uses_single_allocation_metadata() {
    const REQUEST: usize = SMALL_EXTENT_SIZE + 17;
    let mut heap = BlockHeap::without_default_tail();
    let allocation = heap.alloc(REQUEST, 0);
    assert!(!allocation.is_null());
    let (_, slot) = owner_for_address(allocation).expect("owned large allocation");
    let block = heap.blocks[slot as usize].as_ref().expect("large extent");
    assert!(matches!(block.mode, BlockMode::Large(_)));
    assert!(block.cells.is_empty());
    assert!(block.used_by_start.is_empty());
    assert_eq!(
        heap.size_of(slot, allocation),
        Some(round_up(REQUEST as u32, CELL_ALIGN) as usize)
    );
    assert_eq!(heap.free_if_owned(slot, allocation), Some(true));
    let cleanup = heap.retire_empty(0);
    assert_eq!(cleanup.slots_retired, 1);
}

#[test]
fn maximum_large_extent_reuses_the_fixed_availability_index() {
    let mut heap = BlockHeap::without_default_tail();
    let first = heap.alloc(BLOCK_SIZE, 0);
    assert!(!first.is_null());
    let (_, slot) = owner_for_address(first).expect("owned maximum extent");
    assert_eq!(heap.free_if_owned(slot, first), Some(true));

    let reused = heap.alloc(BLOCK_SIZE, 0);
    assert_eq!(reused, first);
    assert_eq!(heap.free_if_owned(slot, reused), Some(true));
    let cleanup = heap.retire_empty(0);
    assert_eq!(cleanup.slots_retired, 1);
}

#[test]
fn transition_sized_churn_does_not_pin_large_extents_behind_small_survivors() {
    const TRANSITIONS: usize = 12;
    const ANCHOR_SIZE: usize = MIN_CELL as usize;
    const TRANSIENT_SIZE: usize = BLOCK_SIZE - ANCHOR_SIZE;

    let mut heap = BlockHeap::without_default_tail();
    let mut anchors = Vec::with_capacity(TRANSITIONS);
    let mut transients = Vec::with_capacity(TRANSITIONS);
    for _ in 0..TRANSITIONS {
        let anchor = heap.alloc(ANCHOR_SIZE, 0);
        assert!(!anchor.is_null());
        anchors.push(anchor);
        let transient = heap.alloc(TRANSIENT_SIZE, 0);
        assert!(!transient.is_null());
        transients.push(transient);
    }
    for transient in transients {
        let (_, slot) = owner_for_address(transient).expect("owned transient");
        assert_eq!(heap.free_if_owned(slot, transient), Some(true));
    }
    let pressure = heap.retire_empty(0);
    let mut retained = BlockSnapshot::default();
    heap.accumulate_snapshot(&mut retained);
    for anchor in anchors {
        let (_, slot) = owner_for_address(anchor).expect("owned anchor");
        assert_eq!(heap.free_if_owned(slot, anchor), Some(true));
    }
    let _ = heap.retire_empty(0);

    assert_eq!(pressure.slots_retired, TRANSITIONS);
    assert!(
        retained.stranded_committed_bytes <= TRANSITIONS * SMALL_EXTENT_SIZE,
        "{} MiB remained pinned by {} KiB of survivors",
        retained.stranded_committed_bytes / 1024 / 1024,
        retained.live_bytes / 1024,
    );
}

#[test]
fn aligned_threads_share_the_first_probe_load() {
    // Distinct Windows IDs in save-load-live-65727/thread-ids.txt. Allocation
    // counts per worker are unknown, so check reachability rather than weights.
    let ids = [
        0x528, 0x304, 0x2f8, 0x2fc, 0x7c8, 0x7e0, 0x7dc, 0x238, 0x69c, 0x140, 0x240, 0x244, 0x7f0,
        0x760, 0x758, 0x780, 0x78c, 0x818, 0x814, 0x800, 0x7fc, 0x80c, 0x810, 0x804, 0x808, 0x7f8,
        0x7ec, 0x0e4, 0x7ac, 0x7b8, 0x1f4, 0x204, 0x734, 0x73c, 0x608, 0x72c, 0x20c, 0x210, 0x708,
        0x6fc, 0x700, 0x674, 0x6cc, 0x604, 0x6c0, 0x2f4, 0x6b8, 0x5d8, 0x5ec, 0x678, 0x5c8, 0x5d4,
    ];
    for size in [
        12,
        448,
        MIN_CELL as usize,
        COMMIT_CHUNK,
        2 * SMALL_EXTENT_SIZE,
    ] {
        let mut probes = [0; SHARD_COUNT];
        for thread in ids {
            probes[first_probe(thread, size)] += 1;
        }
        assert!(probes.iter().all(|&n| n > 0), "{size} B probes {probes:?}");
    }
}

#[test]
fn existing_other_shard_capacity_is_reused_before_reservation() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    assert!(init());
    // The report's ordinary medium and exact 448-byte paths both use the
    // shipped global shard dispatcher. Seed only a different shard, then
    // require allocation to reuse that actual mapped storage.
    for (size, exact) in [(MIN_CELL as usize, false), (448, true)] {
        let preferred = preferred_shard(size);
        let other = (preferred + 1) % SHARD_COUNT;
        let pointer = if exact {
            HEAPS[other].lock().alloc_exact(21, size as u32, other)
        } else {
            HEAPS[other].lock().alloc(size, other)
        };
        assert!(!pointer.is_null());
        assert_eq!(free_if_owned(pointer), Some(true));
        let before = snapshot().slots;
        let reused = if exact {
            let (ptr, locks) = benchmark::count_shard_locks(|| alloc_pool_spill(21, size as u32));
            assert_eq!(locks, 1, "only one shard has matching spill capacity");
            ptr
        } else {
            alloc(size)
        };
        let after = snapshot().slots;
        assert_eq!(free_if_owned(reused), Some(true));
        assert_eq!(
            after, before,
            "reserved an extent despite existing capacity"
        );
        assert_eq!(reused, pointer);
    }
    retire_empty_after_engine_cleanup();
    // Conversion is also existing capacity: do not reserve a new exact
    // extent when another shard owns an empty variable extent.
    let preferred = preferred_shard(448);
    let other = (preferred + 1) % SHARD_COUNT;
    let pointer = HEAPS[other].lock().alloc(MIN_CELL as usize, other);
    assert!(!pointer.is_null());
    assert_eq!(free_if_owned(pointer), Some(true));
    let before = snapshot().slots;
    let converted = alloc_pool_spill(21, 448);
    assert!(!converted.is_null());
    assert_eq!(snapshot().slots, before);
    assert_eq!(owner_for_address(converted).unwrap().0, other);
    assert_eq!(free_if_owned(converted), Some(true));
    retire_empty_after_engine_cleanup();

    // Keep the global dispatcher cases together so retirement in another
    // test cannot remove the empty extents between seeding and reuse.
    let size = 2 * SMALL_EXTENT_SIZE;
    let preferred = preferred_shard(size);
    let other = (preferred + 1) % SHARD_COUNT;
    let large = HEAPS[preferred].lock().alloc(BLOCK_SIZE, preferred);
    let exact = HEAPS[other].lock().alloc(size, other);
    assert_eq!(free_if_owned(large), Some(true));
    assert_eq!(free_if_owned(exact), Some(true));
    let reused = alloc(size);
    assert_eq!(reused, exact, "a local 16 MiB extent would pin 14 MiB");
    assert_eq!(snapshot().large_oversized_bytes, 0);
    // With the exact match occupied, preserve oversized reuse before growth.
    let fallback = alloc(size - 32);
    assert_eq!(fallback, large);
    let usage = snapshot();
    assert_eq!(usage.large_oversized_bytes, BLOCK_SIZE - size);
    assert_eq!(usage.large_rounding_bytes, 32);
    assert_eq!(free_if_owned(fallback), Some(true));
    let retired = retire_empty_after_engine_cleanup();
    assert_eq!(retired.reserved_bytes, BLOCK_SIZE);
    assert_eq!(size_of(reused), Some(size));
    assert_eq!(free_if_owned(reused), Some(true));
    retire_empty_after_engine_cleanup();

    // With a compatible extent on every shard, a single producer's aligned
    // requests should use independent locks without growing the heap.
    for (shard, heap) in HEAPS.iter().enumerate() {
        let seed = heap.lock().alloc(MIN_CELL as usize, shard);
        assert_eq!(free_if_owned(seed), Some(true));
    }
    let mut served = [0; SHARD_COUNT];
    for size in [4096, 8192, 12 * 1024, COMMIT_CHUNK] {
        let ptr = alloc(size);
        served[owner_for_address(ptr).unwrap().0] += 1;
        assert_eq!(free_if_owned(ptr), Some(true));
    }
    assert_eq!(snapshot().slots, SHARD_COUNT);
    retire_empty_after_engine_cleanup();
    assert!(served.iter().filter(|&&n| n > 0).count() > 1, "{served:?}");
}

#[test]
#[ignore = "reserves address space throughout the test process; run alone"]
fn exact_spill_survives_fragmentation_below_one_mib() {
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    assert!(init());
    assert!(super::super::pool::init());
    let mut dividers = AddressReservations(Vec::with_capacity(
        (u32::MAX as usize / SMALL_EXTENT_SIZE) + 1,
    ));
    let mut query = EXTENT_GRANULARITY;
    while let Ok(region) = virtual_query(query as *mut c_void) {
        let base = region.base_address as usize;
        let Some(end) = base
            .checked_add(region.region_size)
            .filter(|&end| end > query)
        else {
            break;
        };
        if region.memory_state() == MemoryState::Free {
            let mut divider = base
                .max(query)
                .div_ceil(EXTENT_GRANULARITY)
                .saturating_mul(EXTENT_GRANULARITY)
                .saturating_add(SMALL_EXTENT_SIZE - EXTENT_GRANULARITY);
            while divider <= end.saturating_sub(EXTENT_GRANULARITY) {
                let pointer =
                    unsafe { virtual_reserve(Some(divider as *const c_void), EXTENT_GRANULARITY) };
                if !pointer.is_null() {
                    assert_eq!(pointer as usize, divider);
                    dividers.0.push(pointer);
                }
                divider = divider.saturating_add(SMALL_EXTENT_SIZE);
            }
        }
        query = end;
    }

    let large = unsafe { virtual_reserve(None, SMALL_EXTENT_SIZE) };
    if !large.is_null() {
        let _ = unsafe { virtual_release(large) };
    }
    assert!(
        large.is_null(),
        "the process still has a contiguous 1 MiB hole"
    );
    let small = unsafe { virtual_reserve(None, EXTENT_GRANULARITY) };
    assert!(
        !small.is_null(),
        "a 64 KiB extent must fit the measured layout"
    );
    unsafe { virtual_release(small) }.expect("release the 64 KiB probe");

    let before = snapshot();
    let first = alloc_pool_spill(21, 448);
    let second = alloc_pool_spill(21, 448);
    assert!(
        !first.is_null(),
        "the exact spill must use a smaller contiguous hole"
    );
    assert!(!second.is_null());
    assert_eq!(owner_for_address(first), owner_for_address(second));
    assert_eq!(size_of(first), Some(448));
    assert_eq!(live_size_if_owned(first), Some(Some(448)));
    let after = snapshot();
    assert_eq!(after.slots - before.slots, 1);
    assert_eq!(
        after.committed_bytes - before.committed_bytes,
        EXTENT_GRANULARITY
    );
    unsafe { first.cast::<u8>().write(0xa5) };
    assert_eq!(free_if_owned(first), Some(true));
    assert_eq!(unsafe { first.cast::<u8>().read() }, 0xa5);
    assert_eq!(alloc_pool_spill(21, 448), first);
    let grown = unsafe { game_heap::realloc::<Gheap>(first, 512) };
    assert!(!grown.is_null());
    assert!(unsafe { game_heap::msize::<Gheap>(grown) } >= 512);
    assert_eq!(unsafe { grown.cast::<u8>().read() }, 0xa5);
    assert_eq!(live_size_if_owned(first), Some(None));
    unsafe { game_heap::free::<Gheap>(grown) };
    assert_eq!(free_if_owned(second), Some(true));
    let retired = retire_empty_after_engine_cleanup();
    assert_eq!(retired.reserved_bytes, 2 * EXTENT_GRANULARITY);
    assert_eq!(owner_for_address(first), None);
}

#[test]
#[ignore = "reserves address space throughout the test process; run alone"]
fn exact_spill_growth_reuses_address_space_hint() {
    use super::super::vas::{MB, count_region_queries, sample};

    const DIVIDERS: usize = 1500;
    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    assert!(init());

    // Match the December 10 watchdog's scale: thousands of mappings and a
    // single free hole of at least 510 MiB.
    let initial = sample().expect("initial process map");
    let base = round_up_usize(initial.largest_base, EXTENT_GRANULARITY);
    let mut dividers = AddressReservations(Vec::with_capacity(DIVIDERS));
    for index in 0..DIVIDERS {
        let divider = base + 511 * MB + index * 2 * EXTENT_GRANULARITY;
        assert!(divider + EXTENT_GRANULARITY <= initial.largest_base + initial.largest_free);
        let pointer =
            unsafe { virtual_reserve(Some(divider as *const c_void), EXTENT_GRANULARITY) };
        assert_eq!(pointer as usize, divider);
        dividers.0.push(pointer);
    }
    let map = sample().expect("mapped process layout");
    assert!(map.regions >= 3000);
    assert!(map.largest_free >= 510 * MB);

    let ((first, second), queries) =
        count_region_queries(|| (alloc_pool_spill(21, 448), alloc_pool_spill(33, 3584)));
    assert_eq!(live_size_if_owned(first), Some(Some(448)));
    assert_eq!(live_size_if_owned(second), Some(Some(3584)));
    assert_eq!(free_if_owned(first), Some(true));
    assert_eq!(free_if_owned(second), Some(true));
    assert_eq!(
        retire_empty_after_engine_cleanup().reserved_bytes,
        2 * SMALL_EXTENT_SIZE
    );
    assert_eq!(
        queries, 2,
        "one live VAS query should prove each reservation has headroom"
    );
}

#[test]
#[ignore = "reserves address space throughout the test process; run alone"]
fn exact_spill_uses_small_extent_below_critical_vas_headroom() {
    use super::super::vas::VAS_CRITICAL_REMAINING;

    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    assert!(init());
    let mut reservations = AddressReservations(Vec::new());
    reservations.reduce_free_vas_to(VAS_CRITICAL_REMAINING);
    let contiguous = unsafe { virtual_reserve(None, SMALL_EXTENT_SIZE) };
    assert!(!contiguous.is_null(), "a 1 MiB extent must still fit");
    unsafe { virtual_release(contiguous) }.expect("release the 1 MiB probe");

    let allocation = alloc_pool_spill(21, 448);
    assert!(!allocation.is_null());
    assert_eq!(free_if_owned(allocation), Some(true));
    assert_eq!(
        retire_empty_after_engine_cleanup().reserved_bytes,
        EXTENT_GRANULARITY,
        "exact spill should preserve the critical headroom using the smaller extent",
    );
}

#[test]
#[ignore = "reserves address space throughout the test process; run alone"]
fn concurrent_exact_spill_growth_shares_the_vas_headroom() {
    use super::super::vas::VAS_CRITICAL_REMAINING;

    super::super::vanilla_large_heap::disable_default_tail_for_tests();
    assert!(init());
    let mut reservations = AddressReservations(Vec::new());
    let allocated = std::thread::scope(|scope| {
        let workers = [(0, 21, 448), (1, 33, 3584)].map(|(shard, class, item_size)| {
            let (start, gate) = std::sync::mpsc::channel();
            let worker = scope.spawn(move || {
                if gate.recv().is_err() {
                    return 0;
                }
                grow_pool_spill(shard, class, item_size) as usize
            });
            (start, worker)
        });
        let limit = VAS_CRITICAL_REMAINING + SMALL_EXTENT_SIZE + SMALL_EXTENT_SIZE / 2;
        let map = reservations.reduce_free_vas_to(limit);
        assert!(map.total_free > VAS_CRITICAL_REMAINING + SMALL_EXTENT_SIZE + EXTENT_GRANULARITY);
        assert!(map.largest_free >= 2 * SMALL_EXTENT_SIZE);
        for (start, _) in &workers {
            start.send(()).expect("release spill worker");
        }
        workers.map(|(_, worker)| worker.join().expect("spill worker"))
    });

    for (address, size) in allocated.into_iter().zip([448, 3584]) {
        let pointer = address as *mut c_void;
        assert!(!pointer.is_null());
        assert_eq!(size_of(pointer), Some(size));
        assert_eq!(free_if_owned(pointer), Some(true));
    }
    let retired = retire_empty_after_engine_cleanup();
    assert_eq!(retired.slots_retired, 2);
    assert_eq!(
        retired.reserved_bytes,
        SMALL_EXTENT_SIZE + EXTENT_GRANULARITY
    );
}

fn fill_bytes(pointer: *mut c_void, size: usize) {
    unsafe { pointer.cast::<u8>().write_bytes(0xa5, size) };
}

#[test]
fn filling_a_small_extent_maps_and_commits_it_once() {
    const REQUEST: usize = 60 * 1024;
    const COUNT: usize = SMALL_EXTENT_SIZE / (64 * 1024);
    let mut heap = BlockHeap::without_default_tail();
    let (allocations, calls) = count_mapping_calls(|| {
        (0..COUNT)
            .map(|_| {
                let pointer = heap.alloc(REQUEST, 0);
                assert!(!pointer.is_null());
                fill_bytes(pointer, REQUEST);
                pointer
            })
            .collect::<Vec<_>>()
    });
    let (_, slot) = owner_for_address(allocations[0]).expect("owned extent");
    for &pointer in &allocations {
        assert_eq!(owner_for_address(pointer), Some((0, slot)));
    }
    assert_eq!(
        calls,
        MappingCalls {
            calls: 1,
            succeeded: 1
        },
        "one combined call should map and commit the extent",
    );
    for pointer in allocations {
        assert_eq!(heap.free_if_owned(slot, pointer), Some(true));
    }
    assert_eq!(heap.retire_empty(0).slots_retired, 1);
}

#[test]
fn exact_spill_initializes_only_issued_links_without_regrowth() {
    // Both sizes have spilled in TTW. Exercise normal and low-headroom
    // backing with the real allocator, including the incomplete final cell.
    for (class, item) in [(1, 12), (21, 448)] {
        for size in [SMALL_EXTENT_SIZE, COMMIT_CHUNK] {
            let mut heap = BlockHeap::without_default_tail();
            let first = heap.alloc_exact_with_growth(
                class,
                item,
                0,
                Some(ExactSpillGrowth {
                    size,
                    reserve_vas: true,
                }),
            );
            let (_, slot) = owner_for_address(first).expect("mapped spill");
            let capacity = size / item as usize;
            let links = |heap: &BlockHeap| {
                let block = heap.blocks[slot as usize].as_ref().unwrap();
                let BlockMode::Exact(state) = &block.mode else {
                    panic!("expected exact extent")
                };
                (
                    state.links.as_ptr(),
                    state.links.capacity(),
                    state.links.len(),
                )
            };
            let (base, reserved, initialized) = links(&heap);
            assert!(reserved >= capacity);
            assert_eq!(initialized, 1, "first issue initialized untouched cells");
            let next = first.wrapping_byte_add(item as usize);
            assert_eq!(heap.size_of(slot, next), None);
            assert_eq!(heap.free_if_owned(slot, next), Some(false));
            assert_eq!(heap.free_if_owned(slot, first), Some(true));
            assert_eq!(heap.alloc_exact_existing(class, item), first);
            assert_eq!(links(&heap), (base, reserved, 1));
            for i in 1..capacity {
                let cell = heap.alloc_exact_existing(class, item);
                assert_eq!(cell, first.wrapping_byte_add(i * item as usize));
            }
            assert!(heap.alloc_exact_existing(class, item).is_null());
            assert_eq!(links(&heap), (base, reserved, capacity));
            let tail = first.wrapping_byte_add(capacity * item as usize);
            assert_eq!(heap.size_of(slot, tail), None);
            assert_eq!(heap.free_if_owned(slot, tail), Some(false));
            for i in 0..capacity {
                let cell = first.wrapping_byte_add(i * item as usize);
                assert_eq!(heap.free_if_owned(slot, cell), Some(true));
            }
            assert_eq!(heap.retire_empty(0).reserved_bytes, size);
        }
    }
}

#[test]
fn filling_an_exact_spill_extent_maps_and_commits_it_once() {
    const CLASS: u8 = 21;
    const ITEM: u32 = 448;
    let mut heap = BlockHeap::without_default_tail();
    let capacity = SMALL_EXTENT_SIZE / ITEM as usize;
    let (cells, calls) = count_mapping_calls(|| {
        (0..capacity)
            .map(|_| {
                let pointer = heap.alloc_exact(CLASS, ITEM, 0);
                assert!(!pointer.is_null());
                fill_bytes(pointer, ITEM as usize);
                pointer
            })
            .collect::<Vec<_>>()
    });
    assert_eq!(
        calls,
        MappingCalls {
            calls: 1,
            succeeded: 1
        }
    );
    let (_, slot) = owner_for_address(cells[0]).expect("owned spill extent");
    for pointer in cells {
        assert_eq!(heap.free_if_owned(slot, pointer), Some(true));
    }
    assert_eq!(heap.retire_empty(0).slots_retired, 1);
}

#[test]
fn large_extent_is_mapped_and_committed_in_one_call() {
    const REQUEST: usize = SMALL_EXTENT_SIZE + 17;
    let mut heap = BlockHeap::without_default_tail();
    let (allocation, calls) = count_mapping_calls(|| heap.alloc(REQUEST, 0));
    assert!(!allocation.is_null());
    fill_bytes(allocation, REQUEST);
    assert_eq!(
        calls,
        MappingCalls {
            calls: 1,
            succeeded: 1
        }
    );
    let (_, slot) = owner_for_address(allocation).expect("owned large extent");
    assert_eq!(heap.free_if_owned(slot, allocation), Some(true));
    assert_eq!(heap.retire_empty(0).slots_retired, 1);
}

#[test]
fn commit_limit_failure_keeps_lazy_commit_growth() {
    const REQUEST: usize = 60 * 1024;
    let mut heap = BlockHeap::without_default_tail();
    let ((small, large), calls) = count_mapping_calls(|| {
        with_commit_limit_failures(|| {
            let small = heap.alloc(REQUEST, 0);
            let large = heap.alloc(SMALL_EXTENT_SIZE + 17, 0);
            (small, large)
        })
    });
    assert!(!small.is_null() && !large.is_null());
    fill_bytes(small, REQUEST);
    fill_bytes(large, SMALL_EXTENT_SIZE + 17);
    // Each extent takes the old reserve and lazy commit path after one failed
    // combined attempt.
    assert_eq!(calls.succeeded, 4);
    assert_eq!(calls.calls, 6);
    let (_, small_slot) = owner_for_address(small).expect("owned small extent");
    let small_block = heap.blocks[small_slot as usize].as_ref().expect("small");
    assert_eq!(small_block.committed, COMMIT_CHUNK);
    let (_, large_slot) = owner_for_address(large).expect("owned large extent");
    assert_eq!(heap.free_if_owned(small_slot, small), Some(true));
    assert_eq!(heap.free_if_owned(large_slot, large), Some(true));
    assert_eq!(heap.retire_empty(0).slots_retired, 2);
}
