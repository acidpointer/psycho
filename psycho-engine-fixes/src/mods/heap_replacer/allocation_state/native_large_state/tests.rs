//! Optional executable-backed regressions. Run the native DefaultHeap code
//! with and without the production free observer. No game entrypoint runs.
//! This exercises native block metadata; it does not reproduce a save load.

use super::super::native_fixture::NativeImage;
use super::*;

thread_local! {
    pub(super) static VISITS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[test]
#[ignore = "requires verified FalloutNV.exe native heap code under Wine"]
fn repeated_native_checks_do_not_rescan_the_heap_prefix() {
    let image = NativeImage::load();
    unsafe { checkpoints::install(image.address(0x0040_0000) as usize) }.unwrap();
    let mut owner = vec![0u32; 0x2100 / 4];
    let heap = owner.as_mut_ptr() as usize;
    type Construct = unsafe extern "thiscall" fn(usize, usize, usize, *const u8, u8) -> usize;
    type Allocate = unsafe extern "thiscall" fn(usize, usize) -> *mut c_void;
    type Free = unsafe extern "thiscall" fn(usize, *mut c_void);
    type Destroy = unsafe extern "thiscall" fn(usize);
    let construct: Construct = unsafe { std::mem::transmute(image.address(0xaa78a0)) };
    let allocate: Allocate = unsafe { std::mem::transmute(image.address(0xaa8f50)) };
    let free: Free = unsafe { std::mem::transmute(image.address(0xaa98f0)) };
    let destroy: Destroy = unsafe { std::mem::transmute(image.address(0xaa7930)) };
    unsafe { construct(heap, 32 << 20, 32 << 20, c"Default Heap".as_ptr().cast(), 0) };
    // The December 14 TTW capture has 963,977 live 12-byte allocations.
    // Exercise that size and count directly on the real Default heap. This
    // measures the classifier's scaling, not the in-game provider mix.
    let mut blocks = Vec::with_capacity(963_977);
    for _ in 0..963_977 {
        let block = unsafe { allocate(heap, 12) };
        assert!(!block.is_null());
        blocks.push(block);
    }
    let state = |p| unsafe { acquire_from_heap(heap, p).unwrap().state };
    let tail = &blocks[blocks.len() - 64..];
    assert!(matches!(
        state(tail[0] as usize),
        AllocationState::Live { .. }
    ));
    VISITS.set(0);
    let start = std::time::Instant::now();
    for &block in tail {
        assert!(matches!(
            state(block as usize),
            AllocationState::Live {
                usable_size: 12,
                ..
            }
        ));
    }
    let visits = VISITS.get();
    println!(
        "64 native lookups: {visits} headers in {:?}",
        start.elapsed()
    );
    for block in blocks.into_iter().rev() {
        unsafe { free(heap, block) };
    }
    // Reuse the same addresses after retiring the entire chain. The old
    // physical headers are now payload and must never guide a lookup.
    let large = unsafe { allocate(heap, 24 << 20) };
    assert!(!large.is_null());
    let middle = large as usize + (12 << 20);
    assert!(matches!(state(middle), AllocationState::InvalidOwned {
        reason: InvalidAllocationReason::Interior { allocation_start, .. }, ..
    } if allocation_start == large as usize));
    unsafe { free(heap, large) };

    // Split a freed predecessor and then coalesce across a previously live
    // checkpoint. Validate the survivor both before and after the merge.
    let left = unsafe { allocate(heap, 128 << 10) };
    let checked = unsafe { allocate(heap, 640) };
    let right = unsafe { allocate(heap, 12) };
    assert!(matches!(
        state(checked as usize),
        AllocationState::Live { .. }
    ));
    unsafe { free(heap, left) };
    let split = unsafe { allocate(heap, 448) };
    assert_eq!(split, left);
    assert!(matches!(
        state(checked as usize),
        AllocationState::Live { .. }
    ));
    unsafe { free(heap, checked) };
    assert!(matches!(
        state(checked as usize),
        AllocationState::InvalidOwned {
            reason: InvalidAllocationReason::Interior { .. },
            ..
        }
    ));
    assert!(matches!(
        state(right as usize),
        AllocationState::Live {
            usable_size: 12,
            ..
        }
    ));
    // Losing the observer must restore the full walk even with a warm entry.
    checkpoints::restore_free_for_test();
    VISITS.set(0);
    assert!(matches!(
        state(right as usize),
        AllocationState::Live { .. }
    ));
    assert_eq!(VISITS.get(), 3); // Split, coalesced free span, right.
    unsafe {
        free(heap, right);
        free(heap, split)
    };
    unsafe { destroy(heap) };
    // A warm pass over these adjacent allocations should cost less than
    // even one full prefix scan.
    assert!(visits < 963_977, "repeated prefix walks: {visits} headers");
}

#[test]
#[ignore = "requires the verified supported FalloutNV.exe; executes native heap code under Wine"]
fn native_mode_windows_step_recognizes_game_crt_heap_created_after_core_startup() {
    use super::super::heap_validate::{heap_validated_size, native_mode_heap_validated_size};

    // Core startup runs at the GetStartupInfoA barrier (0xecc372) and caches
    // process heaps there. The game's CRT creates its heap later, in
    // _heap_init (0xecc3cb). Keep that order: snapshot first, then the
    // unchanged native _heap_init and CRT malloc.
    super::super::heap_validate::init_heap_cache();
    let image = NativeImage::load();
    let malloc: unsafe extern "C" fn(usize) -> *mut c_void =
        unsafe { std::mem::transmute(image.address(0xecd1c7)) };
    let allocation = unsafe { malloc(640) };
    assert!(!allocation.is_null());
    assert_eq!(
        unsafe { heap_validated_size(allocation) },
        usize::MAX,
        "startup snapshot must predate the game CRT heap",
    );
    assert_eq!(unsafe { native_mode_heap_validated_size(allocation) }, 640);
}

#[test]
#[ignore = "requires the verified supported FalloutNV.exe; executes native heap code under Wine"]
fn native_heap_allocations_survive_classification_split_coalesce_and_purge() {
    let image = NativeImage::load();
    let mut owner = vec![0u32; 0x2100 / 4];
    let heap = owner.as_mut_ptr() as usize;
    type Construct = unsafe extern "thiscall" fn(usize, usize, usize, *const u8, u8) -> usize;
    type Allocate = unsafe extern "thiscall" fn(usize, usize) -> *mut c_void;
    type Free = unsafe extern "thiscall" fn(usize, *mut c_void);
    type Purge = unsafe extern "thiscall" fn(usize);
    type PurgeBlock = unsafe extern "thiscall" fn(usize, usize);
    let construct: Construct = unsafe { std::mem::transmute(image.address(0xaa78a0)) };
    let allocate: Allocate = unsafe { std::mem::transmute(image.address(0xaa8f50)) };
    let free: Free = unsafe { std::mem::transmute(image.address(0xaa98f0)) };
    let purge: Purge = unsafe { std::mem::transmute(image.address(0xaa9fb0)) };
    let purge_block: PurgeBlock = unsafe { std::mem::transmute(image.address(0xaa7d60)) };
    let destroy: Purge = unsafe { std::mem::transmute(image.address(0xaa7930)) };
    unsafe {
        construct(
            heap,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            c"Default Heap".as_ptr().cast(),
            0,
        )
    };
    let first = unsafe { allocate(heap, 640) };
    let middle = unsafe { allocate(heap, 128 * 1024) };
    let last = unsafe { allocate(heap, 12) };
    assert!(!first.is_null() && !middle.is_null() && !last.is_null());
    // The old mode-0/1 fallback cannot recognize a real native allocation.
    super::super::heap_validate::init_heap_cache();
    assert_eq!(
        unsafe { super::super::heap_validate::heap_validated_size(first) },
        usize::MAX,
    );
    let state = |p| unsafe { acquire_from_heap(heap, p).unwrap().state };
    assert!(matches!(
        state(first as usize),
        AllocationState::Live {
            usable_size: 640,
            ..
        }
    ));
    assert!(matches!(
        state(last as usize),
        AllocationState::Live {
            usable_size: 12,
            ..
        }
    ));
    assert!(matches!(
        state(first as usize + 4),
        AllocationState::InvalidOwned {
            reason: InvalidAllocationReason::Interior { .. },
            ..
        }
    ));
    unsafe {
        free(heap, middle);
        purge(heap)
    };
    // The retail heap-wide walker calls the empty 0xaaa0d0 helper. Exercise
    // the actual free-block decommit virtual separately under its owner lock.
    {
        let section = unsafe {
            BorrowedCriticalSection::from_raw((heap + LOCK_OFFSET) as *mut c_void).unwrap()
        };
        let _guard = section.enter();
        unsafe { purge_block(heap, middle as usize - HEADER) };
    }
    assert!(matches!(
        state(middle as usize),
        AllocationState::InvalidOwned {
            reason: InvalidAllocationReason::Free { .. },
            ..
        }
    ));
    // Native purge decommits free payload pages but leaves the next live block
    // reachable through the authoritative physical chain.
    assert!(
        virtual_query((middle as usize + 0x10000) as *mut c_void)
            .unwrap()
            .is_reserved()
    );
    assert!(matches!(
        state(last as usize),
        AllocationState::Live {
            usable_size: 12,
            ..
        }
    ));
    let reused = unsafe { allocate(heap, 448) };
    assert!(matches!(
        state(reused as usize),
        AllocationState::Live {
            usable_size: 448,
            ..
        }
    ));
    unsafe {
        free(heap, reused);
        free(heap, first)
    };
    assert!(matches!(
        state(reused as usize),
        AllocationState::InvalidOwned { .. }
    ));
    unsafe { free(heap, last) };
    assert!(matches!(
        state(last as usize),
        AllocationState::InvalidOwned {
            reason: InvalidAllocationReason::Unissued,
            ..
        }
    ));
    unsafe { destroy(heap) };
}
