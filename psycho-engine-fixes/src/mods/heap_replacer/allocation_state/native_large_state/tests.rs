//! Optional executable-backed regression. Relocate the supported PE, resolve
//! its real kernel imports, and execute its unchanged DefaultHeap constructor,
//! allocator, free/coalescing, purge and destructor. No game entrypoint runs.
//! This exercises native block metadata; it does not reproduce a save load.

use super::super::native_fixture::NativeImage;
use super::*;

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
