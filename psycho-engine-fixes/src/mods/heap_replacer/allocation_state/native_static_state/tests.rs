//! Optional executable-backed regression. Run the unchanged Static Heap
//! constructor, allocator and size routine from the supported executable, then
//! classify those native blocks through the shipped header walk.

use super::super::native_fixture::NativeImage;
use super::*;
use libc::c_void;

#[test]
#[ignore = "requires the verified supported FalloutNV.exe; executes native heap code under Wine"]
fn native_static_heap_blocks_classify_exactly() {
    let image = NativeImage::load();
    // The native owner allocation at 0x00866EE1 is 0x40 bytes.
    let mut owner = vec![0u32; 0x40 / 4];
    let heap = owner.as_mut_ptr() as usize;
    type Construct = unsafe extern "thiscall" fn(usize, usize, *const u8) -> usize;
    type Allocate = unsafe extern "thiscall" fn(usize, usize, usize) -> *mut c_void;
    type Size = unsafe extern "thiscall" fn(usize, *mut c_void, usize) -> usize;
    type Destroy = unsafe extern "thiscall" fn(usize, u32) -> usize;
    let construct: Construct = unsafe { std::mem::transmute(image.address(0xaa7400)) };
    let allocate: Allocate = unsafe { std::mem::transmute(image.address(0xaa7530)) };
    let size: Size = unsafe { std::mem::transmute(image.address(0xaa7780)) };
    let destroy: Destroy = unsafe { std::mem::transmute(image.address(0xaa77e0)) };

    unsafe { construct(heap, 0x10000, c"Static Heap".as_ptr().cast()) };
    assert_eq!(
        unsafe { word(heap) },
        image.address(STATIC_HEAP_VTABLE) as usize
    );
    let first = unsafe { allocate(heap, 12, 0) } as usize;
    let middle = unsafe { allocate(heap, 640, 0) } as usize;
    let last = unsafe { allocate(heap, 8, 0) } as usize;
    assert!(first != 0 && middle != 0 && last != 0);
    // Before this tier, the native classifier ended at Windows-heap validation,
    // which cannot admit an interior of the CRT block backing Static Heap.
    assert_eq!(
        unsafe {
            super::super::heap_validate::native_mode_heap_validated_size(middle as *const c_void)
        },
        usize::MAX
    );

    let (capacity, base, cursor) = unsafe {
        (
            word(heap + CAPACITY_OFFSET),
            word(heap + BASE_OFFSET),
            word(heap + CURSOR_OFFSET),
        )
    };
    let state = |address| {
        classify(base, base + capacity, cursor, address, |header| unsafe {
            word(header)
        })
    };
    for (allocation, requested) in [(first, 12), (middle, 640), (last, 8)] {
        let native_size = unsafe { size(heap, allocation as *mut c_void, 0) };
        assert_eq!(native_size, requested);
        assert_eq!(
            state(allocation),
            AllocationState::Live {
                tier: AllocationTier::VanillaStatic,
                usable_size: native_size,
            }
        );
    }
    assert_eq!(
        state(middle + 4),
        invalid(InvalidAllocationReason::Interior {
            allocation_start: middle,
            offset: 4,
            usable_size: 640,
        })
    );
    assert!(matches!(
        state(middle - HEADER),
        AllocationState::InvalidOwned {
            reason: InvalidAllocationReason::Interior { .. },
            ..
        }
    ));
    assert_eq!(state(cursor), invalid(InvalidAllocationReason::Unissued));

    // A corrupt header that overruns the published cursor is not trusted.
    assert_eq!(
        classify(base, base + capacity, cursor, last, |header| {
            if header == middle - HEADER {
                0x10_0000
            } else {
                unsafe { word(header) }
            }
        }),
        invalid(InvalidAllocationReason::OwnedUnknown)
    );

    unsafe { destroy(heap, 0) };
}
