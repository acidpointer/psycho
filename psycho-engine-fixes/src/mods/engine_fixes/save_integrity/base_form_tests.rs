//! Execute the installed base guard between the native GetObjectReference,
//! comparison and SetSkipForm paths in a private copy of the supported PE.
//! The game entry point and world registry are never initialized.

use super::*;
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use libpsycho::os::windows::winapi::{patch_bytes, virtual_release};

// Supply the live CheckInitialData frame at 849DDE, after reading type 5.
// The unused file argument holds the fragment entry. Both native exits and
// the observer exits use the original callee's ret 12 convention.
#[unsafe(naked)]
unsafe extern "stdcall" fn apply(
    entry: *mut c_void,
    record: *mut ChangedRecord,
    expected: u32,
) -> u32 {
    core::arch::naked_asm!(
        "push ebp",
        "mov ebp, esp",
        "sub esp, 0xE4",
        "mov ecx, [ebp + 0xC]",
        "mov eax, [ecx + 0x24]",
        "mov [ebp - 8], eax",
        "mov [ebp - 0x24], eax",
        "mov eax, [ebp + 0x10]",
        "mov [ebp - 0x50], eax",
        "mov dword ptr [ebp - 0x1C], 0x20",
        "mov byte ptr [ebp - 0x59], 0",
        "jmp dword ptr [ebp + 8]",
    );
}

#[test]
#[ignore = "requires the supported FalloutNV.exe fixture"]
fn missing_live_base_skips_recreation_and_preserves_consumed_bytes() {
    let image = NativeImage::load();
    let (_, stub) = unsafe { install_base_form_guard_at(|va| image.address(va) as usize) }.unwrap();
    // Stop at the first instruction of ClearForm preparation or location
    // resolution. EAX still holds the native clear decision at both edges.
    // Leave the rejection arm, byte-count return and second-pass getter intact.
    unsafe {
        let exit = std::slice::from_raw_parts(image.address(0x84A358).cast::<u8>(), 6);
        for edge in [0x849DFE, 0x849E37] {
            patch_bytes(image.address(edge), exit).unwrap();
        }
    }
    type GetSkip = unsafe extern "thiscall" fn(*const ChangedRecord) -> u8;
    type DataSize = unsafe extern "cdecl" fn(u32) -> u32;
    let skip: GetSkip = unsafe { std::mem::transmute(image.address(0x848DD0)) };
    let size: DataSize = unsafe { std::mem::transmute(image.address(0x84E800)) };
    assert_eq!(unsafe { size(5) }, 0x20);

    // Only the engine-owned fields read by this fragment need storage.
    // The reported FF005739 record expected DefaultAshPile1 (0000001B).
    let mut reference = [0usize; 9];
    let base = [0usize, 0, 0, 0x1B];
    let mut record = ChangedRecord {
        buffer: RecordBuffer {
            vtable: image.address(CHANGED_RECORD_VTABLE) as usize,
            data: ptr::null_mut(),
            size: 0,
            cursor: 0,
        },
        form_id: 0xFF005739,
        header: [0; 12],
        payload_size: 0x20,
        live_form: reference.as_mut_ptr().cast(),
        flags: 0x10,
    };
    let entry = image.address(0x849DDE);
    reference[8] = base.as_ptr() as usize;
    assert_eq!(unsafe { apply(entry, &mut record, 0x1B) }, 0);
    assert_eq!(unsafe { apply(entry, &mut record, 0x1C) }, 1);
    assert_eq!(unsafe { skip(&record) }, 0);
    reference[8] = 0;
    let consumed = unsafe { apply(entry, &mut record, 0x1B) };
    unsafe { virtual_release(stub) }.unwrap();
    assert_ne!(unsafe { skip(&record) }, 0);
    assert_eq!(consumed, unsafe { size(5) });
    assert_eq!(record.flags, 0x11);
    assert_eq!(record.live_form, reference.as_mut_ptr().cast());
}
