//! Guarded copies at loot's native boundaries. No native pointer is retained.

use std::ffi::c_void;

use libpsycho::os::windows::{guarded_memory::read_current_process_memory, winapi::virtual_query};

/// Copy one complete native range after checking its base and offset.
pub(super) fn read<const N: usize>(base: usize, offset: usize) -> Option<[u8; N]> {
    if base == 0 {
        return None;
    }
    let mut bytes = [0; N];
    read_current_process_memory(base.checked_add(offset)?, &mut bytes).ok()?;
    Some(bytes)
}

/// Read one native 32-bit field.
pub(super) fn word(base: usize, offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(read(base, offset)?))
}

/// Decode one 32-bit field from an already copied range.
pub(super) fn at_word(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        *bytes.get(offset..)?.first_chunk::<4>()?,
    ))
}

/// Read the current target of a native x86 direct call.
pub(super) fn direct_call_target(address: usize) -> Option<usize> {
    let instruction = read::<5>(address, 0)?;
    if instruction[0] != 0xE8 {
        return None;
    }
    Some((address + instruction.len()).wrapping_add(at_word(&instruction, 1)? as usize))
}

/// Inspect one extra-data presence bit in a guarded copy of the native mask.
pub(super) fn has_extra(presence: &[u8], kind: u8) -> bool {
    presence
        .get(usize::from(kind >> 3))
        .is_some_and(|byte| byte & (1 << (kind & 7)) != 0)
}

/// Check alignment and backing memory before an adapter writes a native word.
pub(super) fn writable(address: usize, bytes: usize) -> bool {
    address.is_multiple_of(align_of::<u32>())
        && virtual_query(address as *mut c_void)
            .is_ok_and(|info| info.is_writable() && info.contains_range(address, bytes))
}
