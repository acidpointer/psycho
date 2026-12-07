//! Copy an authored creature's native starting world on the game thread.
//! The xNVSE lookup owns the form. This module borrows it for one observation
//! and retains no engine pointers or native callback addresses.

use libnvse::{FormType, TESForm, TESObjectCELL};
use libpsycho::os::windows::winapi::is_readable_ptr;

// FNV 1.4.0.525 Creature vtable slot +0x138 uses Actor's starting-location
// getter. It returns this field as a TESWorldSpace or TESObjectCELL pointer.
const ACTOR_STARTING_WORLD_OR_CELL: usize = 0x170;

/// Retrieve origin separately from the reference's current parent cell.
///
/// # Safety
/// The form reference must have been resolved by xNVSE in the current FNV
/// game-loop callback. Only the native creature-reference type is downcast.
pub(super) unsafe fn creature_starting_world(reference: *const TESForm) -> Option<u32> {
    if i32::from(unsafe { (*reference).typeID }) != FormType::kFormType_Creature as i32 {
        return None;
    }
    let slot = reference
        .cast::<u8>()
        .wrapping_add(ACTOR_STARTING_WORLD_OR_CELL)
        .cast::<*const TESForm>();
    if !unsafe { is_readable_ptr(slot.cast(), size_of::<*const TESForm>()) } {
        return None;
    }
    let origin = unsafe { slot.read() };
    if origin.is_null() || !unsafe { is_readable_ptr(origin.cast(), size_of::<TESForm>()) } {
        return None;
    }
    let origin_type = i32::from(unsafe { (*origin).typeID });
    if origin_type == FormType::kFormType_TESWorldSpace as i32 {
        return Some(unsafe { (*origin).refID });
    }
    if origin_type != FormType::kFormType_TESObjectCELL as i32
        || !unsafe { is_readable_ptr(origin.cast(), size_of::<TESObjectCELL>()) }
    {
        return None;
    }
    let world = unsafe { (*origin.cast::<TESObjectCELL>()).worldSpace };
    if world.is_null() || !unsafe { is_readable_ptr(world.cast(), size_of::<TESForm>()) } {
        return None;
    }
    Some(unsafe { (*world)._base.refID })
}
