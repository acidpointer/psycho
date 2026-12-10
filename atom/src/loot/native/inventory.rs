//! InventoryChanges::Data checks and the shared native removal boundary.

use std::ffi::c_void;

use libpsycho::os::windows::winapi::virtual_query;

use crate::loot::native_memory::{at_word, read, word};

const REMOVE_ITEM_SLOT: usize = 0x17C;
const REMOVE_ITEM: u32 = 0x0057_50A0;
const LOOKUP_FORM: usize = 0x0048_39C0;

/// The live TESForm address carried by an inventory entry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct FormAddress(pub(super) u32);

/// Look up the currently registered form on the gameplay thread.
pub(super) fn registered_form(id: u32) -> usize {
    type Lookup = unsafe extern "C" fn(u32) -> *const c_void;
    // SAFETY: The supported engine's cdecl lookup uses a complete FormID.
    let lookup: Lookup = unsafe { std::mem::transmute(LOOKUP_FORM) };
    unsafe { lookup(id) as usize }
}

type RemoveItem = unsafe extern "thiscall" fn(
    *mut c_void,
    *const c_void,
    *mut c_void,
    u32,
    u32,
    u32,
    *mut c_void,
    u32,
    u32,
    u32,
    u32,
) -> *mut c_void;

/// Inspect a live reference's inventory without constructing missing data.
///
/// # Safety
/// The native caller owns this reference through the lookup on its game thread.
pub(super) unsafe fn existing_data(owner: usize) -> Option<usize> {
    type GetData = unsafe extern "thiscall" fn(*const c_void) -> *const c_void;
    // SAFETY: This supported native lookup takes the receiver's BaseExtraList.
    let get_data: GetData = unsafe { std::mem::transmute(0x0041_8520usize) };
    let data = unsafe { get_data(owner.checked_add(0x44)? as *const c_void) } as usize;
    (word(data, 4)? as usize == owner).then_some(data)
}

/// Confirm that a native publisher has no prior entry for this form.
pub(super) fn lacks_entry(data: usize, form: FormAddress) -> bool {
    // Mutation admission still requires the publisher's native list object.
    word(data, 0).and_then(|list| entry_in_list(list as usize, form)) == Some(None)
}

/// Read the persisted signed delta for a verified form in an active inventory.
pub(super) fn signed_delta(data: usize, form: FormAddress) -> Option<i32> {
    Some(word(entry_for(data, form)??, 4)? as i32)
}

/// Read a verified delta, including the zero of an absent inventory entry.
pub(super) fn delta_or_empty(data: usize, form: FormAddress) -> Option<i32> {
    match entry_for(data, form)? {
        Some(entry) => Some(word(entry, 4)? as i32),
        None => Some(0),
    }
}

/// Check that an observed owner uses the verified native removal virtual.
pub(super) fn uses_native_removal(owner: usize) -> bool {
    word(owner, 0).and_then(|vtable| word(vtable as usize, REMOVE_ITEM_SLOT)) == Some(REMOVE_ITEM)
}

/// Find an existing entry without consulting or initializing base stock.
pub(super) fn entry_for(data: usize, form: FormAddress) -> Option<Option<usize>> {
    match word(data, 0)? {
        0 => Some(None),
        list => entry_in_list(list as usize, form),
    }
}

fn entry_in_list(mut node: usize, form: FormAddress) -> Option<Option<usize>> {
    // Beyond this bound, allow the native publisher to own any merge.
    for _ in 0..2048 {
        let link = read::<8>(node, 0)?;
        let entry = at_word(&link, 0)? as usize;
        let next = at_word(&link, 4)? as usize;
        if entry == 0 {
            return (next == 0).then_some(None);
        }
        if word(entry, 8)? == form.0 {
            return Some(Some(entry));
        }
        if next == 0 {
            return Some(None);
        }
        node = next;
    }
    None
}

/// Remove proved stock through the no-destination RemoveItem virtual.
///
/// # Safety
/// The caller owns the current inventory on the gameplay thread. `form`
/// identifies available stock. A nonzero `extra` must be its exact live stack.
pub(super) unsafe fn remove_stock(
    data: usize,
    form: FormAddress,
    extra: usize,
    units: u32,
) -> Option<()> {
    let owner = word(data, 4)? as usize;
    let address = word(word(owner, 0)? as usize, REMOVE_ITEM_SLOT)?;
    if (extra != 0 && address != REMOVE_ITEM)
        || !virtual_query(address as *mut c_void).is_ok_and(|info| info.is_executable())
    {
        return None;
    }
    // SAFETY: The caller proves the entry and receiver. The native command
    // establishes this slot's ABI. Instance removals require its exact owner.
    let remove = unsafe { std::mem::transmute::<usize, RemoveItem>(address as usize) };
    unsafe {
        remove(
            owner as *mut c_void,
            form.0 as *const c_void,
            extra as *mut c_void,
            units,
            0,
            0,
            std::ptr::null_mut(),
            0,
            0,
            1,
            0,
        );
    }
    Some(())
}
