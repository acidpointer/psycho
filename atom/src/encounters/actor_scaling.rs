//! Own the native actor base for a scaled ATOM encounter. The authored
//! template link identifies the local source without inheriting its level.
//! The co-save reconstructs each base before the game loads its reference.

use libnvse::{
    FormType, TESActorBase, TESActorBaseData_kFlags_Essential, TESActorBaseData_kFlags_PCLevelMult,
    TESActorBaseData_kFlags_Respawn, TESForm, TESForm_kFormFlags_QuestItem,
};

use super::native::{
    ACTOR_TEMPLATE_FIELDS, ACTOR_TEMPLATE_RESOLVED, checked, is_authored, lookup, matches_code,
    protected_creature, resolved_actor_template,
};

const CREATE_FORM: usize = 0x0046_5110;
const ADD_FORM: usize = 0x0046_03B0;
const SET_FORM_ID: usize = 0x0048_5C10;
const ADD_CREATED_BASE: usize = 0x0086_1780;
const DESTROY_CREATED_NODE: usize = 0x0047_02F0;
const DATA_HANDLER: usize = 0x011C_3F2C;
const SAVE_LOAD_GAME: *mut u8 = 0x011D_E45C as *mut u8;
const CREATED_BASES: usize = 0x2C;
const NPC_VTABLE: usize = 0x0104_A2F4;
const CREATURE_VTABLE: usize = 0x0104_8F5C;
const COPY_SLOT: usize = 0x108 / 4;
const DESTROY_SLOT: usize = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct CreatedNode {
    id: u32,
    next: *mut Self,
}

/// Fallout's allocator and three-byte save reference reserve bit 23.
pub(super) fn is_private_id(id: u32) -> bool {
    (0xff00_0800..0xff7f_ffff).contains(&id)
}

/// Return the first mismatched engine entry or actor vtable slot.
pub(super) fn incompatible_entry() -> Option<usize> {
    let entries = [
        (
            CREATE_FORM,
            &[0x55, 0x8b, 0xec, 0x6a, 0xff, 0x68, 0x6f, 0xe4, 0xee, 0][..],
        ),
        (ADD_FORM, &[0x55, 0x8b, 0xec, 0x81, 0xec, 0, 1, 0, 0]),
        (
            SET_FORM_ID,
            &[0x55, 0x8b, 0xec, 0x6a, 0xff, 0x68, 0x98, 0xb2, 0xf0, 0],
        ),
        (
            ADD_CREATED_BASE,
            &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x0c, 0x89, 0x4d, 0xf4],
        ),
        (
            DESTROY_CREATED_NODE,
            &[
                0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x4d, 0xfc, 0xe8, 0xb1, 0xfc, 0xff,
                0xff,
            ],
        ),
        (
            0x0060_35E0,
            &[0x55, 0x8b, 0xec, 0x83, 0xec, 8, 0x89, 0x4d, 0xf8],
        ),
        (
            0x005F_9820,
            &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x18, 0x89, 0x4d, 0xec],
        ),
        (0x0060_1370, &[0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc]),
        (0x005F_75B0, &[0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc]),
    ];
    if let Some((address, _)) = entries
        .into_iter()
        .find(|&(address, bytes)| !matches_code(address, bytes))
    {
        return Some(address);
    }
    [
        (NPC_VTABLE + COPY_SLOT * 4, 0x0060_35E0),
        (NPC_VTABLE + DESTROY_SLOT * 4, 0x0060_1370),
        (CREATURE_VTABLE + COPY_SLOT * 4, 0x005F_9820),
        (CREATURE_VTABLE + DESTROY_SLOT * 4, 0x005F_75B0),
    ]
    .into_iter()
    .find(|&(slot, address)| unsafe { checked(slot as *const usize) != Some(&address) })
    .map(|(slot, _)| slot)
}

/// Identify a concrete actor base before accessing its native layout.
fn actor_kind(form: *const TESForm) -> Option<FormType> {
    let header = unsafe { checked(form) }?;
    let kind = match i32::from(header.typeID) {
        kind if kind == FormType::kFormType_TESNPC as i32 => Some(FormType::kFormType_TESNPC),
        kind if kind == FormType::kFormType_TESCreature as i32 => {
            Some(FormType::kFormType_TESCreature)
        }
        _ => None,
    }?;
    (unsafe { *form.cast::<*const usize>() } == base_vtable(kind)).then_some(kind)
}

fn source(id: u32) -> Result<(*const TESForm, FormType), &'static str> {
    if !is_authored(id) {
        return Err("not_authored");
    }
    let pointer = unsafe { lookup(id) };
    let form = unsafe { checked(pointer) }.ok_or("missing_base")?;
    let kind = actor_kind(pointer).ok_or("actor_type")?;
    let base = unsafe { checked(pointer.cast::<TESActorBase>()) }.ok_or("missing_actor_data")?;
    let flags = base.baseData.flags;
    if form.refID != id
        || form.flags & TESForm_kFormFlags_QuestItem as u32 != 0
        || flags & TESActorBaseData_kFlags_Essential as u32 != 0
        || protected_creature(kind, flags)
        || !base.scriptable.script.is_null()
    {
        return Err("protected_actor");
    }
    if !resolved_actor_template(base, kind) {
        return Err("unresolved_template");
    }
    Ok((pointer, kind))
}

/// Explain why a locally admitted base cannot be copied at a higher level.
pub(super) fn source_rejection(id: u32) -> Option<&'static str> {
    source(id).err()
}

unsafe fn registered(id: u32) -> Option<bool> {
    unsafe { find_created(SAVE_LOAD_GAME.add(CREATED_BASES).cast(), id) }
        .map(|(_, node)| !node.is_null())
}

// A null match means absent. Invalid list structure leaves the result unknown.
unsafe fn find_created(
    head: *mut CreatedNode,
    id: u32,
) -> Option<(*mut CreatedNode, *mut CreatedNode)> {
    let mut previous = std::ptr::null_mut();
    let mut current = head;
    for _ in 0..=0x007f_ffff {
        let node = unsafe { checked(current) }?;
        if node.next == current || node.next == head {
            return None;
        }
        if node.id == id {
            return Some((previous, current));
        }
        if node.next.is_null() {
            return Some((current, node.next));
        }
        previous = current;
        current = node.next;
    }
    None
}

// The save owner embeds the head and allocates its successors on the form
// heap. Detach only the matching node. The deleting destructor would also
// destroy a linked successor, so clear the detached node's link first.
unsafe fn unlink_created(head: *mut CreatedNode, id: u32) -> Option<*mut CreatedNode> {
    let (previous, current) = unsafe { find_created(head, id) }?;
    let node = *unsafe { checked(current) }?;
    unsafe {
        if previous.is_null() {
            if node.next.is_null() {
                (*head).id = 0;
                return Some(node.next);
            }
            let successor = *checked(node.next)?;
            if successor.next == head || successor.next == node.next {
                return None;
            }
            head.write(successor);
            (*node.next).next = std::ptr::null_mut();
            return Some(node.next);
        }
        (*previous).next = node.next;
        (*current).next = std::ptr::null_mut();
        Some(current)
    }
}

fn base_vtable(kind: FormType) -> *const usize {
    if kind == FormType::kFormType_TESNPC {
        NPC_VTABLE as *const usize
    } else {
        CREATURE_VTABLE as *const usize
    }
}

unsafe fn destroy(form: *mut TESForm, kind: FormType) {
    let destroy: unsafe extern "thiscall" fn(*mut TESForm, u32) -> *mut TESForm =
        unsafe { std::mem::transmute(*base_vtable(kind).add(DESTROY_SLOT)) };
    unsafe { destroy(form, 1) };
}

/// Register a fresh, fixed-level NPC or creature with the native save owner.
/// The caller owns the returned base until native placement returns an actor.
pub(super) fn create(source: u32, level: i16) -> Option<u32> {
    clone_base(source, level, None)
}

/// Publish the exact base ID referred to by the `.fos` before actor loading.
/// A collision belongs to the engine. An existing matching copy can be reused.
pub(super) fn restore(id: u32, source: u32, level: i16) -> bool {
    if !is_private_id(id) || level <= 0 || incompatible_entry().is_some() {
        return false;
    }
    let form = unsafe { lookup(id) };
    if form.is_null() {
        return clone_base(source, level, Some(id)) == Some(id);
    }
    matches_copy(id, source, level) && unsafe { registered(id) } == Some(true)
}

/// Compare the current registered form's provenance and fixed level.
pub(super) fn matches_copy(id: u32, source: u32, level: i16) -> bool {
    copy_instance(id, source, level).is_some()
}

/// Capture a private base's current native registration for deferred cleanup.
pub(super) fn copy_instance(id: u32, source: u32, level: i16) -> Option<usize> {
    let form = unsafe { lookup(id) };
    (matches_source(form, id, source)
        && unsafe { (*form.cast::<TESActorBase>()).baseData.level == level })
    .then_some(form as usize)
}

fn clone_base(source_id: u32, level: i16, saved_id: Option<u32>) -> Option<u32> {
    let (authored, kind) = source(source_id).ok()?;
    if level <= 0 || incompatible_entry().is_some() {
        return None;
    }
    unsafe {
        let &handler = checked(DATA_HANDLER as *const *mut u8)?;
        if handler.is_null() {
            return None;
        }
        let create: unsafe extern "C" fn(u32) -> *mut TESForm = std::mem::transmute(CREATE_FORM);
        let form = create(kind as u32);
        if actor_kind(form)? != kind {
            return None;
        }
        let allocated_id = (*form).refID;
        if allocated_id != 0
            && (!is_private_id(allocated_id)
                || lookup(allocated_id) != form
                || registered(allocated_id) != Some(false))
        {
            return None;
        }
        let id = saved_id.unwrap_or(allocated_id);
        if id == 0 {
            destroy(form, kind);
            return None;
        }
        if id != allocated_id {
            if !lookup(id).is_null() || registered(id) != Some(false) {
                destroy(form, kind);
                return None;
            }
            // Do not recycle the intermediate ID into the incoming save.
            let set_id: unsafe extern "thiscall" fn(*mut TESForm, u32, bool) =
                std::mem::transmute(SET_FORM_ID);
            set_id(form, id, false);
        }
        if (*form).refID != id || lookup(id) != form {
            return None;
        }
        let copy: unsafe extern "thiscall" fn(*mut TESForm, *const TESForm) =
            std::mem::transmute(*base_vtable(kind).add(COPY_SLOT));
        copy(form, authored);
        if (*form).refID != id || lookup(id) != form {
            return None;
        }
        let base = &mut *form.cast::<TESActorBase>();
        // CopyFrom does not copy OBND. Read the source bounds before the
        // new actor can be passed to movement, collision, or save code.
        base._base._base.bounds = (*authored.cast::<TESActorBase>())._base._base.bounds;
        base.baseData.flags &=
            !(TESActorBaseData_kFlags_PCLevelMult as u32 | TESActorBaseData_kFlags_Respawn as u32);
        base.baseData.level = level;
        base.baseData.templateFlags = ACTOR_TEMPLATE_RESOLVED;
        base.baseData.templateActor = authored.cast_mut();

        let add: unsafe extern "thiscall" fn(*mut u8, *mut TESForm) -> u8 =
            std::mem::transmute(ADD_FORM);
        if add(handler, form) == 0 {
            destroy(form, kind);
            return None;
        }
        let register: unsafe extern "thiscall" fn(*mut u8, *mut TESForm) =
            std::mem::transmute(ADD_CREATED_BASE);
        register(SAVE_LOAD_GAME, form);
        match registered(id) {
            Some(true) => Some(id),
            Some(false) => {
                destroy(form, kind);
                None
            }
            None => None,
        }
    }
}

/// Check the concrete TPLT origin without assuming a saved dynamic ID is ours.
pub(super) fn matches_source(form: *const TESForm, id: u32, source: u32) -> bool {
    unsafe {
        let Some(header) = checked(form) else {
            return false;
        };
        let authored = lookup(source);
        if !is_private_id(id) || header.refID != id || !is_authored(source) {
            return false;
        }
        let Some(kind) = actor_kind(form) else {
            return false;
        };
        if actor_kind(authored) != Some(kind) {
            return false;
        }
        let Some(base) = checked(form.cast::<TESActorBase>()) else {
            return false;
        };
        base.baseData.templateActor == authored.cast_mut()
            && base.baseData.templateFlags & ACTOR_TEMPLATE_FIELDS == 0
            && base.baseData.flags & TESActorBaseData_kFlags_PCLevelMult as u32 == 0
    }
}

/// Remove a copy after its only owned reference is gone, or publication failed.
/// TPLT, fixed level and the created-form list jointly identify the saved copy.
pub(super) fn release(id: u32, source: u32, level: i16) -> bool {
    if !is_private_id(id) || incompatible_entry().is_some() {
        return false;
    }
    unsafe {
        let form = lookup(id).cast_mut();
        if form.is_null() {
            return true;
        }
        if !matches_source(form, id, source)
            || (*form.cast::<TESActorBase>()).baseData.level != level
        {
            return false;
        }
        let Some(kind) = actor_kind(form) else {
            return false;
        };
        // Use the verified created-ID list layout and its node destructor.
        // The generic list-removal entry has other owners in the engine.
        let Some(detached) = unlink_created(SAVE_LOAD_GAME.add(CREATED_BASES).cast(), id) else {
            return false;
        };
        if !detached.is_null() {
            let free: unsafe extern "thiscall" fn(*mut CreatedNode, u32) -> *mut CreatedNode =
                std::mem::transmute(DESTROY_CREATED_NODE);
            free(detached, 1);
        }
        if registered(id) != Some(false) {
            return false;
        }
        destroy(form, kind);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;

    #[test]
    fn created_base_removal_preserves_the_embedded_head_and_other_ids() {
        let mut last = CreatedNode {
            id: 0xff00_0802,
            next: null_mut(),
        };
        let mut middle = CreatedNode {
            id: 0xff00_0801,
            next: &raw mut last,
        };
        let mut head = CreatedNode {
            id: 0xff00_0800,
            next: &raw mut middle,
        };
        let list = &raw mut head;

        assert_eq!(
            unsafe { find_created(list, head.id) },
            Some((null_mut(), list))
        );
        assert_eq!(
            unsafe { find_created(list, middle.id) },
            Some((list, &raw mut middle))
        );
        assert_eq!(
            unsafe { unlink_created(list, middle.id) },
            Some(&raw mut middle)
        );
        assert_eq!(head.next, &raw mut last);
        assert!(middle.next.is_null());
        assert_eq!(unsafe { unlink_created(list, middle.id) }, None);
        assert_eq!(
            unsafe { find_created(list, middle.id) },
            Some((&raw mut last, null_mut()))
        );

        assert_eq!(
            unsafe { unlink_created(list, head.id) },
            Some(&raw mut last)
        );
        assert_eq!(head.id, last.id);
        assert!(last.next.is_null());

        assert_eq!(unsafe { unlink_created(list, head.id) }, Some(null_mut()));
        assert_eq!(head.id, 0);
        assert!(head.next.is_null());
    }
}
