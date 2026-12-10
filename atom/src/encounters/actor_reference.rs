//! Place and inspect actor references on the gameplay thread. Only copied
//! identities and positions cross the spawn, save, and load boundaries.

use libnvse::{
    FormType, TESActorBase, TESActorBaseData_kFlags_Essential, TESForm,
    TESForm_kFormFlags_QuestItem,
};
use std::fmt;

use super::native::{
    ACTOR_STARTING_WORLD_OR_CELL, REFERENCE_BASE, REFERENCE_DELETED, REFERENCE_PARENT_CELL,
    actor_name, actor_placement_point, checked, is_authored, lookup, matches_code, world_of,
};
use super::{Anchor, Owned, actor_scaling};

const SAVE_MANAGER: usize = 0x011D_DF38;
const HAS_CHANGE_RECORD: usize = 0x0084_AAD0;

/// The native ID allocator consults this change map even if the form table
/// has no live pointer. An off-grid actor may still be recreated from it.
pub(super) fn has_change_record(id: u32) -> Option<bool> {
    if !matches_code(
        HAS_CHANGE_RECORD,
        &[0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc],
    ) {
        return None;
    }
    unsafe {
        let &manager = checked(SAVE_MANAGER as *const *const usize)?;
        if *checked(manager)? == 0 {
            return None;
        }
        let contains: unsafe extern "thiscall" fn(*const usize, u32) -> u8 =
            std::mem::transmute(HAS_CHANGE_RECORD);
        Some(contains(manager, id) != 0)
    }
}

/// Read the flag set by the native deletion operation from the exact actor.
pub(super) fn marked_deleted(actor: Owned) -> bool {
    let reference = unsafe { lookup(actor.id) };
    let Some(form) = (unsafe { checked(reference) }) else {
        return false;
    };
    form.refID == actor.id
        && form.flags & REFERENCE_DELETED != 0
        && matches!(i32::from(form.typeID), kind if kind == FormType::kFormType_Character as i32 || kind == FormType::kFormType_Creature as i32)
        && unsafe {
            checked(
                reference
                    .cast::<u8>()
                    .add(REFERENCE_BASE)
                    .cast::<*const TESForm>(),
            )
            .is_some_and(|&base| !base.is_null() && base == lookup(actor.base))
        }
}

/// Only discard a base after both the form and any deferred recreation are gone.
pub(super) fn gone(id: u32) -> bool {
    (unsafe { lookup(id).is_null() }) && has_change_record(id) == Some(false)
}

/// Return a game-thread identity for the currently registered actor instance.
/// Only the numeric address is retained. Callers always resolve the ID again.
pub(super) fn instance(id: u32) -> Option<usize> {
    let pointer = unsafe { lookup(id) };
    let form = unsafe { checked(pointer) }?;
    (form.refID == id
        && form.flags & REFERENCE_DELETED == 0
        && matches!(
            i32::from(form.typeID),
            kind if kind == FormType::kFormType_Character as i32
                || kind == FormType::kFormType_Creature as i32
        ))
    .then_some(pointer as usize)
}
use crate::camera::third_person::Vec3;

/// Copy the display name from a just-placed actor's effective base.
pub(super) fn spawned_name(id: u32) -> Option<String> {
    let reference = unsafe { lookup(id) };
    let form = unsafe { checked(reference) }?;
    let base_type = match i32::from(form.typeID) {
        kind if kind == FormType::kFormType_Character as i32 => FormType::kFormType_TESNPC,
        kind if kind == FormType::kFormType_Creature as i32 => FormType::kFormType_TESCreature,
        _ => return None,
    };
    // GetName on a reference uses its live base's TESFullName. Copy the
    // engine string now, without borrowing it across another native call.
    let base = unsafe {
        *checked(
            reference
                .cast::<u8>()
                .add(REFERENCE_BASE)
                .cast::<*const TESForm>(),
        )?
    };
    if i32::from(unsafe { checked(base) }?.typeID) != base_type as i32 {
        return None;
    }
    let bytes = actor_name(unsafe { checked(base.cast::<TESActorBase>()) }?)?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

/// The coordinate placement entry used by vanilla PlaceAtMe. All pointers
/// are acquired immediately before mutation on the regular gameplay tick.
pub(super) fn place_at_point(anchor: Anchor, base: u32) -> Option<Owned> {
    let point = actor_placement_point(anchor)?;
    unsafe {
        let base_ptr = lookup(base);
        let form = checked(base_ptr)?;
        if !matches!(i32::from(form.typeID),
            kind if kind == FormType::kFormType_TESNPC as i32 || kind == FormType::kFormType_TESCreature as i32)
        {
            return None;
        }
        let data = checked(base_ptr.cast::<TESActorBase>())?;
        if form.flags & TESForm_kFormFlags_QuestItem as u32 != 0
            || data.baseData.flags & TESActorBaseData_kFlags_Essential as u32 != 0
            || !data.scriptable.script.is_null()
        {
            return None;
        }
        let &handler = checked(0x011C_3F2C as *const *mut u8)?;
        if handler.is_null() {
            return None;
        }
        let place: unsafe extern "thiscall" fn(
            *mut u8,
            *const TESForm,
            *const Vec3,
            *const Vec3,
            *const TESForm,
            *const TESForm,
            usize,
            usize,
            usize,
        ) -> *const TESForm = std::mem::transmute(0x0046_98A0usize);
        let placed = checked(place(
            handler,
            base_ptr,
            &point,
            &Vec3::default(),
            std::ptr::null(),
            lookup(anchor.world),
            0,
            0,
            0,
        ))?;
        Some(Owned {
            id: placed.refID,
            base,
            source_base: None,
            world: anchor.world,
            point: [point.x, point.y, point.z],
        })
    }
}

/// Identity copied from the same native start record used by both actor types.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct ActorOrigin {
    pub world: u32,
    pub position: [u32; 3],
}

pub(super) fn actor_origin(id: u32) -> Option<ActorOrigin> {
    let pointer = unsafe { lookup(id) };
    let form = unsafe { checked(pointer) }?;
    if form.refID != id
        || !matches!(i32::from(form.typeID),
        kind if kind == FormType::kFormType_Character as i32 || kind == FormType::kFormType_Creature as i32)
    {
        return None;
    }
    let raw = pointer.cast::<u8>();
    let origin = unsafe {
        *checked(
            raw.add(ACTOR_STARTING_WORLD_OR_CELL)
                .cast::<*const TESForm>(),
        )?
    };
    let position = unsafe { *checked(raw.add(0x160).cast::<[u32; 3]>())? };
    if position
        .iter()
        .any(|&coord| !f32::from_bits(coord).is_finite())
    {
        return None;
    }
    let world = unsafe { world_of(origin) }?;
    Some(ActorOrigin { world, position })
}

/// A copied actor pose and the address observed in the same native lookup.
pub(super) struct Pose {
    pub anchor: Anchor,
    pub instance: usize,
    pub base_instance: usize,
}

/// Distinguish unavailable references from occupied IDs and invalid actor data.
#[derive(Clone, Copy)]
pub(super) enum PoseError {
    Unavailable,
    Incomplete(&'static str),
    Detached(usize),
    Conflict { id: u32, kind: u8 },
    Reallocated,
    Deleted,
    Invalid(&'static str),
}

impl fmt::Display for PoseError {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => output.write_str("reference_unavailable"),
            Self::Incomplete(reason) => output.write_str(reason),
            Self::Detached(_) => output.write_str("cell_unavailable"),
            Self::Conflict { id, kind } => {
                write!(
                    output,
                    "reference_conflict actual_ref={id:08X} actual_type={kind:#04X}"
                )
            }
            Self::Reallocated => output.write_str("reference_instance_changed"),
            Self::Deleted => output.write_str("reference_deleted"),
            Self::Invalid(reason) => output.write_str(reason),
        }
    }
}

/// Copy the registered actor's pose without touching its AI.
pub(super) fn saved_pose(actor: Owned) -> Result<Pose, PoseError> {
    let reference = unsafe { lookup(actor.id) };
    let form = unsafe { checked(reference) }.ok_or(PoseError::Unavailable)?;
    if form.refID != actor.id
        || !matches!(i32::from(form.typeID),
        kind if kind == FormType::kFormType_Character as i32 || kind == FormType::kFormType_Creature as i32)
    {
        return Err(PoseError::Conflict {
            id: form.refID,
            kind: form.typeID,
        });
    }
    if form.flags & REFERENCE_DELETED != 0 {
        return Err(PoseError::Deleted);
    }
    unsafe {
        let raw = reference.cast::<u8>();
        let base = checked(raw.add(REFERENCE_BASE).cast::<*const TESForm>())
            .copied()
            .ok_or(PoseError::Incomplete("base_unavailable"))?;
        let header = checked(base).ok_or(PoseError::Incomplete("base_unavailable"))?;
        let expected_type = if form.typeID == FormType::kFormType_Character as u8 {
            FormType::kFormType_TESNPC
        } else {
            FormType::kFormType_TESCreature
        };
        if header.refID != actor.base
            || header.typeID != expected_type as u8
            || lookup(actor.base) != base
            || actor
                .source_base
                .is_some_and(|source| !actor_scaling::matches_source(base, actor.base, source))
        {
            return Err(PoseError::Invalid("base_changed"));
        }
        let cell = checked(raw.add(REFERENCE_PARENT_CELL).cast::<*const TESForm>())
            .and_then(|cell| checked(*cell))
            .filter(|cell| {
                i32::from(cell.typeID) == FormType::kFormType_TESObjectCELL as i32
                    && is_authored(cell.refID)
            })
            .ok_or(PoseError::Detached(reference as usize))?;
        let [x, y, z] = *checked(raw.add(0x30).cast::<[f32; 3]>())
            .ok_or(PoseError::Incomplete("position_unavailable"))?;
        let point = Vec3::new(x, y, z);
        if !point.is_finite() {
            return Err(PoseError::Invalid("invalid_position"));
        }
        Ok(Pose {
            anchor: Anchor {
                id: actor.id,
                cell: cell.refID,
                world: world_of(cell).unwrap_or(0),
                point,
            },
            instance: reference as usize,
            base_instance: base as usize,
        })
    }
}
