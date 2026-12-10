//! Layout and protection checks for concrete native loot items.
//! Each check uses guarded copies and returns facts without keeping pointers.

use std::num::NonZeroU32;

use crate::loot::{LootItem, LootRates, Percent, Stack, is_protected_item};

use super::{DELETED, QUEST_OR_PERSISTENT};
use crate::loot::native_memory::{at_word, read, word};

const FORM_EFFECT: u8 = 0x10;
const FORM_ARMOR: u8 = 0x18;
const FORM_MISC: u8 = 0x1F;
const FORM_WEAPON: u8 = 0x28;
/// The native TESAmmo form type.
pub(super) const FORM_AMMO: u8 = 0x29;
const FORM_AID: u8 = 0x2F;
const FORM_CASINO_CHIPS: u8 = 0x6C;
const FORM_CARAVAN_MONEY: u8 = 0x74;
const NON_PLAYABLE_AMMO: u32 = 0x02;
const PROTECTED_WEAPON_FLAGS: u8 = 0xA8;
const MAX_AID_EFFECTS: usize = 32;

/// Scale the scratch-local authored condition fraction.
pub(super) fn worn_condition(form: usize, condition: f32, rates: LootRates) -> Option<f32> {
    equipment_wear(form, rates)?.0.worn_condition(condition)
}

/// Return the preset's retained rate and the concrete equipment health field.
pub(super) fn equipment_wear(form: usize, rates: LootRates) -> Option<(Percent, usize)> {
    let (header, _) = editable_item(form)?;
    match header[0x04] {
        FORM_ARMOR if word(form, 0x40)? == 0 && read::<1>(form, 0x78)?[0] & 0x40 == 0 => {
            Some((rates.armor_condition, 0x6C))
        }
        FORM_WEAPON
            if word(form, 0x6C)? == 0
                && read::<1>(form, 0xF4)?[0] < 10
                && read::<1>(form, 0x100)?[0] & PROTECTED_WEAPON_FLAGS == 0 =>
        {
            Some((rates.weapon_condition, 0x98))
        }
        _ => None,
    }
}

/// Classify an ordinary item and preserve its units and value.
pub(super) fn counted_item(form: usize, count: u32, rates: LootRates) -> Option<(LootItem, Stack)> {
    let (header, id) = editable_item(form)?;
    let (item, unit_value) = match header[0x04] {
        FORM_AMMO if rates.ammo_loss.get() != 0 => (LootItem::Ammo, ammo_value(form)?),
        FORM_WEAPON
            if rates.thrown_loss.get() != 0
                && word(form, 0x6C)? == 0
                && (10..=13).contains(&read::<1>(form, 0xF4)?[0])
                && read::<1>(form, 0x100)?[0] & PROTECTED_WEAPON_FLAGS == 0 =>
        {
            (LootItem::Thrown, word(form, 0x88)?)
        }
        FORM_MISC if rates.misc_loss.get() != 0 => (LootItem::Misc, misc_supply_value(form, id)?),
        FORM_CASINO_CHIPS | FORM_CARAVAN_MONEY if rates.misc_loss.get() != 0 => {
            // Native chips and money embed TESValueForm at +0x78 and have
            // no script component. Apply the miscellaneous supply rate.
            let value = word(form, 0x7C)?;
            if value >= 100 {
                return None;
            }
            (LootItem::Misc, value)
        }
        FORM_AID if rates.aid_loss.get() != 0 => (LootItem::Aid, ordinary_aid_value(form)?),
        _ => return None,
    };
    let stack = Stack {
        form: id,
        count: NonZeroU32::new(count)?,
        group: id,
        unit_value,
    };
    Some((item, stack))
}

/// Identify playable unscripted ammunition independently of scarcity settings.
pub(super) fn ordinary_ammo(form: usize) -> Option<()> {
    let (header, _) = editable_item(form)?;
    if header[4] != FORM_AMMO {
        return None;
    }
    ammo_value(form)?;
    Some(())
}

fn ammo_value(form: usize) -> Option<u32> {
    if word(form, 0xA0)? != 0 || word(form, 0xAC)? & NON_PLAYABLE_AMMO != 0 {
        return None;
    }
    word(form, 0x7C)
}

/// Read an ordinary aid item's identity and value for same-list substitution.
pub(super) fn aid_candidate(form: usize) -> Option<(NonZeroU32, u32)> {
    let (header, id) = editable_item(form)?;
    if header[4] != FORM_AID {
        return None;
    }
    Some((id, ordinary_aid_value(form)?))
}

fn ordinary_aid_value(form: usize) -> Option<u32> {
    if word(form, 0x8C)? != 0 || !ordinary_aid_effects(form)? {
        return None;
    }
    word(form, 0xB8)
}

fn editable_item(form: usize) -> Option<([u8; 0x18], NonZeroU32)> {
    let header = read::<0x18>(form, 0)?;
    let id = NonZeroU32::new(at_word(&header, 0x0C)?)?;
    let flags = at_word(&header, 0x08)?;
    (flags & (QUEST_OR_PERSISTENT | DELETED) == 0 && !is_protected_item(id.get()))
        .then_some((header, id))
}

fn misc_supply_value(form: usize, id: NonZeroU32) -> Option<u32> {
    let value = word(form, 0x78)?;
    let weight = f32::from_bits(word(form, 0x80)?);
    let expendable = crate::loot::protection::is_low_value_supply(id.get());
    (word(form, 0x6C)? == 0
        && value < 100
        && weight.is_finite()
        && weight >= 0.0
        && (expendable || (value >= 6 && (weight < 3.0 || value as f32 / weight >= 10.0))))
        .then_some(value)
}

fn ordinary_aid_effects(form: usize) -> Option<bool> {
    // EffectItemList at +0x3C contains an embedded tList after its vtable.
    // A linked list that exceeds this bound is outside the supported case.
    let mut node = form.checked_add(0x40)?;
    for _ in 0..MAX_AID_EFFECTS {
        let link = read::<8>(node, 0)?;
        let effect = at_word(&link, 0)? as usize;
        let setting = word(effect, 0x14)? as usize;
        let definition = read::<0x9C>(setting, 0)?;
        if definition[0x04] != FORM_EFFECT || at_word(&definition, 0x98)? == 1 {
            return Some(false);
        }
        node = at_word(&link, 4)? as usize;
        if node == 0 {
            return Some(true);
        }
    }
    None
}
