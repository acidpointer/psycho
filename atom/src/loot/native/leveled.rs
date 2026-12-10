//! Guarded membership checks on winning leveled inventory recipes.
//!
//! This walk answers whether a list can ever publish a concrete form. It
//! inspects every entry without evaluating levels, chance or script state.
//! Unknown, cyclic and oversized recipes do not prove absence.

use std::num::NonZeroU64;

use crate::loot::LootRates;
use crate::loot::native_memory::{at_word, read, word};
use crate::loot::owners::active_files;

use super::item::counted_item;

/// The native TESLevItem form type.
pub(super) const FORM_TYPE: u8 = 0x34;
/// TESLevItem's embedded list of BaseData rows, including the vtable prefix.
pub(super) const ENTRIES: usize = 0x34;
const MAX_DEPTH: u8 = 16;
const MAX_NODES: usize = 256;

/// Form types with a non-null native leveled-component lookup.
pub(super) const fn is_list(form_type: u8) -> bool {
    matches!(form_type, 0x2C | 0x2D | FORM_TYPE | 0x4C)
}

/// Share the traversal budget across one native inventory operation.
pub(super) struct Membership {
    remaining: usize,
}

impl Default for Membership {
    fn default() -> Self {
        Self {
            remaining: MAX_NODES,
        }
    }
}

impl Membership {
    /// Prove that no branch of a winning root can publish the given form.
    pub(super) fn lacks_form(&mut self, root: usize, target: u32) -> Option<bool> {
        excludes(root, target, MAX_DEPTH, &mut self.remaining)
    }
}

fn excludes(root: usize, target: u32, depth: u8, remaining: &mut usize) -> Option<bool> {
    let child_depth = depth.checked_sub(1)?;
    let head = root.checked_add(ENTRIES)?;
    let mut node = head;
    loop {
        *remaining = remaining.checked_sub(1)?;
        let link = read::<8>(node, 0)?;
        let entry = at_word(&link, 0)? as usize;
        let next = at_word(&link, 4)? as usize;
        if entry == 0 {
            return (node == head && next == 0).then_some(true);
        }
        let form = word(entry, 0)?;
        if form == target {
            return Some(false);
        }
        let form_type = read::<1>(form as usize, 4)?[0];
        if is_list(form_type) {
            if form_type != FORM_TYPE {
                return None;
            }
            if !excludes(form as usize, target, child_depth, remaining)? {
                return Some(false);
            }
        }
        if next == 0 {
            return Some(true);
        }
        node = next;
    }
}

/// Fingerprint a bounded plain recipe and the live eligibility of its leaves.
/// No native address or current load-order slot is part of the saved identity.
pub(super) fn recipe_fingerprint(root: usize) -> Option<NonZeroU64> {
    let mut recipe = RecipeFingerprint(0xCBF2_9CE4_8422_2325);
    let mut remaining = MAX_NODES;
    recipe.list(root, MAX_DEPTH, &mut remaining)?;
    NonZeroU64::new(recipe.0)
}

struct RecipeFingerprint(u64);

impl RecipeFingerprint {
    fn append(&mut self, bytes: impl IntoIterator<Item = u8>) {
        for byte in bytes {
            self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0100_0000_01B3);
        }
    }

    fn form(&mut self, header: &[u8; 0x10]) -> Option<()> {
        let id = at_word(header, 0x0C)?;
        let local = id.to_le_bytes();
        let plugin = active_files().get(usize::from(local[3]))?;
        self.append((plugin.len() as u16).to_le_bytes());
        self.append(plugin.iter().map(u8::to_ascii_lowercase));
        self.append([header[4], local[0], local[1], local[2]]);
        Some(())
    }

    fn list(&mut self, list: usize, depth: u8, remaining: &mut usize) -> Option<()> {
        let child_depth = depth.checked_sub(1)?;
        self.form(&read::<0x10>(list, 0)?)?;
        let header = read::<0x14>(list, 0x30)?;
        let chance_none = header[0x0C];
        let flags = header[0x0D];
        if chance_none > 100 || flags & !3 != 0 || at_word(&header, 0x10)? != 0 {
            return None;
        }
        self.append([chance_none, flags]);
        let mut node = list.checked_add(ENTRIES)?;
        loop {
            *remaining = remaining.checked_sub(1)?;
            let link = read::<8>(node, 0)?;
            let entry = read::<12>(at_word(&link, 0)? as usize, 0)?;
            let form = at_word(&entry, 0)? as usize;
            let header = read::<0x10>(form, 0)?;
            let count = i16::from_le_bytes([entry[4], entry[5]]);
            if count <= 0 || at_word(&entry, 8)? != 0 {
                return None;
            }
            self.append([1]);
            self.append(entry[4..8].iter().copied());
            if is_list(header[4]) {
                if header[4] != FORM_TYPE {
                    return None;
                }
                self.list(form, child_depth, remaining)?;
            } else {
                self.form(&header)?;
                // Evaluate live quest, exception and script eligibility
                // independently of the player's current loss settings.
                self.append([u8::from(
                    counted_item(form, count as u32, LootRates::HARDCORE).is_some(),
                )]);
            }
            node = at_word(&link, 4)? as usize;
            if node == 0 {
                self.append([0]);
                return Some(());
            }
        }
    }
}
