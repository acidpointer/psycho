//! Stock from winning recipes at native full resets and completed deaths.
//!
//! A plain authored stack must have no instance data and no other possible
//! native origin. Each adapter owns admission and the inventory lifetime.
//! FNV owns removals and save deltas. Planning uses bounded scratch storage.

mod death;
mod initial;
mod reset;

use crate::loot::manager::MAX_GENERATED_ROWS;
use crate::loot::native_memory::{at_word, read, word};
use crate::loot::protection::apply_item_loss;
use crate::loot::{
    Decision, LootConfig, LootManager, LootSource, Opportunity, Slot, SourceKey, StackKind,
};

use super::inventory::{FormAddress, entry_for, lacks_entry, remove_stock, signed_delta};
use super::item::counted_item;
use super::leveled;

// Fixed stock has no leveled root ordinal. Use its own slot range.
const FIXED_STOCK_SLOTS: u32 = 0x8000_0000;

/// Install the inventory observers and stock adapters during DeferredInit.
pub(super) fn install() {
    initial::install();
    match reset::install() {
        Ok(()) => {
            log::info!(target: "LOOT", "Full container resets can start a new loot roll and reduce fixed stock.")
        }
        Err(error) => {
            log::warn!(target: "LOOT", "ATOM cannot verify container refills. Native fixed stock stays in place. {error}")
        }
    }
    match death::install_hook() {
        Ok(()) => {
            log::info!(target: "LOOT", "Ready to reduce eligible carried supplies after combat deaths.")
        }
        Err(error) => {
            log::warn!(target: "LOOT", "ATOM cannot reduce carried supplies after combat deaths. {error}")
        }
    }
}

/// Clear observations after a load or a settings change.
pub(super) fn reset_progress() {
    initial::reset_progress();
    reset::reset_progress();
    death::reset_progress();
}

/// Report native confirmation at save, outside inventory processing.
pub(super) fn report_progress() -> bool {
    let initial = initial::report_progress();
    let reset = reset::report_progress();
    let death = death::report_progress();
    initial || reset || death
}

#[derive(Clone, Copy, PartialEq)]
struct FixedSource {
    key: SourceKey,
    kind: LootSource,
    recipe: usize,
    death_item: u32,
}

/// Read-only ammo provenance from the same winning stock used by reductions.
pub(super) struct MenuStock {
    recipe: StockRecipe,
    death_item: u32,
}

impl MenuStock {
    /// Admit ordinary containers and authored dead actors on the gameplay thread.
    pub(super) fn read(data: usize) -> Option<Self> {
        let source = super::container::fixed_reset_source(data)
            .or_else(|| super::container::placed_corpse_source(data))
            .map(|(key, kind, recipe)| FixedSource {
                key,
                kind,
                recipe,
                death_item: 0,
            })
            .or_else(|| death::menu_source(word(data, 4)? as usize))?;
        Some(Self {
            recipe: StockRecipe::read(source.recipe)?,
            death_item: source.death_item,
        })
    }

    /// Return the current quantity and signed delta of unmixed original stock.
    pub(super) fn ammo(&self, data: usize, form: FormAddress) -> Option<(u32, i32)> {
        let entry = entry_for(data, form)?;
        let delta = entry.map_or(Some(0), |entry| word(entry, 4).map(|delta| delta as i32))?;
        let mut membership = leveled::Membership::default();
        if self.death_item != 0
            && outside_drop(self.death_item, form.0, &mut membership) != Some(true)
        {
            return None;
        }
        if let Some((slot, row)) = self
            .recipe
            .rows()
            .enumerate()
            .find(|(_, row)| row.form == form.0)
        {
            if row.metadata
                || delta > 0
                || !self.recipe.is_distinct(slot, form.0, &mut membership)
                || entry.is_some_and(|entry| word(entry, 0) != Some(0))
            {
                return None;
            }
            return Some((row.count.checked_add_signed(delta)?, delta));
        }
        let (ordinal, count) = death::generated_origin(entry?)?;
        let (slot, root) = self
            .recipe
            .rows()
            .enumerate()
            .filter(|(_, row)| row.form_type == leveled::FORM_TYPE)
            .nth(ordinal as usize)?;
        if root.metadata
            || membership.lacks_form(root.form as usize, form.0) != Some(false)
            || !self.recipe.is_distinct(slot, form.0, &mut membership)
        {
            return None;
        }
        Some((count, delta))
    }
}

fn plan(
    data: usize,
    source: FixedSource,
    config: LootConfig,
    manager: &LootManager,
) -> Option<Removals> {
    let rates = config.rates();
    if ![
        rates.ammo_loss,
        rates.aid_loss,
        rates.misc_loss,
        rates.thrown_loss,
    ]
    .into_iter()
    .any(|rate| rate.get() != 0)
        || (source.kind == (LootSource::Container { locked: true })
            && rates.locked_factor.get() == 0)
    {
        return None;
    }

    let stock = StockRecipe::read(source.recipe)?;
    let mut removals = Removals::default();
    let mut membership = leveled::Membership::default();
    for (slot, row) in stock.rows().enumerate() {
        if row.metadata || leveled::is_list(row.form_type) {
            continue;
        }
        let Some((item, stack)) = counted_item(row.form as usize, row.count, rates) else {
            continue;
        };
        if !lacks_entry(data, FormAddress(row.form))
            || !stock.is_distinct(slot, row.form, &mut membership)
            || (source.death_item != 0
                && outside_drop(source.death_item, row.form, &mut membership) != Some(true))
        {
            continue;
        }
        let candidate = Opportunity::Eligible(Slot {
            original: stack,
            alternatives: &[],
            kind: StackKind::Counted,
            minimum_count: 0,
        });
        let policy = apply_item_loss(stack.form, config.policy(source.kind, item));
        if let Decision::Retain(retained) = policy.decide(
            candidate,
            manager.key(source.key, FIXED_STOCK_SLOTS + slot as u32),
        ) && retained < row.count
        {
            removals.push(row.form, row.count - retained);
        }
    }
    Some(removals)
}

fn outside_drop(form: u32, target: u32, membership: &mut leveled::Membership) -> Option<bool> {
    if form == target {
        return Some(false);
    }
    match read::<1>(form as usize, 4)?[0] {
        leveled::FORM_TYPE => membership.lacks_form(form as usize, target),
        0x55 => None, // An authored death item can be a BGSListForm.
        kind if leveled::is_list(kind) => None,
        _ => Some(true),
    }
}

#[derive(Clone, Copy, Default)]
struct StockRow {
    count: u32,
    form: u32,
    metadata: bool,
    form_type: u8,
}

struct StockRecipe {
    rows: [StockRow; MAX_GENERATED_ROWS],
    len: usize,
}

impl StockRecipe {
    fn read(mut node: usize) -> Option<Self> {
        let mut recipe = Self {
            rows: [StockRow::default(); MAX_GENERATED_ROWS],
            len: 0,
        };
        for slot in 0..MAX_GENERATED_ROWS {
            let link = read::<8>(node, 0)?;
            let row = read::<12>(at_word(&link, 0)? as usize, 0)?;
            let form = at_word(&row, 4)?;
            let count = at_word(&row, 0)?;
            if !(1..=i16::MAX as u32).contains(&count) {
                return None;
            }
            recipe.rows[slot] = StockRow {
                count,
                form,
                metadata: at_word(&row, 8)? != 0,
                form_type: read::<1>(form as usize, 4)?[0],
            };
            recipe.len += 1;
            node = at_word(&link, 4)? as usize;
            if node == 0 {
                return Some(recipe);
            }
        }
        None
    }

    fn rows(&self) -> impl Iterator<Item = StockRow> + '_ {
        self.rows[..self.len].iter().copied()
    }

    fn is_distinct(&self, slot: usize, form: u32, membership: &mut leveled::Membership) -> bool {
        self.rows().enumerate().all(|(index, row)| {
            index == slot
                || (row.form != form
                    && (!leveled::is_list(row.form_type)
                        || outside_drop(row.form, form, membership) == Some(true)))
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Removal {
    form: u32,
    units: u32,
}

struct Removals {
    rows: [Removal; MAX_GENERATED_ROWS],
    len: usize,
}

impl Default for Removals {
    fn default() -> Self {
        Self {
            rows: [Removal::default(); MAX_GENERATED_ROWS],
            len: 0,
        }
    }
}

impl Removals {
    fn push(&mut self, form: u32, units: u32) {
        if let Some(row) = self.rows.get_mut(self.len) {
            *row = Removal { form, units };
            self.len += 1;
        }
    }

    fn apply(&self, data: usize, current_data: impl Fn() -> Option<usize>) -> bool {
        let mut applied = false;
        for row in &self.rows[..self.len] {
            if current_data() != Some(data) {
                break;
            }
            if !lacks_entry(data, FormAddress(row.form)) {
                continue;
            }
            // SAFETY: The adapter confirms the inventory still belongs to its
            // admitted reference. The separate authored row has no instance
            // delta and supplies the entire requested count.
            if unsafe { remove_stock(data, FormAddress(row.form), 0, row.units) }.is_none() {
                break;
            }
            applied |= current_data() == Some(data)
                && signed_delta(data, FormAddress(row.form)) == Some(-(row.units as i32));
        }
        applied
    }
}
