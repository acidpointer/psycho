//! Carried instances that the native kill leaves unchanged.
//!
//! FNV tags each leveled publication with its recipe ordinal. Capture only
//! solitary, ordinary stacks on the gameplay thread and prove that their
//! recipe cannot be confused with fixed stock, gear, or death grants. Keep
//! all copies on the kill stack and let RemoveItem own persistence.

use crate::loot::manager::MAX_GENERATED_ROWS;
use crate::loot::native::{
    inventory::{FormAddress, entry_for, remove_stock},
    item::counted_item,
    leveled,
};
use crate::loot::native_memory::{at_word, read, word};
use crate::loot::protection::apply_item_loss;
use crate::loot::{Decision, LootConfig, LootItem, LootManager, Opportunity, Slot, StackKind};

use super::super::{FixedSource, StockRecipe, outside_drop};

const EXTRA_COUNT: u8 = 0x24;
const EXTRA_LEVELED_ITEM: u8 = 0x2F;
const GENERATED_STOCK_SLOTS: u32 = 0x4000_0000;

/// Reuse the solitary generated-instance proof for read-only observations.
pub(super) fn origin(entry: usize) -> Option<(u32, u32)> {
    let stack = CarriedStack::read(entry)?;
    Some((stack.ordinal, u32::from(stack.count)))
}

pub(super) struct CarriedStock {
    data: usize,
    rows: [CarriedStack; MAX_GENERATED_ROWS],
    retained: [u16; MAX_GENERATED_ROWS],
    len: usize,
}

impl CarriedStock {
    /// Copy existing instances before the native kill can grant or drop items.
    pub(super) fn capture(data: usize, config: LootConfig) -> Option<Self> {
        let mut node = word(data, 0)? as usize;
        let mut stock = Self {
            data,
            rows: [CarriedStack::default(); MAX_GENERATED_ROWS],
            retained: [0; MAX_GENERATED_ROWS],
            len: 0,
        };
        for _ in 0..MAX_GENERATED_ROWS {
            if node == 0 {
                return (stock.len != 0).then_some(stock);
            }
            let link = read::<8>(node, 0)?;
            let entry = at_word(&link, 0)? as usize;
            node = at_word(&link, 4)? as usize;
            if entry == 0 {
                return (node == 0 && stock.len != 0).then_some(stock);
            }
            if let Some(stack) = CarriedStack::read(entry)
                && stack.count > 1
                && counted_item(stack.form as usize, u32::from(stack.count), config.rates())
                    .is_some_and(|(item, _)| item != LootItem::Thrown)
            {
                stock.rows[stock.len] = stack;
                stock.len += 1;
            }
        }
        (node == 0 && stock.len != 0).then_some(stock)
    }

    /// Select reductions of the copied stacks using the winning recipe.
    pub(super) fn plan(
        &mut self,
        data: usize,
        source: FixedSource,
        config: LootConfig,
        manager: &LootManager,
    ) {
        if data != self.data {
            return;
        }
        let Some(recipe) = StockRecipe::read(source.recipe) else {
            return;
        };
        let mut membership = leveled::Membership::default();
        for (index, stack) in self.rows[..self.len].iter().enumerate() {
            let Some((item, original)) =
                counted_item(stack.form as usize, u32::from(stack.count), config.rates())
            else {
                continue;
            };
            let Some((slot, root)) = recipe
                .rows()
                .enumerate()
                .filter(|(_, row)| row.form_type == leveled::FORM_TYPE)
                .nth(stack.ordinal as usize)
            else {
                continue;
            };
            if root.metadata
                || membership.lacks_form(root.form as usize, stack.form) != Some(false)
                || !recipe.is_distinct(slot, stack.form, &mut membership)
                || (source.death_item != 0
                    && outside_drop(source.death_item, stack.form, &mut membership) != Some(true))
            {
                continue;
            }
            let candidate = Opportunity::Eligible(Slot {
                original,
                alternatives: &[],
                kind: StackKind::Counted,
                minimum_count: 1,
            });
            let policy = apply_item_loss(original.form, config.policy(source.kind, item));
            if let Decision::Retain(retained) = policy.decide(
                candidate,
                manager.key(source.key, GENERATED_STOCK_SLOTS + index as u32),
            ) && retained < u32::from(stack.count)
            {
                self.retained[index] = retained as u16;
            }
        }
    }

    /// Remove a surplus only while the registered owner holds the same stack.
    pub(super) fn apply(&self, current_data: impl Fn() -> Option<usize>) -> bool {
        let mut applied = false;
        for (&stack, &retained) in self.rows[..self.len].iter().zip(&self.retained) {
            if retained == 0 {
                continue;
            }
            if current_data() != Some(self.data) {
                break;
            }
            if !stack.matches(self.data) {
                continue;
            }
            // SAFETY: The registration and exact surviving instance were
            // checked on this thread. Leave its native leveled marker in place.
            if unsafe {
                remove_stock(
                    self.data,
                    FormAddress(stack.form),
                    stack.extra,
                    u32::from(stack.count - retained),
                )
            }
            .is_none()
            {
                break;
            }
            let remaining = CarriedStack {
                count: retained,
                ..stack
            };
            applied |= current_data() == Some(self.data) && remaining.matches(self.data);
        }
        applied
    }
}

#[derive(Clone, Copy, Default, PartialEq)]
struct CarriedStack {
    entry: usize,
    form: u32,
    extra: usize,
    marker: usize,
    ordinal: u32,
    count: u16,
}

impl CarriedStack {
    fn matches(self, data: usize) -> bool {
        entry_for(data, FormAddress(self.form)) == Some(Some(self.entry))
            && Self::read(self.entry) == Some(self)
    }

    fn read(entry: usize) -> Option<Self> {
        let fields = read::<12>(entry, 0)?;
        let extend = read::<8>(at_word(&fields, 0)? as usize, 0)?;
        if at_word(&extend, 4)? != 0 {
            return None;
        }
        let count = u16::try_from(at_word(&fields, 4)?).ok()?;
        if count == 0 || count > i16::MAX as u16 {
            return None;
        }
        let extra = at_word(&extend, 0)? as usize;
        let extras = read::<0x1D>(extra, 0)?;
        let mut node = at_word(&extras, 4)? as usize;
        let mut marker = 0;
        let mut ordinal = 0;
        let mut instance_count = 1;
        let mut presence = [0; 0x15];
        // Exactly one leveled marker and an optional native count. A worn,
        // scripted or otherwise annotated stack can have another owner.
        for _ in 0..2 {
            if node == 0 {
                break;
            }
            let header = read::<12>(node, 0)?;
            let kind = header[4];
            let slot = presence.get_mut(usize::from(kind >> 3))?;
            let bit = 1 << (kind & 7);
            if *slot & bit != 0 {
                return None;
            }
            *slot |= bit;
            match kind {
                EXTRA_COUNT => instance_count = u16::from_le_bytes(read(node, 0x0C)?),
                EXTRA_LEVELED_ITEM => {
                    marker = node;
                    ordinal = word(node, 0x0C)?;
                }
                _ => return None,
            }
            node = at_word(&header, 8)? as usize;
        }
        (node == 0 && marker != 0 && instance_count == count && extras[8..] == presence).then_some(
            Self {
                entry,
                form: at_word(&fields, 8)?,
                extra,
                marker,
                ordinal,
                count,
            },
        )
    }
}
