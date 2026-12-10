//! Saved accounting for ammo offered in ordinary loot menus.
//!
//! A receipt belongs to one native generation. Its remaining counts are
//! private to the observer until menu history is qualified for adaptive use.

use std::collections::HashMap;

use crate::loot::{SourceKey, owners::Remap, wire::Reader};

const SOURCE_LIMIT: usize = 4096;
pub(in crate::loot) const FORM_LIMIT: usize = 32;

/// One independently verified kind of ammo in a native offer.
#[derive(Clone, Copy, Default)]
pub(in crate::loot) struct AmmoRow {
    pub form: u32,
    pub remaining: u32,
}

#[derive(Default)]
pub(in crate::loot) struct MenuHistory {
    offers: HashMap<SourceKey, Vec<AmmoRow>>,
}

impl MenuHistory {
    pub(super) const MAX_BYTES: usize = 2 + SOURCE_LIMIT * (9 + 8 * FORM_LIMIT);

    /// Whether this generation already had an eligible offer.
    pub(in crate::loot) fn observed(&self, source: SourceKey) -> bool {
        self.offers.contains_key(&source)
    }

    /// Keep an offer once, even if its original units have all been taken.
    pub(in crate::loot) fn expose(&mut self, source: SourceKey, rows: &[AmmoRow]) -> bool {
        if rows.is_empty()
            || rows.len() > FORM_LIMIT
            || self.offers.len() >= SOURCE_LIMIT
            || self.offers.contains_key(&source)
            || self.offers.try_reserve(1).is_err()
        {
            return false;
        }
        let mut owned = Vec::new();
        if owned.try_reserve_exact(rows.len()).is_err() {
            return false;
        }
        owned.extend_from_slice(rows);
        owned.sort_unstable_by_key(|row| row.form);
        if !valid_rows(&owned) || owned.iter().any(|row| row.remaining == 0) {
            return false;
        }
        self.offers.insert(source, owned);
        true
    }

    /// Retire the offer only when the native owner advances its generation.
    pub(super) fn refilled(&mut self, source: SourceKey) {
        self.offers.remove(&source);
    }

    /// Stop attributing stock when a rebuild could not advance its generation.
    pub(in crate::loot) fn retire_stock(&mut self, source: SourceKey) {
        if let Some(rows) = self.offers.get_mut(&source) {
            rows.clear();
        }
    }

    /// Whether this particular form still has attributable units.
    pub(in crate::loot) fn can_credit(&self, source: SourceKey, form: u32) -> bool {
        self.offers.get(&source).is_some_and(|rows| {
            rows.binary_search_by_key(&form, |row| row.form)
                .is_ok_and(|index| rows[index].remaining != 0)
        })
    }

    /// Keep seen generations when tracking cannot follow intervening actions.
    pub(super) fn retire_all_stock(&mut self) {
        for rows in self.offers.values_mut() {
            rows.clear();
        }
    }

    /// Mark a form unattributable without reopening the offer.
    pub(in crate::loot) fn invalidate(&mut self, source: SourceKey, form: u32) {
        if let Some(rows) = self.offers.get_mut(&source)
            && let Ok(index) = rows.binary_search_by_key(&form, |row| row.form)
        {
            rows[index].remaining = 0;
        }
    }

    /// Credit the exact debit while the native count agrees with our record.
    /// Any other source change invalidates the remaining provenance.
    pub(in crate::loot) fn transfer(
        &mut self,
        source: SourceKey,
        form: u32,
        before: u32,
        after: u32,
        credit: u32,
    ) -> u32 {
        let Some(rows) = self.offers.get_mut(&source) else {
            return 0;
        };
        let Ok(index) = rows.binary_search_by_key(&form, |row| row.form) else {
            return 0;
        };
        let row = &mut rows[index];
        if row.remaining != before || before.checked_sub(after) != Some(credit) {
            row.remaining = 0;
            return 0;
        }
        row.remaining = after;
        credit
    }

    /// Encode receipts deterministically for the campaign record.
    pub(super) fn save(&self, output: &mut Vec<u8>) {
        output.extend((self.offers.len() as u16).to_le_bytes());
        let mut offers: Vec<_> = self.offers.iter().collect();
        offers.sort_unstable_by_key(|&(&source, _)| source);
        for (&source, rows) in offers {
            output.extend(source.packed().to_le_bytes());
            output.push(rows.len() as u8);
            for row in rows {
                output.extend(row.form.to_le_bytes());
                output.extend(row.remaining.to_le_bytes());
            }
        }
    }

    /// Restore authored identities and discard offers with removed ammo forms.
    pub(super) fn load(
        reader: &mut Reader<'_>,
        resolve: &impl Fn(u32) -> Remap,
        is_current: impl Fn(SourceKey) -> bool,
    ) -> Option<Self> {
        let count = usize::from(reader.u16()?);
        if count > SOURCE_LIMIT || reader.0.len() < count * 9 {
            return None;
        }
        let mut offers = HashMap::new();
        offers.try_reserve(count).ok()?;
        let mut previous = None;
        for _ in 0..count {
            let saved = SourceKey::from_packed(reader.u64()?)?;
            if saved.generation() >= u32::MAX - 1 || previous.is_some_and(|key| key >= saved) {
                return None;
            }
            previous = Some(saved);
            let source = saved.remap(resolve)?;
            if source.is_some_and(|source| !is_current(source)) {
                return None;
            }
            let count = usize::from(reader.u8()?);
            if count > FORM_LIMIT || reader.0.len() < count * 8 {
                return None;
            }
            let mut rows = Vec::new();
            rows.try_reserve_exact(count).ok()?;
            let mut previous_form = 0;
            for _ in 0..count {
                let form = reader.u32()?;
                let remaining = reader.u32()?;
                if form <= previous_form || form >> 24 == 0xFF || remaining > i16::MAX as u32 {
                    return None;
                }
                previous_form = form;
                if source.is_some() {
                    let form = match resolve(form) {
                        Remap::Live(id) => id,
                        Remap::Removed => continue,
                        Remap::Unresolved | Remap::LegacyUnresolved => return None,
                    };
                    rows.push(AmmoRow { form, remaining });
                }
            }
            rows.sort_unstable_by_key(|row| row.form);
            if !valid_rows(&rows) {
                return None;
            }
            // Keep a receipt after its last form is removed so reordering
            // or overriding that source cannot create a second exposure.
            if let Some(source) = source
                && offers.insert(source, rows).is_some()
            {
                return None;
            }
        }
        Some(Self { offers })
    }
}

fn valid_rows(rows: &[AmmoRow]) -> bool {
    rows.iter()
        .all(|row| row.form != 0 && row.form >> 24 != 0xFF && row.remaining <= i16::MAX as u32)
        && rows.windows(2).all(|pair| pair[0].form < pair[1].form)
}
