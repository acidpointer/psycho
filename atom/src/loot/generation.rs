//! Container roll generations started by a verified native full reset.
//!
//! The initial generation is implicit. Only a reset that retired the old
//! inventory data may advance it. Load restores recorded generations before
//! any adapter can use a campaign, and keeps unresolved live sources native.

use std::collections::{HashMap, HashSet};

use super::{SourceKey, owners::Remap, wire::Reader};

const LIMIT: usize = u16::MAX as usize;
// SourceKey reserves u32::MAX for loose acquisitions. Keep a terminal
// generation to stop planning if this counter cannot advance again.
const EXHAUSTED: u32 = u32::MAX - 1;

#[derive(Default)]
pub(super) struct RefillGenerations {
    by_reference: HashMap<u32, u32>,
    saturated: bool,
}

impl RefillGenerations {
    pub(super) const MAX_BYTES: usize = 2 + LIMIT * 8;

    pub(super) fn key(&self, initial: SourceKey) -> Option<SourceKey> {
        let id = initial.reference();
        let generation = match self.by_reference.get(&id) {
            Some(&EXHAUSTED) => return None,
            Some(&generation) => generation,
            None if self.saturated || self.by_reference.len() == LIMIT => return None,
            None => 0,
        };
        SourceKey::authored(id, generation)
    }

    /// Match a saved generation even when the live ledger admits no new rolls.
    pub(super) fn matches_recorded(&self, source: SourceKey) -> bool {
        self.by_reference
            .get(&source.reference())
            .copied()
            .unwrap_or(0)
            == source.generation()
    }

    pub(super) fn advance(&mut self, id: u32) -> bool {
        if let Some(generation) = self.by_reference.get_mut(&id) {
            *generation = (*generation + 1).min(EXHAUSTED);
            return *generation != EXHAUSTED;
        }
        if self.by_reference.len() == LIMIT || self.by_reference.try_reserve(1).is_err() {
            self.mark_untracked();
            return false;
        }
        self.by_reference.insert(id, 1);
        true
    }

    /// Remember that a reset could not be associated with its generation.
    pub(super) fn mark_untracked(&mut self) {
        self.saturated = true;
    }

    /// Whether an implicit generation can no longer be trusted.
    pub(super) fn has_untracked_refills(&self) -> bool {
        self.saturated
    }

    pub(super) fn save(&self, output: &mut Vec<u8>) {
        output.extend((self.by_reference.len() as u16).to_le_bytes());
        let mut entries: Vec<_> = self.by_reference.iter().collect();
        entries.sort_unstable();
        for (&reference, &generation) in entries {
            output.extend(reference.to_le_bytes());
            output.extend(generation.to_le_bytes());
        }
    }

    pub(super) fn load(reader: &mut Reader<'_>, resolve: &impl Fn(u32) -> Remap) -> Option<Self> {
        let count = usize::from(reader.u16()?);
        if reader.0.len() < count * 8 {
            return None;
        }
        let mut entries = HashMap::new();
        entries.try_reserve(count).ok()?;
        let mut removed = HashSet::new();
        for _ in 0..count {
            let original = reader.u32()?;
            let generation = reader.u32()?;
            if !(1..=EXHAUSTED).contains(&generation) {
                return None;
            }
            let saved = SourceKey::authored(original, generation)?;
            if let Some(source) = saved.remap(resolve)? {
                if entries.insert(source.reference(), generation).is_some() {
                    return None;
                }
            } else {
                removed.try_reserve(1).ok()?;
                if !removed.insert(original) {
                    return None;
                }
            }
        }
        Some(Self {
            by_reference: entries,
            saturated: false,
        })
    }
}
