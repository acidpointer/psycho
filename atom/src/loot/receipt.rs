//! Co-save receipts for generated container lists that ATOM emptied.
//!
//! Native positive stacks carry the engine's own per-list marker. An empty
//! result has no stack on which to store that marker. Record the live
//! reference, base and root identities along with the root's position,
//! authored count, and verified winning recipe. Persist authored FormIDs
//! only, remapping them on load.

use std::collections::{HashMap, HashSet};
use std::num::NonZeroU64;

use super::owners::Remap;
use super::wire::Reader;

const MAX_RECEIPTS: usize = u16::MAX as usize;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct RootIdentity {
    pub reference: u32,
    pub base: u32,
    pub list: u32,
    pub ordinal: u32,
    pub count: u16,
}

impl RootIdentity {
    fn valid(self) -> bool {
        self.count != 0
            && [self.reference, self.base, self.list]
                .into_iter()
                .all(|id| id != 0 && id >> 24 != 0xff)
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(super) struct EmptyRoot {
    pub identity: RootIdentity,
    pub recipe: NonZeroU64,
}

#[derive(Default)]
pub(super) struct EmptyRoots {
    by_reference: HashMap<u32, Vec<EmptyRoot>>,
    count: usize,
}

impl EmptyRoots {
    pub(super) const MAX_BYTES: usize = 2 + MAX_RECEIPTS * 26;

    pub(super) fn contains(&self, root: EmptyRoot) -> bool {
        self.by_reference
            .get(&root.identity.reference)
            .is_some_and(|roots| roots.contains(&root))
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Check for an indexed receipt before walking the live recipe.
    pub(super) fn may_replay(&self, reference: u32) -> bool {
        self.by_reference.contains_key(&reference)
    }

    pub(super) fn forget_container(&mut self, reference: u32) {
        if let Some(roots) = self.by_reference.remove(&reference) {
            self.count -= roots.len();
        }
    }

    pub(super) fn record(&mut self, root: EmptyRoot) -> bool {
        if !root.identity.valid() {
            return false;
        }
        if let Some(previous) = self
            .by_reference
            .get(&root.identity.reference)
            .and_then(|roots| roots.iter().find(|saved| saved.identity == root.identity))
        {
            return previous.recipe == root.recipe;
        }
        if self.count == MAX_RECEIPTS {
            return false;
        }
        if !self.by_reference.contains_key(&root.identity.reference)
            && self.by_reference.try_reserve(1).is_err()
        {
            return false;
        }
        let roots = self
            .by_reference
            .entry(root.identity.reference)
            .or_default();
        if roots.try_reserve(1).is_err() {
            return false;
        }
        roots.push(root);
        self.count += 1;
        true
    }

    pub(super) fn save(&self, output: &mut Vec<u8>) {
        output.extend((self.count as u16).to_le_bytes());
        let mut ordered: Vec<_> = self.by_reference.values().flatten().copied().collect();
        ordered.sort_unstable();
        for EmptyRoot { identity, recipe } in ordered {
            for value in [
                identity.reference,
                identity.base,
                identity.list,
                identity.ordinal,
            ] {
                output.extend(value.to_le_bytes());
            }
            output.extend(identity.count.to_le_bytes());
            output.extend(recipe.get().to_le_bytes());
        }
    }

    pub(super) fn load(
        input: &mut Reader<'_>,
        resolve: &impl Fn(u32) -> Remap,
        verified_recipes: bool,
    ) -> Option<(Self, usize)> {
        let count = usize::from(input.u16()?);
        let width = if verified_recipes { 26 } else { 18 };
        if input.0.len() < count * width {
            return None;
        }
        let mut roots = Self::default();
        let mut removed = HashSet::new();
        for _ in 0..count {
            let saved = RootIdentity {
                reference: input.u32()?,
                base: input.u32()?,
                list: input.u32()?,
                ordinal: input.u32()?,
                count: input.u16()?,
            };
            if !saved.valid() {
                return None;
            }
            if !verified_recipes {
                // A legacy receipt cannot identify a winning recipe after an override.
                removed.try_reserve(1).ok()?;
                if !removed.insert(saved) {
                    return None;
                }
                continue;
            }
            let recipe = NonZeroU64::new(input.u64()?)?;
            let mapped = [saved.reference, saved.base, saved.list].map(resolve);
            let [Remap::Live(reference), Remap::Live(base), Remap::Live(list)] = mapped else {
                if mapped.iter().any(|id| matches!(id, Remap::Unresolved)) {
                    return None;
                }
                // A retired owner cannot leave a live recipe to suppress.
                removed.try_reserve(1).ok()?;
                if !removed.insert(saved) {
                    return None;
                }
                continue;
            };
            let root = EmptyRoot {
                identity: RootIdentity {
                    reference,
                    base,
                    list,
                    ..saved
                },
                recipe,
            };
            if roots.contains(root) || !roots.record(root) {
                return None;
            }
        }
        let legacy = if verified_recipes { 0 } else { count };
        Some((roots, legacy))
    }
}
