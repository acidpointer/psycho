//! Durable identity for an authored loot source in one native generation.
//!
//! Runtime FormIDs are remapped by xNVSE on load. A dynamic FormID is reused
//! by the engine and cannot prove durable identity without a separate marker.

use std::num::NonZeroU32;

use super::owners::Remap;

/// An authored owner and the generation proven by its native adapter.
/// Encounter deaths use the donor base and an encounter serial. A base
/// FormID cannot also identify a placed reference in the same load order.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SourceKey {
    reference: NonZeroU32,
    generation: u32,
}

impl SourceKey {
    /// Reserve pickup history apart from the same placement's scarcity roll.
    pub(super) const fn loose_pickup(reference: u32) -> Option<Self> {
        Self::authored(reference, u32::MAX)
    }

    /// Accept an authored owner. The caller proves its generation and
    /// validates the current reference before planning or observing loot.
    pub const fn authored(reference: u32, generation: u32) -> Option<Self> {
        if reference >> 24 == 0xff {
            return None;
        }
        match NonZeroU32::new(reference) {
            Some(reference) => Some(Self {
                reference,
                generation,
            }),
            None => None,
        }
    }

    pub(super) const fn packed(self) -> u64 {
        (self.generation as u64) << 32 | self.reference.get() as u64
    }

    pub(super) const fn reference(self) -> u32 {
        self.reference.get()
    }

    /// The inventory generation established by the native owner.
    pub(super) const fn generation(self) -> u32 {
        self.generation
    }

    pub(super) fn from_packed(packed: u64) -> Option<Self> {
        Self::authored(packed as u32, (packed >> 32) as u32)
    }

    /// Return an absent key only when the save proves the owner was removed.
    pub(super) fn remap(self, resolve: &impl Fn(u32) -> Remap) -> Option<Option<Self>> {
        match resolve(self.reference.get()) {
            Remap::Live(id) => Self::authored(id, self.generation).map(Some),
            Remap::Removed => Some(None),
            Remap::Unresolved | Remap::LegacyUnresolved => None,
        }
    }
}
