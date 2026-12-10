//! Once-per-generation planning.
//!
//! The runtime supplies already validated source and slot keys. The manager
//! closes a source before returning a plan, so reentrant callers and partial
//! native commits cannot reroll it. All allocations happen during setup.

use std::collections::{HashSet, TryReserveError};
use std::num::{NonZeroU16, NonZeroU32};

use super::owners::Remap;
use super::wire::Reader;
use super::{Decision, Director, LootPolicy, Opportunity, RollKey, ScavengeCategory, SourceKey};

/// Bound the number of generated rows one native publication can present.
pub(super) const MAX_GENERATED_ROWS: usize = u8::MAX as usize + 1;

/// One finalized native slot in a source-level request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SlotRequest<'a> {
    /// Unique occurrence key within the source. Requests must be in key order.
    pub key: u32,
    /// The adapter's eligible, empty, or protected native slot.
    pub opportunity: Opportunity<'a>,
    /// Baseline policy resolved for this source and slot.
    pub policy: LootPolicy,
    /// Verified category with director observations, if available.
    pub category: Option<ScavengeCategory>,
}

/// Campaign-local planner for sources that can no longer be rolled.
///
/// A native adapter may call the planner only before first exposure. It must
/// resolve and restore valid source keys before reenabling an existing save.
/// Dropping the planner while its source generations remain live would lose
/// the write-once guarantee.
pub struct LootManager {
    campaign: u64,
    closed: HashSet<SourceKey>,
    source_limit: NonZeroU16,
    slots_per_source: NonZeroU32,
    candidates_per_slot: NonZeroU32,
}

impl LootManager {
    /// Reserve space during safe setup for the lifetime of a campaign window.
    ///
    /// A full ledger keeps future sources native. It never evicts a live key.
    pub fn new(
        campaign: u64,
        source_limit: NonZeroU16,
        slots_per_source: NonZeroU32,
        candidates_per_slot: NonZeroU32,
    ) -> Result<Self, TryReserveError> {
        let mut closed = HashSet::new();
        closed.try_reserve(usize::from(source_limit.get()))?;
        Ok(Self {
            campaign,
            closed,
            source_limit,
            slots_per_source,
            candidates_per_slot,
        })
    }

    /// Close a native, previously exposed, or already committed generation.
    ///
    /// A false return means this source was already closed or that capacity is
    /// exhausted. Neither case permits mutations.
    pub fn close(&mut self, source: SourceKey) -> bool {
        self.closed.len() < usize::from(self.source_limit.get()) && self.closed.insert(source)
    }

    /// Reuse the campaign stream at a native publisher with its own generation gate.
    pub(super) const fn key(&self, source: SourceKey, slot: u32) -> RollKey {
        RollKey {
            campaign: self.campaign,
            source: source.packed(),
            slot,
        }
    }

    /// Decide a source's complete plan once, writing results in request order.
    ///
    /// Malformed, repeated, and oversized requests return native decisions.
    /// Leave any confirmed native effects in place if committing a plan fails.
    pub fn plan(
        &mut self,
        source: SourceKey,
        requests: &[SlotRequest<'_>],
        decisions: &mut [Decision],
        director: Option<&Director>,
    ) -> bool {
        decisions.fill(Decision::Native);
        if !self.close(source)
            || requests.len() != decisions.len()
            || requests.len() > self.slots_per_source.get() as usize
            || requests.windows(2).any(|pair| pair[0].key >= pair[1].key)
            || requests.iter().any(|request| {
                matches!(request.opportunity, Opportunity::Eligible(slot)
                    if slot.alternatives.len() > self.candidates_per_slot.get() as usize)
            })
        {
            return false;
        }
        for (request, decision) in requests.iter().zip(decisions) {
            let key = self.key(source, request.key);
            *decision = match (director, request.category) {
                (Some(director), Some(category)) => {
                    director.decide(category, request.policy, request.opportunity, key)
                }
                _ => request.policy.decide(request.opportunity, key),
            };
        }
        true
    }

    pub(super) const MAX_WIRE_BYTES: usize = 20 + 8 * u16::MAX as usize;

    pub(super) fn save(&self, output: &mut Vec<u8>) {
        output.extend(self.campaign.to_le_bytes());
        output.extend(self.source_limit.get().to_le_bytes());
        output.extend(self.slots_per_source.get().to_le_bytes());
        output.extend(self.candidates_per_slot.get().to_le_bytes());
        // The ledger never contains more than source_limit, which is a u16.
        output.extend((self.closed.len() as u16).to_le_bytes());
        let mut sources: Vec<_> = self.closed.iter().copied().collect();
        sources.sort_unstable();
        for source in sources {
            output.extend(source.packed().to_le_bytes());
        }
    }

    pub(super) fn load(input: &mut Reader<'_>, resolve: &impl Fn(u32) -> Remap) -> Option<Self> {
        let campaign = input.u64()?;
        let source_limit = NonZeroU16::new(input.u16()?)?;
        let slots_per_source = NonZeroU32::new(input.u32()?)?;
        let candidates_per_slot = NonZeroU32::new(input.u32()?)?;
        let count = input.u16()?;
        if count > source_limit.get() || input.0.len() < usize::from(count) * 8 {
            return None;
        }
        let mut manager = Self::new(
            campaign,
            source_limit,
            slots_per_source,
            candidates_per_slot,
        )
        .ok()?;
        let mut removed = HashSet::new();
        for _ in 0..count {
            let saved = SourceKey::from_packed(input.u64()?)?;
            if let Some(source) = saved.remap(resolve)? {
                if !manager.close(source) {
                    return None;
                }
            } else {
                removed.try_reserve(1).ok()?;
                if !removed.insert(saved) {
                    return None;
                }
            }
        }
        Some(manager)
    }
}
