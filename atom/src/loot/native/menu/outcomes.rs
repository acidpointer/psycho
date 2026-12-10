//! Bounded diagnostics for native menu observation.
//!
//! Successful views and takes have separate totals. A skipped action keeps
//! the first live example for its reason and resolves names at save time.

use crate::loot::SourceKey;
use crate::loot::native::report::Activity;

#[derive(Clone, Copy)]
#[repr(usize)]
pub(super) enum Outcome {
    Protected,
    NoInventory,
    NoCampaign,
    UnsupportedStock,
    Filtered,
    ReferenceBacked,
    AmbiguousStock,
    IncompleteView,
    NoAmmo,
    OfferLimit,
    OfferUnavailable,
    NoOffer,
    ZeroTransfer,
    Deposit,
    UnmatchedTransfer,
    ScopeChanged,
}

const REASONS: [&str; Outcome::ScopeChanged as usize + 1] = [
    "A rule protects the source or item.",
    "Fallout did not expose an inventory that ATOM could read.",
    "The loot history or source generation was unavailable.",
    "The source is protected or its winning recipe could not be verified.",
    "The ammo row was filtered out of the source list.",
    "Fallout represented the row as a separate world item.",
    "The ammo row did not match one original stock quantity.",
    "ATOM could not finish reading the displayed source list.",
    "The checked view contained no attributable ammo.",
    "The ammo offer exceeded the tracking limit. Excess forms were skipped.",
    "The loot history could not accept this ammo offer.",
    "This source and item had no remaining attributable offer.",
    "Fallout moved no rounds in this action.",
    "A deposit ended attribution for this ammo.",
    "The source debit and player credit could not be matched.",
    "The menu, inventory or action changed during observation.",
];
static ACTIVITY: [Activity; REASONS.len()] = [const { Activity::new() }; REASONS.len()];

impl Outcome {
    /// Record one reason at the current native observation boundary.
    pub(super) fn record(self, owner: usize, source: Option<SourceKey>, item: Option<u32>) {
        ACTIVITY[self as usize].record_item(|| owner, source.map(SourceKey::generation), item);
    }
}

/// Discard the interval after a load or settings update.
pub(super) fn reset() {
    for outcome in &ACTIVITY {
        outcome.clear();
    }
}

/// Report bounded examples from the completed interval.
pub(super) fn report() -> bool {
    let mut any = false;
    for (outcome, reason) in ACTIVITY.iter().zip(REASONS) {
        any |= outcome.report("Director menu checks", reason);
    }
    any
}
