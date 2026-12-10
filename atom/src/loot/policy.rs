//! Per-opportunity scarcity and weighted substitution.
//!
//! The caller supplies one finalized native slot before exposure. A change
//! can only retain, reduce or replace that slot within its compatibility
//! group and value budget. Protected, unknown, and empty slots are native.
//! Evaluation is deterministic, allocation-free, and independent of game RNG.

use std::num::{NonZeroU16, NonZeroU32};

const SCALE: u16 = 10_000;

/// Probability in basis points.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Chance(u16);

impl Chance {
    /// An event that never occurs.
    pub const NEVER: Self = Self(0);
    /// An event that always occurs.
    pub const ALWAYS: Self = Self(SCALE);

    /// Validate an inclusive 0 to 10,000 basis-point probability.
    pub const fn from_basis_points(points: u16) -> Option<Self> {
        if points > SCALE {
            return None;
        }
        Some(Self(points))
    }

    /// Return the encoded basis points.
    pub const fn basis_points(self) -> u16 {
        self.0
    }

    pub(super) const fn from_scaled_percent(percent: u8, factor: u8) -> Self {
        Self(percent as u16 * factor as u16)
    }

    pub(super) fn scaled_by_percent(self, percent: u8) -> Self {
        // Rules validate the multiplier in 0..=100 before publication.
        Self((u32::from(self.0) * u32::from(percent) / 100) as u16)
    }

    fn roll(self, random: u64) -> bool {
        scale_sample(random, u64::from(SCALE)) < u64::from(self.0)
    }

    /// Roll one verified native opportunity without advancing the game's RNG.
    pub(super) fn roll_for(self, key: RollKey) -> bool {
        self.roll(key.sample(0))
    }
}

/// Change to the static removal odds supplied by an optional director.
#[derive(Clone, Copy)]
pub(super) enum Bias {
    Neutral,
    Relief(Chance),
    Scarcity(Chance),
}

impl Bias {
    fn apply(self, chance: Chance) -> Chance {
        // Preserve intentional endpoint settings, including scarcity off.
        if chance == Chance::NEVER || chance == Chance::ALWAYS {
            return chance;
        }
        let points = match self {
            Self::Neutral => chance.0,
            Self::Relief(amount) => chance.0.saturating_sub(amount.0),
            Self::Scarcity(amount) => chance.0.saturating_add(amount.0).min(SCALE),
        };
        Chance(points)
    }
}

/// Source generation and slot keys supplied by the adapter.
///
/// Keys must remain stable for the same native inputs and campaign. A slot
/// key identifies an occurrence within that source, including duplicate forms.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RollKey {
    /// Private campaign seed. It must come from the current save timeline.
    pub campaign: u64,
    /// Stable source-generation key, independent of memory addresses.
    pub source: u64,
    /// Stable occurrence within the generated source.
    pub slot: u32,
}

impl RollKey {
    fn sample(self, lane: u64) -> u64 {
        mix(self.campaign ^ mix(self.source) ^ mix((u64::from(self.slot) << 32) | lane))
    }
}

fn mix(mut value: u64) -> u64 {
    // SplitMix64 finalizer. Draw lanes stay stable across evaluation order.
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn scale_sample(random: u64, range: u64) -> u64 {
    ((u128::from(random) * u128::from(range)) >> 64) as u64
}

/// Scarcity behavior supported by the native occurrence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StackKind {
    /// A discrete native stack whose count can be reduced.
    Counted,
    /// A placement whose entire count must remain together.
    Whole,
}

/// A concrete, inventory-capable object and its verified compatible group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stack {
    /// Runtime ID of the winning concrete form.
    pub form: NonZeroU32,
    /// Units in this occurrence, in the same units as its pool.
    pub count: NonZeroU32,
    /// Strict compatibility group, for example a verified cartridge family.
    pub group: NonZeroU32,
    /// Value per unit after verifying native units are comparable in the group.
    pub unit_value: u32,
}

/// An eligible, generated pool entry. Duplicate list entries contribute to weight.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// The actual replacement form and stack size.
    pub stack: Stack,
    /// Preserved relative weight after the native eligibility gates.
    pub weight: NonZeroU16,
}

/// A native slot for which the adapter positively established eligibility.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot<'a> {
    /// The finalized native stack at this source.
    pub original: Stack,
    /// Verified candidates in strictly increasing form ID order.
    pub alternatives: &'a [Candidate],
    /// Whether the source permits changing individual units.
    pub kind: StackKind,
    /// Number of original units this operation is required to preserve.
    pub minimum_count: u32,
}

/// The protection decision at the source and item boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Opportunity<'a> {
    /// Native outcome, including a protected item, unknown origin, or no item.
    Native,
    /// Fresh application-owned opportunity with completed native generation.
    Eligible(Slot<'a>),
}

/// A plan for one slot. The adapter is responsible for committing it safely.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Publish the native result unmodified.
    Native,
    /// Set the verified original quantity. Zero suppresses the whole occurrence.
    Retain(u32),
    /// Replace the occurrence with this complete stack in a single native operation.
    Substitute(Stack),
}

/// The baseline knobs selected for the source, before optional director bias.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LootPolicy {
    /// Expected fraction of eligible units removed, or probability for a whole stack.
    pub scarcity: Chance,
    /// Probability of considering a compatible alternative after scarcity.
    pub variety: Chance,
}

impl LootPolicy {
    /// Check whether this slot may consider alternatives before reading a pool.
    pub(super) fn considers_variety(self, key: RollKey) -> bool {
        self.variety.roll(key.sample(1))
    }

    /// Plan using static policy, without changing the original native object.
    pub fn decide(self, opportunity: Opportunity<'_>, key: RollKey) -> Decision {
        self.decide_with_bias(opportunity, key, Bias::Neutral)
    }

    pub(super) fn decide_with_bias(
        self,
        opportunity: Opportunity<'_>,
        key: RollKey,
        bias: Bias,
    ) -> Decision {
        let Opportunity::Eligible(slot) = opportunity else {
            return Decision::Native;
        };
        let count = slot.original.count.get();
        if slot.minimum_count > count {
            return Decision::Native;
        }
        let chance = bias.apply(self.scarcity);
        let after_scarcity = match slot.kind {
            StackKind::Counted => count - removed_count(count, chance, key.sample(0)),
            StackKind::Whole if slot.minimum_count == 0 && chance.roll(key.sample(0)) => 0,
            StackKind::Whole => count,
        };
        let retained = after_scarcity.max(slot.minimum_count);
        if slot.minimum_count == 0
            && retained != 0
            && self.considers_variety(key)
            && let Some(replacement) = slot.select(retained, key.sample(2))
        {
            return Decision::Substitute(replacement);
        }
        if retained == count {
            Decision::Native
        } else {
            Decision::Retain(retained)
        }
    }
}

fn removed_count(count: u32, chance: Chance, random: u64) -> u32 {
    // Stochastic rounding preserves the expected unit budget in constant work.
    // The multiplication is bounded by u32::MAX * 10,000.
    let numerator = u64::from(count) * u64::from(chance.0);
    let whole = numerator / u64::from(SCALE);
    let round_up = scale_sample(random, u64::from(SCALE)) < numerator % u64::from(SCALE);
    (whole + u64::from(round_up)) as u32
}

impl Slot<'_> {
    fn select(self, retained: u32, random: u64) -> Option<Stack> {
        let mut previous = None;
        let mut total = 0u64;
        for candidate in self.alternatives {
            let form = candidate.stack.form;
            if previous.is_some_and(|id| id >= form) {
                return None;
            }
            previous = Some(form);
            if self.fits(candidate.stack, retained) {
                total = total.checked_add(u64::from(candidate.weight.get()))?;
            }
        }
        if total == 0 {
            return None;
        }
        let mut draw = scale_sample(random, total);
        for candidate in self.alternatives {
            if self.fits(candidate.stack, retained) {
                let weight = u64::from(candidate.weight.get());
                if draw < weight {
                    return Some(candidate.stack);
                }
                draw -= weight;
            }
        }
        None
    }

    fn fits(self, candidate: Stack, retained: u32) -> bool {
        candidate.form != self.original.form
            && candidate.group == self.original.group
            && candidate.count.get() <= retained
            && u64::from(candidate.count.get()) * u64::from(candidate.unit_value)
                <= u64::from(retained) * u64::from(self.original.unit_value)
    }
}
