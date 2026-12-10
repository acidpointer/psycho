//! Bounded category history for the optional Loot Director.
//!
//! Only previously unseen, eligible opportunities move the policy clock.
//! Offers and acquisitions have separate meanings. Adapters must establish
//! exposure and attribute cumulative withdrawals to the originally offered
//! units. This state contains no live inventory or world pointers.

use std::collections::VecDeque;
use std::num::{NonZeroU8, NonZeroU32};

use super::owners::Remap;
use super::policy::{Bias, Chance, Decision, LootPolicy, Opportunity, RollKey};
use super::source::SourceKey;
use super::wire::Reader;

/// Categories with independent histories. Each source can inform several.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ScavengeCategory {
    /// Medical supplies.
    Healing,
    /// Food that the adapter verified as ordinary scavenging.
    Food,
    /// Drinkable supplies.
    Drink,
    /// Ammunition and other admitted expendable munitions.
    Ammo,
    /// Other verified expendables.
    Supplies,
}

const CATEGORIES: usize = ScavengeCategory::Supplies as usize + 1;

/// One verified exposure. The native source must already be closed to new rolls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Exposure {
    /// Stable source-generation key from its loot plan.
    pub source: SourceKey,
    /// Count of qualifying units the player had an opportunity to take.
    /// Zero means this eligible opportunity made no offer for this category.
    pub offered: u32,
}

/// Tuning derived from the chosen profile and its playtest baseline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectorSettings {
    /// Maximum eligible exposures retained per category.
    pub window: NonZeroU8,
    /// How many consecutive eligible exposures without an offer trigger relief.
    pub dry_streak: NonZeroU8,
    /// Acquired units across the window that trigger surplus pressure.
    pub surplus_units: NonZeroU32,
    /// Maximum influence of any one source on the surplus count.
    pub per_source_credit: NonZeroU32,
    /// Maximum absolute change to static removal probability.
    pub maximum_bias: Chance,
    /// Maximum change in bias after any one new eligible exposure.
    pub change_per_exposure: Chance,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Sample {
    exposure: Exposure,
    withdrawn: u32,
}

struct History {
    samples: VecDeque<Sample>,
    bias: i16,
}

/// Owns one campaign's rolling scavenging observations.
///
/// A runtime owner must restore or reestablish the campaign history before
/// enabling adaptation after a load. It owns durable exposure deduplication
/// across source generations and across eviction from this bounded window.
pub struct Director {
    settings: DirectorSettings,
    histories: [History; CATEGORIES],
}

impl Director {
    /// Tuning for confirmed ammo pickups. Full search history is unavailable
    /// on this path, so it never submits dry opportunities.
    pub(super) fn for_ammo_pickups() -> Option<Self> {
        Self::new(DirectorSettings {
            window: NonZeroU8::new(12)?,
            dry_streak: NonZeroU8::new(6)?,
            surplus_units: NonZeroU32::new(16)?,
            per_source_credit: NonZeroU32::new(5)?,
            maximum_bias: Chance::from_basis_points(500)?,
            change_per_exposure: Chance::from_basis_points(100)?,
        })
    }

    /// Report the current adjustment to generated ammunition scarcity.
    pub(super) fn ammo_bias(&self) -> i16 {
        self.histories[ScavengeCategory::Ammo as usize].bias
    }

    /// Allocate bounded history storage during safe setup.
    ///
    /// Invalid thresholds return no director so the caller can use static loot.
    pub fn new(settings: DirectorSettings) -> Option<Self> {
        if settings.dry_streak > settings.window {
            return None;
        }
        Some(Self {
            settings,
            histories: std::array::from_fn(|_| History {
                samples: VecDeque::with_capacity(usize::from(settings.window.get())),
                bias: 0,
            }),
        })
    }

    /// Record an eligible exposure that the player was able to observe.
    ///
    /// The runtime owner submits at most one exposure per category and source
    /// generation. Duplicate sources still in the window do not advance it.
    pub fn expose(&mut self, category: ScavengeCategory, exposure: Exposure) -> bool {
        let history = &mut self.histories[category as usize];
        if history
            .samples
            .iter()
            .any(|sample| sample.exposure.source == exposure.source)
        {
            return false;
        }

        // Retune before counting the latest exposure. A single offer or take
        // cannot affect the opportunity from which it came.
        history.step(self.settings);
        if history.samples.len() == usize::from(self.settings.window.get()) {
            history.samples.pop_front();
        }
        history.samples.push_back(Sample {
            exposure,
            withdrawn: 0,
        });
        true
    }

    /// Apply a confirmed cumulative withdrawal from the original offer.
    ///
    /// An adapter must exclude items that arrived after the offer and transfers
    /// that did not commit to the player. Repeated or stale reports add no credit.
    pub fn acquired_total(
        &mut self,
        category: ScavengeCategory,
        source: SourceKey,
        withdrawn: u32,
    ) -> bool {
        let sample = self.histories[category as usize]
            .samples
            .iter_mut()
            .find(|sample| sample.exposure.source == source);
        let Some(sample) = sample else {
            return false;
        };
        if withdrawn <= sample.withdrawn || withdrawn > sample.exposure.offered {
            return false;
        }
        sample.withdrawn = withdrawn;
        true
    }

    /// Plan using the bias already published for this category.
    pub fn decide(
        &self,
        category: ScavengeCategory,
        policy: LootPolicy,
        opportunity: Opportunity<'_>,
        key: RollKey,
    ) -> Decision {
        policy.decide_with_bias(opportunity, key, self.histories[category as usize].bias())
    }

    pub(super) const MAX_WIRE_BYTES: usize = 14 + CATEGORIES * (3 + 16 * u8::MAX as usize);

    pub(super) fn save(&self, output: &mut Vec<u8>) {
        let settings = self.settings;
        output.extend([settings.window.get(), settings.dry_streak.get()]);
        output.extend(settings.surplus_units.get().to_le_bytes());
        output.extend(settings.per_source_credit.get().to_le_bytes());
        output.extend(settings.maximum_bias.basis_points().to_le_bytes());
        output.extend(settings.change_per_exposure.basis_points().to_le_bytes());
        for history in &self.histories {
            output.extend(history.bias.to_le_bytes());
            output.push(history.samples.len() as u8);
            for sample in &history.samples {
                output.extend(sample.exposure.source.packed().to_le_bytes());
                output.extend(sample.exposure.offered.to_le_bytes());
                output.extend(sample.withdrawn.to_le_bytes());
            }
        }
    }

    pub(super) fn load(input: &mut Reader<'_>, resolve: &impl Fn(u32) -> Remap) -> Option<Self> {
        let settings = DirectorSettings {
            window: NonZeroU8::new(input.u8()?)?,
            dry_streak: NonZeroU8::new(input.u8()?)?,
            surplus_units: NonZeroU32::new(input.u32()?)?,
            per_source_credit: NonZeroU32::new(input.u32()?)?,
            maximum_bias: Chance::from_basis_points(input.u16()?)?,
            change_per_exposure: Chance::from_basis_points(input.u16()?)?,
        };
        let mut director = Self::new(settings)?;
        for history in &mut director.histories {
            let bias = input.i16()?;
            let count = input.u8()?;
            if bias.unsigned_abs() > settings.maximum_bias.basis_points()
                || count > settings.window.get()
            {
                return None;
            }
            history.bias = bias;
            let mut removed = Vec::new();
            for _ in 0..count {
                let saved = SourceKey::from_packed(input.u64()?)?;
                let offered = input.u32()?;
                let withdrawn = input.u32()?;
                if withdrawn > offered {
                    return None;
                }
                let Some(source) = saved.remap(resolve)? else {
                    if removed.contains(&saved) {
                        return None;
                    }
                    removed.try_reserve(1).ok()?;
                    removed.push(saved);
                    // An adjustment derived from a discarded observation is
                    // stale. Verified peer observations remain credited.
                    history.bias = 0;
                    continue;
                };
                if history
                    .samples
                    .iter()
                    .any(|sample| sample.exposure.source == source)
                {
                    return None;
                }
                history.samples.push_back(Sample {
                    exposure: Exposure { source, offered },
                    withdrawn,
                });
            }
        }
        Some(director)
    }
}

impl History {
    fn bias(&self) -> Bias {
        let Some(magnitude) = Chance::from_basis_points(self.bias.unsigned_abs()) else {
            return Bias::Neutral;
        };
        match self.bias.cmp(&0) {
            std::cmp::Ordering::Less => Bias::Relief(magnitude),
            std::cmp::Ordering::Equal => Bias::Neutral,
            std::cmp::Ordering::Greater => Bias::Scarcity(magnitude),
        }
    }

    fn step(&mut self, settings: DirectorSettings) {
        let target = self.target(settings);
        // The validated Chance range is at most 10,000. The signed difference
        // between two bias values therefore fits in i16.
        let limit = settings.change_per_exposure.basis_points() as i16;
        self.bias += (target - self.bias).clamp(-limit, limit);
    }

    fn target(&self, settings: DirectorSettings) -> i16 {
        let required = usize::from(settings.dry_streak.get());
        if self.samples.len() < required {
            return 0;
        }
        let maximum = settings.maximum_bias.basis_points() as i16;
        if self
            .samples
            .iter()
            .rev()
            .take(required)
            .all(|sample| sample.exposure.offered == 0)
        {
            return -maximum;
        }
        let acquired = self
            .samples
            .iter()
            .map(|sample| u64::from(sample.withdrawn.min(settings.per_source_credit.get())))
            .sum::<u64>();
        if acquired >= u64::from(settings.surplus_units.get()) {
            return maximum;
        }
        0
    }
}
