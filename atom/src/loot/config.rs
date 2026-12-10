//! Presets and custom settings read from MCM Extender's Atom.ini.
//!
//! MCM owns persistence. Publishing a new snapshot changes subsequent loot
//! requests without rewriting the saved Custom values or any world state.

use std::sync::RwLock;

use serde::Deserialize;
use thiserror::Error;

use super::{Chance, LootPolicy};

/// The selected MCM profile. Discriminants match the menu choice order.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(try_from = "u8")]
#[repr(u8)]
pub enum LootPreset {
    /// Standard scarcity with contextual loot variety.
    #[default]
    Hard = 0,
    /// Stronger scarcity and lower gear condition.
    Hardcore = 1,
    /// User-owned per-setting percentages.
    Custom = 2,
}

impl TryFrom<u8> for LootPreset {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Hard),
            1 => Ok(Self::Hardcore),
            2 => Ok(Self::Custom),
            _ => Err("loot preset must be 0, 1, or 2"),
        }
    }
}

/// Integer percentage in the MCM range.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(try_from = "u8")]
pub struct Percent(u8);

impl TryFrom<u8> for Percent {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value > 100 {
            return Err("loot percentage must be in 0..=100");
        }
        Ok(Self(value))
    }
}

impl Percent {
    /// Return the configured percentage.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Interpret this percentage as a probability.
    pub const fn chance(self) -> Chance {
        Chance::from_scaled_percent(self.0, 100)
    }

    /// Scale an explicit worn condition fraction. Preserve pristine, broken,
    /// missing, and invalid condition. The native publisher treats differences
    /// within 0.0001 of full condition as pristine.
    pub fn worn_condition(self, condition: f32) -> Option<f32> {
        const NATIVE_EPSILON: f32 = 0.0001;
        if !(condition > 0.0 && 1.0 - condition > NATIVE_EPSILON) || self.0 == 100 {
            return None;
        }
        // -infinity fails the positive check and positive infinity fails the
        // pristine check. All admitted inputs and products are finite.
        Some(condition * (f32::from(self.0) / 100.0))
    }
}

/// The native source properties that affect a removal chance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LootSource {
    /// A world container and whether it qualifies for the lock discount.
    Container { locked: bool },
    /// Lootable remains. The caller admits the creature modifier by capability.
    Corpse { creature: bool },
    /// An admitted loose placement.
    Loose,
}

/// Removal category for a verified slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LootItem {
    /// Ordinary consumables.
    Aid,
    /// Ammunition.
    Ammo,
    /// Eligible miscellaneous supplies.
    Misc,
    /// Grenades, mines, and other admitted thrown weapons.
    Thrown,
    /// Other admitted items whose quantity is preserved.
    Other,
}

/// All percentages used by a selected profile or stored as Custom.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(default)]
pub struct LootRates {
    /// Chance to remove aid.
    #[serde(rename = "iAidLoss")]
    pub aid_loss: Percent,
    /// Chance to remove ammunition.
    #[serde(rename = "iAmmoLoss")]
    pub ammo_loss: Percent,
    /// Chance to remove miscellaneous supplies.
    #[serde(rename = "iMiscLoss")]
    pub misc_loss: Percent,
    /// Chance to remove thrown weapons.
    #[serde(rename = "iThrownLoss")]
    pub thrown_loss: Percent,
    /// Percentage of removal odds retained for locked containers.
    #[serde(rename = "iLockedFactor")]
    pub locked_factor: Percent,
    /// Percentage of removal odds retained for loose items.
    #[serde(rename = "iWorldFactor")]
    pub world_factor: Percent,
    /// Percentage of aid and misc removal odds retained for admitted creatures.
    #[serde(rename = "iCreatureFactor")]
    pub creature_factor: Percent,
    /// Chance to consider a compatible replacement.
    #[serde(rename = "iVariety")]
    pub variety: Percent,
    /// Percentage of condition retained for eligible worn armor.
    #[serde(rename = "iArmorCondition")]
    pub armor_condition: Percent,
    /// Percentage of condition retained for eligible worn weapons.
    #[serde(rename = "iWeaponCondition")]
    pub weapon_condition: Percent,
    /// Chance for eligible flora to be unavailable.
    #[serde(rename = "iFloraLoss")]
    pub flora_loss: Percent,
    /// Chance for a verified disarmed mine to break.
    #[serde(rename = "iMineBreak")]
    pub mine_break: Percent,
}

impl LootRates {
    const HARD: Self = Self {
        aid_loss: Percent(66),
        ammo_loss: Percent(33),
        misc_loss: Percent(50),
        thrown_loss: Percent(33),
        locked_factor: Percent(50),
        world_factor: Percent(100),
        creature_factor: Percent(75),
        variety: Percent(15),
        armor_condition: Percent(50),
        weapon_condition: Percent(33),
        flora_loss: Percent(33),
        mine_break: Percent(45),
    };

    pub(super) const HARDCORE: Self = Self {
        aid_loss: Percent(90),
        ammo_loss: Percent(70),
        misc_loss: Percent(80),
        thrown_loss: Percent(70),
        locked_factor: Percent(75),
        creature_factor: Percent(90),
        armor_condition: Percent(20),
        weapon_condition: Percent(10),
        flora_loss: Percent(70),
        mine_break: Percent(80),
        ..Self::HARD
    };
}

impl Default for LootRates {
    fn default() -> Self {
        Self::HARD
    }
}

/// A coherent snapshot for the loot subsystem.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LootConfig {
    general: General,
    custom: LootRates,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(default)]
struct General {
    #[serde(rename = "bEnabled")]
    enabled: u8,
    #[serde(rename = "iPreset")]
    preset: LootPreset,
    #[serde(rename = "bDirector")]
    director: u8,
}

/// A recognized loot setting failed validation.
#[derive(Debug, Error)]
pub enum LootConfigError {
    /// A preset, percentage, or INI field could not be deserialized.
    #[error(transparent)]
    Ini(#[from] serini::Error),
    /// MCM toggles are numeric booleans.
    #[error("invalid Loot setting {key}: {value}, expected 0 or 1")]
    Toggle { key: &'static str, value: u8 },
}

impl LootConfig {
    const DEFAULT: Self = Self {
        general: General {
            enabled: 0,
            preset: LootPreset::Hard,
            director: 0,
        },
        custom: LootRates::HARD,
    };

    pub(crate) fn from_ini(text: &str) -> Result<Self, LootConfigError> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Ini {
            #[serde(rename = "Loot")]
            general: General,
            #[serde(rename = "LootCustom")]
            custom: LootRates,
        }
        let Ini { general, custom } = serini::from_str(text)?;
        for (key, value) in [
            ("bEnabled", general.enabled),
            ("bDirector", general.director),
        ] {
            if value > 1 {
                return Err(LootConfigError::Toggle { key, value });
            }
        }
        Ok(Self { general, custom })
    }

    /// Whether new loot decisions are enabled.
    pub const fn enabled(self) -> bool {
        self.general.enabled != 0
    }

    /// The selected MCM profile.
    pub const fn preset(self) -> LootPreset {
        self.general.preset
    }

    /// Whether the player selected adaptive director behavior.
    pub const fn director_enabled(self) -> bool {
        self.general.director != 0
    }

    /// The independent Custom values shown in the menu.
    pub const fn custom(self) -> LootRates {
        self.custom
    }

    /// Percentages selected by the active preset.
    pub const fn rates(self) -> LootRates {
        match self.preset() {
            LootPreset::Hard => LootRates::HARD,
            LootPreset::Hardcore => LootRates::HARDCORE,
            LootPreset::Custom => self.custom,
        }
    }

    /// Resolve the static policy for a verified source and item class.
    pub fn policy(self, source: LootSource, item: LootItem) -> LootPolicy {
        if !self.enabled() {
            return LootPolicy::default();
        }
        let rates = self.rates();
        let loss = match item {
            LootItem::Aid => rates.aid_loss.0,
            LootItem::Ammo => rates.ammo_loss.0,
            LootItem::Misc => rates.misc_loss.0,
            LootItem::Thrown => rates.thrown_loss.0,
            LootItem::Other => 0,
        };
        let factor = match (source, item) {
            (LootSource::Container { locked: true }, _) => rates.locked_factor.0,
            (LootSource::Loose, _) => rates.world_factor.0,
            (LootSource::Corpse { creature: true }, LootItem::Aid | LootItem::Misc) => {
                rates.creature_factor.0
            }
            _ => 100,
        };
        LootPolicy {
            scarcity: Chance::from_scaled_percent(loss, factor),
            variety: rates.variety.chance(),
        }
    }
}

static CONFIG: RwLock<LootConfig> = RwLock::new(LootConfig::DEFAULT);

pub(super) fn publish(config: LootConfig, report_unchanged: bool) -> Option<LootConfig> {
    let previous = std::mem::replace(
        &mut *CONFIG.write().unwrap_or_else(|error| error.into_inner()),
        config,
    );
    let changed = previous != config;
    if changed || report_unchanged {
        if config.enabled() {
            let rates = config.rates();
            let director = if config.director_enabled() {
                "on"
            } else {
                "off"
            };
            log::info!(target: "LOOT", "Loot is on ({:?} preset). Director setting is {director}.", config.preset());
            log::info!(target: "LOOT",
                "Base loss rates are {}% ammo, {}% aid, {}% miscellaneous supplies, and {}% thrown weapons. Locked containers use {}% of these rates.",
                rates.ammo_loss.get(), rates.aid_loss.get(), rates.misc_loss.get(), rates.thrown_loss.get(), rates.locked_factor.get(),
            );
            log::info!(target: "LOOT",
                "Eligible worn gear keeps {}% of its armor condition and {}% of its weapon condition. Aid shuffle chance is {}%. Mine break chance is {}%.",
                rates.armor_condition.get(), rates.weapon_condition.get(), rates.variety.get(), rates.mine_break.get(),
            );
        } else {
            log::info!(target: "LOOT", "Loot is off. Fallout controls new loot.");
        }
    }
    changed.then_some(previous)
}

/// Copy the current settings without blocking an engine callback.
///
/// An unavailable snapshot keeps that opportunity native.
pub fn current_config() -> Option<LootConfig> {
    let current = CONFIG.try_read().ok()?;
    Some(*current)
}
