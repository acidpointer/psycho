//! Encounter settings read from the MCM-owned Atom.ini.

use std::sync::atomic::{AtomicU8, Ordering};

use serde::Deserialize;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(default)]
/// Validated encounter settings from Atom.ini.
pub struct EncounterConfig {
    #[serde(rename = "bEnabled")]
    enabled: u8,
    #[serde(rename = "iPace")]
    pace: u8,
    #[serde(rename = "iThreat")]
    threat: u8,
}

impl Default for EncounterConfig {
    fn default() -> Self {
        Self {
            enabled: 0,
            pace: 1,
            threat: 1,
        }
    }
}

/// A recognized encounter setting could not be read.
#[derive(Debug, Error)]
pub enum EncounterConfigError {
    /// Atom.ini could not be deserialized.
    #[error(transparent)]
    Ini(#[from] serini::Error),
    /// A value was outside the choices exposed by MCM.
    #[error("invalid Encounters setting {0}: {1}")]
    Value(&'static str, u8),
}

impl EncounterConfig {
    pub(crate) fn from_ini(text: &str) -> Result<Self, EncounterConfigError> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Ini {
            #[serde(rename = "Encounters")]
            encounters: EncounterConfig,
        }
        let config = serini::from_str::<Ini>(text)?.encounters;
        for (name, value, max) in [
            ("bEnabled", config.enabled, 1),
            ("iPace", config.pace, 2),
            ("iThreat", config.threat, 2),
        ] {
            if value > max {
                return Err(EncounterConfigError::Value(name, value));
            }
        }
        Ok(config)
    }

    /// Whether the director can admit new encounters.
    pub fn enabled(self) -> bool {
        self.enabled != 0
    }

    /// Index of the selected MCM encounter pace choice.
    pub fn pace(self) -> u8 {
        self.pace
    }

    /// Index of the selected MCM threat level choice.
    pub fn threat(self) -> u8 {
        self.threat
    }

    pub(super) fn quiet_seconds(self) -> f64 {
        [240.0, 150.0, 90.0][usize::from(self.pace)]
    }

    pub(super) fn repetitive_fights(self) -> u8 {
        [3, 2, 2][usize::from(self.pace)]
    }

    pub(super) fn retry_seconds(self) -> u64 {
        [32, 20, 15][usize::from(self.pace)]
    }

    pub(super) fn level_limit(self, level: f64) -> f64 {
        (level * [0.8, 1.25, 1.6][usize::from(self.threat)]).max(1.0)
    }

    pub(super) fn target_level(self, level: f64) -> f64 {
        (level * [0.55, 0.85, 1.2][usize::from(self.threat)]).max(1.0)
    }
}

static CONFIG: AtomicU8 = AtomicU8::new(0b01010);

/// Publish the full settings snapshot in one operation after MCM saves.
pub(crate) fn publish_config(config: EncounterConfig) {
    let packed = config.enabled | config.pace << 1 | config.threat << 3;
    if CONFIG.swap(packed, Ordering::AcqRel) != packed {
        log::info!(
            "[ENCOUNTERS] Settings enabled={} pace={} threat={}",
            config.enabled(),
            config.pace(),
            config.threat()
        );
    }
}

pub(super) fn current() -> EncounterConfig {
    let value = CONFIG.load(Ordering::Acquire);
    EncounterConfig {
        enabled: value & 1,
        pace: (value >> 1) & 3,
        threat: (value >> 3) & 3,
    }
}
