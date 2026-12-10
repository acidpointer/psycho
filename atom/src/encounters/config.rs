//! Encounter settings read from the MCM-owned Atom.ini.

use std::sync::atomic::{AtomicU32, Ordering};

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
    #[serde(rename = "iMinInterval")]
    min_interval: u16,
    #[serde(rename = "iMaxInterval")]
    max_interval: u16,
    #[serde(rename = "iSize")]
    size: u8,
}

impl Default for EncounterConfig {
    fn default() -> Self {
        Self {
            enabled: 0,
            pace: 1,
            threat: 1,
            min_interval: 120,
            max_interval: 180,
            size: 2,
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
    /// The automatic encounter interval is outside its supported bounds.
    #[error(
        "Encounters intervals must satisfy 15 <= minimum <= maximum <= 1800 seconds, found {0}..={1}"
    )]
    Interval(u16, u16),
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
            ("iSize", config.size, 3),
        ] {
            if value > max {
                return Err(EncounterConfigError::Value(name, value));
            }
        }
        if !(15..=1800).contains(&config.min_interval)
            || !(config.min_interval..=1800).contains(&config.max_interval)
        {
            return Err(EncounterConfigError::Interval(
                config.min_interval,
                config.max_interval,
            ));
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

    /// Index of the selected MCM composition choice.
    pub fn size(self) -> u8 {
        self.size
    }

    /// Inclusive automatic encounter interval bounds in active gameplay seconds.
    pub fn interval_seconds(self) -> (u16, u16) {
        (self.min_interval, self.max_interval)
    }

    pub(super) fn repetitive_fights(self) -> u8 {
        [3, 2, 2][usize::from(self.pace)]
    }
}

static CONFIG: AtomicU32 = AtomicU32::new(0b01010 | (120 << 5) | (180 << 16) | (2 << 27));

/// Publish the full settings snapshot in one operation after MCM saves.
pub(crate) fn publish_config(config: EncounterConfig) {
    let packed = u32::from(config.enabled | config.pace << 1 | config.threat << 3)
        | (u32::from(config.min_interval) << 5)
        | (u32::from(config.max_interval) << 16)
        | (u32::from(config.size) << 27);
    if CONFIG.swap(packed, Ordering::AcqRel) != packed {
        log::info!(
            "[ENCOUNTERS] Settings enabled={} pace={} threat={} size={} interval={}..={}s",
            config.enabled(),
            config.pace(),
            config.threat(),
            config.size(),
            config.min_interval,
            config.max_interval
        );
    }
}

pub(super) fn current() -> EncounterConfig {
    let value = CONFIG.load(Ordering::Acquire);
    EncounterConfig {
        enabled: (value & 1) as u8,
        pace: ((value >> 1) & 3) as u8,
        threat: ((value >> 3) & 3) as u8,
        min_interval: ((value >> 5) & 0x7ff) as u16,
        max_interval: ((value >> 16) & 0x7ff) as u16,
        size: ((value >> 27) & 3) as u8,
    }
}
