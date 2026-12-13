//! MCM-owned first-person presentation settings.
//!
//! The camera gain controls the conservative world-camera head layer, including
//! its bounded shot punch. The recoil gain scales per-shot kick on the
//! separately rendered hands/weapon camera and the world punch. The hit gain
//! scales the directional head jolt when the player is hurt. The aiming gain
//! is the fraction of head punch retained in ADS; recoil keeps a visible floor
//! there. FNV retains ownership of native locomotion cadence. Keeping those
//! projections separate prevents close-up weapon motion from visually
//! amplifying otherwise comfortable world-camera bob. A leftover
//! `fWeaponMotion` key from the withdrawn camera weapon rig is ignored like
//! any other unknown key.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use serde::Deserialize;
use thiserror::Error;

/// Complete configuration consumed by the first-person motion generator.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FirstPersonConfig {
    enabled: bool,
    camera_motion: f32,
    recoil_motion: f32,
    hit_motion: f32,
    landing_motion: f32,
    aim_motion: f32,
}

impl FirstPersonConfig {
    pub(super) const DEFAULT: Self = Self {
        enabled: false,
        camera_motion: 0.65,
        recoil_motion: 1.0,
        hit_motion: 1.0,
        landing_motion: 0.45,
        aim_motion: 0.20,
    };

    /// Deserialize the `[FirstPerson]` section and enforce safe numeric bounds.
    ///
    /// Unknown keys and sections remain accepted because MCM Extender owns the
    /// file and Atom never writes it back.
    pub fn from_ini(text: &str) -> Result<Self, FirstPersonConfigError> {
        let persisted: PersistedConfig = serini::from_str(text)?;
        let section = persisted.first_person;
        validate_finite("FirstPerson:fCameraMotion", section.camera_motion)?;
        validate_finite("FirstPerson:fRecoilMotion", section.recoil_motion)?;
        validate_finite("FirstPerson:fHitMotion", section.hit_motion)?;
        validate_finite("FirstPerson:fLandingMotion", section.landing_motion)?;
        validate_finite("FirstPerson:fAimMotion", section.aim_motion)?;
        Ok(Self {
            enabled: numeric_bool("FirstPerson:bEnabled", section.enabled)?,
            camera_motion: section.camera_motion.clamp(0.0, 1.0),
            recoil_motion: section.recoil_motion.clamp(0.0, 2.0),
            hit_motion: section.hit_motion.clamp(0.0, 2.0),
            landing_motion: section.landing_motion.clamp(0.0, 1.0),
            aim_motion: section.aim_motion.clamp(0.0, 1.0),
        })
    }

    /// Return whether first-person head and viewmodel presentation is requested.
    #[inline]
    pub const fn enabled(self) -> bool {
        self.enabled
    }

    /// Return the master world-camera head-motion gain in `[0, 1]`.
    #[inline]
    pub const fn camera_motion(self) -> f32 {
        self.camera_motion
    }

    /// Return the per-shot recoil gain in `[0, 2]`.
    #[inline]
    pub const fn recoil_motion(self) -> f32 {
        self.recoil_motion
    }

    /// Return the hit-reaction gain in `[0, 2]`.
    #[inline]
    pub const fn hit_motion(self) -> f32 {
        self.hit_motion
    }

    /// Return the landing contribution gain in `[0, 1]`.
    #[inline]
    pub const fn landing_motion(self) -> f32 {
        self.landing_motion
    }

    /// Return the fraction of weapon inertia and shot response retained while
    /// aiming.
    #[inline]
    pub const fn aim_motion(self) -> f32 {
        self.aim_motion
    }
}

impl Default for FirstPersonConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Failure to deserialize a recognized first-person setting.
#[derive(Debug, Error)]
pub enum FirstPersonConfigError {
    /// The shared INI document could not be deserialized.
    #[error("could not deserialize Atom.ini for First Person: {0}")]
    Deserialize(#[from] serini::Error),
    /// MCM's numeric boolean contract was violated.
    #[error("{field} must be 0 or 1, found {value}")]
    InvalidBoolean { field: &'static str, value: u8 },
    /// A recognized floating-point setting was NaN or infinite.
    #[error("{field} must be finite, found {value}")]
    NonFinite { field: &'static str, value: f32 },
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PersistedConfig {
    #[serde(rename = "FirstPerson")]
    first_person: FirstPersonSection,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct FirstPersonSection {
    #[serde(rename = "bEnabled")]
    enabled: u8,
    #[serde(rename = "fCameraMotion")]
    camera_motion: f32,
    #[serde(rename = "fRecoilMotion")]
    recoil_motion: f32,
    #[serde(rename = "fHitMotion")]
    hit_motion: f32,
    #[serde(rename = "fLandingMotion")]
    landing_motion: f32,
    #[serde(rename = "fAimMotion")]
    aim_motion: f32,
}

impl Default for FirstPersonSection {
    fn default() -> Self {
        let defaults = FirstPersonConfig::DEFAULT;
        Self {
            enabled: u8::from(defaults.enabled),
            camera_motion: defaults.camera_motion,
            recoil_motion: defaults.recoil_motion,
            hit_motion: defaults.hit_motion,
            landing_motion: defaults.landing_motion,
            aim_motion: defaults.aim_motion,
        }
    }
}

fn numeric_bool(field: &'static str, value: u8) -> Result<bool, FirstPersonConfigError> {
    match value {
        0 => Ok(false),
        1 => Ok(true),
        value => Err(FirstPersonConfigError::InvalidBoolean { field, value }),
    }
}

fn validate_finite(field: &'static str, value: f32) -> Result<(), FirstPersonConfigError> {
    if value.is_finite() {
        Ok(())
    } else {
        Err(FirstPersonConfigError::NonFinite { field, value })
    }
}

/// Coherent lock-free storage for the live first-person configuration.
pub(super) struct ConfigStore {
    sequence: AtomicU32,
    enabled: AtomicBool,
    camera_motion: AtomicU32,
    recoil_motion: AtomicU32,
    hit_motion: AtomicU32,
    landing_motion: AtomicU32,
    aim_motion: AtomicU32,
}

impl ConfigStore {
    pub(super) const fn new() -> Self {
        let defaults = FirstPersonConfig::DEFAULT;
        Self {
            sequence: AtomicU32::new(0),
            enabled: AtomicBool::new(defaults.enabled),
            camera_motion: AtomicU32::new(defaults.camera_motion.to_bits()),
            recoil_motion: AtomicU32::new(defaults.recoil_motion.to_bits()),
            hit_motion: AtomicU32::new(defaults.hit_motion.to_bits()),
            landing_motion: AtomicU32::new(defaults.landing_motion.to_bits()),
            aim_motion: AtomicU32::new(defaults.aim_motion.to_bits()),
        }
    }

    pub(super) fn publish(&self, config: FirstPersonConfig) {
        self.sequence.fetch_add(1, Ordering::AcqRel);
        self.enabled.store(config.enabled, Ordering::Relaxed);
        self.camera_motion
            .store(config.camera_motion.to_bits(), Ordering::Relaxed);
        self.recoil_motion
            .store(config.recoil_motion.to_bits(), Ordering::Relaxed);
        self.hit_motion
            .store(config.hit_motion.to_bits(), Ordering::Relaxed);
        self.landing_motion
            .store(config.landing_motion.to_bits(), Ordering::Relaxed);
        self.aim_motion
            .store(config.aim_motion.to_bits(), Ordering::Relaxed);
        self.sequence.fetch_add(1, Ordering::Release);
    }

    #[inline]
    pub(super) fn load(&self) -> FirstPersonConfig {
        loop {
            let before = self.begin_read();
            let config = FirstPersonConfig {
                enabled: self.enabled.load(Ordering::Relaxed),
                camera_motion: load_f32(&self.camera_motion),
                recoil_motion: load_f32(&self.recoil_motion),
                hit_motion: load_f32(&self.hit_motion),
                landing_motion: load_f32(&self.landing_motion),
                aim_motion: load_f32(&self.aim_motion),
            };
            if before == self.sequence.load(Ordering::Acquire) {
                return config;
            }
        }
    }

    fn begin_read(&self) -> u32 {
        loop {
            let sequence = self.sequence.load(Ordering::Acquire);
            if sequence & 1 == 0 {
                return sequence;
            }
            core::hint::spin_loop();
        }
    }
}

fn load_f32(source: &AtomicU32) -> f32 {
    f32::from_bits(source.load(Ordering::Relaxed))
}
