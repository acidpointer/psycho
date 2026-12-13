//! Pointer-free weapon handling profile for camera presentation.
//!
//! FNV authors no recoil, sway, or handling field on `TESObjectWEAP`; its only
//! arm lag is the pitch-only hand-follow correction in
//! `PlayerCharacter::UpdateArmRotation @0x00952290`. Atom therefore derives a
//! bounded presentation profile from authored data the engine itself uses:
//!
//! - the equipped item's effective weight from `TESObjectWEAP::GetWeight
//!   @0x004BE380`, gated by the installed weight-reduction mod exactly as the
//!   HUD and inventory do (`HasModEffectActive @0x004BDA70`);
//! - two-handed classification from `IsTwoHandedWeapon @0x00646CB0`;
//! - the automatic flag read by `GetIsAutomaticWeapon @0x00524B40`;
//! - the effective projectile count returned by `GetNumProjectiles
//!   @0x00525B20` for the shot being presented.
//!
//! - character strain from the engine's own handling rules (see
//!   [`HandlingState`]): the strength-requirement deficit computed by
//!   `0x00647810` and the crippled-arm rule of the gun-spread formula.
//!
//! The profile only shapes camera presentation. It never changes spread,
//! aim, projectile direction, fire cadence, or animation. Every output is
//! finite and clamped so unusual mod data cannot produce violent motion.
//! Curves are presentation tuning chosen for monotonic, saturating response;
//! final strength is a playtest decision exposed through MCM gains.

/// Character handling state copied with the engine's own rules.
///
/// `strength_deficit` is the clamped integer difference returned before the
/// game-setting multiply in `CombatFormulas::GetWeaponStrengthRequirement
/// Modifier @0x00647810`: zero when Strength exceeds the requirement,
/// otherwise `requirement - strength - perk_modifier` clamped to `0..=10`.
/// Arm flags are true when `0x00646800(owner, 0x1B/0x1C, 0)` reports a
/// condition of zero and `IgnoreCrippledLimbs` (AV 72) is clear.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HandlingState {
    strength_deficit: u8,
    left_arm_crippled: bool,
    right_arm_crippled: bool,
}

impl HandlingState {
    /// Construct a handling state; the deficit saturates at the engine's 10.
    pub const fn new(
        strength_deficit: u8,
        left_arm_crippled: bool,
        right_arm_crippled: bool,
    ) -> Self {
        Self {
            strength_deficit: if strength_deficit > MAX_STRENGTH_DEFICIT {
                MAX_STRENGTH_DEFICIT
            } else {
                strength_deficit
            },
            left_arm_crippled,
            right_arm_crippled,
        }
    }

    /// Return the engine-clamped strength deficit in `0..=10`.
    pub const fn strength_deficit(self) -> u8 {
        self.strength_deficit
    }

    /// Return whether the left arm is in the engine's crippled state.
    pub const fn left_arm_crippled(self) -> bool {
        self.left_arm_crippled
    }

    /// Return whether the right arm is in the engine's crippled state.
    pub const fn right_arm_crippled(self) -> bool {
        self.right_arm_crippled
    }

    /// Crippled-arm impairment for this grip in `{0, 0.5, 1}`.
    ///
    /// Mirrors the gun-spread branch at `0x00646A75..0x00646B31`: both arms
    /// crippled always penalize; one crippled arm penalizes a two-handed
    /// weapon, while a one-handed weapon is penalized only by the right arm.
    pub const fn arm_impairment(self, two_handed: bool) -> f32 {
        if self.left_arm_crippled && self.right_arm_crippled {
            1.0
        } else if self.right_arm_crippled || (two_handed && self.left_arm_crippled) {
            0.5
        } else {
            0.0
        }
    }
}

/// Weapon data copied from the live equipped form.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WeaponTraits {
    weight: f32,
    two_handed: bool,
    ranged: bool,
    automatic: bool,
    handling: HandlingState,
}

impl WeaponTraits {
    /// Construct copied weapon traits with an unimpaired character.
    pub const fn new(weight: f32, two_handed: bool, ranged: bool, automatic: bool) -> Self {
        Self {
            weight,
            two_handed,
            ranged,
            automatic,
            handling: HandlingState::new(0, false, false),
        }
    }

    /// Attach the character's copied handling state.
    pub const fn with_handling(mut self, handling: HandlingState) -> Self {
        self.handling = handling;
        self
    }
}

/// Bounded handling parameters consumed by the motion generators.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WeaponProfile {
    mass: f32,
    recoil: f32,
    automatic: bool,
    strain: f32,
}

/// Lightest presentation mass. Used for empty hands.
const MIN_MASS: f32 = 0.80;
/// Heaviest presentation mass from weight and grip alone.
const MAX_MASS: f32 = 2.20;
/// Heaviest presentation mass after character strain.
const MAX_STRAINED_MASS: f32 = 2.60;
/// Largest base kick from weight and grip alone.
const MAX_RECOIL: f32 = 1.40;
/// The engine clamps the strength deficit to this value (`0x00647842`).
const MAX_STRENGTH_DEFICIT: u8 = 10;
/// Strain contribution of a full strength deficit.
const STRAIN_FROM_STRENGTH: f32 = 0.65;
/// Strain contribution of a full arm impairment.
const STRAIN_FROM_ARMS: f32 = 0.60;
/// Extra mass fraction at full strain.
const STRAIN_MASS_GAIN: f32 = 0.30;
/// Extra kick fraction at full strain.
const STRAIN_RECOIL_GAIN: f32 = 0.45;
/// Weight at which the weight contribution reaches half its range.
const WEIGHT_HALF_SATURATION: f32 = 10.0;
/// Automatic weapons accumulate many impulses; each one is smaller.
const AUTOMATIC_SHOT_SCALE: f32 = 0.60;
/// Upper bound for one presented shot's normalized kick.
const MAX_SHOT_KICK: f32 = 1.80;

impl WeaponProfile {
    /// Profile used for empty hands or when no weapon form can be read.
    pub const UNARMED: Self = Self {
        mass: MIN_MASS,
        recoil: 0.0,
        automatic: false,
        strain: 0.0,
    };

    /// Derive a bounded profile from copied weapon traits.
    pub fn from_traits(traits: WeaponTraits) -> Self {
        let weight = if traits.weight.is_finite() {
            traits.weight.clamp(0.0, 200.0)
        } else {
            0.0
        };
        // Saturating weight curve: 0 -> 0, 10 -> 0.5, 30 -> 0.75.
        let heft = weight / (weight + WEIGHT_HALF_SATURATION);
        let grip = if traits.two_handed { 1.25 } else { 1.0 };
        let base_mass = (grip * (0.80 + heft)).clamp(MIN_MASS, MAX_MASS);
        let base_recoil = if traits.ranged {
            let grip_kick = if traits.two_handed { 1.0 } else { 0.85 };
            (grip_kick * (0.70 + 0.60 * heft)).clamp(0.0, MAX_RECOIL)
        } else {
            0.0
        };
        // A weak or crippled character carries the same weapon as if it were
        // heavier: slower, wider, and with a harder kick.
        let strength =
            f32::from(traits.handling.strength_deficit()) / f32::from(MAX_STRENGTH_DEFICIT);
        let arms = traits.handling.arm_impairment(traits.two_handed);
        let strain = STRAIN_FROM_STRENGTH
            .mul_add(strength, STRAIN_FROM_ARMS * arms)
            .clamp(0.0, 1.0);
        Self {
            mass: (base_mass * STRAIN_MASS_GAIN.mul_add(strain, 1.0))
                .clamp(MIN_MASS, MAX_STRAINED_MASS),
            recoil: (base_recoil * STRAIN_RECOIL_GAIN.mul_add(strain, 1.0))
                .clamp(0.0, MAX_SHOT_KICK),
            automatic: traits.automatic,
            strain,
        }
    }

    /// Presentation mass in `[0.8, 2.6]`.
    #[inline]
    pub const fn mass(self) -> f32 {
        self.mass
    }

    /// Character strain in `[0, 1]` from strength deficit and crippled arms.
    #[inline]
    pub const fn strain(self) -> f32 {
        self.strain
    }

    /// Base single-shot kick in `[0, 1.8]`; zero for melee and empty hands.
    #[inline]
    pub const fn recoil(self) -> f32 {
        self.recoil
    }

    /// Whether the weapon fires automatically.
    #[inline]
    pub const fn automatic(self) -> bool {
        self.automatic
    }

    /// Normalized kick for one presented shot with `projectiles` pellets.
    ///
    /// Multi-projectile weapons kick harder with a saturating bonus; automatic
    /// weapons scale each shot down because sustained fire accumulates.
    pub fn shot_kick(self, projectiles: u8) -> f32 {
        let pellets = f32::from(projectiles.max(1));
        let spread_bonus = 1.0 + 0.45 * smooth01((pellets - 1.0) / 7.0);
        let cadence = if self.automatic {
            AUTOMATIC_SHOT_SCALE
        } else {
            1.0
        };
        (self.recoil * spread_bonus * cadence).clamp(0.0, MAX_SHOT_KICK)
    }

    /// Angular frequency multiplier: heavier weapons respond more slowly.
    #[inline]
    pub fn frequency_scale(self) -> f32 {
        self.mass.max(MIN_MASS).sqrt().recip()
    }
}

impl Default for WeaponProfile {
    fn default() -> Self {
        Self::UNARMED
    }
}

fn smooth01(value: f32) -> f32 {
    let value = value.clamp(0.0, 1.0);
    value * value * (3.0 - 2.0 * value)
}

#[cfg(test)]
mod tests {
    use super::{HandlingState, WeaponProfile, WeaponTraits};

    #[test]
    fn heavier_two_handed_weapons_have_more_mass_and_kick() {
        let pistol = WeaponProfile::from_traits(WeaponTraits::new(3.0, false, true, false));
        let rifle = WeaponProfile::from_traits(WeaponTraits::new(8.0, true, true, false));
        let heavy = WeaponProfile::from_traits(WeaponTraits::new(30.0, true, true, true));
        assert!(pistol.mass() < rifle.mass() && rifle.mass() < heavy.mass());
        assert!(pistol.recoil() < rifle.recoil() && rifle.recoil() < heavy.recoil());
        assert!(heavy.frequency_scale() < pistol.frequency_scale());
    }

    #[test]
    fn invalid_or_extreme_data_stays_bounded() {
        for weight in [f32::NAN, f32::INFINITY, -50.0, 1.0e9] {
            let profile = WeaponProfile::from_traits(WeaponTraits::new(weight, true, true, false));
            assert!((0.8..=2.2).contains(&profile.mass()));
            assert!((0.0..=1.4).contains(&profile.recoil()));
            assert!(profile.shot_kick(u8::MAX) <= 1.8);
            let strained = WeaponProfile::from_traits(
                WeaponTraits::new(weight, true, true, false).with_handling(HandlingState::new(
                    u8::MAX,
                    true,
                    true,
                )),
            );
            assert!((0.8..=2.6).contains(&strained.mass()));
            assert!((0.0..=1.8).contains(&strained.recoil()));
            assert!((0.0..=1.0).contains(&strained.strain()));
            assert!(strained.shot_kick(u8::MAX) <= 1.8);
        }
    }

    #[test]
    fn crippled_arms_follow_the_engine_grip_rule() {
        let left = HandlingState::new(0, true, false);
        let right = HandlingState::new(0, false, true);
        let both = HandlingState::new(0, true, true);
        assert_eq!(left.arm_impairment(false), 0.0);
        assert_eq!(left.arm_impairment(true), 0.5);
        assert_eq!(right.arm_impairment(false), 0.5);
        assert_eq!(right.arm_impairment(true), 0.5);
        assert_eq!(both.arm_impairment(false), 1.0);
        assert_eq!(HandlingState::default().arm_impairment(true), 0.0);
        assert_eq!(HandlingState::new(200, false, false).strength_deficit(), 10);
    }

    #[test]
    fn strain_makes_the_same_weapon_heavier_and_kick_harder() {
        let rifle = WeaponTraits::new(8.0, true, true, false);
        let fit = WeaponProfile::from_traits(rifle);
        let weak =
            WeaponProfile::from_traits(rifle.with_handling(HandlingState::new(6, false, false)));
        let crippled =
            WeaponProfile::from_traits(rifle.with_handling(HandlingState::new(10, true, true)));
        assert_eq!(fit.strain(), 0.0);
        assert!(0.0 < weak.strain() && weak.strain() < crippled.strain());
        assert_eq!(crippled.strain(), 1.0);
        assert!(fit.mass() < weak.mass() && weak.mass() < crippled.mass());
        assert!(fit.recoil() < weak.recoil() && weak.recoil() < crippled.recoil());
        // A left-arm cripple does not affect a one-handed pistol.
        let pistol = WeaponTraits::new(3.0, false, true, false);
        assert_eq!(
            WeaponProfile::from_traits(pistol.with_handling(HandlingState::new(0, true, false))),
            WeaponProfile::from_traits(pistol)
        );
    }

    #[test]
    fn melee_has_no_shot_kick_and_pellets_increase_kick() {
        let melee = WeaponProfile::from_traits(WeaponTraits::new(10.0, true, false, false));
        assert_eq!(melee.shot_kick(1), 0.0);
        let shotgun = WeaponProfile::from_traits(WeaponTraits::new(8.0, true, true, false));
        assert!(shotgun.shot_kick(8) > shotgun.shot_kick(1));
        let automatic = WeaponProfile::from_traits(WeaponTraits::new(8.0, true, true, true));
        assert!(automatic.shot_kick(1) < shotgun.shot_kick(1));
    }
}
