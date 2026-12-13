//! Frame-rate-independent first-person motion synthesis.
//!
//! The generator consumes engine time, support-relative world velocity, the
//! logical view heading, native locomotion state and movement admission,
//! logical look deltas, aiming state, the classified native weapon action, a
//! pointer-free weapon profile, a count of authoritative player shots, and an
//! optional view-relative hit reaction. It never reads devices or engine
//! memory itself.
//!
//! Two layers are produced:
//!
//! - a restrained world-camera head layer: distance-driven gait, one-shot
//!   landing compression, a recovering shot punch, and a directional hit jolt
//!   when the player is hurt. Translation stays near one game unit and rotation
//!   stays within about three degrees because it moves the whole world image;
//! - per-shot recoil on FNV's separately projected hands/weapon camera:
//!   exactly integrated damped springs for muzzle rise, a deterministic
//!   horizontal pattern, and kick-back, whose frequency and strength follow
//!   the weapon's presentation mass (including character strain). Impulses
//!   accumulate under automatic fire and recover on their own.
//!
//! Look- and movement-driven weapon motion is deliberately absent from the
//! hands camera: rotating that camera moves arms and weapon as one rigid block
//! on top of FNV's authored animation, which playtesting rejected (2026-12-13).
//! Weapon inertia belongs on the first-person skeleton after animation.
//!
//! FNV has no native view bob or recoil kick; its weapon graph keeps sole
//! ownership of locomotion cadence and authored action poses. Authored reload,
//! equip, stagger, and scripted-style actions attenuate recoil with a smooth
//! envelope instead of cutting it. Every result is zero-centered and bounded
//! before it can reach a native transform; idle springs settle to exact
//! identity.

use core::f32::consts::PI;
use core::f64::consts::TAU;

use super::hit::HitImpulse;
use super::pose::pivot_offset;
use super::spring::DampedSpring;
use super::weapon_profile::WeaponProfile;
use super::{CameraPose, FirstPersonConfig};

const MAX_STEP_SECONDS: f32 = 0.100;
const GAIT_START_RATE: f32 = 10.0;
const GAIT_STOP_RATE: f32 = 7.0;
const GAIT_CADENCE_FILTER_RATE: f32 = 10.0;
const MAX_FULL_STRIDE_HZ: f32 = 1.6;
const AIM_BLEND_RATE: f32 = 14.0;
const ACTION_BLEND_RATE: f32 = 14.0;
const LANDING_DEAD_ZONE: f32 = 120.0;
const LANDING_SATURATION: f32 = 620.0;
const ENVELOPE_SETTLE_EPSILON: f32 = 1.0e-5;
const HEAD_GAIT_ROLL_RADIANS: f32 = 0.0065;
const HEAD_GAIT_PITCH_RADIANS: f32 = 0.0045;
const HEAD_LANDING_PITCH_RADIANS: f32 = 0.012;
const HEAD_LANDING_UNITS: f32 = 1.10;
const MAX_HEAD_PITCH_RADIANS: f32 = 0.035;
const IMPULSE_SETTLE_RATE: f32 = 9.0;

// Weapon rig presentation tuning. These are design constants, not engine
// facts: they set the response shape, while MCM gains own final strength.
/// Retained rig fraction while an authored non-combat action owns the hands.
const AUTHORED_ACTION_GAIN: f32 = 0.35;
/// Recoil rotates about a point this far ahead of the eye (game units), so
/// the muzzle rises while the weapon stays in the hands.
const RECOIL_PIVOT_FORWARD: f32 = 12.0;
/// Recoil springs.
const RECOIL_FREQUENCY: f32 = 16.0;
const RECOIL_DAMPING: f32 = 0.58;
const RECOIL_BACK_FREQUENCY: f32 = 24.0;
const RECOIL_BACK_DAMPING: f32 = 0.70;
const RECOIL_PITCH_VELOCITY: f32 = 0.55;
const RECOIL_YAW_RATIO: f32 = 0.35;
const RECOIL_BACK_VELOCITY: f32 = 14.0;
const RECOIL_ROLL_FROM_YAW: f32 = 0.50;
/// Minimum recoil fraction retained in ADS so sights still visibly kick.
const ADS_RECOIL_FLOOR: f32 = 0.45;
/// Fraction of hip kick-back removed in ADS to keep sights off the near plane.
const ADS_KICKBACK_REDUCTION: f32 = 0.70;
/// World-camera shot punch.
const PUNCH_FREQUENCY: f32 = 18.0;
const PUNCH_DAMPING: f32 = 0.72;
const PUNCH_PITCH_VELOCITY: f32 = 0.40;
/// Coalesced shots presented in one update.
const MAX_SHOTS_PER_UPDATE: u8 = 4;
/// Golden angle in radians; gives a deterministic, non-repeating yaw pattern.
const RECOIL_PATTERN_STEP: f32 = 2.399_963;
// Hit reaction: an underdamped head jolt with a slight rebound.
const HIT_FREQUENCY: f32 = 13.0;
const HIT_DAMPING: f32 = 0.50;
/// Head yaw velocity (rad/s) for a full-strength hit from the side.
const HIT_YAW_VELOCITY: f32 = 0.90;
/// Head pitch velocity (rad/s) for a full-strength hit from the front.
const HIT_PITCH_VELOCITY: f32 = 1.10;
/// Bounds of the hit component of the head layer.
const MAX_HIT_YAW_RADIANS: f32 = 0.050;
const MAX_HIT_PITCH_RADIANS: f32 = 0.055;
/// Bounded world and relative-viewmodel bases for one accepted update.
///
/// The public composite accessor preserves the logical head-plus-weapon pose
/// used by pure motion consumers. The frame publisher applies only the
/// relative pose to FNV's separately projected close-up weapon camera; copying
/// the world head layer there visibly amplifies it through viewmodel parallax.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GeneratedMotion {
    world_pose: CameraPose,
    relative_viewmodel_pose: CameraPose,
    head_rotation: [f32; 3],
}

impl GeneratedMotion {
    /// An exact identity result which performs no camera write.
    pub const IDENTITY: Self = Self {
        world_pose: CameraPose::IDENTITY,
        relative_viewmodel_pose: CameraPose::IDENTITY,
        head_rotation: [0.0; 3],
    };

    /// Return the additive world-camera translation base.
    pub const fn world_pose(self) -> CameraPose {
        self.world_pose
    }

    /// Return logical head translation plus additive hands/weapon motion.
    pub const fn viewmodel_pose(self) -> CameraPose {
        let common = self.world_pose.translation();
        let relative = self.relative_viewmodel_pose.translation();
        CameraPose::new(
            [
                common[0] + relative[0],
                common[1] + relative[1],
                common[2] + relative[2],
            ],
            self.relative_viewmodel_pose.rotation(),
        )
    }

    /// Return only motion Atom may add to the close-up weapon projection.
    pub const fn relative_viewmodel_pose(self) -> CameraPose {
        self.relative_viewmodel_pose
    }

    /// Return world render-only `[roll, yaw, pitch]` head rotation.
    ///
    /// The frame publisher composes this onto the world pose only. Keeping it
    /// separate mirrors third-person motion's render layer and prevents the
    /// close-up weapon projection from magnifying it.
    pub const fn head_rotation(self) -> [f32; 3] {
        self.head_rotation
    }
}

/// Native character-controller locomotion classification.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum LocomotionState {
    /// The controller is supported by walkable ground.
    #[default]
    Grounded,
    /// The controller is in its jump transition.
    Jumping,
    /// The controller is unsupported and falling or rising.
    Airborne,
    /// The native state is not suitable for first-person gait.
    Unsupported,
}

/// Classified native `GetCurrentAnimAction` ownership of the hands.
///
/// FNV's `ANIMATION_ACTION` enum is `-1` None, `0/1` equip/unequip, `2..=6`
/// attack phases, `7` block, `8` hit recoil, `9` and `15..=17` reload, `10`
/// stagger, `11` dodge, `12..=14` lower-body, special-idle, and scripted
/// waits. Unknown values fail closed to [`WeaponAction::Authored`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WeaponAction {
    /// No native action owns the hands.
    #[default]
    Free,
    /// Attack, block, or hit recoil: the rig remains fully active.
    Combat,
    /// Any other authored action: the rig is smoothly attenuated.
    Authored,
}

impl WeaponAction {
    /// Classify a native `GetCurrentAnimAction` result.
    pub const fn from_native(action: i16) -> Self {
        match action {
            -1 => Self::Free,
            2..=8 => Self::Combat,
            _ => Self::Authored,
        }
    }

    const fn gain(self) -> f32 {
        match self {
            Self::Free | Self::Combat => 1.0,
            Self::Authored => AUTHORED_ACTION_GAIN,
        }
    }
}

/// One immutable input to the first-person motion generator.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MotionInput {
    delta_seconds: f32,
    relative_velocity: [f32; 3],
    locomotion: LocomotionState,
    directional_locomotion: bool,
    look_delta: [f32; 2],
    aiming: bool,
    weapon_action: WeaponAction,
    view_yaw: f32,
    weapon: WeaponProfile,
    shots: u8,
    projectiles: u8,
    hit: Option<HitImpulse>,
}

impl MotionInput {
    /// Construct a sample with an unarmed profile, zero heading, and no shots.
    pub const fn new(
        delta_seconds: f32,
        relative_velocity: [f32; 3],
        locomotion: LocomotionState,
        directional_locomotion: bool,
        look_delta: [f32; 2],
        aiming: bool,
        weapon_action: WeaponAction,
    ) -> Self {
        Self {
            delta_seconds,
            relative_velocity,
            locomotion,
            directional_locomotion,
            look_delta,
            aiming,
            weapon_action,
            view_yaw: 0.0,
            weapon: WeaponProfile::UNARMED,
            shots: 0,
            projectiles: 1,
            hit: None,
        }
    }

    /// Return this sample with a logical view yaw in radians.
    ///
    /// FNV's heading convention places forward at `(sin yaw, cos yaw)` and
    /// right at `(cos yaw, -sin yaw)` in world XY.
    #[must_use]
    pub const fn with_view_yaw(mut self, view_yaw: f32) -> Self {
        self.view_yaw = view_yaw;
        self
    }

    /// Return this sample with the equipped weapon's presentation profile.
    #[must_use]
    pub const fn with_weapon(mut self, weapon: WeaponProfile) -> Self {
        self.weapon = weapon;
        self
    }

    /// Return this sample with authoritative player shots since the last
    /// advancing update and the latest effective projectile count.
    #[must_use]
    pub const fn with_shots(mut self, shots: u8, projectiles: u8) -> Self {
        self.shots = shots;
        self.projectiles = projectiles;
        self
    }

    /// Return this sample with a view-relative hit reaction to present.
    #[must_use]
    pub const fn with_hit(mut self, hit: Option<HitImpulse>) -> Self {
        self.hit = hit;
        self
    }

    /// Return the look delta replaced by the frame owner's measured value.
    #[must_use]
    pub const fn with_look_delta(mut self, look_delta: [f32; 2]) -> Self {
        self.look_delta = look_delta;
        self
    }

    /// Engine seconds elapsed since the previous accepted update.
    pub const fn delta_seconds(self) -> f32 {
        self.delta_seconds
    }

    /// Support-relative world velocity in game units per second.
    pub const fn relative_velocity(self) -> [f32; 3] {
        self.relative_velocity
    }

    /// Native controller locomotion state.
    pub const fn locomotion(self) -> LocomotionState {
        self.locomotion
    }

    /// Whether the native mover has directional locomotion input.
    pub const fn directional_locomotion(self) -> bool {
        self.directional_locomotion
    }

    /// Logical `[yaw, pitch]` change since the previous update.
    ///
    /// Validated with the sample but not presented: neither camera reacts to
    /// look motion (the hands-camera look sway was withdrawn 2026-12-13).
    pub const fn look_delta(self) -> [f32; 2] {
        self.look_delta
    }

    /// Native aiming state.
    pub const fn aiming(self) -> bool {
        self.aiming
    }

    /// Classified native weapon action.
    pub const fn weapon_action(self) -> WeaponAction {
        self.weapon_action
    }

    /// Logical view yaw in radians.
    pub const fn view_yaw(self) -> f32 {
        self.view_yaw
    }

    /// Equipped weapon presentation profile.
    pub const fn weapon(self) -> WeaponProfile {
        self.weapon
    }

    /// Player shots to present in this update.
    pub const fn shots(self) -> u8 {
        self.shots
    }

    /// Effective projectile count of the latest player shot.
    pub const fn projectiles(self) -> u8 {
        self.projectiles
    }

    /// Hit reaction to present in this update.
    pub const fn hit(self) -> Option<HitImpulse> {
        self.hit
    }

    fn finite(self) -> bool {
        self.delta_seconds.is_finite()
            && self.view_yaw.is_finite()
            && self.relative_velocity.into_iter().all(f32::is_finite)
            && self.look_delta.into_iter().all(f32::is_finite)
            && self.hit.is_none_or(|hit| {
                hit.strength().is_finite()
                    && hit
                        .direction()
                        .is_none_or(|direction| direction.into_iter().all(f32::is_finite))
            })
    }
}

/// Persistent first-person motion state.
#[derive(Clone, Copy, Debug)]
pub struct MotionGenerator {
    gait_phase: f64,
    gait_frequency: f32,
    gait_envelope: f32,
    aim_weight: f32,
    action_gain: f32,
    recoil_pitch: DampedSpring,
    recoil_yaw: DampedSpring,
    recoil_back: DampedSpring,
    punch_pitch: DampedSpring,
    hit_yaw: DampedSpring,
    hit_pitch: DampedSpring,
    shot_index: u32,
    was_airborne: bool,
    minimum_air_velocity: f32,
    landing_amplitude: f32,
    landing_age: f32,
}

impl MotionGenerator {
    /// A generator at rest.
    pub const fn new() -> Self {
        Self {
            gait_phase: 0.0,
            gait_frequency: 0.0,
            gait_envelope: 0.0,
            aim_weight: 0.0,
            action_gain: 1.0,
            recoil_pitch: DampedSpring::new(),
            recoil_yaw: DampedSpring::new(),
            recoil_back: DampedSpring::new(),
            punch_pitch: DampedSpring::new(),
            hit_yaw: DampedSpring::new(),
            hit_pitch: DampedSpring::new(),
            shot_index: 0,
            was_airborne: false,
            minimum_air_velocity: 0.0,
            landing_amplitude: 0.0,
            landing_age: 0.0,
        }
    }

    /// Return every layer to rest.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Advance by one accepted native update and return the bounded poses.
    pub fn update(&mut self, input: MotionInput, config: FirstPersonConfig) -> GeneratedMotion {
        if !config.enabled()
            || (config.camera_motion() == 0.0
                && config.recoil_motion() == 0.0
                && config.hit_motion() == 0.0)
            || !input.finite()
            || input.delta_seconds <= 0.0
            || input.delta_seconds > MAX_STEP_SECONDS
            || input.locomotion == LocomotionState::Unsupported
        {
            self.reset();
            return GeneratedMotion::IDENTITY;
        }

        let dt = input.delta_seconds;
        let speed = input.relative_velocity[0].hypot(input.relative_velocity[1]);
        let grounded = input.locomotion == LocomotionState::Grounded;
        let gait_admitted = grounded && input.directional_locomotion;
        self.update_gait(gait_admitted, speed, dt);
        self.update_landing(input.locomotion, input.relative_velocity[2], dt);
        self.was_airborne = matches!(
            input.locomotion,
            LocomotionState::Jumping | LocomotionState::Airborne
        );

        self.aim_weight =
            approach_exponential(self.aim_weight, f32::from(input.aiming), AIM_BLEND_RATE, dt);
        self.action_gain = approach_exponential(
            self.action_gain,
            input.weapon_action.gain(),
            ACTION_BLEND_RATE,
            dt,
        );

        let frequency_scale = input.weapon.frequency_scale();
        self.update_recoil(input, config, dt, frequency_scale);
        self.update_hit(input.hit, config, dt);

        let gait = self.gait_envelope * self.gait_envelope;
        let world_head = self.world_head(input.aiming, gait, config);
        let Some(world_pose) = bounded_world_pose(world_head.0, [0.0; 3]) else {
            self.reset();
            return GeneratedMotion::IDENTITY;
        };
        let Some(head_rotation) = bounded_head_rotation(world_head.1, self.hit_rotation()) else {
            self.reset();
            return GeneratedMotion::IDENTITY;
        };
        let Some(relative_viewmodel_pose) = self.viewmodel_pose() else {
            self.reset();
            return GeneratedMotion::IDENTITY;
        };
        GeneratedMotion {
            world_pose,
            relative_viewmodel_pose,
            head_rotation,
        }
    }

    /// Current gait phase in radians.
    pub fn gait_phase(&self) -> f64 {
        self.gait_phase
    }

    fn update_gait(&mut self, gait_admitted: bool, speed: f32, dt: f32) {
        let gait_target = if gait_admitted {
            smooth01((speed - 4.0) / 90.0)
        } else {
            0.0
        };
        let gait_rate = if gait_target > self.gait_envelope {
            GAIT_START_RATE
        } else {
            GAIT_STOP_RATE
        };
        self.gait_envelope = approach_exponential(self.gait_envelope, gait_target, gait_rate, dt);

        let frequency_target = if gait_admitted && speed > 4.0 {
            // A continuously interpolated stride avoids cadence jumps at an
            // arbitrary walk/run threshold while preserving distance phase.
            // Extreme SpeedMult values and physics spikes are capped at a
            // comfort-safe presentation cadence instead of turning the camera
            // waveform into high-frequency shake.
            let stride_mix = smooth01((speed - 55.0) / 170.0);
            let stride_length = 92.0 + (158.0 - 92.0) * stride_mix;
            (speed / stride_length).min(MAX_FULL_STRIDE_HZ)
        } else {
            0.0
        };
        // Filter derived cadence rather than phase, and integrate the
        // exponential analytically so equal elapsed time produces the same
        // phase at 30, 60, 120, or irregular update partitions.
        let (frequency, stride_cycles) = approach_exponential_integrated(
            self.gait_frequency,
            frequency_target,
            GAIT_CADENCE_FILTER_RATE,
            dt,
        );
        self.gait_frequency = frequency;
        if gait_admitted {
            self.gait_phase = (self.gait_phase + TAU * f64::from(stride_cycles.max(0.0))) % TAU;
        }
    }

    /// Recoil: one impulse per presented shot; recovery is the spring itself.
    fn update_recoil(
        &mut self,
        input: MotionInput,
        config: FirstPersonConfig,
        dt: f32,
        frequency_scale: f32,
    ) {
        let shots = input.shots.min(MAX_SHOTS_PER_UPDATE);
        if shots > 0 {
            let kick = input.weapon.shot_kick(input.projectiles) * config.recoil_motion();
            let ads = 1.0 + (ADS_RECOIL_FLOOR.max(config.aim_motion()) - 1.0) * self.aim_weight;
            let kickback = 1.0 - ADS_KICKBACK_REDUCTION * self.aim_weight;
            for _ in 0..shots {
                self.shot_index = self.shot_index.wrapping_add(1);
                // Deterministic quasi-random horizontal component: varied
                // shot to shot, identical for identical histories.
                let pattern = (self.shot_index as f32 * RECOIL_PATTERN_STEP).sin();
                // Negative weapon-camera pitch raises the weapon on screen.
                self.recoil_pitch
                    .add_impulse(-RECOIL_PITCH_VELOCITY * kick * ads);
                self.recoil_yaw
                    .add_impulse(pattern * RECOIL_YAW_RATIO * RECOIL_PITCH_VELOCITY * kick * ads);
                self.recoil_back
                    .add_impulse(RECOIL_BACK_VELOCITY * kick * kickback);
                self.punch_pitch.add_impulse(PUNCH_PITCH_VELOCITY * kick);
            }
        }
        let frequency = RECOIL_FREQUENCY * frequency_scale;
        self.recoil_pitch
            .advance(0.0, frequency, RECOIL_DAMPING, dt);
        self.recoil_yaw.advance(0.0, frequency, RECOIL_DAMPING, dt);
        self.recoil_back.advance(
            0.0,
            RECOIL_BACK_FREQUENCY * frequency_scale,
            RECOIL_BACK_DAMPING,
            dt,
        );
        self.punch_pitch
            .advance(0.0, PUNCH_FREQUENCY * frequency_scale, PUNCH_DAMPING, dt);
    }

    /// Hit reaction: a directional world-camera head jolt.
    ///
    /// The springs are never reset by an action; consecutive hits add.
    fn update_hit(&mut self, hit: Option<HitImpulse>, config: FirstPersonConfig, dt: f32) {
        if let Some(hit) = hit {
            let gain = config.hit_motion();
            let [yaw, pitch] = hit.head_velocity(HIT_YAW_VELOCITY, HIT_PITCH_VELOCITY);
            self.hit_yaw.add_impulse(yaw * gain);
            self.hit_pitch.add_impulse(pitch * gain);
        }
        self.hit_yaw.advance(0.0, HIT_FREQUENCY, HIT_DAMPING, dt);
        self.hit_pitch.advance(0.0, HIT_FREQUENCY, HIT_DAMPING, dt);
    }

    /// Render-only head rotation from the hit springs.
    ///
    /// The configured gain is applied to the impulses, so a live change never
    /// rescales a jolt already in flight.
    fn hit_rotation(&self) -> [f32; 2] {
        [self.hit_yaw.position(), self.hit_pitch.position()]
    }

    /// World head translation and render-only rotation.
    fn world_head(
        &self,
        aiming: bool,
        gait: f32,
        config: FirstPersonConfig,
    ) -> ([f32; 3], [f32; 3]) {
        let phase = self.gait_phase as f32;
        let side = phase.sin();
        // One smooth vertical event per footfall. A fourth harmonic amplified
        // a normal sprint into visible rapid shake.
        let vertical = (2.0 * phase - PI * 0.5).sin();
        let landing =
            landing_curve(self.landing_amplitude, self.landing_age) * config.landing_motion();
        // Aiming removes locomotion and landing immediately; leaving it fades
        // back through the analytic aim envelope.
        let world_gain = if aiming {
            0.0
        } else {
            config.camera_motion() * (1.0 - self.aim_weight)
        };
        let punch_precision = if aiming {
            config.aim_motion()
        } else {
            1.0 + (config.aim_motion() - 1.0) * self.aim_weight
        };
        let punch = self.punch_pitch.position() * config.camera_motion() * punch_precision;
        let translation = [
            0.0,
            (vertical * 0.24 * gait + landing * HEAD_LANDING_UNITS) * world_gain,
            side * 0.08 * gait * world_gain,
        ];
        let rotation = [
            -side * HEAD_GAIT_ROLL_RADIANS * gait * world_gain,
            0.0,
            (vertical * HEAD_GAIT_PITCH_RADIANS * gait + landing * HEAD_LANDING_PITCH_RADIANS)
                * world_gain
                + punch,
        ];
        (translation, rotation)
    }

    /// Compose recoil onto the hands/weapon camera.
    fn viewmodel_pose(&self) -> Option<CameraPose> {
        let recoil_gain = self.action_gain;
        let recoil_yaw = self.recoil_yaw.position() * recoil_gain;
        let recoil_pitch = self.recoil_pitch.position() * recoil_gain;
        let rotation = [-recoil_yaw * RECOIL_ROLL_FROM_YAW, recoil_yaw, recoil_pitch];
        let rotation = bounded_viewmodel_rotation(rotation)?;
        // Rotate about a point ahead of the eye so the muzzle rises while
        // the weapon stays in the hands.
        let pivot = pivot_offset(rotation, RECOIL_PIVOT_FORWARD)?;
        let translation = [
            pivot[0] + self.recoil_back.position() * recoil_gain,
            pivot[1],
            pivot[2],
        ];
        bounded_viewmodel_translation(translation)
            .map(|translation| CameraPose::new(translation, rotation))
    }

    /// Start the head landing envelope on the first grounded sample.
    fn update_landing(&mut self, state: LocomotionState, vertical_velocity: f32, dt: f32) {
        let airborne = matches!(state, LocomotionState::Jumping | LocomotionState::Airborne);
        if airborne {
            if !self.was_airborne {
                self.minimum_air_velocity = vertical_velocity.min(0.0);
            } else {
                self.minimum_air_velocity = self.minimum_air_velocity.min(vertical_velocity);
            }
        } else if self.was_airborne {
            let downward_speed = -self.minimum_air_velocity;
            let strength = smooth01(
                (downward_speed - LANDING_DEAD_ZONE) / (LANDING_SATURATION - LANDING_DEAD_ZONE),
            );
            if strength > 0.0 {
                self.landing_amplitude = self.landing_amplitude.max(strength);
                self.landing_age = 0.0;
            }
            self.minimum_air_velocity = 0.0;
        }
        if self.landing_amplitude > 0.0 {
            self.landing_age += dt;
            if self.landing_age >= 0.8 {
                self.landing_amplitude = 0.0;
                self.landing_age = 0.0;
            }
        }
    }
}

impl Default for MotionGenerator {
    fn default() -> Self {
        Self::new()
    }
}

fn approach_exponential(current: f32, target: f32, rate: f32, dt: f32) -> f32 {
    let next = target + (current - target) * (-rate * dt).exp();
    if (next - target).abs() <= ENVELOPE_SETTLE_EPSILON {
        target
    } else {
        next
    }
}

fn approach_exponential_integrated(current: f32, target: f32, rate: f32, dt: f32) -> (f32, f32) {
    let decay = (-rate * dt).exp();
    let next = target + (current - target) * decay;
    let integral = target * dt + (current - target) * (1.0 - decay) / rate;
    let settled = if (next - target).abs() <= ENVELOPE_SETTLE_EPSILON {
        target
    } else {
        next
    };
    (settled, integral)
}

fn smooth01(value: f32) -> f32 {
    let value = value.clamp(0.0, 1.0);
    value * value * (3.0 - 2.0 * value)
}

fn landing_curve(amplitude: f32, age: f32) -> f32 {
    // The difference of decays begins at zero, compresses once, and returns
    // monotonically from its single trough without an oscillatory bounce.
    -amplitude * 1.55 * ((-IMPULSE_SETTLE_RATE * age).exp() - (-32.0 * age).exp())
}

fn bounded_world_pose(translation: [f32; 3], rotation: [f32; 3]) -> Option<CameraPose> {
    if !translation.into_iter().chain(rotation).all(f32::is_finite) {
        return None;
    }
    Some(CameraPose::new(
        [
            translation[0].clamp(-0.10, 0.10),
            translation[1].clamp(-1.60, 0.50),
            translation[2].clamp(-0.15, 0.15),
        ],
        [rotation[0].clamp(-0.006, 0.006), 0.0, 0.0],
    ))
}

/// Bound the gait/landing/punch head layer and the hit jolt separately.
///
/// Locomotion stays sub-degree; only the transient hit jolt may turn the head
/// in yaw and reach about three degrees.
fn bounded_head_rotation(rotation: [f32; 3], hit: [f32; 2]) -> Option<[f32; 3]> {
    rotation
        .into_iter()
        .chain(hit)
        .all(f32::is_finite)
        .then(|| {
            [
                rotation[0].clamp(-HEAD_GAIT_ROLL_RADIANS, HEAD_GAIT_ROLL_RADIANS),
                hit[0].clamp(-MAX_HIT_YAW_RADIANS, MAX_HIT_YAW_RADIANS),
                rotation[2].clamp(-MAX_HEAD_PITCH_RADIANS, MAX_HEAD_PITCH_RADIANS)
                    + hit[1].clamp(-MAX_HIT_PITCH_RADIANS, MAX_HIT_PITCH_RADIANS),
            ]
        })
}

fn bounded_viewmodel_rotation(rotation: [f32; 3]) -> Option<[f32; 3]> {
    rotation.into_iter().all(f32::is_finite).then(|| {
        [
            rotation[0].clamp(-0.06, 0.06),
            rotation[1].clamp(-0.08, 0.08),
            rotation[2].clamp(-0.07, 0.07),
        ]
    })
}

fn bounded_viewmodel_translation(translation: [f32; 3]) -> Option<[f32; 3]> {
    translation.into_iter().all(f32::is_finite).then(|| {
        [
            // Forward motion moves the eye toward the weapon; keep it smaller
            // than backward motion so authored geometry stays off the near
            // plane.
            translation[0].clamp(-1.0, 0.8),
            translation[1].clamp(-2.0, 2.0),
            translation[2].clamp(-2.0, 2.0),
        ]
    })
}

#[cfg(test)]
mod tests {
    use super::landing_curve;

    #[test]
    fn landing_response_has_one_compression_and_returns_toward_zero() {
        let values = [0.0, 0.03, 0.06, 0.12, 0.24, 0.48].map(|age| landing_curve(1.0, age));
        assert_eq!(values[0], 0.0);
        assert!(values[1] < 0.0);
        let minimum = values
            .iter()
            .enumerate()
            .min_by(|left, right| left.1.total_cmp(right.1))
            .map(|(index, _)| index)
            .expect("landing samples");
        assert!(minimum > 0 && minimum < values.len() - 1);
        assert!(values[minimum..].windows(2).all(|pair| pair[1] >= pair[0]));
    }
}
