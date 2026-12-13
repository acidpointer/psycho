//! Player health-damage observation for camera hit reactions.
//!
//! Purpose: tell both camera generators how hard, and from which world
//! direction, the player was just hurt, without retaining an engine pointer.
//!
//! Native seam (Fallout: New Vegas 1.4.0.525; raw evidence in
//! `analysis/radare2/output/atom_player_hit_20261212.txt`):
//!
//! - `PlayerCharacter::HandleHealthDamage @0x009508F0` occupies primary
//!   vtable slot `+0x4B8` (`0x0108AEF4` in vtable `0x0108AA3C`). It is
//!   `__thiscall(Actor* attacker, float delta)` and returns with `ret 8`.
//! - Every player actor-value mutator (`DamageModActorValueF @0x0093B7A0` and
//!   the Temp/Perm/Force/Mod variants) calls it only for Health (AV 16) and
//!   only when `delta < 0` (`0x0093B931..0x0093B95A`), after the health
//!   modifier was written. Hits, explosions, falls, poison, and scripts all
//!   reach it; `attacker` is null for sourceless damage.
//! - Immediately before that call, on the same thread, the engine evaluates
//!   the permanent (maximum) Health through `ActorValueOwner` virtual `+0x20`
//!   on `actor + 0xA4` (`0x0093B91A..0x0093B929`). The detour repeats exactly
//!   that call to normalize the damage.
//! - `Actor::HitMe @0x0089A760` clears the last-hit record before returning,
//!   so a polling design cannot observe hit data; this hook is the only seam.
//!
//! Threading: `HitMe` and `DoHealthDamage` may defer work to an AI task queue
//! (`0x008C7AA0`), so the detour must assume any thread. It only reads the two
//! actors' positions, repeats the engine's own maximum-Health query, and
//! publishes into lock-free atomics. It allocates nothing, logs nothing, and
//! never touches camera state. The predecessor is always called unchanged.
//!
//! Mailbox: damage accumulates as a wrapping fixed-point fraction of maximum
//! Health, so any number of producers and independent consumers stay exact.
//! The latest directional hit is one packed 64-bit word (world bearing plus a
//! sequence) so a consumer can never observe a torn direction. The bearing is
//! stored before the damage total (release), and consumers load the total
//! first (acquire), so new damage always comes with its direction.
//!
//! Lifecycle: [`install`] runs once at DeferredInit. Without it the mailbox
//! never changes and hit reactions stay silent; nothing else depends on it.

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use libpsycho::os::windows::hook::{
    pointer::{PointerSlotHookContainer, PointerSlotHookError},
    transaction::ModificationTransaction,
};

const HANDLE_HEALTH_DAMAGE_SLOT: usize = 0x0108_AEF4;
const NATIVE_HANDLE_HEALTH_DAMAGE: usize = 0x0095_08F0;
const PLAYER_PTR: usize = 0x011D_EA3C;
const ACTOR_VALUE_OWNER: usize = 0xA4;
const ACTOR_VALUE_OWNER_PERMANENT_VTBL: usize = 0x20;
const AV_HEALTH: u32 = 16;
const REFR_POSITION_X: usize = 0x30;
const REFR_POSITION_Y: usize = 0x34;
const MIN_ENGINE_POINTER: usize = 0x1_0000;

/// Fixed-point units per full maximum Health.
const FRACTION_UNITS: f32 = 65_536.0;
/// A wrapped total larger than this is history from another epoch, not a hit.
const MAX_FRACTION_UNITS_PER_STEP: u32 = 16 * 65_536;
/// An attacker closer than this (world units) gives no reliable bearing.
const MIN_BEARING_DISTANCE: f32 = 1.0;
/// Damage below this fraction (poison and radiation ticks) never reacts.
const HIT_DEAD_ZONE: f32 = 0.005;
/// Damage at or above this fraction of maximum Health reacts fully.
const HIT_FULL_FRACTION: f32 = 0.20;

type HandleHealthDamageFn = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, f32);
type ActorValueFloatFn = unsafe extern "thiscall" fn(*mut c_void, u32) -> f32;

static HANDLE_HEALTH_DAMAGE_HOOK: PointerSlotHookContainer<HandleHealthDamageFn> =
    PointerSlotHookContainer::new();
static DAMAGE_TOTAL: AtomicU32 = AtomicU32::new(0);
static SOURCE: AtomicU64 = AtomicU64::new(0);
static SOURCE_SEQUENCE: AtomicU32 = AtomicU32::new(0);

/// Chain the player's `HandleHealthDamage` vtable slot.
///
/// Returns the captured predecessor address for diagnostics.
pub(super) fn install() -> Result<usize, PointerSlotHookError> {
    unsafe {
        HANDLE_HEALTH_DAMAGE_HOOK.init(
            "Atom player hit reaction",
            HANDLE_HEALTH_DAMAGE_SLOT as *mut *mut c_void,
            handle_health_damage_detour,
        )?;
    }
    let predecessor = HANDLE_HEALTH_DAMAGE_HOOK.predecessor_address()?;
    let mut transaction = ModificationTransaction::new();
    transaction.enable_pointer(&HANDLE_HEALTH_DAMAGE_HOOK)?;
    transaction.commit();
    Ok(predecessor)
}

unsafe extern "thiscall" fn handle_health_damage_detour(
    actor: *mut c_void,
    attacker: *mut c_void,
    delta: f32,
) {
    unsafe { publish(actor, attacker, delta) };
    let predecessor = HANDLE_HEALTH_DAMAGE_HOOK
        .original()
        .unwrap_or_else(|_| native_handle_health_damage());
    unsafe { predecessor(actor, attacker, delta) };
}

fn native_handle_health_damage() -> HandleHealthDamageFn {
    // Unreachable by construction: the container captures the predecessor
    // before the slot is enabled. Vanilla is the only safe fallback.
    unsafe { core::mem::transmute(NATIVE_HANDLE_HEALTH_DAMAGE) }
}

/// Copy one damage event into the mailbox.
///
/// # Safety
///
/// Called only from the detour with the engine's own arguments.
unsafe fn publish(actor: *mut c_void, attacker: *mut c_void, delta: f32) {
    let damage = -delta;
    if !damage.is_finite() || damage <= 0.0 || !is_engine_pointer(actor) {
        return;
    }
    let player = unsafe { (PLAYER_PTR as *const *mut c_void).read_volatile() };
    if actor != player {
        return;
    }
    let Some(maximum) = (unsafe { maximum_health(actor) }) else {
        return;
    };
    let fraction = (damage / maximum).min(1.0);
    // In 0..=65536 after the clamp above, so the conversion is exact.
    let units = (fraction * FRACTION_UNITS).round() as u32;
    if units == 0 {
        return;
    }
    if let Some(bearing) = unsafe { attacker_bearing(actor, attacker) } {
        let sequence = SOURCE_SEQUENCE
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        SOURCE.store(pack_source(bearing, sequence), Ordering::Release);
    }
    DAMAGE_TOTAL.fetch_add(units, Ordering::Release);
}

/// Repeat the engine's maximum-Health query (`0x0093B91A..0x0093B929`).
///
/// # Safety
///
/// `actor` must be the live player passed to `HandleHealthDamage`.
unsafe fn maximum_health(actor: *mut c_void) -> Option<f32> {
    let owner = unsafe { actor.cast::<u8>().add(ACTOR_VALUE_OWNER) }.cast::<c_void>();
    let vtable = unsafe { owner.cast::<usize>().read_volatile() };
    if !is_engine_pointer(vtable as *mut c_void) {
        return None;
    }
    let slot = unsafe {
        (vtable as *const u8)
            .add(ACTOR_VALUE_OWNER_PERMANENT_VTBL)
            .cast::<usize>()
            .read_volatile()
    };
    if !is_engine_pointer(slot as *mut c_void) {
        return None;
    }
    let permanent: ActorValueFloatFn = unsafe { core::mem::transmute(slot) };
    let maximum = unsafe { permanent(owner, AV_HEALTH) };
    (maximum.is_finite() && maximum > 0.0).then_some(maximum)
}

/// World bearing from the player to a distinct attacker, in the camera yaw
/// convention (`forward = (sin yaw, cos yaw)`).
///
/// # Safety
///
/// Both pointers come from the engine's live `HandleHealthDamage` call.
unsafe fn attacker_bearing(player: *mut c_void, attacker: *mut c_void) -> Option<f32> {
    if !is_engine_pointer(attacker) || attacker == player {
        return None;
    }
    let read = |actor: *mut c_void, offset: usize| unsafe {
        actor.cast::<u8>().add(offset).cast::<f32>().read_volatile()
    };
    let dx = read(attacker, REFR_POSITION_X) - read(player, REFR_POSITION_X);
    let dy = read(attacker, REFR_POSITION_Y) - read(player, REFR_POSITION_Y);
    let distance = dx.hypot(dy);
    (distance.is_finite() && distance >= MIN_BEARING_DISTANCE).then(|| dx.atan2(dy))
}

fn is_engine_pointer(pointer: *mut c_void) -> bool {
    let address = pointer as usize;
    address >= MIN_ENGINE_POINTER && address.is_multiple_of(align_of::<usize>())
}

fn pack_source(bearing: f32, sequence: u32) -> u64 {
    (u64::from(bearing.to_bits()) << 32) | u64::from(sequence)
}

/// One coherent copy of the global hit mailbox.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HitMailbox {
    damage_total: u32,
    source: u64,
}

impl HitMailbox {
    /// Construct a mailbox value (used by offline tests and replays).
    pub const fn new(damage_total: u32, bearing: f32, sequence: u32) -> Self {
        Self {
            damage_total,
            source: ((bearing.to_bits() as u64) << 32) | sequence as u64,
        }
    }

    fn sequence(self) -> u32 {
        self.source as u32
    }

    fn bearing(self) -> f32 {
        f32::from_bits((self.source >> 32) as u32)
    }
}

/// Load the latest mailbox; the total is read first so its bearing is current.
pub(crate) fn latest_mailbox() -> HitMailbox {
    let damage_total = DAMAGE_TOTAL.load(Ordering::Acquire);
    let source = SOURCE.load(Ordering::Acquire);
    HitMailbox {
        damage_total,
        source,
    }
}

/// Damage observed by one consumer since its previous step.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HitSample {
    fraction: f32,
    bearing: Option<f32>,
}

impl HitSample {
    /// Fraction of maximum Health lost since the previous step.
    pub const fn fraction(self) -> f32 {
        self.fraction
    }

    /// Convert to a view-relative reaction, or `None` below the dead zone.
    ///
    /// `strength` is concave so ordinary gunfire is clearly felt while heavy
    /// hits saturate. `forward`/`right` are the attacker's direction in the
    /// current view: `forward = 1` is straight ahead, `right = 1` is to the
    /// right (`right = (cos yaw, -sin yaw)` gives `sin(bearing - yaw)`).
    pub fn impulse(self, view_yaw: f32) -> Option<HitImpulse> {
        let strength = ((self.fraction - HIT_DEAD_ZONE) / (HIT_FULL_FRACTION - HIT_DEAD_ZONE))
            .clamp(0.0, 1.0)
            .sqrt();
        // NaN fails both comparisons and is rejected with zero.
        if strength.is_nan() || strength <= 0.0 {
            return None;
        }
        let direction = self
            .bearing
            .filter(|_| view_yaw.is_finite())
            .map(|bearing| {
                let relative = bearing - view_yaw;
                [relative.cos(), relative.sin()]
            });
        Some(HitImpulse {
            strength,
            direction,
        })
    }
}

/// View-relative hit reaction request.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HitImpulse {
    strength: f32,
    direction: Option<[f32; 2]>,
}

impl HitImpulse {
    /// Construct a reaction directly (offline tests).
    pub const fn new(strength: f32, direction: Option<[f32; 2]>) -> Self {
        Self {
            strength,
            direction,
        }
    }

    /// Normalized strength in `(0, 1]`.
    pub const fn strength(self) -> f32 {
        self.strength
    }

    /// `[forward, right]` attacker direction in the view, if known.
    pub const fn direction(self) -> Option<[f32; 2]> {
        self.direction
    }

    /// Head rotation velocities `[yaw, pitch]` in rad/s per unit gain.
    ///
    /// Positive pitch looks up and positive yaw turns left (CameraPose
    /// convention). A hit from the front snaps the head back (up), from
    /// behind forward (down), and from the right turns it away to the left.
    /// Sourceless damage flinches the head down.
    pub fn head_velocity(self, yaw_velocity: f32, pitch_velocity: f32) -> [f32; 2] {
        let [forward, right] = self.direction.unwrap_or([SOURCELESS_FORWARD, 0.0]);
        [
            right * yaw_velocity * self.strength,
            forward * pitch_velocity * self.strength,
        ]
    }
}

/// Sourceless damage (falls, poison, scripts) reads as a downward flinch.
const SOURCELESS_FORWARD: f32 = -0.6;

/// Per-consumer cursor over the global mailbox.
#[derive(Clone, Copy, Debug, Default)]
pub struct HitCursor {
    previous: HitMailbox,
    seeded: bool,
}

impl HitCursor {
    /// An unseeded cursor; its first observation never reacts.
    pub const fn new() -> Self {
        Self {
            previous: HitMailbox {
                damage_total: 0,
                source: 0,
            },
            seeded: false,
        }
    }

    /// Forget history at an ownership boundary.
    pub fn reset(&mut self) {
        *self = Self::new();
    }

    /// Consume damage published since the previous observation.
    ///
    /// The first observation after a reset only seeds the cursor, so damage
    /// taken in another view, menu, or epoch never punches this camera. A
    /// direction is attached only when a new directional hit arrived with the
    /// damage. A bearing seen without its damage is left pending.
    pub fn observe(&mut self, mailbox: HitMailbox) -> Option<HitSample> {
        if !self.seeded {
            self.previous = mailbox;
            self.seeded = true;
            return None;
        }
        let units = mailbox
            .damage_total
            .wrapping_sub(self.previous.damage_total);
        if units == 0 {
            return None;
        }
        let directional = mailbox.sequence() != self.previous.sequence();
        self.previous = mailbox;
        if units > MAX_FRACTION_UNITS_PER_STEP {
            return None;
        }
        let bearing = mailbox.bearing();
        Some(HitSample {
            fraction: units as f32 / FRACTION_UNITS,
            bearing: (directional && bearing.is_finite()).then_some(bearing),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{HitCursor, HitMailbox};
    use core::f32::consts::FRAC_PI_2;

    const TENTH: u32 = 6_554;

    #[test]
    fn first_observation_seeds_and_later_damage_reacts_once() {
        let mut cursor = HitCursor::new();
        assert_eq!(cursor.observe(HitMailbox::new(5 * TENTH, 0.0, 3)), None);
        assert_eq!(cursor.observe(HitMailbox::new(5 * TENTH, 0.0, 3)), None);
        let sample = cursor
            .observe(HitMailbox::new(6 * TENTH, 1.0, 4))
            .expect("new damage");
        assert!((sample.fraction() - 0.1).abs() < 1.0e-3);
        assert_eq!(cursor.observe(HitMailbox::new(6 * TENTH, 1.0, 4)), None);
    }

    #[test]
    fn sourceless_damage_has_no_direction_and_flinches_down() {
        let mut cursor = HitCursor::new();
        cursor.observe(HitMailbox::new(0, 0.5, 9));
        let sample = cursor.observe(HitMailbox::new(TENTH, 0.5, 9)).unwrap();
        let impulse = sample.impulse(0.0).unwrap();
        assert_eq!(impulse.direction(), None);
        let [yaw, pitch] = impulse.head_velocity(1.0, 1.0);
        assert_eq!(yaw, 0.0);
        assert!(pitch < 0.0);
    }

    #[test]
    fn hits_map_to_the_view_relative_direction() {
        let view = 0.7;
        let hit = |bearing: f32| {
            let mut cursor = HitCursor::new();
            cursor.observe(HitMailbox::new(0, 0.0, 0));
            cursor
                .observe(HitMailbox::new(TENTH, bearing, 1))
                .unwrap()
                .impulse(view)
                .unwrap()
                .head_velocity(1.0, 1.0)
        };
        let front = hit(view);
        assert!(front[1] > 0.0 && front[0].abs() < 1.0e-5, "front snaps up");
        let behind = hit(view + core::f32::consts::PI);
        assert!(behind[1] < 0.0, "behind pushes forward");
        let right = hit(view + FRAC_PI_2);
        assert!(
            right[0] > 0.0 && right[1].abs() < 1.0e-5,
            "right turns left"
        );
        let left = hit(view - FRAC_PI_2);
        assert!(left[0] < 0.0);
    }

    #[test]
    fn strength_is_concave_with_a_dead_zone_and_saturates() {
        let strength = |units: u32| {
            let mut cursor = HitCursor::new();
            cursor.observe(HitMailbox::new(u32::MAX - 10, 0.0, 0));
            cursor
                .observe(HitMailbox::new((u32::MAX - 10).wrapping_add(units), 0.0, 0))
                .and_then(|sample| sample.impulse(0.0))
                .map_or(0.0, |impulse| impulse.strength())
        };
        // A 0.3% poison tick never reacts, even across the wrap boundary.
        assert_eq!(strength(196), 0.0);
        let bullet = strength(2 * 655);
        let heavy = strength(TENTH);
        assert!(bullet > 0.2, "a 2% hit must be felt: {bullet}");
        assert!(bullet < heavy && heavy < 1.0);
        assert_eq!(strength(TENTH * 5), 1.0);
        // Garbage history larger than sixteen full healths is ignored.
        assert_eq!(strength(u32::MAX / 2), 0.0);
    }
}
