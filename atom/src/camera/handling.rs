//! Native weapon-handling reader for camera presentation.
//!
//! Purpose: copy the equipped item's effective weight and the player's
//! strength-requirement deficit and crippled-arm state into a pointer-free
//! [`HandlingState`] so the camera can make a weapon feel heavier for a weak
//! or injured character.
//!
//! Every value is obtained through the engine's own main-thread call shape
//! (raw evidence: `analysis/radare2/output/atom_weapon_handling_20261212.txt`):
//!
//! - modded weight: `HasModEffectActive @0x004BDA70` (thiscall on the
//!   inventory entry, effect `4`, returns `AL`) feeding `TESObjectWEAP::
//!   GetWeight @0x004BE380` (thiscall, byte flag, `ST0`), the exact idiom of
//!   the HUD (`0x00778115`) and inventory weight (`0x004D0A32`) sites;
//! - Strength: `ActorValueOwner::GetClampedActorFloatValue @0x0066EF50` on
//!   `actor + 0xA4` with AV 5, truncated like the gun-spread caller
//!   (`0x00646B31..0x00646B59`);
//! - strength perk: `BGSEntryPoint::HandleEntryPoint @0x005E58F0` (cdecl)
//!   with entry `0x35` ("Modify Weapon Strength Req") on a zeroed float,
//!   truncated like `0x00646B5F..0x00646B9E`;
//! - requirement: the dword at `TESObjectWEAP + 0x19C` (`0x00663B60`) and the
//!   signed `0..=10` clamp of `0x00647810`;
//! - arms: `0x00646800(owner, 0x1B/0x1C, 0)` (cdecl, `ST0` is 1.0 when the
//!   condition is above zero), suppressed when AV 72 read through owner
//!   virtual `+0x08` is nonzero (`0x00646A54..0x00646A6F`).
//!
//! Ownership and lifecycle: [`admit`] validates the executable targets once at
//! DeferredInit. Before admission, or after a failed admission, [`sample`]
//! returns the form's base weight and an unimpaired state.
//!
//! Threading and cost: callers are the two camera updates on FNV's main
//! thread, the thread on which the engine itself makes every call above.
//! `GetExtraData` (reached through `HasModEffectActive`) may take the
//! engine's recursive extra-data spin lock, and perk evaluation walks the
//! player's perk entries, so results are cached per equipped item and
//! refreshed every [`REFRESH_SAMPLES`] samples (about four times per second)
//! or immediately when the weapon or inventory entry changes. No engine
//! pointer is retained except as an identity key that is never dereferenced.
//!
//! Failure: an invalid pointer, wrong form type, or non-finite result yields
//! the conservative base-weight, unimpaired result for that refresh only.

use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use libpsycho::os::windows::memory::validate_memory_access;

use super::weapon_profile::HandlingState;

const HAS_MOD_EFFECT_ACTIVE: usize = 0x004B_DA70;
const GET_WEAPON_WEIGHT: usize = 0x004B_E380;
const GET_CLAMPED_ACTOR_VALUE: usize = 0x0066_EF50;
const ACTOR_VALUE_CONDITION: usize = 0x0064_6800;
const HANDLE_ENTRY_POINT: usize = 0x005E_58F0;

const ACTOR_VALUE_OWNER: usize = 0xA4;
const ACTOR_VALUE_OWNER_GET_INT_VTBL: usize = 0x08;
const AV_STRENGTH: u32 = 5;
const AV_LEFT_ATTACK_CONDITION: u32 = 0x1B;
const AV_RIGHT_ATTACK_CONDITION: u32 = 0x1C;
const AV_IGNORE_CRIPPLED_LIMBS: u32 = 0x48;
const ENTRY_POINT_MODIFY_WEAPON_STRENGTH_REQ: u32 = 0x35;
const MOD_EFFECT_DECREASE_WEIGHT: u32 = 4;
const WEAPON_STRENGTH_REQUIREMENT: usize = 0x19C;
const ENTRY_FORM: usize = 0x08;
const FORM_TYPE: usize = 0x04;
const FORM_TYPE_WEAPON: u8 = 0x28;
const ENGINE_DEFICIT_LIMIT: i32 = 10;
const MIN_ENGINE_POINTER: usize = 0x1_0000;

/// Camera samples between cached refreshes of the same equipped item.
const REFRESH_SAMPLES: u32 = 15;

type HasModEffectActiveFn = unsafe extern "thiscall" fn(*mut c_void, u32) -> u8;
type GetWeaponWeightFn = unsafe extern "thiscall" fn(*mut c_void, u32) -> f32;
type GetClampedActorValueFn = unsafe extern "thiscall" fn(*mut c_void, u32) -> f32;
type ActorValueConditionFn = unsafe extern "C" fn(*mut c_void, u32, u32) -> f32;
type HandleEntryPointFn = unsafe extern "C" fn(u32, *mut c_void, *mut c_void, *mut f32);
type ActorValueIntFn = unsafe extern "thiscall" fn(*mut c_void, u32) -> i32;

static ADMITTED: AtomicBool = AtomicBool::new(false);
static CACHE: HandlingCache = HandlingCache::new();

/// Effective handling of the equipped item for one camera sample.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct EquippedHandling {
    /// Effective (mod-aware) weight, or the base weight before admission.
    pub(super) weight: f32,
    /// Copied character strain inputs.
    pub(super) handling: HandlingState,
}

/// Validate every native target used by [`sample`] and admit the reader.
///
/// Failure leaves the reader closed; camera profiles then use base weight and
/// an unimpaired character.
pub(super) fn admit() -> bool {
    let admitted = [
        HAS_MOD_EFFECT_ACTIVE,
        GET_WEAPON_WEIGHT,
        GET_CLAMPED_ACTOR_VALUE,
        ACTOR_VALUE_CONDITION,
        HANDLE_ENTRY_POINT,
    ]
    .into_iter()
    .all(|address| validate_memory_access(address as *mut c_void).is_ok());
    ADMITTED.store(admitted, Ordering::Release);
    CACHE.invalidate();
    admitted
}

/// Return the cached or freshly sampled handling for the equipped item.
///
/// # Safety
///
/// Must run on FNV's main thread inside a camera update. `player` must be the
/// live `PlayerCharacter`, `entry` its live process weapon entry
/// (`process + 0x114`), and `weapon` the form read from `entry + 0x08`.
pub(super) unsafe fn sample(
    player: *mut c_void,
    entry: *mut c_void,
    weapon: *mut c_void,
    base_weight: f32,
) -> EquippedHandling {
    let fallback = EquippedHandling {
        weight: base_weight,
        handling: HandlingState::default(),
    };
    if !ADMITTED.load(Ordering::Acquire)
        || !is_engine_pointer(player)
        || !is_engine_pointer(entry)
        || !is_engine_pointer(weapon)
    {
        return fallback;
    }
    if let Some(cached) = CACHE.hit(weapon as usize as u32, entry as usize as u32) {
        return cached;
    }
    let sampled = unsafe { sample_native(player, entry, weapon) }.unwrap_or(fallback);
    CACHE.store(weapon as usize as u32, entry as usize as u32, sampled);
    sampled
}

/// Perform the native calls for one refresh.
///
/// # Safety
///
/// Same contract as [`sample`]; all pointers already passed the engine-range
/// check.
unsafe fn sample_native(
    player: *mut c_void,
    entry: *mut c_void,
    weapon: *mut c_void,
) -> Option<EquippedHandling> {
    let form = unsafe {
        entry
            .cast::<u8>()
            .add(ENTRY_FORM)
            .cast::<*mut c_void>()
            .read()
    };
    let form_type = unsafe { weapon.cast::<u8>().add(FORM_TYPE).read() };
    if form != weapon || form_type != FORM_TYPE_WEAPON {
        return None;
    }

    let has_mod = unsafe { native_fn::<HasModEffectActiveFn>(HAS_MOD_EFFECT_ACTIVE) };
    let get_weight = unsafe { native_fn::<GetWeaponWeightFn>(GET_WEAPON_WEIGHT) };
    let modded = unsafe { has_mod(entry, MOD_EFFECT_DECREASE_WEIGHT) } != 0;
    let weight = unsafe { get_weight(weapon, u32::from(modded)) };
    if !weight.is_finite() {
        return None;
    }

    let owner = unsafe { player.cast::<u8>().add(ACTOR_VALUE_OWNER) }.cast::<c_void>();
    let get_value = unsafe { native_fn::<GetClampedActorValueFn>(GET_CLAMPED_ACTOR_VALUE) };
    let strength = engine_truncate(unsafe { get_value(owner, AV_STRENGTH) });
    let mut perk_modifier = 0.0_f32;
    let handle_entry_point = unsafe { native_fn::<HandleEntryPointFn>(HANDLE_ENTRY_POINT) };
    unsafe {
        handle_entry_point(
            ENTRY_POINT_MODIFY_WEAPON_STRENGTH_REQ,
            player,
            weapon,
            &mut perk_modifier,
        );
    }
    let requirement = unsafe {
        weapon
            .cast::<u8>()
            .add(WEAPON_STRENGTH_REQUIREMENT)
            .cast::<u32>()
            .read_unaligned()
    };
    let deficit = strength_deficit(requirement, strength, engine_truncate(perk_modifier));

    let (left, right) = if unsafe { ignores_crippled_limbs(owner) }? {
        (false, false)
    } else {
        let condition = unsafe { native_fn::<ActorValueConditionFn>(ACTOR_VALUE_CONDITION) };
        let left = unsafe { condition(owner, AV_LEFT_ATTACK_CONDITION, 0) };
        let right = unsafe { condition(owner, AV_RIGHT_ATTACK_CONDITION, 0) };
        // With `raw == 0` the helper returns exactly 1.0 above zero and 0.0
        // otherwise; only an exact zero is the engine's crippled state.
        (left == 0.0, right == 0.0)
    };
    Some(EquippedHandling {
        weight,
        handling: HandlingState::new(deficit, left, right),
    })
}

/// Read AV 72 through the live owner vtable like `0x00646A54`.
///
/// # Safety
///
/// `owner` must be the live player's `ActorValueOwner` subobject.
unsafe fn ignores_crippled_limbs(owner: *mut c_void) -> Option<bool> {
    let vtable = unsafe { owner.cast::<*const usize>().read() };
    if !is_engine_pointer(vtable.cast_mut().cast()) {
        return None;
    }
    let slot = unsafe {
        vtable
            .cast::<u8>()
            .add(ACTOR_VALUE_OWNER_GET_INT_VTBL)
            .cast::<usize>()
            .read()
    };
    if !is_engine_pointer(slot as *mut c_void) {
        return None;
    }
    let get_int = unsafe { native_fn::<ActorValueIntFn>(slot) };
    Some(unsafe { get_int(owner, AV_IGNORE_CRIPPLED_LIMBS) } != 0)
}

/// Mirror `0x00647810` up to its clamp: zero when Strength exceeds the
/// requirement (unsigned compare), otherwise the wrapping difference clamped
/// as a signed value to `0..=10`.
fn strength_deficit(requirement: u32, strength: i32, perk_modifier: i32) -> u8 {
    let strength = strength as u32;
    if strength > requirement {
        return 0;
    }
    let difference = requirement
        .wrapping_sub(strength)
        .wrapping_sub(perk_modifier as u32) as i32;
    // The clamp result is in 0..=10, so the narrowing cannot truncate.
    difference.clamp(0, ENGINE_DEFICIT_LIMIT) as u8
}

/// Mirror the callers' `fistp` under a truncating control word: the low
/// dword of the 64-bit truncated integer.
fn engine_truncate(value: f32) -> i32 {
    if !value.is_finite() {
        // x87 stores the integer indefinite 0x8000_0000_0000_0000, whose low
        // dword is zero.
        return 0;
    }
    (value as i64) as i32
}

fn is_engine_pointer(pointer: *mut c_void) -> bool {
    let address = pointer as usize;
    address >= MIN_ENGINE_POINTER && address.is_multiple_of(align_of::<usize>())
}

/// Reinterpret a validated executable address as a typed native function.
///
/// # Safety
///
/// `address` must be one of the admitted targets above (or a live vtable slot)
/// whose ABI matches `F`.
unsafe fn native_fn<F: Copy>(address: usize) -> F {
    debug_assert_eq!(size_of::<F>(), size_of::<usize>());
    unsafe { core::mem::transmute_copy(&address) }
}

/// Main-thread cache keyed by equipped weapon and inventory entry identity.
///
/// Atomics give `Sync` without a lock; only the camera updates on the main
/// thread read or write it, so `Relaxed` ordering is sufficient.
struct HandlingCache {
    weapon: AtomicU32,
    entry: AtomicU32,
    remaining: AtomicU32,
    weight: AtomicU32,
    handling: AtomicU32,
}

impl HandlingCache {
    const fn new() -> Self {
        Self {
            weapon: AtomicU32::new(0),
            entry: AtomicU32::new(0),
            remaining: AtomicU32::new(0),
            weight: AtomicU32::new(0),
            handling: AtomicU32::new(0),
        }
    }

    fn invalidate(&self) {
        self.remaining.store(0, Ordering::Relaxed);
    }

    fn hit(&self, weapon: u32, entry: u32) -> Option<EquippedHandling> {
        let remaining = self.remaining.load(Ordering::Relaxed);
        if remaining == 0
            || self.weapon.load(Ordering::Relaxed) != weapon
            || self.entry.load(Ordering::Relaxed) != entry
        {
            return None;
        }
        self.remaining.store(remaining - 1, Ordering::Relaxed);
        let packed = self.handling.load(Ordering::Relaxed);
        Some(EquippedHandling {
            weight: f32::from_bits(self.weight.load(Ordering::Relaxed)),
            handling: HandlingState::new(
                (packed & 0xFF) as u8,
                packed & 0x100 != 0,
                packed & 0x200 != 0,
            ),
        })
    }

    fn store(&self, weapon: u32, entry: u32, value: EquippedHandling) {
        let handling = value.handling;
        let packed = u32::from(handling.strength_deficit())
            | (u32::from(handling.left_arm_crippled()) << 8)
            | (u32::from(handling.right_arm_crippled()) << 9);
        self.weapon.store(weapon, Ordering::Relaxed);
        self.entry.store(entry, Ordering::Relaxed);
        self.weight.store(value.weight.to_bits(), Ordering::Relaxed);
        self.handling.store(packed, Ordering::Relaxed);
        self.remaining.store(REFRESH_SAMPLES, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::{engine_truncate, strength_deficit};

    #[test]
    fn strength_deficit_matches_the_engine_formula() {
        // Strength above the requirement is never penalized.
        assert_eq!(strength_deficit(6, 7, 0), 0);
        // Equal strength takes the subtraction branch and yields zero.
        assert_eq!(strength_deficit(6, 6, 0), 0);
        assert_eq!(strength_deficit(8, 5, 0), 3);
        // A perk modifier larger than the gap clamps at zero, signed.
        assert_eq!(strength_deficit(8, 5, 4), 0);
        assert_eq!(strength_deficit(8, 5, 2), 1);
        // The engine saturates at ten.
        assert_eq!(strength_deficit(30, 1, 0), 10);
    }

    #[test]
    fn truncation_matches_the_x87_caller() {
        assert_eq!(engine_truncate(6.99), 6);
        assert_eq!(engine_truncate(-1.5), -1);
        assert_eq!(engine_truncate(f32::NAN), 0);
        assert_eq!(engine_truncate(f32::INFINITY), 0);
    }
}
