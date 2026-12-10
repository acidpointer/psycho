//! Observe confirmed world ammo pickups without changing the transaction.
//!
//! The ordinary player pickup owns the reference transition and inventory
//! writes. An observation requires agreement between the requested count,
//! the inventory delta and retirement of the original authored placement.

use std::ffi::c_void;
use std::sync::atomic::{AtomicI16, AtomicU32, Ordering};

use libpsycho::os::windows::{
    hook::pointer::PointerSlotHookContainer, winapi::get_current_thread_id,
};

use crate::loot::native_memory::{at_word, has_extra, read, word};
use crate::loot::session::{load_epoch, with_native_opportunity};
use crate::loot::{SourceKey, current_config, is_protected_reference};

use super::inventory::{FormAddress, delta_or_empty, existing_data};
use super::item::ordinary_ammo;
use super::{DELETED, NO_AI_ACQUIRE, QUEST_OR_PERSISTENT};

const PICKUP_SLOT: usize = 0x0108AE0C;
const PICKUP_TARGET: usize = 0x00953FF0;
const PLAYER: usize = 0x011DEA3C;
const INTERFACE_MANAGER: usize = 0x011D8A80;
const LOOKUP_FORM: usize = 0x004839C0;
const DISABLED: u32 = 0x800;
const RETIRED: u32 = DISABLED | DELETED;
const EXTRA_COUNT: u8 = 0x24;

type Pickup = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, u32, u32) -> u32;
type Lookup = unsafe extern "C" fn(u32) -> *const c_void;

static HOOK: PointerSlotHookContainer<Pickup> = PointerSlotHookContainer::new();
static GAME_THREAD: AtomicU32 = AtomicU32::new(0);
static OBSERVED_TARGET: AtomicU32 = AtomicU32::new(0);
static OBSERVED_EPOCH: AtomicU32 = AtomicU32::new(0);
static ACQUISITIONS: AtomicU32 = AtomicU32::new(0);
static UNITS: AtomicU32 = AtomicU32::new(0);
static AMMO_BIAS: AtomicI16 = AtomicI16::new(0);

/// Chain the player pickup virtual after DeferredInit.
pub(super) fn install() -> Result<(), String> {
    // SAFETY: The player slot takes the reference, count and a flag, and
    // the callee removes twelve bytes. The hook preserves the return word.
    unsafe {
        HOOK.init(
            "Loot world ammo pickup",
            PICKUP_SLOT as *mut *mut c_void,
            pickup,
        )
    }
    .map_err(|error| error.to_string())?;
    HOOK.enable().map_err(|error| error.to_string())?;
    GAME_THREAD.store(get_current_thread_id(), Ordering::Release);
    Ok(())
}

/// Enable use of ammo history while there is evidence the observer can run.
pub(super) fn available() -> bool {
    GAME_THREAD.load(Ordering::Acquire) != 0
        && word(PICKUP_SLOT, 0).is_some_and(|target| {
            target == pickup as *const () as u32
                || (target != 0
                    && OBSERVED_EPOCH.load(Ordering::Relaxed) == load_epoch()
                    && OBSERVED_TARGET.load(Ordering::Relaxed) == target)
        })
}

/// Start a new save-time observation interval.
pub(super) fn reset_progress() {
    ACQUISITIONS.store(0, Ordering::Relaxed);
    UNITS.store(0, Ordering::Relaxed);
    AMMO_BIAS.store(0, Ordering::Relaxed);
}

/// Report confirmed pickup observations outside the engine callback.
pub(super) fn report_progress() -> bool {
    let sources = ACQUISITIONS.swap(0, Ordering::Relaxed);
    let rounds = UNITS.swap(0, Ordering::Relaxed);
    let unavailable = director_enabled() && !available();
    if unavailable {
        if sources != 0 {
            log::info!(target: "LOOT", "Save. Director. Counted {rounds} rounds from {sources} loose ammo pickups before tracking became unavailable.");
        }
        log::info!(target: "LOOT", "Save. Director. Loose-ammo tracking is unavailable. Container ammo uses the configured rate.");
        return true;
    }
    if sources == 0 {
        return false;
    }
    let bias = AMMO_BIAS.load(Ordering::Relaxed);
    if bias == 0 {
        log::info!(target: "LOOT", "Save. Director. Counted {rounds} rounds from {sources} loose ammo pickups. Container ammo still uses the base loss rate.");
    } else {
        let direction = if bias < 0 { "below" } else { "above" };
        let magnitude = bias.unsigned_abs();
        log::info!(target: "LOOT",
            "Save. Director. Counted {rounds} rounds from {sources} loose ammo pickups. Eligible container ammo loss is now {}.{:02} percentage points {direction} the base rate before limits.",
            magnitude / 100, magnitude % 100,
        );
    }
    true
}

unsafe extern "thiscall" fn pickup(
    player: *mut c_void,
    reference: *mut c_void,
    count: u32,
    flag: u32,
) -> u32 {
    let thread = GAME_THREAD.load(Ordering::Acquire);
    let before = if thread != 0 && thread == get_current_thread_id() && director_enabled() {
        // An outer slot hook may still chain us. Record the target which
        // was actually in use on this thread through this load interval.
        if let Some(target) = word(PICKUP_SLOT, 0) {
            OBSERVED_TARGET.store(target, Ordering::Relaxed);
            OBSERVED_EPOCH.store(load_epoch(), Ordering::Relaxed);
        }
        snapshot(player as usize, reference as usize, count)
    } else {
        None
    };
    let original = HOOK.original().unwrap_or_else(|_| {
        // SAFETY: A reachable hook has a predecessor. This is the supported
        // executable's stock player method with the same stack cleanup.
        unsafe { std::mem::transmute::<usize, Pickup>(PICKUP_TARGET) }
    });
    // SAFETY: Forward the player's original native call exactly once.
    let result = unsafe { original(player, reference, count, flag) };
    if let Some(before) = before
        && before.epoch == load_epoch()
        && director_enabled()
        && before.committed(player as usize, reference as usize)
    {
        let bias = with_native_opportunity(|campaign| {
            campaign.acquired_loose_ammo(before.source, before.count)
        })
        .flatten();
        if let Some(bias) = bias {
            ACQUISITIONS.fetch_add(1, Ordering::Relaxed);
            UNITS.fetch_add(before.count, Ordering::Relaxed);
            AMMO_BIAS.store(bias, Ordering::Relaxed);
        }
    }
    result
}

fn director_enabled() -> bool {
    current_config().is_some_and(|config| config.enabled() && config.director_enabled())
}

struct PickupSnapshot {
    source: SourceKey,
    reference_id: u32,
    form: FormAddress,
    count: u32,
    data: usize,
    delta: i32,
    epoch: u32,
}

fn snapshot(player: usize, reference: usize, count: u32) -> Option<PickupSnapshot> {
    if player == 0 || word(PLAYER, 0)? as usize != player {
        return None;
    }
    let interface = word(INTERFACE_MANAGER, 0)? as usize;
    if word(interface, 0x0C)? != 1 || word(interface, 0xFC)? as usize != reference {
        return None;
    }

    let placed = read::<0x61>(reference, 0)?;
    let reference_id = at_word(&placed, 0x0C)?;
    let source = SourceKey::loose_pickup(reference_id)?;
    let flags = at_word(&placed, 8)?;
    if placed[4] != 0x3A
        || flags & (RETIRED | QUEST_OR_PERSISTENT | NO_AI_ACQUIRE) != 0
        || is_protected_reference(reference_id)
        || placement_count(&placed)? != count
        || registered(reference_id) != reference
    {
        return None;
    }
    let cell = read::<0x45>(at_word(&placed, 0x40)? as usize, 0)?;
    if cell[4] != 0x39 || has_extra(cell.get(0x30..0x45)?, 0x21) {
        return None;
    }
    let form = FormAddress(at_word(&placed, 0x20)?);
    ordinary_ammo(form.0 as usize)?;
    // SAFETY: The shim is on the game thread and the receiver is the live player.
    let data = unsafe { existing_data(player) }?;
    let delta = delta_or_empty(data, form)?;
    with_native_opportunity(|_| ())?;
    Some(PickupSnapshot {
        source,
        reference_id,
        form,
        count,
        data,
        delta,
        epoch: load_epoch(),
    })
}

fn placement_count(placed: &[u8; 0x61]) -> Option<u32> {
    // Plain authored stacks may have exactly one ExtraCount. Any other
    // metadata can mark scripts, ownership or a dropped inventory origin.
    let mask = placed.get(0x4C..0x61)?;
    let count_index = usize::from(EXTRA_COUNT / 8);
    if mask.iter().enumerate().any(|(index, bits)| {
        let allowed = if index == count_index {
            1 << (EXTRA_COUNT % 8)
        } else {
            0
        };
        bits & !allowed != 0
    }) {
        return None;
    }
    let extra = at_word(placed, 0x48)? as usize;
    if !has_extra(mask, EXTRA_COUNT) {
        return (extra == 0).then_some(1);
    }
    let entry = read::<0x10>(extra, 0)?;
    let count = i16::from_le_bytes([entry[0x0C], entry[0x0D]]);
    (entry[4] == EXTRA_COUNT && at_word(&entry, 8)? == 0 && count > 0).then_some(count as u32)
}

impl PickupSnapshot {
    fn committed(&self, player: usize, reference: usize) -> bool {
        if word(PLAYER, 0) != Some(player as u32) {
            return false;
        }
        // Pickup may have destroyed the source. Inspect the registered result.
        let registered = registered(self.reference_id);
        if registered != 0
            && (registered != reference
                || word(registered, 8).is_none_or(|flags| flags & RETIRED == 0))
        {
            return false;
        }
        // SAFETY: The game thread and player singleton are unchanged.
        if unsafe { existing_data(player) } != Some(self.data) {
            return false;
        }
        delta_or_empty(self.data, self.form).and_then(|after| after.checked_sub(self.delta))
            == Some(self.count as i32)
    }
}

fn registered(reference_id: u32) -> usize {
    // SAFETY: The native cdecl lookup takes a complete FormID. Callers use
    // it on the game thread and consume the result immediately.
    let lookup: Lookup = unsafe { std::mem::transmute(LOOKUP_FORM) };
    unsafe { lookup(reference_id) as usize }
}
