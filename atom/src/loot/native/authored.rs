//! Condition for direct authored inventory entries.
//!
//! The authored inventory walker creates a private entry and health extra
//! before native publication. Only that freshly allocated health value can
//! change. Shared forms, already published items and saved inventory are
//! outside this adapter's ownership.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

use libpsycho::os::windows::{
    hook::callsite::Rel32CallHookContainer, winapi::get_current_thread_id,
};

use super::container::permits_authored_condition;
use super::inventory::{FormAddress, lacks_entry};
use super::item::equipment_wear;
use crate::loot::native_memory::{at_word, has_extra, read, word, writable};
use crate::loot::session::with_native_opportunity;
use crate::loot::{LootRates, current_config};

const PUBLISH_SITE: usize = 0x004D177D;
const PUBLISH_TARGET: usize = 0x004C3380;
const EXTRA_HEALTH: u8 = 0x25;
const EXTRA_COUNT: u8 = 0x24;
const HEALTH_VTABLE: u32 = 0x010158E4;

type Publish = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, u32);

static HOOK: Rel32CallHookContainer<Publish> = Rel32CallHookContainer::new();
static GAME_THREAD: AtomicU32 = AtomicU32::new(0);
static SUBMITTED: AtomicU32 = AtomicU32::new(0);

/// Reset the authored publisher observation after a load or settings change.
pub(super) fn reset_progress() {
    SUBMITTED.store(0, Ordering::Relaxed);
}

/// Report authored edits after the native publisher has returned.
pub(super) fn report_progress() -> bool {
    let entries = SUBMITTED.swap(0, Ordering::Relaxed);
    if entries != 0 {
        log::info!(target: "LOOT", "Save. Gear condition. Adjusted {entries} directly placed inventory entries before Fallout added them.");
    }
    entries != 0
}

/// Chain the authored extra-data publisher during DeferredInit.
pub(super) fn install() -> Result<(), String> {
    // SAFETY: The authored walker passes the inventory Data receiver,
    // its new EntryData and a flag. The publisher cleans both arguments.
    unsafe {
        HOOK.init(
            "Loot authored condition",
            PUBLISH_SITE as *mut c_void,
            publish,
        )
    }
    .map_err(|error| error.to_string())?;
    HOOK.enable().map_err(|error| error.to_string())?;
    GAME_THREAD.store(get_current_thread_id(), Ordering::Release);
    Ok(())
}

unsafe extern "thiscall" fn publish(data: *mut c_void, entry: *mut c_void, flag: u32) {
    let thread = GAME_THREAD.load(Ordering::Acquire);
    let mut changed = false;
    if thread != 0
        && get_current_thread_id() == thread
        && flag == 1
        && let Some(config) = current_config().filter(|config| config.enabled())
        && let rates = config.rates()
        && (rates.armor_condition.get() < 100 || rates.weapon_condition.get() < 100)
        && let Some((address, health)) = plan_health(data, entry as usize, rates)
        && with_native_opportunity(|_| ()).is_some()
    {
        // SAFETY: The walker owns this freshly allocated extra through the
        // publication call. The aligned word is writable and the campaign
        // gate did not enter the engine or give another caller the pointer.
        unsafe { (address as *mut f32).write(health) };
        changed = true;
    }

    let predecessor = HOOK.original().unwrap_or_else(|_| {
        // SAFETY: Successful installation always captures a predecessor.
        // This fallback is the verified publisher on the supported engine.
        unsafe { std::mem::transmute::<usize, Publish>(PUBLISH_TARGET) }
    });
    // SAFETY: Forward the native receiver, private entry and flag exactly once.
    unsafe { predecessor(data, entry, flag) };
    if changed {
        SUBMITTED.fetch_add(1, Ordering::Relaxed);
    }
}

fn plan_health(data: *mut c_void, entry: usize, rates: LootRates) -> Option<(usize, f32)> {
    let row = read::<12>(entry, 0)?;
    let form = at_word(&row, 8)? as usize;
    let (rate, max_offset) = equipment_wear(form, rates)?;
    if at_word(&row, 4)? != 0 || !permits_authored_condition(data as usize) {
        return None;
    }

    let health = private_health(at_word(&row, 0)? as usize)?;
    let address = health.checked_add(0x0C)?;
    let native_health = f32::from_bits(word(health, 0x0C)?);
    let maximum = word(form, max_offset)? as f32;
    let adjusted = rate.worn_condition(native_health / maximum)? * maximum;
    if !writable(address, size_of::<f32>()) {
        return None;
    }

    lacks_entry(data as usize, FormAddress(form as u32)).then_some((address, adjusted))
}

fn private_health(spine: usize) -> Option<usize> {
    let node = read::<8>(spine, 0)?;
    if at_word(&node, 4)? != 0 {
        return None;
    }
    let extra = read::<0x20>(at_word(&node, 0)? as usize, 0)?;
    let presence = extra.get(8..0x1D)?;
    if !has_extra(presence, EXTRA_HEALTH)
        || presence.iter().enumerate().any(|(index, bits)| {
            let allowed = if index == usize::from(EXTRA_HEALTH / 8) {
                (1 << (EXTRA_HEALTH % 8)) | (1 << (EXTRA_COUNT % 8))
            } else {
                0
            };
            bits & !allowed != 0
        })
    {
        return None;
    }

    // Native extra insertion can prepend or append depending on type. The
    // private list can contain one health extra and at most one count extra.
    let mut node = at_word(&extra, 4)? as usize;
    let mut health = None;
    let mut count = false;
    for _ in 0..2 {
        if node == 0 {
            break;
        }
        let header = read::<12>(node, 0)?;
        match header[4] {
            EXTRA_HEALTH if health.is_none() && at_word(&header, 0)? == HEALTH_VTABLE => {
                health = Some(node);
            }
            EXTRA_COUNT if !count => count = true,
            _ => return None,
        }
        node = at_word(&header, 8)? as usize;
    }
    if node == 0 && count == has_extra(presence, EXTRA_COUNT) {
        return health;
    }
    None
}
