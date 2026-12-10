//! Break eligible authored mines after a successful native player disarm.
//!
//! The chained activation owns disarm, animation and XP. ATOM observes the
//! armed-to-disarmed transition and queues the ordinary engine Disable action
//! for selected mines. Dynamic, scripted, linked and owned mines stay native.

use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use libpsycho::os::windows::{
    hook::pointer::PointerSlotHookContainer, winapi::get_current_thread_id,
};

use crate::loot::native_memory::{at_word, has_extra, read, word};
use crate::loot::session::with_native_opportunity;
use crate::loot::{Chance, SourceKey, current_config, is_protected_reference};

const ACTIVATE_SLOT: usize = 0x0102_52D0;
const ACTIVATE_TARGET: usize = 0x004F_DE40;
const PLAYER: usize = 0x011D_EA3C;
const LOOKUP_FORM: usize = 0x0048_39C0;
const QUEUE_DISABLE: usize = 0x005A_A500;
const QUEUE_MESSAGE: usize = 0x0070_52F0;
const GRENADE: u8 = 0x3E;
const MINE_PROJECTILE_FLAG: u32 = 0x20;
const DISARMED: u32 = 0x200;
const PROTECTED_FLAGS: u32 = 0x0200_0C20;
const PROTECTED_EXTRAS: [u8; 11] = [
    0x0C, 0x0D, 0x0E, 0x21, 0x2B, 0x37, 0x38, 0x51, 0x52, 0x53, 0x54,
];

type Activate =
    unsafe extern "thiscall" fn(*mut c_void, *mut c_void, *mut c_void, u32, u32, u32) -> u8;

static HOOK: PointerSlotHookContainer<Activate> = PointerSlotHookContainer::new();
static GAME_THREAD: AtomicU32 = AtomicU32::new(0);
static BREAKS_REQUESTED: AtomicU32 = AtomicU32::new(0);

/// Clear queued break observations when the save or settings change.
pub(super) fn reset_progress() {
    BREAKS_REQUESTED.store(0, Ordering::Relaxed);
}

/// Report native disable requests after successful disarms.
pub(super) fn report_progress() -> bool {
    let breaks = BREAKS_REQUESTED.swap(0, Ordering::Relaxed);
    if breaks != 0 {
        log::info!(target: "LOOT", "Save. Mines. Asked Fallout to remove {breaks} mines that rolled a break after disarm.");
    }
    breaks != 0
}

/// Chain the projectile base's activation method during DeferredInit.
pub(super) fn install() -> Result<(), String> {
    // SAFETY: BGSProjectile vtable slot +0x124 uses thiscall with five
    // arguments, returns AL, and the callee cleans the 20 argument bytes.
    unsafe {
        HOOK.init(
            "Loot mine disarm",
            ACTIVATE_SLOT as *mut *mut c_void,
            activate,
        )
    }
    .map_err(|error| error.to_string())?;
    HOOK.enable().map_err(|error| error.to_string())?;
    GAME_THREAD.store(get_current_thread_id(), Ordering::Release);
    Ok(())
}

unsafe extern "thiscall" fn activate(
    base: *mut c_void,
    reference: *mut c_void,
    activator: *mut c_void,
    mode: u32,
    argument: u32,
    count: u32,
) -> u8 {
    let thread = GAME_THREAD.load(Ordering::Acquire);
    let before = if thread != 0 && get_current_thread_id() == thread {
        candidate(base as usize, reference as usize, activator as usize)
    } else {
        None
    };
    let native = HOOK.original().unwrap_or_else(|_| {
        // SAFETY: The supported runtime's stock virtual slot target. A hook
        // that entered through the installed slot has a captured predecessor.
        unsafe { std::mem::transmute::<usize, Activate>(ACTIVATE_TARGET) }
    });
    // SAFETY: Pass the original receiver and arguments through unchanged.
    let result = unsafe { native(base, reference, activator, mode, argument, count) };
    if result != 0
        && let Some((id, source, chance)) = before
    {
        retire_if_broken(id, source, chance, reference);
    }
    result
}

fn candidate(base: usize, reference: usize, activator: usize) -> Option<(u32, SourceKey, Chance)> {
    let config = current_config()?;
    let chance = config.rates().mine_break.chance();
    if !config.enabled()
        || chance == Chance::NEVER
        || activator == 0
        || word(PLAYER, 0)? as usize != activator
        || word(base, 0x60)? & MINE_PROJECTILE_FLAG == 0
    {
        return None;
    }
    let mine = read::<0x100>(reference, 0)?;
    if mine[4] != GRENADE
        || at_word(&mine, 0x08)? & PROTECTED_FLAGS != 0
        || at_word(&mine, 0x20)? as usize != base
        || at_word(&mine, 0xC8)? & DISARMED != 0
        || at_word(&mine, 0xFC)? != 0
    {
        return None;
    }
    let id = at_word(&mine, 0x0C)?;
    let key = SourceKey::authored(id, 0)?;
    let presence = mine.get(0x4C..0x61)?;
    if is_protected_reference(id)
        || PROTECTED_EXTRAS
            .iter()
            .any(|kind| has_extra(presence, *kind))
    {
        return None;
    }
    let cell = read::<0x45>(at_word(&mine, 0x40)? as usize, 0)?;
    (cell[4] == 0x39 && !has_extra(cell.get(0x30..0x45)?, 0x21)).then_some((id, key, chance))
}

fn retire_if_broken(id: u32, source: SourceKey, chance: Chance, reference: *mut c_void) {
    // SAFETY: Native lookup is cdecl and returns the currently registered
    // form for this complete runtime ID. A predecessor may retire the mine.
    let lookup = unsafe {
        std::mem::transmute::<usize, unsafe extern "C" fn(u32) -> *mut c_void>(LOOKUP_FORM)
    };
    if unsafe { lookup(id) } != reference
        || !word(reference as usize, 0xC8).is_some_and(|flags| flags & DISARMED != 0)
        || !word(reference as usize, 8).is_some_and(|flags| flags & PROTECTED_FLAGS == 0)
    {
        return;
    }
    let broken = with_native_opportunity(|campaign| {
        let (manager, _) = campaign.state();
        chance.roll_for(manager.key(source, 0))
    });
    if broken != Some(true) {
        return;
    }

    // SAFETY: This is the cdecl Disable command's native queue. The exact
    // registered, authored reference survived disarm and remains live. The
    // engine processes the non-fading disable and owns the changed record.
    let disable = unsafe {
        std::mem::transmute::<usize, unsafe extern "C" fn(*mut c_void, u32)>(QUEUE_DISABLE)
    };
    unsafe { disable(reference, 0) };
    BREAKS_REQUESTED.fetch_add(1, Ordering::Relaxed);

    type QueueMessage =
        unsafe extern "C" fn(*const c_char, u32, *const c_char, *const c_char, f32, bool) -> u8;
    // SAFETY: xNVSE documents this address and cdecl argument contract. The
    // message has static storage and can use the native default icon/sound.
    let message = unsafe { std::mem::transmute::<usize, QueueMessage>(QUEUE_MESSAGE) };
    unsafe {
        message(
            c"The mine broke while being disarmed.".as_ptr(),
            1,
            ptr::null(),
            ptr::null(),
            2.0,
            false,
        )
    };
}
