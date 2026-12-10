//! Read-only probe for fixed stock at the reference initialization caller.
//!
//! InitItem asks for InventoryChanges::Data before its inventory walkers.
//! Record whether Fallout reused attached data or returned a different
//! inventory. This boundary also participates in save reconstruction, so
//! neither result authorizes a stock write. The original runs exactly once.

use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

use libpsycho::os::windows::{
    hook::callsite::Rel32CallHookContainer, winapi::get_current_thread_id,
};

use crate::loot::native_memory::{read, word};
use crate::loot::{current_config, session::is_restoring};

use super::super::{container::fixed_reset_source, inventory::existing_data, report::Activity};
use super::{StockRecipe, leveled};

const GET_IN_INIT: usize = 0x0055E11B;
const GET_DATA: usize = 0x004BF220;
type Get = unsafe extern "C" fn(*mut c_void) -> *mut c_void;

static HOOK: Rel32CallHookContainer<Get> = Rel32CallHookContainer::new();
static GAME_THREAD: AtomicU32 = AtomicU32::new(0);
static RESTORING: Activity = Activity::new();
static REUSED: Activity = Activity::new();
static ATTACHED: Activity = Activity::new();

/// Observe only the call made by reference initialization.
pub(super) fn install() {
    // SAFETY: The native caller pushes the reference, consumes EAX, and
    // cleans the four argument bytes. Activation captures its predecessor.
    let hook = unsafe {
        HOOK.init(
            "Loot initial fixed stock probe",
            GET_IN_INIT as *mut c_void,
            observe,
        )
    };
    if let Err(error) = hook {
        log::warn!(target: "LOOT", "ATOM cannot observe initial fixed stock. {error}");
    } else if let Err(error) = HOOK.enable() {
        log::warn!(target: "LOOT", "ATOM cannot observe initial fixed stock. {error}");
    } else {
        GAME_THREAD.store(get_current_thread_id(), Ordering::Release);
    }
}

/// Clear samples across campaigns and settings changes.
pub(super) fn reset_progress() {
    RESTORING.clear();
    REUSED.clear();
    ATTACHED.clear();
}

/// Report observed inventory setup and retain no native references.
pub(super) fn report_progress() -> bool {
    let route = "Initial fixed stock checks";
    let restoring = RESTORING.report(
        route,
        "Fallout initialized fixed stock during save restoration.",
    );
    let reused = REUSED.report(route, "Fallout reused an existing inventory.");
    let attached = ATTACHED.report(
        route,
        "Fallout attached inventory data. First exposure still needs verification.",
    );
    restoring || reused || attached
}

unsafe extern "C" fn observe(reference: *mut c_void) -> *mut c_void {
    let original = HOOK.original().unwrap_or_else(|_| {
        // SAFETY: The installed direct call captures its original target.
        // The fallback is the stock cdecl inventory getter for this build.
        unsafe { std::mem::transmute::<usize, Get>(GET_DATA) }
    });
    let owner = reference as usize;
    let thread = GAME_THREAD.load(Ordering::Acquire);
    let enabled = thread != 0
        && thread == get_current_thread_id()
        && current_config().is_some_and(|config| config.enabled())
        && read::<1>(owner, 4) == Some([0x3A]);
    let before = enabled.then(|| {
        // SAFETY: The native caller owns this reference on the gameplay thread.
        unsafe { existing_data(owner) }
    });
    // SAFETY: Forward the original reference and preserve its result.
    let result = unsafe { original(reference) };
    if let Some(before) = before
        && word(result as usize, 4) == Some(owner as u32)
        && let Some((_, _, recipe)) = fixed_reset_source(result as usize)
        && let Some(stock) = StockRecipe::read(recipe)
        && stock
            .rows()
            .any(|row| !row.metadata && !leveled::is_list(row.form_type))
    {
        let activity = match is_restoring() {
            Some(true) => &RESTORING,
            Some(false) if before == Some(result as usize) => &REUSED,
            Some(false) => &ATTACHED,
            None => return result,
        };
        activity.record(|| owner);
    }
    result
}
