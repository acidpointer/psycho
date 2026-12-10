//! Deplete literal stock after the native full ResetInventory rebuild.
//!
//! The reset owner has retired the old inventory and rebuilt authored data.
//! Only a distinct unmodified base stack outside the leveled recipes can
//! be removed. Fallout owns its negative inventory delta and persistence.

use std::ffi::c_void;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};

use libpsycho::os::windows::hook::{
    callsite::Rel32CallHookContainer, inline::inlinehook::InlineHookContainer,
    transaction::ModificationTransaction,
};

use crate::loot::native_memory::{at_word, has_extra, read, word};
use crate::loot::session::{
    container_refilled, load_epoch, retire_container_receipts, with_native_opportunity,
};
use crate::loot::{LootSource, SourceKey, current_config};

use super::super::container::fixed_reset_source;
use super::super::inventory::{existing_data, registered_form};
use super::super::reset_scope::{self, Proof};
use super::{FixedSource, plan};

const RESET_ENTRY: usize = 0x00574920;
const RESET_SCRIPTED_SITE: usize = 0x005749E9;
const RESET_SCRIPTED_TARGET: usize = 0x004D1960;
const REBUILD_DATA_SITE: usize = 0x0057499E;
const GET_DATA: usize = 0x004BF220;
const CONTAINER_CHANGES: u8 = 0x15;
const FORM_REFERENCE: u8 = 0x3A;
const FORM_CONTAINER: u8 = 0x1B;

type Reset = unsafe extern "thiscall" fn(*mut c_void, u8);
type Scripted = unsafe extern "thiscall" fn(*mut c_void);
type GetData = unsafe extern "C" fn(*mut c_void) -> *mut c_void;

static OWNER: LazyLock<InlineHookContainer<Reset>> = LazyLock::new(InlineHookContainer::new);
static SCRIPTED: Rel32CallHookContainer<Scripted> = Rel32CallHookContainer::new();
static REBUILD: Rel32CallHookContainer<GetData> = Rel32CallHookContainer::new();
static APPLIED: AtomicU32 = AtomicU32::new(0);
static REFILLED: AtomicU32 = AtomicU32::new(0);
static SATURATED: AtomicU32 = AtomicU32::new(0);

/// Scope resets after DeferredInit and activate both stock callsites together.
pub(super) fn install() -> Result<(), String> {
    // SAFETY: ResetInventory takes the reference in ECX and the native bool
    // in one stack word and returns with RET 4.
    unsafe { OWNER.init("Loot container reset", RESET_ENTRY as *mut c_void, reset) }
        .map_err(|error| error.to_string())?;
    let mut owner = ModificationTransaction::new();
    owner
        .enable_inline(&OWNER)
        .map_err(|error| error.to_string())?;
    owner.commit();
    reset_scope::enable();
    crate::integrity::register_inline("Loot container reset", &OWNER);

    // If either stock callsite is unavailable, keep the owner armed. It
    // identifies unverified resets so the generated path keeps them native.
    // SAFETY: ECX is InventoryChanges::Data and the final walker uses RET.
    unsafe {
        SCRIPTED.init(
            "Loot fixed-stock reset",
            RESET_SCRIPTED_SITE as *mut c_void,
            restore_stock,
        )
    }
    .map_err(|error| error.to_string())?;
    // SAFETY: This call pushes one reference, takes EAX as the new Data,
    // and removes its own stack argument before the leveled walker.
    unsafe {
        REBUILD.init(
            "Loot container refill generation",
            REBUILD_DATA_SITE as *mut c_void,
            rebuild_data,
        )
    }
    .map_err(|error| error.to_string())?;
    let mut transaction = ModificationTransaction::new();
    transaction
        .enable_callsite(&REBUILD)
        .map_err(|error| error.to_string())?;
    transaction
        .enable_callsite(&SCRIPTED)
        .map_err(|error| error.to_string())?;
    transaction.commit();
    Ok(())
}

/// Clear the reset observation for the next settings or save interval.
pub(super) fn reset_progress() {
    APPLIED.store(0, Ordering::Relaxed);
    REFILLED.store(0, Ordering::Relaxed);
    SATURATED.store(0, Ordering::Relaxed);
}

/// Report the native confirmation after gameplay and outside the hook.
pub(super) fn report_progress() -> bool {
    let generations = REFILLED.swap(0, Ordering::Relaxed);
    if generations != 0 {
        log::info!(target: "LOOT", "Save. Container refills. Started {generations} new loot generations after full inventory resets.");
    }
    let saturated = SATURATED.swap(0, Ordering::Relaxed);
    if saturated != 0 {
        log::info!(target: "LOOT", "Save. Container refills. The generation limit kept native loot on {saturated} resets.");
    }
    let resets = APPLIED.swap(0, Ordering::Relaxed);
    if resets != 0 {
        log::info!(target: "LOOT", "Save. Container refills. Confirmed less fixed stock after {resets} inventory resets.");
    }
    generations != 0 || saturated != 0 || resets != 0
}

unsafe extern "thiscall" fn reset(reference: *mut c_void, mode: u8) {
    if let Ok(original) = OWNER.original() {
        // SAFETY: Preserve the reset's receiver and mode through its captured
        // predecessor, including an existing inline guard.
        reset_scope::during_reset(reference as usize, || unsafe { original(reference, mode) });
    }
}

unsafe extern "C" fn rebuild_data(reference: *mut c_void) -> *mut c_void {
    let owner = reference as usize;
    let detached = reset_scope::awaiting_rebuild(owner)
        .then(|| detached_container(owner))
        .flatten();
    let original = REBUILD.original().unwrap_or_else(|_| {
        // SAFETY: The verified reset branch targets this cdecl getter.
        unsafe { std::mem::transmute::<usize, GetData>(GET_DATA) }
    });
    // SAFETY: The full reset owner still holds the reference. Chain the
    // original getter once and return its result unmodified.
    let result = unsafe { original(reference) };
    let data = result as usize;
    if let Some(source) = detached
        && reset_scope::awaiting_rebuild(owner)
        && registered_form(source.reference()) == owner
        && word(data, 4) == Some(owner as u32)
        // SAFETY: This is the same live reference held by the reset owner.
        && unsafe { existing_data(owner) } == Some(data)
    {
        if fixed_reset_source(data).is_none() {
            retire_container_receipts(source);
            return result;
        }
        let enabled = current_config().is_some_and(|config| config.enabled());
        match container_refilled(source, enabled) {
            Some(Some(generation)) => {
                reset_scope::confirm(owner, data, generation);
                if enabled {
                    REFILLED.fetch_add(1, Ordering::Relaxed);
                }
            }
            Some(None) if enabled => {
                SATURATED.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
    result
}

fn detached_container(owner: usize) -> Option<SourceKey> {
    let header = read::<0x61>(owner, 0)?;
    if header[4] != FORM_REFERENCE
        || has_extra(&header[0x4C..0x61], CONTAINER_CHANGES)
        || read::<1>(at_word(&header, 0x20)? as usize, 4)?[0] != FORM_CONTAINER
    {
        return None;
    }
    SourceKey::authored(at_word(&header, 0x0C)?, 0)
}

unsafe extern "thiscall" fn restore_stock(data: *mut c_void) {
    let before = current_config()
        .filter(|config| config.enabled())
        .and_then(|_| ResetStock::capture(data as usize));
    let original = SCRIPTED.original().unwrap_or_else(|_| {
        // SAFETY: An installed hook has a predecessor. The fallback is the
        // verified walker in the supported engine.
        unsafe { std::mem::transmute::<usize, Scripted>(RESET_SCRIPTED_TARGET) }
    });
    // SAFETY: The reset owner supplies live Data. Fallout finishes the last
    // stock pass before ATOM can verify and deplete an unmixed base stack.
    unsafe { original(data) };

    if let Some(before) = before
        && let Some(data) = before.current_data()
        && let Some(config) = current_config().filter(|config| config.enabled())
        && let Some(edits) = with_native_opportunity(|campaign| {
            let (_, kind, recipe) = before.source;
            let (manager, _) = campaign.state();
            plan(
                data,
                FixedSource {
                    key: before.generation,
                    kind,
                    recipe,
                    death_item: 0,
                },
                config,
                manager,
            )
        })
        .flatten()
        && edits.apply(data, || before.current_data())
        && before.epoch == load_epoch()
    {
        APPLIED.fetch_add(1, Ordering::Relaxed);
    }
}

struct ResetStock {
    owner: usize,
    data: usize,
    source: (SourceKey, LootSource, usize),
    generation: SourceKey,
    epoch: u32,
}

impl ResetStock {
    fn capture(data: usize) -> Option<Self> {
        let owner = word(data, 4)? as usize;
        let Proof::Rebuilt(generation) = reset_scope::proof(owner, data) else {
            return None;
        };
        let source = fixed_reset_source(data)?;
        if generation.reference() != source.0.reference() {
            return None;
        }
        Some(Self {
            owner,
            data,
            source,
            generation,
            epoch: load_epoch(),
        })
    }

    fn current_data(&self) -> Option<usize> {
        if self.epoch != load_epoch() || registered_form(self.source.0.reference()) != self.owner {
            return None;
        }
        // SAFETY: The gameplay thread just validated the registered owner.
        let data = unsafe { existing_data(self.owner) }?;
        if data != self.data
            || !matches!(reset_scope::proof(self.owner, data), Proof::Rebuilt(key) if key == self.generation)
            || fixed_reset_source(data) != Some(self.source)
        {
            return None;
        }
        let generation =
            with_native_opportunity(|campaign| campaign.container_key(self.source.0))??;
        (generation == self.generation).then_some(data)
    }
}
