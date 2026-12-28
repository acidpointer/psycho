//! Reduce distinct carried supplies after a native living-to-dying transition.
//!
//! The kill owner runs its normal rewards and equipment handling. We edit
//! fixed stock and verified leveled instances without touching death rewards.
//! Only copied instance facts cross the original call.

mod generated;

use std::ffi::c_void;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, Ordering};

use libpsycho::os::windows::{
    hook::inline::inlinehook::InlineHookContainer, winapi::get_current_thread_id,
};

use crate::loot::native_memory::{at_word, has_extra, read, word};
use crate::loot::session::{load_epoch, with_native_opportunity};
use crate::loot::{LootConfig, LootSource, SourceKey, current_config, is_protected_reference};

use generated::CarriedStock;

use super::super::{
    DELETED, NO_AI_ACQUIRE, PROTECTED_REFERENCE_EXTRAS, QUEST_OR_PERSISTENT,
    inventory::{existing_data, registered_form as registered},
    report::Activity,
};
use super::{FixedSource, plan};

const KILL: usize = 0x0089D900;
const MENU_VISIBILITY: usize = 0x011F308F;
const MENU_LOADING: usize = 0x3EF;
const MENU_CONTAINER: usize = 0x3F0;
const MENU_BARTER: usize = 0x41D;
const PLAYER: usize = 0x011DEA3C;
const LIFE_STATE: usize = 0x108;
const BASE_RECIPE: usize = 0x68;
const DISABLED: u32 = 0x800;
const PROTECTED_FLAGS: u32 = DELETED | QUEST_OR_PERSISTENT | NO_AI_ACQUIRE | DISABLED;
const ESSENTIAL: u32 = 1 << 1;
const RESPAWN: u32 = 1 << 3;
const TEMPLATE_FIELDS: u16 = 0x03FF;
const TEMPLATE_RESOLVED: u16 = 0x8000;
const MAX_TEMPLATE_LINKS: usize = 16;
const EXTRA_LEVELED_ACTOR: u8 = 0x2E;
const ACTOR_EXCLUSIONS: [u8; 4] = [0x1D, 0x1F, 0x3C, 0x89]; // Follower, ghost, merchant, ash pile.

type Kill = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, u32);

static HOOK: LazyLock<InlineHookContainer<Kill>> = LazyLock::new(InlineHookContainer::new);
static GAME_THREAD: AtomicU32 = AtomicU32::new(0);
static FIXED: Activity = Activity::new();
static GENERATED: Activity = Activity::new();

#[repr(usize)]
enum Skip {
    Protected,
    ExplicitException,
    ReferenceLinks,
    OwnedCell,
    Template,
    Persistent,
    ScriptedBase,
    Dynamic,
    Unsupported,
    Busy,
    NoInventory,
    NoCampaign,
    Closed,
    NoChange,
}

const SKIP_REASONS: [&str; Skip::NoChange as usize + 1] = [
    "The actor's state or base flags protect its inventory.",
    "An exception file protects the placed actor.",
    "The actor has ownership, a script link, or other protected data.",
    "The cell has an owner.",
    "Fallout's inherited actor inventory could not be verified.",
    "The actor is persistent and its native leveled origin could not be verified.",
    "The actor or its template has a script.",
    "The actor was spawned at runtime and has no durable loot identity.",
    "ATOM could not verify the actor's identity or base type.",
    "A loading, loot, or barter menu was open.",
    "ATOM could not verify the death and its surviving inventory.",
    "The save's loot state was unavailable.",
    "The corpses were already checked or the save's tracking limit was reached.",
    "ATOM found no safe reduction to confirm in the surviving inventory.",
];
static SKIPPED: [Activity; SKIP_REASONS.len()] = [const { Activity::new() }; SKIP_REASONS.len()];

fn skip(reason: Skip, actor: usize) {
    SKIPPED[reason as usize].record(|| actor);
}

/// Chain the full kill owner after DeferredInit.
pub(super) fn install_hook() -> Result<(), String> {
    // SAFETY: The owner receives the actor in ECX and the other actor and a
    // float on the stack. The native epilogue uses RET 8 and callers ignore EAX.
    unsafe { HOOK.init("Loot combat corpse stock", KILL as *mut c_void, kill) }
        .map_err(|error| error.to_string())?;
    HOOK.enable().map_err(|error| error.to_string())?;
    GAME_THREAD.store(get_current_thread_id(), Ordering::Release);
    crate::integrity::register_inline("Loot combat corpse stock", &HOOK);
    Ok(())
}

/// Clear the observation after settings changes or load.
pub(super) fn reset_progress() {
    FIXED.clear();
    GENERATED.clear();
    for counter in &SKIPPED {
        counter.clear();
    }
}

/// Report confirmed native removals outside the kill owner.
pub(super) fn report_progress() -> bool {
    let fixed = FIXED.report("Combat corpses", "Confirmed less fixed stock.");
    let generated = GENERATED.report(
        "Combat corpses",
        "Confirmed fewer supplies from loot lists.",
    );
    let mut reported = fixed || generated;
    for (counter, reason) in SKIPPED.iter().zip(SKIP_REASONS) {
        reported |= counter.report("Combat loot unchanged", reason);
    }
    reported
}

unsafe extern "thiscall" fn kill(actor: *mut c_void, killer: *mut c_void, damage_bits: u32) {
    // An installed entry has a published trampoline before its first call.
    let Ok(original) = HOOK.original() else {
        return;
    };
    let address = actor as usize;
    let thread = GAME_THREAD.load(Ordering::Acquire);
    let epoch = load_epoch();
    let before = if thread != 0
        && thread == get_current_thread_id()
        && let Some(config) = current_config().filter(|config| config.enabled())
        && word(address, LIFE_STATE) == Some(0)
    {
        let admitted = if inventory_unexposed() {
            admit_actor(address)
        } else {
            Err(Skip::Busy)
        };
        match admitted {
            Ok(source) => {
                // SAFETY: The verified, live actor owns the inventory on this thread.
                let generated = unsafe { existing_data(address) }
                    .and_then(|data| CarriedStock::capture(data, config));
                Some((source, generated))
            }
            Err(reason) => {
                skip(reason, address);
                None
            }
        }
    } else {
        None
    };

    // SAFETY: The float occupies one stack word. Forward its original bits.
    unsafe { original(actor, killer, damage_bits) };
    if let Some((source, generated)) = before
        && epoch == load_epoch()
        && let Some(config) = current_config().filter(|config| config.enabled())
    {
        source.deplete(address, config, generated, epoch);
    }
}

#[derive(Clone, Copy, PartialEq)]
struct Corpse {
    id: u32,
    cell: usize,
    leveled: Option<(usize, usize)>,
    stock: FixedSource,
}

impl Corpse {
    fn deplete(
        self,
        actor: usize,
        config: LootConfig,
        mut generated: Option<CarriedStock>,
        epoch: u32,
    ) {
        let current_data = || {
            (epoch == load_epoch())
                .then(|| self.current_data(actor))
                .flatten()
        };
        let Some(data) = current_data() else {
            let actor = if registered(self.id) == actor {
                actor
            } else {
                0
            };
            skip(Skip::NoInventory, actor);
            return;
        };
        let fixed = match with_native_opportunity(|campaign| {
            let (manager, _) = campaign.state();
            manager.close(self.stock.key).then(|| {
                if let Some(stock) = &mut generated {
                    stock.plan(data, self.stock, config, manager);
                }
                plan(data, self.stock, config, manager)
            })
        }) {
            Some(Some(fixed)) => fixed,
            Some(None) => return skip(Skip::Closed, actor),
            None => return skip(Skip::NoCampaign, actor),
        };
        let fixed = fixed.is_some_and(|edits| edits.apply(data, current_data));
        let generated = generated.is_some_and(|stock| stock.apply(current_data));
        if epoch != load_epoch() {
            return;
        }
        if fixed {
            FIXED.record(|| {
                if registered(self.id) == actor {
                    actor
                } else {
                    0
                }
            });
        }
        if generated {
            GENERATED.record(|| {
                if registered(self.id) == actor {
                    actor
                } else {
                    0
                }
            });
        }
        if !fixed && !generated {
            skip(
                Skip::NoChange,
                if registered(self.id) == actor {
                    actor
                } else {
                    0
                },
            );
        }
    }

    fn current_data(self, actor: usize) -> Option<usize> {
        if !inventory_unexposed() {
            return None;
        }
        // SAFETY: On the game thread, the native cdecl lookup checks what is
        // registered now before reading the receiver left by the predecessor.
        if registered(self.id) != actor
            || !matches!(word(actor, LIFE_STATE)?, 1 | 2)
            || admit_actor(actor).ok()? != self
        {
            return None;
        }
        // SAFETY: The verified, registered actor owns its BaseExtraList at
        // +0x44. This lookup returns existing Data without constructing it.
        unsafe { existing_data(actor) }
    }
}

fn admit_actor(actor: usize) -> Result<Corpse, Skip> {
    let reference = read::<0x18E>(actor, 0).ok_or(Skip::Unsupported)?;
    let id = at_word(&reference, 0x0C).ok_or(Skip::Unsupported)?;
    if is_protected_reference(id) {
        return Err(Skip::ExplicitException);
    }
    if word(PLAYER, 0).ok_or(Skip::Unsupported)? as usize == actor
        || at_word(&reference, 8).ok_or(Skip::Unsupported)?
            & (PROTECTED_FLAGS & !QUEST_OR_PERSISTENT)
            != 0
        || reference[0x18D] != 0
    {
        return Err(Skip::Protected);
    }
    // Authored actors keep their original once-per-placement rule. Only
    // verified encounter members can supply a generation for a dynamic ID.
    let encounter = if id >> 24 == 0xff {
        Some(crate::encounters::loot_identity(id, actor).ok_or(Skip::Dynamic)?)
    } else {
        None
    };
    let (owner, generation) = encounter.unwrap_or((id, 0));
    let key = SourceKey::authored(owner, generation).ok_or(Skip::Unsupported)?;
    let presence = &reference[0x4C..0x61];
    if PROTECTED_REFERENCE_EXTRAS
        .iter()
        .chain(&ACTOR_EXCLUSIONS)
        .any(|kind| has_extra(presence, *kind))
    {
        return Err(Skip::ReferenceLinks);
    }
    let cell = at_word(&reference, 0x40).ok_or(Skip::Unsupported)? as usize;
    let cell_header = read::<0x45>(cell, 0).ok_or(Skip::Unsupported)?;
    if cell_header[4] != 0x39 {
        return Err(Skip::Unsupported);
    }
    if has_extra(&cell_header[0x30..0x45], 0x21) {
        return Err(Skip::OwnedCell);
    }
    let base = at_word(&reference, 0x20).ok_or(Skip::Unsupported)? as usize;
    let header = read::<0xFC>(base, 0).ok_or(Skip::Unsupported)?;
    let creature = match (reference[4], header[4]) {
        (0x3B, 0x2A) => false,
        (0x3C, 0x2B) => read::<1>(base, 0x12C).ok_or(Skip::Unsupported)?[0] != 4,
        _ => return Err(Skip::Unsupported),
    };
    let persistent = at_word(&reference, 8).ok_or(Skip::Unsupported)? & QUEST_OR_PERSISTENT != 0;
    let temporary_base = at_word(&header, 0x0C).ok_or(Skip::Unsupported)? >> 24 == 0xFF;
    let leveled = if encounter.is_some() {
        if persistent || has_extra(presence, EXTRA_LEVELED_ACTOR) || is_protected_reference(owner) {
            return Err(Skip::Protected);
        }
        admit_base(base, header)?;
        if temporary_base {
            let (donor, original) = authored_base(registered(owner) as u32, header[4])?;
            admit_base(donor, original)?;
        }
        None
    } else if persistent || temporary_base {
        if !temporary_base || !has_extra(presence, EXTRA_LEVELED_ACTOR) {
            return Err(Skip::Persistent);
        }
        Some(admit_leveled_actor(&reference, &header)?)
    } else {
        admit_base(base, header)?;
        None
    };
    if at_word(&header, 0xB4).ok_or(Skip::Unsupported)? == 0 {
        return Err(Skip::Protected);
    }
    Ok(Corpse {
        id,
        cell,
        leveled,
        stock: FixedSource {
            key,
            kind: LootSource::Corpse { creature },
            recipe: base.checked_add(BASE_RECIPE).ok_or(Skip::Unsupported)?,
            death_item: at_word(&header, 0x4C).ok_or(Skip::Unsupported)?,
        },
    })
}

/// Identify protected-checked authored combat stock after native death.
pub(super) fn menu_source(owner: usize) -> Option<FixedSource> {
    if word(owner, 0x0c)? >> 24 == 0xff
        || !matches!(read::<1>(owner, 4)?[0], 0x3B | 0x3C)
        || !matches!(word(owner, LIFE_STATE)?, 1 | 2)
    {
        return None;
    }
    Some(admit_actor(owner).ok()?.stock)
}

/// Read the origin and quantity of one isolated generated inventory entry.
pub(super) fn generated_origin(entry: usize) -> Option<(u32, u32)> {
    generated::origin(entry)
}

fn admit_leveled_actor(reference: &[u8; 0x18E], live: &[u8; 0xFC]) -> Result<(usize, usize), Skip> {
    let mut node = at_word(reference, 0x48).ok_or(Skip::Template)? as usize;
    for _ in 0..0x15 * 8 {
        let extra = read::<12>(node, 0).ok_or(Skip::Template)?;
        if extra[4] == EXTRA_LEVELED_ACTOR {
            return admit_leveled_selection(node, live);
        }
        node = at_word(&extra, 8).ok_or(Skip::Template)? as usize;
    }
    Err(Skip::Template)
}

fn admit_leveled_selection(extra: usize, live: &[u8; 0xFC]) -> Result<(usize, usize), Skip> {
    let kind = live[4];
    let entry = read::<8>(extra, 0x0C).ok_or(Skip::Template)?;
    let (original, origin) = authored_base(at_word(&entry, 0).ok_or(Skip::Template)?, kind)?;
    let (selected, template) = authored_base(at_word(&entry, 4).ok_or(Skip::Template)?, kind)?;
    let list_type = if kind == 0x2A { 0x2D } else { 0x2C };
    let list = at_word(&origin, 0x54).ok_or(Skip::Template)? as usize;
    let list_header = read::<0x10>(list, 0).ok_or(Skip::Template)?;
    let id = at_word(&list_header, 0x0C).ok_or(Skip::Template)?;
    if list_header[4] != list_type || id == 0 || id >> 24 == 0xFF || registered(id) != list {
        return Err(Skip::Template);
    }
    admit_base_fields(live)?;
    admit_base_fields(&origin)?;
    admit_base(selected, template)?;
    let live_drop = at_word(live, 0x4C).ok_or(Skip::Template)?;
    if !template_resolved(live)
        || at_word(&template, 0x34).ok_or(Skip::Template)? & RESPAWN == 0
        || [&origin, &template]
            .into_iter()
            .any(|base| at_word(base, 0x4C).is_none_or(|drop| drop != 0 && drop != live_drop))
    {
        return Err(Skip::Template);
    }
    Ok((original, selected))
}

fn authored_base(address: u32, kind: u8) -> Result<(usize, [u8; 0xFC]), Skip> {
    let address = address as usize;
    let header = read::<0xFC>(address, 0).ok_or(Skip::Template)?;
    let id = at_word(&header, 0x0C).ok_or(Skip::Template)?;
    if header[4] != kind || id == 0 || id >> 24 == 0xFF || registered(id) != address {
        return Err(Skip::Template);
    }
    Ok((address, header))
}

fn template_resolved(header: &[u8; 0xFC]) -> bool {
    u16::from_le_bytes([header[0x4A], header[0x4B]]) & TEMPLATE_RESOLVED != 0
}

fn admit_base_fields(header: &[u8; 0xFC]) -> Result<(), Skip> {
    let flags = at_word(header, 0x34).ok_or(Skip::Unsupported)?;
    if at_word(header, 8).ok_or(Skip::Unsupported)? & PROTECTED_FLAGS != 0
        || flags & ESSENTIAL != 0
        || at_word(header, 0x9C).ok_or(Skip::Unsupported)? != 0
    {
        return Err(Skip::Protected);
    }
    if at_word(header, 0xF8).ok_or(Skip::Unsupported)? != 0 {
        return Err(Skip::ScriptedBase);
    }
    Ok(())
}

fn admit_base(mut base: usize, mut header: [u8; 0xFC]) -> Result<(), Skip> {
    let kind = header[4];
    for _ in 0..MAX_TEMPLATE_LINKS {
        admit_base_fields(&header)?;
        let template = at_word(&header, 0x54).ok_or(Skip::Unsupported)? as usize;
        let template_flags = u16::from_le_bytes([header[0x4A], header[0x4B]]);
        if template == 0 && template_flags & TEMPLATE_FIELDS == 0 {
            return Ok(());
        }
        // NPC and creature template resolvers set bit 15 after copying the
        // inherited components. Inventory edits use the live base recipe,
        // which is where Fallout's generator reads the copied inventory.
        if !template_resolved(&header) || template == 0 || template == base {
            return Err(Skip::Template);
        }
        let (_, donor) = authored_base(template as u32, kind)?;
        base = template;
        header = donor;
    }
    Err(Skip::Template)
}

fn inventory_unexposed() -> bool {
    // Use the same visibility words as xNVSE's InterfaceManager query.
    // An open container, pickpocket or barter window can own inventory rows.
    [MENU_LOADING, MENU_CONTAINER, MENU_BARTER]
        .into_iter()
        .all(|menu| read::<1>(MENU_VISIBILITY, menu) == Some([0]))
}
