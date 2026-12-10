//! Native leveled-inventory publication for containers and authored corpses.
//!
//! FNV owns a private TESContainer result until this call returns. The adapter
//! can lower expendable counts, remove rows through Fallout's list API, and
//! scale worn gear condition before native merging. Shared forms and live
//! destination inventory stay outside the write boundary.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use libpsycho::os::windows::{
    hook::callsite::Rel32CallHookContainer, winapi::get_current_thread_id,
};

use super::inventory::{FormAddress, lacks_entry};
use super::item::{counted_item, worn_condition};
use super::report::Activity;
use super::reset_scope::{self, Proof};
use super::{
    DELETED, NO_AI_ACQUIRE, PROTECTED_REFERENCE_EXTRAS, QUEST_OR_PERSISTENT, leveled, pickup,
    refill, variety,
};
use crate::loot::manager::MAX_GENERATED_ROWS;
use crate::loot::native_memory::{at_word, has_extra, read, word, writable};
use crate::loot::protection::apply_item_loss;
use crate::loot::receipt::{EmptyRoot, RootIdentity};
use crate::loot::session::{is_restoring, load_epoch, was_emptied, with_native_opportunity};
use crate::loot::{
    Decision, Director, LootConfig, LootItem, LootManager, LootRates, LootSource, Opportunity,
    ScavengeCategory, Slot, SourceKey, StackKind, current_config, is_protected_reference,
};

const PUBLISH_CALL: usize = 0x004D15C6;
const PUBLISH_TARGET: usize = 0x00482770;
const MARKER_CALL: usize = 0x004D1539;
const MARKER_TARGET: usize = 0x004D1380;
const REMOVE_ROW: usize = 0x00481790;
const SCRATCH_HEAD: usize = 0x04;
const BASE_CONTAINER_HEAD: usize = 0x34;
const FORM_CONTAINER: u8 = 0x1B;
const FORM_NPC: u8 = 0x2A;
const FORM_CREATURE_BASE: u8 = 0x2B;
const FORM_CELL: u8 = 0x39;
const FORM_REFERENCE: u8 = 0x3A;
const FORM_CHARACTER: u8 = 0x3B;
const FORM_CREATURE: u8 = 0x3C;
const EXTRA_LOCK: u8 = 0x2A;
const RESPAWN: u8 = 0x02;

type Publish = unsafe extern "thiscall" fn(*mut c_void, u32, *mut c_void);
type CheckMarker = unsafe extern "thiscall" fn(*mut c_void, u32) -> u8;
type RemoveRow = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);
static HOOK: Rel32CallHookContainer<Publish> = Rel32CallHookContainer::new();
static MARKER: Rel32CallHookContainer<CheckMarker> = Rel32CallHookContainer::new();
static RECEIPTS_READY: AtomicBool = AtomicBool::new(false);
static GAME_THREAD: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
#[repr(usize)]
enum Outcome {
    OutsideGameplayThread,
    Restoring,
    ExplicitException,
    ReferenceFlags,
    ReferenceLinks,
    BaseFlags,
    OwnedCell,
    UnsupportedSource,
    ActorInventory,
    ScriptedContainer,
    SpecialLock,
    Settings,
    InvalidRecipe,
    NoCampaign,
    NoGeneration,
    Retained,
    Changed,
}

const OUTCOMES: [&str; Outcome::Changed as usize + 1] = [
    "Fallout generated loot outside the gameplay thread. Original loot kept.",
    "Fallout was restoring the save. Original roll kept.",
    "An exception file protects the placed object or actor.",
    "The placed object or actor has protected reference flags.",
    "The reference has ownership, a script link, or other protected data.",
    "The container base has protected flags.",
    "The cell has an owner.",
    "ATOM could not verify a supported authored source.",
    "The inventory belonged to a living actor or an ineligible placed body.",
    "The container has its own script.",
    "The container has a keyed, special, or unreadable lock.",
    "The current settings allowed no edits for this source.",
    "ATOM could not validate the generated list.",
    "The save's loot state was unavailable when Fallout rolled the list.",
    "The container's loot generation could not be tracked. Original loot kept.",
    "The roll produced no safe reduction, swap, or condition edit.",
    "ATOM passed an edited loot roll to Fallout.",
];
static ACTIVITY: [Activity; OUTCOMES.len()] = [const { Activity::new() }; OUTCOMES.len()];
static CONTAINERS: AtomicU32 = AtomicU32::new(0);
static CORPSES: AtomicU32 = AtomicU32::new(0);
static REDUCED: AtomicU32 = AtomicU32::new(0);
static SWAPPED: AtomicU32 = AtomicU32::new(0);
static WORN: AtomicU32 = AtomicU32::new(0);
static EMPTY_RESTORED: AtomicU32 = AtomicU32::new(0);

/// Start a new observation interval after a load or settings change.
pub(super) fn reset_progress() {
    for outcome in &ACTIVITY {
        outcome.clear();
    }
    for counter in [
        &CONTAINERS,
        &CORPSES,
        &REDUCED,
        &SWAPPED,
        &WORN,
        &EMPTY_RESTORED,
    ] {
        counter.store(0, Ordering::Relaxed);
    }
}

/// Report this save interval's changes or why processing stopped.
pub(super) fn report_progress() -> bool {
    let containers = CONTAINERS.swap(0, Ordering::Relaxed);
    let corpses = CORPSES.swap(0, Ordering::Relaxed);
    let reduced = REDUCED.swap(0, Ordering::Relaxed);
    let swapped = SWAPPED.swap(0, Ordering::Relaxed);
    let worn = WORN.swap(0, Ordering::Relaxed);
    let empty = EMPTY_RESTORED.swap(0, Ordering::Relaxed);
    let mut reported = containers != 0 || corpses != 0;
    if reported {
        log::info!(target: "LOOT", "Save. Sent edits to Fallout for {containers} container rolls and {corpses} placed corpse rolls. Reduced {reduced} stacks, swapped {swapped} aid stacks, and adjusted {worn} gear entries.");
    }
    for (activity, outcome) in ACTIVITY.iter().zip(OUTCOMES) {
        reported |= activity.report("Generated loot checks", outcome);
    }
    if empty != 0 {
        log::info!(target: "LOOT", "Save. Kept previously emptied loot rolls empty ({empty}).");
    }
    reported || empty != 0
}

/// Install the branch once after xNVSE establishes the gameplay thread.
pub(super) fn install() -> Result<(), String> {
    // SAFETY: This is FNV's direct call with ECX=scratch and two stack
    // arguments, and the publisher returns with RET 8.
    unsafe {
        HOOK.init(
            "Loot leveled inventory",
            PUBLISH_CALL as *mut c_void,
            publish,
        )
    }
    .map_err(|error| error.to_string())?;
    HOOK.enable().map_err(|error| error.to_string())?;
    // An activation error can leave the branch in place. With no admitted
    // thread the thunk only forwards to the captured publisher.
    GAME_THREAD.store(get_current_thread_id(), Ordering::Release);
    match install_marker() {
        Ok(()) => {
            log::debug!(target: "LOOT", "Empty container rolls can be preserved across reloads.")
        }
        Err(error) => log::warn!(target: "LOOT",
            "Empty container rolls cannot be preserved. ATOM will leave at least one unit in generated stacks. {error}"
        ),
    }
    Ok(())
}

fn install_marker() -> Result<(), String> {
    // SAFETY: ECX is InventoryChanges::Data, the sole stack argument is the
    // native list ordinal, and the call tests AL after the callee's RET 4.
    unsafe {
        MARKER.init(
            "Loot empty-list receipts",
            MARKER_CALL as *mut c_void,
            check_marker,
        )
    }
    .map_err(|error| error.to_string())?;
    MARKER.enable().map_err(|error| error.to_string())?;
    RECEIPTS_READY.store(true, Ordering::Release);
    Ok(())
}

unsafe extern "thiscall" fn check_marker(data: *mut c_void, ordinal: u32) -> u8 {
    let original = MARKER.original().unwrap_or_else(|_| {
        // SAFETY: The supported engine owns this exact marker predicate.
        // An installed hook always has a captured predecessor.
        unsafe { std::mem::transmute::<usize, CheckMarker>(MARKER_TARGET) }
    });
    let epoch = load_epoch();
    // SAFETY: Preserve the native predicate and its caller-owned arguments.
    let found = unsafe { original(data, ordinal) };
    if found != 0
        || !RECEIPTS_READY.load(Ordering::Acquire)
        || get_current_thread_id() != GAME_THREAD.load(Ordering::Acquire)
        || epoch != load_epoch()
    {
        return found;
    }
    let data = data as usize;
    let Some(owner) = word(data, 4).map(|owner| owner as usize) else {
        return found;
    };
    // A full reset rolls fresh stock. A partial or unverified reset cannot
    // use a saved receipt to decide what remains in the native inventory.
    if !matches!(reset_scope::proof(owner, data), Proof::Outside) {
        return found;
    }
    let reference = word(owner, 0x0C);
    if reference.is_some_and(|id| was_emptied(id, || replayable_empty_root(data, ordinal))) {
        EMPTY_RESTORED.fetch_add(1, Ordering::Relaxed);
        return 1;
    }
    0
}

fn owns_marker() -> bool {
    if !RECEIPTS_READY.load(Ordering::Acquire) {
        return false;
    }
    let Some(instruction) = read::<5>(MARKER_CALL, 0) else {
        return false;
    };
    let target = (MARKER_CALL + 5).wrapping_add(at_word(&instruction, 1).unwrap_or(0) as usize);
    instruction[0] == 0xe8 && target == check_marker as *const () as usize
}

unsafe extern "thiscall" fn publish(scratch: *mut c_void, ordinal: u32, data: *mut c_void) {
    let mut changes = None;
    let thread = GAME_THREAD.load(Ordering::Acquire);
    if thread != 0
        && let Some(config) = current_config().filter(|config| config.enabled())
    {
        if get_current_thread_id() != thread {
            ACTIVITY[Outcome::OutsideGameplayThread as usize].record(|| 0);
        } else if is_restoring() == Some(true) {
            // Only the separate empty-marker hook can apply saved decisions
            // during reconstruction. There is no fresh scarcity decision.
            ACTIVITY[Outcome::Restoring as usize].record(|| 0);
        } else {
            // SAFETY: The callsite supplies its private result and current
            // destination while both remain owned by this invocation.
            let result = unsafe { thin(scratch as usize, ordinal, data as usize, config) };
            let outcome = match &result {
                Ok((_, changes)) if changes.changed() => Outcome::Changed,
                Ok(_) => Outcome::Retained,
                Err(reason) => *reason,
            };
            ACTIVITY[outcome as usize].record(|| word(data as usize, 4).unwrap_or(0) as usize);
            changes = result.ok();
        }
    }

    // The predecessor is published before the callsite can target this thunk.
    let original = HOOK.original().unwrap_or_else(|_| {
        // SAFETY: Engine identity is admitted by Atom and this is the
        // verified vanilla publisher. This defensive branch is unreachable
        // through a successfully installed hook.
        unsafe { std::mem::transmute::<usize, Publish>(PUBLISH_TARGET) }
    });
    // SAFETY: Preserve the receiver, provenance ordinal, destination and ABI.
    unsafe { original(scratch, ordinal, data) };
    if let Some((kind, changes)) = changes
        && changes.changed()
    {
        match kind {
            LootSource::Container { .. } => &CONTAINERS,
            _ => &CORPSES,
        }
        .fetch_add(1, Ordering::Relaxed);
        REDUCED.fetch_add(changes.reduced, Ordering::Relaxed);
        SWAPPED.fetch_add(changes.swapped, Ordering::Relaxed);
        WORN.fetch_add(changes.worn, Ordering::Relaxed);
    }
}

unsafe fn thin(
    scratch: usize,
    ordinal: u32,
    data: usize,
    config: LootConfig,
) -> Result<(LootSource, Changes), Outcome> {
    let rates = config.rates();
    let source = admitted_source(data)?;
    let reset = if matches!(source.kind, LootSource::Container { .. }) {
        let owner = word(data, 4).ok_or(Outcome::UnsupportedSource)? as usize;
        match reset_scope::proof(owner, data) {
            Proof::Outside => None,
            Proof::Unverified => return Err(Outcome::NoGeneration),
            Proof::Rebuilt(key) => Some(key),
        }
    } else {
        None
    };
    let variety_enabled = rates.variety.get() != 0;
    let wear_enabled = rates.armor_condition.get() < 100 || rates.weapon_condition.get() < 100;
    let locked = source.kind == (LootSource::Container { locked: true });
    let scarcity_enabled = (!locked || rates.locked_factor.get() != 0)
        && [
            rates.ammo_loss,
            rates.aid_loss,
            rates.misc_loss,
            rates.thrown_loss,
        ]
        .into_iter()
        .any(|rate| rate.get() != 0);
    if !wear_enabled && !scarcity_enabled && !variety_enabled {
        return Err(Outcome::Settings);
    }
    let first_slot = ordinal
        .checked_mul(MAX_GENERATED_ROWS as u32)
        .ok_or(Outcome::InvalidRecipe)?;
    // Respawning inventories retain a native positive marker. Their reset
    // clears that marker and can generate the next roll without ATOM state.
    let can_prune = scarcity_enabled && source.supports_empty_receipt && owns_marker();
    let mut edits = ScratchEdits::default();
    let remove = with_native_opportunity(|campaign| {
        let source_key = if matches!(source.kind, LootSource::Container { .. }) {
            campaign
                .container_key(source.key)
                .ok_or(Outcome::NoGeneration)?
        } else {
            source.key
        };
        if reset.is_some_and(|key| key != source_key) {
            return Err(Outcome::NoGeneration);
        }
        let (manager, director) = campaign.state();
        let aid = config.policy(source.kind, LootItem::Aid);
        let key = manager.key(source_key, first_slot);
        if variety_enabled
            && matches!(source.kind, LootSource::Container { .. })
            && aid.considers_variety(key)
            && let Some(roll) = variety::aid_roll(scratch)
            && let Some(root) = leveled_root(data, ordinal)
            && root.identity.count == 1
            && let Some((address, form)) = roll.substitute(root.list, aid, key)
            && root.lacks_other_stock(form) == Some(true)
            && lacks_entry(data, FormAddress(form))
        {
            edits
                .push(address, form, EditKind::Swap)
                .ok_or(Outcome::InvalidRecipe)?;
            return Ok(true);
        }
        let policy = GenerationPolicy {
            first_slot,
            manager,
            director: director.map(|director| &*director).filter(|_| {
                config.director_enabled()
                    && pickup::available()
                    && matches!(source.kind, LootSource::Container { .. })
            }),
            source: source_key,
            kind: source.kind,
            config,
            rates,
            scarcity_enabled,
            can_prune,
        };
        collect_edits(scratch, policy, &mut edits).ok_or(Outcome::InvalidRecipe)?;
        if !edits.empties_list() {
            return Ok(true);
        }
        Ok(empty_root(data, ordinal).is_some_and(|root| campaign.empty_roots.record(root)))
    })
    .ok_or(Outcome::NoCampaign)??;
    // SAFETY: All rows were validated as writable and belong to the native
    // caller. No FNV/script code has run since validation.
    Ok((source.kind, unsafe { edits.apply(scratch, remove) }))
}

fn empty_root(data: usize, ordinal: u32) -> Option<EmptyRoot> {
    let root = leveled_root(data, ordinal)?;
    if root.respawns {
        return None;
    }
    Some(EmptyRoot {
        identity: root.identity,
        recipe: leveled::recipe_fingerprint(root.list)?,
    })
}

fn replayable_empty_root(data: usize, ordinal: u32) -> Option<EmptyRoot> {
    admitted_source(data)
        .ok()?
        .supports_empty_receipt
        .then(|| empty_root(data, ordinal))
        .flatten()
}

struct LeveledRoot {
    identity: RootIdentity,
    respawns: bool,
    list: usize,
    head: usize,
    node: usize,
}

impl LeveledRoot {
    fn lacks_other_stock(&self, alternative: u32) -> Option<bool> {
        let mut node = self.head;
        let mut membership = leveled::Membership::default();
        for _ in 0..MAX_GENERATED_ROWS {
            let link = read::<8>(node, 0)?;
            if node != self.node {
                let form = word(at_word(&link, 0)? as usize, 4)?;
                if form == alternative
                    || (read::<1>(form as usize, 4)?[0] == leveled::FORM_TYPE
                        && !membership.lacks_form(form as usize, alternative)?)
                {
                    return Some(false);
                }
            }
            node = at_word(&link, 4)? as usize;
            if node == 0 {
                return Some(true);
            }
        }
        None
    }
}

fn leveled_root(data: usize, ordinal: u32) -> Option<LeveledRoot> {
    let owner = word(data, 4)? as usize;
    let reference = read::<0x24>(owner, 0)?;
    if reference[0x04] != FORM_REFERENCE {
        return None;
    }
    let reference_id = at_word(&reference, 0x0C)?;
    SourceKey::authored(reference_id, 0)?;
    let base = at_word(&reference, 0x20)? as usize;
    let header = read::<0x9C>(base, 0)?;
    if header[0x04] != FORM_CONTAINER {
        return None;
    }
    let base_id = at_word(&header, 0x0C)?;
    let head = base.checked_add(BASE_CONTAINER_HEAD)?;
    let mut node = head;
    let mut remaining = ordinal;
    // FNV advances its ordinal only for TESLevItem rows in the base list.
    // The original base and recipe still need to match during reconstruction.
    for _ in 0..MAX_GENERATED_ROWS {
        let link = read::<8>(node, 0)?;
        let row = read::<12>(at_word(&link, 0)? as usize, 0)?;
        let list = at_word(&row, 4)? as usize;
        let form = read::<0x10>(list, 0)?;
        if form[0x04] == leveled::FORM_TYPE {
            if remaining == 0 {
                if at_word(&row, 8)? != 0 {
                    return None;
                }
                return Some(LeveledRoot {
                    identity: RootIdentity {
                        reference: reference_id,
                        base: base_id,
                        list: at_word(&form, 0x0C)?,
                        ordinal,
                        count: u16::try_from(at_word(&row, 0)?).ok()?,
                    },
                    respawns: header[0x98] & RESPAWN != 0,
                    list,
                    head,
                    node,
                });
            }
            remaining -= 1;
        }
        node = at_word(&link, 4)? as usize;
    }
    None
}

struct GeneratedSource {
    key: SourceKey,
    kind: LootSource,
    supports_empty_receipt: bool,
}

fn admitted_source(data: usize) -> Result<GeneratedSource, Outcome> {
    let owner = word(data, 0x04).ok_or(Outcome::UnsupportedSource)? as usize;
    let reference = read::<0x68>(owner, 0).ok_or(Outcome::UnsupportedSource)?;
    let id = at_word(&reference, 0x0C).ok_or(Outcome::UnsupportedSource)?;
    let base_address = at_word(&reference, 0x20).ok_or(Outcome::UnsupportedSource)? as usize;
    let container = (reference[0x04] == FORM_REFERENCE)
        .then(|| read::<0x9C>(base_address, 0))
        .flatten()
        .filter(|base| base[0x04] == FORM_CONTAINER);
    let scripted_refill = container
        .as_ref()
        .is_some_and(|base| refill::stock_source(&reference, base));
    let flagged = |flags| flags & (QUEST_OR_PERSISTENT | NO_AI_ACQUIRE | DELETED) != 0;
    let mut flags = at_word(&reference, 0x08).ok_or(Outcome::UnsupportedSource)?;
    if scripted_refill {
        flags &= !QUEST_OR_PERSISTENT;
    }
    if is_protected_reference(id) {
        return Err(Outcome::ExplicitException);
    }
    if flagged(flags) {
        return Err(Outcome::ReferenceFlags);
    }
    let presence = &reference[0x4C..0x61];
    if PROTECTED_REFERENCE_EXTRAS
        .iter()
        .any(|kind| has_extra(presence, *kind) && !(scripted_refill && matches!(kind, 0x0C | 0x0D)))
    {
        return Err(Outcome::ReferenceLinks);
    }
    let cell_ptr = at_word(&reference, 0x40).ok_or(Outcome::UnsupportedSource)? as usize;
    let cell = read::<0x48>(cell_ptr, 0).ok_or(Outcome::UnsupportedSource)?;
    if cell[0x04] != FORM_CELL {
        return Err(Outcome::UnsupportedSource);
    }
    if has_extra(&cell[0x30..0x45], 0x21) {
        return Err(Outcome::OwnedCell);
    }
    let key = SourceKey::authored(id, 0).ok_or(Outcome::UnsupportedSource)?;
    if reference[0x04] != FORM_REFERENCE {
        let kind = match reference[0x04] {
            FORM_CHARACTER | FORM_CREATURE => {
                corpse_kind(owner, base_address, reference[0x04]).ok_or(Outcome::ActorInventory)?
            }
            _ => return Err(Outcome::UnsupportedSource),
        };
        return Ok(GeneratedSource {
            key,
            kind,
            supports_empty_receipt: false,
        });
    }
    let base = container.ok_or(Outcome::UnsupportedSource)?;
    if flagged(at_word(&base, 0x08).ok_or(Outcome::UnsupportedSource)?) {
        return Err(Outcome::BaseFlags);
    }
    if !scripted_refill && at_word(&base, 0x6C).ok_or(Outcome::UnsupportedSource)? != 0 {
        return Err(Outcome::ScriptedContainer);
    }
    let locked = has_extra(presence, EXTRA_LOCK);
    if locked {
        let extra = at_word(&reference, 0x48).ok_or(Outcome::SpecialLock)? as usize;
        admit_pickable_lock(extra, presence.len() * 8).ok_or(Outcome::SpecialLock)?;
    }
    Ok(GeneratedSource {
        key,
        kind: LootSource::Container { locked },
        supports_empty_receipt: base[0x98] & RESPAWN == 0,
    })
}

/// Give the full reset adapter the literal stock of an admitted container.
pub(super) fn fixed_reset_source(data: usize) -> Option<(SourceKey, LootSource, usize)> {
    let source = admitted_source(data).ok()?;
    if !matches!(source.kind, LootSource::Container { .. }) {
        return None;
    }
    let owner = word(data, 4)? as usize;
    let base = word(owner, 0x20)? as usize;
    Some((
        source.key,
        source.kind,
        base.checked_add(BASE_CONTAINER_HEAD)?,
    ))
}

/// Give menu observation the effective recipe of a protected-checked placed body.
pub(super) fn placed_corpse_source(data: usize) -> Option<(SourceKey, LootSource, usize)> {
    let source = admitted_source(data).ok()?;
    if !matches!(source.kind, LootSource::Corpse { .. }) {
        return None;
    }
    let owner = word(data, 4)? as usize;
    let base = word(owner, 0x20)? as usize;
    Some((source.key, source.kind, base.checked_add(0x68)?))
}

/// Share the source protection rules with native authored condition.
pub(super) fn permits_authored_condition(data: usize) -> bool {
    admitted_source(data).is_ok()
}

fn corpse_kind(owner: usize, base: usize, reference_type: u8) -> Option<LootSource> {
    const DEAD: u32 = 2;
    const ESSENTIAL_OR_TEMPLATE: u32 = 0x102;
    if word(owner, 0x108)? != DEAD {
        return None;
    }
    // TESActorBase embeds its flags/death item at +0x30, its authored health
    // component at +0xB0, and its script component at +0xF4. This is a
    // private generation path for authored bodies with no separate death item.
    let actor = read::<0xFC>(base, 0)?;
    let protected = QUEST_OR_PERSISTENT | NO_AI_ACQUIRE | DELETED;
    if at_word(&actor, 8)? & protected != 0
        || at_word(&actor, 0x34)? & ESSENTIAL_OR_TEMPLATE != 0
        || at_word(&actor, 0x4C)? != 0
        || at_word(&actor, 0xB4)? != 0
        || at_word(&actor, 0xF8)? != 0
    {
        return None;
    }
    let creature = match (reference_type, actor[4]) {
        (FORM_CHARACTER, FORM_NPC) => false,
        // Super mutants use the ordinary rate in the reference mod.
        (FORM_CREATURE, FORM_CREATURE_BASE) => read::<1>(base, 0x12C)?[0] != 4,
        _ => return None,
    };
    Some(LootSource::Corpse { creature })
}

fn admit_pickable_lock(mut extra: usize, type_count: usize) -> Option<()> {
    for _ in 0..type_count {
        let entry = read::<12>(extra, 0)?;
        if entry[4] == EXTRA_LOCK {
            let data = read::<12>(word(extra, 0x0C)? as usize, 0)?;
            // Unlock clears bit zero and leaves the lock level in place. Keep
            // the premium on publication after lockpicking. Keyed, leveled,
            // and special locks stay native.
            return (data[0] <= 100 && at_word(&data, 4)? == 0 && data[8] & !1 == 0).then_some(());
        }
        extra = at_word(&entry, 8)? as usize;
    }
    None
}

struct GenerationPolicy<'a> {
    first_slot: u32,
    manager: &'a LootManager,
    director: Option<&'a Director>,
    source: SourceKey,
    kind: LootSource,
    config: LootConfig,
    rates: LootRates,
    scarcity_enabled: bool,
    can_prune: bool,
}

impl GenerationPolicy<'_> {
    fn decide(&self, item: LootItem, index: u32, slot: Slot<'_>) -> Decision {
        let policy = apply_item_loss(slot.original.form, self.config.policy(self.kind, item));
        let key = self.manager.key(self.source, self.first_slot + index);
        let opportunity = Opportunity::Eligible(slot);
        if let Some(director) = self.director
            && item == LootItem::Ammo
        {
            return director.decide(ScavengeCategory::Ammo, policy, opportunity, key);
        }
        policy.decide(opportunity, key)
    }
}

fn collect_edits(
    scratch: usize,
    policy: GenerationPolicy<'_>,
    edits: &mut ScratchEdits,
) -> Option<()> {
    let mut node = scratch.checked_add(SCRATCH_HEAD)?;
    for slot in 0..MAX_GENERATED_ROWS {
        let link = read::<8>(node, 0)?;
        let row = at_word(&link, 0)? as usize;
        let next = at_word(&link, 4)? as usize;
        if row == 0 {
            return (next == 0).then_some(());
        }
        edits.visit(node, row, policy.can_prune)?;
        let form_count = read::<12>(row, 0)?;
        let count = at_word(&form_count, 0)?;
        if !(1..=u32::from(u16::MAX)).contains(&count) {
            return None;
        }
        let form = at_word(&form_count, 4)? as usize;
        let metadata = at_word(&form_count, 8)? as usize;
        let condition = if metadata == 0 {
            Some(1.0)
        } else {
            unowned_condition(metadata)
        };
        if policy.scarcity_enabled
            && condition == Some(1.0)
            && let Some((item, stack)) = counted_item(form, count, policy.rates)
            && let Decision::Retain(retained) = policy.decide(
                item,
                slot as u32,
                Slot {
                    original: stack,
                    alternatives: &[],
                    kind: StackKind::Counted,
                    minimum_count: u32::from(!policy.can_prune || metadata != 0),
                },
            )
        {
            if retained == 0 {
                // If a fully empty list cannot persist, keep one unit. A
                // stack already at one then needs no write.
                edits.push(row, u32::from(count > 1), EditKind::Remove)?;
            } else {
                edits.push(row, retained, EditKind::Reduce)?;
            }
        } else if metadata != 0
            && let Some(condition) = condition
            && let Some(wear) = worn_condition(form, condition, policy.rates)
        {
            edits.push(metadata.checked_add(8)?, wear.to_bits(), EditKind::Wear)?;
        }
        if next == 0 {
            return Some(());
        }
        node = next;
    }
    None
}

fn unowned_condition(metadata: usize) -> Option<f32> {
    let coed = read::<12>(metadata, 0)?;
    if at_word(&coed, 0)? != 0 || at_word(&coed, 4)? != 0 {
        return None;
    }
    Some(f32::from_bits(at_word(&coed, 8)?))
}

#[derive(Clone, Copy, Default)]
struct ScratchEdit {
    address: usize,
    bits: u32,
    kind: EditKind,
}

#[derive(Clone, Copy, Default)]
enum EditKind {
    #[default]
    Reduce,
    Remove,
    Swap,
    Wear,
}

#[derive(Default)]
struct Changes {
    reduced: u32,
    swapped: u32,
    worn: u32,
}

impl Changes {
    fn changed(&self) -> bool {
        self.reduced != 0 || self.swapped != 0 || self.worn != 0
    }
}

struct ScratchEdits {
    writes: [ScratchEdit; MAX_GENERATED_ROWS],
    len: usize,
    rows: [usize; MAX_GENERATED_ROWS],
    row_count: usize,
    removed: usize,
}

impl Default for ScratchEdits {
    fn default() -> Self {
        Self {
            writes: [ScratchEdit::default(); MAX_GENERATED_ROWS],
            len: 0,
            rows: [0; MAX_GENERATED_ROWS],
            row_count: 0,
            removed: 0,
        }
    }
}

impl ScratchEdits {
    fn visit(&mut self, node: usize, row: usize, can_prune: bool) -> Option<()> {
        if can_prune && (!writable(node, 8) || self.rows[..self.row_count].contains(&row)) {
            return None;
        }
        *self.rows.get_mut(self.row_count)? = row;
        self.row_count += 1;
        Some(())
    }

    fn empties_list(&self) -> bool {
        self.removed != 0 && self.removed == self.row_count
    }

    fn push(&mut self, address: usize, bits: u32, kind: EditKind) -> Option<()> {
        if !writable(address, size_of::<u32>())
            || self.writes[..self.len]
                .iter()
                .any(|entry| entry.address == address)
        {
            return None;
        }
        *self.writes.get_mut(self.len)? = ScratchEdit {
            address,
            bits,
            kind,
        };
        self.len += 1;
        self.removed += usize::from(matches!(kind, EditKind::Remove));
        Some(())
    }

    unsafe fn apply(&self, scratch: usize, remove: bool) -> Changes {
        let mut changes = Changes::default();
        for edit in &self.writes[..self.len] {
            match edit.kind {
                EditKind::Remove if remove => {
                    // SAFETY: The validated FormCount occurs exactly once in
                    // this private TESContainer. Native removal unlinks by
                    // pointer and frees it with the same destructor as FNV.
                    let remove_row = unsafe { std::mem::transmute::<usize, RemoveRow>(REMOVE_ROW) };
                    unsafe { remove_row(scratch as *mut c_void, edit.address as *mut c_void) };
                    changes.reduced += 1;
                    continue;
                }
                EditKind::Remove if edit.bits == 0 => continue,
                _ => {}
            }
            // SAFETY: push validated the writable aligned word and the native
            // caller owns the scratch rows throughout this synchronous call.
            unsafe { (edit.address as *mut u32).write(edit.bits) };
            match edit.kind {
                EditKind::Reduce | EditKind::Remove => changes.reduced += 1,
                EditKind::Swap => changes.swapped += 1,
                EditKind::Wear => changes.worn += 1,
            }
        }
        changes
    }
}
