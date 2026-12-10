//! Read-only ammo observations at ordinary ContainerMenu call sites.
//!
//! Verified rows in the presented source list supply offers. The native action
//! supplies transfers. Only copied FormIDs and counts reach the campaign.
//! Unsupported callers and ambiguous stock retain native behavior.

mod outcomes;
mod transfer;

use std::cell::Cell;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};

use libpsycho::os::windows::{
    hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
    winapi::get_current_thread_id,
};

use crate::loot::campaign::menu_history::{AmmoRow, FORM_LIMIT};
use crate::loot::native_memory::{at_word, direct_call_target, has_extra, read, word};
use crate::loot::session::{load_epoch, retire_unobserved_menu_stock, with_native_opportunity};
use crate::loot::{Campaign, SourceKey, current_config, is_protected_item, is_protected_reference};

use super::fixed::MenuStock;
use super::inventory::{FormAddress, existing_data, registered_form};
use super::item::{FORM_AMMO, ordinary_ammo};
use outcomes::Outcome;
use transfer::Action;

const MENU: usize = 0x011D93F8;
const PLAYER: usize = 0x011DEA3C;
const CONTAINER_VISIBLE: usize = 0x011F308F + 0x3F0;
const BUILD_CALL: usize = 0x0075B67A;
const BUILD: usize = 0x0075C280;
const SINGLE_CALL: usize = 0x0075E030;
const SINGLE: usize = 0x0075D6B0;
const ALL_CALL: usize = 0x0075C05A;
const WALK: usize = 0x007314C0;
const ALL_ROW: usize = 0x0075DA60;
const SOURCE_LIST: usize = 0xC8;
const PLAYER_LIST: usize = 0x98;
const MAX_ROWS: usize = 256;
const FIND_TILE_VALUE: usize = 0x00A00F30;
const TILE_LIST_INDEX: u32 = 0xFAC;

type Build = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);
type Single = unsafe extern "thiscall" fn(*mut c_void, *mut c_void, *mut c_void, u32);
type Row = unsafe extern "C" fn(*mut c_void, *mut c_void);
type Walk = unsafe extern "thiscall" fn(*mut c_void, usize, i32, i32);

static ON_BUILD: Rel32CallHookContainer<Build> = Rel32CallHookContainer::new();
static ON_SINGLE: Rel32CallHookContainer<Single> = Rel32CallHookContainer::new();
static ON_ALL: Rel32CallHookContainer<Walk> = Rel32CallHookContainer::new();
static GAME_THREAD: AtomicU32 = AtomicU32::new(0);
static TRANSFERRING: AtomicBool = AtomicBool::new(false);
static NESTED: AtomicBool = AtomicBool::new(false);
static WALK_SCOPE: AtomicPtr<WalkScope> = AtomicPtr::new(std::ptr::null_mut());
static CONTAINERS: AtomicU32 = AtomicU32::new(0);
static CORPSES: AtomicU32 = AtomicU32::new(0);
static TAKES: AtomicU32 = AtomicU32::new(0);
static TAKE_ALL_ROWS: AtomicU32 = AtomicU32::new(0);
static ROUNDS: AtomicU32 = AtomicU32::new(0);
static VIEWS: AtomicU32 = AtomicU32::new(0);
static AMMO_ACTIONS: AtomicU32 = AtomicU32::new(0);

/// Install the proven vanilla call sites after DeferredInit.
pub(super) fn install() -> Result<(), String> {
    // SAFETY: These direct calls match each thunk's thiscall arguments and
    // stack cleanup. No general inventory function or virtual is replaced.
    let build = unsafe { ON_BUILD.init("Loot menu build", BUILD_CALL as *mut c_void, build) };
    let single = unsafe { ON_SINGLE.init("Loot menu take", SINGLE_CALL as *mut c_void, single) };
    let all = unsafe { ON_ALL.init("Loot menu take all", ALL_CALL as *mut c_void, take_all) };
    build
        .and(single)
        .and(all)
        .map_err(|error| error.to_string())?;
    if ON_BUILD.predecessor_address().ok() != Some(BUILD)
        || ON_SINGLE.predecessor_address().ok() != Some(SINGLE)
        || ON_ALL.predecessor_address().ok() != Some(WALK)
    {
        return Err("A native menu call uses a different provider.".into());
    }
    let mut transaction = ModificationTransaction::new();
    transaction
        .enable_callsite(&ON_BUILD)
        .map_err(|error| error.to_string())?;
    transaction
        .enable_callsite(&ON_SINGLE)
        .map_err(|error| error.to_string())?;
    transaction
        .enable_callsite(&ON_ALL)
        .map_err(|error| error.to_string())?;
    transaction.commit();
    GAME_THREAD.store(get_current_thread_id(), Ordering::Release);
    Ok(())
}

/// Check that the native entry points still reach the installed observers.
pub(super) fn available() -> bool {
    GAME_THREAD.load(Ordering::Acquire) != 0
        && direct_call_target(BUILD_CALL) == Some(build as *const () as usize)
        && direct_call_target(SINGLE_CALL) == Some(single as *const () as usize)
        && direct_call_target(ALL_CALL) == Some(take_all as *const () as usize)
}

/// Clear the current reporting interval.
pub(super) fn reset_progress() {
    outcomes::reset();
    for counter in [
        &CONTAINERS,
        &CORPSES,
        &TAKES,
        &TAKE_ALL_ROWS,
        &ROUNDS,
        &VIEWS,
        &AMMO_ACTIONS,
    ] {
        counter.store(0, Ordering::Relaxed);
    }
}

/// Print confirmed observations outside the native action.
pub(super) fn report_progress() -> bool {
    let containers = CONTAINERS.swap(0, Ordering::Relaxed);
    let corpses = CORPSES.swap(0, Ordering::Relaxed);
    let takes = TAKES.swap(0, Ordering::Relaxed);
    let take_all = TAKE_ALL_ROWS.swap(0, Ordering::Relaxed);
    let rounds = ROUNDS.swap(0, Ordering::Relaxed);
    let views = VIEWS.swap(0, Ordering::Relaxed);
    let actions = AMMO_ACTIONS.swap(0, Ordering::Relaxed);
    let unavailable =
        current_config().is_some_and(|config| config.director_enabled()) && !available();
    if unavailable {
        log::info!(target: "LOOT", "Save. Director menu tracking is unavailable. Native menu actions continue.");
    }
    if views != 0 || actions != 0 {
        log::info!(target: "LOOT",
            "Save. Director menu tracking. Checked {views} source views and {actions} ammo actions. Saw original ammo in {containers} containers and {corpses} corpses. Matched {rounds} rounds from {takes} single takes and {take_all} Take All rows."
        );
    }
    outcomes::report() || unavailable || views != 0 || actions != 0
}

fn tracking() -> bool {
    let thread = GAME_THREAD.load(Ordering::Acquire);
    if thread == 0
        || thread != get_current_thread_id()
        || !current_config().is_some_and(|config| config.enabled() && config.director_enabled())
    {
        return false;
    }
    if !available() {
        retire_unobserved_menu_stock();
        return false;
    }
    true
}

unsafe extern "thiscall" fn build(menu: *mut c_void, changed: *mut c_void) {
    let original = ON_BUILD.original().unwrap_or_else(|_| {
        // SAFETY: This call site originally targets the full list builder.
        unsafe { std::mem::transmute::<usize, Build>(BUILD) }
    });
    let epoch = load_epoch();
    // SAFETY: Keep the original menu build and arguments intact.
    unsafe { original(menu, changed) };
    if changed.is_null()
        && epoch == load_epoch()
        && tracking()
        && !TRANSFERRING.load(Ordering::Relaxed)
        && let Some(view) = View::read(menu as usize)
    {
        view.expose();
    }
}

unsafe extern "thiscall" fn single(
    menu: *mut c_void,
    tile: *mut c_void,
    row: *mut c_void,
    count: u32,
) {
    let original = ON_SINGLE.original().unwrap_or_else(|_| {
        // SAFETY: This is the original single-transfer method for this call.
        unsafe { std::mem::transmute::<usize, Single>(SINGLE) }
    });
    let run = || {
        // SAFETY: The native caller owns the menu, tile and row across this call.
        unsafe { original(menu, tile, row, count) }
    };
    if tracking()
        && let Some(view) = View::read(menu as usize)
    {
        observe_view(view, row as usize, count, false, run);
    } else {
        run();
    }
}

unsafe extern "thiscall" fn take_all(list: *mut c_void, callback: usize, min: i32, max: i32) {
    let original = ON_ALL.original().unwrap_or_else(|_| {
        // SAFETY: This is the ordinary engine list traversal at this call site.
        unsafe { std::mem::transmute::<usize, Walk>(WALK) }
    });
    let menu = word(MENU, 0).unwrap_or(0) as usize;
    if callback == ALL_ROW
        && tracking()
        && menu.checked_add(SOURCE_LIST) == Some(list as usize)
        && let Some(view) = View::read(menu)
    {
        if TRANSFERRING.load(Ordering::Relaxed) || !WALK_SCOPE.load(Ordering::Relaxed).is_null() {
            NESTED.store(true, Ordering::Relaxed);
            view.retire();
        } else {
            view.expose();
            let scope = WalkScope {
                view,
                epoch: load_epoch(),
                inventory: view.inventory_generation(),
                lost: Cell::new(false),
            };
            let _active = ActiveWalk::new(&scope);
            // SAFETY: The native walker calls this callback synchronously.
            // The scope stays live until the original walker returns.
            unsafe { original(list, take_all_row as *const () as usize, min, max) };
            return;
        }
    }
    // SAFETY: Forward the native arguments exactly on unobserved routes.
    unsafe { original(list, callback, min, max) };
}

unsafe extern "C" fn take_all_row(tile: *mut c_void, row: *mut c_void) {
    // SAFETY: The walker synchronously supplies the original tile and entry.
    let original = unsafe { std::mem::transmute::<usize, Row>(ALL_ROW) };
    let run = || unsafe { original(tile, row) };
    if !tracking() || tile.is_null() {
        run();
        return;
    }
    let scope = WALK_SCOPE.load(Ordering::Relaxed);
    // SAFETY: Read only on the gameplay thread. The guard holds the stack
    // borrow across the synchronous native walker and clears it on return.
    let Some(scope) = (unsafe { scope.as_ref() }) else {
        run();
        return;
    };
    let Some(view) = scope.current_view() else {
        run();
        return;
    };
    let count = word(row as usize, 4).unwrap_or(0);
    observe_view(view, row as usize, count, true, run);
    let _ = scope.current_view();
}

struct WalkScope {
    view: View,
    epoch: u32,
    inventory: Option<(usize, SourceKey)>,
    lost: Cell<bool>,
}

impl WalkScope {
    fn current_view(&self) -> Option<View> {
        if self.lost.get() || self.epoch != load_epoch() {
            return None;
        }
        if self.inventory.is_none()
            || View::read(self.view.menu) != Some(self.view)
            || self.view.inventory_generation() != self.inventory
        {
            self.lost.set(true);
            if let Some((_, source)) = self.inventory {
                with_native_opportunity(|campaign| campaign.menus.retire_stock(source));
            }
            Outcome::ScopeChanged.record(0, self.inventory.map(|(_, source)| source), None);
            return None;
        }
        Some(self.view)
    }
}

struct ActiveWalk<'a> {
    _scope: &'a WalkScope,
}

impl<'a> ActiveWalk<'a> {
    fn new(scope: &'a WalkScope) -> Self {
        WALK_SCOPE.store(std::ptr::from_ref(scope).cast_mut(), Ordering::Relaxed);
        Self { _scope: scope }
    }
}

impl Drop for ActiveWalk<'_> {
    fn drop(&mut self) {
        WALK_SCOPE.store(std::ptr::null_mut(), Ordering::Relaxed);
    }
}

fn observe_view(view: View, row: usize, requested: u32, take_all: bool, original: impl FnOnce()) {
    if TRANSFERRING.swap(true, Ordering::Relaxed) {
        NESTED.store(true, Ordering::Relaxed);
        if let Some(action) = Action::identify(view, row, requested, take_all) {
            action.invalidate(Outcome::ScopeChanged);
        }
        original();
        return;
    }
    NESTED.store(false, Ordering::Relaxed);
    let epoch = load_epoch();
    if !take_all {
        // The source side can become visible after the initial build.
        view.expose();
    }
    let pending =
        Action::identify(view, row, requested, take_all).map(|action| (action, action.capture()));
    original();
    if let Some((action, before)) = pending
        && epoch == load_epoch()
        && tracking()
    {
        let units = action.finish(before, NESTED.load(Ordering::Relaxed));
        if units != 0 {
            ROUNDS.fetch_add(units, Ordering::Relaxed);
            let counter = if take_all { &TAKE_ALL_ROWS } else { &TAKES };
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
    TRANSFERRING.store(false, Ordering::Relaxed);
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct View {
    menu: usize,
    owner: usize,
    id: u32,
    base: u32,
    mode: u32,
    is_container: bool,
}

impl View {
    fn read(menu: usize) -> Option<Self> {
        if word(MENU, 0)? as usize != menu {
            return None;
        }
        let menu_fields = read::<0x10>(menu, 0x74)?;
        let owner = at_word(&menu_fields, 0)? as usize;
        let mode = at_word(&menu_fields, 0x0C)?;
        let reference = read::<0x10>(owner, 0)?;
        if !matches!(mode, 1 | 2)
            || !matches!(reference[4], 0x3A..=0x3C)
            || word(PLAYER, 0)? as usize == owner
        {
            return None;
        }
        let id = at_word(&reference, 0x0C)?;
        let base = word(owner, 0x20)?;
        (id != 0 && id >> 24 != 0xFF && registered_form(id) == owner).then_some(Self {
            menu,
            owner,
            id,
            base,
            mode,
            is_container: reference[4] == 0x3A,
        })
    }

    fn source_selected(self) -> bool {
        word(self.menu, 0xF8) == Some((self.menu + SOURCE_LIST) as u32)
    }

    fn source_presented(self) -> bool {
        self.source_selected() && read::<1>(CONTAINER_VISIBLE, 0).is_some_and(|flag| flag[0] != 0)
    }

    fn data(self) -> Option<usize> {
        // SAFETY: The caller checks the gameplay thread. Verify registration
        // again after callbacks before inspecting the owner's extras.
        if registered_form(self.id) != self.owner || word(self.owner, 0x20) != Some(self.base) {
            return None;
        }
        unsafe { existing_data(self.owner) }
    }

    fn key(self, campaign: &Campaign) -> Option<SourceKey> {
        let source = SourceKey::authored(self.id, 0)?;
        if self.is_container {
            campaign.container_key(source)
        } else {
            Some(source)
        }
    }

    fn inventory_generation(self) -> Option<(usize, SourceKey)> {
        let data = self.data()?;
        let key = with_native_opportunity(|campaign| self.key(campaign)).flatten()?;
        Some((data, key))
    }

    fn retire(self) {
        with_native_opportunity(|campaign| {
            if let Some(source) = self.key(campaign) {
                campaign.menus.retire_stock(source);
            }
        });
    }

    fn expose(self) {
        if !self.source_presented() {
            return;
        }
        VIEWS.fetch_add(1, Ordering::Relaxed);
        let epoch = load_epoch();
        let Some((source, seen)) = with_native_opportunity(|campaign| {
            let key = self.key(campaign)?;
            Some((key, campaign.menus.observed(key)))
        })
        .flatten() else {
            Outcome::NoCampaign.record(self.owner, None, None);
            return;
        };
        if seen {
            return;
        }
        if is_protected_reference(self.id) {
            Outcome::Protected.record(self.owner, Some(source), None);
            return;
        }
        let Some(data) = self.data() else {
            Outcome::NoInventory.record(self.owner, Some(source), None);
            return;
        };
        let Some(stock) = MenuStock::read(data) else {
            Outcome::UnsupportedStock.record(self.owner, Some(source), None);
            return;
        };
        let mut offer = Offer::default();
        self.read_offer(data, &stock, source, &mut offer);
        let rows = offer.verified_rows();
        if rows.is_empty() {
            Outcome::NoAmmo.record(self.owner, Some(source), None);
            return;
        }
        if rows.len() > FORM_LIMIT {
            Outcome::OfferLimit.record(self.owner, Some(source), None);
        }
        if epoch != load_epoch()
            || View::read(self.menu) != Some(self)
            || !self.source_presented()
            || self.data() != Some(data)
        {
            Outcome::ScopeChanged.record(0, Some(source), None);
            return;
        }
        if with_native_opportunity(|campaign| {
            self.key(campaign) == Some(source)
                && campaign
                    .menus
                    .expose(source, &rows[..rows.len().min(FORM_LIMIT)])
        }) != Some(true)
        {
            Outcome::OfferUnavailable.record(self.owner, Some(source), None);
            return;
        }
        let counter = if self.is_container {
            &CONTAINERS
        } else {
            &CORPSES
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    fn read_offer(self, data: usize, stock: &MenuStock, source: SourceKey, offer: &mut Offer) {
        // The native walker starts at the embedded tList at ListBox + 4.
        let mut node = self.menu + SOURCE_LIST + 4;
        for _ in 0..MAX_ROWS {
            let Some((item, next)) = menu_link(node) else {
                break;
            };
            if item != 0 {
                if self.read_row(item, data, stock, source, offer).is_none() {
                    Outcome::IncompleteView.record(self.owner, Some(source), None);
                }
            } else if next != 0 {
                break;
            }
            if next == 0 {
                return;
            }
            node = next;
        }
        Outcome::IncompleteView.record(self.owner, Some(source), None);
    }

    fn read_row(
        self,
        item: usize,
        data: usize,
        stock: &MenuStock,
        source: SourceKey,
        offer: &mut Offer,
    ) -> Option<()> {
        let row = read::<12>(word(item, 4)? as usize, 0)?;
        let form = FormAddress(at_word(&row, 8)?);
        if read::<1>(form.0 as usize, 4)?[0] != FORM_AMMO {
            return Some(());
        }
        let id = ammo_id(form)?;
        let candidate = match reference_backed(&row) {
            None => Err(Outcome::IncompleteView),
            Some(true) => Err(Outcome::ReferenceBacked),
            Some(false) if !tile_listed(word(item, 0)? as usize) => Err(Outcome::Filtered),
            Some(false) if is_protected_item(id) => Err(Outcome::Protected),
            Some(false) if ordinary_ammo(form.0 as usize).is_none() => {
                Err(Outcome::UnsupportedStock)
            }
            Some(false) => stock
                .ammo(data, form)
                .and_then(|(remaining, _)| {
                    (remaining != 0 && at_word(&row, 4)? == remaining).then_some(remaining)
                })
                .ok_or(Outcome::AmbiguousStock),
        };
        if let Err(reason) = candidate {
            reason.record(self.owner, Some(source), Some(id));
        }
        if !offer.record(id, candidate.unwrap_or(0)) {
            Outcome::AmbiguousStock.record(self.owner, Some(source), Some(id));
        }
        Some(())
    }
}

fn menu_link(node: usize) -> Option<(usize, usize)> {
    let link = read::<8>(node, 0)?;
    Some((at_word(&link, 0)? as usize, at_word(&link, 4)? as usize))
}

struct Offer {
    rows: [AmmoRow; MAX_ROWS],
    count: usize,
}

impl Default for Offer {
    fn default() -> Self {
        Self {
            rows: [AmmoRow::default(); MAX_ROWS],
            count: 0,
        }
    }
}

impl Offer {
    fn record(&mut self, form: u32, remaining: u32) -> bool {
        if let Some(existing) = self.rows[..self.count]
            .iter_mut()
            .find(|row| row.form == form)
        {
            existing.remaining = 0;
            return false;
        }
        // The list scan admits at most one row per iteration.
        self.rows[self.count] = AmmoRow { form, remaining };
        self.count += 1;
        true
    }

    fn verified_rows(&mut self) -> &[AmmoRow] {
        let mut count = 0;
        for index in 0..self.count {
            let row = self.rows[index];
            if row.remaining != 0 {
                self.rows[count] = row;
                count += 1;
            }
        }
        self.count = count;
        &self.rows[..count]
    }
}

fn ammo_id(form: FormAddress) -> Option<u32> {
    let id = word(form.0 as usize, 0x0C)?;
    (id != 0 && id >> 24 != 0xFF && registered_form(id) == form.0 as usize).then_some(id)
}

fn reference_backed(row: &[u8; 12]) -> Option<bool> {
    let extend = at_word(row, 0)? as usize;
    if extend == 0 {
        return Some(false);
    }
    let extra = word(extend, 0)? as usize;
    Some(has_extra(&read::<0x15>(extra, 8)?, 0x39))
}

fn tile_listed(tile: usize) -> bool {
    if word(tile, 0).is_none_or(|vtable| vtable == 0) {
        return false;
    }
    type FindValue = unsafe extern "thiscall" fn(*mut c_void, u32) -> *const c_void;
    // SAFETY: The live list owns this tile on the gameplay thread. Fallout
    // passes the trait on the stack and returns its Tile::Value in EAX with
    // RET 4. The float accessor would return zero for a missing trait.
    let find = unsafe { std::mem::transmute::<usize, FindValue>(FIND_TILE_VALUE) };
    // The native Take All walker and list navigation use the assigned index.
    // Filtered rows remain in the linked list with a negative index.
    let value = unsafe { find(tile as *mut c_void, TILE_LIST_INDEX) } as usize;
    word(value, 8)
        .map(f32::from_bits)
        .is_some_and(|index| index.is_finite() && index >= 0.0)
}
