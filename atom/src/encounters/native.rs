//! Copy placement and leveled-actor provenance from a live engine reference.
//! All reads are synchronous on the game thread. The roster retains only IDs.

/// Maximum distance from the reference origin that constitutes arrival.
pub(super) const ARRIVAL: f32 = 160.0;

use libnvse::{
    BSExtraData, BaseExtraList, FormType, TESActorBase, TESActorBaseData_kFlags_CreatureImmobile,
    TESActorBaseData_kFlags_CreatureInvulnerable, TESActorBaseData_kFlags_Essential,
    TESActorBaseData_kFlags_PCLevelMult, TESActorBaseData_kFlags_Respawn, TESForm,
    TESForm_kFormFlags_QuestItem, TESLevCharacter, TESLevCreature, TESObjectCELL,
};
use libpsycho::os::windows::winapi::{are_pages_readable, get_current_thread_id};
use std::collections::BTreeSet;
use std::ffi::{CStr, c_char};
use std::sync::atomic::{AtomicU32, Ordering};

use super::Anchor;
use crate::camera::third_person::{Vec3, encounter_ground};

// FNV 1.4.0.525 layouts verified at the engine accessors and leveled roll.
pub(super) const REFERENCE_BASE: usize = 0x20;
const REFERENCE_EXTRAS: usize = 0x44;
pub(super) const ACTOR_STARTING_WORLD_OR_CELL: usize = 0x170;
const EXTRA_STARTING_WORLD_OR_CELL: u8 = 0x49;
const EXTRA_LEVELED_CREATURE: u8 = 0x2e;
const EXTRA_CELL_REGIONS: u8 = 0x04;
const EXTRA_FACTION_CHANGES: usize = 0x5e;
const EXTRA_SCRIPT: usize = 0x0d;
const EXTRA_OWNERSHIP: usize = 0x21;
const EXTRA_ENABLE_PARENT: usize = 0x37;
pub(super) const REFERENCE_PARENT_CELL: usize = 0x40;
pub(super) const REFERENCE_DELETED: u32 = 0x20;
const MARKER_BASES: [usize; 2] = [0x011C_A244, 0x011C_A248];
const CELL_STATE: usize = 0x26;
const WORLD_PERSISTENT_CELL: usize = 0x34;
const CELL_REF_OWNER: usize = 0x80;
const CELL_REF_LOCK: usize = 0x0054_1AC0;
const CELL_REF_UNLOCK: usize = 0x0054_1AE0;
const REFERENCE_POSITION: usize = 0x30;
const REFERENCE_DISABLED: u32 = 0x800;
const REFERENCE_STARTS_DEAD: u32 = 0x0008_0000;
const MAX_CELL_REFS: usize = 65_536;
const TES: usize = 0x011D_EA10;
const LOOKUP_FORM: usize = 0x0048_39C0;
const BASE_LEVEL: usize = 0x0047_DED0;
const PLAYER: usize = 0x011D_EA3C;
const MAKE_PATH_LOCATION: usize = 0x006D_CD70;
const DESTROY_PATH_LOCATION: usize = 0x004F_F7E0;
const NAVMESH_PATH_DISTANCE: usize = 0x006D_5490;
const POSITION_TO_GRID_KEY: usize = 0x0058_7440;
const WORLD_CELL_BY_KEY: usize = 0x0058_7630;
const MAKE_POINT_LOCATION: usize = 0x006D_CEE0;
const RESOLVE_TRIANGLE: usize = 0x006D_D6F0;
const HAS_VALID_TRIANGLE: usize = 0x006D_D6A0;
const WATER_HEIGHT: usize = 0x0054_71E0;
const ACTOR_PROCESS: usize = 0x68;
const PROCESS_LEVEL: usize = 0x28;
const PROCESS_CURRENT_PACKAGE: usize = 0x27C / 4;
const MAKE_PACKAGE: usize = 0x0067_0B90;
const SET_PACKAGE_LOCATION: usize = 0x0067_1D30;
const PUBLISH_PACKAGE: usize = 0x0087_EAC0;
const ACTOR_IN_COMBAT: usize = 0x0049_3BB0;

#[repr(C)]
struct PathLocation([u32; 10]);

/// Check the executable's placement and navigation entries before sampling.
pub(super) fn navigation_available() -> bool {
    [
        (
            0x0046_98A0,
            &[0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xFE, 0xE5, 0xEE, 0x00][..],
        ),
        (
            NAVMESH_PATH_DISTANCE,
            &[0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xB8, 0x4E, 0xF0, 0x00],
        ),
        (
            MAKE_PATH_LOCATION,
            &[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x0C, 0x89, 0x4D, 0xF4, 0x8B],
        ),
        (
            MAKE_POINT_LOCATION,
            &[0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0xFC],
        ),
        (
            RESOLVE_TRIANGLE,
            &[0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xF8, 0x55, 0xF0, 0x00],
        ),
        (
            HAS_VALID_TRIANGLE,
            &[0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0xFC],
        ),
        (
            WATER_HEIGHT,
            &[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x08, 0x89, 0x4D, 0xF8],
        ),
    ]
    .into_iter()
    .all(|(address, bytes)| matches_code(address, bytes))
}

pub(super) fn travel_available() -> bool {
    travel_incompatible_entry().is_none()
}

/// Identify the engine entry that prevents native Travel packages.
pub(super) fn travel_incompatible_entry() -> Option<usize> {
    [
        (
            MAKE_PACKAGE,
            &[0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xA8, 0x07, 0xF0, 0x00][..],
        ),
        (
            SET_PACKAGE_LOCATION,
            &[0x55, 0x8B, 0xEC, 0x6A, 0xFF, 0x68, 0xAB, 0x09, 0xF0, 0x00],
        ),
        (
            PUBLISH_PACKAGE,
            &[0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x18, 0x89, 0x4D, 0xF4, 0x8B],
        ),
        (
            ACTOR_IN_COMBAT,
            &[
                0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0xFC, 0x8A, 0x80, 0x04, 0x01,
                0x00, 0x00,
            ],
        ),
    ]
    .into_iter()
    .find(|&(address, bytes)| !matches_code(address, bytes))
    .map(|(address, _)| address)
}

pub(super) fn matches_code(address: usize, bytes: &[u8]) -> bool {
    let pointer = address as *const u8;
    are_pages_readable(pointer.cast(), bytes.len())
        && unsafe { std::slice::from_raw_parts(pointer, bytes.len()) == bytes }
}

/// Print from the game's console command callback through its native formatter.
pub(super) fn console_print(line: &CStr) -> bool {
    const PRINT: usize = 0x0070_3C00;
    if !matches_code(
        PRINT,
        &[
            0x55, 0x8B, 0xEC, 0x51, 0xE8, 0x07, 0x36, 0xDB, 0xFF, 0x85, 0xC0,
        ],
    ) {
        return false;
    }
    unsafe {
        let print: unsafe extern "C" fn(*const c_char, ...) = std::mem::transmute(PRINT);
        print(c"%s".as_ptr(), line.as_ptr());
    }
    true
}

pub(super) unsafe fn lookup(id: u32) -> *const TESForm {
    let lookup: unsafe extern "C" fn(u32) -> *const TESForm =
        unsafe { std::mem::transmute(LOOKUP_FORM) };
    unsafe { lookup(id) }
}

/// Admit a cell only while it is in the active exterior grid and attached.
/// Query from the gameplay tick and discard all native pointers before return.
pub(super) fn attached(world: u32, id: u32) -> bool {
    unsafe {
        let cell = lookup(id);
        exterior_cell(cell, world).is_some_and(|data| data._base.refID == id)
            && exterior_grid().is_some_and(|grid| grid.contains(&cell))
    }
}

// The exterior grid is owned by TES. Its storage is only borrowed inside
// these synchronous gameplay queries, before any script or placement call.
unsafe fn exterior_grid<'a>() -> Option<&'a [*const TESForm]> {
    unsafe {
        let &tes = checked(TES as *const *const u8)?;
        if tes.is_null() {
            return None;
        }
        let &grid = checked(tes.add(8).cast::<*const u8>())?;
        if grid.is_null() {
            return None;
        }
        let &size = checked(grid.add(0xC).cast::<usize>())?;
        if !(1..=32).contains(&size) {
            return None;
        }
        let &cells = checked(grid.add(0x10).cast::<*const *const TESForm>())?;
        if cells.is_null()
            || !cells.is_aligned()
            || !are_pages_readable(cells.cast(), size * size * size_of::<*const TESForm>())
        {
            return None;
        }
        Some(std::slice::from_raw_parts(cells, size * size))
    }
}

unsafe fn exterior_cell<'a>(cell: *const TESForm, world: u32) -> Option<&'a TESObjectCELL> {
    unsafe {
        if checked(cell)?.typeID as i32 != FormType::kFormType_TESObjectCELL as i32
            || world_of(cell) != Some(world)
            || *cell.cast::<u8>().add(CELL_STATE) != 6
        {
            return None;
        }
        checked(cell.cast::<TESObjectCELL>())
    }
}

/// Copy nearby attached cell IDs in nearest-first order for depth-zero xNVSE
/// scans. The engine's grid key preserves each signed 16-bit coordinate.
pub(super) fn local_cells(world: u32, point: Vec3) -> Option<Vec<u32>> {
    let key = unsafe { grid_key(point) };
    let x = i32::from((key >> 16) as i16);
    let y = i32::from(key as i16);
    let mut local = Vec::new();
    for &cell in unsafe { exterior_grid() }? {
        let Some(cell) = (unsafe { exterior_cell(cell, world) }) else {
            continue;
        };
        let Some(coords) = (unsafe { checked(cell.coords.cast_const()) }) else {
            continue;
        };
        let dx = (i32::from(coords.x as i16) - x).abs();
        let dy = (i32::from(coords.y as i16) - y).abs();
        if dx <= 2 && dy <= 2 {
            local.push((dx * dx + dy * dy, cell._base.refID));
        }
    }
    local.sort_unstable();
    local.dedup();
    (!local.is_empty()).then(|| local.into_iter().map(|(_, id)| id).collect())
}

/// Read the actual cell's worldspace. The xNVSE reference command can report
/// a persistent cell's worldspace in preference to the current parent cell.
pub(super) fn cell_world(cell: u32) -> u32 {
    unsafe { world_of(lookup(cell)) }.unwrap_or(0)
}

#[repr(C)]
struct CellRegionExtra {
    header: BSExtraData,
    list: *const CellRegionList,
}

#[repr(C)]
struct CellRegionList {
    vtable: *const (),
    head: CellRegionNode,
}

#[repr(C)]
struct CellRegionNode {
    region: *const TESForm,
    next: *const CellRegionNode,
}

/// Copy region IDs from the native cell extra. Runtime cells can lack this
/// data, so callers use the result only to rank already-proven world sources.
pub(super) fn cell_regions(world: u32, id: u32) -> Vec<u32> {
    unsafe {
        let pointer = lookup(id);
        if world_of(pointer) != Some(world) {
            return Vec::new();
        }
        let Some(cell) = checked(pointer.cast::<TESObjectCELL>()) else {
            return Vec::new();
        };
        if cell._base.refID != id || cell._base.typeID != FormType::kFormType_TESObjectCELL as u8 {
            return Vec::new();
        }
        let extras = &cell.extraDataList._base;
        if extras.m_presenceBitfield[0] & (1 << EXTRA_CELL_REGIONS) == 0 {
            return Vec::new();
        }
        let mut extra = extras.m_data.cast_const();
        for _ in 0..extras.m_presenceBitfield.len() * 8 {
            let Some(data) = checked(extra) else {
                break;
            };
            if data.type_ == EXTRA_CELL_REGIONS {
                // The FNV region extra stores a TESRegionList at +0x0c.
                // Its BSSimpleList vtable precedes the inline list head.
                if let Some(list) =
                    checked(extra.cast::<CellRegionExtra>()).and_then(|data| checked(data.list))
                {
                    let mut regions = Vec::new();
                    let mut node = &raw const list.head;
                    for _ in 0..64 {
                        let Some(entry) = checked(node) else {
                            break;
                        };
                        if let Some(region) = checked(entry.region)
                            && region.typeID == FormType::kFormType_TESRegion as u8
                        {
                            regions.push(region.refID);
                        }
                        node = entry.next;
                    }
                    return regions;
                }
                break;
            }
            extra = data.next;
        }
    }
    Vec::new()
}

fn persistent_cell(world: u32) -> Option<u32> {
    unsafe {
        let pointer = lookup(world);
        let form = checked(pointer)?;
        if form.typeID != FormType::kFormType_TESWorldSpace as u8 || form.refID != world {
            return None;
        }
        let persistent = *checked(
            pointer
                .cast::<u8>()
                .wrapping_add(WORLD_PERSISTENT_CELL)
                .cast::<*const TESForm>(),
        )?;
        let cell = checked(persistent)?;
        (cell.typeID == FormType::kFormType_TESObjectCELL as u8
            && world_of(persistent) == Some(world)
            && lookup(cell.refID) == persistent)
            .then_some(cell.refID)
    }
}

/// Copy the world's persistent cell and all attached exterior cells.
pub(super) fn roster_cells(world: u32) -> Vec<u32> {
    let persistent = persistent_cell(world);
    let mut cells: Vec<_> = persistent.into_iter().collect();
    if let Some(grid) = unsafe { exterior_grid() } {
        cells.extend(grid.iter().filter_map(|&pointer| {
            let id = unsafe { exterior_cell(pointer, world) }?._base.refID;
            (Some(id) != persistent).then_some(id)
        }));
    }
    cells
}

/// Check whether a previously witnessed source can be inspected in place.
pub(super) fn roster_cell_available(world: u32, cell: u32) -> bool {
    attached(world, cell) || persistent_cell(world) == Some(cell)
}

struct CellReferences(*const TESObjectCELL);

impl Drop for CellReferences {
    fn drop(&mut self) {
        // Native CellRefLockLeave takes the cell in ECX.
        let unlock: unsafe extern "thiscall" fn(*const TESObjectCELL) =
            unsafe { std::mem::transmute(CELL_REF_UNLOCK) };
        unsafe { unlock(self.0) };
    }
}

/// Snapshot actor IDs from Fallout's protected cell list. Return false when
/// a worker owns the lock so the caller can retry without stalling gameplay.
pub(super) fn roster_references(world: u32, cell: u32, out: &mut Vec<u32>) -> bool {
    out.clear();
    walk_cell(world, cell, true, |form, _| {
        if is_authored(form.refID)
            && matches!(i32::from(form.typeID), kind if kind == FormType::kFormType_Character as i32
                || kind == FormType::kFormType_Creature as i32)
        {
            out.push(form.refID);
        }
    })
}

// The visitor may copy stable fields only. No engine calls, scripts, or
// retained pointers while the reference list is locked.
fn walk_cell(
    world: u32,
    cell: u32,
    authored_only: bool,
    mut visit: impl FnMut(&TESForm, *const TESForm),
) -> bool {
    if !matches_code(
        CELL_REF_LOCK,
        &[0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x68],
    ) || !matches_code(
        CELL_REF_UNLOCK,
        &[0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B],
    ) {
        return authored_only;
    }
    unsafe {
        let pointer = lookup(cell);
        if world_of(pointer) != Some(world) {
            return authored_only;
        }
        if !checked(pointer).is_some_and(|form| {
            form.typeID == FormType::kFormType_TESObjectCELL as u8 && form.refID == cell
        }) {
            return authored_only;
        }
        let pointer = pointer.cast::<TESObjectCELL>();
        // Scope the engine lock to the list walk. Form lookups and any
        // gameplay work happen only after it is released.
        let owner_ptr = pointer
            .cast::<u8>()
            .add(CELL_REF_OWNER)
            .cast_mut()
            .cast::<u32>();
        let owner = AtomicU32::from_ptr(owner_ptr);
        if owner
            .compare_exchange(
                0,
                get_current_thread_id(),
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return false;
        }
        // This is the native CAS acquisition step. CellRefLockEnter now
        // takes its same-thread branch and establishes the native depth.
        let lock: unsafe extern "thiscall" fn(*const TESObjectCELL) =
            std::mem::transmute(CELL_REF_LOCK);
        lock(pointer);
        let _guard = CellReferences(pointer);
        let mut node = &raw const (*pointer).objectList.m_listHead;
        for _ in 0..MAX_CELL_REFS {
            let Some(entry) = node.as_ref() else {
                break;
            };
            let reference = entry.data.cast::<TESForm>();
            if let Some(form) = reference.as_ref() {
                visit(form, reference);
            }
            node = entry.next;
        }
        if !node.is_null() {
            return false;
        }
    }
    true
}

/// Qualify an actor while its native reference and source cell still exist.
/// The native original-world check wins if an actor has moved.
pub(super) fn roster_source(world: u32, cell: u32, id: u32) -> Option<(Anchor, EncounterBase)> {
    let reference = unsafe { lookup(id) };
    let form = unsafe { checked(reference) }?;
    if form.refID != id
        || form.flags & (REFERENCE_DELETED | REFERENCE_DISABLED | REFERENCE_STARTS_DEAD) != 0
        || !matches!(
            i32::from(form.typeID),
            kind if kind == FormType::kFormType_Character as i32
                || kind == FormType::kFormType_Creature as i32
        )
    {
        return None;
    }
    let owner = unsafe { lookup(cell) };
    if unsafe { world_of(owner) } != Some(world)
        || unsafe { checked(owner) }?.typeID != FormType::kFormType_TESObjectCELL as u8
    {
        return None;
    }
    let owner_data = unsafe { checked(owner.cast::<TESObjectCELL>()) }?;
    let raw = reference.cast::<u8>();
    let parent = *unsafe {
        checked(
            raw.wrapping_add(REFERENCE_PARENT_CELL)
                .cast::<*const TESForm>(),
        )
    }?;
    let persistent = persistent_cell(world) == Some(cell);
    if if persistent {
        !parent.is_null() && unsafe { world_of(parent) } != Some(world)
    } else {
        parent != owner
    } {
        return None;
    }
    let extras = unsafe { checked(raw.wrapping_add(REFERENCE_EXTRAS).cast::<BaseExtraList>()) }?;
    let has_extra =
        |list: &BaseExtraList, tag: usize| list.m_presenceBitfield[tag / 8] & (1 << (tag % 8)) != 0;
    if [
        EXTRA_SCRIPT,
        EXTRA_OWNERSHIP,
        EXTRA_ENABLE_PARENT,
        EXTRA_FACTION_CHANGES,
    ]
    .into_iter()
    .any(|tag| has_extra(extras, tag))
        || has_extra(&owner_data.extraDataList._base, EXTRA_OWNERSHIP)
    {
        return None;
    }
    // The persistent cell supplies provenance for a reference whose actor
    // process has not recorded a starting world. A recorded origin wins.
    let source = unsafe { encounter_base_from(reference, world, persistent) }.ok()?;
    let point = *unsafe { checked(raw.wrapping_add(REFERENCE_POSITION).cast::<Vec3>()) }?;
    (point.x.is_finite() && point.y.is_finite() && point.z.is_finite()).then_some((
        Anchor {
            id,
            cell,
            world,
            point,
        },
        source,
    ))
}

// ExtraDataType in GameExtraData.h. A reference can be controlled by an
// incoming link even when its own script and outgoing link are absent.
fn protected_links(list: &BaseExtraList) -> bool {
    [
        EXTRA_SCRIPT,
        EXTRA_OWNERSHIP,
        EXTRA_ENABLE_PARENT,
        0x38,
        0x51,
        0x52,
        0x53,
        0x54,
        0x6b,
        0x6f,
        0x88,
    ]
    .into_iter()
    .any(|tag| list.m_presenceBitfield[tag / 8] & (1 << (tag % 8)) != 0)
}

/// A copied observation, never a borrowed engine object.
pub(super) enum Scenery {
    Reserved(Vec3),
    Landmark(Anchor),
}

/// Inspect one attached cell synchronously. The callback copies observations
/// into preallocated storage and must never call the engine while locked.
pub(super) fn scenery(
    world: u32,
    cell: u32,
    mut copy: impl FnMut(Scenery) -> bool,
) -> Option<(i32, i32)> {
    let coords = attached_coordinates(world, cell)?;
    let markers = marker_bases();
    if markers.contains(&0) {
        return None;
    }
    let mut valid = true;
    let scanned = walk_cell(world, cell, false, |form, reference| {
        if !valid || form.flags & REFERENCE_DELETED != 0 {
            return;
        }
        let kind = i32::from(form.typeID);
        if kind != FormType::kFormType_TESObjectREFR as i32 {
            // Disabled actors do not appear in the script sample.
            if form.flags & REFERENCE_DISABLED != 0
                && (kind == FormType::kFormType_Character as i32
                    || kind == FormType::kFormType_Creature as i32)
            {
                // SAFETY: Both actor types inherit TESObjectREFR.
                let point = unsafe {
                    reference
                        .cast::<u8>()
                        .add(REFERENCE_POSITION)
                        .cast::<Vec3>()
                        .read()
                };
                valid = copy(Scenery::Reserved(point));
            }
            return;
        }
        // The engine's cell list owns the live REFR for this entire visit.
        let Some((point, use_kind)) = (unsafe { classify(reference, form, markers) }) else {
            valid = false;
            return;
        };
        valid = match use_kind {
            Use::Protected => copy(Scenery::Reserved(point)),
            Use::Destination => copy(Scenery::Landmark(Anchor {
                id: form.refID,
                point,
                world,
                cell,
            })),
            Use::Other => true,
        };
    });
    (valid && scanned).then_some(coords)
}

/// Convert a finite exterior position using the native cell key.
pub(super) fn coordinates(point: Vec3) -> (i32, i32) {
    // SAFETY: finite points from the exterior sample. Use Fallout's own
    // rounding for negative coordinates, as in local_cells.
    let key = unsafe { grid_key(point) };
    (i32::from((key >> 16) as i16), i32::from(key as i16))
}

fn attached_coordinates(world: u32, cell: u32) -> Option<(i32, i32)> {
    // SAFETY: validate the cell and consume the live coordinates immediately.
    unsafe {
        let data = exterior_cell(lookup(cell), world)?;
        let coords = checked(data.coords.cast_const())?;
        Some((i32::from(coords.x as i16), i32::from(coords.y as i16)))
    }
}

#[derive(PartialEq)]
enum Use {
    Protected,
    Destination,
    Other,
}

/// Recheck a saved or planned destination immediately before issuing Travel.
pub(super) fn independent(target: Anchor) -> bool {
    let markers = marker_bases();
    if markers.contains(&0) || ground_cell(target.world, target.point) != Some(target.cell) {
        return false;
    }
    // SAFETY: gameplay thread, attached cell and live reference verified
    // by anchor_reference; no engine call during classification.
    unsafe {
        let Some(ptr) = anchor_reference(target) else {
            return false;
        };
        let Some(form) = checked(ptr) else {
            return false;
        };
        i32::from(form.typeID) == FormType::kFormType_TESObjectREFR as i32
            && classify(ptr, form, markers).is_some_and(|(pos, kind)| {
                kind == Use::Destination && (pos - target.point).length() <= 32.0
            })
    }
}

// SAFETY: caller holds a live ordinary TESObjectREFR on the game thread.
// GameObjects.h declares the base, transform and inline ExtraDataList.
// Only static objects use TESBoundObject::bounds (GameForms.h +0x24).
unsafe fn classify(
    reference: *const TESForm,
    form: &TESForm,
    markers: [u32; 2],
) -> Option<(Vec3, Use)> {
    let raw = reference.cast::<u8>();
    unsafe {
        let point = raw.add(REFERENCE_POSITION).cast::<Vec3>().read();
        if !point.is_finite() {
            return None;
        }
        let extras = &*raw.add(REFERENCE_EXTRAS).cast::<BaseExtraList>();
        let has = |tag: usize| extras.m_presenceBitfield[tag / 8] & (1 << (tag % 8)) != 0;
        let ptr = raw.add(REFERENCE_BASE).cast::<*const TESForm>().read();
        let Some(base) = ptr.as_ref() else {
            return None;
        };
        let kind = i32::from(base.typeID);
        let usage = if has(0x2b)
            || has(0x2c)
            || has(0x51)
            || has(0x52)
            || has(0x53)
            || has(0x54)
            || has(0x6b)
            || has(0x6f)
            || has(0x88)
            || kind == FormType::kFormType_BGSIdleMarker as i32
            || kind == FormType::kFormType_TESObjectDOOR as i32
            || markers.contains(&base.refID)
        {
            Use::Protected
        } else if kind == FormType::kFormType_TESObjectSTAT as i32
            && is_authored(form.refID)
            && is_authored(base.refID)
            && form.flags & (REFERENCE_DISABLED | TESForm_kFormFlags_QuestItem as u32) == 0
            && base.flags & (REFERENCE_DELETED | TESForm_kFormFlags_QuestItem as u32) == 0
            && !protected_links(extras)
        {
            let scale = raw.add(0x3c).cast::<f32>().read();
            if small_static(ptr, scale) {
                Use::Destination
            } else {
                Use::Other
            }
        } else {
            Use::Other
        };
        Some((point, usage))
    }
}

// SAFETY: the bound object must be a live TESObjectSTAT. A small origin
// offset keeps the native arrival radius outside its scaled bounds.
unsafe fn small_static(base: *const TESForm, scale: f32) -> bool {
    let [x, y, z, u, v, w] =
        unsafe { base.cast::<u8>().add(0x24).cast::<[i16; 6]>().read() }.map(f32::from);
    let radius = Vec3::new(
        x.abs().max(u.abs()),
        y.abs().max(v.abs()),
        z.abs().max(w.abs()),
    )
    .length()
        * scale;
    radius > 0.0 && radius < ARRIVAL
}

/// Read the engine's registered XMarker and XMarkerHeading bases.
fn marker_bases() -> [u32; 2] {
    MARKER_BASES.map(|slot| unsafe {
        let Some(pointer) = checked(slot as *const *const TESForm).copied() else {
            return 0;
        };
        checked(pointer)
            .filter(|form| {
                i32::from(form.typeID) == FormType::kFormType_TESObjectSTAT as i32
                    && is_authored(form.refID)
                    && lookup(form.refID) == pointer
            })
            .map_or(0, |form| form.refID)
    })
}

unsafe fn grid_key(point: Vec3) -> u32 {
    let key: unsafe extern "C" fn(*const Vec3) -> u32 =
        unsafe { std::mem::transmute(POSITION_TO_GRID_KEY) };
    unsafe { key(&point) }
}

unsafe fn anchor_reference(anchor: Anchor) -> Option<*const TESForm> {
    let pointer = unsafe { lookup(anchor.id) };
    let form = unsafe { checked(pointer) }?;
    if form.refID != anchor.id
        || form.flags & REFERENCE_DELETED != 0
        || !matches!(
            i32::from(form.typeID),
            kind if kind == FormType::kFormType_TESObjectREFR as i32
                || kind == FormType::kFormType_Character as i32
                || kind == FormType::kFormType_Creature as i32
        )
    {
        return None;
    }
    let parent = unsafe {
        *checked(
            pointer
                .cast::<u8>()
                .add(REFERENCE_PARENT_CELL)
                .cast::<*const TESForm>(),
        )?
    };
    let parent = unsafe { checked(parent) }?;
    (parent.refID == anchor.cell).then_some(pointer)
}

/// Check native traversal between live anchors in attached exterior cells.
pub(super) fn path(start: Anchor, end: Anchor) -> Option<f32> {
    let chord = (end.point - start.point).length();
    if !(0.0..=10_000.0).contains(&chord)
        || start.world != end.world
        || !attached(start.world, start.cell)
        || !attached(end.world, end.cell)
    {
        return None;
    }
    unsafe {
        let mut from = NavLocation::new(start)?;
        let mut to = NavLocation::new(end)?;
        // The melee VATS caller uses the same loaded-navmesh search without
        // actor avoidance nodes or a caller-owned output path.
        let compute: unsafe extern "C" fn(
            *mut PathLocation,
            *mut PathLocation,
            *const (),
            *mut f32,
            *mut (),
        ) -> bool = std::mem::transmute(NAVMESH_PATH_DISTANCE);
        let mut length = f32::MAX;
        let found = compute(
            &mut from.0,
            &mut to.0,
            std::ptr::null(),
            &mut length,
            std::ptr::null_mut(),
        );
        // A successful single-triangle path can return zero native length.
        (found && (0.0..f32::MAX).contains(&length)).then_some(length.max(chord))
    }
}

struct NavLocation(PathLocation);

impl NavLocation {
    unsafe fn new(anchor: Anchor) -> Option<Self> {
        let mut location = Self(PathLocation([0; 10]));
        unsafe {
            if anchor.id == 0 {
                let cell = lookup(anchor.cell);
                let world = lookup(anchor.world);
                let construct: unsafe extern "thiscall" fn(
                    *mut PathLocation,
                    *const Vec3,
                    *const TESForm,
                    *const TESForm,
                ) -> *mut PathLocation = std::mem::transmute(MAKE_POINT_LOCATION);
                construct(&mut location.0, &anchor.point, cell, world);
            } else {
                let reference = anchor_reference(anchor)?;
                let construct: unsafe extern "thiscall" fn(
                    *mut PathLocation,
                    *const TESForm,
                ) -> *mut PathLocation = std::mem::transmute(MAKE_PATH_LOCATION);
                construct(&mut location.0, reference);
            }
            let resolve: unsafe extern "thiscall" fn(*mut PathLocation, u32) -> u8 =
                std::mem::transmute(RESOLVE_TRIANGLE);
            let valid: unsafe extern "thiscall" fn(*const PathLocation) -> u8 =
                std::mem::transmute(HAS_VALID_TRIANGLE);
            (resolve(&mut location.0, 0) != 0 && valid(&location.0) != 0).then_some(location)
        }
    }
}

impl Drop for NavLocation {
    fn drop(&mut self) {
        if self.0.0[0] != 0 {
            let destroy: unsafe extern "thiscall" fn(*mut PathLocation) =
                unsafe { std::mem::transmute(DESTROY_PATH_LOCATION) };
            unsafe { destroy(&mut self.0) };
        }
    }
}

fn ground_cell(world: u32, point: Vec3) -> Option<u32> {
    if !point.is_finite() {
        return None;
    }
    unsafe {
        let world_ptr = lookup(world);
        let form = checked(world_ptr)?;
        if i32::from(form.typeID) != FormType::kFormType_TESWorldSpace as i32 {
            return None;
        }
        let find: unsafe extern "thiscall" fn(*const TESForm, u32) -> *const TESObjectCELL =
            std::mem::transmute(WORLD_CELL_BY_KEY);
        let cell = checked(find(world_ptr, grid_key(point)))?;
        let id = cell._base.refID;
        if cell.extraDataList._base.m_presenceBitfield[0x21 / 8] & (1 << (0x21 % 8)) != 0
            || !attached(world, id)
        {
            return None;
        }
        Some(id)
    }
}

/// Find a covered-ground candidate independently of authored marker positions.
pub(super) fn ground(world: u32, probe: Vec3) -> Result<Anchor, &'static str> {
    let cell = ground_cell(world, probe).ok_or("ground_cell")?;
    let point = encounter_ground(probe + Vec3::new(0.0, 0.0, 640.0), 1800.0).ok_or("ground_ray")?;
    let anchor = Anchor {
        id: 0,
        cell,
        world,
        point,
    };
    check_ground(anchor)?;
    Ok(anchor)
}

fn check_ground(anchor: Anchor) -> Result<(), &'static str> {
    if ground_cell(anchor.world, anchor.point) != Some(anchor.cell) {
        return Err("ground_cell");
    }
    let water_height: unsafe extern "thiscall" fn(*const TESForm) -> f32 =
        unsafe { std::mem::transmute(WATER_HEIGHT) };
    let height = unsafe { water_height(lookup(anchor.cell)) };
    if !height.is_finite() || anchor.point.z <= height {
        return Err("ground_water");
    }
    let _location = unsafe { NavLocation::new(anchor) }.ok_or("ground_navmesh")?;
    Ok(())
}

/// Recheck a placement point or read the current position of its reference.
pub(super) fn anchor_point(anchor: Anchor) -> Option<Vec3> {
    if anchor.id == 0 {
        check_ground(anchor).ok()?;
        return Some(anchor.point);
    }
    if !attached(anchor.world, anchor.cell) {
        return None;
    }
    let reference = unsafe { anchor_reference(anchor) }?;
    let point = unsafe { checked(reference.cast::<u8>().add(0x30).cast::<[f32; 3]>()) }?;
    point
        .iter()
        .all(|value| value.is_finite())
        .then(|| Vec3::new(point[0], point[1], point[2]))
}

/// Coordinate placement derives its destination cell from XYZ. Validate the
/// current point against that same cell and ownership contract for markers.
pub(super) fn actor_placement_point(anchor: Anchor) -> Option<Vec3> {
    let point = anchor_point(anchor)?;
    if anchor.id == 0 || ground_cell(anchor.world, point) == Some(anchor.cell) {
        Some(point)
    } else {
        None
    }
}

/// Use the concrete actor's bound object dimensions for placement clearance.
pub(super) fn actor_bounds(id: u32) -> Option<(f32, f32)> {
    let pointer = unsafe { lookup(id) };
    let form = unsafe { checked(pointer) }?;
    let kind = i32::from(form.typeID);
    if kind != FormType::kFormType_TESNPC as i32 && kind != FormType::kFormType_TESCreature as i32 {
        return None;
    }
    let data = unsafe { checked(pointer.cast::<TESActorBase>()) }?;
    let [min_x, min_y, min_z, max_x, max_y, max_z] = data._base._base.bounds.map(f32::from);
    let radius = min_x
        .abs()
        .max(max_x.abs())
        .hypot(min_y.abs().max(max_y.abs()))
        .max(40.0);
    let height = (max_z - min_z).max(128.0);
    (radius <= 384.0 && height <= 512.0).then_some((radius, height))
}

/// The calculation used by vanilla GetLevel, applied to the exact base
/// that ATOM can place. The running player must already be available.
pub(super) fn actor_base_level(id: u32) -> Option<f64> {
    let pointer = unsafe { lookup(id) };
    let form = unsafe { checked(pointer) }?;
    if !matches!(i32::from(form.typeID),
        kind if kind == FormType::kFormType_TESNPC as i32 || kind == FormType::kFormType_TESCreature as i32)
    {
        return None;
    }
    effective_level(unsafe { checked(pointer.cast::<TESActorBase>()) }?)
}

fn effective_level(base: &TESActorBase) -> Option<f64> {
    if base.baseData.level <= 0 {
        return None;
    }
    if base.baseData.flags & TESActorBaseData_kFlags_PCLevelMult as u32 == 0 {
        return Some(f64::from(base.baseData.level));
    }
    if !matches_code(
        BASE_LEVEL,
        &[0x55, 0x8b, 0xec, 0x83, 0xec, 0x2c, 0x56, 0x89, 0x4d, 0xec],
    ) {
        return None;
    }
    let player = unsafe { *checked(PLAYER as *const *const TESForm)? };
    let form = unsafe { checked(player) }?;
    if i32::from(form.typeID) != FormType::kFormType_Character as i32 {
        return None;
    }
    // 0x0087F9F0 calls this routine with TESActorBaseData as ECX and
    // forwards AX to the script command. The routine reads the active
    // player's base for scaling and applies the native min/max clamps.
    let level: unsafe extern "thiscall" fn(*const u8) -> u16 =
        unsafe { std::mem::transmute(BASE_LEVEL) };
    let value = unsafe { level((&raw const base.baseData).cast()) };
    (value != 0).then_some(f64::from(value))
}

/// Group visible NPC names and creature models for variety. Faction or pool
/// identity covers unnamed bases. This key never grants allegiance.
pub(super) fn family(base: u32, pool: Option<u32>) -> u64 {
    let fallback = u64::from(pool.unwrap_or(base));
    let pointer = unsafe { lookup(base) };
    let Some(form) = (unsafe { checked(pointer) }) else {
        return fallback;
    };
    let Some(kind) = actor_kind(form.typeID) else {
        return fallback;
    };
    let Some(actor) = (unsafe { checked(pointer.cast::<TESActorBase>()) }) else {
        return fallback;
    };
    if kind == FormType::kFormType_TESNPC {
        if let Some(name) = actor_name(actor).map(<[u8]>::trim_ascii)
            && !name.is_empty()
        {
            return family_hash(name, 3 << 62);
        }
        let entry = &actor.baseData.factionList.m_listHead;
        return unsafe { checked(entry.data) }
            .filter(|data| entry.next.is_null() && data.rank <= i8::MAX as u8)
            .and_then(|data| unsafe {
                checked(data.faction.cast::<TESForm>()).filter(|faction| {
                    faction.typeID == FormType::kFormType_TESFaction as u8
                        && is_authored(faction.refID)
                        && lookup(faction.refID) == data.faction.cast()
                })
            })
            .map_or(fallback, |faction| u64::from(faction.refID));
    }
    let model = &actor.model.nifPath;
    let length = usize::from(model.m_dataLen);
    let path = model.m_data.cast::<u8>();
    if !(1..=255).contains(&length) || !are_pages_readable(path.cast(), length) {
        return fallback;
    }
    let path = unsafe { std::slice::from_raw_parts(path, length) };
    family_hash(path, 1 << 63)
}

fn family_hash(bytes: &[u8], tag: u64) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for &byte in bytes {
        let normalized = if byte == b'/' {
            b'\\'
        } else {
            byte.to_ascii_lowercase()
        };
        hash = (hash ^ u64::from(normalized)).wrapping_mul(0x0100_0000_01B3);
    }
    // Model and name keys occupy separate ranges outside authored FormIDs.
    (hash & 0x3fff_ffff_ffff_ffff) | tag
}

/// Borrow the name while the validated effective actor base is live.
pub(super) fn actor_name(actor: &TESActorBase) -> Option<&[u8]> {
    let name = &actor.fullName.name;
    let length = usize::from(name.m_dataLen);
    let bytes = name.m_data.cast::<u8>();
    if length == 0 || name.m_dataLen > name.m_bufLen || !are_pages_readable(bytes.cast(), length) {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(bytes, length) })
}

/// Check whether two authored bases can share an encounter group. A common
/// pool can supply unaffiliated variants. Across pools require faction proof.
pub(super) fn squad_compatible(left: u32, right: u32, shared_pool: bool) -> bool {
    let Some((left_kind, left)) = authored_actor_base(left) else {
        return false;
    };
    let Some((right_kind, right)) = authored_actor_base(right) else {
        return false;
    };
    left_kind == right_kind
        && left.ai.agression == right.ai.agression
        && (shared_pool
            || (left_kind == FormType::kFormType_TESNPC
                && !left.baseData.factionList.m_listHead.data.is_null()))
        && same_factions(left, right)
}

/// Copy the loaded nearby references flagged by vanilla GetPlayerTeammate.
/// The supplied positions belong to the same synchronous exterior snapshot.
pub(super) fn teammate_points(nearby: impl Iterator<Item = (u32, Vec3)>) -> Option<Vec<Vec3>> {
    // GetPlayerTeammate's evaluator 0x005A4820 checks the actor type and
    // calls 0x00566950, whose entire body reads the byte at Actor +0x18D.
    if !matches_code(
        0x0056_6950,
        &[
            0x55, 0x8B, 0xEC, 0x51, 0x89, 0x4D, 0xFC, 0x8B, 0x45, 0xFC, 0x8A, 0x80, 0x8D, 0x01,
            0x00, 0x00, 0x8B, 0xE5, 0x5D, 0xC3,
        ],
    ) {
        return None;
    }
    let mut points = Vec::new();
    for (id, point) in nearby {
        let pointer = unsafe { lookup(id) };
        let Some(form) = (unsafe { checked(pointer) }) else {
            continue;
        };
        if form.refID != id
            || !matches!(form.typeID, kind if kind == FormType::kFormType_Character as u8
                || kind == FormType::kFormType_Creature as u8)
        {
            continue;
        }
        if *unsafe { checked(pointer.cast::<u8>().wrapping_add(0x18d)) }? != 0 {
            points.push(point);
        }
    }
    Some(points)
}

#[repr(C)]
struct PackageLocation {
    // The native constructor and setter write one byte. The following
    // alignment padding is not part of the location type.
    kind: u8,
    radius: u32,
    target: *const TESForm,
}

// Both actor reference types expose the base process at the same offset.
// Borrow it only for the synchronous game-thread package operation.
fn actor_process(reference: *const TESForm) -> Option<*const u8> {
    let form = unsafe { checked(reference) }?;
    if !matches!(i32::from(form.typeID),
        kind if kind == FormType::kFormType_Character as i32 || kind == FormType::kFormType_Creature as i32)
    {
        return None;
    }
    let slot = reference.cast::<u8>().wrapping_add(ACTOR_PROCESS);
    let process = *unsafe { checked(slot.cast::<*const u8>()) }?;
    (!process.is_null()).then_some(process)
}

/// Check whether the attached actor has a process and whether that process
/// supplies continuous movement samples.
pub(super) fn travel_process(actor: Anchor) -> Option<bool> {
    if !attached(actor.world, actor.cell) {
        return None;
    }
    let reference = unsafe { anchor_reference(actor) }?;
    let process = actor_process(reference)?;
    let level = *unsafe { checked(process.add(PROCESS_LEVEL).cast::<u32>()) }?;
    (level <= 3).then_some(level == 0)
}

/// Publish one native Travel leg on an idle, verified ATOM-owned actor.
/// The engine takes the package on publication. The caller observes activation.
pub(super) fn travel(actor: Anchor, destination: Anchor) -> Result<(), &'static str> {
    if actor.id >> 24 != 0xff
        || destination.id == 0
        || destination.id >> 24 == 0xff
        || actor.world != destination.world
        || !attached(actor.world, actor.cell)
        || !attached(destination.world, destination.cell)
    {
        return Err("endpoint_unavailable");
    }
    let (Some(reference), Some(target)) = (unsafe { anchor_reference(actor) }, unsafe {
        anchor_reference(destination)
    }) else {
        return Err("endpoint_unavailable");
    };
    if actor_process(reference).is_none() {
        return Err("actor_process_unavailable");
    }
    unsafe {
        // The regular created-package publisher clears combat. Recheck the
        // same actor state used by IsInCombat after the route query, before
        // allocating a package or touching the actor's process.
        let in_combat: unsafe extern "thiscall" fn(*const TESForm) -> u8 =
            std::mem::transmute(ACTOR_IN_COMBAT);
        if in_combat(reference) != 0 {
            return Err("combat");
        }
        // The official Travel construction path at 0x00953E00 creates an
        // engine-owned runtime package, independent of all authored forms.
        let allocate: unsafe extern "C" fn(u32) -> *mut u8 = std::mem::transmute(MAKE_PACKAGE);
        let set_location: unsafe extern "thiscall" fn(*mut u8, *const PackageLocation) =
            std::mem::transmute(SET_PACKAGE_LOCATION);
        let publish: unsafe extern "thiscall" fn(*const TESForm, *mut u8, u32, u32) =
            std::mem::transmute(PUBLISH_PACKAGE);
        let package = allocate(6);
        if package.is_null() {
            return Err("package_allocation_failed");
        }
        let location = PackageLocation {
            kind: 0,
            radius: 0,
            target,
        };
        set_location(package, &location);
        // Match the native reference-target Travel constructor: clear
        // Must Reach Location and set Must Complete.
        let flags = package.add(0x1c).cast::<u32>();
        flags.write((flags.read() & !2) | 4);
        // Procedure zero is Travel. Match the native current-package call.
        package.add(0x18).cast::<u32>().write(0);
        publish(reference, package, 0, 1);
        Ok(())
    }
}

/// Observe the temporary Travel package through BaseProcess::GetCurrentPackage.
pub(super) fn traveling_to(actor: Anchor, destination: Anchor) -> bool {
    let (Some(reference), Some(target)) = (unsafe { anchor_reference(actor) }, unsafe {
        anchor_reference(destination)
    }) else {
        return false;
    };
    let Some(process) = actor_process(reference) else {
        return false;
    };
    unsafe {
        let Some(&vtable) = checked(process.cast::<*const usize>()) else {
            return false;
        };
        let Some(&entry) = checked(vtable.wrapping_add(PROCESS_CURRENT_PACKAGE)) else {
            return false;
        };
        if libpsycho::os::windows::memory::validate_memory_access(entry as *mut _).is_err() {
            return false;
        }
        // Fallout's actor wrapper and xNVSE's GetCurrentPackage both dispatch
        // this slot. Read the pointer directly because runtime packages can
        // have FormID zero, which the script command cannot return as a form.
        let current: unsafe extern "thiscall" fn(*const u8) -> *const u8 =
            std::mem::transmute(entry);
        let package = current(process);
        let Some(form) = checked(package.cast::<TESForm>()) else {
            return false;
        };
        if (form.refID != 0 && form.refID >> 24 != 0xff)
            || i32::from(form.typeID) != FormType::kFormType_TESPackage as i32
            || checked(package.wrapping_add(0x20)) != Some(&6)
        {
            return false;
        }
        checked(package.wrapping_add(0x2C).cast::<*const PackageLocation>())
            .and_then(|&location| checked(location))
            .is_some_and(|location| location.kind == 0 && location.target == target)
    }
}

#[repr(C)]
struct StartingLocation {
    header: BSExtraData,
    origin: *const TESForm,
}

#[repr(C)]
struct LeveledActor {
    header: BSExtraData,
    original: *const TESForm,
    selected: *const TESForm,
}

#[derive(Clone, Copy)]
pub(super) enum BaseReuse {
    Reusable,
    NeedsSecondPlacement,
}

#[derive(Clone, Copy)]
pub(super) struct EncounterBase {
    pub id: u32,
    pub reuse: BaseReuse,
    pub list: Option<u32>,
}

/// Checks the local provenance of the exact authored base ATOM can place.
///
/// # Safety
/// The input is the xNVSE-owned TESForm for the current game-loop observation.
/// The checked actor type controls access to the reference and base layouts.
pub(super) unsafe fn encounter_base(
    pointer: *const TESForm,
    world: u32,
) -> Result<EncounterBase, &'static str> {
    unsafe { encounter_base_from(pointer, world, false) }
}

unsafe fn encounter_base_from(
    pointer: *const TESForm,
    world: u32,
    persistent: bool,
) -> Result<EncounterBase, &'static str> {
    let reference = unsafe { pointer.as_ref() }.ok_or("missing_actor_reference")?;
    let expected_type = match i32::from(reference.typeID) {
        kind if kind == FormType::kFormType_Character as i32 => FormType::kFormType_TESNPC,
        kind if kind == FormType::kFormType_Creature as i32 => FormType::kFormType_TESCreature,
        _ => return Err("not_actor_reference"),
    };
    if !is_authored(reference.refID) {
        return Err("runtime_reference");
    }
    // Null extra data and null actor origin are legitimate during streaming.
    let raw = pointer.cast::<u8>();
    let mut selected = None;
    let mut saved_origin = None;
    unsafe {
        let extras = checked(raw.add(REFERENCE_EXTRAS).cast::<BaseExtraList>())
            .ok_or("missing_reference_data")?;
        if protected_links(extras) {
            return Err("controlled_reference");
        }
        let mut node = extras.m_data.cast_const();
        // The presence bitmap bounds distinct extra types. Bound traversal
        // even if a malformed chain repeats a node.
        for _ in 0..extras.m_presenceBitfield.len() * 8 {
            let Some(extra) = checked(node) else {
                break;
            };
            match extra.type_ {
                EXTRA_STARTING_WORLD_OR_CELL => {
                    saved_origin =
                        checked(node.cast::<StartingLocation>()).map(|location| location.origin);
                }
                EXTRA_LEVELED_CREATURE => {
                    selected = checked(node.cast::<LeveledActor>());
                }
                _ => {}
            }
            node = extra.next;
        }
        // The movement path records the pre-move location when needed.
        let origin = saved_origin.filter(|origin| !origin.is_null()).or_else(|| {
            checked(
                raw.add(ACTOR_STARTING_WORLD_OR_CELL)
                    .cast::<*const TESForm>(),
            )
            .copied()
            .filter(|origin| !origin.is_null())
        });
        match origin {
            Some(origin) if world_of(origin) == Some(world) => {}
            Some(_) => return Err("different_starting_world"),
            None if !persistent => return Err("unknown_starting_world"),
            None => {}
        }

        let live = *checked(raw.add(REFERENCE_BASE).cast::<*const TESForm>())
            .ok_or("missing_live_base")?;
        let live_form = checked(live).ok_or("missing_live_base")?;
        if i32::from(live_form.typeID) != expected_type as i32 {
            return Err("invalid_live_base_type");
        }
        let is_leveled = !is_authored(live_form.refID);
        let mut list = None;
        let base_pointer = if !is_leveled {
            live
        } else {
            let leveled = selected.ok_or("unresolved_runtime_base")?;
            let original = checked(leveled.original).ok_or("missing_leveled_template")?;
            if !is_authored(original.refID)
                || original.typeID != live_form.typeID
                || lookup(original.refID) != leveled.original
            {
                return Err("invalid_leveled_template");
            }
            let original = checked(leveled.original.cast::<TESActorBase>())
                .ok_or("missing_actor_base_data")?;
            let template = original.baseData.templateActor.cast_const();
            let list_type = if expected_type == FormType::kFormType_TESNPC {
                FormType::kFormType_TESLevCharacter
            } else {
                FormType::kFormType_TESLevCreature
            };
            if let Some(template_form) = checked(template)
                && i32::from(template_form.typeID) == list_type as i32
                && is_authored(template_form.refID)
                && lookup(template_form.refID) == template
            {
                list = Some(template_form.refID);
            }
            leveled.selected
        };
        let base = checked(base_pointer).ok_or("missing_leveled_selection")?;
        if i32::from(base.typeID) != expected_type as i32 {
            return Err("no_concrete_actor_base");
        }
        // The verified starting world and the engine's exact concrete
        // selection establish locality. FormID load-order bytes identify
        // record sources, including dependencies used by local placements.
        if !is_authored(base.refID) || lookup(base.refID) != base_pointer {
            return Err("unresolved_authored_base");
        }

        let base_data =
            checked(base_pointer.cast::<TESActorBase>()).ok_or("missing_actor_base_data")?;
        let flags = base_data.baseData.flags;
        if protected_actor_base(base, base_data, expected_type) {
            return Err("protected_base");
        }
        // Persistence belongs to the authored reference. PlaceAtMe creates
        // a separate reference from the base, so persistence says nothing
        // about whether the base was authored for repeated use.
        let reuse = if expected_type != FormType::kFormType_TESNPC
            || is_leveled
            || flags & TESActorBaseData_kFlags_Respawn as u32 != 0
        {
            BaseReuse::Reusable
        } else {
            BaseReuse::NeedsSecondPlacement
        };
        Ok(EncounterBase {
            id: base.refID,
            reuse,
            list,
        })
    }
}

fn protected_actor_base(form: &TESForm, base: &TESActorBase, kind: FormType) -> bool {
    form.flags & (TESForm_kFormFlags_QuestItem as u32 | REFERENCE_DELETED) != 0
        || base.baseData.flags & TESActorBaseData_kFlags_Essential as u32 != 0
        || !base.scriptable.script.is_null()
        || protected_creature(kind, base.baseData.flags)
}

/// Recheck an authored base learned from a qualifying actor before its cell
/// detached. The observed cell must still belong to the recorded world.
pub(super) fn cached_actor_base(id: u32, world: u32, cell: u32) -> bool {
    world != 0 && cell_world(cell) == world && authored_actor_base(id).is_some()
}

fn actor_kind(kind: u8) -> Option<FormType> {
    match kind {
        kind if kind == FormType::kFormType_TESNPC as u8 => Some(FormType::kFormType_TESNPC),
        kind if kind == FormType::kFormType_TESCreature as u8 => {
            Some(FormType::kFormType_TESCreature)
        }
        _ => None,
    }
}

// Callers consume this view synchronously on the game thread.
fn authored_actor_base(id: u32) -> Option<(FormType, &'static TESActorBase)> {
    if !is_authored(id) {
        return None;
    }
    let pointer = unsafe { lookup(id) };
    let form = unsafe { checked(pointer) }.filter(|form| form.refID == id)?;
    let kind = actor_kind(form.typeID)?;
    let base = unsafe { checked(pointer.cast::<TESActorBase>()) }?;
    if protected_actor_base(form, base, kind) || !resolved_actor_template(base, kind) {
        return None;
    }
    Some((kind, base))
}

/// Require a real creature record for territorial behavior.
pub(super) fn creature(id: u32) -> bool {
    authored_actor_base(id).is_some_and(|(kind, _)| kind == FormType::kFormType_TESCreature)
}

/// Prequalify a reusable authored base. Confirm actual allegiance on the live
/// placed actor, where faction rank changes and combat reaction are available.
pub(super) fn authored_source(
    id: u32,
    repeated: bool,
    from_list: bool,
) -> Option<(f64, [bool; 2])> {
    let (kind, base) = authored_actor_base(id)?;
    let npc = kind == FormType::kFormType_TESNPC;
    if npc
        && !from_list
        && !repeated
        && base.baseData.flags & TESActorBaseData_kFlags_Respawn as u32 == 0
    {
        return None;
    }
    // Aggressive NPCs may still be allies or peacefully neutral. Both
    // provisional lanes require Fallout's actual reaction before commit.
    let aggression = base.ai.agression;
    Some((
        effective_level(base)?,
        [aggression > 0, npc && aggression < 3],
    ))
}

/// Resolve the effective actor-list root for an authored placement.
pub(super) fn authored_pool(id: u32) -> Option<u32> {
    let pointer = unsafe { lookup(id) };
    let form = unsafe { checked(pointer) }.filter(|form| form.refID == id)?;
    if list_actor_kind(form.typeID).is_some() && form.flags & REFERENCE_DELETED == 0 {
        return Some(id);
    }
    let kind = actor_kind(form.typeID)?;
    let base = unsafe { checked(pointer.cast::<TESActorBase>()) }?;
    // Use Factions and Use AI Data. Without both the template owner's
    // reaction can differ from a standalone copy of the leveled donor.
    const REACTION_FIELDS: u16 = (1 << 2) | (1 << 4);
    if protected_actor_base(form, base, kind)
        || !base.baseData.deathItem.is_null()
        || base.baseData.templateFlags & REACTION_FIELDS != REACTION_FIELDS
    {
        return None;
    }
    let pointer = base.baseData.templateActor.cast_const();
    let list = unsafe { checked(pointer) }?;
    (list_actor_kind(list.typeID) == Some(kind)
        && is_authored(list.refID)
        && list.flags & REFERENCE_DELETED == 0
        && unsafe { lookup(list.refID) } == pointer)
        .then_some(list.refID)
}

fn list_actor_kind(kind: u8) -> Option<FormType> {
    match kind {
        kind if kind == FormType::kFormType_TESLevCharacter as u8 => {
            Some(FormType::kFormType_TESNPC)
        }
        kind if kind == FormType::kFormType_TESLevCreature as u8 => {
            Some(FormType::kFormType_TESCreature)
        }
        _ => None,
    }
}

/// Peaceful neutrality requires a native NPC without territorial aggro.
pub(super) fn allows_neutral(id: u32) -> bool {
    unsafe {
        let pointer = lookup(id);
        if !checked(pointer).is_some_and(|form| form.typeID == FormType::kFormType_Character as u8)
        {
            return false;
        }
        let Some(&base) = checked(
            pointer
                .cast::<u8>()
                .add(REFERENCE_BASE)
                .cast::<*const TESForm>(),
        ) else {
            return false;
        };
        checked(base).is_some_and(|form| form.typeID == FormType::kFormType_TESNPC as u8)
            && checked(base.cast::<TESActorBase>())
                .is_some_and(|actor| actor.ai.aggroRadiusBehavior == 0)
    }
}

/// Copy concrete variants of a locally witnessed native leveled-list tree.
/// Variants must have the witness's effective faction ranks and aggression.
pub(super) fn pool_variants(
    reference_id: u32,
    source: EncounterBase,
    world: u32,
) -> Vec<(u32, f64)> {
    let Some(list_id) = source.list else {
        return Vec::new();
    };
    // The same synchronous scan qualified this authored witness. Re-read its
    // origin and list before expanding the current effective form graph.
    unsafe {
        let reference = lookup(reference_id);
        let Ok(current) = encounter_base(reference, world) else {
            return Vec::new();
        };
        if current.id != source.id || current.list != source.list {
            return Vec::new();
        }
        let Some(extras) = checked(
            reference
                .cast::<u8>()
                .add(REFERENCE_EXTRAS)
                .cast::<BaseExtraList>(),
        ) else {
            return Vec::new();
        };
        if extras.m_presenceBitfield[EXTRA_FACTION_CHANGES / 8] & (1 << (EXTRA_FACTION_CHANGES % 8))
            != 0
        {
            return Vec::new();
        }
        let Some(live) = checked(
            reference
                .cast::<u8>()
                .add(REFERENCE_BASE)
                .cast::<*const TESForm>(),
        )
        .and_then(|pointer| checked(pointer.cast::<TESActorBase>())) else {
            return Vec::new();
        };
        let entries = authored_pool_entries(list_id);
        if !entries.contains(&source.id) {
            return Vec::new();
        }
        entries
            .into_iter()
            .filter(|&id| id != source.id)
            .filter_map(|id| {
                let (_, base) = authored_actor_base(id)?;
                if !base.baseData.deathItem.is_null()
                    || base.ai.agression != live.ai.agression
                    || !same_factions(live, base)
                {
                    return None;
                }
                Some((id, effective_level(base)?))
            })
            .collect()
    }
}

/// Walk the current effective list, yielding only distinct concrete base IDs.
pub(super) fn authored_pool_entries(list_id: u32) -> Vec<u32> {
    // Loaded forms and list nodes are borrowed for this game-thread walk only.
    unsafe {
        let pointer = lookup(list_id);
        let Some(template) = checked(pointer) else {
            return Vec::new();
        };
        let list_type = template.typeID;
        let Some(actor_type) = list_actor_kind(list_type) else {
            return Vec::new();
        };
        let list_head = |pointer: *const TESForm| {
            if actor_type == FormType::kFormType_TESNPC {
                checked(pointer.cast::<TESLevCharacter>())
                    .map(|list| &raw const list.list.datas.m_listHead)
            } else {
                checked(pointer.cast::<TESLevCreature>())
                    .map(|list| &raw const list.list.datas.m_listHead)
            }
        };
        let Some(head) = list_head(pointer) else {
            return Vec::new();
        };
        let mut lists = vec![head];
        let mut list_index = 0;
        let mut node = head;
        let mut variants = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut seen_lists = BTreeSet::from([list_id]);
        loop {
            if node.is_null() {
                list_index += 1;
                let Some(&head) = lists.get(list_index) else {
                    break;
                };
                node = head;
                continue;
            };
            if visited.len() == 16_384 || !visited.insert(node as usize) {
                return Vec::new();
            }
            let Some(entry) = checked(node) else {
                return Vec::new();
            };
            node = entry.next;
            let Some(candidate) = checked(entry.data)
                .filter(|data| data.count > 0)
                .map(|data| data.refr.cast::<TESForm>())
            else {
                continue;
            };
            let Some(form) = checked(candidate) else {
                continue;
            };
            let id = form.refID;
            if !is_authored(id) || lookup(id) != candidate || form.flags & REFERENCE_DELETED != 0 {
                continue;
            }
            if form.typeID == list_type {
                if seen_lists.insert(id)
                    && let Some(head) = list_head(candidate)
                {
                    lists.push(head);
                }
            } else if form.typeID == actor_type as u8 {
                variants.insert(id);
            }
        }
        variants.into_iter().collect()
    }
}

/// The actor data sections copied during native template resolution.
pub(super) const ACTOR_TEMPLATE_FIELDS: u16 = 0x03ff;
/// Bit 15 is set by the native NPC and creature template resolvers.
pub(super) const ACTOR_TEMPLATE_RESOLVED: u16 = 0x8000;

/// Admit already materialized actor data through verified concrete templates.
/// A leveled list still requires a native selection and cannot serve as a donor.
pub(super) fn resolved_actor_template(mut base: &TESActorBase, kind: FormType) -> bool {
    for _ in 0..16 {
        let flags = base.baseData.templateFlags;
        let inherits = flags & ACTOR_TEMPLATE_FIELDS != 0;
        let template = base.baseData.templateActor.cast_const();
        if template.is_null() {
            return !inherits;
        }
        if inherits && flags & ACTOR_TEMPLATE_RESOLVED == 0 {
            return false;
        }
        let Some(form) = (unsafe { checked(template) }) else {
            return false;
        };
        if form.typeID != kind as u8
            || !is_authored(form.refID)
            || unsafe { lookup(form.refID) } != template
        {
            return false;
        }
        let Some(donor) = (unsafe { checked(template.cast::<TESActorBase>()) }) else {
            return false;
        };
        base = donor;
    }
    false
}

/// Recheck the current starting-world and exact base evidence of a witness.
pub(super) fn witness_base(id: u32, world: u32) -> Option<u32> {
    unsafe { encounter_base(lookup(id), world) }
        .ok()
        .map(|source| source.id)
}

pub(super) fn protected_creature(kind: FormType, flags: u32) -> bool {
    kind == FormType::kFormType_TESCreature
        && flags
            & (TESActorBaseData_kFlags_CreatureImmobile as u32
                | TESActorBaseData_kFlags_CreatureInvulnerable as u32)
            != 0
}

fn same_factions(left: &TESActorBase, right: &TESActorBase) -> bool {
    let mut left_node = &raw const left.baseData.factionList.m_listHead;
    let mut right_node = &raw const right.baseData.factionList.m_listHead;
    // Read the same bounded rank sequence on both effective actor bases.
    for _ in 0..16 {
        match (unsafe { checked(left_node) }, unsafe {
            checked(right_node)
        }) {
            (Some(left_entry), Some(right_entry)) => {
                match (unsafe { checked(left_entry.data) }, unsafe {
                    checked(right_entry.data)
                }) {
                    (Some(a), Some(b))
                        if !a.faction.is_null() && a.faction == b.faction && a.rank == b.rank => {}
                    (None, None) if left_entry.data.is_null() && right_entry.data.is_null() => {
                        return left.ai.agression >= 2
                            && left_entry.next.is_null()
                            && right_entry.next.is_null();
                    }
                    _ => return false,
                }
                left_node = left_entry.next;
                right_node = right_entry.next;
            }
            (None, None) => return left_node.is_null() && right_node.is_null(),
            _ => return false,
        }
    }
    false
}

pub(super) fn is_authored(id: u32) -> bool {
    id != 0 && id >> 24 != 0xff
}

// A starting cell with no world is an interior and cannot establish origin.
pub(super) unsafe fn world_of(pointer: *const TESForm) -> Option<u32> {
    let origin = unsafe { checked(pointer) }?;
    let kind = i32::from(origin.typeID);
    if kind == FormType::kFormType_TESWorldSpace as i32 {
        return Some(origin.refID);
    }
    if kind != FormType::kFormType_TESObjectCELL as i32 {
        return None;
    }
    let cell = unsafe { checked(pointer.cast::<TESObjectCELL>()) }?;
    let world = unsafe { checked(cell.worldSpace.cast::<TESForm>()) }?;
    (i32::from(world.typeID) == FormType::kFormType_TESWorldSpace as i32).then_some(world.refID)
}

/// Borrow an engine-owned value after checking alignment and page protections.
///
/// # Safety
/// The caller supplies a pointer with the native type and keeps the engine
/// owner alive and the value stable for the returned borrow.
pub(super) unsafe fn checked<'a, T>(pointer: *const T) -> Option<&'a T> {
    if !pointer.is_aligned() || !are_pages_readable(pointer.cast(), size_of::<T>()) {
        return None;
    }
    unsafe { pointer.as_ref() }
}
