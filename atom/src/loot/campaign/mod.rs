//! Durable loot state shared by the loot adapters and the xNVSE co-save.
//!
//! A saved source is a write-once marker. The engine's main save owns the
//! corresponding inventory effects. Restoring the marker must never apply
//! effects or infer an identity from an unresolved native reference.

use std::cell::Cell;
use std::hash::{BuildHasher, RandomState};
use std::num::{NonZeroU16, NonZeroU32};

pub(super) mod menu_history;

use super::generation::RefillGenerations;
use super::manager::MAX_GENERATED_ROWS;
use super::owners::{self, Remap, SavedOwners, active_files};
use super::receipt::EmptyRoots;
use super::{Director, Exposure, LootManager, ScavengeCategory, SourceKey, wire::Reader};
use menu_history::MenuHistory;

/// One save timeline's source ledger and optional adaptive history.
pub struct Campaign {
    manager: LootManager,
    director: Option<Director>,
    native_generation_only: bool,
    pub(super) empty_roots: EmptyRoots,
    refills: RefillGenerations,
    pub(super) menus: MenuHistory,
}

impl Campaign {
    pub(super) fn fresh(native_generation_only: bool) -> Option<Self> {
        // Use Rust's collection entropy. FNV's random stream is independent.
        let seed = RandomState::new().hash_one(());
        let manager = LootManager::new(
            seed,
            NonZeroU16::MAX,
            NonZeroU32::new(MAX_GENERATED_ROWS as u32)?,
            NonZeroU32::MIN,
        )
        .ok()?;
        Some(Self {
            native_generation_only,
            ..Self::new(manager, None)
        })
    }

    /// Create a timeline at a verified fresh campaign boundary.
    pub fn new(manager: LootManager, director: Option<Director>) -> Self {
        Self {
            manager,
            director,
            native_generation_only: false,
            empty_roots: EmptyRoots::default(),
            refills: RefillGenerations::default(),
            menus: MenuHistory::default(),
        }
    }

    /// Borrow the planner and adaptive history during one copied-data operation.
    pub fn state(&mut self) -> (&mut LootManager, Option<&mut Director>) {
        (&mut self.manager, self.director.as_mut())
    }

    /// Use the current generation of a verified container.
    pub(super) fn container_key(&self, initial: SourceKey) -> Option<SourceKey> {
        self.refills.key(initial)
    }

    /// A full rebuild invalidates receipts from the previous stock.
    pub(super) fn refilled(&mut self, source: SourceKey) -> bool {
        let reference = source.reference();
        self.empty_roots.forget_container(reference);
        let old = self.refills.key(source);
        let advanced = self.refills.advance(reference);
        if let Some(old) = old {
            if self.refills.matches_recorded(old) {
                self.menus.retire_stock(old);
            } else {
                self.menus.refilled(old);
            }
        }
        advanced
    }

    /// Drop attribution of units that may have moved while tracking was off.
    pub(super) fn retire_menu_stock(&mut self) {
        self.menus.retire_all_stock();
    }

    /// Retire protected stock without permitting a second menu offer.
    pub(super) fn retire_container_receipts(&mut self, source: SourceKey) {
        self.empty_roots.forget_container(source.reference());
        if let Some(key) = self.refills.key(source) {
            self.menus.retire_stock(key);
        }
    }

    /// Credit an independent, confirmed pickup of an authored ammo stack.
    ///
    /// The native observer proves the entire offer went into the player's
    /// inventory. The campaign ledger outlives the adaptive window.
    pub(super) fn acquired_loose_ammo(&mut self, source: SourceKey, units: u32) -> Option<i16> {
        if units == 0 || !self.manager.close(source) {
            return None;
        }
        if self.director.is_none() {
            self.director = Director::for_ammo_pickups();
        }
        let director = self.director.as_mut()?;
        let category = ScavengeCategory::Ammo;
        let exposure = Exposure {
            source,
            offered: units,
        };
        if !director.expose(category, exposure) || !director.acquired_total(category, source, units)
        {
            return None;
        }
        Some(director.ammo_bias())
    }

    /// Current xNVSE LOOT record version.
    pub const VERSION: u32 = 7;

    /// Largest encoded record possible with the bounded ledger and history.
    pub const MAX_BYTES: usize = LootManager::MAX_WIRE_BYTES
        + 2
        + Director::MAX_WIRE_BYTES
        + EmptyRoots::MAX_BYTES
        + RefillGenerations::MAX_BYTES
        + MenuHistory::MAX_BYTES
        + SavedOwners::MAX_BYTES
        + 1;

    /// Whether this co-save version has a supported loot layout.
    pub const fn supports_version(version: u32) -> bool {
        matches!(version, 1..=Self::VERSION)
    }

    /// Whether the timeline lacks pre-adoption exposure history.
    pub const fn requires_native_generation(&self) -> bool {
        self.native_generation_only
    }

    /// Encode deterministic bytes for the co-save record.
    pub fn save(&self) -> Vec<u8> {
        self.save_with_files(active_files())
    }

    fn save_with_files(&self, files: &[Vec<u8>]) -> Vec<u8> {
        let mut output = Vec::new();
        SavedOwners::save(&mut output, files);
        output.push(u8::from(self.native_generation_only));
        self.manager.save(&mut output);
        output.push(u8::from(self.director.is_some()));
        if let Some(director) = &self.director {
            director.save(&mut output);
        }
        self.empty_roots.save(&mut output);
        self.refills.save(&mut output);
        self.menus.save(&mut output);
        output.push(u8::from(self.refills.has_untracked_refills()));
        output
    }

    /// Stage a record from the load stream using xNVSE's FormID remapper.
    ///
    /// A verified removed owner affects only its entries. Malformed data or
    /// an unresolved live identity rejects the record.
    pub fn load(version: u32, data: &[u8], resolve: impl Fn(u32) -> Option<u32>) -> Option<Self> {
        Self::load_with_files(version, data, active_files(), resolve)
    }

    fn load_with_files(
        version: u32,
        data: &[u8],
        active_files: &[Vec<u8>],
        resolve: impl Fn(u32) -> Option<u32>,
    ) -> Option<Self> {
        if !Self::supports_version(version) || data.len() > Self::MAX_BYTES {
            return None;
        }
        let mut reader = Reader(data);
        let saved_owners = if version >= 4 {
            Some(SavedOwners::load(&mut reader, active_files)?)
        } else {
            None
        };
        let removed = Cell::new(false);
        let remap = |id| {
            let native = resolve(id);
            let result = saved_owners.as_ref().map_or_else(
                || owners::legacy(native),
                |owners| owners.resolve(id, native),
            );
            if matches!(result, Remap::Removed) {
                removed.set(true);
            }
            result
        };
        let native_generation_only = if version == 1 {
            false
        } else {
            match reader.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            }
        };
        let manager = LootManager::load(&mut reader, &remap)?;
        let director = match reader.u8()? {
            0 => None,
            1 => Some(Director::load(&mut reader, &remap)?),
            _ => return None,
        };
        let (empty_roots, legacy_receipts) = if version >= 3 {
            EmptyRoots::load(&mut reader, &remap, version >= 5)?
        } else {
            (EmptyRoots::default(), 0)
        };
        let mut refills = if version >= 4 {
            RefillGenerations::load(&mut reader, &remap)?
        } else {
            RefillGenerations::default()
        };
        let menus = if version >= 6 {
            MenuHistory::load(&mut reader, &remap, |key| refills.matches_recorded(key))?
        } else {
            MenuHistory::default()
        };
        if version >= 7 {
            match reader.u8()? {
                0 => {}
                1 => refills.mark_untracked(),
                _ => return None,
            }
        }
        if !reader.0.is_empty() {
            return None;
        }
        if removed.get() {
            log::info!(target: "LOOT", "Restored loot history for active plugins. Dropped entries owned by removed plugins.");
        }
        if legacy_receipts != 0 {
            log::info!(target: "LOOT", "Skipped {legacy_receipts} older empty-roll records without verified recipes. Fallout may generate those rolls again.");
        }
        Some(Self {
            manager,
            director,
            native_generation_only,
            empty_roots,
            refills,
            menus,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use super::Campaign;
    use super::menu_history::AmmoRow;
    use crate::loot::SourceKey;
    use crate::loot::receipt::{EmptyRoot, RootIdentity};

    fn nipton_receipt() -> EmptyRoot {
        EmptyRoot {
            identity: RootIdentity {
                reference: 0x0015_1F96,
                base: 0x0015_38C3,
                list: 0x0002_FE7A,
                ordinal: 0,
                count: 1,
            },
            recipe: NonZeroU64::MIN,
        }
    }

    #[test]
    fn legacy_empty_receipt_cannot_suppress_an_unverified_recipe() {
        // One receipt from the December 9 TTW v3 quicksave, with the
        // receipt count adjusted to this record. The old layout has
        // the root identities and count but no recipe evidence.
        let data = [
            1, 0xf0, 0xf0, 0x69, 0x18, 0x5c, 0xfe, 0x3c, 0xe1, 0xff, 0xff, 0, 1, 0, 0, 1, 0, 0, 0,
            0, 0, 0, 1, 0, 0x35, 0xd5, 0x02, 0x06, 0x0d, 0x70, 0x02, 0x06, 0x1c, 0x05, 0x0c, 0x06,
            0x02, 0, 0, 0, 1, 0,
        ];
        let campaign = Campaign::load(3, &data, Some).unwrap();
        assert!(campaign.requires_native_generation());
        assert!(campaign.empty_roots.is_empty());
    }

    #[test]
    fn legacy_adoption_keeps_its_generation_restriction_across_saves() {
        let adopted = Campaign::fresh(true).unwrap();
        let bytes = adopted.save();
        let restored = Campaign::load(Campaign::VERSION, &bytes, Some).unwrap();
        assert!(restored.requires_native_generation());
        assert_eq!(bytes, restored.save());
    }

    #[test]
    fn confirmed_ammo_pickups_warm_up_and_survive_reload_without_repeat_credit() {
        let mut campaign = Campaign::fresh(true).unwrap();
        // Two boxes in Nipton Town Hall and four in Vault 3. These are
        // authored stack counts from FalloutNV.esm.
        for (reference, count) in [
            (0x0013_A196, 16),
            (0x0013_A197, 16),
            (0x000F_90B1, 24),
            (0x000F_90B2, 24),
            (0x000F_90B3, 24),
            (0x000F_90B4, 24),
        ] {
            let pickup = SourceKey::loose_pickup(reference).unwrap();
            assert_eq!(campaign.acquired_loose_ammo(pickup, count), Some(0));
        }
        let first_cell = SourceKey::loose_pickup(0x000E_9AE5).unwrap();
        assert_eq!(campaign.acquired_loose_ammo(first_cell, 1), Some(100));

        let bytes = campaign.save();
        let mut restored = Campaign::load(Campaign::VERSION, &bytes, Some).unwrap();
        assert_eq!(restored.acquired_loose_ammo(first_cell, 1), None);
        let next_cell = SourceKey::loose_pickup(0x000E_9AE6).unwrap();
        assert_eq!(restored.acquired_loose_ammo(next_cell, 1), Some(200));
        assert!(
            restored
                .state()
                .0
                .close(SourceKey::authored(0x000E_9AE5, 0).unwrap())
        );
    }

    #[test]
    fn menu_partial_takes_survive_reload_and_deposits_invalidate_original_stock() {
        // FalloutNV.esm places six 40mm grenades in the Nipton House 8 safe.
        let safe = SourceKey::authored(0x0013_9523, 0).unwrap();
        let ammo = 0x0007_EA26;
        let offer = [AmmoRow {
            form: ammo,
            remaining: 6,
        }];
        let mut campaign = Campaign::fresh(true).unwrap();
        assert!(campaign.menus.expose(safe, &offer));
        assert_eq!(campaign.menus.transfer(safe, ammo, 6, 4, 2), 2);

        let save = campaign.save();
        let mut loaded = Campaign::load(Campaign::VERSION, &save, Some).unwrap();
        assert!(!loaded.menus.expose(safe, &offer));
        assert_eq!(loaded.menus.transfer(safe, ammo, 4, 0, 4), 4);
        assert_eq!(loaded.menus.transfer(safe, ammo, 4, 0, 4), 0);
        assert!(loaded.refilled(safe));
        let refilled = loaded.container_key(safe).unwrap();
        assert!(loaded.menus.expose(refilled, &offer));
        let mut loaded = Campaign::load(Campaign::VERSION, &loaded.save(), Some).unwrap();
        assert!(!loaded.menus.expose(refilled, &offer));
        assert_eq!(loaded.menus.transfer(refilled, ammo, 6, 4, 2), 2);

        let mut deposited = Campaign::load(Campaign::VERSION, &save, Some).unwrap();
        deposited.menus.invalidate(safe, ammo);
        let mut loaded = Campaign::load(Campaign::VERSION, &deposited.save(), Some).unwrap();
        assert!(!loaded.menus.expose(safe, &offer));
        assert_eq!(loaded.menus.transfer(safe, ammo, 4, 0, 4), 0);
    }

    #[test]
    fn menu_cosave_rejects_impossible_stock_and_refill_generation() {
        let safe = SourceKey::authored(0x0013_9523, 0).unwrap();
        let mut campaign = Campaign::fresh(true).unwrap();
        assert!(campaign.menus.expose(
            safe,
            &[AmmoRow {
                form: 0x0007_EA26,
                remaining: 6,
            }],
        ));
        let save = campaign.save();
        assert!(Campaign::load(Campaign::VERSION, &save, Some).is_some());

        let mut corrupted = save.clone();
        let end = corrupted.len() - 1;
        let count = end - size_of::<u32>();
        corrupted[count..end].copy_from_slice(&u32::from(i16::MAX as u16 + 1).to_le_bytes());
        assert!(Campaign::load(Campaign::VERSION, &corrupted, Some).is_none());

        let mut corrupted = save;
        // The key's generation word precedes the row length, form and count.
        let generation = end - (3 * size_of::<u32>() + 1);
        corrupted[generation..generation + size_of::<u32>()].copy_from_slice(&1u32.to_le_bytes());
        assert!(Campaign::load(Campaign::VERSION, &corrupted, Some).is_none());
    }

    #[test]
    fn save_keeps_untracked_refill_generations_closed() {
        // Distinct authored fixtures used by the live reset checks.
        let established = SourceKey::authored(0x000E_A44B, 0).unwrap();
        let untracked = SourceKey::authored(0x0016_3421, 0).unwrap();
        let mut campaign = Campaign::fresh(true).unwrap();
        assert!(campaign.refilled(established));
        // This is the persistent state after a generation cannot be recorded.
        campaign.refills.mark_untracked();
        assert!(campaign.container_key(untracked).is_none());
        let loaded = Campaign::load(Campaign::VERSION, &campaign.save(), Some).unwrap();
        assert_eq!(
            loaded.container_key(established),
            campaign.container_key(established)
        );
        assert!(loaded.container_key(untracked).is_none());
    }

    #[test]
    fn removing_a_saved_plugin_keeps_peer_history_and_verifies_the_remap() {
        let mut campaign = Campaign::fresh(true).unwrap();
        let saved = [
            b"FalloutNV.esm".to_vec(),
            b"HonestHearts.esm".to_vec(),
            b"Fallout3.esm".to_vec(),
        ];
        let active = [saved[0].clone(), saved[2].clone()];
        let ttw_pickup = SourceKey::loose_pickup(0x020C_7CE7).unwrap();
        let dlc_pickup = SourceKey::loose_pickup(0x0100_F4BA).unwrap();
        for (reference, count) in [
            (0x0013_A196, 16),
            (0x0013_A197, 16),
            (0x000F_90B1, 24),
            (0x000F_90B2, 24),
            (0x000F_90B3, 24),
            (0x000F_90B4, 24),
        ] {
            let pickup = SourceKey::loose_pickup(reference).unwrap();
            assert_eq!(campaign.acquired_loose_ammo(pickup, count), Some(0));
        }
        assert_eq!(campaign.acquired_loose_ammo(ttw_pickup, 1), Some(100));
        assert_eq!(campaign.acquired_loose_ammo(dlc_pickup, 1), Some(200));
        let nipton = nipton_receipt();
        assert!(campaign.empty_roots.record(nipton));
        let ttw_box = SourceKey::authored(0x0202_D535, 0).unwrap();
        assert!(campaign.refilled(ttw_box));

        let bytes = campaign.save_with_files(&saved);
        let remap = |id: u32| match id >> 24 {
            0 => Some(id),
            2 => Some(id - 0x0100_0000),
            _ => None,
        };
        let mut restored =
            Campaign::load_with_files(Campaign::VERSION, &bytes, &active, remap).unwrap();
        assert_eq!(restored.state().1.unwrap().ammo_bias(), 0);
        assert!(restored.empty_roots.contains(nipton));
        let moved_box = SourceKey::authored(0x0102_D535, 0).unwrap();
        assert_eq!(
            restored.container_key(moved_box),
            SourceKey::authored(0x0102_D535, 1)
        );
        assert_eq!(
            restored.acquired_loose_ammo(SourceKey::loose_pickup(0x010C_7CE7).unwrap(), 1),
            None
        );
        assert!(restored.state().0.close(dlc_pickup));
        assert!(Campaign::load_with_files(Campaign::VERSION, &bytes, &active, Some).is_none());

        // An out-of-range saved slot cannot be interpreted as a removal.
        assert!(
            campaign
                .state()
                .0
                .close(SourceKey::authored(0x030C_7CE7, 0).unwrap())
        );
        let bytes = campaign.save_with_files(&saved);
        assert!(Campaign::load_with_files(Campaign::VERSION, &bytes, &active, remap).is_none());
    }

    #[test]
    fn full_refill_starts_a_distinct_generation_and_retires_only_its_own_receipts() {
        let mut campaign = Campaign::fresh(true).unwrap();
        let nipton = nipton_receipt();
        // First Aid Box receipt from the December 9 TTW quicksave.
        let aid_box = EmptyRoot {
            identity: RootIdentity {
                reference: 0x0602_D535,
                base: 0x0602_700D,
                list: 0x060C_051C,
                ordinal: 2,
                count: 1,
            },
            recipe: NonZeroU64::MIN,
        };
        assert!(campaign.empty_roots.record(nipton));
        assert!(campaign.empty_roots.record(aid_box));
        let reference = nipton.identity.reference;
        let box_key = SourceKey::authored(reference, 0).unwrap();
        assert_eq!(campaign.container_key(box_key), Some(box_key));
        assert!(campaign.refilled(box_key));
        assert!(!campaign.empty_roots.contains(nipton));
        assert!(campaign.empty_roots.contains(aid_box));
        assert_eq!(
            campaign.container_key(box_key),
            SourceKey::authored(reference, 1)
        );
        assert!(campaign.empty_roots.record(nipton));
        let bytes = campaign.save();
        let mut restored = Campaign::load(Campaign::VERSION, &bytes, Some).unwrap();
        assert!(restored.empty_roots.contains(nipton));
        assert!(restored.refilled(box_key));
        assert_eq!(
            restored.container_key(box_key),
            SourceKey::authored(reference, 2)
        );
        assert!(!restored.empty_roots.contains(nipton));
        assert!(restored.empty_roots.contains(aid_box));
    }
}
