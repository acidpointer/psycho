//! Save lifecycle and publication for one active loot campaign.
//!
//! Pre-load discards the prior campaign. A co-save may stage a replacement,
//! which only successful PostLoadGame can adopt. Ordinary loot operations
//! require a current gameplay sample. Native publication has its own engine
//! boundary. State is borrowed only for copied-data work.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use libnvse::api::messaging::{NVSEMessage, NVSEMessageType};

use crate::input::{ActionContext, latest_action_header};

use super::receipt::EmptyRoot;
use super::{Campaign, SourceKey, current_config};

enum Phase {
    Inactive,
    Fresh {
        after_frame: u32,
        native_generation_only: bool,
    },
    Loading(Pending),
    Playing {
        after_frame: u32,
        campaign: Campaign,
    },
}

enum Pending {
    Missing,
    Rejected,
    Valid(Campaign),
}

static PHASE: Mutex<Phase> = Mutex::new(Phase::Inactive);
static COSAVE_READY: AtomicBool = AtomicBool::new(false);
static LOAD_EPOCH: AtomicU32 = AtomicU32::new(0);

pub(super) fn cosave_ready() -> bool {
    COSAVE_READY.load(Ordering::Acquire)
}

pub(crate) fn mark_cosave_ready() {
    COSAVE_READY.store(true, Ordering::Release);
}

/// Identify the current load interval when a native call can reenter xNVSE.
pub(super) fn load_epoch() -> u32 {
    LOAD_EPOCH.load(Ordering::Acquire)
}

pub(super) fn handle_message(message: &NVSEMessage, menu_available: bool) {
    if !cosave_ready() {
        return;
    }
    let kind = message.get_type();
    if !matches!(
        kind,
        NVSEMessageType::NewGame
            | NVSEMessageType::PreLoadGame
            | NVSEMessageType::PostLoadGame
            | NVSEMessageType::ExitToMainMenu
            | NVSEMessageType::ExitGame
            | NVSEMessageType::ExitGame_Console
    ) {
        return;
    }
    let Ok(mut phase) = PHASE.lock() else {
        return;
    };
    LOAD_EPOCH.fetch_add(1, Ordering::Release);
    let status = phase.transition(
        kind,
        message.data_as_bool(),
        latest_action_header().frame_id(),
    );
    if kind == NVSEMessageType::PostLoadGame && !(menu_available && menu_tracking_selected()) {
        phase.retire_menu_stock();
    }
    drop(phase);
    if let Some(status) = status {
        log::info!(target: "LOOT", "{status}");
    }
}

pub(crate) fn stage(campaign: Option<Campaign>) {
    if cosave_ready()
        && let Ok(mut phase) = PHASE.lock()
        && let Phase::Loading(pending) = &mut *phase
    {
        *pending = campaign.map_or(Pending::Rejected, Pending::Valid);
    }
}

pub(super) fn save(menu_available: bool) -> Option<Vec<u8>> {
    let mut phase = PHASE.lock().ok()?;
    let config = current_config();
    phase.save(
        config.is_some_and(|config| config.enabled()),
        menu_available && config.is_some_and(|config| config.director_enabled()),
    )
}

/// Settings publication retires offers before further untracked gameplay.
pub(super) fn retire_menu_stock() {
    if let Ok(mut phase) = PHASE.lock() {
        phase.retire_menu_stock();
    }
}

/// Stop crediting old offers from a native callback when a route was lost.
pub(super) fn retire_unobserved_menu_stock() {
    if let Ok(mut phase) = PHASE.try_lock() {
        phase.retire_menu_stock();
    }
}

fn menu_tracking_selected() -> bool {
    current_config().is_some_and(|config| config.enabled() && config.director_enabled())
}

impl Phase {
    fn retire_menu_stock(&mut self) {
        match self {
            Self::Playing { campaign, .. } | Self::Loading(Pending::Valid(campaign)) => {
                campaign.retire_menu_stock();
            }
            _ => {}
        }
    }

    fn transition(
        &mut self,
        kind: NVSEMessageType,
        loaded: Option<bool>,
        after_frame: u32,
    ) -> Option<&'static str> {
        match kind {
            // xNVSE uses NewGame as a serialization fallback when the
            // ordinary load pass finds no co-save. PostLoadGame still owns
            // the pending load and decides whether it succeeded.
            NVSEMessageType::NewGame if matches!(self, Self::Loading(_)) => None,
            NVSEMessageType::NewGame => {
                *self = Phase::Fresh {
                    after_frame,
                    native_generation_only: false,
                };
                Some("New game. Loot starts tracking when gameplay begins.")
            }
            NVSEMessageType::PreLoadGame => {
                *self = Phase::Loading(Pending::Missing);
                None
            }
            NVSEMessageType::PostLoadGame => {
                let previous = std::mem::replace(&mut *self, Phase::Inactive);
                if loaded == Some(true) {
                    *self = match previous {
                        Phase::Loading(Pending::Valid(campaign)) => Phase::Playing {
                            after_frame,
                            campaign,
                        },
                        Phase::Loading(Pending::Missing) => Phase::Fresh {
                            after_frame,
                            native_generation_only: true,
                        },
                        _ => Phase::Inactive,
                    };
                    Some(match &*self {
                        Phase::Playing { campaign, .. }
                            if campaign.requires_native_generation() =>
                        {
                            "Loot history loaded. ATOM will only act on new loot rolls and verified gameplay events."
                        }
                        Phase::Playing { .. } => {
                            "Loot history loaded. Loot resumes when gameplay begins."
                        }
                        Phase::Fresh { .. } => {
                            "This save has no ATOM loot history. ATOM will only act on new loot rolls and verified gameplay events."
                        }
                        _ => {
                            "ATOM could not restore loot history. Fallout controls loot for this load."
                        }
                    })
                } else {
                    Some("Game load failed. Loot tracking is paused.")
                }
            }
            _ => {
                *self = Phase::Inactive;
                None
            }
        }
    }

    fn save(&mut self, enabled: bool, menu_tracking: bool) -> Option<Vec<u8>> {
        // An enabled save before the first eligible roll needs its own seed.
        // Adopting a prior timeline here preserves its native-generation gate.
        if let Self::Fresh {
            after_frame,
            native_generation_only,
        } = *self
            && enabled
        {
            *self = Self::Playing {
                after_frame,
                campaign: Campaign::fresh(native_generation_only)?,
            };
        }
        if !enabled || !menu_tracking {
            self.retire_menu_stock();
        }
        match self {
            Self::Playing { campaign, .. } => Some(campaign.save()),
            _ => None,
        }
    }
}

/// Run one main-thread operation on the live campaign.
///
/// Invoke this only at an adapter-verified gameplay boundary. The callback
/// must consume copied facts and return its plan before calling FNV or scripts.
/// An existing timeline without known exposure history needs its own proven
/// admission boundary.
pub fn with_campaign<T>(action: impl FnOnce(&mut Campaign) -> T) -> Option<T> {
    with_admitted_campaign(false, action)
}

/// Plan at an adapter-verified native loot opportunity after successful load.
pub(super) fn with_native_opportunity<T>(action: impl FnOnce(&mut Campaign) -> T) -> Option<T> {
    with_admitted_campaign(true, action)
}

/// Retire old results and return the generation proved for the new inventory.
pub(super) fn container_refilled(source: SourceKey, enabled: bool) -> Option<Option<SourceKey>> {
    let refill = |campaign: &mut Campaign| {
        if campaign.refilled(source) {
            campaign.container_key(source)
        } else {
            None
        }
    };
    if enabled {
        return with_native_opportunity(refill);
    }
    if let Phase::Playing { campaign, .. } = &mut *PHASE.try_lock().ok()? {
        return Some(refill(campaign));
    }
    None
}

/// Forget old empty results when a verified reset now has a protected source.
pub(super) fn retire_container_receipts(source: SourceKey) {
    if let Ok(mut phase) = PHASE.try_lock()
        && let Phase::Playing { campaign, .. } = &mut *phase
    {
        campaign.retire_container_receipts(source);
    }
}

/// Whether an initialization callback ran while xNVSE was restoring a save.
pub(super) fn is_restoring() -> Option<bool> {
    Some(matches!(*PHASE.try_lock().ok()?, Phase::Loading(_)))
}

/// Read the incoming co-save during reconstruction, or the active one after
/// load. An empty-list receipt can suppress a native reroll in either phase.
pub(super) fn was_emptied(reference: u32, root: impl FnOnce() -> Option<EmptyRoot>) -> bool {
    let Ok(phase) = PHASE.try_lock() else {
        return false;
    };
    match &*phase {
        Phase::Loading(Pending::Valid(campaign)) | Phase::Playing { campaign, .. } => {
            campaign.empty_roots.may_replay(reference)
                && root().is_some_and(|root| campaign.empty_roots.contains(root))
        }
        _ => false,
    }
}

fn with_admitted_campaign<T>(
    generated: bool,
    action: impl FnOnce(&mut Campaign) -> T,
) -> Option<T> {
    if !cosave_ready() {
        return None;
    }
    let mut phase = PHASE.try_lock().ok()?;
    let admitted = |after_frame, native_generation_only: bool| {
        if generated {
            // The main-thread publisher already owns a freshly resolved,
            // private result. It can run before the next input sample or
            // from menu code after a successful PostLoadGame.
            return true;
        }
        let frame = latest_action_header();
        !native_generation_only
            && frame.context() == ActionContext::Gameplay
            && frame.frame_id() != 0
            && frame.frame_id() != after_frame
    };
    match &mut *phase {
        Phase::Fresh {
            after_frame,
            native_generation_only,
        } if admitted(*after_frame, *native_generation_only) => {
            let mut campaign = Campaign::fresh(*native_generation_only)?;
            let result = action(&mut campaign);
            *phase = Phase::Playing {
                after_frame: *after_frame,
                campaign,
            };
            Some(result)
        }
        Phase::Playing {
            after_frame,
            campaign,
        } if admitted(*after_frame, campaign.requires_native_generation()) => {
            Some(action(campaign))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::sync::atomic::Ordering;

    use crate::input::latest_action_header;
    use crate::loot::receipt::RootIdentity;

    use super::{
        COSAVE_READY, Campaign, EmptyRoot, PHASE, Pending, Phase, mark_cosave_ready, stage,
        was_emptied, with_campaign, with_native_opportunity,
    };

    #[test]
    fn native_generation_can_run_after_successful_load_without_a_new_input_sample() {
        // In FNV a resolved private list can reach the publisher in the same
        // frame as PostLoadGame, independently of the next input sample.
        let after_frame = latest_action_header().frame_id();
        *PHASE.lock().unwrap() = Phase::Loading(Pending::Missing);
        mark_cosave_ready();
        let while_loading = with_native_opportunity(|_| ());
        // Nipton Road General Store's ammo box has one LootAmmoPowerCells100
        // entry with no authored row metadata.
        let root = EmptyRoot {
            identity: RootIdentity {
                reference: 0x0015_1F96,
                base: 0x0015_38C3,
                list: 0x0002_FE7A,
                ordinal: 0,
                count: 1,
            },
            recipe: NonZeroU64::MIN,
        };
        let mut incoming = Campaign::fresh(true).unwrap();
        assert!(incoming.empty_roots.record(root));
        let saved = incoming.save();
        stage(Campaign::load(Campaign::VERSION, &saved, Some));
        let id = root.identity.reference;
        let empty_during_restore = was_emptied(id, || Some(root));
        let another_recipe = was_emptied(id, || {
            Some(EmptyRoot {
                recipe: NonZeroU64::new(2).unwrap(),
                ..root
            })
        });

        *PHASE.lock().unwrap() = Phase::Fresh {
            after_frame,
            native_generation_only: true,
        };
        let during_publication =
            with_native_opportunity(|campaign| campaign.requires_native_generation());
        let later_publication =
            with_native_opportunity(|campaign| campaign.requires_native_generation());
        let ordinary_access = with_campaign(|_| ());
        *PHASE.lock().unwrap() = Phase::Inactive;
        COSAVE_READY.store(false, Ordering::Release);

        assert_eq!(while_loading, None);
        assert!(empty_during_restore);
        assert!(!another_recipe);
        assert!(Campaign::load(Campaign::VERSION, &saved[..saved.len() - 1], Some).is_none());
        assert_eq!(during_publication, Some(true));
        assert_eq!(later_publication, Some(true));
        assert_eq!(ordinary_access, None);
    }

    #[test]
    fn first_enabled_save_persists_seed_before_any_native_generation() {
        // An existing save with no LOOT record waits in this phase after load.
        let mut loaded = Phase::Fresh {
            after_frame: 5,
            native_generation_only: true,
        };
        assert!(loaded.save(false, false).is_none());
        let written = loaded.save(true, true).unwrap();
        let restored = Campaign::load(Campaign::VERSION, &written, Some).unwrap();
        assert!(restored.requires_native_generation());
        assert_eq!(loaded.save(true, true).unwrap(), written);
    }

    #[test]
    fn disabled_save_retains_menu_identity_without_unsafe_stock_credit() {
        use crate::loot::{SourceKey, campaign::menu_history::AmmoRow};

        let safe = SourceKey::authored(0x0013_9523, 0).unwrap();
        let ammo = 0x0007_EA26;
        let offer = [AmmoRow {
            form: ammo,
            remaining: 6,
        }];
        let mut campaign = Campaign::fresh(true).unwrap();
        assert!(campaign.menus.expose(safe, &offer));
        assert_eq!(campaign.menus.transfer(safe, ammo, 6, 4, 2), 2);

        let original = campaign.save();
        for enabled in [false, true] {
            let campaign = Campaign::load(Campaign::VERSION, &original, Some).unwrap();
            let mut phase = Phase::Playing {
                after_frame: 5,
                campaign,
            };
            let saved = phase.save(enabled, false).unwrap();
            let mut restored = Campaign::load(Campaign::VERSION, &saved, Some).unwrap();
            assert!(!restored.menus.expose(safe, &offer));
            assert_eq!(restored.menus.transfer(safe, ammo, 4, 0, 4), 0);
        }
    }

    #[test]
    fn successful_existing_save_without_a_cosave_starts_conservative_tracking() {
        use libnvse::api::messaging::NVSEMessageType::{NewGame, PostLoadGame, PreLoadGame};

        let mut phase = Phase::Inactive;
        phase.transition(PreLoadGame, None, 5);
        // xNVSE emits NewGame inside the later, non-preload pass when
        // the physical co-save is missing, before returning to Fallout.
        phase.transition(NewGame, None, 5);
        phase.transition(PostLoadGame, Some(true), 6);
        let saved = phase
            .save(true, true)
            .expect("successful load can save its new loot history");
        let restored = Campaign::load(Campaign::VERSION, &saved, Some).unwrap();
        assert!(restored.requires_native_generation());
    }

    #[test]
    fn failed_and_rejected_loads_never_adopt_a_pending_campaign() {
        use libnvse::api::messaging::NVSEMessageType::{NewGame, PostLoadGame, PreLoadGame};

        let mut phase = Phase::Inactive;
        phase.transition(NewGame, None, 5);
        let new_game = phase.save(true, true).unwrap();
        assert!(
            !Campaign::load(Campaign::VERSION, &new_game, Some)
                .unwrap()
                .requires_native_generation()
        );

        phase.transition(PreLoadGame, None, 6);
        phase = Phase::Loading(Pending::Valid(Campaign::fresh(true).unwrap()));
        phase.transition(PostLoadGame, Some(false), 7);
        assert!(phase.save(true, true).is_none());

        phase.transition(PreLoadGame, None, 8);
        phase = Phase::Loading(Pending::Rejected);
        phase.transition(NewGame, None, 8);
        phase.transition(PostLoadGame, Some(true), 9);
        assert!(phase.save(true, true).is_none());

        phase.transition(PreLoadGame, None, 10);
        phase.transition(PostLoadGame, Some(true), 11);
        let adopted = phase.save(true, true).unwrap();
        assert!(
            Campaign::load(Campaign::VERSION, &adopted, Some)
                .unwrap()
                .requires_native_generation()
        );
    }
}
