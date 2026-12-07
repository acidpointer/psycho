//! Additive encounters in exterior cells. ATOM owns pacing and a bounded
//! spot history. FNV owns actor placement, navigation, detection, and combat.

mod config;
mod director;
mod engine;
mod native;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

use libnvse::api::interface::NVSEInterfaceError;
use libnvse::api::messaging::{NVSEMessage, NVSEMessageType};
use libnvse::plugin::PluginContext;

use crate::camera::third_person::{Vec3, encounter_collision_available, encounter_has_cover};
use crate::input::{ActionContext, latest_action_frame};

pub(crate) use config::publish_config;
pub use config::{EncounterConfig, EncounterConfigError};
use director::Director;
use engine::{Actor, EngineResult, Game, Interfaces, Owned, Player};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const MIN_DISTANCE: f32 = 1500.0;
const MAX_DISTANCE: f32 = 4500.0;
const CLEARANCE: f32 = 192.0;
const BYSTANDER_RADIUS: f32 = 768.0;
const MAX_RELOCATION: f32 = 640.0;
const RETAINED_SAVES: usize = 8;

#[derive(Default)]
struct Session {
    playing: bool,
    last_sample: Option<Instant>,
    director: Option<Director>,
    previous: Vec<Actor>,
    nearby: Vec<Actor>,
    owned: Option<Owned>,
    observed_world: Option<u32>,
    verify_restored_actor: bool,
    blocked: bool,
}

#[derive(Default)]
struct State {
    deferred: bool,
    failed: bool,
    game: Option<Game>,
    session: Session,
    saves: VecDeque<(Box<str>, Snapshot)>,
    pending_save: Option<Snapshot>,
}

/// Owns the director and its native functions on xNVSE's main game loop.
pub(super) struct Runtime {
    interfaces: Result<Interfaces, NVSEInterfaceError>,
    state: RefCell<State>,
}

impl Runtime {
    /// Capture only service interfaces at plugin load. Compile when enabled.
    pub(super) fn new(context: &PluginContext) -> Self {
        Self {
            interfaces: Interfaces::new(context),
            state: RefCell::default(),
        }
    }

    /// Route gameplay ticks and clear transient context at save boundaries.
    pub(super) fn handle_message(&self, message: &NVSEMessage) {
        let message_type = message.get_type();
        if message_type == NVSEMessageType::OnFramePresent {
            return;
        }
        let Ok(mut state) = self.state.try_borrow_mut() else {
            return;
        };
        match message_type {
            NVSEMessageType::DeferredInit => state.deferred = true,
            NVSEMessageType::MainGameLoop => self.tick(&mut state),
            NVSEMessageType::NewGame => {
                state.session = Session {
                    playing: true,
                    ..Session::default()
                };
                state.pending_save = None;
            }
            NVSEMessageType::SaveGame => {
                if let Some(path) = message.data_as_path() {
                    state
                        .saves
                        .retain(|(saved_path, _)| !saved_path.eq_ignore_ascii_case(path));
                    if let Some(saved) = state.session.snapshot() {
                        if state.saves.len() == RETAINED_SAVES {
                            state.saves.pop_front();
                        }
                        state.saves.push_back((path.into(), saved));
                    }
                }
            }
            NVSEMessageType::PreLoadGame => {
                state.pending_save = message.data_as_path().and_then(|path| {
                    state
                        .saves
                        .iter()
                        .find(|(saved_path, _)| saved_path.eq_ignore_ascii_case(path))
                        .map(|(_, snapshot)| snapshot.clone())
                });
                state.session = Session::default();
            }
            NVSEMessageType::PostLoadGame => {
                let saved = state.pending_save.take();
                state
                    .session
                    .finish_load(message.data_as_bool() == Some(true), saved);
            }
            NVSEMessageType::ExitToMainMenu
            | NVSEMessageType::ExitGame
            | NVSEMessageType::ExitGame_Console => {
                state.session = Session::default();
                state.pending_save = None;
            }
            _ => {}
        }
    }

    fn tick(&self, state: &mut State) {
        let config = config::current();
        if !state.deferred || state.failed || !state.session.ready(config) {
            return;
        }

        let result = self
            .interfaces
            .as_ref()
            .map_err(ToString::to_string)
            .and_then(|interfaces| {
                if state.game.is_none() {
                    if !encounter_collision_available() {
                        return Err("native collision query unavailable".to_owned());
                    }
                    state.game = Some(interfaces.compile()?);
                    log::info!("[ENCOUNTERS] Director active");
                }
                if let Some(game) = state.game.as_ref() {
                    state
                        .session
                        .sample(interfaces, game, config)
                        .map_err(str::to_owned)?;
                }
                Ok(())
            });
        if let Err(error) = result {
            if state.game.is_some() {
                state.session.block();
            } else {
                state.failed = true;
            }
            log::warn!("[ENCOUNTERS] Director stopped: {error}");
        }
    }
}

#[derive(Clone)]
struct Snapshot {
    director: Option<Director>,
    owned: Option<Owned>,
}

impl Session {
    fn ready(&mut self, config: EncounterConfig) -> bool {
        if !self.playing || self.blocked {
            return false;
        }
        let frame = latest_action_frame();
        if (!config.enabled() && self.owned.is_none())
            || frame.frame_id() == 0
            || frame.context() != ActionContext::Gameplay
        {
            self.report_world(None);
            self.pause();
            return false;
        }
        let now = Instant::now();
        if self
            .last_sample
            .is_some_and(|last| now.duration_since(last) < SAMPLE_INTERVAL)
        {
            return false;
        }
        self.last_sample = Some(now);
        true
    }

    fn snapshot(&self) -> Option<Snapshot> {
        (self.director.is_some() || self.owned.is_some()).then(|| Snapshot {
            director: self.director.clone(),
            owned: self.owned,
        })
    }

    fn finish_load(&mut self, success: bool, saved: Option<Snapshot>) {
        self.playing = success;
        if let Some(saved) = saved
            && success
        {
            self.director = saved.director;
            if let Some(director) = &mut self.director {
                director.after_load();
            }
            self.owned = saved.owned;
            self.verify_restored_actor = self.owned.is_some();
            log::debug!(
                "[ENCOUNTERS] Restored session history owned_actor={}",
                self.verify_restored_actor
            );
        } else if config::current().enabled() {
            log::debug!("[ENCOUNTERS] Save load success={success} restored_history=false");
        }
    }

    fn block(&mut self) {
        self.blocked = true;
    }

    fn pause(&mut self) {
        if let Some(director) = &mut self.director {
            director.pause();
        }
        self.previous.clear();
        self.nearby.clear();
    }

    fn report_world(&mut self, world: Option<u32>) {
        if self.observed_world != world {
            self.observed_world = world;
            match world {
                Some(0) => {
                    log::debug!("[ENCOUNTERS] Placement suspended outside an eligible exterior")
                }
                Some(world) => log::debug!("[ENCOUNTERS] Observing exterior world={world:08X}"),
                None => log::debug!("[ENCOUNTERS] Gameplay sampling suspended"),
            }
        }
    }

    fn sample(
        &mut self,
        engine: &Interfaces,
        game: &Game,
        config: EncounterConfig,
    ) -> EngineResult<()> {
        let Some(player) = engine.player(game)? else {
            self.report_world(None);
            self.pause();
            return Ok(());
        };
        self.update_owned(engine, game, player)?;
        self.report_world(config.enabled().then_some(player.world));
        if !config.enabled() || player.world == 0 || player.health <= 0.0 {
            self.pause();
            return Ok(());
        }

        let director = self.director.get_or_insert_with(Director::default);
        let was_combat = director.was_in_combat();
        let opportunity = director.should_scan(config);
        if !player.combat && !was_combat && !opportunity {
            director.observe(player, None);
            director.report_progress(
                config,
                if self.owned.is_some() {
                    "live_encounter"
                } else {
                    "waiting"
                },
            );
            return Ok(());
        }

        let previous = &mut self.previous;
        let nearby = &mut self.nearby;
        std::mem::swap(previous, nearby);
        let complete = engine.actors(game, nearby)?;
        let opponent = nearby
            .iter()
            .find(|actor| actor.party_target)
            .map(|actor| actor.base);
        director.observe(player, opponent);
        let activity = match (
            player.combat || opponent.is_some(),
            self.owned.is_some(),
            complete,
        ) {
            (true, _, _) => "combat",
            (_, true, _) => "live_encounter",
            (_, _, false) => "actor_scan_limit",
            _ => "waiting",
        };
        director.report_progress(config, activity);
        if self.owned.is_some()
            || !complete
            || player.combat
            || opponent.is_some()
            || !director.opportunity(config)
        {
            return Ok(());
        }
        let base = nearby
            .iter()
            .filter_map(|actor| {
                director
                    .candidate_score(actor, player, config)
                    .map(|score| (score, actor.base))
            })
            .min_by(|left, right| left.0.total_cmp(&right.0))
            .map(|(_, base)| base);
        let Some(base) = base else {
            if log::log_enabled!(log::Level::Debug) {
                let mut local = 0;
                let mut within_level = 0;
                let level_limit = config.level_limit(player.level);
                for actor in nearby
                    .iter()
                    .filter(|actor| actor.eligible && actor.world == player.world)
                {
                    local += 1;
                    within_level += usize::from(actor.level <= level_limit);
                }
                log::debug!(
                    "[ENCOUNTERS] No eligible actor world={:08X} nearby={} local={local} within_level={within_level} max_level={level_limit:.1}",
                    player.world,
                    nearby.len()
                );
            }
            return Ok(());
        };
        let Some((anchor, point)) = select_spot(director, player, nearby, previous) else {
            return Ok(());
        };
        log::debug!(
            "[ENCOUNTERS] Selected base={base:08X} anchor={:08X} cell={:08X} world={:08X} point=({:.0}, {:.0}, {:.0}) distance={:.0}",
            anchor.id,
            anchor.cell,
            anchor.world,
            point.x,
            point.y,
            point.z,
            (point - player.point).length()
        );
        let Some(actor) = engine.spawn(game, anchor, base)? else {
            return Ok(());
        };
        self.owned = Some(actor);
        let initial = engine.owned(game, actor, false);
        let verified = (|| {
            if !initial.as_ref().is_ok_and(|value| {
                value.as_ref().is_some_and(|placed| {
                    !placed.dead && placed.world == anchor.world && placed.cell == anchor.cell
                })
            }) {
                return Ok(false);
            }
            if anchor.point != point {
                engine.relocate(game, actor, anchor, point)?;
            }
            Ok::<_, &'static str>(engine.owned(game, actor, false)?.is_some_and(|placed| {
                !placed.dead
                    && placed.world == anchor.world
                    && placed.cell == anchor.cell
                    && (placed.point - point).length() <= 96.0
            }))
        })();
        if verified != Ok(true) {
            if let Ok(Some(placed)) = initial
                && placed.world == player.world
            {
                director.record(placed.world, placed.point, base);
            }
            engine.rollback(game, actor)?;
            log::warn!(
                "[ENCOUNTERS] Placement rejected at verification; retiring {:08X}",
                actor.id
            );
        } else {
            director.record(player.world, point, base);
            self.owned = Some(Owned {
                point: [point.x, point.y, point.z],
                ..actor
            });
            log::info!(
                "[ENCOUNTERS] Spawned base={base:08X} ref={:08X} world={:08X}",
                actor.id,
                player.world
            );
        }
        Ok(())
    }

    fn update_owned(
        &mut self,
        engine: &Interfaces,
        game: &Game,
        player: Player,
    ) -> EngineResult<()> {
        let Some(mut actor) = self.owned else {
            return Ok(());
        };
        let Some(placed) =
            engine.owned(game, actor, !player.combat && !self.verify_restored_actor)?
        else {
            log::debug!(
                "[ENCOUNTERS] Encounter reference no longer resolves as owned ref={:08X}",
                actor.id
            );
            self.owned = None;
            self.verify_restored_actor = false;
            return Ok(());
        };
        if self.verify_restored_actor {
            let [x, y, z] = actor.point;
            if placed.world != actor.world || (placed.point - Vec3::new(x, y, z)).length() > 512.0 {
                return Err("could not establish ownership of saved encounter actor");
            }
            self.verify_restored_actor = false;
            log::debug!(
                "[ENCOUNTERS] Verified restored encounter ref={:08X}",
                actor.id
            );
        }
        actor.world = placed.world;
        actor.point = [placed.point.x, placed.point.y, placed.point.z];
        self.owned = Some(actor);
        Ok(())
    }
}

fn select_spot(
    director: &Director,
    player: Player,
    nearby: &[Actor],
    previous: &[Actor],
) -> Option<(Actor, Vec3)> {
    let mut missing_witness = 0;
    let mut outside_distance = 0;
    let mut occupied = 0;
    let mut history = 0;
    let mut cover = 0;
    for anchor in nearby
        .iter()
        .copied()
        .filter(|actor| actor.eligible && actor.world == player.world)
    {
        let point = if anchor.dead {
            anchor.point
        } else {
            // A recently vacated point is grounded by a live vanilla actor,
            // and stays in the same attached cell as the reference anchor.
            let Some(before) = previous.iter().find(|actor| {
                actor.id == anchor.id
                    && actor.cell == anchor.cell
                    && !actor.dead
                    && (actor.point - anchor.point).length() <= MAX_RELOCATION
            }) else {
                missing_witness += 1;
                continue;
            };
            before.point
        };
        let distance = (point - player.point).length();
        if !(MIN_DISTANCE..=MAX_DISTANCE).contains(&distance) {
            outside_distance += 1;
            continue;
        }
        if nearby.iter().any(|other| {
            other.world == player.world
                && !other.dead
                && (other.point - point).length()
                    < if other.eligible {
                        CLEARANCE
                    } else {
                        BYSTANDER_RADIUS
                    }
        }) {
            occupied += 1;
            continue;
        }
        if !director.can_use(player.world, point) {
            history += 1;
            continue;
        }
        if !encounter_has_cover(point) || (!anchor.dead && !encounter_has_cover(anchor.point)) {
            cover += 1;
            continue;
        }
        return Some((anchor, point));
    }
    log::debug!(
        "[ENCOUNTERS] No placement spot world={:08X} missing_witness={} distance={} occupied={} history={} cover={}",
        player.world,
        missing_witness,
        outside_distance,
        occupied,
        history,
        cover
    );
    None
}
