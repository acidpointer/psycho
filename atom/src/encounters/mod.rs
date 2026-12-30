//! Additive encounters in exterior cells. ATOM owns pacing and a bounded
//! spot history. FNV owns actor placement, navigation, detection, and combat.

mod actor_reference;
mod actor_reload;
mod actor_scaling;
mod command;
mod config;
pub(crate) mod cosave;
mod director;
mod engine;
mod goal;
mod native;
mod placement;
mod population;
mod threat;
mod wire;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use libnvse::api::interface::NVSEInterfaceError;
use libnvse::api::messaging::{NVSEMessage, NVSEMessageType};
use libnvse::plugin::PluginContext;

use crate::camera::third_person::{Vec3, encounter_collision_available, encounter_has_cover};
use crate::input::{ActionContext, encounter_controls_locked, gameplay_context};

use actor_reference::PoseError;
pub(crate) use actor_reload::loot_identity;
use command::diagnostics;
pub(crate) use command::register as register_command;
pub(crate) use command::register_console as register_console_command;
pub(crate) use config::publish_config;
pub use config::{EncounterConfig, EncounterConfigError};
use cosave::MAX_OWNED;
use director::{Director, SceneRecord, Situation};
use engine::{Actor, EngineResult, Game, Interfaces, Rivals};
use population::{append_pool_variants, live_pool_source, remember_roster};
use threat::Budget;

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const RETAINED_SAVES: usize = 8;
const REACTION_RETRIES: usize = 3;
const LIVE_PRESSURE_RADIUS: f32 = 4096.0;
const SAMPLE_ERROR_DELAY: Duration = Duration::from_secs(10);
// Ordinary groups and split sites stay capped at three. Only two opposed
// patrols can use the fourth slot, with two actors on each side.
const MAX_MEMBERS: usize = 3;
const MAX_SCENE_MEMBERS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(usize)]
enum Band {
    Medium = 0,
    Far = 1,
    VeryFar = 2,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Request {
    Surprise,
    Friendly,
    Goal(goal::Kind),
    Group(usize),
    Split(usize),
    Distance(Band),
    Level(u8),
    Withdraw,
    Status,
    Roster,
    Spots,
}

impl Request {
    fn name(self) -> &'static str {
        match self {
            Self::Surprise => "surprise",
            Self::Friendly => "friendly",
            Self::Goal(kind) => kind.name(),
            Self::Group(1) => "solo",
            Self::Group(2) => "pair",
            Self::Group(_) => "squad",
            Self::Split(2) => "split",
            Self::Split(_) => "split3",
            Self::Distance(Band::Medium) => "medium",
            Self::Distance(Band::Far) => "far",
            Self::Distance(Band::VeryFar) => "veryfar",
            Self::Level(_) => "level",
            Self::Withdraw => "withdraw",
            Self::Status => "status",
            Self::Roster => "roster",
            Self::Spots => "spots",
        }
    }
}

impl Band {
    fn decode(value: u8) -> Option<Self> {
        [Self::Medium, Self::Far, Self::VeryFar]
            .get(usize::from(value))
            .copied()
    }
}

#[derive(Clone, Copy)]
struct Anchor {
    id: u32,
    cell: u32,
    world: u32,
    point: Vec3,
}

#[derive(Clone, Copy, Debug)]
struct Owned {
    id: u32,
    base: u32,
    source_base: Option<u32>,
    world: u32,
    point: [f32; 3],
}

#[derive(Default)]
struct LiveEncounters {
    hostile: bool,
    friendly: bool,
}

/// Keep each observed world's hostile and peaceful sources independently.
#[derive(Default)]
struct WorldRoster {
    hostile: VecDeque<Actor>,
    friendly: VecDeque<Actor>,
    resident: population::Population,
}

#[derive(Default)]
struct Session {
    playing: bool,
    last_sample: Option<Instant>,
    last_observed: Option<Instant>,
    sample_stage: &'static str,
    director: Option<Director>,
    nearby: Vec<Actor>,
    scans: Option<Box<placement::ScanBuffers>>,
    traffic: director::activity::Traffic,
    rosters: BTreeMap<u32, WorldRoster>,
    last_roster_cell: Option<u32>,
    next_pool_source: usize,
    owned: Vec<Member>,
    detached_bases: Vec<(actor_reload::SavedBase, usize)>,
    next_base_reclaim: Option<Instant>,
    observed_world: Option<u32>,
    blocked: bool,
    next_error_log: Option<Instant>,
}

#[derive(Default)]
struct State {
    deferred: bool,
    failed: bool,
    scaling_ready: bool,
    game: Option<Game>,
    session: Session,
    saves: VecDeque<(Box<str>, Snapshot)>,
    pending_save: Option<Snapshot>,
    ambiguous_save: bool,
}

/// Owns the director and its native functions on xNVSE's main game loop.
pub(super) struct Runtime {
    interfaces: Result<Interfaces, NVSEInterfaceError>,
    state: RefCell<State>,
}

// NVSEPlugin_Load allocates this in an Rc before DeferredInit. Preserve the
// i686 owner layout budget from before the encounter expansion (docs/atom.md).
const _: () = assert!(size_of::<Runtime>() == 1344 && align_of::<Runtime>() == 8);

impl Runtime {
    /// Capture only service interfaces at plugin load. Compile when enabled.
    pub(super) fn new(context: &PluginContext) -> Self {
        Self {
            interfaces: Interfaces::new(context),
            state: RefCell::default(),
        }
    }

    fn stage_save(&self, snapshot: Result<Snapshot, ()>) {
        if let Ok(mut state) = self.state.try_borrow_mut() {
            match snapshot {
                Ok(mut snapshot) => {
                    if state.deferred && state.scaling_ready && !state.ambiguous_save {
                        snapshot.restore_private_bases();
                    }
                    state.pending_save = Some(snapshot);
                }
                Err(()) => state.ambiguous_save = true,
            }
        }
    }

    pub(crate) fn enable_private_bases(&self) {
        self.state.borrow_mut().scaling_ready = true;
    }

    fn snapshot_for_save(&self) -> Option<Snapshot> {
        self.state.try_borrow().ok()?.session.snapshot()
    }

    /// Route gameplay ticks and clear transient context at save boundaries.
    pub(super) fn handle_message(&self, message: &NVSEMessage) {
        let message_type = message.get_type();
        if message_type == NVSEMessageType::OnFramePresent {
            diagnostics::frame_present(message);
            return;
        }
        let Ok(mut state) = self.state.try_borrow_mut() else {
            return;
        };
        match message_type {
            NVSEMessageType::DeferredInit => {
                state.deferred = true;
                if state.scaling_ready
                    && let Err(error) = actor_reload::install()
                {
                    state.scaling_ready = false;
                    log::warn!("[ENCOUNTERS] Private actor levels unavailable: {error}");
                }
                if let Ok(interfaces) = &self.interfaces {
                    interfaces.report_console();
                }
            }
            NVSEMessageType::MainGameLoop => self.tick(&mut state),
            NVSEMessageType::NewGame => {
                command::clear_requests();
                actor_reload::publish(Vec::new());
                state.session = Session {
                    playing: true,
                    ..Session::default()
                };
                state.pending_save = None;
                state.ambiguous_save = false;
                if state.deferred && config::current().enabled() {
                    diagnostics::boundary("awaiting_gameplay", !state.failed);
                }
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
                command::clear_requests();
                actor_reload::publish(Vec::new());
                state.ambiguous_save = false;
                state.pending_save = message.data_as_path().and_then(|path| {
                    state
                        .saves
                        .iter()
                        .find(|(saved_path, _)| saved_path.eq_ignore_ascii_case(path))
                        .map(|(_, snapshot)| snapshot.clone())
                });
                state.session = Session {
                    sample_stage: "loading",
                    ..Session::default()
                };
                if state.deferred && config::current().enabled() {
                    diagnostics::boundary("loading", false);
                }
            }
            NVSEMessageType::PostLoadGame => {
                let saved = state.pending_save.take();
                let ambiguous = std::mem::take(&mut state.ambiguous_save);
                let success = message.data_as_bool() == Some(true);
                if ambiguous || !success {
                    actor_reload::publish(Vec::new());
                }
                let saved = if ambiguous { None } else { saved };
                let inspect_poses = state.deferred;
                state.session.finish_load(success, saved, inspect_poses);
                if ambiguous {
                    state.session.block();
                }
                if state.deferred && config::current().enabled() {
                    let reason = if ambiguous {
                        "save_ownership_unverified"
                    } else if success {
                        "awaiting_gameplay"
                    } else {
                        "load_failed"
                    };
                    diagnostics::boundary(reason, success && !ambiguous && !state.failed);
                }
            }
            NVSEMessageType::ExitToMainMenu
            | NVSEMessageType::ExitGame
            | NVSEMessageType::ExitGame_Console => {
                command::clear_requests();
                actor_reload::publish(Vec::new());
                state.session = Session::default();
                state.pending_save = None;
                state.ambiguous_save = false;
                if state.deferred && config::current().enabled() {
                    diagnostics::boundary("session_unavailable", false);
                }
            }
            _ => {}
        }
    }

    fn tick(&self, state: &mut State) {
        if !state.deferred {
            return;
        }
        let now = Instant::now();
        if !state.session.begin_sample(now) {
            return;
        }
        let config = config::current();
        let gate = if state.failed {
            Some("initialization_failed")
        } else {
            state.session.suspension(config)
        };

        if let Some(reason) = gate {
            state.session.suspend(reason);
        } else {
            self.sample(state, config, now);
        }
        state
            .session
            .publish_sampling_status(now, config.enabled() && !state.failed);
    }

    fn sample(&self, state: &mut State, config: EncounterConfig, now: Instant) {
        let result = self
            .interfaces
            .as_ref()
            .map_err(ToString::to_string)
            .and_then(|interfaces| {
                if state.game.is_none() {
                    if !encounter_collision_available() || !native::navigation_available() {
                        return Err("native placement queries unavailable".to_owned());
                    }
                    state.game = Some(interfaces.compile()?);
                    log::info!("[ENCOUNTERS] Director active");
                }
                if let Some(game) = state.game.as_ref() {
                    state
                        .session
                        .sample(interfaces, game, config, state.scaling_ready, now)
                        .map_err(str::to_owned)?;
                }
                Ok(())
            });
        if let Err(error) = result {
            if state.game.is_some() {
                state.session.suspend("sample_error");
                state.session.report_sample_error(&error);
            } else {
                state.failed = true;
                state.session.suspend("initialization_failed");
                log::warn!("[ENCOUNTERS] Director stopped: {error}");
            }
        }
    }
}

#[derive(Clone)]
struct Snapshot {
    director: Option<Director>,
    owned: Vec<Member>,
}

impl Snapshot {
    /// Rebuild copied bases from the validated record before native actor loading.
    fn restore_private_bases(&mut self) {
        if !actor_reload::available() {
            return;
        }
        let mut restored = Vec::new();
        for member in &mut self.owned {
            let Some(base) = member.private_base() else {
                continue;
            };
            if actor_scaling::restore(base.base, base.source, base.level)
                && let Some(instance) =
                    actor_scaling::copy_instance(base.base, base.source, base.level)
            {
                member.private_instance = Some(instance);
                restored.push(base);
            } else {
                log::warn!(
                    "[ENCOUNTERS] Saved private base unavailable base={:08X} source={source:08X} ref={:08X}",
                    member.actor.base,
                    member.actor.id,
                    source = base.source,
                );
            }
        }
        actor_reload::publish(restored);
    }
}

impl Session {
    fn begin_sample(&mut self, now: Instant) -> bool {
        if self
            .last_sample
            .is_some_and(|last| now - last < SAMPLE_INTERVAL)
        {
            return false;
        }
        self.last_sample = Some(now);
        true
    }

    fn publish_sampling_status(&self, now: Instant, enabled: bool) {
        diagnostics::sample(
            now,
            self.sample_stage,
            self.last_observed,
            enabled && self.playing && !self.blocked,
        );
    }

    fn suspend(&mut self, reason: &'static str) {
        self.sample_stage = reason;
        self.pause();
    }

    fn suspension(&self, config: EncounterConfig) -> Option<&'static str> {
        if self.blocked {
            return Some("save_ownership_unverified");
        }
        if !self.playing {
            return Some(match self.sample_stage {
                "loading" => "loading",
                "load_failed" => "load_failed",
                _ => "session_unavailable",
            });
        }
        if !config.enabled() {
            command::clear_requests();
            if self.owned.is_empty() && self.detached_bases.is_empty() {
                return Some("disabled");
            }
        }
        match gameplay_context() {
            ActionContext::Menu => Some("menu"),
            ActionContext::Unfocused => Some("unfocused"),
            ActionContext::Gameplay if encounter_controls_locked() => Some("controls_locked"),
            ActionContext::Gameplay => None,
        }
    }

    fn snapshot(&self) -> Option<Snapshot> {
        (self.director.is_some() || !self.owned.is_empty()).then(|| Snapshot {
            director: self.director.clone(),
            owned: self
                .owned
                .iter()
                .filter_map(Member::save_snapshot)
                .collect(),
        })
    }

    fn finish_load(&mut self, success: bool, saved: Option<Snapshot>, inspect_poses: bool) {
        self.playing = success;
        if !success {
            self.sample_stage = "load_failed";
        }
        if let Some(saved) = saved
            && success
        {
            self.director = saved.director;
            if let Some(director) = &mut self.director {
                director.after_load();
            }
            self.owned = saved.owned;
            for member in &mut self.owned {
                if member.binding != Binding::Deleting {
                    member.binding = Binding::Saved;
                }
                if inspect_poses && member.binding == Binding::Saved {
                    // PostLoadGame runs after the native load completes and
                    // before play can move the loaded actor away from its pose.
                    let _ = member.rebind();
                }
            }
            log::debug!(
                "[ENCOUNTERS] Restored session history owned_actors={} pending_verification={}",
                self.owned.len(),
                self.owned
                    .iter()
                    .filter(|member| !matches!(member.binding, Binding::Live(_)))
                    .count()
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
        self.traffic.reset();
        self.nearby.clear();
        self.last_roster_cell = None;
    }

    fn report_sample_error(&mut self, error: &str) {
        let now = Instant::now();
        if self.next_error_log.is_none_or(|next| now >= next) {
            self.next_error_log = Some(now + SAMPLE_ERROR_DELAY);
            log::warn!("[ENCOUNTERS] Encounter sample deferred: {error}");
        }
    }

    fn report_world(&mut self, world: u32) {
        if self.observed_world == Some(world) {
            return;
        }
        self.observed_world = Some(world);
        if world == 0 {
            log::debug!("[ENCOUNTERS] Placement suspended outside an eligible exterior");
        } else {
            log::debug!("[ENCOUNTERS] Observing exterior world={world:08X}");
        }
    }

    fn sample(
        &mut self,
        engine: &Interfaces,
        game: &Game,
        config: EncounterConfig,
        scaling_ready: bool,
        now: Instant,
    ) -> EngineResult<()> {
        let player = engine.player(game)?;
        let (player, ineligible) = match player {
            Ok(sample) => sample,
            Err(reason) => {
                self.suspend(reason);
                return Ok(());
            }
        };
        let request = command::take_request();
        let manual = request.is_some();
        if let Some(reason @ ("world_unavailable" | "player_dead")) = ineligible {
            self.suspend(reason);
            return Ok(());
        }
        if config.enabled() && ineligible.is_none() && !native::attached(player.world, player.cell)
        {
            self.suspend("exterior_grid_unavailable");
            return Ok(());
        }
        if request == Some(Request::Withdraw) && config.enabled() && player.health > 0.0 {
            let mut ordered = 0;
            for member in &mut self.owned {
                if !member.retiring
                    && member.actor.world == player.world
                    && let Some(goal) = &mut member.goal
                    && goal.withdraw()
                {
                    ordered += 1;
                }
            }
            log::info!("[ENCOUNTERS] Withdrawal requested actors={ordered}");
        }
        let active = config.enabled()
            && ineligible.is_none()
            && self.owned.iter().any(|m| {
                !m.retiring
                    && m.actor.world == player.world
                    && (m.goal.is_some() || m.destination.is_some())
            });
        let scanned = if active {
            let Some(cells) = native::local_cells(player.world, player.point) else {
                self.suspend("exterior_grid_unavailable");
                return Ok(());
            };
            let complete = engine
                .actors(game, player.world, &cells, &mut self.nearby)
                .inspect_err(|_| self.pause())?;
            Some((cells, complete))
        } else {
            None
        };
        let coverage = scanned
            .as_ref()
            .filter(|(_, complete)| *complete)
            .map(|(cells, _)| cells.as_slice());
        let live = self
            .update_owned(
                engine,
                game,
                player.world,
                player.point,
                config.enabled(),
                coverage,
            )
            .inspect_err(|_| self.pause())?;
        if config.enabled() {
            self.report_world(player.world);
        }
        if let Some(reason) = ineligible.or_else(|| (!config.enabled()).then_some("disabled")) {
            if manual {
                log::info!("[ENCOUNTERS] Manual encounters require an eligible exterior");
            }
            self.suspend(reason);
            return Ok(());
        }
        self.sample_stage = "sampling";

        let world_roster = self.rosters.entry(player.world).or_default();
        world_roster.resident.advance(player.world);
        let director = self.director.get_or_insert_with(Director::default);
        match request {
            Some(Request::Withdraw) => return Ok(()),
            Some(Request::Status) => {
                director.report_progress(config, "manual_status");
                log::info!(
                    "[ENCOUNTERS] Status world={:08X} hostile={} friendly={} owned={}",
                    player.world,
                    live.hostile,
                    live.friendly,
                    self.owned.len()
                );
                for member in &self.owned {
                    let [x, y, z] = member.actor.point;
                    log::info!(
                        "[ENCOUNTERS] Owned ref={:08X} base={:08X} source_base={:08X} world={:08X} x={x:.1} y={y:.1} z={z:.1} level={} friendly={} goal={:?} phase={:?} withdraw={} retiring={}",
                        member.actor.id,
                        member.actor.base,
                        member.actor.source_base.unwrap_or(member.actor.base),
                        member.actor.world,
                        member.level.unwrap_or_default(),
                        member.friendly,
                        member.goal.map(|goal| goal.route.kind),
                        member.goal.map(|goal| goal.phase),
                        member.goal.is_some_and(|goal| goal.is_withdrawing()),
                        member.retiring
                    );
                }
                return Ok(());
            }
            Some(Request::Spots) => {
                director.report_spots(player);
                return Ok(());
            }
            _ => {}
        }
        let was_combat = director.was_in_combat();
        let opportunity = director.should_scan(config, manual);
        let automatic_busy = !manual && live.hostile;
        if !player.combat
            && !was_combat
            && !active
            && !opportunity
            && self.last_roster_cell == Some(player.cell)
        {
            director.observe(player, 0, None, false);
            self.last_observed = Some(now);
            director.report_progress(
                config,
                if automatic_busy {
                    "live_encounter"
                } else {
                    "waiting"
                },
            );
            return Ok(());
        }

        let (cells, complete) = if let Some(scan) = scanned {
            scan
        } else {
            let Some(cells) = native::local_cells(player.world, player.point) else {
                self.suspend("exterior_grid_unavailable");
                return Ok(());
            };
            let complete = engine
                .actors(game, player.world, &cells, &mut self.nearby)
                .inspect_err(|_| self.traffic.reset())?;
            (cells, complete)
        };
        let nearby = &mut self.nearby;
        for actor in nearby
            .iter_mut()
            .filter(|actor| actor.eligible() || actor.party_target)
        {
            actor.family = native::family(actor.base, actor.pool());
        }
        self.last_roster_cell = Some(player.cell);
        remember_roster(&mut world_roster.hostile, nearby, player.world, false);
        remember_roster(&mut world_roster.friendly, nearby, player.world, true);
        let mut opponents = nearby.iter().filter(|actor| actor.party_target);
        let first = opponents.next();
        let threats = first.map_or(0, |_| 1 + opponents.count());
        let opponent = first
            .filter(|_| complete && threats == 1)
            .map(|actor| (actor.id, actor.family));
        director.observe(player, threats, opponent, complete);
        self.last_observed = Some(now);
        if complete {
            self.traffic.observe(
                player,
                nearby,
                |id| self.owned.iter().any(|m| m.actor.id == id),
                director,
            );
        } else {
            self.traffic.reset();
            director.yield_to_activity("crowded_scan");
        }
        if request == Some(Request::Roster) {
            let (examined, hostile, friendly) = world_roster.resident.counts();
            log::info!(
                "[ENCOUNTERS] Roster world={:08X} complete={complete} refs={} observed_hostile={} observed_friendly={} resident_examined={examined} resident_hostile={hostile} resident_friendly={friendly}",
                player.world,
                nearby.len(),
                world_roster.hostile.len(),
                world_roster.friendly.len(),
            );
            for actor in nearby {
                let Vec3 { x, y, z } = actor.point;
                let name = actor_reference::spawned_name(actor.id);
                log::info!(
                    "[ENCOUNTERS] Witness ref={:08X} base={:08X} name={:?} cell={:08X} level={} x={x:.1} y={y:.1} z={z:.1} eligible={} friendly={} party_target={} dead={} rejection={:?}",
                    actor.id,
                    actor.base,
                    name.as_deref().unwrap_or("<unnamed>"),
                    actor.cell,
                    actor.level,
                    actor.eligible(),
                    actor.friendly,
                    actor.party_target,
                    actor.dead,
                    actor.source_rejection()
                );
            }
            return Ok(());
        }
        let already_owned = self.owned.len();
        let member_limit = (MAX_OWNED - already_owned).min(MAX_SCENE_MEMBERS);
        let activity = if automatic_busy {
            "live_encounter"
        } else if member_limit == 0 {
            "ownership_capacity"
        } else {
            "waiting"
        };
        director.report_progress(config, activity);
        if member_limit == 0 || (!manual && !director.consider(config)) {
            if manual {
                log::info!(
                    "[ENCOUNTERS] Manual encounter blocked state={activity} owned={already_owned}"
                );
            }
            return Ok(());
        }
        if !manual && !director.traveling() {
            return Ok(());
        }
        let scene = director.investigation_site(player, nearby);
        let (mut roster, friendly_sources) = world_roster
            .resident
            .candidates(&world_roster.hostile, &world_roster.friendly);
        let friendly_available = !live.friendly && !friendly_sources.is_empty();
        let patrols = friendly_available
            && member_limit >= MAX_SCENE_MEMBERS
            && matches!(config.size(), 2 | 3);
        let duels = member_limit >= 2 && config.size() == 2;
        let rivals = if !manual
            && complete
            && !live.hostile
            && (patrols || duels)
            && director.rivals_due(player.world)
        {
            engine.rivals(
                game,
                &roster,
                if patrols { &friendly_sources } else { &[] },
                nearby,
                duels,
            )
        } else {
            None
        };
        let Some(opportunity) = director.opportunity(
            config,
            request,
            Situation {
                player,
                threats,
                complete,
                owned_pressure: live.hostile,
                member_limit,
                hostile: !roster.is_empty()
                    || nearby
                        .iter()
                        .any(|actor| live_pool_source(actor, player.world).is_some()),
                friendly: friendly_available,
                scene,
                creatures: roster.iter().any(|a| native::creature(a.base)),
                rivals,
            },
        ) else {
            return Ok(());
        };
        let scene_intent = opportunity.intent;
        let challenge = opportunity.challenge;
        let strategy = opportunity.name;
        let friendly = scene_intent.friendly;
        if !complete {
            log::log!(
                if manual {
                    log::Level::Info
                } else {
                    log::Level::Debug
                },
                "[ENCOUNTERS] Encounter deferred strategy={strategy} reason=occupancy_snapshot_unavailable"
            );
            return Ok(());
        }
        let teammates = if friendly || matches!(request, Some(Request::Distance(_))) {
            Vec::new()
        } else {
            let Some(teammates) = native::teammate_points(
                nearby
                    .iter()
                    .filter(|actor| {
                        !actor.dead && actor.id != player.id && actor.world == player.world
                    })
                    .map(|actor| (actor.id, actor.point)),
            ) else {
                return Err("companion positions could not be verified");
            };
            teammates
        };
        let scaling = if friendly {
            Err(("friendly", 0))
        } else if !scaling_ready {
            Err(("serialization_or_setup_unavailable", 0))
        } else if !actor_reload::available() {
            Err(("reload_hook_unavailable", 0))
        } else if let Some(entry) = actor_scaling::incompatible_entry() {
            Err(("native_abi_mismatch", entry))
        } else {
            Ok(())
        };
        for actor in &mut roster {
            if let Some(level) = native::actor_base_level(actor.base) {
                actor.level = level;
            }
            actor.scalable =
                scaling.is_ok() && actor_scaling::source_rejection(actor.base).is_none();
        }
        if request == Some(Request::Friendly) && friendly_sources.is_empty() {
            let (examined, _, resident_friendly) = world_roster.resident.counts();
            log::info!(
                "[ENCOUNTERS] Encounter deferred trigger=friendly stage=roster world={:08X} observed_sources={} resident_examined={examined} resident_friendly={resident_friendly} reason=no_eligible_world_friendly_source",
                player.world,
                world_roster.friendly.len()
            );
            return Ok(());
        }
        let (pool_reads, pool_sources) = if friendly || scene_intent.rivals.is_some() {
            (0, 0)
        } else {
            append_pool_variants(
                &mut roster,
                nearby,
                player.world,
                challenge,
                scaling.is_ok(),
                &mut self.next_pool_source,
            )
        };
        roster.retain(|actor| world_roster.resident.reaction_allowed(actor.base, false));
        if scene_intent.goal == goal::Kind::Territory {
            roster.retain(|a| native::creature(a.base));
        }
        if let Some(pair) = scene_intent.rivals {
            roster.retain(|a| {
                pair.witnesses().contains(&a.id) && !a.inferred_variant() && !a.resident_source
            });
        }
        let challenge = challenge.for_roster(
            roster
                .iter()
                .filter_map(|actor| challenge.planned_level(actor.level, actor.scalable, false)),
        );
        if friendly {
            roster = friendly_sources;
        } else if let Some(Rivals::Patrols([first, _])) = scene_intent.rivals {
            roster.extend(
                friendly_sources
                    .into_iter()
                    .filter(|a| a.id == first && !a.inferred_variant() && !a.resident_source),
            );
        }
        let verified =
            world_roster
                .resident
                .verified_witnesses(player.world, nearby, &roster, |side| {
                    scene_intent.accepts_side(side)
                });
        let scans = self.scans.get_or_insert_with(Box::default);
        let Some(mut commit) = scans.survey(engine, game, manual, player, &cells, nearby) else {
            director.yield_to_activity("incomplete_landscape");
            return Ok(());
        };
        let trigger = request.map_or("automatic", Request::name);
        let allegiance = if matches!(scene_intent.rivals, Some(Rivals::Patrols(_))) {
            "mixed"
        } else if friendly {
            "friendly"
        } else {
            "hostile"
        };
        let (scaling_status, scaling_mismatch) = scaling.err().unwrap_or(("active", 0));
        let travel_mismatch = native::travel_incompatible_entry().unwrap_or_default();
        let plan = commit.plan(
            director,
            &roster,
            placement::Opportunity {
                intent: scene_intent,
                manual,
                member_limit,
                challenge,
                heading: opportunity.heading,
                seed: opportunity.seed,
                teammates: &teammates,
                verified: &verified,
            },
        );
        if plan.members.is_empty() {
            let stage = if plan.eligible_witnesses == 0 {
                "roster"
            } else {
                "placement"
            };
            let mut rejected = BTreeMap::new();
            for reason in nearby.iter().filter_map(Actor::source_rejection) {
                *rejected.entry(reason).or_insert(0) += 1;
            }
            let level = if manual {
                log::Level::Info
            } else {
                log::Level::Debug
            };
            let mut roster_levels = BTreeMap::new();
            let mut scalable = 0;
            let mut within_level = 0;
            let mut scaling_rejected = BTreeMap::new();
            for actor in roster.iter().filter(|actor| actor.world == player.world) {
                scalable += usize::from(actor.scalable);
                if scaling.is_ok()
                    && !actor.friendly
                    && !actor.scalable
                    && let Some(reason) = actor_scaling::source_rejection(actor.base)
                {
                    *scaling_rejected.entry(reason).or_insert(0) += 1;
                }
                let allowance = Budget::for_side(challenge, actor.friendly);
                within_level += usize::from(allowance.planned_cost(actor, false).is_some());
                *roster_levels.entry(actor.level as i64).or_insert(0) += 1;
            }
            let (examined, resident_hostile, resident_friendly) = world_roster.resident.counts();
            log::log!(
                level,
                "[ENCOUNTERS] Encounter deferred trigger={trigger} allegiance={allegiance} stage={stage} strategy={strategy} world={:08X} grid_cells={} nearby={} roster={} resident_examined={examined} resident_hostile={resident_hostile} resident_friendly={resident_friendly} roster_levels={roster_levels:?} scaling={scaling_status} scaling_mismatch={scaling_mismatch:08X} scalable={scalable} scaling_rejected={scaling_rejected:?} pool_reads={pool_reads} pool_sources={pool_sources} hostile_limit=+{} within_level={within_level} eligible_witnesses={} anchors={} ground={} travel_mismatch={travel_mismatch:08X} roster_rejected={rejected:?} placement_rejected={:?}",
                player.world,
                cells.len(),
                nearby.len(),
                roster.len(),
                challenge.ceiling(),
                plan.eligible_witnesses,
                plan.destinations,
                plan.ground_points,
                plan.rejected,
            );
            return Ok(());
        }
        if !commit.clear(plan.members.iter(), &[])? {
            director.yield_to_activity("scene_changed");
            return Ok(());
        }
        let planned = plan.members.len();
        let group_base = self
            .owned
            .iter()
            .filter_map(|member| member.goal.map(|goal| goal.group))
            .max()
            .unwrap_or(0);
        if group_base > u64::MAX - MAX_MEMBERS as u64 {
            return Err("encounter group identifier exhausted");
        }
        let mut occupied = [false; MAX_MEMBERS];
        let mut approved = 0;
        let mut cast = [0; MAX_SCENE_MEMBERS];
        let mut first_goal = None;
        let mut first_band = Band::Medium;
        let mut goal_actors = 0;
        let mut approach_actors = 0;
        let mut stale_plans = 0;
        let mut missing_refs = 0;
        let mut reaction_rejections = 0;
        let mut reaction_unverified = 0;
        let mut reaction_retries = 0;
        let mut spent = [0u16; 2];
        let mut elite = false;
        let mut fight_scene = plan.fight_scene;
        let mut pending = VecDeque::from(plan.members);
        let mut rival_actors = [None; MAX_SCENE_MEMBERS];
        let mut refresh = false;
        let mut leads = [None::<Actor>; MAX_MEMBERS];
        let mut stale_sources = BTreeSet::new();
        let mut unconfirmed_bases = BTreeSet::new();
        let result = (|| {
            while let Some(planned_intent) = pending.pop_front() {
                if self.owned.len() == MAX_OWNED {
                    break;
                }
                if refresh
                    && !manual
                    && !commit.clear(
                        std::iter::once(&planned_intent).chain(&pending),
                        &self.owned[already_owned..],
                    )?
                {
                    director.yield_to_activity("arrival_during_placement");
                    break;
                }
                refresh = false;
                let mut intent = planned_intent;
                // A missing rival cannot be replaced by a different source
                // or silently turn a crossing into an ordinary hostile spawn.
                if scene_intent.rivals.is_some()
                    && intent.site * scene_intent.members + usize::from(intent.support) != approved
                {
                    break;
                }
                let friendly = scene_intent.friendly_at(intent.site);
                let allegiance = if friendly { "friendly" } else { "hostile" };
                let allowance = Budget::for_side(challenge, friendly);
                let committed_cost = spent[usize::from(friendly)];
                let lead = leads[intent.site];
                if intent.support && lead.is_none() {
                    continue;
                }
                let resident = &mut world_roster.resident;
                if stale_sources.contains(&intent.witness.provenance())
                    || unconfirmed_bases.contains(&intent.witness.base)
                    || !resident.reaction_allowed(intent.witness.base, friendly)
                    || lead.is_some_and(|lead| !lead.compatible_with(&intent.witness))
                {
                    if scene_intent.rivals.is_some() || reaction_retries == REACTION_RETRIES {
                        continue;
                    }
                    let formation =
                        intent.support || pending.iter().any(|member| member.site == intent.site);
                    let covered = placement::rollback_site(intent.anchor.point, player.point);
                    let Some(replacement) = placement::reaction_replacement(
                        intent,
                        &roster,
                        lead,
                        formation,
                        opportunity.seed,
                        |actor| {
                            if stale_sources.contains(&actor.provenance())
                                || unconfirmed_bases.contains(&actor.base)
                                || !resident.reaction_allowed(actor.base, friendly)
                                || allowance
                                    .planned_cost(actor, intent.support)
                                    .is_none_or(|cost| committed_cost + cost > allowance.limit())
                            {
                                return None;
                            }
                            let established = verified.contains(&(actor.base, actor.id))
                                || resident.reaction_verified(actor.base, friendly);
                            if !established && !covered {
                                return None;
                            }
                            let rank = director.candidate_score(
                                actor,
                                allowance,
                                scene_intent,
                                usize::from(formation) + 1,
                                intent.support,
                            )?;
                            Some((rank, established))
                        },
                    ) else {
                        continue;
                    };
                    intent.witness = replacement;
                    reaction_retries += 1;
                }
                if !intent.witness.can_place()
                    || intent.witness.pool().is_some_and(|list| {
                        !native::authored_pool_entries(list).contains(&intent.witness.base)
                    })
                {
                    stale_sources.insert(intent.witness.provenance());
                    stale_plans += 1;
                    pending.push_front(planned_intent);
                    continue;
                }
                let anchor = intent.anchor;
                if native::anchor_point(anchor).is_none_or(|point| {
                    (point - anchor.point).length() > 32.0
                        || !placement::fits(point, intent.witness.base)
                }) {
                    stale_plans += 1;
                    continue;
                }
                let witness = intent.witness.id;
                let live_reaction = if !intent.witness.dead
                    && native::attached(intent.witness.world, intent.witness.cell)
                    && native::witness_base(witness, intent.witness.world)
                        == Some(intent.witness.base)
                {
                    engine.reaction(game, witness).unwrap_or(None)
                } else {
                    None
                };
                let live_side = live_reaction
                    .as_ref()
                    .and_then(|reaction| reaction.allegiance(native::allows_neutral(witness)));
                if let Some(side) = live_side
                    && side != friendly
                {
                    log::debug!(
                        "[ENCOUNTERS] Witness reaction changed ref={witness:08X} base={:08X} wanted={allegiance} reaction={live_reaction:?}",
                        intent.witness.base,
                    );
                    stale_sources.insert(intent.witness.provenance());
                    reaction_rejections += 1;
                    pending.push_front(planned_intent);
                    continue;
                }
                let evidence = if live_side.is_some() {
                    "live_witness"
                } else if resident.reaction_verified(intent.witness.base, friendly) {
                    "verified_base"
                } else {
                    "provisional"
                };
                if evidence == "provisional"
                    && !placement::rollback_site(anchor.point, player.point)
                {
                    stale_sources.insert(intent.witness.provenance());
                    stale_plans += 1;
                    pending.push_front(planned_intent);
                    continue;
                }
                let Some(level) = allowance.planned_level(&intent.witness, intent.support) else {
                    continue;
                };
                if let Some(pair) = scene_intent.rivals
                    && (live_side != Some(friendly)
                        || engine.opposed(game, pair.witnesses()) != Some(true))
                {
                    break;
                }
                let source = intent.witness.base;
                let mut candidate = None;
                if level != intent.witness.level
                    && let Some(base) = actor_scaling::create(source, level as i16)
                {
                    match actor_reference::place_at_point(anchor, base) {
                        Some(actor) => {
                            candidate = Some(Owned {
                                source_base: Some(source),
                                ..actor
                            });
                        }
                        None => {
                            if !actor_scaling::release(base, source, level as i16) {
                                log::warn!(
                                    "[ENCOUNTERS] Private base could not be reclaimed after placement failure base={base:08X} source={source:08X}"
                                );
                                missing_refs += 1;
                                continue;
                            }
                        }
                    }
                }
                if candidate.is_none() {
                    if level != intent.witness.level {
                        log::debug!(
                            "[ENCOUNTERS] Private level unavailable base={source:08X} target={level} native_level={}",
                            intent.witness.level,
                        );
                        if allowance
                            .cost(intent.witness.level, intent.support)
                            .is_none_or(|cost| committed_cost + cost > allowance.limit())
                        {
                            missing_refs += 1;
                            continue;
                        }
                    }
                    candidate = actor_reference::place_at_point(anchor, source);
                }
                let Some(actor) = candidate else {
                    missing_refs += 1;
                    continue;
                };
                if actor.id >> 24 != 0xff {
                    return Err("placement returned a non-runtime form");
                }
                refresh = true;
                // Register the native result before any further fallible operation.
                self.owned.push(Member {
                    stock: 0,
                    saw_target: false,
                    actor,
                    cell: anchor.cell,
                    origin: actor_reference::actor_origin(actor.id),
                    binding: actor_reference::instance(actor.id)
                        .map_or(Binding::Dormant(None), Binding::Live),
                    private_instance: actor.source_base.and_then(|source| {
                        actor_scaling::copy_instance(actor.base, source, level as i16)
                    }),
                    age: 0,
                    approached: false,
                    contact: false,
                    retiring: true,
                    destination: None,
                    leg: goal::Leg::default(),
                    goal: None,
                    level: actor.source_base.map(|_| level as u32),
                    starting_health: None,
                    friendly,
                });
                if let Some(source) = actor.source_base {
                    actor_reload::remember(actor_reload::SavedBase {
                        reference: actor.id,
                        base: actor.base,
                        source,
                        level: level as i16,
                    });
                }
                let name = actor_reference::spawned_name(actor.id);
                let name = name.as_deref().unwrap_or("<unnamed>");
                let Some(placed) = engine.owned(game, actor, false)? else {
                    log::warn!(
                        "[ENCOUNTERS] Spawned reference unavailable for verification trigger={trigger} name={name:?} base={:08X} ref={:08X}",
                        actor.base,
                        actor.id,
                    );
                    continue;
                };
                if placed.combat && !manual {
                    pending.clear();
                }
                let Vec3 { x, y, z } = placed.point;
                let member = self
                    .owned
                    .last_mut()
                    .ok_or("missing just-created encounter member")?;
                member.observe_target(&placed);
                let cost = allowance.cost(placed.level, intent.support);
                let reaction = engine.reaction(game, actor.id).inspect_err(|error| {
                    log::debug!(
                        "[ENCOUNTERS] Allegiance read deferred source_base={source:08X} ref={:08X} reason={error}",
                        actor.id,
                    );
                }).unwrap_or(None);
                let actual_allegiance = reaction
                    .as_ref()
                    .and_then(|reaction| reaction.allegiance(native::allows_neutral(actor.id)));
                let allegiance_verified = actual_allegiance == Some(friendly);
                if actual_allegiance.is_none() {
                    unconfirmed_bases.insert(source);
                    reaction_unverified += 1;
                } else if !allegiance_verified {
                    reaction_rejections += 1;
                }
                let pose_verified = !(placed.dead
                    || placed.disabled
                    || placed.world != anchor.world
                    || placed.cell != anchor.cell
                    || (placed.point - anchor.point).length() > 96.0);
                if pose_verified {
                    resident.learn_reaction(intent.witness, actual_allegiance);
                } else if !allegiance_verified {
                    stale_sources.insert(intent.witness.provenance());
                }
                let sides_verified = rival_actors.iter().flatten().all(|&(site, other)| {
                    engine.opposed(game, [other, actor.id]) == Some(site != intent.site)
                });
                if !sides_verified {
                    log::debug!(
                        "[ENCOUNTERS] Rival sides not confirmed ref={:08X}",
                        actor.id
                    );
                }
                if !pose_verified
                    || !sides_verified
                    || !allegiance_verified
                    || (actor.source_base.is_some() && placed.level != level)
                    || cost.is_none_or(|cost| committed_cost + cost > allowance.limit())
                {
                    log::warn!(
                        "[ENCOUNTERS] Placement verification failed trigger={trigger} allegiance={allegiance} evidence={evidence} source_base={source:08X} allegiance_verified={allegiance_verified} pose_verified={pose_verified} reaction={reaction:?} name={name:?} base={:08X} ref={:08X} world={:08X} cell={:08X} level={} x={x:.1} y={y:.1} z={z:.1}",
                        actor.base,
                        actor.id,
                        placed.world,
                        placed.cell,
                        placed.level,
                    );
                    if !placed.combat
                        && placement::rollback_site(placed.point, player.point)
                        && member.request_retirement(engine, game)?
                    {
                        if actor.source_base.is_none() {
                            self.owned.pop();
                        }
                        if !allegiance_verified {
                            pending.push_front(planned_intent);
                        }
                    }
                    continue;
                }
                if scene_intent.rivals.is_some() {
                    rival_actors[approved] = Some((intent.site, actor.id));
                }
                if !intent.support {
                    leads[intent.site] = Some(intent.witness);
                }
                occupied[intent.site] = true;
                if approved == 0 {
                    first_goal = intent.goal.map(|route| route.kind);
                    first_band =
                        placement::band_at((placed.point - player.point).horizontal_length());
                }
                cast[approved] = intent.witness.family;
                approved += 1;
                member.retiring = false;
                member.stock = director.allocate_stock();
                member.publish_stock();
                spent[usize::from(friendly)] += cost.unwrap_or_default();
                elite |= !friendly && challenge.elite(placed.level);
                member.actor.point = [x, y, z];
                member.level = Some(placed.level as u32);
                let starting_health = placed.health as f32;
                member.starting_health = (starting_health.is_finite() && starting_health > 0.0)
                    .then_some(starting_health);
                if let Some(route) = intent.goal {
                    goal_actors += 1;
                    member.goal = Some(goal::Progress::new(
                        // Duels share a loss response. Each patrol handles
                        // its own casualties independently of its opponent.
                        group_base
                            + 1
                            + if matches!(scene_intent.rivals, Some(Rivals::Duel(_))) {
                                0
                            } else {
                                intent.site as u64
                            },
                        route,
                    ));
                } else {
                    member.destination = intent.destination;
                    approach_actors += usize::from(intent.destination.is_some());
                }
                let goal_name = intent.goal.map_or_else(
                    || {
                        if intent.destination.is_some() {
                            "approach"
                        } else {
                            "native_ai"
                        }
                    },
                    |route| route.kind.name(),
                );
                if intent
                    .goal
                    .is_some_and(|route| route.kind == goal::Kind::Investigate)
                    && let Some(scene) = fight_scene.take()
                {
                    director.consume_fight_scene();
                    log::debug!("[ENCOUNTERS] Investigating fight scene ref={scene:08X}");
                }
                let native_fallback = !friendly && challenge.native_fallback(placed.level);
                log::info!(
                    "[ENCOUNTERS] Spawned trigger={trigger} allegiance={allegiance} evidence={evidence} goal={goal_name} group={} role={:?} support={} name={name:?} base={:08X} source_base={:08X} ref={:08X} world={:08X} cell={:08X} authored_level={} level={} offset={:+} native_fallback={native_fallback} health={:.1} x={x:.1} y={y:.1} z={z:.1} site={} witness={:08X} witness_cell={:08X} witness_distance={:.0} list={:08X} inferred={} resident_source={} distance={:.0} travel_to={:08X} patrol_to={:08X} exit={:08X}",
                    member.goal.map_or(0, |goal| goal.group),
                    intent.goal.map(|route| route.role),
                    intent.support,
                    actor.base,
                    actor.source_base.unwrap_or(actor.base),
                    actor.id,
                    placed.world,
                    placed.cell,
                    intent.witness.level,
                    placed.level,
                    placed.level - player.level,
                    placed.health,
                    intent.site + 1,
                    intent.witness.id,
                    intent.witness.cell,
                    (intent.witness.point - placed.point).length(),
                    intent.witness.pool().unwrap_or_default(),
                    intent.witness.inferred_variant(),
                    intent.witness.resident_source,
                    (placed.point - player.point).length(),
                    intent
                        .goal
                        .map(|route| route.stop)
                        .or(intent.destination)
                        .map_or(0, |anchor| anchor.id),
                    intent
                        .goal
                        .and_then(|route| route.next)
                        .map_or(0, |anchor| anchor.id),
                    intent.goal.map_or(0, |route| route.exit.id),
                );
            }
            Ok(())
        })();
        if scene_intent.rivals.is_some() && approved != planned {
            for member in &mut self.owned[already_owned..] {
                if let Some(goal) = &mut member.goal {
                    goal.withdraw();
                }
            }
        }
        let committed: Vec<_> = plan
            .sites
            .into_iter()
            .zip(occupied)
            .filter_map(|(site, occupied)| occupied.then_some(site))
            .collect();
        if !committed.is_empty() {
            director.record_sites(player.world, &committed);
            director.record_encounter(
                SceneRecord {
                    world: player.world,
                    goal: first_goal,
                    friendly: spent[0] == 0,
                    sites: committed.len() as u8,
                    members: approved as u8,
                    band: first_band,
                    cast,
                },
                elite,
            );
            let outcome = if approved == planned {
                "Committed"
            } else {
                "Partial"
            };
            log::info!(
                "[ENCOUNTERS] {outcome} trigger={trigger} allegiance={allegiance} strategy={strategy} requested_sites={} requested_per_site={} teammates={} sites={} planned={planned} new_actors={approved} goal_actors={goal_actors} approach_actors={approach_actors} reaction_rejections={reaction_rejections} reaction_unverified={reaction_unverified} reaction_retries={reaction_retries} owned_actors={} scaling={scaling_status} scaling_mismatch={scaling_mismatch:08X} travel_mismatch={travel_mismatch:08X}",
                scene_intent.sites,
                scene_intent.members,
                teammates.len(),
                committed.len(),
                self.owned.len()
            );
        } else if result.is_ok() {
            log::info!(
                "[ENCOUNTERS] Encounter deferred trigger={trigger} allegiance={allegiance} stage=commit strategy={strategy} planned={planned} stale_plans={stale_plans} missing_refs={missing_refs} reaction_rejections={reaction_rejections} reaction_unverified={reaction_unverified} reaction_retries={reaction_retries} scaling={scaling_status} scaling_mismatch={scaling_mismatch:08X} travel_mismatch={travel_mismatch:08X}"
            );
        }
        result
    }

    fn update_owned(
        &mut self,
        engine: &Interfaces,
        game: &Game,
        world: u32,
        player: Vec3,
        enabled: bool,
        coverage: Option<&[u32]>,
    ) -> EngineResult<LiveEncounters> {
        self.reclaim_detached_bases();
        let mut passage = self.scans.get_or_insert_with(Box::default).passage(
            world,
            player,
            coverage,
            &self.nearby,
            &self.owned,
        );
        let mut live = LiveEncounters::default();
        let mut losses = Vec::new();
        let mut read_error = None;
        let mut index = 0;
        while index < self.owned.len() {
            let member = &mut self.owned[index];
            if member.binding == Binding::Deleting && actor_reference::marked_deleted(member.actor)
            {
                index += 1;
                continue;
            }
            let proof = match member.binding {
                Binding::Live(_) => match member.verify_instance() {
                    Err(PoseError::Reallocated) if member.private_instance.is_some() => {
                        member.rebind()
                    }
                    proof => proof.map(|_| ()),
                },
                _ => member.rebind(),
            };
            if let Err(reason) = proof {
                if member.awaiting_pose(reason) {
                    if matches!(member.binding, Binding::Live(_)) {
                        actor_reload::suspend_stock(member.actor.id, member.stock);
                    }
                    member.defer_binding(reason);
                    index += 1;
                    continue;
                }
                if !member.retiring
                    && let Some(goal) = member.goal
                {
                    losses.push(goal.group);
                }
                let level = if matches!(reason, PoseError::Unavailable | PoseError::Deleted) {
                    log::Level::Debug
                } else {
                    log::Level::Warn
                };
                log::log!(
                    level,
                    "[ENCOUNTERS] Released encounter identity ref={:08X} base={:08X} world={:08X} cell={:08X} state={} reason={reason}",
                    member.actor.id,
                    member.actor.base,
                    member.actor.world,
                    member.cell,
                    member.binding.name(),
                );
                actor_reload::forget_pair(member.actor.id, member.actor.base);
                if let Some(base) = member.private_base() {
                    if let Some(instance) = member.private_instance {
                        self.detached_bases.push((base, instance));
                    }
                }
                self.owned.swap_remove(index);
                continue;
            }
            let sample = engine.owned(game, member.actor, false);
            let Ok(Some(placed)) = sample else {
                if let Err(reason) = sample {
                    read_error.get_or_insert(reason);
                }
                if member.actor.world == world
                    && !member.friendly
                    && (Vec3::new(
                        member.actor.point[0],
                        member.actor.point[1],
                        member.actor.point[2],
                    ) - player)
                        .length()
                        <= LIVE_PRESSURE_RADIUS
                {
                    live.hostile = true;
                }
                index += 1;
                continue;
            };
            if member.origin.is_none() {
                member.origin = actor_reference::actor_origin(member.actor.id);
                member.publish_stock();
            }
            member.observe_target(&placed);
            member.age = member.age.saturating_add(1);
            if (placed.dead || placed.disabled)
                && !member.retiring
                && let Some(goal) = &mut member.goal
            {
                if goal.withdraw() {
                    losses.push(goal.group);
                }
            }
            let same_world = placed.world == world;
            let distance = (placed.point - player).length();
            member.approached |= same_world && distance < 1600.0;
            if placed.party_target && !member.contact {
                member.contact = true;
                if !member.friendly
                    && let Some(director) = &mut self.director
                {
                    director.record_contact(native::family(
                        member.actor.source_base.unwrap_or(member.actor.base),
                        None,
                    ));
                }
                log::info!("[ENCOUNTERS] Party contact ref={:08X}", member.actor.id);
            }
            if !placed.dead
                && let Some(goal) = &mut member.goal
                && member
                    .starting_health
                    .is_some_and(|health| placed.health <= f64::from(health) * 0.35)
            {
                goal.withdraw();
            }
            member.actor.world = placed.world;
            member.actor.point = [placed.point.x, placed.point.y, placed.point.z];
            member.cell = placed.cell;
            let level_changed = !member.friendly
                && member
                    .level
                    .is_some_and(|level| f64::from(level) != placed.level);
            if level_changed && !placed.dead && !member.retiring {
                log::warn!(
                    "[ENCOUNTERS] Native level changed ref={:08X} planned={:?} current={}; retiring when safe",
                    member.actor.id,
                    member.level,
                    placed.level
                );
            }
            let routed = member.goal.is_some() || member.destination.is_some();
            let route_expired = routed && member.age > goal::ENCOUNTER_LIFETIME;
            if route_expired && !member.retiring && !placed.dead {
                log::debug!(
                    "[ENCOUNTERS] Travel state=encounter_lifetime ref={:08X} age={}",
                    member.actor.id,
                    member.age,
                );
            }
            member.retiring |= placed.disabled
                || !enabled
                || !same_world
                || level_changed
                || route_expired
                || (!routed
                    && ((member.approached && distance > 4500.0)
                        || (member.age > 90 && distance > 7500.0)
                        || (!member.approached
                            && member.age > goal::ENCOUNTER_LIFETIME
                            && distance > 1200.0)));

            if member.retiring {
                if !placed.combat
                    && (!same_world || distance > 1200.0)
                    && (!same_world
                        || !native::attached(placed.world, placed.cell)
                        || encounter_has_cover(placed.point))
                    && member.request_retirement(engine, game).unwrap_or(false)
                    && member.actor.source_base.is_none()
                {
                    self.owned.swap_remove(index);
                    continue;
                }
            } else if coverage.is_none() {
                member.pause_travel();
            } else if let Some(goal) = &mut member.goal {
                if !placed.dead {
                    let start = Anchor {
                        id: member.actor.id,
                        world: placed.world,
                        cell: placed.cell,
                        point: placed.point,
                    };
                    member.retiring =
                        goal.advance(&mut member.leg, start, placed.combat, &mut passage);
                }
            } else if let Some(destination) = member.destination
                && !placed.dead
            {
                member.update_travel(destination, placed.combat, &mut passage);
            }
            // Completed goals and corpses remain owned through safe retirement.
            if same_world && !placed.dead && !placed.disabled {
                if placed.party_target {
                    live.hostile = true;
                } else if !member.retiring && distance <= LIVE_PRESSURE_RADIUS {
                    live.friendly |= member.friendly;
                    live.hostile |= !member.friendly;
                }
            }
            index += 1;
        }
        if !losses.is_empty() {
            for member in &mut self.owned {
                if let Some(goal) = &mut member.goal
                    && losses.contains(&goal.group)
                {
                    goal.withdraw();
                }
            }
        }
        if let Some(reason) = read_error {
            self.report_sample_error(reason);
        }
        Ok(live)
    }

    fn reclaim_detached_bases(&mut self) {
        if self.detached_bases.is_empty() {
            return;
        }
        let now = Instant::now();
        if self.next_base_reclaim.is_some_and(|next| now < next) {
            return;
        }
        self.next_base_reclaim = Some(now + SAMPLE_ERROR_DELAY);
        let active = &self.owned;
        self.detached_bases.retain(|(base, instance)| {
            actor_scaling::copy_instance(base.base, base.source, base.level) == Some(*instance)
                && (!actor_reference::gone(base.reference)
                    || active.iter().any(|member| member.actor.base == base.base)
                    || !actor_scaling::release(base.base, base.source, base.level))
        });
    }
}

#[derive(Clone, Copy)]
struct MemberPlan {
    anchor: Anchor,
    witness: Actor,
    site: usize,
    destination: Option<Anchor>,
    goal: Option<goal::Route>,
    support: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Binding {
    Live(usize),
    Dormant(Option<usize>),
    Saved,
    Deleting,
}

impl Binding {
    fn name(self) -> &'static str {
        match self {
            Self::Live(_) => "live",
            Self::Dormant(_) => "streamed",
            Self::Saved => "save_restore",
            Self::Deleting => "delete_pending",
        }
    }

    fn instance(self) -> Option<usize> {
        match self {
            Self::Live(instance) => Some(instance),
            Self::Dormant(instance) => instance,
            _ => None,
        }
    }
}

#[derive(Clone)]
struct Member {
    stock: u32,
    saw_target: bool,
    actor: Owned,
    cell: u32,
    origin: Option<actor_reference::ActorOrigin>,
    binding: Binding,
    private_instance: Option<usize>,
    age: u16,
    approached: bool,
    contact: bool,
    retiring: bool,
    destination: Option<Anchor>,
    leg: goal::Leg,
    goal: Option<goal::Progress>,
    level: Option<u32>,
    starting_health: Option<f32>,
    friendly: bool,
}

impl Member {
    fn publish_stock(&self) {
        actor_reload::track(
            self.actor,
            self.stock,
            self.binding,
            self.origin,
            self.private_instance,
        );
    }

    fn observe_target(&mut self, placed: &engine::Placed) {
        if !self.saw_target && placed.combat && placed.target != 0 {
            self.saw_target = true;
            log::info!(
                "[ENCOUNTERS] First observed combat target ref={:08X} target={:08X} party={}",
                self.actor.id,
                placed.target,
                placed.party_target
            );
        }
    }

    fn private_base(&self) -> Option<actor_reload::SavedBase> {
        Some(actor_reload::SavedBase {
            reference: self.actor.id,
            base: self.actor.base,
            source: self.actor.source_base?,
            level: i16::try_from(self.level?).ok()?,
        })
    }

    fn awaiting_pose(&self, reason: PoseError) -> bool {
        match reason {
            PoseError::Unavailable | PoseError::Incomplete(_) => {
                actor_reference::has_change_record(self.actor.id) == Some(true)
            }
            PoseError::Detached(instance) => {
                self.binding.instance() == Some(instance)
                    || actor_reference::has_change_record(self.actor.id) == Some(true)
            }
            _ => false,
        }
    }

    fn defer_binding(&mut self, reason: PoseError) {
        if let Binding::Live(instance) = self.binding {
            log::debug!(
                "[ENCOUNTERS] Encounter member dormant ref={:08X} reason={reason}",
                self.actor.id,
            );
            self.binding = Binding::Dormant(Some(instance));
            self.pause_travel();
        }
    }

    /// Copy verified poses and preserve dormant rows only while Fallout has a
    /// change record. A conflicting registered form never enters the co-save.
    fn save_snapshot(&self) -> Option<Self> {
        let mut saved = self.clone();
        saved.private_instance = None;
        if self.binding == Binding::Deleting && actor_reference::marked_deleted(self.actor) {
            return Some(saved);
        }
        let mut pose = match self.binding {
            Binding::Live(_) => self.verify_instance(),
            _ => actor_reference::saved_pose(self.actor)
                .and_then(|pose| self.rebind_proof(&pose).map(|_| pose.anchor)),
        };
        if matches!(pose, Err(PoseError::Reallocated)) && self.private_instance.is_some() {
            pose = actor_reference::saved_pose(self.actor)
                .and_then(|pose| self.rebind_proof(&pose).map(|_| pose.anchor));
        }
        match pose {
            Ok(pose) => saved.record_pose(pose),
            Err(reason)
                if self.awaiting_pose(reason)
                    && actor_reference::has_change_record(self.actor.id) == Some(true) => {}
            Err(_) => return None,
        }
        Some(saved)
    }

    /// Check the registered object and its native start record before any
    /// live ownership action. Runtime addresses never enter the co-save.
    fn verify_instance(&self) -> Result<Anchor, PoseError> {
        let pose = actor_reference::saved_pose(self.actor)?;
        if self.binding != Binding::Live(pose.instance) {
            return Err(PoseError::Reallocated);
        }
        if self.actor.source_base.is_some() && self.private_instance != Some(pose.base_instance) {
            return Err(PoseError::Invalid("private_base_instance_changed"));
        }
        if self.origin.is_some() && actor_reference::actor_origin(self.actor.id) != self.origin {
            return Err(PoseError::Invalid("starting_location_changed"));
        }
        Ok(pose.anchor)
    }

    fn request_retirement(&mut self, engine: &Interfaces, game: &Game) -> EngineResult<bool> {
        self.verify_instance()
            .map_err(|_| "retirement identity changed")?;
        engine.owned(game, self.actor, true)?;
        let retired =
            actor_reference::marked_deleted(self.actor) || actor_reference::gone(self.actor.id);
        if retired && self.actor.source_base.is_none() {
            actor_reload::forget_pair(self.actor.id, self.actor.base);
        }
        if self.actor.source_base.is_some() && retired {
            self.binding = Binding::Deleting;
        }
        Ok(retired)
    }

    fn record_pose(&mut self, pose: Anchor) {
        self.actor.world = pose.world;
        self.actor.point = [pose.point.x, pose.point.y, pose.point.z];
        self.cell = pose.cell;
    }

    fn rebind_proof(&self, observed: &actor_reference::Pose) -> Result<&'static str, PoseError> {
        let pose = observed.anchor;
        if pose.world != self.actor.world {
            return Err(PoseError::Invalid("world_changed"));
        }
        let [x, y, z] = self.actor.point;
        let saved_point = Vec3::new(x, y, z);
        let origin = actor_reference::actor_origin(self.actor.id);
        let nearby_pose = (pose.point - saved_point).length() <= 512.0;
        let rebuilt_origin = origin.is_some_and(|origin| {
            origin.world == pose.world && origin.position.map(f32::from_bits) == [x, y, z]
        });
        if self.actor.source_base.is_some() {
            if self.private_instance == Some(observed.base_instance)
                && actor_reload::owns_pair(self.actor.id, self.actor.base)
            {
                Ok("private_actor_base")
            } else {
                Err(PoseError::Invalid("private_base_instance_changed"))
            }
        } else if self.binding.instance() == Some(observed.instance)
            && (self.origin.is_none() || origin == self.origin)
        {
            Ok("same_instance")
        } else if nearby_pose && origin.is_some() && origin == self.origin {
            Ok("starting_location")
        } else if nearby_pose && rebuilt_origin {
            Ok("rebuilt_starting_location")
        } else if pose.cell == self.cell
            && pose.point == saved_point
            && (self.origin.is_none() || origin.is_none())
        {
            Ok("exact_saved_pose")
        } else {
            Err(PoseError::Invalid(if !nearby_pose {
                "position_changed"
            } else if pose.cell != self.cell {
                "cell_changed_without_origin_match"
            } else if self.origin.is_none() || origin.is_none() {
                "pose_changed_without_origin"
            } else {
                "starting_location_changed"
            }))
        }
    }

    fn rebind(&mut self) -> Result<(), PoseError> {
        let observed = actor_reference::saved_pose(self.actor)?;
        let proof = self.rebind_proof(&observed)?;
        let previous = self.binding.name();
        self.record_pose(observed.anchor);
        self.origin = actor_reference::actor_origin(self.actor.id);
        self.binding = Binding::Live(observed.instance);
        self.publish_stock();
        self.pause_travel();
        log::debug!(
            "[ENCOUNTERS] Rebound encounter member ref={:08X} state={previous} proof={proof}",
            self.actor.id
        );
        Ok(())
    }

    fn pause_travel(&mut self) {
        self.leg.pause();
        if let Some(goal) = &mut self.goal {
            goal.reset_observation();
        }
    }

    fn update_travel(&mut self, destination: Anchor, combat: bool, passage: &mut goal::Passage) {
        let [x, y, z] = self.actor.point;
        let start = Anchor {
            id: self.actor.id,
            world: self.actor.world,
            cell: self.cell,
            point: Vec3::new(x, y, z),
        };
        match self.leg.advance(start, destination, combat, passage) {
            goal::Outcome::Pending => {}
            goal::Outcome::Arrived => self.destination = None,
            goal::Outcome::Failed => {
                self.destination = None;
                self.retiring = true;
            }
        }
    }
}
