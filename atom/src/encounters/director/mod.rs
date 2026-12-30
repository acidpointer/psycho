//! Pacing and local history for the encounter director. This module owns
//! copied game values and policy. The native adapter owns spawn and deletion.

pub(super) mod activity;
pub(super) mod strategies;

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use super::engine::{Actor, Player, Rivals};
use super::goal;
use super::threat::{Budget, Challenge, ELITE_MIN, LevelDraw};
use super::wire::{Reader, Writer, cast_slots};
use super::{Anchor, Band, EncounterConfig, MAX_MEMBERS, MAX_SCENE_MEMBERS, Request};
use crate::camera::third_person::Vec3;
use strategies::{Approach, Context, STRATEGIES, SceneIntent};

const HISTORY_LIMIT: usize = 128;
const LOCAL_LIMIT: usize = 3;
const AREA_DISTANCE: f32 = 4096.0;
const SAME_SPOT_DISTANCE: f32 = 256.0;
const LOCAL_COOLDOWN: u64 = 240;
const REUSE_COOLDOWN: u64 = 1800;
const TRAVEL_RESET: f32 = 3072.0;
const SEARCH_RETRY: u64 = 10;
const RECOVERY: u64 = 30;
const ELITE_SPACING: u64 = 600;
const OPPORTUNITY_LIFETIME: u64 = 90;
const SCENE_LIFETIME: u64 = LOCAL_COOLDOWN;
const RECENT_SCENES: usize = 8;
const MANUAL_STREAM: u64 = 0x9e37_79b9_7f4a_7c15;

/// Inputs collected by the session at one playable sample.
#[derive(Clone, Copy)]
pub(super) struct Situation {
    pub player: Player,
    pub threats: usize,
    pub complete: bool,
    pub owned_pressure: bool,
    pub member_limit: usize,
    pub hostile: bool,
    pub friendly: bool,
    pub scene: Option<Anchor>,
    pub rivals: Option<Rivals>,
    pub creatures: bool,
}

#[derive(Clone, Copy)]
struct Pending {
    config: EncounterConfig,
    strategy: usize,
    intent: SceneIntent,
    heading: Option<Vec3>,
    draw: LevelDraw,
    seed: u64,
}

/// One authorized placement attempt. The seed isolates spatial retries from pacing.
pub(super) struct Opportunity {
    pub name: &'static str,
    pub intent: SceneIntent,
    pub heading: Option<Vec3>,
    pub challenge: Challenge,
    pub seed: u64,
}

pub(super) type CastRank = (f64, u8, f64);

/// Actual composition of a committed scene. Cast keys are remappable FormIDs
/// or a creature model key. A zero cast slot is unused.
#[derive(Clone, Copy)]
pub(super) struct SceneRecord {
    pub world: u32,
    pub goal: Option<goal::Kind>,
    pub friendly: bool,
    pub sites: u8,
    pub members: u8,
    pub band: Band,
    pub cast: [u64; MAX_SCENE_MEMBERS],
}

#[derive(Clone, Copy)]
struct Spot {
    world: u32,
    point: Vec3,
    used_at: u64,
    visits: u8,
    departed: bool,
}

impl Spot {
    fn near(&self, world: u32, point: Vec3, radius: f32) -> bool {
        self.world == world && (self.point - point).length() <= radius
    }

    fn reclaimable(&self, seconds: u64) -> bool {
        self.departed && seconds - self.used_at >= REUSE_COOLDOWN
    }
}

#[derive(Clone, Copy)]
struct Interval {
    limits: (u16, u16),
    started_at: u64,
    due_at: u64,
}

#[derive(Clone)]
pub(super) struct Director {
    last_stock: u32,
    seconds: u64,
    cooldown: u64,
    quiet: f64,
    calm: u64,
    search_after: u64,
    interval: Option<Interval>,
    journey_start: Option<Vec3>,
    suspended: bool,
    last_player: Option<Player>,
    heading: Option<Vec3>,
    fight: Option<Fight>,
    recent_fight: Option<(u64, u8)>,
    recent_fight_at: u64,
    recent_actors: VecDeque<(u64, u64)>,
    spots: Vec<Spot>,
    random: u64,
    manual_random: Option<u64>,
    split_after: u64,
    pending: Option<Pending>,
    elite_after: u64,
    recent_scenes: VecDeque<(u64, SceneRecord)>,
    fight_scene: Option<(Anchor, u64)>,
    peaceful_until: u64,
}

#[derive(Clone)]
struct Fight {
    began_at: u64,
    damage: f64,
    starting_health: f64,
    peak_threats: usize,
    // Reference identity proves one fight; family describes repetition across fights.
    opponent: Option<(u32, u64)>,
    complete: bool,
}

impl Fight {
    fn low_pressure(&self, seconds: u64) -> bool {
        self.opponent.is_some()
            && self.complete
            && seconds - self.began_at <= 18
            && self.peak_threats == 1
            && self.damage <= self.starting_health * 0.12
    }
}

impl Default for Director {
    fn default() -> Self {
        Self {
            last_stock: 0,
            seconds: 0,
            cooldown: 45,
            quiet: 0.0,
            calm: 0,
            search_after: 0,
            interval: None,
            journey_start: None,
            suspended: false,
            last_player: None,
            heading: None,
            fight: None,
            recent_fight: None,
            recent_fight_at: 0,
            recent_actors: VecDeque::new(),
            spots: Vec::new(),
            split_after: 0,
            pending: None,
            elite_after: 0,
            manual_random: None,
            recent_scenes: VecDeque::new(),
            fight_scene: None,
            peaceful_until: 0,
            random: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(1, |value| value.as_nanos() as u64 | 1),
        }
    }
}

impl Director {
    pub(super) fn pause(&mut self) {
        self.yield_to_activity("suspended");
        self.fight_scene = None;
        self.suspended = true;
        self.heading = None;
    }

    pub(super) fn observe(
        &mut self,
        player: Player,
        threats: usize,
        opponent: Option<(u32, u64)>,
        complete: bool,
    ) {
        self.seconds += 1;
        let previous = self.last_player.replace(player);
        let suspended = std::mem::take(&mut self.suspended);
        let traveled = previous
            .filter(|before| before.world == player.world)
            .map(|before| (before.point - player.point).length());
        let continuous = !suspended && traveled.is_some_and(|distance| distance <= TRAVEL_RESET);
        self.heading = previous.filter(|_| continuous).and_then(|before| {
            let step = player.point - before.point;
            let distance = step.horizontal_length();
            (distance >= 8.0).then(|| {
                let direction = Vec3::new(step.x / distance, step.y / distance, 0.0);
                self.heading
                    .map_or(direction, |heading| (heading + direction) * 0.5)
            })
        });
        let damage = if continuous {
            previous.map_or(0.0, |before| (before.health - player.health).max(0.0))
        } else {
            0.0
        };
        if traveled.is_some_and(|distance| distance <= TRAVEL_RESET) {
            for spot in &mut self.spots {
                if spot.world != player.world
                    || (spot.point - player.point).length() > AREA_DISTANCE * 2.0
                {
                    spot.departed = true;
                }
            }
        } else if previous.is_some() {
            self.quiet = 0.0;
            self.calm = 0;
            self.journey_start = None;
            self.cooldown = self.cooldown.max(self.seconds + RECOVERY);
            self.interval = None;
            self.peaceful_until = 0;
            self.discard_pending("journey_changed");
            self.fight = None;
            self.recent_fight = None;
            self.fight_scene = None;
        }

        if player.combat || threats != 0 {
            let fight = self.fight.get_or_insert(Fight {
                began_at: self.seconds,
                damage: 0.0,
                starting_health: previous
                    .map_or(player.health, |before| before.health)
                    .max(1.0),
                peak_threats: 0,
                opponent,
                complete,
            });
            fight.complete &= complete && continuous && fight.opponent == opponent;
            fight.damage += damage;
            fight.peak_threats = fight.peak_threats.max(threats);
            return;
        }

        if let Some(mut fight) = self.fight.take() {
            fight.damage += damage;
            self.yield_to_activity("fight_ended");
            let easy = complete && continuous && fight.low_pressure(self.seconds);
            self.recent_fight = fight.opponent.filter(|_| easy).map(|(_, family)| {
                let repeats = self
                    .recent_fight
                    .filter(|_| self.seconds - self.recent_fight_at < LOCAL_COOLDOWN)
                    .filter(|(base, _)| *base == family)
                    .map_or(1, |(_, repeats)| repeats.saturating_add(1));
                (family, repeats)
            });
            self.recent_fight_at = self.seconds;
            log::debug!(
                "[ENCOUNTERS] Fight ended opponent={:08X} seconds={} health_lost={:.1} easy={} repeats={}",
                fight.opponent.map_or(0, |(_, family)| family),
                self.seconds - fight.began_at,
                fight.damage,
                easy,
                self.recent_fight.map_or(0, |(_, repeats)| repeats)
            );
        }
        if !suspended && let Some(distance) = traveled.filter(|distance| *distance <= TRAVEL_RESET)
        {
            self.calm += 1;
            if distance >= 8.0 {
                self.journey_start.get_or_insert(player.point);
                self.quiet += 1.0;
            }
        }
    }

    /// Discard a due draw as well as any partially planned scene. The next
    /// interval starts on a subsequent observation, never during the event.
    pub(super) fn yield_to_activity(&mut self, reason: &'static str) {
        if self.interval.is_some() && self.calm != 0 {
            log::debug!(
                "[ENCOUNTERS] Yield reason={reason} quiet_samples={}",
                self.calm
            );
        }
        self.discard_pending(reason);
        self.interval = None;
        self.cooldown = self.cooldown.max(self.seconds + RECOVERY);
        self.calm = 0;
        self.quiet = 0.0;
        self.journey_start = None;
        self.heading = None;
    }

    pub(super) fn was_in_combat(&self) -> bool {
        self.fight.is_some()
    }

    /// Only a local, eligible death seen during a fight can seed a search.
    fn casualty(&mut self, actor: Anchor) {
        self.fight_scene = Some((actor, self.seconds));
    }

    fn caravan(&mut self) {
        self.peaceful_until = self.seconds + LOCAL_COOLDOWN;
    }

    /// Offer a recent same-world scene once its body is reobserved in place.
    pub(super) fn investigation_site(&self, player: Player, nearby: &[Actor]) -> Option<Anchor> {
        let (scene, observed_at) = self.fight_scene?;
        (self.fight.is_none()
            && self.seconds - observed_at <= SCENE_LIFETIME
            && scene.world == player.world
            && (scene.point - player.point).length() <= AREA_DISTANCE
            && nearby.iter().any(|actor| {
                actor.id == scene.id
                    && actor.world == scene.world
                    && actor.cell == scene.cell
                    && (actor.point - scene.point).length() <= 128.0
                    && actor.dead
                    && actor.activity.scene_source
            }))
        .then_some(scene)
    }

    /// A successful investigation consumes the evidence for further spawns.
    pub(super) fn consume_fight_scene(&mut self) {
        self.fight_scene = None;
    }

    pub(super) fn should_scan(&mut self, config: EncounterConfig, manual: bool) -> bool {
        self.refresh_window(config);
        manual || self.seconds % 5 == 0 || self.heading.is_some() && self.consider(config)
    }

    fn refresh_window(&mut self, config: EncounterConfig) {
        let limits = config.interval_seconds();
        let reason = self.pending.and_then(|pending| {
            if pending.config != config {
                Some("settings_changed")
            } else if self.seconds - pending.draw.opened_at >= OPPORTUNITY_LIFETIME {
                Some("retry_window_elapsed")
            } else {
                None
            }
        });
        if let Some(reason) = reason {
            self.discard_pending(reason);
            self.schedule(limits);
            return;
        }
        if self
            .interval
            .is_none_or(|interval| interval.limits != limits)
        {
            self.schedule(limits);
        }
    }

    fn schedule(&mut self, limits: (u16, u16)) {
        let (minimum, maximum) = limits;
        let delay = u64::from(minimum) + self.roll() % (u64::from(maximum - minimum) + 1);
        self.interval = Some(Interval {
            limits,
            started_at: self.seconds,
            due_at: self.seconds + delay,
        });
        log::debug!("[ENCOUNTERS] Next interval delay={delay}s range={minimum}..={maximum}s");
    }

    /// Gate expensive roster and placement work until an opportunity is due.
    pub(super) fn consider(&self, config: EncounterConfig) -> bool {
        let Some(interval) = self.interval else {
            return false;
        };
        if interval.limits != config.interval_seconds() {
            return false;
        }
        let minimum = u64::from(interval.limits.0);
        if self.seconds
            < self
                .cooldown
                .max(self.search_after)
                .max(interval.started_at + minimum)
        {
            return false;
        }
        self.pending.is_some() || self.seconds >= interval.due_at
    }

    fn repeat_family(&self, config: EncounterConfig) -> Option<u64> {
        self.recent_fight
            .filter(|_| self.seconds - self.recent_fight_at < LOCAL_COOLDOWN)
            .filter(|&(_, repeats)| repeats >= config.repetitive_fights())
            .map(|(family, _)| family)
    }

    /// Rival crossings have their own local spacing. A multi-direction
    /// ambush spends the longer split cooldown independently.
    pub(super) fn rivals_due(&self, world: u32) -> bool {
        !self.recent_scenes.iter().any(|(at, scene)| {
            scene.world == world
                && scene.goal == Some(goal::Kind::Rival)
                && self.seconds - at < LOCAL_COOLDOWN
        })
    }

    fn context(&self, config: EncounterConfig, sample: Situation) -> Context {
        let group = match config.size() {
            0 => 1,
            3 => 3,
            _ => 2,
        };
        Context {
            heading: self.heading.filter(|heading| {
                self.journey_progress() >= AREA_DISTANCE / 2.0 && heading.horizontal_length() >= 0.5
            }),
            long_journey: self.journey_progress() >= AREA_DISTANCE,
            scene: sample.scene,
            rivals: sample.rivals.filter(|pair| {
                sample.complete
                    && self.rivals_due(sample.player.world)
                    && match pair {
                        Rivals::Patrols(_) => {
                            sample.friendly
                                && sample.member_limit >= MAX_SCENE_MEMBERS
                                && matches!(config.size(), 2 | 3)
                        }
                        Rivals::Duel(_) => config.size() == 2 && sample.member_limit >= 2,
                    }
            }),
            creatures: sample.creatures,
            repeat_family: self.repeat_family(config),
            hostile: sample.hostile,
            friendly: sample.friendly,
            calm: self.calm,
            split_capacity: if sample.complete
                && config.size() == 2
                && self.seconds >= self.split_after
            {
                sample.member_limit
            } else {
                0
            },
            group,
            patrol_group: if config.size() == 2 { 3 } else { group },
        }
    }

    /// Translate a console request or advance the single automatic opportunity.
    pub(super) fn opportunity(
        &mut self,
        config: EncounterConfig,
        request: Option<Request>,
        sample: Situation,
    ) -> Option<Opportunity> {
        let context = self.context(config, sample);
        let elite_ready = self.seconds >= self.elite_after;
        if let Some(request) = request {
            let exact = if let Request::Level(offset) = request {
                Some(offset)
            } else {
                None
            };
            if exact.is_some_and(|offset| offset >= ELITE_MIN) && !elite_ready {
                log::info!(
                    "[ENCOUNTERS] Level request deferred offset=+{} elite_cooldown={}s",
                    exact.unwrap_or_default(),
                    self.elite_after - self.seconds,
                );
                return None;
            }
            let random = self
                .manual_random
                .get_or_insert_with(|| (self.random ^ MANUAL_STREAM).max(1));
            let seed = roll(random);
            let band = match seed % 100 {
                0..30 => Band::VeryFar,
                30..85 => Band::Far,
                _ => Band::Medium,
            };
            let mut intent = SceneIntent::manual(request, &context, band);
            let draw = LevelDraw::new(
                sample.player,
                roll(random),
                elite_ready,
                self.seconds,
                config,
            );
            if !intent.friendly && !intent.exact_formation && draw.ceiling >= ELITE_MIN {
                intent.members = 1;
            }
            return Some(Opportunity {
                name: request.name(),
                intent,
                heading: context.heading,
                challenge: Challenge::new(
                    draw,
                    config,
                    sample.threats,
                    exact,
                    intent.exact_formation && (intent.members > 1 || intent.sites > 1),
                    elite_ready,
                ),
                seed,
            });
        }
        self.refresh_window(config);
        if !self.consider(config) {
            return None;
        }
        let fighting = sample.player.combat || sample.threats != 0 || self.was_in_combat();
        if sample.owned_pressure || fighting || !sample.complete {
            self.defer_for_pressure(config);
            return None;
        }
        let previous = self.pending;
        let interval = self.interval?;
        let settled = context.calm >= u64::from(interval.limits.0) / 2;
        let pending = if let Some(pending) = previous {
            let heading_valid = match (pending.heading, context.heading) {
                (Some(before), Some(now)) => before.x * now.x + before.y * now.y > 0.0,
                (Some(_), None) => false,
                _ => true,
            };
            let cast_valid = if pending.intent.friendly {
                context.friendly
            } else {
                context.hostile
            };
            // The roster rotates between attempts. It can briefly have no cast
            // for a scene that still fits the player's activity.
            let proposed = STRATEGIES[pending.strategy].1(&Context {
                hostile: true,
                friendly: true,
                ..context
            });
            if !pending.draw.matches(sample.player)
                || proposed.is_none_or(|(_, intent)| !pending.intent.same_context(intent))
                || (matches!(pending.intent.approach, Approach::Ahead(_)) && !heading_valid)
            {
                self.discard_pending("scene_context_changed");
                self.schedule(config.interval_seconds());
                return None;
            }
            if !cast_valid {
                log::debug!(
                    "[ENCOUNTERS] Opportunity outcome=deferred strategy={} reason=cast_unavailable",
                    STRATEGIES[pending.strategy].0,
                );
                self.search_after = self.seconds + SEARCH_RETRY;
                return None;
            }
            pending
        } else {
            // Count outcomes, not just repeated goals. A guard, a hunt and
            // a split are all pressure on the party. Give other available
            // scenes the next draw without changing the quiet roll.
            let vary_pressure = (context.friendly || context.rivals.is_some())
                && self
                    .recent_scenes
                    .iter()
                    .rev()
                    .find(|(_, scene)| scene.world == sample.player.world)
                    .is_some_and(|(at, scene)| {
                        !scene.friendly
                            && scene.goal != Some(goal::Kind::Rival)
                            && self.seconds - at <= u64::from(interval.limits.1) + LOCAL_COOLDOWN
                    });
            let mut proposals = [(0u64, None); STRATEGIES.len()];
            let mut total = 0;
            for (index, &(_, strategy)) in STRATEGIES.iter().enumerate() {
                let Some((weight, intent)) = strategy(&context) else {
                    continue;
                };
                if !settled || (vary_pressure && !intent.friendly && intent.rivals.is_none()) {
                    continue;
                }
                let weight =
                    self.scene_weight(sample.player.world, intent, u64::from(weight.get()));
                // A caravan that just passed counts toward peaceful variety.
                let weight = if intent.friendly && self.seconds < self.peaceful_until {
                    weight.div_ceil(2)
                } else {
                    weight
                };
                proposals[index] = (weight, Some(intent));
                total += weight;
            }
            if total == 0 {
                log::debug!(
                    "[ENCOUNTERS] Opportunity outcome=deferred reason=no_eligible_strategy world={:08X}",
                    sample.player.world,
                );
                self.search_after = self.seconds + SEARCH_RETRY;
                return None;
            }
            let admission = [55, 70, 85][usize::from(config.pace())];
            if self.roll() % 100 >= admission {
                log::debug!(
                    "[ENCOUNTERS] Opportunity outcome=quiet world={:08X}",
                    sample.player.world
                );
                self.schedule(config.interval_seconds());
                return None;
            }
            let mut ticket = self.roll() % total;
            let (strategy, mut intent) =
                proposals
                    .into_iter()
                    .enumerate()
                    .find_map(|(index, (weight, intent))| {
                        if ticket < weight {
                            intent.map(|intent| (index, intent))
                        } else {
                            ticket -= weight;
                            None
                        }
                    })?;
            let draw = LevelDraw::new(
                sample.player,
                self.roll(),
                elite_ready,
                self.seconds,
                config,
            );
            if !intent.friendly && !intent.exact_formation && draw.ceiling >= ELITE_MIN {
                intent.members = 1;
            }
            let pending = Pending {
                config,
                strategy,
                intent,
                heading: context.heading,
                draw,
                seed: self.roll(),
            };
            self.pending = Some(pending);
            log::debug!(
                "[ENCOUNTERS] Opportunity outcome=selected strategy={} world={:08X} goal={} sites={} members={} level_offset=+{}",
                STRATEGIES[strategy].0,
                sample.player.world,
                intent.goal.name(),
                intent.sites,
                intent.members,
                draw.offset,
            );
            pending
        };
        self.search_after = self.seconds + SEARCH_RETRY;
        let intent = pending.intent;
        Some(Opportunity {
            name: STRATEGIES[pending.strategy].0,
            intent,
            heading: pending.heading,
            challenge: Challenge::new(
                pending.draw,
                config,
                sample.threats,
                None,
                intent.exact_formation && (intent.members > 1 || intent.sites > 1),
                elite_ready,
            ),
            seed: pending.seed ^ self.seconds.saturating_sub(pending.draw.opened_at),
        })
    }

    fn defer_for_pressure(&mut self, config: EncounterConfig) {
        if self.pending.is_some() {
            self.discard_pending("party_pressure");
            self.schedule(config.interval_seconds());
        }
        self.search_after = self.seconds + SEARCH_RETRY;
    }

    fn discard_pending(&mut self, reason: &str) {
        if let Some(pending) = self.pending.take() {
            log::debug!(
                "[ENCOUNTERS] Opportunity outcome=expired strategy={} reason={reason}",
                STRATEGIES[pending.strategy].0,
            );
        }
    }

    fn scene_weight(&self, world: u32, intent: SceneIntent, weight: u64) -> u64 {
        let preferred = match intent.approach {
            Approach::Ahead(band) | Approach::Prefer(band) | Approach::Exact(band) => band,
        };
        let similarity: u64 = self
            .recent_scenes
            .iter()
            .rev()
            .filter(|(at, scene)| {
                scene.world == world
                    && self.seconds - at < REUSE_COOLDOWN
                    && scene.goal == Some(intent.goal)
                    && scene.friendly == intent.friendly
            })
            .map(|(_, scene)| {
                let same_shape = (usize::from(scene.sites), usize::from(scene.members))
                    == (intent.sites, intent.sites * intent.members);
                2 + u64::from(same_shape) + u64::from(scene.band == preferred)
            })
            .sum();
        // Repeating the goal already feels similar. Shape and distance
        // distinguish closer matches even when an earlier group shrank.
        (weight * 4 / (4 + similarity)).max(1)
    }

    pub(super) fn report_progress(&self, config: EncounterConfig, activity: &str) {
        let manual = activity == "manual_status";
        if self.seconds % 30 == 0 || manual {
            let level = if manual {
                log::Level::Info
            } else {
                log::Level::Debug
            };
            log::log!(
                level,
                "[ENCOUNTERS] Progress state={activity} pending={} calm={}s quiet={:.0}s travel={:.0} repeats={}/{} cooldown={}s retry_in={}s interval_remaining={}s cached_spots={}",
                self.pending
                    .map_or("none", |pending| STRATEGIES[pending.strategy].0),
                self.calm,
                self.quiet,
                self.journey_progress(),
                self.recent_fight.map_or(0, |(_, repeats)| repeats),
                config.repetitive_fights(),
                self.cooldown.saturating_sub(self.seconds),
                self.search_after.saturating_sub(self.seconds),
                self.interval
                    .map_or(0, |interval| interval.due_at.saturating_sub(self.seconds)),
                self.spots.len()
            );
        }
    }

    pub(super) fn report_spots(&self, player: Player) {
        let local = self
            .spots
            .iter()
            .filter(|spot| spot.near(player.world, player.point, AREA_DISTANCE));
        log::info!(
            "[ENCOUNTERS] Spot history world={:08X} local={} total={}",
            player.world,
            local.clone().count(),
            self.spots.len()
        );
        for spot in local {
            let Vec3 { x, y, z } = spot.point;
            log::info!(
                "[ENCOUNTERS] Spot x={x:.1} y={y:.1} z={z:.1} age={}s visits={} departed={} reclaimable={}",
                self.seconds - spot.used_at,
                spot.visits,
                spot.departed,
                spot.reclaimable(self.seconds)
            );
        }
    }

    fn journey_progress(&self) -> f32 {
        self.last_player
            .zip(self.journey_start)
            .map_or(0.0, |(player, start)| (player.point - start).length())
    }

    fn contact_age(&self, family: u64) -> u64 {
        self.recent_actors
            .iter()
            .rev()
            .find(|(base, _)| *base == family)
            .map_or(u64::MAX, |(_, at)| self.seconds - at)
    }

    fn cast_penalty(&self, actor: &Actor, intent: SceneIntent) -> u8 {
        let recent = self
            .recent_scenes
            .iter()
            .rev()
            .filter(|(at, scene)| scene.world == actor.world && self.seconds - at < REUSE_COOLDOWN)
            .take(4)
            .enumerate()
            .filter_map(|(index, (_, scene))| {
                scene
                    .cast
                    .contains(&actor.family)
                    .then_some(4 - index as u8)
            })
            .sum::<u8>();
        let contact = u8::from(
            !actor.friendly
                && self
                    .contact_age(actor.family)
                    .min(self.contact_age(u64::from(actor.base)))
                    < 600,
        );
        let repeated = u8::from(intent.avoid_family == Some(actor.family));
        recent + contact * 3 + repeated * 6
    }

    /// Rank an eligible lead or support. Native fallback strength takes
    /// priority, with cast variety distinguishing ties at the same level.
    pub(super) fn candidate_score(
        &self,
        actor: &Actor,
        allowance: Budget,
        intent: SceneIntent,
        group: usize,
        support: bool,
    ) -> Option<CastRank> {
        let level = allowance.planned_level(actor, support)?;
        let penalty = self.cast_penalty(actor, intent);
        match allowance {
            Budget::Hostile(challenge) => {
                let rank = challenge.level_rank(level, group, false)?;
                if challenge.native_fallback(level) {
                    Some((rank, penalty, 0.0))
                } else {
                    Some((0.0, penalty, rank))
                }
            }
            Budget::Friendly => Some((0.0, penalty, f64::from(actor.resident_source))),
        }
    }

    pub(super) fn can_use(
        &self,
        world: u32,
        point: Vec3,
        reserved: &[Vec3],
        manual: bool,
        reuse_roll: u64,
    ) -> bool {
        if reserved
            .iter()
            .any(|other| (*other - point).length() <= SAME_SPOT_DISTANCE)
        {
            return false;
        }
        if !manual
            && self.spots.iter().any(|spot| {
                spot.near(world, point, AREA_DISTANCE)
                    && self.seconds - spot.used_at < LOCAL_COOLDOWN
            })
        {
            return false;
        }
        if self
            .spots
            .iter()
            .filter(|spot| spot.near(world, point, SAME_SPOT_DISTANCE))
            .any(|spot| {
                !spot.reclaimable(self.seconds)
                    || reuse_roll >= u64::from(8 / spot.visits.max(1)).max(1)
                    || reserved
                        .iter()
                        .any(|&other| spot.near(world, other, SAME_SPOT_DISTANCE))
            })
        {
            return false;
        }

        let sites = || reserved.iter().copied().chain([point]);
        // An old, departed spot can give up its slot when a new location
        // commits. Keep reserved reuse targets in the projected history.
        let retained = || {
            self.spots.iter().filter(|spot| {
                !spot.reclaimable(self.seconds)
                    || sites().any(|site| spot.near(world, site, SAME_SPOT_DISTANCE))
            })
        };
        let new_sites = || {
            sites().filter(|site| {
                self.spots
                    .iter()
                    .all(|spot| !spot.near(world, *site, SAME_SPOT_DISTANCE))
            })
        };
        sites().all(|site| {
            retained()
                .filter(|spot| spot.near(world, site, AREA_DISTANCE))
                .count()
                + new_sites()
                    .filter(|new| (*new - site).length() <= AREA_DISTANCE)
                    .count()
                <= LOCAL_LIMIT
        }) && retained().count() + new_sites().count() <= HISTORY_LIMIT
    }

    pub(super) fn record_sites(&mut self, world: u32, committed: &[Vec3]) {
        let mut new_sites = Vec::with_capacity(committed.len());
        // Update reuse targets first so they stay protected while making room.
        for &point in committed {
            if let Some(spot) = self
                .spots
                .iter_mut()
                .find(|spot| spot.near(world, point, SAME_SPOT_DISTANCE))
            {
                spot.used_at = self.seconds;
                spot.departed = false;
                spot.visits = spot.visits.saturating_add(1);
                log::debug!(
                    "[ENCOUNTERS] Reused spot world={world:08X} visits={}",
                    spot.visits
                );
            } else {
                new_sites.push(point);
            }
        }
        for &center in committed {
            let local = |spot: &Spot| spot.near(world, center, AREA_DISTANCE);
            let incoming = new_sites
                .iter()
                .filter(|&&point| (point - center).length() <= AREA_DISTANCE)
                .count();
            self.make_room_for(incoming, LOCAL_LIMIT, local);
        }
        self.make_room_for(new_sites.len(), HISTORY_LIMIT, |_| true);
        for point in new_sites.into_iter().take(HISTORY_LIMIT - self.spots.len()) {
            self.spots.push(Spot {
                world,
                point,
                used_at: self.seconds,
                visits: 1,
                departed: false,
            });
            log::debug!(
                "[ENCOUNTERS] Cached new spot world={world:08X} total={}",
                self.spots.len()
            );
        }
    }

    fn make_room_for(
        &mut self,
        incoming: usize,
        capacity: usize,
        in_scope: impl Fn(&Spot) -> bool,
    ) {
        let mut overflow = (self.spots.iter().filter(|spot| in_scope(spot)).count() + incoming)
            .saturating_sub(capacity);
        while overflow != 0 {
            let Some((index, _)) = self
                .spots
                .iter()
                .enumerate()
                .filter(|(_, spot)| in_scope(spot) && spot.reclaimable(self.seconds))
                .min_by_key(|(_, spot)| spot.used_at)
            else {
                break;
            };
            let spot = self.spots.swap_remove(index);
            overflow -= 1;
            log::debug!(
                "[ENCOUNTERS] Reclaimed spot world={:08X} used_at={} visits={}",
                spot.world,
                spot.used_at,
                spot.visits
            );
        }
    }

    pub(super) fn record_contact(&mut self, base: u64) {
        if let Some(index) = self
            .recent_actors
            .iter()
            .position(|(seen, _)| *seen == base)
        {
            self.recent_actors.remove(index);
        }
        if self.recent_actors.len() == 4 {
            self.recent_actors.pop_front();
        }
        self.recent_actors.push_back((base, self.seconds));
    }

    pub(super) fn record_encounter(&mut self, scene: SceneRecord, elite: bool) {
        if scene.sites > 1 && scene.goal != Some(goal::Kind::Rival) {
            self.split_after = self.seconds + REUSE_COOLDOWN;
        }
        if self.recent_scenes.len() == RECENT_SCENES {
            self.recent_scenes.pop_front();
        }
        self.recent_scenes.push_back((self.seconds, scene));
        self.quiet = 0.0;
        self.calm = 0;
        self.journey_start = None;
        self.recent_fight = None;
        self.interval = None;
        self.pending = None;
        if elite {
            self.elite_after = self.seconds + ELITE_SPACING;
        }
    }

    /// Never authorize a serial that has not been issued in this timeline.
    pub(super) fn issued(&self, serial: u32) -> bool {
        serial <= self.last_stock
    }

    /// Zero means untracked. Never wrap a durable generation, even when
    /// the corresponding actor has already been retired.
    pub(super) fn allocate_stock(&mut self) -> u32 {
        let Some(serial) = self.last_stock.checked_add(1) else {
            return 0;
        };
        self.last_stock = serial;
        serial
    }

    pub(super) fn after_load(&mut self) {
        self.yield_to_activity("loaded");
        self.fight_scene = None;
        self.last_player = None;
        self.heading = None;
        self.pending = None;
        self.fight = None;
        self.calm = 0;
        self.search_after = 0;
        self.suspended = true;
    }

    /// Write the director record. Older records end before the scene profiles.
    pub(super) fn save(&self, output: &mut Writer, version: u32) {
        output.u64(self.seconds);
        output.u64(self.cooldown);
        output.u64(self.split_after);
        output.u64(self.random);
        output.u64(self.quiet.to_bits());
        output.u8(u8::from(self.interval.is_some()));
        if let Some(interval) = self.interval {
            output.u32(u32::from(interval.limits.0));
            output.u32(u32::from(interval.limits.1));
            output.u64(interval.started_at);
            output.u64(interval.due_at);
        }
        output.u8(u8::from(self.journey_start.is_some()));
        if let Some(point) = self.journey_start {
            output.point(point);
        }
        output.u8(self.spots.len() as u8);
        for spot in &self.spots {
            output.u32(spot.world);
            output.point(spot.point);
            output.u64(spot.used_at);
            output.u8(spot.visits);
            output.u8(u8::from(spot.departed));
        }
        output.u8(self.recent_actors.len() as u8);
        for &(base, seconds) in &self.recent_actors {
            output.u64(base);
            output.u64(seconds);
        }
        output.u8(u8::from(self.recent_fight.is_some()));
        if let Some((base, count)) = self.recent_fight {
            output.u64(base);
            output.u8(count);
        }
        output.u64(self.elite_after);
        // The legacy last-contact goal had no timestamp or world. Scene
        // profiles now provide both and own goal variety.
        output.u8(0);
        // A pending scene requires fresh observations after loading. Keep
        // consuming the legacy optional draw on read.
        output.u8(0);
        if version >= 8 {
            self.save_scenes(output, version);
        }
        if version >= 9 {
            output.u32(self.last_stock);
        }
    }

    /// Decode the director fields supported by the enclosing record version.
    pub(super) fn load(input: &mut Reader<'_>, version: u32) -> Option<Self> {
        let seconds = input.u64()?;
        let cooldown = input.u64()?;
        let split_after = input.u64()?;
        let random = input.u64()?;
        let quiet = f64::from_bits(input.u64()?);
        if seconds > u64::from(u32::MAX)
            || cooldown > seconds + 1800
            || split_after > seconds + REUSE_COOLDOWN
            || random == 0
            || !(0.0..=seconds as f64).contains(&quiet)
        {
            return None;
        }
        let interval = if input.flag()? {
            let minimum = u16::try_from(input.u32()?).ok()?;
            let maximum = u16::try_from(input.u32()?).ok()?;
            let started_at = input.u64()?;
            let due_at = input.u64()?;
            if !(15..=1800).contains(&minimum)
                || !(minimum..=1800).contains(&maximum)
                || started_at > seconds
                || !(started_at + u64::from(minimum)..=started_at + u64::from(maximum))
                    .contains(&due_at)
            {
                return None;
            }
            Some(Interval {
                limits: (minimum, maximum),
                started_at,
                due_at,
            })
        } else {
            None
        };
        let journey_start = if input.flag()? {
            Some(input.point()?)
        } else {
            None
        };
        let count = usize::from(input.u8()?);
        if count > HISTORY_LIMIT {
            return None;
        }
        let mut spots = Vec::with_capacity(count);
        for _ in 0..count {
            let world = input.u32()?;
            let point = input.point()?;
            let used_at = input.u64()?;
            let visits = input.u8()?;
            let departed = input.flag()?;
            if used_at > seconds || visits == 0 {
                return None;
            }
            if let Some(world) = input.remap(world) {
                spots.push(Spot {
                    world,
                    point,
                    used_at,
                    visits,
                    departed,
                });
            }
        }
        let count = input.u8()?;
        if count > 4 {
            return None;
        }
        let mut recent_actors = VecDeque::with_capacity(usize::from(count));
        for _ in 0..count {
            let base = input.u64()?;
            let seen = input.u64()?;
            if seen > seconds {
                return None;
            }
            if let Some(base) = input.family(base) {
                recent_actors.push_back((base, seen));
            }
        }
        let recent_fight = if input.flag()? {
            let id = input.u64()?;
            let repeats = input.u8()?;
            input.family(id).map(|base| (base, repeats))
        } else {
            None
        };
        let mut director = Self {
            last_stock: 0,
            seconds,
            cooldown,
            split_after,
            pending: None,
            elite_after: 0,
            manual_random: None,
            fight_scene: None,
            peaceful_until: 0,
            random,
            quiet,
            calm: 0,
            search_after: 0,
            interval,
            journey_start,
            spots,
            recent_actors,
            recent_fight,
            recent_fight_at: seconds,
            suspended: true,
            recent_scenes: VecDeque::new(),
            last_player: None,
            heading: None,
            fight: None,
        };
        if version >= 3 {
            director.load_challenge(input)?;
        }
        if version >= 8 {
            director.load_scenes(input, version)?;
        }
        if version >= 9 {
            director.last_stock = input.u32()?;
        }
        Some(director)
    }

    fn roll(&mut self) -> u64 {
        roll(&mut self.random)
    }

    fn save_scenes(&self, output: &mut Writer, version: u32) {
        output.u64(self.recent_fight_at);
        output.u8(self.recent_scenes.len() as u8);
        for &(at, scene) in &self.recent_scenes {
            output.u32(scene.world);
            output.u64(at);
            output.u8(scene.goal.map_or(0, |goal| 1 + goal as u8));
            output.u8(u8::from(scene.friendly));
            output.u8(scene.sites);
            output.u8(scene.members);
            output.u8(scene.band as u8);
            for &family in &scene.cast[..cast_slots(version)] {
                output.u64(family);
            }
        }
    }

    fn load_scenes(&mut self, input: &mut Reader<'_>, version: u32) -> Option<()> {
        self.recent_fight_at = input.u64()?;
        let count = usize::from(input.u8()?);
        if self.recent_fight_at > self.seconds || count > RECENT_SCENES {
            return None;
        }
        for _ in 0..count {
            let world = input.form()?;
            let at = input.u64()?;
            let goal = match input.u8()? {
                0 => None,
                value => Some(goal::Kind::decode(value - 1)?),
            };
            let friendly = input.flag()?;
            let sites = input.u8()?;
            let members = input.u8()?;
            let band = Band::decode(input.u8()?)?;
            if at > self.seconds
                || sites == 0
                || sites > members
                || usize::from(members) > cast_slots(version)
                || (usize::from(members) > MAX_MEMBERS
                    && (goal != Some(goal::Kind::Rival) || sites != 2 || friendly))
            {
                return None;
            }
            let mut cast = [0; MAX_SCENE_MEMBERS];
            for family in &mut cast[..cast_slots(version)] {
                let key = input.u64()?;
                *family = if key == 0 {
                    0
                } else {
                    input.family(key).unwrap_or(0)
                };
            }
            if let Some(world) = world {
                self.recent_scenes.push_back((
                    at,
                    SceneRecord {
                        world,
                        goal,
                        friendly,
                        sites,
                        members,
                        band,
                        cast,
                    },
                ));
            }
        }
        Some(())
    }

    fn load_challenge(&mut self, input: &mut Reader<'_>) -> Option<()> {
        self.elite_after = input.u64()?;
        if self.elite_after > self.seconds + ELITE_SPACING {
            return None;
        }
        if let Some(kind) = input.u8()?.checked_sub(1) {
            goal::Kind::decode(kind)?;
        }
        if input.flag()? {
            let _world = input.form()?;
            let player_level = input.u32()?;
            let offset = input.u8()?;
            let ceiling = input.u8()?;
            let opened_at = input.u64()?;
            if !(1..=10).contains(&offset)
                || !(1..=offset).contains(&ceiling)
                || player_level == 0
                || opened_at > self.seconds
            {
                return None;
            }
        }
        Some(())
    }
}

/// Advance a deterministic draw, independent of the director's state when
/// called by the placement search with its own seed.
pub(super) fn roll(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORLD: u32 = 0x0607_EA1F;
    const FAMILY: u64 = 0x0602_F6D9;

    fn scenario() -> (Director, EncounterConfig, Situation) {
        (
            Director {
                random: 1,
                ..Director::default()
            },
            EncounterConfig::from_ini("[Encounters]\niMinInterval=15\niMaxInterval=15\n").unwrap(),
            Situation {
                player: Player {
                    id: 0x14,
                    cell: 0x0600_1094,
                    world: WORLD,
                    point: Vec3::new(-97_140.0, -6983.0, 16_894.0),
                    health: 100.0,
                    level: 17.0,
                    combat: false,
                },
                threats: 0,
                complete: true,
                owned_pressure: false,
                member_limit: 3,
                hostile: true,
                friendly: false,
                scene: None,
                rivals: None,
                creatures: false,
            },
        )
    }

    fn sample(director: &mut Director, config: EncounterConfig, scene: Situation) {
        director.should_scan(config, false);
        director.observe(
            scene.player,
            scene.threats,
            (scene.threats == 1 && scene.complete).then_some((0x0600_2A00, FAMILY)),
            scene.complete,
        );
    }

    #[test]
    fn one_scene_survives_retry_and_manual_requests_do_not_replace_it() {
        let (mut director, config, scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        let first = director.opportunity(config, None, scene).unwrap();
        assert_eq!(first.name, "local_lookout");
        assert!(director.opportunity(config, None, scene).is_none());
        let manual = director
            .opportunity(config, Some(Request::Split(3)), scene)
            .unwrap();
        assert_eq!(manual.intent.sites, 3);
        assert!(manual.intent.exact_formation);
        for _ in 0..SEARCH_RETRY {
            sample(&mut director, config, scene);
        }
        let retry = director.opportunity(config, None, scene).unwrap();
        assert_eq!(retry.name, first.name);
        assert_eq!(retry.intent.goal, first.intent.goal);
        assert_eq!(retry.challenge.draw.offset, first.challenge.draw.offset);
        assert_ne!(retry.seed, first.seed);
    }

    #[test]
    fn a_retry_cannot_run_on_the_sample_that_expires_its_window() {
        let (mut director, config, scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        assert!(director.opportunity(config, None, scene).is_some());
        for elapsed in 1..=OPPORTUNITY_LIFETIME {
            sample(&mut director, config, scene);
            if elapsed % SEARCH_RETRY == 0 {
                assert_eq!(
                    director.opportunity(config, None, scene).is_some(),
                    elapsed < OPPORTUNITY_LIFETIME,
                    "retry at elapsed={elapsed}",
                );
            }
        }
    }

    #[test]
    fn changing_threat_settings_invalidates_a_pending_plan() {
        let (mut director, config, scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        assert!(director.opportunity(config, None, scene).is_some());
        let changed = EncounterConfig::from_ini(
            "[Encounters]\niMinInterval=15\niMaxInterval=15\niThreat=2\n",
        )
        .unwrap();
        for _ in 0..SEARCH_RETRY {
            sample(&mut director, changed, scene);
        }
        assert!(director.opportunity(changed, None, scene).is_none());
    }

    #[test]
    fn a_temporarily_empty_roster_keeps_the_selected_scene() {
        let (mut director, config, mut scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        let initial = director.opportunity(config, None, scene).unwrap();
        scene.hostile = false;
        for _ in 0..SEARCH_RETRY {
            sample(&mut director, config, scene);
        }
        assert!(director.opportunity(config, None, scene).is_none());
        scene.hostile = true;
        for _ in 0..SEARCH_RETRY {
            sample(&mut director, config, scene);
        }
        let retry = director.opportunity(config, None, scene).unwrap();
        assert_eq!(retry.name, initial.name);
        assert_eq!(
            retry.challenge.draw.opened_at,
            initial.challenge.draw.opened_at
        );
        assert_eq!(retry.challenge.draw.offset, initial.challenge.draw.offset);
    }

    #[test]
    fn uncommitted_console_requests_leave_automatic_draws_alone() {
        let (mut control, config, scene) = scenario();
        sample(&mut control, config, scene);
        let mut director = control.clone();
        for _ in 0..44 {
            sample(&mut control, config, scene);
            sample(&mut director, config, scene);
            if control.seconds == 5 {
                assert!(
                    director
                        .opportunity(config, Some(Request::Surprise), scene)
                        .is_some()
                );
            }
        }
        let expected = control.opportunity(config, None, scene).unwrap();
        let actual = director.opportunity(config, None, scene).unwrap();
        assert_eq!(actual.seed, expected.seed);
    }

    #[test]
    fn independent_combat_and_conversation_cancel_live_plans_even_without_a_target() {
        for talking in [false, true] {
            let (mut director, config, scene) = scenario();
            for _ in 0..45 {
                sample(&mut director, config, scene);
            }
            assert!(director.opportunity(config, None, scene).is_some());
            let mut passer = Actor::occupant(Anchor {
                id: 0xff005921,
                world: WORLD,
                cell: scene.player.cell,
                point: scene.player.point,
            });
            passer.activity.fighting = !talking;
            passer.activity.talking = talking;
            let mut traffic = activity::Traffic::default();
            traffic.observe(scene.player, &[passer], |_| false, &mut director);
            for _ in 0..RECOVERY - 1 {
                sample(&mut director, config, scene);
                assert!(!director.consider(config));
            }
            assert!(
                director
                    .investigation_site(scene.player, &[passer])
                    .is_none()
            );
        }
    }

    #[test]
    fn remote_combat_only_takes_the_window_when_it_reaches_the_player_area() {
        let (mut director, config, scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        let local = Actor::occupant(Anchor {
            id: 0xff005921,
            world: WORLD,
            cell: scene.player.cell,
            point: scene.player.point,
        });
        let mut attacker = Actor::occupant(Anchor {
            id: 0xff005922,
            point: scene.player.point + Vec3::new(5000.0, 0.0, 0.0),
            ..local.anchor()
        });
        attacker.activity.fighting = true;
        let mut traffic = activity::Traffic::default();
        traffic.observe(scene.player, &[attacker, local], |_| false, &mut director);
        assert!(director.consider(config));
        attacker.activity.target = local.id;
        traffic.observe(scene.player, &[attacker, local], |_| false, &mut director);
        assert!(!director.consider(config));
    }

    #[test]
    fn residents_and_old_bodies_leave_room_until_a_group_arrives_or_moves() {
        let (mut director, config, scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        let mut traveler = Actor::occupant(Anchor {
            id: 0xff005921,
            world: WORLD,
            cell: scene.player.cell,
            point: scene.player.point,
        });
        let mut body = Actor::occupant(Anchor {
            id: 0xff005922,
            ..traveler.anchor()
        });
        body.dead = true;
        let mut traffic = activity::Traffic::default();
        traffic.observe(scene.player, &[traveler, body], |_| false, &mut director);
        assert!(director.consider(config));
        assert!(director.investigation_site(scene.player, &[body]).is_none());
        let mut arrival = director.clone();
        let mut group = activity::Traffic::default();
        group.observe(scene.player, &[], |_| false, &mut arrival);
        let second = Actor::occupant(Anchor {
            id: 0xff005923,
            ..traveler.anchor()
        });
        group.observe(scene.player, &[traveler, second], |_| false, &mut arrival);
        assert!(!arrival.consider(config));
        traveler.point.x += 400.0;
        traffic.observe(scene.player, &[traveler, body], |_| false, &mut director);
        assert!(!director.consider(config));
    }

    mod variety;

    #[test]
    fn a_rival_draw_requires_the_same_live_pair_on_retry() {
        let (mut director, config, mut scene) = scenario();
        scene.rivals = Some(Rivals::Duel([0x6000001, 0x6000002]));
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        let mut selected = (1..=256)
            .find_map(|seed| {
                let mut d = director.clone();
                d.random = seed;
                let opportunity = d.opportunity(config, None, scene)?;
                (opportunity.intent.goal == goal::Kind::Rival).then_some((d, opportunity.intent))
            })
            .unwrap();
        assert_eq!(selected.1.rivals, scene.rivals);
        assert_eq!((selected.1.sites, selected.1.members), (2, 1));
        assert!(selected.1.exact_formation && selected.1.require_route);
        scene.rivals = None;
        for _ in 0..SEARCH_RETRY {
            sample(&mut selected.0, config, scene);
        }
        assert!(selected.0.opportunity(config, None, scene).is_none());
        assert!(!selected.0.consider(config));
    }

    #[test]
    fn automatic_encounters_yield_to_one_light_fight() {
        let (mut director, config, mut scene) = scenario();
        for _ in 0..45 {
            scene.player.point.x += 100.0;
            sample(&mut director, config, scene);
        }
        scene.player.combat = true;
        scene.player.point.x += 100.0;
        scene.threats = 1;
        sample(&mut director, config, scene);
        assert!(director.opportunity(config, None, scene).is_none());
        assert!(
            director
                .opportunity(config, Some(Request::Surprise), scene)
                .is_some()
        );
    }

    #[test]
    fn a_short_fight_consumes_an_overdue_opportunity() {
        let (mut director, config, mut scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        scene.threats = 1;
        sample(&mut director, config, scene);
        scene.threats = 0;
        sample(&mut director, config, scene);
        assert!(!director.consider(config));
        for _ in 1..config.interval_seconds().0 {
            sample(&mut director, config, scene);
            assert!(!director.consider(config));
        }
    }

    #[test]
    fn automatic_lookouts_require_a_guard_route() {
        let (mut director, config, scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        let chosen = director.opportunity(config, None, scene).unwrap();
        assert_eq!(chosen.intent.goal, goal::Kind::Guard);
        assert!(chosen.intent.require_route);
    }

    #[test]
    fn combat_without_an_identified_opponent_requires_recovery() {
        let (mut director, config, mut scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        scene.player.combat = true;
        sample(&mut director, config, scene);
        scene.player.combat = false;
        sample(&mut director, config, scene);
        assert!(!director.consider(config));
        for _ in 0..RECOVERY {
            sample(&mut director, config, scene);
        }
        assert!(director.consider(config));
    }

    #[test]
    fn hard_combat_holds_automatic_admission_and_allows_manual_commands() {
        let (mut director, config, mut scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        scene.player.combat = true;
        scene.threats = 2;
        sample(&mut director, config, scene);
        scene.player.health -= 25.0;
        sample(&mut director, config, scene);
        assert!(director.opportunity(config, None, scene).is_none());
        assert!(
            director
                .opportunity(config, Some(Request::Surprise), scene)
                .is_some()
        );
        scene.player.combat = false;
        scene.threats = 0;
        sample(&mut director, config, scene);
        for _ in 0..RECOVERY - 1 {
            sample(&mut director, config, scene);
            assert!(!director.consider(config));
        }
        sample(&mut director, config, scene);
        assert!(director.consider(config));
    }

    #[test]
    fn incomplete_fight_evidence_cannot_build_a_repetition_streak() {
        let (mut director, config, mut scene) = scenario();
        sample(&mut director, config, scene);
        for complete in [true, false, true] {
            scene.player.combat = true;
            scene.threats = 1;
            scene.complete = complete;
            sample(&mut director, config, scene);
            scene.player.combat = false;
            scene.threats = 0;
            scene.complete = true;
            sample(&mut director, config, scene);
            assert!(director.repeat_family(config).is_none());
        }
        scene.player.combat = true;
        scene.threats = 1;
        sample(&mut director, config, scene);
        scene.player.combat = false;
        scene.threats = 0;
        sample(&mut director, config, scene);
        assert_eq!(director.repeat_family(config), Some(FAMILY));
    }

    #[test]
    fn committed_history_reduces_matching_scene_weight_after_reload() {
        let (mut director, config, scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        let intent = director.opportunity(config, None, scene).unwrap().intent;
        assert_eq!(director.scene_weight(WORLD, intent, 4), 4);
        director.record_encounter(
            SceneRecord {
                world: WORLD,
                goal: Some(intent.goal),
                friendly: false,
                sites: 1,
                members: intent.members as u8,
                band: Band::Far,
                cast: [FAMILY, FAMILY, 0, 0],
            },
            false,
        );
        let mut bytes = Writer(Vec::new());
        director.save(&mut bytes, 9);
        let mut reader = Reader {
            data: &bytes.0,
            resolve: &Some,
        };
        let mut restored = Director::load(&mut reader, 9).unwrap();
        restored.after_load();
        assert!(reader.data.is_empty());
        assert_eq!(restored.scene_weight(WORLD, intent, 4), 2);
        assert_eq!(restored.scene_weight(WORLD + 1, intent, 4), 4);
    }

    #[test]
    fn a_recent_solo_patrol_counts_toward_a_proposed_pair() {
        let (mut director, config, scene) = scenario();
        let intent = director
            .opportunity(config, Some(Request::Friendly), scene)
            .unwrap()
            .intent;
        assert_eq!(intent.members, 2);
        director.record_encounter(
            SceneRecord {
                world: WORLD,
                goal: Some(intent.goal),
                friendly: true,
                sites: 1,
                members: 1,
                band: Band::VeryFar,
                cast: [FAMILY, 0, 0, 0],
            },
            false,
        );
        assert!(director.scene_weight(WORLD, intent, 8) < 8);
        assert_eq!(director.scene_weight(WORLD + 1, intent, 8), 8);
    }

    #[test]
    fn visiting_another_world_does_not_displace_recent_local_casts() {
        let (mut director, config, scene) = scenario();
        let intent = director
            .opportunity(config, Some(Request::Surprise), scene)
            .unwrap()
            .intent;
        let mut actor = Actor::occupant(Anchor {
            id: 0x0600_2A00,
            cell: scene.player.cell,
            point: scene.player.point,
            world: WORLD,
        });
        actor.family = FAMILY;
        for world in [WORLD, WORLD + 1, WORLD + 1, WORLD + 1, WORLD + 1] {
            director.record_encounter(
                SceneRecord {
                    world,
                    goal: Some(intent.goal),
                    friendly: false,
                    sites: 1,
                    members: 1,
                    band: Band::Far,
                    cast: [FAMILY, 0, 0, 0],
                },
                false,
            );
        }
        assert_eq!(director.cast_penalty(&actor, intent), 4);
    }

    #[test]
    fn equally_strong_native_fallbacks_prefer_an_unseen_cast() {
        let (mut director, config, scene) = scenario();
        let Opportunity {
            intent, challenge, ..
        } = director
            .opportunity(config, Some(Request::Surprise), scene)
            .unwrap();
        let mut seen = Actor::occupant(Anchor {
            id: 0x0600_2A00,
            cell: scene.player.cell,
            point: scene.player.point,
            world: WORLD,
        });
        seen.family = FAMILY;
        seen.level = 13.0;
        let mut fresh = seen;
        fresh.family = FAMILY + 1;
        let mut weaker = fresh;
        weaker.level = 12.0;
        director.record_encounter(
            SceneRecord {
                world: WORLD,
                goal: Some(intent.goal),
                friendly: false,
                sites: 1,
                members: 1,
                band: Band::Far,
                cast: [FAMILY, 0, 0, 0],
            },
            false,
        );
        let score = |actor: &Actor| {
            director
                .candidate_score(actor, Budget::Hostile(challenge), intent, 1, false)
                .unwrap()
        };
        assert!(score(&fresh) < score(&seen));
        assert!(score(&seen) < score(&weaker));
    }

    #[test]
    fn old_spot_reuse_cannot_overlap_a_protected_spot() {
        let (mut director, config, mut scene) = scenario();
        let first = scene.player.point;
        let second = first + Vec3::new(400.0, 0.0, 0.0);
        let overlap = first + Vec3::new(200.0, 0.0, 0.0);
        scene.player.point = first + Vec3::new(9000.0, 0.0, 0.0);
        director.record_sites(WORLD, &[first]);
        for _ in 0..REUSE_COOLDOWN {
            sample(&mut director, config, scene);
        }
        assert!(director.can_use(WORLD, overlap, &[], true, 0));
        assert!(director.can_use(WORLD, second, &[], true, 0));
        director.record_sites(WORLD, &[second]);
        assert!(!director.can_use(WORLD, overlap, &[], true, 0));
    }

    #[test]
    fn mixed_size_can_send_an_automatic_lookout_pair() {
        let (mut director, config, scene) = scenario();
        for _ in 0..45 {
            sample(&mut director, config, scene);
        }
        let lookout = director.opportunity(config, None, scene).unwrap();
        assert_eq!(lookout.name, "local_lookout");
        assert_eq!(lookout.intent.members, 2);
    }

    #[test]
    fn an_unseen_challenge_cast_can_break_a_repeat_across_level_steps() {
        let (mut director, config, scene) = scenario();
        let intent = director
            .opportunity(config, Some(Request::Surprise), scene)
            .unwrap()
            .intent;
        let challenge = Challenge::new(
            LevelDraw {
                world: WORLD,
                player_level: 17,
                offset: 1,
                ceiling: 1,
                opened_at: 0,
            },
            config,
            0,
            None,
            true,
            true,
        );
        let mut repeated = Actor::occupant(Anchor {
            id: 0x0600_2A00,
            cell: scene.player.cell,
            point: scene.player.point,
            world: WORLD,
        });
        repeated.family = FAMILY;
        repeated.level = 18.0;
        let mut fresh = repeated;
        fresh.family = FAMILY + 1;
        fresh.level = 20.0;
        let mut fallback = fresh;
        fallback.level = 13.0;
        director.record_encounter(
            SceneRecord {
                world: WORLD,
                goal: Some(intent.goal),
                friendly: false,
                sites: 1,
                members: 1,
                band: Band::Far,
                cast: [FAMILY, 0, 0, 0],
            },
            false,
        );
        let score = |actor: &Actor| {
            director
                .candidate_score(actor, Budget::Hostile(challenge), intent, 1, false)
                .unwrap()
        };
        assert!(score(&fresh) < score(&repeated));
        assert!(score(&repeated) < score(&fallback));
    }
}
