//! Pacing and local history for the encounter director. This module owns
//! copied game values and policy. The native adapter owns spawn and deletion.

use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

use super::EncounterConfig;
use super::engine::{Actor, Player};
use crate::camera::third_person::Vec3;

const HISTORY_LIMIT: usize = 128;
const LOCAL_LIMIT: usize = 3;
const AREA_DISTANCE: f32 = 4096.0;
const SAME_SPOT_DISTANCE: f32 = 256.0;
const LOCAL_COOLDOWN: u64 = 240;
const REUSE_COOLDOWN: u64 = 1800;
const TRAVEL_RESET: f32 = 3072.0;

#[derive(Clone, Copy)]
struct Spot {
    world: u32,
    point: Vec3,
    used_at: u64,
    visits: u8,
    departed: bool,
}

#[derive(Clone)]
pub(super) struct Director {
    seconds: u64,
    cooldown: u64,
    quiet: f64,
    journey_start: Option<Vec3>,
    suspended: bool,
    reuse_roll: u64,
    last_player: Option<Player>,
    fight: Option<Fight>,
    recent_fight: Option<(u32, u8)>,
    recent_actors: VecDeque<(u32, u64)>,
    spots: Vec<Spot>,
    random: u64,
}

#[derive(Clone)]
struct Fight {
    began_at: u64,
    damage: f64,
    opponent: u32,
}

impl Default for Director {
    fn default() -> Self {
        Self {
            seconds: 0,
            cooldown: 45,
            quiet: 0.0,
            journey_start: None,
            suspended: false,
            reuse_roll: 100,
            last_player: None,
            fight: None,
            recent_fight: None,
            recent_actors: VecDeque::new(),
            spots: Vec::new(),
            random: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(1, |value| value.as_nanos() as u64 | 1),
        }
    }
}

impl Director {
    pub(super) fn pause(&mut self) {
        self.suspended = true;
    }

    pub(super) fn observe(&mut self, player: Player, opponent: Option<u32>) {
        self.seconds += 1;
        let previous = self.last_player.replace(player);
        let suspended = std::mem::take(&mut self.suspended);
        let traveled = previous
            .filter(|before| before.world == player.world)
            .map(|before| (before.point - player.point).length());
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
            self.journey_start = None;
            self.cooldown = self.cooldown.max(self.seconds + 30);
            self.fight = None;
            self.recent_fight = None;
        }

        if player.combat || opponent.is_some() {
            let fight = self.fight.get_or_insert(Fight {
                began_at: self.seconds,
                damage: 0.0,
                opponent: 0,
            });
            fight.damage += previous.map_or(0.0, |before| (before.health - player.health).max(0.0));
            if let Some(opponent) = opponent {
                if fight.opponent == 0 {
                    fight.opponent = opponent;
                } else if fight.opponent != opponent {
                    fight.opponent = u32::MAX;
                }
            }
            return;
        }

        if let Some(fight) = self.fight.take() {
            self.quiet = 0.0;
            self.journey_start = None;
            let easy = self.seconds - fight.began_at <= 18
                && fight.damage <= player.health.max(1.0) * 0.12;
            self.recent_fight = if easy && !matches!(fight.opponent, 0 | u32::MAX) {
                let repeats = self
                    .recent_fight
                    .filter(|(base, _)| *base == fight.opponent)
                    .map_or(1, |(_, repeats)| repeats.saturating_add(1));
                Some((fight.opponent, repeats))
            } else {
                None
            };
            self.cooldown = self.seconds + if easy { 35 } else { 120 };
            log::debug!(
                "[ENCOUNTERS] Fight ended opponent={:08X} seconds={} health_lost={:.1} easy={} repeats={} recovery={}s",
                fight.opponent,
                self.seconds - fight.began_at,
                fight.damage,
                easy,
                self.recent_fight.map_or(0, |(_, repeats)| repeats),
                self.cooldown - self.seconds
            );
        }
        if !suspended && traveled.is_some_and(|distance| (8.0..=TRAVEL_RESET).contains(&distance)) {
            self.journey_start.get_or_insert(player.point);
            self.quiet += 1.0;
        }
    }

    pub(super) fn was_in_combat(&self) -> bool {
        self.fight.is_some()
    }

    pub(super) fn should_scan(&self, config: EncounterConfig) -> bool {
        // Keep a previous actor sample for vacated-point witnesses. Once
        // pacing is eligible, run the local scan on the next gameplay tick.
        self.seconds % 5 == 0
            || (self.seconds >= self.cooldown
                && (self.quiet >= config.quiet_seconds()
                    || self
                        .recent_fight
                        .is_some_and(|(_, repeats)| repeats >= config.repetitive_fights())))
    }

    pub(super) fn opportunity(&mut self, config: EncounterConfig) -> bool {
        let repeated = self
            .recent_fight
            .is_some_and(|(_, repeats)| repeats >= config.repetitive_fights());
        let quiet =
            self.quiet >= config.quiet_seconds() && self.journey_progress() >= AREA_DISTANCE * 0.5;
        if self.fight.is_some() || self.seconds < self.cooldown || !(quiet || repeated) {
            return false;
        }
        self.cooldown = self.seconds + config.retry_seconds();
        let draw = self.roll();
        self.reuse_roll = self.roll();
        log::debug!(
            "[ENCOUNTERS] Opportunity quiet={quiet} repetitive={repeated} roll={draw} threshold=45 reuse_roll={} retry={}s",
            self.reuse_roll,
            config.retry_seconds()
        );
        draw < 45
    }

    pub(super) fn report_progress(&self, config: EncounterConfig, activity: &str) {
        if self.seconds % 30 == 0 {
            log::debug!(
                "[ENCOUNTERS] Progress state={activity} quiet={:.0}/{:.0}s travel={:.0}/{:.0} repeats={}/{} cooldown={}s cached_spots={}",
                self.quiet,
                config.quiet_seconds(),
                self.journey_progress(),
                AREA_DISTANCE * 0.5,
                self.recent_fight.map_or(0, |(_, repeats)| repeats),
                config.repetitive_fights(),
                self.cooldown.saturating_sub(self.seconds),
                self.spots.len()
            );
        }
    }

    fn journey_progress(&self) -> f32 {
        self.last_player
            .zip(self.journey_start)
            .map_or(0.0, |(player, start)| (player.point - start).length())
    }

    pub(super) fn candidate_score(
        &self,
        actor: &Actor,
        player: Player,
        config: EncounterConfig,
    ) -> Option<f64> {
        if !actor.eligible
            || actor.world != player.world
            || actor.level > config.level_limit(player.level)
            || self
                .recent_fight
                .is_some_and(|(base, _)| base == actor.base)
            || self
                .recent_actors
                .iter()
                .any(|(base, at)| *base == actor.base && self.seconds - at < 600)
        {
            return None;
        }
        Some((actor.level - config.target_level(player.level)).abs())
    }

    pub(super) fn can_use(&self, world: u32, point: Vec3) -> bool {
        let mut count = 0;
        let mut reuse = None;
        for spot in self.spots.iter().filter(|spot| spot.world == world) {
            let distance = (spot.point - point).length();
            let age = self.seconds - spot.used_at;
            if distance <= AREA_DISTANCE {
                if age < LOCAL_COOLDOWN {
                    return false;
                }
                count += 1;
            }
            if distance <= SAME_SPOT_DISTANCE {
                reuse = Some(*spot);
            }
        }
        if let Some(spot) = reuse {
            return spot.departed
                && self.seconds - spot.used_at >= REUSE_COOLDOWN
                && self.reuse_roll < u64::from(8 / spot.visits.max(1)).max(1);
        }
        count < LOCAL_LIMIT
            && (self.spots.len() < HISTORY_LIMIT
                || self
                    .spots
                    .iter()
                    .any(|spot| spot.departed && self.seconds - spot.used_at >= REUSE_COOLDOWN))
    }

    pub(super) fn record(&mut self, world: u32, point: Vec3, base: u32) {
        if let Some(spot) = self
            .spots
            .iter_mut()
            .find(|spot| spot.world == world && (point - spot.point).length() <= SAME_SPOT_DISTANCE)
        {
            spot.used_at = self.seconds;
            spot.departed = false;
            spot.visits = spot.visits.saturating_add(1);
            log::debug!(
                "[ENCOUNTERS] Reused spot world={world:08X} visits={}",
                spot.visits
            );
        } else {
            if self.spots.len() >= HISTORY_LIMIT
                && let Some((index, _)) = self
                    .spots
                    .iter()
                    .enumerate()
                    .filter(|(_, spot)| {
                        spot.departed && self.seconds - spot.used_at >= REUSE_COOLDOWN
                    })
                    .min_by_key(|(_, spot)| spot.used_at)
            {
                self.spots.swap_remove(index);
            }
            if self.spots.len() < HISTORY_LIMIT {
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
        if self.recent_actors.len() >= 4 {
            self.recent_actors.pop_front();
        }
        self.recent_actors.push_back((base, self.seconds));
        self.quiet = 0.0;
        self.journey_start = None;
        self.recent_fight = None;
        self.cooldown = self.seconds + 100;
    }

    pub(super) fn after_load(&mut self) {
        self.last_player = None;
        self.fight = None;
        self.cooldown = self.cooldown.max(self.seconds + 45);
    }

    fn roll(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random % 100
    }
}
