//! Build one bounded encounter from runtime anchors. The director selects
//! the situation and the native adapter validates routes. Plans own IDs only.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};

use super::director::strategies::{Approach, SceneIntent};
use super::director::{CastRank, Director, roll};
use super::engine::{Actor, EngineResult, Game, Interfaces, Player};
use super::goal;
use super::goal::{Landscape, avoids};
use super::threat::{Budget, Challenge};
use super::{Anchor, Band, MAX_MEMBERS, Member, MemberPlan, native};
use crate::camera::third_person::{Vec3, encounter_has_cover, encounter_room};

const BANDS: [(f32, f32); 3] = [(1500.0, 3000.0), (3000.0, 4500.0), (4500.0, 6500.0)];
// Two exterior cells. With the terrain margin this reaches the edge of
// the active actor scan while staying within the native route query limit.
const OUTER_BAND: (f32, f32) = (BANDS[2].1, 8192.0);
const TERRAIN_SAMPLE_RADIUS: f32 = 4096.0;
const CLEARANCE: f32 = 256.0;
const BYSTANDER_RADIUS: f32 = 768.0;
const SITE_SEPARATION: f32 = 1800.0;
const ROUTE_QUERIES: usize = 24;
const PROBES_PER_BAND: usize = 4;
const NEAR_PROBES: usize = PROBES_PER_BAND * 3;
const FORMATION_PROBES: usize = 8;
const BYPASS_PROBES: usize = 8;
const SCENE_REACH: f32 = 900.0;
const GOAL_APPROACH: f32 = 2400.0;

/// Allocated on the first gameplay sample that needs placement or travel.
/// The session reuses capacity, but each decision needs fresh evidence.
#[derive(Default)]
pub(super) struct ScanBuffers {
    outside: Vec<Actor>,
    landscape: Landscape,
    obstacles: Vec<Vec3>,
}

impl ScanBuffers {
    /// Start a placement transaction only with complete terrain coverage.
    pub(super) fn survey<'a>(
        &'a mut self,
        engine: &'a Interfaces,
        game: &'a Game,
        manual: bool,
        player: Player,
        cells: &'a [u32],
        original: &'a [Actor],
    ) -> Option<Commit<'a>> {
        self.landscape
            .scan(player.world, cells, player.point)
            .then_some(Commit {
                engine,
                game,
                manual,
                player,
                cells,
                original,
                current: &mut self.outside,
                landscape: &mut self.landscape,
            })
    }

    /// Without a complete actor scan, empty coverage blocks every route.
    pub(super) fn passage<'a>(
        &'a mut self,
        world: u32,
        player: Vec3,
        coverage: Option<&'a [u32]>,
        nearby: &[Actor],
        owned: &[Member],
    ) -> goal::Passage<'a> {
        self.obstacles.clear();
        if coverage.is_some() {
            self.obstacles.extend(
                nearby
                    .iter()
                    .filter(|a| {
                        a.world == world
                            && !a.dead
                            && !a.activity.teammate
                            && !owned.iter().any(|m| m.actor.id == a.id)
                    })
                    .map(|a| a.point),
            );
        }
        goal::Passage::new(
            &self.obstacles,
            coverage.unwrap_or_default(),
            player,
            &mut self.landscape,
        )
    }
}

pub(super) struct Plan {
    pub members: Vec<MemberPlan>,
    pub sites: Vec<Vec3>,
    pub ground_points: usize,
    pub destinations: usize,
    pub eligible_witnesses: usize,
    pub rejected: BTreeMap<&'static str, usize>,
    pub fight_scene: Option<u32>,
}

pub(super) struct Opportunity<'a> {
    pub intent: SceneIntent,
    pub manual: bool,
    pub member_limit: usize,
    pub challenge: Challenge,
    pub heading: Option<Vec3>,
    pub seed: u64,
    pub teammates: &'a [Vec3],
    pub verified: &'a BTreeSet<(u32, u32)>,
}

#[derive(Clone, Copy)]
struct Arrival<'a> {
    player: Anchor,
    solo_buffer: bool,
    teammates: &'a [Vec3],
}

impl Arrival<'_> {
    fn party_clear(self, point: Vec3, minimum: f32) -> bool {
        (!self.solo_buffer && self.teammates.is_empty())
            || std::iter::once(self.player.point)
                .chain(self.teammates.iter().copied())
                .all(|member| (point - member).horizontal_length() >= minimum)
    }

    fn start(self, point: Vec3) -> bool {
        let band = if self.teammates.is_empty() {
            Band::Far
        } else {
            Band::VeryFar
        };
        self.party_clear(point, BANDS[band as usize].0)
    }

    fn waypoint(self, point: Vec3) -> bool {
        self.party_clear(point, BANDS[Band::Far as usize].0)
    }

    fn approach_geometry(self, start: Vec3, waypoint: Vec3) -> bool {
        let distance = (waypoint - self.player.point).horizontal_length();
        if self.teammates.is_empty() {
            let (near, far) = BANDS[Band::Medium as usize];
            (near..far).contains(&distance)
                && (start - self.player.point).horizontal_length() - distance >= 500.0
        } else {
            // A squad can cross the party's route from the side without
            // making its first leg a direct approach into detection range.
            distance < OUTER_BAND.1
                && self.waypoint(waypoint)
                && (waypoint - start).horizontal_length() >= 500.0
        }
    }
}

type RankedActor<'a> = (CastRank, &'a Actor);

fn cast_order(
    (left, left_verified): (CastRank, bool),
    (right, right_verified): (CastRank, bool),
) -> Ordering {
    left.0
        .total_cmp(&right.0)
        .then(left.1.cmp(&right.1))
        .then(right_verified.cmp(&left_verified))
        .then(left.2.total_cmp(&right.2))
}

fn cast_ticket(seed: u64, key: u64) -> u64 {
    let value = seed ^ key;
    let value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Pick a bounded set of independently usable sites in the current exterior.
fn select(
    director: &Director,
    player: Player,
    nearby: &[Actor],
    roster: &[Actor],
    landscape: &Landscape,
    opportunity: Opportunity<'_>,
) -> Plan {
    let markers: Vec<_> = landscape
        .candidates()
        .filter(|a| available(*a, nearby).is_ok())
        .collect();
    let markers = markers.as_slice();
    let player_anchor = Anchor {
        id: player.id,
        cell: player.cell,
        world: player.world,
        point: player.point,
    };
    let arrival = Arrival {
        player: player_anchor,
        solo_buffer: !opportunity.manual && !opportunity.intent.friendly,
        teammates: opportunity.teammates,
    };
    let party_buffer = !arrival.teammates.is_empty();
    let challenge = opportunity.challenge;
    let verified = |actor: &Actor| opportunity.verified.contains(&(actor.base, actor.id));
    let intent = opportunity.intent;
    let manual = opportunity.manual;
    let required_shape = intent
        .exact_formation
        .then_some((intent.sites, intent.members));
    let scene_required = intent.goal == goal::Kind::Investigate;
    let goal_required = intent.require_route;
    let sites = intent.sites.min(opportunity.member_limit);
    let per_site = opportunity.member_limit / sites.max(1);
    let group = if !intent.friendly && challenge.elite_window() {
        1
    } else {
        intent.members.min(per_site)
    };
    let preferred = match intent.approach {
        Approach::Ahead(band) | Approach::Prefer(band) | Approach::Exact(band) => band,
    };
    let band_order = match preferred {
        Band::Medium => [0, 1, 2],
        Band::Far => [1, 0, 2],
        Band::VeryFar => [2, 1, 0],
    };
    let mut bands = band_order.as_slice();
    let band = match (intent.approach, party_buffer) {
        (_, true) => Some(Band::VeryFar as usize),
        (Approach::Exact(band), false) => Some(band as usize),
        _ => None,
    };
    if let Some(band) = band.as_ref() {
        bands = std::slice::from_ref(band);
    } else if arrival.solo_buffer {
        bands = if preferred == Band::VeryFar {
            &[2, 1]
        } else {
            &[1, 2]
        };
    }
    let mut fight_scene = intent.focus.filter(|scene| {
        markers.iter().any(|anchor| {
            anchor.cell == scene.cell
                && (anchor.point - scene.point).length() <= SCENE_REACH
                && (anchor.point - player.point).horizontal_length() >= BANDS[0].0
        })
    });
    let mut random = opportunity.seed.max(1);
    let draw = roll(&mut random);
    let reuse_roll = roll(&mut random) % 100;
    // Keep occasional draws open to the rest of the world even when its
    // region metadata is detailed. Region never authorizes a different world.
    let local_regions = if draw & 3 != 0 {
        native::cell_regions(player.world, player.cell)
    } else {
        Vec::new()
    };
    let mut region_rank = BTreeMap::new();
    let mut candidates: Vec<_> = roster
        .iter()
        .filter(|actor| {
            actor.eligible() && actor.world == player.world && intent.accepts_side(actor.friendly)
        })
        .filter_map(|actor| {
            let allowance = Budget::for_side(challenge, actor.friendly);
            let score = director.candidate_score(actor, allowance, intent, group, false)?;
            Some((score, actor))
        })
        .collect();
    if !local_regions.is_empty() {
        for &(_, actor) in &candidates {
            region_rank.entry(actor.cell).or_insert_with(|| {
                native::cell_regions(player.world, actor.cell)
                    .iter()
                    .any(|region| local_regions.contains(region))
            });
        }
    }
    let shared_region = |actor: &Actor| region_rank.get(&actor.cell).copied().unwrap_or(false);
    candidates.sort_by(|left, right| {
        cast_order((left.0, verified(left.1)), (right.0, verified(right.1)))
            // Every family gets one ticket even if it occupies many roster rows.
            .then_with(|| cast_ticket(draw, left.1.family).cmp(&cast_ticket(draw, right.1.family)))
            .then_with(|| shared_region(right.1).cmp(&shared_region(left.1)))
            .then_with(|| {
                cast_ticket(draw, u64::from(left.1.base))
                    .cmp(&cast_ticket(draw, u64::from(right.1.base)))
            })
    });
    let mut plan = Plan {
        members: Vec::with_capacity(MAX_MEMBERS),
        sites: Vec::with_capacity(MAX_MEMBERS),
        ground_points: 0,
        destinations: markers.len(),
        eligible_witnesses: candidates.len(),
        rejected: BTreeMap::new(),
        fight_scene: None,
    };
    if candidates.is_empty() {
        plan.rejected.insert("no_eligible_witness", 1);
        return plan;
    }
    if scene_required && fight_scene.is_none() {
        plan.rejected.insert("fight_scene_unavailable", 1);
        return plan;
    }
    let mut ranges = BANDS;
    if party_buffer
        || (band.is_none()
            && !scene_required
            && !intent.friendly
            && outer_band_available(
                player.point,
                nearby
                    .iter()
                    .filter(|actor| actor.world == player.world && actor.ground_witness)
                    .map(|actor| actor.point),
            ))
    {
        ranges[2].1 = OUTER_BAND.1;
        log::debug!("[ENCOUNTERS] Placement searching outer band 6500..8192");
    }
    // Ground is sampled separately. A navigation landmark is neither
    // permission to spawn at its origin nor an actor placement reference.
    let mut points = Vec::new();
    sample_ground(
        &mut random,
        player,
        bands,
        ranges,
        nearby,
        &mut plan,
        &mut points,
    );
    points.retain(|a| landscape.clear(a.point));
    for index in (1..points.len()).rev() {
        let index_draw = (roll(&mut random) % (index as u64 + 1)) as usize;
        points.swap(index, index_draw);
    }
    if matches!(intent.approach, Approach::Ahead(_))
        && let Some(heading) = opportunity.heading
    {
        // Keep the random order within the forward and side approaches.
        points.sort_by_key(|point| {
            let delta = point.point - player.point;
            delta.x * heading.x + delta.y * heading.y <= 0.0
        });
    }
    if party_buffer {
        points.sort_by_key(|point| !arrival.party_clear(point.point, OUTER_BAND.0));
    }
    if let Some(scene) = fight_scene {
        // Spend the bounded path budget near the scene first within each band.
        points.sort_by_key(|point| {
            !(SCENE_REACH..=SCENE_REACH + GOAL_APPROACH)
                .contains(&(point.point - scene.point).length())
        });
    }
    let outside_bands = points
        .iter()
        .filter(|anchor| {
            let distance = (anchor.point - player.point).horizontal_length();
            !(ranges[0].0..ranges[2].1).contains(&distance)
        })
        .count();
    if outside_bands != 0 {
        plan.rejected.insert("distance_band", outside_bands);
    }

    let mut bypasses = None;
    let mut spent = [0u16; 2];
    let mut hazards = Vec::with_capacity(MAX_MEMBERS * 4);
    let lead_priority = |actor: &Actor| match Budget::for_side(challenge, actor.friendly) {
        allowance @ Budget::Hostile(challenge) => allowance
            .planned_level(actor, false)
            .filter(|&level| challenge.native_fallback(level))
            .map_or(u32::MAX, |level| level as u32),
        Budget::Friendly => u32::MAX,
    };
    for site in 0..sites {
        let friendly = intent.friendly_at(site);
        let allowance = Budget::for_side(challenge, friendly);
        let budget = allowance.limit() - spent[usize::from(friendly)];
        let used_waypoints: BTreeSet<_> = plan.members.iter().flat_map(route_waypoints).collect();
        let new_family = |actor: &Actor| {
            plan.members
                .iter()
                .all(|member| member.witness.family != actor.family)
        };
        let mut leads: Vec<_> = candidates.iter().map(|(_, actor)| *actor).collect();
        if let Some(pair) = intent.rivals {
            leads.retain(|actor| {
                actor.friendly == friendly && pair.witnesses().get(site) == Some(&actor.id)
            });
        }
        if site != 0 {
            leads.sort_by_key(|actor| (Reverse(lead_priority(actor)), !new_family(actor)));
        }
        let best_lead = leads.first().map_or(0, |actor| lead_priority(actor));
        // Each site gets a bounded search. A successful first approach can
        // spend its entire band budget without starving later split sites.
        let route_limit = ROUTE_QUERIES / bands.len();
        let routes = |avoid_player| Routes {
            remaining: route_limit,
            landscape,
            actors: nearby,
            avoid_player,
        };
        let mut band_routes = BANDS.map(|_| routes(None));
        let mut travel_routes = BANDS.map(|_| routes(None));
        let mut goal_routes = BANDS.map(|_| routes((!manual).then_some(player.point)));
        let mut group_routes = BANDS.map(|_| routes((!manual).then_some(player.point)));
        let mut group_probes = [FORMATION_PROBES * BANDS.len() / bands.len(); BANDS.len()];
        let mut fallback: Vec<MemberPlan> = Vec::new();
        let goal_choice = if intent.rivals.is_some() {
            if site == 0 {
                Some(GoalChoice::FirstRival(&points))
            } else {
                plan.members
                    .first()
                    .and_then(|member| member.goal)
                    .map(GoalChoice::Rival)
            }
        } else if scene_required {
            fight_scene.map(GoalChoice::Investigate)
        } else {
            Some(GoalChoice::Routine(intent.goal))
        };
        let quality = |members: &[MemberPlan]| {
            let goal_rank = match members.first().and_then(|lead| lead.goal) {
                Some(route) if route.kind == goal::Kind::Investigate => 2,
                Some(_) => 1,
                None => 0,
            };
            let lead = members
                .first()
                .map_or(0, |member| lead_priority(&member.witness));
            let variety = members
                .first()
                .is_some_and(|member| new_family(&member.witness));
            let distinct_route = members
                .iter()
                .flat_map(route_waypoints)
                .all(|id| !used_waypoints.contains(&id));
            (goal_rank, members.len(), lead, variety, distinct_route)
        };
        let target_quality = (
            if fight_scene.is_some() { 2 } else { 1 },
            group,
            best_lead,
            true,
            true,
        );
        for band in bands.iter().copied().cycle().skip(site).take(bands.len()) {
            let (min, max) = ranges[band];
            let routes = &mut band_routes[band];
            for &anchor in &points {
                let distance = (anchor.point - player.point).horizontal_length();
                if !(min..max).contains(&distance) {
                    continue;
                }
                if !arrival.start(anchor.point) {
                    *plan.rejected.entry("party_spawn_buffer").or_default() += 1;
                    continue;
                }
                if routes.remaining == 0 {
                    *plan.rejected.entry("route_budget").or_default() += 1;
                    break;
                }
                let overlaps = if intent.rivals.is_some() {
                    plan.sites
                        .iter()
                        .any(|&other| !rival_spacing(anchor.point, other))
                } else {
                    !distinct_approach(player.point, anchor.point, &plan.sites)
                };
                if overlaps
                    || !director.can_use(
                        player.world,
                        anchor.point,
                        &plan.sites,
                        manual,
                        reuse_roll,
                    )
                {
                    *plan.rejected.entry("spacing").or_default() += 1;
                    continue;
                }
                let mut covered = None;
                let mut local = leads
                    .iter()
                    .copied()
                    .filter(|actor| {
                        supports_site(actor, anchor)
                            && allowance
                                .planned_cost(actor, false)
                                .is_some_and(|cost| cost <= budget)
                    })
                    .filter(|actor| {
                        verified(actor)
                            || *covered
                                .get_or_insert_with(|| rollback_site(anchor.point, player.point))
                    })
                    .peekable();
                if local.peek().is_none() {
                    let reason = if covered == Some(false) {
                        "provisional_rollback_unavailable"
                    } else {
                        "site_witness"
                    };
                    *plan.rejected.entry(reason).or_default() += 1;
                    continue;
                }
                if let Err(reason) = available(anchor, nearby) {
                    *plan.rejected.entry(reason).or_default() += 1;
                    continue;
                }
                // An actor base can vary by faction, equipment or level
                // while having the exact same collision and view bounds.
                let mut checked = [None; MAX_MEMBERS];
                let Some(witness) = local
                    .filter_map(|actor| {
                        let bounds = native::actor_bounds(actor.base)?;
                        if checked.contains(&Some(bounds)) {
                            return None;
                        }
                        *checked.iter_mut().find(|slot| slot.is_none())? = Some(bounds);
                        Some((actor, bounds))
                    })
                    .take(MAX_MEMBERS)
                    .find(|(_, (radius, height))| encounter_room(anchor.point, *radius, *height))
                    .map(|(actor, _)| *actor)
                else {
                    *plan.rejected.entry("actor_clearance_or_view").or_default() += 1;
                    continue;
                };
                if !routes.connects(player_anchor, anchor) {
                    *plan.rejected.entry("route").or_default() += 1;
                    continue;
                }
                let escape = bypasses.get_or_insert_with(|| escape_routes(player_anchor, nearby));
                if !has_bypass(escape, player.point, &hazards, &[anchor.point]) {
                    *plan.rejected.entry("bypass").or_default() += 1;
                    continue;
                }
                let mut member = MemberPlan {
                    anchor,
                    witness,
                    site,
                    destination: None,
                    goal: None,
                    support: false,
                };
                if manual && band != 0 && !scene_required {
                    match approach(
                        &mut travel_routes[band],
                        arrival,
                        anchor,
                        witness,
                        markers,
                        &used_waypoints,
                    ) {
                        Ok(destination) => member.destination = Some(destination),
                        Err(reason) => {
                            *plan.rejected.entry(reason).or_default() += 1;
                            continue;
                        }
                    }
                }
                let mut members = vec![member];
                if group > 1 && group_probes[band] != 0 {
                    formation(
                        &mut group_routes[band],
                        &mut group_probes[band],
                        player,
                        nearby,
                        Formation {
                            allowance,
                            budget,
                            size: group,
                            max_distance: ranges[2].1,
                            candidates: &candidates,
                            arrival,
                            verified: opportunity.verified,
                        },
                        &mut members,
                    );
                }
                if members.len() < group {
                    *plan.rejected.entry("formation_unavailable").or_default() += 1;
                    if required_shape.is_some() {
                        continue;
                    }
                }
                if manual
                    && !scene_required
                    && band == 0
                    && group == 2
                    && let [first, second] = members.as_mut_slice()
                    && let Some([first_end, second_end]) = crossing_route(
                        &mut travel_routes[band],
                        player_anchor,
                        first.anchor,
                        second.anchor,
                        markers,
                    )
                {
                    first.destination = Some(first_end);
                    second.destination = Some(second_end);
                }
                let smallest = if goal_required && required_shape.is_none() {
                    1
                } else {
                    members.len()
                };
                if let Some(choice) = goal_choice {
                    for size in (smallest..=members.len()).rev() {
                        let Some(goals) = goal_routes_for_group(
                            &mut goal_routes[band],
                            arrival,
                            &members[..size],
                            markers,
                            choice,
                            &used_waypoints,
                        ) else {
                            *plan.rejected.entry("goal_waypoint_or_route").or_default() += 1;
                            continue;
                        };
                        let group = &mut members[..size];
                        for (member, route) in group.iter_mut().zip(goals) {
                            member.goal = Some(route);
                        }
                        if has_bypass(escape, player.point, &hazards, &activity_points(group)) {
                            members.truncate(size);
                            break;
                        }
                        *plan.rejected.entry("goal_bypass").or_default() += 1;
                        for member in group {
                            member.goal = None;
                        }
                    }
                }
                if goal_required && members[0].goal.is_none() {
                    *plan
                        .rejected
                        .entry("required_goal_unavailable")
                        .or_default() += 1;
                    continue;
                }
                while !members.is_empty() {
                    let footprint = activity_points(&members);
                    if has_bypass(escape, player.point, &hazards, &footprint) {
                        break;
                    }
                    if members.len() == 1
                        && (members[0].goal.is_some() || members[0].destination.is_some())
                    {
                        // A distant placement without an approach cannot be
                        // converted into a stationary threat at that distance.
                        if band != 0 || goal_required {
                            members.pop();
                            break;
                        }
                        members[0].goal = None;
                        members[0].destination = None;
                    } else {
                        members.pop();
                    }
                }
                if quality(&members) > quality(&fallback) {
                    fallback = members;
                }
                if quality(&fallback) == target_quality {
                    break;
                }
            }
            if quality(&fallback) == target_quality {
                break;
            }
        }
        let Some(lead) = fallback.first() else {
            break;
        };
        if lead
            .goal
            .is_some_and(|route| route.kind == goal::Kind::Investigate)
        {
            plan.fight_scene = fight_scene.take().map(|scene| scene.id);
        }
        plan.sites.push(lead.anchor.point);
        hazards.extend(activity_points(&fallback));
        spent[usize::from(friendly)] += fallback
            .iter()
            .filter_map(|member| allowance.planned_cost(&member.witness, member.support))
            .sum::<u16>();
        plan.members.extend(fallback);
    }
    if let Some((sites, group)) = required_shape
        && (plan.sites.len(), plan.members.len()) != (sites, sites * group)
    {
        plan.rejected.insert("requested_formation_unavailable", 1);
        plan.sites.clear();
        plan.members.clear();
    }
    plan
}

/// Actors use verified world provenance. The site has its own geometry checks.
pub(super) fn supports_site(actor: &Actor, anchor: Anchor) -> bool {
    actor.world == anchor.world
}

/// Report the band of an actual committed point.
pub(super) fn band_at(distance: f32) -> Band {
    if distance < BANDS[0].1 {
        Band::Medium
    } else if distance < BANDS[1].1 {
        Band::Far
    } else {
        Band::VeryFar
    }
}

fn sample_ground(
    random: &mut u64,
    player: Player,
    bands: &[usize],
    ranges: [(f32, f32); BANDS.len()],
    nearby: &[Actor],
    plan: &mut Plan,
    points: &mut Vec<Anchor>,
) {
    // Use local observations for terrain height independently of roster origin.
    let mut witnesses: Vec<_> = nearby
        .iter()
        .filter(|actor| actor.world == player.world && actor.ground_witness)
        .map(|actor| (actor.id, actor.point))
        .collect();
    witnesses.sort_unstable_by_key(|(id, _)| *id);
    witnesses.dedup_by_key(|(id, _)| *id);
    let mut sectors = Vec::with_capacity(witnesses.len() + 1);
    for (band_index, band) in ranges.into_iter().enumerate() {
        if !bands.contains(&band_index) {
            continue;
        }
        sectors.clear();
        sectors.extend(
            witnesses
                .iter()
                .filter_map(|&(_, point)| WitnessSector::new(player.point, point, band)),
        );
        sectors.push(WitnessSector {
            distance: 0.0,
            heading: ((roll(random) % 360) as f32).to_radians(),
            elevation: player.point.z,
            near: band.0,
            far: band.1,
        });
        let start = (roll(random) % sectors.len() as u64) as usize;
        let probes = match bands.len() {
            1 => NEAR_PROBES,
            // Redistribute the solo hostile search across both distant bands.
            2 => (NEAR_PROBES + 2 * PROBES_PER_BAND) / 2,
            _ if band_index == 0 => NEAR_PROBES,
            _ => PROBES_PER_BAND,
        };
        for index in 0..probes {
            let selection = if index == 0 {
                sectors.len() - 1
            } else {
                (start + index * sectors.len() / probes) % sectors.len()
            };
            let sector = &sectors[selection];
            let probe = sector.sample(random, player.point, index, probes);
            match native::ground(player.world, probe) {
                Ok(anchor) => {
                    points.push(anchor);
                    plan.ground_points += 1;
                }
                Err(reason) => *plan.rejected.entry(reason).or_default() += 1,
            }
        }
    }
}

// Only add the outer band when observed local heights are beyond the normal
// distance bands but still give the ground sampler a usable elevation.
fn outer_band_available(player: Vec3, witnesses: impl Iterator<Item = Vec3>) -> bool {
    let mut outer = false;
    for witness in witnesses {
        if WitnessSector::new(player, witness, (BANDS[0].0, BANDS[2].1)).is_some() {
            return false;
        }
        outer |= WitnessSector::new(player, witness, OUTER_BAND).is_some();
    }
    outer
}

// Keep height samples close enough to guide the vertical ground probe.
const TERRAIN_SECTOR_RADIUS: f32 = TERRAIN_SAMPLE_RADIUS - CLEARANCE;

struct WitnessSector {
    distance: f32,
    heading: f32,
    elevation: f32,
    near: f32,
    far: f32,
}

impl WitnessSector {
    fn new(player: Vec3, witness: Vec3, band: (f32, f32)) -> Option<Self> {
        let offset = witness - player;
        let distance = offset.horizontal_length();
        let near = band.0.max(distance - TERRAIN_SECTOR_RADIUS);
        let far = band.1.min(distance + TERRAIN_SECTOR_RADIUS);
        (near < far).then(|| Self {
            distance,
            heading: offset.y.atan2(offset.x),
            elevation: witness.z,
            near,
            far,
        })
    }

    fn sample(&self, random: &mut u64, player: Vec3, index: usize, probes: usize) -> Vec3 {
        let draw = (roll(random) % 1000) as f32 + 0.5;
        let radius = self.near + (self.far - self.near) * (draw / 1000.0);
        // The law of cosines gives the endpoints of this distance band's arc
        // inside the witness radius. A centered witness admits the full ring.
        let spread = if self.distance > f32::EPSILON {
            ((self.distance.powi(2) + radius.powi(2) - TERRAIN_SECTOR_RADIUS.powi(2))
                / (2.0 * self.distance * radius))
                .clamp(-1.0, 1.0)
                .acos()
        } else {
            std::f32::consts::PI
        };
        let draw = (roll(random) % 1000) as f32 + 0.5;
        let portion = (index as f32 + draw / 1000.0) / probes as f32;
        let (y, x) = (self.heading + spread * (2.0 * portion - 1.0)).sin_cos();
        Vec3::new(player.x + x * radius, player.y + y * radius, self.elevation)
    }
}

struct Routes<'a> {
    remaining: usize,
    landscape: &'a Landscape,
    actors: &'a [Actor],
    avoid_player: Option<Vec3>,
}

impl Routes<'_> {
    fn connects(&mut self, from: Anchor, to: Anchor) -> bool {
        if self.remaining == 0 {
            return false;
        }
        self.remaining -= 1;
        let chord = (to.point - from.point).length();
        native::path(from, to).is_some_and(|length| {
            length <= chord * 1.7 + 384.0
                && self.landscape.allows(from.point, to.point, length)
                && self
                    .avoid_player
                    .is_none_or(|p| avoids(from.point, to.point, length, p))
                && self.actors.iter().all(|actor| {
                    actor.dead
                        || actor.activity.teammate
                        || actor.world != from.world
                        || avoids(from.point, to.point, length, actor.point)
                })
        })
    }
}

/// Actor-specific clearance for preflight and immediately before placement.
pub(super) fn fits(point: Vec3, base: u32) -> bool {
    native::actor_bounds(base).is_some_and(|(radius, height)| encounter_room(point, radius, height))
}

/// An unverified cast may need to be retired immediately if its reaction fails.
pub(super) fn rollback_site(point: Vec3, player: Vec3) -> bool {
    (point - player).length() > 1200.0 && encounter_has_cover(point)
}

/// Reuse a proven site and route for another candidate. Formation members
/// preserve the clearance used to lay out the original group.
pub(super) fn reaction_replacement(
    intent: MemberPlan,
    roster: &[Actor],
    lead: Option<Actor>,
    formation: bool,
    seed: u64,
    rank: impl Fn(&Actor) -> Option<(CastRank, bool)>,
) -> Option<Actor> {
    let (radius, height) = native::actor_bounds(intent.witness.base)?;
    let draw = roll(&mut seed.max(1));
    let mut candidates: Vec<_> = roster
        .iter()
        .filter(|actor| supports_site(actor, intent.anchor))
        .filter(|actor| lead.is_none_or(|lead| lead.compatible_with(actor)))
        .filter_map(|actor| Some((rank(actor)?, actor)))
        .collect();
    candidates.sort_by(|left, right| {
        cast_order(left.0, right.0)
            .then_with(|| cast_ticket(draw, left.1.family).cmp(&cast_ticket(draw, right.1.family)))
    });
    candidates
        .into_iter()
        .map(|(_, actor)| *actor)
        .find(|actor| {
            actor.can_place()
                && native::actor_bounds(actor.base).is_some_and(|(r, h)| {
                    (!formation || (r <= radius && h <= height))
                        && encounter_room(intent.anchor.point, r, h)
                })
        })
}

/// Re-observe the engine between native placement calls. Only actors created
/// by this commit can share its footprint. Script-driven arrivals veto later
/// members even if the first actor passed all validation.
pub(super) struct Commit<'a> {
    engine: &'a Interfaces,
    game: &'a Game,
    manual: bool,
    player: Player,
    cells: &'a [u32],
    original: &'a [Actor],
    current: &'a mut Vec<Actor>,
    landscape: &'a mut Landscape,
}

impl Commit<'_> {
    /// Plan against the same player, actors and terrain used for validation.
    pub(super) fn plan(
        &self,
        director: &Director,
        roster: &[Actor],
        opportunity: Opportunity<'_>,
    ) -> Plan {
        select(
            director,
            self.player,
            self.original,
            roster,
            self.landscape,
            opportunity,
        )
    }

    pub(super) fn clear<'a>(
        &mut self,
        mut members: impl Iterator<Item = &'a MemberPlan>,
        placed: &[super::Member],
    ) -> EngineResult<bool> {
        let Ok(now) = self.engine.player(self.game)? else {
            return Ok(false);
        };
        let (now, reason) = now;
        if reason.is_some()
            || now.world != self.player.world
            || now.cell != self.player.cell
            || !self.manual && now.combat
            || (now.point - self.player.point).length() > 32.0
            || native::local_cells(now.world, now.point).as_deref() != Some(self.cells)
            || !self
                .engine
                .actors(self.game, now.world, self.cells, self.current)?
        {
            return Ok(false);
        }
        if !self.manual
            && self.current.iter().any(|actor| {
                let own = placed.iter().any(|m| m.actor.id == actor.id);
                if own {
                    return actor.dead || actor.activity.fighting;
                }
                !actor.dead
                    && !actor.activity.teammate
                    && (actor.party_target
                        || (actor.point - now.point).length() <= super::LIVE_PRESSURE_RADIUS
                            && (actor.activity.fighting
                                || actor.activity.talking
                                || !self
                                    .original
                                    .iter()
                                    .any(|old| old.id == actor.id && old.base == actor.base)))
            })
        {
            return Ok(false);
        }
        self.current
            .retain(|a| !placed.iter().any(|m| m.actor.id == a.id && !m.retiring));
        Ok(self.landscape.scan(now.world, self.cells, now.point)
            && members.all(|m| valid(m, self.landscape, self.current, self.cells)))
    }
}

/// Fresh observations can invalidate any member of an otherwise complete
/// formation. Recheck every leg before committing its first spawn.
fn valid(member: &MemberPlan, landscape: &Landscape, actors: &[Actor], cells: &[u32]) -> bool {
    let mut from = member.anchor;
    if !cells.contains(&from.cell)
        || !landscape.clear(from.point)
        || available(from, actors).is_err()
    {
        return false;
    }
    let stops = member
        .goal
        .map_or([member.destination, None, None], |goal| {
            [Some(goal.stop), goal.next, Some(goal.exit)]
        });
    let mut routes = Routes {
        remaining: stops.len(),
        landscape,
        actors,
        avoid_player: None,
    };
    for to in stops.into_iter().flatten() {
        if !cells.contains(&to.cell) || !native::independent(to) || !routes.connects(from, to) {
            return false;
        }
        from = to;
    }
    true
}

fn available(anchor: Anchor, nearby: &[Actor]) -> Result<(), &'static str> {
    if nearby.iter().any(|actor| {
        actor.world == anchor.world
            && !actor.dead
            && (actor.point - anchor.point).length() < BYSTANDER_RADIUS
    }) {
        return Err("occupied");
    }
    if native::anchor_point(anchor).is_none_or(|point| (point - anchor.point).length() > 32.0) {
        return Err("anchor_unavailable");
    }
    Ok(())
}

fn distinct_approach(player: Vec3, point: Vec3, existing: &[Vec3]) -> bool {
    let approach = point - player;
    existing.iter().all(|other| {
        (*other - point).length() >= SITE_SEPARATION && alignment(*other - player, approach) < 0.6
    })
}

fn escape_routes(player: Anchor, nearby: &[Actor]) -> Vec<(Vec3, f32)> {
    (0..BYPASS_PROBES)
        .filter_map(|index| {
            let angle = index as f32 * std::f32::consts::TAU / BYPASS_PROBES as f32;
            let (y, x) = angle.sin_cos();
            let probe = player.point + Vec3::new(x, y, 0.0) * 1400.0;
            let anchor = native::ground(player.world, probe).ok()?;
            available(anchor, nearby).ok()?;
            let length = native::path(player, anchor)?;
            Some((anchor.point, length))
        })
        .collect()
}

fn activity_points(members: &[MemberPlan]) -> Vec<Vec3> {
    let mut points = Vec::with_capacity(members.len() * 4);
    for member in members {
        points.push(member.anchor.point);
        if let Some(goal) = member.goal {
            points.extend([goal.stop.point, goal.exit.point]);
            points.extend(goal.next.map(|anchor| anchor.point));
        } else if let Some(destination) = member.destination {
            points.push(destination.point);
        }
    }
    points
}

fn route_waypoints(member: &MemberPlan) -> impl Iterator<Item = u32> {
    member
        .goal
        .map_or([member.destination, None, None], |route| {
            [Some(route.stop), route.next, Some(route.exit)]
        })
        .into_iter()
        .flatten()
        .map(|anchor| anchor.id)
}

fn has_bypass(routes: &[(Vec3, f32)], player: Vec3, existing: &[Vec3], extra: &[Vec3]) -> bool {
    routes.iter().any(|&(end, length)| {
        existing.iter().chain(extra).copied().all(|site| {
            // Every path passing within this radius of the hostile site
            // has at least this much distance, by the triangle inequality.
            let via_site =
                (site - player).length() + (site - end).length() - 2.0 * BYSTANDER_RADIUS;
            length + 128.0 < via_site
        })
    })
}

// A distant lone actor needs a real approach to a fixed local waypoint.
// It may enter detection naturally while the player is watching or moving.
fn approach(
    routes: &mut Routes,
    arrival: Arrival<'_>,
    start: Anchor,
    witness: Actor,
    markers: &[Anchor],
    used: &BTreeSet<u32>,
) -> Result<Anchor, &'static str> {
    if !native::travel_available() {
        return Err("approach_travel_unavailable");
    }
    if routes.remaining == 0 {
        return Err("approach_budget");
    }
    let player = arrival.player;
    let mut near_markers: Vec<_> = markers
        .iter()
        .copied()
        .filter_map(|anchor| {
            let distance = (anchor.point - player.point).horizontal_length();
            (anchor.id != 0
                && anchor.id >> 24 != 0xff
                && arrival.approach_geometry(start.point, anchor.point)
                && supports_site(&witness, anchor)
                && anchor.world == start.world)
                .then_some((distance, anchor))
        })
        .collect();
    near_markers.sort_by(|left, right| {
        used.contains(&left.1.id)
            .cmp(&used.contains(&right.1.id))
            .then_with(|| {
                if arrival.teammates.is_empty() {
                    left.0.total_cmp(&right.0)
                } else {
                    right.0.total_cmp(&left.0)
                }
            })
    });
    if near_markers.is_empty() {
        return Err("approach_no_waypoint");
    }
    near_markers
        .into_iter()
        .map(|(_, anchor)| anchor)
        .find(|anchor| {
            routes.remaining >= 2
                && routes.connects(start, *anchor)
                && routes.connects(*anchor, player)
        })
        .ok_or("approach_route")
}

#[derive(Clone, Copy)]
enum GoalChoice<'a> {
    Investigate(Anchor),
    FirstRival(&'a [Anchor]),
    Rival(goal::Route),
    Routine(goal::Kind),
}

fn rival_spacing(a: Vec3, b: Vec3) -> bool {
    (SITE_SEPARATION..=2.0 * GOAL_APPROACH).contains(&(a - b).length())
}

fn meeting_distance(a: Vec3, b: Vec3) -> bool {
    (CLEARANCE..=BYSTANDER_RADIUS).contains(&(a - b).length())
}

fn goal_routes_for_group(
    routes: &mut Routes,
    arrival: Arrival<'_>,
    members: &[MemberPlan],
    markers: &[Anchor],
    choice: GoalChoice<'_>,
    used: &BTreeSet<u32>,
) -> Option<Vec<goal::Route>> {
    if routes.remaining < 2 || !native::travel_available() {
        return None;
    }
    let member = *members.first()?;
    let player = arrival.player;
    let (kind, scene) = match choice {
        GoalChoice::Investigate(scene) => {
            if !supports_site(&member.witness, scene)
                || !(SCENE_REACH..=SCENE_REACH + GOAL_APPROACH)
                    .contains(&(member.anchor.point - scene.point).length())
                || members[1..]
                    .iter()
                    .any(|member| (member.anchor.point - scene.point).length() < SCENE_REACH)
            {
                return None;
            }
            (goal::Kind::Investigate, Some(scene))
        }
        GoalChoice::Routine(kind) => (kind, None),
        GoalChoice::FirstRival(_) | GoalChoice::Rival(_) => (goal::Kind::Rival, None),
    };
    let guards = matches!(kind, goal::Kind::Guard | goal::Kind::Rest);
    let patrol = kind == goal::Kind::Patrol;
    let support_queries = (members.len() - 1) * if guards { 2 } else { 1 };
    let mut waypoints: Vec<_> = markers
        .iter()
        .copied()
        .filter(|anchor| {
            anchor.id != 0
                && anchor.id >> 24 != 0xff
                && anchor.world == member.anchor.world
                && (anchor.point - player.point).horizontal_length() >= BANDS[0].0
                && arrival.waypoint(anchor.point)
                && supports_site(&member.witness, *anchor)
        })
        .collect();
    let approach = member.destination.filter(|_| scene.is_none());
    waypoints.sort_by_key(|point| {
        (
            used.contains(&point.id),
            approach.is_none_or(|a| a.id != point.id),
        )
    });
    let later = 1 + usize::from(patrol) + support_queries;
    let mut best = None;
    let mut best_reused = usize::MAX;
    for &stop in &waypoints {
        if let GoalChoice::Rival(first) = choice
            && !meeting_distance(stop.point, first.stop.point)
        {
            continue;
        }
        if routes.remaining < later {
            break;
        }
        let existing_approach = approach.is_some_and(|a| a.id == stop.id);
        if !existing_approach {
            let chord = (stop.point - member.anchor.point).length();
            let geometry_ok = if approach.is_some() {
                arrival.approach_geometry(member.anchor.point, stop.point)
            } else {
                (500.0..=GOAL_APPROACH).contains(&chord)
                    && scene.is_none_or(|scene| {
                        stop.cell == scene.cell
                            && (stop.point - scene.point).length() <= SCENE_REACH
                    })
            };
            let connect = scene.or(approach.map(|_| player));
            if !geometry_ok {
                continue;
            }
            // Do not spend the first group's route budget on an isolated
            // stop. The second group still has to prove its entire route.
            if let GoalChoice::FirstRival(starts) = choice
                && !waypoints.iter().any(|other| {
                    meeting_distance(stop.point, other.point)
                        && starts.iter().any(|start| {
                            arrival.start(start.point)
                                && rival_spacing(start.point, member.anchor.point)
                                && (500.0..=GOAL_APPROACH)
                                    .contains(&(start.point - other.point).length())
                        })
                })
            {
                continue;
            }
            if routes.remaining < later + 1 + usize::from(connect.is_some())
                || !routes.connects(member.anchor, stop)
                || connect.is_some_and(|endpoint| !routes.connects(stop, endpoint))
            {
                continue;
            }
        }
        let patrol_stops = waypoints
            .iter()
            .copied()
            .filter(|point| {
                (650.0..=2100.0).contains(&(point.point - stop.point).length())
                    && (point.point - member.anchor.point).length() >= 500.0
            })
            .map(Some);
        let patrol_stops = (!patrol)
            .then_some(None)
            .into_iter()
            .chain(patrol_stops.take(if patrol { waypoints.len() } else { 0 }));
        for next in patrol_stops {
            if routes.remaining <= support_queries + usize::from(next.is_some()) {
                break;
            }
            if next.is_some_and(|point| !routes.connects(stop, point)) {
                continue;
            }
            let last = next.unwrap_or(stop);
            for &exit in &waypoints {
                if routes.remaining <= support_queries {
                    break;
                }
                if matches!(choice,GoalChoice::Rival(first) if (exit.point-first.exit.point).length()<BYSTANDER_RADIUS)
                    || (exit.point - stop.point).length() < 500.0
                    || !(700.0..=3300.0).contains(&(exit.point - last.point).length())
                    || (exit.point - player.point).horizontal_length()
                        < (last.point - player.point).horizontal_length()
                    || (exit.point - member.anchor.point).length() < 500.0
                {
                    continue;
                }
                let reused = [Some(stop), next, Some(exit)]
                    .into_iter()
                    .flatten()
                    .filter(|point| used.contains(&point.id))
                    .count();
                if reused >= best_reused || !routes.connects(last, exit) {
                    continue;
                }
                let lead = goal::Route {
                    kind,
                    role: goal::Role::Lead,
                    stop,
                    next,
                    exit,
                };
                if let Some(goals) = group_routes(routes, lead, members, &waypoints) {
                    if reused == 0 {
                        return Some(goals);
                    }
                    best_reused = reused;
                    best = Some(goals);
                }
            }
        }
    }
    best
}

fn group_routes(
    routes: &mut Routes,
    lead: goal::Route,
    members: &[MemberPlan],
    waypoints: &[Anchor],
) -> Option<Vec<goal::Route>> {
    let goal::Route {
        kind,
        stop,
        next,
        exit,
        ..
    } = lead;
    let mut goals = Vec::with_capacity(members.len());
    goals.push(lead);
    for (index, member) in members[1..].iter().enumerate() {
        if !supports_site(&member.witness, exit)
            || next.is_some_and(|next| !supports_site(&member.witness, next))
        {
            return None;
        }
        let route = if matches!(kind, goal::Kind::Guard | goal::Kind::Rest) {
            let post = waypoints
                .iter()
                .copied()
                .filter(|point| {
                    supports_site(&member.witness, *point)
                        && (point.point - exit.point).length() >= CLEARANCE
                        && (point.point - stop.point).length() <= 1000.0
                        && goals
                            .iter()
                            .all(|goal| (point.point - goal.stop.point).length() >= CLEARANCE)
                })
                .find(|point| {
                    let later = (members.len() - index - 2) * 2;
                    routes.remaining >= 2 + later
                        && routes.connects(member.anchor, *point)
                        && routes.connects(*point, exit)
                })?;
            goal::Route {
                role: goal::Role::Lookout,
                stop: post,
                ..lead
            }
        } else {
            if !supports_site(&member.witness, stop) || !routes.connects(member.anchor, stop) {
                return None;
            }
            goal::Route {
                role: goal::Role::Support,
                ..lead
            }
        };
        goals.push(route);
    }
    Some(goals)
}

// Keep the group on one approach. Each member needs its own grounded,
// hidden position and a connected route. Distant members share the validated
// native Travel target; the game still controls combat and detection.
struct Formation<'a> {
    allowance: Budget,
    budget: u16,
    size: usize,
    max_distance: f32,
    candidates: &'a [RankedActor<'a>],
    arrival: Arrival<'a>,
    verified: &'a BTreeSet<(u32, u32)>,
}

fn formation(
    routes: &mut Routes,
    probes: &mut usize,
    player: Player,
    nearby: &[Actor],
    formation: Formation<'_>,
    members: &mut Vec<MemberPlan>,
) {
    let lead = members[0];
    let Some(lead_cost) = formation.allowance.planned_cost(&lead.witness, false) else {
        return;
    };
    let Some((radius, _)) = native::actor_bounds(lead.witness.base) else {
        return;
    };
    let mut choices = Vec::with_capacity(MAX_MEMBERS);
    for (_, actor) in formation.candidates {
        if actor.base == lead.witness.base
            || !lead.witness.compatible_with(actor)
            || !supports_site(actor, lead.anchor)
            || choices
                .iter()
                .any(|(existing, _, _): &(Actor, f32, u16)| existing.base == actor.base)
        {
            continue;
        }
        if let (Some(cost), Some((radius, _))) = (
            formation.allowance.planned_cost(actor, true),
            native::actor_bounds(actor.base),
        ) && lead_cost + cost <= formation.budget
        {
            choices.push((**actor, radius, cost));
            if choices.len() == MAX_MEMBERS - 1 {
                break;
            }
        }
    }
    // Keep the verified lead's own footprint available when wider support
    // variants do not fit or exhaust the shared threat budget.
    if let Some(cost) = formation.allowance.planned_cost(&lead.witness, true)
        && lead_cost + cost <= formation.budget
    {
        choices.push((lead.witness, radius, cost));
    }
    if choices.is_empty() {
        return;
    }
    let radius = choices
        .iter()
        .map(|(_, radius, _)| *radius)
        .fold(radius, f32::max);
    let minimum = (radius * 2.0 + 64.0).max(CLEARANCE);
    let mut remaining = formation.budget - lead_cost;
    let away = lead.anchor.point - player.point;
    let forward = Vec3::new(away.x, away.y, 0.0).normalized();
    let across = Vec3::new(-forward.y, forward.x, 0.0);
    let stride = minimum + 32.0;
    for offset in [
        across,
        across * -1.0,
        forward,
        (forward + across).normalized(),
        (forward - across).normalized(),
    ] {
        if members.len() == formation.size || routes.remaining == 0 || *probes == 0 {
            break;
        }
        *probes -= 1;
        let Ok(anchor) = native::ground(player.world, lead.anchor.point + offset * stride) else {
            continue;
        };
        if !(BANDS[0].0..formation.max_distance)
            .contains(&(anchor.point - player.point).horizontal_length())
            || !formation.arrival.start(anchor.point)
            || (anchor.point - lead.anchor.point).length() > 900.0
            || members
                .iter()
                .any(|other| (anchor.point - other.anchor.point).length() < minimum)
            || available(anchor, nearby).is_err()
        {
            continue;
        }
        let mut covered = None;
        let Some(&(witness, _, cost)) = choices.iter().find(|(actor, _, cost)| {
            *cost <= remaining
                && supports_site(actor, anchor)
                && (formation.verified.contains(&(actor.base, actor.id))
                    || *covered.get_or_insert_with(|| rollback_site(anchor.point, player.point)))
                && fits(anchor.point, actor.base)
        }) else {
            continue;
        };
        if !routes.connects(anchor, lead.anchor)
            || lead
                .destination
                .is_some_and(|destination| !routes.connects(anchor, destination))
        {
            continue;
        }
        remaining -= cost;
        members.push(MemberPlan {
            anchor,
            witness,
            support: true,
            ..lead
        });
    }
}

fn crossing_route(
    routes: &mut Routes,
    player: Anchor,
    first: Anchor,
    second: Anchor,
    markers: &[Anchor],
) -> Option<[Anchor; 2]> {
    if !native::travel_available() || routes.remaining < 2 {
        return None;
    }
    let waypoints = || {
        markers.iter().copied().filter(|anchor| {
            anchor.world == first.world
                && anchor.id != 0
                && anchor.id >> 24 != 0xff
                && (500.0..=2300.0).contains(&(anchor.point - first.point).length())
                && (500.0..=2300.0).contains(&(anchor.point - second.point).length())
                && (anchor.point - player.point).length() >= BANDS[0].0
        })
    };
    let first_end = waypoints()
        .take(4)
        .find(|anchor| routes.connects(first, *anchor))?;
    let second_end = waypoints()
        .filter(|anchor| {
            (CLEARANCE..=900.0).contains(&(anchor.point - first_end.point).length())
                && alignment(anchor.point - second.point, first_end.point - first.point) > 0.75
        })
        .take(4)
        .find(|anchor| routes.connects(second, *anchor))?;
    Some([first_end, second_end])
}

fn alignment(left: Vec3, right: Vec3) -> f32 {
    let left = Vec3::new(left.x, left.y, 0.0).normalized();
    let right = Vec3::new(right.x, right.y, 0.0).normalized();
    left.x * right.x + left.y * right.y
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn travel_uses_only_current_actor_coverage() {
        let from = Anchor {
            id: 0xff005921,
            world: 0x0607_EA1F,
            cell: 0x0600_0B68,
            point: Vec3::default(),
        };
        let to = Anchor {
            id: 0xff005922,
            point: Vec3::new(4000.0, 0.0, 0.0),
            ..from
        };
        let length = (to.point - from.point).length();
        let cells = [from.cell];
        let mut scans = ScanBuffers::default();
        let mut blocked = |coverage, nearby: &[Actor]| {
            scans
                .passage(from.world, from.point, coverage, nearby, &[])
                .occupied(from, to, length)
        };
        assert!(blocked(Some(&cells), &[Actor::occupant(to)]));
        assert!(!blocked(Some(&cells), &[]));
        assert!(blocked(None, &[]));
    }

    #[test]
    fn confirmed_reaction_wins_a_comparable_cast() {
        let confirmed = ((0.0, 0, 1.0), true);
        let provisional = ((0.0, 0, 0.0), false);
        assert_eq!(cast_order(confirmed, provisional), Ordering::Less);
        let stronger_native = ((34.0, 0, 0.0), false);
        let weaker_native = ((35.0, 0, 0.0), true);
        assert_eq!(cast_order(stronger_native, weaker_native), Ordering::Less);
    }

    #[test]
    fn companion_distance_can_reject_a_distant_spawn_or_a_close_first_stop() {
        let player = Anchor {
            id: 0x14,
            world: 0x0607_EA1F,
            cell: 0x0600_0B68,
            point: Vec3::default(),
        };
        let solo = Arrival {
            player,
            teammates: &[],
            solo_buffer: true,
        };
        let close = Vec3::new(2000.0, 0.0, 0.0);
        assert!(!solo.start(close) && !solo.waypoint(close));
        assert!(solo.start(Vec3::new(3500.0, 0.0, 0.0)));
        let peaceful = Arrival {
            solo_buffer: false,
            ..solo
        };
        assert!(peaceful.start(close) && peaceful.waypoint(close));

        let teammates = [Vec3::new(1000.0, 0.0, 0.0)];
        let arrival = Arrival {
            player,
            solo_buffer: false,
            teammates: &teammates,
        };
        assert!(!arrival.start(Vec3::new(4107.0, 0.0, 0.0)));
        assert!(!arrival.start(Vec3::new(5000.0, 0.0, 0.0)));
        let start = Vec3::new(7000.0, 0.0, 0.0);
        assert!(arrival.start(start));
        assert!(!arrival.approach_geometry(start, Vec3::new(3500.0, 0.0, 0.0)));
        assert!(arrival.approach_geometry(start, Vec3::new(5000.0, 0.0, 0.0)));
    }

    #[test]
    fn opposite_placement_points_are_distinct_approaches() {
        let player = Vec3::default();
        let east = Vec3::new(3000.0, 0.0, 0.0);
        assert!(distinct_approach(
            player,
            Vec3::new(-3000.0, 0.0, 0.0),
            &[east]
        ));
        assert!(!distinct_approach(
            player,
            Vec3::new(5000.0, 0.0, 0.0),
            &[east]
        ));
    }

    #[test]
    fn outer_sites_are_searched_when_only_distant_witnesses_can_support_them() {
        let player = Vec3::default();
        let distant = Vec3::new(12000.0, 0.0, 0.0);
        assert!(outer_band_available(player, [distant].into_iter()));
        let local = Vec3::new(4000.0, 0.0, 0.0);
        assert!(!outer_band_available(player, [distant, local].into_iter()));
        let out_of_reach = Vec3::new(12500.0, 0.0, 0.0);
        assert!(!outer_band_available(player, [out_of_reach].into_iter()));
    }
}
