//! Qualify one world's authored roster incrementally on the game thread.
//! Fallout owns source records. The director retains only copied IDs and values.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use super::{Anchor, actor_scaling, engine::Actor, native, threat::Challenge};
const ROSTER_CAPACITY: usize = 64;
const POOL_ORIGINS: usize = 4;

const SOURCES_PER_SAMPLE: usize = 32;
const RESCAN_INTERVAL: Duration = Duration::from_secs(30);
const CANDIDATES_PER_ATTEMPT: usize = 64;
const REACTION_RETRY: Duration = Duration::from_secs(180);

#[derive(Default)]
pub(super) struct Population {
    cells: VecDeque<u32>,
    current_cell: u32,
    references: Vec<u32>,
    rescan_at: Option<Instant>,
    examined: usize,
    sources: BTreeMap<(u32, Option<u32>), [Option<usize>; 2]>,
    first_placement: BTreeMap<u32, u32>,
    pools: BTreeSet<u32>,
    hostile: Roster,
    friendly: Roster,
    reactions: Reactions,
}

#[derive(Default)]
struct Roster {
    actors: Vec<Actor>,
    cursor: usize,
}

#[derive(Default)]
struct Reactions(VecDeque<(u32, bool, Instant)>);

impl Reactions {
    fn get(&self, base: u32, now: Instant) -> Option<bool> {
        self.0
            .iter()
            .find_map(|&(known, side, expiry)| (known == base && now < expiry).then_some(side))
    }

    fn observe(&mut self, base: u32, side: Option<bool>, now: Instant) {
        let Some(side) = side else {
            return;
        };
        self.0
            .retain(|&(known, _, expiry)| known != base && now < expiry);
        if self.0.len() == 2 * CANDIDATES_PER_ATTEMPT {
            self.0.pop_front();
        }
        self.0.push_back((base, side, now + REACTION_RETRY));
    }
}

impl Population {
    /// Merge live and resident sources without duplicating provenance or
    /// reversing a verified side during the reaction cooldown.
    pub(super) fn candidates(
        &mut self,
        hostile: &VecDeque<Actor>,
        friendly: &VecDeque<Actor>,
    ) -> (Vec<Actor>, Vec<Actor>) {
        let available = |observed: &VecDeque<Actor>, side| {
            observed
                .iter()
                .copied()
                .filter(|actor| self.reaction_allowed(actor.base, side) && actor.can_place())
                .collect::<Vec<_>>()
        };
        let mut enemies = available(hostile, false);
        let mut travelers = available(friendly, true);
        let seen = enemies
            .iter()
            .chain(&travelers)
            .map(Actor::provenance)
            .collect();
        self.append(&mut enemies, false, &seen);
        self.append(&mut travelers, true, &seen);
        (enemies, travelers)
    }

    /// Sample the persistent cell first, then the full attached grid. The
    /// per-world roster remembers sources when their tiles stream out.
    pub(super) fn advance(&mut self, world: u32) {
        let now = Instant::now();
        if self.references.is_empty() && self.cells.is_empty() {
            if self.rescan_at.is_some_and(|next| next > now) {
                return;
            }
            self.cells = native::roster_cells(world).into();
            self.rescan_at = Some(now + RESCAN_INTERVAL);
            self.examined = 0;
            self.pools.clear();
        }
        if self.references.is_empty() {
            let Some(cell) = self.cells.pop_front() else {
                return;
            };
            self.current_cell = cell;
            if !native::roster_references(world, cell, &mut self.references) {
                self.cells.push_back(cell);
                return;
            }
        }
        for _ in 0..SOURCES_PER_SAMPLE {
            let Some(reference) = self.references.pop() else {
                break;
            };
            self.examined += 1;
            if let Some((anchor, source)) =
                native::roster_source(world, self.current_cell, reference)
            {
                let list = source.list.or_else(|| native::authored_pool(source.id));
                self.admit(anchor, source.id, source.id, source.list);
                if let Some(list) = list
                    && self.pools.insert(list)
                {
                    for base in native::authored_pool_entries(list) {
                        self.admit(anchor, source.id, base, Some(list));
                    }
                    // A nested list may consume the full native entry budget.
                    break;
                }
            }
        }
    }

    fn admit(&mut self, anchor: Anchor, original: u32, base: u32, list: Option<u32>) {
        if let Some(indices) = self.sources.get(&(base, list)).copied() {
            for (friendly, index) in [false, true].into_iter().zip(indices) {
                if let Some(index) = index {
                    let entry = &mut self.side_mut(friendly).actors[index];
                    if entry.id != anchor.id && !entry.can_place() {
                        entry.update_witness(anchor, original);
                    }
                }
            }
            return;
        }
        let repeated =
            list.is_some() || *self.first_placement.entry(base).or_insert(anchor.id) != anchor.id;
        let Some((level, sides)) = native::authored_source(base, repeated, list.is_some()) else {
            return;
        };
        self.first_placement.remove(&base);
        let mut indices = [None; 2];
        for (side, (friendly, eligible)) in [false, true].into_iter().zip(sides).enumerate() {
            if eligible {
                let roster = self.side_mut(friendly);
                indices[side] = Some(roster.actors.len());
                roster.actors.push(Actor::resident(
                    anchor,
                    base,
                    list.map(|list| native::EncounterBase {
                        id: original,
                        reuse: native::BaseReuse::Reusable,
                        list: Some(list),
                    }),
                    level,
                    friendly,
                ));
            }
        }
        self.sources.insert((base, list), indices);
    }

    pub(super) fn counts(&self) -> (usize, usize, usize) {
        (
            self.examined,
            self.hostile.actors.len(),
            self.friendly.actors.len(),
        )
    }

    /// Rotate through qualified candidates, even when the world contains more
    /// bases than one encounter selection needs to check.
    pub(super) fn append(
        &mut self,
        out: &mut Vec<Actor>,
        friendly: bool,
        observed: &BTreeSet<(u32, u32, Option<u32>)>,
    ) {
        let roster = if friendly {
            &mut self.friendly
        } else {
            &mut self.hostile
        };
        let count = roster.actors.len();
        if count == 0 {
            return;
        }
        let window = CANDIDATES_PER_ATTEMPT.min(count);
        // Sample across the whole roster so one native cell or leveled list
        // cannot fill a window simply by being discovered together.
        let entries =
            (0..window).map(|slot| roster.actors[(roster.cursor + slot * count / window) % count]);
        let now = Instant::now();
        let mut admitted = BTreeSet::new();
        let mut lists = BTreeMap::new();
        out.extend(entries.filter(|actor| {
            !observed.contains(&actor.provenance())
                && self
                    .reactions
                    .get(actor.base, now)
                    .is_none_or(|side| side == friendly)
                && actor.can_place()
                && actor.pool().is_none_or(|list| {
                    lists
                        .entry(list)
                        .or_insert_with(|| native::authored_pool_entries(list))
                        .contains(&actor.base)
                })
                && admitted.insert(actor.provenance())
        }));
        roster.cursor = (roster.cursor + 1) % count;
    }

    /// Only a matching live observation or a recent confirmation of the
    /// exact base can waive cover for a provisional placement.
    pub(super) fn verified_witnesses(
        &self,
        world: u32,
        nearby: &[Actor],
        roster: &[Actor],
        accepts_side: impl Fn(bool) -> bool,
    ) -> BTreeSet<(u32, u32)> {
        let live_witnesses: BTreeSet<_> = nearby
            .iter()
            .filter(|actor| {
                actor.world == world
                    && accepts_side(actor.friendly)
                    && actor.eligible()
                    && !actor.dead
                    && !actor.inferred_variant()
            })
            .map(|actor| (actor.base, actor.id))
            .collect();
        let mut verified = live_witnesses;
        verified.extend(
            roster
                .iter()
                .filter(|actor| self.reaction_verified(actor.base, actor.friendly))
                .map(|actor| (actor.base, actor.id)),
        );
        verified
    }

    /// An unobserved base remains provisional. A contrary observation expires.
    pub(super) fn reaction_allowed(&self, base: u32, friendly: bool) -> bool {
        self.reactions
            .get(base, Instant::now())
            .is_none_or(|side| side == friendly)
    }

    /// Whether a recent verified copy of the exact base matched this lane.
    pub(super) fn reaction_verified(&self, base: u32, friendly: bool) -> bool {
        self.reactions.get(base, Instant::now()) == Some(friendly)
    }

    /// Learn affirmative live classifications. When a copy proves the
    /// opposite lane, the candidate retains its original world provenance.
    pub(super) fn learn_reaction(&mut self, mut actor: Actor, actual: Option<bool>) {
        self.reactions.observe(actor.base, actual, Instant::now());
        let Some(friendly) = actual.filter(|side| *side != actor.friendly) else {
            return;
        };
        actor.friendly = friendly;
        let roster = self.side_mut(friendly);
        if !roster
            .actors
            .iter()
            .any(|known| known.provenance() == actor.provenance())
        {
            roster.actors.push(actor);
        }
    }

    fn side_mut(&mut self, friendly: bool) -> &mut Roster {
        if friendly {
            &mut self.friendly
        } else {
            &mut self.hostile
        }
    }
}

// Recent observations replace the evidence for a base across this world.
// Copies of the same base cannot crowd out distinct parts of the population.
pub(super) fn remember_roster(
    roster: &mut VecDeque<Actor>,
    nearby: &[Actor],
    world: u32,
    friendly: bool,
) {
    for actor in nearby.iter().copied().filter(|actor| actor.world == world) {
        roster.retain(|old| old.id != actor.id);
        if actor.friendly != friendly || !actor.eligible() || (friendly && actor.dead) {
            continue;
        }
        roster.retain(|old| old.base != actor.base || old.pool() != actor.pool());
        if roster.len() == ROSTER_CAPACITY {
            let mut families = std::collections::BTreeSet::new();
            if let Some(index) = roster
                .iter()
                .rposition(|old| !families.insert(old.family) || old.family == actor.family)
            {
                roster.remove(index);
            } else {
                roster.pop_front();
            }
        }
        roster.push_back(actor);
    }
}

pub(super) fn live_pool_source(actor: &Actor, world: u32) -> Option<(u32, u32)> {
    (actor.world == world && !actor.friendly && actor.eligible() && !actor.dead)
        .then_some((actor.pool()?, actor.cell))
}

// Advance through the ordered live sources between attempts without raising
// the native list traversal budget. World and source checks still run at use.
pub(super) fn append_pool_variants(
    roster: &mut Vec<Actor>,
    nearby: &[Actor],
    world: u32,
    challenge: Challenge,
    scaling: bool,
    cursor: &mut usize,
) -> (usize, usize) {
    let mut sources: Vec<_> = nearby
        .iter()
        .copied()
        .filter_map(|actor| Some((live_pool_source(&actor, world)?, actor)))
        .collect();
    if sources.is_empty() {
        return (0, 0);
    }
    sources.sort_unstable_by_key(|(_, actor)| actor.id);
    let start = *cursor % sources.len();
    let first_variant = roster.len();
    let mut covered = Vec::with_capacity(POOL_ORIGINS);
    let mut reads = 0;
    for (index, &(origin, actor)) in sources
        .iter()
        .cycle()
        .skip(start)
        .take(sources.len())
        .enumerate()
    {
        *cursor = (start + index + 1) % sources.len();
        if covered.contains(&origin) {
            continue;
        }
        reads += 1;
        let before = roster.len();
        roster.extend(actor.variants().filter_map(|mut entry| {
            entry.scalable = scaling && actor_scaling::source_rejection(entry.base).is_none();
            challenge
                .planned_level(entry.level, entry.scalable, false)
                .map(|_| entry)
        }));
        // Try another witness when the first one cannot produce variants.
        if roster.len() != before {
            covered.push(origin);
        }
        if reads == POOL_ORIGINS {
            break;
        }
    }
    if roster.len() > ROSTER_CAPACITY * 2 {
        let rank = |actor: &Actor| {
            challenge
                .planned_level(actor.level, actor.scalable, false)
                .and_then(|level| challenge.level_rank(level, 1, false))
                .unwrap_or(f64::INFINITY)
        };
        roster[first_variant..].sort_by(|left, right| rank(left).total_cmp(&rank(right)));
        roster.truncate(ROSTER_CAPACITY * 2);
    }
    (reads, sources.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_recent_affirmative_reaction_controls_an_exact_base() {
        let mut memory = Reactions::default();
        let now = Instant::now();
        let base = 0x0607_d423;
        memory.observe(base, Some(false), now);
        assert_eq!(memory.get(base, now), Some(false));
        assert_eq!(memory.get(base + 1, now), None);
        let changed = now + Duration::from_secs(10);
        memory.observe(base, None, changed);
        assert_eq!(memory.get(base, changed), Some(false));
        memory.observe(base, Some(true), changed);
        assert_eq!(memory.get(base, changed), Some(true));
        assert_eq!(memory.get(base, changed + REACTION_RETRY), None);
    }
}
