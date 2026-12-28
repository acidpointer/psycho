//! Observe exterior traffic without taking ownership of it. Only continuous
//! scans can establish movement, arrivals and deaths. A repeated sighting
//! keeps the area occupied but does not generate another encounter.

use super::{AREA_DISTANCE, Actor, Anchor, Director, Player};
use crate::camera::third_person::Vec3;

#[derive(Clone, Copy)]
struct Sighting {
    anchor: Anchor,
    base: u32,
    dead: bool,
    fighting: bool,
    eligible: bool,
    moving: bool,
}

/// Short-lived observations stay in the session, never in a co-save.
#[derive(Default)]
pub(in crate::encounters) struct Traffic {
    last: Vec<Sighting>,
    current: Vec<Sighting>,
    player: Option<Vec3>,
    world: u32,
}

impl Traffic {
    pub(in crate::encounters) fn reset(&mut self) {
        self.last.clear();
        self.player = None;
    }

    /// A fresh group, a moving traveler, or an ongoing scene consumes the
    /// opportunity regardless of source. A lone static resident reserves
    /// space but does not suppress an entire region indefinitely.
    pub(in crate::encounters) fn observe(
        &mut self,
        player: Player,
        nearby: &[Actor],
        owned: impl Fn(u32) -> bool,
        director: &mut Director,
    ) {
        if self.world != player.world
            || self
                .player
                .is_some_and(|p| (p - player.point).length() > super::TRAVEL_RESET)
        {
            self.reset();
        }
        self.world = player.world;
        self.current.clear();
        let mut reason = None;
        let mut arrivals = 0;
        for a in nearby
            .iter()
            .filter(|a| a.world == player.world && !owned(a.id))
        {
            let local = (a.point - player.point).length() <= AREA_DISTANCE;
            let previous = self
                .last
                .iter()
                .find(|v| v.anchor.id == a.id && v.base == a.base);
            let moving = previous.is_some_and(|v| {
                !v.dead
                    && (v.anchor.point - a.point).horizontal_length() >= super::SAME_SPOT_DISTANCE
            });
            self.current.push(Sighting {
                anchor: a.anchor(),
                base: a.base,
                dead: a.dead,
                fighting: a.activity.fighting,
                eligible: a.eligible() && a.activity.scene_source,
                moving,
            });
            if a.dead {
                if previous.is_some_and(|v| !v.dead) {
                    if local {
                        reason = Some("recent_casualty");
                    }
                    if local
                        && previous
                            .is_some_and(|v| v.eligible && v.fighting && v.anchor.cell == a.cell)
                        && a.activity.scene_source
                        && a.id >> 24 != 0xff
                    {
                        director.casualty(a.anchor());
                    }
                }
                continue;
            }
            let attacking_local = a.activity.fighting
                && (a.party_target
                    || a.activity.target == player.id
                    || nearby.iter().any(|target| {
                        target.id == a.activity.target
                            && target.world == player.world
                            && (target.point - player.point).length() <= AREA_DISTANCE
                    }));
            if !local && !attacking_local {
                continue;
            }
            if a.activity.fighting {
                reason = Some("nearby_battle");
                if previous.is_none_or(|v| !v.fighting) && a.eligible() && !a.party_target {
                    director.record_contact(a.family);
                }
            } else if a.activity.talking && !a.activity.teammate {
                reason = Some("conversation");
            } else if !a.activity.teammate {
                if previous.is_none() && self.player.is_some() {
                    arrivals += 1;
                    if a.id >> 24 == 0xff || (a.point - player.point).length() < 1500.0 {
                        reason = Some("arrival");
                    }
                }
                if moving {
                    reason = Some("passing_traffic");
                    if a.friendly && previous.is_some_and(|v| !v.moving) {
                        director.caravan();
                    }
                }
            }
        }
        if arrivals >= 2 {
            reason = Some("new_group");
        }
        if let Some(reason) = reason {
            director.yield_to_activity(reason);
        }
        self.player = Some(player.point);
        std::mem::swap(&mut self.current, &mut self.last);
    }
}

impl Director {
    pub(in crate::encounters) fn traveling(&self) -> bool {
        self.heading.is_some() && self.journey_progress() >= super::SAME_SPOT_DISTANCE
    }
}
