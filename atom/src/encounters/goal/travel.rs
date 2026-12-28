//! Execute an owned actor's verified Travel leg. Native readback and arrival
//! are separate from publication. All observations are local to this process.

use super::{Anchor, native};
use crate::camera::third_person::Vec3;

use native::ARRIVAL;
pub(in crate::encounters) const ENCOUNTER_LIFETIME: u16 = 180;
const ACTIVATION_LIMIT: u8 = 45;
const RETRY: u8 = 5;
const STALL: u8 = 18;
const PROGRESS: f32 = 64.0;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::encounters) enum Outcome {
    Pending,
    Arrived,
    Failed,
}

pub(super) enum Waypoint {
    Waiting(&'static str),
    Changed,
    Ready { point: Vec3, continuous: bool },
}

/// Revalidate both attached endpoints before charging a Travel or hold sample.
pub(super) fn waypoint(actor: Anchor, target: Anchor) -> Waypoint {
    let Some(continuous) = native::travel_process(actor) else {
        return Waypoint::Waiting("actor_process_unavailable");
    };
    if !native::attached(target.world, target.cell) {
        return Waypoint::Waiting("target_cell_unattached");
    }
    if !native::independent(target) {
        return Waypoint::Changed;
    }
    native::anchor_point(target)
        .filter(|point| (*point - target.point).length() <= 32.0)
        .map_or(Waypoint::Changed, |point| Waypoint::Ready {
            point,
            continuous,
        })
}

/// The member retains one leg for a full goal or a simple approach.
#[derive(Clone, Default)]
pub(in crate::encounters) struct Leg {
    stage: &'static str,
    continuous: Option<bool>,
    waiting: u8,
    retry_at: u8,
    initial_cost: Option<f32>,
    motion: Motion,
}

#[derive(Clone, Default)]
struct Motion {
    active: u16,
    idle: u8,
    closest: Option<f32>,
    best_cost: Option<f32>,
}

impl Motion {
    // A native path recheck can account for a detour without treating
    // sideways motion or a loop as progress toward the target.
    fn advance(&mut self, distance: f32, path_cost: impl FnOnce() -> Option<f32>) -> bool {
        self.active = self.active.saturating_add(1);
        self.idle = self.idle.saturating_add(1);
        if self.closest.is_none_or(|old| old - distance >= PROGRESS) {
            self.closest = Some(distance);
            self.idle = 0;
        } else if self.idle >= STALL
            && let Some(cost) = path_cost()
            && self.best_cost.is_some_and(|old| old - cost >= PROGRESS)
        {
            self.best_cost = Some(cost);
            self.idle = 0;
        }
        self.idle >= STALL || self.active >= ENCOUNTER_LIFETIME
    }
}

impl Leg {
    /// Invalidate observations while preserving the elapsed movement allowance.
    pub(in crate::encounters) fn pause(&mut self) {
        self.continuous = None;
        self.motion.idle = 0;
        self.motion.closest = None;
        self.motion.best_cost = None;
    }

    /// Advance one sampled leg. Combat remains owned by the engine.
    pub(in crate::encounters) fn advance(
        &mut self,
        actor: Anchor,
        target: Anchor,
        combat: bool,
        passage: &mut super::Passage,
    ) -> Outcome {
        let chord = (target.point - actor.point).length();
        if combat {
            self.pause();
            return self.report(actor, target, chord, "combat", Outcome::Pending);
        }
        if passage.occupied(actor, target, chord) {
            return self.report(actor, target, chord, "occupied_route", Outcome::Failed);
        }
        let (point, continuous) = match waypoint(actor, target) {
            Waypoint::Waiting(reason) => {
                self.pause();
                return self.report(actor, target, chord, reason, Outcome::Pending);
            }
            Waypoint::Changed => {
                return self.report(actor, target, chord, "waypoint_changed", Outcome::Failed);
            }
            Waypoint::Ready { point, continuous } => (point, continuous),
        };
        let distance = (point - actor.point).length();
        if distance < ARRIVAL {
            return self.report(actor, target, distance, "arrived", Outcome::Arrived);
        }
        if self.continuous != Some(continuous) {
            self.continuous = Some(continuous);
            self.retry_at = self.waiting;
            self.motion.idle = 0;
        }
        if native::traveling_to(actor, target) {
            if continuous {
                if self.motion.closest.is_none() {
                    let cost = self
                        .motion
                        .best_cost
                        .or_else(|| native::path(actor, target));
                    self.initial_cost = self.initial_cost.or(cost);
                    self.motion.best_cost = cost;
                }
                if self
                    .motion
                    .advance(distance, || native::path(actor, target))
                {
                    let reason = if self.motion.idle >= STALL {
                        "stalled"
                    } else {
                        "movement_timeout"
                    };
                    return self.report(actor, target, distance, reason, Outcome::Failed);
                }
            }
            self.waiting = 0;
            self.retry_at = 0;
            let stage = if continuous {
                "active"
            } else {
                "active_lower_process"
            };
            return self.report(actor, target, distance, stage, Outcome::Pending);
        }

        self.waiting = self.waiting.saturating_add(1);
        if self.waiting > ACTIVATION_LIMIT {
            return self.report(
                actor,
                target,
                distance,
                "activation_timeout",
                Outcome::Failed,
            );
        }
        if self.waiting < self.retry_at {
            return Outcome::Pending;
        }
        self.retry_at = self.waiting + RETRY;
        let stage = if !native::travel_available() {
            "package_unavailable"
        } else if let Some(cost) = native::path(actor, target) {
            if !passage.clear(actor, target, cost) {
                return self.report(actor, target, distance, "reserved_route", Outcome::Failed);
            }
            self.initial_cost.get_or_insert(cost);
            match native::travel(actor, target) {
                Ok(()) => {
                    self.motion.best_cost = Some(cost);
                    "requested"
                }
                Err("combat") => {
                    self.waiting -= 1;
                    self.pause();
                    "combat"
                }
                Err(reason) => reason,
            }
        } else {
            "path_unavailable"
        };
        self.report(actor, target, distance, stage, Outcome::Pending)
    }

    fn report(
        &mut self,
        actor: Anchor,
        target: Anchor,
        distance: f32,
        stage: &'static str,
        outcome: Outcome,
    ) -> Outcome {
        if std::mem::replace(&mut self.stage, stage) != stage {
            log::debug!(
                "[ENCOUNTERS] Travel state={stage} ref={:08X} target={:08X} remaining={distance:.0} initial_path={:?} active_samples={} activation_samples={}",
                actor.id,
                target.id,
                self.initial_cost,
                self.motion.active,
                self.waiting,
            );
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_on_a_distant_waypoint_outlives_the_old_deadline() {
        let mut motion = Motion::default();
        for sample in 0..63 {
            assert!(!motion.advance(7128.0 - 100.0 * sample as f32, || None));
        }
    }

    #[test]
    fn route_detour_can_resume_progress_but_wandering_expires() {
        let mut motion = Motion {
            best_cost: Some(7128.0),
            ..Motion::default()
        };
        for _ in 0..=STALL {
            assert!(!motion.advance(4800.0, || Some(6900.0)));
        }
        for _ in 1..STALL {
            assert!(!motion.advance(4800.0, || Some(6900.0)));
        }
        assert!(motion.advance(4800.0, || Some(6900.0)));
    }
}
