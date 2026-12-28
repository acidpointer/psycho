//! Advance owned encounter goals across native Travel legs. Combat can
//! interrupt a leg; saved progress contains positions and IDs only.

use super::{Anchor, native};
mod clearance;
pub(super) use clearance::{Landscape, Passage, avoids};
use native::ARRIVAL;
mod travel;
pub(super) use travel::{ENCOUNTER_LIFETIME, Leg, Outcome};
use travel::{Waypoint, waypoint};

const GUARD_RADIUS: f32 = 640.0;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Kind {
    Cross = 0,
    Guard = 1,
    Patrol = 2,
    Investigate = 3,
    Rest = 4,
    Territory = 5,
    Rival = 6,
}

impl Kind {
    pub(super) fn decode(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Cross),
            1 => Some(Self::Guard),
            2 => Some(Self::Patrol),
            3 => Some(Self::Investigate),
            4 => Some(Self::Rest),
            5 => Some(Self::Territory),
            6 => Some(Self::Rival),
            _ => None,
        }
    }

    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Cross => "cross",
            Self::Guard => "guard",
            Self::Patrol => "patrol",
            Self::Investigate => "investigate",
            Self::Rest => "rest",
            Self::Territory => "territory",
            Self::Rival => "rival",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Role {
    Lead = 0,
    Support = 1,
    Lookout = 2,
}

impl Role {
    pub(super) fn decode(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Lead),
            1 => Some(Self::Support),
            2 => Some(Self::Lookout),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Route {
    pub kind: Kind,
    pub role: Role,
    pub stop: Anchor,
    pub next: Option<Anchor>,
    pub exit: Anchor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Phase {
    Approach = 0,
    Hold = 1,
    Leave = 2,
    Patrol = 3,
}

impl Phase {
    pub(super) fn decode(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Approach),
            1 => Some(Self::Hold),
            2 => Some(Self::Leave),
            3 => Some(Self::Patrol),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Progress {
    pub group: u64,
    pub route: Route,
    pub phase: Phase,
    pub ticks: u8,
    withdraw: bool,
}

impl Progress {
    pub(super) fn new(group: u64, route: Route) -> Self {
        Self {
            group,
            route,
            phase: Phase::Approach,
            ticks: 0,
            withdraw: false,
        }
    }

    /// Restore the route phase with fresh process-local movement observations.
    pub(super) fn from_saved(
        group: u64,
        route: Route,
        phase: Phase,
        ticks: u8,
        withdraw: bool,
    ) -> Self {
        Self {
            phase,
            ticks: if phase == Phase::Hold { ticks } else { 0 },
            withdraw,
            ..Self::new(group, route)
        }
    }

    pub(super) fn is_withdrawing(&self) -> bool {
        self.withdraw
    }

    /// Schedule the exit and report whether a new withdrawal was ordered.
    pub(super) fn withdraw(&mut self) -> bool {
        !std::mem::replace(&mut self.withdraw, true)
    }

    /// Restart observations when the package or actor's live state was lost.
    pub(super) fn reset_observation(&mut self) {
        if self.phase == Phase::Hold {
            self.ticks = 0;
        }
    }

    /// Return true when this actor's goal has resolved and can retire.
    pub(super) fn advance(
        &mut self,
        leg: &mut Leg,
        actor: Anchor,
        combat: bool,
        passage: &mut Passage,
    ) -> bool {
        if !combat && self.withdraw && self.phase != Phase::Leave {
            self.transition(leg, actor, Phase::Leave);
        }
        let target = match self.phase {
            Phase::Approach | Phase::Hold => self.route.stop,
            Phase::Patrol => self.route.next.unwrap_or(self.route.exit),
            Phase::Leave => self.route.exit,
        };
        if self.phase == Phase::Hold && !combat {
            if passage.occupied(actor, target, (actor.point - target.point).length()) {
                return self.leave_or_retire(leg, actor);
            }
            return self.hold(leg, actor, target);
        }
        self.reset_observation();
        match leg.advance(actor, target, combat, passage) {
            Outcome::Pending => false,
            Outcome::Arrived if self.phase == Phase::Leave => {
                log::debug!(
                    "[ENCOUNTERS] Goal completed group={} ref={:08X} withdraw={}",
                    self.group,
                    actor.id,
                    self.withdraw
                );
                true
            }
            Outcome::Arrived => {
                let next = if self.phase == Phase::Patrol {
                    Phase::Leave
                } else {
                    Phase::Hold
                };
                self.transition(leg, actor, next);
                false
            }
            Outcome::Failed => self.leave_or_retire(leg, actor),
        }
    }

    fn hold(&mut self, leg: &mut Leg, actor: Anchor, target: Anchor) -> bool {
        let point = match waypoint(actor, target) {
            Waypoint::Ready {
                point,
                continuous: true,
            } => point,
            Waypoint::Changed => return self.leave_or_retire(leg, actor),
            _ => {
                self.reset_observation();
                return false;
            }
        };
        self.ticks = self.ticks.saturating_add(1);
        let hold = match (self.route.kind, self.route.role) {
            (Kind::Guard, Role::Lookout) => 32,
            (Kind::Guard, _) => 24,
            (Kind::Patrol, _) => 8,
            (Kind::Cross, _) => 4,
            (Kind::Investigate, _) => 12,
            (Kind::Rest, Role::Lookout) => 24,
            (Kind::Rest, _) => 20,
            (Kind::Territory, _) => 36,
            (Kind::Rival, _) => 16,
        };
        let radius = if matches!(self.route.kind, Kind::Guard | Kind::Territory) {
            GUARD_RADIUS
        } else {
            ARRIVAL
        };
        if (actor.point - point).length() >= radius {
            self.transition(leg, actor, Phase::Approach);
        } else if self.ticks >= hold {
            log::debug!(
                "[ENCOUNTERS] Goal hold complete group={} ref={:08X} target={:08X} samples={hold}",
                self.group,
                actor.id,
                target.id
            );
            let next = if self.route.next.is_some() {
                Phase::Patrol
            } else {
                Phase::Leave
            };
            self.transition(leg, actor, next);
        }
        false
    }

    fn leave_or_retire(&mut self, leg: &mut Leg, actor: Anchor) -> bool {
        if self.phase == Phase::Leave {
            return true;
        }
        self.withdraw = true;
        self.transition(leg, actor, Phase::Leave);
        false
    }

    fn transition(&mut self, leg: &mut Leg, actor: Anchor, phase: Phase) {
        self.phase = phase;
        self.ticks = 0;
        *leg = Leg::default();
        log::debug!(
            "[ENCOUNTERS] Goal phase group={} ref={:08X} goal={:?} phase={phase:?} withdraw={}",
            self.group,
            actor.id,
            self.route.kind,
            self.withdraw
        );
    }
}
