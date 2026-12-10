//! Read-only scene proposals. The director owns their timing and selection.

use std::num::NonZeroU16;

use crate::camera::third_person::Vec3;
use crate::encounters::{Anchor, Band, Request, goal::Kind};

#[derive(Clone, Copy)]
pub(in crate::encounters) enum Approach {
    Ahead(Band),
    Prefer(Band),
    Exact(Band),
}

#[derive(Clone, Copy)]
pub(in crate::encounters) struct SceneIntent {
    pub goal: Kind,
    pub friendly: bool,
    pub sites: usize,
    pub members: usize,
    pub exact_formation: bool,
    pub require_route: bool,
    /// Only strategies that explicitly opt in can place during a light fight.
    pub during_combat: bool,
    pub approach: Approach,
    pub focus: Option<Anchor>,
    pub avoid_family: Option<u64>,
}

#[derive(Clone, Copy)]
pub(super) struct Context {
    pub heading: Option<Vec3>,
    pub long_journey: bool,
    pub scene: Option<Anchor>,
    pub repeat_family: Option<u64>,
    pub hostile: bool,
    pub friendly: bool,
    pub calm: u64,
    pub light_combat: bool,
    pub split_capacity: usize,
    pub group: usize,
    pub patrol_group: usize,
}

type Proposal = (NonZeroU16, SceneIntent);
pub(super) type Strategy = fn(&Context) -> Option<Proposal>;

pub(super) const STRATEGIES: &[(&str, Strategy)] = &[
    ("passing_patrol", passing_patrol),
    ("friendly_patrol", friendly_patrol),
    ("local_lookout", local_lookout),
    ("investigate_aftermath", investigate_aftermath),
    ("break_pattern", break_pattern),
    ("split_approach", split_approach),
];

impl SceneIntent {
    fn new(goal: Kind, approach: Approach) -> Self {
        Self {
            goal,
            friendly: false,
            sites: 1,
            members: 1,
            exact_formation: false,
            require_route: true,
            during_combat: false,
            approach,
            focus: None,
            avoid_family: None,
        }
    }

    /// Console requests describe a scene without opening an automatic window.
    pub(super) fn manual(request: Request, context: &Context, band: Band) -> Self {
        let goal = match request {
            Request::Goal(kind) => kind,
            Request::Friendly => Kind::Patrol,
            _ => Kind::Cross,
        };
        let mut intent = Self::new(goal, Approach::Prefer(band));
        intent.require_route = matches!(request, Request::Goal(_) | Request::Friendly);
        intent.friendly = request == Request::Friendly;
        intent.members = if intent.friendly {
            context.group.min(2)
        } else {
            context.group
        };
        match request {
            Request::Group(members) => {
                intent.members = members;
                intent.exact_formation = true;
            }
            Request::Split(sites) => {
                intent.sites = sites;
                intent.members = 1;
                intent.exact_formation = true;
            }
            Request::Level(_) => {
                intent.members = 1;
                intent.exact_formation = true;
            }
            Request::Distance(band) => intent.approach = Approach::Exact(band),
            Request::Goal(Kind::Investigate) => {
                intent.members = 1;
                intent.focus = context.scene;
            }
            _ => {}
        }
        intent
    }

    /// Check the context that an elected scene cannot safely adjust on retry.
    pub(super) fn same_context(self, proposed: Self) -> bool {
        let focus_key = |anchor: Anchor| (anchor.world, anchor.cell, anchor.id);
        self.goal == proposed.goal
            && self.friendly == proposed.friendly
            && self.require_route == proposed.require_route
            && self.exact_formation == proposed.exact_formation
            && self.focus.map(focus_key) == proposed.focus.map(focus_key)
            && self.avoid_family == proposed.avoid_family
            && self.during_combat == proposed.during_combat
            && (!self.exact_formation
                || (self.sites == proposed.sites && self.members == proposed.members))
    }
}

fn passing_patrol(context: &Context) -> Option<Proposal> {
    let band = if context.long_journey {
        Band::VeryFar
    } else {
        Band::Far
    };
    let mut scene = SceneIntent::new(Kind::Cross, Approach::Ahead(band));
    scene.members = if context.light_combat {
        1
    } else {
        context.patrol_group
    };
    if context.light_combat {
        scene.approach = Approach::Exact(Band::VeryFar);
        scene.during_combat = true;
    }
    (context.hostile && context.heading.is_some()).then_some((NonZeroU16::new(8)?, scene))
}

fn friendly_patrol(context: &Context) -> Option<Proposal> {
    let approach = if context.heading.is_some() {
        Approach::Ahead(Band::Far)
    } else {
        Approach::Prefer(Band::Far)
    };
    let mut scene = SceneIntent::new(Kind::Patrol, approach);
    scene.friendly = true;
    scene.members = context.group.min(2);
    let weight = if context.repeat_family.is_some() {
        8
    } else {
        4
    };
    (context.friendly && !context.light_combat).then_some((NonZeroU16::new(weight)?, scene))
}

fn local_lookout(context: &Context) -> Option<Proposal> {
    let mut scene = SceneIntent::new(Kind::Guard, Approach::Prefer(Band::Far));
    scene.members = context.group;
    scene.require_route = false;
    (context.hostile && context.calm != 0 && !context.light_combat)
        .then_some((NonZeroU16::new(4)?, scene))
}

fn investigate_aftermath(context: &Context) -> Option<Proposal> {
    let mut scene = SceneIntent::new(Kind::Investigate, Approach::Prefer(Band::Medium));
    scene.focus = Some(context.scene?);
    (context.hostile && context.calm >= 12 && !context.light_combat)
        .then_some((NonZeroU16::new(12)?, scene))
}

fn break_pattern(context: &Context) -> Option<Proposal> {
    let mut scene = SceneIntent::new(Kind::Patrol, Approach::Prefer(Band::Far));
    scene.members = context.patrol_group;
    scene.avoid_family = Some(context.repeat_family?);
    (context.hostile && context.calm >= 5 && !context.light_combat)
        .then_some((NonZeroU16::new(10)?, scene))
}

fn split_approach(context: &Context) -> Option<Proposal> {
    let mut scene = SceneIntent::new(Kind::Cross, Approach::Prefer(Band::Far));
    scene.sites = (2 + usize::from(context.repeat_family.is_some())).min(context.split_capacity);
    scene.exact_formation = true;
    (context.hostile && scene.sites >= 2 && context.heading.is_some() && !context.light_combat)
        .then_some((NonZeroU16::new(1)?, scene))
}
