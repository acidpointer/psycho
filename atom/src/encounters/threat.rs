//! Encounter-level draw and shared composition budget. Plan native or private
//! fixed levels before placement, then price the verified reference level.

use super::EncounterConfig;
use super::engine::Player;

const LEVEL_WEIGHTS: [[u64; 10]; 3] = [
    [320, 240, 150, 105, 75, 45, 30, 20, 10, 5],
    [260, 220, 160, 120, 90, 60, 40, 30, 15, 5],
    [200, 190, 160, 130, 105, 80, 55, 45, 25, 10],
];
pub(super) const ELITE_MIN: u8 = 8;
const MAX_OFFSET: u8 = 10;

/// An automatic opportunity keeps this draw through placement retries.
#[derive(Clone, Copy)]
pub(super) struct LevelDraw {
    pub world: u32,
    pub player_level: u32,
    pub offset: u8,
    pub ceiling: u8,
    pub opened_at: u64,
}

impl LevelDraw {
    pub(super) fn new(
        player: Player,
        random: u64,
        elite_ready: bool,
        opened_at: u64,
        config: EncounterConfig,
    ) -> Self {
        let weights = LEVEL_WEIGHTS[usize::from(config.threat())];
        let mut ticket = random % weights.iter().sum::<u64>();
        let offset = weights
            .iter()
            .position(|&weight| {
                if ticket < weight {
                    true
                } else {
                    ticket -= weight;
                    false
                }
            })
            .map_or(MAX_OFFSET, |index| index as u8 + 1);
        let ceiling = if elite_ready {
            offset
        } else {
            offset.min(ELITE_MIN - 1)
        };
        Self {
            world: player.world,
            player_level: player.level as u32,
            offset,
            ceiling,
            opened_at,
        }
    }

    pub(super) fn matches(self, player: Player) -> bool {
        self.world == player.world && f64::from(self.player_level) == player.level
    }
}

/// Keep the weighted target separate from the admitted level range. The
/// budget prices extra members and pressure independently of absolute level.
#[derive(Clone, Copy)]
pub(super) struct Challenge {
    pub draw: LevelDraw,
    pub budget: u16,
    ceiling: u8,
    exact_level: Option<u8>,
}

impl Challenge {
    pub(super) fn new(
        draw: LevelDraw,
        config: EncounterConfig,
        threats: usize,
        exact_level: Option<u8>,
        formation: bool,
        elite_ready: bool,
    ) -> Self {
        let budget = [350, 410, 470][usize::from(config.threat())] - 50 * threats.min(3) as u16;
        let ceiling = exact_level.unwrap_or(if elite_ready && !formation {
            MAX_OFFSET
        } else {
            ELITE_MIN - 1
        });
        Self {
            draw,
            budget,
            ceiling,
            exact_level,
        }
    }

    /// Reserve elite composition for elite draws or a roster with only elites.
    /// The caller supplies local hostile levels that passed source and history checks.
    pub(super) fn for_roster(mut self, levels: impl Iterator<Item = f64>) -> Self {
        if self.exact_level.is_none() && self.elite_window() {
            let mut common = false;
            let mut elite = false;
            for offset in levels.filter_map(|level| self.offset(level)) {
                common |= offset < ELITE_MIN;
                elite |= offset >= ELITE_MIN;
            }
            if !elite || (common && self.draw.ceiling < ELITE_MIN) {
                self.ceiling = ELITE_MIN - 1;
            }
        }
        self
    }

    pub(super) fn preferred_offset(self, group: usize) -> u8 {
        let preferred = self
            .exact_level
            .unwrap_or(self.draw.ceiling.min(self.ceiling));
        if group > 1 {
            preferred.min(3)
        } else {
            preferred
        }
    }

    /// Favor the target and weaker challenge tiers first. Order native
    /// fallback levels by strength after every challenge tier.
    pub(super) fn level_rank(self, level: f64, group: usize, repeated: bool) -> Option<f64> {
        if let Some(offset) = self.offset(level) {
            let preferred = self.preferred_offset(group);
            let rank = offset.abs_diff(preferred) + MAX_OFFSET * u8::from(offset > preferred);
            return Some(f64::from(rank + MAX_OFFSET * u8::from(repeated)));
        }
        self.native_fallback(level)
            .then_some(f64::from(3 * MAX_OFFSET) + f64::from(self.draw.player_level) - level)
    }

    pub(super) fn ceiling(self) -> u8 {
        self.ceiling
    }

    pub(super) fn offset(self, level: f64) -> Option<u8> {
        let offset = level - f64::from(self.draw.player_level);
        ((1.0..=f64::from(self.ceiling)).contains(&offset)
            && offset.fract() == 0.0
            && self
                .exact_level
                .is_none_or(|exact| offset == f64::from(exact)))
        .then_some(offset as u8)
    }

    /// Ordinary encounters can keep the strongest locally available native level.
    pub(super) fn native_fallback(self, level: f64) -> bool {
        self.exact_level.is_none()
            && (1.0..=f64::from(self.draw.player_level)).contains(&level)
            && level.fract() == 0.0
    }

    pub(super) fn cost(self, level: f64, support: bool) -> Option<u16> {
        if let Some(offset) = self.offset(level) {
            return (!support || offset <= 3).then_some(100 + 15 * u16::from(offset - 1));
        }
        self.native_fallback(level).then_some(100)
    }

    /// Raise a verified copy to the draw or keep its eligible native level.
    pub(super) fn planned_level(
        self,
        authored: f64,
        can_scale: bool,
        support: bool,
    ) -> Option<f64> {
        let native = self.cost(authored, support).map(|_| authored);
        if can_scale && authored.is_finite() && authored >= 1.0 && authored.fract() == 0.0 {
            let offset = self.preferred_offset(if support { 2 } else { 1 });
            if let Some(target) = self
                .draw
                .player_level
                .checked_add(u32::from(offset))
                .and_then(|target| i16::try_from(target).ok())
            {
                let target = f64::from(target);
                if authored < target && self.offset(target).is_some() {
                    return Some(target);
                }
            }
        }
        native
    }

    pub(super) fn elite(self, level: f64) -> bool {
        self.offset(level).is_some_and(|offset| offset >= ELITE_MIN)
    }

    pub(super) fn elite_window(self) -> bool {
        self.ceiling >= ELITE_MIN
    }
}

/// Price hostile levels and bound friendly groups by actor count.
#[derive(Clone, Copy)]
pub(super) enum Budget {
    Hostile(Challenge),
    Friendly,
}

impl Budget {
    /// Rival patrols use the existing independent budgets, one per side.
    pub(super) fn for_side(challenge: Challenge, friendly: bool) -> Self {
        if friendly {
            Self::Friendly
        } else {
            Self::Hostile(challenge)
        }
    }

    pub(super) fn limit(self) -> u16 {
        match self {
            Self::Hostile(challenge) => challenge.budget,
            Self::Friendly => 2,
        }
    }

    pub(super) fn planned_level(self, actor: &super::engine::Actor, support: bool) -> Option<f64> {
        match self {
            Self::Hostile(challenge) => {
                challenge.planned_level(actor.level, actor.scalable, support)
            }
            Self::Friendly => self.cost(actor.level, support).map(|_| actor.level),
        }
    }

    pub(super) fn planned_cost(self, actor: &super::engine::Actor, support: bool) -> Option<u16> {
        self.cost(self.planned_level(actor, support)?, support)
    }

    pub(super) fn cost(self, level: f64, support: bool) -> Option<u16> {
        match self {
            Self::Hostile(challenge) => challenge.cost(level, support),
            Self::Friendly => {
                (level.is_finite() && level >= 1.0 && level.fract() == 0.0).then_some(1)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encounters::Request;

    fn challenge(preferred: u8, request: Option<Request>, elite_ready: bool) -> Challenge {
        Challenge::new(
            LevelDraw {
                world: 0x0607ea1f,
                player_level: 17,
                offset: preferred,
                ceiling: preferred,
                opened_at: 0,
            },
            EncounterConfig::default(),
            0,
            if let Some(Request::Level(offset)) = request {
                Some(offset)
            } else {
                None
            },
            matches!(request, Some(Request::Group(2..=3) | Request::Split(_))),
            elite_ready,
        )
    }

    #[test]
    fn low_draw_keeps_higher_local_hostiles_eligible() {
        for request in [None, Some(Request::Surprise)] {
            let challenge = challenge(1, request, true).for_roster([20.0, 23.0].into_iter());
            let budget = Budget::Hostile(challenge);
            assert_eq!(challenge.preferred_offset(1), 1);
            assert_eq!(budget.cost(20.0, false), Some(130));
            assert_eq!(budget.cost(23.0, false), Some(175));
            assert!(challenge.level_rank(20.0, 1, false) < challenge.level_rank(23.0, 1, false));
            assert!(challenge.level_rank(18.0, 1, false) < challenge.level_rank(20.0, 1, false));
            assert!(challenge.level_rank(23.0, 1, true) < challenge.level_rank(17.0, 1, false));
            assert_eq!(budget.cost(17.0, false), Some(100));
            assert_eq!(budget.cost(28.0, false), None);
            assert_eq!(budget.cost(23.0, true), None);
        }
    }

    #[test]
    fn elite_admission_respects_the_draw_roster_and_spacing() {
        let levels = [21.0, 26.0, 27.0];
        let common = challenge(1, None, true).for_roster(levels.into_iter());
        assert_eq!(common.offset(21.0), Some(4));
        assert_eq!(common.offset(26.0), None);
        assert!(!common.elite_window());

        let rare = challenge(9, None, true).for_roster(levels.into_iter());
        assert!(rare.elite(26.0));
        assert!(rare.level_rank(26.0, 1, false) < rare.level_rank(21.0, 1, false));

        let elite_only = [26.0, 27.0];
        let fallback = challenge(1, None, true).for_roster(elite_only.into_iter());
        assert!(fallback.elite_window());
        assert!(fallback.elite(27.0));
        let cooling = challenge(1, None, false).for_roster(elite_only.into_iter());
        assert_eq!(cooling.offset(26.0), None);
        let squad = challenge(1, Some(Request::Group(3)), true).for_roster(elite_only.into_iter());
        assert_eq!(squad.offset(26.0), None);
    }

    #[test]
    fn local_level_thirteen_can_fill_the_level_twenty_one_draw() {
        let challenge = challenge(4, None, true);
        let budget = Budget::Hostile(
            challenge.for_roster(
                [9.0, 13.0]
                    .into_iter()
                    .filter_map(|level| challenge.planned_level(level, true, false)),
            ),
        );
        assert_eq!(challenge.planned_level(13.0, true, false), Some(21.0));
        assert_eq!(challenge.planned_level(9.0, true, true), Some(20.0));
        assert_eq!(challenge.planned_level(13.0, false, false), Some(13.0));
        assert_eq!(challenge.planned_level(18.0, true, false), Some(21.0));
        assert_eq!(challenge.planned_level(18.0, false, false), Some(18.0));
        assert_eq!(challenge.planned_level(23.0, true, false), Some(23.0));
        assert_eq!(challenge.planned_level(28.0, true, false), None);
        assert_eq!(budget.cost(21.0, false), Some(145));
        assert_eq!(budget.cost(13.0, false), Some(100));
        assert_eq!(budget.cost(13.0, true), Some(100));
        assert_eq!(budget.cost(13.5, false), None);
        assert_eq!(budget.cost(0.0, false), None);
        assert!(challenge.level_rank(13.0, 1, true) < challenge.level_rank(9.0, 1, false));
    }

    #[test]
    fn manual_level_request_keeps_its_exact_offset() {
        let exact = challenge(1, Some(Request::Level(10)), true)
            .for_roster([18.0, 26.0, 27.0, 28.0].into_iter());
        assert_eq!(exact.offset(27.0), Some(10));
        assert_eq!(exact.offset(26.0), None);
        assert_eq!(exact.offset(28.0), None);
        assert_eq!(exact.planned_level(13.0, true, false), Some(27.0));
        assert_eq!(exact.planned_level(13.0, false, false), None);
        assert_eq!(exact.cost(13.0, false), None);
        assert_eq!(exact.planned_level(28.0, true, false), None);
    }
}
