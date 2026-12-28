//! Recheck planned corridors at commit and while executing Travel. All
//! evidence expires at the next game sample. Share a single scenery scan
//! among the actors requesting a package on this tick.

use super::{Anchor, native};
use crate::camera::third_person::Vec3;
const LIMIT: usize = 2048;
const PER_CELL: usize = 12;
const CLEARANCE: f32 = 768.0;

/// One bounded, game-thread-only snapshot. A failed scan must not be used.
#[derive(Default)]
pub(in crate::encounters) struct Landscape {
    destinations: Vec<Anchor>,
    reserved: Vec<Vec3>,
    coverage: Vec<(i32, i32)>,
}

impl Landscape {
    /// Resolve candidate ownership only for planning, after leaving the
    /// cell locks. A recheck of existing legs needs no candidate queries.
    pub(in crate::encounters) fn candidates(&self) -> impl Iterator<Item = Anchor> + '_ {
        self.destinations
            .iter()
            .copied()
            .filter(|a| self.clear(a.point) && native::independent(*a))
    }

    // A route cannot claim quiet terrain in a missing grid cell. Include
    // the clearance margin around both endpoints and the space between.
    fn covered(&self, a: Vec3, b: Vec3) -> bool {
        let lower = native::coordinates(Vec3::new(
            a.x.min(b.x) - CLEARANCE,
            a.y.min(b.y) - CLEARANCE,
            a.z,
        ));
        let upper = native::coordinates(Vec3::new(
            a.x.max(b.x) + CLEARANCE,
            a.y.max(b.y) + CLEARANCE,
            b.z,
        ));
        lower.0 <= upper.0
            && lower.1 <= upper.1
            && upper.0 - lower.0 <= 4
            && upper.1 - lower.1 <= 4
            && (lower.0..=upper.0)
                .all(|x| (lower.1..=upper.1).all(|y| self.coverage.contains(&(x, y))))
    }

    pub(in crate::encounters) fn scan(&mut self, world: u32, cells: &[u32], player: Vec3) -> bool {
        self.destinations.clear();
        self.coverage.clear();
        self.reserved.clear();
        self.reserved.reserve(LIMIT);
        self.destinations.reserve(cells.len() * PER_CELL);
        for &cell in cells {
            let first = self.destinations.len();
            let Some(coords) = native::scenery(world, cell, |observation| match observation {
                native::Scenery::Reserved(point) => self.reserve_point(point),
                native::Scenery::Landmark(anchor) => {
                    if self.destinations.len() - first < PER_CELL
                        && (player - anchor.point).length() <= 8500.0
                    {
                        self.destinations.push(anchor);
                    }
                    true
                }
            }) else {
                return false;
            };
            self.coverage.push(coords);
        }
        true
    }

    fn reserve_point(&mut self, point: Vec3) -> bool {
        if self.reserved.len() == LIMIT || !point.is_finite() {
            return false;
        }
        self.reserved.push(point);
        true
    }

    pub(in crate::encounters) fn clear(&self, point: Vec3) -> bool {
        self.covered(point, point)
            && self
                .reserved
                .iter()
                .all(|&other| (other - point).length_squared() >= CLEARANCE * CLEARANCE)
    }

    /// A path entering a protected ball must spend at least the sum of
    /// distances from both endpoints to its surface. Use the native route
    /// estimate as a conservative planning filter, never as a guarantee.
    pub(in crate::encounters) fn allows(&self, a: Vec3, b: Vec3, length: f32) -> bool {
        self.covered(a, b) && self.reserved.iter().all(|&p| avoids(a, b, length, p))
    }
}

pub(in crate::encounters) fn avoids(a: Vec3, b: Vec3, length: f32, p: Vec3) -> bool {
    (a - p).length() + (b - p).length() > length + 2.0 * CLEARANCE
}

pub(in crate::encounters) struct Passage<'a> {
    actors: &'a [Vec3],
    cells: &'a [u32],
    player: Vec3,
    landscape: &'a mut Landscape,
    surveyed: Option<bool>,
}

impl<'a> Passage<'a> {
    pub(in crate::encounters) fn new(
        actors: &'a [Vec3],
        cells: &'a [u32],
        player: Vec3,
        landscape: &'a mut Landscape,
    ) -> Self {
        Self {
            actors,
            cells,
            player,
            landscape,
            surveyed: None,
        }
    }

    /// Check new arrivals even if the native package is already running.
    pub(in crate::encounters) fn occupied(&self, from: Anchor, to: Anchor, length: f32) -> bool {
        from.world != to.world
            || !self.cells.contains(&from.cell)
            || !self.cells.contains(&to.cell)
            || self
                .actors
                .iter()
                .any(|&point| !avoids(from.point, to.point, length, point))
    }

    /// Only a complete current survey may authorize a new package.
    pub(in crate::encounters) fn clear(&mut self, from: Anchor, to: Anchor, length: f32) -> bool {
        !self.occupied(from, to, length)
            && *self
                .surveyed
                .get_or_insert_with(|| self.landscape.scan(from.world, self.cells, self.player))
            && self.landscape.allows(from.point, to.point, length)
            && native::independent(to)
    }
}
