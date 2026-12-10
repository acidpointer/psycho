//! Read and change live encounter state through supported xNVSE commands.
//! Script parameters use native 32-bit value slots. All returned forms and
//! arrays are consumed synchronously, then reduced to copied gameplay values.

use std::ffi::c_void;
use std::ptr::null_mut;

use libnvse::FormType;
use libnvse::api::array_var::{ArrayHandle, ArrayVars};
use libnvse::api::command_table::CommandTable;
use libnvse::api::interface::NVSEInterfaceError;
use libnvse::api::script::{CompiledScript, Scripts};
use libnvse::plugin::PluginContext;

use crate::camera::third_person::Vec3;

use super::{Anchor, Owned, native};

const NUMBER: u8 = 1;
const FORM: u8 = 2;
const ARRAY: u8 = 4;
const MAX_ACTORS: u32 = 96;
const MARKER_FALLBACK_CELLS: usize = 9;
const MARKER_FALLBACK_LIMIT: u32 = 24;

pub(super) type EngineResult<T> = Result<T, &'static str>;

/// Reaction values returned by Fallout's script commands.
#[derive(Debug)]
pub(super) struct Reaction {
    party_target: bool,
    relation: f64,
    aggression: f64,
    attack: f64,
}

impl Reaction {
    pub(super) fn allegiance(&self, npc: bool) -> Option<bool> {
        if self.relation == -1.0 {
            return None;
        }
        // GetShouldAttack includes native combat decisions and perk overrides.
        if self.party_target || self.attack > 0.0 {
            Some(false)
        } else if matches!(self.relation, 2.0 | 3.0)
            || (npc && self.relation == 0.0 && matches!(self.aggression, 0.0 | 1.0))
        {
            Some(true)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Player {
    pub id: u32,
    pub cell: u32,
    pub world: u32,
    pub point: Vec3,
    pub health: f64,
    pub level: f64,
    pub combat: bool,
}

#[derive(Clone, Copy)]
pub(super) struct Actor {
    pub id: u32,
    pub base: u32,
    pub family: u64,
    pub cell: u32,
    pub world: u32,
    pub point: Vec3,
    pub dead: bool,
    pub level: f64,
    pub party_target: bool,
    pub friendly: bool,
    pub scalable: bool,
    pub resident_source: bool,
    source: EngineResult<native::BaseReuse>,
    pool_source: Option<native::EncounterBase>,
    pub ground_witness: bool,
}

impl Actor {
    /// A nearby actor known only from the native occupancy check. It protects
    /// its location without supplying an encounter base or combat evidence.
    pub(super) fn occupant(anchor: Anchor) -> Self {
        Self {
            id: anchor.id,
            base: 0,
            family: 0,
            cell: anchor.cell,
            world: anchor.world,
            point: anchor.point,
            dead: false,
            level: 0.0,
            party_target: false,
            friendly: false,
            scalable: false,
            resident_source: false,
            source: Err("occupancy_only"),
            pool_source: None,
            ground_witness: false,
        }
    }

    /// Use a live observation as a reference-backed terrain anchor.
    pub(super) fn anchor(self) -> Anchor {
        Anchor {
            id: self.id,
            cell: self.cell,
            world: self.world,
            point: self.point,
        }
    }

    /// Copy a candidate from a reference in Fallout's persistent cell or grid.
    pub(super) fn resident(
        anchor: Anchor,
        base: u32,
        pool_source: Option<native::EncounterBase>,
        level: f64,
        friendly: bool,
    ) -> Self {
        Self {
            id: anchor.id,
            base,
            family: native::family(base, pool_source.and_then(|source| source.list)),
            cell: anchor.cell,
            world: anchor.world,
            point: anchor.point,
            dead: false,
            level,
            party_target: false,
            friendly,
            scalable: false,
            resident_source: true,
            source: Ok(native::BaseReuse::Reusable),
            pool_source,
            ground_witness: false,
        }
    }

    pub(super) fn eligible(&self) -> bool {
        matches!(self.source, Ok(native::BaseReuse::Reusable))
    }

    pub(super) fn source_rejection(&self) -> Option<&'static str> {
        match self.source {
            Ok(native::BaseReuse::Reusable) => None,
            Ok(native::BaseReuse::NeedsSecondPlacement) => Some("unproven_npc_reuse"),
            Err(reason) => Some(reason),
        }
    }

    pub(super) fn pool(&self) -> Option<u32> {
        self.pool_source?.list
    }

    /// The concrete donor and the authored reference or list that supplied it.
    pub(super) fn provenance(&self) -> (u32, u32, Option<u32>) {
        (self.base, self.id, self.pool())
    }

    /// Replace a stale observation with another one from the same world and root.
    pub(super) fn update_witness(&mut self, anchor: Anchor, original: u32) {
        self.id = anchor.id;
        self.cell = anchor.cell;
        self.point = anchor.point;
        if let Some(source) = &mut self.pool_source {
            source.id = original;
        }
    }

    pub(super) fn inferred_variant(&self) -> bool {
        self.pool_source
            .is_some_and(|source| source.id != self.base)
    }

    pub(super) fn compatible_with(&self, other: &Self) -> bool {
        let shared_pool = self.pool().is_some_and(|pool| other.pool() == Some(pool));
        self.world == other.world
            && self.friendly == other.friendly
            && (self.base == other.base
                || (self.family == other.family || shared_pool)
                    && native::squad_compatible(self.base, other.base, shared_pool))
    }

    pub(super) fn variants(self) -> impl Iterator<Item = Self> {
        self.pool_source
            .map_or_else(Vec::new, |source| {
                native::pool_variants(self.id, source, self.world)
            })
            .into_iter()
            .map(move |(base, level)| Self {
                base,
                family: native::family(base, self.pool()),
                level,
                party_target: false,
                ground_witness: false,
                scalable: false,
                ..self
            })
    }

    /// Check the live witness when attached and the recorded authored base
    /// for an actor whose source cell has streamed out.
    pub(super) fn can_place(&self) -> bool {
        if self.resident_source {
            return native::cached_actor_base(self.base, self.world, self.cell)
                && (!native::roster_cell_available(self.world, self.cell)
                    || native::roster_source(self.world, self.cell, self.id).is_some_and(
                        |(_, source)| match self.pool() {
                            Some(list) => {
                                source.list.or_else(|| native::authored_pool(source.id))
                                    == Some(list)
                            }
                            None => source.id == self.base,
                        },
                    ));
        }
        if !native::attached(self.world, self.cell) {
            return native::cached_actor_base(self.base, self.world, self.cell);
        }
        if self.inferred_variant() {
            self.variants()
                .any(|actor| actor.base == self.base && actor.level == self.level)
        } else {
            native::witness_base(self.id, self.world) == Some(self.base)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encounters::placement::supports_site;

    #[test]
    fn a_live_attack_veto_does_not_turn_into_hostility_from_aggression() {
        let vetoed = Reaction {
            party_target: false,
            relation: 1.0,
            aggression: 1.0,
            attack: 0.0,
        };
        assert_eq!(vetoed.allegiance(true), None);
        assert_eq!(
            Reaction {
                relation: 2.0,
                aggression: 2.0,
                ..vetoed
            }
            .allegiance(true),
            Some(true),
        );
        assert_eq!(
            Reaction {
                attack: 100.0,
                ..vetoed
            }
            .allegiance(true),
            Some(false)
        );
    }

    #[test]
    fn a_hostile_seen_elsewhere_can_use_a_site_in_its_own_world() {
        let mut actor = Actor {
            id: 0x0600_0100,
            base: 0x0600_0101,
            family: 0x0600_0101,
            cell: 0x0600_0102,
            world: 0x0607_ea1f,
            point: Vec3::new(16_384.0, 0.0, 0.0),
            dead: false,
            level: 13.0,
            party_target: false,
            friendly: false,
            scalable: false,
            resident_source: false,
            source: Ok(native::BaseReuse::Reusable),
            pool_source: None,
            ground_witness: true,
        };
        let site = Anchor {
            id: 0,
            cell: 0x0600_0103,
            world: actor.world,
            point: Vec3::default(),
        };
        assert!(supports_site(&actor, site));
        assert!(!supports_site(
            &actor,
            Anchor {
                world: 0x000d_db96,
                ..site
            }
        ));
        let mut roster = std::collections::VecDeque::new();
        super::super::remember_roster(&mut roster, &[actor], site.world, false);
        let local = Actor {
            id: 0x0600_0104,
            base: 0x0600_0105,
            family: 0x0600_0105,
            cell: site.cell,
            point: site.point,
            ..actor
        };
        let other_pack = Actor {
            id: 0x0600_0106,
            ..local
        };
        super::super::remember_roster(&mut roster, &[local, other_pack], site.world, false);
        assert_eq!(
            roster.iter().map(|source| source.id).collect::<Vec<_>>(),
            [actor.id, other_pack.id]
        );
        actor.friendly = true;
        assert!(supports_site(&actor, site));
        let mut friendly_sources = std::collections::VecDeque::new();
        super::super::remember_roster(&mut friendly_sources, &[actor], site.world, true);
        super::super::remember_roster(&mut friendly_sources, &[other_pack], site.world, true);
        assert_eq!(
            friendly_sources.front().map(|source| source.id),
            Some(actor.id)
        );
    }
}

pub(super) struct Placed {
    pub world: u32,
    pub cell: u32,
    pub point: Vec3,
    pub dead: bool,
    pub combat: bool,
    pub party_target: bool,
    pub disabled: bool,
    pub level: f64,
    pub health: f64,
}

pub(super) struct Interfaces {
    commands: CommandTable,
    scripts: Scripts,
    arrays: ArrayVars,
}

pub(super) struct Game {
    player: CompiledScript,
    actors: CompiledScript,
    anchors: CompiledScript,
    spawn: CompiledScript,
    owned: CompiledScript,
    allegiance: CompiledScript,
}

impl Interfaces {
    pub(super) fn report_console(&self) {
        super::command::report_console(&self.commands);
    }

    pub(super) fn new(context: &PluginContext) -> Result<Self, NVSEInterfaceError> {
        Ok(Self {
            commands: context.command_table()?,
            scripts: context.scripts()?,
            arrays: context.array_vars()?,
        })
    }

    pub(super) fn compile(&self) -> Result<Game, String> {
        for name in [
            "Ar_Append",
            "Ar_Construct",
            "Ar_List",
            "Ar_Size",
            "BuildRef",
            "Disable",
            "GetAV",
            "GetBaseForm",
            "GetBaseObject",
            "Eval",
            "GetCombatTarget",
            "GetDead",
            "GetDisabled",
            "GetFactionRelation",
            "GetLevel",
            "GetLOS",
            "GetOwner",
            "GetParentCell",
            "GetParentCellOwner",
            "GetPlayerControlsDisabled",
            "GetPlayerTeammate",
            "GetPos",
            "GetRefsInCell",
            "GetScript",
            "GetShouldAttack",
            "IsEssential",
            "IsFormValid",
            "IsInCombat",
            "IsInInterior",
            "IsPersistent",
            "IsQuestItem",
            "MarkForDelete",
            "MenuMode",
            "PlaceAtMe",
            "SetFunctionValue",
        ] {
            let version = self
                .commands
                .get_by_name(name)
                .and_then(|command| self.commands.get_required_nvse_version(&command));
            if version.is_none() || version == Some(u32::MAX) {
                return Err(format!("required vanilla or xNVSE command missing: {name}"));
            }
        }
        let compile = |name, source: &str| {
            // xNVSE's in-memory preprocessor splits on CRLF. Source files
            // can be checked out with either convention.
            let mut text = String::with_capacity(source.len());
            for line in source.lines() {
                text.push_str(line);
                text.push_str("\r\n");
            }
            self.scripts
                .compile(&text)
                .map_err(|error| format!("could not compile {name}: {error}"))
        };
        Ok(Game {
            player: compile("player state", include_str!("scripts/player.gek"))?,
            actors: compile("nearby actors", include_str!("scripts/actors.gek"))?,
            anchors: compile("placement anchors", include_str!("scripts/anchors.gek"))?,
            spawn: compile("encounter placement", include_str!("scripts/spawn.gek"))?,
            owned: compile("encounter ownership", include_str!("scripts/owned.gek"))?,
            allegiance: compile(
                "encounter allegiance",
                include_str!("scripts/allegiance.gek"),
            )?,
        })
    }

    pub(super) fn player(
        &self,
        game: &Game,
    ) -> EngineResult<Result<(Player, Option<&'static str>), &'static str>> {
        let value = self.call(&game.player, &[])?;
        let reason = match value {
            Value::Number(1.0) => Some("menu"),
            Value::Number(2.0) => Some("controls_locked"),
            Value::Number(3.0) => Some("player_disabled"),
            _ => None,
        };
        if let Some(reason) = reason {
            return Ok(Err(reason));
        }
        let Some(row) = value.row(&self.arrays)? else {
            return Ok(Err("player_unavailable"));
        };
        let cell = row.form(0)?.id;
        let protected = row.number(7)? != 0.0 || row.form(8)?.id != 0;
        let world = if protected {
            0
        } else {
            native::cell_world(cell)
        };
        let player = Player {
            id: row.form(9)?.id,
            cell,
            world,
            combat: row.number(1)? != 0.0,
            point: row.point(2)?,
            health: row.number(5)?,
            level: row.number(6)?,
        };
        let reason = if player.health <= 0.0 {
            Some("player_dead")
        } else if protected {
            Some("protected_area")
        } else if world == 0 {
            Some("world_unavailable")
        } else {
            None
        };
        Ok(Ok((player, reason)))
    }

    pub(super) fn actors(
        &self,
        game: &Game,
        world: u32,
        cells: &[u32],
        actors: &mut Vec<Actor>,
    ) -> EngineResult<bool> {
        actors.clear();
        let mut remaining = MAX_ACTORS;
        for &cell in cells {
            let [mod_index, local_id] = split(cell);
            let count =
                self.actors_in_cell(game, world, cell, &[mod_index, local_id, remaining], actors)?;
            let Some(left) = remaining.checked_sub(count) else {
                return Ok(false);
            };
            remaining = left;
        }
        // A second authored hostile with the exact base establishes reuse
        // even for NPCs that never reset. Count placements, not scan rows.
        for index in 0..actors.len() {
            let actor = actors[index];
            if matches!(actor.source, Ok(native::BaseReuse::NeedsSecondPlacement))
                && actors.iter().any(|other| {
                    other.id != actor.id && other.base == actor.base && other.source.is_ok()
                })
            {
                actors[index].source = Ok(native::BaseReuse::Reusable);
            }
        }
        Ok(true)
    }

    fn actors_in_cell(
        &self,
        game: &Game,
        scan_world: u32,
        scan_cell: u32,
        args: &[u32; 3],
        actors: &mut Vec<Actor>,
    ) -> EngineResult<u32> {
        let list = self
            .call(&game.actors, args)?
            .row(&self.arrays)?
            .ok_or("missing actor query")?;
        let rows = self
            .arrays
            .len(list.handle)
            .map_err(|_| "could not count actor rows")?;
        if !(1..=args[2] + 1).contains(&rows) {
            return Err("invalid actor query size");
        }
        for index in 1..rows {
            let row = list
                .get(index)?
                .row(&self.arrays)?
                .ok_or("missing actor row")?;
            let observed_base = row.form(1)?.id;
            let cell = row.form(2)?.id;
            let world = if cell == scan_cell {
                scan_world
            } else {
                native::cell_world(cell)
            };
            let reaction = row.reaction(8)?;
            let npc = reaction.relation == 0.0
                && matches!(reaction.aggression, 0.0 | 1.0)
                && native::allows_neutral(row.form(0)?.id);
            let allegiance = reaction.allegiance(npc);
            let exterior = world == scan_world && cell != 0;
            let reference = row
                .read(0, (exterior && allegiance.is_some()).then_some(world))?
                .form()?;
            let source = if !exterior {
                Err("no_exterior_cell")
            } else {
                reference
                    .encounter_base
                    .unwrap_or(Err("protected_or_no_allegiance"))
            };
            let base = source.map_or(observed_base, |source| source.id);
            actors.push(Actor {
                id: reference.id,
                base,
                family: u64::from(base),
                cell,
                world,
                point: row.point(3)?,
                dead: row.number(6)? != 0.0,
                level: row.number(7)?,
                party_target: reaction.party_target,
                friendly: allegiance == Some(true),
                scalable: false,
                resident_source: false,
                source: source.map(|source| source.reuse),
                pool_source: source.ok().filter(|source| source.list.is_some()),
                ground_witness: row.number(12)? != 0.0,
            });
        }
        let count = list.number(0)?;
        if !(0.0..=f64::from(u32::MAX)).contains(&count) || count.fract() != 0.0 {
            return Err("invalid actor reference count");
        }
        Ok(count as u32)
    }

    pub(super) fn anchors(
        &self,
        game: &Game,
        world: u32,
        cells: &[u32],
        anchors: &mut Vec<Anchor>,
    ) -> EngineResult<()> {
        anchors.clear();
        let [marker, heading] = native::marker_bases();
        let marker_limit = if marker == 0 && heading == 0 {
            0
        } else {
            MARKER_FALLBACK_LIMIT
        };
        // An idle marker can be far away or lie on the wrong approach.
        // Reserve space for alternate waypoints within the same total budget.
        let idle_limit = MAX_ACTORS - marker_limit;
        for &cell in cells {
            let limit = idle_limit - anchors.len() as u32;
            if limit == 0 {
                break;
            }
            let [mod_index, local_id] = split(cell);
            self.anchors_in_cell(
                game,
                world,
                cell,
                &[
                    mod_index,
                    local_id,
                    FormType::kFormType_BGSIdleMarker as u32,
                    limit,
                    0,
                    0,
                    0,
                    0,
                ],
                anchors,
            )?;
        }
        let idle_count = anchors.len();
        let [marker_mod, marker_local] = split(marker);
        let [heading_mod, heading_local] = split(heading);
        for &cell in cells.iter().take(MARKER_FALLBACK_CELLS) {
            let limit = marker_limit - (anchors.len() - idle_count) as u32;
            if limit == 0 {
                break;
            }
            let [mod_index, local_id] = split(cell);
            self.anchors_in_cell(
                game,
                world,
                cell,
                &[
                    mod_index,
                    local_id,
                    FormType::kFormType_TESObjectSTAT as u32,
                    limit,
                    marker_mod,
                    marker_local,
                    heading_mod,
                    heading_local,
                ],
                anchors,
            )?;
        }
        Ok(())
    }

    fn anchors_in_cell(
        &self,
        game: &Game,
        world: u32,
        scan_cell: u32,
        args: &[u32; 8],
        anchors: &mut Vec<Anchor>,
    ) -> EngineResult<()> {
        let result = self.call(&game.anchors, args)?;
        let rows = result
            .row(&self.arrays)?
            .ok_or("missing placement anchors")?;
        let count = self
            .arrays
            .len(rows.handle)
            .map_err(|_| "could not count placement anchors")?;
        if count > args[3] {
            return Err("invalid placement anchor count");
        }
        for index in 0..count {
            let row = rows
                .get(index)?
                .row(&self.arrays)?
                .ok_or("missing placement anchor")?;
            let cell = row.form(1)?.id;
            if cell == scan_cell {
                anchors.push(Anchor {
                    id: row.form(0)?.id,
                    cell,
                    world,
                    point: row.point(2)?,
                });
            }
        }
        Ok(())
    }

    pub(super) fn spawn(
        &self,
        game: &Game,
        anchor: Anchor,
        base: u32,
    ) -> EngineResult<Option<Owned>> {
        let [anchor_mod, anchor_local] = split(anchor.id);
        let [base_mod, base_local] = split(base);
        let result = self.call(
            &game.spawn,
            &[anchor_mod, anchor_local, base_mod, base_local],
        )?;
        let id = match result {
            Value::Number(-1.0) => {
                log::debug!("[ENCOUNTERS] Placement vetoed by player state or unresolved forms");
                return Ok(None);
            }
            Value::Number(-2.0) => {
                log::debug!("[ENCOUNTERS] Placement vetoed by anchor state or ownership");
                return Ok(None);
            }
            value => value.form()?.id,
        };
        if id == 0 {
            log::debug!("[ENCOUNTERS] Native placement produced no reference");
            return Ok(None);
        }
        if id >> 24 != 0xff {
            return Err("placement returned a non-runtime form");
        }
        Ok(Some(Owned {
            id,
            base,
            source_base: None,
            world: anchor.world,
            point: [anchor.point.x, anchor.point.y, anchor.point.z],
        }))
    }

    pub(super) fn owned(
        &self,
        game: &Game,
        actor: Owned,
        retire: bool,
    ) -> EngineResult<Option<Placed>> {
        let [actor_mod, actor_local] = split(actor.id);
        let [base_mod, base_local] = split(actor.base);
        let result = self.call(
            &game.owned,
            &[
                actor_mod,
                actor_local,
                base_mod,
                base_local,
                u32::from(retire),
            ],
        )?;
        if matches!(result, Value::Number(-1.0)) {
            return Err("owned actor script returned a different base");
        }
        let Some(row) = result.row(&self.arrays)? else {
            return Ok(None);
        };
        let cell = row.form(0)?.id;
        if cell == 0 {
            return Ok(None);
        }
        Ok(Some(Placed {
            world: native::cell_world(cell),
            cell,
            point: row.point(1)?,
            dead: row.number(4)? != 0.0,
            combat: row.number(5)? != 0.0,
            party_target: row.number(6)? != 0.0,
            disabled: row.number(7)? != 0.0,
            level: row.number(8)?,
            health: row.number(9)?,
        }))
    }

    /// Copy the actual reaction of a live reference through native commands.
    pub(super) fn reaction(&self, game: &Game, id: u32) -> EngineResult<Option<Reaction>> {
        let [mod_index, local_id] = split(id);
        self.call(&game.allegiance, &[mod_index, local_id])?
            .row(&self.arrays)?
            .map(|row| row.reaction(0))
            .transpose()
    }

    fn call(&self, script: &CompiledScript, args: &[u32]) -> EngineResult<Value> {
        let call = self
            .scripts
            .raw_call_function_fn()
            .map_err(|_| "xNVSE CallFunction unavailable")?;
        let mut result = Default::default();
        let arg = |bits: u32| bits as usize as *mut c_void;
        // InternalFunctionCaller::vSetArgs reads void* slots on i686. These
        // scripts declare only int/float parameters and decode IDs via BuildRef.
        let called = unsafe {
            match *args {
                [] => call(script.as_raw(), null_mut(), null_mut(), &mut result, 0),
                [a] => call(
                    script.as_raw(),
                    null_mut(),
                    null_mut(),
                    &mut result,
                    1,
                    arg(a),
                ),
                [a, b] => call(
                    script.as_raw(),
                    null_mut(),
                    null_mut(),
                    &mut result,
                    2,
                    arg(a),
                    arg(b),
                ),
                [a, b, c] => call(
                    script.as_raw(),
                    null_mut(),
                    null_mut(),
                    &mut result,
                    3,
                    arg(a),
                    arg(b),
                    arg(c),
                ),
                [a, b, c, d] => call(
                    script.as_raw(),
                    null_mut(),
                    null_mut(),
                    &mut result,
                    4,
                    arg(a),
                    arg(b),
                    arg(c),
                    arg(d),
                ),
                [a, b, c, d, e] => call(
                    script.as_raw(),
                    null_mut(),
                    null_mut(),
                    &mut result,
                    5,
                    arg(a),
                    arg(b),
                    arg(c),
                    arg(d),
                    arg(e),
                ),
                [a, b, c, d, e, f, g] => call(
                    script.as_raw(),
                    null_mut(),
                    null_mut(),
                    &mut result,
                    7,
                    arg(a),
                    arg(b),
                    arg(c),
                    arg(d),
                    arg(e),
                    arg(f),
                    arg(g),
                ),
                [a, b, c, d, e, f, g, h] => call(
                    script.as_raw(),
                    null_mut(),
                    null_mut(),
                    &mut result,
                    8,
                    arg(a),
                    arg(b),
                    arg(c),
                    arg(d),
                    arg(e),
                    arg(f),
                    arg(g),
                    arg(h),
                ),
                _ => return Err("invalid encounter script arguments"),
            }
        };
        if !called {
            return Err("encounter script call failed");
        }
        decode_value!(result, None)
    }
}

fn split(id: u32) -> [u32; 2] {
    [id >> 24, id & 0x00ff_ffff]
}

#[derive(Clone, Copy, Default)]
struct Form {
    id: u32,
    encounter_base: Option<EngineResult<native::EncounterBase>>,
}

enum Value {
    Number(f64),
    Form(Form),
    Array(u32),
}

// The binding keeps the C++ Element and TESForm names internal. Decode the
// same inferred type at both xNVSE result boundaries, while it is still live.
macro_rules! decode_value {
    ($value:ident, $encounter_world:expr) => {
        match $value.type_ {
            NUMBER => Ok(Value::Number(unsafe { $value.__bindgen_anon_1.num })),
            FORM => {
                let raw = unsafe { $value.__bindgen_anon_1.form };
                let form = unsafe { raw.as_ref() };
                Ok(Value::Form(form.map_or(Form::default(), |form| {
                    Form {
                        id: form.refID,
                        encounter_base: $encounter_world
                            .map(|world| unsafe { super::native::encounter_base(raw, world) }),
                    }
                })))
            }
            ARRAY => Ok(Value::Array(
                unsafe { $value.__bindgen_anon_1.arr } as usize as u32,
            )),
            _ => Err("invalid encounter value"),
        }
    };
}
use decode_value;

impl Value {
    fn row(self, arrays: &ArrayVars) -> EngineResult<Option<Row<'_>>> {
        match self {
            Self::Number(0.0 | -1.0) => Ok(None),
            Self::Array(id) => {
                let handle = arrays.lookup_by_id(id).ok_or("xNVSE array unavailable")?;
                Ok(Some(Row { arrays, handle }))
            }
            _ => Err("invalid encounter row"),
        }
    }

    fn form(self) -> EngineResult<Form> {
        match self {
            Self::Form(form) => Ok(form),
            Self::Number(0.0) => Ok(Form::default()),
            _ => Err("invalid encounter form"),
        }
    }
}

struct Row<'a> {
    arrays: &'a ArrayVars,
    handle: ArrayHandle,
}

impl Row<'_> {
    fn read(&self, index: u32, encounter_world: Option<u32>) -> EngineResult<Value> {
        let value = self
            .arrays
            .get_index(self.handle, index)
            .map_err(|_| "could not read encounter array")?
            .ok_or("missing encounter field")?;
        decode_value!(value, encounter_world)
    }

    fn get(&self, index: u32) -> EngineResult<Value> {
        self.read(index, None)
    }

    fn number(&self, index: u32) -> EngineResult<f64> {
        match self.get(index)? {
            Value::Number(number) if number.is_finite() => Ok(number),
            _ => Err("invalid encounter number"),
        }
    }

    fn reaction(&self, start: u32) -> EngineResult<Reaction> {
        Ok(Reaction {
            party_target: self.number(start)? != 0.0,
            relation: self.number(start + 1)?,
            aggression: self.number(start + 2)?,
            attack: self.number(start + 3)?,
        })
    }

    fn form(&self, index: u32) -> EngineResult<Form> {
        self.get(index)?.form()
    }

    fn point(&self, index: u32) -> EngineResult<Vec3> {
        let point = Vec3::new(
            self.number(index)? as f32,
            self.number(index + 1)? as f32,
            self.number(index + 2)? as f32,
        );
        point
            .is_finite()
            .then_some(point)
            .ok_or("invalid encounter position")
    }
}
