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

const NUMBER: u8 = 1;
const FORM: u8 = 2;
const ARRAY: u8 = 4;
const MAX_ACTORS: u32 = 96;

pub(super) type EngineResult<T> = Result<T, &'static str>;

#[derive(Clone, Copy)]
pub(super) struct Player {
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
    pub cell: u32,
    pub world: u32,
    pub point: Vec3,
    pub dead: bool,
    pub level: f64,
    pub party_target: bool,
    pub eligible: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Owned {
    pub id: u32,
    pub base: u32,
    pub world: u32,
    pub point: [f32; 3],
}

pub(super) struct Placed {
    pub world: u32,
    pub cell: u32,
    pub point: Vec3,
    pub dead: bool,
}

pub(super) struct Interfaces {
    commands: CommandTable,
    scripts: Scripts,
    arrays: ArrayVars,
}

pub(super) struct Game {
    player: CompiledScript,
    actors: CompiledScript,
    spawn: CompiledScript,
    relocate: CompiledScript,
    owned: CompiledScript,
    rollback: CompiledScript,
}

impl Interfaces {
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
            "Ar_List",
            "Ar_Size",
            "BuildRef",
            "Disable",
            "GetAV",
            "GetBaseForm",
            "Eval",
            "GetCombatTarget",
            "GetDead",
            "GetDisabled",
            "GetDistance",
            "GetLevel",
            "GetLOS",
            "GetParentCell",
            "GetParentCellOwner",
            "GetParentWorldspace",
            "GetPlayerControlsDisabled",
            "GetPlayerTeammate",
            "GetPos",
            "GetRefs",
            "GetScript",
            "IsEssential",
            "IsFormValid",
            "IsInCombat",
            "IsInInterior",
            "IsPersistent",
            "IsQuestItem",
            "MarkForDelete",
            "MenuMode",
            "MoveTo",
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
        let compile = |name, source| {
            self.scripts
                .compile(source)
                .map_err(|error| format!("could not compile {name}: {error}"))
        };
        Ok(Game {
            player: compile("player state", include_str!("scripts/player.gek"))?,
            actors: compile("nearby actors", include_str!("scripts/actors.gek"))?,
            spawn: compile("encounter placement", include_str!("scripts/spawn.gek"))?,
            relocate: compile("encounter relocation", include_str!("scripts/relocate.gek"))?,
            owned: compile("encounter ownership", include_str!("scripts/owned.gek"))?,
            rollback: compile("encounter rollback", include_str!("scripts/rollback.gek"))?,
        })
    }

    pub(super) fn player(&self, game: &Game) -> EngineResult<Option<Player>> {
        let Some(row) = self.call(&game.player, &[])?.row(&self.arrays)? else {
            return Ok(None);
        };
        let protected = row.number(8)? != 0.0 || row.form(9)?.id != 0;
        Ok(Some(Player {
            world: if protected { 0 } else { row.form(1)?.id },
            combat: row.number(2)? != 0.0,
            point: row.point(3)?,
            health: row.number(6)?,
            level: row.number(7)?,
        }))
    }

    pub(super) fn actors(&self, game: &Game, actors: &mut Vec<Actor>) -> EngineResult<bool> {
        actors.clear();
        let list = self
            .call(&game.actors, &[])?
            .row(&self.arrays)?
            .ok_or("missing actor query")?;
        let rows = self
            .arrays
            .len(list.handle)
            .map_err(|_| "could not count actor rows")?;
        if !(1..=MAX_ACTORS + 1).contains(&rows) {
            return Err("invalid actor query size");
        }
        for index in 1..rows {
            let row = list
                .get(index)?
                .row(&self.arrays)?
                .ok_or("missing actor row")?;
            let base = row.form(1)?;
            let cell = row.form(2)?.id;
            let world = row.form(3)?.id;
            let candidate = world != 0
                && cell != 0
                && base.creature
                && base.is_authored_in(world)
                && row.number(10)? != 0.0;
            let reference = row.read(0, candidate)?.form()?;
            let eligible = candidate
                && reference.is_authored_in(world)
                && reference.starting_world == Some(world);
            actors.push(Actor {
                id: reference.id,
                base: base.id,
                cell,
                world,
                point: row.point(4)?,
                dead: row.number(7)? != 0.0,
                level: row.number(8)?,
                party_target: row.number(9)? != 0.0,
                eligible,
            });
        }
        Ok(list.number(0)? <= f64::from(MAX_ACTORS))
    }

    pub(super) fn spawn(
        &self,
        game: &Game,
        anchor: Actor,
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
                log::debug!("[ENCOUNTERS] Placement vetoed by anchor state, world, or visibility");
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
            world: anchor.world,
            point: [anchor.point.x, anchor.point.y, anchor.point.z],
        }))
    }

    pub(super) fn relocate(
        &self,
        game: &Game,
        actor: Owned,
        anchor: Actor,
        target: Vec3,
    ) -> EngineResult<()> {
        let [actor_mod, actor_local] = split(actor.id);
        let [anchor_mod, anchor_local] = split(anchor.id);
        let offset = target - anchor.point;
        self.call(
            &game.relocate,
            &[
                actor_mod,
                actor_local,
                anchor_mod,
                anchor_local,
                offset.x.to_bits(),
                offset.y.to_bits(),
                offset.z.to_bits(),
            ],
        )?;
        Ok(())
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
            log::warn!(
                "[ENCOUNTERS] Resolved base differs from owned record ref={:08X}",
                actor.id
            );
        }
        let Some(row) = result.row(&self.arrays)? else {
            return Ok(None);
        };
        Ok(Some(Placed {
            world: row.form(0)?.id,
            cell: row.form(1)?.id,
            point: row.point(2)?,
            dead: row.number(5)? != 0.0,
        }))
    }

    pub(super) fn rollback(&self, game: &Game, actor: Owned) -> EngineResult<()> {
        self.call(&game.rollback, &split(actor.id))?;
        Ok(())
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
                [a, b] => call(
                    script.as_raw(),
                    null_mut(),
                    null_mut(),
                    &mut result,
                    2,
                    arg(a),
                    arg(b),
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
                _ => return Err("invalid encounter script arguments"),
            }
        };
        if !called {
            return Err("encounter script call failed");
        }
        decode_value!(result, false)
    }
}

fn split(id: u32) -> [u32; 2] {
    [id >> 24, id & 0x00ff_ffff]
}

#[derive(Clone, Copy, Default)]
struct Form {
    id: u32,
    single_contributor: bool,
    creature: bool,
    starting_world: Option<u32>,
}

impl Form {
    fn is_authored_in(self, world: u32) -> bool {
        self.id != 0
            && self.id >> 24 != 0xff
            && self.id >> 24 == world >> 24
            && self.single_contributor
    }
}

enum Value {
    Number(f64),
    Form(Form),
    Array(u32),
}

// The binding keeps the C++ Element and TESForm names internal. Decode the
// same inferred type at both xNVSE result boundaries, while it is still live.
macro_rules! decode_value {
    ($value:ident, $read_origin:expr) => {
        match $value.type_ {
            NUMBER => Ok(Value::Number(unsafe { $value.__bindgen_anon_1.num })),
            FORM => {
                let raw = unsafe { $value.__bindgen_anon_1.form };
                let form = unsafe { raw.as_ref() };
                Ok(Value::Form(form.map_or(Form::default(), |form| Form {
                    id: form.refID,
                    creature: i32::from(form.typeID) == FormType::kFormType_TESCreature as i32,
                    starting_world: if $read_origin {
                        unsafe { super::native::creature_starting_world(raw) }
                    } else {
                        None
                    },
                    single_contributor: !form.mods.m_listHead.data.is_null()
                        && form.mods.m_listHead.next.is_null(),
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
    fn read(&self, index: u32, read_origin: bool) -> EngineResult<Value> {
        let value = self
            .arrays
            .get_index(self.handle, index)
            .map_err(|_| "could not read encounter array")?
            .ok_or("missing encounter field")?;
        decode_value!(value, read_origin)
    }

    fn get(&self, index: u32) -> EngineResult<Value> {
        self.read(index, false)
    }

    fn number(&self, index: u32) -> EngineResult<f64> {
        match self.get(index)? {
            Value::Number(number) if number.is_finite() => Ok(number),
            _ => Err("invalid encounter number"),
        }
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
