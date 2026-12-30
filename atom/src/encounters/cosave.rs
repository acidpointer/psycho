//! Versioned encounter records. The decoder stages copies of actor identities
//! and director state. Reload publishes private bases and verifies actors later.

use libnvse::plugin::cosave::{LoadReader, Record, SaveWriter};

use super::director::Director;
use super::wire::{PATROLS_VERSION, Reader, Writer};
use super::{
    Anchor, Binding, Member, Owned, Runtime, Snapshot, actor_reference, actor_scaling, goal,
};

pub(crate) const TAG: [u8; 4] = *b"ENCT";
const LEGACY_VERSION: u32 = 1;
const LEGACY_MAX_OWNED: usize = 3;
const EXPANDED_MEMBERS_VERSION: u32 = 2;
const GOALS_VERSION: u32 = 3;
const PATROL_VERSION: u32 = 4;
const INVESTIGATION_VERSION: u32 = 5;
const FRIENDLY_VERSION: u32 = 6;
const PRIVATE_BASE_VERSION: u32 = 7;
const HISTORY_VERSION: u32 = 8;
const STOCK_VERSION: u32 = 9;
const VERSION: u32 = PATROLS_VERSION;
// Each of the 255 members takes at most 178 bytes. The director's bounded
// history, including scene profiles, must fit the rest of the record budget.
pub(super) const MAX_OWNED: usize = u8::MAX as usize;
const MAX_RECORD: u32 = 50 * 1024;

pub(crate) fn load_record(runtime: &Runtime, reader: &LoadReader<'_>, record: &Record) {
    match read(reader, record) {
        Ok(snapshot) => runtime.stage_save(Ok(snapshot)),
        Err(error) => reject_record(runtime, &error),
    }
}

pub(crate) fn reject_record(runtime: &Runtime, reason: &str) {
    log::warn!("[ENCOUNTERS] Could not read co-save: {reason}");
    runtime.stage_save(Err(()));
}

pub(crate) fn save_record(runtime: &Runtime, writer: &SaveWriter<'_>) {
    let Some(snapshot) = runtime.snapshot_for_save() else {
        return;
    };
    if let Err(error) = writer.write_bytes(&TAG, VERSION, &encode(&snapshot)) {
        log::warn!("[ENCOUNTERS] Could not write co-save: {error}");
    }
}

fn read(reader: &LoadReader<'_>, info: &Record) -> Result<Snapshot, String> {
    let max_owned = match info.version {
        LEGACY_VERSION => LEGACY_MAX_OWNED,
        EXPANDED_MEMBERS_VERSION
        | GOALS_VERSION
        | PATROL_VERSION
        | INVESTIGATION_VERSION
        | FRIENDLY_VERSION
        | PRIVATE_BASE_VERSION
        | HISTORY_VERSION
        | STOCK_VERSION
        | VERSION => MAX_OWNED,
        _ => 0,
    };
    if max_owned == 0 || info.length > MAX_RECORD {
        reader.skip(info.length).map_err(|err| err.to_string())?;
        return Err("unsupported encounter record".into());
    }
    let data = reader
        .read_bytes(info.length)
        .map_err(|err| err.to_string())?;
    if data.len() != info.length as usize {
        return Err("truncated encounter record".into());
    }
    decode(&data, max_owned, info.version, |id| {
        reader.resolve_form_id(id).ok()
    })
    .ok_or_else(|| "invalid encounter record".into())
}

fn encode(snapshot: &Snapshot) -> Vec<u8> {
    let mut output = Writer(Vec::new());
    output.u8(u8::from(snapshot.director.is_some()));
    if let Some(director) = &snapshot.director {
        director.save(&mut output, VERSION);
    }
    output.u8(snapshot.owned.len() as u8);
    for member in &snapshot.owned {
        output.u32(member.actor.id);
        output.u32(member.actor.base);
        output.u32(member.actor.world);
        output.u32(member.cell);
        for point in member.actor.point {
            output.u32(point.to_bits());
        }
        output.u32(u32::from(member.age));
        output.u8(u8::from(member.approached)
            | (u8::from(member.contact) << 1)
            | (u8::from(member.retiring) << 2)
            | (u8::from(member.friendly) << 4)
            | (u8::from(member.binding == Binding::Deleting) << 5));
        output.u8(u8::from(member.origin.is_some()));
        if let Some(origin) = member.origin {
            output.u32(origin.world);
            for coord in origin.position {
                output.u32(coord);
            }
        }
        output.u8(u8::from(member.destination.is_some()));
        if let Some(destination) = member.destination {
            write_anchor(&mut output, destination);
        }
        output.u8(u8::from(member.goal.is_some()));
        if let Some(goal) = member.goal {
            output.u64(goal.group);
            output.u8(goal.route.kind as u8);
            output.u8(goal.phase as u8);
            output.u8(goal.ticks);
            output.u8(u8::from(goal.is_withdrawing()));
            write_anchor(&mut output, goal.route.stop);
            write_anchor(&mut output, goal.route.exit);
            output.u8(goal.route.role as u8);
            if let Some(next) = goal.route.next {
                write_anchor(&mut output, next);
            }
        }
        output.u32(member.level.unwrap_or_default());
        output.u32(member.starting_health.unwrap_or_default().to_bits());
        output.u32(member.actor.source_base.unwrap_or_default());
        if snapshot.director.is_some() {
            output.u32(member.stock);
        }
    }
    output.0
}

fn decode(
    data: &[u8],
    max_owned: usize,
    version: u32,
    resolve: impl Fn(u32) -> Option<u32>,
) -> Option<Snapshot> {
    let goals = version >= GOALS_VERSION;
    let mut source = Reader {
        data,
        resolve: &resolve,
    };
    let director = if source.flag()? {
        Some(Director::load(&mut source, version)?)
    } else {
        None
    };
    let count = usize::from(source.u8()?);
    if count > max_owned {
        return None;
    }
    let mut owned = Vec::<Member>::with_capacity(count);
    let mut seen = Vec::with_capacity(count);
    let mut private_bases = Vec::new();
    let mut generations = Vec::new();
    for _ in 0..count {
        let id = source.u32()?;
        if id >> 24 != 0xff || id == u32::MAX || seen.contains(&id) {
            return None;
        }
        seen.push(id);
        let base_id = source.u32()?;
        let private = base_id >> 24 == 0xff;
        let base = if private
            && version >= PRIVATE_BASE_VERSION
            && actor_scaling::is_private_id(base_id)
            && actor_scaling::is_private_id(id)
            && !private_bases.contains(&base_id)
        {
            private_bases.push(base_id);
            Some(base_id)
        } else if private || base_id == 0 {
            return None;
        } else {
            source.remap(base_id)
        };
        let world = match source.u32()? {
            0 => Some(0),
            id if id >> 24 == 0xff => return None,
            id => source.remap(id),
        };
        let cell = source.form()?;
        let point = source.point()?;
        let age = u16::try_from(source.u32()?).ok()?;
        let flags = source.u8()?;
        let valid_flags = if version >= PRIVATE_BASE_VERSION {
            0x3f
        } else if version >= FRIENDLY_VERSION {
            0x1f
        } else {
            0xf
        };
        if flags & !valid_flags != 0 {
            return None;
        }
        let origin = if source.flag()? {
            let origin_world = source.form()?;
            let position = source.point()?;
            origin_world.map(|world| actor_reference::ActorOrigin {
                world,
                position: [
                    position.x.to_bits(),
                    position.y.to_bits(),
                    position.z.to_bits(),
                ],
            })
        } else {
            None
        };
        let saved_destination = source.flag()?;
        let destination = if saved_destination {
            read_anchor(&mut source)?.filter(|anchor| Some(anchor.world) == world)
        } else {
            None
        };
        let saved_goal = goals && source.flag()?;
        let goal = if saved_goal {
            read_goal(&mut source, world, version)?
        } else {
            None
        };
        let level = if goals { source.u32()? } else { 0 };
        let starting_health = if goals {
            f32::from_bits(source.u32()?)
        } else {
            0.0
        };
        if !starting_health.is_finite() || starting_health < 0.0 {
            return None;
        }
        let source_id = if version >= PRIVATE_BASE_VERSION {
            source.u32()?
        } else {
            0
        };
        let stock = if let Some(director) = &director
            && version >= STOCK_VERSION
        {
            let serial = source.u32()?;
            if !director.issued(serial) || (serial != 0 && generations.contains(&serial)) {
                return None;
            }
            if serial != 0 {
                generations.push(serial);
            }
            serial
        } else {
            0
        };
        let delete_requested = flags & 32 != 0;
        if private != (source_id != 0)
            || source_id >> 24 == 0xff
            || (private && (!(1..=i16::MAX as u32).contains(&level) || flags & 16 != 0))
            || (delete_requested && (!private || flags & 4 == 0))
        {
            return None;
        }
        let source_base = source.remap(source_id);
        // Consume and validate the whole row before dropping an identity
        // that cannot be remapped. Its peers still need their own verification.
        let (Some(base), Some(world), Some(cell)) = (base, world, cell) else {
            continue;
        };
        if private && source_base.is_none() {
            continue;
        }
        owned.push(Member {
            saw_target: false,
            stock,
            actor: Owned {
                id,
                base,
                source_base,
                world,
                point: [point.x, point.y, point.z],
            },
            cell,
            age,
            origin,
            binding: if delete_requested {
                Binding::Deleting
            } else {
                Binding::Saved
            },
            private_instance: None,
            approached: flags & 1 != 0,
            contact: flags & 2 != 0,
            retiring: flags & 4 != 0
                || (saved_goal && goal.is_none())
                || (saved_destination && destination.is_none()),
            leg: goal::Leg::default(),
            destination,
            goal,
            level: (level != 0).then_some(level),
            starting_health: (starting_health > 0.0).then_some(starting_health),
            friendly: flags & 16 != 0,
        });
    }
    (source.data.is_empty() && private_bases.iter().all(|id| !seen.contains(id)))
        .then_some(Snapshot { director, owned })
}

fn read_goal(
    source: &mut Reader<'_>,
    world: Option<u32>,
    version: u32,
) -> Option<Option<goal::Progress>> {
    use goal::{Kind, Phase, Progress, Role, Route};

    let group = source.u64()?;
    let kind = Kind::decode(source.u8()?)?;
    let phase = Phase::decode(source.u8()?)?;
    if group == 0
        || group > u64::MAX - 3
        || (phase == Phase::Patrol && kind != Kind::Patrol)
        || (kind == Kind::Patrol && version < PATROL_VERSION)
        || (kind == Kind::Investigate && version < INVESTIGATION_VERSION)
        || (version < STOCK_VERSION && matches!(kind, Kind::Rest | Kind::Territory | Kind::Rival))
    {
        return None;
    }
    let ticks = source.u8()?;
    let withdraw = source.flag()?;
    let stop = read_anchor(source)?;
    let exit = read_anchor(source)?;
    let role = if version >= PATROL_VERSION {
        Role::decode(source.u8()?)?
    } else {
        Role::Lead
    };
    if role == Role::Lookout && !matches!(kind, Kind::Guard | Kind::Rest) {
        return None;
    }
    let next = if kind == Kind::Patrol {
        read_anchor(source)?
    } else {
        None
    };
    Some(stop.zip(exit).and_then(|(stop, exit)| {
        (Some(stop.world) == world
            && Some(exit.world) == world
            && stop.id != exit.id
            && (kind != Kind::Patrol
                || next.is_some_and(|next| {
                    Some(next.world) == world && next.id != stop.id && next.id != exit.id
                })))
        .then(|| {
            Progress::from_saved(
                group,
                Route {
                    kind,
                    role,
                    stop,
                    next,
                    exit,
                },
                phase,
                ticks,
                withdraw,
            )
        })
    }))
}

fn write_anchor(output: &mut Writer, anchor: Anchor) {
    output.u32(anchor.id);
    output.u32(anchor.cell);
    output.u32(anchor.world);
    output.point(anchor.point);
}

fn read_anchor(source: &mut Reader<'_>) -> Option<Option<Anchor>> {
    let id = source.u32()?;
    let cell = source.u32()?;
    let world = source.u32()?;
    let point = source.point()?;
    Some(
        source
            .remap(id)
            .zip(source.remap(cell))
            .zip(source.remap(world))
            .map(|((id, cell), world)| Anchor {
                id,
                cell,
                world,
                point,
            }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::camera::third_person::Vec3;

    const WORLD: u32 = 0x0607ea1f;
    const CELL: u32 = 0x06000042;

    fn member(id: u32, base: u32) -> Member {
        Member {
            stock: 0,
            saw_target: false,
            actor: Owned {
                id,
                base,
                source_base: None,
                world: WORLD,
                point: [0.0, 0.0, 0.0],
            },
            cell: CELL,
            origin: None,
            binding: Binding::Dormant(None),
            private_instance: None,
            age: 3,
            approached: false,
            contact: false,
            retiring: false,
            destination: Some(Anchor {
                id: 0x06000043,
                cell: CELL,
                world: WORLD,
                point: Vec3::new(2000.0, 0.0, 0.0),
            }),
            leg: goal::Leg::default(),
            goal: None,
            level: Some(17),
            starting_health: None,
            friendly: false,
        }
    }

    #[test]
    fn version_seven_keeps_private_actors_when_scene_history_is_absent() {
        let director = Director::default();
        let mut legacy_director = Writer(Vec::new());
        director.save(&mut legacy_director, PRIVATE_BASE_VERSION);
        let source = 0x06000010;
        let mut actor = member(0xff005922, 0xff005921);
        actor.actor.source_base = Some(source);
        actor.level = Some(21);
        let mut legacy = vec![1];
        legacy.extend(legacy_director.0);
        // The member layout is shared by v7 and v8. Only v8 appends scene data to the director.
        let members = encode(&Snapshot {
            director: None,
            owned: vec![actor],
        });
        legacy.extend_from_slice(&members[1..]);
        let loaded = decode(&legacy, MAX_OWNED, PRIVATE_BASE_VERSION, Some).unwrap();
        assert_eq!(loaded.owned[0].actor.source_base, Some(source));
        assert_eq!(loaded.owned[0].level, Some(21));
        assert!(loaded.director.is_some());
    }

    #[test]
    fn unresolved_actor_base_preserves_verified_peers_and_history() {
        let missing = 0x07000010;
        let surviving = member(0xff005922, 0x06000010);
        let snapshot = Snapshot {
            director: Some(Director::default()),
            owned: vec![member(0xff005921, missing), surviving.clone()],
        };
        let data = encode(&snapshot);
        let decoded = decode(&data, MAX_OWNED, VERSION, |id| {
            (id != missing).then_some(id)
        })
        .expect("unloading one authored base should leave a readable co-save");
        assert!(decoded.director.is_some());
        assert_eq!(decoded.owned.len(), 1);
        assert_eq!(decoded.owned[0].actor.id, surviving.actor.id);
        assert!(decoded.owned[0].binding == Binding::Saved);
        assert!(decode(&data[..data.len() - 1], MAX_OWNED, VERSION, Some).is_none());
    }

    #[test]
    fn private_base_retirement_survives_a_source_load_order_change() {
        let source = 0x06000010;
        let remapped = 0x07000010;
        let mut actor = member(0xff005922, 0xff005921);
        actor.actor.source_base = Some(source);
        actor.level = Some(21);
        actor.retiring = true;
        actor.binding = Binding::Deleting;
        let data = encode(&Snapshot {
            director: None,
            owned: vec![actor],
        });
        let restored = decode(&data, MAX_OWNED, VERSION, |id| {
            assert_ne!(id >> 24, 0xff);
            Some(if id == source { remapped } else { id })
        })
        .unwrap();
        let restored = &restored.owned[0];
        assert_eq!(restored.actor.id, 0xff005922);
        assert_eq!(restored.actor.base, 0xff005921);
        assert_eq!(restored.actor.source_base, Some(remapped));
        assert_eq!(restored.level, Some(21));
        assert!(restored.retiring && restored.binding == Binding::Deleting);

        let restored = decode(&data, MAX_OWNED, VERSION, |id| (id != source).then_some(id));
        assert!(restored.unwrap().owned.is_empty());
    }

    #[test]
    fn private_base_recipe_round_trips_before_native_rebind() {
        let source = 0x06000010;
        let mut scaled = member(0xff005922, 0xff005921);
        scaled.actor.source_base = Some(source);
        scaled.level = Some(21);
        let authored = member(0xff005924, source);
        let data = encode(&Snapshot {
            director: None,
            owned: vec![scaled, authored],
        });
        let first_load = decode(&data, MAX_OWNED, VERSION, Some).unwrap();
        // Encoding a decoded record exercises the wire recipe. Session save
        // admission also inspects Fallout's live forms and change records.
        let resaved = encode(&first_load);
        let second_load = decode(&resaved, MAX_OWNED, VERSION, Some).unwrap();
        assert_eq!(second_load.owned.len(), 2);
        let actor = &second_load.owned[0];
        assert_eq!(actor.actor.id, 0xff005922);
        assert_eq!(actor.actor.base, 0xff005921);
        assert_eq!(actor.actor.source_base, Some(source));
        assert_eq!(actor.level, Some(21));
        assert!(actor.binding == Binding::Saved);
        assert_eq!(second_load.owned[1].actor.id, 0xff005924);
    }

    #[test]
    fn private_base_cannot_alias_another_saved_reference() {
        let other = member(0xff005921, 0x06000010);
        let mut scaled = member(0xff005922, other.actor.id);
        scaled.actor.source_base = Some(0x06000010);
        scaled.level = Some(21);
        let data = encode(&Snapshot {
            director: None,
            owned: vec![scaled, other],
        });
        assert!(decode(&data, MAX_OWNED, VERSION, Some).is_none());
    }

    #[test]
    fn previous_cosave_restores_an_authored_base() {
        let actor = member(0xff005922, 0x06000010);
        let data = encode(&Snapshot {
            director: None,
            owned: vec![actor],
        });
        let old_layout = &data[..data.len() - size_of::<u32>()];
        let restored = decode(old_layout, MAX_OWNED, FRIENDLY_VERSION, Some).unwrap();
        let restored = &restored.owned[0];
        assert_eq!(restored.actor.id, 0xff005922);
        assert_eq!(restored.actor.base, 0x06000010);
        assert_eq!(restored.actor.source_base, None);
        assert!(restored.binding == Binding::Saved);
    }

    #[test]
    fn missing_approach_waypoint_queues_safe_retirement() {
        let member = member(0xff005921, 0x06000010);
        let missing = member.destination.unwrap().id;
        let data = encode(&Snapshot {
            director: None,
            owned: vec![member],
        });
        let decoded = decode(&data, MAX_OWNED, VERSION, |id| {
            (id != missing).then_some(id)
        })
        .unwrap();
        assert!(decoded.owned[0].destination.is_none());
        assert!(decoded.owned[0].retiring);
    }

    #[test]
    fn pre_stock_history_keeps_actors_without_authorizing_inventory() {
        let mut data = Writer(vec![1]);
        Director::default().save(&mut data, HISTORY_VERSION);
        let members = encode(&Snapshot {
            director: None,
            owned: vec![member(0xff005921, 0x06000010)],
        });
        data.0.extend_from_slice(&members[1..]);
        let decoded = decode(&data.0, MAX_OWNED, HISTORY_VERSION, Some).unwrap();
        assert_eq!(decoded.owned[0].stock, 0);
        assert_eq!(decoded.director.unwrap().allocate_stock(), 1);
    }

    #[test]
    fn opposing_patrols_restore_both_groups_and_scene_spacing() {
        use crate::encounters::{Band, director::SceneRecord};

        let mut director = Director::default();
        let cast = [0x06000010, 0x06000010, 0x06000011, 0x06000011];
        director.record_encounter(
            SceneRecord {
                world: WORLD,
                goal: Some(goal::Kind::Rival),
                friendly: false,
                sites: 2,
                members: 4,
                band: Band::Far,
                cast,
            },
            false,
        );
        let mut owned = Vec::new();
        for (i, family) in cast.into_iter().enumerate() {
            let mut actor = member(0xff005921 + i as u32, family as u32);
            actor.friendly = i < 2;
            actor.stock = director.allocate_stock();
            let stop = actor.destination.take().unwrap();
            actor.goal = Some(goal::Progress::new(
                1 + (i / 2) as u64,
                goal::Route {
                    kind: goal::Kind::Rival,
                    role: if i % 2 == 0 {
                        goal::Role::Lead
                    } else {
                        goal::Role::Support
                    },
                    stop,
                    next: None,
                    exit: Anchor {
                        id: stop.id + 1,
                        ..stop
                    },
                },
            ));
            owned.push(actor);
        }
        let bytes = encode(&Snapshot {
            director: Some(director),
            owned,
        });
        let restored = decode(&bytes, MAX_OWNED, VERSION, Some).unwrap();
        assert!(!restored.director.unwrap().rivals_due(WORLD));
        let groups: Vec<_> = restored
            .owned
            .iter()
            .map(|m| (m.friendly, m.goal.unwrap().group, m.stock))
            .collect();
        assert_eq!(
            groups,
            [(true, 1, 1), (true, 1, 2), (false, 2, 3), (false, 2, 4)]
        );
    }

    #[test]
    fn travel_roles_restore_their_hold_and_exit() {
        for kind in [goal::Kind::Rest, goal::Kind::Territory, goal::Kind::Rival] {
            let mut actor = member(0xff005921, 0x06000010);
            let stop = actor.destination.take().unwrap();
            let exit = Anchor {
                id: stop.id + 1,
                point: stop.point + Vec3::new(800.0, 0.0, 0.0),
                ..stop
            };
            let role = if kind == goal::Kind::Rest {
                goal::Role::Lookout
            } else {
                goal::Role::Lead
            };
            actor.goal = Some(goal::Progress::from_saved(
                1,
                goal::Route {
                    kind,
                    role,
                    stop,
                    exit,
                    next: None,
                },
                goal::Phase::Hold,
                4,
                false,
            ));
            let bytes = encode(&Snapshot {
                director: Some(Director::default()),
                owned: vec![actor],
            });
            let decoded = decode(&bytes, MAX_OWNED, VERSION, Some).unwrap();
            let goal = decoded.owned[0].goal.unwrap();
            assert_eq!(goal.route.kind, kind);
            assert_eq!(goal.route.role, role);
            assert_eq!(goal.ticks, 4);
            assert_eq!(goal.route.exit.id, exit.id);
        }
    }

    #[test]
    fn encounter_stock_survives_reload_and_reused_dynamic_ids() {
        let mut director = Director::default();
        let mut actor = member(0xff005921, 0x06000010);
        actor.stock = director.allocate_stock();
        let mut snapshot = Snapshot {
            director: Some(director),
            owned: vec![actor],
        };
        let bytes = encode(&snapshot);
        let mut loaded = decode(&bytes, MAX_OWNED, VERSION, Some).unwrap();
        assert_eq!(loaded.owned[0].stock, 1);
        loaded.owned.clear();
        let mut restored = decode(&encode(&loaded), MAX_OWNED, VERSION, Some).unwrap();
        assert_eq!(restored.director.as_mut().unwrap().allocate_stock(), 2);
        let mut other = snapshot.owned[0].clone();
        other.actor.id += 1;
        snapshot.owned.push(other);
        assert!(decode(&encode(&snapshot), MAX_OWNED, VERSION, Some).is_none());
    }

    #[test]
    fn combat_interrupts_travel_without_discarding_the_waypoint() {
        let mut member = member(0xff005921, 0x06000010);
        let destination = member.destination.unwrap();
        let mut landscape = super::super::goal::Landscape::default();
        let mut passage =
            super::super::goal::Passage::new(&[], &[], destination.point, &mut landscape);
        member.update_travel(destination, true, &mut passage);
        assert_eq!(
            member.destination.map(|anchor| anchor.id),
            Some(destination.id)
        );
        assert!(!member.retiring);
    }
}
