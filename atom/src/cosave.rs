//! ATOM owns one xNVSE callback per serialization phase.
//!
//! Each subsystem owns its record format and session state. This router
//! consumes the shared stream once and stages independent records.

use std::rc::Rc;

use libnvse::plugin::PluginContext;
use libnvse::plugin::cosave::{LoadReader, Record};

use crate::{encounters, loot};

const LOOT_TAG: [u8; 4] = *b"LOOT";

pub(crate) fn register(context: &mut PluginContext, encounters: Option<Rc<encounters::Runtime>>) {
    let load_encounters = encounters.clone();
    if let Err(error) = context.on_preload_records(move |reader| {
        preload(reader, load_encounters.as_deref());
    }) {
        log::warn!("[ATOM_SAVE] Co-save loading unavailable: {error}");
        return;
    }
    let save_encounters = encounters.clone();
    if let Err(error) = context.on_save_records(move |writer| {
        if let Some(encounters) = save_encounters.as_deref() {
            encounters::cosave::save_record(encounters, writer);
        }
        if let Some(data) = loot::save()
            && let Err(error) = writer.write_bytes(&LOOT_TAG, loot::Campaign::VERSION, &data)
        {
            log::warn!(target: "LOOT", "Could not save ATOM loot history. {error}");
        }
    }) {
        log::warn!("[ATOM_SAVE] Co-save writing unavailable: {error}");
        return;
    }
    if let Some(encounters) = encounters {
        encounters.enable_private_bases();
    }
    loot::mark_cosave_ready();
}

fn preload(reader: &LoadReader<'_>, encounters: Option<&encounters::Runtime>) {
    let mut loaded_encounters = false;
    let mut loaded_loot = false;
    loop {
        let info = match reader.next_record() {
            Ok(Some(info)) => info,
            Ok(None) => return,
            Err(error) => {
                reject_stream(
                    encounters.filter(|_| !loaded_encounters),
                    &error.to_string(),
                );
                return;
            }
        };
        match info.tag {
            encounters::cosave::TAG if !loaded_encounters && encounters.is_some() => {
                if let Some(encounters) = encounters {
                    encounters::cosave::load_record(encounters, reader, &info);
                    loaded_encounters = true;
                }
            }
            LOOT_TAG if !loaded_loot => {
                let campaign = read_loot(reader, &info);
                if campaign.is_none() {
                    log::warn!(target: "LOOT",
                        "The saved loot history is unreadable or incompatible. Fallout controls loot for this load."
                    );
                }
                loot::stage(campaign);
                loaded_loot = true;
            }
            tag => {
                if let Err(error) = reader.skip(info.length) {
                    reject_stream(
                        encounters.filter(|_| !loaded_encounters),
                        &error.to_string(),
                    );
                    return;
                }
                if tag == LOOT_TAG {
                    log::warn!(target: "LOOT",
                        "The save contains duplicate loot history. Fallout controls loot for this load."
                    );
                    loot::stage(None);
                }
            }
        }
    }
}

fn reject_stream(encounters: Option<&encounters::Runtime>, reason: &str) {
    if let Some(encounters) = encounters {
        encounters::cosave::reject_record(encounters, reason);
    }
    log::warn!(target: "LOOT", "Could not read the save's ATOM data. {reason}");
    loot::stage(None);
}

fn read_loot(reader: &LoadReader<'_>, info: &Record) -> Option<loot::Campaign> {
    if !loot::Campaign::supports_version(info.version)
        || info.length as usize > loot::Campaign::MAX_BYTES
    {
        reader.skip(info.length).ok()?;
        return None;
    }
    let data = reader.read_bytes(info.length).ok()?;
    if data.len() != info.length as usize {
        return None;
    }
    loot::Campaign::load(info.version, &data, |id| reader.resolve_form_id(id).ok())
}
