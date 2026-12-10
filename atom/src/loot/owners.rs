//! Saved plugin ownership for versioned loot identities.
//!
//! A saved owner name and the live file table distinguish a removed plugin
//! from an invalid slot. xNVSE still has to agree with any live remapping.

use std::sync::OnceLock;

use super::native_memory::{read, word};
use super::wire::Reader;

const MAX_FILES: usize = u8::MAX as usize;
const MAX_NAME: usize = 0x103;
const DATA_HANDLER: usize = 0x011C_3F2C;
static ACTIVE: OnceLock<Vec<Vec<u8>>> = OnceLock::new();

/// Copy the active namespace after Fallout and xNVSE finish loading plugins.
pub(super) fn initialize() -> Option<&'static [Vec<u8>]> {
    let handler = word(DATA_HANDLER, 0)? as usize;
    let count = word(handler, 0x218)? as usize;
    if !(1..=MAX_FILES).contains(&count) {
        return None;
    }
    let mut files = Vec::with_capacity(count);
    for index in 0..count {
        let file = word(handler, 0x21C + index * 4)? as usize;
        let name = read::<{ MAX_NAME + 1 }>(file, 0x20)?;
        let end = name.iter().position(|byte| *byte == 0)?;
        if end == 0 || read::<1>(file, 0x40C)?[0] as usize != index {
            return None;
        }
        files.push(name[..end].to_vec());
    }
    ACTIVE.set(files).ok()?;
    Some(active_files())
}

/// Active plugin names indexed by the native authored FormID slot.
pub(super) fn active_files() -> &'static [Vec<u8>] {
    ACTIVE.get().map_or(&[], Vec::as_slice)
}

#[derive(Clone, Copy)]
pub(super) enum Remap {
    Live(u32),
    Removed,
    Unresolved,
    LegacyUnresolved,
}

pub(super) struct SavedOwners {
    current_slots: Vec<Option<u8>>,
}

impl SavedOwners {
    pub(super) const MAX_BYTES: usize = 1 + MAX_FILES * (2 + MAX_NAME);

    pub(super) fn save(output: &mut Vec<u8>, files: &[Vec<u8>]) {
        // Captured from DataHandler's byte-indexed file table. A zero count
        // also supports callers without native owner data.
        output.push(files.len() as u8);
        for name in files {
            output.extend((name.len() as u16).to_le_bytes());
            output.extend(name);
        }
    }

    pub(super) fn load(input: &mut Reader<'_>, active: &[Vec<u8>]) -> Option<Self> {
        let count = usize::from(input.u8()?);
        let mut current_slots = Vec::with_capacity(count);
        let mut names: Vec<&[u8]> = Vec::with_capacity(count);
        if count != 0 && active.is_empty() {
            return None;
        }
        for _ in 0..count {
            let length = usize::from(input.u16()?);
            if !(1..=MAX_NAME).contains(&length) {
                return None;
            }
            let name = input.bytes(length)?;
            if name.contains(&0) || names.iter().any(|seen| name.eq_ignore_ascii_case(seen)) {
                return None;
            }
            names.push(name);
            current_slots.push(
                active
                    .iter()
                    .position(|file| name.eq_ignore_ascii_case(file))
                    .and_then(|slot| u8::try_from(slot).ok()),
            );
        }
        Some(Self { current_slots })
    }

    pub(super) fn resolve(&self, id: u32, remapped: Option<u32>) -> Remap {
        if self.current_slots.is_empty() {
            return legacy(remapped);
        }
        match (self.current_slots.get((id >> 24) as usize), remapped) {
            (Some(Some(slot)), Some(live))
                if live == (u32::from(*slot) << 24) | (id & 0x00FF_FFFF) =>
            {
                Remap::Live(live)
            }
            (Some(None), None) => Remap::Removed,
            _ => Remap::Unresolved,
        }
    }
}

pub(super) const fn legacy(remapped: Option<u32>) -> Remap {
    match remapped {
        Some(live) => Remap::Live(live),
        None => Remap::LegacyUnresolved,
    }
}
