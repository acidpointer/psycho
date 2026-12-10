//! Bounded source observations for the save log.
//!
//! Gameplay records counters and one copied source identity per outcome.
//! Names are resolved on the gameplay thread at save, with no native
//! pointers carried between callbacks. An unidentified source still counts.

use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

use crate::loot::native_memory::{at_word, read, word};

use super::inventory::registered_form;
use super::item::FORM_AMMO;

const MAX_NAME_BYTES: usize = 96;

pub(super) struct Activity {
    count: AtomicU32,
    reference: AtomicU32,
    base: AtomicU32,
    cell: AtomicU32,
    generation: AtomicU32,
    item: AtomicU32,
}

impl Activity {
    /// Allocate only static counter space for this outcome.
    pub(super) const fn new() -> Self {
        Self {
            count: AtomicU32::new(0),
            reference: AtomicU32::new(0),
            base: AtomicU32::new(0),
            cell: AtomicU32::new(0),
            generation: AtomicU32::new(u32::MAX),
            item: AtomicU32::new(0),
        }
    }

    /// Count an outcome and copy the first example from a live reference.
    pub(super) fn record(&self, reference: impl FnOnce() -> usize) {
        self.record_item(reference, None, None);
    }

    /// Keep a copied generation and item with the first example, when known.
    pub(in crate::loot::native) fn record_item(
        &self,
        reference: impl FnOnce() -> usize,
        generation: Option<u32>,
        item: Option<u32>,
    ) {
        if self.count.fetch_add(1, Relaxed) != 0 {
            return;
        }
        let sample = Source::read(reference()).unwrap_or_default();
        self.reference.store(sample.reference, Relaxed);
        self.base.store(sample.base, Relaxed);
        self.cell.store(sample.cell, Relaxed);
        self.generation
            .store(generation.unwrap_or(u32::MAX), Relaxed);
        self.item.store(item.unwrap_or(0), Relaxed);
    }

    /// End the observation interval without reporting it.
    pub(super) fn clear(&self) {
        self.count.store(0, Relaxed);
    }

    /// Report and clear this outcome on the gameplay thread at save.
    pub(super) fn report(&self, route: &str, outcome: &str) -> bool {
        let count = self.count.swap(0, Relaxed);
        if count == 0 {
            return false;
        }
        let reference = self.reference.load(Relaxed);
        if reference == 0 {
            log::info!(target: "LOOT", "Save. {route} ({count}). {outcome}");
            return true;
        }
        let base = self.base.load(Relaxed);
        let cell = self.cell.load(Relaxed);
        let name = form_name(base).unwrap_or_else(|| "Unnamed source".to_owned());
        let generation = self.generation.load(Relaxed);
        let item = self.item.load(Relaxed);
        let stock = if generation == u32::MAX {
            String::new()
        } else {
            format!(", generation {generation}")
        };
        let ammo = match form_name(item) {
            Some(name) => format!(", {name} {item:08X}"),
            None if item != 0 => format!(", item {item:08X}"),
            None => String::new(),
        };
        log::info!(target: "LOOT",
            "Save. {route} ({count}). {outcome} Example from {name} [ref {reference:08X}, base {base:08X}, cell {cell:08X}{stock}{ammo}]."
        );
        true
    }
}

#[derive(Default)]
struct Source {
    reference: u32,
    base: u32,
    cell: u32,
}

impl Source {
    fn read(reference: usize) -> Option<Self> {
        let header = read::<0x44>(reference, 0)?;
        Some(Self {
            reference: at_word(&header, 0x0C)?,
            base: word(at_word(&header, 0x20)? as usize, 0x0C).unwrap_or(0),
            cell: word(at_word(&header, 0x40)? as usize, 0x0C).unwrap_or(0),
        })
    }
}

fn form_name(id: u32) -> Option<String> {
    if id == 0 || id >> 24 == 0xFF {
        return None;
    }
    let base = registered_form(id);
    if word(base, 0x0C)? != id {
        return None;
    }
    // Read the TESFullName string after the component vtable. These offsets
    // belong to TESObjectCONT, TESActorBase and TESAmmo respectively.
    let offset = match read::<1>(base, 4)?[0] {
        0x1B => 0x40,
        0x2A | 0x2B => 0xD4,
        FORM_AMMO => 0x34,
        _ => return None,
    };
    let string = read::<8>(base, offset)?;
    let ptr = at_word(&string, 0)? as usize;
    let len = usize::from(u16::from_le_bytes([string[4], string[5]]));
    let capacity = usize::from(u16::from_le_bytes([string[6], string[7]]));
    if ptr == 0 || len == 0 || len > capacity || len > MAX_NAME_BYTES {
        return None;
    }
    let mut bytes = [0; MAX_NAME_BYTES];
    libpsycho::os::windows::guarded_memory::read_current_process_memory(ptr, &mut bytes[..len])
        .ok()?;
    Some(String::from_utf8_lossy(&bytes[..len]).replace(char::is_control, " "))
}
