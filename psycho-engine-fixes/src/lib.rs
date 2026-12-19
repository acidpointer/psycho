//! Core `psycho_engine_fixes.dll` engine patches.
//!
//! This DLL is loaded early by `syringe` and owns all engine patches.
//! Engine lifecycle events come from the core's own native hooks
//! (`mods::lifecycle`). The optional xNVSE helper only hosts the dashboard and
//! command UI; no core behavior depends on it.

// use libmimalloc::MiMalloc;

// #[global_allocator]
// static GLOBAL: MiMalloc = MiMalloc;

mod command_api;
mod config;
mod entry;
mod events;
mod hardware_report;
mod mods;
mod startup;
