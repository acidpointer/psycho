//! Safe wrappers for Fallout: New Vegas engine internals.
//!
//! All raw game addresses live in addr.rs. All unsafe pointer reads and
//! game function calls are wrapped in safe (or explicitly-unsafe-with-docs)
//! functions in globals.rs. Recovery diagnostics use guarded snapshots of
//! static engine fields and never invoke the audio manager.
//!
//! Nothing outside this module should ever cast a raw integer to a pointer
//! or call a game function through FnPtr directly.

pub mod addr;
pub mod globals;
pub(crate) mod memory_check;
pub(super) mod recovery_log;
