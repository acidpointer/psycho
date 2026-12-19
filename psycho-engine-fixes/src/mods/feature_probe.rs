//! Leaf types for live feature evidence.
//!
//! Feature areas describe each switch as a [`Probe`] built from these types
//! and read-only helpers; `super::feature_evidence` collects the probes for
//! the dashboard. This module depends on no feature area, so the areas and
//! the collector never form a cycle. Helpers only read process memory.

use libpsycho::os::windows::memory::read_bytes;

use crate::config::PsychoConfig;

/// What a probe observed for one feature.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Evidence {
    /// The feature's code is present and admitted in the process now.
    pub live: bool,
    /// Cumulative work the feature did this session, when its module counts it.
    pub events: Option<u64>,
}

impl Evidence {
    pub(crate) const fn live(live: bool) -> Self {
        Self { live, events: None }
    }

    pub(crate) const fn counted(live: bool, events: u64) -> Self {
        Self {
            live,
            events: Some(events),
        }
    }
}

/// One configurable feature and how to observe it.
pub(crate) struct Probe {
    /// Config key as `section.key`, exactly as written in the TOML.
    pub key: &'static str,
    /// Whether the startup config asked for the feature.
    pub configured: fn(&PsychoConfig) -> bool,
    /// What is running now.
    pub evidence: fn() -> Evidence,
}

/// Whether the game code at `address` currently equals `expected`.
///
/// Evidence for raw patches that have no owning patch object. False when the
/// range cannot be read.
pub(crate) fn code_matches(address: usize, expected: &[u8]) -> bool {
    read_bytes(address as *const core::ffi::c_void, expected.len())
        .is_ok_and(|observed| observed == expected)
}

/// Whether the `CALL rel32` at `call_site` currently targets `target`.
pub(crate) fn calls(call_site: usize, target: usize) -> bool {
    let displacement = target.wrapping_sub(call_site.wrapping_add(5)) as u32;
    let mut expected = [0xE8, 0, 0, 0, 0];
    expected[1..].copy_from_slice(&displacement.to_le_bytes());
    code_matches(call_site, &expected)
}
