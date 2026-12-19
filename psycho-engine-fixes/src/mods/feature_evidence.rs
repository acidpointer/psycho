//! Live evidence for every configurable Psycho feature.
//!
//! The dashboard shows what is actually running, not what the TOML asks for.
//! Each feature contributes one [`Probe`]: its config key, how to read its
//! switch from the startup config, and how to observe it in the process: hook
//! activation, patched game-code bytes, or the owning module's own admission
//! flag, plus an optional cumulative activity count from that module.
//!
//! Ownership: each feature area owns its probe list next to the code it
//! observes, built from the leaf types in `super::feature_probe`; this module
//! only concatenates the lists and packs the result, so dependencies point
//! one way: areas -> feature_probe, feature_evidence -> areas. Feature
//! ids are positions in that concatenation. They are stable for one build, and
//! the helper resolves each id to its config key through the core every
//! session, so the two DLLs cannot disagree about which id means what.
//!
//! Cost and threading: probes run on the helper's sampling worker every 1.5
//! seconds while the dashboard is open. They read atomics, hook-container
//! state, and a few bytes of game code. They never take an engine lock, block,
//! or write. Startup never calls this module.

use super::feature_probe::Probe;
use crate::config::PsychoConfig;

/// Most features the dashboard ABI can describe.
pub(crate) const CAPACITY: usize = 96;
const MASK_WORDS: usize = CAPACITY.div_ceil(64);

/// Packed per-feature state for the dashboard snapshot.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FeatureTable {
    pub count: u32,
    pub configured: [u64; MASK_WORDS],
    pub live: [u64; MASK_WORDS],
    pub counted: [u64; MASK_WORDS],
    pub events: [u64; CAPACITY],
}

impl Default for FeatureTable {
    fn default() -> Self {
        Self {
            count: 0,
            configured: [0; MASK_WORDS],
            live: [0; MASK_WORDS],
            counted: [0; MASK_WORDS],
            events: [0; CAPACITY],
        }
    }
}

fn areas() -> [&'static [Probe]; 3] {
    [
        super::heap_replacer::PROBES,
        super::engine_fixes::PROBES,
        super::perf::PROBES,
    ]
}

fn probes() -> impl Iterator<Item = &'static Probe> {
    areas().into_iter().flatten()
}

/// Observe every feature now. `config` is the startup configuration.
pub(crate) fn sample(config: &PsychoConfig) -> FeatureTable {
    let mut table = FeatureTable::default();
    for (index, probe) in probes().take(CAPACITY).enumerate() {
        let (word, bit) = (index / 64, 1u64 << (index % 64));
        if (probe.configured)(config) {
            table.configured[word] |= bit;
        }
        let evidence = (probe.evidence)();
        if evidence.live {
            table.live[word] |= bit;
        }
        if let Some(events) = evidence.events {
            table.counted[word] |= bit;
            table.events[index] = events;
        }
        table.count = index as u32 + 1;
    }
    table
}

/// Config key of feature `index`, or `None` past the end.
pub(crate) fn key(index: usize) -> Option<&'static str> {
    probes().take(CAPACITY).nth(index).map(|probe| probe.key)
}

#[cfg(test)]
mod tests {
    use super::{CAPACITY, key, probes, sample};
    use crate::config::PsychoConfig;
    use std::collections::HashSet;

    #[test]
    fn every_probe_has_a_unique_key_within_capacity() {
        let keys: Vec<_> = probes().map(|probe| probe.key).collect();
        assert!(
            keys.len() <= CAPACITY,
            "{} probes exceed capacity",
            keys.len()
        );
        let unique: HashSet<_> = keys.iter().collect();
        assert_eq!(unique.len(), keys.len(), "duplicate feature key");
        for (index, expected) in keys.iter().enumerate() {
            assert_eq!(key(index), Some(*expected));
        }
        assert_eq!(key(keys.len()), None);
    }

    #[test]
    fn default_config_reports_configured_features_and_nothing_live_offline() {
        // The test binary never installs any hook or patch, so every feature
        // must read as not live while the default config still requests most.
        let config = PsychoConfig::default();
        let table = sample(&config);
        let count = probes().count();
        assert_eq!(table.count as usize, count);
        assert_eq!(table.live, [0; 2]);
        let configured = table
            .configured
            .iter()
            .map(|word| word.count_ones())
            .sum::<u32>();
        assert!(configured > 0);
        for (index, probe) in probes().enumerate() {
            let bit = table.configured[index / 64] >> (index % 64) & 1 != 0;
            assert_eq!(bit, (probe.configured)(&config), "{}", probe.key);
        }
    }
}
