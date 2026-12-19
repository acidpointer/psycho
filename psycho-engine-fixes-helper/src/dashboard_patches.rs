//! Patches page: live evidence for every switchable feature.
//!
//! The core samples each feature in the running game (hook activation,
//! patched game-code bytes, or the module's own admission flag, plus its
//! activity counter) and publishes the result in the dashboard snapshot. This
//! page joins that table to the catalog by config key, so what it shows is
//! what is running, not what the config file asks for.
//!
//! Render-thread only. The key list is fetched from the core once per session
//! and joined to the catalog once; drawing does no lookups by string.

use psycho_imgui::{
    Ui,
    deck::{FeatureState, Meter},
};

use crate::{
    dashboard_catalog::{self, Feature, Group},
    dashboard_ui::{
        GOOD, MUTED, NONE, WARN, card_width, compact_count, cstring, hover_help, page_heading,
        section,
    },
    engine_fixes::{self, DASHBOARD_FLAG_FEATURES_VALID, DashboardSnapshot, FeatureSample},
};

/// One core feature id joined to its catalog entry.
struct Entry {
    id: usize,
    feature: Option<&'static Feature>,
    /// The core's key, kept for features the catalog does not know.
    key: String,
}

/// Core feature ids in catalog display order.
#[derive(Default)]
pub(crate) struct FeatureIndex {
    entries: Vec<Entry>,
}

impl FeatureIndex {
    /// Build from the core's keys, in feature-id order.
    pub(crate) fn from_keys(keys: Vec<String>) -> Self {
        let mut entries: Vec<Entry> = keys
            .into_iter()
            .enumerate()
            .map(|(id, key)| Entry {
                id,
                feature: dashboard_catalog::find(&key),
                key,
            })
            .collect();
        let rank = |entry: &Entry| {
            entry.feature.map_or(usize::MAX, |feature| {
                dashboard_catalog::FEATURES
                    .iter()
                    .position(|candidate| core::ptr::eq(candidate, feature))
                    .unwrap_or(usize::MAX)
            })
        };
        entries.sort_by_key(|entry| (rank(entry), entry.id));
        Self { entries }
    }

    /// Fetch the keys from the core when not yet known.
    pub(crate) fn ensure_loaded(&mut self, core: Option<&DashboardSnapshot>) {
        let wanted = core.map_or(0, |core| core.feature_count as usize);
        if wanted != 0 && self.entries.len() != wanted {
            *self = Self::from_keys(engine_fixes::feature_keys());
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// What a tile shows for one sample.
pub(crate) fn state_of(sample: FeatureSample) -> FeatureState {
    match sample {
        FeatureSample {
            live: true,
            events: Some(events),
            ..
        } if events > 0 => FeatureState::Active,
        FeatureSample { live: true, .. } => FeatureState::Live,
        FeatureSample {
            configured: true, ..
        } => FeatureState::NotRunning,
        FeatureSample { .. } => FeatureState::Off,
    }
}

/// Totals for the summary row and the Overview page.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Summary {
    pub live: u32,
    pub not_running: u32,
    pub off: u32,
    pub events: u64,
}

pub(crate) fn summarize(index: &FeatureIndex, core: &DashboardSnapshot) -> Summary {
    let mut summary = Summary::default();
    for entry in &index.entries {
        let Some(sample) = core.feature(entry.id) else {
            continue;
        };
        match state_of(sample) {
            FeatureState::Active | FeatureState::Live => summary.live += 1,
            FeatureState::NotRunning => summary.not_running += 1,
            FeatureState::Off => summary.off += 1,
        }
        summary.events = summary.events.saturating_add(sample.events.unwrap_or(0));
    }
    summary
}

fn detail(state: FeatureState, sample: FeatureSample) -> String {
    match state {
        FeatureState::Active => format!("{} hits", compact_count(sample.events.unwrap_or(0))),
        FeatureState::Live => "Live".to_owned(),
        FeatureState::NotRunning => "Not running".to_owned(),
        FeatureState::Off => "Off".to_owned(),
    }
}

fn explanation(state: FeatureState, sample: FeatureSample) -> String {
    match state {
        FeatureState::Active => format!(
            "Live: verified in the running game. Did its work {} times this session.",
            sample.events.unwrap_or(0)
        ),
        FeatureState::Live if sample.events.is_some() => {
            "Live: verified in the running game. No interventions needed yet.".to_owned()
        }
        FeatureState::Live => "Live: verified in the running game.".to_owned(),
        FeatureState::NotRunning => "Enabled in the config but not present in the game. Its install check refused or a feature it needs is off; the core log says why.".to_owned(),
        FeatureState::Off => "Off in the config.".to_owned(),
    }
}

fn draw_summary(ui: &mut Ui<'_>, summary: Summary) {
    const HEIGHT: f32 = 112.0;
    let enabled = summary.live + summary.not_running;
    let width = card_width(ui, 4, 160.0);
    let value = cstring(summary.live.to_string());
    let unit = cstring(format!("of {enabled} enabled"));
    let caption = cstring(if summary.not_running == 0 {
        "Every enabled feature verified".to_owned()
    } else {
        format!("{} enabled but not running", summary.not_running)
    });
    ui.meter(
        c"patch_meter",
        &Meter {
            fraction: if enabled == 0 {
                0.0
            } else {
                summary.live as f32 / enabled as f32
            },
            color: if summary.not_running == 0 { GOOD } else { WARN },
            value: &value,
            unit: &unit,
            label: c"LIVE IN GAME",
            caption: &caption,
            marks: [-1.0; 2],
            width,
            height: HEIGHT,
        },
    );
    hover_help(
        ui,
        "Features the config enabled that the core found present in the running game, out of all enabled features.",
    );
    for (id, label, value, color, caption, help) in [
        (
            "patch_not_running",
            "NOT RUNNING",
            summary.not_running.to_string(),
            if summary.not_running == 0 { NONE } else { WARN },
            "Enabled but absent",
            "Enabled features the game does not contain right now. Each one's row says so; the core log explains the refusal.",
        ),
        (
            "patch_off",
            "OFF",
            summary.off.to_string(),
            NONE,
            "Disabled in the config",
            "Features turned off in the config.",
        ),
        (
            "patch_events",
            "HITS",
            compact_count(summary.events),
            NONE,
            "Interventions and work",
            "Times the counted features stepped in or did their work this session. Guards count prevented crashes; speedups count handled work.",
        ),
    ] {
        ui.same_line();
        ui.stat_tile(
            &cstring(id),
            &cstring(label),
            &cstring(value),
            &cstring(caption),
            color,
            width,
            HEIGHT,
        );
        hover_help(ui, help);
    }
}

/// Draw the Patches page.
pub(crate) fn draw_patches_page(
    ui: &mut Ui<'_>,
    core: Option<&DashboardSnapshot>,
    index: &FeatureIndex,
    hide_off: &mut bool,
) {
    page_heading(
        ui,
        "Patches",
        "What is running in the game right now, checked in game code every sample.",
    );
    let Some(core) = core.filter(|core| core.has(DASHBOARD_FLAG_FEATURES_VALID)) else {
        ui.text_colored(MUTED, c"Waiting for the core's feature evidence...");
        return;
    };
    if index.is_empty() {
        ui.text_colored(MUTED, c"This core does not publish feature names.");
        return;
    }
    draw_summary(ui, summarize(index, core));
    ui.spacing();
    ui.checkbox(c"Hide features that are off", hide_off);
    hover_help(ui, "Shows only features the config enabled.");

    let width = card_width(ui, 3, 210.0);
    let groups = Group::ALL.map(Some).into_iter().chain([None]);
    for group in groups {
        let members: Vec<(&Entry, FeatureSample)> = index
            .entries
            .iter()
            .filter(|entry| entry.feature.map(|feature| feature.group) == group)
            .filter_map(|entry| core.feature(entry.id).map(|sample| (entry, sample)))
            .filter(|(_, sample)| !*hide_off || sample.configured)
            .collect();
        if members.is_empty() {
            continue;
        }
        let live = members.iter().filter(|(_, sample)| sample.live).count();
        section(
            ui,
            &format!(
                "{}   {live} of {} live",
                group.map_or("Other", Group::title),
                members.len()
            ),
        );
        for (column, (entry, sample)) in members.into_iter().enumerate() {
            if column % 3 != 0 {
                ui.same_line();
            }
            let state = state_of(sample);
            let label = entry
                .feature
                .map_or(entry.key.as_str(), |feature| feature.label);
            ui.feature_tile(
                &cstring(format!("##feature_{}", entry.id)),
                &cstring(label),
                &cstring(detail(state, sample)),
                state,
                width,
            );
            let help = entry.feature.map_or("", |feature| feature.help);
            hover_help(ui, &format!("{help}\n\n{}", explanation(state, sample)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{FeatureIndex, Summary, draw_patches_page, summarize};
    use crate::{dashboard_ui::render_text, engine_fixes::*};

    fn evidence() -> (FeatureIndex, DashboardSnapshot) {
        let index = FeatureIndex::from_keys(
            [
                "performance.rng",
                "engine_fixes.save_integrity_fix",
                "performance.mt_rendering",
                "future.feature",
            ]
            .map(str::to_owned)
            .to_vec(),
        );
        let mut core = DashboardSnapshot {
            flags: DASHBOARD_FLAG_CORE_READY | DASHBOARD_FLAG_FEATURES_VALID,
            feature_count: 4,
            ..DashboardSnapshot::default()
        };
        // id 0 rng: off. id 1 save: live, counted 5. id 2 MT: enabled, absent.
        // id 3 unknown to the catalog: live.
        core.feature_configured[0] = 0b1110;
        core.feature_live[0] = 0b1010;
        core.feature_counted[0] = 0b0010;
        core.feature_events[1] = 5;
        (index, core)
    }

    #[test]
    fn board_shows_what_the_core_observed_not_the_config() {
        let (index, core) = evidence();
        assert_eq!(
            summarize(&index, &core),
            Summary {
                live: 2,
                not_running: 1,
                off: 1,
                events: 5
            }
        );
        let mut hide_off = false;
        let text = render_text(1400.0, 4_000.0, |ui| {
            draw_patches_page(ui, Some(&core), &index, &mut hide_off)
        });
        for expected in [
            "of 3 enabled",
            "Save file integrity",
            "5 hits",
            "Multithreaded rendering",
            "Not running",
            "Faster random numbers",
            "Off",
            "future.feature",
            "OTHER",
        ] {
            assert!(text.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn hiding_off_features_keeps_enabled_ones() {
        let (index, core) = evidence();
        let mut hide_off = true;
        let text = render_text(1400.0, 4_000.0, |ui| {
            draw_patches_page(ui, Some(&core), &index, &mut hide_off)
        });
        assert!(!text.contains("Faster random numbers"));
        assert!(text.contains("Save file integrity"));
        assert!(text.contains("Multithreaded rendering"));
    }

    #[test]
    fn board_waits_for_feature_evidence() {
        let (index, mut core) = evidence();
        core.flags &= !DASHBOARD_FLAG_FEATURES_VALID;
        let mut hide_off = false;
        let text = render_text(1400.0, 2_000.0, |ui| {
            draw_patches_page(ui, Some(&core), &index, &mut hide_off)
        });
        assert!(text.contains("Waiting for the core's feature evidence"));
        assert!(!text.contains("Save file integrity"));
    }
}
