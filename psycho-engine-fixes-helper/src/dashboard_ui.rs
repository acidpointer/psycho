//! Shared look, formatting and small widgets for the dashboard pages.
//!
//! Pages depend on this module; it depends on nothing of the dashboard, so
//! page modules never form a cycle. Everything here runs on the render thread
//! while the dashboard is open, and allocates at most a short text buffer per
//! drawn item.

use std::{ffi::CString, time::Duration};

use psycho_imgui::{
    TelemetryChart, Ui,
    deck::{DeckAccent, DeckFonts},
};

/// Telemetry worker cadence; trend charts label their time axis with it.
pub(crate) const SAMPLE_INTERVAL: Duration = Duration::from_millis(1_500);
/// Samples kept per trend chart.
pub(crate) const HISTORY: usize = 120;

// Deck palette; keep in step with `deck_widgets.cpp`. Text colors carry
// text; the amber ramp carries data; GOOD, WARN and ERROR carry state only.
pub(crate) const TEXT: [f32; 4] = [0.925, 0.910, 0.882, 1.0];
pub(crate) const MUTED: [f32; 4] = [0.627, 0.612, 0.584, 1.0];
pub(crate) const FAINT: [f32; 4] = [0.420, 0.412, 0.392, 1.0];
pub(crate) const ACCENT: [f32; 4] = ACCENT_RAMP.full;
pub(crate) const ACCENT_MID: [f32; 4] = ACCENT_RAMP.mid;
pub(crate) const ACCENT_LOW: [f32; 4] = ACCENT_RAMP.low;
pub(crate) const GOOD: [f32; 4] = [0.247, 0.710, 0.435, 1.0];
pub(crate) const WARN: [f32; 4] = [0.933, 0.541, 0.341, 1.0];
pub(crate) const ERROR: [f32; 4] = [0.851, 0.251, 0.247, 1.0];
/// No color: widgets draw no status mark.
pub(crate) const NONE: [f32; 4] = [0.0; 4];
pub(crate) const SAVE_BUTTON: [f32; 4] = [0.369, 0.278, 0.149, 1.0];
pub(crate) const SAVE_HOVERED: [f32; 4] = [0.478, 0.353, 0.173, 1.0];
pub(crate) const SAVE_ACTIVE: [f32; 4] = [0.659, 0.463, 0.180, 1.0];
pub(crate) const RELOAD_BUTTON: [f32; 4] = [0.122, 0.133, 0.149, 1.0];
pub(crate) const RELOAD_HOVERED: [f32; 4] = [0.165, 0.180, 0.200, 1.0];
pub(crate) const RELOAD_ACTIVE: [f32; 4] = [0.200, 0.216, 0.240, 1.0];

/// Whether a color states a status; only those earn a status mark.
fn is_status(color: [f32; 4]) -> bool {
    [GOOD, WARN, ERROR].contains(&color)
}

/// The dashboard's faces (Droid Sans and Roboto Medium, Apache License 2.0).
pub(crate) const FONTS: DeckFonts = psycho_imgui::deck::FONTS;
/// The dashboard's accent ramp.
pub(crate) const ACCENT_RAMP: DeckAccent = DeckAccent::AMBER;

pub(crate) const HOVER_HELP_HINT: &str =
    "Hover any setting for a short, plain-language explanation.";

/// Fixed-size rolling history for one trend chart.
pub(crate) struct History {
    values: [f32; HISTORY],
    count: usize,
}

impl Default for History {
    fn default() -> Self {
        Self {
            values: [0.0; HISTORY],
            count: 0,
        }
    }
}

impl History {
    pub(crate) fn push(&mut self, value: f32) {
        if self.count < HISTORY {
            self.values[self.count] = value;
            self.count += 1;
        } else {
            self.values.copy_within(1..HISTORY, 0);
            self.values[HISTORY - 1] = value;
        }
    }

    pub(crate) fn values(&self) -> &[f32] {
        &self.values[..self.count]
    }

    pub(crate) fn last(&self) -> Option<f32> {
        self.values().last().copied()
    }

    pub(crate) fn min(&self) -> Option<f32> {
        self.values().iter().copied().reduce(f32::min)
    }

    pub(crate) fn max(&self) -> Option<f32> {
        self.values().iter().copied().reduce(f32::max)
    }

    pub(crate) fn delta(&self) -> f32 {
        match (self.values().first(), self.values().last()) {
            (Some(first), Some(last)) => last - first,
            _ => 0.0,
        }
    }
}

/// Page title with a secondary subtitle.
pub(crate) fn page_heading(ui: &mut Ui<'_>, title: &str, subtitle: &str) {
    ui.page_title(&cstring(title), &cstring(subtitle));
}

/// Section break inside a page.
pub(crate) fn section(ui: &mut Ui<'_>, title: &str) {
    ui.spacing();
    ui.spacing();
    ui.section_title(&cstring(title.to_ascii_uppercase()));
}

/// Guidance block that wraps to the row width; a status color marks its
/// left edge.
pub(crate) fn notice_card(ui: &mut Ui<'_>, id: &str, text: &str, color: [f32; 4]) {
    let child = ui.child(&cstring(id), 0.0, 74.0, true);
    if child.is_visible() {
        ui.panel_background(if is_status(color) { color } else { NONE });
        ui.text_colored(MUTED, &cstring("Guidance"));
        ui.text_wrapped(&cstring(text));
    }
}

/// Trend card with a timeline chart.
#[allow(clippy::too_many_arguments)]
pub(crate) fn telemetry_card(
    ui: &mut Ui<'_>,
    id: &str,
    title: &str,
    value: String,
    delta: String,
    delta_color: [f32; 4],
    history: &History,
    scale_min: f32,
    scale_max: f32,
    warning_threshold: f32,
    critical_threshold: f32,
    danger_below: bool,
    line_color: [f32; 4],
    fill_color: [f32; 4],
    warning_label: &str,
    critical_label: &str,
    detail: &str,
    width: f32,
) {
    let child = ui.child(&cstring(id), width, 214.0, true);
    if !child.is_visible() {
        return;
    }
    ui.panel_background(NONE);
    ui.text_colored(MUTED, &cstring(title));
    hover_help(ui, detail);
    ui.text_colored(TEXT, &cstring(value));
    ui.same_line();
    ui.text_colored(delta_color, &cstring(delta));

    if history.values().len() > 1 {
        let warning_label = cstring(warning_label);
        let critical_label = cstring(critical_label);
        let suffix = cstring(" MiB");
        let chart = TelemetryChart {
            values: history.values(),
            scale_min,
            scale_max,
            width: 0.0,
            height: 112.0,
            warning_threshold,
            critical_threshold,
            danger_below,
            sample_interval_seconds: SAMPLE_INTERVAL.as_secs_f32(),
            impulse_from_zero: false,
            color_by_threshold: false,
            line_color,
            fill_color,
            warning_label: &warning_label,
            critical_label: &critical_label,
            value_suffix: &suffix,
        };
        ui.telemetry_chart(&cstring(format!("##{id}_timeline")), &chart);
    } else {
        let collecting = ui.child(&cstring(format!("##{id}_empty")), 0.0, 112.0, true);
        if collecting.is_visible() {
            ui.text_colored(MUTED, &cstring("Collecting trend samples..."));
        }
    }
    ui.text_wrapped_colored(MUTED, &cstring(detail));
}

pub(crate) fn padded_history_bounds(
    history: &History,
    minimum_span: f32,
    floor: f32,
) -> (f32, f32) {
    let minimum = history.min().unwrap_or(floor).max(floor);
    let maximum = history.max().unwrap_or(floor + minimum_span).max(minimum);
    let span = (maximum - minimum).max(minimum_span);
    ((minimum - span * 0.15).max(floor), maximum + span * 0.15)
}

pub(crate) fn history_delta_label(delta: f32) -> String {
    if delta.abs() < 0.5 {
        return "No net change".to_owned();
    }
    format!("{delta:+.0} MiB over window")
}

pub(crate) fn history_delta_color(delta: f32, good_when_positive: bool) -> [f32; 4] {
    if delta.abs() < 0.5 {
        MUTED
    } else if (delta > 0.0) == good_when_positive {
        GOOD
    } else {
        WARN
    }
}

/// Headline value card with hover help. Only a status color (GOOD, WARN,
/// ERROR) draws a status dot; other colors draw none.
#[allow(clippy::too_many_arguments)]
pub(crate) fn metric_card(
    ui: &mut Ui<'_>,
    id: &str,
    label: &str,
    value: &str,
    color: [f32; 4],
    detail: impl AsRef<str>,
    width: f32,
    help: &str,
) {
    ui.stat_tile(
        &cstring(id),
        &cstring(label),
        &cstring(value),
        &cstring(detail),
        if is_status(color) { color } else { NONE },
        width,
        0.0,
    );
    hover_help(ui, help);
}

/// Lay out `count` equal cards across the row, at least `minimum` wide.
pub(crate) fn card_width(ui: &Ui<'_>, count: usize, minimum: f32) -> f32 {
    let count = count.max(1) as f32;
    let spacing = 10.0 * (count - 1.0);
    ((ui.content_region_available_width() - spacing) / count).max(minimum)
}

pub(crate) fn draw_value(
    ui: &mut Ui<'_>,
    label: &str,
    value: impl std::fmt::Display,
    color: [f32; 4],
) {
    ui.label_value(&cstring(label), &cstring(value.to_string()), color);
}

pub(crate) fn draw_value_help(
    ui: &mut Ui<'_>,
    label: &str,
    value: impl std::fmt::Display,
    color: [f32; 4],
    help: &str,
) {
    draw_value(ui, label, value, color);
    hover_help(ui, help);
}

/// Meter-list row: `live` of `capacity`, with `detail` in its hover help.
pub(crate) fn tier_bar_help(
    ui: &mut Ui<'_>,
    label: &str,
    live: u64,
    capacity: u64,
    detail: String,
    color: [f32; 4],
    help: &str,
) {
    let fraction = if capacity == 0 {
        0.0
    } else {
        (live as f64 / capacity as f64).clamp(0.0, 1.0) as f32
    };
    ui.meter_row(
        &cstring(format!("##{label}_row")),
        &cstring(label),
        &cstring(format!("{} of {}", bytes(live), bytes(capacity))),
        fraction,
        color,
    );
    hover_help(ui, &format!("{help}\n\n{detail}"));
}

pub(crate) fn checkbox_help(ui: &mut Ui<'_>, label: &str, value: &mut bool, help: &str) -> bool {
    let changed = ui.checkbox(&cstring(label), value);
    hover_help(ui, help);
    changed
}

pub(crate) fn radio_help(ui: &mut Ui<'_>, label: &str, active: bool, help: &str) -> bool {
    let clicked = ui.radio_button(&cstring(label), active);
    hover_help(ui, help);
    clicked
}

pub(crate) fn input_text_string(
    ui: &mut Ui<'_>,
    label: &str,
    value: &mut String,
    help: &str,
) -> bool {
    const BUFFER_BYTES: usize = 1024;

    let mut buffer = [0u8; BUFFER_BYTES];
    let mut copy_len = value.len().min(buffer.len() - 1);
    while !value.is_char_boundary(copy_len) {
        copy_len -= 1;
    }
    buffer[..copy_len].copy_from_slice(&value.as_bytes()[..copy_len]);

    let changed = ui.input_text(&cstring(label), &mut buffer);
    hover_help(ui, help);
    if changed {
        let length = buffer
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(buffer.len());
        *value = String::from_utf8_lossy(&buffer[..length]).into_owned();
    }
    changed
}

pub(crate) fn hover_help(ui: &mut Ui<'_>, help: &str) {
    ui.hover_help(&cstring(help));
}

/// Format a byte count with binary (1024-based) IEC units.
///
/// The dashboard charts, thresholds, and delta labels all display MiB, so the
/// scalar rows use the same family to avoid mixing "MB" and "MiB" on one page.
pub(crate) fn bytes(value: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;

    let value = value as f64;
    if value >= GIB {
        format!("{:.1} GiB", value / GIB)
    } else if value >= MIB {
        format!("{:.1} MiB", value / MIB)
    } else if value >= KIB {
        format!("{:.1} KiB", value / KIB)
    } else {
        format!("{} B", value as u64)
    }
}

pub(crate) fn sample_age_seconds(sample_time_ms: u64) -> u64 {
    if sample_time_ms == 0 {
        return 0;
    }
    u64::from(libpsycho::os::windows::winapi::get_tick_count().wrapping_sub(sample_time_ms as u32))
        / 1_000
}

pub(crate) fn compact_count(value: u64) -> String {
    if value >= 1_000_000 {
        format!("{:.1}M", value as f64 / 1_000_000.0)
    } else if value >= 1_000 {
        format!("{:.1}K", value as f64 / 1_000.0)
    } else {
        value.to_string()
    }
}

/// Zero is quiet; nonzero fallback or guard activity is informational.
///
/// Recoverable allocator fallbacks and guard rejections are expected during
/// heavy streaming, so they must not read as failures.
pub(crate) fn activity_color(value: u64) -> [f32; 4] {
    if value == 0 { MUTED } else { TEXT }
}

/// Zero is quiet; any nonzero value is support-relevant failure evidence.
pub(crate) fn alert_color(value: u64) -> [f32; 4] {
    if value == 0 { MUTED } else { WARN }
}

/// A C string for ImGui; interior NULs become spaces instead of truncating.
pub(crate) fn cstring(text: impl AsRef<str>) -> CString {
    let mut bytes = text.as_ref().as_bytes().to_vec();
    for byte in &mut bytes {
        if *byte == 0 {
            *byte = b' ';
        }
    }
    bytes.push(0);
    // Every interior NUL was replaced above and exactly one terminator added.
    unsafe { CString::from_vec_with_nul_unchecked(bytes) }
}

/// Render `draw` inside a fixed window for two headless frames, with the
/// shipped deck theme and faces, and return the text ImGui emitted on the
/// second, when layout has settled.
#[cfg(test)]
pub(crate) fn render_text(width: f32, height: f32, mut draw: impl FnMut(&mut Ui<'_>)) -> String {
    use psycho_imgui::{Condition, test_support::TestContext};

    let mut context = TestContext::default();
    assert!(
        context.use_deck_theme(FONTS, ACCENT_RAMP),
        "the embedded deck faces load"
    );
    for _ in 0..2 {
        let mut ui = context.new_frame(width, height);
        ui.capture_text();
        ui.set_next_window_pos(0.0, 0.0, Condition::Always);
        ui.set_next_window_size(width, height, Condition::Always);
        {
            let _window = ui.window(c"test", None);
            draw(&mut ui);
        }
        drop(ui);
        context.render();
    }
    context.rendered_text().to_string_lossy().into_owned()
}
