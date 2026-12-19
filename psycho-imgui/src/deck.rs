//! Psycho deck: an opt-in theme and custom diagnostic widgets.
//!
//! Native code lives in `deck_widgets.cpp`, compiled inside `bridge.cpp`'s
//! translation unit. Nothing here changes the default style: a host opts in
//! with [`Dx9Context::use_deck_theme`] once per context, outside a frame,
//! passing the two faces ([`FONTS`]) and its accent ramp ([`DeckAccent`]).
//! The faces are a `const`, so only a host that names [`FONTS`] embeds the
//! font bytes. Every widget is one ImGui item, so
//! [`Ui::hover_help`] and layout calls apply to it as to stock widgets.
//! Widgets keep no state across frames and allocate nothing.

use std::ffi::{CStr, c_char, c_void};

use crate::{Dx9Context, Ui, Window};

/// TrueType faces for the deck theme. The atlas reads the bytes for the
/// whole context lifetime, so they must be `'static`.
#[derive(Clone, Copy)]
pub struct DeckFonts {
    /// Body text.
    pub body: &'static [u8],
    /// Values, titles and small capital labels.
    pub strong: &'static [u8],
}

/// The deck's faces, from the vendored ImGui tree: Droid Sans for body text
/// and Roboto Medium for values and labels, both Apache License 2.0. A host
/// that ships them must ship that license text.
pub const FONTS: DeckFonts = DeckFonts {
    body: include_bytes!("../vendor/imgui/misc/fonts/DroidSans.ttf"),
    strong: include_bytes!("../vendor/imgui/misc/fonts/Roboto-Medium.ttf"),
};

/// Ordinal accent ramp for data and selection: full, mid and low steps, each
/// a monotone lightness step on the deck panel so the occupancy map, stacked
/// bars and meters stay ordered. Status colors are separate and fixed.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct DeckAccent {
    pub full: [f32; 4],
    pub mid: [f32; 4],
    pub low: [f32; 4],
}

impl DeckAccent {
    /// The default ramp, used by the Psycho Engine Fixes dashboard.
    pub const AMBER: Self = Self {
        full: rgb(242, 169, 59),
        mid: rgb(168, 118, 46),
        low: rgb(94, 71, 38),
    };

    /// The three steps as twelve contiguous floats for the native side.
    fn as_ptr(&self) -> *const f32 {
        // repr(C) over three [f32; 4] arrays has no padding.
        std::ptr::from_ref(self).cast::<f32>()
    }
}

/// Opaque color from 8-bit channels.
pub const fn rgb(red: u8, green: u8, blue: u8) -> [f32; 4] {
    [
        red as f32 / 255.0,
        green as f32 / 255.0,
        blue as f32 / 255.0,
        1.0,
    ]
}

impl DeckFonts {
    /// Lengths in the native atlas's integer type.
    fn lengths(self) -> Option<(i32, i32)> {
        Some((
            i32::try_from(self.body.len()).ok()?,
            i32::try_from(self.strong.len()).ok()?,
        ))
    }
}

/// Values for one meter card.
pub struct Meter<'a> {
    /// Filled share of the bar, clamped to 0..=1.
    pub fraction: f32,
    pub color: [f32; 4],
    /// Headline, for example "1.2 GiB".
    pub value: &'a CStr,
    /// Muted text after the value, for example "of 4 GiB".
    pub unit: &'a CStr,
    /// Small capital title.
    pub label: &'a CStr,
    pub caption: &'a CStr,
    /// Threshold ticks as fractions of the bar; values outside (0, 1) are
    /// not drawn.
    pub marks: [f32; 2],
    /// Item size; zero width fills the row, zero height selects 112 px.
    pub width: f32,
    pub height: f32,
}

/// One part of a stacked bar.
pub struct Segment<'a> {
    pub value: f32,
    pub color: [f32; 4],
    pub label: &'a CStr,
    /// Shown in the legend and the segment's tooltip.
    pub detail: &'a CStr,
}

/// Per-cell address-space shares (0..=255) for [`Ui::vas_map`].
///
/// All four slices must have the same length, which is the cell count.
pub struct VasMap<'a> {
    pub free: &'a [u8],
    pub reserved: &'a [u8],
    pub private: &'a [u8],
    pub other: &'a [u8],
    pub columns: i32,
    pub cell_bytes: u64,
    /// Largest free range of the same sample; its cells are outlined.
    pub largest_base: u64,
    pub largest_bytes: u64,
    /// Grid height; zero derives it from the width.
    pub height: f32,
}

/// What a feature tile reports.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum FeatureState {
    /// Disabled in the config.
    Off = 0,
    /// Enabled in the config but not present in the process.
    NotRunning = 1,
    /// Present in the process.
    Live = 2,
    /// Present and has done work this session.
    Active = 3,
}

impl Dx9Context {
    /// Switch this context to the deck theme with `fonts` and the `accent`
    /// ramp. Call once, before the first frame. Returns false when a face
    /// could not be loaded; the theme then uses the default font.
    pub fn use_deck_theme(&mut self, fonts: DeckFonts, accent: DeckAccent) -> bool {
        let loaded = fonts.lengths().is_some_and(|(body, strong)| {
            // The font data is 'static, as the atlas requires.
            unsafe {
                ffi::psycho_imgui_load_deck_fonts(
                    fonts.body.as_ptr().cast::<c_void>(),
                    body,
                    fonts.strong.as_ptr().cast::<c_void>(),
                    strong,
                )
            }
        });
        // The ramp is three contiguous RGBA quadruples, read during the call.
        unsafe { ffi::psycho_imgui_apply_deck_style(accent.as_ptr()) };
        loaded
    }
}

#[cfg(feature = "test-support")]
impl crate::test_support::TestContext {
    /// Headless counterpart of [`Dx9Context::use_deck_theme`]; also builds
    /// the atlas, which has no renderer to build it on demand.
    pub fn use_deck_theme(&mut self, fonts: DeckFonts, accent: DeckAccent) -> bool {
        fonts.lengths().is_some_and(|(body, strong)| {
            // The font data is 'static, the ramp is read during the call and
            // the guard owns the native context.
            unsafe {
                ffi::psycho_imgui_test_use_deck_theme(
                    fonts.body.as_ptr().cast::<c_void>(),
                    body,
                    fonts.strong.as_ptr().cast::<c_void>(),
                    strong,
                    accent.as_ptr(),
                )
            }
        })
    }
}

impl Ui<'_> {
    /// Begin a title-less, movable window.
    pub fn deck_window(&mut self, id: &CStr) -> Window {
        let visible = unsafe { ffi::psycho_imgui_begin_deck_window(id.as_ptr()) };
        Window { visible }
    }

    /// Full-width header; returns true when its close button was clicked.
    pub fn deck_banner(
        &mut self,
        title: &CStr,
        subtitle: &CStr,
        status: &CStr,
        status_color: [f32; 4],
    ) -> bool {
        unsafe {
            ffi::psycho_imgui_deck_banner(
                title.as_ptr(),
                subtitle.as_ptr(),
                status.as_ptr(),
                status_color.as_ptr(),
            )
        }
    }

    /// Sidebar navigation entry; returns true when clicked.
    pub fn nav_item(&mut self, label: &CStr, selected: bool) -> bool {
        unsafe { ffi::psycho_imgui_nav_item(label.as_ptr(), selected) }
    }

    /// Page title with a secondary subtitle; an empty subtitle is omitted.
    pub fn page_title(&mut self, title: &CStr, subtitle: &CStr) {
        unsafe { ffi::psycho_imgui_page_title(title.as_ptr(), subtitle.as_ptr()) };
    }

    /// One meter-list row: name, right-aligned figure and a thin bar filled
    /// to `fraction` (clamped to 0..=1).
    pub fn meter_row(
        &mut self,
        id: &CStr,
        label: &CStr,
        value: &CStr,
        fraction: f32,
        color: [f32; 4],
    ) {
        unsafe {
            ffi::psycho_imgui_meter_row(
                id.as_ptr(),
                label.as_ptr(),
                value.as_ptr(),
                fraction,
                color.as_ptr(),
            )
        };
    }

    /// Small capital section label with a hairline rule.
    pub fn section_title(&mut self, title: &CStr) {
        unsafe { ffi::psycho_imgui_section_title(title.as_ptr()) };
    }

    /// Value card. A visible `color` adds a status dot before the value.
    /// Zero width fills the row; zero height selects 92 px.
    #[allow(clippy::too_many_arguments)]
    pub fn stat_tile(
        &mut self,
        id: &CStr,
        label: &CStr,
        value: &CStr,
        caption: &CStr,
        color: [f32; 4],
        width: f32,
        height: f32,
    ) {
        unsafe {
            ffi::psycho_imgui_stat_tile(
                id.as_ptr(),
                label.as_ptr(),
                value.as_ptr(),
                caption.as_ptr(),
                color.as_ptr(),
                width,
                height,
            )
        };
    }

    /// Value card with a horizontal meter.
    pub fn meter(&mut self, id: &CStr, meter: &Meter<'_>) {
        let raw = RawMeter {
            fraction: meter.fraction,
            color: meter.color,
            value: meter.value.as_ptr(),
            unit: meter.unit.as_ptr(),
            label: meter.label.as_ptr(),
            caption: meter.caption.as_ptr(),
            marks: meter.marks,
            width: meter.width,
            height: meter.height,
        };
        unsafe { ffi::psycho_imgui_meter(id.as_ptr(), &raw) };
    }

    /// Segmented bar over the full row width with its legend. `total` at or
    /// below zero uses the sum of the segments; height is capped at 28 px.
    /// At most 16 segments are drawn.
    pub fn stacked_bar(&mut self, id: &CStr, segments: &[Segment<'_>], total: f32, height: f32) {
        let (raw, count) = pack_segments(segments);
        unsafe { ffi::psycho_imgui_stacked_bar(id.as_ptr(), raw.as_ptr(), count, total, height) };
    }

    /// Address-space occupancy grid. Draws nothing when the slices differ in
    /// length or are empty.
    pub fn vas_map(&mut self, id: &CStr, map: &VasMap<'_>) {
        if let Some(raw) = map.to_raw() {
            unsafe { ffi::psycho_imgui_vas_map(id.as_ptr(), &raw) };
        }
    }

    /// Feature indicator tile. Zero width fills the row.
    pub fn feature_tile(
        &mut self,
        id: &CStr,
        label: &CStr,
        detail: &CStr,
        state: FeatureState,
        width: f32,
    ) {
        unsafe {
            ffi::psycho_imgui_feature_tile(
                id.as_ptr(),
                label.as_ptr(),
                detail.as_ptr(),
                state as i32,
                width,
            )
        };
    }
}

/// Copy at most 16 segments into the native layout; returns them and the count.
fn pack_segments(segments: &[Segment<'_>]) -> ([RawSegment; 16], i32) {
    let mut raw = [RawSegment::EMPTY; 16];
    let count = segments.len().min(raw.len());
    for (slot, segment) in raw.iter_mut().zip(segments) {
        *slot = RawSegment {
            value: segment.value,
            color: segment.color,
            label: segment.label.as_ptr(),
            detail: segment.detail.as_ptr(),
        };
    }
    (raw, count as i32)
}

impl VasMap<'_> {
    /// Native view of the map, or `None` when the share slices disagree.
    fn to_raw(&self) -> Option<RawVasMap> {
        let cells = self.free.len();
        let consistent = [self.reserved.len(), self.private.len(), self.other.len()]
            .iter()
            .all(|&len| len == cells);
        (cells != 0 && consistent).then(|| RawVasMap {
            free: self.free.as_ptr(),
            reserved: self.reserved.as_ptr(),
            private: self.private.as_ptr(),
            other: self.other.as_ptr(),
            cells: cells.min(i32::MAX as usize) as i32,
            columns: self.columns,
            cell_bytes: self.cell_bytes,
            largest_base: self.largest_base,
            largest_bytes: self.largest_bytes,
            height: self.height,
        })
    }
}

#[repr(C)]
struct RawMeter {
    fraction: f32,
    color: [f32; 4],
    value: *const c_char,
    unit: *const c_char,
    label: *const c_char,
    caption: *const c_char,
    marks: [f32; 2],
    width: f32,
    height: f32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawSegment {
    value: f32,
    color: [f32; 4],
    label: *const c_char,
    detail: *const c_char,
}

impl RawSegment {
    const EMPTY: Self = Self {
        value: 0.0,
        color: [0.0; 4],
        label: std::ptr::null(),
        detail: std::ptr::null(),
    };
}

#[repr(C)]
struct RawVasMap {
    free: *const u8,
    reserved: *const u8,
    private: *const u8,
    other: *const u8,
    cells: i32,
    columns: i32,
    cell_bytes: u64,
    largest_base: u64,
    largest_bytes: u64,
    height: f32,
}

mod ffi {
    use super::{RawMeter, RawSegment, RawVasMap, c_char, c_void};

    unsafe extern "C" {
        pub fn psycho_imgui_load_deck_fonts(
            body: *const c_void,
            body_len: i32,
            strong: *const c_void,
            strong_len: i32,
        ) -> bool;
        #[cfg(feature = "test-support")]
        pub fn psycho_imgui_test_use_deck_theme(
            body: *const c_void,
            body_len: i32,
            strong: *const c_void,
            strong_len: i32,
            accent: *const f32,
        ) -> bool;
        pub fn psycho_imgui_apply_deck_style(accent: *const f32);
        pub fn psycho_imgui_begin_deck_window(id: *const c_char) -> bool;
        pub fn psycho_imgui_deck_banner(
            title: *const c_char,
            subtitle: *const c_char,
            status: *const c_char,
            status_color: *const f32,
        ) -> bool;
        pub fn psycho_imgui_nav_item(label: *const c_char, selected: bool) -> bool;
        pub fn psycho_imgui_section_title(title: *const c_char);
        pub fn psycho_imgui_page_title(title: *const c_char, subtitle: *const c_char);
        pub fn psycho_imgui_meter_row(
            id: *const c_char,
            label: *const c_char,
            value: *const c_char,
            fraction: f32,
            color: *const f32,
        );
        pub fn psycho_imgui_stat_tile(
            id: *const c_char,
            label: *const c_char,
            value: *const c_char,
            caption: *const c_char,
            color: *const f32,
            width: f32,
            height: f32,
        );
        pub fn psycho_imgui_meter(id: *const c_char, meter: *const RawMeter);
        pub fn psycho_imgui_stacked_bar(
            id: *const c_char,
            segments: *const RawSegment,
            count: i32,
            total: f32,
            height: f32,
        );
        pub fn psycho_imgui_vas_map(id: *const c_char, map: *const RawVasMap);
        pub fn psycho_imgui_feature_tile(
            id: *const c_char,
            label: *const c_char,
            detail: *const c_char,
            state: i32,
            width: f32,
        );
    }
}
