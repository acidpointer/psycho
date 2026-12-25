//! In-game Psycho control deck.
//!
//! The helper renders core-owned, read-only telemetry and edits a separate
//! restart-only configuration draft. Runtime data arrives through the
//! late-bound fixed-width ABI in `engine_fixes`; the UI never loads the core,
//! initializes it, or mutates live engine-fix state. Expensive process and log
//! work stays on the dashboard worker.

use std::{
    cell::RefCell,
    ffi::c_void,
    fs::File,
    io::{Read, Seek, SeekFrom},
    mem::ManuallyDrop,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    thread,
};

use libpsycho::os::windows::{directx9::Device9Ref, winapi::get_current_thread_id};
use parking_lot::{Condvar, Mutex, RwLock};
use psycho_imgui::{Condition, Dx9Context, Ui};

use crate::{
    dashboard_catalog,
    dashboard_config::ConfigEditor,
    dashboard_memory::{self, MemoryHealth, MemoryTrends, Mode},
    dashboard_patches::{self, FeatureIndex},
    dashboard_ui::{
        self, ACCENT, ERROR, FAINT, GOOD, HOVER_HELP_HINT, MUTED, NONE, RELOAD_ACTIVE,
        RELOAD_BUTTON, RELOAD_HOVERED, SAMPLE_INTERVAL, SAVE_ACTIVE, SAVE_BUTTON, SAVE_HOVERED,
        TEXT, WARN, activity_color, alert_color, bytes, card_width, checkbox_help, compact_count,
        cstring, draw_value_help, hover_help, input_text_string, metric_card, notice_card,
        page_heading, radio_help, sample_age_seconds, section,
    },
    engine_fixes,
    hooks::{self, HookHandlers},
    input,
};

const NIDX9_RENDERER_SINGLETON_PTR: usize = 0x011C73B4;
const NIDX9_RENDERER_DEVICE_OFFSET: usize = 0x288;
const RENDERER_CHILD_HWND_PTR: usize = 0x011C6FBC;
const TOP_LEVEL_HWND_PTR: usize = 0x011C6FC0;
const DASHBOARD_KEY: usize = 0x79; // F10
const VK_ESCAPE: usize = 0x1B;

const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_SYSKEYUP: u32 = 0x0105;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_MOUSEWHEEL: u32 = 0x020A;
const WM_MOUSEHWHEEL: u32 = 0x020E;

const LOG_PATH: &str = "./psycho-engine-fixes-latest.log";
const LOG_TAIL_BYTES: u64 = 160 * 1024;
const MAX_LOG_LINES: usize = 320;
const MAX_LOG_LINE_CHARS: usize = 8 * 1024;

static READY: AtomicBool = AtomicBool::new(false);
static OPEN_REQUESTED: AtomicBool = AtomicBool::new(false);
static OPEN: AtomicBool = AtomicBool::new(false);
static SHARED: OnceLock<Arc<RwLock<SharedData>>> = OnceLock::new();
static SAMPLING: OnceLock<Arc<SamplingControl>> = OnceLock::new();

/// Thread allowed to touch `RUNTIME`; zero until `deferred_init`.
static OWNER_THREAD: AtomicU32 = AtomicU32::new(0);

thread_local! {
    /// The dashboard runtime, built on first use by its owner thread.
    ///
    /// `ManuallyDrop` keeps it alive through process exit. Rust runs
    /// thread-local destructors from the `DLL_PROCESS_DETACH` TLS callback;
    /// dropping here would shut down Dear ImGui and release Direct3D9 objects,
    /// including ImGui's own device reference, under the loader lock while the
    /// process is terminating. Process exit reclaims everything instead.
    static RUNTIME: ManuallyDrop<RefCell<DashboardRuntime>> =
        ManuallyDrop::new(RefCell::new(DashboardRuntime::new()));
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum LogLevel {
    Trace,
    Debug,
    #[default]
    Info,
    Warning,
    Error,
}

struct LogLine {
    level: LogLevel,
    timestamp: String,
    source: String,
    text: String,
}

#[derive(Default)]
struct SharedData {
    core: Option<engine_fixes::DashboardSnapshot>,
    core_misses: u32,
    logs: Vec<LogLine>,
    log_generation: u64,
    log_error: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct SamplingState {
    active: bool,
    logs: bool,
    refresh_vas: bool,
    generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SamplingRequest {
    logs: bool,
    refresh_vas: bool,
    generation: u64,
}

impl SamplingState {
    fn request(self) -> Option<SamplingRequest> {
        self.active.then_some(SamplingRequest {
            logs: self.logs,
            refresh_vas: self.refresh_vas,
            generation: self.generation,
        })
    }
}

#[derive(Default)]
struct SamplingControl {
    state: Mutex<SamplingState>,
    changed: Condvar,
}

impl SamplingControl {
    fn set(&self, active: bool, logs: bool) {
        let mut state = self.state.lock();
        let logs = active && logs;
        if state.active == active && state.logs == logs {
            return;
        }
        state.active = active;
        state.logs = logs;
        if !active {
            state.refresh_vas = false;
        }
        state.generation = state.generation.wrapping_add(1);
        self.changed.notify_one();
    }

    fn request_vas_refresh(&self) {
        let mut state = self.state.lock();
        if !state.active {
            return;
        }
        state.refresh_vas = true;
        state.generation = state.generation.wrapping_add(1);
        self.changed.notify_one();
    }

    fn wait_for_request(&self) -> SamplingRequest {
        let mut state = self.state.lock();
        loop {
            if let Some(request) = state.request() {
                return request;
            }
            self.changed.wait(&mut state);
        }
    }

    fn complete_and_wait(&self, request: SamplingRequest) {
        let mut state = self.state.lock();
        if state.generation == request.generation {
            state.refresh_vas = false;
        }
        if state.active && state.generation == request.generation {
            self.changed.wait_for(&mut state, SAMPLE_INTERVAL);
        }
    }
}

#[derive(Default)]
struct LogTailReader {
    offset: u64,
    pending: Vec<u8>,
    initialized: bool,
}

struct LogRefresh {
    reset: bool,
    lines: Vec<LogLine>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Page {
    #[default]
    Overview,
    Memory,
    Patches,
    Runtime,
    Configuration,
    Logs,
}

impl Page {
    const ALL: [Self; 6] = [
        Self::Overview,
        Self::Memory,
        Self::Patches,
        Self::Runtime,
        Self::Configuration,
        Self::Logs,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Memory => "Memory",
            Self::Patches => "Patches",
            Self::Runtime => "Runtime",
            Self::Configuration => "Configuration",
            Self::Logs => "Logs",
        }
    }
}

/// Header-level connection state for the core telemetry.
///
/// A never-seen core is still starting, which is not an error; only a core
/// that produced telemetry and then stopped is reported as offline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CoreLink {
    Connecting,
    Starting,
    Connected,
    Offline,
}

impl CoreLink {
    fn from_parts(core: Option<engine_fixes::DashboardSnapshot>, ever_linked: bool) -> Self {
        match core {
            Some(core) if core.flags & engine_fixes::DASHBOARD_FLAG_CORE_READY != 0 => {
                Self::Connected
            }
            Some(_) => Self::Starting,
            None if ever_linked => Self::Offline,
            None => Self::Connecting,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Connecting => "Connecting",
            Self::Starting => "Starting",
            Self::Connected => "Connected",
            Self::Offline => "Core offline",
        }
    }

    fn color(self) -> [f32; 4] {
        match self {
            Self::Connected => GOOD,
            Self::Starting | Self::Connecting => MUTED,
            Self::Offline => ERROR,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LogFilters {
    trace: bool,
    debug: bool,
    info: bool,
    warning: bool,
    error: bool,
}

impl Default for LogFilters {
    fn default() -> Self {
        Self::all()
    }
}

struct DashboardRuntime {
    imgui: Option<Dx9Context>,
    imgui_device: usize,
    imgui_render_hwnd: usize,
    imgui_input_hwnd: usize,
    needs_device_objects: bool,
    open: bool,
    page: Page,
    config: ConfigEditor,
    /// The deck theme is applied on the first frame of each ImGui context.
    trends: MemoryTrends,
    features: FeatureIndex,
    hide_off_features: bool,
    last_core_sample_ms: u64,
    /// Last successfully published core snapshot.
    ///
    /// A momentary shared-lock miss while the sampling worker publishes must
    /// not be presented as a nested telemetry failure, so the render thread
    /// keeps rendering this snapshot until the worker reports real offline
    /// state.
    last_core: Option<engine_fixes::DashboardSnapshot>,
    /// Whether the core has ever produced a snapshot this session.
    ///
    /// Distinguishes the initial "connecting" state from a core that stopped
    /// responding, which the header reports differently.
    ever_linked: bool,
    texture_memory_estimate: u64,
    texture_sample_time_ms: u32,
    texture_refresh_requested: bool,
    log_filters: LogFilters,
    log_show_context: bool,
    log_auto_follow: bool,
    log_query: String,
    last_log_generation: u64,
    /// A first Reload click that is waiting for a confirming second click.
    pending_reload: bool,
    ui_error: Option<String>,
}

impl DashboardRuntime {
    fn new() -> Self {
        Self {
            imgui: None,
            imgui_device: 0,
            imgui_render_hwnd: 0,
            imgui_input_hwnd: 0,
            needs_device_objects: false,
            open: false,
            page: Page::Overview,
            config: ConfigEditor::load(),
            trends: MemoryTrends::default(),
            features: FeatureIndex::default(),
            hide_off_features: false,
            last_core_sample_ms: 0,
            last_core: None,
            ever_linked: false,
            texture_memory_estimate: 0,
            texture_sample_time_ms: 0,
            texture_refresh_requested: false,
            log_filters: LogFilters::default(),
            log_show_context: false,
            log_auto_follow: true,
            log_query: String::new(),
            last_log_generation: 0,
            pending_reload: false,
            ui_error: None,
        }
    }

    fn set_open(&mut self, open: bool) {
        if self.open == open {
            return;
        }
        self.open = open;
        if open && self.page == Page::Overview {
            self.texture_refresh_requested = true;
        }
        OPEN.store(open, Ordering::Release);
        input::set_blocked(open);
        self.publish_sampling_state();
    }

    fn publish_sampling_state(&self) {
        if let Some(control) = SAMPLING.get() {
            control.set(self.open, self.page == Page::Logs);
        }
    }

    fn request_vas_refresh(&self) {
        if let Some(control) = SAMPLING.get() {
            control.request_vas_refresh();
        }
    }

    /// Abandon an open request that cannot produce a drawable frame.
    ///
    /// Blocking the game's DirectInput with no visible overlay is worse than a
    /// failed open, so a hard initialization failure restores input and logs
    /// once. A later F10 retries cleanly.
    fn fail_open(&mut self, message: String) {
        if self.ui_error.as_deref() != Some(message.as_str()) {
            log::warn!("[DASHBOARD] Cannot show dashboard: {message}");
        }
        self.ui_error = Some(message);
        self.set_open(false);
    }

    fn render_present(&mut self, handles: GameRenderHandles) {
        if OPEN_REQUESTED.swap(false, Ordering::AcqRel) {
            self.set_open(true);
        }
        if !self.open {
            return;
        }

        let Some(device) = (unsafe { Device9Ref::from_raw_void(handles.device) }) else {
            self.fail_open("The Direct3D9 device is unavailable.".to_owned());
            return;
        };
        if self.imgui_device != handles.device as usize
            || self.imgui_render_hwnd != handles.render_hwnd as usize
            || self.imgui_input_hwnd != handles.input_hwnd as usize
        {
            self.imgui = None;
            self.imgui_device = handles.device as usize;
            self.imgui_render_hwnd = handles.render_hwnd as usize;
            self.imgui_input_hwnd = handles.input_hwnd as usize;
            self.needs_device_objects = false;
            if self.page == Page::Overview {
                self.texture_refresh_requested = true;
            }
        }
        if self.imgui.is_none() {
            if let Err(error) = hooks::ensure_reset_hook(handles.device) {
                self.fail_open(format!("Device reset bridge failed: {error:#}"));
                return;
            }
            match unsafe {
                Dx9Context::new_with_foreground_window(
                    handles.render_hwnd,
                    handles.input_hwnd,
                    handles.device,
                )
            } {
                Ok(mut context) => {
                    if !context.use_deck_theme(dashboard_ui::FONTS, dashboard_ui::ACCENT_RAMP) {
                        log::warn!(
                            "[DASHBOARD] Deck fonts unavailable; the dashboard uses the default font"
                        );
                    }
                    self.imgui = Some(context);
                    self.ui_error = None;
                    log::info!(
                        "[DASHBOARD] Psycho control deck initialized: render_hwnd={:#010X} input_hwnd={:#010X} relation={}",
                        handles.render_hwnd as usize,
                        handles.input_hwnd as usize,
                        if handles.windows_are_aliased() {
                            "shared"
                        } else {
                            "child-render"
                        }
                    );
                }
                Err(error) => {
                    self.fail_open(format!("ImGui initialization failed: {error}"));
                    return;
                }
            }
        }
        if self.needs_device_objects {
            let Some(imgui) = self.imgui.as_mut() else {
                return;
            };
            // Device-object creation can fail transiently across a Reset or
            // Alt-Tab. Keep the request open and retry on the next frame
            // instead of cancelling the overlay.
            if !imgui.create_device_objects() {
                return;
            }
            self.needs_device_objects = false;
        }

        if take_driver_refresh(self.page, &mut self.texture_refresh_requested) {
            self.texture_memory_estimate = u64::from(device.available_texture_mem());
            self.texture_sample_time_ms = libpsycho::os::windows::winapi::get_tick_count();
        }

        let Some(mut imgui) = self.imgui.take() else {
            return;
        };
        let mut ui = imgui.new_frame(self.open);
        let keep_open = if self.open { self.draw(&mut ui) } else { true };
        drop(ui);
        imgui.render();
        self.imgui = Some(imgui);
        if self.open && !keep_open {
            self.set_open(false);
        }
    }

    fn update_core_history(&mut self, core: engine_fixes::DashboardSnapshot) {
        if core.sample_time_ms == self.last_core_sample_ms {
            return;
        }
        self.last_core_sample_ms = core.sample_time_ms;
        self.trends.push(&core);
    }

    fn draw(&mut self, ui: &mut Ui<'_>) -> bool {
        ui.set_next_window_centered(
            0.88,
            0.88,
            960.0,
            640.0,
            1440.0,
            960.0,
            Condition::FirstUseEver,
        );
        let window = ui.deck_window(c"Psycho Engine Fixes Dashboard");
        if !window.is_visible() {
            return true;
        }

        let shared = SHARED.get().cloned();
        let guard = shared.as_ref().and_then(|shared| shared.try_read());
        // A `try_read` miss only means the sampling worker held the lock for a
        // few microseconds. Render the last published snapshot instead of
        // flashing the offline state. Only a real "no snapshot" publication
        // (the worker's own offline escalation) clears it.
        let lock_busy = shared.is_some() && guard.is_none();
        let sampled = guard.as_ref().and_then(|data| data.core);
        let core = if lock_busy {
            self.last_core
        } else {
            if sampled.is_some() {
                self.ever_linked = true;
            }
            self.last_core = sampled;
            sampled
        };
        if let Some(core) = core {
            self.update_core_history(core);
        }
        self.features.ensure_loaded(core.as_ref());
        let link = CoreLink::from_parts(core, self.ever_linked);

        let open = !self.draw_header(ui, link);
        let available = ui.content_region_available_width().max(1.0);
        let nav_width = (available * 0.19).clamp(190.0, 240.0);
        {
            let child = ui.child_static(c"dashboard_nav", nav_width, 0.0, true);
            if child.is_visible() {
                ui.panel_background(NONE);
                self.draw_navigation(ui);
            }
        }
        ui.same_line();
        {
            let child = ui.child(c"dashboard_content", 0.0, 0.0, false);
            if child.is_visible() {
                match self.page {
                    Page::Overview => self.draw_overview(ui, core, link),
                    Page::Memory => {
                        if dashboard_memory::draw_memory_page(ui, core.as_ref(), &self.trends) {
                            self.request_vas_refresh();
                        }
                    }
                    Page::Patches => dashboard_patches::draw_patches_page(
                        ui,
                        core.as_ref(),
                        &self.features,
                        &mut self.hide_off_features,
                    ),
                    Page::Runtime => self.draw_runtime(ui, core),
                    Page::Configuration => {
                        draw_configuration(ui, &mut self.config, &mut self.pending_reload)
                    }
                    Page::Logs => self.draw_logs(ui, guard.as_deref()),
                }
            }
        }
        open
    }

    /// Banner with live status. Returns true when the reader closed the deck.
    fn draw_header(&self, ui: &mut Ui<'_>, link: CoreLink) -> bool {
        let status = if self.config.is_dirty() {
            format!("{} - unsaved settings", link.label())
        } else {
            link.label().to_owned()
        };
        let color = if self.config.is_dirty() && link == CoreLink::Connected {
            WARN
        } else {
            link.color()
        };
        let close = ui.deck_banner(
            c"Psycho Engine Fixes",
            c"Engine evidence, memory, logs and next-launch settings",
            &cstring(status),
            color,
        );
        if let Some(error) = &self.ui_error {
            ui.text_colored(ERROR, &cstring(error));
        }
        close
    }

    fn draw_navigation(&mut self, ui: &mut Ui<'_>) {
        let previous_page = self.page;
        for page in Page::ALL {
            if ui.nav_item(&cstring(page.label()), self.page == page) {
                self.page = page;
            }
        }
        if self.page != previous_page {
            match self.page {
                Page::Overview => self.texture_refresh_requested = true,
                // Open the address-space map with a current walk.
                Page::Memory => self.request_vas_refresh(),
                _ => {}
            }
            self.publish_sampling_state();
        }
        ui.spacing();
        ui.spacing();
        ui.text_wrapped_colored(FAINT, c"F10 or PsychoInfo opens the deck. Esc closes it.");
    }

    fn draw_overview(
        &mut self,
        ui: &mut Ui<'_>,
        core: Option<engine_fixes::DashboardSnapshot>,
        link: CoreLink,
    ) {
        page_heading(
            ui,
            "Overview",
            "A concise health check for the current game session.",
        );
        let Some(core) = core else {
            let message = match link {
                CoreLink::Offline => {
                    "Core telemetry stopped responding. Check psycho-engine-fixes-latest.log."
                }
                _ => "Waiting for psycho_engine_fixes.dll telemetry...",
            };
            ui.text_colored(link.color(), &cstring(message));
            return;
        };
        let health = MemoryHealth::from_snapshot(&core);
        let mode = Mode::from_raw(core.allocator_mode);
        let patches = dashboard_patches::summarize(&self.features, &core);
        let width = card_width(ui, 4, 150.0);
        metric_card(
            ui,
            "health_card",
            "MEMORY HEADROOM",
            health.label(),
            health.color(),
            health.detail(&core),
            width,
            "A simple rating of the remaining 32-bit address-space headroom. It emphasizes the largest continuous free opening because large assets must fit in one piece.",
        );
        ui.same_line();
        metric_card(
            ui,
            "allocator_card",
            "ALLOCATOR MODE",
            mode.name(),
            NONE,
            mode.summary(),
            width,
            "Which main memory allocator Psycho committed at startup. Vanilla uses the original heaps, scrap-only replaces temporary heaps, full gheap replaces both, and mimalloc replaces both with mimalloc as the main heap.",
        );
        ui.same_line();
        let enabled = patches.live + patches.not_running;
        metric_card(
            ui,
            "patches_card",
            "PATCHES LIVE",
            &if self.features.is_empty() {
                "--".to_owned()
            } else {
                format!("{}/{enabled}", patches.live)
            },
            if patches.not_running == 0 { GOOD } else { WARN },
            if patches.not_running == 0 {
                "Every enabled feature verified".to_owned()
            } else {
                format!("{} enabled but not running", patches.not_running)
            },
            width,
            "Enabled features the core found present in the running game. The Patches page lists each one with its evidence.",
        );
        ui.same_line();
        metric_card(
            ui,
            "guard_card",
            "SAFETY INTERVENTIONS",
            &compact_count(
                core.task_release_guards
                    .saturating_add(core.task_tombstones)
                    .saturating_add(core.save_rejections),
            ),
            NONE,
            "Unsafe task and save paths stopped",
            width,
            "How many known unsafe task or save situations Psycho stopped this session. A nonzero value means a guard did useful work, not necessarily that the session is unstable.",
        );

        section(ui, "Address space");
        dashboard_memory::draw_vas_meters(ui, &core);
        if dashboard_memory::draw_vas_map(ui, &core) {
            self.request_vas_refresh();
        }

        section(ui, "Session");
        let texture_estimate = if self.texture_sample_time_ms == 0 {
            "Not sampled".to_owned()
        } else {
            format!(
                "{} ({}s old)",
                bytes(self.texture_memory_estimate),
                sample_age_seconds(u64::from(self.texture_sample_time_ms)),
            )
        };
        draw_value_help(
            ui,
            "Driver texture estimate",
            texture_estimate,
            MUTED,
            "The D3D9 driver's estimate of texture memory in use. Treat it as a directional estimate, not an exact VRAM meter.",
        );
        let boundary = core.has(engine_fixes::DASHBOARD_FLAG_PRE_CRT_BOUNDARY);
        draw_value_help(
            ui,
            "Early startup boundary",
            if boundary { "Confirmed" } else { "Not reached" },
            if boundary { GOOD } else { ERROR },
            "Confirms Psycho loaded before the game's normal C runtime and allocators started. Full gheap requires this early ownership boundary.",
        );
        if ui.button(c"Refresh driver estimate") {
            self.texture_refresh_requested = true;
        }
        hover_help(
            ui,
            "Requests a fresh D3D9 driver estimate. The query runs only on demand because drivers may make it relatively expensive.",
        );
        ui.spacing();
        ui.text_colored(MUTED, &cstring(HOVER_HELP_HINT));
        notice_card(
            ui,
            "overview_memory_note",
            health.guidance(),
            health.color(),
        );
    }

    fn draw_runtime(&self, ui: &mut Ui<'_>, core: Option<engine_fixes::DashboardSnapshot>) {
        page_heading(
            ui,
            "Runtime dashboard",
            "Live counters for the protections and streaming fixes Psycho installed this session.",
        );
        ui.text_colored(MUTED, &cstring(HOVER_HELP_HINT));
        let Some(core) = core else {
            ui.text_colored(ERROR, &cstring("Runtime telemetry is unavailable."));
            return;
        };

        draw_occlusion_board(ui, &core);
        draw_safety_board(ui, &core);
        draw_streaming_board(ui, &core);
    }

    fn draw_logs(&mut self, ui: &mut Ui<'_>, shared: Option<&SharedData>) {
        page_heading(
            ui,
            "Log browser",
            "Recent Psycho messages with noisy prefixes hidden by default.",
        );
        ui.text_colored(MUTED, &cstring(LOG_PATH));

        if ui.button(&cstring("Show all")) {
            self.log_filters = LogFilters::all();
        }
        ui.same_line();
        if ui.button(&cstring("Warnings + errors")) {
            self.log_filters = LogFilters::important();
        }
        ui.spacing();
        ui.text_colored(MUTED, &cstring("Levels:"));
        ui.same_line();
        ui.checkbox(&cstring("ERROR"), &mut self.log_filters.error);
        ui.same_line();
        ui.checkbox(&cstring("WARN"), &mut self.log_filters.warning);
        ui.same_line();
        ui.checkbox(&cstring("INFO"), &mut self.log_filters.info);
        ui.same_line();
        ui.checkbox(&cstring("DEBUG"), &mut self.log_filters.debug);
        ui.same_line();
        ui.checkbox(&cstring("TRACE"), &mut self.log_filters.trace);

        ui.checkbox(
            &cstring("Show compact time + source"),
            &mut self.log_show_context,
        );
        ui.same_line();
        ui.checkbox(
            &cstring("Follow newest messages"),
            &mut self.log_auto_follow,
        );
        hover_help(
            ui,
            "Follows the newest line only while you are already at the bottom, so scrolling back does not fight the stream.",
        );
        input_text_string(
            ui,
            "Filter",
            &mut self.log_query,
            "Case-insensitive text filter over the message, module, and compact timestamp.",
        );

        let Some(shared) = shared else {
            ui.text_colored(
                WARN,
                &cstring("Log sampler is busy; keeping the previous frame."),
            );
            return;
        };
        if let Some(error) = &shared.log_error {
            ui.text_colored(WARN, &cstring(error));
        }

        let query = self.log_query.trim().to_ascii_lowercase();
        let visible_count = shared
            .logs
            .iter()
            .filter(|line| log_line_visible(line, self.log_filters, &query))
            .count();
        ui.text_colored(
            MUTED,
            &cstring(format!(
                "Showing {visible_count} of {} buffered lines (newest {})",
                shared.logs.len(),
                MAX_LOG_LINES
            )),
        );
        ui.same_line();
        if ui.button(&cstring("Copy visible")) {
            let report = collect_visible_log(
                &shared.logs,
                self.log_filters,
                &query,
                self.log_show_context,
            );
            ui.set_clipboard_text(&cstring(report));
        }
        hover_help(
            ui,
            "Copies the currently visible lines to the clipboard for a support report.",
        );

        let new_generation = shared.log_generation != self.last_log_generation;
        self.last_log_generation = shared.log_generation;
        let id = cstring("recent_log_lines");
        let child = ui.child_horizontal(&id, 0.0, 0.0, true);
        if child.is_visible() {
            // Read the previous frame's scroll position before adding lines.
            let at_bottom = ui.is_scrolled_to_bottom();
            if visible_count == 0 {
                ui.text_colored(
                    MUTED,
                    &cstring("No messages match the selected levels and filter."),
                );
            }
            for line in &shared.logs {
                if !log_line_visible(line, self.log_filters, &query) {
                    continue;
                }
                ui.text_colored(log_color(line.level), &cstring(line.level.label()));
                ui.same_line();
                if self.log_show_context && (!line.timestamp.is_empty() || !line.source.is_empty())
                {
                    ui.text_colored(MUTED, &cstring(log_context(line)));
                    ui.same_line();
                }
                ui.text_colored(log_message_color(line.level), &cstring(&line.text));
            }
            if new_generation && self.log_auto_follow && at_bottom {
                ui.scroll_to_bottom();
            }
        }
    }
}

/// Whether a log line passes the level filters and the free-text query.
fn log_line_visible(line: &LogLine, filters: LogFilters, query_lower: &str) -> bool {
    filters.accepts(line.level)
        && (query_lower.is_empty()
            || contains_ignore_ascii_case(&line.text, query_lower)
            || contains_ignore_ascii_case(&line.source, query_lower)
            || contains_ignore_ascii_case(&line.timestamp, query_lower))
}

/// ASCII-case-insensitive substring search without allocating a lowercase copy
/// of every line on every frame.
fn contains_ignore_ascii_case(haystack: &str, needle_lower: &str) -> bool {
    let needle = needle_lower.as_bytes();
    if needle.is_empty() {
        return true;
    }
    haystack.as_bytes().windows(needle.len()).any(|window| {
        window
            .iter()
            .zip(needle)
            .all(|(byte, lower)| byte.to_ascii_lowercase() == *lower)
    })
}

/// Build the clipboard text for the currently visible log lines.
fn collect_visible_log(
    lines: &[LogLine],
    filters: LogFilters,
    query_lower: &str,
    show_context: bool,
) -> String {
    let mut report = String::new();
    for line in lines {
        if !log_line_visible(line, filters, query_lower) {
            continue;
        }
        if show_context {
            let context = log_context(line);
            if !context.is_empty() {
                report.push_str(&context);
                report.push_str("  ");
            }
        }
        report.push_str(line.level.label().trim_end());
        report.push(' ');
        report.push_str(&line.text);
        report.push('\n');
    }
    report
}

impl LogFilters {
    const fn all() -> Self {
        Self {
            trace: true,
            debug: true,
            info: true,
            warning: true,
            error: true,
        }
    }

    const fn important() -> Self {
        Self {
            trace: false,
            debug: false,
            info: false,
            warning: true,
            error: true,
        }
    }

    fn accepts(self, level: LogLevel) -> bool {
        match level {
            LogLevel::Trace => self.trace,
            LogLevel::Debug => self.debug,
            LogLevel::Info => self.info,
            LogLevel::Warning => self.warning,
            LogLevel::Error => self.error,
        }
    }
}

impl LogLevel {
    fn label(self) -> &'static str {
        match self {
            Self::Trace => "TRACE",
            Self::Debug => "DEBUG",
            Self::Info => "INFO ",
            Self::Warning => "WARN ",
            Self::Error => "ERROR",
        }
    }
}

pub(crate) fn deferred_init() {
    if READY.swap(true, Ordering::AcqRel) {
        return;
    }
    if !engine_fixes::has_dashboard_api() {
        log::warn!("[DASHBOARD] Core dashboard API unavailable; helper remains passive");
        READY.store(false, Ordering::Release);
        return;
    }

    // xNVSE dispatches DeferredInit from the game's main loop, on the thread
    // that created the game window and therefore runs its WndProc and every
    // `IDirect3DDevice9::Reset`. That thread owns the dashboard runtime.
    OWNER_THREAD.store(get_current_thread_id(), Ordering::Release);
    hooks::set_handlers(HookHandlers {
        window_message: handle_window_message,
        before_reset: before_device_reset,
        after_reset: after_device_reset,
    });

    let shared = Arc::new(RwLock::new(SharedData::default()));
    let sampling = Arc::new(SamplingControl::default());
    let _ = SHARED.set(shared.clone());
    let _ = SAMPLING.set(sampling.clone());
    if let Err(error) = thread::Builder::new()
        .name("psycho-dashboard".to_owned())
        .spawn(move || sampling_worker(shared, sampling))
    {
        log::warn!("[DASHBOARD] Sampling worker unavailable: {error}");
    }
    with_runtime(|_| ());
    log::info!("[DASHBOARD] Ready; press F10 or run PsychoInfo");
}

pub(crate) fn request_open() -> bool {
    if !READY.load(Ordering::Acquire) {
        return false;
    }
    OPEN_REQUESTED.store(true, Ordering::Release);
    true
}

/// Run `f` on the dashboard runtime from its owner thread.
///
/// Returns `None` on any other thread, or while the runtime is already
/// borrowed further up the same stack. xNVSE also reports loading-screen
/// frames from the game's LoadingMenu thread; those must never build a second
/// runtime or touch the process-global Dear ImGui state.
fn with_runtime<R>(f: impl FnOnce(&mut DashboardRuntime) -> R) -> Option<R> {
    if OWNER_THREAD.load(Ordering::Acquire) != get_current_thread_id() {
        return None;
    }
    RUNTIME.with(|runtime| {
        let mut runtime = runtime.try_borrow_mut().ok()?;
        Some(f(&mut runtime))
    })
}

pub(crate) fn on_frame_present() {
    if !READY.load(Ordering::Acquire) {
        return;
    }
    if hooks::window_proc_installed()
        && !OPEN.load(Ordering::Acquire)
        && !OPEN_REQUESTED.load(Ordering::Acquire)
    {
        return;
    }
    if OWNER_THREAD.load(Ordering::Acquire) != get_current_thread_id() {
        return;
    }
    let Some(handles) = game_render_handles() else {
        return;
    };
    if !hooks::ensure_window_proc(handles.input_hwnd) {
        return;
    }
    with_runtime(|runtime| runtime.render_present(handles));
}

fn before_device_reset(device: *mut c_void) {
    with_runtime(|runtime| {
        if runtime.imgui_device == device as usize
            && let Some(imgui) = runtime.imgui.as_mut()
        {
            imgui.invalidate_device_objects();
            runtime.needs_device_objects = true;
        }
    });
}

fn after_device_reset(device: *mut c_void, succeeded: bool) {
    if !succeeded {
        return;
    }
    with_runtime(|runtime| {
        if runtime.imgui_device == device as usize {
            runtime.needs_device_objects = true;
            if runtime.page == Page::Overview {
                runtime.texture_refresh_requested = true;
            }
        }
    });
}

fn handle_window_message(
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> Option<isize> {
    if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN) && wparam == DASHBOARD_KEY {
        // Ignore keyboard auto-repeat so holding F10 does not flicker the
        // dashboard open and closed. Bit 30 of lParam is the prior-key-state
        // flag: set on a repeat, clear on the first press.
        if (lparam as usize) & (1 << 30) == 0 {
            with_runtime(|runtime| {
                let open = !runtime.open;
                runtime.set_open(open);
            });
        }
        return Some(0);
    }

    with_runtime(|runtime| {
        if !runtime.open {
            return None;
        }
        if (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN) && wparam == VK_ESCAPE {
            // While a text field is active, Esc must cancel the edit instead
            // of closing the whole dashboard and losing the draft.
            let editing_text = runtime.imgui.is_some() && psycho_imgui::want_text_input();
            if !editing_text {
                runtime.set_open(false);
                return Some(0);
            }
        }
        if runtime.imgui.is_some() {
            let handled = unsafe { psycho_imgui::wndproc(hwnd, msg, wparam, lparam) };
            if handled != 0 || is_input_message(msg) {
                return Some(1);
            }
        } else if is_input_message(msg) {
            return Some(1);
        }
        None
    })
    .flatten()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct GameRenderHandles {
    device: *mut c_void,
    render_hwnd: *mut c_void,
    input_hwnd: *mut c_void,
}

impl GameRenderHandles {
    fn from_raw(
        device: *mut c_void,
        render_hwnd: *mut c_void,
        input_hwnd: *mut c_void,
    ) -> Option<Self> {
        (!device.is_null() && !render_hwnd.is_null() && !input_hwnd.is_null()).then_some(Self {
            device,
            render_hwnd,
            input_hwnd,
        })
    }

    fn windows_are_aliased(self) -> bool {
        self.render_hwnd == self.input_hwnd
    }
}

fn game_render_handles() -> Option<GameRenderHandles> {
    unsafe {
        let renderer = (NIDX9_RENDERER_SINGLETON_PTR as *const *mut c_void).read();
        if renderer.is_null() {
            return None;
        }
        let device =
            ((renderer as usize + NIDX9_RENDERER_DEVICE_OFFSET) as *const *mut c_void).read();
        let render_hwnd = (RENDERER_CHILD_HWND_PTR as *const *mut c_void).read();
        let input_hwnd = (TOP_LEVEL_HWND_PTR as *const *mut c_void).read();

        // Exclusive fullscreen aliases the renderer slot to the top-level
        // window. Windowed mode instead stores a WS_CHILD render target in the
        // renderer slot while keyboard/focus messages remain owned by the
        // top-level HWND. Keep both identities so neither mode accidentally
        // applies the other's input contract.
        GameRenderHandles::from_raw(device, render_hwnd, input_hwnd)
    }
}

fn sampling_worker(shared: Arc<RwLock<SharedData>>, control: Arc<SamplingControl>) {
    let mut log_reader = LogTailReader::default();
    loop {
        let request = control.wait_for_request();
        if request.refresh_vas {
            let _ = engine_fixes::request_dashboard_refresh(engine_fixes::DASHBOARD_REFRESH_VAS);
        }
        let core = engine_fixes::query_dashboard();
        let logs = request.logs.then(|| log_reader.refresh());
        {
            let mut output = shared.write();
            if core.is_some() {
                output.core = core;
                output.core_misses = 0;
            } else {
                output.core_misses = output.core_misses.saturating_add(1);
                if output.core_misses >= 3 {
                    output.core = None;
                }
            }
            if let Some(logs) = logs {
                match logs {
                    Ok(refresh) => {
                        let changed = refresh.reset || !refresh.lines.is_empty();
                        if refresh.reset {
                            output.logs.clear();
                        }
                        output.logs.extend(refresh.lines);
                        if output.logs.len() > MAX_LOG_LINES {
                            let excess = output.logs.len() - MAX_LOG_LINES;
                            output.logs.drain(..excess);
                        }
                        if changed {
                            output.log_generation = output.log_generation.wrapping_add(1);
                        }
                        output.log_error = None;
                    }
                    Err(error) => {
                        output.log_error = Some(format!("Log tail unavailable: {error:#}"));
                    }
                }
            }
        }
        control.complete_and_wait(request);
    }
}

impl LogTailReader {
    fn refresh(&mut self) -> anyhow::Result<LogRefresh> {
        let mut file = File::open(LOG_PATH)?;
        let length = file.metadata()?.len();
        let reset = !self.initialized
            || length < self.offset
            || length.saturating_sub(self.offset) > LOG_TAIL_BYTES;
        let start = if reset {
            length.saturating_sub(LOG_TAIL_BYTES)
        } else {
            self.offset
        };

        if reset {
            self.pending.clear();
        }
        file.seek(SeekFrom::Start(start))?;
        let read_limit = (length - start).min(LOG_TAIL_BYTES);
        let mut bytes = Vec::with_capacity(read_limit as usize);
        file.take(read_limit).read_to_end(&mut bytes)?;
        self.offset = start.saturating_add(bytes.len() as u64);
        self.initialized = true;

        let mut lines = self.ingest(&bytes, reset && start != 0);
        if lines.len() > MAX_LOG_LINES {
            lines.drain(..lines.len() - MAX_LOG_LINES);
        }
        Ok(LogRefresh { reset, lines })
    }

    fn ingest(&mut self, bytes: &[u8], skip_partial_prefix: bool) -> Vec<LogLine> {
        let bytes = if skip_partial_prefix {
            bytes
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(&[][..], |index| &bytes[index + 1..])
        } else {
            bytes
        };

        self.pending.extend_from_slice(bytes);
        let Some(complete_len) = self
            .pending
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map(|index| index + 1)
        else {
            return Vec::new();
        };

        let remainder = self.pending.split_off(complete_len);
        let complete = std::mem::replace(&mut self.pending, remainder);
        String::from_utf8_lossy(&complete)
            .lines()
            .map(parse_log_line)
            .collect()
    }
}

fn parse_log_line(line: &str) -> LogLine {
    let Some((timestamp, after_timestamp)) = line.split_once(' ') else {
        return fallback_log_line(line);
    };
    let after_timestamp = after_timestamp.trim_start();
    let Some(level_end) = after_timestamp.find(char::is_whitespace) else {
        return fallback_log_line(line);
    };
    let Some(level) = parse_log_level(&after_timestamp[..level_end]) else {
        return fallback_log_line(line);
    };

    let mut message = after_timestamp[level_end..].trim_start();
    let mut source = String::new();
    if let Some(module_path) = message.strip_prefix('[')
        && let Some(module_end) = module_path.find(']')
    {
        source = compact_log_source(&module_path[..module_end]);
        message = module_path[module_end + 1..].trim_start();
    }

    LogLine {
        level,
        timestamp: compact_log_timestamp(timestamp),
        source,
        text: truncate_chars(message, MAX_LOG_LINE_CHARS),
    }
}

fn parse_log_level(level: &str) -> Option<LogLevel> {
    match level {
        "TRACE" => Some(LogLevel::Trace),
        "DEBUG" => Some(LogLevel::Debug),
        "INFO" => Some(LogLevel::Info),
        "WARN" | "WARNING" => Some(LogLevel::Warning),
        "ERROR" => Some(LogLevel::Error),
        _ => None,
    }
}

fn compact_log_timestamp(timestamp: &str) -> String {
    let time = timestamp
        .split_once('T')
        .map_or(timestamp, |(_, time)| time)
        .trim_end_matches('Z');
    time.split_once('.')
        .map_or(time, |(time, _)| time)
        .to_owned()
}

fn compact_log_source(source: &str) -> String {
    source.rsplit("::").next().unwrap_or(source).to_owned()
}

fn fallback_log_line(line: &str) -> LogLine {
    let level = if line.contains("[ERROR]") || line.contains(" error:") {
        LogLevel::Error
    } else if line.contains("[WARN]") || line.contains(" warning:") {
        LogLevel::Warning
    } else if line.contains("[TRACE]") {
        LogLevel::Trace
    } else if line.contains("[DEBUG]") {
        LogLevel::Debug
    } else {
        LogLevel::Info
    };
    LogLine {
        level,
        timestamp: String::new(),
        source: String::new(),
        text: truncate_chars(line, MAX_LOG_LINE_CHARS),
    }
}

fn truncate_chars(text: &str, max: usize) -> String {
    let mut chars = text.chars();
    let mut output: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() {
        output.push_str(" ...");
    }
    output
}

/// Shared header for a Runtime dashboard board.
fn board_heading(ui: &mut Ui<'_>, title: &str, subtitle: &str) {
    section(ui, title);
    ui.text_colored(MUTED, &cstring(subtitle));
    ui.spacing();
}

/// Width of one of the three equal cards in a board row.
fn board_card_widths(ui: &Ui<'_>) -> f32 {
    card_width(ui, 3, 150.0)
}

/// Save, form and task safety board.
fn draw_safety_board(ui: &mut Ui<'_>, core: &engine_fixes::DashboardSnapshot) {
    board_heading(
        ui,
        "Save, form and task safety",
        "Protections that keep saves, forms and background tasks inside proven lifetimes.",
    );
    let width = board_card_widths(ui);
    let commits = core.save_commits.to_string();
    let aborts = core.save_aborts.to_string();
    let rejections = core.save_rejections.to_string();
    metric_card(
        ui,
        "safety_saves_card",
        "SAVES COMMITTED",
        &commits,
        GOOD,
        format!("{} attempted", core.save_attempts),
        width,
        "Save attempts that reached a durable final file. A commit means the completed temporary save safely replaced the previous save.",
    );
    ui.same_line();
    metric_card(
        ui,
        "safety_aborts_card",
        "SAVE ABORTS",
        &aborts,
        alert_color(core.save_aborts),
        "Stopped before an unsafe write",
        width,
        "Save attempts stopped because writing, flushing, closing, backup rotation, or final replacement could not complete safely.",
    );
    ui.same_line();
    metric_card(
        ui,
        "safety_rejects_card",
        "REJECTED DATA",
        &rejections,
        activity_color(core.save_rejections),
        "Unsafe save/load records skipped",
        width,
        "Malformed or unavailable changed records skipped through the game's supported rejection path instead of being trusted.",
    );

    ui.spacing();
    let encounter_zone_rejections = core
        .encounter_zone_load_rejections
        .saturating_add(core.encounter_zone_access_rejections);
    draw_value_help(
        ui,
        "Encounter-zone rejects",
        format!(
            "{} runtime · {} load",
            core.encounter_zone_access_rejections, core.encounter_zone_load_rejections
        ),
        activity_color(encounter_zone_rejections),
        "Invalid zone-form results stopped before RTTI or a consumer dereference. Runtime counts can include more than one native fallback level for one owner.",
    );
    draw_value_help(
        ui,
        "Encounter-zone source repairs",
        core.encounter_zone_repairs,
        activity_color(core.encounter_zone_repairs),
        "Exact corrupt reference, cell, or worldspace sources removed or cleared before Psycho re-ran the native fallback order.",
    );
    draw_value_help(
        ui,
        "Cell render forced cleanups",
        core.cell_render_forced_cleanups,
        ACCENT,
        "False-predicate retirements that would have skipped render-list removal. Psycho sent each one through the executable's canonical native remover.",
    );
    draw_value_help(
        ui,
        "Cell render ownership losses",
        core.cell_render_patch_ownership_losses,
        alert_color(core.cell_render_patch_ownership_losses),
        "Active dispatch blocks replaced after startup, meaning another writer removed this protection.",
    );
    draw_value_help(
        ui,
        "Task dispatches",
        core.task_dispatches,
        ACCENT,
        "Background game tasks checked at the audited dispatch boundary before their virtual work begins.",
    );
    draw_value_help(
        ui,
        "Rejected unsafe tasks",
        core.task_rejections,
        activity_color(core.task_rejections),
        "Tasks already known to be dead or invalid that Psycho stopped before another callback could run.",
    );
    draw_value_help(
        ui,
        "Release guards / tombstones",
        format!("{} / {}", core.task_release_guards, core.task_tombstones),
        TEXT,
        "Release guards stop an unsafe final release. Tombstones are compact records of already-dead tasks used to reject later stale references.",
    );
}

/// Streaming and distant-world board.
fn draw_streaming_board(ui: &mut Ui<'_>, core: &engine_fixes::DashboardSnapshot) {
    board_heading(
        ui,
        "Streaming activity",
        "Background loading, distant-world ownership and safe handoff work.",
    );
    let width = board_card_widths(ui);
    let workers = core.io_workers.to_string();
    let cells = core.lod_current_cells.to_string();
    let stale = core.lod_stale_retirements_prevented.to_string();
    metric_card(
        ui,
        "stream_workers_card",
        "IO WORKERS",
        &workers,
        ACCENT,
        "primary + supplemental",
        width,
        "The native game loading workers Psycho configured. The bounded layout uses one primary worker and one supplemental worker.",
    );
    ui.same_line();
    metric_card(
        ui,
        "stream_cells_card",
        "TRACKED CELLS",
        &cells,
        TEXT,
        format!("{} references", core.lod_current_references),
        width,
        "Current distant-world cells whose ownership Psycho is tracking for safe handoff and retirement.",
    );
    ui.same_line();
    metric_card(
        ui,
        "stream_stale_card",
        "STALE RETIREMENTS PREVENTED",
        &stale,
        GOOD,
        "kept alive safely",
        width,
        "Distant resources kept alive because an old lifetime counter no longer matched their current ownership.",
    );

    ui.spacing();
    draw_value_help(
        ui,
        "IO scheduler",
        "primary-first · one supplemental task",
        TEXT,
        "The supplemental worker is admitted only while the primary is active, runs below normal priority, and returns to wait after one task.",
    );
    draw_value_help(
        ui,
        "IO fallbacks",
        core.io_fallbacks,
        activity_color(core.io_fallbacks),
        "Times parallel loading could not satisfy its proven safety contract and used the compatible fallback path instead.",
    );
    draw_value_help(
        ui,
        "LOD demands",
        format!(
            "{} early · {} retained",
            core.lod_early_demands, core.lod_retained_demands
        ),
        MUTED,
        "Distant terrain, tree and object requests. This is recorded only while the LOD streaming trace is enabled in Diagnostics.",
    );
}

/// Occlusion-plane board for the Runtime dashboard.
///
/// Every value comes from the sampled dashboard snapshot, so this renders a
/// handful of strings per open frame and never touches the engine or blocks the
/// event thread.
fn draw_occlusion_board(ui: &mut Ui<'_>, core: &engine_fixes::DashboardSnapshot) {
    board_heading(
        ui,
        "Occlusion planes",
        "Runtime-built rectangles that let the engine skip scenery hidden behind solid geometry.",
    );
    let configured = core.occlusion_configured != 0;
    let ready = core.occlusion_ready != 0;
    let cell = match core.occlusion_cell_kind {
        1 => format!("Interior 0x{:08X}", core.occlusion_cell_form_id),
        2 => format!(
            "Exterior ({}, {})",
            core.occlusion_cell_x, core.occlusion_cell_y
        ),
        _ => "No cell measured yet".to_owned(),
    };
    let (state, state_color, state_detail) = if !configured {
        ("Disabled", MUTED, "Turned off in Configuration".to_owned())
    } else if ready {
        ("Active", GOOD, cell)
    } else {
        ("Starting", WARN, "Waiting for the game to load".to_owned())
    };

    let tracked = core.occlusion_tracked_planes;
    let active = core.occlusion_active_planes;
    let cached = core.occlusion_cached_cells;
    let active_value = active.to_string();
    let cached_value = cached.to_string();
    let active_detail = if tracked == 0 {
        "No rectangles placed".to_owned()
    } else {
        format!("of {tracked} placed")
    };

    // Hero row: the three facts most users come for, mirroring the Overview
    // page's cards.
    let width = board_card_widths(ui);
    metric_card(
        ui,
        "occlusion_state_card",
        "STATUS",
        state,
        state_color,
        state_detail,
        width,
        "Whether runtime occluders are on. Psycho rebuilds them automatically as you move between cells.",
    );
    ui.same_line();
    metric_card(
        ui,
        "occlusion_active_card",
        "IN VIEW NOW",
        &active_value,
        if active > 0 { GOOD } else { ACCENT },
        active_detail,
        width,
        "Rectangles the engine admits for the sampled camera view. Counts refresh periodically during cell measurement and settling too. Facing-away or off-screen rectangles are not admitted.",
    );
    ui.same_line();
    metric_card(
        ui,
        "occlusion_cache_card",
        "CELLS CACHED",
        &cached_value,
        TEXT,
        "Loaded cell records",
        width,
        "World rectangles retained for loaded cells. Neighbor reuse requires matching live sources. Only reusable local mesh analysis is saved to disk.",
    );

    if !ready {
        return;
    }

    // Occupancy bar: what fraction of the placed set the current camera tests.
    ui.spacing();
    let occupancy = if tracked == 0 {
        0.0
    } else {
        (active as f64 / tracked as f64).clamp(0.0, 1.0) as f32
    };
    ui.label_value(
        &cstring("Facing the camera"),
        &cstring(if tracked == 0 {
            "No rectangles placed yet".to_owned()
        } else {
            format!("{active} of {tracked} rectangles")
        }),
        if active > 0 { GOOD } else { MUTED },
    );
    hover_help(
        ui,
        "How many of the placed rectangles the engine admits for the current camera. A rectangle only culls while it faces the camera, so the rest stay idle.",
    );
    let overlay = cstring(format!("{active} / {tracked}"));
    ui.progress_bar(
        occupancy,
        ui.content_region_available_width(),
        0.0,
        &overlay,
    );
    hover_help(
        ui,
        "Admitted rectangles over placed rectangles. A lower ratio is normal: it only counts what the current view can use.",
    );

    ui.spacing();
    ui.separator_text(&cstring("Last rebuild"));
    if core.occlusion_generation_running != 0 {
        draw_value_help(
            ui,
            "Status",
            "Measuring this cell's geometry…",
            WARN,
            "Psycho spreads mesh capture and analysis across frames. Native calls and individual faces can exceed the soft budget. Rectangles appear after generation finishes.",
        );
    } else if core.occlusion_rebuilds == 0 {
        draw_value_help(
            ui,
            "Status",
            "Waiting for the first cell",
            MUTED,
            "The first rebuild happens once the game has loaded a cell with static geometry.",
        );
    } else {
        if core.occlusion_last_from_cache != 0 {
            draw_value_help(
                ui,
                "Source",
                "Reused mesh analysis",
                GOOD,
                "Live mesh inputs matched cached local analysis for part of this rebuild. World placement and source eligibility were checked again.",
            );
        } else {
            draw_value_help(
                ui,
                "Source",
                "Freshly measured",
                ACCENT,
                "This cell's rectangles were derived from its live static meshes.",
            );
        }
        draw_value_help(
            ui,
            "Rectangles",
            format!(
                "{} kept of {} candidates",
                core.occlusion_last_selected, core.occlusion_last_candidates
            ),
            ACCENT,
            "Candidate rectangles the geometry produced, and how many survived the safety checks and the per-cell budget.",
        );
        draw_value_help(
            ui,
            "Changes",
            format!(
                "{} created · {} removed",
                core.occlusion_last_created, core.occlusion_last_removed
            ),
            TEXT,
            "Native rectangles added and removed during the last rebuild.",
        );
        draw_value_help(
            ui,
            "Time",
            format!("{} ms", core.occlusion_last_generation_ms),
            MUTED,
            "Generation work summed across slices, including lock acquisition, capture, analysis and completion. The frame-work warning includes native publication and checkpoint preparation. Cache file writes run in the background.",
        );
    }

    ui.spacing();
    ui.separator_text(&cstring("This session"));
    draw_value_help(
        ui,
        "Rebuilds",
        format!(
            "{} total · {} reused analysis",
            core.occlusion_rebuilds, core.occlusion_cache_hits
        ),
        ACCENT,
        "Completed cell rebuilds and how many reused at least one content-matched local face analysis.",
    );
    draw_value_help(
        ui,
        "Rectangles created / removed",
        format!(
            "{} / {}",
            core.occlusion_planes_created, core.occlusion_planes_removed
        ),
        TEXT,
        "Total native occlusion rectangles created and removed this session.",
    );
    draw_value_help(
        ui,
        "Per-cell budget",
        format!(
            "up to {} rectangles · grid radius {}",
            core.occlusion_max_per_cell, core.occlusion_grid_radius,
        ),
        MUTED,
        "The most rectangles Psycho keeps for the area. A larger grid radius also reuses cached rectangles from the loaded neighbouring cells.",
    );
}

fn draw_configuration(ui: &mut Ui<'_>, editor: &mut ConfigEditor, pending_reload: &mut bool) {
    page_heading(
        ui,
        "Configuration",
        "Edit settings for the next launch. Nothing here changes the current session.",
    );
    notice_card(
        ui,
        "restart_configuration_notice",
        "Saving updates the TOML file for the next full game launch. The current session keeps its startup settings.",
        WARN,
    );
    ui.text_colored(MUTED, &cstring(HOVER_HELP_HINT));
    ui.text_colored(MUTED, &cstring(resolved_config_path(editor)));

    config_actions(ui, editor, pending_reload, "top");

    let config = &mut editor.draft;
    ui.spacing();
    ui.separator_text(&cstring("Memory allocator"));
    ui.text_colored(
        MUTED,
        &cstring("Takes effect only during the next early startup."),
    );
    for (index, label, help) in [
        (
            0,
            "Vanilla allocators",
            "Uses the original game heaps. Diagnostic only; no allocator speed or safety benefit.",
        ),
        (
            1,
            "Scrap heap only",
            "Replaces short-lived allocations but leaves the main object heap vanilla. Lower-risk fallback.",
        ),
        (
            2,
            "Full gheap + scrap heap",
            "Default. Replaces the main and temporary heaps with Psycho's own allocators. Careful with 32-bit address space.",
        ),
        (
            3,
            "mimalloc + scrap heap",
            "Experimental, but worth trying. mimalloc owns the main heap; freed memory stays readable until up to 64 MB of later frees push it out, and returns to Windows only at the game's own cleanup points.",
        ),
    ] {
        if index != 0 {
            ui.same_line();
        }
        if radio_help(ui, label, config.allocator == index, help) {
            config.allocator = index;
        }
    }
    feature_checkbox(
        ui,
        "memory.gheap_periodic_pdd_purge",
        &mut config.gheap_periodic_pdd_purge,
    );

    ui.spacing();
    ui.separator_text(&cstring("Installation paths"));
    checkbox_help(
        ui,
        "Repair Fallout install paths",
        &mut config.install_path_registry_repair,
        "Repairs the 32-bit Bethesda install-path registry values at startup. FalloutNV always uses its own folder.",
    );
    ui.text_colored(
        MUTED,
        &cstring("Leave Fallout 3 empty to repair only FalloutNV."),
    );
    input_text_string(
        ui,
        "Fallout 3 path",
        &mut config.fallout3_install_path,
        "Optional Fallout 3 folder for TTW and tools. Use a Windows-visible path or a path relative to FalloutNV.exe.",
    );

    ui.spacing();
    ui.separator_text(&cstring("Window and input"));
    feature_checkbox(
        ui,
        "engine_fixes.display_borderless_windowed",
        &mut config.display_borderless_windowed,
    );
    feature_checkbox(
        ui,
        "engine_fixes.resolution_fixes",
        &mut config.resolution_fixes,
    );
    feature_checkbox(
        ui,
        "engine_fixes.window_cursor_lock",
        &mut config.window_cursor_lock,
    );
    feature_checkbox(
        ui,
        "engine_fixes.input_system_key_passthrough",
        &mut config.input_system_key_passthrough,
    );

    ui.spacing();
    ui.separator_text(&cstring("Engine fixes"));
    ui.text_colored(
        MUTED,
        &cstring("These prevent known crashes. Leave them on unless testing a conflict."),
    );
    ui.spacing();
    ui.separator_text(c"Display and saves");
    feature_checkbox(
        ui,
        "engine_fixes.display_alt_tab",
        &mut config.display_alt_tab,
    );
    feature_checkbox(
        ui,
        "engine_fixes.save_integrity_fix",
        &mut config.save_integrity_fix,
    );
    feature_checkbox(
        ui,
        "engine_fixes.navmesh_low_pointer_guard",
        &mut config.navmesh_low_pointer_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.entrydata_invalid_form_guard",
        &mut config.entrydata_invalid_form_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.inventory_list_save_guard",
        &mut config.inventory_list_save_guard,
    );
    ui.spacing();
    ui.separator_text(c"Actors and world");
    feature_checkbox(
        ui,
        "engine_fixes.actor_container_retirement_guard",
        &mut config.actor_container_retirement_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.inventory_reset_guard",
        &mut config.inventory_reset_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.animation_sequence_idtag_retirement_guard",
        &mut config.animation_sequence_idtag_retirement_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.extraownership_invalid_owner_guard",
        &mut config.extraownership_invalid_owner_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.encounter_zone_invalid_form_guard",
        &mut config.encounter_zone_invalid_form_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.patrol_owner_form_id_guard",
        &mut config.patrol_owner_form_id_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.cell_render_reference_retirement_fix",
        &mut config.cell_render_reference_retirement_fix,
    );
    feature_checkbox(
        ui,
        "engine_fixes.sound_list_retirement_guard",
        &mut config.sound_list_retirement_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.linked_ref_children_stale_list_guard",
        &mut config.linked_ref_children_stale_list_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.linked_ref_target_base_form_guard",
        &mut config.linked_ref_target_base_form_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.fade_linked_owner_guard",
        &mut config.fade_linked_owner_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.scene_reference_owner_guard",
        &mut config.scene_reference_owner_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.occlusion_link_guard",
        &mut config.occlusion_link_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.list_cleanup_guard",
        &mut config.list_cleanup_guard,
    );
    ui.spacing();
    ui.separator_text(c"Physics");
    feature_checkbox(
        ui,
        "engine_fixes.ragdoll_null_bone_guard",
        &mut config.ragdoll_null_bone_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.ragdoll_detached_phantom_guard",
        &mut config.ragdoll_detached_phantom_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.havok_add_entity_batch_null_guard",
        &mut config.havok_add_entity_batch_null_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.havok_pending_add_null_guard",
        &mut config.havok_pending_add_null_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.havok_narrowphase_invalid_pair_guard",
        &mut config.havok_narrowphase_invalid_pair_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.havok_post_add_null_entity_guard",
        &mut config.havok_post_add_null_entity_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.havok_remove_agent_null_reread_guard",
        &mut config.havok_remove_agent_null_reread_guard,
    );
    ui.spacing();
    ui.separator_text(c"Memory and tasks");
    feature_checkbox(
        ui,
        "engine_fixes.memset_null_dst_guard",
        &mut config.memset_null_dst_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.lowprocess_generic_locations_fix",
        &mut config.lowprocess_generic_locations_fix,
    );
    feature_checkbox(
        ui,
        "engine_fixes.model_postprocess_serialization_fix",
        &mut config.model_postprocess_serialization_fix,
    );
    feature_checkbox(
        ui,
        "engine_fixes.model_cache_keys",
        &mut config.model_cache_keys,
    );
    feature_checkbox(
        ui,
        "engine_fixes.queued_task_lifetime_guard",
        &mut config.queued_task_lifetime_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.source_texture_cache_publication_guard",
        &mut config.source_texture_cache_publication_guard,
    );
    feature_checkbox(
        ui,
        "engine_fixes.tile_value_null_slot_guard",
        &mut config.tile_value_null_slot_guard,
    );
    ui.spacing();
    ui.separator_text(c"Audio");
    feature_checkbox(ui, "engine_fixes.radio_fix", &mut config.radio_fix);

    ui.spacing();
    ui.separator_text(&cstring("Loading and distant world"));
    feature_checkbox(ui, "io.parallel_enabled", &mut config.parallel_io);
    feature_checkbox(ui, "lod.enabled", &mut config.lod_enabled);
    feature_checkbox(ui, "lod.prefetch_enabled", &mut config.lod_prefetch_enabled);
    feature_checkbox(
        ui,
        "lod.handoff_fix_enabled",
        &mut config.lod_handoff_fix_enabled,
    );
    feature_checkbox(
        ui,
        "lod.priority_boost_enabled",
        &mut config.lod_priority_boost_enabled,
    );
    feature_checkbox(
        ui,
        "lod.attachment_budget_enabled",
        &mut config.lod_attachment_budget_enabled,
    );
    precise_multiplier(
        ui,
        "Object prefetch",
        "object_prefetch",
        &mut config.object_prefetch_multiplier,
        "How early distant objects load. Higher reduces pop-in and uses more CPU.",
    );
    precise_multiplier(
        ui,
        "Object retention",
        "object_retention",
        &mut config.object_retention_multiplier,
        "How long distant objects stay loaded. Higher reduces reloads and uses more memory.",
    );
    precise_multiplier(
        ui,
        "Tree prefetch",
        "tree_prefetch",
        &mut config.tree_prefetch_multiplier,
        "How early distant trees load. Higher reduces pop-in and uses more CPU.",
    );
    precise_multiplier(
        ui,
        "Tree retention",
        "tree_retention",
        &mut config.tree_retention_multiplier,
        "How long distant trees stay loaded. Higher reduces reloads and uses more memory.",
    );
    precise_multiplier(
        ui,
        "Terrain prefetch",
        "terrain_prefetch",
        &mut config.terrain_prefetch_multiplier,
        "How early distant landscape loads. Higher reduces pop-in and uses more memory.",
    );
    precise_multiplier(
        ui,
        "Terrain retention",
        "terrain_retention",
        &mut config.terrain_retention_multiplier,
        "How long distant landscape stays loaded. Higher reduces reloads and uses more memory.",
    );

    ui.spacing();
    ui.separator_text(&cstring("Performance"));
    feature_checkbox(ui, "performance.rng", &mut config.rng);
    feature_checkbox(ui, "performance.zlib", &mut config.zlib);
    feature_checkbox(
        ui,
        "performance.audio_wav_loading",
        &mut config.audio_wav_loading,
    );
    feature_checkbox(
        ui,
        "performance.audio_voice_updates",
        &mut config.audio_voice_updates,
    );
    feature_checkbox(
        ui,
        "performance.post_load_reconciliation_prepass",
        &mut config.post_load_reconciliation_prepass,
    );
    feature_checkbox(
        ui,
        "performance.on_hit_with_index",
        &mut config.on_hit_with_index,
    );
    feature_checkbox(ui, "performance.mt_rendering", &mut config.mt_rendering);
    feature_checkbox(
        ui,
        "performance.light_property_score_reuse",
        &mut config.light_property_score_reuse,
    );
    feature_checkbox(
        ui,
        "performance.scene_light_sequential_scan",
        &mut config.scene_light_sequential_scan,
    );
    feature_checkbox(
        ui,
        "performance.multibound_frustum_tests",
        &mut config.multibound_frustum_tests,
    );
    feature_checkbox(
        ui,
        "performance.multibound_vertex_setup",
        &mut config.multibound_vertex_setup,
    );
    feature_checkbox(
        ui,
        "performance.multibound_loop_bookkeeping",
        &mut config.multibound_loop_bookkeeping,
    );
    feature_checkbox(
        ui,
        "performance.scene_root_admission",
        &mut config.scene_root_admission,
    );
    feature_checkbox(ui, "performance.render_passes", &mut config.render_passes);
    feature_checkbox(ui, "performance.shader_setup", &mut config.shader_setup);
    feature_checkbox(
        ui,
        "performance.inverse_world_index_setup",
        &mut config.inverse_world_index_setup,
    );
    feature_checkbox(
        ui,
        "performance.lighting_matrix_copies",
        &mut config.lighting_matrix_copies,
    );
    feature_checkbox(
        ui,
        "performance.light_membership_index",
        &mut config.light_membership_index,
    );

    ui.spacing();
    ui.separator_text(&cstring("Occlusion planes"));
    feature_checkbox(
        ui,
        "performance.occlusion_planes",
        &mut config.occlusion_planes,
    );
    precise_count(
        ui,
        "Planes per cell",
        "occlusion_planes_max_per_cell",
        &mut config.occlusion_planes_max_per_cell,
        1,
        256,
        "Shared budget and per-cell cap. Higher rejects more hidden geometry but costs more visibility work.",
    );
    precise_count(
        ui,
        "Neighbor grid radius",
        "occlusion_planes_grid_radius",
        &mut config.occlusion_planes_grid_radius,
        0,
        2,
        "0 uses only the player's cell. 1-2 also reuse cached occluders from nearby loaded cells.",
    );
    input_text_string(
        ui,
        "Plane cache path",
        &mut config.occlusion_planes_cache_path,
        "Where generated planes are cached, relative to the game folder or absolute.",
    );

    ui.spacing();
    ui.separator_text(&cstring("Diagnostics"));
    checkbox_help(
        ui,
        "Detailed debug log",
        &mut config.debug_log,
        "Writes the details support needs for bug reports. Keep on.",
    );
    checkbox_help(
        ui,
        "Occlusion-plane diagnostics",
        &mut config.occlusion_planes_debug_log,
        "Adds verbose occlusion-plane diagnostics. Requires the detailed debug log.",
    );
    checkbox_help(
        ui,
        "Separate Windows console",
        &mut config.console,
        "Opens a separate live log console. Off for normal play.",
    );
    checkbox_help(
        ui,
        "Queued-task trace",
        &mut config.task_lifetime_trace,
        "Records queued-task events. Enable only for crash research.",
    );
    checkbox_help(
        ui,
        "Distant-world trace",
        &mut config.lod_streaming_trace,
        "Records distant-world streaming events. Enable only while troubleshooting distant loading.",
    );

    // Repeat the save/reload controls at the end so they stay reachable after
    // scrolling through the long settings list.
    ui.spacing();
    ui.separator();
    config_actions(ui, editor, pending_reload, "bottom");
}

/// Checkbox for a catalog feature: its label and help come from the catalog
/// shared with the Patches page.
fn feature_checkbox(ui: &mut Ui<'_>, key: &str, value: &mut bool) -> bool {
    let feature = dashboard_catalog::get(key);
    checkbox_help(ui, feature.label, value, feature.help)
}

/// Draw the Save / Reload / Discard controls shared by the top and bottom of
/// the Configuration page.
///
/// Reloading discards the restart draft, so a dirty draft requires a second,
/// explicit confirmation click instead of losing edits on a single press.
/// `anchor` makes the duplicate top and bottom widgets distinct to Dear ImGui.
fn config_actions(
    ui: &mut Ui<'_>,
    editor: &mut ConfigEditor,
    pending_reload: &mut bool,
    anchor: &str,
) {
    let save = cstring(format!("Save for next launch##config_{anchor}"));
    if ui.button_colored(&save, SAVE_BUTTON, SAVE_HOVERED, SAVE_ACTIVE) {
        editor.save();
        *pending_reload = false;
    }
    ui.same_line();
    if *pending_reload {
        let confirm = cstring(format!("Confirm reload (discards edits)##config_{anchor}"));
        if ui.button_colored(&confirm, RELOAD_BUTTON, RELOAD_HOVERED, RELOAD_ACTIVE) {
            editor.reload();
            *pending_reload = false;
        }
        ui.same_line();
        if ui.button(&cstring(format!("Cancel##config_{anchor}"))) {
            *pending_reload = false;
        }
    } else {
        let reload = cstring(format!("Reload from disk##config_{anchor}"));
        if ui.button_colored(&reload, RELOAD_BUTTON, RELOAD_HOVERED, RELOAD_ACTIVE) {
            if editor.is_dirty() {
                *pending_reload = true;
            } else {
                editor.reload();
            }
        }
        if editor.is_dirty() {
            ui.same_line();
            if ui.button(&cstring(format!("Discard changes##config_{anchor}"))) {
                editor.discard();
                *pending_reload = false;
            }
        }
    }
    ui.same_line();
    ui.text_colored(
        if editor.is_dirty() { WARN } else { GOOD },
        &cstring(if editor.is_dirty() {
            "Unsaved changes"
        } else {
            "Saved file matches"
        }),
    );
    if let Some(error) = &editor.error {
        ui.text_colored(ERROR, &cstring(error));
    } else if let Some(notice) = &editor.notice {
        ui.text_colored(GOOD, &cstring(notice));
    }
}

/// Absolute path of the configuration file being edited.
///
/// The editor keeps a path relative to the game working directory; showing the
/// resolved location helps a user find the file outside the game.
fn resolved_config_path(editor: &ConfigEditor) -> String {
    match std::env::current_dir() {
        Ok(directory) => directory.join(&editor.path).display().to_string(),
        Err(_) => editor.path.display().to_string(),
    }
}

fn precise_multiplier(ui: &mut Ui<'_>, label: &str, id: &str, value: &mut f32, help: &str) {
    ui.precise_float(
        &cstring(label),
        &cstring(id),
        value,
        1.0,
        2.0,
        0.01,
        0.1,
        false,
    );
    hover_help(ui, help);
}

fn precise_count(
    ui: &mut Ui<'_>,
    label: &str,
    id: &str,
    value: &mut i32,
    min: i32,
    max: i32,
    help: &str,
) {
    let fast_step = if max.saturating_sub(min) <= 10 { 1 } else { 10 };
    ui.precise_int(&cstring(label), &cstring(id), value, min, max, fast_step);
    hover_help(ui, help);
}

fn log_context(line: &LogLine) -> String {
    match (line.timestamp.is_empty(), line.source.is_empty()) {
        (false, false) => format!("{}  {}", line.timestamp, line.source),
        (false, true) => line.timestamp.clone(),
        (true, false) => line.source.clone(),
        (true, true) => String::new(),
    }
}

fn take_driver_refresh(page: Page, requested: &mut bool) -> bool {
    if page != Page::Overview || !*requested {
        return false;
    }
    *requested = false;
    true
}

fn log_color(level: LogLevel) -> [f32; 4] {
    match level {
        LogLevel::Error => ERROR,
        LogLevel::Warning => WARN,
        LogLevel::Info => MUTED,
        LogLevel::Debug | LogLevel::Trace => FAINT,
    }
}

fn log_message_color(level: LogLevel) -> [f32; 4] {
    match level {
        LogLevel::Error => [0.96, 0.78, 0.76, 1.0],
        LogLevel::Warning => [0.95, 0.86, 0.75, 1.0],
        LogLevel::Info => TEXT,
        LogLevel::Debug => MUTED,
        LogLevel::Trace => FAINT,
    }
}

fn is_input_message(msg: u32) -> bool {
    matches!(
        msg,
        WM_KEYDOWN
            | WM_SYSKEYDOWN
            | WM_KEYUP
            | WM_SYSKEYUP
            | WM_CHAR
            | WM_MOUSEMOVE
            | WM_LBUTTONDOWN
            | WM_LBUTTONUP
            | WM_RBUTTONDOWN
            | WM_RBUTTONUP
            | WM_MBUTTONDOWN
            | WM_MBUTTONUP
            | WM_MOUSEWHEEL
            | WM_MOUSEHWHEEL
    )
}

#[cfg(test)]
mod tests {
    use core::ffi::c_void;

    use super::{
        ConfigEditor, CoreLink, GameRenderHandles, LogFilters, LogLevel, LogLine, LogTailReader,
        MemoryHealth, Page, SamplingState, bytes, contains_ignore_ascii_case, draw_configuration,
        log_line_visible, parse_log_line, take_driver_refresh,
    };
    use crate::engine_fixes::{
        DASHBOARD_FLAG_CORE_READY, DASHBOARD_FLAG_VAS_VALID, DashboardSnapshot,
    };

    #[test]
    fn health_uses_contiguous_vas_not_only_total_free() {
        let mut snapshot = DashboardSnapshot {
            flags: DASHBOARD_FLAG_VAS_VALID,
            vas_free_bytes: 900 * 1024 * 1024,
            vas_largest_hole_bytes: 96 * 1024 * 1024,
            ..DashboardSnapshot::default()
        };
        assert_eq!(
            MemoryHealth::from_snapshot(&snapshot),
            MemoryHealth::Critical
        );
        snapshot.vas_largest_hole_bytes = 256 * 1024 * 1024;
        assert_eq!(MemoryHealth::from_snapshot(&snapshot), MemoryHealth::Watch);
        snapshot.vas_largest_hole_bytes = 512 * 1024 * 1024;
        assert_eq!(MemoryHealth::from_snapshot(&snapshot), MemoryHealth::Stable);
    }

    #[test]
    fn windowed_dashboard_retains_distinct_render_and_input_windows() {
        let device = 0x1000usize as *mut c_void;
        let render_hwnd = 0x2000usize as *mut c_void;
        let input_hwnd = 0x3000usize as *mut c_void;
        let handles = GameRenderHandles::from_raw(device, render_hwnd, input_hwnd)
            .expect("all live handles form a usable dashboard target");

        assert_eq!(handles.render_hwnd, render_hwnd);
        assert_eq!(handles.input_hwnd, input_hwnd);
        assert!(!handles.windows_are_aliased());

        let fullscreen = GameRenderHandles::from_raw(device, input_hwnd, input_hwnd)
            .expect("fullscreen aliases both window roles");
        assert!(fullscreen.windows_are_aliased());
        assert!(GameRenderHandles::from_raw(device, render_hwnd, std::ptr::null_mut()).is_none());
    }

    #[test]
    fn configuration_page_names_every_setting_from_the_catalog() {
        let mut editor = ConfigEditor::load_path(std::path::PathBuf::from(
            "psycho-dashboard-test-missing-config.toml",
        ));
        let mut pending = false;
        let text = crate::dashboard_ui::render_text(1280.0, 20_000.0, |ui| {
            draw_configuration(ui, &mut editor, &mut pending)
        });
        assert!(
            !text.contains("Unknown setting"),
            "a checkbox names a missing catalog key"
        );
        for label in [
            "Save file integrity",
            "Multithreaded rendering",
            "Parallel loading",
            "Radio fixes",
        ] {
            assert!(text.contains(label), "{label} missing from Configuration");
        }
    }

    #[test]
    fn log_parser_extracts_readable_context_and_all_levels() {
        let parsed = parse_log_line(
            "2026-07-20T23:40:03.467Z DEBUG [psycho_engine_fixes::mods::heap_replacer::gheap::watchdog] [MEM] Pool status",
        );
        assert_eq!(parsed.level, LogLevel::Debug);
        assert_eq!(parsed.timestamp, "23:40:03");
        assert_eq!(parsed.source, "watchdog");
        assert_eq!(parsed.text, "[MEM] Pool status");

        for (name, expected) in [
            ("TRACE", LogLevel::Trace),
            ("DEBUG", LogLevel::Debug),
            ("INFO", LogLevel::Info),
            ("WARN", LogLevel::Warning),
            ("ERROR", LogLevel::Error),
        ] {
            let parsed = parse_log_line(&format!("2026-07-20T23:40:03Z {name} [module] text"));
            assert_eq!(parsed.level, expected);
        }
    }

    #[test]
    fn log_filters_can_isolate_verbose_and_important_messages() {
        let important = LogFilters::important();
        assert!(important.accepts(LogLevel::Error));
        assert!(important.accepts(LogLevel::Warning));
        assert!(!important.accepts(LogLevel::Info));
        assert!(!important.accepts(LogLevel::Debug));
        assert!(!important.accepts(LogLevel::Trace));

        assert!(LogFilters::all().accepts(LogLevel::Trace));
    }

    #[test]
    fn log_query_matches_text_module_and_timestamp_case_insensitively() {
        let line = LogLine {
            level: LogLevel::Info,
            timestamp: "23:40:03".to_owned(),
            source: "Watchdog".to_owned(),
            text: "[MEM] Pool Status".to_owned(),
        };
        let all = LogFilters::all();
        assert!(log_line_visible(&line, all, "pool"));
        assert!(log_line_visible(&line, all, "watchdog"));
        assert!(log_line_visible(&line, all, "23:40"));
        assert!(!log_line_visible(&line, all, "allocator"));
        // Level filtering still applies alongside the text query.
        assert!(!log_line_visible(&line, LogFilters::important(), "pool"));
        assert!(contains_ignore_ascii_case("Hello World", "o w"));
        assert!(!contains_ignore_ascii_case("Hello World", "xyz"));
    }

    #[test]
    fn core_link_does_not_report_offline_before_the_first_sample() {
        assert_eq!(CoreLink::from_parts(None, false), CoreLink::Connecting);
        assert_eq!(CoreLink::from_parts(None, true), CoreLink::Offline);

        let ready = DashboardSnapshot {
            flags: DASHBOARD_FLAG_CORE_READY,
            ..DashboardSnapshot::default()
        };
        assert_eq!(CoreLink::from_parts(Some(ready), true), CoreLink::Connected);
        assert_eq!(
            CoreLink::from_parts(Some(DashboardSnapshot::default()), true),
            CoreLink::Starting
        );
    }

    #[test]
    fn byte_values_use_the_same_binary_units_as_the_charts() {
        assert_eq!(bytes(0), "0 B");
        assert_eq!(bytes(512), "512 B");
        assert_eq!(bytes(1024), "1.0 KiB");
        assert_eq!(bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(bytes(1024 * 1024 * 1024), "1.0 GiB");
    }

    #[test]
    fn closed_dashboard_has_no_sampling_request() {
        let closed = SamplingState::default();
        assert_eq!(closed.request(), None);

        let telemetry = SamplingState {
            active: true,
            logs: false,
            refresh_vas: false,
            generation: 1,
        }
        .request()
        .expect("open dashboard requests telemetry");
        assert!(!telemetry.logs);

        let logs = SamplingState {
            active: true,
            logs: true,
            refresh_vas: false,
            generation: 2,
        }
        .request()
        .expect("log page requests telemetry");
        assert!(logs.logs);

        let refresh = SamplingState {
            active: true,
            logs: false,
            refresh_vas: true,
            generation: 3,
        }
        .request()
        .expect("manual VAS refresh wakes the sampler");
        assert!(refresh.refresh_vas);
    }

    #[test]
    fn driver_estimate_is_page_and_request_driven() {
        let mut requested = true;
        assert!(!take_driver_refresh(Page::Memory, &mut requested));
        assert!(requested);
        assert!(take_driver_refresh(Page::Overview, &mut requested));
        assert!(!requested);
        assert!(!take_driver_refresh(Page::Overview, &mut requested));
    }

    #[test]
    fn log_tail_parses_only_complete_incremental_lines() {
        let mut reader = LogTailReader::default();
        let first = reader.ingest(b"first\npart", false);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].text, "first");

        let second = reader.ingest(b"ial\nsecond\n", false);
        assert_eq!(second.len(), 2);
        assert_eq!(second[0].text, "partial");
        assert_eq!(second[1].text, "second");

        let tailed = reader.ingest(b"discarded prefix\nkept\n", true);
        assert_eq!(tailed.len(), 1);
        assert_eq!(tailed[0].text, "kept");
    }
}
