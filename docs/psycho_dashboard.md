# Psycho Engine Fixes control deck

## Status and purpose

The companion xNVSE plugin owns an in-game Dear ImGui dashboard for Psycho
Engine Fixes. Press `F10`, or run `PsychoInfo`/`psyinfo`, to open it. The old
multi-line console report remains available only through the core's legacy ABI;
the helper command now opens the dashboard because the game console truncates
and wraps the report too aggressively to be a useful support tool.

The control deck has six pages, reached from a sidebar:

- **Overview** presents memory health, the committed allocator mode, how many
  enabled features are verified live, safety activity, the address-space
  meters and map, and the process values most useful for support.
- **Memory** follows the allocator mode the core actually committed (see
  [Mode-aware memory page](#mode-aware-memory-page)). Every mode shows the
  address-space meters (free, largest opening, committed), the 4 GiB
  occupancy map, the commit breakdown by Win32 memory type, process counters
  and two pressure timelines over the last 120 samples. The VAS timeline
  includes explicit watch and critical pressure bands; the commit timeline uses
  a padded scale because it has no honest universal failure threshold.
- **Patches** shows live evidence for every switchable feature: whether it is
  present in the running game now and how often it did its work (see
  [Feature evidence](#feature-evidence)).
- **Runtime dashboard** is a card-based live view. Its **Occlusion planes**,
  **Save, form and task safety** and **Streaming activity** boards lead with
  three large counters each, then list the supporting values (save/form/task
  exceptions, rare native IO fallbacks, current LOD ownership and the bounded
  native-IO scheduling policy) with the same layout.
- **Configuration** edits the complete supported Psycho TOML surface. Saving is
  explicitly labelled **Save for next launch**; it never changes live core
  state. The save/reload controls are repeated at the top and bottom of the
  page, a dirty draft can be discarded explicitly, and reloading a dirty draft
  requires a second confirming click.
- **Log browser** tails the current Psycho log with independent ERROR, WARN,
  INFO, DEBUG, and TRACE filters, a case-insensitive text filter over the
  message, module, and compact timestamp, and optional auto-follow that only
  scrolls while the reader is already at the newest line. A **Copy visible**
  action puts the currently visible lines on the clipboard. Timestamp and
  module prefixes are hidden by default, with compact context available on
  demand.

The dashboard uses the opt-in "deck" theme and widgets in
`psycho-imgui/src/deck_widgets.cpp`. Its rules:

- warm graphite surfaces with hairline borders, and one accent for data and
  selection, in an ordinal ramp (full, mid, low) that the occupancy map, the
  commit breakdown and the meters share. The host passes its ramp
  (`deck::DeckAccent`) to `use_deck_theme`: the dashboard uses amber
  (`DeckAccent::AMBER`), OMV's graphics workbench uses leaf green;
- green, orange and red only for state, always with a word or a shape (dot
  live, diamond not running, ring off), so state never rests on color alone;
- text in text colors only; no glow, gradient or animation;
- two faces from the vendored ImGui tree, both Apache License 2.0: Droid Sans
  for body text, Roboto Medium for values, titles and small tracked capital
  labels. `psycho_imgui::deck::FONTS` is a `const` over the vendored files,
  so only a host that names it embeds the bytes. The helper and OMV pass it to
  `Dx9Context::use_deck_theme` once, when each creates its ImGui context on
  the render thread after `DeferredInit`. A release must ship the Apache 2.0
  license text with both the helper and OMV.

The widgets are a header with link status and close control, sidebar items,
page and section titles, stat tiles, meters with threshold ticks, a meter
list, segmented bars with in-block shares and a legend, feature rows and the
address-space map. Each is one ImGui item, so hover help works as for stock
widgets, and widgets keep no state between frames. The shared panel,
telemetry chart, vertical splitter and timing timeline follow the theme only
after `use_deck_theme`, through a flag and accent ramp that the context's
destruction resets. Every chart answers a time-series question,
every meter has a stated scale, and scalar counters remain scalar.

### Mode-aware memory page

The core sets one validity flag per data group from the committed mode, and
the helper draws a group only when its flag is set:

| Group | Flag | Modes |
|---|---|---|
| Process counters | `PROCESS_SAMPLE_VALID` | all |
| VAS totals, commit breakdown | `VAS_VALID` | all |
| Occupancy map | `VAS_MAP_VALID` | all, after the first dashboard walk |
| Scrap-heap region capacity | `SCRAP_HEAP` | 1, 2, 3 |
| gheap pools, metadata, block, direct VA, failures | `GHEAP_TIERS` | 2 |
| Block-heap row | `BLOCK_SAMPLE_VALID` | 2, when the block lock was free |

Mode 3 adds no allocator diagnostics; its page says that mimalloc's footprint
is covered by the process and address-space data. Mode 0 says the game's own
heaps run. When the requested mode differs from the committed one, a
**FALLBACK** card names both. Opening the Memory page requests one VAS walk on
the sampling worker so the map is current.

The occupancy map has 128 cells of 32 MiB that tile the 4 GiB space. Each cell
holds the share (0..=255) that is free, reserved, private-committed and
other-committed (mapped or image), from the same `VirtualQuery` walk. The walk
also records its own largest free range, so the map marks exactly the cells of
that opening. Only the dashboard refresh builds the map; every other VAS
caller walks exactly as before and the map adds no cost to them.

### Feature evidence

`psycho-engine-fixes/src/mods/feature_evidence.rs` collects one probe per
config switch. Each area (`heap_replacer`, `engine_fixes`, `perf`) owns its
probe list next to the code it observes, built from the leaf types in
`mods/feature_probe.rs`. A probe reports:

- **configured**: the startup config's switch;
- **live**: what is in the process now: hook-container activation, the
  replacement bytes read back from game code (`OwnedCodePatch::is_applied`, or
  a `CALL rel32` target check for raw call patches), or the module's own
  admission flag;
- **events** (optional): the module's existing cumulative intervention or work
  counter.

Probes run on the helper's sampling worker each 1.5-second sample while the
dashboard is open. They read atomics, hook state and a few bytes of game code;
they never lock, block or write, and startup never calls them. Feature ids are
positions in the probe concatenation. The helper resolves each id to its config
key through ordinal 8 once per session and joins it to
`dashboard_catalog.rs`, which also supplies the Configuration page's labels
and help, so both pages always name a feature the same way. A key the catalog
does not know is still shown under its raw key.

Each feature row shows a green dot and "Live" when present, a green dot and
its hit count when present with recorded work, an orange diamond and "Not
running" when enabled but absent (its install check refused or a feature it
needs is off; the core log says why), and a grey ring and "Off" when disabled.
`install_path_registry_repair` has no probe: it is a one-time registry repair
with no presence in the running process.

The Speed feature **OnHitWith script index** controls
`performance.on_hit_with_index` at the next restart. Its session count is
the number of individual action searches avoided, including partial lists.
The live flag reflects the current code check after engine readiness.
It can recover if a verified implementation returns after a startup warning.
A live row with no increase means no checks have been skipped in that
interval. Hits, new registrations and the last check still run in the game.
See the [engine contract](fnv_location_performance_static_audit.md#onhitwith-action-index).

Three independent [performance switches](fnv_location_performance_static_audit.md#actor-scans-node-visibility-and-vertex-streams)
apply at restart. Disable one to keep another provider's handling of that operation.

| Category | Dashboard label | Performance key | Live requires |
|---|---|---|---|
| Speed | Low-process actor scan | `low_process_actor_scan` | Manager branch and all three loop patches |
| Rendering | Node visibility | `node_visibility` | Both sphere routes, three fade calls and all 14 node slots |
| Rendering | Vertex stream checks | `vertex_stream_validation` | All six validation branches |

An existing `performance.engine_hot_paths` value supplies the default for
each missing key. Explicit choices win. Saving in the dashboard writes
the individual values and removes the old key.

**Path request search** in Speed sets `performance.pathing_search` for the
next restart. Live means that the [native path iterator and comparison code](fnv_location_performance_static_audit.md#pending-path-requests)
match after engine readiness. The engine still handles marked nodes and
all other maps. This setting is independent of parallel IO.

## Contextual help contract

The dashboard must be usable by a player who has not read the TOML comments or
engine research. Overview, Memory, Runtime dashboard, and Configuration
explicitly invite the player to hover settings and technical labels. Hovering waits for
Dear ImGui's normal tooltip delay, then opens a wrapped, width-limited
plain-language explanation. The delay prevents popups from flashing while the
pointer merely crosses the dashboard. Configuration labels use plain-language
names, and crash fixes are grouped by display/saves, actors/world, physics, and
memory/tasks so a player can find the relevant switch quickly.

Every `[engine_fixes]` control exposed by the dashboard has focused hover
documentation that answers three gamer-facing questions: what broken
situation it handles, what the enabled fix does, and whether normal valid
behavior is preserved. Borderless windowed, cursor confinement, and system-key
passthrough have dedicated window/input help; the installation-path repair gate
and Fallout 3 text field explain their restart-only registry contract. The
same explanation is reused on the Configuration page, so saved configuration
and runtime counters do not describe one feature in conflicting language.

All other supported configuration controls also explain their practical
effect and tradeoff, including allocator modes, the experimental cleanup purge,
native IO, LOD, multipliers, performance options, and diagnostics. Memory and
runtime telemetry defines its specialized terms in place. In particular:

- **process commit** is memory Windows has promised to back with RAM or the
  page file, not current physical-RAM use;
- **RSS** is the portion currently resident in physical RAM;
- **VAS** is New Vegas' finite 32-bit virtual address space;
- **largest VAS opening** is the largest single free range and therefore the
  useful constraint for one large texture or model mapping;
- **reserved** address space is set aside without backing storage, while
  **committed** space has backing promised;
- cell pools, pool metadata, block heap, direct VA, and scrap heap explain
  which allocation sizes/lifetimes they serve;
- fallbacks, failures, contentions, tombstones, LOD, and microsecond timings
  explain whether the value is normal activity or support evidence.

Tooltip prose stays concise, ASCII, and gamer-facing. It does not expose raw
addresses, reverse-engineering terminology, or unsupported guarantees.

### Resolution fixes

**Resolution fixes** is a restart-only setting, default on, in Window and input.
Its TOML comment uses imperative wording; its helper tooltip uses a short label
and third-person explanation. Both describe improved Pip-Boy, terminal, and
character creation screen resolution and improved fade coverage at all
resolutions. The existing Save for next launch workflow applies. The helper
preserves independently owned settings and does not change live patch state.
See `resolution_fixes_research_and_plan.md` for native ownership and validation.

### Inventory save guard

**Inventory save guard** is a restart-only engine-fix setting, default on. Its
TOML comments use the existing imperative style; helper hover help uses the
existing short label and third-person explanation. Both explain that broken
inventory saves are rejected, valid inventories are unchanged, and the previous
save is kept. Save file integrity is a required dependency.

Inventory entry guard keeps its independent load filter and legacy behavior
outside the new guard's active main-save scope. Its help states that Inventory
save guard rejects the whole save instead when active. The helper edits the
next-launch configuration and does not activate hooks or load the core. No
exported dashboard structure changes are required for this setting.

## Ownership and startup contract

`psycho-engine-fixes-helper` owns the dashboard, xNVSE command, Win32 input
bridge, DirectInput suppression, and D3D9 overlay lifecycle. The early-loaded
`psycho-engine-fixes` DLL owns all engine fixes, allocator state, and diagnostic
counters. `psycho-imgui` owns the reusable Dear ImGui Win32/DX9 bridge.

`psycho-imgui` exposes a small set of generic operations. Its bridge draws the
delayed hover-help tooltip, wrapped colored text, and the panel card.
A label/value row stays one Dear ImGui item, uses the normal delayed-hover
flags, and draws wrapped text inside its tooltip. The helper owns all product
wording and page structure; the reusable renderer has no Psycho-specific
glossary or navigation data. The dashboard sidebar uses the same bordered child
and separator-text hierarchy as the rest of the interface rather than the
information-card treatment.

The helper never calls `LoadLibrary` for the core and never initializes it. It
uses `GetModuleHandle("psycho_engine_fixes.dll")` and exact named exports only
after xNVSE `DeferredInit`. If Syringe did not load and activate the core at its
pre-CRT barrier, the helper remains passive and the command reports that the
dashboard is unavailable.

The established `NVSEPlugin_Load` sequence is unchanged:

1. publish xNVSE's console pointer;
2. register the message listener;
3. request the helper opcode base;
4. register `PsychoInfo` when that base is available;
5. retain the `PluginContext` backing required by xNVSE.

### Core-only import isolation

The helper is a statically linked consumer of `libpsycho`, but it must not
inherit Win32 imports for features owned only by the early core DLL. An import
is observable startup work even when no Rust call site is reachable: the
Windows loader resolves the helper's complete PE import table before xNVSE can
finish plugin startup.

The first install-path registry implementation violated that boundary by
placing `RegCloseKey`, `RegCreateKeyExW`, `RegOpenKeyExW`,
`RegQueryValueExW`, and `RegSetValueExW` wrappers in the broad `libpsycho`
WinAPI code-generation surface. PE inspection proved that the deployed helper
imported all five even though helper source never calls registry repair. Three
consecutive Proton launches then failed before DeferredInit in BaseObjectSwapper
`ConditionalInput::IsValid +0x88`. The faulting visitor dereferenced an
indeterminate `ConditionalInput::currentWorldspace` value; the `std::variant`
was the dispatch path, not a proven corrupt object. The
crashing helper SHA-256 was
`66e27e3a01b563404341b2c5b4da522d4d90337e02ff0486b30ade00724aa6f0`.

The correction keeps the complete registry feature but isolates its bounded
Win32 wrappers in `libpsycho/src/os/windows/registry.rs`. Those FFI-bearing
functions are inline so only the core consumer instantiates their import
references. The helper's test image is parsed as PE and must contain none of
the five registry imports. Release inspection applies the same assertion to
the shipped helper and verifies that the core still imports all five. The
helper load callback, command, listener, dashboard, configuration editor,
input bridge, and eight-byte TLS section are unchanged in ownership.

The crash traces, phase logs, import table, and failing-then-passing regression
test prove the unintended helper dependency and its removal. They do not prove
the lower-level interaction with BaseObjectSwapper's independent invalid state;
that trigger attribution still requires a corrected load-to-gameplay playtest.
Focused evidence is retained in
`.reports/baseobjectswapper-helper-registry-import-2026-08-10.txt`. The exact
external defect, attribution limits, and mandatory mod-agnostic response are
documented in `docs/nvse_startup_phase_safety.md`.

### xNVSE listener-handle recovery

The helper's two open paths share one lifecycle dependency. `DeferredInit`
validates the core ABI and marks the dashboard ready; `OnFramePresent` finds
the game windows and installs the F10/WndProc bridge. Both messages arrive
through the listener registered in step 2. If that registration is absent,
F10 is never installed and `PsychoInfo` can only report that the dashboard is
unavailable. The command itself may still be present because command
registration occurs later in the same apparently successful load callback.

The vendored xNVSE 6.4.4 source at submodule commit
`694cdde6cbfa5e75afa661df587c73e8f0f6f441` proves a load-order-dependent
registration defect in `libnvse/xnvse/nvse/nvse/PluginManager.cpp`:

- `PluginManager::InstallPlugins` advances its second-pass `index` for every
  query-successful, compatible plugin before calling that plugin's `Load`, but
  appends to `m_plugins` only when `Load` succeeds;
- `GetPluginHandle` returns that gapful `index`;
- `GetNumPlugins` counts only successful plugins plus the plugin currently
  loading; and
- `RegisterListener` rejects a listener handle greater than `GetNumPlugins`.

The original `libnvse` messaging wrapper, introduced in commit `eac8542`,
discarded the `RegisterListener` Boolean. It retained the callback and returned
success even after xNVSE rejected it. This made the helper look loaded while it
received no lifecycle messages. The dashboard added in commit `5a92838` made
that pre-existing wrapper defect visible through both F10 and the command.

The repaired wrapper always honors xNVSE's return value. Registration for the
built-in `NVSE` sender first tries the reported handle. If xNVSE rejects it,
the wrapper tries lower handles until the first success and stores that
corrected handle for later messaging and callback APIs. This is safe without
knowing any installed plugin names or load order: with `N` earlier successful
plugins and `F` earlier `Load` failures, xNVSE reports `N + F + 1`, while the
current plugin's eventual and maximum accepted handle is `N + 1`. Descending
probes therefore reach `N + 1` before any existing plugin handle (`1..=N`) and
stop there. Any number of earlier failed plugins has the same result.

Fallback is deliberately restricted to the built-in `NVSE` sender, which is
guaranteed to exist. A failed registration for a third-party sender can mean
that sender is absent or not loaded yet; probing another handle in that case
would be unsound. Complete rejection now fails the helper load instead of
publishing a dead callback. The recovery does not load or initialize the core,
inspect third-party DLLs, reserve mod-specific names, install hooks, or perform
work after plugin load.

No ImGui context, D3D hook, input hook, file sampler, logger, or worker starts
from `NVSEPlugin_Load`. `DeferredInit` installs helper log forwarding,
validates the optional core ABI, records the dashboard owner thread, and starts
the sampler. The ImGui context and D3D9 Reset hook are created lazily on the
first open request.

### Helper diagnostics

The helper has no log file or consumer thread of its own. At `DeferredInit` it
installs a static `log` forwarder (`psycho-engine-fixes-helper/src/logging.rs`)
that sends each INFO, WARN, and ERROR record through the core export
`PsychoEngineFixes_LogMessage`, so `[HELPER]` and `[DASHBOARD]` lines appear in
`psycho-engine-fixes-latest.log` and in the Log browser. The core applies its
own level filter, truncates targets to 128 bytes and text to 4,096 bytes, and
replaces invalid UTF-8. Records emitted before `DeferredInit` are dropped. If
the core is absent or predates the export, every record is dropped; the missing
core log is then itself the signal that the core never loaded.

Before this forwarding existed, no logger was ever installed in the helper DLL,
so every helper diagnostic was silently discarded. No supplied report contains a
`[DASHBOARD]` line. Each helper log site is bounded: once per lifecycle step,
open/close, or latched failure, never per frame or per window message.

## Render and input contract

The supported executable is Fallout: New Vegas 1.4.0.525 PE32, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
For that executable:

- `NiDX9Renderer::singleton` is at `0x011C73B4`;
- the live `IDirect3DDevice9*` is at renderer offset `+0x288`;
- the renderer child `HWND` is at `0x011C6FBC`;
- the stable top-level input/foreground `HWND` is at `0x011C6FC0`;
- xNVSE dispatches `OnFramePresent` immediately before the final display call
  at `0x00B6B730`, from normal-frame callsite `0x0087055E` and loading-screen
  callsite `0x007147C4`.

At renderer construction, native fullscreen aliases `0x011C6FBC` to the
top-level HWND. Windowed mode instead creates a separate
`WS_CHILD | WS_VISIBLE` render target under that top-level window. The helper
therefore retains both roles: D3D presentation, ImGui display size, and cursor
coordinates use the renderer target, while WndProc chaining, foreground
ownership, F10, Esc, keyboard, and text input use the top-level HWND.
`psycho_imgui::Dx9Context::new_with_foreground_window` publishes that split
without changing single-window clients.

### Thread ownership and process exit

xNVSE also dispatches `OnFramePresent` from the game's `LoadingMenu` thread.
`LoadingMenuThread::ThreadProc` (`0x0078D490`) calls `0x0078D080` at
`0x0078D557`, which calls `MenuMgr::RenderMenu` (`0x00713FB0`) at `0x0078D191`.
`RenderMenu` reaches xNVSE's loading-screen present site `0x007147C4`. The main
thread reaches `0x0078D080` through `0x007896D9`.

The dashboard runtime therefore belongs to one owner thread: the thread that
receives xNVSE `DeferredInit`. xNVSE dispatches that message from the game's
main loop. That is the thread `main` uses to create the game window, so it
also runs the window's WndProc. Direct3D9 requires `Reset` on the focus
window's thread. Present, window-message, and Reset callbacks touch the runtime
only on the owner thread. On any other thread they return at once and forward
to the predecessor. Before this rule, a pending open request on a loading
screen could build a second runtime on the loading thread, with its own config
read and a second Dear ImGui context over the process-global ImGui state.

The runtime is never dropped. Rust runs thread-local destructors from the
`DLL_PROCESS_DETACH` TLS callback, and dropping the runtime there would shut
down Dear ImGui and release Direct3D9 objects, including the backend's own
device reference, under the loader lock while the process is terminating.
Process exit reclaims the memory instead.

`hooks.rs` owns WndProc, Reset, and their chaining. The dashboard registers its
handlers there before installing either hook. Until it does, each detour
forwards unchanged. The WndProc subclass is attempted once: a refused
`SetWindowLongA`, or a top-level window that changes after installation, is
latched and logged once. It never causes a per-frame retry.

Evidence: `analysis/radare2/output/helper_dashboard_loading_render_callers_20261218.txt`,
`helper_dashboard_loading_thread_callsite_20261218.txt`,
`helper_dashboard_loading_rendermenu_call_20261218.txt`,
`helper_dashboard_rendermenu_present_20261218.txt`,
`helper_dashboard_mainloop_present_20261218.txt`; window creation in `main`
and `LoadingMenuThread::ThreadProc` in `.research/fnv_decomp`
(`src/fallout/misc/main.cpp`, `src/fallout/interface/menus/loadingmenu.cpp`;
decompiler output is a hypothesis, the cross-references are the authority);
xNVSE `Hooks_Gameplay.cpp` `DeferredInit` dispatch from the main-loop hook.

### Rendering

The dashboard renders only from `OnFramePresent`. It snapshots and restores
D3D9 state through the shared ImGui backend. Its Reset VMT hook chains the
current predecessor, invalidates ImGui device objects before Reset, and
recreates them only after a successful Reset. The hook is process-lifetime; it
is never removed while another hook might still chain through it.

The helper installs a Win32 WndProc chain on the top-level input owner after
both windows exist. `F10` toggles the dashboard and `Esc` closes it. A held
`F10` is ignored through its auto-repeat messages, so the overlay does not
flicker open and closed. While a dashboard text field is active, `Esc` is
forwarded to Dear ImGui so it cancels the edit instead of closing the
dashboard. While open,
it forwards Win32 messages to ImGui and suppresses the game's DirectInput
keyboard/mouse results. Mouse position and buttons are polled only while the
top-level window owns the foreground, then converted from screen space into
renderer-client coordinates. Mouse-wheel data is forwarded to ImGui before the
game-facing data is cleared. The DirectInput VMT hooks also chain the
predecessor found at installation and remain installed for process lifetime.
Closing the dashboard immediately restores unsuppressed game input.

The former single-HWND policy worked accidentally in native fullscreen. In
windowed and windowed-derived borderless modes, it subclassed the child rather
than the keyboard owner and required that child to equal `GetForegroundWindow`.
That could prevent F10 from opening the dashboard or leave an opened dashboard
without mouse input. Keeping the roles separate removes both failure modes
without changing display-fix or D3D-reset ownership.

These choices are compatible with other well-behaved process-lifetime WndProc,
Reset, and DirectInput hook chains regardless of installation order. They
cannot guarantee compatibility with a plugin that overwrites a hook without
chaining, restores an obsolete predecessor, unloads while still referenced, or
mutates the same vtable concurrently. Such a plugin is outside a composable
hook contract; the runtime matrix below is still required before claiming
compatibility with a specific large modlist.

Evidence:

- `libnvse/xnvse/nvse/nvse/Hooks_Gameplay.cpp`, `DisplayFrameHook` and the two
  `WriteRelCall` sites;
- `analysis/ghidra/output/perf/display_exclusive_startup_owner_followup.txt`,
  renderer/top-level aliasing and windowed child creation;
- `analysis/ghidra/output/perf/display_current_fix_contract_audit.txt`;
- `analysis/ghidra/output/perf/display_d3d_reset_present_audit.txt`;
- `docs/omv-plan.md`, established FNV renderer/device ownership.

## Core/helper diagnostics ABI

`PsychoEngineFixes_QueryDashboard` is export ordinal 5. ABI version 7 is a
2112-byte `repr(C)` caller-owned structure made only of fixed-width integers
and integer arrays.
Both DLLs have a compile-time size assertion. The request begins with
`struct_size` and `abi_version`; the core reads only that mandatory prefix,
rejects an undersized or mismatched request, fills a local snapshot, and then
publishes the complete result in one write. No Rust allocation, string, enum,
reference, or ownership crosses the DLL boundary.

The snapshot groups are:

- readiness, pre-CRT, process-sample-valid, VAS-valid, and
  block-sample-valid flags;
- allocator mode;
- RSS, process commit, peak values, and page faults;
- total free/committed/reserved VAS, largest free opening, and free-region count;
- pool, metadata, block, direct-VA, and scrap-heap live/capacity values;
- allocator fallback/failure counts;
- save-integrity and queued-task lifetime counters;
- encounter-zone changed-form/runtime rejections and exact source repairs;
- false-predicate cell render-list cleanups and active-provider ownership
  losses;
- active native IO fallbacks and LOD ownership counters, plus reserved routine
  IO/LOD activity fields that remain zero for ABI compatibility;
- eight reserved SpeedTree materialization/Compute activity, contention,
  waiter, and maximum-wait fields. They remain zero in ABI version 6 after
  release hot-path sampling was removed;
- occlusion-plane runtime state: configured/ready/renewing flags, the current
  cell identity, tracked and camera-admitted counts, cached cells, session
  rebuild/creation/removal/cache-hit totals, and the last rebuild's candidate
  and kept counts plus its wall time;
- process/VAS sample timestamps;
- version 7: the requested allocator mode, the `GHEAP_TIERS`, `SCRAP_HEAP`,
  `VAS_MAP_VALID` and `FEATURES_VALID` flags, the largest-hole base,
  second-largest hole, commit by memory type and region count, the occupancy
  map with its own timestamp and largest range, and the feature table (count,
  configured/live/counted bit masks for 96 slots, and per-feature counts).
  `BLOCK_SAMPLE_VALID` is now set only in mode 2.

`PsychoEngineFixes_RequestDashboardRefresh` is export ordinal 6. It accepts a
fixed refresh kind and runs on the helper's sampling worker. Version 6 requires
both exports, preventing a new helper from silently applying old periodic
sampling behavior to an older core.

Version 6 removes the legacy `active_features` bitmap and the dashboard-overhead
timing fields (fast-query and VAS-refresh counts/durations), which no page
presents any more; it also carries the version-5 occlusion-plane counters.
Both sides still require the exact advertised version and complete storage, so
mismatched helper/core DLLs fail unavailable instead of interpreting a shorter
structure.

`PsychoEngineFixes_LogMessage` is export ordinal 7. It takes a `log` level
(1 error through 5 trace) and two caller-owned UTF-8 byte slices, target and
text, and returns 1 when the record reached the core logger. It is callable from
any thread and is optional: the dashboard does not require it, and a helper
facing an older core simply drops its diagnostics.

`PsychoEngineFixes_FeatureKey` is export ordinal 8. Given a feature id it
writes the key length and returns a pointer to the static UTF-8 config key
(`section.key`), or null past the last feature. The pointer stays valid for the
process lifetime; the helper copies the keys once.

Active engine counters are cumulative and read-only. The Runtime dashboard no
longer presents the reserved routine LOD, cell, or SpeedTree fields as activity
measurements. Dashboard sampling never drains producer counters. Missing
optional samples are marked invalid instead of being presented as zero.

The retired hitch profiler has no dashboard control. Legacy
`diagnostics.hitch_profiling` values are ignored, and the next settings save
removes that obsolete key. The core and helper retain inert compatibility
storage for the existing config value layout; this does not change the
read-only dashboard ABI.

## Sampling, memory meaning, and cost

The helper worker is demand-driven. While the dashboard is closed it waits on
a condition variable and performs no core query, VAS request, or log access.
Opening the dashboard wakes it immediately; while open it samples core
telemetry every 1.5 seconds. Switching to the Log browser also wakes it and
enables log refreshes, while switching away stops log access. The closed
`OnFramePresent` path reduces to readiness/open atomics after the process-
lifetime WndProc bridge has been installed.

The worker remains outside render callbacks and allocator hot paths. The
render callback uses `try_read`; if the worker is publishing, the dashboard
keeps the prior frame rather than waiting. Closing the dashboard wakes a timed
worker wait so it becomes idle promptly instead of completing the remaining
1.5-second interval repeatedly.

Full VAS enumeration is cached in the core. Every successful engine VAS walk
publishes one timestamped summary. The normal 1.5-second dashboard query only
uses `try_read` on that cache: it never starts a `VirtualQuery` walk and never
waits behind one. The mode-2 watchdog publishes its existing 60-second support
sample. The Overview and Memory pages expose an explicit **Refresh VAS map**
action; ordinal 6 performs that walk on the sampling worker and the UI keeps
the previous value, visibly aged, until the refresh completes.

In mode 2, process RSS/commit/fault values come from the watchdog's existing
five-second process-accounting result through an atomic publication sequence.
The dashboard does not make a duplicate process query. Modes 0 and 1 retain
their existing process sampling until their allocator telemetry is audited
separately; this change does not alter scrap-heap or mimalloc behavior.

The Runtime dashboard reads LOD counts from the atomics already published by
the ledger. It does not acquire or scan the LOD ledger. The complete diagnostic
report still calculates oldest-pending age by scanning that ledger when the
report is explicitly requested.

The Runtime dashboard also carries an **Occlusion planes** board fed only by
the occlusion-plane counters in the snapshot. A guidance card explains the
feature, then a hero row of three cards (status, rectangles in view now, cells
cached) mirrors the Overview page, followed by an admission bar that shows what
fraction of the placed rectangles the current camera uses. Grouped rows then
give the covered cell, the last rebuild (source, kept/candidate counts,
created/removed, milliseconds), and the session totals, ending with the
per-cell budget. The core publishes these as lock-free atomics on the event
thread; the query never walks the engine occluder list or touches engine
memory, so drawing the page costs a few string formats per open frame.

Block-heap telemetry uses `try_lock`. A busy allocator causes a missing block
sample, visibly labelled in Memory dashboard, instead of adding periodic
contention to the variable-size allocator. Other allocator values are
maintained counters or lock-free snapshots.

The log reader opens the file only while the Log browser is selected. It keeps
an offset plus an incomplete-line buffer and parses only newly appended,
complete lines. Initial load, truncation, rollover, or a gap larger than 160
KiB resets the view to the newest 160 KiB. The UI keeps at most 320 lines and
caps an individual line at 8,192 Unicode scalar values. The log view keeps long
messages on one line and provides a horizontal scrollbar rather than wrapping
them into hard-to-scan blocks.

While the dashboard is open, history storage is fixed at 120 `f32` values per
chart (about three minutes at the 1.5-second sampling cadence). The ImGui
context and its resources exist only after the dashboard has first been
opened; no dashboard draw work occurs while it is closed.
`GetAvailableTextureMem` runs only when Overview opens on a device, after a
successful device reset/change, or when the user presses **Refresh driver
estimate**. It has no frame-count interval and never runs on another page. The
value is labelled a **driver texture estimate**, timestamped, and accompanied
by last/maximum query duration; it is not presented as real VRAM usage.

### Periodic-performance regression

The reported runtime symptom was a location-dependent fall from roughly
100--110 FPS to 60--70 FPS with a periodic frame-pacing pattern. Repository
code proved that the first dashboard version ran an unconditional 1.5-second
worker cycle even while closed; each cycle queried process accounting, walked
the process VAS, locked and scanned the LOD pending-reference ledger, and
reopened and reparsed the bounded log tail. The fixed contract removes that
closed-dashboard cycle and bounds each remaining open-dashboard cost as
described above. It does not disable a page, counter, chart, filter, or
configuration control.

A deployment-confirmed playtest with the fixed core and helper still reproduced
the FPS loss. That rejects the dashboard worker as a complete explanation. In
that run the dashboard worker was idle, but hitch profiling was disabled; the
log therefore could not attribute bad frames among the existing radio, engine,
render, watchdog, and reclamation paths. The current fix additionally parks the
logger while idle, removes automatic VAS and driver-estimate queries, reuses the
watchdog process sample in mode 2, and makes block diagnostics `try_lock`-only.
The Runtime page publishes the cost of the remaining fast snapshot and
requested expensive operations. Runtime playtesting is still required; source
and automated checks cannot prove the final frame-time chart.

Memory health intentionally emphasizes contiguous VAS:

- **Critical:** largest opening below 128 MiB;
- **Watch:** largest opening below 384 MiB, or total free VAS below 512 MiB;
- **Stable:** neither threshold is crossed;
- **Unknown:** the `VirtualQuery` walk was unavailable.

These are support-oriented pressure bands, not a promise that a given texture
allocation will succeed or that a modlist is crash-free. Allocation size,
alignment, driver behavior, asset lifetime, and other mappings remain relevant.

### gheap three-way acceptance

- **OOM recovery:** the dashboard improves visibility into process commit,
  actual VAS shape, tier use, fallbacks, and failures. It performs no cleanup,
  retry, quarantine, or allocator mutation, so existing OOM recovery ordering
  and IO barriers are unchanged.
- **UAF protection:** sampling does not free, reuse, compact, or accelerate
  reclamation. Zombie readability and safe-reuse timing are unchanged.
- **Performance:** no dashboard work enters allocation/free hot paths. Full VAS
  walks publish a cold-path cache entry after sampling; the open dashboard
  reads it without waiting and refreshes it only after an explicit request.
  Block telemetry remains a best-effort `try_lock` every 1.5 open seconds;
  contention produces an invalid sample rather than blocking either side. A
  closed dashboard performs neither operation.

## Configuration safety

The editor reads `syringe/psycho_engine_fixes.toml`, with the core's supported
legacy paths as discovery fallbacks. `toml_edit` preserves comments, ordering,
formatting context, and unknown mod-owned keys while updating known options.
Invalid TOML is shown as an error and is never overwritten. Before saving, the
editor compares the current file contents with the version it loaded; an
external edit causes a rejection and requires **Reload from Disk**.

Save writes a sibling temporary file, flushes its contents, and promotes it
with `MoveFileExA(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`. A failed
promotion removes the temporary file and leaves the previous config in place.
The dashboard draft is sanitized to the core's supported allocator and LOD
multiplier ranges before serialization.

Occlusion planes default on in the shipped TOML, core fallback and dashboard
fallback. An omitted setting stays enabled; an explicitly disabled setting
remains disabled when the document is edited.

Saving changes disk state only. The core already published its runtime config
during early startup, so a full process exit and relaunch is always required.
The UI repeats this rule in the page heading, explanatory text, dirty-state
indicator, button label, and success notice.

The **Repair Fallout install paths** checkbox owns
`[engine_fixes].install_path_registry_repair` and defaults on. The adjacent
**Fallout 3 path** text field owns `[engine_fixes].fallout3_install_path`. It
accepts a Windows-visible absolute path or a path relative to the directory
containing `FalloutNV.exe`; an empty value skips only Fallout 3. The helper
preserves this text in the restart-only TOML draft and never reads, writes, or
validates either game's registry or filesystem state. The early-loaded core is
the sole repair owner. The complete path, registry, startup, and launcher
contract is `docs/install_path_registry_repair.md`.

The **Borderless windowed** checkbox owns
`[engine_fixes].display_borderless_windowed`. It defaults on and applies only
when FalloutPrefs.ini selects `bFull Screen=0`; native fullscreen always takes
precedence. The helper writes the restart-only preference but never changes a
live HWND, style, position, focus state, or D3D9 resource.

The **Lock cursor to game window** and **Allow system and media keys**
checkboxes own `[engine_fixes].window_cursor_lock` and
`[engine_fixes].input_system_key_passthrough`. Both default on, require a
restart, and apply in native fullscreen, framed windowed, and borderless
windowed modes. Native fullscreen and borderless use their rendered client;
framed mode includes its caption and resize border. The core's window-thread
audit repairs an overlay that widens or clears an active clip. The helper only
edits next-launch values; cursor/WndProc ownership, timer reconciliation, and
the DirectInput cooperative-level patch remain exclusively in the early-loaded
core. Their complete behavior and compatibility contract is
`docs/window_input_policy.md`.

The **Actor container guard** checkbox owns
`[engine_fixes].actor_container_retirement_guard`. It defaults on and changes
only next-launch core activation. The Runtime dashboard shows its work through
the save/form/task counters; the helper does not install, load, or initialize
the guard.

The **Inventory reset guard** checkbox owns
`[engine_fixes].inventory_reset_guard`. It defaults on and applies after a full
restart. It skips inventory resets with broken base-item lists; valid
inventories are unchanged and rejected resets leave items untouched. The
helper only edits the next-launch setting. The native boundaries, compatibility
limits and acceptance contract are in
[`crash_20261020_levelup_inventory_plan.md`](crash_20261020_levelup_inventory_plan.md).

The **Model load serialization** checkbox owns
`[engine_fixes].model_postprocess_serialization_fix`. It defaults on and
changes only next-launch core activation. The helper only displays and edits
the contract and never installs or initializes the core guard.

The **Animation cleanup guard** checkbox owns
`[engine_fixes].animation_sequence_idtag_retirement_guard`. It defaults on and
changes only next-launch core activation. The helper never traverses an
animation sequence or releases a fixed string; it only mirrors the core's
restart-only switch.

These additional engine-fix checkboxes also default on and apply only after a
full restart:

| Checkbox | `[engine_fixes]` setting |
| --- | --- |
| **Model cache guard** | `model_cache_keys` |
| **Object fading guard** | `fade_linked_owner_guard` |
| **Occlusion link guard** | `occlusion_link_guard` |
| **Scene owner guard** | `scene_reference_owner_guard` |

Missing keys use the default-on protection. A false value
skips that core installer before any hook preparation or code changes. The
helper only edits the next-launch TOML; it never toggles installed hooks or
changes the diagnostics ABI. Existing configuration fields retain their order
and types, with the booleans appended to the core and helper settings.

The scene-owner guard rejects unreadable reference data during native physics
lookups. Its incident, admission contract and runtime acceptance are recorded
in `crash_20261020_corvega_exit_scene_owner_plan.md`.

The **Performance** section exposes every shipped `[performance]` optimization
switch, including light-score reuse, sequential scene-light scanning, the
bounds/compound visibility setup reductions, room admission, inverse-world
index setup and **Lighting matrix copies**. The latter edits
`lighting_matrix_copies` and defaults on independently of transform index
setup. It controls the [two native lighting argument copies](fnv_location_performance_static_audit.md#fixed-size-object-lighting-copies).
These controls edit the next-launch TOML only. Runtime counters do not
attribute work to an individual optimization. **Multithreaded rendering
(experimental)** edits `[performance].mt_rendering`. It defaults off, leaving
the game's `bMTRendering` INI value in force. Enabling it forces the render
worker on at the next launch.

**Light membership index** edits `[performance].light_membership_index`.
It defaults on and applies on restart. Active means the core admitted the
[fenced and unfenced indexes](fnv_location_performance_static_audit.md#fenced-light-membership-index)
at engine ready. Short and unsupported searches can still run linearly.

**Faster WAV loading** and **Faster sound updates** in **Performance** edit
`[performance].audio_wav_loading` and `[performance].audio_voice_updates`.
Both default on when omitted. Each can be disabled independently for the
next launch. The helper saves the draft without changing live audio or the
diagnostics ABI. The [audio contract](fnv_audio_research.md#cpu-changes)
describes the two optimizations and how to verify them in the startup log.

The **Radio fixes** checkbox under **Audio** owns
`[engine_fixes].radio_fix`. It defaults on, including when the key is absent,
and applies only after a full restart. The TOML comment uses imperative wording;
the helper tooltip uses the same concise, third-person style as other fixes.
The switch covers native music repairs, the synchronous scan and station
bridges, and optional native policy and expansion optimizations. Turning it off
skips their startup installation and engine-ready publication. The allocator's
independent stale radio-form load guard remains part of gheap safety. Saving
only edits the next-launch TOML and does not change live hooks or dashboard ABI.

The **Occlusion planes** controls own
`[performance].occlusion_planes`, `occlusion_planes_max_per_cell`,
`occlusion_planes_grid_radius`, and `occlusion_planes_cache_path`. The plane
count accepts the core's supported 1--256 range, and the neighbor radius accepts
0--2. The cache path accepts a Windows-visible absolute path or a path relative
to the game directory. The verbose `occlusion_planes_debug_log` switch remains
on the Diagnostics section. In Patches, hits for **Generated occlusion
planes** count [skipped exterior static roots](fnv_runtime_occlusion_plane_implementation_plan.md#21-single-thread-exterior-static-visibility)
on the single-thread draw path. A placed plane may have no hits. A hit
can be due to either an authored or a generated plane.

The **Encounter-zone guard** checkbox owns
`[engine_fixes].encounter_zone_invalid_form_guard`. It defaults on and changes
only next-launch core activation. The dashboard shows the changed-form
rejections, runtime rejections, and exact source repairs. The helper never
resolves or mutates a game form and never initializes the core.

The **Cell cleanup fix** checkbox owns
`[engine_fixes].cell_render_reference_retirement_fix`. It defaults on and
changes only next-launch core activation. The dashboard shows false-predicate
cleanups and post-install provider ownership loss. The helper does not inspect
a cell or reference; it only mirrors the core's fixed-width snapshot.

The **Sound list guard** checkbox (Audio) owns
`[engine_fixes].sound_list_retirement_guard`. It defaults on and changes only
next-launch core activation. Its feature row is live while both vtable slots
hold the core's detours and counts deferred items and sounds. The core
diagnostic report adds release, immediate-release and peak counts. See
[`crash_20261219_sound_list_unlocked_reader.md`](crash_20261219_sound_list_unlocked_reader.md).

The **Patrol owner guard** checkbox owns
`[engine_fixes].patrol_owner_form_id_guard`. It defaults on and changes only
next-launch core activation. The helper never resolves a FormID, inspects patrol
data, or initializes the core guard; it only edits the next-launch setting and
mirrors the existing fixed-width snapshot.

The legacy `active_features` bitmap was removed in ABI version 6. Version 7
replaces it with the probed feature table described in
[Feature evidence](#feature-evidence), which reads presence from the running
game instead of trusting install-time flags alone.

## Failure behavior and compatibility boundary

- Missing core module/export: no dashboard worker or graphics/input hook starts.
- Temporary core sample miss: the last good sample remains visible; after three
  misses it changes to offline rather than displaying stale data indefinitely.
  The header distinguishes `CONNECTING` (no sample yet), `STARTING` (sample
  present, readiness flag not set), `CONNECTED`, and `CORE OFFLINE` (a core
  that produced telemetry and then stopped), so a slow start is not shown as a
  failure.
- Busy publication lock: rendering reuses the last published core snapshot and
  never waits or flashes the offline state for a momentary lock miss.
- Overlay initialization failure (null device, ImGui init, or the reset
  bridge): the open request is cancelled, DirectInput capture is restored, and
  the failure is logged once with a retry available on the next open request.
  Device-object creation across a Reset is treated as transient and retried
  without closing.
- Missing or unreadable log: the telemetry pages remain available and the log
  page shows the read error.
- Invalid or externally changed config: saving is rejected without overwriting
  user data.
- Missing device, renderer window, or top-level input window: no graphics or
  input hook is installed that frame; xNVSE continues normally.
- ImGui or Reset-hook failure: the helper logs the failure and does not alter
  core engine-fix behavior.
- Refused WndProc subclass or a changed top-level window: logged once, latched,
  and the dashboard stays closed; no per-frame retry.
- Loading-screen frames on the `LoadingMenu` thread: ignored by the dashboard;
  an open dashboard resumes on the next main-thread frame.

The helper is optional. Removing it removes only the UI and command; core activation and safety do not depend on it. Conversely,
installing the helper without an early-loaded core yields no partial engine-fix
startup.

## Validation and runtime acceptance

Automated coverage includes:

- immediate acceptance of a valid xNVSE listener handle;
- exhaustive recovery for 32 current-plugin positions crossed with 32 counts
  of earlier query-successful/`Load`-failed plugins, while proving no existing
  plugin handle is probed;
- end-to-end wrapper retention of the recovered handle for later APIs;
- no handle fallback for third-party senders, plus bounded complete rejection;
- strict dashboard ABI version/size requests in both DLLs;
- closed dashboard state producing no sampling request;
- VAS refresh represented as a one-shot sampling request;
- driver estimate sampling requiring both Overview and an explicit pending
  request, with no frame-counter path;
- aliased fullscreen and distinct windowed render/input handle retention;
- complete-line incremental log-tail parsing across reads;
- contiguous-VAS health classification;
- structured log parsing, compact context extraction, and five-level filtering;
- case-insensitive log query matching over message, module, and timestamp,
  composed with the level filters;
- connection-state classification that reports connecting/starting/offline
  distinctly and never reports offline before the first sample;
- binary (IEC) byte formatting shared with the chart MiB labels;
- the feature catalog: unique keys and labels, concise ASCII help, and a
  rendered Configuration page that names every checkbox from the catalog;
- headless renders of the Memory page for modes 0-3 and an allocator fallback,
  proving each mode draws only the groups it produces and that missing samples
  hide their numbers;
- headless renders of the Patches page, proving tiles follow the core's live
  evidence rather than the config, unknown keys still appear, and the off
  filter;
- core probes: unique keys within capacity, and a default config in a process
  with no hooks reporting every feature configured as configured and nothing
  as live;
- the occupancy map built by the real dashboard walk, with a reserved range
  shown as wholly reserved and bounded shares per cell;
- config dirty-state tracking;
- actor-container, encounter-zone, and cell-render-retirement default/disable
  parsing and comment-preserving serialization;
- complete shipped-config parsing and round-trip serialization for every
  editable field, including the performance and occlusion-plane controls;
- exact legacy-key fallback ordering and integer multiplier parsing;
- leading, inline, and unknown-key comment/data preservation.

The supported checks are:

```bash
cargo test --target i686-pc-windows-gnu -p libnvse --lib
cargo test --target i686-pc-windows-gnu -p psycho-engine-fixes-helper
cargo test --target i686-pc-windows-gnu -p psycho-engine-fixes --lib
cargo build --release --target i686-pc-windows-gnu \
  -p psycho-engine-fixes -p psycho-engine-fixes-helper
```

Validation recorded on 2026-08-03:

- `cargo test --target i686-pc-windows-gnu -p libnvse --lib`: 5 listener
  recovery tests passed, 0 failed;
- `cargo test --target i686-pc-windows-gnu -p
  psycho-engine-fixes-helper`: 14 passed, 0 failed;
- `cargo test --target i686-pc-windows-gnu -p psycho-engine-fixes --lib`: 153
  passed, 0 failed;
- the affected release build for `psycho-engine-fixes` and
  `psycho-engine-fixes-helper` passed;
- the helper/core ABI tests prove a 704-byte layout on both sides;
- deployed ABI-v3 helper and core hashes matched the release artifacts, xNVSE
  loaded the helper, and the final captured-cell guard passed the affected live
  load; the logs do not independently prove visual presentation of every new
  dashboard row;
- native-fullscreen and windowed input behavior still requires the runtime
  matrix below.

The broader `libnvse` doctest target is not a supported gate: 41 existing
documentation fragments are incomplete snippets and do not compile as
standalone programs. The listener library, helper library, and affected release
DLL all compile independently of that pre-existing documentation debt.

Static code and build checks cannot prove presentation, device-loss behavior,
or interaction with every third-party hook. Before a release compatibility
claim, playtest at least:

1. place one and then several alphabetically earlier test plugins that pass
   `Query` but fail `Load`; verify xNVSE still loads the helper, then exercise
   `F10`, `Esc`, window close, and `PsychoInfo`, with the console closed after
   issuing the command;
2. mouse movement, clicks, scroll, text navigation, and restoration of game
   controls after close;
3. native fullscreen, windowed mode, Alt-Tab, minimize/restore, loading screens,
   resolution changes, and repeated D3D9 Reset;
4. helper with and without OMV, plus common overlay, input, and graphics hook
   combinations from the target large modlist;
5. valid, missing, invalid, read-only, and externally modified configuration;
6. allocator modes 0, 1, and 2, including a texture-heavy traversal that drives
   VAS fragmentation and confirms the dashboard remains responsive;
7. log rollover/growth, all five severity filters, context toggle, long-line
   horizontal scrolling, and behavior when the log is missing;
8. helper diagnostics and ownership: after reaching the main menu,
   `psycho-engine-fixes-latest.log` contains `[DASHBOARD] Ready`; the first F10
   adds `Win32 input bridge installed`, `Direct3D9 reset bridge installed`, and
   `Psycho control deck initialized`; press F10 repeatedly during loading
   screens and open and close the dashboard just before and after loads (door,
   fast travel, save load), and confirm loading screens render, nothing
   crashes, and the dashboard opens normally afterwards; finally quit the game
   with the dashboard opened at least once in the session and confirm the
   process exits cleanly without hanging;
9. at the same reported regression location, compare at least 60 seconds with
   the dashboard closed, open on Overview, and open on Log browser; confirm the
   frame-time chart has no cadence tied to 60 frames, 1.5 seconds, 5 seconds,
   10.5 seconds, or 60 seconds, and that every page continues updating when
   selected; confirm the sample stays fresh and manual VAS and driver refreshes
   complete without stalling the frame thread;
10. deck UI and evidence: in each allocator mode 0-3, open Memory and confirm
   only that mode's groups appear (no gheap tiers outside mode 2, no scrap heap
   in mode 0), the map fills after opening the page, hovering a cell shows its
   address range and shares, and the largest-opening cells are outlined; set
   an unavailable allocator to confirm the FALLBACK card; open Patches and
   confirm enabled features show a green dot, a feature disabled in the TOML
   shows a grey ring and "Off", and hit counts rise after the matching activity
   (for example a save for Save file integrity); confirm text renders in the
   Droid Sans and Roboto faces with no missing glyphs, the header close
   control, dragging the window by its background, and that OMV's own overlay
   keeps its old style and font.

The implementation establishes a bounded and composable design. “Works on any
modlist” remains an acceptance target, not a proven universal fact, until this
runtime matrix and representative extreme setups have been exercised.
