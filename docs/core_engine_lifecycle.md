# Core engine lifecycle contract

Status: implemented, offline-qualified. Runtime acceptance is pending the
owner's Proton load-to-gameplay test with and without the helper.

Executable: FalloutNV 1.4.0.525 (Steam), SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.

## Purpose and ownership

`psycho_engine_fixes.dll` sources its own engine lifecycle. No core feature
depends on xNVSE or `psycho-engine-fixes-helper`. The helper hosts only the
dashboard and the `PsychoInfo` command.

| Item | Owner |
|---|---|
| Event vocabulary (`EngineEvent`) | `psycho-engine-fixes/src/events.rs` |
| Native sites, install, dispatch | `psycho-engine-fixes/src/mods/lifecycle.rs` |
| Fan-out to subsystems | `mods::engine_fixes::observe_event`, `mods::perf::observe_event` |
| Install call | `startup::install_lifecycle`, after every subscriber is prepared |

Before this contract the core received `DeferredInit`, `OnFramePresent`,
`PreLoadGame`, `NewGame` and `ExitToMainMenu` only through the helper's
`PsychoEngineFixes_NotifyEvent` export. Without the helper the following never
activated: occlusion planes, light-score reuse, the sequential scene-light
scan, and the radio native-policy and expansion-provider optimizations. The
cursor-lock window retry and the late-ownership checks for resolution and
model-postprocess were also lost. The export and the helper forwarding are
removed, so an older helper paired with this core resolves nothing and has no
effect.

## Events and native sources

| Event | Source call site | Thread | Replaces |
|---|---|---|---|
| `Ready` (once) | `0x008705DA`, the first call in `Main::PostSwapProcess` (`0x008705D0`) to `0x0086F640` | main | `DeferredInit` |
| `WorldFrame` | the same site, every later call | main | `OnFramePresent`, normal |
| `StandaloneMenuFrame` | `0x00713FED`, the call in `MenuMgr::RenderMenu` (`0x00713FB0`) to `BSRenderedTexture::QOutsideFrame` (`0x004E9510`), when it returns true | any | `OnFramePresent`, loading |
| `WorldUnload` | `0x00850846`, the sole call to `BGSSaveLoadGame::LoadGame` (`0x00847DF0`) | main | `PreLoadGame` |
| `WorldUnload` | `0x0086B664`, the sole call to `Main::PerformGameReset` (`0x008774A0`) | main | `ExitToMainMenu` |

### Ordering proof

- `Main::OnIdle` (`0x0086E650`) has one caller, `0x0086B3E3` in `WinMain`.
  xNVSE's main-loop hook (`0x0086B386`) runs before it in the same loop pass,
  and both are inside the same foreground branch (`je 0x0086B4F6` at
  `0x0086B380` skips both). xNVSE dispatches `DeferredInit` from that hook, so
  `Ready` always follows a completed `DeferredInit` when xNVSE is installed.
- `Main::PostSwapProcess` has one caller, `0x0086EDF0`. That call immediately
  follows `Main::Swap` (`0x0086FF70`, called at `0x0086EDE8`). `Main::Swap`
  contains the normal present call `0x0087055E` to
  `TaskThreadManager::EndRenderingTaskThread` (`0x00B6B730`). `WorldFrame`
  therefore runs after the rendering task threads have been joined. xNVSE's
  normal `OnFramePresent` runs earlier, before that join.
- `RenderMenu` reaches its present call `0x007147C4` only inside the branch
  taken when `QOutsideFrame` returned true at `0x00713FED`. That matches
  xNVSE's loading flag. The one difference: a missing menu root makes
  `RenderMenu` return after the check but before the present. The core still
  emits `StandaloneMenuFrame` then, which only invalidates more often.
  `RenderMenu` callers: `0x007028F5` (`Interface::Click`, called every frame
  from `Main::Swap` at `0x00870417`), `0x0078D191`
  (`LoadingMenu::ShowChanges`) and `0x007D0C33` (`StartMenu::ChooseExitGame`).
  Whichever caller it is, the event fires on exactly the predicate that gates
  the xNVSE loading present.
- `BGSSaveLoadGame::LoadGame` and `Main::PerformGameReset` each have one
  caller. Each event is emitted before the call, on the thread that then
  replaces or releases the world. No `WorldFrame` can run between that point
  and the end of the call.

`NewGame` has no replacement. xNVSE emits it at `0x007D33CE`, inside
`StartMenu::ConfirmNewGame` (`0x007D32B0`). That function enables the
character-generation quest and closes the start menu; it releases no world
state. The move into the start cell that follows is an ordinary cell
transition, which occlusion already handles as it does in gameplay.

### Callee ABI (forwarded unchanged)

| Callee | Convention | Cleanup | Return use |
|---|---|---|---|
| `0x0086F640` | thiscall(`Main`) | `ret` | none |
| `0x004E9510` | cdecl() | caller | `movzx eax, al` |
| `0x00847DF0` | thiscall(owner, file, mode) | `ret 8` | `mov [ebp-1], al` |
| `0x008774A0` | thiscall(`Main`, dword) | `ret 4` | none |

## Hook ownership and compatibility

- All four sites are five-byte `E8 rel32` calls hooked with
  `Rel32CallHookContainer`. The container captures the current target and calls
  it exactly once.
- They avoid every site xNVSE overwrites without chaining: `0x0086B386`,
  `0x0087055E`, `0x007147C4`, `0x00847FD9`, `0x00848C3C`, `0x00848C91`,
  `0x007D0B17`, `0x007D33CE`.
- They avoid `0x0086EDE8`: OMV classifies main-render shadow passes by the
  exact return address `0x0086EDED`.
- They leave the function entries to their existing owners: gheap's inline hook
  on `0x008705D0` (mode 2) and save integrity's inline hook on `0x00847DF0`.
  OMV chains the `0x0086EDF0` call into `PostSwapProcess`; the core site is
  inside that function's body.
- Install is one transaction at the pre-CRT barrier: all four sites or none.
  On failure no event is emitted. Every gated feature then stays on its native
  path, and occlusion planes stay off.

## Subscriber contract

- `Ready`: radio policy and provider publication, light-score and scene-light
  admission, [light index](fnv_location_performance_static_audit.md#fenced-light-membership-index)
  allocation and owner publication, resolution and model-postprocess ownership checks, the cursor-lock
  window retry; the LowProcess first observation; occlusion activation, which
  records the main thread ID. The
  [OnHitWith index](fnv_location_performance_static_audit.md#onhitwith-action-index)
  records the main thread and checks its preinstalled caller. Each indexed
  run rechecks the code and clears its entries before handing control back
  to the native loop. The core publishes node visibility slots and checks
  [actor scan, node visibility and vertex stream ownership](fnv_location_performance_static_audit.md#actor-scans-node-visibility-and-vertex-streams).
- `WorldFrame`: the occlusion frame tick and a post-join check of up to 14
  published visibility slots. Each slot can be recovered once.
- `StandaloneMenuFrame`: occlusion world invalidation (atomics only).
- `WorldUnload`: light index revocation, occlusion world invalidation and a cache-save request.

Handlers must stay bounded, avoid file I/O, and never block on engine locks.
`StandaloneMenuFrame` can run on a loading thread, so its handlers must be
thread-safe. Each frame costs one atomic swap plus the routers' event checks.

## Startup footprint

This adds four code writes and four static hook containers (no `LazyLock`, TLS
or threads) to the core's pre-CRT install. The helper loses one cached export
slot and its forwarding call. Its imports, load callback and message
registration are unchanged. See `docs/nvse_startup_phase_safety.md`.

## Acceptance

Offline: core and helper suites, the 32-bit release build, formatting, and the
deslop-please scan with no new findings.

Runtime (owner only), once without the helper DLL and once with it:

1. Start the game and load a save. The log shows `[LIFECYCLE] Native engine
   lifecycle active` and `[LIFECYCLE] Game engine ready`, plus the existing
   `Ready` markers: `[OCCLUSION_PLANES] Active`, `[LIGHT_SCORES] ... enabled`,
   `[SCENE_LIGHTS] ... enabled`, and `[RADIO] Native policy optimization active`.
2. Walk through exterior and interior cells. Occlusion planes appear on the
   dashboard or in the debug log as before.
3. Load another save, quit to the main menu, start a new game. No crash, and
   occlusion regenerates for the new world.
4. With the helper installed the dashboard still opens, and occlusion frame
   work is not doubled.

Evidence: `analysis/radare2/output/core_lifecycle_*`.
