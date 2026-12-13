# Fallout: New Vegas launch-to-menu performance research and fix plan

Status: historical research. No production code was changed by this research.
The texture path below is superseded by
[`fnv_parallel_texture_loading_plan.md`](fnv_parallel_texture_loading_plan.md),
which uses static analysis only and does not require new measurements or
debug builds. Retained timings in this document are context, not a gate for
that design.

Goal: reduce wall-clock time from process launch to the first presented,
interactive main menu.

Primary sources:

- `.research/fnv_decomp`, the byte-matched Fallout: New Vegas 1.4.0.525
  decompilation (`build/units.json` carries original address and decorated
  symbol).
- Direct disassembly of `fnv_reverse/FalloutNV.exe` where a call target or
  instruction encoding mattered.
- Retained Psycho startup profiles:
  - `.reports/psycho-nvse-2026-05-29-153323.log`
  - `.reports/psycho-nvse-2026-05-29-stress-navmesh.log`
  - `.reports/cw-stutter-*.log` (summary-only runs)
- Historical but reusable instrumentation:
  `psycho-engine-fixes/src/mods/perf/loading.rs` as it existed at
  `ee6cc38c^` (deleted by `ee6cc38c`, "Large codebase cleanup"). The file is
  1,723 lines and contains the exact startup phase markers and probe
  addresses used by the retained logs.
- `analysis/ghidra/output/perf/startup_loading_pipeline_deep_audit.txt` and
  `analysis/ghidra/output/perf/loading_hotpath_candidate_audit.txt`.

This document was originally measurement-first for the whole launch path. The
texture path is now handled by the static-analysis plan linked above; the
other sections remain measurement-oriented. The retained numbers show where
the time *was* in one heavy-modlist Proton environment. They do not prove the
current build, GPU, storage, or modlist has the same distribution.

---

## 1. Executive summary

The retained startup profile is not dominated by plugin parsing alone. It is
dominated by **D3D9 texture creation through D3DX**, with a second large block
in `TESDataHandler::CompileFiles` plus engine asset/model preloads, and a third
large block between “Placing player” and “Begin Idle loop” that includes main
menu creation and any movie wait.

Measured run (`process=16.132s`, main-menu-visible):

| Segment | Time | Evidence |
|---|---:|---|
| Process start → “Initializing Renderer” | 1.218 s | phase delta 0.854 s before the marker |
| Renderer → “Initializing Shader System” | 0.031 s | phase delta |
| Shader System → “Initializing TES” | 2.310 s | scene-graph/movie/interface texture work |
| `WorldInit::Start` → “Initializing TreeManager” | 0.490 s | phase delta |
| “Activating Tasklet Threads” → “Loading Files” | 0.012 s | phase delta |
| “Loading Files” → “Initializing Player” | 5.410 s | `CompileFiles`, preloads, terrain |
| “Initializing Player” → “Initializing Scripts” | 0.001 s | phase delta |
| “Initializing Scripts” → “Initializing Actor Locations” | 0.439 s | phase delta |
| “Placing player” → “Begin Idle loop” | 5.138 s | main-menu creation, movie wait, queued IO |
| Begin Idle loop → first StartMenu present | ~1.08 s | 81 present frames at the profile |
| **Total** | **16.132 s** | `main menu visible` log line |

Texture pipeline in the same run:

| Probe | Calls | Total | Max |
|---|---:|---:|---:|
| `NiDX9SourceTextureData::LoadFromFilename` | 190 | 9.921 s | 1.077 s |
| `D3DXCreateTextureFromFileInMemory` callsite | 190 | 9.648 s | 1.076 s |
| `D3DXGetImageInfoFromFileInMemory` | 190 | 0.001 s | 0.001 s |
| texture open/resolve | 190 | 0.136 s | 0.007 s |
| texture file read buffer | 190 | 0.102 s | 0.012 s |
| temporary alloc/free | 190 | ~0.000 s | ~0.000 s |

That is roughly **97% of texture-load wall time inside the D3DX create call**,
not in file I/O, header parsing, or temporary allocation. The top five slow
assets were 1,920×1,080 DXT1 loading-screen textures at ~1.06–1.08 s each,
one 4,096×4,096 DXT1 world-map texture at 0.910 s, and one 4,096×4,096 DXT5
shared interface atlas at 0.644–0.656 s.

The highest-value plan is therefore:

1. **Replace the D3DX DDS creation path with a direct D3D9 upload path.**
2. **Move startup-only asset creation (loading screen, map menu, movie) off the
   launch-to-menu path.**
3. **Move non-menu engine preloads (addon nodes, body-part forms, water
   textures, decals, challenges) to the first real game load.**
4. **Then measure `CompileFiles` and world bootstrap separately before
   attempting risky plugin-data or terrain deferral.**

A realistic target after the safe parts is **roughly 5–7 seconds to menu** on
the retained heavy workload; a stretch target of **3–5 seconds** requires the
`CompileFiles`/world-bootstrap work and a successful intro/loading-menu
deferral. These are targets, not promises, until the current baseline is
re-measured.

Illustrative, non-additive view (the segments overlap and double-counting must
be removed by the Phase 1 profile):

| Step | Remaining menu time | Note |
|---|---:|---|
| Current measured baseline | ~16.1 s | one retained heavy-modlist run |
| Potential fast DDS win | ~8–13 s | depends on the D3DX/D3D9 split |
| Defer loading/map/menu-only assets | ~5–10 s | removes startup-only texture work |
| Defer non-menu preloads | ~4–9 s | moves preloads behind the first load |
| Skip intro movie | lower than the previous row | only if the movie currently blocks |
| World/compile research | potentially ~3–6 s | highest risk |

The table is a planning aid only. The implementation phases measure each step
on the same workload and report actual deltas.

---

## 2. What is measured today, and what is not

The retained logs prove:

- the engine reaches `Initializing TES` at ~3.4–3.6 s;
- `Loading Files` starts at ~3.8–4.1 s;
- `Initializing Player` is reached at ~8.9–9.5 s;
- the main menu is visible at ~14.3–16.1 s;
- texture creation alone accounts for ~9.6–9.9 s of that;
- 190 texture loads occur before the menu;
- the five slowest textures are loading-screen/map/interface assets.

The retained logs do **not** prove:

- how much of `Loading Files` is `CompileFiles` vs
  `TES_PreloadAddonNodes` vs `TES_PreloadForms` vs `LoadWaterTextures` vs
  terrain vs decals;
- how much of “Placing player” → “Begin Idle loop” is `StartMenu::Create`,
  `LoadingMenu::Create`, `MoviePlayer_WaitForSequenceToEnd`, or
  `IOManager_LoadAllQueuedPriorities`;
- whether `sIntroSequence` or `sMainMenuMovieIntro` is non-empty in the
  current configuration;
- whether the current gheap changes and current modlist still produce the same
  texture and phase distribution;
- whether the current GPU/driver still charges ~1 s for the first few D3D9
  texture creations.

The first implementation phase is therefore a **cold, low-overhead startup
profile** that answers those questions on the current build.

---

## 3. Decompiled launch path

### 3.1 `WinMain` (`0x0086A850`, 4,532 bytes)

The relevant order is:

```text
CreateMutex / duplicate check
MessageHandler_Init
GetSystemInfo -> processor count
settings read (Fallout.ini, FalloutPrefs.ini, custom INI)
FUN_00aff100()->SetFileCacheList(...)
new InterfaceManager / globals
ProgramFlow("Initializing Renderer"?)
TESMain_InitRenderer()
Main_ShaderInit()
TESMain_InitSceneGraph()
BSFaceGenManager_InitializeSystem()
TESMain_SetActive(1)
NavMeshRender_InitSingleton()
TESMain_ImagespaceInit()
BGSMoviePlayer_Create()
MoviePlayer_StartSequence(sIntroSequence, ...)
Main_InitTES(Main_GetWorldSceneGraph())
BSFaceGenManager_SetWorldCamera(...)
BSTreeManager_SetCamera(...)
AILinearTaskThreadManager::CreateThreads() if processors > 1
Pathing_Init()
GetPathManager()
NavMeshObstacleManager listeners
TES_SetWorldSpace(first worldspace)
PlayerCharacter_Preload1stPersonAnimsFileList()
ProcessLists_InitPackageLocations()
UpdateAutoCalcNPCs()
Main_InitStartCell()
Main_InitPlayerStart()
FUN_007022C0()
PlayerCharacter FUN_00483710()
FUN_004f15a0(1)
ArchiveManager_SetStartupFinished()
Interface_CreateMainMenu()
MoviePlayer_WaitForSequenceToEnd()
IOManager_LoadAllQueuedPriorities()
main message loop / Main_OnIdle
```

`SetupArchiveSettings_AndLoadBSAs()` occurs earlier, just before window
creation:

```text
ArchiveManager_Init(...)
ArchiveManager_SetCheckRuntimeCollisions(...)
SetRetainStringAndOffsetTables(...)
ArchiveManager_SetInvalidation(...)
ArchiveManager_OpenMasterArchives()
```

### 3.2 `Main_InitTES` (`0x0086CF20`, 1,353 bytes)

The decompiled body is the core of the measured `Loading Files` block:

```text
TESMain_InitSky()
WorldInit w("DATA\\", ...)
w.Start()
CreateTrees(false)
BSTaskletManager_SignalInstanceAvailable()
BGSLoadedReferenceCollection_Create()
CombatManager_Create()
scene->Reset(); scene->Update()
enable up to 10 INI plugin files
LoadPlugins(LocalAppData, ...)
new PlayerInit; SetID(20, true)
LogInit("Loading Files...")
TESDataHandler_CompileFiles(false)
ChallengeManager_LoadChallenges()
w.LoadTerrain()
w.LoadLandscape()
if (INI flag) w.Extra()
w.Finish()
PreloadDecalData()
LogInit("Initializing Player...")
playerInstance->SetBase(LookupForm(7))
playerInstance->Refresh()
playerInstance->Actor_CastPermanentMagic(false)
LogInit("Initializing Scripts...")
TESDataHandler_FixAllScriptIDs()
```

The calls immediately after the `Loading Files...` marker are exact and
measurable:

| Address | Function | Role |
|---:|---|---|
| `0x00463070` | `TESDataHandler::CompileFiles` | construct/initialize every checked plugin record |
| `0x005F5880` | `TESChallengeManager::LoadChallenges` | challenge data |
| `0x00459F10` | `TES::PreloadAddonNodes` | load/queue every addon-node model |
| `0x0045A370` | `TES::PreloadDefaultModels` | queue four default models and one texture |
| `0x0045A600` | `TES::PreloadPlaceableWaterNoiseTextures` | create every water-form texture |
| `0x0045A1E0` | `TES::PreloadForms` | queue body-part models |
| `0x0068B3E0` | `BSTempEffectSimpleDecal::PreloadDecalData` | decal data |

`CompileFiles` is 7,360 bytes and contains:

- per-file `GenIndexTable`, master validation, `OpenTESFile`, and adjacent-BSA
  discovery (`FindFirstFileA("Data\\<plugin>*.bsa")`);
- `TESDataHandler_ConstructObjectList` per file (`0x00467780`, 1,064 bytes),
  which walks every record and calls `ConstructObject` (`0x00467BD0`, 6,372
  bytes);
- a long series of `InitItem` loops over weather, camera shots, races,
  head parts, encounter zones, factions, reputations, recipes, challenges,
  casinos, quests, combat styles, effect shaders, projectiles, notes,
  explosions, radiation/hunger/sleep stages, perks, load screens, ANIO, water,
  land textures, shader/list forms, body parts, impact data/sets, regions,
  worldspaces, navmesh info, messages, ragdolls, lighting templates, idle
  animations, camera paths, effect settings, enchantments, spells, acoustic
  spaces, image-space modifiers, music, etc.

This is the single largest non-texture block. It is also the block with the
highest compatibility risk if records or `InitItem` work is deferred, because
xNVSE plugins initialize after the engine reaches `DeferredInit` and may expect
forms to exist and be initialized.

### 3.3 Main menu creation and wait

`Interface_CreateMainMenu` (`0x007053F0`, 45 bytes) calls
`StartMenu::Create(false, false)`.

`InitStartMenu` (`0x007CB7D0`, 786 bytes) does:

```text
if (!inGame && !g_bStartMenuFlag)
    LoadingMenu_SetupForMainMenu(true);
...
read Data\Menus\Options\start_menu.xml
create/init StartMenu options
```

`LoadingMenu_SetupForMainMenu` (`0x0078D280`, 67 bytes):

```text
if (s_iUpdateEnabled)
    LoadingMenu::UpdateLoadingScreenThread();
else if (abCreate)
    LoadingMenu::Create(0, false, false);
if (s_iUpdateEnabled)
    HideAllBut(LoadingMenu::eBackground, false);
```

The loading menu is therefore created during main-menu setup and can load
loading-screen textures there. The actual load path later calls
`TES::ShowLoadingMenu` (`0x00457D70`), which calls
`Interface_CreateLoadingMenu` (`0x00705E00`) directly. That gives a clean
split: startup precreation can be deferred; real loads still create it.

`MoviePlayer_WaitForSequenceToEnd` (`0x00EC1800`, 59 bytes):

```cpp
if (hObject != 0) {
    m_bQueryPending = true;
    WaitForSingleObject(hObject, INFINITE);
    hObject = 0;
    m_bQueryPending = false;
}
```

If `sIntroSequence` or another sequence is active, this call can consume an
unknown amount of the remaining menu time. The settings are:

- `BGSMoviePlayer::sIntroSequence` (global `0x011DE72C`)
- `BGSMoviePlayer::sMainMenuMovieIntro` (global `0x011DE740`)
- `BGSMoviePlayer::sIntroMovie` (global `0x011DE71C`)
- `bPreloadIntroSequence` (default true)
- `iPreloadSizeLimit` (default 26,214,400)
- `iIntroSequencePriority` (default 3)

The default value pointer for `sIntroSequence` at `0x01011584` is empty in the
executable image, but the shipped INI may set it. This must be read from the
user's current configuration during the measurement phase. Do not assume the
movie is absent just because the retained logs do not show a movie probe.

### 3.4 Texture loader (`0x00E68A80`, 1,048 bytes)

`NiDX9SourceTextureDataQ::LoadFromFilename`:

1. validates the extension `.bmp`, `.tga`, or `.dds`;
2. reads the entire file into an `_NiMalloc` buffer;
3. calls `D3DXGetImageInfoFromFileInMemory` (`0x00EE6E22`);
4. for DXT1/DXT3/DXT5 DDS with mip data, optionally strips mip levels and
   rewrites the header/buffer;
5. calls `D3DXCreateTextureFromFileInMemory` (`0x00EE6E1C`);
6. frees the temporary buffer and adopts the texture.

The import thunks are:

| Address | Import |
|---:|---|
| `0x00EE6E1C` | `jmp [d3dx9_38.dll!D3DXCreateTextureFromFileInMemory]` |
| `0x00EE6E16` | `jmp [d3dx9_38.dll!D3DXCreateCubeTextureFromFileInMemory]` |
| `0x00EE6E10` | `jmp [d3dx9_38.dll!D3DXCreateVolumeTextureFromFileInMemory]` |
| `0x00EE6E22` | `jmp [d3dx9_38.dll!D3DXGetImageInfoFromFileInMemory]` |

`D3DXCreateTextureFromFileInMemory` is the measured bottleneck. It is also a
very contained boundary: the function receives the device, the complete file
buffer, its size, and the output texture pointer. A DDS fast path can replace
only that boundary and leave every other engine path unchanged.

The engine’s mip-strip branch has a notable detail: after rebuilding a smaller
header it sets:

```cpp
pkNewHeader->m_uiPitchOrLinearSize = info.Width * info.Height;
```

For a DXT surface that is not the correct linear-size formula, and the call
still passes the original `kTextureOrSize.n` size. A replacement parser must
derive the real data extent from the DDS format and mip count instead of
trusting both fields. This is an additional reason to own the parse rather than
serve the possibly mismatched header back to D3DX.

---

## 4. Ranked opportunities

Expected gains are against the retained heavy workload and must be confirmed
by the current measurement. “Risk” includes startup-footprint risk under
`docs/nvse_startup_phase_safety.md`.

| Rank | Change | Expected gain | Risk | Primary evidence |
|---:|---|---:|---|---|
| 1 | Direct DDS→D3D9 upload; bypass D3DX for DDS | up to ~8 s; conservative 3–6 s; contingent on the D3DX/D3D9 split | medium | 9.648 s of 9.921 s texture time in D3DX |
| 2 | Defer startup-only loading/map/menu assets | ~2–4 s | medium/low | 3 loading-screen textures ~3.2 s; map ~0.9 s |
| 3 | Skip or background `sIntroSequence` / main-menu movie | 0 to several seconds | low/behavioral | `WaitForSequenceToEnd` waits indefinitely |
| 4 | Defer non-menu preloads to first load | ~1–2 s | medium | `Loading Files` is 5.4 s and includes seven preload calls |
| 5 | Defer world terrain/landscape bootstrap | unknown, potentially 1–3 s | high visual | `Main_InitTES` calls them before menu |
| 6 | ModelLoader wait 50→10 ms | ~0.1–1 s | low | `0x00C3E105` pushes 50 ms |
| 7 | Completion-drain budget experiment | unknown | medium | `0x00C3DCA9` pointer budget |
| 8 | Plugin/BSA prefetch or index cache | ~0.5–1.5 s | medium/high startup | `Archive::Archive` reads full index |
| 9 | Parallelize/optimize `CompileFiles` | up to ~2–4 s | high | 5.4 s phase; form/global-state hazards |
| 10 | Allocator/CPU tuning | unknown | medium | 4.5M live pool cells during compile |
| 11 | Defer non-master plugin construction | potentially 3–5 s | very high | 5.4 s `Loading Files` includes full `CompileFiles` |

The order is intentional. Items 1–4 attack 10+ seconds of measured work with
contained boundaries. Items 8–10 require deeper engine changes and should not
be attempted before the contained wins are measured.

---

## 5. Detailed implementation candidates

### 5.1 Phase 0: restore startup measurement

**Purpose:** obtain a current, per-function breakdown before changing
behavior. This is diagnostic only.

Reuse the deleted `psycho-engine-fixes/src/mods/perf/loading.rs` design from
`ee6cc38c^`:

- startup phase markers patch the relative calls to
  `Engine_Progress` / `LogInit` at `0x0040FBE0`;
- a `StartupProbe` records count/total/max per function;
- texture probes record count/total/max and the top slow assets;
- texture probes also count repeated paths and repeated bytes, because a
  duplicate startup load would be an independent win even if D3DX itself
  cannot be bypassed;
- `mark_init_start` records the process-relative origin;
- `observe_event` records NVSE `DeferredInit`, `PreLoadGame`, `LoadGame`,
  `PostLoadGame`, and `MainGameLoop`;
- `is_start_menu_visible` checks both `StartMenu_MainMenuIsActive`
  (`0x0070EDF0`) and the StartMenu tile visibility array.

Phase marker addresses from the deleted module:

| Marker address | Phase |
|---:|---|
| `0x0086B01A` | Initializing Renderer |
| `0x0086BF78` | Initializing Shader System |
| `0x0086CFFC` | Initializing TES |
| `0x0086D080` | Initializing TreeManager |
| `0x0086D097` | Activating Tasklet Threads |
| `0x0086D294` | Loading Files |
| `0x0086D2F5` | Initializing Player |
| `0x0086D400` | Initializing Scripts |
| `0x0086B1E1` | Initializing Actor Locations |
| `0x0086B210` | Loading initial area |
| `0x0086B230` | Placing player |
| `0x0086B2D1` | Begin Idle loop |

Add finer one-shot timers around:

| Address | Function | What it answers |
|---:|---|---|
| `0x00463070` | `CompileFiles` | total plugin/data compile |
| `0x00467780` | `ConstructObjectList` | per-file record construction |
| `0x00467BD0` | `ConstructObject` | per-record parse (count/total only) |
| `0x005F5880` | `LoadChallenges` | challenge data |
| `0x00459F10` | `PreloadAddonNodes` | addon model preload |
| `0x0045A370` | `PreloadDefaultModels` | default model preload |
| `0x0045A600` | `LoadWaterTextures` | water textures |
| `0x0045A1E0` | `PreloadForms` | body-part model preload |
| `0x0068B3E0` | `PreloadDecalData` | decal preload |
| `0x00465040` | `FixAllScriptIDs` | script-ID repair |
| `0x00876DD0` | `Main_InitStartCell` | start-cell selection/load |
| `0x00877260` | `Main_InitPlayerStart` | player/camera placement |
| `0x007053F0` | `Interface_CreateMainMenu` | main menu entry |
| `0x007CB7D0` | `StartMenu::Create` | XML/menu construction |
| `0x007CC6E0` | `StartMenu_CreateMenuElements` | option/list construction |
| `0x0078D280` | `LoadingMenu_SetupForMainMenu` | loading-menu precreation |
| `0x007890E0` | `LoadingMenu::_Create` | loading-menu tile/texture creation |
| `0x00EC1800` | `MoviePlayer_WaitForSequenceToEnd` | actual movie wait |
| `0x00EC16D0` | `MoviePlayer_StartSequence` | sequence start/path |
| `0x00AF4550` | `ArchiveManager_OpenMasterArchives` | master/mod BSA open |
| `0x00AF7EB0` | `Archive::Archive` | per-BSA index read/parse |

Instrumentation rules:

- record count/total/max, not per-call logs;
- log one summary at first menu presentation and optionally one at
  `DeferredInit`;
- stop recording after the menu is visible;
- no file I/O, allocation, or blocking lock on timed hot paths beyond the
  original call;
- keep static counters small; see the startup-footprint section.

Deliverable: a log line that looks like:

```text
[LOADING] menu: process=... init=... deferred=... menu_active_to_present=...
[LOADING] phases: init_renderer=(1,0.000,0.000) ...
[LOADING] split: compile_files=... construct_lists=... preload_addon=...
                 preload_forms=... water=... decals=... terrain=... landscape=...
                 start_menu=... loading_menu=... movie_wait=... queued_io=...
[LOADING] textures: count=... total=... max=... d3dx=... read=... open=...
[LOADING] slow textures: #1 ... #5 ...
```

### 5.2 Fast DDS → D3D9 upload path

> Superseded for implementation by
> [`fnv_parallel_texture_loading_plan.md`](fnv_parallel_texture_loading_plan.md).
> The device is created with `D3DCREATE_MULTITHREADED`, and the renderer
> section at `NiRenderer+0x180` serializes every texture creation. Source
> texture preloading is on, so renderer data is created synchronously inside
> each factory, on the main, IO, NIF-link, and `LoadingMenu` threads. That plan
> reworks the synchronous creation contract into a parallel executor:
> out-of-lock creation, fork-join inside NIF loading, then lazy join. A direct
> DDS uploader is not a drop-in replacement: to match vanilla it must
> reproduce D3DX's complete-mip-chain generation.

**Target:** `D3DXCreateTextureFromFileInMemory` and, opportunistically,
`D3DXGetImageInfoFromFileInMemory`.

**Evidence:** 190 calls, 9.648 s total, 1.076 s max, while file reads are
0.102 s and header parsing is 0.001 s. This is the largest measured block.

**Implementation shape:**

1. Hook the D3DX imports with `IatHookContainer`, not the call sites:
   - `D3DXCreateTextureFromFileInMemory`
   - `D3DXCreateCubeTextureFromFileInMemory`
   - `D3DXCreateVolumeTextureFromFileInMemory`
   - `D3DXGetImageInfoFromFileInMemory`
2. In the create hook, reject/fallback unless the payload starts with the DDS
   magic, has a valid 124-byte header, and describes a supported 2D format.
3. Parse the DDS header and pixel format:
   - dimensions, depth, mip count;
   - `DDPF_FOURCC` formats: DXT1/2/3/4/5, ATI1/BC4U, ATI2/BC5U, common
     float formats if desired;
   - uncompressed formats from bit count/masks (A8R8G8B8, X8R8G8B8,
     A8B8G8R8, etc.);
   - cube/volume detection from caps.
4. Compute each mip/face extent from the format, not from
   `m_uiPitchOrLinearSize`; bound-check the complete payload.
5. Create the texture through `libpsycho::os::windows::directx9::Device9Ref`:
   - `create_texture(width, height, mip_count, 0, format, D3DPOOL_MANAGED)`
     for 2D;
   - cube/volume via the corresponding device methods or raw COM calls.
6. Upload each subresource:
   - `LockRect`/`LockBox`;
   - copy row-by-row using the returned pitch;
   - `UnlockRect`/`UnlockBox`.
7. On any mismatch, unsupported format, lock failure, or create failure, free
   the partial object and call the original D3DX function with the original
   arguments.
8. Return the same `HRESULT` and one owned texture reference to the caller.

**Format/mip policy:**

- Preserve the DDS header’s mip count. Do not silently generate or drop mips.
- If the current engine/D3DX behavior generates missing mips, the fast path
  must be compared visually. The retained slow textures had `mips=1`; if D3DX
  was generating a full chain, the fast path will both speed the load and
  reduce memory. That difference must be understood, not hidden.
- Cube/volume textures can initially fall back to D3DX. FNV uses cube maps for
  sky/reflections and volume textures for noise; a 2D-only first version is
  still expected to cover the measured 190 startup textures.

**Measure the D3DX/D3D9 split before committing:**

The retained profile proves the time is inside the top-level
`D3DXCreateTextureFromFileInMemory` call. It does not prove whether the cost is
Wine/d3dx9 parsing/conversion or the underlying
`IDirect3DDevice9::CreateTexture`/`LockRect` operations. That distinction
decides whether a fast DDS path can help or whether the cost is inherent to
the D3D9 driver and must be attacked by reducing texture count/pool churn.

Before the production hook, run a standalone 32-bit D3D9 microbenchmark on the
user's environment:

- create a device with the same behavior as the game (HAL, managed pool);
- load one retained 1920×1080 DXT1 payload and one 4096×4096 DXT5 payload;
- measure:
  1. `D3DXCreateTextureFromFileInMemory` end to end;
  2. `IDirect3DDevice9::CreateTexture(..., D3DPOOL_MANAGED)`;
  3. one `LockRect`/row copy/`UnlockRect` for the same payload;
  4. the same sequence for a second and third texture (to separate one-time
     driver initialization from per-texture cost).
- For each path, compare the resulting texture:
  - `GetLevelCount`;
  - `GetLevelDesc(0).Width`, `Height`, `Format`;
  - a hash of the locked level-0/level-N bytes.
- Repeat with the D3DX call after a device reset.

Interpretation:

- If `CreateTexture` + `LockRect` is close to the D3DX total, a fast DDS path
  will not remove the dominant cost. In that case prioritize deferral,
  reducing the number of startup textures, and pool/reset behavior rather than
  the parser.
- If D3DX is much slower than the direct device operations, the fast path is
  confirmed and should proceed.
- If the first texture is much slower than the next two, separate one-time
  device/shader initialization from per-texture work; the one-time part can be
  moved earlier or accepted, while only the per-texture part is optimized.

This microbenchmark is also the cleanest offline artifact for the fast-path
decision. It exercises the actual D3D9/D3DX boundary without launching the
game.

**Why this should help under Proton:**

- It removes Wine’s `d3dx9_38` DDS path from the critical section.
- It hands DXVK a texture and explicit `LockRect` copies in a known format.
- It avoids any D3DX format conversion/filter path and any second parse.
- It preserves `D3DPOOL_MANAGED`, matching the engine’s later lock/reset
  expectations. Changing the pool to `DEFAULT` without implementing device-
  reset reload would be a correctness regression and is not part of the first
  version.

**Tests:**

- Parser unit tests for DXT1/3/5, uncompressed masks, mip chains, cube/volume
  rejection, truncated data, oversized mip count, zero dimensions, and the
  engine’s modified-header case.
- A standalone 32-bit D3D9 harness, if the host supports it, creates a texture
  through both the fast path and D3DX and compares dimensions/format/locked
  content; otherwise the parser and ownership tests are the offline gate and
  the user validates texture correctness in game.
- Runtime user check: every startup texture and a representative sampled world
  texture render correctly; no black/pink/incorrect-format textures; device
  reset/Alt-Tab still restores managed textures.

**Risk controls:**

- Feature flag `loading.fast_dds` with immediate D3DX fallback.
- Log fallback reason categories at power-of-two counts only.
- Start with 2D DDS only; leave cube/volume to D3DX until 2D is proven.
- Do not change texture pool, sampler state, or mip policy beyond the file’s
  own header.

### 5.3 Defer startup-only menu/loading assets

**Targets:**

- `LoadingMenu_SetupForMainMenu` (`0x0078D280`) during `StartMenu::Create`
- `LoadingMenu::_Create` (`0x007890E0`) precreation
- loading-screen textures:
  - `Textures\Interface\Loading\loading_screen_bethsoft.dds`
  - `Textures\Interface\Loading\loading_screen_legal.dds`
  - `Textures\Interface\Loading\loading_screen_BGS.dds`
  - `loading_background.dds`
- map-menu texture `Data\Textures\Interface\worldmap\wasteland_2048_no_map.dds`

**Mechanism:**

- During startup only, make `LoadingMenu_SetupForMainMenu` skip the
  `LoadingMenu::Create` branch. Keep the normal `TES::ShowLoadingMenu` →
  `Interface_CreateLoadingMenu` path untouched so the first actual load creates
  the menu.
- Alternatively, hook `LoadingMenu::_Create` and return success with only the
  background tile initialized; this is more invasive and should be avoided
  unless the visual result is required.
- For the map menu, identify the exact menu creation/tile-shader owner and
  defer only textures that are not visible in the main menu; do not defer the
  entire MapMenu object unless its creation path is proven menu-independent.

**Why it is safe to attempt:**

- `LoadingMenu_SetupForMainMenu` exists specifically to prepare a loading menu
  for the main menu; the real load path creates one on demand.
- The loading screen is not the main menu. Deferring its textures moves work
  to the first load, where a loading screen is already expected.

**Risks:**

- The main menu may use the loading-menu background for fades/transitions.
- A missing object could leave `s_iUpdateEnabled` null in the main-menu path.
- The map menu may precompute data needed by the Pip-Boy map before opening.

**Mitigation:**

- Config `loading.defer_loading_menu = true`.
- Keep the StartMenu background path untouched; only skip loading-screen
  precreation.
- Runtime visual check of main menu, New Game, Load, and first cell load.
- If the menu looks wrong, fall back to creating the background tile only.

### 5.4 Skip or background the intro/main-menu movie

**Targets:**

- `MoviePlayer_StartSequence` (`0x00EC16D0`)
- `MoviePlayer_WaitForSequenceToEnd` (`0x00EC1800`)
- settings `sIntroSequence`, `sMainMenuMovieIntro`, `sIntroMovie`

**Mechanism:**

- Measure first: log the sequence path, whether `hObject` is non-zero, and the
  wait duration.
- If `sIntroSequence` is non-empty and blocks the menu:
  - config `loading.skip_intro_sequence = true`;
  - hook `MoviePlayer_StartSequence` and return without creating the thread
    when the path matches the intro setting; `WaitForSequenceToEnd` then no-ops.
  - Do not affect `sMainMenuMovieIntro` unless the user explicitly disables
    the main-menu background too.
- If `sMainMenuMovieIntro` is non-empty and is part of the menu presentation,
  keep it by default; add a separate `skip_main_menu_movie` option for the
  fastest configuration.

**Why it matters:** the decompiled wait is `WaitForSingleObject(...,
INFINITE)`. If the sequence is active, no amount of texture or plugin work
will make the menu interactive until it ends. This is the only candidate that
can dominate everything else without appearing in the texture profile.

**Risk:** user-visible loss of the intro/main-menu movie; that is a product
decision, so default the intro skip to false and expose a `fast_launch` preset
that enables it.

### 5.5 Defer non-menu engine preloads

**Targets and decompiled behavior:**

- `TES::PreloadAddonNodes` (`0x00459F10`): loads/queues every addon-node model
  and attaches particle systems.
- `TES::PreloadForms` (`0x0045A1E0`): queues body-part models.
- `TES::PreloadPlaceableWaterNoiseTextures` (`0x0045A600`): creates every
  water-form texture.
- `BSTempEffectSimpleDecal::PreloadDecalData` (`0x0068B3E0`): decal data.
- `TESChallengeManager::LoadChallenges` (`0x005F5880`): challenge data.
- Possibly `TES::PreloadDefaultModels` (`0x0045A370`): four default models and
  one texture; leave this one in startup unless measurement proves it is
  non-menu.

**Mechanism: deferred startup work queue.**

1. At startup, each hooked preload function records its identity and returns
   without doing the work.
2. The first real game boundary executes the queued work in the original
   order:
   - `TES::ShowLoadingMenu(true)` (`0x00457D70`), or
   - xNVSE `PreLoadGame` / `PostPostLoad`, or
   - the first `Main_OnIdle` after the main menu is presented, whichever is
     proven to run before the first cell needs the assets.
3. If the user only sits at the menu and exits, the work is never needed.
4. If the user starts a new game or loads a save, the work runs under the
   loading screen/transition, not during launch-to-menu.

**Why it is likely safe:** these functions preload assets that are consumed by
cells, water, decals, body parts, and challenges. They are queues, not form
creation. The forms and records still exist; only model/texture creation is
delayed. The engine already loads the same assets on demand when a cell uses
them, so the deferred pass is an optimization, not a new ownership model.

**Risks:**

- The main-menu background may use addon nodes/particles or default models.
- A plugin may expect water textures or body-part models at `DeferredInit`.
- A preload function may not be idempotent; the deferred pass must run exactly
  once and the original guard flags must be respected.
- Deferring could move a hitch into the first loading screen rather than
  removing it. That is acceptable for launch-to-menu but must be measured as
  first-load time.

**Mitigation:**

- One deferred pass, original order, exactly once.
- Run it before the first cell can become active.
- Config `loading.defer_startup_preloads`.
- Measure both launch-to-menu and first-load durations; do not claim a total
  win if first-load time grows by the same amount without a UX benefit.

### 5.6 Defer world bootstrap / terrain

**Targets:**

- `worldInstance->LoadTerrain()`
- `worldInstance->LoadLandscape()`
- `worldInstance->Extra()`
- `worldInstance->Finish()`
- possibly `CreateTrees(false)` and the world scene update

These are called in `Main_InitTES` before the player and menu. They are
candidates only if the main menu background does not require them. In FNV the
menu may render the current/default world scene; if so, deferring them will
produce a wrong or black background.

**Mechanism:**

- Add fine timers first; do not guess which call is expensive.
- If a call is expensive and visually unused at menu, gate it behind
  `loading.defer_world_bootstrap`.
- Run the deferred bootstrap on the first new-game/load transition, before
  the first cell is activated.
- If the main menu uses a movie or static background instead of the world
  scene, this can be enabled for the fastest configuration.

**Risk:** high visual risk. Do not make this a default until the user
validates the menu background and first load.

A more aggressive variant is a deliberate menu-background change: if the user
accepts a movie or static image behind the main menu, the engine does not need
the live world scene for the menu at all. That would allow deferring the world
bootstrap, terrain, landscape, and possibly the start-cell/player placement
until a game starts. This is a visual/product decision, not a transparent
optimization, and must be a separate opt-in mode rather than mixed into the
default fast path.

### 5.7 ModelLoader wait and completion-drain patches

The deleted loading module contained two actual (non-instrumentation)
patches:

**ModelLoader wait** at `0x00C3E105`:

```text
0x00c3e103  jbe 0x00c3e10d
0x00c3e105  push 0x32            ; 50 ms
0x00c3e107  call Sleep
```

Patch the immediate at `0x00C3E106` from `50` to `10` (or a configurable
value). This only changes polling latency in the model-loader wait loop. The
startup audit says it needs isolated validation. It can improve load phases
where the loader sleeps between checks; it can also increase CPU wakeups.
Add config `loading.model_loader_wait_ms` with default 50 (vanilla) and allow
10 for the fast preset.

**Completion drain budget** at `0x00C3DCA9`:

```text
0x00c3dca9  mov dword [ebp-0x98], 0x01202800
0x00c3dcb3  mov ecx, [ebp-0x98]
...
```

The old patch replaced the pointer with a pointer to a static `2` (ms) budget
instead of the vanilla zero-valued global. The deep audit describes a
“main-thread drain time budget” around this site and calls it potentially
safer than changing worker count. The semantics are not yet fully documented.
Treat this as an experiment:

- read the full containing function and prove what the pointer controls;
- default it off;
- add `loading.completion_drain_budget_ms` only if the behavior is proven and
  measured.

### 5.8 Plugin/BSA I/O prefetch and archive index cache

**Archive constructor:** `0x00AF7EB0`, 4,015 bytes. It:

- opens the BSA and reads the header;
- allocates and reads all directory entries (`ArchiveEntry`, 16 bytes each);
- optionally reads all directory/file names (flags and
  `GetLoadStrings()`);
- optionally clears matched entries/invalidates older files;
- stats the file.

`ArchiveManager_OpenMasterArchives` (`0x00AF4550`) loads the master BSA and
each plugin-adjacent BSA sequentially through `LoadBSAFileHook`
(`0x00AF4BE0`), which also does rank insertion and file-finder resolution.

**Safe prefetch:**

- Start a low-priority prefetch only when `loading.prefetch_data` is enabled.
- Read `Plugins.txt` (from the local app data path used by
  `LoadPlugins`) and the master file list.
- Read each `Data\<plugin>` and adjacent `Data\<plugin>.bsa` sequentially into
  a disposable buffer to warm the OS page cache.
- Do not retain the buffers; do not use the game heap for the scratch buffer;
  stop when the menu is visible.
- This adds a thread before `DeferredInit`. The startup safety contract says
  thread creation is loader-visible work. Therefore:
  - default off;
  - treat as an A/B experiment against BaseObjectSwapper;
  - or implement it using an existing engine worker after the menu if a
    useful pre-menu window cannot be achieved without a new thread.

**Archive index cache:**

- A sidecar file keyed by BSA path + size + mtime could store the directory
  arrays and name block, allowing the constructor to bulk-read/build instead of
  parsing the BSA index.
- This is more complex and only worth doing if measurement shows archive index
  parsing is material. Do not start it before the phase profile proves the
  cost.

**Parallel archive construction:**

- The constructor reads/parses independent BSA indexes, but it touches global
  archive/invalidation state and the file finder.
- A safe first experiment is parallel **prefetch**, not parallel `Archive`
  construction.
- Any parallel constructor must prove global-state isolation, ordered
  insertion, and invalidation behavior.

### 5.9 `CompileFiles` / `InitItem` optimization research

`CompileFiles` is the largest compatibility-sensitive block. Do not defer it
wholesale: xNVSE plugins reach `DeferredInit` after the menu and may require
forms to exist. The safe path is:

1. Measure `CompileFiles` total and the per-file `ConstructObjectList` total.
2. Measure each `InitItem` loop category separately by timing the loop body
   count and total. The loops are visible in the decompiled source; add
   one-shot counters around selected categories rather than editing engine
   code.
3. Identify categories with large counts and zero menu/plugin use before
   considering deferral. Candidates that may be game-only:
   - water textures/forms already covered by 5.5;
   - land textures, regions, worldspaces, navmesh info;
   - effect shaders, projectiles, explosions, radiation/hunger/sleep stages;
   - challenges, recipes, casinos, idle animations, camera paths.
4. Do not defer a category merely because it looks game-only. Check whether
   any NVSE plugin could access the form at `DeferredInit`; if unknown, keep it
   in startup.

**Parallelization research:**

- `ConstructObjectList` walks one file sequentially and calls
  `ConstructObject`, which uses `g_dataHandler`, form ID maps, global loading
  context, and ordered override semantics.
- A parallel version would need per-file parse into isolated structures and an
  ordered merge, or a proof that per-file construction is independent.
- This is a high-risk research spike, not a first-phase fix. A failed attempt
  can corrupt form order, master overrides, or plugin-visible form IDs.

### 5.10 Strategic high-risk option: defer non-master plugin construction

This is the nuclear option for launch-to-menu. It is documented because the
user asked for the technical maximum, not because it is safe to default.

The engine currently:

1. reads the plugin list and plugin headers;
2. assigns compile indices;
3. calls `TESDataHandler::CompileFiles(false)`, which constructs every record
   from every checked plugin and then runs the `InitItem` loops;
4. initializes xNVSE plugins after the engine reaches `DeferredInit`.

A fast-menu variant would:

1. read the plugin list and assign compile indices for every checked plugin;
2. construct only the base master(s) and the minimum forms needed by the main
   menu;
3. present the menu;
4. construct the remaining plugins in their original order before a New Game
   or Load transition, or before `DeferredInit` if xNVSE can be delayed.

What makes this hard:

- form IDs encode the compile index; the full file/order table must still be
  established early;
- override records must be applied in load order;
- xNVSE plugins may look up mod forms at their own `NVSEPlugin_Load` or
  `DeferredInit`; missing forms can become null dereferences or silently
  changed behavior;
- the main menu may show mod-added content or options;
- save-game form reconstruction depends on the exact compiled file list.

Preconditions before any implementation:

- instrument which forms the installed NVSE plugins resolve before/at
  `DeferredInit` (a read-only probe or a debug build of the helper);
- prove the minimum menu-required form set from `StartMenu::Create` and the
  interface initialization path;
- prove the engine can construct the remaining files later without changing
  compile indices, master ordering, or form-ID ownership;
- provide a compatibility switch and an immediate fallback to full compile.

This is a research track, not a Phase 2 change. If it works, it can reduce the
5.4 s `Loading Files` phase to the base-master cost and move the rest behind
the first loading screen. If it fails, it can break most modded setups.

### 5.11 Allocator and CPU

The retained profile shows 807k live pool cells at 3.8 s and 4.5M live cells at
9.5 s, with CPU efficiency around 75–83%. That is consistent with heavy
allocation/record work, not pure I/O.

Potential follow-ups, after the phase profile proves CPU is the limiter:

- per-thread magazines for the hottest pool classes during the single-threaded
  startup compile;
- a startup-only bump/arena path for temporary parser buffers, with frees
  drained into the pool;
- reducing per-allocation atomics/locks on the uncontended startup path;
- verifying that gheap pool metadata and commit growth are not causing
  page-fault or VAS stalls during compile.

These changes interact with the open gheap audit
(`docs/gheap_decomp_audit_and_fix_plan.md`). Coordinate them with that work;
do not combine allocator correctness fixes with loading experiments in one
runtime candidate.

---

## 6. Configuration and dashboard

Add a dedicated `[loading]` section rather than overloading unrelated
performance flags:

```toml
[loading]
# Diagnostic only. Default false.
profile = false

# Direct DDS -> D3D9 upload with D3DX fallback.
fast_dds = true

# Do not precreate the loading menu during StartMenu setup.
defer_loading_menu = true

# Move addon/body-part/water/decal/challenge preloads to first game load.
defer_startup_preloads = true

# High visual risk; default false.
defer_world_bootstrap = false

# Product choice. Default false; enable for the fastest menu.
skip_intro_sequence = false
skip_main_menu_movie = false

# I/O prefetch adds a pre-DeferredInit thread; default off.
prefetch_data = false

# Polling latency experiment. 50 = vanilla.
model_loader_wait_ms = 50

# Completion-drain experiment. Default off until semantics are proven.
completion_drain_budget_ms = 0
```

A convenience preset can set the safe-fast set:

```toml
[loading]
fast_dds = true
defer_loading_menu = true
defer_startup_preloads = true
skip_intro_sequence = true
model_loader_wait_ms = 10
```

Add matching fields to:

- `psycho-engine-fixes/src/config.rs` (`LoadingConfig` or
  `PerformanceConfig` fields and raw/default/from_raw);
- `psycho-engine-fixes-helper/src/dashboard_config.rs` (`EditableConfig`,
  defaults, parsing, serialization, tests);
- `psycho-engine-fixes-helper/src/dashboard.rs` (controls and readouts);
- `docs/psycho_dashboard.md` and the shipped TOML;
- `docs/README.md` for this plan.

Do not change the existing memory/engine-fix config layout. Add fields with
defaults so old configs load unchanged.

---

## 7. Implementation phases

### Phase 1 — Measurement only

> This phase is not a prerequisite for the parallel texture plan. That plan is
> qualified from static evidence and does not require a profiling build.

- Restore the startup phase profiler and probes.
- Add the fine-grained split around `CompileFiles`, preloads, menu creation,
  movie wait, archive loading, and queued IO.
- Add a one-line `[LOADING] split` summary.
- No behavior change; default `loading.profile = true` for the test build,
  then false for shipped.

Acceptance:

- one cold run and one warm run on the user's current workload;
- phase/split totals sum coherently to the menu timestamp;
- no material change to startup time or BOS behavior from instrumentation
  alone (profile counters must be cheap).

### Phase 2 — Contained wins

- Parallel texture-creation executor; see
  [`fnv_parallel_texture_loading_plan.md`](fnv_parallel_texture_loading_plan.md).
- No direct DDS 2D path unless it reproduces vanilla D3DX output.
- Defer loading-menu precreation.
- Add skip-intro option.
- Re-add model-loader wait option (default vanilla).
- Defer non-menu preloads behind a single deferred pass.
- Re-measure after each item, not only at the end.

Acceptance:

- launch-to-menu improvement measured on the same workload;
- textures visually correct;
- first-load time and hitch behavior measured;
- user Proton load-to-gameplay and BOS A/B pass.

### Phase 3 — Higher-risk work

- World bootstrap/terrain deferral, only if the menu does not need it.
- Archive prefetch/index cache.
- `CompileFiles`/`InitItem` category deferral or parallel research.
- Allocator startup tuning.

Each item gets its own config gate, measurement, and rollback.

---

## 8. Validation plan

### Offline

```bash
cargo test --target i686-pc-windows-gnu -p psycho-engine-fixes
cargo fmt -p psycho-engine-fixes -- --check
cargo build --release --target i686-pc-windows-gnu \
  -p syringe -p psycho-engine-fixes -p psycho-engine-fixes-helper -p omv -p atom
git diff --check
```

Add tests for:

- DDS header/format/mip/bounds parsing;
- D3DX fallback selection for unsupported/malformed data;
- deferred-work queue order and exactly-once execution;
- config round-trip and backward compatibility;
- profiler counters and menu-visible detection;
- import/TLS/static-section diff for the new module.

### Runtime (user-only)

1. Record the current cold launch three times; report process time, menu time,
   texture count/total, and phase split.
2. Enable each phase-2 item individually, then together; record the same
   numbers and first-load time.
3. Verify:
   - main menu presentation and all menu assets;
   - New Game and Load;
   - loading screens;
   - first exterior/interior cell;
   - map menu and Pip-Boy map;
   - water, decals, body-part models, addon particles;
   - Alt-Tab/device reset (managed texture restore);
   - normal shutdown.
4. Proton load-to-gameplay and BaseObjectSwapper A/B for any pre-DeferredInit
   footprint change.
5. Report medians and variance; do not compare a cold run against a warm run.

Runtime acceptance closes the speed claim. Offline tests and compilation do
not.

---

## 9. Startup footprint and safety

Read `docs/nvse_startup_phase_safety.md` before implementing any of this. The
contract applies to new hooks, static data, TLS, configuration layout, worker
or thread creation, and load-time timing changes.

Rules for this plan:

- No new TLS and no new `thread_local!` state.
- No new PE imports, delay imports, or loaded DLLs. Reuse `libpsycho` wrappers.
- Keep static state small; prefer atomics and `const` tables in `.rdata`.
- Do not create a prefetch thread by default. If enabled, it is an explicit
  A/B experiment and must be reported as a pre-DeferredInit delta.
- Diff imports, TLS size/callbacks, sections, config schema, and static
  initializers against the accepted build.
- Preserve existing config fields, order, and types; add new keys with
  defaults.
- Keep the helper thin and preserve its accepted load callback, imports, TLS,
  and event order.
- Any change that can perturb the pre-DeferredInit footprint needs the user's
  normal Proton load-to-gameplay test before it is called accepted.

The largest startup-footprint risk in this plan is the prefetch thread and any
new large static probe array. Both are avoidable in the first phases.

---

## 10. Risk register

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| D3DX cost is actually the D3D9 driver, so fast DDS is neutral | medium | no launch gain | run the standalone D3DX/D3D9 split microbenchmark first |
| Fast DDS creates wrong format/mip data | medium | visual corruption/crash | strict DDS validation + D3DX fallback + runtime asset check |
| Managed texture behavior differs from D3DX | low/medium | device-reset loss | keep `D3DPOOL_MANAGED`; test Alt-Tab |
| Deferring loading menu breaks menu fade/background | medium | visual glitch | config fallback; create background-only tile if needed |
| Deferring preloads causes first-load hitch | high | UX shift | run under loading screen; measure first-load time |
| Deferring preloads misses a DeferredInit consumer | medium | plugin/water/particle behavior | keep default off until validated; per-feature gates |
| Intro skip removes expected content | certain if enabled | product/UX | default false; fast preset |
| World bootstrap deferral breaks menu background | high | visual | default false; only after runtime test |
| Prefetch thread perturbs pre-DeferredInit footprint | medium | external mod crash | default off; A/B; footprint diff |
| CompileFiles parallelization corrupts form order | high | save/plugin breakage | research-only; do not ship without proof |
| Deferred non-master plugins break NVSE/mod form access | high | crashes or silent behavior changes | require plugin form-access evidence; config fallback; load deferred files before first game use |
| Allocator tuning interacts with gheap audit | medium | heap correctness | separate candidates; coordinate with gheap plan |

---

## 11. Open questions

1. What is the current `sIntroSequence` value and how long does
   `MoviePlayer_WaitForSequenceToEnd` actually block?
2. How much of `Loading Files` is `CompileFiles`, and how much is
   addon/body-part/water/decal preload?
3. How much of `Placing player` → `Begin Idle loop` is `StartMenu::Create`,
   `LoadingMenu::Create`, movie wait, and queued IO?
4. Does D3DX generate missing mips for the `mips=1` DDS textures, and does the
   engine rely on that?
5. Does the main menu background need terrain/landscape or the loading-menu
   background?
6. Is the current GPU/driver the same as the retained logs, and does the
   D3DX slowness reproduce?
7. Which forms or `InitItem` categories do the installed NVSE plugins read at
   `DeferredInit`? This determines whether deferred non-master plugin
   construction is possible for this modlist.
8. Does the user's workload use a native or built-in `d3dx9_38.dll`, and does
   the fast path help both?

Answer these with the Phase 1 profile and user runtime tests. Do not fill them
with assumption.

---

## 12. Appendix: retained evidence excerpts

### 12.1 Main menu summary

```text
[LOADING] main menu visible: process=16.132s preload=15.768s
nvse_load=15.500s deferred=0.160s
start_menu_active_to_present=0.000s present_frames=81
```

### 12.2 Phase timeline

```text
Initializing Renderer:        process=1.218s since_previous=0.854s
Initializing Shader System:   process=1.249s since_previous=0.031s
Initializing TES:             process=3.558s since_previous=2.310s
Initializing TreeManager:     process=4.049s since_previous=0.490s
Activating Tasklet Threads:   process=4.050s since_previous=0.001s
Loading Files:                process=4.062s since_previous=0.012s
Initializing Player:          process=9.473s since_previous=5.410s
Initializing Scripts:         process=9.473s since_previous=0.001s
Initializing Actor Locations: process=9.912s since_previous=0.439s
Loading initial area:         process=9.914s since_previous=0.002s
Placing player:               process=9.914s since_previous=0.000s
Begin Idle loop:              process=15.053s since_previous=5.138s
```

### 12.3 Texture totals

```text
startup profile resources: texture_load=(190 calls, total=9.921s, max=1.077s)
texture pipeline: image_info=(190, 0.001s)
texture open/resolve: open=(190, 0.136s, max=0.007s)
texture file reads: read_buffer=(190, 0.102s, max=0.012s)
texture create callsites: tex2d=(190, 9.648s, max=1.076s)
```

### 12.4 Slow assets

```text
#1 1.077s 1920x1080 DXT1 1012KB loading_screen_BGS.dds        @ Begin Idle loop
#2 1.071s 1920x1080 DXT1 1012KB loading_screen_bethsoft.dds   @ Loading Files
#3 1.062s 1920x1080 DXT1 1012KB loading_screen_legal.dds      @ Activating Tasklet Threads
#4 0.910s 4096x4096 DXT1 8192KB wasteland_2048_no_map.dds     @ Placing player
#5 0.656s 4096x4096 DXT5 16384KB InterfaceShared0.dds         @ Initializing Shader System
```

### 12.5 Historical instrumentation source

The deleted module is recoverable read-only from Git history:

```bash
git show ee6cc38c^:psycho-engine-fixes/src/mods/perf/loading.rs
```

It contains:

- the exact phase marker table;
- `StartupProbe` count/total/max implementation;
- `D3DXGetImageInfo`/`D3DXCreateTexture` IAT probes;
- texture callsite probes;
- `StartMenu` visibility checks;
- NVSE event timing;
- the model-loader sleep and completion-drain patches.

Reuse the measurement code; do not blindly re-enable the two patches without
the isolated validation described above.
