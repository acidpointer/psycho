# Pre-DeferredInit startup compatibility and BaseObjectSwapper crash contract

Status: mandatory repository-wide compatibility contract.

Last updated: 2026-08-10 after the rejected libnvse phase-capability and
dashboard-relocation experiment failed its Proton playtest.

## Purpose

This document records the exact BaseObjectSwapper crash observed repeatedly
while testing Psycho changes and defines how this repository must prevent its
own future changes from exposing that crash again.

The protection is deliberately mod agnostic. Psycho must control only its own
DLLs, imports, initialization order, configuration layout, workers, and engine
hooks. It must never inspect, identify, patch, hook, reorder, disable, or add a
compatibility path for BaseObjectSwapper or any other third-party mod.

The relevant safety boundary is the complete process interval from Windows
loading an NVSE plugin through the start of xNVSE `DeferredInit`. A Psycho
change can perturb this interval without calling Fallout or another plugin.
PE imports, TLS, static storage, CRT work, allocation order, configuration
parsing, worker startup, and code or data moved between DLLs all count.

This document is the authority when the observed fault signature is:

- `EXCEPTION_ACCESS_VIOLATION`;
- BaseObjectSwapper DLL RVA `0x4990` at the top of the trace;
- `ConditionalInput::IsValid +0x88`, historically reported as
  `ConditionalData.cpp:95`, immediately below it;
- no successful Psycho/OMV `DeferredInit` marker before the fault.

## Non-negotiable architecture boundary

The presence of a third-party defect is not permission to enter that mod's
scope. The following responses are prohibited:

- detecting `BaseObjectSwapper.dll` by name, hash, version, import, export, or
  instruction signature;
- scanning, writing, detouring, guarding, or otherwise changing its code or
  data;
- intercepting its constructors, visitor, vtable hook, or exception;
- reserving a plugin name, changing plugin order, or adding a BOS-specific
  configuration option;
- disabling BOS, suppressing conditional swaps, or treating its absence as a
  Psycho requirement;
- redesigning `libnvse`, `libpsycho`, the core/helper boundary, or another
  shared API as a purported repair for this external object;
- moving established functionality between Psycho DLLs merely to change the
  probability of the external fault.

The only appropriate Psycho correction is the smallest change that restores
Psycho's last load-to-gameplay-playtested pre-DeferredInit footprint while
preserving the feature under development. A direct fix for the uninitialized
members described below belongs in BaseObjectSwapper's own source and release,
not in this repository.

## Terminology and attribution

Use these terms precisely:

- **Fault site**: the instruction which raised the access violation. It is
  proven to be inside BaseObjectSwapper.
- **External defect**: BaseObjectSwapper's constructor leaves optional pointer
  members indeterminate on valid control-flow paths. This is proven from the
  available source and the tested binary.
- **Psycho-side trigger**: a Psycho delta which changes loader work, stack or
  allocation history, startup ownership, or timing so the external undefined
  behavior becomes observable. A failing/passing A/B test can establish a
  trigger without proving the exact byte-level coupling.
- **Direct corruption**: Psycho writes into memory owned by BaseObjectSwapper.
  No retained evidence proves this happened.
- **Accepted baseline**: an exact source and artifact state which completed a
  representative Proton load from process start into gameplay. Passing tests
  or compilation alone never creates an accepted baseline.

Do not describe the trace as a "corrupt std::variant". `std::visit` is the
dispatch path which reaches `ConditionalInput::IsValid`; the failing
instruction dereferences an independent raw `currentWorldspace` member. The
variant itself has not been proven corrupt.

Likewise, CrashLogger's `(Corrupt stack or heap?)` unwind annotations are not
proof of a broad overwrite. They are a warning produced after unwinding out of
optimized native code. They do not identify an owning writer.

## Exact external defect

### Source object and initialization paths

The reference snapshot is read-only:

- `.research/BaseObjectSwapperNV-master/src/ConditionalData.h`;
- `.research/BaseObjectSwapperNV-master/src/ConditionalData.cpp`;
- `.research/BaseObjectSwapperNV-master/src/Manager.cpp`;
- `.research/BaseObjectSwapperNV-master/src/Hooks.cpp`;
- `.research/BaseObjectSwapperNV-master/main.cpp`.

`ConditionalInput` has five consecutive 32-bit pointer members:

| Object offset | Member | Constructor behavior |
|---:|---|---|
| `+0x00` | `ref` | Always initialized from `a_ref`. |
| `+0x04` | `base` | Always initialized from `a_form`. |
| `+0x08` | `currentCell` | Always assigned from `a_ref->GetParentCell()`. |
| `+0x0C` | `currentWorldspace` | Assigned only inside `if (currentCell)`. |
| `+0x10` | `currentRegionList` | Assigned only if both the cell and region-list extra data exist. |

The source supplies no default member initializer for the final two pointers
and does not include them in the constructor initializer list. Therefore:

1. If `GetParentCell()` returns null, both `currentWorldspace` and
   `currentRegionList` contain indeterminate stack data.
2. If a parent cell exists but has no `ExtraCellRegionList`,
   `currentRegionList` still contains indeterminate stack data.
3. A cell with a null `worldSpace` explicitly stores null and is safe for the
   worldspace branch.
4. A found region extra explicitly stores its `regionList` value, including a
   possible null, and is safe for that branch.

Reading an indeterminate pointer already violates the C++ object contract.
Testing a small nonzero value and then dereferencing it produces the observed
access violation.

### Call ownership and lifetime

BaseObjectSwapper installs a `TESObjectREFR::InitItem` vtable detour during its
own `NVSEPlugin_Load`; the source targets vtable `0x0102F55C`, slot `0x22`.
Its PostLoad and PostPostLoad message cases do not defer that installation.
The thunk performs this order:

1. read `a_ref->baseForm`;
2. load BOS configuration once;
3. call `FormSwap::Manager::GetSwapData(a_ref, base)`;
4. apply a selected base and optional properties;
5. only then call the original Fallout `TESObjectREFR::InitItem`.

`GetSwapData` enters both conditional owners:

- `GetSwapFormConditional` constructs a stack-local `ConditionalInput` for
  conditional form swaps;
- `GetObjectPropertiesConditional` constructs another stack-local
  `ConditionalInput` for conditional property overrides.

Both instances are evaluated synchronously and die before their manager call
returns. The logs place the crash while game forms/references are being
initialized and before Psycho/OMV DeferredInit, but CrashLogger did not name
the faulting thread. There is no retained evidence of cross-thread access to
either `ConditionalInput` instance.

Calling BOS before the original `InitItem` is important context: a reference
without an established parent cell is a normal input to this hook path. It is
not evidence that Psycho removed the cell.

### Tested binary identity

The installed artifact researched on 2026-08-10 was:

- path: `mods/Base Object Swapper/NVSE/Plugins/BaseObjectSwapper.dll`;
- SHA-256:
  `4838096fbd6f650435c7268ac6fad610018b42814caaea82e93a25cf8d933633`;
- size: `540672` bytes;
- format: PE32 Intel i386, five sections;
- preferred image base: `0x10000000`;
- PE image size: `0x00089000`;
- `.text`: RVA `0x00001000`, code size `0x00026E00`, raw file offset
  `0x00000400`;
- linker timestamp: 2026-02-09 03:48:55 as displayed by the PE tools;
- CodeView debug GUID: `05A09C641FC94DBCB458B0B380F869C61`;
- compiler/linker generation: MSVC 14.50 as reported by its debug paths and PE
  metadata.

Addresses below are module RVAs and remain meaningful under ASLR. They are
evidence only; Psycho must not consume them at runtime.

### Compiled constructor proof

The binary contains two inlined constructor sequences, one in each conditional
manager path:

| Owner | Function RVA | Constructor RVA | Cell test | Null convergence |
|---|---:|---:|---:|---:|
| Conditional form swap | `0xF720` | `0xF7F2` | `0xF803` | `0xF82C` |
| Conditional properties | `0xF8E0` | `0xF9B2` | `0xF9C3` | `0xF9EC` |

For both instances, the generated stack object is:

| Stack slot | Member |
|---:|---|
| `[esp+0x24]` | `ref` |
| `[esp+0x28]` | `base` |
| `[esp+0x2C]` | `currentCell` |
| `[esp+0x30]` | `currentWorldspace` |
| `[esp+0x34]` | `currentRegionList` |

The binary stores `currentCell`, tests it, and jumps directly to condition
evaluation when it is null. It never initializes `[esp+0x30]` or
`[esp+0x34]` on that path. On the non-null path it stores the cell's
worldspace, but it stores the region list only when the extra-data lookup
succeeds. This exactly matches the source defect; it is not a source-only
hypothesis.

The essential instructions are identical in both inlined instances:

```text
mov [esp+0x2C], ecx          ; currentCell
test ecx, ecx
je   condition_evaluation   ; skips both optional pointer stores
mov eax, [ecx+0xC0]
mov [esp+0x30], eax          ; currentWorldspace
...
test eax, eax
je   condition_evaluation   ; skips currentRegionList store
mov eax, [eax+0x0C]
mov [esp+0x34], eax          ; currentRegionList
```

### Failing visitor proof

The compiled `IsValid(FormID)` visitor uses the object layout above:

- RVA `0x4985` loads `currentWorldspace` from `[edi+0x0C]`;
- RVA `0x4988` rejects null;
- RVA `0x498C` compares it with the requested worldspace;
- RVA `0x4990` executes `cmp dword ptr [eax+0x70], ecx`, comparing the
  candidate's parent worldspace after dereferencing `currentWorldspace`;
- RVA `0x49B9` separately loads `currentRegionList` from `[edi+0x10]` and
  traverses its list when non-null.

Every retained exact crash stopped at RVA `0x4990`. The invalid `eax` values
changed with the surrounding build:

| Captured run | `eax` at `0x4990` |
|---|---:|
| 2026-08-04 retained CrashLogger report | `0x00000006` |
| 2026-08-10 15:52 and 17:05 | `0x00000006` |
| 2026-08-10 18:23, 18:24, and 18:28 | `0x00000004` |
| 2026-08-10 20:06 and 20:08 | `0x00000001` |

At the same time, `ecx` consistently resolved to the valid Big MT
`TESWorldSpace`. Values `1`, `4`, and `6` cannot be aligned pointers to a
`TESWorldSpace`; they are consistent with an uninitialized stack slot whose
previous contents changed as Psycho's process/startup footprint changed.

The retained 2026-08-04 trace identifies the reference being conditionally
processed as `Mug N.000 - Vanilla`, FormID `06045869`, from `Fallout3.esm`,
with base `CoffeeMug01`, FormID `0003406C`, last modified by `Mugs.esp`. This
TTW/content context helps recognize the same workload, but it does not make the
defect specific to that record, Fallout 3, TTW, Mugs, or Big MT. Other cells,
worldspaces, and regions listed deeper in CrashLogger's stack scan are not
proven to be the `ConditionalInput` object's current parent data.

The region-list path has the same statically proven uninitialized-member
hazard, but no retained crash is known to stop at its traversal. Record it as a
latent sibling defect, not as an observed second crash.

## Retained runtime evidence

Repository evidence:

- `.reports/CrashLogger-2026-08-04-194321-pbr-startup-crash.log` contains the
  complete `0x4990` trace with `eax = 6`, no player cell/world, 11 seconds of
  playtime, and only 558.5 MiB of virtual memory in use;
- `.reports/omv-2026-08-04-233226-deferred-boundary-crash.md` records another
  failing artifact and the missing DeferredInit boundary;
- `.reports/baseobjectswapper-helper-registry-import-2026-08-10.txt` records
  three consecutive 2026-08-10 crash names, the helper import leak, artifact
  hashes, and the attribution limit;
- `.reports/omv-2026-08-10-155159-motion-blur-startup-crash.log` records the
  latest successful OMV messages before a separate occurrence.

The user's playtest installation retained further raw traces under
`FalloutNV/Crash Logs/`, including the 2026-08-10 runs listed in the table.
Those external files are supporting runtime evidence, not repository inputs.

Across these failures:

- xNVSE loaded BOS and the Psycho plugins successfully and reached its normal
  plugin initialization completion;
- the game had not established a player cell or world;
- OMV had not logged its DeferredInit world publication, resident graphics
  hooks, scene transaction, or Present path;
- the failures occurred around 9-11 seconds into startup;
- memory exhaustion was not present;
- the same BOS instructions failed while the small invalid pointer value
  changed between Psycho builds.

These facts exclude post-Deferred render code, shader behavior, D3D resources,
normal gameplay hooks, and OOM recovery from the executed failing path.

## Psycho-side trigger history

The external defect is stable, but Psycho changes have repeatedly altered
whether it manifests. The exact low-level coupling is usually allocation or
stack-history inference; the relevant Psycho delta and phase are still usable
for surgical A/B correction.

| Date | Psycho delta before DeferredInit | Evidence and result | Attribution |
|---|---|---|---|
| 2026-07-18 | OMV first-published the focused world `LazyLock` owner from `NVSEPlugin_Load`. | Failing build stopped at the BOS signature; moving only that first publication to DeferredInit passed into gameplay and Present. | OMV-side trigger proven by A/B; direct BOS corruption not proven. |
| 2026-07-23 | Radio work introduced an eager `0xE01C` tasklet/batch image object and new pre-deferred lifecycle forwarding. | The worker and native tasklet route had not executed. Lazy post-deferred ownership and message gating passed the former crash point. | New pre-deferred deltas identified; exact coupling inferred. |
| 2026-07-27 | A PBR cache added Rust `thread_local!` storage and a DLL TLS callback. | The crash preceded all terrain/render work. The TLS owner was removed in favor of zero-initialized atomics. | TLS was the only new load-time construct and strongest trigger candidate; no direct-write proof. |
| 2026-08-04 | A broad staging-only experiment changed pre-deferred ownership/order. | The retained report shows the exact BOS signature before DeferredInit. The experiment was discarded. | Phase and artifact proven; individual lower-level trigger not isolated. |
| 2026-08-10 | Motion-blur cleanup changed nested config layout, schema, preset payload, and startup migration work. | Restoring schema 1 and the inert serialized field preserved the feature and passed the user's load-to-gameplay playtest. | New OMV startup delta and successful surgical correction proven; byte-level coupling inferred. |
| 2026-08-10 | Core-only registry wrappers leaked five `Reg*` imports into the helper through static-library code generation. | PE inspection and a regression check proved the imports. Three consecutive launches showed the BOS signature. Isolating the wrappers removed the imports without removing registry repair. | Import leak and removal proven; import-to-BOS coupling remains trigger inference. |
| 2026-08-10 | An uncommitted phase-capability API and dashboard relocation broadly changed libnvse, helper, core, and OMV layout/ownership. | Static tests and release builds passed, but Proton crashed again at `0x4990`; later traces used `eax = 1`. | Runtime rejection proven. No individual component is isolated, so the entire experiment is not an accepted baseline. |
| 2026-12-19 | The core installs four `CALL rel32` lifecycle hooks in one transaction at its pre-CRT barrier, with four const static containers and no TLS, `LazyLock` or thread ([`core_engine_lifecycle.md`](core_engine_lifecycle.md)). The core export `PsychoEngineFixes_NotifyEvent` and the helper's event forwarding are removed. The helper's imports, load callback and listener registration are unchanged. | Offline suites, release build and formatting pass. The Proton load-to-gameplay playtest with and without the helper is pending. | Not yet an accepted baseline. |
| 2026-12-19 | Helper stability: at `DeferredInit` the helper installs a static `log` forwarder to the new core export `PsychoEngineFixes_LogMessage` (ordinal 7) and records its owner thread; the dashboard runtime is owner-thread-only and never dropped at exit; the WndProc bridge failure is latched ([`psycho_dashboard.md`](psycho_dashboard.md)). `NVSEPlugin_Load`, the listener registration and command registration are unchanged. A PE comparison shows the helper's import table and TLS directory unchanged. | Offline suites, release build and formatting pass. The playtest in `psycho_dashboard.md` item 8 is pending. | Not yet an accepted baseline. |
| 2026-12-19 | Dashboard ABI 7: the core adds export `PsychoEngineFixes_FeatureKey` (ordinal 8), const-initialized statics for the dashboard occupancy map and a periodic-purge counter, and static probe tables. Probes and the map run only from the helper's sampling worker after `DeferredInit`; the pre-CRT path is unchanged. The helper links the opt-in deck widgets and embeds two font faces as read-only data, loaded only when the dashboard first opens; a PE comparison shows its import table and TLS directory unchanged ([`psycho_dashboard.md`](psycho_dashboard.md)). | Offline suites, release build and formatting pass. The playtest in `psycho_dashboard.md` item 10 is pending. | Not yet an accepted baseline. |
| 2026-12-19 | OMV adopts the shared deck theme: it embeds the two deck font faces as read-only data and links const-initialized deck accent state in psycho-imgui. The theme is applied only when `ensure_imgui` creates the ImGui context on the render thread after `DeferredInit`; `NVSEPlugin_Load`, config, presets and hook order are unchanged. A PE comparison shows OMV's and the helper's import tables and TLS directories unchanged; OMV's `.rdata` grows by the font bytes ([`graphics_fnv_imgui_diagnostics.md`](graphics_fnv_imgui_diagnostics.md)). | Focused workbench tests, helper suite, release build and formatting pass. The Proton load-to-gameplay playtest is pending. | Not yet an accepted baseline. |
| 2026-12-19 | Sound-list retirement guard: the core adds one `[engine_fixes]` boolean (`sound_list_retirement_guard`, default on), one atomic store at the pre-CRT barrier and const-initialized statics. Both vtable-slot writes and the queue reservation run at the core's `Ready` event, after `DeferredInit` ([`crash_20261219_sound_list_unlocked_reader.md`](crash_20261219_sound_list_unlocked_reader.md)). No TLS, `LazyLock`, thread or import. | Offline suites, release build and formatting pass. The Proton load-to-gameplay playtest is pending. | Not yet an accepted baseline. |

The [light membership index](fnv_location_performance_static_audit.md#fenced-light-membership-index)
adds one default-on performance boolean to the core and helper, a dashboard
entry and a core probe. The core installs seven checked windows at its
pre-CRT barrier. Ready allocates the fence table and about 515 KiB of
additional frame-local storage in one buffer, then admits its thread.
A zero-initialized flag invalidates the frame sets from the existing
writer bridges and lifecycle events. There is no new worker, TLS owner,
helper callback or export. The offline comparison found unchanged
imported symbols, TLS size and callback count with changed image layout.

[Exterior static visibility](fnv_runtime_occlusion_plane_implementation_plan.md#21-single-thread-exterior-static-visibility)
adds three inert pre-CRT call bridges to the core when occlusion is enabled
and MT is not forced. Main-thread admission and scratch allocation wait
for Ready. The normal camera update revokes the preceding draw admission.
The existing feature probe carries skipped-root counts.

The [OnHitWith action index](fnv_location_performance_static_audit.md#onhitwith-action-index)
appends one default-on performance boolean to core and helper config. The
pre-CRT barrier prepares the checked call after the existing load prepass
installation step. A single call container, immutable signatures with a
prepared call overlay, thread ID and counter live in the core. Ready
publishes the owner and reports mismatches. Each invocation requires a
fresh match, allowing recovery after a temporary mismatch. A statically
empty vector under a nonblocking try-lock grows on demand after Ready.
Only spare capacity is reused across native checks. The bridge updates
the active script frame's private cursor. No new worker, TLS, helper
callback, export or runtime code write.
The offline comparison found the same imports, exports, TLS extents and
callback counts with changed image layout.

The owner approved the Fairfax Ruins playtest on Proton. The startup log
confirmed all three paths active with MT rendering disabled. The
[sample comparison](fnv_location_performance_static_audit.md#onhitwith-action-index)
measures the script lookup change. It does not isolate the effects of
lighting or exterior culling.

The [render pass optimizations](fnv_location_performance_static_audit.md#render-pass-processing)
append default-on `performance.render_passes` and `performance.shader_setup`
booleans to the core and helper configuration. The core applies three
batch and command replacements and five shader setup replacements after
multibound loop setup and before object lighting at the pre-CRT barrier.
Each checks the original bytes independently. Descriptors and dashboard
probes are static.
No new constructor, worker, callback, lazy initialization, per-frame
storage or post-startup code write is required. The helper edits the
restart settings through the existing configuration path. Offline comparison
found unchanged imports, exports, TLS extents and callback counts with
changed image layout. The owner approved the Proton playtest. The startup
log confirmed all three render pass and five shader setup sites active.

The [scene update optimization](fnv_location_performance_static_audit.md#scene-updates)
uses one default-on restart switch in core and helper. At the pre-CRT
barrier the core applies six checked windows in one transaction after
room admission and before texture creation. These cover downward traversal,
world composition, two transform windows, matrix products and the shared
float adapter. Point rotation stays native. The core initializes the
immutable CALL displacement and window descriptors at the barrier. The
float bridge checks the native path before taking the finite shortcut,
with no lazy setup at first use. The helper only describes
and edits the setting. The scene module owns both independent installers
for room admission and scene updates. The second December 28 profile
observed the earlier three-window build in gameplay with activation before
engine ready. Extending the group adds static signatures, validation
reads and patch writes at that same barrier. No config layout, startup
order, TLS owner, worker, constructor or helper registration changes.
The offline comparison found unchanged imports, exports, TLS extents
and callback counts with changed image layout. The user confirmed playtest
acceptance for the expanded group on 2026-12-28.

The [Atom encounter expansion](atom.md#encounter-expansion-and-startup)
increased the size of the shared encounter owner constructed during Load.
After two startup faults at the documented visitor, Atom moved placement
buffers to gameplay and restored the earlier allocation size. The user
confirmed playtest acceptance on 2026-12-28. The precise coupling to the
invalid worldspace pointer remains unknown.

The [actor scan, node visibility and vertex stream settings](fnv_location_performance_static_audit.md#actor-scans-node-visibility-and-vertex-streams)
add three independent default-on restart switches to the core and helper. At
the pre-CRT barrier, after render passes and before object lighting, the
core prepares three independent transactions with static descriptors and
branch displacements. The stream group selects its packet bridge once
in a const-initialized OnceLock. Two extra signature reads decide whether
the caller frame and return path allow a direct clean return.
At Ready it publishes the verified node slots and
checks ownership. Only committed slots qualify for one recovery attempt
each on a subsequent post-join check. Code writes end at the barrier.
The helper edits each setting through its existing configuration path.
The December 29 offline comparison found unchanged imports, exports, TLS
extent and callback counts with changed image layout. There is no new
worker, TLS owner, helper registration or startup phase. The owner
approved the playtest on 2026-12-30.

The [compact D3DX cache](fnv_parallel_texture_loading_plan.md#appendix-a-d3dx-result-cache-implemented-2026-12-11)
adds an optional budget field to the raw configuration reader. The core
still publishes one u32 limit and patches the same call at the pre-CRT
barrier. The first texture creation with a device starts one writer before
DeferredInit. It now tracks pending saves, inventories completed entries
and can compact an oversized directory during loading. The helper changes
the dashboard description only. The core and helper retain the same
imported symbols per library, exports and TLS footprint. Import order and
image layout changed. The user approved the compact cache after runtime
testing on 2026-12-30.

The follow-up texture cache changes stream module bytes for the first
device fingerprint and make large texture allocations fallible. They
retain the existing hook, writer, configuration, helper and lifecycle
boundaries. Compared with the deployed core, the offline build retains
the same imported symbols, exports, delay imports and TLS footprint.
Import order and image layout changed. The user approved the cache
hardening after playtesting on 2026-12-30.

The [timed actor scan](fnv_location_performance_static_audit.md#timed-low-process-scan)
checks the native hour comparisons, list-tail copy, deadline code and
cleanup iterator before installation.
A seven-byte window skips unused deadline setup during sleep. It shares
the scan transaction and uses the existing counter import. The list
window binds one call to the SIMD helper at scan entry. The core retains
the relocated bytes and patch descriptors for rollback and live checks.
The owner approved the actor scan after playtesting on 2027-01-01.

The [scene and render revision](fnv_location_performance_static_audit.md#scene-render-sound-and-low-process-measurements)
adds one scene window and one batch argument window.
[Sound volume](fnv_audio_research.md#sound-volume)
adds two checked windows and one installation result under the existing
voice setting. The core uses static descriptors and temporary transaction
storage at the existing pre-CRT installation points. No change to settings,
workers, helper registration, callbacks or installation order. The core
comparison with the profiled deployment found unchanged imports, exports,
delay-import directory, TLS extent and callback count with changed section
layout. Proton load-to-gameplay acceptance is pending.

Detailed OMV incidents remain in
`docs/graphics_fnv_atmosphere_startup_crash_errata.md`. This document owns the
repository-wide causal and response contract.

### Pending 2026-08-15 actor-container load guard audit

The accepted startup baseline for the August 15 actor-container incident is
the core DLL with SHA-256
`d1e32fed25f4cfdda6fd08b09f98a8edb2a4bb29125b199d7e1309cfa1879d43`.
The deployed and release-target copies matched when the incident was
preserved. That artifact reached gameplay, rendered 174,000 Presents, and ran
for 1:02:48 before a quickload entered the unrelated Character inventory crash
at `0x004D1509`. It therefore provides direct load-to-gameplay evidence for
the pre-Deferred startup footprint even though its later load behavior is the
subject of the fix.

Before implementation, the then-current uncommitted deployment was separately
snapshotted with SHA-256
`778c7855531a0f23411f89cdc27b7d771aaff6163b0a49a8636eeb51dd900644`.
It contains unrelated user work and is not promoted to an accepted startup
baseline without the user's playtest result.

The actor-container correction adds two `Rel32CallHookContainer` statics and
two direct-call activations inside the existing core save-integrity startup
transaction. It does not add a dependency, PE import, TLS callback, thread,
worker request, configuration field, parser, preset payload, file scan, or new
startup phase. The load owner is still activated last. PE imports, TLS,
sections, and the built DLL hash must be compared with the preserved
pre-change deployment after the release build. Static agreement remains
insufficient: BaseObjectSwapper must be installed for repeated cold
launch-to-gameplay and quickload acceptance before this delta is called
startup-safe.

The release comparison produced core SHA-256
`f15bee5d6473ecdbd442ec9c42f251119a455c5056f1dc9483549250c00ca70f`.
The complete imported DLL/symbol sequence remains identical at 368 entries.
The `.tls` section remains eight bytes and the callback set is unchanged:
Rust's Windows TLS guard plus the three established MinGW dynamic TLS
callbacks. Section addresses and sizes moved as expected from the new code and
static hook containers; that layout delta is exactly why the runtime gate
above remains mandatory.

## Mandatory future-change protocol

### 1. Establish the accepted baseline first

Before changing any pre-DeferredInit footprint, record:

- the last commit and exact DLL hashes that passed a representative Proton
  load into gameplay;
- the relevant successful log markers and their order;
- the configuration/preset schema and shipped payload version;
- the owning DLL's imports, TLS size/callbacks, and relevant static sections;
- which process-owned preparation, scans, workers, and engine publication
  already occur before DeferredInit.

For OMV, commit `9975b2e` is the load-to-gameplay-playtested startup baseline
established by the 2026-08-10 motion-blur correction unless a later accepted
baseline is recorded. The current uncommitted phase-capability/dashboard
relocation is explicitly not a baseline regardless of its static test results.

### 2. Diff the complete footprint, not only executed Rust calls

A review must list every added, removed, reordered, or first-touched item in
the plugin-load-to-DeferredInit interval:

- direct and transitive PE imports, delay imports, and loaded DLLs;
- `.tls` size, TLS callbacks/destructors, and `thread_local!` values;
- CRT constructors/destructors and static initialization;
- `LazyLock`, `OnceLock`, mutex, condition variable, or other owner first use;
- `.data`/`.bss` growth from large embedded state;
- allocation-heavy parsing, serialization, migrations, maps, strings, and
  filesystem scans;
- thread creation, worker wakeups, task queues, log consumers, and timers;
- configuration struct layout, schema, manifest, preset, shipped TOML, and
  migration changes;
- atomics/mailboxes that publish engine ownership, readiness, hook admission,
  or scene requirements;
- helper/core/module ownership moves and static-library feature changes;
- message registration/forwarding and startup callback order;
- linker settings, dependency feature changes, LTO/codegen changes, or broad
  shared-wrapper additions which can alter final PE images.

"The new function is never called" is not a safety argument. The registry
incident proved that a shared wrapper can change the helper import table with
no helper source call. The TLS incident proved that render-only intent can
change process startup before a render callback executes.

### 3. Preserve established phase and ABI shape

- Keep the pre-Deferred path frozen unless the feature strictly requires a
  change there.
- Stage engine-facing state and publish it only at its already-proven lifecycle
  boundary.
- Preserve released configuration fields, order, types, schema, built-in
  payloads, and migrations unless explicit schema evolution has its own
  startup-safety design and runtime acceptance.
- Keep compatibility-only fields inert rather than deleting them from the
  startup value graph.
- Do not add TLS or first-touch a lazy owner merely to cache future runtime
  work.
- Keep large runtime state lazy and owned only after the established boundary.
- Keep core-only FFI wrappers isolated so static linking cannot add imports to
  another final DLL.
- Keep the xNVSE helper thin and preserve its accepted load callback, import
  table, TLS footprint, and event order.

An xNVSE lifecycle API can express local ownership, but it cannot repair or
stabilize an unrelated plugin's stack object. Do not introduce a repository-
wide type-system or phase-token redesign in response to this crash.

### 4. Correct only the new delta

When a previously accepted build begins failing with this signature:

1. Stop feature expansion.
2. Confirm the fault address and the last successful startup log marker.
3. Prove whether DeferredInit was reached.
4. Compare the failing artifact with the accepted parent artifact, including
   imports, TLS, sections, exported ABI, config shape, and startup call order.
5. Enumerate only changes capable of occurring before the missing marker.
6. Remove or restage the smallest new unsafe delta while keeping the requested
   feature and all previously accepted preparation/order.
7. Do not tune code that never executed and do not intervene in the external
   faulting mod.
8. Build once after focused offline checks, then hand off the Proton playtest
   to the user.

Broadly moving established workers, parsers, shader preparation, dashboard
ownership, or APIs later is not a surgical correction. It creates another
unreviewed footprint and can merely change which garbage value occupies the
external stack slot.

### 5. Treat static validation as necessary but insufficient

For an affected code change, static acceptance must include:

- focused behavioral lifecycle and ownership tests plus PE/config artifact checks;
- strict config/preset round trips and compatibility shape checks when
  configuration is touched;
- tests or PE inspection for imports, TLS callbacks, sections, exports, and
  core/helper ownership when linkage changes;
- the affected supported-target suites;
- the complete `i686-pc-windows-gnu` release build;
- `cargo fmt --all -- --check` and `git diff --check`;
- a final diff against the accepted baseline's complete pre-deferred footprint.

Tests must enforce a known invariant; they are not a substitute for the actual
guard, which is preserving the accepted startup footprint.

### 6. Require runtime closure

Follow the user-only runtime policy in [`AGENTS.md`](../AGENTS.md). For a
pre-Deferred footprint change, the user runs a normal Proton load-to-gameplay
playtest with the representative large modlist, including BaseObjectSwapper as
an environmental stressor, and confirms the result. The behavior-preserving
exception in the root policy applies when evidence proves the change preserves
startup behavior.

Acceptance requires:

- the deployed DLL hashes match the reviewed release artifacts;
- xNVSE completes plugin initialization;
- Psycho logs reach `[EVENT] Game engine ready`;
- OMV logs reach its DeferredInit world publication and deferred-hook marker
  when OMV is in scope;
- the game reaches normal gameplay and the changed feature works;
- CrashLogger contains no `BaseObjectSwapper +0x4990` failure;
- at least three cold starts pass when the preceding failure was intermittent
  or stack-layout-sensitive.

Record the accepted commit, hashes, log paths, and playtest result in the
owning feature document and, when the startup baseline changes, in this
contract. A passing launch is runtime observation for that artifact and
modlist; it does not prove the external C++ defect ceased to exist.

## Triage exclusions

If the log stops before DeferredInit, do not investigate or change:

- shaders, render-target formats, D3D9 state, depth providers, RESZ, or GPU
  policy;
- Present, Reset, scene, draw, or gameplay hooks which were not installed;
- post-Deferred workers, engine publications, or UI behavior;
- allocator OOM recovery when memory use is plainly low;
- BaseObjectSwapper code, data, configuration, or load order.

Investigate only the failing Psycho artifact's pre-Deferred delta until that
delta is restored or directly proven irrelevant.

## Proven facts, inference, and open limits

### Proven

- The faulting instruction is BaseObjectSwapper RVA `0x4990` and dereferences
  `currentWorldspace` as a `TESWorldSpace`.
- The researched source and installed binary have two constructor paths which
  leave `currentWorldspace` and/or `currentRegionList` indeterminate.
- Observed invalid worldspace values include `1`, `4`, and `6`.
- The fault occurs before DeferredInit and before OMV render hooks execute.
- Multiple Psycho changes altered whether the external defect manifested.
- Static tests and successful release builds did not predict the latest
  failure.
- No evidence requires or authorizes Psycho to change another mod.

### Reasoned inference

- Psycho's loader, TLS, layout, allocation, parsing, or worker deltas changed
  the prior contents of BOS's uninitialized stack slot or its timing.
- The changing small values across builds strongly support uninitialized data
  rather than a stable dangling `TESWorldSpace` pointer.
- Each documented surgical A/B correction removed the relevant Psycho-side
  trigger without repairing the external object.

### Not proven

- Psycho directly wrote into BaseObjectSwapper-owned memory.
- The `std::variant` object itself was corrupt.
- Wine/Proton implements the relevant C++ behavior incorrectly.
- One allocator mode, display mode, GPU, monitor count, or registry value is
  the root cause.
- A generic libnvse API can make arbitrary third-party native code safe.
- A single successful launch guarantees every future binary layout is safe.

## Maintenance rule

This contract must not be weakened, replaced by a mod-specific workaround, or
reduced to a test-only rule. Update it only with new source, binary, log, A/B,
or playtest evidence, and keep fact, inference, and runtime observation
separate.

The durable Psycho guarantee is narrow and enforceable: future changes must
preserve the accepted pre-DeferredInit footprint or prove and playtest the
smallest necessary delta. Psycho remains mod agnostic and never intervenes in
the third-party faulting module.
