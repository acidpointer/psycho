# Runtime occlusion-plane injection: implementation plan

Status: enabled by default; explicit false disables it. The ownership repair
was committed as `129fc60` after the owner reported no crashes. The authorized
[post-review work](#12-post-review-correctness-and-performance-plan) is implemented
under the same explicit no-runtime-test authorization.
It preserves graph ownership, publisher synchronization, native side policy,
shared plane cap and default neighbor radius zero.

The collector fits rectangles to live opaque static geometry and checks triangle
coverage before native creation. Local mesh analysis is content-validated and
reusable; disk data never authorizes world placement. Optional neighbors require
settled records and freshly matching source inputs. Collection, coverage and
completion yield across frames under a soft 1 ms target. Native acquisition,
one mesh, one face, publication and destruction are not hard latency bounded.
See sections 4.3, 5.3 and 12 for ownership, budgets and qualification limits.
No game run, image-correctness acceptance or FPS claim accompanies this work.
Companion to
[runtime visibility injection research](fnv_runtime_visibility_injection_research.md).
Address evidence is in
[runtime visibility injection contract](../analysis/radare2/output/fnv_runtime_visibility_injection_contract_20261017.txt)
and
[cross-cell visibility contract](../analysis/radare2/output/fnv_runtime_occlusion_grid_contract_20261019.txt).

Executable: `fnv_reverse/FalloutNV.exe`, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`,
PE32 x86, image base `0x00400000`. Reverify every address and byte signature
before implementation.

## 1. Goal and scope

Inject offline-generated `BSOcclusionPlane` objects into the engine's native
occluder list at runtime for cells that lack authored visibility data. Target
the Fairfax exterior groups first; keep the design general enough for other
exterior cells and for uncovered interiors later.

In scope:

- runtime creation, ownership, insertion and removal of `BSOcclusionPlane`;
- a per-frame cell/scene-graph reconciliation on the core's native
  `WorldFrame` lifecycle event;
- an offline generator that emits per-cell plane data for later injection;
- configuration, logging and failure containment.

Out of scope:

- runtime room/portal injection (option D of the research document);
- any modification of authored `XOCP`/`XPOD`/`XMBO` content;
- mod detection or per-mod compatibility paths;
- changing `bEnableBoundingVolumeOcclusion` or any native default.

## 2. Closed knowledge

All addresses below are for the supported executable. The evidence file
contains the excerpts and byte signatures.

### 2.1 The engine's own XOCP creation path

The reference `XOCP` subrecord handler is at `0x0041617A`. It:

1. allocates `0xFC` bytes with the game allocator `0x00AA13E0`;
2. constructs the plane with `0x00C335D0` (a default `BSOcclusionPlane`
   constructor variant: vtable `0x101E794`, six planes at `+0x44`, default
   size from `0x0101B268`, default position from `0x011F426C`, identity
   rotation from `0x011A9448`, `+0x40 = 0`, `+0xEA = 1`, `+0xEC..+0xFB = 0`);
3. calls `0x00416A30` to copy two floats to `+0x14`/`+0x18` (native
   half-extent X/Y; the runtime size is the full extent and is halved at
   this boundary);
4. calls `0x004169F0` to copy three floats to `+0x08` (position);
5. calls `0x004168A0` to build a 3x3 rotation matrix from an axis-angle pair;
6. calls `0x00416A70` to copy the nine matrix floats to `+0x1C`;
7. attaches the plane through `0x00422150` as extra-data type `0x71`.

The three setters set dirty bytes `+0xE4` and `+0xE5`; `0x00C33870` rebuilds the
camera-dependent planes when `+0xE5` is set. No global or static state is
written by these functions except the dirty flags.

### 2.2 XOCP field order (closed)

`XOCP` is 36 bytes, nine little-endian floats:

| Float | Meaning |
|---:|---|
| 0 | size X (native half-extent) |
| 1 | size Y (native half-extent) |
| 2 | position X |
| 3 | position Y |
| 4 | position Z |
| 5 | axis X |
| 6 | axis Y |
| 7 | angle (radians) |
| 8 | axis Z |

`0x004168A0(matrix, angle, axis_x, axis_y, axis_z)` builds the axis-angle
rotation matrix used by authored `XOCP` records. This matches the observed
payloads, e.g. `(0,0,1,1.5708)` is a 90-degree rotation about +Z. The runtime
generator emits ready rotation matrices instead.

### 2.3 Orientation

A `BSOcclusionPlane` is a rectangle in its local **XZ** plane with local **Y**
as the normal. `0x00C35C10` builds the four corners as `position +/- sizeX *
M*(1,0,0) +/- sizeY * M*(0,0,1)`, so the `+0x14`/`+0x18` fields are
half-extents. The generator therefore stores matrix columns `(tangent A,
normal, tangent B)`; the old `(tangent A, tangent B, normal)` order put the
face normal into the rectangle's local Z axis and made the plane edge-on.
`0x00C33870` builds the camera-dependent frustum from the camera and those
corners and has separate code paths for the camera being on either side of the
rectangle. `0x00C358A0` short-circuits to true when the constructor's `+0xEA`
flag is set, which it is for planes created through `0x00C335D0`; the authored
`XOCP` planes therefore behave as two-sided windows. The runtime clears the flag
on every face-derived plane (section 19). Support proves source triangles from
the outward side only, and no box thickness or hull test proves that the
source is drawn from behind. Only camera-scoped planes keep the flag, because
their admission guard certifies the camera side. With the flag clear,
`0x00C358A0` then runs the side test:
`0x00C35C10` produces `p0 = +A+B`, `p1 = +A-B`, `p2 = -A-B`, `0x00A699D0`
computes `(p1-p0) x (p2-p1)` (the stored local +Y column), and `0x0049DA80`
activates the plane when the camera is on that plane's negative side. The
builder therefore stores the inverse of the geometric outward normal so the
one-sided path activates only while the camera is outside the solid face. The
occluded volume is the pyramid from the camera through the rectangle; the
stored normal selects the active side when `+0xEA` is clear. The owner's visual
check remains required.

The native admission byte sequence computes
`+0x40 = ((frustum_test & side_test) == 0) + 1`. The bound consumer accepts
state 1 only, so both tests must succeed. `0x00B5AD91` ANDs their results,
`0x00B5AD98`/`0x00B5AD9B` compute the state, and `0x00B5BC60` rejects state 2.
The previous assertion that the side policy cannot affect visible rectangles
inverted this condition. It is not authority for changing the side policy or
normal convention. The frustum producer still handles both camera sides;
that does not bypass the earlier admission gate. See
[verified admission instructions](../analysis/radare2/output/occlusion_admission_review_20261104.txt).

`0x00C33870` builds that pyramid as six planes: the rectangle's own plane plus
four side planes `(edge_i, edge_i+1, camera)`, with the mask at output `+0x60`
set to `0x3f`. There is **no far plane**, so the occluded volume is the infinite
pyramid from the camera through the rectangle. `0x00B5BBE0` walks the occluder
list once per scene-node bound and `0x00C47150` culls the bound when it is fully
inside all six planes. Two consequences drive the tuning: a rectangle's
**angular size from the camera** is what culls (a larger or nearer rectangle
subtends more and rejects more bounds), and the pair predicate is a short
(~50-instruction) test, so the `bounds x planes` cost is small relative to the
draw work it rejects. This is why the plane size, the coplanar merge and the
per-cell cap are the effective levers, and why they are set generously by
default.

### 2.4 Scene graph and the occluder list

- `0x00450B80(0)` returns the scene-graph owner; `owner + 0x1E0` is the world
  scene graph.
- The occluder list is `scene_graph + 8`. List layout: `+0` head, `+4` tail,
  `+8` count; node layout: `+0` next, `+4` prev, `+8` plane pointer.
- `0x00C5AE70(scene_graph, plane)` allocates a node from `0x0043A010` and
  appends it through `0x00559A70`. It does not retain the plane.
- `0x004A49E0(list, node)` is the node free (`ret 4`): it zeroes `node+8` and
  returns the node to the native pool; it does not release the plane. The
  engine's `0x004EDF00` removes and frees the list tail, not a specific node,
  so the runtime unlinks its tracked node in Rust and calls `0x004A49E0`.
  `0x004ED900(list)` frees every node.
- The plane is a `NiRefObject`: its count is the dword at `+4`. The runtime
  increments it with one atomic operation and decrements it with one atomic
  operation. On the decrement-to-zero transition it calls the object's
  `DeleteThis` virtual (`vtable+4`), which runs the scalar deleting destructor.
  This mirrors the engine's `0x0040F6E0`/`0x00401970` exactly but does not call
  those entries.
- This is deliberate: performance mods commonly replace `0x0040F6E0` in place
  with an inlined `lock xadd` form. A 2026-10-17 runtime log from the owner
  showed exactly that patch at `0x0040F6E0`; the old exact-byte gate disabled
  the whole feature. The runtime now owns the documented `NiRefObject`
  semantics and is independent of the patched entry.
- The engine's list clear on scene-graph destruction (`0x00C5AE34`) zeroes
  `node+8` before freeing, so a plane we own stays alive until we decrement it.

### 2.4.1 The native visibility pass covers the whole loaded grid

The occluder list is scene-graph-global, and the exterior visibility pass walks
every loaded grid cell, not only the player's cell:

- `0x0086EBF5` calls `0x00B5AC90(camera)` once per frame to update each plane's
  `+0x40` admission.
- The exterior branch of `0x0045B070` reads the loaded grid and calls
  `0x004BA490(gridCellArray, x, y)` for every slot of the whole grid.
- `0x0084E3A0` returns `*(gridCellArray + 0xC)` (the grid size, `uGridsToLoad`);
  `0x004BA490` bounds both coordinates to `0..gridSize`, indexes
  `gridCells[gridSize * x + y]` at `gridCellArray + 0x10`, and returns the
  `TESObjectCELL*` slot. `TES` is the singleton `*(0x011DEA10)` and its
  `gridCellArray` is at `TES + 0x08`.
- The caller skips a null cell and otherwise tests the cell's render containers
  (`0x00456FC0(cell, 7)` and `0x00456FC0(cell, 2)`) through `0x00B5BBE0`.
- `0x00B5BBE0` reaches the same scene-graph list at `owner + 0x1E0`, `+8`, and
  calls `0x00C47150` for every record whose `+0x40` is 1 until one contains the
  bound.

Consequences for the collector:

- A plane generated from any loaded cell is a valid occluder for the same
  scene graph. Limiting collection to `player->parentCell` left the large
  statics in the adjacent cells uncovered even though the engine was rendering
  and culling them.
- The engine's grid is a square loaded-cell array centered on the player. The
  optional neighborhood is every non-null slot whose cell coordinates are within
  the configured Chebyshev radius of the player's cell; the default radius `0`
  preserves the player-cell-only behavior.
- **Neighbors are cache-only.** Generating a neighbor from its live meshes on a
  frame path caused 1-4.5 ms `frame work` spikes (a 2026-10-18 owner log shows
  `frame work 4487 us`) and a measured FPS regression. A cell is now generated
  only while it is the player's own cell; afterwards its complete cache entry is
  reused by key. The neighborhood rebuild reads the grid array and the cache, not
  a neighbor cell's object list.
- The number of injected planes is not multiplied by the number of cells. The
  per-cell sets are candidates; one shared `occlusion_planes_max_per_cell`
  budget is scored and capped, so the native `bounds x active occluders` cost
  stays at the previous bound.
- Off-thread generation is rejected: the walk reads engine-owned `TESObjectCELL`
  and `Ni*` memory that the engine mutates and frees on the main thread. A worker
  thread would race with cell streaming and 3D attach/detach and could read freed
  memory. The pure-Rust scoring is small and is not the cost.

Evidence: [cross-cell visibility contract](../analysis/radare2/output/fnv_runtime_occlusion_grid_contract_20261019.txt).

### 2.5 Player, cell and worldspace

- Player: `*(0x011DEA3C)` (`TESObjectREFR`/`Actor`).
- Current cell: `*(player + 0x40)` (`TESObjectREFR::parentCell`).
- Cell FormID: `*(cell + 0x0C)` (`TESForm::refID`).
- Interior flag: `*(u8*)(cell + 0x24) & 1`.
- Exterior grid: `*(i32*)(cell + 0x48)`, `*(i32*)(cell + 0x4C)`.
- Worldspace: `*(cell + 0xC0)`; its FormID is at `+0x0C`.
- `0x00702360` is a menu-mode predicate, not a loading-only predicate. The
  injector uses xNVSE's explicit presentation-phase payload, not this menu
  predicate or an inferred cell-state value, for loading admission.

### 2.6 Host events

Since 2026-12-19 the core sources these events from its own native call-site
hooks; the helper forwards nothing. The sites, ordering proof and parity with
the former xNVSE messages are in [`core_engine_lifecycle.md`](core_engine_lifecycle.md).

| `EngineEvent` | Former xNVSE message | Use |
|---|---|---|
| `Ready` | `DeferredInit` | mark ready, record the main thread, read data |
| `WorldFrame` | `OnFramePresent`, normal | per-frame cell/scene-graph check |
| `StandaloneMenuFrame` | `OnFramePresent`, loading | invalidate |
| `WorldUnload` | `PreLoadGame`, `ExitToMainMenu` | invalidate, request a cache save |

`perf::observe_event` routes them to `occlusion_planes::observe_event`.

### 2.7 Function byte signatures

First-byte signatures were captured and are in the evidence file for:
`0x00AA13E0`, `0x00C335D0`, `0x00416A30`, `0x004169F0`, `0x00416A70`,
`0x004168A0`, `0x00C5AE70`, `0x004A49E0`, `0x00450B80`, `0x004A5FF0`.
The runtime uses `0x00C335D0` plus setters and `0x004A49E0`; `0x004A5FF0`
remains a documented alternative constructor. The refcount entries
`0x0040F6E0`/`0x00401970` are deliberately not in the signature gate; the
runtime manages the `NiRefObject` field and `DeleteThis` slot directly.

## 3. Architecture

```
live cell (main thread, on a cell change)
  cell->objectList -> STAT/SCOL/MSTT references
  OBND (base form) + loaded NiNode world transform
  IsNode / IsGeometry virtuals, alpha and skin checks
        |
        v
  conservative face rectangles (position, size, matrix)
        |
        v
psycho-engine-fixes
  performance.occlusion_planes=true
  perf::observe_event -> occlusion_planes::observe_event
        |
        v
  Ready              : ready, load cache
  WorldFrame         : reconcile(player, cell, scene_graph)
  StandaloneMenuFrame,
  WorldUnload        : invalidate; next WorldFrame unlinks and releases
        |
        v
  native BSOcclusionPlane in scene_graph+8
```

Two native append caller bridges serialize publication with injector list
maintenance. The module calls verified getters/constructors and manages its
own planes and graph reference. The runtime collector reads the current cell's
reference list under its native lock and reads admitted static node transforms.

## 4. Runtime module design

### 4.1 Files

- `psycho-engine-fixes/src/mods/perf/occlusion_planes/mod.rs` - install,
  config, event routing, logging.
- `.../occlusion_planes/contract.rs` - addresses, byte signatures, ABI types,
  capability checks and live-scene offsets.
- `.../occlusion_planes/raw.rs` - volatile engine-memory readers.
- `.../occlusion_planes/data.rs` - cell keys and plane records.
- `.../occlusion_planes/runtime_generate.rs` - live cell occluder collection
  and conservative face-rectangle generation.
- `.../occlusion_planes/runtime_generate_work.rs` - resumable merge and top-K selection.
- `.../occlusion_planes/runtime_generate_cache.rs` - bounded owned local analysis,
  validated persistence and real-asset/file-path regressions.
- `.../occlusion_planes/cache.rs` - ephemeral loaded-neighborhood world records
  and weak source provenance.
- `.../occlusion_planes/runtime.rs` - lifecycle state, creation, insertion,
  scanning, removal, release.
- `.../occlusion_planes/tests.rs` - pure-logic tests for cell keys, the
  box-to-face transform, vertex support, the support-coverage gate and the
  one-sided camera contract.

Register in `perf/mod.rs` and `startup.rs` behind the config flag.

### 4.2 ABI types

```rust
type AllocFn      = unsafe extern "cdecl"    fn(usize) -> *mut c_void;          // 0x00AA13E0
type CtorFn       = unsafe extern "thiscall" fn(*mut c_void);                   // 0x00C335D0
type SetSizeFn    = unsafe extern "thiscall" fn(*mut c_void, *const f32);       // 0x00416A30, native half-extents
type SetPosFn     = unsafe extern "thiscall" fn(*mut c_void, *const f32);       // 0x004169F0
type BuildRotFn   = unsafe extern "thiscall" fn(*mut f32, f32, f32, f32, f32);  // 0x004168A0
type SetRotFn     = unsafe extern "thiscall" fn(*mut c_void, *const f32);       // 0x00416A70
type AppendFn     = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);      // 0x00C5AE70
type FreeNodeFn   = unsafe extern "thiscall" fn(*mut c_void, *mut c_void);      // 0x004A49E0
type SingletonFn  = unsafe extern "cdecl"    fn(usize) -> *mut c_void;          // 0x00450B80
type DeleteThisFn = unsafe extern "thiscall" fn(*mut c_void);                   // vtable+4
```

The refcount is not a called engine entry. The runtime uses one atomic add and
one atomic subtract on the object's `+4` field, and calls `vtable+4` when the
subtract returns one (the old value). This is the exact `NiRefObject` contract
implemented by the engine's own retain/release and is immune to mods that
inline or replace those entries.

`+0xEA` is not a called engine entry either. The constructor sets it to 1
(two-sided). `create_plane` keeps that only for camera-scoped records, whose
admission guard certifies the camera side. For every face-derived record
`create_plane` writes 0, and `0x00C358A0` then builds the plane through
`p0 = +A+B`, `p1 = +A-B`, `p2 = -A-B`, computes `(p1-p0) x (p2-p1)` and
activates the plane while the camera is on that plane's negative side. The face
builder stores the inverse of the geometric outward normal so the one-sided path
activates on the outward side. This is the engine's own per-frame camera-side
rejection.

Node removal is done in Rust using the proven list layout (list `+0` head, `+4`
tail, `+8` count; node `+0` next, `+4` prev, `+8` plane). Unlink the tracked
node, decrement the count, then call `0x004A49E0(list, node)` (`ret 4`, known
callee cleanup) to return the node to the native pool. The engine's
`0x004EDF00` is not used because it removes the tail rather than a specific
node.

`BuildRotFn` is called with `ecx = matrix`, then `angle`, `axis_x`, `axis_y`,
`axis_z`, matching the engine call site at `0x0041627F`.

### 4.3 Lifecycle

State:

```text
Uninitialized -> Ready (DeferredInit)
Ready -> Active (first frame with a player, cell and scene graph)
Active -> Active (same target, no rebuild)
Active -> Reconcile (target changed, or a settle retry is due)
Active -> Reset pending (loading/unknown/load/new/exit: invalidate epoch only)
Reset pending -> Ready (normal main presentation: unlink + release owned state)
```

Normal presentation admits native work only on the `Ready` (main) thread after
pre-publication native publishers drain. Pending world invalidation retires the
owned graph before player/cell lookup. A target contains the world epoch, full
`CellKey`, current cell address and current graph address. Stored addresses are
comparison tokens, never resumable borrowed engine pointers. Target confirmation
still suppresses cell-seam flapping. A changed cell address requires fresh input,
even when its logical key matches.

A confirmed target always captures live sources. Completed generation and
pending slices have distinct outcomes: only completion spends a settle attempt.
Equality compares sorted full plane descriptors, including actual native side
policy; 32-bit hashes and rounded confidence cannot establish semantic equality.
A repeatable set with no observed unavailable input or truncation ends settling.
Empty or unavailable scans keep five fast retries followed by a cold retry at
the existing 1,800-frame cadence. A stable hard-limited result with no observed
missing source data switches directly to that cold cadence, without being
marked complete. Completeness records observations
of that pass; it does not prove arbitrary future script-driven 3D immutability.

Desired records survive native allocation failure separately from tracked native
objects. Periodic presence repair can recreate a missing subset, including zero
successful allocations, without mesh regeneration. The diff scans the native
list once and reuses Rust scratch. Borrowed node addresses are cleared before
publication unlock. Native object identity and authored list entries are kept.
Graph release stays outside tracking/publication locks.

A neighborhood description reads loaded identities only. Optional neighbor reuse
requires complete ephemeral records plus fresh matching reference membership,
geometry input, instance transform and source eligibility. Validation copies
admitted native input in bounded slices but runs no coverage or merging. Default
radius zero bypasses it. A new target discards previous neighbor admission;
world invalidation clears every world placement. No neighbor is generated merely
to fill the optional union.

### 4.3.1 Resumable, frame-budgeted generation

Each acquisition resolves current eligible reference membership under CellRefLock.
Ineligible actors/transients cannot emit planes; their changes do not invalidate
work when the admitted static membership remains the same. At the unchanged raw
reference cap, changes to that admitted prefix still require revalidation.
Relinking without eligible membership change cannot skip work; a relevant change
restarts owned results. Initial and restarted admission preserve native list order;
only the equality copy is sorted. CPU-only frames do not acquire the cell lock or
walk native lists. Relevant membership is validated again before publication. A partial reference rewalks its hierarchy and checks the saved address
prefix against freshly encountered objects. Only comparison tokens survive a
slice. Native geometry arrays are copied into bounded Rust-owned surfaces before
releasing the lock; CPU analysis never borrows an engine mesh across frames.

Acquisition targets 96 eligible references and a soft 1 ms elapsed budget, under
the existing total input limits. The old triangle-coverage chunk no longer limits
inexpensive native copying. Admission checks precede the cell lock; an admitted
bounded unit makes progress after the lock even if waiting or enumeration spent
the target. Owned coverage starts only with time remaining, then yields between
faces. Grouping, merge comparison/emission and top-K selection advance in batches
of 96 operations. One mesh, face, wait or native call can exceed the target; no
hard frame-latency guarantee or reduction of coverage is claimed.

Opening recovery uses a fixed-stack histogram: 16 row passes replace 136 suffix
row passes and their allocations. The first complete histogram sweep already
finds the maximum; preserving its stack order and strict improvement rule keeps
the original bottom/right/pop-order tie. Already-covered mask cells skip repeat
containment queries. Scratch is reused; projected-triangle materialization is not
retained without a repeatable cold-path improvement.

### 4.3.2 Completion and timing boundaries

Merging retains its three passes and total 30,000-pair budget, but grouping and
comparison now yield instead of landing on one completion frame. Exhaustion
keeps remaining rectangles unmerged. Selection retains stable score ties and
uses streaming top-K; only the configured cap (at most 256) is sorted finally.
The existing offset/gap/angle merge tolerances do not prove an exact geometric
union; their conservativeness remains a research gate before expanding coverage.

Generation timing includes lock acquisition, capture, owned analysis, merge,
selection and source-certificate preparation. The outer frame warning also
includes neighborhood work, native publication and checkpoint preparation. Its cooldown
advances on normal admitted frames. Native publication remains atomic; its
creation/destruction cost is unmeasured in the game and is not claimed bounded
by 1 ms. Checkpoint preparation advances in idle frames, separately from generation
completion. File creation, writes, sync, rename and cleanup run on one background
writer and are not charged to the frame timer.

### 4.4 Data lookup

- Interior: `CellKey::Interior { form_id: u32 }`.
- Exterior: `CellKey::Exterior { worldspace: u32, x: i32, y: i32 }`.
- "Behave like exterior" interiors use the interior key.
- The generator returns a per-cell list of plane records. The per-cell list is a
  candidate set; the union of the whole neighborhood is scored and capped by one
  shared `occlusion_planes_max_per_cell` budget, so the injected plane count and
  the native `B*O` pair cost do not grow with the grid radius.

### 4.5 Configuration

Add to `PerformanceConfig`:

- `occlusion_planes: bool` (default `true`, owner-requested);
- `occlusion_planes_max_per_cell: u16` (default 128, clamped `1..=256`). It is
  both the per-cell generation cap and the shared injected budget;
- `occlusion_planes_grid_radius: u8` (default `0`, clamped `0..=2`). `0` is the
  player-cell-only behavior and the measured-safe default. `1` reuses the
  complete cache entries of the loaded 3x3 neighborhood and `2` the 5x5
  neighborhood. Neighbors are generated only while they are the player's cell;
  reuse performs bounded live source validation, without rectangle generation.
- `occlusion_planes_cache_path: String` (default
  `syringe/psycho_occlusion_planes.cache`);
- `occlusion_planes_debug_log: bool` (default `false`). Gates the verbose
  per-cell `scan`, `cell` and `presence` diagnostics; warnings and errors always
  log. Turn it on with `debug_log = true` only while investigating the feature.

Frame-path budget: every admitted frame checks the current cell identity and
its fixed-size hash, including when its address is unchanged. The presence
check runs every 30 frames and walks the
occluder list once (a single walk maps every linked plane to its admission
state), not once per tracked plane. While a generation is in flight the frame
path pays only one fixed slice (`GENERATION_REFS_PER_FRAME` references,
`GENERATION_TRIANGLES_PER_FRAME` triangles and `GENERATION_SLICE_BUDGET_MS`);
otherwise the generator and file writes only run on a target change or its
bounded settle window, and they never run for a neighbor cell. A grid
refresh check runs every 60 frames and is a few array reads plus cache lookups
when the grid changed, nothing otherwise. The per-frame neighbor path is one
atomic countdown decrement.

Config parsing happens at startup and changes the DLL's static/config layout,
so the startup gate in section 7 applies.

### 4.6 Logging and diagnostics

The verbose `scan`, `cell` and `presence` lines are gated by
`occlusion_planes_debug_log` (default off) and require `debug_log = true` as
well, so a default install stays quiet; warnings and errors always log. The
helper's **Runtime dashboard** shows the live state instead: the covered cell,
placed and camera-admitted rectangle counts, whether a cell is being measured,
the last rebuild summary, the cached-cell count, session
rebuild/cache-hit/created/removed totals and the per-cell budget. The core
publishes those as lock-free scalars in the dashboard snapshot (ABI version 6),
updated on the event thread only, so the sampling worker never walks the engine
list or touches engine memory. This replaced the removed debug overlay.

Stable tag `[OCCLUSION_PLANES]`. Log at `info` on install and cache load; log
at `debug` the scan counters and per-cell summaries. The `scan` line reports
`refs`, `not_stat`, `render_null`, `node_null`, `radius`, `no_vertices`,
`unavailable`, `no_triangles`, `horizontal`, `support`, `small`, `size`, `opening`, `distance`,
`faces`, plus
`mesh_area`, `rect_area`, `cap_drop`, `thin`, `low_cov` and `merge_ms`: the
admitted surface area, the merged rectangle area before the cap, the merged area
the cap dropped, the faces rejected because the rectangle covered a window,
doorway or other missing surface, the emitted faces each two-sided gate kept
one-sided, and the time spent in the quadratic coplanar merge. So the log shows
how much solid surface became occluders, whether the cap is the coverage limiter,
how many faces an opening rejected, which two-sided gate is limiting, and whether
the merge is the generation cost. The per-cell `cell`
line reports `key`, `cells`, `neighbors=K/N` (cached neighbor cells and their
candidate plane count), `candidates`, `selected`, `center`, `raw`, `injected`,
`reused`, `removed`, `cap`, `two_sided`, `cached`, `complete`, `gen_ms` and the
observer position.
The `scan` line includes `dist_max`, so a playtest can show which cell is being rebuilt, how
many planes kept the two-sided window, how long generation took, and why the
distance filter rejected candidates. A `presence` line is emitted only when the
engine-admitted plane count changes or a missing plane is repaired; it reports
`tracked`, `present` and `active`. An empty tracked set skips native presence traversal; a missing desired subset
still receives periodic repair. Route through
`libpsycho::logger::Logger` / `log`, never `println!`.

### 4.7 Failure containment

- If any signature or executable check fails, disable the module and keep the
  native list untouched.
- If the cache is missing/corrupt, log and regenerate.
- If allocation fails, skip that plane and continue.
- If the scene graph, cell or player is null, skip collection/injection.
  Pending cleanup of a strongly owned graph still finishes before those lookups.
- Never clear the whole list; only remove nodes whose `+8` matches a tracked
  plane.
- Injector engine calls run only in normal presentation on the DeferredInit
  main thread. The two native publication bridges run on their callers' threads
  and preserve the original provider, arguments and last-error behavior.

## 5. Runtime occluder collection

### 5.1 Inputs

- The loaded cell's reference list (`TESObjectCELL::objectList` at `+0xAC`).
- Each reference's base form (`+0x20`) and its `typeID` (`+0x04`).
- The reference's loaded node (`RenderState::niNode` at `+0x14`) and its world
  transform (`NiAVObject::m_kWorld` at `+0x68`).
- The `IsNode` (`vtable+0x0C`) and `IsGeometry` (`vtable+0x18`) virtuals.
- `NiGeometry` alpha (`+0x9C`), model data (`+0xB8`) and skin (`+0xBC`)
  pointers.
- `NiGeometryData` vertex count (`+0x08`), vertex pointer (`+0x20`) and
  compression flags (`+0x39`). The local/world sphere bound is no longer a
  plane source.
- `NiAVObject` world bound (`+0x20`, radius at `+0x0C`) for the cheap radius
  pre-filter only.

### 5.2 Pipeline

1. Resolve the candidate cell set. An interior contributes its own cell only.
   An exterior contributes the current cell plus every non-null loaded grid slot
   within the configured radius. The current cell is generated on the target
   change; a neighbor contributes only its complete cache entry and is never
   generated on this path.
2. On a generation pass, walk that cell's `objectList`; stop after a fixed
   reference or vertex budget.
3. Accept a reference whose base form is `TESObjectSTAT` or
   `BGSStaticCollection` and whose `parentCell` is null or the current cell.
   The collector reads the loaded 3D geometry, so the base-type gate only
   chooses what is worth walking. `BGSMovableStatic` is excluded because its 3D
   can move after the planes are created.
4. Resolve the loaded node. Reject it cheaply when the engine's world-bound
   radius is below the minimum.
5. Walk the node tree through the `IsNode`/`IsGeometry` virtuals. A transparent
   or skinned geometry is skipped individually. The `+0x9C` alpha pointer is
   trusted only when its vtable is `NiAlphaProperty`, so a shifted offset cannot
   reject the whole cell.
6. For each admitted geometry, read the uncompressed CPU vertices through a
   borrowed slice and reduce them to a **local** AABB. The slice read lets the
   compiler vectorize the copy; the reduction is a four-wide SIMD min/max
   (`wide`, portable SSE/AVX/NEON with a scalar fallback). Geometry whose
   vertices are compressed, unavailable or over budget is skipped; a sphere
   bound is never turned into a rectangle. Each geometry is treated on its own
   (never merged across an object), so a multi-part object contributes tighter
   boxes.
7. Reject a geometry whose world-space largest extent is outside
   `256..=8192` units.
8. For each local face, collect the vertices within 5% of that face and build
   their 2D convex hull. Fit the largest axis-aligned rectangle supported by
   the hull: a centered binary search plus a bounded 16x16 occupancy grid when
   the centered rectangle is missing or clearly smaller. Reject the face when
   the rectangle cannot cover at least 5% of the face. Skip faces whose world
   normal is nearly vertical (`|normal.z| >= 0.8`), which removes ground and
   roofs.
9. Verify the rectangle against the mesh's triangles. The support hull is
   convex, so it spans any hole; a rectangle that covers a window opening, an
   empty door frame or any missing surface would cull what is visible through
   it. The near-face triangles are projected to the face plane and the
   rectangle is reduced to the largest solid part: cells crossed by an opening
   boundary (an edge used by one near-face triangle) or not inside a triangle
   are excluded. A face with no solid part emits nothing. A geometry whose
   triangles cannot be read or cross-checked emits nothing.
10. Emit the surviving face rectangle:
    - position: the supported rectangle center on the local face plane,
      transformed to world and offset outward by two units along the geometric
      outward normal;
    - size: supported in-plane extents scaled by the node's world scale,
      multiplied by a final `PLANE_SHRINK` (0.9); `create_plane` halves them for
      the native half-extent fields;
    - rotation: row-major matrix whose columns are the world tangent, the
      **inverse** of the geometric outward normal, and `tangent x normal` as the
      bitangent. `0x00C358A0` activates the plane on the stored normal's negative
      side, so the inverse normal selects the outward side. The engine spans
      local X/Z and takes local Y as the rectangle normal.
11. Merge coplanar rectangles within the cell whose in-plane union is exactly a
    rectangle: same stored normal, same plane offset within 1 unit, aligned
    in-plane axes, and either one contains the other or they share a full
    in-plane interval and touch/overlap in the other within 4 units. The merged
    rectangle is the union of two support-validated rectangles, so it cannot
    cover empty space; the 4-unit gap only bridges a tile seam, far below a
    doorway. This raises culling per plane (a wider camera-through-rectangle
    pyramid) and lowers the `B*O` pair cost.
12. Apply the observer distance filter and score each rectangle by supported
    solid angle (`area / (1 + (distance/2048)^2)`), then keep the per-cell
    candidate set. The `scan` line reports `cap_drop` for that set.
13. For the whole neighborhood, deduplicate by full native descriptor, score the
    per-cell candidates again against the same observer, sort, and cap at the
    shared `occlusion_planes_max_per_cell` budget. This is the injected set;
    the native pair cost stays bounded even though the collector now covers
    several cells.
14. Clear `+0xEA` on every face-derived plane (section 19). With `+0xEA`
    clear, `0x00C358A0` activates the plane only while the camera is on the
    rectangle's outward side. It needs no per-frame Rust work and reverses
    automatically when the camera moves around the object. Camera-scoped
    records keep the constructor's value under their admission guard.

### 5.2.1 Limits and risks

The collector uses the vertex support hull to place the rectangle and the mesh's
own triangles to prove it is solid. The support fit is computed in the mesh's
local axes. The mitigations are the per-geometry oriented box (never merged), the
vertex support fit, the triangle coverage test, the horizontal-face rejection,
the size threshold, the final `PLANE_SHRINK`, the support-coverage gate, the
thin-panel thickness guard, the per-cell cap and the kill switch. Geometry whose
triangles cannot be read or cross-checked emits nothing. Geometry with compressed
vertices is currently skipped, which may reduce coverage in cells that rely on
compressed meshes. The owner's in-game visual check remains required.

The earlier prototype that read `NiTriShapeData`'s triangle list produced zero
candidates because the Fairfax population is `NiTriStrips`, whose data class
stores strips (`m_usStrips` +0x44, `m_pusStripLengths` +0x48,
`m_pusStripLists` +0x4C) rather than a flat triangle list. Both classes and
their dynamic variants are now decoded and the declared `m_usTriangles` count is
cross-checked before use. Evidence:
[triangle/alpha layout](../analysis/radare2/output/fnv_occlusion_triangle_and_alpha_layout_20261019.txt).

The former residual false-cull class, a two-sided window on a mesh that is
not drawn from behind, is closed by section 19. Every face-derived plane is
now one-sided. A window opening is handled by the triangle coverage test.

### 5.3 Content-validated local cache and ephemeral placements

`runtime_generate_cache.rs` owns PSOC revision 12 (section 18) at the existing configured
path. The file stores finite local vertices, valid triangle indices and computed
local support/coverage footprints, plus extraction signature and per-record
integrity checks. Older world-placement formats are rejected. Decoder bounds
apply to the whole file and aggregate data, not only individual records. Code
or format changes require a revision; the signature includes both coverage-grid
resolutions and listed extraction constants. Plugin names, file sizes, raw engine
addresses and a merged plane's first FormID are not cache authority.

Every local hit hashes then compares complete input bytes/indices. Hash equality
alone never establishes identity. World transform, signed scale, material/skin
admission, horizontal rejection, shrink and native side policy stay at the live
instance boundary. Changed input recomputes analysis; changed placement uses the
same local analysis with its fresh transform. New world planes are always derived
from live inputs, including on cell revisits.

The owner selected the existing input budget: active snapshots and reusable local
surfaces share 200,000 vertices and 400,000 triangles (4.58 MiB of retained array
payload). LRU residency is also bounded to 2,000 entries. Evicted surfaces still
held by snapshots remain charged until dropped. Scratch, bounded metadata and
encoded checkpoint bytes are additional memory; 4.58 MiB is not a total cache
VAS claim. Decoder and writer derive their encoded cap from those same limits;
the writer never retains a second decoded mesh pool.

`cache.rs` retains at most the 25 loaded neighborhood cells. Each certificate
bounds reference and mesh metadata to 2,000 items per cell; oversized certificates
make that world result uncacheable without changing center output. Certificates
hold only weak, separately allocated content identity tokens. They neither own
engine objects nor keep decoded surface allocations alive after eviction.
A neighbor placement is admitted only after fresh matching sources; expired
identity is a cache miss. Incomplete results cannot be promoted via an old
neighborhood map. World events clear placements but retain reusable local data.
This validates reuse; it is not a new continuous tracker for arbitrary scripted
geometry mutation while the player stays in one cell.

Frame-side preparation encodes at most one admitted mesh record per idle advance,
using weak inputs and a capacity bound derived from resident data. It performs no
filesystem operations. A single file writer starts at DeferredInit and accepts
one complete owned byte buffer at a time. While it runs, the frame owner only
polls atomics. No second preparation, decoded pool, engine pointer, callback or
world ownership is handed to it. The loaded core remains resident under Syringe's
process-lifetime module policy (`syringe/src/win32.rs`, `syringe/src/mods.rs`).

The writer performs create/write/sync/atomic replacement and temporary-file
cleanup. Failures preserve the old file and dirty state for a later checkpoint;
worker creation failure retains in-memory analysis without frame-side I/O fallback.
Busy admission and completion sequencing prevent old writes overtaking newer
ones. Source changes during preparation/write remain dirty by revision. No new
pre-Deferred worker, configuration field or host ABI is added. Termination during
a write can lose recent reusable analysis, which is regenerated safely. The
encoded-buffer limit and worker storage are additional VAS beyond the decoded
array budget; this is not a total-memory claim. File latency cannot block the
presentation thread, but native acquisition, publication and destruction remain
unbounded engine operations.

Presence repair uses the independent desired set, not a stale disk world cache.
Exact native descriptors keep unchanged objects linked across settle passes.
Dashboard cache counters now describe loaded world records and passes that
reused local analysis, preserving the existing host layout.

## 6. Phased delivery

**Phase 0 - Measure and capture.**
Add the optional diagnostic counters and a scene/cell dump for the reported
Fairfax position. Capture cell, grid, player coordinates, camera direction,
installed settings and a frame-time baseline with planes absent.

**Phase 1 - Mechanism proof.**
A small config-gated module creates 4-8 hand-authored planes at the largest
solid faces in the reported view. Confirm: creation, `+0x40` activation,
rejection counts, removal, cell transition, save load and no visual false
culling. Confirm that `ON_FRAME_PRESENT` insertion is safe; if not, move the
reconcile to a hook on `0x008774A0` (CellTransitionOrchestrator), which is a
known quiescent point.

**Phase 2 - Runtime module.**
Implement the module and lifecycle. Unit-test the pure logic; run the
real-runtime gate for the engine calls.

**Phase 3 - Offline generation.**
Deferred. If runtime extraction proves insufficient for some cells, extend the
NIF/record tooling, generate conservative data for the seven Fairfax exterior
groups, validate offline, then run the A/B in game.

**Phase 4 - Scale.**
Extend to other exterior cells. Measure the `B*O` pair cost; only if it is hot,
add the option E broad phase before raising the per-cell cap.

**Phase 5 - Interiors.**
Only for cells that the installed FO3/FNV Optimization and AWOP roombound mods
do not cover. Prefer generated override content before runtime room injection.

## 7. Qualification gates

Startup compatibility (`docs/nvse_startup_phase_safety.md` is mandatory): this
change adds code, statics and configuration to the core DLL. Keep all file I/O,
allocation and data parsing after `DeferredInit`; add no new pre-Deferred
imports or TLS. The owner must run the representative Proton
load-to-gameplay playtest before release, because the pre-Deferred footprint
changes. This is not the OMV no-game-runtime exception.

Static:

- executable identity and all byte signatures reverified;
- ABI and calling conventions checked against the captured signatures;
- corner-builder orientation and half-extent semantics proven against
  `0x00C35C10` (`0x4B4500` is row-major `M*v`; corners are `position +/- sizeX
  * localX +/- sizeY * localZ`); box-face and negative-scale transform tests
  pass;
- atomic `NiRefObject` increment/decrement and `DeleteThis` dispatch exercised
  by a focused test; node ownership remains as above;
- alpha-admission, base-type admission and plane-set-signature helpers covered
  by focused tests; the `+0x9C` alpha pointer is vtable-gated so a shifted
  offset fails open;
- oriented face construction covered by focused tests: a rotated box's faces
  stay on the rotated box, a negative scale mirrors the face and its outward
  normal, a face without vertex support emits nothing, horizontal ground faces
  are rejected, the one-sided `+0xEA = 0` corner/cross-product contract is
  checked against the engine's outward side, and the side-confidence gate keeps
  a full rectangular solid face two-sided while a thin panel face stays
  one-sided and an ordinary triangle still passes the coverage floor;
- cache round-trip and corrupt/signature-mismatch rejection covered by focused
  tests; the four-wide SIMD AABB reducer is checked against a scalar reference
  for every tail length;
- the loaded-grid neighborhood is covered by focused tests: the union selection
  keeps a near plane over an equally sized far plane, drops planes past the
  distance bound, and respects the shared budget; the grid/cell coordinate
  helpers are unit-covered;
- no authored plane removal; only tracked nodes removed;
- save/load exclusion: planes live only in the scene-graph list, never in
  reference extra data;
- `git diff --check`, formatting, and the supported 32-bit release build.

Behavioral (real runtime, owner-run):

- fixed position and camera, planes off/on, repeated runs;
- no visible false culling at the target view and while rotating;
- interior to exterior, exterior grid transitions, fast travel, save and load,
  new game and exit to main menu without crash or duplicate planes;
- logs show the expected add/remove/scan counts;
- frame-time comparison with OMV off and on separately, reported as measured
  results.

## 8. Risks and mitigations

| Risk | Mitigation |
|---|---|
| False culling through windows/open doors | Triangle coverage test: the rectangle is reduced to the largest area with no opening boundary crossing it and no uncovered sample. A geometry without readable triangles emits nothing |
| A transparent surface admitted as an occluder | `NiAlphaProperty` vtable corrected to `0x0101_62DC`; blend/test geometries are skipped |
| False culling through windows/gaps | Vertex support fit, oriented faces, horizontal-face rejection, size limits, one-sided face planes, shrink margin, owner visual check |
| Occluder from a surface the engine never draws | App-culled and controller-driven branches are pruned before capture (section 19) |
| Camera-side sign is wrong | The contract test proves the current corner order; a wrong sign deactivates the one-sided plane from the intended side and must be caught by the owner's visual check |
| `B*O` pair cost outweighs savings | One shared budget across all covered cells; per-cell candidate cap of 128 by default; lower the cap if a dense cell regresses |
| Neighbor generation costs frame time | Default radius zero bypasses neighbors. Other radii validate cached sources in bounded slices without rectangle generation |
| A loaded grid slot changes under the collector | The neighborhood rebuild re-reads the grid array and matches cells by key, and a 60-frame validation drops planes for cells that left the grid |
| Shared budget starves the player's own cell | The union is scored by solid angle, so the near player-cell planes normally win; the default radius `0` keeps the original player-cell-only set |
| Native pair cost from neighbor planes | Neighbor planes are always scored against the player-cell planes under the same `occlusion_planes_max_per_cell` cap; set `occlusion_planes_grid_radius = 0` to restore the measured baseline |
| List reset/duplicate planes | Diff tracked planes by full descriptor; only remove changed planes; never clear the whole list |
| Refcount/list ownership error | Increment the `NiRefObject` count once per plane; unlink own nodes before plane release; retain the graph through retirement and release it outside publication locks |
| Startup compatibility regression | Defer all work to DeferredInit; owner Proton playtest |
| Stale world placement after source changes | Disk stores local content only; live input equality controls analysis reuse and fresh certificates control neighbor placement |
| Engine clears the occluder list without a cell change | Periodic presence check releases missing nodes and the diff recreates them |
| Repeating local analysis wastes work | Bounded content-matched mesh footprints; source capture and instance validation still run |
| Cell-seam target flapping swaps the plane set every few frames | `TARGET_STABLE_FRAMES` confirmation before a new target replaces the current set |
| A settle window aborted by a cell change caches an empty/partial set | Per-entry completion flag; incomplete entries are regenerated on the next visit |
| Stable cell identity flips while an exterior cell streams in | Interior flag decides interior/exterior; null worldspace or coords is kept as a stable zero; the cell key is logged |
| Settle pass flips the whole plane set | Exact per-plane descriptors and a diff that keeps unchanged native planes |
| Compressed meshes lose coverage | Skip them for safety; verify the compressed vertex layout before recovering them |
| Event timing during visibility pass | Phase 1 verifies `ON_FRAME_PRESENT`; fallback to CellTransitionOrchestrator |
| Config/data path errors | Path next to the DLL or explicit config; missing file disables cleanly |

## 9. Open items

- Confirm `ON_FRAME_PRESENT` occurs at a quiescent point relative to
  `0x00B5AC90`/`0x00B5BBE0`; otherwise use the CellTransitionOrchestrator hook.
- Confirm the engine's list behavior on cell unload; the design is independent
  but the log should record scan misses.
- The mesh triangle data is now read (`NiTriShapeData` `+0x44`/`+0x48`,
  `NiTriStripsData` `+0x44`/`+0x48`/`+0x4C`, and their dynamic variants) and used
  for the coverage test. The declared `m_usTriangles` count is cross-checked; a
  geometry whose triangles cannot be read or validated emits nothing. A
  compressed-vertex mesh is still skipped before the triangle read.
- Geometry with compressed vertices is skipped. Verify the compressed vertex
  layout before reading it or before adding an offline data path for those
  meshes.
- A face whose candidate rectangle covers an opening is reduced to the largest
  covered sub-rectangle (16x16 coverage grid), so the solid band around a
  window or door is still an occluder. The `scan` line's `opening` counter
  shows how often a face had to be reduced or dropped.
- A cell-change pass now retries a bounded settle window, but a reference whose
  3D never attaches before the window closes is still missed. An entry that did
  not settle is marked incomplete and regenerated on the next visit. The window
  and interval are `SETTLE_RETRIES`/`SETTLE_INTERVAL_FRAMES` in `runtime.rs`.
- Confirm in the next playtest that the `key` and `complete` fields stop the
  same-second `cell` alternation, and use `gen_ms` to measure per-cell
  generation cost. `TARGET_STABLE_FRAMES` can be tuned if a genuine fast cell
  change is delayed too long.
- The resumable generator (`GENERATION_TRIANGLES_PER_FRAME`,
  `GENERATION_REFS_PER_FRAME`, `GENERATION_SLICE_BUDGET_MS`) bounds one frame's
  generation work but has no in-game behavioral test: the walk reads engine
  memory that cannot be fabricated offline. Confirm in the next playtest that
  planes appear within a fraction of a second of a cell change (the frame-cost
  warning should stay below 2 ms), that crossing a seam does not leave a gap or
  a stale rectangle, and that a save/load mid-generation recovers.
- If a cell still yields too few candidates, the `scan` debug counters
  distinguish an empty `objectList` (`refs=0`) from a rejected population
  (`parent_mismatch`, `not_stat`, `render_null`, `node_null`, `radius`,
  `no_vertices`, `no_triangles`, `size`, `horizontal`, `support`, `small`,
  `opening`, `distance`). Use that line before changing any offset.
- Both frustum and side predicates must succeed for native admission. Preserve
  the current side policy; the previous off-screen-only interpretation was
  incorrect, as the reverified instructions in section 2.3 establish.
- The cross-cell option is grounded in the engine's own whole-grid visibility
  loop, but a 2026-10-18 owner log showed the original live-neighbor generation
  ran 31 neighbor scans in ~90 s (26 not-ready, ten retried twice), totalled
  28.4 ms of generation and produced a 4487 us `frame work` spike, alongside a
  10-20% FPS loss. The runtime now reuses complete cache entries only, and the
  option defaults to `0`. A local run is still required to confirm the
  neighborhood appears in the `cell` line (`neighbors=K/N`), that the native
  `active` count does not fall, and that no visible surface is culled before
  raising `occlusion_planes_grid_radius` again. If the pair cost turns out hot,
  lower `occlusion_planes_max_per_cell` before changing the collector.
- Remaining native per-frame cost: the engine walks the occluder list once per
  frame (`0x00B5AC90`) and once per camera-admitted bound (`0x00B5BBE0` ->
  `0x00C47150`), so its cost is `bounds x admitted planes`. Rust cannot remove
  it without patching `0x00B5BBE0` (option E broad phase), and the feature does
  not. Selection and ordering can affect early exits, but no full playtest log
  has been captured to correlate `active` with frame time. Before lowering
  `occlusion_planes_max_per_cell`, capture a fixed-camera A/B with planes on and
  off and the `frame work` warning; do not lower it on inference.
- Checkpoint encoding is incremental and bounded on idle frames; filesystem
  operations run on one post-DeferredInit owned-byte writer. Native publication
  and destruction latency remain game-only measurements. No off-thread engine
  traversal is added.
- The shipped TOML, Rust fallback and dashboard fallback enable the feature
  by default at the owner's request. This implementation's runtime-test waiver
  and unverified gameplay/image/performance scope are recorded in section 11.

## 10. Stability investigation and repair plan, 2026-11-04

### 10.1 Scope, conclusion and evidence limits

Research baseline: `cec29ce`, before the separately authorized implementation
in section 11. Descriptions of current code in this section refer to that
baseline; the failure evidence is retained rather than rewritten as a passing
game test.

The owner reports a substantial FPS benefit followed by rapid crashes and
explicitly selected the October 18-22 archives for this investigation. Preserve
the native early-culling feature and its coverage while repairing stability.
This is research and a repair plan, not an implemented crash fix.

There is a concrete unsafe ownership assumption in the injector: **changing the
active graph pointer is treated as destruction of the previous graph's list**.
Native graph switching does not establish that destruction. If the old graph
survives, the injector releases planes without removing its old list entries.
That supplies a specific dangling-pointer mechanism to investigate first.
Loading-frame admission is also missing, and the production geometry coverage
predicate has an independently reproduced defect. These findings do not prove
which writer produced the archived invalid linked-plane pointer, or that all
the archived crashes share one cause. A complete incident root cause remains
open.

The supported executable identity above was reverified. New native evidence:

- [Constructor, consumers, dynamic storage and node-pool ownership](../analysis/radare2/output/occlusion_stability_native_ownership_20261104.txt).
- [Complete active-graph switch](../analysis/radare2/output/occlusion_stability_graph_retirement_20261104.txt).
- [Its owner-state drain](../analysis/radare2/output/occlusion_stability_switch_drain_20261104.txt).
- [Entry-aligned switch callers and owning-pointer helpers](../analysis/radare2/output/occlusion_stability_switch_ownership_verified_20261104.txt).
- [Graph-destructor list clear](../analysis/radare2/output/occlusion_stability_graph_destructor_20261104.txt).
- [Compound builder](../analysis/radare2/output/occlusion_stability_0x00C47D20_20261104.txt),
  [append](../analysis/radare2/output/occlusion_stability_0x00C5AE70_20261104.txt),
  [list insertion](../analysis/radare2/output/occlusion_stability_0x00559A70_20261104.txt)
  and [node free](../analysis/radare2/output/occlusion_stability_0x004A49E0_20261104.txt).

The verified caller capture supersedes the explicitly misaligned preliminary
probes in `occlusion_stability_switch_ownership_20261104.txt`. Decompiler types
and calling-convention labels are not authority; use the exact instructions.
The captured native caller references cover five direct graph-switch calls,
not indirect or plugin writes.

The [incident matrix](../.reports/20261104-occlusion-stability/incident-matrix.json)
records the selected reports, complete reported calltraces, registers, matching
feature log markers and available configuration. It does not reconstruct
allocation or writer history. No game directory, reproducible save/route,
minidump or live process is available. The newly discovered November 4 log has
the feature disabled and an empty crash report; it is not incident evidence.
Archived candidate binaries, old source snapshots and the current source must
be kept distinct.

### 10.2 What the crashes actually establish

| Incident family | Reliable failure | What remains unknown |
| --- | --- | --- |
| [October 18 linked plane](crash_20261018_occlusion_link_plan.md#established-fault) | `0x00C33887` reads the dirty byte through invalid `this = 0xA5000000`; caller `0x00C47EB3` is the selected-link cache path. | Source allocation identity, selected slot, publication/retirement history and corrupting writer. |
| [October 21 cache write](crash_20261018_occlusion_link_plan.md#october-21-follow-up-readable-linked-pointer-forbidden-cache-write) | Native corner-cache publication writes through linked `this = 0x004F004D`, an executable code address, while the older readable-memory guard is active. | How that value reached the source link or caller local. Writability containment repairs admission, not ownership. |
| [October 21 scene destruction](../.reports/20261021-invisible-terrain-crash/CrashLogger.log), recurring in the [13:03 archive](../.reports/20261021-1303-recurrent-scene-crash/CrashLogger.log) | `0x00667137` reads an array cookie through invalid array storage during scene-object destruction. | The writer of the child-array pointer; the destroyed scene node is not identified as an injected plane. |
| [October 21 transition](../.reports/20261021-1911-transition-crash/CrashLogger.log), [second transition](../.reports/20261021-second-transition-crash/CrashLogger.log), [October 22 water recurrence](../.reports/20261022-0035-water-recurrence/CrashLogger.log) | `0x0043B4AD` indexes child storage with ECX zero and EAX zero. The archived provider installs a different instruction sequence at this native address. | Why the caller reaches empty storage and whether injection caused it. The last two reports share a water-visibility caller chain; the first has a different caller context. |
| [October 19 fade owner](crash_20261019_vault108_fade_owner_plan.md), [October 20 Corvega](crash_20261020_corvega_exit_scene_owner_plan.md), [fast-travel fade list](crash_20261020_fast_travel_fade_list_plan.md) | Separate scene-owner, lookup and fade-list failure boundaries, covered by their owning investigations. | A common originating writer is not supplied by the fact that planes were enabled. |
| [Teleport doors](crash_20261019_teleport_door_null_base_plan.md) and [October 20 level-up inventory](crash_20261020_levelup_inventory_plan.md) | Different reference/base-form and inventory mutation paths. | A connection to plane generation or plane-list retirement is not established. |

The archive playtimes vary from roughly one minute to nearly 24 minutes. They
do not establish a ten-minute timer, monotonic plane accumulation or one common
crash signature. Unwind warnings and recognizable objects elsewhere on the
stack are not writer identification. The existing linked-plane investigation
explains why its unwind warning is not independent heap-corruption proof.

For the child-storage family, retain the
[provider installer and literal bytes](../.reports/20261021-1911-transition-crash/provider-installer.txt)
and [disassembly at the installed address](../.reports/20261021-1911-transition-crash/replacement-at-native-address.txt).
The installed instruction is `mov eax, [ecx+eax*4]`, whereas the supported
unmodified executable has a different instruction boundary there. Diagnosing
only the unmodified executable would misidentify this fault. This establishes
the immediate null-storage access, not a defect attribution to that provider.
No modification or compatibility patch to another mod is proposed.

### 10.3 Ownership defect: active selection is not retirement

The current `runtime.rs::inject` computes `same_scene` from pointer equality.
When it is false, it creates an empty `linked` map, drains the tracked planes,
and releases every retained plane. It does not unlink anything from the former
graph. The comment asserts that the old list is gone. The native evidence does
not support this assertion:

1. Getter `0x00454B30` returns `owner+0x1E0` without retaining it. This is an
   active visibility-graph selection, not evidence of ownership transfer.
2. Switch `0x00B5DDF0` clears owner-side work lists, updates room/object
   associations, and stores the new graph at `0x00B5E06E`. It performs no
   direct clear of the former graph's occluder list at `graph+8` or release
   of the graph as an owning pointer. Its `0x00B5D180`/`0x00B5C3C0` drain
   operates on other owner lists and releases scene-object state. These
   operations do not establish that the old graph and its occluder nodes have
   been destroyed before the injector's next callback.
3. The graph has a separate owning pointer in `TESObjectCELL+0xD4`, read by
   `0x009D9F20`. The activation caller at `0x00552AAC` publishes that graph.
   Cell cleanup `0x00545C10` clears active selection at `0x00545C6C` and only
   subsequently releases the cell's owning pointer at `0x00545C7C` through
   `0x0066B0D0`. Reference cleanup `0x00583270` similarly separates selection
   removal from its owning-pointer release. Selection and lifetime are distinct.
4. Actual graph destruction clears `graph+8` through `0x004ED900`, called at
   `0x00C5AE34`. This is the retirement operation the injector currently
   assumes has already occurred merely because selection changed.
5. Append stores a borrowed plane pointer in a list node. It takes no strong
   plane reference. The injector's own decrement can therefore destroy a plane
   while a surviving old graph still contains its pointer.

The conditional failure sequence is precise:

```text
graph A owns list node -> injected plane P; injector owns P's strong reference
engine selects graph B while graph A survives
injector sees a different pointer and releases P without unlinking A's node
graph A still contains P's address after P's destruction
later use of A can dereference freed or reused storage
```

The native switch does not itself prove the survival interval through the
injector callback in any supplied incident. No captured plane address is tied
to this sequence. Thus this is an unsupported ownership invariant and a
specific candidate use-after-free mechanism, not a reproduced incident root
cause. The old graph must not simply be dereferenced after a pointer change:
it may instead already have been destroyed. Both cases require an ownership
protocol.

The ordinary same-graph removal is materially different: it discovers current
nodes by plane pointer, unlinks them, returns nodes through the native pool,
then releases planes. The audited node offsets, `RET 4` ABI and refcount
decrement-to-`DeleteThis` shape agree with the native implementation. This does
not establish exclusion from simultaneous native readers.

### 10.4 Frame phase, collection and synchronization

Historical analysis. The helper/xNVSE event path described here was replaced
on 2026-12-19 by the core's native lifecycle
([`core_engine_lifecycle.md`](core_engine_lifecycle.md)).

Local xNVSE source and the
[upstream implementation](https://github.com/xNVSE/NVSE/blob/master/nvse/nvse/Hooks_Gameplay.cpp)
define `DisplayFrameHook<false>` for the main loop and
`DisplayFrameHook<true>` for loading screens, at `0x0087055E` and
`0x007147C4`. Both dispatch `OnFramePresent` with a four-byte integer flag.
The [archived xNVSE callback disassembly](../.reports/20261021-corruption-causality-followup/nvse-present-callbacks.txt)
independently shows payload values zero and one. This is not an assumption
that every presentation is a gameplay boundary.

Current helper `events.rs` forwards null data, length zero and boolean `-1`.
Core `host_events.rs` ignores those arguments. The injector routes every
presentation to `frame_tick`, with no loading admission. Pre-load/new-game/menu
events only set `RESET_PENDING`; on the next successful scene lookup the
injector can cancel generation and reconcile again, including during a loading
presentation. Null checks establish neither scene lifetime nor cell attachment.

The resumable collector does not keep list nodes or geometry pointers across
frames: it restarts the list walk at its cursor, and clears the node stack per
reference. It does keep an unretained cell address, and continuation admission
checks that address alone. A loading interruption, graph switch or address
reuse is not represented by a generation epoch. Reading volatile memory does
not pin an object or synchronize with attach/detach writers.

The injector's Rust mutex protects its own tracking data. Native readers do
not acquire it. Native list-node allocation/free use a shared pool lock, but
the neighbor/head/tail edits occur outside that pool operation. That lock is
not a visibility-reader fence. The two owner locks in `0x00B5DDF0`, or the
critical section in `0x00C5B8D0` covering other lists, must not be borrowed as
an assumed lock for `graph+8`. Complete reader/writer and task-completion
coverage remains an implementation gate.

Archived [loading-admission work](../.reports/20261021-loading-phase-implementation/core-occlusion.asm)
and a [later source snapshot](../.reports/20261022-single-diagnostic-build/before/psycho-engine-fixes/src/mods/perf/occlusion_planes/runtime.rs)
already contain a loading/unknown-phase guard. They are not the current source,
and are not proof of crash recovery. Restoring admission alone must not be
presented as a complete stability fix.

### 10.5 Geometry and cache defect reproduced offline

The archived fixture is the complete `BlackVoid` mesh from `WoodShack01`:
[asset provenance](../.reports/20261021-generator-surface-audit/asset-input.json),
[vertices and strip triangles](../.reports/20261021-generator-surface-audit/blackvoid-actual-surface.bin)
and [actual-production harness](../.reports/20261021-generator-surface-audit/production_math_research.rs).
Its triangle `[23,23,23]` has no surface. The current
`point_in_triangle_2d` nevertheless accepts a displaced point because all three
cross products are zero. `near_face_triangles_into` also retains such triangles
when their vertices satisfy the face-distance test. Zero projected area must
not constitute evidence of a solid face.

The archived harness was attached under `cfg(test)` to the unchanged production
module and executed through Wine with the supported 32-bit release-profile
test command. The no-surface assertion failed again. The companion test that
extracts the complete mesh with and without strip connectors passed and emitted
the same rectangles. This proves the predicate defect but does not prove a
false rectangle for this complete asset, invisible terrain, pointer corruption
or a game crash. The fixture provenance explicitly does not establish the
crash-time VFS asset.

The [new regression result](../.reports/20261104-occlusion-stability/unchanged-geometry-unsandboxed.log)
and [input/source record](../.reports/20261104-occlusion-stability/regression-inputs.json)
are preserved. The temporary test attachment was removed and the source
restored byte-for-byte. Earlier
[correction evidence](../.reports/20261022-occlusion-correction/qualification.json)
includes a geometry fix and cache invalidation, but those changes are absent
from the current predicate and its version-9 cache reader. Reusing an old cache
after correcting generation would bypass regeneration; any extraction repair
must advance the cache/generation revision and reject the actual old cache.

### 10.6 Plane count and rendering-pipeline hypotheses

No fixed small plane-count limit was found in the audited paths. The native
list allocates one node per plane. The compound builder checks capacity before
appending frusta/instructions, growing storage through `0x00C4A070` and
`0x00C4A1E0`; it does not index a discovered fixed array by total plane count.
This is bounded static evidence, not proof of support for arbitrary counts or
allocation failure.

The archived configurations examined use a shared cap of 128 and grid radius
zero. The current configuration clamps generated planes to 1-256 and union
selection applies one shared cap. Authored planes are additional native input;
the cap is not a limit on total engine planes. Native cost still grows with
tested bounds times admitted planes, and compound storage can grow. No archived
workload establishes a count threshold, monotonic leak, allocation failure or
plane-count-induced overwrite. Reducing the cap is not an established crash
repair.

Injection does not replace D3D render hooks or install a new shader/pass. It
does modify native scene visibility before draw submission, including compound
visibility consumers. Therefore the absence of render-hook changes does not
establish integration safety. Conversely, a rendering crash does not identify
an OMV pass or GPU resource as its cause. The reported FPS benefit is the
owner's runtime observation; this investigation makes no new FPS measurement.

### 10.7 Ordered repair plan and proof gates

1. **Establish incident ownership at the real boundary.** Reproduce an archived
   failure with its actual save/route, configuration and enabled feature before
   a crash repair. Compare the same workload with only plane injection changed;
   preserve rendering settings, other fixes and allocator selection. Record
   whether the bad source plane is authored or injected, its graph, all four
   link slots, and allocation/publication/unlink/destruction history. Existing
   archives lack these records. If observation is needed, use bounded,
   test-only instrumentation at the actual native boundaries, with no changed
   ownership or exception suppression. A debug-only build is not required.
   No game execution or new instrumentation was performed by this research.

2. **Close native lifetime and reader exclusion before editing ownership.**
   Trace graph-owner publication/release and all discovered list consumers,
   including worker/task entry and completion. Prove a mutation point at which
   old nodes cannot still be in use. The intended invariant is: an injected
   plane is released only after every list that exposes it has unlinked it and
   every admitted reader has finished. An active-pointer comparison, a mapped
   address, a fixed frame delay or a private mutex cannot supply that proof.
   The current evidence is insufficient to choose a safe native hook.

3. **Implement an explicit injection owner at the proven boundary.**
   Replace the changed-graph release assumption in `runtime.rs` with ownership
   of the graph/list and its plane references. A supported design can retain
   the graph while its injected nodes exist, then unlink its own nodes before
   releasing planes and finally the graph; an engine retirement callback is
   another option if its complete lifetime/ABI contract is proven. Choose only
   after step 2. Handle both surviving and destroyed old graphs and native
   list clears. Avoid leaking planes until process exit or blindly touching
   an old graph. Preserve authored nodes and exactly one injector-owned strong
   plane reference. Keep allocation and rollback explicit.

4. **Carry presentation phase and a world generation identity.**
   Update helper `events.rs`, core `host_events.rs`, `perf` routing and
   occlusion event admission to preserve the existing phase payload/ABI.
   Loading or unknown phase must not walk live cell/mesh memory, mutate lists,
   create planes or run deferred cleanup against a retiring owner. Invalidate
   an interrupted generator using a world epoch plus cell identity and graph
   association. Resume only at the boundary established in step 2; a normal
   presentation alone is not evidence that background streaming has finished.
   Keep transitions allocation-free where possible and avoid added per-bound
   permission queries, polling or logs. Read the complete startup contract
   before changing these shared paths and preserve pre-DeferredInit behavior.

5. **Correct coverage independently and invalidate affected caches.**
   Reject repeated-index and zero-projected-area triangles consistently in
   face selection and point containment, using the actual asset regression.
   Preserve genuine triangle edges and valid thin geometry; do not introduce
   an arbitrary tolerance that silently removes coverage. Retain the complete
   asset/control test and opening tests. Advance cache/generation revision and
   exercise the production decoder with the archived pre-correction cache.
   Keep this separate from the native ownership fix and do not label it a
   repaired crash without native evidence.

6. **Qualify stability, correctness and cost separately.**
   The behavioral gate must exercise actual native creation, insertion,
   consumption, graph switching and retirement. Include buffered surviving
   graphs, destroyed graphs, A-to-B-to-A transitions, same-address reuse,
   save load/reload, new game, main menu, loading presentations and interrupted
   generation. Confirm no dangling injected list entry, duplicate unlink,
   double release or authored-node mutation. Execute native linked-plane
   clipping for valid authored/generated input, not just permission rejection.
   Cover the water/child-array recurrence separately if it remains after the
   ownership repair. Preserve the affected scene's visibility and compare
   frame-time distributions on the same workload/settings through repeated
   transitions and beyond the reported failure interval. A ten-minute clean
   run alone does not prove resolution. Run focused regressions, affected
   core/helper suites, the supported complete 32-bit release build, formatting,
   startup acceptance and diff review before calling the fix ready.

More pointer guards can contain a bad input but cannot identify a writable
reused object or repair a dangling owner. Do not clear authored links, alter
the allocator, disable the feature, reduce its coverage or replace it with a
different occlusion system as a substitute for these gates. The shipped-TOML
versus-Rust-default mismatch is a separate configuration inconsistency to
resolve with the experimental rollout policy; it is not the crash mechanism.

### 10.8 Research handoff state before implementation authorization

Production code is unchanged. The current geometry defect has fresh offline
failure evidence; the graph-lifetime and phase findings have source/binary
evidence. Native incident reproduction, invalidating writer identity, reader
exclusion, startup, rendered correctness and performance acceptance remain
unverified. Research used the existing reporter archives without assuming a
reporter-only implementation exception. No deployment, packaging or commit
was performed. The next ownership implementation is blocked on the real
behavioral reproduction and the reader/lifetime contract, rather than on a
speculative plane-count adjustment. The subsequent explicit owner instruction
waived runtime testing and authorized the implementation in section 11.

## 11. Ownership and phase correction implementation

The owner explicitly authorized implementing all identified occlusion issues
without runtime testing. This task-specific authorization includes repairing
the injector's own ownership, beyond the guard-only scope of
`psycho_engine_fix_exception.md`. Native ABI, source/binary evidence, scope,
offline tests and honest reporting remain required. No game execution is an
implementation gate for this authorized candidate, and none is requested or
claimed. This does not establish the original corrupting writer or repair the
separately investigated unrelated crash families in section 10.2.

### Graph ownership and mutation boundary

`runtime::Injection` owns its graph and every injected plane. Incoming graph
ownership is acquired before outgoing ownership is released. A graph switch
unlinks all tracked old nodes while the old graph is still strongly owned,
then releases the planes. `RetiredGraph` releases the graph only after the
publication guard and tracking mutex have dropped. This prevents both a
dangling old list and graph destruction under a lock that a native publisher
could be waiting for while holding another engine lock. Empty sets and failed
allocations also release an unused graph outside the publication lock.

Native reader coverage was extended against the same verified executable:

| Reader | Native caller coverage found |
| --- | --- |
| `0x00B5AC90`, plane activation | One direct call at `0x0086EBF5` in main frame `0x0086E650`. |
| `0x00B5BBE0`, bound/list traversal | Six direct calls in `0x0045B070`, and three in `0x006FA6D0`. The latter is called by `0x006FD080`, whose found caller is `0x0045B235` in that same `0x0045B070` pass. |
| `0x00B5F170`, compound construction | Three direct calls in `0x0045B070`. Its builder copies frusta into owned compound storage; it does not publish our plane pointers to later culling work. |
| `0x0045B070`, outer visibility pass | Found caller `0x0086EC18` in main frame `0x0086E650`. |

The main frame calls render owner `0x0086FF70` at `0x0086EDE8`, after the
synchronous visibility pass. Its normal present call is `0x0087055E`. The core
`WorldFrame` event runs at `0x008705DA`, after `0x0086FF70` has returned and
the rendering task threads have been joined. Injector list changes are
confined to that main-thread callback, after these readers have returned.
The thread ID is captured at `Ready`; a foreign-thread invocation cancels
work without entering the engine. This contract covers the verified native
references and normal chained providers, not arbitrary external code that
introduces an asynchronous engine-list reader outside the native contract.

Evidence: [reader/publisher references](../analysis/radare2/output/occlusion_stability_reader_callers_20261104.txt),
[list methods and reader bodies](../analysis/radare2/output/occlusion_stability_list_threads_20261104.txt),
[secondary reader owner](../analysis/radare2/output/occlusion_stability_world_thread_owners_20261104.txt)
and [complete render/present owner](../analysis/radare2/output/occlusion_normal_present_owner_20261104.txt).
The last source-owner capture's `0x0093E840` probes do not cover the separate
`0x00940161`/`0x0094383C` attachment callers and are not used as thread proof.
Publisher serialization avoids depending on those callers' thread ownership.

`native_list` chains both native append callers (`0x0054AA11` reference
attachment and `0x005BBBD1` console creation), using exact caller context and
the provider captured at each call. A recursive mutex serializes those whole
calls with injector list scans/unlinks. It is never taken by a per-bound or
per-draw consumer, or held over mesh collection or cache I/O. Graph destruction
cannot clear the list while injected nodes exist because the injector holds
a strong graph reference. The native pool lock remains owned by the engine.

Both bridges are prepared transactionally at the existing pre-CRT barrier.
Before DeferredInit they forward without first-touching the recursive mutex or
its thread-local state. An atomic enroll-before-check counter tracks those
unguarded calls. DeferredInit verifies that both prepared callers still target
our bridges and publishes synchronization without code writes. The first
normal callback waits by returning and retrying until pre-publication calls
have completed; it holds no engine lock while doing so. There is no guessed
frame delay. A rollback survivor always retains its original provider.

### World identity and collection lifetime

The core's lifecycle source distinguishes `WorldFrame` from
`StandaloneMenuFrame` natively, on the same predicate that gates xNVSE's
loading present ([`core_engine_lifecycle.md`](core_engine_lifecycle.md)). No
configuration layout or dashboard structure changed.

`StandaloneMenuFrame` and `WorldUnload` only advance the world epoch and mark
reset pending. The next normal main-thread callback
retires the retained injection and cancels Rust generation/neighborhood state
before player/cell lookup, so menu cleanup does not require a live player.
An interrupted generation must match epoch, full cell key, cell address and
graph. The generator no longer stores a dereferenceable cell pointer: every
slice receives the current cell anew. Each slice holds one verified native
CellRefLock recursion level, released by RAII before selection/injection.
Identity is checked even when the cell address has not changed.

The lock protects reference-list membership, not arbitrary geometry writes.
Static mesh reads remain confined to the native main-frame boundary and the
existing admitted static/unskinned geometry contract. No worker walks a scene
graph. [Native lock entry](../analysis/radare2/output/occlusion_cell_lock_enter_20261104.txt)
and [leave](../analysis/radare2/output/occlusion_cell_lock_leave_20261104.txt)
have exact activation signatures.

### Surface coverage, caches and configuration

Zero projected area and nonfinite projected area are rejected both when
choosing near-face triangles and in point containment. Exact zero is used;
no arbitrary minimum area removes valid thin triangles or genuine shared
edges. The actual BlackVoid strip connector no longer supplies surface or
boundary-edge evidence. The complete asset still emits its four rectangles
and is unchanged by removing its zero-area connectors.

Cache revision 10 rejects the actual archived revision-9 cache even when its
plugin/configuration signature matches. This forces regeneration instead of
reusing pre-correction planes. The compact actual mesh and cache are preserved
with provenance in the module's `fixtures/` directory, so regressions no longer
depend on optional developer report paths. The owner subsequently requested
default-on behavior: shipped TOML, core and dashboard now agree, and explicit
false remains false. This default policy is separate from the ownership repair.

### Qualification and remaining uncertainty

The real archived-input baseline reproduced the connector containment,
near-face selection and cache-admission failures before production corrections.
Their production regressions now pass, including complete-surface preservation
and existing opening/coverage tests. The production phase decoder exercises
normal, loading, unknown, malformed-length and null payloads. Actual core and
dashboard parsers default on while preserving explicit disable.

Results and pre-edit artifacts are retained under
[offline qualification](../.reports/20261104-occlusion-stability/implementation/qualification.json).
The affected core/helper suites, supported 32-bit release build, formatting,
document checks and diff review passed. The
[compiled ABI capture](../analysis/radare2/output/occlusion_stability_candidate_abi_20261104.txt)
confirms both bridges preserve thiscall argument/stack cleanup, retain the
pre-DeferredInit direct-provider path, and release retired graphs after both
list guards. The existing host export retains its four-argument stdcall ABI
and forwards the phase scalar. The
[startup comparison](../.reports/20261104-occlusion-stability/implementation/startup-comparison.json)
against the pre-edit local artifacts found unchanged import sequences, TLS
layout and CRT initializers. That comparison is not a deployed-artifact match
or runtime startup acceptance.
Native graph switching, linked-plane clipping, continued gameplay, startup,
image correctness and frame-time/FPS behavior were not executed locally. The graph and
publisher changes are qualified by native contracts and compiled ABI review,
not mocks or reconstructed engine objects. The owner runtime-test waiver does
not convert those static results into gameplay observations. Agents have not
deployed or packaged artifacts, and the original incident writer remains unknown.

After the default-on change, the owner reported "no crashes" and requested
committing the fix. This is positive owner-reported runtime evidence. Session
duration, route, deployed artifact identity, transition coverage and performance
measurements were not supplied, so those details remain unverified.

## 12. Post-review correctness and performance plan

Status: implementation authorized after the review and plan, against baseline
`129fc60`. The earlier planning-only restriction is superseded by the owner's
instruction to proceed. Preserve the graph ownership and publisher synchronization
repair, normal main-thread admission, default-on setting, explicit disable,
shared plane cap and default neighbor radius. Improve work scheduling and
selection without reducing validated surface coverage to meet a timing target.
The existing task-specific runtime-test waiver remains recorded in section 11;
gameplay, image and FPS conclusions require observations, not offline timing.

### Baseline and evidence

Review established source-level errors in settle completion handling, semantic
identity, side-flag reuse, readiness/completeness, neighbor admission and repair
after injection failure. It also identified insufficient cache provenance and
numeric validation. Merge over-coverage remains a proof gap, not a reproduced
false cull. No additional release-before-unlink defect was established in the
new ownership code. Most generator/cache findings predate the ownership repair.

Correct the contradictory admission explanation in section 2.3 before changing
side policy. Verified `0x00B5AD91` ANDs the two predicate results;
`0x00B5AD98`/`0x00B5AD9B` turn false into state 2 and true into state 1.
The consumer at `0x00B5BC60` accepts state 1 only. The assertion that a visible
plane is admitted regardless of its side flag is not supported by this chain.
Preserve the review's native capture under `analysis/radare2/output/` before
implementing a policy change; do not infer another normal convention from the
erroneous paragraph. Correct affected module comments at the same time.

Use the existing production coverage and merge benchmarks to compare CPU work.
Run serial repetitions with identical inputs/settings; report mean ranges and
completion-frame costs separately. The 64x64 coverage workload has 4,225
vertices, exceeding production's 4,096-vertex admission limit: it is a component
stress probe, not an admitted complete mesh or a gameplay workload. Include the
actual archived mesh/cache fixtures, and obtain additional real affected assets
before qualifying new geometry cases. No FPS conversion or guessed time saving.

### Delivery order and owning files

| Phase | Outcome | Main ownership | Dependencies |
| --- | --- | --- | --- |
| 1 | Correct identities, completion, readiness and repair | `runtime.rs`, `data.rs`, `runtime_generate.rs`, `cache.rs` | Verified existing contracts |
| 2 | Less CPU/allocation for identical geometry results | `runtime_generate.rs`, existing geometry tests | Baseline outputs and tie rules |
| 3 | Resumable expensive stages and truthful timing | `runtime.rs`, `runtime_generate.rs` | Phases 1 and 2; collection lifetime proof |
| 4 | Validated persistent data with bounded persistence work | `cache.rs`, `runtime.rs`, source-validation boundary | Phase 1; verified source revalidation contract |
| 5 | Reuse immutable local mesh analysis | Generator/cache ownership | Phases 3 and 4 |
| 6 | More useful planes within the existing native budget | Selection, merge and injection ordering | Earlier phases; coverage and native consumer proof |

Each phase is independently reviewable. Qualify it before combining it with
the next behavioral change. Do not introduce new config fields, startup owners,
workers, per-bound hooks or ABI changes as incidental cleanup.

### Phase 1: correctness and recovery

- Compare full `CellKey` values for current and pending targets. Keep epoch,
  cell address and graph checks for in-flight work. A hash indexes candidates;
  it never establishes semantic identity. On the supported target, FxHasher's
  `usize` state is 32 bits even when `finish()` returns `u64`.
- Define a canonical plane descriptor for reuse/deduplication and verify its
  fields after hash lookup. Include the actual native side-policy boolean.
  Coverage 0.349 and 0.351 currently share a rounded key but select different
  flags. Separate native reuse equality from stability tolerances; retain a
  geometric tolerance only after its conservativeness is established.
- Replace the ambiguous generation/settle boolean with explicit outcomes for
  pending work, completed work and retryable failure. Consume completion on
  both immediate and multi-frame paths. Charge a settle attempt when its pass
  finishes, and stop future passes when the completed result is stable.
- Track scan termination, unavailable eligible 3D and budget truncation
  separately. Repeated empty/partial output does not prove source readiness.
  Budget-limited output must retain its provenance rather than claim a full
  scan. Preserve already validated coverage while incomplete work waits.
- Prove a stable enumeration/readiness contract for streaming references.
  Re-walking by ordinal cursor can skip references after relinking; holding
  CellRefLock during one slice does not stabilize the next slice. Select a
  verified membership/change signal or re-resolution scheme before replacing
  this traversal. Never retain borrowed list nodes across frames.
- Make neighbor records carry settled/validated status. Apply that status to
  both persistent-cache and previous-neighborhood reuse paths.
- Keep the desired plane set independently of successful native allocations.
  Retry a missing subset with bounded work and backoff, including when zero
  planes were injected. Do not regenerate meshes merely to repair injection.

Acceptance: execute the actual production Rust decisions offline wherever
possible. Confirm equivalent final behavior for immediate and sliced completion,
no lost completion result, side-policy changes never reusing the old flag,
distinct descriptors surviving hash collisions, no unsettled neighbor admission,
and desired-set recovery after failed allocation admission. Native allocation,
list mutation and streaming integration require verified contracts under the
owner waiver; fabricated engine objects/providers are not acceptance evidence.

### Phase 2: preserve output while reducing pure CPU work

- Replace the opening-recovery rectangle search's repeated top-row histogram
  sweeps with a single sweep and fixed stack storage. A 16x16 search currently
  executes 136 histogram-row passes and allocates a vector in each pass; one
  sweep needs 16 row passes. Preserve the selected rectangle's tie behavior
  explicitly, not just its maximum area.
- Reuse scratch storage in presence checking, injection diffing and generator
  restarts. Avoid rebuilding the unchanged neighborhood on every generation
  slice, particularly with radius zero. Scratch contains Rust-owned values,
  not cached native nodes or unretained geometry pointers.
- Prepare projected triangle data once per face instead of recomputing area
  and edge arithmetic for every containment query. Skip already-covered mask
  cells where the existing OR accumulation proves that equivalent.
- Reuse the scoring vector and squared distance where possible. Keep stable,
  explicit tie ordering; only use partial top-K selection if it preserves the
  chosen set and final order. Benchmark this separately from coverage work.
- Bound orientation-group construction as well as merge comparisons. Evaluate
  conservative orientation/plane-position candidate bucketing, with exact
  existing checks after lookup and proof that bucket boundaries omit no pair.

Acceptance: actual production extraction and opening tests preserve rectangles,
native side policy, holes and complete-asset coverage. Compare serial executable
benchmarks and deterministic operation/allocation budgets. A changed output or
tie rule is a semantic change requiring separate coverage qualification and
cache invalidation; it cannot be hidden in a performance-only patch.

### Phase 3: bound scheduling and account for complete frame work

Make collection, coverage, merging, selection and publication preparation
explicit resumable stages. Budget checks must occur inside expensive work,
not only after a complete reference. Include completion work in the same
scheduler; a completed collection must not trigger an unbudgeted merge/cache/
injection burst in that frame. Retain the current 1 ms setting as a soft target,
not a guarantee about operating-system scheduling or native destructor time.

Before changing collection lifetime, prove which current-cell operations keep
each geometry's data live and immutable. Copy bounded admitted mesh data into
Rust-owned snapshots at that boundary, then perform resumable CPU math after
releasing CellRefLock. Do not merely shorten the lock around unowned pointers.
Capture and memory budgets are part of this design, not an unbounded queue.
Discard stale snapshots/results using the existing world/cell/graph identity.

Keep native publication atomic with respect to its verified readers/publishers.
If native creation work needs staging, retain unpublished objects explicitly,
roll back partial construction and publish only the validated target set at the
safe boundary. Preserve graph release outside the publication/tracking locks.
Do not claim that graph destruction or a contended engine call is time-bounded.

Account separately for collection/lock wait, pure geometry, completion,
publication and persistence. Report actual-frame warnings using a cooldown
that advances on frames, and include completion in generation cost. Avoid
routine diagnostic allocation, logging or file writes on the frame path.

Acceptance: deterministic per-advance work limits, interruption at each pure
CPU stage, stale-result rejection and output equivalence on actual fixtures.
Compare total CPU and worst-slice timing; improving the maximum slice must not
silently multiply total work. Game-only lock wait, native integration and frame
timings remain unmeasured until separately observed.

### Phase 4: cache provenance, validation and persistence

- Validate finite positions, positive supported sizes, the native rotation
  contract and valid policy/confidence fields before native use. Establish
  numeric tolerances from generator/native evidence. Check aggregate encoded
  and decoded size/count budgets, not only per-cell counts.
- Separate immutable local geometry results from cached world placements.
  Prove source reference re-resolution and transform/material/geometry
  validation before reusing a world-space rectangle. Plugin names and sizes
  alone are insufficient for asset overrides or save-dependent changes.
  Define invalidation for changed or unavailable sources and merged provenance;
  a merged plane's first base-form ID cannot validate all its sources.
- Keep settled, pending and budget-limited provenance explicit. Revalidate
  source changes through a verified lifecycle/membership contract; do not
  invent a cell-ready flag, assume callbacks exist, or poll config per frame.
- Advance the cache revision when descriptors, readiness, provenance or
  extraction semantics change. Include all output-affecting choices in the
  signature. Reject actual older caches and regenerate validated coverage.
- Compute serialization capacity from actual entries and bound snapshot work.
  Evaluate incremental serialization before adding concurrency. Any offload
  uses a bounded immutable snapshot and one sequenced writer, activated only
  at the established post-DeferredInit boundary. Preserve atomic replacement,
  failure retry and newest-snapshot ordering. Revisit the previous reverted
  offload only after its retained failure evidence has been understood.

Acceptance: production decoder and file path tests with actual archived cache
inputs, invalid numeric records, truncation, failed replacement and schema
changes; source changes must invalidate affected world placements. Derive the
memory/file budget from repository VAS constraints and actual cache workloads
before implementation. Source lifetime, change notification and rotation
tolerances remain research gates, not assumed implementation details.

### Phase 5: reuse immutable mesh analysis

Reuse local bounds, support hulls and triangle-coverage results for repeated
geometry and settle passes. Key by validated geometry/content and extraction
semantics, not a raw engine address or base FormID alone. Keep world transform,
scale, material admission, horizontal rejection and native side policy at the
instance boundary. Own cached data in Rust, bound its memory, and invalidate
it when the verified source changes. No new worker is needed for this phase.

Acceptance: repeated real assets and different verified instance transforms
produce the same rectangles as direct production extraction. Measure cache
lookup/capture cost, CPU saved and memory retained; an optimization that only
moves an equivalent cost into content hashing is not qualified as a win.

### Phase 6: improve usefulness within the same native plane budget

After correctness and scheduling are qualified, evaluate these independently:

1. Retain a bounded, spatially diverse candidate reservoir, then reselect after
   meaningful observer movement with hysteresis. The current cache permanently
   loses candidates outside the initial observer's top set. Choose reservoir
   and refresh thresholds from actual workloads, not guessed constants.
2. Compare distance/area scoring with projected angular usefulness. The native
   bound consumer exits after a successful occlusion rejection, so useful
   ordering can reduce tested pairs. Prove any own-node reordering boundary;
   do not reorder authored nodes or churn native objects on every frame.
3. Recover additional solid rectangles around openings only when their marginal
   usefulness justifies their share of the existing cap. Every rectangle must
   retain the same surface-coverage proof as the current single result.
4. Qualify merge conservativeness before expanding merge coverage. The current
   gap, offset and angular tolerances need proof across repeated merges. Carry
   coverage provenance or establish a conservative geometric bound. Evaluate
   merging before final shrink only after that proof; do not fill an unproven
   gap to make a larger occluder.

Acceptance: real-asset opening, thin-surface, negative-scale and transformed-face
regressions; deterministic selection; stable native object reuse; unchanged
shared count budget. Native side policy stays as implemented until its complete
consumer contract is reverified. Broad-phase engine hooks, compressed formats,
larger caps/radii and off-thread engine traversal are outside this plan.

### Qualification and stop conditions

For each implementation phase, define the observable first and preserve an
unchanged failing result for confirmed behavior that can execute offline.
Exercise shipped Rust/native boundaries where available; do not replace native
integration with mocks, mirrored algorithms or source-order assertions. Use the
owner waiver and direct engine evidence for game-only boundaries, with those
limits stated explicitly. No game execution is requested as part of this plan.

Run focused regressions, affected core/helper suites, formatting, document/link
checks, `git diff --check` and the complete supported
`i686-pc-windows-gnu` release build after code changes. Recheck startup footprint
when a phase actually changes startup-visible state, imports, TLS, config or
workers. Pure Rust output-preserving changes do not require speculative new
engine research. Stop a phase when its acceptance evidence is sufficient.
Deployment and packaging remain user-only. Implementation results are recorded below.

### Implemented outcomes and remaining research gates

The current changes implement the correctness, owned scheduling and local-cache
work above. The native admission correction is supported by the preserved
[admission review](../analysis/radare2/output/occlusion_admission_review_20261104.txt).
The real archived WoodShack surface runs through the production owned pipeline,
cache codec and transformed-instance extraction. Decoder cases include actual
legacy cache input, nonfinite data, invalid indices, truncation and signature
changes. The real file path exercises replacement and failure cleanup. Evidence
and serial CPU probes are retained under
`.reports/20261104-occlusion-stability/post-review/`. Component stress inputs are
not gameplay or FPS acceptance.

Phase 6 was evaluated without changing geometric coverage or native ordering.
The reverified [native consumer](../analysis/radare2/output/occlusion_selection_review_20261104.txt)
walks forward and exits after a successful bound rejection. That establishes an
ordering opportunity, not a useful-order oracle for the supplied workload.
Reservoir/movement thresholds, projected scoring and additional opening rectangles
lack qualified real-workload evidence; no thresholds or coverage proof are
invented. Expanding merging remains blocked by its tolerance proof gap. These
proposals stay separate research work, with default cap/radius/side policy intact.
No guessed FPS gain, authored-node reordering or per-bound hook is introduced.

The earlier owner report of no crashes applies to the committed ownership repair.
New game-only image, streaming, native allocation repair, locking and frame/FPS
behavior is not run under the owner's standing waiver. Offline qualification does
not convert those unknowns into runtime acceptance. Arbitrary scripted live
geometry changes outside cell transition/revalidation remain an integration limit.

Offline qualification passed for the production regressions and file path,
affected core/helper suites, supported 32-bit release build, formatting, document
checks and final diff review. Startup imports, CRT initializers and normalized
TLS inputs match the retained baseline. Static/offline agreement does not prove
game startup, native integration, images or FPS. Deployment remains user-only.


## 13. Reported performance and active-count regression

The owner reports significantly degraded performance after `ea3fcc6` and frequent
`0/N` active readings despite rotating the camera. The supplied session reached
DeferredInit with radius zero and recorded module frames of 6.7, 16.2 and 8.8 ms.
Its log and revision-11 local cache are retained in
`.reports/20261104-occlusion-regression/`. Debug scan summaries were disabled;
no exact native admission history or restart sequence was captured. The standing
owner waiver permits offline correction, not a claim of runtime acceptance.

Direct review establishes distinct faults:

- The active-count sampler is inside the fully settled branch. Collection and
  incomplete/capped settling can leave its displayed value unchanged forever.
  A stale zero is not evidence that the native `+0x40` flags were zero.
- Capture reacquires CellRefLock, enumerates and sorts the entire reference
  membership on every CPU-only face/merge/selection frame. Membership includes
  non-occluding actors and transient references; their changes discard geometry
  work even when the admitted static sources remain unchanged.
- The old 8,000-triangle coverage target also limits inexpensive native input
  copying, stretching publication latency independently of the elapsed budget.
- Owned coverage starts another face even after acquisition has spent the frame
  budget. This fails offline on the real archived WoodShack input before edits.
- Checkpoint preparation also creates/writes/flushes/renames files on the frame
  thread. A production-path test reproduces that filesystem effect before edits.
  The new worker is required for this fault; it is not a gameplay worker.
- Stable hard-limited output still spends the entire fast settle window although
  retries cannot raise fixed input limits. It now retains cold rescans without
  claiming completeness or dropping admitted planes.

Correction plan: sample and repair periodically in every admitted normal frame,
independent of generation/settle state; separate native acquisition from owned
CPU stages; respect the shared elapsed target before starting more work; bound
native capture by elapsed time, reference count and the existing total input
limits; compare only eligible reference membership and validate it again before
publication. Keep graph/plane ownership, reader/publication exclusion, native
side policy, default enablement, cap, radius and the decoded input budget intact.
No new engine hook, config field, host ABI or deployment is introduced. A single
post-DeferredInit writer is necessary to remove blocking file operations from
presentation. It receives only encoded bytes and never owns decoded/engine data.

Acceptance uses the unchanged expired-budget failure, direct versus cached
production extraction across the supplied real meshes, the actual owned
scheduler and affected suites. Native list sampling, streaming and gameplay FPS
remain game-only and unrun. The supplied cache's 172 meshes reproduce direct
extraction across the tested rigid/mirrored instances; this does not prove full
scene composition or engine frame performance. The earlier single-mesh warm
microbenchmark did not qualify scheduling and must not be used as an overall
feature-performance claim.

The historical October "cache-write" evidence includes a native plane-cache
write fault, not proof that a disk worker corrupted game memory. This correction
keeps the accepted native ownership repair and isolates file publication by its
owned-byte input type. Direct source/binary ownership evidence remains distinct
from attribution of the earlier crash writer.


### Regression correction qualification

Both newly reproduced failures now pass: an expired generation frame leaves the
queued real surface untouched, and checkpoint preparation performs no filesystem
publication. The real worker publishes a decodable cache on another thread,
rejects a second in-flight checkpoint, preserves old bytes under an exclusive
Windows sharing violation, cleans its temporary file and succeeds on retry.
Reader and writer use the same absolute destination fixed at DeferredInit.

Affected suites, captured-mesh equivalence, supported 32-bit release, formatting,
document and diff checks passed. The deployed reported core matched the retained
pre-edit release. Imports, CRT initializers and normalized TLS inputs match that
baseline after correction. Pure CPU probes remained variable and do not establish
an overall FPS improvement. Native list repair/admission, streaming, images and
actual gameplay performance remain unrun under the owner waiver. The original
ownership repair, side policy, cap, radius, enablement and decoded input limits
are preserved. Deployment remains user-only.

## 14. Geometry-driven coverage expansion: theoretical design

The owner reports that planes appear around buildings while outdoor locations
without buildings often show `0/0`. The owner requests theoretical improvement
without obtaining runtime evidence. This section proposes a design; it does not
attribute the stopped location to a particular filter, change production behavior,
or claim restored effectiveness. No further game run or runtime capture is a gate
for this research. The supplied mesh inputs can support offline geometry work.

### Existing limitations and the correctness objective

Direct source inspection establishes that collection accepts STAT/SCOL references
only, not landscape terrain. Geometry admission requires three positive AABB
extents and a largest world extent in `256..=8192`. Candidate extraction searches
only six local AABB faces, considers vertices/triangles near those extreme planes,
and excludes world normals with `abs(z) >= 0.8`. These restrictions predate the
post-stability redesign. They do not establish whether an arbitrary natural
location has useful occluders, but they exclude flat geometry and orientations
which a general surface extractor could consider.

For every admitted camera and target, a proxy rejection must imply that the
rendered source also occludes the target. A sufficient surface construction is
a rectangle contained in an actually opaque planar surface, with matching side
visibility and depth. Projected coverage alone is insufficient when triangles
lie at different depths. Neither a convex hull, a near-plane tolerance, nor
shrinking in two dimensions proves the required three-dimensional containment.
Numeric error and the native plane construction also belong to this proof.

The verified consumer in sections 2.3 and 12 rejects a bound using one rectangle's
pyramid; it does not combine several small rectangles to prove that rejection.
Consequently, plane count or summed area alone is a poor effectiveness measure.
Large useful rectangles and low redundancy matter under the shared native cap.

### Proposed additive extraction

1. Keep the current extractor as the baseline candidate source. Introduce a
   separate surface-patch candidate source so expansion need not remove existing
   building candidates. Final selection still uses one shared configured cap;
   extra candidates can displace old ones, so selected-set usefulness needs its
   own comparison even when the candidate set grows.
2. Derive patch frames from actual nondegenerate mesh triangles. Build bounded
   adjacency and group compatible opaque surfaces. Compare membership against a
   fixed supporting plane rather than allowing accumulated pairwise angle or
   offset drift. Approximate grouping may propose candidates, but cannot certify
   their coverage. Exact shared geometry can connect duplicated-index seams;
   proximity alone cannot authorize welding across gaps.
3. Fit one or more rectangles inside each patch's actual triangle union,
   preserving openings and disconnected components. Require full rectangle
   containment, not covered grid centers or corners alone. A grid may accelerate
   candidate search; the final geometric certificate must cover the entire
   rectangle and account for depth/numeric error. Candidate orientation is not
   limited to the six AABB planes.
4. Apply usefulness and size decisions to proven rectangles rather than requiring
   nonzero mesh thickness or rejecting an entire large mesh. A valid planar
   source needs triangle area, not three positive box dimensions. Horizontal
   orientation is not itself a proof of uselessness: a supported roof or slope
   can occlude geometry for some cameras. Do not remove those gates from the old
   path before qualifying the new coverage rule.
5. Match the source's rendered side visibility. Thickness and a rectangular hull
   do not prove two-sided rendering. Triangle winding, material culling, signed
   transforms and the native activation convention must agree before a new
   candidate can publish. Their unresolved native facts remain explicit; no new
   side flag is inferred from the theoretical construction.

This first extension can recover supported oblique surfaces. It cannot guarantee
large rectangles on a smoothly curved rock. The latter motivates a second,
independent construction: planar sections inside a verified opaque solid.
An interior rectangle is conservative for rays entering that solid from outside.
Watertightness, consistent orientation, absence of intersecting/ambiguous shells,
opaque rendering and camera-domain validity must be established before relying
on that argument. Open or ambiguous meshes retain the surface-only path.
Closing holes by flood fill is not an exact substitute for those conditions.
Terrain requires a separately verified source/lifetime collector; improved STAT
math cannot make currently uncollected LAND geometry appear in the input.

### Cost, selection and offline qualification

Compute content-dependent patch analysis once per validated local mesh and reuse
it across instances. Keep instance transform, material admission and world
eligibility at the live boundary. Extend the existing bounded/resumable jobs;
retain the approved decoded-input budget, native plane cap and lifecycle repair.
Patch topology, scratch and cached rectangle metadata need explicit accounting
as well; they are not free merely because decoded arrays fit. Persisted analysis
changes require a schema/signature change and old-data rejection.

Evaluate candidate selection using projected usefulness, overlap and the native
whole-bound criterion. The current distance/area score lacks orientation and
redundancy terms. Projected area is still a heuristic for saved work, not a proof
of frame-rate gain. Camera-dependent reselection must be bounded and avoid
per-frame native object churn; thresholds are to be established by executable
comparisons rather than invented here.

Offline acceptance must execute production extraction on actual asset meshes.
Compare baseline and expanded candidate sets; check every new rectangle's
support, depth and side certificate; preserve holes; test equivalent rigid
representations and signed scales; and measure total work, maximum slice cost,
completion latency and memory. Offline visibility evaluation should distinguish
false rejection from missed rejection against original mesh triangles and use
whole bounds, not only point rays. Sampled views can measure usefulness and find
counterexamples, but do not replace the geometric conservativeness proof. Such
evaluation does not reproduce the game's material/composition or establish FPS.

### Research basis and limits

- Silvennoinen et al., [Occluder Simplification Using Planar Sections](https://users.aalto.fi/~laines9/publications/silvennoinen2014cgf_paper.pdf),
  2014: motivates interior slices and direction-dependent occlusion quality.
  Its voxel discretization can fill small holes and permits bounded error; it
  is not a drop-in exact coverage certificate for this native consumer.
- Wu et al., [Occluder Generation for Buildings in Digital Games](https://gaoxifeng.github.io/papers/2022/occluder.pdf),
  2022: combines surface patches and volumetric candidates, and evaluates false
  culling separately from recovered occlusion. Its sampled optimization and
  preprocessing costs do not establish our conservativeness or frame budget.

The proposed first delivery is surface-patch extraction with explicit coverage
certificates and offline comparison. Interior sections, terrain acquisition and
camera-dependent selection remain separate extensions, each with its own proof
and budget. This design neither promises a nonzero plane count in every cell nor
treats the owner's coverage report as a demonstrated cause of the recent changes.

## 15. Coverage and per-frame performance implementation plan

Status: implementation authorized by the owner's subsequent `proceed`. The
performance phases are in qualification; coverage research has the additional
gate below. The owner explicitly
excludes obtaining runtime evidence; offline execution of owned geometry remains
available. Separate coverage expansion from output-preserving optimization so
neither can hide a regression in the other. Preserve the accepted graph/plane
lifetime repair, main-thread/native phase boundary, default enablement, shared
plane cap and approved decoded-input budget throughout.

### Findings that determine the order

- `vertices_local_aabb` validates all coordinates, copies them into owned input,
  then calls `aabb_of`. The decoder also rejects nonfinite vertices before its
  bounds call. The current `wide::f32x4` bounds loop gathers AoS coordinates into
  vectors and keeps six min/max accumulators. The local 32-bit release code
  contains packed min/max but also scalar coordinate loads, NaN-selection masks
  and stack traffic. Thus explicit SIMD already exists, but its source notation
  is not evidence of an efficient kernel. `wide` 1.7.1 has `fast_min/fast_max`
  without that NaN-selection work; using them requires the finite-input contract
  and equivalence checks, not a global floating-point mode change. Raw function
  disassembly and target features are retained under
  `.reports/20261105-occlusion-plan/`.
- Near-face filtering, projected triangle membership, boundary intersection and
  recovery-grid evaluation are written as scalar indexed loops. LLVM can still
  vectorize some expressions: inspect the owning generated loop before claiming
  that all its arithmetic is scalar. Their regular point/triangle arithmetic is
  a better SIMD candidate than native linked-list traversal or heap updates.
- A face remains an indivisible CPU unit in `Generation::advance_owned`. It can
  inspect the mesh triangles, sort boundary keys, visit the recovery grid and
  search rectangles before yielding. The 1 ms elapsed admission is therefore a
  soft target, not a bound on a generation frame. Completion also performs
  proof/signature work, record copies, union selection and native injection
  outside that inner face budget.
- `refresh_neighbors` starts a fresh clock before input validation rather than
  consuming the presentation's original deadline. Its effect is conditional on
  nonzero radius; the default radius is zero. It must nevertheless participate
  in the same frame-work accounting as center generation and maintenance.
- Every mesh lookup computes a serial 64-bit FNV recurrence, scans a VecDeque,
  compares full input on a hit and moves the hit to the front. The 32-bit
  generated fingerprint uses multi-instruction 64-bit multiplication. Lookup
  complexity, hashing, equality, ownership and copying all count toward reuse
  cost; the earlier one-mesh warm benchmark did not qualify a populated pool or
  full collection. No unverified engine-address shortcut replaces input equality.
- Additional candidates increase extraction/selection work and may replace
  existing useful planes under the cap. Increasing candidate or active counts
  is not itself acceptance. The native whole-bound rejection and per-plane cost
  remain the effectiveness constraints described in section 14.

### Delivery sequence

| Phase | Concrete outcome | Owning implementation | Acceptance before proceeding |
| --- | --- | --- | --- |
| A | Establish whole-owned-pipeline comparisons on actual meshes, including cold/warm and populated-cache cases | Existing geometry tests/ignored benchmarks and cache test helpers | Baseline outputs, stage work, slice distributions, completion frames and peak memory recorded; no new engine mocks |
| B | Reduce finite-validation/bounds and cache-hit overhead without changing rectangles | `runtime_generate.rs`, `runtime_generate_cache.rs`, private SIMD helpers if needed | Full descriptors, side policy and rejection decisions unchanged; complete offline input-preparation/reuse cost improves on repeated comparisons |
| C | Make expensive owned faces resumable and use one presentation deadline | `runtime_generate.rs`, `runtime_generate_work.rs`, `runtime.rs` | Same final output for sliced/uninterrupted execution; interrupted owned stages retain progress; worst slices and completion latency compared |
| D | Vectorize regular coverage work with bounded scratch | Geometry kernels and production owned face job | Scalar/SIMD equivalence on actual inputs and edge cases; codegen inspection plus end-to-end timing includes preparation and tails |
| E | Add certified, arbitrarily oriented surface patches | Private owned surface-extraction module, generator/cache | Recover supported candidates missed by six-face extraction; preserve existing candidate source; every new rectangle has a coverage/depth/side certificate |
| F | Improve usefulness of the capped selected set and bounded refresh | Selection work and runtime publication preparation | Compare actual-mesh whole-bound rejection, redundancy, CPU and native object churn; no weakening of correctness or increase in shared cap |
| G | Extend to verified interior sections and terrain sources | Separate geometry and collector work | Solid/camera-domain proof for interior sections; verified engine lifetime/layout for terrain; independent budgets and qualification |

Phases A-F are the implementation plan for the existing loaded-static feature.
Phase G is separate research, not a reason to delay the earlier improvements or
claim that their static-only input covers landscape terrain. Each phase is
reviewable separately; do not combine all stages into another large redesign.

### SIMD work: specific kernels and constraints

Use SSE2 as the initial implementation baseline: it is enabled for the supported
`i686-pc-windows-gnu` target. Start with safe `wide` operations. Do not enable
AVX2/FMA globally, use `target-cpu=native`, or add CPU detection in frame work.
A wider optional path is justified only after the SSE2 implementation, with
existing usable-feature detection at the admitted lifecycle boundary and an
equivalent fallback. AVX register width alone does not establish a speedup.

1. **Finite input and bounds.** Compare a finite-specialized version of the
   current four-vertex reduction with a lower-register-pressure coordinate-lane
   reduction. Evaluate fused validation/copy/bounds against separate optimized
   streaming passes; fusion is not automatically faster. Keep public/generic
   nonfinite behavior distinct if needed. Test signed zeros, empty input, tails,
   subnormal coordinates and rejected nonfinite input. Engine vertices are only
   four-byte aligned and 12 bytes each: no assumed 16-byte alignment or load past
   the last vertex. Count copying and AoS conversion in the benchmark.
2. **Four recovery cells per triangle.** Broadcast one projected triangle and
   evaluate four adjacent cell centers in parallel. This avoids indexed gathers
   for four unrelated triangles. Prepare the triangle deltas/area once, retain
   the scalar operation order per lane, and form coverage bits from comparisons.
   Skip fully covered groups and handle partial rows with masks or scalar tails.
   Keep the current tolerance/edge semantics unchanged in this performance phase;
   reassociated edge equations or a new raster rule are separate semantic work.
3. **Boundary clearing and mask storage.** Evaluate groups of four cell rectangles
   against one boundary segment where profitable. A 16-bit row mask can replace
   a boolean row and accelerate covered-group checks and OR/clear operations;
   the histogram search must preserve its current rectangle and tie rule.
   Coverage samples generate candidates, never certify new geometric support.
4. **Patch classification/setup.** For new surface extraction, batch signed
   distances, triangle bounds and normal tests on owned input. Use transient
   SoA/AoSoA blocks only where their construction is amortized. Do not permanently
   duplicate the decoded vertex/triangle arrays merely to obtain vector loads.
   A triangle-index gather, transposition and packing cost belongs to the kernel
   comparison, not to an unmeasured setup stage.
5. **Selection and exact equality.** Consider bounded batches for distance/facing
   scores and bitwise input equality only after the preceding work. Compare
   compiler-generated slice equality before replacing it manually. Float equality
   cannot replace `to_bits` identity. Preserve score/tie arithmetic during B-D:
   removing the current sqrt-then-square can change floating-point rankings and
   belongs to the explicitly changed selection policy in F.

No fast-math, approximate reciprocal, FMA contraction or new epsilon is a hidden
optimization. The current predicates have boundary-sensitive float semantics.
For new coverage certificates, use proven error bounds and a robust scalar
fallback for ambiguous lanes rather than treating SIMD comparison masks as
exact topology. Shewchuk's adaptive predicate work supplies a basis for that
approach, but orientation predicates alone do not prove complete rectangle or
three-dimensional depth containment. Audit precision/rounding on this actual
32-bit target before adopting any predicate implementation.
Keep the caller's floating-point control state unchanged. Include finite-input
overflow, cancellation and the active rounding/denormal behavior in scalar/SIMD
comparisons; finite source coordinates alone do not guarantee finite arithmetic.

### Remove repeated work and budget the complete frame

For B, evaluate hash-to-collision-bucket lookup and bounded recency bookkeeping
instead of scanning/moving the whole deque for every hit. A faster fingerprint
may use the existing target-native hasher as a measured candidate; on this target
its state is 32 bits, so retain length checks and complete input comparison and
benchmark collision-heavy cases. It is an index, never a source certificate.
Separate resident lookup identity from persisted format/signature decisions.
Do not rehash/redecode unchanged Rust-owned arrays within one owned job, and
preserve weak provenance identities across safe resident reuse.

For C, introduce explicit owned face stages: source-triangle filtering, support
construction, boundary preparation, grid fill/clear, rectangle recovery and
certificate/output. Retain triangle/row cursors and mask state across advances.
Publish a cached local result only when its whole face job completes. Share the
original frame deadline among presence repair, center/neighbor work, completion
and publication preparation. Use both bounded operation batches and elapsed
admission; do not pay a clock call for every SIMD lane. Choose batch sizes from
executable comparisons and make at least one admitted bounded unit progress.

Keep native snapshot acquisition at its proven lock/lifetime boundary. Splitting
an owned face is safe; splitting an engine array copy across frames by retaining
a borrowed pointer is not. Fresh membership validation remains required until
an alternative is proved. If restarts consume repeated work, use per-reference
owned dependencies to explore scoped invalidation, with budget/accounting and
removal proofs; do not simply ignore source changes to guarantee completion.

Measure uninterruptible sorts, snapshot copies and bounded native calls
separately. Prefer bounded scratch reuse and moving owned records over cloning
full candidate lists where ownership permits. Stage native construction only if
its measured/static work justifies it: retain unpublished objects, reject stale
targets, roll back partial work and publish at the existing safe atomic boundary.
The engine list must never expose a partially assembled unsafe set. Native lock
wait/destructors remain outside a hard wall-clock guarantee. No new geometry
worker, shader path, provider hook or startup/config owner is part of A-F.

### Offline comparison and release criteria

Use the existing complete WoodShack fixture and already supplied mesh corpus,
and add provenance-backed on-disk rock/cliff, oblique, flat and opening-bearing
assets as needed for the new surface path. No new game capture is required.
Archived meshes without instance/material metadata support local extraction
comparisons, not assertions about their actual game placements or side flags.
The existing tessellated-wall and merge probes remain component stress measures;
the 64x64 wall exceeds production's vertex admission cap and is not a shipped
complete-mesh workload. Do not invent scene fixtures to replace unavailable
native integration evidence.

For every performance candidate, compare unchanged production code with the
candidate on identical inputs, build settings and hardware. Run serial warm-up
and repeated interleaved baseline/candidate rounds; report variance. Measure:

- total owned input-preparation/reuse and extraction time, including
  conversion/hash/equality;
- per-advance median, p95, p99 and maximum; bounded work per advance and number
  of advances to publish, so shorter slices cannot conceal a stalled generator;
- cold, warm, populated-cache, eviction and interrupted-job behavior, including
  zero-output inputs; allocations and peak decoded/scratch/metadata residency;
- exact descriptors/rejections for B-D; certified candidate coverage and
  whole-bound occlusion precision/recall for E-F under explicitly described
  offline viewpoints. Sampled visibility is an effectiveness comparison, not
  proof of zero false culling for all viewpoints.

Execute input preparation through the same production kernels used by native
capture, factored out where necessary; never fabricate native cells or replace
CellRefLock traversal with a timing model. Offline geometric whole-bound metrics
evaluate actual output rectangles against mesh geometry. They are not execution
of the engine consumer and must not be reported as native integration evidence.

Retain an optimization only when full-work comparisons establish its benefit;
inspect the affected release loop for actual packed instructions, conversions,
tails and spills. Do not trade additional total work, completion latency, output
coverage or precision for a flattering kernel average. When implementing, run
the relevant production-path regressions, affected crate suite, supported 32-bit
release build, formatting and diff checks. Recheck startup contracts only when
their inputs change. No runtime test is requested; game-only composition,
material integration, lock timing and FPS remain explicitly unmeasured.

### Additional primary references

- Intel, [Vectorization Programming Guidelines](https://www.intel.com/content/www/us/en/docs/dpcpp-cpp-compiler/developer-guide-reference/2023-1/vectorization-programming-guidelines.html):
  data access, alignment and AoS/SoA tradeoffs. This does not justify converting
  every array or assuming native input alignment.
- LLVM, [Auto-Vectorization](https://llvm.org/docs/Vectorizers.html): gather cost,
  vectorizer cost models and floating-point reduction restrictions. Compiler
  vectorization still needs inspection and complete-work measurement.
- Hasselgren et al., [Masked Software Occlusion Culling](https://www.intel.com/content/www/us/en/developer/articles/technical/masked-software-occlusion-culling.html):
  SIMD/mask organization as a design reference. Replacing the game's occlusion
  consumer with that rasterizer is outside this plan.
- Shewchuk, [Adaptive Precision Floating-Point Arithmetic and Fast Robust Predicates](https://www.cs.cmu.edu/~quake/robust.html):
  adaptive treatment of ambiguous geometric tests and the warning about extended
  precision on older x86. A robust predicate is one part of a coverage proof.

### Coverage experiment and revised integration gate

The offline natural corpus contains 317 complete physical rock/cliff geometry
blocks. It is not a reconstructed scene, material-admission record, or installed
override winner. Provenance and complete decoded inputs are retained under
`.reports/20261105-occlusion-plan/`. At identity placement, the legacy extractor
produces 83 rectangles. A single-triangle inscribed-rectangle experiment on
eligible meshes with zero legacy output fits 19 additional size-admitted
rectangles, but none passes exact coplanarity of the native f32 corners with the
source triangle. The unqualified experiment is archived there and is not part
of production. This does not disprove grouped coplanar patches; it does not
qualify a broad curved-rock improvement either.

Individual blocks and an untransformed per-file union also fail an exact welded
oriented-edge closure screen. The latter is not an assembled-object certificate:
NIF hierarchy transforms and material admission were not established. Do not
infer solid interiors, close small gaps, or call a convex hull an occluder from
these inputs. Geometry tolerances cannot silently replace the coverage proof.

The next candidate is camera-region-certified mesh projection, an extension of
the surface phase rather than unconditional interior filling:

1. Preserve the legacy candidate source. For an otherwise unproductive admitted
   opaque mesh, choose a world-axis proxy plane behind its source vertices as
   seen from a reference camera outside the source AABB. Perspective-project
   admitted source triangles onto that plane and search for a fully supported
   rectangle. A curved/open source need not enclose a volume.
2. Establish actual source winding from live stencil state. Binary verification
   closes `NiGeometry +0x9C` property-state ownership, stencil slot `+0x10`, flags
   `+0x18`, draw-mode bits 10-11, and the renderer's handedness mapping. Preserve
   unknown or stencil-tested sources on the legacy path. The renderer couples
   projection-X reversal with cull-map selection; do not copy the shadow
   renderer's fallback D3D constants as a front-side oracle.
3. Certify initial rectangle support against actual triangles and oriented
   boundary edges. Preserve depth order and holes. Require exact orientation
   signs for certification; a sampled mask only proposes the rectangle.
4. Form camera half-space constraints which preserve source-triangle facing,
   source/proxy depth order, and separation of every projected source boundary
   from the rectangle. Their connected intersection containing the reference
   camera preserves the rectangle's positive coverage winding. Prove this
   invariant before publishing candidates; mere corner samples are insufficient.
5. Derive a camera AABB inside that intersection. Certify its eight corners
   against every constraint, with fail-closed robust predicates. Store only that
   bounded validity domain with the native rectangle; regenerate constraints
   during certification rather than retaining an unbounded per-plane list.
6. Validate the actual camera at the native admission call, not a prior Present.
   Static research finds one call at `0x00B5AD8C` to `0x00C358A0`, with thiscall
   plane and three by-value camera floats, AL result and `RET 0xC`. The original
   result is ANDed with the frustum test. A prepared inert callsite bridge can
   chain that provider and reject only our additional camera-scoped records
   outside their certified domain. Authored and legacy records keep provider
   behavior. Activation, signature ownership, reentry and metadata publication
   still require qualification; no projected record may publish without the
   active guard. Existing main-frame reader quiescence and strong graph/plane
   ownership remain mandatory.
7. Refresh invalidated domains through bounded owned generation and exact native
   diffing. Include the domain in semantic identity, and keep old validated
   candidates while replacement work progresses. Limit extra candidates and
   metadata within the existing shared plane/input constraints. Compare useful
   coverage, refresh latency, complete CPU cost and native churn offline before
   accepting the extension. No game run is requested.

Raw binary evidence is in
`analysis/radare2/output/occlusion_patch_cull_contract_20261105.txt`. It also
reconfirms that the native occlusion frustum has six storage slots with bit 1
disabled: one rectangle plane and four side planes are active before further
clipping masks. There is no far plane or general camera-inside-source guard.
The guard above is therefore a necessary part of any accepted camera-scoped
proxy, not optional diagnostics or a new assumption about camera movement.

## 16. Native consumer scope and coverage proposals, 2026-12-11

Status: research and proposal only. No production code, configuration or
default changed. Sources: the byte-matching decompilation in
`.research/fnv_decomp` (Steam 1.4.0.525) and radare2 against the supported
executable. Facts marked **(r2)** were verified in disassembly. Every fact
that a proposal depends on carries that mark. Decompilation names are
PDB-derived labels and are not authority.

### Where an injected plane can reject work

Four native paths read the occluder list at `BSPortalGraph + 0x08`. Each path
uses only records whose `+0x40` admission is 1, which `0x00B5AC90` sets every
frame.

| Path | Entry | Occludees | Predicate |
| --- | --- | --- | --- |
| A. Multibound classification | `0x0045B070` -> `0x00B5BBE0` -> `0x00C47150` | `BSMultiBoundNode` children only: cell slot 7 (authored multibounds), slot 2 (four land-quadrant AABB multibounds per loaded cell, created by `TESObjectCELL::Load3D` `0x00545CF0`), scene-root child 6 and region actor roots | The whole shape lies inside one occluder pyramid. The first rejection stops the loop. Neighbor links are ignored. |
| B. High actor culler | `0x008D6D40` | the fade-node sphere of each high actor | The same single-plane test, against every admitted occluder with no early exit. |
| C. Portal-graph traversal | `0x00B5F170` **(r2)** | builds the ShadowSceneNode compound frustum at `+0x138` | When the graph room root is null (camera in no room), every admitted occluder is appended through `0x00C47D20` **(r2)**. Joined pairs apply. |
| D. Main scene accumulation | `0x00873200` when `bMTRendering:Display` is set (`0x011F94B4`) **(r2)** | every non-culled leaf under each loaded cell's slot nodes: actors, land, statics, dynamics and multibounds. Since 2026-12-20 Psycho routes land and `LandLOD` out of this path ([MT terrain culling](fnv_mt_rendering.md#terrain-culling)). | The culler's `+0xC0` is set to ShadowSceneNode `+0x138` **(r2)**. `BSCullingProcess::Process` `0x00C4EE90` calls `0x00C491A0` for every visited node **(r2)**. The test uses bound spheres and recurses; the active-plane mask is saved and restored per node. |

Closed scope facts:

1. **Vanilla statics need path D.** `AttachReference3D` `0x00548880` attaches a static
   to slot 3 unless it has a multibound link and `bUseMultibounds:General`.
   Path A never tests slot 3.
2. **Path D exists only with `bMTRendering`.** The non-MT branch calls
   `BSShaderUtil_AccumulateScene` with the caller's culler. The
   `BSCullingProcess` constructor (`0x004A0EB0`) zeroes `+0xC0`. The only
   setters are the MT branch at `0x008740BA`/`0x008740DE` and
   `BSMultiBoundRoom::OnVisible` `0x00C39890`. The latter installs the room's
   own frustum for that room's children and restores the previous value
   **(r2)**. `0x00B5F9B0` clears `+0xC0` after the room groups and never
   installs `+0x138` **(r2)**. Every other caller of the shared `+0xC0` setter
   `0x00874460` is an unrelated class (alchemy, face-gen, SpeedTree and
   distant-object code).

   With `bMTRendering=0` and the camera outside rooms, injected planes reject
   only land quadrants, authored multibounds and high actors; they never
   reject ordinary statics. `Renderer_Init` `0x004DA670` is the only writer of
   `0x011F94B4` that was found **(r2)**. Reading that byte after
   DeferredInit therefore gives the effective mode, including any
   modification by another plugin.
3. **One graph object.** `TESObjectCELL::AttachToWorld` `0x00552970` installs
   cell `+0xD4` through `SetPortalGraph` `0x00B5DDF0` (`0x00552AAC`). Every
   other caller passes null **(r2)**. For an exterior, `0x00545B30` fills cell
   `+0xD4` from `TESWorldSpace` `+0x6C`, which `0x005831D0` creates once and
   caches **(r2)**. The high actor culler reads interior cell `+0xD4`
   (`0x009D9F20`) or worldspace `+0x6C` (`0x006698D0`) **(r2)**. Paths A-D
   therefore all read the list that the runtime appends to.
4. **Rooms.** `BSPortalGraph + 0x2C` is the camera's room root: read through
   `0x0056C7F0`, written through `0x0045BC40` at the end of `0x0045B070`, and
   null when the camera is in no room **(r2)**. When it is non-null, paths C/D
   use the room's own frustum and lists, and global runtime planes reach only
   paths A and B.
5. **Containment and cost.** Every path needs a whole bound inside one
   occluder pyramid, or inside one joined pair in paths C/D. Path D calls
   `0x00C4A790` once for every pair of visited node and admitted occluder,
   usually exiting at the first plane. An admitted plane that hides nothing is
   pure per-node cost. Path A costs multibounds x occluders.
6. **INI gate.** `bEnableBoundingVolumeOcclusion` feeds
   `BSShaderAccumulator_SetRunBoundingSphereTests` in `Main::DrawWorld_Init`
   `0x00872B00`. It is not the plane gate.

### Per-edge disable bytes are engine-owned frame state

`BSOcclusionPlane::WithinFrustum` `0x00C33CF0`, called from admission,
rewrites `+0xE6..+0xE9` every frame **(r2)** (stores at `0x00C33E12` and
following). An edge byte is 1 when both of its corners lie outside the same
view-frustum plane. Edges map as `+0xE6` c0-c1, `+0xE7` c3-c2, `+0xE8`
c0-c3 and `+0xE9` c2-c1. `0x00C33870` then clears side plane `index + 2`.
The runtime neither owns nor needs to initialize these bytes. Authored
linking never writes them.

### Joined planes: exact native contract

- **Links.** `+0xEC + 4*slot` (slots 0-3) holds raw `BSOcclusionPlane*`
  neighbors. The authored `XORD` fixup (extra type `0x76`, resolved in the
  `ExtraDataList` load fixup) stores them through `0x004181C0`, a plain
  `mov [this + 4*slot + 0xEC]` **(r2)**. There is no reference count. The
  destructor `0x004A7090` only runs the `NiObject` base destructor and never
  touches links **(r2)**. A linked plane therefore must outlive every plane
  that points to it while either one is in the list.
- **Type.** `0x00C35980` returns 2 if slot 0 or 2 is set, 1 if slot 1 or 3 is
  set, otherwise 0 **(r2)**.
- **Partner selection** (`0x00C47D20` **(r2)**). For type 1, the partner `N` is
  slot 1 if set, otherwise slot 3. For types 0 and 2, it is slot 0 if set,
  otherwise slot 2. The engine classifies the camera (compound-frustum origin
  `+0x94`) against both planes' geometric planes. A pair is formed only when
  `N` exists, `N+0x40 == 1` and both classifications are equal. Otherwise the
  plane is added alone (opcode 8).
- **Emission.** For type 0, one record. For type 1, records r..r+3 with
  opcodes `4, 8 r, 8 r+1, 5, 8 r+2, 8 r+3, 6, 6`; opcodes 4/5/6 are
  intersection-start, union-start and end (`0x00C47A00`/`0x00C47A70`/
  `0x00C47AE0`). r is P, r+1 is N, r+2 is P with one side plane cleared and
  r+3 is N with one side plane cleared. A paired type-2 plane emits **no
  record**; it relies on its type-1 partner **(r2)** (the switch at
  `0x00C4809A` jumps to the end for type 2). Culled therefore means
  `In(P) or In(N) or (In(P') and In(N'))`.
- **Cleared planes.** With partner slot 1, P' clears plane 2 (P's c0-c1
  edge, `+X`) and N' clears plane 3 (N's c2-c3 edge, `-X`). With partner slot
  3, P' clears plane 3 (P's `-X` edge) but N' clears plane 4 (N's c3-c0 edge,
  `+Z` top) **(r2)** (`0x00C48657..0x00C48794`). Slot 3 is asymmetric. A
  runtime pair should use only P slot 1 -> N with P's `+X` edge on N's `-X`
  edge, and N slot 0 -> P so that N is type 2. The pair condition is
  symmetric, so either P emits the pair or each plane is added alone; no plane
  is lost.
- **Conservativeness.** Suppose P's `+X` edge and N's `-X` edge lie on the same
  line `L`, the camera is on the active side of both planes, and a point X
  lies in P' and in N'. Then X is hidden by the union, whether or not the
  planes are coplanar. P's `+X` side plane and N's `-X` side plane are both
  the plane through the camera and `L`. If X is on P's side of that plane,
  the ray from the camera crosses P's plane at a point that satisfies all four
  of P's edge constraints. That point is inside P and lies before X, so P
  hides X. Otherwise N hides X by the same argument. Segment lengths along `L`
  may differ. The engine's same-side check enforces the camera condition. The
  remaining error is the f32 difference between the two independently built
  seam planes. It must be bounded or covered by certified surface on both
  sides of the seam before publication. Path A/B still see each plane alone.
- Section 14's statement that the consumer cannot combine rectangles holds
  for paths A/B only.

### Terrain contract for heightfield occluders

- Land is split into four quadrants per cell, each 17x17 vertices at 128-unit
  spacing (`TESObjectLAND::GetVertexLocation` `0x0053B450`;
  `GetMinMaxBlockHeight` `0x0053F390` iterates 0x121 vertices).
  `TESObjectLAND::GetVertex` `0x00534240` reads quadrant geometry child 0
  through `NiGeometry + 0xB8` and data `+0x20` with a 12-byte stride
  **(r2)**. These are the same offsets the collector already uses, and the
  engine itself reads them at runtime.
- `TESObjectLAND::Attach3D` `0x005374F0` hides a quadrant by app-culling its
  node (`+0x30` bit 0 through `0x00450F90` -> `0x0043B370` **(r2)**). It does
  so for the cell's hide flags, or when the land is remapped and the cell has
  no objects. The collector's existing hidden-branch test uses the same bit. A
  quadrant whose node chain is app-culled or missing provides no surface.
- Proof obligations: use rendered world-space triangles (geometry world
  transform, not `GetVertex`'s local-plus-offset view). Take the rectangle top
  from the minimum over the triangles it crosses. Require every quadrant
  inside the bounding box of the camera domain and rectangle footprint to be
  drawn, so that the surface crossing on every ray exists. Enforce
  camera-above-surface through the existing `0x00B5AD8C` guard domain.

### Proposals

Ordered by expected effect against risk. All keep the ownership, publication
boundary, shared cap and user-only runtime acceptance.

1. **Log the effective mode.** At DeferredInit, record `0x011F94B4`. When it is
   0, statics are outside the planes' reach; report that rather than tune
   coverage. Also report whether the room root (`graph + 0x2C`) is non-null.
2. **Select planes by what they hide.** Replace
   `area / (1 + (d/2048)^2)`. Snapshot reference root spheres, land-quadrant
   AABBs and authored multibound shapes as owned data. Score candidates by
   the occludees they wholly contain under the path A/D predicates, from a few
   observer samples. Select greedily by marginal gain, drop zero-yield planes
   and reselect with hysteresis (section 15, Phase F). The scoring needs no engine memory.
   When `bMTRendering=0`, only land quadrants, multibounds and actors count.
3. **Terrain cross-section occluders.** Under the terrain contract above, emit
   vertical rectangles below the surface, found as the largest rectangle under
   each row, column or diagonal height profile, and select them through
   proposal 2. Solidity justifies the two-sided window. This targets the `0/0`
   wasteland reports. Land quadrants are themselves path A occludees, so this
   path helps in both rendering modes.
4. **Joined pairs.** Link runtime-owned rectangles sharing a seam line,
   including building corners, using the slot-1/slot-0 protocol only. Unlink
   under the publication lock before releasing either plane. Never link to an
   authored plane. Qualification is the seam-error bound above.
5. **Room-aware interiors.** When the room root is non-null, runtime planes
   reach only paths A/B. Defer room-list insertion to separate lifetime
   research. Use proposal 1 to decide whether generation there is worth its
   cost.
6. **Effectiveness capture and ordering.** Add a debug-only periodic snapshot
   of camera, planes and occludee bounds through the existing writer thread
   for offline evaluation. Order the runtime nodes by yield at publication,
   because paths A and D exit at the first rejection.

No native fact on which these proposals depend remains open. Section 17
supersedes proposal 1. The executable defaults to `bMTRendering=0`.
Path D requires either the game's INI setting or Psycho's experimental
[`mt_rendering` override](fnv_mt_rendering.md) to enable the render worker.
Both default off.

## 17. Static research results and change plan, 2026-12-11

Status: plan only. Every fact below comes from static evidence: radare2 on
the supported executable **(r2)**, or the matching decompilation where noted
(decomp). Nothing here relies on runtime capture, debug builds or debug
data. The owner's part stays a playtest of the finished behavior.

### Closed facts that change the priorities

1. **Single-threaded rendering is the executable default.** The
   `bMTRendering:Display` setting initializer at `0x00F40FC0` passes a default
   of 0 for setting object `0x011C710C`. `Renderer_Init` copies the setting
   into `0x011F94B4` at `0x004DBE4D..0x004DBE59`, and that is the only writer
   **(r2)**. Unless an INI enables it, path D never runs (section 16, fact 2).
   In that case, authored and runtime planes never reject statics, dynamics
   or the main pass's actors.
2. **The plane frustum is built and prepared before drawing in both modes.**
   `Main_OnIdle` runs admission `0x00B5AC90` (at `0x0086EBF5`), then
   `TES_UpdateMultiBoundVisibility` `0x0045B070` (at `0x0086EC18`), then
   `Main_Swap` (at `0x0086EDE8`), which draws through `0x008706B0` ->
   `0x00870BD0` -> DrawScene `0x00873200` **(r2)**. In `0x00B5F170` the
   SSN `+0x138` frustum is reset (`0x00C47980` at `0x00B5F1E9`) and the
   admitted occluders are appended (`0x00C47D20` at `0x00B5F285`). For the
   outside-rooms case, `0x00B5F443` sets SSN `+0x1DC = 1` and calls
   `BSCompoundFrustum::PrethreadOpList` `0x00C49850` on SSN `+0x138` (at
   `0x00B5F45B`) **(r2)**. `PrethreadOpList` builds the pass/fail jump graph
   that `BSCompoundFrustum::Process` `0x00C491A0` walks (decomp). Nothing in
   that sequence branches on `0x011F94B4`.
3. **The culler predicate.** In `BSCullingProcess::Process` `0x00C4EE90`, a
   non-null `+0xC0` frustum replaces the plain view-frustum cull with
   `0x00C49050` (save the active-plane state), `0x00C491A0` (test), attach,
   and `0x00C49100` (restore) **(r2)**. The frustum's root entry is the view
   frustum, set from the camera by `0x00C47980` **(r2)**.
4. **Multithreaded partition** (`0x00873200` **(r2)**, list membership
   decomp):
   - **Task list** (`var_58h`): runs with the SSN frustum (`0x00874670`
     returns SSN `+0x138`; passed at `0x00874026`).
   - **Main-thread list** (`var_44h`): runs with the frustum installed
     (`0x008740BA`; accumulated at `0x008740CE`).
   - **Common list** (`var_38h`): accumulated at `0x008740F2` after the
     frustum is cleared at `0x008740DE`. It holds SSN children 0 and 1
     (`0x00873422`, `0x00873450`), 4 and 5, and the always-render array.
   - **Frustum members:**
     - children 0-2 of SSN child 2;
     - exterior: every leaf of every slot of every cell under SSN child 3,
       except leaf 0 of slot 6 (`0x00873689`);
     - SSN child 6, and children 7 and up.
   - **Interiors:** a different, room-based partition is used (exterior test
     `0x005F36F0` reads TES `+0x34` **(r2)**)).
5. **Single-threaded call sites.** DrawScene calls
   `BSShaderUtil_AccumulateScene` `0x00B6BEE0` with the camera, world root and
   main culler at `0x0087415B` (`E8 80 7D 2F 00`) **(r2)**.
   `Main::InitSceneGraph` `0x0086D590` attaches the ShadowSceneNode to world
   root `0x011DEB7C` through vtable `+0xDC` (at `0x0086D8B3`) **(r2)**. In the
   outside-rooms branch, `ShadowSceneNode::OnVisible` `0x00B5F9B0` calls
   `NiNode::OnVisible` `0x00A5DBE0` at `0x00B5FBE7` (`E8 F4 DF EF FF`) while the
   culler's `+0xC0` is null **(r2)**. `NiNode::OnVisible` skips the children
   when the world bound is null or its radius is 0. Otherwise it calls
   `0x00A59E00` per child, which calls culler vtable `+0x44` (`Process`)
   unless app-cull bit `+0x30 & 1` is set **(r2)**.
6. **Terrain geometry.** `TESObjectLAND::MakeLandTriStrips` `0x005371B0`
   builds each quadrant from 289 (`0x121`) `NiPoint3` vertices taken from the
   land data. It uses one strip of 1021 indices copied from the constant table
   `0x0118AE90` (2042 bytes), and the translation is the block's world offset.
   The calls and counts are **(r2)**; the array roles are decomp. The
   engine's own `GetVertex` reads the same geometry through `+0xB8`/`+0x20`
   (section 16).
   The strip topology is therefore static data in the executable.
7. **Publication order.** `inject` keeps a reused plane at its old list
   position and appends new planes at the tail (`runtime.rs`). The native list
   order is not the selection order.

### Change plan, ranked by effect

| Rank | Change | Effect | Applies |
| --- | --- | --- | --- |
| 1 | C1 single-threaded plane culling parity | Authored and runtime planes start rejecting statics, dynamics and actors on the default configuration | `bMTRendering=0`, exterior, camera outside rooms |
| 2 | C2 yield-based selection | Fewer useless planes and more hidden objects per plane; lowers the per-node cost that C1 adds | always |
| 3 | C3 terrain cross-section occluders | First occluders for open terrain (`0/0` cells) | exteriors |
| 4 | C4 joined corner pairs | Hides bounds that straddle building corners | paths C/D, now both modes after C1 |
| 5 | C5 own-node ordering | Earlier first rejection | always, small |

#### C1. Single-threaded plane culling parity

Goal: in single-threaded mode, give each object the same occlusion predicate
the engine already applies in multithreaded mode, using the engine's own
prepared frustum (fact 2) and its own per-object test (fact 3). There is no
new culling math and no Rust-side visibility test.

- **Two verified call-site retargets.** Prepare them at the pre-CRT barrier
  with the existing bridge pattern. Each patch checks the exact
  `E8 rel32` bytes and target from fact 5 and is enabled at DeferredInit. On
  any mismatch both sites stay native; that is a capability check, not mod
  detection.
  - `0x0087415B`: the thunk records the main culler for the duration of the
    call, calls `0x00B6BEE0` unchanged, then clears the record. The site is
    reached only in single-threaded mode.
  - `0x00B5FBE7`: `thunk(ssn, culler)`. It calls `0x00A5DBE0` unchanged
    unless all of these hold:
    - the culler is the recorded main culler;
    - `ssn` is singleton 0;
    - SSN `+0x1DC != 0`;
    - culler `+0x90` is not 1, 2 or 3;
    - culler `+0xC0` is null;
    - the TES `+0x34` interior pointer is null.
- **Engaged traversal mirrors fact 4.** Apply `NiNode::OnVisible`'s
  bound/radius skip first. Then visit SSN children with `0x00A59E00` in
  native order:
  - **Without a frustum:** children 0, 1, 4 and 5, and every item the
    multithreaded path leaves out of its frustum lists (children of SSN child
    2 with index 3 and up, and slot 6 leaf 0).
  - **With the frustum:** for child 2 and child 3, descend exactly as the
    multithreaded path does (`IsNode` and app-cull checks at each level). Set
    culler `+0xC0` to SSN `+0x138` around each frustum-member `0x00A59E00`
    call, then restore null. Children 6 and up take the frustum as whole
    subtrees.

  Intermediate nodes that the multithreaded path does not process (SSN
  child 3, cell roots, slot nodes) are not processed here either. Their only
  native effect is a coarser view-frustum test, which every leaf repeats
  through the frustum root entry.
- **Scope.** Exteriors outside rooms, which covers the reported cases. The
  interior unbound-space partition and the room path stay native until they
  are mapped the same way. In multithreaded mode the change has no effect,
  because neither site is reached on the main pass.
- **Cost.** The per-node cost of the frustum test is what multithreaded users
  already pay. With a full cap of useless planes it can exceed the saving,
  which is why C2 follows immediately.
- **Static gates still to verify in r2 before coding:**
  - common-list membership of SSN children 4 and 5 and the always-render
    adds (`0x00873E2A`, `0x00873E5A`, `0x00873E88`);
  - the child 2 sub-list (`0x0087348A..0x0087351E`);
  - the slot loop bounds (`0x008735AC..0x00873763`).
- **Acceptance.** This is a native behavior change: the owner playtests with
  `bMTRendering=0`.
  - FPS at the same spots with the feature on and off.
  - No popping of terrain, statics, actors, water, sky, distant LOD or
    first-person.
  - VATS and menus unaffected.

  Offline checks: byte and contract verification, the crate suite and the
  release build.

**Historical C1 status (2026-12-11), superseded and removed.** The
[current static-only consumer](#21-single-thread-exterior-static-visibility)
preserves intermediate node traversal and the draw camera. When multithreaded
rendering is active, DrawScene takes the native multithreaded partition
(path D), which applies the ShadowSceneNode frustum on both threads.
With both settings at their defaults, DrawScene takes the single-threaded path.
The single-threaded bridge never engages in MT mode, so it was removed before
release. The static gates it closed still describe the native partition
**(r2)**:

- SSN children 4 and 5 go to the common list (`0x00873E34`, `0x00873E62`).
- Child 6 goes to the task list (`0x00873E90`), and children 7 and up
  alternate between the frustum lists (`0x00873EDC..0x00873F3C`).
- Child 2's sub-list is its children 0-2 (`0x00873494..0x00873519`).
- The exterior branch skips SSN child 3 when it is not a node or is
  app-culled (`0x0087354E..0x00873565`). It skips a cell when it is not a
  node or is app-culled (`0x008735B6..0x008735E6`), and a slot when it is
  app-culled (`0x00873669..0x00873679`). A non-node slot entry is added
  directly (`0x00873731`).
- Child counts are `NiTArray` size `+0xA6` (`0x0043B480` -> `0x00658930`).

#### C2. Yield-based selection from live bounds

- Occludees are read live, in the same CellRefLock walk:
  - world-bound spheres of loaded reference roots in the frustum-member
    slots;
  - the four land-quadrant nodes and slot 7 multibounds of each loaded cell.

  Score candidates by the occludee spheres each one wholly contains under
  the `0x00C4A790` containment, evaluated at the corners of the candidate's
  certified camera box. Legacy records use the observer position. This is a
  ranking only; correctness still comes from the existing certificates.
- Greedy maximum coverage under the shared cap, through the existing sliced
  `SelectionWork`. Zero-yield planes are not published.
- Keep a bounded candidate reservoir and reselect when the camera leaves the
  box used for scoring. Both thresholds come from the certified geometry, not
  from tuned constants.
- Offline gate: production extraction and selection on the real archived
  meshes (`surface_tests.rs` fixtures), against the current area score.
  Compare hidden count, published count and selection CPU.

#### C3. Terrain cross-section occluders

- Input: the rendered quadrant geometry from fact 6, read through the
  existing walker under cell slot 2. Quadrants whose chain is app-culled are
  rejected (section 16).
- Candidates, certification, camera domain and two-sided policy are as
  section 16 states. Rectangles are certified exactly against the real strip
  triangles, including the zero-area connectors.
- Offline gate: the real strip topology from executable table `0x0118AE90`
  with real heights from the game master's LAND records. The owner supplies
  the `FalloutNV.esm` path at implementation time; there is no stand-in
  terrain.

#### C4. Joined corner pairs

Unchanged from section 16, apart from the slot-1/slot-0 protocol and unlink
before release. After C1 they act in both modes.

#### C5. Own-node ordering

At publication, relink only our own nodes in C2 yield order, under the
publication lock. Authored nodes keep their position. Reorder only when the
order changes, to avoid per-frame churn.

### Withdrawn

Section 16 proposal 1 (logging the mode) and the earlier P0 scene capture
are withdrawn. The mode is a static fact (fact 1), and C1 engages only on the
single-threaded call site.

## 18. Small certified rectangles: seam false holes, 2026-12-11

Status: fixed in code; the owner's runtime acceptance is pending. The owner
reported no strong improvement from generated planes. Evidence is the owner's
revision-11 local cache, written by the production capture path from 340 live
static meshes. No runtime capture or debug build was used. The cache copy,
scripts and rectangle dumps are in `.reports/20261211-occlusion-seams/`.

### Finding

The face fitter (`runtime_generate_coverage.rs`) trusts a covered grid cell
only when no boundary edge of the near-face surface crosses it. It found
boundary edges by counting index pairs: an edge used once was a hole edge.
Game meshes repeat a vertex at every UV or normal seam, so a seam across a
solid wall became a chain of false hole edges and cut the wall into small
rectangles.

- 291 of 340 meshes repeat vertex positions.
- 834 of 1365 faces with near-face triangles had more index-boundary edges
  than position-boundary edges. 56% of all index-boundary edges
  (51,021 of 90,337) were seam duplicates.
- Production `local_face` over all six faces of every mesh certified 13.97M
  square local units, 8.2% of the face area (median 5% per face). Only 75
  rectangles on vertical faces reached 128 units on both sides.

### Fix

Boundary detection now welds vertices whose positions are bitwise equal
(signed zero folded, the same key as the projected path) and records, for
every near-face triangle on a welded edge, the projected side of its third
vertex. An edge is interior only when nondegenerate triangles lie on both
sides. Each such triangle contains the whole segment, so every point inside it
is interior to the projected union. This also closes an older gap: index
counting treated two coincident same-side triangles (a duplicated sheet) as
interior. A side that rounds to zero proves nothing. Welding is one bounded
sort over the subset's vertices, alongside the existing edge sort. The local
cache moves to revision 12, so revision-11 footprints are recomputed once.

### Result on the same 340 meshes

| Measure | Before | After |
| --- | --- | --- |
| Certified rectangle area | 13.97M (8.2%) | 32.82M (19.1%) |
| Vertical rectangles with both sides >= 128 | 75 (7.71M) | 104 (18.32M) |
| Published (90%) rectangles not exactly covered, size-admitted | 0 | 0 |

The last row comes from an exact rational sweep: open slabs between all
vertex and edge-crossing abscissae, each midline covered by the union of
closed near-face triangles. Before the fix, 3 rectangles below the size gate
or on horizontal faces were uncovered; after, 1 such rectangle remains, about
4e-6 units wide. The size gate rejects all of them. The fitter verifies an
inset rectangle but stores the support rectangle; `PLANE_SHRINK` keeps the
published rectangle inside the verified region. Regression:
`actual_uv_seams_do_not_split_solid_walls` (fixture `seam_wall.bin`, cache
record 91) fails on the old code with the seam-limited result and passes now.

### Remaining limits, not changed here

- **Box faces only.** Rectangles are fitted only on the six local AABB faces.
  On 70% of box faces at least 256 units on both sides, near-face triangles
  cover under 10% of the face: the walls are set back from the box (porches,
  overhangs, L-shaped plans). Axis-aligned vertical surface inside the boxes
  totals 18.0M square units, against 33.5M on the faces. Fitting interior
  planes needs a proven active side for a surface inside the mesh, which
  depends on the unresolved winding and stencil state (section 14, step 2).
- **Whole-bound containment.** Every native path needs one occludee bound
  wholly inside one plane pyramid (section 16, fact 5). Joined pairs and
  terrain sections remain the proposals of section 17.
- **Rooms.** With a non-null room root, runtime planes reach only paths A and
  B (section 16, fact 4).

### Acceptance

Owner playtest at the same exterior spots as before: FPS with
`occlusion_planes = true` versus `false`, and no popping of statics, actors,
land or distant objects behind walls. Expect one regeneration pass per
cell, because revision-12 analysis replaces the revision-11 cache.

## 19. Drawn-surface and camera-side proof for occluders, 2026-12-19

A user reported terrain holes with multithreaded rendering, most visible in
Point Lookout. No log, save or position was supplied, and the owner cannot
reproduce the report. Static research found three ways a generated plane
could reject terrain behind a surface that the engine does not draw from the
camera. With MT on, DrawScene culls the static scene, including land
quadrants, against these planes (section 17, path D). None of the three is
proven to be the reported cause, but each is a defect on its own evidence.
Raw evidence is in
`analysis/radare2/output/occlusion_sidedness_visibility_20261219.txt`
(FalloutNV.exe 1.4.0.525).

**Proof.**

- `NiAVObject::Cull` `0x00A59E00` returns at `0x00A59E04` when bit 0 of
  `+0x30` (app-culled) is set, so nothing in that branch is drawn.
  `NiObjectNET::GetController` `0x00A5C570` reads the controller list at
  `+0x0C`. A controller can move or hide its branch after capture.
- `0x00C358A0` returns active at `0x00C358C0` when `+0xEA` is nonzero, so it
  skips the camera-side test. With `+0xEA = 0` the same function runs that
  test, so one-sided activation is a subset of two-sided activation.
- `BSBatchRenderer::AddPassToGroup` `0x00B99C90` reads the stencil property at
  geometry `+0xAC`. It tests only `flags & 0xC00 == 0xC00` (`0x00B99CC5` to
  `0x00B99CD6`) to select the cull-disabled groups. Every other draw mode
  shares group 0. All 11 callers of `BSRenderState::SetCullMode` `0x00B984D0`
  pass draw mode 1, 3 or `2 * flag + 1` (`0x00BE2145`). Draw mode 2 is
  therefore never applied as a distinct cull mode on this path.
- `TESObjectREFR::Disable` `0x00574400` calls `Set3D(null)` through vtable
  `+0x1CC` (`0x005702E0`) at `0x0057443E`. A disabled reference has no
  render node, and capture already rejects it (`node_null`).

**Defects and fixes.**

1. The face walker descended into every child. NIF-hidden geometry and
   controller-driven branches could become occluders for surfaces that are
   never drawn, or that move after capture. The walk now prunes any object,
   including the reference root, that is app-culled or has a controller. It
   prunes before replay bookkeeping, so a change between slices restarts
   capture. The scan line reports the pruned count as `hidden`. The
   camera-scoped path applies the same predicate through its parent check.
2. Face-derived planes kept the two-sided window when the box was at least
   16 units thick and support covered 35% of the hull. Neither test proves
   that the source is drawn from behind. A thick open shell (a cliff or
   facade piece open at the back or base) or a backface-culled mesh is
   invisible there. A camera behind the face, for example under an
   overhang or behind a cliff piece, then rejected everything wholly inside
   the rectangle's pyramid, including land quadrants. Every face-derived plane
   now writes `+0xEA = 0`. The engine activates it only while the camera is
   on its outward side, where the support triangles lie. The `thin` and
   `low_cov` scan counters and `MIN_FACE_THICKNESS` are removed. The cached
   local support coverage remains in the PSOC format, but it no longer
   selects side policy. Camera-scoped records keep `+0xEA = 1` under their
   certified camera box.
3. The camera-scoped path mapped draw mode 2 to the negative winding side.
   The batch renderer renders mode 2 with group 0's cull mode, so a
   mode-2 source with reversed winding was certified for the side that
   culling removes. Mode 2 now has no proven side and certifies nothing.

**Cost.** A closed solid still has a one-sided plane on each outward face that
the camera can see, so most of its occlusion remains. Planes can no longer be
activated from behind their source face. No per-frame work was added. The
walker reads two fields per visited object. Removing a listed
generation constant changes the cache signature, so one regeneration of
local analysis is expected per mesh.

**Tests.** `legacy_box_faces_stay_one_sided` runs the production face builder
on a thin panel and on a solid box, and requires `+0xEA = 0` for every face.
It failed on the old policy. The real archived rock fixture in
`actual_rock_generates_scoped_planes_and_rejects_expired_cameras` now also
certifies mode 2 with reversed winding. It failed on the old mapping and
passes now. The hidden-branch prune reads live engine objects and has no
offline behavioral test. Its evidence is the binary contract above.

**Draw-mode side mapping, closed 2026-12-20.** The `NiDX9RenderState`
constructor fills the cull table at `+0xD4` from registers seeded with
`ebx = 1` (`0x00E881F0`), `edi = 2` and `ebp = 3` (`0x00E88260`), then clears
handedness `+0xF4` (`0x00E883DB..0x00E8840B`). `0x00E879BF` indexes the
table with `handedness + 2 * mode` and passes the result as
`D3DRS_CULLMODE`. With handedness 0, modes 0 and 1 cull clockwise screen
triangles (2), mode 2 culls counterclockwise triangles (3), and mode 3 culls
nothing (1). Handedness 1 swaps the first three. The handedness accessors are
virtual slots with no direct caller. The positive side used by `Sides::Front`
is tied to that cull mode through real assets: `rockwasteland07` and
`nvdlc02_cliff_mural` have no `NiStencilProperty` (source NIF hashes match
the fixture README). Their triangles are outward-positive by 97% and 92% of
area, and the game draws them from outside with mode 1. Mode 1 therefore
keeps the positive side, as `Sides::from_flags` assumes. No code changed.
Raw evidence: `analysis/radare2/output/occlusion_cull_table_20261220.txt`.

**Unknowns.**

- The support depth tolerance (5% of the box extent) still allows an oblique
  ray near the rectangle's edge to pass in front of the support triangles.
  `PLANE_SHRINK` remains the mitigation.

**Acceptance.** Runtime acceptance is pending the owner. A dedicated
reproduction is not required. During normal play with the default
configuration, no terrain, land LOD or statics should disappear behind
cliffs, overhangs or building facades. Exterior FPS should stay close to the
previous build at the same spots.

**Follow-up, 2026-12-20.** A user confirmed that the holes disappear with MT
off. Psycho now culls terrain in the MT branch with the single-threaded
predicate, so path D no longer reaches land quadrants or `LandLOD`; see
[MT terrain culling](fnv_mt_rendering.md#terrain-culling). The three fixes
above remain in force for statics.

## 20. Settling, settled-source watch and abandoned targets, 2026-12-19

Owner request: find remaining occlusion-plane defects and improve stability
and cost. No runtime statistics exist; recent owner logs carry only the two
startup lines because debug logging is off. The findings below come from the
current source. The first one also has an offline behavioral test.

**Defects and fixes.**

1. **Camera-dependent settling.** `reconcile` treated a pass as stable when its
   complete plane signature equaled the previous pass. A camera-scoped record
   carries its certified camera box in `PlaneIdentity`, and the box is centred
   on the pass's camera. Any camera movement between passes therefore kept a
   cell with camera-scoped records unsettled. It spent all five settle
   retries, then left `RESCAN_PENDING` set. A full cold regeneration
   followed every `CACHE_SAVE_INTERVAL_FRAMES` for as long as the player
   stayed in the cell. Settling now compares `settle_signature`, the sorted
   identities of the source-derived (non-camera-scoped) records. Selection
   ranks every source-derived record above camera-scoped ones
   (`runtime_generate_work.rs`, `Scored::cmp`), so that subset does not depend
   on the viewpoint. When a stable pass changed only its camera-scoped
   records, the pass publishes them through `apply_union` before it returns.
   The identity diff keeps every unchanged native plane linked.
2. **Settled sources were never rechecked.** After a cell settled, the frame
   tick ran only neighbor validation (none at the default radius 0) and
   presence maintenance. Presence maintenance compares list membership and
   re-creates missing nodes from a Rust snapshot. The planes of a STAT or
   SCOL reference that a script disabled (`Set3D(null)`, section 19), moved,
   reloaded or hid while the player stayed in the cell stayed published. Such
   a plane culls the geometry visible through the space the source left.
   Generation now records each admitted reference's root state when its
   capture starts: render state, root node, root world transform and the
   `fixed_visible` predicate. `runtime_generate_watch.rs` keeps that record
   with the admitted membership. After the settle window the runtime re-reads
   it every `SOURCE_WATCH_INTERVAL_FRAMES` (30) under CellRefLock, through
   the generator's own eligibility walk (`admitted_references`). Any
   difference in membership, truncation or root state withdraws the
   published set (`withdraw_published`) and forgets its identity. The
   unchanged target is then confirmed and regenerated from fresh sources like
   a new cell entry. A reference that is enabled after capture (no root node
   at capture) also trips the watch, so its new planes arrive without waiting
   for the 30 s rescan.
3. **An abandoned target emptied the previous cell for good.** A forced pass
   for a new target removed the previous cell's planes, but the published
   identity (`CURRENT_*`) changed only when that pass completed. If the
   player returned to the previous cell before the new walk finished, the
   in-flight job was dropped. The previous cell then matched `CURRENT_*`
   and counted as settled with an empty list. Presence repair did not run,
   because the tracked count was zero and no allocation had failed. The
   forced pass now calls `withdraw_published`, so the return is a new target
   and is regenerated.

**Cost.** The source watch walks the cell's object list once, sorts the
admitted identities and reads seventeen words per captured reference every 30
frames on settled cells. It does no mesh access, hashing or allocation after
the first check. Fix 1 removes up to four full regenerations per cell entry
and the periodic 30 s cold regeneration in cells with camera-scoped records.
A watch trip costs one full regeneration, during which the cell has no
generated planes. That is lost occlusion, never a false cull.

**Tests.** `camera_motion_does_not_keep_unchanged_sources_unsettled` runs the
production owned scheduler on the real archived rock from two camera
positions, together with the real WoodShack box faces. On unchanged code the
settle criterion (full signature) differed between the passes and the test
failed. The settle signature is now equal and keeps every source-derived
record. The source watch and the withdrawal read and mutate live engine state
and have no offline behavioral test. Their evidence is the code path above
and the `Disable` contract in section 19.

**Not changed.**

- A camera-scoped refresh (the camera leaving a certified box) still runs a
  full source capture, because a capture is also what revalidates the sources.
- Each capture slice re-walks the reference list for membership (O(R) per
  slice).
- Cells with a permanently missing source (`render_null`/`node_null`, for
  example an initially disabled static) still rescan every 30 s. For a later
  Enable, the watch now reacts first.
- After a load or door transition, the first frame may still use the previous
  cell's planes, unless the engine clears the list on unload. That is not
  established (callers of `0x004ED900` are not attributed).

**Acceptance.** Runtime acceptance is pending the owner, through normal play
with the default configuration:

- Walking through dense exterior and interior cells, FPS should be no lower
  than the previous build, with no periodic hitch about every 30 s while
  standing in one cell.
- When a quest or script removes or replaces static structures in view, no
  hole should remain where the removed object stood.
- Crossing a cell border and quickly stepping back should not leave the cell
  with visibly less occlusion. Once its walk completes, the Runtime
  dashboard's occlusion board should not stay at "No rectangles placed" in a
  cell that had planes before.

## 21. Single-thread exterior static visibility

The owner reported 41.3 FPS in Fairfax Ruins. Turning changed performance
even while stationary. The screenshot contains individual GPU effects and
frame times. It cannot identify the dominant CPU or GPU cost. A separate
reproducible finding is that a fully hidden static reached OnVisible on the
single-thread path even when the native compiled predicate rejected it.

[Raw radare2 output](../analysis/radare2/output/perf/fnv_exterior_visibility_20261221.txt)
covers the supported 1.4.0.525 executable and the call windows below.
The [implementation](../psycho-engine-fixes/src/mods/perf/occlusion_planes/visibility.rs)
uses the existing `performance.occlusion_planes` switch. It requires the
normal camera bridge. With MT forced it installs no additional calls. With
MT enabled by INI the added calls stay inert. The pre-CRT transaction
requires the original targets. Ready checks late ownership, the culler
dispatch, the classifier and the scene loop before publishing the thread
and scratch storage. Failure leaves the native draw intact.

- At 0x00B5F45B, call the original thiscall 0x00C49850 first. Only the
  primary scene at 0x011F91C8 with compound at +0x138 can publish a
  snapshot. The producer owns the arrays here. No array pointer survives.
  Follow the mandatory prefix from +0x2C, up to 256 full tag-8 records.
  The compiler places the false terminal at op count +2. Stop before
  any other failure edge, partial mask, unsupported branch or invalid
  extent. C33870 clears bit 1 on either side of the wall. Copy only the
  active planes 0 and 2..5 of each 100-byte record with mask 0x3D.
- At 0x0087415B, bracket cdecl 0x00B6BEE0(camera, world, culler) once.
  Require the same scene, exterior TES +0x34, outside rooms +0x1DC, the
  native culler and a perspective eye matching compound +0x94. The
  current draw camera remains authoritative for the view. New camera
  admission, standalone menus and world unload expire any pending snapshot.
- The stock outside-rooms call at 0x00B5FBE7 targets NiNode 0x00A5DBE0.
  The Fairfax session log recorded a different destination at Ready.
  Requiring that call to retain its original target prevented activation
  even with plane generation running. The caller is outside this feature's
  ownership. Leave it untouched and identify the cell group directly.
  DrawScene 0x0087351E obtains scene[3] via 0x0045BC00. That reads the
  extent at +0xA6 via 0x00658930 and the array at +0xA0 via 0x00877A30.
  The bridge matches this group by address, rechecking attachment when
  the group visits each cell. It never calls through the group address.
- Check the NiNode loop from its register setup through its back edge.
  Its call at 0x00A5DC1E has parent EDI, child index ESI, child ECX
  and culler on the stack, RET 4. The bridge tail-jumps to 0x00A59E00
  unless the current parent matches. Only the owning thread and culler
  can enter the nested group[i], cell[3] path. A traversal that bypasses
  the checked loop entirely gets no extra culling.
  The native loop still handles nulls, app culling, intermediate bounds,
  child order and recursion. Slot 2 terrain, LOD, actor and dynamic
  slots, room traversal and separate cullers receive no extra predicate.
- For an ordinary static root, preserve special modes, a preexisting
  compound and flags 0x1801. Screen active camera planes first to avoid
  scanning occluders for off-screen roots. Screen four sides in parallel
  and confirm every positive candidate with 0x004B6100 on all five
  active planes, exactly the classification 1 required by 0x00C4A790.
  Any uncertainty sends the object to vanilla. No mask is mutated. A
  fully hidden root skips all descendant work. Cost is bounded by roots
  times the copied prefix, plus a parent comparison on NiNode child calls.
  A busy view with few rejections can still cost more. Missing planes,
  oversized bounds and visible surfaces limit savings.

The [release fixture](../psycho-engine-fixes/src/mods/perf/occlusion_planes/visibility_tests.rs)
executes the native plane builder, compiler, predicate, child call,
culler and recursive traversal. With one plane and with 128 planes it
checks the final plane can reject a hidden root while preserving front,
partial, side and terrain controls. It also covers the live camera
mask, a changed eye, orthographic projection, room and mode fallback,
visibility overrides, untouched plane records and an unscoped pass.
The 128-plane case replays the observed displacement at Ready, then
exercises native cell group traversal directly. An unrelated group and
a group detached after draw entry both retain their original results.
The test never executes the redirected call or assumes its behavior.
The offline scope starts at the native NiNode. Whole-frame hook
integration, live plane quality and performance require the owner.

The owner approved the combined Fairfax playtest with this path enabled.
For a separate visibility comparison, load the same save after a cold start with
MT off and the same graphics settings. Check for
`[OCCLUSION_PLANES] Single-thread exterior static culling enabled`.
Compare the slow and fast directions from one position after settling.
The Patches hit count measures skipped roots, including repeat frames.
Compare frame times to the previous build at the same angles. Check
doorways, walls, terrain, shadows, actors and lighting while turning,
crossing a cell boundary and reloading. Setting `occlusion_planes = false`
and restarting bypasses both generation and this consumer.
