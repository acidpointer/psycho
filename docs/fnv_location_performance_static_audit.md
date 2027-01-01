# Fallout New Vegas location performance static audit

Research date: 2026-10-06. Candidate implementation and Fairfax follow-up:
2026-10-07. Further loop-contract research and six-site implementation:
2026-10-10. Scaling reassessment and on-disk Fairfax record inspection:
2026-10-12.

Fallout New Vegas contains native CPU work whose size depends on scene objects,
candidate lights, render-pass entries, and actively processed actors. Low
triangle counts, small textures, and an absence of combat do not bound those
costs. The initial audit identified a quadratic lighting-property sorter and
scene-light scans that repeatedly restart from a linked-list head. The owner's
latest comparisons do not demonstrate a visible benefit from those changes.
The current research priority is the amount of work admitted by location
visibility and repeated geometry/pass processing, followed by the multiplicative
room, compound-frustum and occluder mechanisms described in the
[2026-10-12 scaling reassessment](#scaling-reassessment-2026-10-12).
The continuation provides a
[scene preparation and submission plan](#scene-preparation-and-submission-optimization-plan-2026-10-12)
with exact calculation/submission boundaries and explicit implementation gaps.
The subsequent [submission gap-closure audit](#scene-submission-gap-closure-2026-10-12)
checks actual physical meshes and shader inputs, proves a narrower repeated
matrix operation, and rejects array consolidation for the inspected models.
It supersedes the earlier submission priorities where those proposals lacked
actual asset or math-provider evidence.
The [ownership and fixed-index continuation](#ownership-and-fixed-index-continuation-2026-10-12)
also identifies a smaller in-place optimization that preserves the native
inverse calculation and removes nine constant-index multiplications.
The [admission and compound-threading continuation](#admission-and-compound-threading-continuation-2026-10-12)
closes a larger, narrowly scoped single-search admission design and identifies
repeated structural jump resolution in the compound compiler. The former can
be taken into implementation planning; the latter still needs its own input
ownership and replacement proof.
The [current implementation plan](#implementation-plan-for-closed-candidates-2026-10-12)
specifies the two closed candidates, their independent integration, cost and
acceptance gates, and the remaining research required for larger changes.
The [scoped implementation](#scoped-scene-performance-implementation-2026-10-12)
records the owner's explicit static-qualification exception and the resulting
default-on core changes without claiming gameplay or FPS acceptance.
The [dense object lighting study](#dense-object-lighting-2026-12-15) includes
release benchmarks for [two native argument copies](#lighting-matrix-benchmark)
and [property-light sorting](#ordered-light-lists-and-short-list-dispatch).
The [district study](#view-dependent-district-cost-2026-12-15) connects
actual static placements to draw submission and separates NPC costs.
The [static root study](#static-roots-and-repeated-visibility-2026-12-21)
counts the actual hierarchy inside those models and traces the work on
both sides of the main scene culling split.
The [D3D9 submission plan](#d3d9-submission-plan) separates draw-time
preparation from buffer switches across the saved December profiles.

These are verified mechanisms, not measured attribution of the reported FPS
loss. The audit does not establish one universal bottleneck, the relative cost
of the mechanisms, or the size of an achievable FPS improvement.

The optimization objective is to remove every proven source of avoidable work
that can be changed while preserving engine behavior. Identifying the dominant
consumer in a slow frame is not a prerequisite. Static instruction and loop
analysis can establish redundant work and a reduced operation budget even when
elapsed time cannot be measured. Candidate selection follows that evidence;
accepted engine fixes still require complete ownership, lifetime, ABI, math,
synchronization, and provider contracts. The owner subsequently requested
implementation of the two unreleased candidates after the remaining gaps were
reported. Both now have real reduced-work paths, independent default-on
switches, and native/provider fallbacks. Their conditional static qualification
does not close the engine ownership gaps or establish runtime acceptance.

## Reported behavior and research boundary

The owner reports substantial FPS differences between locations, including
both vanilla and modded locations, without intense combat. The later Fairfax
Ruins report identifies a drop from approximately 80-100 FPS to 30 FPS. A
specific comparison position, camera direction, and loaded scene inventory
were not supplied. Turning the camera away restores some FPS; facing the
opposite direction and moving the actor slightly forward restores FPS,
according to the owner's follow-up. Stationary duration remains unspecified.
After the existing optimization work, the owner reported approximately
10 FPS gained in some places and 3-4 FPS in others with OMV absent. The
comparison baseline, exact deployed feature set, positions and settings were
not specified. On 2026-10-12 the owner superseded that interpretation: testing
interiors and exteriors found no visible performance win, and small differences
could be statistical error. The earlier figures are retained as history and
must not be used as evidence that the current candidates improved performance.
Neither report is a controlled per-feature measurement or identification of
the Fairfax consumer.
The research covers native work that scales with location content even when
the visuals appear simple. The
owner's clarified objective is broad removal of verified inefficiencies,
without requiring attribution to a particular location or dominant consumer.

The investigation and native qualification remain static only. They do not
depend on gameplay profiling, a debug build, or an instrumentation build.
The later authorized candidate implementation is described in
[Implemented unreleased candidates](#implemented-unreleased-candidates).

The engine audit covers the main frame's lighting/rendering ordering, native
light assignment and sorting, ordinary batch dispatch, scene updates and
culling, and the actor worker pipeline. It is not an exhaustive audit of every
script, physics operation, shader, plugin, or Proton/Wine interaction.

Three evidence classes must remain distinct:

- **Owner observation:** FPS varies across locations and does not require
  combat; Fairfax Ruins can drop from approximately 80-100 FPS to 30 FPS.
  Turning away partially recovers FPS, and facing the opposite direction plus
  a small forward movement restores it. The latest comparison reports no
  visible benefit from the existing optimizations across tested interiors and
  exteriors. It supersedes the earlier interpretation of small FPS gains.
- **Static proof:** verified instructions, call sites, virtual-table entries,
  field accesses, update gates, and loop structure in the supported executable.
- **Unresolved attribution:** actual invocation frequencies, scene population,
  elapsed time, installed hook providers, and contribution to a particular slow
  frame.

Historical runtime measurements in other repository documents describe their
own workloads. They are not measurements of this report.

## Executable identity and evidence interpretation

All addresses are virtual addresses in
[`fnv_reverse/FalloutNV.exe`](../fnv_reverse/FalloutNV.exe), the repository's
supported FalloutNV 1.4.0.525 executable. Its format is PE32 x86 and its image
base is `0x00400000`. The executable SHA-256 verified for this audit is
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
The same identity is recorded in the
[parallel IO engine contract](parallel_io_engine_contract.md#executable-identity).
Addresses must be reverified before reuse against another executable.

Radare2 MCP was the primary binary interface. Existing authoritative text in
`analysis/ghidra/output/` supplied retained comparison evidence; it was not
regenerated. Decompiled argument names and inferred function boundaries are
not authoritative where they disagree with native instructions. Call sites,
register use, stack arguments, and virtual-table targets resolve those cases.

The evidence ledger below distinguishes retained output from direct binary
checks performed during this audit. The original audit's radare2 checks were
summarized without a separate raw transcript. The continued lighting-contract
audit preserves its tool output in
[native lighting update evidence](../analysis/radare2/output/fnv_location_lighting_update_contract_20261006.txt).
The follow-up is preserved in
[light scan and cache evidence](../analysis/radare2/output/fnv_location_light_scan_cache_contract_20261006.txt).
The planned fixes' subsequent contract checks are preserved in
[lighting qualification evidence](../analysis/radare2/output/fnv_location_lighting_qualification_contract_20261006.txt).
These captures identify corrected instruction windows and exploratory probes
that began inside instructions or had an incorrect initial label. Use the
aligned instructions and corrected receiver provenance as evidence.
Reinspect the binary before a patch; this prose is not patch authority.

## Costs that scale with location content

| Native mechanism | Quantity controlling admitted work | Existing gate or optimization | What remains unknown |
|---|---|---|---|
| Geometry/pass dispatch | Number of geometry/pass entries | Pass grouping and shader/state reuse | Entries and CPU time in the reported locations |
| Light assignment | Updated geometry and its candidate-light lists | Update queues, spatial-parent lists, bound tests | Update cadence and candidate populations |
| Render-time light maintenance | Scene light entries, admitted dynamic enqueues, and geometry memberships on transitions | Root/light admission, position comparisons, visibility/dimmer transition tests | Light populations, traversal frequency, and transition frequency |
| Property light sorting | Lights in a property list at each sort | Cached pass state and material/property gates | List sizes and sort frequency |
| Indexed scene-light scans | Candidate prefix visited by each admitted scan | Shadow admission, primary-light brightness, accepted-light limits | Prefix lengths, admitted calls, and CPU time |
| Scene traversal | Visited nodes and child-array entries | Selective update flags, bounds, and culling | Admitted traversal size in each location |
| Actor processing | Actors admitted to active processing | Actor state gates, workers, and task dispatch | Actor counts and remaining wait time |

The quantities above are not interchangeable with polygon count. A geometry
can be cheap to rasterize while retaining a lighting property, scene-graph
node, shader callbacks, and one or more render-pass entries.

## Main frame ordering and concurrency

The relevant main-loop entry is `0x0086E650`. Its inspected call sequence is:

```text
0x0086ED90 -> 0x00B60040  native lighting maintenance
0x0086EDE8 -> 0x0086FF70  path containing world rendering
0x0086EDF0 -> 0x008705D0  subsequent frame maintenance
0x0086EE4E -> 0x008C7990  conditional actor-worker join
```

The world-rendering chain within that path is:

```text
0x0086FF70 -> 0x008706B0
                  -> 0x00870A00 -> 0x00873200
                  -> 0x00870BD0 -> 0x00873200
```

These are direct calls in the inspected rendering path. They do not introduce
a worker dispatch at those boundaries. The two branches represent alternate
world-rendering routes; they are not evidence that both execute every frame.
The continued caller audit also establishes a third admitted route through
`0x008707C0`, which calls shadow preparation at `0x00870851`. That route is
not proof of another call to `0x00873200`; its inspected body instead calls
other rendering helpers. The concurrency closure below records this distinction.

The lighting call is unconditional at this main-loop site, but its callee
contains queues and conditional processing. An unconditional maintenance call
does not establish an unconditional complete lighting rebuild.

Actor workers can overlap work in the rendering interval. The main-loop join
occurs afterward and is itself gated by frame state and the processor setting.
Consequently, rendering time and actor-worker time cannot simply be added.
The frame may have to wait for unfinished actor work, but the wait duration is
not established by the presence of a wait instruction.

Relevant retained evidence is the main-loop call list in
[combat performance analysis](../analysis/ghidra/output/perf/combat_perf_analysis.txt),
the `0x0086FF70` body in
[AI thread deep analysis](../analysis/ghidra/output/memory/ai_thread_deep.txt),
and the worker-join section in
[combat performance deep analysis](../analysis/ghidra/output/perf/combat_perf_deep_dive.txt).
The main-loop call ordering and the join call site were rechecked in the binary.

## Native light assignment

### Update ownership and candidate sources

`0x00B60040` visits up to four non-null ShadowSceneNode roots in the global
range `0x011F91C8` through `0x011F91D4`. It calls `0x00B5FD60` for each admitted
root. That routine processes light/object update lists and invokes conditional
light traversal and object lighting updates.

`0x00B5DAC0` selects between geometry/subtree update paths. It recognizes
spatial-parent types through RTTI and chooses candidate sources accordingly.
The verified sources include:

- A general scene light list at scene-node `+0xB4`.
- A spatial-parent candidate array at `+0xE0`, with count at `+0xE4`.
- Another spatial-parent candidate array at `+0xB4`, with count at `+0xB8`.

In one admitted branch, it allocates a scratch pointer array, tests candidate
lights against the object's bound, scores accepted candidates, sorts them
through `0x00EC6F20` with comparator `0x00B5AA70`, applies the resulting list
recursively, and frees the scratch storage. This array-sort path is distinct
from the property linked-list sorter discussed below.

The retained `0x00B5DAC0` decompile appears in
[disassembled callers](../analysis/ghidra/output/memory/disasm_callers.txt).
Allocator call sites are also retained in the
[scrap heap identity contract](../analysis/ghidra/output/memory/scrap_heap_identity_thread_contract.txt).

### Geometry against candidate lights

`0x00B5B260` obtains the geometry's shader property at `+0xA8`, admits supported
property types, establishes a property-list marker, and scans the applicable
candidate-light source. It calls `0x00B9DAE0` for bound/light intersection and
`0x00B9F480` for accepted membership. It finishes through `0x00B71600`.

The recursive variants `0x00B5C490` and `0x00B5C5C0` walk node child arrays,
skip null entries and rejected bounds/flags, and apply lighting updates to
admitted geometry. The tests do not depend on mesh triangle counts.

For admitted geometries with candidate counts `L_i`, the scan visits candidates
according to the sum of those counts. A branch using a shared list of `L`
candidates for `G` admitted geometries therefore contains `G * L` candidate
visits. This is conditional operation counting, not a claim that every scene
executes that branch or that all loaded objects are updated every frame.

The bound/light test has its own type-specific behavior. In the inspected
non-directional path it calculates center distance and compares the light
radius against distance minus the scaled bound radius. This introduces CPU
distance work before any triangle rasterization.

### Membership searches and the fence qualification

`0x00B9F480` searches a light's geometry membership list for the current
geometry. `0x00B71560` also uses `0x00B70340` to search the property's light
membership list. These are linked-list searches.

However, `0x00B9FBA0` inserts a fence object and establishes a cursor. Existing
entries are moved relative to that marker through `0x00B702E0`. This matters:
when traversal order repeats, the cursor can keep searches short. Different
orders can require substantially longer scans, but an unconditional quadratic
steady-state membership cost was not established.

`0x00B71600` removes stale property memberships after the marker and dirties
the property on membership changes. Node insertion/removal involves existing
reference ownership and pooled-list handling. These lists are not disposable
scratch structures that a performance patch may freely replace.

The direct binary checks for this section covered `0x00B60040`,
`0x00B5FD60`, `0x00B5B260`, `0x00B9DAE0`, `0x00B9F480`,
`0x00B9FBA0`, `0x00B70340`, `0x00B702E0`, and `0x00B71600`.
Complete membership ownership and every mutation/caller contract remain
outside the qualification of this research.

### Queue producers and draining

The continued audit verifies these update boundaries. All new native output
for this section is preserved in
[native lighting update evidence](../analysis/radare2/output/fnv_location_lighting_update_contract_20261006.txt).

| Scene-node field | Queue role | Verified producer or consumer behavior |
|---|---|---|
| `+0xE4` | Light additions | The consumer chooses `0x00B5ECA0` or `0x00B5CD00` according to the light's shadow flag |
| `+0xF0` | Light removals | `0x00B5CFF0` appends here when its pointer and scene `+0x1FC` gate permit |
| `+0xFC` | Light updates | `0x00B5D270` appends; the consumer selects `0x00B5D930` for dynamic lights and `0x00B5D300` otherwise |
| `+0x108` | Object updates | `0x00B5D9F0` appends here for its false mode argument; the consumer calls `0x00B5DAC0` with active-only mode false |
| `+0x114` | Object updates for active lights | `0x00B5D9F0` appends here for its true mode argument; the consumer calls `0x00B5DAC0` with active-only mode true |

The queue-role names agree with the read-only
[ShadowSceneNode reference header](../.research/fnv-vanilla-plus-ao-main/VanillaPlusAO/internal/Game/Bethesda/ShadowSceneNode.hpp).
The reference name `abIsMoving` for the object producer's boolean is not a
replacement for its verified downstream active-only behavior.

The object producer uses ECX for the scene node, two stack arguments for the
object pointer and boolean, and returns with `RET 8`. It admits a non-null
object, enters the existing queue synchronization helper, retains the object,
appends a node through `0x00A5A310`, and releases its temporary reference.
The dynamic light producer uses ECX for the scene node, one stack light pointer,
and `RET 4`; it also retains, appends, and releases the temporary reference.

`0x00A5A310` acquires a list node through `0x0043A010`, assigns its reference,
links it at the tail, and increments the list count. It does not scan existing
entries for identity. The object and dynamic-light enqueue boundaries therefore
have no duplicate suppression. This proves an admission property, not actual
duplicate requests in a reported frame. Node acquisition is not proof of a
fresh heap allocation on every call.

After visiting all five queues, `0x00B5FD60` clears each through `0x00E74D40`
at call sites `0x00B5FFC0`, `0x00B5FFCB`, `0x00B5FFD6`,
`0x00B5FFDD`, and `0x00B5FFE8`. Requests do not remain in these queues forever
merely because the maintenance routine is called every frame.

There are other drain call sites in loading/maintenance paths. Accordingly,
the interval between enqueue and consumption must be described as the next
admitted drain, not as a guaranteed one-frame delay.

### Recurring dynamic light admission and the movement gate

The render-time root path `0x00B5E870` scans the scene's general light list
when scene-node byte `+0x130` permits. For the inspected branch it admits a
non-null native light at wrapper `+0xF8` whose reference count at native-light
`+0x04` is not one. A nonzero wrapper byte `+0xFC` causes an enqueue through
`0x00B5D270` at `0x00B5E8F3`.

The producer does not test position before appending. Thus an admitted
stationary dynamic light still incurs queue-node and reference work for that
root traversal. The render-time producer follows the main-loop lighting drain
in the inspected frame ordering; consumption occurs at a later admitted drain.
The number of root traversals per frame is not established by the call graph.

The consumer's dynamic wrapper `0x00B5D930` supplies an important filter:

- Wrapper byte `+0xF4` and dynamic byte `+0xFC` must be nonzero, and shadow byte
  `+0xEC` must be zero for the inspected reassociation path.
- APP_CULLED on the native light takes a separate membership-clearing path.
- Otherwise, cached position at wrapper `+0x100`, `+0x104`, and `+0x108` is
  compared against native-light position at `+0x8C`, `+0x90`, and `+0x94`.
- Reassociation requires an unequal position and wrapper status `+0x110`
  different from `0xFF`. `0x00B5A9D0` updates the cached position before the
  call to `0x00B5D300` at `0x00B5D9DE`.

`0x00439090` negates the result of `0x004390C0`, whose three component
comparisons use ordered floating-point equality. For ordinary finite
coordinates there is no displacement tolerance: any unequal component admits
the changed-position branch. Exceptional floating-point values must retain
their actual native comparison behavior.

Consequently, a queued stationary dynamic light is not proof of repeated full
reassociation. Conversely, the movement test is exact rather than a spatial
threshold. A new epsilon, rate limit, or earlier producer-side position test
would need an equivalence proof; none is justified here.

### Property dirtying does not mean membership changed

The property list's verified fields are head `+0x60`, tail `+0x64`, count
`+0x68`, dirty byte `+0x74`, and fence pointer `+0x78`.

`0x00B71560` has two different invalidation contracts:

| Property fence state | Search result | Native result |
|---|---|---|
| Fence present | Existing light | Moves the existing node before the fence; returns without setting dirty in this helper |
| Fence present | Absent light | Inserts a node before the fence and sets dirty at `0x00B715AE` |
| Fence absent | Existing or absent light | Sets dirty at `0x00B715DB`; also clears cache key `+0x38` when the light's shadow byte is nonzero |

The fence-absent dirty write is unconditional after the search. It occurs even
when membership already exists. This corrects any interpretation that the
dirty byte denotes only changes in membership identity.

The native existing-membership branch in `0x00B9F480` still calls this helper
at `0x00B9F5A0`. Therefore, finding the geometry already in a light's list does
not skip property invalidation. The new-membership call is at `0x00B9F559`.

Object-driven refreshes begin a property fence through `0x00B718B0`. That
routine acquires a marker node with special light identity `0x011FA310` and
places it at the list head. `0x00B71600` dirties when stale entries remain past
the marker, removes those entries, then removes the marker and clears `+0x78`.
An unchanged object refresh still performs marker acquisition/removal, but the
inspected existing-member branch need not dirty the property.

Light-driven scene traversal uses a different fence on the light's geometry
list. That fence is not the property's `+0x78` marker. The light-driven chain
`0x00B5D300 -> 0x00BA0110 -> 0x00B9F6A0 -> 0x00B9F480`
can therefore reach properties without active property fences and dirty them
even while their light identities remain unchanged. Traversal has bound,
object-type, and flag gates; not every scene geometry is admitted.

This invalidation cannot be classified as redundant solely from unchanged
membership. A light's changed position can change score ordering and staged
selection without adding or removing an identity. Skipping the dirty write on
identity equality is not a qualified fix.

The separate removal helper `0x00B717A0` sets dirty after its unfenced removal
attempt and clears the key for shadow lights. Its contract likewise cannot be
reduced to an identity-change signal without further proof.

### Render time visibility and dimmer transitions

`0x00B5E870` also calls `0x00B9E970` for admitted lights. That routine handles
light visibility/frustum evaluation and distance/fade state. The inspected
frustum branch visits up to six planes; another branch uses a native camera
test. Distance processing includes a square-root helper. Shadow and ordinary
lights have different additional conditions.

This per-light render-time work is separate from the queued movement path.
An unchanged queue or stationary light does not by itself bypass it. Its work
grows with the general light list and admitted branches rather than mesh
triangle count.

The updater compares old/new `+0x110` visibility state against `0xFF` and
old/new dimmer/fade values at `+0xD0` and `+0xD4`. Admitted visibility or
zero/positive dimmer transitions enter a walk of the light's geometry list at
`+0xE0`. For each supported geometry property it sets property `+0x74` at
`0x00B9EEA9`, without requiring membership to change.

It does not unconditionally perform this geometry fan-out on every fade
change or every traversal. The exact floating-point transition gates remain
part of the native behavior. One admitted light transition visits its geometry
memberships, so multiple admitted transitions add work according to the sum
of the affected list lengths. Actual transition frequency and list lengths
remain unknown.

## Actor producers of object lighting updates

The actor loops `0x0096C860` and `0x0096C970` are not unconditional lighting
enqueue loops. Beyond actor/node admission, they require actor byte `+0x14E`
and the node-update result. The accessor `0x0096C950` reads that byte. After
enqueueing, `0x00496960(0)` clears it. The verified setters call
`0x00496960(1)` in model attachment/update paths at `0x00496840` and
`0x00496E10`. All possible direct writes to the byte have not been enumerated.

At `0x0096CAB1`, assembly verifies the false mode argument to
`0x00B5D9F0`, so this path queues the root in scene `+0x108`. The true/false
mode must not be reconstructed from decompiler stack-variable names, which
overlap in this capture.

There is also a separate actor path at `0x0088B150`, called from
`0x00888B50` and `0x008ABFE0`. It has three object-lighting call sites at
`0x0088B391`, `0x0088B471`, and `0x0088B4C5`, controlled by actor/node state
and a byte at actor `+0x18E`. This path does not use the same `+0x14E` admission
test. Consequently, the cleared flag proves a gate for the two specific actor
loops, not a global prohibition on further actor lighting requests.

Assembly verifies true mode at `0x0088B391` and `0x0088B471`, followed by
clearing actor `+0x18E`; the fallback at `0x0088B4C5` uses false mode and sets
that byte. The virtual node getter does not consume the mode argument. Actor,
Character, and Creature slot `+0x1D0` resolve to `0x0043FCD0`, which takes no
stack argument and returns with plain `RET`. The mode pushed before that getter
remains on the stack for `0x00B5D9F0`. This binary ABI check is necessary to
interpret the producer call sites correctly.

The semantics and cadence of every branch in this separate actor path remain
unresolved. It would be incorrect to label every actor lighting request either
per-frame animation work or a rare model-attachment event on the evidence here.
The producer bodies, call sites, flag accessor, setters, and direct-producer
xrefs are preserved in
[native lighting update evidence](../analysis/radare2/output/fnv_location_lighting_update_contract_20261006.txt).

## Quadratic indexed scene-light scans

### Indexed access restarts at the head

`0x00B5AC20` is a thiscall indexed accessor for the scene's general light
list. ECX supplies the scene, one stack argument supplies the unsigned index,
EAX returns the light wrapper or zero, and `RET 4` removes the argument.
It checks the index against scene count `+0xBC`, then reloads head `+0xB4`.
For an in-range index `j`, its loop at `0x00B5AC46` executes `j` iterations
to retrieve that entry. It carries no traversal cursor between calls.

Consequently, successive in-range lookups with indices `0` through `q - 1`
execute exactly this many iterations inside the accessor:

```text
indexed-access traversal iterations = 0 + 1 + ... + (q - 1)
                                    = q * (q - 1) / 2
```

This is an instruction-derived count, independent of triangles, texture size,
light influence, or draw submission. It describes the requested index range,
not a measured scene population. A caller's extra look-ahead lookup can add
further traversal. Index narrowing and termination must be preserved; the
formula does not assume an arbitrarily large valid native list.

### Shadow preparation uses repeated indexed access

The admitted world-render branches call `0x00871290`, which iterates the
scene's shadow-light list. For an eligible entry, the call at `0x0087183E`
invokes `0x00B9D150` with a **null lighting-property argument** and three
position floats by value. ECX is the selected light wrapper. The callee
returns with `RET 0x10`; decompiler stack recovery obscures these arguments,
so the native pushes and stack cleanup are the contract.

The null argument selects the primary scene through `0x011F91C8` and the
indexed accessor. The first lookup is at `0x00B9D2B9`; successive lookups
are at `0x00B9D3E1`. A nonnull property instead selects the property iterators
`0x00B70600` and `0x00B70700`, which advance their stored cursor. The two
branches therefore have different traversal costs.

The first influence scan stops at list termination or forty accepted entries.
The accepted counter is EBX, checked at `0x00B9D2C6` and incremented at
`0x00B9D3A9`. The candidate index is separately incremented at
`0x00B9D3C4` and passed through `MOVZX EAX, DI` to the indexed accessor.
Entries are rejected when the wrapper shadow byte `+0xEC` is nonzero, the
native light is APP_CULLED, or the native dimmer `+0xC4` fails the positive
comparison. Rejection skips the accepted increment but still advances the
candidate index. **Forty accepted entries do not bound this scan to forty
candidate entries.**

Accepted entries also execute distance arithmetic and a square-root call at
`0x00B9D356`, followed by radius-based weighting. A subsequent admitted
accumulation branch starts enumeration again at `0x00B9D529` and makes
successive indexed calls at `0x00B9D8B4`. Its iteration counter and termination
are different from the first scan; do not treat it as an identical second
full scan or silently replace its candidate-to-weight correspondence.

The routine changes native light state: the inspected tail writes the light's
local position at `+0x58`, color/radius-related fields, and increments its
counter at `+0xA8`. It is not
a read-only visibility query. Removing its calculations or reusing results
across entries requires proving their inputs and observable effects.

This path remains conditional. `0x00871290` has native admission checks,
including a bool read through `0x00871A10` from the setting object at
`0x011C74D4`, a selected-shadow budget, and per-entry object-state checks at
`0x008717BE` through `0x008717E9`. The exact setting name is not established
here. The expensive calculation precedes the following per-entry
visibility/dimmer decision at `0x0087184A` through `0x00871879`; that later
decision cannot avoid work already performed. The evidence does not establish
that shadow preparation executes in every reported slow location.

### A separate camera-dependent scan repeats the same traversal

The world-render function `0x00873200` also has two verified camera-lighting
call sites, `0x00874277` and `0x0087432D`, both targeting `0x00B803B0`.
Each passes the camera obtained from the world scene graph through
`0x006629F0`. The retained
[camera contract output](../analysis/ghidra/output/perf/graphics_fnv_ao_temporal_camera_contract_audit.txt)
records this provenance; the new native capture rechecks both call sites.

`0x00B803B0` passes the primary scene in ECX to `0x00B5BCA0` at
`0x00B803F0`, with camera position, a camera-derived direction, and an output
vector as its three stack arguments. `0x00B5BCA0` returns a bool in EAX and
cleans those arguments with `RET 0x0C`. The caller consumes the result and
updates globals beginning at `0x011FED90`. This is a separate consumer from
the per-shadow routine; the downstream visual use of every output global
is outside the closed contract.

This helper initially calls `0x00B5AC20(0)` at `0x00B5BE2B`. For subsequent
entries it contains an **inlined copy of the indexed traversal**:

- `0x00B5C03A` increments the candidate index and `0x00B5C03B` narrows it to
  sixteen bits.
- `0x00B5C042` checks the narrowed index against scene count `+0xBC`.
- `0x00B5C04A` reloads list head `+0xB4`.
- `0x00B5C05B` through `0x00B5C065` walk from that head to the indexed entry.

Successive candidates therefore repeat the triangular traversal work even
though the external accessor has only one direct call in this helper.
Optimizing the accessor alone would leave this inlined consumer untouched.

The loop checks a scratch offset against `0x4B0` at `0x00B5BE4B` and adds
`0x0C` at `0x00B5C017` for an accepted entry. That permits one hundred accepted
entries. APP_CULLED lights branch at `0x00B5BE63` directly to candidate
advancement at `0x00B5C036`, bypassing the scratch increment. Again, the
accepted limit does not cap the number of candidates traversed.

The main admission gate differs from shadow admission. Before this scan,
`0x00B5BCA0` calculates the mean of primary native light `+0xC4` multiplied
by its three `+0xD4`/`+0xD8`/`+0xDC` components. For finite values greater
than the native threshold at `0x010228A0`, it takes a directional fallback
instead of enumerating the general list. Values at or below the threshold
admit the scan. The actual threshold, scene inputs, and branch use in the
reported locations are not established as workload facts. The two world
call sites are not proof of two expensive scans in every frame.

### Consequence and remaining contract

These two consumers prove a second concrete algorithmic inefficiency beyond
property sorting: repeated indexed retrieval from a linked list. The relevant
cost is the visited candidate prefix, multiplied by admitted consumer calls.
Large prefixes of rejected entries still cost CPU traversal. Neither the
source property's shader-light staging limit nor the number of triangles
places a bound on these loops.

A sequential traversal could remove head restarts, but this is only a research
target. Before any replacement, close list lifetime and mutation/concurrency,
null-entry termination, sixteen-bit index behavior, candidate order, both
accepted limits, arithmetic and side effects, every caller, and the installed
provider. No such replacement is implemented or qualified here. Actual prefix
lengths and elapsed cost remain unknown.

Native accessor, consumer, caller, gate, and tail output is preserved in
[light scan and cache evidence](../analysis/radare2/output/fnv_location_light_scan_cache_contract_20261006.txt).

## Quadratic lighting property sorting

### Verified loop structure

`0x00B70390` sorts the property's doubly linked light list at `+0x60`.
For each current entry, it starts a search at the list head, calculates scores
for preceding entries, and inserts the current entry before the first strictly
greater score. Equal scores preserve their order under the native comparison.

The current entry's score is calculated at `0x00B703CE`; preceding entries'
scores are recalculated at `0x00B703FE`. Both calls target `0x00B9DBE0`.
That scoring path performs vector-distance arithmetic, a square-root helper,
bound-radius subtraction, and light-radius division, and writes the resulting
score into the light object at `+0x0C`.

For an already ordered list of `k` entries, the current entry has to pass every
preceding entry. The exact loop counts are:

```text
preceding-entry comparisons = k * (k - 1) / 2
score evaluations          = k + k * (k - 1) / 2
                           = k * (k + 1) / 2
```

Thus already sorted input retains quadratic work. These counts follow the
instructions; they do not assume an actual list size or translate into FPS.
Small or infrequently sorted lists could make the total cost modest.

The retained proof includes the sections `PPLighting light-list sorter` and
`RAW FUNCTION: PPLighting light-list sorter` in the
[light selection continuity closure](../analysis/ghidra/output/perf/graphics_fnv_pbr_light_selection_continuity_closure.txt).

### Score input and terminology

In `0x00B67BE0`, the sphere supplied to the sorter is copied from the geometry's
bound pointer at geometry `+0x20`, with the native fallback when absent.
Camera-distance calculations elsewhere in that updater are separate.

The earlier
[light and shadow continuity plan](graphics_fnv_pbr_light_shadow_continuity_fix_plan.md)
describes the sorter as performing camera-distance ordering. For this audit,
use the actual bound argument and scoring instructions as the contract; do not
replace that argument with camera position on the basis of the earlier wording.

### Invocation gates and cache behavior

The verified sorter call sites are:

| Caller entry | Sort call site |
|---|---|
| `0x00B67BE0` | `0x00B6823E` |
| `0x00BB4740` | `0x00BB4F0E` |
| `0x00C058F0` | `0x00C06075` |

The inspected `0x00B67BE0` path can bypass the rebuild when the property cache
key at `+0x38` matches, the relevant caller mode permits reuse, and the dirty
byte at `+0x74` is clear. Material/property conditions further gate the sorter
call. Sorting a changed order clears the cache key at `+0x38`.

Shader staging has a bound of eight slots and native render-pass storage has
ten light entries in the retained contract. Neither bound caps the linked
source list before this sorter traverses it. Those storage bounds must not be
used as proof that sorting considers only the lights ultimately staged.

The other two callers have a different immediate contract. At `0x00BB4EDA`
and `0x00C0603D`, a nonzero property dirty byte admits sorting before the
subsequent cache-key decision. If sorting changes order, the sorter clears the
key. If the key still matches and the property is dirty, these callers can
walk existing pass records and refresh their light identities or counts;
that refresh can itself force rebuilding when pass requirements no longer
match. Dirty therefore does not necessarily mean discarding every cached pass.

These gates are preserved in
[native lighting update evidence](../analysis/radare2/output/fnv_location_lighting_update_contract_20261006.txt)
and the retained continuity closure. The three callers do not have identical
reuse behavior. No claim of sorting every object every frame is supported.

### Score inputs and ABI constraints

The score helper `0x00B9DBE0` is a thiscall boundary: ECX supplies the light
wrapper, one stack argument supplies the bound pointer, the return is in x87
ST0, and `RET 4` removes the argument. The decompiler's inferred `void` return
is incorrect for the inspected native caller usage.

In addition to bound center/radius and native-light position/radius, the helper
reads the primary scene's lighting offset through `0x011F91C8` and scene fields
`+0x1E4`, `+0x1E8`, and `+0x1EC`. It rounds translated position components,
deltas, the squared-distance sum, the square-root result, and the final score
through single-precision stack storage at the inspected instruction boundaries.
The final single-precision score is reloaded to ST0 and written to wrapper
`+0x0C` at `0x00B9DCA3`.

`0x00B70390` is also thiscall with one stack bound-pointer argument and
`RET 4`. It preserves EBX, ESI, EDI, and EBP, relinks existing list nodes,
and does not change the list count or acquire new nodes. Ordered equal keys
are not moved; the comparison branch also does not move an entry for an
unordered comparison. Replacing that comparison with a generic total ordering
would require a separate equivalence argument.

The distinct array branch in `0x00B5DAC0` already calculates each admitted
candidate's score before sorting. Its comparator `0x00B5AA70` reads stored
`+0x0C` scores and orders them in the opposite direction for ordinary finite
scores: it returns negative when the first score exceeds the second. It is
not an interchangeable replacement for the ascending property-list sorter.
Its native sort also does not provide the property sorter's stable equal-key
contract merely because both consume the same score field.

These facts close the immediate scoring ABI and comparison direction. They do
not prove immutability of every scoring input throughout all callers, exclusive
ownership of the shared `+0x0C` scratch field, or complete thread/lifetime safety.

### Shared-score lifetime and additional cache gates

The light wrapper constructor `0x00B9FDA0` initializes `+0x0C` to zero with
`FLDZ` followed by `FST [ESI + 0x0C]` at `0x00B9FEC2`. The scoring helper
subsequently overwrites that field with a score for its supplied bound. The
array comparator's reads at `0x00B5AA7A` and `0x00B5AA83` remain verified
consumers. These checks do not enumerate every possible reader or writer;
the field's reference-header name, `fLuminance`, does not prove an additional
native luminance calculation or a bound-independent cached value.

Radare2 reports a spurious comparator xref from `0x00B5C505`. The actual
instruction calls the separate child-accessor function `0x00B5AA40`, which
ends before the comparator's entry. The aligned native window distinguishes
the two. Automatic xref output cannot be used as complete consumer coverage
without checking the referenced instruction and function boundary.

Additional verified cache behavior narrows the earlier invalidation question:

| Native boundary | Proven cache-key behavior | Work it does not eliminate |
|---|---|---|
| Fade staging `0x00BA8AB0` | For finite inputs, clears `+0x38` when old/new fade cross between `< 1.0` and `>= 1.0`; otherwise stores fade `+0x28` without clearing the key | The call and preceding fade/distance preparation still occur |
| Material flag updater `0x00B68B10` | Clears `+0x38` when its derived `+0x20` bit `0x1` changes, or when bit `0x100` is set; clears bit `0x100` before return | Its admitted texture/material scan and per-entry byte updates remain |
| Dirty cached-pass refresh in `0x00BB4740` | Matching key plus dirty byte admits a walk of existing pass entries, then clears dirty at `0x00BB50B1`; a still-matching key returns without rebuilding at `0x00BB50BC` | Sorting and any admitted light-list scans have already occurred |

The fade result is a category-transition gate, not evidence of invalidation
on every continuous fade change. The material updater similarly tests state
before clearing the key; its mere invocation does not imply a rebuild.

The dirty cached-pass refresh has additional size-dependent work. For pass
IDs `0x17F` through `0x1BA`, it scans the eligible property lights once to
count them (`0x00BB4F87`/`0x00BB4F99`) and starts another traversal to fill
the pass's light-pointer array (`0x00BB4FCC`/`0x00BB4FFA`). It can grow that
array through `0x00BA8C30` and `0x00BA8C00` when recorded capacity is too small.
This occurs inside a loop over cached pass entries; cache reuse can therefore
retain repeated list scans without constructing a new pass collection.
It is conditional on dirty state and the relevant pass IDs, not the cost
of an ordinary clean cache hit.

Those property iterators advance an existing cursor and test wrapper
visibility `+0x110`, native APP_CULLED, and shadow byte `+0xEC`. A small number
of eligible lights does not imply a small traversal prefix, but this cursor
path does not have the indexed head-restart cost described above.

These are proven additional writers and reuse paths, not complete enumeration
of cache invalidation. Controller/material writes, property sharing/copying,
all scoring-input mutations, and concurrent field access remain unresolved.
Both score and cache checks are retained in
[light scan and cache evidence](../analysis/radare2/output/fnv_location_light_scan_cache_contract_20261006.txt).

### Potential intervention and unresolved contracts

The smallest identifiable opportunity is to avoid recalculating each score
inside the predecessor loop. A different stable sorting algorithm could also
reduce comparison growth. Neither design is approved or qualified here.

A later implementation must preserve score side effects, native x87 rounding
and comparison behavior, equal-key ordering, unordered/exceptional values,
list node identity and ownership, cache invalidation, and all caller contracts.
Scratch allocation costs also matter for small lists. Persistent score caching
requires proving every input invalidation and lifetime; this audit does not
provide that proof. Changing selection, imposing a new candidate cap, or
adding comparator hysteresis would change behavior rather than merely remove
redundant work.

## Geometry and render pass dispatch

The ordinary batch drain at `0x00B9A120` visits render-pass entries and calls
`0x00B994F0` for each entry. That dispatcher publishes current-pass state and
enters `0x00B98E80`, which prepares geometry buffers through `0x00E88DC0` and
executes the relevant shader callbacks.

The inspected callback path includes shader setup slots `+0x78` and `+0x7C`,
conditional additional setup, geometry resource preparation at shader slot
`+0x6C`, a geometry callback at `+0xE0`, and shader teardown at `+0x8C`.
The later boundary correction traces the ordinary shape's `+0xE0` to
primitive submission. Pass-specific branches differ.

The engine caches shader/state information; it does not blindly repeat every
possible state change. Ordinary pass registration at `0x00B99B00` also appends
entries without a quadratic insertion search. Those are existing optimizations.

Nevertheless, grouping geometry/pass records does not itself coalesce their
geometry. The verified ordinary path still dispatches individual records.
This is not a claim that every native path lacks instancing, or that one record
always maps to exactly one terminal D3D draw call.

The resulting CPU work depends on geometry/pass entries and their setup, even
if each mesh has few triangles. Microsoft's
[D3D9 performance guidance](https://learn.microsoft.com/en-us/windows/win32/direct3d9/performance-optimizations)
treats primitive batching and reducing state changes as separate performance
concerns. That guidance explains the mechanism; it does not measure FNV.

Retained native evidence is in the
[selector and draw identity bridge](../analysis/ghidra/output/perf/graphics_fnv_pbr_pplighting_selector_vtable_draw_identity_bridge_audit.txt)
and the `current draw apply dispatcher` section of the
[close terrain pass entry contract](../analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_pass_entry_runtime_contract.txt).
The ordinary batch loop and dispatch were also checked directly in the binary.

The native pass map's small bucket count was considered, but reference source
already contains bucket-size tuning. Its keys are pass categories, not an
unbounded object-identity set. Current installed overrides and collision cost
were not established. It is not identified as a newly discovered major root
cause or a justified compatibility intervention.

This conclusion applies only to the pass-category map. The later reassessment
identifies a separate accumulator map keyed by object identity, initialized
with 37 buckets and used for root admission. Its collision chains and duplicate
lookup are covered under
[Identity-map admission](#identity-map-admission-37-buckets-and-two-scans).

## Scene updates and visibility traversal

The verified NiNode virtual-table mapping at `0x0109B5AC` includes:

| Slot | Native target | Inspected behavior |
|---|---|---|
| `+0xA4` | `0x00A5DD70` | Full downward update |
| `+0xA8` | `0x00A5DED0` | Selective downward update |
| `+0xAC` | `0x00A5E1F0` | Rigid downward update |
| `+0xD4` | `0x00A5DBE0` | Visibility traversal |

The child-array pointer is at `+0xA0`; traversal uses the extent at `+0xA6`
and skips null children. Full update can run controller/world-data operations,
visit children, and merge bounds. Selective and rigid variants test flags for
controller, transform, descendant, and bound work rather than running every
operation unconditionally. The fixed-bound flag suppresses relevant merges.

The visibility path visits admitted children through `0x00A59E00`, where
APP_CULLED and the culling process participate. Native frustum and
portal/multibound paths also exist. Their presence does not establish that all
potentially expensive objects are rejected early enough to avoid other phases.

The verified cost is traversal over admitted scene structure, independently
of triangle count. It is not proof that every hidden object updates controllers,
transforms, and bounds every frame. These virtual-table targets and flag gates
were direct binary checks. Reference names/layouts came from the read-only
[NiAVObject header](../.research/fnv-depth-resolve-main/DepthResolve/internal/Game/Gamebryo/NiAVObject.hpp).
Related retained culling evidence is in the
[frustum and LOD culling audit](../analysis/ghidra/output/perf/graphics_fnv_taa_frustum_lod_culling_contract_audit.txt).

## Actor work outside combat

The worker setup at `0x008C7290` selects one AI linear worker for the lower
processor-setting branch, or two AI linear workers with entries
`0x008C7DA0` and `0x008C7F50` for the higher branch. This describes these
particular workers, not a global two-thread limit: other task and IO systems
exist, and some actor paths can dispatch additional tasks.

The two-worker pipeline uses stage events and cross-worker waits through
`0x008C7A70`. The join at `0x008C7990` walks the two worker slots and calls
`0x008C7490`, which reaches `0x004424E0` and waits for worker completion.
The relevant waits use `WaitForSingleObject` with an infinite timeout.
Infinite timeout means waiting until completion; it does not imply a hang or
prove a large normal wait duration.

`0x0096DB30` walks the actor processing range and invokes virtual slot
`+0x348` for actors admitted by state checks. Binary virtual-table reads verified
`0x00886CB0` at that slot for Actor, Character, and Creature. The actor update
body includes animation/movement/physics-related branches without a blanket
combat gate.

`0x0096C330` also walks an active actor range and contains player-related
detection work with state and timer conditions. This inspection did not prove
a universal all-actors-against-all-actors quadratic detection loop.

More admitted actors means more iterations of these particular loops. The
stage dependencies can constrain progress, and the frame eventually joins
remaining work. These facts explain why absence of combat does not eliminate
simulation costs. They do not identify the actor pipeline as the measured FPS
bottleneck in a particular location.

Retained evidence is in the worker/stage sections of
[combat performance deep analysis](../analysis/ghidra/output/perf/combat_perf_deep_dive.txt),
the actor loops in
[AI thread deep analysis](../analysis/ghidra/output/memory/ai_thread_deep.txt),
and `AIWorker_FUN_0096db30` in
[AI and main thread parallel work](../analysis/ghidra/output/memory/ai_main_thread_parallel_work.txt).

## What occlusion can and cannot avoid

Low polygon counts do not make occlusion inherently ineffective. Rejecting an
object before expensive downstream preparation can avoid CPU dispatch work as
well as GPU work. The relevant question is which operations rejection prevents
and how much the additional culler costs.

A visibility rejection in the world draw cannot retroactively avoid lighting
maintenance performed earlier in the main-loop sequence. Nor does dropping a
draw automatically eliminate actor simulation. Moving rejection earlier would
require proving which skipped updates affect lighting, animation, ownership,
and later visibility; this audit does not authorize that change.

The inspected workspace contains a vendored IntelMOC library, but an integration
path sufficient to establish its rejection placement and avoided native work
was not identified. Its net performance benefit or loss remains unknown.
Library presence is not evidence of an active runtime path.

A separate static investigation covers the engine's own occlusion-plane, room
and portal primitives as a runtime alternative to a second software depth pass:
[Runtime visibility injection](fnv_runtime_visibility_injection_research.md).
It establishes that a `BSOcclusionPlane` can be appended to the native occluder
list at runtime, that room/portal structures are content built at cell load
rather than simple runtime objects, and that the Fairfax exteriors carry no
authored visibility data. It does not establish an FPS benefit; that still
requires the same runtime measurement this audit does not have.

Native culling and selective updates already remove some work. Additional
occlusion must address work still admitted by those mechanisms. A second
visibility test alone does not prove a gain, and rejecting objects by a new
heuristic is not an equivalent optimization.

## Other explanations and limits

Streaming and cell transitions can create location-dependent work, but some
inspected cell-update paths are gated by movement/coordinate changes. Their
existence is not proof of a sustained stationary FPS loss. The existing
[parallel IO engine contract](parallel_io_engine_contract.md) owns the detailed
IO and loading contracts; this audit does not propose worker-topology changes.

GPU shader work, shadow rendering, transparency/overdraw, scripts, and
Proton/Wine or driver synchronization remain outside the attributed results.
Low texture resolution and simple meshes do not statically exclude them.
No verified synchronous occlusion-query stall was found that would justify
calling GPU readback the root cause.

Current Psycho optimizations improve several existing subsystems, but their
presence does not establish that these native loops are cheap or that the
reported locations still use every unmodified native provider. Read-only
reference mod source likewise cannot establish which hooks are installed in
the owner's running game. A future intervention must preserve the active
provider and capability-based compatibility rather than identify or patch mods.

## Static research priorities and implementation boundary

The following order reflects specificity of the evidence and remaining gaps
in correctness contracts. No measured ranking of FPS impact is required to
advance a candidate. Actual populations and timings affect the size of a
possible benefit, not whether proven redundant operations are a valid target.

1. **Lighting-property sorting:** the immediate scoring ABI, offset inputs,
   stored score, comparison direction, and alternate dirty gates are established.
   Next close all shared-score consumers, input mutation/threading, list
   ownership, and the full invalidation contract. The redundant score evaluations
   remain the smallest concrete algorithmic target.
2. **Indexed scene-light consumers:** head restarts are proven in both the
   shadow-influence routine and the separate camera-dependent helper. Close
   the list's mutation/lifetime/threading contract, index narrowing and
   null-entry behavior, all consumer gates, and output dependencies before
   considering cursor traversal. The inlined consumer must be included;
   replacing only `0x00B5AC20` would leave its quadratic loop intact.
3. **Light assignment and pass invalidation:** the key enqueue boundaries,
   dynamic movement filter, unfenced dirtying, and visibility-transition fan-out
   are established, along with additional fade/material invalidators and
   dirty-cache light refresh. Next close remaining actor/direct queue producers,
   candidate populations, shared-property lifetimes, and all cache-key writers.
   Duplicate suppression or narrowed invalidation must preserve update order,
   final lighting inputs, and the active provider; neither is qualified here.
4. **Geometry/pass dispatch:** trace actual terminal submissions and native
   state reuse for the affected pass families. Removing callbacks or merging
   records requires proving material, transparency/order, buffer, resource,
   and ownership equivalence.
5. **Actor stages:** close which stage inputs and ownership dependencies impose
   the waits. Thread count changes or removed barriers are not justified by the
   existence of parallelism limits.

No safe patch point is fully qualified by this audit. Native light lists and
render-pass caches remain engine-owned. Actor stages remain subject to their
existing synchronization. The documented addresses and partial ABI/layout
facts are research anchors, not complete hook contracts.

The conclusion is limited to static identification of scaling mechanisms and
redundant algorithmic work. Root-cause attribution to a reported
location, runtime equivalence of a future optimization, and an FPS improvement
remain unproven. Profiling or debug builds are not requested as prerequisites
for preserving or continuing this static research.

## Planned Psycho engine-fix changes

Original plan status: the owner authorized proceeding with this plan and explicitly approved
unreleased, statically qualified candidates without a real-runtime baseline
on 2026-10-06. Native-contract closure remains a prerequisite for production
edits. Ownership, ABI, lifetime, math, synchronization, and compatibility proofs
are not waived. Unknown FPS attribution is not an implementation blocker.
The plan extends the static evidence above and keeps unresolved contracts
explicit. It does not claim that either consumer explains the reported FPS loss.

The later instruction to implement candidates, given after the unresolved
contracts were reported, supersedes this original pre-edit gate for the two
default-off unreleased experiments. The implementation section below records
what now executes, its exact admission limits, and what remains unproved.
The original plan's complete contract requirements remain acceptance criteria
for promoting an experiment to an accepted engine fix.

The implementation below is split into two independent deliveries. Contract
closure is a prerequisite for the affected production edit, not a substitute
for that edit. Once admitted, each delivery must execute its reduced-work path;
adding settings and permanently forwarding every call is not completion.

### Ownership, configuration, and integration

Both optimizations belong in the early-loaded core DLL's existing `mods::perf`
subtree. They must remain independently selectable and independently
transactional. OMV, shader code, D3D resources, allocator topology, and actor
worker topology are outside these changes.

| Planned file | Change and purpose |
|---|---|
| `psycho-engine-fixes/src/mods/perf/light_property_scores.rs` (new) | Own the sorter contract, native score adapter, optimized operation, provider admission, and installation for fix 1 |
| `psycho-engine-fixes/src/mods/perf/scene_light_scan/mod.rs` (new) | Own the two native consumers, cursor lifetime, loop bridges, and one complete installation transaction for fix 2 |
| [Performance module](../psycho-engine-fixes/src/mods/perf/mod.rs) | Declare the modules and integrate their installation/publication with existing performance lifecycle routing |
| [Core startup](../psycho-engine-fixes/src/startup.rs) | Integrate preparation at the established core startup boundary without reordering existing fixes |
| [Core configuration](../psycho-engine-fixes/src/config.rs) | Extend `PerformanceConfig`, `RawPerformanceConfig`, defaults, and raw-to-runtime conversion for the two independent switches |
| [Shipped TOML](../psycho-engine-fixes/config/psycho_engine_fixes.toml) | Document restart-only switches and native fallback behavior |
| This document | Retain final binary contracts, chosen patch windows, evidence, and qualification status |

Proposed setting names are `performance.light_property_score_reuse` and
`performance.scene_light_sequential_scan`. Both should default to false while
the candidates are unqualified. Existing configurations must retain all
current defaults and legacy-key behavior. A default-on release decision is
separate from this plan. Settings are read once at startup, with full restart
required; no frame polling or live executable-memory writes are planned.

The helper does not own or install either fix. Its current
[configuration editor](../psycho-engine-fixes-helper/src/dashboard_config.rs)
clones the parsed TOML document and updates recognized keys, preserving unknown
keys and comments. Therefore the initial core/TOML options do not require a
helper change merely to survive a dashboard save. Adding visible dashboard
controls is outside this initial core plan. Preserve the existing event ABI,
helper load behavior, and core/helper ownership boundary.

### Fix 1: reuse scores inside one native property sort

**Target behavior.** Preserve the light list produced by `0x00B70390` and its
cache effects while eliminating repeated predecessor scoring. Keep the
existing ascending stable insertion behavior; comparison growth remains
quadratic. This change targets expensive score calculations, not comparison
count or light selection.

**Preferred algorithm.** Retain the current-entry call to native score helper
`0x00B9DBE0`, corresponding to `0x00B703CE`. The helper already stores the
rounded result in the wrapper at `+0x0C`. During predecessor comparison, use
the score written when that predecessor was processed earlier in this same
sort, rather than repeating the helper call corresponding to `0x00B703FE`.
Retain the native comparison, relinking rules, moved flag, and conditional
cache-key clear at `0x00B70480`.

Use a private, compiled x86 assembly sorter entered through the three caller
bridges below. Preserve the verified native control flow and frame layout.
Its current-entry scoring call invokes the qualified native scorer. Replace
only its predecessor-scoring operation with a private thiscall adapter that
loads wrapper `+0x0C` into ST(0) and returns with `RET 4`. The pushed bound
argument is therefore consumed exactly as in the original operation. Retain
the native `FCOMP`, `FNSTSW`, and comparison branch after that call. Rust owns
installation, admission, and failure reporting; it does not calculate distance
or implement a different sort. Use the existing `#[unsafe(naked)]` /
`naked_asm!` pattern for these native boundaries.

Do not patch the shared native sorter body. This keeps unadmitted callers on
their captured provider and avoids a global optimization mode or per-thread
sort context. A single private assembly implementation serves all three
admitted bridges; their predecessor targets remain separate.

This design needs no separate precomputation pass, score array, lookup map,
cross-frame cache, or new per-thread owner. Each current entry still executes
the real native scoring helper. The field's use as invocation-local scratch
must be proven; existing field presence alone is not permission to reuse it.

The necessary invariant is that every compared predecessor has already been
scored for the same bound during this invocation and its stored score has not
changed since then. The native traversal establishes the processed-prefix
part under an intact-list/no-external-mutation condition, as detailed below.
Close the remaining conditions against reentrancy, shared-light access,
and all readers/writers of wrapper `+0x0C`. Also prove stability of
native-light position/radius, primary-scene offsets, and the bound throughout
the operation. If this cannot be proved, the preferred algorithm is blocked;
do not introduce persistent caching to bypass the gap.

**Intervention scope.** The preferred admission boundaries are the three
verified sort callers:

| Native caller | Sort call site | Existing target |
|---|---|---|
| `0x00B67BE0` | `0x00B6823E` | `0x00B70390` |
| `0x00BB4740` | `0x00BB4F0E` | `0x00B70390` |
| `0x00C058F0` | `0x00C06075` | `0x00B70390` |

Prefer an ownership-aware caller bridge that captures the installed target
and invokes the optimized sorter only for a proven native contract. Preserve
the caller's existing dirty/material/cache gates. A different or modified
provider must continue through its captured target unchanged; do not bypass
it by calling a hard-coded vanilla address. Full caller coverage and entry/body
ownership still need qualification before fixing the exact hook layout.

The optimized sorter must preserve thiscall ECX, its single bound-pointer
stack argument, `RET 4`, nonvolatile registers, node identities, head/tail,
count, reference counts, fence state, dirty state, and native cache-key rules.
It must preserve x87 stack balance, control-word assumptions, single-precision
score rounding, equal/unordered comparison behavior, and all externally
observable score/math side effects. Do not replace the native scorer with a
Rust distance formula. Verify compiled ABI and generated instructions for the
actual 32-bit adapter; select a small assembly boundary if the required ABI or
comparison cannot be guaranteed by the compiled Rust path.

Any exceptional-value or unsupported-provider fallback must be chosen before
list mutation and must execute the original operation, not skip sorting.
Do not discover an unsupported case halfway through mutation and then call
the original against altered state without a proven equivalent handoff.

**Work budget.** For an admitted stable-input list of `k` entries, the proposed
score-call count is `k`, compared with `k * (k + 1) / 2` for the native ordered
case. Native predecessor comparisons and relinks remain unchanged. A bridge
adds dispatch/admission cost; it must not add routine allocation, blocking
locks, file I/O, or per-call logging. These are conditional operation budgets,
not a claim of measured CPU-time or FPS improvement.

### Fix 2: traverse each admitted scene-light scan sequentially

**Target behavior.** Preserve the candidate sequence, filtering, accepted
limits, influence arithmetic, and output side effects of both identified
consumers while removing repeated traversal from the list head.

The scope includes all repeated enumeration in `0x00B9D150` and the inlined
enumeration in `0x00B5BCA0`. Changing only indexed accessor `0x00B5AC20` is
insufficient and is not the planned fix.

| Consumer | Existing traversal | Planned intervention |
|---|---|---|
| `0x00B9D150`, null-property first scan | Index zero at `0x00B9D2B9`, subsequent indices at `0x00B9D3E1` | Invocation-local cursor over the primary scene's general light list |
| `0x00B9D150`, admitted subsequent accumulation | Restarts at `0x00B9D529`, then indexed calls at `0x00B9D8B4` | Reset the cursor at this scan's own start; preserve its distinct iteration/weight correspondence |
| `0x00B5BCA0` | Initial indexed call at `0x00B5BE2B`, repeated inlined head walk at `0x00B5C04A` through `0x00B5C065` | Cursor advancement inside this consumer's existing loop |

Prefer narrowly bounded native loop bridges that retain the native arithmetic
and output blocks. Do not rewrite the complete shadow/camera lighting functions
as a first implementation. Do not replace the global indexed accessor's
contract for unrelated callers.

Cursor state must belong to one invocation and one enumeration pass, with no
retained node beyond that pass. Nested or concurrent calls need separate
state. A stack/register location and bridge resume point must be selected from
complete native liveness and control-flow proof; no unused slot, spare
register, enlarged frame, or scratch-field owner is assumed by this plan.
If a safe local intervention cannot be established, stop this design rather
than adding an unsynchronized global cursor or new TLS cache.

Prove the list's writer coverage, retirement ownership, and synchronization
across each enumeration. The engine's repeated lookup re-reads the head/count;
a sequential cursor is equivalent only under a proven mutation contract.
Retaining a node pointer or adding a reference count is not a substitute for
that proof. Neither extra retains nor new locks are planned.

Preserve null-payload termination, count checks, look-ahead behavior,
original traversal order, and distinct accepted counters. The first shadow
scan and the camera scan narrow lookup indices to sixteen bits; the shadow
accumulation scan passes a full thirty-two-bit index. At a narrowed-index
wrap, preserve the native head restart or use an evidence-backed admission
policy that falls back before modifying state. Do not narrow the second scan.
Rejected candidates must continue to advance. Forty accepted entries
in the shadow routine and one hundred accepted entries in the camera-dependent
routine are unchanged. Preserve primary-light brightness/shadow admission,
the nonnull-property iterator branch, and native position/color/radius/counter
writes. Output selection and accumulation order must remain identical.

The proposed traversal budget is linear in the visited candidate prefix per
enumeration, replacing its triangular head-walk work. Resetting for another
native enumeration is intentional; this plan does not assume two scans consume
identical candidates or permit reusing one scan's outputs in another.

Treat the two consumer modifications and their required bridges as one complete
fix-2 transaction. A failed signature, ownership, or bridge check must leave
the original paths intact or roll back the owned changes. Do not report the
fix as installed if the inlined consumer remains unhandled.

### Concrete patch and bridge layout

Fix 1 installs three `Rel32CallHookContainer` instances, one at each sorter
CALL listed above, in one transaction. Before any hook can execute, publish
its captured predecessor. The dispatch boundary selects either the private
assembly sorter or that exact predecessor before scoring or relinking begins.
It must not recover a missing predecessor by calling a hard-coded vanilla
entry. An installation error leaves the affected option unavailable and the
native/provider operation intact.

Fix 2 installs these eight interventions in one separate transaction:

| Site | Mechanism | Bridge responsibility |
|---|---|---|
| `0x00B9D2B9` | Five-byte CALL hook | Reset first shadow cursor; retrieve index zero |
| `0x00B9D3E1` | Five-byte CALL hook | Advance first cursor, preserving narrowed-index head resets |
| `0x00B9D529` | Five-byte CALL hook | Reset accumulation cursor independently; retrieve index zero |
| `0x00B9D8B4` | Five-byte CALL hook | Advance accumulation cursor with the full-width index |
| `0x00B5BE30` | Six-byte owned patch | Initialize camera cursor after the existing native lookup; replay wrapper store and comparison |
| `0x00B5BE69` | Six-byte owned patch | Transfer camera cursor to the brightness temporary; replay argument load and x87 pop |
| `0x00B5BED2` | Six-byte owned patch | Transfer camera cursor back; replay direction store and native zero load |
| `0x00B5C04A` | Six-byte owned patch | Retrieve the next candidate sequentially or perform the complete native head walk |

The CALL adapters retain ECX as scene receiver, one stack index, EAX as wrapper
result, and `RET 4`. Their cursor is at adapter-entry `ESP + 0x70` before any
adapter saves. The camera patches use an instruction-aligned `JMP rel32` plus
padding to occupy six bytes, with checked encoding into module-owned storage
that lives for the process. Use `OwnedCodePatch` for exact native windows;
reject a foreign window rather than constructing an unproven trampoline.
The displaced instructions and exact resume addresses are recorded in the
cursor-storage closure below. The head-walk replacement resumes at
`0x00B5C067`; its native-mode branch must reproduce the entire displaced walk,
not only the first head load.

The camera's initial getter CALL at `0x00B5BE2B` remains in place. Qualification
must establish that its active target is the expected native accessor before
connecting its result to a retained head node. Keep the two native shadow
passes independent, with their distinct null handling and weight counters.
Do not alter accepted caps, output scratch addresses, candidate filtering, or
lighting arithmetic.

**Invocation admission.** Establish one mode at the start of each enumeration,
before a retained node can be read. For a qualified native frame, a zero
cursor can represent native mode; a nonzero cursor represents the admitted
node. Initialize shadow state at each index-zero boundary and camera state at
`0x00B5BE30`. A native-mode lookup invokes that call site's captured accessor
or the original camera head walk. Reset on each native pass and preserve the
first/camera index wrap. No cursor survives the pass.

The camera transfers must preserve the native-mode marker as well as an active
cursor across accepted candidates. Otherwise a native vector float could be
misread as a node after the vector overwrites `C + 0x64`. The APP_CULLED path
skips both transfers and retains the existing marker. Check count admission
before any retained-node dereference. Preserve all live registers, flags, and
x87 values when performing integer bookkeeping.

These bookkeeping writes are allowed only for the proven native frame and
dead-temporary intervals. A foreign consumer/frame must receive the unchanged
displaced/provider operation without new frame writes. Before implementation,
prove how all bridges observe the same invocation admission, including an
inert invocation spanning readiness publication and any provider mismatch.
Global readiness by itself is not that proof; re-evaluating it independently
at every bridge can admit an uninitialized cursor. The plan permits no TLS,
global cursor, new lock, or extra retain to conceal this gap.

### Capability checks and work budgets

Each module owns an explicit table of contract-bearing native ranges and its
installed bridge bytes. Produce that table from the supported executable
before production edits, with a reason for each range. Fix 1 includes the
sorter, scorer, admitted CRT route, and the caller slices that establish bound
ownership and dispatch. Fix 2 includes both complete native consumers, the
accessor, the relevant iterator/normalizer callees, and every patched window.
Do not accept a changed body because its entry address or first instructions
still match. Account explicitly for Psycho's own installed CALL/JMP bytes.

Prepare and validate these ranges at startup, then recheck applicable ownership
at the operation's admission boundary or prove its immutable-provider lifetime.
The module must also exclude provider/body replacement during an admitted
invocation. No signature check is a synchronization primitive. Final range
coverage and provider lifetime remain pre-code contract deliverables.

Existing `CodeSignature::read()` produces a `Vec`, and hook-container ownership
queries acquire a read lock. They are suitable for setup, not per-light work.
The hot admission check must compare qualified, process-lifetime mapped ranges
without allocation, blocking locks, logging, or repeated WinAPI queries. Keep
that mechanism local to these modules; no shared-library redesign is planned.
The compiled assembly boundary must preserve live engine x87 state around any
Rust dispatch, with its alignment and register contract established explicitly.

For fix 1, settle the math domain before relinking: the candidate native
control word is `0x027F`, with valid x87 stack/exception state and finite stable
scoring inputs as described below. A qualification prewalk, if selected, may
read inputs but must not score or modify the list. Its existence does not prove
exclusivity. Unsupported input or provider uses the full predecessor operation
before optimized mutation; no halfway fallback is planned.

Report three separate deterministic budgets: admission work, scalar scoring,
and list traversal/comparisons. Fix 1 must retain `k` native current-score calls
for an admitted `k`-entry list and remove predecessor helper calls; comparisons
remain quadratic. Fix 2 must advance once per successive admitted candidate
within each index cycle, with the native resets and separate passes retained.
Include the cost of signature checks, any input prewalk, and bridge transfers.
No arbitrary small-list threshold or elapsed-time/FPS benefit is assumed.

### Installation, compatibility, and failure containment

Reuse the existing core primitives where their contracts fit:
[direct-call hooks](../libpsycho/src/os/windows/hook/callsite.rs),
[owned code patches](../libpsycho/src/os/windows/patch.rs), and
[modification transactions](../libpsycho/src/os/windows/hook/transaction.rs).
They provide ownership-aware restoration, but do not establish quiescence,
native ABI, object lifetime, or correctness of a proposed patch window.

The current core installs performance hooks from `install_runtime_hooks`
during startup, and performance lifecycle events come from the core's own
native hooks ([`core_engine_lifecycle.md`](core_engine_lifecycle.md)). The
lifecycle design is to prepare any required inert bridges at the established
quiescent pre-CRT boundary, then qualify ownership and publish optimization
admission at the `Ready` event. Until admission, installed bridges must preserve
native/provider behavior. Prove that the chosen call sites are quiescent;
neither the event name nor a transaction makes executable writes atomic.
Final installation/publication details remain a contract deliverable.

Each option has its own transaction and readiness state. Complete signature
and branch/relocation checks precede activation. Failure of one option must
preserve native behavior and the other option's valid state. Committed bridge
storage is process-owned; no gameplay reinstallation or teardown race is
introduced. Use the established logger for startup/deferred status and failure
messages, without hot-path diagnostics or new profiling infrastructure.

Compatibility decisions use the proven native capability and owned bytes.
Do not identify, inspect, patch, or allowlist third-party modules. Preserve
foreign providers and later owners. Close the provider-change lifecycle and
admission policy; checking only a CALL opcode or entry prologue is insufficient
to establish the body contract. No generic promise of compatibility with
arbitrary future code replacement is made.

Both module/statics additions and the proposed configuration fields affect
the pre-Deferred footprint. Follow the complete
[startup safety contract](nvse_startup_phase_safety.md), preserve the accepted
core/helper boundary, and qualify the smallest necessary startup delta.
Avoid new imports, dependencies, TLS, workers, eager scratch buffers, or
configuration migrations. Deferring execution does not establish startup
safety by itself.

### Delivery order and acceptance

1. **Finish the pre-code safety contracts.** Close shared score/input ownership
   for fix 1 and node/scene retirement exclusion for fix 2. Complete the native
   capability tables, math effects, provider lifetime, and invocation-admission
   proof. Reuse the established stack/window evidence rather than restarting
   that audit. Do not treat the semaphore release as an exclusion barrier.
2. **Define acceptance under the owner's candidate authorization.** Preserve
   the native output/state contracts below using direct executable evidence
   and exercise applicable actual production behavior offline. A real-engine
   baseline is explicitly waived for implementing these unreleased candidates;
   unavailable runtime outputs must remain unmeasured. Preserve the accepted
   startup architecture. Startup and gameplay acceptance remain separate from
   static qualification. FPS profiling, a debug build, and identification of a
   dominant consumer are not prerequisites.
3. **Implement fix 1 as one coherent change.** Add its module and compiled
   sorter/adapters, all three ownership-aware caller hooks, the independent
   configuration field, and its startup/DeferredInit routing. Preserve legacy
   configuration defaults. Qualify its actual production path and work budget.
4. **Implement fix 2 as one coherent change.** Add its module, four shadow CALL
   adapters, four camera bridges, independent configuration field, and complete
   transaction. Qualify all scans together, including their native-mode routes.
   Fix 1's successful delivery does not depend on completing fix 2.
5. **Qualify coexistence and failure behavior.** Cover both switches off, each
   individually on, and both on. Failed preparation must leave the other option
   valid; a provider mismatch must execute the full provider operation. Check
   pass reset, nested/concurrent invocation ownership, and engine transitions
   against the real boundary. Do not introduce unsupported states to fill a
   test matrix.
6. **Run the affected supported-target checks once changes stabilize.** Run
   meaningful available production-path tests and the affected crate suite,
   then the release build, formatting, diff checks, and final ABI/startup review.
   Do not package, deploy, or create a commit as part of this implementation
   plan. Default-on release remains a separate qualified decision.

The native behavior to preserve is the actual resulting node/light order and
selection, score/cache/list state, shadow/camera lighting outputs, and valid
provider execution. Empty/single-entry lists, ordered/reverse/equal-score
cases, native exceptional values, rejected/null candidates, accepted-limit
boundaries, successive scan resets, concurrent/nested admission, and fallback
must be covered by evidence-backed behavioral cases where those inputs are
valid at the real boundary. Do not manufacture unsupported engine states.

The owner's exception removes the real-runtime baseline as an implementation
gate for these two unreleased candidates. Preserve native behavior through
direct binary/source contracts and execute actual production behavior offline
where available. A future real-engine behavioral comparison must use the same
workload/settings. If elapsed-time performance comparisons become available,
they must use an explicit metric;
profiling is not required to select these targets or establish their static
work reduction. Native instruction-derived budgets support the design but
cannot prove runtime equivalence or elapsed-time improvement. An offline test of an
actual production helper can provide supporting evidence if that behavior is
executable outside the game; a mirrored sorter/scorer, synthetic native
stand-in, source assertion, or build is not engine acceptance.

For future code changes, run the affected behavioral regressions and crate
suite, the explicit `i686-pc-windows-gnu` release build for
`psycho-engine-fixes`, formatting, diff checks, and final ownership/startup
review. The owner authorized static candidate qualification, not runtime or
startup acceptance. The representative Proton startup gate still applies to
release of a changed pre-Deferred footprint. No runtime result is claimed.

The affected commands are:

```bash
cargo test --target i686-pc-windows-gnu -p psycho-engine-fixes
cargo build --release --target i686-pc-windows-gnu -p psycho-engine-fixes
cargo fmt --all -- --check
git diff --check
```

Use existing configuration parsing/round-trip tests for the two new settings
as support for candidate qualification. Execute an actual
production helper offline wherever its real behavior can run there. Compiled
bridge disassembly supports ABI qualification; neither it nor a synthetic
engine list/scorer supplies the required native behavioral oracle. Logs are
limited to normal installation/readiness/fallback summaries through the
existing logger. No FPS telemetry or debug-only build is planned.

The owner explicitly answered yes to implementing unreleased candidates after
complete native-contract proof, qualifying them statically, and leaving runtime
acceptance unclaimed. This is the task-specific exception to AGENTS.md's
real-runtime implementation gate for the two fixes; it does not supply any
missing native contract. No profiling or debug build, runtime run, release,
packaging, deployment, or commit is authorized by that exception. Candidate
qualification and runtime acceptance remain separate.

## Contract qualification after authorization to proceed

The following findings extend the two planned fixes rather than establish a
new FPS attribution. Raw checks are retained in
[lighting qualification evidence](../analysis/radare2/output/fnv_location_lighting_qualification_contract_20261006.txt).
The executable identity was reverified against the SHA-256 above. No production
module, configuration field, hook, or shipped binary was changed.

### Fix 1: processed-prefix proof and its boundary

The complete retained assembly of `0x00B70390` establishes the traversal
invariant for an intact, finite, properly linked native list with no external
mutation during the operation:

1. The first outer iteration starts at the head (`0x00B7039B`). It scores that
   current entry, then the head/current comparison at `0x00B703D7` bypasses
   predecessor comparison. The initial processed prefix contains one node.
2. Each iteration saves the current node's original next pointer at
   `0x00B703C0` and retains it through `0x00B703CA`. The next outer iteration
   uses that saved pointer at `0x00B703B2`; it does not advance through the
   current node's newly assigned next link after a move.
3. Predecessor traversal starts at the head and stops when it reaches the
   current node. The checks at `0x00B703D7` and `0x00B70462` prevent comparing
   the current node as a predecessor. Every compared node lies in the already
   visited prefix.
4. The only relink removes the current node and inserts it before a compared
   predecessor (`0x00B70412` through `0x00B70458`). It preserves the unvisited
   suffix and its saved first node. Whether the current entry moves or stays,
   the processed prefix gains exactly that entry.

This proves predecessor visit order, not stored-score exclusivity. The native
sorter itself has no intervening call other than the score helper, and its own
relinks write list links/head/tail rather than wrapper `+0x0C`. Nevertheless,
scoring can enter CRT exception machinery, and concurrent access to the shared
wrappers has not been excluded. The proof does not exclude either source of
external mutation.
Complete shared-field reader/writer and thread ownership coverage is still
required before replacing predecessor calls with loads.

The helper's result is rounded through a single-precision stack store at
`0x00B9DC9B`, reloaded at `0x00B9DC9F`, and stored into wrapper `+0x0C` at
`0x00B9DCA3`. Consequently the cached field and native returned score have the
same single-precision source value when no intervening writer changes it.
That closes the stored-value precision question under those conditions; it
does not prove the equivalence of removing the helper's other effects.

### Fix 1: square-root calls are not universally side-effect-free

`0x00B9DC83` calls `0x00EC6040`. This wrapper stores the x87 input as a double,
classifies it through `0x00ED2808`, then calls `0x00EC605D`. Its native paths
include the following behavior:

| Native location | Proven effect |
|---|---|
| `0x00EC605E` / `0x00EC605F` | Wait for pending x87 work and save the control word |
| `0x00EC6068` through `0x00EC6070` | Compare the saved control word with `0x027F`; a different word invokes `0x00ED2795` |
| `0x00ED2795` | Form and load a temporary control word from the saved precision bits and constant `0x007F` |
| `0x00EC607C` | Execute native `FSQRT` on the admitted nonnegative finite-input path |
| `0x00ED281E` / `0x00ED282B` | Restore the saved control word as needed; the latter also checks precision/inexact state |
| `0x00EC60B2` / `0x00EC60F3` | Route exceptional classifications or domain handling through CRT helpers |
| `0x00ED2737` -> `0x00EE1B04` | Build and process a math exception record, then restore/load the returned value and control state |
| `0x00ED554A` -> `0x00ED5255`, call at `0x00ED5479` | Reach the imported `RaiseException` boundary on the corresponding unmasked-exception path |
| `0x00ED5736` | Write `0x21` for error type 1, or `0x22` for types 2/3, through the address returned by `0x00EC85E3` |

The built-in `0x00EE0A3A` math-handler function is simply `XOR EAX,EAX; RET` in
this executable. That does not eliminate the separate `RaiseException` path,
nor establish ownership of a provider installed in the running process.

For a nonnegative finite square-root input and control word `0x027F`, the
inspected square-root path reaches `FSQRT` and the common return without the
error dispatcher. This is a conditional branch proof. Actual control words,
pending exceptions, native input ranges, later divide behavior, and external
handlers in the owner's workload are unknown. Do not assume this branch covers
every sort or generalize it to the entire scorer being pure.

The plan must either prove its admitted executions preserve relevant math
effects or define a pre-mutation admission/fallback contract that does so.
No such admission policy has been selected. A field load plus the same compare
is therefore still insufficient patch authority, even after the traversal and
score-rounding facts are established.

### Fix 2: addition queues, list mutation, and node retirement

Native receiver provenance distinguishes queued requests from mutations of
the list being scanned:

| Path | Proven receiver/operation |
|---|---|
| `0x00B5C940` | Its append at `0x00B5CA18` uses scene `+0xE4`, selected at `0x00B5CA0A`; this enqueues an addition |
| `0x00B5FD60` -> `0x00B5ECA0` | The ordinary-light consumer searches scene `+0xB4` by underlying NiLight identity; if absent it appends to that general list at `0x00B5ED1E` |
| `0x00B5FD60` -> `0x00B5CD00` | The shadow-light consumer appends to the distinct scene `+0xC0` list |
| `0x00B5EF90` | Chooses `+0xB4` or `+0xC0` from wrapper `+0xEC`; it can remove by identity via `0x00B9FCC0` or by found node via `0x00B5D040` |
| `0x00B5E870` | Can remove from the general list directly at `0x00B5E9AF`, or via `0x00B5D040` at `0x00B5E9F9` when its native ownership condition permits |
| `0x00B5D040` -> `0x00B9EFA0` | Chooses the actual scene list and unlinks a supplied node, including existing membership cleanup |
| `0x00B5D180` | Walks general lights to enqueue removals in `+0xF0`, then clears the separate shadow list at `0x00B5D238`; it is not an unconditional general-list clear |

The helper originally described in comparison material as light
"find/create/associate/insert", `0x00B5C940`, has thirteen verified direct
call sites. They are addition-queue producers, not thirteen newly proven
immediate general-list writers. `0x00B5ECA0` and `0x00B5CD00` have the
identified direct calls from the drain; indirect writer coverage remains open.

Removal ultimately reaches `0x00E6E830`, including through the native head and
tail helpers `0x00B9E7C0` / `0x00B9E850`. It decrements the payload reference,
clears node `+0x08`, clears the previous link, and links the node into the
free-node pool headed by `0x011C5F58` (`0x00E6E867` through `0x00E6E87E`).
This proves that a removed node's links/payload are repurposed. Holding a light
payload reference alone does not preserve the enumeration node.

The drain acquires the native owner/count lock at `0x011F9EA0` through
`0x0040FBF0` at `0x00B5FD90`. Queue producers use the same owner/count state.
The drain also acquires `0x011F9EC0` before its object-update queues. The lock
primitive has an existing-owner recursion branch and a compare/exchange
acquisition loop; its busy path yields through `0x0040FCA0`.

Scene switching through `0x00B5DDF0` takes both locks, clears pending queues,
releases them, schedules removal through `0x00B5D180`, and publishes scene
`+0x1E0` at `0x00B5E06E`. Those locks do not by themselves establish protection
of either proposed cursor. The scans' inspected bodies contain no call to
`0x0040FBF0`, and the direct render-maintenance removal path does not establish
the same drain-lock contract. Whether a caller owns a suitable lock or a frame
barrier across each entire scan is unresolved. A new lock is not planned.

### Fix 2: distinct lookup widths and bridge liveness

The aligned candidate-advance windows close a width distinction that matters
for any sequential replacement:

- The first shadow scan increments EDI at `0x00B9D3C4` and uses
  `MOVZX EAX,DI` at `0x00B9D3DD`. Its next lookup index is the low sixteen bits.
- The camera scan increments its full stored counter, then uses
  `MOVZX EDX,AX` at `0x00B5C03B`. It checks that narrowed index against scene
  `+0xBC` before walking from `+0xB4`.
- The second shadow scan increments EBX and pushes EBX unchanged at
  `0x00B9D8B2` / `0x00B9D8B3`. It has no corresponding sixteen-bit narrowing.

Thus, if a first-scan/camera iteration reaches a narrowed index of zero after
wrap, the native lookup starts again at the head. A cursor that always advances
would change that behavior. The accepted caps do not prove wrap unreachable:
rejected entries still advance those candidate indices. This is a compatibility
contract, not an observation that such a list occurs in the owner's game.

The camera loop reuses EBX and EBP for candidate/vector values and EDI for its
output scratch cursor. Its wrapper local feeds subsequent arithmetic, and its
index local remains live through the increment/narrow sequence. The shadow
loop likewise keeps counters and the nonnull-property iterator state live.
These facts rule out treating those values as an already proven free cursor
slot. The continuation below identifies conditional storage in the shadow
iterator local and two camera temporaries with disjoint native live intervals.
Those storage/window proofs do not qualify a compiled bridge or exclude native
node retirement during a scan.

## Continued static closure of the two fix contracts

Raw output for this continuation is retained in
[lighting closure evidence](../analysis/radare2/output/fnv_location_lighting_closure_contract_20261006.txt).
The executable SHA-256 was rechecked and matches the identity above. radare2
remains the primary interface. Supplementary reads of this same PE file record
literal function pointers and exact window bytes; complete objdump decoding of
the two consumers supplements truncated function listings. None of these
checks executes the engine or a proposed replacement.

The new result is a concrete storage and instruction-window design for fix 2,
plus narrower caller, retirement, input, and math contracts. Shared-state
exclusivity and full provider qualification remain material unknowns. These
are not silently replaced with assumptions about engine thread names.

### Indirect caller coverage and another retirement path

Direct references alone miss the actual virtual dispatch of the sort callers.
The retained selector-vtable audit and new reads of the supported PE establish
these table entries:

| Vtable base | Slot | Native target |
|---|---|---|
| `0x010AE0F4` | `+0x7C` | `0x00B67BE0` |
| `0x010B8354` | `+0x7C` | `0x00B67BE0` |
| `0x010B935C` | `+0x7C` | `0x00B67BE0` |
| `0x010B94B4` | `+0x7C` | `0x00B67BE0` |
| `0x010B9934` | `+0x7C` | `0x00BB4740` |
| `0x010BAC1C` | `+0x7C` | `0x00BC3E40` |
| `0x010BCB84` | `+0x7C` | `0x00C058F0` |

`0x00B98E80` loads slot `+0x7C` at `0x00B98FDB` and invokes it at
`0x00B98FE1`. The additional delegate `0x00BC3E40` can call `0x00B67BE0`
at `0x00BC3EC9` after its native flag admission. Its path is therefore already
covered by the latter's sorter call site; it is not a fourth direct call to
`0x00B70390`. This closes those concrete indirect routes, not all computed
function-pointer provenance or thread ownership throughout the engine.

The scene constructor is `0x00B5E0F0`; it assigns vtable `0x010ADCF8`.
That table's `+0xD4` entry contains `0x00B5F9B0`, which calls the immediate
scene-maintenance/removal routine `0x00B5E870` at `0x00B5F9E7`. Thus missing
direct xrefs to `0x00B5F9B0` do not make maintenance exclusively reachable
through the two previously identified direct rendering sites.

`0x00B5E5A0` is the scene destructor, reached from its deleting wrapper
`0x00B5F980`. It compares the indexed scene registration against this object
and clears a matching registration through `0x00B4F2F0` at `0x00B5E5EF`.
After queue and shadow-list cleanup, it selects scene `+0xB4` at
`0x00B5E836` and calls the list-clear helper `0x00E74D40` at `0x00B5E841`.
This is a general-list retirement path in addition to individual removals.
The previously proven free-pool behavior makes retaining a node across this
clear unsafe unless scene destruction is excluded for the entire cursor life.

The supplemental literal-pointer search found no non-code-section absolute
pointer to the sorter or the two scan entries. It did find the table entries
above. A literal-pointer search does not cover computed dispatch, copied
pointers, aliases, or code installed by plugins. It is recorded as bounded
discovery evidence, not an exhaustive caller or writer proof.

### Fix 1: bound ownership and a narrower math domain

All three inspected native sorter sites pass a caller-local sphere snapshot.
The first caller's geometry-bound copy is documented above. The other two
copy four dwords immediately before sorting: `0x00BB4EEC` through
`0x00BB4F0A`, and `0x00C06053` through `0x00C06071`. Each passes the address
of that local copy rather than the source object's bound pointer. The score
helper reads its four sphere fields and contains no store through this bound
pointer. On the native path without an external callback or mutation, later
geometry-bound changes do not alter that already copied sort input.

The primary-scene offsets read by scoring are initialized from
`0x011F426C`, `0x011F4270`, and `0x011F4274`, with the actual scene stores at
`0x00B5E47C`, `0x00B5E487`, and `0x00B5E493`. A decoded operand inventory
records literal `+0x1E4`, `+0x1E8`, and `+0x1EC` uses. It includes unrelated
object types and does not cover adjusted-pointer or copy aliases. Constructor
initialization is proven; global immutability of those scene fields is not.

The original unrestricted math-purity premise can be replaced with a narrower
conditional contract for further qualification:

- The actual native scorer and its inspected CRT math path must be owned.
- The x87 control word must equal `0x027F`, with no pending unmasked exception
  or stack fault, and with the valid native x87 stack state preserved.
- The scene offsets, light world-position components, light radius, and all
  four bound values must be finite and remain identical between each current
  score and its predecessor uses. This also requires stable pointers/lifetime.

Under those conditions, the actual scorer's translated components and deltas
are rounded to floats, then squared and added. Its square-root input is
nonnegative or positive infinity if float rounding overflows. The finite
nonnegative route reaches `FSQRT`; the positive-infinity classification takes
`0x00EC60B9` through `0x00EC60CC` to the common return. With the saved control
word `0x027F`, both common tails return without the error dispatcher, including
the `0x00ED2833` branch to `0x00ED2853`. This narrows the native CRT callback
question for those admitted executions. It does not cover NaN input, a
different control word, a changed math provider, or changed input data.

The final subtraction/division still uses the original x87 instructions.
Finite input screening does not prove a finite score: zero radius or overflow
can produce exceptional results. Preserve native rounding and unordered
comparison; do not substitute zero, clamp the score, change radius admission,
or clear exception flags.

Intel documents cumulative x87 exception flags and compare-defined condition
codes in Volume 1, sections 8.1.3.2-8.1.3.3. With unchanged inputs/control and
no intervening flag clearing, a repeated identical calculation cannot add a
new exception bit after its first execution. The retained `FCOMP` defines
comparison flags. These architectural facts support the conditional argument;
they do not prove shared-input stability or identical saved FPU diagnostic
environment for a replacement. See the
[Intel architecture manual](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-vol-1-manual.pdf).

This is a candidate math-domain contract, not a selected or implemented
admission policy. A finite-value prewalk observes values at one time; it does
not stop another owner from changing a position, radius, scene registration,
or wrapper `+0x0C`. The other native score consumer remains `0x00B5DAC0`.
Complete ownership exclusion is still needed before score reuse can qualify.

### Fix 2: shadow scan storage and boundary ABI

Let `S` be ESP after the shadow routine's `SUB ESP,0xC0` and four saved-register
pushes. During the scan loops, `S` equals entry ESP minus `0xD0`. This definition
uses actual stack adjustments rather than the tool's inconsistent variable
names.

The dword at `S + 0x68` is the existing property iterator location. The native
nonnull-property branches pass its address to `0x00B70600` / `0x00B70700` at
`0x00B9D2A3`, `0x00B9D3C9`, `0x00B9D517`, and `0x00B9D89E`. Those helpers
store only one node pointer through that iterator address. In the null-property
branches, none of these calls executes.

The complete native scan bodies have no other access to that dword in either
enumeration interval. The other passed vector addresses are `S + 0xAC`,
`S + 0x30`, and `S + 0xA0`, with three-float extents. The verified normalizer
`0x004A0C10` writes only its supplied vector's three components; its length
callee `0x00457990` reads those components and passes a scalar onward. These
native aliases do not reach `S + 0x68`.

This establishes invocation-local cursor storage for the native null-property
branch. It does not make the nonnull branch available for reuse. Reset at each
scan's own index-zero call, preserve the nonnull branch unchanged, and stop
owning the slot when that enumeration ends. Saved-register pops at
`0x00B9D901` through `0x00B9D903` change ESP afterward; later similarly named
locals must not be interpreted using the earlier `S`.

| Call to replace conditionally | Exact five native bytes | Resume |
|---|---|---|
| `0x00B9D2B9` | `E8 62 D9 FB FF` | `0x00B9D2BE` |
| `0x00B9D3E1` | `E8 3A D8 FB FF` | `0x00B9D3E6` |
| `0x00B9D529` | `E8 F2 D6 FB FF` | `0x00B9D52E` |
| `0x00B9D8B4` | `E8 67 D3 FB FF` | `0x00B9D8B9` |

Each adapter receives the native ECX scene and one pushed index. At adapter
entry, the return address and index place the iterator at adapter-entry
`ESP + 0x70`; any bridge register saves must adjust that access accordingly.
EAX supplies the wrapper result, `RET 4` removes the original argument, and
native nonvolatile registers and x87 state must be retained. A count-rejected
lookup must return zero before dereferencing a retained node. Preserve the
native next-node look-ahead and the first scan's sixteen-bit head reset.

The two null behaviors differ. The first scan's `TEST EAX,EAX` at
`0x00B9D2BE` exits on zero. The second scan's zero candidate at
`0x00B9D540` skips accumulation and reaches advancement at `0x00B9D89A`.
Its iteration counter still advances at `0x00B9D8B9`, and its bound comes from
the native saved first-pass count at `S + 0x54`. It must retain this behavior
and the full thirty-two-bit candidate index; a common iterator that terminates
both scans on null would change native results.

There is also an owner distinction: the second scan's first receiver comes
from the scene loaded into ESI at `0x00B9D3FA`, while later calls reload the
primary global at `0x00B9D8AC`. A single node slot cannot prove that these
receivers remain the same. Primary-scene replacement must be excluded by the
admitted lifetime contract; stack locality alone does not solve this gap.

### Fix 2: camera cursor storage in dead temporary intervals

Let `C` be ESP in the camera collection loop, after `SUB ESP,0x58` and four
register saves; `C` equals entry ESP minus `0x68`. No permanently unused
local/register is selected. The native live intervals instead allow these
two temporary dwords to exchange cursor ownership:

| Local | Native live interval relevant to the collection loop |
|---|---|
| `C + 0x64` | Initial value last read at `0x00B5BE01`; accepted candidates write vector Z at `0x00B5BEA9`, normalize it, and last read it at `0x00B5BECC` |
| `C + 0x30` | Candidate brightness is first written at `0x00B5BF4F`, multiplied at `0x00B5BFE2`, rewritten at `0x00B5BFE6`, and last loaded at `0x00B5BFEA` |

Initialize the retained node in `C + 0x64` after the initial native index-zero
lookup, only for an admitted scan. Before an accepted candidate overwrites
the vector, transfer the node from `C + 0x64` to `C + 0x30`. After the last
vector-Z read and before the brightness write, transfer it back. The normalizer
receives `C + 0x5C`, so its three-float write span includes the vector slot but
does not touch the temporarily owned cursor at `C + 0x30`.

The APP_CULLED branch at `0x00B5BE63` skips both transfers and goes directly
to advancement. It therefore leaves the retained cursor in `C + 0x64`.
Collection exit is `0x00B5C073`; the later accumulation does not read that
old temporary. The fallback overwrites vector Z at `0x00B5C301` before using
it. No extra restore of a dead native float is required on these native paths.

The initial `MOV [ESP+0x30],ESI` at `0x00B5BE27` executes while the getter
argument is pushed. It addresses `C + 0x2C`, the candidate-index local, rather
than `C + 0x30`. This stack adjustment is essential to the storage proof.

The instruction-aligned candidate windows are:

| Window | Exact six native bytes | Displaced native work | Resume |
|---|---|---|---|
| `0x00B5BE30` | `89 44 24 1C 3B C6` | Store wrapper, compare it with zero in ESI | `0x00B5BE36` |
| `0x00B5BE69` | `8B 44 24 6C DD D8` | Load camera-position argument, pop x87 accumulator | `0x00B5BE6F` |
| `0x00B5BED2` | `D9 5C 24 14 D9 EE` | Store direction dot result, load native zero | `0x00B5BED8` |
| `0x00B5C04A` | `8B 83 B4 00 00 00` | Load general-list head before native indexed walk | `0x00B5C067` after equivalent cursor retrieval |

The first three bridges must replay their complete displaced instructions.
Cursor transfers can use integer moves with exact register preservation; they
must not consume/change the live x87 accumulator, numerical inputs, control
word, or native flags. Temporary register saves below `C` do not authorize
changing the retained frame layout. The last bridge replaces the head walk:
the existing count comparison at `0x00B5C042` remains, index zero after narrowing
must reload the head, and other admitted successive indices advance once.
At `0x00B5C067`, ECX must be the selected payload, EAX its next-node pointer,
and EDX zero as after the native walk. The following native payload test and
loop/cap logic remain in place, including the look-ahead after a capped entry.

No incoming edge to an interior displaced instruction appears in the analyzed
xrefs, and the complete decoded native consumer shows linear entry to these
windows. That validates the inspected native control-flow windows. It does
not admit arbitrary foreign branches or prove a generated adapter's ABI.
The camera cursor design is conditional on the original accessor/body and
the stable-list contract, exactly as the shadow design is.

### Thread ordering: the semaphore release is not a completion barrier

The continuation verifies all three routes from `0x008706B0`: calls to
`0x008707C0`, `0x00870A00`, and `0x00870BD0`. Their shadow preparation calls
are respectively `0x00870851`, `0x00870A74`, and `0x00870C3C`. Native scene
maintenance is also virtual, as described above. These are concrete caller
routes, not a declaration that every engine lighting consumer runs exclusively
on one thread.

The following synchronization distinction is now closed by actual imports and
instructions:

| Native operation | Actual effect |
|---|---|
| Main call `0x0086EC78`, argument 1 to `0x008C80E0` | Sets byte `0x011DFA18`; does not wait or release at this mode |
| `0x008C80E0(0)` when the byte is set | Clears it and calls `0x008C80C0` |
| `0x008C80C0` -> `0x00442550`, object `0x011DFAFC` | Calls imported `ReleaseSemaphore` at `0x00442562`, then increments bookkeeping through `0x0040B460` |
| `0x008C80D0` -> `0x008C80B0` -> `0x004424E0` | Calls imported `WaitForSingleObject` with infinite timeout at `0x004424F0`, then decrements bookkeeping |

The worker wait occurs at `0x008C7D18` in `0x008C7BD0` and at
`0x008C7EFF` in `0x008C7DA0`. These bodies perform earlier actor/process
work before that wait, including `0x0096C7C0` and other actor update calls.
Thus the wait cannot by itself exclude those earlier operations during the
render interval. Conversely, this does not prove those operations mutate the
specific scene nodes or score inputs being used by a renderer.

In `0x00873200`, the conditional release at `0x008743BC` follows both
camera calls (`0x00874277` / `0x0087432D`), but precedes later native work.
The third render route calls shadow preparation before its conditional release
at `0x0087089D`. This orders release sites; it does not turn them into a
main-thread wait for all actor work. The separate phase wait `0x008C7A70`
really does invoke `WaitForSingleObject`. Its inspected main-side wrapper
`0x00713C70` waits for worker 0, phase 1, under its own conditions; that is not
proof of completion of all later phases or of a scene-wide mutation barrier.

The existing global actor lock `0x011F11A0` is acquired/released in worker
and main paths, but the inspected main frame releases it before lighting and
rendering. The small `0x0040FBE0` calls in render preparation are plain return
stubs; they do not acquire it. Do not add a new lock, move a phase, or change
worker topology on the basis of this research.

The pre-implementation trace distinguishes worker callbacks from main-thread
barriers. The installer `0x008C7290` selects `0x008C7BD0` for its lower
processor-setting branch, or `0x008C7DA0` and `0x008C7F50` for the higher
branch. Its callback registrations are at `0x008C7364`, `0x008C7316`, and
`0x008C733C`. The waits at `0x008C7F6E`, `0x008C7FB4`, `0x008C8029`,
`0x008C8069`, `0x008C8093`, and `0x008C80A3` belong to the second worker's
body. They are cross-worker ordering, not additional main-render barriers.
The automatic NULL xref from `0x008C7D13` to `0x008C7F50` is rejected;
the actual call targets `0x008C7D80`.

`0x008C7D80` writes the supplied phase to manager `+0x0C + 4 * worker_index`
at `0x008C7D90`, then returns. It does not signal an event or wait. The
full-worker call at `0x008C7D13` stores index 1 / phase 6 immediately before
the semaphore wait. A phase counter is therefore distinct from the event
wait helper; its value alone does not establish the complete lifetime/input
exclusion required by either fix. In both worker-0 bodies, phase 1 is signaled
before the later actor-processing calls. Main wrapper `0x00713C70` waiting for
that phase is not proof that those later calls have completed.

Additional drain callers `0x00453DC0`, `0x0093C200`, and `0x00878250` were
traced. Their shared entry helper `0x00871DC0` can itself call rendering at
`0x008721A4`; it is not an established completion barrier. The cleanup wrapper
`0x008782B0` is called by the main frame at `0x0086E758`. These observations
expand call coverage but do not exhaustively prove the thread/alias ownership
of all drain, scene-switch, destructor, light-transform, and radius writers.

The array scorer's direct caller coverage remains exactly two sites in
`0x00B5FD60`, at `0x00B5FF3F` and `0x00B5FF9F`. That drain has the four
inspected direct callers listed earlier. The continued upstream search adds
seven direct calls to alternate drain consumer `0x0093C200`, including its
calls from `0x0094DBE0` and `0x0093DB60`. Those bodies contain additional
conditional engine operations; their source-level receiver types and complete
thread provenance are not established. This does not close score-field writer
exclusivity. New native output is appended to the lighting closure evidence
as entries 108-122, with interior-address probes explicitly rejected.

### Installation boundary and provider limits

The actual executable entry `0x00FDE590` reaches CRT startup through
`0x00ECC4DB` and `0x00ECC35D`. The first `GetStartupInfoA` call is
`0x00ECC372`, through IAT slot `0x00FDF190`; initializer-array processing
at `0x00ECCD4A` / `0x00ECCD6B` and game entry `0x0086A850` at `0x00ECC46B`
follow it. Together with Syringe's existing
[startup barrier](../syringe/src/startup_barrier.rs), this establishes the
normal executable ordering for inert bridge preparation before game startup.
It does not establish startup compatibility of a newly compiled DLL footprint
or authorize patching from the asynchronous fallback worker.

The existing core
[performance lifecycle router](../psycho-engine-fixes/src/mods/perf/mod.rs)
and radio implementation demonstrate preparation at the pre-CRT boundary and
one-time DeferredInit capability publication with no code writes at that event.
The direct-call hook captures the target currently encoded by all five bytes;
its activation/restoration checks ownership. Owned patches and transactions
restore only owned changes. These source contracts support a prospective
installation mechanism; they do not prove the proposed native capability.

The three sorter CALL windows and four shadow CALL windows are complete
five-byte instructions. The four camera windows are complete six-byte
instructions/sequences. Admission still needs every contract-bearing body,
callee, branch, and owned bridge to match the qualified native operation.
A prologue, CALL opcode, executable-address check, or successful transaction
is insufficient. Captured foreign providers must execute unchanged.

A DeferredInit check also says nothing about later provider replacement.
The admission mechanism must recheck applicable owned capability at entry or
have a separately proven immutable-provider lifetime. It must not allocate or
lock in the hot path. Neither current process providers nor their later writes
are facts contained in the on-disk executable; no module classification or
third-party patch is permitted to fill this gap. Full provider predicates and
compiled bridge behavior remain unqualified.

### Native transform ownership continuation

The owner's approval removes the runtime-baseline implementation gate. The
following findings continue the native correctness work under that approval.
They are retained as entries 123-186 of the
[lighting closure evidence](../analysis/radare2/output/fnv_location_lighting_closure_contract_20261006.txt).
The same executable identity was checked for the supplementary virtual-table
reads. No replacement code or runtime measurement is represented by this
evidence.

**The inspected world-update branch is serial.** `0x00C50610` initializes
its tasklet-selection local at `[EBP - 0x11]` to zero at `0x00C5064C`.
The inspected body does not change that local. Its branch at `0x00C5065D`
therefore reaches the serial path at `0x00C50737`. In its child loop it calls
child virtual slot `+0xA4` at `0x00C5080F`, with the native update-data argument
and flags zero. The exit at `0x00C5081C` bypasses the tasklet cleanup route;
the parent operation at `0x00C5090E` and return at `0x00C5091E` complete the
inspected function. Its two previously verified calls from `0x0086FC60` are
`0x0086FD4A` and `0x0086FD5C`.

This closes the scheduling choice inside this particular native function.
It does not show that every world transform or light update uses this entry,
that actor workers are idle, or that a shared score is exclusively owned.

**The actual light-position writer is identified.** The point-light factory
at `0x00A7D6E0` assigns virtual table `0x0109DD0C` at `0x00A7D703`. Its
verified slots include:

| Slot | Target | Relevant native behavior |
|---|---|---|
| `+0xA4` | `0x00A59F90` | Conditional controller/property dispatch through `0x004EFF50`, then virtual `+0xB8` and `+0xBC` |
| `+0xA8`, `+0xAC` | `0x00A59FD0` | Controller/property dispatch and native flag tests before those virtual calls |
| `+0xB8` | `0x00A7D7A0` | Calls `0x00A68C60`, then increments this light's `+0xA8` counter |
| `+0xBC` | `0x00A29680` | Return stub in this table |

`0x00A68C60` dispatches through another object's `+0x90` slot when the
light's `+0x1C` field is nonzero. Otherwise it calls `0x00A68BF0`.
Do not describe `+0x1C` as the parent: the fallback actually reads the parent
input at `+0x18`. The reference header distinguishes those fields, and the
decoded native operands are the operative contract.

`0x00A68BF0` writes thirteen dwords beginning at receiver `+0x68`, through
`+0x98`. This span contains the score helper's position reads at `+0x8C`,
`+0x90`, and `+0x94`. With no parent, it copies from receiver `+0x34`.
With the inspected identity flag it copies from parent `+0x68`. Otherwise
it calls `0x0062C250` with parent `+0x68` and receiver `+0x34`, then copies
the returned transform. This is concrete writer provenance, rather than
inferring a write from an update-method name. Other direct callers of this
writer exist; the captured xrefs do not prove that all their receiver objects
are lights or that all their threading contracts are covered.

The generic helper `0x004EFF50` also performs indirect controller/property
dispatch. It is not evidence that every callback is side-effect free. Its
presence prevents claiming input immutability from a short downward-update
body alone. Likewise, empty virtual methods in the point-light table do not
remove the actual inherited transform writes or the separate-object dispatch.

**Two actor transform branches have a real deferral guard.** The inspected
Actor, Character, and Creature tables map slot `+0x348` to `0x00886CB0`.
Its two relevant branches call predicate `0x008C7AA0` at `0x008876F7` and
`0x00887955`. A false result runs `0x00C6C3D0` immediately. A true result
calls `0x0087AB50`, which records the supplied pair in the native queue at
`0x011DF244` when its setting permits. The immediate route reaches
`0x00C6C110`, which can call `0x00A68BF0` at `0x00C6C13D` and recurse
over children at `0x00C6C1A1`. Thus this actor path can reach the concrete
position writer; whether it does so immediately is a native policy decision.

The relevant predicate contract is now more precise:

- `0x008C7AA0` first gates its thread/phase checks on the native processor
  setting being greater than one and `0x00713D90` returning nonzero.
- `0x00713D90` reads byte `0x011DFA19`. The inspected dispatcher
  `0x008C78C0` sets it at `0x008C7947`; the analyzed join routine has a
  clearing store at `0x008C79CD`, after its worker waits. Its inner operation
  `0x008C7490` calls the already verified `WaitForSingleObject` wrapper
  `0x004424E0`. This byte differs from `0x011DFA18`.
- It obtains the current thread ID through `0x0040FC90`, whose actual import
  is `GetCurrentThreadId`, and compares it with the value returned by
  `0x0044EDB0` for global receiver `0x011DEA0C`; that accessor reads `+0x10`.
- On the unequal-thread route, a nonzero `0x011DFA18` immediately sets the
  predicate's deferral result. With that byte clear, the route tests the native
  phase value against six. The equal-thread route has different phase tests
  against eleven and seven. Additional actor-state/thread conditions can
  also force deferral.

Consequently, under the verified processor/active-dispatch conditions, an
unequal-thread invocation of these two guarded branches during the flagged
render interval does not take their immediate transform recursion. This
narrows a real concurrency concern. It is not a scene-wide completion barrier:
it covers the inspected guarded branches, not every actor callback, unguarded
writer, queue drain, scene transition, IO task, or foreign provider. Disabling
the queue through its setting also does not turn a deferred branch into the
immediate path; the operation and setting must be described as observed.

**The actor scene-record call is not a proven light-list mutation.** In
`0x00886CB0`, the call at `0x0088717E` reaches `0x00B65F60` using the
receiver obtained from `0x00B4F5C0`. The complete inspected callee operates
on receiver `+0x140`, `+0x144`, and `+0x148`, and on its own record fields.
That is a distinct span from the general-light list at `+0xB4`/`+0xB8`/
`+0xBC`. Its record `+0x0C` is not established as the light-wrapper score
field. Neither the caller's actor context nor a repeated numeric offset
establishes that identity.

**An additional wait does not close the render ownership gap.** The worker
operation `0x0087A6D0` loads the first pointer from its receiver and calls
`0x0086CDD0`. That delegate passes receiver `+0x14` to the verified wait
wrapper `0x004424E0`. In the full-worker body this occurs at `0x008C7D41`,
after the separate semaphore wait at `0x008C7D18`. In the split bodies its
calls are at `0x008C7EDA` and `0x008C8059`; those bodies have distinct phase
and semaphore ordering. Do not treat these object-specific waits as evidence
that a lighting consumer has joined every worker.

The additional calls to `0x0086CDD0` at `0x0086CC59` / `0x0086CC64` belong
to `0x0086C880`. Its analyzed direct caller `0x0086BF40` invokes that body
and conditionally frees its receiver, a deleting-wrapper contract. These calls
are not newly established per-frame lighting barriers. Likewise, the worker's
pre-phase-one operation `0x0086FD70` calls `0x007027E0`, `0x00702810`, and
`0x00702840`; without their contracts it is not evidence that all light-input
writers completed before the phase-one signal. The retained decompiler output
and decoded wait operand distinguish the concrete operations from those
unresolved receiver/callee semantics.

Immediate ordinary-light removal `0x00B5EF90` has the two analyzed direct
calls from `0x00B5FD60`; render-time maintenance `0x00B5E870` has direct
calls from `0x008707C0`, `0x00873200`, and the virtual maintenance wrapper
`0x00B5F9B0`. The scene destructor still has its deleting-wrapper route.
These facts refine concrete caller coverage but do not exhaust indirect
aliases or exclude node recycling during each optimized scan.

The implementation consequence is specific: do not treat either the serial
world-update body or the actor deferral predicate as complete admission for
cached scores or retained enumeration nodes. Fix 1 still needs ownership of
the shared score and every input until reuse; fix 2 still needs exclusion of
each retiring/mutating owner throughout its exact scan. Those questions do
not require identifying an FPS consumer or collecting profiling data.

### Contract disposition before candidate implementation

| Deliverable | Qualification status |
|---|---|
| Fix 1 predecessor visit order | Proven for the intact native list without external mutation |
| Fix 1 cached/returned score precision | Proven at the helper's final rounding/store boundary |
| Fix 1 shared-field/input exclusivity and math effects | Caller-local bound copies and conditional masked/finite CRT route proven; complete shared-input/score ownership and replacement math effects remain incomplete |
| Fix 1 indirect callers | Concrete shader vtable dispatch and inherited delegate closed; exhaustive computed/thread provenance remains incomplete |
| Fix 2 queued versus immediate mutation | Proven for inspected paths, now including virtual maintenance and destructor clearing; exhaustive alias/writer coverage remains incomplete |
| Fix 2 node retirement | Proven pool recycling and general-list destructor clear; exclusion during each scan remains incomplete |
| Fix 2 width/reset semantics | Proven first/camera sixteen-bit versus second-shadow thirty-two-bit distinction |
| Fix 2 cursor storage and native windows | Conditional shadow slot and camera temporary transfers established; coherent invocation admission and actual relocated/compiled bridges remain unqualified |
| Synchronization | Semaphore release/wait sides, serial world-update branch, and two guarded actor transform-deferral branches proven; complete mutation exclusion remains incomplete |
| Installation and provider lifecycle | Normal pre-CRT ordering and existing ownership mechanisms proven; full capability predicates and later-provider lifetime remain incomplete |
| Real shipped-path behavioral baseline | Not available; owner explicitly waived it as an unreleased candidate implementation gate, not as runtime acceptance |

The remaining native research is specific: trace every alias-capable writer of
wrapper score/light transform/radius and scene-list membership through worker
and transition routes, establish phase ownership across each exact invocation,
and finish capability predicates against every body/callee used by a bridge.
The newly closed actor branches need not be researched again. The concrete
next boundaries are the other callers of `0x00A68BF0`, the alternate drains
through `0x0093C200` and `0x00453DC0`, the primary-scene registration/destructor
routes, and shared-score writers relative to the shader dispatch at
`0x00B98FE1`. The actor deferral guard applies only under its inspected
conditions and cannot be extended across the later semaphore release without
proving that ordering for the particular sorter or scan.
Fix 2 also requires one coherent invocation-admission and native-mode contract
across initial lookup, temporary transfers, and subsequent cursor use.
The inspected semaphore is not the missing exclusion proof. An unchanged
head/count, finite-input prewalk, payload retain, or same-thread label cannot
replace it. Unknown providers must retain their complete operation.

Static analysis can establish executable contracts and conditional work counts.
It cannot establish the owner's actual scene populations, input/control-word
distribution, running plugin providers, elapsed CPU/GPU contribution, or which
consumer dominates the reported slow frames. Population, timing, and dominance
are attribution unknowns, not prerequisites for optimizing a verified
inefficiency. They do not need to be resolved to pursue the two planned fixes
or additional targets. Unknown input/provider conditions must instead remain
covered by a proven admission and unchanged-provider fallback contract.
No performance root-cause attribution or FPS estimate is made, and neither is
an acceptance requirement for the static work-budget argument.

An unresolved material correctness contract prevents implementing its
production intervention. For fix 1, the immediate issue is whether an earlier
score and its inputs remain valid until reuse. For fix 2, it is whether a
retained node remains valid and corresponds to the native indexed result.
These are behavior-preservation questions, independent of FPS attribution.
The owner's explicit exception removes the unchanged real-engine baseline as
an implementation gate for these two unreleased, statically qualified candidates.
It does not relax the native correctness contracts or establish runtime/startup
acceptance. No runtime baseline is invented.

At this stage no production implementation or runtime acceptance was claimed. Document checks
qualify only the saved research. This authorization does not establish that
either mechanism dominates slow frames or that a fix will produce a specified
FPS increase.

## Implemented unreleased candidates

The owner requested implementation after the unresolved contracts above were
reported. This delivery implements both experiments on the Psycho core side.
It does not describe their native runtime behavior as accepted or their
performance as measured. No deployment, packaging, or commit accompanies it.

### Configuration and lifecycle

Both restart-only settings live in `[performance]` and default to `true` at
the owner's subsequent request. Explicit settings, including `false`, take
precedence over defaults. Existing configurations are not migrated or rewritten
by the core; an existing explicit `false` remains disabled until edited.

```toml
light_property_score_reuse = true
scene_light_sequential_scan = true
```

The runtime struct, raw TOML parser, serialization, and shipped configuration
all own these switches. Existing RNG, zlib, post-load, and legacy defaults are
preserved. These defaults control configuration fallback, not engine admission:
the existing capability checks and native/provider fallback still apply to
every enabled candidate. Default-on is the owner's configuration preference,
not runtime acceptance or a release decision. The helper and its
loading/forwarding boundary are unchanged.

The two installers run independently from the established performance setup
path, after the existing post-load preparation. They require
`has_pre_crt_startup_boundary()` and reject the compatibility-worker route.
Complete native signatures are validated before code changes. Captured targets
and immutable replacement expectations are published before activation. Each
candidate has its own `ModificationTransaction`; failure invokes the existing
ownership-aware rollback and leaves that candidate unadmitted. Partial hook
container preparation is process-owned and is never retried during gameplay.
Rollback itself is best-effort under the existing primitive's contract; it
cannot overwrite a later owner or promise recovery from an OS write failure.
Any scan installation error permanently latches native mode after the rollback
attempt, so a retained next/transfer bridge cannot read an uninitialized slot
when its initial bridge was removed or never installed.

The bridges are inert until the existing core DeferredInit notification
publishes their admission state. That event performs no executable writes.
Fixed bridge/signature storage lasts until process exit; no gameplay uninstall
or reinstallation is introduced. The source adds no dependency, WinAPI import
declaration, TLS owner, startup callback, worker, or third-party inspection.
The added statics/configuration/code nevertheless change the pre-Deferred
footprint. The startup document's real load-to-gameplay acceptance remains
unperformed and no startup compatibility acceptance is claimed.

### Implemented score reuse

This describes the original candidate. See the
[updated sorter and benchmark](#ordered-light-lists-and-short-list-dispatch)
for the current implementation, admission and cost.

[light_property_scores.rs](../psycho-engine-fixes/src/mods/perf/light_property_scores.rs)
installs all three planned caller hooks. Its private sorter follows the native
`0x00B70390` control flow. Current entries still call actual `0x00B9DBE0`;
predecessors load the rounded wrapper `+0x0C` through a private
`FLD [ECX+0x0C]; RET 4` adapter. Native comparison, strict movement, relinks,
head/tail handling, and conditional cache-key clearing remain in that sorter.
There is no separate score array or precomputation pass.

Admission checks the captured provider, the complete sorter/scorer/qualified
CRT ranges, and the applicable caller slice with Psycho's owned CALL overlay.
The incoming FXSAVE image must show control word `0x027F`, empty x87 tags, and
no stack-fault/error-summary state. The integer-only prewalk requires finite
bound components, primary-scene offsets, positions, and radii, with a chain
whose count, previous links, terminal next, and tail agree. It performs no
scoring or list writes. Unsupported admission tail-dispatches the exact
captured provider before any optimized mutation. There is no midway fallback
after a relink.

The prewalk follows the native caller's valid mapped-object contract. It is
not a generic invalid-pointer guard and does not query/pin each engine object.
Finite-input and chain checks do not establish exclusivity. An earlier stored
score can be reused correctly only while the input bound, wrapper score,
light position/radius, primary scene, and list remain stable under the native
invocation. Exhaustive writer/reentrancy/lifetime exclusion remains unproved.
Exceptional results produced by admitted arithmetic retain the native current
scorer and comparison route; arbitrary initial NaN/Inf inputs or other control
words use the full provider operation. Matching code does not prove all
diagnostic/math side effects or exclude a provider change during sorting.

### Implemented sequential scans

[scene_light_scan/mod.rs](../psycho-engine-fixes/src/mods/perf/scene_light_scan/mod.rs)
implements the four shadow CALL bridges and four camera patches together.
The first lookup in each null-property shadow pass initializes `S+0x68`, then
executes its captured index-zero getter unchanged. Subsequent admitted lookups
retain the native scene-count check and follow one next link. The first scan's
native narrowed index and the accumulation scan's full-width index remain in
the original consumers; index zero restarts the head, including native wrap.
Nonnull-property iterator paths remain native and own their existing slot.

The camera's initial getter CALL stays native. The `0x00B5BE30` bridge
initializes `C+0x64`, replays the wrapper store/comparison, and resumes at
`0x00B5BE36`. The two transfer bridges move the cursor or zero native-mode
marker through `C+0x30` and back, preserving the proven temporary liveness
intervals. They replay the native argument load/x87 pop and direction store/
zero load at their exact resume addresses. APP_CULLED bypasses both transfers.
The next bridge preserves the existing count gate and returns the native
payload/next-link register outputs at `0x00B5C067`. Native mode executes the
complete original indexed head walk. Filtering, accepted limits, lighting
arithmetic, output order, scratch writes, and downstream counters remain in
the original functions.

A pass receives one mode at its initial bridge: zero for native mode or a
head node for admitted mode. Even an inert native pass initializes/carries
zero, so DeferredInit publication cannot promote an uninitialized in-flight
pass. Readiness is not reevaluated to promote a subsequent lookup. A permanent
process-wide rejection latch suppresses cursor reads/transfers after a
consumer/provider/callee signature mismatch; initial rejection writes no new
data into the rejected frame. The per-advance integer-only checker covers all
54 getter bytes and latches native mode on replacement. Camera fallback replays
its complete inline walk; shadow fallback tail-jumps its captured provider
with the original incoming registers, flags, stack, and floating-point state.

The latch is an admission mechanism, not a node owner or synchronization
barrier. Concurrent code mutation, arbitrary changed control flow entering a
bridge without its native initial path, node retirement, and primary-scene
replacement during a pass remain unresolved. No new retain or lock attempts
to conceal them. Cursor storage is invocation-local, but that alone does not
prove that its pointee or scene remains valid.

### Exact capability ranges and bridge ABI

Immutable bytes in
[lighting_signatures](../psycho-engine-fixes/src/mods/perf/lighting_signatures/)
were extracted from the verified executable above. Runtime expectations
overlay only the candidate's owned CALL/JMP windows; an arbitrary current body
is never learned as a native contract. The local
[native code checks](../psycho-engine-fixes/src/mods/perf/native/mod.rs)
validates mappings at preparation and uses integer volatile byte/DWORD
comparisons without hot allocation, locks, WinAPI queries, or diagnostics.
These are exact code checks, not module/version detection.

| Candidate | Exact range, end exclusive | Contract checked |
|---|---|---|
| Scores | `0x00B70390..0x00B70490` | Complete native sorter |
| Scores | `0x00B9DBE0..0x00B9DCAD` | Current score, final rounding and wrapper store |
| Scores | `0x00EC6040..0x00EC6054`, `0x00EC605D..0x00EC60FA` | Native sqrt entry/body |
| Scores | `0x00ED2808..0x00ED281E`, `0x00ED281E..0x00ED2855` | Classifier and admitted control/return route |
| Scores | `0x00B681CF..0x00B68243` | First caller's native gates and local-bound argument dispatch |
| Scores | `0x00BB4EDA..0x00BB4F13`, `0x00C0603D..0x00C0607A` | Other caller gates, bound copies and dispatch |
| Scans | `0x00B9D150..0x00B9DADF`, `0x00B5BCA0..0x00B5C357` | Complete shadow/camera consumers, frame and transfer paths |
| Scans | `0x00B5AC20..0x00B5AC56` | Complete indexed scene getter |
| Scans | `0x00B70600..0x00B7067D`, `0x00B70700..0x00B70783` | Existing nonnull-property iterators and slot use |
| Scans | `0x004A0C10..0x004A0C86`, `0x00457990..0x004579D5` | Normalizer and vector-length access to native temporaries |
| Scans | `0x004579E0..0x004579F4`, `0x004019B0..0x004019C4` | Fixed scalar-by-value sqrt wrappers, not a pure FSQRT leaf |

Ranges are not an exhaustive immutable-world proof. In particular, the first
sort caller's earlier bound-copy path, upstream dispatch, other arithmetic
callees, external alias writers, and code changes after admission are not
made immutable by these checks. The original native invocation contracts and
remaining concurrency conditions still apply to the experimental paths.

Compiled production bridge inspection established the emitted stack offsets,
`RET 4` cleanup, saved nonvolatile registers, and exact resume instructions.
The native and compiled sorter instruction streams have identical non-call
operations and branch destinations by instruction ordinal. The only two CALL
differences are the retained native current scorer through its immutable
pointer and the compiled predecessor load adapter; their targets were checked
in the actual compiled image.
Admission bridges preserve flags/all GPRs and the complete x87/SSE state via
a 16-aligned 512-byte FXSAVE/FXRSTOR image before tail dispatch or replay.
Per-candidate advances/transfers execute integer bookkeeping and the displaced
native x87 instructions, without a Rust dispatch or FPU save on each advance.
The raw
[implementation evidence](../analysis/radare2/output/fnv_location_lighting_candidate_implementation_20261007.txt)
retains the new primary MCP wrapper output, bounded native supplements,
signature bytes, and compiled production ABI evidence. This is instruction
qualification; it is not an executed native behavioral test.

### Conditional work budget and qualification boundary

| Work | Native mechanism | Implemented candidate, under stable native invocation |
|---|---|---|
| Property score calls | Ordered case `k*(k+1)/2` | `k` native current calls, cached predecessor loads |
| Property comparisons/relinks | Insertion comparisons can be quadratic | Same comparisons/relinks; no comparison-complexity improvement |
| Score admission | No candidate guard | One FXSAVE/FXRSTOR, 715 common signature bytes plus 57/61/116 caller bytes, and an O(k) finite/chain prewalk |
| Scene enumeration | Repeated indexed head walks | One initial native lookup; linear cursor advances with native reset/wrap rules |
| Scan admission | No candidate guard | One FXSAVE/FXRSTOR per pass start; 2984 shadow or 2256 camera signature bytes, plus provider/scene checks |
| Scan advances | Head/count plus indexed chain work | Integer bridge saves, one 54-byte getter check, native count gate and bounded next-link/payload reads |
| Camera accepted candidate | Native temporary writes | Two integer cursor/zero-marker transfers plus replayed native operations |

For indices `0..m-1`, the indexed getter/inline walk reads a next link
`m*(m+1)/2` times including native look-ahead reads. An admitted shadow pass
uses its initial native look-ahead and one link per positive successive
lookup. The camera fast path retains a next-link output as well as cursor
advance, so it has up to two link reads per positive successive lookup.
Narrowed-index head restarts begin another native index cycle. Count-rejected
lookups do not dereference a retained node. Signature/admission work and bridge
saves can outweigh removed work on small lists; no threshold or elapsed-time
benefit has been assumed. These budgets do not estimate FPS.

The affected core suite, supported
`i686-pc-windows-gnu` release build, formatting, and diff checks passed.
The compiled native bridges were inspected against the bounded executable
instructions. Native sorter/scan equivalence, nested/concurrent engine
execution, transition/retirement behavior, real provider coexistence,
load-to-gameplay startup, images, and elapsed performance were not run.
No mirrored sorter, mocked native provider, or fabricated scene is presented
as behavioral acceptance. These are implemented default-on experiments with
static qualification and explicit unresolved native conditions; they are not
accepted or released engine fixes.

### Owner-started playtest: activation check

The owner reported a started playtest on 2026-10-07. The observed session's
startup completed at `2026-10-06T22:43:48.731Z` (01:43:48 local time).
Both switches in the deployed `FalloutNV/syringe/psycho_engine_fixes.toml`
were `false`, and the current log contained zero `[LIGHT_SCORES]` and zero
`[SCENE_LIGHTS]` messages. This session does not exercise either candidate.
The bounded
[activation evidence](../.reports/fnv_lighting_candidate_activation_20261007.txt)
preserves the configuration values, session timestamps, and absence of
preparation/admission messages without attributing unrelated log warnings.

Testing these candidates requires explicitly setting the selected switch to
`true` in the deployed configuration before a full restart. A successful
enabled startup must report bridge preparation and DeferredInit admission
under the corresponding subsystem tag. Those messages establish preparation
and admission at that time; the implementation has no per-operation optimized,
fallback, score-call, traversal, or timing counters. The messages therefore
cannot prove actual optimized-path use, subsequent rejection, native output
equivalence, or a performance improvement. No such result is recorded here.

### Owner-started enabled playtest: one admitted candidate

The subsequent session started at `2026-10-06T22:52:12.473Z` with both
deployed settings `true`. Score bridges prepared at `22:52:12.479Z` and scan
bridges at `22:52:12.480Z`. At DeferredInit (`22:52:36.194Z`), score reuse
reported enabled, while sequential scanning reported
`Native contract changed; indexed providers retained`. The core then logged
`[EVENT] Game engine ready`. The observed log continued to `22:58:00.269Z`;
CrashLogger contained only its session header and no captured crash trace.
The raw
[enabled-playtest evidence](../.reports/fnv_lighting_candidate_enabled_playtest_20261007.txt)
preserves these messages and the owner's responsiveness observation.

This distinguishes configured enablement from admitted optimization. Fix 1
passed its DeferredInit capability check, but its per-operation guards can
still dispatch to captured providers. No operation/hit/fallback counters exist
to determine how often optimized sorting executed. Fix 2 installed its inert
bridges but rejected optimization admission; its monotonic rejection latch
retains native/indexed traversal for this session. The warning covers either
an earlier rejection latch or a failed consumer/callee/provider qualification.
It does not identify the failed range, observed bytes, or earlier rejection
point. The log therefore does not prove a particular incompatible provider,
engine change, or bug in the candidate's own expected bytes. The targeted
repository source search found no other direct patch at the guarded addresses;
that search is not exhaustive runtime ownership evidence.

The owner reports that a difference is hard to estimate but the game feels
more responsive. Record this as subjective runtime observation, not measured
latency/FPS or attribution to fix 1. Sequential scanning was not optimized in
this run, so the report cannot validate its reduced-work path. A precise
rejection diagnostic is needed to close that activation failure; the guard
must remain intact rather than be weakened to admit unknown native code.
No production changes, hook changes, or new instrumentation accompanied this
log inspection, and no new startup baseline or release acceptance is declared.

### Sequential-scan rejection follow-up: missing runtime contract evidence

The requested correction starts from the owner's observed admission failure
above. Its exact failing range remains unknown. The subsequent static audit
used the mandatory radare2 MCP against the supported executable and the
deployed Psycho DLL, restricted to the admission functions, integer getter
checker, and native-range data needed to investigate this failure. The raw
[rejection audit](../analysis/radare2/output/fnv_scene_light_scan_rejection_audit_20261007.txt)
preserves the instruction evidence.

The deployed integer getter checker has all fourteen correct comparison
immediates for the complete 54-byte native getter. The deployed nine immutable
range addresses, lengths, and byte arrays equal the verified native extracts.
The compiled admission and initialization paths confirm that rejection may be
latched before DeferredInit. These checks do not expose the installed process's
owned overlay buffers or current engine bytes. They therefore do not prove
which runtime range changed, that Psycho encoded an incorrect overlay, or that
another provider caused the rejection. No such cause is assigned.

Narrow rejection instrumentation now runs only after the existing DeferredInit
admission check rejects scanning. It reports whether the latch was already set,
then compares the current two consumers and seven callees with their existing
exact expectations, including Psycho's own overlays. Each failed range reports
its name, the first mismatched address, and the expected and observed byte.
Unreadable ranges report their read failure. Captured getter mismatches report
the CALL address and captured target. All reports use the established logger
and `[SCENE_LIGHTS]` tag.

This is evidence collection, not a traversal correction or runtime acceptance.
The native assembly bridges, cursor layout, exact signatures, provider chaining,
monotonic rejection policy, configuration, and startup installation order are
unchanged. The report may allocate a bounded read buffer for each known range
on this cold failure path; it adds no work to successful admission or scan
advances. No new global owner, TLS, worker, dependency, or configuration field
is introduced. A later matching snapshot cannot reconstruct a transient earlier
rejection; that case is reported explicitly as unresolved, and traversal stays
native. The instrumentation itself has not been observed in the owner's game.

The affected suite and supported 32-bit release build qualify the diagnostic
change only. At that stage, the exact rejection address/bytes were missing.
The subsequent static comparison below establishes a concrete compatibility
defect without requiring another startup. A rejection snapshot would still
identify the first failed contract in that particular session; it is not
available here. Relaxing or learning unknown code is not authorized by the
generic warning. No new startup baseline, accepted scan behavior, performance
result, or released correction is claimed.

### Static compatibility cause: post-load math replacements

The concrete defect in Psycho's admission policy is requiring three math
routines to remain byte-for-byte vanilla even when the installed optimization
path supplies verified replacements. The mandatory radare2 MCP inspected the
actual installed Stewie DLL, its callback dispatch and write instructions,
the complete replacement leaves, and the supported native executable. The
[math compatibility contract](../analysis/radare2/output/fnv_scene_light_scan_math_compatibility_contract_20261007.txt)
retains the raw instructions, exact payload bytes, source comparison, options,
phase chain, and unresolved runtime conditions. This is a scan-admission cause,
not proof of a fundamental engine-wide FPS cause.

| Guarded native entry | Installed implementation | Write length | Vanilla first byte | Replacement first byte |
|---|---|---|---|---|
| `0x004A0C10` | SSE vector normalizer | 100 bytes | `55` | `66` |
| `0x00457990` | SSE vector magnitude with x87 return | 49 bytes | `55` | `51` |
| `0x004579E0` | `FLD [ESP+4]; FSQRT; RET` | 7 bytes | `55` | `D9` |

Each replacement necessarily fails the current signature at its first byte.
`qualified()` checks all seven shared callees for both shadow and camera
consumers. Consequently either misc math write alone, or the rendering
magnitude write alone, is sufficient to reject both scan paths. DeferredInit
then leaves `READY` false and sets the shared process-lifetime `POISON` latch.
An earlier pass can also latch rejection. Once rejected, both paths continue
using indexed providers for that process.

The actual `nvse.log` records successful loading of Engine Optimizations,
Stewie Tweaks, and NVTF. The inspected Stewie INI selects `[Inlines] bMisc = 1`
and `bRendering = 1`. In the reference source, when custom controller mode is
off, Engine Optimizations module presence enables vanilla inlining; the
installed DLL contains the corresponding module lookup, flag store, option
reads, and branches. The module lookup is evidence of the existing writer's
selection mechanism, not a proposed Psycho compatibility check.

The installed listener is registered at preferred DLL address `0x10073AC0`.
Message type 9, PostPostLoad, resolves through its actual dispatch tables to
`0x10073F44`. The inline-enable branch at `0x10073F87` reaches the misc and
rendering installers after checking that byte `0x006FA89E` is `E8`. Verified
copy instructions write the three payloads above; bounded PE extraction
matched their complete bytes to the reference literals. xNVSE dispatches
PostPostLoad after normal plugin loading. Psycho prepares the native ranges
at the earlier pre-CRT barrier and checks them again at DeferredInit. This
establishes the exact phase relationship that permits preparation to succeed
and later qualification to reject the changed math bodies.

The supported vanilla executable has `E8` at the writer's conflict gate, but
the historical live byte and inline-enable flag were not captured. Loaded
modules and selected options do not prove that this gate ran successfully in
that particular session. The proven result is deterministic incompatibility
with these installed replacements whenever they execute. Which contract
rejected first in the owner's recorded session remains unknown; another
changed consumer or provider is not excluded by this audit.

The complete leaf instructions also close the relevant cursor-overwrite gap:

- The normalizer reads/writes only the three float components at `ECX+0/4/8`.
  It has no external call, stack write, scene/node access, or x87 traffic.
- Magnitude reads the same three components. It reserves one private word
  below entry `ESP`, writes the SSE result there, loads it into `ST0`, restores
  `ESP`, and returns. It does not write the caller's frame or vector.
- The scalar wrapper reads only its by-value argument at `ESP+4`, returns its
  square root in `ST0`, and performs no memory write or external call.

These leaves do not reach the shadow or camera cursor slots established in
the existing closure evidence. Their numerical behavior is not asserted to
equal vanilla: SSE arithmetic, rounding and square-root exception paths can
differ. A scan correction must keep calling the installed math bodies and
preserve their existing results.

The bounded correction is capability-based admission of vanilla or each exact
verified math implementation. Alternatives must be supported both during
initial preparation and subsequent qualification. A full-range alternative
must include the unchanged native tail beyond the copied leaf; arbitrary
unverified tail bytes must not be admitted. Consumer windows, getter,
property iterators, captured providers, cursor ownership, and monotonic
rejection remain enforced. Existing score reuse guards different math entry
points, so this specific scan incompatibility does not imply that score reuse
also rejected.

No module/version identification, learned signatures, wildcard admission,
other-mod patch, loader reordering, arithmetic replacement, or rejection reset
is needed or justified. Hot qualification must retain its existing allocation,
lock, and logging constraints. This research does not resolve scene/node
retirement or thread exclusion, execute a corrected scan, or establish an FPS
gain. No production code changed in this research pass.

### Implemented correction: exact math alternatives

Sequential-scan preparation and qualification now accept vanilla or the three
complete verified math replacements described above. `NativeRange` owns one
optional immutable alternative in addition to its established native/owned
expectation. Lighting uses it for the normalizer, vector magnitude and scalar wrapper.
The alternative files retain all native bytes beyond the installed leaf:
18 bytes for the normalizer, 20 for magnitude, and 13 for the scalar wrapper.
These bytes remain guarded even though the replacement returns earlier.
The [implementation contract](../analysis/radare2/output/fnv_scene_light_scan_math_admission_implementation_20261007.txt)
records input derivation, executable acceptance evidence, bounded work costs,
startup scope, and compiled qualification instructions.

All three math alternatives retain the full original length. Preparation
bounds each alternative by its original range, prohibits combining an
alternative with an owned overlay, and accepts either complete body. Runtime
qualification retains both immutable choices, so seeing vanilla at the
pre-CRT barrier does not prevent admitting a verified later replacement.
The cold rejection report also accepts either complete supported snapshot.
For an unsupported body with the alternative's entry byte, it reports the
actual differing instruction or tail byte against that alternative.
No arbitrary live code is learned, no module is identified, and no installed
math implementation is rewritten.

The consumer overlays, getter/property contracts, all captured-provider checks,
cursor bridges, native arithmetic, readiness publication and monotonic
rejection latch retain their existing behavior. A previously rejected pass or
process is never promoted by this correction. Scene/node lifetime and exclusion
of concurrent engine/code writers remain the earlier candidate conditions;
accepting known math code does not prove them.

The offline regression executes actual production preparation, volatile
comparison and diagnosis in the supported Wine test process. Its owned code
mapping contains the verified executable bytes or installed leaf plus native
tail; a test-only seam relocates the production contract's address. Both
already-installed preparation and post-preparation replacement admission failed
before the correction and pass afterward for all three bodies. Vanilla
restoration also passes. Mutation of every byte in each accepted complete
input rejects, including all untouched tails. These are memory-admission
results; the test does not model or execute native traversal or math.
The affected core suite and supported 32-bit release build also pass.

The hot checks retain integer volatile reads with no allocation, blocking lock,
logging or FP arithmetic. Since the verified alternatives differ in their first
aligned DWORD, successful admission adds one failed native DWORD read per
installed alternative, at most three additional engine DWORD reads per pass.
The per-advance bridges add no work. Compiled qualification and its sole range
comparator were inspected completely through radare2 and contain no FP register
use or allocation/library calls. These bounds are not an FPS measurement.

The startup delta is private core static layout plus three small immutable byte
arrays and admission code. Bounded inspection found the core imports and TLS
extent/callback identities unchanged from the deployed artifact. Preparation
order, owners, config layout, workers, dependencies and lifecycle callbacks are
retained. Code/static addresses can still move, so this does not establish a
new startup baseline. Offline qualification does not establish native gameplay
equivalence, representative Proton load-to-gameplay acceptance or performance.
The following runtime inspection records the owner's subsequent deployment;
no release, packaging or commit acceptance is declared.

### Runtime inspection after the math admission correction

The 2026-10-07 session begins at `00:47:47.309Z`. Both deployed switches are
true. At inspection, the installed core file equals the corrected workspace
release DLL; this is an on-disk comparison, not a live-process memory read.
Raw core/CrashLogger snapshots and selected world-rendering records are retained
in `.reports/fnv_lighting_math_compatibility_playtest_20261007.txt` and its
`_core.log`/`_crash.log` companions.

Score bridges prepared at `00:47:47.315Z` and scan bridges at
`00:47:47.316Z`. Both features report `Candidate enabled; runtime equivalence
unvalidated` at `00:48:13.215Z`, immediately followed by the engine-ready
marker. Sequential scanning therefore passed both consumer/shared-callee and
captured-provider qualification with no earlier rejection latch at that
boundary. The prior startup rejection is absent in this session. Score reuse
also passed its own code/provider qualification. The log does not identify
which supported math alternative matched.

OMV's same-session world transaction and later reliability reports demonstrate
actual world rendering after DeferredInit. The retained final report at
`00:58:57.951Z` records 54,600 Presents and 48,794 applied world transactions;
its `failures=0` belongs to the OMV world pipeline, not these lighting features.
The core snapshot continues to `00:59:02.350Z`. CrashLogger contains its
startup header only, with no recorded exception stack. These observations
show admission followed by world rendering, not visual equivalence or a
performance comparison.

Per-operation usage remains unobserved. Score selection may silently forward
to the captured provider for unsupported code, x87 state or input/list data.
Scan passes may silently latch native traversal after a later contract change,
and null/empty or property-owned paths retain their existing native behavior.
Neither feature logs optimization hits, fallback counts, visited light counts,
score-call counts or CPU time. Consequently successful admission cannot prove
that every eligible operation used an optimized path or quantify its benefit.

The snapshot also contains a heartbeat warning at `00:57:47.905Z`: age
33,651 ms, `loading=true`, with AI/Havok start/join counters balanced and
neither reported active. A later focus-regain message and further world
Presents are recorded. The warning has no fault stack or lighting-path marker;
its cause and any relation to these changes remain unknown. This single run
does not establish unrestricted traversal correctness, repeated startup safety
or an FPS improvement. No production change accompanied the log inspection.

## Fairfax Ruins: remaining CPU candidates

This follow-up responds to the owner's report of approximately 80-100 FPS
falling to 30 FPS at Fairfax Ruins. Those rates correspond to approximately
10-12.5 ms and 33.3 ms per frame: the reported difference is approximately
20.8-23.3 ms. This conversion describes the observation; it does not assign
that time to CPU work, GPU work, a particular native function, or Psycho.

The executable identity was reverified before reusing addresses. New native
instructions and the limited PE pointer checks are preserved in
[Fairfax candidate evidence](../analysis/radare2/output/fnv_fairfax_performance_candidates_contract_20261007.txt).
No production source, configuration, hook, or installed binary changed in
this research pass. The current core log records both existing lighting
candidates enabled. Those lifecycle messages do not count optimized operations
or identify which path consumed a Fairfax frame.

### Candidate ranking and what the report does not establish

The following ranking is by intervention scope and proven redundant work,
not measured contribution to Fairfax's frame time.

| Candidate | Verified avoidable work | Proposed scope | Status |
|---|---|---|---|
| Property-sort ordered-prefix shortcut | The existing score-reuse candidate still walks every predecessor on ascending or equal-key input | Add one maximum-prefix comparison inside the existing private sorter; retain its ordinary insertion path | Most direct extension of the existing candidate; exact arithmetic and engine ownership qualifications still apply |
| Cached-pass refresh without a separate count walk | An admitted dirty lighting pass counts eligible lights, then enumerates them again to write the array | Optimize only passes whose existing capacity is sufficient for every list node plus the directional slot; retain native growth/overflow paths | Count widths, allocation boundary, predicates, and continuation are closed below; concurrent ownership and final bridge qualification remain open |
| Transparent-pass depth reuse | The native merge-sort comparator recalculates both camera-depth keys at every comparison | Reuse the unchanged merge head's key inside one merge run, with private local state | New mechanism independent of property-light scoring; math-state, bound lifetime, and hook admission need further closure |
| Compound-frustum snapshot allocation removal | Each object reaching the compound branch allocates and frees a plane-mask snapshot, including objects rejected by its test | Keep the exact mask snapshot/restore around native testing and child callbacks, using bounded private invocation storage for admitted capacities | Separate integer-state opportunity; native bracket and allocator boundary verified, structural lifetime and recursion budget remain open |

None of these needs a cross-frame cache, a reduced draw distance, fewer lights,
removed actors, different visibility, or changed shadow quality. None is
established as the source of the full reported loss.

Scene population remains unknown. The place name is not evidence of a large
light list, many alpha passes, a particular actor population, or missing
occlusion data. The partial recovery from turning and recovery after turning
plus moving are owner observations. Whether the loss persists after remaining
stationary is unresolved. No native path or scene object was observed during
either transition. Consequently, this research does not classify the symptom
as a stationary steady-state CPU bottleneck or exclude shader/overdraw cost,
streaming, scripts, physics, or plugin work.

The clarified symptom routes further static investigation to view-dependent
visibility and the work it admits. It does not prove that translation alone
changes FPS: the reported recovery combines translation and rotation. The
compound-frustum path below has a separate per-object allocation cost, while
transparent sorting has camera-dependent arithmetic. Lighting refresh remains
a candidate only under its actual invalidation gates. None is attributed to
Fairfax by this observation.

### Property sorting: remove the ordered-input search

The complete `0x00B70390..0x00B7048D` body was rechecked. It scores the
current node, starts comparison at the head, advances until that node, and
inserts before the first predecessor with a strictly greater score. Ordered
equal scores do not trigger insertion. The first score-reuse implementation
changed predecessor scoring into a load and retained that entire search.

For stable ordinary finite keys, already ascending input of `n` nodes still
requires `n * (n - 1) / 2` predecessor comparisons. Equal-key input has the
same comparison count. These are exact loop budgets, not timings or a claim
that large property lists occur at Fairfax.

There is a smaller opportunity than replacing the whole sort. The processed
prefix is contiguous and sorted after each iteration. The current node's
previous link therefore identifies the last, maximum-key node of that prefix.
This follows from the native insertion/remove operations preserving the
unvisited suffix and from the saved original-next pointer controlling the
outer loop. It is conditional on the intact, stable-key list invariant already
described in [processed-prefix proof](#fix-1-processed-prefix-proof-and-its-boundary).

After the native current-score call, compare that maximum-prefix key with the
current key using the existing x87 comparison convention. If both keys belong
to the qualified ordinary domain and the maximum is less than or equal to the
current key, the native predecessor search cannot find an insertion point.
The node stays where it is; advance through the same saved original-next
pointer. Otherwise execute the existing private insertion search unchanged.
The first node has no predecessor and keeps its original path.

The shortcut must not use the property's overall tail: that tail can still
belong to the unvisited suffix. It must not compare a newly scored light
against an unrelated bound's value. Wrapper `+0x0C` remains shared engine
scratch; this design inherits the current candidate's unresolved exclusion
of external score/input mutation.

For admitted ascending or equal-key input, the new comparison budget is
`n - 1`, plus the existing one score calculation per node and admission walk.
For input requiring insertions, it adds at most one shortcut comparison per
non-first node before the retained insertion work. Worst-case insertion
complexity remains quadratic. This is not a universal `O(n log n)` sort fix.

Implementation must preserve node identity, head/tail, count, fence, dirty
state, the saved traversal successor, stable equal-key order, and conditional
cache-key clearing at `0x00B70480`. A skipped search must not clear the key.
Use a private change to the current sorter rather than modifying the shared
native sorter or capturing a new engine-wide sorting boundary.

An additional comparison is not automatically invisible. Qualify the actual
x87 stack/control/status behavior, including subnormal operands and computed
nonfinite keys; finite source coordinates alone do not prove finite scores.
Unsupported keys must keep the existing operation. The proposed shortcut is
not permission to replace x87 ordering with Rust/SSE total ordering or to
silently widen the existing candidate's arithmetic admission.

### Cached-pass refresh: exact native array contract

The existing dirty refresh in `0x00BB4740` is conditional:

1. Property `+0x38` must match the prepared key and dirty byte `+0x74` must
   be nonzero at `0x00BB4F13..0x00BB4F24`.
2. It visits the cached pass pointer array through property `+0x3C`, array
   storage `+0x04`, and array extent `+0x10`.
3. Pass IDs `0x17F..0x1BA` take the two-walk branch. Other IDs retain their
   separate handling. The reference enum names this range as 3.0 lighting
   variants; its later extension alias also assigns 383 to an unrelated name.
   The binary range is the contract, not that alias.
4. The loop eventually clears dirty at `0x00BB50B1`, checks the key again,
   and either returns the cached array or rebuilds it. Shadow-related branches
   can invalidate the key during refresh; they must remain intact.

The native pass record has these verified fields:

| Offset | Width | Native use |
|---|---|---|
| `+0x00` | Pointer | Geometry identity |
| `+0x04` | `u16` | Pass ID |
| `+0x09` | `u8` | Active staged light count |
| `+0x0A` | `u8` | Allocated pointer capacity |
| `+0x0C` | Pointer | Engine-owned light-pointer array |

Slot zero receives the pointer loaded through the active scene at
`0x00BB4F2A..0x00BB4F40`; ordinary eligible property lights occupy subsequent
slots in iterator order. Do not replace the slot-zero identity with a guessed
sun, another scene root, or a native-light pointer: the array stores the native
wrapper identities selected here.

`0x00B70600` starts and `0x00B70700` advances the property iterator. Both use
thiscall with a stack cursor-pointer argument and `RET 4`. Their complete
native bodies contain integer reads, cursor stores, and branches. They do not
allocate, acquire/release references, dispatch callbacks, or perform floating
point arithmetic. They inspect list nodes, wrapper visibility word `+0x110`,
wrapper native-light pointer `+0xF8`, APP_CULLED at native light `+0x30`, and
wrapper shadow byte `+0xEC`. A null payload terminates according to the native
iterator; it is not permission to skip ahead to a later node.

For `k` eligible ordinary lights, the count walk normally records `k + 1`,
including slot zero. No eligible lights still produces count one. The counter
is BL, so `k = 255` wraps it to zero and takes the native zero-count branch.
Larger populations have the native modulo behavior. An optimization must
neither clamp nor reinterpret those cases.

The stored property node count at `+0x68` is **32 bits**. Its small accessor
`0x00B704B0` returns only AX; that narrowed accessor is unsuitable for a
capacity proof. The full-width read at `0x00B71498`, DWORD insertion increments
in `0x00B58570` and `0x00B713C0`, DWORD marker insertion increments in
`0x00B718B0`, DWORD retirement decrements in `0x00B71600`, and DWORD reset in
`0x00B71300` verify the actual storage width and the inspected maintenance
invariant. Sorting itself does not change this count.

If capacity is insufficient, `0x00BA8C30` frees the old array through the
engine allocator and clears its pointer. `0x00BA8C00` reads a byte argument,
allocates four bytes per entry through `0x00AA3E40`, and publishes `+0x0C`.
The caller updates capacity. Neither the growth path's allocation failure nor
its allocator/provider behavior is redesigned by this candidate.

### Cached-pass refresh: preferred bounded fast path

The narrowest design removes the count walk only when allocation is already
provably unnecessary. At the two-walk branch, let `N` be the full DWORD node
count and `C` the byte capacity. Admit only an intact stable property list
with no active fence, `N <= 254`, a valid existing array, and `C >= N + 1`.
Evaluate `N + 1` after the limit check, without truncating `N` to a byte.

Every eligible light comes from one of those `N` nodes, so `k <= N` and
`1 <= k + 1 <= N + 1 <= C <= 255`; no native growth call can be required.
Start and advance the **actual native iterators** once, write slot zero and eligible identities
in their original order, and publish the resulting byte count. Leave capacity
unchanged and resume the ordinary pass-loop continuation at `0x00BB5093`.
Do not add a selection cap: the admitted population is fully enumerated, and
all other states execute the complete native branch.

The bridge needs to retain property ESI, pass EDI, the outer pass index EBP,
its stack-local copy, the slot-zero local, and any downstream-live caller
locals. The native branch uses a temporary cursor and count local at
`S + 0x1C` and `S + 0x64` after its full prologue. Establish those positions
from the caller's actual stack/register instructions, not radare2's inferred
argument labels. Resume without changing x87 state. The existing three sort
CALL overlays fall before this proposed refresh window; their published
ownership must be respected by any code admission.

This version needs no heap allocation, persistent cache, per-thread table,
additional references, or temporary pointer array. It halves eligible-list
enumerations for an admitted pass, while retaining its output writes and
native iterator calls. Its benefit depends on actual dirty-pass frequency,
list size, and retained capacity. The upper-bound capacity gate can reject
passes that have many filtered nodes; no current evidence establishes its hit
rate at Fairfax.

A broader gather-once design could preserve the count walk while recording
eligible pointers into bounded local storage, then reuse them when actual
capacity is sufficient. That would need up to 254 pointer slots and additional
stack stores. Retain native allocation followed by fresh enumeration when
growth occurs: reuse across allocator calls would introduce an unproved input
stability contract. Cross-pass or cross-frame snapshots extend lifetime still
further. These broader variants are not the preferred first implementation.

The narrowed design closes count width, eligibility predicates, overflow
exclusion, array ownership, no-growth admission, and the native continuation.
It does not prove every list/count writer, property sharing route, concurrent
mutation exclusion, foreign replacement, or the final compiled bridge. The
array-capacity check cannot pin list nodes or prove metadata consistency.

### Transparent-pass sorting: independent repeated arithmetic

New native caller and comparator evidence establishes this chain:

`0x00B65AE0` or `0x00B65DC0` -> `0x00B63A50` -> `0x00B99A10`
-> two `0x00B99630` sorts using comparator `0x00B98B20`.

The verified calls into `0x00B63A50` are `0x00B65C32` and `0x00B65E1F`.
That routine visits the accumulator's batch renderers at `+0x174`, bounded
by `+0x18C`, passing camera `+0x08` and byte mode `+0x31` to
`0x00B99A10`. The latter publishes camera global `0x011FFE38` and mode byte
`0x011FFE35`, then sorts the two group lists through renderer `+0x70` and
`+0x74`. It uses thiscall, two stack arguments, and `RET 8`.

`0x00B99630` is already a stable bottom-up merge sort. Its run width starts
at one and doubles. At `0x00B996B7` it calls the supplied cdecl comparator
with pointers to the two nodes' payload fields. A positive comparison takes
the right node; a nonpositive comparison takes the left. Equal keys therefore
keep their native order. It preserves node identities and rebuilds links,
head, and tail. Replacing this with merge sort again is not an optimization.

The payload is a render-pass record: its first pointer leads to geometry,
whose `+0x20` leads to the world bound. This is verified by comparator reads,
the pass record layout, list insertion through `0x00B9ABC0`/`0x00B99840`, and
subsequent draw dispatch through `0x00B99990`. Treating the payload itself as
geometry would read the wrong fields.

The comparator has no calls or non-stack stores. On every comparison it
reloads camera matrix components `+0x68`, `+0x74`, and `+0x80`, resolves both
geometry bounds (or native fallback `0x011F4288`), and computes both depths.
The mode branch additionally subtracts each bound radius. Native intermediate
stores round to single precision before comparison; the radius branch has
an additional rounded intermediate. The final x87 `FUCOMP`/`FCOMPP` branches
return zero, positive one, or negative one. Unordered behavior is not a
generic total ordering and must be retained through native fallback.

If a merge run makes `c` comparisons, native arithmetic computes `2c` depth
keys. Between successive comparisons within that run, exactly one selected
head advances. A local key for the unchanged head avoids recomputing that
operand: at most `c + 1` keys are needed for `c >= 1`, provided camera, mode,
bound identity/value, and qualified arithmetic remain unchanged. Reset both
keys at every new merge pair/run and invocation. This offers bounded local
state and avoids a heap-backed map or storing scores in engine objects.
It leaves merge comparisons and `O(n log n)` list work intact.

Computing each record's key once for an entire sort could reduce arithmetic
further to `n` keys, but requires per-node private storage and more lifetime,
allocation, and failure handling. It is a different design, not a property of
the two-head proposal. Small merges with one comparison save no keys, so the
additional branches/copy cost also needs an executable work-budget comparison.

Preserve the native `0x00B63E90` cleanup before each sort. It returns spare
nodes to the global pool and cuts the active tail's next link; skipping that
work changes ownership. Preserve the final draw ordering and cleanup as well.
`0x00B650C0` merges/drains alpha work using `0x00B98C80` and `0x00B9AF60`;
the inspected head-depth selector does not restart a full object-list scan.
It is not a proven additional quadratic loop.

Ordinary pass registration was separately rechecked. `0x00B99A90` prepends
and `0x00B99B00` appends in constant time, with native node acquisition only
when their spare list is empty. The new opportunity is comparator arithmetic,
not changing their insertion order or imposing a new batching scheme.

### Visibility: actual admission and existing optimization overlap

The new native visibility capture verifies this entry chain:

`0x00A59E00` -> culler slot `+0x44` -> native BSCullingProcess
`0x00C4EE90` -> object slot `+0xD4` when admitted.

`0x00A59E00` rejects APP_CULLED first and tail-dispatches the culler. PE
vtable `0x0101E2EC + 0x44` resolves to `0x00C4EE90`. This proves the shipped
dispatch, not the currently installed culler provider. Mode at culler `+0x90`
and object flags `+0x30` select materially different admission routes:

| Native condition | Work performed |
|---|---|
| Mode 1 | Dispatch object `+0xD4` without the ordinary sphere/compound test |
| Mode 2 | Return without that dispatch |
| Object flag `0x1000`, with `0x100000` clear | Dispatch object `+0xD4` directly |
| Ordinary route, no active compound program or mode 3 | Dispatch directly when object flag `0x800` is set or the remaining plane mask is zero; otherwise call `0x00A694E0` |
| Active compound program, without the direct-admission condition | Snapshot masks, run `0x00C491A0`, conditionally dispatch `+0xD4`, restore masks and free the snapshot |

The base sphere test at `0x00A694E0` already saves its active mask, tests only
active planes, removes fully containing planes before child traversal, and
restores the parent's mask afterward. It stops at rejection. A proposal to
invent hierarchical plane-mask reuse would duplicate this existing mechanism.
An admitted large node can expose a child traversal, but the binary does not
establish which nodes or flags Fairfax actually supplies.

Native BSMultiBoundNode visibility is `0x00C46F60`, verified at vtable
`0x010C1D14 + 0xD4`. It checks child population, reads the multibound through
node `+0xAC`, and can use cached shape result at shape `+0x08`. A zero result
calls shape slot `+0x9C` and records visible/rejected result 1/2. Mode 4 forces
the test rather than relying on that stored result. On admission it temporarily
sets the culler's mode from node `+0xB0`, visits non-null children through
`0x00A59E00`, and restores the prior mode. This is not an unconditional
expensive multibound retest for every child or every frame.

The native AABB predicate at `0x00C387F0`, verified at vtable entry
`0x0101E980`, does contain avoidable work. It generates eight corners through
`0x00C39270` and, for each active plane, calls `0x0049DA80` on all selected
corners. Finding a corner whose side is not 2 clears the rejection flag but
does not break that plane's inner loop. For each visited plane it makes eight
side calls, or four in the zero-Z-half-extent branch. With six active planes
and no earlier plane rejection this is 48 or 24 calls, respectively.

Boolean admission could stop that inner loop at its first non-2 result while
preserving corner order and the native side predicate. However, the retained
[Stewie rendering source](<../.research/Stewie Tweaks 10.00 Source/code/Features/Inlines/Rendering.cpp>)
already implements that shortcut and installs a replacement at `0x0101E980`.
It also replaces NiNode and BSMultiBoundNode visibility paths. Therefore this
is an existing optimization overlap, not evidence of a new saving available
in the owner's installed workload. Current replacement bytes/admission and
the omitted x87 status/exception effects would have to be qualified before
adding a Psycho-side equivalent. Do not overwrite that provider or patch the
other mod. Algebraic support-vertex tests also require a separate floating
point proof; geometric equivalence alone does not establish native decisions
near a rounding boundary.

### Compound-frustum culling: remove per-object snapshot allocation

This is a separate candidate from AABB corner testing. The complete native
`0x00C4EE90..0x00C4F06C` body verifies the bracket:

1. `0x00C4F000` calls `0x00C49050` to save compound state.
2. `0x00C4F015` calls `0x00C491A0` on the object.
3. A true result dispatches object slot `+0xD4` at `0x00C4F033`.
4. Both true and false results call `0x00C49100` at `0x00C4F042` before
   returning. Children can recurse inside step 3 before the parent restores.

The save helper uses thiscall with no stack argument and plain `RET`; the
restore helper uses thiscall with one saved-pointer argument and `RET 4`.
The relevant compound-state fields are proven by actual reads/writes:

| Compound offset | Native role in this bracket |
|---|---|
| `+0x08` | Array of frustum records, each `0x64` bytes |
| `+0x10` | DWORD frustum-array capacity used as snapshot allocation slot count |
| `+0x18` | Array of 12-byte compound-program records |
| `+0x24` | DWORD limit used by the save/restore frustum-mask loops |
| `+0x28` | DWORD program-presence/count gate |
| `+0x2C` | Initial compound-program record index |
| `+0x30` | Base frustum record |
| `+0x90` | Base record's active plane mask (`+0x30 + 0x60`) |
| `+0xA0` | Byte controlling the preliminary base-frustum test |

`0x00C49050` obtains the thread's ScrapHeap through `0x00AA42E0`, then
allocates `4 * compound[+0x10]` bytes with alignment argument loaded from
`0x010A2720` (value 4) through `0x00AA54A0`. Snapshot word zero receives
compound `+0x90`. Starting at snapshot index 1, it copies frustum
`(index - 1) * 0x64 + 0x60` while the signed index is less than both
`compound[+0x24] + 1` and `compound[+0x10]`. Preserve the signed comparisons
and arithmetic exclusions; these fields must not be silently narrowed.

The capacity provenance is also verified. Constructor `0x00C47660` passes
`(4, 1)` to `0x00C4A070` with receiver `compound + 0x04` at
`0x00C47727`. That helper stores the requested capacity at array `+0x0C`,
which is compound `+0x10`, and uses the real array allocator slot `+0x04`.
The latter resolves to `0x00C4A860` and allocates `0x64` bytes per frustum.
Thus the native initial capacity is **four**, not 1024. A type label containing
1024 is not a capacity bound. The resize helper supports later larger
capacities; neither the constructor nor that label proves Fairfax's capacity.

`0x00C49100` reverses those writes and then obtains the ScrapHeap again,
freeing the saved allocation through `0x00AA5610`. The snapshot pointer is
only a local in the inspected caller; it is not passed to the predicate or
child visibility callback. The masks, rather than snapshot identity, are the
state those consumers inspect.

The predicate is not a read-only visibility query. It copies the object's
16-byte bound into local storage, optionally tests the base frustum, and
walks the compound program through its true/false successor indices. Opcodes
7 and 8 call `0x00C4A6E0` and `0x00C4A790` on selected frustum records;
terminal opcodes 2/3 return their native result. The two plane helpers clear
active-mask bits at frustum `+0x60` when a sphere is fully contained. This
state is inherited by child callbacks and must be restored even on rejection.

For `G` calls reaching this branch, the caller invokes `G` snapshot allocations
and `G` snapshot frees, plus `2G` ScrapHeap accessors. It performs the
save/restore mask walks as well as the actual program and sphere tests. This
is an exact conditional operation count, not a measured `G` or a claim that
Fairfax uses compound-frustum culling. Culler `+0xC0` presence alone is not
enough: the active program and mode/flag gates above must also admit the branch.

The current core log records allocator mode 2 and the committed scrap-heap
replacement. Its source at
[thread identity accessor](../psycho-engine-fixes/src/mods/heap_replacer/scrap_heap/mod.rs)
returns a thread-local inert identity. The native getter's GetCurrentThreadId
and map lookup therefore must not be presented as current Psycho overhead.
The native caller still requests a temporary allocation and free through those
hooked boundaries; no evidence measures their actual cost here. This candidate
does not require changing the allocator or classifying allocator ownership.

There is also directly verified Psycho-side work behind these calls.
[Runtime::alloc/free](../psycho-engine-fixes/src/mods/heap_replacer/scrap_heap/runtime.rs)
can use their thread-local identity/generation cache, but a successful ordinary
allocation still enters `Heap::try_alloc_slow_with_provider`, and a valid free
enters `Heap::free`. Both take the per-identity heap-state mutex in
[heap.rs](../psycho-engine-fixes/src/mods/heap_replacer/scrap_heap/heap.rs).
Thus `G` successful snapshot/free pairs entail `2G` acquisitions of that
mutex, allocation-header/count updates, and free validation/rewind work.
The cold identity-map path is not mandatory on each call. Contention, backing
acquisition, and collector work are conditional and unmeasured; the presence
of a mutex does not prove cross-thread blocking here. Removing the snapshot
allocation removes these paired operations for admitted objects without
weakening allocator locking or lifetime checks.

The proposed intervention is a private implementation of this caller's
snapshot/test/callback/restore bracket. For admitted capacities, snapshot
exactly the same DWORD masks into private invocation-local storage, invoke the
actual native predicate and visibility callback in their existing order, and
restore the masks identically. Retain the ordinary native allocation path
outside a validated local-storage budget. No persistent cache, TLS scratch
slot shared by recursive calls, global buffer, visibility-policy change, or
cross-frame lifetime is required. Each recursive invocation needs its own
snapshot; a single reused buffer would overwrite the parent's saved masks.

The narrow first design can admit exactly the verified native initial capacity
of four slots and reserve 16 mask bytes per invocation. Larger capacities keep
their complete native path. This is a bound derived from the constructor,
not a guessed typical scene size or a proposed limit on visibility coverage.
It avoids a large stack array and unbounded alloca, but does not establish the
admission hit rate or prove the stack budget of the final compiled bridge.

Structural writers that can run during traversal, supported stack headroom,
and admitted recursion cost still require closure. Do not size storage from
only the number of currently copied masks. The native restore rereads the
current limits; an implementation must prove they remain compatible with its
entry snapshot and preserve every native route. Additional capacities should
not be admitted until their own storage/recursion budget is justified.

The direct xrefs currently identify this save/restore pair only at the named
caller, and the culler has the verified vtable dispatch above. That does not
exclude computed helper calls or replacement callbacks. A whole-caller private
implementation must qualify its complete byte/ABI contract and forward unknown
providers. An isolated save-hook returning a stack pointer whose frame has
already returned is invalid; passing private storage to native restore would
incorrectly free it. Both ends must belong to the same admitted bracket.

The current result closes the native allocation reason, exact snapshot fields,
mutation/restoration requirement, immediate recursion boundary, ABI, and
allocator distinction. It does not close structural lifetime, complete provider
coverage, stack-budget admission, exceptional callback exits, or runtime
equivalence. Candidate acceptance would require actual native mask and child
admission equality on both predicate outcomes and nested traversal, with native
fallback for unsupported capacity/providers. Neither lowering mask coverage
nor removing the compound program is an optimization of this contract.

### Bound lifetime, provider compatibility, and implementation readiness

The limited PE scan found the two literal comparator addresses pushed in
`0x00B99A10`, with no additional raw pointer match for the selected sorter
or wrapper. This corroborates the inspected native routes; it does not prove
all computed callers or installed plugin providers. Property `0x00BB4740`
has a real vtable entry at `0x010B9934 + 0x7C`. Automatic xrefs alone omit
that dispatch and cannot establish complete coverage.

World bounds are mutable engine objects. The verified NiTriShape/NiTriStrips
slot `+0xBC` targets `0x00A80710`, which can create a missing bound and
updates it through native helpers using geometry data and world transform.
The setter `0x00A59DC0` can free an old bound and replace geometry `+0x20`.
Those facts rule out treating pointer identity as proof of an immutable depth
key. The existing actor deferral evidence closes only its named branches;
it is not a global render-time bound/lifetime barrier.

For each proposed optimization, remaining requirements are concrete:

| Requirement | Property shortcut | Single-walk pass refresh | Alpha depth reuse | Compound snapshot |
|---|---|---|---|---|
| Native consumer, immediate ABI, fields, and output boundary | Rechecked; existing candidate supplies the private operation | Verified native dirty branch, integer iterators, capacities, and continuation | Verified wrapper, two stable sorts, comparator, payload identity, and draw consumer | Verified save/test/callback/restore bracket, capacity provenance, mask mutation and allocator calls |
| Lifetime/concurrency | Existing wrapper-score and input ownership exclusions remain unresolved | Exclude mutation/recycling and count inconsistency for the admitted operation; array ownership alone is insufficient | Exclude camera/mode overwrites and bound replacement/value changes during a merge run; spare cleanup must finish first | Exclude structural changes/recycling during nested callbacks; each invocation owns its snapshot; qualify stack and callback exits |
| Arithmetic | Qualify the extra comparison and exceptional/subnormal fallback without widening admission | No new floating point operation is needed | Retain each exact x87 rounding site, comparison/tie behavior, stack/control/status contract, and native exceptional route | Preserve native predicate calls and signed mask-loop conditions; snapshot adds no floating point operation |
| Compatibility | Preserve current provider forwarding and owned sorter bridges | Validate complete native refresh/iterator windows and respect existing caller overlays; forward unsupported states | Admit only the proven comparator/merge provider, preserve wrapper globals and cleanup, and forward unknown providers | Qualify the complete caller and paired private save/restore; forward unsupported capacities/providers without passing private storage to native free |
| Behavioral qualification | Native list/order/cache-key equality on the actual path | Actual pointer-array/count/capacity equality, filtered/null cases, and native growth/overflow fallback | Actual node/order/cleanup equality in both groups and both depth modes, including ties and fallback | Actual child admission and parent/child mask restoration equality, including rejection and recursion |

The scoped algorithms can now be described without guessing selection policy
or storage widths. Complete accepted-fix readiness is **not established**.
No new candidate inherits the earlier implementation waiver automatically.
The repository's Psycho behavioral gate still applies to a later production
edit; compilation, a mirrored sorter, source assertions, or a fabricated
engine fixture cannot establish native runtime equivalence. This research
does not request profiling or a debug build.

Continue contract research at the named writer/ownership and arithmetic
boundaries before selecting an implementation. Of the new candidates, the
single-walk no-growth refresh has the smallest new arithmetic and ownership
footprint among the lighting extensions. The property shortcut has the largest
proved asymptotic saving on ordered input but inherits shared-score
restrictions. Alpha depth reuse opens a separate location-scaled path, with a
modest allocation-free design and a larger still-unqualified once-per-record
alternative. Compound snapshot removal is the next focused visibility
candidate: it avoids one allocation/free pair for each admitted four-slot
invocation without changing the predicate, but first needs the named callback
structure-lifetime contract. Actual invocation frequency, Fairfax attribution,
and an FPS improvement remain unknown.

## Durable Psycho optimization implementation plan

The owner requests a Psycho implementation design for every identified
candidate, including the AABB inefficiency that overlaps an existing provider.
The target is reduced work at the actual native boundary with unchanged
lighting, visibility, pass order, ownership, and failure behavior. This is a
research and implementation plan; it makes no production changes and does not
claim that the unclosed contracts below have become proven.

The [complete remaining implementation plan](#implementation-plan-complete-remaining-optimization-set)
below governs the next changes. The two AABB setup replacements and three
compound/portal vertex-setup replacements now have production implementations.
The six additional integer-reduction sites are also implemented as a separate
unreleased candidate. The five deeper designs retain explicit prerequisite
contracts; their earlier algorithm descriptions below remain applicable where
the later plan does not amend them.

Additional focused disassembly is retained in
[durable design evidence](../analysis/radare2/output/fnv_location_durable_optimization_plan_contract_20261007.txt).
The executable SHA-256 was reverified against the identity above. Current
production integration was checked in `perf/mod.rs`, `startup.rs`,
`config.rs`, `light_property_scores.rs`, and `perf/native/mod.rs`.

The [additional static closure](#implementation-contracts-additional-static-closure)
below amends this design with pre-write finite-result admission, exact pass
stack locations, terminal native comparisons and concrete compound callback
mutations. Its revised work budgets and remaining gates govern implementation.
The later [ownership continuation](#ownership-contracts-and-revised-reuse-boundaries)
further revises transparent-key admission and examines a compound alternative
that does not retain private storage through child callbacks. Neither the
original whole-interval cache nor delayed allocation is qualified by default.
The [implementation-entry contracts](#implementation-entry-separate-closed-local-work-from-retained-input-designs)
separate two proven dead AABB initialization loops from the stronger plane
optimization and select the original native frame for its terminal side tests.

### Coverage, cadence, and target budgets

All five candidates remain in scope. Their cadence is conditional: property
sorting and pass refresh require native update/dirty gates, transparent sorts
require their render route, and compound/AABB tests require their visibility
route. No evidence establishes that every candidate executes in every frame.
The optimization must retain those gates rather than introduce a periodic
scan, assume a stationary scene, or infer cadence from the location name.

| Candidate | Planned durable operation | Conditional work target |
|---|---|---|
| Lighting-property sorting | Adaptive allocation-free stable linked-list merge sort, retaining native current-score generation and ordered-input detection | One score per node plus at most one terminal replay; O(n) ordered input and O(n log n) worst-case comparison/link work for qualified stable ordinary keys |
| Dirty cached-pass refresh | One eligible-light snapshot per interval without invalidating calls, reused across the relevant cached passes | One eligibility enumeration per such interval, plus the unavoidable pointer writes for each output pass; native growth/overflow routes retained |
| Transparent-pass sorting | Preserve the stable merge and revalidate the current numeric inputs before reusing each merge-head key | At most c+1 depth calculations for c comparisons with unchanged inputs; changed inputs require recalculation, up to the native 2c arithmetic budget plus guard cost |
| Compound-frustum snapshots | Qualify the four-slot local design, or a packed rejected-object path with accepted objects retaining native heap snapshots | The full local target removes an allocation/free pair; the alternative removes the pair only for qualified rejected objects. Provider recovery order and callback ownership remain material gates |
| AABB/frustum tests | First batch: replace both dead initialization loops while preserving their complete final state. Further research: stronger native-frame extreme-corner loop | Each admitted setup replacement removes 64 executed integer instructions per call with no per-call guard. The stronger path targets at most two native side calls per active plane rather than eight/four |

These are design budgets, conditional on their stated contracts. Small-input
admission cost, extra branches, guard reads, stack footprint, and native
fallback work must be counted as well. The plan provides no FPS estimate.
The compound four-slot path is deliberately bounded; larger native capacities
remain supported through their original operation. Broader allocation-free
coverage needs a separate proven storage design, not a guessed stack limit.

### 1. Lighting properties: remove quadratic comparison work

Extend the operation owned by
[light_property_scores.rs](../psycho-engine-fixes/src/mods/perf/light_property_scores.rs),
keeping its three existing caller bridges and captured providers. Do not add
another hook on the same calls or replace the engine-wide scorer.

The full design replaces insertion search with stable linked-list merging for
the qualified ordinary-key domain. It uses existing nodes and constant local
merge state, not a Vec, an engine-field extension, a global table, or allocation
per property. The ascending/equal-input path leaves links untouched.

The proposed operation has three parts:

1. Validate the entire native operation before relinking. Retain caller-local
   bound ownership, complete native/scorer/math capabilities, native list
   count/link checks, and the existing x87 admission. Close the shared wrapper
   score and light/scene-input exclusion rather than treating those checks as
   a lock. An active fence or another unsupported list state keeps the original
   operation until its precise sorting contract is qualified.
2. Generate each current key through actual `0x00B9DBE0` in original node
   order, with its exact single-precision stores and wrapper `+0x0C` output.
   Determine whether the original list contains a strict inversion. Admit the
   sufficient finite-result domain below before any score write; unsupported
   inputs retain the captured provider. Finite inputs alone are insufficient:
   radius division or overflow can otherwise produce nonfinite results.
3. For ordinary admitted keys, return without relinking if there is no strict
   inversion; otherwise perform a stable bottom-up merge, rebuilding previous
   links, head, and tail using the original nodes. Keep count, fence and dirty
   state unchanged. Clear property `+0x38` exactly when the finite native
   insertion operation would have changed order.

The proposed equivalence condition for cache-key clearing follows from the
verified strict insertion comparison: a stable ordinary-key list needs an
insertion iff its original order contains a strict inversion. It still needs
qualification against the actual native operation. Preserve signed-zero ties
and original equal-key identities; Rust `total_cmp` is unsuitable.

Pre-scoring is not a safe fallback boundary: it writes engine scratch and
changes floating point state before links change. The bounded input domain
below avoids discovering an unsupported computed key after mutation. It still
requires stable inputs and the complete scorer/math contract; a later finite
check cannot replace those prerequisites. Keep the earlier ordered-prefix
shortcut until full-sort admission and ownership are qualified. Never restart
a sort after partially relinking its nodes.

The merge must also qualify native x87 condition/status effects and caller
observability, not merely produce the same pointer order. Checked run-width
growth and exact termination are required for the full DWORD node count.
There is no small-list threshold selected from a guessed workload; select any
hybrid threshold only from executable production-path work costs.

### 2. Cached passes: share enumeration inside the dirty refresh

The stronger target extends the earlier per-pass no-growth shortcut to the
whole cached-pass refresh interval. It belongs in a new core module,
`psycho-engine-fixes/src/mods/perf/lighting_pass_refresh.rs`.

The inspected loop is `0x00BB4F40..0x00BB50AD`, after the existing sort and
after the native slot-zero pointer was obtained. `0x00BB4F40` and
`0x00BB4F44` are two four-byte instructions publishing caller locals; they
are a proposed eight-byte owned detour window, not yet a qualified patch.
The private operation would replay those publications, own the complete pass
loop, and return at `0x00BB50AD`, leaving native dirty clearing and the final
cache-key/rebuild decision in place. Full stack/register liveness and incoming
edge coverage must be proved before selecting that detour.

Use one invocation-local array with space for 254 ordinary wrapper pointers
(1016 bytes). Gather with the actual `0x00B70600`/`0x00B70700` iterators,
preserving filters, order and null termination. Do not use the narrowed AX
count accessor. Encountering a 255th eligible light selects the complete native
modulo-count operation before publication for the current pass; this is a fallback,
not a selection cap. A large total node count with few eligible lights is not
itself a reason to truncate or reject the gather.

For each pass in `0x17F..0x1BA` with a valid existing array and capacity at
least `k+1`, publish slot zero, the gathered `k` pointers in native order and
the exact active count. This removes a separate count walk and avoids repeating
eligibility tests for each already-sized output pass. Output copies remain
necessary; the operation budget is a gather plus the sum of required output
writes, not O(1) refresh.

An insufficient-capacity pass is an explicit snapshot boundary. Discard the
snapshot before its original free/allocation calls, preserve the original
growth behavior and fresh post-allocation enumeration, then gather again for
later passes if a qualified interval resumes. Never carry pointers across an
allocator/provider call on the strength of an earlier metadata check. Forward
unqualified iterators or growth providers through the original operation.

If qualification fails after earlier passes were published, resume the native
operation for the current pass and the remaining loop with the exact caller
state. Do not restart the whole refresh, replay completed passes, or roll back
valid engine arrays. An admission failure before entering the private loop
keeps the complete original loop.

Preserve the `0x1BD..0x1C3` and `0x1C4..0x1C7` branches, their native
iterator/cursor rules, shadow checks and key invalidation. Reuse across another
branch is allowed only after its calls and writes are proven unable to change
snapshot inputs or lifetime. Otherwise end the interval. No snapshot survives
this refresh, an allocation boundary, a different property or a different
frame.

The 1016-byte buffer is derived from the native byte count, not arbitrary
scene capacity. It still needs a supported stack/recursion proof. Until that
larger private loop is qualified, the earlier one-walk no-growth operation is
the narrow implementation path with no pointer buffer. The full design must
close pass-array/list aliasing, writer exclusion and provider admission in
addition to the already-proven iterator predicates.

### 3. Transparent passes: reuse arithmetic within the existing stable merge

Add `psycho-engine-fixes/src/mods/perf/transparent_pass_sort.rs`. The proposed
interventions are the two direct sorter calls at `0x00B99A31` and
`0x00B99A41`, inside the verified two-group wrapper. Capture each predecessor
through the existing callsite-hook abstraction. Retain the wrapper's native
camera/mode publication and original group order. The list receiver and cdecl
comparator argument must reach the captured thiscall/RET-4 provider unchanged
whenever admission fails.

The private operation preserves the native merge run schedule, stable tie
selection, previous/next links, list head/tail and cleanup. Its two local key
slots belong to the current merge pair. Score an operand when its head first
participates; the selected head must obtain a new key when it advances.
Revalidate both operands' current numeric inputs before every reuse, including
the unchanged head. Retain numeric copies rather than a bound pointer to
dereference later. Reset both at the next merge pair and at return. Native `0x00B63E90` spare
cleanup happens at its original boundary before active-node keys are retained.

Implement a small x87 key adapter from the verified comparator, preserving
camera components, bound fallback, addition order, every intermediate f32
rounding site, and both radius modes. The merge still uses the native decision
convention. A pair with unqualified arithmetic must take the exact native
comparator for that pair and discard its local reuse state. Do not restart an
already-mutating sort or impose a total order on NaN/Inf. Prove this mixed
comparison path's state equivalence before accepting it.

The head-key design is the allocation-free implementation target. Computing
each record once for the whole invocation is a possible stronger arithmetic
target, but is not selected now: it requires per-node private storage without
routine allocation, proven storage lifetime and a worthwhile total budget.
Do not overwrite render-pass bytes, geometry fields or pooled-node fields to
obtain that storage. The current proposal never claims n total key evaluations.

The revised [current-input design](#transparent-keys-revalidate-values-at-the-current-comparison)
removes the additional requirement that cached bound pointers remain live
between comparisons. It still requires valid current native operands,
qualified input reads and exact math state at each comparison. A no-callback
comparator and read-only prewalk do not prove those conditions. Whole-invocation
pre-scoring remains dependent on the larger ownership interval.

### 4. Compound frusta: local snapshots with recursive ownership

Add `psycho-engine-fixes/src/mods/perf/compound_frustum_culling.rs`. Target
the culler operation `0x00C4EE90`, whose exact ABI is thiscall, one object
argument, RET 4 and void return. Preserve all ordinary/direct/mode routes.
The existing mask-save/test/virtual-child/restore bracket is the only part
that changes its storage mechanism.

For the verified capacity of four DWORD snapshot slots, give each invocation
its own 16-byte local snapshot. Save exactly the base mask and the masks the
native signed loops visit, call the native predicate, dispatch the same object
callback only on the same result, and restore the same masks. Neither branch
calls a ScrapHeap accessor, allocation or free for this local snapshot. Keep
the original complete operation for larger capacities or unsupported providers.

Reentry creates another stack frame and snapshot; it must not overwrite the
parent's storage. A local pointer must never escape the bracket or reach native
`0x00C49100`, which would free it. This design requires no new TLS, arena,
allocator hook, global mutex or thread-registration mechanism.

The [packed alternative](#compound-storage-separate-the-predicate-from-child-callbacks)
below avoids keeping a larger private frame alive during child dispatch. Its
rejected-object savings are a separate bounded target; provider qualification
must settle allocation ordering before either storage design is selected.

The current constructor proof does not settle all traversal writers. Inventory
the structural writers reached by native virtual visibility callbacks, including
compound replacement and frustum resize/free, and prove stable capacity, limits,
record storage and ownership for the whole bracket. The newly checked outer
entry `0x00C4F070` establishes camera/frustum state and root dispatch but is
not a recursion or worker-lifetime barrier. Review exceptional callback exits
and native unwind behavior before introducing a private restoration guard;
Rust RAII alone does not promise native SEH cleanup.

Qualify the total compiled frame and worst supported recursive use rather than
calling a 16-byte payload proof a complete stack proof. If later evidence
supports larger bounded local snapshots, extend capacity admission with an
explicit budget and native fallback. A persistent growable arena is not the
current plan: its ownership, allocation and startup costs are not closed.

### 5. AABB frusta: own the redundant native tests and qualify stronger selection

Add `psycho-engine-fixes/src/mods/perf/multibound_frustum.rs`. The known
native predicate is thiscall, one plane-buffer argument, byte result in AL,
RET 4, with dispatch entry `0x0101E980`. The companion +0xA0 method is
`0x00C38920`. The initial native-route target is the pair of dead initialization
loops qualified in the implementation-entry contracts below. Use existing
transactional instruction-byte ownership and restoration. The selected
state-preserving baseline checks its frame and patch blocks at startup,
leaves installed dispatch and downstream providers untouched, and has no
per-call admission check.

For the stronger native loop, select the post-generation `0x00C38866`
intervention and retain the original frame and `0x00C388E8` side-call setup.
The earlier whole-predicate pointer-wrapper proposal is not the selected
native-frame mechanism: an enlarged wrapper frame does not retain terminal
FP data addresses. See the existing
[transaction](../libpsycho/src/os/windows/hook/transaction.rs) infrastructure;
the exact new bridge still needs compiled qualification.

The additional Boolean early-exit target evaluates existing generated corners
in native order and stops each plane's inner loop at the first side result other than 2.
It retains the active mask, outer-plane rejection order and zero-Z branch's
selected subset. This is an exact redundant Boolean-work target, subject to
the floating point side-effect contract. A provider that already implements
this behavior keeps its own path; Psycho must not create a slower double layer
and call that an additional optimization.

The stronger target evaluates one extreme existing corner per active plane,
then corner 7 when necessary to retain the native terminal comparison. The
additional closure below supplies a sufficient arithmetic domain and revises
the target to at most two side calls per plane. It must use the actual
generated buffer and call the native `0x0049DA80` side predicate, not
substitute a center/radius formula. New disassembly establishes
that `0x00C39270` scales three basis globals and uses sequential vector
addition/subtraction helpers. `0x0045BB20`, `0x00439E90` and `0x00439EF0`
round their component outputs to f32. A direct `center +/- extent` expression
does not have the proven native arithmetic contract.

For the stronger path, establish which actual eligible corner maximizes each
normal-weighted coordinate and whether one eligible corner contains all three
extrema. Validate that property from the produced buffer or close the native
basis/provider writer contract; do not infer it from a class name. Preserve the
zero-Z subset. If no dominating eligible corner exists, retain the ordinary
corner loop. The mathematical target is that rejection by the maximal corner
is equivalent to rejection by every eligible corner under the exact native
rounded evaluation, not just under real-number geometry.

Before admitting that selection, prove the arithmetic domain, including
cancellation, signed zero, subnormals, nonfinite intermediates, masked/unmasked
exceptions, status flags and comparison condition codes. Finite plane/corner
inputs do not exclude overflow followed by NaN cancellation. Native predicate
purity does not make omitted exception effects irrelevant. Intel specifies
these state and rounding controls in Volume 1, sections 4.8.4 and
8.1.3-8.1.5 of the
[architecture manual](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-vol-1-manual.pdf).
That is a reference for the required proof, not proof that this optimization
already has the necessary domain or provider coverage.

### Core ownership, compatibility, configuration, and acceptance

All production mechanisms belong in `psycho-engine-fixes/src/mods/perf/`.
The helper, Syringe, OMV rendering pipeline, shared allocator and third-party
mods remain outside this change's ownership. No new dependency, cross-DLL ABI,
worker, global scene cache or engine reference-count mutation is needed by the
selected bounded designs.

`perf/mod.rs` exposes focused installation/event routing. `startup.rs` uses
the existing supported core preparation boundary and independent transactions;
DeferredInit publishes readiness through established routing. Every subsystem
retains its captured provider and rolls back only code/vtable bytes it owns.
Prepare complete immutable contract expectations rather than learning current
bytes as the oracle. Check complete code capability at the qualified operation
boundary. Input/state admission follows each design's actual reuse interval;
transparent head keys, for example, require current input checks at each
comparison. Include all guard reads in work budgets, and do not weaken provider
validation merely to reduce their cost.

The AABB initialization-loop baseline is the explicit exception to that
bridge/admission schedule: its full-state-preserving inline replacement needs
only cold signature ownership, with no runtime bridge or readiness publication.

Extend the existing `light_property_score_reuse` operation instead of replacing
its user setting. Retain `scene_light_sequential_scan` and its qualified math
alternatives. New proposed independent settings are
`performance.lighting_pass_refresh`, `performance.transparent_pass_sort`,
`performance.compound_frustum_culling` and
`performance.multibound_plane_tests`. The existing
`performance.multibound_frustum_tests` continues to own the implemented AABB
setup replacements; the stronger plane operation has independent ownership.
Plan new features enabled by default, consistent
with the owner's requested optimization coverage, while preserving user-set
values and missing-value parsing. Final schema integration must follow
[startup safety](nvse_startup_phase_safety.md); a few boolean fields still
change pre-Deferred configuration layout. No new TLS or lazy hot-path owner is
planned. Do not move established startup work to accommodate these features.

Config comments should describe the avoided work and user-visible behavior in
plain language. They must not contain research chronology, test instructions,
restart advice or fixed-value assertions. No test freezes shipped toggle values.

Each implementation has a concrete native behavioral boundary:

| Operation | Required equality and work observation |
|---|---|
| Property sort | Actual native node identities/order, head/tail/count/fence/dirty/cache key, score side effects and qualified math environment; ordered/reverse/equal/exceptional inputs |
| Pass refresh | Actual pass arrays/count/capacity and invalidation/rebuild behavior; empty/filtered/null/overflow/growth cases and interval invalidation; no repeated eligibility walk within a qualified interval |
| Transparent sort | Actual two-group stable order, node links, pass identities, cleanup and both depth modes; native fallback pairs and caller math state; key calculations bounded by merge-head changes |
| Compound culling | Actual child admission and parent/child masks on rejection, acceptance and recursion; original larger-capacity/provider paths; no local-snapshot allocation/free |
| AABB test | Actual native Boolean result and required math state for active masks, boundary/cancellation/degenerate/exceptional inputs; original provider chaining; reduced side-call count in admitted domains |

Use the actual supported native operation as the oracle at these boundaries.
Pure production Rust behavior can have offline tests where it actually executes,
but a mirrored native sort, synthetic engine fixture, source assertion, config
default test or compilation is not native acceptance. No debug build or profiler
is assumed. The present request authorizes research/planning; it does not erase
the current Psycho behavioral gate or extend the earlier two-candidate waiver.
Do not describe an unresolved candidate as an accepted fix.

Before production editing, close each named ownership/math/provider/stack
contract and establish the applicable acceptance authority. The AABB
initialization replacements specified in the first batch below are implemented;
use the later complete plan for the next delivery order. Continue the pass,
sort and compound contracts independently; their
integer-only components do not by themselves establish ownership or callback
safety. This order does not remove any candidate from scope. Run affected
production-path checks and crate tests, the explicit
`i686-pc-windows-gnu` core/helper release build when code changes, formatting,
diff review and the applicable startup qualification. No commit, installation,
packaging or release is authorized by this plan.

## Implementation contracts: additional static closure

This continuation resolves specific mechanism and arithmetic gaps from the
implementation plan. It does not turn unproved engine exclusivity into a
contract. The supporting [gap-closure capture](../analysis/radare2/output/fnv_location_optimization_gap_closure_20261007.txt)
preserves new radare2 instructions and xrefs, bounded executable-data checks,
and the limitations of incomplete or misaligned discovery windows. The
executable identity above was reverified.

### Cached-pass refresh: exact caller frame and continuations

Let S be ESP at `0x00BB4F40`, before any private bridge frame. The native
prologue reserves 0x4C local bytes, saves EBP/ESI/EDI, and saves EBX at
`0x00BB48A2` on the route reaching this refresh. Consequently
S = entry ESP - 0x5C. Instruction bytes, checked with bounded objdump output
after radare2 inspection, establish these locations:

| Location | Actual role |
|---|---|
| S+0x1C | Count/fill iterator cursor |
| S+0x20 | Earlier computed cache key |
| S+0x24 | Native slot-zero wrapper pointer |
| S+0x28 | Outer pass index saved across fill |
| S+0x2C | Cursor for the 0x1BD..0x1C3 branch |
| S+0x30 | Cursor for the 0x1C4..0x1C7 branch |
| S+0x60 | Original geometry argument, restored into EBP at 0x00BB50AD |
| S+0x64, low byte | Temporary count supplied to growth and fill |

The count initialization at `0x00BB4F83` writes ESP+0x68 after PUSH,
therefore S+0x64. The later count publication at `0x00BB4FA2` and growth
read at `0x00BB4FB6` use S+0x64 directly. This closes the apparent
uninitialized growth argument on the empty-iterator route: it was initialized
to one before the first call. The slot-zero read at `0x00BB4FD4` is S+0x24,
and both outer-index restoration and increment publication use S+0x28.
Radare2's overlapping inferred variable names are not the frame contract.

The proposed eight-byte window at `0x00BB4F40` is exactly
`89 44 24 24 89 6C 24 28`. It publishes the slot-zero pointer and index.
The inspected native loop returns to `0x00BB4F51`, not into that window.
A bounded raw relative-branch search found one false candidate at BB4F88:
it lies inside the displacement of the CALL at BB4F87. It is not an incoming
instruction. MCP xrefs found no incoming references to the window's entry,
second instruction or continuation. This closes the inspected direct edges;
it does not prove arbitrary computed or foreign-provider entry coverage.

At `0x00BB50AD`, the native code reloads EBP from S+0x60, clears dirty,
loads the key from S+0x20 and makes the existing cached-return/rebuild choice.
The rebuild path resets BL before its first later BL test. EAX/ECX/EDX are
overwritten by native loads/calls, and the later geometry use derives from the
reloaded EBP. A conservative bridge can preserve the incoming registers,
flags and complete math state, publish the exact affected stack locals, and
leave those native continuation instructions in place. A private ordinary
pass must also publish the count at S+0x64 and preserve the native cursor
outcome; output arrays alone are not the complete write contract.

The iterator bodies have no allocator, callback, reference operation or
floating point instruction. Array allocation is a separate four-bytes-per-
byte-count allocation at `0x00BA8C00`; freeing at `0x00BA8C30` clears
the array pointer. The no-growth interval therefore has no synchronous
allocator/callback invalidation in the inspected ordinary branch. This closes
that local call-chain question. It does not prove concurrent list/eligibility
writer exclusion or allocation/list non-aliasing for every valid owner.

### Property sorting: qualify finite results before the prepass

The earlier proposal discovered nonfinite keys after scoring had already
written wrapper scratch. A usable finite-result domain can instead be checked
before scoring. The following sufficient bounds are derived from the exact
`0x00B9DBE0` arithmetic, not Fairfax populations:

- Every scene offset, light-position component, bound-center component and
  bound radius is finite with absolute value at most 2^30.
- The native light radius is finite, with absolute value between 2^-30 and
  2^30 inclusive. Both signs remain possible; zero takes the native provider.
- The existing control-word/stack admission and complete scorer/CRT provider
  contracts hold, and these inputs remain stable for the operation.

The native stored position is light position plus scene offset. After bound
subtraction, each displacement has magnitude at most 3 * 2^30. Its sum of
squares is below 2^65, its square root is below 2^33, subtraction of the bound
radius stays below 2^34, and radius division stays below 2^64. The margins
remain inside finite f32 range at every actual store. Squared inputs to the
native square-root route are nonnegative; underflow to zero does not create
a negative argument. Thus this domain excludes computed NaN/Inf without a
post-write fallback or a reconstructed scorer. Inputs outside it retain the
captured provider before scratch or links change.

The rechecked `0x00EC6040` wrapper and finite `0x00EC605D` route confirm
that control word 0x027F reaches FSQRT and either common return without the
CRT error dispatcher or exception-flag clearing. Repeated identical score
calculations cannot add a different sticky exception bit under stable inputs
and control. Native comparisons of ordinary finite keys do not justify
replacing the final comparison condition codes with those of a different
merge comparison.

For that final-state problem, the native sorter frame is now explicit. Let T
be ESP after native alignment, 0x1C local bytes and the EBX/ESI/EDI saves:

| Location | Native sorter use |
|---|---|
| T+0x13 | Changed-order byte |
| T+0x14 | Property pointer |
| T+0x18 | Original next-node pointer |
| T+0x1C | Current f32 key |
| T+0x20 | Exact f64 copy of that f32 key for comparison |
| EBP+0x08 | Bound argument |

For stable ordinary keys, the last original node is the last outer iteration.
Its last predecessor comparison is the first sorted-prefix key strictly
greater than its key, if one exists, otherwise the last prefix key. This
identity can be found in the final stable order while excluding that original
last node. A terminal replay can call the actual scorer for that predecessor,
put the current-key f64 temporary in the native frame, and enter the original
`0x00B70403` comparison/tail with ESI equal to EBX and EDI equal to ESI.
A greater result takes the existing equal-node branch instead of relinking;
a non-greater result exits the predecessor loop. T+0x18 is zero, and the
changed byte reflects the earlier inversion result. The native cache clearing
and epilogue then remain responsible for completion.

This is a concrete terminal-state design, not a compiled bridge proof. Empty
and singleton lists need their own native no-comparison tails; the singleton
can return through the original current-key store at `0x00B703D3`.
The work target is N scorer calls plus at most one terminal replay, not exactly
N in every case. Before adopting this continuation, verify the complete
assembled frame, branch targets and admission against the actual operation.
Do not claim equality of all saved diagnostic pointers or stale empty-register
contents merely from equality of keys and scalar status.

Shared wrapper +0x0C ownership remains a separate blocker. This domain proves
a result bound only while its inputs are stable; it does not pin them or stop
another property from using the same wrapper scratch.

### Transparent sorting: close the synchronous interval

The complete `0x00B98B20` comparator has no callback, allocator, control-word
change or exception clearing. Its only discovered direct camera/mode publisher
is `0x00B99A10`, at globals 0x011FFE38 and 0x011FFE35. The native merge
performs spare cleanup once at `0x00B9963A`, then invokes only its cdecl
comparator until return. These facts close the synchronous reentry and
flag-clearing question for admitted, unchanged comparator code.

The complete `0x00B63E90` cleanup returns spare nodes to its locked global
pool, clears the spare-chain field and terminates the current tail link.
It neither frees active pass payloads nor traverses their geometry bounds.
Keep the original cleanup before retaining either local key.

Retain the comparator's complete final FUCOMP/FCOMPP/pop sequence for each
decision, including its equality and unordered branches. The native stable
merge consumes the left head when the comparator result is <= 0. A key-cache
adapter must preserve that convention and every f32 rounding site. Equality
of independently evaluated keys still needs the exact assembled adapter; the
synchronous interval above does not authorize a guessed Rust dot product.

The upstream dispatch is now explicit: accumulator finalizer
`0x00B66520` selects `0x00B65AE0` directly for stage zero or uses the
published 0x011F9F40 callback table. The inspected registered
`0x00B665A0` callback calls `0x00B65AE0` followed by its later drain;
another published route is `0x00B65DC0`. The preceding
`0x00B4F450` only writes stage/scene/callback globals. It contains no wait
or lock and is not a render/worker completion barrier.

Consequently the known camera publisher and callback-free comparator are not
a complete concurrency proof. The later current-input design replaces
cross-comparison bound retention with numeric revalidation. Current operand
ownership and input reads still need qualification; whole-sort pre-scoring
would additionally require the original longer stability interval.

### Compound snapshots: structural mutation is a concrete contract question

The supported executable's actual +0xD4 callback entries include NiNode
`0x00A5DBE0`, geometry `0x00A7FD90`, scene `0x00B5F9B0`, and
multibound node `0x00C46F60`. The native geometry method is a tail dispatch
to culler +0x4C, whose native `0x00C4F1D0` body dispatches accumulator
+0x98. Geometry is therefore not established as a callback-free leaf merely
because it has no children.

The complete scene visibility body proves more than a hypothetical writer:
it calls scene maintenance, constructs compound state, calls
`0x00B5BA80` before child dispatch, clears culler +0xC0 at
`0x00B5FB8F` and `0x00B5FC88`, and destroys a local compound before
return. `0x00B5BA80` reaches the growing/combining `0x00C48800`
operation and compound finalizers. The direct construction/copy/append/filter
routes also reach frustum resize `0x00C4A070`. Compound destruction at
`0x00C47770` resets/frees both native arrays.

This does not establish that the scene callback runs inside a particular
Fairfax snapshot bracket, or that it mutates the parent's compound instance.
It does establish that callback classification needs receiver and active-state
provenance. Neither a native module address nor the entry capacity of four is
the missing guarantee.

The original culler rereads +0xC0 after its visibility callback and restores
through that current pointer. A replacement must retain this behavior, rather
than restore through an entry pointer assumed to be immutable. Restore also
rereads the current signed limits and capacity. Once testing or child dispatch
has mutated masks, an unchanged-metadata check cannot safely choose a fresh
native call or reconstruct the entry snapshot. Close active-pointer
restoration, compatible restore indices and structural lifetime before
selecting the local bracket.

The original `0x00C4EE90` body has a 12-byte local frame plus saved EBP and
no local SEH registration. Do not add a Rust unwind guard and claim native
exception cleanup equivalence. Preserve normal-return semantics; qualify
exception propagation and the assembled persistent frame separately.
Recursive storage safety is not proven by the 16-byte payload alone.

### AABB tests: arithmetic domain and terminal comparison

The file contains canonical X/Y/Z basis values, but direct xrefs do not prove
their runtime immutability. Use the actual generated corner buffer. A
sufficient integer admission checks its Cartesian pattern: X values repeat
across indices 0..3 and 4..7; Y across 0,1,4,5 and 2,3,6,7; Z across even
and odd indices. Verify the produced values themselves, including both
opposite-axis values. This handles negative extents without an assumed sign.
The zero-Z native branch keeps only odd indices.

For a sufficient arithmetic domain, require every used corner coordinate and
active plane coefficient, including distance, to be zero or a finite normal
f32 with absolute value in [2^-30, 2^30]. Also require control word 0x027F,
a valid empty x87 stack without stack fault, and precision exception PE
already set after native corner generation. Unsupported state takes the
original plane loop with its already-generated corners; do not repeat corner
generation to obtain fallback.

Here is the conditional derivation from `0x0049DA80`, rather than a
real-number-only geometry argument. Each admitted nonzero f32 lies on a
2^-53 grid, so each product lies on a 2^-106 grid. Products have at most 48
significant bits and fit the admitted 53-bit multiplication precision.
Rounded addition/subtraction preserves that grid or rounds to a coarser one.
All intermediate magnitudes remain below 2^62, and any nonzero final value
is at least 2^-106. Therefore the native f32 store cannot overflow or
underflow. No admitted operand is denormal or nonfinite; the side helper has
no division. Its only potentially new exception is precision, already sticky
at admission. The extrema selection uses integer ordering, not additional
floating point work.

For fixed normal signs, native multiplication, addition, subtraction and
rounding are monotone on that domain. A generated corner containing the
coordinate extrema therefore maximizes the exact native rounded expression.
Native side 2 means that expression is negative. The Boolean rejection
decision can use that maximum corner, preserving active-plane order and the
eligible subset.

However, the original inner loop always ends on corner 7, including the
odd-only branch. Native `0x0049DA80` performs one or two comparisons with
zero according to that corner's value. An optimized path must finish each
visited plane with that same corner-7 predicate call when the selected corner
differs. The native comparison sequence then supplies the terminal condition
codes as well as balanced stack state. The revised budget is at most two
side calls per active plane, or one when the maximum is already corner 7.
It is not an unconditional one-call replacement.

The instruction at `0x00C38866` is a seven-byte initialization of
[EBP-0x6C]. It is a possible post-generation intervention with fallback to
the original loop; complete native caller/provider admission and the final
assembly still need qualification. Preserve the captured vtable provider as
specified above if a provider replacement is selected instead. Neither
mechanism may overwrite an unqualified installed implementation.

These arithmetic and state bounds are conditional static derivations, not
native behavioral acceptance or a measured admission rate. Keep the generated
buffer, actual side helper and full native fallback. Plane/shape ownership,
guard cost, live diagnostic-environment observations and compiled bridge
qualification remain separate from the Boolean/exception bound.

Intel's [Volume 1](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-vol-1-manual.pdf)
sections 8.1.3 and 8.1.5 specify sticky exceptions and precision/rounding
controls. [Volume 2A](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-vol-2a-manual.pdf)
specifies comparison condition codes and stack pops. FNSTENV additionally
masks exceptions and leaves condition codes undefined; it is not a harmless
smaller substitute for complete admission-state preservation.

### Worker pre-phase calls: receiver and scope setup

The three `0x0086FD70` pre-phase callees, `0x007027E0`,
`0x00702810` and `0x00702840`, have now been followed through their
complete wrapper bodies. Each gets global 0x011D8A80 through
`0x004B7210`, rejects null, tests the receiver's first byte through
`0x009373F0`, then conditionally invokes its respective operation at
`0x0070B8F0`, `0x0070C4A0` or `0x00711EA0`.
The retained prefixes of those operations identify InterfaceManager.cpp in
their embedded native source-path arguments. The second prefix includes an
XInput call. These are concrete receiver/subsystem facts; the larger bodies
have not been treated as completely analyzed or callback-free.

Their shared setup at `0x00404EB0` is not a locking operation. Its complete
callee `0x00404F00` captures TLS+0x2B4 through `0x00404F50`, stores
that previous value in the caller's local object, then publishes its first
argument to the same TLS slot through `0x00404F30`. The inspected helpers
perform no lock, wait or cross-thread publication. Do not promote that scope
setup to the render-time ownership barrier needed by the optimizations.
This closes the helper's synchronization question; it does not exclude waits
inside the untraversed downstream InterfaceManager operations or prove that
every light/bound/list writer completed before rendering.

### What still prevents production implementation

| Area | Closed by this continuation | Remaining material gate |
|---|---|---|
| Property sort | Sufficient pre-write finite-result domain, callback-free admitted CRT route, exact sorter frame and a terminal-replay design | Shared wrapper/input exclusion; assembled terminal replay and diagnostic-state contract |
| Pass refresh | Exact stack locals, empty-count initialization, direct loop edges, native continuation and synchronous no-growth interval | List/eligibility writers and aliasing; complete provider/entry coverage and bounded compiled storage |
| Transparent sort | Exact synchronous comparator/cleanup interval, stable branch convention and upstream callback dispatch; later numeric revalidation removes retained-bound dereferences | Current-comparison input ownership/read equivalence; exact key-adapter and math-state qualification |
| Compound snapshots | Concrete resize/destruction/active-pointer callback routes and native reread/unwind behavior; later complete predicate separates mask writes from child callbacks | Full local design: receiver-specific restoration through recursion. Packed alternative: allocation-provider order, predicate input ownership and exact bridge |
| AABB tests | Actual-buffer extrema admission, bounded rounded arithmetic/exception argument, corner-7 terminal-state requirement; later native-frame entry closes shape retention and specifies terminal addresses | Stronger loop: plane ownership and complete bridge/provider qualification. Separate dead-loop baseline has a complete local native liveness proof |
| Acceptance | Exact native boundaries and required behavior are recorded | The current Psycho behavioral gate has no general static-only exception for these five new designs |

Compilation-dependent frame/ABI checks belong to implementation qualification;
they cannot be completed for code that does not exist yet. They are distinct
from the ownership questions that must be closed before production editing.
Do not mark an ownership gate complete because its synchronous helper has no
calls, because metadata did not change, or because a math-domain guard passed.

The retained evidence does not identify a complete worker/retirement barrier
for these exact intervals. Unknown computed/replacement callbacks are also not
made pure by the supported executable. Any further closure must supply that
specific ownership/provider evidence or change the design so it no longer
retains those inputs. An acceptance-policy exception would not itself prove
lifetime, exclusion or arithmetic correctness.

## Ownership contracts and revised reuse boundaries

This continuation follows the remaining native writers, visibility callbacks
and allocation paths. The executable identity above was reverified. Its
65 focused MCP captures and bounded executable-data supplements are retained in
[ownership evidence](../analysis/radare2/output/fnv_location_ownership_contract_20261007.txt).
This is static contract evidence. It does not attribute Fairfax's frame time
to one consumer or establish that any candidate executes there.

The important changes are a shorter transparent-key reuse contract and a
compound predicate that can be analyzed separately from child dispatch.
The same evidence rejects two tempting shortcuts: a pool mutex is not a
property-list lock, and an allocation call is not always callback-free.

### Transform writers: the actor guards do not cover every route

The previously established `0x008C7AA0` deferral checks protect particular
actor-update branches. Additional supported-executable routes reach the
actual transform writer `0x00A68BF0` without those checks in their inspected
local bodies:

| Native route | Directly established behavior | Ownership consequence |
|---|---|---|
| Collision object `0x00C65A80` | Its target at +0x08 reaches the transform writer at 0x00C65AAB; the alternate branch dispatches another collision operation | Actor-branch admission does not cover this local route |
| Collision object `0x00C65B00` | The inspected prefix writes the target transform at 0x00C65B33 before its later lock at 0x00C65BD3 | The later lock cannot establish exclusion for the earlier write |
| Blend collision `0x00C817D0` / `0x00C81890` | TLS+0x2C0 gates select direct writes, 0x00C65B00 or virtual collision updates | This TLS value is not established as a render-completion barrier |
| Special collision `0x00CB7790` | The target transform is written at 0x00CB77A1 before lock acquisition at 0x00CB77C6 | The lock around the subsequent transform copy does not protect the initial write |
| Recursive operation `0x00C8F210` | Writes the current object first, then obtains its node and visits its children recursively | Proving one actor branch insufficiently covers descendant transform writers |
| Paralysis-effect method `0x00826570` | Obtains the actor's 3D node and calls 0x00C8F210 at 0x0082659E | A concrete effect route also reaches recursive object updates |

The recursive operation has additional direct callers in the native
`0x00560530`, `0x00561860`, `0x0089D900`, `0x00920150`
and `0x00920B80` bodies. The capture records their exact call sites.
Neither the numeric addresses nor collision/effect class membership establishes
which worker or phase executes a call. The evidence therefore proves
additional writer reachability, not simultaneous execution with a Fairfax sort
and not that every receiver is a light.

The next required exclusion proof must connect these concrete routes to their
actual scheduling and receiver ownership. Reusing the two actor guards as a
universal light/bound barrier would leave uncovered paths. An unchanged bound
pointer or coordinate check is not a lifetime pin during a later dereference.

### Property lists and accumulator locks: establish the protected object

Native property removal at `0x00B71600` sets dirty +0x74 and changes list
links before acquiring the global node-pool mutex at `0x00B71658` or
`0x00B716AC`. The later locked work returns a node to the pool. Native
`0x00B718B0` inserts the marker and publishes property fence +0x78.
Insertion `0x00B713C0` likewise changes links and count. The pool mutex is
not a lock enclosing all mutations of property head/tail/count/fence.

Consequently neither taking that mutex nor comparing the list header before
and after a walk proves that cached wrapper pointers stayed live. Property
sorting still needs exclusion for shared wrapper +0x0C and light/scene inputs.
Whole-refresh pass reuse additionally needs the list, eligibility values and
output arrays to remain valid across the complete admitted interval. The
narrow no-growth per-pass operation removes a longer reuse interval, but it
still must prove its current list/input contract and output aliasing.

The accumulator's actual dispatch is now anchored in native construction,
rather than inferred from a class header. Constructor `0x00B660D0`
publishes vtable `0x010ADFF8` at `0x00B66104`; its RTTI getter
`0x00B65A80` returns `0x011FA000`. The executable pointer words prove:

- Slot +0x98 is `0x00B63F10`, the geometry registration dispatch.
- Slot +0x9C is `0x00B63B10`, a different registration operation.
- The constructor initializes the critical section at accumulator +0x200.

The complete +0x9C method locks +0x200 around the identity hash map at +0x1B4,
as established by the 2026-10-12 constructor, hash and entry inspection.
The complete +0x98 method does not take that lock: it selects the published stage callback
from `0x011F9F80`. The inspected `0x00B63F90` stage callback invokes
shader-property slot +0xA0, selects a batch through TLS+0x2BC and invokes the
batch method. This closes the concrete geometry-to-shader dispatch chain;
the existence of an accumulator critical section does not serialize all
registration, property sorting or dirty-pass refresh.

### Transparent keys: revalidate values at the current comparison

Revise the two-head design to cache numeric inputs and a numeric key. It must
never dereference an old bound, geometry or pass pointer retained solely for
key reuse. Any stored identity is only an integer lookup tag; the current
native head supplies all pointers used for the current comparison.

The complete `0x00B98B20` comparator establishes the read contract more
precisely:

1. It tests the mode once, obtains the camera once and copies camera
   components +0x68, +0x74 and +0x80 once for both operands.
2. It obtains each current payload's geometry and resolves its current +0x20
   bound, substituting `0x011F4288` for null.
3. The nonzero mode resolves geometry +0x20 separately for the center and
   radius. Two reads are intentional native behavior; merging them into one
   cached pointer requires a separate stability proof.
4. The arithmetic uses center Y, X and Z in the captured x87 order. Its f32
   stores and nonzero-mode radius subtraction precede the native comparison
   tail at `0x00B98C3B`.

For each current operand, the proposed reuse check compares the current
mode, all three camera component bits, the three center component bits and,
in the nonzero mode, the radius bits against the saved numeric tuple.
Recalculate when any input differs. Preserve the shared camera acquisition
for the pair and the two current bound reads where native code makes them.
Do not compute a cached key from one tuple and validate another tuple later.

This design removes the additional ownership interval between comparisons:
changing the camera/mode, replacing a bound or recycling an address does not
make an old pointer a future dereference target. Address equality alone
never admits reuse. An equal current numeric tuple can admit the saved
numeric key only under the qualified arithmetic/control-state contract.

It does not establish coherent current reads in the presence of arbitrary
concurrent writes. Current native operands still need their actual lifetime
contract. Reading every field once into private storage also changes the
native interleaving and must be qualified; a before/after metadata check is
not that proof. This is a bounded design change, not permission to ignore
the newly found transform writers.

Keep the native merge schedule, cleanup before key retention, stable tie
selection, links and comparator decision/pop sequence. Reset both cache
entries at each merge pair. If a comparison's math admission fails, use its
exact captured native comparator and invalidate reuse; do not restart a
partially relinked sort. Unknown comparator/provider code cannot borrow the
native purity proof.

With unchanged admitted inputs, a pair making c comparisons needs at most
c+1 key calculations instead of 2c. Changed inputs require recalculation,
up to two keys per comparison. The revised design adds input loads and
integer comparisons even on cache hits; one-comparison merges save no keys.
There is no measured net-time or FPS claim.

Within the proven unchanged native comparator interval, no callback clears
x87 sticky exceptions or changes its control word. Repeating identical
arithmetic under identical admitted state cannot introduce a previously
absent sticky exception after that arithmetic has already run. This narrows
the exception question, but does not qualify the exact key adapter, diagnostic
instruction/data-pointer observations or mixed cached/native comparisons.
Those require the actual assembly and the documented arithmetic admission;
a Rust dot-product substitute is still unsupported.

### Compound storage: separate the predicate from child callbacks

The complete native `0x00C491A0` predicate copies the object's sphere
into its own frame, tests the optional base frustum, then interprets the
compound program. Its only callees are `0x00C4A6E0` and
`0x00C4A790`; their complete bodies use the native sphere/plane helper
`0x004B6100`. The inspected admitted chain allocates nothing, invokes no
object +0xD4 callback and does not resize, free or replace compound storage.
It changes active-mask words, including record +0x60, as part of testing.
Its structural purity is proven for this native chain, not for replacements
or concurrent writers.

Child dispatch remains a separate boundary. Geometry reaches the accumulator
and shader callbacks described above. The complete multibound-node
`0x00C46F60` changes culler mode +0x90, visits children and restores the
mode on normal return. It does not directly settle the transitive lifetime
of every child callback.

Scene construction `0x00B5E0F0` sets flag 0x800 at object +0x30
(`0x00B5E41B`). That flag sends the scene's own `0x00C4EE90`
visibility entry through direct child dispatch, bypassing its own snapshot
bracket. This closes that direct receiver case. It does not prove that a
scene callback cannot occur under another object's snapshot-owning traversal,
nor that all callbacks preserve the parent's compound pointer.

An alternative bounded design is now explicit: pack the entry masks for
predicate testing, eliminate heap snapshots for qualified rejected objects,
and retain the original heap snapshot across accepted child callbacks.
It avoids private snapshot storage remaining live across arbitrary recursive
child dispatch.

For capacity four, the native save loop initializes at most four DWORDs:
the base word at compound +0x90 and the record masks admitted by its signed
limit/capacity tests. The native constructors initialize masks to 0x3F,
but constructor values do not prove all later values. Before modifying any
mask, require the upper 26 bits of every saved word to be zero. Four six-bit
masks occupy 24 bits; a two-bit saved-count-minus-one records the one-to-four
initialized words. Unsupported masks/capacity retain the original operation.

The existing `0x00C4EE90` frame offers two local words: [EBP-0x04]
contains an early object copy that is dead after `0x00C4EF0A`, and
[EBP-0x08] is the snapshot slot. A prospective bridge can use those words
for packed state and its admitted mode without adding a persistent frame
through child dispatch. Temporary helpers must return before the native
predicate call at `0x00C4F015`; this also retains its caller stack location.

The proposed rejected path restores the entry masks without child dispatch
or an allocation/free pair. The proposed accepted path reconstructs a real
native snapshot before child +0xD4, then retains the original callback and
`0x00C49100` restore/free. Both preserve the native signed loop limits
and initialized-word contract. Restore must use the current culler +0xC0,
as native code does, rather than a saved entry pointer. Unsupported input
must fall back before mask mutation; it cannot restart the predicate later.

The aligned snapshot and restore instruction windows are
`0x00C4EFF7..0x00C4F005` and `0x00C4F035..0x00C4F047`;
accepted dispatch begins at `0x00C4F021`. These establish native locations,
not fully qualified patch ownership, incoming edges or compiled bridges.
The current-input lifetime, packing ABI, fallback and native normal-return
semantics still need qualification. No new SEH or Rust-unwind claim is made.

### Allocation order: why naive compound deferral is not qualified

The original `0x00C49050` obtains a thread heap through
`0x00AA42E0`, allocates four times the capacity through
`0x00AA54A0`, and only then saves masks. The getter performs a
thread-ID map lookup and can create/publish a heap on its cold path.

For the native four-slot, alignment-four allocation, `0x00AA54A0`
has an integer-only fast route when the aligned payload end is strictly
less than heap +0x08. It updates allocation headers, the heap chain and the
cursor. Its growth route instead calls `0x00AA5E30`. On a failed
VirtualAlloc commit, that function calls engine recovery dispatcher
`0x00866A90` at `0x00AA5E78` and retries.

The retained recovery prefix contains calls to multiple engine owners,
including `0x00868D70`, `0x00C459D0` and `0x00AA7030`.
This does not prove a particular compound mutation or retirement. It does
prove that the allocation operation cannot be treated as universally
callback-free. Moving that call from before predicate testing to after it
changes when those owner calls occur relative to mask changes and the test
result. The packed alternative is therefore not ready merely because its
predicate is structurally pure.

A possible admission boundary is the actual native warm heap and proven
fast allocation route, established before changing masks. Since the admitted
native predicate allocates nothing, a same-thread native heap cursor could
remain eligible through testing. The getter's cold path, heap ownership,
checked end calculation, non-null result and installed providers must be
qualified before relying on this argument. Cold/recovery-capable and unknown
routes retain their original ordering. A post-predicate allocation failure
cannot be repaired by inventing visibility, replaying the predicate or
pretending the entry mask state is unchanged.

The current Psycho ScrapHeap provider makes native-layout admission especially
important. Its [getter and hooks](../psycho-engine-fixes/src/mods/heap_replacer/scrap_heap/mod.rs)
return an inert dummy identity, while its
[runtime](../psycho-engine-fixes/src/mods/heap_replacer/scrap_heap/runtime.rs)
explicitly treats that identity as opaque. Native cursor/base/committed-end
fields do not describe Psycho allocator capacity. Its visible OOM wrapper
reclaims queued regions and retries; that is a distinct provider contract
whose transitive behavior and compiled math state have not been qualified
here. An allocator configuration value or a non-null pointer is not a
capability proof. Do not classify another mod or inspect opaque heap fields.

The packed alternative removes allocation/free only on its admitted rejected
path. Accepted objects retain the pair and add bounded packing/reconstruction
work. The stronger allocation-free accepted-object target remains open; this
alternative neither removes it from scope nor claims its savings.

### Remaining contracts: narrower questions, no blanket readiness claim

| Candidate | New evidence or design closure | Exact remaining research boundary |
|---|---|---|
| Property sorting | Concrete pool-lock scope and additional transform routes rule out previously tempting exclusion shortcuts | Prove scheduling/receiver exclusion for list links, shared wrapper +0x0C and scorer inputs at the three existing sorter callers; retain the earlier prefix shortcut until then |
| Dirty-pass refresh | Accumulator +0x200 protects a different list; stage dispatch reaches shader/property work without that lock | Prove list/eligibility ownership and pass-array aliasing in 0x00BB4740; larger interval reuse also needs pointer validity through all no-growth passes |
| Transparent sorting | Numeric revalidation eliminates dereferences of cached old bounds across comparisons | Qualify current operand reads and per-comparison lifetime; derive the exact native x87 adapter/admission and retain the current merge/provider contracts |
| Compound snapshots | Complete native predicate is structurally pure; direct scene receiver bypasses its own bracket; packed rejection avoids private child-callback storage | Qualify provider allocation order and predicate input ownership for the packed variant. Full local snapshots still need receiver-specific current-pointer restoration and recursive storage qualification |
| AABB predicates | Actual shape-program dispatch at 0x00C493A0 reaches shape slots +0x9C/+0xA0; native AABB +0x9C is verified at 0x0101E980; later dead-loop baseline needs no retained scene input | Stronger loop: plane-input ownership, complete admission state and bridge/provider qualification. Use the later native-frame intervention instead of extending shape lifetime |

The compiled bridge/frame checks are implementation work after the material
native contracts close. They are not an excuse to claim that unimplemented
code already passed. The existing Psycho acceptance gate is unchanged;
this research does not create a static-only implementation exception.

The absence of a complete ownership proof is not evidence of an actual race
or an explanation of Fairfax's FPS drop. The direct findings establish where
reuse can be made shorter, which native call chains still require inspection,
and which fallback boundaries must precede mutation.

## Implementation entry: separate closed local work from retained-input designs

The [remaining-boundary capture](../analysis/radare2/output/fnv_location_remaining_boundary_contract_20261007.txt)
retains the native method bodies, caller queries, register-input follow-up and
bounded executable bytes used here. The supported executable identity was
reverified. The following conclusions amend the preceding remaining-contract
tables; they do not turn an incomplete thread graph into an ownership proof.

### AABB baseline: remove two proven dead initialization loops

Both native AABB/frustum methods execute an integer loop before generating
their corners. The loop initializes a counter to eight, initializes a pointer
to the local corner buffer, decrements the counter, and advances that pointer
eight times. It never dereferences the pointer, writes a corner, calls a
constructor, or performs floating point work. Its two private stack locals
are not consumed after the loop.

| Native method | Verified ABI/dispatch | Removed block | Native continuation | Dead locals |
|---|---|---|---|---|
| `0x00C387F0` | thiscall, one pointer argument, AL result, RET 4; AABB slot +0x9C at 0x0101E980 | 0x00C387FF..0x00C38822 | 0x00C38822, original shape/Z test | [EBP-0x7C], [EBP-0x78] |
| `0x00C38920` | thiscall, one pointer argument, AL result, RET 4; same AABB table slot +0xA0 | 0x00C3892F..0x00C38952 | 0x00C38952, original generated-buffer argument setup | [EBP-0x70], [EBP-0x6C] |

Each block executes three setup instructions, eight iterations of eight
instructions, then four exit instructions: 71 integer instructions. The
selected replacement executes seven instructions, removing 64 executed
instructions, 17 private-stack writes and all 17 private-stack reads per
admitted native call. These are decoded instruction budgets, not timing or
FPS measurements. They apply independently to each method invocation; the
evidence does not supply Fairfax invocation counts.

The exact first instructions are seven bytes:

- 0x00C387FF: `C7 45 84 08 00 00 00`.
- 0x00C3892F: `C7 45 90 08 00 00 00`.

At either location, `E9 1E 00 00 00 90 90` could bypass the block with one
instruction. The captured native liveness proof below supports that smaller
patch, but it requires qualifying downstream provider register use. Select
the following stricter replacement instead: reconstruct the original loop's
complete final state before jumping to the same continuation. This avoids
that dependency and costs six additional integer instructions.

| Method | Final EAX | Final EDX and pointer local | Final ECX and counter local |
|---|---|---|---|
| 0x00C387F0 | EBP-0x68 | EBP-0x08 | 0xFFFFFFFF |
| 0x00C38920 | EBP-0x60 | EBP | 0xFFFFFFFF |

The selected sequence is LEA EAX, LEA EDX, XOR ECX,ECX, SUB ECX,1, MOV
the counter local, MOV the pointer local, then JMP to the continuation.
SUB starts with zero, exactly as the original final iteration does. It sets
the same CF/PF/AF/ZF/SF/OF values; the following MOVs and JMP preserve them.
All other general registers, stack contents and flags are unchanged at that
boundary. Neither LEA dereferences its operand. The two original locals keep
their exact final values even though the captured native bodies never read
them again.

Replace the whole 35-byte block, using these exact 22-byte prefixes followed
by thirteen unreachable `90` bytes:

- 0x00C387FF: `8D 45 98 8D 55 F8 31 C9 83 E9 01 89 4D 84 89 55 88 E9 0D 00 00 00`.
- 0x00C3892F: `8D 45 A0 8D 55 00 31 C9 83 E9 01 89 4D 90 89 55 94 E9 0D 00 00 00`.

The proposed x86 encodings, lengths and relative branches were assembled and
decoded separately; that check is retained with the native evidence. It is
not execution or behavioral qualification. Neither patch has been installed.

The liveness proof is local and complete for the captured native bodies:

- ESP, EBP, the saved receiver and callee-saved registers are unchanged.
  Keep the existing 0x1F0 and 0x1E0 frames; shrinking either frame is outside
  this change.
- The first method overwrites EAX at 0x00C38822, replaces EFLAGS through
  its original TEST at 0x00C38833 before consuming a branch condition, and
  supplies ECX/EDX afresh before corner generation. The surviving CL use
  reads the original shape-test result; it does not consume the skipped
  counter's upper ECX bits.
- The second method supplies its original generated-buffer address and
  receiver before its original 0x00C39270 call. That generator does not
  consume incoming EDX before its captured native scale helper overwrites
  EDX at 0x0045BB52. The complete 0x0045BB20 body closes this register-input
  question; a thiscall label alone would not have done so.
- No x87 or SSE instruction is removed or introduced. Corner generation,
  every side test, active-mask read, zero-Z branch, early return and native
  floating point observation remain at their original locations and stack
  addresses. There is no new arithmetic domain, cached plane, object read,
  bound retention, allocator operation or child callback.

This baseline therefore has no new scene-input, worker-exclusion or
cross-callback lifetime requirement. Its static intervention contract is
closed for the intact admitted native route. It must not remain classified
as blocked on the stronger extreme-corner path's plane-stability contract.

Keep implementation in the planned Psycho `multibound_frustum.rs` feature.
Use two exact 35-byte `OwnedCodePatch::new` definitions and one
`ModificationTransaction`, with signature preflight for the native prologues,
saved-receiver/frame setup and original patch blocks. Install both at the
existing core startup preparation boundary; reject a changed frame or block.
Rollback only owned bytes if either installation fails. The transaction is
not thread suspension: never install or restore these blocks during gameplay.
Follow the owning startup-safety contract for the new feature/config footprint.

Do not change either vtable slot, intercept a provider, add a wrapper, publish
an admission cache, or scan code per native call. A replacement virtual method
keeps its dispatch; any downstream generation/scaling provider receives the
original state when the admitted native method reaches it. This closes the
provider-register question without identifying a mod or qualifying its body.
The saving is the seven-instruction sequence against the original 71, with no
added per-call guard. Empty xref results do not prove the absence of arbitrary
computed or foreign middle-of-block entries; the admitted entry contract is
the ordinary captured native method route.

The baseline does not replace the stronger AABB target. That target still
removes repeated plane arithmetic when its separate contract is qualified.

### Stronger AABB path: close shape retention and terminal addresses by design

Select the post-generation native window at `0x00C38866` for the
stronger loop design, rather than replacing the entire virtual predicate.
The native receiver/Z reads and `0x00C39270` generation are already
complete there. The selected corner indices refer only to the existing local
buffer at [EBP-0x68]. No further shape field or global basis dereference is
needed; the optimization does not extend the shape's read lifetime.

Keep side tests at the original call instruction `0x00C388E8`, with
the original ESP/EBP, plane ECX and local-corner argument setup at
`0x00C388D4`. Temporary admission helpers must return before that
setup; they cannot leave a larger persistent frame below the native frame.

For the previously qualified maximum-corner design, select the actual maximum
corner and then corner 7 when they differ. Reusing the original call/setup for
the terminal corner-7 test makes the native helper's last x87 instruction and
stack-data addresses identical to the original path. Combined with the
earlier admitted arithmetic/exception argument, this resolves the proposed
terminal-address mechanism without assuming that diagnostic FP pointers are
unobservable. A larger virtual-wrapper frame does not provide this property.

This is a specified bridge invariant, not a compiled bridge result. Guard
instructions must preserve admission state, including exception/control/tag
state, and the selected index/Boolean accumulator must survive the original
call. The helper/provider and arithmetic-domain requirements still apply.
Current plane coefficients must remain valid for the admitted plane interval;
that exclusion has not been established by corner-buffer ownership.

### Pass output storage: concrete allocation and retirement provenance

The actual 16-byte RenderPass initialization route is cdecl
`0x00BA8EC0`, reached by creation `0x00BA9EE0`.
It zeroes pass +0x0C, allocates four bytes per requested light identity through
`0x00AA3E40`, publishes that returned pointer at +0x0C and records
byte capacity +0x0A. It copies supplied wrapper identities into the allocated
array; it does not make a list node or a wrapper the output array.

The reuse path `0x00BA8C50` keeps that allocation when capacity is
sufficient, and otherwise frees/clears it and publishes a new allocation.
Refresh growth `0x00BA8C30`/`0x00BA8C00` follows the same separate
allocation contract. Complete array destruction `0x00BA9520` frees
each pass's +0x0C allocation before freeing its 16-byte record, then frees
the outer array storage. Container initialization `0x00BA8B80` and
`0x00BA94B0` describe that outer array, not RenderPass construction.

This establishes native allocation provenance and which owner retires the
output storage. A valid live allocation is separate from the input objects
under its allocator's nonoverlap contract. It does not prove that a pointer
was not overwritten/recycled, qualify an unknown allocation provider, or
exclude concurrent list/eligibility changes. Keep these facts separate.
The per-pass fast branch can use the already established full-DWORD N <= 254
and byte C >= N+1 bound; it needs no cross-pass pointer cache. Whole-refresh
reuse still requires the larger input interval.

The current-source provider and these native birth/death routes provide a
concrete alias/lifetime investigation boundary. They replace the earlier
unspecified request to find the pass array's owner; they do not establish a
new ownership lock.

### Property membership: remove a false writer lead

The full `0x00B71450` body builds diagnostic data containing number
of lights, active lights and Reference ID. It is not the membership-add
writer. Its DWORD read at property +0x68 remains authoritative count-width
evidence.

The actual membership writer `0x00B71560` has two direct calls from
`0x00B9F480`. It reaches append `0x00B58570` without a fence, or
`0x00B713C0` / `0x00B702E0` on the fenced route. Marker and
retirement callers lead through `0x00B5B260` and
`0x00B5B410`. Their recursive traversal roots are
`0x00B5C490`/`0x00B5C5C0` and `0x00B5DAC0`.

The other inspected reassignment routes pass through `0x00BA0110`,
whose concrete direct callers include `0x00871290` and
`0x00B5D300`. It reaches the two recursive wrapper operations
`0x00B9F5B0`/`0x00B9F6A0` or directly reaches
`0x00B9F480`. Its virtual node/geometry dispatches and complete
thread/receiver provenance are still material; the direct-call list does not
supply them. These are the specific next ownership roots, not the unrelated
diagnostic function.

### Psycho allocation: separate owned reclaim from native game recovery

The source dependency path is now followed beyond the OOM wrapper:

`hook_alloc -> Runtime::alloc -> Heap::try_alloc_slow_with_provider`
uses the explicitly supplied `Runtime::acquire_region` closure. Region
backing is a protected-reserve lease or an exact dynamic mapping. On total
failure, `alloc_oom_recovery -> reclaim_queued_regions -> checked_purge`
revalidates zero live allocations under the heap-state lock and releases
only owned backing. Region destruction and reserve return use the shared
WinAPI wrappers and accounting. Failure sampling observes the process map;
it is not native engine garbage collection.

See [runtime](../psycho-engine-fixes/src/mods/heap_replacer/scrap_heap/runtime.rs),
[heap](../psycho-engine-fixes/src/mods/heap_replacer/scrap_heap/heap.rs),
[region](../psycho-engine-fixes/src/mods/heap_replacer/scrap_heap/region.rs)
and [reserve](../psycho-engine-fixes/src/mods/heap_replacer/scrap_heap/reserve.rs).
These source paths contain no dispatch to the native game-recovery operation
0x00866A90 or a supplied scene/actor cleanup callback. This closes that
specific source-level recovery distinction for the owned Psycho provider.
It does not qualify a native or foreign provider, guarantee allocation success,
prove its compiled FP state, or resolve compound restoration through callbacks.

For compound optimization, qualifying the actual installed provider remains
mandatory. A native-layout capacity read cannot be applied to Psycho's opaque
identity. Moving a fallible allocation after mask mutation still needs its
explicit failure and state contract, even when the provider does not invoke
game cleanup.

### Current implementation disposition

| Operation | Native contract now available | Implementation status and remaining qualification |
|---|---|---|
| Both AABB dead initialization loops | Exact byte windows and continuations; seven-instruction reconstruction preserves registers, flags, locals and native FP work; startup-only owned admission adds no per-call guard | Implemented as an owner-approved unreleased static-qualified candidate, enabled by default. Native installation/visibility, startup acceptance and performance remain untested. |
| Stronger AABB extreme-corner loop | Shape reads end before intervention; original native call/frame can preserve terminal FP addresses; earlier numeric domain remains applicable | Plane-input exclusion and complete admission-state contract |
| One-walk dirty-pass refresh | Exact capacity bound, iterator ABI and concrete pass-output allocation/retirement owner | Current input ownership and qualified live output/provider; shared refresh additionally needs its longer interval |
| Transparent numeric reuse | No retained bound dereference; current-input comparison design and native arithmetic order are recorded | Exact adapter/domain and current read/lifetime contract |
| Full property merge | Finite pre-write score domain, native scorer/terminal replay and exact mutation roots | Shared score/input and list exclusion over its changed comparison schedule |
| Compound private/packed storage | Native predicate separation, original-frame packing opportunity, native/Psycho recovery distinction | Initialized restore-index/current-pointer contract and provider-specific ordering/failure qualification |

The repository's [behavioral gate](../AGENTS.md#no-guessing-and-behavioral-test-gate)
has no general static-only Psycho exception. After reviewing the first batch,
the owner explicitly approved the two named AABB setup patches as unreleased,
statically qualified candidates without a game-runtime baseline, enabled by
default. That scoped approval permits this implementation; it does not extend
to the stronger plane loop or any unresolved pass/sort/compound design.
It does not establish runtime or startup acceptance, close another ownership
contract, authorize a commit/deployment/release, or establish an FPS gain.

## First implementation batch and deferred research

### Selected implementation: two AABB setup replacements

The current binary evidence closes the local transformation at both native
methods, `0x00C387F0` and `0x00C38920`. Treat them as two patch sites in
one cohesive feature. Replace their initialization loops with the seven
instructions specified in the
[AABB baseline contract](#aabb-baseline-remove-two-proven-dead-initialization-loops).
Retain the complete original method frames, continuations, virtual dispatch,
corner generation and plane tests.

This batch removes 64 executed integer instructions, 17 stack writes and
17 stack reads per invocation reaching either admitted block. It introduces
no runtime bridge, guard, allocation, lock, FP-state operation or scene cache.
That budget does not establish invocation frequency, elapsed time or FPS.
The stronger arithmetic optimization is a separate unqualified operation.

| Planned file | Concrete change |
|---|---|
| `psycho-engine-fixes/src/mods/perf/multibound_frustum.rs` | Add the module, two exact 35-byte original/replacement definitions, native frame signatures and startup-only installer. Document the continuation state, supported entry contract, ownership, failure and zero added per-call cost. |
| `psycho-engine-fixes/src/mods/perf/mod.rs` | Declare the module and export its installer to core startup. Its static patches need no event forwarding. |
| `psycho-engine-fixes/src/startup.rs` | Route the new setting through the existing `install_runtime_hooks` preparation boundary after logger initialization. Use a separate installation transaction; preserve existing subsystem order and failure containment. |
| `psycho-engine-fixes/src/config.rs` | Add `PerformanceConfig.multibound_frustum_tests`, its default and the matching optional raw field. Follow the current `from_raw` precedence so explicit user values are honored and missing values take the selected default. |
| `psycho-engine-fixes/config/psycho_engine_fixes.toml` | Add only `performance.multibound_frustum_tests = true`, with a short description of the redundant setup work removed. |
| This document | Record the implemented ownership/lifecycle contract and distinguish code qualification from native acceptance; retain the deferred-research table. |

The default follows the existing plan's requested optimization coverage.
Use this user-facing comment: "Removes redundant setup work when checking
object bounds against the view." Do not add runtime-test directions, restart
advice, research status or a test asserting the shipped setting value.

Do not add settings, dormant bridges or placeholder modules for the other
unresolved designs in this batch. The existing light-score reuse and
sequential scene-light features retain their current behavior and settings.
The helper, Syringe, shared patch infrastructure and allocators need no source
changes for the selected operation.

### Installation and failure contract

1. Prepare literal expectations from the retained supported-executable bytes.
   Verify both original prologues, frame allocation and receiver-save setup
   before writing either loop. Each patch window is exactly 35 bytes; use
   exact signatures without wildcard bytes or a runtime-learned oracle.
2. Preflight both `OwnedCodePatch` sites and install them using one
   `ModificationTransaction`. Reject a changed frame or conflicting block.
   The helper accepts an identical pre-existing replacement without claiming
   its rollback ownership; retain that distinction.
3. Commit the installation transaction only when both sites are available.
   If the second operation fails, restore only writes made by this attempt.
   Preserve a pre-existing matching replacement and any later foreign write.
   Report a failed restoration explicitly; do not claim full rollback when
   ownership was lost.
4. Use the existing core startup preparation boundary while affected code is
   quiescent. Neither helper makes code writes atomic or suspends execution.
   Add no DeferredInit code write, gameplay-time reconfiguration or teardown
   unpatching. Successful patches remain for the process lifetime.
5. Emit a single human-readable `[MULTIBOUND]` installation/configuration
   summary through the existing logger. Use debug for patch addresses, warn
   for a safely rejected signature and error for an installation/restoration
   failure that cannot preserve the qualified state. Add no hot-path counters
   or per-frame diagnostics.

The complete final-register/flag/local reconstruction removes the need to
qualify a downstream generation provider's scratch-register assumptions.
It does not overwrite that provider or either virtual slot. Compatibility
admission concerns the actual owned blocks and their frame, not a module name,
version or vtable allowlist. Keep the native entry scope explicit; arbitrary
foreign jumps into the interior of a rewritten block are not qualified.

### Implementation and qualification sequence

Implement the module and paired installation first, then add the one setting
and startup routing in the same coherent change. Review the compiled 32-bit
replacement against the documented seven instructions, 35-byte footprints,
branch destinations and exact final register/flag/local values. Inspect only
the affected native/code boundary; no new whole-engine analysis is needed for
this local transformation.

The native behavioral expectation is unchanged AL result, visibility and
corner/plane work for each method, with identical continuation state and
the reduced integer instruction budget. Signature conflicts must preserve
existing code; unsuccessful paired installation must restore owned writes.
These expectations define qualification, not additional claims that an
unexecuted implementation passed them.

Run available affected production tests, then the explicit supported release
build after code changes:

```bash
cargo test --target i686-pc-windows-gnu -p psycho-engine-fixes
cargo build --release --target i686-pc-windows-gnu -p psycho-engine-fixes -p psycho-engine-fixes-helper
cargo fmt --all -- --check
git diff --check
```

Do not create mirrored native fixtures, source/byte-presence assertions,
configuration-default tests or a synthetic sort/culling reference to claim
native behavior. An assembler/disassembler check establishes encoding and
the static work budget; tests/builds do not establish native acceptance.
The new configuration field and startup installer require the existing
[startup-safety contract](nvse_startup_phase_safety.md), including its accepted
baseline and actual startup acceptance. Preserve startup phases, dependencies,
imports and TLS ownership rather than redesigning them for this feature.

The owner subsequently approved implementation of this named static-qualified
candidate without the runtime baseline. No plane/list/child ownership gap
remains for its selected setup replacements. Native acceptance and startup
acceptance are still unclaimed; no commit, deployment, packaging or release
is part of that authorization.

### Implemented unreleased AABB setup candidate

[multibound/frustum.rs](../psycho-engine-fixes/src/mods/perf/multibound/frustum.rs)
now owns the two literal native frame signatures and the paired 35-byte
patches. Core startup calls its installer when
`performance.multibound_frustum_tests` is enabled. The runtime default and
shipped TOML both enable it; explicit user values override the default.
There is no new lifecycle event, exported ABI, dependency or runtime owner.

The installer checks the existing pre-CRT activation flag and rejects use
after successful core initialization. Both frame signatures and both patch
blocks are preflighted before writes. One `ModificationTransaction` applies
the two sites and commits only after both succeed. An identical existing
replacement is accepted without claiming rollback ownership. Application
failure emits an error and drops the transaction; restoration remains
best-effort and never overwrites foreign bytes. A signature rejection leaves
the feature unavailable and is reported by core startup. No success message
is emitted on that path.

Successful installation logs `[MULTIBOUND] Redundant bounds setup optimized
at both native sites`. Debug logging identifies the two qualified sites;
the disabled configuration and unavailable feature paths report their status
once. Native invocations have no new diagnostics, counters, guards, allocation
or synchronization.

The [implementation evidence](../analysis/radare2/output/fnv_aabb_setup_implementation_contract_20261007.txt)
retains native entry reconfirmation, the actual compiled descriptors/payloads,
their native-destination disassembly and the compiled installer. The embedded
15-byte frame expectations and 35-byte original expectations agree with the
supported executable. Each compiled replacement performs exactly the selected
seven instructions and jumps to 0x00C38822 or 0x00C38952. This is static
qualification of the production bytes, not native execution or a timing test.

The existing affected production suite and supported 32-bit core/helper
release build passed. Changed Rust files passed formatting and the diff check
passed. Workspace-wide formatting reported unrelated OMV differences; those
files were not corrected by this feature. No config-value tests, mirrored
native fixtures or source assertions were added.

The complete new pre-Deferred footprint is confined to one parsed/serialized
performance boolean, immutable patch/signature descriptors and byte arrays,
the installer in the existing startup route, its temporary transaction and
one-time logging. Core/helper ownership, existing startup phase/order,
dependencies, helper callbacks and TLS ownership are unchanged. Import and
TLS comparisons against preserved pre-build and deployed artifacts found no
changes. The current historical-playtest-to-file identity was not independently
re-established; these comparisons are not an accepted startup baseline or
load-to-gameplay acceptance. The deployed core was left untouched.

Actual native installation/rollback, visibility, startup and performance were
not run. The result remains an unreleased statically qualified candidate;
the existing startup-safety gate still governs release. The deeper designs
below remain explicitly unresolved and have no production hooks or settings
added by this batch.

The owner separately requested committing this candidate and its supporting
research. That request does not establish native/startup acceptance or
authorize deployment, packaging or release.

### Further reductions: compound and portal vertex setup

The continued plane-owner audit found three additional local reductions in
native compound/portal construction. Their instruction contracts are closed
for the original supported bodies. They are proposals; no production patch,
configuration change or deployment was made by this research.

All new native evidence is retained in the
[deferred ownership follow-up](../analysis/radare2/output/fnv_location_deferred_ownership_followup_20261007.txt).
Radare2 supplied the primary instructions and call references. Bounded reads
of the same verified PE supplied exact bytes and full native function decodes;
prospective payloads were decoded at their actual intervention addresses.
Misaligned discoveries, clipped function output and incorrect exploratory
constructor labels are explicitly excluded in the raw evidence.

The new targets are four-vertex setup loops. Each assigns a counter and local
pointer, decrements the counter five times, and advances that pointer four
times by 12 bytes. The body never dereferences the vertex buffer and calls
nothing. The subsequent native vertex operation remains outside the patch.
The reduction follows the actual instructions; it does not depend on assuming
that a vertex constructor is cheap or that an input object is immutable.

| Native owner and admission | Intervention, exclusive end | Original frame qualification | Native continuation |
|---|---|---|---|
| `0x00C47B50`, compound append after its existing capacity branches | `0x00C47BC1..0x00C47BE4`, 35 bytes | First 9 bytes establish EBP, reserve 0x6C bytes and save ECX at EBP-0x68 | `0x00C47BE4`; native vertex call remains at `0x00C47BEB` |
| `0x00C47D20`, admitted portal-construction branch | `0x00C47DD6..0x00C47E0B`, 53 bytes | First 15 bytes establish EBP, reserve 0x174 bytes and save ECX at EBP-0x16C | `0x00C47E0B`; native vertex call remains at `0x00C47E4D` |
| `0x00C33870`, plane-producer recomputation branch | `0x00C3391F..0x00C33954`, 53 bytes | First 17 bytes establish EBP, reserve 0x1BC bytes, save ESI/EDI and save ECX at EBP-0x1B8 | `0x00C33954`; native vertex call remains at `0x00C3395E` |

The respective native methods return with RET 8, RET 4 and RET 0x10.
These are instruction-window replacements within their existing frames;
they introduce no wrapper ABI and retain the original caller and return
discipline. The prospective replacement must reproduce all of the following
states before resuming, including the two local words even if later original
code does not read them:

| Intervention | EAX | ECX | EDX | Counter local | Pointer local |
|---|---|---|---|---|---|
| `0x00C47BC1` | 0xFFFFFFFF | EBP-0x10 | EBP-0x40 | [EBP-0x58] = 0xFFFFFFFF | [EBP-0x54] = EBP-0x10 |
| `0x00C47DD6` | EBP-0x10 | EBP-0x40 | 0xFFFFFFFF | [EBP-0xEC] = 0xFFFFFFFF | [EBP-0xE8] = EBP-0x10 |
| `0x00C3391F` | EBP | EBP-0x30 | 0xFFFFFFFF | [EBP-0xF0] = 0xFFFFFFFF | [EBP-0xEC] = EBP |

For each block, two LEAs construct the final addresses; XOR followed by
SUB 0,1 reconstructs the terminal counter and the original arithmetic flags;
two MOVs publish the same local words; JMP resumes the original continuation.
The final SUB matches the original terminal iteration. Subsequent MOV/JMP
instructions preserve its CF/PF/AF/ZF/SF/OF. All other registers, ESP, EBP,
non-arithmetic flags, vertex-buffer contents and x87/SSE state are unchanged
by the proposed block. The one-past pointer is never dereferenced by it.

The original executed budget is three setup instructions, four iterations of
eight instructions, and four instructions in the terminal iteration: 39.
The proposed budget is seven instructions, so each reached block saves
32 integer instructions, nine local reads and nine local writes. Padding is
jumped over. This is a deterministic instruction reduction, not an FPS or
elapsed-time estimate. `0x00C33870` already copies a cached 100-byte record
on its admitted reuse branch; the new reduction affects recomputation only
and must preserve that cache gate.

Full bounded native decodes cover `0x00C47B50..0x00C47D11`,
`0x00C47D20..0x00C487F4` and `0x00C33870..0x00C33CED`, exclusive ends.
Their internal edges enter each window only at its start or at the original
loop backedge; no indirect JMP appears in those bodies. In particular,
`0x00C47BA2` reaches the first window's start, while `0x00C33890` and
`0x00C33905` reach the third window's start. Radare2 xrefs corroborate the
identified edges but are not treated as complete arbitrary indirect-call or
foreign-provider coverage.

Native caller evidence places the first two methods below compound builder
`0x00B5F170`: four direct append calls and six direct portal-construction calls.
That builder has three discovered direct calls from `0x0045B070`, at
`0x0045B92A`, `0x0045BA08` and `0x0045BA6E`. The plane producer is also
called at `0x00C47C81` and from portal-building branches. These are concrete
construction paths, not proof of their population or frequency at Fairfax.
Do not conflate this builder with `0x00B5BA80`, the separate combination
operation reached by scene visibility callbacks.

Implementation can reuse the existing core-owned immutable instruction-patch
and transaction machinery. Prepare exact frame and complete-block signatures
for all selected sites, preflight every site before writing, apply one owned
transaction and preserve foreign code on rejection or rollback. Keep native
allocation, generation, cached publication and visibility calls at their
original addresses and stack locations. Installation remains restricted to
the core's quiescent pre-CRT activation boundary; patches would live until
process exit. No per-call guard, bridge, retained input, lock, allocation,
counter or diagnostic is required for these local reductions.

The new blocks' binary state contract does not qualify their installer or
actual native behavior. The implementation section below records the later
explicit authorization and static qualification. Qualification must
inspect the actual compiled descriptors/payloads, transactional failure and
compatibility behavior, affected tests, supported release build and startup
scope. Existing authorization for the earlier two AABB sites is not a general
waiver for these three new sites. No runtime outcome is claimed here.

### Implementation plan: three compound/portal setup reductions

This approved plan defines the implemented batch recorded below. It is limited
to the three four-vertex setup
blocks above. The native instruction-state contracts are sufficient to design
these local reductions. The broader ownership and numeric designs remain
outside this batch, with their unresolved research listed below.

**Configuration and ownership.** Add a separate core performance setting,
`performance.multibound_vertex_setup`, proposed default true. An explicit
user value must take precedence over the default. Keep the existing
`multibound_frustum_tests` setting and its two-site installer independent.
The new three-site transaction must neither own nor roll back those existing
patches. This provides independent control and prevents a conflicting portal
site from blocking the already available AABB reduction.

Append the new boolean/optional boolean to `PerformanceConfig` and
`RawPerformanceConfig`, preserving the existing fields' order and types.
Wire the established `Default` and `from_raw` paths without a migration,
legacy-key alias or additional parser. The shipped TOML description should
describe the user benefit in one sentence:

```toml
# Removes redundant setup work when building visibility bounds through portals.
multibound_vertex_setup = true
```

Do not add restart advice, testing commentary or tests that freeze this
editable value. Technical qualification belongs in this owning document.

| File | Planned change |
|---|---|
| `psycho-engine-fixes/src/mods/perf/multibound_vertex_setup.rs` | New cohesive module with three immutable frame signatures, three complete original/replacement block descriptors, state-contract comments and one startup installer |
| `psycho-engine-fixes/src/mods/perf/mod.rs` | Declare the module and expose its installer within the crate |
| `psycho-engine-fixes/src/startup.rs` | Call its installer immediately after the existing AABB setup configuration branch, at the established pre-CRT activation boundary |
| `psycho-engine-fixes/src/config.rs` | Append the setting, default and optional raw value; honor explicit false |
| `psycho-engine-fixes/config/psycho_engine_fixes.toml` | Add the setting with the concise user description above |
| This owning document and native evidence | Record the implemented scope, compiled qualification and outstanding acceptance without duplicating native dumps |

**Patch contents.** Reconfirm executable identity and address-sensitive
evidence before coding. Use the complete 35-, 53- and 53-byte original
windows at `0x00C47BC1`, `0x00C47DD6` and `0x00C3391F`.
Use the prospective seven-instruction replacements already decoded in the
raw evidence: their rel32 jumps reach `0x00C47BE4`, `0x00C47E0B`
and `0x00C33954`, respectively. Preserve the exact final-state table above.
Fill the remainder of each original window with unreachable padding; do not
execute that padding or move the native continuations.

The module documentation must identify the three owners, per-reached-block
32-instruction saving, full register/flags/local preservation, startup-only
installation, failure ownership and process lifetime. Every descriptor should
explain its distinct frame offsets and why its final SUB is necessary. No
generic assembly generator, runtime bridge, pointer cache or new shared hook
abstraction is needed. Native vertex and plane providers remain at their
original call boundaries with the same inputs.

**Admission and failure.** Reuse `CodeSignature`, `OwnedCodePatch` and
`ModificationTransaction`. Require the pre-CRT boundary and unfinished core
initialization. Preflight all three original frame signatures and all three
blocks before any write. An original block or the exact same replacement is
accepted by the established patch API; an existing replacement acquires no new
ownership. Any conflicting frame/block leaves the new group unapplied.

Apply the three patches in a single transaction and commit only after all
succeed. On a write failure, the transaction attempts to restore only this
group's acquired writes and reports restoration failure through the existing
logger. Never overwrite a changed foreign owner during rollback, promise
infallible rollback, or continue into a broader optimization as fallback.
Keep startup's established recoverable-error handling so an unavailable new
group does not prevent other independently installed performance features.

Use one stable `[MULTIBOUND_VERTICES]` tag: info for installed/disabled
configuration milestones, debug for the three qualified native addresses,
warn for a rejected group retaining existing code, and error for an application
or rollback failure. No gameplay-time logging, counters, configuration polling,
unpatching or event work belongs in this implementation.

**Qualification and acceptance.** Before production edits, establish the
new candidate's behavioral gate under root `AGENTS.md`: actual native startup,
visibility and portal traversal with the relevant workload, and the unchanged
baseline where required. Expected behavior includes normal load-to-gameplay,
the same object/portal visibility, and the existing native cached-record and
recomputation branches. The owner's general FPS observation does not establish
these new sites' baseline or acceptance. If the real boundary cannot be
exercised, implementation remains pending a separate explicit instruction
authorizing this named unreleased candidate without that baseline. Approving
this design alone must not be silently interpreted as that exception.

After authorized implementation, statically qualify the actual compiled
descriptor originals against the supported executable and decode the actual
embedded payloads at their native destinations. Confirm original frames,
complete lengths, final states, native call locations and continuations;
static decoding is not a behavioral test. Run available affected-core tests
through Wine with `--target i686-pc-windows-gnu`, then one release build for
`psycho-engine-fixes` and `psycho-engine-fixes-helper` using that explicit
target. Check formatting of changed Rust and `git diff --check`.
Do not add mirrored native fixtures, source assertions, synthetic engine
models or configuration-value tests.

The new setting, immutable descriptors and activation call are a concrete
pre-DeferredInit change. Apply the completely read
[startup-safety contract](nvse_startup_phase_safety.md): establish the
accepted artifact/source boundary and review only this batch's complete
footprint, including config layout and any import/TLS change caused by the
actual build. Keep the helper thin and dependencies, worker order and shared
library ownership intact. Static agreement does not supply its required
representative Proton load-to-gameplay acceptance.

Completion reporting must distinguish implemented/compiled qualification
from actual native startup, visibility and timing results. The operation
budget is 32 fewer integer instructions and nine fewer local reads/writes per
reached new block; do not convert it to an FPS prediction. No deployment,
packaging, release or commit is part of this planning request.

**Deferred work.** Keep the five rows in the deferred-optimization table
explicitly unresolved. Plane-loop reduction still needs receiver-specific
input exclusion and its FP adapter; pass refresh still needs list/eligibility
and output ownership; full light sorting still needs shared score/input/list
exclusion; transparent reuse still needs current bound lifetime/coherence and
numeric state equivalence; compound packing still needs initialized-prefix
compatibility, current-object lifetime and allocator-order qualification.
None is a fallback or an additional hook in this batch.

### Implemented candidate: compound/portal vertex setup

The owner approved proceeding with this named plan and explicitly requested
enabled-by-default configuration after the unreleased, static-only
implementation boundary was stated. This authorizes the three setup reductions
without a game-runtime baseline. It does not establish runtime acceptance or
authorize deployment, packaging, release or a commit.

The core now owns
[`multibound/vertex_setup.rs`](../psycho-engine-fixes/src/mods/perf/multibound/vertex_setup.rs).
`performance.multibound_vertex_setup` defaults to true in both the Rust
configuration and shipped TOML; an explicit value takes precedence. Missing
keys use the established default path. The existing two AABB setup sites and
their setting remain independently owned.

| Native owner | Complete patch window | Original continuation |
|---|---|---|
| Compound append `0x00C47B50` | `0x00C47BC1`, 35 bytes | `0x00C47BE4` |
| Portal compound builder `0x00C47D20` | `0x00C47DD6`, 53 bytes | `0x00C47E0B` |
| Portal plane producer `0x00C33870` | `0x00C3391F`, 53 bytes | `0x00C33954` |

Each embedded replacement implements the full final-state table above with
seven integer instructions, including a direct jump over unreachable padding.
It removes 32 executed instructions, nine local reads and nine local writes
per reached block. This is a deterministic instruction/memory-operation
budget, not an executable benchmark or FPS prediction. The third site's
existing cached-record branch still bypasses recomputation. Vertex generation,
plane generation and subsequent provider calls remain outside the patches.
No gameplay-time bridge, allocation, lock, telemetry or event work was added.

Installation runs after the existing AABB branch at core activation. It requires
the pre-CRT boundary and unfinished core initialization. All three exact entry
frame signatures and all three complete windows are admitted before any write.
The existing patch API accepts exact replacements without acquiring ownership;
conflicting bytes reject installation. One independent transaction owns newly
applied writes, commits only after all three succeed, and attempts reverse
ownership-aware restoration on failure. Rollback cannot promise recovery from
memory/protection failure and never overwrites a changed foreign owner. The
startup caller reports an unavailable group and continues its established
independent feature installation. Successful patches live until process exit.

**Static qualification.** Executable identity and aligned native entry/loop
instructions were reconfirmed through the radare2 MCP. The release DLL's actual
compiled frame and original-block slices match the supported executable; all
three payload lengths and decoded rel32 destinations match the table. The
complete compiled installer checks all six descriptors before its first apply
call, reaches commit only after three successful apply calls, and routes apply
errors through transaction drop. The unchanged shared patch/transaction source
supplies exact-byte admission, write revalidation and restoration ownership.
These are source/binary proofs, not exercised native failure scenarios.

The affected core suite passes through Wine, and the core/helper release build
passes for `i686-pc-windows-gnu`. Changed Rust formatting and document/diff
checks pass. No configuration-default tests, mirrored native fixtures or
synthetic engine behavior tests were added. Native reconfirmation, compiled
descriptors, payload decoding and complete installer evidence are preserved in
[implementation evidence](../analysis/radare2/output/fnv_compound_vertex_setup_implementation_contract_20261007.txt).

The new setting, immutable descriptors and activation call change the
pre-DeferredInit footprint. The helper and shared libraries were not edited.
The new core/helper artifacts retain the pre-change local artifacts' imports,
TLS callback identities/template extent, CRT initializer identities and export
names. Existing configuration fields retain their source order and types; the
new optional field uses the current parser. This comparison does not map those
local artifacts to the last accepted gameplay artifact and does not prove
startup compatibility. At implementation qualification, actual Proton
load-to-gameplay, visibility, portal traversal, native cached/recomputation
behavior and timing had not been exercised by the agent. The later
[owner session evidence](#owner-session-evidence-after-implementation) confirms
installation and continued activity, not full native equivalence or timing.
Runtime and release acceptance remain outstanding. The five broader designs
below remain deferred with their explicit ownership/numeric gaps.

### Deferred ownership: contracts narrowed by the follow-up

The broader designs below still have material gaps. This follow-up closes
specific provenance and index questions rather than classifying a whole
subsystem as immutable.

**Plane arguments and publication.** Multibound-node visibility
`0x00C46F60` passes culler +0x2C to shape slot +0x9C at
`0x00C4702A` and `0x00C47081`. Compound shape-program dispatch
`0x00C493A0` instead passes compound +0x30 for its base test, or
`compound[+0x08] + 100 * record_index` for program tests. Those records
reach +0x9C or +0xA0 depending on the program operation. The plane input is
therefore not one universal heap allocation or an assumed camera global.

`0x00C4F070` publishes camera +0x0C before calling `0x00A694A0`
at `0x00C4F0C1`, then reaches root visibility. `0x00A694A0` copies
seven camera-frustum DWORDs to culler +0x10, calls `0x00A74E10`
with output culler +0x2C, and sets its active mask at culler +0x8C to 0x3F.
The complete `0x00A74E10..0x00A755C6` body writes six plane records
through separate DWORD stores. This publisher is not an atomic snapshot or
an ownership barrier.

For compound base planes, `0x00C47980` supplies camera +0xDC and
camera +0x68 to the same publisher with output compound +0x30, then resets
compound program/count state and copies camera position to +0x94.
The admitted native `0x00C33870` paths either copy a cached 100-byte
record or write plane data and its mask into the supplied output. Compound
append/construction passes array-backed records to it. Array growth through
`0x00C4A070` can replace that backing storage. Initial allocation and
record construction do not exclude later resize or publication.

The remaining AABB ownership question is now receiver-specific: establish
exclusion from camera/culler reassignment for inline inputs, and from compound
base publication, portal-record publication and array replacement for the
compound inputs. The native call sites and producer bodies do not establish
those objects' complete scheduler ownership or all installed providers.
Do not retain plane values across the altered loop until that interval is
proven. The independent full-state setup reductions above retain none.

**Membership roots and eligibility.** `0x00B5D300` takes the scene in
ECX and a light wrapper as its one stack argument. Its inspected reassignment
paths invoke geometry/shape virtual methods and call `0x00BA0110` for
selected objects. It has five discovered direct call instructions across
four callers: shadow preparation `0x00871290`, movement-gated
`0x00B5D930`, light addition `0x00B5ECA0` twice, and drain
`0x00B5FD60`. This replaces an unspecified writer root with actual native
owners; it does not prove those callbacks or scene receivers are exclusive.

The drain enters synchronization at `0x00B5FD90` with global
0x011F9EA0 before consuming additions and updates. Its non-shadow addition
route calls `0x00B5ECA0` at `0x00B5FDBE`; its non-dynamic update route
calls `0x00B5D300` at `0x00B5FDEF`. By contrast, shadow preparation
obtains scene zero through `0x00450B80`, whose actual implementation reads
`0x011F91C8 + 4 * scene_index`, and calls reassignment at
`0x008718EC`. It can then call `0x00BA0110` at `0x0087190E`
and finalize at `0x00871916`. One synchronized caller cannot supply a lock
contract for the separate shadow-preparation caller or the pass iterator.

The actual pass iterator `0x00B70600` checks a WORD at wrapper +0x110,
the native-light pointer at +0xF8 and its APP_CULLED flag at +0x30, and
wrapper BYTE +0xEC. The constructor initializes +0x110 with a WORD store
at `0x00B9FF15`; existing visibility-update evidence supplies a later
writer. Stable list membership alone is consequently insufficient for
one-walk equivalence. Close the wrapper/native-light lifetimes and eligibility
writers as well as the list and output-array intervals. The movement helper's
different status access must not replace the iterator's actual WORD check.

**Snapshot initialized and consumed indices.** The complete save
`0x00C49050` and restore `0x00C49100` bodies now define the exact
index rule. Save allocates four times compound +0x10, writes snapshot word
zero from compound +0x90, and starts index i at one. It writes word i from
record `(i-1)` +0x60 only while both signed comparisons admit
`i < compound[+0x24] + 1` and `i < compound[+0x10]`. Both fields are
reread inside the loop. Restore writes the base word, applies the same
current signed bounds to its reads, and then frees the snapshot.

For an admitted stable domain `1 <= Q <= 4` and `0 <= L <= Q-1`,
where Q is capacity +0x10 and L is record count +0x24, exactly L+1
snapshot words are initialized. More generally, with stable positive signed
capacity and nonnegative count whose +1 does not overflow, the initialized
count is `1 + min(L, Q-1)`. Capacity alone is not initialized-word count.
For example, Q=4 and L=0 initializes only the base word; Q=4 and L=2
initializes three words. A packer must never inspect the unused allocation
tail or turn its unspecified contents into initialized mask values.

The native `0x00C47B50` append guard grows when `L+1 >= Q` before
adding its record, leaving a spare snapshot slot on its admitted arithmetic
path. This proves that writer's local bound, not every other writer's invariant.
An accepted callback may change the current compound or its bounds. A private
restore can use only indices that were saved and whose native consumption is
qualified; entry capacity four is not enough. On the isolated original rejected
predicate route, the previously proven structural purity closes synchronous
limit/pointer mutation inside that predicate, while external ownership and
installed-provider contracts remain open. Allocation deferral still needs its
separate ordering, recovery and FP qualification before any mask mutation.

### Deferred optimizations: exact research needed

These operations remain in the performance scope, but their implementation
must not be bundled into the first batch. Research may continue independently
while the proven local changes are implemented. A closed result for one row
does not qualify the others.

| Deferred operation | Evidence already usable | Research required before its production implementation |
|---|---|---|
| Stronger AABB extreme-corner plane loop | Native corner generation completes before `0x00C38866`; using the produced buffer ends shape retention. The bounded numeric domain and terminal corner-7 replay are recorded. Inline culler, compound base and array-backed plane arguments now have concrete publishers. | Close exclusion for the specific inline camera/culler inputs and compound base/portal-record/array inputs over the changed read interval, including installed providers. Qualify the exact admission-state adapter and original-frame side-call bridge at `0x00C388E8`, including x87 control/tag/exception and terminal instruction/data addresses. Validate the Cartesian pattern from actual generated corners; do not require assumed immutable basis globals. Account for guard cost. |
| One-walk dirty-pass refresh | The no-growth branch at `0x00BB4F7A..0x00BB500A`, full-DWORD property count bound N <= 254, byte capacity C >= N+1, iterator ABI and output allocation/retirement routes are known. Reassignment now has concrete shadow, movement, addition and drain callers; eligibility reads are explicit. | Establish current list/wrapper/native-light lifetime and exclusion for the admitted pass interval, including WORD status, APP_CULLED and shadow-byte writers; qualify live nonaliasing output allocation/provider. Complete receiver/scheduler provenance for the distinct writer routes. Prove slot-0 and output/count publication with the exact adapter. Sharing enumeration across multiple passes additionally requires the longer interval and 1016-byte scratch/stack contract; the narrow branch does not prove it. |
| Full lighting-property merge-sort upgrade | Actual sorter/scorer ABI, finite pre-write score admission, list/fence rules, native terminal comparison and mutation roots are recorded. | Close exclusion for shared wrapper score +0x0C, current score inputs and list membership over the altered comparison/relink schedule. Trace insertion/removal/marker paths and their scheduler ownership. The node-pool mutex and accumulator +0x200 lock do not supply that exclusion. Then qualify stable ordering, exceptional-domain fallback before mutation, terminal native math state and small-input guard cost. Preserve the existing score-reuse implementation until this is closed. |
| Transparent merge-head numeric reuse | `0x00B98B20` supplies the exact input reads and x87 order; cached numeric tuples avoid future dereferences through stale bound identities. | Prove current geometry/bound lifetimes and coherent read intervals for both depth modes. Preserve the shared camera acquisition and separate nonzero-mode bound reads. Qualify the exact key adapter, mixed cached/native comparisons, control/exception and diagnostic FP-address state, and stable merge/cleanup boundaries. Inspect guard loads versus saved arithmetic; equal numeric input bits alone do not prove the complete native state contract. |
| Compound snapshot storage and rejected-object packing | Native `0x00C491A0` predicate structural purity, mask layout, packing windows, native current-pointer restoration and native/Psycho recovery distinction are recorded. Save/restore index rules and the initialized-prefix formula are now explicit. | Close stable entry metadata and actual current culler +0xC0 restoration/lifetime, including compatibility of consumed indices with the initialized prefix across callbacks. For private storage across accepted callbacks, close structural replacement and recursion/stack bounds through the actual child/accumulator/shader routes. For rejected-object packing with allocation deferred on acceptance, qualify the actual installed allocator's ordering, cold/recovery/failure and compiled FP contract before mask mutation. Psycho heap identities are opaque; native capacity fields cannot be used for them. Accepted callbacks keep native snapshots until independently qualified. |

For these rows, preserve complete raw native bodies/caller evidence and update
the owning contracts when a named gap closes. Do not infer exclusion from an
empty xref list, a class name, a header check or an unrelated critical section.
If the proposed optimization itself causes a longer ownership interval or
changes recovery order, redesign that interval before adding a global cache
or a blocking lock.

### Loop reductions that preserve native read schedules

The [loop continuation evidence](../analysis/radare2/output/fnv_loop_optimization_continuation_20261010.txt)
closes four additional local reductions across six intervention sites. These
are new proposals, separate from the implemented vertex-setup feature. They
optimize compound-mask handling and traversal without retaining scene inputs,
replacing floating point arithmetic, moving allocator calls or changing child
dispatch.
The larger five reuse designs in the table above remain separate.

**Selection rule.** Preserve the native engine-memory read/write sequence and
the existing call boundaries. Forward values only inside an uninterrupted
integer block, through registers whose complete outgoing values are proved.
The removed loads read private locals in the current native frame; no engine
field is assumed immutable. This avoids adding the worker-exclusion and
cross-callback lifetime requirements of the broader snapshot proposals.
Native valid-object, allocation and frame contracts still apply; this is not
a guard for already-invalid engine pointers or arbitrary middle-block entry.
These are replacements inside native functions, with no new FFI bridge or
stack reservation. Save retains its no-argument RET, restore its RET 4,
sphere/plane its RET 8, and all three program dispatchers their RET 4. Their
ECX receiver, existing arguments, saved nonvolatile registers and native
cleanup discipline remain unchanged.

| Owner and intervention | Native work | Qualified prospective work | Saving per reached block |
|---|---|---|---|
| Mask save `0x00C49050`, body `0x00C490CD..0x00C490F6` | 14 integer instructions, including six stack reads | 11 instructions, three stack reads; original backedge `0x00C490A5` | Three instructions and three private-local reads |
| Mask restore `0x00C49100`, body `0x00C4914E..0x00C49177` | 14 integer instructions, including six stack reads | 11 instructions, three stack reads; original backedge `0x00C49126` | Three instructions and three private-local reads |
| Sphere/plane mask helper `0x00C4A790`, repeated comparison `0x00C4A801..0x00C4A807` | Repeats an equality comparison against private local -0x08 and executes its conditional branch | One direct jump to `0x00C4A807` using the already-established equality | One instruction and one private-local read |
| Compound program dispatchers `0x00C491A0`, `0x00C493A0` and `0x00C49560`; windows below | Recompute `12 * index` for the second and third live tag reads | Retain the invocation-local offset in EAX or EDX; preserve all three current array/tag reads | Two instructions and one private-local read when reaching the second check; four instructions and two private-local reads when reaching the third |

Range ends are exclusive. The first two windows are exactly 41 bytes; their
32-byte useful payloads end in a short backward jump, leaving nine unreachable
NOP bytes. The third window is six bytes: `EB 04 90 90 90 90`; its four NOPs
are also unreachable. Savings describe these blocks, not their complete loops
or elapsed time. If save and restore respectively visit Ks and Kr record
masks, their combined saving is `3 * (Ks + Kr)` instructions and the same
number of private-local reads. No fixed capacity, unchanged callback count,
four-slot assumption or FPS prediction is needed for that budget. The restore
stack-read totals include its unchanged snapshot-pointer argument load.
The bound dispatch window is 80 bytes, with 68 useful bytes followed by 12
unreachable NOPs. The shape and portal windows are each 83 bytes, with 71
useful bytes and the same 12-byte unreachable tail. Their combined saving is
`2 * (D2 + D3)` instructions and `D2 + D3` private-local reads, where D2 and
D3 count visits to the second and third tag checks across the three owners.
These visits need not observe the same live array/tag value.

**Mask-save state proof.** Let i be [EBP-0x0C], T be [EBP-0x24], B be
[EBP-0x04], R be `T[+0x08] + 100 * (i-1)` with native 32-bit arithmetic,
and M be `R[+0x60]`. The original body loads i twice, reloads R from
[EBP-0x1C] and reloads M from [EBP-0x20]. No call or intervening write changes
those locals. The prospective block loads i once into EAX, calculates R in
EDX, preserves the store of R to [EBP-0x1C], loads M into EDX, preserves the
store of M to [EBP-0x20], loads B into ECX and writes M to `B[i]`.

At the backedge both sequences have EAX=i, ECX=B and EDX=M. Both local stores
and the snapshot store have identical values. The nonprivate accesses remain,
in order: read T+0x08, read R+0x60, write B[i]. The final flag-writing
instruction is the same pointer ADD with the same operands; later MOVs and
JMP do not change flags. Using LEA for i-1 instead of SUB therefore changes
no outgoing flag. All other registers, ESP/EBP and floating point state are
untouched. The original increment and both signed limit/capacity comparisons
remain outside the window and continue to reread native metadata.

**Mask-restore state proof.** Let i be [EBP-0x08], B be the stack argument
[EBP+0x08], T be [EBP-0x1C], M be B[i], and R be the corresponding current
record address using the same native arithmetic. The prospective block keeps
i in EAX, obtains M in ECX and stores it to [EBP-0x18]. It then computes R
in EAX, stores R to [EBP-0x14] and writes ECX to R+0x60.
The original and proposed outgoing states are EAX=R, ECX=M, EDX=T, with both
private locals and the engine mask store preserved. The nonprivate accesses
remain, in order: read B[i], read T+0x08, write R+0x60. Their pointer ADDs
have identical operands and flags despite different destination registers.
ESP/EBP, the other registers and all floating point state remain unchanged.
The current-pointer selection in the native caller, base-mask restoration,
increment/bounds loop and final getter/free calls are unchanged.

**Repeated-comparison proof.** The first gate at `0x00C4A7F4` stores the
side helper's EAX result into [EBP-0x08], compares that local with one, and
branches from `0x00C4A7FB` to `0x00C4A801` only on equality. There is no
intervening call or local write. The second identical comparison must therefore
produce the same flags and cannot take its JNE. A direct jump skips only that
redundant comparison/branch. On this admitted edge, CF=0, PF=1, AF=0, ZF=1,
SF=0 and OF=0 before and after; all other state is untouched. The original
mask load/write and subsequent loop remain in place. The original side call
at `0x00C4A7EF`, its frame and every FP instruction/address remain unchanged,
including when a downstream provider returns the equality result.
No scalar arithmetic admission or side-provider purity claim is needed for
this integer-only reduction: the original call and its returned state remain
in place.

**Compound-program state proof.** At `0x00C49277`, the native block loads
the current index from [EBP-0x1C] and computes its native 32-bit product with
12 into EAX. The first tag check reads the current array pointer at receiver
+0x18 and compares its record tag with two. If it does not exit, the native
block reloads that same private index and recomputes the same product before
reading the current array pointer again and comparing the tag with three.
After another nonterminal result it stores zero to [EBP-0x1D], repeats the
same private-index calculation a third time, rereads the current array pointer
and tag, stores that tag at [EBP-0x60], and dispatches seven/eight/other.

There is no write to [EBP-0x1C], call or EAX modification between the first
product and the point where the third tag read replaces EAX. Both later
MOV/IMUL pairs can therefore be removed. The intervening receiver-local loads,
three live array-pointer reads, three tag reads, and both private stores remain
in their native order. This does not collapse live tags into one cached switch
value: a different tag at the second or third read still follows the original
branch. At either terminal exit, EAX is the original product, ECX is the
receiver, EDX is the most recently read array pointer, and flags are from the
same tag comparison. At seven/eight/other exits, EAX is the third live tag,
ECX/EDX and private stores are identical, and flags come from the same final
comparison. Removed IMUL flags are overwritten by CMP before any exit.
All other registers, ESP/EBP and FP state remain unchanged.

The complete native owner supplies one ordinary entry at `0x00C49277`,
including its backedge from `0x00C4936B`. The replacement's two terminal
branches still reach `0x00C49370`; its remaining exits are `0x00C492C7`,
`0x00C492FF` and `0x00C49335`. No side call is moved: predicate calls at
`0x00C492F5` and `0x00C4932D` retain their addresses, arguments and states.
The arithmetic proof uses native 32-bit multiplication, including overflow,
and does not assume a program size, tag range or immutable engine array.

The other two program dispatchers were independently decoded in full and
qualified against their actual frame/window bytes. Their private index is
[EBP-0x0C], and the live offset is EDX until the third tag read overwrites
it. EAX remains the receiver and ECX the most recently read array pointer.
Each retains both zero/tag stores, all engine reads, all comparison flags,
the loop backedge and every downstream call at its original address. This
conclusion comes from those bodies and payloads, not from substituting one
function's layout for another.

| Dispatcher | Complete window; useful/padded lengths | Receiver local; zero/tag locals | Terminal destination; seven/eight/other destinations | Original backedge; unchanged calls after dispatch |
|---|---|---|---|---|
| Bound `0x00C491A0` | `0x00C49277..0x00C492C7`; 68/12 bytes | -0x54; -0x1D/-0x60 | `0x00C49370`; `0x00C492C7` / `0x00C492FF` / `0x00C49335` | `0x00C4936B`; `0x00C492F5`, `0x00C4932D` |
| Shape `0x00C493A0` | `0x00C4940D..0x00C49460`; 71/12 bytes | -0x28; -0x0D/-0x30 | `0x00C49539`; `0x00C49460` / `0x00C494AB` / `0x00C494FE` | `0x00C49534`; `0x00C494A4`, `0x00C494EF` |
| Portal `0x00C49560` | `0x00C495C0..0x00C49613`; 71/12 bytes | -0x1C; -0x0D/-0x20 | `0x00C496DD`; `0x00C49613` / `0x00C49666` / `0x00C496A2` | `0x00C496D8`; `0x00C4965C`, `0x00C49690` |

All three compiled prospective windows have five verified outgoing branch
destinations: two terminal branches plus seven/eight/other. Their call-free
windows contain no lock, ownership transfer, exception frame change, floating
point instruction or scene mutation. Predicate callbacks remain entirely
outside the changed windows, including the shape's virtual providers.

The actual instructions at `0x00C4A7FF` and `0x00C4A7AE` are unreachable
jumps on the inspected ordinary native routes, not padding. Neither supplies
an additional native entry into the repeated comparison. Complete bounded
owner decoding supplies the branch proof; empty MCP xrefs are only supporting
discovery evidence and do not exclude arbitrary foreign/computed entries.

**Installation contract for later implementation.** Use six exact owned
patch windows and one independent startup transaction in Psycho. Require the
established quiescent pre-CRT activation boundary. The nine-byte entry/frame
signatures below identify `0x00C49050`, `0x00C49100`, `0x00C4A790`,
`0x00C491A0`, `0x00C493A0` and `0x00C49560`; they are not sufficient
admission by themselves:

```text
save:    55 8B EC 83 EC 24 89 4D DC
restore: 55 8B EC 83 EC 1C 89 4D E4
helper:  55 8B EC 83 EC 10 89 4D F0
program: 55 8B EC 83 EC 64 89 4D AC
shape:   55 8B EC 83 EC 3C 89 4D D8
portal:  55 8B EC 83 EC 24 89 4D E4
```

Require the 13-byte predecessor gate at `0x00C4A7F4`:
`89 45 F8 83 7D F8 01 74 04 EB 22 EB 1E`. The third patch depends on that
specific incoming equality proof, so checking its six-byte window alone is
insufficient. Close that admission gap by covering every complete owner body:

| Owner | Complete body, exclusive end | Original body length |
|---|---|---|
| Save | `0x00C49050..0x00C490FD` | 173 bytes |
| Restore | `0x00C49100..0x00C49196` | 150 bytes |
| Sphere/plane | `0x00C4A790..0x00C4A833` | 163 bytes |
| Bound program | `0x00C491A0..0x00C49391` | 497 bytes |
| Shape program | `0x00C493A0..0x00C4955A` | 442 bytes |
| Portal program | `0x00C49560..0x00C496FE` | 414 bytes |

For each owner, preflight its complete entry-to-window prefix and
window-end-to-return suffix using two immutable `CodeSignature` descriptors,
then its window using `OwnedCodePatch::verify()`. The raw evidence retains
every exact prefix/window/suffix byte partition. This covers the frame,
predecessor, native local setup, incoming branches, remaining bounds and calls,
and return without a duplicate full-body array or a new admission framework.
Only the exact native window or the exact researched replacement is admitted;
all other owner bytes must remain native. The helper prefix includes its entire
13-byte predecessor gate. This rejects a changed native owner branch or frame
even when the patch window alone still matches.

Verify all 12 signatures and six windows before any write, then apply the six
patches through one independent transaction. Preflight covers 1839 native
bytes; application retains the existing window revalidation. These fallible
reads and allocations remain cold startup work; there is no per-call
capability scan or scene read. Reject conflicting owner bytes and retain the
existing code. Keep equivalent existing patches unowned and restore only
acquired writes on failure. Do not hook a vtable,
replace an allocator, infer a heap layout, change reference counts or add
per-iteration guards. A provider detouring an entry keeps its own path; foreign
middle-block contracts are not admitted by the intact native-entry proof.

**Qualification boundary.** The supported executable identity, complete
native bodies, frames, incoming native edges, all outgoing registers/flags,
private writes, nonprivate access order, calls and loop bounds are now closed
for all six sites in these four proposals. The actual separately assembled
payloads have been decoded at their native destinations, with verified window
lengths, padding and branch targets. This is prospective binary qualification,
not a production installer test or a behavioral result. Implementing still
requires authorization
for this separate batch and the applicable Psycho acceptance boundary, followed
by actual compiled-descriptor/installer qualification and affected checks.
No production file was changed by this research.

There is no remaining native-data, arithmetic, allocator-order or callback
ownership research prerequisite for this local six-site batch. The complete
owner-byte admission above is part of that conclusion, not an optional future
hardening step. Compiling and qualifying the actual production descriptors,
startup installer and accepted artifact remains implementation work. This
conclusion does not qualify any of the five broader reuse designs below, and
it does not identify the consumer responsible for the owner's FPS drop.

### Broader reuse designs: ownership remains a prerequisite

The continuation also follows the concrete writers behind the five open rows.
It does not establish their mutual exclusion, and it does not treat an
unobserved race as a reported gameplay defect.

- Property membership reaches marker insertion at `0x00B718C8`/`0x00B718D2`,
  ordinary insertion at `0x00B715A8`/`0x00B715D6`, and retirement at
  `0x00B71600`. Complete `0x00B5B260` and `0x00B5B410` brackets call marker
  insertion, traverse current light candidates and call membership retirement;
  their direct roots remain `0x00B5C490`, `0x00B5DAC0` and `0x00B5C5C0`.
  Neither bracket encloses that interval in the node-pool lock. This settles
  their local locking question, not scheduling of every receiver.
- Iterator eligibility has independent writers. `0x00B9E970` publishes the
  WORD at wrapper +0x110 at `0x00B9EF09`, and dirties affected properties at
  `0x00B9EEA9`. Its callers are shadow preparation `0x0087184A` and scene
  traversal `0x00B5E915`. `0x00B9DCB0` publishes the shadow BYTE at +0xEC
  at `0x00B9DD76`; its discovered direct callers are `0x00B5C450`,
  `0x00B5CBD0` and `0x00B5CD00`. Scene visibility also sets/clears native
  APP_CULLED at `0x00B5FAB9`/`0x00B5FCDA`; `0x00B5CBD0` clears it at
  `0x00B5CC57` on its existing-wrapper route. Lock acquisition at
  `0x00B5CC22` belongs to its new-wrapper route and does not enclose that
  existing-wrapper write. The pass iterator takes none of those locks.
- Shared score +0x0C remains written at `0x00B9DCA3`. The sort's copied
  bound is invocation-local, but wrapper/native-light position, radius, primary
  scene offsets and membership are not thereby pinned. Neither a finite-key
  prepass nor a terminal comparator replay excludes a competing writer.
- Transparent sorting's complete comparator still copies the camera vector
  once per pair and separately resolves center/radius bounds in nonzero mode.
  A numeric tuple avoids later use of a stale cached pointer, but reading an
  equal tuple is not a lifetime/coherence guarantee for the current dereferences.
  Any key adapter additionally needs its exact x87 store/pop/control/exception
  and diagnostic-address proof. No such production adapter is represented by
  the prospective integer patches above.
- Compound child dispatch still reaches concrete culler-state mutation:
  `0x00B5F9B0` clears +0xC0 at `0x00B5FB8F`/`0x00B5FC88` and destroys its
  local compound at `0x00B5FCA0`. `0x00C46F60` restores mode +0x90 at
  `0x00C47135`; that is not restoration of +0xC0 or backing arrays.
  These are reachable native behaviors, not proof that they execute inside
  the owner's particular snapshot bracket. Packed rejection must additionally
  handle allocation order: native recovery can call engine owners, while
  Psycho's failed allocation can reclaim owned storage, retry, sleep and finally
  return null. Moving a fallible allocation after mask mutation cannot obtain
  success from a header check. The local loop reductions leave that order intact.

For the five broader rows, the exact missing evidence remains the relevant
receiver's lifetime and scheduler exclusion over its altered read/relink
interval, or a redesigned intervention that preserves those original intervals.
The AABB row also needs its plane-input interval; the numeric/control and
provider/adapter requirements in the earlier table remain explicit. Known
writers plus a caller list do not prove that interval. Arbitrary installed
providers cannot inherit the supported executable's purity by resemblance.
Those designs cannot honestly be marked implementation-ready on this evidence.
The existing
[`NativeRange` admission](../psycho-engine-fixes/src/mods/perf/native/mod.rs)
explicitly separates matching code bytes from object lifetime and concurrent
writer exclusion. Adding more byte ranges does not close these data-ownership
gaps. The available xNVSE `NiCullingProcess` declaration supplies layout and
dispatch names, not a scheduler/lifetime contract for the additional compound
state; it cannot supply the missing proof either.

Receiver-specific provenance also remains necessary for plane publishers.
The current direct-call map has 17 calls to `0x00A694A0` and six to
`0x00C47980`; those counts do not identify a common receiver or exclusive
scheduler. The complete `0x00C4F070` entry assigns camera +0x0C, invokes
`0x00A694A0` at `0x00C4F0C1`, and may call the accumulator's virtual +0x8C
with that camera at `0x00C4F168` before root dispatch at `0x00C4F171`.
It has no enclosing ownership lock. That callback prevents treating the whole
entry as pure; its position before the root does not itself prove a mutation
during an AABB predicate. The raw capture preserves both distinctions.

Two publisher receivers now have a more specific contract. In
`0x00B9C020`, the calls at `0x00B9CAF7` and `0x00B9CB26` both target one
invocation-local stack culler, rather than fetching a persistent global culler.
Taking S as ESP after constructor `0x00B9CAD2` returns, the object is S+0x144;
the camera stores at S+0x150 update its +0x0C before each call. Each argument
push precedes `LEA ECX,[ESP+0x148]`, resolving to that same object. The
resulting plane/mask block at S+0x170 is copied as 25 DWORDs into S+0x1D4 and
S+0x23C at `0x00B9CB0F` and `0x00B9CB3E`. This closes the receiver
provenance for those two writer sites and separates their private output
buffers from the unresolved render culler inputs. It does not establish
ownership or scheduler exclusion for the other 15 publisher contexts.

The four local reductions above have closed native intervention contracts
without assuming that the five ownership questions have been answered.

The first batch's completion does not mean the Fairfax bottleneck is identified
or that all five deeper designs are ready. Its concrete deliverable is a
bounded local reduction whose native intervention contract is already proven;
the table defines the next research for further reductions.

## Implementation plan: complete remaining optimization set

This plan covers the four newly closed local reductions across six native
sites and all five broader optimization families. It preserves the existing
score-reuse, sequential-scan, AABB setup and vertex-setup implementations.
The owner subsequently approved implementation of the named six-site local
batch and explicitly requested default-on configuration; its implemented
contract is recorded below. The five broader packages retain their individual
research gates. Explicit user values continue to take precedence. Packaging,
installation and commits are outside this implementation authorization.

The supported executable identity is recorded in
[Executable identity and evidence interpretation](#executable-identity-and-evidence-interpretation).
The [six-site contracts](#loop-reductions-that-preserve-native-read-schedules),
[deferred-contract table](#deferred-optimizations-exact-research-needed) and
[raw continuation evidence](../analysis/radare2/output/fnv_loop_optimization_continuation_20261010.txt)
are the implementation inputs. Matching instruction bytes is code admission,
not proof of object lifetime, exclusion, runtime acceptance or FPS attribution.

### Scope, files and delivery order

Each row is independently owned. A blocked broader design does not block the
closed local batch, and a successful local batch does not qualify the others.
The first batch introduces no retained-input interval. The remaining numbered
packages define independent research and implementation sequences, without
evidence of their relative frame-time impact. Rows 2 through 6 can proceed
only after their individual contracts close.

| Order | Work package | Core production owner | Configuration | Current entry condition |
|---|---|---|---|---|
| 1 | Mask-save/restore forwarding, redundant sphere/plane comparison and three program-index reductions | Implemented `perf/multibound/loop_bookkeeping.rs` | `performance.multibound_loop_bookkeeping`, default true | Native and compiled code contracts qualified; owner log confirms installation and subsequent session activity; native visibility, failure recovery and timing remain unverified |
| 2 | One-walk dirty-pass refresh, then shared enumeration across qualified passes | New `perf/lighting_pass_refresh.rs` | New `performance.lighting_pass_refresh`, default true when implemented | List, eligibility, output ownership and exact adapter still unresolved; sharing also needs a longer interval and stack proof |
| 3 | Full stable lighting-property merge sort | Extend existing `perf/light_property_scores.rs` | Existing `performance.light_property_score_reuse` | Shared score/input/list exclusion and terminal native math state still unresolved |
| 4 | Stronger AABB plane testing using generated extrema and terminal corner replay | New `perf/multibound_plane_tests.rs` | New `performance.multibound_plane_tests`, default true when implemented | Plane lifetime/exclusion, provider capability and original-frame state adapter still unresolved |
| 5 | Transparent merge-head numeric reuse | New `perf/transparent_pass_sort.rs` | New `performance.transparent_pass_sort`, default true when implemented | Current operand lifetime/coherence and exact mixed-path x87 adapter still unresolved |
| 6 | Compound snapshot allocation removal: rejected-object packing and separately qualified accepted-object local storage | New `perf/compound_frustum_culling.rs` | New `performance.compound_frustum_culling`, default true when implemented | Allocation ordering, current restoration target, callback ownership and recursion/storage contracts still unresolved |

These are proposed module and setting names, except the existing score owner
and setting. Add each new field/module only with its implemented operation;
do not publish empty settings for gated designs. No helper, Syringe, OMV,
allocator, third-party mod or shared-library redesign is part of this plan.

### 1. Six-site native loop bookkeeping

**Production changes.** Add one focused module with six immutable
`OwnedCodePatch` descriptors, 12 immutable `CodeSignature` descriptors and one
installation entry point. Use the exact supported prefix/window/suffix
partitions retained in the raw evidence. Do not derive expected bytes from the
running process or substitute nine-byte frame checks for complete ownership.

| Patch owner | Owned window, exclusive end | Replacement layout | Required native continuation |
|---|---|---|---|
| Save `0x00C49050` | `0x00C490CD..0x00C490F6` | 32 useful bytes and nine unreachable NOPs | Backedge `0x00C490A5` |
| Restore `0x00C49100` | `0x00C4914E..0x00C49177` | 32 useful bytes and nine unreachable NOPs | Backedge `0x00C49126` |
| Sphere/plane `0x00C4A790` | `0x00C4A801..0x00C4A807` | Two-byte jump and four unreachable NOPs | `0x00C4A807`; predecessor equality gate remains intact |
| Bound program `0x00C491A0` | `0x00C49277..0x00C492C7` | 68 useful bytes and 12 unreachable NOPs | All five researched exits |
| Shape program `0x00C493A0` | `0x00C4940D..0x00C49460` | 71 useful bytes and 12 unreachable NOPs | All five researched exits |
| Portal program `0x00C49560` | `0x00C495C0..0x00C49613` | 71 useful bytes and 12 unreachable NOPs | All five researched exits |

Preflight every complete native entry-to-window prefix, every
window-end-to-return suffix, and every patch window before the first write.
The 18 checks cover 1839 distinct native bytes. `OwnedCodePatch::verify()`
admits its exact original or exact researched replacement; other owner bytes
must remain native. Application still performs its existing window checks.

Apply all six windows through one independent `ModificationTransaction` at
the established quiescent pre-CRT boundary. Equivalent existing replacements
remain unowned. On failure, restore only writes acquired by this transaction
through the existing best-effort rollback; report any restoration failure
honestly. Never restore another feature's bytes or overwrite foreign code.
Reject a changed owner before installation, leaving its installed path intact.

**Native invariants.** Forward only uninterrupted private-frame values. Keep
every native engine-memory read/write in its original order, all outgoing
registers and flags, private stores, signed loop bounds, calls, arguments,
stack positions and return cleanup. The program patches must still make all
three separate array/tag reads; they do not cache engine tags. The sphere
patch depends on the complete native predecessor gate, including its single
incoming equality branch. Allocator calls, child dispatch, x87 work and engine
data lifetime are unchanged.

**Integration.** Reexport `install_multibound_loop_bookkeeping` from
`perf/mod.rs`. Call it in `startup.rs` after the existing vertex-setup installer,
without moving earlier preparation. Add the boolean at the end of the
existing performance configuration fields and corresponding raw optional
fields; parse absent values through the established default path. Preserve
the inert legacy radio field. Add the shipped TOML entry with this comment:

> Reduces repeated bookkeeping when testing visibility through portals.

No DeferredInit event handler, readiness atomic, new bridge, allocation,
locking, guard scan or logging is needed in the optimized native operation.
Use the established logger for cold installation/configuration status with
the stable tag `[MULTIBOUND_LOOPS]`; a recoverable rejection must say that the
existing code remains active. Document native ABI, admission, ownership and
rollback limitations in the module.

**Qualification.** Decode the actual compiled descriptor payloads at their
native addresses and compare every branch/state/access schedule with the
retained evidence. Check complete signature partitions and transaction
ownership through the actual production mechanisms where executable offline.
These checks qualify code and installation contracts, not gameplay behavior.
No mirrored native loop or config-value assertion is an acceptance test.

The deterministic saving remains three instructions and three private-local
reads per reached save/restore record block; one instruction and one read per
reached repeated-comparison gate; and two instructions/one read for each
reached second or third program tag check. No per-call guard cost is added.
The acceptance authority and supported build checks in the common section
below remain necessary before this separate batch is implemented or accepted.

### 2. Dirty-pass refresh: narrow operation before shared enumeration

**First implementation target.** Own only the no-growth branch
`0x00BB4F7A..0x00BB500A` within `0x00BB4740`. Admit the full DWORD property
count N only when N <= 254 and the byte capacity C >= N+1. Retain native
`0x00B70600`/`0x00B70700` filtering, order and null handling. Preserve
slot zero, current pass mask, output pointers and active count, including count
one for an empty eligible list. The slot-zero and count publications remain
at their qualified native boundaries (`0x00BB4FD8` and `0x00BB5007`).

Replace count-then-fill with one actual eligibility walk writing the already
sufficient output array. Do not retain a scene pointer list across passes in
this stage. Growth, overflow and the separate shadow/pass branches keep their
native operation. Qualification must occur before an output write; a later
failure cannot restart an already-published pass without an exact continuation
contract. The exact detour/adapter is not yet selected by this branch interval.

**Research deliverable before editing.** Prove receiver-specific scheduler
exclusion and lifetime for property nodes, wrappers, native lights and the
output allocation over this one-walk interval. Trace membership roots
`0x00B5B260`/`0x00B5B410`, insertion `0x00B71560`, marker `0x00B718B0`
and unlink `0x00B71600`; close the separate eligibility writers of wrapper
WORD +0x110, wrapper BYTE +0xEC and native APP_CULLED. Their known writer
routes are listed in [Broader reuse designs](#broader-reuse-designs-ownership-remains-a-prerequisite).
Qualify the nonaliasing live pass array through the actual allocation/birth/
retirement routes at `0x00BA8C00`, `0x00BA8EC0` and `0x00BA9520`, including
installed providers. Produce complete incoming-edge, caller-frame, live-state
and fallback contracts for the proposed adapter. Pool locks and header checks
are not substitutes for these results.

**Second implementation target.** After separate longer-interval qualification,
extend this module to the `0x00BB4F40..0x00BB50AD` refresh loop. Its proposed
eight-byte entry window is a research input, not an approved detour. Use one
private 254-pointer/1016-byte array gathered by the native iterators, and reuse
it only across qualified already-sized passes `0x17F..0x1BA`. Preserve every
output copy and count publication. A 255th eligible light selects the native
modulo-count route; there is no truncation. The total property count and
eligible count are distinct.

End the gathered interval before any growth/free/allocation or unqualified
provider call. Keep fresh native enumeration after allocation; gather again
only at a proven resumption point. When earlier passes have already been
published, resume the current and remaining native passes without replaying
completed work. Keep branches `0x1BD..0x1C3` and `0x1C4..0x1C7` native until
their own invalidation contracts close. Prove the complete compiled scratch
frame, recursion bound, output aliasing and pointer lifetime before sharing.

**Qualification target.** Actual arrays, slot zero, count/capacity, filter order,
dirty/key behavior and growth/fallback results must match native output. The
first stage removes one of two eligibility walks for an admitted pass. The
second gathers once per qualified interval while retaining required output
writes. Include admission and gather/copy costs; neither stage is O(1) refresh.

### 3. Full lighting-property sort without a second hook layer

**Production design.** Extend `light_property_scores.rs` using its three
existing caller hooks at `0x00B6823E`, `0x00BB4F0E` and `0x00C06075` and
their captured providers. Retain the current score reuse until the
replacement's complete admission closes. The narrower
[ordered-prefix shortcut](#ordered-light-lists-and-short-list-dispatch)
now runs inside the existing sorter. No new setting,
engine-wide scorer hook or allocation per property is required.

For the qualified ordinary-key domain, invoke actual scorer `0x00B9DBE0`
once per node in original node order, using wrapper +0x0C as the native scratch
output. Admit the sufficient finite-result domain before the first score write,
not merely finite input bits. Preserve an already ordered list without changing
links. Otherwise use an allocation-free stable bottom-up merge of existing
nodes, with checked run-width arithmetic and constant private working state.
Maintain previous/next links, head/tail/count/fence/dirty state; clear property
+0x38 exactly on the native order-changing condition. Equal keys, including
signed zero, retain original node identities and order.

**Research deliverable before editing.** Close lifetime and writer exclusion
for every participating node, wrapper +0x0C, native-light position/radius and
scene score inputs in all three caller contexts. The concrete marker/insert/
unlink and transform routes already found require scheduler and receiver
provenance, not another list-header prewalk. The node-pool and accumulator
+0x200 locks protect different intervals/objects. Qualify finite-domain
admission, fence semantics, native score stores and the exact terminal native
comparison replay, including x87 control/tag/sticky/condition state and
instruction/data addresses. No separately assembled production terminal
adapter has yet passed this contract.

Fallback to the captured provider must precede score writes and relinking.
Never discover an unsupported computed key after mutation and restart the
native sort. Preserve native exceptional-domain behavior through fallback;
do not impose `total_cmp` ordering or substitute Rust score arithmetic.

**Qualification target.** Actual native node order/identity and every list/cache
field, score side effect and qualified FP environment must agree for ordered,
reverse, equal-key and exceptional-domain cases. The conditional worst-case
comparison/link budget becomes O(n log n), with O(n) ordered-input work and
one score per node plus at most one qualified terminal replay. Count admission
cost. Select no small-list threshold without actual executable operation costs.

### 4. Stronger AABB plane operation with independent ownership

**Production design.** Add `multibound_plane_tests.rs`; keep the two existing
`multibound_frustum.rs` setup patches and their setting independent. The new
target is the native AABB +0x9C operation `0x00C387F0`, after corner generation
at `0x00C38866`. Use the generated buffer at [EBP-0x68], preserving the native
frame and original side-call instruction `0x00C388E8` to `0x0049DA80`.
An admission helper must return before the call with the original argument
locations. Do not regenerate corners on fallback.

Validate the actual Cartesian pattern and the native odd-index-only zero-Z
subset. Apply the recorded sufficient zero/finite-normal coordinate and plane
domain, absolute values [2^-30, 2^30], control word 0x027F, empty valid x87
stack without stack fault, and precision exception already sticky after corner
generation. Select the eligible generated corner maximizing the exact native
rounded expression by integer ordering. Finish each visited plane with the
native corner-7 call whenever it differs from the selected corner. Preserve
plane order, active masks, Boolean result and complete observable FP state.
Unsupported geometry, arithmetic, state or provider uses the original loop
on the already-generated buffer.

**Research deliverable before editing.** Close the actual plane-input interval
for inline culler +0x2C, compound base +0x30 and record/array-backed inputs,
including their publishers and installed providers. The two private stack
cullers in `0x00B9C020` settle only those receiver instances. They do not
settle the other publisher contexts or the render culler. Qualify complete
incoming edges, live registers/locals, admission-state capture/restore and
original-frame bridge, including terminal x87 instruction/data addresses.
Establish actual helper capability and account for per-call admission cost.

The earlier Boolean early-exit proposal remains a separate conditional branch
of this family. It must satisfy the same omitted-FP-effects and terminal
corner contract; Boolean equivalence alone does not qualify it. If admitted,
implement it through this owner rather than adding another layer on the same
loop. It is not an automatic fallback for unqualified arithmetic or ownership.
The +0xA0 companion keeps its existing setup optimization; broader plane-loop
coverage there needs its own complete contract before extension.

**Qualification target.** Actual native visibility and FP results agree for
all admitted masks, boundary/degenerate/cancellation cases and unsupported
fallbacks. The extrema design targets one or two native side calls per active
plane rather than eight, or four in the odd-only branch. Guard cost and domain
coverage remain unmeasured; the work reduction is not an FPS estimate.

### 5. Transparent sorting with current numeric inputs

**Production design.** Add `transparent_pass_sort.rs` and capture the providers
of sorter calls `0x00B99A31` and `0x00B99A41` through the established callsite
abstraction. Preserve the native two-group wrapper, camera/mode publication,
group order and thiscall/RET-4 sorter ABI, including its cdecl comparator
argument. Unknown providers retain their complete operation.

Keep the actual native stable merge schedule, links, head/tail and spare
cleanup `0x00B63E90` before key retention. Hold two numeric key/input tuples
only for the current merge pair. Replace a tuple when its head advances;
discard both at the next pair or return. At every comparison, read mode once
and camera components once for both current operands. Resolve current geometry
and +0x20 bounds with the native null substitute `0x011F4288`. Nonzero mode
must retain separate center and radius bound reads.

Compare current mode/camera/center/radius bits with the retained numeric tuple;
recalculate on any change. Never dereference a previous bound identity to
validate reuse. Implement exact comparator `0x00B98B20` x87 arithmetic,
Y/X/Z order, f32 rounding, radius subtraction and the compare/pop tail at
`0x00B98C3B`. If a pair cannot qualify, discard its reuse state and execute
the exact native comparator for that pair without restarting the sort.

**Research deliverable before editing.** Prove current node/geometry/bound
lifetime and coherent current reads for both modes, following the concrete
transform writer routes. Qualify the actual key adapter and mixed cached/native
comparisons, x87 control/tag/sticky/condition state and diagnostic FP addresses.
Retain native cleanup and comparison decisions for exceptional inputs.
Equal input bits alone do not prove these state or lifetime conditions.
Inspect actual guard-load/branch costs before accepting the adapter design.

**Qualification target.** Actual stable pass identities, node links, cleanup,
two-group results and caller FP state agree in both modes, including changed
inputs and fallback pairs. With unchanged admitted inputs, c comparisons in
one merge pair need at most c+1 key evaluations rather than 2c. A one-comparison
pair saves none; changed inputs can require 2c evaluations plus guards. This
design does not promise one key evaluation per node for the entire sort.

### 6. Compound snapshots: separate rejection from accepted callbacks

**Production design.** Add `compound_frustum_culling.rs` around the native
save/predicate/child/restore bracket in `0x00C4EE90`, preserving its thiscall,
one-object-argument, RET-4 void ABI and ordinary/direct/mode routes. Two storage
designs remain conditional alternatives with separate admission. Neither may
replay the predicate after mask mutation or replace an allocator's recovery
semantics by a guessed capacity check.

For packed rejection, initially admit the recorded stable domain
`1 <= Q <= 4` and `0 <= L <= Q-1`, where Q is signed capacity and L is record
count. Exactly L+1 snapshot words are initialized. The general stable positive
nonoverflowing formula is `1 + min(L, Q-1)`; broader count admission needs its
own qualified bounds. Capacity is not initialized length. Read no unused tail.
Require the upper 26 bits of each saved mask to be zero before mutation. Four
six-bit masks plus a two-bit initialized-count-minus-one fit in one DWORD.
Use the recorded dead native locals [EBP-0x04]/[EBP-0x08]; a temporary helper
must return before the unchanged predicate call `0x00C4F015`.

A qualified rejected object restores its saved masks without heap allocation
or child dispatch. An accepted object reconstructs a real native snapshot
before child +0xD4 dispatch at `0x00C4F021` and retains native restore/free.
Restoration must resolve the actual current culler +0xC0, rather than restore
an entry pointer. The recorded windows `0x00C4EFF7..0x00C4F005` and
`0x00C4F035..0x00C4F047` still need complete incoming-edge and compiled bridge
qualification; their addresses alone are not installation authority.

**Allocation research gate.** Before moving a fallible allocation past mask
mutation, prove pre-mutation admission of an infallible route through the actual
installed getter/allocator for the whole predicate interval, with its cold,
recovery, failure and FP behavior. Native growth can reach engine recovery
`0x00866A90`. Psycho's opaque dummy heap identity does not expose native heap
capacity; reclaim/retry/sleep can still return null. A config enum or non-null
heap identity proves neither layout nor success. If the installed provider
cannot supply the required ordering contract, redesign the intervention or
retain original ordering; do not ship the deferred-allocation path for it.

**Accepted-object local target.** Independently qualify a per-invocation
16-byte/four-DWORD snapshot through the actual child, accumulator and shader
callback chain. Save only native initialized words and restore exactly the
qualified consumed indices of the current culler. Use a separate private
restore that cannot pass a stack pointer to `0x00C49100`, because that native
operation frees its argument. Reentrant children must own distinct frames;
larger or unsupported cases keep complete native snapshots.

This stronger target needs stable capacity/count/backing storage and current
+0xC0 ownership through child callbacks, structural replacement/retirement
coverage, the complete compiled recursive frame budget and native normal/
exceptional exit behavior. Mode +0x90 restoration is not restoration of
+0xC0. Rust RAII does not establish native SEH cleanup. Accepted callbacks
keep original heap snapshots until this separate contract closes.

**Qualification target.** Native child admission and parent/child mask results
agree for rejection, acceptance, recursive callbacks, partial initialized
prefixes and original-provider/larger-capacity paths. Packed rejection removes
one allocation/free pair for admitted rejected objects; accepted reconstruction
still allocates and adds packing cost. Fully qualified local storage removes
the pair on its admitted accepted route as well. Count every metadata/mask
guard and reconstruction operation; neither design is implementation-ready yet.

### Common integration, composition and qualification

**Feature composition.** Use an independent transaction and setting for each
new owner. Extending the score sorter reuses its existing hooks and setting.
Never double-hook a call, change a provider already installed at another
boundary, or rollback a previously installed feature after a new one fails.
No module-name/version detection or wildcard native-byte admission is planned.

The local batch changes the bound-program `0x00C491A0` and sphere helper
`0x00C4A790` bodies used by the later compound predicate proof. That later
admission must explicitly qualify both native bodies and these exact known
state-preserving replacements; rejecting them silently would lose combined
coverage. Prepare immutable expectations for the selected qualified variants,
not a copy of whatever bytes happen to be installed. A later feature that
actually changes a local batch's owner requires a new composed body contract
and defined installation order before both can be enabled.

The planned dirty-refresh interval starts after the score hook. The existing
score caller-1 contract spans `0x00BB4EDA..0x00BB4F13` (57 bytes), ending before
either proposed refresh interval. Their current code admission therefore has
no byte overlap; future wider adapters must recheck this boundary. Dirty refresh
must still preserve the preceding sort and its resulting native order.
The stronger AABB loop is separate from the existing setup windows at
`0x00C387FF` and `0x00C3892F`. Qualify the new operation with the exact
existing setup replacement where its complete-body admission includes it.
Keep native and combined supported variants explicit; do not relax unknown
provider admission to make settings appear active.

**Configuration and lifecycle.** Append implemented boolean/raw optional fields
without reordering established fields or removing compatibility-only storage.
Use existing absent-value parsing and preserve explicit false values. Default
new implemented features on. Keep user comments to their purpose, for example
one eligibility walk, fewer light-order searches, fewer visibility calculations,
reused transparent-depth calculations or fewer temporary visibility snapshots.
No runtime-testing, restart or research-status instructions belong in TOML.
Do not add tests that freeze config values.

`perf/mod.rs` owns module exports and only event forwarding genuinely needed
by an implemented bridge. `startup.rs` prepares new ownership at the existing
pre-CRT barrier; bridge readiness may publish through existing DeferredInit
routing where its proved contract requires it. No executable writes move to
gameplay/DeferredInit and no dynamic unpatching is planned. Retain established
startup order, logger ownership and core/helper boundary. Hot paths add no
routine allocation, blocking lock, file I/O or diagnostics.
Retain each native update/dirty/visibility gate. Do not add periodic scans or
assume every candidate executes on every frame in the reported location.

**Acceptance before production edits.** Define the actual shipped behavioral
boundary for each package and the applicable repository gate. The closed
six-site contract removes its native research prerequisite; it does not create
a blanket static-only exception for Psycho. Earlier approval of named
candidates does not automatically authorize a new batch or waive its behavior
or startup gate. Where behavior can execute offline, test the actual production
operation with evidence-backed inputs. A native code mapping can exercise patch
admission/ownership but is not an engine gameplay or performance oracle.
Do not substitute a reconstructed loop, mirrored sort, guessed engine fixture,
source assertion, logs or successful compilation for native acceptance.

If the owner explicitly authorizes a scoped unreleased static candidate, record
that authority and its scope separately from proof and acceptance. Such an
authorization does not close any ownership, arithmetic, ABI, provider or
failure-order gap. Preserve the exact last startup-accepted baseline and review
only this package's concrete pre-Deferred delta under
[startup safety](nvse_startup_phase_safety.md). Config layout, new static
descriptors and hook preparation are part of that delta even without TLS or
new dependencies. Required Proton startup acceptance remains a separate gate;
this plan requests no profiling or debug build and reports no new runtime result.

**Implementation checks.** For each independently reviewable package, qualify
actual compiled patch/bridge bytes, incoming and outgoing control flow, ABI,
state, fallback and transaction ownership against its closed contracts. Run
applicable production-path checks and the affected core/helper suites using
`--target i686-pc-windows-gnu`, then one affected core/helper release build with
that explicit target. Run formatting and `git diff --check`, and inspect the
final scoped diff. Do not rebuild unrelated OMV or generate source-presence,
symbol, mirrored-formula or config-default tests for this work.

Keep the owning sections and raw evidence current as each material contract
closes. Record deterministic saved work and total added admission/fallback
cost; use executable benchmarks only where the real production operation can
run. Static instruction counts do not establish elapsed time or an FPS gain.
Mark native behavior, startup and performance as unverified until their actual
boundaries have evidence. No commit, deployment, packaging or release follows
automatically from planning, compilation or prospective binary qualification.

## Implemented candidate: six-site native loop bookkeeping

The owner approved proceeding with this named implementation plan in the
static-only research session and explicitly requested enabled-by-default
configuration for Psycho Engine Fixes. This authorizes the local unreleased
candidate; it does not supply the five broader designs' missing contracts or
establish native behavior, startup safety or a performance result.

The core implementation is
[multibound_loop_bookkeeping.rs](../psycho-engine-fixes/src/mods/perf/multibound_loop_bookkeeping.rs).
It installs exactly the six windows recorded in the
[local loop contracts](#loop-reductions-that-preserve-native-read-schedules).
The new `performance.multibound_loop_bookkeeping` switch defaults to true in
the core and shipped configuration. Existing files without the key use the
default; an explicit false is preserved. No config-value test was added.

### Ownership, native behavior and failure containment

Twelve immutable full-owner prefix/suffix signatures plus six exact unmasked
window descriptors cover all 1839 native owner bytes before installation.
Frame setup, predecessor gates, branch sources, local setup, remaining calls
and returns must match the supported executable. Each owned window accepts
only its original bytes or this exact replacement. The sphere prefix includes
the full equality gate on which the redundant-comparison removal depends.
The running process is never used to learn an expected provider body.

All 18 preflights precede application. One independent
`ModificationTransaction` then applies save, restore, sphere, bound, shape and
portal windows in that order. Exact existing replacements are unowned. An
application error drops the uncommitted transaction and attempts restoration
of acquired writes; failed restoration is reported by the shared logger.
Rollback remains best-effort and never overwrites a foreign replacement.
Successful patches have process lifetime and no dynamic unpatching.

Installation requires the existing pre-CRT barrier and unfinished core
initialization. `startup.rs` calls this group after the existing vertex-setup
group, without moving earlier work. No DeferredInit admission/event work,
native data prewalk, reference mutation, TLS owner, new import/API, dependency,
worker or third-party intervention is introduced. The new config boolean,
read-only descriptors, cold verification/transaction work and log messages
are nevertheless a pre-Deferred startup delta. An unaccepted parent artifact
does not become an accepted startup baseline through compilation.

The [expanded mask loops and storage](#compound-mask-cost-per-visibility-traversal)
supersede the original save/restore windows described in this section.
The original six windows retained the native frames, arguments, return cleanup,
outgoing registers/flags, private stores, engine-memory access sequence and
all call sites. Save and restore reread their signed loop metadata and used
the same allocator and free calls. Each program dispatcher read its current
array and tag separately at all three stages. This first implementation
changed no floating point instructions and added no gameplay-time bridge,
capability scan, lock, allocation or diagnostic cost.

Cold status uses `[MULTIBOUND_LOOPS]` through the established logger. Success
reports six optimized sites; disabled configuration reports that state;
preflight/application failure reports the stopped installation and its reason.
These messages describe installation, not a measurement of executed savings.

### Static qualification and limits

The [implementation evidence](../analysis/radare2/output/fnv_loop_bookkeeping_implementation_contract_20261010.txt)
retains complete radare2 MCP owner-byte reconfirmation, exact compiled
descriptor slices, native-destination payload decoding and the complete
compiled installer. The supported executable identity was reverified; all
prefix/window/suffix partitions match the retained native bodies.

The actual compiled descriptors contain the qualified original and replacement
bytes, correct native addresses/lengths and no masks. Decoding the compiled
payloads confirms both backedges, the equality-gate continuation and all five
exits of each program block: 18 outgoing branches in total. Every NOP tail is
unreachable. The compiled installer checks all 12 owner signatures and six
windows before its first application, applies all six before committing and
drops the transaction on application failure.

The deterministic instruction/read reductions remain those recorded in the
local contract: three of each per reached save/restore record block, one of
each per reached repeated-comparison gate, and two instructions/one read per
reached second or third program tag check. These counts describe redundant
native work removed, not execution frequency, elapsed time or FPS gain.

The existing supported-target core/helper suites and their 32-bit release build
passed. Formatting of the affected files and scoped diff checks passed. The
workspace-wide formatting check reported an unrelated OMV change; that file
was preserved. No mirrored-loop, synthetic engine, source-presence or
config-default regression was added.

At implementation qualification this was an unreleased static-qualified
candidate. Native startup, installation, visibility/mask behavior, failure
recovery and timing had not been exercised by the agent. Existing
crate tests and compiled-contract checks do not substitute for those boundaries.
The five broader packages remain gated by their specific lifetime, exclusion,
arithmetic, provider, recovery-order and stack contracts. No deployment,
packaging or release is implied by this qualification.

### Owner session evidence after implementation

The owner's later game log confirms the three vertex-setup sites and all six
bookkeeping sites installed at `2026-10-10T20:47:42.698Z`. Both existing lighting
candidates were admitted at DeferredInit at `20:48:07.700Z`. Subsequent engine
activity is logged through `20:52:03.703Z`. Exact bounded log excerpts are
preserved with the
[bookkeeping implementation evidence](../analysis/radare2/output/fnv_loop_bookkeeping_implementation_contract_20261010.txt).

This supplies actual installation and continued-session evidence. No feature
installation failure or rejection was logged. It does not establish execution
frequency, full visibility/mask equivalence, fallback recovery, performance or
the absence of a silent per-operation lighting fallback. No FPS result is
derived from these messages. The separate streetlight report below remains
unresolved. The owner subsequently requested a source commit of these
optimizations and their evidence; that request does not supply missing native
behavior or authorize packaging or release.

## Streetlight on/off regression audit

The owner reports that streetlights appear on across locations, including both
the glowing fixture and the illumination cast on the ground. This observation
does not yet include an affected reference ID, a daytime hour, winning plugin
records, controller state, or a same-scene comparison with the two lighting
optimizations disabled. It establishes a symptom to investigate, not attribution
to Psycho or proof that every observed fixture has a day/night controller.

**Current result:** no regression in the inspected lighting-patch instructions
has been established. The native on/off consumers, light culling gates, dimmer
reads and visibility-transition dirtying remain outside the replaced work.
This is a bounded static finding; it does not establish correct streetlight
behavior in the owner's running game. No production fix or configuration
change is justified by the evidence collected so far.

The executable identity above was rechecked before the address-sensitive audit.
New primary captures and a targeted installed-data extraction are retained in
[streetlight state evidence](../analysis/radare2/output/fnv_streetlight_state_regression_audit_20261010.txt).
Existing complete updater and scan captures remain authoritative for the larger
functions. Tool variable names are not used as stack offsets.

### Actual boundaries inspected

| Boundary | Direct evidence | Result and limit |
|---|---|---|
| Property score reuse | Native sorter `0x00B70390`, scorer `0x00B9DBE0`, and the production private sorter | The scorer writes wrapper score `+0x0C`; sorter mutations are list links/head/tail and conditional property key `+0x38`. The optimization does not write a light dimmer, reference enable state, fixture material emission, or time-of-day value. Shared score/input exclusion remains an existing unresolved condition. |
| Camera sequential scan | Native `0x00B5BE59..0x00B5BE77`, complete camera bytes, four production bridges | Native APP_CULLED testing remains at `0x00B5BE5F`. Native light dimmer `+0xC4` is still read at `0x00B5BEF5`. Neither is replaced with a remembered enabled state. |
| Shadow sequential scan | Native `0x00B9D2CF..0x00B9D2F9` and production getter bridges | Native shadow classification, APP_CULLED and positive-dimmer gates remain after lookup. The patch changes enumeration, not the branch deciding whether the returned light participates. |
| Ordinary property-pass eligibility | Complete native iterator `0x00B70600` | Native wrapper visibility WORD `+0x110`, light APP_CULLED and wrapper shadow BYTE `+0xEC` are still inspected. These iterators are admitted but not replaced by the two candidates. |
| Visibility/fade update | `0x00B5E915` and `0x0087184A` still call `0x00B9E970` | The two lighting candidates do not patch this updater or its callers. Native transition dirtying at `0x00B9EEA9` and publication at `0x00B9EF09..0x00B9EF1C` remain intact. These fields are renderer visibility/fade state, not a universal daytime light switch. |
| Script time and enable/disable commands | Supported command-table entries and native consumers | `GetCurrentTime` executes at `0x005C0DB0` through `0x0059C8E0` and `0x00867DA0`. `Disable` executes at `0x005C45E0` and hands off through `0x005AA500`; `Enable` executes at `0x005C43D0` through `0x005AA5D0`. No reviewed lighting hook owns these boundaries. Complete descendant propagation and the owner's active controller execution were not established by this audit. |

The adjacent AABB and compound/portal setup reductions replace only dead
integer pointer initialization. Their retained plane arithmetic and native
callbacks do not introduce a light-enabled cache. The six-site bookkeeping
candidate likewise preserves engine accesses and callbacks; the current owner
log inspected during this streetlight audit, beginning at `20:18:36Z`, contains
no `[MULTIBOUND_LOOPS]` installation result. Its presence in the worktree was
not proof of activity in that earlier session. The later session above confirms
installation, without resolving the streetlight observation.

### Camera temporary storage recheck

A retained cursor must not overwrite a float that remains live. Exact camera
bytes confirm the existing two-slot design:

- `C+0x64` initially holds an input whose last read precedes the initial bridge.
  Accepted candidates later overwrite it with normalized vector Z, whose last
  read is the direction-dot multiplication at `0x00B5BECC`.
- The first transfer at `0x00B5BE69` saves the cursor into `C+0x30` before
  vector construction. The second at `0x00B5BED2` restores it only after that
  vector-Z read. Brightness first overwrites `C+0x30` at `0x00B5BF4F`.
- APP_CULLED skips both transfers and preserves the cursor in `C+0x64`.
- The candidate output Z load at `0x00B5C013` is exactly
  `MOV EDX,[ESP+0x58]`, not a read of the cursor slot `C+0x64`. The raw
  instruction bytes settle the apparent ambiguity of tool variable labels.
- Native accumulation does not consume the old cursor; the native fallback
  overwrites its vector Z before reading it.

This recheck found no live-float overwrite at these bridges. It does not close
the separately documented scene/node lifetime and concurrent mutation gaps.

### Installed base-data time-of-day policy

The installed physical `Data/FalloutNV.esm` contains the packaged source
`VStreetLightingScript`. Its validated SCTX field is at file offset
`0x0038D41D`; the full source is preserved in the evidence file. It disables
three named Strip starter references when `6 < GetCurrentTime < 20` and
`LightsOn == 1`. At night, outside the Strip, it enables the three groups
and updates its local state; inside the Strip it runs a timed flicker sequence.
The associated trigger starts the quest when it is not already running.

This demonstrates a concrete base-data policy that controls street lighting
through reference groups and script state. It does not prove that all lamps,
including Fallout 3/TTW or mod-added fixtures, use this quest. Nor does packaged
source establish the active compiled script, winning overrides, loaded quest
state or whether this controller ran in the affected save. The source uses
strict hour comparisons, so exactly 06:00 and 20:00 are not suitable points for
an on/off comparison. Its quest delays and flicker sequence also prevent an
instantaneous screenshot from proving persistent failure.

### Evidence needed to distinguish causes

The existing log reports both candidates admitted at
`2026-10-10T20:19:00.880Z`. That timestamp is wall-clock time, not the game
hour. It proves lifecycle admission only: no affected reference, per-invocation
use, dimmer value, controller execution or visual transition is logged.

The narrow causal comparison is the same save, fixture, daytime hour and
rendering settings with only `light_property_score_reuse` and
`scene_light_sequential_scan` changed to `false`. This is an isolation
experiment, not an optimization removal or a proposed fix. If behavior differs,
test the two settings separately to identify the implicated candidate. If it
does not differ, neither candidate is established as the cause; an affected
reference and its active controller/material records become the next required
evidence.

For a controller-backed fixture, the behavioral acceptance boundary is that
its real daytime disable removes both the controlled glow and cast lighting,
and its nighttime enable restores them in the same workload. Distinguish a
reference that remains enabled from one that is disabled while stale rendered
lighting remains visible. The former routes to controller state or reference
propagation; the latter routes to light retirement, dirtying and current-pass
refresh. Neither route may be selected from appearance alone.

The repository's behavioral gate still applies to a Psycho regression fix.
There is no unchanged-game reproduction, controlled candidate comparison or
proven failing native consumer in the current evidence. Production code,
defaults and deployed files remain unchanged by this audit.

## Scaling reassessment: 2026-10-12

### Finding and revised priority

The owner reports no visible performance benefit from the existing candidates
across tested interiors and exteriors. This replaces the earlier interpretation
of small FPS gains. It does not show that the removed instructions execute
incorrectly; it shows that those changes have not demonstrated a useful
performance result in the reported comparisons.

The larger unresolved question is **how much work enters each frame**.
The recent patches remove repeated scoring, linked-list head restarts, dead
setup and integer bookkeeping at specific sites. They do not reduce the number
of scene objects visited, compound programs constructed, bound/occluder pairs
tested, shader-property callbacks dispatched or render-pass entries submitted.
An equivalent optimization of an outer workload can therefore address a
different operation budget from another reduction inside the same leaf test.

This reassessment found the following mechanisms. The order is a research
priority based on demonstrated scope, not a measured ranking of frame time.

| Candidate | What grows | Native evidence | Applicability limit |
|---|---|---|---|
| Ordinary scene admission and geometry/pass dispatch | Visited nodes and the sum of admitted geometry pass entries | `0x00C4EE90`, `0x00A694E0`, `0x00A5DBE0`, `0x00B63F10`, `0x00B63F90`; earlier draw-dispatch evidence | Common route worth investigating for Fairfax; actual scene hierarchy, pass counts and winning meshes remain unknown |
| Compound visibility construction, copying and evaluation | Source-program lengths, shared-node combinations, tested object count and mask extent | `0x00B5F170`, `0x00B5BA80`, `0x00C48800`, `0x00C49850`, `0x00C49050`, `0x00C491A0` | Requires active room/compound programs; not established for the reported exterior position |
| Multibound versus occluder scanning | Admitted bounds multiplied by admitted occlusion records, subject to early rejection | `0x00B5BBE0` -> `0x00C47150` -> `0x00C33870` | Both interior and exterior callers exist; relevant occluder population is not established at Fairfax |
| Object-identity admission map | Collision-chain lengths as distinct admitted identities grow in a 37-bucket table | `0x00B660D0`, `0x00B63B10`, `0x00B63170`, `0x00A5D320` | Counts admitted roots/shared nodes on this path, not all ordinary meshes |
| Visible-room membership | Linear list searches while distinct visible rooms are added | `0x00B5C6E0`, called from `0x00B5F170` | Room-specific and potentially small; authoring evidence alone does not establish an expensive population |

The first candidate addresses the common outer workload. The next three expose
specific multiplicative work that was incompletely characterized in the earlier
audit. None establishes one universal root cause. In particular, a slow
exterior and a slow underground interior need not use the same visibility
mechanism.

The direct captures are preserved in
[Native scaling evidence](../analysis/radare2/output/fnv_location_scaling_reassessment_20261012.txt).
Actual location records and the read-only readers are preserved in
[Fairfax record evidence](../analysis/radare2/output/fnv_fairfax_record_population_20261012.txt).
The executable identity above was reverified. These captures qualify structural
mechanisms, not a hook, a replacement ABI or runtime performance.

### Actual Fairfax records constrain the explanation

Inspection used the physical TTW 3.4 masters and selected installed plugins.
Record and group headers follow the local xNVSE `ModInfo::FormInfo` and
`GroupInfo` declarations, both 24 bytes. Group extents, record extents and
subrecord extents were checked against the actual files. The native
`0x00472D30` reader establishes the `XXXX` extended-length handling used in
the completed spatial inspection. Compressed records are decoded with zlib and
checked against their declared decompressed length.

The following are records in `mods/TTW_v3.4/Fallout3.esm`. Form IDs in this
table are **file-local**, with `Fallout3.esm` at index 6 in that file's printed
master sequence. They are not guaranteed console/runtime IDs.

| Cell editor ID | File-local cell ID | Grid | References in its groups | References with STAT bases |
|---|---|---|---|---|
| FairfaxRuinsExterior05 | `06001163` | `(-3,-12)` | 59 | 53 |
| FairfaxRuinsExterior02 | `06001164` | `(-4,-12)` | 272 | 222 |
| FairfaxRuinsExterior01 | `06001165` | `(-5,-12)` | 235 | 217 |
| FairfaxRuinsExterior07 | `06001172` | `(-2,-13)` | 202 | 197 |
| FairfaxRuinsExterior06 | `06001173` | `(-3,-13)` | 181 | 167 |
| FairfaxRuinsExterior04 | `06001174` | `(-4,-13)` | 175 | 147 |
| FairfaxRuinsExterior03 | `06001175` | `(-5,-13)` | 107 | 92 |
| zFairfaxMaintenance | `0603C944` | Interior | 505 | 293 |
| zFairfaxMetro | `0603D443` | Interior | 364 | 225 |

The seven named exterior groups contain 1,231 references, including 1,095
references with STAT bases. This is a content count, not 1,095 loaded meshes
or draw calls. STAT includes markers; meshes can contain multiple scene nodes
and geometries, and references can be disabled, replaced or excluded.

Repeated modular content is directly visible in the records. Examples include
26 `RoadChunkCluster01` and 22 `RoadChunk03` placements in Exterior07, and
30 `CSBrickSingle01` placements in Exterior06. Maintenance contains 18
`ShackPaperDebris03`, 17 `ShackPaperDebris05` and 17 `MetLight01b`
placements; Metro contains 14 `ShackPaperDebris02` and 12
`ShackPaperDebris03` placements. Their actual MODL paths are in the raw
evidence. Reuse of a base/model does not establish identical materials,
lighting, transforms or render-pass state between instances.

The inspected base exterior groups have no `XMBO`, `XPRM`, `XMBR`,
`XRMR`, `XPOD`, `XPTL` or `XOCP` fields. This is a reason to avoid
attributing the Fairfax exterior drop to a large authored portal program from
these cell groups. It is not proof that the running scene has no occlusion,
room structures or multibounds.

The two base interiors contain respectively six and four `XMBO/XPRM`
references. Resolving their bases prevents a misleading room-count claim:
these belong to acoustic spaces, a sound, a trigger and CollisionMarker
references. A primitive/bound subrecord alone is not proof of a room.

The selected `FO3_Optimization.esm` supplies a different structure:

- Maintenance has five references to base `0000001F` and four references
  carrying `XPOD` two-room payloads.
- Metro has three references to that base and three `XPOD` references.
- The base `0000001F` record resolves directly to STAT `RoomMarker`
  in the inspected `FalloutNV.esm`.
- All seven `XPOD` payloads name pairs of those RoomMarker references.
  The native reference loader forwards `XPOD` to `0x004144A0`;
  its branch at `0x00416453` reads eight bytes and publishes them through
  `0x00420210` as extra-data type `0x77`. The local xNVSE declaration
  identifies that type as `ExtraPortalRefData`.
- Base `00000020` on those seven references has no matching record in
  the two inspected masters. No invented editor ID or base-record definition
  is needed to establish the actual portal-reference payload.

The on-disk Default profile lists this optimization plugin. The physical file
and profile listing do not establish that the reported playtest used that
profile, which overrides won, or which native rooms/portals were instantiated.

The completed selected-plugin inspection also includes TTW, both physical
YUPTTW copies, the AWOP FO3 room project, TGDCIO, PerformanceOfTheTitans and
Capital Wasteland Settlements Redesign. It found no additional target-cell
spatial fields in those files. This is a bounded comparison, not a merged
analysis of every active plugin.

A separate scan inspected Wasteland references outside the named groups inside
the explicit coordinate window recorded in the evidence. It found 313 base
REFR records and five TTW records, with none of the selected spatial fields.
That rectangle includes an additional cell, omits nearby content beyond its
edges, and does not establish which cells were loaded. Initial attempts used an
incorrect world label or refused extended fields; those failures are explicitly
rejected in the raw evidence and replaced by the completed reader.

Other important limits remain: some base IDs belong to masters outside the
two-master type lookup; persistent lights can be outside the inspected cell
groups; NIF structures and overrides were not resolved; save/runtime additions
and enabled state were not inspected. There is no claim that Fairfax has no
lights, that every listed reference renders, or that the two underground cells
are the owner's unspecified slow interiors.

### Ordinary admission: the shared object/pass workload

The native common visibility path already uses hierarchy and early rejection.
It is not an unconditional full-scene draw.

At `0x00C4EE90`, culling mode, object flags, the active compound program and
camera-plane mask choose the route. If there is no applicable compound program,
the ordinary sphere/frustum path reaches `0x00A694E0`. That method:

1. Requires a nonnull bound and the admitted radius condition.
2. Saves the culler's active camera-plane mask at `+0x8C`.
3. Tests only active planes in the six-plane camera frustum.
4. Stops on a rejecting plane. A fully containing plane clears its mask bit,
   allowing descendants to avoid that plane test.
5. Invokes object slot `+0xD4` only when admitted, then restores the parent's
   mask.

These tests operate on bounds and frustum planes. This particular method does
not test whether a wall lies between the camera and the bound. That does not
exclude occlusion in another native stage or a specialized node.

NiNode's `+0xD4` target `0x00A5DBE0` walks the child extent at `+0xA6`,
reads the array at `+0xA0`, and calls `0x00A59E00` for each nonnull child,
subject to its bound/radius admission. The consequence is concrete: a subtree
that remains admitted sends its children through visibility work. Counting
triangles or texture bytes does not bound these visits.

Ordinary geometry registration uses accumulator slot `+0x98`, whose native
target is `0x00B63F10`. It checks geometry/property/data prerequisites, selects
a callback using accumulator stage `+0x19C` and the table at `0x011F9F80`,
and dispatches the callback. The inspected stage `0x00B63F90` invokes shader
property slot `+0xA0`, then iterates the returned pass array using its extent
at `+0x10`. Each admitted nonzero pass category reaches the appropriate
TLS-selected batch callback. Earlier evidence traces the batch drain through
`0x00B9A120`, `0x00B994F0` and `0x00B98E80` into geometry/shader draw work.

For this path the useful budget is the number of visited scene nodes plus the
sum of pass entries over admitted geometry and stage invocations. The ordinary
registration callback does **not** use the 37-bucket identity map described
below. Nor does calling the property callback prove that every pass is newly
allocated: the earlier audit establishes dirty/cache gates, which remain
material.

This is the most broadly applicable research direction for the reported sites:
determine which parts of this repeated preparation/submission are equivalent
between admitted instances or invocations. It is not yet proof of redundant
whole draws. Missing authored visibility can admit more downstream work;
extra authored visibility can add CPU work of its own. A location being
"unoptimized" does not select one of those mechanisms without its scene data.

A durable intervention would need the winning mesh's actual geometry tree,
bounds, material/pass families, instance transforms, property ownership and
buffer/resource contract. Any retained preparation needs all invalidators.
Any draw combination needs exact ordering, lighting and material equivalence,
including transparent and special passes. Substituting an invented distance
limit, discarding off-camera simulation or assuming that repeated model paths
are interchangeable would not meet those contracts.

### Multibounds can scan every admitted occluder

The main-frame sequence supplies a broader route than the previously optimized
AABB/plane leaves:

```text
0x0086E650 main frame
  0x0086EBCC -> 0x0045BC80(1,1): reset selected visibility state
  0x0086EBF5 -> 0x00B5AC90(camera): update occlusion records
  0x0086EC18 -> 0x0045B070(camera): classify bounds and build compounds
```

The interior branch of `0x0045B070` reads the current cell at receiver
`+0x34` and its type-7 reference container. The exterior branch iterates
the loaded grid through `0x004BA490` and reads type-7 and type-2 containers.
Both have calls to `0x00B5BBE0`, including `0x0045B1D4`,
`0x0045B37F` and `0x0045B41B`. Additional container/actor branches exist.
These are native container categories; the audit does not equate their numbers
with an invented record type.

`0x00B5BBE0` skips culler modes 1/3, nonzero cached shape results and nodes
without the required child population. It tests the shape against the camera
through slot `+0x9C` and publishes result 1 or 2 at shape `+0x08`.
Only a camera-admitted bound with scene graph `+0x1E0` reaches the outer
occlusion list.

That list starts at graph `+0x08`. The loop visits its links and calls
`0x00C47150` for each nonnull record whose `+0x40` is 1, until a rejection
stops it. `0x00B5AC90` sets that admission result after calls to
`0x00C33CF0` and `0x00C358A0`. Admission, null entries and early rejection
must all be included in a workload estimate.

For B camera-admitted bounds and O admitted occluders, the no-early-rejection
case makes B*O pair calls, in addition to linked-list visits. Bounds that are
not hidden can still traverse all admitted occluders. This multiplication is
outside the recent local plane-test/setup patches.

For each pair, `0x00C47150` initializes a local 100-byte frustum, obtains
camera-dependent planes through `0x00C33870`, and calls shape slot `+0xA0`
for the complete containment predicate. A successful containment publishes
shape result 2 and returns the native rejection result. Both methods use the
actual thiscall register and stack contracts; `0x00C47150` ends in
`RET 0x14`.

A critical qualification is the **existing plane cache**. `0x00C33870`
checks dirty byte `+0xE5` and exact camera XYZ equality against
`+0xD8/+0xDC/+0xE0`. If clean and equal, it copies 25 DWORDs from
record `+0x44` to the caller and returns. Otherwise it reconstructs planes
and publishes the camera, plane cache and cleared dirty byte.

Consequently, the proof is repeated list traversal, local setup, a 100-byte
copy on the cache-hit path and shape testing. It is **not** repeated expensive
plane reconstruction for every pair. Merely adding another camera cache would
duplicate an existing mechanism. Frame preparation resets selected shape
results and occlusion admission state; it does not establish that every cache
or every node is unconditionally invalidated.

Potential durable directions are reducing eligible pair enumeration with an
exact conservative broad phase, or eliminating proven copy/setup redundancy.
Before implementation, close graph/record lifetime and mutation, every shape
provider's read/write contract, callback effects, iteration order and every
caller, including the separate `0x008D6D40` route. The native plane record
includes a mutable mask; borrowing it as a shared immutable object is not
authorized by the observed cache. These contracts remain unresolved.

### Compound programs: construction cost multiplied by object count

The camera-to-room preparation reaches `0x00B5F170` from
`0x0045B070`, including the camera-in-room route at `0x0045B92A`,
nearby-room calls at `0x0045BA08` and a null-root route at
`0x0045BA6E`. The builder resets scene compound `+0x138`, selects room
compounds at `+0xCC`, and processes room/portal work.

The portal gate is important: a nonzero portal `+0x40` skips another
traversal, and an admitted portal is marked at `0x00B5F930`.
The evidence therefore does **not** establish unrestricted exponential
portal-cycle traversal. The candidate is the work performed for admitted
visits and the resulting programs.

Three distinct costs remain:

- **Program concatenation.** `0x00C48800` walks source operators up to
  source `+0x28`, copies their opcode words, copies each 100-byte source
  frustum up to `+0x24`, and relocates plane references for operators 7/8.
  These source walks/copies remain even when destination capacity is sufficient.
- **Program threading.** `0x00C49850` converts the expression into jump
  fields at operator `+4/+8`. A nonempty unthreaded program acquires three
  scratch arrays, each sized from `floor(operator_count/2)*4`, then frees
  them after processing and marks the program threaded. An already-threaded
  program returns early. Reset `0x00C47980` and append `0x00C48800`
  clear that admission flag.
- **Per-object state and evaluation.** `0x00C4EE90` calls
  `0x00C49050`, then `0x00C491A0`, invokes admitted object traversal,
  and restores through `0x00C49100`. Each admitted snapshot allocates
  `4*compound[+0x10]` bytes, saves the base mask at `+0x90` and
  bounded additional frustum masks, then restores/frees them. The evaluator
  follows reached program branches; operators 7/8 invoke bound/frustum helpers.
  Parent containment and rejection already suppress some downstream tests.

The reset retains array pointers and capacities. The resize helpers
`0x00C4A070/0x00C4A1E0` allocate/copy/free only when their native conditions
require it. There is no proof that retained programs reallocate quadratically
on every stationary frame. Nor has the complete worst-case complexity of the
threading algorithm been closed.

There is another important multiplication at `0x00B5BA80`. It builds a
shared node's destination compound from the room pointers at
`+0xFC/+0x100`, or the scene compound when a room is absent. Depending on
native visibility/empty-program gates, it resets the destination, concatenates
one or two source programs, closes the expression and threads it. Renderer
`0x00873200` calls it at `0x00873C40`; scene route
`0x00B5F9B0` calls it at `0x00B5FB75`.

Thus S admitted shared-node combinations can perform source-program copying
and threading S times. The inspected body has no source-version memoization.
This proves the repeated construction mechanism, not that all S combinations
have identical inputs or that reuse is valid.

For object tests, the useful budget is the sum of snapshot/restore mask visits,
reached expression operators and active plane tests across admitted objects,
plus the associated scratch operations. In a large compound scene both
program size and object count can increase. The six-site integer patch changes
bookkeeping within this work; it retains the copies, scratch lifecycle and
number of objects/program evaluations.

A durable redesign must close recursive and alternate culler entry, nested
mask ownership, callback mutation, every reset/append/resize writer and
threaded-program validity. Sharing one scratch area across recursion or
retaining a program merely because the camera did not move is unsafe without
those contracts. Room state, portals, enabled references and provider behavior
also participate. Per-invocation scratch management, exact shared-program reuse
and a different equivalent expression representation are research directions,
not approved implementations.

### Identity-map admission: 37 buckets and two scans

This is a separate map from the earlier BSBatchRenderer pass-category map.
Accumulator constructor `0x00B660D0` initializes:

| Accumulator offset | Native value/purpose |
|---|---|
| `+0x1B4` | Map object; final native vtable `0x010ADFD8` |
| `+0x1B8` | 37 buckets |
| `+0x1BC` | Bucket pointer array |
| `+0x1C0` | Entry count, initialized to zero |
| `+0x200` | Critical section |

The allocation at `0x00B66209` is 148 bytes, exactly 37 four-byte pointers.
Concrete hash slot `+4` is `0x00A63840`, which divides the unsigned
identity by the bucket count and returns the remainder. Equality slot `+8`
is `0x00E92590`, direct identity equality. Entry next/key/value are at
`+0/+4/+8`.

Culler `0x00C4F320` forwards to accumulator slot `+0x9C`,
`0x00B63B10`. Under the critical section:

1. `0x00B63170` hashes and scans a bucket for the identity.
2. If absent, `0x00A5D320` hashes and scans the same bucket again,
   then inserts the new entry at its head.
3. The outer method returns true for the newly admitted identity and false
   for an existing one.

The inspected insertion method has no load-factor growth/rehash branch.
For distinct insertions into an empty map, let n_j be the final occupancy of
bucket j. The two absent scans perform exactly
`sum_j n_j*(n_j-1)` identity comparisons. With N = 37*q+r and 0 <= r < 37,
even the most balanced distribution requires
`37*q*(q-1)+2*r*q` comparisons. A single occupied bucket requires
`N*(N-1)`. These are instruction-derived budgets, not simulated timings or
assumed pointer distributions. Duplicate admissions add their own search cost.

Clear `0x00B63B60` locks and invokes `0x00B601A0`, which walks buckets,
retires their entries and zeroes the count. `0x00C4F360` reaches that clear
through accumulator slot `+0xA0`; `0x00B5E870` calls it at
`0x00B5E89F`. Its lifetime is a native admission interval, not an eternal
"already visible" set. Entry acquisition uses the existing shared node pool
through `0x00E72E50` -> `0x0043A010`; this does not establish an OS
allocation for every object.

**The coverage limit changes its priority.** Inspected callers in
`0x00873200` and `0x00B5F9B0` use `0x00C4F320` when admitting
room/shared traversal roots, including nodes obtained through `+0x104`.
Ordinary geometry registration takes the separate `+0x98` path. Therefore
N is the identity population admitted through this callback between clears.
It cannot be replaced with the 1,095 exterior STAT placements or an imagined
all-mesh count. A scene with few such roots can have negligible collision cost.

The prior pass-map rejection does not eliminate this candidate: that other
map uses pass categories and has reference-source bucket tuning. Read-only
reference source also contains a NOP for the redundant constructor zeroing at
`0x00B66221`; this does not remove the identity map's collision-chain scans.
Reference source does not prove the active provider in the running game.

The closest algorithmic direction is a single find-or-insert traversal.
The later [admission continuation](#single-search-identity-admission-closed-native-design)
closes its narrow native design; use that specification for current readiness.
Capacity growth remains a separate direction. The original gaps were:
reverify every map use/provider, node allocation/retirement, failure behavior,
locking and admission semantics. Bucket count and allocation bytes must change
together; changing one immediate is incorrect. Skipping native clears or
suppressing ordinary geometry registrations is not an equivalent fix.

### Visible-room membership and retained secondary paths

For each admitted work item, `0x00B5F170` calls `0x00B5C6E0` at
`0x00B5F401`. That method linearly searches graph list `+0x30` by identity
before appending an absent room through `0x00A5A310`. It also performs
native NiRefObject retain/release operations.

If R distinct rooms are admitted from an empty list, absent searches require
R*(R-1)/2 identity comparisons. Duplicate visits add searches but no duplicate
list entries. This is a real quadratic membership structure under that
population condition. It does not prove a large R, unlimited portal visits,
or a dominant cost. The small authored room counts above are no evidence of
a large room-membership bottleneck.

Replacing only membership search could be useful if its interval, publication
order, list ownership and auxiliary-index invalidation are closed. Replacing
the visible list or its reference-count behavior without complete downstream
consumer coverage would change more than membership cost.

Light-to-subtree assignment remains another multiplicative mechanism:
`0x00B5D300` -> `0x00BA0110` -> `0x00B9F6A0` visits admitted children
and checks leaf membership. Existing movement, queue, radius and flag gates
remain in force. It is not newly proven that every static light reassigns every
frame. Full/selective scene updates and actor stages retain their already
documented gates and dependencies. Their existence neither attributes the
Fairfax drop nor excludes simulation, scripts, GPU work or driver waits.

### Next static research and implementation boundary

The following work closes different material gaps; it is not a request for a
profiling/debug build.

| Direction | Evidence still needed before selecting an intervention |
|---|---|
| Fairfax common scene/geometry workload | Winning reference/model records and actual NIF hierarchy/materials; native construction/attachment and culling contexts; pass-family and terminal submission ownership; repeated preparation that is truly equivalent |
| Compound construction and snapshots | Complete recursive/alternate caller coverage; program writers and validity interval; scratch allocator failure contract; mask mutation through every admitted callback; threading ownership and provider compatibility |
| Bound/occluder pair reduction | Exact record/shape populations and association; all writers/lifetimes; conservative pair eligibility and ordering; every shape containment provider's side effects and alternate callers |
| Identity map single traversal/growth | All concrete-map consumers, providers, node-pool lifetime, lock scope, allocation failure behavior, bucket publication/destruction and clear intervals |
| Visible-room membership | List reset/publication interval, refcount ownership, every consumer and an auxiliary index's exact invalidation contract |
| Shared preparation or draw combination | Proven material/light/transform/resource equivalence, dirty invalidators, transparency/order, special-pass coverage and current native callback ownership |

The immediate corrective research decision is to stop treating smaller leaf
instruction counts as evidence that the large location workload was addressed.
For Fairfax, common node/geometry/pass work has direct content support; large
portal or occluder populations do not. For room-authored interiors, the compound
builder, shared-program copying, snapshots and admission maps deserve separate
closure. The paths can coexist and amplify different populations.

No production code, configuration, feature default or deployed file was changed
by this reassessment. No candidate here is reported as the measured root cause
or as implementation-ready. The preserved evidence supports targeted static
continuation without inventing a universal consumer, an FPS estimate or a
safe cache/batching contract.

## Scene preparation and submission: optimization plan, 2026-10-12

Status: static research and proposed implementation sequence. No production
changes are made by this plan. Common scene/pass workload is a supported
candidate; neither its dominance nor a particular FPS recovery is established.

The latest request is interpreted as continuing the ordinary scene-traversal
and geometry/pass direction from the scaling reassessment. It has actual
Fairfax placement evidence and applies without requiring an authored room
graph. This continuation traces repeated preparation and terminal submission.
Room-specific optimizations retain their separate coverage limits.

The objective is to reduce repeated calculation or actual submission count.
Smaller integer bookkeeping changes do not, by themselves, remove downstream
matrix calculations, constant uploads or device draws.

### Additional native findings and exclusions

The new [scene submission contract](../analysis/radare2/output/fnv_scene_submission_optimization_plan_contract_20261012.txt)
preserves raw instructions, constructor-published tables and explicit
corrections to exploratory labels. The executable identity above was
reconfirmed. Existing authoritative Ghidra output was retained unchanged.

| Boundary | Verified behavior | Optimization consequence |
|---|---|---|
| 0x00B99C90, batch slot +0x8C in table 0x010B7DC8 | Classifies a pass, looks up its category and records it | Category lookup repeats per registration; it is not the root-identity map |
| 0x00B99A90 / 0x00B99B00 | Prepend / append through linked-list head or tail, reusing spare nodes | Neither searches a growing geometry list |
| 0x00B99770 | Comparator insertion in the active-category list when its group is empty | Search population is activated categories, not all geometry |
| 0x00B994F0 | Reuses selector/category setup when the published pair matches, except category 758 | Global selector setup is already cached |
| 0x00E88DC0 | Ordinary geometry data +0x34 already present returns without packing | Unconditional per-pass vertex repacking is not supported |
| 0x00BD4BA0 | Prepares current geometry and invokes pass and additional constant maps | Selector reuse does not eliminate admitted per-record constant work |
| 0x00E826D0 | Visits two constant-entry array extents and dispatches admitted entries by type | An unchanged shader does not itself suppress these scans |
| 0x00E83DB0 | Calculates predefined values, including matrix products, inverses and transposes in inspected cases | Repeated identical numeric inputs offer a conditional calculation-reuse direction |
| 0x00E745A0 / 0x00E74840 | Submit ordinary shapes / strips, including separate indexed array iterations | One low-poly geometry record can require several device submissions |

The special insertion at 0x00B99A90 is a prepend, not sorted insertion.
Both insertion bodies reach pool helper 0x0043A010 only when their spare list
is empty. This does not establish an OS allocation per pass or a quadratic
geometry-registration loop.

The batch drain at 0x00B9A120 reloads batch/group storage after calling the
draw dispatcher. A retained pointer across that callback requires its own
mutation/reentrancy proof. Removing those reads is not the strong reduction
proposed here.

### Correct resource, constant and primitive boundaries

An older selector/apply audit contains tentative table bases inferred from a
function pointer and an assumed slot. Its candidate 0x010BC074 is four
bytes beyond the base **0x010BC070** written by 0x00BD44C0 at 0x00BD4515.
The [RTTI and selector trace](#shader-identity-and-draw-eligibility)
identifies this table as SpeedTreeBranchShader. Its slots below cannot
establish the callback contract for ordinary static meshes.

| Actual shader slot | Target | Used contract |
|---|---|---|
| +0x6C | 0x00E812F0 | Geometry resource preparation and stream/index binding |
| +0x78 | 0x00BD4890 | Pass-dependent preparation |
| +0x7C | 0x00BD4BA0 | Geometry and constant preparation |
| +0x8C | 0x00A89AF0 | Post-render callback |

The [separate resource-boundary research](graphics_fnv_omv_nvr_hook_d3d9_nvidia_research.md#source-and-executable-identity)
already distinguishes 0x00E812F0 from a primitive draw. Its return cannot be
used to declare a draw finished or restore state needed by the next callback.

The constant-map table is a different object. Constructor 0x00B7E330 writes
**0x010EF544** at 0x00B7E366. Initialization 0x00E81D00 stores its
renderer at +0x3C and device at +0x38. Map slot +0x78 is 0x00E826D0:
thiscall, eleven stack arguments, RET 0x2C. It is not the selector's
one-argument preparation callback.

The type dispatch is preserved in the
[existing constant-record audit](../analysis/ghidra/output/perf/graphics_fnv_pbr_pplighting_interface_record_table_audit.txt)
and reverified here:

| Entry class, entry +0x14 & 0xF0000000 | Map callback | Target |
|---|---|---|
| 0x20000000, predefined | +0x8C | 0x00E83DB0 |
| 0x10000000, constant | +0x90 for its indirect branch | 0x00E84B60 |
| 0x30000000, attribute | +0x94 | 0x00E84BA0 |
| 0x40000000, global | +0x98 | 0x00E84D00 |
| 0x50000000, operator | +0x9C | 0x00E87220 |
| 0x60000000, object | +0xA4 | 0x00E85C40 |

The constant class also has direct device branches. Enabled state at entry
+8, register validity at +0x1C, alternate data at +0x24, class and native
error aggregation participate. The map stores the supplied program at +0x30
before scanning. The inspected complete dispatch body has no unchanged-program
early return. Array extents are read from map +0x26 and +0x16; arrays are at
+0x20 and +0x10. Extents include entries subsequently skipped by the gates.

For ordinary NiTriShape, factory 0x00A744D0 publishes table 0x0109D454.
Geometry slot +0xE0 is 0x00A74600, which prepares native state and
conditionally calls renderer slot +0x1B4. The renderer's constructor-published
table is 0x010EE4BC; +0x1B4/+0x1B8 contain 0x00E745A0/0x00E74840.
The ordinary shape chain is:

    batch record -> B994F0 -> B98E80
      shader +78/+7C and conditional preparation
      shader +6C -> E812F0: resources and bindings
      geometry +E0 -> A74600 -> renderer +1B4 -> E745A0: primitives
      shader +8C: post-render

Admission gates remain part of this chain. Partitioned geometry has separate
submission through 0x00E6D310. Specialized geometry/shader paths are not
covered merely by the ordinary shape chain.

### Priority 1: reuse identical derived matrix calculations

Updated disposition: the later [gap-closure audit](#matrix-reuse-exact-operation-and-call-chain)
proves a repeated WorldViewProjTranspose request and its SSE math contract.
Generic inverse/constant-map caching remains outside the proposed scope.
The original unresolved list below records the earlier plan; use the later
readiness table for the current result.

This is the first CPU preparation direction to close. It targets arithmetic
repetition while preserving uploads and draw ordering. It does not require
discarding visible objects or assuming equal model paths have equal materials.

Two inspected entry families expose the calculation:

- Unskinned preparation in 0x00B7DAB0 calls 0x00B7C750 at
  0x00B7DB5B. That helper first calls transform preparation 0x00E6FBB0,
  then computes a product/transpose from renderer matrices +0x940 and +0xA00
  through D3DX at 0x00B7C780. It uploads four vertex float4 registers from
  register zero through the current pass's vertex wrapper. The helper is
  thiscall with two stack arguments and RET 8.
- Predefined evaluation 0x00E83DB0 copies renderer matrices to local storage.
  Internal IDs 1/2/13/14 use +0x9C0, IDs 3/4/15/16 use +0x980, and
  IDs 5/6/17/18 use +0x940. Selected IDs invert and/or transpose.
  IDs 7/8/19/20 and 9/10/21/22 include a two-matrix product at
  0x00E83EFE, with selected inverse/transpose operations. These offsets
  do not, alone, prove semantic names for every matrix.

The proposed mechanism is **content-validated memoization of a qualified math
operation**. A geometry pointer or frame number is not a valid result key.

1. Intervene at a selected audited math call. Keep native transform
   publication, properties, callbacks, uploads and errors in their current order.
2. Capture complete input matrix bytes, operation/operand order and the
   qualified FP environment in Psycho-owned value storage. A product needs
   both matrices; pointer equality never admits a hit.
3. On a miss, call the admitted math provider and preserve its result,
   failure behavior and observable FP effects. Retain only a result whose
   complete reuse contract is proven.
4. On an exact hit, copy equivalent bytes to the current native destination.
   Preserve the original return contract; never substitute a pointer to cache
   storage for a pointer to the caller's current destination.
5. Use bounded storage and lookup. Collision, capacity pressure, reentrancy,
   unsupported input/provider or missing qualification takes the original
   call. No routine allocation, blocking lock or logging enters the operation.

Value keys avoid retaining geometry/property pointers. Reading current inputs
avoids a guessed camera/transform invalidation schedule. It does not prove
that extra reads are legal under every caller, that an installed provider has
no other effects, or that floating-point status may be ignored.

Do not cache the whole 0x00E6FBB0 method: its prefix calls a renderer-side
callback and publishes matrices, and later arithmetic reads other renderer
state. Do not skip 0x00BD4BA0, a whole constant map or register uploads
merely because geometry/shader identity matches.

Microsoft's [matrix multiplication contract](https://learn.microsoft.com/en-us/windows/win32/direct3d9/d3dxmatrixmultiply)
defines operand order and output. Its
[inverse contract](https://learn.microsoft.com/en-us/windows/win32/direct3d9/d3dxmatrixinverse)
allows null failure. These are constraints, not proof of installed provider
purity, FP effects or singular output contents. Replacing D3DX arithmetic with
a newly written formula is not proposed.

**Work budget:** M admitted operations and H qualified exact hits become M-H
native calculations. Key reads/comparisons are added; hits still copy the
result and execute native uploads. The evidence does not establish H or which
predefined IDs are used in the reported view. A single last-result cache can
miss when other geometry is processed between equivalent passes. Storage size,
indexing and a useful miss-cost bound must follow actual submission order.

Implementation gaps to close:

- Recover actual constant-map construction for the pass families used by the
  relevant winning meshes. Establish the expensive operations and repeated
  inputs; not every geometry evaluates every predefined ID.
- Prove selected call-site stack/register liveness, thunk ABI, aliasing and
  supported provider behavior. Specialize by capability without inspecting
  or patching another mod.
- Prove numeric, return, failure-output and FP control/status equivalence.
  Finite input alone does not imply a successful finite inverse.
- Establish thread/recursive ownership and legal current-input snapshots.
  Do not introduce a shared mutable cache behind a render lock.
- Derive bounded value storage and acceptable miss cost. If static data cannot
  establish repeated expensive calculation, do not install the cache merely
  because a helper is frequently reachable.

The calculation boundaries and a design avoiding guessed invalidation are
established. The listed contracts remain open; this is not implementation-ready.

### Priority 2: consolidate primitive arrays within one geometry

Updated disposition: [actual mesh inspection](#fairfax-mesh-population-and-the-array-candidate)
found one array in every one of 238 inspected geometry-data blocks. This
proposal saves zero draws in that population and is removed from the current
Fairfax implementation sequence. Native multi-array support exists, but its
existence alone is no longer treated as a reason to build this optimization.

This reduces terminal draw count without combining different scene objects.
It has a narrower equivalence problem than cross-object instancing.

The ordinary indexed strip branch in 0x00E74840 uses buffer +0x34 as
the index-buffer presence gate and iterates array count +0x48. If lengths at
+0x4C are present, each length minus two supplies primitive count; otherwise
it reads +0x40. Device slot +0x148, DrawIndexedPrimitive, is called at
0x00E749E6 for each array. Start index advances by primitive count plus two.

The ordinary shape branch also iterates arrays at 0x00E746F0..0x00E747F9;
its ordinary non-segmented device call is 0x00E747E3. Segmented shapes have
an additional enabled-range branch. Non-indexed submission and skin partitions
are distinct. None is a plain strip concatenation by default.

For the qualified indexed strip branch, S reached arrays require S device
draws per submission. Low polygon count does not bound S. This is an
instruction-derived budget, not proof of high S in the Fairfax winning NIFs.

The proposed first coverage is a proven immutable ordinary indexed strip with
multiple compatible arrays. Prepare an equivalent single index sequence
outside the draw hot path and submit it once at the same native geometry
boundary. Preserve vertex data, exact nondegenerate triangle order, winding,
constants, material, base vertex, pass and surrounding callbacks.

Representation choices remain open: parity-correct strip stitching with
degenerate indices, or triangle-list conversion preserving strip winding.
Microsoft documents alternating winding and
[degenerate strip connections](https://learn.microsoft.com/en-us/windows/win32/direct3d9/triangle-strips).
That does not establish FNV's actual indices, compatible ranges or provider
behavior. Choose after inspecting the actual data and all consumers, including
index-memory growth, primitive limits and additional vertex work.

Implementation gaps to close:

- Find exact index packing, publication, replacement and retirement boundaries.
  Prove source lengths/indices, index width, topology, base vertex, primitive
  type and checked size conversions.
- Prove sharing before changing native buffer metadata. An alternate buffer
  needs explicit ownership; allocation failure retains a valid native path.
- Close device loss/reset, unload and worker concurrency. Preserve existing
  stream validation and the
  [static-buffer safety contract](parallel_io_engine_contract.md#static-vertex-buffer-lifetime).
- Prove the qualified per-array sequence has no material/state/callback
  transition omitted by consolidation. Preserve final native dirty flags.
  Chain supported renderer providers at the actual submission boundary.
- Skinning, segmented/enabled ranges, dynamic data and unqualified providers
  retain full native rendering. This is eligibility for an additional
  optimization; it does not remove those features or objects.

**Work budget:** a qualified S-array geometry changes from S calls to one,
saving S-1 for each admitted pass using the prepared representation. A
one-array geometry saves zero and should receive no conversion. Required
visible triangles remain unchanged; extra indices, any degenerate work,
preparation cost and resource lifetime must be counted.

The array multiplier and terminal device boundaries are proven. Actual high-S
coverage, equivalent index construction and resource ownership are unresolved.

### Priority 3: combine equivalent opaque instances

Updated disposition: [actual shader inputs](#cross-object-batching-actual-input-contract)
confirm that shared transforms and object-specific lighting prevent a simple
draw merger. Shader version alone is not the decisive exclusion; indexed
instancing requires device VS3 capability and suitable per-instance inputs.
This remains a renderer extension with unclosed contracts.

If ordinary geometry already uses one array, separate compatible instances
may be the remaining submission multiplier. Fairfax base placements show
repeated model paths, not equivalent loaded geometry, material or lighting.

The inspected ordinary drain dispatches each recorded pass. Grouping by pass
category does not combine those objects. Reordering a linked list would still
leave individual preparation and submission.

The conditional design preserves visibility/admission and collects only
equivalent admitted opaque instances inside a proven batch interval. Bounded
instance data would supply equivalent per-instance transforms and other
necessary values. Unsupported records retain complete native rendering.

Equivalence includes shaders, textures/samplers, constants, lighting, transform
math, render/depth/stencil state, vertex/index resources, base vertex, pass
identity and order. Native geometry callbacks cannot simply be omitted.

Microsoft's [D3D9 instancing contract](https://learn.microsoft.com/en-us/windows/win32/direct3d9/efficiently-drawing-multiple-instances-of-geometry)
requires suitable vertex-shader support and instance stream configuration,
including restoration of stream frequencies. It supplies no instanced
counterpart for FNV's shaders. Existing native-family research includes
shader-model-2 variants; shader-model-3 indexed instancing cannot be assumed
for every family.

Required closure: actual compatible instance groups; complete shader bytecode
and declarations; light/constant ownership; every batch callback and safe
interval; device capability; state restoration; unload/reset/resource
ownership; transparent, decal, reflection, shadow and other special passes.
This is a renderer-level change, not an append-function patch.

**Work budget:** K qualified compatible instances can become one terminal
submission for that group, but still need K correct instance records.
GPU work and upload cost remain. No compatible group means no such saving.
The possible count reduction is larger, and so is the unclosed contract.

### Pass lookup: smaller work with existing overlap

The native pass map is an integer map. Constructor 0x00B9A5B0 publishes
0x0106CF68 for the map at batch +0x0C. Hash 0x006C6A60 divides the
unsigned key by the current bucket count; equality 0x006B81D0 compares
integers. Lookup 0x00853130 uses virtual callbacks and a chain and leaves
its output unchanged on a miss.

A guarded specialization at 0x00B99D87 could remove those virtual calls
while retaining current buckets and full-width keys. It would leave insertion,
clear and destruction native and require no persistent side index.
Ordinary categories are read as 16 bits, but a nonzero supplied override
replaces them with a full 32-bit value at 0x00B99D76. A presumed bounded
direct array therefore lacks complete key coverage.

Read-only Stewie 10.00 source already specializes this exact call and jointly
increases constructor allocation and bucket count to 1009. Current active
provider overlap is unknown. Duplicating it is not evidence of a new benefit
in the owner's deployed setup. The [queue benchmark](#batch-queue-measurements)
measures the vanilla comparison only. A diverted registration call is
outside that optimization.

Do not replace generic 0x00853130 globally; it has unrelated consumers.
Do not introduce direct category storage before closing key coverage and every
publication, mutation and destruction path.

### Psycho ownership and delivery sequence

These mechanisms belong in the core's existing mods/perf ownership. The
helper remains a service forwarder; no work moves to OMV or the allocator.

| Conditional implementation scope | Proposed owning module | Required closure |
|---|---|---|
| Qualified matrix-operation reuse | psycho-engine-fixes/src/mods/perf/geometry_matrices.rs | Actual repeats, exact call/FP/provider contract, bounded value storage |
| Equivalent per-geometry array submission | psycho-engine-fixes/src/mods/perf/geometry_arrays.rs | Actual multi-array data, complete resource lifetime and topology equivalence |
| Equivalent opaque instance submission | psycho-engine-fixes/src/mods/perf/geometry_instances.rs | Family-complete shader/resource/state/order contracts and compatible instance data |

No module or setting is created now. Each mechanism needs independent
admission/failure status. Use existing hook/transaction abstractions and
supported provider chaining. Do not detect another mod by name or force
ownership of a boundary whose behavior is unknown.

1. Resolve relevant winning meshes and native pass/constant data from
   available static sources. Count nodes, geometry, constant families,
   primitive arrays and compatible instance groups separately. Base
   reference counts must not substitute for draw counts.
2. Close matrix reuse where data establish repeated expensive calculations.
   Keep native uploads and rendering callbacks intact.
3. Close within-geometry array consolidation where S exceeds one. This can
   reduce API calls without cross-object shader changes.
4. Pursue instance batching for remaining compatible separate submissions.
   Unknown lighting/material equivalence cannot admit a group.
5. Continue compound/occluder/root-identity work separately under the earlier
   reassessment. Their coverage limits remain unresolved.

Before any implementation, establish behavior at its actual boundary.
Numeric qualification must execute the admitted math and production reuse
path, including failures and FP effects. Topology qualification must exercise
actual indices and production conversion, not a mirrored formula or source
assertion. Complete rendering/startup behavior remains subject to the
applicable Psycho engine-fix gate. Static budgets, compilation and fewer
counted calls do not establish image or FPS equivalence.

| Readiness question | Result |
|---|---|
| Is there location-scaled ordinary scene/geometry/pass work? | Proven for admitted work |
| Does selector reuse remove all constant preparation? | No; admitted constant dispatch remains |
| Can one low-poly geometry cause several device draws? | Yes, on the verified indexed array paths |
| Are repeated expensive calculations / high array counts proven for the reported view? | No; winning geometry/pass data remain missing |
| Is a strong production optimization ready from these facts alone? | No; the explicit contracts above must be closed |
| Is this the measured cause of the 80-100 to 30 FPS drop? | Unknown |

This plan specifies larger operation-count reductions, exact native
interventions and the evidence needed to implement each. Confidence in the
candidate does not substitute for purity, topology, lifetime or cost proof.


## Scene submission gap closure, 2026-10-12

This continuation tests the proposed mechanisms against actual installed
assets and the supported native executable. It closes several earlier unknowns,
but does **not** establish a strong, accepted implementation for all three
proposals. Array consolidation is rejected for the inspected Fairfax model
population. Cross-object batching requires a different shader/input contract.
Matrix reuse has a specific arithmetic target and a bounded conditional design;
provider admission, its net cost and native behavioral qualification are still
material gates. None is established as the cause of the reported FPS drop.

The retained sources are:

- [Native scene/math gap closure](../analysis/radare2/output/fnv_scene_submission_gap_closure_20261012.txt):
  97 focused MCP captures, including constant construction, both math call
  sites, provider dispatch/leaf instructions, light preparation and renderer
  synchronization. Exploratory alignments and corrected labels are explicit.
- [Physical Fairfax mesh population](../analysis/radare2/output/fnv_fairfax_mesh_array_population_20261012.txt):
  model variants, complete admitted geometry-data blocks, parsed property
  flags and the archive index census.
- [Actual shader inputs](../analysis/radare2/output/fnv_scene_submission_shader_inputs_20261012.txt):
  installed SDP record checks and actual compiled NVR constant tables.
- [Read-only asset reader](../analysis/radare2/fnv_mesh_array_reader.py):
  supported BSA/NIF layouts and explicit unsupported-input reporting.

The FalloutNV identity remains the executable recorded earlier in this audit
and is rechecked in the raw capture. The separately inspected math DLL is
PE32 i386 with preferred base 0x00400000. Its addresses below are **provider
preferred VAs**, not executable hook addresses or runtime module addresses.
Production admission must relocate verified capabilities to the current
mapping; it must not hard-code those preferred addresses into the game.

### Fairfax mesh population and the array candidate

The earlier record audit supplies 45 distinct top-STAT model paths across
seven Fairfax exterior cells and the maintenance/metro interiors. These are
the top entries retained by that audit, not every placed model in those cells.

The new reader searches physical sources from the configured Default profile:
539 enabled mod directories, overwrite and the game's physical Data directory.
It indexes 92 BSA paths. Ninety-one indexes are admitted; the malformed
83-byte Invalidation archive is explicitly rejected. Its single declared file
and physical dummy.dds bytes provide no mesh payload. The BSA-103 JIP asset
archive has no target-path matches. The voice archive's 105 zero padding bytes
are retained as a format finding, not silently interpreted as more files.

| Inspected population | Result |
|---|---|
| Target model paths found in physical sources | 45 of 45 |
| Physical model variants parsed | 117 |
| Geometry-data blocks parsed | 238 |
| NiTriStripsData / NiTriShapeData | 235 / 3 |
| Geometry with more than one array | 0 |
| Parsed geometry-data consistency | All 0x4000 |
| Parsed geometry skin links / geometry controller links | All -1 / -1 |

Counts include competing archive/loose variants. They are **not** counts of
simultaneously loaded geometry, winning assets, visible objects or device calls.
The profile setting does not prove the identity of the owner's reported run.
Parent-node controllers, runtime material changes and every possible model in
the location are outside this reader's conclusions.

The conclusion is nevertheless concrete: within this inspected population,
S=1, so the proposed saving S-1 is zero. Do not create alternate index buffers,
change packing or add a draw wrapper for these models. Further lifetime work on
an alternate representation would not turn this zero-saving case into a fix.

Multiple blocks in one NIF are a different multiplier. MetroTunnelTrans01 has
eight geometry blocks and eight PPLighting properties in the inspected base
asset, each with one array. Building pieces also contain multiple geometry and
property blocks. Joining arrays cannot merge those independent scene/material
boundaries. Likewise, StreetLitter02 and road-rubble pieces have alpha-tested
properties; inspected lamp/blood variants include alpha blend or different
shader property types. A repeated path is not sufficient opaque eligibility.

The native packing audit adds a safety correction for any future actual
multi-array workload. 0x00E8F200 checks/reuses an INDEX16 resource, locks it
and copies into the lock destination. On its inspected Lock-failure branch it
releases the resource but retains the pointer in ESI before returning.
A replacement may not infer an all-failures-return-null contract from this
helper or its earlier clipped pseudocode. Preserve the existing
[buffer publication/retirement contract](parallel_io_engine_contract.md#static-vertex-buffer-lifetime).

**Disposition:** remove within-geometry array consolidation from the current
Fairfax implementation plan. Reopen it only with actual admitted S>1 data.
This closes its present selection question by rejecting the unsupported benefit,
rather than inventing a high-array workload.

### Matrix reuse: exact operation and call chain

The useful new finding is a repeated **request for product/transpose**, not a
claim that every predefined constant performs an inverse every draw.

For SpeedTreeBranchShader, the native constants callback is 0x00BD4BA0.

1. It calls 0x00B7DAB0 at 0x00BD4BE0.
2. In the unskinned branch, 0x00B7DAB0 calls 0x00B7C750 at
   0x00B7DB5B.
3. 0x00B7C750 keeps transform preparation 0x00E6FBB0, then calls
   D3DXMatrixMultiplyTranspose at **0x00B7C780** with renderer +0x940
   as the first operand and +0xA00 as the second. It uploads four float4
   vertex constants at c0.
4. The callback subsequently executes its effects callback at 0x00BD4C10,
   applies the global ShadowLight pixel map at 0x00BD4C46 and its vertex
   map at 0x00BD4C72.
5. The global vertex map defines WorldViewProjTranspose at c0. Its predefined
   evaluator computes the same operation from those renderer offsets at
   **0x00E83F98**, then calls the program's upload method at 0x00E83FB3.

The definition is established through actual construction, not a name guessed
from a matrix offset. Selector 1 in 0x00B55560 creates the global ShadowLight
through 0x00B7A380; its constructor publishes 0x010AF2F8, whose +0x11C
initializer is 0x00B7E430. That initializer registers WorldViewProjTranspose
with flags 0x20000009 and register zero through map +0x68 at
0x00B7E4E5. Name publication at 0x00A9D234..0x00A9D254 assigns ID
0x17 (23); 0x00E829B0 writes the ID to entry +0x10. The actual map
table 0x010EF544 dispatches +0x78 to 0x00E826D0 and predefined +0x8C
to 0x00E83DB0.

The SpeedTreeBranchShader object's **own** constants initializer is 0x00BD4D30.
It builds its own maps and registers TreeData/WindMatrices through
0x00BB2F50 at c42/c43. It does not call the inherited 0x00B7E430
initializer. Do not count the two later own-map applications as two additional
WVP calculations.

The map evaluator retains its live admission gates: nonnull entry, enabled
entry +0x08, and a usable register/name binding. Construction proves that the
calculation is requested by this family; it does not prove that every current
pass keeps that entry enabled. Likewise, callbacks/helpers between the two
operations can change inputs. Only exact current operand equality can admit
reuse. No unconditional deletion of either operation is authorized.

0x00B7C750 itself has five native callers. Hooking its inner math call reaches
all of them. Restrict eligibility by the actual math and input contract.

#### Math provider, ABI and FP effects

Both audited executable call sites call thunk 0x00EE6DFE, which resolves
through import slot 0x00FDF410. The inspected installed 32-bit
d3dx9_38.dll is the Lutris d3d_extras math provider referenced by the prefix
symlinks. This proves available physical code, not the running process's
bound import or selected CPU implementation.

The provider's export at 0x005827E4 jumps through slot 0x0077B058.
Initially that slot points to trampoline 0x005827CC. Its initializer
0x00596F54 uses synchronization, registry policy and CPU dispatch and rewrites
function slots. **The first invocation has observable initialization effects
and must execute normally.** A cache must not suppress it.

The SSE product/transpose leaf is 0x007633E7..0x0076352E:

- It reads both complete 64-byte operands and writes exactly 64 output bytes.
  All source reads precede output stores. The audited callers use stack output
  and separate renderer operand ranges.
- It contains 91 instructions, including 16 MULPS and 12 ADDPS: 64 lane
  multiplies and 48 lane additions. Summation order differs between rows;
  an algebraically equivalent replacement formula is not byte-equivalence.
- It has no internal calls, global memory access, x87 operations or MXCSR
  control changes. Its floating-point side effect is SIMD exception status.
- It returns the current output pointer in EAX with RET 0x0C. A wrapper
  must therefore have the verified 32-bit stdcall three-pointer ABI.
  Both native callers overwrite volatile values before their next use.
  Preserve EBX/ESI/EDI/EBP, stack discipline and direction flag; cache
  storage must never become the returned output pointer.

The x87 implementation at 0x005827EF and the 3DNow implementation at
0x0075FCDE have different FP state effects. The latter starts with FEMMS.
They are not admitted by the SSE-only proof. Unknown providers and dispatch
choices must keep the original call, including their own errors/effects.

Intel's [IA-32 SDM, volume 1](https://www.intel.com/content/dam/support/us/en/documents/processors/pentium4/sb/25366521.pdf),
sections 10.2.3.1-10.2.3.4 and 11.6.6, establishes the relevant MXCSR
status, mask and control semantics. Admit reuse only with all exception masks
set: MXCSR & 0x1F80 = 0x1F80. Key all non-status MXCSR bits, including
rounding, FTZ and DAZ. Integer comparisons/copies must not perform FP arithmetic.

A safe replay rule avoids clearing status or guessing which already-set flags
the saved operation would have raised. Let B be the six status bits before
a recorded native operation, A those after it, and C the current six bits.

- Require identical operand bytes and control bits.
- Admit a hit only if C contains every bit in B: (C & B) = B.
- Restore status C | A while retaining current control/reserved bits.
- Otherwise execute the original operation and record a new eligible result.

Proof: for this all-masked, non-clearing leaf, A = B | E, where E is the
operation's raised status. Under B being a subset of C, C | A = C | E.
This reproduces the native post-status even when E included flags already set
in B. If a caller has cleared a bit from B, the hit is rejected because E
cannot be recovered from that record. Never replay A unconditionally or erase
the caller's current flags. Unmasked exceptions retain native execution.

This establishes a conditional numeric contract. It is not an executed
comparison of a production wrapper with the native provider.

#### Bounded mechanism and remaining safety conditions

The smallest proposed mechanism is one owned record containing two input
matrices, one result, provider/dispatch identity, FP control and before/after
status. No geometry, shader, buffer, constant-map or stack pointer is retained.

The design must resolve input capture **before** implementation. Taking a key
snapshot and then invoking the provider on the original live pointers can
associate a result with different input bytes if a writer intervenes. Checking
again afterward does not rule out an ABA change. Exact byte equality alone
does not prove a legal, stable input interval.

For a completely admitted pure leaf, a narrower alternative is to capture the
native input values once, using its proved read widths/order, and calculate
from those owned operands on a miss. The leaf loads the second operand as
eight qwords, then the first as sixteen dwords before output stores. This
avoids an additional read of live engine operands on the miss and does not
retain engine lifetime. It still needs a verified bridge and native
read/ownership contract; do not silently change arbitrary provider arguments.
Unknown or lazy providers receive the original arguments unchanged.

A shared record needs a nonblocking ownership claim, not an assumed single
render thread. A failed claim immediately retains native work. Do not hold
the claim over an opaque provider/callback. Lookup copies an eligible result
into local owned storage; publication replaces the complete record under the
claim. Reentrancy never waits, and no partly published record is visible.
A value record does not require guessed frame/camera/cell/reset invalidation.

There is real renderer synchronization to investigate, rather than an invented
thread guarantee. 0x004A0370 enters the critical section at renderer +0x80;
0x004A03C0 leaves it through 0x0082F1F0. The lock/unlock wrappers at
0x008672B0/0x008672D0 use the published renderer. Those helpers do **not**
write NiCriticalSection's auxiliary +0x18/+0x1C fields, so those fields cannot
serve as proven ownership tokens.

Other transform writers exist: 0x00E6FDA0 publishes renderer +0x940 before
skin drawing, and the shader path at 0x00E8D260 calls transform publication
at 0x00E8D2A0. The
[IO contract](parallel_io_engine_contract.md#static-vertex-buffer-lifetime)
already records worker reachability of renderer prepacking. Renderer lock
existence alone does not prove complete writer exclusion at both new hook
sites. Additional current input ownership/admission remains necessary.

Provider admission is equally concrete. Verify the complete supported thunk,
export/dispatch route and pure leaf in a mapped live range; retain native work
for anything else. Recheck current import/dispatch and relevant bytes before
skipping a call. Do not learn arbitrary observed code as a pure provider, rely
on a DLL name/hash, or patch any provider. Byte comparisons cannot synchronize
a concurrent code writer or prove mapping lifetime. A cold-only code check
therefore cannot silently become a lifetime/quiescence guarantee.

#### Implementation scope and work budget

If the remaining conditions are closed, the first implementation belongs in
psycho-engine-fixes/src/mods/perf/geometry_matrices.rs and redirects only the
two math CALL sites 0x00B7C780 and 0x00E83F98. Use existing direct-call
provider chaining and transactional rollback. Neither the D3DX export nor a
generic constant-map/device function is replaced.

Keep all transform publication, effects callbacks, constant-map iteration,
register uploads, state transitions, visible geometry and device submissions
in their current order. Preparation is inert before admission. Native lazy
math initialization stays native. Core ownership remains independent of the
helper, OMV, IO allocator and D3D resource management.

No TLS, hot allocation, blocking cache lock or per-operation log is part of
the design. Any new static state, configuration field or pre-Deferred hook is
still a startup footprint change governed by
[nvse_startup_phase_safety.md](nvse_startup_phase_safety.md).

For M operations and H qualified hits, arithmetic changes from M native
calculations to M-H. Each admitted hit removes the leaf's 16 MULPS and 12
ADDPS, but still requires input capture/comparison, provider checks, ownership
and output/status replay. A miss adds that work and performs the full native
calculation. Full 328-byte provider checking is a substantial additional
budget; do not hide it behind a constant-time label.

For a local two-operation pair with unchanged inputs, eliminating one
calculation removes half of **that pair's matrix arithmetic**. It removes
zero uploads, zero draw calls and zero required geometry work. The actual hit
rate and net CPU-time benefit are unknown. Nothing here supports a 50 percent
frame improvement or restoration of the reported 80-100 FPS.

The unconditional native inverse-world helper 0x00C4C2D0 is a separate path.
Its unskinned branch calls 0x004B4880 and preserves a specific x87
rounding/store sequence. Read-only comparison source even leaves a transform
inverse replacement disabled with a flickering comment; that is not proof of
a cause, but it prevents treating the replacement as established equivalence.
Do not add inverse caching or a new inverse formula to this narrow patch.

### Cross-object batching: actual input contract

All 16 installed shader packages are checked against the existing SDP
manifests: record name, extent, stage/version and final END token. Each package
has 148 SLS vertex records, all vs_2_0. Actual package-019 disassembly,
including SLS2028, reads a shared c0..c3 matrix for position and c25/c26
for light direction/position and radius. Different placements cannot share
those registers merely because their model path is equal.

The actual NVR overwrite cache is a different physical input: 51 SLS vertex
files have vs_3_0 tokens. The two inspected vertex constant tables still include
a single ModelViewProj matrix at c0 and LightData at c25. Actual cached SLS2037 pixel
code declares PSLightColor at c3 and other shared constants. These files do
not establish which shader the reported view binds.

Microsoft's [indexed instancing contract](https://learn.microsoft.com/en-us/windows/win32/direct3d9/efficiently-drawing-multiple-instances-of-geometry)
requires VS3-capable hardware and per-instance stream setup/restoration. It
allows programmable shaders; a vs_2_0 token alone is **not** proof that
indexed instancing is forbidden. The actual blocker is that the inspected
program/input contract does not consume separate transforms and lighting per
instance. A vs_3_0 replacement using the same uniform contract does not solve it.

Native lighting confirms why the distinction matters. 0x00B78A90 iterates
current pass lights and stages each through 0x00B70820. The point-light branch
at 0x00B78C42 transforms position by the current inverse-world input; other
branches scale radius or transform/normalize direction. It publishes these
object-space values to 0x011FD9A8 and following slots. Identical light
pointers do not imply equal prepared values for different world transforms.

An equivalent instanced renderer must therefore establish all of the following:

| Required contract | Concrete evidence needed |
|---|---|
| Per-instance vertex inputs | Exact instantiated program/declaration pair carrying current transforms and object-space eye/light inputs, with unchanged numerical/visible output |
| Pixel lighting/material equivalence | All pixel constants, samplers, textures, light membership/order, blend/depth/stencil/fog and material flags identical, or an equivalent per-instance pixel-light representation |
| Safe batching interval | Complete native preparation/effects callback coverage and ordering; no callback observes a deferred draw or changes shared state between group members |
| Qualified membership | Actual current buffers/ranges and immutable geometry eligibility, not model-name or base-form equality |
| Resource lifetime | Owned instance storage, device loss/reset/unload handling, failure rollback and existing worker/buffer contracts |
| Full native coverage | Correct handling of skin, alpha, decals, reflections/shadows and every unsupported family through native rendering |

**Disposition:** no drop-in draw merger is ready. The reader does not establish
a compatible current group or a complete shader counterpart. Those are real
missing inputs/design contracts, not bookkeeping tasks that another instruction
dump can manufacture. Creating the new renderer/shaders would be implementation
work requiring its own behavioral qualification. It is not authorized in this
research-only continuation.

### Current readiness of the original submission proposals

| Question | Current evidence and disposition |
|---|---|
| Do the inspected Fairfax models contain a large within-geometry array multiplier? | No: all 238 blocks have one array. Reject that optimization for this population. |
| Is there an actual repeated expensive calculation request? | Yes: the two native WVP product/transpose paths and global constant registration are proven. |
| Can an exact SSE operation preserve numeric and sticky-status behavior? | Conditional mathematical/ABI contract specified; no production bridge comparison executed. |
| Does exact content checking alone close live operand/provider ownership? | No. Snapshot association, complete writer exclusion, mapped-provider lifetime and code-writer quiescence remain material. |
| Are installed shader assets ready for equivalent cross-object instancing? | No per-instance transform/light input counterpart or current compatible group is established. |
| Is the matrix cache a proven net performance win? | No: removed arithmetic and added work are explicit, but their net cost is unqualified. |
| Can all three planned optimizations be called implementation-ready? | No. One is rejected here, one is a narrow conditional candidate, and one requires a renderer extension. |
| Has the Fairfax root cause or a numerical FPS recovery been proven? | No runtime attribution or timing is supplied by static data. |

Further cache research must address the remaining **material** matrix
conditions: complete admitted native input-owner/writer scope, the exact live
provider route and stable mapped range, a bounded bridge preserving input
association/FP/ABI, and a cost comparison that includes admission. Do not spend
more time on zero-saving arrays or generic pass-map specialization already
covered by existing comparison source.

The repository's behavioral and startup gates apply to production changes and
acceptance. They do not prevent further static research. This audit continues
below rather than treating a future implementation gate as a research blocker.
No game run, profiling, debug build, production edit, package or commit was
performed.

## Ownership and fixed-index continuation, 2026-10-12

Evidence is retained in the [matrix ownership continuation](../analysis/radare2/output/fnv_scene_matrix_ownership_continuation_20261012.txt).
Addresses remain specific to the supported FalloutNV.exe identity recorded
above. The raw capture explicitly corrects exploratory labels, misaligned
windows and radare2 NULL references. Those probes are not caller proof.

### Renderer synchronization and borrowed ownership

The following native scopes are now established directly:

| Scope | Acquisition | Release | Consequence |
|---|---|---|---|
| Main rendering stage, 0x0086FF70 | 0x0086FF94 -> 0x004A0370 | 0x00870594 -> 0x004A03C0 | World-render branches at 0x00870244/0x008702A9 execute between these sites. This is a rendering stage, not an actor worker. |
| LoadingMenu draw, 0x0078D080 | 0x0078D08D -> 0x004A0370 | Normal 0x0078D1B0; early exits release separately | Its draw interval participates in the same renderer exclusion. |
| Geometry prepacking, 0x00E74120 | 0x00E7413E enters renderer +0x80; 0x00E7414B enters +0x100 | 0x00E744A0/0x00E744A3 release both | This prepacking path is not evidence of an unlocked matrix writer. |

0x0043C4B0 obtains the published renderer from 0x011F4748.
0x004A0370/0x004A03C0 enter/leave its critical section at +0x80.
However, 0x004A03A0 delegates its apparent lock predicate to 0x00ACBB70,
which returns zero. It is not an owner-thread or recursion-depth query and
cannot admit a matrix cache. NiCriticalSection's auxiliary fields likewise
remain unsuitable as ownership tokens.

The alternate publication at 0x00E8D2A0 belongs to
NiDX9FragmentShader's virtual +0x60 path: constructor 0x00E8DB90 publishes
table 0x010EFF44, whose +0x60 entry is 0x00E8D260. The same table's +0x6C
stream-preparation route forwards to 0x00E812F0. These are distinct stages;
generic worker reachability of resource preparation does not establish
worker execution of the matrix publisher.

Shader setup 0x00E818D0 stores the renderer at shader +0x18 without retaining
its reference count. It separately AddRefs the Direct3D device stored at
+0x14 and obtains render state from renderer +0x8B8. The renderer pointer is
borrowed. Neither the device reference nor the shader's existence proves a
retained renderer lifetime for a cache. Original synchronous native calls
remain different from storing that pointer beyond their interval.

Camera setup 0x00E6C780 publishes the combined view/projection matrix at
renderer +0xA00 through 0x00E6CF04 -> D3DXMatrixMultiply. The three confirmed
renderer +0x940 destinations in the low-level renderer are 0x00E6FBCF,
0x00E6FDCA and 0x00E70424. These writer facts and the scopes above narrow the
ownership problem. They do not establish complete exclusion for arbitrary
virtual callers or foreign renderer callbacks.

### Provider lifetime and cache cost remain separate questions

Microsoft's [GetModuleHandleEx contract](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulehandleexa)
provides a concrete module-lifetime mechanism: FROM_ADDRESS selects the
module by an address; retaining its acquired reference protects the mapping,
and PIN extends that protection to process termination. Neither mechanism
freezes executable bytes or the D3DX dispatch slot. A module-name lookup
without retaining a reference is insufficient.

[VirtualQuery](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualquery)
reports page state and access. It does not acquire a lifetime lease or exclude
code writes. Existing radio capability admission explicitly relies on a
separate provider-lifetime contract; its page probe cannot be reused as that
missing proof for D3DX.

The owned-input alternative remains the appropriate cache design to investigate:
read the qualified pure leaf's inputs once, calculate from the owned values,
and key the result by those exact values. A pre-snapshot followed by a call on
live engine inputs remains invalid. Complete read/bridge/provider admission is
still needed; neither the lock predicate nor a page probe closes it.

The cost issue is concrete. The eligible native SSE leaf has 16 MULPS and
12 ADDPS. An aligned-DWORD checker of its complete 328-byte body needs
81 DWORD comparisons plus four edge-byte comparisons at its observed alignment.
That is in addition to two matrices' capture/comparison, status handling,
result copying and nonblocking record ownership. These counts establish added
work, not CPU time. The current cache proposal has no proved net saving and
must not be described as a strong optimization merely because it can skip a
matrix calculation.

### New candidate: fold the inverse expansion's fixed indices

The unskinned branch of 0x00C4C2D0 contains a different kind of avoidable work.
After the original inverse-transform call at 0x00C4C2EA -> 0x004B4880, it
expands the stack-local inverse into a 4x4 matrix. It is straight-line code,
not a runtime loop. Nine groups each form a 3x3 source address as:

```text
index = 0, 1, or 2
index *= 12
source = EBP - 0x34 + index + column * 4
```

Every index is explicitly initialized immediately before its IMUL. Every
column is also a fixed immediate. No engine field, callback result, matrix
content or cached state determines those integers.

The narrow candidate changes each nonzero index initializer from 1/2 to
12/24 and replaces its three-byte IMUL with 8D 49 00, LEA ECX,[ECX+0].
Zero initializers retain their XOR. This neutral instruction performs no memory
access, leaves ECX unchanged and fits every displaced multiply exactly.
Its encoding is independently decoded from native padding at 0x00409699;
that is encoding evidence, not an executed behavioral test.

Each initializer/multiply pair is one size-preserving owned patch. The complete
proposed windows are:

| Start | Source (row,column) | Exact original bytes | Proposed replacement bytes |
|---|---|---|---|
| 0x00C4C2EF | (0,0) | 33 C9 6B C9 0C | 33 C9 8D 49 00 |
| 0x00C4C314 | (1,0) | BA 01 00 00 00 6B D2 0C | BA 0C 00 00 00 8D 49 00 |
| 0x00C4C33D | (2,0) | B8 02 00 00 00 6B C0 0C | B8 18 00 00 00 8D 49 00 |
| 0x00C4C36E | (0,1) | 33 D2 6B D2 0C | 33 D2 8D 49 00 |
| 0x00C4C397 | (1,1) | B8 01 00 00 00 6B C0 0C | B8 0C 00 00 00 8D 49 00 |
| 0x00C4C3C3 | (2,1) | B9 02 00 00 00 6B C9 0C | B9 18 00 00 00 8D 49 00 |
| 0x00C4C3F7 | (0,2) | 33 C0 6B C0 0C | 33 C0 8D 49 00 |
| 0x00C4C420 | (1,2) | B9 01 00 00 00 6B C9 0C | B9 0C 00 00 00 8D 49 00 |
| 0x00C4C44C | (2,2) | BA 02 00 00 00 6B D2 0C | BA 18 00 00 00 8D 49 00 |

#### Preserved numerical, ABI and lifetime contract

After each patched group, the original index register still contains 0, 12 or
24. Its original LEA therefore obtains exactly the same stack address.
The original column initialization and SHL remain. The neutral ECX operation
does not disturb a base, index or temporary, even when another register held
the multiply's result.

Every x87 instruction remains at its original address and in its original
order. This includes all nine source FLDs, intermediate single-precision
spills/reloads at EBP-0xD4 through EBP-0xF4, scale multiplications, output
stores, translation stores, and zero/one construction. No source/output
read is removed or added. NaNs, infinities, signed zero, x87 precision/rounding,
masked/unmasked exceptions and sticky status continue through those same
floating-point instructions. No alternative inverse formula is introduced.

The original integer SHLs overwrite the architecturally defined arithmetic
flags before the floating-point work. Undefined AF/OF from a multi-bit shift
are not promoted to a new contract. Native return flags are also dead: all
six inspected callers execute ADD ESP,0x0C before using a condition. At
0x00BBF029 one MOV precedes that ADD; it does not consume flags.

The complete native callers are 0x00B7DB48, 0x00B7DE7D, 0x00B7DF70,
0x00B7E084, 0x00B7E23D and 0x00BBF029. Function entry, stack frame,
helper CALL, register convention and caller-owned argument cleanup remain.
The mapped file-backed sections contain no literal absolute pointer to
0x00C4C2D0; no native virtual-table registration is established for this helper.
The skin test at 0x00C4C2D9/0x00C4C2DD retains its branch to 0x00C4C4A8;
the skinned D3DXMatrixInverse call at 0x00C4C523 is untouched. Return remains
0x00C4C528 -> MOV ESP,EBP; POP EBP; RET.

All changed windows are inside the unskinned straight-line expansion. The
decoded body has no internal branch entering an initializer/multiply pair,
and focused native xrefs found no incoming reference to the six changed MOVs
or nine IMUL instructions. This proof covers native control flow, not arbitrary
foreign branches into instruction interiors.

Ownership, lifetime and threading are inherited without extension: all input
reads, local/output writes and helper calls remain native. The patch stores no
engine pointer or result, takes no lock, and adds no routine allocation,
provider discovery, logging, cache invalidation or dispatch. The original
inverse helper's current provider still executes with its original arguments.
It does not require the unresolved matrix-cache writer or D3DX-purity contracts.

#### Implementation boundary, failure and work budget

The implementation can use the existing OwnedCodePatch and
ModificationTransaction pattern in
[multibound_vertex_setup.rs](../psycho-engine-fixes/src/mods/perf/multibound_vertex_setup.rs).
Place this responsibility in a focused perf module. Before activation, verify
the supported function's skin gate, frame, inverse helper CALL, address-forming
instructions, floating-point expansion and epilogue, plus all nine exact
original-or-equivalent replacement windows. Do not learn arbitrary bytes,
modify helper/provider DLLs or infer a contract from a partial prefix.

Apply all nine patches only at the existing quiescent pre-CRT barrier. A MOV
must never be published without its paired neutral multiply. Each five/eight-
byte owned window keeps that pair together; installation still needs quiescence
because ModificationTransaction supplies rollback, not thread suspension or
atomic multi-window publication. Preflight every range first. On failure,
restore only writes still owned by this transaction and retain native behavior;
report lost ownership rather than overwrite foreign changes. A conflicting
function body declines this candidate.

The deterministic work change is nine fewer integer multiplications for each
unskinned expansion, replaced by nine neutral LEAs. Dynamic instruction count
is unchanged. Matrix arithmetic, spills, helper calls, draw calls and memory
traffic are unchanged. There is no cache-hit requirement or new per-call
admission cost. Architecture-dependent elapsed-time benefit and location-wide
frequency remain unknown; this small saving is not an explanation of the
80-100 to 30 FPS drop.

The native static contract and patch specification for this candidate are
closed: exact windows, math preservation, ABI, native entry coverage,
ownership, threading, installation, rollback and bounded work are specified.
It is an implementation candidate, not an implemented or accepted fix.
The repository's separate behavioral/startup qualification gates remain
applicable to a later production change. No game validation is requested or
scheduled by this static-only audit.

### Remaining submission work

Array consolidation is rejected for the inspected physical population.
Cross-object instancing needs new per-instance shader/input/resource contracts;
the installed shaders do not supply them. The WVP cache remains conditional on
the explicitly listed input/provider/bridge/cost proofs. The fixed-index
candidate above can be planned independently of those gaps. Continuing static
research does not depend on production implementation or acceptance.

## Admission and compound-threading continuation, 2026-10-12

This continuation returns to scalable outer work. It closes the native contract
for one algorithmic candidate: replace the admission map's lookup followed by
insertion with one find-or-insert search. It also separates a newly traced
compound-compiler cost from the earlier scratch-allocation discussion.
Neither result establishes the consumer responsible for the Fairfax drop.

All new native captures are retained in the
[admission and compound-threading evidence](../analysis/radare2/output/fnv_admission_and_compound_threading_closure_20261012.txt).
The supported executable identity was reverified. This is research and a
replacement specification; no proposed bridge was compiled or executed.

### Single-search identity admission: closed native design

The intervention is the lookup call inside `0x00B63B10`, not either generic
map function's entry. The outer method already holds accumulator `+0x200`
through lookup, optional insertion and return preparation. Preserve that exact
critical-section bracket. Native admission returns one for a previously absent
identity and zero for an existing identity, irrespective of its stored byte.

The concrete table published by `0x00B660D0` is `0x010ADFD8`:

| Offset from map at accumulator +0x1B4 | Proven contract |
|---|---|
| +0x00 | Virtual table |
| +0x04 | Unsigned bucket count; native constructor publishes 37 |
| +0x08 | Bucket pointer array; native constructor allocates 148 bytes |
| +0x0C | Entry count |
| Node +0x00 | Next link |
| Node +0x04 | Four-byte identity, compared without dereferencing the identity |
| Node +0x08 | **One-byte value**, not a four-byte value |

The map's virtual slots are:

| Slot | Native target | Behavior that matters |
|---|---|---|
| +0x04 | `0x00A63840` | Unsigned identity modulo current bucket count; RET 4 |
| +0x08 | `0x00E92590` | Direct four-byte identity equality; AL result, RET 8 |
| +0x0C | `0x00B63BD0` | Writes key at node +4 and only the value byte at +8; RET 0x0C |
| +0x10 | `0x00A89AF0` | Empty payload retirement, RET 4 |
| +0x14 | `0x00E72E50` | Native node acquisition through `0x0043A010` |
| +0x18 | `0x00B63DF0` | Clears payload and returns the node to the shared free list |

The complete native hash and equality bodies contain no callback, allocation,
floating point operation or memory write. Their purity is direct instruction
evidence, not a property inferred from their names. Unknown replacements of
these providers must retain the original two-operation path.

The specified live capability check compares their actual map-slot addresses
and the complete required native code: lookup `0x00B63170..0x00B631C1`
(81 bytes including its alignment gap), insertion
`0x00A5D320..0x00A5D399` (121 bytes), hash
`0x00A63840..0x00A6384E` (14 bytes), and equality
`0x00E92590..0x00E925A0` (16 bytes). These fixed image ranges lie in
readable/executable .text. Check them with integer byte/word comparisons,
without hashes, allocation, module discovery or a retained provider pointer.
This is **232 bytes of code comparison per admitted lookup**, before any
collision search. It avoids silently bypassing an installed inline provider,
but makes fixed overhead a material part of implementation qualification.
Do not describe this design as a free shortcut for small room populations.

`0x00B63170` is thiscall with key and output-byte pointer on the stack,
RET 8, and membership in AL. On a hit it copies the node's value byte to the
output. On absence it does not write that output. At the selected call site,
the output points to the outer method's own argument slot. The original key
has already been saved in EBP. Preserve this byte write even though admission
does not subsequently use the output value.

`0x00A5D320` is thiscall with key and value on the stack, RET 8.
It hashes and searches again. On an existing key it overwrites the value byte.
On absence it calls the native acquisition and payload callbacks, reloads the
bucket head after those calls, prepends the acquired node and increments count.
Calling insertion unconditionally and detecting count growth is therefore an
incorrect replacement: it would also overwrite existing payloads.

The proposed replacement lookup has exactly the original lookup ABI:

1. Admit only the proven native hash/equality capabilities. Verify the complete
   generic-function and insertion-tail contracts at installation. Changed
   provider entries, slots or required code take the original lookup and, on
   absence, original insertion before returning the original membership result.
   Capability checks use the inspected code/slots, not another mod's name or
   allocator configuration. A changed shared intervention cannot be overwritten.
2. Compute the native unsigned bucket index once and traverse its links once.
   Use direct integer identity equality only under the native-provider proof.
   Preserve the native valid-map and live-node preconditions; this feature is
   not a new recovery path for a corrupted map. Arithmetic must not introduce
   a Rust division/index panic; unsupported arithmetic takes native behavior.
3. On an existing identity, copy exactly its value byte to the original output
   and return one. Do not write the node, count or links.
4. On absence, enter the original insertion tail with the known bucket, key
   and value one. Return zero to the outer method. Keep allocation, payload
   publication, head reload and count increment in native code.

This is an operation-local reduction. It introduces no identity cache,
auxiliary index, retained node pointer, changed clear interval or new lock.
Node references remain within the existing locked operation. The two original
searches have no intervening opaque callback on the admitted native path;
their repeated hash/equality work has no state effect to preserve. Allocation
remains after the absent search, with its existing callbacks and failure path.
This design does not claim that other scene lists are protected by this lock.

#### Keep the original insertion tail and failure behavior

The insertion continuation is `0x00A5D358..0x00A5D38B`, exclusive end.
It uses ESI=map, EBP=bucket, EBX=key and EDI=zero at entry. The stack contains
the insertion return address and two arguments above saved EBX/EBP/ESI/EDI.
Its epilogue restores those four registers and executes RET 8.

A private naked fastcall adapter can receive map in ECX, bucket in EDX, and
key/value as its two stack arguments. Its specified prefix is:

```asm
push ebx
mov ebx, [esp+8]     ; key after the first save
push ebp
mov ebp, edx         ; already computed native bucket
push esi
mov esi, ecx         ; native map receiver
push edi
xor edi, edi        ; native absent-chain state
jmp 0x00A5D358
```

The original tail then receives the exact stack positions it already reads,
including value at ESP+0x18. No native function entry or shared pool is patched.
The assembled adapter and actual Rust call convention still require inspection
when implemented; this listing is an ABI specification, not an executed test.

`0x0043A010` acquires the existing shared pool lock, grows through
`0x0043A080` if needed, removes a twelve-byte node and clears its three words.
The growth helper reaches native allocation and constructs that pool's links.
The prospective tail retains these calls and their exact ordering. It does not
replace allocation, add a null-result convention, classify heap ownership,
change refcounts, or catch and reinterpret a native allocation failure.

`0x00B63DF0` clears the byte and key and returns the node to the same pool.
`0x00B601A0` walks the current bucket count, unlinks and retires entries, and
resets count. `0x00B63B60` keeps its original critical section around that clear.
Both concrete and base-map destruction keep their original clear/free routes.
Because the new operation publishes identical nodes and head order, these
consumers need no changed representation or lifecycle adapter.

Other native uses of the generic methods are concrete, but outside this patch:
`0x00A5D430` calls insertion from another scene-traversal map context;
`0x00A59E70` calls lookup while walking a node's separate collection.
Leave both generic entries and these consumers unchanged. Their existence
does not prove an unlocked writer to accumulator +0x1B4.

#### Exact intervention and implementation work

Two owned windows inside `0x00B63B10` form one installation group:

| Window, exclusive end | Original bytes | Intended replacement |
|---|---|---|
| `0x00B63B35..0x00B63B3A` | `E8 36 F6 FF FF` | CALL the replacement lookup with its unchanged thiscall ABI |
| `0x00B63B3C..0x00B63B4A` | `84 DB 75 0A 6A 01 55 8B CE E8 D6 97 EF FF` | `E9 09 00 00 00` and nine unreachable NOPs; resume native unlock at 0x00B63B4A |

Keep `MOV BL,AL` at `0x00B63B3A`. The replacement lookup now completes
optional insertion itself; the second window prevents inserting twice.
The original unlock, nonvolatile restoration and final TEST/SETE remain intact.
Volatile registers and flags from the lookup are not additional method outputs:
the outer body consumes AL through BL and establishes its final result itself.

Install only at the existing quiescent pre-CRT boundary, after preflighting
the outer frame, both windows, generic methods, pure providers and insertion
tail. Apply the two windows transactionally and roll back only still-owned
writes on failure. The transaction does not make concurrent publication safe.
An incompatible native entry/body declines this independent candidate.

A focused future module in `psycho-engine-fixes/src/mods/perf/` owns the
integer search, exact capability fallback, native tail adapter and installer.
Reuse existing owned-patch/transaction and logger infrastructure. No TLS,
global scratch, per-entry diagnostic, routine allocation or configuration
parsing belongs in the lookup. A feature switch/default is a later explicit
implementation decision; this research does not edit either.

The behavioral expectations are exact: first admission succeeds, duplicate
admission fails without changing payload, collisions remain distinct, stored
bytes retain their original meaning, clear permits new admission, and node
acquisition/retirement/provider fallback keep their native behavior. Actual
compiled ABI, fallback, release-build and startup/engine qualification belong
to implementation; a source assertion or reconstructed map model cannot
stand in for those results. No such result is claimed here.

For distinct absent insertions with bucket occupancies n_j, native comparisons
`sum n_j*(n_j-1)` become `sum n_j*(n_j-1)/2`: **half the collision comparisons**.
Each absent operation also loses its second modulo calculation. Qualified
direct comparison removes the virtual equality dispatch from the remaining
search. Duplicate admission still needs one search. Capability checks and the
private adapter add fixed work; compiled cost must be inspected rather than
treated as free. No elapsed-time, cache-hit-rate or FPS result follows.

This is ready for scoped implementation planning on native evidence. It does
not remove the map's worst-case quadratic collision structure. Rehashing is a
separate design, with extra allocation, publication and iteration-order costs.
It also does not expand the map's population to ordinary geometry: native
`0x00C4F320` callers admit room/shared roots, while ordinary geometry uses
accumulator +0x98. This coverage limit remains central to prioritization.

### Compound compiler: repeated structural-link resolution

The complete continuation of `0x00C49850` exposes another repeated-work
mechanism. Here "threading" means preparing expression jump destinations.
It is unrelated to creating an operating-system thread.

After building provisional jump fields, the final phase
`0x00C49D32..0x00C49E94` visits predicate records with tags 7/8.
For each predicate it follows the +4 chain, then the +8 chain, until reaching
a tag in **{2,3,7,8}**. Each structural step replaces that predicate's target
with the intermediate record's target and repeats. Shared intermediate
records keep their own provisional links; there is no table of resolved
structural destinations. The first construction passes can give sibling
predicates the same parent closing-record destination.

For the true branch, target/tag reads are at `0x00C49D94..0x00C49DA6`
and link forwarding/write at `0x00C49DD4..0x00C49DF8`.
The false branch uses `0x00C49E19..0x00C49E2B` and
`0x00C49E59..0x00C49E7D`. Thus reached shared structural chains are
followed separately for each predicate and branch. If their reached lengths
are d_1 through d_k, this phase performs their sum of link-forwarding steps.
Multiple predicates entering one chain can multiply that work; actual chain
lengths and occurrence in the reported scenes remain unknown.

Important constraints are now concrete:

- +0x18 is the twelve-byte operator-record array, +0x20 its capacity,
  +0x28 its program extent and +0x2C the evaluation start index.
- The builder appends tag 1 at the original extent and terminal tags 2/3 at
  extent+1/extent+2. Predicate 7/8 records have a following operand record;
  the native final loop advances twice for these predicates. Parsing every
  twelve-byte slot as an independent operator is incorrect.
- The native three scratch arrays each have floor(extent/2) DWORDs.
  They are not three extent-sized destination tables. Reusing them for two
  full jump-resolution tables without proving bounds would overwrite memory.
- All scratch allocations and operator-capacity growth precede this phase.
  Its inspected body contains no allocator, virtual callback or FP operation.
  The three frees and threaded-byte publication occur afterward, in native
  order. A replacement limited to this phase can preserve allocator/recovery
  order and avoid the earlier allocation-deferral problem.
- Existing early/diagnostic exits bypass this phase. An intervention here
  must leave them and already-threaded/empty-program admission unchanged.

The stronger proposed direction is private, bounded resolution storage for
structural links, followed by writing only the predicate fields native code
would write. It must leave structural records and operand records unchanged.
Rejecting unsupported programs before any changed write preserves the original
phase. A forward-order dynamic program additionally needs actual branch-index
and termination proof; it cannot assume every target is a later operator.

The additional owner inspection rules out a convenient but false shortcut:
the receiver at `0x00873F8C` comes from accessor `0x00874670`, which
returns **scene +0x138**, not a private stack object.
`0x00B5BA80` threads the shared node's +0xAC destination;
`0x00C39890` threads a room's +0xCC program and publishes it to culler
+0xC0 between two calls; `0x00C4F6D0` publishes and threads another
node-backed program. These are real shared/native owners. A native render lock
on one parent route does not close all of their writer routes.

Before implementation, close exactly: publication/exclusion for the selected
array throughout final-phase resolution; real operator/operand boundaries and
initialized jump fields; admitted index/termination bounds; bounded private
storage and unsupported-program fallback before mutation; unchanged native
cleanup, frame/ABI and FP state; and added setup work versus saved chain visits.
These questions support continued static analysis. They are not a demand for
profiling, and the larger compiler optimization is not yet declared ready.

### Occluder-pair exclusion and current selection

The local-frustum constructor in `0x00C47150` is more than integer setup.
`0x0045C620` calls six plane constructors through `0x00401050` and
writes the active mask. Each `0x00A69940` constructor executes FLDZ/FSTP
as well as coefficient stores. On a cache hit, `0x00C33870` copies the
complete record. On reconstruction it writes plane 0 and planes 2 through 5,
clears the plane-1 mask bit, and leaves **plane 1's coefficients supplied by
the constructor**. The final 100-byte cache publication includes those bytes.
Thus the constructor is not even proven to contain only overwritten stores.
Neither its surviving data initialization nor its FP effects may be dropped
by an unqualified NOP, and borrowing a shared plane record remains unqualified.
The separate caller `0x008D6D40` also reaches the pair method; bound/occluder
broad-phase reduction still needs its previously listed provider and ownership
proofs.

| Candidate | Current static disposition |
|---|---|
| Single-search identity admission | Native design, ABI, payload, pool, lock, fallback and intervention are specified; ready for scoped implementation planning |
| Fixed-index inverse expansion | Previously closed independent native patch; small integer saving |
| Compound structural-link resolution | New exact repeated-work boundary; owner/index/storage proof still required |
| WVP calculation reuse | Earlier provider/input/bridge and net-cost requirements remain open |
| Multi-array consolidation | Rejected for the inspected physical meshes |
| Cross-object instancing / occluder broad phase | Separate shader/resource or visibility/provider contracts remain open |

No production change, configuration/default change, build, game run or commit
was performed for this continuation. Static readiness of a scoped design is
separate from implemented behavior, release qualification and a demonstrated
performance improvement.

## Implementation plan for closed candidates, 2026-10-12

Requested outcome: implement all currently specified, behavior-preserving
optimizations in Psycho's core, while retaining explicit research boundaries
for the other mechanisms. The new scope contains **two independent features**:
single-search room/shared-root admission and constant-index inverse expansion.
The earlier lighting and visibility-loop patches already exist; this plan
does not reinstall them or treat their presence as evidence of an FPS gain.

This section records the change specification before implementation. The later
[scoped implementation](#scoped-scene-performance-implementation-2026-10-12)
supersedes its pending authorization and implementation status. Native
contracts are closed for these two candidates; net performance and gameplay
acceptance are not established by those contracts.

### Planned files and feature ownership

| File | Planned responsibility |
|---|---|
| `psycho-engine-fixes/src/mods/perf/scene/root_admission.rs` (new) | Operation-local integer search, native capability check, original-provider fallback, native insertion-tail adapter, and two-window installation group |
| `psycho-engine-fixes/src/mods/perf/inverse_world_index_setup.rs` (new) | Nine size-preserving patches, complete function-contract preflight, and independent installation group |
| `psycho-engine-fixes/src/mods/perf/mod.rs` | Declare the modules and export their installers; no new event routing |
| `psycho-engine-fixes/src/startup.rs` | Call both installers independently through existing pre-CRT performance installation; report configuration and installation outcomes |
| `psycho-engine-fixes/src/config.rs` | Append two bool fields and matching optional raw fields; resolve absent keys through defaults and preserve explicit user values |
| `psycho-engine-fixes/config/psycho_engine_fixes.toml` | Add two user-facing options with short behavioral descriptions |
| This audit | Record implemented contracts, compiled qualification, actual acceptance evidence and any unresolved limits |

Proposed option names are `performance.scene_root_admission` and
`performance.inverse_world_index_setup`. Proposed defaults are true, consistent
with the owner's established preference for enabled performance patches. This
is a plan choice, not an assertion that these new defaults were implemented or
accepted. Append fields without removing, renaming or reordering existing
settings. A false value skips that feature's installation. A true value
requests installation only on the proven native contract; incompatible code
retains its existing behavior.

The shipped comments should describe the effect directly:

```toml
# Avoids searching the same room visibility entry twice when adding it.
scene_root_admission = true

# Removes redundant index calculations when preparing object transforms.
inverse_world_index_setup = true
```

Keep qualification details in this document. Do not add restart advice,
testing instructions, FPS promises or a test that freezes user-selected config
values. No helper service, new dependency, shared API redesign, TLS owner,
worker, lifecycle message or gameplay-time configuration read is needed.

### Change 1: constant-index inverse expansion

Implement this smaller independent group first. Its production change has no
per-call guard or bridge, so it isolates installation and integration from the
larger admission change.

1. Define the nine paired initializer/multiply patches listed in the
   [fixed-index contract](#ownership-and-fixed-index-continuation-2026-10-12).
   Fold row indices 1/2 to byte offsets 12/24 and replace each three-byte IMUL
   with `8D 49 00`. Keep every original zero initializer. Each initializer and
   its replacement instruction belong to the same five/eight-byte window.
2. Preflight the complete supported `0x00C4C2D0` contract, including its
   frame, skin branch, helper call, address formation, FP instructions and
   epilogue. Account explicitly for the nine exact original or equivalent
   replacement windows. A changed surrounding contract declines installation;
   never accept arbitrary learned bytes or a matching entry prefix alone.
3. Use existing `OwnedCodePatch` and `ModificationTransaction` facilities.
   Preflight all nine windows before writing at the quiescent pre-CRT barrier.
   Roll back only still-owned changes if application fails. Keep this
   transaction separate from room admission and from existing visibility
   patches. An exact existing replacement acquires no new ownership.
4. Preserve all native floating-point instructions, spills, helpers, input
   reads and output writes. Keep the skinned branch untouched. Add only
   startup/configuration diagnostics through the established logger, with a
   stable `[INVERSE_WORLD_INDEX]` tag.

Acceptance requires identical native output and FP effects for the actual
affected unskinned path, and unchanged execution of the skinned path. All six
native callers retain their ABI and cleanup. Compiled instruction inspection
must confirm the intended bytes and unchanged floating-point sequence; that
inspection supports the contract but is not an executed behavioral test.

The exact work saving is nine IMULs replaced by nine neutral LEAs per reached
unskinned expansion. Dynamic instruction count and memory traffic remain the
same. This is a small local reduction, independent of cache hit rate. Do not
present it as a solution to the Fairfax drop or a large transform rewrite.

### Change 2: single-search room/shared-root admission

Implement the specified lookup replacement at the selected call inside
`0x00B63B10`. Leave the generic lookup and insertion entries unchanged.

1. Encode only the directly proven map/node layout and operation-local
   unsafe access boundary. The four-byte identity is compared as an integer;
   do not dereference it. Nodes and map state are borrowed solely within the
   original accumulator critical-section bracket. Store no engine pointer
   beyond the call and add no lock or auxiliary collection.
2. Implement the complete native capability admission described above.
   Check actual hash/equality slots and all 232 required code bytes on each
   operation before bypassing native providers. Keep integer comparisons,
   short-circuit failure and deterministic native fallback. Do not replace
   this with a one-time assumption that installed providers stay unchanged.
3. Under that admission, compute the unsigned bucket once and walk its chain
   once. On a hit, copy exactly the stored value byte to the original output
   pointer and return native membership one. Do not change the existing
   payload. On absence, keep the output untouched and insert value one through
   the original native tail, then return membership zero.
4. Implement the private adapter with the exact saved-register/argument
   layout specified for `0x00A5D358`. Verify its assembled prefix, stack
   offsets, native continuation, register restoration and RET 8 against the
   actual compiled Rust call site. Retain native allocation, callbacks,
   post-callback head reload, count publication and failure behavior.
5. On an unsupported provider/code/arithmetic contract, execute the original
   lookup and, only when absent, the original insertion. Return the original
   lookup membership. Do not fall back after publishing a partially changed
   map and do not call insertion for an existing key.
6. Preflight the entire outer contract and both intervention windows. Patch
   the CALL at `0x00B63B35` and skip the displaced insertion at
   `0x00B63B3C..0x00B63B4A` as one installation group. Preserve `MOV BL,AL`,
   native unlock and final TEST/SETE. Install only at the existing quiescent
   pre-CRT boundary, with ownership-aware rollback. Add startup diagnostics
   under `[SCENE_ROOT_ADMISSION]`; no per-lookup logs or counters are planned.

Behavioral expectations cover the actual native admission boundary: absent
identity returns admission true; duplicates return false without modifying any
stored byte; distinct colliding identities remain distinct; lookup output
writes match native hit/absence behavior; clear permits readmission; original
node acquisition, retirement and native/changed-provider fallbacks remain
intact. The adapter must preserve the complete native nonvolatile-register and
stack contract. A reconstructed map or mocked provider cannot establish these
results.

For absent keys, one modulo and the second collision-chain walk disappear.
For distinct insertions with final bucket occupancies n_j, collision comparisons
fall from `sum n_j*(n_j-1)` to half that number. The remaining qualified
equality checks avoid virtual dispatch. Duplicates retain one walk. The same
37 buckets, publication order and native allocation remain; this does not
eliminate worst-case quadratic collision behavior.

**Performance qualification is an independent gate.** Include the 232-byte
live code check, slot loads, branch cost and adapter in the compiled work
budget for hits and misses, both short and long chains. Reduced collision
comparisons alone do not prove reduced total time. No executable benchmark of
the actual replacement has yet been established, so a net win for small
populations remains unknown. Do not silently remove capability checks, choose
an invented chain threshold, or broaden native map ownership to obtain a more
favorable budget. If the compiled design cannot justify its added fixed work,
retain it as an unqualified candidate and research a proven cheaper boundary.

Coverage remains room/shared roots reached through `0x00C4F320`. Ordinary
geometry registered through accumulator +0x98 does not pass through this map.
The Fairfax static-reference population is not an admission-map workload count.

### Integration, qualification and delivery boundaries

Both modules remain core-owned, with process-lifetime code patches and no new
engine state. Verify failure of one installation does not undo or disable the
other feature. Config and installer additions alter the pre-Deferred footprint;
before production edits, establish its accepted baseline and apply the
[startup compatibility contract](nvse_startup_phase_safety.md). Keep existing
callback, worker, helper and event order intact. Configuration fields and
static patch storage must be included in the review even if their gameplay
code has not executed.

The native evidence supplies precise behavioral expectations, but this audit
has not established an executable acceptance test for either actual shipped
engine path. Root `AGENTS.md` states: "No reproduction or authorized environment
means stop, with no production edit." Its ordinary Psycho behavioral gate
still applies; the OMV exception and reporter-only crash exception do not
cover these performance candidates. Consequently, this plan closes the
change specification, not permission to substitute static checks for required
behavioral acceptance. Continuing static research and this documentation are
independent of that production gate.

When that gate is satisfied, execute the actual affected behavior before and
after the change, run applicable affected-crate tests, inspect the compiled
bridges and patches, and perform the supported 32-bit release build. Use
`i686-pc-windows-gnu` explicitly. Because the planned integration changes the
pre-Deferred footprint, apply the startup document's complete release and
representative Proton acceptance requirements. Finish with formatting,
`git diff --check`, final diff review and a record distinguishing static proof,
executed behavior and unmeasured performance. Do not add source assertions,
config-value checks or mirrored algorithms as replacement acceptance tests.

No packaging, deployment, release or commit is included in this planning
request. Production implementation must preserve the concurrent LOD, graphics
and configuration changes already in the worktree.

### Further optimizations: explicit research prerequisites

| Mechanism | Next optimization direction | Evidence needed before a production design is closed |
|---|---|---|
| Compound compiler `0x00C49850` final phase | Resolve shared structural destinations once, then write only native predicate jump fields | All selected-array publishers/writers and exclusion; actual operator/operand boundaries; initialized fields and admitted index/termination bounds; bounded private storage; fallback before mutation; exact ABI/cleanup and setup-versus-chain budget |
| WVP multiply-transpose at `0x00B7C780` / `0x00E83F98` | Reuse a result only for identical proven inputs/provider/FP state | Full writer exclusion and input capture association; current math-provider lifetime/capability; compiled bridge and floating-point status preservation; net cost including provider and input checks |
| Admission collision growth | Reduce the 37-bucket collision structure beyond eliminating a duplicate walk | Native capacity/allocation/publication contract, iteration/order observability, complete clear/destructor compatibility, concurrency, and bounded memory/failure cost of a changed representation |
| Occluder pairs / broad phase | Avoid proven unnecessary pair evaluations while retaining visibility results | Actual provider behavior and side effects, bounds and masks, input lifetime/exclusion, all pair callers, and a conservative rejection rule; constructor plane-1 data and FP effects must remain |
| Cross-object instancing | Reduce equivalent object submissions using genuine per-instance data | Equivalent per-instance vertex/pixel shader inputs, stream/declaration/buffer ownership, all relevant passes/material ordering, device lifetime/reset and an actual instanced shader/resource contract |
| Multi-array consolidation | None for the inspected Fairfax physical meshes | Existing inspected meshes have one array each; a different actual population with redundant compatible arrays would be new evidence, not permission to merge these models |

These are separate research tasks, not hidden additions to the two-feature
implementation. No candidate in this table is evidence that the extreme FPS
drop has been attributed, and no static work budget is an FPS forecast.

## Scoped scene performance implementation, 2026-10-12

The owner explicitly authorized an exception to the real-runtime behavioral
gate for these two performance candidates: "This is exception - proceed."
This follows the scoped question naming `scene_root_admission` and
`inverse_world_index_setup`, default-on implementation, static qualification,
and unverified gameplay/startup/performance acceptance. The exception permits
the production edits described here; it does not establish runtime acceptance,
change repository-wide policy, permit guessed contracts or authorize a commit.

Native intervention, function bytes and executable identity were reverified
before editing. New authoritative captures are retained in
[implementation evidence](../analysis/radare2/output/fnv_scene_perf_implementation_contract_20261012.txt).
The six production signature extracts are exact supported-image ranges in
`psycho-engine-fixes/src/mods/perf/scene_signatures/`: complete outer admission,
lookup, insertion, hash, equality and inverse-world functions. They are byte
contracts, not reconstructions of native behavior.

### Implemented ownership and integration

The two focused core modules are
[root_admission.rs](../psycho-engine-fixes/src/mods/perf/scene/root_admission.rs)
and [inverse_world_index_setup.rs](../psycho-engine-fixes/src/mods/perf/object_lighting/inverse_world_index_setup.rs).
Each installer requires the existing pre-CRT boundary before core
initialization completes. Each owns its own transaction; failure of one does
not prevent the other from being attempted. There are no new lifecycle events,
helper services, engine owners, teardown hooks, TLS caches or workers.

Both options are true in Rust defaults and shipped TOML. Raw options remain
optional: omitted keys select the default, explicit values select the user's
choice. Fields are appended to the existing performance configuration without
reordering or replacing older fields. The short shipped comments describe the
work removed, without restart advice or qualification instructions. No new
config-value test is added.

The inverse-world installer verifies every byte of the complete 604-byte
function, allowing only the nine exact original-or-equivalent patch windows.
It preflights all ranges before applying the independent nine-window group.
Index initializers and their neutral LEAs remain paired in each owned write.
All native floating-point operations, address-forming consumers, spills,
inverse providers, skin branch and epilogue remain unchanged.

Room admission reuses the established rel32 encoder and uses a local fixed-size
integer checker without the lighting checker's overlay or alternative-body
policy. Each operation admits only the exact native hash/equality slots
and the complete 232-byte lookup/insertion/hash/equality code contract.
Unknown or changed contracts call the live original generic entries with
their original thiscall arguments; absence then calls native insertion with
value one. These generic entries and virtual allocation/payload providers are
not patched by this feature.

On the admitted path, the Rust thiscall bridge computes a checked unsigned
remainder and traverses the existing chain once under the original lock. A hit
writes precisely the stored byte to the original output slot and returns one
without changing any node. Absence leaves that output untouched, calls the
private fastcall adapter and returns zero. The adapter supplies the original
four saved registers and argument positions before entering `0x00A5D358`.
The native tail retains allocation, payload callbacks, bucket-head reload,
link publication, count increment and RET 8. Zero/unsupported arithmetic takes
the native fallback rather than introducing a Rust division/index panic.

### One owned admission window

The two logical interventions are contiguous except for the unchanged
`MOV BL,AL`. Implementation therefore installs them as **one 21-byte owned
window**, `0x00B63B35..0x00B63B4A`, instead of two separately written patches.
Its contents are the replacement CALL, unchanged MOV, JMP to native unlock,
and nine unreachable NOPs. Both surrounding ranges of the complete outer
function are verified, and the combined window accepts only exact original or
exact replacement bytes.

This refinement avoids independently acquiring/restoring a CALL and its
insertion skip: a mixed combination could otherwise skip insertion or execute
it twice after a failed installation. The window has one original/replacement
ownership record and one application/rollback operation. Quiescent installation
is still mandatory; neither a 21-byte write nor the transaction is atomic.
OS write/restoration failures retain the shared infrastructure's explicit
error reporting; an ownership loss is not permission to overwrite foreign code.

The replacement byte array and owned-patch descriptor use small, bounded
process-lifetime `OnceLock` storage prepared only during installation. No hot
lookup reads those installer owners. The live checker accepts only the exact
native bodies. Its compiled successful path checks 57 DWORDs and four bytes:
61 comparisons and conditional branches covering all 232 bytes. This fixed
admission work applies to hits as well as misses and can offset the removed
search work for short chains.

### Qualification and unresolved behavior

The affected crate suite and supported 32-bit release build passed, as did
formatting and diff checks. The retained
[compiled qualification](../analysis/radare2/output/fnv_scene_perf_compiled_qualification_20261012.txt)
proves the bridge and insertion-adapter ABI, complete live-check coverage,
compiled inverse patch payloads and relocation handling. The bridge contains
no floating-point operation or panic call. Core/helper import sequences, raw
TLS extents, TLS callback identities and export names matched the preserved
pre-change release artifacts; appended configuration fields and patch storage
still change the pre-Deferred footprint. These checks do not execute the
game-only admission, inverse-world output or visibility composition.

The owner's subsequent playtest log records successful installation of all
nine inverse-index windows and the single-search admission hook, followed by
`[EVENT] Game engine ready`. Both options were enabled in the deployed config,
and the deployed core matched the qualified release build when checked.
Neither feature reported an installation error. These observations establish
installation and the recorded startup transition; the admission feature has
no per-operation counters, so fast-path frequency and fallback frequency
remain unknown. The owner reported no visible performance improvement.
No controlled startup comparison or exhaustive native behavioral acceptance
was established by that report.

The deterministic reductions remain nine IMUL-to-LEA replacements per reached
unskinned expansion and elimination of the second modulo/chain search for an
absent room/shared-root identity. Room admission retains 37 buckets and adds
live capability work to hits as well as misses. A net benefit for short chains,
the frequency/population of affected roots, full engine behavior and any
measurable FPS improvement remain unqualified. A benefit on lower-end CPUs
has not been demonstrated. This feature does not
cover ordinary geometry registered through accumulator +0x98.

The larger compound-compiler, WVP reuse, collision-growth, occluder and
instancing research prerequisites remain as listed in the plan. They are not
implemented by either new option. The agent did not package, deploy or run
the game. The owner subsequently requested a scoped commit of the patches and
their supporting research.

## Dense object lighting, 2026-12-15

The owner authorized implementation with standalone release benchmarks
after the static study. No debug build or in-game instrumentation is involved.

**Psycho Engine Fixes owns the whole feature.** The
[object lighting module](../psycho-engine-fixes/src/mods/perf/object_lighting/mod.rs)
is part of [core perf](../psycho-engine-fixes/src/mods/perf/mod.rs).
This includes any CPU preparation, submission optimization and specialized
shaders the research justifies. Require standalone operation with stock
lighting, without another graphics mod, shader loader or loose overrides.
Keep the existing light score and scene scan options independent. Preserve
the [core startup boundary](nvse_startup_phase_safety.md) and [native culling
protocol](fnv_mt_rendering.md).

The [Single Pass Lighting design](https://github.com/rootBrz/single-pass-lighting)
changes shader families as well as submission count. Its reported speedup
cannot isolate the cost of either change. The objective here is to identify
work that can be removed while preserving every light, material and blend.

### What the executable does

The [disassembly excerpts](../analysis/radare2/output/perf/fnv_object_light_passes_20261215.txt)
use the supported 1.4.0.525 image identified above. Function names and branch
locations were cross-checked with the read-only fnv_decomp revision 091be58e,
especially `src/staging/blk_00bc0000_o2.cpp` and
`src/bsshader/{bsshaderpplightingproperty,shadowlightshader,bsbatchrenderer}.cpp`.

- Pass construction and submission have different frequencies. The property
  [key and dirty check](../analysis/radare2/output/fnv_location_lighting_closure_contract_20261006.txt)
  at `0x00B681D7` can bypass rebuilding. A cached list still has to be drawn.
- The 2.x builder at `0x00BDF790` calls `0x00B707D0` at `0x00BDFBF5` to count
  active non-shadow lights on property list `+0x60`. It already has a combined
  path. At `0x00BE00A3` one branch checks limits of 5, 4 or 2 plus a conditional
  extra slot and additional material gates. Another branch bypasses those
  checks. The helper at `0x00BDE9B0` itself bounds the staged count on several
  paths. Forcing the branch can lose contributions.
- On one multipass branch the initial record consumes two locals at
  `0x00BE031F`. The remaining diffuse loop at `0x00BE03C0` takes triples and
  uses the two-slot helper even for a one-light tail. A separately gated
  specular loop restarts the iterator at `0x00BE0516` and takes triples,
  pairs or singles. For example, eight eligible locals on that branch with
  both loops enabled give two further diffuse triples and specular groups
  of 3, 3 and 2. This excludes other material passes. Slot capacity alone cannot
  establish occupancy or the number of terminal draws.

The plain update branches below call `0x00BA9EE0`. The preset writes to
shader fields `+0x5C/+0x44` and to the per-pass constant flags tie them to
the native table indices below. The [existing slot definitions](../omv/src/effects/pbr/hooks/mod.rs)
and [object contracts](../omv/src/effects/pbr/object_contracts.rs) are research
references only. Establish the active stock shader bytecode, constants and
state independently before implementing an optimized draw.

| Contribution | Builder helper | Pass ID | VS C / PS B indices | Pixel flag address |
|---|---|---|---|---|
| Diffuse, two slots | `0x00BDDA20` | `0x132` | 36 / 45 | `0x011FC568` |
| Diffuse, three | `0x00BDDBC0` | `0x13E` | 38 / 46 | `0x011FC598` |
| Specular, two | `0x00BDDE10` | `0x16C` | 46 / 53 | `0x011FC650` |
| Specular, three | `0x00BDDFB0` | `0x172` | 48 / 55 | `0x011FC668` |

Each preset requests source and destination factors ONE (states 19 and 20,
value 2 per [D3D9 states](https://learn.microsoft.com/en-us/windows/win32/direct3d9/d3drenderstatetype)
and [blend factors](https://learn.microsoft.com/en-us/windows/win32/direct3d9/d3dblend)).
This does not establish live blend enable, operation, separate alpha, write
mask, target precision or which replacement shader actually ran.

### From a light list to repeated device submissions

The [additional disassembly](../analysis/radare2/output/perf/fnv_light_submission_20261215.txt)
closes the following conditional path. Addresses are from the same supported
PE32 image. These results apply to the native tables and bodies identified
here. They do not establish which scene, material or shader is active.

1. The [accumulator](../analysis/radare2/output/fnv_location_ownership_contract_20261007.txt)
   at `0x00B64020` calls property slot `+0xA0` at `0x00B6415F` with update
   enabled. The constructor at `0x00B66F50` publishes `0x010AE0D0`. Its
   `+0xA0` entry is `0x00B67BE0`. On rebuild with the renderer level at
   least two, `0x00B682B3` selects `+0x118`, which is `0x00BDF790`.
2. On the plain initial branch `0x00BDC530` adds ID `0xE9`, three slots
   (scene light plus two locals) and first flag 1, then clears the flag
   passed to subsequent helpers. The plain extra triples use `0x13E`
   and `0x172`. The record constructor `0x00BA8EC0` and reuse branch at
   `0x00BA9FBB` store the first flag at `+7` and clear the routing byte at
   `+6`. Restrict this path to records that keep route zero after
   `0x00BE078F..0x00BE07F6`. Decal, transparent and special routes differ.
3. The [registration loop](../analysis/radare2/output/mt_render_crash_b642fa_20261211.txt)
   walks the pass pointer array in increasing index order. Route zero goes
   through `0x00B642ED` to the thread's batch renderer, slot `+0x8C`.
   Its constructor publishes `0x010B7DC8`. The slot at `0x010B7E54` holds
   `0x00B99C90`. For a stable bucket, equal IDs and first flag zero, it
   [appends each record](../analysis/radare2/output/fnv_scene_submission_optimization_plan_contract_20261012.txt)
   through `0x00B99E0D -> 0x00B99B00`. The first-flag branch can prepend.
4. The merge at `0x00B63770` selects by pass, bucket and first flag across
   renderers. On ordinary dispatch it calls `0x00B9A120` at `0x00B63990`.
   Inside that drain, `0x00B9A284` checks the first flag, `0x00B9A2A1`
   dispatches one entry and `0x00B9A306..0x00B9A331` decrements the queue
   and group counts, advances the head and loops. The merge cannot alternate
   renderers between two consecutive entries in that run. Thus adjacent
   tail appends stay together if no intervening queue mutation or reordering
   occurs. A shared property alone does not establish that condition.
5. The [ordinary shape chain](#correct-resource-constant-and-primitive-boundaries)
   reaches `0x00E745A0`. In the unskinned, indexed path with segment query
   `+0x28` returning null, the [primitive loop](../analysis/radare2/output/fnv_scene_submission_optimization_plan_contract_20261012.txt)
   calls device slot `+0x148` at `0x00E747E3` once per array in buffer
   `+0x48`. One array gives one DrawIndexedPrimitive per admitted record.
   Separate segment, skin, non-indexed and early-out paths are excluded.

Let L be the stable eligible local count on the initial two-local branch,
L >= 2, with both loops enabled and no count truncation. The initial record
and these two loops contribute `1 + ceil((L - 2) / 3) + ceil(L / 3)` records.
The full triple runs have lengths `floor((L - 2) / 3)` and `floor(L / 3)`.
The first possible repeated specular triple is at six locals and the first
repeated diffuse triple is at eight. This says nothing about how many
properties reach either threshold. At eight, the six records described above
could become four submissions if each triple pair could be instanced in one
call. That upper bound saves two calls for that subset, keeps six geometry
instances and leaves texture, fog and other passes outside the calculation.

### Recurring CPU work and the parallelization boundary

The ordinary dispatcher caches pass selection at `0x00B9951D`, but still
calls the standard geometry path at `0x00B995F0`. The shader `+0x7C`
call at `0x00B98FE1` dispatches to `0x00B7DAB0` on ShadowLightShader and
through `0x00BD4BA0` on SpeedTreeBranchShader. The shared routine reads the
current record and ID from `0x011F91E0/0x011F91E4`, prepares the inverse
world matrix at `0x00B7DB48` and, for an unskinned mesh, calls `0x00B7C750`
at `0x00B7DB5B`. These calls recur even when the pass and shader match.

**A redundant matrix copy has a local predicate.** The first 16-DWORD stack
copy at `0x00B7DB9E` feeds light staging. A second at `0x00B7DBF6` feeds
eye setup. At `0x00B78EF0` the callee checks the enabled bytes at offset
`+8` of the entries referenced by `0x011FEBFC` and `0x011FEC44`. When both
are zero it returns through `0x00B79049` without reading the matrix.
The setup loops at `0x00B7B479` and `0x00B7B4C1` map these entries to
vertex bit `0x400` and pixel bit `0x40`. The four presets above initialize
vertex masks `0x80/0x480` and pixel masks `8/0x28` for diffuse/specular
respectively. Only the diffuse masks clear both eye bits. Use the actual
entry state as the condition since masks and callbacks can change.

The narrow candidate moves the same short-circuit check ahead of the second
copy. Per disabled call it can omit 64 bytes of reads, 64 bytes of writes
and one call/return. It retains both flag checks, adds control flow and
saves zero draws. On the enabled route preserve the original call with its
by-value matrix. Account for any repeated checks there. The proposed
boundary starts after `0x00B7DBE3` and rejoins at `0x00B7DC08`. The callee
uses `ret 0x48`. With S the pre-copy ESP, the normal return restores S and
EDI holds the pass ID from `[S+0x20]`, used again at `0x00B7DC32`. A bare
jump would leave EDI holding the transform address. Prove all live registers,
flags, entry stability, incoming edges and unmodified call ownership before
considering a change. No cross-draw matrix cache is necessary.

**Do not put the native light loop on a worker.** The call at `0x00B7DBAC`
copies the matrix by value but borrows the pass and its array. The loop at
`0x00B78B44` reads wrapper pointers from pass `+0x0C` and calls `0x00B70820`
per slot. That helper reads the current global record and can invoke a
virtual callback. Its index guard is eight even though the outer loop checks
ten. Increasing only the outer count cannot safely widen the shader.
For point lights the code reads staged values at `0x011FA170`, adds scene
offsets `+0x1E4..+0x1EC`, calls `0x00EE6DF8` at `0x00B78C42`, and on the
ordinary unskinned branch divides the staged radius by world scale. It
publishes to shared `0x011FD9A8 + 16 * slot`. The same setup invokes enabled
constant maps at `0x00B7DCE2` and `0x00B7DD1D` before the geometry draw.

A triple therefore has three staging calls and, for three non-null point
lights, three position transforms. Different triples need their own light
inputs. A shared mesh does not prove duplicate transforms. A worker would
need the exact copied inputs after staging and results before dependent
publication, with no borrowed pointers, new wait or previous-frame reuse.
No independent interval spanning multiple records is established. Keep
staging synchronous and the native culling stage protocol intact.

### Rebuild-only work

The combined branch is separate from the triple loops. The same property
receiver in ESI reaches `0x00BDFBF5 -> 0x00B707D0` and `0x00BE016C ->
0x00BDE9B0`. In update mode the latter saves it in EBP, adds a zero-light
record at `0x00BDE9D3` and calls `0x00B707D0` again at `0x00BDE9E7`.

- **Count reuse remains conditional.** Each walk follows the list at
  `+0x60`, checking the wrapper, `+0x110`, source `+0xF8 -> +0x30` bit 0
  and `+0xEC`. The first result is narrowed through AX. The copy at
  `[ESP+0x50]` is overwritten at `0x00BDFD02` on the shadow traversal
  branch. The separate `+0x6C` copy feeds the limit check. Intervening paths
  can add passes and allocate storage. Receiver equality cannot establish
  stable membership or eligibility. Only a proven immutable interval would
  remove one K-node walk for an unchanged list of K nodes.
- **Equal-size storage reuse is a narrower candidate.** On an existing
  record, `0x00BA9FB6 -> 0x00BA8C50` with count zero retains the prior
  pointer and capacity. At `0x00BDE9EC..0x00BDEA02` the combined helper
  then overwrites both count and capacity with the low byte of count plus
  one, frees the old array when present and allocates four bytes per new
  slot. Only afterwards does it clamp the active count. An exact-capacity
  reuse check would have to read the old capacity **before** the overwrite.
  For a live, exclusively owned allocation of the same nonzero size, with
  no wrap and all consumed slots overwritten, this could save one free and
  one allocation at the cost of the checks. Keep the second count, native
  iterator order, slot zero, active count, capacity and destruction path.
  The [storage provenance](#pass-output-storage-concrete-allocation-and-retirement-provenance)
  does not close aliasing, stale unused slots, pointer identity observers or
  allocator side effects. Retain the native path until those are resolved.

### Stock shader limits on batching

The loader forms `SLS2%03i.vso` and `SLS2%03i.pso` names and publishes the
ordinary rows at `0x00B741CC` and `0x00B78934` into tables `0x011FDE5C` and
`0x011FDB08`. Matching the four pairs above against the
[archived package manifests and disassembly](../analysis/shaders_disasm/README.md)
gives the following static texture instructions per pixel invocation in all
16 archived packages. These are shader instructions, not memory transactions.

| Pass | Vertex / pixel record | s0 reads | s3 reads |
|---|---|---:|---:|
| `0x132` | 2036 / 2045 | 1 | 4 |
| `0x13E` | 2038 / 2046 | 1 | 6 |
| `0x16C` | 2046 / 2053 | 1 | 0 |
| `0x172` | 2048 / 2055 | 1 | 0 |

The [three-light vertex shader](../analysis/shaders_disasm/shaderpackage019/SLS2038.vso.dis)
normalizes each vector **before** tangent-space projection. It uses
`c25..c27`, emits three direction vectors and three sets of attenuation
coordinates, with W fixed at 0.5. The [pixel shader](../analysis/shaders_disasm/shaderpackage019/SLS2046.pso.dis)
uses centroid directions, ordinary attenuation coordinates and UVs, reads
colors from `c3..c5` and emits alpha 1. This pair has no explicit fog input.
Deriving a stock variant from a replacement material shader would be unsafe.

- **Indexed instancing** preserves separate rasterizations in principle.
  The stock programs read one uniform light group per draw. An instance
  stream alone cannot change those registers for each instance. A core-owned
  variant would need per-group selection in both stages, identical precision
  and interpolation, ordered blending, extra uploads, declaration and
  [stream frequency restoration](https://learn.microsoft.com/en-us/windows/win32/direct3d9/efficiently-drawing-multiple-instances-of-geometry).
  Also preserve first-pass constant changes at `0x00B99615`, callbacks, final
  queue accounting, failure recovery and device reset. The verified chain
  gives no permission to suppress their side effects.
- **Diffuse fusion** could reduce two triples from 14 texture instructions
  to 13 per twice-covered sample by sharing one identical s0 read. All 12
  attenuation lookups remain. It also removes a geometry traversal and an
  intermediate blend. The six packages 002, 003, 004, 006, 007 and 009 use
  [saturated color products and a saturated final sum](../analysis/shaders_disasm/shaderpackage006/SLS2046.pso.dis).
  The other ten saturate the dot products instead. The
  [specular triple](../analysis/shaders_disasm/shaderpackage019/SLS2055.pso.dis)
  has its own saturated four-channel result. Preserving each group, alpha,
  target conversion, rounding and destination contents is essential. Reject
  general fusion because a single final write has no established equivalence
  to both original writes.

### Ranked assessment

| Priority | Candidate | Static conclusion |
|---|---|---|
| 1 | Accelerate both matrix copies | Implemented below. Skipping the eye call entirely still requires entry stability and call ownership. |
| 2 | Reuse exact-size combined-pass storage | Removes allocator traffic only on qualifying rebuilds. Resolve storage observers and lifetime. |
| 3 | Instance repeated triples | Largest demonstrated submission opportunity in this study. Needs a new per-group shader contract and complete callback and state proof. |
| Hold | Reuse the earlier count, cache light transforms or schedule workers | Input stability or a usable parallel interval is missing. |
| Reject as general solutions | Force combined passes or fuse all local lights | Capacity, package-dependent arithmetic and intermediate blending prevent a lossless claim. |

### Fixed-size object lighting copies

The [core implementation](../psycho-engine-fixes/src/mods/perf/object_lighting/matrix_copies/mod.rs)
keeps both native calls and the original timing of the eye checks. An early
test would sample mutable state twice on enabled passes and could bypass a
changed callee on disabled passes. Fixed-size transfers work on both paths
without taking ownership of the predicate or dispatch.

The [caller, callees and exact windows](../analysis/radare2/output/perf/fnv_lighting_matrix_20261215.txt)
show the following layout. Let S be ESP after the caller's frame setup.
The matrix at S+0x30 occupies 64 bytes. Both sites reserve 64 bytes and
set EDI to the resulting ESP. The input and output are disjoint and live
on the calling thread until their respective synchronous uses.

| Site in 0x00B7DAB0 | Destination | Source relative to destination | Consumer |
|---|---|---|---|
| 0x00B7DB90 | S-0x4C after three pushes and reservation | +0x7C | 0x00B7DBAC calls 0x00B78A90, RET 0x54 |
| 0x00B7DBE8 | S-0x40 | +0x70 | 0x00B7DC03 calls 0x00B78EF0, RET 0x48 |

Both blocks are straight-line code. The caller's conditional branches
around this path land outside both windows. Each 16-byte replacement keeps
the stack reservation, destination and source calculation. A direct CALL
reaches one private x86 assembly label. Four unaligned MOVUPS loads and
four stores preserve every bit. The label restores the forward REP MOVSD
postconditions (ESI and EDI advanced by 64, ECX zero), leaves flags intact
and returns with ESP unchanged. The return slot lies below the destination
and the next native PUSH reuses it. Neither the caller nor either callee
uses XMM0..3 as live inputs here. No x87 or MXCSR settings change.

`[performance].lighting_matrix_copies` defaults on, including for existing
configs. The dashboard edits the next-launch setting only. Disabling it
leaves both native sites alone. The core retains the existing inverse-world
index installer and runs the copies installer independently after it at
the pre-CRT barrier. It checks both copies and both argument sequences
through the original CALLs before writing. A mismatch stops installation.
One transaction rolls back owned writes on failure. Two small one-time
storage cells retain the replacement bytes and descriptors for process
lifetime. No worker, TLS, event, shared draw state, new dependency or
additional shader is required. Each copy adds one direct CALL and RET.
Memory volume, passes, blend order, shading and GPU work are unchanged.

### Lighting matrix benchmark

The [offline harness](../psycho-engine-fixes/src/mods/perf/object_lighting/matrix_copies/tests.rs)
executes the supported image's instructions in a private relocated mapping.
It checks all 16 DWORDs at each argument boundary and compares all four
eye outputs bitwise with vanilla for diffuse 0x13E and specular 0x172.
It resolves the actual D3DXVec3TransformCoord import. The light-only case
stops before light staging. The full eye measurements include the second
copy, native checks, and the native transform when enabled. Do not add
the eye-only copy time to either full eye measurement.

```bash
cargo test --release --target i686-pc-windows-gnu -p psycho-engine-fixes \
  object_lighting -- --ignored --nocapture --test-threads=1
```

Use the supported executable fixture and a 32-bit D3DX9_38 provider.
Each pair alternates which version runs first at the same addresses.
The harness warms up 20,000 calls before each million-call batch. It reports
medians across 15 pairs, including common loop and call overhead, and the
interquartile range of paired time saved. The frame setup occurs once per
batch. Results below are nanoseconds per call on a Ryzen 7 5700X with
Wine 11.23 and its built-in D3DX.

| Region | Vanilla | Psycho | Paired saving (IQR) |
|---|---:|---:|---:|
| Light copy alone | 9.92 | 2.27 | 7.65 (7.63-7.71) |
| Eye copy alone | 9.93 | 3.03 | 6.90 (6.88-6.93) |
| Eye call including copy, disabled | 11.62 | 4.07 | 7.49 (7.42-7.62) |
| Eye call including copy, enabled | 21.39 | 13.36 | 7.91 (7.82-8.16) |

Repeating the same benchmark with the [verified Microsoft D3DX9_38](../analysis/radare2/output/fnv_scene_submission_gap_closure_20261012.txt)
changed the enabled eye result substantially. In particular, the copy alone
overstates the gain for this consumer. Use the matching full-call row.

| Region | Vanilla | Psycho | Paired saving (IQR) |
|---|---:|---:|---:|
| Light copy alone | 10.00 | 2.29 | 7.70 (7.68-7.75) |
| Eye copy alone | 9.98 | 3.04 | 6.92 (6.90-6.96) |
| Eye call including copy, disabled | 11.59 | 4.07 | 7.43 (7.38-7.65) |
| Eye call including copy, enabled | 25.67 | 23.14 | 2.52 (2.45-2.57) |

These hot-cache inputs isolate the two regions. A scene's actual call count,
cache behavior, GPU bottlenecks and frame-time improvement remain unknown.
The owner approved the lighting playtest. To measure frame time, compare the
switch off and on across full restarts. Check the `[OBJECT_LIGHTING]` message
and game-ready event, then compare a fixed save, camera, lights, time and
settings in a dense interior and a less busy control. Check diffuse and
specular detail on static and skinned meshes, moving lights and transitions.
Compare repeated frame-time samples and identical views for visual changes.

### Scaling after the matrix change

The owner reports no significant visible improvement. The available startup
log shows the copy installer succeeded, score reuse and sequential scans
were enabled, and the engine reached ready. These events provide no
per-draw counts or timing. The benchmark isolates a fixed cost inside each
draw and gives no evidence that copying dominates a frame.

Separate three populations when choosing the next measurement.

- **Submitted passes.** Cached records can still reach the
  [registration and draw chain](#from-a-light-list-to-repeated-device-submissions).
  For the specific two-local initial branch with both loops active, 2, 8
  and 16 eligible locals give 2, 6 and 12 records per geometry. With G
  geometries sharing those conditions, these records alone give 2G, 6G
  and 12G submissions on the one-array path. This is the first candidate
  for a sustained slowdown in a fixed view. Count actual records, repeated
  geometry draws and their GPU time before selecting a batching strategy.
- **Updates and reorders.** A shared candidate list of L lights can cost
  G times L tests for G updated geometries. The
  [original score reuse](#implemented-score-reuse)
  still searched from the head. For k ordered or tied
  nodes it compared k(k-1)/2 predecessors. A cache hit can bypass the
  sort altogether. A useful standalone comparison must include the
  [existing guard costs](#implemented-unreleased-candidates), the list
  prewalk and native fallback, and separate ordered, tied and changing
  inputs. A comparison count alone cannot establish a profitable threshold.
- **Growth of the pass array.** The [constructor and resize code](../analysis/radare2/output/perf/fnv_light_pass_growth_20261215.txt)
  shows that the default request at 0x00B67E23 creates an absent array
  with capacity 5 and increment 3. In [Add](../analysis/radare2/output/perf/fnv_light_submission_20261215.txt)
  a full array grows at 0x00BA9F82. The loop at 0x00BA8DC0 copies all
  prior pointers, then the code zeros the added slots and frees the old
  storage. Growing from empty through 12 records copies 5 + 8 + 11 = 24
  old pointers. This is quadratic across successive new high-water marks.
  The rebuild at 0x00B68251 clears the active count at +0x10. The reuse
  branch at 0x00BA9F0E can retain the records and capacity, so another
  12-record rebuild on that intact array incurs zero outer-array growth.
  Individual records can still resize their own light storage. Prioritize
  this mechanism for churn or first-view stalls only with evidence of
  repeated growth.

### Ordered light lists and short-list dispatch

The [Psycho Engine Fixes sorter](../psycho-engine-fixes/src/mods/perf/light_property_scores.rs)
uses the existing `[performance].light_property_score_reuse` switch and
the same three pre-CRT CALL sites at 0x00B6823E, 0x00BB4F0E and 0x00C06075.
DeferredInit still publishes admission. The
[supported PE32 disassembly](../analysis/radare2/output/perf/fnv_render_light_sort_20261215.txt)
records the executable fingerprint, sorter, scorer and draw-time constant map.

The bridge dispatches directly to its captured provider before saving the
full FP state when inactive, when the property is null, for fewer than eight
nodes at property +0x68 or for an x87 control word other than 0x027F. The
count read requires a valid native receiver. Larger lists still require an
empty, valid x87 stack, matching code, consistent links and the
[finite-result bounds](#property-sorting-qualify-finite-results-before-the-prepass).
The [shared code check](../psycho-engine-fixes/src/mods/perf/native/mod.rs)
compares complete ranges in unaligned 16-byte SSE2 blocks. Its last block
ends exactly at the range boundary. This also applies to scene-light scans.
No guard is cached across invocations.

The thiscall sorter keeps the maximum rounded key in the unused T+0x0C
frame slot. Each current node calls 0x00B9DBE0 in traversal order. A key at
least as large as the maximum stays in place, including ties. Only an
inversion walks from the head to the first strictly greater predecessor,
using the already stored f32 at wrapper +0x0C. Relinking preserves the
original successor at T+0x18. On the last node EDI selects that greater
predecessor or the last prefix node. Both paths enter 0x00B703DF in the
original frame. The engine scores that predecessor once more, compares at
0x00B70403, performs any final move, clears property +0x38 only on a change
and returns with RET 4. There is no fallback restart after mutation.

For an admitted ordered or tied list of k nodes, vanilla makes k(k+1)/2
score calls and k(k-1)/2 comparisons. Psycho makes k+1 score calls and
k-1 maximum checks plus the final native comparison. That path is linear.
Mixed input can still require quadratic insertion work. The same native
invocation must retain exclusive access to the list and stable bound,
scene, light inputs and wrapper scratch. The code checks cannot establish
that condition across all callers and writers. There is no new worker,
allocation, inter-frame cache or additional hook.

#### Offline timing and equivalence

Run the standalone harness in an isolated Wine prefix. Set `PSYCHO_FNV_EXE`
to the supported executable path if it is outside `fnv_reverse/FalloutNV.exe`.

```sh
cargo test --release --target i686-pc-windows-gnu -p psycho-engine-fixes property_sort_benchmark -- --ignored --nocapture --test-threads=1
```

The fixture relocates the fingerprinted engine code and binds the three
bridges to that mapping. It compares the native property, both directions
of every link, wrapper bytes and the first 32 bytes of FXSAVE after each
sort. Cases include 720 permutations after a fixed prefix, ties, shared light
references, subnormal keys, exceptional radii and a different control word.
These comparisons passed. They exercise the engine sorter directly on owned
lists without launching the game.

Times below are median ns per sort on a Ryzen 7 5700X under Wine 11.23.
Nine pairs alternate which implementation runs first. Each side warms up
ten times and times a batch of floor(100000 / (1 + floor(k*k/16))) calls.
The measured Psycho side includes bridge dispatch and all admission costs.
The earlier Psycho column is a separate baseline run on ordered lists.
Mixed and reverse timings include identical link and scratch reset on
both sides. Positions are increasing integers, a constant, (73i+5) mod 17
or decreasing integers respectively. These are controlled hot-cache
workloads. Their frequency in gameplay is unknown.

| Input | Lights | Vanilla | Earlier Psycho | Updated Psycho |
|---|---:|---:|---:|---:|
| Ordered | 2 | 70.3 | 256.8 | 71.5 |
| Ordered | 6 | 473.2 | 377.5 | 474.3 |
| Ordered | 8 | 800.2 | 457.9 | 388.5 |
| Ordered | 16 | 2997.4 | 900.2 | 612.2 |
| Ordered | 32 | 11574.1 | 2228.0 | 1055.6 |
| Ordered | 64 | 45486.1 | 6585.3 | 1950.6 |
| Tied | 32 | 11568.1 | - | 1053.3 |
| Mixed | 8 | 605.6 | - | 415.6 |
| Mixed | 32 | 7274.7 | - | 1413.3 |
| Reverse | 8 | 385.8 | - | 421.9 |
| Reverse | 10 | 480.0 | - | 486.2 |
| Reverse | 16 | 777.8 | - | 681.4 |
| Reverse | 32 | 1580.9 | - | 1217.1 |

The eight-node cutoff avoids the expensive full check on very small lists.
It gives up the previous gain at six ordered nodes. For reverse input
vanilla finds the insertion point immediately. At eight nodes the middle
50% spans 385.2-386.3 ns native and 421.4-422.4 ns with the bridge. At
32 ordered nodes the ranges are 11559.2-11589.5 and 1052.9-1058.6 ns.
The cutoff is a measured compromise, with no assumed scene distribution.

#### Frame-time scope

This change only helps when the engine actually sorts. It leaves every
[lighting submission](#from-a-light-list-to-repeated-device-submissions)
intact. The constant map at 0x00E826D0 dispatches through mutable objects,
including the call at 0x00E82765 and the device call at 0x00E82839 whose
return status feeds the result. Repeated geometry alone does not prove
that those calls or the intermediate blend can be dropped. A steady view
with cached light lists can pay for every pass while saving nothing here.

The owner approved the playtest. To isolate the sorter's contribution,
compare the same save across full restarts with the same
camera, time and graphics settings with only `light_property_score_reuse`
off and on. Check the enabled `[LIGHT_SCORES]` message and game-ready event.
Compare repeated frame times in a fixed view and on a repeatable moving
route through overlapping lights. Check moving highlights, tied lights,
shadows and transitions for flicker or changes. Actual sort frequency,
per-list admission and CPU versus GPU time remain unknown.

## View-dependent district cost, 2026-12-15

The owner reports sustained slow views in portions of interiors and
exteriors. Measurements use a stationary player and fixed camera. Direction
matters and moving can make the drop worse. A first-load allocation or
streaming spike alone cannot account for a sustained fixed-view drop.
The earlier Fairfax locations are a concrete study population. No precise
view or runtime scene inventory was supplied.

### Static placements and submission pressure

The [physical records and meshes](../analysis/radare2/output/perf/fnv_density_meshes_20261215.txt)
extend the earlier top-model sample to all matched STAT paths in the nine
named groups. The reader joins non-deleted REFRs by owning cell group in
TTW 3.4 Fallout3.esm to STAT records with MODL in that file and FalloutNV.esm,
resolving form IDs through the file's master order. It checks the TTW
Fallout and Fallout3 mesh archives and TaleOfTwoWastelands - Main.bsa.
Eight of 326 paths were missing, including 48 exterior placements. The
physical Data archive supplied none of those eight. The earlier Metro
count of 225 STAT references includes entries outside this narrower
222-placement join.

For each mapped placement, count each NiTriStrips or NiTriShape object in
the file with no skin link. All 3,114 occurrences were NiTriStrips with
one array. A repeat is the same path and geometry block after the first
placement **within that cell**. The last column counts repeats whose
geometry has alpha testing enabled, blending disabled and no direct
controller. It is a subset of repeats.

| Cell | Mapped / eligible placements | Geometry occurrences | Repeats | Alpha-tested repeats |
|---|---:|---:|---:|---:|
| Exterior05 | 53 / 53 | 180 | 133 | 90 |
| Exterior02 | 199 / 222 | 397 | 216 | 130 |
| Exterior01 | 216 / 217 | 384 | 191 | 145 |
| Exterior07 | 196 / 197 | 260 | 205 | 202 |
| Exterior06 | 166 / 167 | 230 | 163 | 81 |
| Exterior04 | 137 / 147 | 195 | 98 | 78 |
| Exterior03 | 80 / 92 | 144 | 64 | 51 |
| Maintenance | 293 / 293 | 754 | 516 | 271 |
| Metro | 222 / 222 | 570 | 276 | 117 |

This counts authored geometry. It includes potentially disabled references,
unreachable blocks, alternate children and competing visibility states.
Persistent groups elsewhere, plugin and mesh overrides, runtime attachments,
the actual view, occlusion, pass membership and final device calls remain
unknown. Summing across cells describes the dataset only.

Three examples distinguish the opportunities.

- Exterior05 contains 13 Bld06Mid01 placements. Each has seven geometries,
  including a two-triangle piece. Five use alpha testing with thresholds
  70, 240, 160, 160 and 180. For one ordinary indexed pass admitting all
  pieces, those placements alone would submit 91 draws. Grouping by path
  would erase real property differences.
- Exterior06 has 30 CSBrickSingle01 placements. Each has one 26-triangle
  geometry with a material and a PPLighting property and no NiAlphaProperty.
  This is a useful first candidate for repeated static transforms.
- Exterior07 has 22 RoadChunk03 placements. Each contains two independently
  alpha-tested geometries with thresholds 16 and 32. Across the entire
  cell, excluding all alpha properties leaves just three of 205 repeats.
  Preserving cutout testing matters for useful coverage here.

Across seven exteriors, 777 of 1,070 repeats have test enabled without
blending or direct controllers. Another 276 have no alpha property or
direct controller. In both interiors the corresponding counts are 388 and
310 out of 792. Across all nine cells, 865 geometry occurrences declare
at most 64 triangles. Small pieces can make setup expensive relative to
triangle work. Alpha-tested surface coverage can also cost GPU time.
Neither coverage nor timing follows from these counts.

### Which loop grows with the view

The [native instructions and vtable entries](../analysis/radare2/output/perf/fnv_density_dispatch_20261215.txt)
are from the supported PE32 image above. Local fnv_decomp revision 091be58e
provided names and navigation in bsbatchrenderer.cpp, processlists.cpp,
playercharacter.cpp and detailedactorpathhandler.cpp. The binary resolves
the dispatch, including a misleading RenderImmediate label on the
NiTriStrips factory.

1. In 0x00B99C90 the group count at +0x64 gates 0x00B99DD3. Only an
   empty group enters 0x00B99770. The active pass list uses a comparator
   at 0x00B988A0 and advances at 0x00B99821. Activating P distinct nonzero
   IDs in increasing order from empty can require P(P-1)/2 comparisons.
   Adding more geometry to an already populated ID skips that insertion.
   Ordinary append at 0x00B99B00 uses a tail and a spare-node list.
2. In 0x00B9A120, each drained record calls 0x00B994F0 at 0x00B9A2A1.
   The node goes back to the local spare list. The counts decrease and
   0x00B9A331 continues the run. Grouping preserves individual draws.
3. The ordinary path at 0x00B995F0 enters 0x00B98E80. Buffer preparation
   at 0x00E88DC0 can exit on populated geometry +0x34. Shader setup and
   geometry dispatch still follow on the drawing branch. At 0x00B990A8
   slot +0xE0 on the 0x0109CD44 NiTriStrips table reaches 0x00A71D70.
   With the renderer gates satisfied, slot +0x1B8 at 0x010EE674 reaches
   0x00E74840. The ordinary unskinned indexed loop issues device slot
   +0x148 at 0x00E749E6 per buffer array. The shader post-call at
   0x00B990B5 still follows.

Thus the ordinary drain scales with the sum of admitted pass records,
and its indexed draws with the sum of their array counts. A fixed view
can repeat that work every frame, even on warm geometry and pass caches.
A large visible set can be slow with entirely linear submission. The
archive check found 7,110 unskinned geometry occurrences under architecture,
11,129 under dungeons, 3,356 under landscape and 3,370 under clutter in the
physical Data mesh archive. All had one array. One dungeon file failed the
version gate. Strip joining within a geometry would save zero draws here.

### NPC work with different scaling

- **Visible equipment and bodies.** 0x00B99598 enters 0x00B99110.
  The partition loop advances the same index across continuation runs.
  Disabled partitions can skip submission. Both draw sites call
  0x00E6D310, which iterates the submitted buffer's +0x48 count and calls
  device slot +0x148 at 0x00E6D374. The archive's armor folder contains
  2,672 skinned geometry links with 5,840 partitions. One LegionVexillarius
  mesh has 25 such geometries and 41 partitions. The 246 creature files
  contain 1,249 links with 2,730 partitions. No inspected armor or creature
  partition had more than one strip. Equipped items, active partitions and
  actual pass counts are game state.
- **Movement avoidance.** 0x009E0A00 calls 0x009E5AE0 from two branches.
  The ordinary movement branch checks bUseActorAvoidance and handler +0xDE.
  There is also a waiting-state call. The callee requires a 3D node and
  flag 0x4000. Flag 0x100000 adds a controller LOD distance gate. Outside
  state 2, squared XY motion below 0.25 exits. At 0x009E5C76 it calls
  0x009E5690. The candidate rebuild at 0x009E54A0 is keyed by the timer
  value at +0x14. Even on a hit, each admitted call walks the array at
  0x011F2BF8 up to count 0x011F2AA0. Self is skipped. The squared XY
  distance cutoff of 1,000,000 follows the position read. A separate
  player check follows the loop. For M calls with stable candidate count A
  this is M*A visits, potentially quadratic when both grow together.
  The removal path at 0x009E8690 mutates and compacts the array. A spatial
  index would need to preserve current positions, candidate order and those
  mutations. A timer match alone cannot authorize reuse of old positions.
- **Perception.** The AI worker calls 0x0096C330 at 0x008C7F84.
  The outer range uses indexed access. After state and timing gates,
  insert/update at 0x00966F20 calls 0x00967090 to search player +0xD48.
  Removal at 0x00967350 also scans the linked list. Updating each of K
  distinct existing entries once on an unchanged K-entry list requires
  K(K+1)/2 identity checks. The separate close-actor cache at 0x0096E3C0
  caps insertion at 50 and a configurable limit. No evidence establishes
  that every actor reaches perception updates every frame.

### Next decision for Psycho Engine Fixes

Prioritize static submission for direction-sensitive districts. More
occlusion planes can reduce the admitted set but also add
[bound versus occluder work](#multibounds-can-scan-every-admitted-occluder).
Keep native visibility decisions. The first useful batching experiment
would group only consecutive compatible records of the same geometry
within an existing drain run. Start with the brick, then qualify each
road geometry separately. Compare native and candidate device calls,
CPU submission time and identical color/depth output for the same work.

The repeat counts are a ceiling on duplicate geometry occurrences within
that inventory for a single common pass. Native order can separate all of
them. Exact vertex/index ranges, declarations, programs, textures, samplers,
pass state, alpha thresholds, transforms and per-object constants still
matter. The [existing shader input audit](#cross-object-batching-actual-input-contract)
establishes that the current program takes one transform. A core-owned
instanced variant would need equivalent per-instance inputs, callback and
ordering guarantees, device reset handling and fallback before any draw.
The queue optimizations below preserve each draw and the existing shaders.

For attribution, the most useful existing evidence would be a pair of
frames at identical position, time and settings facing a slow and a fast
direction. Compare frame time, indexed draws, geometry and partition
repeats, CPU submission and GPU time if available. Many extra small draws
with increased CPU submission support batching. Flat draw counts with
increased GPU time point toward coverage or more expensive shading. These
are separate from the extra movement cost. No debug build is needed.

### Batch queue measurements

The [queue contract](fnv_mt_rendering.md#batch-renderer-pass-queues)
describes two CPU optimizations within Psycho Engine Fixes. Both apply
to work that can recur while the camera is fixed. Neither reduces the
number of visible objects, draw calls or pixels shaded.

The ignored `render_pass_benchmark` test runs the supported executable's
registration and reset routines from an isolated, relocated image. Run
with `cargo test --release --target i686-pc-windows-gnu -p psycho-engine-fixes render_pass_benchmark -- --ignored --nocapture --test-threads=1`.
It alternates vanilla and patched code on the same data, with patching
and warmup outside the timers. Each number is the median of nine samples
of 2,000 batches under Wine, in ns per entry. Registration appends 512
records to an active group using local spare nodes. The timed reset
returns 513 unused nodes to the pool on an uncontended thread.

| Work | Vanilla | Psycho | CPU time saved |
|---|---:|---:|---:|
| Register, first key matches | 16.72 | 12.40 | 26% |
| Register, fourth key matches | 29.26 | 14.82 | 49% |
| Register, sixteenth key matches | 74.20 | 29.42 | 60% |
| Reset, per spare node | 4.61 | 1.04 | 77% |

The search depths are controlled collision cases. No in-game distribution
is known. At the first-entry delta, 10,000 such registrations would save
about 0.043 ms of CPU work. Spare nodes are leftovers after reuse, so a
frame with thousands of draws can still have zero spares to return.
The test also compares native results for alpha-tested prepend, duplicate
and missing keys, full-width keys, different bucket counts, existing pool
contents, live tails and nested lock ownership.

Runtime acceptance and impact remain open. Check the startup log for
`[MT_RENDERING]` pass lookup and recycling results and the engine-ready
event. Compare the same save, stationary position, time and settings
before and after, facing the slow direction and then the fast one.
Record median and 99th-percentile frame times in each view. Check the
same geometry, alpha cutouts and shadows, then turn and cross a cell
boundary to exercise queue reuse. Changed visibility, order artifacts,
hangs or crashes fail acceptance. A gain in the offline comparison alone
cannot identify the cause of the district slowdown.

### Compound mask cost per visibility traversal

The [native mask paths and replacement disassembly](../analysis/radare2/output/perf/fnv_compound_masks_20261215.txt)
are from FalloutNV.exe 1.4.0.525 PE32 x86 at 0x00400000, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
This is a CPU cost that can recur with a fixed camera. A visit to a
direct-dispatch object or a culler without an active compound program
can skip the entire bracket. For V visits reaching it and M initialized
mask words per visit, save and restore still transfer 2VM words at
constant M. Direction can change V by admitting or rejecting a subtree.
Neither V nor M is known for the owner's slow views.

```text
Before   save -> ScrapHeap allocation -> spill/reload loop index per mask
         predicate -> optional recursive children
         restore current compound -> ScrapHeap free

After    save -> claim slot or allocate -> register index per mask
         predicate -> optional recursive children
         restore current compound -> release slot or free
```

**Native loops.** The existing `performance.multibound_loop_bookkeeping`
transaction still checks six complete owners at the pre-CRT barrier.
Two 83-byte windows now cover the loop from the initialized index to the
original suffix, 0x00C490A3..0x00C490F5 and 0x00C49124..0x00C49176.
The other four predicates retain their previous behavior. The base mask
at +0x90 stays native. ECX starts at one. Each iteration still compares
against signed DWORD (+0x24 plus one, wrapping) then capacity +0x10.
The mask address at array +8 is `(i-1)*100+96`, equivalently `i*100-4`
in x86 address arithmetic. Restore reads the saved word before the live
array pointer. Only dead private locals and volatile registers change.
The caller consumes EAX from the original save suffix. Restore reloads
ECX for the heap accessor. Neither suffix needs the discarded locals.
The raw branch scan found only internal relative edges into these windows.

**Private storage.** The only direct calls to save and restore are at
0x00C4F000 and 0x00C4F042 in 0x00C4EE90. The caller retains the pointer
in [EBP-8] and reloads the current compound at culler +0xC0 on return
from the predicate or child. It never passes the pointer to either.
The new storage keeps this ABI, capacity, initialized prefix and lifetime.
It neither defers allocation past mask mutation nor keeps a compound
pointer or a Rust stack frame across the callback.

When Psycho ScrapHeap has committed, a second transaction checks this
bracket and the heap providers. It installs release at 0x00C4918B before
allocation at 0x00C49080. Both use the existing x86 fastcall adapters
with heap in ECX, unused EDX and RET 4 or RET 8 respectively. An installation
failure retains the loop optimization. At allocation, verify the live
heap entry jumps, restore call, restore prologue and paired release call.
Changed providers, unsupported alignment or size, and a full pool use
the existing 0x00AA54A0 and 0x00AA5610 entries. Both thread heap getters
remain in place. With vanilla allocation only the loops change.

There are 32 process-lifetime slots of 128 DWORDs with separate ownership
flags, aligned to 64 bytes. These are storage budgets, not scene limits.
Each claim probes at most 32 slots. An acquire succeeds for one caller,
and the exact payload address selects the release after the final read.
Child recursion and parallel cullers cannot share a live slot. Slots
avoid two general heap operations per admitted visit. They are outside
ScrapHeap accounting. A nonlocal exit bypassing restore can strand a slot
until process exit. No timeout can recycle it prematurely. As with the
native bracket, the caller must supply valid storage and consume only
initialized masks, and code must remain stable during an active call.
No changes to child order, plane arithmetic, visibility decisions,
worker stages or draw submission are intended.

**Offline result.** Run the ignored `compound_mask_benchmark` in
`psycho-engine-fixes` with `--release --target i686-pc-windows-gnu`.
One root NiNode traverses 10,000 child NiNodes using native 0x00A5DBE0,
0x00A59E00 and the culler vtable. A separate untimed observation forwards
the real predicate and checks 10,001 acceptances or one root rejection.
The program tests one record. Larger arrays deliberately isolate the
expense of saving untouched masks. Vanilla uses a populated thread map
and a warm 64 KiB native heap. Psycho uses the shipped replacement entry
points. The table shows median milliseconds per traversal over nine
samples of eight runs under Wine, without a graphics device or game startup.

| Mask words including base | Vanilla | Previous Psycho | New loops and Psycho heap | New loops with slot reuse |
|---:|---:|---:|---:|---:|
| 4 | 1.057 | 0.910 | 0.866 | 0.546 |
| 32 | 2.348 | 2.025 | 1.338 | 1.062 |
| 128 | 6.919 | 5.951 | 3.252 | 3.038 |

Previous Psycho was timed in the separate pre-change run of the same
workload. The other columns share one run. Native and patched snapshots
also agree on partial prefixes, truncated counts, high mask bits, signed
limits, different restore receivers and a larger allocation. With 40
simultaneous saves across two threads, eight took the fallback and all
40 restored their own masks. Timings cover this workload only.

The core adds two optional call hooks and fixed storage, without new
imports, TLS callbacks or worker startup. Concurrent unrelated work
prevents attributing all static data changes to these hooks. Runtime
acceptance is pending. On the normal modlist verify startup through
`[EVENT] Game engine ready` and the `[MULTIBOUND_LOOPS]` reuse result.
Compare the same stationary slow and fast views against the previous
build, including median and 99th-percentile frame times. Repeat turns
at doorways, portals and exterior cell crossings. Missing objects,
flicker, stale visibility, crashes or hangs fail the check.

### Per-object occluder evaluation, 2026-12-16

The mask benchmark above varies snapshot size while testing one frustum.
It cannot measure the cost of visiting every admitted occluder. At
0x00B5F274 the engine opens a group, appends at 0x00B5F285, closes at
0x00B5F29B and compiles at 0x00B5F45B. For unlinked occluders the builder
writes tag 8 and a frustum operand. The bound test at 0x00C491A0 runs the
compiled program after the base test. For N visited nodes and M occluders
on the traversed branch, the evaluator can visit N * M pairs, with up to
six active planes per pair. A rejection can skip the rest of the program
and an entire subtree. A generation limit is not an admitted count.

**Evaluator before first-plane reuse.** These boundaries supersede the October sphere and bound
windows under `multibound_loop_bookkeeping`. The [PE32 disassembly and
replacement assembly](../analysis/radare2/output/perf/fnv_compound_evaluator_20261216.txt)
cover the same 1.4.0.525 executable and [snapshot bracket](../analysis/radare2/output/perf/fnv_compound_masks_20261215.txt).

- Bound, thiscall, RET 4. The window [0x00C49277, 0x00C49370) computes
  the 12-byte record offset once for dispatch. It retains all live
  program pointer and tag reads, including separate terminal checks for
  2 and 3. Tags 7 and 8 read the next record's operand, select a 100-byte
  frustum and call at 0x00C492F5 and 0x00C4932D. Reload the program after
  the call and follow +4 on true or +8 on false, including the original
  false default for other tags. The suffix uses the current index at
  [EBP-0x1C] and rereads the terminal tag.
- Occluder sphere, thiscall, RET 8. The window [0x00C4A799, 0x00C4A82D)
  rejects a zero mask, tests bits 0 through 5 in order and keeps the
  index in ECX between calls. The original 0x00C4A7EF call still runs
  0x004B6100 with the same sphere and plane, including the original x87
  rounding and comparisons. Only result 1 clears the current bit in a
  freshly loaded mask at +0x60. The first other result returns true in
  AL. Exhaustion returns false. The only direct caller consumes AL.
- Both windows retain the native frame, stack arguments and return sites.
  Scratch registers and dead private locals can differ. The apparent
  incoming short branch at 0x00C49265 is inside the comparison at
  0x00C49264. Absolute byte matches are parts of a relative call or
  instructions loading [EDX+0xC4]. No external entry into either window
  was found. Full owner preflight and the six-site pre-CRT transaction
  still apply. A mismatch prevents installation. These changes introduce
  no shared state, allocation, worker or cross-frame visibility cache.

**Release comparison.** The same ignored `compound_mask_benchmark` also
constructs unlinked occluders using 0x00C335D0 and the native setters,
then calls the group builder and compiler above. All 10,001 node bounds
are in front of the occluders. Outside the timer a forwarding observer
at 0x00C4A7EF counted exactly one classification per pair and zero
containments. The observer is removed before timing. The complete native
predicate also matched vanilla on visibility and the base and both
operand masks across 9,900 cases covering both dispatch tags, terminals,
default dispatch, sparse and high masks, tangencies and early exits.

Median milliseconds per traversal under Wine, seven samples of two
traversals. Construction, observations and graphics submission are excluded.
Storage includes Psycho ScrapHeap, the mask loops and buffer reuse with
vanilla evaluation. Full adds the two evaluator windows.

| Occluders | Plane tests | Vanilla | Storage | Full | Saved over storage |
|---:|---:|---:|---:|---:|---:|
| 4 | 40,004 | 2.012 | 1.493 | 1.138 | 0.355 |
| 32 | 320,032 | 8.592 | 7.290 | 6.120 | 1.170 |
| 128 | 1,280,128 | 30.884 | 27.266 | 23.229 | 4.037 |

In a separate baseline run with the previous bound patch and storage,
the same rows took 1.477, 7.197 and 26.970 ms. The old sphere patch
only ran after containment, which never occurred in this workload.
This change reduces the cost per pair. The worst-case pair count is
unchanged. The benchmark establishes neither the number of pairs in a
particular district nor the CPU/GPU split of its frame time. Runtime
acceptance remains pending using the stationary views and visibility
checks above, with the same modlist, allocator and occlusion settings.

### Sharing the first plane within one bound, 2026-12-16

The current `multibound_loop_bookkeeping` implementation uses the same
two windows and the [paired assembly at the end of the evaluator evidence](../analysis/radare2/output/perf/fnv_compound_evaluator_20261216.txt#L1027).
An occluder is a finite rectangle. Two rectangles on the same plane can
have different side planes. They can share only a decision that ends
before any side plane matters.

```text
Before   sphere -> tag 8 -> first plane -> true edge
                -> tag 8 -> same plane  -> true edge
After    sphere -> tag 8 -> first plane -> true edge
                -> tag 8 -> exact match -> current true edge
```

The 0x00C491A0 frame owns the sphere at [EBP-0x14] throughout dispatch.
The sphere helper at 0x00C4A790 still returns the native boolean in AL.
When active plane zero alone returns a non-containing result, the helper
has changed no mask bits. Only this exit sets AH to 0x3F and copies the
plane's four DWORDs into volatile XMM0. Other exits clear AH. The only
direct caller at 0x00C4932D intersects AH with the six x87 exception mask
bits saved at [EBP-0x60]. The adjacent byte at [EBP-0x5F] holds validity.
The 0x64-byte native frame already owns these dead temporaries.

Only a subsequent tag 8 with validity 0x3F, bit zero active and all 128
plane bits equal can use its own +4 edge directly. SSE2 integer equality
does not round, canonicalize signed zeros or perform FP arithmetic.
On a hit, repeating the same masked x87 operations on the same operands
would leave the same status and no additional mask writes. On a miss the
original classifier runs. A containing result can clear bits and advance
to different side planes, so it never licenses reuse. Other tags break
the run. The native callback, another bound or another thread cannot
inherit a result. No scene pointers are retained. No assumption about a
child fitting its parent or about program stability across callbacks is
needed. The broader callback ownership limits above still rule out using
only a compound pointer as a persistent spatial index key.

The six-site startup transaction now also verifies the full classifier,
distance and dot product at 0x004B6100 through 0x004B61CA. A mismatch
declines installation before any writes. The sphere window precedes the
bound window in the transaction. Both depend on stable code and the
native evaluator's existing ownership of active records during a call.
There are no new workers, imports, TLS callbacks or runtime allocations.

**Release benchmark.** Same traversal and sampling as above. The builder
places 16 rectangles per depth row. A second layout gives every rectangle
a distinct depth. Previous Psycho was timed before changing the windows.
The vanilla and current columns share a run. Timings are milliseconds.

| Occluders | Runs of identical first planes | Vanilla | Previous Psycho | Current Psycho | Current classifications |
|---:|---:|---:|---:|---:|---:|
| 4 | 1 | 2.019 | 1.187 | 0.767 | 10,001 |
| 32 | 2 | 8.717 | 6.185 | 2.232 | 20,002 |
| 128 | 8 | 30.956 | 23.158 | 8.044 | 80,008 |
| 128 | 128 | 30.941 | 23.159 | 23.236 | 1,280,128 |

For N bounds and M reached occluders the interpreter still visits O(NM)
records. In this all-front workload, R identical-plane runs require NR
native classifications. With all unique planes, the extra comparisons
cost 0.077 ms in this comparison. The actual run distribution, GPU cost
and FPS effect in a district remain unknown.

In addition to the original cases, 800 native before/after comparisons
cover chains of tag 8, intervening tag 7, different masks, a change in
each coefficient, tangency, different x87 precision and rounding, and an
unmasked exception. The test compares terminal decisions, all three
record masks and the first 32 bytes of FXSAVE with matching initial state.
Runtime acceptance is pending. Compare the same stationary views against
the prior build with the option enabled, then turn and move past walls
and doorways. Visibility, including gaps between coplanar surfaces, must
match. Keep allocator and all graphics and occlusion settings fixed.

### Inlined occluder classifier, 2026-12-20

With distinct front planes every node-occluder pair still runs the native
classifier chain 0x004B6100 -> 0x004B6160 -> 0x004B6190: three nested
calls, frames and argument spills around one dot product, a subtraction and
two ordered compares. The sphere window [0x00C4A799, 0x00C4A82D) now
contains that chain inline
([native chain, previous and new window](../analysis/radare2/output/perf/fnv_compound_classifier_inline_20261220.txt)).

```text
Before   bit loop -> push plane -> call 4B6100 -> call 4B6160 -> call 4B6190
After    bit loop -> same x87 sequence in the window -> same result edges
```

The x87 instructions, their order and operands are the native ones: the
three products and two additions, the float store and reload after the dot
product, FSUB of plane +0x0C, the float store and reload, the third float
store of the distance, FCHS of the radius, and both FCOMPP / FNSTSW / TEST
AH,0x41 decisions (result 2 for distance <= -radius, 1 for distance >=
radius, 0 otherwise or unordered). The native stack temporaries become the
dead frame slot [EBP-8]. Each store therefore rounds at the native point
under the current precision and rounding control, and the same operations
raise the same sticky status flags. The bit loop is rewritten more compactly
to fit: it still reloads the mask for each test and clears a bit with a
non-atomic memory BTR, as the native load, AND and store did. AL, the AH=0x3F
and XMM0 handoff to the paired bound window, and the mask writes are
unchanged. The window uses 147 of its 148 bytes; the suffix and frame stay
native.

The six-site transaction already verifies the full classifier body at the
pre-CRT barrier. No NVTF or lStewieAl's Tweaks (10.00, 10.05) source writes
inside the classifier, the bound predicate or the sphere owner. Plugins
without source in `.research/` are unverified.

**Equivalence.** `compound_mask_benchmark` records the native predicate
before patching and compares after: 9,900 bound cases, 800 shared-plane
cases and 6,000 deterministic random cases. The random cases mix zeros of
both signs, denormals, `f32::MIN_POSITIVE`, very large and infinite values,
NaN and raw bit patterns, with 24-, 53- and 64-bit precision, all four
rounding modes and an unmasked zero-divide. Each compares the terminal
decision, all three record masks and the first 32 bytes of FXSAVE.

**Release benchmark.** Same traversal as above (10,001 bounds, all in front),
median milliseconds, previous and new windows timed in one process:

| Occluders | Front plane runs | Previous Psycho | Inlined classifier |
|---:|---:|---:|---:|
| 4 | 1 | 0.753 | 0.708 |
| 32 | 2 | 2.162 | 2.131 |
| 128 | 8 | 8.007 | 7.785 |
| 128 | 128 | 23.414 | 17.849 |

Vanilla takes 30.8 ms for both 128-occluder rows. The pair count is still
O(NM); this lowers the cost per classified pair from about 18.3 to 13.9 ns
in this workload. Runtime acceptance uses the checks of the two sections
above.

## Static roots and repeated visibility, 2026-12-21

**Investigate the width of the static scene first.** The MT world path
enumerates individual roots before parallel culling. A root can then pay
for a compound visibility program, repeat it for a child with the same
sphere, and produce several serial pass submissions. Camera rejection
still leaves the scan in place. Before [deferring the operand masks](#deferring-operand-masks),
it also left both mask copies in place. Shallow models are enough to incur
all three costs.

This is a static priority for the reported direction-sensitive slowdown.
It does not identify the longest frame phase or the most called function
in a running game. In particular, the original slowdown predates the
current MT and plane features. Costs specific to those features cannot
explain the original report on their own.

### How deep are the actual models?

The [reader, per-cell results and disassembly](../analysis/radare2/output/perf/fnv_static_roots_20261221.txt)
use the [supported image](#executable-identity-and-evidence-interpretation)
and fnv_decomp revision 091be58e. The reader follows NIF footer roots
and child links for each mapped STAT placement from the
[district study](#static-placements-and-submission-pressure). BSFadeNode
loads through NiNode at 0x00B4DEE0. The child count and link sequence
are visible in 0x00A5E880 and 0x00A5E9D0. Depth counts edges from the
model root, excluding engine-created ancestors.

| Fairfax groups | Mapped placements | Root with one geometry as its only child | Geometry at depth 1 | At depth 2 | Deeper |
|---|---:|---:|---:|---:|---:|
| Seven exteriors | 1,047 / 1,095 | 684 | 1,635 | 155 | 0 |
| Maintenance | 293 / 293 | 143 | 689 | 65 | 0 |
| Metro | 222 / 222 | 120 | 540 | 30 | 0 |

All 1,562 mapped placements have a BSFadeNode root. The walk accounts
for all 3,114 NiTriStrips/NiTriShape occurrences in the files. It stops
at ten particle systems in Maintenance. None of the 3,370 inspected
child slots are null on disk. Eight unresolved mesh paths exclude 48
placements. These are authored occurrences across separate cells. Live
attachments, replacements, holes, flags, bound equality, visibility and
the number of simultaneous visits are unknown. A general rewrite of
recursive descent has little depth to remove in this sample.

### Work per invocation

1. **Cell animation has a separate population.** 0x00453550 calls
   0x00551890 directly or through the exterior grid at 0x004BA9A0.
   The grid alternates the large-only selection on its edges. The
   dynamic branch obtains slot 4 through 0x005497A0 and invokes virtual
   +0xA8 at 0x00551949 when eligible. That is the selective slot on
   [NiNode](#scene-updates-and-visibility-traversal). There are additional
   managed lists. This branch does not establish a full update of every
   ordinary slot-3 static. The decompiled helper name alone is misleading.
2. **DrawScene builds the lists serially.** In AttachReference3D the
   fallback at 0x00549282 selects slot 3 after the multibound opportunity.
   In the [MT exterior loop](../analysis/radare2/output/mt_terrain_route_20261220.txt),
   0x008736B3 reads the child extent, 0x008736CD fetches the child and
   0x008736E7 checks flag 1 on non-null entries. These accesses use
   +0xA6, +0xA0 and +0x30. For a stable slot 3 with S entries and L
   non-null pointers, this loop makes S+1 extent calls, S indexed reads
   and L flag checks. Including their direct helpers gives
   `2(S+1) + 3S + 2L` calls before counting appends. The array lookup
   is constant time. The nested loops visit the sections, slots and
   entries they own, without a scan of all other cells per object.
   There is no sphere test in this inner loop. The interior unbound
   branch at 0x0087384E has its own exclusions and splits by child
   index. Room and shared geometry need separate analysis.
3. **The worker starts this task after enumeration.** Stage 0x15 is
   queued at 0x00874037 and signalled at 0x00874047. Exterior section
   parity keeps the ordinary statics of one section together. The main
   thread handles its list and the common list before waiting at
   0x00874105. The two sides overlap. Adding their elapsed times would
   overstate the cost. [Psycho's append batching](../psycho-engine-fixes/src/mods/perf/mt_rendering/scene_appends.rs)
   preserves the entries. Land keeps its [separate route](fnv_mt_rendering.md#terrain-culling).
   At 0x00B6C05D the first entry uses culler slot +0x48 with the
   camera. Later entries use +0x44 at 0x00B6C08A. Removing or
   reordering the first entry needs an independent setup proof.
4. **Compound visibility can multiply the visits.** After mode and flag
   gates, 0x00C4EE90 saves masks at 0x00C4F000, tests at 0x00C4F015,
   calls +0xD4 on acceptance, then restores at 0x00C4F042. In the original
   path even rejection at 0x00C4924D comes after the full save. For a stable
   prefix of M initialized words and V such brackets there are 2VM
   logical word copies. Separately, the evaluator follows the actual
   branch path per bound. A path through P unlinked occluders for each
   of V bounds gives VP operand visits. Early exits reduce that count.
   The [mask storage](#compound-mask-cost-per-visibility-traversal) and
   [classifier changes](#inlined-occluder-classifier-2026-12-20) preserve
   both loops. An empty compound bypasses this multiplier. The base
   [Fairfax exterior groups](#actual-fairfax-records-constrain-the-explanation)
   contain no XOCP records. The injection limit cannot substitute for P.
5. **Survivors still cost work.** The [ordinary drain](#which-loop-grows-with-the-view)
   at 0x00B9A120 processes pass records individually after the split.
   More visible geometry, lighting passes or covered pixels can slow a
   view even with identical root counts. With unchanged attachment and
   app flags the same serial scan alone cannot explain a change on turn.

### A repeated decision worth isolating

The [BSFadeNode table and callback](../analysis/radare2/output/crash_20261020_fade_static_followup.txt)
resolve +0xBC to 0x00A5E2D0 and +0xD4 to 0x00B4E490. With bit 13 clear
and bit 19 set, the bound update seeds the parent from the first qualifying
child at 0x00A5E33C through 0x00A5E35B. With no further child it exits
before the merge. The center is copied and the radius traverses x87.
The fade handler can call 0x00A5DBE0 at 0x00B4E9DF. Its child loop
calls 0x00A59E00, which checks the app flag and dispatches +0x44 again.
See the [recursive bracket](../analysis/radare2/output/perf/fnv_compound_masks_20261215.txt).

There are 947 single-geometry roots in the table. In the files all 947
have root bits 0x3801 and child bits 0x1801 clear. This identifies a
population to study. It cannot guarantee that a bound update ran, a
fade admitted the child, or either object took a compound test. A
one-child node is insufficient authority to reuse a result.

For a stable, accepted program of unlinked tag-8 tests, an identical
sphere offers a specific proof target. The base test clears fully inside
planes. Each successful non-containment test stops on a plane it leaves
active, clearing only preceding fully inside planes. Repeating the same
classification with the inherited masks can therefore reach the same
exit without clearing more bits. This requires unchanged operands,
independent records, the same floating-point behavior and no intervening
mask mutation. The [native evaluator](../analysis/radare2/output/perf/fnv_compound_evaluator_20261216.txt)
and [current windows](../psycho-engine-fixes/src/mods/perf/multibound/loop_bookkeeping.rs)
are the authority. Even an unchanged mask on predicate return does not
authorize dropping the restore around the child's callback.

### Structural plan and decision rules

The primary objective is fewer roots entering the expensive path while
preserving every native contribution. Treat the following as research
boundaries in Psycho Engine Fixes, not approved hook sites.

```text
Current   scan each slot -> append roots -> cull roots and children -> drain passes
Proposed  query static bounds -> emit candidates in native order -> native survivors
          dynamic or uncertain entries --------------------------> native path
```

1. **Prove a spatial index can stay current.** Start with the ordinary
   exterior slot-3 path in DrawScene. Trace immediate and queued attach
   (0x005493C9 and 0x005493D8), detach, slot reuse, transform and bound
   writes, flag changes, cell retirement and worker completion. Require
   an owner that can invalidate before mutation. Never retain unowned
   scene pointers across frames. If freshness needs a full tree walk per
   frame, abandon this design. Do not move scene objects or change the
   engine hierarchy.
2. **Reject groups before list construction only where equivalent.**
   Investigate a per-cell bounding volume hierarchy over eligible root
   spheres. Use the current camera and prove a conservative rejection
   against the actual base predicate, including rounding, disabled
   planes, skip flags and special cull modes. A group crossing the
   boundary must descend. Preserve list identity, first-entry setup,
   original order, parity, fade side effects, compound state and worker
   lifetime. A later callback must not be able to invalidate an earlier
   rejection. Keep unsupported roots native. Extend separately to
   unbound interiors, room lists and the non-MT path only after their
   own proofs. Reject any design that just moves the same S-entry scan
   into sorting, validation or output reconstruction.
3. **Handle views with little group rejection.** For expensive compound
   paths, prove exact parent-child reuse within one recursion only, and
   whether base rejection can precede copying operand masks. Preserve
   the x87 state, allocation and callback contracts, including the
   reloaded restore receiver. Abandon reuse if checking M records costs
   another full walk. Neither change reduces visible draws. For fully
   visible districts pursue [compatible static submission](#cross-object-batching-actual-input-contract)
   in parallel as a design question. Require equivalent transforms,
   material and light inputs, alpha tests, pass order, callbacks and
   reset handling. Matching mesh names cannot authorize merging.
4. **Compare work at the owning boundary.** Count maintenance, index
   nodes queried, candidates emitted, mask words copied, operands
   visited, registrations and device draws separately. Include fully
   visible, empty-compound, invalidated and fallback cases. An index can
   still visit all roots and add overhead. A proposal must show exactly
   which terms disappear and where it loses. Require identical ordered
   visible outputs, state and images for any future behavior change.
   Static analysis cannot establish frame time, GPU cost or runtime
   acceptance.

### Deferring operand masks

Psycho Engine Fixes uses the existing default-on
`performance.multibound_loop_bookkeeping` transaction. This updates
three of its six windows. The [caller bytes, mutation paths and replacement assembly](../analysis/radare2/output/perf/fnv_lazy_masks_20261221.txt)
and [native predicate](../analysis/radare2/output/perf/fnv_compound_evaluator_20261216.txt)
apply to the supported PE32 1.4.0.525 image. All addresses here use its
preferred base. This supersedes the eager save and dispatch descriptions
above for this caller.

```text
Before   allocate -> save base and operands -> test -> restore all -> free
After    allocate -> save base -> reject bound -> restore base -> free
                               -> enter program -> save operands -> evaluate
                                  -> optional child dispatch -> restore all -> free
```

The native thiscall bracket at 0x00C4EE90 stores the non-null object in
[EBP-4] at 0x00C4EEBC. The compound path no longer reads this local
after the flag checks. [EBP-12] holds the culler and [EBP-8] receives
the private snapshot pointer. Recursive dispatch owns a distinct frame
per invocation. No shared marker or cached object survives a visit.

- Save at 0x00C49050 still allocates before classification, including
  possible allocator recovery, and saves +0x90 in word zero. At
  0x00C490A3, deferral requires signed program length +0x28 above zero,
  return PC 0x00C4F005, the original predicate and restore call
  displacements, and the same compound at culler +0xC0 after allocation.
  It marks [caller EBP-4] zero. Other cases copy the full prefix eagerly.
  The ordinary zero-length case bypasses this bracket at 0x00C4EF21.
- The thiscall predicate at 0x00C491A0 can reject a missing or invalid
  bound or fail the optional base frustum at 0x00C4924D. The latter
  can clear bits in the base mask before rejecting. Neither touches
  operand records. A positive program that passes these gates reaches
  0x00C49277. For return PC 0x00C4F01A and a zero marker, 0x00C492FC
  sets the marker nonzero and copies the operands before any tag runs.
  The copy routine at 0x00C490D1 preserves EBX and the signed, wrapping
  count and capacity checks. Dispatch shares the program pointer across
  the three consecutive tag reads and reloads it after operand calls.
  The x87 classifier and both operand call sites are unchanged.
- After rejection or the optional +0xD4 callback, the caller reloads
  +0xC0. Restore at 0x00C49100 always writes word zero on that receiver.
  Only return PC 0x00C4F047 with a zero marker skips the record loop.
  The original release and stack cleanup still run. No heap provider,
  pool size, lifetime, or worker synchronization changes.

The pre-CRT transaction also verifies the full caller and base classifier
before writing. A conflict prevents installation. The deferred producer
is installed last. This relies on the existing exclusive ownership of
the live compound during evaluation and on stable verified code. Later
rewrites of the caller frame, classifier or owned windows are unsupported.
The separate storage transaction can still fall back to native allocation.

With K operand words, R eligible early rejections save 2KR logical word
copies. Each rejection still allocates or claims storage, copies the base
twice, tests the bound and releases storage. Accepted bounds still copy all
operands and pay the additional checks. The number of root visits,
operand evaluations, pass registrations and draws is unchanged.
The [offline native fixture](../psycho-engine-fixes/src/mods/perf/multibound/mask_tests.rs)
checks the actual released slots and restored live masks, including
partial base rejection, acceptance and an empty program. Its recursive
timings separate accepted leaves from rejected leaves with the observer
removed. These workloads establish the scaling of the bracket alone.

The release fixture ran the same camera cases against the previous
Psycho windows at `5273d27d` and the deferred windows, both with the
scratch pool active. One parent encloses 10,000 leaves. In the rejection
case it intersects the base plane and each leaf fails that plane. The
acceptance case admits every node. Each program tests just one tag-7
operand, so increasing the mask count increases the snapshot work
without lengthening the program. Values are median ms per traversal
from separate offline runs under Wine.

| Total mask words | Rejected leaves before | Rejected leaves after | Accepted before | Accepted after |
|---:|---:|---:|---:|---:|
| 4 | 0.596 | 0.576 | 0.507 | 0.504 |
| 32 | 1.109 | 0.577 | 1.034 | 0.888 |
| 128 | 3.044 | 0.575 | 3.051 | 2.280 |

The small difference at four words is insufficient to predict a gain
in short programs. The accepted case still scales with mask count.
Its timing also includes the revised copy loop. These are fixture
sizes, not measured scene populations.

### Limits on wider scene changes

The [two attachment routes](../analysis/radare2/output/perf/fnv_static_roots_20261221.txt)
converge at [0x005496B0](../analysis/radare2/output/perf/lod_stale_attachment_20261215.txt)
directly or through the queued drain at 0x0054AEFF. The call at
0x005496FD supplies 1 to virtual +0xDC. NiNode at 0x00A5ED10 can
reuse an empty slot via 0x00A5EB20. The [in-range replacement](../analysis/radare2/output/perf/fnv_lazy_masks_20261221.txt)
at 0x00A5EE30 clears the previous parent link at 0x00A5EEF9 and calls
the assignment helper at 0x00A5EF2E. The downward paths at 0x00A5DD70
and 0x00A5DED0 also write through +0x20 in place at 0x00A5DE4A and
0x00A5E003. Tracking the cell queue, array identity, extent and virtual
+0xBC alone would miss changes. A stale group could hide visible objects.
No complete invalidation point before list construction was established.
Revalidating every slot retains the scan. The mask change leaves it intact.

Equal spheres alone cannot establish that the compound, active masks and
operands survived the intervening fade callback unchanged. Rechecking the
whole operand array would reintroduce linear work. The native child test
remains. [Stock shader inputs](#stock-shader-limits-on-batching) and
[per-object setup](#cross-object-batching-actual-input-contract) also
prevent using shared mesh identity to combine submissions. Neither
classification reuse nor merging has an equivalent output proof here.

The owner approved the playtest for deferred operand masks. No in-game
frame times were reported. The rejection fraction, mask lengths and
dominant frame cost remain unknown. To measure the effect, compare median
and p99 frame times at fixed expensive and cheap views with the same save
and graphics settings. Check visibility on turns, fades and room crossings.

## Dense locations without the render worker, 2026-12-21

**Submit repeated static geometry in fewer draws.** The
owner reports serious slowdowns with the worker off, instability for users
with it on, and no perceptible improvement from enabling it. Keep the
worker, its settings, queue tweaks and plane injection outside this project.
No profiling data identifies a dominant frame phase. This ranking uses
the amount of removable work, evidence of relevant content, and whether
the work recurs in a fixed view. It does not predict FPS.

The [new census, shader inputs and native traces](../analysis/radare2/output/perf/fnv_dense_submission_selection_20261221.txt)
use the [supported executable](#executable-identity-and-evidence-interpretation).
NVForever revision c08ed361 is comparison material. In
`engine/nvf-assets/src/model.rs` it prepares shared meshes and materials
separately from placement transforms. Its Bevy renderer can batch them.
Its own `docs/design/frame-rate-audit.md`, sections 3, 4 and 13, reports
a change from 3,455 to 2,420 visible meshes in REPCONN without a measurable
frame improvement, and a separate reduction from 316 to 23 batch sets at
Goodsprings with bindless materials. Neither result measures vanilla or
establishes how many native draws could be removed. Reuse the separation
of mesh and placement. Import no Bevy renderer, asset loader or game state.

### Why prioritize submission over a scene index?

At 0x0087415B the ordinary world call enters 0x00B6BEE0. The
[outside-room traversal](fnv_runtime_occlusion_plane_implementation_plan.md#c1-single-threaded-plane-culling-parity)
reaches 0x00B5FBE7 -> 0x00A5DBE0. Each node takes an extent once, reads
the current array for each slot and passes non-null children to 0x00A59E00.
The application cull bit, culler +0x44 and active camera planes can already
reject a whole branch. The main culler does not have the global plane
program here. A larger supply of injected planes cannot address ordinary
statics on this route. In the [model sample](#how-deep-are-the-actual-models)
1,635 of 1,790 exterior geometries were just one edge below a model root.
A faster walk still leaves all the admitted passes. A persistent index
would additionally need [complete invalidation](#limits-on-wider-scene-changes)
for in-place bound updates and child replacement.

The new census extends the [Fairfax join](#static-placements-and-submission-pressure).
For each cell, group by resolved STAT model path and geometry block. Count
each placement after the first in its group. The narrower selection requires
one PPLighting property, no skin, no direct controller on the shape, lighting
or alpha property, and either no alpha property or one test without blending.

| Physical sample | All geometry occurrences | Selected repeats without alpha | Selected cutout repeats | Selected repeats in groups of 4+ | In groups of 8+ |
|---|---:|---:|---:|---:|---:|
| Seven exterior cells | 1,790 | 276 | 777 | 786 | 497 |
| Maintenance and Metro | 1,324 | 302 | 388 | 458 | 221 |

The last two columns overlap. The 1,053 exterior repeats are the optimistic
saving for this selection with one submission per occurrence, all members
visible, together and compatible, within each cell. Zero savings remain
possible. No reference order is used as draw order. The sample excludes
unresolved meshes and does not establish winning overrides, live shader
selection, runtime controllers, visibility, active buffers or adjacency.
All 777 exterior cutout repeats carry raw alpha flags 0x12EC with **12**
thresholds. Thresholds 32, 160 and 128 alone account for 219, 163 and
154 repeats. Keep the exact threshold and test function in the group key.
An opaque-only implementation would leave most of this sample untouched.

The same exterior groups contain 1,095 STAT references, no ACHR or ACRE
records and no references resolved to LIGH by this two-file join. The
two interior groups have six ACHR and 76 resolved LIGH references.
Persistent groups elsewhere, scripted spawns, adjacent cells and mods can
supply more actors and lights. These counts support a static-first study of
this sample. They cannot rule out actor or lighting cost in play.

### A native route to shared geometry

The successful NiTriStrips copy path at table 0x0109CD44 +0x48 allocates
a distinct object at 0x00A71DB0 and calls 0x00A9B140 -> 0x00A80400.
At 0x00A80410 it reads source +0xB8, then calls destination +0xE4
(0x00C1AD80 -> 0x00A80680). With different non-null incoming data the
setter stores the pointer at +0xB8 and retains it at 0x00A806FF.
The renderer reads geometry +0xB8 and data +0x34 at 0x00E748B2.
Thus separate native objects can already point to the same buffer data.
No NIF rewrite, replacement scene graph or path-based GPU cache is needed
to find such a pair. Check the live data, buffers and ranges on each use.
The copy route does not guarantee that all placements use it.

```text
Current   native cull -> ordered pass queue -> prepare and draw A -> prepare and draw B
Proposed  native cull -> ordered pass queue -> prove adjacent run -> one indexed draw
                                              failed proof      -> original records in order
```

The only proposed grouping interval is inside one ordinary drain on its
owning thread. At 0x00B9A280 the record byte +7 can end the run. The
caller at 0x00B9A2A1 pushes five DWORDs, passes the record first at callee
ESP+4, and cleans 0x14 bytes at 0x00B9A2B7. Native code then retires one
node, updates both counts and tests the next record at 0x00B9A331.
Replacing just that CALL and drawing several records would draw later ones
again. Skipping the entire loop would lose its list mutations.

The following observations constrain a replacement of that interval.

- 0x00B994F0 checks the pass and publishes the record and ID at
  0x011F91E0/0x011F91E4. The selector at 0x00B9951D checks the prior ID,
  special ID 0x2F6 and shader. Even the return from 0x00B98E80 can reach
  0x00B7AC20, which changes constant enable bytes. Leave selection changes
  and the first setup record native until the subsequent state is proven.
- The [post-render slot](#shader-identity-and-draw-eligibility) +0x8C
  at 0x00B990B5 can change state. Preparation at 0x00B98FD7,
  0x00B98FE1 and 0x00B99097 still runs. The geometry call at 0x00B990A8
  reaches 0x00A71D70 -> 0x00A80610, writes renderer +0x0C and walks the
  geometry controller chain through virtual +0xA8. Reject non-null chains.
- Renderer +0x1B8 reaches 0x00E74840. Device loss, active vertices,
  partitioning, shader dispatch, renderer bound writes at +0x664..+0x670,
  and the data word mask at 0x00E74A23 survive even if the ordinary indexed
  call at 0x00E749E6 is combined. Check the exact [draw route](#which-loop-grows-with-the-view).
  Any changed dispatch or unaccounted effect keeps the whole run native.
  Never replace a shared device vtable or bypass an installed renderer
  provider. Preserve native renderer cache state for the next draw.

### Shader identity and draw eligibility

The [constructor and RTTI traces](../analysis/radare2/output/perf/fnv_fenced_membership_20261221.txt)
resolve two different receivers. Selector 0x00B55560 caches by ID at
0x011F9548 + 4 * ID and indexes 0x00B55748 by ID minus one on creation.

| ID | Creation route | Table and RTTI initializer | +0x78 / +0x7C / +0x8C |
|---|---|---|---|
| 1 | 0x00B555F1 -> 0x00B7A380 -> 0x00B79B00 | 0x010AF2F8, ShadowLightShader at 0x00FB9C50 | 0x00B7D200 / 0x00B7DAB0 / 0x00B7C320 |
| 4 | 0x00B5560F requests 1, then 0x00BD4750 -> 0x00BD44C0 | 0x010BC070, SpeedTreeBranchShader at 0x00FBAD70 | 0x00BD4890 / 0x00BD4BA0 / 0x00A89AF0 |

Both have 0x00BE1F90 at +0xF4. A shared method or a lighting property
on disk cannot identify the live receiver. Only the branch shader in this
pair has the empty RET 4 post-render callback. ShadowLightShader checks
pass IDs 0x250 and 0x251, follows argument +0x10 to test bit 0 at +0x18,
and for IDs 6 and 8 checks mask 0x40000 via +0x0C then +0x20. Its branches
can invoke state setters and decrement global counters. Preserve those
effects for every record. A guard based on the shared method alone fails.

No ordered draw or saved renderer-state capture is available. The archived
occlusion data lacks the matching bindings and adjacent draw records. The
offline registration fixture stops before the drain and device submission.
Neither source establishes a single eligible run in the reported slow view.

### Stock shader feasibility

Three actual preset sequences give a bounded starting set. The table
bases are [verified at shader creation](#stock-shader-limits-on-batching).
At 0x00BEBEE9 the first pair is assigned directly. At 0x00BEE877 and
0x00BF4A30 the other two use 0x00B79950 and 0x00B80600, writing pass
+0x5C and +0x44 respectively. These assignments resolve the swapped
names in parts of the decompilation. A preset is not a live binding.

The 16 archived packages agree on the explicit register sets below.
Use each object's already prepared float4 values without reconstructing
a position, light or matrix. All three vertex programs declare v0..v5.
The proposed additional input rows keep the original pixel shader intact.

| SLS vertex / pixel | Per-instance VS rows | Bytes | Total VS inputs | VS rows that must match | PS rows that must match | Sampled slots |
|---|---|---:|---:|---|---|---|
| 2000 / 2000 | c0..3, c25 | 80 | 11 | c14, c15 | c1, c3, c27 | s0, s1 |
| 2008 / 2011 | c0..3, c25..26 | 96 | 12 | c14, c15 | c1, c3, c4, c27 | s0, s1, s5 |
| 2022 / 2031 | c0..3, c25..28 | 128 | 14 | c14, c15, c17 | c1..6, c19..21, c27 | s0, s1 |

[Vertex shader 2.0](https://learn.microsoft.com/en-us/windows/win32/direct3dhlsl/dx9-graphics-reference-asm-vs-registers-vs-2-0)
has 16 input registers and one input read port. Blindly substituting v6
for c0 in a DP4 reading v0 would require two different input registers.
Seven, eight and ten instructions respectively have this conflict.
Stage incoming rows into unused temporaries before their use. The original
maximum temporary indices are 0, 1 and 2 respectively, so even the last
case can place eight rows at r3..r10 within the twelve-register limit.
This closes the register budget only. Verify declarations, instruction
limits, modifiers, precision and device support for each exact variant.
Keep [indexed instancing](https://learn.microsoft.com/en-us/windows/win32/direct3d9/efficiently-drawing-multiple-instances-of-geometry)
conditional on capable hardware and an available stream. Restore prior
stream frequencies, bindings and declaration. No per-draw compilation.

### Single implementation sequence and stop conditions

1. **Qualify the real interval before production edits.** In
   `psycho-engine-fixes/src/mods/perf/` reuse the existing relocated
   `NativeImage` harness. Extend from the [registration benchmark](#batch-queue-measurements)
   to the real drain and renderer with actual packaged shaders, matching
   NIF data, valid engine objects and a real offscreen device. The current
   registration harness never draws. Establish unchanged outputs, ordered
   records, states and cost first. A fake device, synthesized list of
   similar records or a disassembly count cannot qualify this. If the
   actual operation cannot run offline, there is no offline acceptance
   substitute. A user-supplied capture of the real view can establish
   binding and adjacency evidence. No debug build or game launch by agents.
2. **Decide whether there is enough work to remove.** Count only consecutive
   eligible records in original order after all exclusions. For runs of
   lengths n, possible device calls removed are sum(n-1). Measure both
   draw and CPU setup time. If there are no substantial runs, or the
   entire eligible interval costs less than the frame-time reduction
   sought, stop. Do not sort opaque records to invent larger runs. Depth
   ties, stencil, alpha and intervening callbacks can change the result.
3. **Prove an unchanged-state run.** Start with 2000/2000, then qualify
   cutouts and the other two bindings separately. Admit only warm ordinary
   indexed one-array strips in the main world pass. Match effective shaders,
   resource identity and ranges, declaration, topology, textures and
   samplers, constants above, transforms outside the shader, targets,
   viewport, scissor, depth, stencil, color masks, culling and alpha state.
   Stop at a fence, pass change, fade, skin, controller, blended material,
   decal, query, resource update, secondary view, unknown callback or
   unsupported device. No speculative execution of the next object's
   callbacks. Prove the per-object setup writes, reads and error paths
   before eliding any of them. If eligibility requires doing all setup
   twice or deferring a draw across an observable callback, reject it.
4. **Build one optional native path only after those proofs.** Keep
   selection, constant extraction, device resources and the native bridge
   together under a dedicated performance module. Core startup owns
   guarded installation, the render owner creates bounded instance
   storage and prevalidated shader variants outside drawing. Use the
   [startup safety contract](nvse_startup_phase_safety.md), independent configuration and live
   feature evidence. Leave unsupported providers untouched. Never modify
   driver dispatch, the helper, another mod or the other graphics systems.
   No worker, persistent scene pointers or speculative future-frame data.
   Resolve incoming edges, x86 stack and register state, queue ownership,
   reset and loss callbacks before selecting a patch span. The addresses
   here identify the research boundary only.
5. **Commit effects once.** Preflight the entire run before changing
   queue or device state. Preserve globals, dirty words, per-record
   preparation effects, final native state and retirement in original
   order. Restore every touched resource on exit. Before submission, a
   failed preparation may use the original path only after complete
   rollback. Never replay a possibly submitted draw. Require proven
   failure semantics and loss/reset lifetime before enabling the path.
6. **Test the complete cost.** Compare unchanged versus optimized color,
   depth, stencil, successive draw state, record order, links, counts,
   resource ownership and reset behavior. Include the three Fairfax model
   examples above, all represented alpha thresholds, same mesh with
   different lights, clipping, depth ties, singletons, alternating states
   and unsupported providers. Require exact results. Charge validation,
   uploads, state restoration and GPU work to the candidate. Discard it
   if the full interval does not improve beyond run variation or the
   common fallback regresses. Run focused and affected release suites,
   architecture review and the supported i686 release build for code
   changes. Only the owner can validate fixed slow and fast views and
   cell crossings with identical settings, median and p99 frame times,
   visual parity and mod compatibility. No such runtime result is available.

### Other structural candidates

**Light membership is the second candidate for moving-light workloads.**
At 0x00B5D347 the scene opens a light refresh. The call at 0x00B9FC94
prepends a marker via 0x00C1B4A0 and saves that head at light +0x138.
0x00BA0110 can recurse through 0x00B9F6A0 to 0x00B9F480. Its search
at 0x00B9F520 starts at the marker when present. A hit moves the node
before the marker at 0x00B9F58B. New entries go to the head. End calls
at 0x00B5D812 and 0x00B5D913 reach 0x00BA02B0, which consumes the
remaining suffix and clears +0x138.

For K distinct old members, each requested once with no other mutation,
the same order costs 2K comparisons including the marker. Reverse order
costs K(K+3)/2. M new misses against K untouched old entries cost M(K+1).
The [light membership index](#fenced-light-membership-index) targets
repeated searches for both existing and new members. The engine retains responsibility
for relinking, insertion, property state and retirement.
The [movement and dirtying rules](#property-dirtying-does-not-mean-membership-changed)
prevent treating this as a universal recurring cost.

**Other exclusions from this pass**

- The radius check at 0x00B9DAE0 calls virtual +8 and rounds light minus
  bound before adding the scene offset. The scorer at 0x00B9DBE0 adds
  the offset before subtracting the bound. The results are not generally
  interchangeable. A grid also needs current bounds, source order and
  complete change notifications. NVForever has ECS change tracking.
  Vanilla has no proven equivalent covering all writers here.
- The [actor scans](#npc-work-with-different-scaling) have different
  workloads. Avoidance calls virtual +0x1F4 at 0x009E57D4 before its
  XY test. A timer-only grid changes the position-read contract.
  Perception updates and removals can invalidate retained entries.
- The suspected volume-query spin at 0x00B636F0 is gated. The direct
  caller at 0x00493AC8 pushes false at 0x00493ABA, bypassing that branch.
  This evidence cannot attribute a general GPU wait to animation.
- Deferred streaming changes arrival times and cannot address a fixed
  warm view by itself. No distance reduction, missing lights, changed
  simulation cadence or hidden geometry counts as an equivalent result.

**Decision.** The static evidence justifies testing the ordinary submission
interval first. The clone and register questions have concrete answers.
Live adjacency, state equivalence, resource lifetime and the frame-time
share are open. Draw submission remains unchanged.

### Fenced light membership index

The [core module](../psycho-engine-fixes/src/mods/perf/object_lighting/membership.rs)
owns `[performance].light_membership_index`. It defaults on independently of
MT rendering. False bypasses the entire installer on restart. The owner
approved the playtest with both indexes active. The
[native traces and measurements](../analysis/radare2/output/perf/fnv_light_index_20261221.txt)
use the [supported executable](#executable-identity-and-evidence-interpretation).
The [initial experiment](../analysis/radare2/output/perf/fnv_fenced_membership_20261221.txt)
read the entire suffix. The fenced path now learns only the prefix visited
by a long search.

In the modded interior recording, 85 of 2,921 main-thread CPU samples in
the 4-10 second interval landed on the membership bridge's comparison
loop. Both the fallback walk and the final check of a selected member use
that loop. The samples give neither the lengths nor the share of each case.
The [lookup disassembly](../analysis/radare2/output/perf/fnv_light_lookup_20261224.txt)
shows two distinct paths in ShadowSceneLight::AddGeometry. Calls from
0x00B5B33D, 0x00B5B39D, 0x00B5B3E3 and 0x00B5B46E can visit different
lights for one object. A property's marker does not establish a light
marker. Only light +0x138 decides whether a hit must move a list node.

#### Ownership and validity

The pre-CRT installer verifies the native windows, receiver setup,
move-before body and nonempty prepend. It installs seven patches in
one transaction with the search last. Ready verifies the installed
windows and unchanged contract again. Only then does it reserve one
process-lifetime buffer and publish the owner thread. The fence table holds 1 MiB of entries.
The [unfenced index](../psycho-engine-fixes/src/mods/perf/object_lighting/membership/unfenced.rs)
shares a separate 512 KiB key arena among up to 128 lights, with 3 KiB of
descriptors. Failed checks or allocation leave both indexes inactive.
There is no worker, TLS or per-visit allocation.

| Intervention | Contract |
|---|---|
| 0x00B9FC99 | After 0x00C1B4A0, ESI is the list at light +0xE0, EDI the light. Replay the head load and +0x138 publication. Tag the aligned marker as fresh even on address reuse. Arm only for 33..65,536 old members, excluding the inserted marker. |
| 0x00B9F50D..0x00B9F52E | In thiscall 0x00B9F480, EBX is the light, EDI the marker, ESI the geometry. Compare the marker and first remaining member inline. After the table is built, route even ordered hits through the cursor. An unfenced search starts at +0xE0. Hits resume at 0x00B9F57F. Only fenced hits consume EDX. Misses resume at 0x00B9F52F. Both paths overwrite EAX and ECX. No FP operand survives the preceding RTTI call. |
| 0x00BA02B4 and 0x00B9E771 | Revoke before stale-suffix cleanup or the alternate detach walk. Replay the marker load into ESI from EDI or ECX respectively. World unload also revokes admission. |
| 0x00BA0208 and 0x00BA0249 | Bracket both 0x00BA01A0 unlink routes. Preserve ECX pointing to light +0xE0, hidden result and position/key arguments, RET 8 and the original return value from 0x00B9EFA0 or 0x00B9FCC0. |
| 0x00B9EF7E | Bracket 0x00E74D40 on the geometry list during bulk removal, including the destructor path via 0x00B9F0F9. The following root-list clear is independent. |

The removal bridges revoke admission before and after native calls and
count outstanding writers, including recursive releases. The original
interior removal returns its node to the shared pool at 0x00E6E87E
**before** decrementing the list count at 0x00B9F067. Count equality alone
cannot establish node lifetime. A new fence supersedes the preceding one.
A fenced lookup requires an armed marker. Only the Ready thread can borrow
the buffer, and only outside retirement. It clears the published pointer
before borrowing and restores it before native code resumes.
There are no callbacks in between. Writers invalidate admission without
touching scratch. Workers and nested requests can fall back without waiting.
The patch does not serialize the game's own accesses to a list.

An ordered hit avoids table setup. The first search past eight old members
indexes skipped links by geometry in traversal order. An equal key consumes
the first unconsumed entry. A tombstone preserves the probe chain for later
duplicates. When the prefix has no match, continue down the original
suffix through the first match and record the newly skipped links. The
unseen budget decreases for every visited link, including hits. At most
half of the active power-of-two table can be occupied. Only that table
range is cleared. The engine compares the selected payload and moves
the node through 0x00B702E0, which stores that node at marker +4.
Taking the head also advances the expected first member. Otherwise
alternating distant and head visits would cancel reuse after two hits.

A null next link proves a miss after the indexed prefix has been checked.
The count is an upper bound because inline hits may already have moved
before the marker. Exhausting the budget with a non-null next link abandons
the index. An exact miss keeps the completed table. Property bit 12 can
suppress insertion at 0x00B9F541. Otherwise the original code updates the
property and calls 0x00C1B4A0. A single prepend leaves the suffix intact.
The index checks that the count grew by one, the new head links to the old
head, the first remaining member stayed in place and the marker has the
expected predecessor. Only a marker that
was head gains the new head as its predecessor. Other unexpected changes
cancel the cursor. Native code owns all property updates and list edits.

Without a marker, 0x00B9F581 skips the use of EDX and goes directly to the
property update at 0x00B9F590. Only a yes/no answer is needed. The first
search beyond eight links runs linearly. A second such search on a list
of 33..65,536 members can build a set, checking backlinks, count, tail
and null termination. This can cost a full walk even for a near hit.
Subsequent lookups check light, head, tail and count. A verified single
prepend adds the live head key up to 75 percent load. Other changes
require a fresh walk. A full directory or arena falls back to native
search. Stored identities are never dereferenced or returned as links.
WorldFrame, world unload, fence changes and writer bridges invalidate
all sets. The next eligible search clears descriptors before use. This
also covers immediate reuse where all three header words are identical.

This contract covers the inspected native writer routes. It depends on the
same live, stable links required by the engine during an individual search
and relink. The index cannot make an already concurrent native unlink safe
or detect an external writer that edits an interior link directly without
using these routes. The checks at Ready do not prevent later code mutation.
Actual mod compatibility, frequency of long searches and frame-time share
remain unknown.

#### Offline results and live acceptance

The [release fixture](../psycho-engine-fixes/src/mods/perf/object_lighting/light_membership_tests.rs)
runs 0x00B9F6A0 as thiscall on a private relocated image. The native fence
insertion, selection, movement, duplicate keys, suppressed misses, removal
by position and identity, immediate node reuse, allocation from the native
pool, bulk clear, detach and an off-owner traversal are exercised. An
intervening native move changes only the expected predecessor among the
admission checks. The next request must still miss. The fixture checks
node identity, both link directions, count, head, tail, marker, property
dirty byte and cache key. Bound flag 0x800 isolates this traversal from
radius calculations.

The mixed visits compare every link, the light and property records,
geometry reference counts and the pool head against the unmodified image.
Both removal routes also exercise replacing the head with different
geometry at its original address before requesting the removed geometry.

The [paired measurements](../analysis/radare2/output/perf/fnv_light_lookup_20261224.txt)
below give median microseconds per root visit. Each mixed case uses 21
alternating pairs. The last two use 51. Setup, patch installation, fence
insertion and cleanup are outside the timed interval. Growth cases start
half full. Suppressed requests leave property bit 12 set. The previous
index ran separately on the same workload. Dashes indicate cases with
only the native comparison.

| Children | Lookup pattern | Native | Previous index | Updated index |
|---:|---|---:|---:|---:|
| 64 | Fenced growth, below threshold | 2.6 | 2.9 | 2.8 |
| 256 | Unfenced growth | 48.6 | 48.9 | 11.9 |
| 2,048 | Unfenced reverse | 2,187.3 | 2,187.2 | 74.8 |
| 2,048 | Unfenced growth | 2,748.1 | 2,742.7 | 90.6 |
| 2,048 | Fenced growth | 1,138.9 | 1,139.6 | 68.7 |
| 2,048 | Fenced, suppressed misses | 1,117.9 | 1,120.1 | 47.2 |
| 2,048 | Fenced, new members first | 1,672.6 | - | 68.9 |
| 2,048 | Fenced, eight ordered hits then new members | 1,655.3 | - | 69.2 |
| 2,048 | Fenced, ordered | 33.8 | 34.4 | 32.8 |
| 2,048 | Fenced, reverse | 2,201.3 | 57.1 | 54.1 |

For historical comparison, the original fenced-only experiment measured
the following root visits in microseconds over 51 alternating pairs.

| Members | Order | Original | Release index |
|---:|---|---:|---:|
| 32 | Reverse, below threshold | 1.1 | 1.2 |
| 128 | Reverse | 11.2 | 3.6 |
| 512 | Reverse | 143.8 | 13.3 |
| 1,024 | Ordered | 17.0 | 16.5 |
| 1,024 | One adjacent swap | 17.0 | 16.5 |
| 1,024 | Halves exchanged | 284.7 | 25.5 |
| 1,024 | Reverse | 555.4 | 26.0 |
| 1,025 | Reverse | 556.4 | 26.4 |
| 2,048 | Ordered | 34.2 | 32.9 |
| 2,048 | Reverse | 2,169.5 | 53.1 |
| 2,048 | Interleaved | 1,101.7 | 52.1 |
| 2,048 | Alternating | 1,110.4 | 53.8 |

The [expanded native measurements](../analysis/radare2/output/perf/fnv_light_index_20261221.txt)
include the previous 1,024-member cutoff and the same orders after extending
the cursor. These controlled orders establish no FPS gain in an actual location.
The owner's Fairfax Ruins report was persistent at rest and sensitive to
camera direction. Light reassignment need not run for every view. The
[exterior static path](fnv_runtime_occlusion_plane_implementation_plan.md#21-single-thread-exterior-static-visibility)
runs during main scene accumulation independently of light assignment.
To isolate lighting in a future comparison, cold-start with the usual mod list,
confirm `[LIGHT_MEMBERSHIP] Fenced and unfenced geometry indexes enabled` after engine
ready, then compare the same save and camera path with the setting false
and true across restarts. Keep MT rendering and other settings fixed.
Include the stationary interior angle, moving lights, a cell transition and reload.
Check for missing, stale or flickering lights and compare median and p99
frame times. Report any crash or visual change with the matching log.
Restart with the setting false to bypass the seven patches.

## OnHitWith action index

In the Fairfax Ruins recording, 2,487 of 9,816 main-thread user CPU samples
landed inside the action lookup with returns through 0x005CA1E6, 0x005CA7BA,
0x005E16DF and 0x005E101F. All also passed through 0x0054C7DB and 0x004555C1
on the exterior cell script path. The faster location had no such samples.
The first uninterrupted nine seconds of each give 1,119/4,419 and 0/4,363.
These are CPU samples. The locations differed and the stacks carry no live
FormIDs. The comparison cannot isolate a camera-angle effect.

Physical records give a candidate workload. Nineteen TrapGasFire01 references
in FairfaxRuinsExterior02 use TrapGasSCRIPT (FalloutNV.esm 075333). Its
OnHitWith block refers to ExplodesGasTrapsOnHit (07627F). The last inspected
override has 215 distinct WEAP entries. Runtime resolution, script state and
the number of loaded traps remain unconfirmed. Nothing in the patch depends
on a particular location, plugin, form ID, renderer or save.

With the entry hook enabled, matched 13-second intervals starting at second 6
still showed 1,662 of 6,389 main-thread samples in that lookup, against
1,624 of 6,383 before. The same recording contains 29 samples inside
Psycho's index construction and probe code on the exterior script path.
Both paths executed. Neither the exact runtime list length nor the reason
for each native check is present in the samples.

### Engine contract

The [x86 disassembly and accessor evidence](../analysis/radare2/output/perf/fnv_profile_script_path_20261222.txt)
use FalloutNV.exe 1.4.0.525, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
After successful extraction and type 0x55 dispatch, Script::OnHitWithFunction
(0x005CA6E0) gets the list normally. The sole patch is the loop's GetItem
call at 0x005CA767. It calls the captured thiscall target 0x006815C0 with
ECX = current node, no stack arguments and EAX = address of its payload
at offset zero. It requires the original frame, return PC 0x005CA76C and
the same node in EBP-0x0C. The verified caller loads this local at 0x005CA764
and again at 0x005CA771. On success the bridge advances both EAX and the
private cursor to the same retained link. The engine loads the form from
EAX and calls GetNext on the cursor. EBP+0x10 holds the reference, +0x1C
the script locals and +0x20 the result pointer. No list node is written.
The single-form branch is untouched.

The original loop takes each form's virtual predicate at +0xE4 and calls
CheckFlag (0x005CA1C0) with mask 0x100. The slot must still point to 0x008D0360.
The caller consumes AL at 0x005CA793. Both the stock 13-byte function
and the complete three-byte x86 function `B0 01 C3` return AL = 1 with no
stack arguments or observable side effects. The latter returns before
any trailing bytes can execute. A leading B0 or even B0 01 alone cannot
qualify. The first Fairfax rejection logged only B0. The subsequent Ready
pass admitted the predicate and rejected GetItem. CheckActionFlag
(0x005A8EF0) calls GetActionObject
(0x005A90B0) with the fallback argument false. Both lists have payload at
+0 and next at +4. Locals +8 points to the action list. The first matching
record's form at +0 and flags at +4 determine the result. A missing form
can register a new zero-flag record through 0x005A8F17 and the head insertion
at 0x005AE3D0. Even a negative check can therefore change future behavior.

The [core implementation](../psycho-engine-fixes/src/mods/perf/gameplay/on_hit/mod.rs)
indexes the first occurrence of each non-null form encountered while advancing
one action cursor. It skips only present entries with bit 0x100 clear. The
first hit, miss, unexpected predicate, capacity limit or final real form
resumes the original loop at that exact link. Every skipped check would
write zero to the command result and continue. The retained check writes
the result before reading any previous value. Native code still handles
registration, early exit, x87 result stores, null-form checks and sentinels.
The entry hook could never resume after a single native check. The loop
hook re-enters on each remaining item that the native code reaches.

```text
Before   GetList -> one indexed run -> native remainder -> return
Now      GetList -> GetItem -> indexed run -> retained native check
                       ^                             |
                       +------- next item if clear --+
```

Each run has 512 bucket heads on the stack. Collisions chain through
one-based 16-bit indices in a reusable vector. One run skips at most 512
forms and visits up to 65,535 action links. The first occurrence of a form
wins even when later duplicates carry different flags. A run advances
once per action link plus the bucket comparisons. Long collision chains,
many registering misses and lists spanning multiple runs cost additional
work. A cold miss can search twice, once for eligibility and once natively.

Pre-CRT preparation checks the caller, flag functions, predicate and list
operations. Ready records the engine thread and reports each rejected range
without writing code. Every command and dashboard query checks the current
bytes. A temporary mismatch at Ready keeps native searches in use until the
verified code returns. The owner thread alone cannot authorize a skip.

The [startup rejection and disassembly](../analysis/radare2/output/perf/fnv_profile_script_path_20261222.txt)
locate the first GetItem difference at 0x006815C3. The alternative matched
`8B C1 C3` through its return at 0x006815C2. The following NOP replaced
an unreachable 0x51. The shorter alternatives cover the complete
predicate (3 bytes), lookup (59, including both exits), IsEmpty (9),
GetItem (3) and GetNext (4). Only bytes after all exits are excluded.
Stock forms still require their full signatures. There is no dynamic
search for a return opcode or acceptance of arbitrary jump targets.
The shorter lookup compares at 0x005A90C8 and tests the next link at
0x005A90D4, consistent with the sampled offsets. This does not identify the
live implementation. The bridge leaves shared functions, plugins and
engine lists unchanged. Unsupported code keeps the native search.

With `[Inlines] bMisc = 0`, the [Ready rejection and static comparison](../analysis/radare2/output/perf/on_hit_get_item_20261226.txt)
show a different first byte at GetItem itself. The log records only
`89`. The installed code includes a four-byte write of `89 C8 C3 90`
at that address. Both `89 C8 C3` and `8B C1 C3` copy ECX to EAX and
return without changing flags, touching the list or consuming arguments.
The last NOP is unreachable. The live writer order is unknown. Preparation,
Ready, the dashboard and the loop compare whole bodies from the same fixed
set. Only GetItem admits this second short encoding. No option, module
identity or provider order enters the decision. The lighting checks keep
their existing exact alternatives, including their native tails.

The main thread borrows both lists only inside one read-only run.
A nonblocking try-lock guards scratch capacity. Unavailable storage,
allocation failure or exhaustion keeps the unresolved check native.
The vector grows fallibly via the Rust system allocator and clears before
the next native call. Entries hold a comparison key, a bucket link and a
flag, never a dereferenceable cached action or node. No engine allocation,
callback, TLS or frame cache is involved.

ScriptRunManager increments 0x011CAEDC at 0x005E25C1 and
decrements it at 0x005E2714. The sampled return 0x005E265B is on its
first-level path. Require count one before and after, and an unchanged
action head. These checks reject observed nesting and overlap. They cannot
protect against unsynchronized external list or code mutation. The same
native lifetime requirement applies throughout the command. No index
survives a return, load, cell transition or script reentry.

### Qualification and acceptance

The [offline test](../psycho-engine-fixes/src/mods/perf/gameplay/on_hit/tests.rs)
runs the relocated native loop from 0x005CA73E through its actual return.
The table reports median nanoseconds per evaluation over 31 batches of 32.
Inputs use distinct weapons with populated actions in reverse order and
all hit bits clear. The 513-entry case crosses the former capacity limit.

| Accessors | Original | With bridge and checks | Searches skipped |
|---|---:|---:|---:|
| Stock, 215 | 141,084 | 1,418 | 214 |
| Shorter operations and three-byte predicate, 215 | 32,331 | 2,015 | 214 |
| Stock, 513 | 832,037 | 3,428 | 512 |

The unchanged bridge skipped zero searches on the 513-entry clear list
and on a late hit. It skipped nine on the mixed 32-entry list. The new
bridge skips 512, 511 and 30 respectively. The loop also checks hits on
both sides of a batch boundary and native fallback with busy scratch.

This isolates the native branch. It cannot establish FPS or the mix of live
inputs. The offline loop reproduced the startup rejections. It exercises
all 48 combinations of stock and shortened bodies with NOP padding for
both a clear list and a hit. Preparation and live checks reject a single-bit
change at every byte position in the eleven bodies. An unsupported but callable
GetItem at Ready uses native searches and recovers after restoration without
a second event. Both a false return and a sequence that changes AL after
loading one leave the engine in charge of the null action. The test also
exercises duplicate and changing flags, hit positions, sentinels,
other predicates, size limits, thread and depth rejection, changed code and
restoration. For a missing record it checks the exact resume link. The actual
allocating registration path remains a gameplay check.

The default-on `performance.on_hit_with_index` switch applies at restart.
The owner approved the Fairfax Ruins playtest. In matched 13-second
intervals starting six seconds into each capture, native OnHitWith lookups
fell from 1,662 of 6,389 main-thread samples (26.01%) with the entry hook
to 4 of 6,349 (0.063%) with the loop hook. The enclosing exterior script
path fell from 1,804 to 132 samples, including 102 in the core in the
second capture. These are CPU sample shares. Frame times were not recorded.
See the [capture evidence](../analysis/radare2/output/perf/fnv_fairfax_cpu_20261222.txt).

For regression checks, cold-start with the representative mod list and
`[Inlines] bMisc = 0`. Check for
`[ON_HIT_WITH] Form-list action index enabled` after engine ready
and confirm the dashboard count advances in Fairfax. Compare median and p99
frame times at the same save, view and settings across off/on restarts.
Check the first hit after loading, matching and nonmatching weapons, gas
ignition, cell exit and return, save and reload. Restore the same pre-hit save
for comparisons. Set the switch false and restart to omit the hook.

## Pending path requests

In the 2026-12-27 23:58:41 UTC capture, 2,382 of 3,931 main-thread CPU
samples included the return from `PathManagerImpl::Update` at `0x6EBC61`.
The request iterator return at `0x6EAF3F` occurred in 2,096 samples, including
1,939 in the bucket search at `0x6662A0`. The raycast routine at `0x6EA350`
accounted for another 233. The iterator was expensive in all eight seconds
with main-thread samples. These are inclusive counts. They do not measure
frame time, the number of actors or the length of any bucket.

The profiled core (`59fcfed2`) differs from v2.1.6 (`877e322a`) in the
[reference insertion branch](parallel_io_engine_contract.md#exterior-cell-loading).
It preserves the checked cell across native calls. The worker scheduling,
path request map and tasklet dispatch are unchanged. No captured stack
entered the changed branch. Earlier captures had at most three main-thread
samples in the update, but the workloads were different. The origin of the
requests and any indirect effect of previous streaming remain unknown.

### Native contract

[Recorded instructions and cross-references](../analysis/radare2/output/perf/path_request_search_20261228.txt)
are for FalloutNV.exe 1.4.0.525, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.

- The path manager constructs its request map at `+0x1480` via `0x6EAAE0`.
  The constructor at `0x6EC660` installs table `0x106D72C`, 37 buckets at
  map `+8` and the bucket array at `+0xC`. Keys hash by unsigned pointer
  remainder. The table's `+0x34` and `+0x38` methods compare unsigned
  greater-or-equal and equality respectively.
- Submission at `0x6EAD35` uses slot `+0x10`. Insert and remove at
  `0x449580` and `0x4495D0`, clear at `0x44C480` and iteration at
  `0x44C640` use the map's reentrant lock at `+0x20`. Update holds the
  manager lock at `+0xC38` and calls the iterator at `0x6EAF3A`. The map
  lock is released between iterator calls. Reusing an unprotected node
  across those calls would require a separate lifetime guarantee.
- The iterator selects the thread interface at `0x449F80`. It runs
  `0x44EA60` for the first entry and `0x44EB80` for subsequent entries.
  The latter calls `0x6662A0` at `0x44EBA7` with ECX pointing to the
  interface, bucket index and previous key on the stack, AL result and
  `ret 8`. Each continuation searches from the bucket head. A stable
  bucket of n requests incurs n(n+1)/2 node inspections in the searches.
  Exact matches select the successor. A removed key selects the first
  greater key. End of chain returns no entry.
- The interface contains the map, three hazard slot pointers for next,
  current and previous nodes, then the incoming link address, current
  and next words at `+0x10/14/18`. Nodes contain key, value and tagged
  next link. Bit zero marks logical removal. Native code owns unlink
  (`0x66649F`), retirement (`0x666510`) and hazard cleanup (`0x529000`).

### Optimization and acceptance

The [search implementation](../psycho-engine-fixes/src/mods/perf/gameplay/pathing/mod.rs)
redirects only `0x44EBA7` at the pre-CRT barrier. The default-on
`performance.pathing_search` switch takes effect at restart. After Ready,
each call checks the table, comparison slots, installed call window and
complete bypassed bodies. Other maps and mismatches use the original
target. The specialized walk inlines pointer access and comparisons,
publishes the same aligned hazard words and rechecks links before use.
Marked or changing chains restart in native code. There is no persistent
cursor, new lock or per-request allocation. The search retains quadratic
worst-case work. Update still checks readiness, computes raycasts, breaks
when the cumulative count exceeds ten and dispatches completed work.

The Ready rejection in the user's log did not identify which bytes had
changed. The earlier profile includes 43 samples inside the word getter
on this path, 36 at `0x559458`. That offset lies inside an instruction
in the original getter and at the return in the nine-byte guarded form.
The [recorded static implementations](../analysis/radare2/output/perf/path_request_search_20261228.txt)
show that this form checks ECX for null before reading the word. The
search supplies a valid link or local word address even when its contents
are zero. Both implementations therefore perform the same read here.
Installing the guarded form after preparation reproduced the rejection
offline. The exact runtime writer and any other changes remain unknown.

The same admission check at preparation, Ready, dashboard query and each
search accepts the complete guarded getter and six independently verified
short operations. They compute the bucket address, mask or test the link
tag, set the tag on an existing or incoming word and compare keys. The
caller ignores the setters' EAX and consumes only AL for flag and equality
results. All exits and argument pops are checked. Unrecognized changes
retain native execution and Ready reports failing addresses. No live code
is copied into the accepted set.

The [offline release test](../psycho-engine-fixes/src/mods/perf/gameplay/pathing/tests.rs)
alternates the original and redirected calls in the same mapped retail
iterator. It checks returned keys and values, exhaustion, removed keys,
native retirement, cleared hazards and rejection and recovery on a
changed final byte. Times below are median nanoseconds per scan across
21 paired runs with one deliberately colliding bucket. Each pair is
native / optimized. Checking the signatures costs extra on singletons.

| Requests | Stock | Guarded getter | Guarded getter and short helpers |
| ---: | ---: | ---: | ---: |
| 1 | 136 / 180 | 137 / 162 | 91 / 126 |
| 8 | 2,471 / 1,445 | 2,910 / 1,476 | 1,213 / 1,014 |
| 64 | 100,560 / 14,780 | 146,960 / 15,140 | 54,060 / 11,020 |
| 256 | 1,446,800 / 98,000 | 2,111,600 / 99,300 | 825,900 / 82,900 |

The owner approved the 2026-12-28 playtest with path request search active.
For a controlled timing comparison, repeat the same save, settings and route
with the switch off and on, restarting each time and keeping the reference
fix enabled. Verify normal AI navigation, pause/resume, save reload and
exterior travel. Compare frame times and the same inclusive update stack,
including time in the redirected call. An existing matched v2.1.6 capture
would help separate the reported onset from the cost of the iterator.

## Render pass processing

The 2026-12-24 21:08:26 UTC profile recorded 120 main-thread samples in
`ProcessCommands` and 90 in `BSBatchRenderer::RenderNextRenderPass` out
of 3,986. Together these two functions account for 5.27% of the samples.
The three replaced ranges contained 40, 33 and 73 instruction samples
respectively (146 total, 3.66%). Sampling can attribute a stall to a
later instruction. Neither these shares nor the isolated timings below
measure the effect on frame time.

The [retail disassembly and replacement assembly](../analysis/radare2/output/perf/fnv_render_pass_loops_20261224.txt)
cover FalloutNV.exe 1.4.0.525, x86, base 00400000. The record includes the
executable SHA-256, cross-references and the exact code for each site.
The comparison sources under `.research/fnv_decomp/src` are
`staging/blk_00b60000_o2.cpp` (RSCommandList and ProcessCommands) and
`bsshader/bsbatchrenderer.cpp` (RenderNextRenderPass and
RenderPassImmediately). The executable determines register use, calling
conventions and branch boundaries. All end addresses below are exclusive.

### Per-object setup

B5761B takes the address of the cdecl command processor B64020. B64480 and
B644A1 jump to it. The native code still performs the shadow and extra
command checks. The first replacement, B640A8 through B64136, resolves
EDI from the TLS vector. If the group count at ESI+18C is one, select
slot zero without reading the thread index at +2BC. Otherwise use the
unsigned index directly when below the count. One unsigned subtraction
with CMOVB keeps the original on borrow and gives the remainder through
the second group cycle. Larger indices still divide the original index,
including the zero-divisor fault case. Group
selection reads the pointer array at ESI+174. The group
is active when its signed +34 field is positive and its +38 byte is nonzero.
The packet at [ESP+28] retains this state in bit 9 at +20. A transition
clears the packet's +38 field and the optional +3C target's +10 field.
The join restores EBP to the packet and EBX to zero.

The original virtual call through slot +A0 at B6415F returns a borrowed
command list in EAX. B64161 through B641B0 starts the non-null list count
load (+10) while checking the separate packet flag at +24. Bit 6 follows
the byte at ESI+85. A change clears packet +38. An unchanged bit avoids a
redundant read-modify-write. Null and empty lists still update the flag
before exiting at B643EF. EDX and [ESP+10] hold the list. ECX and [ESP+1C]
start at zero for the first item. B641B0 still loads the item array at +4
and checks the pass ID and type at +4 and +6. The B6431D back edge still
observes the live list after each dispatch.

### Batch consumption

B63990 calls the thiscall B9A120 with the renderer in ECX. The native
lookup and five bucket-specific state paths remain intact. The
[inline loops](../psycho-engine-fixes/src/mods/perf/render_passes/loops.asm)
keep the kind split at B9A287. B9A28D reads the key pointer before the
pushes. Direct stack and key operands form the five cdecl arguments in
six instructions instead of nine. The
[submission test](../psycho-engine-fixes/src/mods/perf/render_passes/tests.rs)
observes all five words immediately before the B994F0 call at B9A2A1.
B9A2A6 through B9A339 balances the five
arguments and reloads the bucket from [EBP] and the group array from
[EDI+8] after the call. ESI is the group offset (104 bytes per group).
Each 20-byte queue has head, tail, spare and count at +4, +8, +C and +10.
Each 12-byte node has next, previous and pass at +0, +4 and +8.

Within the native owner's uninterrupted dequeue, EDX holds the head, EBX
the successor and EAX the old spare. This avoids spilling the successor
and recomputing the same queue. Write the successor into the head slot
before fixing spare links. Only a tail match takes the separate tail
clear. The group count at +64 decreases even if
the post-call head is null. A popped head moves to the spare chain, fixing
the tail, both affected back links and queue count. A non-null successor
supplies its pass pointer before the previous link is cleared. The native
kind check at B9A280, next-kind output at B9A339 and EBX restore at B9A347
remain. No pointer is retained across a draw or outside the native iteration.
As in the original code, the owner must have exclusive mutation of the
queue during the splice.

The 22:56:44 UTC interior capture recorded 130 of 4,001 main-thread samples
in the dequeue, including 42 on geometry prefetch instructions. Instruction
sampling cannot distinguish the hints from a preceding dependent load.
The revised loop removes both hints and the speculative geometry pointer
read. The renderer decides whether it needs geometry after checking the
pass kind and ID. Different scenes prevent a causal comparison of captures.

### Shader constants and lighting

In the same interior capture, 54 samples landed inside the two constant
scan windows and 67 inside the three light windows. The five windows
cover 3.02% of main-thread samples. The decompilation sources are
`gamebryo2.2/corelibs/niconsolerenderer/nid3dshaderconstantmap.cpp`,
`bsshader/shadowlightshader.cpp` and `bsshader/bsshaderlightingproperty.cpp`.
The paired disassembly above includes the original code and replacement
NASM source. No new calls, worker, per-frame storage or persistent pointers
are required.

**Constant maps.** E826D0 is a thiscall with eleven stack arguments
(RET 2C). ESI holds the current map. E82700 through E82734 scans the
defined entries at +20 with the original saved +26 count. E82790 through
E827DA scans regular entries at +10 with the saved +16 count. Keep the
array address in a volatile register across skips without calls. Both
loops still read live pointers, enabled bytes (+08), register (+1C),
optional name (+24) and high flag nibble (+14). Only tag 2 belongs to the
defined loop. Its native dispatch receives the next index at [ESP+44].
Regular dispatch receives the next index at [ESP+10], the register at
[ESP+44] and the masked tag in ECX. Both keep EAX as the active entry.
The map owner must keep each array stable while scanning between calls.
Callbacks re-enter through the original loop edges and reload the array.
Device uploads, all virtual calls, the failure flag and program publication
remain native. A global cache would need to track mutable entries and
setter side effects.

**Lighting.** The B713AF and B78B60 callers enter cdecl B70820, named
`UpdateWaterTint` in the comparison source. B78A90 uses it for each pass
light. The current pass, shader property and output tables belong to
the native renderer. EBP holds the slot, EDI the light wrapper, ESI the
underlying light, BL the point flag. Keep the original slot guard, ambient
branch, specular callback, coordinate transforms and final light-kind
publication. No values cross a draw boundary.

- B70A82 through B70AE0 packs XYZ from +8C and one directly into four
  outgoing floats. The native slot push and call to 4E20C0 remain.
- B70BCF through B70C85 removes integer copies between x87 multiplies.
  ST0 and ST1 enter with the dimmer and scale. Keep operand order and
  round each RGB lane to binary32 after the dimmer, scale and wrapper
  fade. The scale remains on top for the native comparison.
- B70D10 through B70DBF publishes RGBA to 011FA0D0 + 16 * slot after
  any callbacks. A point light also publishes radius, zero, zero and
  one at 011FA1F0 + 16 * slot. The original light record stays borrowed
  only for the duration of this invocation.

### Qualification and fallback

`performance.render_passes` and `performance.shader_setup` default on
independently of MT rendering. The former controls the four command and
batch changes, the latter the five constant and lighting changes. At the
pre-CRT barrier each site must match its full original or replacement
bytes. A conflict leaves that site untouched. The core log identifies
skipped sites. Each dashboard probe checks all replacements for its own
switch. Disable either setting and restart to omit its group.

The release tests in `mods::perf::render_passes` execute retail code in an
isolated mapping. They compare packet state, dirty targets, first-pass
selection, queue contents, spare links, counts and next-kind output.
Shader cases compare the first selected entry and dispatch inputs, and
run unknown tags through the native error path. Light cases compare
the tables bit for bit for all subsets of the light changes, including
directional and point inputs, exceptional float values and slot limits.

| Isolated release median over 21 rounds | Retail | Patched |
|---|---:|---:|
| Single command, inactive / active (ns) | 4.09 / 4.34 | 3.57 / 3.61 |
| Drain a 4,096-node batch (ns/node) | 4.95 | 3.58 |
| Regular / defined disabled constants (ns/entry) | 0.90 / 0.90 | 0.48 / 0.49 |
| Regular / defined mixed skips (ns/entry) | 1.15 / 1.13 | 0.88 / 0.90 |
| Point light setup (ns/light) | 29.96 | 20.69 |

The earlier prefetch path took 3.95 ns/node in a separate run of the
same benchmark. The batch uses an unmatched ID to return before device
work. The 64-entry maps are disabled or alternate disabled and wrong-tag
entries. Timings exclude actual draws, active constant uploads and
scene-dependent memory pressure. They cannot predict FPS.

The owner approved the earlier three-site render group. To check the
expanded group, cold-start and check both log messages
(`[RENDER_PASSES] 4/4`, `[SHADER_SETUP] 5/5`) before
`[LIFECYCLE] Game engine ready`. Compare median and p99 frame times with
the same interior save, camera angle and settings, changing one switch
per restart. Check moving lights, seams, specular changes, transparency,
fences, foliage and actors while turning, then leave and re-enter the cell.

## Scene updates

The [native and replacement instructions](../analysis/radare2/output/perf/fnv_scene_updates_20261228.txt)
use the [verified PE32 image](#executable-identity-and-evidence-interpretation).
The December 28 capture contained 100 direct main-thread samples in
`NiNode::UpdateDownwardPass` out of 3,723. Of those, 37 landed at
0x00A5DDE9 and 39 at 0x00A5DDF3 in the first child loop. This identifies
the sampled instructions. The capture does not measure cache misses,
child counts or invocation frequency.

The [core scene module](../psycho-engine-fixes/src/mods/perf/scene/updates/mod.rs)
installs seven windows with `performance.scene_updates` (default on,
restart required). Room admission remains independent. The pre-CRT
barrier checks every window and its surrounding code, including the
relocated fallback bound operand at 0x00A5DE32 and the math dependencies.
A conflict skips the group. Failure rolls back only writes owned by the
transaction. The dashboard checks the replacements and the same context
again. A later mismatch clears the fully active indication. It does not
uninstall live code. Other writers must respect the patched ranges.
Neither overlaps nor concurrent instruction writes can be made safe by
a signature check.

### Traversal and lifetime

NiNode vtable 0x0109B5AC slot +0xA4 enters 0x00A5DD70 with ECX=this,
an update-data pointer and flags by value, returning with RET 8.
Controllers and virtual +0xB8 run before the changed window. At
0x00A5DD96 the receiver's +0x30 bit 0 propagates to the flags argument.
Bit 19 set and bit 13 clear select the first-bound search. Its original
u16 extent at +0xA6 remains the iteration limit. Each turn reloads the
slot base at +0xA0. If index + 4 fits the current extent, the loop reads
that slot for PREFETCHT0 hints at the child and its +0x68 world transform.
The sum stays 32-bit. Holes require
no target load. No prefetched value participates in a later call.

The native owner must hold valid slot storage during each access, just
as for the original indexed read. No lock or thread identity is inferred.
Callbacks can change slots between visits. The loop passes the original
data and flags to each non-null child's actual +0xA4 target. Both
[loops](../psycho-engine-fixes/src/mods/perf/scene/updates/downward.asm)
call through the vtable in EAX with ECX=child, preserving the two native
return PCs 0x00A5DDFF and 0x00A5DE8F. Bit 19 clear enters the second
window at 0x00A5DE6B. An empty array can then return without propagating
child flags. The other paths still reset or invalidate the bound even
for zero children. After seeding or invalidation, 0x00A5DE65 checks the
existing index against the original extent. The remaining loop reloads
the parent's flags after each callback and checks bits 19 and 13 with
one mask. The x87 radius tests, first-bound copy, merge call PC and
order are unchanged. There is at most one extra bounded slot read per
search iteration. Selective and rigid
traversal code is unchanged.

### Float magnitude and transform products

The 15:45 UTC capture on December 28 had 4,149 main-thread samples.
Of 108 samples in the x87 control-word routine at 0x00ED5ABB, 91 came
through the engine float magnitude adapter. Transform composition, point
rotation and matrix multiplication had 52, 48 and 17 direct samples.
These are sampled instruction costs. They do not count invocations.

The [native instructions and replacement disassembly](../analysis/radare2/output/perf/fnv_scene_math_20261228.txt)
and [NASM source](../psycho-engine-fixes/src/mods/perf/scene/updates/math.asm)
describe three product windows. The core embeds the assembled bytes.
Regenerate them from that directory when editing the assembly. VSTART
fixes every relative displacement at the supported engine address. The
offline PE relocates the sites and their relative targets together.

* `AreVectorsEqual` at 0x0049E2F0 calls 0x0049E390 per component until
  failure. The latter rounds the difference to f32, calls 0x00408840,
  then performs the native x87 epsilon comparison. The patch affects
  every caller of that shared cdecl float adapter, including NiAbs at
  0x00408820. Both adapter entries remain intact. Only the CALL at
  0x0040884A redirects into the core. For finite inputs the bridge checks
  the complete thunk at 0x00408860 and the finite path at 0x00EC6CDE,
  0x00EC6D77 and 0x00ED5ABB on every call. Fixed code stays readable for
  process lifetime. The checks use bounded integer reads and no allocation
  or locks. The native finite path clears the double sign bit and restores
  the control word. FLD of the float argument and FABS produce the same
  magnitude in ST(0). For nonfinite inputs or changed code the bridge
  restores ESP and tail jumps to 0x00408860 with the original argument
  and return PC 0x0040884F. The CRT itself is untouched.
* `NiAVObject::UpdateWorldLoc` at 0x00A68BF0 still tests parent +0x18 and
  bit 9. At 0x00A68C28 the hidden output names the receiver's world
  transform at +0x68. Parent world and local +0x34 remain the inputs.
  Parentless and inherited transforms keep their original copies.
* Products at 0x0062C250 (transform), 0x0043F8D0 (matrix) and 0x004B4500
  (matrix times point) take ECX as the left operand, the output and
  right pointers on the stack, return the output in EAX and use RET 8.
  Matrix results follow the original column order and x87 evaluation.
  The point rotation executes entirely in the original engine. Its
  constructor-preserving rewrite measured slower than the native code.
  All reads finish before publishing even partially overlapping outputs.
* Composition retains the stack result at EBP-0x34. The window at
  0x0062C279 passes its rotation directly to the matrix product. The
  window at 0x0062C2BC passes its translation to point addition. These
  calls retain their original addresses. Callees must fill the supplied
  hidden result and return its pointer. The transform constructor at
  0x00476A80, rotation at 0x004B4500, scale at 0x004A3760, addition at
  0x00439E90 and point constructor at 0x00416870 all run through their
  native entries. This preserves later entry hooks and the original
  f32 spills and reloads, including denormal flags after cancellation.
  MOVUPS and a final dword move copy exactly 36 or 52 bytes without
  alignment assumptions or SIMD arithmetic. Only volatile XMM registers
  are used. The code retains no object pointer or shared scratch space.
  The caller still owns source lifetimes and exclusion of concurrent
  writes, including during collision or bone updates.

### Offline comparison and runtime acceptance

The [offline tests](../psycho-engine-fixes/src/mods/perf/scene/updates/tests.rs)
execute the supported image with real NiNode virtual dispatch. They
compare native and patched node and bound bits at the same addresses,
including holes, inherited transforms, missing and signed-zero bounds,
the first positive radius, merges and the u16 limit. A separate test
checks conflicting code and ownership on rollback.

The [math comparison](../psycho-engine-fixes/src/mods/perf/scene/updates/math_tests.rs)
checks return values, memory including partial aliases, x87 control word,
stack depth and masked exception flags against the unmodified image.
It covers all twelve defined precision and rounding combinations,
signed zero, cancellation, subnormals, infinities and NaNs. In the private
image, probes installed after activation record return addresses before
resuming each original routine. They check all four finite path ranges
independently, transform and point construction, scaling and addition.
Unmasked exception handlers and live compatibility remain untested.

Release medians on a Ryzen 7 5700X use nine alternating rounds per
variant. Each traversal round warms the tree once and times
floor(262144 / child count) full passes. The scattered case permutes
the slot array. The merge case supplies a positive bound for every
child. The math benchmark measures 65,536 three-component comparisons
or 524,288 products per round.

| Workload | Native median (range) | Scene updates median (range) |
|---|---:|---:|
| Vector equality, all components reached | 444.18 ns (443.73-444.99) | 50.29 ns (49.80-56.31) |
| Point rotation, unchanged | 11.73 ns (10.99-11.78) | 11.70 ns (11.00-11.77) |
| Matrix product | 24.10 ns (23.51-24.98) | 13.36 ns (12.68-13.59) |
| Transform product | 96.55 ns (94.38-108.14) | 70.86 ns (69.86-72.39) |
| 32 contiguous children | 3.40 us (3.36-3.56) | 2.36 us (2.35-2.40) |
| 1,024 scattered children | 112.48 us (112.21-115.00) | 75.38 us (75.11-78.03) |
| 1,024 scattered children with merges | 121.22 us (121.03-121.48) | 82.55 us (82.48-82.85) |
| 65,535 contiguous children | 7.15 ms (7.10-7.22) | 4.82 ms (4.81-4.88) |

These compare the complete switch against stock on fixed inputs.
Timing depends on placement and system load. The comparison does not
measure live controller work, attachment changes or frame impact.
The user confirmed playtest acceptance on 2026-12-28. For regression
checks, cold-start on Proton, confirm
`[SCENE_UPDATES]` activation before `[LIFECYCLE] Game engine ready` and
check the F10 Scene updates status with the helper after mods load.
Verify actor motion, weapon attachments, collision, visibility, cell
transitions and reloads. Compare median and p99 frame times on the same
save and camera path, changing only this setting between restarts.

## Actor scans, node visibility and vertex streams

Three independent `[performance]` settings default on and apply at restart.
Each can supersede another implementation of that operation, including
changes to its semantics. Disable just the affected setting to preserve
the previous routing. The IO allocation and publication guard has its
own prerequisites.

| Setting | Engine operation | Log tag |
|---|---|---|
| `low_process_actor_scan` | Low-process actor list and eligibility checks | `[LOW_PROCESS_ACTOR_SCAN]` |
| `node_visibility` | Node traversal, multibound visits and sphere tests | `[NODE_VISIBILITY]` |
| `vertex_stream_validation` | Vertex buffers for all streams before packing | `[VERTEX_STREAM_VALIDATION]` |

The December 29 main-thread recording had 4,242 samples. Matching the
mapped plugin's debug symbols and local source checksums attributed 163
self samples to low-process scanning, 121 to ordinary node traversal,
88 to stream validation, 63 to sphere tests and 19 to multibound nodes.
The later 19:32 UTC capture had 4,234 main-thread samples, of which
315 landed in Psycho. The three largest self counts were 59 for
`on_visible`, 57 for `sphere` and 55 for `pack_b` at the second stream
caller. These samples include work transferred from the game. They establish
neither the cost of removing the plugin nor the caller of every sample.

### Ownership and installation

The [retail disassembly and vtable cells](../analysis/radare2/output/perf/fnv_actor_scan_node_visibility_vertex_streams_20261229.txt)
cover 1.4.0.525, x86 PE32, base `0x00400000`, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
All 16 probes in `.research/fnv_decomp/build/image_check.json` at
`091be58e3187654bc499bb8827dd26da43e92f06` matched this executable.
The reconstruction corroborates the call relationships below. The
disassembly determines the addresses, register contracts and x87 order.

The supported [startup barrier](nvse_startup_phase_safety.md) is the only
code writer. The [direct call installer](../psycho-engine-fixes/src/mods/perf/native/direct_calls.rs)
verifies each group's original argument setups, CALL
opcodes, continuations and relevant helper signatures. Only the four
displacement bytes of each bypassed CALL may vary. A mismatch in any
required signature refuses that group. On failure the transaction restores acquired writes
where still owned.

Each jump starts in an engine basic block before the original CALL.
Its bridge supplies the displaced inputs and resumes past the CALL or at
the original early exit. The dormant CALL remains intact. Rewriting only
its displacement before or after the barrier cannot redirect this path.
Psycho never invokes the displaced target or selects behavior by plugin.
At Ready the core checks all three groups and reports incomplete
ownership. A later rewrite of a jump or a new class or caller can still
bypass the optimization. In particular, ownership covers the three direct
fade calls below. Nine other direct calls to NiNode from shadow, face,
tree, billboard, sorting, depth and ordered nodes remain outside it.

- [Actor processing](../psycho-engine-fixes/src/mods/perf/gameplay/low_process/mod.rs)
  takes the setup at `0x0096DA3D` before `0x0096DA48`. It calls the native
  `0x0096B050` thiscall method with ECX from the manager frame and both
  arguments zero (RET 8). The game retains SEH, the counter deadline, game
  time, script and combat dispatch, removal list, and ownership of the
  cursor at `0x011E0E30`. Entries at `0x0096B180` and `0x0096B182` retain
  the first iteration and backedge. The store at `0x0096B375` leaves
  the next index in EDX. Reuse it and reload the index and object from
  the frame after a counter call. The low list uses manager +8 for the
  pointer array and +0x30 for its end. Read only the current slot.
  Null object, null process and loading exits keep the index in EDX
  from `0x0096B1F3` through the ADD at `0x0096B372`, skipping the reload
  at `0x0096B36F`. These paths make no calls. The native frame keeps the
  object at [EBP-20] and its process at [EBP-30] for later branches.
  The object owns flags at +8, base process at
  +0x68 and the low-level flag at +0x87. The process owns the hour at
  +0x20 and level at +0x28. The checked windows at `0x0096B1ED` and
  `0x0096B26A` retain null, loading, disabled, deleted and level checks
  in native priority. The [hour check](../psycho-engine-fixes/src/mods/perf/gameplay/low_process/scan.asm)
  at 0x0096B221 compares the distance in binary32 encodings against
  the [per-scan limit](#timed-low-process-scan). ECX carries the process and EDX the index across
  the global check at 0x0096B25B. Installation verifies that entire
  check, the skipped instructions, their relocated operands and all
  three comparison constants. The timer checks every index divisible by
  five that can affect the next iteration. Expiry still processes the
  current entry and publishes the next index.
- [Scene visibility](../psycho-engine-fixes/src/mods/perf/scene/visibility/traversal.rs)
  takes the two ordinary sphere routes at `0x00C4EF7E` and `0x00A69671`.
  The compound branch stays native. Enumerate only active low bits of
  culler +0x8C in ascending plane order. Preserve the x87 dot and
  distance rounding stores, radius comparisons and unordered outcomes
  from `0x004B6100`, `0x004B6160` and `0x004B6190`. The distance is
  already rounded at `0x004B617B`, so omit the second store of the
  identical float at `0x004B6115`. As in `globalfunc.cpp` and
  `nicullingprocess.cpp`, reject on distance <= -radius before testing
  distance >= radius to clear a plane. FCOMIP compares in the order
  that sets carry on failure, including unordered inputs. Save the complete mask
  on this invocation's stack, expose reduced bits to object slot +0xD4,
  and restore after recursion. Three direct fade paths use the same node
  visitor at `0x00B4E552`, `0x00B4E9D8` and `0x00B4EA03`.
- At [Ready](core_engine_lifecycle.md), the core rechecks adjacent methods
  and atomically exchanges the 14 aligned EXE slots listed in the
  [visibility installer](../psycho-engine-fixes/src/mods/perf/scene/visibility/mod.rs).
  Retail targets are `0x00A5DBE0` or `0x00C46F60`. Earlier replacements
  are eligible when the neighboring methods still identify the slot.
  Current executable targets are retained only for rollback. A slot
  failure leaves the independent direct branches active. The thiscall visitors pop one
  culler pointer, read the live array at +0xA0, skip holes and APP_CULLED,
  and dispatch through the current culler slot +0x44. Ordinary nodes
  snapshot +0xA6. As in `ninode.cpp` and `niavobject.cpp`, this count
  includes holes. Reload the array for every index. Only a dispatched
  child triggers a prefetch eight slots ahead, inside both saved and
  live limits. A scoped exterior parent uses the original traversal
  to preserve the EDI/ESI admission hook. Multibound nodes check +0xA8,
  reload +0xA6 after callbacks, retain the shape +0x9C virtual, reload
  the shape before publishing its result, and restore the original mode.
  No object or culler pointer survives the synchronous visit.
- Only a committed slot group enables recovery. On the main thread after
  the rendering task join, WorldFrame reads up to 14 aligned pointers.
  Matching slots require no allocation, lock or protection change. For a
  displaced slot, recheck both neighbors and executable memory, then
  compare and exchange the observed pointer once. A race, failed check
  or second replacement leaves the competing owner in place. The
  dashboard reads actual ownership. A replacement can run before the
  next join. No code is rewritten during play.
- [Stream validation](../psycho-engine-fixes/src/mods/perf/render_passes/streams/mod.rs)
  covers `0x00E6D7A3`, `0x00E72003`, `0x00E7298E`, `0x00E72AD6`,
  `0x00E74CD6` and `0x00E7CADC`. Preserve the register and stack setup
  of each caller, including the loop backedge to `0x00E72AD1`. Return
  validity in AL as in `0x00E8EEB0`. A nonzero stream count at +0x20
  requires a live array at +0x28. Check every chip and its +8 buffer,
  including streams after zero. Read each chip once. Never cache a
  successful result across retirement or deferred packing. The original
  [lifetime guard](parallel_io_engine_contract.md#static-vertex-buffer-lifetime)
  still owns synchronization and retry.
- `niconsolerenderer.cpp` identifies `0x00E71FE0` as
  `PrepareGeometryPacket`. At `0x00E72003` the packet is in EDI
  and the source in ESI. At startup, verify the surrounding prologue
  and the entire clean return through `0x00E72036`. With those bytes
  intact, return true directly only if all streams validate, the force
  byte at `[ESP+0x40]` is zero and the dirty word at `[ESI+0x0E]`
  satisfies `(dirty & 0x7000) == 0x4000`. Restore EDI and ESI, drop
  0x24 and execute RET 0x14.
  All other validation results resume at `0x00E72008`. Even forced
  repacks need the cached byte to decide whether to release old streams.
  A mismatch limited to the extra signatures keeps validation and
  leaves the return decision to the caller. A later change to that
  decision can be bypassed on clean hits until the switch is disabled.

### Offline evidence and game acceptance

The ignored `low_process_actor_scan_matches_native`,
`node_visibility_matches_native` and `vertex_stream_validation_matches_native`
tests execute retail and patched fragments in separate isolated mappings. They exercise stock and retargeted
CALLs, trap the bypassed instructions and compare actor exits, cursor and
expiry, all stream decisions, ordered visibility callbacks, masks and
multibound cache state. They also exercise changed setup and opcode
refusal, early and late visitor replacement, bounded recovery, changed
neighbors and rollback. The packet test runs through the actual clean
return and observes the saved validity at the repack boundary. It
includes changed dirty criteria, forced repacking and buffer retirement
at an unchanged address. No plugin executes in these tests.

Seven alternating release trials on the retail and patched PE fragments
gave the following elapsed milliseconds (median and range). The actor
timing predates the [scan revision](#actor-scan-and-render-group-selection)
and uses loading objects with the timer disabled. The scene batch
either skips dispatch or rejects on the indicated plane. Packet rows
include the second caller's clean return. These are offline timings only.

| Offline workload | Retail | Psycho |
|---|---:|---:|
| 100 x 16,384 actor entries | 16.48 (16.34-16.81) | 4.02 (3.98-4.15) |
| 100 x 8,192 children, APP_CULLED | 1.34 (1.30-1.41) | 0.81 (0.78-0.94) |
| 100 x 8,192 children, plane 1 | 18.48 (17.95-18.70) | 8.91 (8.76-9.13) |
| 100 x 8,192 children, plane 6 | 80.89 (79.31-82.22) | 24.02 (23.84-24.81) |
| 5,000,000 clean packets, one stream | 18.71 (18.24-19.09) | 15.39 (13.29-15.75) |
| 5,000,000 clean packets, two streams | 21.61 (19.64-21.65) | 18.02 (16.17-18.45) |

The owner approved the playtest on 2026-12-30. The approval does not
establish a frame-time gain or coverage of every mod combination.

For regression checks, compare disabled and enabled cold
starts with the same save, route and settings, with and without other
providers. Check all three startup groups and the Ready slot message,
the dashboard, actor schedules and scripts over an hour transition,
fast travel, reload, exterior fades, interiors, occlusion and streaming
geometry. Compare main-thread time over the same workload, including
all modules running the operations. A smaller plugin sample share alone
cannot establish a speedup.

## D3D9 submission plan

**First decision.** Measure adjacent compatible draws and actual resource
transitions in the same ordered rendering interval. This decides between
two independent changes. Combining repeated instances can remove per-draw
shader work. Placing different static meshes in the same vertex buffer
can reduce switches even when every object needs a separate draw. Neither
saving is established by sampling alone.

### What recurs across views

The [disassembly and per-capture totals](../analysis/radare2/output/perf/fnv_d3d9_submission_20261230.txt)
cover the [supported executable](#executable-identity-and-evidence-interpretation).
Use all 13 verified profiles with main-thread samples dated December 24-30,
2026 UTC. Count a sample once if the instruction is in d3d9.dll and the
first frame outside that library has the indicated engine return PC.
The total D3D9 row also includes other and missing callers. The different
views, builds and active intervals are evidence of recurrence only.

| Main-thread CPU samples | Dec 30 17:24:37 UTC | Dec 24-30 pooled | Median share per capture |
|---|---:|---:|---:|
| All | 3,940 | 50,689 | 100% |
| Inside D3D9 | 418 | 5,824 | 11.21% |
| Indexed draws at E749E8, E747E5, E747A8, E6D376 | 158 | 2,342 | 4.34% |
| PrepareShaderAndStreams at E813F6 and E81410 | 72 | 820 | 1.68% |
| ApplyPassState at E7EA9A | 30 | 469 | 0.94% |

The last three rows together account for 260/3,940 (6.60%) in the latest
profile. This measures direct exposure, including necessary work. It
excludes the engine's own setup and asynchronous work. In that capture
DXVK workers accounted for 1,498/8,016 process samples, including 1,204
on dxvk-cs. The stacks cannot connect worker samples to individual draws.
There were 1,973 truncated chains across all threads. No call frequency,
GPU time or expected frame-time saving follows from these counts.

### Work inside the indexed draws

For the latest profile only, identify methods from the mapped DXVK D3D9
device table and x86 interface slots. Within each indexed draw, count the
return address after each nested call in draw preparation. All three sets
are disjoint here. Keep samples at the return instruction itself out of
the nested counts. The offsets below are image-relative and specific to
this recording. They must never become runtime dependencies.

| Engine return PC | Vertex constants | Pixel constants | Texture bindings | Other or unresolved | Total |
|---|---:|---:|---:|---:|---:|
| E749E8 DrawGeometry | 31 | 6 | 24 | 32 | 93 |
| E747E5 RenderTriShape2 | 21 | 5 | 5 | 8 | 39 |
| E747A8 RenderTriShape2 | 6 | 0 | 2 | 8 | 16 |
| E6D376 DrawPartition | 6 | 0 | 1 | 3 | 10 |
| Total | 64 | 11 | 32 | 51 | 158 |

The indexed method calls 336D0 at 348DA. Its calls returning at 338B5
and 3392D consume the shader fields +12A4/+12A8 and dirty bytes
+66C/+6A0 also used by the vertex and pixel setters. The call returning
at 3383E consumes the +5EC mask dirtied by texture changes and reads
the +1250 texture array. The comparison source in
`.research/dxvk/src/d3d9/d3d9_device.cpp` names these operations
`UpdateShaderConstants` and `UndirtyTextures`. The binary determines
the assignments. These 107 samples are already in the 158. The separate
26 vertex and 22 pixel float setter samples include other callers.
Combining constant setter calls alone can leave the same dirty data
for the next draw. Measure the work through submission.

**Why skip a global state cache.** Across all main-thread callers,
58/62 stream, 20/27 index and 32/37 texture samples can conservatively
be placed on resource-change paths. For streams count 19F0B through
19FDE and 1A000 through 1A042, including the bind helper returning at
19FDE. For indices count 2024C and helper frames returning at 20253,
excluding a truncated helper. For textures count 14DF6 up to but
excluding the common exit 1508B. Equal pointers branch away earlier.
An unchanged stream pointer can still require an offset or stride update.
This is a distribution of CPU samples, not the fraction of calls that
changed data. A second pointer cache misses most of this sampled work.
It also needs to track state blocks, external calls, reset and
[DrawPrimitiveUP clearing stream zero](https://learn.microsoft.com/en-us/windows/win32/api/d3d9/nf-d3d9-idirect3ddevice9-drawprimitiveup).

### Ordered measurement and implementation decisions

1. **Establish the unchanged interval.** Use the
   [existing qualification route](#single-implementation-sequence-and-stop-conditions)
   in the core performance tests or an owner-supplied ordered capture.
   The available CPU profiles have no draw arguments or resource history.
   Pair a dense view with a sparse control and include a streaming route.
   From the unmodified drain through the next draw, retain pass and view,
   actual shader pair and prepared rows, stream identities and byte ranges,
   indices, texture and sampler changes, alpha/depth state, callbacks and
   barriers. Distinguish renderer slots +1B4/+1B8, partitions and secondary
   passes. A return PC alone cannot identify the main world or a material.
   For storage decisions also correlate creation, allocation size, set key,
   stride, stream count, retirement and reuse. Use lifetime-scoped IDs.
   No permanent device interception, per-draw logging or game-side polling.

2. **First choice for repeated geometry: ordered indexed instancing.**
   Start at E749E8, the largest single site. Count consecutive runs of the
   [candidate shader pairs](#stock-shader-feasibility) in the actual order.
   Report excluded records by reason and sum `run_length - 1` only after
   testing all [state and side-effect constraints](#a-native-route-to-shared-geometry).
   Compare setup plus draw time against validation, instance upload,
   binding and restoration for each observed run length. Measure the
   break-even length. No viable runs means stop this branch.

   If qualified, keep the new path beside
   [render_passes](../psycho-engine-fixes/src/mods/perf/render_passes/mod.rs).
   Use the original prepared rows in a bounded instance stream on
   [capable hardware](https://learn.microsoft.com/en-us/windows/win32/direct3d9/efficiently-drawing-multiple-instances-of-geometry).
   Start with 2000/2000, preserve pixel programs and exact alpha thresholds,
   then qualify other pairs separately. Keep order and every observable
   per-record effect. The [current dequeue](#batch-consumption) already
   owns B9A2A6 onward. Use a single owner for retirement and counts.
   The [renderer dispatch](../omv/src/hooks.rs) can change state around
   each real draw. Any unproven callback or changed provider requires
   the original path. Never bypass a slot, defer across a callback or
   replay a potentially submitted draw.

3. **Independent choice for different geometry: static buffer placement.**
   E94C20 already groups by the descriptor key or tagged stride. E94CA4
   passes 64 KiB to E94B80. E94580 applies the set size as a floor unless
   flag 10000000 is set. E94CC6 forces fresh blocks for multiple streams
   at E94650. The chip byte offset divided by stride becomes the base
   vertex at +38. See `nistaticgeometrygroup.cpp` and `nivbset.cpp` in
   the decompilation. This rules out treating every mesh as an independent
   allocation or increasing the floor globally.

   Count neighboring single-stream draws with distinct buffers in the
   same eligible static set, compatible layout and overlapping lifetimes.
   E941D0 takes the first block with enough remaining space at +24.
   E94220 inserts after equal sizes in ascending order. The native
   allocator therefore already picks the smallest listed fit. First
   count ties where choosing the most recently reinserted equal fit
   would put consecutive draws together. Compare against switches it
   would introduce elsewhere. Drop this idea if ties are rare or the
   net reduction is negligible. Test only in the qualified static
   allocation path. Keep the shared list routines, original draw
   order, index buffers and all setters intact. Reject any policy
   that needs future visibility, changes dynamic or multistream allocation,
   or increases churn, peak committed bytes or streaming stalls.
   Keep [allocation and retirement](parallel_io_engine_contract.md#static-vertex-buffer-lifetime)
   under the existing IO owner. Before any prototype prove alignment,
   capacity, lock ranges, base-vertex arithmetic, block ordering, rollback,
   reset and concurrent retirement. A simulated packing result can reject
   a policy but cannot qualify one. Require the actual allocator and device.

4. **Decide on whole-frame results.** Test each candidate independently
   against the same baseline. Count draws, actual switches, constant bytes,
   fallback cost and retained memory. Compare complete CPU intervals,
   worker time and GPU time separately. Require identical ordered outputs,
   color, depth, stencil, next-draw state and queue contents, including
   loss/reset, cutouts, overlapping geometry, changing lights and unsupported
   paths. Keep only improvements beyond repeated baseline variation with
   no sparse-view or p99 regression. Apply the normal architecture, startup,
   offline suite and i686 release gates before user validation. The owner
   compares median and p99 frame times on matched saves, camera routes,
   settings and mod stacks, including reloads and cell changes. Both
   proposals remain research decisions pending ordered evidence.

## Actor scan and render group selection

The two most recent active captures show 134/4,234 and 137/3,940 main
samples in UpdateLowProcesses. Of those, 84 and 82 land at 96B242,
and 17 and 19 at 96B274. In the previous actor patch these branches
follow comparisons of process +28 and object +87. Removing the lookahead
moves the first comparison. Samples at a branch cannot
prove cache misses, misprediction or which provider owned the bytes.
Confirm active ownership before attributing runtime cost to this code.

The read-only decompilation under `.research/fnv_decomp/src/` corroborates
the loop and its locked caller in `fallout/ai/processlists.cpp` at lines
1244 and 8440. In `staging/blk_00b60000_o2.cpp`, lines 8762 and 8963
show the six group slots and the modulo selection in ProcessCommands.
The [assembly and retail hour checks](../analysis/radare2/output/perf/fnv_actor_and_render_selection_20261230.txt)
cover the two existing patch windows. Neither change adds a hook,
changes verification or retains a pointer between calls.

The [actor scan](../psycho-engine-fixes/src/mods/perf/gameplay/low_process/windows.rs)
removes two bounds checks, a future slot lookup and two prefetches from
the long path. The [native comparison](../psycho-engine-fixes/src/mods/perf/gameplay/low_process/tests.rs)
now continues through the x87 rounding store and the hour checks to
the reset, update or cursor boundary. The recent cases have distinct
process records and equal last and current hours. Timings disable the
timer for equal work. Separate cases check the expiry entry and cursor.

Seven alternating release trials in the same private image gave these
milliseconds per 1,638,400 entries (median and range). Both columns
include the prior Psycho loop optimizations.

| Actor workload | Previous | Revised |
|---|---:|---:|
| Loading, 100 x 16,384 | 4.099 (3.971-4.387) | 3.695 (3.573-4.861) |
| Recent, 100 x 16,384 | 12.115 (11.797-13.526) | 11.922 (11.321-12.325) |
| Recent, 102,400 x 16 | 9.695 (9.527-9.852) | 9.504 (8.886-10.573) |

The clearest reduction occurs on the loading exit, before the two
sampled comparisons. All ranges overlap. The recent cases give little
evidence of a speedup at the sampled branches.

The [render comparison](../psycho-engine-fixes/src/mods/perf/render_passes/tests.rs)
exercises each active slot for group counts one through six, including
wrapped indices and UINT_MAX. In separate release runs of 21 trials
of 500,000 records, a single active group with thread index one took
3.813 ns per record before and 3.288 ns after (medians). At index zero
it took 3.336 and 3.301 ns. The wrapped two-group case took 3.806 and
3.791 ns. A repeat of the revised one-group index-one case gave 3.425 ns.
This measures selection and command list setup without drawing. The
frequency of this case in game is unknown. A broader shortcut for two
groups slowed the in-range case and was discarded.

The owner approved both revisions after playtesting on 2026-12-30.
For regression checks, compare the previous and revised builds with
both settings enabled, using matching saves,
mod lists, settings and camera paths in dense and sparse views. Compare
median and p99 frame times, actor schedules and scripts across an hour
boundary, and geometry and effects through reloads and cell changes.
With a time budget the scan can complete more entries in the same time.
For isolation, cold-start with `performance.low_process_actor_scan` or
`performance.render_passes` disabled individually. Each switch controls
the entire existing feature. Neither measurement establishes an FPS gain.

## Scene, render, sound and low-process measurements

The January 1 capture has 3,391 main-thread samples. Direct game
instructions accounted for 123 samples in downward traversal, 78 in
command processing, 74 in batch consumption and 65 in the low-process
scan. SetVolume had 67 samples off the main thread. These are CPU
observations over ten seconds. The
[additional disassembly](../analysis/radare2/output/perf/fnv_volume_and_loops_20270101.txt)
uses the same executable as the earlier audits. The decompilation in
`.research/fnv_decomp/src/gamebryo2.2/corelibs/nimain/ninode.cpp`
also shows the separate first-bound and remaining-child traversals.
The [audio contract](fnv_audio_research.md#sound-volume) owns the volume
windows.

In release comparisons with the preceding Psycho instructions in the
same private image, the median of nine alternating scene trials dropped
from 84.3 to 81.6 ns for one child and from 82.07 to 80.79 us for
1,024 scattered children with bound merges. Other measured scene
differences were below one percent. The loop visits every child and
the additional hint costs memory bandwidth.

Two passes per implementation, each with 21 trials of 500,000 command
records, gave these ranges of medians in ns per record. The queue test
uses 80 drains of 4,096 records per trial with the native ID rejection.

| Workload | Previous Psycho | Revised |
|---|---:|---:|
| Single active group | 3.30-3.32 | 3.32-3.43 |
| Two groups, index two | 3.80-3.83 | 3.43-3.59 |
| Three groups, index three | 3.831-3.833 | 3.489-3.505 |
| Two groups, index zero | 3.33-3.34 | 3.46-3.64 |
| Drain, per record | 3.603-3.632 | 3.667-3.672 |

Avoiding DIV benefits the wrapped cases. The extra selection arithmetic
can cost time in range. Actual thread indices and group counts in this
capture are unknown. Fewer submission instructions did not yield a
measurable drain speedup over the previous patch. The isolated drain
does not exercise device work.

In separate runs of seven trials of 1,638,400 actors with the deadline
disabled, the long equal-hour median went from 11.52 to 8.49 ms
(ranges 11.41-11.82 and 8.42-8.87). Lists of 16 went from 9.32 to
4.67 ms (8.96-9.65 and 4.56-4.83). These inputs have elapsed time
and both hours at zero. The live share taking this shortcut is unknown.

Runtime acceptance is pending for the scene, render and audio changes. Use the same save,
camera and settings with the preceding build and this candidate. Follow
the scene, command, actor and audio checks above, including median
and p99 frame times. A faster timed scan can finish more actors within
its original deadline. No frame-rate prediction follows from these tests.

## Timed low-process scan

In the January 1 01:37 UTC capture, 225 of 4,363 main-thread samples
landed inside UpdateLowProcesses. Of these, 103 were at 0x0096B1FE and
80 at 0x0096B224 in the preceding patch, next to the process pointer
and level reads. Samples do not establish cache misses or actor mix.
Reading future slots to prefetch actors gave inconsistent results.
The scan reads only the current entry. No additional pointer survives a call.

The [full retail frame](../analysis/radare2/output/perf/fnv_low_process_frame_20270101.txt)
agrees with `.research/fnv_decomp/src/fallout/ai/processlists.cpp`
at UpdateLowProcesses and its normal zero-delta caller. From 0x0096B14A
through 0x0096B165 the engine copies the list tail from [EBP-28] into
[EBP-24]. Neither the loop nor cleanup uses the source slot again.
Installation verifies this copy and binds a single rel32 call inside
the existing list window. At 0x0096B1BC, ECX and EDX pass the current
hour and elapsed bits to [recent_span](../psycho-engine-fixes/src/mods/perf/gameplay/low_process/mod.rs)
using fastcall. Store its EAX result in [EBP-28]. The backedge at
0x0096B182 skips setup. Each invocation owns its limit, including
recursive calls from scripts.

The normal caller in `processlists.cpp` throttles low processing below
50 FPS and checks the enable flag, scene complexity and try-lock before
calling with zero elapsed time. The engine starts its budget before
reading the list bounds. It adds `iLowProcessingMilliseconds` (initial
value 2) times the engine counter frequency divided by 1000 to the
first QueryPerformanceCounter sample. The next check uses the absolute
slot index, including null slots. On expiry the current actor still
runs and the engine stores the next index. Deferred removals run after
the scan. This is a soft budget. A long callback can exceed it.

At 0x0096B0C0 the initial zero in [EBP-24] is dead. Both paths write
the tail before its first use. Replace that store with a sleep test.
The sleep caller in `playercharacter.cpp` passes 3600 and true, so
no slot checks the deadline. Only then jump to 0x0096B110, skipping
the initial counter read and [budget calculation](../analysis/radare2/output/perf/fnv_low_process_budget_20270101.txt).
Ordinary scans retain the original setup, counter import and comparison.
Moving the first read past list setup would change the budget.

At scan entry set the exclusive timer limit to zero for sleep and
to the tail minus one otherwise. Empty scans exit before using it.
The per-slot comparison at 0x0096B19C replaces the sleep test. On the
last slot the loop bound already forbids a successor, so setting the
stop flag would have no effect. Cleanup initializes [EBP-2C] at
0x0096B383 before reading it, allowing the scan to use that slot for
its limit. Preflight checks the setup, counter comparison and iterator
initialization. The private-image test observes both counter outputs
before installation, with the patch and after rollback. This saves
one read per sleep call and at most one per normal scan. A scan that
expires before the last slot saves none.

For current hours in [2,32), `wide::u32x4` computes the number of
positive binary32 encodings in the preceding hour for four possible
exponents. The lanes start with 2^22, 2^21, 2^20 and 2^19 steps per
hour. Each step below the lower power of two splits into two steps,
so add the positive excess of that lane's count over the fraction bits.
Select the lane by exponent. The per-actor test accepts an unsigned
distance strictly below this bound, excluding exactly one hour. In
this range the accepted operands are within a factor of two, so the
subtraction is exact.

For [2^-102,2), let B be the largest power of two at or below the
current hour. Accept last hours from B/2 through current when the age
is at most B and strictly less than one hour. Both hours are multiples
of B/2^24. Every difference through B is representable on this grid,
and its smallest possible nonzero step is 2^-126. This preserves x87
exception flags as well as the comparison result.

With M = 2^23 and F the fraction bits, the encoding distance down to
B/2 is M + F. When the age limit is tighter, current - B is in the
preceding exponent and its distance is 2M - F. Convert both distances
to exclusive bounds and take the smaller. Age B itself qualifies only
for B below one hour. This calculation runs once per scan. At +0 only
+0 matches. Both signs of zero elapsed time pass the native zero test.

Nonzero elapsed time and unsupported current hours give a zero bound.
Wrap, the -1 reset sentinel, unusual encodings and all other misses
load the original last hour once and resume at the native x87 store
at 0x0096B285. All callbacks, removals and cursor writes remain native.
A direct SUBSS substitution could skip an update at current
hour 1.25 with the first binary32 value above 0.25 as the last hour
when MXCSR truncated and x87 rounded to nearest.

The [offline comparison](../psycho-engine-fixes/src/mods/perf/gameplay/low_process/tests.rs)
uses a private retail image and the real performance counter under Wine.
The table gives median milliseconds per 1,638,400 entries across nine
interleaved release trials against the previous x87 scan. Each row
uses scattered Character and LowProcess records with strides 0x1C8 and
0xB4, last hour 7.25 and zero elapsed time. A distant deadline permits
equal work while retaining the check every fifth entry. Separate expired
deadline cases verify the last processed entry and published cursor.

| Entries per scan | Current hour | Timer | Previous | Integer SIMD |
|---:|---:|---|---:|---:|
| 16,384 | 7.25 | On | 55.66 | 54.44 |
| 16,384 | 7.50 | On | 57.38 | 54.09 |
| 1,024 | 7.50 | On | 55.47 | 51.13 |
| 16,384 | 7.50 | Off | 9.89 | 8.26 |
| 1,024 | 7.50 | Off | 7.80 | 5.28 |

The all-loading untimed case measured 3.37 ms in both versions.
In a separate comparison on a Ryzen 7 5700X the timed 16,384-entry
case at 7.50 measured 53.85 ms with SSE2, 53.92 with AVX2 and 53.68
with scalar setup. Moving work out of the loop accounts for the gain.
The four-lane implementation keeps the existing SSE2 baseline with no
CPU dispatch. Timings exclude gameplay callbacks and cannot establish
a frame-time gain.

The expanded early-hour interval was compared with the preceding
SSE2 helper in the same patched image. Each cell gives median
milliseconds over 11 alternating pairs of 100 timed scans of 16,384
scattered entries. The first two cases isolate newly eligible actors.
The daytime control uses the unchanged four-lane calculation.

| Last to current hour | System Wine before | After | GE-Proton Wine before | After |
|---|---:|---:|---:|---:|
| 0.25 to 0.75 | 61.02 | 55.74 | 41.21 | 35.87 |
| 0.50 to 1.25 | 60.70 | 54.89 | 40.96 | 35.45 |
| 7.25 to 7.50 | 54.84 | 54.96 | 35.52 | 35.49 |

The retail comparison checks exits, x87 exception flags and stack
depth, and MXCSR across three x87 precisions and all four rounding
directions independently for x87 and SSE. Actual timestamp distributions
in gameplay remain unknown.

The owner approved the timed actor scan after playtesting on 2027-01-01
and reported a substantial in-game improvement. For regression checks,
compare matching saves and routes during ordinary play in the first two
hours after midnight. Check waiting across midnight, NPC schedules,
script execution, cell transitions and median and p99 frame times.

### Low-process index and worker feasibility

The January 1 02:41 UTC capture has 248 direct UpdateLowProcesses
samples out of 4,117 on the main thread. Of those, 120 landed on the
process pointer test at 0x0096B1FA and 85 on the level branch at
0x0096B21D. One landed in the integer hour calculation. The sampling
locations identify code to investigate but cannot establish memory
latency or how many actors reached each branch.

The [retail lock and mutation paths](../analysis/radare2/output/perf/fnv_low_process_mutations_20270101.txt)
and [scan and cleanup](../analysis/radare2/output/perf/fnv_low_process_frame_20270101.txt)
show why a worker cannot simply execute the call under its caller's lock.
The caller takes 0x011F11A0 at 0x0096DA31 and releases it at 0x0096DA52.
Cleanup can reacquire it at 0x0096B3D5 before deleting a disabled actor's
process. Recursion uses the owning thread ID. Waiting for a worker that
reaches this path while holding the lock would deadlock. Giving the
worker the lock leaves script and virtual call thread safety unproven.

A persistent index would need to detect at least these independent changes.

| Change | Consequence |
|---|---|
| ProcessArray insertion at 0x0096A970 and removal at 0x0096AA40 | Insertion can move a range or replace the backing storage. Removal can move the tail into a hole. An unchanged base and count cannot identify the occupant. |
| Load at 0x009320E0 and cleanup at 0x0096B380 | The actor's process at +0x68 can be destroyed or replaced. A queued raw pointer has no demonstrated lifetime guarantee. |
| Setters at 0x0080F7B0 and 0x00693D50 | The actor flag at +0x87 and process hour at +0x20 can change independently of membership. |

The array's four next-update indices at +0x30 are adjusted by
0x0096AC30. They provide no generation counter for those field writes.
The scan uses its own cursor at 0x011E0E30. The engine's
[timestamp update](../analysis/radare2/output/perf/fnv_low_process_timestamp_20270101.txt)
at 0x00907650 writes the process hour and date. The decompilation in
`src/fallout/ai/processlists.cpp` also shows updates and scripts
between reads of successive slots. A native plugin can write the hour
directly, as seen in the local comparison source
`nvse/nvse/GameProcess.h` in `SetLastTimeProcessed`. Observing calls
to the engine setter alone cannot cover these writes.

The [retail fixture](../psycho-engine-fixes/src/mods/perf/gameplay/low_process/tests.rs)
calls the actual insertion, removal and field setters between scans.
With expiry at slot zero it checks the next cursor, one-hour update,
timestamp initialization and the changed occupant after removal and
reinsertion. These checks run on the original, installed and restored paths.

An offline experiment gave the index an already populated table of
last-hour bits for slots confirmed recent at the same game hour. The
caller still checked the live actor, process, flags, level and last
hour. A matching per-slot value skipped the integer distance test.
A mismatch resumed the x87 path. Changing the first hour from 7.25
to 6.5 at game hour 7.5 verified the update exit before timing.

Median milliseconds over 15 alternating pairs, 1,638,400 entries per
trial with the same scattered records and distant deadline as above.
All timed table lookups hit. Building and publishing the table, scheduling
and synchronization were excluded.

| Wine build | Slots per scan | Current | Validated index |
|---|---:|---:|---:|
| System | 16,384 | 53.559 | 53.691 |
| System | 1,024 | 50.514 | 50.432 |
| GE-Proton | 16,384 | 35.758 | 36.055 |
| GE-Proton | 1,024 | 31.879 | 32.007 |

The index gave no consistent timed gain. Keep eligibility on the caller
and read each current slot live. Reconsider offloading if a source of
coherent actor state with verified lifetimes becomes available.

## Evidence ledger

| Evidence | Retained content used here | Additional direct binary checks |
|---|---|---|
| [2026-10-12 scene performance implementation](../analysis/radare2/output/fnv_scene_perf_implementation_contract_20261012.txt) | Supported-image reverification, complete production signature extracts, native admission/insert-tail and inverse-index contracts | Owner-authorized scoped static candidate; full native behavior and net performance remain unqualified |
| [2026-10-12 compiled scene performance qualification](../analysis/radare2/output/fnv_scene_perf_compiled_qualification_20261012.txt) | Compiled bridge/adapter ABI, exact 232-byte guard coverage, owned inverse payload decodes, relocation handling and bounded pre-Deferred comparison | Static qualification; subsequent owner log confirms installation and game-ready transition, without fast-path counts or measurable FPS benefit |
| [2026-10-12 admission and compound-threading closure](../analysis/radare2/output/fnv_admission_and_compound_threading_closure_20261012.txt) | Concrete admission map byte payload, complete lookup/insertion/pool/retirement/clear/destruction bodies, pure hash/equality, exact two intervention windows, alternate generic consumers; complete compound final-link resolution, scratch extents, compiler caller/owner corrections and occluder constructor FP effects | Same executable identity reverified; raw misaligned/empty/clipped probes explicitly corrected; closes the single-search native design while leaving compound ownership/index/storage and runtime cost unqualified |
| [2026-10-12 ownership and fixed-index continuation](../analysis/radare2/output/fnv_scene_matrix_ownership_continuation_20261012.txt) | Main/loading/prepacking renderer lock scopes; zero-returning lock predicate; fragment-shader table and borrowed renderer setup; camera publication; complete unskinned inverse expansion, exact nine patch windows, six native callers, flags/ABI and incoming-reference probes | Same supported executable; exploratory names and misaligned/data probes corrected; closes the smaller in-place fixed-index candidate's native contract without claiming cache readiness, executed behavior or an FPS gain |
| [2026-10-12 scene/math gap closure](../analysis/radare2/output/fnv_scene_submission_gap_closure_20261012.txt) | Global ShadowLight versus own PPLight constant construction, WorldViewProjTranspose ID/binding, two exact math CALLs, installed math provider initialization/dispatch and pure SSE body, object-space light staging, native renderer lock wrappers and alternate transform publishers | Same executable reverified; separate PE32 provider identity and preferred-VA namespace retained; 97 MCP captures with corrections; active provider, full writer exclusion, production bridge behavior and net cost remain unqualified |
| [2026-10-12 Fairfax physical meshes](../analysis/radare2/output/fnv_fairfax_mesh_array_population_20261012.txt) | Read-only physical asset census: 45 retained top-model paths, 117 competing variants, 238 single-array geometry blocks, parsed static/skin/controller/property data, supported BSA indexes and explicit malformed archive exclusion | Actual data through fully consumed admitted NIF blocks and authoritative NifTools schemas; rejects array-consolidation benefit in this population; no winning-runtime or visible-pass count inferred |
| [2026-10-12 installed shader inputs](../analysis/radare2/output/fnv_scene_submission_shader_inputs_20261012.txt) | All installed SDP SLS vertex version records checked against retained manifests; actual NVR cache tokens and three constant tables | Shared c0 transform and object-specific vertex/pixel lighting prevent assumed instance equivalence; shader version alone is not the indexed-instancing exclusion; active binding and an equivalent instanced counterpart remain unknown |
| [2026-10-12 scene submission plan evidence](../analysis/radare2/output/fnv_scene_submission_optimization_plan_contract_20261012.txt) | Constant-time pass prepend/append, active-category insertion, integer pass-map callbacks and existing overlap, selector reuse, lazy packing, corrected constructor-published shader/constant/renderer tables, matrix calculations, ordinary geometry forwarding and indexed array device calls | Same executable identity; 77 focused captures with exploratory labels corrected; actual winning NIF/pass population, provider purity, resource lifetime and runtime cost attribution remain unresolved |
| [2026-10-12 scaling evidence](../analysis/radare2/output/fnv_location_scaling_reassessment_20261012.txt) | Main-frame visibility preparation, ordinary/compound culler routes, bound/occluder enumeration and existing plane cache, compound construction/copy/threading, identity-map construction/hash/lookup/insertion/clear, visible-room membership and native record readers | Same executable identity reverified; raw labels, clipped pseudocode and misaligned discoveries explicitly corrected; caller/provider/lifetime coverage remains incomplete for implementation; no runtime cost attribution |
| [2026-10-12 Fairfax records](../analysis/radare2/output/fnv_fairfax_record_population_20261012.txt) | Actual base-cell/reference counts, resolved STAT model paths, selected plugin spatial records, RoomMarker base and XPOD payloads, validated read-only readers including native-proven extended field handling | Physical plugin data only; no winning override resolution, reported-profile identity, loaded scene/geometry/pass counts or active native visibility graph established |
| [Streetlight state audit](../analysis/radare2/output/fnv_streetlight_state_regression_audit_20261010.txt) | Native score/sort, camera cursor liveness, culling/dimmer gates, visibility publication, command-table consumers and installed base street-light source | Same executable identity rechecked; no patch regression or actual daytime transition established; active records, reference/controller state and controlled comparison remain unknown |
| [Main frame analysis](../analysis/ghidra/output/perf/combat_perf_analysis.txt) | `0x0086E650` and its lighting/rendering call list | `0x0086ED90`, `0x0086EDE8`, and `0x0086EE4E` ordering |
| [AI thread deep analysis](../analysis/ghidra/output/memory/ai_thread_deep.txt) | `0x0086FF70`, worker body, actor loops | Rendering branch call chain and worker waits |
| [Combat performance deep analysis](../analysis/ghidra/output/perf/combat_perf_deep_dive.txt) | Worker creation references, stages, and `0x008C7990` | Setup branch, join target, and infinite waits |
| [AI and main thread parallel work](../analysis/ghidra/output/memory/ai_main_thread_parallel_work.txt) | `0x0096DB30` actual actor loop | Actor/Character/Creature slot `+0x348` targets |
| [Light selection continuity closure](../analysis/ghidra/output/perf/graphics_fnv_pbr_light_selection_continuity_closure.txt) | Sorter assembly, three call sites, updater gates, staging bounds | Sorter/scoring path and `0x00B681CF` through the sorter call |
| [Disassembled callers](../analysis/ghidra/output/memory/disasm_callers.txt) | `0x00B5DAC0` candidate-array/subtree branches | Geometry candidate scan and light/property membership helpers |
| [Scrap heap identity contract](../analysis/ghidra/output/memory/scrap_heap_identity_thread_contract.txt) | Allocator call sites in `0x00B5DAC0` | Candidate scratch lifetime in the admitted branch |
| [Selector and draw identity bridge](../analysis/ghidra/output/perf/graphics_fnv_pbr_pplighting_selector_vtable_draw_identity_bridge_audit.txt) | Dispatcher references and current-pass ownership bridge | Ordinary `0x00B9A120` drain and native state reuse |
| [Close terrain pass entry contract](../analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_pass_entry_runtime_contract.txt) | `0x00B98E80` geometry/shader callback path | Draw-dispatch instructions |
| [Frustum and LOD culling audit](../analysis/ghidra/output/perf/graphics_fnv_taa_frustum_lod_culling_contract_audit.txt) | Native world culling/frustum route | NiNode virtual table, downward updates, and visibility traversal |
| [Native lighting update evidence](../analysis/radare2/output/fnv_location_lighting_update_contract_20261006.txt) | New radare2 output for queue producers/drains, movement gates, actor flags, property markers/dirtying, visibility/dimmer fan-out, scoring ABI, and alternate sort gates | Executable identity rechecked against the same SHA-256 |
| [Camera contract output](../analysis/ghidra/output/perf/graphics_fnv_ao_temporal_camera_contract_audit.txt) | World camera provenance at both `0x00B803B0` call sites | Camera inputs and primary-scene receiver rechecked in native instructions |
| [Light scan and cache evidence](../analysis/radare2/output/fnv_location_light_scan_cache_contract_20261006.txt) | New radare2 output for indexed linked-list access, shadow and camera-dependent scan callers/gates, inlined head restarts, shared-score initialization, fade/material invalidators, and dirty-cache refresh | Executable identity rechecked against the same SHA-256 |
| [Lighting qualification evidence](../analysis/radare2/output/fnv_location_lighting_qualification_contract_20261006.txt) | Processed-prefix supporting contracts, CRT math exception/control paths, addition/retirement receivers, queue locks, pooled node retirement, and distinct scan index widths | Executable identity rechecked against the same SHA-256; exploratory labels/probes corrected in the capture |
| [Lighting closure evidence](../analysis/radare2/output/fnv_location_lighting_closure_contract_20261006.txt) | Scene constructor/destructor and registration, alternate drain routes, indirect dispatch, caller bound snapshots, complete consumer/normalizer liveness, candidate window bytes, semaphore release/wait distinction, worker phases, serial world-update branch, actual light-transform writer, actor transform deferral, and normal pre-CRT installation ordering | Same executable identity; raw native output and bounded PE/objdump supplements distinguish proof from discovery and mark rejected exploratory probes |
| [Candidate implementation evidence](../analysis/radare2/output/fnv_location_lighting_candidate_implementation_20261007.txt) | Scalar wrapper MCP output, bounded caller supplements, embedded signature byte verification, compiled bridge/cdecl ABI, and actual sorter instruction-flow comparison | Same executable identity; compiled instructions provide static qualification only, with native runtime behavior unaccepted |
| [Scan rejection audit](../analysis/radare2/output/fnv_scene_light_scan_rejection_audit_20261007.txt) | Native getter, deployed admission/initialization contract, compiled range comparison, and the nine deployed immutable native ranges | Getter comparison immediates and deployed native extracts agree; exact runtime rejection remains unknown |
| [Scan math compatibility contract](../analysis/radare2/output/fnv_scene_light_scan_math_compatibility_contract_20261007.txt) | Actual installed callback dispatch, configuration and writer gates, three complete math payloads, copy instructions, native first bytes, and leaf memory/stack contracts | Exact replacements necessarily reject vanilla-only shared admission; historical gate execution and first mismatch remain unobserved |
| [Scan math admission implementation](../analysis/radare2/output/fnv_scene_light_scan_math_admission_implementation_20261007.txt) | Complete compiled qualification/comparator instructions, full-range alternative derivation, fail-first/passing production admission regressions, bounded memory-read costs and startup scope | Known math alternatives admit at preparation and after replacement; unknown bytes reject; full native traversal/startup remain untested |
| [Fairfax candidate evidence](../analysis/radare2/output/fnv_fairfax_performance_candidates_contract_20261007.txt) | Property-sort prefix, dirty-pass double walks/count width/array allocation, transparent merge-sort comparator and payload/draw lifetime, culler admission, AABB corner loop, compound mask allocation/restore and initial capacity | Same executable identity; radare2 is primary, bounded PE pointer reads establish native vtables, source/provider evidence separates current scrap replacement from native getter cost; actual scene populations and timings remain unknown |
| [Durable optimization design evidence](../analysis/radare2/output/fnv_location_durable_optimization_plan_contract_20261007.txt) | Native corner generation and component-rounding helpers, frustum-array layout, outer culler root dispatch, actual scorer arithmetic and ABI | Same executable identity reverified; corner basis/rounding and callback lifetime prohibit guessed algebraic, arena or full-sort readiness claims |
| [Implementation gap-closure evidence](../analysis/radare2/output/fnv_location_optimization_gap_closure_20261007.txt) | Exact pass frame and continuations, complete iterator/allocator bodies, scorer and CRT finite route, terminal sorter comparisons, transparent cleanup/publication, actual visibility vtables, compound resize/destruction and active-pointer mutation, AABB final comparison and generated buffer | Same executable identity reverified; bounded PE/objdump supplements resolve inferred stack-label ambiguity; incomplete and misaligned captures are explicitly excluded from complete-function proof |
| [Ownership continuation evidence](../analysis/radare2/output/fnv_location_ownership_contract_20261007.txt) | Additional transform routes and recursive writers, property mutation/pool-lock scope, actual accumulator construction and registration slots, complete compound predicate and mask helpers, scene admission flag, native ScrapHeap growth/recovery calls, current comparator input reads and native snapshot frame | Same executable identity reverified; 65 focused MCP captures and bounded PE table reads distinguish complete bodies from prefixes and reject misaligned or adjacent-data discoveries; no worker exclusion or runtime-cost claim is inferred |
| [Remaining-boundary evidence](../analysis/radare2/output/fnv_location_remaining_boundary_contract_20261007.txt) | Complete AABB method/dead-loop and scale-input bodies, original side-call frame, actual RenderPass allocation/retirement, membership caller roots and the diagnostic-function correction; owned allocator source paths are indexed | Same executable identity reverified; 67 native captures plus bounded bytes and separately decoded full-state replacement specify a 64-instruction reduction per admitted AABB call; partial/misaligned discoveries are excluded, and policy qualification remains separate |
| [AABB setup implementation evidence](../analysis/radare2/output/fnv_aabb_setup_implementation_contract_20261007.txt) | Native entry reconfirmation, compiled frame/block descriptors and replacement payloads, native-destination decoding and complete startup installer | Embedded expectations agree with the supported executable and both seven-instruction payloads reach the documented continuations; static qualification does not establish native installation, startup, visibility or timing |
| [Compound/portal setup implementation evidence](../analysis/radare2/output/fnv_compound_vertex_setup_implementation_contract_20261007.txt) | Aligned native reconfirmation, actual compiled frame/block descriptors, three payloads decoded at their native destinations and complete installer | Same supported executable; all six checks precede application and all three continuations agree; actual native startup, visibility, failure recovery and timing remain untested |
| [Deferred ownership follow-up](../analysis/radare2/output/fnv_location_deferred_ownership_followup_20261007.txt) | Actual reassignment roots and scene receiver, distinct synchronized drain and shadow-preparation routes, inline/compound plane publishers, exact snapshot initialized/consumed indices, three redundant four-vertex loops and prospective full-state payloads | Same executable identity reverified after MCP reopening; complete bounded native bodies and corrected terminal extents qualify 32 fewer integer instructions per reached setup block. Misaligned/interior discoveries and clipped output are excluded; proposals have no production installation or runtime attribution |
| [Loop continuation evidence](../analysis/radare2/output/fnv_loop_optimization_continuation_20261010.txt) | Complete mask save/restore, sphere/plane helper and three compound-program bodies; private-local forwarding, repeated-comparison and repeated-index proposals; exact frames/predecessor gate/windows, prospective payload decoding, eligibility writers and callback-state boundaries | Same supported executable; four local reductions across six native sites qualified without moving engine reads/calls or adding retained inputs; five broader reuse ownership designs remain unproved; no production or native behavioral result |
| [Loop-bookkeeping implementation evidence](../analysis/radare2/output/fnv_loop_bookkeeping_implementation_contract_20261010.txt) | Full MCP owner-byte reconfirmation, actual compiled signature/patch slices, six native-destination replacement decodes, shared admission methods and complete production installer | Same supported executable; all 1839 owner bytes covered, six compiled unmasked payloads and 18 outgoing branches agree; all 18 preflights precede application and commit follows the six sites; no native behavioral or performance acceptance |

The original ledger's direct checks are summaries of the initial radare2
session. The native lighting captures preserve the continued audit's raw
tool output. Existing retained text is linked rather than duplicated. The
executable remains the primary source for any address-sensitive follow-up.
