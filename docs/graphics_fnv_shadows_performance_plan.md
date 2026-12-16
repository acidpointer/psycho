# OMV local shadow-map performance plan

## Dense interiors and night exteriors (2026-12-16)

Keep the selected lights, native positions and radii, resolution, same-frame
motion, alpha coverage, four-tap receiver filter and discovery fade. The aim
is to submit fewer casters and touch fewer texels for the same image. The
earlier [interior work](#interior-improvements-already-implemented) is in the
renderer. The producer changes below have static evidence only. Build, gameplay,
image quality and timing remain unverified.

### What grows with light density

The [shipped settings](../omv/config/omv.toml#L363) default to 12 lights
at 512 square. [Selection](../omv/src/effects/shadows/pipeline/mod.rs#L575)
uses `interior_shadowed_lights` outdoors too, with [capacity 16](../omv/src/world/fnv_local_lights/mod.rs#L1869).
Additional emitters can change membership even at the cap. There is no
night multiplier in this selection. [Native energy](../omv/src/effects/shadows/native/mod.rs#L1957)
affects eligibility. [Daylight](../omv/shaders/embedded/shadow_composite.hlsl#L74)
affects exterior contrast independently. A darker shadow cannot establish
how many maps were redrawn.

- **Moving sources.** [Exact position or radius changes][point-plan] schedule
  all six faces. An empty face already known to be clear is cheap. Each
  occupied face clears color and depth and resubmits its casters. Five moving
  lights with six occupied faces each mean 30 face passes and 7,864,320
  face texels before overdraw. Twelve mean 72 and 18,874,368. A face can
  contain many mesh and skin-partition draws.
- **Stationary sources.** A single pose change can dirty a face shared by
  several actors. Movable scenery can independently invalidate static depth.
  Even zero-draw republication follows [CPU planning][producer].
- **Memory.** [Two R32F cubes per provisioned slot plus one shared depth surface](../omv/src/effects/shadows/pipeline/map_resources.rs#L734)
  cost 145 MiB for 12 High slots, 193 MiB for 16, before receiver targets or
  driver overhead. Provisioned capacity grows with demand. Static-only
  publication avoids copies but still reserves the backing cube.

### Evidence and limits

The [supported executable](graphics_fnv_nvr_shadows_engine_contract.md#L71)
matches the local binary. In the supplied decompilation, see
`.research/fnv_decomp/src/staging/blk_00500000_od.cpp` lines 2047-2120,
`fallout_shared/gridcell.cpp` lines 146-153 and
`generated/global_object_initializers.cpp` lines 2906-2907 under the same
source root. [Radare2 excerpts](../analysis/radare2/output/graphics_fnv_shadow_light_movement_20261216.txt)
confirm the flag tests at `0x0050DEAA` and `0x0050DEB8` (masks 0x08 and 0x40),
the movement setting read at `0x0050E08F`, and the call at `0x0050E12B`
to the local translation setter (`+0x58`). The queued or direct update path
precedes a separate dimmer setter call at `0x0050E29D` (`+0xC4`).
[OMV captures](../omv/src/world/fnv_local_lights/capture.rs#L183) world
position at `+0x8C` and dimmer separately. A fixed fixture can therefore
animate its light origin. Brightness alone does not change a retained
projection. The evidence does not identify the moving sources in the
reported scene. No engine intervention is proposed.

The table reanalyzes two archived producer logs. Keep 1000-1100 ms windows
with positive transactions. Group by moving lights per transaction, then
take the median of each per-window face count divided by transactions.
The extremes isolate two workloads. Intermediate windows are omitted.

| Capture | Moving lights per transaction | Windows | Rebuilds | Static refreshes | Actor merges |
|---|---:|---:|---:|---:|---:|
| Oct 16c | 0 | 52 | 0 | 6.70 | 0 |
| Oct 16c | >=3 | 91 | 29.60 | 4.05 | 1.21 |
| Corvega log | 0 | 98 | 0 | 17.45 | 8.00 |
| Corvega log | >=3 | 50 | 18.00 | 17.05 | 18.22 |

Sources are `.reports/2026-10-16c-shadow-lod-exclusion-playtest.log` and
`.reports/20261020-corvega-node-unload/omv-latest.log`. Both predate later
cache and scissor improvements. These are operation counts from different
sessions. Neither capture isolates night or measures current frame cost.

### Implemented producer changes and work bounds

The common shadow transaction owns the root list, candidate indices,
palette journal and caster records. Static signatures and presentation
weights retain their existing ownership. Neither native calls nor retained
depth depend on an earlier frame's camera visibility.

```text
Before
  spatial query -> signatures
  spatial query -> root walk -> material and matrix -> trim leaf
  each dirty face -> scan every record -> submit matches

After
  spatial query -> signatures + ordered root indices
  indices -> root walk -> trim leaf -> material and matrix + face index
  each dirty face -> visit indexed matches in traversal order -> submit
```

- [Static change detection](../omv/src/effects/shadows/pipeline/producer.rs#L162)
  compares aligned identities in traversal order. Unchanged ordering needs
  zero root sorts. A reorder sorts the two snapshots for the merge and copies
  current traversal order back from the borrowed inventory. No third inventory
  is allocated. The form profile adds one 32-bit word per entry in each
  snapshot. The retained actor list already arrives sorted.
- The [signature scan](../omv/src/effects/shadows/native/mod.rs#L390)
  retains up to 32,768 admitted root indices across lights in one 64 KiB
  buffer. Each complete list eliminates one repeated spatial query when
  generating static depth. Ranges follow source indices through physical
  slot reconciliation and reset at rebuild. An unscanned source, exhausted
  buffer or failed optional reservation takes the original query path.
  The exhaustive fallback remains available when the tree is incomplete.
- [Root masks](../omv/src/effects/shadows/native/mod.rs#L1393) use world
  coordinates. Even a zero-mask admitted static root stays in the list.
  [Collection][collection] uses the renderer's camera-relative masks and
  trims unused faces and disjoint scissor bounds before material and matrix
  work. A disjoint branch can terminate early when the pending stack is
  empty, so it cannot free visits for a different sibling. For each axis,
  the larger absolute side is the limiting side plane for both signs.
  [One mask calculation](../omv/src/effects/shadows/contract/mod.rs#L1365)
  shares validation and radius expansion across six faces.
- [Face indexing](../omv/src/effects/shadows/render/mod.rs#L1179)
  adds six 32-bit words per 32 records. For N indexed records, six faces
  inspect six times ceil(N/32) mask words plus the actual matching records.
  Iterating groups and set bits in ascending order preserves submission
  order. Static and actor indexes each request 24 KiB. Unindexed records
  retain the original scan. The index does not combine native draws.
- [Face generation][faces] still clears empty static refreshes and restores
  departing silhouettes. No actor records means no actor merge, target
  bind or depth clear for that merge. Direct draws need no actor rectangle
  projection because they write unscissored and invalidate the backing on
  actor faces. Stationary actor rectangles use the existing aligned masks.
- [Static repair][scoping] can scope all six changed faces when all six
  had valid sampled and static depth at the exact projection. The slot's
  root epoch must also match the committed baseline. Missing changed bounds,
  unmatched observations, uncertain projection and overflow retain full
  repair. The existing successful publication boundary still owns validity.

### Remaining work and evidence needed

**1. Share traversal between overlapping lights.** Count repeated root walks. If that
cost is material, share the hierarchy walk across dirty lights inside the
native journal. A root affecting five moving lights could require one
hierarchy read instead of five. Carry a six-bit mask, minimum radius,
multibound result and visit budget per light. Preserve each light's own
traversal order and [classification policy](../omv/src/effects/shadows/render/mod.rs#L648).
Keep native submission live. If per-light ordering or bounded scratch
cannot be preserved, use independent walks. Compare peak scratch space
and CPU time with the simpler candidate lists before adopting this step.

**2. Repair changed actor footprints on stationary lights.** The
[pose comparison](../omv/src/effects/shadows/pipeline/producer.rs#L1171)
reduces changes to six bits. The [region calculation](../omv/src/effects/shadows/pipeline/map_resources.rs#L384)
then encloses *all* actors on each affected face. On an exact projection
with valid backing, retain the old bound of each changed or departing actor
and project both old and new bounds. Include any changed static area.
Restore that damage from backing, clear depth there, and redraw every
current actor touching it, including stationary actors revealed behind a
departing one. Leave disjoint actors and their pixels untouched. Reuse the
existing conservative leaf planes. Start with one rectangle per face.
Consider separate rectangles only if the saved draws and area pay for
extra submissions. A 128-square repair instead of a full 512-square repair
reduces destination payload from 1 MiB to 64 KiB for that copy.

Before restricting actor redraws further, prove that unchanged fingerprints
also cover presentation visibility and active switch children, and pair
old bounds with the actual successful pixel commit. Verify actor crossing,
overlap, departures, simultaneous door motion, offscreen return and
interrupted writes.

**3. Make occupied moving faces cheaper.** In an illuminated room with
the source in view, all six directions may matter. [Submission][submission]
still binds transforms, geometry data, buffers and native draws for each
surviving caster on each face. First benchmark a rigid opaque vertex/pixel
pair using the exact existing transforms and radial depth, with no skin,
UV, diffuse or clip path. Retain the cutout shader and its 0.2 threshold.
Measure shader switches and compiled work before accepting the split.

If small opaque draws dominate, prototype batching consecutive compatible
rigid triangle lists into shared indexed geometry with a transform per
object. Preserve primitive order, precision and exact per-face membership.
A compatible run of N draws can become one within buffer and constant limits.
This is the larger engineering investment. First prove native buffer revisions,
dirty-flag ownership, draw side effects, device lifetime and bounded storage.
Reject a design that requires synchronous readback or rebuilding the mesh per
light. Keep native submission for every unsupported case. Compare total CPU
and GPU time including preparation, uploads and state changes against the
same captured draws. [D3D9 batching guidance](https://learn.microsoft.com/en-us/windows/win32/direct3d9/performance-optimizations)
supports testing this approach.

**4. Cull directions at the edge of the view.** [Demand today](../omv/src/effects/shadows/pipeline/mod.rs#L1257)
rejects whole spheres. For a partly visible sphere, test each finite cube
face pyramid against both captured frusta. Only exclude a face if neither
view can sample it, including numerical guards, seam ties and the
[four generation rays](../omv/shaders/embedded/shadow_point_accumulate.hlsl#L151).
Cull receiver directions, never just offscreen casters. This offers little
when the light center is inside the frustum. Record potential savings first.

This requires changing the [six-valid-face publication rule](../omv/src/effects/shadows/contract/point_maps.rs#L308).
Track required and physically valid faces separately, prove all consumers
use the covered cameras, and repair before any newly exposed direction can
be read. Unknown views require full coverage. Current [local fog](../omv/src/effects/lighting/atmosphere/passes.rs#L794)
does not sample cubes, although the light epoch can still retain them.
The [clustered shadow approach](https://www.cse.chalmers.se/~uffe/ClusteredWithShadows.pdf)
uses visible geometry. OMV's [current opaque depth](../omv/src/effects/shadows/pipeline/receivers.rs#L30)
arrives after generation. Previous-frame visibility cannot authorize a skip.

**5. Follow the measured bottleneck.** When only projections move, the
[spatial rebuild](../omv/src/effects/shadows/native/mod.rs#L255) can still
repeat its sort. Consider retaining scalar index topology only after
checking exact ordered membership, bounds, index mapping and cache domain.
An order-independent signature cannot validate root indices.

If memory pressure is material,
evaluate a bounded pool of backing cubes assigned only to lights that need
actor merges. Each unused High backing saves 6 MiB. Preserve a complete
direct rebuild path on pool exhaustion and measure first-actor spikes.
If composition dominates, tighten [eye-plane scissors](../omv/src/effects/shadows/contract/receiver_plan.rs#L308)
for spheres outside the eye and benchmark the actual 1/6/12-light shader
variants when choosing batches. The current planner charges a linear cost
and crosses shader widths at 2 and 7 lights. Preserve accumulated energy,
depth keys and filtered edges. The previous [8x8 depth-mask experiment](graphics_fnv_nvr_shadows_engine_contract.md#L8156)
lost to the flat receiver. [Scissor area](https://learn.microsoft.com/en-us/windows/win32/direct3d9/scissor-test)
alone cannot establish shader time saved.

### Measurement and acceptance

1. Capture the same dense exterior by day and night and a crowded interior.
   Keep the build, weather, view, resolution, light limit, quality, sun and
   atmosphere settings fixed across build comparisons. Record a stationary
   view, a repeatable camera turn and walk, and actor or carried-light motion.
   Include a sparse control. Enable the [lightweight shadow log][diagnostics].
2. Align its one-second summaries with Workbench frame time, Shadow maps,
   Shadow composition and Atmosphere. The [map span][timing] covers
   `draw_maps`, including requested cascades. CPU input planning precedes it.
   [GPU samples](../omv/src/world/gpu_timing.rs#L65) occur every eighth epoch.
   For attribution only, repeat with local shadows off and other settings
   unchanged. Separate directional work if active.
3. Before further changes, extend the opt-in aggregates where needed with selected
   and demanded counts, slot replacements, occupied direct faces, full versus
   scoped refreshes, copy area, actor merges, actual rigid/cutout/skin draws,
   and CPU planning/submission time. Associate sampled GPU spans with work
   from the same epoch. Avoid per-draw logging, readback and blocking waits.
4. Replay the shipped planner and D3D9 paths with captured inputs. Require
   identical visible radial depth, nearest-actor merges and final filtered
   pixels for work elimination. Check all tiers, depth directions, seam
   crossings, railings, foliage, skin, camera turns, resets and re-entry.
   Compare median and p95 frame and pass milliseconds over repeated matched
   runs on the target low-end PC. Report timing spread and peak memory.
   The owner confirms visual stability and gameplay performance in the game.

## Interior improvements already implemented

2026-12-08. Scoped draw rejection, sampled-face reuse, narrower actor
restore copies, and the direct cube shader are implemented. The owner reported
improved in-game performance with the combined changes. Work estimates count
eliminated draw submissions, face updates or commands. The original rise from
under 1 ms to over 5 ms has no matching peak-by-operation breakdown in the
available evidence.

Preserve the current light budget, face resolution, caster coverage, alpha
cutout, and same-frame response to light and actor motion. The implementation
order below is based on work the current code demonstrably repeats.

## Evidence

`Shadow maps` covers map generation inside `draw_maps`. Shadow compositing
has its own timer. Ordinary interiors generate local point-light cubes. OMV
already retains stationary static and actor faces, collects each caster tree
once per light, scissors localized refreshes, and retains proven far clears
on empty faces of moving lights. A change in the light origin still requires
rasterization of occupied faces at the new projection. [Timing bracket][timing],
[Scene admission][scene], [Shadow diagnostics][diagnostics].

In the existing October 16c log, the median static refresh rate was 4.26 faces
per transaction and the p90 moving-light rebuild rate was 30 faces per
transaction across one-second windows. All 48,743 recorded projection changes
were position-only. These counts predate newer reuse changes. They establish
that both paths have mattered in gameplay. [Session evidence][diagnostics].

## 1. Skip disjoint caster draws during scoped static refreshes

A scoped `RefreshStatic` or `RefreshSampledStatic` clears and scissors a
rectangle. Every overlapping caster still needs to draw. `point_faces.rs`
computes each dirty rectangle once for face setup and caster collection.
`collect_point_subtree` reuses the geometry bound from admission to clear
disjoint bits from each prepared caster's submission mask.
Derive the four inward clip planes of the dirty rectangle once per face,
using the generation matrix and a conservative raster margin. Test the bound
against those planes and skip only a draw proven disjoint. This avoids
projecting eight corners for every caster.
Retain every unchanged caster that overlaps the cleared region. A missing or
uncertain bound, eye-plane crossing or full-face update uses the existing
submission path. [Face refresh][faces], [Caster collection][collection],
[Submission][submission], [Rectangle projection][regions],
[Existing frustum math][frustum], [D3D9 scissor rules][scissor].

**Work removed.** One native submission and its vertex work for each eligible
record outside the rectangle. Filtering after leaf admission keeps surviving
draws in order and preserves the node visit budget. Pruning ancestors could
let the walk reach nodes that the original budget excluded.

## 2. Keep static-only faces when a moving light stops

A moved source rebuilds the sampled cube directly. The planner commits the
new sampled projection but leaves the static cache invalid. When the light
holds the same projection on the next transaction, `dirty_faces` turns any
partially invalid static cube into a six-face refresh. A face rebuilt with
zero actor coverage already holds current static depth in the sampled cube.
Keep its per-face static signature and mark that face sampled-only, using the
existing ownership state. Treat invalid bits as dirty individually, alongside
changed signatures. A face that receives its first actor must still seed the
full static backing before the actor merge. [Static-cache validity][validity],
[Moving-light plan][point-plan], [Face operation order][operations],
[Moving-face writes][faces], [Backing ownership][regions].

**Work removed.** Up to six static face refreshes per light on the first
unchanged-projection transaction. The bound applies when the prior direct
rebuild produced six actor-free faces and the static signatures still match.
The existing zero-D3D republish route can then handle the whole transaction
when no other map needs work. Continuous light motion still incurs current
projection work. [Republish gate][republish].

**Ownership constraint.** Use the existing complete actor face masks to
identify actor-free faces. Commit validity through the existing successful
D3D transaction boundary. Preserve full repair on unknown actor coverage,
projection changes, deferred or incomplete inputs, failed writes, and cell
or device reset. In particular, a sampled-only bit denotes current sampled
pixels and no current backing on that face. It must never authorize reading
old backing depth. Gate scoped repair on prior static validity for the
surface being written. After a direct actor draw the sampled face can be
valid while the backing belongs to an older projection, and the first
backing refresh must cover the entire face. [Input preparation][producer],
[Current scoping rule][scoping], [Transaction commit][timing].

## 3. Reuse static pixels before stationary actor merges

When the previous sampled face and its static backing are both valid at the
same light projection, restore only the union of the previous actor
footprint and the changed static region. Outside this union the sampled
texels already equal the backing. The current actor footprint still defines
the depth clear and merge scissor. A pending repair uses the complete
previous/current union, and the first actor on a sampled-only face still
requires the full backing save. [Face validity][scoping], [Copy and merge operations][faces].

**Work removed.** Copy area drops by the difference between the two bounding
rectangles. If the previous actor and changed static regions are both empty,
the copy is omitted. Skipping a full 512-square R32F face avoids 1 MiB of
copy payload.

## 4. Specialize the shader for direct depth generation

Static rasterization and direct actor draws select the single-sampler cube
shader once per submission pass. The shader preserves the radial-depth
equation and 0.2 cutout threshold. The retained actor merge and the fallback
use the shared shader. The specialization compiles on the existing deferred
worker and is created with the device's shadow resources. Compilation or
creation failure keeps the shared shader available for every submission.
In the static `ps_3_0` compiler comparison, the direct program uses 26
instructions including declarations, down from 41 in the shared program.
The shared program's instruction stream matches the original. The direct
program has only the diffuse sample site and still uses the cutout kill.
[Cube pixel shader][cube-shader], [Shader inputs][caster-constants], [Face setup][faces].

An opaque-only variant could remove `clip` and the diffuse fetch at the cost
of material-dependent shader selection. Its benefit depends on driver
behavior and the mix of opaque and cutout draws.

The six-face mask now shares scalar setup across the six [face predicates][face-bounds].
Consider SIMD only if that calculation remains a measured bottleneck.

## Static review gates

- Trace each candidate from planner to face operations, D3D state and native
  submission. Account for retained texels, old actor silhouettes, changes of
  light projection, light re-entry, unknown bounds and failed transactions.
- Report eliminated draws or face operations for the eligible path. The
  available evidence supports neither a millisecond forecast nor an FPS claim.

[timing]: ../omv/src/effects/shadows/pipeline/mod.rs#L1036
[scene]: ../omv/src/effects/shadows/contract/mod.rs#L520
[diagnostics]: graphics_fnv_shadows_diagnostics.md
[faces]: ../omv/src/effects/shadows/pipeline/point_faces.rs
[collection]: ../omv/src/effects/shadows/render/submission.rs#L123
[submission]: ../omv/src/effects/shadows/render/mod.rs#L1522
[regions]: ../omv/src/effects/shadows/pipeline/map_resources.rs
[frustum]: ../omv/src/effects/shadows/math.rs
[validity]: ../omv/src/effects/shadows/contract/point_maps.rs#L58
[point-plan]: ../omv/src/effects/shadows/contract/point_maps.rs#L567
[operations]: ../omv/src/effects/shadows/contract/point_maps.rs#L323
[scoping]: ../omv/src/effects/shadows/contract/point_maps.rs#L618
[republish]: ../omv/src/effects/shadows/pipeline/mod.rs#L800
[producer]: ../omv/src/effects/shadows/pipeline/producer.rs#L11
[cube-shader]: ../omv/shaders/embedded/shadow_cube.hlsl
[caster-constants]: ../omv/src/effects/shadows/render/mod.rs#L1297
[face-bounds]: ../omv/src/effects/shadows/contract/mod.rs#L1332
[scissor]: https://learn.microsoft.com/en-us/windows/win32/direct3d9/scissor-test
