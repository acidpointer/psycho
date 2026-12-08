# OMV interior shadow-map performance plan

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

CPU SIMD ranks below draw elimination and cache reuse. The six-face bound
predicate repeats scalar setup that can be shared first while preserving
finite checks, arithmetic order and face masks. [Face predicate][face-bounds].

## Static review gates

- Trace each candidate from planner to face operations, D3D state and native
  submission. Account for retained texels, old actor silhouettes, changes of
  light projection, light re-entry, unknown bounds and failed transactions.
- Report eliminated draws or face operations for the eligible path. The
  available evidence supports neither a millisecond forecast nor an FPS claim.

[timing]: ../omv/src/effects/shadows/pipeline/mod.rs#L958
[scene]: ../omv/src/effects/shadows/contract/mod.rs#L520
[diagnostics]: graphics_fnv_shadows_diagnostics.md
[faces]: ../omv/src/effects/shadows/pipeline/point_faces.rs
[collection]: ../omv/src/effects/shadows/render/submission.rs#L123
[submission]: ../omv/src/effects/shadows/render/mod.rs#L1444
[regions]: ../omv/src/effects/shadows/pipeline/map_resources.rs
[frustum]: ../omv/src/effects/shadows/math.rs
[validity]: ../omv/src/effects/shadows/contract/point_maps.rs#L58
[point-plan]: ../omv/src/effects/shadows/contract/point_maps.rs#L549
[operations]: ../omv/src/effects/shadows/contract/point_maps.rs#L306
[scoping]: ../omv/src/effects/shadows/contract/point_maps.rs#L584
[republish]: ../omv/src/effects/shadows/pipeline/mod.rs#L891
[producer]: ../omv/src/effects/shadows/pipeline/producer.rs#L228
[cube-shader]: ../omv/shaders/embedded/shadow_cube.hlsl
[caster-constants]: ../omv/src/effects/shadows/render/mod.rs#L1211
[face-bounds]: ../omv/src/effects/shadows/contract/mod.rs#L1294
[scissor]: https://learn.microsoft.com/en-us/windows/win32/direct3d9/scissor-test
