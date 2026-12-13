# FNV atmosphere Phase 3 directional volumetric lighting plan

Date: 2026-07-18

Implementation status: implemented and qualified offline using production Rust
and compiled HLSL paths. Game-only images, native integration, startup and FPS
are not established by this qualification; gameplay validation belongs to the
repository owner.

## Screen-space and unshadowed integration

On devices with two render targets and an available paired shader, every
admitted atmosphere medium writes its matching near and far FP16 layers in
one draw. This includes the default screen-space occlusion mode, fog-only
frames, and unshadowed sunlight. The paired shader shares ray, sun response and
projected shaft setup. The radial visibility, endpoint integration, near/far
depth weights, and final composition still use their existing inputs and
formats. RT1 is detached before local-light additions or composition. Devices
without the paired program retain the sequential path.

Screen-space shafts with atmosphere composition use five draws instead of
six. Fog-only or unshadowed composition uses three instead of four. These
counts cover depth reduction, any projected shaft draws, integration and
composition. They exclude local-light additions. The offline test runs the
full effect in both modes with fog, sunlight, mixed depths and all quality
tiers, and compares the final FP16 color and alpha.

## Full-resolution composition work

The existing composition draw shares the depth decode scale and reciprocal
match tolerance across its four reduced-resolution taps. Point-clamp sampling
keeps the edge taps on the same texels. When the reduced depth endpoints are
identical, the tap uses only the near layer. Integration publishes the same
base medium at both endpoints and local lights add only to the near layer for
that interval. Mixed-depth taps still sample and blend both layers. Alpha and
the debug view's widest accepted depth span remain part of the composition
contract.

The released shader family uses the same two layer textures and pass graph.
The compositor's shared-depth path issues up to four fewer half-float layer
fetches per output pixel. Compiled Shader Model 3 work is bounded at 325
instruction tokens and 14 texture instructions for the mixed-depth path.

## Shared underwater-publication dropout (2026-10-20)

The owner reports random sustained directional-light disappearance in every
occlusion mode, including `off`. Occlusion-specific shaders cannot be the sole
cause. The earlier directional-source retention does not close this report.

Existing runtime evidence proves a separate whole-atmosphere bypass. In
`.reports/20261020-corvega-node-unload/omv-latest.log`, lines 265-267 show
current world depth at epoch 6392 with valid camera, transform, world color,
sky and exterior state, but water publication still at epoch 6391. Integration
changes to `underwater_unknown` and composition to `integration_unavailable`.
Integration stays at draw 3202 while world/depth transactions continue; the
first returning ready draw is 3203 about 16 seconds later. The world
transaction's `applied` count alone therefore does not prove atmosphere drew.
Another outage lasts about 15 seconds. These observations are not a new
diagnostic run or a timestamped
identification of every disappearance in the owner's current report.

The supported executable confirms the mechanism: water classification is
published only at the three hooked `SetWaterShaderUnderwater` calls. The
optional water/reflection producer can return before reaching those calls,
while world rendering continues. Requiring that producer's epoch before
rendering any atmosphere makes its omission disable sunlight, fog and local
volumes in all directional-occlusion modes. Retaining sun color/direction
cannot repair this independent gate. The log's `sun=false` is the separate
projected `SunFrame` availability, not proof that world-space sunlight is off.

`backend/fnv.rs::underwater_frame` now preserves an available same-epoch native
publication. If that publication is missing, the hook group is available, and
the requested epoch is current, it reads the same native classification
inputs directly: player parent cell, forced-underwater byte, World camera Z,
and cell/worldspace water height. It never carries an older water value into
a new epoch. Null/unreadable/nonfinite inputs remain unknown. There is no new
hook, engine call, global owner, allocation, lock, shader change or diagnostic.

The native predicate and sentinel/layout proof, including exact disassembly,
are retained in
`analysis/radare2/output/omv_directional_dropout_native_contract_20261020.txt`.
The owning water contract and acceptance boundary are in the
[Phase 2 implementation document](graphics_fnv_volumetric_fog_phase2_implementation_plan.md#water-publication-independent-classification-2026-10-20).
The current native read requires the actual game address space and cannot be
executed by the offline suite. Qualification therefore uses the OMV native
integration exception, existing offline gates and the supported release build;
it does not claim a gameplay/image result. No generated scene or mocked native
memory fixture establishes the reported transitions.

## World-occlusion source decoupling (2026-10-16)

The directional sun contribution no longer implicitly activates the native
four-cascade EVSM shadow producer. `VolumetricLightingConfig` gains
`directional_occlusion` (`screen_space`, `cascades`, `off`); the shipped default
is `screen_space`.

- Only `cascades` sets `REQUIRE_DIRECTIONAL_SHADOWS`
  (`fnv_world_pipeline.rs`), so `screen_space` and `off` never admit the
  producer, its 2048-squared four-cascade static atlas, or its per-frame actor
  overlays.
- `screen_space` reuses the pre-existing reduced-depth projected shaft field
  (`draw_shaft_mask`/`draw_shaft_radial`) and its documented screen-space view
  limitations; `off` retains base directional in-scattering with no shadow
  occlusion; `cascades` keeps the retained world-field march unchanged.
- Surface Sun Shadows remain independent and still produce cascades through
  `directional_enabled_for` when the user enables them.
- The new control is serialized only by the explicit TOML writer
  (`save_embedded_effect_config`) and is intentionally absent from the frozen
  schema-one generic preset payload, following `local_lights_fade_seconds`.
- Offline gates: the requirements test proves shipped defaults request no
  directional world shadow and only `cascades` does; the config test proves the
  default, bounds, shipped-file parse, and preset exclusion; the option-ABI
  test proves `directional_occlusion` occupies its own register (7, relative row
  4) without overlapping the existing environment/sun registers.

This removes the forced producer cost; the owner's reported directional-light
FPS loss is a runtime observation and this change makes no FPS claim. The world
cascade god-ray appearance and screen-space fallback appearance were not run in
game.

## Offscreen-sun shaft continuity (2026-12-12)

Owner report: screen-space godrays faded smoothly but disappeared a few
degrees after the sun left the screen. The cause was the shared projection
weight. `project_world_direction` faded the atmosphere radial field to zero
once the projected sun was 12% of the viewport beyond an edge. At a
90-degree view, that is about 6 degrees of camera turn. The shipped default
(`directional_occlusion = "screen_space"`) multiplies directional
in-scattering by that field, so the shafts vanished while the base haze glow
remained.

Behavior:

- `SunProjectionFrame::projection_fade` depends only on the view-axis cosine.
  It is one for every forward sun and falls smoothly to zero only as the
  cosine drops below 0.12, about 83 degrees from the view axis. That is
  where the perspective projection approaches its singularity. It is the
  facing weight the legacy Sunshafts pass already used, so that pass is
  unchanged.
- `resolve_projected_shaft_light` admits the radial subpass for any forward
  sun with a nonzero weight. A sun behind the camera still has no field.
- `atmosphere_shaft_radial.hlsl` clips each pixel's march to the viewport
  boundary along the projected sun direction, as Sunshafts already does. All
  samples read visible depth instead of mostly unknown offscreen texels. An
  onscreen sun gives a unit clip scale and the unchanged step. Offscreen
  geometry remains unknown and is never treated as opaque.
- Angular falloff away from the sun comes from the existing directional phase
  term in integration. No additional artificial fade is applied.

Limits: this remains a screen-space field. Geometry that has left the screen
casts no shaft. Its contribution shrinks continuously as its visible footprint
leaves the viewport, so no history target is needed. The legacy Sunshafts
receiver radius was not converted to an angular radius. Its image-plane
distance already reaches farther off-center than the equivalent angle would.

Cost: the mask and radial passes now also run while a forward sun is
offscreen, at the same cost as an onscreen sun. The radial variants add 13
per-pixel instruction tokens outside the unchanged sample loop.

Evidence: the GPU regression
`screen_space_godrays_continue_after_the_sun_leaves_the_viewport` runs the
complete shipped atmosphere path. It places a central blocker and a sun at
the right edge and at 1.3, 2.0 and 4.0 frustum half-widths, the last 31
degrees past the edge. It requires a blocker wedge on the side away from the
sun and no darkening toward the sun. The unchanged code produced the wedge
only at the edge and exactly zero contrast beyond it. The CPU projection test
requires full weight beyond all four edges and a corner, and a fade only near
the singularity.

Runtime acceptance is pending. Outdoors in daylight with Volumetric Lighting
on, look toward the sun through trees or buildings, then turn slowly until
the sun is well off screen. The rays should stay and weaken gradually. They
should not vanish within a few degrees. With the sun on screen, rays should
look unchanged.

## Directional source availability (2026-10-18)

Root cause of the owner-reported temporary "directional sun light off while the
toggle is on", reproduced in both the pre-screen-space world-field era and the
current `screen_space` source: the directional contribution is a fail-closed
`Option` chain with no retention. `resolve_directional_scattering` requires a
`NativeSkyFrame`, and `read_native_sky_frame` returned `None` for the entire
frame if any one independent native read failed. Options removed by that gate
include the sun node/direction, daylight times, the player-cell exterior read,
the renderer depth-clear value, and all five sky colors. Any transient failure
therefore removed the complete directional term until the next successful read,
while the separate fog/environment path could keep rendering.

Three defects were corrected:

- The directional and disk sun colors (`Sky +0x6C/+0x78`) are documented
  Reloaded-derived candidates, yet `read_native_sky_frame` treated them as
  mandatory and rejected the whole frame when one was momentarily uninitialized.
  They are now sanitized to a finite bounded value; the mandatory direction,
  daylight, exterior, and depth state stay strict.
- `resolved_exterior_sun_color` aborted on the first non-finite candidate
  instead of falling through to the next source. Invalid candidates are now
  skipped; an invalid disk contributes no delta instead of removing the sun.
- The sky frame re-read the player-cell exterior state with a strict duplicate
  while the atmosphere's `material_state` used the lenient read. The sky frame
  now shares the exact `material_state` read, so the two cannot disagree during
  a cell/streaming transition.

A retention now preserves the last valid directional source across a transient
native-sky failure with no timer: it holds until the engine proves a no-sun
state. It applies only when the independent material state still reports an
outdoor, non-underwater player and the sky was either unavailable or did not
prove an exterior night; a proven interior, night, or underwater state clears the
contribution immediately. Holding the last observed sun is the least-wrong
answer while the engine cannot report the current one, and it removes the
remaining on/off that a fixed grace window left behind when the native outage
outlasted it. Fog and local-light state are unaffected. The retention is pure CPU
state; it adds no hook, worker, TLS, lock, allocation, or engine read.

Offline regressions:
`directional_scattering_survives_an_invalid_optional_sun_candidate` fails on the
previous resolver and passes after the fall-through;
`retained_directional_source_survives_a_transient_outage_and_clears_on_a_valid_state`
and `directional_transient_detection_ignores_valid_interior_and_night_states`
cover the bounded retention and its clearing conditions.

Open research item, not changed: the direction source reads the candidate root's
local translation (`Sun-root + 0x58`) and normalizes it, while the
executable-proven vanilla sun path reads the vtable-slot-`+0x4` root's world
translation (`+0x8C`) and projects it against the camera. If a transient zero or
stale local transform is the actual trigger, switching to the proven
world-translation contract is the follow-up; it needs the same run-time evidence
as the original report.

## Opacity contract and per-frame work

The world-shadow field's 8/12/20-step budget now follows Shaft Quality
independently of Fog Quality. The previous c42.z upload used the fog sample
count and could charge a different directional tier than the selected one.
The projected fallback retains its separate 24/40/56-tap budget. The production
GPU gate deliberately uses different fog and directional tiers, then compares
the field with the requested directional-tier binding.

Common atmosphere resolution includes the active directional tier and promotes
for local quality only when usable local volumes actually contribute. An empty
local inventory no longer forces a Performance fog/directional draw from
quarter to half resolution. A real D3D9 target-dimension gate covers this case
and higher directional tiers. Both resolution profiles are retained after first
use so camera admission changes reuse their exact resources. A viewport change
invalidates both; device reset drops their owner. Format payload is 20 bytes
per reduced pixel: at 3440x1440, half resolution is about 23.62 MiB and quarter
resolution about 5.91 MiB. Both resident profiles cost about 29.53 MiB; only
profiles actually used are allocated, excluding driver allocation overhead.
The spare profile occupies the released
local-selection array slot with identical size/alignment, preserving the lazy
world owner's inline footprint.

Lighting-only field samples skip the height exponential when height density is
zero. The unchanged varying-height/noise path remains covered by production
GPU field parity and the existing instruction/texture budgets. Controlled
GPU field timing does not measure the complete native shadow transaction.
Directional demand still activates the four-cascade EVSM/actor producer even
when surface sun shadows are disabled. The owner's reported 100-120 to
75-95 FPS drop has no per-pass capture proving its individual cost split, so
offline results do not establish recovery of that reported game FPS loss.

The directional path now reuses the complete common reduced-depth interval.
With quarter-resolution atmosphere, field generation reads that existing
packet and submits no second depth reduction. With half-resolution atmosphere,
four encoded RG packets are reduced to the quarter-cell minimum and maximum.
Monotone encoding and FP16 rounding preserve the original interval, including
partial cells at odd viewport edges. At 3440x1440, field-depth reads fall from
4,953,600 full-depth samples to 1,238,400 reduced samples for the half profile;
the quarter profile removes all 4,953,600 duplicate reads.

Capable devices write the existing near and far atmosphere targets together
with MRT. The paired program shares ray setup, source response and four field
fetches, while retaining separate endpoint depth weights, density/noise
integration, scattering and extinction. Equal endpoints reuse the near result.
RT1 is detached before local additions or composition, and sampler aliases are
cleared before attachment. The two outputs retain their dimensions, FP16
format and later local-light/composition order. Devices with fewer than two
targets or an unavailable paired program retain the complete sequential path.
The sunlight chain requires five draws with half atmosphere and four with
quarter atmosphere, compared with six previously; these counts include common
depth, field depth, field generation, atmosphere integration and composition.
Local-light additions and native map production are separate, unchanged costs.

Uniform field admission follows the actual zero height/noise coefficient
uploads. Its segment extinction is invariant along each ray, so the uniform
program evaluates it once before each endpoint march rather than at every
midpoint. The general program retains varying height and noise. Both programs
use the original 8/12/20 midpoint distributions, EVSM/actor coverage, cascade
blending and transmittance recurrence. Cascade cursor variants were rejected
because they exceeded the SM3 register or instruction budget; the existing
four-map evaluator remains the accepted path.

Compiled instruction/texture/byte budgets are 56/4/1064 for encoded interval
reduction and 1114/7/16740 for uniform field generation. Paired atmosphere
budgets are 1229/23/19072, 1446/31/22424 and 1880/47/29128 for Performance,
High and Ultra. The general field and ordinary atmosphere retain their previous
budgets. Qualification covers compiled SM3 registers, samplers, prohibited
operations and balanced flow control alongside actual GPU pixels.

Native sun motion previously blended ten percent toward each quantized target
on every frame, while map refresh compared against each map's rendered sun.
Those intermediate directions repeatedly invalidated projections and prevented
same-direction strip scrolling. World-volume demand now admits one quantized
target for the whole retained family and holds it until every map's angular
error is below the existing half-texel refresh threshold. Small subsequent
native changes wait for completion; discontinuities above five degrees still
bypass the hold. Surface-only shadows retain their previous smoothing. This
intentionally changes the world-volume rotation cadence to completed quantized
generations. Mandatory coverage refreshes, the one-quality-map scheduler,
per-map matrices/origins/sun pairing, atlas resolution and MSAA remain intact.

Additional programs occupy existing bytecode-vector slots. Device-only boxed
program pairs retain the released handle size/alignment and die on reset;
the cached MRT limit replaces an unused scalar slot. No configuration field,
static owner shape, TLS, worker, hook or preparation/handoff order is added.
Shader preparation still runs through the established worker and cache.

The retained production shader oracle covers the complete changed pass chain,
all quality tiers, both atmosphere profiles, odd viewport edges, depth modes,
sky/thin-depth intervals, filtered EVSM/actor maps, camera rotations and
independently retained map origins/directions. Existing field and small-layer
absolute tolerances remain enforced. The larger colored layer/composition
comparison permits at most one FP16 storage step, accounting for quantization
at larger color exponents. These are controlled production-shader fixtures,
not a reproduction of a supplied gameplay frame. Complete-chain GPU timings
exclude native caster traversal, map rendering/resolves and engine integration;
neither those timings nor deterministic work budgets establish game FPS.
An isolated complete-chain comparison at a 1024-square viewport, covering all
tiers and the same open/mixed-depth, actor, fog/noise and retained-map cases,
measured a candidate/reference GPU-time ratio of 0.805. This measures the shader
chain's cost reduction and does not attribute the owner's remaining FPS loss.

The owner accepted the bounded solar halo but reported weak godrays and severe
remaining directional-light cost. The directional request activates the common
native shadow producer even with surface sun shadows disabled. Its workload
includes actor overlays, resolves and a world-field march; optimizing only the
far atmosphere layer cannot remove those costs.

The scene-post opacity contract is explicit: the world publisher estimates
horizontal transmittance, and `atmosphere_visibility()` returns `1 - T` for the
current render epoch. `FrameInputs` and shader c15 carry that opacity unchanged.
Composition uses opacity directly. Subtracting it from one again inverted haze
response. The production GPU regression derives the estimate through
`AtmosphereSettings`, requires stronger bands for doubled medium density,
substantive default contrast, bounded affected area, neutral open sky and exact
first-person receiver exclusion. The accepted halo phase and native disk policy
remain unchanged. Exposure 0.85 passes this corrected production estimate;
raising exposure to conceal the inverted contract is unnecessary.

The owner's live Borderlands 2 references (`.reports/godrays_ref1.png` through
`godrays_ref6.png`) establish continuous soft shadow wedges through bright haze,
especially in references 3, 5 and 6. They do not establish that game's shader
equations. Additive edge highlights do not satisfy this visual requirement.
The production regression now requires visible contrast throughout a strip
beyond an off-axis weapon silhouette, alongside neutral open sky, unchanged
weapon pixels and the existing bounded-area requirement. The unchanged path
failed that continuation criterion.

The normalized radial kernel tapers quadratically toward the source endpoint
instead of increasing endpoint weights. This prevents a tiny source-center
blocker from becoming a broad common shadow when contrast is strengthened.
Composition doubles its shadow calibration and applies smooth falloff to a
cubed distance coordinate, retaining the same outer admission radius and 0.46
attenuation cap. Output remains multiplicative, hue-preserving occlusion with
unchanged alpha. Exposure and preset values remain unchanged. No draw, target,
depth read, diagnostic or directional-light producer work is added.

Native skin constants retain c9..c62 and the existing three-row bone ABI.
Each partition gathers a complete finite block and submits it in one D3D call,
rather than one call per bone. Supported 18-bone partitions therefore use one
constant upload per submission instead of eighteen, with identical register
contents. `CalculateBoneMatrices` may grow native storage, so the matrix pointer
is read again after that helper before copying rows. Existing native cache-stamp
and renderer-state restoration remain mandatory.

Actor preparation and copied bone blocks are memoized only inside the existing
serialized native journal. Type/material classification and complete partition
validation are invariant across its actor overlays; each cascade still repeats
its own bounds, visibility, projection, rebasing and rendering. Copied bone keys
include the partition entry, skin, native matrix revision/storage, both exact
camera origins and row count. A shared skin's transform change advances the
revision. Cache capacity exhaustion takes the original preparation/gather path
without allocating or removing a caster. Cache ownership is device-resource
scratch allocated after DeferredInit. Two 4096-slot tables retain actor metadata
and copied bone windows, with at most 2048 admitted keys each; this adds roughly
four MiB of bounded CPU storage, not a GPU target. No static, hook, configuration layout,
TLS, preparation worker or admission lifetime is added. Journal closure makes
all retained scalar keys inaccessible before the native tail resumes.

The world-field shader exits empty covered intervals before marching. Cascade
border contribution rejects outside and zero-weight samples before reading
moments. Production orthographic W is exactly one. Each march transforms its
ray direction into all four cascades once, then evaluates affine projected
positions at the unchanged midpoints. The height exponent is similarly hoisted
with its original per-sample clamp. Nonnegative density/step contracts remove
redundant lower clamps. Static/actor coverage, samples, noise, blend equations,
resource dimensions and MSAA are preserved. The world-volume sun generation
cadence now follows the completed-target policy described above.

Released-versus-current production GPU field comparisons retain the existing
FP16 tolerance across quality tiers, directions, camera origins, actor maps,
height density and noise. The explicit GPU benchmark uses actual 1024-square
depth inputs and 256-square field targets, covering open and mixed intervals;
it adds no runtime diagnostics. The skin benchmark executes actual D3D9 uploads
and the register check reads the real device window. Neither benchmark measures
native caster gameplay or establishes a total game FPS improvement.

### Copied skin results inside the producer

The mutable native skin cache is not a per-geometry cache. For a shared skin,
an A/B/A sequence with different geometry transforms advances OMV's native
matrix revision on each switch and invalidates copied partition lookup keys.
Repeating that sequence in another actor overlay can therefore repeat the
complete native bone calculation and row gathering. The renderer frame stamp
is still not an animation generation.

Each existing transaction-local geometry entry now retains the input identity
and output provenance of its own native calculation. Admission requires the
same skin, partition, exact 13-word world transform and both camera origins,
plus a complete copied block for every currently enabled partition. It restores
the original c0/c9 register payload and native normalize byte while continuing
to submit every geometry for each admitted map. Missing/incomplete packets or
full tables retain native calculation and gathering. Nothing is reused across
journals or presentation frames, and native matrix storage is never dereferenced
on a copied hit.

Copied GPU output does not replace native matrix ownership. A following
uncached geometry must establish its own native calculation. If the final
copied draw names a different transform from the native allocation's last
writer, journal closure recalculates that one final transform before restoring
the original stamps. This preserves the sequential path's final native matrix
contents, including an original current-frame mode-three stamp. The supported
helper's mode-three path consumes the copied NiTransform and existing skin
inputs without GPU constant setup; its normalize setter writes only the
journaled byte. Direct binary evidence is preserved in
`analysis/radare2/output/graphics_fnv_shadow_skin_copy_reuse_contract_20261012.txt`.

For shared skins with complete copied blocks, displaced native preparation and
gathering follows unique geometry input identities within the journal instead
of every map submission. An unchanged native owner retains its existing cheap
helper/cache path and avoids the additional partition-readiness walk.
Closure may add one final-owner calculation per skin whose final copied draw
differs from its last native writer. Projection checks, partition draws,
constant uploads, map dimensions, MSAA, resolves and actor coverage remain.
The fixed device-created tables add at most 776 KiB of CPU payload; their
capacities and all inline pipeline owners remain unchanged. No render-time
allocation, new worker, hook, configuration field or GPU target is introduced.

The offline boundary test restores actual D3D9 bone registers after intervening
geometry for every supported partition size and rejects unfinished, stale and
origin-mismatched blocks. It does not execute native actor calculation or
measure gameplay. Native integration, startup, image behavior and the owner's
remaining FPS loss are unmeasured.

The default High varying-density field was also evaluated independently of
the uniform fast path. Exact sample packets retained pixel parity but increased
complete field cost in the controlled GPU workload; their additional FP32
traffic and draws were rejected. Exact zero-bound shortcuts saved work chiefly
under fully covered actor shadows, gained little with empty/partial actor maps,
and failed the larger-resolution performance gate. Actor-free specialization
failed the existing pixel tolerance at 1920x1080. None of these candidates is
shipped, and the accepted world-field sampling/equations remain unchanged.
Receiver-demand pruning must still use the actual retained map and consumer
camera, with full fallback when that context is unavailable. A producer camera
captured before the later world context is insufficient authority to remove
casters or reuse depth-ended ray integrals.

## Bounded rays and directional scattering

The owner reported broad weapon/building occlusion, lost openings, vertical
viewport gating, excessive directional solar glow and directional-light cost.
Affected game image inputs are unavailable. The owner explicitly authorized
actual production GPU fixtures and behavioral checks for these intentional
shader changes; fixture results are not matching game-image reproduction.

The independent scene-post sunshaft pass retains five draws and half-resolution
intermediates. Its mask averages openness over four point-sampled source depth
texels, including first-person coverage. It never averages hardware depth or
dilates the weapon. Vector arithmetic keeps this reduction cheaper in compiled
instructions than the former dilated single-pixel mask. The radial integral
carries fractional missing visibility directly; the former exponential gain
turned a small source-center blocker into nearly full-screen darkening.

Longitudinal reconstruction remains nine taps. Transverse reconstruction uses
three taps, with openness guidance to prevent opaque walls from filling an
opening. Its support is two full-resolution pixels on either side instead of
eight. The mask sampler is rebound after target changes and cleared before the
next mask draw to avoid render-target feedback. Both filters and marching use
the same viewport-clipped endpoint while preserving the projected sun direction.

Forward offscreen sun projections remain admitted. Viewport-edge fades are
removed; the remaining fade protects the forward-projection singularity.
Clipped radial sampling never interprets unknown offscreen pixels as opaque.
The existing aspect-correct receiver radius still bounds output. CPU admission
rejects zero strength/exposure/force and offscreen positions whose receiver
radius cannot reach the viewport before resource creation or draws. Debug-mask
output retains its separate radius admission.

Sunshafts remain artistic modulation of scene-post sky/fog receivers, with
exact first-person receiver exclusion. This stage has no isolated solar RGB
buffer. The correction weights occlusion by shared haze opacity rather than
amplifying it by one plus transmittance; it does not claim physically isolated
attenuation of sunlight. Finite-depth window illumination belongs to the
existing world-shadowed directional medium, because a screen-space sky mask
cannot reconstruct the sunlight path behind an opening.

Directional scattering uses a normalized isotropic/HG mixture. For HG peak
`p=(1+abs(g))/(1-abs(g))^2`, its HG weight is `1/p`. Both component phases
integrate to one, so the mixture preserves angular energy and bounds the
FourPi-scaled peak below two. The resulting isotropic carrier remains visible
away from the sun. The native sky retains ownership of solar haze and the disk;
local volumetric lights now share this normalized phase policy. Directional
mixture weight is computed once per integration/debug pass in existing constant padding, with no
configuration-layout, owner or shader-preparation lifecycle change.

A completed near-layer atmosphere pixel is reused by the far integration when
the production reduced-depth endpoints are exactly equal. The point-sampled
near texture uses `s4` only in the ordinary integration program; the world-field
program retains its static atlas at that slot. Equal endpoints have identical
ray, noise, sunlight and visibility inputs. Mixed-depth cells keep the full far
integration. No tolerance, depth collapse, lower resolution, smaller sample
count, extra target or pass is introduced. Far reuse precedes local-light
addition, so local lights are not counted twice.

The world-only EVSM bleeding denominator is already at least 0.2 for all four
published bleed values. Removing its redundant epsilon maximum preserves the
released GPU field pixels. The fixed producer atlas, four-sample actor targets,
actor admission, static cache, and world sample counts remain unchanged. Their
cost is not measured by the sky-layer benchmark, and total game FPS remains
unresolved.

OMV Default 1.4.0 and shipped working defaults retain medium density, intensity,
anisotropy, quality and local-light calibration. Sunshaft exposure is 0.85,
directional shaft strength is 1, and the additional solar-disk boost is 0. The
preset remains schema one with identical field names, types and positions;
Current Look is not automatically overwritten. Select the new preset to apply
its numerical calibration.

Offline behavioral coverage includes narrow world/weapon blockers, unchanged
weapon receivers, opening coverage in both depth modes, open-sky neutrality,
top-edge continuity, directional brightness/off-axis visibility, local-light
visibility and released near/far GPU pixel comparisons at every quality tier.
The released shader fails the same explicit GPU-query sky-layer work benchmark.
The benchmark isolates the 512-square High far-layer integration, not native
caster traversal, atlas generation, total frame time or gameplay FPS.

Compiled budgets are intentionally changed only where new coverage, clipping,
mixture or reuse behavior requires work. Mask budgets tighten to 191 instructions,
8 texture instructions and 3292 bytes, versus the former 355/6/5800. The two extra
reads preserve four world and four weapon texels. Radial budgets are 196/1/3228
for viewport clipping. Blur is 174/15/2812 statically; its uniform per-pass branch
executes nine longitudinal or six guided transverse texture reads, versus nine
in each released pass. Compose tightens to 358/5/5944. Integration budgets are
825/16/13228, 934/20/14916 and 1152/28/18292 for 8/12/20 samples. The 27 extra static
instructions and one texture instruction admit bounded phase and exact reuse;
shared-depth far pixels execute the short copy path instead of integration.
World-field budgets tighten to 1414/13/21172. Shader-model/register limits remain
mandatory; the rejected cascade-unroll candidate exceeded SM3 temporaries and
is not shipped.

## Shared medium and authored emitter correction

### World-space sunlight shadowing

Directional haze now borrows the existing four-cascade static EVSM4 atlas and
three actor overlays from the common shadow producer. The existing world
requirements word requests this producer whenever enabled directional lighting
has a nonempty shared medium, positive intensity and positive shaft strength.
This also covers medium supplied by fog. Surface Sun Shadows remains independent:
the surface consumer masks its copied publication with that receiver setting.
No configuration field, static owner, hook or startup initialization is added.

The stack packet retains three COM textures, rebases the published matrices to
the consumer camera origin, and carries cascade splits and actor crops. Busy,
missing, stale, reset-generation, wrong-device or mismatched-sun publications
are rejected. One retained packet serves both near/far integrations. Existing
world state restoration covers the additional samplers and constants.

The prepared shaft-mask slot now owns a combined world-field/projected-mask
program, preserving the bytecode static's layout and preparation lifecycle.
The existing quarter-resolution targets are reused: radial stores the full
4x4-cell near/far reduced depth, and mask stores FP16 blocked-scattering amounts
in RG plus log-depth interval keys in BA. This promotes mask from RG16 to RGBA16
without adding a target. The ordinary near/far haze targets retain their quality
resolution. One quarter-resolution reduction and one field draw precede haze.
Equal near/far ray intervals inside the atlas share one march.

World-field generation binds static/actor maps at `s4..s6`, matrices at
`c18..c33`, texels/actor admission/crops at `c35..c40`, and admission/strength/
8,12,20 sample count at `c42`. The haze consumers read only the retained field at
`s2`, with its dimensions at `c43`; four point-sampled, spatially weighted taps
match the production near/far depth intervals. Depth tolerance follows the
existing composition policy (256 world units or 2 percent at quarter scale).
The consumer subtracts blocked scattering from its existing total energy.
Extinction, native source color and native sky response remain unchanged.
The directional phase is the bounded mixture described above.

Atmospheric actor admission uses the actual light frustums rather than the
surface receiver's camera-forward depth intervals. An actor behind the view
camera can still cast a shadow through visible haze. All intersecting
actor-capable maps are admitted; the LOD profile still excludes actors.
Surface-only admission retains its view-depth and blend-neighbor policy.
Requested and retained projections both participate in planning, and overlay
selection is recomputed against the actual completed static map family. Each
retained projection is paired with its own generation origin.

Directional planning, crop bounds and overlay root submission reuse the
existing active-actor snapshot also used by point lights. Root collection
already copies validated absolute bounds; the directional path no longer
rereads native bounds or scans the complete static-root list for every actor
crop and overlay. Borrowed identities remain confined to the common-shadow
invocation and the reusable vectors are cleared on restoration. Invalid or
incomplete snapshots retain conservative full-projection overlays and the
complete root traversal. Child visibility, presented equipment and hidden-head
rules remain unchanged. This producer correction changes no resource format,
resolution, preset, configuration layout, static owner or startup boundary.

The volume lookup consumes only published orthographic cascade matrices.
Cascade fitting, actor cropping and camera-origin rebasing preserve the W
column `[0, 0, 0, 1]`. World-field sampling therefore uses projected XYZ
without the unreachable positive-W rejection. Reciprocal evaluation remains:
removing it changed noisy mixed-depth fixture pixels beyond the existing FP16
acceptance tolerance, despite the mathematical W invariant. Sample positions,
coverage blending, EVSM comparisons, density and composition remain unchanged.
The retained arithmetic costs more than the rejected division-free candidate
but preserves fixture quality. Compiled world-field instructions decrease
from 1463 to 1415; texture operations remain 13. This does not reduce atlas
allocation or marches.

The owner explicitly authorized production-fixture A/B qualification for this
behavior-preserving shader optimization despite unavailable game captures.
The frozen original production HLSL is retained under `omv/shaders/tests/`.
The fixture executes production depth reduction, field binding and integration
with production-fit orthographic matrices, FP16 EVSM/actor textures and pixel
readback. It covers quality tiers, changed camera orientation/origin, sky and
mixed depth, actor coverage, height density and noise. This establishes fixture
pixel equivalence, not matching game-image reproduction or gameplay speed.

Correct world admission can activate more actor overlays than the old
camera-depth policy. This fixes missing caster coverage; the scalar snapshot
optimization does not prove a reduction in total GPU time. The owner's FPS
loss and remaining static-scenery ray disappearance remain unresolved.

World lookup selects the finest actual projected map containing each sample
and blends to coarser maps at their boundaries. It no longer rejects a sample
by a camera-depth split. Ray extent is clipped against the outer orthographic
atlas's real XYZ box, replacing the split-distance/view-cosine cutoff. EVSM4 and
actor coverage follow the surface receiver contract; bilinear resolved moments
omit that receiver's extra three-tap edge refinement. Samples outside published
coverage remain lit. Natural phase brightness remains angular. Missing maps
retain the projected fallback and its viewport limitations; legacy scene-post
shafts also remain screen-space. Debug shaft-mask views describe that fallback,
not the world field. Game-only image behavior has not been executed.

The existing directional producer and caster work remain required even with
surface Sun Shadows off. Its static atlas alone is 128 MiB; its additional work,
resolve, depth, actor and strip resources remain. The field mask promotion adds
four bytes per quarter-resolution pixel (about 0.49 MiB at 1920x1080).
At default High quality and 1920x1080, the old two half-resolution marches used
12,441,600 shadow steps. The quarter field uses at most 3,110,400 steps, or
1,555,200 when both intervals have the same atlas extent. A sample tests up to
four static maps and three actor maps plus density noise, with early exit once
covered; the older blend tested up to two static/actor maps plus noise.
Haze now uses four field reads instead of a repeated atlas march. Field
reconstruction uses the documented low-resolution/depth-aware approach:
[NVIDIA, Fast Flexible Physically-Based Volumetric Light Scattering](https://developer.download.nvidia.com/assets/gameworks/papers/Fast_Flexible_Physically-Based_Volumetric_Light_Scattering.pdf).
These bounds describe deterministic work, not measured GPU time or FPS. The
owner's 30+ FPS loss is a runtime observation; attribution between producer,
field integration and driver cost remains unresolved without runtime timings.

Screen-space radial sampling has documented view limitations:
[NVIDIA GPU Gems 3, chapter 13](https://developer.nvidia.com/gpugems/gpugems3/part-ii-light-and-shadows/chapter-13-volumetric-light-scattering-post-process).
Directional shadow maps are also the sunlight-occlusion source described by
[Epic's Sky Atmosphere documentation](https://dev.epicgames.com/documentation/en-us/unreal-engine/sky-atmosphere?application_version=4.27).

This correction replaces the July independent lighting optical-depth floor
with a minimum in the shared extinction field. Scattering and extinction now describe one medium:
`directional_amount = (1 - transmittance) * scattering_albedo`, using the same
uniform, height and noise optical depth that produced transmittance. When
lighting or local lights are enabled, uniform extinction is the maximum of
active fog density and lighting medium density. This aerosol lower bound also
feeds the local-light integrator; enabling height fog cannot remove it. With
fog inactive, lighting density supplies uniform extinction and unit albedo. The normalized HG phase and established
`4 pi` engine-light conversion remain, as does off-screen base scattering.
This follows the extinction/scattering distinction in
[PBRT's volume processes](https://www.pbr-book.org/4ed/Volume_Scattering/Volume_Scattering_Processes).

The projected fallback's shaft visibility retains the accepted
`lerp(1, exp(-12 * blocked_fraction), edge_fade * strength)` curve. This is
an artistic screen-space occlusion estimate, not physical optical depth.
Moving strength inside the exponential removed its neutral component and
crushed world rays; replacing the curve with linear coverage weakened the
thin-occluder response established by the July runtime correction. Zero
strength remains identity. Stable stratified taps stay inside their path
segments instead of stepping beyond the sun endpoint.
The 24/40/56-tap quarter-resolution variants and two shaft passes remain.

Disk boost reads the authored disk texture through the native geometry UV map,
replacing the fixed angular lobe. Integration uses sampler `s3`, maps `c15..c17`;
debug uses `s5`, maps `c12..c14`. The last map component carries native visibility.
One owned packet serves both near/far integrations; debug obtains its own only
when needed. A missing packet zeroes disk enhancement, never base scattering.
The existing pre-alpha phase, layered FP16 targets, medium composition, native
sun-color compatibility resolver, config schema/layout and static owners remain.

Compared with the former default integration, compiled work adds one native
texture instruction, projective coverage arithmetic and exact source decoding. There is no new pass,
target, texture allocation or render-time compilation. Lookup uses existing
range validation, and the native texture is retained only across its consumers.
The earlier source-string ABI checks and mirrored legacy radial reference do
not qualify these changed equations. Production variant compilation/budgets
provide static support; the existing GPU pipeline fixtures remain independent
support fixtures and are not matching game captures. The owner's glow/ray
report is the game-only requirement. Image tests and gameplay were not run
under the owner's static-only restriction; compilation is not visual proof.

Native-radiance compatibility correction on 2026-08-18: the earlier claim that
`Sky +0x6C` was an executable-proven final directional color was incorrect.
The authoritative follow-up audit proves a different interpolation write at
`Sky +0x48` and leaves `Sky +0x6C/+0x78` as Reloaded-derived candidates. The
previous shader fixtures injected bright values into those candidates, so they
passed while a valid exterior daylight frame with black candidates made both
directional volumetrics and legacy godrays produce black pixels.

`NativeSkyFrame` now resolves one shared post-process sun color. A viable
directional candidate wins, followed by a viable disk candidate. If both are
black, the resolver keeps the native horizon/sky hue and scales it by the
finite daylight value; a neutral daylight tint is the last fallback. Exterior
and daylight admission remains mandatory, so the compatibility path cannot
enable directional effects in interiors or at night. Atmosphere and legacy
Sunshafts consume the same resolved color.

Two independent shipped-HLSL behavior gates own the correction. The atmosphere
gate executes depth reduction, shaft mask/radial passes, layered integration,
and HDR composition. It requires broad off-disk scattering, blocker-shaped
occlusion outside the blocker pixels, and movement with native sun direction.
The legacy gate executes mask, radial, both blur passes, and composition into
the observed `X8R8G8B8` scene-post format, with the same occlusion and movement
requirements. Both fixtures set `sun_light` and `sun_disk` to black while
retaining valid exterior, daylight, camera, and depth inputs; both produced
exactly black output before the resolver correction.

Runtime rejection and projection-scope correction on 2026-08-17: the installed
build logged successful atmosphere integration and composition, but Volumetric
Lighting was not visibly effective. Production had routed the complete
directional-scattering contribution through the projected-sun viewport gate.
That contradicted the epoch-coherent projection contract below: screen
projection describes only the radial shaft mask, while medium scattering is a
view-independent response to the native sun direction and color.

Base directional scattering remains available when the sun is behind or outside
the viewport. The screen-space atmosphere shaft field originally faded across
a 12% viewport transition beyond each edge; the offscreen-sun continuity
section below supersedes that fade. Radial sampling excludes offscreen
samples from both occlusion and normalization. The offscreen transition can
therefore use visible blockers without treating unseen geometry as opaque.

This weight applies only to the atmosphere radial field. World-cascade lighting
uses its own visibility, and the independent legacy Sunshafts pass retains its
viewport-clipped path and facing weight. The transition reuses the existing
targets and shader variants and extends the angular interval in which the
radial passes can run. The production projection regression exercises the full
weight at the edge and its falloff beyond all four edges and a corner.

Static validation on 2026-07-20 passed all 179 OMV tests under
`i686-pc-windows-gnu`, including the real HLSL compiler tests, and the explicit
optimized `i686-pc-windows-gnu` OMV release build. Perceived entrance timing and
final pixels remain the ordinary in-game acceptance gate described above.

Runtime correction on 2026-07-19: the first deployed build completed its draw
but was visually ineffective. It applied a normalized per-steradian phase
directly to FNV's irradiance-scale direct-light RGB, reducing isotropic response
to `1 / (4 pi)`, and its averaged radial mask barely reacted to thin blockers.
The production/debug response now retains normalized HG internally but converts
the engine light with a `4 pi` factor, giving unit isotropic response, while the
shaft field converts blocked-sample fraction to Beer-like visibility. Automatic
legacy Sunshafts suppression was removed: successful composition alone cannot
prove that Phase 3 visibly replaces that independent artistic pass.

Composition correction on 2026-07-19: the first accepted visual build exposed
three coupled contracts. Phase 3 and legacy Sunshafts used different sun
projection sources, fog albedo could reduce the directional scattering amount,
and atmosphere composed after coverage-sensitive foliage. The two ray systems
now share native sun direction/color and the captured depth camera. Lighting
uses its own medium optical depth as a lower bound, while active fog can only
increase its scatter amount. Legacy shafts no longer derive their source from
fog-altered scene brightness and expose a bounded `Fog visibility gain`.

The authoritative alpha-coverage audits prove the engine stage correction:
`FUN_00b98540` writes vendor `ATOC`/`A2M0` state, `0x00B65AE0` completes the
opaque/pre-depth portion, and `0x00B65C60` owns the post-depth and sorted-alpha
groups. Atmosphere now composes between those two functions; world TAA stays at
the complete-world boundary. This prevents a single resolved depth sample from
misclassifying alpha-to-coverage foliage. First-person geometry is later than
Phase 3 and therefore covers it naturally; legacy shafts require exact
first-person depth/projection and fail closed if that requested mask is absent.

Edge/first-person correction on 2026-07-19: Phase 3 previously kept full
directional scattering after its on-screen shaft field became unavailable, so
crossing the screen edge discontinuously replaced occluded lighting with an
unoccluded yellow wash. Native late alpha groups could also leave vendor
`ATOC`/`A2M1` state active for OMV full-screen draws. Directional light now
fades continuously with the shared projected-sun edge weight and contributes
nothing at or beyond the projection boundary. The atmosphere and Sunshafts
draws explicitly disable the researched NVIDIA/AMD alpha-to-coverage mode
inside their captured state blocks.

Legacy Sunshafts now distinguish "no first-person geometry this epoch" from
"first-person geometry rendered but its current depth capture failed." The
former needs no hand mask; the latter fails closed. Their shader consumes raw
first-person depth endpoints only, so camera/projection metadata no longer
incorrectly gates the whole pass. The native-sun source response is smooth and
bounded instead of using an absolute brightness cutoff that could silently
remove shafts as weather lighting changed.

## Outcome

Implement the currently non-functional `Volumetric Lighting` toggle as
directional single scattering inside OMV's proven world-only atmosphere pass.
The result must use native FNV sun direction and colors, the same medium and
dual reduced-depth layers as volumetric fog, and a conservative screen-space
shaft visibility field. It composes after native opaque/pre-depth geometry and
before coverage-sensitive alpha geometry, first-person, native image space,
HUD, and UI. World TAA runs after the complete world, including atmosphere and
late alpha groups.

This phase is complete only when all of the following are true:

1. Lighting enabled with fog disabled visibly adds directional scattering in a
   low-density participating medium.
2. Lighting and fog enabled run one shared integration and one composition;
   lighting does not start a second atmosphere ray marcher or double the fog
   extinction.
3. Lighting disabled preserves the current, accepted volumetric-fog result.
4. Fog remains stable when lighting inputs are missing, the sun is off-screen,
   or the shaft resource cannot be created. A lighting failure cannot bypass a
   valid fog frame.
5. The shaft field and sun projection remain stable while rotating or moving
   near fences, foliage, terrain transitions, and the previous mixed-depth
   trigger.
6. First-person geometry and later image-space/UI passes remain outside the
   atmosphere write.
7. Every generated `ps_3_0` variant compiles with the real D3D HLSL compiler in
   the i686 Wine test run before a DLL is deployed.
8. Performance, High, and Ultra have fixed, bounded work and pass the explicit
   sample, allocation, and runtime performance gates below.

Static shader compilation proves shader syntax, profile, stage, register
legality, and compiler acceptance. CPU regressions prove the corresponding
math and state-selection rules. Neither can prove final pixels on DXVK, so the
last gate remains one feature-first playtest after every static gate passes.

## Research decision

No additional Ghidra run is required for this phase. Existing authoritative
outputs and the implemented backend close every engine input needed by the
screen-space directional path:

- `graphics_fnv_native_sun_light_contract_audit.txt` and its deep/final
  follow-ups establish the native Sky/Sun object chain and renderer constants;
- `graphics_fnv_native_sun_color_direction_followup_audit.txt` establishes the
  native directional and disk colors plus the Sun root direction;
- `graphics_fnv_sun_projection_contract_audit.txt` and its deep follow-up
  establish the camera basis/frustum projection contract;
- `graphics_fnv_atmosphere_phase2_contract_audit.txt` and its follow-up
  establish the world-only color/depth/composition boundary;
- the volumetric shadow-resource, lifecycle, sampler, and runtime-consumer
  audits conclusively reject treating native type `0x2B`, `ShadowProj`, or the
  `SimpleShadow` package as a stable OMV sun-shadow ABI.

OMV already copies and validates:

- exact captured world camera, frustum, transform, near/far, depth direction,
  depth texture, capture epoch, and atmosphere distance bound;
- native sun direction, directional color, disk color, daylight, sky colors,
  and exterior state;
- projected sun data for the existing legacy sunshaft pass;
- an FP16 HDR world target and source-alpha-preserving composition;
- same-epoch above/underwater state;
- logarithmic nearest/farthest reduced depth and the dual-layer composition
  that fixed mixed foreground/sky blinking.

The phase therefore does not need a native shadow hook. It implements honest
screen-space directional volumetrics and labels the occlusion input as shaft
visibility, not a shadow map or per-sample 3D visibility.

## Hard scope boundary

Included:

- native-color directional sun single scattering;
- normalized Henyey-Greenstein phase response calibrated to FNV's
  irradiance-scale direct light;
- a deterministic, depth-derived screen-space shaft field;
- lighting-only, fog-only, and combined medium behavior;
- fixed quality variants, resource gating, diagnostics, menu/config wiring,
  compatibility fallback, static shader compilation, CPU regressions, and
  runtime acceptance.

Excluded:

- retaining or sampling vanilla type `0x2B` local-shadow textures;
- treating `ShadowProj` as a sun cascade contract;
- true shadow-map-marched sun lighting;
- local point/spot volumetric lights;
- native fog replacement;
- animated ray jitter or atmosphere history;
- a post-first-person or post-UI composition shortcut.

Temporal history is deliberately not required here. The medium noise and shaft
sampling are deterministic, so Phase 3 does not need animated jitter to hide
undersampling. Adding camera-only history without motion vectors would trade
stable current pixels for trails on foliage, actors, and particles. The
existing serialized `temporal_stability` values remain compatibility-reserved
and must be hidden or explicitly marked inactive in the UI; they must not be
silently applied as an unrelated spatial control.

## Rendering model

### Shared medium

There is one extinction field and one atmosphere composition:

- fog only: use the current uniform, exponential-height, and heterogeneous fog
  density and current ambient medium color;
- lighting only: use `medium_density` as a bounded uniform lighting medium,
  with no hidden fog noise or ambient fog scattering;
- both enabled: use `max(fog.density, lighting.medium_density)` as the shared
  uniform density, plus fog height/noise terms, for ambient, directional and
  local scattering. The lighting medium is a lower bound, not additive density.

This rule prevents double extinction and makes the two toggles independent.
The lighting-only medium still attenuates the scene because visible light in
empty space is not physically meaningful.

For optical depth `tau`, transmittance remains:

`T = exp(-tau)`

Ambient fog remains:

`L_ambient = medium_color * fog_albedo * (1 - T)`

Directional single scattering is:

`L_sun = sun_radiance * phase(mu, g) * sun_albedo * (1 - T) * shaft_visibility`

where `mu` is the dot product between the camera-to-sample world ray and the
world direction toward the sun. Positive anisotropy therefore peaks while
looking toward the sun.

Use the normalized Henyey-Greenstein function:

`phase(mu, g) = (1 - g^2) / (4*pi*(1 + g^2 - 2*g*mu)^(3/2))`

Clamp the public anisotropy range to the existing `[-0.8, 0.9]`, guard the
denominator, reject non-finite inputs, and keep HDR radiance unsaturated.

### Native sun radiance

Decode `NativeSkyFrame.sun_light` and `sun_disk` with the same proven extended
sRGB transfer used by fog and native sky. Directional scattering uses the
already time/weather-interpolated directional color as its base radiance,
multiplied by the user intensity. Validated daylight admits day-active native
lighting but is not a second radiance multiplier.

`sun_disk_boost` affects only a narrow, smooth angular lobe around the sun. It
must not add the disk color uniformly across the screen. Use the positive
difference between disk and directional color so the control cannot subtract
light or recolor the entire medium.

All intermediate values must be finite and nonnegative. Preserve valid
overbright FP16 output; do not `saturate` final radiance merely to hide a bad
calibration.

### Epoch-coherent sun projection

Do not feed the atmosphere shaft pass from the legacy live `SunFrame` screen
position. That projection can be read from a different camera/frustum state
than the captured world depth, especially around TAA jitter publication and
restoration.

Add a pure CPU helper that projects `NativeSkyFrame.sun_direction` with the
exact `AtmosphereFrame.camera` captured beside the world depth:

- camera forward is world-rotation column 0;
- camera up is column 1;
- camera right is column 2;
- use the captured left/right/top/bottom frustum values;
- return facing, UV, on-screen edge fade, and availability as copied values;
- never read an engine pointer from the effect.

This makes depth, view rays, and sun UV one coherent frame contract. A sun
behind or outside the screen disables only screen-space shaft modulation. It
does not disable directional scattering and can never disable fog.

## Pass architecture

### 1. Existing depth reduction

Keep the accepted logarithmic nearest/farthest reduction unchanged. Do not
replace the dual-layer fix, return to a nearest-only composition test, or add a
new full-resolution depth copy.

The shaft mask uses the conservative nearest member of each reduced interval
for blockers and the far member for sky confidence. A mixed fence/sky cell is
therefore treated as partially/conservatively blocked instead of randomly
open. The mask must use smooth thresholds and a bounded footprint; it must not
toggle the whole atmosphere integration gate.

### 2. Quarter-resolution shaft mask

Add `atmosphere_shaft_mask.hlsl` and a quarter-resolution `G16R16F` target.
It consumes only the reduced logarithmic depth and current frame constants.
Suggested channels:

- R: conservative open-path value;
- G: sky confidence/coverage used to soften subpixel silhouettes.

The pass is deterministic. It contains no frame index, animated noise, scene
brightness threshold, first-person depth, or legacy sunshaft option ABI.
Unlike the legacy post-image-space mask, this mask is created before
first-person rendering and must not pretend that a first-person texture exists.

### 3. Quarter-resolution radial visibility

Add `atmosphere_shaft_radial.hlsl` and a second quarter-resolution `G16R16F`
target. March from each pixel toward the epoch-coherent sun UV through the mask
and output a bounded visibility/confidence pair.

Use compile-time sample-count variants:

| Quality | Shaft resolution | Radial samples |
|---|---:|---:|
| Performance | quarter | 24 |
| High | quarter | 40 |
| Ultra | quarter | 56 |

The count is a compile-time define. No user value may create an unbounded loop.
Use a stable pixel-derived offset only if needed to break bands; it must not
depend on frame number. Bilinear sampling during integration supplies the final
small spatial smoothing, so do not copy the legacy pair of nine-tap blur passes
unless the feature playtest proves they are necessary.

The neutral field is 1.0. When the sun is off-screen, behind the camera, below
the daylight threshold, `shaft_strength == 0`, or the radial path is not
required, skip both shaft draws and bind neutral visibility. Shaft strength
must interpolate from neutral toward the bounded field and can never create a
negative multiplier.

### 4. Shared near/far integration

Extend `atmosphere_integrate.hlsl` rather than adding a second fullscreen
lighting integrator. Bind shaft visibility at a new fixed sampler slot and add
explicit lighting constants after the existing ABI.

For each reduced near/far endpoint:

1. reconstruct the same validated world ray;
2. evaluate the existing optical depth exactly once;
3. compute transmittance exactly once;
4. add ambient scattering only when fog is enabled;
5. add directional scattering only when the lighting contract is ready;
6. return combined scattering in RGB and shared transmittance in alpha.

The directional source is constant along the camera ray for this screen-space
model, so it uses the analytic `(1 - T)` integral. Do not spend another 8/12/20
samples evaluating the same sun direction. Existing heterogeneous samples
remain solely for medium density.

### 5. Existing dual-layer composition

Keep `atmosphere_compose.hlsl` as the single production composition and retain
the exact near/far interval interpolation that fixed blinking. It continues to
decode the FP16 world source, apply `source*T + scattering`, encode extended
sRGB, and copy source alpha exactly.

No lighting code may reintroduce a nearest-only reject, a sky special-case that
skips composition, or a second full-resolution color copy.

## Independent gates and failure behavior

Replace the fog-only integration decision with three decisions:

1. common atmosphere contract;
2. fog contribution contract;
3. directional-lighting contribution contract.

The common contract requires current depth/camera/transform, a valid distance
bound, exterior state, current above-water publication, FP16 world color, and
source-alpha readiness.

Fog readiness keeps its current medium-color rules. Lighting readiness requires
a valid exterior `NativeSkyFrame`, normalized finite sun direction, finite
native colors, bounded daylight, finite settings, and a non-empty effective
medium.

Required truth table:

| Fog | Lighting | Sun/shaft state | Result |
|---|---|---|---|
| off | off | any | unchanged world |
| on | off | any | current fog result |
| off | on | valid sun | directional lighting medium |
| off | on | missing sun | unchanged world; legacy fallback remains eligible |
| on | on | valid sun | one combined atmosphere composition |
| on | on | missing sun | fog-only composition; never a full bypass |
| on | on | shaft unavailable | fog plus safe unmodulated/off-screen policy, or fog-only if the sun is on-screen and occlusion is mandatory |

Resource creation is transactional. Keep existing atmosphere targets when
only the optional shaft allocation fails. Never clear or replace current fog
resources with a partially constructed target set.

## Compatibility with legacy Sunshafts

The current `sunshafts` feature runs later at `scene_post_image_space`, uses
first-person depth, and has a separate artistic composition. Preserve it as an
independent complementary pass; do not merge its config constants into the
world atmosphere ABI and do not suppress it based on Phase 3 draw completion.
Each effect remains controlled by its own user-facing toggle. This preserves
the existing artistic rays while Phase 3 supplies world-medium directional
scattering and depth-derived visibility.

Sunshaft extraction and composition map image-local UVs into separate world
and viewmodel viewports supplied by the depth producer. The native first-person
routine, `Main::DrawWorld_MTRender1stPerson` at `0x00875110`, clears depth
and sets its own camera viewport and FOV. The matched decomp and both verified
direct callsites show a separate native draw. The receiver and radial-source
mask use the same viewmodel transform so cropped captures preserve the hand
silhouette and its projected shadow together. Frames with no viewport record
retain the full-image mapping. The five GPU passes, sampling budget and exact
receiver exclusion remain in place. See [native disassembly](../analysis/radare2/output/omv_native_image_space_and_viewmodel_20261211.txt).

## Configuration and ImGui

Wire every active lighting control through TOML, sanitized config, embedded
option constants, menu editing, save/reset, and runtime settings:

- `enabled`;
- `intensity`;
- `medium_density`;
- `max_distance` (new; removes the hidden dependency on disabled fog settings
  for lighting-only operation);
- `anisotropy`;
- `shaft_strength`;
- `sun_disk_boost`;
- `shaft_quality`;
- `debug_view`.

Keep the controls bounded and use the existing logarithmic editor for medium
density with an exact zero. Tighten `shaft_strength` to a physically safe
range or apply a bounded mapping internally; values above one must never make
visibility negative.

Do not expose an inactive `temporal_stability` slider as though it changes the
image. Preserve old TOML input compatibility, but hide or label the value as
reserved until a real reprojection/history phase exists.

Lighting debug views:

1. shaft openness/confidence mask;
2. radial shaft visibility;
3. Henyey-Greenstein phase response;
4. directional scattering before composition;
5. combined atmosphere result/acceptance.

Represent fog and lighting debug selection explicitly. Do not combine their
numeric values with `max()`, because equal numbers have different meanings.
If both menus request a view, choose and report one deterministic precedence.

Replace every "planned Phase 3" description in the runtime UI, default TOML,
and README after implementation. The UI status should show the active quality,
effective integration scale, shaft scale/sample count, effective medium mode,
sun readiness, and whether the legacy fallback is eligible.

## Static shader and CPU validation

### Real HLSL compiler tests

Extend the existing atmosphere compiler test so the i686 Wine run invokes the
real D3D compiler for:

- depth reduction at scale 2 and 4;
- shaft mask `ps_3_0`;
- shaft radial variants at 24, 40, and 56 samples;
- atmosphere integration variants at 8, 12, and 20 density samples with the
  lighting ABI present;
- composition and every debug shader.

Each test must assert successful compilation, `ps_3_0` stage/version, nonempty
bytecode, and the intended generated variant label. A shader compilation
failure blocks build/deploy.

Add narrow source/ABI assertions for:

- fixed sampler slots and no register overlap;
- shaft variants using their compile-time sample definition;
- integration retaining the dual reduced-depth layer selection;
- composition retaining both near/far samplers and interval clamping;
- final composition preserving source alpha;
- no frame-index input in deterministic shaft shaders.

### CPU regression tests

Add deterministic tests for:

- normalized HG isotropic value and approximate spherical integral;
- finite, nonnegative phase values over all public `g` and `mu` bounds;
- increasing forward response for positive anisotropy and the mirrored
  backward response for negative anisotropy;
- captured-camera sun projection for identity, rotated, asymmetric, jittered,
  behind-camera, and off-screen cases;
- shaft modulation neutrality at strength zero and bounds at every public
  strength;
- disk boost locality, nonnegativity, and finite overbright behavior;
- lighting-only, fog-only, combined, missing-sun, and missing-shaft truth-table
  outcomes;
- combined mode retaining the lighting aerosol minimum without additive density;
- lighting failure preserving a ready fog contribution;
- explicit fog-versus-lighting debug mapping;
- config/menu round-trip and sanitized non-finite inputs;
- exact quality dimensions, fixed sample counts, draw count, and a static
  3440x1440 sample-work ceiling;
- independent legacy Sunshafts eligibility regardless of Phase 3 draw outcome;
- reset/resource failure leaving the original world and later passes intact.

## Performance budget

At 3440x1440, a quarter-resolution shaft target is 860x360 (309,600 pixels).
The radial fetch budgets are therefore approximately:

- Performance: 7.43 million mask samples;
- High: 12.38 million mask samples;
- Ultra: 17.34 million mask samples.

Two quarter-resolution `G16R16F` targets cost about 2.36 MiB total. They are
allocated lazily only when screen-space shafts are requested. Fog-only mode
must allocate none of them and execute no new lighting passes.

Target draw budget:

- fog only: unchanged depth reduction + two layered integrations + one
  composition;
- lighting with `shaft_strength == 0` or off-screen sun: the same four draws;
- lighting with screen-space shafts: two additional quarter-resolution draws
  (mask and radial), still one pair of integrations and one composition.

Do not add:

- a second full-resolution scene copy;
- full-resolution shaft marching;
- separate fog and lighting integrations;
- runtime-variable sample loops;
- per-pixel engine memory reads;
- per-frame texture allocation;
- a temporal history allocation in this phase.

Log target creation, selected fixed variants, draw counters, and lighting gate
changes. Keep logs transition-based/rate-limited; do not add per-frame or
per-pixel diagnostics. Runtime performance acceptance compares disabled,
lighting-only Performance/High/Ultra, fog-only, and combined High in the same
scene. High is rejected if its cost is disproportionate to the explicit work
budget or if it causes visible frame-pacing instability under VRR.

## Exact file plan

| File | Change |
|---|---|
| `omv/src/effects/atmosphere.rs` | Add lighting settings/gates, captured-camera sun projection, HG/disk CPU helpers, shaft shaders/resources/passes, independent fog/light outcomes, diagnostics, static tests, and fixed budgets. |
| `omv/shaders/embedded/atmosphere_integrate.hlsl` | Add bounded native-sun single scattering and shaft visibility to the existing shared near/far medium integration. |
| `omv/shaders/embedded/atmosphere_shaft_mask.hlsl` | New deterministic conservative reduced-depth openness mask. |
| `omv/shaders/embedded/atmosphere_shaft_radial.hlsl` | New fixed-count quarter-resolution radial visibility pass. |
| `omv/shaders/embedded/atmosphere_debug.hlsl` | Add lighting-specific mask, visibility, phase, radiance, and combined views without changing production composition. |
| `omv/shaders/embedded/atmosphere_compose.hlsl` | Preserve the accepted dual-layer path; only ABI changes proven necessary by combined integration are allowed. |
| `omv/src/config.rs` | Add lighting `max_distance`, sanitize all active fields, preserve old config compatibility, and remove misleading active treatment of reserved temporal control. |
| `omv/src/shaders.rs` | Complete embedded option bindings, lighting debug choices, reset/save synchronization, and effect description. |
| `omv/src/fnv_world_pipeline.rs` | Request coherent world inputs for lighting and test nonblocking behavior. |
| `omv/src/runtime.rs` | Preserve independent legacy Sunshafts execution and update UI status text. |
| `omv/src/backend/mod.rs` / `omv/src/backend/fnv.rs` | Reuse copied native sky values; only add typed value fields if needed. Do not add raw shadow/resource pointers or a new lock. |
| `omv/config/omv.toml` | Ship bounded lighting defaults, new distance control, accurate debug labels, and no false Phase 3 warning. |
| `omv/README.md` and parent atmosphere plans | Document implemented directional lighting, performance tiers, legacy fallback, honest screen-space limitation, and static validation. |

No change belongs in `psycho-engine-fixes-helper`, xNVSE glue, native PBR,
gheap, or a vanilla shadow hook.

## Implementation order and stop gates

1. Add pure CPU sun projection, HG, medium selection, gate truth table, option
   ABI, and unit tests. Stop if any engine input would require an unproven raw
   pointer or shadow resource.
2. Add shaft mask/radial HLSL and compile all fixed variants with the real D3D
   compiler. Stop on any `ps_3_0` failure or instruction/profile limitation;
   reduce the fixed Ultra count rather than moving to an unbounded loop.
3. Add transactional quarter-resolution resources and passes. Prove fog-only
   does not allocate or draw them.
4. Extend the existing near/far integration with analytic directional
   scattering. Re-run the mixed foreground/sky regression before touching
   production composition.
5. Add lighting diagnostics and explicit fog/light debug selection.
6. Preserve independent legacy Sunshafts execution and add nonblocking/reset
   tests.
7. Complete TOML, ImGui, reset/save, status, README, and parent-plan updates.
8. Run formatting, diff checks, all i686 OMV tests under Wine, and the explicit
   i686 release build. Do not deploy if any static gate fails.
9. Build/install with `build_fnv.sh` only after the implementation and static
   gates are clean, then perform the feature-first acceptance run below.

## Feature-first playtest acceptance

This is not a diagnostics-only run. Begin with debug view Off and validate the
visible feature first:

1. clear exterior midday: lighting toggle visibly changes the medium without
   gray washout or sky blinking;
2. the old fence/mixed-depth camera angles: no high-frequency flashing, whole
   effect loss, or near/far layer switch;
3. lighting-only, fog-only, and combined: each is distinct, and combined does
   not double extinction;
4. rotate through on-screen, edge, off-screen, and behind-camera sun positions:
   shafts fade smoothly while base directional scattering and fog remain
   stable;
5. sunrise/sunset, overcast, night: native color/daylight transitions remain
   bounded and do not pop;
6. interior, underwater, loading, menu, FOV, teleport, and first-person weapon:
   the established fail-closed and world-only boundaries remain intact;
7. foliage, particles, water edges, terrain LOD boundaries, and distant sky:
   no silhouette halo, swimming shaft mask, or mixed-cell dropout;
8. compare Performance, High, and Ultra with VRR enabled; High must be the
   production default and must not create frame-pacing jitter.

Lighting debug views may be checked during the same run after ordinary output
passes. They are not a prerequisite for seeing a real effect.

## Do not repeat

- Do not sample native type `0x2B`, call `ShadowProj` a sun shadow map, or infer
  cascade data that the audits did not prove.
- Do not use the legacy live sun UV with a separately captured depth camera.
- Do not make a missing/off-screen sun bypass valid fog.
- Do not add `medium_density` on top of enabled fog extinction.
- Do not create a second lighting ray marcher or composition pass.
- Do not return to nearest-only reduced-depth rejection.
- Do not use frame-varying jitter without a proven atmosphere history.
- Do not run the new effect after first-person/UI to obtain an easier mask.
- Do not automatically suppress legacy Sunshafts based on successful Phase 3
  composition; the passes have different inputs, stages, and visual roles.
- Do not claim static shader compilation proves runtime pixels. It is a strong
  pre-deployment gate, not a replacement for the final feature playtest.
