# FNV Temporal AA Contract

Owner: `omv/src/effects/postprocess/temporal_aa/mod.rs`,
`omv/shaders/embedded/aa_temporal.hlsl`,
`omv/shaders/embedded/aa_temporal_depth_key.hlsl`, and
`omv/shaders/embedded/aa_temporal_depth_sampling.hlsl`. Integration:
`omv/src/world/fnv_world_pipeline/mod.rs` and `omv/src/world/fnv_render.rs`.

## Phase and ownership

Temporal AA is a **world-only** resolve in `ShaderPhase::ScenePostImageSpace`.
It runs after the engine world pass and before first-person and UI rendering, so
those layers stay unjittered. It owns the world boundary together with the
atmosphere:

1. OMV applies subpixel projection jitter to the engine world camera for the
   frame (`temporal_aa_jitter`), then the engine renders the world.
2. The resolve reads the world target, the raw depth, and the ping-pong
   history, resolves color onto the fixed output grid, and copies the result
   back to the world target.
3. Any atmosphere work still pending at the coherent-world boundary composites
   over the resolved color. Eligible pre-alpha atmosphere can run earlier.
4. Native first-person rendering places hands and weapons over the world.
   With TAA selected, an active Final Output master with nonzero strength,
   current first-person depth, and no explicit spatial AA, final compose runs
   Fast FXAA on pixels covered by that depth and their axial neighbors. The
   external Depth Resolve provider supplies world depth only. See the
   [final-color contract](graphics_fnv_color_grading.md).

The full-resolution FP16 world target can use
[live world MSAA](graphics_fnv_portable_depth_transport.md#live-world-msaa).
With TAA enabled, OMV samples the resolved world image and writes the result
back before native first-person drawing. TAA history stays single-sampled.
Changing the admitted sample count invalidates history before the next jitter
decision. Turning off TAA leaves native sample selection intact.

## Resources

Per target description (width, height, format):

- The current world image is sampled directly when the active device owns
  the exact level-zero surface of a single-level, single-sample FP16 texture.
  The draw retains the container only until the resolve returns. It replaces
  RT0 with private history and detaches auxiliary targets before binding
  the input to s0. It clears s0 before writing back to the world surface.
- A standalone surface, MSAA or an unverified texture uses a full-resolution
  snapshot in the target format. Allocate it on first use and retain it with
  history. Recheck input ownership each frame so a change of backing at the
  same dimensions and format neither forces a stale copy nor resets history.
  A verified foreign device invalidates history and rejects the draw.
- `color_history[2]`: ping-pong `D3DFMT_A16B16G16R16F`.
- `depth_key_history[2]`: ping-pong `D3DFMT_R16F` logarithmic depth keys.

The resolve emits color and depth key in one pass when the device exposes two
render targets with independent bit depths (`MRTINDEPENDENTBITDEPTHS`);
otherwise a second depth-key pass runs. Both paths produce identical images.
Copy-back still uses `StretchRect`. On a directly readable 1920x1080 image,
this leaves one copy instead of two and avoids a 15.8 MiB scratch texture
when no fallback has been necessary.

## Projection jitter

`fnv_world_pipeline::temporal_jitter_pixels(frame_index + 1, jitter_scale)`
returns the subpixel offset in pixel units from the `R2` low-discrepancy
sequence (the two-dimensional generalized golden ratio). The `u64` frame
index is multiplied in `f64` to retain subpixel precision. The sequence
provides near-uniform coverage over short histories. Zero scale centers the
sample. Effect admission replaces a nonfinite setting with the shipped default.

Reprojection cancels jitter at both endpoints. An unchanged camera pose and
output lens yield zero displacement across jitter phases.

## Resolve contract (`aa_temporal.hlsl`)

- **Fixed output grid:** the new color is the bilinear read of the jittered
  raster at `uv - jitter`. Alpha is the exact engine-owned raster pixel.
- **Depth:** start at the closest raster texel to the reconstructed color.
  Invalid centers stay invalid. For geometry or sky centers, select the
  frontmost valid opaque depth in the bilinear color footprint. Reconstruct
  the selected surface from its texel center and publish its key in both
  history paths. If only sky contributes, retain the center ray and sky tag.
  A centered axis collapses its footprint offset to zero.
- **Reprojection:** camera-only. A 3x4 matrix maps the current view-space point
  to the previous view space; motion is the previous minus current projected
  UV, on the fixed grid.
- **Variance clipping:** the 5-tap neighborhood is gathered on the **fixed
  output grid** (`uv`), so the history clamp does not move with the subpixel
  jitter. The history is clamped to `mean +/- clamp_strength * sigma`,
  intersected with the neighborhood min/max and expanded to include the
  current sample. Variance clipping is the rejection mechanism; the previous
  relative-RGB agreement test was removed because it over-rejected
  high-frequency far detail and caused the far-field crawl.
- **Motion-adaptive history:** a nearly static pixel pushes the history weight
  toward `min(0.99, configured_weight + 0.09)`, a moving pixel returns to the
  configured weight. This classifies camera-derived velocity. Independently
  moving geometry can still receive the static weight with a still camera.
- **Depth-key agreement:** retain the best of the four previous key matches
  for sloped surfaces. Cap confidence using the bilinear color weights times
  each nearer corner's positive key difference. The cap starts falling at
  one key tolerance (`1 / PreviousDepth.z`) and reaches zero at two. This
  rejects a previous occluder even if a corner with no color weight matches.
  Farther geometry can still contribute to the foreground silhouette.
  Any contributing sky/geometry mismatch or invalid key rejects history.
- **Sharpening:** compare the reconstructed center's unsharp residual with
  the residual centered on the original raster sample. Both use the same
  four axial neighbors. Keep the smaller magnitude where their signs agree
  and zero elsewhere, then bound the result by the neighborhood range.
  Reuse the engine alpha fetch for raster RGB.

Sky uses rotation-only reprojection and a separate depth tag. Invalid depth,
a missing history pair, or an out-of-range history UV uses reconstructed
current color. A failed GPU step inside the effect's draw invalidates history
before it can be published again.

## Budgets

`temporal_aa_shader_keeps_bounded_ps_3_0_work` enforces, per variant, compiled
instruction counts, texture-operation counts, sampler/temporary/constant
bounds, and the absence of derivatives, `discard`, and dynamic loops. The
ordinary, MRT, and fallback key shaders allow 410, 455, and 160 instructions
and 15, 15, and four texture sites. Standalone Wine compilation measured
407, 448, and 152 instructions. Sky centers now execute the same three
neighboring depth reads as geometry in each active pass. This increases
work in sky-heavy views within the existing worst-case budget. Passes,
copies, samplers and target allocations are unchanged.

## Offline validation

`omv/src/effects/postprocess/temporal_aa/behavior_tests.rs` runs the shipped
shaders on a real D3D9 device with upload/readback oracles:

- `fixed_grid_affine_radiance_is_invariant_over_jitter_and_history_weights`
  includes maximum sharpening. On a linear ramp the old residual moved a
  sample from 0.26953 to 0.26685. The bound is 0.001 per RGB channel.
- `newly_exposed_wall_rejects_opaque_foreground_history` checks the first
  revealed column at wall contributions of 0, 1/8 and 3/4. At zero the
  old shader retained 0.5503 instead of 0.125. Both depth conventions and
  both output paths must return wall radiance within 1/1024.
- `sky_silhouette_stays_stable_through_projection_jitter` uses the same
  pixel-area and full-contrast checks as the opaque depth break. The vertical
  edge's peak-to-peak coverage error fell from 0.729 to 0.063 pixels. The
  two diagonal edges stayed below 0.125 pixels.
- `shipped_world_settings_reduce_thin_geometry_sampling_error`
- `far_field_detail_stays_temporally_stable_under_the_shipped_jitter`: a still
  camera on a constant-depth far plane carrying a half-pixel-phase checker
  (above-Nyquist) must converge to the box-filtered image. The oracle is a
  ratio gate (`resolved instability < raw instability * 0.05`) and is
  fail-first: the pre-variance-clip resolve measured `0.0405` against a raw
  `0.45` and failed; the shipped resolve measures `0.0029`.
- sky-border, disocclusion, invalid-settings, and MRT-vs-two-pass equivalence
  oracles.
- `sloped_surface_history_survives_camera_motion`: a slowly rotating camera
  over a high-frequency scene on a depth gradient must keep accumulating
  history. The oracle is the frame-to-frame resolved instability (the jitter
  signal) with the flat surface as an in-run control, and it is fail-first:
  the pre-change resolver rejected history on any slope steeper than the flat
  tolerance and measured `0.029`-`0.033` against a flat control of `0.0044`;
  the shipped resolve measures `0.005`.
- `opaque_depth_break_keeps_a_still_silhouette_stable_through_projection_jitter`
  measures coverage across the R2 sequence. The original vertical edge
  varied by 0.432 pixels and overestimated foreground coverage by 0.243 pixels
  on average. Foreground depth selection reduced variation to 0.064 pixels
  and mean error to under 0.003 pixels. A two-sample alternative still varied
  by 0.248 pixels at slope `-0.5`. The four-sample footprint limits that
  diagonal to 0.125 pixels. Both depth conventions and both attachment paths
  retain full contrast outside the edge.
- `opaque_silhouette_tracks_slow_camera_strafe` moves the camera so the ideal
  edge moves one eighth of a pixel per frame. Across the two directions the
  peak-to-peak error drops from 0.732 and 0.829 pixels to 0.408 and 0.672.
  Mean edge position error drops from 0.329 and 0.284 pixels to 0.085 and
  0.176. The test bounds both the remaining jitter and edge lag.

The wider motion probe shows a tradeoff. Across still, strafe and yaw
sequences at two sky intensities, the mean absolute second difference of
the pixel-area error fell from 0.891 to 0.735 on mixed sky edges. It rose
from 0.171 to 0.184 on mixed opaque edges and from 0.085 to 0.107 in the
probe's remaining foreground and sky regions. These are offline radiance
metrics. Check thin geometry, flat regions beside bright sky and camera
pans in game before accepting the change.

## Deliberately not implemented

- **Per-object motion vectors:** The shipped OMV resolve has no object-motion
  input or previous object or skinning pose. Camera and depth supply the
  displacement for a stationary surface across camera motion.
- **Copy elimination:** sampling the engine world target directly instead of
  the `current` snapshot needs entity-container plumbing and a proven
  non-MSAA sampleability contract.
- **Catmull-Rom history:** would exceed the current texture-operation budget.
- **Always-on spatial AA:** spatial modes remain user-selected.

## TAA quality improvement plan (2026-12-08)

The reported symptoms are visible frame-to-frame jitter and jagged, shifting
edges on nearby objects, especially held weapons. The first-person boundary
and the world resolve have separate work items. The
[earlier AA audit](graphics_fnv_aa_performance_research.md#2026-10-07-taa-audit-and-fix-plan)
records prior fixes and the native research backlog.

The first change addresses opaque world silhouettes. The old single
point depth could alternate between near and far as jitter moved the raster,
even though the output pixel still contained the same edge. The selected
foreground point now supplies both the reprojection ray and history depth
key. The owner confirmed the fix in game.

### Findings on the current path

| Finding | What the evidence establishes |
| --- | --- |
| Weapon AA depends on final-color admission and depth coverage. | `first_person_aa_requested` and `first_person_aa_active` in `omv/src/screen/runtime/draw_passes.rs` require the Final Output master and current first-person depth. The frame graph disables that depth requirement for the world-only provider. `bloom_hdr_compose.hlsl` uses the center and four axial depth samples to gate Fast FXAA. It has single-frame color and can soften an edge visible in that frame. The selected provider, pass admission, and missing coverage in the reported session are open. |
| The world resolve limits foreground trails on exposed surfaces. | `HistoryDepthAgreement` caps the best match using the nearer contributors to bilinear history. Symmetric weighting of all depth errors disrupted slope convergence and slow strafes. The cap is directional, so mixed history can still include farther surfaces. |
| Geometry selection sees the jittered world lens. | `render_world_scene_graph_body` changes the live frustum before calling native world rendering. Existing [radare2 output](../analysis/radare2/output/fnv_omv_taa_contract_reconfirmation_20261007.txt) shows native culling consumes the frustum before the later raster projection upload. Any geometry dropped at selection is unavailable to the resolve. The same output establishes a candidate upload boundary and the remaining caller and restoration gaps. |
| The temporal commit can miss its deadline. | Pre-world admission checks prepared history, projection and depth transport readiness. The later primary and pre-first-person retry each acquire the world/depth owners nonblockingly. A rejected or unavailable depth, target mismatch, or failed GPU operation can prevent copy-back after native jitter has already moved the raster. World-pipeline applied totals also include atmosphere work. They cannot establish a TAA commit on the reported frames. |
| The compose graph can add detail outside TAA. | World TAA runs at the completed-world boundary. Coherent-world atmosphere when still pending, world-only AO when using its external-depth route, world motion blur in first-person mode, native hands/weapons, and final image effects can run afterward. Identify the first stage where the edge moves before changing effect order. |

The existing offline tests cover a constant-depth wire, a far checkerboard,
a smooth depth slope, camera reprojection and sky/geometry rejection. The
companion silhouette test covers three authored single-frame edge slopes.
Those image checks passed on the original standalone 32-bit Wine D3D9 test
path. The original MRT shader compiled to 391 instructions against its
390-instruction ceiling. The expanded depth footprint needs a revised bound
for its measured silhouette stability.

### 1. Record the failing sequence

Use the same build, save, resolution, active depth provider and effects for
the first comparison. Capture a short lossless or high-quality sequence at
native output size. Stand still with the reported weapon in front of both a
plain wall and a detailed background, strafe slowly past a nearby opaque
edge, then pan slowly, aim down sights and reload. Repeat the steady and slow
motion cases with TAA off, which also disables the automatic weapon companion.
Use built-in SMAA with TAA both on and off to hold the later spatial AA stage
constant across that comparison. Record the active TAA, spatial AA and Final
Output settings, the affected weapon and its asset source, and the OMV log.

If needed, isolate a scene with the relevant AO, atmosphere, motion blur and
finishing effects one at a time. Classify jitter locked to the R2 phase on
static geometry, pixel stair-steps on the viewmodel, trails on moving content,
and jitter on the background immediately beside the weapon. Reuse existing
world/depth counters and GPU spans. If those cannot distinguish admission from
actual copy-back, capture a bounded opt-in sequence with the jitter phase,
history use/commit, target/epoch and first-person coverage. Use the owner's
captured inputs at the actual shipped pass boundary for each offline
fail-first regression where possible. The owner runs all native game
comparisons.

### 2. Give the viewmodel dependable spatial AA

Keep native first-person and UI projections centered. With current exact
first-person coverage, make AA admission independent of creative grading and
give it one owner before display noise and optics. Compare a companion fused
into an already scheduled compose with a dedicated operation at the existing
pre-finishing spatial boundary when compose is bypassed. A standalone path
must preserve the input's color domain and alpha. Check explicit spatial AA
admission against the stage that can actually run, so only one operation
filters the viewmodel. Preserve the Final Output bypass for its own effects.

Start by measuring existing masked FXAA across both sides of moving weapon
silhouettes. Use the reference SMAA 1x graph as the higher-quality comparison
if FXAA widens edges or misses diagonals or thin details. A masked SMAA design
must keep edge search context on both sides and restrict the final blend to a
proven footprint. Account for its extra draws and scratch targets before
selecting it. Test animated hands, aiming, reload, thin sights and any actual
alpha-tested or blended material in the capture. Depth indicates
depth-writing coverage. Any additional material coverage requires proof from
its draw, depth and blend semantics.

For world-only depth, verify a provider-independent viewmodel coverage
producer against the native first-person boundary before proposing one. A
bounded full-image SMAA 1x route at the existing spatial stage is the fallback
candidate if dedicated coverage cannot be proven. Select it only if world
sharpness, edge quality and frame cost meet the same acceptance gates.
Preserve exclusive depth ownership, and carry only current, target-matched
coverage into final AA. If spatial AA leaves objectionable animation shimmer,
investigate independently resolved viewmodel color and coverage with previous
deformation and the first-person lens. Compositing a mixed foreground/world
image against one motion field cannot align both layers.

### 3. Stabilize the world resolve and its frame boundary

1. **Align reconstruction, depth and confidence at silhouettes.** Keep the
   existing fixed output grid and rendered-lens depth reconstruction. Compare
   a matched current-footprint gather and depth-aware foreground sample
   selection where depth changes abruptly. Validate history against its
   actual contributing weights and distinguish local slope from a separate
   surface. Consider explicitly filtering compatible history taps with
   renormalized weights if the existing bilinear read cannot meet both slope
   and silhouette tests. A stricter tolerance or selecting the nearest key
   alone would still leave mixed bilinear color. Preserve enough accumulated
   coverage for thin features. The same depth/key mapping must drive both MRT
   and two-pass variants with preserved engine alpha.
2. **Improve temporal confidence before adding taps.** Compare the current
   five-tap statistics with a jitter-aware neighborhood centered consistently
   with reconstructed color. Test direction-preserving clipping and reduced
   retention during demonstrated disocclusion or low confidence. Hold the R2
   sequence and user controls constant during that comparison. If repeated
   fractional reprojection still softens stable detail, compare a better
   history filter with bilinear using its full validation footprint and actual
   compiled cost. Measure sharpening as a separate variable and remove it from
   feedback only if a proven presentation path preserves the intended output.
3. **Make jitter and completion observable as one world transaction.** Carry
   the applied projection and target identity through the pre-first-person
   deadline. Accept recursive history only after successful copy-back. For a
   viable device and exact still-bound target, prove a bounded current-color
   unjitter path for frames whose depth or history becomes unavailable after
   admission. A failed or skipped resolve must expire the transaction and any
   incompatible previous history. Cover shader preparation, resize, reset,
   provider handoff, configuration changes, camera discontinuity and retry.
4. **Move jitter to raster projection if native visibility or producer
   evidence requires it.** Prove every relevant world upload and pass
   (including sky, shadows, water and alpha), visibility at frustum and
   portal boundaries, the producer pose paired with depth, and renderer state
   restoration before selecting a hook. Keep an unjittered visibility contract
   with conservative pixel-edge coverage. Reverify the executable and calling
   convention and respect the existing provider and deferred startup owners.

### 4. Add object motion where it changes the result

Use screen-space displacement from the current to previous unjittered
projection in pixel units, with a distinct validity signal and matching depth
and coverage. Existing camera reprojection already supplies the static-world
case. First prove one opaque rigid family with stable object identity,
previous transform at the actual render submission, lifetime/reset behavior,
and full occlusion/alpha/visibility parity between color and motion. A moving
character, held weapon or deforming foliage has different input obligations.
For skinning, capture previous bone palettes and any partition/vertex
deformation data used by the draw. Treat newly visible surfaces and unresolved
translucent or animated shading through independently qualified history
confidence or reactive coverage. Velocity alone supplies displacement.

Compare writing motion during the original geometry draw against a restricted
motion pass only after proving D3D9 target compatibility, shader variants,
depth/stencil, alpha-test, blend and render-state ownership. A full-resolution
two-channel FP16 velocity target alone costs about 7.9 MiB at 1920x1080 and
31.6 MiB at 3840x2160, before validity, bandwidth and geometry submission.
Measure a rigid pilot with the camera held still and the object moving across
a different-depth background. Expand to skinned and procedural routes only
where the same test proves a visible win. [Temporal AA survey](https://www.leiy.cc/publications/TAA/TemporalAA.pdf)
[AMD temporal integration guide](https://gpuopen.com/manuals/fsr_sdk/techniques/super-resolution-temporal/)

### Qualification and acceptance

| Boundary | Required result |
| --- | --- |
| Static and slow-moving world | Less phase-correlated edge displacement and temporal variance over the R2 sequence. Preserve thin-line contrast, edge width and smooth-slope convergence. Use pixel-area coverage or captured reference inputs and compare the identical shipped path before and after. |
| Occlusion and independently moving geometry | Reduce residual foreground color on newly revealed background and report trail amplitude and persistence. Check slow translation and rotation, opaque depth breaks, sky silhouettes, and moving rigid or skinned cases only for proven routes. |
| Viewmodel and composition | Reduce silhouette error while standing, aiming, strafing and reloading. Check both sides of the edge, off-mask world detail, target/epoch ownership, both depth providers, the Final Output bypass, explicit SMAA, native HUD, and the reported interacting effects. |
| Work and lifecycle | Enforce the variant ceilings in [Budgets](#budgets). Require a measured quality benefit for any further budget increase. Record draw/copy/switch counts, scratch bytes and GPU frame-time distributions for matching settings. |

Run the captured fail-first regressions, all production shader variants and
work budgets, the OMV suite and the `i686-pc-windows-gnu` release build during
implementation. Reuse the shipped D3D9 harness. Keep render callbacks bounded
and preserve the startup footprint. Before hook, config or owner changes, apply
the [startup contract](nvse_startup_phase_safety.md) and
[OMV startup errata](graphics_fnv_atmosphere_startup_crash_errata.md).
Compare 3x3 filtering, closest-depth velocity dilation and sharper history
reconstruction by their measured quality and work on OMV inputs.
[Playdead production resolve](https://github.com/playdeadgames/temporal/blob/master/Assets/Shaders/TemporalReprojection.shader)
[Microsoft temporal AA sample](https://learn.microsoft.com/en-us/samples/microsoft/xbox-gdk-samples/temporalantialiasing/)

For follow-up changes, compare game image quality and performance with the
same save, weapon, movement and settings before requesting acceptance.
