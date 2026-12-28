# FNV depth-of-field pipeline

## Purpose and user-visible behavior

OMV provides an engine-side near/far depth-of-field effect with automatic or
manual focus, vanilla-DOF arbitration, round or soft blur shapes, and balanced,
high, or ultra gather quality. It runs after its required scene inputs are
available, preserves the engine target's alpha, and never replaces native
Fallout New Vegas DOF while `respect_vanilla_dof` grants native ownership.

Configuration belongs to
`graphics.embedded_effects.depth_of_field` in `omv.toml` and the OMV workbench.
It is visual configuration and may participate in presets. The selected depth
provider is a separate machine-local option and is never captured by a preset.

OMV Default 1.16.0 uses automatic focus, High quality and Round blur.
Near radius 2 at strength 1 and far radius 4 at strength 0.5 cap each
optical footprint at two reference pixels at 1080p. Distant strength
is 0.1 over the 21551.82 to 55172.29 interval introduced in 1.9.0.
Sky strength is zero, leaving optical and distant blur active at the horizon.

Rich Blue Shadows and Soft Western retain the earlier 4.238622 near and
15.59164 far reference radii. Soft Western selects the Soft filter without
changing focus ownership. Saved profiles retain their own settings. In
1.7.0 and 1.8.0 the saved end preceded the start, so rendering used the
minimum interval of 0.1 game units.

The RTX 5060 tester measured approximately 4-5 FPS of incremental DOF cost at
3440x1440. That is a runtime observation on one machine, not a universal
performance result. Static source proves the work described below but cannot
predict the delivered FPS improvement.

## Architecture and ownership

`omv/src/effects/postprocess/depth_of_field.rs` owns shader preparation, device
shader objects, focus history, intermediate targets, pass ordering, D3D state,
and runtime sanitization. HLSL sources under `omv/shaders/embedded/dof_*.hlsl`
own the per-pass equations. `omv/src/screen/runtime/` owns applicability
preflight, the outer all-state/attachment transaction, scene-color copy, device
reset, and master-off resource teardown.

Shader bytecode is prepared by the named `omv-dof-compile` worker. The render
thread creates gather and soft-filter shaders for the selected quality, style,
and active layers. An unavailable selected profile or a failed target
allocation enters a bounded retry interval. Changing profile can try
immediately. A rejected DOF stage preserves the last completed scene color.

The complete pass graph is:

1. update the 2x1 focus history in Auto, or use the manual focus distance;
2. derive signed full-resolution CoC and far opacity from world and optional
   first-person depth;
3. prefilter scene color and CoC to half resolution;
4. when near blur is enabled, reduce, dilate, and smooth a conservative near
   mask;
5. gather the far layer when requested;
6. gather the near premultiplied layer when requested;
7. for soft style, filter each requested layer twice, with a radius-dependent
   blend for the far layer in the layer-aware path;
8. bilateral-upsample far, upsample near, and composite over scene color.

Focus history uses two RGBA16F 2x1 render targets. The left texel stores
automatic reciprocal lens distance and signed logarithmic velocity. The right
texel stores the locked and pending log depths and the elapsed confirmation or
dropout time. Both texels update from the same previous history in one draw.
Manual focus binds a clamped distance and allocates no history textures.

The full-resolution CoC target stores normalized signed radius in red and
far opacity in green. Red `6` and negative green opacity mark an excluded
first-person donor and receiver. The target uses
G16R16F when available, with an A16B16G16R16F fallback. Other formats are checked
on the created adapter and device, including linear filtering where required.
Targets follow the image size and active layers and are released on device loss
or effect shutdown.

World and first-person captures publish the viewport of the bound native
color attachment. Scene-post image coordinates map through that viewport
into the corresponding depth texture independently of presentation size.
When the producer viewport is unavailable, DOF cannot use that depth view.
A committed world TAA resolve supplies its matching raster offset. On a
jittered or rescaled image, CoC uses the frontmost valid sample in the
current color footprint, including when the nearest depth texel is clear.
The one-to-one world path reads one depth texel. First-person depth remains
unjittered. All world depth taps stay inside the producer rectangle.
Clear-depth tolerance uses half a quantization step of the captured depth
format. Clear depth reconstructs to the camera's far plane. Autofocus still
excludes the native sky interval when choosing a subject.

### Gameplay autofocus

The focus shader point-samples world depth at the center of the image and eight
surrounding positions. Four tight taps and four wider taps vote for depth
clusters. The center has the highest individual weight and breaks ties. An
isolated center hit remains eligible when no supported cluster is visible. The
radius and cluster controls set the footprint in image-height units and the
depth agreement. The focus deadband filters small changes within the locked
cluster. A lens-span or aiming-policy change clears challenger confirmation
while preserving lens motion. A source or destination viewport change
invalidates history.

First-person exploration holds the locked depth while camera rotation would
carry a subject across the focus finder faster than the confirmation interval.
The hold also covers one confirmation interval after the pan slows. Lens
motion continues toward the locked depth, and the pending challenger is reset.
Rotation comes from consecutive captured world-camera transforms and is
measured against the active vertical frustum. Small finders use the central
region of the default finder as a motion floor. A zero-radius finder retains
point autofocus without a pan hold. Third person uses a wider horizontal inner
pair. A confirmed native ADS or scoped frame uses a tighter outer region
centered in the viewport and acquires normally during a turn. The native
crosshair world point belongs to the UI update and is not a depth input for
this pass. An unavailable aiming query still protects the viewmodel coverage.

A supported replacement can acquire after one 60 Hz reference interval when
the locked cluster has less than one quarter of its support. An ambiguous or
isolated replacement must survive 120 ms. An empty footprint holds the locked
subject for 280 ms, then the lens eases toward the 21551.82-unit gameplay
deep-focus distance, clamped to the camera depth range. This preserves the
shipped fallback distance independently of artistic distant blur. The near
and far response settings control the critically damped, elapsed-time lens
update in reciprocal distance. Retargeting uses the current lens velocity
and bounds overshoot at the new focus distance.

Automatic history is published only after successful composition. It is
invalidated by Manual mode, skipped or discontinuous frames, target recreation,
provider or depth-convention changes, camera-view changes, and large camera
cuts. Reacquisition initializes the lens on the new subject and eases in the
effect. Native DOF handoff uses the same blend-in interval.

### Slight defocus and distant blur

In Auto mode, the lens drives the signed blur radius. Beyond the 2000-unit
gameplay focus reference, the CoC width stays fixed in reciprocal distance so
the focal band grows with distance. The artistic response uses the authored
1080p radii. Far opacity eases in between 0.5 and 2 reference pixels. Near and
far footprints gain blend authority between 2 and 8 reference pixels. The
artistic distant term eases in outside the focal band using relative depth
separation. It still works when the optical radius remains subpixel.
Reconstruction and tap spacing still use actual output pixels. Manual mode
keeps its world optical and opacity equations.

Finite and clear-depth pixels use the same optical and distant far blur.
Prefiltering, gathering, soft filtering, and composition compare their
continuous CoC values. An object crossing the skyline can share blur samples
with the background on either side. The old sky key excluded cross-boundary
samples at every stage, and low sky strength could preserve a sharp silhouette
above the skyline while the same silhouette was blurred against the terrain.

Sky Strength adds opacity and can raise the far radius over the last 0.5
percent of the camera depth range, where the native sky pass can write finite
depth. The contribution ramps continuously to the clear-depth endpoint. The
extra radius is capped at 60 percent of the configured far radius while the
opacity contribution increases across the full 0-1 slider range. At zero only
the shared optical and distant terms remain.

### Near and far reconstruction

Auto and frames with usable viewmodel depth use the paired prefilter. Each
half-resolution donor carries color from its own layer. The layer-aware far
gather uses one point read per tap. The near gather pairs scene color and CoC
at full resolution so thin foreground edges can still contribute.

Small near footprints integrate full-resolution color and coverage from the
four bilinear contributors. The larger gather takes over between two and four
output pixels. The near mask reads the corresponding full-resolution support
even when the tile passes can be skipped. It propagates every
donor tile that can reach the receiver on each axis. This separable square is
a conservative bound on the circular footprint. Near gathering normalizes
premultiplied color and coverage with the same spatial weight. Soft filtering
scales offsets by the local footprint. A layer whose maximum radius is two
pixels or less skips both Soft filter draws.

Far gather and reconstruction admit nearer defocused donors where their blur
disks reach a farther receiver. Farther samples retain their compatibility
ramp so that focused surfaces remain isolated. Low-confidence far
reconstruction uses up to four full-resolution background taps. Auto also
estimates background color under partially covered foreground
edges from nearby visible samples. The available surface limits this estimate
to scene pixels already visible to the camera. Protected viewmodel pixels are
excluded as donors and receivers. Manual keeps its own gather policy across
hip-fire and ADS. Composition preserves scene alpha and floating-point
highlight headroom.

### First-person sights

The Fallout New Vegas depth provider captures first-person depth after native
hands and weapons have rendered. DOF samples the native aiming state only in
the serialized scene-post callback after this frame's first-person draw. It
reads the live player process `IsAiming` virtual and the HUD scope-visibility
byte. The process slot and scope setter are independently verified in the
[native disassembly](../analysis/radare2/output/perf/fnv_dof_viewmodel_aim_contract.txt).
OMV retains no engine pointer and leaves native DOF arbitration in charge
when configured.

While aiming, a non-clear first-person depth texel identifies the receiver.
The CoC pass writes an excluded donor key and a negative green marker. Composition
returns the incoming RGBA before evaluating far, small-radius, or expanded
near blur. A zero radius by itself would still let the expanded near layer
cover the sights. The same marker excludes protected color from the prefilter,
and the positive donor key excludes the texel from the near gather. Hip-fire strength
continues to affect the viewmodel when the native query reports that aiming is
inactive.

An unavailable aim query conservatively protects a rendered viewmodel. If
the matching first-person texture or its depth convention is unavailable on a
protected frame, DOF leaves the scene color in the phase graph. A world-only
depth texture cannot identify the viewmodel after composition. The external
Depth Resolve provider retains its world-only contract.

## GPU and D3D9 performance contract

The layer-aware far gather issues one texture instruction per tap, half the
legacy count for the same tier. The near gather retains two textures per tap.
Small near footprints add up to eight reads through one bounded loop and
short-circuit the wide kernel at or below two pixels. Resolving resampled
world color adds at most three depth reads in CoC.
The bounded full-resolution fallback adds at most eight reads in eligible
pixels. Near dilation visits only the tile reach allowed by the current near
settings. An Auto near layer that cannot reach two output pixels skips the
tile reduction and dilation traversals.

Frame constants carry reference radii, depth-image rectangles, depth precision,
and the focus policy. The pass ABI remains s0-s4. The frame clears those
bindings at entry, and Soft ping-pong clears its source before writing to
that texture. Pipeline setup sets the sample mask and relevant fog, clipping,
blend, alpha-test, stencil, sampler, and color state.

Every pass uses one three-vertex full-screen triangle with the D3D9 half-pixel
offset. Rasterized pixel-center UVs remain identical to the previous strip,
while the fourth transformed vertex and diagonal strip boundary are removed.

Gather shaders are specialized by quality and blur style. Round variants do
not evaluate the soft exponential or a per-pixel uniform shape branch. Soft
variants retain the configured softness interpolation but use the fixed
rotation required by the soft contract. Soft-layer filters are specialized as
near or far, so compatibility selection is not repeated inside every tap.

Round gathers use a unit rotation, including when the screen hash degenerates.
Auto uses the same outer aperture radius across Balanced, High and Ultra.
Manual keeps the original 0.68 outer ring for Balanced's twelve taps.
The soft passes read the existing Manual flag at c4.w. Manual uses the
full spacing prepared by the CPU. Auto scales spacing by the local CoC
and blends in the soft filter between two and four pixels. Carrying the
CoC directly avoids dividing the radius back out. Applying Auto's
rescaling to Manual changed the near, focus and far probes in the
shipped image regression. The distinction adds no pass or sample.

High/ultra near composition retains the exact separable
`[1 2 1]^2 / 16` reconstruction kernel. The shader derives the fractional
full-to-half-resolution phase, combines the four resulting discrete weights
into two positive linear reads on each axis, and takes their Cartesian product.
This produces the same clamped nine-sample result with four texture
instructions. Fixed half-texel offsets are intentionally not used because they
would change weights on alternating full-resolution pixels. The equivalence
relies on the explicitly bound linear near-layer sampler and is covered by a
deterministic CPU reference test across subpixel phases and image borders.

No D3D query, allocation, file I/O, shader compilation, log formatting, or
blocking lock occurs in the admitted steady-state draw.

## Failure and compatibility boundaries

World camera availability, depth convention, and at least one near/far
consumer are mandatory. The optional first-person layer requires its own depth
texture and valid camera and convention. It uses the first-person projection's
near and far planes. An unsupported required format disables DOF for the current
device. Failed device setup retries after a short interval. Failed intermediate
allocation or shader creation leaves the phase color graph on its last completed
output and backs off only the selected profile. Selecting a different profile
can proceed immediately.

All temporary resources are OMV-owned COM references. OMV never patches the
game's DOF shader, changes engine target formats, evicts device-global managed
resources, or reads back GPU data. The outer render transaction restores all
render targets and depth/stencil attachments before applying the captured
state block.

## Validation and runtime acceptance

The OMV shader suite compiles every focus, CoC, prefilter, near-mask, round/soft
gather, near/far soft-filter, and compose variant for `ps_3_0`. Static tests
also cover applicability and the enclosing transaction ordering. The supported
commands are:

```text
cargo test --target i686-pc-windows-gnu -p omv
cargo build --release --target i686-pc-windows-gnu -p omv
git diff --check
```

On 2026-07-29, all 417 OMV tests passed under Wine, including every DOF shader
variant, static work budgets, and the phase-and-border CPU equivalence test for
the four-sample near reconstruction. The optimized `i686-pc-windows-gnu` OMV
release target built successfully.

Runtime acceptance must use the same save, camera, resolution, depth provider,
and presentation mode before and after the build. Measure balanced, high, and
ultra separately with near-only, far-only, and near+far subjects; repeat round
and soft styles. Verify automatic/manual focus, weapon/first-person separation,
sky and distant blur, odd target dimensions, vanilla DOF handoff/resume,
forward/reversed depth, device reset, and master off/on. Static validation
does not replace this image and frame-time playtest.

For the skyline regression, keep an out-of-focus tree or similar silhouette
crossing a distant ridge in the same frame. With Far Strength or Distant Blur
active and Sky Strength at zero, the silhouette should remain blurred on both
sides of the ridge. Increasing Sky Strength must not introduce a hard break
in edge softness where the background changes.

Keep the same view and repeat with a small Near Radius and an out-of-focus
branch or fence in front of the focal plane. Coverage should persist while the
feature moves between half-resolution centers. Check the same edge with TAA
enabled and across a letterboxed scene. The edge should follow the displayed
geometry through the viewport conversion.
