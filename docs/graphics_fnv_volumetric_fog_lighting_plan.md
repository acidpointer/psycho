# FNV volumetric fog and lighting research plan

Date: 2026-07-17

Scope: best-quality volumetric fog and volumetric lighting for OMV, using
Anomaly Screen Space Shaders 23.5, TESReloaded/NVR, OMV's proven FNV contracts,
and permissively licensed post-process references as research inputs.

## Executive decision

OMV can implement both effects, but they must share one engine-owned atmosphere
pipeline rather than be two unrelated fullscreen shaders.

Implementable after Phase 0 closes the listed composition contract:

- depth-terminated distance and exponential height fog;
- heterogeneous world-anchored fog density;
- linear-radiance extinction and in-scattering after Phase 0 proves the source
  transfer function and exposure state;
- directional sun in-scattering using native FNV sun/sky/fog data;
- screen-space occluded shafts used as a final directional-scattering modulation;
- half-resolution integration, temporal reprojection, and bilateral upsampling;
- world-only composition before first-person and UI rendering.

The completed Phase 6 audits prove a bounded scene-wide local-light path:
`ShadowSceneNode +0xB4` is stable across the world light/shadow transaction and
remains available when native shadow drawing and both native shadow counts are
disabled. OMV copies and ranks positional-light scalars there. Completed native
shadow textures are optional per-light enrichment, never enumeration ownership.

Still not implementable honestly:

- true shadow-map-marched directional volumetric lighting;
- cookies or inferred spot-light cones;
- complete replacement of native fog on every opaque, transparent, water, sky,
  and forward-rendered path.

## What Anomaly SSS actually provides

The useful source root is:

`.research/Anomaly - SSS 23.5`

### Fog

The main height-fog logic is in:

`92 - FOG/gamedata/shaders/r3/screenspace_fog.h`

It adds a height term to existing distance fog and blends fog color toward the
sun color. It is inexpensive and useful as a visual reference, but it is not
volumetric integration: it has no transmittance integration, density volume,
shadow sampling, or temporal accumulation.

The package's "fog scattering" pipeline is:

- `92 - FOG/gamedata/shaders/r3/ssfx_fog_scattering_blur.ps`
- `92 - FOG/gamedata/shaders/r3/ssfx_fog_scattering.ps`

It blurs scene color at reduced resolution and spreads bright color where fog
is dense. It is not physically based scattering and is not depth-bilateral. It
also contains an out-of-bounds offset loop. OMV should not port this as its
primary volumetric fog.

### Directional volumetric sun

The strongest directional reference is:

`08 - New Shadow & Light Features/gamedata/shaders/r3/accum_volumetric_sun.ps`

It ray-marches the camera ray through the active sun shadow map using 15, 25,
or 30 samples, jittered by an engine-provided texture. This is genuine shadowed
directional volumetric lighting, but its result depends on engine-owned linear
depth, the active cascade shadow texture, `m_shadow`, sun constants, and a
dedicated volumetric accumulator.

### Local volumetric lights

The local-light implementation is centered on:

- `08 - New Shadow & Light Features/gamedata/shaders/r3/accum_volumetric.vs`
- `08 - New Shadow & Light Features/gamedata/shaders/r3/accum_volumetric.ps`
- `08 - New Shadow & Light Features/gamedata/shaders/r3/ssfx_volumetric_blur.ps`
- `08 - New Shadow & Light Features/gamedata/shaders/r3/ssfx_volumetric_combine.ps`

The engine renders 24-120 slices through each point/spot light volume into a
one-eighth-resolution FP16 target. The shader consumes per-light bounds,
position/radius, color, cookie projection, light shadow map, and light shadow
matrix. This is not portable without equivalent engine ownership.

### Temporal and noise lessons

Anomaly's whole-scene TAA depends on four MRT G-buffer outputs and motion vectors
for static, skinned, foliage, sky, HUD, and procedural animation paths. That
contract does not transfer to FNV.

Transferable ideas are:

- jitter ray starts with blue/interleaved noise;
- render expensive volume integration below full resolution;
- retain unsharpened history;
- reject history at depth and geometry discontinuities;
- apply volume effects before the final post-process chain.

There is no atmospheric Rayleigh/Mie LUT system or volumetric-cloud renderer in
this Anomaly package.

## Other references

### TESReloaded/NVR

`.research/TESReloaded10-master/src/hlsl/NewVegas/Effects/VolumetricFog.fx.hlsl`
is the closest FNV-specific fog reference. It proves useful input selection:
active fog color/range/power, sky upper/lower/horizon colors, sun direction,
sun light/disk colors, daylight, camera position, and exterior state.

Its 32-step height layer and tuned formulas should not be copied directly. OMV
can integrate exponential height density analytically and use samples only for
heterogeneous density until it owns a true per-sample shadow visibility source.

NVR's sun and local shadow code is valuable as an ownership map, but NVR creates
and owns its own cascade atlas, point cubemaps, spotlight maps, matrices, formats,
and update lifetime. OMV cannot sample those resources as if they were vanilla.

NVR is GPL-3.0-or-later with additional terms. Treat it as an architecture and
contract reference unless licensing requirements are deliberately adopted.

### GShade/ReShade research

The CC0/MIT fog examples under `.research/GShade-master/Shaders` are useful for
depth-aware composition and fallback modes. They are not the target quality.
Use independently sourced CC0 blue noise rather than copying an asset with
unclear provenance.

No explicit license was found in the Anomaly SSS package root. Its code should
be treated as research/architecture input, not copied into OMV.

## Proven OMV/FNV inputs

OMV already owns:

- full-resolution world INTZ depth after `RenderWorldSceneGraph`;
- first-person INTZ depth after `RenderFirstPerson`;
- exact near/far, frustum, depth direction, and camera world transform;
- capture epochs and camera-cut/teleport rejection patterns;
- fog start/end/power from the active `BSFogProperty`;
- projected sun screen position and daylight;
- native sky upper/lower/horizon colors;
- native directional sun and sun-disk colors;
- native sun direction;
- exterior/interior state;
- FP16 half-resolution render targets and temporal history patterns;
- a world-only post-world/pre-first-person boundary;
- an HDR world target in observed runtime paths before vanilla image space.

The HDR target format does not by itself prove linear radiance. Phase 0 must
still establish the scene transfer function, native color encoding, exposure
state, and alpha semantics on the active DXVK path before physical composition
is enabled.

Authoritative fog evidence also proves that active `BSFogProperty` fields are:

- `+0x20/+0x24/+0x28`: RGB fog color;
- `+0x2C`: fog start;
- `+0x30`: fog end;
- `+0x60`: fog power.

The color fields are populated by the constructor and published by the camera
writer into the native fog shader constants. `EnvironmentFrame` can therefore
be extended with validated RGB from the same already validated object.

The completed stage-ownership audit further proves:

- `BSShaderManager` camera publication copies `BSFogProperty +0x20/+0x24/+0x28`
  into the active fog constant block before world drawing;
- there are nine direct write sites for active fog R and seven each for G/B,
  with the extra R writes belonging to default-versus-active branches rather
  than a separate color source;
- all 14 source-derived NVR fog-removal sites replace direct calls to
  `GetFogProperty @ 0x00B55520` across multiple shader families;
- `NiDX9RenderState::SetFog @ 0x00E87C50` consumes the selected property's fog
  enable/mode/range/color and emits D3D9 fog render states per draw;
- NVR's underwater intervention replaces a separate two-float writer at
  `0x004EC8EE`, so underwater fog is not covered by the scene fog-property
  replacement alone.

This proves broad per-draw native fog ownership, not exhaustive draw-class
coverage. It strengthens the supplemental-fog decision and rejects a guessed
single global render-state toggle as a safe full replacement.

## Missing contracts

### Color space and exposure

Beer-Lambert composition is valid only when source color, fog/sky/sun inputs,
and in-scattered radiance share one linear space. OMV's native-sky path currently
linearizes native colors explicitly, and NVR's fog reference linearizes both its
source and fog color before composition. Required runtime contract:

- world-source transfer function and channel range;
- whether vanilla image space or DXVK has applied exposure or tonemapping;
- native fog, sky, and sun color encoding;
- world-target alpha meaning and preservation rule;
- a fail-closed bypass when these facts disagree or are unavailable.

### Native fog replacement

Native fog is already applied across engine draw paths. Applying a full distance
fog replacement afterward can double extinction and color. A safe first version
must add only a supplemental heterogeneous/height medium while preserving native
distance fog.

A full replacement needs proof of:

- every opaque, alpha-tested, transparent, water, sky, particle, and forward fog path;
- one intervention point that disables native fog without losing coverage;
- restoration behavior for first person, UI, image space, and other plugins;
- underwater and interior ownership.

Static audit status: the 14 known NVR `GetFogProperty` interception sites and
the separate underwater site are now mapped. Runtime draw coverage is still
required to show that this source-derived list covers every relevant draw class
and that disabling those paths does not leave mixed native/post fog.

### Directional shadows

No shader-readable vanilla sun shadow texture contract is proven. The existing
`ShadowProj` global is a matrix, not a texture. NVR replaces vanilla shadow-map
ownership with its own resources.

Required contract:

- texture handle and lifetime;
- depth/VSM/EVSM encoding;
- light-space matrix;
- cascade count, split/containment, atlas layout, and transition rules;
- comparison/bias behavior;
- active render phase and compatibility owner.

### Local lights

`ShadowLightShader::UpdateLights @ 0x00B78A90` publishes draw-scoped arrays for
up to ten lights selected for a material/pass. That is not yet a stable scene
light list.

Required contract:

- stable visible-light enumeration or a safe bounded value-copy hook;
- world-space position, direction, type, radius, and color semantics;
- deduplication identity and frame lifetime;
- spot cookie and shadow resources;
- behavior for player, muzzle, projectile, and scripted lights.

The first light-resource audit confirms that `UpdateLights` is called from the
current PPLighting draw setup, reads the current pass's bounded light array, and
writes up to ten draw-scoped transformed constants. It is not a persistent
scene-visible light list. `ShadowProj` is likewise a per-draw matrix constant,
not a shadow texture.

The focused lifecycle audit closes one local-light ownership link. Each selected
shadow-light object is a `0x250`-byte object constructed by `0x00B9FDA0`; its
refcounted `+0x10C` rendered texture is initialized null, lazily acquired by
`0x00B6D3F0`, assigned by `0x00B5AEE0`, and returned through `0x00B6D4C0` on
invalidation or destruction. The manager grows this reusable pool with rendered
texture type `0x2B`. `0x00B9F780` waits for the queued shadow render, renders
offscreen into `+0x10C`, applies image-space effect `0x11` in place, and can
publish the resulting texture through shader-interface selector 9. Type `0x2B`
resolves to a 1024x1024 texture. Its default format value is `0x72`
(`D3DFMT_R32F`); `SetShaderPackage @ 0x00B4F710` changes it to `0x15`
(`D3DFMT_A8R8G8B8`) for the ATI compatibility path. The former D24X8
classification was an enum error: D24X8 is `0x4D`. The paired
`0x00BA30F0`/`0x00BA3130` calls are semaphore signal/wait operations for queued
render work, not texture-slot bindings. This proves a retained per-local-light
rendered texture, not a directional sun shadow texture. More importantly,
`0x00B9F780` copies the completed light view and projection state into the same
object at `+0x50`, `+0x90`, and composed `+0x10` before it returns. The texture
assignment at `0x00B5AEE0` is explicitly refcounted. A producer-boundary hook
can therefore retain the texture, copy the matrices and scalar light values,
and release the texture explicitly after use or epoch replacement without
depending on the native PPLighting sampler path. `0x00B9CFD0` is only a
refcounted setter for the
render accumulator's `+0x1A0` owner. It does not publish a shadow constant or
encode shadow depth.

The installed shader packages close the native writer and reader ABI. Selector
7 renders the local shadow caster groups. Its DepthMap packages pair vertex
group C entries 92-95 (`SLS2092.vso` through `SLS2095.vso`) with pixel group B
entries 90-91 (`SLS2090.pso` and the alpha-textured `SLS2091.pso`). The writer's
red channel is the scalar consumed by lighting. In shader notation it is:

`D = length(-t0) * (1 - c16.w / dot(-t0, normalize(c16.xyz))) / c14.x`

The alpha-textured variant writes the same `D` to red and preserves sampled
alpha in the output alpha channel. `SLS2090.pso`, all four DepthMap vertex
variants, and this red-channel formula are identical across all 16 installed
shader packages. `SLS2091.pso` has two compiler schedules, but both retain the
same red-channel formula and alpha result. Consequently the ATI
`D3DFMT_A8R8G8B8` path is not a multi-channel packed-depth encoding: it stores
the same scalar in red at 8-bit precision. OMV may sample `.r` for both formats,
with a format-appropriate bias floor for the quantized compatibility path.

The `SimpleShadow` sampling audit identifies the native reader. `PPLighting`
vertex group C entries 89-91 are three
`lighting\2x\v\SimpleShadow.v.hlsl` variants. `FUN_00BF0720` installs each one
through the refcounted vertex-shader setter `0x00B79950` and pairs each with the
pixel family rooted at group B entry 152 through the refcounted pixel-shader
setter `0x00B80600`. When shader mode `0x011F91B0` is 3, the observed pixel
lookup is `0x011FDD68 + 0x011F948C * 8`; otherwise it uses entry 152 directly.
The compiled reader variants are `SLS2152s3.pso` and `SLS2153.pso` through
`SLS2157.pso`. They sample a normal 2D texture at `s6`, read `.r`, and perform a
manual comparison rather than using a D3D comparison sampler. The projected
coordinates and comparison are:

- `uv.x = 0.5 * shadow.x / shadow.w + 0.5`;
- `uv.y = 0.5 - 0.5 * shadow.y / shadow.w`;
- lit when `shadow.z < texture.r + bias`, shadowed otherwise.

The shader family contains 2-, 5-, and 9-tap PCF variants. All 16 installed
packages preserve this projection, red-channel read, and compare direction.
They contain two native bias families: `0.000195312503` and `0.00117187505`;
the active high-quality package 019 uses `0.00117187505`. The native bytecode
saturates sample coordinates to the texture edge. OMV must instead reject
`shadow.w <= 0` and coordinates outside `[0,1]` as unshadowed before sampling,
so an out-of-projection ray step cannot smear the edge texel across a volume.

This is shader-package setup, not a useful cross-plugin texture binding ABI.
`0x00B80600` only updates the package pixel-shader pointer at `+0x44`; it never
calls D3D `SetTexture`. `PROJ_SHADOW` is a shader compile define, while
`ShadowProj` backing `0x011FD968` is populated separately by the per-draw matrix
writer `0x00B7B930`. The diagnostic current-shadow global `0x011F9174` has one
write from the selected-light render loop and no read references. OMV does not
need to recover this indirect native sampler path now that the producer object
itself provides the refcounted texture and finalized matrices.

The runtime-consumer follow-up explains why the native draw package must not be
used as OMV's ownership boundary. The descriptors resolve `SHADOWMAP` as the
entry point and compile `SimpleShadow.p.hlsl` variants with `DEPTHBIAS=-0.1`, `SAMPLE`,
`PASSES`, `SHADOWMODE`, and optional `ALPHATEST` controls. The three configured
shader-interface pointers are consecutive globals `0x011FE8BC`, `0x011FE8C0`,
and `0x011FE8C4`. `0x00BA53C0` merely copies one of those refcounted pointers
into a setup local; none of the three globals has an outside direct reference.
The package blocks register D3D render states, not texture-stage or sampler
records, and contain no `+0x10C` field access.

The D3D `SetTexture` and sampler-state wrappers are reached through renderer
vtables, so the lack of direct calls alone is not proof that the native shader
never samples a shadow texture. The stronger result is that every identified
per-light `+0x10C` read remains in allocation, rendering/filtering, optional
selector-9 publication, invalidation, or destruction code. The apparent
`+0x10C` hits in PPLighting draw helpers are unrelated address/vtable offsets;
for example, `0x00B7C120` binds the current rendered texture returned by
`0x004BC320`, and the already rejected `0x00B7CB14` hit is a vtable method call.

`ShadowProj` is also not the producer-boundary pair. `0x00B7E430` registers it
as four vertex constant vectors at register `0x12`, backed by `0x011FD968`, and
`0x00B7B930` is the only writer. No path copies the local-shadow object's
matrices at `+0x10`, `+0x50`, or `+0x90` into that backing block. The native
engine may complete an indirect internal sampling path that static references
do not expose, but that draw-scoped path is unnecessary for OMV. The stable ABI
is instead the selected `ShadowSceneLight` at the end of `0x00B9F780`, where
`+0x10C` and its matrices coexist and the texture can be retained explicitly.

The extended bind/lifetime audit also rejects PPLighting `+0x60` as the global
enumeration source. It is an embedded list in each `BSShaderPPLightingProperty`,
populated and sorted for individual object/material draw paths. The actual
manager-wide list is `ShadowSceneNode +0xB4`: `0x00B5C450` walks that list,
matches each `ShadowSceneLight +0xF8` native light pointer, and updates its
shadow classification. `+0xC0` remains the narrower shadow-candidate list.
The new audit also shows that `0x00B5B880` walks `+0xC0`, skips invalid or
disabled entries, and calls `0x00B9F780` once for each completed native shadow
slot. That callback already has the `ShadowSceneLight`, its retained native
light at `+0xF8`, the completed `+0x10C` texture, and the finalized matrices.

The manager-epoch follow-up proves `+0xB4` is a conventional scene-wide node
chain (`next +0`, `ShadowSceneLight +8`) with count at manager `+0xBC`. Its
insert/remove lifecycle is owned by the scene manager, and it is stable during
the synchronous world transaction at `0x00871290`. The zero-shadow branch
clears `+0xC0` shadow candidates and their resources, not `+0xB4`. In contrast,
`0x00B5B880` is called only inside the nonzero native-shadow path and therefore
cannot own OMV's light epoch.

Phase 6 hooks the complete `0x00871290` transaction and copies the bounded
`+0xB4` chain into one immutable scalar frame per exact render epoch, cell,
scene kind, device, and reset generation. The producer admits only
source records and retains source identity, effect type, world
position, diffuse, dimmer, radius, and the PBR-only LOD/fade scalars. It does
not treat `NiAVObject::APP_CULLED` (`+0x30` bit 0) as source disablement;
that is a per-frame culling result and would make a live light disappear at
LOD/camera distance bands. A source-off light is rejected by its radiance. It retains
no engine or D3D pointer. Shadow-prefix active state is native shadow staging
and cannot remove an enabled source light. The reusable 4096-record allocation
is created at `DeferredInit` and leased outside its owner lock. The manager
inventory is global and camera-independent, so callback ancestry is not source
ownership: the first complete common-transaction observation for the exact
identity is immutable. Later nested, direct, special, screenshot, or repeated
callbacks reuse it. Cell, scene, epoch, and device checks at the consumer reject
foreign observations. This keeps source policy separate from shadow-route
policy and bounds manager traversal and the 64-light terrain atomic publication
to once per exact producer epoch.

The common-shadow producer and the pre-alpha atmosphere consumer are adjacent
engine transactions and can straddle one presentation increment. Scalar
publication therefore admits the producer epoch or its immediate successor,
while device identity and reset generation remain exact. A second increment is
stale and cannot reach atmosphere pixels or debug output.

Shadows, atmosphere, and close-terrain PBR are independent consumers of that
frame. Shadows applies its own distance, nearest-N, hysteresis, and cube budget.
Atmosphere applies the exact pre-alpha presentation camera to its own rank,
16-light publication, configured
distance, and 2/4-light quality budget. Terrain applies its existing normalized
distance rank and 64-light scalar mailbox. Toggling or reducing any shadow
policy therefore cannot remove, shorten, or reorder atmosphere or terrain
inventory. Native `0x00B9F780` completion and OMV point cubes remain optional
identity-matched enrichment only; a missing, stale, empty, foreign-device, or
out-of-budget resource yields the same scalar light without a shadow binding.

The native point-light values used by `0x00B70820` are also concrete: the
retained native light at `+0xF8` supplies NiAVObject world position at
`+0x8C..+0x94`, RGB at `+0xD4..+0xDC`, and radius at `+0xE0`. The position
shares the captured world camera's basis and is used directly for atmosphere.
Native staging adds `ShadowSceneNode[0] +0x1E4` only before a geometry-local
transform; applying that adjustment to atmosphere world rays displaces every
volume. `ShadowSceneLight +0xD0` is owned by the native shadow prefix and is not
direct-light radiance; modern NVR and OMV point shadows instead use
`NiLight::Diff * NiLight::Dimmer`. Draw/material-specific multipliers passed
into `UpdateLights` are deliberately excluded from the scene-wide volumetric
value. The same skipped prefix owns the cached positional classification at
`ShadowSceneLight +0xF4`; it can remain zero for a live point light and cannot
gate atmosphere capture. The source-owned `NiDynamicEffect +0x9D` type equals
`2` for a point light and is the classification used by OMV's working shadow
pipeline and atmosphere capture.

Manager enumeration follows the authoritative `ShadowSceneNode +0xB4` linked
chain to its null terminator under a fixed bound. `ShadowSceneNode +0xBC` is an
advisory cached count, not an iteration bound. OMV's replacement shadow path
can expose a linked point light while that cache is zero; trusting the cache
therefore erased all local volumetric lights even though the shadow pipeline
selected the same record.

The scalar frame, not a shadow-selected subset, is the canonical producer in
both native-prefix and OMV-replacement paths. Replacement shadows receive the
frame before the native tail; a native-prefix transaction refreshes it after
the prefix so PBR sees current staging. The optional cube publication carries
only derived resource ownership and joins by native identity after atmosphere
has independently selected its lights. Directional sun remains a distinct
sky/weather source because it has no local-light identity or radial cube.

The shipped-HLSL behavior gate reproduces stale native caches and sends the
live-shaped record through the production linked-chain capture and bounded
rank before a real D3D9 readback. Its final-composition path also sends a
complete scalar observation with no shadow-route authority through the reusable
source mailbox, admits it at the immediately following presentation epoch with
the exact presentation camera, and renders it through the shipped depth,
integration, and HDR composition shaders. Final pixels must remain visibly
non-black. Restoring the rejected ancestry gate makes this test return
`NoVisibleContribution`; that failing negative control caught the runtime hole.
Separate black-output controls retain rejected coordinate and transition
regressions, and a two-boundary-old scalar epoch is rejected.

A second shipped-HLSL D3D9 gate validates final interior and exterior pixels
for an independently published scalar light. A spatially localized cube
blocker must create visible contrast without removing the volume envelope or
creating a zero-energy fragment. An expired optional cube must fall back to the
same visible scalar light rather than erase it. Cube visibility uses a smooth
radial comparison, fades before the source attenuation boundary, and retains a
bounded multiple-scattering floor. This does not execute the native callback
lifecycle; final exterior and interior game pixels remain required.

That gate uses the shipped `0.000002` lighting medium, not a maximum-density
test fixture. Native point diffuse/dimmer values are engine-space scalars, so
local emission receives a fixed `8.0` radiance calibration without changing
shared medium extinction. At shipped defaults the final-pixel gate requires a
visible luminance peak in both interiors and exteriors and proves that the
local enable, intensity, and debug menu values still control the shipped GPU
result, including exact black output at zero intensity or disabled local
lighting.

Rendered-texture type `0x2D` in the `RenderShadowMaps` tail is a separate
borrow passed into a refcounted global/member setter at `0x0066B0D0`. It does
not flow into the per-light `+0x10C` pool in the proven chain; its exact purpose
remains unclassified but it is not evidence for local-shadow ownership.

## Target architecture

### Default height-medium calibration

For clear daylight, the native fog color at the horizon transitions to
the upper weather color by 30 degrees above the horizon. The shared
[sky gradient weight](graphics_fnv_native_sky.md#shared-horizon-and-solar-color)
controls the blend. This keeps near-white ground fog from whitening the
whole sky a second time. The same world ray supplies both integration
endpoints, including on the single-target fallback. Integration constant
`c8` holds horizon RGB and the elevation scale. `c14.xyw` holds the weighted
linear RGB difference. The phase mix remains in `c14.z`. Missing sky or a
zero weight retains uniform fog color. With no fog contribution both RGB
values are zero. Optical depth, local lighting, shaft occlusion, texture
reads and pass count are unchanged.

OMV Default 1.19.0 uses 0.000002 each for the lighting floor and
height density, giving 0.000004 at base height before noise. Directional
intensity is 0.60. Direct scattering follows shaft visibility, so reducing
it alone leaves the weather fog contribution intact behind an occluder.
The thinner height layer also reduces that contribution. The production
composition test compares lit and shaded inputs on the same distant ray.
The height layer also affects exterior night haze and lamp scattering.
Check those in game alongside the low sun, road highlights and distant
shadow contrast. Interior lights retain the uniform floor. Existing saves
and individual control resets keep their own values. Select the new
preset to apply the paired settings.

#### Earlier calibration

OMV Default 1.4.0 redistributes the shared exterior medium: the uniform lighting
floor is `0.000002` and the height component is `0.000003`, replacing
`0.0000025` for each. Their sum at the existing base height remains
`0.000005`. Height falloff is `0.00006`, replacing `0.00008`: the first density
redistribution over-thickened low-altitude rays under the previous falloff.
The slower falloff passes the broader low-air transmission comparison while
retaining improved elevated transmission. The existing world-height exponential,
base height, heterogeneity, scattering colors, directional intensity, phase function, local
emission calibration, and quality tiers remain unchanged. Elevated rays see
less uniform haze; the height layer retains depth in low air. This remains a
world-height layer, not a terrain-following fog system or a weather classifier.

Lighting-only and interior local-light paths use the smaller uniform floor as
well. Their existing production final-pixel visibility, intensity, occlusion,
and stale-input regressions still pass. A production interior comparison also
bounds final local-light energy to 79-82 percent of the previous result while
retaining the existing visibility threshold. No compensating intensity boost
is applied: it would also boost exterior lighting in the combined height layer.
Fog-only operation has no uniform lighting floor and therefore has a different
profile from the combined calibration. Explicit saved settings are retained;
new configuration or selection of the new built-in preset applies the paired
calibration. Fog reset updates fog settings only; it preserves the lighting
floor, so resetting fog with the old floor does not reproduce the paired
base-height total. Preset identity and schema 1 remain unchanged.

An offline D3D9 comparison executes production depth reduction and all three
integration tiers at their production resolutions against the previous settings.
Clear and mixed geometry/sky depth are covered. At controlled world heights
250 and 40000, it requires elevated transmission to improve by more than
0.025, low-air transmission to change by less than 0.015, and low-air scattering
to remain within five percent. The wider low-air ray band must not lose more
than 0.015 transmission. Combined, fog-only and directional-only configurations
also execute the complete production composition with retained source alpha.
These are intentional design criteria rather than gameplay measurements.
No shader, sample budget, pass, target, history,
allocation, callback, or startup owner is added by this calibration. Game-only
image, integration, startup, and performance behavior remain not run.

Create one `AtmosphereEffect` engine pipeline with two independently configurable
components:

1. `volumetric_fog`
2. `volumetric_lighting`

They share medium integration, depth, native colors, noise, history, and
composition. Running two complete raymarchers would waste bandwidth and make
extinction/composition inconsistent.

### Render boundary

Primary target: the existing world-only boundary after world depth capture and
TAA resolve, but before first-person/UI rendering.

Reasons:

- first-person geometry remains naturally un-fogged instead of requiring a mask;
- the world source is still HDR on observed paths;
- vanilla image-space, bloom, grading, and UI run afterward;
- world depth and camera projection correspond to the rendered scene;
- transparent/world composition is already present as far as the world pass
  provides it.

The atmosphere effect needs its own temporal history because current world TAA
resolves before it. Do not move TAA or include first-person/UI to hide noise.

### Resources

Preferred quality path:

- half-resolution `G16R16F` logarithmically encoded current depth min/max,
  normalized against the frame's bounded atmosphere distance;
- half-resolution `A16B16G16R16F` integrated atmosphere;
- two half-resolution `A16B16G16R16F` temporal history targets;
- half-resolution previous depth min/max for disocclusion;
- quarter- or half-resolution screen-space shaft-factor target;
- source-format world color copy only when the pipeline runs;
- small CC0 blue-noise texture;
- optional generated tileable two-channel density-noise texture.

Atmosphere RGB stores in-scattered radiance. Alpha stores transmittance. This
keeps composition physically coherent only after the linear-radiance contract
is proven:

`output.rgb = scene.rgb * transmittance + scattering`

FP16 is required for the high-quality path. If it or the linear-radiance source
contract is unavailable, bypass rather than silently reducing atmospheric
history precision or composing in an unknown transfer space.

### Passes

#### 1. Depth reduction

Convert world hardware depth to linear ray distance at half resolution. Clamp
to the frame's bounded atmosphere distance, then store logarithmically encoded
nearest and farthest depth from each 2x2 footprint. Decode before integration,
temporal rejection, and upsampling. Raw half-float world units are forbidden:
they overflow above 65,504 and lose useful far-distance precision. Min/max
depth supports silhouette rejection and bilateral upsampling better than one
point sample.

Use one explicit frame ABI for distance `d` and atmosphere bound `D`:

`encoded = log2(1 + clamp(d, 0, D)) / log2(1 + D)`

`decoded = exp2(encoded * log2(1 + D)) - 1`

Compute the 2x2 nearest/farthest values before encoding. Store `D` with the
atmosphere frame and invalidate depth/history whenever it changes materially.

Sky gets a bounded atmosphere distance derived from active fog end, camera far,
and a user maximum. Never march to arbitrary `far_z` values such as 350 km.

#### 2. Screen-space shaft factor

Upgrade the existing sunshaft mask instead of adding another unrelated god-ray
effect:

- derive sky/open-path visibility from world depth;
- use native sun position/direction and native sun colors;
- use a compile-time quality variant for radial sample counts;
- make the existing `sun_sample_px` option real or replace it with a quality enum;
- use frame-varying blue-noise jitter only once temporal history is active;
- retain current screen-edge, daylight, exterior, and failure gating.

This produces a 2D screen-space shaft factor, not true shadow visibility along
the 3D camera ray. Every integration point on one camera ray projects to the
same screen pixel, so this factor cannot locate or vary around a blocker in ray
depth. Label it accurately in diagnostics and settings, and apply it only as a
final modulation of integrated directional scattering.

#### 3. Medium integration

For each half-resolution pixel, reconstruct the world ray and integrate to the
depth endpoint.

Density model:

- user-controlled supplemental exponential height density around a configurable
  world height, with weather and native fog values used only for gating and
  bounded calibration;
- optional low-frequency world-anchored heterogeneous density;
- bounded distance fade and interior gating.

Lighting model:

- Beer-Lambert transmittance;
- fog/sky ambient in-scattering;
- Henyey-Greenstein directional sun phase term;
- native sun light/disk color and daylight;
- screen-space shaft modulation from pass 2;
- energy-conserving scattering albedo and bounded exposure.

While native distance fog remains active, do not derive or apply another global
distance-extinction term from native fog start/end/power. Use analytic
integration for supplemental exponential-height density. Spend ray samples only
on heterogeneous density; apply the 2D shaft factor after directional
integration. This should outperform a blind 32-step NVR-style height loop while
avoiding deliberate double extinction.

Suggested fixed shader variants:

| Quality | Resolution | Heterogeneous samples | Shaft radial samples |
|---|---:|---:|---:|
| Performance | quarter | 8 | 24 |
| High | half | 12 | 40 |
| Ultra | half | 20 | 56 |

Compile fixed variants for `ps_3_0`; do not rely on large runtime-variable loops.

#### 4. Temporal resolve

Reuse OMV's camera reprojection and history invalidation concepts, not Anomaly's
MRT motion-vector system.

Requirements:

- camera-only reprojection of the world-anchored medium;
- previous depth rejection at silhouettes;
- capture-epoch, camera-cut, FOV, format, and resolution invalidation;
- neighborhood clamp of scattering and transmittance;
- lower history weight when density noise moves;
- no history across interior/exterior or major weather discontinuities;
- current-frame fallback on any missing contract.

Dynamic objects cannot supply true motion vectors. Depth rejection and low
history weight near boundaries are required to avoid trails.

#### 5. Bilateral composition

Upsample with full-resolution world depth and half-resolution min/max depth.
Reject taps that cross geometry silhouettes. Composite scattering/transmittance
onto the HDR world target and preserve source alpha until its engine semantics
are proven.

Do not use Anomaly's non-bilateral fog-scattering blur.

## Component behavior

### Volumetric fog enabled, lighting disabled

Integrate native fog/sky ambient color with user-controlled supplemental height
and optional heterogeneous density. Preserve native distance fog initially and
do not infer a second global extinction term from its range/power.

### Volumetric lighting enabled, fog disabled

Use a low-density participating medium dedicated to directional in-scattering.
The effect still needs a medium density; "light in empty space" is not physical.
Expose a separate lighting-medium density rather than silently enabling visual
distance fog.

### Both enabled

Run one integration. Add directional radiance inside the fog medium and compose
once. This is the intended and highest-quality configuration.

## Phased implementation

### Phase 0: close engine contracts and add telemetry

1. Complete the targeted shadow-resource helper-chain audit. The fog ownership
   audit is complete; the first light audit closed draw-scoped light and matrix
   semantics. The focused lifecycle follow-up proves retained type `0x2B`
   per-local-light texture ownership plus its 1024x1024 default/fallback format
   contract. The `SimpleShadow` audit closes the three native shader-package
   identities, and the runtime-consumer follow-up closes the current reuse
   decision negatively: `0x00B80600` is not a texture binder, no `+0x10C`
   consumer link exists in the audited paths, and the separately published
   `ShadowProj` matrix is not sourced from the local-shadow object. Native type
   `0x2B` reuse is therefore excluded from the implementation plan. Directional
   sun shadow ownership remains unproven.
2. Add runtime logging for world target format, atmosphere phase count per
   Present, fog RGB/range/power, exterior transitions, and missing contracts.
3. Verify source transfer function, exposure/tonemapping state, native color
   encoding, HDR format, and alpha preservation on the actual DXVK path.
4. Capture water, transparency, sky, and interior depth behavior.
5. Compare the static fog intervention sites against runtime draw coverage; the
   prepared audits are evidence collectors, not proof of exhaustive coverage.

Prepared scripts:

- `analysis/ghidra/scripts/graphics_fnv_volumetric_fog_stage_ownership_audit.py`
- `analysis/ghidra/scripts/graphics_fnv_volumetric_light_shadow_resource_audit.py`
- `analysis/ghidra/scripts/graphics_fnv_volumetric_shadow_texture_lifecycle_followup_audit.py`
- `analysis/ghidra/scripts/graphics_fnv_volumetric_local_shadow_sampling_contract_audit.py`
- `analysis/ghidra/scripts/graphics_fnv_volumetric_local_shadow_runtime_consumer_followup_audit.py`

Expected outputs:

- `analysis/ghidra/output/perf/graphics_fnv_volumetric_fog_stage_ownership_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_volumetric_light_shadow_resource_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_volumetric_shadow_texture_lifecycle_followup_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_volumetric_local_shadow_sampling_contract_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_volumetric_local_shadow_runtime_consumer_followup_audit.txt`

### Phase 1: atmospheric input and world-stage contract

1. Extend `EnvironmentFrame` with validated active fog RGB.
2. Publish one compact atmosphere frame containing fog, sky, sun, camera, depth,
   exterior, and frame epoch.
3. Add explicit per-effect input requirements for world depth and world color.
4. Add a post-TAA/pre-first-person atmosphere callback with one-call-per-Present
   ownership and state restoration.
5. Fail closed to unchanged world color when any required contract is missing.

### Phase 2: high-quality supplemental volumetric fog

The complete implementation contract is in
`docs/graphics_fnv_volumetric_fog_phase2_implementation_plan.md`.

Status on 2026-07-18: Slices A through D are implemented. Production-visible
fog and the resizable/wrapped OMV menu are defined in
`docs/graphics_fnv_atmosphere_phase2_slice_d_visual_composition_ui_plan.md`.
The first production playtest proves fog composition works, but also captures
consecutive missing-world-color bypasses and excessive clear-weather
extinction. The active release blocker is
`docs/graphics_fnv_atmosphere_phase2_reliability_calibration_plan.md`. It must
close non-blocking execution ownership and fog calibration before Phase 3.

1. Publish the proven epoch-tagged underwater value and repair TAA alpha
   ownership before composing fog.
2. Retain the completed logarithmic depth min/max reduction.
3. Add supplemental analytic height extinction and native-color in-scattering
   in the runtime-proven linear-radiance space.
4. Add deterministic world-anchored heterogeneous density with fixed ray
   sample positions. Ray jitter waits for atmosphere temporal history.
5. Add depth-bilateral upsampling and HDR composition with exact source-alpha
   preservation.
6. Keep native distance fog; default to supplemental height/heterogeneous fog.

This phase is useful and honest without shadow maps.

### Phase 3: directional volumetric lighting

Implemented on 2026-07-19; feature-first runtime acceptance is pending.

The complete implementation contract is in
`docs/graphics_fnv_atmosphere_phase3_directional_lighting_plan.md`. It preserves
the accepted dual-layer fog fix, derives sun projection from the exact captured
depth camera, adds a bounded quarter-resolution shaft field, and statically
compiles every fixed `ps_3_0` variant before deployment.

1. Refactor current sunshafts into the shared atmosphere pipeline.
2. Replace fixed shaft tint with native sun light/disk/horizon colors.
3. Produce a temporally stable screen-space shaft field.
4. Integrate Henyey-Greenstein sun in-scattering through the same medium, then
   use the shaft field only as a 2D directional-scattering modulation.
5. Keep the existing sunshaft pipeline as an independent complementary pass;
   successful Phase 3 composition is not proof that it can replace the legacy
   artistic shafts.

This delivers convincing screen-space volumetric lighting, but diagnostics must
call the input a shaft factor rather than shadow-map or per-ray visibility.

### Phase 4: temporal stability and quality tiers

1. Add atmosphere history and previous half-depth.
2. Animate blue-noise jitter only after history works.
3. Add High/Ultra fixed shader variants and instrument GPU/CPU cost.
4. Tune separate sky, horizon, ground, interior, and weather-transition behavior.

### Phase 5: true directional shadowed volumetrics

Only after the shadow audit proves or OMV implements the complete resource
contract:

1. Own or adopt a sun cascade atlas explicitly.
2. Publish matrices, cascade bounds, encoding, and bias.
3. March shadow visibility along the view ray as Anomaly does.
4. Blend cascades without seams and retain the screen-space shaft factor as a near
   contact/detail term.
5. Fall back to the Phase 3 screen-space path when shadow resources are absent.

### Phase 6: local volumetric lights

Status: scene-wide scalar ownership and callback-independent single-producer
publication are implemented; final exterior/interior game acceptance and
runtime performance acceptance are pending. The local-light pass is now
screen-space only and draws every on-screen source without an admission budget
or fade; point cubes and native projected maps are not sampled by this pass.

The complete implementation, performance, ownership, failure, and test
contract is in
`docs/graphics_fnv_atmosphere_phase6_local_lighting_plan.md`. That document is
authoritative when this summary omits detail. Its 2026-10-20 section supersedes
the shadow-enrichment and admission-fade statements in this summary.

The production contract is the scene manager's complete bounded scalar list:

1. Traverse `ShadowSceneNode +0xB4` only while the serialized native transaction
   owns it, copy values, and retain no engine pointer.
2. Publish the first complete manager frame for an exact epoch/cell/device
   identity; callback ancestry remains shadow policy and cannot gate source
   enumeration.
3. Let shadows, Atmosphere, and PBR apply independent selection, range, budget,
   configuration, and resource policy.
4. Join native 2D shadows and OMV point cubes by source identity only after a
   consumer selects its scalar lights. Missing resources preserve the light.
5. Atmosphere selects with the exact presentation camera, then integrates each
   admitted sphere through the shipped bounded HLSL path.
6. Clear scalar and resource publications on disable, reset, device change, or
   cell mismatch; never expose partial or stale frames.

Do not port Anomaly's slice renderer until FNV provides equivalent volume and
shadow inputs. A fullscreen ray-volume intersection may fit OMV better once the
light list is available.

### Phase 7: optional full native-fog replacement

Only after the fog ownership audit and runtime coverage tests prove all affected
draw classes:

1. disable native fog for the world render transaction;
2. reproduce distance fog, height fog, sky transition, transparency, water,
   particles, and forward paths;
3. restore native state before first person/UI and on every failure;
4. retain a compatibility switch and native fallback.

This is not required for excellent supplemental volumetrics and should not block
Phases 1-4.

## Configuration plan

Add dedicated sections rather than overloading current sunshaft controls:

`graphics.embedded_effects.volumetric_fog`:

- enabled;
- quality;
- density;
- height_density;
- height_falloff;
- base_height;
- max_distance;
- scattering_albedo;
- noise_amount;
- noise_scale;
- noise_speed;
- temporal_stability;
- debug_view.

`graphics.embedded_effects.volumetric_lighting`:

- enabled;
- intensity;
- medium_density;
- anisotropy;
- shaft_strength;
- sun_disk_boost;
- shaft_quality;
- temporal_stability;
- debug_view.

Keep physical ranges bounded. Offer a small number of quality presets rather
than exposing raw sample loops.

## Compatibility and failure behavior

- Do not depend on NVR, VPT, or FalloutShaderLoader resources implicitly.
- Detect another shadow owner before installing future shadow hooks.
- Preserve world target alpha.
- Bypass physical composition when source/native color-space or exposure
  contracts are unknown.
- Never render volume over first-person/UI in the world-only path.
- Disable directional scattering in interiors unless a proven interior light
  source is available.
- Invalidate history on loading screens, camera cuts, teleports, FOV changes,
  resize, reset, weather discontinuity, and exterior transition.
- Missing fog color may fall back to guarded horizon/sky color; missing depth or
  camera must bypass the pass entirely.
- Resource creation failure must leave the original world color unchanged.

## Quality and performance gates

Required scenes:

- clear midday, sunrise/sunset, night, overcast, rain/fog weather;
- desert horizon, dense geometry, interiors and transitions;
- water surfaces and underwater transitions;
- alpha-tested foliage, particles, smoke, transparencies;
- stationary camera, slow pan, fast rotation, translation, teleport, FOV change;
- weapon silhouettes, scopes, VATS, dialogue, menus, loading screens;
- bright local lights when local-volume phases are added.

Reject the implementation if it causes:

- halos or fog leaking across silhouettes;
- temporal trails behind actors/foliage;
- noise swimming in screen space;
- double fog or horizon discontinuities;
- composition in an unproven nonlinear or pre/post-exposed color space;
- first-person/UI contamination;
- shadow cascade seams;
- sky washout or negative/overbright HDR values;
- silent A8 fallback for FP16 volume history;
- excessive full-resolution copies or unbounded per-light work.

Instrument each pass separately: depth reduction, shaft factor, integration,
temporal resolve, and composition. Record resource formats and dimensions.

## Final recommendation

Proceed with Phase 0 first. Proceed with Phases 1-4 as one feature effort only
after Phase 0 proves the linear-radiance composition contract. Those phases can
then provide excellent supplemental volumetric fog and convincing screen-space
directional volumetric lighting using contracts OMV mostly owns.

Do not block that work on native shadow maps or local lights. Treat true
shadow-marched sun volumes, local volumetric lights, and full native-fog
replacement as explicit later upgrades whose engine contracts must be proven
first.
