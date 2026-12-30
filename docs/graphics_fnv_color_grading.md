# OMV final color, external LUT, Bloom, and chromatic contract

Status: implemented on 2026-07-21; film grain completely replaced and creative
ranges revised on 2026-07-23; the final-color resource transaction was
corrected on 2026-07-27 after a real-user terrain-corruption report; the
original atmospheric LUT library was expanded with Mojave, Capital Wasteland,
subterranean-survival, and exclusion-zone families on 2026-07-28.
Automatic exposure and adaptive tone mapping were integrated and then
corrected for transient behavior, visible final-stage tone response, and
bounded update cost on 2026-08-11. A 2026-08-12 playtest then proved the
near-white curve was still inert across ordinary display values; its
current contrast-preserving response and independent-control contract is in
`graphics_fnv_auto_exposure_and_adaptive_tone.md`.
Deterministic repository, parser, menu, resource-planning, CPU image-reference,
shader compilation, bytecode-budget, and packaging coverage is complete.
Ordinary in-game visual acceptance of the transaction fix remains.

## Purpose and visible behavior

OMV owns a display-referred finishing stack after Fallout New Vegas' native
image-space work. `Bloom and HDR` and the `Final Color Pipeline` share the
existing final-color pipeline. Configuration presents the fused source as
separate effects instead of one misleading Color Grade and Film editor:

- Final Output: fused-source master enable, master strength, and before/after
  split;
- Auto Exposure;
- Tone Mapping;
- Color Grading;
- LUT;
- Debanding;
- Film Grain;
- Vignette;
- Halation;
- Chromatic Aberration.

Each family has an independent switch and relevant controls:

- analytic color grading: exposure, contrast, saturation, adaptive vibrance,
  temperature/tint, black fade, and highlight rolloff;
- external 3D LUT and LUT strength;
- flat-region debanding;
- coherent, luminance-aware monochrome film grain with independent particle
  size;
- vignette;
- independent bright-highlight halation using an eighth-resolution filter;
- radial chromatic aberration.

This separation is UI ownership only. Creative values remain in the stored
`ColorGradeConfig` and frozen preset payload. Adaptive display values are
top-level Current Look preferences and are not captured by presets. All ten
editors still project into one fused final-color source; making each sidebar
entry a new D3D effect would duplicate phase copies and full-resolution work.

The LUT effect renders assets as a dropdown. It does not expose a fixed
radio-button list. LUT labels and count come from `.cube` files under
`Data/NVSE/plugins/omv/luts`; users may add any number of files. The list is
rebuilt in the same timed transaction as the loose shader scan. Selection is
persisted by a stable, case-insensitive filename ID rather than list index, so
adding or reordering other files does not change the saved look.

The Final Output master disabled state skips all finishing work. Master strength
zero skips creative grading, LUT, debanding, grain, vignette, halation, and
chromatic work, but it does not silently disable the independently configured
Auto Exposure or Tone Mapping families. Each family disabled or at zero
strength skips its applicable contribution. LUT-only work also skips when no
valid selected file exists. Chromatic aberration is a separate finishing pass.
OMV Default leaves it off. Enabling it adds one full-resolution draw after the
existing renderable compose intermediate without another backbuffer copy.
Every production path preserves source alpha.

## Default look

OMV Default 1.19.0 uses Mojave Natural at strength 1.0. Master strength
0.68 and environment response 0.45 give effective LUT weights of 0.68 in
full daylight, about 0.6127 at full night outdoors and 0.5882 indoors.
The [exterior night response](graphics_fnv_atmosphere_phase6_local_lighting_plan.md#exterior-night-response)
shapes world surfaces before the final grade.

Contrast and exposure start at zero. Temperature is -0.12 and tint is
zero. Saturation stays at 1.0 while vibrance 0.18 favors less saturated
colors. Highlight rolloff 0.30 shapes midtones before display mapping.
Black fade stays at 0.012. Auto exposure settles to neutral in a steady
view. The extra daylight exposure offset and shadow lift adjustments
belong to Mojave Light and remain available by selecting that palette.

The final-color regression compares the default with explicit Mojave
Natural selection in daylight, at night and indoors. Separate Mojave
Light regressions check shadow and midtone spacing, rail and gravel
separation, cool shade and warm highlights. Verify the combined result
with native lighting, weather and adaptation in game.

Debanding stays at 0.55, grain at 0.12 with particle size 1.743985,
vignette at 0.035 and halation at 0.2092626. Production UNORM8 tests
require midtone grain RMS within 0.5-1.1 code values and absolute mean
bias below 0.15.

Built-in spatial AA runs before final finishing. When world TAA is enabled
and no explicit spatial AA is enabled, the existing compose draw resolves
first-person pixels and their immediate axial neighbours with the shared Fast
FXAA equation before grading. It consumes current-frame first-person depth,
preserves world pixels beyond that one-pixel footprint, and retains center
alpha. Missing coverage, an absent first-person draw, or a
disabled/zero-strength Final Output master suppresses this companion; there is
no global fallback. It works independently of the creative family toggles.
World TAA and the native HUD boundary retain their owners and phases. External
final shaders retain their ordering and may apply further processing.

Grain and dither run after channel displacement, in whichever existing writer
is last. CA cannot displace previously generated monochrome noise into colored
speckle. With CA enabled, sampler `s8` retains the pre-grade scene input for
the original deband flatness classifier; no mask is packed into source alpha.
Bloom's debug bypass suppresses noise in both writers and skips the companion.

Bloom uses intensity 0.7660516, threshold 0.66, spread 3.4, knee 0.18,
exposure 0.08, shoulder 0.58, saturation 1, warmth 0, lift 0.10, dither
0.32 and Atmosphere 0.12. The shipped lamp regression requires a brighter
nearby halo and lower wide spill than 1.8.0. This preserves the source hue
of the glow. The separate halation pass still supplies a warm rim.
Exposure in this panel affects glow alone.

`Bloom and HDR` exposes **Multiscale bloom** for visual comparison. The
working look saves this choice, and applying schema-one presets preserves it.
The shipped working configuration enables it. Existing working files without
that key retain legacy bloom. Legacy keeps its authored single-scale response.
In multiscale mode, **Spread** controls tent spacing relative to a 1080-pixel
image height, and **Atmosphere** mixes in the widest highlight band. The
legacy midtone veil still uses its original Atmosphere control.

For every look using multiscale bloom, the extraction threshold advances by
one soft knee over the native exterior daylight ramp, capped at 0.95. At
the default settings the threshold moves from 0.66 to 0.84, so the soft
transition starts at 0.66 at full day. This keeps pale sky out of the
strongest glow range. The adjustment precedes display-linear conversion
and is shared by the bloom debug view, meter and final composition. The
first-person exclusion, independent halation and legacy extraction stay
unchanged.

The multiscale route selects highlights from individual source texels before
reducing them. It uses the existing gamma-2.2 display convention, with a
continuous extension above white to keep float highlights ordered. A
quarter-resolution pass integrates the selected light over 4x4 source cells,
including partial cells at the image boundaries. Filtered reductions build
eighth and sixteenth levels. Two normalized tent passes reconstruct the glow
and mix it with the tighter quarter-resolution core. An Atmosphere value of
zero skips the sixteenth-resolution reduction and its reconstruction. The
existing compose draw blends this field in approximate display-linear light
and returns to the display domain for the selected LUT and finishing. Fallout
still owns native HDR and the first tone transform.

The previous resource flow was `scene -> shared blur -> Bloom and Halation ->
compose`. The new flow keeps the same scene and output owners:

```text
scene -> legacy or multiscale glow -> shared compose
      -> independent Halation -----> shared compose
```

## Film-grain redesign and reference basis

The 2026-07-21 report exposed a validation gap: the original tests measured
floating-point shader changes before the final UNORM8 write. A later procedural
two-band correction passed those numeric checks but was rejected in playtesting:
its shared two-pixel cells read as blocky render corruption, its response looked
too dark, and its particle character was not convincing. That runtime
observation supersedes the earlier static acceptance; the two-band algorithm
and its shared-cell path have been removed.

The replacement follows established grain structure rather than the rejected
hash pattern. [Unity Post Processing v2 documents](https://docs.unity.cn/Packages/com.unity.postprocessing%402.3/manual/Grain.html)
film grain as coherent gradient noise with separate intensity, particle size,
and luminance response. Its published
[runtime](https://github.com/Unity-Technologies/PostProcessing/blob/v2/PostProcessing/Runtime/Effects/Grain.cs)
and [shader](https://github.com/Unity-Technologies/PostProcessing/blob/v2/PostProcessing/Shaders/Builtins/Uber.shader)
use a repeating bilinear grain texture, changing two-dimensional offsets,
multiplicative color modulation, and a `1 - sqrt(luminance)` response.
[ITU-T H Supplement 21](https://www.itu.int/epublications/publication/itu-t-h-suppl-21-2025-01-film-grain-synthesis-technology-for-video-applications)
describes the broader synthesis family in terms of Gaussian noise, spatial
correlation, and local-intensity adaptation. These are reference facts; OMV's
texture data and implementation are original.

OMV deterministically generates one 512-by-512 monochrome texture when the
effect object is created. Each texel sums twelve uniform pseudorandom values,
centers the result, clamps it to three standard deviations, and encodes the
near-Gaussian sample into `D3DFMT_A8R8G8B8`. A linear, wrapping sampler turns
the samples into continuous correlated particles without any shared square
cells. Two irrational frame-offset increments move through the texture every
frame. The source seed is fixed for reproducible tests and builds; the sampled
position still changes with frame index.

The shader applies one scalar sample to all RGB channels:
`color += color * grain * amount * master * (1 - sqrt(luma))`. This makes the
grain multiplicative rather than a dark overlay. The generated distribution is
balanced around zero, the same multiplier preserves RGB ratios before final
clamping, exact black remains black, and exact white is protected by the
luminance response. Particle size is independent of strength, defaults to
`1.743985`, and spans `0.3..3.0`; the strength remains `0..2`. The revised
default amount `0.12` with `0.68` master strength remains visible in UNORM8
while reducing midtone noise and retaining low mean bias.

The local read-only GShade `FilmGrain.fx` was also audited for its Gaussian and
multiplicative response choices. No GShade texture, shader source, or preset is
copied. The old two-pixel algorithm remains only as a CPU negative control:
tests require it to exhibit repeated adjacent samples and require production
grain not to do so. Production tests also require a balanced near-Gaussian
distribution, coherent but non-identical neighbors, temporal change, preserved
black/white endpoints, and quantized default visibility.

The deband dither scale remains `4` code values peak-to-peak. Its shipped
flat-region peak is `0.748` code values and its full-strength peak is bounded
to two code values. The existing spatial averaging and discontinuity rejection
are unchanged. The discontinuity-derived flat weight is carried to the final
dither, so the stronger dither is applied to candidate banding regions and not
to rejected real edges or thin features. This mask placement also follows the
useful contract in the read-only GShade `Deband.fx` reference, without copying
its implementation.

Deterministic tests quantize CPU reference output to UNORM8 rather than stopping
at float-space non-zero checks. Deband still changes about `2711/8192` flat
samples with a `0.0004` code mean. The same audit isolates analytic grading,
the selected LUT, vignette, halation, and the selected chromatic response; their
curves were unchanged in that audit.

## Creative ranges

Persisted configuration, menu metadata, and render-boundary sanitization agree
on `film_grain 0..2`, `film_grain_size 0.3..3`, and
`chromatic_aberration 0..12` pixels. Grain strength and particle size are
independent, allowing visible fine stock or coarse high-speed-film character
without changing the effect's brightness response. Chromatic aberration yields
up to `8.16` effective edge pixels at the shipped `0.68` master strength
when enabled.

**Brightness (EV)** in Color Grading edits the existing exposure field
from -1.5 to +1.5 stops. Contrast remains -0.5 to +0.5. Saturation is
a multiplier from 0 through 3 with 1 neutral. After white balance and
contrast, saturation and vibrance use a single scale about Rec.709 luma.
Limit it at the first channel to reach black. In legacy display mode also
limit increases at white. With tone mapping, preserve positive headroom for
the existing shared peak response. This avoids changing hue by clipping
individual boosted channels. Master strength, LUT, halation and display
mapping remain independent and can still change the final color.
The extra arithmetic has no new sampler or draw.

Adaptive display is intentionally outside that creative-range policy. Its
existing schema-one fields now expose `0..3 EV`, `0.10..4.0` adaptation speed,
and `0..3` tone strength. These are independent Current Look controls; Final
Output enable remains their explicit family bypass, but Color Grade master
strength no longer attenuates or disables them.

## Ownership, phase, and ordering

`omv/src/config.rs` owns persisted values and finite bounds.
`omv/src/luts.rs` owns `.cube` discovery, parsing, cache reuse, and stable IDs.
`omv/src/shaders.rs` owns the one `Final Color Pipeline` source, dynamic option
metadata, and stable-ID synchronization. `omv/src/runtime.rs` owns the ten
virtual finishing selections, filters each detail editor to its controls,
performs the joint shader/LUT scan transaction, and schedules the final phase.
`omv/src/effects/blooming_hdr.rs` owns D3D9 resources and CPU constants.
`adaptive_meter.hlsl` owns spatial metering/reduction; `adaptive_tone.hlsl`
owns temporal state and the 512x1 response curve; `display_tone.hlsl` owns
the shared fixed/automatic contrast and shoulder;
`bloom_hdr_compose.hlsl` owns fused Bloom/color/tone composition;
`chromatic_aberration.hlsl` owns the optional optical pass.

The fixed native phase is `final_image_space`. The established outer
`BSShaderManager::RenderImageSpaceEffects` wrapper at `0x00B55AC0` calls
`ImageSpaceManager::RenderEndOfFrameEffects` at `0x00B97900`. The matched PC
decomp shows that function alternates native source and destination targets
across active passes, directs the last pass to the requested destination and
returns its temporary to the native texture manager. The native HDR setup at
`0x00BAD580` registers its own reduced-resolution stages. OMV scene-post and
final-image phases follow the native wrapper. A scene-linear integration would
need a separately proven native HDR-pass entry, color format, and source
lifetime. See [supported-executable disassembly](../analysis/radare2/output/omv_native_image_space_and_viewmodel_20261211.txt).

Built-in order:

1. native image-space and OMV scene-post work;
2. legacy or multiscale highlight filtering for visible Bloom or its
   diagnostic, and an independent filter for active Halation;
3. spatial metering, reduction, and response generation, at no more than
   60 Hz, when automatic exposure or tone requires them;
4. fused Bloom/color compose, creative finishing, then final display tone when
   any family has work;
5. optional chromatic aberration;
6. built-in spatial AA;
7. loose external final-image shaders.

The supported executable is `fnv_reverse/FalloutNV.exe`, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`, PE32
x86, image base `0x00400000`, size `16,084,808`, timestamp `0x4E0D50ED`.
Established phase evidence remains in
`analysis/ghidra/output/perf/graphics_fnv_effect_phase_contract_audit.txt` and
`analysis/ghidra/output/perf/graphics_fnv_depth_independence_contract_audit.txt`.
No new engine address or native layout was inferred for this change.

Grade-only rendering needs current scene color and no depth, normal, velocity,
or mask. Automatic display adaptation additionally owns 512x1 FP16 ping-pong
response curves and 16x16/1x1 metering targets; fixed tone and disabled
adaptation do not allocate these targets. Bloom can consume
the existing point-sampled first-person depth to suppress weapon/hand glow.
Chromatic aberration uses only final scene color. Later native overlays retain
their established owner; OMV does not claim a new HUD mask.

## External LUT format and catalog transaction

OMV accepts text `.cube` 3D LUTs with:

- one `LUT_3D_SIZE` from 2 through 64;
- exactly `size^3` finite RGB triplets in standard red-fastest, then green,
  then blue order;
- optional `TITLE`, `DOMAIN_MIN`, and `DOMAIN_MAX`;
- UTF-8 text, comments beginning with `#`, and at most 64 MiB per file.

1D LUTs, missing/duplicate sizes, wrong sample counts, non-finite data, invalid
domains, and filename-ID collisions are rejected. Output values outside `0..1`
are intentionally clamped when quantized to the display-referred ARGB texture.
Files are sorted case-insensitively by filename. Title controls the displayed
label; filename controls stable identity.

The timed scanner first synchronizes unsaved embedded menu values into staged
config, scans shaders and LUT metadata, reuses `Arc`-owned pixel data for
unchanged files, parses only new/changed LUTs, then rebuilds the dynamic source
list from one catalog snapshot. An invalid edit retains the last-known-good
asset for that path and is retried on later scans. Removal drops the catalog
entry. A missing directory produces an empty fail-soft catalog. Warnings use the
existing bounded scan-log budget.

No artistic LUT is embedded in the release DLL. OMV ships forty-three original
loose files, regenerated by `omv/tools/generate_luts.rs`:

| File | Menu title | Intent |
|---|---|---|
| `00_neutral.cube` | Neutral | Identity/reference look. |
| `01_mojave_natural.cube` | Mojave Natural | Subtle warm daylight and cool shadow separation. |
| `02_dusty_western.cube` | Dusty Western | Dry warm highlights and restrained chroma. |
| `03_bleached_wasteland.cube` | Bleached Wasteland | Muted color, lifted blacks, firmer contrast. |
| `04_neon_nights.cube` | Neon Nights | Cool/magenta night separation and controlled neon color. |
| `05_high_desert_clarity.cube` | High Desert Clarity | Clear, colorful desert daylight without an orange veil. |
| `06_atomic_amber.cube` | Atomic Amber | Stronger retro-futurist amber with protected shadows. |
| `07_frontier_cinema.cube` | Frontier Cinema | Teal shadow and warm highlight separation for western framing. |
| `08_old_world_film.cube` | Old World Film | Faded mid-century print color and gently lifted blacks. |
| `09_vault_fluorescent.cube` | Vault Fluorescent | Cool cyan-green interior light with restrained saturation. |
| `10_sierra_sunset.cube` | Sierra Sunset | Warm-magenta sunset highlights with cooler shadow separation. |
| `11_zion_canyon.cube` | Zion Canyon | Rich red rock, vegetation, and open-sky color separation. |
| `12_divide_duststorm.cube` | Divide Duststorm | Dense copper dust, firm contrast, and strongly muted chroma. |
| `13_wasteland_noir.cube` | Wasteland Noir | Near-monochrome high-contrast wasteland photography. |
| `14_midnight_mojave.cube` | Midnight Mojave | Moonlit cobalt shadows, restrained mids, and warm practical highlights. |
| `15_desert_noir.cube` | Desert Noir | Graphite shadows, subdued desert color, and warm sand/skin separation. |
| `16_vegas_after_dark.cube` | Vegas After Dark | Teal shadows, magenta neon, and amber practical-light separation. |
| `17_rain_on_freeside.cube` | Rain on Freeside | Steel-blue rain shadows, faded mids, and sodium-vapor highlights. |
| `18_sierra_madre_gilded.cube` | Sierra Madre Gilded | Aged gold and cream against cool, gently lifted print blacks. |
| `19_dead_money_poison.cube` | Dead Money Poison | Toxic green shadows and mids, pale gold highlights, and protected reds. |
| `20_mojave_blue_hour.cube` | Mojave Blue Hour | Navy/lavender shade balanced against peach horizon light. |
| `21_caravan_lantern.cube` | Caravan Lantern | A cool night bed with amber firelight and selectively retained reds. |
| `22_dust_and_blood.cube` | Dust and Blood | Subdued earth, vegetation, and sky with deliberate blood/rust retention. |
| `23_atomic_monochrome.cube` | Atomic Monochrome | Near-monochrome selenium shadows and warm paper highlights without grayscale crush. |
| `24_vault_noir.cube` | Vault Noir | Fluorescent cyan-green shade with restrained warm skin and highlights. |
| `25_lonesome_road_ash.cube` | Lonesome Road Ash | Steel and ash shadows, desaturated mids, and copper dust highlights. |
| `26_radioactive_dream.cube` | Radioactive Dream | Surreal cyan-green shadows and magenta highlights with controlled detail. |
| `27_old_world_detective.cube` | Old World Detective | Tobacco-print blacks, olive/steel shadows, and aged cream highlights. |
| `28_capital_wasteland_overcast.cube` | Capital Wasteland Overcast | Green-steel cloud light, restrained rubble color, and protected skin/earth reds. |
| `29_potomac_fog.cube` | Potomac Fog | Lifted blue-gray fog, softened contrast, and retained tonal separation. |
| `30_ruined_capitol_dusk.cube` | Ruined Capitol Dusk | Violet-blue ruins against warm sunset and practical-light highlights. |
| `31_dc_radstorm.cube` | DC Radstorm | Sickly green-yellow storm light with contained blue and red accents. |
| `32_underworld_embers.cube` | Underworld Embers | Sooty cool shadows, restrained mids, and rich orange firelight. |
| `33_subterranean_survival.cube` | Subterranean Survival | Cold tunnel shadows separated from warm lamps, faces, and worn metal. |
| `34_emergency_red.cube` | Emergency Red | Teal-black shade and assertive red emergency illumination without red-channel clipping. |
| `35_frozen_platform.cube` | Frozen Platform | Cyan-blue cold, pale fluorescent highlights, and readable dark structure. |
| `36_dry_sea_white_sun.cube` | Dry Sea White Sun | Bleached hard daylight, dusty copper shade, and a broad highlight shoulder. |
| `37_dead_city_blue.cube` | Dead City Blue | Near-monochrome steel-blue abandonment with subtle warm-neutral separation. |
| `38_exclusion_overcast.cube` | Exclusion Overcast | Damp green-gray daylight, subdued vegetation, and weathered warm detail. |
| `39_emission_warning.cube` | Emission Warning | Violet-red storm contrast with dark blue shade and protected warning colors. |
| `40_rusted_laboratory.cube` | Rusted Laboratory | Cyan-green fluorescent shadows set against rust and tungsten highlights. |
| `41_pripyat_memory.cube` | Pripyat Memory | Faded olive print color, lifted shadow detail, and aged cream highlights. |
| `42_mojave_light.cube` | Mojave Light | Open low tones, cool neutral shade and preserved bright surfaces. |

Each file declares itself original OMV data and redistributable with OMV. No
GShade texture or third-party LUT is copied. The build installer copies shipped
files without deleting user additions. Release packaging and the release
archive manifest require all forty-three files. Saving a migrated config
removes the obsolete `lut_preset` key and writes `lut_file_id`.

The first twenty-eight generated files remain byte-for-byte unchanged by the
Capital Wasteland/subterranean/exclusion-zone expansion. The first fourteen
transforms also remain byte-for-byte stable relative to the original library.
Looks `14` through `41` use a second-generation cinematic recipe.
It applies a monotonic luminance toe/shoulder, separate shadow/midtone/highlight
chroma, three-way color separation, and limited dominant-hue retention.
Out-of-gamut colors are compressed around the transformed luminance rather than
clipped channel-by-channel. The intent is authored color contrast across tonal
regions, not a global darken or saturation filter. The generator remains an
offline build tool; none of this recipe math runs in game.

Mojave Light expands the low end with a cubic curve anchored at black.
The lift starts tapering at 0.08 luminance and reaches zero at 0.64.
Chroma increases with the lift. Earth and foliage get extra separation
where red or green exceeds blue, tapering away by 0.30 luminance. This
extra gain also fades between RGB channel ranges 0.04 and 0.18 to
avoid amplifying saturated browns. The cool bias starts above 0.07,
fades by 0.48 and falls away on those warm
colors. The generator fits the result into gamut around the adjusted
luminance. The final-color regression checks dim warm stone, earth,
foliage, saturated brick and blue shade at the exterior fallback weight.
This adds one catalog entry with no new runtime sampling or shader variant.

Looks `33` through `41` are original OMV interpretations of broad
post-apocalyptic photographic language: cold subterranean practical lighting,
bleached surface daylight, damp exclusion-zone overcast, emergency red, and
industrial fluorescent/rust separation. No LUT, screenshot, texture, numeric
curve, or other asset was extracted or copied from Metro or S.T.A.L.K.E.R.

The response-curve audit used `.research/GShade-master/Shaders/Deband.fx`,
`FilmGrain.fx`, `Halation.fx`, and `ChromaticAberration.fx` only as algorithmic
references. [GShade's published licensing page](https://www.gshade.org/licensing)
states that some preset and texture redistribution permissions were granted
specifically to GShade, so those assets are not a safe source for OMV's
redistributable library. The new looks are parameterized OMV originals
generated from source in this repository.

## LUT resource and sampling contract

Catalog pixels live in CPU memory outside the effect draw path. Only the
selected LUT is uploaded to a managed `D3DFMT_A8R8G8B8` texture. For size `N`,
the flattened texture is `N*N` by `N`: red advances across X, blue selects the
X slice, and green selects Y. Hardware linear filtering resolves red/green and
two explicit samples interpolate adjacent blue slices. Addressing is clamped,
mips and sRGB decode are disabled, and domain scale/bias is precomputed on CPU.

The forty-three shipped 32-cubes occupy 5,636,096 bytes of CPU texels. One
selected 32-cube still occupies 131,072 bytes on GPU, rather than uploading the
entire catalog. The effect begins with a generated 2-cube identity safety
texture, which is not an artistic preset or menu item. LUT creation is
attempted only when LUT work is active. Creation failure keeps the prior texture
and returns through the normal state-restoring failure path.

Native environment response never reads framebuffer luminance. Known interiors
use weight `0.70`; known exteriors use `lerp(0.78, 1.0, daylight)`; unknown
state fails open at `1.0`. `environment_response` blends configured LUT strength
toward that weight.

The shipped Mojave Light curve expands shadows strongly. For this file
and revision the final-color pass further scales the LUT weight according
to the parent cell and native sky. Let `e` be `environment_response`.

- Known interiors use `1 - 0.60 * e` regardless of time. Interior exposure
  stays at the slider setting.
- Outdoors with valid daylight `d`, the multiplier starts at
  `1 - 0.60 * e * d`. Below half daylight it blends toward
  `1 / (1 + 2 * e)` using the same smooth transition as the exterior
  atmosphere surface response. This reduces the shadow lift after dark
  while retaining color separation. The analytic grade reserves highlight
  headroom by subtracting `0.95 * e * d` times the pre-reduction LUT weight
  in EV, respecting the slider's lower bound. This offset vanishes at night.
- Missing or invalid exterior sky data retains the base exterior weight
  computed with zero daylight. It cannot establish night. Unknown cell
  state leaves the configured LUT weight and exposure intact.

Disabling the LUT, zero LUT strength, zero environment response or
replacing the file removes both adjustments. Other LUTs retain their
original response. Saved looks using the same asset inherit this behavior.

The projected sun disappears when the camera turns away. Neither adjustment
uses it or the metered image. Both use existing CPU-prepared shader
constants with no additional passes, samples, allocations or history.

## Shader and CPU/GPU ABI

All entry points are `Main`, `ps_3_0`.

Fused compose bindings:

| Binding | Meaning |
|---|---|
| `s0` | Full-resolution display-referred scene color, clamped linear. |
| `s2` | Optional first-person depth, point sampled. |
| `s4` | Quarter-resolution Bloom or managed black fallback. |
| `s5` | Selected flattened LUT, clamped linear. |
| `s6` | Generated 512-by-512 monochrome grain, wrapping linear. |
| `s7` | Current linearly filtered FP16 response curve in the adaptive variant. |
| `s8` | Independent Halation texture when active. |
| `c0..c2` | Screen, frame, and camera data. |
| `c3..c5` | Bounded Bloom controls or explicit zeros. |
| `c7` | First-person depth viewport scale and bias in the sampled allocation. |
| `c9` | Validated LUT upper domain in compose. Low-resolution passes supply their own data. |
| `c10..c14` | Grade values, strengths, master/debug flags, environment state. |
| `c15..c16` | Independent family enable flags and grain particle size. |
| `c17..c18` | LUT input-domain scale/bias and LUT size. |
| `c19` | Fixed-tone slope, shoulder reserve, and tone strength. |
| `c20` | Defer noise, admit masked first-person FXAA and Halation, select multiscale blend. |

Metering binds display color at `s0`, previous point-sampled history at `s1`,
and completed Bloom at `s4`. Reduction and response generation consume the
preceding statistics at `s0`. Constants `c0..c3` carry adaptation/Bloom policy.
Response R stores luminance-indexed scale; G stores coarse adapted log except
texel 1, which stores its precision remainder; B/A replicate exposure EV and
shoulder activity. The complete contract is in
`docs/graphics_fnv_auto_exposure_and_adaptive_tone.md`.

Chromatic bindings are `s0` composed color, `s6` grain, and optional `s8`
pre-grade color, with the shared noise/frame/grade constants and `c3.x`
master-scaled displacement. Center green and alpha remain intact. Normalized
radius is `length((uv - 0.5) * 2)`; displacement is zero through radius `0.55`,
then uses a smooth onset through radius one. Grain/dither follow displacement.

Both shaders use the four-vertex `D3DPT_TRIANGLESTRIP` and exact D3D9
half-pixel positions. No derivative is used. Viewport, FVF, shaders, RT0,
unused MRTs, depth-stencil, depth/stencil writes/tests, culling, blending, alpha
test, scissor, multisample state, vendor alpha coverage, color writes, sRGB,
and all used sampler states are explicit.

## Render transaction and feedback safety

The 2026-07-27 report supplied `.reports/terrain_artifacts.png`: Bloom alone
produced large geometry-shaped vertical blocks while the later menu and HUD
remained intact. The reported configuration disabled the world-color-consuming
volumetric effects. Static code tracing proved that the phase color-copy texture
was consequently bound at fallback sampler `s3`; the old copy path cleared only
`s0` before writing that same texture with `StretchRect`. Chromatic aberration
repeated the same alias after fused composition. This is direct code evidence;
the exact driver response that converted the feedback hazard into the pictured
columns remains a runtime observation.

`omv/src/render_state.rs` now owns the reusable phase-copy transaction. Every
write to the phase copy unbinds both ABI locations that can reference it, `s0`
and `s3`, before making its surface writable. Equal-size copies use
`D3DTEXF_NONE`; no scaling or optional StretchRect filter capability is needed.
Only after the write completes does the helper rebind `s3` to captured world
color or the documented current-color fallback. Bloom, grade, chromatic recopy,
the other embedded effects, and loose shader passes all use this one helper.

D3D9 `D3DSBT_ALL` state blocks do not own render targets or the depth-stencil
attachment. OMV therefore captures RT0, every supported auxiliary MRT, and the
optional depth-stencil surface separately before changing any target. It
detaches depth and supported auxiliary targets before RT0 changes, preventing
dimension or multisample incompatibility from failing a switch halfway through.
Restoration rebuilds attachments first and applies the state block last because
`SetRenderTarget` resets viewport and scissor state. Rejected work and invalid
source surfaces exit before any device state is changed. Once the transaction
begins, success, draw failures, and restore failures all run through the same
restoration path; the first failure is returned after every restore has been
attempted.

The screen path uses the bounded call-local `ScreenTransactionState9` journal
for non-attachment state. Its sampler coverage is `s0..s8`, including the
pre-grade deband input consumed by the CA writer. It restores both occupied
and empty native texture slots exactly; skipping an empty captured slot would
leave an OMV resource bound. This adds one sampler's six state queries/restores
and one texture query/restore to the former `s0..s7` journal, with no persistent
owner or heap storage. The CA writer also clears its `s8` input after drawing,
including a draw error, before a subsequent loose pass can make that graph
texture writable. The outer journal then restores the native `s8` binding and
sampler state. Offline production-graph execution checks all nine samplers
across changing frames and SMAA disable/re-enable transitions.

The supported MRT count comes from `D3DCAPS9::NumSimultaneousRTs`, is bounded to
the D3D9 range of one through four, and is cached once per device. Low-end
devices running the final-color path are never asked to access unsupported MRT
indices. A missing depth-stencil attachment is represented by Direct3D's
documented `D3DERR_NOTFOUND` result rather than being mistaken for a hard
failure.

## Image math and family isolation

Analytic controls operate on finite display code values and end in a bounded
write. OMV does not reapply sRGB or replace Fallout's native tonemapper. The
optional display-referred meter integrates a center-weighted 64x64 stratified
grid through two small passes, retaining prior-anchored log-luminance
winsorization and bounded temporal response. Exposure is isolated from OMV
output. Automatic tone uses scene/Bloom over-range peaks to adjust only the
highlight shoulder; ordinary sky occupancy does not change global contrast.
Its hue-preserving contrast curve runs after grade, LUT, halation, and
vignette, with a uniform RGB gain limit at the display boundary. CPU settings
sanitize every untrusted numeric value before constants are bound. The complete
adaptation and neutral curve math is documented in
`graphics_fnv_auto_exposure_and_adaptive_tone.md`.

Debanding uses center plus four cross neighbors six pixels away, which reaches
through broad one-code-value bands; local RGB discontinuity rejection preserves
real edges and thin features. Its zero-mean final dither is multiplied by the
same flat-region weight, reaches about `0.748` code values at shipped settings,
and remains bounded to two code values at maximum strength. Film grain uses a
bounded `-1..1` texture sample, a zero-centered multiplicative response,
protected black and white endpoints, and changing frame offsets. Vignette is
aspect corrected.
Halation uses a fixed highlight selection, filter radius, and tint. Its source
is independent of the Bloom checkbox, threshold, radius, and atmosphere.
Viewmodel coverage follows the native producer viewport. Extraction checks
coverage at the position of each contributing color texel and bounds the
renormalization of partially covered cells. Compose uses the center and four
axial neighbors to soften world-side glow attenuation while retaining the
existing first-person FXAA footprint. Bloom dither can run without an
intermediate, and a zero glow contribution preserves float scene color before
grading. Chromatic aberration remains a separate shader so channel
displacement samples deterministic finished color before the final noise.
Its radial weight reaches full strength at every screen edge.

## Lifetime, failure, and work budgets

Final shaders compile once during runtime construction, outside normal draw.
The LUT catalog contains CPU data only. First use uploads the selected managed
texture; a selection/content revision replaces it transactionally. The grain
generator and its one-MiB managed texture are created with the effect, never in
the routine draw path. A catalog change releases the effect so removed LUT and
grain resources cannot linger. Device loss releases the effect and default-pool
Bloom targets; reset recreates them lazily. Each branch checks its filterable
render-target format and retains its attachments for the current extent.
An unsupported multiscale device or allocation falls back to legacy glow.
Failure to allocate an optional legacy or Halation field leaves the rest of
final color available. An allocation failure is cached for the device and
extent. Automatic mode additionally owns
two persistent 512x1 FP16 response targets plus two small metering targets.
It invalidates history across
Present gaps, resize, disable, and device recreation. Grain texture
allocation/upload failure aborts effect construction
through the existing error path, so no partially initialized resource set is
published.

Static upper bounds enforced from compiled bytecode are:

| Pass | Ceiling | Texture opcodes |
|---|---:|---:|
| Bloom extract | 220 instructions | 10 |
| Bloom blur | 80 instructions | 9 |
| Multiscale extraction | 170 instructions | 2 |
| Multiscale reduction/reconstruction | 100 instructions | 6 |
| Fused compose | 650 instructions | 23 |
| Fixed tone compose | 685 instructions | 23 |
| Adaptive compose | 670 instructions | 24 |
| 16x16 spatial meter | 260 instructions | 4 |
| 1x1 statistics reduction | 60 instructions | 1 |
| 512x1 response generator | 420 instructions | 3 |
| Chromatic aberration plus final noise | 185 instructions | 9 |

The revised compose budgets include eight FXAA neighbor sites. The one-pixel
mask footprint reuses the existing five bloom-attenuation depth sites, removing
the companion's duplicate centre-depth read. World pixels beyond the footprint
skip the FXAA branch; covered flat
pixels use four neighbors, while an edge uses all eight. Compared with a
standalone companion, fusion avoids another full-resolution write/copy and
new resource ownership. Deferring noise adds six CA texture sites: one grain
sample and five original flatness samples. The latter are skipped with deband
disabled; grain is skipped with grain disabled. Reusing intermediate alpha
would violate source-alpha preservation, and adding another mask target/pass
would cost more storage and bandwidth. No pass, target, copy or retained
allocation is added for these changes. Adaptive composition retains one
response lookup and an instruction delta bounded by 18 over legacy compose.
Shader creation on the real device still gates admission; these ceilings do
not promise support on every minimum-capability SM3 device or an FPS gain.

Positive analytic contrast scales its affine displacement down to zero at
black. The former negative intercept clipped several distinct dark input
levels before tone mapping; the production regression observes that failure
at the shipped contrast value. The revised shadow-half response remains
ordered through maximum contrast, without a black lift. Midpoint/highlight
response, negative contrast, explicit black fade, LUT, and display toe retain
their equations. No ambient, AO, exposure, or shadow-visibility gain is used to
compensate for this final-color defect. This corrects a proven finishing-stage
loss; it does not assign every dark screenshot region to that stage.

Grade only is one phase copy plus one full-resolution draw. Legacy Bloom adds
three quarter-resolution draws. Multiscale adds at most five draws: two at
quarter, two at eighth, and one at sixteenth resolution. Each reduction uses a
bilinear read; each reconstruction uses four coarse taps and one fine tap.
The first pass reads sixteen scene texels at most, plus matching coverage when
first-person depth is available. Legacy extraction reads five bilinear taps
when coverage is absent. Exact masked sampling uses at most eight
color/coverage pairs on the aligned integer lattice and twenty for partial
alignment. An active Halation adds three eighth-resolution draws
and one compose lookup. At 4K the complete multiscale field owns about
10.1 MiB in five RGBA16F targets (two 960x540, two 480x270, one 240x135).
With a 32-bit scene format the two legacy Bloom targets total about 4 MiB
and the independently enabled Halation pair about 1 MiB.
Without first-person depth, the 4K multiscale Bloom passes issue at most
about 11.7 million texture reads across those levels. The legacy Bloom passes
issue about 11.9 million. These counts exclude the common full-resolution
writer, Halation, and adaptation. They describe deterministic work and storage
bounds. Chromatic-only
adds one full-resolution draw and uses the already captured scene. Chromatic
after compose writes compose to its persistent renderable intermediate and
adds one full-resolution draw; it does not copy the backbuffer. Automatic
adaptation adds three small draws when its 60 Hz scheduler is due. The Bloom
diagnostic skips Halation, adaptation, optics, and output noise. At
120 Hz these draws normally run every other Present. Disabling adaptive
exposure/tone restores the previous plan exactly; fixed-neutral tone changes
only the compose variant. The first active automatic draw creates the complete meter/history
set and logs one success line; steady-state operation performs no file I/O,
shader compilation, locks, routine allocation, capability queries, or routine
logging. The attachment transaction
adds owned COM references for the active native attachments once per applied
phase but allocates no Rust heap memory. LUT upload is configuration/revision
work, not per-frame work.

## Automated validation and remaining acceptance

The supported `i686-pc-windows-gnu` tests cover:

- compilation and bytecode inspection of extract, blur, all compose variants,
  the multiscale filter, spatial meter, reduction, 512x1 response generator, and chromatic entry
  points, including
  instruction/texture ceilings and prohibited derivatives;
- exact `c10..c18`, `s5..s6`, chromatic `c0/c3/s0`, alpha, half-pixel, sampler,
  render-target hazard, and explicit D3D state contracts;
- a negative-control resource model proving that clearing only `s0` leaves the
  reported `s3` phase-copy alias, plus production checks requiring all phase
  copies and chromatic recopies to use the feedback-safe helper;
- capability normalization for one-, two-, and four-MRT devices, exact
  unfiltered phase copies, complete attachment capture, and attachment-before-
  state-block restoration ordering;
- deterministic CPU images for analytic grading, actual shipped LUTs,
  six-pixel debanding, coherent Gaussian-texture grain and flat-gated dither,
  vignette, independent halation, Bloom composition, and radial chromatic
  sampling at borders, centers, odd/even sizes, and constant inputs;
- per-family UNORM8 output probes for analytic grade, LUT, deband, grain,
  vignette, halation, and enabled chromatic response, including changed-sample,
  RMS, mean-bias, black/white endpoints, temporal change, neighbor correlation,
  and rejected-edge checks;
- negative controls rejecting LUT seams/non-monotonic neutral ramps, banding
  no-op implementations, the removed shared-cell grain model, chromatic
  center-only sampling, edge softening, disabled-family work, missing-LUT work,
  and over-budget fused shaders;
- every family switch alone, master/zero strength, LUT availability,
  grade-only, Bloom-only, fused, chromatic-only, resize, device release, and
  phase/order planning;
- `.cube` axis order, finite/domain/count/size rejection, 17-file dynamic
  catalogs, add/remove, unchanged `Arc` reuse, last-known-good invalid reload,
  unique stable IDs, selection through catalog reorder, and forty-three actual
  shipped files with unique titles, pixel bounds, monotonic neutral axes, and
  pairwise non-redundancy metrics;
- the twenty-eight cinematic additions against the actual flattened D3D
  sampler,
  requiring bounded output, meaningful image change, preserved micro-detail,
  restrained mean-luminance shift, distinct shadow/highlight color separation,
  at least 27 of 32 neutral luminance levels, and retained skin/earth,
  vegetation, and sky/neon chroma;
- menu schema/sync, dropdown choice IDs, config sanitization/round trip, legacy
  key removal, shipped-default equality, installer copy, release packaging, and
  archive manifest requirements;
- ten independently named finishing editors mapped back to one fused source,
  with no new preset field or render pass;
- absence of compilation, parsing, file I/O, allocation, or locks in the effect
  draw method and bounded CPU/GPU memory accounting.

Compare both Bloom modes at the same camera and settings. Use a torch or
neon sign for the core and halo, an overcast vista for terrain contrast, a
doorway for exposure, and a bright light crossing an iron-sight silhouette
for coverage. Exercise resize/device reset and compare reported GPU time
at the same resolution and scene. The user accepts gameplay quality and
performance before any default change.

Static validation cannot prove subjective atmosphere or real GPU frame time.
An ordinary Fallout NV playtest should compare noon, sunset, night,
representative interiors, skin/dialogue, iron sights, menus, 1080p and a
higher-resolution output, and 16:9/ultrawide output; enable each family alone;
add/edit/remove a user `.cube` while the menu is open; and exercise
alt-tab/device reset. It should confirm that grain is clearly present without
darkening the frame, does not form square cells or sparkle in black/white
regions, particle size tracks its independent slider across resolutions, the
LUT dropdown refreshes, invalid edits preserve the prior look, chromatic
fringing stays edge-local, and later AA/external shaders retain order.
The Configuration sidebar must show all ten finishing entries separately;
each detail pane must expose only its own enable switch and controls, and
changing every entry must still persist through the existing final-color
config and preset schema.
For looks `14` through `41`, compare the same camera position with LUT strength
at zero and at the intended value. Confirm that dark clothing, faces, terrain
texture, cloud gradients, neon signs, and pale interiors retain readable
detail; that night looks do not merely lower exposure; and that the selective
red, green, and blue treatments do not posterize motion or produce hard hue
boundaries. This subjective in-game review remains required even though the
offline color-checker and deterministic image probes pass.

The 2026-07-27 artifact regression additionally requires the reported
1920-by-1080 configuration: Native PBR and Native Sky on; Volumetric Fog,
Volumetric Lighting, AO, and other screen effects off. Test Bloom alone, Color
Grade alone, both together, and grading with chromatic aberration both on and
off. Terrain, water, first-person geometry, HUD, and the workbench menu must
remain stable while moving the camera above and below terrain height. Repeat
after alt-tab and device reset. This ordinary playtest is the remaining evidence
needed to confirm the driver-visible artifact is gone.

Final command evidence on 2026-07-23:

- `cargo test --target i686-pc-windows-gnu -p omv`: 269 passed, 0 failed;
- `cargo build --release --target i686-pc-windows-gnu -p omv`: succeeded
  without warnings;
- `cargo fmt -p omv -- --check` and `git diff --check`: passed.

Transaction-fix command evidence on 2026-07-27:

- `cargo test --target i686-pc-windows-gnu -p omv`: 335 passed, 0 failed;
- `cargo test --target i686-pc-windows-gnu -p libpsycho --lib`: 11 passed,
  0 failed;
- `cargo build --release --target i686-pc-windows-gnu -p omv`: succeeded
  without warnings.

The broader `libpsycho` command reached 11 passing unit tests, then its
unrelated existing logger doctest rejected the unsuffixed `0xDEADBEEF` example
as an overflowing `i32`. This change does not modify that logger documentation;
the affected library suite above is green.

Finishing-navigation validation on 2026-07-28:

- `cargo test --target i686-pc-windows-gnu -p omv`: 368 passed, 0 failed;
- `cargo test --target i686-pc-windows-gnu -p psycho-imgui`: 5 passed,
  0 failed;
- `cargo build --release --target i686-pc-windows-gnu -p omv`: succeeded
  without warnings.

Atmospheric-library validation on 2026-07-28:

- separate-directory regeneration and recursive comparison proved that files
  `00` through `27` remained byte-for-byte unchanged;
- `cargo test --target i686-pc-windows-gnu -p omv`: 380 passed, 0 failed;
- `cargo build --release --target i686-pc-windows-gnu -p omv`: succeeded
  without warnings;
- `cargo fmt -p omv -- --check` passed.
