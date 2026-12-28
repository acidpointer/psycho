# OMV material stability, glare and color controls

Research baseline `877e322a`. The owner approved the OMV changes, including
OMV Default 1.9.0, after playtesting. The checks below remain useful for
regression testing.

The owner originally reported abrupt switches between normal color and black
on Doc Mitchell's hair and beard and on objects indoors and outdoors.
The other player reported lost detail looking through
binoculars toward the NCR Correctional Facility, harsh sunlight and difficulty
getting distinct colors without an orange cast or cold desaturation.
Their build, look, weather and exact slider choices are unknown.

## Reproduction baselines

The installed distribution default matched the 1.8.0 configuration at
inspection. The saved user
preset ID and version match the local state file. The settings below match
the working configuration at inspection. This does not establish which look
was visible at either player's failure.

| Control | OMV Default 1.8.0 | Owner's DEFAULT 1.0.1 |
|---|---:|---:|
| Object roughness / light / ambient | 1 / 1 / 1 | 0.2712 / 1.6199 / 1.1082 |
| Object albedo saturation | 1 | 1 |
| Bloom intensity / threshold | 0.60 / 0.64 | 0.7661 / 0.6133 |
| Bloom knee / spread / wide band | 0.18 / 3.4 / 0.36 | same |
| Grade master / saturation / vibrance | 0.68 / 0.98 / 0.075 | same |
| LUT / strength | Mojave Natural / 0.42 | Emission Warning / 1 |
| Directional intensity / anisotropy / disk boost | 0.95 / 0.58 / 0 | same |
| Local volumetric intensity | 1.5 | 0.1470 |
| Motion blur | on | off |
| Additional spatial AA enabled | none | Fast FXAA, NFAA, SMAA |

[Preset activation](../omv/src/presets.rs) preserves several local controls.
Record them separately. Selecting OMV Default alone does not reproduce a
fresh install.

| Working setting | Distribution | Owner's Current Look |
|---|---:|---:|
| Dynamic shadows, quality / fade seconds | High / 0.75 | Performance / 0.178 |
| Interior darkness / lights / bias | 0.65 / 12 / 0.018 | 0.9028 / 16 / 0.0246 |
| Exterior darkness / distance | 0.75 / 6000 | 0.7884 / 3430.5 |
| Experimental sun shadows | off | off |
| Automatic exposure range EV / speed | 0.75 / 1 | 0.4841 / 0.4820 |
| Automatic tone strength | 0.65 | 0.6761 |
| Multiscale bloom | on | on |

On ordinary gloss rows, [Object.hlsl](../omv/shaders/embedded/nvr_pbr_object/Object.hlsl)
divides the exponent by roughness scale squared before the lower bound.
The owner's setting multiplies the input by about 13.6. This narrows
highlights. Actual brightness also depends on normal alpha, light angle,
fade and the material limit. Preserve this look as a regression case.
Changing it cannot establish the cause of a black surface.

## P0 - Find the first draw or pass that turns black

### Evidence and gaps

The December 27 local log identifies a dirty build based on `0acff19f`.
It records cached PBR preparation, successful object activation, a disable
and reactivation, and native fallbacks for an eye-position flag on pass
757, unknown table identity, an unsupported pair and a missing record.
Pass 757 is outside OMV's eye-position range of 88 through 560. That
warning alone gives no evidence of a lost flag on a supported object row.
These are once-per-reason warnings. They establish neither a fallback rate
nor the geometry involved. No detailed object transition ties this log to
the reported frames. Terrain warnings have separate owners.

Use the live [pair table](../omv/src/effects/pbr/object_contracts.rs) and
[shader registry](../omv/src/effects/pbr/shader_registry/mod.rs). The
historical exclusions in the [contract map](graphics_fnv_pbr_contract_map.md)
predate today's hair, skinned, self-illumination and helper coverage.
Classifying a skinned vertex row by its base index keeps its actual skinned
program. A visible beard alone cannot identify its shader family.

The [object shader findings and corrections](graphics_fnv_pbr_errata.md#object-color-loss-with-disabled-fog-and-split-lighting)
cover the no-fog constant, helper passes and hair specular response.
The native comparison spans all 16 archived packages. The [engine
disassembly](../analysis/radare2/output/omv_object_fog_flags_20261228.txt)
confirms the constant producer. None of these identify Doc Mitchell's
active rows. The engine can split an object across material and additional
light draws. Check actual shader identity before assigning a remaining
failure to the hair or rigid path.

Two-light material attenuation remains an independent question. Native
PS2011-2016, 2023, 2024, 2026 and 2027 sample s5 twice, including
[hair PS2013](../analysis/shaders_disasm/shaderpackage019/SLS2013.pso.dis).
OMV uses analytic squared range on those rows and native lookup stages on
helpers. Preserve the existing cross-family correction unless a visible
discontinuity can be tied to the attenuation source.

### Owner checks

1. Load the original save with the existing Current Look. Move through
   the reported lighting change in both directions. Repeat with OMV Default
   1.9.0. Check hair, beard, a rigid interior object and an exterior object
   separately. Look for color retention, stable cutouts, gradual highlights
   and normal fog at a distance. Check the
   [hair highlight](graphics_fnv_pbr_errata.md#hair-lighting-at-grazing-angles-and-point-light-range)
   first with the actor and lamp stationary while changing the viewing
   angle. Then follow the actor moving toward and away from the lamp with
   the camera fixed. Compare a distant object while turning in place and
   while approaching its LOD transition.
2. If a switch remains, change only PBR, then only dynamic shadows. Keep
   camera, time and weather fixed. Compare a nearby unaffected surface.
   Report the location, object and which combinations change the result.
3. A shadow-only change calls for checking light identity, cube validity,
   depth and reveal weight. A PBR-only change calls for checking the active
   pair, texture bindings and native fallback. Existing diagnostics require
   the visible Diagnostics tab and draw logging. They can miss same-class
   switches. No new per-draw logging or readback is enabled.

## P1 - Distant detail and practical lights

[Final color](graphics_fnv_color_grading.md) retains the owner's core
intensity. The higher threshold and smaller wide band reduce spill.
[Depth of field](graphics_fnv_depth_of_field.md) uses the owner's longer
distant interval. The available report does not establish where a zoom
mask enters the frame or which stage lost the building detail. No FOV
threshold or binocular-specific branch is used.

The Zero button exists on Distance, Height and Lighting medium density.
Only Distance was already zero. The reported button is unknown. The
default reduces directional in-scattering by 20 percent with the shared
medium, local emission and disk boost held fixed relative to Current Look.
The directional regression compares forward, side and reverse illumination
through the [atmosphere graph](../omv/src/effects/lighting/atmosphere/directional_shader_behavior/mod.rs).
Sunshafts attenuate receivers. Sky glare and Halation remain separate.

The [local-light planner](../omv/src/effects/lighting/atmosphere/passes.rs)
prices each merged scissor by its area and the native x86 D3DCompiler 47
instruction count for that batch width. The old coefficients diverged
from the compiled shaders. The scheduling gate compares every width and
quality to the actual bytecode. These are static costs. Driver time and
the boundaries selected by a different compiler remain separate questions.

Check the hill view toward the NCR Correctional Facility before, during
and after binocular zoom. Let exposure settle, compare building edges and
look for highlight pumping. Check a lamp and a small emissive texture
at night for a distinct core without broad haze. Compare toward, beside
and away from the sun at fixed weather. Look for horizon detail and
continuous shafts as the sun leaves the view. Isolate wide bloom,
Halation, directional intensity and sky glare individually if needed.

## P2 - Color controls and optional looks

The [IMAGINATOR author](https://www.nexusmods.com/newvegas/mods/39619?tab=description)
describes combinable emitter, palette and focus adjustments. OMV's looks
use its own color library and filters. The names and +3.0 request do not
establish numeric equivalence.

Compare gray, skin, red, green and blue materials with the LUT off. Set
Color Grading saturation to 1 and then 3. Low-chroma colors should separate
without an orange or blue cast on gray. Use Brightness (EV) to raise
exposure. Restore the LUT and compare Rich Blue Shadows and Soft Western.
Check cool shade, warmer soft focus and persistence after a reload.
The independent screen glow cannot relight a nearby wall. Scaling s4, c1
or c2 globally would also affect hair tint or ambient lighting.

## P3 - Default, compatibility and qualification

[Preset ownership](graphics_fnv_presets.md) separates visual snapshots
from local shadows, exposure, diagnostics and multiscale bloom. Compare a
fresh working file and explicit preset activation separately. Keep existing
user files. Check three cold starts with the normal mod stack through
deferred hook initialization, saved-game load and gameplay. Check focus
changes, alt-tab, reset and frame times with the same scene and settings.
Additional spatial AA and the number of shadowed lights affect work.
Only the owner performs runtime checks and confirms acceptance.
