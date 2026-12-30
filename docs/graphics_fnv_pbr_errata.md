# FNV PBR Errata

This document records known Oh My Vegas / OMV PBR failures, their causes, and the rules that prevent repeating them. It is part of the graphics engineering contract for this repo.

Before touching native PBR, read this together with `AGENTS.md` and the relevant Ghidra output in `analysis/ghidra/output/perf/`.

## Current Status

Object PBR and LandLOD PBR are separate paths and should not be blocked solely by close-terrain failures.

Close terrain PBR is still experimental. OMV may replace the VPT close-terrain
exterior shader-row family when VPT/FSL/LODFF are available, the material state
is known exterior, and all active diffuse/normal samplers are already bound by
the engine. Broad vanilla close terrain and interior terrain remain blocked
until their full draw and constant contracts are proven. The separately proven
TerrainFade and LandLOD pairs use their own strict draw and sampler gates.

The last close-terrain runtime gate attempt was a failed fix: it caused about `-40 FPS` and produced no useful visual improvement.

The current portable point-light correction uses an OMV-only implementation.
At an admitted OMV close-terrain draw, it merges eligible general active lights
that are absent from the current pass, deduplicates by native `NiLight*`, and
uploads them through disjoint OMV constants. Whenever the row still has point
light capacity, manager recovery reads only ranked copied scalar values
published from the stable world-light transaction; it never walks or retains
the manager list during a terrain draw.

The replacement now covers all 56 VPT close-terrain pixel rows, including the
28 odd canopy-shadow companions. An odd row uses the same compiled material and
light program as its even companion. OMV does not sample the native `s14/s15`
camera-projected exterior-shadow inputs through VPT's replacement vertex ABI.

The 2026-07-23 deployed manager-recovery build did not change the residual
random-square defect. The user then established the missing discriminator:
the rectangles blink with camera movement. That runtime rejection means the
manager breadth and ranking changes remain defensive completeness work, but
they are not the root-cause closure for this artifact.

The first follow-up diagnosis was also wrong. Fallout's
`0x011F4998/0x011F499C/0x011F49A0` point-light fallback is the immutable black
color, not a usable override. Rewriting VPT's black `c39` values with those
globals was necessarily a no-op, and the artifact recurred without the repair
branch executing. That repair has been removed.

The camera discriminator exposed a real shared close-terrain shader defect:
the BRDF used `SafeNormalize(view + light, surface_normal)` for both sun and
point half-vectors. OMV corrected that discontinuity, but the user's next
runtime test rejected it as the owner of the reported squares.

The reproduced session instead proves partial shader-family activation. A cold
cache compiled the 57 close-terrain resources over several minutes. OMV began
replacing individual texture/light rows as soon as each row became ready, so
one terrain tile could use PBR while another still used VPT. Camera motion can
change a tile's point-light bucket and therefore switch it between ready and
warming rows. Close-terrain activation is now family-atomic: every row remains
native until all bytecode and all current-device resources are ready, and
device reset clears the family-ready publication.

The family-atomic build did not close the user's later report of random dark
close-terrain chunks blinking with camera movement. Static engine evidence and
the OMV draw hook exposed a second, independent ownership defect: one PPLighting
`SetShaders` setup can cover several geometry draws, while OMV evaluated close
terrain only for the first D3D draw and kept that replacement pair active until
another setup or frame cleanup. Close terrain is now admitted and restored per
DP/DIP, with geometry-scoped sampler validation and light-scan caching. This is
a code- and binary-proven state correction; attribution of the user's exact
pixels remains a reasoned inference until the tester repeats the affected
camera path.

## Object color loss with disabled fog and split lighting

For FalloutNV.exe 1.4.0.525 the [constant map and setup disassembly](../analysis/radare2/output/omv_object_fog_flags_20261228.txt)
identifies the c14/c15 sources at 0x011FA280/0x011FA290. The mapping at
0x00B7E633 and setup at 0x00B7B450 agree with the local decompilation in
`.research/fnv_decomp/src/bsshader/shadowlightshader.cpp` and
`src/staging/blk_00b60000_od_o2_nood_variant.cpp` (SetupPassConstants).
The pass word at 0x011FCC80 gates map entries 0x011FEBF4 and 0x011FEBF8
through bits 8 and 9. The branch at 0x00B7B522 stages
`(500000, 0, 0, 0)` when both fog planes are zero.

The ordinary and high-light object vertex shaders divided by the zero
width and multiplied log2(0) by the zero exponent. With fog enabled in
the pixel shader, [production D3D9 draws](../omv/src/effects/pbr/shader_registry/shader_compile_tests/object_shader_behavior.rs)
returned NaN in all RGB channels for ordinary, gloss, hair and high-light
materials. Both vertex paths now evaluate the same material fog function.
The disabled value gives zero coverage. A collapsed interval with
nonzero density uses a hard edge. The regular ramp still uses projected
distance, including the reversed-depth correction.

Additional-light draws do not own material fog. Native VS2028-2049 do
not read c14 or supply a fog color, and PS2037-2056 do not consume one.
See [VS2028](../analysis/shaders_disasm/shaderpackage019/SLS2028.vso.dis),
[PS2037](../analysis/shaders_disasm/shaderpackage019/SLS2037.pso.dis)
and [PS2048](../analysis/shaders_disasm/shaderpackage019/SLS2048.pso.dis).
OMV previously multiplied these contributions by fog visibility and
requested fog flags for only ten of the twenty pixel rows. Neither helper
stage now depends on fog, and object preparation no longer writes the
flags. Terrain retains its own setup.

Hair highlights in PS2019, 2022, 2048, 2050, 2052, 2054 and 2056 use a
shifted normal, the difference between light and halfway projections,
exponent 30 and 0.7 times normal alpha. They have no c27.z gloss input.
Compare [PS2019](../analysis/shaders_disasm/shaderpackage019/SLS2019.pso.dis)
and [PS2052](../analysis/shaders_disasm/shaderpackage019/SLS2052.pso.dis).
OMV computes the lobe per pixel using the stable view frame and a
continuous grazing ramp. Combined draws apply native fade. Separate draws
bound RGB after summation and derive alpha from the unbounded sum. Keep
tint, base alpha, projected shadows and light range independent.

These are replacements at the existing draw boundary. No engine call,
thread, lifetime, vertex declaration, sampler or draw is added. Eye input,
skin transforms, material admission and native fallback are unchanged.
The [owner checks](graphics_fnv_omv_material_and_glare_plan.md) describe
how to isolate the active draws if the issue recurs.

### Hair lighting at grazing angles and point-light range

The owner still observed specular flicker on Doc Mitchell after the fog
and gloss corrections. A separate report of brief distant-object flicker
is tentative. The object LOD shader is distinct from LandLOD and terrain.

Keep two distance effects separate. In the read-only FNV decompilation,
`src/bsshader/shadowlightshader.cpp` (`UpdateLightPass`, 0x00B78A90)
transforms a point position and radius into the draw's coordinate system.
The w component of its vertex light register is the radius. In
`src/bsshader/bsshaderlightingproperty.cpp` (`SetLight1x2x`, 0x00B70820)
the separate specular passes 0x154 through 0x177 receive light RGB with
the property fade already applied. The directional combined material
instead receives fade in c25.w. The 2x pass builder in
`src/staging/blk_00bc0000_o2.cpp` groups active point lights into
one-, two- and three-light specular draws. Avoid applying fade twice.

At grazing incidence an emitter crossing the line opposite the eye made
both projections in the shifted hair lobe zero. Raising one minus their
difference to the power 30 produced a peak at the very point where no
reflection half-vector exists. OMV bounds the response by the positive
projection of the light onto the half-vector. This goes to zero at
opposition and preserves the aligned peak. The bound applies per light,
before color, attenuation and the existing pass-specific fade.

The dielectric Fresnel term also darkened diffuse hair and object LOD as
the eye moved. Native [PS2009](../analysis/shaders_disasm/shaderpackage019/SLS2009.pso.dis),
[PS2013](../analysis/shaders_disasm/shaderpackage019/SLS2013.pso.dis)
and [PS2002](../analysis/shaders_disasm/shaderpackage019/SLS2002.pso.dis)
use view-independent diffuse incidence. Preserve that response alongside
OMV's material controls and incident-light ceiling. The split highlights
add 3 to 7 compiled instructions per pixel on the reference compiler.
Combined and diffuse rows cost less and sample counts are unchanged.

The [D3D9 regressions](../omv/src/effects/pbr/shader_registry/shader_compile_tests/object_shader_behavior.rs)
isolate the grazing flash inside the radius, compare backlit diffuse
color across eye positions and sweep every point highlight slot through
the radius. Range alone faded smoothly even before this correction.
The owner accepted the corrected behavior after playtesting. The exact
draws active during the original flicker were not captured.

## Ground Truth

For the current black-terrain report and input-ownership correction plan, see
[Black terrain with an incomplete constant producer](#black-terrain-with-an-incomplete-constant-producer-2026-09-25).

Use these sources before making terrain or lighting changes:

- `analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_true_land_discriminator_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_descriptor_contract.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_parallax_terrain_shader_family_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_land_par2_array_contract_followup.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_pplighting_shader_input_signature_followup_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_pass_material_contract_closure.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_material_mutation_contract_closure.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_constant_register_contract_closure.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_pass_entry_runtime_contract.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_vertex_abi_contract.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_vertex_declaration_contract.txt`
- `analysis/ghidra/output/perf/graphics_fnv_close_terrain_portable_light_classification_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_close_terrain_pipboy_light_0147_shadow_path_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_volumetric_local_light_value_copy_contract_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_volumetric_local_manager_epoch_contract_followup.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_light_selection_continuity_closure.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_pplighting_selector_vtable_draw_identity_bridge_audit.txt`
- `analysis/shaders_disasm/shaderpackage019/SLS2092.pso.dis`
- `analysis/shaders_disasm/shaderpackage019/SLS2100.pso.dis`
- `analysis/shaders_disasm/shaderpackage019/SLS2140.pso.dis`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_object_distance_specular_transition_contract_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_object_specular_fade_formula_followup.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_object_lighting_transition_ownership_audit.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_object_envmap_runtime_contract_closure.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_object_envmap_table_apply_followup.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_object_envmap_owner_runtime_binding_closure.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_object_envmap_pass_248_24b_texture_binding_closure.txt`
- `analysis/ghidra/output/perf/graphics_fnv_pbr_object_envmap_accessors_stage2_owner_closure.txt`
- `.research/TESReloaded10-master/NewVegasReloaded/Main.cpp`
- `.research/TESReloaded10-master/src/effects/Terrain.cpp`
- `.research/TESReloaded10-master/src/effects/PBR.cpp`
- `.research/TESReloaded10-master/src/effects/POM.cpp`
- `.research/TESReloaded10-master/src/core/ShaderManager.cpp`
- `.research/TESReloaded10-master/src/core/ShaderRecord.cpp`
- `.research/TESReloaded10-master/src/hlsl/NewVegas/Shaders/TerrainTemplate.hlsl`
- `.research/TESReloaded10-master/src/hlsl/NewVegas/Shaders/Includes/Terrain.hlsl`
- `.research/TESReloaded10-master/src/hlsl/NewVegas/Shaders/TerrainLODTemplate.hlsl`
- `.research/TESReloaded10-master/src/hlsl/NewVegas/Shaders/ObjectTemplate.hlsl`
- `.research/fnv-vanilla-plus-terrain-main/VanillaPlusTerrain/main.cpp`
- `.research/fnv-vanilla-plus-terrain-main/shaders/TerrainTemplate.hlsl`
- `.research/fnv-vanilla-plus-terrain-main/shaders/TerrainLODTemplate.hlsl`
- `.research/fnv-vanilla-plus-terrain-main/shaders/TerrainFadeTemplate.hlsl`
- `.research/Fallout-Shader-Loader-main/ShaderLoader/main.cpp`

Important proven facts:

- `FUN_00b66640` writes terrain layer flags only when selector `+0xA8 == 9`.
- `+0xA8 == 9` is not sufficient proof that the current draw is the correct close landscape PBR pass.
- `FUN_00bdac00` emits zero-resource land/specular rows. These are not terrain material texture-array passes.
- `FUN_00bdf3e0` emits LandO/light-resource rows. These are not the close terrain seven-layer material contract.
- NVR separates terrain, terrain LOD, and object shader contracts. Do not merge those paths because the names look similar.
- PPLighting close-land vertex group C and pixel group B descriptors use vanilla `lighting\2x\v\land.v.hlsl` and `lighting\2x\p\land.p.hlsl`. This proves the shader source family only; it does not prove true close landscape draw identity.
- LandLOD descriptors use separate `landlod` sources and a separate constant contract. Do not reuse close terrain replacement or NVR `TerrainTemplate.hlsl` assumptions for LandLOD.

Latest close-terrain audits add these constraints:

- `FUN_00BDB4A0` / `FUN_00BDF790` are setup slots shared by several selector/vtable families, including particle, SpeedTree leaf/branch, geometry decal, fog, and imagespace-related owners. These functions are not a terrain discriminator by themselves.
- The PPLighting shader selector vtable is a separate object. Its setup slots are `FUN_00B7AF80` / `FUN_00BE1F90`, while its shader descriptor constructors are `FUN_00B71BF0` and `FUN_00B74210`. Do not confuse descriptor construction with runtime material-array ownership.
- `FUN_00B66640` only writes nine terrain layer flag bytes at selector `+0xC4` when selector `+0xA8 == 9`. This proves material-array layout, not current draw identity.
- `FUN_00B68450` initializes/expands the selector material arrays, reallocates `+0xC4/+0xCC`, and can change selector `+0xA8`. Treat `+0xA8` as mutable descriptor state until runtime logs prove the exact draw-time meaning.
- `FUN_00B68660` owns six material arrays at selector `+0xAC..+0xC0`, clears byte flags at `+0xC4/+0xCC`, fills array entries through the resolver vtable, and derives selector `+0xC8` from contiguous base-layer entries. Capture generation must account for these mutations, not only setup-function entry.
- `FUN_00B994F0` writes the current draw global and obtains the selector from `*( *DAT_011F91E0 + 0xC0)`. `DAT_011FFE2C` is a last-selector cache, not the authoritative draw key.
- `FUN_00BA8EC0` / `FUN_00BA9EE0` define the pass-entry ABI: entry `+0x00` resource/owner, `+0x04` row low word, `+0x07` selector flag, `+0x09` arg count, `+0x0A` arg capacity, `+0x0B` layer byte, and `+0x0C` arg table. List `+0x04` is the entry-pointer array and list `+0x10` is the active entry count.
- Runtime close-terrain diagnostics must include selector `+0x3C` pass entries. The row ID at pass-entry `+0x04`, layer byte at `+0x0B`, selector flag at `+0x07`, runtime mutation flag at `+0x08`, and argument table at `+0x0C` are required for separating true close landscape rows from LandO, projected-shadow, SI, point-light, and helper rows.
- `FUN_00B7AF80` routes rows `0x93`, `0x94`, `0x1F1..0x230`, and some zero-resource rows through material resource field `param_1 + 0x78`. That proves resource-family sharing only; it is not a close terrain discriminator.
- `FUN_00BDAF10` is the diffuse/glow material row helper. Rows `0x93` and `0x94` are base material-family rows, while per-layer material rows are `0x1F2`, `0x1F3` (`499`), `0x1F4` (`500`), and `0x1F5`; the helper writes `entry+0x0B = layer_index + 1` for those per-layer rows.
- `FUN_00BDAF10` derives its loop count from selector `+0xC8`, clamped by `DAT_011AD828`. Runtime replacement must compare this against selector material-array state, not assume seven layers are active.
- `FUN_00BDAC00` emits zero-resource land/specular rows `0x14A`, `0x14B`, `0x14C`, `0x14D`, `0x14E`, `0x14F`, `0x150`, `0x151`, and `0x152`. These rows must be excluded from terrain material-array replacement.
- `FUN_00BDF3E0` emits LandO/light-resource rows in the `0x1F7..0x230` range. Row `0x230` explicitly writes layer byte `9`; that is not a terrain material layer.
- `FUN_00BDF650` emits helper rows `0x10..0x13`, and `FUN_00BDF6C0` emits helper rows including `0x62/0x63`. These are not close terrain material rows.
- `FUN_00BDF790` can mutate just-created pass entries, including category-like data at `+0x06` and runtime flag data at `+0x08`. Keep those fields in runtime logs; do not treat constructor defaults as final draw-time state.
- NVR `TerrainTemplate.hlsl` vertex input expects `POSITION`, `TANGENT`, `BINORMAL`, `NORMAL`, `TEXCOORD0` UV, `COLOR0` vertex color, and `TEXCOORD1/TEXCOORD2` blend channels. Runtime replacement must prove this ABI for the selected vanilla row, not only for the source filename.
- `FUN_00B71BF0` proves PPLighting close-land descriptor source families: close terrain uses vanilla `lighting\2x\v\land.v.hlsl` and `lighting\2x\p\land.p.hlsl`, while LandLOD uses separate `landlod` sources. Static shader-group globals are runtime-populated and read as zero in the binary image, so source references and runtime logs are the useful evidence.
- `FUN_00BD4BA0` and `FUN_00B7DAB0` pass the current geometry shader-args block at `geometry+0x68` into shader-interface virtual `+0x78` for both pixel and vertex paths. This closes the runtime apply bridge, but it still does not prove the exact D3D vertex declaration for each selected mesh row.
- `graphics_fnv_pbr_close_terrain_vertex_declaration_contract.txt` did not find a static `D3DVERTEXELEMENT9` declaration candidate matching the NVR terrain ABI. Its D3D9 method-offset scan is broad and noisy; it does not identify the exact close-terrain declaration or FVF path.
- NVR close terrain expects a complete shader ABI: `BaseMap[7]` at `s0..s6`, `NormalMap[7]` at `s7..s13`, `LandSpec` at `c32/c33`, `LandHeight` at `c34/c35`, fog and sun constants, `TEX_COUNT` matching active layers, and NVR-owned terrain controls at `c89/c90`.
- Vanilla PPLighting registers do not prove the NVR close-terrain constant ABI. `c35`/`c39` hits in the closure audit are `PrevWorldViewPT`/`PrevWorldViewT`, and `c32`/`c37` hits inside setup functions are branch/test immediates, not terrain constant bindings. OMV must either upload the NVR terrain constants explicitly or remove those assumptions from the replacement shader.
- The point-light terrain variant additionally needs `PointLightColor`, `PointLightPosition`, and `PointLightCount` constants. VPT provides those constants for landscape rows `503..558`; do not enable point-light terrain without the VPT terrain contract.
- Current OMV terrain replacement shader is not complete against the full NVR contract: it does not implement the proven `LandHeight c34/c35` parallax contract and terrain fade is still separate/unimplemented. Treat broader terrain PBR as blocked until the remaining engine-side constants and pass families are implemented.

Compare these closure outputs with `[PBR_CONTRACT]` runtime logs from `omv/src/effects/pbr.rs` before changing replacement policy.

Remaining vertex declaration gap:

- Static analysis did not close the exact D3D vertex declaration or FVF contract.
- Runtime `[PBR_CONTRACT] Close terrain vertex_input` and `[PBR_CONTRACT] Close terrain vertex_decl` logs now capture the current FVF, declaration handle/elements, and stream sources for candidate close-terrain rows.
- Use those runtime logs as the next source of truth before claiming NVR terrain vertex ABI compatibility.

## Errata

### 1. Shader-Pair Terrain Detection Is Not a Terrain Contract

Symptom:

- Terrain PBR applies to some chunks and not others.
- Roads or nearby patches remain vanilla.
- PBR appears/disappears while walking.
- Interiors get corrupted by terrain PBR.

Cause:

The bad assumption was:

```text
vertex group C land-ish index + pixel group B land-ish index = true close terrain
```

That is false. A LAND shader slot can belong to helper, projected-shadow, point-light, SI, LandO, landlo-fog, or interior-related rows that do not own the close terrain texture-array ABI.

Do not repeat:

- Do not replace close terrain from shader pair alone.
- Do not infer terrain coverage from shader source names.
- Do not treat a selector with terrain-looking fields as proof of current draw ownership.

Correct fix path:

- Prove the exact pass-entry key or owner that means true close landscape draw.
- Prove exclusion of helper, projected-shadow, point-light, SI, LandO, landlo-fog, interior, and non-landscape rows.
- Keep replacement disabled unless this identity is available at draw time.

### 2. Close Terrain PBR Caused a Large Performance Regression

Symptom:

- Around `-40 FPS` average loss on an RX 6800 XT class GPU.
- No meaningful visual change despite the cost.

Cause:

The failed patch left close terrain replacement active in the hottest terrain path and added expensive work before the visual contract was correct:

- selector reads for `+0xA8` and `+0xC4`;
- terrain layer flag reads;
- material array scans;
- diffuse binding to `s0..s6`;
- normal binding to `s7..s13`;
- texture resource resolution before binding;
- heavy terrain shader work on broad terrain draws.

Do not repeat:

- Do not enable broader close terrain PBR by default until the exact contract is proven.
- Do not bind 14 terrain textures per draw as a generic fix.
- Do not repeatedly call the material resolver in terrain hot paths without a proven stable cache key.
- Do not sample/blend all seven layers unconditionally.
- Do not accept a patch that changes FPS but produces no visual improvement.

Correct fix path:

- First prove the draw contract.
- Then build a minimal terrain shader that only samples active layers.
- Cache resolved texture resources by a proven material/pass key.
- Measure before/after FPS in the same exterior and interior views before considering the patch valid.

### 3. Broken Close Terrain Colors

Symptom:

- Purple, rainbow, or wrong-colored terrain patches.
- PBR-looking color appears on a region, then disappears or moves.

Cause:

The close terrain shader did not match the vanilla/NVR terrain ABI. It trusted layer and blend data before proving:

- the current draw is true close landscape terrain;
- the vertex declaration has the expected blend TEXCOORDs;
- the active layer count is valid;
- the pixel shader constants and samplers match NVR/vanilla terrain.

Layer fallback also allowed active layers to sample layer0, which hides missing resources and produces wrong material output.

Do not repeat:

- Do not normalize arbitrary blend channels from unproven draws.
- Do not use layer0 fallback for active layers.
- Do not run PBR when layer, material, vertex, or constant ABI is incomplete.

Correct fix path:

- Match NVR close terrain ABI: blend inputs, `TEX_COUNT`, `LandSpec`, `LandHeight`, terrain data registers, and vanilla fallback behavior.
- Disable replacement for a draw when an active diffuse/normal layer is missing.
- Use fallback only for inactive layers the shader cannot sample.

### 4. Terrain Holes and Chunk-Like Coverage

Symptom:

- Adjacent close terrain surfaces disagree: one patch is PBR, another stays vanilla.
- Holes appear around roads and nearby terrain.
- Entering a bad region can make another region fill or disappear.

Cause:

The engine switches pass variants based on distance, lighting, projected shadows, cell state, and active resources. Partial replacement catches only some of those rows. A stricter but incomplete gate still creates uneven coverage.

Do not repeat:

- Do not treat partial terrain coverage as progress.
- Do not chase the visible chunk with another shader tweak.
- Do not use logs alone to decide the missing surface class.

Correct fix path:

- Trace the full close-terrain pass family from descriptor creation to final apply.
- Prove which variants are base terrain, alpha terrain, light-only, projected-shadow, helper, and fallback.
- Enable only a complete, coherent terrain pass set, or keep terrain PBR off.

### 5. Interior Walls and Floors Were Broken by Terrain Replacement

Symptom:

- Interior walls become too bright.
- Floors become heavily shadowed.
- Player light causes blinking rectangular floor shadows.
- Objects remain mostly correct.

Cause:

Interior room surfaces can flow through land-ish shader/pass families, but they are not close landscape terrain. Replacing those rows with terrain PBR violates both material and lighting contracts.

Do not repeat:

- Do not apply close terrain PBR inside interiors unless a draw is proven to be true landscape terrain.
- Do not assume walls/floors are terrain because the shader family looks land-related.

Correct fix path:

- Default interior close-terrain PBR to off.
- If interior landscape exists, prove it as a separate contract with its own discriminator.
- Keep ordinary interior room geometry on the object/static material path.

### 6. Game Lights and Shadow Rectangles Blinked

Symptom:

- Street-light surfaces blink when player distance changes.
- Lighted areas overbrighten or darken in rectangular patches.
- Player light creates blinking floor rectangles.

Cause:

Projected-shadow, point-light, SI, LandO, and landlo-fog rows were treated as if they owned the same texture-array contract as base landscape. These rows can change with distance and active lights.

For the separately proven VPT point-light landscape rows,
`PointLightColor.a` carries staged scene-light transition state, but both VPT
and NVR `TerrainTemplate.hlsl` consume only `PointLightColor[i].rgb`. Terrain
PBR must therefore ignore alpha for both native and OMV-recovered point
lights. Making alpha affect only the replacement creates a PBR-only visibility
contract that changes whenever terrain-cell light membership changes.

The vanilla package-19 terrain shaders expose a separate normal-blending
contract. `SLS2092`, `SLS2100`, and `SLS2140` subtract `0.5` from every encoded
normal sample before applying that layer's blend weight, then normalize the
sum. OMV previously blended encoded RGB first and decoded the final value once.
Those equations agree only when the active weights sum to exactly one. With a
partial terrain weight, even a flat upward normal can decode as a downward
normal, making an overhead local light contribute zero. This is especially
visible at night as black dirt beside correctly lit asphalt. OMV now implements
the vanilla center-before-weight equation directly.

The property-local general iterator is not sufficient for every admitted
terrain draw. Static analysis proves that `ShadowSceneNode+0xB4` is the
manager-wide `ShadowSceneLight` list, with linked-list next at `+0x00`, value at
`+0x08`, and native `NiLight*` identity at scene-light `+0xF8`. Active state at
`+0x110` rejects `0x00FF`. Scene-light `+0xEC` instead owns mutable
shadow-casting state: the setter at `0x00B9DCB0` accepts both zero and one, and
the non-shadow iterator merely excludes the value one. The first portable-light
correction incorrectly required `+0xEC == 1`; removing that gate was correct,
but runtime observation proved it was not the cause of the zero-response bug.

The list is safe to inspect only while the engine owns the synchronous world
light/shadow transaction at `0x00871290`. OMV examines at most 512 manager nodes
there, rejects unusable records before the mailbox limit, and copies the 64
eligible candidates with the smallest camera-normalized squared distance into
a fixed scalar epoch. It publishes only native identity, class flags, relative
position, radius, diffuse RGB, dimmer, LOD dimmer, and fade, tagged with the
current render epoch and D3D device. The terrain draw consumes the epoch through
`try_lock` only when both tags match; no manager node, `ShadowSceneLight*`, or
`NiLight*` is dereferenced after publication. A busy, stale, reset, or
foreign-device epoch fails closed to no manager supplement.

#### Camera-dependent random dark terrain squares

A 2026-07-23 recurrence established that the residual dark squares were not
owned by fixed terrain data or a particular exterior object: revisiting the
same location could clear it while another terrain chunk became dark. OMV first
corrected two real manager-recovery omissions: recovery had been restricted to
an entirely empty native/property-local result, and terrain capture filtered
only after a raw 64-node truncation. The resulting build consulted a ranked,
bounded manager epoch whenever capacity remained.

Runtime then rejected that explanation. With the corrected build deployed, the
artifact's behavior was unchanged. The user further observed that an affected
rectangle can blink as the camera moves. Preserve the manager corrections, but
do not cite them as the cause or closure of this defect.

The installed binary that owns terrain light staging is:

- `VanillaPlusTerrain.dll`, SHA-256
  `a241bf8e0bdde3ad5cd4d3926b83cbee2fae8d3900e8c7822ab05957fa71247d`;
- PE image base `0x10000000`, NVSE plugin version `101`;
- `NVSEPlugin_Load` calls the initialization routine at DLL `+0x21B0`; that
  routine selects the game call at `0x00B7DBAC` from DLL `+0x245D` and installs
  the wrapper at DLL `+0x1EE0`;
- the wrapper routes landscape rows `503..558` to DLL `+0x19F0`.

Radare2 inspection of that installed DLL proves its point-light branch. DLL
`+0x1C78` reads `BSLightingShaderProperty+0x6C`; after multiplying
the ordinary dimmer and LOD dimmer, `+0x1C90..+0x1C98` replaces the point-light
dimmer with zero when the property value is below one. DLL
`+0x1CB6..+0x1CED` still copies `ShadowSceneLight+0xD4` into color alpha, stores
the resulting black RGB entry, and increments the native point-light index.
DLL `+0x1E45..+0x1E57` publishes that index as `PointlightCount`. The embedded
PDB path and the matching read-only VPT source identify this routine as
`ShadowLightShader::UpdateLightsAlt`.

The researched Fallout executable is the 32-bit PE
`fnv_reverse/FalloutNV.exe`, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
Its original point-light staging at `0x00B70C89..0x00B70CAD` substitutes the
engine globals `0x011F4998/0x011F499C/0x011F49A0` for the same property
condition. Radare2 reads twelve zero bytes at that address, and all 46 cross
references are reads. The globals are the engine's constant black color, so
Fallout and VPT agree. The attempted `c39` rewrite copied zero over zero and
could not change a pixel.

The deployed session that reproduced the artifact contains no successful
native-color-repair log. It does contain an admitted zero-native-point
close-terrain row (`vertex=C[100]`, `pixel=B[116]`, four textures), so the
artifact existed while the rejected point-color branch was absent. This is
direct runtime rejection of that diagnosis.

The shared close-terrain pixel source exposes the actual camera transition.
Both `PbrDirect` and `PbrSun` formed their half-vector with
`SafeNormalize(view_dir + light_dir, normal)`. That helper returns the surface
normal at squared length `<= 1e-6`, then an almost tangent unit vector
immediately above the cutoff. For an ordinary dielectric flat surface with the
view nearly opposite the light, the old negative control changes Fresnel from
approximately `0.04` to approximately `1.0` across a camera delta of `0.0002`.
Direct diffuse response therefore changes by more than `0.9`. The source and
math prove this discontinuity. Identifying synchronized crossings on a
distant, nearly flat landscape draw as the reported draw-shaped dark rectangle
was a reasoned inference that runtime subsequently rejected.

The correction is shader-local and shared by every admitted texture/light and
canopy companion. `StableHalfway` multiplies the sum by
`rsqrt(max(length_squared, 1e-8))`; it is zero at exact opposition and
continuous through the former cutoff. It changes no draw identity, constants,
samplers, light membership, texture blending, fog, or pass ownership. The
production regression proves the old branch's greater-than-`0.9` brightness
step and bounds the corrected response change below `0.001` for the same
camera motion.

Runtime rejected that discontinuity as the reported random-square root cause.
The corrected build still reproduced the same artifact. The next observation
was cell-aligned onset only after travel, while disabling PBR removed it.

The same session's shader lifecycle log closes the delayed-state contract:

- at `11:47:06`, OMV queued 162 shaders, including 57 close-terrain resources;
- at `11:47:59.793`, a four-texture row remained native because `SLS2116` was
  warming;
- at `11:48:00.381`, OMV activated the two-texture zero-light `SLS2100` row,
  when only the common vertex shader and three of 56 pixel rows existed;
- compilation continued through `11:55:19`, and the session ended with only 42
  of 57 close-terrain resources created. The remaining 12-light canopy row and
  all 24-light rows were still unavailable.

This is direct proof that the old readiness gate mixed VPT and OMV shading
within the close-terrain family. The VPT row is selected from texture count and
point-light bucket, both of which vary between terrain draws; the light bucket
can change with camera movement. The visible association with cell-sized
squares follows from those per-tile row choices and is the remaining runtime
acceptance point, not an inferred corruption of persistent cell data.

OMV now publishes separate atomic family-ready states from the compiler and
the current D3D resource owner. `close_terrain_contract_available` requires the
engine contract, all 57 bytecode entries, all 57 current-device shader
resources, and no family failure. No selected row can bypass that gate.
Compilation and D3D creation remain asynchronous; a cold-cache session renders
all close terrain through VPT until the family completes, and a warm cache
normally reaches the same gate quickly. Device loss/reset clears readiness and
again fails closed to the complete native family.

A subsequent 2026-07-21 runtime rejection exposed another independent staging
defect. `omv-latest.log` proved that the replacement was active on the exact
two-texture, zero-native-point row (`vertex=C[100]`, `pixel=B[100]`) while the
scene-wide capture later reported one usable local light. The existing test
named `zero_native_light_night_terrain_still_receives_local_pbr_diffuse` did
not exercise that handoff: it tested only the terrain normal equation and
source strings, without producing a manager light, writing `c91..c93`, or
applying color alpha as the shader does.

Static code and executable evidence close that gap. `FUN_00B9E970` can write
zero to `ShadowSceneLight+0xD4`; this value owns native light/shadow transition
state, not whether an omitted manager light physically exists. VPT's
`TerrainTemplate.hlsl` consumes `PointLightColor[i].rgb` and never consumes
`.a`. OMV instead copied `+0xD4` into every supplemental color and its unified
loop multiplied RGB by that alpha. A shadow-classified Pip-Boy light omitted by
the non-shadow landscape builder could therefore be recovered correctly and
then be turned back into black by OMV itself.

Supplemental terrain constants now carry neutral `1.0` in color alpha. The
regression test starts with a zero-native row and a copied manager Pip-Boy-like
point light whose staged fade is zero, runs the production merge and constant
serializer, then evaluates the old alpha gate. It failed before the fix with
alpha and luminance both zero and passes only when the uploaded supplemental
light remains positive.

Runtime acceptance on 2026-07-21 confirmed the closure: after deploying the
corrected release DLL, the user reported that the Pip-Boy light now illuminates
the previously dark close terrain. Treat explicit supplemental visibility as a
locked compatibility invariant. Do not restore `ShadowSceneLight+0xD4` as the
alpha of a light recovered from the native zero-point row.

A later random-square report exposed the other half of the same contract.
OMV's unified loop still multiplied every native `c39` entry by its alpha,
while a recovered entry arrived with alpha one. The same Pip-Boy light could
therefore illuminate a terrain draw when absent from the native pass and
become black when the native pass admitted it. Native property light lists are
sorted and invalidated as the player/camera travels, so the mismatch followed
cell-aligned draw membership and could blink when membership changed.
Disabling PBR returned to VPT, which always used RGB and therefore removed the
mismatch.

The final correction consumes `light_color.rgb` for the combined native and
supplemental terrain loop. The regression uses the VPT source as the reference,
rejects any `PointLightColor.a` use, and proves the old zero-alpha/native versus
one-alpha/supplemental negative control. Native constants remain read-only;
only OMV's interpretation now matches VPT.

Native position staging also calls
`0x00C4C2D0(geometry+0x68, *(geometry+0xBC), output)` at
`0x00B7DB43..0x00B7DB48`. The second argument selects a meaningful non-null
branch beginning at `0x00C4C4A8`; passing null, as the prior OMV code did,
builds a different transform and can move the light out of the terrain's local
space. OMV now passes the exact `geometry+0xBC` context pointer.

#### Exterior canopy companions and dark night squares

A runtime report on 2026-07-22 disproved the first canopy closure. With the
deployed all-row build and the Pip-Boy light on at night, close terrain still
showed dark rectangular regions associated with exterior geometry. The regions
could appear or disappear as the camera rotated or approached them. The
deployed DLL matched the current release artifact, all 57 close-terrain shader
resources were created, and the log contained no close-terrain missing-sampler
or fallback error. The user's profile had `bDoCanopyShadowPass=1`,
`TTW Canopy Shadows Restoration.esm`, and `canopyshadowpatch.esp` enabled.

The camera dependence rejects fixed terrain texture or normal data as the
primary cause. VPT's `NiLight::IsInMultiBound` builds the tested sphere directly
from `m_kWorld.m_Translate` and radius; OMV uses the same raw `NiLight+0x8C`
center and `+0xE0` radius. The geometry AABB test is therefore not an OMV/VPT
divergence, and rotating the camera does not independently change it.
The odd landscape row, however, is selected for exterior canopy/object-shadow
state and consumes camera-relative projected resources. This evidence changes
the closure from "preserve native canopy sampling" to "keep odd-row PBR
coverage but neutralize the unproven projected-shadow inputs."

The executable researched for this closure is the 32-bit PE at
`fnv_reverse/FalloutNV.exe`, SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
Radare2 analysis of `0x00BDF3E0` confirms that the native landscape builder
adds one to the selected row when its canopy-shadow argument is set. VPT's
source preserves the same `+1` rule in both its zero-point and point-light
branches. Consequently, each texture/light row has an odd canopy companion:
`504/506/.../558` beside the non-canopy `503/505/.../557` row.

OMV previously registered and replaced only the 28 even SLS pixels
`SLS2092/SLS2094/.../SLS2146`. It recognized the 28 odd companions but
deliberately returned no replacement, leaving them on native shaders. That
made neighboring terrain use different material and light paths. In
particular, an odd zero-point row had no access to OMV's recovered Pip-Boy
light at `c91..c139`, so a night scene could alternate between positive PBR
local-light response and zero response at terrain/canopy boundaries.

The installed shader archives prove only the native pixel side. All 448 odd
companion shaders across the 16 archived packages declare `s14` and `s15`.
Package 19 `SLS2093.pso` samples shadow color from `s14` with `TEXCOORD6.xy`
and strength from `s15` with `TEXCOORD6.zw`. VPT's `TerrainTemplate.hlsl`
replacement vertex shader instead writes clip position to `TEXCOORD6` for its
per-pixel fog path and VPT provides no odd companion pixel source. NVR avoids
this unresolved composition entirely by forcing
`bDoCanopyShadowPass:Display` to zero. Therefore native pixel disassembly was
insufficient evidence that OMV could safely compose those resources with the
VPT vertex replacement. Runtime behavior rejected that inference.

OMV now registers the full odd family `SLS2093..SLS2147`, specialized for
one through seven material layers and native point capacities `0/6/12/24`.
The draw classifier preserves the exact pass-to-pixel identity and marks the
odd rows as native canopy companions for diagnostics. Each odd shader is now a
logical alias of its even PBR companion: it uses the same diffuse/normal
samplers, native and supplemental point-light ABI, and compiled bytecode. Its
bind gate does not require the native projected-shadow meaning of `s14/s15`.
At this stage the HLSL declared neither. The later NVIDIA selector correction
uses s14 only for OMV's draw-scoped supplemental-light texture and restores the
engine binding afterward; it still never samples the native canopy projection.
This leaves the user's global canopy-shadow setting and non-OMV render paths
untouched while preventing camera-projected exterior masks from entering close
terrain PBR.

The production regression has two parts. Native package-19 disassembly is the
negative control and proves that the rejected path reads `s14/s15`. Then all 28
production odd templates are compiled and their bytecode must equal the paired
even template exactly. Separate mapping tests prove all 56 rows and sampler
masks: a one-layer base or companion requires `0x0081`; a seven-layer companion
requires `0x3FFF`, never `0xC000`. Representative bytecode tests require the
same exact texture counts and ceilings for each pair. The 28 companion resource
slots remain cached because the engine uses distinct SLS identities, but they
add no texture fetch or point-loop work over the base family. The draw path adds
one one-time activation log and no per-draw allocation, lock, file I/O, state
readback, or diagnostic work.

Static validation proves row coverage, resource exclusion, production-bytecode
identity, compilation, and bounded work; it does not prove final runtime
pixels. Ordinary acceptance must check the original exterior at night with
Pip-Boy off/on while rotating and approaching the affected geometry, plus a
daylight check. Native canopy appearance under OMV PBR is intentionally not
claimed; restoring it requires a separately proven VPT-compatible projection
contract and a runtime image regression.

Static validation on 2026-07-22:

- the new focused sampler/source tests failed against the first canopy closure
  because it required `s14/s15` and declared both projected resources;
- focused canopy classification, sampler, and production-bytecode tests passed;
- every registered PBR production variant compiled as shader model 3;
- representative base/canopy, one/seven-layer, zero/24-light bytecode budgets
  passed with exact texture counts;
- `cargo test --target i686-pc-windows-gnu -p omv`: 243 passed;
- `cargo build --release --target i686-pc-windows-gnu -p omv`: passed.

The final light/shadow continuity closure separates two native systems that must not be conflated. `FUN_00B70390` stable-sorts each PPLighting property's light list by the normalized camera-relative sphere-separation metric from `FUN_00B9DBE0`; equal metrics keep the existing order, while a real crossing reorders the list and invalidates cached pass state. This general light-list truncation has no outgoing-light cross-fade. In contrast, shadow candidates use target direction `+0xD8` and elapsed transition time `+0xDC`: `FUN_00B9BB10` preserves the current fade when direction reverses, and `FUN_00B9E970` advances and applies that fade before dirtying attached PPLighting properties at membership boundaries. `FUN_00B717A0` removes a rejected candidate from an eligible property's light list and marks that property dirty.

This evidence does not justify adding hysteresis to the native light comparator
or a second shadow fade. Either change would alter vanilla selection. Native
terrain staging may continue carrying its transition alpha, but the
VPT-compatible terrain pixel path must not consume it for either native or
recovered lights.

Do not repeat:

- Do not replace projected-shadow, point-light, SI, LandO, or landlo-fog rows until independently proven.
- Do not bind terrain samplers onto light-resource rows.
- Do not leave an admitted VPT canopy companion on the native material/light
  path. Pair it with the corresponding PBR variant, but do not sample native
  `s14/s15` until both sides of the VPT-compatible projection ABI and runtime
  pixels are proven.
- Do not reinterpret staged point-light alpha as terrain visibility. VPT and
  NVR consume point-light RGB only; native and recovered membership must have
  identical shader semantics.
- Do not decode one final encoded terrain-normal blend unless the engine
  contract proves the layer weights sum to one. Center every sample before its
  weight, as the vanilla bytecode does.
- Do not add comparator hysteresis or an independent shadow fade to hide an unidentified PBR-only transition.
- Do not special-case the Pip-Boy form or a VPT version. Recover missing lights
  through proven engine classification and native identity.
- Do not treat `0x011F4998..0x011F49A0` as a usable point-light override. It is
  the engine's immutable black color; VPT already matches that native branch.
- Do not use a surface-normal fallback for a BRDF half-vector. Camera/light
  opposition must use branchless zero-safe normalization so Fresnel remains
  continuous.
- Do not call `0x00C4C2D0` with a guessed null context. Pass
  `geometry+0x68` and the pointer stored at `geometry+0xBC`.
- Do not walk `ShadowSceneNode+0xB4` from a terrain draw. Copy bounded scalar
  values at the proven `0x00871290` transaction and reject stale epochs.

Correct fix path:

- Prove each light/shadow row independently: resources, constants, samplers, fallback, and pass ownership.
- Keep these rows vanilla until proven.
- If PBR needs light integration, derive it from the proven NVR shader contract, not from shader name similarity.
- For proven VPT point-light landscape rows, consume staged RGB exactly as VPT
  does. Preserve native constants but ignore their alpha in the terrain pixel
  path; keep the supplemental fourth component neutral.
- For missing portable close-terrain illumination in OMV PBR, enumerate the
  proven general active list only at OMV's admitted replacement draw,
  explicitly accept point/non-ambient candidates, preserve `IsLit()` plus
  multibound filters, and deduplicate against the current pass by `NiLight*`.
- Keep the sun separate and preserve native sorted order under a combined
  24-point-light cap. Do not change `+0xEC`, mutate the render pass, or rebuild
  native light positions/count. Stage the missing-entry count in OMV-owned
  `c91` and the fixed records in OMV's draw-scoped 32x2 RGBA32F texture.
- Keep manager recovery allocation-free and bounded. Consult it whenever the
  row remains below the combined 24-point-light cap, accept every eligible
  copied manager entry regardless of mutable shadow-casting state, rank before
  the 64-entry mailbox limit, and reuse every normal candidate filter.
- Preserve the native property-scalar and matrix-call ABI with tests tied to
  the static evidence, not merely self-consistent math fixtures.
- Keep the close-terrain sun and point half-vector calculation branchless and
  sweep the view/light opposition boundary in the CPU reference test.
- Compile every registered close-terrain variant and retain tight bytecode,
  instruction-count, and exact texture-sample budgets for representative
  one-layer/seven-layer, base/canopy, and zero-light/24-light extremes.

### 7. Object Distance PBR Blink

Symptom:

- Objects close to the player have PBR.
- The same objects at distance instantly drop to vanilla style.

Cause:

The first object path covered only nearby/runtime-hit object shader variants. Distant object or LOD variants used different shader families and were not replaced. Current OMV contracts now cover the proven base, LOD, ordinary specular, and ADTS10 high-light object pairs, so this is historical context rather than the current widespread failure.

Vanilla object shaders do multiply accumulated specular lighting by the native
fade carried by `LightData[0].w`. The complete archive in
`analysis/shaders_disasm/` proves this across all 16 installed quality packages
for ordinary and ADTS10 combined-specular rows. The exact bounding order is
family-specific: ordinary rows bound their gloss result before the fade, while
high-quality package 019 `SLS2034.pso` accumulates the colored high-light gloss
terms without saturating each light and multiplies the summed specular by the
fade. Normal-map alpha remains amplitude and `glossPower` remains lobe width in
both contracts.

Ghidra closes the complete native contract. `BSShaderPPLightingProperty::GetSpecularFade` returns `1` before the configured start distance, `0` at or beyond the end distance, and a linear `1 - (distance - start) / (end - start)` weight between them. `FUN_00B70820` writes that value into staged `LightData[0].w`; `FUN_00B78A90` copies it to renderer vertex constant `c25.w`; the ordinary and ADTS10 object vertex paths pass it to the pixel shader.

The separate native EnvMap pass is also closed. Rows `0x248..0x24B` select base, skin, window, and eye pairs `VS50/PS57`, `VS51/PS57`, `VS50/PS58`, and `VS52/PS59`. Base, skin, and window bind normal `s0`, cube `s1`, and optional mask `s3`; eye uses the static eye cube at `s1`. Pixel `c1.w` carries `GetEnvMapFade`, while `c27.z` is property EnvMap scale and `c27.w` selects dedicated-mask red instead of normal alpha. The installed shader-package disassemblies prove this is an additive author-authored reflection pass, not an ordinary object-lighting row.

`FUN_00BB4740` invalidates the property pass list when distance crosses an EnvMap fade endpoint. It does not swap EnvMap textures with distance. Native shaders multiply reflection by the continuous `c1.w` fade before the pass disappears at zero, so a visible step is a runtime-state mismatch until live constants and bindings prove otherwise.

NVR deliberately does something different for object PBR. Its object helper calls pass metallicness `0`, its combined BRDF is accumulated as one result, it does not apply the vanilla fade to ordinary PBR specular, and its ADTS10 path leaves the attenuation as a TODO. NVR also leaves its screen-derivative `SpecularAA` call commented out.

OMV mixed these contracts. It enabled the commented-out `SpecularAA`, split the NVR BRDF, and applied the vanilla fade only to the new GGX lobe. The first curve, `smoothstep(0.0, 0.1, nativeTransition)`, made the lobe appear over a very short distance. Replacing that with the full linear fade made more objects unstable because it exposed the screen-space-dependent GGX term across the entire native interval. The installed metallicness is `0.0`, so metallicness switching is not the cause of the captured run.

The lighting-transition ownership audit closes the remaining row-handoff contract. `FUN_00BB4740` invalidates and rebuilds the property pass list when its camera-relative distance reaches the specular-fade end. Source-equivalent NVR leaves its GGX lobe fully active until that row change, so restoring NVR alone removes the experimental instability but does not make the native specular-to-non-specular handoff continuous. `FUN_00B70820` also proves that staged light RGB already contains the engine light dimmer and property scale; object lighting must not reinterpret light alpha as a missing generic RGB fade.

The ADTS10 high-light path had a separate source-level count mismatch inherited from NVR. Native pixel bytecode retains the previous lighting sum when `lightCount <= threshold`; the replacement source used that correct inclusive comparison only for the second light and strict comparisons for lights three through six. At an exact integer count, the pixel shader therefore evaluated one more light than the vertex shader exposed. The unavailable interpolator was zero, and the PBR helper normalized that zero direction before multiplying the contribution by its mask. Camera-driven light-list rebuilds could consequently turn an ordinary count transition into undefined lighting for only the objects using the high-light rows.

The material-faithful follow-up exposed another camera-dependent discontinuity
shared by every object-light family. The zero-length guard for
`eyeDir + lightDir` used the surface normal as its fallback half-vector. When
view and light become opposed, the physical limit is `LdotH -> 0`, but that
fallback changes it to `LdotN` for the exact guarded interval. A light aligned
with the normal therefore changes dielectric Fresnel from approximately `1` to
`0.04` at the boundary, which can restore roughly 96 percent of direct diffuse
lighting in one step and can also create a false specular half-vector. Replacing
the normal with a hard zero removed that exact spike but left a second step at
the epsilon cutoff: the result still jumped from zero to a unit half-vector.
OMV now uses branchless soft normalization. It is zero at exact opposition and
converges continuously to the normalized half-vector, preserving the Fresnel
limit and suppressing the undefined specular lobe across base, specular,
high-light, only-light, diffuse-point, and only-specular object rows.

The vanilla package-19 disassembly exposed a separate ABI omission in the
ported special object rows. `SLS2037..2044` sample the engine attenuation lookup
texture at `s4`, while `SLS2045/2046` sample it at `s3`. Their paired vertex
rows generate two lookup coordinates per point light in `TEXCOORD4..6`. The
NVR-derived replacement omitted those interpolators and samplers and used an
analytic radial approximation instead. OMV now reproduces the native lookup
coordinates and `saturate(1 - sample(xy) - sample(zw))` equation, and rejects a
replacement draw if that native attenuation texture is absent. This preserves
the engine-authored light falloff and remains compatible with future upstream
changes because OMV consumes the current draw's native resource rather than
identifying a dependency version.

The analytic attenuation retained by ordinary and ADTS10 rows also divided the
light vector by radius. An inactive or stale zero-radius slot could therefore
create a NaN before its contribution was masked. OMV uses the equivalent finite
form `1 - dot(L,L) / max(radius^2, epsilon)`. ADTS10 pixel rows now place uniform
branches around inactive light slots, matching the native inclusive light-count
contract and avoiding both undefined arithmetic and unnecessary BRDF work.

See `docs/graphics_fnv_pbr_object_temporal_instability_audit.md` for the complete source, bytecode, formula, and fix audit.

An object can also jump in brightness with PBR active throughout the approach.
The native base/LOD, specular and only-light vertex rows normalize sunlight
in tangent space before interpolation (`SLS2000/2001`, `SLS2012` and `SLS2028` write
`TEXCOORD1`, `SLS2022/2025` write `TEXCOORD2`). The corresponding pixel rows
dot the interpolated vector against the normal map. The same contract appears
in all 16 archived shader packages for these rows. Sunlight directions can
partly cancel across a triangle. Renormalizing that short vector in the pixel
shader amplified the incident light on coarse surfaces when the camera moved
through the interpolation region. OMV now preserves the interpolated vector
for sunlight incidence in the base, LOD, ordinary specular, high-light and
only-light rows. The PBR half-vector and Fresnel still use a unit light
direction. Point-light attenuation and the native specular fade retain their
existing inputs. Standalone specular rows such as `SLS2047.pso` normalize
`TEXCOORD1` in the pixel shader and retain that convention. This adds vertex
ALU for directional incidence without new interpolators, texture reads, or
passes.

`BSShaderPPLightingProperty::GetRenderPasses` (`0x00B67BE0`) separately uses
camera distance to the geometry bound to invalidate cached passes at fade
thresholds. Pass rebuilding can call `SortShadowSceneLights` (`0x00B70390`),
which ranks lights via `GetLuminanceToBound` (`0x00B9DBE0`). See the
[supported executable disassembly](../analysis/radare2/output/fnv_pbr_object_light_selection.txt).
The shader correction leaves these decisions with the engine. The offline
regression compares the native VS0/PS2 draw with the shipped LOD, ordinary
specular, and high-light replacements across subpixel positions at zero
specular fade. Confirm the lighting on the affected object in-game while
walking toward and away from it across the original transition.

Do not repeat:

- Do not call object PBR complete after one visible nearby family works.
- Do not rely on one test distance.
- Do not assume a scalar with proven vanilla meaning can be applied unchanged to a materially different BRDF.
- Do not enable NVR's commented-out derivative roughness experiment as normal behavior.
- Do not use global object metallicness when no per-material metalness mask exists; NVR object calls pass zero.
- Do not tune another transition curve before restoring the source-proven material model.
- Do not reinterpret `c25.w` globally. Alternate PPLighting paths can store point-light radius data there; the specular fade contract applies only to the proven combined-specular object pairs.
- Do not use strict `N > lightsUsed` exclusion tests in the high-light pixel path. Native excludes the next slot when `lightsUsed <= N`, matching the vertex shader's `N < lightsThreshold` activation rule.
- Do not rely on multiplying an invalid light calculation by zero. Inactive light directions must remain finite before PBR evaluation.
- Do not use the surface normal as the fallback for an undefined BRDF half-vector. It is finite but discontinuous when view and light become opposed.
- Do not replace the normal fallback with a hard epsilon branch. That moves the half-vector step to the cutoff instead of removing it.
- Do not replace the native only-light/diffuse-point attenuation lookup with an analytic radius approximation.
- Do not evaluate inactive ADTS10 light slots and multiply the result by zero afterward.
- Do not feed EnvMap rows through the ordinary object PBR template; their sampler, vertex, constant, and additive-output ABIs are different.
- Do not invent roughness LOD or Fresnel for the native cube. No prefiltered mip-chain, BRDF lookup, or material roughness contract has been proven for this pass.

Correct fix path:

- Map runtime-visible object shader families across near, mid, far, lit, shadowed, and LOD states.
- Add replacement only for proven object/static ABI-compatible variants.
- Restore source-equivalent NVR object behavior first: dielectric metallicness zero, unified PBR accumulation, no derivative `SpecularAA`, and no added vanilla fade.
- Restore neutral NVR object profile defaults rather than amplifying the lobe with lower roughness and higher light scale.
- If source-equivalent NVR remains too shiny, design a separate material-faithful mode that preserves normal alpha as specular amplitude and maps engine `glossPower` to GGX roughness. Prove its fade contract separately.
- Keep object, terrain, and LandLOD shader contracts separate.
- Keep the proven EnvMap rows native while comparing live `c1.w`, `c27`, and `s0/s1/s3` against the static contract at the reported distance transition.

Current material-faithful implementation (2026-07-16):

Preset `1.5.0` restores object roughness, direct-light and ambient scales to
one. The earlier preset's roughness `0.7516814` multiplied the material's
gloss exponent by approximately `1.77`, while direct scale `1.315789` and
ambient `0.8654971` increased highlight contrast. Neutral scales preserve
authored gloss and normal alpha; they do not replace the bounded material
model. Terrain metalness is zero, with ambient and albedo-saturation scales
one. Existing terrain roughness/direct-light values and LandLOD detail remain.
This changes preset/default policy only, without altering native shader rows,
coverage, hooks or material assets.

Default 1.6.0 retains those material scales. The owner identifies the weapon
in `vis_upd*.png` as the Chinese assault rifle. The installed TTW archive's
`textures/weapons/2handautomatic/1stpersonassaultrifle01.dds` and `02.dds`
contain the pale chipped paint and dark panels seen in that review; both
diffuse textures have opaque alpha. The native `assaultrifle.nif` family
references the corresponding diffuse, normal/specular-alpha, and environment
textures separately. Active loose weapon-texture mods do not replace those
two base diffuse paths; the installed 2K TTW upscale is disabled in the profile.
Read-only archive inspection follows the
[NifSkope v104 reader](https://raw.githubusercontent.com/niftools/nifskope/develop/lib/fsengine/bsa.cpp).

This proves authored paint contrast, not the exact fraction of the screenshot
brightness contributed by diffuse, specular or environment lighting. There
is no demonstrated material-contract violation warranting a global roughness,
specular-amplitude or reflection rewrite. Positive final-grade contrast is
corrected at its own proven clipping boundary, and weapon silhouette AA is
corrected at its own coverage boundary. Those changes preserve the native
material inputs and do not redistribute or edit another mod's texture assets.

- Normal-map alpha remains specular amplitude.
- Engine `glossPower` remains lobe width; the object roughness scale adjusts that exponent rather than replacing it with normal alpha.
- Direct object specular uses a normalized, dielectric Blinn distribution with Schlick Fresnel and a bounded per-light result. This preserves the engine material controls without exposing the previous unbounded GGX peak.
- Only combined-specular object rows consume the proven native fade. Diffuse and ambient are not attenuated by it.
- Combined and non-specular rows use the same direct diffuse equation at the
  PPLighting specular endpoint.
- Normal/view normalization and albedo preparation are performed once per pixel, not once per light.
- Every registered object shader is compiled and guarded by family-specific
  bytecode and instruction-count budgets; pixel rows also have a texture-sample
  ceiling. The family limits allow up to 530 instructions for skinned vertex
  rows, 340 for high-light pixel rows and nine texture samples per pixel.
- Inactive ADTS10 lights are skipped with uniform branches, so their attenuation
  and BRDF are not evaluated.
- Normal runtime mode performs no PBR diagnostic counter updates, draw-trace
  hashing, state readback, or periodic contract logging. Detailed telemetry is
  opt-in. Live draw-boundary shader pointers use the proven fixed layouts
  directly; validated pointer readers remain in capture/adoption/setup paths.
- The opposed view/light boundary is numerically swept by a source-linked
  regression. A full bounded-BRDF sweep covers zero/opposed directions, native
  gloss exponents, attenuation, strength, and fade monotonicity. Registry,
  native attenuation ABI, sampler masks, finite attenuation, light-count gates,
  shader compilation, and GPU budgets are all exhaustive static gates.

Megaton wearable neon (2026-08-19):

- The earlier `ONLY_LIGHT` and `DIFFUSE` corrections were insufficient. The
  installed result first made the artifact rarer, then still reproduced it
  reliably through a fence. Their GPU checks protect real helper-row contracts,
  but they did not cover the statically independent high-light material family
  and therefore did not accept this bug.
- The replacement regression renders the high-light object row for a wearable
  plane behind a depth-writing diagonal fence, sweeps six surface/view angles
  through 80 degrees at four camera distances and four native specular-fade
  values, and applies the shipped bloom extractor. The reference pixel shader
  is the exact instruction stream from installed high-quality package 019
  `SLS2034.pso`, with only its non-semantic CTAB comment removed. The oracle
  compares visible HDR energy and bloom only on fence-occluded pixels. This is
  a real D3D9 shader-path regression, but it is not the supplied Megaton scene
  and cannot accept the runtime defect.
- The `LIGHTS >= 4` specular family accumulated several PBR-scaled direct-light
  lobes into one HDR material pass without the native direct-light envelope.
  Grazing skinned wearables could therefore cross the bloom threshold even
  though the corresponding native material remained bounded.
- Package 019 `SLS2025.vso` and `SLS2026.vso` also prove that the native
  combined-specular ABI normalizes each vertex halfway vector into
  `TEXCOORD5..7`; `SLS2034.pso` normalizes those interpolated values again per
  pixel for its gloss ceiling. The earlier replacement rebuilt the ceiling
  halfway from separately interpolated view and light vectors. Those equations
  disagree under perspective, making the ceiling camera-angle and distance
  dependent even when the PBR lobe itself remains finite.
- The high-light path now accumulates the native diffuse/specular envelope for
  the same active sun and point lights using the paired native halfway
  interpolants. It preserves the package-019 order by applying `LightData[0].w`
  after the colored specular sum without per-light saturation, then bounds only
  the summed direct PBR result by that envelope before ambient lighting. Its
  PBR response still uses the independently reconstructed per-pixel view
  vector. Non-specular and lower-light families keep their established
  equations. Cache contract revision 10 invalidates earlier object bytecode.
- The high-light fence/camera GPU test now passes. Release acceptance still
  requires the same-save Megaton sweep on the shirt, boys' hat, and Pip-Boy with
  PBR and bloom enabled; this candidate has not received that runtime result.

#### Object diffuse stability during camera motion

The owner reported residual flicker on distant Mojave rocks and wall edges
when turning or changing distance. The exact draws are unknown. The
decompiled `BSShaderPPLightingProperty::GetRenderPasses` in
`.research/fnv_decomp/src/bsshader/bsshaderpplightingproperty.cpp` measures
distance from the camera to the geometry bound and can invalidate the pass
key at fade thresholds. The [supported executable disassembly](../analysis/radare2/output/fnv_pbr_object_light_selection.txt)
shows the threshold checks. A shader can also change color with no pass
rebuild at all.

Native [base](../analysis/shaders_disasm/shaderpackage019/SLS2000.pso.dis),
[LOD](../analysis/shaders_disasm/shaderpackage019/SLS2002.pso.dis),
[two-light](../analysis/shaders_disasm/shaderpackage019/SLS2011.pso.dis)
and [high-light](../analysis/shaders_disasm/shaderpackage019/SLS2034.pso.dis)
rows use the light and mapped normal for diffuse incidence. OMV multiplied
this term by one minus the halfway-vector Fresnel response even at zero
gloss fade. Approaching opposition could erase nearly all direct diffuse
light. Object LOD, hair and additive diffuse already avoided this loss.

Keep the diffuse response independent of the eye in ordinary and ADTS10
materials. Preserve the interpolated sunlight length and normalize point
directions after projection. Use the shared dielectric Fresnel term only
for bounded highlights. The change can brighten backlit materials up to
the existing native limit. Ordinary gloss remains independently bounded.
ADTS10 still limits the entire direct sum using the native halfway vectors.
Ambient light, emission, fog, alpha, sampler state and pass admission stay
unchanged. Diffuse pixel variants skip view projection and halfway math.
They use the existing draws, interpolators and texture reads.

The [camera regressions](../omv/src/effects/pbr/shader_registry/shader_compile_tests/object_shader_behavior/camera_motion.rs)
compare neutral, zero-fade sunlight against executable package 019 VS0/PS2
on flat and varying frames across subpixel offsets. They also isolate a
grazing point light and check zero directions and opposition. For runtime
acceptance, rotate slowly past the same exterior wall edges and rocks,
then approach and retreat across the house wall transition in fixed
lighting. Check diffuse stability, gradual highlight fade and preserved
surface detail. Repeat with PBR off to distinguish changes shared by both
paths. Compare frame times on the same route. Terrain, mesh changes,
reflections, moving shadows and final edge coverage need in-game evidence.

#### ADTS10 diffuse continuity at the specular endpoint

The combined high-light path limits the sum of direct lighting to the native
material envelope. At zero specular fade this still limits diffuse energy.
The diffuse-only ADTS10 rows previously dropped that limit, which produced a
step with boosted object light even when the light list did not change.

Both high-light paths now use the native diffuse envelope. Diffuse-only rows
accumulate unscaled incident RGB. Apply the material color and light gain
once after the active lights, then bound each
channel by incident RGB times vertex-modulated base color. Ambient and fog
remain outside the bound. The specular rows keep the independent native
halfway vectors and the existing bloom protection. A boosted gain can reach
the ceiling sooner on diffuse-only rows.

The D3D9 handoff check compares the production SLS2025/2034 and SLS2022/2031
pairs, plus SLS2026/2035 and SLS2023/2032 for point-only OPT. It holds light
membership fixed while varying count, gain and subpixel position. In OPT,
the specular vertex row takes its halfway-vector count from c16.w and fade
from c25.w. The native OPT diffuse vertex row uses c25.w for count. OMV
now needs only the pixel count for diffuse point lights, from c3.w for OPT
and c2.w otherwise.

For engine attribution, distinguish PPLighting GetRenderPasses at
`0x00B67BE0` and its 2x path at `0x00BDF790` from Lighting30ShaderProperty
at `0x00BB4740`. See the [light-selection disassembly](../analysis/radare2/output/fnv_pbr_object_light_selection.txt).
The shader check cannot establish whether a particular object also switches
light lists, geometry, EnvMap passes or replacement admission. Runtime
acceptance requires approaching and retreating past the same lit object at
neutral and boosted gain, plus repeating the wearable bloom check.

#### Ordinary two-light attenuation and cross-family brightness

The PPLighting property invalidates its pass key when distance crosses the
specular endpoint. The 2x builder considers the specular flag and active
non-shadow light count when choosing between ADTS10 and ordinary material
passes. See the read-only decompilation in
`.research/fnv_decomp/src/bsshader/bsshaderpplightingproperty.cpp`
(`GetRenderPasses`) and `src/staging/blk_00bc0000_o2.cpp`
(`BSShaderPPLightingProperty_GetRenderPasses_2x`, `AddPass_Opt` and
`SelectTwoLightPass`). A pass switch can therefore change the lighting math
even when the contributing lights stay the same.

The ordinary OMV pair used the interpolated tangent-space light vector for
both direction and range. Rotating vertex frames can shorten the interpolated
vector enough to illuminate a surface entirely outside the light radius.
ADTS10 measures distance in a shared coordinate system. Native
[SLS2008](../analysis/shaders_disasm/shaderpackage019/SLS2008.vso.dis)
and [SLS2016](../analysis/shaders_disasm/shaderpackage019/SLS2016.vso.dis)
also separate the attenuation coordinates from the tangent-space direction.

The paired OMV two-light material shaders pass the offset from the transformed
vertex to c26.xyz, divided by the guarded radius, in TEXCOORD2.xyz. The pixel
stage uses its squared length for analytic attenuation. Projecting that same
offset into the interpolated tangent frame supplies incidence and gloss.

At the fade endpoint both families limit direct diffuse RGB by the sum of
incident RGB times vertex-modulated base color. This can limit boosted gain
or albedo adjustments on ordinary objects. Ordinary specular remains a
separate bounded sum. Ambient, glow and fog stay outside the diffuse limit.
Applying the material scale once after accumulation saves pixel work on the
two-light rows. No samplers, draws or engine constants were added.

The D3D9 checks compare SLS2025/2034 at zero fade to SLS2008/2011 and
SLS2016/2023 over rotating frames, inside and outside the light radius.
SLS2000/2000 and SLS2012/2017 also check the ambient floor and the zero,
half and full gloss response. These comparisons isolate shader behavior.
They cannot identify the passes used by a particular object during gameplay.

#### Camera approach across varying tangent frames

Projecting the eye offset into each vertex's tangent frame and then
interpolating the result can reverse the apparent view direction. On a
rounded surface the lateral offsets and the frame rotations are correlated.
Their products can add at the center of the face even where the lateral
offset itself is zero. As the camera approaches, this error can cancel the
forward component. Fresnel then changes sharply even with a stationary
light, fixed material, zero gloss fade and no pass change. The same error
can turn a point light behind the interpolated surface or shorten a
separate specular pass's apparent distance to the light.

OMV interpolates the tangent frame and eye offset independently after any
skinning. The pixel shader projects the offset once and uses the shared
zero-safe normalization. Ordinary material and standalone specular rows
pack the frame and eye into TEXCOORD4..6. Standalone point specular rows
use the full offset for range before projecting it for the lobe. Native
lookup-based additive diffuse passes retain their sampler coordinates.

ADTS10 uses the existing pixel positions at c19 onward for both direction
and range. Only active point lights run the projection. The sun keeps its
vertex-normalized incidence. Combined specular rows preserve the independent
vertex halfway vectors in TEXCOORD5..7.xyz and pack the frame normal in
their spare w components. Diffuse rows use TEXCOORD5.xyz for the normal.
The paired shaders fit within eight texture coordinates. This moves work
from vertex to pixel shading, with three dot products per view or point
projection. It adds no draws, textures, engine constants or per-draw CPU
work. The shader cache includes the full source of both stages in their
respective keys.

The [D3D9 regressions](../omv/src/effects/pbr/shader_registry/shader_compile_tests/object_shader_behavior/camera_motion.rs)
track the center of a convex face during a perspective approach. With the
view and light on the same fixed axis, direct diffuse must remain lit and
constant across ordinary, ADTS10 and point-only passes. Additional draws
isolate each active-count boundary and check separate highlights inside and
outside the light radius. In-game acceptance still requires approaching
and backing away from lit interior objects, checking curved and flat
materials, and repeating the wearable bloom check. A change in the engine's
light list, geometry or reflection pass needs separate runtime evidence.

#### Grazing highlight limit

The [native SLS2034 pixel shader](../analysis/shaders_disasm/shaderpackage019/SLS2034.pso.dis)
switches the gloss multiplier from 0.7 to 1 just above N.L = 0.2.
When the native envelope limits a bright highlight, the same jump appears
in OMV. Continue the existing ramp up to unity at N.L = 0.5. This tightens
the bound only between those angles and leaves the underlying PBR lobe and
distance fade unchanged. The HDR check straddles the threshold with a glossy
surface and compares the result to the executable native pixel shader.
This local highlight effect is separate from a whole-object pass change.

#### Inputs needed for directional ambient light

Keep the ambient term unchanged until the shader can distinguish incident
ambient light from material emission. The decompiled ShadowLightShader
constant map in `.research/fnv_decomp/src/bsshader/shadowlightshader.cpp`
binds PS c1 to the accumulator and c2 to emittance.
`SetupGeometryConstants_AmbientEmittance` in
`src/staging/blk_00b60000_o2.cpp` takes the accumulation path for passes
195 through 214. In `src/staging/blk_00c00000_o2.cpp`,
`AccumulateLightColor` adds the material contribution to the c1 source
and can clamp the sum. The other helper, `ApplySourceColor`, writes the c2
source separately. Applying sky visibility to all of c1 would also shade
the accumulated material contribution.

The world-space normal needs a separate input contract too. The VS c8
entry named WorldTranspose has conditional writes in `SetupGeometryConstants_ObjToCube`
in `src/staging/blk_00b60000_od_o2_nood_variant.cpp`. One path composes the
transform with the first light's transform. Before adding sky and ground
lighting, verify a stable world-space basis and independent ambient RGB
across rigid, skinned and distant draws. Check that rotating a glowing
object keeps its emission fixed and that changing passes preserves both
the ambient level and the direction of the lighting.

### 8. Vertex Shader Replacement Must Match the Pixel Path

Symptom:

- Pixel PBR appears missing, unstable, or partially wrong even when the pixel shader compiles.
- Distance or pass changes alter PBR unexpectedly.

Cause:

Some families require matching vertex shader replacement because the pixel shader expects NVR-style interpolants. Replacing only the pixel shader can leave missing or incompatible inputs.

Do not repeat:

- Do not add a pixel shader replacement when its interpolants are not proven.
- Do not reuse object vertex output for terrain or LOD.

Correct fix path:

- Prove vertex input and output signatures for each shader family.
- Replace vertex and pixel shaders as a pair when required.
- Keep a vanilla fallback for every unproven vertex ABI.

### 9. Shader Creation Hook Collision Disabled All Native PBR

Symptom:

- PBR does not work at all.
- OMV logs `CreateVertexShader` / `CreatePixelShader` prologue mismatches.
- OMV logs `Native PBR hooks skipped because a target prologue is not vanilla`.
- The runtime menu can still show native PBR settings, but no object, LandLOD, or close-terrain replacement applies.

Cause:

The broken install contract treated `BSShader::CreateVertexShader @ 0x00BE0FE0` and `BSShader::CreatePixelShader @ 0x00BE1750` as mandatory OMV-owned hooks. In a modern graphics stack, VPT, FSL, LODFF, NVR-like components, or another shader plugin may patch those creation functions before OMV deferred init. That does not prove PBR is unsafe. It only means OMV cannot use those hooks for eager shader-wrapper ownership.

The actual mandatory native PBR contract is draw-time ownership:

- selector setup hooks;
- `SetTexture` capture;
- `SetShaders` replacement/restore;
- pass shader-interface apply;
- lazy ownership seeding for active vertex/pixel shader wrappers.

Do not repeat:

- Do not put `CreateVertexShader` or `CreatePixelShader` into the global mandatory prologue verifier.
- Do not disable all native PBR because shader creation prologues are already patched.
- Do not assume shader creation ownership is the only safe way to identify shader wrappers.

Correct fix path:

- Do not hook the two shared shader-creation entries.
- Adopt existing wrappers once at `DeferredInit`, and lazily adopt a new or
  reloaded wrapper on first observed use.
- Chain the common selector-setup caller and run its complete predecessor first.
  Perform OMV's final bind through the live `NiDX9RenderState` vertex/pixel
  setter slots with the native save-previous argument set to zero while
  temporary wrapper handles are exposed; do not re-enter a selector-policy
  `SetShaders` detour. Continue to chain `SetTexture` through the live
  render-state slot. If either mandatory boundary cannot be chained, block
  native PBR without disabling unrelated OMV effects.

### 10. Runtime Toggle Rewrote Stale Shader Handles

Symptom:

- Object or terrain PBR becomes less stable after the first off/on comparison.
- Coverage changes after toggling even though the camera and scene are unchanged.
- Repeated toggles produce distance-dependent or seemingly random shader selection.

Cause:

The replacement path does not mutate engine shader wrappers. Close terrain now
binds a replacement D3D shader pair only around one draw and restores the
native pair afterward; the proven object and distant-terrain families retain
their batch-scoped behavior. The old disable path nevertheless wrote
side-table snapshot handles back into current wrappers and restored global
shader-package, EyePosition, and fog contracts. A snapshot can predate a later
FSL, VPT, or engine handle update, so this disable transaction could overwrite
valid current ownership with stale state.

The profile loader had a second state bug: the menu edited one global settings block while hidden object, terrain, time-of-day, and interior profiles could override it. Close terrain could therefore receive neutral values while objects received the visible menu values, making a working terrain renderer appear disabled. This also made an off/on comparison misleading because the UI did not represent the constants used by every family.

Do not repeat:

- Do not restore shader wrapper handles unless the same code path actually mutated them and still proves ownership of the current value.
- Do not tear down shared engine contracts for a runtime presentation toggle.
- Do not expose one shared PBR menu while applying hidden per-family overrides.

Correct fix path:

- Make the runtime toggle a passive draw-time bypass. Keep installed hooks and proven engine contracts resident.
- Restore only the temporary D3D shader pair owned by the current draw.
- Use one explicit object settings snapshot and one explicit terrain snapshot shared by close terrain, terrain fade, and LandLOD. Do not let hidden profiles or legacy generic keys override either family; retire legacy keys during config save.

The 2026-08-14 interoperability migration preserves this rule. PBR engine-slot
hooks remain installed, but hot `SetShaders`/`SetTexture` observers use passive
configured atomics and skip replacement work while disabled. Wrapper identity
comes from startup and first-use adoption; no shader-creation entry is hooked.
xNVSE `OnFramePresent` closes outstanding draw/batch scope and services only
PBR-owned D3D resources and sampler diagnostics. It does not disable engine
hooks, restore unowned wrapper handles, clear adopted identities, or tear down
shared engine contracts. Geometry interception uses the two live renderer
submission slots rather than device DP/DIP detours or the shared
`SetupGeometry` implementation.

### 11. One Shader Edit Disabled All Close Terrain During Warmup

Symptom:

- Object PBR, LandLOD, and TerrainFade work, but close terrain remains vanilla.
- The log shows close-terrain shaders compiling and being created without ever logging `CloseTerrain PBR active`.
- The failure appears after editing shared close-terrain HLSL even though the draw contract did not change.

Cause:

Close terrain originally had one vertex shader and 28 base pixel variants
across texture counts and `0/6/12/24` point-light buckets; complete canopy
coverage now makes that 56 pixel variants. A shared HLSL edit invalidates the
cache for the whole family. The broken readiness gate required every variant to
finish compiling and creating before it admitted any close-terrain draw. On the
measured runtime, useful zero-light variants were ready early, while high-light
variants were still compiling more than two minutes later. The game exited
before the family-wide gate could open. The object path had the same structural
mistake across 101 variants: one failed or warming pair could block every
otherwise-ready object pair.

Do not repeat:

- Do not gate one proven terrain variant on unrelated texture-count or light-bucket variants.
- Do not gate one proven object pair on unrelated object variants.
- Do not report a proven engine contract as unavailable merely because shader resources are still warming.
- Do not scan the complete close-terrain resource family every frame to decide whether one draw can run.

Correct fix path:

- Keep engine-contract availability separate from shader-resource readiness.
- At each proven close-terrain draw, require only the common vertex shader and the exact selected pixel variant.
- At each proven object draw, require only its exact replacement vertex/pixel pair.
- Leave that one draw vanilla while its variant is unavailable; admit it immediately once both handles exist.

### 12. LandLOD Draws Switched Between PBR and Vanilla

Symptom:

- Distant-land lighting or a shadow-like shape blinks while the camera moves.
- The same runtime first logs `LandLOD PBR active` and then
  `LandLOD PBR kept vanilla: required native sampler is unbound`.

Proven causes and limits:

- The 2026-07-23 runtime activated LandLOD PBR at `14:43:54.293` and rejected a
  later LandLOD draw at `14:43:54.721`. This proves draw-to-draw equation
  switching, though it does not prove that this was the user's exact visible
  event.
- Admission runs from the Direct3D draw detour, after native texture setup, not
  from the earlier `SetShaders` call.
- Every installed `SLS2003.pso` quality-package variant declares and samples
  `s0/s1/s4/s6/s7`. The OMV sampler gate matches native bytecode; there is no
  proven reduced layout.
- The old warning did not identify which stage was absent. The repaired build
  reports exact missing and required sampler masks; the native binding owner
  remains unresolved until that mask is reproduced.
- LandLOD and TerrainFade production PBR used
  `SafeNormalize(view + sun, normal)`. Near opposite view and sun vectors, that
  fallback jumped to the surface normal. Both shaders now use the zero-safe
  `StableHalfway` equation, with a numerical camera-sweep regression that also
  preserves the old discontinuity as a negative control.
- Base LandLOD and TerrainFade PBR do not sample a shadow texture. Native
  projected LandLOD shadows are a separate shader family, so these facts prove
  material/lighting instability rather than a shadow-map mutation.
- OMV previously validated samplers only on the first intercepted draw after
  `SetShaders`, then kept its replacement pair active until the next
  `SetShaders` or present. The repaired path tracks required and missing masks
  for LandLOD, TerrainFade, and the exact selected close-terrain layer count.
  A required stage becoming null restores the native pair once; a later
  non-null bind clears that stage from the missing mask and schedules one
  retry. Valid non-null swaps keep batch-scoped families active. If texture
  interception is unavailable, the compatibility path revalidates every draw.

The first attempted ownership repair used one global wrapping texture
generation. Every intercepted `SetTexture` performed an atomic increment, and
the next draw restored the native vertex/pixel pair, repeated ownership and
sampler checks, and rebound the replacement pair. It also applied this work to
object and close-terrain draws. The user measured a 20 FPS regression. The
generation and its unconditional draw invalidation were removed. Regression
tests now prove that object masks remain zero, terrain masks match each shader
ABI, valid texture swaps keep the current pair, missing-stage recovery clears
only the recovered bit, and the `SetTexture` hook contains no atomic increment.

Do not repeat:

- Do not remove a required sampler from the gate because one draw arrives
  incomplete.
- Do not invent a white, flat-normal, child-as-parent, or other fallback
  texture without proving that native ownership contract.
- Do not call a camera-dependent lighting discontinuity a projected-shadow
  defect without an A/B capture.
- Do not assume one `SetShaders` call proves texture stability for every later
  draw in that batch.

Implemented fix and remaining closure:

1. The build records bounded missing and required sampler masks independently
   for LandLOD, TerrainFade, and the selected close-terrain row while retaining
   vanilla fallback.
2. `StableHalfway`, its source/numerical sweep regression, complete shader
   compilation, and existing bytecode budgets are active for both families.
3. Required/missing transition masks restore or retry only when a required
   stage becomes null or recovers. The normal `SetTexture` path adds one
   relaxed mask load and no atomic read-modify-write, allocation, lock, file
   I/O, shader compilation, or unconditional shader rebinding.
4. Reproduce one missing mask, trace the native owner of that exact stage, and
   repair that contract without weakening the sampler gate.
5. If the artifact remains with PBR disabled, move the investigation to native
   projected-shadow and geometry-handoff ownership.

Validation on 2026-07-23: all 282 OMV tests passed on
`i686-pc-windows-gnu`, including all registered shader compilation,
half-vector continuity, exact sampler-mask ABI, and bounded sampler-transition
ownership. The optimized OMV release build also passed.

### 13. Close Terrain Reused First-Draw State Across Later Geometries

Symptom:

- Random close-terrain chunks become much darker than adjacent chunks.
- The affected rectangles change or blink while the camera moves.
- Earlier lighting, half-vector, and family-readiness corrections do not remove
  the artifact.

Proven facts:

- The audited executable is `fnv_reverse/FalloutNV.exe`, SHA-256
  `42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
- `FUN_00B994F0` writes the current draw at `0x011F91E0` for every dispatch. It
  calls selector setup `FUN_00B99390` only when the pass or selector cache
  changes, but calls the normal geometry path `FUN_00B98E80` regardless.
- `FUN_00B99390` invokes selector vtable slots `+0xF0/+0xF4`; the PPLighting
  selector uses `BSShader::SetShaders @ 0x00BE1F90` in that setup pair. A later
  geometry can therefore reach the draw path without another `SetShaders`.
  The raw caller and vtable evidence is in
  `analysis/ghidra/output/perf/graphics_fnv_pbr_pplighting_selector_vtable_draw_identity_bridge_audit.txt`.
- Before this correction, `set_pending_draw` gave close terrain a zero sampler
  tracking mask, `PENDING_DRAW_EVALUATED` suppressed every later draw after the
  first evaluation, and the replacement D3D pair was restored only by another
  `SetShaders` call or frame cleanup. These are direct source facts.
- The runtime log reproduced the same class of transition for LandLOD by
  showing native `s4` disappear between draws. It does not prove which close
  sampler, constant, or geometry transition produced the user's exact pixels.

Root-cause conclusion:

The engine owns close-terrain geometry state per draw, while OMV owned its
replacement state per shader-setup batch. That lifetime mismatch allowed a
replacement pair and its first geometry's admission decision to cross a later
geometry boundary. Given the rectangular geometry-aligned symptom and
camera-dependent handoff, this is the strongest supported explanation for the
reported artifact, but the exact pixel attribution remains an inference until
runtime acceptance passes.

Implemented correction:

1. `SetShaders` still performs strict close-row classification, but it now
   publishes the exact `s0..sN-1` and `s7..s7+N-1` sampler mask for the selected
   one-through-seven-layer variant.
2. Every DP/DIP snapshots the current geometry, proves the native shader pair,
   validates required samplers, uploads OMV terrain and supplemental-light
   constants, and only then binds the replacement pair.
3. The draw detour restores the native pair immediately after the native draw,
   even when the draw returns failure, and re-arms close admission for the next
   DIP. A failed or incomplete geometry remains vanilla without suppressing a
   later valid geometry in the same native pass.
4. A new geometry performs one complete required-sampler query. Repeated DIPs
   for that geometry use the bounded `SetTexture` missing-stage mask. Restoring
   a missing texture clears only its bit rather than leaving the fallback
   latched.
5. Terrain constants are uploaded for every close draw because native geometry
   setup may overwrite them without rebinding shaders. The bounded general-light
   scan is cached only for repeated DIPs of the same geometry and invalidated at
   `SetShaders` and frame cleanup.

Failure, compatibility, and performance behavior:

- Any missing geometry, native pair, required texture, replacement resource, or
  constant upload keeps that draw on the native shader pair.
- Object, LandLOD, and TerrainFade keep their existing batch-scoped fast path.
  There is no global texture generation and no all-draw invalidation.
- The close hot path adds one draw-scope token, exact mask loads, and a small
  constant upload. A new geometry also performs at most 14 `GetTexture` checks.
  The light cache uses a fixed process-static atomic payload and adds no TLS
  callback, lazy owner, lock, allocation, file I/O, shader compilation, or
  per-texture atomic read-modify-write. A contending cache publication is
  skipped rather than blocking a draw.

Regression and runtime acceptance:

- Source-order tests require PBR prepare -> native DP/DIP -> PBR finish for both
  draw detours.
- Sampler tests require exact masks `0x0081` for one layer and `0x3FFF` for
  seven layers, plus correct missing-stage recovery.
- The supported 32-bit OMV test suite and release build are the deployment
  gates. They prove the hook and shader contracts, not final pixels.
- Runtime acceptance must revisit the original locations and move/rotate the
  camera across chunk boundaries with close terrain PBR enabled. Confirm no
  dark or blinking rectangles, then compare frame time in the same scene.

Repository validation on 2026-07-27 passed all 337 OMV tests and the supported
release build for `i686-pc-windows-gnu`. Runtime pixels and frame time still
require the tester's original save and camera path.

Startup correction on 2026-07-27:

- The first draw-scope build incorrectly implemented the light cache with
  Rust `thread_local!`. That introduced a new DLL TLS owner and Windows TLS
  callback before OMV's deferred graphics phase.
- The deployed build `unix=1785178325` crashed during game-data loading. Its
  OMV log stopped before `[INIT] Deferred OMV graphics hooks initialized`, and
  CrashLogger reported the same BaseObjectSwapper `ConditionalInput::IsValid
  +0x88` external fault site and corrupt stack/heap signature as the prior OMV
  startup-phase incident. This evidence rules out terrain draw execution; it
  does not establish BaseObjectSwapper as the trigger.
- The TLS cache has been removed. Its replacement is a zero-initialized atomic
  geometry key and atomic light payload with an even/odd publication version.
  It performs no plugin-load initialization and never blocks a draw.
- A regression test now rejects `thread_local!` in the terrain-light production
  module and verifies complete atomic cache snapshots. Load-to-gameplay
  playtesting remains required before calling this startup regression closed.

The corrected release artifact has SHA-256
`80d82b781e1575b76cc1d5ca183d37fc5519bc888931b24a42c4e20a49ffea2b`.
All 339 OMV tests and the supported `i686-pc-windows-gnu` release build pass.
Binary symbol inspection places the five terrain draw-cache owners in ordinary
`.bss` and finds no OMV `TerrainLightDrawCache` TLS symbol. These checks prove
the unsafe construction is absent; they do not replace the startup playtest.

### 14. Terrain highlights collapsed at high gloss

Close terrain, TerrainFade and LandLOD share the same GGX width convention.
At normal alignment the old denominator reached its floor at
`PI * roughness^8 = 1e-5`. Below that point the numerator continued to
shrink, so increasing gloss made the highlight disappear. The shaders
now constrain the width at that crossover (`0.20552103`) and evaluate the
normalized distribution without clipping its denominator. Smoother inputs
share a finite peak and width. This trades further narrowing for stability
within the previous maximum distribution. The same bound applies to native
and supplemental terrain point lights.

For sunlight, project the reflected view onto the existing solar disk.
The axial component stays at least the cosine of the disk radius and the
tangent component is limited to its sine. This retains reflected directions
inside the disk and avoids dividing by a vanishing tangent at either pole.
The selected direction supplies the specular half-vector and Fresnel angle.
Diffuse incidence still uses the disk center. Compensate for widening only
the solar specular term using [Karis, equations 10 and 14](https://cgvr.informatik.uni-bremen.de/teaching/cg_literatur/Brian%20Karis%20-%20Real%20Shading%20in%20Unreal%20Engine%204%2C%202013%20Siggraph%20Course.pdf#page=16).
The extra sunlight arithmetic runs once per pixel, outside the point loop,
with the same shader variants, texture reads, registers at the draw boundary
and pass count.

The HAL regression sweeps normal alpha through the crossover, checks the
HDR peak for sun and point sources, and moves the reflected view inside and
beyond both sides of the disk. LandLOD uses s6 for parent normals and s7 for
noise. This check isolates direct material response. In game, follow the
same sunlit terrain across close, fade and distant draws, then revisit at
night with a local light. Check moving highlights, bloom, fog, seams and
frame time. Runtime acceptance is pending.

## Required Proof Before Broadening Close Terrain PBR

A future close terrain fix must prove all of this first:

1. Draw identity

- Runtime proof that the selected draw is true close landscape terrain, not only a PPLighting material-resource row.
- Candidate material key: selector `+0xA8 == 9`, valid selector material arrays, row in `0x1F2/0x1F3/0x1F4/0x1F5`, and pass-entry `+0x0B` in `1..selector+0xC8`.
- Exclude known non-material rows: `0x14A..0x152`, `0x1F7..0x230`, `0x10..0x13`, `0x62/0x63`, projected-shadow, point-light, SI, LandO, landlo-fog, interior, and non-landscape rows unless each gets its own proven contract.

2. Vertex ABI

- Exact vertex declaration.
- Blend TEXCOORD channels.
- Active layer count.
- Alpha and non-alpha compatibility.
- Runtime proof that the selected row's mesh declaration matches NVR `TerrainTemplate.hlsl`, not only that the descriptor source is `lighting\2x\v\land.v.hlsl`.
- Runtime `[PBR_CONTRACT] Close terrain vertex_input` / `vertex_decl` proof for the selected pass-entry row. If this log does not match the NVR terrain input contract, keep close terrain replacement disabled.

3. Pixel ABI

- Diffuse and normal layer sampler ownership.
- Shadow, light, and fallback sampler ownership.
- Constants: `AmbientColor`, `SunColor`, `SunDir`, `LandSpec`, `LandHeight`, fog, point lights, and OMV/NVR PBR registers.

4. Fallback behavior

- Vanilla fallback for unproven or incomplete rows.
- Replacement disabled when active material layers are missing.
- Inactive layer fallback only when the shader cannot sample that layer.

5. Performance budget

- No broad per-draw texture rebinding.
- No repeated resolver work for the same resources.
- No unconditional seven-layer shader cost.
- Before/after FPS comparison in the same exterior and interior scenes.

## Operational Rules

- If a graphics effect needs engine data, buffers, masks, or stage ownership, prove the engine contract before shader work.
- If existing static evidence does not explain ownership, lifetime, and the safe intervention point, run more focused radare2 analysis instead of patching. Ghidra script authoring is deprecated and not effective.
- Do not broaden close terrain PBR beyond the VPT exterior row family until this errata's proof requirements are satisfied.
- A patch that costs FPS and does not visibly improve the target scene is a regression.
- When a source-proven defect can be expressed and exhausted through pure
  production helpers, static ABI tests, real shader compilation, and bytecode
  budgets, use that path before deployment. Do not add an in-game diagnostic
  subsystem merely to reconfirm the same source error.
- Static validation is a deployment gate, not proof of final pixels. Finish a
  statically validated graphics change with an ordinary feature-first playtest.

## Performance Contract (2026-07-22)

A runtime report attributed a 7-10 FPS loss, and sometimes more, to native PBR.
That observation establishes the severity and the scenes to retest; it is not a
reproducible benchmark result in the repository. The optimization must retain
the complete material, light, row, and fallback contracts above.

The close-terrain pixel family had three avoidable costs:

- surface normal and view direction were normalized again inside the sun BRDF
  and inside every point-light iteration even though `Main` already produces
  finite normalized values;
- the shader compiled a vanilla BRDF and selected it through
  `TESR_TerrainExtraData.x`, although OMV binds a replacement only while native
  PBR is enabled and always uploads `c90.x = 1`; a disabled, warming, or failed
  replacement draw already remains on the native engine pair;
- metallic reflectance, diffuse color, roughness alpha, `NdotV`, and the
  view-side geometry term were rebuilt for the sun and for every point light.

The active NVR-derived object family also rebuilt invariant material terms for
every admitted sun or point light: diffuse albedo divided by PI, the bounded
specular normalization, and saturated native strength/fade controls.

`native_pbr_pplighting_close_terrain.hlsl` now normalizes surface inputs once,
prepares those loop-invariant BRDF terms once per pixel, and reuses them across
the unchanged sun and combined native/supplemental point-light loop. It also no
longer copies the seven terrain weights or accumulates the vanilla-only weighted
gloss exponent. TerrainFade uses the same replacement-only rule and performs
light/view normalization once in `Main`; LandLOD likewise no longer repeats its
already-completed surface normalization inside `PbrSun`.

Specular object shaders prepare the surface once per pixel and evaluate
Fresnel and highlights per light. Diffuse-only rows skip those operations.
The [compiled budgets](../omv/src/effects/pbr/shader_registry/shader_compile_tests.rs)
cover ordinary and high-light rows with and without gloss. The representative
material pairs retain their original two texture samples.

This does not change any quality dimension:

- close terrain still samples exactly two textures per active material layer;
- the one-through-seven-layer and `0/6/12/24` native-light variants remain;
- the total native plus supplemental point-light cap remains 24;
- native and supplemental point lights use the same RGB-only VPT contract;
- corrected center-before-weight normal blending remains unchanged;
- canopy companions remain byte-identical to their paired base variants; and
- every object row, native light count, attenuation mode, projected-shadow
  path, specular-strength control, and native specular fade remains enabled; and
- disabling PBR still bypasses the replacement and uses the native shader, not
  an approximation embedded in the replacement.

The tests now sweep the prepared BRDF against the prior equation, prove the
replacement marker, reject repeated surface normalization and unreachable
vanilla work, sweep the prepared object equation against its prior form, compile
every registered PBR shader, and impose tight bytecode, instruction, and
texture-sample ceilings on representative object rows, LandLOD, TerrainFade,
and the close-terrain extremes. Current maximum representative close-terrain
costs are 1,358 compiled instruction tokens and 14 texture samples for the
seven-layer/24-light row. These are static workload gates, not an FPS claim.

Runtime acceptance must compare the same save, camera, resolution, weather, and
scene with PBR off/on. Include daylight and the original night exterior with the
Pip-Boy light while rotating and approaching canopy geometry. Confirm both frame
time and the absence of returning dark/blinking rectangles. A GPU capture or
repeatable frame-time trace is still required before assigning an FPS delta to
this change.

Repository validation on 2026-07-22 passed all 254 OMV tests and the supported
release build for `i686-pc-windows-gnu`. The tests exercise shader compilation
through Wine; the scene-level visual and frame-time acceptance above still
requires the game runtime.

## NVIDIA Exterior PBR Collapse (2026-08-03)

Runtime evidence separates the trigger from the vendor-specific multiplier.
The affected NVIDIA sessions retain only 40-60 FPS in interiors and collapse
to approximately one FPS in exteriors. The interior result is not a healthy
negative control; it indicates a common cost which exterior terrain amplifies.
In `.reports/omv-latest--1fps.log`, an isolated native-PBR toggle
changes the same exterior from approximately 42 FPS with PBR disabled to
approximately 5.5 FPS with PBR enabled while the world effect has no ready
contribution. In `.reports/omv-latest--critical-1fps.log`, the complete enabled
stack runs at approximately 4.9 FPS and the master-disabled interval with depth
capture still active runs at approximately 78 FPS. A tester's RX 7700 does not
reproduce the collapse. These observations prove the OMV exterior PBR trigger
and reject depth-provider ownership, but the AMD result means raw PBR work alone
does not explain the vendor boundary.

The initial shader investigation found a real second defect in both compilers
used by the supported workflow. The close-terrain shader dynamically indexed one interleaved
48-register array as
`OMV_SupplementalPointLightData[supplemental_index * 2]` and `+ 1` from inside
the per-pixel point-light loop. Shader-model-3 compilation did not retain a
constant-time relative load. It lowered that expression to a linear
compare-and-select cascade over `c92..c139`, executed inside every light
iteration. The zero-native-light row therefore carried the full supplemental
selector even though the native row itself declared no point lights. This
matches the reported night exterior and explains why the zero-native row was
not a cheap shader.

`close_terrain_constant_selection_rejects_the_linear_compiler_cascade` is the
regression and negative control. It compiles the production one-layer,
zero-native-light shader, reconstructs the old dynamic interleaved access in
otherwise identical source, and requires the rejected program to contain at
least 80 more unconditional compare/select instructions. Wine's compiler emits
220 `cmp` instructions for the rejected program versus 51 for the corrected
one. The exact native compiler used by the game emits 117 versus 23, a 94
instruction difference inside otherwise equivalent shader work. This
demonstrates the executed cascade without depending on a driver profiler or
gameplay timing.

The first bounded-selector implementation expressed that tree through nested
function-like preprocessor macros. Wine's VKD3D compiler accepted the source,
so the repository compile suite passed, but the game's native
`d3dcompiler_47.dll` rejected all 56 changed close-terrain candidates with
`X1516: not enough actual parameters` and `X3004` for the nested selector
names. The fresh runtime log recorded `ready=106, failed=56`; PBR correctly
failed closed because the close-terrain family was incomplete. The corrected
source spells out the ordinary HLSL branch tree and uses macros only for the
terminal constant-index assignments. It never forwards one function-like
macro through another. `close_terrain_selection_is_legacy_preprocessor_safe`
rejects the incompatible construction and verifies that both selectors still
contain every index from zero through 23.

The replacement keeps the exact light ABI and full PBR result. Native and
supplemental loaders now use uniform binary selection trees with direct
compile-time constant indices. A valid index reaches one of all 24 original
entries through at most five uniform branches; no material sample, BRDF term,
light, terrain layer, canopy companion, or fallback row is removed. The
registers remain `c39..c88` for native VPT lights and `c91..c139` for OMV
supplements. The combined native-plus-supplemental cap remains 24, order and
RGB semantics are unchanged, and the CPU upload is byte-for-byte unchanged.
The fix adds no texture, pass, draw, resource, lock, allocation, state query,
or per-draw CPU operation.

The tightened repository shader budgets record Wine's compiler result:

| Representative close-terrain row | Old bytes / instructions | Corrected bytes / instructions | Texture samples |
|---|---:|---:|---:|
| one layer, zero native lights | 16,224 / 962 | 8,236 / 538 | 2 |
| one layer, 24 native lights | 21,472 / 1,273 | 10,580 / 726 | 2 |
| seven layers, zero native lights | 17,580 / 1,047 | 9,592 / 623 | 14 |
| seven layers, 24 native lights | 22,828 / 1,358 | 11,936 / 811 | 14 |

The game's Microsoft compiler reports approximately 346 static slots for the
rejected one-layer row and 424 for the corrected row. That static number is not
the executed cost: the corrected bytecode includes every mutually exclusive
tree branch in its static size, but a uniform light index traverses no more
than five of them. The rejected bytecode has no selection branches around its
94 additional `cmp` instructions, so every one executes for every pixel and
every supplemental-light iteration. Production acceptance is therefore based
on the compare/select delta and bounded branch depth, not the misleading total
static-slot ordering.

Static evidence proves that OMV generated the linear per-light selector and
that the corrected production variants no longer contain it. It does not prove
that the selector caused the reported vendor boundary.

Repository validation on 2026-08-03 passed all 443 OMV tests and the supported
release build for `i686-pc-windows-gnu`. The focused 31-test PBR shader suite
also compiled every registered variant and exercised the rejected dynamic
selector as a negative control. In addition, all 162 registered variants were
compiled through the exact native `d3dcompiler_47.dll` targeted by the game's
Lutris prefix; this is the compiler that rejected the nested-macro version.
These checks establish both compiler compatibility and shader coverage,
bytecode bounds, and build correctness.

The apparent NVIDIA follow-up acceptance was invalidated by the next controlled
playtest: the tester reported that the original problem remained unchanged.
The reliability counter interval established that Present continued to run; it
was not a trustworthy scene-FPS measurement and must not be used to close this
defect. The shader optimization remains valid, but it is not the root cause of
the one-FPS report.

The later AMD/NVIDIA comparison changes the next intervention without changing
that historical result. An RX 6800 XT sustains approximately 120 FPS while the
tested NVIDIA systems remain catastrophically slow, with and without DXVK.
OMV's PBR path contains no PCI-vendor selection, and DXVK may expose a synthetic
AMD application identity on physical NVIDIA hardware. The remaining divergence
is therefore most plausibly below OMV's vendor policy, in compiler/backend
lowering or execution of OMV's shader shape.

The affected logs selected zero-native-point-light rows `B[116]` and `B[124]`.
Modern NVR compiles the native loop out of equivalent zero-light variants and
uses direct indexing into separate contiguous position and color arrays for
lit variants. OMV's corrected program still carries explicit 24-way native and
supplemental selector trees, including the supplemental tree in every
zero-native row. Replacing the earlier linear cascade with a binary tree did
not make OMV's program structurally equivalent to NVR and did not improve the
affected NVIDIA result.

This was a strong causal hypothesis, not runtime closure. Its proposed split
constant arrays failed the compiler bytecode gate and the plan is now a
superseded decision record. The implemented texture design is documented in
`docs/graphics_fnv_omv_nvidia_close_terrain_shader_fix_implementation.md`.
Compiler bytecode gates and the affected NVIDIA A/B remain mandatory before
the change can be called a fix.

### Invalidated performance hypothesis: shader-state ownership

The shader-state ownership correction below remains required for engine-cache
correctness, but a later controlled NVIDIA playtest reported no performance
change. It is therefore not the root cause of the one-FPS failure. Do not use
the explanatory exterior/interior scaling model in this historical section as
runtime proof. The current driver-ownership and depth-scheduling work is
documented in
[`graphics_fnv_driver_owned_d3d_nvidia_depth.md`](graphics_fnv_driver_owned_d3d_nvidia_depth.md).

The two available NVR generations independently establish the same replacement
ownership even though their storage designs differ:

- `.research/TES-Reloaded-master/TESReloaded/Core/ShaderIOHook.cpp` observes
  native shader creation. `Core/ShaderManager.cpp` stores the original handle
  and assigns the replacement to the native wrapper's `ShaderHandle`.
  `Core/RenderHook.cpp` uploads replacement constants at engine pass setup.
  Its ordinary `DrawPrimitive` and `DrawIndexedPrimitive` proxy methods simply
  forward; they do not alternate native and replacement shaders per draw.
- `.research/TESReloaded10-master/src/NewVegas/Hooks/ShaderIO.cpp` initializes
  the wrapper records and backup handle. `src/core/ShaderRecord.cpp` selects
  the default, exterior, or interior handle in `SetupShader`. The New Vegas
  `SetShadersHook` in `src/NewVegas/Hooks/Render.cpp` performs that selection
  before calling the original `BSShader::SetShaders`. Again, ordinary D3D draw
  methods only forward.

Both sources also implement RESZ and native-NvAPI depth routes. Therefore the
presence of NvAPI, RESZ, or an external depth provider is not the architectural
difference. This matches the runtime observation that OMV and Depth Resolve
providers reproduce the same performance failure.

The pre-fix OMV path violated the shared NVR contract. Its `SetShaders` hook
first let the engine bind and cache the native pair. The global DP/DIP detours
then queried raw D3D shader state, issued raw `SetVertexShader` and
`SetPixelShader` calls for the replacement, and later restored the native pair
without updating `NiDX9RenderState`'s cache. Close terrain repeated that
native-to-replacement-to-native cycle around every DIP. A new close-terrain
geometry additionally queried as many as 14 texture stages and uploaded its
geometry constants. Object, LandLOD, and TerrainFade paid the same ownership
violation at pass scope even when their draw count was lower.

This explains both scene observations. Interior rendering pays the common
native/replacement cache desynchronization, consistent with the reported
40-60-FPS ceiling. Exterior close terrain multiplies the raw shader transitions
across dense geometry and material-layer variants, producing the catastrophic
collapse. Static source proves that only OMV performed this repeated state
alternation. The RX 7700 result and NVIDIA-only reports support the inference
that the NVIDIA DXVK/Vulkan path serializes or otherwise prices this shader and
pipeline-state churn much more severely than the tested AMD path. That final
driver-internal mechanism remains an inference until a backend GPU capture is
available; it is not needed to establish that OMV violated engine state
ownership.

The corrected implementation makes the engine cache authoritative while
retaining full PBR:

1. At `BSShader::SetShaders @ 0x00BE1F90`, OMV identifies the proven pair and
   replacement before calling native code. The pass pointers and handle slots
   remain the executable-proven `+0x5C`/`+0x44` wrappers and vertex `+0x34` /
   pixel `+0x2C` fields documented in
   `analysis/ghidra/output/perf/graphics_fnv_pbr_shader_handle_getter_setshaders_contract_audit.txt`.
2. A stack-scoped pair override exposes both replacement handles to the
   original `SetShaders` call. The engine updates its own render-state cache and
   issues the necessary D3D transition. Both wrapper fields are restored to the
   exact observed native handles immediately after the call. OMV does not copy
   NVR's extended native object layout and never leaves a device-resource alias
   in an engine wrapper.
3. An admitted draw performs sampler validation and constant upload but no raw
   shader getter or setter in the production path. Close terrain remains
   geometry-aware and uploads its complete light/material ABI every DIP.
4. If a draw lacks a required sampler or another proven contract, only that
   draw temporarily binds the native pair. The finish boundary restores the
   engine-owned replacement, allowing a later valid geometry in the same batch
   to retain full PBR. This is failure containment, not feature reduction.
5. Disable, retry, and device-reset release paths return the last engine-owned
   pair to native before dropping OMV resources. The next engine setup repairs
   its cache through the ordinary native comparison. Wrapper memory is already
   native throughout.

Regression tests require pair-atomic, scope-bound wrapper restoration; require
the override to occur around the original `SetShaders`; and reject raw shader
setters in every admitted object and terrain draw path. The supported OMV test
suite passed 453 tests under Wine after the ownership change. Runtime acceptance
still requires an NVIDIA exterior/interior comparison with full PBR enabled;
the code and static comparison prove removal of the defective transition model,
not a measured FPS result.

## NVIDIA Supplemental Selector Removal (2026-08-11)

Status: superseded as a complete performance candidate by the AMD regression
correction later in this document. The texture conversion remains valid, but
its first form compiled supplemental ownership into every terrain program.

The split-constant-array follow-up proposed above failed its mandatory compiler
feasibility gate. Both the repository Wine/VKD3D route and the exact native
`d3dcompiler_47.dll` from the game prefix lowered separate dynamically indexed
position and color arrays to compare/select work; neither preserved a relative
constant read. Flow-control flag experiments did not change the native result.
The attractive HLSL structure was therefore not a valid bytecode fix.

The permanent `dynamic_constant_arrays_do_not_compile_to_relative_reads`
micro-test records that negative compiler contract. Do not reintroduce split
dynamic constant arrays without inspecting the actual supported-compiler
bytecode. HLSL source appearance is not sufficient evidence for shader-model-3
constant addressing.

OMV now retains native VPT constants `c39..c88` and the supplemental count at
`c91`, but removes the supplemental records from `c92..c139`. Those records
occupy an OMV-owned 32x2 one-mip `D3DFMT_A32B32G32R32F` dynamic texture:

- row zero stores 24 position/radius records;
- row one stores the corresponding 24 color/reserved-alpha records;
- the eight unused columns in both rows are zeroed on every upload;
- the close-terrain replacement samples column center `(i + 0.5) / 32` at row
  centers `0.25` and `0.75` with explicit LOD zero.

The power-of-two width makes all centers exactly representable, so inherited
linear filtering still selects one record without neighbor contribution. OMV
does not change sampler filter or address state. The texture temporarily uses
s14 only around an admitted draw with a nonzero supplement. The bind bypasses
the engine sampler mirror; draw completion, native fallback, batch completion,
disable, and resource release restore the exact engine-owned s14 identity from
that authoritative mirror. A nonempty draw is rejected when the prior s14
state is unknown, because unknown is not equivalent to known-null. A failed
restore retains OMV ownership and rejects the draw rather than submitting
vanilla with the data texture. Only a proven D3D generation transition clears
a marker left behind by a lost device.

The resource belongs to the existing PBR device-generation owner. It consumes
one slot from the bounded per-frame creation budget, is required for
close-terrain family readiness, and is discarded on D3D9 reset. Draw upload is
`try_lock`-only and uses `D3DLOCK_DISCARD`; contention, stale generation,
creation failure, upload failure, or bind failure keeps the draw native. The
path adds no new hook, worker, TLS value, config field, schema change, shader
variant, draw, pass, state query, heap allocation, or vendor detection.

Native and supplemental lights still share one combined loop, native-first
order, a total cap of 24, and the same point-light contribution helper. The
native `0/6/12/24` row selector remains because those constants are owned by
the established engine ABI. Only the OMV supplemental constant selector is
removed.

Repository-compiler measurements for representative base rows are:

| Row | Before bytes / instructions / texture ops | Current bytes / instructions / texture ops |
|---|---:|---:|
| SLS2092, 1 layer / 0 native lights | 8,236 / 538 / 2 | 6,940 / 419 / 4 |
| SLS2098, 1 layer / 24 native lights | 10,580 / 726 / 2 | 9,416 / 612 / 4 |
| SLS2140, 7 layers / 0 native lights | 9,592 / 623 / 14 | 8,296 / 504 / 16 |
| SLS2146, 7 layers / 24 native lights | 11,936 / 811 / 14 | 10,772 / 697 / 16 |

The production negative-control test reconstructs the removed interleaved
constant lookup and requires at least 80 additional unconditional `cmp`
instructions. Current `cmp/ifc/rep` counts for the rows above are `36/2/1`,
`62/26/1`, `48/2/1`, and `74/26/1`. The supplemental texture lookup contains
no relative constant read.

The complete explicit-target OMV suite passed 465 tests, including every
registered PBR permutation, exact c91/s14 ABI, serializer layout, tri-state s14
ownership, family readiness, resource reset, draw-transaction ordering,
old-cascade negative control, and tight bytecode budgets. The optimized build
also passed; its candidate DLL SHA-256 is
`f274016f75f400025cad9f585744039d54091a0475d94ecebfdf568de5840eff`.
All 33 shader-registry tests passed through the forced native x86 Microsoft
`d3dcompiler_47.dll` artifact
`b35b96b1eb5539a3748b98643172681f9b74d0ec726b05f8c2c248c10888e9a5`,
including every registered PBR variant. Startup, visual, and vendor runtime
evidence are recorded only when completed.

This is a static candidate, not runtime closure. The exact release artifact
still requires three BaseObjectSwapper cold starts, reset/alt-tab acceptance,
Pip-Boy and canopy visual checks, the RX 6800 XT control, and the original
NVIDIA exterior A/B with and without DXVK where reproducible. If NVIDIA remains
slow, retain the correctness and bytecode result but do not call it the
performance fix. The complete ownership and acceptance contract is in
`graphics_fnv_omv_nvidia_close_terrain_shader_fix_implementation.md`.

## AMD Fast-Path Regression and Paired Specialization (2026-08-11)

The RX 6800 XT control later reported a definite 5-10 FPS degradation from its
roughly 120 FPS pre-candidate result. This invalidates the earlier assertion
that a runtime supplemental count of zero made the texture path free. Although
the loop executed zero iterations, its declarations, count branch, loader, and
two texture operations remained part of every compiled pixel program and
increased static register pressure.

Repository-compiler evidence makes that delta concrete. The preceding
one-layer/zero-native program occupied 419 instruction tokens, four texture
operations, and 24 temporary registers. The new native-only specialization is
248 instructions, two material texture operations, and 11 temporaries. The
seven-layer/zero-native program falls from the 504-instruction supplemental
shape to a 333-instruction fast shape and removes both supplemental texture
operations. These are compiler facts, not measured GPU-time attribution.

OMV now uses each existing even/odd close-terrain resource pair as two internal
programs. The even handle is the engine-cache-owned fast program. The odd
handle defines `OMV_SUPPLEMENTAL_LIGHTS=1` and is selected by a raw pixel bind
only across a nonempty-payload mode transition. It is restored to fast before
the next engine `SetShaders`, fallback, batch finish, disable, reset, or
resource drop. Both handles must exist before family readiness. Logical and
D3D resource counts remain unchanged, but the 28 formerly aliased odd programs
are distinct compiler inputs, increasing total unique PBR compile groups from
132 to 160.

The supplemental resource is now a 64x1 interleaved RGBA32F texture. Each light
uses adjacent position/radius and color/reserved texels at exact power-of-two
centers. Nonempty draws transactionally own point min/mag filtering and linear
color decode, then restore the exact prior sampler values. The rollback record
is published before the first D3D state mutation so a partial setter failure
remains owned and retryable. The resource owner
compares the incoming logical payload with its complete cached bit image before
serialization, so a repeated payload skips the 1 KiB stack image and
`D3DLOCK_DISCARD` path. Empty draws perform none of this work.

The CPU review also replaces the one-entry light result with a four-entry
direct map whose index folds aligned pointer upper bits, caches the up-to-64
atomic manager publication once per exact render/device/publication epoch,
removes texture identity from the semantic light key, makes equal texture
tracking read-only, and removes per-geometry resource-release attempts while
disabled. All render ownership remains bounded and nonblocking.

One transition-order defect was found during this review: restoring a prior
vanilla fallback after admission could overwrite a newly selected supplemental
pixel shader before submission. Replacement restoration now occurs before
geometry-specific selection and failure rejects the draw. A successful native
fallback also clears the supplemental-active marker.

The native constant selector remains for `6/12/24` rows because ps_3_0 cannot
relative-address the engine c# ABI, and native membership is still read before
cache lookup because the pass exposes no proven mutation generation. These are
documented residual costs, not omitted review items. The full design, metrics,
ownership table, tests, and runtime gates are authoritative in
`graphics_fnv_omv_nvidia_close_terrain_shader_fix_implementation.md`.

This change alters the pre-Deferred preparation footprint: 28 compiler aliases
become distinct inputs. It also adds a fixed render snapshot owner, forced at
the established DeferredInit hook-install boundary so the first draw does not
pay initialization and never touched during plugin/data loading. The accepted
startup baseline remains `9975b2e`; three BaseObjectSwapper cold starts on the
exact release artifact are mandatory before startup safety is claimed. The AMD
control must recover its lost performance within normal run-to-run noise, and
the affected NVIDIA matrix must pass before this work is called the complete
runtime fix.

The complete explicit-target OMV suite passed 468 tests and the supported
release build completed. The reviewed DLL SHA-256 is
`a8e653355240a6295c52440f6a4ba25487b7fa0d51909d97fc245756e030a4c0`.
The forced native x86 Microsoft `d3dcompiler_47.dll` sweep also compiled all
162 logical templates (160 unique compiler inputs) successfully in 200.48
seconds. A PE comparison against the installed preceding AMD-regressing test
artifact found unchanged imports, exports, TLS shape, and delay-import status,
with a 12,288-byte `SizeOfImage` increase; the exact section deltas and artifact
identities are recorded in the implementation document. That predecessor is
not the accepted startup baseline, so this static footprint evidence does not
waive the three-cold-start gate.
This evidence closes static integration only; the startup, image, AMD, and
NVIDIA runtime gates above remain open.

## Mod-Agnostic PPLighting Slot Closure (2026-08-14)

Status: implemented and focused-test accepted in source on 2026-08-14; runtime
startup, visual, compatibility, and performance acceptance remain open.

The supported executable is PE32 x86 with image base `0x00400000` and SHA-256
`42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`.
Focused radare2 inspection corrects an important vtable distinction and closes
the safe slot contract:

- `0x010AF2F8` is the base selector vptr written by base constructor
  `0x00B79B00`; it is not the final PPLighting vptr and must not be patched for
  PBR selection;
- generic shader lookup `0x00B55560` uses the cache at `0x011F9548`; case 4
  constructs the PPLighting selector through `0x00BD4750`, so its cache slot is
  `0x011F9548 + 4 * 4 = 0x011F9558`;
- `0x00BD4750` allocates `0x12C` bytes and calls derived constructor
  `0x00BD44C0`;
- `0x00BD44C0` calls the base selector constructor and then writes derived
  vptr `0x010BC070` before constructing its material arrays;
- vtable address `0x010BC070 + 0xF4 = 0x010BC164` contains
  `BSShader::SetShaders @ 0x00BE1F90`;
- setup dispatcher `0x00B99390` receives the current selector and pass index.
  At `0x00B99479..0x00B99482` it loads virtual slot `+0xF4`, pushes the pass
  index, restores the selector in `ECX`, and calls the slot. This proves the
  current OMV type `unsafe extern "thiscall" fn(*mut c_void, u32)`;
- the selector's existing PPLighting vertex/pixel arrays and pass identity
  contracts therefore remain available without intercepting the other shader
  families that also share the common `0x00BE1F90` implementation;
- teardown `0x00B54280` decrements and nulls the global selector cache at
  engine shutdown. The committed hook and predecessor publication must be
  retained for process lifetime and must not dereference the object during
  teardown.

At `DeferredInit`, the implementation reads the live index-4 selector from
the current vptr and executable `+0xF4` predecessor, and install through the
ownership-aware pointer-slot primitive. Capture the pointer actually present
in the live slot so a compatible cloned vtable chains correctly. A missing
selector, unreadable slot, invalid predecessor, or compare-exchange mismatch
blocks PBR selection only.

This intervention deliberately narrows interception from every shader class
sharing `0x00BE1F90` to the PPLighting family that owns OMV object, LandLOD,
terrain-fade, and close-terrain replacement contracts. It preserves the
existing temporary wrapper-handle override around exactly one predecessor call
and leaves the engine render-state cache authoritative. It does not authorize
entry-hook fallback, module detection, D3D getter-based admission, or mutation
of the selector object's lifetime.

The source migration also chains the two `SetShaderPackage` callers at
`0x004DB187` and `0x004DCB9D` in the same ownership transaction as the
validated lifetime patch, removes `CreateVertexShader`/`CreatePixelShader`
interception, and replaces provider-filename terrain admission with a bounded
probe of the exact wrapper rows, stage vtables, native handles, and package/SLS
contracts OMV consumes. A shader reload repeats that functional probe.

The Diagnostics tab reports PBR selection, texture mirror, package, terrain,
and geometry independently. Captured predecessor module/address labels are
evidence only; module identity cannot enable, disable, or select any PBR path.
The BaseObjectSwapper cold-start gate and affected NVIDIA/AMD runtime matrix
remain required for this pre-Deferred-footprint-changing artifact.

The containing 2026-08-14 source state passes all 37 explicit-target shared
hook tests, all 643 explicit-target OMV tests, the optimized OMV build, and the
complete supported FNV release build. These results prove static integration,
not startup safety, image correctness, or delivered performance.

## Global selector invalidation and rejected broker candidate (2026-08-17)

A rejected compatibility candidate made the complete PBR readiness edge depend
on writing `0x011FFE2C`, FNV's process-global last-selector comparison cache.
That cache participates in dispatch across shader families. Invalidating it to
repair one asynchronous PPLighting transition forced unrelated re-evaluation,
added process-memory validation on a presentation path, and allowed one failed
write to leave the published PBR gate permanently false. The observed result
was broken PBR alongside sky/effect regressions and degraded responsiveness.

Production PBR again uses its proven family-local contracts only: the live
PPLighting `SetShaders +0xF4` slot, the shared engine `SetTexture +0xDC` mirror,
temporary wrapper-handle override around the captured predecessor, and the
renderer geometry boundary. It contains no process-global selector-cache write
or manual call into shared selector dispatch. A future readiness mechanism must
derive from a family-local owner or exact draw-scoped classification; it must
not invalidate global engine state.

The remainder of this section records a later broker candidate that was also
rejected by the installed runtime matrix documented below; it is not the
production ownership model.

That candidate made PBR and sky share one material broker at geometry submission. Exact pending
sky ownership excludes PBR for that draw; otherwise PBR prepares once and its
returned scope is finished after the native submission. This leaves PBR's
batch-scoped object/LandLOD/TerrainFade state and close-terrain restoration
semantics unchanged while making cross-family priority and rollback explicit.

PPLighting and texture-slot diagnostics separately report activation, current
direct ownership, and observed detour invocation. Displacement by a later owner
is diagnostic evidence, not an automatic disable, because a cooperative owner
can preserve OMV in its predecessor chain. The runtime still fails the affected
draw to vanilla when its functional PBR contract is unavailable.

The package capability now reports current ownership of both proven
`SetShaderPackage` callers. A displaced package caller remains unverified:
package transitions are intentionally rare, so absence during one diagnostics
interval cannot prove that a cooperative chain is broken. The exclusive
package-lifetime opcode is different: its exact byte has no chainable
predecessor, so failed verification is reported as `lost` and the package/PBR
feature cannot be called healthy. Shader reload continues to re-probe the
actual wrapper rows, stage vtables, native handles, package lifetime, and SLS
eye-position publication. No provider filename or load-order identity
participates.

Invocation evidence is generation-scoped rather than a permanent per-draw
counter. Each PPLighting and texture route performs relaxed loads and at most
one relaxed store per requested diagnostics interval, then returns to load-only
operation. This removes the previous unconditional atomic read-modify-write
cost from geometry-heavy scenes while preventing an invocation observed hours
earlier from proving present-day reachability.

Behavior tests cover exclusive material selection and paired restoration. Full
acceptance additionally requires object, LandLOD, TerrainFade, close terrain,
native sky coexistence, shader reload, reset, and measured NVIDIA/AMD playtests;
static tests cannot prove the final PBR pixels.

The containing compatibility candidate passes all 702 explicit-target OMV
tests and doc tests and the supported optimized OMV build. This establishes
static package/slot/material integration only; the installed Atom and shader
loader matrix must still prove visible PBR continuity and frame pacing.

## Exact sky/PBR geometry arbitration (2026-08-17)

The first shared material broker still allowed shader-state publication to
cross a geometry boundary. Sky's UpdateConstants observer stored indices,
object type, and native shader handles but no geometry identity. The next
RenderTriShape/RenderTriStrips callback could therefore claim the publication
even when it submitted a PPLighting object. That draw skipped PBR and could
receive sky state; the later real sky draw then had no valid publication. This
is a source-proven ownership defect and a credible cause of the installed
missing-PBR/native-sky interaction, but final pixel attribution remains open
until runtime acceptance.

The correction moves `0x011F91E0` out of PBR-private engine contracts and into
the shared material module. It is the single current-geometry source for sky,
PBR selection snapshots, object-fade diagnostics, and optional selector
telemetry. Deferred geometry installation validates the fixed global. Hot
callbacks perform two pointer loads plus low/null rejection and do not add a
memory query, D3D readback, allocation, lock, log, or selector mutation.

Sky now release-publishes an exact geometry pointer, render epoch, generation,
shader indices, object type, and native pair. The consumer claims one stable
generation only when the geometry and epoch match. A different geometry is
`Unclaimed` and retains normal PBR evaluation. Exact sky with unavailable
replacement state is `OwnedVanilla`: it uses native sky and still excludes PBR.
Exact successful replacement is `OwnedReplacement` and restores its native
pair after the draw. Mismatch does not consume the token; epoch transition,
reset, disable, and Present cleanup expire it.

Sky identity publication is independent of replacement enablement and pair
support. Disabled native sky and an unknown native sky pair publish a
classification-only descriptor with no replacement handles; exact geometry
still resolves to `OwnedVanilla`. This prevents a configuration switch or a
new third-party sky variant from exposing genuine sky geometry to PBR.
Deferred startup validates the shared current-geometry global before either
material observer becomes resident. Failure leaves both material replacements
disabled while the rest of OMV remains available.

Do not repeat:

- Do not classify material ownership from shader state without exact draw
  identity.
- Do not duplicate the current-geometry global or independently reconstruct it
  in PBR and sky.
- Do not make sky replacement success the condition for excluding PBR from
  real sky geometry.
- Do not clear a same-epoch sky publication merely because an unrelated
  geometry reached the shared renderer first.

Focused tests cover unrelated geometry followed by exact sky, exact
native-fallback exclusion, disabled/unsupported classification-only ownership,
superseding publications, epoch expiry, and single-consumer claims. Complete
PBR variants, performance budgets, the OMV suite/build, and the installed
object/LandLOD/TerrainFade/close-terrain/sky matrix remain mandatory. Static
ownership tests cannot prove visible PBR.

The containing implementation passes all 708 explicit-target OMV tests,
formatting, and the complete supported release build. Strict workspace-style
OMV Clippy remains blocked by the crate's existing warning backlog; no warning
reported in the exact material modules. Artifact and startup-footprint evidence
is recorded in `graphics_fnv_atmosphere_startup_crash_errata.md`. Runtime image
correctness and responsiveness remain awaiting the installed matrix.

## Runtime rejection of the shared material broker (2026-08-17)

The required installed matrix rejected the exact-geometry broker above. With
the matching Atom and OMV artifacts, PBR remained visually absent even though
the log reported complete cache preparation, wrapper adoption, selector and
texture hooks, terrain readiness, and reactivation after an in-menu off/on
test. Therefore the broker's static identity tests and activation messages did
not establish a successful final material result.

The broker and its `0x011F91E0` shared geometry accessor are removed from
production. Renderer geometry hooks again use the last accepted ordering:
prepare PBR, prepare native sky, submit the captured predecessor, restore sky,
then finish the PBR scope. PBR's PPLighting selector, texture mirror, package
lifetime, shader records, replacement resources, object admission, and terrain
families are otherwise unchanged from commit `1dac8a2`. No new selector write,
driver readback, per-draw lock, allocation, or cross-effect state source is
introduced.

This rollback is deliberate architecture, not a claim that the old ordering is
universally sufficient for future material mods. It restores the only OMV PBR
path with prior load-to-gameplay evidence and removes an unaccepted cross-family
ownership rewrite. Atom compatibility is handled at Atom's complete camera
route by posing both native camera identities, so PBR does not need to know a
camera mod exists.

The preceding broker sections remain as rejected-design evidence and must not
be read as the current implementation. Any future material arbitration change
needs a captured runtime draw trace that proves successful object, LandLOD,
TerrainFade, close-terrain, and sky pixels before it replaces the accepted
boundary again.

The restored candidate passes all 699 explicit-target OMV tests and the
supported five-crate release build. Its `omv.dll` identity is 12,862,364 bytes,
SHA-256 `b158b52ba8e1e1606cf69b77c7277848a85351f1555f0ff35f69cf581ebbf77a`.
Visible PBR remains an installed playtest gate.

## Common selector caller correction after runtime rejection (2026-08-17)

The installed rollback above still produced no visible object or terrain PBR.
Its runtime log contained no first-bind message for any PBR family, despite
reporting 162 cached programs, 101 adopted wrappers, functional terrain, and an
active PPLighting slot. This separates resource readiness from draw admission:
the selection callback itself was not a reliable process-wide boundary.

The old installation read cache index 4 at `0x011F9558` and changed the live
object's `+0xF4` vtable slot. That reaches every selector only while all
PPLighting instances share that vtable. The draw dispatcher instead obtains
the actual selector from `geometry + 0xC0`; a compatible component may give
that instance a cloned vtable without changing the cached object's vtable.
An active slot on the cached object therefore does not prove that draw-time
selector setup invokes OMV. This conclusion combines the executable dispatch
with the observed absence of all PBR admissions; the precise third-party
vtable owner remains intentionally irrelevant.

The common setup edge is the direct call at `0x00B99539` from
`0x00B994F0` to `0x00B99390`. The caller has already published the current
pass entry at `0x011F91E0`. The callee invokes the actual selector's `+0xF0`
and `+0xF4` methods, then publishes the last pass and selector. Radare2 proves
this is the only call to `0x00B99390` and that its ABI is
`cdecl(u32 pass, void *selector) -> void`.

OMV now chains that direct caller and invokes its captured predecessor first.
This preserves every live selector-specific owner and any entry detour it
calls. Only after the complete predecessor returns does OMV classify the
current PPLighting pass. For an admitted family it temporarily exposes the
replacement handles and runs the exact cache-owning tail used by native
`BSShader::SetShaders`: live `NiDX9RenderState` vertex `+0x8C` followed by
pixel `+0x7C`, each with the save-previous argument set to zero. This makes OMV
the final engine-cache owner for that pass.
Calling either `0x00BE1F90` or the live selector `+0xF4` a second time is
forbidden. NVR-style reference code entry-detours `0x00BE1F90`; re-entry would
run selector policy again and could overwrite the final pair.

The binding fields remain vertex `+0x34` and pixel `+0x2C`, as proven in
`analysis/ghidra/output/perf/graphics_fnv_pbr_shader_handle_getter_setshaders_contract_audit.txt`.
The common setup and draw sequence is proven in
`analysis/ghidra/output/perf/graphics_fnv_pbr_pplighting_selector_vtable_draw_identity_bridge_audit.txt`.
The correction does not write the global selector cache, hook shader creation,
read D3D state for admission, allocate, lock, or inspect another module.

The supported-target Atom and OMV library suites, including all shipped PBR
and native-sky shader compilation and output-property checks, pass. Those tests
prove bytecode and bounded native state contracts, not visible PBR. The change
remains an unaccepted candidate until the installed matrix shows object,
LandLOD, TerrainFade, and close-terrain PBR first-bind logs and visible output.

### Save-load stack-corruption correction

The first installed build of the common-caller correction crashed on the first
eligible exterior draw after loading a save. The crash log contained live
`NiD3DVertexShader`, `NiD3DPixelShader`, and SpeedTree geometry identities, but
the instruction pointer and stack were corrupt before any PBR first-bind log.

The final binder had declared the render-state vertex and pixel setter slots as
one-argument `thiscall` functions. Raw executable code proves both setters have
two stack arguments. Pixel setter `0x00E88870` reads the shader at stack `+4`,
reads the save-previous flag at `+8`, and returns with `ret 8`. Vertex setter
`0x00E90E00` has the same stack contract. Native `BSShader::SetShaders @
0x00BE1F90` pushes zero before obtaining the wrapper handle, then pushes that
handle before calling the setter. The exact ABI is therefore
`thiscall(render_state, shader_handle, u32 save_previous)`, with zero for the
normal bind.

Calling either setter with only the handle let its `ret 8` consume one word of
the caller's frame. The two consecutive vertex/pixel calls deterministically
corrupted control flow; pointer checks could not make that ABI mismatch safe.
OMV now passes the required zero argument to both calls. Rust tests and HLSL
tests cannot execute these FalloutNV.exe virtual calls, so installed save-load
and first-world-draw coverage remains mandatory behavioral acceptance.

## Batch-flip visibility corrections (2026-08-25)

A captured runtime session (`omv-latest.log`, 2026-08-25) proved three silent
fail-closed paths while the owner reported intermittent object brightness
changes and terrain patches without expected shading:

- `LandLOD PBR kept vanilla: missing_sampler_mask=0x0010` — stage `s4`
  (`LODParentTex`) unbound at admission, flipping distant terrain between PBR
  and native across batches.
- One early `CloseTerrain PBR kept vanilla: engine ownership of supplemental
  sampler s14 is unknown`.
- No object-admission failure lines at all, although production mode evaluates
  every batch through the same fail-closed gates.

### Object admission rejections are now visible

Every object batch rejection reason emits exactly one process-lifetime warning
stating that later batches retry automatically: sampler-mirror unknown/null,
wrapper-handle mismatch, device-generation mismatch, missing replacement
resource, D3D state loss, table identity failures, unsupported pairs, and the
pass-entry terrain classes that ordinary non-object PPLighting rows produce.
Two additional one-shot lines cover a ready contract whose exact SLS row lost
its eye-position flag and a failed temporary handle swap around the original
`SetShaders`. The once-per-reason bound keeps geometry-heavy scenes free of
per-draw logging; detailed diagnostics remain the exhaustive record.

### Texture-mirror warmup priming

After tracking starts or any reset, all sixteen mirror slots are unknown, and
unknown rejects replacement identically to a missing texture. Whole batches
therefore rendered native until the engine happened to rebind every stage
through the observed path. The tracker now arms one bounded priming cycle on
that transition. At the established Present boundary — never during geometry
submission — each still-unknown slot receives one authoritative `GetTexture`
observation and becomes known-bound or known-null. Slots already published by
the SetTexture hook are never overridden, draw-path admission remains
read-only, and a failed observation records known-null safely because real
device loss advances the device generation and resets the tracker first. This
is the module's single deliberate readback exception; the no-readback rule for
draw paths is unchanged.

### Eye-position flags refresh on package transitions

The SLS eye-position flag table refreshed on a fixed 240-frame cadence. A
shader-package transition that rebuilt that table without the flag bits could
silently disable object classification for up to 239 renders. Both proven
`SetShaderPackage` callers now request one immediate republication; the fixed
cadence remains the fallback. The decision helper honors the request ahead of
interval boundaries and not-ready states.

### Decal isolation and texture lifecycle

The 2026-10-11 static decal audit found two ownership gaps in OMV. The owner
reported transparency and wrong-texture symptoms without logs or affected
assets. The gaps are source/binary findings; attribution of either reported
image to them remains unresolved.

Native shader reload at `0x00B557D0` invokes selector reinitialization.
PPLighting's vertex loader at `0x00B71BF0` releases an old group-C wrapper and
stores its replacement at `0x00B741CC`. Pixel wrapper destruction at
`0x00BE0AF0` likewise frees the wrapper and releases its D3D handle through
`0x00E89970`. A wrapper address therefore cannot establish a shader family or
lifetime across reload. OMV's side-table hit previously bypassed live table
validation, and adoption refused to replace already-known metadata. A reused
address could retain an unrelated PBR template identity.

Object admission now verifies that each record still occupies its exact live
PPLighting slot: vertex group C at `0x011FDE5C` (0x67 entries), pixel group B
at `0x011FDB08` (0xA0 entries). A stale hit is classified again from current
membership, and adoption replaces changed stage/template/table metadata. No
stale-record fallback is admitted. Known package transitions retire pending
draw ownership before their predecessor can release wrappers, then clear the
side table and index maps. Live membership checks also cover selector reloads
which bypass those package callsites. Checks use bounded CPU reads at selector
admission, without D3D readback, allocation, or new shader-creation hooks.

The verified NiDX9RenderState texture contract is:

| Live vtable offset | Native method | Effect |
|---:|---|---|
| `+0xD8` | ClearTextureList, `0x00E889B0` | Zero all sixteen CPU cache entries; no D3D unbind. |
| `+0xDC` | SetTexture, `0x00E88A20` | Update cache and bind when the requested identity changes. |
| `+0xE4` | RemoveTexture, `0x00E88A60` | Clear and physically unbind every cache entry matching a nonnull texture. |

The pointer cache occupies `+0x10A0..+0x10DC`; the device is at `+0x10F8`.
NiDX9TextureData destruction at `0x00E8A2B0` calls RemoveTexture before releasing
its COM texture. Both removal and cache clearing bypass the existing
SetTexture observer, leaving its known-bound identities stale. OMV now chains
all three live slots, preserving their captured providers and exact thiscall
ABIs. Tracking readiness requires the complete observer group. The new hook
owner is allocated only during deferred installation behind a zero-initialized
pointer mailbox; it remains resident with the provider chain. Configuration,
presets, TLS, and plugin-load preparation are unchanged. This preserves source
phase ownership; startup behavior has not been run.

Removal snapshots the matching native cache stages before forwarding, then
publishes known-null for exactly those stages before the destroying caller can
release the texture. Comparing only mirror identities would be incorrect:
cache clearing can leave a device-bound resource absent from the native cache.
Cache clearing instead marks observations unknown and rearms Present priming.
It first restores any borrowed terrain s14 state. A failed restore retains its
rollback identity and active marker until restoration or a device-generation
transition, so priming cannot mistake OMV's borrowed texture for engine state.
Removal also retires a matching active s14 rollback identity even if a prior
cache clear removed its CPU entry: D3D retains OMV's borrowed resource there,
so it cannot keep the old engine texture alive. The resulting rollback is null
before the native owner releases that texture, and restoration clears the
borrowed binding or retains a safe null retry if the device is unavailable.
Required object sampler masks now participate in the same removal/recovery
admission notifications as terrain; removed resources cannot leave a batch's
earlier successful admission cached.

Dedicated native GDECAL uses sampler s1, atlas PS c15, and VS c31 fade; it is
outside the live PPLighting table contract. Its native shaders remain unchanged
(`analysis/shaders_disasm/shaderpackage007/GDECAL.pso.dis`, `GDECAL.vso.dis`,
and `GDECALS.vso.dis`). Pixel output multiplies sampled alpha by squared fade.
Shader loading at `0x00BCB4D0` precedes [pass setup at
`0x00BCB7F0`](../analysis/radare2/output/omv_geometry_decal_blend_20261228.txt).
Both passes select DESTCOLOR/INVSRCALPHA blending,
alpha test GREATER with reference zero, and no depth write. Constant setup at
`0x00BCBCE0` selects one of four atlas quadrants from property byte `+0xC0`;
values above three skip updating c15. No OMV writer to that property byte was
found. Invalid native atlas input, mod attribution, affected decal subtype,
and game-only image correctness remain unresolved; none authorizes changing
the native atlas or fade equations.

The existing real-D3D9 tracker test exercises removal-mask publication, unknown
cache invalidation, unchanged device bindings, reprime, and retained rollback
identity through production Rust. Native vtable forwarding, wrapper reuse,
decal composition, and startup remain game-only and were not run. The prior
priming behavior passed unchanged; it does not reproduce the owner's decal
report or substitute for the native lifecycle evidence above.

### Close-terrain draw matrix sample

Admitted close-terrain geometries increment one of twenty-eight zero-init
buckets indexed by texture count, supplemental-payload mode, and engine row
parity. With detailed diagnostics configured, Present emits a few summary
lines at a fixed interval. These counts decide how far the canopy-shadow
design must cover payload-carrying odd rows from measured runtime weight
instead of assumption.

### Runtime acceptance still open

Static qualification for these corrections: focused regressions (real-D3D9
priming behavior, once-per-reason semantics, matrix indexing/emission gating,
refresh-request truth table), the complete explicit-target OMV suite, and the
optimized OMV build. Game-only behavior remains unproven until an installed
playtest exercises object batches across camera movement, a shader reload,
and a device reset, then confirms that rejection lines identify the reported
blink mechanism and that no new flip class appears.

## Black terrain with an incomplete constant producer (2026-09-25)

Status: a correction candidate exists in the working tree; completion and full
offline qualification remain outstanding. The owner reports
black terrain with PBR enabled, normal terrain when only PBR is disabled, and
apparently unaffected object PBR. Close versus distant coverage was not
specified. The current record does not prove the failing draw's register
values or identify depth activation as the cause.

### Direct evidence

The preserved session is `.reports/omv-2026-09-25-black-terrain.log`.
It records successful single-sample acquisition without renderer reset,
complete PBR shader-cache preparation, and active object, close-terrain,
TerrainFade and LandLOD replacements. Close terrain first admits C[100]/B[108],
three textures and zero native point lights. Shader warmup alone cannot explain
that admitted draw. The session contains no terrain constant-register capture.

The active MO2 Default profile disables both `Vanilla Plus Terrain` and its
texture package. The session independently reports that its DLL is absent,
while the shader loader is present. Older preserved September sessions report
the terrain provider present. This is an observed environment difference,
not authorization to change the user's mod list or use a filename as an ABI
capability test.

OMV's `engine_contracts::probe_terrain_contract` tests eye-position publication,
package lifetime and `hooks::probe_terrain_shader_contract`. The latter only
checks native row bounds, wrapper stage identity and non-null shader handles.
It never establishes the additional terrain constant producers. The log's
`Functional terrain contract available=true` therefore overstates the proven
contract. Ordinary native wrappers can pass the same test.

The source-level consumer/producer mismatch in the reported version is concrete:

| Consumer | Required input | Reported version publication |
|---|---|---|
| Close terrain | Pixel c32/c33 material-specular availability | VPT's `LandSpec` extension; OMV does not upload it |
| Close terrain | Pixel c36/c37 full fog parameters and color | VPT's `StandardFogParams`/`StandardFogColor` extensions; OMV does not upload them |
| Lit close terrain | Pixel c39..c62 colors, c63..c86 positions/radii, c88 count | VPT's expanded point-light staging; OMV's supplemental path excludes native-pass identities |
| LandLOD and TerrainFade | Pixel c38 `LandLODSpec` | VPT extension; independent family semantics must be retained |
| All terrain replacements | Pixel c89/c90 user controls, plus c91 for close-terrain supplements | Explicitly uploaded by OMV |

`LandHeight` is declared at c34/c35 but is not consumed by the current close
shader. Do not introduce an unrequested parallax feature as part of this repair.
Close-terrain material shading uses the sign of each `LandSpec` component;
it does not consume the original exponent magnitude.

The read-only VPT source at
`.research/fnv-vanilla-plus-terrain-main/VanillaPlusTerrain/main.cpp` explicitly
adds these entries in `InitShaderConstants`, stages lights in `UpdateLightsAlt`,
and enables/updates material and fog entries in `UpdateToggles`. Shader files
and matching wrapper rows alone do not supply those CPU producers.

The supported executable's original `0x00B7E430` registers different native
maps. Its vertex map has full fog vectors at c14/c15 from
`0x011FA280/0x011FA290`; its pixel map has separate native fog entries at
c14/c15 from `0x011FD8C4/0x011FD8D4`. Neither is proof of the replacement's
pixel c36/c37 values. The complete authoritative map is in
`analysis/ghidra/output/perf/graphics_fnv_pbr_close_terrain_constant_register_contract_closure.txt`.
The [radare2 follow-up](../analysis/ghidra/output/perf/graphics_fnv_pbr_terrain_pixel_fog_radare2_audit.txt)
reconfirms the native pixel mapping. The executable identity remains
SHA-256 `42fee7d6cd74e801372aa89c8f71c974cebd3c20ec9ad43d1465b8fa9646b49c`,
PE32, image base `0x00400000`.

The close-terrain pixel shader computes its final fog blend directly from
c36/c37. Without an established producer, that result depends on unwritten or
previous-draw values. The object path does not consume those terrain-specific
registers. This proves the admission/ownership defect and explains the family
asymmetry; attribution of the exact black pixels to a particular register value
remains unverified. Do not assert that c36/c37 were zero, or that the recent
depth pass overwrote them, without direct evidence.

### Durable correction plan

1. **Own a complete terrain input contract.** Replace the single wrapper-based
   availability bit with explicit readiness for each family's consumed
   geometry, material, fog and light inputs. Keep the existing shader-row,
   sampler, exterior and device-generation requirements. Resource readiness
   and producer readiness are separate. A missing producer must be reported
   accurately; rejecting the replacement alone is containment, not completion
   of the requested terrain fix.
2. **Supply missing inputs inside OMV.** Introduce a focused terrain-input
   owner beside `constants.rs` and `terrain_lights.rs`. At the existing
   geometry submission boundary, after native setup, obtain the current
   material flags, full fog vectors and point-light payload from proven native
   producers. Upload only the terrain replacement's required registers before
   submission. A compatible extended producer may remain the source when its
   actual data contract is proven; do not identify it by DLL name, version or
   byte signature. Do not add a reset, rebuild native UI, change MSAA policy,
   or change terrain/user lighting controls.
3. **Preserve material and light semantics.** Close terrain, TerrainFade and
   LandLOD need distinct adapters. Do not reinterpret native packed flags as
   VPT exponent arrays or reuse one family's specular rule in another. Native
   pass membership is not proof that c39/c63 were uploaded: publish those
   lights before excluding their identities from supplemental recovery.
   Preserve native ordering, coordinate transforms, all 24 light slots,
   RGB-only visibility, existing layer blending and supplemental fast paths.
4. **Keep publication tied to the current draw.** Shader setup can cover more
   than one geometry. Bind the input snapshot to the actual geometry/pass and
   renderer generation, with no retained unowned engine pointers. Preserve
   native shader-cache ownership and restore any temporarily overwritten
   constant range on failure or return to a native consumer. Reset, shader
   reload, runtime toggles and device replacement invalidate the appropriate
   producer/resource generations. Use existing bounded caches; add no
   per-draw allocations, blocking locks, shader compilation or broad readback.
5. **Prove the pixel result and integration separately.** Before production
   changes, construct a failing offline regression through the shipped
   terrain shader and actual production input upload path with binary-backed
   inputs. Unknown stale register contents are not a valid oracle. Once the
   adapter exists, exercise valid black fog as well as ordinary colored fog,
   specular flags, zero/6/12/24 lights, one/seven layers, canopy companions,
   native/supplemental membership and object-to-terrain transitions. Run the
   same real-D3D9 terrain draw before/after the production INTZ adoption and
   snapshot transactions to check state preservation independently of this
   producer defect. Include TerrainFade and LandLOD rather than treating
   close-terrain success as coverage for both. Qualify all production variants
   and budgets, the OMV suite, supported 32-bit release build and diff checks.

### Candidate ownership and remaining completion work

The [native input-owner audit](../analysis/ghidra/output/perf/graphics_fnv_pbr_terrain_input_owner_radare2_audit.txt)
closes the selected native adapter's sources. Material data uses the property
texture count at `+0xA8`, normal-texture array at `+0xB0`, exponent-array pointer
at `+0xC4` and alpha-availability-array pointer at `+0xCC`. The exponent data is
an array of bytes behind a pointer, not inline flags. Scene selection supplies
the live fog property and its complete fog vectors. Native geometry-light
membership belongs to the BSRenderPass published at `0x011F91E0`; the shader
pass at `0x0126F74C` has a different layout and cannot serve that purpose.
The candidate corrects both terrain consumers to use the geometry pass and
requires its geometry pointer to match the current callback.

`terrain_inputs.rs` now captures owned material/fog/light values for close,
fade and LOD terrain. `terrain_lights.rs` supplies the native ordered payload
before supplemental exclusion, preserving zero-RGB native slots. The draw
scope journals only overwritten constant ranges and restores them around
native fallback and subsequent consumers. No native producer pointer is kept
after submission. Resource readiness and per-draw input readiness are now
distinct in admission and reporting.

Focused HAL tests have executed the shipped terrain shader families, material
flags, fog endpoints, native light capacities and supplemental companions.
Additional tests execute actual input publication/restoration and the real
depth adoption/snapshot transaction between terrain draws. These are shader
ABI and state-preservation evidence, not a replay of the owner's unknown
stale register contents or an accepted gameplay image.

Finish the candidate by auditing all success, rejection and return paths;
avoid constant queries when native inputs are already unavailable; report
upload failures as well as capture failures; and bound restoration-error
logging through the existing failure latch. Preserve c32/c33 object-PBR cache
coherence, gap registers, native light ordering, all terrain families and all
user controls. Reconfirm shader reload, device loss and runtime-toggle
ownership against the existing hook lifecycle. Then run the complete shader
variant/budget checks, affected suites and supported release build together
with the depth-coordinate correction.

The owner-reported PBR-only failure remains the game-only behavioral
requirement under the OMV exception. Gameplay is not an agent gate. The
[integrated correction plan](graphics_fnv_portable_depth_transport.md#integrated-correction-plan)
orders the remaining work and its offline acceptance boundaries.
