# Oh My Vegas!

A graphics mod for **Fallout: New Vegas** and **Tale of Two Wastelands**.
Part of [Psycho](../README.md). Short name: OMV.

## Features

- Physically based (PBR) materials and a new sky
- Dynamic point-light shadows, plus experimental sun shadows
- Ambient occlusion
- Volumetric fog, light shafts and sun rays
- Bloom and color grading with 42 built-in looks
- Depth of field and motion blur
- Temporal anti-aliasing, with FXAA, NFAA, AXAA, DLAA and SMAA as options
- Your own HLSL screen shaders

Every effect can be turned on, off and tuned in game.

## Requirements

- [xNVSE](https://github.com/xNVSE/NVSE)
- A Direct3D 9 GPU with Shader Model 3.0
- `d3dcompiler_47.dll`, which Windows 10 and 11 already include. Versions
  `46`, `43`, `42` and `41` also work.

## Installation

Install `omv-nvse-<version>.zip` with your mod manager, then start the game
through xNVSE.

## Usage

Press `Insert` to open the menu. Changes apply immediately and are saved to
`Data/NVSE/plugins/omv/omv.toml`. The menu also has presets and a diagnostics
view.

To use your own shaders, put `.hlsl` files in
`Data/NVSE/plugins/omv/shaders`. OMV picks up new and changed files while the
game runs.

## Compatibility

- Not compatible with New Vegas Reloaded.
- Works with or without Fallout Shader Loader, Vanilla Plus Terrain and LOD
  Flicker Fix.

## Troubleshooting

OMV writes `omv-latest.log` to the game folder. It shows which effects started
and why any did not. To find the cause of a visual problem, turn effects off
one at a time in the menu.

When [reporting a problem](https://github.com/acidpointer/psycho/issues),
attach the full log, a screenshot and your `omv.toml`.

## Credits

The PBR, sky and shadow shaders are based on New Vegas Reloaded by Alenet and
contributors, reworked for OMV. Other adapted shaders, including
[SMAA](https://github.com/iryoku/smaa), are listed with their licenses in the
[third-party notices](THIRD_PARTY_NOTICES.md).

## Development

```bash
cargo build --release --target i686-pc-windows-gnu -p omv
cargo test --target i686-pc-windows-gnu -p omv
```

The tests compile every shader and run through Wine.

| Path | Contents |
|---|---|
| `src/` | Plugin source |
| `shaders/embedded/` | Shaders built into `omv.dll` |
| `shaders/runtime/` | Shaders shipped as loose files |
| `luts/` | Color grading looks |
| `config/omv.toml` | Default settings |

Design and engine notes are in [`docs/`](../docs/README.md).
