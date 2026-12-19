# Psycho

Engine fixes, graphics and gameplay mods for **Fallout: New Vegas** and
**Tale of Two Wastelands**.

Psycho is a set of independent mods. Install only the ones you want.

| Mod | What it does |
|---|---|
| **Psycho Engine Fixes** | Fixes crashes and speeds up memory, loading and streaming. Repairs fullscreen, Alt-Tab and cursor issues. |
| **Engine Fixes Helper** | Optional in-game dashboard for Engine Fixes. Press `F10`. |
| **[Oh My Vegas!](omv/README.md)** | Modern graphics: PBR materials, shadows, ambient occlusion, volumetric fog, depth of field, motion blur and anti-aliasing. Press `Insert`. |
| **Atom** | Gameplay overhaul: input, first- and third-person cameras, physical ballistics and loot rules. No ESP. |

## Requirements

- Fallout: New Vegas `1.4.0.525`. TTW works, as it runs on the same game.
- [xNVSE](https://github.com/xNVSE/NVSE) for Oh My Vegas!, Atom and the Helper.
- Oh My Vegas! also needs a Shader Model 3.0 GPU and `d3dcompiler_47.dll`,
  which Windows 10 and 11 already include.
- Atom's settings menu needs MCM Extender.

## Installation

1. Download the archives you want from
   [Releases](https://github.com/acidpointer/psycho/releases).
2. **Engine Fixes:** extract `psycho-engine-fixes-<version>.zip` into the game
   folder, next to `FalloutNV.exe`.
3. **Everything else:** install with your mod manager like any other mod.
4. Start the game through xNVSE as usual.

> [!IMPORTANT]
> Engine Fixes loads through `dinput8.dll` in the game folder. Only one file
> with that name can be there. If another mod already uses it, back it up
> first.

To uninstall, remove the files you installed.

## Settings

The defaults suit most players.

| Mod | Where |
|---|---|
| Engine Fixes | `syringe/psycho_engine_fixes.toml` in the game folder, or `F10` in game with the Helper |
| Oh My Vegas! | `Insert` in game |
| Atom | MCM Extender menu |

After editing a file, restart the game. Change one setting at a time when
looking for a problem.

## Compatibility

- Oh My Vegas! is not compatible with New Vegas Reloaded.
- Oh My Vegas! works with or without Fallout Shader Loader, Vanilla Plus
  Terrain and LOD Flicker Fix.
- Atom has no ESP or ESM and takes no load-order slot.
- Engine Fixes and lStewieAl's Tweaks: set `bMisc = 0` under `[Inlines]` in
  `nvse_stewie_tweaks.ini`. Otherwise Stewie's Tweaks takes over decompression
  of plugin records, and the Helper shows Faster decompression as not
  running. The game works either way. That switch also turns off Stewie's
  other small code inlines.

## Reporting a problem

[Open an issue](https://github.com/acidpointer/psycho/issues) and attach the
full log from the game folder:

| Mod | Log |
|---|---|
| Engine Fixes and Helper | `psycho-engine-fixes-latest.log` |
| Oh My Vegas! | `omv-latest.log` |
| Atom | `atom-latest.log` |

Also attach `CrashLogger.log` if the game crashed, and say what you were doing.
For graphics problems, add a screenshot.

If you suspect Engine Fixes memory handling, set `allocator = 1` in its
settings file and try again.

## Building from source

You need Rust with the `i686-pc-windows-gnu` target, the i686 MinGW-w64
toolchain and Clang.

```bash
git clone --recursive https://github.com/acidpointer/psycho
cd psycho
rustup target add i686-pc-windows-gnu
cargo build --release --target i686-pc-windows-gnu \
  -p syringe -p psycho-engine-fixes -p psycho-engine-fixes-helper -p omv -p atom
```

Tests run through Wine:

```bash
cargo test --target i686-pc-windows-gnu -p <crate>
```

| Directory | Contents |
|---|---|
| `psycho-engine-fixes/` | Engine Fixes |
| `psycho-engine-fixes-helper/` | Engine Fixes Helper |
| `omv/` | Oh My Vegas! |
| `atom/` | Atom |
| `syringe/` | Early [`dinput8.dll` loader](syringe/README.md) |
| `libpsycho/` | Shared [Windows modding library](libpsycho/README.md) |
| `libnvse/` | [Rust bindings for xNVSE](libnvse/README.md) |
| `psycho-imgui/` | In-game UI |
| `docs/` | Engine research and design notes ([index](docs/README.md)) |

## AI use

AI tools help with research, reverse engineering and tests. Design, review,
playtesting and releases are done by the developer, acidpointer.
