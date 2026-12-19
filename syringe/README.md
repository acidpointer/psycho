# Syringe

An early mod loader for Fallout: New Vegas. Syringe is a `dinput8.dll` proxy
that loads every DLL in the `syringe` folder before the game starts and before
xNVSE plugins load.

It works with any mod, not only Psycho Engine Fixes.

## Installation

```text
FalloutNV.exe
dinput8.dll        Syringe
syringe/
  your_mod.dll     loaded early
```

Syringe forwards DirectInput calls to the real system `dinput8.dll`.

## Writing a mod

Loading happens in three steps, each over all DLLs in case-insensitive filename
order:

1. Syringe loads every `syringe/*.dll`.
2. It calls `Syringe_ModInit` in each DLL that exports it.
3. It calls `Syringe_ModActivate` in each DLL that exports it.

Both exports are optional:

```c
int32_t __stdcall Syringe_ModInit(const SyringeInfo* info);
int32_t __stdcall Syringe_ModActivate(const SyringeInfo* info);
```

- Do your setup in these functions, not in `DllMain` or TLS callbacks. They run
  outside the Windows loader lock.
- Export the names undecorated. On i686 use a `.def` file.
- `info` is valid only during the call. Do not keep the pointer.
- A return value of `0` is logged; the remaining mods still load.

`SyringeInfo` and its constants are defined in the
[`syringe-api`](../syringe-api) crate. Syringe normally runs mods before the
game's C runtime starts. If it has to fall back to a worker thread, it clears
the `SYRINGE_INFO_PRE_CRT_BARRIER` flag. Mods that patch game code must check
this flag and refuse to run without it.

## Design

Syringe is `no_std`, uses only Kernel32 and does not depend on `libpsycho`. It
has no knowledge of the mods it loads and never calls xNVSE.

## Build

```bash
cargo build --release --target i686-pc-windows-gnu -p syringe
```
