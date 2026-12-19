# libpsycho

A Rust library for writing native Windows game mods. It is the shared base of
Psycho Engine Fixes, Oh My Vegas! and Atom.

## Features

- **Hooks:** inline (JMP with trampoline), import table (IAT), virtual table
  (VMT) and call-site hooks
- **Patching:** verified code patches, with rollback when a group of changes
  fails part way
- **WinAPI:** safe wrappers for the Win32 calls the mods need
- **Direct3D 9:** device, resource and state wrappers, plus runtime HLSL
  compilation
- **Support:** threaded logger, TOML config loader, PE parsing, CPU detection,
  an event emitter and FFI helpers

Every fallible operation returns a `Result`. The library does not panic on
bad input.

## Usage

```toml
[dependencies]
libpsycho = { path = "../libpsycho" }
```

The only supported target is `i686-pc-windows-gnu`:

```bash
cargo build --release --target i686-pc-windows-gnu -p libpsycho
```
