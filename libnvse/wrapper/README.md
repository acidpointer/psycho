# xNVSE wrapper

The C++ input bindgen uses to generate libnvse's Rust bindings.

| Path | Purpose |
|---|---|
| `nvse_wrapper.h` | Selects the xNVSE headers that are exposed to Rust |
| `include/` | Minimal C++ standard library stubs |

## How it works

1. `build.rs` removes `[[nodiscard]]` from the xNVSE headers, which Clang
   cannot parse there. The attribute does not affect the ABI.
2. Clang parses `nvse_wrapper.h` with `-nostdinc++`, using the stubs in
   `include/` in place of a real standard library.
3. bindgen writes the bindings to `src/bindings/nvse.rs`.

Clang always targets `i686-pc-windows-msvc`, because the game and xNVSE are
built with MSVC and the plugin must match their ABI.

The stubs declare only the types the xNVSE headers use. This keeps the bindings
the same on every host and removes the need for Windows headers or the Windows
SDK.

## Changing the bindings

- To expose more of xNVSE, edit `nvse_wrapper.h`.
- If a new header needs a standard library type, add a stub to `include/`.

Changes to either rebuild the bindings automatically.
