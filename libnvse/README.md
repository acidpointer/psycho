# libnvse

Rust bindings for [xNVSE](https://github.com/xNVSE/NVSE) 6.4.4. Write Fallout:
New Vegas plugins in Rust.

There are two layers:

- `plugin`: a safe, high-level API built around `PluginContext`. Start here.
- `api`: thin wrappers over each xNVSE interface, for anything `PluginContext`
  does not cover. Reach it with `ctx.low_level()`.

## Quick start

```toml
# Cargo.toml
[lib]
crate-type = ["cdylib"]

[dependencies]
libnvse = { path = "../libnvse" }
log = "0.4"
```

```rust
use libnvse::plugin::prelude::*;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn NVSEPlugin_Query(
    _nvse: *const libnvse::NVSEInterfaceFFI,
    info: *mut libnvse::PluginInfoFFI,
) -> bool {
    let info = unsafe { &mut *info };
    info.name = c"my-plugin".as_ptr();
    info.version = 1;
    true
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn NVSEPlugin_Load(nvse: *const libnvse::NVSEInterfaceFFI) -> bool {
    match plugin_main(nvse) {
        Ok(()) => true,
        Err(e) => {
            log::error!("Plugin load failed: {e}");
            false
        }
    }
}

fn plugin_main(nvse: *const libnvse::NVSEInterfaceFFI) -> Result<(), PluginError> {
    let mut ctx = PluginContext::new(nvse, c"my-plugin")?;

    ctx.on_message(|msg| {
        if msg.get_type() == MessageType::DeferredInit {
            log::info!("Game ready");
        }
    })?;

    Ok(())
}
```

Build with `cargo build --release --target i686-pc-windows-gnu` and copy the
DLL to `Data/NVSE/Plugins/`. The game is 32-bit, so this is the only target.

## API

| Feature | `PluginContext` | `api` module |
|---|---|---|
| Game events | `on_message`, `on_plugin_message`, `dispatch_message` | `messaging` |
| Console | `console` | `console` |
| Script commands | `set_opcode_base`, `register_command` | `command` |
| Co-save data | `on_save`, `on_load`, `on_new_game` | `serialization` |
| HUD messages | `hud_message` | `hud` |
| Message boxes | `message_box`, `message_box_with_callback` | `message_box` |
| Player controls | `player_controls` | `player_controls` |
| String variables | `string_vars` | `string_var` |
| Array variables, scripts, events, NVSE data, log path | `low_level` | `array_var`, `script`, `event_manager`, `data`, `logging` |
| Command table | `low_level` | `command_table` |

`FormId` and `Value` in `plugin::types` wrap form IDs and NVSE values.

## Examples

Run a console command:

```rust
let con = ctx.console()?;
con.run("player.additem F 100")?;
con.run_on(FormId::new(0x123ABC), "disable")?;
```

Register a command:

```rust
use libnvse::nvse_command;

nvse_command!(MyHeal, ctx, {
    ctx.print("Healed!");
    ctx.set_result(1.0);
    true
});

ctx.set_opcode_base(0x3000)?;
ctx.register_command("MyHeal", "mh", "Heals the player", false, &[], MY_HEAL_EXECUTE)?;
```

Store data in the save:

```rust
ctx.on_save(|writer| {
    writer.write(b"STAT", 1, |w| {
        w.write_u32(42)?;
        Ok(())
    })
})?;

ctx.on_load(|reader| {
    while let Some(rec) = reader.next_record()? {
        if rec.tag == *b"STAT" {
            log::info!("Stored value: {}", reader.read_u32()?);
        } else {
            reader.skip(rec.length)?;
        }
    }
    Ok(())
})?;
```

Show a HUD message:

```rust
ctx.hud_message("Hello from Rust!")?;
```

## Threading

xNVSE calls plugins on the main game thread. Make every xNVSE call from that
thread.

## Building

Requirements: the `i686-pc-windows-gnu` Rust target, the i686 MinGW-w64
toolchain, Clang for bindgen, and the `xnvse` submodule
(`git submodule update --init --recursive`).

The build script generates the bindings into `src/bindings/` on every build. It
needs no network access and no Windows SDK; see [`wrapper/`](wrapper/README.md).

To move to another xNVSE release, check out its tag in `libnvse/xnvse`.
