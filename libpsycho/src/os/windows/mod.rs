//! Windows-specific implementations

pub mod directx9;
#[path = "directx9/abi.rs"]
mod directx9_abi;
#[path = "directx9/resources.rs"]
mod directx9_resources;
#[path = "directx9/shader_compiler.rs"]
mod directx9_shader_compiler;
#[path = "directx9/state.rs"]
mod directx9_state;
#[path = "directx9/timing.rs"]
mod directx9_timing;
pub mod guarded_memory;
pub mod hook;
pub mod memory;
pub mod patch;
pub mod pe;
pub mod registry;
pub mod types;
pub mod winapi;
