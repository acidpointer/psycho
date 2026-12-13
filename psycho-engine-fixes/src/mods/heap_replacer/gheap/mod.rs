//! Game heap replacement: size-dispatched allocator.
//!
//! Primary tier: `pool` (fixed-size cells, NVHR-style mheap port).
//! Secondary tier: `block` (exact spill, bounded variable cells, and
//! request-sized large extents).
//! Huge allocations: `va_alloc` (direct VirtualAlloc).
//! Exhaustion: retry through the native engine cleanup policy after every
//! owned tier fails; never re-enter original SBM because its CRT escape would
//! recurse through the hooked allocation path.
//!
//! Storage implementations and their backing provider live under `tiers/`.
//! Their module paths also identify allocator logs and existing callers.

#[path = "tiers/address_index.rs"]
mod address_index;
pub mod allocator;
#[path = "tiers/block.rs"]
pub mod block;
pub mod engine;
pub mod game_guard;
#[path = "tiers/geometry.rs"]
mod geometry;
pub mod hang;
pub mod hooks;
#[path = "tiers/mapping.rs"]
mod mapping;
pub mod memory_lifecycle;
pub mod model_task_fix;
#[path = "tiers/pool.rs"]
pub mod pool;
pub mod pressure;
pub mod statics;
pub mod texture_cache;
pub mod types;
#[path = "tiers/va_alloc.rs"]
pub mod va_alloc;
#[path = "tiers/vanilla_large_heap.rs"]
pub mod vanilla_large_heap;
pub mod vas;
pub mod watchdog;
