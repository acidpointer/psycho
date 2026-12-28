//! Verified zlib decompression replacement for Fallout: New Vegas.
//!
//! Sirocco decodes complete records and bounded archive streams. The engine
//! owns its native buffers. Each continuing archive owns its decoder across
//! interleaved reads and sequential IO-worker handoffs.
//!
//! Installation verifies all runtime calls before patching and rolls back on
//! failure. GECK is outside the verified callsite set. See the engine contract
//! and validation requirements in `docs/zlib_stream_ownership.md`.

mod decoder;
mod r#impl;

pub use r#impl::*;
