//! Helper diagnostics, written into the core log.
//!
//! The helper owns no log file or consumer thread. Its `log` records are
//! forwarded through the core's `PsychoEngineFixes_LogMessage` export, so a
//! single `psycho-engine-fixes-latest.log` explains a session and the
//! dashboard's Logs page shows helper lines too.
//!
//! Lifecycle: `install` runs once at xNVSE `DeferredInit`, the helper's first
//! safe boundary. Records emitted earlier are dropped, as they were before
//! forwarding existed. When the core is absent or predates the export, every
//! record is dropped; the missing core log itself is then the signal.
//!
//! Cost: one formatted `String` per record. Callers keep records rare: no
//! per-frame or per-message logging.

use log::{Level, LevelFilter, Log, Metadata, Record};

use crate::engine_fixes;

/// Highest level forwarded. The helper has no debug-only diagnostics worth the
/// formatting cost.
const MAX_LEVEL: Level = Level::Info;

struct CoreLogForwarder;

static FORWARDER: CoreLogForwarder = CoreLogForwarder;

impl Log for CoreLogForwarder {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= MAX_LEVEL
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let text = record.args().to_string();
        engine_fixes::log_message(record.level(), record.target(), &text);
    }

    fn flush(&self) {}
}

/// Route this DLL's `log` records into the core log. Idempotent.
pub(crate) fn install() {
    if log::set_logger(&FORWARDER).is_ok() {
        log::set_max_level(LevelFilter::Info);
    }
}
