//! Cache directory and its single background writer.
//!
//! Layout: `<root>/<fingerprint>/<source hash>.ptc`, names in lowercase hex.
//! Loading threads only read and, for a damaged or unreplayable entry,
//! delete files. All writes happen on one detached writer thread, started
//! when the cache opens. It exits with the process; Syringe keeps the module
//! loaded until then.
//!
//! A job carries a producer that returns the encoded entry, or `None` to
//! skip it: either an entry already copied on the loading thread, or a
//! deferred D3DX generation (see `super`). Producers run on the writer
//! thread, one at a time, only when the entry does not exist yet.
//!
//! On start the writer removes sibling fingerprint directories (results for
//! a D3DX, runtime, or device that is no longer in use) and leftover
//! temporary files, then measures the current directory. Each entry is
//! written to a temporary file and renamed into place, so a reader sees
//! either nothing or a complete file. An existing entry is never rewritten.
//! An entry that would exceed the byte budget is dropped, as is a job
//! submitted while queued jobs already hold `MAX_PENDING` bytes, so loading
//! threads never wait for the writer and queued memory is bounded.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};

/// Queued bytes above which new entries are dropped.
const MAX_PENDING: usize = 256 << 20;
const QUEUE_DEPTH: usize = 64;
const ENTRY_EXTENSION: &str = "ptc";
const TEMPORARY_EXTENSION: &str = "tmp";

/// Returns the encoded entry, or `None` when nothing should be saved.
pub(super) type Produce = Box<dyn FnOnce() -> Option<Vec<u8>> + Send>;

struct Job {
    path: PathBuf,
    /// Bytes the producer holds until it runs.
    held: usize,
    produce: Produce,
}

/// Handle for submitting entries; cheap to call from any loading thread.
pub(super) struct Writer {
    sender: SyncSender<Job>,
    pending: Arc<AtomicUsize>,
}

/// Name of the directory holding entries for `fingerprint`.
pub(super) fn directory(root: &Path, fingerprint: u128) -> PathBuf {
    root.join(format!("{fingerprint:032x}"))
}

/// Path of the entry for `source_hash` in `directory`.
pub(super) fn entry_path(directory: &Path, source_hash: u128) -> PathBuf {
    directory.join(format!("{source_hash:032x}.{ENTRY_EXTENSION}"))
}

impl Writer {
    /// Start the writer for `directory`, a child of the cache root.
    pub fn start(directory: PathBuf, budget: u64) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(QUEUE_DEPTH);
        let pending = Arc::new(AtomicUsize::new(0));
        let queued = pending.clone();
        std::thread::Builder::new()
            .name("psycho-texture-cache".into())
            .spawn(move || run(&directory, budget, &receiver, &queued))?;
        Ok(Self { sender, pending })
    }

    /// Queue a producer for `path` that holds `held` bytes, unless the
    /// queue is saturated.
    pub fn submit(&self, path: PathBuf, held: usize, produce: Produce) -> bool {
        let len = held;
        let admitted = self
            .pending
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |pending| {
                pending
                    .checked_add(len)
                    .filter(|&total| total <= MAX_PENDING)
            })
            .is_ok();
        if !admitted {
            return false;
        }
        match self.sender.try_send(Job {
            path,
            held,
            produce,
        }) {
            Ok(()) => true,
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.pending.fetch_sub(len, Ordering::AcqRel);
                false
            }
        }
    }
}

fn run(directory: &Path, budget: u64, receiver: &Receiver<Job>, pending: &AtomicUsize) {
    let mut used = match prepare(directory) {
        Ok(used) => used,
        Err(error) => {
            log::warn!(
                "[TEXTURE_CACHE] Cache directory {} unavailable; results are not saved: {error}",
                directory.display()
            );
            // Keep draining so submitters release their pending bytes.
            u64::MAX
        }
    };
    let mut budget_reported = false;
    while let Ok(job) = receiver.recv() {
        let Job {
            path,
            held,
            produce,
        } = job;
        let bytes = (used != u64::MAX && used < budget && !path.exists())
            .then(produce)
            .flatten();
        let full = used != u64::MAX && used >= budget;
        if full && !budget_reported {
            budget_reported = true;
            log::warn!(
                "[TEXTURE_CACHE] Size limit of {} MiB reached; new results are not saved",
                budget >> 20
            );
        }
        if let Some(bytes) = bytes {
            let after = used.saturating_add(bytes.len() as u64);
            if after > budget {
                if !budget_reported {
                    budget_reported = true;
                    log::warn!(
                        "[TEXTURE_CACHE] Size limit of {} MiB reached; new results are not saved",
                        budget >> 20
                    );
                }
            } else {
                match publish(&path, &bytes) {
                    Ok(()) => used = after,
                    Err(error) => {
                        log::warn!("[TEXTURE_CACHE] Could not save {}: {error}", path.display())
                    }
                }
            }
        }
        pending.fetch_sub(held, Ordering::AcqRel);
    }
}

/// Create `directory`, drop stale siblings and temporaries, and return the
/// bytes its entries occupy.
fn prepare(directory: &Path) -> io::Result<u64> {
    fs::create_dir_all(directory)?;
    if let Some(root) = directory.parent() {
        for sibling in fs::read_dir(root)?.flatten() {
            let name = sibling.file_name();
            let stale = name.to_str().is_some_and(is_fingerprint_name)
                && sibling.path() != directory
                && sibling.file_type().is_ok_and(|kind| kind.is_dir());
            if stale && let Err(error) = fs::remove_dir_all(sibling.path()) {
                log::warn!(
                    "[TEXTURE_CACHE] Could not remove outdated results {}: {error}",
                    sibling.path().display()
                );
            }
        }
    }
    let mut used = 0u64;
    for file in fs::read_dir(directory)?.flatten() {
        let path = file.path();
        let extension = path.extension().and_then(|extension| extension.to_str());
        if extension == Some(TEMPORARY_EXTENSION) {
            let _ = fs::remove_file(&path);
        } else if let Ok(metadata) = file.metadata() {
            used = used.saturating_add(metadata.len());
        }
    }
    Ok(used)
}

fn is_fingerprint_name(name: &str) -> bool {
    name.len() == 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Write `bytes` to a temporary file and rename it to `path`.
fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension(TEMPORARY_EXTENSION);
    // No flush to disk: a file torn by a crash fails its payload checksum
    // and is deleted by the next reader.
    let written = fs::File::create(&temporary).and_then(|mut file| file.write_all(bytes));
    let result = written.and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
