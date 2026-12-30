//! One process-lifetime writer owns disk accounting, migration and eviction.
//! Loading threads read completed entries. They never wait for a save, an
//! eviction or another caller's pending D3DX work. A failed write only costs
//! reuse. The selected directory can also contain unrelated user files.

use super::entry;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::SystemTime;

const QUEUE_DEPTH: usize = 64;
type Produce = Box<dyn FnOnce() -> Option<Vec<u8>> + Send>;

/// A miss may race a successful publication. Only a failed replay or an
/// intentional upgrade can replace an existing file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WriteMode {
    Create,
    Replace,
}

enum Work {
    Save {
        held: usize,
        produce: Produce,
        mode: WriteMode,
    },
    Hit {
        legacy: bool,
    },
}

struct Job {
    path: PathBuf,
    work: Work,
}

#[derive(Default)]
struct Pending {
    bytes: usize,
    paths: HashSet<PathBuf>,
}

/// Nonblocking submissions to the single owner of the on-disk inventory.
pub(super) struct Writer {
    sender: SyncSender<Job>,
    pending: Arc<Mutex<Pending>>,
}

/// Name of the directory holding entries for this device and runtime.
pub(super) fn directory(root: &Path, fingerprint: u128) -> PathBuf {
    root.join(format!("{fingerprint:032x}"))
}

/// Path of the single entry for these source bytes and floating-point state.
pub(super) fn entry_path(directory: &Path, source_hash: u128) -> PathBuf {
    directory.join(format!("{source_hash:032x}.ptc"))
}

/// A damaged file must not size an unbounded allocation in a 32-bit game.
/// Read from the same handle used to establish the size through a rename.
pub(super) fn read(path: &Path) -> Option<Vec<u8>> {
    let mut file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    if len > entry::MAX_FILE as u64 {
        // Treat it like a truncated header. A plain miss would leave the
        // bad file in place and prevent the writer from replacing it.
        return Some(Vec::new());
    }
    let len = len as usize;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).ok()?;
    bytes.resize(len, 0);
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

impl Writer {
    /// Open the inventory asynchronously on the writer thread.
    pub fn start(directory: PathBuf, budget: u64) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(QUEUE_DEPTH);
        let pending = Arc::new(Mutex::new(Pending::default()));
        let queued = pending.clone();
        std::thread::Builder::new()
            .name("psycho-texture-cache".into())
            .spawn(move || run(&directory, budget, receiver, &queued))?;
        Ok(Self { sender, pending })
    }

    /// Reserve capacity before copying source bytes. A queued or running
    /// job for this key already covers every caller with the same input.
    pub fn submit(
        &self,
        path: PathBuf,
        held: usize,
        mode: WriteMode,
        make: impl FnOnce() -> Option<Produce>,
    ) -> bool {
        {
            let Some(mut pending) = self.pending.try_lock() else {
                return false;
            };
            if pending.paths.contains(&path) {
                return true;
            }
            if held > entry::MAX_PAYLOAD - pending.bytes || pending.paths.len() >= QUEUE_DEPTH {
                return false;
            }
            pending.bytes += held;
            pending.paths.insert(path.clone());
        }
        let Some(produce) = make() else {
            self.pending.lock().finish(&path, held);
            return false;
        };
        let work = Work::Save {
            held,
            produce,
            mode,
        };
        if let Err(error) = self.sender.try_send(Job { path, work }) {
            let path = match error {
                mpsc::TrySendError::Full(job) | mpsc::TrySendError::Disconnected(job) => job.path,
            };
            self.pending.lock().finish(&path, held);
            return false;
        }
        true
    }

    /// Record successful replay without touching filesystem metadata here.
    pub fn hit(&self, path: &Path, legacy: bool) {
        let _ = self.sender.try_send(Job {
            path: path.to_owned(),
            work: Work::Hit { legacy },
        });
    }
}

impl Pending {
    fn finish(&mut self, path: &Path, held: usize) {
        self.paths.remove(path);
        self.bytes -= held;
    }
}

fn run(directory: &Path, budget: u64, receiver: Receiver<Job>, pending: &Mutex<Pending>) {
    let mut files = match Inventory::open(directory, budget) {
        Ok(files) => files,
        Err(error) => {
            log::warn!(
                "[TEXTURE_CACHE] Directory {} unavailable, saving disabled: {error}",
                directory.display()
            );
            return;
        }
    };
    for Job { path, work } in receiver {
        match work {
            Work::Hit { legacy } => files.hit(&path, legacy),
            Work::Save {
                held,
                produce,
                mode,
            } => {
                if (mode == WriteMode::Replace || !path.exists())
                    && let Some(bytes) = produce()
                {
                    files.save(&path, &bytes);
                }
                pending.lock().finish(&path, held);
            }
        }
    }
}

/// Run the writer's real startup pass synchronously on a private fixture.
#[cfg(test)]
pub(super) fn migrate_fixture(directory: &Path, budget: u64) -> io::Result<()> {
    Inventory::open(directory, budget).map(drop)
}

struct FileInfo {
    size: u64,
    used: SystemTime,
    touched: bool,
}

struct Inventory {
    fingerprint: u128,
    files: HashMap<PathBuf, FileInfo>,
    total: u64,
    budget: u64,
}

impl Inventory {
    fn open(directory: &Path, budget: u64) -> io::Result<Self> {
        fs::create_dir_all(directory)?;
        let fingerprint = hex_name(directory).ok_or(io::ErrorKind::InvalidInput)?;
        if let Some(root) = directory.parent() {
            for sibling in fs::read_dir(root)?.flatten() {
                let path = sibling.path();
                if path != directory
                    && hex_name(&path).is_some()
                    && sibling.file_type().is_ok_and(|k| k.is_dir())
                {
                    remove_stale(&path);
                }
            }
        }
        let mut inventory = Self {
            fingerprint,
            files: HashMap::new(),
            total: 0,
            budget,
        };
        for file in fs::read_dir(directory)? {
            let file = file?;
            let path = file.path();
            if !file.file_type()?.is_file() || !cache_name(&path) {
                continue;
            }
            if path.extension().is_some_and(|ext| ext == "tmp") {
                let _ = fs::remove_file(path);
                continue;
            }
            let metadata = file.metadata()?;
            let size = metadata.len();
            inventory.total = inventory.total.saturating_add(size);
            inventory.files.insert(
                path,
                FileInfo {
                    size,
                    used: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    touched: false,
                },
            );
        }
        // A smaller budget should not cause a cold start. Try lossless
        // conversion of old full-chain files before discarding any of them.
        if inventory.total > budget {
            for (path, info) in &mut inventory.files {
                if let Some(size) = compact(path, fingerprint, info.size) {
                    inventory.total -= info.size - size;
                    info.size = size;
                }
            }
            if !inventory.make_room(0, None) {
                log::warn!(
                    "[TEXTURE_CACHE] Could not trim all old entries to the configured disk budget"
                );
            }
        }
        Ok(inventory)
    }

    fn hit(&mut self, path: &Path, legacy: bool) {
        if let Some(info) = self.files.get_mut(path) {
            info.used = SystemTime::now();
            // Persist at most one hit per entry per run for the next launch.
            if !info.touched {
                // The initial pass can already have converted this hit.
                // Check the current file on the writer instead of queuing
                // the full decoded texture again during migration.
                if legacy && let Some(size) = compact(path, self.fingerprint, info.size) {
                    self.total -= info.size - size;
                    info.size = size;
                }
                info.touched = true;
                let _ = fs::File::options()
                    .write(true)
                    .open(path)
                    .and_then(|f| f.set_modified(info.used));
            }
        }
    }

    fn save(&mut self, path: &Path, bytes: &[u8]) {
        let size = bytes.len() as u64;
        let old = self.files.get(path).map_or(0, |f| f.size);
        if size > self.budget || !self.make_room(size.saturating_sub(old), Some(path)) {
            return;
        }
        if let Err(error) = publish(path, bytes) {
            log::warn!("[TEXTURE_CACHE] Could not save {}: {error}", path.display());
            return;
        }
        self.total = self.total - old + size;
        self.files.insert(
            path.to_owned(),
            FileInfo {
                size,
                used: SystemTime::now(),
                touched: true,
            },
        );
    }

    fn make_room(&mut self, extra: u64, keep: Option<&Path>) -> bool {
        if self.total <= self.budget - extra {
            return true;
        }
        let mut oldest: Vec<_> = self
            .files
            .iter()
            .filter(|(path, _)| Some(path.as_path()) != keep)
            .map(|(path, info)| (info.used, path.clone()))
            .collect();
        oldest.sort_unstable();
        for (_, path) in oldest {
            if let Err(error) = fs::remove_file(&path)
                && error.kind() != io::ErrorKind::NotFound
            {
                continue;
            }
            if let Some(file) = self.files.remove(&path) {
                self.total -= file.size;
            }
            if self.total <= self.budget - extra {
                return true;
            }
        }
        false
    }
}

fn hex_name(path: &Path) -> Option<u128> {
    let s = path.file_name()?.to_str()?;
    if s.len() != 32
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    u128::from_str_radix(s, 16).ok()
}

fn cache_name(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("ptc" | "tmp")
    ) && path
        .file_stem()
        .is_some_and(|s| hex_name(Path::new(s)).is_some())
}

// Never recursively delete a configured path. Only remove cache files.
fn remove_stale(directory: &Path) {
    let Ok(files) = fs::read_dir(directory) else {
        return;
    };
    for file in files.flatten() {
        if file.file_type().is_ok_and(|k| k.is_file()) && cache_name(&file.path()) {
            let _ = fs::remove_file(file.path());
        }
    }
    let _ = fs::remove_dir(directory);
}

fn compact(path: &Path, fingerprint: u128, old: u64) -> Option<u64> {
    if old > entry::MAX_FILE as u64 {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let mut magic = [0; 8];
    file.read_exact(&mut magic).ok()?;
    if magic != entry::LEGACY {
        return None;
    }
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(old as usize).ok()?;
    bytes.resize(old as usize, 0);
    bytes.get_mut(..8)?.copy_from_slice(&magic);
    file.read_exact(&mut bytes[8..]).ok()?;
    drop(file);
    let hash = hex_name(Path::new(path.file_stem()?))?;
    let encoded = entry::upgrade(bytes, fingerprint, hash)?;
    if encoded.len() as u64 >= old {
        return None;
    }
    publish(path, &encoded).ok()?;
    Some(encoded.len() as u64)
}

/// Write `bytes` to a temporary file and rename it to `path`.
fn publish(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    // No flush to disk: a file torn by a crash fails its payload checksum
    // and can be replaced after native regeneration.
    let mut file = fs::File::create_new(&temporary)?;
    let written = file.write_all(bytes);
    drop(file);
    let result = written.and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
