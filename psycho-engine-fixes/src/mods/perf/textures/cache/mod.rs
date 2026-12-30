//! Disk cache of D3DX texture-generation results (FalloutNV 1.4.0.525).
//!
//! Purpose: `NiDX9SourceTextureData::LoadFromFilename` (`0x00E68A80`) creates
//! every 2D file texture with `D3DXCreateTextureFromFileInMemory`
//! (`0x00E68DCD`). For a source that is not power-of-two sized or lacks
//! part of its mip chain, D3DX decodes, resizes, filters, and re-encodes
//! texels; the retained profile measured about one second per large texture
//! for this work. The result is the same on every launch, so the first
//! launch stores verified differences and later loads replay them. Matching
//! DDS levels come from the original input. The writer compresses the rest,
//! upgrades old files and evicts the least recently used entries first.
//!
//! Behavior: the call site is redirected to
//! [`create_texture_from_file_in_memory`], which has the D3DX signature and
//! always creates the engine's texture through the import thunk, so any
//! replacement in the import slot keeps deciding pool and usage. For a
//! source that makes D3DX generate texels (`key::ImageInfo`), it hashes the
//! bytes and looks for an entry made under the current fingerprint (`key`):
//!
//! - Hit: the entry's leading levels are passed to the thunk as a
//!   power-of-two DDS (`entry::dds`). The result must have the entry's
//!   layout.
//! - Miss: the thunk runs with the original bytes. When the slot holds
//!   D3DX's own export, the result is D3DX's output and is copied here
//!   (`d3d::capture`). Otherwise, for example when the slot creates
//!   default-pool textures that cannot be read back, the writer thread
//!   regenerates the source once with D3DX's export and the engine's
//!   documented arguments, and keeps it only if its layout matches what the
//!   engine received.
//!
//! An output is saved only after D3DX was seen to recreate it bit for bit
//! from a replay DDS (`verified_levels`); the entry records which replay
//! shape did. D3DX implementations differ in how they load small
//! block-compressed levels, so no fixed shape is exact everywhere. The check
//! uses D3DX's managed pool; a slot replacement that creates the texture in
//! a pool that cannot be read back is assumed to load the same texels there.
//! Microsoft's D3DX loaded identical texels in every readable pool in the
//! tests, for generation and replay alike.
//!
//! Every other source, and every failure, takes the unchanged thunk call, so
//! a missing, damaged, or mismatched entry costs one D3DX call, never a
//! different texture.
//!
//! Ownership and lifecycle: `install` patches one call at the pre-CRT
//! barrier and records the settings. The cache opens on the first creation
//! that passes a device: it resolves D3DX's export from the module the
//! executable imports, fingerprints that module and the device, and starts
//! the writer. A later call with another device bypasses the cache. Calls
//! arrive concurrently from loading threads. Only the bounded save queue
//! shares pending keys. No lock spans file or device work. Deferred generation
//! holds a device reference until it finishes and runs only on a device created
//! with `D3DCREATE_MULTITHREADED`, as the engine's is.
//!
//! Failure: an unusable fingerprint or a missing D3DX export disables the
//! cache for the process; an unusable directory disables saving; a damaged
//! or mismatched entry is replaced only after successful regeneration.
//! Failed large allocations skip optional work and preserve the native result.
//!
//! Performance: an eligible miss adds one hash and either one texel copy
//! plus one or two verifying D3DX loads, or one deferred generation with its
//! verification on the writer thread. A hit replaces generation with one
//! file read, lossless decoding into the replay DDS and one D3DX load.
//! Ineligible sources add one `D3DXGetImageInfoFromFileInMemory` header parse.

mod d3d;
mod entry;
mod fpu;
mod key;
mod store;
/// Whether the creation call reaches the cache.
pub(crate) fn is_live() -> bool {
    crate::mods::feature_probe::calls(
        CALL_SITE,
        create_texture_from_file_in_memory as *const () as usize,
    )
}

#[cfg(test)]
mod tests;

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use anyhow::{Context, Result, ensure};
use libpsycho::{
    ffi::fnptr::FnPtr,
    os::windows::{
        hook::transaction::ModificationTransaction,
        patch::{CodeSignature, OwnedCodePatch},
        winapi::{get_module_handle_w, get_proc_address},
    },
};
use windows::Win32::Graphics::Direct3D9::{
    D3DCREATE_MULTITHREADED, D3DDEVICE_CREATION_PARAMETERS, IDirect3DDevice9, IDirect3DTexture9,
};
use windows::core::Interface;

use d3d::Refusal;
use entry::{Entry, Layout, Source};
use fpu::FloatState;
use key::ImageInfo;
use store::{WriteMode, Writer};

/// `D3DXCreateTextureFromFileInMemory(device, data, size, texture)`.
type CreateFn = unsafe extern "system" fn(*mut c_void, *const c_void, u32, *mut *mut c_void) -> i32;
/// `D3DXGetImageInfoFromFileInMemory(data, size, info)`.
type ImageInfoFn = unsafe extern "system" fn(*const c_void, u32, *mut ImageInfo) -> i32;

/// The redirected `CALL 0x00EE6E1C` inside `LoadFromFilename`.
const CALL_SITE: usize = 0x00E68DCD;
const CALL_ORIGINAL: [u8; 5] = [0xE8, 0x4A, 0xE0, 0x07, 0x00];
/// Import thunks; calling them keeps whatever the import table holds.
const CREATE_THUNK: usize = 0x00EE6E1C;
const IMAGE_INFO_THUNK: usize = 0x00EE6E22;
/// Import-table slot read by the create thunk.
const CREATE_IMPORT_SLOT: usize = 0x00FDF3FC;
/// The module the executable imports both functions from.
const D3DX_MODULE: &str = "d3dx9_38.dll";
const CREATE_EXPORT: &str = "D3DXCreateTextureFromFileInMemory";

static SIGNATURES: [CodeSignature; 4] = [
    // mov eax,[esp+0x1C]; lea edx,[esp+0x24]; push edx; push edi; push ebx;
    // push eax: device, data, size, and the result slot.
    CodeSignature::new(
        "Texture creation arguments",
        0x00E68DC1,
        &[
            0x8B, 0x44, 0x24, 0x1C, 0x8D, 0x54, 0x24, 0x24, 0x52, 0x57, 0x53, 0x50,
        ],
    ),
    // mov esi,[esp+0x24]; mov edi,eax: the result and HRESULT are consumed.
    CodeSignature::new(
        "Texture creation result",
        0x00E68DD2,
        &[0x8B, 0x74, 0x24, 0x24, 0x8B, 0xF8],
    ),
    CodeSignature::new(
        "D3DXCreateTextureFromFileInMemory thunk",
        CREATE_THUNK,
        &[0xFF, 0x25, 0xFC, 0xF3, 0xFD, 0x00],
    ),
    CodeSignature::new(
        "D3DXGetImageInfoFromFileInMemory thunk",
        IMAGE_INFO_THUNK,
        &[0xFF, 0x25, 0xF8, 0xF3, 0xFD, 0x00],
    ),
];

/// Where entries live and how much disk they may use.
#[derive(Debug)]
pub(crate) struct Settings {
    pub root: PathBuf,
    pub budget: u64,
}

static SETTINGS: OnceLock<Settings> = OnceLock::new();
static CACHE: OnceLock<Option<Cache>> = OnceLock::new();

/// Redirect the D3DX texture-creation call through the cache.
///
/// Runs once at the quiescent pre-CRT activation barrier. A contract
/// mismatch or write error leaves the native call in place.
pub(crate) fn install(settings: Settings) -> Result<()> {
    ensure!(
        crate::entry::has_pre_crt_startup_boundary() && !crate::entry::is_initialized(),
        "Texture cache installation requires core activation at the pre-CRT barrier"
    );
    for signature in &SIGNATURES {
        signature.verify().with_context(|| signature.name())?;
    }
    let replacement = {
        let target = create_texture_from_file_in_memory as *const () as usize;
        let mut bytes = [0xE8, 0, 0, 0, 0];
        bytes[1..].copy_from_slice(&(target.wrapping_sub(CALL_SITE + 5) as u32).to_le_bytes());
        bytes
    };
    // The patch must be 'static; its bytes depend on this DLL's address.
    let patch: &'static OwnedCodePatch = Box::leak(Box::new(OwnedCodePatch::new(
        "Texture creation call",
        CALL_SITE,
        &CALL_ORIGINAL,
        Box::leak(Box::new(replacement)),
    )));
    patch.verify().context("Texture creation call")?;
    let root = settings.root.display().to_string();
    ensure!(
        SETTINGS.set(settings).is_ok(),
        "Texture cache is already installed"
    );
    let mut transaction = ModificationTransaction::new();
    transaction
        .apply_patch(patch)
        .context("Texture creation call")?;
    transaction.commit();
    log::info!("[TEXTURE_CACHE] Active; results are stored in {root}");
    Ok(())
}

/// The functions one engine creation call goes through.
#[derive(Clone, Copy)]
struct Chain {
    /// Creates the engine's texture: the import thunk in the game.
    create: CreateFn,
    image_info: ImageInfoFn,
    /// The function `create` reaches, read when the call starts.
    target: usize,
}

impl Chain {
    fn native() -> Self {
        unsafe {
            Self {
                create: FnPtr::<CreateFn>::from_address_unchecked(CREATE_THUNK).as_fn(),
                image_info: FnPtr::<ImageInfoFn>::from_address_unchecked(IMAGE_INFO_THUNK).as_fn(),
                // Plugins may rewrite the slot at any time; read it fresh.
                target: core::ptr::read_volatile(CREATE_IMPORT_SLOT as *const usize),
            }
        }
    }
}

/// Replacement for the engine's `D3DXCreateTextureFromFileInMemory` call.
///
/// # Safety
/// Native call contract: `device` is the renderer's device, `data` holds
/// `size` readable bytes, and `texture` is a writable result slot.
unsafe extern "system" fn create_texture_from_file_in_memory(
    device: *mut c_void,
    data: *const c_void,
    size: u32,
    texture: *mut *mut c_void,
) -> i32 {
    let chain = Chain::native();
    let cache = (!device.is_null())
        .then(|| CACHE.get_or_init(|| open_native(device)).as_ref())
        .flatten();
    match cache {
        Some(cache) => unsafe { cache.create(chain, device, data, size, texture) },
        None => unsafe { (chain.create)(device, data, size, texture) },
    }
}

fn open_native(device: *mut c_void) -> Option<Cache> {
    let settings = SETTINGS.get()?;
    let opened = get_module_handle_w(Some(D3DX_MODULE))
        .and_then(|module| get_proc_address(module, CREATE_EXPORT))
        .context("D3DX export")
        .and_then(|export| {
            let generate = unsafe { FnPtr::<CreateFn>::from_address_unchecked(export as usize) };
            unsafe { Cache::open(&settings.root, settings.budget, device, generate.as_fn()) }
        });
    match opened {
        Ok(cache) => {
            log::info!(
                "[TEXTURE_CACHE] Using {}{}",
                cache.directory.display(),
                if cache.multithreaded {
                    ""
                } else {
                    "; the device is single-threaded, so only direct D3DX results are saved"
                }
            );
            Some(cache)
        }
        Err(error) => {
            log::warn!("[TEXTURE_CACHE] Disabled; textures are generated as before: {error:#}");
            None
        }
    }
}

/// What happened to a texture the engine's call generated.
#[derive(Clone, Copy, Debug)]
enum Generated {
    /// Copied and queued for the writer.
    Stored,
    /// Queued for regeneration with D3DX on the writer thread.
    Deferred,
    /// The call failed or returned no texture.
    Failed,
    /// The result was not copied.
    Refused(Refusal, Option<Layout>),
    /// D3DX does not recreate the result exactly from a replay DDS.
    Inexact,
    /// Regeneration would need a multithreaded device.
    SingleThreaded,
    /// The writer queue was saturated.
    Queue,
}

/// Status-line names of the reasons a texture was not saved, indexed by
/// `Generated::reason`.
const NOT_SAVED: [&str; 8] = [
    "d3dx_failed",
    "layout",
    "level",
    "lock",
    "inexact_replay",
    "single_threaded_device",
    "queue",
    "memory",
];

impl Generated {
    fn reason(self) -> Option<usize> {
        Some(match self {
            Self::Stored | Self::Deferred => return None,
            Self::Failed => 0,
            Self::Refused(Refusal::Layout, _) => 1,
            Self::Refused(Refusal::Level, _) => 2,
            Self::Refused(Refusal::Lock, _) => 3,
            Self::Inexact => 4,
            Self::SingleThreaded => 5,
            Self::Queue => 6,
            Self::Refused(Refusal::Memory, _) => 7,
        })
    }
}

/// Lookup counters reported in the status line.
#[derive(Default)]
struct Stats {
    lookups: AtomicU64,
    reused: AtomicU64,
    generated: AtomicU64,
    stored: AtomicU64,
    deferred: AtomicU64,
    reuse_micros: AtomicU64,
    generate_micros: AtomicU64,
    not_saved: [AtomicU64; NOT_SAVED.len()],
    /// Reasons whose first occurrence has been described in the log.
    described: AtomicU32,
}

impl Stats {
    /// `generated` is `None` for a replayed entry.
    fn record(&self, generated: Option<Generated>, micros: u64) {
        let (count, time) = match generated {
            None => (&self.reused, &self.reuse_micros),
            Some(_) => (&self.generated, &self.generate_micros),
        };
        count.fetch_add(1, Ordering::Relaxed);
        time.fetch_add(micros, Ordering::Relaxed);
        match generated {
            Some(Generated::Stored) => {
                self.stored.fetch_add(1, Ordering::Relaxed);
            }
            Some(Generated::Deferred) => {
                self.deferred.fetch_add(1, Ordering::Relaxed);
            }
            Some(other) => {
                if let Some(reason) = other.reason() {
                    self.not_saved[reason].fetch_add(1, Ordering::Relaxed);
                    self.describe_first(other, reason);
                }
            }
            None => {}
        }
        let lookups = self.lookups.fetch_add(1, Ordering::Relaxed) + 1;
        if lookups.is_power_of_two() {
            let load = |value: &AtomicU64| value.load(Ordering::Relaxed);
            let mut line = format!(
                "[TEXTURE_CACHE] lookups={lookups} reused={} generated={} stored={} deferred={} reuse_ms={} generate_ms={}",
                load(&self.reused),
                load(&self.generated),
                load(&self.stored),
                load(&self.deferred),
                load(&self.reuse_micros) / 1000,
                load(&self.generate_micros) / 1000,
            );
            for (name, count) in NOT_SAVED.iter().zip(&self.not_saved) {
                let count = load(count);
                if count != 0 {
                    line.push_str(&format!(" not_saved_{name}={count}"));
                }
            }
            log::info!("{line}");
        }
    }

    /// Log the first texture of each not-saved reason.
    fn describe_first(&self, generated: Generated, reason: usize) {
        let bit = 1 << reason;
        if self.described.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
            return;
        }
        match generated {
            Generated::Refused(refusal, Some(layout)) => log::info!(
                "[TEXTURE_CACHE] Not saving a {}x{} texture with {} levels in format {:#x}: {refusal:?}",
                layout.width,
                layout.height,
                layout.levels,
                layout.format,
            ),
            other => log::info!("[TEXTURE_CACHE] Not saving a texture: {other:?}"),
        }
    }
}

/// A device reference the writer thread may use.
struct SharedDevice(IDirect3DDevice9);

// SAFETY: a deferred generation is queued only for a device created with
// `D3DCREATE_MULTITHREADED` (checked in `Cache::open`), whose runtime
// serializes calls from any thread. The owned reference keeps the device
// alive until the generation ends.
unsafe impl Send for SharedDevice {}

/// An open cache bound to one device and fingerprint.
struct Cache {
    device: usize,
    fingerprint: u128,
    directory: PathBuf,
    /// D3DX's own `D3DXCreateTextureFromFileInMemory` export.
    generate: CreateFn,
    /// Whether the device accepts calls from the writer thread.
    multithreaded: bool,
    writer: Writer,
    stats: Stats,
}

impl Cache {
    /// Fingerprint `device` and the D3DX module holding `generate`, and start
    /// the writer.
    ///
    /// # Safety
    /// `device` is a live `IDirect3DDevice9`; `generate` is the D3DX export.
    pub unsafe fn open(
        root: &Path,
        budget: u64,
        device: *mut c_void,
        generate: CreateFn,
    ) -> Result<Self> {
        let fingerprint = unsafe { key::fingerprint(device, generate as *const c_void) }?;
        let borrowed =
            unsafe { IDirect3DDevice9::from_raw_borrowed(&device) }.context("null device")?;
        let mut parameters = D3DDEVICE_CREATION_PARAMETERS::default();
        unsafe { borrowed.GetCreationParameters(&mut parameters) }
            .context("creation parameters")?;
        let directory = store::directory(root, fingerprint);
        let writer = Writer::start(directory.clone(), budget).context("writer thread")?;
        Ok(Self {
            device: device as usize,
            fingerprint,
            directory,
            generate,
            multithreaded: parameters.BehaviorFlags & D3DCREATE_MULTITHREADED as u32 != 0,
            writer,
            stats: Stats::default(),
        })
    }

    /// The engine's creation call, replayed from the cache when an entry for
    /// exactly these bytes exists.
    ///
    /// # Safety
    /// Same contract as `D3DXCreateTextureFromFileInMemory`.
    pub unsafe fn create(
        &self,
        chain: Chain,
        device: *mut c_void,
        data: *const c_void,
        size: u32,
        texture: *mut *mut c_void,
    ) -> i32 {
        let call = || unsafe { (chain.create)(device, data, size, texture) };
        if device as usize != self.device
            || data.is_null()
            || size == 0
            || size as usize > isize::MAX as usize
            || texture.is_null()
        {
            return call();
        }
        let mut info = ImageInfo::default();
        if unsafe { (chain.image_info)(data, size, &mut info) } < 0 || !info.generates_texels() {
            return call();
        }
        let started = Instant::now();
        let bytes = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), size as usize) };
        let state = FloatState::current();
        let source = Source {
            fingerprint: self.fingerprint,
            hash: key::source_hash(bytes, state),
            len: size,
        };
        let path = store::entry_path(&self.directory, source.hash);
        let mode = match unsafe { self.replay(chain, device, &path, source, bytes) } {
            Ok(replayed) => {
                unsafe { *texture = replayed.into_raw() };
                self.stats
                    .record(None, started.elapsed().as_micros() as u64);
                return 0;
            }
            Err(mode) => mode,
        };
        let result = call();
        // A failed provider call need not initialize the output slot.
        let generated = if result < 0 || unsafe { (*texture).is_null() } {
            Generated::Failed
        } else {
            unsafe { self.save(chain, device, *texture, bytes, source, state, path, mode) }
        };
        self.stats
            .record(Some(generated), started.elapsed().as_micros() as u64);
        result
    }

    /// Queue the entry for the texture the engine's call just created.
    ///
    /// # Safety
    /// `created` is the live, unpublished result of the call for `bytes`.
    unsafe fn save(
        &self,
        chain: Chain,
        device: *mut c_void,
        created: *mut c_void,
        bytes: &[u8],
        source: Source,
        state: FloatState,
        path: PathBuf,
        mode: WriteMode,
    ) -> Generated {
        let Some(layout) = (unsafe { d3d::describe(created) }) else {
            return Generated::Refused(Refusal::Level, None);
        };
        if !layout.replayable() {
            return Generated::Refused(Refusal::Layout, Some(layout));
        }
        if chain.target == self.generate as usize {
            // The slot holds D3DX itself: the result is D3DX's output.
            // Verified here: this thread already calls D3DX with this device
            // under the engine's floating-point state.
            let captured = match unsafe { d3d::capture(created) } {
                Err(refusal) => return Generated::Refused(refusal, Some(layout)),
                Ok(captured) => captured,
            };
            let Some(supplied) = (unsafe { verified_levels(device, self.generate, &captured) })
            else {
                return Generated::Inexact;
            };
            let prefix = entry::shared_prefix(layout, &captured.payload, bytes);
            return if self.writer.submit(path, captured.payload.len(), mode, || {
                Some(Box::new(move || {
                    entry::encode(source, layout, &captured.payload, supplied, prefix)
                }))
            }) {
                Generated::Stored
            } else {
                Generated::Queue
            };
        }
        if !self.multithreaded {
            return Generated::SingleThreaded;
        }
        let Some(shared) = (unsafe { IDirect3DDevice9::from_raw_borrowed(&device) })
            .map(|device| SharedDevice(device.clone()))
        else {
            return Generated::Refused(Refusal::Level, Some(layout));
        };
        let generate = self.generate;
        if self.writer.submit(path, bytes.len(), mode, || {
            let mut source_bytes = Vec::new();
            source_bytes.try_reserve_exact(bytes.len()).ok()?;
            source_bytes.extend_from_slice(bytes);
            Some(Box::new(move || {
                regenerate(&shared, generate, &source_bytes, source, state, layout)
            }))
        }) {
            Generated::Deferred
        } else {
            Generated::Queue
        }
    }

    /// Replay or return the publication policy for a native result.
    /// Never unlink a file here. A transient allocation failure can prevent
    /// decoding a good entry, and the writer may already have replaced it.
    ///
    /// # Safety
    /// `device` is the live device of this cache.
    unsafe fn replay(
        &self,
        chain: Chain,
        device: *mut c_void,
        path: &Path,
        source: Source,
        input: &[u8],
    ) -> Result<IDirect3DTexture9, WriteMode> {
        let bytes = store::read(path).ok_or(WriteMode::Create)?;
        let legacy = bytes.starts_with(&entry::LEGACY);
        let stored = entry::decode(source, bytes, input).ok_or(WriteMode::Replace)?;
        let dds = stored.replay();
        let len = u32::try_from(dds.len()).map_err(|_| WriteMode::Replace)?;
        let mut created = null_mut();
        let result = unsafe { (chain.create)(device, dds.as_ptr().cast(), len, &mut created) };
        if result < 0 || created.is_null() {
            return Err(WriteMode::Create);
        }
        let replayed = unsafe { IDirect3DTexture9::from_raw(created) };
        if unsafe { d3d::describe(replayed.as_raw()) } != Some(stored.layout) {
            return Err(WriteMode::Replace);
        }
        if let Some(prefix) = stored.replacement_prefix(input) {
            self.writer.submit(
                path.to_owned(),
                stored.payload().len(),
                WriteMode::Replace,
                || Some(Box::new(move || stored.repack(source, prefix))),
            );
        } else {
            self.writer.hit(path, legacy);
        }
        Ok(replayed)
    }
}

/// Generate `bytes` with D3DX's export under the engine thread's
/// floating-point `state`, and encode the result if it has the layout the
/// engine received and replays exactly. Runs on the writer thread.
fn regenerate(
    device: &SharedDevice,
    generate: CreateFn,
    bytes: &[u8],
    source: Source,
    state: FloatState,
    expected: Layout,
) -> Option<Vec<u8>> {
    static MISMATCH_REPORTED: AtomicBool = AtomicBool::new(false);
    static INEXACT_REPORTED: AtomicBool = AtomicBool::new(false);
    let len = u32::try_from(bytes.len()).ok()?;
    let device = device.0.as_raw();
    // D3DX's texels depend on the floating-point state; use the engine
    // thread's, as its own call did, for generation and verification.
    state.run(|| {
        let mut created = null_mut();
        let result = unsafe { generate(device, bytes.as_ptr().cast(), len, &mut created) };
        if result < 0 || created.is_null() {
            return None;
        }
        let texture = unsafe { IDirect3DTexture9::from_raw(created) };
        let captured = unsafe { d3d::capture(texture.as_raw()) }.ok()?;
        drop(texture);
        if captured.layout != expected {
            if !MISMATCH_REPORTED.swap(true, Ordering::Relaxed) {
                log::info!(
                    "[TEXTURE_CACHE] Not saving: D3DX made {:?} where the engine received {expected:?}",
                    captured.layout
                );
            }
            return None;
        }
        let supplied = unsafe { verified_levels(device, generate, &captured) };
        if supplied.is_none() && !INEXACT_REPORTED.swap(true, Ordering::Relaxed) {
            log::info!(
                "[TEXTURE_CACHE] Not saving a {:?}: D3DX does not recreate it exactly from its levels",
                captured.layout
            );
        }
        let supplied = supplied?;
        let prefix = entry::shared_prefix(captured.layout, &captured.payload, bytes);
        entry::encode(source, captured.layout, &captured.payload, supplied, prefix)
    })
}

/// Accept `captured` if D3DX (`generate`) recreates it exactly from a replay
/// DDS, recording how many levels that DDS supplies. The complete chain is
/// tried first, then only the whole-block levels.
///
/// # Safety
/// `device` is a live device that the calling thread may use; the thread has
/// the floating-point state `source` was keyed with.
unsafe fn verified_levels(
    device: *mut c_void,
    generate: CreateFn,
    captured: &Entry,
) -> Option<u32> {
    let layout = captured.layout;
    let whole_blocks = layout.whole_block_levels();
    let candidates = [layout.levels, whole_blocks];
    let candidates = if whole_blocks == layout.levels {
        &candidates[..1]
    } else {
        &candidates[..]
    };
    candidates.iter().find_map(|&supplied| {
        let dds = entry::dds(captured, supplied)?;
        let len = u32::try_from(dds.len()).ok()?;
        let mut created = null_mut();
        let result = unsafe { generate(device, dds.as_ptr().cast(), len, &mut created) };
        if result < 0 || created.is_null() {
            return None;
        }
        let texture = unsafe { IDirect3DTexture9::from_raw(created) };
        // D3DX has consumed the synchronous input. Free it before locking.
        drop(dds);
        let exact = unsafe { d3d::matches(texture.as_raw(), captured) };
        exact.then_some(supplied)
    })
}
