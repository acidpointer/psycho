//! Real-device tests: D3DX output against the cache's replayed output.
//!
//! These run the shipped `Cache` path with the platform `d3dx9_38.dll` and a
//! hardware D3D9 device created with `D3DCREATE_MULTITHREADED`, as the
//! engine's is. The main source is a single-level 1920x1080 DXT1 DDS, the
//! layout of the slowest textures in the retained launch profile. The import
//! slot is either D3DX's own export or a replacement that creates the same
//! texture in the default pool through `D3DXCreateTextureFromFileInMemoryEx`,
//! which cannot be read back.

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use libpsycho::os::windows::winapi::{get_desktop_window, get_proc_address, load_library_w};
use windows::Win32::Foundation::HWND;
use windows::Win32::Graphics::Direct3D9::{
    D3D_SDK_VERSION, D3DADAPTER_DEFAULT, D3DCREATE_MULTITHREADED,
    D3DCREATE_SOFTWARE_VERTEXPROCESSING, D3DDEVTYPE_HAL, D3DPRESENT_PARAMETERS,
    D3DSWAPEFFECT_DISCARD, Direct3DCreate9, IDirect3DDevice9, IDirect3DTexture9,
};
use windows::core::{BOOL, Interface};

use super::entry::{Entry, Layout};
use super::fpu::FloatState;
use super::{Cache, Chain, CreateFn, ImageInfoFn, d3d, entry, key, store};

mod mip_skip;

fn device() -> IDirect3DDevice9 {
    let direct3d = unsafe { Direct3DCreate9(D3D_SDK_VERSION) }.unwrap();
    let window = HWND(get_desktop_window().unwrap());
    let mut parameters = D3DPRESENT_PARAMETERS {
        BackBufferWidth: 8,
        BackBufferHeight: 8,
        BackBufferCount: 1,
        SwapEffect: D3DSWAPEFFECT_DISCARD,
        hDeviceWindow: window,
        Windowed: BOOL(1),
        ..Default::default()
    };
    let mut device = None;
    unsafe {
        direct3d.CreateDevice(
            D3DADAPTER_DEFAULT,
            D3DDEVTYPE_HAL,
            window,
            (D3DCREATE_SOFTWARE_VERTEXPROCESSING | D3DCREATE_MULTITHREADED) as u32,
            &mut parameters,
            &mut device,
        )
    }
    .expect("these tests need a hardware D3D9 device");
    device.unwrap()
}

fn export(name: &str) -> *mut c_void {
    let module = load_library_w("d3dx9_38.dll").unwrap();
    get_proc_address(module, name).unwrap()
}

fn d3dx_create() -> CreateFn {
    unsafe {
        std::mem::transmute::<*mut c_void, CreateFn>(export("D3DXCreateTextureFromFileInMemory"))
    }
}

fn chain(create: CreateFn) -> Chain {
    let image_info = export("D3DXGetImageInfoFromFileInMemory");
    Chain {
        create,
        image_info: unsafe { std::mem::transmute::<*mut c_void, ImageInfoFn>(image_info) },
        target: create as usize,
    }
}

/// `D3DXCreateTextureFromFileInMemoryEx`.
type CreateExFn = unsafe extern "system" fn(
    *mut c_void,
    *const c_void,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    u32,
    *mut c_void,
    *mut c_void,
    *mut *mut c_void,
) -> i32;

/// An import-slot replacement that creates the texture in the default pool,
/// with D3DX's defaults otherwise, as a texture-memory plugin does.
unsafe extern "system" fn default_pool_create(
    device: *mut c_void,
    data: *const c_void,
    size: u32,
    texture: *mut *mut c_void,
) -> i32 {
    static CREATE_EX: OnceLock<CreateExFn> = OnceLock::new();
    const DEFAULT: u32 = u32::MAX; // D3DX_DEFAULT
    let create = CREATE_EX.get_or_init(|| unsafe {
        std::mem::transmute::<*mut c_void, CreateExFn>(export(
            "D3DXCreateTextureFromFileInMemoryEx",
        ))
    });
    unsafe {
        create(
            device,
            data,
            size,
            DEFAULT,
            DEFAULT,
            DEFAULT,
            0,
            0, // D3DFMT_UNKNOWN
            0, // D3DPOOL_DEFAULT
            DEFAULT,
            DEFAULT,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            texture,
        )
    }
}

/// A DDS of one `width` x `height` level of deterministic noise.
fn noise(format: u32, width: u32, height: u32) -> Vec<u8> {
    let layout = Layout {
        format,
        width,
        height,
        levels: 1,
    };
    let len = entry::payload_len(&layout.rows().unwrap()).unwrap();
    let mut state = 0x2545_F491_u32 ^ format;
    let payload = (0..len)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    entry::dds(&Entry { layout, payload }, 1).unwrap()
}

const DXT1: u32 = u32::from_le_bytes(*b"DXT1");

struct Fixture {
    device: IDirect3DDevice9,
    chain: Chain,
    root: PathBuf,
}

impl Fixture {
    fn new(name: &str, create: CreateFn) -> Self {
        let root = std::env::temp_dir().join(format!(
            "psycho-texture-cache-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        Self {
            device: device(),
            chain: chain(create),
            root,
        }
    }

    fn open(&self) -> Cache {
        unsafe { Cache::open(&self.root, 1 << 30, self.device.as_raw(), d3dx_create()) }.unwrap()
    }

    fn call(&self, create: CreateFn, source: &[u8]) -> IDirect3DTexture9 {
        let mut texture = std::ptr::null_mut();
        let result = unsafe {
            create(
                self.device.as_raw(),
                source.as_ptr().cast(),
                source.len() as u32,
                &mut texture,
            )
        };
        assert!(result >= 0, "D3DX failed: {result:#x}");
        unsafe { IDirect3DTexture9::from_raw(texture) }
    }

    /// D3DX itself, as the unmodified engine calls it.
    fn reference(&self, source: &[u8]) -> Entry {
        let texture = self.call(d3dx_create(), source);
        unsafe { d3d::capture(texture.as_raw()) }.expect("lockable D3DX result")
    }

    fn through(&self, cache: &Cache, source: &[u8]) -> IDirect3DTexture9 {
        let mut texture = std::ptr::null_mut();
        let result = unsafe {
            cache.create(
                self.chain,
                self.device.as_raw(),
                source.as_ptr().cast(),
                source.len() as u32,
                &mut texture,
            )
        };
        assert!(result >= 0, "cached creation failed: {result:#x}");
        unsafe { IDirect3DTexture9::from_raw(texture) }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn contents(texture: &IDirect3DTexture9) -> Entry {
    unsafe { d3d::capture(texture.as_raw()) }.expect("lockable texture")
}

fn layout(texture: &IDirect3DTexture9) -> Layout {
    unsafe { d3d::describe(texture.as_raw()) }.unwrap()
}

fn wait_for(path: &std::path::Path, condition: impl Fn(&std::path::Path) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !condition(path) {
        assert!(Instant::now() < deadline, "timed out on {}", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn entry_file(cache: &Cache, source: &[u8]) -> PathBuf {
    entry_file_for(cache, source, FloatState::current())
}

fn entry_file_for(cache: &Cache, source: &[u8], state: FloatState) -> PathBuf {
    store::entry_path(&cache.directory, key::source_hash(source, state))
}

/// The stored entry for `source`, decoded.
fn stored(cache: &Cache, source: &[u8]) -> Option<Entry> {
    let bytes = std::fs::read(entry_file(cache, source)).ok()?;
    let key = entry::Source {
        fingerprint: cache.fingerprint,
        hash: key::source_hash(source, FloatState::current()),
        len: source.len() as u32,
    };
    entry::decode(key, bytes, source).map(|stored| Entry {
        layout: stored.layout,
        payload: stored.payload().to_vec(),
    })
}

#[test]
fn reused_texture_is_identical_to_d3dx_output() {
    let fixture = Fixture::new("reuse", d3dx_create());
    let source = noise(DXT1, 1920, 1080);
    let expected = fixture.reference(&source);
    assert!(expected.layout.levels > 1, "D3DX generated no mip levels");

    let cache = fixture.open();
    assert_eq!(contents(&fixture.through(&cache, &source)), expected);
    assert_eq!(cache.stats.stored.load(Ordering::Relaxed), 1);

    wait_for(&entry_file(&cache, &source), |path| path.exists());
    assert_eq!(contents(&fixture.through(&cache, &source)), expected);
    assert_eq!(cache.stats.reused.load(Ordering::Relaxed), 1);

    // A new process (a later launch) replays the same entry.
    drop(cache);
    let reopened = fixture.open();
    assert_eq!(contents(&fixture.through(&reopened, &source)), expected);
    assert_eq!(reopened.stats.reused.load(Ordering::Relaxed), 1);
}

#[test]
fn default_pool_import_replacement_is_cached_and_reused() {
    let fixture = Fixture::new("default-pool", default_pool_create);
    let source = noise(DXT1, 1920, 1080);
    let expected = fixture.reference(&source);

    let cache = fixture.open();
    let generated = fixture.through(&cache, &source);
    assert_eq!(layout(&generated), expected.layout);
    assert_eq!(cache.stats.deferred.load(Ordering::Relaxed), 1);

    // The writer stores D3DX's own output, not an unreadable texture.
    wait_for(&entry_file(&cache, &source), |path| path.exists());
    assert_eq!(stored(&cache, &source), Some(expected));

    // Replay still goes through the replacement, which keeps its pool.
    let replayed = fixture.through(&cache, &source);
    assert_eq!(cache.stats.reused.load(Ordering::Relaxed), 1);
    assert_eq!(layout(&replayed), layout(&generated));
}

#[test]
fn damaged_entry_is_regenerated_and_replaced() {
    let fixture = Fixture::new("damaged", d3dx_create());
    let source = noise(DXT1, 1920, 1080);
    let expected = fixture.reference(&source);
    let cache = fixture.open();
    drop(fixture.through(&cache, &source));
    let path = entry_file(&cache, &source);
    wait_for(&path, |path| path.exists());

    let mut bytes = std::fs::read(&path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0x5A;
    std::fs::write(&path, &bytes).unwrap();

    assert_eq!(contents(&fixture.through(&cache, &source)), expected);
    assert_eq!(cache.stats.reused.load(Ordering::Relaxed), 0);
    assert_eq!(cache.stats.generated.load(Ordering::Relaxed), 2);

    wait_for(&path, |_| stored(&cache, &source).is_some());
    assert_eq!(contents(&fixture.through(&cache, &source)), expected);
    assert_eq!(cache.stats.reused.load(Ordering::Relaxed), 1);
}

#[test]
fn complete_power_of_two_sources_go_straight_to_d3dx() {
    let fixture = Fixture::new("complete", d3dx_create());
    let source = {
        let generated = fixture.reference(&noise(DXT1, 300, 200));
        entry::dds(&generated, generated.layout.levels).unwrap()
    };
    let expected = fixture.reference(&source);
    let cache = fixture.open();
    assert_eq!(contents(&fixture.through(&cache, &source)), expected);
    assert_eq!(cache.stats.lookups.load(Ordering::Relaxed), 0);
}

/// A fixture shared with a second thread. The device was created with
/// `D3DCREATE_MULTITHREADED`, so its runtime accepts calls from any thread.
struct Shared<'a>(&'a Fixture, &'a Cache);
unsafe impl Send for Shared<'_> {}

impl<'a> Shared<'a> {
    /// Taking `self` makes a closure capture the whole wrapper.
    fn parts(self) -> (&'a Fixture, &'a Cache) {
        (self.0, self.1)
    }
}

#[test]
fn concurrent_loads_share_one_reusable_entry() {
    let fixture = Fixture::new("concurrent", default_pool_create);
    let source = noise(DXT1, 1920, 1080);
    let expected = fixture.reference(&source);
    let cache = fixture.open();
    let state = FloatState::current();
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            let shared = Shared(&fixture, &cache);
            let (source, start) = (source.as_slice(), &start);
            let expected = expected.layout;
            scope.spawn(move || {
                let (fixture, cache) = shared.parts();
                start.wait();
                state.run(|| assert_eq!(layout(&fixture.through(cache, source)), expected));
            });
        }
    });
    wait_for(&entry_file(&cache, &source), |path| path.exists());
    assert_eq!(stored(&cache, &source), Some(expected));
    assert_eq!(std::fs::read_dir(&cache.directory).unwrap().count(), 1);
    let reopened = fixture.open();
    drop(fixture.through(&reopened, &source));
    assert_eq!(reopened.stats.reused.load(Ordering::Relaxed), 1);
}

/// D3DX's texels differ between threads with different floating-point
/// state; each state gets its own entry holding exactly its own output.
#[test]
fn each_thread_float_state_gets_its_own_exact_entry() {
    let fixture = Fixture::new("float-state", d3dx_create());
    let source = noise(DXT1, 1920, 1080);
    let cache = fixture.open();
    let main_state = FloatState::current();
    let main_expected = fixture.reference(&source);
    let source = source.as_slice();

    let shared = Shared(&fixture, &cache);
    let (other_state, other_expected, other_generated) = std::thread::scope(|scope| {
        scope
            .spawn(move || {
                let (fixture, cache) = shared.parts();
                let expected = fixture.reference(source);
                let generated = contents(&fixture.through(cache, source));
                (FloatState::current(), expected, generated)
            })
            .join()
            .unwrap()
    });
    assert_ne!(other_state, main_state);
    assert_ne!(
        other_expected, main_expected,
        "D3DX output did not depend on the state"
    );
    assert_eq!(other_generated, other_expected);
    assert_eq!(contents(&fixture.through(&cache, &source)), main_expected);
    assert_eq!(cache.stats.generated.load(Ordering::Relaxed), 2);

    wait_for(&entry_file_for(&cache, &source, other_state), |path| {
        path.exists()
    });
    wait_for(&entry_file_for(&cache, &source, main_state), |path| {
        path.exists()
    });
    assert_eq!(contents(&fixture.through(&cache, &source)), main_expected);
    let shared = Shared(&fixture, &cache);
    let other_replayed = std::thread::scope(|scope| {
        scope
            .spawn(move || {
                let (fixture, cache) = shared.parts();
                contents(&fixture.through(cache, source))
            })
            .join()
            .unwrap()
    });
    assert_eq!(other_replayed, other_expected);
    assert_eq!(cache.stats.reused.load(Ordering::Relaxed), 2);
}

/// Every format the cache can store: the engine receives exactly D3DX's
/// output whether the entry is replayed or not, and the common formats are
/// stored and replayed on the installed D3DX.
#[test]
fn every_format_is_exact_and_common_ones_are_reused() {
    let fixture = Fixture::new("formats", d3dx_create());
    let cache = fixture.open();
    let formats = [
        DXT1,
        u32::from_le_bytes(*b"DXT2"),
        u32::from_le_bytes(*b"DXT3"),
        u32::from_le_bytes(*b"DXT4"),
        u32::from_le_bytes(*b"DXT5"),
        21,
        22,
        32,
        33,
        20,
        23,
        24,
        25,
        26,
        30,
        51,
        50,
        28,
    ];
    let mut reused = Vec::new();
    for format in formats {
        for (width, height) in [(300, 200), (700, 500)] {
            let source = noise(format, width, height);
            let expected = fixture.reference(&source);
            let generated = contents(&fixture.through(&cache, &source));
            assert_eq!(generated, expected, "format {format:#x} generated");
            if cache.stats.stored.load(Ordering::Relaxed) as usize > reused.len() {
                wait_for(&entry_file(&cache, &source), |path| path.exists());
                let replayed = contents(&fixture.through(&cache, &source));
                assert_eq!(replayed, expected, "format {format:#x} replayed");
                reused.push(format);
                assert_eq!(
                    cache.stats.reused.load(Ordering::Relaxed) as usize,
                    reused.len()
                );
            }
        }
    }
    for required in [DXT1, u32::from_le_bytes(*b"DXT5"), 21] {
        assert_eq!(
            reused.iter().filter(|&&format| format == required).count(),
            2,
            "{required:#x} not reused"
        );
    }
}

/// `D3DXCreateTextureFromFileInMemoryEx` with defaults except `pool`.
fn create_in_pool(fixture: &Fixture, source: &[u8], pool: u32) -> IDirect3DTexture9 {
    const DEFAULT: u32 = u32::MAX;
    let create = unsafe {
        std::mem::transmute::<*mut c_void, CreateExFn>(export(
            "D3DXCreateTextureFromFileInMemoryEx",
        ))
    };
    let mut texture = std::ptr::null_mut();
    let result = unsafe {
        create(
            fixture.device.as_raw(),
            source.as_ptr().cast(),
            source.len() as u32,
            DEFAULT,
            DEFAULT,
            DEFAULT,
            0,
            0,
            pool,
            DEFAULT,
            DEFAULT,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut texture,
        )
    };
    assert!(result >= 0, "D3DX failed in pool {pool}: {result:#x}");
    unsafe { IDirect3DTexture9::from_raw(texture) }
}

/// Saving verifies a replay in the managed pool. The stored replay loads the
/// same texels in every pool that can be read back.
#[test]
fn stored_replays_do_not_depend_on_the_pool() {
    let fixture = Fixture::new("pools", d3dx_create());
    let cache = fixture.open();
    for format in [DXT1, u32::from_le_bytes(*b"DXT5"), 21] {
        for (width, height) in [(300, 200), (700, 500), (1920, 1080)] {
            let source = noise(format, width, height);
            let expected = contents(&fixture.through(&cache, &source));
            wait_for(&entry_file(&cache, &source), |path| path.exists());
            let bytes = std::fs::read(entry_file(&cache, &source)).unwrap();
            let key = entry::Source {
                fingerprint: cache.fingerprint,
                hash: key::source_hash(&source, FloatState::current()),
                len: source.len() as u32,
            };
            let stored = entry::decode(key, bytes, &source).unwrap();
            let dds = stored.replay();
            // D3DPOOL_MANAGED, D3DPOOL_SYSTEMMEM, D3DPOOL_SCRATCH
            for pool in [1, 2, 3] {
                let loaded = contents(&create_in_pool(&fixture, dds, pool));
                assert_eq!(
                    loaded, expected,
                    "format {format:#x} {width}x{height}, pool {pool}"
                );
            }
        }
    }
}

/// Wall time of D3DX generation against replay for the profiled layout.
/// Run with `--ignored --nocapture --test-threads=1`.
#[test]
#[ignore]
fn reuse_versus_generation_benchmark() {
    const ROUNDS: u32 = 8;
    let fixture = Fixture::new("benchmark", d3dx_create());
    let source = noise(DXT1, 1920, 1080);
    let cache = fixture.open();
    drop(fixture.through(&cache, &source));
    wait_for(&entry_file(&cache, &source), |path| path.exists());

    let started = Instant::now();
    for _ in 0..ROUNDS {
        drop(fixture.call(d3dx_create(), &source));
    }
    let generation = started.elapsed() / ROUNDS;
    let started = Instant::now();
    for _ in 0..ROUNDS {
        drop(fixture.through(&cache, &source));
    }
    let reuse = started.elapsed() / ROUNDS;
    assert_eq!(
        cache.stats.reused.load(Ordering::Relaxed),
        u64::from(ROUNDS)
    );
    println!("1920x1080 DXT1, {ROUNDS} rounds: D3DX {generation:?}, replay {reuse:?}");
}

/// Alternate native generation and cold creation, then replay the same
/// inputs once publication has finished. Keep writer time separate.
#[test]
#[ignore = "release D3D9 texture batch benchmark"]
fn cold_dds_batch() {
    let dxt5 = u32::from_le_bytes(*b"DXT5");
    let images = [
        noise(DXT1, 1920, 1080),
        noise(dxt5, 1024, 1024),
        noise(21, 1024, 1024),
        noise(dxt5, 2048, 1024),
    ];
    for (label, create) in [
        ("managed", d3dx_create()),
        ("default", default_pool_create as CreateFn),
    ] {
        let fixture = Fixture::new(label, create);
        let direct = || {
            for image in &images {
                drop(fixture.call(create, image));
            }
        };
        direct();
        for round in 0..5 {
            let root = fixture.root.join(round.to_string());
            for original in [round % 2 == 0, round % 2 != 0] {
                let started = Instant::now();
                if original {
                    direct();
                    println!("{label} native {:?} batch", started.elapsed());
                } else {
                    let cache = unsafe {
                        Cache::open(&root, 1 << 30, fixture.device.as_raw(), d3dx_create())
                    }
                    .unwrap();
                    for image in &images {
                        drop(fixture.through(&cache, image));
                    }
                    let wall = started.elapsed();
                    assert_eq!(
                        cache.stats.generated.load(Ordering::Relaxed),
                        images.len() as u64
                    );
                    for image in &images {
                        wait_for(&entry_file(&cache, image), |p| p.exists());
                    }
                    let disk = std::fs::read_dir(&cache.directory)
                        .unwrap()
                        .map(|f| f.unwrap().metadata().unwrap().len())
                        .sum::<u64>();
                    let drained = started.elapsed();
                    let start = Instant::now();
                    for image in &images {
                        drop(fixture.through(&cache, image));
                    }
                    let warm = start.elapsed();
                    assert_eq!(
                        cache.stats.reused.load(Ordering::Relaxed),
                        images.len() as u64
                    );
                    println!(
                        "{label} cache {wall:?} batch {drained:?} drained {disk} bytes {warm:?} warm"
                    );
                }
            }
        }
    }
}

#[test]
fn missing_mips_reuse_the_original_dds_levels() {
    let fixture = Fixture::new("missing-levels", d3dx_create());
    let chain = fixture.reference(&noise(DXT1, 512, 512));
    for supplied in [1, 2] {
        let source = entry::dds(&chain, supplied).unwrap();
        let expected = fixture.reference(&source);
        let cache = fixture.open();
        let path = entry_file(&cache, &source);
        assert_eq!(contents(&fixture.through(&cache, &source)), expected);
        wait_for(&path, |p| p.exists());
        let first = std::fs::metadata(&path).unwrap().len() as usize;
        let missing = expected.payload.len() - (source.len() - 128);
        assert!(
            first <= 80 + missing,
            "{first} bytes for {missing} missing bytes"
        );
        drop(cache);
        let reopened = fixture.open();
        assert_eq!(contents(&fixture.through(&reopened, &source)), expected);
        assert_eq!(reopened.stats.reused.load(Ordering::Relaxed), 1);
    }
}

#[test]
fn folder_evicts_the_cold_entry_and_reuses_the_recent_hit() {
    let fixture = Fixture::new("eviction", d3dx_create());
    let a = noise(DXT1, 256, 256);
    let mut b = a.clone();
    let mut c = a.clone();
    for byte in &mut b[128..] {
        *byte ^= 0x55;
    }
    for byte in &mut c[128..] {
        *byte ^= 0xaa;
    }
    let cache = fixture.open();
    for image in [&a, &b] {
        drop(fixture.through(&cache, image));
        wait_for(&entry_file(&cache, image), |p| p.exists());
    }
    let size = |image: &[u8]| std::fs::metadata(entry_file(&cache, image)).unwrap().len();
    let budget = size(&a) + size(&b) + 512;
    drop(cache);
    let cache = unsafe {
        Cache::open(
            &fixture.root,
            budget,
            fixture.device.as_raw(),
            d3dx_create(),
        )
    }
    .unwrap();
    assert_eq!(
        contents(&fixture.through(&cache, &a)),
        fixture.reference(&a)
    );
    drop(fixture.through(&cache, &c));
    wait_for(&entry_file(&cache, &c), |p| p.exists());
    assert!(!entry_file(&cache, &b).exists());
    for image in [&a, &c] {
        assert_eq!(
            contents(&fixture.through(&cache, image)),
            fixture.reference(image)
        );
    }
    assert_eq!(cache.stats.reused.load(Ordering::Relaxed), 3);
    let bytes: u64 = std::fs::read_dir(&cache.directory)
        .unwrap()
        .map(|file| file.unwrap().metadata().unwrap().len())
        .sum();
    assert!(bytes <= budget);
}

/// Run against a copy of a single version 3 fingerprint directory under
/// DDS_LEGACY. The test owns a second copy and checks each decoded level.
#[test]
#[ignore = "requires the captured December 30 version 3 cache fixture"]
fn legacy_folder() {
    use std::{fs, path::Path};
    let root = std::env::var("DDS_LEGACY").unwrap();
    let original = fs::read_dir(&root).unwrap().next().unwrap().unwrap().path();
    let fp = u128::from_str_radix(original.file_name().unwrap().to_str().unwrap(), 16).unwrap();
    let temp = std::env::temp_dir().join(format!("psycho-legacy-{}", std::process::id()));
    let dir = store::directory(&temp, fp);
    fs::create_dir_all(&dir).unwrap();
    let files: Vec<_> = fs::read_dir(&original)
        .unwrap()
        .map(|f| f.unwrap().file_name())
        .collect();
    for file in &files {
        fs::copy(original.join(file), dir.join(file)).unwrap();
    }
    let start = Instant::now();
    store::migrate_fixture(&dir, 256 << 20).unwrap();
    let elapsed = start.elapsed();
    let mut total = 0u64;
    let mut kept = 0;
    let mut converted = None;
    for file in &files {
        let old = fs::read(original.join(file)).unwrap();
        let source = entry::Source {
            fingerprint: fp,
            hash: u128::from_str_radix(Path::new(file).file_stem().unwrap().to_str().unwrap(), 16)
                .unwrap(),
            len: u32::from_le_bytes(old[40..44].try_into().unwrap()),
        };
        if let Ok(new) = fs::read(dir.join(file)) {
            if new.len() < old.len() {
                converted = Some(file);
            }
            total += new.len() as u64;
            kept += 1;
            assert_eq!(
                entry::decode(source, old, &[]).unwrap(),
                entry::decode(source, new, &[]).unwrap()
            );
        }
    }
    println!(
        "legacy {kept}/{} bytes={total} upgrade={elapsed:?}",
        files.len()
    );
    assert_eq!(kept, files.len());
    assert!(total <= 256 << 20);

    // Below budget, a legacy hit should compact just that file on the
    // writer, with the same result as the bulk conversion.
    let name = converted.unwrap();
    let path = dir.join(name);
    let expected = fs::read(&path).unwrap();
    fs::copy(original.join(name), &path).unwrap();
    let writer = store::Writer::start(dir, 1 << 30).unwrap();
    writer.hit(&path, true);
    wait_for(&path, |p| fs::read(p).is_ok_and(|bytes| bytes == expected));
    drop(writer);
    fs::remove_dir_all(temp).unwrap();
}

/// Leave no texture-sized free range in this standalone 32-bit process.
/// Reservations consume virtual addresses only and never commit pages.
fn with_fragmented_address_space<T>(size: usize, work: impl FnOnce() -> T) -> T {
    use libpsycho::os::windows::winapi::{virtual_release, virtual_reserve};
    struct Reservations(Vec<*mut c_void>);
    impl Drop for Reservations {
        fn drop(&mut self) {
            for block in self.0.drain(..) {
                // SAFETY: release each successful reservation exactly once.
                unsafe { virtual_release(block) }.unwrap();
            }
        }
    }
    let mut blocks = Reservations(Vec::with_capacity(4096));
    loop {
        // SAFETY: let the OS pick a new, disjoint range.
        let block = unsafe { virtual_reserve(None, size) };
        if block.is_null() {
            break;
        }
        blocks.0.push(block);
    }
    work()
}

#[test]
#[ignore = "run alone, reserves the process's free address ranges"]
fn pressure_capture_declines_large_readback() {
    let fixture = Fixture::new("pressure-read", d3dx_create());
    let image = noise(21, 2048, 1024);
    let texture = fixture.call(d3dx_create(), &image);
    let mut expected = fixture.reference(&image);
    let raw = texture.as_raw();
    // SAFETY: the test owns the texture and holds no other locks on it.
    let (capture, exact) = with_fragmented_address_space(4 << 20, || unsafe {
        (d3d::capture(raw), d3d::matches(raw, &expected))
    });
    assert!(matches!(capture, Err(d3d::Refusal::Memory)));
    assert!(exact);
    for index in [0, expected.payload.len() - 1] {
        expected.payload[index] ^= 1;
        assert!(!unsafe { d3d::matches(raw, &expected) });
        expected.payload[index] ^= 1;
        // Early rejection must also unlock the mismatching level.
        assert!(unsafe { d3d::matches(raw, &expected) });
    }
    assert_eq!(contents(&texture), expected);
}

#[test]
#[ignore = "run alone, reserves the process's free address ranges"]
fn pressure_writer_declines_large_save() {
    let fixture = Fixture::new("pressure-write", d3dx_create());
    let image = noise(21, 2048, 1024);
    let cache = fixture.open();
    let entry = fixture.reference(&image);
    let source = entry::Source {
        fingerprint: cache.fingerprint,
        hash: key::source_hash(&image, FloatState::current()),
        len: image.len() as u32,
    };
    let encoded = with_fragmented_address_space(4 << 20, || {
        entry::encode(source, entry.layout, &entry.payload, entry.layout.levels, 0)
    });
    assert!(encoded.is_none());
}

#[test]
#[ignore = "run alone, reserves the process's free address ranges"]
fn pressure_replay_keeps_verified_file() {
    let fixture = Fixture::new("pressure-replay", d3dx_create());
    let mut image = noise(21, 2048, 1024);
    image[128..].fill(128);
    let cache = fixture.open();
    drop(fixture.through(&cache, &image));
    let path = entry_file(&cache, &image);
    wait_for(&path, |file| file.exists());
    let source = entry::Source {
        fingerprint: cache.fingerprint,
        hash: key::source_hash(&image, FloatState::current()),
        len: image.len() as u32,
    };
    assert!(std::fs::metadata(&path).unwrap().len() < 4 << 20);
    let replay = with_fragmented_address_space(4 << 20, || unsafe {
        cache.replay(
            fixture.chain,
            fixture.device.as_raw(),
            &path,
            source,
            &image,
        )
    });
    assert!(replay.is_err());
    assert!(
        path.exists(),
        "memory pressure discarded a valid cached texture"
    );
    assert_eq!(
        contents(&fixture.through(&cache, &image)),
        fixture.reference(&image)
    );
    assert_eq!(cache.stats.reused.load(Ordering::Relaxed), 1);
}

#[test]
#[ignore = "run alone, reserves the process's free address ranges"]
fn pressure_deferred_copy_releases_reservation() {
    let fixture = Fixture::new("pressure-deferred", default_pool_create);
    let image = noise(21, 2048, 1024);
    let cache = fixture.open();
    let texture = fixture.call(default_pool_create, &image);
    let path = entry_file(&cache, &image);
    let state = FloatState::current();
    let source = entry::Source {
        fingerprint: cache.fingerprint,
        hash: key::source_hash(&image, state),
        len: image.len() as u32,
    };
    let result = with_fragmented_address_space(4 << 20, || unsafe {
        cache.save(
            fixture.chain,
            fixture.device.as_raw(),
            texture.as_raw(),
            &image,
            source,
            state,
            path.clone(),
            store::WriteMode::Create,
        )
    });
    assert!(!matches!(result, super::Generated::Deferred));
    drop(fixture.through(&cache, &image));
    wait_for(&path, |p| p.exists());
    assert_eq!(stored(&cache, &image), Some(fixture.reference(&image)));
}

#[test]
#[ignore = "run alone, reserves the process's free address ranges"]
fn pressure_fingerprint_does_not_require_a_module_sized_buffer() {
    let fixture = Fixture::new("pressure-fingerprint", d3dx_create());
    let fingerprint = || unsafe {
        key::fingerprint(
            fixture.device.as_raw(),
            fixture.chain.create as *const c_void,
        )
    };
    let expected = fingerprint().unwrap();
    let actual = with_fragmented_address_space(1 << 20, fingerprint);
    assert_eq!(actual.unwrap(), expected);
}
