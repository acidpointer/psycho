//! Run the retail `SoundList` map, its item pool and the sound deleting
//! destructor in a private image. The map is caller-owned but uses the real
//! `SoundList` vtable. The pool free list is seeded with caller-owned items, so
//! the pool never refills from the uninitialized game heap. The image's
//! `MemoryManager::Free` entry jumps to a recorder. No engine entrypoint,
//! thread or audio device runs.

use super::*;
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use libpsycho::os::windows::winapi::flush_instructions_cache;
use std::sync::atomic::AtomicUsize;

const POOL_FREE_HEAD: usize = 0x011C_5F58;
const SET_AT: usize = 0x00A0_C6C0;
const REMOVE_AT: usize = 0x00A1_E240;
const SOUND_INIT: usize = 0x00AE_95E0;
const BASE_SOUND_VTABLE: usize = 0x010A_3964;
const SOUND_BYTES: usize = 0x230;

type SetAtFn = unsafe extern "thiscall" fn(*mut u32, u32, u32);
type RemoveAtFn = unsafe extern "thiscall" fn(*mut u32, u32) -> u8;
type InitFn = unsafe extern "thiscall" fn(*mut u32);

static FREED: AtomicUsize = AtomicUsize::new(0);

unsafe extern "thiscall" fn record_free(_heap: *mut c_void, ptr: *mut c_void) {
    FREED.store(ptr as usize, Ordering::SeqCst);
}

struct Fixture {
    image: NativeImage,
    _pool: Box<[[u32; 3]]>,
}

impl Fixture {
    fn new() -> Self {
        let image = NativeImage::load();
        let mut pool = vec![[0u32; 3]; 64].into_boxed_slice();
        for index in 0..pool.len() - 1 {
            pool[index][0] = pool.as_ptr().wrapping_add(index + 1) as u32;
        }
        // SAFETY: the fixture alone owns this image. Its pool head is a
        // zero-initialized static; the seeded chain outlives every call.
        unsafe {
            image
                .address(POOL_FREE_HEAD)
                .cast::<u32>()
                .write(pool.as_ptr() as u32)
        };
        let free = image.address(MEMORY_MANAGER_FREE).cast::<u8>();
        let displacement = (record_free as FreeFn as usize).wrapping_sub(free as usize + 5);
        // SAFETY: replace only the private image's free entry with a JMP.
        unsafe {
            free.write(0xE9);
            free.add(1)
                .cast::<u32>()
                .write_unaligned(displacement as u32);
        }
        flush_instructions_cache(free.cast(), 5).unwrap();
        Self { image, _pool: pool }
    }

    fn va(&self, va: usize) -> usize {
        self.image.address(va) as usize
    }

    fn pool_head(&self) -> u32 {
        // SAFETY: a private, mapped image static.
        unsafe { self.image.address(POOL_FREE_HEAD).cast::<u32>().read() }
    }

    // SAFETY (all three): the native thiscall functions get a map that
    // uses the real vtable, with one bucket. Every item comes from the seeded pool.
    fn set_at(&self, map: &mut [u32; 4], key: u32, value: u32) {
        let set_at: SetAtFn = unsafe { core::mem::transmute(self.va(SET_AT)) };
        unsafe { set_at(map.as_mut_ptr(), key, value) };
    }

    fn remove_at(&self, map: &mut [u32; 4], key: u32) {
        let remove_at: RemoveAtFn = unsafe { core::mem::transmute(self.va(REMOVE_AT)) };
        assert_eq!(unsafe { remove_at(map.as_mut_ptr(), key) }, 1);
    }

    /// Delete a freshly initialized sound through its real vtable slot.
    fn delete_sound(&self, sound: &mut [u32]) {
        sound.fill(0);
        sound[0] = self.va(SOUND_VTABLE) as u32;
        // SAFETY: native BSGameSound::Init fills this caller-owned sound
        // without calls or allocation, so every destructor release is null.
        let init: InitFn = unsafe { core::mem::transmute(self.va(SOUND_INIT)) };
        unsafe { init(sound.as_mut_ptr()) };
        // SAFETY: the destructor slot of the image's BSWin32GameSound vtable.
        let delete: DeleteSoundFn = unsafe { *(self.va(SOUND_VTABLE) as *const DeleteSoundFn) };
        unsafe { delete(sound.as_mut_ptr().cast(), DELETE_FLAG_FREE) };
    }
}

fn new_map(fixture: &Fixture, bucket: &mut [u32; 1]) -> [u32; 4] {
    bucket[0] = 0;
    [
        fixture.va(SOUND_LIST_VTABLE) as u32,
        1,
        bucket.as_mut_ptr() as u32,
        0,
    ]
}

/// `[next, key, value]` of a pool item.
fn item(address: u32) -> [u32; 3] {
    // SAFETY: test-owned pool memory.
    unsafe { (address as *const [u32; 3]).read() }
}

#[test]
#[ignore = "requires the supported image"]
fn removed_sound_list_memory_waits_for_a_main_thread_frame() {
    let fixture = Fixture::new();
    let mut sound = vec![0u32; SOUND_BYTES / 4];
    let sound_ptr = sound.as_ptr() as usize;

    // Native: a reader standing on the removed item is moved onto the pool
    // free list, and the next insertion reuses the item for another value.
    let mut bucket = [0u32; 1];
    let mut map = new_map(&fixture, &mut bucket);
    for key in 1..=3 {
        fixture.set_at(&mut map, key, 0x1000 * key);
    }
    let third = bucket[0];
    let reader = item(third)[0];
    let first = item(reader)[0];
    assert_eq!(item(reader)[1], 2);
    fixture.remove_at(&mut map, 2);
    assert_ne!(item(reader)[0], first, "native unlink keeps the successor");
    fixture.set_at(&mut map, 4, 0xF516_FB5C);
    assert_eq!(bucket[0], reader, "native pool reuses the removed item");
    assert_eq!(item(reader)[2], 0xF516_FB5C);
    FREED.store(0, Ordering::SeqCst);
    fixture.delete_sound(&mut sound);
    assert_eq!(
        FREED.load(Ordering::SeqCst),
        sound_ptr,
        "native frees at once"
    );

    install_at(|va| fixture.va(va)).unwrap();
    assert!(is_live());

    // Patched: the same steps keep the removed item and the destroyed sound
    // reserved, with the item still linked to its successor.
    let mut bucket = [0u32; 1];
    let mut map = new_map(&fixture, &mut bucket);
    for key in 1..=3 {
        fixture.set_at(&mut map, key, 0x1000 * key);
    }
    let reader = item(bucket[0])[0];
    let first = item(reader)[0];
    fixture.remove_at(&mut map, 2);
    assert_eq!(item(reader), [first, 2, 0], "value cleared, successor kept");
    assert_eq!(map[3], 2);
    fixture.set_at(&mut map, 4, 0xF516_FB5C);
    assert_ne!(bucket[0], reader, "the removed item is not reused");
    assert_eq!(item(reader), [first, 2, 0]);
    FREED.store(0, Ordering::SeqCst);
    fixture.delete_sound(&mut sound);
    assert_eq!(FREED.load(Ordering::SeqCst), 0, "free waits for a frame");
    assert_eq!(
        sound[0],
        fixture.va(BASE_SOUND_VTABLE) as u32,
        "destroyed now"
    );

    // A main-thread frame ends the grace period; the next retirement then
    // releases the older entries through the native pool and free routine.
    observe_event(EngineEvent::WorldFrame);
    assert_eq!(FREED.load(Ordering::SeqCst), 0);
    fixture.remove_at(&mut map, 3);
    assert_eq!(FREED.load(Ordering::SeqCst), sound_ptr);
    assert_eq!(fixture.pool_head(), reader, "item returned to the pool");
    assert_eq!(item(reader)[1], 0, "native Deallocate cleared the key");
    let snapshot = diagnostic_snapshot();
    assert_eq!(
        (
            snapshot.deferred_items,
            snapshot.deferred_sounds,
            snapshot.released
        ),
        (2, 1, 2)
    );
    assert_eq!(snapshot.immediate_releases, 0);
}
