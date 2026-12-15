//! Test-only loader for the verified supported executable.
//!
//! Relocate the PE, resolve its real kernel imports, and run the unchanged
//! native CRT heap and per-thread initializers (`0xecc3cb`/`0xecc3dd`). No game
//! entrypoint or C++ initializer runs. Callers then execute individual native
//! allocator routines against their own owner objects.

use libpsycho::os::windows::winapi::{
    flush_instructions_cache, get_proc_address, load_library_a, virtual_alloc_rwx, virtual_release,
};
use std::{ffi::CStr, ffi::c_void, ptr};

pub(crate) struct NativeImage(*mut u8, bool);

impl NativeImage {
    pub(crate) fn load() -> Self {
        let path = std::env::var("PSYCHO_FNV_EXE").unwrap_or_else(|_| {
            concat!(env!("CARGO_MANIFEST_DIR"), "/../fnv_reverse/FalloutNV.exe").into()
        });
        let path = if path.starts_with('/') {
            format!("Z:{path}")
        } else {
            path
        };
        let file = std::fs::read(path).expect("supported FalloutNV.exe required");
        // Exact fixture whose SHA-256 is recorded with the native contract.
        let fingerprint = file.iter().fold(0xcbf29ce484222325u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
        });
        assert_eq!(
            fingerprint, 0x4eea5007dbb61744,
            "unsupported native fixture"
        );
        let u16_at = |p| u16::from_le_bytes(file[p..p + 2].try_into().unwrap()) as usize;
        let u32_at = |p| u32::from_le_bytes(file[p..p + 4].try_into().unwrap()) as usize;
        let pe = u32_at(0x3c);
        let optional = pe + 24;
        assert_eq!(u16_at(pe + 4), 0x14c);
        assert_eq!(u32_at(optional + 28), 0x400000);
        assert_eq!(file.len(), 16_084_808);
        let size = u32_at(optional + 56).div_ceil(0x1000) * 0x1000;
        let mut image = Self(
            virtual_alloc_rwx(size)
                .expect("native image mapping")
                .cast(),
            false,
        );
        unsafe { ptr::copy_nonoverlapping(file.as_ptr(), image.0, u32_at(optional + 60)) };
        for index in 0..u16_at(pe + 6) {
            let section = optional + u16_at(pe + 20) + index * 40;
            let rva = u32_at(section + 12);
            let raw_size = u32_at(section + 16);
            let raw = u32_at(section + 20);
            assert!(rva + raw_size <= size && raw + raw_size <= file.len());
            unsafe { ptr::copy_nonoverlapping(file.as_ptr().add(raw), image.0.add(rva), raw_size) };
        }
        let relocation = u32_at(optional + 96 + 5 * 8);
        let limit = relocation + u32_at(optional + 100 + 5 * 8);
        let delta = (image.0 as u32).wrapping_sub(0x400000);
        let mut block = relocation;
        while block < limit {
            let page = unsafe { image.word(block) };
            let bytes = unsafe { image.word(block + 4) };
            assert!(bytes >= 8 && block + bytes <= limit);
            for offset in (8..bytes).step_by(2) {
                let relocation =
                    unsafe { ptr::read_unaligned(image.0.add(block + offset).cast::<u16>()) };
                match relocation >> 12 {
                    0 => (),
                    3 => unsafe {
                        let slot = image
                            .0
                            .add(page + (relocation as usize & 0xfff))
                            .cast::<u32>();
                        ptr::write_unaligned(slot, ptr::read_unaligned(slot).wrapping_add(delta));
                    },
                    kind => panic!("unsupported native relocation {kind}"),
                }
            }
            block += bytes;
        }
        // Only kernel imports belong to the executed native heap call graph.
        let mut descriptor = u32_at(optional + 96 + 8);
        while unsafe { image.word(descriptor + 12) } != 0 {
            let name = unsafe { CStr::from_ptr(image.0.add(image.word(descriptor + 12)).cast()) };
            if name.to_bytes().eq_ignore_ascii_case(b"KERNEL32.dll") {
                let module = load_library_a("kernel32.dll").unwrap();
                let mut names = unsafe { image.word(descriptor) };
                let mut slots = unsafe { image.word(descriptor + 16) };
                while unsafe { image.word(names) } != 0 {
                    let entry = unsafe { image.word(names) };
                    assert_eq!(entry & 0x8000_0000, 0);
                    let symbol = unsafe { CStr::from_ptr(image.0.add(entry + 2).cast()) }
                        .to_str()
                        .unwrap();
                    let function = get_proc_address(module, symbol).unwrap();
                    unsafe {
                        ptr::write_unaligned(image.0.add(slots).cast::<usize>(), function as usize)
                    };
                    names += 4;
                    slots += 4;
                }
            }
            descriptor += 20;
        }
        flush_instructions_cache(image.0.cast(), size).unwrap();
        // Native startup (0xecc3cb/0xecc3dd) initializes the CRT heap and
        // per-thread formatter state before any game heap calls. Execute those
        // unchanged routines, not the game entrypoint or C++ initializers.
        let heap_init: unsafe extern "C" fn(i32) -> i32 =
            unsafe { std::mem::transmute(image.address(0xeddb6a)) };
        let thread_init: unsafe extern "C" fn() -> i32 =
            unsafe { std::mem::transmute(image.address(0xed1327)) };
        assert_ne!(unsafe { heap_init(1) }, 0);
        assert_ne!(unsafe { thread_init() }, 0);
        image.1 = true;
        image
    }

    unsafe fn word(&self, rva: usize) -> usize {
        unsafe { ptr::read_unaligned(self.0.add(rva).cast::<u32>()) as usize }
    }

    pub(crate) fn address(&self, va: usize) -> *mut c_void {
        unsafe { self.0.add(va - 0x400000).cast() }
    }
}

impl Drop for NativeImage {
    fn drop(&mut self) {
        // Free the native FLS slot (and its native callback) before unmapping
        // the image; otherwise Wine invokes unmapped code at test-thread exit.
        let thread_term: unsafe extern "C" fn() =
            unsafe { std::mem::transmute(self.address(0xed1041)) };
        if self.1 {
            unsafe { thread_term() };
        }
        unsafe { virtual_release(self.0.cast()) }.unwrap();
    }
}
