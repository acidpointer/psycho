//! Execute retail LoadFromFilename from the image-info result to the D3DX
//! call in a private PE. Measure the allocation before trusting its length.

use super::{DXT1, Fixture, contents, d3dx_create, entry, entry_file, key, noise, wait_for};
use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use crate::mods::perf::native::direct_calls::test_support::stop;
use std::sync::atomic::Ordering;

// Enter at E68C37 with the original size local, data, and D3DXIMAGE_INFO.
// The observation at E68DCD returns the actual pushed data and size in EDX:EAX.
#[unsafe(naked)]
unsafe extern "C" fn rewrite(
    entry: usize,
    data: *mut u8,
    len: usize,
    info: &key::ImageInfo,
) -> u64 {
    core::arch::naked_asm!(
        "push ebp",
        "mov ebp, esp",
        "push ebx",
        "push esi",
        "push edi",
        "sub esp, 0x50",
        "mov edx, [ebp+8]",
        "mov ebx, [ebp+12]",
        "mov esi, [ebp+20]",
        "lea edi, [esp+0x28]",
        "mov ecx, 7",
        "rep movsd",
        "mov edi, [ebp+16]",
        "mov [esp+0xc], edi",
        "mov ecx, 4",
        "call edx",
        "add esp, 0x50",
        "pop edi",
        "pop esi",
        "pop ebx",
        "pop ebp",
        "ret",
    )
}

#[test]
#[ignore = "requires the verified retail PE and a real D3D9 device"]
fn retail_mip_skip_passes_the_allocated_dds_to_d3dx() {
    let image = NativeImage::load();
    let delta = (image.address(0x400000) as usize).wrapping_sub(0x400000);
    for patch in crate::mods::perf::textures::loader::patches(delta) {
        patch.apply().unwrap();
    }
    let fixture = Fixture::new("mip-skip", d3dx_create());
    let cache = fixture.open();
    let inspect = fixture.chain.image_info;
    // Bind just the two game-heap calls to owned buffers in this process.
    // Their exact lengths remain observable even on a failing assertion.
    unsafe extern "thiscall" fn allocate(out: &mut Vec<u8>, len: usize) -> *mut u8 {
        out.resize(len, 0);
        out.as_mut_ptr()
    }
    unsafe extern "thiscall" fn release(input: &mut Vec<u8>, ptr: *mut u8) {
        if input.as_mut_ptr() == ptr {
            drop(std::mem::take(input));
        }
    }
    for (site, target) in [
        (0xe68d64, allocate as *const ()),
        (0xe68db6, release as *const ()),
    ] {
        let offset = (target as usize).wrapping_sub(image.address(site + 5) as usize);
        stop(&image, site + 1, &offset.to_le_bytes());
    }
    // Pop device, data, length, result slot and the saved EBP, then return.
    stop(&image, 0xe68dcd, &[0x58, 0x58, 0x5a, 0x59, 0x5d, 0xc3]);
    for (format, height) in [(DXT1, 32), (u32::from_le_bytes(*b"DXT5"), 32), (DXT1, 64)] {
        let original = fixture.reference(&noise(format, 64, height));
        let source = entry::dds(&original, 3).unwrap();
        for (skip, minimum, width) in [(0, 0, 64), (1, 3, 64), (1, 0, 32), (2, 1, 16)] {
            let mut input = source.clone();
            let mut output = Vec::<u8>::new();
            let mut info = key::ImageInfo::default();
            assert_eq!(
                unsafe { inspect(input.as_ptr().cast(), input.len() as u32, &mut info) },
                0
            );
            unsafe {
                image.address(0x126efc4).cast::<u32>().write(skip);
                image.address(0x126efc8).cast::<u32>().write(minimum);
            }
            stop(
                &image,
                0xe68d60,
                &std::ptr::addr_of_mut!(output).addr().to_le_bytes(),
            );
            stop(
                &image,
                0xe68db2,
                &std::ptr::addr_of_mut!(input).addr().to_le_bytes(),
            );
            let args = unsafe {
                rewrite(
                    image.address(0xe68c37) as usize,
                    input.as_mut_ptr(),
                    input.len(),
                    &info,
                )
            };
            let data = if width == 64 { &input } else { &output };
            assert_eq!(input.is_empty(), width != 64);
            assert_eq!(args as usize, data.as_ptr() as usize);
            assert_eq!(
                (args >> 32) as usize,
                data.len(),
                "skip={skip}, minimum={minimum}"
            );
            assert!(source.ends_with(&data[128..]));
            let expected = fixture.reference(data);
            assert_eq!(expected.layout.width, width);
            assert_eq!(contents(&fixture.through(&cache, data)), expected);
            if height == 64 && width == 32 {
                assert!(cache.stats.stored.load(Ordering::Relaxed) > 0);
                wait_for(&entry_file(&cache, data), |path| path.exists());
                let hits = &cache.stats.reused;
                let before = hits.load(Ordering::Relaxed);
                assert_eq!(contents(&fixture.through(&cache, data)), expected);
                assert_eq!(hits.load(Ordering::Relaxed), before + 1);
            }
        }
    }
}
