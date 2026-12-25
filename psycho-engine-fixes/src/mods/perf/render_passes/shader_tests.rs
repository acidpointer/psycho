//! Execute the retail shader constant map and per-light routine in the private
//! PE. No device or game objects survive a call. The stock results, including
//! all four float lanes, are the oracle for the same inputs after patching.

use super::super::shader_windows;
use super::{NativeImage, report, stop};
use libpsycho::os::windows::patch::OwnedCodePatch;
use std::time::Instant;

// OwnedCodePatch takes process-lifetime byte strings. Only the private PE
// needs relocated addresses. Rebase the eight original table operands and
// the replacement's one table base. The exact match checks the PE fixups.
fn relocated(image: &NativeImage) -> [OwnedCodePatch; 5] {
    let delta = (image.address(0x400000) as usize).wrapping_sub(0x400000);
    let rebase = |bytes: &[u8], offsets: &[usize]| {
        let mut data = bytes.to_vec();
        for &offset in offsets {
            let operand = &mut data[offset..offset + 4];
            let value = u32::from_le_bytes(operand[..].try_into().unwrap());
            operand.copy_from_slice(&value.wrapping_add(delta as u32).to_le_bytes());
        }
        &*data.leak()
    };
    let mut sites = shader_windows::shader_windows(delta);
    let output = sites.last_mut().unwrap();
    *output = OwnedCodePatch::new(
        output.name(),
        output.address(),
        rebase(
            shader_windows::ORIGINAL_OUTPUT,
            &[0x23, 0x35, 0x43, 0x49, 0x8d, 0x9b, 0xa5, 0xab],
        ),
        rebase(shader_windows::OUTPUT, &[6]),
    );
    sites
}

// Thiscall, RET 0x2c. No pointer-valued draw argument is consumed before
// one of the dispatcher boundaries below.
type Configure = unsafe extern "thiscall" fn(
    *mut usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
    usize,
) -> usize;

struct Constants {
    map: [usize; 16],
    entries: Vec<[usize; 13]>,
    items: Vec<usize>,
}

impl Constants {
    fn new(count: usize) -> Self {
        let mut entries = vec![[0; 13]; count];
        let items = entries
            .iter_mut()
            .map(|e| e.as_mut_ptr() as usize)
            .collect();
        Self {
            map: [0; 16],
            entries,
            items,
        }
    }

    fn scan(&mut self, image: &NativeImage, defined: bool) -> usize {
        let base = if defined { 8 } else { 4 };
        self.map[5] = 0;
        self.map[9] = 0;
        self.map[base] = self.items.as_ptr() as usize;
        self.map[base + 1] = self.items.len() << 16;
        // The private mapping contains the native entry and the game's stack
        // cleanup. Either the scan completes or a terminal returns its inputs.
        let configure: Configure = unsafe { std::mem::transmute(image.address(0xe826d0)) };
        unsafe { configure(self.map.as_mut_ptr(), 0x127, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) }
    }
}

// Terminate at the first eligible entry, returning the actual pointer, saved
// cursor and (for regular entries) the saved shader register.
// Pops match the native epilogue. No virtual methods are substituted.
fn end_at_dispatch(image: &NativeImage) {
    // MOV [esi+2c],ecx captures the dispatch kind or defined index.
    // MOV [esi+34],eax; MOV eax,[esp+44]; MOV [esi+38],eax;
    // MOV eax,[esp+10]; MOV [esi+3c],eax; POP edi/esi/ebp/ebx; ADD esp,C; RET 2C
    static RETURN: &[u8] = &[
        0x89, 0x4e, 0x2c, 0x89, 0x46, 0x34, 0x8b, 0x44, 0x24, 0x44, 0x89, 0x46, 0x38, 0x8b, 0x44,
        0x24, 0x10, 0x89, 0x46, 0x3c, 0x5f, 0x5e, 0x5d, 0x5b, 0x83, 0xc4, 0x0c, 0xc2, 0x2c, 0,
    ];
    stop(image, 0xe82734, RETURN);
    stop(image, 0xe827da, RETURN);
}

#[test]
#[ignore = "requires the supported FalloutNV.exe"]
fn constant_entry_selection() {
    let image = NativeImage::load();
    end_at_dispatch(&image);
    let mut c = Constants::new(11);
    let mut run = || {
        let mut observed = Vec::new();
        for defined in [false, true] {
            for index in [0, 1, 5, 10] {
                for kind in 0..16 {
                    for (enabled, register, name) in [
                        (0, 2, 0),
                        (1, usize::MAX, 0),
                        (1, usize::MAX, 1),
                        (1, 3, 0),
                        (0xff, 0, 1),
                    ] {
                        c.entries.fill([0; 13]);
                        c.items[2] = 0;
                        let entry = &mut c.entries[index];
                        entry[2] = enabled;
                        entry[5] = (kind << 28) | 0x12345;
                        entry[7] = register;
                        entry[9] = name;
                        c.map.fill(0);
                        let result = c.scan(&image, defined);
                        assert_eq!(c.map[12], 0x127);
                        observed.push((result, c.map));
                    }
                }
            }
        }
        assert!(observed.iter().any(|(_, map)| map[13] != 0));
        assert!(observed.iter().any(|(_, map)| map[13] == 0));
        observed
    };
    let stock = run();
    let sites = relocated(&image);
    assert_eq!(super::super::apply_sites(&sites), sites.len());
    for (case, (a, b)) in stock.into_iter().zip(run()).enumerate() {
        assert_eq!(a, b, "constant case {case}");
    }
}

#[test]
#[ignore = "requires the supported FalloutNV.exe"]
fn constant_scan_preserves_failure_across_skips() {
    // Unknown regular tags follow the real failure edge at E82937. The
    // native loop then resumes, skips disabled entries and returns status.
    let image = NativeImage::load();
    let mut c = Constants::new(15);
    let mut run = || {
        let mut results = Vec::new();
        for failed in [None, Some(0), Some(7), Some(14)] {
            c.entries.fill([0; 13]);
            if let Some(index) = failed {
                c.entries[index][2] = 1;
                c.entries[index][5] = 0xf0000000;
            }
            results.push(c.scan(&image, false));
        }
        results
    };
    let native = run();
    assert_eq!(native, [0, 1, 1, 1]);
    let sites = relocated(&image);
    assert_eq!(super::super::apply_sites(&sites), sites.len());
    assert_eq!(native, run());
}

type SetLight = unsafe extern "C" fn(usize, *const usize, f32);

struct Lighting {
    light: [usize; 64],
    wrapper: [usize; 64],
    geometry: [usize; 48],
    pass: [usize; 4],
}

impl Lighting {
    fn new() -> Self {
        Self {
            light: [0; 64],
            wrapper: [0; 64],
            geometry: [0; 48],
            pass: [0; 4],
        }
    }

    fn bind(&mut self, image: &NativeImage) -> SetLight {
        self.pass[0] = self.geometry.as_ptr() as usize;
        self.wrapper[0xf8 / 4] = self.light.as_ptr() as usize;
        self.wrapper[0xf4 / 4] = 1;
        self.wrapper[0xd0 / 4] = 0.73456_f32.to_bits() as usize;
        self.wrapper[0xd4 / 4] = 0.25_f32.to_bits() as usize;
        self.light[0xc4 / 4] = 0.78123_f32.to_bits() as usize;
        for (i, value) in [1.125_f32, -0.0, -8.5].into_iter().enumerate() {
            self.light[0x8c / 4 + i] = value.to_bits() as usize;
            self.light[0xd4 / 4 + i] = (value + 0.34321).to_bits() as usize;
        }
        self.light[0xe0 / 4] = 128_f32.to_bits() as usize;
        self.light[0xf0 / 4] = 1_f32.to_bits() as usize;
        // All globals are inside this mapping. The pass and geometry live
        // throughout the calls. A null shader property bypasses virtual LOD.
        unsafe {
            image
                .address(0x11f91e0)
                .cast::<usize>()
                .write(self.pass.as_ptr() as usize);
            image.address(0x11f91e4).cast::<u32>().write(0x154);
            // Select the non-ambient directional path at B7095A.
            image.address(0x11f91de).cast::<u8>().write(1);
            std::mem::transmute::<*mut std::ffi::c_void, SetLight>(image.address(0xb70820))
        }
    }
}

#[test]
#[ignore = "requires the supported FalloutNV.exe"]
fn light_records_match_bit_for_bit() {
    let image = NativeImage::load();
    let mut data = Lighting::new();
    let light = data.bind(&image);
    let mut run = || {
        let mut observed = Vec::new();
        for point in [1, 0] {
            data.wrapper[0xf4 / 4] = point;
            for index in [0, 3, 7, 8] {
                for hdr in [0u8, 1] {
                    for dimmer in [0.0f32, 0.81234, 1.0, 1.3456] {
                        for scale in [-1.0f32, 0.125, 1.0, 1.5678] {
                            for bits in [
                                0u32, 0x80000000, 1, 0x3f7ffffd, 0x41555555, 0x7f800000,
                                0x7fc01234, 0x7f800001,
                            ] {
                                data.light[0xc4 / 4] = dimmer.to_bits() as usize;
                                data.light[0xd8 / 4] = bits as usize;
                                data.light[0x90 / 4] = bits as usize;
                                data.light[0xe0 / 4] = bits as usize;
                                // Includes all staged position, colour and radius slots.
                                let slots = image.address(0x11fa0d0).cast::<[u32; 104]>();
                                unsafe {
                                    slots.write([0xcdcdcdcd; 104]);
                                    image.address(0x11f941e).cast::<u8>().write(hdr);
                                    light(index, data.wrapper.as_ptr(), scale);
                                    observed.push(slots.read());
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_ne!(observed[0][3], 0xcdcdcdcd);
        observed
    };
    let stock = run();
    let sites = relocated(&image);
    // Every subset of the three independent light sites must work if
    // a different owner has modified a neighbouring instruction range.
    for mask in 1..8 {
        let mut installed = Vec::new();
        for (i, site) in sites[2..].iter().enumerate() {
            if mask & (1 << i) != 0 {
                installed.push(site.apply().unwrap().unwrap());
            }
        }
        for (case, (expected, actual)) in stock.iter().zip(run()).enumerate() {
            assert_eq!(expected, &actual, "light case {case}, mask {mask}");
        }
        for site in installed {
            site.restore().unwrap();
        }
    }
}

#[test]
#[ignore = "explicit release benchmark on the supported FalloutNV.exe"]
fn shader_native_benchmark() {
    let image = NativeImage::load();
    let mut data = Lighting::new();
    let light = data.bind(&image);
    let mut constants = Constants::new(64);
    for patched in [false, true] {
        if patched {
            let sites = relocated(&image);
            assert_eq!(super::super::apply_sites(&sites), sites.len());
        }
        for defined in [false, true] {
            for mixed in [false, true] {
                for (i, e) in constants.entries.iter_mut().enumerate() {
                    e[2] = usize::from(mixed && i % 2 == 0);
                    e[5] = if defined { 0x10000000 } else { 0x20000000 };
                }
                let mut times = Vec::new();
                for _ in 0..21 {
                    let start = Instant::now();
                    for _ in 0..12000 {
                        assert_eq!(constants.scan(&image, defined), 0);
                    }
                    times.push(start.elapsed().as_nanos() as f64 / (12000. * 64.));
                }
                report(patched, &format!("defined={defined} mixed={mixed}"), times);
            }
        }
        let mut times = Vec::new();
        for _ in 0..21 {
            let start = Instant::now();
            for i in 0..50000 {
                unsafe { light(i & 7, data.wrapper.as_ptr(), 1.125) };
            }
            times.push(start.elapsed().as_nanos() as f64 / 50000.);
        }
        report(patched, "point light", times);
    }
}
