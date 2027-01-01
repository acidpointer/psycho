//! Execute retail render-loop fragments in the isolated supported PE image.
//! The test owns every input and terminal instruction. No game entry point,
//! renderer or graphics device runs. Native and patched runs share addresses.

#[path = "shader_tests.rs"]
mod shader_tests;

use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
use crate::mods::perf::native::direct_calls::test_support::stop;
use core::{arch::naked_asm, ffi::c_void, ptr};
use std::time::Instant;

// The three fragments run with the owner's register inputs. ESP at CALL
// points four bytes above the native fragment's ESP. The stack arguments
// start at +84 after PUSHAD and the 48-byte native scratch reservation.
// Safety: every pointer belongs to the same fixture, rounds is positive,
// and the exits below must be installed before entering these fragments.
#[unsafe(naked)]
unsafe extern "C" fn commands(
    sites: *const *mut c_void,
    settings: *mut usize,
    property: *mut usize,
    tls: *const *const usize,
    list: *const usize,
    rounds: usize,
) -> usize {
    naked_asm!(
        "pushad",
        "sub esp, 48",
        "mov esi, [esp+88]",
        "mov eax, [esp+92]",
        "mov [esp+0x24], eax",
        "2:",
        "mov ebx, [esp+92]",
        "mov ebp, [esp+96]",
        "xor edi, edi",
        "mov eax, [esp+84]",
        "call dword ptr [eax+4]",
        "mov eax, [esp+100]",
        "mov ecx, [esp+84]",
        "call dword ptr [ecx]",
        "dec dword ptr [esp+104]",
        "jnz 2b",
        "mov [esp+76], eax",
        "add esp, 48",
        "popad",
        "ret",
    )
}

// Enter just before the native GetHead. The renderer holds the group array,
// ESI its byte offset and EBP the address of the current bucket number.
// Safety: all linked nodes and pass records remain live through the drain.
#[unsafe(naked)]
unsafe extern "C" fn drain(
    site: *mut c_void,
    renderer: *mut usize,
    bucket: usize,
    key: *const usize,
    kind: *mut u8,
) -> usize {
    naked_asm!(
        "pushad",
        "sub esp, 48",
        "mov edi, [esp+88]",
        "xor esi, esi",
        "lea ebp, [esp+92]",
        "mov eax, [esp+96]",
        "mov [esp+0x18], eax",
        "mov eax, [esp+100]",
        "mov [esp+0x20], eax",
        "mov dword ptr [esp+0x24], 0",
        "mov dword ptr [esp+0xc], 0",
        "mov byte ptr [esp+0xb], 1",
        "call dword ptr [esp+84]",
        "movzx eax, byte ptr [esp+0x1c]",
        "mov [esp+76], eax",
        "add esp, 48",
        "popad",
        "ret",
    )
}

fn image() -> NativeImage {
    let image = NativeImage::load();
    stop(&image, 0xb64136, &[0xc3]);
    stop(&image, 0xb641c3, &[0x89, 0xd0, 0xc3]); // pass argument
    for exit in [0xb643ef, 0xb6430d] {
        stop(&image, exit, &[0x31, 0xc0, 0xc3]);
    }
    stop(&image, 0xb9a348, &[0xc3]);
    image
}

struct Commands {
    settings: [usize; 104],
    groups: [[usize; 16]; 6],
    tls: [usize; 176],
    property: [usize; 16],
    dirty: [usize; 5],
    pass: [usize; 4],
}

impl Commands {
    fn new() -> Self {
        Self {
            settings: [0; 104],
            groups: [[0; 16]; 6],
            tls: [0; 176],
            property: [0; 16],
            dirty: [0; 5],
            pass: [0, 0x13e, 0, 0],
        }
    }

    fn run(&mut self, image: &NativeImage, count: Option<usize>, rounds: usize) -> usize {
        for (i, group) in self.groups.iter().enumerate() {
            self.settings[0x174 / 4 + i] = group.as_ptr() as usize;
        }
        let items = [self.pass.as_ptr()];
        let list = [0, items.as_ptr() as usize, 0, 0, count.unwrap_or(0)];
        let sites = [image.address(0xb64161), image.address(0xb640a8)];
        unsafe {
            commands(
                sites.as_ptr(),
                self.settings.as_mut_ptr(),
                self.property.as_mut_ptr(),
                &self.tls.as_ptr(),
                count.map_or(ptr::null(), |_| list.as_ptr()),
                rounds,
            )
        }
    }
}

// The loop calls the actual RenderPassImmediately with an unmatched pass
// ID. Its native rejection path returns before touching graphics state.
struct Batch {
    group: [usize; 26],
    nodes: Vec<[usize; 3]>,
    passes: Vec<[usize; 4]>,
    geometry: [usize; 49],
}

impl Batch {
    fn new(n: usize) -> Self {
        Self {
            group: [0; 26],
            nodes: vec![[0; 3]; n + 1],
            passes: vec![[0; 4]; n],
            geometry: [0; 49],
        }
    }

    fn prepare(&mut self, bucket: usize, split: usize, spare: bool) {
        let n = self.passes.len();
        let first = self.nodes.as_mut_ptr();
        let addr = |i: usize| first.wrapping_add(i) as usize;
        self.group.fill(0);
        self.group[5 * bucket + 1..5 * bucket + 5].copy_from_slice(&[
            addr(0),
            addr(n - 1),
            if spare { addr(n) } else { 0 },
            n,
        ]);
        self.group[25] = n;
        self.nodes[n] = [0; 3];
        for (i, pass) in self.passes.iter_mut().enumerate() {
            *pass = [
                self.geometry.as_ptr() as usize,
                0x13e | (usize::from(i < split) << 24),
                0,
                0,
            ];
            self.nodes[i] = [
                if i + 1 < n { addr(i + 1) } else { 0 },
                if i > 0 { addr(i - 1) } else { 0 },
                pass.as_ptr() as usize,
            ];
        }
    }

    fn run(&mut self, image: &NativeImage, bucket: usize) -> (usize, u8) {
        let mut renderer = [0, 0, self.group.as_mut_ptr() as usize];
        let mut kind = 0xff;
        let result = unsafe {
            drain(
                image.address(0xb9a252),
                renderer.as_mut_ptr(),
                bucket,
                &0x172,
                &mut kind,
            )
        };
        (result, kind)
    }
}

#[test]
#[ignore = "requires the supported FalloutNV.exe"]
fn render_pass_native_equivalence() {
    let image = image();
    let mut c = Commands::new();
    let mut batch = Batch::new(17);
    let mut check = || {
        let mut commands = Vec::new();
        // Only one group at a time is active. Compare the actual selection
        // against retail for every group count and wrapped thread indices.
        c.settings[0x84 / 4] = 0;
        c.groups.fill([0; 16]);
        for count in 1..=c.groups.len() {
            c.settings[0x18c / 4] = count;
            for active in 0..count {
                c.groups[active][13..15].fill(1);
                for index in [0, 1, 2, 3, 4, 5, count, count + 1, usize::MAX] {
                    c.tls[0x2bc / 4] = index;
                    c.property.fill(0);
                    c.run(&image, Some(1), 1);
                    commands.push((c.property, c.dirty));
                }
                c.groups[active].fill(0);
            }
        }
        for index in [0, 1, 2, 3] {
            for active in [0, 1, usize::MAX] {
                for flags in 0..32 {
                    c.settings[0x18c / 4] = 2;
                    c.settings[0x84 / 4] = ((flags >> 3) & 1) << 8;
                    c.groups[1][13] = active;
                    c.groups[1][14] = (flags >> 2) & 1;
                    c.tls[0x2bc / 4] = index;
                    for count in [None, Some(0), Some(1)] {
                        c.property.fill(0);
                        c.property[8] = 0x12340001 | ((flags & 1) << 9);
                        c.property[9] = 0xdead0001 | ((flags & 2) << 5);
                        c.property[14] = 17;
                        if flags & 16 != 0 {
                            c.property[15] = c.dirty.as_mut_ptr() as usize;
                        }
                        c.dirty[4] = 23;
                        let pass = c.run(&image, count, 1);
                        assert_eq!(
                            pass,
                            if count == Some(1) {
                                c.pass.as_ptr() as usize
                            } else {
                                0
                            }
                        );
                        commands.push((c.property, c.dirty));
                    }
                }
            }
        }
        let mut queues = Vec::new();
        for bucket in 0..5 {
            for split in [1, 8, 16, 17] {
                for spare in [false, true] {
                    batch.prepare(bucket, split, spare);
                    let result = batch.run(&image, bucket);
                    assert_eq!(batch.group[25], 17 - split);
                    queues.push((result, batch.group, batch.nodes.clone()));
                }
            }
        }
        (commands, queues)
    };
    let native = check();
    let sites = relocated(&image);
    assert_eq!(super::apply_sites(&sites), sites.len());
    assert_eq!(check(), native);
    assert_eq!(super::apply_sites(&sites), sites.len());
    assert_eq!(check(), native);
}

fn relocated(image: &NativeImage) -> [libpsycho::os::windows::patch::OwnedCodePatch; 4] {
    super::windows::windows((image.address(0x400000) as usize).wrapping_sub(0x400000))
}

#[test]
#[ignore = "requires the supported FalloutNV.exe"]
fn render_pass_conflict_is_local() {
    let image = image();
    let sites = relocated(&image);
    // A changed command-list instruction is not ours. Never execute it.
    stop(&image, 0xb64161, &[0xcc]);
    assert_eq!(super::apply_sites(&sites), sites.len() - 1);
    assert_eq!(unsafe { image.address(0xb64161).cast::<u8>().read() }, 0xcc);
    let mut batch = Batch::new(8);
    batch.prepare(2, 4, true);
    assert_eq!(batch.run(&image, 2), (1, 0));
    assert_eq!(batch.group[25], 4);
}

#[test]
#[ignore = "explicit release benchmark on the supported FalloutNV.exe"]
fn render_pass_native_benchmark() {
    let image = image();
    let mut c = Commands::new();
    c.property[15] = c.dirty.as_mut_ptr() as usize;
    let mut batch = Batch::new(4096);
    for patched in [false, true] {
        if patched {
            let sites = relocated(&image);
            assert_eq!(super::apply_sites(&sites), sites.len());
        }
        for (name, groups, index, active) in [
            ("inactive", 1, 0, 0),
            ("active", 1, 0, 1),
            ("single wrapped", 1, 1, 1),
            ("pair wrapped", 2, 2, 1),
            ("triple wrapped", 3, 3, 1),
            ("pair in range", 2, 0, 1),
        ] {
            c.settings[0x18c / 4] = groups;
            c.tls[0x2bc / 4] = index;
            c.settings[0x84 / 4] = active << 8;
            c.groups[0][13] = active;
            c.groups[0][14] = active;
            let mut commands = Vec::new();
            for _ in 0..21 {
                let start = Instant::now();
                let pass = c.run(&image, Some(1), 500_000);
                commands.push(start.elapsed().as_nanos() as f64 / 500_000.);
                assert_eq!(pass, c.pass.as_ptr() as usize);
            }
            report(patched, name, commands);
        }
        let mut queues = Vec::new();
        for _ in 0..21 {
            let mut elapsed = 0;
            for _ in 0..80 {
                batch.prepare(3, 4096, false);
                let start = Instant::now();
                batch.run(&image, 3);
                elapsed += start.elapsed().as_nanos();
                assert_eq!(batch.group[25], 0);
            }
            queues.push(elapsed as f64 / (4096. * 80.));
        }
        report(patched, "queue", queues);
    }
}

fn report(patched: bool, name: &str, mut samples: Vec<f64>) {
    samples.sort_by(f64::total_cmp);
    println!(
        "patched={patched} {name} ns/record min={:.3} median={:.3} max={:.3}",
        samples[0],
        samples[samples.len() / 2],
        samples.last().unwrap()
    );
}

// Inspect the actual argument vector before graphics submission. The
// caller supplies a matching kind and the native key indirection. The
// terminal copies the five stack words to EDI and balances the pushes.
#[unsafe(naked)]
unsafe extern "C" fn submit(
    entry: *mut c_void,
    pass: *const usize,
    key: *const u32,
    output: *mut u32,
) {
    naked_asm!(
        "pushad",
        "sub esp, 48",
        "mov eax, [esp+88]",
        "mov edx, [esp+92]",
        "mov edi, [esp+96]",
        "mov [esp+0x1c], edx",
        "mov byte ptr [esp+0x0f], 1",
        "mov dword ptr [esp+0x10], 1",
        "mov dword ptr [esp+0x28], 0x42",
        "call dword ptr [esp+84]",
        "add esp, 48",
        "popad",
        "ret",
    )
}

#[test]
#[ignore = "requires the supported FalloutNV.exe"]
fn render_pass_submission_arguments() {
    let image = image();
    stop(
        &image,
        0xb9a2a1,
        &[
            0x89, 0xe6, 0xb9, 5, 0, 0, 0, 0xf3, 0xa5, 0x83, 0xc4, 0x14, 0xc3,
        ],
    );
    let pass = [0usize, 0x0100013e, 0, 0];
    let observe = || {
        let mut words = [0; 5];
        // SAFETY: The entry, stack slots, borrowed records and output live
        // through the terminal. The call at B9A2A1 never executes.
        unsafe {
            submit(
                image.address(0xb9a280),
                pass.as_ptr(),
                &0x13e,
                words.as_mut_ptr(),
            )
        };
        words
    };
    let native = observe();
    assert_eq!(native, [pass.as_ptr() as u32, 0x13e, 1, 0x42, 0]);
    let sites = relocated(&image);
    sites[3].apply().unwrap();
    assert_eq!(observe(), native);
}
