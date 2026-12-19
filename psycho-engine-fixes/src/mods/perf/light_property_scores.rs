//! Unreleased invocation-local reuse of native property-light scores.
//!
//! Three caller hooks dispatch before list mutation, retaining their captured
//! provider on unsupported code, inputs, or x87 state. The private assembly
//! sorter keeps the maximum processed score in its own frame. A new maximum
//! needs no head search. Inversions retain the stable insertion search.
//! The last comparison and cache invalidation finish in the native sorter.
//! Preparation is transactional at the pre-CRT barrier; engine ready publishes
//! admission without code writes. No TLS, heap work, locks, or logs occur in a
//! sort. Input validation adds a read-only O(k) prewalk and bounded code checks.
//!
//! Native list/input exclusivity is still an unresolved candidate condition,
//! not proven by these guards. See docs/fnv_location_performance_static_audit.md.
//! This option defaults on at the owner's request; runtime/FPS acceptance is open.

use core::{arch::naked_asm, ffi::c_void};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use anyhow::{Result, ensure};
use libpsycho::os::windows::hook::{
    callsite::Rel32CallHookContainer, transaction::ModificationTransaction,
};

use super::lighting_contract::{NativeRange, branch, native_range, word};

type Sort = unsafe extern "thiscall" fn(*mut c_void, *const c_void);
static HOOKS: [Rel32CallHookContainer<Sort>; 3] = [const { Rel32CallHookContainer::new() }; 3];
static PROVIDERS: [AtomicUsize; 3] = [const { AtomicUsize::new(0) }; 3];
static PREPARED: AtomicBool = AtomicBool::new(false);
static READY: AtomicBool = AtomicBool::new(false);
// Keep small lists on the native path. The threshold uses both ordered
// and changing lists from the full-bridge benchmark in the performance audit.
const MIN_LIGHTS: u32 = 8;
const SITES: [usize; 3] = [0xB6823E, 0xBB4F0E, 0xC06075];
#[cfg(not(test))]
static SCORE: usize = 0xB9DBE0;
/// Whether score reuse is admitted for the current sorter.
pub(super) fn is_live() -> bool {
    READY.load(Ordering::Acquire)
}

#[cfg(test)]
static SCORE: AtomicUsize = AtomicUsize::new(0xB9DBE0);

// B703DF starts one native comparison in the original sorter frame.
#[cfg(not(test))]
static LAST: usize = 0xB703DF;
#[cfg(test)]
static LAST: AtomicUsize = AtomicUsize::new(0xB703DF);

native_range!(SORTER, 0xB70390, "property_sort");
native_range!(SCORER, 0xB9DBE0, "property_score");
native_range!(SQRT_ENTRY, 0xEC6040, "sqrt_entry");
native_range!(SQRT_BODY, 0xEC605D, "sqrt_body");
native_range!(SQRT_CLASSIFY, 0xED2808, "sqrt_classify");
native_range!(SQRT_RETURN, 0xED281E, "sqrt_return");
native_range!(CALLER_0, 0xB681CF, "sort_caller_0");
native_range!(CALLER_1, 0xBB4EDA, "sort_caller_1");
native_range!(CALLER_2, 0xC0603D, "sort_caller_2");
const COMMON: [&NativeRange; 6] = [
    &SORTER,
    &SCORER,
    &SQRT_ENTRY,
    &SQRT_BODY,
    &SQRT_CLASSIFY,
    &SQRT_RETURN,
];
const CALLERS: [&NativeRange; 3] = [&CALLER_0, &CALLER_1, &CALLER_2];

/// Install all three inert bridges once, retaining the native path on failure.
/// Requires the existing quiescent pre-CRT barrier. No gameplay patching occurs.
pub(crate) fn install() -> Result<()> {
    ensure!(
        crate::entry::has_pre_crt_startup_boundary(),
        "light-score preparation requires the pre-CRT barrier"
    );
    ensure!(
        !PREPARED.load(Ordering::Acquire),
        "light-score bridges already prepared"
    );
    for range in COMMON.into_iter().chain(CALLERS) {
        range.prepare(&[])?;
    }
    let bridges: [Sort; 3] = [bridge_0, bridge_1, bridge_2];
    for index in 0..3 {
        // Safety: complete native caller/scorer bytes establish thiscall/RET 4.
        // Publication precedes every activation; these mapped targets outlive us.
        unsafe {
            HOOKS[index].init(
                "light-score caller",
                SITES[index] as *mut c_void,
                bridges[index],
            )
        }?;
        PROVIDERS[index].store(HOOKS[index].predecessor_address()?, Ordering::Release);
        let bytes = branch(0xE8, SITES[index], bridges[index] as usize);
        CALLERS[index].prepare(&[(SITES[index], &bytes)])?;
    }
    let mut transaction = ModificationTransaction::new();
    for hook in &HOOKS {
        transaction.enable_callsite(hook)?;
    }
    transaction.commit();
    PREPARED.store(true, Ordering::Release);
    log::info!(
        "[LIGHT_SCORES] Light-score reuse prepared; using the native path until engine ready"
    );
    Ok(())
}

/// Publish candidate admission once through the core lifecycle `Ready` event.
/// No hooks are created or modified here; failed qualification retains providers.
pub(super) fn observe_event(event: crate::events::EngineEvent) {
    if event != crate::events::EngineEvent::Ready || !PREPARED.load(Ordering::Acquire) {
        return;
    }
    // Safety: install validated process-lifetime native mappings before publishing.
    let admitted = unsafe {
        COMMON
            .into_iter()
            .chain(CALLERS)
            .all(|range| range.matches())
    } && PROVIDERS
        .iter()
        .all(|p| p.load(Ordering::Acquire) == 0xB70390);
    READY.store(admitted, Ordering::Release);
    if admitted {
        log::info!("[LIGHT_SCORES] Light-score reuse enabled (not yet validated in play)");
    } else {
        log::warn!("[LIGHT_SCORES] Native contract changed; captured providers retained");
    }
}

#[inline]
fn bounded(bits: u32) -> bool {
    // The documented 2^30 bound and nonzero radius lower bound keep the
    // native stored f32 key finite. Compare magnitudes without FP operations.
    bits & 0x7fff_ffff <= 0x4e80_0000
}

/// Select before any mutation. `index` comes only from a constant bridge ID.
///
/// Safety: caller supplies native property/bound ownership and the aligned
/// 512-byte FXSAVE image. Reads follow the verified native fields; the prewalk
/// detects malformed chain/count/finite inputs but cannot pin concurrent owners.
unsafe fn select(property: usize, bound: usize, state: usize, index: usize) -> usize {
    let provider = PROVIDERS[index].load(Ordering::Acquire);
    #[cfg(not(test))]
    let (sorter, scene_slot, caller, common) = (0xB70390, 0x11F91C8, CALLERS[index], COMMON);
    #[cfg(test)]
    let (sorter, scene_slot, caller, common) = tests::addresses(index);
    if !READY.load(Ordering::Acquire) || provider != sorter {
        return provider;
    }
    let control = unsafe { (state as *const u16).read() };
    let status = unsafe { ((state + 2) as *const u16).read() };
    let tag = unsafe { ((state + 4) as *const u8).read() };
    if control != 0x027F || tag != 0 || status & 0x00C0 != 0 || property == 0 || bound == 0 {
        return provider;
    }
    // Only qualified x87 states need the full code check. Do not follow
    // scene or list pointers until every code range including our CALL matches.
    if !unsafe { caller.matches() && common.iter().all(|range| range.matches()) } {
        return provider;
    }
    let scene = unsafe { word(scene_slot, 0) } as usize;
    if scene == 0
        || !(0..4).all(|i| bounded(unsafe { word(bound, i * 4) }))
        || !(0..3).all(|i| bounded(unsafe { word(scene, 0x1E4 + i * 4) }))
    {
        return provider;
    }
    let count = unsafe { word(property, 0x68) };
    if count < MIN_LIGHTS {
        return provider;
    }
    let mut node = unsafe { word(property, 0x60) } as usize;
    let mut previous = 0;
    for _ in 0..count {
        if node == 0 || unsafe { word(node, 4) } as usize != previous {
            return provider;
        }
        let wrapper = unsafe { word(node, 8) } as usize;
        if wrapper == 0 {
            return provider;
        }
        let light = unsafe { word(wrapper, 0xF8) } as usize;
        if light == 0
            || !(0..3).all(|i| bounded(unsafe { word(light, 0x8C + i * 4) }))
            || !(0x3080_0000..=0x4e80_0000).contains(&(unsafe { word(light, 0xE0) } & 0x7fff_ffff))
        {
            return provider;
        }
        previous = node;
        node = unsafe { word(node, 0) } as usize;
    }
    if node != 0 || previous != unsafe { word(property, 0x64) } as usize {
        return provider;
    }
    optimized_sort as Sort as usize
}

// E is bridge-entry ESP. The reserved target is E-4, pushfd/pushad make B=E-40,
// and the native bound is B+44. Save all FPU/SSE state in a 16-aligned FXSAVE
// image before Rust admission. RET consumes only the private target, restoring
// the exact original thiscall entry for either sorter or captured provider.
macro_rules! sorter_bridge {
    ($bridge:ident, $select:ident, $index:expr) => {
        unsafe extern "C" fn $select(property: usize, bound: usize, state: usize, _: usize) -> usize {
            // Safety: this private assembly bridge supplies the native frame and
            // a constant in-range provider ID, retaining engine pointer ownership.
            unsafe { select(property, bound, state, $index) }
        }
        #[unsafe(naked)]
        unsafe extern "thiscall" fn $bridge(_: *mut c_void, _: *const c_void) {
            naked_asm!(
                // READY requires all three captured native targets. Before
                // publication or with a null receiver, never read the count.
                "push 0", "pushfd", "cmp byte ptr [{ready}], 0", "je 2f",
                "test ecx, ecx", "jz 2f", "cmp dword ptr [ecx+0x68], {min}", "jb 2f",
                // The reserved return target is still dead. FNSTCW leaves
                // x87 state intact and avoids FXSAVE on unsupported modes.
                "fnstcw word ptr [esp+4]", "cmp word ptr [esp+4], 0x027f", "jne 2f",
                "pushad", "mov ebp, esp", "and esp, -16", "sub esp, 528",
                "fxsave [esp + 16]", "lea eax, [esp + 16]",
                "push 0", "push eax", "push dword ptr [ebp + 44]", "push dword ptr [ebp + 24]",
                "call {select}", "add esp, 16", "mov [ebp + 36], eax", "fxrstor [esp + 16]",
                "mov esp, ebp", "popad", "popfd", "ret",
                "2:", "popfd", "lea esp, [esp+4]", "jmp dword ptr [{providers}+{offset}]",
                ready = sym READY, min = const MIN_LIGHTS, providers = sym PROVIDERS,
                offset = const $index*4, select = sym $select,
            );
        }
    };
}
sorter_bridge!(bridge_0, select_0, 0);
sorter_bridge!(bridge_1, select_1, 1);
sorter_bridge!(bridge_2, select_2, 2);

// Same frame as B70390. T+12 is unused by native code and holds the
// maximum rounded f32 of the processed prefix. The original-next pointer
// at T+24 remains the only traversal cursor. The finite-domain prewalk
// makes the maximum test valid even for equal keys and signed zero.
//
// On the last node, EDI identifies the first greater predecessor or the
// last one on an ordered append. B703DF executes that final comparison,
// any final relink and the native epilogue with the original x87 operands.
// No early exit after mutation and no scratch survives this invocation.
#[unsafe(naked)]
unsafe extern "thiscall" fn optimized_sort(_: *mut c_void, _: *const c_void) {
    naked_asm!(
        "push ebp", "mov ebp, esp", "and esp, -8", "sub esp, 28",
        "push ebx", "push esi", "mov esi, [ecx + 96]", "push edi",
        "mov [esp + 20], ecx", "mov byte ptr [esp + 19], 0",
        "test esi, esi", "jz 17f",
        "3:", "mov edi, [ecx + 96]", "mov eax, [esi]", "mov [esp + 24], eax",
        "push dword ptr [ebp + 8]", "mov ecx, [esi + 8]", "call dword ptr [{score}]",
        "fstp dword ptr [esp + 28]", "cmp edi, esi", "je 13f",
        "fld dword ptr [esp + 28]", "fstp qword ptr [esp + 32]",
        "fld dword ptr [esp + 12]", "fcomp qword ptr [esp + 32]",
        "fnstsw ax", "test ah, 65", "jne 13f",
        // Only an inversion needs the stable, first-strictly-greater search.
        "4:", "test edi, edi", "jz 13f",
        "mov ecx, [edi + 8]", "mov ebx, edi", "mov edi, [edi]",
        "fld dword ptr [ecx + 12]", "fcomp qword ptr [esp + 32]",
        "fnstsw ax", "test ah, 65", "jne 15f",
        "cmp dword ptr [esp + 24], 0", "jne 16f",
        "mov edi, ebx", "jmp dword ptr [{last}]",
        // ESI is neither head nor tail here. Its saved successor and
        // previous link are live. Move it immediately before EBX.
        "16:", "mov eax, [esp + 20]", "cmp [eax + 96], ebx", "jne 5f", "mov [eax + 96], esi",
        "5:", "mov edx, [esp + 24]", "mov ecx, [esi + 4]",
        "mov [edx + 4], ecx", "test ecx, ecx", "jz 9f", "mov [ecx], edx",
        "9:", "mov eax, [ebx + 4]", "mov [esi + 4], eax", "mov [esi], ebx", "test eax, eax", "jz 10f",
        "mov [eax], esi", "10:", "mov [ebx + 4], esi",
        "mov byte ptr [esp + 19], 1", "jmp 14f",
        // On append, including a tie, the maximum becomes this exact key.
        "13:", "mov eax, [esp + 28]", "mov [esp + 12], eax",
        "cmp dword ptr [esp + 24], 0", "jne 14f",
        "mov edi, [esi + 4]", "jmp dword ptr [{last}]",
        "14:", "mov esi, [esp + 24]", "mov ecx, [esp + 20]", "jmp 3b",
        // If engine scratch changed during the search, stop at the current
        // node just as the existing insertion loop does.
        "15:", "cmp edi, esi", "jne 4b", "jmp 13b",
        "17:", "pop edi", "pop esi", "pop ebx", "mov esp, ebp", "pop ebp", "ret 4",
        score = sym SCORE, last = sym LAST,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
    use std::{arch::asm, sync::OnceLock, time::Instant};

    // One ignored test owns the mapping. Only addresses and PE relocations
    // differ. It calls the production bridge, including its complete prewalk.
    struct Binding {
        sorter: usize,
        scene_slot: usize,
        callers: [NativeRange; 3],
        common: [NativeRange; 6],
    }
    static BINDING: OnceLock<Binding> = OnceLock::new();

    pub(super) fn addresses(
        index: usize,
    ) -> (
        usize,
        usize,
        &'static NativeRange,
        [&'static NativeRange; 6],
    ) {
        let binding = BINDING.get().unwrap();
        (
            binding.sorter,
            binding.scene_slot,
            &binding.callers[index],
            binding.common.each_ref(),
        )
    }

    fn bind(image: &NativeImage) -> Sort {
        let va = |address| image.address(address) as usize;
        let relocated = |range: &NativeRange| {
            let signature = range.signature();
            let address = va(signature.address());
            // NativeImage checked the full file fingerprint before applying
            // PE fixups. Snapshot the relocated ranges before any overlay.
            let bytes = unsafe {
                std::slice::from_raw_parts(address as *const u8, signature.expected().len())
            };
            NativeRange::new(
                signature.name(),
                address,
                Box::leak(bytes.to_vec().into_boxed_slice()),
            )
        };
        let callers = CALLERS.map(relocated);
        let common = COMMON.map(relocated);
        let sorter = va(0xB70390);
        for (i, bridge) in [bridge_0 as Sort, bridge_1, bridge_2]
            .into_iter()
            .enumerate()
        {
            let site = va(SITES[i]);
            callers[i]
                .prepare(&[(site, &branch(0xe8, site, bridge as usize))])
                .unwrap();
            unsafe { HOOKS[i].init("offline light sort", site as *mut _, bridge) }.unwrap();
            PROVIDERS[i].store(HOOKS[i].predecessor_address().unwrap(), Ordering::Release);
            HOOKS[i].enable().unwrap();
        }
        SCORE.store(va(0xB9DBE0), Ordering::Release);
        LAST.store(va(0xB703DF), Ordering::Release);
        assert!(
            BINDING
                .set(Binding {
                    sorter,
                    scene_slot: va(0x11F91C8),
                    callers,
                    common
                })
                .is_ok()
        );
        READY.store(true, Ordering::Release);
        unsafe { std::mem::transmute::<usize, Sort>(sorter) }
    }

    #[repr(C, align(16))]
    struct Fpu([u8; 512]);

    // Native offsets from B70390 and B9DBE0. The list uses real 32-bit
    // next/previous/payload addresses. No reconstructed scoring or ordering.
    struct List {
        property: [u32; 32],
        nodes: Vec<[u32; 3]>,
        wrappers: Vec<[u32; 63]>,
        lights: Vec<[u32; 57]>,
        bound: [f32; 4],
        control: u16,
    }
    impl List {
        fn new(positions: &[f32]) -> Self {
            let n = positions.len();
            let mut list = Self {
                property: [0; 32],
                nodes: vec![[0; 3]; n],
                wrappers: vec![[0; 63]; n],
                lights: vec![[0; 57]; n],
                bound: [0., 0., 0., 1.],
                control: 0x027f,
            };
            for (i, x) in positions.iter().enumerate() {
                list.lights[i][0x8c / 4] = x.to_bits();
                list.lights[i][0xe0 / 4] = 8f32.to_bits();
                list.wrappers[i][0xf8 / 4] = list.lights[i].as_mut_ptr() as u32;
            }
            list.reset();
            list
        }
        fn reset(&mut self) {
            let n = self.nodes.len();
            let base = self.nodes.as_mut_ptr();
            let at = |i: usize| {
                if i < n {
                    base.wrapping_add(i) as u32
                } else {
                    0
                }
            };
            self.property[0x38 / 4] = 0x13579bdf;
            self.property[0x60 / 4] = at(0);
            self.property[0x64 / 4] = at(n.wrapping_sub(1));
            self.property[0x68 / 4] = n as u32;
            for (i, node) in self.nodes.iter_mut().enumerate() {
                self.wrappers[i][3] = 0xdeadbeef;
                *node = [
                    at(i + 1),
                    at(i.wrapping_sub(1)),
                    self.wrappers[i].as_mut_ptr() as u32,
                ];
            }
        }
        // Keep the same call frame on both sides so FIP and FDP (when
        // supplied by the CPU) are directly comparable. Resetting the
        // list is necessary only to time repeated out-of-order inputs.
        #[inline(never)]
        fn run(&mut self, sort: Sort, rounds: usize, reset: bool) -> [u8; 32] {
            let mut saved = Fpu([0; 512]);
            let mut result = Fpu([0; 512]);
            let control = self.control;
            unsafe {
                asm!(
                    "fxsave [{saved}]", "fninit", "fldcw [{control}]",
                    saved=in(reg) saved.0.as_mut_ptr(),control=in(reg) &control,
                );
                for _ in 0..rounds {
                    if reset {
                        self.reset();
                    }
                    sort(
                        self.property.as_mut_ptr().cast(),
                        self.bound.as_ptr().cast(),
                    );
                }
                asm!(
                    "fxsave [{result}]", "fxrstor [{saved}]",
                    result=in(reg) result.0.as_mut_ptr(),saved=in(reg) saved.0.as_ptr(),
                    clobber_abi("C"),
                );
            }
            result.0[..32].try_into().unwrap()
        }
        fn check(&mut self, native: Sort) {
            let status = self.run(native, 1, false);
            let (property, nodes, wrappers) =
                (self.property, self.nodes.clone(), self.wrappers.clone());
            for bridge in [bridge_0 as Sort, bridge_1, bridge_2] {
                self.reset();
                assert_eq!(self.run(bridge, 1, false), status);
                assert_eq!(self.property, property);
                assert_eq!(self.nodes, nodes);
                assert_eq!(self.wrappers, wrappers);
            }
        }
    }

    #[test]
    #[ignore = "release differential and benchmark with supported FalloutNV.exe"]
    fn property_sort_benchmark() {
        let image = NativeImage::load();
        let mut scene = [0u32; 124];
        unsafe {
            image
                .address(0x11F91C8)
                .cast::<*mut u32>()
                .write(scene.as_mut_ptr())
        };
        let native = bind(&image);
        for radius in [
            0.,
            -8.,
            2f32.powi(-30),
            2f32.powi(30),
            f32::INFINITY,
            f32::NAN,
        ] {
            let mut list = List::new(&[3., 1., 2., 1., 8., 1., 0., 4.]);
            list.lights[3][0xe0 / 4] = radius.to_bits();
            list.check(native);
        }
        // All permutations of six nodes after a two-node prefix exercise
        // both terminal decisions and insertion before every prefix position.
        for mut ordinal in 0..720 {
            let mut values = [2., 4., 0., 1., 2., 3., 4., 5.];
            for len in (2..=6).rev() {
                values.swap(1 + len, 2 + ordinal % len);
                ordinal /= len;
            }
            List::new(&values).check(native);
        }
        let mut alternate = List::new(&[1., 3., 0., 4., 8., 1., 1., 2.]);
        alternate.control = 0x037f;
        alternate.check(native);
        alternate.control = 0x027f;
        alternate.reset();
        alternate.bound = [0.; 4];
        alternate.lights[2][0xe0 / 4] = (-8f32).to_bits();
        alternate.lights[3][0x8c / 4] = 1; // subnormal
        alternate.check(native);
        let mut shared = List::new(&[5., 3., 6., 1., 4., 0., 2., 7.]);
        shared.wrappers[7][0xf8 / 4] = shared.wrappers[1][0xf8 / 4];
        shared.check(native);
        let mut tiny = List::new(&[0., 3., 6., 1., 4., 0., 2., 0.]);
        tiny.bound[3] = f32::MIN_POSITIVE;
        tiny.check(native);

        for n in [0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 24, 32, 64, 128] {
            let mut keys: Vec<f32> = (0..n).map(|i| i as f32).collect();
            let mut list = List::new(&keys);
            list.check(native);
            keys.reverse();
            List::new(&keys).check(native);
            let mut tied = List::new(&vec![1.; n]);
            tied.check(native);
            for (i, x) in keys.iter_mut().enumerate() {
                *x = ((i * 73 + 5) % 17) as f32;
            }
            List::new(&keys).check(native);

            measure("ordered", &mut list, native, false);
            if [5, 6, 8, 10, 12, 16, 32, 64].contains(&n) {
                measure("tied", &mut tied, native, false);
                measure("mixed", &mut List::new(&keys), native, true);
                let reversed: Vec<_> = (0..n).rev().map(|i| i as f32).collect();
                measure("reverse", &mut List::new(&reversed), native, true);
            }
        }
        READY.store(false, Ordering::Release);
        for hook in &HOOKS {
            hook.disable().unwrap();
        }
    }

    fn measure(name: &str, list: &mut List, native: Sort, reset: bool) {
        let n = list.nodes.len();
        let rounds = 100_000 / (1 + n * n / 16);
        let mut times = [[0.; 9]; 2];
        for pair in 0..9 {
            for i in [pair % 2, 1 - pair % 2] {
                let sort = [native, bridge_0][i];
                list.run(sort, 10, reset);
                let start = Instant::now();
                list.run(sort, rounds, reset);
                times[i][pair] = start.elapsed().as_secs_f64() * 1e9 / rounds as f64;
            }
        }
        let [a, b] = times.map(|mut t| {
            t.sort_by(f64::total_cmp);
            t
        });
        println!(
            "{name:7} {n:3} native {:8.1} ns ({:.1}..{:.1}) Psycho {:8.1} ns ({:.1}..{:.1})  {:.2}x",
            a[4],
            a[2],
            a[6],
            b[4],
            b[2],
            b[6],
            a[4] / b[4]
        );
    }
}
