//! Speed up native scene traversal, transform products and float magnitude.
//! All windows are installed together at the core's quiescent pre-CRT
//! barrier. No helper, retained scene pointer or per-frame state.
//! Keep x87 evaluation order and f32 rounding. Publish only complete products.
//! See the scene update section of docs/fnv_location_performance_static_audit.md.

use crate::mods::perf::lighting_contract::{branch, matches_code};
use anyhow::{Result, ensure};
use libpsycho::os::windows::{
    hook::transaction::ModificationTransaction,
    patch::{CodeSignature, OwnedCodePatch},
};
use std::sync::OnceLock;

#[cfg(test)]
mod math_tests;
#[cfg(test)]
mod tests;

// Check the surrounding frame and continuations too. Only the exact window
// may already be installed. The offline PE relocates all addresses together.
struct Window {
    before: CodeSignature,
    patch: OwnedCodePatch,
    after: CodeSignature,
}

const fn window(
    name: &'static str,
    function: usize,
    native: &'static [u8],
    offset: usize,
    replacement: &'static [u8],
) -> Window {
    let (before, rest) = native.split_at(offset);
    let (original, after) = rest.split_at(replacement.len());
    Window {
        before: CodeSignature::new(name, function, before),
        patch: OwnedCodePatch::new(name, function + offset, original, replacement),
        after: CodeSignature::new(name, function + offset + replacement.len(), after),
    }
}

const DOWNWARD: &[u8; 350] = include_bytes!("../../scene_signatures/downward.bin");

type Windows = [Window; 6];

const FLOAT: &[u8; 63] = include_bytes!("../../scene_signatures/math/float_abs.bin");
const FLOAT_CALL: usize = 0x0040884A;
const FABS: usize = 0x00408860;
const PROVIDERS: [(usize, &[u8]); 4] = [
    (FABS, FLOAT.split_at(0x20).1),
    (
        0x00EC6CDE,
        include_bytes!("../../scene_signatures/math/crt_abs.bin"),
    ),
    (
        0x00EC6D77,
        include_bytes!("../../scene_signatures/math/crt_finite.bin"),
    ),
    (
        0x00ED5ABB,
        include_bytes!("../../scene_signatures/math/crt_control.bin"),
    ),
];

// Each standalone test thread owns one relocated image. Production uses
// the supported engine's fixed addresses and has no thread-local state.
#[cfg(test)]
thread_local! {
    static IMAGE_DELTA: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// Return zero only for the proven finite path. Any replacement of fabsf
// or its dependencies must still receive the original argument and caller.
unsafe extern "fastcall" fn magnitude_target(bits: u32) -> usize {
    #[cfg(test)]
    let delta = IMAGE_DELTA.get();
    #[cfg(not(test))]
    let delta = 0;
    if bits & 0x7f800000 == 0x7f800000
        || !PROVIDERS.iter().all(|&(addr, bytes)| {
            // SAFETY: preflight verified this fixed, process-lifetime code.
            unsafe { matches_code(addr.wrapping_add(delta), bytes) }
        })
    {
        FABS.wrapping_add(delta)
    } else {
        0
    }
}

// Cdecl float in [ESP+4], result in ST(0). Align only the private guard
// call. A tail jump preserves the engine's stack and return PC 0040884F.
#[unsafe(naked)]
unsafe extern "cdecl" fn magnitude(_value: f32) -> f32 {
    core::arch::naked_asm!(
        "mov ecx, [esp+4]",
        "push ebp",
        "mov ebp, esp",
        "and esp, -16",
        "call {target}",
        "mov esp, ebp",
        "pop ebp",
        "test eax,eax",
        "jnz 2f",
        "fld dword ptr [esp+4]",
        "fabs",
        "ret",
        "2: jmp eax",
        target=sym magnitude_target,
    );
}

fn call_bytes(delta: usize) -> [u8; 5] {
    branch(
        0xe8,
        FLOAT_CALL.wrapping_add(delta),
        magnitude as *const () as usize,
    )
}

fn windows(delta: usize, call: &'static [u8; 5]) -> Windows {
    // Three concatenated, position-independent windows from math.asm.
    let code: &[u8; 466] = include_bytes!("../../scene_signatures/math/math_code.bin");
    let (matrix, rest) = code.split_at(0x18a);
    let (rotation, translation) = rest.split_at(0x18);
    let (first, last) =
        include_bytes!("../../scene_signatures/transform_product.bin").split_at(0x6c);
    [
        // A5DD96..A5DE19. Fold flag bit 0 into the by-value argument, test
        // bits 19 and 13 directly, keep the original count in [esp+18h].
        // EDI=node, EBX=index, EBP=update data. Reload the base every trip.
        // The slot four ahead must fit the *current* u16 extent. Use a 32-bit
        // index, even near 65535. PREFETCHT0 is a nonfaulting hint including
        // for holes. Never dereference or reuse that value for dispatch.
        // Address A0 and A6 relative to node+70h to fit the native dispatch
        // sequence from A5DDED. ECX=child, EDX=slot A4, return PC A5DDFF. Keep
        // the x87 radius test and change only its loop-back displacement.
        window(
            "NiNode downward traversal",
            0x00A5DD70usize.wrapping_add(delta),
            DOWNWARD.split_at(0xc2).0,
            0x26,
            &[
                0x8b, 0x47, 0x30, 0x24, 0x01, 0x08, 0x44, 0x24, 0x1c, 0x0f, 0xb7, 0xb7, 0xa6, 0x00,
                0x00, 0x00, 0x31, 0xdb, 0x89, 0x74, 0x24, 0x18, 0x0f, 0xba, 0xe0, 0x13, 0x0f, 0x83,
                0xaf, 0x00, 0x00, 0x00, 0xf6, 0xc4, 0x20, 0x0f, 0x85, 0x9f, 0x00, 0x00, 0x00, 0x8b,
                0x47, 0x20, 0x85, 0xc0, 0x74, 0x05, 0xd9, 0xee, 0xd9, 0x58, 0x0c, 0x85, 0xf6, 0x74,
                0x4a, 0x8d, 0x57, 0x70, 0x0f, 0xb7, 0x4a, 0x36, 0x8b, 0x52, 0x30, 0x8b, 0x34, 0x9a,
                0x8d, 0x43, 0x04, 0x39, 0xc8, 0x73, 0x06, 0x8b, 0x04, 0x82, 0x0f, 0x18, 0x08, 0x85,
                0xf6, 0x74, 0x25, 0x8b, 0x4c, 0x24, 0x1c, 0x8b, 0x06, 0x8b, 0x90, 0xa4, 0x00, 0x00,
                0x00, 0x51, 0x55, 0x8b, 0xce, 0xff, 0xd2, 0x8b, 0x46, 0x20, 0x85, 0xc0, 0x74, 0x0c,
                0xd9, 0xee, 0xd8, 0x58, 0x0c, 0xdf, 0xe0, 0xf6, 0xc4, 0x44, 0x7a, 0x0f, 0x43, 0x3b,
                0x5c, 0x24, 0x18, 0x72, 0xb6,
            ],
        ),
        // A68C20..A68C39. Pass this+68h as the 13-word result in place of
        // esp+0Ch. The product consumes both inputs before publishing
        // the output. Keep the call PC, stack frame and volatile return
        // registers. The root and inherited-world branches never enter here.
        window(
            "NiAVObject world transform",
            0x00A68BF0usize.wrapping_add(delta),
            include_bytes!("../../scene_signatures/world_location.bin"),
            0x30,
            &[
                0x8d, 0x4f, 0x68, 0x90, 0x51, 0x8d, 0x48, 0x68, 0xe8, 0x23, 0x36, 0xbc, 0xff, 0x31,
                0xc9, 0x8d, 0x44, 0x24, 0x08, 0xeb, 0x04, 0x90, 0x90, 0x90, 0x90,
            ],
        ),
        // The disjoint checks cover the complete transform without
        // touching its constructor, point rotation or scale calls.
        window(
            "NiTransform rotation",
            0x0062C250usize.wrapping_add(delta),
            first,
            0x29,
            rotation,
        ),
        window(
            "NiTransform translation",
            0x0062C2BCusize.wrapping_add(delta),
            last,
            0,
            translation,
        ),
        window(
            "NiMatrix3 product",
            0x0043F8D0usize.wrapping_add(delta),
            include_bytes!("../../scene_signatures/matrix_product.bin"),
            0x13,
            matrix,
        ),
        // Redirect only the original float call. Leave both entries intact.
        window(
            "Engine float magnitude",
            0x00408840usize.wrapping_add(delta),
            FLOAT.split_at(0x14).0,
            10,
            call,
        ),
    ]
}

static CALL: OnceLock<[u8; 5]> = OnceLock::new();
static WINDOWS: OnceLock<Windows> = OnceLock::new();

fn verify_context(sites: &Windows, delta: usize) -> Result<()> {
    // Check the fallback bound pointer too, including PE relocation.
    let operand = 0x00A5DE32usize.wrapping_add(delta);
    let expected = 0x011F4288usize.wrapping_add(delta);
    ensure!(
        libpsycho::os::windows::memory::read_bytes(operand as *const _, 4)?
            == expected.to_le_bytes(),
        "NiNode fallback bound changed"
    );
    CodeSignature::new(
        "NiNode bound and remaining children",
        0x00A5DE36usize.wrapping_add(delta),
        DOWNWARD.split_at(0xc6).1,
    )
    .verify()?;
    for (address, native) in PROVIDERS {
        CodeSignature::new(
            "Float magnitude provider",
            address.wrapping_add(delta),
            native,
        )
        .verify()?;
    }
    for (name, address, native) in [
        (
            "Transform construction",
            0x00476A80usize,
            include_bytes!("../../scene_signatures/math/transform_ctor.bin").as_slice(),
        ),
        (
            "Empty construction",
            0x006815C0,
            include_bytes!("../../scene_signatures/math/empty_ctor.bin").as_slice(),
        ),
        // Keep the original point product, including its call to the
        // constructor. Verify it as a dependency of the transform.
        (
            "NiMatrix3 point rotation",
            0x004B4500,
            include_bytes!("../../scene_signatures/math/point_product.bin").as_slice(),
        ),
        (
            "Point scale",
            0x004A3760,
            include_bytes!("../../scene_signatures/math/point_scale.bin").as_slice(),
        ),
        (
            "Point sum",
            0x00439E90,
            include_bytes!("../../scene_signatures/math/point_sum.bin").as_slice(),
        ),
        (
            "Point construction",
            0x00416870,
            include_bytes!("../../scene_signatures/math/point_ctor.bin").as_slice(),
        ),
    ] {
        CodeSignature::new(name, address.wrapping_add(delta), native).verify()?;
    }
    for site in sites {
        site.before.verify()?;
        site.after.verify()?;
    }
    Ok(())
}

fn apply(sites: &'static Windows, delta: usize) -> Result<ModificationTransaction> {
    verify_context(sites, delta)?;
    for site in sites {
        site.patch.verify()?;
    }
    let mut transaction = ModificationTransaction::new();
    for site in sites {
        transaction.apply_patch(&site.patch)?;
    }
    Ok(transaction)
}

/// Publish only at serialized startup. A conflict aborts the group before
/// writing. On failure the transaction restores only its own writes.
pub(super) fn install() -> Result<()> {
    ensure!(
        crate::entry::has_pre_crt_startup_boundary() && !crate::entry::is_initialized(),
        "Scene updates require the pre-CRT barrier"
    );
    let sites = WINDOWS.get_or_init(|| windows(0, CALL.get_or_init(|| call_bytes(0))));
    apply(sites, 0)?.commit();
    log::info!("[SCENE_UPDATES] Downward traversal, transform products and float magnitude active");
    Ok(())
}

/// The dashboard reports active only while the complete group is present.
pub(in crate::mods::perf) fn is_live() -> bool {
    WINDOWS.get().is_some_and(|sites| live(sites, 0))
}

fn live(sites: &Windows, delta: usize) -> bool {
    verify_context(sites, delta).is_ok() && sites.iter().all(|site| site.patch.is_applied())
}
