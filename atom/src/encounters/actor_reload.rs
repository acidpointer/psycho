//! Keep Fallout's saved bound-object ID for exact actor/base pairs restored
//! from ATOM's co-save. Native reference creation still owns the actor.

use core::ffi::c_void;
use std::sync::RwLock;

use libpsycho::os::windows::hook::callsite::Rel32CallHookContainer;

use super::{actor_scaling, native};

const BASE_CHECK_SITE: usize = 0x0084_F92D;
const IS_RUNTIME_FORM: usize = 0x0046_9860;
type BaseCheck = unsafe extern "thiscall" fn(*const c_void, u32) -> u8;

static HOOK: Rel32CallHookContainer<BaseCheck> = Rel32CallHookContainer::new();
static RESTORED: RwLock<Vec<SavedBase>> = RwLock::new(Vec::new());

#[derive(Clone, Copy)]
pub(super) struct SavedBase {
    pub reference: u32,
    pub base: u32,
    pub source: u32,
    pub level: i16,
}

/// Claim only the verified created-reference base check at DeferredInit.
pub(super) fn install() -> Result<(), String> {
    if !native::matches_code(
        0x0084_F920,
        &[
            0x8b, 0x55, 0x0c, 0x8b, 0x42, 0x04, 0x50, 0x8b, 0x0d, 0x2c, 0x3f, 0x1c, 0x01, 0xe8,
            0x2e, 0x9f, 0xc1, 0xff, 0x0f, 0xb6, 0xc8, 0x85, 0xc9, 0x74, 0x0a,
        ],
    ) || !native::matches_code(0x0084_F8E0, &[0x55, 0x8b, 0xec, 0x6a, 0xff])
        || !native::matches_code(IS_RUNTIME_FORM, &[0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc])
    {
        return Err("created-reference base check changed".into());
    }
    // SAFETY: This reader keeps its EBP frame at the checked callsite.
    unsafe {
        HOOK.init(
            "ATOM saved actor base",
            BASE_CHECK_SITE as *mut c_void,
            retain_base,
        )
    }
    .map_err(|error| error.to_string())?;
    HOOK.enable().map_err(|error| error.to_string())
}

/// The director can use private bases while the verified reload call is installed.
pub(super) fn available() -> bool {
    let displacement = (retain_base as *const () as usize).wrapping_sub(BASE_CHECK_SITE + 5);
    let [a, b, c, d] = (displacement as u32).to_le_bytes();
    native::matches_code(BASE_CHECK_SITE, &[0xe8, a, b, c, d])
}

/// The native reader also runs when a saved reference is attached later.
/// Keep only the current save's restored pairs until the next load or retirement.
pub(super) fn publish(mut saved: Vec<SavedBase>) {
    saved.sort_unstable_by_key(|entry| entry.reference);
    *RESTORED
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = saved;
}

/// Remove exactly one pair, even if Fallout has already reused its reference ID.
pub(super) fn forget_pair(reference: u32, base: u32) {
    RESTORED
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .retain(|entry| (entry.reference, entry.base) != (reference, base));
}

/// Register a newly placed pair for native cell reattachment in this session.
pub(super) fn remember(base: SavedBase) {
    let mut saved = RESTORED
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    match saved.binary_search_by_key(&base.reference, |entry| entry.reference) {
        Ok(index) => saved[index] = base,
        Err(index) => saved.insert(index, base),
    }
}

#[unsafe(naked)]
unsafe extern "thiscall" fn retain_base(_handler: *const c_void, _base: u32) -> u8 {
    // Only this call supplies the decoded reference ID at caller EBP+8.
    // Fastcall consumes the same four stack bytes and leaves the result in AL.
    core::arch::naked_asm!("mov edx, dword ptr [ebp + 8]", "jmp {check}", check = sym check_base);
}

unsafe extern "fastcall" fn check_base(handler: *const c_void, reference: u32, base: u32) -> u8 {
    let original = HOOK
        .original()
        .unwrap_or_else(|_| unsafe { std::mem::transmute(IS_RUNTIME_FORM) });
    let strip = unsafe { original(handler, base) };
    if strip != 0 && owns_pair(reference, base) {
        0
    } else {
        strip
    }
}

/// Verify the live base belongs to the decoded actor/base pair for this session.
pub(super) fn owns_pair(reference: u32, base: u32) -> bool {
    // Keep the native form lookup outside the lock. Writers only touch IDs.
    let entry = {
        let saved = RESTORED
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        saved
            .binary_search_by_key(&reference, |entry| entry.reference)
            .ok()
            .map(|index| saved[index])
    };
    entry.is_some_and(|entry| {
        entry.base == base && actor_scaling::matches_copy(base, entry.source, entry.level)
    })
}
