//! Keep Fallout's saved bound-object ID for exact actor/base pairs restored
//! from ATOM's co-save. Native reference creation still owns the actor.

use core::ffi::c_void;
use std::sync::RwLock;

use libpsycho::os::windows::hook::callsite::Rel32CallHookContainer;

use super::{Binding, Owned, actor_reference, actor_scaling, native};

const BASE_CHECK_SITE: usize = 0x0084_F92D;
const IS_RUNTIME_FORM: usize = 0x0046_9860;
type BaseCheck = unsafe extern "thiscall" fn(*const c_void, u32) -> u8;

static HOOK: Rel32CallHookContainer<BaseCheck> = Rel32CallHookContainer::new();
static RESTORED: RwLock<Vec<Entry>> = RwLock::new(Vec::new());

#[derive(Clone, Copy)]
pub(super) struct SavedBase {
    pub reference: u32,
    pub base: u32,
    pub source: u32,
    pub level: i16,
}

// A saved private pair can authorize reattachment before its actor has
// loaded. Stock always needs a separate live binding in the current session.
#[derive(Clone, Copy)]
struct Entry {
    reference: u32,
    base: u32,
    private: Option<SavedBase>,
    stock: Option<Stock>,
}

impl From<SavedBase> for Entry {
    fn from(pair: SavedBase) -> Self {
        Self {
            reference: pair.reference,
            base: pair.base,
            private: Some(pair),
            stock: None,
        }
    }
}

#[derive(Clone, Copy)]
struct Stock {
    actor: Owned,
    serial: u32,
    instance: usize,
    private_instance: Option<usize>,
    origin: actor_reference::ActorOrigin,
}

/// Publish an approved actor after placement or live rebind. The native
/// death hook never borrows the session, even when entered from a script.
pub(super) fn track(
    actor: Owned,
    serial: u32,
    binding: Binding,
    start: Option<actor_reference::ActorOrigin>,
    private_instance: Option<usize>,
) {
    let (Binding::Live(instance), Some(origin)) = (binding, start) else {
        return;
    };
    if serial == 0 || actor.source_base.is_some() != private_instance.is_some() {
        return;
    }
    let reference = actor.id;
    let stock = Stock {
        actor,
        serial,
        instance,
        origin,
        private_instance,
    };
    let mut saved = RESTORED.write().unwrap_or_else(|p| p.into_inner());
    match saved.binary_search_by_key(&reference, |e| e.reference) {
        Ok(i) if saved[i].base == actor.base => saved[i].stock = Some(stock),
        Err(i) if actor.source_base.is_none() => saved.insert(
            i,
            Entry {
                reference,
                base: actor.base,
                private: None,
                stock: Some(stock),
            },
        ),
        _ => {}
    }
}

/// Detachment ends authority over inventory. A private pair can still
/// be needed for the native load path while the actor is absent.
pub(super) fn suspend_stock(reference: u32, serial: u32) {
    if serial == 0 {
        return;
    }
    let mut entries = RESTORED.write().unwrap_or_else(|p| p.into_inner());
    if let Ok(i) = entries.binary_search_by_key(&reference, |entry| entry.reference)
        && entries[i].stock.is_some_and(|stock| stock.serial == serial)
    {
        entries[i].stock = None;
    }
}

/// Return the authored donor and durable serial only for the exact live
/// actor. Copy before querying Fallout. Contention leaves stock untouched.
pub(crate) fn loot_identity(reference: u32, address: usize) -> Option<(u32, u32)> {
    let stock = {
        let entries = RESTORED.try_read().ok()?;
        let index = entries
            .binary_search_by_key(&reference, |e| e.reference)
            .ok()?;
        entries[index].stock?
    };
    if address != stock.instance {
        return None;
    }
    let pose = actor_reference::saved_pose(stock.actor).ok()?;
    (pose.instance == address
        && stock
            .private_instance
            .is_none_or(|base| base == pose.base_instance)
        && actor_reference::actor_origin(reference) == Some(stock.origin))
    .then_some((
        stock.actor.source_base.unwrap_or(stock.actor.base),
        stock.serial,
    ))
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
        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
        saved.into_iter().map(Entry::from).collect();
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
        Ok(index) => saved[index] = base.into(),
        Err(index) => saved.insert(index, base.into()),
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
            .and_then(|index| saved[index].private)
    };
    entry.is_some_and(|entry| {
        entry.base == base && actor_scaling::matches_copy(base, entry.source, entry.level)
    })
}
