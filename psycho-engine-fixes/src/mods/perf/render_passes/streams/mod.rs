//! Validate every vertex stream before native geometry packing. Own the
//! argument setup independently of the IO allocation guard. No pointer
//! survives this check and no device, allocation or locking APIs are used.
//! Failure rolls back only acquired writes. Successful patches last to exit.

use crate::mods::perf::native::direct_calls::{DirectCalls, Entry, continuations};
use core::arch::naked_asm;
use libpsycho::os::windows::{hook::transaction::ModificationTransaction, patch::CodeSignature};
use std::sync::OnceLock;
#[cfg(test)]
mod tests;
mod windows;

static CALLS: OnceLock<DirectCalls<6>> = OnceLock::new();

continuations! {
    AFTER_A = 0xe6d7a8,
    SKIP_A = 0xe6da56,
    AFTER_B = 0xe72008,
    SKIP_B = 0xe7238f,
    AFTER_C = 0xe72993,
    AFTER_D = 0xe72adb,
    AFTER_E = 0xe74cdb,
    AFTER_F = 0xe7cae1,
    SKIP_F = 0xe7cae9,
}

// Each prefix restores its nonvolatile inputs and any original null branch.
// EDX counts down, ECX walks streams, EAX returns the boolean in AL.
// A single stream takes no loop backedge or stack traffic. Reload every
// chip and buffer for each validation, including after a deferred pack.
macro_rules! validator {
    ($name:ident, $resume:ident, $geo:literal $(, $setup:literal)* $(; $skip:ident)? $(=> $($hit:literal),+)?) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            naked_asm!(
                $($setup,)*
                concat!("mov edx,[", $geo, "+0x20]"),
                "test edx,edx","jz 3f",
                concat!("mov ecx,[", $geo, "+0x28]"),
                "2:","mov eax,[ecx]","test eax,eax","jz 3f",
                "cmp dword ptr [eax+8],0","je 3f",
                "add ecx,4","dec edx","jnz 2b",
                "mov eax,1",
                $($($hit,)+)?
                "jmp dword ptr [{resume}]",
                "3:","xor eax,eax","jmp dword ptr [{resume}]",
                $("5:", "jmp dword ptr [{skip}]", skip=sym $skip,)?
                resume=sym $resume,
            )
        }
    }
}
validator!(pack_a, AFTER_A, "esi", "test edi,edi", "jz 5f"; SKIP_A);
validator!(pack_b, AFTER_B, "edi", "test esi,esi", "jz 5f"; SKIP_B);
// PrepareGeometryPacket can return after a valid, unforced clean hit.
// Let native code consume AL on every path that may need to repack.
validator!(prepare_packet, AFTER_B, "edi", "test esi,esi", "jz 5f"; SKIP_B =>
    "cmp byte ptr [esp+0x40],0","jne 4f",
    "movzx ecx,word ptr [esi+0xe]","and ecx,0x7000","cmp ecx,0x4000","jne 4f",
    "pop edi","pop esi","add esp,0x24","ret 0x14",
    "4:"
);
validator!(pack_c, AFTER_C, "edi", "mov edi,[esi+0x34]", "mov ebx,ecx");
validator!(pack_d, AFTER_D, "edi", "mov edi,[esi+0xc]");
validator!(pack_e, AFTER_E, "esi", "mov esi,[ebp+0x1c]", "push edi");
validator!(pack_f, AFTER_F, "esi", "test esi,esi", "jz 5f"; SKIP_F);

// Select once at the startup barrier. The packet shortcut depends on the
// surrounding frame and dirty test, independent of the CALL displacement.
fn validators(delta: usize) -> DirectCalls<6> {
    let mut entries = windows::ENTRIES;
    if windows::PACKET_RETURN.iter().all(|&(address, bytes)| {
        CodeSignature::new("PrepareGeometryPacket", address + delta, bytes)
            .verify()
            .is_ok()
    }) {
        entries[1].target = prepare_packet;
    }
    DirectCalls::new(entries)
}

/// Own all six checks together or retain the previous route.
pub(in crate::mods::perf) fn install() -> anyhow::Result<()> {
    let mut tx = ModificationTransaction::new();
    CALLS
        .get_or_init(|| validators(0))
        .apply(0, windows::CONTRACTS, &mut tx)?;
    tx.commit();
    Ok(())
}

/// Check all six argument setup jumps.
pub(in crate::mods::perf) fn is_live() -> bool {
    CALLS.get().is_some_and(DirectCalls::live)
}
