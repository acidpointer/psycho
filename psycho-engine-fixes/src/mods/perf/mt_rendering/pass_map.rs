//! Specialize the batch renderer's integer pass map at its own lookup calls.
//! No retained map entries or renderer state. Each worker follows the current
//! chain in native order. A changed map/provider uses the original operation.
//! Installation is independent of worker activation and spare-list cleanup.

use anyhow::{Result, ensure};
use core::arch::x86::*;
use libpsycho::os::windows::{
    hook::{callsite::Rel32CallHookContainer, transaction::ModificationTransaction},
    memory::read_bytes,
    patch::CodeSignature,
};

const GET: usize = 0x853130;
const HASH: usize = 0x6c6a60;
const EQUAL: usize = 0x6b81d0;
const TABLE: usize = 0x106cf68;
const SITES: [usize; 7] = [
    0xb99d87, 0xb99968, 0xb99ead, 0xb9a0ba, 0xb9a0ee, 0xb9a13f, 0xb9a3dc,
];

type Get = unsafe extern "thiscall" fn(*const usize, usize, *mut usize) -> u8;
static HOOKS: [Rel32CallHookContainer<Get>; SITES.len()] =
    [const { Rel32CallHookContainer::new() }; SITES.len()];

#[cfg(test)]
static DELTA: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Install only at the MT owner's pre-CRT barrier. Each site has its own
/// original rel32 call. A changed target stays entirely outside this patch.
pub(super) fn install() -> Result<usize> {
    #[cfg(test)]
    let delta = DELTA.load(std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(test))]
    let delta = 0usize;
    for (addr, bytes) in [
        (GET, &GET_CODE[..]),
        (HASH, &HASH_CODE[..]),
        (EQUAL, &EQUAL_CODE[..]),
    ] {
        CodeSignature::new("batch map provider", delta.wrapping_add(addr), bytes).verify()?;
    }
    let mut transaction = ModificationTransaction::new();
    let mut enabled = 0;
    for (site, hook) in SITES.into_iter().zip(&HOOKS) {
        let address = delta.wrapping_add(site) as *mut _;
        let instruction = read_bytes(address, 5)?;
        if instruction[0] != 0xe8 || instruction[1..] != GET.wrapping_sub(site + 5).to_le_bytes() {
            continue;
        }
        // ECX = renderer + 12. Two DWORD arguments, boolean AL, RET 8.
        // The supported image remains mapped for the process lifetime.
        unsafe {
            hook.init("batch pass lookup", address, lookup)?;
        }
        if hook.predecessor_address()? != delta.wrapping_add(GET) {
            continue;
        }
        transaction.enable_callsite(hook)?;
        enabled += 1;
    }
    ensure!(enabled > 0, "no original batch pass lookups");
    transaction.commit();
    Ok(enabled)
}

// Volatile executable reads. Each final vector ends at the return instruction.
// SSE2 is provided by the i686 target. XMM registers are caller-saved here.
#[inline(always)]
unsafe fn intact<const N: usize>(address: usize, expected: &[u8; N]) -> bool {
    #[repr(C, packed)]
    struct Block(__m128i);
    const {
        assert!(N >= 16);
    }
    unsafe {
        let mut diff = _mm_setzero_si128();
        let mut i = 0;
        loop {
            // The supported image remains readable. Packed alignment also
            // permits the final overlapping 16-byte load at an odd offset.
            let bytes = std::ptr::read_volatile((address + i) as *const Block).0;
            let want = _mm_loadu_si128(expected.as_ptr().add(i).cast());
            diff = _mm_or_si128(diff, _mm_xor_si128(want, bytes));
            if i == N - 16 {
                break;
            }
            i = (i + 16).min(N - 16);
        }
        _mm_movemask_epi8(_mm_cmpeq_epi8(diff, _mm_setzero_si128())) == 0xffff
    }
}

// Safety: the renderer owns this map and its chain throughout this synchronous
// operation. A valid node contains next/key/index. No writes except on a hit.
unsafe extern "thiscall" fn lookup(map: *const usize, key: usize, out: *mut usize) -> u8 {
    #[cfg(test)]
    let delta = DELTA.load(std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(test))]
    let delta = 0usize;
    unsafe {
        let table = map.read() as *const usize;
        let count = map.add(1).read();
        if table as usize != delta.wrapping_add(TABLE)
            || count == 0
            || table.add(1).read() != delta.wrapping_add(HASH)
            || table.add(2).read() != delta.wrapping_add(EQUAL)
            || !intact(delta.wrapping_add(GET), &GET_CODE)
            || !intact(delta.wrapping_add(HASH), &HASH_CODE)
            || !intact(delta.wrapping_add(EQUAL), &EQUAL_CODE)
        {
            let native: Get = std::mem::transmute(delta.wrapping_add(GET));
            return native(map, key, out);
        }
        // The constructor sets 37 buckets. Full-width overrides are legal.
        let index = key % count;
        let buckets = map.add(2).read() as *const *const usize;
        let mut node = buckets.add(index).read();
        while !node.is_null() {
            if node.add(1).read() == key {
                out.write(node.add(2).read());
                return 1;
            }
            node = node.read() as *const usize;
        }
        0
    }
}

const GET_CODE: [u8; 114] = [
    0x55, 0x8b, 0xec, 0x83, 0xec, 0x0c, 0x89, 0x4d, 0xf4, 0x8b, 0x45, 0x08, 0x50, 0x8b, 0x4d, 0xf4,
    0x8b, 0x11, 0x8b, 0x4d, 0xf4, 0x8b, 0x42, 0x04, 0xff, 0xd0, 0x89, 0x45, 0xfc, 0x8b, 0x4d, 0xf4,
    0x8b, 0x51, 0x08, 0x8b, 0x45, 0xfc, 0x8b, 0x0c, 0x82, 0x89, 0x4d, 0xf8, 0x83, 0x7d, 0xf8, 0x00,
    0x74, 0x38, 0x8b, 0x55, 0xf8, 0x8b, 0x42, 0x04, 0x50, 0x8b, 0x4d, 0x08, 0x51, 0x8b, 0x55, 0xf4,
    0x8b, 0x02, 0x8b, 0x4d, 0xf4, 0x8b, 0x50, 0x08, 0xff, 0xd2, 0x0f, 0xb6, 0xc0, 0x85, 0xc0, 0x74,
    0x0f, 0x8b, 0x4d, 0x0c, 0x8b, 0x55, 0xf8, 0x8b, 0x42, 0x08, 0x89, 0x01, 0xb0, 0x01, 0xeb, 0x0c,
    0x8b, 0x4d, 0xf8, 0x8b, 0x11, 0x89, 0x55, 0xf8, 0xeb, 0xc2, 0x32, 0xc0, 0x8b, 0xe5, 0x5d, 0xc2,
    0x08, 0x00,
];

const HASH_CODE: [u8; 26] = [
    0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x4d, 0xfc, 0x8b, 0x45, 0x08, 0x33, 0xd2, 0xf7,
    0x71, 0x04, 0x8b, 0xc2, 0x8b, 0xe5, 0x5d, 0xc2, 0x04, 0x00,
];

const EQUAL_CODE: [u8; 26] = [
    0x55, 0x8b, 0xec, 0x51, 0x89, 0x4d, 0xfc, 0x8b, 0x45, 0x08, 0x33, 0xc9, 0x3b, 0x45, 0x0c, 0x0f,
    0x94, 0xc1, 0x8a, 0xc1, 0x8b, 0xe5, 0x5d, 0xc2, 0x08, 0x00,
];

#[cfg(test)]
#[path = "pass_tests.rs"]
mod tests;
