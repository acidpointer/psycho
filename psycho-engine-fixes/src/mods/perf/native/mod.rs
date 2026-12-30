//! Shared x86 branch encoding, native signatures and direct call installation.
//! Feature owners select their own engine operations and startup policy.
//!
//! Signatures are bounded extracts of FNV 1.4.0.525 or explicitly verified pure
//! alternatives. Each signature covers the complete operation it admits.
//! Lighting includes the original tails. A shorter leaf ends only
//! after every reachable exit has been independently verified.
//! Preparation runs only at the pre-CRT barrier;
//! replacement expectations are published before any bridge is enabled and
//! retained for process lifetime. Hot checks use integer volatile reads, with
//! no allocation, locks, WinAPI calls, or logging. A matching signature does
//! not synchronize concurrent code writers or establish engine object lifetime.
//! Those unresolved candidate conditions are recorded in the owning audit.

pub(super) mod direct_calls;

use std::sync::OnceLock;

use anyhow::{Result, bail, ensure};
use libpsycho::os::windows::patch::CodeSignature;

/// One exact native range with an owned overlay or verified pure alternatives.
pub(super) struct NativeRange {
    signature: CodeSignature,
    installed: OnceLock<Box<[u8]>>,
    alternatives: &'static [&'static [u8]],
}

impl NativeRange {
    /// Describe immutable native bytes at a verified fixed executable address.
    pub(super) const fn new(name: &'static str, address: usize, bytes: &'static [u8]) -> Self {
        Self {
            signature: CodeSignature::new(name, address, bytes),
            installed: OnceLock::new(),
            alternatives: &[],
        }
    }

    /// Admit only complete, independently verified bodies at this address.
    /// Each shorter body includes every reachable exit. Never learn live
    /// bytes or combine parts of different encodings.
    pub(super) const fn with_alternatives(mut self, bodies: &'static [&'static [u8]]) -> Self {
        self.alternatives = bodies;
        self
    }

    /// Original address and extent for the fingerprinted offline image.
    #[cfg(test)]
    pub(super) fn signature(&self) -> CodeSignature {
        self.signature
    }

    /// Relocate the same production contract to an owned test code mapping.
    /// Only the address changes; admission still executes the shipped checker.
    #[cfg(test)]
    pub(super) fn relocated(&self, address: usize) -> Self {
        let mut range = Self::new(self.signature.name(), address, self.signature.expected());
        range.alternatives = self.alternatives;
        range
    }

    /// Validate mapped supported bytes and prepare only explicitly owned overlays.
    /// Failure precedes executable-memory mutation; storage lives until exit.
    pub(super) fn prepare(&self, overlays: &[(usize, &[u8])]) -> Result<()> {
        if !self.alternatives.is_empty() {
            ensure!(
                self.alternatives
                    .iter()
                    .all(|body| !body.is_empty() && body.len() <= self.signature.expected().len()),
                "pure alternative outside native range"
            );
            ensure!(overlays.is_empty(), "pure alternative cannot own overlays");
            self.diagnose()?;
        } else {
            self.signature.verify()?;
        }
        if overlays.is_empty() {
            return Ok(());
        }
        let mut installed = self.signature.expected().to_vec();
        for &(address, bytes) in overlays {
            let offset = address
                .checked_sub(self.signature.address())
                .ok_or_else(|| anyhow::anyhow!("overlay precedes native range"))?;
            let end = offset
                .checked_add(bytes.len())
                .ok_or_else(|| anyhow::anyhow!("overlay size overflow"))?;
            let Some(destination) = installed.get_mut(offset..end) else {
                bail!("overlay exceeds native range");
            };
            destination.copy_from_slice(bytes);
        }
        ensure!(
            self.installed.set(installed.into_boxed_slice()).is_ok(),
            "native range already prepared"
        );
        Ok(())
    }

    /// Explain the first mismatch when no complete supported expectation matches.
    /// Only cold preparation or rejection reporting may call this: it validates
    /// and allocates a read buffer. A successful read describes this snapshot, not an earlier
    /// rejection or synchronization with a concurrent executable-code writer.
    pub(super) fn diagnose(&self) -> Result<()> {
        let observed = self.signature.read()?;
        let expected = self
            .installed
            .get()
            .map_or(self.signature.expected(), |bytes| bytes.as_ref());
        if observed == expected
            || self
                .alternatives
                .iter()
                .any(|bytes| observed.starts_with(bytes))
        {
            return Ok(());
        }
        // Prefer the alternative for a recognizably inlined but unsupported
        // body so a tail or later instruction mismatch is reported directly.
        // This selection affects diagnostics only; admission compares all bytes.
        let expected = self
            .alternatives
            .iter()
            .copied()
            .find(|bytes| bytes.first() == observed.first())
            .unwrap_or(expected);
        if let Some((offset, (&expected, &observed))) = expected
            .iter()
            .zip(&observed)
            .enumerate()
            .find(|(_, (expected, observed))| expected != observed)
        {
            bail!(
                "{} at 0x{:08X}: expected {:02X}, observed {:02X}",
                self.signature.name(),
                self.signature.address() + offset,
                expected,
                observed
            );
        }
        Ok(())
    }

    /// Compare complete contract bytes without inspecting provider modules.
    ///
    /// # Safety
    /// Preparation must have validated this fixed executable range. FNV's
    /// executable mapping must remain present for process lifetime. Volatile
    /// reads detect replacement but cannot make concurrent code mutation safe.
    #[inline]
    pub(super) unsafe fn matches(&self) -> bool {
        let expected = self
            .installed
            .get()
            .map_or(self.signature.expected(), |b| b.as_ref());
        // A later PostPostLoad leaf replacement can be supported even when
        // preparation saw vanilla. Never capture the first observed body as
        // the sole expectation or erase a traversal's existing rejection.
        (unsafe { self.matches_expected(expected) })
            || self
                .alternatives
                .iter()
                .any(|bytes| unsafe { self.matches_expected(bytes) })
    }

    // Safety: matches' mapped-lifetime contract applies to the entire expected
    // slice. Preparation bounds all admitted bodies by the original mapping.
    #[inline]
    unsafe fn matches_expected(&self, expected: &[u8]) -> bool {
        unsafe { matches_code(self.signature.address(), expected) }
    }
}

/// Compare a verified executable range without allocation or synchronization.
///
/// # Safety
/// The complete fixed range must remain readable. This does not synchronize
/// concurrent instruction writes.
#[inline]
pub(super) unsafe fn matches_code(address: usize, expected: &[u8]) -> bool {
    // Short bodies use scalar reads. For longer bodies the last vector
    // may overlap the previous one to stay within the verified body.
    if expected.len() < 16 {
        return expected
            .iter()
            .enumerate()
            .all(|(i, &byte)| unsafe { ((address + i) as *const u8).read_volatile() == byte });
    }
    let last = expected.len() - 16;
    let mut offset = 0;
    while offset < last {
        if !unsafe { equal_block(address + offset, expected.as_ptr().add(offset)) } {
            return false;
        }
        offset += 16;
    }
    unsafe { equal_block(address + last, expected.as_ptr().add(last)) }
}

// SSE2 is part of the supported i686 Rust target. MOVDQU accepts unaligned
// entry points. Keep the executable read volatile, including on repeated
// invocations. PCMPEQB compares all bits, including NaN-shaped byte patterns.
// Safety: both pointers must cover exactly one readable 16-byte block.
#[inline(always)]
unsafe fn equal_block(live: usize, expected: *const u8) -> bool {
    let equal: u32;
    unsafe {
        core::arch::asm!(
            "movdqu xmm0, [{live}]", "movdqu xmm1, [{expected}]",
            "pcmpeqb xmm0, xmm1", "pmovmskb {equal:e}, xmm0",
            live = in(reg) live, expected = in(reg) expected,
            equal = lateout(reg) equal, out("xmm0") _, out("xmm1") _,
            options(readonly, nostack, preserves_flags),
        );
    }
    equal == 0xffff
}

/// Encode a CALL/JMP in x86's modular 32-bit rel32 address space.
/// Only setup uses this helper; callers provide instruction-aligned windows.
pub(super) fn branch(opcode: u8, site: usize, target: usize) -> [u8; 5] {
    let displacement = (target as u32).wrapping_sub((site as u32).wrapping_add(5));
    let [a, b, c, d] = displacement.to_le_bytes();
    [opcode, a, b, c, d]
}

/// Read an aligned native DWORD without creating a Rust reference to engine data.
///
/// # Safety
/// The native caller must own a mapped, initialized, DWORD-aligned field at
/// `base + offset` for this operation. This does not pin its owner or node.
#[inline]
pub(super) unsafe fn word(base: usize, offset: usize) -> u32 {
    unsafe { (base.wrapping_add(offset) as *const u32).read_volatile() }
}

macro_rules! native_range {
    ($name:ident, $address:expr, $file:literal) => {
        static $name: super::native::NativeRange = super::native::NativeRange::new(
            stringify!($name),
            $address,
            include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/mods/perf/lighting_signatures/",
                $file,
                ".bin"
            )),
        );
    };
}
pub(super) use native_range;
