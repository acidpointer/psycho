//! Install jumps before direct engine calls at the pre-CRT barrier.
//! Each owner supplies its own signatures, bridges and transaction. A failed
//! preflight writes nothing. Committed jump storage lasts until process exit.
//! Setup, Ready and dashboard checks read code bytes. Calls need no lookup.

use libpsycho::os::windows::{
    hook::transaction::ModificationTransaction,
    patch::{CodeSignature, OwnedCodePatch},
};
use std::sync::OnceLock;

use super::branch;

// Each bridge enters via JMP in the original frame. Absolute continuation
// addresses live in read-only DLL data. Each offline test relocates its exits
// while it exclusively owns its private image.
macro_rules! continuations {
    ($($name:ident = $address:literal),+ $(,)?) => {
        $(
            #[cfg(not(test))]
            static $name: usize = $address;
            #[cfg(test)]
            static mut $name: usize = $address;
        )+
        #[cfg(test)]
        unsafe fn relocate_exits(delta: usize) {
            // A single offline test owns every bridge for its entire run.
            unsafe { $( $name = $address + delta; )+ }
        }
    }
}

pub(in crate::mods::perf) use continuations;

/// The jump owns the first five bytes of the verified argument setup.
/// The original CALL stays intact and is bypassed.
pub(in crate::mods::perf) struct Entry {
    /// First instruction of argument setup in the retail EXE.
    pub(in crate::mods::perf) start: usize,
    /// Verified sequence ending in a five-byte CALL.
    pub(in crate::mods::perf) original: &'static [u8],
    /// Bridge that accepts the native frame and resumes after the call.
    pub(in crate::mods::perf) target: unsafe extern "C" fn(),
}

/// Stable jump bytes and ownership records for one operation.
pub(in crate::mods::perf) struct DirectCalls<const N: usize> {
    entries: [Entry; N],
    jumps: OnceLock<[[u8; 5]; N]>,
    sites: OnceLock<[OwnedCodePatch; N]>,
}

impl<const N: usize> DirectCalls<N> {
    /// Describe the complete group before its one startup installation.
    pub(in crate::mods::perf) const fn new(entries: [Entry; N]) -> Self {
        Self {
            entries,
            jumps: OnceLock::new(),
            sites: OnceLock::new(),
        }
    }

    /// Verify all inputs before registering any writes with the caller.
    pub(in crate::mods::perf) fn apply(
        &'static self,
        delta: usize,
        contracts: &[(usize, &'static [u8])],
        tx: &mut ModificationTransaction,
    ) -> anyhow::Result<()> {
        for &(address, bytes) in contracts {
            CodeSignature::new("Native operation", address + delta, bytes).verify()?;
        }
        for e in &self.entries {
            // The destination is never executed, chained or restored. Only its
            // four displacement bytes can vary, including before the barrier.
            let [setup @ .., 0xe8, _, _, _, _] = e.original else {
                anyhow::bail!("invalid engine call descriptor at {:#x}", e.start);
            };
            anyhow::ensure!(setup.len() >= 5, "jump overlaps dormant CALL");
            CodeSignature::new(
                "Argument setup and call",
                e.start + delta,
                &e.original[..=setup.len()],
            )
            .verify()?;
        }
        let jumps = self.jumps.get_or_init(|| {
            std::array::from_fn(|i| {
                let e = &self.entries[i];
                branch(0xe9, e.start + delta, e.target as usize)
            })
        });
        let sites = self.sites.get_or_init(|| {
            std::array::from_fn(|i| {
                let e = &self.entries[i];
                OwnedCodePatch::new(
                    "Engine operation",
                    e.start + delta,
                    &e.original[..5],
                    &jumps[i],
                )
            })
        });
        for site in sites {
            tx.apply_patch(site)?;
        }
        Ok(())
    }

    /// Check every installed jump against the current executable image.
    pub(in crate::mods::perf) fn live(&self) -> bool {
        self.sites
            .get()
            .is_some_and(|sites| sites.iter().all(|s| s.is_applied()))
    }
}

#[cfg(test)]
pub(in crate::mods::perf) mod test_support {
    //! Test-only terminal observations and paired workloads for the native operations.
    use crate::mods::heap_replacer::allocation_state::native_fixture::NativeImage;
    use core::ptr;
    use libpsycho::os::windows::winapi::flush_instructions_cache;

    /// End an isolated retail fragment at a known instruction boundary.
    /// Its test thread exclusively owns the image between executions.
    pub(in crate::mods::perf) fn stop(image: &NativeImage, a: usize, bytes: &[u8]) {
        let p = image.address(a);
        unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), p.cast(), bytes.len()) };
        flush_instructions_cache(p, bytes.len()).unwrap();
    }

    /// Retarget only the original CALL operands before installation. The
    /// actual instruction is also trapped after the jump has been acquired.
    pub(in crate::mods::perf) fn retarget(image: &NativeImage, entries: &[super::Entry]) {
        for e in entries {
            let next = e.start + e.original.len();
            stop(image, next - 4, &0i32.to_le_bytes());
        }
    }

    /// Trap the bypassed instructions after installation. Execution must
    /// still deliver the retail result through the new branches.
    pub(in crate::mods::perf) fn trap_calls(image: &NativeImage, entries: &[super::Entry]) {
        for e in entries {
            stop(image, e.start + e.original.len() - 5, &[0xcc; 5]);
        }
    }

    /// Check native outcomes before and during alternating timing runs.
    pub(in crate::mods::perf) fn compare<T: PartialEq + std::fmt::Debug>(
        img: &NativeImage,
        patched: &NativeImage,
        expected: T,
        run: fn(&NativeImage, usize) -> T,
    ) {
        assert_eq!(run(patched, 20), expected);
        // Interleave identical fragment workloads to expose timing variance.
        for i in 0..7 {
            for active in [i % 2 == 0, i % 2 != 0] {
                let image = if active { patched } else { img };
                println!("iteration {i}, patched={active}");
                assert_eq!(run(image, 100), expected);
            }
        }
    }
}
