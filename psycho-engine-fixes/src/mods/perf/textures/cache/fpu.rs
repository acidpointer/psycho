//! Floating-point control state that D3DX output depends on.
//!
//! D3DX filters and re-encodes texels with floating-point math, so its exact
//! output depends on the calling thread's x87 control word (precision and
//! rounding) and SSE control bits. That state differs between engine
//! threads: a D3D9 runtime created without `D3DCREATE_FPU_PRESERVE` lowers
//! the x87 precision of the thread that created the device (measured under
//! Wine: `0x027F` before, `0x007F` after; other threads keep `0x027F`).
//! The cache keys entries by this state and regenerates under it.

/// x87 control word and MXCSR control bits of one thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct FloatState {
    x87: u16,
    mxcsr: u32,
}

/// MXCSR bits 0..=5 are sticky exception flags, not control state.
const MXCSR_CONTROL: u32 = !0x3F;

impl FloatState {
    /// The calling thread's state.
    pub fn current() -> Self {
        let mut x87 = 0u16;
        let mut mxcsr = 0u32;
        // SAFETY: both instructions only store the thread's control state to
        // the given local.
        unsafe {
            core::arch::asm!("fnstcw word ptr [{}]", in(reg) &raw mut x87, options(nostack));
            core::arch::asm!("stmxcsr dword ptr [{}]", in(reg) &raw mut mxcsr, options(nostack));
        }
        Self {
            x87,
            mxcsr: mxcsr & MXCSR_CONTROL,
        }
    }

    /// Bytes that identify this state in an entry key.
    pub fn key_bytes(self) -> [u8; 6] {
        let [a, b] = self.x87.to_le_bytes();
        let [c, d, e, f] = self.mxcsr.to_le_bytes();
        [a, b, c, d, e, f]
    }

    /// Run `work` on this thread under `self`, then restore the previous
    /// state, including MXCSR exception flags.
    pub fn run<R>(self, work: impl FnOnce() -> R) -> R {
        let mut saved_x87 = 0u16;
        let mut saved_mxcsr = 0u32;
        let mxcsr = self.mxcsr;
        // SAFETY: saving and loading control state of the current thread;
        // the loaded values were read from a live thread by `current`.
        unsafe {
            core::arch::asm!("fnstcw word ptr [{}]", in(reg) &raw mut saved_x87, options(nostack));
            core::arch::asm!("stmxcsr dword ptr [{}]", in(reg) &raw mut saved_mxcsr, options(nostack));
            core::arch::asm!("fldcw word ptr [{}]", in(reg) &raw const self.x87, options(nostack));
            core::arch::asm!("ldmxcsr dword ptr [{}]", in(reg) &raw const mxcsr, options(nostack));
        }
        let result = work();
        // SAFETY: as above, with the values saved from this thread.
        unsafe {
            core::arch::asm!("fldcw word ptr [{}]", in(reg) &raw const saved_x87, options(nostack));
            core::arch::asm!("ldmxcsr dword ptr [{}]", in(reg) &raw const saved_mxcsr, options(nostack));
        }
        result
    }
}
