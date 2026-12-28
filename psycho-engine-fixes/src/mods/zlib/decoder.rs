//! Sirocco owns the DEFLATE bit position and verifies zlib framing and Adler-32.
//! Only independent complete calls share a cache. Each continuing archive owns
//! its decoder and history together until the engine calls inflateEnd.

use std::{
    alloc::{Layout, alloc_zeroed},
    cell::RefCell,
    ptr::NonNull,
};

use adler32furious::Adler32;
use sirocco::{
    Format,
    inflate::{Decoder, Error, MIN_BUFFER_LEN},
};

/// Failures that require different zlib return codes from the adapter.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Memory,
    Data,
    Full,
}

/// Cursor deltas for one call, excluding history and trailing input.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Progress {
    pub consumed: usize,
    pub produced: usize,
    pub adler: u32,
    pub done: bool,
}

/// Keep the tables off the engine stack. Complete calls write directly into
/// the destination (N = 0). Streaming needs room for history and fresh bytes.
pub(super) struct State<const N: usize> {
    decoder: Decoder,
    window: [u8; N],
    used: usize,
    done: bool,
}

impl<const N: usize> State<N> {
    /// One checked allocation. Avoid constructing a large array on the stack
    /// or using Box::new, which aborts on allocation failure.
    pub(super) fn allocate() -> Result<Box<Self>, Failure> {
        let raw = unsafe { alloc_zeroed(Layout::new::<Self>()) }.cast::<Self>();
        // SAFETY: raw is either null or a unique, aligned global allocation
        // with exactly Box<Self>'s layout. No references have been formed.
        unsafe { Self::initialize(raw) }
    }

    /// # Safety
    /// Pass null or exclusive zeroed global storage for exactly one Self.
    pub(super) unsafe fn initialize(raw: *mut Self) -> Result<Box<Self>, Failure> {
        let ptr = NonNull::new(raw).ok_or(Failure::Memory)?.as_ptr();
        // SAFETY: zero initializes window, used and done. Write the decoder
        // before constructing any typed reference to the complete allocation.
        unsafe {
            (&raw mut (*ptr).decoder).write(Decoder::new(Format::Zlib));
            Ok(Box::from_raw(ptr))
        }
    }
}

thread_local! {
    static COMPLETE: RefCell<Option<Box<State<0>>>> = const { RefCell::new(None) };
}

/// A recursive call or a call during TLS teardown gets its own decoder.
pub(super) fn complete(input: &[u8], output: &mut [u8]) -> Result<Progress, Failure> {
    COMPLETE
        .try_with(|slot| {
            let Ok(mut slot) = slot.try_borrow_mut() else {
                return State::<0>::allocate()?.decode(input, output);
            };
            if slot.is_none() {
                *slot = Some(State::allocate()?);
            }
            slot.as_mut().ok_or(Failure::Memory)?.decode(input, output)
        })
        .unwrap_or_else(|_| State::<0>::allocate()?.decode(input, output))
}

impl State<0> {
    fn decode(&mut self, input: &[u8], output: &mut [u8]) -> Result<Progress, Failure> {
        // A prior short destination may have left a resumable stream.
        self.decoder.reset();
        let step = self
            .decoder
            .decompress(input, output, true)
            .map_err(|error| match error {
                Error::BufferFull | Error::InsufficientSpace => Failure::Full,
                _ => Failure::Data,
            })?;
        if !step.done {
            return Err(Failure::Full);
        }
        // done means the checksum matched. Reuse that trailer without a
        // second scan, even if the input contains another member.
        let trailer = input
            .get(..step.consumed)
            .and_then(|bytes| bytes.last_chunk::<4>())
            .ok_or(Failure::Data)?;
        Ok(Progress {
            consumed: step.consumed,
            produced: step.output.len(),
            adler: u32::from_be_bytes(*trailer),
            done: true,
        })
    }
}

// A full window compacts to 32 KiB, leaving another 32 KiB for new output.
// This bound is independent of both the member size and the engine's cap.
const CAPACITY: usize = 64 * 1024;
const _: () = assert!(CAPACITY >= MIN_BUFFER_LEN);
/// Persistent state for exactly one live archive stream.
pub(super) type Archive = State<CAPACITY>;

impl Archive {
    /// Decode at most the requested output, across as many internal windows
    /// as necessary. FNV may immediately reuse every byte returned to it.
    pub(super) fn read(
        &mut self,
        input: &[u8],
        output: &mut [std::mem::MaybeUninit<u8>],
        adler: u32,
    ) -> Result<Progress, Failure> {
        let mut consumed = 0;
        let mut produced = 0;
        // Sirocco checks the member internally but does not expose its running
        // checksum. Keep the public z_stream.adler current across split trailers.
        let mut checksum = Adler32::from_checksum(adler);
        while !self.done && produced < output.len() {
            if self.used == CAPACITY {
                // During a split trailer make_room returns zero. A full slice
                // still permits consuming the trailer with no new output.
                self.used -= self.decoder.make_room(&mut self.window);
            }
            let room = (CAPACITY - self.used).min(output.len() - produced);
            let step = self
                .decoder
                .decompress(
                    &input[consumed..],
                    &mut self.window[..self.used + room],
                    false,
                )
                .map_err(|_| Failure::Data)?;
            let n = step.output.len();
            if step.consumed > input.len() - consumed || n > room {
                return Err(Failure::Data);
            }
            output[produced..produced + n].write_copy_of_slice(step.output);
            checksum.update(step.output);
            self.used += n;
            produced += n;
            consumed += step.consumed;
            self.done = step.done;
            if self.done || consumed == input.len() {
                break;
            }
            // The native reader retries nonfatal results with the same input.
            if step.consumed == 0 && n == 0 {
                return Err(Failure::Data);
            }
        }
        Ok(Progress {
            consumed,
            produced,
            adler: checksum.checksum(),
            done: self.done,
        })
    }
}
