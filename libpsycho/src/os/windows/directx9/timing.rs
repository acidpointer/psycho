//! Asynchronous device-owned timestamp queries.

use super::directx9::Device9Ref;
use super::directx9_abi::{Direct3DResult, direct3d_failure};
use core::ffi::c_void;
use windows::Win32::Graphics::Direct3D9::{
    D3DGETDATA_FLUSH, D3DISSUE_BEGIN, D3DISSUE_END, D3DQUERYTYPE_TIMESTAMP,
    D3DQUERYTYPE_TIMESTAMPDISJOINT, D3DQUERYTYPE_TIMESTAMPFREQ, IDirect3DQuery9,
};
use windows::core::Interface;

/// Device-owned asynchronous GPU interval for offline benchmarks or profiling.
/// All methods belong on the creating device's render thread. Queries retain
/// their COM owner and must be dropped before device Reset. No method waits.
/// A disjoint clock is an error, never a usable timing sample.
pub struct GpuTimer9 {
    start: IDirect3DQuery9,
    end: IDirect3DQuery9,
    frequency: IDirect3DQuery9,
    disjoint: IDirect3DQuery9,
    state: u8,
}

impl GpuTimer9 {
    /// Allocate four queries on `device`; unsupported timestamp queries return
    /// the driver error. Partially created queries release automatically.
    pub fn new(device: &Device9Ref<'_>) -> Direct3DResult<Self> {
        // SAFETY: the borrowed device is live and every returned query is owned.
        unsafe {
            Ok(Self {
                start: device.as_inner().CreateQuery(D3DQUERYTYPE_TIMESTAMP)?,
                end: device.as_inner().CreateQuery(D3DQUERYTYPE_TIMESTAMP)?,
                frequency: device.as_inner().CreateQuery(D3DQUERYTYPE_TIMESTAMPFREQ)?,
                disjoint: device
                    .as_inner()
                    .CreateQuery(D3DQUERYTYPE_TIMESTAMPDISJOINT)?,
                state: 0,
            })
        }
    }

    /// Start a new interval, discarding any previous result. Does not flush.
    pub fn begin(&mut self) -> Direct3DResult<()> {
        self.state = 0;
        // SAFETY: owned queries use their documented BEGIN/END protocols.
        unsafe {
            self.disjoint.Issue(D3DISSUE_BEGIN)?;
            self.start.Issue(D3DISSUE_END)?;
        }
        self.state = 1;
        Ok(())
    }

    /// End the active interval. Returns an error if `begin` did not succeed.
    pub fn end(&mut self) -> Direct3DResult<()> {
        if self.state != 1 {
            return Err(direct3d_failure());
        }
        self.state = 0;
        // SAFETY: owned queries and an active disjoint interval.
        unsafe {
            self.end.Issue(D3DISSUE_END)?;
            self.frequency.Issue(D3DISSUE_END)?;
            self.disjoint.Issue(D3DISSUE_END)?;
        }
        self.state = 2;
        Ok(())
    }

    /// Poll elapsed seconds, returning `None` while GPU work is pending.
    /// `flush` submits pending commands; use it only outside measured rendering.
    /// Invalid sequence, disjoint clocks and device errors return an error.
    pub fn poll_seconds(&self, flush: bool) -> Direct3DResult<Option<f64>> {
        if self.state != 2 {
            return Err(direct3d_failure());
        }
        let mut disjoint = 0u32;
        let mut start = 0u64;
        let mut end = 0u64;
        let mut frequency = 0u64;
        // SAFETY: D3D9 specifies BOOL for TIMESTAMPDISJOINT and UINT64 for
        // TIMESTAMP/FREQ. Each pointer is aligned, writable and correctly sized.
        for (query, data, bytes) in [
            (
                &self.disjoint,
                (&mut disjoint as *mut u32).cast::<c_void>(),
                4,
            ),
            (&self.start, (&mut start as *mut u64).cast::<c_void>(), 8),
            (&self.end, (&mut end as *mut u64).cast::<c_void>(), 8),
            (
                &self.frequency,
                (&mut frequency as *mut u64).cast::<c_void>(),
                8,
            ),
        ] {
            // Preserve S_FALSE: the generated Result<()> wrapper discards it.
            let hr = unsafe {
                (query.vtable().GetData)(
                    query.as_raw(),
                    data,
                    bytes,
                    if flush { D3DGETDATA_FLUSH } else { 0 },
                )
            };
            if hr.0 == 1 {
                return Ok(None);
            }
            hr.ok()?;
        }
        if disjoint != 0 || frequency == 0 || end < start {
            return Err(direct3d_failure());
        }
        Ok(Some((end - start) as f64 / frequency as f64))
    }
}
