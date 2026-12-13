//! Win32 `VirtualAlloc` primitives for the pool and block tiers.
//!
//! Every reservation and commit made by those tiers passes through this
//! module. Growth uses one `MEM_RESERVE | MEM_COMMIT` call when the tier
//! commits the whole new range during the same allocation. Callers keep the
//! previous reserve-then-commit sequence as the fallback, so a commit-limit
//! failure retains the existing lazy-commit and failure behavior.
//!
//! Releases stay with their owners because they are not growth work.
//! Test builds count calls per thread, which lets standalone tests assert the
//! deterministic Win32 work budget of one growth event. Release builds add no
//! state or branches.

use libc::c_void;
use libpsycho::os::windows::winapi::{
    ERROR_ADDRESS_CONFLICT, get_last_error_code, virtual_commit, virtual_reserve,
    virtual_reserve_commit, virtual_reserve_commit_top_down, virtual_reserve_top_down,
};

/// Reserve address space without committing it.
///
/// # Safety
///
/// A non-null `address` must describe a range the caller may map.
#[inline]
pub(super) unsafe fn reserve(address: Option<*const c_void>, size: usize) -> *mut c_void {
    counted(unsafe { virtual_reserve(address, size) })
}

/// Commit pages inside an existing reservation.
///
/// # Safety
///
/// `address..address + size` must lie inside a live reservation owned by the
/// caller.
#[inline]
pub(super) unsafe fn commit(address: *const c_void, size: usize) -> *mut c_void {
    counted(unsafe { virtual_commit(address, size) })
}

/// Reserve and commit a new range in one call.
///
/// # Safety
///
/// A non-null `address` must describe a range the caller may map.
#[inline]
pub(super) unsafe fn reserve_commit(address: Option<*const c_void>, size: usize) -> *mut c_void {
    #[cfg(test)]
    if let Some(pointer) = injected_commit_failure() {
        return pointer;
    }
    counted(unsafe { virtual_reserve_commit(address, size) })
}

/// Reserve the highest suitable range without committing it.
#[inline]
pub(super) fn reserve_top_down(size: usize) -> *mut c_void {
    counted(virtual_reserve_top_down(size).unwrap_or(std::ptr::null_mut()))
}

/// Reserve and commit the highest suitable range in one call.
#[inline]
pub(super) fn reserve_commit_top_down(size: usize) -> *mut c_void {
    #[cfg(test)]
    if let Some(pointer) = injected_commit_failure() {
        return pointer;
    }
    counted(virtual_reserve_commit_top_down(size).unwrap_or(std::ptr::null_mut()))
}

/// Return whether the last failed exact-address mapping overlapped another
/// mapping.
///
/// `STATUS_CONFLICTING_ADDRESSES` reaches Win32 as `ERROR_INVALID_ADDRESS`.
/// Callers use this only to skip a redundant reserve-only retry. Any other
/// failure, including a commit-limit failure, retries without commit.
#[inline]
pub(super) fn last_failure_was_address_conflict() -> bool {
    get_last_error_code() == ERROR_ADDRESS_CONFLICT
}

#[inline(always)]
fn counted(pointer: *mut c_void) -> *mut c_void {
    // Thread-local access can reach TlsGetValue, which clears LastError.
    // Preserve the mapping call's error for the caller.
    #[cfg(test)]
    {
        let error = get_last_error_code();
        CALLS.set(MappingCalls {
            calls: CALLS.get().calls + 1,
            succeeded: CALLS.get().succeeded + u32::from(!pointer.is_null()),
        });
        libpsycho::os::windows::winapi::set_last_error(error);
    }
    pointer
}

/// `VirtualAlloc` calls observed on the current test thread.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct MappingCalls {
    /// Every reserve, commit, or combined call.
    pub calls: u32,
    /// Calls that returned a mapping.
    pub succeeded: u32,
}

#[cfg(test)]
thread_local! {
    static CALLS: std::cell::Cell<MappingCalls> =
        const { std::cell::Cell::new(MappingCalls { calls: 0, succeeded: 0 }) };
}

/// Run `f` and return the `VirtualAlloc` calls it made on this thread.
#[cfg(test)]
pub(super) fn count_mapping_calls<T>(f: impl FnOnce() -> T) -> (T, MappingCalls) {
    CALLS.set(MappingCalls::default());
    let result = f();
    (result, CALLS.get())
}

#[cfg(test)]
thread_local! {
    static FAIL_COMBINED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Make combined reserve-and-commit calls on this thread fail as the commit
/// limit does, exposing the shipped reserve-only fallback. Real address
/// conflicts and reserve-only calls still reach Win32.
#[cfg(test)]
pub(super) fn with_commit_limit_failures<T>(f: impl FnOnce() -> T) -> T {
    FAIL_COMBINED.set(true);
    let result = f();
    FAIL_COMBINED.set(false);
    result
}

#[cfg(test)]
fn injected_commit_failure() -> Option<*mut c_void> {
    const ERROR_COMMITMENT_LIMIT: u32 = 1455;
    if !FAIL_COMBINED.get() {
        return None;
    }
    libpsycho::os::windows::winapi::set_last_error(ERROR_COMMITMENT_LIMIT);
    Some(counted(std::ptr::null_mut()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use libpsycho::os::windows::winapi::virtual_release;

    #[test]
    fn overlapping_exact_mapping_reports_an_address_conflict() {
        const SIZE: usize = 64 * 1024;
        let occupied = unsafe { reserve(None, SIZE) };
        assert!(!occupied.is_null());
        let overlap = unsafe { reserve_commit(Some(occupied.cast_const()), SIZE) };
        assert!(overlap.is_null());
        assert!(
            last_failure_was_address_conflict(),
            "last error {}",
            get_last_error_code()
        );
        unsafe { virtual_release(occupied) }.expect("release test reservation");
    }
}
