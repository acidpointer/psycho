//! Virtual address-space queries, page protection, and allocation.

use super::*;
use windows::Win32::System::Memory::PAGE_READONLY;

/// Wrapped WinAPI type MEMORY_BASIC_INFORMATION
pub struct MemoryBasicInformation {
    pub base_address: *mut c_void,
    pub allocation_base: *mut c_void,
    pub allocation_protect: u32,
    //pub partition_id: u16,
    pub region_size: usize,
    pub state: u32,
    pub protect: PAGE_PROTECTION_FLAGS,
    pub r#type: u32,
}

/// Stable memory-state classification independent of the Windows bindings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryState {
    Commit,
    Free,
    Reserve,
    Unknown(u32),
}

/// Stable memory-type classification independent of the Windows bindings.
///
/// Win32 exposes these values only for committed pages. Keeping the raw
/// fallback prevents a newer or emulated value from being silently counted as
/// allocator-private memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemoryType {
    /// Executable image mapping (`MEM_IMAGE`).
    Image,
    /// Mapped section or file (`MEM_MAPPED`).
    Mapped,
    /// Process-private allocation (`MEM_PRIVATE`).
    Private,
    /// Unrecognized raw Win32 memory-type value.
    Unknown(u32),
}

impl MemoryBasicInformation {
    pub fn memory_state(&self) -> MemoryState {
        match self.state {
            state if state == MEM_COMMIT.0 => MemoryState::Commit,
            state if state == MEM_FREE.0 => MemoryState::Free,
            state if state == MEM_RESERVE.0 => MemoryState::Reserve,
            state => MemoryState::Unknown(state),
        }
    }

    /// Classify the raw Win32 `Type` field without exposing binding constants.
    pub fn memory_type(&self) -> MemoryType {
        match self.r#type {
            kind if kind == MEM_IMAGE.0 => MemoryType::Image,
            kind if kind == MEM_MAPPED.0 => MemoryType::Mapped,
            kind if kind == MEM_PRIVATE.0 => MemoryType::Private,
            kind => MemoryType::Unknown(kind),
        }
    }

    pub fn is_committed(&self) -> bool {
        self.memory_state() == MemoryState::Commit
    }

    pub fn is_free(&self) -> bool {
        self.memory_state() == MemoryState::Free
    }

    pub fn is_reserved(&self) -> bool {
        self.memory_state() == MemoryState::Reserve
    }

    pub fn is_accessible(&self) -> bool {
        self.is_committed() && self.protect != PAGE_NOACCESS && (self.protect.0 & PAGE_GUARD.0) == 0
    }

    pub fn is_executable(&self) -> bool {
        self.is_accessible()
            && matches!(
                self.protect,
                PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            )
    }

    pub fn is_writable(&self) -> bool {
        self.is_accessible()
            && matches!(
                self.protect,
                PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
            )
    }

    pub fn contains_range(&self, address: usize, size: usize) -> bool {
        let Some(end) = address.checked_add(size) else {
            return false;
        };
        let base = self.base_address as usize;
        let Some(region_end) = base.checked_add(self.region_size) else {
            return false;
        };
        address >= base && end <= region_end
    }
}

/// Query memory with VirtualQuery(...)
pub fn virtual_query(ptr: *mut c_void) -> WinapiResult<MemoryBasicInformation> {
    if ptr.is_null() {
        return Err(WinapiError::InputNullPtr());
    }

    let mut info = unsafe { std::mem::zeroed() };
    let info_size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();

    let result = unsafe { VirtualQuery(Some(ptr), &mut info, info_size) };

    if result == 0 {
        let last_error = unsafe { GetLastError().0 };
        return Err(WinapiError::VirtualQuery(last_error));
    }

    let memory_basic_info = MemoryBasicInformation {
        base_address: info.BaseAddress,
        allocation_base: info.AllocationBase,
        allocation_protect: info.AllocationProtect.0,
        //partition_id: info.PartitionId,
        region_size: info.RegionSize,
        state: info.State.0,
        protect: info.Protect,
        r#type: info.Type.0,
    };

    Ok(memory_basic_info)
}

/// Check the page protections across a nonempty range without touching its bytes.
/// The caller still needs to establish that any native object in the range
/// has the expected layout and remains alive throughout its use.
pub fn are_pages_readable(start: *const c_void, size: usize) -> bool {
    let mut address = start as usize;
    let Some(end) = address.checked_add(size) else {
        return false;
    };
    if address == 0 || size == 0 {
        return false;
    }
    while address < end {
        let Ok(region) = virtual_query(address as *mut c_void) else {
            return false;
        };
        if !region.is_accessible()
            || !matches!(
                PAGE_PROTECTION_FLAGS(region.protect.0 & 0xff),
                PAGE_READONLY
                    | PAGE_READWRITE
                    | PAGE_WRITECOPY
                    | PAGE_EXECUTE_READ
                    | PAGE_EXECUTE_READWRITE
                    | PAGE_EXECUTE_WRITECOPY
            )
        {
            return false;
        }
        let base = region.base_address as usize;
        let Some(next) = base.checked_add(region.region_size) else {
            return false;
        };
        if base > address || next <= address {
            return false;
        }
        address = next;
    }
    true
}

/// WinAPI: VirtualProtect(...)
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn virtual_protect(
    ptr: *mut c_void,
    protection_flags: PAGE_PROTECTION_FLAGS,
    size: usize,
) -> WinapiResult<PAGE_PROTECTION_FLAGS> {
    if ptr.is_null() {
        return Err(WinapiError::InputNullPtr());
    }

    if size == 0 {
        return Err(WinapiError::ZeroSize());
    }

    let target_protection_flags: PAGE_PROTECTION_FLAGS = protection_flags;
    let mut old_protect = PAGE_PROTECTION_FLAGS(0);

    // Change protection with winapi call
    // We use PageProtectionFlags type instead raw PAGE_PROTECTION_FLAGS
    // Why we need this? Because native idiomatic type works better for
    // devs. You can do way more with custom type and cast to raw when
    // needed.
    unsafe { VirtualProtect(ptr, size, target_protection_flags, &mut old_protect)? }

    Ok(old_protect)
}

/// Wrapper for 'virtual_protect'
///
/// This function takes closure 'func' and execute it after
/// memory protection flag changed to requested: 'protection_flags'.
/// After execution finish, memory protection flags restores to initial
/// value and return result from 'func', if any.
///
/// You really want to use this instead raw 'virtual_protect' because
/// with this safe wrapper, you can freely forget about missing protection
/// flags restoration, and you just write less code!
///
/// # Safety
/// - Virtual protect automatically restores after closure evaluation
/// - Same safety rules as for `virtual_protect`
pub unsafe fn with_virtual_protect<T, U: FnOnce() -> T>(
    ptr: *mut c_void,
    protection_flags: PAGE_PROTECTION_FLAGS,
    size: usize,
    func: U,
) -> WinapiResult<T> {
    // Step 1: change protection and save old protection flags to restore it in future
    let old_ptotect = virtual_protect(ptr, protection_flags, size)?;

    // Step 2: Execute callback here, saving it's result
    let callback_result = func();

    // Step 3: Restore protection, using previously stored protection flags
    let _ = virtual_protect(ptr, old_ptotect, size)?;

    Ok(callback_result)
}

/// Memory allocation types for VirtualAlloc
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationType {
    Commit,
    Reserve,
    ReserveTopDown,
    CommitReserve,
    CommitReserveTopDown,
}

impl From<AllocationType> for VIRTUAL_ALLOCATION_TYPE {
    fn from(value: AllocationType) -> Self {
        match value {
            AllocationType::Commit => MEM_COMMIT,
            AllocationType::Reserve => MEM_RESERVE,
            AllocationType::ReserveTopDown => VIRTUAL_ALLOCATION_TYPE(MEM_RESERVE.0 | MEM_TOP_DOWN),
            AllocationType::CommitReserve => MEM_COMMIT | MEM_RESERVE,
            AllocationType::CommitReserveTopDown => {
                VIRTUAL_ALLOCATION_TYPE(MEM_COMMIT.0 | MEM_RESERVE.0 | MEM_TOP_DOWN)
            }
        }
    }
}

/// Memory free types for VirtualFree
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreeType {
    Release,
}

impl From<FreeType> for VIRTUAL_FREE_TYPE {
    fn from(value: FreeType) -> Self {
        match value {
            FreeType::Release => MEM_RELEASE,
        }
    }
}

/// `VirtualAlloc` wrapper from WinAPI
///
/// # Safety
/// - If `size == 0`, error will be returned
/// - If result is `NULL`, error will be returned
/// - Other safety rules is same as for `VirtualAlloc`
pub unsafe fn virtual_alloc(
    address: Option<*const c_void>,
    size: usize,
    allocation_type: AllocationType,
    protection: PAGE_PROTECTION_FLAGS,
) -> WinapiResult<*mut c_void> {
    if size == 0 {
        return Err(WinapiError::ZeroSize());
    }

    let result = unsafe { VirtualAlloc(address, size, allocation_type.into(), protection) };

    if result.is_null() {
        return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
    }

    Ok(result)
}

/// `VirtualFree` wrapper from WinAPI
///
/// # Safety
/// - If `address` is `NULL` error will be returned
/// - Other safety rules is same as for `VirtualFree`
pub unsafe fn virtual_free(address: *mut c_void, free_type: FreeType) -> WinapiResult<()> {
    if address.is_null() {
        return Err(WinapiError::InputNullPtr());
    }

    // Per WinAPI docs, 'dwSize' must be 0 if 'dwFreeType' is MEM_RELEASE.
    let size = match free_type {
        FreeType::Release => 0,
    };

    unsafe { VirtualFree(address, size, free_type.into()) }?;

    Ok(())
}

/// Reserve address space without adding allocator hot-path validation.
///
/// Returns null on failure and leaves the Win32 last-error value available to
/// the caller. This is intended for allocators that already validate sizes.
///
/// # Safety
///
/// A non-null requested address must describe a range that may be reserved.
#[inline(always)]
pub unsafe fn virtual_reserve(address: Option<*const c_void>, size: usize) -> *mut c_void {
    unsafe { VirtualAlloc(address, size, MEM_RESERVE, PAGE_READWRITE) }
}

/// Commit pages in an existing reservation without extra validation.
///
/// # Safety
///
/// `address..address + size` must lie inside a live reservation.
#[inline(always)]
pub unsafe fn virtual_commit(address: *const c_void, size: usize) -> *mut c_void {
    unsafe { VirtualAlloc(Some(address), size, MEM_COMMIT, PAGE_READWRITE) }
}

/// Reserve and commit pages without extra allocator hot-path validation.
///
/// # Safety
///
/// A non-null requested address must describe a range that may be allocated.
#[inline(always)]
pub unsafe fn virtual_reserve_commit(address: Option<*const c_void>, size: usize) -> *mut c_void {
    unsafe { VirtualAlloc(address, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) }
}

/// Make a committed allocator range readable and writable.
///
/// The previous protection is deliberately discarded: reserve-slot ownership
/// uses explicit `PAGE_READWRITE` while leased and `PAGE_NOACCESS` while idle,
/// rather than temporarily borrowing an arbitrary caller protection.
///
/// # Safety
///
/// `address..address + size` must lie inside committed virtual memory.
#[inline]
pub unsafe fn virtual_make_readwrite(address: *mut c_void, size: usize) -> WinapiResult<()> {
    virtual_protect(address, PAGE_READWRITE, size).map(|_| ())
}

/// Make a committed allocator range inaccessible without releasing its VAS.
///
/// The pages remain committed so reacquisition does not require a new mapping
/// during address-space pressure.
///
/// # Safety
///
/// `address..address + size` must lie inside committed virtual memory.
#[inline]
pub unsafe fn virtual_make_noaccess(address: *mut c_void, size: usize) -> WinapiResult<()> {
    virtual_protect(address, PAGE_NOACCESS, size).map(|_| ())
}

/// Release a complete virtual-memory reservation.
///
/// # Safety
///
/// `address` must be the base of a live `VirtualAlloc` reservation.
#[inline(always)]
pub unsafe fn virtual_release(address: *mut c_void) -> WinapiResult<()> {
    unsafe { virtual_free(address, FreeType::Release) }
}

/// Reserve address space near the top of the process VAS.
pub fn virtual_reserve_top_down(size: usize) -> WinapiResult<*mut c_void> {
    unsafe { virtual_alloc(None, size, AllocationType::ReserveTopDown, PAGE_READWRITE) }
}

/// Reserve and commit address space near the top of the process VAS.
///
/// Placement follows [`virtual_reserve_top_down`]; the committed pages are
/// demand-zero and consume no physical memory until first touch.
pub fn virtual_reserve_commit_top_down(size: usize) -> WinapiResult<*mut c_void> {
    unsafe {
        virtual_alloc(
            None,
            size,
            AllocationType::CommitReserveTopDown,
            PAGE_READWRITE,
        )
    }
}

/// `GetLastError` value for an exact-address mapping that overlaps another
/// mapping (`STATUS_CONFLICTING_ADDRESSES`).
pub const ERROR_ADDRESS_CONFLICT: u32 = windows::Win32::Foundation::ERROR_INVALID_ADDRESS.0;

// ---------------------------------------------------------------------------
// Virtual memory primitives
// ---------------------------------------------------------------------------

/// Allocate virtual memory with the specified protection.
///
/// Wrapper around `VirtualAlloc`. Returns a valid pointer or an error.
/// If `address` is null, the system determines the allocation address.
pub fn virtual_alloc_rwx(size: usize) -> WinapiResult<*mut c_void> {
    let ptr = unsafe { VirtualAlloc(None, size, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) };

    if ptr.is_null() {
        return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
    }

    Ok(ptr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_admission_preserves_guard_pages_at_region_boundaries() {
        struct Pages(*mut c_void);
        impl Drop for Pages {
            fn drop(&mut self) {
                unsafe { virtual_release(self.0) }.expect("release test allocation");
            }
        }

        let size = native_system_layout().page_size as usize;
        let pages = Pages(unsafe { virtual_reserve_commit(None, 2 * size) });
        assert!(!pages.0.is_null());
        let second = pages.0.cast::<u8>().wrapping_add(size).cast::<c_void>();
        let edge = second.cast::<u8>().wrapping_sub(1).cast::<c_void>();
        unsafe { virtual_protect(second, PAGE_READONLY, size) }.expect("read-only page");
        assert!(are_pages_readable(edge, 2));

        unsafe { virtual_protect(second, PAGE_READWRITE | PAGE_GUARD, size) }
            .expect("guarded page");
        assert!(!are_pages_readable(edge, 2));
        assert_ne!(
            virtual_query(second).expect("guarded mapping").protect.0 & PAGE_GUARD.0,
            0,
            "read admission must leave the guard armed"
        );
    }
}
