//! Shared Win32 boundary for Psycho crates.
//!
//! The module exposes stable Rust-facing types and small wrappers so engine
//! features do not scatter raw FFI declarations, handle conversions, or error
//! conventions across the workspace. Wrappers preserve Win32 semantics unless
//! their documentation explicitly adds validation or ownership requirements.
//! Unsafe operations remain marked when Rust cannot validate pointer lifetime,
//! buffer extent, callback validity, or a captured function address.
//! File operations, module loading, virtual memory, and system inventory each
//! have their own implementation module and share this public entry point.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString, NulError, OsStr};
use std::mem::{offset_of, size_of};
use std::os::windows::ffi::OsStrExt;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicUsize, Ordering};

use libc::c_void;
use thiserror::Error;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, FILETIME, GetLastError, HANDLE,
    HMODULE, HWND, INVALID_HANDLE_VALUE, STILL_ACTIVE, SetLastError, WIN32_ERROR,
};
use windows::Win32::Storage::FileSystem::{
    CopyFileA, CreateFileA, DeleteFileA, FILE_ATTRIBUTE_NORMAL, FILE_BEGIN, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_SHARE_READ, FlushFileBuffers, GetFileAttributesA, GetFileSizeEx,
    INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExA,
    MoveFileExW, OPEN_EXISTING, ReadFile, SetFilePointerEx,
};
use windows::Win32::System::Console::{
    AllocConsole, CONSOLE_MODE, ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetStdHandle,
    STD_OUTPUT_HANDLE, SetConsoleMode,
};
use windows::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, GetModuleFileNameW, GetModuleHandleA, GetModuleHandleW,
    GetProcAddress, LoadLibraryA, LoadLibraryW,
};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_FREE, MEM_IMAGE, MEM_MAPPED, MEM_PRIVATE, MEM_RELEASE, MEM_RESERVE,
    MEMORY_BASIC_INFORMATION, PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS, PAGE_READWRITE,
    PAGE_WRITECOPY, VIRTUAL_ALLOCATION_TYPE, VIRTUAL_FREE_TYPE, VirtualAlloc, VirtualFree,
    VirtualProtect,
};
use windows::Win32::System::Performance::{QueryPerformanceCounter, QueryPerformanceFrequency};
use windows::Win32::System::ProcessStatus::{
    EnumProcessModules, GetModuleBaseNameA, GetModuleInformation, MODULEINFO,
};
use windows::Win32::System::SystemInformation::{
    CACHE_RELATIONSHIP, CacheData, CacheInstruction, CacheTrace, CacheUnified,
    FIRMWARE_TABLE_PROVIDER, GROUP_AFFINITY, GetLogicalProcessorInformationEx, GetNativeSystemInfo,
    GetPhysicallyInstalledSystemMemory, GetSystemDirectoryW, GetSystemFirmwareTable,
    GetSystemTimeAsFileTime, GetTickCount as WinGetTickCount, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    NUMA_NODE_RELATIONSHIP, PROCESSOR_RELATIONSHIP, RelationAll, RelationCache, RelationNumaNode,
    RelationNumaNodeEx, RelationProcessorCore, RelationProcessorPackage, SYSTEM_INFO,
    SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
};
use windows::Win32::System::SystemServices::MEM_TOP_DOWN;
use windows::Win32::System::Threading::{
    ALL_PROCESSOR_GROUPS, CRITICAL_SECTION, CreateThread, EnterCriticalSection,
    GetActiveProcessorCount, GetCurrentThread, GetCurrentThreadId as WinGetCurrentThreadId,
    GetExitCodeThread, GetProcessTimes, GetThreadPriority, InitializeCriticalSection,
    LeaveCriticalSection, OpenThread, ReleaseSemaphore as WinReleaseSemaphore, SetThreadPriority,
    Sleep as WinSleep, THREAD_CREATION_FLAGS, THREAD_PRIORITY, THREAD_PRIORITY_ABOVE_NORMAL,
    THREAD_PRIORITY_BELOW_NORMAL, THREAD_PRIORITY_HIGHEST, THREAD_PRIORITY_IDLE,
    THREAD_PRIORITY_LOWEST, THREAD_PRIORITY_MIN, THREAD_PRIORITY_NORMAL,
    THREAD_PRIORITY_TIME_CRITICAL, THREAD_QUERY_LIMITED_INFORMATION, TlsGetValue,
    WaitForSingleObject as WinWaitForSingleObject,
};
use windows::Win32::System::{
    Diagnostics::Debug::FlushInstructionCache, Memory::VirtualQuery, Threading::GetCurrentProcess,
};
use windows::Win32::UI::WindowsAndMessaging::{
    MB_OK, MESSAGEBOX_RESULT, MESSAGEBOX_STYLE, MessageBoxA,
};
use windows::core::{PCSTR, PCWSTR};

#[derive(Debug, Error)]
pub enum WinapiError {
    #[error("Windows core API error: {0}")]
    WindowsCore(#[from] windows::core::Error),

    #[error("Input PTR is NULL")]
    InputNullPtr(),

    #[error("Proc address is NULL for function: {0}")]
    ProcAddressIsNull(String),

    #[error("Size can't be zero")]
    ZeroSize(),

    #[error("VirtualQuery failed with error code: {0}")]
    VirtualQuery(u32),

    #[error("Interior nul bytes found: {0}")]
    NulError(#[from] NulError),

    #[error(
        "Target address 0x{target_addr:x} is out of range from source 0x{source_addr:x} (distance: {distance}). Relative CALL is limited to +/-2GB on x86_64."
    )]
    CallTargetOutOfRange {
        source_addr: usize,
        target_addr: usize,
        distance: isize,
    },

    #[error("Pointer address 0x{0:x} is not naturally aligned")]
    MisalignedPointer(usize),

    #[error("Windows reported a negative file size: {0}")]
    NegativeFileSize(i64),

    #[error("Windows returned malformed processor topology: {0}")]
    MalformedProcessorTopology(&'static str),

    #[error("Windows firmware table is too large: {0} bytes")]
    FirmwareTableTooLarge(u32),

    #[error("Windows returned malformed firmware data: {0}")]
    MalformedFirmwareTable(&'static str),

    #[error("Windows value overflowed while converting {0}")]
    IntegerOverflow(&'static str),
}

pub type WinapiResult<T> = std::result::Result<T, WinapiError>;

/// Win32-compatible boolean for exported ABI functions.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(transparent)]
pub struct WinBool(pub i32);

impl From<bool> for WinBool {
    fn from(value: bool) -> Self {
        Self(i32::from(value))
    }
}

impl From<WinBool> for bool {
    fn from(value: WinBool) -> Self {
        value.0 != 0
    }
}

/// Outcome of an atomic pointer comparison that completed without a WinAPI error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PointerExchange {
    /// `expected` was present and was replaced.
    Exchanged,
    /// The pointer had already changed; contains the value that was observed.
    Mismatch(*mut c_void),
}

mod memory;
pub use memory::*;

mod system;
pub use system::*;

/// Win32 RECT with plain Rust field names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

/// Win32 POINT with plain Rust field names.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

/// Callback invoked by a Win32 message-queue timer.
///
/// The arguments are the timer's optional HWND, message id, timer id, and
/// dispatch timestamp. A callback passed to [`set_thread_timer`] must remain a
/// valid function for the timer's lifetime and must not unwind across the
/// Win32 ABI boundary.
pub type TimerCallback = unsafe extern "system" fn(*mut c_void, u32, usize, u32);

#[repr(C)]
struct MonitorInfo {
    size: u32,
    monitor: Rect,
    work: Rect,
    flags: u32,
}

mod sys {
    use libc::c_void;

    #[link(name = "user32")]
    unsafe extern "system" {
        pub fn AdjustWindowRectEx(
            rect: *mut super::Rect,
            style: u32,
            menu: i32,
            ex_style: u32,
        ) -> i32;
        pub fn DisableProcessWindowsGhosting();
        pub fn CallWindowProcA(
            prev_wnd_func: *mut c_void,
            hwnd: *mut c_void,
            msg: u32,
            wparam: usize,
            lparam: isize,
        ) -> isize;
        pub fn ClipCursor(rect: *const super::Rect) -> i32;
        pub fn DefWindowProcA(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize;
        pub fn GetActiveWindow() -> *mut c_void;
        pub fn GetClientRect(hwnd: *mut c_void, rect: *mut super::Rect) -> i32;
        pub fn GetClipCursor(rect: *mut super::Rect) -> i32;
        pub fn GetForegroundWindow() -> *mut c_void;
        pub fn GetWindowLongA(hwnd: *mut c_void, index: i32) -> i32;
        pub fn IsChild(parent: *mut c_void, child: *mut c_void) -> i32;
        pub fn IsWindow(hwnd: *mut c_void) -> i32;
        pub fn IsIconic(hwnd: *mut c_void) -> i32;
        pub fn GetWindowRect(hwnd: *mut c_void, rect: *mut super::Rect) -> i32;
        pub fn ClientToScreen(hwnd: *mut c_void, point: *mut super::Point) -> i32;
        pub fn MonitorFromWindow(hwnd: *mut c_void, flags: u32) -> *mut c_void;
        pub fn MonitorFromPoint(point: super::Point, flags: u32) -> *mut c_void;
        pub fn GetMonitorInfoW(monitor: *mut c_void, info: *mut super::MonitorInfo) -> i32;
        pub fn SetWindowLongA(hwnd: *mut c_void, index: i32, value: i32) -> i32;
        pub fn SetTimer(
            hwnd: *mut c_void,
            id: usize,
            interval_ms: u32,
            callback: Option<super::TimerCallback>,
        ) -> usize;
        pub fn KillTimer(hwnd: *mut c_void, id: usize) -> i32;
        pub fn SetWindowPos(
            hwnd: *mut c_void,
            after: *mut c_void,
            x: i32,
            y: i32,
            cx: i32,
            cy: i32,
            flags: u32,
        ) -> i32;
        pub fn ShowWindow(hwnd: *mut c_void, cmd: i32) -> i32;
    }
}

/// Compatibility entry point for queries of page permissions.
///
/// # Safety
/// The query alone cannot establish the lifetime or layout of a native value.
/// Use [`are_pages_readable`] for new page queries.
pub unsafe fn is_readable_ptr(ptr: *const c_void, ucb: usize) -> bool {
    ucb == 0 || are_pages_readable(ptr, ucb)
}

/// Adjust a window rectangle for style flags.
pub fn adjust_window_rect_ex(rect: &mut Rect, style: u32, menu: bool, ex_style: u32) -> bool {
    unsafe { sys::AdjustWindowRectEx(rect, style, i32::from(menu), ex_style) != 0 }
}

/// Disable Windows ghost-window substitution for hung windows.
pub fn disable_process_windows_ghosting() {
    unsafe { sys::DisableProcessWindowsGhosting() };
}

/// Return the thread's active window, or NULL.
pub fn get_active_window() -> *mut c_void {
    unsafe { sys::GetActiveWindow() }
}

/// Return the foreground window, or NULL when no window is foreground.
pub fn get_foreground_window() -> *mut c_void {
    unsafe { sys::GetForegroundWindow() }
}

/// Return the desktop window, which is always process-independent and live.
///
/// This is suitable as the focus/device window for isolated windowed D3D9
/// validation when the calling process intentionally owns no application
/// window. The returned HWND is borrowed and must never be destroyed.
///
/// The entry point is resolved dynamically to keep this diagnostic helper from
/// adding a new static USER32 import to every final Psycho DLL. OMV's
/// pre-DeferredInit import footprint is a compatibility contract even when a
/// helper is currently reachable only from tests.
pub fn get_desktop_window() -> WinapiResult<*mut c_void> {
    type GetDesktopWindowFn = unsafe extern "system" fn() -> *mut c_void;

    let address = get_proc_address_in_dll("user32.dll", "GetDesktopWindow")?;
    // SAFETY: GetProcAddress returned the address of USER32!GetDesktopWindow,
    // whose ABI and signature are fixed by Win32. The loaded USER32 module
    // outlives this borrowed function pointer and the returned HWND.
    let get_desktop_window: GetDesktopWindowFn = unsafe { std::mem::transmute(address) };
    // SAFETY: GetDesktopWindow accepts no arguments and returns a borrowed HWND.
    let window = unsafe { get_desktop_window() };
    if window.is_null() {
        Err(WinapiError::InputNullPtr())
    } else {
        Ok(window)
    }
}

/// Restrict the system cursor to `rect`, or release the restriction for `None`.
///
/// `ClipCursor` owns one process-independent desktop resource. Callers that
/// replace an existing rectangle should therefore avoid releasing a newer
/// owner's rectangle later.
pub fn clip_cursor(rect: Option<&Rect>) -> bool {
    let rect = rect.map_or(std::ptr::null(), std::ptr::from_ref);
    unsafe { sys::ClipCursor(rect) != 0 }
}

/// Return the desktop's current shared cursor-clipping rectangle.
pub fn cursor_clip_rect() -> Option<Rect> {
    let mut rect = Rect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { sys::GetClipCursor(&mut rect) } == 0 {
        return None;
    }
    Some(rect)
}

/// Call a previous Win32 window procedure.
///
/// # Safety
///
/// `wnd_proc` must be a valid procedure returned by `GetWindowLongA` or
/// `SetWindowLongA` for this window.
pub unsafe fn call_window_proc_a(
    wnd_proc: *mut c_void,
    hwnd: *mut c_void,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    unsafe { sys::CallWindowProcA(wnd_proc, hwnd, msg, wparam, lparam) }
}

/// Run the default Win32 processing for a window message.
///
/// This is a defensive fallback for a subclass whose predecessor cannot be
/// recovered. Normal subclass chains should call [`call_window_proc_a`].
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn def_window_proc_a(hwnd: *mut c_void, msg: u32, wparam: usize, lparam: isize) -> isize {
    unsafe { sys::DefWindowProcA(hwnd, msg, wparam, lparam) }
}

/// Return a window long value.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn get_window_long_a(hwnd: *mut c_void, index: i32) -> i32 {
    unsafe { sys::GetWindowLongA(hwnd, index) }
}

/// Set a window long value and return the previous value.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn set_window_long_a(hwnd: *mut c_void, index: i32, value: i32) -> i32 {
    unsafe { sys::SetWindowLongA(hwnd, index, value) }
}

/// True if `child` is a descendant of `parent`.
///
/// Equal HWND values are not a parent-child relationship; callers that allow
/// an aliased top-level/renderer HWND must handle equality separately.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn is_child(parent: *mut c_void, child: *mut c_void) -> bool {
    !parent.is_null() && !child.is_null() && unsafe { sys::IsChild(parent, child) != 0 }
}

/// True if HWND names a live window.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn is_window(hwnd: *mut c_void) -> bool {
    !hwnd.is_null() && unsafe { sys::IsWindow(hwnd) != 0 }
}

/// True if the window is minimized.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn is_iconic(hwnd: *mut c_void) -> bool {
    !hwnd.is_null() && unsafe { sys::IsIconic(hwnd) != 0 }
}

/// Create a callback timer on the calling thread's message queue.
///
/// Passing a NULL HWND and zero id asks Win32 to allocate a collision-free id.
/// The callback runs only while this same thread dispatches messages. `None`
/// means Win32 could not create the timer.
///
/// The callback must remain valid until [`kill_thread_timer`] succeeds or the
/// creating thread exits, and it must not unwind through Win32.
pub fn set_thread_timer(interval_ms: u32, callback: TimerCallback) -> Option<usize> {
    let id = unsafe { sys::SetTimer(std::ptr::null_mut(), 0, interval_ms, Some(callback)) };
    (id != 0).then_some(id)
}

/// Destroy a message-queue timer created by [`set_thread_timer`].
///
/// This must be called from the thread that created the timer. Returning
/// `false` means Win32 did not remove the requested timer.
pub fn kill_thread_timer(id: usize) -> bool {
    id != 0 && unsafe { sys::KillTimer(std::ptr::null_mut(), id) != 0 }
}

/// Return the current outer window rectangle.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn window_rect(hwnd: *mut c_void) -> Option<Rect> {
    if hwnd.is_null() {
        return None;
    }
    let mut rect = Rect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { sys::GetWindowRect(hwnd, &mut rect) } == 0 {
        return None;
    }
    Some(rect)
}

/// Return a window's client rectangle in screen coordinates.
///
/// Win32 reports client extents relative to `(0, 0)`. Both corners are
/// translated so callers receive the exact half-open rectangle expected by
/// `ClipCursor`, including windows on monitors with negative coordinates.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn client_rect_in_screen(hwnd: *mut c_void) -> Option<Rect> {
    if hwnd.is_null() {
        return None;
    }
    let mut rect = Rect {
        left: 0,
        top: 0,
        right: 0,
        bottom: 0,
    };
    if unsafe { sys::GetClientRect(hwnd, &mut rect) } == 0 {
        return None;
    }

    let mut top_left = Point {
        x: rect.left,
        y: rect.top,
    };
    let mut bottom_right = Point {
        x: rect.right,
        y: rect.bottom,
    };
    if unsafe { sys::ClientToScreen(hwnd, &mut top_left) } == 0
        || unsafe { sys::ClientToScreen(hwnd, &mut bottom_right) } == 0
    {
        return None;
    }

    Some(Rect {
        left: top_left.x,
        top: top_left.y,
        right: bottom_right.x,
        bottom: bottom_right.y,
    })
}

/// Return the client-area origin in screen coordinates.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn client_origin(hwnd: *mut c_void) -> Option<Point> {
    if hwnd.is_null() {
        return None;
    }
    let mut point = Point { x: 0, y: 0 };
    if unsafe { sys::ClientToScreen(hwnd, &mut point) } == 0 {
        return None;
    }
    Some(point)
}

/// Return the full rectangle of the monitor nearest to a window.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn nearest_monitor_rect(hwnd: *mut c_void) -> Option<Rect> {
    const MONITOR_DEFAULTTONEAREST: u32 = 2;

    if hwnd.is_null() {
        return None;
    }
    let monitor = unsafe { sys::MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    if monitor.is_null() {
        return None;
    }
    monitor_rect(monitor)
}

/// Return the full rectangle of the monitor nearest to a screen point.
pub fn nearest_monitor_rect_from_point(x: i32, y: i32) -> Option<Rect> {
    const MONITOR_DEFAULTTONEAREST: u32 = 2;

    let monitor = unsafe { sys::MonitorFromPoint(Point { x, y }, MONITOR_DEFAULTTONEAREST) };
    if monitor.is_null() {
        return None;
    }
    monitor_rect(monitor)
}

fn monitor_rect(monitor: *mut c_void) -> Option<Rect> {
    let mut info = MonitorInfo {
        size: std::mem::size_of::<MonitorInfo>() as u32,
        monitor: Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
        work: Rect {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        },
        flags: 0,
    };
    if unsafe { sys::GetMonitorInfoW(monitor, &mut info) } == 0 {
        return None;
    }
    Some(info.monitor)
}

/// Set position/size/z-order for a window.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn set_window_pos(
    hwnd: *mut c_void,
    after: *mut c_void,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    flags: u32,
) -> bool {
    unsafe { sys::SetWindowPos(hwnd, after, x, y, cx, cy, flags) != 0 }
}

/// Change window show state.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn show_window(hwnd: *mut c_void, cmd: i32) -> bool {
    unsafe { sys::ShowWindow(hwnd, cmd) != 0 }
}

/// WinAPI: FlushInstructionCache(...)
pub fn flush_instructions_cache(base: *mut c_void, size: usize) -> WinapiResult<()> {
    if base.is_null() {
        return Err(WinapiError::InputNullPtr());
    }

    let process_handle = get_current_process()?;

    unsafe {
        FlushInstructionCache(process_handle.into(), Some(base), size)?;
    }

    Ok(())
}

/// WinAPI: SetLastError(error_code)
pub fn set_last_error(error_code: u32) {
    unsafe { SetLastError(WIN32_ERROR(error_code)) }
}

/// WinAPI: GetLastError()
pub fn get_last_error_code() -> u32 {
    unsafe { GetLastError().0 }
}

/// WinAPI: SetLastError(0)
pub fn reset_last_error() {
    set_last_error(0);
}

/// `InitializeCriticalSection` wrapper from WinAPI
///
/// # Safety
///
/// - If `ptr` is NULL, error will be returned
pub unsafe fn initialize_critical_section(ptr: *mut CRITICAL_SECTION) -> WinapiResult<()> {
    if ptr.is_null() {
        return Err(WinapiError::InputNullPtr());
    }

    unsafe { InitializeCriticalSection(ptr) };

    Ok(())
}

/// Capture up to sixteen return addresses for an exceptional diagnostic.
/// Resolve only on demand so this adds no startup import. A missing export
/// or a stack without walkable frames yields an empty slice.
pub fn capture_stack_frames(frames: &mut [usize; 16]) -> &[usize] {
    type Capture = unsafe extern "system" fn(u32, u32, *mut usize, *mut u32) -> u16;
    // Use static names here. An allocator diagnostic must not allocate strings.
    let Ok(module) = (unsafe { GetModuleHandleA(windows::core::s!("kernel32.dll")) }) else {
        return &[];
    };
    let Some(address) =
        (unsafe { GetProcAddress(module, windows::core::s!("RtlCaptureStackBackTrace")) })
    else {
        return &[];
    };
    // SAFETY: the process owns kernel32 for life. The Win32 export takes a
    // writable array of pointer-width entries and an optional hash output.
    let capture: Capture = unsafe { std::mem::transmute(address) };
    let count = unsafe {
        capture(
            0,
            frames.len() as u32,
            frames.as_mut_ptr(),
            std::ptr::null_mut(),
        )
    };
    frames.get(..usize::from(count)).unwrap_or_default()
}

/// Non-owning reference to a critical section stored by the host process.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedCriticalSection {
    ptr: NonNull<c_void>,
}

impl BorrowedCriticalSection {
    /// Construct a borrowed critical section from a host-owned pointer.
    ///
    /// # Safety
    ///
    /// `ptr` must point to a live `CRITICAL_SECTION` for every guard created
    /// from this value.
    pub unsafe fn from_raw(ptr: *mut c_void) -> WinapiResult<Self> {
        let ptr = NonNull::new(ptr).ok_or(WinapiError::InputNullPtr())?;
        Ok(Self { ptr })
    }

    pub fn enter(self) -> CriticalSectionGuard {
        unsafe { EnterCriticalSection(self.ptr.as_ptr().cast()) };
        CriticalSectionGuard { section: self }
    }

    /// Acquire one recursion level without waiting for another owner.
    pub fn try_enter(self) -> Option<CriticalSectionGuard> {
        use windows::Win32::System::Threading::TryEnterCriticalSection;
        // The borrowed section stays initialized for the guard's lifetime.
        unsafe { TryEnterCriticalSection(self.ptr.as_ptr().cast()) }
            .as_bool()
            .then(|| CriticalSectionGuard { section: self })
    }

    /// How many times the calling thread currently owns this section.
    ///
    /// Reads the public `RTL_CRITICAL_SECTION` owner and recursion fields with
    /// atomic loads. Only the owner writes them while it holds the section, so
    /// a non-zero result is stable for the caller until it leaves the section.
    /// Any other thread observes 0: the owner field never holds its thread id.
    pub fn current_thread_depth(self) -> u32 {
        self.owned_recursion()
            .and_then(|depth| u32::try_from(depth).ok())
            .unwrap_or(0)
    }

    /// Report the signed recursion field only if the calling thread owns
    /// this section. Inconsistent nonpositive values never permit release.
    pub fn owned_recursion(self) -> Option<i32> {
        let base = self.ptr.as_ptr().cast::<u8>();
        // SAFETY: `from_raw` requires a live CRITICAL_SECTION. Both fields are
        // naturally aligned 32-bit words in the documented i686 layout and
        // are only read atomically here.
        let (owner, recursion) = unsafe {
            let owner = &*base
                .add(offset_of!(CRITICAL_SECTION, OwningThread))
                .cast::<AtomicUsize>();
            let recursion = &*base
                .add(offset_of!(CRITICAL_SECTION, RecursionCount))
                .cast::<AtomicI32>();
            (
                owner.load(Ordering::Relaxed),
                recursion.load(Ordering::Relaxed),
            )
        };
        (owner == get_current_thread_id() as usize).then_some(recursion)
    }

    /// Release one ownership level held by the caller until the guard drops.
    ///
    /// # Safety
    ///
    /// The calling thread must own the section, and the state it protects must
    /// not be touched by the caller until the returned guard re-enters it.
    pub unsafe fn suspend_ownership(self) -> SuspendedOwnership {
        unsafe { LeaveCriticalSection(self.ptr.as_ptr().cast()) };
        SuspendedOwnership { section: self }
    }
}

/// Re-acquires a borrowed critical section released by `suspend_ownership`.
pub struct SuspendedOwnership {
    section: BorrowedCriticalSection,
}

impl Drop for SuspendedOwnership {
    fn drop(&mut self) {
        unsafe { EnterCriticalSection(self.section.ptr.as_ptr().cast()) };
    }
}

/// Releases a borrowed critical section when dropped.
pub struct CriticalSectionGuard {
    section: BorrowedCriticalSection,
}

impl Drop for CriticalSectionGuard {
    fn drop(&mut self) {
        unsafe { LeaveCriticalSection(self.section.ptr.as_ptr().cast()) };
    }
}

/// Idiomatic Rust type for storing `THREAD_PRIORITY` values.
///
/// Actually, not really better than `THREAD_PRIORITY`, but
/// implements `Debug`, `Display`, `Hash` and easier to use in Rust.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ThreadPriority {
    AboveNormal,
    BelowNormal,
    Highest,
    Idle,
    Lowest,
    Min,
    Normal,
    TimeCritical,
    Unknown(i32),
}

impl From<ThreadPriority> for THREAD_PRIORITY {
    fn from(value: ThreadPriority) -> Self {
        match value {
            ThreadPriority::AboveNormal => THREAD_PRIORITY_ABOVE_NORMAL,
            ThreadPriority::BelowNormal => THREAD_PRIORITY_BELOW_NORMAL,
            ThreadPriority::Highest => THREAD_PRIORITY_HIGHEST,
            ThreadPriority::Idle => THREAD_PRIORITY_IDLE,
            ThreadPriority::Lowest => THREAD_PRIORITY_LOWEST,
            ThreadPriority::Min => THREAD_PRIORITY_MIN,
            ThreadPriority::Normal => THREAD_PRIORITY_NORMAL,
            ThreadPriority::TimeCritical => THREAD_PRIORITY_TIME_CRITICAL,
            ThreadPriority::Unknown(priority) => THREAD_PRIORITY(priority),
        }
    }
}

impl From<THREAD_PRIORITY> for ThreadPriority {
    fn from(value: THREAD_PRIORITY) -> Self {
        match value {
            THREAD_PRIORITY_ABOVE_NORMAL => ThreadPriority::AboveNormal,
            THREAD_PRIORITY_BELOW_NORMAL => ThreadPriority::BelowNormal,
            THREAD_PRIORITY_HIGHEST => ThreadPriority::Highest,
            THREAD_PRIORITY_IDLE => ThreadPriority::Idle,
            THREAD_PRIORITY_LOWEST => ThreadPriority::Lowest,
            THREAD_PRIORITY_NORMAL => ThreadPriority::Normal,
            THREAD_PRIORITY_TIME_CRITICAL => ThreadPriority::TimeCritical,
            val => ThreadPriority::Unknown(val.0),
        }
    }
}

/// WinAPI: SetThreadPriority(...)
pub fn set_thread_priority(thread_handle: Handle, priority: ThreadPriority) -> WinapiResult<()> {
    unsafe { SetThreadPriority(thread_handle.into(), priority.into())? };

    Ok(())
}

/// Set the priority of a live thread without taking ownership of its handle.
///
/// The caller must keep the host-owned handle valid for the duration of this
/// call. This is intended for engine thread objects whose destructor, rather
/// than Rust, closes the underlying handle.
pub fn set_borrowed_thread_priority(
    thread_handle: BorrowedHandle,
    priority: ThreadPriority,
) -> WinapiResult<()> {
    unsafe { SetThreadPriority(thread_handle.as_raw(), priority.into())? };
    Ok(())
}

/// Restores a temporary priority change on the current thread.
///
/// The Win32 pseudo-handle stored here is valid only on the creating thread,
/// so the guard must not cross a thread boundary.
#[must_use]
pub struct CurrentThreadPriorityGuard {
    thread: HANDLE,
    original: i32,
    active: bool,
    not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl CurrentThreadPriorityGuard {
    /// Restore the priority immediately and report a WinAPI failure.
    pub fn restore(&mut self) -> WinapiResult<()> {
        if !self.active {
            return Ok(());
        }
        unsafe { SetThreadPriority(self.thread, THREAD_PRIORITY(self.original))? };
        self.active = false;
        Ok(())
    }
}

impl Drop for CurrentThreadPriorityGuard {
    fn drop(&mut self) {
        if self.active
            && unsafe { SetThreadPriority(self.thread, THREAD_PRIORITY(self.original)) }.is_ok()
        {
            self.active = false;
        }
    }
}

/// Temporarily cap the calling thread's base priority.
///
/// A thread already below the requested ceiling is never raised. The returned
/// guard restores the exact preceding priority. Call
/// [`CurrentThreadPriorityGuard::restore`] when restoration failure must be
/// surfaced; `Drop` makes one final best-effort restoration attempt.
pub fn lower_current_thread_priority_scoped(
    ceiling: ThreadPriority,
) -> WinapiResult<CurrentThreadPriorityGuard> {
    let thread = unsafe { GetCurrentThread() };
    unsafe { SetLastError(WIN32_ERROR(0)) };
    let original = unsafe { GetThreadPriority(thread) };
    if original == i32::MAX {
        return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
    }
    let ceiling = THREAD_PRIORITY::from(ceiling).0;
    unsafe { SetThreadPriority(thread, THREAD_PRIORITY(original.min(ceiling)))? };
    Ok(CurrentThreadPriorityGuard {
        thread,
        original,
        active: true,
        not_send: std::marker::PhantomData,
    })
}

/// Temporarily set the calling thread's exact base priority.
///
/// The returned guard restores the preceding priority on the same thread.
/// This differs from [`lower_current_thread_priority_scoped`]: it may raise a
/// deliberately backgrounded worker to avoid priority inversion while that
/// worker enters a process-global engine critical section.
pub fn set_current_thread_priority_scoped(
    priority: ThreadPriority,
) -> WinapiResult<CurrentThreadPriorityGuard> {
    let thread = unsafe { GetCurrentThread() };
    unsafe { SetLastError(WIN32_ERROR(0)) };
    let original = unsafe { GetThreadPriority(thread) };
    if original == i32::MAX {
        return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
    }
    let requested = THREAD_PRIORITY::from(priority).0;
    if original == requested {
        return Ok(CurrentThreadPriorityGuard {
            thread,
            original,
            active: false,
            not_send: std::marker::PhantomData,
        });
    }
    unsafe { SetThreadPriority(thread, THREAD_PRIORITY(requested))? };
    Ok(CurrentThreadPriorityGuard {
        thread,
        original,
        active: true,
        not_send: std::marker::PhantomData,
    })
}

/// Very important thing which represents HANDLE from WinAPI.    
/// It tries to be safe using AtomicPtr<c_void>
#[derive(Debug)]
pub struct Handle {
    ptr: NonNull<c_void>,
}

/// Copyable non-owning handle for kernel objects owned by the host process.
#[derive(Clone, Copy, Debug)]
pub struct BorrowedHandle {
    ptr: NonNull<c_void>,
}

impl BorrowedHandle {
    /// Construct a borrowed handle without taking `CloseHandle` ownership.
    ///
    /// # Safety
    ///
    /// `ptr` must remain a valid handle while it is used.
    pub unsafe fn from_raw(ptr: *mut c_void) -> WinapiResult<Self> {
        let ptr = NonNull::new(ptr).ok_or(WinapiError::InputNullPtr())?;
        Ok(Self { ptr })
    }

    fn as_raw(self) -> HANDLE {
        HANDLE(self.ptr.as_ptr())
    }
}

// Safety: Safe, because AtomicPtr is used and pointer is not null
unsafe impl Send for Handle {}

// Safety: Safe, because AtomicPtr is used and pointer is not null
unsafe impl Sync for Handle {}

impl Handle {
    /// Construct new `Handle`
    ///
    /// # Safety
    ///
    /// - If `ptr` is NULL, error will be returned
    /// - `ptr` stored in `NonNull<c_void>` container
    pub unsafe fn new(ptr: *mut c_void) -> WinapiResult<Self> {
        if ptr.is_null() {
            return Err(WinapiError::InputNullPtr());
        }

        Ok(Self {
            ptr: unsafe { NonNull::new_unchecked(ptr) },
        })
    }

    pub fn as_ptr(&self) -> *mut c_void {
        self.ptr.as_ptr()
    }
}

impl From<Handle> for HANDLE {
    fn from(value: Handle) -> Self {
        HANDLE(value.as_ptr())
    }
}

impl TryFrom<HANDLE> for Handle {
    type Error = WinapiError;

    fn try_from(value: HANDLE) -> Result<Self, Self::Error> {
        unsafe { Handle::new(value.0) }
    }
}

/// WinAPI: GetCurrentProcess()
/// Return Handle wrapper in Result.
///
/// # Safety:
/// Handle itself tries to be as safe as possible, using AtomicPtr
/// under the hood.
pub fn get_current_process() -> WinapiResult<Handle> {
    let handle = unsafe { GetCurrentProcess() };

    handle.try_into()
}

pub type ThreadStartRoutine = unsafe extern "system" fn(*mut c_void) -> u32;

/// WinAPI: CreateThread(...)
pub fn create_thread(
    start: ThreadStartRoutine,
    parameter: Option<*mut c_void>,
) -> WinapiResult<Handle> {
    let handle = unsafe {
        CreateThread(
            None,
            0,
            Some(start),
            parameter.map(|ptr| ptr as *const c_void),
            THREAD_CREATION_FLAGS(0),
            None,
        )?
    };

    handle.try_into()
}

/// WinAPI: CloseHandle(...)
pub fn close_handle(handle: Handle) -> WinapiResult<()> {
    unsafe { CloseHandle(handle.into())? };

    Ok(())
}

mod files;
pub use files::*;

/// WinAPI: GetCurrentThreadId()
/// Returns the thread identifier of the calling thread.
///
/// # Safety
/// This is a safe wrapper around the Windows API call.
pub fn get_current_thread_id() -> u32 {
    unsafe { WinGetCurrentThreadId() }
}

/// Read an already-published Windows TLS slot for the current thread.
///
/// Returns the raw slot value; null means unavailable. Does not allocate a slot, register
/// a thread or take ownership of the returned address. Preserves LastError,
/// since this is a preflight observation rather than the caller's TLS request.
/// The caller must prove the slot's owner and lifetime before using a value.
pub fn tls_get_value(index: u32) -> *mut c_void {
    let error = get_last_error_code();
    let value = unsafe { TlsGetValue(index) };
    set_last_error(error);
    value
}

/// Check if thread alive by `thread_id`
/// # Returns
/// `true`  - if thread is alive
/// `false` - if thread is death
pub fn is_thread_alive(thread_id: u32) -> bool {
    unsafe {
        // 1. Try to get a handle to the thread
        let handle = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, thread_id);

        if let Ok(h) = handle {
            let mut exit_code: u32 = 0;
            let success = GetExitCodeThread(h, &mut exit_code);
            let _ = CloseHandle(h); // Always close the handle!

            if success.is_ok() {
                return exit_code == STILL_ACTIVE.0 as u32;
            }
        }
    }

    false // If we can't open it or it's not active, assume it's dead
}

mod loader;
pub use loader::*;

/// WinAPI: MessageBoxA(...)
/// Display a message box with text and caption
pub fn message_box_a(
    hwnd: Option<HWND>,
    text: &str,
    caption: &str,
    mb_type: Option<MESSAGEBOX_STYLE>,
) -> WinapiResult<MESSAGEBOX_RESULT> {
    // Very easy string conversion using our custom string type.
    // Closures allows us to ensure that lifetimes of strings are
    // okay.

    let text_str = WinString::new(text)?;
    let caption_str = WinString::new(caption)?;
    let style = mb_type.unwrap_or(MB_OK);
    let window = hwnd.unwrap_or(HWND(std::ptr::null_mut()));

    text_str.try_with_pcstr(|text_ptr| {
        caption_str.try_with_pcstr(|caption_ptr| {
            Ok(unsafe { MessageBoxA(Some(window), text_ptr, caption_ptr, style) })
        })
    })
}

/// Allocate a new console window for the process.
///
/// This is useful when your DLL is loaded into a process that doesn't have a console
/// (like a GUI game). After calling this, stdout/stderr will be redirected to the new console.
///
/// # Safety
/// - Can only be called once per process
/// - If the process already has a console, this will fail (returns Ok anyway)
pub fn alloc_console() -> WinapiResult<()> {
    unsafe {
        AllocConsole()?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
        time::{SystemTime, UNIX_EPOCH},
    };

    use super::*;

    #[test]
    fn tls_preflight_reads_the_actual_slot_without_changing_last_error() {
        use windows::Win32::System::Threading::{
            TLS_OUT_OF_INDEXES, TlsAlloc, TlsFree, TlsSetValue,
        };
        struct Slot(u32);
        impl Drop for Slot {
            fn drop(&mut self) {
                let _ = unsafe { TlsFree(self.0) };
            }
        }
        let index = unsafe { TlsAlloc() };
        assert_ne!(index, TLS_OUT_OF_INDEXES);
        let slot = Slot(index);
        set_last_error(5);
        assert!(tls_get_value(slot.0).is_null());
        assert_eq!(get_last_error_code(), 5);
        let mut payload = 42u32;
        let pointer = (&mut payload as *mut u32).cast::<c_void>();
        unsafe { TlsSetValue(slot.0, Some(pointer.cast_const())) }.expect("store real TLS payload");
        set_last_error(5);
        assert_eq!(tls_get_value(slot.0), pointer);
        assert_eq!(get_last_error_code(), 5);
        unsafe { TlsSetValue(slot.0, None) }.expect("clear real TLS payload");
    }

    #[test]
    fn critical_section_ownership_and_suspension_follow_the_real_lock() {
        use windows::Win32::System::Threading::{DeleteCriticalSection, TryEnterCriticalSection};

        struct Section(Box<CRITICAL_SECTION>);
        impl Drop for Section {
            fn drop(&mut self) {
                unsafe { DeleteCriticalSection(&mut *self.0) };
            }
        }
        let mut storage = Section(Box::new(unsafe { std::mem::zeroed() }));
        unsafe { initialize_critical_section(&mut *storage.0) }.expect("initialize section");
        let raw = (&mut *storage.0 as *mut CRITICAL_SECTION).cast::<c_void>();
        let section = unsafe { BorrowedCriticalSection::from_raw(raw) }.expect("live section");
        let address = raw as usize;
        let other_thread_can_enter = move || {
            std::thread::spawn(move || {
                let section = address as *mut CRITICAL_SECTION;
                let entered = unsafe { TryEnterCriticalSection(section) }.as_bool();
                if entered {
                    unsafe { LeaveCriticalSection(section) };
                }
                entered
            })
            .join()
            .expect("probe thread")
        };

        assert_eq!(section.current_thread_depth(), 0);
        assert_eq!(section.owned_recursion(), None);
        let outer = section.enter();
        assert_eq!(section.owned_recursion(), Some(1));
        assert_eq!(section.current_thread_depth(), 1);
        assert!(!other_thread_can_enter());

        let held_elsewhere = std::thread::spawn(move || {
            let section = unsafe { BorrowedCriticalSection::from_raw(address as *mut c_void) }
                .expect("live section");
            section.current_thread_depth()
        })
        .join()
        .expect("observer thread");
        assert_eq!(held_elsewhere, 0);

        let inner = section.enter();
        assert_eq!(section.owned_recursion(), Some(2));
        assert_eq!(section.current_thread_depth(), 2);
        drop(inner);
        assert_eq!(section.current_thread_depth(), 1);

        let suspended = unsafe { section.suspend_ownership() };
        assert_eq!(section.current_thread_depth(), 0);
        assert!(other_thread_can_enter());
        drop(suspended);
        assert_eq!(section.current_thread_depth(), 1);
        assert!(!other_thread_can_enter());
        drop(outer);
        assert_eq!(section.current_thread_depth(), 0);
        assert!(other_thread_can_enter());
    }

    struct TestDirectory(PathBuf);

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ansi_path(path: &Path) -> CString {
        CString::new(path.to_string_lossy().as_bytes()).expect("test path must not contain NUL")
    }

    #[test]
    fn memory_type_classification_preserves_unknown_values() {
        let mut info = MemoryBasicInformation {
            base_address: std::ptr::null_mut(),
            allocation_base: std::ptr::null_mut(),
            allocation_protect: 0,
            region_size: 0x1000,
            state: MEM_COMMIT.0,
            protect: PAGE_READWRITE,
            r#type: MEM_PRIVATE.0,
        };
        assert_eq!(info.memory_type(), MemoryType::Private);
        info.r#type = MEM_MAPPED.0;
        assert_eq!(info.memory_type(), MemoryType::Mapped);
        info.r#type = MEM_IMAGE.0;
        assert_eq!(info.memory_type(), MemoryType::Image);
        info.r#type = 0x1234_5678;
        assert_eq!(info.memory_type(), MemoryType::Unknown(0x1234_5678));
    }

    #[test]
    fn topology_parser_walks_variable_records_and_cache_masks() {
        fn relationship_record(relationship: i32, payload_size: usize) -> Vec<u8> {
            let size = 8 + payload_size;
            let mut record = vec![0u8; size];
            record[0..4].copy_from_slice(&relationship.to_le_bytes());
            record[4..8].copy_from_slice(&(size as u32).to_le_bytes());
            record
        }

        let mut bytes = Vec::new();
        for efficiency_class in [2u8, 7u8] {
            let mut core =
                relationship_record(RelationProcessorCore.0, size_of::<PROCESSOR_RELATIONSHIP>());
            core[8 + std::mem::offset_of!(PROCESSOR_RELATIONSHIP, EfficiencyClass)] =
                efficiency_class;
            let group_count = 8 + std::mem::offset_of!(PROCESSOR_RELATIONSHIP, GroupCount);
            core[group_count..group_count + 2].copy_from_slice(&1u16.to_le_bytes());
            bytes.extend_from_slice(&core);
        }
        let mut package = relationship_record(
            RelationProcessorPackage.0,
            size_of::<PROCESSOR_RELATIONSHIP>(),
        );
        let package_group_count = 8 + std::mem::offset_of!(PROCESSOR_RELATIONSHIP, GroupCount);
        package[package_group_count..package_group_count + 2].copy_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&package);

        let mut numa = relationship_record(RelationNumaNode.0, size_of::<NUMA_NODE_RELATIONSHIP>());
        numa[8..12].copy_from_slice(&3u32.to_le_bytes());
        bytes.extend_from_slice(&numa);

        let mut cache = relationship_record(RelationCache.0, size_of::<CACHE_RELATIONSHIP>());
        cache[8] = 3;
        cache[9] = 16;
        cache[10..12].copy_from_slice(&64u16.to_le_bytes());
        cache[12..16].copy_from_slice(&(8u32 * 1024 * 1024).to_le_bytes());
        cache[16..20].copy_from_slice(&CacheUnified.0.to_le_bytes());
        let group_count = 8 + std::mem::offset_of!(CACHE_RELATIONSHIP, GroupCount);
        cache[group_count..group_count + 2].copy_from_slice(&1u16.to_le_bytes());
        let group_mask = 8 + std::mem::offset_of!(CACHE_RELATIONSHIP, Anonymous);
        cache[group_mask..group_mask + size_of::<usize>()]
            .copy_from_slice(&0b1111usize.to_le_bytes());
        bytes.extend_from_slice(&cache);

        let topology = system::parse_processor_topology(&bytes).unwrap();
        assert_eq!(topology.physical_core_count, 2);
        assert_eq!(topology.package_count, 1);
        assert_eq!(topology.numa_node_count, 1);
        assert_eq!(
            topology.efficiency_classes,
            vec![
                ProcessorEfficiencyClass {
                    class: 2,
                    core_count: 1,
                },
                ProcessorEfficiencyClass {
                    class: 7,
                    core_count: 1,
                },
            ]
        );
        assert_eq!(topology.caches[0].shared_logical_processor_count, 4);
    }

    #[test]
    fn topology_parser_rejects_zero_sized_records() {
        let mut record = [0u8; 8];
        record[0..4].copy_from_slice(&RelationProcessorCore.0.to_le_bytes());
        assert!(matches!(
            system::parse_processor_topology(&record),
            Err(WinapiError::MalformedProcessorTopology(
                "invalid relationship size"
            ))
        ));
    }

    #[test]
    fn recovery_copy_flush_and_replacement_work_as_one_windows_sequence() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after the Unix epoch")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "libpsycho-save-promotion-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&directory).expect("create isolated save-promotion test directory");
        let _cleanup = TestDirectory(directory.clone());

        let final_path = directory.join("save.fos");
        let temp_path = directory.join("save.fos.tmp");
        let recovery_path = directory.join("save.fos.txn");
        fs::write(&final_path, b"old-good-save").expect("write old final fixture");
        fs::write(&temp_path, b"new-save").expect("write temporary fixture");

        let final_path_ansi = ansi_path(&final_path);
        let temp_path_ansi = ansi_path(&temp_path);
        let recovery_path_ansi = ansi_path(&recovery_path);
        copy_file_new(&final_path_ansi, &recovery_path_ansi).expect("copy final to recovery path");
        open_existing_file_for_flush(&recovery_path_ansi)
            .expect("open recovery copy")
            .flush()
            .expect("flush recovery copy");
        move_file_replace_write_through(&temp_path_ansi, &final_path_ansi)
            .expect("replace final with temporary file");

        assert_eq!(fs::read(&final_path).unwrap(), b"new-save");
        assert_eq!(fs::read(&recovery_path).unwrap(), b"old-good-save");
        assert!(!temp_path.exists());
    }

    #[test]
    fn vacant_destination_rename_sequence_matches_engine_fallback() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after the Unix epoch")
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "libpsycho-save-fallback-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&directory).expect("create isolated save-fallback test directory");
        let _cleanup = TestDirectory(directory.clone());

        let final_path = directory.join("save.fos");
        let temp_path = directory.join("save.fos.tmp");
        let recovery_path = directory.join("save.fos.txn");
        fs::write(&final_path, b"old-good-save").expect("write old final fixture");
        fs::write(&temp_path, b"new-save").expect("write temporary fixture");

        let final_path_ansi = ansi_path(&final_path);
        let temp_path_ansi = ansi_path(&temp_path);
        let recovery_path_ansi = ansi_path(&recovery_path);
        move_file_write_through(&final_path_ansi, &recovery_path_ansi)
            .expect("move old final to vacant recovery path");
        move_file_write_through(&temp_path_ansi, &final_path_ansi)
            .expect("move temporary file to vacant final path");

        assert_eq!(fs::read(&final_path).unwrap(), b"new-save");
        assert_eq!(fs::read(&recovery_path).unwrap(), b"old-good-save");
        assert!(!temp_path.exists());
    }
}

/// Configure the console to display colours.
///
/// This is only needed on Windows when using the 'colors' feature.
/// It doesn't currently handle combining the 'colors' and 'stderr' features.
pub fn set_up_windows_color_terminal() -> WinapiResult<()> {
    use std::io::{IsTerminal, stdout};

    if stdout().is_terminal() {
        unsafe {
            let stdout = GetStdHandle(STD_OUTPUT_HANDLE)?;

            if stdout == INVALID_HANDLE_VALUE {
                return Ok(());
            }

            let mut mode: CONSOLE_MODE = windows::Win32::System::Console::CONSOLE_MODE(0);

            GetConsoleMode(stdout, &mut mode)?;

            SetConsoleMode(stdout, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING)?;
        }
    }

    Ok(())
}

/// Safe write value to address
///
/// Uses unaligned write to support any address alignment.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn safe_write<T: Copy>(ptr: *mut c_void, data: T) -> WinapiResult<()> {
    if ptr.is_null() {
        return Err(WinapiError::InputNullPtr());
    }

    unsafe {
        with_virtual_protect(
            ptr,
            PAGE_EXECUTE_READWRITE,
            std::mem::size_of::<T>(),
            || {
                std::ptr::write_unaligned(ptr as *mut T, data);
            },
        )
    }?;

    Ok(())
}

/// Write a 32-bit value to an address
///
/// Uses unaligned write to support addresses that aren't 4-byte aligned.
/// This is necessary when patching call instructions where the offset field
/// may not be properly aligned (e.g., at address + 1).
pub fn safe_write_32(ptr: *mut c_void, data: u32) -> WinapiResult<()> {
    safe_write(ptr, data)
}

/// Atomically replace an aligned pointer while preserving page protection.
///
/// A protection-restoration failure is reported as an error. If the pointer was
/// already exchanged, the function attempts to restore `expected` before
/// returning that error and never overwrites a value installed concurrently.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn compare_exchange_pointer(
    ptr: *mut *mut c_void,
    expected: *mut c_void,
    replacement: *mut c_void,
) -> WinapiResult<PointerExchange> {
    if ptr.is_null() {
        return Err(WinapiError::InputNullPtr());
    }
    if !(ptr as usize).is_multiple_of(std::mem::align_of::<AtomicPtr<c_void>>()) {
        return Err(WinapiError::MisalignedPointer(ptr as usize));
    }

    let address = ptr.cast();
    let size = std::mem::size_of::<*mut c_void>();
    let old_protection = virtual_protect(address, PAGE_READWRITE, size)?;
    let outcome = unsafe {
        let atomic = &*(ptr as *const AtomicPtr<c_void>);
        match atomic.compare_exchange(expected, replacement, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => PointerExchange::Exchanged,
            Err(observed) => PointerExchange::Mismatch(observed),
        }
    };
    if let Err(error) = virtual_protect(address, old_protection, size) {
        if outcome == PointerExchange::Exchanged {
            let atomic = unsafe { &*(ptr as *const AtomicPtr<c_void>) };
            let _ =
                atomic.compare_exchange(replacement, expected, Ordering::AcqRel, Ordering::Acquire);
            let _ = virtual_protect(address, old_protection, size);
        }
        return Err(error);
    }
    Ok(outcome)
}

/// Atomically read an aligned pointer.
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn load_pointer(ptr: *mut *mut c_void) -> WinapiResult<*mut c_void> {
    if ptr.is_null() {
        return Err(WinapiError::InputNullPtr());
    }
    if !(ptr as usize).is_multiple_of(std::mem::align_of::<AtomicPtr<c_void>>()) {
        return Err(WinapiError::MisalignedPointer(ptr as usize));
    }
    let atomic = unsafe { &*(ptr as *const AtomicPtr<c_void>) };
    Ok(atomic.load(Ordering::Acquire))
}

/// Write a 16-bit value to an address
///
/// Uses unaligned write to support addresses that aren't 2-byte aligned.
/// This is important when writing to arbitrary memory locations that may not
/// be properly aligned for u16 access.
pub fn safe_write_16(ptr: *mut c_void, data: u16) -> WinapiResult<()> {
    safe_write(ptr, data)
}

/// Write an 8-bit value to an address
///
/// Note: u8 writes don't have alignment requirements, but we use the safe_write
/// wrapper for consistency and to handle memory protection.
pub fn safe_write_8(ptr: *mut c_void, data: u8) -> WinapiResult<()> {
    safe_write(ptr, data)
}

/// Patch memory region with NOP instructions (0x90)
///
/// Fills a memory region with NOP opcodes, commonly used to disable code.
/// Uses unaligned writes for safety, though single-byte writes don't strictly
/// require alignment.
///
/// # Arguments
/// * `ptr` - Start address of the memory region to patch
/// * `size` - Number of bytes to fill with NOPs
///
/// # Safety
/// Caller must use correct memory range with valid pointer and size
pub unsafe fn patch_memory_nop(ptr: *mut c_void, size: usize) -> WinapiResult<()> {
    unsafe {
        with_virtual_protect(ptr, PAGE_EXECUTE_READWRITE, size, || {
            for i in 0..size {
                let target_ptr = (ptr as *mut u8).wrapping_add(i);
                // 0x90 is opcode for NOP instruction
                std::ptr::write_unaligned(target_ptr, 0x90);
            }
        })
    }?;

    flush_instructions_cache(ptr, size)?;

    Ok(())
}

/// Patches a relative CALL instruction to redirect to a new target address.
///
/// This function replaces the 4-byte offset in a CALL instruction (opcode 0xE8)
/// with a new offset that points to the specified function.
///
/// # Safety
/// Caller must be carefull with this function. Pointers must be valid and accesible.
///
/// # Memory Alignment
///
/// Uses `safe_write_32` which handles unaligned writes via `std::ptr::write_unaligned`.
/// This is critical because the offset field at `jump_src + 1` is often unaligned.
///
/// In Rust, direct pointer dereference requires proper alignment:
/// - `u32` must be at addresses divisible by 4 (ending in 0, 4, 8, C)
///
/// Example: When patching a CALL at 0x004742AC, the offset is at 0x004742AD (unaligned).
/// Direct write `*(ptr as *mut u32) = value` would cause undefined behavior and crash.
/// Solution: `std::ptr::write_unaligned(ptr as *mut u32, value)` works on any address.
///
/// # Arguments
/// * `jump_src` - Pointer to the CALL instruction to patch
/// * `func` - Pointer to the new function to call
///
/// # Platform Support
/// - **x86**: Full address space accessible via relative calls
/// - **x86_64**: Target must be within +/-2GB of source (i32 range limitation)
///
/// # Errors
/// Returns `WinapiError::CallTargetOutOfRange` if target is out of range on x86_64.
pub unsafe fn replace_call(jump_src: *mut c_void, func: *mut c_void) -> WinapiResult<()> {
    let jump_src_addr = jump_src as usize;
    let jump_tgt_addr = func as usize;

    // Calculate the address right after the CALL instruction (source + 5 bytes)
    let next_instruction = jump_src_addr.wrapping_add(5);

    // Calculate the signed distance from the end of the CALL to the target
    let distance = jump_tgt_addr.wrapping_sub(next_instruction) as isize;

    // On x86_64, verify the target is within +/-2GB range (i32::MIN to i32::MAX)
    // On x86, isize == i32 so this check always passes
    #[cfg(target_arch = "x86_64")]
    {
        if distance < i32::MIN as isize || distance > i32::MAX as isize {
            return Err(WinapiError::CallTargetOutOfRange {
                source_addr: jump_src_addr,
                target_addr: jump_tgt_addr,
                distance,
            });
        }
    }

    // Cast to u32 - safe because:
    // - On x86: isize is i32, always fits
    // - On x86_64: validated above
    let offset = distance as u32;

    // Write the new offset at jump_src + 1 (skip the 0xE8 CALL opcode byte)
    safe_write_32(unsafe { jump_src.add(1) }, offset)?;

    Ok(())
}

/// Patch memory with a RET instruction (0xC3)
///
/// Replaces code at the given address with a single RET (return) instruction,
/// effectively making the function return immediately.
///
/// # Arguments
/// * `ptr` - Address to patch with RET instruction
///
/// # Safety
/// Caller must ensure the pointer is valid and points to executable code.
pub unsafe fn patch_ret(ptr: *mut c_void) -> WinapiResult<()> {
    safe_write_8(ptr, 0xC3)?;
    flush_instructions_cache(ptr, 1)?;
    Ok(())
}

/// Patch memory with an unconditional JMP instruction (0xE9)
///
/// Completely replaces code at the source address with a 5-byte relative JMP
/// instruction that redirects execution to the target function. This is different
/// from inline hooking - it fully overwrites the original function without
/// preserving any original instructions.
///
/// The JMP instruction format is:
/// - Byte 0: 0xE9 (JMP opcode)
/// - Bytes 1-4: signed 32-bit relative offset
///
/// The offset is calculated as: `target - (source + 5)`
///
/// # Arguments
/// * `ptr` - Address to patch with JMP instruction (source)
/// * `target` - Address to jump to (destination function)
///
/// # Platform Support
/// - **x86**: Full address space accessible via relative jumps
/// - **x86_64**: Target must be within +/-2GB of source (i32 range limitation)
///
/// # Safety
/// Caller must ensure:
/// - Both pointers are valid and point to executable code
/// - The source location has at least 5 bytes available to overwrite
/// - Target is within valid jump range on x86_64
///
/// # Source
/// Based on C++ Heap-Replacer implementation:
/// <https://github.com/iranrmrf/Heap-Replacer/blob/master/heap_replacer/main/util.h#L112-L118>
pub unsafe fn patch_jmp(ptr: *mut c_void, target: *mut c_void) -> WinapiResult<()> {
    let jump_src_addr = ptr as usize;
    let jump_tgt_addr = target as usize;

    // Calculate the address right after the JMP instruction (source + 5 bytes)
    let next_instruction = jump_src_addr.wrapping_add(5);

    // Calculate the signed distance from the end of the JMP to the target
    let distance = jump_tgt_addr.wrapping_sub(next_instruction) as isize;

    // On x86_64, verify the target is within +/-2GB range (i32::MIN to i32::MAX)
    // On x86, isize == i32 so this check always passes
    #[cfg(target_arch = "x86_64")]
    {
        if distance < i32::MIN as isize || distance > i32::MAX as isize {
            return Err(WinapiError::CallTargetOutOfRange {
                source_addr: jump_src_addr,
                target_addr: jump_tgt_addr,
                distance,
            });
        }
    }

    // Create JMP instruction bytes
    let mut bytes = [0u8; 5];
    bytes[0] = 0xE9; // JMP opcode

    // Write the 32-bit relative offset in little-endian format
    let offset = distance as i32;
    bytes[1..5].copy_from_slice(&offset.to_le_bytes());

    // Apply the patch using our existing patch_bytes wrapper
    unsafe { patch_bytes(ptr, &bytes) }?;

    Ok(())
}

/// Patch a CALL instruction (5 bytes) with NOPs
///
/// Replaces a 5-byte CALL instruction with NOP instructions (0x90),
/// effectively disabling the function call.
///
/// # Arguments
/// * `ptr` - Address of the CALL instruction to patch
///
/// # Safety
/// Caller must ensure the pointer is valid and points to a CALL instruction.
pub unsafe fn patch_nop_call(ptr: *mut c_void) -> WinapiResult<()> {
    unsafe { patch_memory_nop(ptr, 5) }
}

/// Patch arbitrary bytes at a memory address
///
/// Writes arbitrary byte sequence to the specified address with proper
/// memory protection handling and instruction cache flushing.
///
/// # Arguments
/// * `ptr` - Address to patch
/// * `bytes` - Slice of bytes to write
///
/// # Safety
/// Caller must ensure the pointer and size are valid and the bytes represent
/// valid code/data for that location.
pub unsafe fn patch_bytes(ptr: *mut c_void, bytes: &[u8]) -> WinapiResult<()> {
    if bytes.is_empty() {
        return Err(WinapiError::ZeroSize());
    }

    unsafe {
        with_virtual_protect(ptr, PAGE_EXECUTE_READWRITE, bytes.len(), || {
            let dest = ptr as *mut u8;
            for (i, &byte) in bytes.iter().enumerate() {
                std::ptr::write_unaligned(dest.add(i), byte);
            }
        })
    }?;

    flush_instructions_cache(ptr, bytes.len())?;
    Ok(())
}

/// Check if the current process has the Large Address Aware (LAA) flag set
///
/// This reads the PE header from the current process's executable to determine
/// if the IMAGE_FILE_LARGE_ADDRESS_AWARE flag (0x0020) is set in the characteristics field.
///
/// On 32-bit Windows:
/// - Without LAA: Process limited to ~2GB address space
/// - With LAA: Process can use ~3GB address space
///
/// On 64-bit Windows:
/// - Without LAA: Process limited to ~2GB address space
/// - With LAA: Process can use full 4GB address space
///
/// # Returns
/// - `Ok(true)` if LAA flag is set
/// - `Ok(false)` if LAA flag is not set
/// - `Err` if unable to read PE header
pub fn is_large_address_aware() -> WinapiResult<bool> {
    // Get handle to the current process executable
    let module_handle = get_module_handle_a(None)?;
    let base_address = module_handle.as_ptr() as *const u8;

    // Read DOS header
    unsafe {
        // Check DOS signature "MZ" (0x5A4D)
        let dos_signature = std::ptr::read_unaligned(base_address as *const u16);
        if dos_signature != 0x5A4D {
            return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
        }

        // Read e_lfanew offset (at offset 0x3C in DOS header)
        let e_lfanew_offset = std::ptr::read_unaligned(base_address.add(0x3C) as *const u32);

        // Get PE header address
        let pe_header = base_address.add(e_lfanew_offset as usize);

        // Check PE signature "PE\0\0" (0x00004550)
        let pe_signature = std::ptr::read_unaligned(pe_header as *const u32);
        if pe_signature != 0x00004550 {
            return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
        }

        // Read Characteristics field from COFF File Header
        // PE signature is 4 bytes, then COFF header starts
        // Characteristics is at offset 18 (0x12) in COFF header
        let characteristics_offset = pe_header.add(4 + 0x12);
        let characteristics = std::ptr::read_unaligned(characteristics_offset as *const u16);

        // IMAGE_FILE_LARGE_ADDRESS_AWARE = 0x0020
        const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;
        let is_laa = (characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE) != 0;

        Ok(is_laa)
    }
}

// ---------------------------------------------------------------------------
// Heap validation primitives
// ---------------------------------------------------------------------------

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetProcessHeaps(number_of_heaps: u32, process_heaps: *mut isize) -> u32;
    fn HeapValidate(heap: isize, flags: u32, mem: *const c_void) -> i32;
    fn HeapFree(heap: isize, flags: u32, mem: *mut c_void) -> i32;
    fn HeapSize(heap: isize, flags: u32, mem: *const c_void) -> usize;
    fn HeapReAlloc(heap: isize, flags: u32, mem: *mut c_void, bytes: usize) -> *mut c_void;
}

/// Maximum number of heap handles returned by `get_process_heaps`.
const MAX_PROCESS_HEAPS: usize = 64;

/// Enumerate all heap handles in the current process.
pub fn get_process_heaps() -> Vec<isize> {
    let mut handles = [0isize; MAX_PROCESS_HEAPS];
    let count = unsafe { GetProcessHeaps(MAX_PROCESS_HEAPS as u32, handles.as_mut_ptr()) } as usize;

    handles[..count.min(MAX_PROCESS_HEAPS)].to_vec()
}

/// Check if a pointer belongs to the given Windows heap.
///
/// Returns `true` if the heap recognizes the pointer as a valid allocation.
/// This is a relatively expensive call - use sparingly (fallback path only).
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn heap_validate(heap: isize, ptr: *const c_void) -> bool {
    unsafe { HeapValidate(heap, 0, ptr) != 0 }
}

/// Find which process heap owns the given pointer.
///
/// Iterates all process heaps and calls `HeapValidate` on each.
/// Returns the heap handle, or `None` if no heap claims the pointer.
pub fn find_owning_heap(heaps: &[isize], ptr: *const c_void) -> Option<isize> {
    heaps
        .iter()
        .find(|&&heap| heap_validate(heap, ptr))
        .copied()
}

/// Free a pointer through a specific Windows heap handle.
///
/// # Safety
/// The pointer must belong to the specified heap.
pub unsafe fn heap_free(heap: isize, ptr: *mut c_void) -> bool {
    unsafe { HeapFree(heap, 0, ptr) != 0 }
}

/// Query the allocated size of a pointer through a specific Windows heap.
///
/// Returns `usize::MAX` on error (same as `HeapSize` returning `(SIZE_T)-1`).
///
/// # Safety
/// The pointer must belong to the specified heap.
pub unsafe fn heap_size(heap: isize, ptr: *const c_void) -> usize {
    unsafe { HeapSize(heap, 0, ptr) }
}

/// Reallocate a pointer through a specific Windows heap.
///
/// Returns null on failure.
///
/// # Safety
/// The pointer must belong to the specified heap.
pub unsafe fn heap_realloc(heap: isize, ptr: *mut c_void, size: usize) -> *mut c_void {
    unsafe { HeapReAlloc(heap, 0, ptr, size) }
}

// ---------------------------------------------------------------------------
// Synchronization primitives
// ---------------------------------------------------------------------------

/// Wait result from `wait_for_single_object`.
pub enum WaitResult {
    /// The object was signaled (WAIT_OBJECT_0).
    Signaled,
    /// The timeout expired (WAIT_TIMEOUT).
    Timeout,
    /// Wait was abandoned.
    Abandoned,
    /// Wait failed with error code.
    Failed(u32),
}

/// Waits for a kernel object (semaphore, event, etc.) to be signaled.
/// `timeout_ms` = 0 for non-blocking probe, u32::MAX for infinite wait.
pub fn wait_for_single_object(handle: BorrowedHandle, timeout_ms: u32) -> WaitResult {
    let result = unsafe { WinWaitForSingleObject(handle.as_raw(), timeout_ms) };
    match result.0 {
        0 => WaitResult::Signaled,     // WAIT_OBJECT_0
        0x80 => WaitResult::Abandoned, // WAIT_ABANDONED
        0x102 => WaitResult::Timeout,  // WAIT_TIMEOUT
        _ => WaitResult::Failed(unsafe { GetLastError().0 }),
    }
}

/// Create an unnamed semaphore. The caller owns the returned handle.
/// Resolve this offline fixture dependency without adding a loader import.
pub fn create_semaphore(initial: i32, maximum: i32) -> WinapiResult<Handle> {
    type Create = unsafe extern "system" fn(*const c_void, i32, i32, *const u8) -> *mut c_void;
    let address = get_proc_address_in_dll("kernel32.dll", "CreateSemaphoreA")?;
    // Kernel32 remains loaded. Null security attributes and name are valid.
    let create: Create = unsafe { std::mem::transmute(address) };
    unsafe { Handle::new(create(std::ptr::null(), initial, maximum, std::ptr::null())) }
}

/// Release a semaphore, incrementing its count by `release_count`.
pub fn release_semaphore(handle: BorrowedHandle, release_count: i32) -> WinapiResult<()> {
    unsafe { WinReleaseSemaphore(handle.as_raw(), release_count, None)? };
    Ok(())
}

/// Yield the current thread's time slice.
/// `millis` = 0 yields without sleeping.
pub fn sleep(millis: u32) {
    unsafe { WinSleep(millis) };
}

/// Returns the number of milliseconds since system start.
pub fn get_tick_count() -> u32 {
    unsafe { WinGetTickCount() }
}

/// Returns milliseconds since the current process was created.
pub fn process_elapsed_ms() -> WinapiResult<u64> {
    let process = unsafe { GetCurrentProcess() };
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();

    unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user)? };

    let now = unsafe { GetSystemTimeAsFileTime() };
    let creation = filetime_to_u64(creation);
    let now = filetime_to_u64(now);

    Ok(now.saturating_sub(creation) / 10_000)
}

/// Returns a high-resolution performance counter tick.
pub fn query_performance_counter() -> WinapiResult<i64> {
    let mut value = 0i64;
    unsafe { QueryPerformanceCounter(&mut value)? };
    Ok(value)
}

/// Returns the high-resolution performance counter frequency.
pub fn query_performance_frequency() -> WinapiResult<i64> {
    let mut value = 0i64;
    unsafe { QueryPerformanceFrequency(&mut value)? };
    Ok(value)
}

fn filetime_to_u64(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}
