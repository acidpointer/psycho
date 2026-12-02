//! Loaded modules, DLL lookup and loading, and Win32 string conversions.

use super::*;

/// Wrapper for WinAPI HMODULE type.
///
/// # Safety
/// HMODULE pointer stored in AtomicPtr and read-only.
#[derive(Debug, Clone, Copy)]
pub struct HModule {
    ptr: NonNull<c_void>,
}

// Safety: Inner poiter stored in AtomicPtr
unsafe impl Send for HModule {}

// Safety: Inner poiter stored in AtomicPtr
unsafe impl Sync for HModule {}

impl HModule {
    /// Constructs new `HModule`
    ///
    /// # Safety
    /// - If `ptr` is NULL, error will be returned
    pub unsafe fn new(ptr: *mut c_void) -> WinapiResult<Self> {
        if ptr.is_null() {
            return Err(WinapiError::InputNullPtr());
        }

        Ok(Self {
            ptr: unsafe { NonNull::new_unchecked(ptr) },
        })
    }

    /// Returns raw pointer for HMODULE
    pub fn as_ptr(&self) -> *mut c_void {
        self.ptr.as_ptr()
    }
}

impl From<HModule> for HMODULE {
    fn from(value: HModule) -> Self {
        Self(value.as_ptr())
    }
}

impl TryFrom<HMODULE> for HModule {
    type Error = WinapiError;

    fn try_from(value: HMODULE) -> Result<Self, Self::Error> {
        unsafe { HModule::new(value.0) }
    }
}

/// WinAPI: DisableThreadLibraryCalls(...)
pub fn disable_thread_library_calls(module: HModule) -> WinapiResult<()> {
    unsafe { DisableThreadLibraryCalls(module.into())? };

    Ok(())
}

/// Wrapper for WinAPI MODULEINFO type
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ModuleInfo {
    pub base_of_dll: *mut c_void,
    pub size_of_image: u32,
    pub entry_point: *mut c_void,
}

impl From<MODULEINFO> for ModuleInfo {
    fn from(value: MODULEINFO) -> Self {
        Self {
            base_of_dll: value.lpBaseOfDll,
            size_of_image: value.SizeOfImage,
            entry_point: value.EntryPoint,
        }
    }
}

impl From<ModuleInfo> for MODULEINFO {
    fn from(value: ModuleInfo) -> Self {
        Self {
            lpBaseOfDll: value.base_of_dll,
            SizeOfImage: value.size_of_image,
            EntryPoint: value.entry_point,
        }
    }
}

impl Default for ModuleInfo {
    fn default() -> Self {
        MODULEINFO::default().into()
    }
}

/// WinAPI: GetModuleInformation(...)
/// # Safety:
/// Returns error if base is NULL or handle of current process is NULL
pub fn get_module_information(module_handle: HModule) -> WinapiResult<ModuleInfo> {
    let process_handle = get_current_process()?;

    let mut module_info: MODULEINFO = MODULEINFO::default();

    unsafe {
        GetModuleInformation(
            process_handle.into(),
            module_handle.into(),
            &mut module_info,
            std::mem::size_of::<MODULEINFO>() as u32,
        )?;
    }

    Ok(module_info.into())
}

/// WinAPI: EnumProcessModules(...)
/// Enumerate all modules loaded in the current process
/// # Safety:
/// Returns error if process handle is invalid
pub fn enum_process_modules(handle_ptr: Option<*mut c_void>) -> WinapiResult<Vec<HModule>> {
    let raw_handle = match handle_ptr {
        Some(ptr) => HANDLE(ptr),
        None => {
            let process_handle = get_current_process()?;
            HANDLE(process_handle.as_ptr())
        }
    };

    // First call to get the required buffer size
    let mut cb_needed: u32 = 0;

    unsafe {
        EnumProcessModules(raw_handle, std::ptr::null_mut(), 0, &mut cb_needed)?;
    }

    // Allocate buffer for module handles
    let module_count = (cb_needed as usize) / std::mem::size_of::<HMODULE>();
    let mut modules: Vec<HMODULE> = vec![HMODULE(std::ptr::null_mut()); module_count];

    // Second call to get the actual modules
    let mut cb_needed_actual: u32 = 0;

    unsafe {
        EnumProcessModules(
            raw_handle,
            modules.as_mut_ptr(),
            cb_needed,
            &mut cb_needed_actual,
        )?;
    }

    // Convert HMODULE to HModule, filtering out null handles
    let result: Vec<HModule> = modules
        .into_iter()
        .filter(|h| !h.0.is_null())
        .filter_map(|h| h.try_into().ok())
        .collect();

    Ok(result)
}

/// WinAPI: GetModuleBaseNameA(...)
/// Get the base name of a module
/// # Safety:
/// Returns error if module handle is invalid
pub fn get_module_base_name(module_handle: HModule) -> WinapiResult<String> {
    let process_handle = get_current_process()?;
    let process_handle_raw: HANDLE = HANDLE(process_handle.as_ptr());
    let module_handle_raw: HMODULE = HMODULE(module_handle.as_ptr());

    const MAX_PATH: usize = 260;
    let mut buffer = [0u8; MAX_PATH];

    let length =
        unsafe { GetModuleBaseNameA(process_handle_raw, Some(module_handle_raw), &mut buffer) };

    if length == 0 {
        return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
    }

    // Convert to String, stopping at first null byte
    let name = std::str::from_utf8(&buffer[..length as usize])
        .map_err(|_| WinapiError::WindowsCore(windows::core::Error::from_win32()))?
        .to_string();

    Ok(name)
}

/// Universal string conversion
///
/// WinString stores 3 types of string under the hood:
/// - origin string   - default String from Rust std
/// - ANSI string     - CString from Rust std, used in PCSTR conversion
/// - wide bytes vec  - re-encoded bytes from original string to UTF-16 for PCWSTR conversion
///
/// When you call WinString to give any WinAPI string type, it will just get pointer from
/// some of the stored string forms and put this pointer to desired WinAPI string type.
///
/// But the real use case for it - lifetime safety. Let me explain.
///
/// Imagine, you need to call some windows function which require string as argument. And from
/// this point, pain begins. What you need is go through this steps:
/// 1. Create intermediate string representation with CString/CStr/`Vec<u16>` or whatever
/// 2. Get pointer to just created intermediate string representation
/// 3. Pass pointer to PCSTR or PCWSTR to finally create WinAPI string
/// 4. Pass string to WinAPI function
///
/// You feel it? Pain! And you even not wrote this code yet! But real pain is only starts.
/// As you know, Rust comes with borrow checker which ensures that all type lives within
/// it's scopes. So, Rust will just delete everything which comes outside of initial scope.
///
/// In case of strings, we actually pass raw pointers to WinAPI functions, so it's very important
/// to ensure that original string lives long enougth. Otherwise, we get null pointer and undefined
/// behavior.
///
/// WinString fix all this problems with callback based approach. First, you instantiate WinString,
/// and for each action which require WinAPI string type, you write callbacks.
///
/// I know, it's boring and not very cool, but it really protects from shit, trust me.
/// Better to write not so crazy beatifull code construction instead spend hours on debugging.
#[derive(Debug)]
pub struct WinString {
    origin: String,
    ansi_str: CString,
    wide_vec: Vec<u16>,
}

impl WinString {
    pub fn new(input: &str) -> WinapiResult<Self> {
        let origin = input.to_string();

        let wide_vec: Vec<u16> = OsStr::new(input)
            .encode_wide()
            // Explanation:
            // Our goal is to store wide null-terminated string
            // So what we do here is just create iterator with '0' and chain it to main iterator,
            // thus at the end of vector we will have '0': [1, 2, 3, 0]
            .chain(std::iter::once(0))
            .collect();

        let ansi_str = CString::new(input)?;

        Ok(Self {
            wide_vec,
            ansi_str,
            origin,
        })
    }

    /// Execute closure with PCSTR as input.
    /// Returns result R from closure
    pub fn with_pcstr<F, R>(&self, f: F) -> R
    where
        F: FnOnce(PCSTR) -> R,
    {
        f(self.as_pcstr())
    }

    pub fn with_ansi<F, R>(&self, f: F) -> R
    where
        F: FnOnce(*const i8) -> R,
    {
        f(self.as_ansi_ptr())
    }

    pub fn try_with_pcstr<F, T>(&self, f: F) -> WinapiResult<T>
    where
        F: FnOnce(PCSTR) -> WinapiResult<T>,
    {
        f(self.as_pcstr())
    }

    pub fn with_pcwstr<F, R>(&self, f: F) -> R
    where
        F: FnOnce(PCWSTR) -> R,
    {
        f(self.as_pcwstr())
    }

    pub fn try_with_pcwstr<F, T>(&self, f: F) -> WinapiResult<T>
    where
        F: FnOnce(PCWSTR) -> WinapiResult<T>,
    {
        f(self.as_pcwstr())
    }

    pub fn try_with_ansi<F, T>(&self, f: F) -> WinapiResult<T>
    where
        F: FnOnce(*const i8) -> WinapiResult<T>,
    {
        f(self.as_ansi_ptr())
    }

    pub fn as_string(&self) -> String {
        self.origin.clone()
    }

    fn as_pcwstr(&self) -> PCWSTR {
        PCWSTR::from_raw(self.wide_vec.as_ptr())
    }

    fn as_pcstr(&self) -> PCSTR {
        PCSTR::from_raw(self.ansi_str.as_ptr() as *const u8)
    }

    fn as_ansi_ptr(&self) -> *const i8 {
        self.ansi_str.as_ptr()
    }
}

impl TryFrom<String> for WinString {
    type Error = WinapiError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        WinString::new(value.as_str())
    }
}

impl TryFrom<&String> for WinString {
    type Error = WinapiError;

    fn try_from(value: &String) -> Result<Self, Self::Error> {
        WinString::new(value.as_str())
    }
}

impl TryFrom<&str> for WinString {
    type Error = WinapiError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        WinString::new(value)
    }
}

impl From<WinString> for String {
    fn from(value: WinString) -> Self {
        value.as_string()
    }
}

/// WinAPI: GetModuleHandleA(...)
pub fn get_module_handle_a(module_name: Option<&str>) -> WinapiResult<HModule> {
    let hmodule: HMODULE = match module_name {
        Some(name) => {
            let winstr = WinString::new(name)?;

            winstr.try_with_pcstr(|lpmodulename| Ok(unsafe { GetModuleHandleA(lpmodulename) }?))?
        }

        None => unsafe { GetModuleHandleA(None) }?,
    };

    hmodule.try_into()
}

/// WinAPI: GetProcAddress(...)
pub fn get_proc_address(module: HModule, function_name: &str) -> WinapiResult<*mut c_void> {
    let proc_name = WinString::new(function_name)?;

    let proc =
        proc_name.with_pcstr(|lpprocname| unsafe { GetProcAddress(module.into(), lpprocname) });

    match proc {
        Some(proc_value) => {
            // Safety: We do pointer copy here
            let ptr = proc_value as *mut c_void;

            if ptr.is_null() {
                return Err(WinapiError::ProcAddressIsNull(function_name.to_string()));
            }

            Ok(ptr)
        }

        None => Err(WinapiError::ProcAddressIsNull(function_name.to_string())),
    }
}

/// WinAPI: LoadLibraryA(...)
pub fn load_library_a(dll: &str) -> WinapiResult<HModule> {
    let dll_name = WinString::new(dll)?;

    let hmodule =
        dll_name.try_with_pcstr(|lplibfilename| Ok(unsafe { LoadLibraryA(lplibfilename) }?))?;

    hmodule.try_into()
}

/// WinAPI: LoadLibraryW(...)
pub fn load_library_w(dll: &str) -> WinapiResult<HModule> {
    let dll_name = WinString::new(dll)?;

    let hmodule =
        dll_name.try_with_pcwstr(|lplibfilename| Ok(unsafe { LoadLibraryW(lplibfilename) }?))?;

    hmodule.try_into()
}

/// WinAPI: GetModuleFileNameW(...)
pub fn get_module_file_name_w(module: Option<HModule>) -> WinapiResult<String> {
    const MAX_PATH: usize = 260;

    let mut buffer = [0u16; MAX_PATH];
    let module = module.map(Into::into);
    let length = unsafe { GetModuleFileNameW(module, &mut buffer) } as usize;

    if length == 0 {
        return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
    }

    if length < buffer.len() {
        return Ok(String::from_utf16_lossy(&buffer[..length]));
    }

    let mut buffer = vec![0u16; 32768];
    let length = unsafe { GetModuleFileNameW(module, &mut buffer) } as usize;

    if length == 0 || length >= buffer.len() {
        return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
    }

    Ok(String::from_utf16_lossy(&buffer[..length]))
}

/// Load a DLL relative to the main module's directory.
pub fn load_library_relative_to_main_module_w(relative_path: &str) -> WinapiResult<HModule> {
    let mut path = get_module_file_name_w(None)?;

    match path.rfind(['\\', '/']) {
        Some(pos) => path.truncate(pos + 1),
        None => path.clear(),
    }

    path.push_str(relative_path);
    load_library_w(&path)
}

/// WinAPI: GetSystemDirectoryW(...)
pub fn get_system_directory_w() -> WinapiResult<String> {
    const MAX_PATH: usize = 260;

    let mut buffer = [0u16; MAX_PATH];
    let length = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;

    if length == 0 {
        return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
    }

    if length < buffer.len() {
        return Ok(String::from_utf16_lossy(&buffer[..length]));
    }

    let mut buffer = vec![0u16; length + 1];
    let length = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;

    if length == 0 || length >= buffer.len() {
        return Err(WinapiError::WindowsCore(windows::core::Error::from_win32()));
    }

    Ok(String::from_utf16_lossy(&buffer[..length]))
}

/// Load a DLL from the Windows system directory.
pub fn load_system_library_w(dll: &str) -> WinapiResult<HModule> {
    let mut path = get_system_directory_w()?;

    if !path.ends_with('\\') {
        path.push('\\');
    }

    path.push_str(dll);
    load_library_w(&path)
}

/// If function exist in loaded dll, returns it's address as *mut c_void
/// Otherwise return error
pub fn get_proc_address_in_dll(dll: &str, function_name: &str) -> WinapiResult<*mut c_void> {
    let module_handle = get_module_handle_a(Some(dll))?;
    let proc = get_proc_address(module_handle, function_name)?;

    Ok(proc)
}

/// WinAPI: GetModuleHandleW(...)
/// Get module handle by name (Unicode version)
/// If input is None, will return handle of current process
pub fn get_module_handle_w(module_name: Option<&str>) -> WinapiResult<HModule> {
    let hmodule = if let Some(name) = module_name {
        let winstr = WinString::new(name)?;
        winstr.try_with_pcwstr(|lpmodulename| Ok(unsafe { GetModuleHandleW(lpmodulename) }?))?
    } else {
        unsafe { GetModuleHandleW(None) }?
    };

    unsafe { HModule::new(hmodule.0) }
}
