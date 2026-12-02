//! System shader compiler loading, HLSL diagnostics, and bytecode alignment.

use crate::ffi::fnptr::FnPtr;
use crate::os::windows::winapi::{get_proc_address, load_library_a};
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{null, null_mut};
use core::slice;
use std::ffi::CString;
use std::sync::OnceLock;
use thiserror::Error;
use windows::Win32::Graphics::Direct3D::ID3DBlob;
use windows::core::{HRESULT, Interface, PCSTR};

const D3DCOMPILE_ENABLE_BACKWARDS_COMPATIBILITY: u32 = 1 << 12;
const D3DCOMPILE_OPTIMIZATION_LEVEL3: u32 = 1 << 15;
/// Compiler flags that are part of the shader cache contract.
pub const HLSL_COMPILER_FLAGS: u32 =
    D3DCOMPILE_ENABLE_BACKWARDS_COMPATIBILITY | D3DCOMPILE_OPTIMIZATION_LEVEL3;
const D3D_COMPILER_DLLS: &[&str] = &[
    "d3dcompiler_47.dll",
    "d3dcompiler_46.dll",
    "d3dcompiler_43.dll",
    "d3dcompiler_42.dll",
    "d3dcompiler_41.dll",
];

type D3DCompileFn = unsafe extern "system" fn(
    src_data: *const c_void,
    src_data_size: usize,
    source_name: PCSTR,
    defines: *const c_void,
    include: *mut c_void,
    entry_point: PCSTR,
    target: PCSTR,
    flags1: u32,
    flags2: u32,
    code: *mut *mut c_void,
    error_messages: *mut *mut c_void,
) -> HRESULT;

static D3D_COMPILE_FN: OnceLock<Result<D3DCompileFn, String>> = OnceLock::new();

#[derive(Debug, Error)]
pub enum ShaderCompileError {
    #[error("shader compiler input contains an interior nul byte: {0}")]
    Nul(#[from] std::ffi::NulError),
    #[error("{0}")]
    CompilerUnavailable(String),
    #[error("{0}")]
    CompilationFailed(String),
    #[error("D3DCompile returned no shader bytecode")]
    MissingBytecode,
    #[error("shader bytecode is empty")]
    EmptyBytecode,
    #[error("shader bytecode length is not DWORD aligned")]
    UnalignedBytecode,
}

/// Compile HLSL source through the newest available legacy D3D compiler.
pub fn compile_hlsl(
    source_name: &str,
    source: &[u8],
    target: &str,
) -> Result<Vec<u32>, ShaderCompileError> {
    let compiler = d3d_compile_fn()?;
    let source_name = CString::new(source_name)?;
    let entry = CString::new("Main")?;
    let target = CString::new(target)?;
    let mut code = null_mut();
    let mut errors = null_mut();
    let result = unsafe {
        compiler(
            source.as_ptr().cast(),
            source.len(),
            PCSTR::from_raw(source_name.as_ptr().cast()),
            null(),
            null_mut(),
            PCSTR::from_raw(entry.as_ptr().cast()),
            PCSTR::from_raw(target.as_ptr().cast()),
            HLSL_COMPILER_FLAGS,
            0,
            &mut code,
            &mut errors,
        )
    };

    let diagnostics = unsafe { take_blob(errors) }.and_then(|blob| blob_text(&blob));
    if result.is_err() {
        return Err(ShaderCompileError::CompilationFailed(
            diagnostics.unwrap_or_else(|| format!("D3DCompile failed: {result:?}")),
        ));
    }

    if let Some(message) = diagnostics {
        log::debug!("D3D compiler diagnostics for {source_name:?}: {message}");
    }

    let code = unsafe { take_blob(code) }.ok_or(ShaderCompileError::MissingBytecode)?;
    dword_aligned_shader_bytecode(unsafe { blob_bytes(&code) })
}

fn d3d_compile_fn() -> Result<D3DCompileFn, ShaderCompileError> {
    match D3D_COMPILE_FN.get_or_init(resolve_d3d_compile_fn) {
        Ok(function) => Ok(*function),
        Err(error) => Err(ShaderCompileError::CompilerUnavailable(error.clone())),
    }
}

fn resolve_d3d_compile_fn() -> Result<D3DCompileFn, String> {
    for dll in D3D_COMPILER_DLLS {
        if let Ok(module) = load_library_a(dll)
            && let Ok(proc) = get_proc_address(module, "D3DCompile")
        {
            let function = unsafe { FnPtr::<D3DCompileFn>::from_raw(proc) }
                .map_err(|error| format!("D3DCompile export is invalid: {error}"))?;
            return Ok(function.as_fn());
        }
    }

    Err(format!(
        "D3DCompile not found; tried {}",
        D3D_COMPILER_DLLS.join(", ")
    ))
}

unsafe fn take_blob(ptr: *mut c_void) -> Option<ID3DBlob> {
    if ptr.is_null() {
        return None;
    }
    Some(unsafe { ID3DBlob::from_raw(ptr) })
}

unsafe fn blob_bytes(blob: &ID3DBlob) -> &[u8] {
    let ptr = unsafe { blob.GetBufferPointer() };
    let len = unsafe { blob.GetBufferSize() };
    unsafe { slice::from_raw_parts(ptr.cast(), len) }
}

fn blob_text(blob: &ID3DBlob) -> Option<String> {
    let bytes = unsafe { blob_bytes(blob) };
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    (end != 0).then(|| String::from_utf8_lossy(&bytes[..end]).trim().to_owned())
}

/// Validate and convert precompiled D3D shader bytes to DWORD bytecode.
pub fn dword_aligned_shader_bytecode(bytes: &[u8]) -> Result<Vec<u32>, ShaderCompileError> {
    if bytes.is_empty() {
        return Err(ShaderCompileError::EmptyBytecode);
    }
    if !bytes.len().is_multiple_of(size_of::<u32>()) {
        return Err(ShaderCompileError::UnalignedBytecode);
    }

    Ok(bytes
        .chunks_exact(size_of::<u32>())
        .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .collect())
}
