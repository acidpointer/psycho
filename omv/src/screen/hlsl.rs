//! Uncached Shader Model 3 compilation for already-owned HLSL source.

use anyhow::Result;
use libpsycho::os::windows::directx9::compile_hlsl;

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn compile_hlsl_source_target(
    source_name: &str,
    source: &[u8],
    target: &str,
) -> Result<Vec<u32>> {
    compile_hlsl_bytes(source_name, source, target)
}

pub(crate) fn compile_hlsl_bytes(
    source_name: &str,
    source: &[u8],
    target: &str,
) -> Result<Vec<u32>> {
    compile_hlsl(source_name, source, target).map_err(Into::into)
}
