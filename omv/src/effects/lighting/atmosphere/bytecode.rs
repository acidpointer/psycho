//! Prepare process-owned atmosphere shader variants and create device pixel programs.

use super::*;

pub(super) struct AtmosphereBytecode {
    pub(super) depth_reduce_half: Vec<u32>,
    pub(super) depth_reduce_quarter: Vec<u32>,
    pub(super) integrate: [Vec<u32>; 3],
    pub(super) compose: Vec<u32>,
    pub(super) debug: Vec<u32>,
    pub(super) shaft: ShaftBytecode,
    pub(super) local_light: LocalLightBytecode,
}

/// Device-only program pair in one released shader-handle slot.
///
/// The heap owner is created after DeferredInit and dropped with the device.
/// Its pointer has the original PixelShader9 size/alignment, so the lazy world
/// owner keeps its inline startup footprint. Primary-program failures fail
/// effect creation; optional secondary failures retain the complete primary
/// path. Selection never allocates or compiles in a draw callback.
#[repr(transparent)]
pub(super) struct PixelPrograms(Box<PixelProgramSet>);

struct PixelProgramSet {
    primary: PixelShader9,
    pub(super) secondary: Option<PixelShader9>,
}

const _: () = {
    assert!(std::mem::size_of::<PixelPrograms>() == std::mem::size_of::<PixelShader9>());
    assert!(std::mem::align_of::<PixelPrograms>() == std::mem::align_of::<PixelShader9>());
};

impl std::ops::Deref for PixelPrograms {
    type Target = PixelShader9;

    fn deref(&self) -> &Self::Target {
        &self.0.primary
    }
}

impl PixelPrograms {
    pub(super) fn create(
        device: &Device9Ref<'_>,
        bytecode: &[u32],
        allow_secondary: bool,
        label: &str,
    ) -> Direct3DResult<Self> {
        // Frozen qualification oracles contain a single ordinary SM3 program.
        // Prepared production pairs store the primary word count first; both
        // complete programs still live in the released Vec<u32> owner slot.
        let (primary, secondary) = if bytecode.first() == Some(&0xffff_0300) {
            (bytecode, &[][..])
        } else {
            let length = bytecode.first().copied().ok_or_else(direct3d_failure)? as usize;
            let programs = bytecode.get(1..).ok_or_else(direct3d_failure)?;
            if length == 0 || length >= programs.len() {
                return Err(direct3d_failure());
            }
            programs.split_at(length)
        };
        let primary = device.create_pixel_shader(primary)?;
        let secondary = if allow_secondary && !secondary.is_empty() {
            match device.create_pixel_shader(secondary) {
                Ok(shader) => Some(shader),
                Err(error) => {
                    log::warn!(
                        "[ATMOSPHERE] {label} shader unavailable; retaining the complete primary path: {error}"
                    );
                    None
                }
            }
        } else {
            None
        };
        Ok(Self(Box::new(PixelProgramSet { primary, secondary })))
    }

    pub(super) fn secondary(&self) -> Option<&PixelShader9> {
        self.0.secondary.as_ref()
    }
}

/// Compile two program variants into an existing bytecode-vector slot.
/// Only the established process-owned preparation worker calls this function.
fn compile_pixel_programs(
    primary_label: &str,
    primary_source: &[u8],
    secondary_label: &str,
    secondary_source: &[u8],
) -> Result<Vec<u32>> {
    let primary = shaders::compile_hlsl_source(primary_label, primary_source)?;
    let secondary = shaders::compile_hlsl_source(secondary_label, secondary_source)?;
    let length = u32::try_from(primary.len())?;
    let mut programs = Vec::with_capacity(1 + primary.len() + secondary.len());
    programs.push(length);
    programs.extend(primary);
    programs.extend(secondary);
    Ok(programs)
}

fn compile_integration_programs(label: &str, samples: u32) -> Result<Vec<u32>> {
    compile_pixel_programs(
        label,
        &integration_shader_source(samples),
        &format!("{label}:paired"),
        &paired_integration_shader_source(samples),
    )
}

pub(super) struct ShaftBytecode {
    pub(super) mask: Vec<u32>,
    pub(super) radial: [Vec<u32>; 3],
}

pub(super) struct LocalLightBytecode {
    pub(super) shadowless: [[Vec<u32>; 4]; 3],
    /// Legacy shadow-resource variants are compiled only by tests. Production
    /// local lighting is screen-space only and must not pay preparation or
    /// device resources for a path it cannot select.
    #[cfg(test)]
    pub(super) native_shadowed: [Vec<u32>; 3],
    #[cfg(test)]
    pub(super) cube_shadowed: [[Vec<u32>; 4]; 3],
}

impl AtmosphereBytecode {
    pub(super) fn compile() -> Result<Self> {
        Ok(Self {
            depth_reduce_half: shaders::compile_hlsl_source(
                "atmosphere_depth_reduce.hlsl:half",
                DEPTH_REDUCE_SHADER,
            )?,
            depth_reduce_quarter: compile_pixel_programs(
                "atmosphere_depth_reduce.hlsl:quarter",
                &depth_reduce_shader_source(4),
                "atmosphere_depth_reduce.hlsl:intervals",
                &interval_reduction_shader_source(),
            )?,
            integrate: [
                compile_integration_programs("atmosphere_integrate.hlsl:performance", 8)?,
                compile_integration_programs("atmosphere_integrate.hlsl:high", 12)?,
                compile_integration_programs("atmosphere_integrate.hlsl:ultra", 20)?,
            ],
            compose: shaders::compile_hlsl_source("atmosphere_compose.hlsl", COMPOSE_SHADER)?,
            debug: shaders::compile_hlsl_source("atmosphere_debug.hlsl", DEBUG_SHADER)?,
            shaft: ShaftBytecode::compile()?,
            local_light: LocalLightBytecode::compile()?,
        })
    }
}

impl ShaftBytecode {
    pub(super) fn compile() -> Result<Self> {
        Ok(Self {
            mask: compile_pixel_programs(
                "atmosphere_shaft_mask.hlsl",
                &shaft_mask_shader_source(),
                "atmosphere_world_field.hlsl",
                &world_field_shader_source(),
            )?,
            radial: [
                shaders::compile_hlsl_source(
                    "atmosphere_shaft_radial.hlsl:performance",
                    &shaft_radial_shader_source(24),
                )?,
                shaders::compile_hlsl_source(
                    "atmosphere_shaft_radial.hlsl:high",
                    &shaft_radial_shader_source(40),
                )?,
                shaders::compile_hlsl_source(
                    "atmosphere_shaft_radial.hlsl:ultra",
                    &shaft_radial_shader_source(56),
                )?,
            ],
        })
    }
}

impl LocalLightBytecode {
    pub(super) fn compile() -> Result<Self> {
        let shadowless = [
            compile_local_light_batch_bytecode("performance", 4, false)?,
            compile_local_light_batch_bytecode("high", 6, true)?,
            compile_local_light_batch_bytecode("ultra", 10, true)?,
        ];
        #[cfg(test)]
        let native_shadowed = [
            shaders::compile_hlsl_source(
                "atmosphere_local_light.hlsl:performance:native-shadowed",
                &local_light_shader_source(4, 1, false, true),
            )?,
            shaders::compile_hlsl_source(
                "atmosphere_local_light.hlsl:high:native-shadowed",
                &local_light_shader_source(6, 1, true, true),
            )?,
            shaders::compile_hlsl_source(
                "atmosphere_local_light.hlsl:ultra:native-shadowed",
                &local_light_shader_source(10, 1, true, true),
            )?,
        ];
        #[cfg(test)]
        let cube_shadowed = [
            compile_local_light_cube_batch_bytecode("performance", 4, false)?,
            compile_local_light_cube_batch_bytecode("high", 6, true)?,
            compile_local_light_cube_batch_bytecode("ultra", 10, true)?,
        ];
        Ok(Self {
            shadowless,
            #[cfg(test)]
            native_shadowed,
            #[cfg(test)]
            cube_shadowed,
        })
    }
}

/// Start process-owned atmosphere shader preparation outside world callbacks.
pub(crate) fn service_preparation() {
    if COMPILE_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Err(err) = thread::Builder::new()
        .name("omv-atmosphere-compile".to_owned())
        .spawn(|| {
            match super::super::shader_preparation::run_serialized(AtmosphereBytecode::compile) {
                Ok(bytecode) => {
                    *BYTECODE.lock() = Some(bytecode);
                    COMPILE_READY.store(true, Ordering::Release);
                }
                Err(err) => {
                    COMPILE_FAILED.store(true, Ordering::Release);
                    log::warn!("[ATMOSPHERE] Shader preparation failed: {err:#}");
                }
            }
        })
    {
        COMPILE_FAILED.store(true, Ordering::Release);
        log::warn!("[ATMOSPHERE] Could not start shader preparation: {err}");
    }
}
