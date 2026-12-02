#[path = "lighting/ambient_occlusion/mod.rs"]
pub(crate) mod ambient_occlusion;
#[path = "postprocess/anti_aliasing/mod.rs"]
pub(crate) mod anti_aliasing;
#[path = "lighting/atmosphere/mod.rs"]
pub(crate) mod atmosphere;
#[path = "postprocess/blooming_hdr/mod.rs"]
pub(crate) mod blooming_hdr;
#[path = "postprocess/depth_of_field.rs"]
pub(crate) mod depth_of_field;
pub(crate) mod grass;
#[path = "postprocess/motion_blur/mod.rs"]
pub(crate) mod motion_blur;
pub(crate) mod pbr;
pub(crate) mod shader_preparation;
pub(crate) mod shadows;
#[path = "lighting/sky/mod.rs"]
pub(crate) mod sky;
#[path = "lighting/sunshafts.rs"]
pub(crate) mod sunshafts;
#[path = "postprocess/temporal_aa/mod.rs"]
pub(crate) mod temporal_aa;

#[cfg(test)]
mod grass_tests;

#[path = "lighting/directional_sky.rs"]
mod directional_sky;
