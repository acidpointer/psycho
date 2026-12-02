//! Deterministic grain and LUT texture pixels and their D3D upload.

#[cfg(test)]
use super::LUT_SIZE;
use super::{FILM_GRAIN_TEXTURE_SEED, FILM_GRAIN_TEXTURE_SIZE};
use libpsycho::os::windows::directx9::{
    D3DFMT_A8R8G8B8, D3DPOOL_MANAGED, Device9Ref, Direct3DResult, Texture9,
};

pub(super) fn identity_lut_pixels(size: u32) -> Vec<u32> {
    let mut pixels = Vec::with_capacity((size * size * size) as usize);
    let denominator = (size - 1) as f32;
    for green in 0..size {
        for blue in 0..size {
            for red in 0..size {
                pixels.push(pack_argb([
                    red as f32 / denominator,
                    green as f32 / denominator,
                    blue as f32 / denominator,
                ]));
            }
        }
    }
    pixels
}

pub(super) fn create_argb_texture(
    device: &Device9Ref<'_>,
    width: u32,
    height: u32,
    pixels: &[u32],
) -> Direct3DResult<Texture9> {
    let texture = device.create_texture(width, height, 1, 0, D3DFMT_A8R8G8B8, D3DPOOL_MANAGED)?;
    texture.write_level0_argb(width, height, pixels)?;
    Ok(texture)
}

pub(super) fn film_grain_pixels() -> Vec<u32> {
    let mut state = FILM_GRAIN_TEXTURE_SEED;
    (0..FILM_GRAIN_TEXTURE_SIZE * FILM_GRAIN_TEXTURE_SIZE)
        .map(|_| {
            let gaussian = (0..12).map(|_| next_grain_random(&mut state)).sum::<f32>() - 6.0;
            let encoded = (0.5 + gaussian.clamp(-3.0, 3.0) / 6.0).clamp(0.0, 1.0);
            let code = (encoded * 255.0).round() as u32;
            0xFF00_0000 | (code << 16) | (code << 8) | code
        })
        .collect()
}

fn next_grain_random(state: &mut u32) -> f32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    ((*state >> 8) as f32 + 0.5) / 16_777_216.0
}

#[cfg(test)]
#[derive(Clone, Copy)]
struct LutRecipe {
    contrast: f32,
    saturation: f32,
    gamma: f32,
    black_fade: f32,
    balance: [f32; 3],
    shadow_tint: [f32; 3],
    highlight_tint: [f32; 3],
}

#[cfg(test)]
fn lut_recipe(preset: usize) -> Option<LutRecipe> {
    match preset {
        1 => Some(LutRecipe {
            contrast: 0.055,
            saturation: 1.025,
            gamma: 0.985,
            black_fade: 0.006,
            balance: [0.010, 0.003, -0.009],
            shadow_tint: [-0.006, 0.001, 0.010],
            highlight_tint: [0.012, 0.004, -0.010],
        }),
        2 => Some(LutRecipe {
            contrast: 0.11,
            saturation: 0.84,
            gamma: 0.965,
            black_fade: 0.014,
            balance: [0.030, 0.012, -0.026],
            shadow_tint: [0.008, 0.004, -0.008],
            highlight_tint: [0.024, 0.010, -0.020],
        }),
        3 => Some(LutRecipe {
            contrast: 0.15,
            saturation: 0.64,
            gamma: 1.025,
            black_fade: 0.035,
            balance: [0.008, 0.008, 0.003],
            shadow_tint: [-0.002, 0.006, 0.012],
            highlight_tint: [0.014, 0.012, 0.002],
        }),
        4 => Some(LutRecipe {
            contrast: 0.10,
            saturation: 1.20,
            gamma: 1.01,
            black_fade: 0.016,
            balance: [-0.006, -0.004, 0.016],
            shadow_tint: [-0.020, 0.004, 0.036],
            highlight_tint: [0.028, -0.004, 0.020],
        }),
        _ => None,
    }
}

#[cfg(test)]
pub(super) fn generate_builtin_lut(preset: usize) -> Vec<u32> {
    let texel_count = (LUT_SIZE * LUT_SIZE * LUT_SIZE) as usize;
    let mut pixels = Vec::with_capacity(texel_count);
    let denominator = (LUT_SIZE - 1) as f32;
    for green in 0..LUT_SIZE {
        for blue in 0..LUT_SIZE {
            for red in 0..LUT_SIZE {
                let input = [
                    red as f32 / denominator,
                    green as f32 / denominator,
                    blue as f32 / denominator,
                ];
                pixels.push(pack_argb(apply_lut_recipe(preset, input)));
            }
        }
    }
    pixels
}

#[cfg(test)]
pub(super) fn apply_lut_recipe(preset: usize, input: [f32; 3]) -> [f32; 3] {
    let Some(recipe) = lut_recipe(preset) else {
        return input.map(|value| value.clamp(0.0, 1.0));
    };

    let mut color = input.map(|value| {
        (0.5 + (value - 0.5) * (1.0 + recipe.contrast))
            .clamp(0.0, 1.0)
            .powf(recipe.gamma)
    });
    let luma = color[0] * 0.2126 + color[1] * 0.7152 + color[2] * 0.0722;
    for channel in &mut color {
        *channel = luma + (*channel - luma) * recipe.saturation;
    }

    let shadow = 1.0 - smooth_step(0.10, 0.62, luma);
    let highlight = smooth_step(0.42, 0.92, luma);
    for channel in 0..3 {
        color[channel] += recipe.balance[channel]
            + recipe.shadow_tint[channel] * shadow
            + recipe.highlight_tint[channel] * highlight;
        color[channel] = recipe.black_fade + color[channel] * (1.0 - recipe.black_fade);
        color[channel] = color[channel].clamp(0.0, 1.0);
    }
    color
}

#[cfg(test)]
fn smooth_step(edge0: f32, edge1: f32, value: f32) -> f32 {
    let value = ((value - edge0) / (edge1 - edge0)).clamp(0.0, 1.0);
    value * value * (3.0 - 2.0 * value)
}

fn pack_argb(color: [f32; 3]) -> u32 {
    let channel = |value: f32| (value.clamp(0.0, 1.0) * 255.0).round() as u32;
    0xFF00_0000 | (channel(color[0]) << 16) | (channel(color[1]) << 8) | channel(color[2])
}
