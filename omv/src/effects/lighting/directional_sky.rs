//! Native sky color and directional-medium admission shared by lighting passes.

/// Strength of the clear-day gradient in blended weather RGB. Require a
/// cool lower sky and stronger blue at the zenith so a warm horizon or a
/// uniform tint cannot trigger the correction. Ease over 1/4 of the RGB range.
pub(super) fn clear_day_weight(sky: &crate::backend::NativeSkyFrame) -> f32 {
    let upper = sky.sky_upper[2] - sky.sky_upper[0];
    let lower = sky.sky_lower[2] - sky.sky_lower[0];
    if !sky.is_exterior || !sky.daylight.is_finite() || !upper.is_finite() || !lower.is_finite() {
        return 0.0;
    }
    let gradient = (upper - lower).min(2.0 * lower);
    let t = (4.0 * gradient).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t) * (2.0 * sky.daylight - 1.0).clamp(0.0, 1.0)
}

/// Source admission shared by atmosphere and its optional shadow producer.
/// It excludes exactly the native sky inputs which cannot contribute sunlight;
/// screen projection and camera facing do not gate world-space scattering.
pub(super) fn directional_medium_source_ready(sky: crate::backend::NativeSkyFrame) -> bool {
    resolve_directional_sky_source(sky).is_some()
}

pub(super) fn resolve_directional_sky_source(
    sky: crate::backend::NativeSkyFrame,
) -> Option<([f32; 3], [f32; 3])> {
    if !sky.is_exterior || !sky.daylight.is_finite() || sky.daylight <= 0.001 {
        return None;
    }
    let linear_color = linearize_native_color(sky.resolved_exterior_sun_color()?)?;
    // A disk is optional enhancement. An invalid candidate contributes no
    // delta instead of removing the complete directional source.
    let linear_disk = linearize_native_color(sky.sun_disk).unwrap_or([0.0; 3]);
    let delta = std::array::from_fn(|index| (linear_disk[index] - linear_color[index]).max(0.0));
    Some((linear_color, delta))
}

pub(super) fn linearize_native_color(color: [f32; 3]) -> Option<[f32; 3]> {
    if !color.into_iter().all(f32::is_finite) {
        return None;
    }
    let linear = color.map(|component| decode_extended_srgb(component.max(0.0)));
    linear.into_iter().all(f32::is_finite).then_some(linear)
}

pub(super) fn decode_extended_srgb(component: f32) -> f32 {
    if component <= 0.04045 {
        component / 12.92
    } else {
        ((component.max(0.0) + 0.055) / 1.055).powf(2.4)
    }
}
