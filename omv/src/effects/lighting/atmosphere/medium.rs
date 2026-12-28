//! Resolve atmosphere medium and sun inputs and decide whether a world frame contributes.

use super::*;
use crate::effects::directional_sky::clear_day_weight;

#[cfg(test)]
pub(super) fn fog_integration_gate(
    frame: AtmosphereFrame,
    settings: AtmosphereSettings,
    local_ready: bool,
) -> FogIntegrationGate {
    fog_integration_gate_with(
        frame,
        settings,
        resolve_contributions(frame, settings),
        local_ready,
    )
}

/// Gate the shared integration against the already-resolved contributions.
///
/// Production passes the retention-aware contributions so a transient
/// directional outage cannot turn a retained frame into `NoReadyContribution`.
pub(super) fn fog_integration_gate_with(
    frame: AtmosphereFrame,
    settings: AtmosphereSettings,
    contributions: AtmosphereContributions,
    local_ready: bool,
) -> FogIntegrationGate {
    if !settings.fog_enabled && !settings.lighting_enabled && !settings.local_lights_enabled {
        return FogIntegrationGate::Disabled;
    }
    if !settings.requires_integration() {
        return FogIntegrationGate::EmptyMedium;
    }
    if frame.depth_contract_failure().is_some() {
        return FogIntegrationGate::MissingDepthContract;
    }
    if !frame.camera.world_transform.available {
        return FogIntegrationGate::MissingWorldTransform;
    }
    if !frame.material_state.exterior_known {
        return FogIntegrationGate::ExteriorUnknown;
    }
    if !frame.material_state.is_exterior && !local_ready {
        return FogIntegrationGate::Interior;
    }
    if !frame.underwater_contract_ready() {
        return FogIntegrationGate::UnderwaterUnknown;
    }
    if frame.underwater.underwater {
        return FogIntegrationGate::Underwater;
    }
    if !contributions.any() && !local_ready {
        return FogIntegrationGate::NoReadyContribution;
    }
    FogIntegrationGate::Ready
}

/// Decide whether atmosphere can affect the current world target before
/// resolving depth or copying color.
///
/// The input frame may contain no depth texture. Camera, environment, water,
/// material, sun, and sky values must be the CPU publications for the current
/// render epoch. `local_ready` means that a current-device, current-epoch
/// local-light publication contains at least one candidate. `local_unknown`
/// is used when the nonblocking publication owner was busy.
///
/// This function never rejects incomplete state. A later depth-backed
/// transaction remains responsible for validating the full render contract.
pub(crate) fn atmosphere_admission(
    frame: AtmosphereFrame,
    settings: AtmosphereSettings,
    local_ready: bool,
    local_unknown: bool,
) -> AtmosphereAdmission {
    if settings.debug_view != 0 {
        return AtmosphereAdmission::RequiredOrUncertain;
    }
    if (!settings.fog_enabled && !settings.lighting_enabled && !settings.local_lights_enabled)
        || !settings.requires_integration()
    {
        return AtmosphereAdmission::NoVisibleContribution;
    }

    // Depth capture may publish a stronger camera contract than the early CPU
    // snapshot. The same applies to busy or not-yet-current scene
    // publications, so uncertainty must proceed instead of suppressing a
    // potentially visible frame.
    if !frame.camera.world_transform.available
        || !frame.material_state.exterior_known
        || !frame.underwater_contract_ready()
        || local_unknown
    {
        return AtmosphereAdmission::RequiredOrUncertain;
    }
    if frame.underwater.underwater {
        return AtmosphereAdmission::NoVisibleContribution;
    }
    if !frame.material_state.is_exterior && !local_ready {
        return AtmosphereAdmission::NoVisibleContribution;
    }
    if !resolve_contributions(frame, settings).any()
        && !local_ready
        && !(settings.lighting_enabled && directional_source_transient(frame))
    {
        // A transient native-sky outage while the independent state still says
        // the player is outdoors may still be covered by the retained source in
        // the draw. Proceed so the retention can decide instead of dropping the
        // complete effect before the first draw.
        return AtmosphereAdmission::NoVisibleContribution;
    }
    AtmosphereAdmission::RequiredOrUncertain
}

pub(super) fn fog_composition_gate(
    integration_gate: FogIntegrationGate,
    integration_ready: bool,
    world_color_available: bool,
    desc: &D3DSURFACE_DESC,
    settings: AtmosphereSettings,
    taa_enabled: bool,
    taa_alpha_ready: bool,
) -> FogCompositionGate {
    if settings.debug_view != 0 && settings.lighting_debug_view() < 6 {
        return FogCompositionGate::DebugView;
    }
    if integration_gate != FogIntegrationGate::Ready || !integration_ready {
        return FogCompositionGate::IntegrationUnavailable;
    }
    if !world_color_available {
        return FogCompositionGate::MissingWorldColor;
    }
    if desc.Format != D3DFMT_A16B16G16R16F || desc.Usage & USAGE_RENDER_TARGET == 0 {
        return FogCompositionGate::UnsupportedWorldTarget;
    }
    if taa_enabled && !taa_alpha_ready {
        return FogCompositionGate::TaaAlphaUnavailable;
    }
    FogCompositionGate::Ready
}

/// Follow the native climate transition. An unavailable sun projection alone
/// says nothing about night, so require a matching exterior sky snapshot.
pub(super) fn night_weight(frame: &AtmosphereFrame) -> f32 {
    if !frame.material_state.exterior_known || !frame.material_state.is_exterior {
        return 0.0;
    }
    match frame.sky {
        Some(sky) if sky.is_exterior && sky.daylight.is_finite() => {
            1.0 - sky.daylight.clamp(0.0, 1.0)
        }
        _ => 0.0,
    }
}

pub(super) fn resolve_medium_color(frame: AtmosphereFrame) -> Option<MediumColor> {
    if !frame.material_state.exterior_known || !frame.material_state.is_exterior {
        return None;
    }
    if frame.environment.fog_available
        && let Some(linear_rgb) = linearize_native_color(frame.environment.fog_color)
    {
        return Some(MediumColor { linear_rgb });
    }
    let sky = frame.sky?;
    if !sky.is_exterior {
        return None;
    }
    linearize_native_color(sky.horizon).map(|linear_rgb| MediumColor { linear_rgb })
}

pub(super) fn resolve_contributions(
    frame: AtmosphereFrame,
    settings: AtmosphereSettings,
) -> AtmosphereContributions {
    let medium_color = settings
        .fog_enabled
        .then(|| resolve_medium_color(frame))
        .flatten();
    // Lift only dark airlight. The optical-depth integral still determines
    // distance falloff, so this cannot add a constant veil to the foreground.
    let mut airlight = medium_color.map_or([0.0; 3], |color| color.linear_rgb);
    let peak = airlight[0].max(airlight[1]).max(airlight[2]);
    let gain = 1.0 + night_weight(&frame) * (1.0 - 32.0 * peak).max(0.0);
    airlight = airlight.map(|channel| channel * gain);
    // Use the same weather gradient for both depth layers. Without fog,
    // airlight and its delta are zero even when sunlight is active.
    let mut zenith_delta = [0.0; 3];
    if medium_color.is_some()
        && let Some(sky) = frame.sky
        && let Some(upper) = linearize_native_color(sky.sky_upper)
    {
        let weight = clear_day_weight(&sky);
        zenith_delta = std::array::from_fn(|i| (upper[i] - airlight[i]) * weight);
    }
    AtmosphereContributions {
        medium_color: airlight,
        zenith_delta,
        fog: medium_color.is_some(),
        light: settings
            .lighting_enabled
            .then(|| resolve_directional_scattering(frame))
            .flatten(),
    }
}

/// Whether a missing directional source is a transient native-read failure.
///
/// A proven exterior night, interior, or underwater state is a real reason for
/// the sun light to be absent and must never be retained. Anything else while
/// the independent material state still reports an outdoor, non-underwater
/// player is a transient source failure, including a sky/material disagreement
/// after a cell change.
pub(super) fn directional_source_transient(frame: AtmosphereFrame) -> bool {
    if !frame.material_state.exterior_known || !frame.material_state.is_exterior {
        return false;
    }
    if !frame.underwater_contract_ready() || frame.underwater.underwater {
        return false;
    }
    match frame.sky {
        None => true,
        Some(sky) => !(sky.is_exterior && sky.daylight.is_finite() && sky.daylight <= 0.001),
    }
}

/// Retain the last valid directional source until a proven no-sun state arrives.
///
/// Returns the contribution to draw and the state to retain for the next frame.
/// A valid source replaces the retained one; a proven interior/night/underwater
/// state clears it; a transient outdoor failure reuses the previous source with
/// no timer, so a sustained native outage cannot hard-switch the light off.
pub(super) fn retain_directional_light(
    previous: Option<DirectionalLight>,
    current: Option<DirectionalLight>,
    transient: bool,
) -> (Option<DirectionalLight>, Option<DirectionalLight>) {
    if let Some(light) = current {
        return (Some(light), Some(light));
    }
    if transient {
        if let Some(light) = previous {
            return (Some(light), Some(light));
        }
    }
    (None, None)
}

pub(super) fn base_medium_density(
    settings: AtmosphereSettings,
    contributions: AtmosphereContributions,
) -> f32 {
    if contributions.fog || contributions.lighting_ready() {
        settings.effective_uniform_density(contributions.fog)
    } else {
        0.0
    }
}

/// Resolve the view-independent directional medium contribution.
///
/// Sun projection belongs only to the optional radial-shaft mask. Directional
/// scattering remains physically present while the sun is outside the current
/// viewport; culling it at a screen edge makes the entire atmosphere pop off
/// even though the world-space light and medium are still valid.
fn resolve_directional_scattering(frame: AtmosphereFrame) -> Option<DirectionalLight> {
    if !frame.material_state.exterior_known || !frame.material_state.is_exterior {
        return None;
    }
    let sky = frame.sky?;
    let (linear_color, linear_disk_delta) = resolve_directional_sky_source(sky)?;
    let sun_direction = shadows::directional_sun_direction(sky.sun_direction);
    let length = dot3(sun_direction, sun_direction).sqrt();
    if !length.is_finite() || !(0.99..=1.01).contains(&length) {
        return None;
    }
    let projection = project_sun_from_captured_camera(frame.camera, sun_direction);
    Some(DirectionalLight {
        world_direction: sun_direction,
        linear_color,
        linear_disk_delta,
        // The shared resolver preserves viable native sun candidates. Its
        // environment fallback is already scaled by daylight, so this field
        // only transports the resolved radiance without another fade.
        radiance_scale: 1.0,
        projection,
    })
}

/// Apply the screen-projection contract owned by the optional radial shafts.
pub(super) fn resolve_projected_shaft_light(light: DirectionalLight) -> Option<DirectionalLight> {
    let projection = light.projection;
    if projection.facing <= 0.001 || projection.projection_fade <= 0.0 {
        return None;
    }
    Some(light)
}

/// Resolve the screen-bounded sun contribution used by projection tests.
///
/// Production directional scattering uses [`resolve_directional_scattering`].
/// The radial-shaft subpass and these legacy projection tests share
/// [`resolve_projected_shaft_light`] for projection admission and edge fade.
#[cfg(test)]
pub(super) fn resolve_directional_light(frame: AtmosphereFrame) -> Option<DirectionalLight> {
    resolve_projected_shaft_light(resolve_directional_scattering(frame)?)
}

#[cfg(test)]
pub(super) fn encode_extended_srgb(component: f32) -> f32 {
    if component <= 0.0031308 {
        component * 12.92
    } else {
        component.abs().powf(1.0 / 2.4) * 1.055 - 0.055
    }
}

#[cfg(test)]
pub(super) fn layered_tap_weight(
    full_distance: f32,
    nearest: f32,
    farthest: f32,
    scale: u32,
) -> f32 {
    let base_tolerance = (64.0 * scale.max(1) as f32).max(full_distance * 0.02);
    let farthest = farthest.max(nearest);
    let matched_distance = full_distance.clamp(nearest, farthest);
    let depth_weight =
        (1.0 - (full_distance - matched_distance).abs() / base_tolerance.max(1.0)).clamp(0.0, 1.0);
    depth_weight * depth_weight
}

#[cfg(test)]
pub(super) fn atmosphere_layer_blend(full_distance: f32, nearest: f32, farthest: f32) -> f32 {
    let span = (farthest - nearest).max(0.0);
    if span <= 0.0001 {
        0.0
    } else {
        ((full_distance.clamp(nearest, farthest) - nearest) / span).clamp(0.0, 1.0)
    }
}
