//! Render-epoch identities and retained shadow metadata shared by generation and receivers.

use super::*;

#[derive(Clone, Copy, Debug)]
pub(crate) struct ActiveWorldContext {
    pub(super) transaction: u64,
    pub(super) render_epoch: u32,
    pub(super) color_surface: usize,
    pub(super) depth_surface: usize,
    pub(super) rendered_texture: usize,
    pub(super) device_generation: u32,
    pub(super) generation_camera: CameraFrame,
    pub(super) depth_camera: CameraFrame,
}

impl ActiveWorldContext {
    pub(super) fn identity(self, scene: SceneKind, invocation: u8) -> ShadowPublicationIdentity {
        ShadowPublicationIdentity {
            render_epoch: self.render_epoch,
            transaction: self.transaction,
            scene,
            invocation,
            color_surface: self.color_surface,
            depth_surface: self.depth_surface,
            device_generation: self.device_generation,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct WorldContextGuard {
    pub(super) transaction: u64,
    pub(super) previous: Option<ActiveWorldContext>,
}

/// Scalar publication for one sampled point shadow.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct PublishedPointLight {
    pub(super) map_valid: bool,
    pub(super) identity: usize,
    pub(super) position: [f32; 3],
    pub(super) color: [f32; 3],
    pub(super) receiver_radius: f32,
    pub(super) cube_radius: f32,
    pub(super) receiver_bias: f32,
    /// Last transition weight accepted by a complete producer transaction.
    pub(super) producer_transition_fade: f32,
    /// Start of the physical cube's current identity transition.
    pub(super) transition_start_millis: u64,
}

/// Retained directional maps from one complete publication, consumed only in
/// the current pre-alpha transaction. Matrices use the consumer camera origin;
/// COM references bound texture lifetime without retaining native objects.
pub(crate) struct VolumetricDirectionalFrame {
    pub(crate) device_identity: usize,
    pub(crate) sun_direction: [f32; 3],
    pub(crate) textures: [BaseTexture9; 3],
    pub(crate) matrices: [[[f32; 4]; 4]; CASCADE_COUNT],
    pub(crate) splits: [f32; 4],
    pub(crate) actor_crops: [[f32; 4]; 3],
    pub(crate) actor_mask: u8,
}

impl PublishedPointLight {
    /// Evaluate the occlusion-only weight for the current consumer frame.
    ///
    /// `relative_position` must use the same current-camera origin uploaded to
    /// the point accumulator. Keeping this calculation beside that upload
    /// prevents a retained map from reusing producer-camera discovery data.
    pub(super) fn presentation_weight(
        self,
        relative_position: [f32; 3],
        camera_forward: [f32; 3],
        max_distance: f32,
        now_millis: u64,
        duration_millis: u64,
    ) -> Option<f32> {
        point_shadow_presentation_weight(
            relative_position,
            self.receiver_radius,
            camera_forward,
            max_distance,
            self.producer_transition_fade,
            self.transition_start_millis,
            now_millis,
            duration_millis,
        )
    }
}

/// Immutable metadata paired with persistent texture resources.
#[derive(Clone, Copy, Debug)]
pub(super) struct PublishedFrame {
    pub(super) identity: ShadowPublicationIdentity,
    pub(super) scene: SceneKind,
    pub(super) directional: bool,
    pub(super) sun_direction: [f32; 3],
    pub(super) matrices: [[[f32; 4]; 4]; CASCADE_COUNT],
    pub(super) matrix_origins: [[f32; 3]; CASCADE_COUNT],
    /// Actor-map XY scale/offset in each parent cascade's clip domain.
    pub(super) actor_crops: [[f32; 4]; 3],
    /// Actor-only moments available for near, middle, and far cascades.
    pub(super) actor_overlay_mask: u8,
    pub(super) splits: [CascadeSplit; CASCADE_COUNT],
    pub(super) points: [PublishedPointLight; POINT_LIGHT_CAPACITY],
    pub(super) point_count: usize,
    /// Same-epoch native sunlight used only by dynamic-only exterior composition.
    pub(super) sun_competition: SunCompetition,
}

/// Capture weather/time sunlight only for the dynamic-only exterior branch.
///
/// The snapshot is copied into the immutable publication beside the point maps;
/// the later pre-alpha consumer must not dereference a newer Sky object or mix
/// different weather epochs. Missing native data is deliberately neutral rather
/// than a reason to discard valid point maps: zero competition is the accepted
/// nighttime/interior equation.
pub(super) fn capture_sun_competition(
    scene: SceneKind,
    _directional: bool,
    point_lights: bool,
) -> SunCompetition {
    // A directional atlas can belong only to atmosphere while the surface
    // consumer remains point-only; retain sunlight competition for that case.
    if scene == SceneKind::Interior || !point_lights {
        return SunCompetition::default();
    }
    let Some(sky) = backend::native_sky_frame().filter(|sky| sky.is_exterior) else {
        return SunCompetition::default();
    };
    SunCompetition::from_native(sky.sun_direction, sky.sun_light, sky.daylight).unwrap_or_default()
}
