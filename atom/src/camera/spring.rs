//! Exact damped-spring integration for camera presentation layers.
//!
//! Every spring is advanced with the closed-form solution of
//! `x'' + 2*zeta*omega*x' + omega^2*(x - target) = 0` for a target held
//! constant across one step. Equal elapsed time therefore produces the same
//! state at 30, 60, 120 Hz or any uneven partition, without the energy gain or
//! loss of an explicit integrator. Underdamped ratios give the small overshoot
//! that reads as mass; a ratio of one reproduces critical damping. The module
//! owns no engine state, allocates nothing, and snaps a settled spring to the
//! exact target so idle presentation returns to a native identity pose.

/// Position and velocity below which a spring is considered settled.
const SETTLE_EPSILON: f32 = 1.0e-6;
/// Ratios at or above this bound use the critically damped closed form.
const CRITICAL_DAMPING_THRESHOLD: f32 = 0.999;

/// One scalar damped spring.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct DampedSpring {
    position: f32,
    velocity: f32,
}

impl DampedSpring {
    /// A spring at rest at zero.
    pub(crate) const fn new() -> Self {
        Self {
            position: 0.0,
            velocity: 0.0,
        }
    }

    /// Current displacement.
    #[inline]
    pub(crate) const fn position(self) -> f32 {
        self.position
    }

    /// Return the spring to rest at zero.
    #[inline]
    pub(crate) fn reset(&mut self) {
        *self = Self::new();
    }

    /// Return to rest at `position`; a non-finite value rests at zero.
    pub(crate) fn reset_to(&mut self, position: f32) {
        self.position = if position.is_finite() { position } else { 0.0 };
        self.velocity = 0.0;
    }

    /// Add an instantaneous velocity change.
    ///
    /// Non-finite impulses are ignored so an invalid event cannot poison the
    /// presentation state.
    #[inline]
    pub(crate) fn add_impulse(&mut self, delta_velocity: f32) {
        if delta_velocity.is_finite() {
            self.velocity += delta_velocity;
        }
    }

    /// Advance by `dt` seconds toward `target`.
    ///
    /// `frequency` is the undamped angular frequency in radians per second and
    /// `damping` the dimensionless ratio. Invalid parameters leave the state
    /// unchanged; a non-finite result resets the spring rather than
    /// propagating NaN into a native transform.
    pub(crate) fn advance(&mut self, target: f32, frequency: f32, damping: f32, dt: f32) {
        if !(target.is_finite()
            && frequency.is_finite()
            && frequency > 0.0
            && damping.is_finite()
            && damping > 0.0
            && dt.is_finite()
            && dt > 0.0)
        {
            return;
        }
        let x0 = self.position - target;
        let v0 = self.velocity;
        let (x, v) = if damping >= CRITICAL_DAMPING_THRESHOLD {
            let decay = (-frequency * dt).exp();
            let coefficient = v0 + frequency * x0;
            (
                (x0 + coefficient * dt) * decay,
                (v0 - frequency * coefficient * dt) * decay,
            )
        } else {
            let damped = frequency * (1.0 - damping * damping).sqrt();
            let decay = (-damping * frequency * dt).exp();
            let (sin, cos) = (damped * dt).sin_cos();
            (
                decay * (x0 * cos + (v0 + damping * frequency * x0) / damped * sin),
                decay
                    * (v0 * cos
                        - (frequency * frequency * x0 + damping * frequency * v0) / damped * sin),
            )
        };
        if !(x.is_finite() && v.is_finite()) {
            self.reset();
            return;
        }
        if x.abs() <= SETTLE_EPSILON && v.abs() <= SETTLE_EPSILON {
            self.position = target;
            self.velocity = 0.0;
        } else {
            self.position = target + x;
            self.velocity = v;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DampedSpring;

    #[test]
    fn underdamped_spring_is_frame_partition_invariant() {
        let mut one = DampedSpring::new();
        one.add_impulse(1.0);
        one.advance(0.25, 11.0, 0.62, 1.0 / 30.0);

        let mut two = DampedSpring::new();
        two.add_impulse(1.0);
        two.advance(0.25, 11.0, 0.62, 1.0 / 60.0);
        two.advance(0.25, 11.0, 0.62, 1.0 / 60.0);

        assert!((one.position() - two.position()).abs() < 1.0e-6);
        assert!((one.velocity - two.velocity).abs() < 1.0e-5);
    }

    #[test]
    fn underdamped_step_overshoots_once_then_settles_exactly() {
        let mut spring = DampedSpring::new();
        let mut peak = 0.0_f32;
        for _ in 0..600 {
            spring.advance(1.0, 11.0, 0.62, 1.0 / 120.0);
            peak = peak.max(spring.position());
        }
        assert!(peak > 1.0 && peak < 1.12, "overshoot {peak}");
        assert_eq!(spring.position(), 1.0);
        assert_eq!(spring.velocity, 0.0);
    }

    #[test]
    fn critically_damped_spring_never_overshoots() {
        let mut spring = DampedSpring::new();
        for _ in 0..240 {
            spring.advance(1.0, 14.0, 1.0, 1.0 / 60.0);
            assert!(spring.position() <= 1.0);
        }
    }

    #[test]
    fn invalid_parameters_and_impulses_cannot_poison_state() {
        let mut spring = DampedSpring::new();
        spring.add_impulse(f32::NAN);
        spring.advance(f32::INFINITY, 11.0, 0.6, 0.016);
        spring.advance(0.0, -1.0, 0.6, 0.016);
        spring.advance(0.0, 11.0, 0.6, f32::NAN);
        assert_eq!(spring, DampedSpring::new());
    }
}
