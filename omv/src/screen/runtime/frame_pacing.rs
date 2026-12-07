//! Record coherent Present intervals and compute bounded frame-pacing diagnostics.

use super::*;

pub(super) const FRAME_PACING_HISTORY: usize = 2_048;
pub(super) const FRAME_PACING_CHART_POINTS: usize = 240;
const FRAME_PACING_WINDOW_MS: f32 = 10_000.0;
pub(super) const FRAME_PACING_AGGREGATE_UPDATE_INTERVAL_MS: u32 = 250;
const FRAME_PACING_EMA_TIME_CONSTANT_MS: f32 = 1_000.0;
const FRAME_PACING_LIVE_SAMPLE_MAX_MS: f32 = 100.0;
const FRAME_PACING_CHART_MIN_SCALE_MS: f32 = 35.0;
pub(super) const FRAME_PACING_HISTOGRAM_BINS: usize = 4_096;
const FRAME_PACING_HISTOGRAM_BIN_MS: f32 = 0.125;
pub(super) const FRAME_PACING_SPIKE_MEMORY: usize = 64;
pub(super) const FRAME_PACING_SPIKE_WARMUP_SAMPLES: u32 = 30;
const FRAME_PACING_SPIKE_MIN_DELTA_MS: f32 = 2.0;
const FRAME_PACING_SPIKE_RELATIVE_DELTA: f32 = 0.25;
const FRAME_PACING_SPIKE_NOISE_MULTIPLIER: f32 = 6.0;
const FRAME_PACING_SPIKE_BASELINE_TIME_MS: f32 = 2_000.0;
pub(super) const FRAME_BUDGET_60_MS: f32 = 1_000.0 / 60.0;
pub(super) const FRAME_BUDGET_30_MS: f32 = 1_000.0 / 30.0;

pub(super) static PERFORMANCE_COUNTER_FREQUENCY: AtomicI64 = AtomicI64::new(0);
static CONTINUOUS_PRESENT_WRITER: AtomicBool = AtomicBool::new(false);
static CONTINUOUS_PRESENT_LAST_COUNTER: AtomicI64 = AtomicI64::new(0);
static CONTINUOUS_PRESENT_LAST_EPOCH: AtomicU32 = AtomicU32::new(0);
static CONTINUOUS_PRESENT_SEQUENCE: AtomicU64 = AtomicU64::new(0);
static CONTINUOUS_PRESENT_REJECTED: AtomicU32 = AtomicU32::new(0);
static CONTINUOUS_PRESENT_SAMPLES: [AtomicU32; FRAME_PACING_HISTORY] =
    [const { AtomicU32::new(0) }; FRAME_PACING_HISTORY];

fn consecutive_render_epochs(previous: u32, current: u32) -> bool {
    previous.wrapping_add(1) == current
}

pub(super) fn present_interval_ms(
    previous_counter: i64,
    previous_epoch: u32,
    counter: Option<i64>,
    render_epoch: u32,
    boundary_continuous: bool,
    frequency: i64,
) -> Option<Result<f32, ()>> {
    if previous_counter <= 0 {
        return None;
    }
    let Some(counter) = counter.filter(|counter| *counter > 0) else {
        return Some(Err(()));
    };
    if !boundary_continuous
        || frequency <= 0
        || !consecutive_render_epochs(previous_epoch, render_epoch)
    {
        return Some(Err(()));
    }

    let ticks = counter - previous_counter;
    if ticks <= 0 {
        return Some(Err(()));
    }
    let frame_ms = ticks as f64 * 1_000.0 / frequency as f64;
    if frame_ms.is_finite() && frame_ms > 0.0 && frame_ms <= f64::from(f32::MAX) {
        Some(Ok(frame_ms as f32))
    } else {
        Some(Err(()))
    }
}

pub(super) fn record_continuous_present_interval(counter: Option<i64>, render_epoch: u32) {
    if CONTINUOUS_PRESENT_WRITER
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        CONTINUOUS_PRESENT_REJECTED.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let previous_counter = CONTINUOUS_PRESENT_LAST_COUNTER.load(Ordering::Relaxed);
    let previous_epoch = CONTINUOUS_PRESENT_LAST_EPOCH.load(Ordering::Relaxed);
    let frequency = PERFORMANCE_COUNTER_FREQUENCY.load(Ordering::Relaxed);
    let observation = present_interval_ms(
        previous_counter,
        previous_epoch,
        counter,
        render_epoch,
        true,
        frequency,
    );
    let next_counter = counter.filter(|counter| *counter > 0).unwrap_or(0);
    CONTINUOUS_PRESENT_LAST_COUNTER.store(next_counter, Ordering::Relaxed);
    CONTINUOUS_PRESENT_LAST_EPOCH.store(render_epoch, Ordering::Relaxed);
    match observation {
        Some(Ok(frame_ms)) => {
            let sequence = CONTINUOUS_PRESENT_SEQUENCE.load(Ordering::Relaxed);
            CONTINUOUS_PRESENT_SAMPLES[sequence as usize % CONTINUOUS_PRESENT_SAMPLES.len()]
                .store(frame_ms.to_bits(), Ordering::Relaxed);
            CONTINUOUS_PRESENT_SEQUENCE.store(sequence.wrapping_add(1), Ordering::Release);
        }
        Some(Err(())) => {
            CONTINUOUS_PRESENT_REJECTED.fetch_add(1, Ordering::Relaxed);
        }
        None => {}
    }
    CONTINUOUS_PRESENT_WRITER.store(false, Ordering::Release);
}

fn copy_continuous_present_samples(
    cursor: &mut u64,
    output: &mut [f32; FRAME_PACING_HISTORY],
) -> usize {
    let end = CONTINUOUS_PRESENT_SEQUENCE.load(Ordering::Acquire);
    let oldest = end.saturating_sub(FRAME_PACING_HISTORY as u64);
    let start = (*cursor).max(oldest).min(end);
    let count = (end - start) as usize;
    for (output_index, sequence) in (start..end).enumerate() {
        output[output_index] = f32::from_bits(
            CONTINUOUS_PRESENT_SAMPLES[sequence as usize % CONTINUOUS_PRESENT_SAMPLES.len()]
                .load(Ordering::Relaxed),
        );
    }
    *cursor = end;
    count
}

#[derive(Clone, Default)]
pub(super) struct PresentFrameTiming {
    last_present: Option<Instant>,
    last_present_epoch: Option<u32>,
    pub(super) frame_seconds: f32,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct PresentTimingSample {
    pub(super) seconds: f32,
    pub(super) continuous: bool,
}

impl PresentFrameTiming {
    pub(super) fn record_frame_at(&mut self, now: Instant, render_epoch: u32, active: bool) {
        if !active {
            self.pause();
            return;
        }
        if let (Some(last_present), Some(last_epoch)) = (self.last_present, self.last_present_epoch)
        {
            if consecutive_render_epochs(last_epoch, render_epoch) {
                if let Some(frame_time) = now.checked_duration_since(last_present) {
                    self.frame_seconds = frame_time.as_secs_f32().clamp(1.0 / 240.0, 0.1);
                } else {
                    self.frame_seconds = 0.0;
                }
            } else {
                self.frame_seconds = 0.0;
            }
        }
        self.last_present = Some(now);
        self.last_present_epoch = Some(render_epoch);
    }

    pub(super) fn pause(&mut self) {
        let had_present = self.last_present.take().is_some();
        let had_epoch = self.last_present_epoch.take().is_some();
        if had_present || had_epoch {
            self.frame_seconds = 0.0;
        }
    }

    pub(super) fn invalidate_origin(&mut self) {
        self.last_present = None;
        self.last_present_epoch = None;
        self.frame_seconds = 0.0;
    }

    pub(super) fn frame_seconds(&self) -> f32 {
        if self.frame_seconds > 0.0 {
            self.frame_seconds
        } else {
            1.0 / 60.0
        }
    }

    pub(super) fn sample(&self) -> PresentTimingSample {
        PresentTimingSample {
            seconds: self.frame_seconds(),
            continuous: self.frame_seconds > 0.0
                && self.last_present.is_some()
                && self.last_present_epoch.is_some(),
        }
    }
}

#[derive(Clone)]
pub(super) struct FramePacing {
    pub(super) samples: [f32; FRAME_PACING_HISTORY],
    next_index: usize,
    pub(super) count: usize,
    smoothed_ms: f32,
    display_elapsed_ms: f32,
    pub(super) published: FramePacingSnapshot,
    pub(super) session_elapsed_ms: f64,
    pub(super) baseline_ms: f32,
    baseline_noise_ms: f32,
    pub(super) baseline_samples: u32,
    spike_events: [FrameSpikeEvent; FRAME_PACING_SPIKE_MEMORY],
    spike_next_index: usize,
    pub(super) spike_count: usize,
    pub(super) rejected_intervals: u32,
    total_slow_spikes: u32,
    total_fast_spikes: u32,
    largest_slow_spike: Option<FrameSpikeEvent>,
    largest_fast_spike: Option<FrameSpikeEvent>,
    pub(super) last_spike_direction: Option<SpikeDirection>,
    continuous_cursor: u64,
}

impl Default for FramePacing {
    fn default() -> Self {
        Self {
            samples: [0.0; FRAME_PACING_HISTORY],
            next_index: 0,
            count: 0,
            smoothed_ms: 0.0,
            display_elapsed_ms: 0.0,
            published: FramePacingSnapshot::default(),
            session_elapsed_ms: 0.0,
            baseline_ms: 0.0,
            baseline_noise_ms: 0.0,
            baseline_samples: 0,
            spike_events: [FrameSpikeEvent::default(); FRAME_PACING_SPIKE_MEMORY],
            spike_next_index: 0,
            spike_count: 0,
            rejected_intervals: 0,
            total_slow_spikes: 0,
            total_fast_spikes: 0,
            largest_slow_spike: None,
            largest_fast_spike: None,
            last_spike_direction: None,
            continuous_cursor: 0,
        }
    }
}

impl FramePacing {
    #[cfg(test)]
    pub(super) fn record_sample(&mut self, frame_ms: f32) {
        if !self.capture_sample(frame_ms) {
            return;
        }
        if self.count <= 2
            || self.display_elapsed_ms >= FRAME_PACING_AGGREGATE_UPDATE_INTERVAL_MS as f32
        {
            self.publish_snapshot();
        }
    }

    pub(super) fn capture_sample(&mut self, frame_ms: f32) -> bool {
        if !frame_ms.is_finite() || frame_ms <= 0.0 {
            return false;
        }

        self.samples[self.next_index] = frame_ms;
        self.next_index = (self.next_index + 1) % FRAME_PACING_HISTORY;
        self.count = (self.count + 1).min(FRAME_PACING_HISTORY);
        self.observe_spike(frame_ms);

        // Preserve the full sample in history, but bound a suspended process or
        // loading pause so the responsive live-FPS readout recovers promptly.
        let live_sample = frame_ms.min(FRAME_PACING_LIVE_SAMPLE_MAX_MS);
        self.smoothed_ms = if self.smoothed_ms <= f32::EPSILON {
            live_sample
        } else {
            let alpha = live_sample / (FRAME_PACING_EMA_TIME_CONSTANT_MS + live_sample);
            self.smoothed_ms + (live_sample - self.smoothed_ms) * alpha
        };

        self.display_elapsed_ms += frame_ms;
        true
    }

    pub(super) fn publish_snapshot(&mut self) {
        self.published = self.calculate_snapshot();
        self.display_elapsed_ms = 0.0;
    }

    fn observe_spike(&mut self, frame_ms: f32) {
        self.session_elapsed_ms += f64::from(frame_ms);
        if self.baseline_samples == 0 {
            self.baseline_ms = frame_ms;
            self.baseline_samples = 1;
            return;
        }

        if self.baseline_samples < FRAME_PACING_SPIKE_WARMUP_SAMPLES {
            self.baseline_samples += 1;
            let alpha = 1.0 / self.baseline_samples as f32;
            let residual = frame_ms - self.baseline_ms;
            self.baseline_ms += residual * alpha;
            self.baseline_noise_ms += (residual.abs() - self.baseline_noise_ms) * alpha;
            return;
        }

        let residual = frame_ms - self.baseline_ms;
        let threshold_ms = frame_spike_threshold_ms(self.baseline_ms, self.baseline_noise_ms);
        if residual.abs() >= threshold_ms {
            self.record_spike_event(frame_ms, residual);
            self.last_spike_direction = Some(if residual >= 0.0 {
                SpikeDirection::Slow
            } else {
                SpikeDirection::Fast
            });
        } else {
            self.last_spike_direction = None;
        }

        let bounded_residual = residual.clamp(-threshold_ms, threshold_ms);
        let alpha = frame_ms.min(FRAME_PACING_LIVE_SAMPLE_MAX_MS)
            / (FRAME_PACING_SPIKE_BASELINE_TIME_MS + frame_ms.min(FRAME_PACING_LIVE_SAMPLE_MAX_MS));
        self.baseline_ms += bounded_residual * alpha;
        let bounded_noise = residual.abs().min(threshold_ms);
        self.baseline_noise_ms += (bounded_noise - self.baseline_noise_ms) * alpha;
        self.baseline_samples = self.baseline_samples.saturating_add(1);
    }

    pub(super) fn record_spike_event(&mut self, frame_ms: f32, delta_ms: f32) {
        let direction = if delta_ms >= 0.0 {
            SpikeDirection::Slow
        } else {
            SpikeDirection::Fast
        };
        let severity = SpikeSeverity::from_excursion(delta_ms.abs(), self.baseline_ms);
        let mut event = FrameSpikeEvent {
            session_time_ms: self.session_elapsed_ms,
            age_ms: 0.0,
            frame_ms,
            baseline_ms: self.baseline_ms,
            delta_ms,
            direction,
            severity,
        };
        if self.last_spike_direction == Some(direction) && self.spike_count > 0 {
            let last_index =
                (self.spike_next_index + FRAME_PACING_SPIKE_MEMORY - 1) % FRAME_PACING_SPIKE_MEMORY;
            let previous = self.spike_events[last_index];
            if previous.delta_ms.abs() > event.delta_ms.abs() {
                event.frame_ms = previous.frame_ms;
                event.baseline_ms = previous.baseline_ms;
                event.delta_ms = previous.delta_ms;
                event.severity = previous.severity;
            }
            self.spike_events[last_index] = event;
            self.update_session_spike_extreme(event);
            return;
        }

        match direction {
            SpikeDirection::Slow => {
                self.total_slow_spikes = self.total_slow_spikes.saturating_add(1);
            }
            SpikeDirection::Fast => {
                self.total_fast_spikes = self.total_fast_spikes.saturating_add(1);
            }
        }
        self.update_session_spike_extreme(event);
        self.spike_events[self.spike_next_index] = event;
        self.spike_next_index = (self.spike_next_index + 1) % FRAME_PACING_SPIKE_MEMORY;
        self.spike_count = (self.spike_count + 1).min(FRAME_PACING_SPIKE_MEMORY);
    }

    fn update_session_spike_extreme(&mut self, event: FrameSpikeEvent) {
        let direction = event.direction;
        let session_largest = match direction {
            SpikeDirection::Slow => &mut self.largest_slow_spike,
            SpikeDirection::Fast => &mut self.largest_fast_spike,
        };
        if session_largest.is_none_or(|largest| event.delta_ms.abs() > largest.delta_ms.abs()) {
            *session_largest = Some(event);
        }
    }

    pub(super) fn copy_chronological_samples(
        &self,
        output: &mut [f32; FRAME_PACING_HISTORY],
    ) -> usize {
        if self.count == FRAME_PACING_HISTORY {
            let tail_count = FRAME_PACING_HISTORY - self.next_index;
            output[..tail_count].copy_from_slice(&self.samples[self.next_index..]);
            output[tail_count..].copy_from_slice(&self.samples[..self.next_index]);
        } else {
            output[..self.count].copy_from_slice(&self.samples[..self.count]);
        }
        self.count
    }

    fn copy_recent_samples(&self, output: &mut [f32; FRAME_PACING_HISTORY]) -> usize {
        let chronological_count = self.copy_chronological_samples(output);
        let mut start = chronological_count;
        let mut elapsed_ms = 0.0f64;
        while start > 0 {
            let sample_ms = f64::from(output[start - 1]);
            if start < chronological_count
                && elapsed_ms + sample_ms > f64::from(FRAME_PACING_WINDOW_MS)
            {
                break;
            }
            start -= 1;
            elapsed_ms += sample_ms;
        }
        let recent_count = chronological_count - start;
        output.copy_within(start..chronological_count, 0);
        recent_count
    }

    fn copy_latest_chart_samples(&self, output: &mut [f32; FRAME_PACING_CHART_POINTS]) -> usize {
        let count = self.count.min(FRAME_PACING_CHART_POINTS);
        let first = (self.next_index + FRAME_PACING_HISTORY - count) % FRAME_PACING_HISTORY;
        for (index, output_sample) in output[..count].iter_mut().enumerate() {
            *output_sample = self.samples[(first + index) % FRAME_PACING_HISTORY];
        }
        count
    }

    fn calculate_snapshot(&self) -> FramePacingSnapshot {
        let mut samples = [0.0; FRAME_PACING_HISTORY];
        let sample_count = self.copy_recent_samples(&mut samples);
        let active_samples = &samples[..sample_count];
        let average_ms = if sample_count == 0 {
            0.0
        } else {
            (active_samples
                .iter()
                .map(|sample| f64::from(*sample))
                .sum::<f64>()
                / sample_count as f64) as f32
        };
        let history_seconds = active_samples
            .iter()
            .map(|sample| f64::from(*sample) * 0.001)
            .sum::<f64>() as f32;

        let mut histogram = [0u16; FRAME_PACING_HISTOGRAM_BINS];
        fill_frame_time_histogram(active_samples, &mut histogram);
        let p50_ms = histogram_percentile(active_samples, &histogram, 0.50);
        let p95_ms = histogram_percentile(active_samples, &histogram, 0.95);
        let p99_ms = histogram_percentile(active_samples, &histogram, 0.99);
        let worst_ms = active_samples
            .iter()
            .copied()
            .max_by(f32::total_cmp)
            .unwrap_or(0.0);

        let mut derived_samples = [0.0f32; FRAME_PACING_HISTORY];
        histogram.fill(0);
        for (index, sample) in active_samples.iter().enumerate() {
            derived_samples[index] = (*sample - p50_ms).abs();
        }
        let active_deviations = &derived_samples[..sample_count];
        fill_frame_time_histogram(active_deviations, &mut histogram);
        let median_absolute_deviation_ms =
            histogram_percentile(active_deviations, &histogram, 0.50);

        let jitter_ms = if sample_count > 1 {
            histogram.fill(0);
            for (index, pair) in active_samples.windows(2).enumerate() {
                derived_samples[index] = (pair[1] - pair[0]).abs();
            }
            let delta_count = sample_count - 1;
            let active_deltas = &derived_samples[..delta_count];
            fill_frame_time_histogram(active_deltas, &mut histogram);
            histogram_percentile(active_deltas, &histogram, 0.95)
        } else {
            0.0
        };
        let budget_60_hits = active_samples
            .iter()
            .filter(|sample| **sample <= FRAME_BUDGET_60_MS)
            .count();
        let budget_30_hits = active_samples
            .iter()
            .filter(|sample| **sample <= FRAME_BUDGET_30_MS)
            .count();
        let budget_percent = |hits: usize| {
            if sample_count == 0 {
                0.0
            } else {
                hits as f32 * 100.0 / sample_count as f32
            }
        };
        let scale_max = frame_pacing_chart_scale(p99_ms);
        let off_scale_samples = active_samples
            .iter()
            .filter(|sample| **sample > scale_max)
            .count();
        let mut chart_samples = [0.0; FRAME_PACING_CHART_POINTS];
        let chart_count = copy_latest_frame_times(active_samples, &mut chart_samples);

        FramePacingSnapshot {
            fps: fps_from_ms(self.smoothed_ms),
            live_ms: self.smoothed_ms,
            average_ms,
            average_fps: fps_from_ms(average_ms),
            one_percent_low_fps: fps_from_ms(p99_ms),
            p50_ms,
            p95_ms,
            p99_ms,
            worst_ms,
            jitter_ms,
            median_absolute_deviation_ms,
            _reserved_baseline: 0.0,
            history_seconds,
            budget_60_hit_percent: budget_percent(budget_60_hits),
            budget_30_hit_percent: budget_percent(budget_30_hits),
            scale_max,
            off_scale_samples,
            sample_count,
            _rejected_intervals: self.rejected_intervals,
            chart_count,
            chart_samples,
            spikes: self.spike_summary(),
        }
    }

    #[cfg(test)]
    pub(super) fn snapshot(&self) -> FramePacingSnapshot {
        self.published.clone()
    }

    pub(super) fn snapshot_for_ui(&mut self) -> FramePacingSnapshot {
        let mut captured = [0.0f32; FRAME_PACING_HISTORY];
        let captured_count =
            copy_continuous_present_samples(&mut self.continuous_cursor, &mut captured);
        for frame_ms in &captured[..captured_count] {
            self.capture_sample(*frame_ms);
        }
        self.rejected_intervals = CONTINUOUS_PRESENT_REJECTED.load(Ordering::Relaxed);
        if self.count > 0
            && (self.published.sample_count == 0
                || self.display_elapsed_ms >= FRAME_PACING_AGGREGATE_UPDATE_INTERVAL_MS as f32)
        {
            self.publish_snapshot();
        }

        let mut snapshot = self.published.clone();
        snapshot.live_ms = self.smoothed_ms;
        snapshot.fps = fps_from_ms(self.smoothed_ms);
        snapshot.replace_chart_with_recent_raw(self);
        snapshot
    }

    fn copy_spike_events(
        &self,
        output: &mut [FrameSpikeEvent; FRAME_PACING_SPIKE_MEMORY],
    ) -> usize {
        if self.spike_count == FRAME_PACING_SPIKE_MEMORY {
            let tail_count = FRAME_PACING_SPIKE_MEMORY - self.spike_next_index;
            output[..tail_count].copy_from_slice(&self.spike_events[self.spike_next_index..]);
            output[tail_count..].copy_from_slice(&self.spike_events[..self.spike_next_index]);
        } else {
            output[..self.spike_count].copy_from_slice(&self.spike_events[..self.spike_count]);
        }
        self.spike_count
    }

    pub(super) fn spike_summary(&self) -> FrameSpikeSummary {
        let mut events = [FrameSpikeEvent::default(); FRAME_PACING_SPIKE_MEMORY];
        let event_count = self.copy_spike_events(&mut events);
        let retained = &events[..event_count];
        let latest = retained.last().copied().map(|event| {
            event.with_age((self.session_elapsed_ms - event.session_time_ms).max(0.0) as f32)
        });
        let with_current_age = |event: FrameSpikeEvent| {
            event.with_age((self.session_elapsed_ms - event.session_time_ms).max(0.0) as f32)
        };
        let slow_period = detect_spike_periodicity(retained, SpikeDirection::Slow);
        let fast_period = detect_spike_periodicity(retained, SpikeDirection::Fast);
        let periodic = match (slow_period, fast_period) {
            (Some(slow), Some(fast)) => {
                Some(if slow.confidence_percent >= fast.confidence_percent {
                    slow
                } else {
                    fast
                })
            }
            (Some(period), None) | (None, Some(period)) => Some(period),
            (None, None) => None,
        };

        FrameSpikeSummary {
            total_slow: self.total_slow_spikes,
            total_fast: self.total_fast_spikes,
            latest,
            largest_slow: self.largest_slow_spike.map(with_current_age),
            largest_fast: self.largest_fast_spike.map(with_current_age),
            periodic,
        }
    }
}

pub(super) fn copy_latest_frame_times(
    samples: &[f32],
    output: &mut [f32; FRAME_PACING_CHART_POINTS],
) -> usize {
    let count = samples.len().min(FRAME_PACING_CHART_POINTS);
    output[..count].copy_from_slice(&samples[samples.len() - count..]);
    count
}

pub(super) fn frame_pacing_chart_scale(p99_ms: f32) -> f32 {
    if p99_ms <= 28.0 {
        FRAME_PACING_CHART_MIN_SCALE_MS
    } else if p99_ms <= 42.0 {
        50.0
    } else if p99_ms <= 65.0 {
        75.0
    } else {
        100.0
    }
}

fn frame_spike_threshold_ms(baseline_ms: f32, baseline_noise_ms: f32) -> f32 {
    FRAME_PACING_SPIKE_MIN_DELTA_MS
        .max(baseline_ms * FRAME_PACING_SPIKE_RELATIVE_DELTA)
        .max(baseline_noise_ms * FRAME_PACING_SPIKE_NOISE_MULTIPLIER)
}

fn fill_frame_time_histogram(samples: &[f32], histogram: &mut [u16; FRAME_PACING_HISTOGRAM_BINS]) {
    for sample in samples {
        increment_histogram(histogram, *sample);
    }
}

fn increment_histogram(histogram: &mut [u16; FRAME_PACING_HISTOGRAM_BINS], value_ms: f32) {
    let index = ((value_ms.max(0.0) / FRAME_PACING_HISTOGRAM_BIN_MS) as usize)
        .min(FRAME_PACING_HISTOGRAM_BINS - 1);
    histogram[index] = histogram[index].saturating_add(1);
}

fn histogram_percentile(
    samples: &[f32],
    histogram: &[u16; FRAME_PACING_HISTOGRAM_BINS],
    percentile: f32,
) -> f32 {
    let sample_count = samples.len();
    if sample_count == 0 {
        return 0.0;
    }
    let rank = (percentile.clamp(0.0, 1.0) * sample_count as f32)
        .ceil()
        .max(1.0) as usize;
    let mut cumulative = 0usize;
    for (index, count) in histogram.iter().enumerate() {
        cumulative += usize::from(*count);
        if cumulative >= rank {
            if index == FRAME_PACING_HISTOGRAM_BINS - 1 {
                let before_overflow = cumulative - usize::from(*count);
                let overflow_rank = rank - before_overflow - 1;
                let overflow_start_ms = index as f32 * FRAME_PACING_HISTOGRAM_BIN_MS;
                let mut overflow = [0.0f32; FRAME_PACING_HISTORY];
                let mut overflow_count = 0usize;
                for sample in samples {
                    if *sample >= overflow_start_ms {
                        overflow[overflow_count] = *sample;
                        overflow_count += 1;
                    }
                }
                let (_, selected, _) = overflow[..overflow_count]
                    .select_nth_unstable_by(overflow_rank, f32::total_cmp);
                return *selected;
            }
            return index as f32 * FRAME_PACING_HISTOGRAM_BIN_MS;
        }
    }
    (FRAME_PACING_HISTOGRAM_BINS - 1) as f32 * FRAME_PACING_HISTOGRAM_BIN_MS
}

fn fps_from_ms(frame_ms: f32) -> f32 {
    if frame_ms > 0.001 {
        1_000.0 / frame_ms
    } else {
        0.0
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum SpikeDirection {
    #[default]
    Slow,
    Fast,
}

impl SpikeDirection {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Slow => "SLOW",
            Self::Fast => "FAST",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum SpikeSeverity {
    #[default]
    Notice,
    Major,
    Severe,
}

impl SpikeSeverity {
    fn from_excursion(delta_ms: f32, baseline_ms: f32) -> Self {
        let relative = if baseline_ms > f32::EPSILON {
            delta_ms / baseline_ms
        } else {
            0.0
        };
        if delta_ms >= 50.0 || relative >= 2.0 {
            Self::Severe
        } else if delta_ms >= FRAME_BUDGET_60_MS || relative >= 0.75 {
            Self::Major
        } else {
            Self::Notice
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct FrameSpikeEvent {
    session_time_ms: f64,
    pub(super) age_ms: f32,
    pub(super) frame_ms: f32,
    pub(super) baseline_ms: f32,
    pub(super) delta_ms: f32,
    pub(super) direction: SpikeDirection,
    severity: SpikeSeverity,
}

impl FrameSpikeEvent {
    fn with_age(mut self, age_ms: f32) -> Self {
        self.age_ms = age_ms;
        self
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SpikePeriodicity {
    pub(super) direction: SpikeDirection,
    pub(super) interval_ms: f32,
    // Keep the early runtime owner layout after removing the snapshot value.
    _reserved_spread: f32,
    confidence_percent: f32,
    pub(super) repeats: usize,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct FrameSpikeSummary {
    pub(super) total_slow: u32,
    pub(super) total_fast: u32,
    pub(super) latest: Option<FrameSpikeEvent>,
    pub(super) largest_slow: Option<FrameSpikeEvent>,
    pub(super) largest_fast: Option<FrameSpikeEvent>,
    pub(super) periodic: Option<SpikePeriodicity>,
}

fn detect_spike_periodicity(
    events: &[FrameSpikeEvent],
    direction: SpikeDirection,
) -> Option<SpikePeriodicity> {
    let mut times = [0.0f64; 17];
    let mut time_count = 0usize;
    for event in events
        .iter()
        .rev()
        .filter(|event| event.direction == direction)
        .take(times.len())
    {
        times[time_count] = event.session_time_ms;
        time_count += 1;
    }
    if time_count < 4 {
        return None;
    }
    times[..time_count].reverse();

    let mut intervals = [0.0f32; 16];
    let interval_count = time_count - 1;
    for index in 0..interval_count {
        intervals[index] = (times[index + 1] - times[index]) as f32;
    }
    let median = median_in_place(&mut intervals, interval_count);
    if median < 100.0 {
        return None;
    }

    let tolerance_ms = (median * 0.15).max(25.0);
    let mut inlier_count = 0usize;
    let mut sum = 0.0f64;
    for interval in &intervals[..interval_count] {
        if (*interval - median).abs() <= tolerance_ms {
            inlier_count += 1;
            sum += f64::from(*interval);
        }
    }
    if inlier_count < 3 || inlier_count * 4 < interval_count * 3 {
        return None;
    }

    let mean = (sum / inlier_count as f64) as f32;
    let mut variance = 0.0f64;
    for interval in &intervals[..interval_count] {
        if (*interval - median).abs() <= tolerance_ms {
            let delta = f64::from(*interval - mean);
            variance += delta * delta;
        }
    }
    let spread_ms = (variance / inlier_count as f64).sqrt() as f32;
    let regularity = (1.0 - spread_ms / mean.max(1.0)).clamp(0.0, 1.0);
    let coverage = inlier_count as f32 / interval_count as f32;

    Some(SpikePeriodicity {
        direction,
        interval_ms: mean,
        _reserved_spread: 0.0,
        confidence_percent: regularity * coverage * 100.0,
        repeats: inlier_count + 1,
    })
}

fn median_in_place(values: &mut [f32], count: usize) -> f32 {
    if count == 0 {
        return 0.0;
    }
    let middle = count / 2;
    let (_, median, _) = values[..count].select_nth_unstable_by(middle, f32::total_cmp);
    *median
}

#[derive(Clone)]
pub(super) struct FramePacingSnapshot {
    pub(super) fps: f32,
    pub(super) live_ms: f32,
    pub(super) average_ms: f32,
    pub(super) average_fps: f32,
    pub(super) one_percent_low_fps: f32,
    pub(super) p50_ms: f32,
    pub(super) p95_ms: f32,
    pub(super) p99_ms: f32,
    pub(super) worst_ms: f32,
    pub(super) jitter_ms: f32,
    pub(super) median_absolute_deviation_ms: f32,
    // FramePacingSnapshot is embedded in the pre-DeferredInit runtime owner.
    _reserved_baseline: f32,
    pub(super) history_seconds: f32,
    pub(super) budget_60_hit_percent: f32,
    pub(super) budget_30_hit_percent: f32,
    pub(super) scale_max: f32,
    pub(super) off_scale_samples: usize,
    pub(super) sample_count: usize,
    // The offline frame-pacing tests inspect rejected presentation intervals.
    pub(super) _rejected_intervals: u32,
    chart_count: usize,
    chart_samples: [f32; FRAME_PACING_CHART_POINTS],
    pub(super) spikes: FrameSpikeSummary,
}

impl Default for FramePacingSnapshot {
    fn default() -> Self {
        Self {
            fps: 0.0,
            live_ms: 0.0,
            average_ms: 0.0,
            average_fps: 0.0,
            one_percent_low_fps: 0.0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            worst_ms: 0.0,
            jitter_ms: 0.0,
            median_absolute_deviation_ms: 0.0,
            _reserved_baseline: 0.0,
            history_seconds: 0.0,
            budget_60_hit_percent: 0.0,
            budget_30_hit_percent: 0.0,
            scale_max: FRAME_PACING_CHART_MIN_SCALE_MS,
            off_scale_samples: 0,
            sample_count: 0,
            _rejected_intervals: 0,
            chart_count: 0,
            chart_samples: [0.0; FRAME_PACING_CHART_POINTS],
            spikes: FrameSpikeSummary::default(),
        }
    }
}

impl FramePacingSnapshot {
    pub(super) fn samples(&self) -> &[f32] {
        &self.chart_samples[..self.chart_count]
    }

    fn replace_chart_with_recent_raw(&mut self, pacing: &FramePacing) {
        self.chart_count = pacing.copy_latest_chart_samples(&mut self.chart_samples);
        self.scale_max = frame_pacing_chart_scale(self.p99_ms);
        self.off_scale_samples = self
            .samples()
            .iter()
            .filter(|sample| **sample > self.scale_max)
            .count();
    }
}

#[cfg(test)]
#[path = "tests/frame_pacing_tests.rs"]
mod frame_pacing_tests;
