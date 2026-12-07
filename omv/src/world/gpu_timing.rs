//! Device-owned GPU samples for the workbench and logger. Queries are issued on
//! the render thread and retired at Present without flushing the command queue.
//! A full ring drops measurements. Reset and disarming release the query owner.

use libpsycho::os::windows::{
    directx9::{Device9Ref, Direct3DResult, GpuTimer9},
    winapi::get_current_thread_id,
};
use std::{
    collections::VecDeque,
    fmt::Write as _,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};

/// Render transactions timed by the session profiler.
#[derive(Clone, Copy)]
pub(crate) enum GpuPass {
    ShadowMaps,
    ShadowComposite,
    Atmosphere,
    AmbientOcclusion,
    DepthOfField,
    TemporalAa,
    SpatialAa,
    FinalColor,
    Sunshafts,
    MotionBlur,
    ExternalShaders,
}

impl GpuPass {
    pub(crate) const ALL: [Self; Self::COUNT] = [
        Self::ShadowMaps,
        Self::ShadowComposite,
        Self::Atmosphere,
        Self::AmbientOcclusion,
        Self::DepthOfField,
        Self::TemporalAa,
        Self::SpatialAa,
        Self::FinalColor,
        Self::Sunshafts,
        Self::MotionBlur,
        Self::ExternalShaders,
    ];
    const COUNT: usize = Self::ExternalShaders as usize + 1;
    const LABELS: [&str; Self::COUNT] = [
        "shadow_maps",
        "shadow_composite",
        "atmosphere",
        "ambient_occlusion",
        "depth_of_field",
        "temporal_aa",
        "spatial_aa",
        "final_color",
        "sunshafts",
        "motion_blur",
        "external_shaders",
    ];
}

const RING_SIZE: usize = GpuPass::COUNT * 2;
const SAMPLE_FRAMES: u32 = 8;
const REPORT_FRAMES: u32 = 120;
pub(crate) const GPU_CHART_SAMPLES: usize = 120;

/// Controls where completed intervals are published.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Capture {
    #[default]
    Off,
    Log,
    Live,
}

/// Completed sampled-frame history. Omitted passes submitted no intervals.
pub(crate) enum GpuChart<'a> {
    Waiting,
    Unsupported,
    History(&'a VecDeque<GpuChartSample>),
}

pub(crate) struct GpuChartSample {
    pub(crate) epoch: u32,
    pub(crate) milliseconds: [Option<f32>; GpuPass::COUNT],
}

pub(super) fn sample_due(epoch: u32) -> bool {
    epoch.is_multiple_of(SAMPLE_FRAMES)
}

static PROFILER: GpuProfiler = GpuProfiler {
    has_owner: AtomicBool::new(false),
    owner: Mutex::new(None),
};

/// Queue a timing interval on the device and thread that own the query ring.
pub(super) fn begin(
    device: &Device9Ref<'_>,
    pass: GpuPass,
    epoch: u32,
    capture: Capture,
) -> Option<GpuSpan<'static>> {
    PROFILER.begin(
        device,
        crate::lifecycle::d3d_device_generation(),
        pass,
        epoch,
        capture,
    )
}

/// Admit the source frame and retire any ready intervals at the present boundary.
pub(super) fn finish_frame(device: Option<Device9Ref<'_>>, epoch: u32, capture: Capture) {
    PROFILER.finish_frame(
        device,
        crate::lifecycle::d3d_device_generation(),
        epoch,
        capture,
    );
}

pub(super) fn with_live_chart<R>(epoch: u32, display: impl FnOnce(GpuChart<'_>) -> R) -> R {
    PROFILER.with_live_chart(epoch, display)
}

/// Release queries before native Reset or when the session ends.
pub(super) fn release() -> bool {
    PROFILER.release()
}

/// Retry deferred disarm cleanup without locking during steady pass-through.
pub(super) fn release_if_owned() {
    if PROFILER.has_owner.load(Ordering::Acquire) {
        PROFILER.release();
    }
}

struct GpuProfiler {
    has_owner: AtomicBool,
    owner: Mutex<Option<Box<QueryOwner>>>,
}

impl GpuProfiler {
    fn begin(
        &self,
        device: &Device9Ref<'_>,
        generation: u32,
        pass: GpuPass,
        epoch: u32,
        capture: Capture,
    ) -> Option<GpuSpan<'_>> {
        let mut owner = self.owner.try_lock().ok()?;
        let slot_index = owner.as_mut()?.begin(device, generation, epoch, capture)?;
        Some(GpuSpan {
            owner,
            slot_index,
            sample: Pending {
                pass,
                epoch,
                capture,
                sealed: false,
            },
        })
    }

    fn finish_frame(
        &self,
        device: Option<Device9Ref<'_>>,
        generation: u32,
        epoch: u32,
        capture: Capture,
    ) {
        let Some(device) = device else {
            self.release();
            return;
        };
        let Ok(mut owner) = self.owner.try_lock() else {
            return;
        };
        if owner.as_ref().is_some_and(|entry| !entry.on_owner_thread()) {
            return;
        }
        if owner
            .as_ref()
            .is_some_and(|entry| !entry.matches(&device, generation))
        {
            *owner = None;
            self.has_owner.store(false, Ordering::Release);
        }
        if owner.is_none() && capture != Capture::Off {
            *owner = Some(Box::new(QueryOwner::new(&device, generation)));
            self.has_owner.store(true, Ordering::Release);
        }
        if let Some(owner) = owner.as_mut() {
            owner.finish_frame(epoch, capture);
        }
    }

    fn with_live_chart<R>(&self, epoch: u32, display: impl FnOnce(GpuChart<'_>) -> R) -> R {
        let owner = self.owner.try_lock().ok();
        let chart = owner
            .as_deref()
            .and_then(Option::as_ref)
            .map_or(GpuChart::Waiting, |owner| owner.live_chart(epoch));
        display(chart)
    }

    fn release(&self) -> bool {
        let Ok(mut owner) = self.owner.try_lock() else {
            return false;
        };
        if owner.as_ref().is_some_and(|entry| !entry.on_owner_thread()) {
            return false;
        }
        *owner = None;
        self.has_owner.store(false, Ordering::Release);
        true
    }
}

struct QueryOwner {
    device: usize,
    generation: u32,
    thread: u32,
    slots: Box<[QuerySlot]>,
    totals: [PassTotal; GpuPass::COUNT],
    baseline_frames: u32,
    dropped: u32,
    dropped_epoch: Option<u32>,
    capture: Capture,
    live_frame: Option<LiveFrame>,
    live_history: VecDeque<GpuChartSample>,
}

// SAFETY: the mutex excludes concurrent access. Creation, Issue, GetData and
// release are restricted to the recorded render thread. A live span holds the
// non-Send mutex guard through End, so Reset cannot release an active query.
unsafe impl Send for QueryOwner {}

impl QueryOwner {
    fn new(device: &Device9Ref<'_>, generation: u32) -> Self {
        let slots = match Self::new_slots(device) {
            Ok(slots) => slots,
            Err(error) => {
                log::info!("[GRAPHICS PERF GPU] timestamps unavailable on this device ({error})");
                Box::default()
            }
        };
        Self {
            device: device.as_raw() as usize,
            generation,
            thread: get_current_thread_id(),
            slots,
            totals: Default::default(),
            baseline_frames: 0,
            dropped: 0,
            dropped_epoch: None,
            capture: Capture::Off,
            live_frame: None,
            live_history: VecDeque::with_capacity(GPU_CHART_SAMPLES),
        }
    }

    fn new_slots(device: &Device9Ref<'_>) -> Direct3DResult<Box<[QuerySlot]>> {
        let mut slots = Vec::with_capacity(RING_SIZE);
        for _ in 0..RING_SIZE {
            slots.push(QuerySlot {
                timer: GpuTimer9::new(device)?,
                pending: None,
            });
        }
        Ok(slots.into_boxed_slice())
    }

    fn on_owner_thread(&self) -> bool {
        self.thread == get_current_thread_id()
    }

    fn matches(&self, device: &Device9Ref<'_>, generation: u32) -> bool {
        self.device == device.as_raw() as usize
            && self.generation == generation
            && self.on_owner_thread()
    }

    fn begin(
        &mut self,
        device: &Device9Ref<'_>,
        generation: u32,
        epoch: u32,
        capture: Capture,
    ) -> Option<usize> {
        if self.slots.is_empty() || !self.matches(device, generation) {
            return None;
        }
        if capture == Capture::Live && self.live_frame.is_some() {
            return None;
        }
        if let Some(index) = self.slots.iter().position(|slot| slot.pending.is_none())
            && self.slots[index].timer.begin().is_ok()
        {
            return Some(index);
        }
        self.note_dropped(epoch, capture);
        None
    }

    fn end(&mut self, index: usize, sample: Pending) {
        let slot = &mut self.slots[index];
        if slot.timer.end().is_ok() {
            slot.pending = Some(sample);
        } else {
            self.note_dropped(sample.epoch, sample.capture);
        }
    }

    fn note_dropped(&mut self, epoch: u32, capture: Capture) {
        if capture == Capture::Log {
            self.dropped += 1;
        } else if capture == Capture::Live {
            self.dropped_epoch = Some(epoch);
        }
    }

    fn live_chart(&self, epoch: u32) -> GpuChart<'_> {
        if self.slots.is_empty() {
            return GpuChart::Unsupported;
        }
        if self
            .live_history
            .back()
            .is_none_or(|frame| epoch.wrapping_sub(frame.epoch) > 3 * SAMPLE_FRAMES)
        {
            return GpuChart::Waiting;
        }
        GpuChart::History(&self.live_history)
    }

    fn finish_frame(&mut self, epoch: u32, capture: Capture) {
        if capture != Capture::Live {
            self.live_frame = None;
            self.live_history.clear();
        } else if self.capture == Capture::Live && self.live_frame.is_none() && sample_due(epoch) {
            self.live_frame = (self.dropped_epoch != Some(epoch)).then(|| LiveFrame {
                epoch,
                milliseconds: [None; GpuPass::COUNT],
                valid: true,
            });
        }
        self.capture = capture;
        for slot in &mut self.slots {
            let Some(sample) = slot.pending.as_mut() else {
                continue;
            };
            if sample.epoch == epoch {
                sample.sealed = sample.capture == capture;
                // The engine presents after this callback. Poll old intervals
                // only, once the engine has had a chance to submit them.
                continue;
            }
            let result = slot.timer.poll_seconds(false);
            let live = self
                .live_frame
                .as_mut()
                .filter(|frame| frame.epoch == sample.epoch);
            match result {
                Ok(None) => continue,
                Ok(Some(seconds)) if sample.sealed && sample.capture == Capture::Log => {
                    let total = &mut self.totals[sample.pass as usize];
                    total.seconds += seconds;
                    total.count += 1;
                }
                Err(_) if sample.sealed && sample.capture == Capture::Log => self.dropped += 1,
                _ => {}
            }
            if sample.sealed
                && sample.capture == Capture::Live
                && let Some(frame) = live
            {
                match result {
                    Ok(Some(seconds)) => {
                        let elapsed = frame.milliseconds[sample.pass as usize].get_or_insert(0.0);
                        *elapsed += (seconds * 1000.0) as f32;
                    }
                    _ => frame.valid = false,
                }
            }
            slot.pending = None;
        }
        self.publish_live_frame();
        self.baseline_frames += u32::from(capture == Capture::Log);
        if self.baseline_frames == REPORT_FRAMES {
            self.report();
        }
    }

    fn publish_live_frame(&mut self) {
        if self.live_frame.as_ref().is_some_and(|frame| {
            self.slots.iter().any(|slot| {
                slot.pending
                    .as_ref()
                    .is_some_and(|sample| sample.epoch == frame.epoch)
            })
        }) {
            return;
        }
        if let Some(frame) = self.live_frame.take().filter(|frame| frame.valid) {
            if self.live_history.len() == GPU_CHART_SAMPLES {
                self.live_history.pop_front();
            }
            self.live_history.push_back(GpuChartSample {
                epoch: frame.epoch,
                milliseconds: frame.milliseconds,
            });
        }
    }

    fn report(&mut self) {
        let mut line = String::new();
        for (label, total) in GpuPass::LABELS
            .into_iter()
            .zip(core::mem::take(&mut self.totals))
        {
            if total.count > 0 {
                let mean_ms = total.seconds * 1000.0 / f64::from(total.count);
                let _ = write!(line, " {label}={mean_ms:.3}ms/{}", total.count);
            }
        }
        let dropped = core::mem::take(&mut self.dropped);
        self.baseline_frames = 0;
        if !line.is_empty() || dropped > 0 {
            log::info!("[GRAPHICS PERF GPU] baseline mean_ms/samples{line} dropped={dropped}");
        }
    }
}

/// Ends the GPU interval on scope exit and makes it eligible for polling.
#[must_use]
pub(crate) struct GpuSpan<'a> {
    owner: MutexGuard<'a, Option<Box<QueryOwner>>>,
    slot_index: usize,
    sample: Pending,
}

impl Drop for GpuSpan<'_> {
    fn drop(&mut self) {
        if let Some(owner) = self.owner.as_mut() {
            owner.end(self.slot_index, self.sample);
        }
    }
}

#[derive(Clone, Copy)]
struct Pending {
    pass: GpuPass,
    epoch: u32,
    capture: Capture,
    sealed: bool,
}

struct LiveFrame {
    epoch: u32,
    milliseconds: [Option<f32>; GpuPass::COUNT],
    valid: bool,
}

struct QuerySlot {
    timer: GpuTimer9,
    pending: Option<Pending>,
}

#[derive(Default)]
struct PassTotal {
    seconds: f64,
    count: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use libpsycho::os::windows::{
        directx9::{D3DCLEAR_TARGET, D3DDEVTYPE_HAL, create_direct3d9},
        winapi::get_desktop_window,
    };
    use std::time::{Duration, Instant};

    #[test]
    fn gpu_ring_retires_real_intervals_and_discards_unclean_frames() {
        let d3d = create_direct3d9().unwrap();
        let window = get_desktop_window().unwrap();
        let device_owner = d3d
            .create_windowed_device(window, 64, 48, D3DDEVTYPE_HAL)
            .unwrap();
        let device = device_owner.as_ref();
        let profiler = GpuProfiler {
            has_owner: AtomicBool::new(false),
            owner: Mutex::new(None),
        };
        let clean_pass = GpuPass::Atmosphere;
        let unclean_pass = GpuPass::DepthOfField;
        let submit = |epoch, pass, index| {
            let _gpu = profiler
                .begin(&device, 1, pass, epoch, Capture::Log)
                .expect("query slot");
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, 0xff000000 | index, 1.0, 0)
                .unwrap();
        };

        assert!(
            profiler
                .begin(&device, 1, clean_pass, 1, Capture::Log)
                .is_none()
        );
        profiler.finish_frame(Some(device), 1, 1, Capture::Log);
        device.begin_scene().unwrap();
        submit(2, unclean_pass, 1);
        profiler.finish_frame(Some(device), 1, 2, Capture::Off);
        for index in 1..RING_SIZE {
            submit(3, clean_pass, index as u32 + 1);
        }
        assert!(
            profiler
                .begin(&device, 1, clean_pass, 3, Capture::Log)
                .is_none()
        );
        profiler.finish_frame(Some(device), 1, 3, Capture::Log);
        device.end_scene().unwrap();
        device.present().unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            profiler.finish_frame(Some(device), 1, 4, Capture::Off);
            let state = profiler.owner.lock().unwrap();
            let ring = state.as_ref().unwrap();
            if ring.slots.iter().all(|slot| slot.pending.is_none()) {
                let clean = &ring.totals[clean_pass as usize];
                assert_eq!(clean.count as usize, RING_SIZE - 1);
                assert!(clean.seconds.is_finite() && clean.seconds > 0.0);
                assert_eq!(ring.totals[unclean_pass as usize].count, 0);
                assert_eq!(ring.dropped, 1);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "D3D9 never returned the queued timestamps"
            );
            drop(state);
            std::thread::yield_now();
        }

        device.begin_scene().unwrap();
        submit(5, clean_pass, 50);
        device.end_scene().unwrap();
        let mut parameters = device.presentation_parameters().unwrap();
        assert!(profiler.release());
        assert!(
            profiler
                .begin(&device, 1, clean_pass, 5, Capture::Log)
                .is_none()
        );
        parameters.BackBufferWidth = 80;
        // The test owns the device and released its outstanding query objects.
        unsafe { device.reset(&mut parameters) }.expect("Reset with a retired query ring");
        profiler.finish_frame(Some(device), 2, 6, Capture::Log);
        assert!(
            profiler
                .begin(&device, 1, clean_pass, 7, Capture::Log)
                .is_none()
        );
        assert!(
            profiler
                .begin(&device, 2, clean_pass, 7, Capture::Log)
                .is_some()
        );
        assert!(profiler.release());
    }

    #[test]
    fn live_gpu_chart_clears_an_effect_on_the_next_sample_without_its_draw() {
        let d3d = create_direct3d9().unwrap();
        let window = get_desktop_window().unwrap();
        let device_owner = d3d
            .create_windowed_device(window, 64, 48, D3DDEVTYPE_HAL)
            .unwrap();
        let device = device_owner.as_ref();
        let profiler = GpuProfiler {
            has_owner: AtomicBool::new(false),
            owner: Mutex::new(None),
        };
        profiler.finish_frame(Some(device), 1, 7, Capture::Live);
        let waiting =
            |epoch| profiler.with_live_chart(epoch, |chart| matches!(chart, GpuChart::Waiting));
        assert!(waiting(7));
        let draw = |pass, color| {
            let _sample = profiler.begin(&device, 1, pass, 8, Capture::Live).unwrap();
            device
                .clear_attachments(D3DCLEAR_TARGET as u32, color, 1.0, 0)
                .unwrap();
        };
        device.begin_scene().unwrap();
        draw(GpuPass::Atmosphere, 0xff123456);
        draw(GpuPass::DepthOfField, 0xff654321);
        device.end_scene().unwrap();
        profiler.finish_frame(Some(device), 1, 8, Capture::Live);
        assert!(waiting(8));
        device.present().unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            profiler.finish_frame(Some(device), 1, 9, Capture::Live);
            let latest = profiler.with_live_chart(9, |chart| match chart {
                GpuChart::History(history) => history.back().map(|frame| frame.milliseconds),
                _ => None,
            });
            if let Some(values) = latest {
                for pass in [GpuPass::Atmosphere, GpuPass::DepthOfField] {
                    assert!(
                        values[pass as usize].is_some_and(|value| value.is_finite() && value > 0.0)
                    );
                }
                assert_eq!(values[GpuPass::ShadowMaps as usize], None);
                break;
            }
            assert!(
                Instant::now() < deadline,
                "GPU did not retire the live frame"
            );
            std::thread::yield_now();
        }
        profiler.finish_frame(Some(device), 1, 16, Capture::Live);
        profiler.with_live_chart(16, |chart| {
            let GpuChart::History(history) = chart else {
                panic!("expected live timing history");
            };
            assert_eq!(history.len(), 2);
            assert!(history[0].milliseconds[GpuPass::Atmosphere as usize].is_some());
            assert!(history[1].milliseconds.iter().all(Option::is_none));
        });
        profiler.finish_frame(Some(device), 1, 17, Capture::Log);
        assert!(waiting(17));
        assert!(profiler.release());
    }
}
