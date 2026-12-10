//! Encounter admission diagnostics. The gameplay callback publishes copied
//! state. Decimated xNVSE presents can report a missing callback without
//! touching the session, the director clock, or placement.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use libnvse::api::messaging::NVSEMessage;

use crate::input::{ActionContext, gameplay_context};

const STALE: Duration = Duration::from_secs(10);
const ROUTINE_GRACE: Duration = Duration::from_secs(2);
const PRESENT_INTERVAL: Duration = Duration::from_secs(1);

static MONITOR: Mutex<Monitor> = Mutex::new(Monitor::EMPTY);
static WATCH_PRESENT: AtomicBool = AtomicBool::new(false);
static PRESENTS: AtomicU32 = AtomicU32::new(0);

#[derive(Clone, Copy)]
struct Gate {
    reason: &'static str,
    since: Instant,
}

#[derive(Clone, Copy)]
struct Notice {
    gate: Gate,
    previous: Option<Gate>,
    callback_age: Option<Duration>,
    observation_age: Option<Duration>,
}

struct Monitor {
    gate: Option<Gate>,
    reported: Option<Gate>,
    callback: Option<Instant>,
    observed: Option<Instant>,
    watching_since: Option<Instant>,
    next_present: Option<Instant>,
}

impl Monitor {
    const EMPTY: Self = Self {
        gate: None,
        reported: None,
        callback: None,
        observed: None,
        watching_since: None,
        next_present: None,
    };

    fn watch(&mut self, now: Instant, enabled: bool) {
        if enabled {
            self.watching_since.get_or_insert(now);
        } else {
            self.watching_since = None;
        }
    }

    fn boundary(&mut self, now: Instant, reason: &'static str, watch: bool) -> Option<Notice> {
        self.watching_since = None;
        self.watch(now, watch);
        self.observed = None;
        self.next_present = None;
        self.change(now, reason, now)
    }

    fn sample(
        &mut self,
        now: Instant,
        reason: &'static str,
        observed: Option<Instant>,
        watch: bool,
    ) -> (Option<Notice>, Option<Duration>) {
        self.watch(now, watch);
        let gap = self.callback.map(|at| now.saturating_duration_since(at));
        // With neither callback firing during the gap, report its duration on
        // return. There is no evidence for a specific suspension reason.
        let gap = gap.filter(|gap| {
            watch && *gap >= STALE && self.reported.is_some_and(|gate| gate.reason == "sampling")
        });
        self.callback = Some(now);
        self.observed = observed;
        if let Some(since) = observed.or(self.watching_since)
            && reason == "sampling"
            && now.saturating_duration_since(since) >= STALE
        {
            return (self.change(now, "observation_stale", since), None);
        }
        (self.change(now, reason, now), gap)
    }

    fn present(&mut self, now: Instant, context: impl FnOnce() -> &'static str) -> Option<Notice> {
        let armed = self.watching_since?;
        let since = armed.max(self.callback.unwrap_or(armed));
        if now.saturating_duration_since(since) < STALE
            || self.next_present.is_some_and(|next| now < next)
        {
            return None;
        }
        self.next_present = Some(now + PRESENT_INTERVAL);
        let reason = context();
        let started = if reason == "main_loop_stale" {
            since
        } else {
            now
        };
        self.change(now, reason, started)
    }

    fn change(&mut self, now: Instant, reason: &'static str, since: Instant) -> Option<Notice> {
        let gate = *self.gate.insert(
            self.gate
                .filter(|gate| gate.reason == reason)
                .unwrap_or(Gate { reason, since }),
        );
        if self
            .reported
            .is_some_and(|previous| previous.reason == reason)
            || (matches!(reason, "menu" | "unfocused")
                && now.saturating_duration_since(gate.since) < ROUTINE_GRACE)
        {
            return None;
        }
        let previous = self.reported.replace(gate);
        Some(Notice {
            gate,
            previous,
            callback_age: self.callback.map(|at| now.saturating_duration_since(at)),
            observation_age: self.observed.map(|at| now.saturating_duration_since(at)),
        })
    }
}

impl Notice {
    fn log(self, now: Instant, source: &str) {
        let callback_age = self.callback_age.map(|age| age.as_secs());
        let observation_age = self.observation_age.map(|age| age.as_secs());
        if self.gate.reason == "sampling" {
            let previous = self.previous.map(|gate| gate.reason).unwrap_or("startup");
            let elapsed = self.previous.map_or(0, |gate| {
                now.saturating_duration_since(gate.since).as_secs()
            });
            log::info!(
                "[ENCOUNTERS] Sampling resumed previous={previous} elapsed={elapsed}s source={source}"
            );
        } else {
            let reason = self.gate.reason;
            let level = if matches!(reason, "main_loop_stale" | "observation_stale") {
                log::Level::Warn
            } else {
                log::Level::Info
            };
            log::log!(
                level,
                "[ENCOUNTERS] Sampling suspended reason={reason} source={source} callback_age_s={callback_age:?} observation_age_s={observation_age:?}",
            );
        }
    }
}

/// Publish one gameplay callback at the encounter sample cadence.
pub(in crate::encounters) fn sample(
    now: Instant,
    reason: &'static str,
    observed: Option<Instant>,
    watch: bool,
) {
    if let Ok(mut monitor) = MONITOR.try_lock() {
        let (notice, gap) = monitor.sample(now, reason, observed, watch);
        WATCH_PRESENT.store(watch, Ordering::Relaxed);
        drop(monitor);
        if let Some(notice) = notice {
            notice.log(now, "gameplay");
        }
        if let Some(gap) = gap {
            log::info!(
                "[ENCOUNTERS] Sampling callback returned after {}s without observations",
                gap.as_secs()
            );
        }
    }
}

/// Publish a save/session boundary even if it suppresses gameplay callbacks.
pub(in crate::encounters) fn boundary(reason: &'static str, watch: bool) {
    let now = Instant::now();
    if let Ok(mut monitor) = MONITOR.try_lock() {
        let notice = monitor.boundary(now, reason, watch);
        WATCH_PRESENT.store(watch, Ordering::Relaxed);
        drop(monitor);
        if let Some(notice) = notice {
            notice.log(now, "lifecycle");
        }
    }
}

/// Observe a small fraction of the existing native Present callbacks.
pub(in crate::encounters) fn frame_present(message: &NVSEMessage) {
    if !WATCH_PRESENT.load(Ordering::Relaxed) || PRESENTS.fetch_add(1, Ordering::Relaxed) % 16 != 0
    {
        return;
    }
    if !super::super::config::current().enabled() {
        return;
    }
    let (payload, length) = message.raw_data();
    if message.sender() != "NVSE" || length != size_of::<u32>() as u32 || payload.is_null() {
        return;
    }
    // xNVSE's DisplayFrameHook sends a pointer to a synchronous four-byte
    // loading flag. Loading presents never enter the gameplay UI reader.
    let is_loading = unsafe { payload.cast::<u32>().read_unaligned() };
    if is_loading > 1 {
        return;
    }
    let now = Instant::now();
    if let Ok(mut monitor) = MONITOR.try_lock() {
        let notice = monitor.present(now, || {
            if is_loading != 0 {
                "loading_screen"
            } else {
                match gameplay_context() {
                    ActionContext::Menu => "menu",
                    ActionContext::Unfocused => "unfocused",
                    ActionContext::Gameplay => "main_loop_stale",
                }
            }
        });
        drop(monitor);
        if let Some(notice) = notice {
            notice.log(now, "present");
        }
    }
}

/// Report the same cached observations for an on-demand status command.
pub(in crate::encounters) fn status() {
    let snapshot = MONITOR
        .try_lock()
        .ok()
        .map(|monitor| (monitor.gate, monitor.callback, monitor.observed));
    if let Some((Some(gate), callback, observed)) = snapshot {
        let now = Instant::now();
        let age = |at: Instant| now.saturating_duration_since(at).as_millis();
        log::info!(
            "[ENCOUNTERS] Sampling status state={} callback_age_ms={:?} observation_age_ms={:?}",
            gate.reason,
            callback.map(age),
            observed.map(age),
        );
    } else {
        log::info!("[ENCOUNTERS] Sampling status state=no_callback");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendering_reports_one_missing_callback_and_gameplay_reports_resume() {
        let mut monitor = Monitor::EMPTY;
        let start = Instant::now();
        monitor.sample(start, "sampling", Some(start), true);
        assert!(
            monitor
                .present(start + STALE - PRESENT_INTERVAL, || "main_loop_stale")
                .is_none()
        );
        let stalled = monitor
            .present(start + STALE, || "main_loop_stale")
            .unwrap();
        assert_eq!(stalled.gate.reason, "main_loop_stale");
        let resumed = start + Duration::from_secs(25 * 60);
        assert!(
            monitor
                .present(resumed - PRESENT_INTERVAL, || "main_loop_stale")
                .is_none()
        );
        let (notice, gap) = monitor.sample(resumed, "sampling", Some(resumed), true);
        assert_eq!(notice.unwrap().previous.unwrap().reason, "main_loop_stale");
        assert_eq!(gap, None);
    }

    #[test]
    fn running_callbacks_distinguish_a_pause_from_missing_observations() {
        let mut monitor = Monitor::EMPTY;
        let start = Instant::now();
        monitor.sample(start, "sampling", Some(start), true);
        assert!(
            monitor
                .sample(start + PRESENT_INTERVAL, "menu", Some(start), true)
                .0
                .is_none()
        );
        let (pause, _) = monitor.sample(
            start + PRESENT_INTERVAL + ROUTINE_GRACE,
            "menu",
            Some(start),
            true,
        );
        assert_eq!(pause.unwrap().gate.reason, "menu");
        let now = start + STALE;
        let (stalled, _) = monitor.sample(now, "sampling", Some(start), true);
        assert_eq!(stalled.unwrap().gate.reason, "observation_stale");
        monitor.boundary(now, "loading", false);
        assert!(monitor.present(now + STALE, || "main_loop_stale").is_none());
    }

    #[test]
    fn a_gap_with_no_presents_is_reported_when_gameplay_returns() {
        let mut monitor = Monitor::EMPTY;
        let start = Instant::now();
        monitor.sample(start, "sampling", Some(start), true);
        let now = start + Duration::from_secs(25 * 60);
        assert_eq!(
            monitor.sample(now, "sampling", Some(now), true).1,
            Some(now - start)
        );
        let next = now + PRESENT_INTERVAL;
        assert!(
            monitor
                .sample(next, "sampling", Some(next), true)
                .1
                .is_none()
        );
    }
}
