//! Pure AIMD concurrency controller used by adaptive scan passes.
//!
//! The controller state transition has no I/O and no hidden clock: callers
//! inject the current time in milliseconds, which makes window behaviour
//! testable without sleeping or touching the network.

use std::time::{SystemTime, UNIX_EPOCH};

pub const WINDOW_MS: u128 = 1000;
pub const DEFAULT_TIMEOUT_THRESHOLD: f64 = 0.10;
pub const DEFAULT_CLEAN_WINDOWS: u32 = 3;
/// Growth is an integer percentage so `+10%` never loses to floating-point
/// noise (e.g. `50 * 1.1` is slightly above 55 in binary floating point).
pub const DEFAULT_GROWTH_PERCENT: u32 = 10;

/// Injectable clock for scan passes and tests.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u128;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AdaptiveConfig {
    pub min: usize,
    pub max: usize,
    pub timeout_threshold: f64,
    pub clean_windows: u32,
    pub growth_percent: u32,
}

impl AdaptiveConfig {
    /// `max` is a hard ceiling: an initial concurrency above it is clamped by
    /// [`initial_state`] rather than raising the ceiling.
    pub fn new(min: usize, max: usize) -> Self {
        let min = min.max(1);
        let max = max.max(min);
        Self {
            min,
            max,
            timeout_threshold: DEFAULT_TIMEOUT_THRESHOLD,
            clean_windows: DEFAULT_CLEAN_WINDOWS,
            growth_percent: DEFAULT_GROWTH_PERCENT,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct WindowSample {
    pub timeouts: usize,
    pub rst: usize,
    pub total: usize,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ControllerState {
    pub concurrency: usize,
    pub clean_streak: u32,
    pub adaptations: usize,
    pub next_window_ms: u128,
    pub last_timeout_ratio: f64,
    pub last_rst_ratio: f64,
}

pub fn initial_state(cfg: &AdaptiveConfig, initial: usize, now_ms: u128) -> ControllerState {
    ControllerState {
        concurrency: initial.clamp(cfg.min, cfg.max),
        clean_streak: 0,
        adaptations: 0,
        next_window_ms: now_ms + WINDOW_MS,
        last_timeout_ratio: 0.0,
        last_rst_ratio: 0.0,
    }
}

/// Compact result of an adaptive pass, used by the terminal report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdaptiveSummary {
    pub start: usize,
    pub end: usize,
    pub adaptations: usize,
}

impl AdaptiveSummary {
    /// Summary for the legacy fixed-concurrency path (`--no-adapt`).
    pub fn fixed(concurrency: usize) -> Self {
        Self {
            start: concurrency,
            end: concurrency,
            adaptations: 0,
        }
    }

    pub fn from_state(start: usize, state: &ControllerState) -> Self {
        Self {
            start,
            end: state.concurrency,
            adaptations: state.adaptations,
        }
    }
}

/// Advance the controller by at most one window.
///
/// A timeout ratio above the threshold halves concurrency (AIMD multiplicative
/// decrease). Otherwise N consecutive clean windows add 10% (additive
/// increase). RST responses are measured and recorded but do not by themselves
/// trigger a decrease: an RST is a healthy answer from a closed port.
pub fn update(
    state: &ControllerState,
    sample: &WindowSample,
    cfg: &AdaptiveConfig,
    now_ms: u128,
) -> ControllerState {
    let mut next = *state;
    if now_ms < state.next_window_ms {
        return next;
    }
    next.next_window_ms = now_ms + WINDOW_MS;

    if sample.total == 0 {
        return next;
    }
    let timeout_ratio = sample.timeouts as f64 / sample.total as f64;
    let rst_ratio = sample.rst as f64 / sample.total as f64;
    next.last_timeout_ratio = timeout_ratio;
    next.last_rst_ratio = rst_ratio;

    if timeout_ratio > cfg.timeout_threshold {
        let decreased = (state.concurrency / 2).max(cfg.min);
        if decreased < state.concurrency {
            next.concurrency = decreased;
            next.adaptations += 1;
        }
        next.clean_streak = 0;
    } else {
        next.clean_streak = state.clean_streak.saturating_add(1);
        if next.clean_streak >= cfg.clean_windows && state.concurrency < cfg.max {
            let factor = 100_u64.saturating_add(u64::from(cfg.growth_percent)) as usize;
            let grown = state.concurrency.saturating_mul(factor).saturating_add(99) / 100;
            let grown = grown.min(cfg.max);
            if grown > state.concurrency {
                next.concurrency = grown;
                next.adaptations += 1;
            }
            next.clean_streak = 0;
        }
    }

    next
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedClock(u128);

    impl Clock for FixedClock {
        fn now_ms(&self) -> u128 {
            self.0
        }
    }

    fn cfg(min: usize, max: usize) -> AdaptiveConfig {
        AdaptiveConfig::new(min, max)
    }

    fn clean(total: usize) -> WindowSample {
        WindowSample {
            timeouts: 0,
            rst: 0,
            total,
        }
    }

    #[test]
    fn initial_state_is_clamped() {
        let state = initial_state(&cfg(5, 10), 0, 100);
        assert_eq!(state.concurrency, 5);
        let state = initial_state(&cfg(1, 10), 50, 100);
        assert_eq!(state.concurrency, 10);
    }

    #[test]
    fn timeout_spike_halves_concurrency() {
        let config = cfg(1, 100);
        let state = initial_state(&config, 100, 0);
        let sample = WindowSample {
            timeouts: 20,
            rst: 0,
            total: 100,
        };
        let next = update(&state, &sample, &config, 1000);
        assert_eq!(next.concurrency, 50);
        assert_eq!(next.adaptations, 1);
        assert_eq!(next.clean_streak, 0);
    }

    #[test]
    fn decrease_respects_minimum_and_counts_only_changes() {
        let config = cfg(2, 10);
        let state = initial_state(&config, 3, 0);
        let spike = WindowSample {
            timeouts: 50,
            rst: 0,
            total: 100,
        };
        let decreased = update(&state, &spike, &config, 1000);
        assert_eq!(decreased.concurrency, 2);
        assert_eq!(decreased.adaptations, 1);

        let floor = update(&decreased, &spike, &config, 2000);
        assert_eq!(floor.concurrency, 2);
        assert_eq!(floor.adaptations, 1);
    }

    #[test]
    fn three_clean_windows_grow_by_ten_percent() {
        let config = cfg(1, 100);
        let mut state = initial_state(&config, 50, 0);
        for now in [1000, 2000] {
            state = update(&state, &clean(100), &config, now);
            assert_eq!(state.concurrency, 50);
        }
        state = update(&state, &clean(100), &config, 3000);
        assert_eq!(state.concurrency, 55);
        assert_eq!(state.adaptations, 1);
        assert_eq!(state.clean_streak, 0);
    }

    #[test]
    fn growth_never_exceeds_ceiling() {
        let config = cfg(1, 100);
        let mut state = initial_state(&config, 100, 0);
        for now in [1000, 2000, 3000, 4000] {
            state = update(&state, &clean(100), &config, now);
        }
        assert_eq!(state.concurrency, 100);
        assert_eq!(state.adaptations, 0);
    }

    #[test]
    fn rst_ratio_is_measured_but_does_not_penalize() {
        let config = cfg(1, 200);
        let state = initial_state(&config, 100, 0);
        let rst_sample = WindowSample {
            timeouts: 0,
            rst: 100,
            total: 100,
        };
        let next = update(&state, &rst_sample, &config, 1000);
        assert_eq!(next.concurrency, 100);
        assert_eq!(next.last_rst_ratio, 1.0);
        assert_eq!(next.clean_streak, 1);
    }

    #[test]
    fn windows_are_time_gated_by_injected_clock() {
        let config = cfg(1, 200);
        let state = initial_state(&config, 100, 0);
        let spike = WindowSample {
            timeouts: 100,
            rst: 0,
            total: 100,
        };
        let clock = FixedClock(999);
        assert_eq!(update(&state, &spike, &config, clock.now_ms()), state);
        let clock = FixedClock(1000);
        assert_eq!(
            update(&state, &spike, &config, clock.now_ms()).concurrency,
            50
        );
    }

    #[test]
    fn empty_window_does_not_change_concurrency() {
        let config = cfg(1, 200);
        let state = initial_state(&config, 100, 0);
        let next = update(&state, &WindowSample::default(), &config, 1000);
        assert_eq!(next.concurrency, 100);
        assert_eq!(next.adaptations, 0);
    }

    #[test]
    fn summary_reports_fixed_and_adaptive_passes() {
        assert_eq!(
            AdaptiveSummary::fixed(7),
            AdaptiveSummary {
                start: 7,
                end: 7,
                adaptations: 0,
            }
        );

        let config = cfg(1, 8);
        let state = initial_state(&config, 8, 0);
        let spike = WindowSample {
            timeouts: 100,
            rst: 0,
            total: 100,
        };
        let next = update(&state, &spike, &config, 1000);
        assert_eq!(
            AdaptiveSummary::from_state(8, &next),
            AdaptiveSummary {
                start: 8,
                end: 4,
                adaptations: 1,
            }
        );
    }
}
