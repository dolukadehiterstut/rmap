//! Small helpers shared by the scanner: duration formatting, file-descriptor
//! limits and randomized ordering.

use std::time::Duration;

use rand::seq::SliceRandom;

/// IPv6 scans reach many unresponsive addresses, so keep a modest in-flight
/// ceiling even when the user asks for a larger IPv4-style concurrency.
pub const IPV6_CONCURRENCY: usize = 64;

pub fn ipv6_concurrency(requested: usize) -> usize {
    requested.clamp(1, IPV6_CONCURRENCY)
}

/// Format a duration the way the terminal report does.
pub fn fmt_dur(d: Duration) -> String {
    let s = d.as_secs_f64();
    if s >= 60.0 {
        format!("{}m {:02}s", (s / 60.0) as u64, (s % 60.0) as u64)
    } else {
        format!("{s:.1}s")
    }
}

/// Raise the file-descriptor limit and cap the requested concurrency so that
/// the process never runs out of descriptors mid-scan.
pub fn effective_concurrency(requested: usize) -> usize {
    #[allow(unused_mut)]
    let mut max_conc = requested.max(1);

    #[cfg(unix)]
    {
        if let Ok(limit) = rlimit::increase_nofile_limit(1 << 16) {
            max_conc = max_conc.min((limit as usize).saturating_sub(64).max(1));
        }
    }

    max_conc
}

/// Shuffle a slice in place using the thread-local RNG.
pub fn shuffle<T>(items: &mut [T]) {
    items.shuffle(&mut rand::thread_rng());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_seconds_and_minutes() {
        assert_eq!(fmt_dur(Duration::from_millis(1500)), "1.5s");
        assert_eq!(fmt_dur(Duration::from_secs(60)), "1m 00s");
        assert_eq!(fmt_dur(Duration::from_secs(61)), "1m 01s");
    }

    #[test]
    fn concurrency_is_never_zero() {
        assert!(effective_concurrency(0) >= 1);
    }

    #[test]
    fn ipv6_concurrency_is_capped_but_never_zero() {
        assert_eq!(ipv6_concurrency(500), IPV6_CONCURRENCY);
        assert_eq!(ipv6_concurrency(8), 8);
        assert_eq!(ipv6_concurrency(0), 1);
    }

    #[test]
    fn shuffle_keeps_every_element() {
        let mut values: Vec<u16> = (0..100).collect();
        shuffle(&mut values);
        values.sort_unstable();
        assert_eq!(values, (0..100).collect::<Vec<_>>());
    }
}
