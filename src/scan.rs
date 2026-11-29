//! TCP connect-scan engine: per-port probing, bounded concurrency and the
//! slower rescan of ports that looked filtered on the first pass.

use std::{
    collections::HashMap,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use futures::{stream, stream::FuturesUnordered, StreamExt};
use tokio::{net::TcpStream, time::timeout};

use crate::{
    adaptive::{self, AdaptiveConfig, AdaptiveSummary, Clock, WindowSample},
    probe::grab_service_banner,
    util::fmt_dur,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Open,
    Closed,
    Filtered,
    /// UDP silence: the port may be open or blocked by a firewall.
    OpenFiltered,
}

pub struct ScanConfig {
    pub dur: Duration,
    pub retries: u32,
    pub banner: bool,
    /// Force active service probes even when `--banner` is not set.
    pub service: bool,
}

pub type ProbeResult = (IpAddr, u16, State, Option<String>);

/// Probe one port. RST is final (closed); timeouts and other errors are
/// retried and then classified as filtered.
pub async fn scan_port(ip: IpAddr, port: u16, cfg: Arc<ScanConfig>) -> ProbeResult {
    let addr = SocketAddr::new(ip, port);
    for _ in 0..=cfg.retries {
        match timeout(cfg.dur, TcpStream::connect(addr)).await {
            Ok(Ok(mut s)) => {
                let _ = s.set_nodelay(true);
                let b = if cfg.banner || cfg.service {
                    grab_service_banner(&mut s, port, cfg.service).await
                } else {
                    None
                };
                return (ip, port, State::Open, b);
            }
            // RST received: port is closed, no need to retry
            Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
                return (ip, port, State::Closed, None)
            }
            // Timeout or other error: treat as filtered and retry
            _ => continue,
        }
    }
    (ip, port, State::Filtered, None)
}

/// Run one scan pass over `tasks` with at most `conc` probes in flight,
/// optionally paced to `rate` probes per second.
pub async fn run_pass(
    tasks: Vec<(IpAddr, u16)>,
    conc: usize,
    cfg: Arc<ScanConfig>,
    label: &str,
    rate: Option<u64>,
    quiet: bool,
) -> Vec<ProbeResult> {
    let total = tasks.len();
    let t0 = Instant::now();
    let tstart = tokio::time::Instant::now();
    let rate = rate.map(|r| r.max(1) as f64);
    let mut results = Box::pin(
        stream::iter(tasks)
            .enumerate()
            .then(move |(i, t)| async move {
                if let Some(r) = rate {
                    tokio::time::sleep_until(tstart + Duration::from_secs_f64(i as f64 / r)).await;
                }
                t
            })
            .map(move |(ip, p)| scan_port(ip, p, cfg.clone()))
            .buffer_unordered(conc.max(1)),
    );
    let mut out = Vec::with_capacity(total);
    while let Some(r) = results.next().await {
        out.push(r);
        if !quiet && out.len() % 2000 == 0 {
            let done = out.len();
            let eta = t0.elapsed().as_secs_f64() / done as f64 * (total - done) as f64;
            eprint!(
                "\r[{label} {done}/{total} | {} elapsed | ETA {}]   ",
                fmt_dur(t0.elapsed()),
                fmt_dur(Duration::from_secs_f64(eta))
            );
        }
    }
    out
}

/// Options for [`run_pass_adaptive`], including the injected clock.
pub struct AdaptivePass<'a, C: Clock> {
    pub label: &'a str,
    pub rate: Option<u64>,
    pub quiet: bool,
    pub config: AdaptiveConfig,
    pub clock: C,
}

/// Run one scan pass whose in-flight probe count follows the AIMD controller.
///
/// The clock is injected so window boundaries are deterministic in tests; in
/// production [`adaptive::SystemClock`] is used. `rate` keeps the existing
/// probes-per-second pacing and does not change how concurrency is adjusted.
pub async fn run_pass_adaptive<C: Clock>(
    tasks: Vec<(IpAddr, u16)>,
    conc: usize,
    cfg: Arc<ScanConfig>,
    opts: AdaptivePass<'_, C>,
) -> (Vec<ProbeResult>, AdaptiveSummary) {
    let AdaptivePass {
        label,
        rate,
        quiet,
        config,
        clock,
    } = opts;
    let total = tasks.len();
    let t0 = Instant::now();
    let tstart = tokio::time::Instant::now();
    let rate = rate.map(|r| r.max(1) as f64);
    let mut state = adaptive::initial_state(&config, conc, clock.now_ms());
    let start_conc = state.concurrency;

    // A FuturesUnordered lets the controller change the number of probes we
    // launch next without rebuilding the stream (which would freeze `conc`).
    let mut pending = FuturesUnordered::new();
    let mut iter = tasks.into_iter().enumerate();
    let mut in_flight = 0usize;
    let mut out = Vec::with_capacity(total);
    let mut window = WindowSample::default();

    loop {
        while in_flight < state.concurrency {
            let Some((i, (ip, p))) = iter.next() else {
                break;
            };
            let cfg = cfg.clone();
            let at = rate.map(|r| tstart + Duration::from_secs_f64(i as f64 / r));
            pending.push(async move {
                if let Some(at) = at {
                    tokio::time::sleep_until(at).await;
                }
                scan_port(ip, p, cfg).await
            });
            in_flight += 1;
        }
        if pending.is_empty() {
            break;
        }

        let result = pending.next().await.expect("pending is not empty");
        in_flight -= 1;
        window.total += 1;
        match result.2 {
            State::Filtered => window.timeouts += 1,
            State::Closed => window.rst += 1,
            State::Open | State::OpenFiltered => {}
        }
        out.push(result);
        if !quiet && out.len() % 2000 == 0 {
            let done = out.len();
            let eta = t0.elapsed().as_secs_f64() / done as f64 * (total - done) as f64;
            eprint!(
                "\r[{label} {done}/{total} | {} elapsed | ETA {}]   ",
                fmt_dur(t0.elapsed()),
                fmt_dur(Duration::from_secs_f64(eta))
            );
        }

        let now = clock.now_ms();
        if now >= state.next_window_ms {
            state = adaptive::update(&state, &window, &config, now);
            window = WindowSample::default();
        }
    }

    (out, AdaptiveSummary::from_state(start_conc, &state))
}

/// A rescan round is worth keeping only when it resolves at least 1% of the
/// filtered ports that were retried.
fn rescan_helped(before: usize, after: usize) -> bool {
    after * 100 < before * 99
}

/// Estimated seconds for a rescan round at a fixed concurrency.
fn rescan_estimate(dur: Duration, count: usize, conc: usize) -> f64 {
    dur.as_secs_f64() * count as f64 / conc.max(1) as f64
}

/// Retry only the filtered results with lower concurrency and a longer timeout.
/// Returns the per-round timings for the terminal report.
pub async fn rescan_filtered(
    all: &mut [ProbeResult],
    start_conc: usize,
    start_dur: Duration,
    rounds: u32,
    banner: bool,
    service: bool,
    quiet: bool,
) -> Vec<(String, Duration)> {
    let mut phases = Vec::new();
    let (mut r_conc, mut r_dur) = (start_conc, start_dur);

    for round in 1..=rounds {
        let retry: Vec<(IpAddr, u16)> = all
            .iter()
            .filter(|r| r.2 == State::Filtered)
            .map(|r| (r.0, r.1))
            .collect();
        if retry.is_empty() {
            break;
        }
        r_conc = (r_conc / 2).max(20);
        r_dur = (r_dur * 3 / 2).min(Duration::from_secs(5));
        let est = rescan_estimate(r_dur, retry.len(), r_conc);
        if est > 600.0 {
            if !quiet {
                eprintln!(
                    "\rnote: {} filtered ports, rescan would take ~{}; skipping (host may be firewalled)",
                    retry.len(),
                    fmt_dur(Duration::from_secs_f64(est))
                );
            }
            break;
        }
        if !quiet {
            eprintln!(
                "\rrescan {round}/{rounds}: {} filtered ports, concurrency {r_conc}, timeout {:.0?}",
                retry.len(),
                r_dur
            );
        }
        let before = retry.len();
        let t = Instant::now();
        let cfg_r = Arc::new(ScanConfig {
            dur: r_dur,
            retries: 0,
            banner: banner || service,
            service,
        });
        let second = run_pass(retry, r_conc, cfg_r, "rescan", None, quiet).await;
        phases.push((format!("rescan {round}"), t.elapsed()));

        let map: HashMap<(IpAddr, u16), (State, Option<String>)> = second
            .into_iter()
            .map(|(ip, p, s, b)| ((ip, p), (s, b)))
            .collect();
        for r in all.iter_mut() {
            if r.2 == State::Filtered {
                if let Some((st, b)) = map.get(&(r.0, r.1)) {
                    r.2 = *st;
                    r.3 = b.clone();
                }
            }
        }

        let after = all.iter().filter(|r| r.2 == State::Filtered).count();
        if !rescan_helped(before, after) {
            break;
        }
    }

    phases
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::adaptive::WINDOW_MS;
    use tokio::net::TcpListener;

    /// Advances one window per read, so every completed probe closes a window.
    struct SteppingClock(Mutex<u128>);

    impl Clock for SteppingClock {
        fn now_ms(&self) -> u128 {
            let mut now = self.0.lock().unwrap();
            let current = *now;
            *now += WINDOW_MS;
            current
        }
    }

    #[tokio::test]
    async fn detects_open_and_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        let cfg = Arc::new(ScanConfig {
            dur: Duration::from_millis(500),
            retries: 0,
            banner: false,
            service: false,
        });
        let ip: IpAddr = "127.0.0.1".parse().unwrap();

        let (_, _, state, _) = scan_port(ip, open_port, cfg.clone()).await;
        assert_eq!(state, State::Open);

        drop(listener);
        let (_, _, state, _) = scan_port(ip, open_port, cfg).await;
        assert_eq!(state, State::Closed);
    }

    #[tokio::test]
    async fn unreachable_target_is_filtered() {
        let cfg = Arc::new(ScanConfig {
            dur: Duration::from_millis(50),
            retries: 0,
            banner: false,
            service: false,
        });
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let (_, _, state, _) = scan_port(ip, 65000, cfg).await;
        assert_eq!(state, State::Filtered);
    }

    #[tokio::test]
    async fn run_pass_classifies_listener_as_open() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let cfg = Arc::new(ScanConfig {
            dur: Duration::from_millis(500),
            retries: 0,
            banner: false,
            service: false,
        });

        let results = run_pass(vec![(ip, port)], 1, cfg, "test", None, true).await;
        assert_eq!(results, vec![(ip, port, State::Open, None)]);
    }

    #[tokio::test]
    async fn adaptive_pass_lowers_concurrency_on_timeouts() {
        let cfg = Arc::new(ScanConfig {
            dur: Duration::from_millis(1),
            retries: 0,
            banner: false,
            service: false,
        });
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let tasks: Vec<(IpAddr, u16)> = (65000..65004).map(|p| (ip, p)).collect();
        let clock = SteppingClock(Mutex::new(0));

        let (results, summary) = run_pass_adaptive(
            tasks,
            4,
            cfg,
            AdaptivePass {
                label: "test",
                rate: None,
                quiet: true,
                config: AdaptiveConfig::new(1, 4),
                clock,
            },
        )
        .await;

        assert_eq!(results.len(), 4);
        assert!(results.iter().all(|r| r.2 == State::Filtered));
        assert_eq!(summary.start, 4);
        assert!(summary.end < summary.start, "{summary:?}");
        assert!(summary.adaptations >= 1, "{summary:?}");
    }

    #[tokio::test]
    async fn adaptive_pass_grows_after_clean_windows() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        let cfg = Arc::new(ScanConfig {
            dur: Duration::from_millis(500),
            retries: 0,
            banner: false,
            service: false,
        });
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut tasks = vec![(ip, open_port)];
        tasks.extend((1..=4).map(|p| (ip, p)));
        let clock = SteppingClock(Mutex::new(0));

        let (results, summary) = run_pass_adaptive(
            tasks,
            2,
            cfg,
            AdaptivePass {
                label: "test",
                rate: None,
                quiet: true,
                config: AdaptiveConfig::new(1, 10),
                clock,
            },
        )
        .await;

        assert_eq!(results.len(), 5);
        assert!(results.iter().any(|r| r.2 == State::Open));
        assert_eq!(summary.start, 2);
        assert!(summary.end > summary.start, "{summary:?}");
        assert_eq!(summary.adaptations, 1, "{summary:?}");
    }

    #[tokio::test]
    async fn adaptive_pass_clamps_initial_concurrency_to_ceiling() {
        let cfg = Arc::new(ScanConfig {
            dur: Duration::from_millis(50),
            retries: 0,
            banner: false,
            service: false,
        });
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let clock = SteppingClock(Mutex::new(0));

        let (_, summary) = run_pass_adaptive(
            vec![(ip, 1)],
            8,
            cfg,
            AdaptivePass {
                label: "test",
                rate: None,
                quiet: true,
                config: AdaptiveConfig::new(1, 2),
                clock,
            },
        )
        .await;

        assert_eq!(summary.start, 2);
    }

    #[test]
    fn rescan_stops_when_less_than_one_percent_is_resolved() {
        assert!(rescan_helped(100, 98));
        assert!(!rescan_helped(100, 99));
        assert!(!rescan_helped(100, 100));
    }

    #[test]
    fn rescan_estimate_uses_concurrency() {
        assert_eq!(rescan_estimate(Duration::from_secs(2), 100, 10), 20.0);
        assert_eq!(rescan_estimate(Duration::from_secs(2), 100, 0), 200.0);
    }
}
