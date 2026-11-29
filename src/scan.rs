//! TCP connect-scan engine: per-port probing, bounded concurrency and the
//! slower rescan of ports that looked filtered on the first pass.

use std::{
    collections::HashMap,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use futures::{stream, StreamExt};
use tokio::{net::TcpStream, time::timeout};

use crate::{probe::grab_banner, util::fmt_dur};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Open,
    Closed,
    Filtered,
}

pub struct ScanConfig {
    pub dur: Duration,
    pub retries: u32,
    pub banner: bool,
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
                let b = if cfg.banner {
                    grab_banner(&mut s, port).await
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
            banner,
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
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn detects_open_and_closed_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_port = listener.local_addr().unwrap().port();
        let cfg = Arc::new(ScanConfig {
            dur: Duration::from_millis(500),
            retries: 0,
            banner: false,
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
        });

        let results = run_pass(vec![(ip, port)], 1, cfg, "test", None, true).await;
        assert_eq!(results, vec![(ip, port, State::Open, None)]);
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
