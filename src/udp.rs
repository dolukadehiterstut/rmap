//! UDP scanning with connected sockets and a pure response classifier.
//!
//! A connected UDP socket reports ICMP port-unreachable as `ConnectionRefused`
//! on Linux, so closed ports can be distinguished without raw sockets or root.
//! Silence is reported as `OpenFiltered`: the port may be open or firewalled.

use std::{
    collections::HashMap,
    io::ErrorKind,
    net::{IpAddr, SocketAddr},
    sync::OnceLock,
    time::Duration,
};

use futures::{stream, StreamExt};
use tokio::{net::UdpSocket, time::timeout};

use crate::{
    scan::{ProbeResult, State},
    util::fmt_dur,
};

const PROBE_DATA: &str = include_str!("../data/udp-probes.txt");
const MAX_BANNER_CHARS: usize = 80;

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd-length hex payload: {s}"));
    }
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).map_err(|e| e.to_string())?;
            u8::from_str_radix(text, 16).map_err(|e| e.to_string())
        })
        .collect()
}

fn parse(data: &'static str) -> Result<HashMap<u16, Vec<u8>>, String> {
    let mut out = HashMap::new();
    for (line_no, raw) in data.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = || format!("invalid UDP probe on line {}: {line}", line_no + 1);
        let (port, payload) = line.split_once('|').ok_or_else(bad)?;
        let port: u16 = port.parse().map_err(|_| bad())?;
        if out
            .insert(port, decode_hex(payload).map_err(|_| bad())?)
            .is_some()
        {
            return Err(bad());
        }
    }
    Ok(out)
}

pub fn probes() -> &'static HashMap<u16, Vec<u8>> {
    static PROBES: OnceLock<HashMap<u16, Vec<u8>>> = OnceLock::new();
    PROBES.get_or_init(|| parse(PROBE_DATA).expect("embedded UDP probes must be valid"))
}

pub fn payload_for(port: u16) -> Option<&'static [u8]> {
    probes().get(&port).map(Vec::as_slice)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UdpOutcome {
    Responded,
    Closed,
    Silent,
}

/// Pure classification of a connected UDP receive result.
pub fn classify(received: Option<Result<usize, ErrorKind>>) -> UdpOutcome {
    match received {
        Some(Ok(n)) if n > 0 => UdpOutcome::Responded,
        Some(Err(ErrorKind::ConnectionRefused)) => UdpOutcome::Closed,
        _ => UdpOutcome::Silent,
    }
}

/// Probe one UDP port. Returns the outcome and, for responsive services, a
/// short printable line from the response.
pub async fn probe_port(ip: IpAddr, port: u16, dur: Duration) -> (UdpOutcome, Option<String>) {
    let socket = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => return (UdpOutcome::Silent, None),
    };
    if socket.connect(SocketAddr::new(ip, port)).await.is_err() {
        return (UdpOutcome::Silent, None);
    }
    if socket.send(payload_for(port).unwrap_or(&[])).await.is_err() {
        return (UdpOutcome::Silent, None);
    }

    let mut buf = [0u8; 512];
    let mut read = 0;
    let received = match timeout(dur, socket.recv(&mut buf)).await {
        Ok(Ok(n)) => {
            read = n;
            Some(Ok(n))
        }
        Ok(Err(e)) => Some(Err(e.kind())),
        Err(_) => None,
    };
    let outcome = classify(received);
    let banner = if outcome == UdpOutcome::Responded {
        String::from_utf8_lossy(&buf[..read])
            .lines()
            .next()
            .map(|l| l.trim().chars().take(MAX_BANNER_CHARS).collect())
    } else {
        None
    };
    (outcome, banner)
}

/// Run a fixed-concurrency UDP pass. UDP has no adaptive window: silence is
/// ambiguous, so it must not be mistaken for congestion.
pub async fn run_udp_pass(
    tasks: Vec<(IpAddr, u16)>,
    conc: usize,
    dur: Duration,
    rate: Option<u64>,
    label: &str,
    quiet: bool,
) -> Vec<ProbeResult> {
    let total = tasks.len();
    let started = tokio::time::Instant::now();
    let rate = rate.map(|r| r.max(1) as f64);
    let mut results = Box::pin(
        stream::iter(tasks)
            .enumerate()
            .then(move |(i, t)| async move {
                if let Some(r) = rate {
                    tokio::time::sleep_until(started + Duration::from_secs_f64(i as f64 / r)).await;
                }
                t
            })
            .map(move |(ip, p)| async move {
                let (outcome, banner) = probe_port(ip, p, dur).await;
                (ip, p, outcome, banner)
            })
            .buffer_unordered(conc.max(1)),
    );

    let mut out = Vec::with_capacity(total);
    while let Some((ip, p, outcome, banner)) = results.next().await {
        let state = match outcome {
            UdpOutcome::Responded => State::Open,
            UdpOutcome::Closed => State::Closed,
            UdpOutcome::Silent => State::OpenFiltered,
        };
        out.push((ip, p, state, banner));
        if !quiet && out.len() % 2000 == 0 {
            eprint!(
                "\r[{label} {}/{} | {} elapsed]   ",
                out.len(),
                total,
                fmt_dur(started.elapsed())
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_probes_are_valid() {
        assert!(payload_for(53).is_some_and(|p| p.len() >= 28));
        assert_eq!(payload_for(11211), Some(b"version\r\n".as_slice()));
        assert_eq!(payload_for(22), None);
    }

    #[test]
    fn parse_rejects_bad_hex_and_duplicates() {
        assert!(parse("53|abc").is_err());
        assert!(parse("53|zz").is_err());
        assert!(parse("53|0001\n53|0002").is_err());
    }

    #[test]
    fn classify_covers_responded_closed_and_silent() {
        assert_eq!(classify(Some(Ok(4))), UdpOutcome::Responded);
        assert_eq!(classify(Some(Ok(0))), UdpOutcome::Silent);
        assert_eq!(
            classify(Some(Err(ErrorKind::ConnectionRefused))),
            UdpOutcome::Closed
        );
        assert_eq!(classify(Some(Err(ErrorKind::Other))), UdpOutcome::Silent);
        assert_eq!(classify(None), UdpOutcome::Silent);
    }

    #[tokio::test]
    async fn responsive_udp_service_is_open() {
        // Use a port with a known payload so the server receives real data.
        let socket = UdpSocket::bind("127.0.0.1:11211").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 128];
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            assert!(n > 0);
            socket.send_to(b"pong", peer).await.unwrap();
        });

        let (outcome, banner) =
            probe_port(addr.ip(), addr.port(), Duration::from_millis(500)).await;
        assert_eq!(outcome, UdpOutcome::Responded);
        assert_eq!(banner.as_deref(), Some("pong"));
        server.await.unwrap();
    }
}
