//! `rmap` is a fast asynchronous TCP port scanner.
//!
//! The binary is a thin wrapper around [`run`]; the modules below expose the
//! CLI definition, target/port parsing, the scan engine and the renderers for
//! library users and integration tests.

pub mod adaptive;
pub mod cli;
pub mod os;
pub mod output;
pub mod ports;
pub mod probe;
pub mod scan;
pub mod service;
pub mod target;
pub mod udp;
pub mod util;

pub use adaptive::{AdaptiveConfig, AdaptiveSummary, ControllerState, WindowSample};
pub use cli::Args;
pub use os::{Confidence as OsConfidence, Family as OsFamily, OsGuess};
pub use output::{HostOut, PortOut, Report};
pub use ports::{parse_ports, service_name};
pub use scan::{ProbeResult, ScanConfig, State};
pub use target::{normalize, resolve, MAX_CIDR_HOSTS};

use std::{
    fmt,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use futures::{stream, StreamExt};

use crate::{
    adaptive::SystemClock,
    output::{
        build_hosts, render_json, render_terminal, render_terminal_without_banner,
        JSON_SCHEMA_VERSION,
    },
    scan::{rescan_filtered, run_pass, run_pass_adaptive, AdaptivePass},
    service::Detector,
    target::{host_alive, measure_rtt},
    udp::run_udp_pass,
};

/// Error category mapped to a CLI exit code: argument problems exit 2, real
/// runtime failures exit 3. `0` means the scan finished, whatever it found.
#[derive(Debug)]
pub enum RunError {
    Usage(String),
    Runtime(String),
}

impl RunError {
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Usage(_) => 2,
            Self::Runtime(_) => 3,
        }
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) | Self::Runtime(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for RunError {}

/// Run a scan described by parsed CLI arguments.
///
/// Returns an error for invalid arguments or runtime failures; the binary maps
/// them to exit codes 2 and 3 respectively via [`RunError::exit_code`].
pub async fn run(args: Args) -> Result<(), RunError> {
    // Raise the file-descriptor limit (required for high concurrency)
    let max_conc = util::effective_concurrency(args.concurrency);

    // Port selection: --all > --top > -p > default (top 1000, like nmap)
    let ports =
        ports::select_ports(args.all, args.top, args.ports.as_deref()).map_err(RunError::Usage)?;

    // Service signatures: user files are loaded before the embedded table.
    let detector = match args.probe_dir.as_deref() {
        Some(dir) => Detector::with_dir(dir)
            .map_err(|e| RunError::Usage(format!("invalid --probe-dir {dir}: {e}")))?,
        None => Detector::embedded().clone(),
    };

    // Resolve targets
    let mut ips: Vec<IpAddr> = Vec::new();
    for t in &args.targets {
        let r = resolve(t).await;
        if r.is_empty() {
            eprintln!("warning: could not resolve target: {t}");
        }
        ips.extend(r);
    }
    ips.sort_unstable();
    ips.dedup();
    if ips.is_empty() {
        return Err(RunError::Runtime("no hosts to scan".to_string()));
    }
    // IPv6 paths are less forgiving of bursts than IPv4 loopback/LAN scans.
    let ipv6 = ips.iter().any(IpAddr::is_ipv6);
    let max_conc = if ipv6 {
        util::ipv6_concurrency(max_conc)
    } else {
        max_conc
    };
    if ipv6 && !args.json {
        eprintln!(
            "IPv6: concurrency limited to {max_conc} (cap {})",
            util::IPV6_CONCURRENCY
        );
    }

    let start = Instant::now();
    let dur = match args.timeout_ms {
        Some(ms) => Duration::from_millis(ms),
        None => {
            let mut rtt: Option<Duration> = None;
            for &ip in ips.iter().take(3) {
                if let Some(r) = measure_rtt(ip).await {
                    rtt = Some(rtt.map_or(r, |x| x.max(r)));
                }
            }
            let auto = match rtt {
                Some(r) => (r * 3).clamp(Duration::from_millis(300), Duration::from_millis(2000)),
                None => Duration::from_millis(1000),
            };
            if !args.json {
                let shown = rtt
                    .map(|r| format!("{r:.0?}"))
                    .unwrap_or_else(|| "n/a".to_string());
                eprintln!("measured RTT: {shown}, using timeout {auto:.0?}");
            }
            auto
        }
    };

    // Host discovery
    if args.ping {
        let before = ips.len();
        ips = stream::iter(ips)
            .map(|ip| async move { (ip, host_alive(ip, dur).await) })
            .buffer_unordered(max_conc.min(512))
            .filter_map(|(ip, up)| async move { up.then_some(ip) })
            .collect()
            .await;
        ips.sort_unstable();
        if !args.json {
            eprintln!("host discovery: {}/{} hosts up", ips.len(), before);
        }
    }

    // Build (ip, port) pairs and shuffle them: avoids hammering one host in sequence
    // and reduces the chance of tripping rate limits / IDS
    let mut tasks: Vec<(IpAddr, u16)> = Vec::with_capacity(ips.len() * ports.len());
    for &ip in &ips {
        for &p in &ports {
            tasks.push((ip, p));
        }
    }
    if !args.no_shuffle {
        util::shuffle(&mut tasks);
    }
    let total = tasks.len();

    if !args.json {
        eprintln!(
            "rmap: {} hosts x {} ports = {} probes, concurrency {}",
            ips.len(),
            ports.len(),
            total,
            max_conc
        );
    }

    // --os-detect reuses the ordinary passive banner read. It never enables
    // active service probes or any other extra network interaction.
    let grab_banner = args.banner || args.os_detect;
    let cfg = Arc::new(ScanConfig {
        dur,
        retries: args.retries,
        banner: grab_banner,
        service: args.banner || args.service,
    });
    let mut phases: Vec<(String, Duration)> = Vec::new();
    let t0 = Instant::now();
    // --max-rate is both the existing rate limiter and the adaptive ceiling;
    // without it, growth never exceeds the starting concurrency.
    let min_conc = args.min_concurrency.clamp(1, max_conc);
    let ceiling = args
        .max_rate
        .map_or(max_conc, |r| (r.max(1) as usize).max(min_conc));
    let adaptive_cfg = AdaptiveConfig::new(min_conc, ceiling);
    let (mut all, adaptive_summary) = if args.udp {
        (
            run_udp_pass(tasks, max_conc, dur, args.max_rate, "scan", args.json).await,
            AdaptiveSummary::fixed(max_conc),
        )
    } else if args.no_adapt {
        (
            run_pass(tasks, max_conc, cfg, "scan", args.max_rate, args.json).await,
            AdaptiveSummary::fixed(max_conc),
        )
    } else {
        run_pass_adaptive(
            tasks,
            max_conc,
            cfg,
            AdaptivePass {
                label: "scan",
                rate: args.max_rate,
                quiet: args.json,
                config: adaptive_cfg,
                clock: SystemClock,
            },
        )
        .await
    };
    phases.push(("scan".to_string(), t0.elapsed()));

    // Adaptive rescan rounds. Fast scans over the internet lose packets or hit rate limits,
    // which makes open/closed ports look "filtered". Each round retries only the filtered
    // ports with lower concurrency and a longer timeout, and stops once it stops helping.
    // UDP silence is open|filtered, not a lost TCP probe, so there is nothing
    // meaningful to rescan with the TCP engine.
    let rounds = if args.no_rescan || args.udp {
        0
    } else {
        args.rescan_rounds
    };
    phases.extend(
        rescan_filtered(
            &mut all,
            max_conc,
            dur,
            rounds,
            grab_banner,
            args.banner || args.service,
            args.json,
        )
        .await,
    );
    let filtered_final = all.iter().filter(|r| r.2 == State::Filtered).count();
    if !args.json && total > 0 && filtered_final * 2 > total {
        eprintln!(
            "warning: more than half of all probes were filtered, results may be unreliable.\n         Try lower concurrency and a longer timeout, e.g. -c 200 -t 2000"
        );
    }

    let mut out_hosts = build_hosts(&ips, all, args.ping, args.udp, &detector);
    if args.os_detect {
        for host in &mut out_hosts {
            host.os = Some(os::detect(&host.open));
        }
    }
    if !args.json {
        eprint!("\r{:<30}\r", "");
    }

    let elapsed = start.elapsed();

    if args.json {
        let report = Report {
            schema_version: JSON_SCHEMA_VERSION,
            hosts_scanned: ips.len(),
            ports_per_host: ports.len(),
            duration_ms: elapsed.as_millis(),
            hosts: out_hosts,
        };
        println!("{}", render_json(&report));
        return Ok(());
    }

    let text = if args.no_banner {
        render_terminal_without_banner(
            &out_hosts,
            ips.len(),
            total,
            elapsed,
            &phases,
            adaptive_summary,
        )
    } else {
        render_terminal(
            &out_hosts,
            ips.len(),
            total,
            elapsed,
            &phases,
            adaptive_summary,
        )
    };
    print!("{text}");
    Ok(())
}
