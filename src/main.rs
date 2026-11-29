mod output;
mod ports;
mod probe;
mod scan;
mod target;
mod util;

use clap::Parser;
use futures::{stream, StreamExt};
use output::{build_hosts, render_json, render_terminal, Report};
use scan::{rescan_filtered, run_pass, ScanConfig, State};
use std::{
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use target::{host_alive, measure_rtt, resolve};

#[derive(Parser)]
#[command(name = "rmap", version, about = "Fast async TCP port scanner")]
struct Args {
    /// Targets: IP, hostname or CIDR (e.g. 192.168.1.0/24)
    #[arg(required = true)]
    targets: Vec<String>,
    /// Ports: "80", "20-100" or "22,80,443,8000-8100" (default: the 1000 most common ports, like nmap)
    #[arg(short, long)]
    ports: Option<String>,
    /// Scan the N most common ports (default 1000; uses nmap's frequency data when installed)
    #[arg(long)]
    top: Option<usize>,
    /// Scan all 65535 ports
    #[arg(short = 'a', long)]
    all: bool,
    /// Number of simultaneous connections
    #[arg(short, long, default_value_t = 500)]
    concurrency: usize,
    /// Connect timeout in ms (default: auto, measured from the target RTT)
    #[arg(short, long)]
    timeout_ms: Option<u64>,
    /// Retries for filtered (timed-out) ports
    #[arg(short, long, default_value_t = 0)]
    retries: u32,
    /// Banner grabbing / simple HTTP probe
    #[arg(short = 'b', long)]
    banner: bool,
    /// Run host discovery first and skip hosts that do not respond
    #[arg(long)]
    ping: bool,
    /// Output results as JSON
    #[arg(long)]
    json: bool,
    /// Disable randomized scan order
    #[arg(long)]
    no_shuffle: bool,
    /// Disable the automatic slower rescan of filtered ports
    #[arg(long)]
    no_rescan: bool,
    /// Max number of adaptive rescan rounds for filtered ports (each round is slower)
    #[arg(long, default_value_t = 3)]
    rescan_rounds: u32,
    /// Limit probes per second
    #[arg(long)]
    max_rate: Option<u64>,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    // Raise the file-descriptor limit (required for high concurrency)
    let max_conc = util::effective_concurrency(args.concurrency);

    // Port selection: --all > --top > -p > default (top 1000, like nmap)
    let ports = ports::select_ports(args.all, args.top, args.ports.as_deref(), args.json)
        .unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(1)
        });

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
        eprintln!("no hosts to scan");
        std::process::exit(1);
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

    let cfg = Arc::new(ScanConfig {
        dur,
        retries: args.retries,
        banner: args.banner,
    });
    let mut phases: Vec<(String, Duration)> = Vec::new();
    let t0 = Instant::now();
    let mut all = run_pass(tasks, max_conc, cfg, "scan", args.max_rate, args.json).await;
    phases.push(("scan".to_string(), t0.elapsed()));

    // Adaptive rescan rounds. Fast scans over the internet lose packets or hit rate limits,
    // which makes open/closed ports look "filtered". Each round retries only the filtered
    // ports with lower concurrency and a longer timeout, and stops once it stops helping.
    let rounds = if args.no_rescan {
        0
    } else {
        args.rescan_rounds
    };
    phases.extend(rescan_filtered(&mut all, max_conc, dur, rounds, args.banner, args.json).await);
    let filtered_final = all.iter().filter(|r| r.2 == State::Filtered).count();
    if !args.json && total > 0 && filtered_final * 2 > total {
        eprintln!(
            "warning: more than half of all probes were filtered, results may be unreliable.\n         Try lower concurrency and a longer timeout, e.g. -c 200 -t 2000"
        );
    }

    let out_hosts = build_hosts(&ips, all, args.ping);
    if !args.json {
        eprint!("\r{:<30}\r", "");
    }

    let elapsed = start.elapsed();

    if args.json {
        let report = Report {
            hosts_scanned: ips.len(),
            ports_per_host: ports.len(),
            duration_ms: elapsed.as_millis(),
            hosts: out_hosts,
        };
        println!("{}", render_json(&report));
        return;
    }

    print!(
        "{}",
        render_terminal(&out_hosts, ips.len(), total, elapsed, &phases)
    );
}
