//! Command-line interface definition.

use clap::Parser;

#[derive(Parser)]
#[command(name = "rmap", version, about = "Fast async TCP port scanner")]
pub struct Args {
    /// Targets: IP, hostname or CIDR (e.g. 192.168.1.0/24)
    #[arg(required = true)]
    pub targets: Vec<String>,
    /// Ports: "80", "20-100" or "22,80,443,8000-8100" (default: the 1000 most common ports, like nmap)
    #[arg(short, long)]
    pub ports: Option<String>,
    /// Scan the N most common ports (default 1000; embedded frequency list)
    #[arg(long)]
    pub top: Option<usize>,
    /// Scan all 65535 ports
    #[arg(short = 'a', long)]
    pub all: bool,
    /// Number of simultaneous connections
    #[arg(short, long, default_value_t = 500)]
    pub concurrency: usize,
    /// Lower bound for adaptive concurrency
    #[arg(long, default_value_t = 1)]
    pub min_concurrency: usize,
    /// Keep concurrency fixed instead of adapting it
    #[arg(long)]
    pub no_adapt: bool,
    /// Connect timeout in ms (default: auto, measured from the target RTT)
    #[arg(short, long)]
    pub timeout_ms: Option<u64>,
    /// Retries for filtered (timed-out) ports
    #[arg(short, long, default_value_t = 0)]
    pub retries: u32,
    /// Legacy alias for --service: grab banners and detect services
    #[arg(short = 'b', long)]
    pub banner: bool,
    /// Suppress the ASCII banner in terminal output
    #[arg(long)]
    pub no_banner: bool,
    /// Force active service probes (also enabled by --banner)
    #[arg(long)]
    pub service: bool,
    /// Directory with TOML service signatures (overrides embedded signatures)
    #[arg(long, value_name = "DIR")]
    pub probe_dir: Option<String>,
    /// Best-effort OS family guess from existing service evidence (no extra probes)
    #[arg(long)]
    pub os_detect: bool,
    /// Run host discovery first and skip hosts that do not respond
    #[arg(long)]
    pub ping: bool,
    /// Output results as JSON
    #[arg(long)]
    pub json: bool,
    /// Scan UDP ports instead of TCP
    #[arg(long)]
    pub udp: bool,
    /// Disable randomized scan order
    #[arg(long)]
    pub no_shuffle: bool,
    /// Disable the automatic slower rescan of filtered ports
    #[arg(long)]
    pub no_rescan: bool,
    /// Max number of adaptive rescan rounds for filtered ports (each round is slower)
    #[arg(long, default_value_t = 3)]
    pub rescan_rounds: u32,
    /// Limit probes per second
    #[arg(long)]
    pub max_rate: Option<u64>,
}
