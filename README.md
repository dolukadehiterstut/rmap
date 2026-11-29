# rmap
[![CI](https://github.com/dolukadehiterstut/rmap/actions/workflows/ci.yml/badge.svg)](https://github.com/dolukadehiterstut/rmap/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Fast async TCP/UDP port scanner: it finds open ports and services on hosts you own, with a small auditable codebase instead of nmap's full stack.
Install with one command: `cargo install rmap-scanner`

```console
$ rmap scanme.nmap.org --top 3 -b
Host: 45.33.32.156  (2 closed, 0 filtered)
  80/tcp    open      http            Server: Apache/2.4.7 (Ubuntu)
```

> **Legal notice:** use `rmap` only on systems you own or are explicitly authorized to test.
> See [SECURITY.md](SECURITY.md).

## Features

- Async TCP connect scan with configurable concurrency (default 500)
- UDP scanning with `--udp` (connected sockets, no root); silence is reported as `open|filtered`
- Adaptive concurrency: halves on high timeout ratios, recovers after clean windows (`--no-adapt` to disable)
- Targets: IPv4/IPv6 addresses, hostnames, multiple targets, CIDR ranges (`192.168.1.0/24`, `2001:db8::/126`); IPv4-mapped IPv6 is normalized to IPv4
- Host discovery (`--ping`): a host counts as alive if it accepts **or** actively refuses (RST) a TCP probe
- Port specs: `80`, `20-100`, `22,80,443,8000-8100`, or `--top N` for the most common ports
- Smart retries: only timed-out (filtered) ports are retried; RST (closed) returns immediately
- Randomized scan order to spread load and reduce rate-limit / IDS triggers
- Banner grabbing with a lightweight HTTP `HEAD` probe
- Service/version detection from [TOML + regex signatures](docs/service-signatures.md), with port-based fallback (`--service` forces active probes, `--probe-dir` adds your own signatures)
- Machine-readable `--json` output (schema v3)
- Automatically raises the file-descriptor limit on Unix

## Install

The crates.io package is `rmap-scanner`; the installed command is still `rmap`.

```bash
# Published release (requires a published crate version)
cargo install rmap-scanner

# Current source from GitHub, if you want unreleased changes
cargo install --git https://github.com/dolukadehiterstut/rmap
```

Source builds from a checkout still work with `cargo build --release` under
`Development` below.

## Usage

```bash
# Scan the 20 most common ports on a host with banner grabbing
rmap scanme.nmap.org --top 20 -b

# Discover live hosts in a subnet, then scan them
rmap 192.168.1.0/24 --ping --top 50

# Full port range, high concurrency, JSON output
rmap 10.0.0.5 -p 1-65535 -c 5000 --json > scan.json

# UDP scan; unresponsive ports are ambiguous, so they are open|filtered
rmap 10.0.0.5 --udp --top 50
```

```
Usage: rmap [OPTIONS] <TARGETS>...

Options:
  -p, --ports <PORTS>          Ports: "80", "20-100", "22,80,443" (default: top 1000, like nmap)
      --top <N>                Scan the N most common ports (default 1000)
      -a, --all                Scan all 65535 ports
  -c, --concurrency <N>        Simultaneous connections [default: 500]
      --min-concurrency <N>    Adaptive concurrency floor [default: 1]
      --no-adapt               Keep concurrency fixed
  -t, --timeout-ms <MS>        Connect timeout in ms [default: auto from RTT]
  -r, --retries <N>            First-pass retries for filtered ports [default: 0]
      --no-rescan              Disable the automatic slower rescan of filtered ports
      --rescan-rounds <N>      Max adaptive rescan rounds [default: 3]
      --max-rate <N>           Limit first pass to N probes/second and cap adaptive growth
  -b, --banner                 Banner grabbing / HTTP probe
      --service                Force active service probes without --banner
      --probe-dir <DIR>        TOML service signatures; overrides embedded signatures
      --ping                   Host discovery before scanning
      --json                   JSON output
      --udp                    Scan UDP ports instead of TCP
      --no-shuffle             Disable randomized scan order
```

### Example output

```
Host: 192.168.1.10  (1021 closed, 0 filtered)
  PORT      STATE   SERVICE          BANNER
  22/tcp    open    ssh 9.6         SSH-2.0-OpenSSH_9.6
  80/tcp    open    nginx 1.25      Server: nginx/1.25
```

UDP output uses `/udp` rows and reports silence separately:

```
Host: 192.168.1.10  (0 closed, 0 filtered, 1 open|filtered)
  PORT      STATE         SERVICE         BANNER
  161/udp   open|filtered snmp
```

<!-- TODO: replace with a real terminal screenshot or asciinema recording -->

## How it works

`rmap` builds a list of `(ip, port)` pairs, shuffles it, and drives it through a bounded
`buffer_unordered` stream so that at most *N* connections are in flight. Each probe is
classified as **open** (handshake completes), **closed** (RST / connection refused) or
**filtered** (timeout after retries). With `--udp`, connected UDP sockets are used
instead: an ICMP port-unreachable response means **closed**, any datagram means
**open**, and silence means **open|filtered** because UDP cannot distinguish an open
port from one blocked by a firewall. No raw sockets or root are required. IPv6
hosts use the same TCP connect/refuse discovery (no NDP) with concurrency capped
at 64; IPv4-mapped IPv6 targets are reported as IPv4.
Open ports are matched against a small MIT-licensed TOML signature table compiled to
case-insensitive regexes to identify a service and version. `--probe-dir` prepends your own
`[[signature]]` files so local probes can override built-in labels; when nothing matches,
the port number is used with low confidence. Every second, the adaptive controller halves
concurrency when more than 10% of probes timed out and grows it by 10% after three
clean windows, never below `--min-concurrency` or above `--max-rate` (the starting
concurrency when `--max-rate` is absent).

## Benchmarks

The numbers below are a **local loopback baseline only**, not a remote-network benchmark.
[docs/benchmark.md](docs/benchmark.md) contains the VPS measurement
template; its remote rows are intentionally left as `TBD` until you run the
commands on your own host.

| Tool | Target | Ports | Median time | Result |
|------|--------|-------|-------------|--------|
| rmap (default) | 127.0.0.1 | top 1000 TCP | 0.059 s | 1 open, 999 closed, 0 filtered |
| nmap `-sT --top-ports 1000` | 127.0.0.1 | top 1000 TCP | 0.092 s | 1 open, 999 closed, 0 filtered |

Both identified `8080/tcp` as open; rmap was 1.55x faster in this local test.
Loopback has no meaningful latency, loss or firewall delay, so this result does not
measure performance or accuracy on remote networks.

## Roadmap

- [x] UDP scanning
- [x] Minimal service/version detection (MIT signature set)
- [ ] OS fingerprinting heuristics
- [x] IPv6 targets, CIDR and TCP-based host discovery (concurrency capped at 64)
- [ ] XML output

## Development

```bash
cargo test
cargo fmt --all
cargo clippy --all-targets
```

## License

MIT, see [LICENSE](LICENSE).
