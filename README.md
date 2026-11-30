# rmap
[![CI](https://github.com/dolukadehiterstut/rmap/actions/workflows/ci.yml/badge.svg)](https://github.com/dolukadehiterstut/rmap/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Fast async TCP/UDP port scanner: it finds open ports and services on hosts you own, with a small auditable codebase instead of nmap's full stack.

```console
$ rmap 45.33.32.156 --top 3 --service
 _ __ _ __ ___   __ _ _ __
| '__| '_ ` _ \ / _` | '_ \
| |  | | | | | | (_| | |_) |
|_|  |_| |_| |_|\__,_| .__/
                     |_|

Host: 45.33.32.156  (2 closed, 0 filtered)
  80/tcp    open      http            Server: Apache/2.4.7 (Ubuntu)
```

The ASCII banner goes to **stdout** in terminal reports by default;
`--no-banner` suppresses it. `--json` stdout stays pure JSON and never contains
it. `rmap` reports resolved addresses; `scanme.nmap.org`
is used in the usage examples below when DNS resolution is convenient.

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
- Service/version detection from [TOML + regex signatures](docs/service-signatures.md) and a lightweight HTTP `HEAD` probe, with port-based fallback (`--service` forces active probes, `-b/--banner` is a legacy alias, `--probe-dir` adds your own signatures)
- Best-effort OS family hints with `--os-detect`, using only evidence already
  collected from services and banners ([method and limits](docs/os-detection.md))
- Machine-readable `--json` output ([schema v3](docs/json-schema.md))
- Automatically raises the file-descriptor limit on Unix

## Install

The crates.io package is `rmap-scanner`; the installed command is `rmap`.

```bash
cargo install rmap-scanner

# Current source from GitHub, if you want unreleased changes
cargo install --git https://github.com/dolukadehiterstut/rmap
```

A checkout can still be built directly with `cargo build --release`.

### Arch Linux (AUR)

The `rmap-bin` package installs the official release binary into `/usr/bin/rmap`.
Once it has been submitted to the AUR:

```bash
git clone https://aur.archlinux.org/rmap-bin.git
cd rmap-bin
makepkg -si
```

The package files are in [packaging/aur/](packaging/aur/); see
[docs/aur.md](docs/aur.md) for the current submission status.

## Requirements

- Rust **1.85.0+** to build or install from source (declared as `rust-version` in
  `Cargo.toml`; CI verifies it with a 1.85.0 build job and pins 1.100.0 for the
  main checks).
- Linux, macOS, BSD and other Unix-like systems. Windows is not supported. On
  Unix rmap raises the file-descriptor limit.
- No root/admin privileges and no raw sockets: TCP uses `connect()` and UDP uses
  connected sockets.

## Limitations

- NAT devices, middleboxes and proxies can rewrite or drop banners, so service
  labels and versions are evidence, not ground truth.
- Banners can be stale or deliberately misleading; `--service` probes are still
  heuristics.
- `--os-detect` is a weak, evidence-only guess: a `connect()` scan cannot observe
  TTL, TCP window or other packet fingerprints, and containers or proxies can
  mislead it. It returns `Unknown` when evidence is absent or conflicting.
- UDP silence is `open|filtered`: an open port and a firewall drop look the same.
- Signatures from `--probe-dir` are your responsibility; syntax is validated but
  correctness is not.
- On rate-limited targets use `--max-rate` with a lower `-c` and longer `-t`;
  aggressive scans can turn useful results into `filtered`.

## Usage

```bash
# Scan the 20 most common ports on a host with service detection
rmap scanme.nmap.org --top 20 --service

# Discover live hosts in a subnet, then scan them
rmap 192.168.1.0/24 --ping --top 50

# Full port range, high concurrency, JSON output
rmap 10.0.0.5 -p 1-65535 -c 5000 --json > scan.json

# UDP scan; unresponsive ports are ambiguous, so they are open|filtered
rmap 10.0.0.5 --udp --top 50

# Heuristic OS-family hint from the banners the scan already collects
rmap 192.168.1.10 --top 50 --service --os-detect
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
  -b, --banner                 Legacy alias for --service: grab banners and detect services
      --no-banner              Suppress the ASCII banner in terminal output
      --service                Force active service probes (also enabled by --banner)
      --probe-dir <DIR>        TOML service signatures; overrides embedded signatures
      --os-detect              Best-effort OS family hint from existing evidence
      --ping                   Host discovery before scanning
      --json                   JSON output
      --udp                    Scan UDP ports instead of TCP
      --no-shuffle             Disable randomized scan order
```

### OS detection (heuristic)

`--os-detect` adds an `OS Detection` block to terminal reports and an optional
`os` object to JSON hosts. It classifies only service names, versions and
banners already collected by the scan, with **no extra probes and no raw
packet data**. Families: Linux, Windows, FreeBSD, OpenBSD, macOS or Unknown;
confidence: High, Medium, Low or Unknown. See
[docs/os-detection.md](docs/os-detection.md) before relying on a guess.

IPv6 targets use a 64-probe concurrency cap; rmap prints a notice when it applies.

### Example output

```
Host: 192.168.1.10  (1021 closed, 0 filtered)
  PORT      STATE   SERVICE          BANNER
  22/tcp    open    ssh 9.6         SSH-2.0-OpenSSH_9.6
  80/tcp    open    nginx 1.25      Server: nginx/1.25
```

![rmap terminal output with service detection](docs/screenshot-service-detection.png)

UDP output uses `/udp` rows and reports silence separately:

```
Host: 192.168.1.10  (0 closed, 0 filtered, 1 open|filtered)
  PORT      STATE         SERVICE         BANNER
  161/udp   open|filtered snmp
```

`--json` writes one document to stdout; progress and diagnostics go to stderr:

```json
{
  "schema_version": "3",
  "hosts_scanned": 1,
  "ports_per_host": 1,
  "duration_ms": 1,
  "hosts": [{
    "ip": "127.0.0.1",
    "open": [{
      "port": 22,
      "state": "open",
      "service": "ssh",
      "version": "9.6",
      "confidence": "high",
      "banner": "SSH-2.0-OpenSSH_9.6"
    }],
    "closed": 0,
    "filtered": 0,
    "filtered_ports": [],
    "proto": "tcp",
    "open_filtered": 0,
    "open_filtered_ports": []
  }]
}
```

For automation, pipe it to `jq '.hosts[0].open[].service'`. Full field contract:
[docs/json-schema.md](docs/json-schema.md).

[Terminal demo (`docs/demo.cast`)](docs/demo.cast) — recorded against a local
listener; playback needs `asciinema` (`pip install asciinema`). Play it with
`asciinema play docs/demo.cast` or regenerate it with
[`scripts/record-demo.sh`](scripts/record-demo.sh). No remote host is contacted.

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Scan finished; the status says nothing about open ports |
| `2` | Invalid argument: bad port spec, bad `--probe-dir`, or clap usage error |
| `3` | Runtime failure: unresolvable target or I/O error |

Read results from JSON, not from the status: `rmap ... --json > scan.json` then
`jq '.hosts[0].open[].port' scan.json`. See [docs/exit-codes.md](docs/exit-codes.md).

## How it works

`rmap` shuffles `(ip, port)` pairs and drives them through a bounded
`buffer_unordered` stream. TCP probes are **open** (handshake), **closed** (RST)
or **filtered** (timeout); `--udp` uses connected sockets, where silence is
**open|filtered**. IPv6 uses the same TCP discovery with concurrency capped at 64,
and IPv4-mapped IPv6 targets are reported as IPv4. No raw sockets or root needed.

Open ports are matched against MIT-licensed TOML + regex signatures; `--probe-dir`
prepends your own signatures. Adaptive concurrency halves on high timeout ratios
and recovers after clean windows, bounded by `--min-concurrency` and `--max-rate`.

## Benchmarks

The reproducible harness (controlled scenarios, 5 runs per tool, JSON results
and generated Markdown reports) is in [benchmarks/](benchmarks/README.md):
`./benchmarks/scripts/run-benchmark.sh local`. Full commands, flags and
run-by-run timings for the historical snapshot are in
[docs/benchmark.md](docs/benchmark.md).

### Local baseline

Median of three runs on loopback with a temporary listener on `8080/tcp`:

| Tool | Target | Ports | Median time | Result |
|------|--------|-------|-------------|--------|
| rmap (default) | 127.0.0.1 | top 1000 TCP | 0.059 s | 1 open, 999 closed, 0 filtered |
| nmap `-sT --top-ports 1000` | 127.0.0.1 | top 1000 TCP | 0.092 s | 1 open, 999 closed, 0 filtered |

Both identified `8080/tcp` as open; rmap was 1.55x faster here. Loopback has no
meaningful latency, loss or firewall delay, so this is not a remote benchmark.

### Authorized public targets (verified 2026-11-29)

Measured with the allowlisted harness
[`run_public.py`](benchmarks/scripts/run_public.py): rmap 0.4.0 vs Nmap 7.993,
Linux 7.3.4 (16 CPUs), **5 measured runs + 1 discarded warmup per tool**.
Only two publicly sanctioned hosts are accepted, and a live HTTP(S) marker is
verified before any scan:

- `scanme.nmap.org` — [Nmap's own example target](https://nmap.org/book/man.html),
  whose page title is literally “Go ahead and ScanMe!”
- `demo.owasp-juice.shop` — [OWASP Juice Shop](https://owasp.org/www-project-juice-shop/),
  explicitly offered as a “guinea pig” for security tools

```bash
cargo build --release
./benchmarks/scripts/run_public.py --root . --scenario scanme-nmap
./benchmarks/scripts/run_public.py --root . --scenario juice-shop
```

| Tool | Target | Ports | Median | p95 | Open ports |
|------|--------|-------|-------:|----:|------------|
| rmap 0.4.0 | scanme.nmap.org | 22,80,443,8080 | 0.2572 s | 0.2626 s | 22, 80 |
| nmap `-sT` 7.993 | scanme.nmap.org | 22,80,443,8080 | 0.2797 s | 0.5183 s | 22, 80 |
| rmap 0.4.0 | demo.owasp-juice.shop | 80,443,8080 | 0.1230 s | 0.1243 s | 80, 443, 8080 |
| nmap `-sT` 7.993 | demo.owasp-juice.shop | 80,443,8080 | 0.1513 s | 0.1631 s | 80, 443, 8080 |

Median time ratio rmap/Nmap: `0.9196` (scanme) and `0.8130` (Juice Shop).
All 5 runs per tool agreed, and both tools returned the same open-port sets.
One Nmap scanme run took 0.518 s; it was kept — no run was discarded.
Raw per-run data, exact commands, environment, permission sources and the live
verification response are committed as evidence:
[scanme JSON](benchmarks/evidence/scanme-nmap-20261129T2305Z.json),
[scanme report](benchmarks/evidence/scanme-nmap-20261129T2305Z.md),
[Juice Shop JSON](benchmarks/evidence/juice-shop-20261129T2305Z.json),
[Juice Shop report](benchmarks/evidence/juice-shop-20261129T2305Z.md).

#### Accuracy vs an independent TCP oracle

Ground truth here is a separate Python `socket.create_connection` probe against
the **same resolved IPv4 address**, not rmap or Nmap. Connect success = open,
explicit refusal = closed, timeout/unreachable = filtered. Per-class confusion
matrix and precision/recall (open class, the class with positive ground truth):

| Target | Tool | TP | FP | FN | TN | Precision | Recall |
|--------|------|---:|---:|---:|---:|---:|---:|
| scanme | rmap | 2 | 0 | 0 | 2 | 1.0000 | 1.0000 |
| scanme | nmap | 2 | 0 | 0 | 2 | 1.0000 | 1.0000 |
| Juice Shop | rmap | 3 | 0 | 0 | 0 | 1.0000 | 1.0000 |
| Juice Shop | nmap | 3 | 0 | 0 | 0 | 1.0000 | 1.0000 |

- **False positives:** 0 for both tools on both hosts.
- **False negatives:** 0 for both tools on both hosts.
- **Precision = recall = 1.0** for the open class on these small port sets.
- Neither host had any filtered ground-truth ports, so filtered precision and
  recall are `n/a` (all ports were correctly treated as non-filtered, TN = 4
  and TN = 3 respectively).

**Caveat:** the oracle is another observation from the same network path, not
host-local configuration; the public hosts are outside our control. These
figures show agreement with that probe on 4 and
3 ports respectively — they are not universal scanner accuracy. The full
per-class JSON (including the `filtered` rows) is in the linked evidence files.

### UDP accuracy: open, closed and firewall-dropped packets

Three separate fixtures are generated in a throwaway `unshare -Urn` user/network
namespace. The DROP rule lives only in that namespace: the host firewall is never
touched and rmap remains unprivileged. Reproduce with:

```bash
./benchmarks/scripts/udp_accuracy.py --root .
cargo test --test udp_accuracy
```

| Ground truth | How it is made | rmap state | Expected |
|---|---|---|---|
| open UDP service | loopback socket replies `pong` | `open` (banner `pong`) | `open` |
| closed UDP port | unbound port → ICMP port-unreachable | `closed` | `closed` |
| firewall-dropped | `iptables -A INPUT -p udp --dport <port> -j DROP` in the child netns | `open\|filtered` | `open\|filtered` |

| Class | TP | FP | FN | TN | Precision | Recall |
|-------|---:|---:|---:|---:|---:|---:|
| open | 1 | 0 | 0 | 2 | 1.0 | 1.0 |
| closed | 1 | 0 | 0 | 2 | 1.0 | 1.0 |
| open\|filtered (firewall drop) | 1 | 0 | 0 | 2 | 1.0 | 1.0 |

Overall **3/3 fixtures classified correctly**. Evidence:
[UDP JSON](benchmarks/evidence/udp-accuracy-20261129T2305Z.json) and
[UDP report](benchmarks/evidence/udp-accuracy-20261129T2305Z.md). The three Rust
integration tests are `open_udp_service_is_reported_open`,
`closed_udp_port_is_reported_closed` and
`firewall_dropped_udp_packets_are_reported_open_filtered`; the last one skips
only where user namespaces or iptables are unavailable, and the committed
evidence records a real run where it executed. Silence over UDP is inherently
ambiguous: a firewall drop is conservatively reported as `open|filtered`, never
as definitively open or closed.

**What the public measurements prove:** timing, cross-tool agreement and
agreement with an independent probe on these ports on this network path at that
time. **What they do not prove:** universal accuracy or superiority. No failed or
slow run was dropped. Both tools used TCP connect scans only (no raw sockets,
root or service payloads). A dedicated VPS measurement is still needed for a
permanent controlled reference. An earlier 0.3.0 snapshot remains in
[docs/benchmark.md](docs/benchmark.md) for history.

### Test evidence

`cargo test --all-targets` produced **164 passed, 0 failed** across 14 test
binaries; the full output is committed at
[benchmarks/evidence/test-run-20261130T0004Z.log](benchmarks/evidence/test-run-20261130T0004Z.log).
This includes the Linux high-water-mark regression in
`tests/memory_bounds.rs`. `cargo fmt --all -- --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo build --release --locked`,
`cargo package --list`, `cargo publish --dry-run --locked` and
`cargo +1.85.0 build --release --locked` also passed locally.

### GitHub Actions proof

The **same** commands and test suite passed on GitHub Actions for the latest
code commit [`4200a5a`](https://github.com/dolukadehiterstut/rmap/commit/4200a5a)
(memory bounds, guardrails and 164-test evidence):

- [Run 46326757513](https://github.com/dolukadehiterstut/rmap/actions/runs/46326757513)
  — `completed` / `success` (2026-11-30).
- [fmt, clippy, test, release build](https://github.com/dolukadehiterstut/rmap/actions/runs/46326757513/job/141547233515)
  — success: **164 passed, 0 failed** across 14 test binaries, the same count as
  locally. This includes the three UDP accuracy tests
  (`open_udp_service_is_reported_open`, `closed_udp_port_is_reported_closed`,
  `firewall_dropped_udp_packets_are_reported_open_filtered`, no skip), the
  `adversarial_signature_documents_are_bounded` unit test, the
  `malformed_signature_input_keeps_peak_memory_bounded` `VmHWM` regression and
  the documentation guardrails. The same job also ran `cargo package --list`
  and `cargo publish --dry-run --locked` successfully.
- [Rust 1.85.0 (MSRV) build](https://github.com/dolukadehiterstut/rmap/actions/runs/46326757513/job/141547233543)
  — success.
- [cargo audit](https://github.com/dolukadehiterstut/rmap/actions/runs/46326757513/job/141547233551)
  and [cargo deny check](https://github.com/dolukadehiterstut/rmap/actions/runs/46326757513/job/141547233304)
  — both success.

**Evidence timestamp check.** Filenames use the UTC minute the run started;
files are written when it finishes. Filesystem mtimes are
`2026-11-29T23:34:36Z` for the fuzz log/JSON (start `23:31Z`),
`2026-11-29T23:57:19Z` for the memory probe and `2026-11-30T00:04:39Z` for the
current test log. They were checked against `date -u` before publication (at
`23:51:36Z` the 23:31Z/23:36Z files were already in the past), so none of the
committed evidence was published before it existed.

The workflow runs `cargo fmt --all -- --check`, `cargo clippy --all-targets --
-D warnings`, `cargo test --all-targets`, `cargo build --release`,
`cargo package --list` and `cargo publish --dry-run --locked`.
CI never scans a public target. It only builds and tests local fixtures.

### Fuzzing evidence

Measured with [`record_fuzz.py`](fuzz/scripts/record_fuzz.py), which runs each
pure harness with `cargo +nightly fuzz run <target> -- -max_total_time=60
-timeout=5 -print_final_stats=1` and captures the raw libFuzzer output. Rust
1.102.0-nightly, cargo-fuzz 0.13.2, Linux 7.3.4 (16 CPUs):

| Target | Wall (s) | Executed | Exec/s | New corpus units | Peak RSS (MB) | Bugs found |
|--------|---------:|---------:|-------:|-----------------:|--------------:|-----------:|
| `target_parser` | 61.26 | 467,324 | 7,661 | 2,575 | 477 | 0 |
| `port_parser` | 61.31 | 126,954 | 2,081 | 224 | 342 | 0 |
| `signature_parser` | 62.12 | 973,807 | 15,964 | 5,071 | 506 | 0 |

**Total: 1,568,085 executed test units in 184.69 s wall time. Bugs found: 0**
— no crash artifact, panic or sanitizer error was reported; the fuzzer wrote no
file under `fuzz/artifacts/`. A 60-second budget cannot prove the absence of
bugs, and the harnesses perform no DNS, network, root or raw-socket operations.
Evidence: [raw log](fuzz/evidence/fuzz-20261129T2331Z.log),
[JSON stats](fuzz/evidence/fuzz-20261129T2331Z.json) and
[summary](fuzz/evidence/fuzz-20261129T2331Z.md). The fuzz workspace is isolated
from the published crate.

### Memory bounds for malformed signatures

The `signature_parser` fuzz run reported **506 MB peak RSS** (40 MB at the first
sample, 5,079 RSS samples over 60 s, 5,071 new corpus units). Inspecting the
[raw log](fuzz/evidence/fuzz-20261129T2331Z.log) shows a gradual rise, not a
single large allocation: libFuzzer keeps the growing corpus while feeding tens
of thousands of generated TOML documents through the regex compiler. The
production parser had no limit on document size, signature count or compiled
regex size, so one adversarial input could request an arbitrarily large
automaton. (The other two targets also grew — 477 MB and 342 MB — for the same
reason; RSS is the **fuzzer process**, not the scanner's steady-state usage.)

[`src/service.rs`](src/service.rs) now enforces hard bounds: `MAX_TOML_BYTES`
1 MiB, `MAX_SIGNATURES` 128, `MAX_PATTERN_BYTES` 2,048 and a regex compiler
`size_limit` of 512 KiB. The embedded table has 19 entries and is 2,962 bytes,
so real custom signature files still fit comfortably. Oversized documents,
too many signatures and patterns whose NFA would exceed the limit are rejected
with a clear error before any scan starts.

Measured with [`examples/memory_probe.rs`](examples/memory_probe.rs)
(`cargo run --release --example memory_probe`), Linux `VmHWM` before/after each
input; [committed output](benchmarks/evidence/memory-probe-20261129T2357Z.log):

| Case | VmHWM delta | Accepted |
|------|------------:|----------|
| Embedded detector | 2,400 KB | yes |
| 32 bounded adversarial signatures (`[a-z]{1,1000}`) | 14,280 KB | yes |
| 129 signatures | 0 KB | no |
| Expanding regex `(?:a|b){100000}` | 0 KB | no |
| 1 MiB+ document | 0 KB | no |

[`tests/memory_bounds.rs`](tests/memory_bounds.rs) turns this into a Linux
regression test: 16 iterations of a maximal bounded TOML must keep VmHWM growth
below 64 MiB on every CI run; representative measured deltas are in the probe
log above). This bounds **per-input parser allocations**; it does not claim
that libFuzzer's own allocator or corpus never grows during a long campaign,
and a green test is not a proof that every possible regex is cheap.

## Roadmap

- [x] UDP scanning
- [x] Minimal service/version detection (MIT signature set)
- [x] OS fingerprinting heuristics (indicative, not definitive)
- [x] Reproducible benchmark harness with JSON/Markdown reports
- [x] Fuzz targets for target, port and signature parsers
- [x] IPv6 targets, CIDR and TCP-based host discovery (concurrency capped at 64)
- [ ] XML output (not planned for 1.0)

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --release
cargo package --list
```

Maintainers: [docs/release.md](docs/release.md) describes the tag-driven
release and OIDC publishing flow.

Fuzz the parsers with the isolated workspace in [fuzz/](fuzz/README.md)
(requires `cargo-fuzz` and nightly):

```bash
cargo fuzz run target_parser
cargo fuzz run port_parser
cargo fuzz run signature_parser
```

## License

MIT, see [LICENSE](LICENSE).
