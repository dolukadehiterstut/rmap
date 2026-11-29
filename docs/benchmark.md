# Benchmarks

The reproducible harness lives in [`benchmarks/`](../benchmarks/README.md):
controlled scenarios, five measured runs per tool, JSON results and generated
Markdown reports. The numbers below are a dated historical snapshot from before
that harness; use the harness for new measurements rather than quoting them.

Measured on **2026-11-29** with rmap 0.3.0 and Nmap 7.993 on Linux
7.3.4-arch1-2 x86_64 (16 vCPU), built with Rust 1.100.0. Timings are wall clock
around each process measured with Python `perf_counter` (startup included);
three runs per tool, median reported. `hyperfine` was not available.

### Local baseline

Loopback with a temporary TCP listener on port 8080. Both tools scanned their
1,000 most common TCP ports; Nmap ran in connect mode (`-sT`) to match rmap.

| Tool | Target | Ports | Median time | Result |
|------|--------|-------|-------------|--------|
| rmap (default) | 127.0.0.1 | top 1000 TCP | 0.059 s | 1 open, 999 closed, 0 filtered |
| nmap `-sT --top-ports 1000` | 127.0.0.1 | top 1000 TCP | 0.092 s | 1 open, 999 closed, 0 filtered |

Both identified `8080/tcp` as open; rmap was 1.55x faster in this local test.
Loopback has no meaningful latency, loss or firewall delay, so **do not treat
this as a remote-network benchmark**.

### Remote host

**Third-party snapshot, not a VPS benchmark.** `demo.owasp-juice.shop`
(81.169.145.156) is a public demo host outside our control and may disappear or
change behaviour at any time. These numbers are a dated observation, not a
permanent reference; a measurement on a VPS you own is still needed for a
stable comparison.

Exact commands, run three times each from the same machine in the same window:

```bash
# rmap: rescan left at its default (--rescan-rounds 3); no --no-rescan
rmap demo.owasp-juice.shop --top 1000 -c 500 --json > /tmp/rmap.json

# Nmap in connect mode, no raw sockets or root
nmap -sT --top-ports 1000 demo.owasp-juice.shop -oX /tmp/nmap.xml
```

| Tool | Target | Ports | Runs (s) | Median (s) | Open ports | Closed | Filtered |
|------|--------|-------|----------|------------|------------|--------|----------|
| rmap 0.3.0 | `demo.owasp-juice.shop` | top 1000 TCP | 1.69, 1.76, 4.99 | **1.76** | 21, 80, 443, 8080 | 994 | 2 |
| nmap `-sT` 7.993 | `demo.owasp-juice.shop` | top 1000 TCP | 5.42, 4.75, 10.09 | **5.42** | 21, 80, 443, 8080 | not reported in XML by default | 2 |

On the median run rmap was **3.08x faster** than Nmap's connect scan.

**Completeness:** all 4 open ports found by Nmap were also found by rmap (4/4,
**100%**), with no discrepancies. This is a weak signal: with only four open
ports, one different result would swing the percentage. Both tools also saw 2
filtered ports, so much of the remaining difference is likely timeout and
rescan behaviour rather than detection accuracy. A warm-up run just before the
recorded set saw only 3 open ports and 93 filtered, most likely transient
filtering or rate limiting on the shared host; the three recorded runs were
consistent.
