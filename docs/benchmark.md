# Benchmarks

## Remote public-demo measurement (2026-11-29)

**This is not a VPS benchmark.** It was measured from a local workstation against
the public OWASP Juice Shop demo host, which the project owner explicitly
authorized for scanning. Use it as a real remote-network data point, not as
evidence of performance on a VPS you control.

Environment:

- Client: Linux 7.3.4-arch1-2 x86_64, 16 vCPU, Rust 1.100.0, rmap 0.3.0, Nmap 7.993
- Target: `demo.owasp-juice.shop` (81.169.145.156), top 1000 TCP ports
- Timing: wall clock around each process measured with Python `perf_counter`;
  three runs per tool, median reported. Startup time is included.
- Both tools use TCP connect mode (`rmap` default, `nmap -sT`): no raw sockets, no root.

Commands, run three times each from the same machine in the same window:

```bash
rmap demo.owasp-juice.shop --top 1000 -c 500 --json > /tmp/rmap.json
nmap -sT --top-ports 1000 demo.owasp-juice.shop -oX /tmp/nmap.xml
```

| Tool | Target | Ports | Runs (s) | Median (s) | Open ports | Closed | Filtered |
|------|--------|-------|----------|------------|------------|--------|----------|
| rmap 0.3.0 | `demo.owasp-juice.shop` | top 1000 TCP | 1.69, 1.76, 4.99 | **1.76** | 21, 80, 443, 8080 | 994 | 2 |
| nmap `-sT` 7.993 | `demo.owasp-juice.shop` | top 1000 TCP | 5.42, 4.75, 10.09 | **5.42** | 21, 80, 443, 8080 | not reported in XML by default | 2 |

On the median run rmap was **3.08x faster** than Nmap's connect scan.

**Completeness:** all 4 open ports found by Nmap were also found by rmap
(4/4, **100%**), and both reported 2 filtered ports. No discrepancies between
the two open-port sets. A warm-up run just before the recorded set saw only 3
open ports and 93 filtered, most likely transient filtering or rate limiting on
the shared demo host; the three recorded runs were consistent. Results are
specific to this network path and time and do not generalise to other hosts.

## Local loopback baseline (measured, not remote)

These numbers were measured during development on loopback with a temporary TCP
listener on port 8080. Both tools scanned their 1,000 most common TCP ports;
Nmap ran in connect mode (`-sT`) to match rmap. Times are medians of three runs
and include process startup.

| Tool | Target | Ports | Median time | Result |
|------|--------|-------|-------------|--------|
| rmap (default) | 127.0.0.1 | top 1000 TCP | 0.059 s | 1 open, 999 closed, 0 filtered |
| nmap `-sT --top-ports 1000` | 127.0.0.1 | top 1000 TCP | 0.092 s | 1 open, 999 closed, 0 filtered |

Both identified `8080/tcp` as open; rmap was 1.55x faster in this local test.
Loopback has no meaningful latency, loss or firewall delay, so **do not treat
this as a remote-network benchmark**.
