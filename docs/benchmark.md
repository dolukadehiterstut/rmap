# Benchmarks

**Status: skeleton — remote numbers are not measured yet.** Every `TBD` below
must be filled with results from a machine you own before publishing a
comparison. Do not quote this file as evidence of VPS performance until then.

## What to record

For each run, write down:

- VPS provider, region, CPU model/vCPU count, RAM, OS and kernel version
- rmap version and commit, Nmap version, Rust toolchain used to build rmap
- Target address, its reachability from the VPS, and whether it is yours
- Exact commands, number of runs and how the median was chosen
- Any rate limits, packet loss or IDS behaviour observed during the scan

Only scan hosts you own or are explicitly allowed to test.

## Remote workload template

Run each command at least three times from the same VPS against the same target
and record the median wall-clock time. `hyperfine` is convenient but not
required; `/usr/bin/time -f %e` works too.

```bash
# TCP connect scan, most common 1000 ports, JSON to keep stdout deterministic
hyperfine --warmup 1 --runs 5 \
  'rmap <HOST> --top 1000 -c 500 --json > /tmp/rmap.json'

# Nmap in connect mode so it does not rely on raw sockets or SYN privileges
hyperfine --warmup 1 --runs 5 \
  'nmap -sT --top-ports 1000 <HOST> -oX /tmp/nmap.xml'
```

| Tool | Target | Ports | Median time | Open / closed / filtered | Notes |
|------|--------|-------|-------------|--------------------------|-------|
| rmap `<version>` | `TBD` | top 1000 TCP | `TBD` | `TBD` | fill after measuring |
| nmap `-sT --top-ports 1000` | `TBD` | top 1000 TCP | `TBD` | `TBD` | same host and window |

Replace `TBD` with measured values. If the two scans do not see the same open
ports, report the discrepancy instead of only comparing timings.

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
