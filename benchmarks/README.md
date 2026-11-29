# Reproducible benchmarks

This directory benchmarks `rmap` against Nmap with **equivalent TCP connect
scans**, controlled targets and machine-readable results. It never scans
arbitrary public hosts, and normal CI never contacts an external VPS. The only
external targets are two explicitly sanctioned training hosts, handled by a
separate allowlisted script (see “Public authorized targets” below).

## Quick start

```bash
cargo build --release
./benchmarks/scripts/run-benchmark.sh local
```

The local scenario creates its own loopback listeners and closed control ports,
so it is safe to run anywhere. Five measured runs plus one discarded warmup per
tool are executed by default. Results are written to
`benchmarks/results/<scenario>-<timestamp>.json` and `.md`.

## Requirements and fail-closed behaviour

- Python 3.11+ with `tomllib` (standard library), Nmap in `PATH`, and a built
  `target/release/rmap`.
- Every scenario must set `authorized = true` and a non-empty `target`. Remote
  scenarios must also provide independently verified `expected_open` ports.
  Missing configuration fails with an actionable error **before** any scan.
- `runs` must be at least 5. Tool errors, timeouts or unparseable output abort
  the run; no failed run is silently dropped or retried.

## Scenarios

| File | Purpose |
|---|---|
| `scenarios/local.toml` | Loopback fixture: controlled open and closed ports, no external network |
| `scenarios/low-latency.toml` | Authorized low-latency VPS (fill in target and ground truth) |
| `scenarios/high-latency.toml` | Authorized higher-latency path |
| `scenarios/packet-loss.toml` | Authorized path with loss applied externally (document the method) |
| `scenarios/filtered.toml` | Authorized host with known firewall-dropped ports |

Remote scenarios are templates with `authorized = false` and empty targets on
purpose. Edit them only for infrastructure you control, and verify ground truth
from the host's own configuration (for example `ss`/`netstat` and firewall
rules). Do not point them at third-party hosts.

For the loss scenario, apply the impairment on a network you control (for
example Linux `tc qdisc netem`) and record the exact command in your run notes;
the runner does not modify network settings.

## Method

`benchmarks/config/benchmark.toml` pins the port timeout, concurrency and extra
arguments. Both tools scan the same ports with connect scans and no DNS or host
discovery:

- rmap: `-p <ports> -t <ms> -c <n> --no-rescan --no-shuffle --json`
- Nmap: `-n -Pn -sT -p <ports> ... -oX <file>`

`--no-rescan` is explicit: it makes the measured phase equivalent and avoids
comparing rmap's adaptive rescan rounds against a single Nmap pass. Shuffle is
also disabled so repeated runs probe the same order. Warmups are discarded.

For every run the runner records wall time (`perf_counter`, process startup
included), CPU seconds (`getrusage(RUSAGE_CHILDREN)` delta), peak child RSS,
open ports and filtered ports. From the open/filtered sets and the scenario's
ground truth it computes true positives, false positives, false negatives,
true negatives, precision, recall and accuracy (`score()` / `confusion()`).
Summary statistics are median and p95 nearest-rank; every individual run is
retained in JSON, so no cherry-picking is possible. Environment (OS, Python,
CPU count, `rmap --version`, `nmap --version`) and the exact commands are
included in the result file. The filtered-port agreement is reported alongside
the accuracy table, since silent filtered ports are a separate behaviour.

## Reports

```bash
# Re-render an existing result
python3 benchmarks/scripts/summarize.py benchmarks/results/<file>.json

# Compare the tools inside one result, or two result files
python3 benchmarks/scripts/compare-results.py benchmarks/results/<file>.json
python3 benchmarks/scripts/compare-results.py result-a.json result-b.json
```

`summarize.py` writes the Markdown report beside the JSON when invoked by the
runner; `compare-results.py` prints to stdout unless `--output` is given.

## Public authorized targets

`run_public.py` is intentionally separate from the local harness so it cannot
be pointed at an arbitrary host:

```bash
./benchmarks/scripts/run_public.py --root . --scenario scanme-nmap
./benchmarks/scripts/run_public.py --root . --scenario juice-shop
```

It accepts only `scanme.nmap.org` ([Nmap's example host](https://nmap.org/book/man.html))
and `demo.owasp-juice.shop` ([OWASP's guinea pig](https://owasp.org/www-project-juice-shop/)).
Each scenario must carry the matching `permission_url`, set `authorized = true`,
stay under concurrency 200, and pass a live HTTP(S) authorization-marker check
before the first packet. Scans are TCP connect only, with a small port list and
no service payloads. Accuracy is computed against an **independent stdlib
`socket.create_connection` oracle** to the resolved IPv4 address: TP/FP/FN/TN,
precision, recall and accuracy are reported per tool for the open and filtered
classes. The oracle observes the same network path, not host-local config, so
these figures are measured agreement with that probe rather than universal
accuracy. Cross-tool agreement is reported separately.

Dated JSON + Markdown evidence for both hosts is committed in `evidence/` and
linked from the README. Re-running the script writes new timestamped files;
only runs you are willing to publish should be committed.

## UDP accuracy fixtures

The UDP accuracy runner builds three fixtures with known ground truth inside a
throwaway `unshare -Urn` user/network namespace:

```bash
./benchmarks/scripts/udp_accuracy.py --root .
cargo test --test udp_accuracy
```

- **open**: a loopback UDP socket replies to the probe (`open` + banner);
- **closed**: an unbound port returns ICMP port-unreachable (`closed`);
- **firewall drop**: `iptables -A INPUT -p udp --dport <port> -j DROP` in the
  child namespace only, so the host firewall is untouched and rmap stays
  unprivileged (`open|filtered`).

`udp_ns_probe.sh` is the isolated fixture script; `udp_accuracy.py` writes dated
JSON + Markdown evidence with per-class TP/FP/FN/TN/precision/recall. A silence
over UDP cannot distinguish open from firewalled without a response, so
`open|filtered` is the expected conservative state for the DROP fixture.

## Limitations

- Peak RSS is a cumulative high-water mark across all child processes in the
  runner, not an exact per-run memory footprint. CPU seconds are child-process
  totals for each run.
- Timing includes process startup and is sensitive to machine load, DNS-free
  target selection, firewall behaviour and tool configuration.
- A controlled port set measures that port set only. Accuracy on a different
  network, loss profile or firewall setup must be measured separately.
- Small samples and transient filtering can swing percentages. Results are
  evidence for a specific environment, never a claim of universal superiority.
- Local/VPS results are not committed. Only dated, explicitly authorized public
  observations are kept in `evidence/` as proof of published numbers; generate
  your own with the commands above. Historical notes live in `docs/benchmark.md`.
