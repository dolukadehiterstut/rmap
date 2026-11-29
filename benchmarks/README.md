# Reproducible benchmarks

This directory benchmarks `rmap` against Nmap with **equivalent TCP connect
scans**, controlled targets and machine-readable results. It does not benchmark
arbitrary public hosts, and normal CI never contacts an external VPS.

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
accuracy and filtered-port agreement. Summary statistics are median and p95
nearest-rank; every individual run is retained in JSON, so no cherry-picking is
possible. Environment (OS, Python, CPU count, `rmap --version`, `nmap --version`)
and the exact commands are included in the result file.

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
- No benchmark result is committed to this repository. Generate your own with
  the commands above; historical notes live in `docs/benchmark.md`.
