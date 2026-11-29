#!/usr/bin/env python3
"""Render a machine-readable benchmark result as a Markdown report."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def render_report(report: dict) -> str:
    scenario = report["scenario"]
    comparison = report["comparison"]
    environment = report["environment"]
    lines = [
        f"# Benchmark report: {scenario['name']}",
        "",
        f"Generated: `{report['generated_at']}`",
        "",
        scenario["description"] or "No scenario description.",
        "",
        "## Environment",
        "",
        f"- OS: `{environment['os']}`",
        f"- Python: `{environment['python']}`, CPUs: `{environment['cpu_count']}`",
        f"- {environment['rmap_version']}",
        f"- {environment['nmap_version']}",
        "",
        "## Configuration",
        "",
        f"- Target: `{scenario['target']}`"
        + (" (fixture created by the runner)" if scenario["fixture"] else ""),
        f"- Ports: `{scenario['port_spec']}`",
        f"- Runs: {scenario['runs']} measured + {scenario['warmup_runs']} discarded warmup",
        f"- Timeout: {scenario['timeout_ms']} ms, rmap concurrency: {scenario['rmap_concurrency']}",
        f"- rmap extra args: `{scenario['rmap_extra_args']}`",
        f"- nmap extra args: `{scenario['nmap_extra_args']}`",
        f"- Expected open: `{scenario['expected_open']}`",
        f"- Expected filtered: `{scenario['expected_filtered']}`",
        "",
        "## Commands",
        "",
    ]
    for tool in ("rmap", "nmap"):
        sample = next((run for run in report["runs"] if run["tool"] == tool), None)
        lines.append(f"- `{tool}`: `{sample['command'] if sample else 'not run'}`")
    lines += [
        "",
        "## Results",
        "",
        "| Tool | Runs | Median time (s) | p95 time (s) | Median CPU (s) | Peak child RSS (KiB) | Open ports |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for tool in ("rmap", "nmap"):
        item = report["summary"][tool]
        lines.append(
            f"| {tool} | {item['runs']} | {item['median_seconds']} | "
            f"{item['p95_seconds']} | {item['median_cpu_seconds']} | "
            f"{item['peak_child_rss_kb']} | {', '.join(map(str, item['open_ports'])) or 'none'} |"
        )
    lines += [
        "",
        "## Accuracy against expected ground truth",
        "",
        "| Tool | TP | FP | FN | TN | Precision | Recall | Accuracy | Filtered detected |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for tool in ("rmap", "nmap"):
        item = report["summary"][tool]
        accuracy = item["open_accuracy"]

        def fmt(value: float | None) -> str:
            return "n/a" if value is None else f"{value:.0%}"
        lines.append(
            f"| {tool} | {accuracy['true_positive']} | {accuracy['false_positive']} | "
            f"{accuracy['false_negative']} | {accuracy['true_negative']} | "
            f"{fmt(accuracy['precision'])} | {fmt(accuracy['recall'])} | "
            f"{fmt(accuracy['accuracy'])} | "
            f"{', '.join(map(str, item['filtered_ports'])) or 'none'} |"
        )
    ratio = comparison["median_time_ratio_rmap_over_nmap"]
    lines += [
        "",
        "## Comparison",
        "",
        f"- Median time ratio rmap/Nmap: `{ratio}`" if ratio is not None else "- Median time ratio: n/a",
        f"- Open-port sets agree: `{comparison['open_port_sets_agree']}`",
        f"- Filtered-port sets agree: `{comparison['filtered_port_sets_agree']}`",
        "",
        "## Limitations",
        "",
        "- Times include process startup and are measured with `perf_counter`; runs are not cherry-picked.",
        "- CPU seconds come from `getrusage(RUSAGE_CHILDREN)` deltas.",
        "- Peak child RSS is a cumulative high-water mark across all child processes in the runner, "
        "not an exact per-run footprint.",
        "- Accuracy is only meaningful when `expected_open` was verified independently.",
        "- A small controlled port set cannot establish performance on the internet or general superiority.",
        "- Both tools use TCP connect scans: no raw sockets, no root, no extra probing.",
        "",
        "Per-run data (time, CPU, RSS, open and filtered ports) is in the companion JSON file.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("result", type=Path, help="benchmark result JSON file")
    parser.add_argument("--output", type=Path, help="write Markdown here instead of stdout")
    args = parser.parse_args()
    report = json.loads(args.result.read_text(encoding="utf-8"))
    markdown = render_report(report)
    if args.output:
        args.output.write_text(markdown, encoding="utf-8")
    else:
        print(markdown, end="")


if __name__ == "__main__":
    main()
