#!/usr/bin/env python3
"""Compare two benchmark JSON files, or the two tools inside one result file."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def tool_rows(report: dict) -> list[list[str]]:
    rows = []
    for tool in ("rmap", "nmap"):
        item = report["summary"][tool]
        accuracy = item["open_accuracy"]["accuracy"]
        rows.append(
            [
                tool,
                str(item["median_seconds"]),
                str(item["p95_seconds"]),
                str(item["median_cpu_seconds"]),
                str(item["peak_child_rss_kb"]),
                "n/a" if accuracy is None else f"{accuracy:.0%}",
                ", ".join(map(str, item["open_ports"])) or "none",
            ]
        )
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", nargs="+", type=Path, help="one or two result JSON files")
    parser.add_argument("--output", type=Path, help="write Markdown here instead of stdout")
    args = parser.parse_args()
    if len(args.results) > 2:
        parser.error("pass one or two result files")

    reports = [json.loads(path.read_text(encoding="utf-8")) for path in args.results]
    lines = [
        "# Benchmark comparison",
        "",
        "| Result | Tool | Median (s) | p95 (s) | CPU (s) | Peak RSS (KiB) | Open accuracy | Open ports |",
        "|---|---|---:|---:|---:|---:|---:|---|",
    ]
    for index, report in enumerate(reports):
        name = report["scenario"]["name"]
        label = name if len(reports) == 2 else f"{name} (rmap vs nmap)"
        for row in tool_rows(report):
            lines.append(f"| {label} | " + " | ".join(row) + " |")
    lines += [
        "",
        "Values come from the linked JSON files. Differences in target, port set or "
        "environment make cross-file comparisons descriptive, not causal.",
        "",
    ]
    markdown = "\n".join(lines)
    if args.output:
        args.output.write_text(markdown, encoding="utf-8")
    else:
        print(markdown, end="")


if __name__ == "__main__":
    main()
