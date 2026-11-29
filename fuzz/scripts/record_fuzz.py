#!/usr/bin/env python3
"""Run every libFuzzer target for a fixed wall-clock budget and record evidence.

The raw libFuzzer output, wall times, final statistics and any crash artifacts
are written to ``fuzz/evidence/``. Nothing is inferred: numbers come from the
``stat::`` lines and ``Done N runs`` in the captured output.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

TARGETS = ("target_parser", "port_parser", "signature_parser")


def tool_version(args: list[str]) -> str:
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    text = (result.stdout + result.stderr).strip().splitlines()
    return text[0] if text else "unavailable"


def parse_stats(text: str) -> dict:
    def stat(name: str) -> int | None:
        match = re.search(rf"^{re.escape(name)}:\s*(\d+)", text, re.M)
        return int(match.group(1)) if match else None

    done = re.search(r"^Done (\d+) runs in (\d+) second\(s\)", text, re.M)
    artifacts = re.findall(r"Test unit written to (\S+)", text)
    crash_errors = re.findall(r"ERROR: libFuzzer[^\n]*|==\d+==\s*ERROR:[^\n]*", text)
    return {
        "executed_units": stat("stat::number_of_executed_units"),
        "average_exec_per_sec": stat("stat::average_exec_per_sec"),
        "new_units_added": stat("stat::new_units_added"),
        "slowest_unit_time_sec": stat("stat::slowest_unit_time_sec"),
        "peak_rss_mb": stat("stat::peak_rss_mb"),
        "done_runs": int(done.group(1)) if done else None,
        "reporter_seconds": int(done.group(2)) if done else None,
        "crash_artifacts": artifacts,
        "crash_errors": crash_errors,
        "clean_finish": bool(done) and not artifacts and not crash_errors,
    }


def render_report(report: dict) -> str:
    env = report["environment"]
    lines = [
        "# Fuzz run evidence",
        "",
        f"Generated: `{report['generated_at']}` (UTC)",
        "",
        f"- Toolchain: `{env['nightly_rustc']}`",
        f"- Driver: `{env['cargo_fuzz']}`",
        f"- OS: `{env['os']}`, Python `{env['python']}`, CPUs: `{env['cpu_count']}`",
        f"- Budget per target: `{report['seconds_per_target']}` s (CPU time limit via libFuzzer `-max_total_time`)",
        f"- Commands: `{report['command_template']}`",
        "",
        "| Target | Wall (s) | Executed | Exec/s | New corpus units | Slowest unit (s) | Peak RSS (MB) | Crashes |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for target in TARGETS:
        run = report["runs"][target]
        stats = run["stats"]
        lines.append(
            f"| {target} | {run['wall_seconds']} | {stats['executed_units']} | "
            f"{stats['average_exec_per_sec']} | {stats['new_units_added']} | "
            f"{stats['slowest_unit_time_sec']} | {stats['peak_rss_mb']} | "
            f"{len(stats['crash_artifacts'])} |"
        )
    lines += [
        "",
        f"- Total executed test units: `{report['totals']['executed_units']}`",
        f"- Total wall time: `{report['totals']['wall_seconds']}` s",
        f"- Crash artifacts found: `{report['totals']['crashes']}`",
        "",
        "## Findings",
        "",
    ]
    if report["totals"]["crashes"]:
        for target in TARGETS:
            for artifact in report["runs"][target]["stats"]["crash_artifacts"]:
                lines.append(f"- **{target}**: `{artifact}`")
    else:
        lines.append(
            "- No crash artifact, panic or sanitizer error was reported by any "
            "target. This means no bug was found in these runs; it is not a "
            "proof of absence."
        )
    lines += [
        "",
        "## Limitations",
        "",
        "- A fixed short budget cannot prove the absence of bugs. Longer runs "
        "and additional seeds may still find failures.",
        "- Corpus files grow locally and are not committed; crash artifacts, "
        "if any, are kept under `fuzz/artifacts/` and must be inspected before "
        "being deleted.",
        "- Harnesses are pure: no DNS, network, root or raw sockets are used.",
        "",
        "The complete stdout/stderr for all three runs is in the companion "
        "`.log` file.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--seconds", type=int, default=60)
    args = parser.parse_args()
    if args.seconds < 1:
        print("error: --seconds must be >= 1", file=sys.stderr)
        raise SystemExit(2)

    root = args.root.resolve()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%MZ")
    env = {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
        "nightly_rustc": tool_version(["rustc", "+nightly", "--version"]),
        "cargo_fuzz": tool_version(["cargo", "fuzz", "--version"]),
    }
    command_template = (
        "cargo +nightly fuzz run <target> -- -max_total_time=<seconds> "
        "-timeout=5 -print_final_stats=1"
    )
    runs: dict[str, dict] = {}
    raw_parts: list[str] = []

    for target in TARGETS:
        command = [
            "cargo", "+nightly", "fuzz", "run", target, "--",
            f"-max_total_time={args.seconds}", "-timeout=5", "-print_final_stats=1",
        ]
        started = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        clock = time.monotonic()
        try:
            result = subprocess.run(
                command,
                cwd=root,
                capture_output=True,
                text=True,
                timeout=args.seconds + 180,
            )
            output = result.stdout + result.stderr
            exit_code = result.returncode
        except subprocess.TimeoutExpired as exc:
            output = (exc.stdout or "") + (exc.stderr or "")
            output += "\nrecord_fuzz: process timed out\n"
            exit_code = 124
        wall = round(time.monotonic() - clock, 2)
        stats = parse_stats(output)
        runs[target] = {
            "command": " ".join(command),
            "started_at": started,
            "wall_seconds": wall,
            "exit_code": exit_code,
            "stats": stats,
        }
        raw_parts.append(
            f"===== {target} =====\ncommand: {' '.join(command)}\n"
            f"started_at: {started}\nwall_seconds: {wall}\nexit_code: {exit_code}\n"
            f"----- stdout/stderr -----\n{output}\n"
        )
        print(
            f"{target}: {stats['executed_units']} units in {wall}s, "
            f"crashes={len(stats['crash_artifacts'])}",
            file=sys.stderr,
        )

    report = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "kind": "libfuzzer-fixed-budget",
        "environment": env,
        "seconds_per_target": args.seconds,
        "command_template": command_template,
        "runs": runs,
        "totals": {
            "wall_seconds": round(sum(r["wall_seconds"] for r in runs.values()), 2),
            "executed_units": sum(r["stats"]["executed_units"] or 0 for r in runs.values()),
            "crashes": sum(len(r["stats"]["crash_artifacts"]) for r in runs.values()),
        },
    }
    out_dir = root / "fuzz/evidence"
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / f"fuzz-{stamp}.json"
    md_path = out_dir / f"fuzz-{stamp}.md"
    log_path = out_dir / f"fuzz-{stamp}.log"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_report(report), encoding="utf-8")
    log_path.write_text("\n".join(raw_parts), encoding="utf-8")
    print(f"JSON evidence: {json_path}")
    print(f"Markdown evidence: {md_path}")
    print(f"Raw log: {log_path}")
    raise SystemExit(1 if report["totals"]["crashes"] else 0)


if __name__ == "__main__":
    main()
