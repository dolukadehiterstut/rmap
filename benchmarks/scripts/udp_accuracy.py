#!/usr/bin/env python3
"""UDP accuracy evidence: open service, closed port and firewall-dropped packets.

The three fixtures live in a throwaway user/network namespace, so the iptables
DROP rule never touches the host firewall and rmap stays unprivileged.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from run_public import confusion, version_of


def render_report(report: dict) -> str:
    truth = report["ground_truth"]
    detected = report["detected"]
    metrics = report["accuracy"]
    lines = [
        "# UDP accuracy evidence",
        "",
        f"Generated: `{report['generated_at']}` (UTC)",
        "",
        f"Binary: `{report['environment']['rmap_version']}`, OS: `{report['environment']['os']}`",
        "",
        "All three fixtures were created inside `unshare -Urn`: a loopback UDP "
        "socket that replies, an unbound port that generates ICMP "
        "port-unreachable, and an unbound port with an `iptables INPUT DROP` "
        "rule in that namespace only. The scanner itself is unprivileged.",
        "",
        "| Ground truth | Port | Expected state | Detected state | Correct |",
        "|---|---:|---|---|---|",
    ]
    for label, info in truth.items():
        lines.append(
            f"| {label} | {info['port']} | `{info['expected_state']}` | "
            f"`{detected[str(info['port'])]}` | "
            f"{str(info['expected_state'] == detected[str(info['port'])]).lower()} |"
        )
    lines += [
        "",
        "| Class | TP | FP | FN | TN | Precision | Recall |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for state, item in metrics.items():
        precision = "n/a" if item["precision"] is None else item["precision"]
        recall = "n/a" if item["recall"] is None else item["recall"]
        lines.append(
            f"| {state} | {item['true_positive']} | {item['false_positive']} | "
            f"{item['false_negative']} | {item['true_negative']} | {precision} | {recall} |"
        )
    lines += [
        "",
        f"- Overall accuracy: `{report['overall_accuracy']}` "
        f"({report['correct']}/{report['total']} fixtures classified correctly)",
        "",
        "## Limitations",
        "",
        "- Silence is inherently ambiguous over UDP: rmap reports a firewall "
        "drop as `open|filtered`, never as definitively open or closed. That is "
        "the intended conservative behaviour, not a missed detection.",
        "- ICMP port-unreachable delivery is best effort; the closed-port "
        "fixture is retried by the integration test if the kernel delays it.",
        "- This is a controlled loopback fixture, not an internet measurement.",
        "",
        "The complete rmap JSON response is in the companion evidence file.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--rmap-binary", type=Path)
    args = parser.parse_args()

    root = args.root.resolve()
    binary = (args.rmap_binary or root / "target/release/rmap").resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        print(f"error: rmap binary missing: {binary}", file=sys.stderr)
        raise SystemExit(2)
    for tool in ("unshare", "bash", "python3", "ip", "iptables"):
        if shutil.which(tool) is None:
            print(f"error: {tool} is required for the isolated UDP fixture", file=sys.stderr)
            raise SystemExit(2)

    script = root / "benchmarks/scripts/udp_ns_probe.sh"
    with tempfile.TemporaryDirectory(prefix="rmap-udp-accuracy-") as scratch:
        ports_file = str(Path(scratch) / "ports.json")
        env = dict(os.environ, RMAP_BIN=str(binary), UDP_PORTS_FILE=ports_file)
        try:
            result = subprocess.run(
                ["unshare", "-Urn", "bash", str(script)],
                capture_output=True,
                text=True,
                timeout=30,
                env=env,
            )
        except subprocess.TimeoutExpired:
            print("error: UDP namespace fixture timed out", file=sys.stderr)
            raise SystemExit(2)
        if result.returncode != 0:
            print(f"error: UDP namespace fixture failed: {result.stderr}", file=sys.stderr)
            raise SystemExit(2)
        try:
            document = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            print(f"error: rmap did not emit valid JSON: {exc}", file=sys.stderr)
            raise SystemExit(2)
        ports = json.loads(Path(ports_file).read_text(encoding="utf-8"))

    host = document["hosts"][0]
    if host.get("proto") != "udp":
        print("error: expected a UDP scan result", file=sys.stderr)
        raise SystemExit(2)
    opened = {port["port"] for port in host["open"]}
    silent = set(host["open_filtered_ports"])
    expected = {
        "open": {"port": ports["open"], "expected_state": "open"},
        "closed": {"port": ports["closed"], "expected_state": "closed"},
        "firewall-drop": {"port": ports["drop"], "expected_state": "open|filtered"},
    }
    if len(opened) != 1 or len(silent) != 1 or host["closed"] != 1:
        print(
            f"error: unexpected UDP states: open={opened}, open|filtered={silent}, "
            f"closed={host['closed']}",
            file=sys.stderr,
        )
        raise SystemExit(2)

    all_ports = {info["port"] for info in expected.values()}
    closed_ports = all_ports - opened - silent
    detected: dict[str, str] = {}
    for port in all_ports:
        if port in opened:
            detected[str(port)] = "open"
        elif port in silent:
            detected[str(port)] = "open|filtered"
        elif port in closed_ports:
            detected[str(port)] = "closed"
        else:
            detected[str(port)] = "unknown"

    truth_states = {info["port"]: info["expected_state"] for info in expected.values()}
    accuracy = {
        state: confusion(
            [int(port) for port, value in detected.items() if value == state],
            truth_states,
            state,
        )
        for state in ("open", "closed", "open|filtered")
    }
    correct = sum(
        1 for info in expected.values() if detected[str(info["port"])] == info["expected_state"]
    )
    report = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "kind": "udp-accuracy-isolated-netns",
        "environment": {
            "os": platform.platform(),
            "python": sys.version.split()[0],
            "rmap_version": version_of([str(binary), "--version"]),
            "isolation": "unshare -Urn with iptables INPUT DROP in the child netns",
        },
        "ground_truth": expected,
        "detected": detected,
        "accuracy": accuracy,
        "correct": correct,
        "total": len(expected),
        "overall_accuracy": round(correct / len(expected), 4),
        "tool_output": document,
    }

    output_dir = root / "benchmarks/evidence"
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%MZ")
    json_path = output_dir / f"udp-accuracy-{stamp}.json"
    md_path = output_dir / f"udp-accuracy-{stamp}.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_report(report), encoding="utf-8")
    print(f"JSON evidence: {json_path}")
    print(f"Markdown evidence: {md_path}")


if __name__ == "__main__":
    main()
