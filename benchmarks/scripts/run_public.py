#!/usr/bin/env python3
"""Benchmark rmap vs Nmap on explicitly authorized public test targets.

This is deliberately narrower than ``run_benchmark.py``:

* only two allowlisted, publicly sanctioned hosts are accepted;
* every scenario must carry the permission URL used to justify the scan;
* a live HTTP(S) authorization marker is verified before scanning;
* only TCP connect scans with a small port set are sent (no payloads);
* accuracy is computed against an independent stdlib TCP-connect oracle, with
  the limitation that it observes the same network path, not host config.

Results are written to ``benchmarks/evidence/`` so published numbers can be
checked against raw per-run data instead of being quoted without proof.
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import json
import os
import platform
import re
import shutil
import socket
import sys
import tempfile
import urllib.request
from pathlib import Path

from run_benchmark import (
    MIN_RUNS,
    die,
    load_toml,
    median,
    p95,
    run_once,
    version_of,
)

# Hard allowlist: a typo or a "quick test" against another host must fail closed.
ALLOWED = {
    "scanme.nmap.org": {
        "permission_url": "https://nmap.org/book/man.html",
        "note": "Nmap Project example target; HTTP title says 'Go ahead and ScanMe!'",
        "verify_url": "http://scanme.nmap.org/",
        "marker": "go ahead and scanme",
    },
    "demo.owasp-juice.shop": {
        "permission_url": "https://owasp.org/www-project-juice-shop/",
        "note": "OWASP flagship training app, offered as a guinea pig for security tools",
        "verify_url": "https://demo.owasp-juice.shop/",
        "marker": "owasp juice shop",
    },
}


def verify_authorization(target: str, spec: dict) -> dict:
    """Fetch the live target and confirm the published authorization marker."""
    request = urllib.request.Request(
        spec["verify_url"], headers={"User-Agent": "rmap-benchmark/1.0"}
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            status = response.status
            body = response.read(200_000).decode("utf-8", "replace")
    except Exception as exc:
        die(f"could not verify {spec['verify_url']}: {exc}")

    title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    title = ""
    if title_match:
        title = re.sub(r"\s+", " ", title_match.group(1)).strip()
    haystack = f"{title} {body}".lower()
    if spec["marker"] not in haystack:
        die(f"authorization marker {spec['marker']!r} missing at {spec['verify_url']}")
    return {
        "url": spec["verify_url"],
        "http_status": status,
        "page_title": title,
        "marker": spec["marker"],
        "checked_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
    }


def oracle_probe(ip: str, ports: list[int], timeout_ms: int) -> dict[int, str]:
    """Independent ground truth from stdlib TCP connects, not rmap or Nmap.

    Connect to the same resolved IPv4 address the scanners use: passing the
    hostname to ``create_connection`` can try an unreachable IPv6 address last
    and report ENETUNREACH even when IPv4 explicitly refuses the connection.
    """
    states: dict[int, str] = {}
    for port in ports:
        try:
            with socket.create_connection((ip, port), timeout=timeout_ms / 1000):
                states[port] = "open"
        except ConnectionRefusedError:
            states[port] = "closed"
        except (socket.timeout, TimeoutError):
            states[port] = "filtered"
        except OSError as exc:
            if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN):
                states[port] = "filtered"
            else:
                die(f"independent oracle failed for {ip}:{port}: {exc}")
    return states


def confusion(detected: list[int], truth: dict[int, str], state: str) -> dict:
    """TP/FP/FN/TN, precision, recall and accuracy for one state class."""
    truth_set = {port for port, value in truth.items() if value == state}
    detected_set = set(detected)
    tp = len(truth_set & detected_set)
    fp = len(detected_set - truth_set)
    fn = len(truth_set - detected_set)
    tn = len(set(truth) - truth_set - detected_set)
    return {
        "ground_truth_count": len(truth_set),
        "detected_count": len(detected_set),
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "accuracy": round((tp + tn) / len(truth), 4) if truth else None,
    }


def summarise(runs: list[dict]) -> dict:
    times = [run["seconds"] for run in runs]
    cpus = [run["cpu_seconds"] for run in runs]
    return {
        "runs": len(runs),
        "median_seconds": round(median(times) or 0, 4),
        "p95_seconds": round(p95(times) or 0, 4),
        "median_cpu_seconds": round(median(cpus) or 0, 4),
        "peak_child_rss_kb": max(run["peak_child_rss_kb"] for run in runs),
        "open_ports": next((run["open_ports"] for run in runs), []),
        "filtered_ports": next((run["filtered_ports"] for run in runs), []),
        "all_runs_agree": all(
            run["open_ports"] == runs[0]["open_ports"]
            and run["filtered_ports"] == runs[0]["filtered_ports"]
            for run in runs[1:]
        ),
    }


def render_report(report: dict) -> str:
    target = report["target"]
    permission = report["permission"]
    scenario = report["scenario"]
    rmap = report["summary"]["rmap"]
    nmap = report["summary"]["nmap"]
    comparison = report["comparison"]
    ratio = comparison["median_time_ratio_rmap_over_nmap"]
    lines = [
        f"# Public authorized benchmark: {target}",
        "",
        f"Generated: `{report['generated_at']}` (UTC)",
        "",
        f"Authorization: {permission['note']} ",
        f"Permission source: <{permission['permission_url']}>",
        "",
        f"Live verification: `{report['verification']['url']}` returned "
        f"HTTP {report['verification']['http_status']} with title "
        f"`{report['verification']['page_title']}`; marker "
        f"`{report['verification']['marker']}` was present.",
        "",
        "## Commands",
        "",
        f"- `{report['commands']['rmap']}`",
        f"- `{report['commands']['nmap']}`",
        "",
        f"Target IP at run time: `{report['resolved_ip']}`, ports: "
        f"`{scenario['port_spec']}`, runs: {scenario['runs']} measured + "
        f"{scenario['warmup_runs']} discarded, timeout {scenario['timeout_ms']} ms, "
        f"concurrency {scenario['rmap_concurrency']}.",
        "",
        "## Results",
        "",
        "| Tool | Median (s) | p95 (s) | Median CPU (s) | Peak child RSS (KiB) | Open ports | Filtered ports | Runs agree |",
        "|---|---:|---:|---:|---:|---|---|---|",
    ]
    for tool, item in (("rmap", rmap), ("nmap", nmap)):
        lines.append(
            f"| {tool} | {item['median_seconds']} | {item['p95_seconds']} | "
            f"{item['median_cpu_seconds']} | {item['peak_child_rss_kb']} | "
            f"{', '.join(map(str, item['open_ports'])) or 'none'} | "
            f"{', '.join(map(str, item['filtered_ports'])) or 'none'} | "
            f"{str(item['all_runs_agree']).lower()} |"
        )
    lines += [
        "",
        f"- Median time ratio rmap/Nmap: `{ratio}`",
        f"- Open-port sets agree between tools: `{comparison['open_sets_agree']}`",
        f"- Filtered-port sets agree between tools: `{comparison['filtered_sets_agree']}`",
        "",
        "## Accuracy vs independent TCP-connect oracle",
        "",
        "Ground truth was collected with a separate Python socket probe "
        f"(`socket.create_connection` to `{report['resolved_ip']}`) over the same "
        "port list: connect success = open, explicit refusal = closed, "
        "timeout or unreachable = filtered.",
        "",
        "| Tool | Class | TP | FP | FN | TN | Precision | Recall | Accuracy |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for tool in ("rmap", "nmap"):
        for state in ("open", "filtered"):
            item = report["accuracy"][tool][state]
            precision = "n/a" if item["precision"] is None else item["precision"]
            recall = "n/a" if item["recall"] is None else item["recall"]
            lines.append(
                f"| {tool} | {state} | {item['true_positive']} | "
                f"{item['false_positive']} | {item['false_negative']} | "
                f"{item['true_negative']} | {precision} | {recall} | "
                f"{item['accuracy']} |"
            )
    lines += [
        "",
        "The oracle is another external observation from the same network path, "
        "not host-local configuration. Treat these figures as measured agreement "
        "with that probe, not as universal scanner accuracy.",
        "",
        "## What this does and does not prove",
        "",
        "- Both tools used TCP connect scans (`rmap` defaults, `nmap -sT -n -Pn`): "
        "no raw sockets, no root, no service payloads.",
        "- A match between two scanners is **cross-tool agreement**. The "
        "accuracy table above is measured against an independent TCP-connect "
        "oracle from the same network path, not against host-local config.",
        "- Times include process startup and depend on the network path, DNS, "
        "firewalls and machine load at that moment. No failed or slow run was "
        "discarded; every measured run is in the companion JSON file.",
        "- Peak child RSS is a cumulative high-water mark for all child "
        "processes, not an exact per-run memory footprint.",
        "- A small port set on a public training host is a dated observation, "
        "not a claim about general scanner performance or accuracy.",
        "",
        "Raw per-run data and the exact environment are in the companion JSON file.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path, help="repository root")
    parser.add_argument(
        "--scenario",
        required=True,
        help="filename in benchmarks/scenarios/public/ (without .toml)",
    )
    args = parser.parse_args()

    root = args.root.resolve()
    scenario_path = (
        root / "benchmarks/scenarios/public" / f"{args.scenario}.toml"
    ).resolve()
    if not scenario_path.is_file():
        die(f"missing public scenario: {scenario_path}")
    document = load_toml(scenario_path)
    scenario = document.get("scenario", {})
    limits = document.get("limits", {})
    target = str(scenario.get("target", "")).strip()

    # Fail closed before any packet is sent.
    if scenario.get("authorized") is not True:
        die("public scenario must set authorized = true")
    if target not in ALLOWED:
        die(
            f"target {target!r} is not on the public allowlist "
            f"({', '.join(sorted(ALLOWED))})"
        )
    spec = ALLOWED[target]
    if scenario.get("permission_url") != spec["permission_url"]:
        die("scenario permission_url must match the allowlisted source")
    ports = [part for part in str(scenario.get("ports", "")).replace(" ", "").split(",") if part]
    if not ports or any(not part.isdigit() or not 0 < int(part) <= 65535 for part in ports):
        die("scenario [scenario].ports must be a non-empty comma list of valid ports")
    port_spec = ",".join(sorted(set(ports), key=int))
    concurrency = int(limits.get("concurrency", 100))
    timeout_ms = int(limits.get("timeout_ms", 1500))
    if not 1 <= concurrency <= 200 or timeout_ms < 500:
        die("public runs are capped at concurrency 200 and timeout >= 500 ms")

    common = load_toml(root / "benchmarks/config/benchmark.toml").get("benchmark", {})
    runs = int(common.get("runs", MIN_RUNS))
    warmups = int(common.get("warmup_runs", 1))
    if runs < MIN_RUNS:
        die(f"at least {MIN_RUNS} measured runs are required")

    binary = (root / common.get("rmap_binary", "target/release/rmap")).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        die(f"rmap binary missing: {binary} (run cargo build --release)")
    nmap = shutil.which("nmap")
    if nmap is None:
        die("nmap not found in PATH")

    verification = verify_authorization(target, spec)
    try:
        resolved_ip = socket.gethostbyname(target)
    except OSError as exc:
        die(f"cannot resolve {target}: {exc}")

    rmap_args = [
        str(binary),
        target,
        "-p",
        port_spec,
        "-t",
        str(timeout_ms),
        "-c",
        str(concurrency),
        "--no-rescan",
        "--no-shuffle",
        "--json",
    ]
    nmap_args = [nmap, "-n", "-Pn", "-sT", "-p", port_spec, target]

    environment = {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
        "rmap_version": version_of([str(binary), "--version"]),
        "nmap_version": version_of([nmap, "--version"]),
    }

    all_runs: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="rmap-public-bench-") as scratch:
        for tool in ("rmap", "nmap"):
            for _ in range(warmups):
                xml = Path(scratch) / f"warmup-{tool}.xml"
                command = rmap_args if tool == "rmap" else [*nmap_args, "-oX", str(xml)]
                run_once(command, tool, xml if tool == "nmap" else None, 120)
            for index in range(1, runs + 1):
                xml = Path(scratch) / f"{tool}-{index}.xml"
                command = rmap_args if tool == "rmap" else [*nmap_args, "-oX", str(xml)]
                result = run_once(command, tool, xml if tool == "nmap" else None, 120)
                result["run"] = index
                all_runs.append(result)
                print(
                    f"{tool} run {index}/{runs}: {result['seconds']:.3f}s "
                    f"({len(result['open_ports'])} open)",
                    file=sys.stderr,
                )

    summary = {
        tool: summarise([run for run in all_runs if run["tool"] == tool])
        for tool in ("rmap", "nmap")
    }
    rmap_time = summary["rmap"]["median_seconds"]
    nmap_time = summary["nmap"]["median_seconds"]
    probed_ports = [int(part) for part in port_spec.split(",")]
    ground_truth = oracle_probe(resolved_ip, probed_ports, timeout_ms)
    accuracy = {
        tool: {
            "open": confusion(summary[tool]["open_ports"], ground_truth, "open"),
            "filtered": confusion(summary[tool]["filtered_ports"], ground_truth, "filtered"),
        }
        for tool in ("rmap", "nmap")
    }
    report = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "kind": "public-authorized-connect-scan",
        "target": target,
        "resolved_ip": resolved_ip,
        "permission": {
            "permission_url": spec["permission_url"],
            "note": spec["note"],
        },
        "verification": verification,
        "commands": {
            "rmap": " ".join(rmap_args).replace(str(binary), "rmap"),
            "nmap": " ".join(nmap_args).replace(nmap, "nmap"),
        },
        "scenario": {
            "name": scenario.get("name", args.scenario),
            "scenario_file": str(scenario_path.relative_to(root)),
            "port_spec": port_spec,
            "runs": runs,
            "warmup_runs": warmups,
            "timeout_ms": timeout_ms,
            "rmap_concurrency": concurrency,
        },
        "environment": environment,
        "runs": all_runs,
        "summary": summary,
        "ground_truth": {
            "method": "python stdlib socket.create_connection (independent of rmap and nmap)",
            "target_ip": resolved_ip,
            "states": {str(port): state for port, state in ground_truth.items()},
        },
        "accuracy": accuracy,
        "comparison": {
            "median_time_ratio_rmap_over_nmap": (
                round(rmap_time / nmap_time, 4) if nmap_time else None
            ),
            "open_sets_agree": summary["rmap"]["open_ports"]
            == summary["nmap"]["open_ports"],
            "filtered_sets_agree": summary["rmap"]["filtered_ports"]
            == summary["nmap"]["filtered_ports"],
        },
        "limitations": [
            "Accuracy is measured against an independent TCP-connect oracle from the same "
            "network path, not host-local configuration.",
            "Peak child RSS is a cumulative high-water mark for all child processes.",
            "Timings are a dated observation on one network path, not a general claim.",
        ],
    }

    output_dir = root / "benchmarks/evidence"
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%MZ")
    json_path = output_dir / f"{args.scenario}-{stamp}.json"
    md_path = output_dir / f"{args.scenario}-{stamp}.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_report(report), encoding="utf-8")
    print(f"JSON evidence: {json_path}")
    print(f"Markdown evidence: {md_path}")


if __name__ == "__main__":
    main()
