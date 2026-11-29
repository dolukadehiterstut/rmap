#!/usr/bin/env python3
"""Controlled, reproducible rmap vs Nmap benchmark runner (stdlib only).

The runner refuses to scan a target unless the scenario explicitly says it is
authorized, and refuses to report accuracy without independent ground truth.
Remote scenarios are never invoked by normal CI.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import os
import platform
import random
import resource
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

from summarize import render_report

MIN_RUNS = 5


def die(message: str) -> None:
    print(f"error: {message}", file=sys.stderr)
    raise SystemExit(2)


def load_toml(path: Path) -> dict:
    if not path.is_file():
        die(f"missing configuration file: {path}")
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except tomllib.TOMLDecodeError as exc:
        die(f"invalid TOML in {path}: {exc}")
    raise AssertionError("unreachable")


def version_of(command: list[str]) -> str:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return "unavailable"
    return (result.stdout or result.stderr).strip().splitlines()[0] if (result.stdout or result.stderr).strip() else "unavailable"


def median(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2


def p95(values: list[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, -(-len(ordered) * 95 // 100) - 1)]


def score(expected: list[int], detected: list[int], universe: list[int] | None = None) -> dict:
    expected_set, detected_set = set(expected), set(detected)
    tp = len(expected_set & detected_set)
    fp = len(detected_set - expected_set)
    fn = len(expected_set - detected_set)
    all_ports = set(universe) if universe is not None else expected_set | detected_set
    tn = len(all_ports - expected_set - detected_set)
    return {
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "accuracy": round((tp + tn) / len(all_ports), 4) if all_ports else None,
    }


def fixture_ports(target: str, listener_count: int, closed_count: int) -> tuple[list[int], list[int]]:
    """Start short-lived loopback listeners and choose verified closed ports."""
    listeners: list[socket.socket] = []

    def accept_forever(sock: socket.socket) -> None:
        while True:
            try:
                connection, _ = sock.accept()
                connection.close()
            except OSError:
                return

    for _ in range(listener_count):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((target, 0))
        sock.listen(32)
        listeners.append(sock)
        threading.Thread(target=accept_forever, args=(sock,), daemon=True).start()

    open_ports = sorted(sock.getsockname()[1] for sock in listeners)
    closed: list[int] = []
    attempts = 0
    while len(closed) < closed_count and attempts < 200:
        attempts += 1
        candidate = random.randint(40000, 60000)
        if candidate in open_ports or candidate in closed:
            continue
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((target, candidate))
            closed.append(candidate)
        except OSError:
            continue
        finally:
            probe.close()

    if len(closed) < closed_count:
        for sock in listeners:
            sock.close()
        die("could not find enough free control ports for the local fixture")
    return open_ports, sorted(closed)


def parse_rmap(stdout: str) -> tuple[list[int], list[int]]:
    document = json.loads(stdout)
    if document.get("schema_version") != "3":
        die(f"unexpected rmap JSON schema: {document.get('schema_version')}")
    opened, filtered = [], []
    for host in document["hosts"]:
        opened.extend(port["port"] for port in host["open"])
        filtered.extend(host["filtered_ports"])
    return sorted(opened), sorted(filtered)


def parse_nmap_xml(path: Path) -> tuple[list[int], list[int]]:
    root = ET.parse(path).getroot()
    opened, filtered = [], []
    for port in root.findall(".//port"):
        state_element = port.find("state")
        if state_element is None:
            continue
        state = state_element.get("state", "")
        number = int(port.get("portid", "0"))
        if state == "open":
            opened.append(number)
        elif state in ("filtered", "open|filtered"):
            filtered.append(number)
    return sorted(opened), sorted(filtered)


def run_once(
    command: list[str],
    tool: str,
    xml_path: Path | None,
    timeout_seconds: int,
) -> dict:
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.perf_counter()
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired:
        die(f"{tool} exceeded {timeout_seconds}s; reduce the port list or raise the timeout")
    elapsed = time.perf_counter() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)

    if result.returncode != 0:
        die(
            f"{tool} exited {result.returncode}: "
            f"{(result.stderr or result.stdout).strip()[:500]}"
        )
    if tool == "rmap":
        opened, filtered = parse_rmap(result.stdout)
    else:
        if xml_path is None or not xml_path.exists():
            die("Nmap did not write an XML result file")
        opened, filtered = parse_nmap_xml(xml_path)

    # ru_maxrss is a cumulative high-water mark for all children, not an exact
    # per-run footprint. The Markdown report states this limitation explicitly.
    rss = after.ru_maxrss
    if platform.system() != "Linux":
        rss //= 1024  # macOS/BSD report bytes; Linux reports KiB.
    return {
        "tool": tool,
        "command": shlex.join(command),
        "seconds": round(elapsed, 4),
        "cpu_seconds": round(
            (after.ru_utime + after.ru_stime) - (before.ru_utime + before.ru_stime),
            4,
        ),
        "peak_child_rss_kb": rss,
        "open_ports": opened,
        "filtered_ports": filtered,
    }


def summarise(
    tool: str,
    runs: list[dict],
    expected_open: list[int],
    expected_filtered: list[int],
    universe: list[int],
) -> dict:
    times = [run["seconds"] for run in runs]
    cpus = [run["cpu_seconds"] for run in runs]
    detected_open = sorted({port for run in runs for port in run["open_ports"]})
    detected_filtered = sorted({port for run in runs for port in run["filtered_ports"]})
    return {
        "tool": tool,
        "runs": len(runs),
        "median_seconds": round(median(times) or 0, 4),
        "p95_seconds": round(p95(times) or 0, 4),
        "median_cpu_seconds": round(median(cpus) or 0, 4),
        "peak_child_rss_kb": max(run["peak_child_rss_kb"] for run in runs),
        "open_ports": detected_open,
        "open_accuracy": score(expected_open, detected_open, universe),
        "filtered_ports": detected_filtered,
        "filtered_behaviour": score(expected_filtered, detected_filtered, universe),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path, help="repository root")
    parser.add_argument("--scenario", default="local")
    parser.add_argument("--config", type=Path, help="override benchmark.toml path")
    args = parser.parse_args()

    root = args.root.resolve()
    config_path = (args.config or root / "benchmarks/config/benchmark.toml").resolve()
    scenario_path = root / "benchmarks/scenarios" / f"{args.scenario}.toml"
    config = load_toml(config_path)
    scenario_doc = load_toml(scenario_path)

    common = config.get("benchmark", {})
    scan = config.get("scan", {})
    scenario = scenario_doc.get("scenario", {})
    scenario_scan = scenario_doc.get("scan", {})

    if scenario.get("authorized") is not True:
        die(f"scenario {args.scenario!r} is not marked authorized=true; never scan hosts you do not control")
    runs = int(common.get("runs", MIN_RUNS))
    warmups = int(common.get("warmup_runs", 1))
    if runs < MIN_RUNS:
        die(f"at least {MIN_RUNS} measured runs are required (configured {runs})")
    if warmups < 0:
        die("warmup_runs must be non-negative")

    rmap_binary = (root / common.get("rmap_binary", "target/release/rmap")).resolve()
    if not rmap_binary.is_file() or not os.access(rmap_binary, os.X_OK):
        die(f"rmap binary not found or not executable: {rmap_binary} (run cargo build --release)")
    nmap_binary = shutil.which("nmap")
    if nmap_binary is None:
        die("nmap not found in PATH; install it before benchmarking")

    target = str(scenario.get("target", "")).strip()
    if not target:
        die(f"scenario {args.scenario!r} has no target; fill in your own authorized host")
    if not scenario.get("fixture", False):
        if not scenario.get("expected_open"):
            die("remote scenarios require expected_open ground truth to measure accuracy")
    else:
        address = ipaddress.ip_address(target)
        if not address.is_loopback:
            die("fixture scenarios must target loopback")

    timeout_ms = int(common.get("timeout_ms", 1000))
    concurrency = int(scan.get("rmap_concurrency", 500))
    expected_filtered = [int(port) for port in scenario.get("expected_filtered", [])]

    if scenario.get("fixture", False):
        expected_open, closed = fixture_ports(
            target,
            int(scenario.get("listener_count", 2)),
            int(scenario.get("closed_ports", 2)),
        )
        ports = expected_open + closed
    else:
        expected_open = [int(port) for port in scenario.get("expected_open", [])]
        ports = [int(part) for part in str(scenario_scan.get("ports", "")).replace(" ", "").split(",") if part]
        if not ports:
            die("scenario [scan].ports is empty")

    port_spec = ",".join(str(port) for port in sorted(set(ports)))
    rmap_args = [
        str(rmap_binary),
        target,
        "-p",
        port_spec,
        "-t",
        str(timeout_ms),
        "-c",
        str(concurrency),
        *[str(arg) for arg in config.get("rmap", {}).get("extra_args", [])],
        "--json",
    ]
    nmap_base = [
        nmap_binary,
        "-n",
        "-Pn",
        "-sT",
        "-p",
        port_spec,
        *[str(arg) for arg in config.get("nmap", {}).get("extra_args", [])],
        target,
    ]

    environment = {
        "os": platform.platform(),
        "python": sys.version.split()[0],
        "cpu_count": os.cpu_count(),
        "rmap_version": version_of([str(rmap_binary), "--version"]),
        "nmap_version": version_of([nmap_binary, "--version"]),
    }

    all_runs: list[dict] = []
    with tempfile.TemporaryDirectory(prefix="rmap-bench-") as scratch:
        for tool in ("rmap", "nmap"):
            for _ in range(warmups):
                xml = Path(scratch) / f"warmup-{tool}.xml"
                command = rmap_args if tool == "rmap" else [*nmap_base, "-oX", str(xml)]
                run_once(command, tool, xml if tool == "nmap" else None, 300)
            for index in range(1, runs + 1):
                xml = Path(scratch) / f"{tool}-{index}.xml"
                command = rmap_args if tool == "rmap" else [*nmap_base, "-oX", str(xml)]
                result = run_once(command, tool, xml if tool == "nmap" else None, 300)
                result["run"] = index
                all_runs.append(result)
                print(
                    f"{tool} run {index}/{runs}: {result['seconds']:.3f}s "
                    f"({len(result['open_ports'])} open, {len(result['filtered_ports'])} filtered)",
                    file=sys.stderr,
                )

    summaries = {
        tool: summarise(
            tool,
            [run for run in all_runs if run["tool"] == tool],
            expected_open,
            expected_filtered,
            ports,
        )
        for tool in ("rmap", "nmap")
    }
    rmap_time = summaries["rmap"]["median_seconds"]
    nmap_time = summaries["nmap"]["median_seconds"]
    report = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "config_file": str(config_path.relative_to(root)),
        "scenario": {
            "name": scenario.get("name", args.scenario),
            "description": scenario.get("description", ""),
            "target": target,
            "fixture": bool(scenario.get("fixture", False)),
            "authorized": True,
            "port_spec": port_spec,
            "expected_open": sorted(expected_open),
            "expected_filtered": sorted(expected_filtered),
            "expected_closed": sorted(closed) if scenario.get("fixture", False) else [],
            "runs": runs,
            "warmup_runs": warmups,
            "timeout_ms": timeout_ms,
            "rmap_concurrency": concurrency,
            "rmap_extra_args": config.get("rmap", {}).get("extra_args", []),
            "nmap_extra_args": config.get("nmap", {}).get("extra_args", []),
        },
        "environment": environment,
        "runs": all_runs,
        "summary": summaries,
        "comparison": {
            "median_time_ratio_rmap_over_nmap": (
                round(rmap_time / nmap_time, 4) if nmap_time else None
            ),
            "open_port_sets_agree": summaries["rmap"]["open_ports"]
            == summaries["nmap"]["open_ports"],
            "filtered_port_sets_agree": summaries["rmap"]["filtered_ports"]
            == summaries["nmap"]["filtered_ports"],
        },
    }

    output_dir = (root / common.get("output_dir", "benchmarks/results")).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    json_path = output_dir / f"{args.scenario}-{stamp}.json"
    md_path = output_dir / f"{args.scenario}-{stamp}.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_report(report), encoding="utf-8")
    print(f"JSON results: {json_path}")
    print(f"Markdown report: {md_path}")


if __name__ == "__main__":
    main()
