# OS detection: best-effort heuristics

`rmap --os-detect` reports an **indicative OS family guess**, never a definitive
identification. It is designed for inventory triage, not for security decisions.

## What evidence is used

The heuristic is pure and offline: it inspects only data the scan already
collected for each host — detected service names, captured versions and short
banners. `--os-detect` enables the existing passive banner read: **no extra probes**
are sent, and no active service probes, raw sockets or root privileges are required.

| Evidence | Suggested family | Weight |
|---|---|---|
| Banner names Ubuntu, Debian, Fedora, CentOS, RHEL, Alpine or Linux | Linux | 3 |
| `microsoft-iis` service or Windows/Win32/Win64 banner text | Windows | 3 |
| FreeBSD named in a banner | FreeBSD | 3 |
| OpenBSD named in a banner | OpenBSD | 3 |
| Darwin or Mac OS X named in a banner | macOS | 3 |
| Docker service | Linux | 2 |
| OpenSSH without a distribution tag, or MariaDB service | Linux | 1 |

Scores are summed per family. The strongest unique family wins: a rule with
weight 3 gives `High`, a total of 2 or more gives `Medium`, otherwise `Low`.
Equal top scores produce `Unknown` with conflicting evidence listed. No evidence
produces `Unknown` with `Unknown` confidence. Evidence is deduplicated and
reported in a stable order so results are reproducible.

## What is deliberately not used

TCP `connect()` exposes only connect/refuse/timeout outcomes. It cannot reveal
TTL, TCP window size, IP ID sequence, initial sequence number behaviour or
other raw-packet characteristics used by traditional OS fingerprinting. rmap
does **not** manufacture those values, and does not infer an OS from closed or
filtered port counts: RST and drop behaviour is indistinguishable across many
systems and middleboxes.

A banner can be stale, proxied, virtualized or deliberately misleading. A
container may report a Linux distribution while running on macOS or Windows.
Treat every guess as a hypothesis to verify with authoritative host data.

## Output

Terminal reports show an `OS Detection` block per host when the flag is used:

```text
Host: 192.168.1.10  (1021 closed, 0 filtered)

OS Detection:
  OS: Linux
  Confidence: Medium
  Evidence:
    - OpenSSH service signature (common on Linux, not definitive)
    - Docker service (most common on Linux hosts)
```

With `--json`, an optional additive `os` object appears on each reported host:

```json
"os": {
  "family": "linux",
  "confidence": "medium",
  "evidence": [
    "OpenSSH service signature (common on Linux, not definitive)",
    "Docker service (most common on Linux hosts)"
  ]
}
```

The field is omitted entirely unless `--os-detect` is passed, so existing v3
consumers that ignore unknown keys keep working. See
[json-schema.md](json-schema.md) for the contract and compatibility notes.
