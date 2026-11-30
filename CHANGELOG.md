# Changelog

All notable changes to rmap are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions follow
Semantic Versioning.

## [0.4.0] - 2026-11-29

### Added

- `--os-detect`: additive, evidence-only OS family heuristics with High/Medium/
  Low/Unknown confidence. No extra probes, raw sockets or packet-level guesses;
  documented in `docs/os-detection.md`.
- A reproducible `benchmarks/` harness: controlled scenarios, five measured
  runs per tool, time/CPU/RSS/accuracy/filtered metrics, JSON results and
  generated Markdown reports. Remote scenarios are fail-closed and outside CI.
- An allowlisted public-target runner with committed JSON/Markdown evidence and
  a full test log, documenting timing and cross-tool agreement on Nmap's
  `scanme.nmap.org` and OWASP Juice Shop against an independent TCP-connect
  oracle: TP/FP/FN/TN, precision, recall and accuracy are reported with their
  same-network-path caveat.
- UDP accuracy fixtures and evidence covering an open service, a closed port and
  a firewall-drop in an isolated `unshare -Urn` netns; the host firewall is
  never modified and rmap stays unprivileged.
- An isolated `fuzz/` workspace with libFuzzer targets for target, port and TOML
  signature parsing, plus a reproduction guide. A pure `parse_literal` helper
  keeps fuzzing free of DNS/network access. Dated evidence records 60-second
  runs (1,568,085 executed units, zero crashes) with raw logs and statistics.
- Tag-driven release pipeline that validates the tag against `Cargo.toml`,
  re-runs all checks, builds four Unix artifacts with SHA256 checksums, creates
  the GitHub Release idempotently and publishes via crates.io OIDC Trusted
  Publishing. CI now also runs package validation.

### Changed

- Bounded service-signature parsing: user TOML is limited to 1 MiB, 128
  signatures and 2,048-byte patterns, with a 512 KiB compiled-regex size limit.
  A Linux `VmHWM` regression test and a committed `memory_probe` run verify that
  malformed input allocations stay bounded after the 506 MB fuzz-process peak
  investigation.

## [0.3.0] - 2026-11-29

### Added

- IPv6 literals and CIDR ranges, `::ffff:` normalization to IPv4, and TCP-based
  IPv6 host discovery with concurrency capped at 64.
- TOML + regex service signatures with version capture groups, `ports` filters
  and `--probe-dir` user files that override embedded signatures.
- `docs/service-signatures.md` for the signature schema and
  `docs/benchmark.md` for a VPS measurement template with `TBD` placeholders;
  no remote timings are invented.
- crates.io-ready package metadata, a tag-triggered release workflow and an AUR
  `PKGBUILD` template.
- A local asciinema demo (`docs/demo.cast`) with `scripts/record-demo.sh`, plus
  README Requirements and Limitations sections and a JSON schema link.
- The exact `figlet -f standard rmap` logo at the top of terminal reports;
  `--json` stdout is unchanged.

### Changed

- CI and the badge follow `main`; the stale `master` branch was removed.
- The package is published as `rmap-scanner` because the `rmap` crate name is
  taken; the command and library remain `rmap`.
- The package description now mentions TCP/UDP scanning, service detection and
  IPv6; MSRV is declared as Rust 1.85.0.
- `--banner` help is labelled as the legacy alias for `--service`, `--no-banner`
  suppresses the terminal logo, and IPv6 scans print a visible notice when the
  64-probe concurrency cap applies.

### Fixed

- Service/version detection no longer depends on fixed substrings and a
  hard-coded version marker: regex captures drive the reported version.
- README install instructions are being aligned with the crates.io package,
  with source installation kept as an explicit alternative.

## [0.2.0] (pre-changelog baseline)

### Added

- Async TCP connect scan with adaptive concurrency, banner grabbing and a
  lightweight HTTP probe.
- UDP scanning with JSON schema v3 and `open|filtered` reporting.
- Embedded MIT service/version table with a low-confidence port fallback.
- Versioned JSON output with pinned key order.
- CI checks for formatting, clippy, tests, a release build, cargo deny and
  cargo audit.
