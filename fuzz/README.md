# Fuzz testing

This is an **isolated Cargo workspace** so libFuzzer dependencies never enter
the production binary. Three targets cover the security-sensitive parsers:

| Target | Input surface |
|---|---|
| `target_parser` | IPv4/IPv6 literals, CIDR (including oversized prefixes), hostnames, multiple targets, IPv4-mapped IPv6 |
| `port_parser` | Single ports, ranges, comma lists, empty/duplicate/invalid input, overflow strings, 0 and 65535 |
| `signature_parser` | Malformed TOML, invalid regexes, missing fields, wrong types, oversized/complex values |

## Setup

`cargo-fuzz` and a nightly toolchain are required (libFuzzer uses sanitizers):

```bash
cargo install cargo-fuzz --locked
rustup toolchain install nightly
```

If nightly is your default toolchain, the commands below work as written;
otherwise add `+nightly` after `cargo` (for example `cargo +nightly fuzz run ...`).

## Run

```bash
cargo fuzz run target_parser
cargo fuzz run port_parser
cargo fuzz run signature_parser
```

Each run is unbounded until you stop it. For a short smoke test:

```bash
cargo fuzz run target_parser -- -runs=1000
cargo fuzz run port_parser -- -runs=1000
cargo fuzz run signature_parser -- -runs=1000
```

A successful smoke run ends with `Done 1000 runs` and no crash artifact. A crash
is written to `fuzz/artifacts/<target>/crash-<hash>`.

For reproducible evidence with fixed budgets and captured statistics:

```bash
./fuzz/scripts/record_fuzz.py --root . --seconds 60
```

It writes raw stdout/stderr, JSON statistics and a Markdown summary to
`fuzz/evidence/fuzz-<timestamp>.{log,json,md}`.

## Reproduce and fix a crash

```bash
# Replay the exact artifact
cargo fuzz run target_parser -- fuzz/artifacts/target_parser/crash-<hash>

# Shrink it, then replay the minimized file
cargo fuzz run target_parser -- -minimize_crash=1 fuzz/artifacts/target_parser/crash-<hash>
```

Add the minimized bytes as a regression test in the relevant parser's existing
unit tests (or as a fixture), fix the root cause, and rerun the smoke command.
Never silence a panic in the fuzz harness: the parser must return an error or a
bounded result. Keep the harness pure — no network, DNS, root or raw sockets.

## Recorded run: 2026-11-29

`cargo +nightly fuzz run <target> -- -max_total_time=60 -timeout=5
-print_final_stats=1` (rustc 1.102.0-nightly, cargo-fuzz 0.13.2, Linux 7.3.4):

| Target | Wall (s) | Executed | Exec/s | New units | Peak RSS (MB) | Crashes |
|---|---:|---:|---:|---:|---:|---:|
| `target_parser` | 61.26 | 467,324 | 7,661 | 2,575 | 477 | 0 |
| `port_parser` | 61.31 | 126,954 | 2,081 | 224 | 342 | 0 |
| `signature_parser` | 62.12 | 973,807 | 15,964 | 5,071 | 506 | 0 |

**Total: 1,568,085 executed units in 184.69 s wall time; zero crash artifacts,
panics or sanitizer errors — no bug was found.** A short fixed budget is not a
proof of absence. Raw output and machine-readable stats:
[fuzz-20261129T2331Z.log](evidence/fuzz-20261129T2331Z.log),
[fuzz-20261129T2331Z.json](evidence/fuzz-20261129T2331Z.json),
[fuzz-20261129T2331Z.md](evidence/fuzz-20261129T2331Z.md).
