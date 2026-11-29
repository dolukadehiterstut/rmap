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
