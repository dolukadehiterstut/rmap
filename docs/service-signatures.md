# Service signatures

rmap identifies a service by matching banner text against case-insensitive
regular expressions. The built-in table lives in `data/service-signatures.toml`
(MIT). Add your own by passing `--probe-dir <DIR>`: every `.toml` file in that
directory is loaded in sorted order **before** the embedded table, so a user
signature wins when two signatures match the same banner.

## Schema

```toml
[[signature]]
name = "acme-greeter"                              # label in terminal/JSON output
confidence = "medium"                              # high, medium or low
match = '^ACME ready'                              # case-insensitive regex
version = '^ACME ready (?P<version>[0-9]+\.[0-9]+)' # optional version regex
ports = [9000]                                     # optional; [] means any port
```

`version` is a regex too: its named capture `version` is reported, otherwise
capture group 1, otherwise the whole match. When it does not match, `version`
is `null`. Omit `version` or `ports` entirely if you do not need them.

More specific signatures must come earlier in the file. A signature with
`ports` is only considered for those ports; a signature without `ports` is
considered for every port. If nothing matches, rmap falls back to the
well-known port label with `low` confidence.

## Example

```bash
rmap 10.0.0.5 -p 9000 -b --probe-dir ./my-signatures --json
```

Invalid TOML, unknown confidence values, empty names/regexes and invalid
regular expressions abort the scan with a clear error **before** any probes
are sent. No signature file is fetched from the network.

## Input limits

User files are bounded so a malformed document cannot request an unbounded
automaton: each `.toml` file is limited to **1 MiB** (1,048,576 bytes), at most
**128** `[[signature]]` entries, each `match`/`version` pattern to **2,048**
bytes, and each compiled regex to a **512 KiB** automaton. Exceeding any limit
produces a clear error before probing. The embedded table (19 entries, 2,962
bytes) is far below these caps. See `tests/memory_bounds.rs` and
`examples/memory_probe.rs` for the Linux `VmHWM` regression and measurement.
