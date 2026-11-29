# Exit codes

`rmap` uses three exit statuses so scripts can distinguish a finished scan from
a failure. The presence or absence of open ports does **not** change the status.

| Code | Meaning | Typical causes |
|------|---------|----------------|
| `0` | Scan completed | Any finished scan, including one with zero open ports |
| `1` | Runtime error | Invalid port spec, unresolvable target, invalid `--probe-dir`, I/O failure |
| `2` | CLI usage error | Unknown flag, missing target, non-numeric value (reported by clap) |

Examples:

```bash
rmap 127.0.0.1 -p 1 --no-rescan --json > scan.json
echo $?   # 0: the scan finished, even though port 1 is closed

rmap -p nonsense 127.0.0.1
echo $?   # 1: the port specification is invalid

rmap --not-a-flag 127.0.0.1
echo $?   # 2: clap rejected the command line
```

For automation, parse `--json` stdout rather than inferring results from the exit
status. The schema is documented in [json-schema.md](json-schema.md).
