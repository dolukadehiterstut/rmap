# Exit codes

`rmap` uses three exit statuses. `0` means the scan finished; it says nothing
about whether ports were found. Scripts must read `--json` output for results.

| Code | Meaning | Typical causes |
|------|---------|----------------|
| `0` | Scan completed | Any finished scan, with or without open ports |
| `2` | Invalid argument | Bad port spec, missing/non-directory `--probe-dir`, clap usage errors (unknown flag, missing target, bad value) |
| `3` | Runtime failure | No resolvable target, I/O failure while scanning |

Examples:

```bash
rmap 127.0.0.1 -p 1 --no-rescan --json > scan.json
echo $?   # 0: the scan finished, even though port 1 is closed
jq '.hosts[0].open[].port' scan.json   # results live here, not in the status

rmap -p nonsense 127.0.0.1
echo $?   # 2: invalid argument

rmap 127.0.0.1 --probe-dir /does/not/exist
echo $?   # 2: invalid --probe-dir path

rmap does-not-exist.invalid -p 1
echo $?   # 3: runtime failure, no hosts to scan

rmap --not-a-flag 127.0.0.1
echo $?   # 2: clap rejected the command line
```

The status contract is exercised by `tests/exit_codes.rs`. The JSON schema is
documented in [json-schema.md](json-schema.md).
