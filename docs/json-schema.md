# rmap JSON schema

`rmap --json` writes one JSON document to stdout. Diagnostics and progress go to
stderr, so stdout can be piped directly into `jq` or another consumer.

Current version: **`"schema_version": "2"`**.

v2 adds `version` and `confidence` to each open port and keeps every v1 field.
Consumers that only read v1 fields keep working; consumers should still look
keys up by name rather than relying on position.

## Key order

The key order below is part of the v2 contract and is pinned by
`tests/json_schema.rs`.

```
top level: schema_version, hosts_scanned, ports_per_host, duration_ms, hosts
host:      ip, open, closed, filtered, filtered_ports
port:      port, state, service, version, confidence, banner
```

## Fields

| Field | Type | Description |
|---|---|---|
| `schema_version` | string | Schema version, currently `"2"`. |
| `hosts_scanned` | integer | Number of resolved hosts in the scan. |
| `ports_per_host` | integer | Number of selected ports per host. |
| `duration_ms` | integer | Wall-clock scan duration in milliseconds. |
| `hosts` | array | One object per reported host. |
| `hosts[].ip` | string | Host address (IPv4 or IPv6). |
| `hosts[].open` | array | Open ports, sorted by port number. |
| `hosts[].closed` | integer | Number of closed ports. |
| `hosts[].filtered` | integer | Number of filtered ports. |
| `hosts[].filtered_ports` | array of integers | Every filtered port, sorted. |
| `hosts[].open[].port` | integer | Port number. |
| `hosts[].open[].state` | string | Always `"open"` in this array. |
| `hosts[].open[].service` | string | Detected service label, or the port-based label, or `"unknown"`. |
| `hosts[].open[].version` | string or null | Version extracted from a banner, when available. |
| `hosts[].open[].confidence` | string or null | `"high"`, `"medium"` or `"low"`; null when there is no evidence at all. |
| `hosts[].open[].banner` | string or null | Banner text when `--banner` or `--service` is used. |

## Example

```json
{
  "schema_version": "2",
  "hosts_scanned": 1,
  "ports_per_host": 1,
  "duration_ms": 3,
  "hosts": [
    {
      "ip": "127.0.0.1",
      "open": [
        {
          "port": 22,
          "state": "open",
          "service": "ssh",
          "version": "9.6",
          "confidence": "high",
          "banner": "SSH-2.0-OpenSSH_9.6"
        }
      ],
      "closed": 0,
      "filtered": 0,
      "filtered_ports": []
    }
  ]
}
```

## Compatibility

Adding a field is backward compatible, but this project bumps
`schema_version` when the documented shape changes so contract tests can pin
it. Renaming or removing a field, changing a field's type, or changing the
meaning of a field also requires a new `schema_version`.
