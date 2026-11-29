# rmap JSON schema

`rmap --json` writes one JSON document to stdout. Diagnostics and progress go to
stderr, so stdout can be piped directly into `jq` or another consumer.

Current version: **`"schema_version": "1"`**.

## Key order

The key order below is part of the v1 contract and is pinned by
`tests/json_schema.rs`. Consumers should still look keys up by name rather than
relying on position.

```
top level: schema_version, hosts_scanned, ports_per_host, duration_ms, hosts
host:      ip, open, closed, filtered, filtered_ports
port:      port, state, service, banner
```

## Fields

| Field | Type | Description |
|---|---|---|
| `schema_version` | string | Schema version, currently `"1"`. |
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
| `hosts[].open[].service` | string | Best-effort service label, or `"unknown"`. |
| `hosts[].open[].banner` | string or null | Banner text when `--banner` is used. |

## Example

```json
{
  "schema_version": "1",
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

Adding a new field is backward compatible and may happen without changing
`schema_version`. Renaming or removing a field, changing a field's type, or
changing the meaning of a field requires a new `schema_version`.
