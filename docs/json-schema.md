# rmap JSON schema

`rmap --json` writes one JSON document to stdout. Diagnostics and progress go to
stderr, so stdout can be piped directly into `jq` or another consumer.

Current version: **`"schema_version": "3"`**.

v3 adds `proto`, `open_filtered` and `open_filtered_ports` to each host and keeps
every v2 key in the same order. `open|filtered` is UDP-specific: a silent UDP
port may be open or blocked by a firewall, so the two cases cannot be told apart
without a response. Service labels and versions come from the embedded TOML+regex
signature table (or user files passed with `--probe-dir`); `version` is a regex capture,
not a hard-coded substring marker.

## Key order

The key order below is part of the v3 contract and is pinned by
`tests/json_schema.rs`. Consumers should still look keys up by name rather than
relying on position.

```
top level: schema_version, hosts_scanned, ports_per_host, duration_ms, hosts
host:      ip, open, closed, filtered, filtered_ports, proto, open_filtered, open_filtered_ports
port:      port, state, service, version, confidence, banner
```

## Fields

| Field | Type | Description |
|---|---|---|
| `schema_version` | string | Schema version, currently `"3"`. |
| `hosts_scanned` | integer | Number of resolved hosts in the scan. |
| `ports_per_host` | integer | Number of selected ports per host. |
| `duration_ms` | integer | Wall-clock scan duration in milliseconds. |
| `hosts` | array | One object per reported host. |
| `hosts[].ip` | string | Host address (IPv4 or IPv6). |
| `hosts[].open` | array | Responsive ports, sorted by port number. |
| `hosts[].closed` | integer | Number of closed ports. |
| `hosts[].filtered` | integer | Number of TCP filtered ports; always 0 for UDP. |
| `hosts[].filtered_ports` | array of integers | Every TCP filtered port, sorted. |
| `hosts[].proto` | string | Scan protocol for this host: `"tcp"` or `"udp"`. |
| `hosts[].open_filtered` | integer | Number of silent UDP ports; always 0 for TCP. |
| `hosts[].open_filtered_ports` | array of integers | Every silent UDP port, sorted; empty for TCP. |
| `hosts[].open[].port` | integer | Port number. |
| `hosts[].open[].state` | string | Always `"open"` in this array. |
| `hosts[].open[].service` | string | Detected service label, or the port-based label, or `"unknown"`. |
| `hosts[].open[].version` | string or null | Version captured by the matching signature regex, when available. |
| `hosts[].open[].confidence` | string or null | `"high"`, `"medium"` or `"low"`; null when there is no evidence at all. |
| `hosts[].open[].banner` | string or null | Banner text when `--banner` or `--service` is used on TCP, or the first UDP response line. |

## Examples

A TCP scan with one open port:

```json
{
  "schema_version": "3",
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
      "filtered_ports": [],
      "proto": "tcp",
      "open_filtered": 0,
      "open_filtered_ports": []
    }
  ]
}
```

A UDP scan where one port answered and two stayed silent:

```json
{
  "schema_version": "3",
  "hosts_scanned": 1,
  "ports_per_host": 3,
  "duration_ms": 410,
  "hosts": [
    {
      "ip": "127.0.0.1",
      "open": [
        {
          "port": 53,
          "state": "open",
          "service": "dns",
          "version": null,
          "confidence": "low",
          "banner": null
        }
      ],
      "closed": 0,
      "filtered": 0,
      "filtered_ports": [],
      "proto": "udp",
      "open_filtered": 2,
      "open_filtered_ports": [123, 161]
    }
  ]
}
```

## Compatibility

Adding a field is backward compatible, but this project bumps
`schema_version` when the documented shape changes so contract tests can pin
it. Renaming or removing a field, changing a field's type, or changing the
meaning of a field also requires a new `schema_version`.
