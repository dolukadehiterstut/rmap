# UDP accuracy evidence

Generated: `2026-11-29T23:05:36+00:00` (UTC)

Binary: `rmap 0.4.0`, OS: `Linux-7.3.4-arch1-2-x86_64-with-glibc2.44`

All three fixtures were created inside `unshare -Urn`: a loopback UDP socket that replies, an unbound port that generates ICMP port-unreachable, and an unbound port with an `iptables INPUT DROP` rule in that namespace only. The scanner itself is unprivileged.

| Ground truth | Port | Expected state | Detected state | Correct |
|---|---:|---|---|---|
| open | 40623 | `open` | `open` | true |
| closed | 36768 | `closed` | `closed` | true |
| firewall-drop | 34552 | `open|filtered` | `open|filtered` | true |

| Class | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| open | 1 | 0 | 0 | 2 | 1.0 | 1.0 |
| closed | 1 | 0 | 0 | 2 | 1.0 | 1.0 |
| open|filtered | 1 | 0 | 0 | 2 | 1.0 | 1.0 |

- Overall accuracy: `1.0` (3/3 fixtures classified correctly)

## Limitations

- Silence is inherently ambiguous over UDP: rmap reports a firewall drop as `open|filtered`, never as definitively open or closed. That is the intended conservative behaviour, not a missed detection.
- ICMP port-unreachable delivery is best effort; the closed-port fixture is retried by the integration test if the kernel delays it.
- This is a controlled loopback fixture, not an internet measurement.

The complete rmap JSON response is in the companion evidence file.
