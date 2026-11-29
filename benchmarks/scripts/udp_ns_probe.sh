#!/usr/bin/env bash
# Create three UDP ground truths inside a throwaway user/network namespace:
#   open = loopback socket that replies, closed = unbound port (ICMP refusal),
#   drop = unbound port with an iptables DROP rule in this namespace only.
# Run with: unshare -Urn benchmarks/scripts/udp_ns_probe.sh
# Requires RMAP_BIN and UDP_PORTS_FILE in the environment. Never touches the
# host firewall: the namespace and its rules disappear when this script exits.
set -euo pipefail

: "${RMAP_BIN:?RMAP_BIN must point to the rmap binary}"
: "${UDP_PORTS_FILE:?UDP_PORTS_FILE must be a writable temp path}"

for tool in python3 ip iptables; do
  command -v "$tool" >/dev/null 2>&1 || { echo "missing $tool" >&2; exit 2; }
done
[ -x "$RMAP_BIN" ] || { echo "rmap binary not executable: $RMAP_BIN" >&2; exit 2; }

ip link set lo up
rm -f "$UDP_PORTS_FILE"

UDP_PORTS_FILE="$UDP_PORTS_FILE" python3 - <<'PY' &
import json
import os
import socket

server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind(("127.0.0.1", 0))
open_port = server.getsockname()[1]

def free_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port

with open(os.environ["UDP_PORTS_FILE"], "w", encoding="utf-8") as handle:
    json.dump(
        {"open": open_port, "closed": free_port(), "drop": free_port()},
        handle,
    )

while True:
    _, peer = server.recvfrom(1024)
    server.sendto(b"pong", peer)
PY
responder=$!

for _ in $(seq 1 100); do
  [ -s "$UDP_PORTS_FILE" ] && break
  sleep 0.02
done
[ -s "$UDP_PORTS_FILE" ] || { echo "UDP fixture did not start" >&2; kill "$responder" 2>/dev/null || true; exit 2; }

open_port=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['open'])" "$UDP_PORTS_FILE")
closed_port=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['closed'])" "$UDP_PORTS_FILE")
drop_port=$(python3 -c "import json,sys;print(json.load(open(sys.argv[1]))['drop'])" "$UDP_PORTS_FILE")

iptables -A INPUT -p udp --dport "$drop_port" -j DROP
trap 'kill "$responder" 2>/dev/null || true' EXIT

"$RMAP_BIN" 127.0.0.1 --udp \
  -p "$open_port,$closed_port,$drop_port" \
  -t 300 -c 1 --no-rescan --no-shuffle --json
