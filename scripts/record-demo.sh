#!/usr/bin/env bash
# Record a short, reproducible rmap demo against a local TCP listener.
# Usage: RMAP_BIN=/path/to/rmap asciinema rec -c scripts/record-demo.sh demo.cast
set -euo pipefail

rmap_bin="${RMAP_BIN:-rmap}"
port_file="$(mktemp)"
server_pid=""

cleanup() {
  [ -z "$server_pid" ] || kill "$server_pid" 2>/dev/null || true
  rm -f "$port_file"
}
trap cleanup EXIT

python3 - "$port_file" <<'PY' &
import socket
import sys

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 0))
listener.listen(1)
with open(sys.argv[1], "w", encoding="utf-8") as handle:
    handle.write(str(listener.getsockname()[1]))
conn, _ = listener.accept()
conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
conn.close()
listener.close()
PY
server_pid=$!

for _ in $(seq 1 100); do
  [ -s "$port_file" ] && break
  sleep 0.05
done
if [ ! -s "$port_file" ]; then
  echo "local listener did not start" >&2
  exit 1
fi
port="$(cat "$port_file")"

# Short pauses keep the cast readable during playback.
sleep 1
echo "\$ $rmap_bin 127.0.0.1 -p $port -t 500 -c 1 --no-rescan --no-shuffle -b"
"$rmap_bin" 127.0.0.1 -p "$port" -t 500 -c 1 --no-rescan --no-shuffle -b
sleep 9
printf '\nDemo complete (local listener, no remote host contacted).\n'
sleep 1
