#!/usr/bin/env bash
# Run a reproducible benchmark scenario. Build rmap first with cargo build --release.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
scenario="${1:-local}"
if [ "$#" -gt 0 ]; then
  shift
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 3.11+ is required (uses tomllib)" >&2
  exit 2
fi
if ! python3 -c 'import sys, tomllib; assert sys.version_info >= (3, 11)' 2>/dev/null; then
  echo "error: python3 3.11+ with tomllib is required" >&2
  exit 2
fi

exec python3 "$root/benchmarks/scripts/run_benchmark.py" \
  --root "$root" --scenario "$scenario" "$@"
