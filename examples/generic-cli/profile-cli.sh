#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <command> [args...]" >&2
  exit 2
fi

OUT_DIR="${EPEM_EXAMPLE_OUT:-/tmp/epem-generic-cli}"
mkdir -p "$OUT_DIR"

strace -f -T -tt -o "$OUT_DIR/trace.strace" -- "$@" >/dev/null

# First run establishes a baseline if none exists yet
if [ ! -f "$OUT_DIR/baseline.json" ]; then
  epem analyze "$OUT_DIR/trace.strace" \
    --emit-jsonl "$OUT_DIR/trace.jsonl" \
    --json > "$OUT_DIR/baseline.json"
  echo "Wrote initial baseline to $OUT_DIR/baseline.json"
fi

# Gate against baseline and emit SARIF 2.1.0
epem analyze "$OUT_DIR/trace.strace" \
  --emit-jsonl "$OUT_DIR/trace.jsonl" \
  --baseline "$OUT_DIR/baseline.json" \
  --fail-on-regression \
  --sarif > "$OUT_DIR/epem.sarif"

epem analyze "$OUT_DIR/trace.strace" --baseline "$OUT_DIR/baseline.json"
