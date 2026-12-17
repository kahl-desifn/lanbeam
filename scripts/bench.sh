#!/usr/bin/env bash
# Throughput benchmark: one transfer per run over loopback, median of N runs.
# Usage: scripts/bench.sh [runs]   (default 3)
set -euo pipefail

BIN="${BIN:-target/release/lanbeam}"
RUNS="${1:-3}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

now_ms() { date +%s%3N; }

# bench <label> <bytes> -> prints "label bytes ms median_ms throughput"
bench() {
  local label="$1" bytes="$2"
  local f="$WORK/$label.bin"
  head -c "$bytes" /dev/urandom > "$f"
  local times=()
  for _ in $(seq 1 "$RUNS"); do
    local port=$(( ( RANDOM % 2000 ) + 43000 ))
    rm -rf "$WORK/out"
    "$BIN" receive --out "$WORK/out" --listen "127.0.0.1:$port" > "$WORK/recv.log" 2>&1 &
    local recv=$!
    for _ in $(seq 1 100); do grep -q fingerprint "$WORK/recv.log" && break; sleep 0.05; done
    local fp
    fp=$(grep fingerprint "$WORK/recv.log" | awk '{print $2}')
    local t0 t1
    t0=$(now_ms)
    "$BIN" send "$f" --to "127.0.0.1:$port" --fingerprint "$fp" > /dev/null 2>&1
    wait "$recv" 2>/dev/null || true
    t1=$(now_ms)
    cmp -s "$f" "$WORK/out/$label.bin" || { echo "checksum mismatch for $label" >&2; exit 1; }
    times+=($(( t1 - t0 )))
  done
  local sorted
  sorted=$(printf '%s\n' "${times[@]}" | sort -n)
  local median
  median=$(printf '%s\n' "$sorted" | awk '{a[NR]=$1} END {print a[int((NR+1)/2)]}')
  awk -v l="$label" -v b="$bytes" -v m="$median" -v r="$RUNS" \
    'BEGIN { mib = b/1048576; printf "%-10s %10d bytes  %6d ms (median of %d)  %7.1f MiB/s\n", l, b, m, r, mib/(m/1000) }'
}

echo "binary:   $("$BIN" --version)"
echo "machine:  $(uname -srm) / $(nproc) cores / $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ *//')"
echo "link:     loopback (127.0.0.1), TLS 1.3 over ring, one file per transfer"
echo "runs:     $RUNS per size, median reported"
echo "----"
bench small-200k 200000
bench medium-8m  8388608
bench large-64m  67108864
