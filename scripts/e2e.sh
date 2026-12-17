#!/usr/bin/env bash
# End-to-end: a real transfer over loopback, checksummed, plus a wrong-fingerprint refusal.
set -uo pipefail

BIN="${BIN:-target/release/lanbeam}"
WORK="$(mktemp -d)"
CHECKS=0
FAILS=0
STATUS=0
OUT=""

check() {
  CHECKS=$((CHECKS + 1))
  if eval "$2"; then
    printf 'ok %02d  %s\n' "$CHECKS" "$1"
  else
    printf 'FAIL %02d  %s\n' "$CHECKS" "$1"
    FAILS=$((FAILS + 1))
  fi
}

set -e
echo "binary: $("$BIN" --version)"

mkdir -p "$WORK/src"
printf 'hello lanbeam\n' > "$WORK/src/small.txt"
head -c 200000 /dev/urandom > "$WORK/src/large.bin"

PORT=$(( ( RANDOM % 2000 ) + 41000 ))
"$BIN" receive --out "$WORK/out" --listen "127.0.0.1:$PORT" > "$WORK/recv.log" 2>&1 &
RECV=$!
for _ in $(seq 1 50); do grep -q fingerprint "$WORK/recv.log" && break; sleep 0.1; done
FP=$(grep fingerprint "$WORK/recv.log" | awk '{print $2}')
check "receiver prints a fingerprint" '[ -n "$FP" ]'

set +e
OUT="$("$BIN" send "$WORK/src/small.txt" --to "127.0.0.1:$PORT" --fingerprint "0000000000000000" 2>&1)"
STATUS=$?
set -e
check "a wrong fingerprint is refused" '[ "$STATUS" -ne 0 ] && printf "%s" "$OUT" | grep -q "fingerprint mismatch"'
kill "$RECV" 2>/dev/null || true
wait "$RECV" 2>/dev/null || true

"$BIN" receive --out "$WORK/out2" --listen "127.0.0.1:$PORT" > "$WORK/recv2.log" 2>&1 &
RECV=$!
for _ in $(seq 1 50); do grep -q fingerprint "$WORK/recv2.log" && break; sleep 0.1; done
FP=$(grep fingerprint "$WORK/recv2.log" | awk '{print $2}')
set +e
OUT="$("$BIN" send "$WORK/src/small.txt" "$WORK/src/large.bin" --to "127.0.0.1:$PORT" --fingerprint "$FP" 2>&1)"
STATUS=$?
set -e
check "transfer with the right fingerprint succeeds" '[ "$STATUS" -eq 0 ]'
wait "$RECV" 2>/dev/null || true
check "both files arrive" '[ -f "$WORK/out2/small.txt" ] && [ -f "$WORK/out2/large.bin" ]'
check "contents match byte for byte" 'cmp -s "$WORK/src/large.bin" "$WORK/out2/large.bin"'


echo "----"
echo "e2e: $CHECKS checks, $FAILS failures"
rm -rf "$WORK"
[ "$FAILS" -eq 0 ]
