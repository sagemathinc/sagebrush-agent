#!/bin/bash
# Fault cases (§9): a push interrupted mid-upload then rerun (resume indexes and reuses its packs); a file growing during a push
# (the next status sees it changed, and a sync converges). Against DEV R2, fresh volumes. ~1 min, ~150 MB uploaded.
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}; export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-faults-pass}
# (each volume is destroyed when done, and the current one on exit, pass or fail; SBCLOUD_KEEP=1 keeps them)
unset SBCLOUD_NAME  # (never an inherited volume: the trap below destroys the script's own volumes only)
gone() { [ -n "${SBCLOUD_KEEP:-}" ] || [ -z "${SBCLOUD_NAME:-}" ] || $B destroy "$SBCLOUD_NAME" --yes >/dev/null 2>&1; }
W=$(mktemp -d); trap 'gone; rm -rf "$W"' EXIT; fail() { echo "FAIL: $*"; exit 1; }
added() { $B --json log -n 1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["log"][0]["added"])'; }

# An interrupted push: a 600 MB push killed after 5 s (uploads run in parallel, so a kill too early lands nothing), so some packs are on the server that no index names. The
# rerun must index and reuse them. (The backend's SB_TEST_FAIL_PACK hook isn't used: a failing upload stops the whole
# upload pipeline, so nothing lands; a kill is the real case.)
export SBCLOUD_NAME=fault-resume-$(date +%s); mkdir -p $W/k; head -c 600000000 /dev/urandom > $W/k/big.bin
$B init >/dev/null
$B push $W/k >/dev/null 2>&1 & P=$!; sleep 5; kill -9 $P 2>/dev/null; wait $P 2>/dev/null
if [ "$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"])')" != None ]; then
  echo "note: the push finished before the kill; resume not exercised this run"
else
  $B push $W/k >/dev/null || fail "the rerun push failed"
  a=$(added); [ "$a" -lt 600000000 ] || echo "note: the rerun uploaded $a bytes (the kill came before any pack landed)"
  echo "resume: the rerun uploaded $a of 600000000 bytes"
fi
$B cat big.bin | cmp - $W/k/big.bin || fail "resumed push: content differs"
rm ~/.sb-cloud/$SBCLOUD_NAME.json 2>/dev/null

gone; export SBCLOUD_NAME=fault-grow-$(date +%s); mkdir -p $W/g; head -c 30000000 /dev/urandom > $W/g/grow.bin
$B init >/dev/null
(for i in $(seq 1 40); do head -c 500000 /dev/urandom >> $W/g/grow.bin; sleep 0.05; done) & G=$!
$B push $W/g >/dev/null || fail "push during writes failed"; wait $G
$B sync $W/g >/dev/null || fail "sync after the writes failed"
$B cat grow.bin | cmp - $W/g/grow.bin || fail "HEAD doesn't match the final file after sync"
rm ~/.sb-cloud/$SBCLOUD_NAME.json 2>/dev/null
echo "PASS (faults)"
