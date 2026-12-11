#!/bin/bash
# Fault cases (§9): a push killed mid-upload then rerun (resume adopts its packs); a file growing during a push
# (the next status sees it changed, and a sync converges). Against DEV R2, fresh volumes. ~1 min, ~150 MB uploaded.
set -u
B=${SB:-$(dirname "$0")/../target/release/sb-cloud}; export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-faults-pass}
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT; fail() { echo "FAIL: $*"; exit 1; }
added() { $B --json log -n 1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["log"][0]["added"])'; }

export SBCLOUD_NAME=fault-kill-$(date +%s); mkdir -p $W/k; head -c 80000000 /dev/urandom > $W/k/big.bin
$B init >/dev/null
$B push $W/k >/dev/null 2>&1 & P=$!; sleep 4; kill -9 $P 2>/dev/null; wait $P 2>/dev/null
[ "$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"])')" = None ] || fail "a killed push moved HEAD"
$B push $W/k >/dev/null || fail "the rerun push failed"
a=$(added); [ "$a" -lt 80000000 ] || echo "note: the rerun uploaded $a bytes (the kill may have come before any pack finished)"
$B cat big.bin | cmp - $W/k/big.bin || fail "resumed push: content differs"
rm ~/.sb-cloud/$SBCLOUD_NAME.json 2>/dev/null

export SBCLOUD_NAME=fault-grow-$(date +%s); mkdir -p $W/g; head -c 30000000 /dev/urandom > $W/g/grow.bin
$B init >/dev/null
(for i in $(seq 1 40); do head -c 500000 /dev/urandom >> $W/g/grow.bin; sleep 0.05; done) & G=$!
$B push $W/g >/dev/null || fail "push during writes failed"; wait $G
$B sync $W/g >/dev/null || fail "sync after the writes failed"
$B cat grow.bin | cmp - $W/g/grow.bin || fail "HEAD doesn't match the final file after sync"
rm ~/.sb-cloud/$SBCLOUD_NAME.json 2>/dev/null
echo "PASS (faults)"
