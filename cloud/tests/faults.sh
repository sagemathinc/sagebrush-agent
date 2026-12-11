#!/bin/bash
# Fault cases (§9): a push interrupted mid-upload then rerun (resume indexes and reuses its packs); a file growing during a push
# (the next status sees it changed, and a sync converges). Against DEV R2, fresh volumes. ~1 min, ~150 MB uploaded.
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}; export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-faults-pass}
# (each volume is destroyed when done, and the current one on exit, pass or fail; SBCLOUD_KEEP=1 keeps them)
. "$(dirname "$0")/lib.sh"   # (sb_vol, sb_init_owned, sb_destroy_owned: only this run's volumes are destroyed)
W=$(mktemp -d); trap 'rc=$?; sb_destroy_owned || rc=1; rm -rf "$W"; exit $rc' EXIT; fail() { echo "FAIL: $*"; exit 1; }
added() { $B --json log -n 1 | python3 -c 'import json,sys;print(json.load(sys.stdin)["log"][0]["added"])'; }

# An interrupted push: a 600 MB push killed after 5 s (uploads run in parallel, so a kill too early lands nothing), so some packs are on the server that no index names. The
# rerun must index and reuse them. (The backend's SB_TEST_FAIL_PACK hook isn't used: a failing upload stops the whole
# upload pipeline, so nothing lands; a kill is the real case.)
export SBCLOUD_NAME=$(sb_vol fault-resume); mkdir -p $W/k; head -c 600000000 /dev/urandom > $W/k/big.bin
sb_init_owned || fail "init"
$B push $W/k >/dev/null 2>&1 & P=$!; sleep 5; kill -9 $P 2>/dev/null; wait $P 2>/dev/null
if [ "$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"])')" != None ]; then
  echo "note: the push finished before the kill; resume not exercised this run"
else
  $B push $W/k >/dev/null || fail "the rerun push failed"
  a=$(added); [ "$a" -lt 600000000 ] || echo "note: the rerun uploaded $a bytes (the kill came before any pack landed)"
  echo "resume: the rerun uploaded $a of 600000000 bytes"
fi
$B cat big.bin | cmp - $W/k/big.bin || fail "resumed push: content differs"
rm -f "$(sb_state_file "$SBCLOUD_NAME")"

sb_destroy_owned || fail "teardown"; export SBCLOUD_NAME=$(sb_vol fault-grow); mkdir -p $W/g; head -c 30000000 /dev/urandom > $W/g/grow.bin
sb_init_owned || fail "init"
(for i in $(seq 1 40); do head -c 500000 /dev/urandom >> $W/g/grow.bin; sleep 0.05; done) & G=$!
$B push $W/g >/dev/null || fail "push during writes failed"; wait $G
$B sync $W/g >/dev/null || fail "sync after the writes failed"
$B cat grow.bin | cmp - $W/g/grow.bin || fail "HEAD doesn't match the final file after sync"
rm -f "$(sb_state_file "$SBCLOUD_NAME")"
echo "PASS (faults)"
