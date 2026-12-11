#!/bin/bash
# A pull's memory is bounded by --restore-memory, not by the volume's size, and a small budget restores every byte.
# Against DEV R2, like e2e.sh (needs SBCLOUD_CREDS and SBCLOUD_BUCKET); SB is the binary. Linux only: it reads the
# peak resident memory from GNU time.
#   tests/restore-memory.sh
# Before the budget, rustic restored on 20 readers, each holding up to 40 MiB reads: a first pull of this volume
# peaked far above the limit checked below.
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-e2e-pass}
TIME=/usr/bin/time
"$TIME" -f %M true >/dev/null 2>&1 || { echo "FAIL: needs GNU time at $TIME"; exit 1; }
# The default budget's peak must stay under this, in MB (the budget plus the process's own baseline).
LIMIT_MB=${LIMIT_MB:-600}
ROOT=$(mktemp -d); STAMP=$(date +%s)
export SBCLOUD_NAME=rmem-$STAMP
trap 'rm -rf "$ROOT"; rm -f ~/.sb-cloud/*/"$SBCLOUD_NAME".json ~/.sb-cloud/"$SBCLOUD_NAME".json' EXIT
cd "$ROOT" || exit 1
fail() { echo "FAIL: $*"; exit 1; }

# (incompressible files in a few folders, so the restore reads many packs at once)
python3 -c 'import os
for d in range(4):
    os.makedirs("A/d%d" % d, exist_ok=True)
    for i in range(40): open("A/d%d/f%02d" % (d, i), "wb").write(os.urandom(4 << 20))'
$B init >/dev/null 2>err.txt || { tail -3 err.txt; fail "init"; }
$B push A >/dev/null 2>err.txt || { tail -3 err.txt; fail "push"; }

# pull --to DIR with extra flags; prints the peak resident memory in MB
pull() { local dir=$1; shift
  "$TIME" -f %M -o rss.txt $B "$@" pull --to "$dir" >/dev/null 2>err.txt || { tail -3 err.txt; fail "pull $*"; }
  echo $(( $(tail -1 rss.txt) / 1024 ))
}
same() { diff -r A "$1" >/dev/null || fail "$2: the pulled folder differs from the pushed one"; }

peak=$(pull P1) || exit 1; same P1 "the default budget"
echo "default budget: peak $peak MB (limit $LIMIT_MB)"
[ "$peak" -le "$LIMIT_MB" ] || fail "a first pull of 640 MB peaked at $peak MB, over $LIMIT_MB"

peak1=$(pull P2 --restore-memory 1) || exit 1; same P2 "one reader"
echo "one reader: peak $peak1 MB"
[ "$peak1" -le "$peak" ] || fail "one reader peaked at $peak1 MB, over the default's $peak"

echo "PASS (restore-memory)"
