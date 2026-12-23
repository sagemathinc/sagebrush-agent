#!/bin/bash
# A scale benchmark (the 10 TB requirement): N files totalling GB gigabytes of random data, on a fresh DEV volume.
# Times and peak resident memory for each step, with the machine's load average beside it (a shared machine).
#   tests/bench.sh [N] [GB]                       (default 100000 files, 20 GB)
#   BEFORE=/path/to/old/sb-cloud tests/bench.sh   (also time "a sync bringing 10 changes" with the old binary)
#   BENCH_DIR=/tmp/...                            (where the data goes; needs 2 x GB free)
# Needs SBCLOUD_CREDS and SBCLOUD_BUCKET (DEV); SB is the binary. Leaves the volume on R2 (name printed) for cleanup.
set -u
N=${1:-100000}; GB=${2:-20}
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-e2e-pass} SBCLOUD_NAME=bench-$(date +%s)
W=${BENCH_DIR:-/tmp/sb-bench-$SBCLOUD_NAME}; mkdir -p "$W"; cd "$W" || exit 1
trap 'cd /; rm -rf "$W"; rm -f ~/.sb-cloud/$SBCLOUD_NAME.json' EXIT
echo "volume $SBCLOUD_NAME, $N files, $GB GB, in $W"
printf "%-44s %9s %9s %6s %s\n" step seconds peak_MB load notes
step() { # step NAME CMD...: time it, peak RSS, load; stdout to step.out
  local name=$1; shift; local load; load=$(cut -d' ' -f1 /proc/loadavg)
  /usr/bin/time -f "%e %M" -o t.txt "$@" > step.out 2> step.err; local rc=$?
  local secs kb; read -r secs kb < <(tail -1 t.txt)
  local notes=""; [ $rc = 0 ] || notes="rc=$rc $(tail -1 step.err)"
  if [ -n "${COUNTS:-}" ]; then notes="$notes $(python3 -c 'import json,sys;f=json.load(open("step.out")).get("restore_files");print("restore_files=%s"%f)' 2>/dev/null)"; fi
  printf "%-44s %9.1f %9d %6s %s\n" "$name" "$secs" $((kb / 1024)) "$load" "$notes"
}
# (the data: N files in folders of 1000, random sizes around GB/N, incompressible)
python3 - "$N" "$GB" <<'PY'
import os, random, sys
n, gb = int(sys.argv[1]), float(sys.argv[2])
avg = gb * 1e9 / n
rnd = random.Random(42)
for i in range(n):
    d = "A/d%03d" % (i // 1000)
    if i % 1000 == 0:
        os.makedirs(d, exist_ok=True)
    size = max(1, int(rnd.expovariate(1 / avg)))
    with open("%s/f%06d" % (d, i), "wb") as f:
        f.write(os.urandom(size))
PY
echo "data: $(du -sh A | cut -f1) in $(find A -type f | wc -l) files"
$B init > /dev/null || exit 1
step "first push" $B push A
step "first pull into an empty folder" $B pull --to P
step "no-op sync (the pushed folder)" $B sync A
step "no-op sync (the pulled folder)" $B sync P
step "status (the pulled folder)" $B status P
change() { python3 -c 'import os,random,sys
r=random.Random(int(sys.argv[1]))
for i in r.sample(range(int(sys.argv[2])),10):
    p="A/d%03d/f%06d"%(i//1000,i); open(p,"ab").write(os.urandom(1000))' "$1" "$N"; }
change 1; step "small push (10 files changed)" $B push A
COUNTS=1 step "sync bringing 10 changes (this binary)" $B --json sync P
if [ -n "${BEFORE:-}" ]; then
  change 2; $B push A > /dev/null
  COUNTS=1 step "sync bringing 10 changes (BEFORE binary)" "$BEFORE" --json sync P
fi
step "ls -r (every path)" $B ls -r
echo "volume left on R2 for cleanup: $SBCLOUD_NAME"
