#!/bin/bash
# Measures sb-cloud on a generated /home-like tree, for the CoCalc GPU /home pilot (gpu3's measurements).
#
#   SBCLOUD_CREDS=<creds file> SBCLOUD_BUCKET=<bucket> SB=<sb-cloud binary> cloud/tests/measure.sh [OUT.jsonl]
#
# Settings (environment):
#   FILES=150000       files in the tree (a /home is 100-200k)
#   MB=2000            total size in MB (a /home is 20-40 GB: MB=30000)
#   SEED=1             the generator's seed: the same FILES, MB and SEED give the same tree, byte for byte
#   CONCURRENT=1       independent volumes pushed and pulled at once (each its own volume, all from the one tree)
#   WORK=<dir>         an existing directory the run makes its own new directory in (default TMPDIR); only that new
#                      directory is removed at the end, never WORK or anything else in it. It needs about
#                      (2 + CONCURRENT) x MB of space
#   STEPS="..."        which steps to run (default: all, in order): push0 push_same sync_same push_small pull_cold
#                      pull_same repair_index repair_full
#   KEEP=1             keep the run's directory afterwards
#
# Each step is one line of JSON in OUT.jsonl (default measure-<time>.jsonl): the step, the volume, wall seconds,
# the peak RSS (kB), the exit code, and the --progress final line's bytes and HEAD. A first line describes the run:
# the binary's sha256, the host (cores, memory, kernel) and the settings. A table goes to stdout at the end.
# No credential, bucket name or local path is written to OUT.jsonl. Volumes are named measure-<time>-<n>; nothing is
# deleted from the bucket (the volumes stay, for a later look and for retention).
set -uo pipefail
SB=${SB:?set SB to the sb-cloud binary}
: "${SBCLOUD_CREDS:?set SBCLOUD_CREDS}" "${SBCLOUD_BUCKET:?set SBCLOUD_BUCKET}"
FILES=${FILES:-150000} MB=${MB:-2000} SEED=${SEED:-1} CONCURRENT=${CONCURRENT:-1}
STEPS=${STEPS:-push0 push_same sync_same push_small pull_cold pull_same repair_index repair_full}
STAMP=$(date +%Y%m%d-%H%M%S)-$$
OUT=${1:-measure-$STAMP.jsonl}
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-measure-pass}
# (the run's own new directory inside WORK: the trap removes only it, so WORK may be any existing directory)
RUN_DIR=$(mktemp -d "${WORK:-${TMPDIR:-/tmp}}/measure.XXXXXX") || { echo "measure: can't make a directory in ${WORK:-${TMPDIR:-/tmp}}"; exit 2; }
[ -n "${KEEP:-}" ] || trap 'chmod -R u+rwX "$RUN_DIR" 2>/dev/null; rm -rf -- "$RUN_DIR"' EXIT
WORK=$RUN_DIR
# (a HOME of its own: folder state, key caches and clock probes stay apart from the person's)
export HOME=$WORK/home; mkdir -p -m 700 "$HOME"
TIME=$(command -v /usr/bin/time || true)

# ---------- the tree ----------
# (file sizes like a /home: most files small (configs, sources, notebooks), a few large (datasets, checkpoints);
#  directories 3-4 deep with 20-200 entries; contents pseudo-random, so neither compression nor dedup flatters it)
gen() { python3 -I - "$1" "$FILES" "$MB" "$SEED" <<'PY'
import os, random, sys
root, n, mb, seed = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
rng = random.Random(seed)
total = mb * 1024 * 1024
# (sizes: lognormal around 4 KiB for most files; 0.2% large files take what is left of the total)
big = max(1, n // 500)
small = [int(rng.lognormvariate(8.3, 1.6)) + 1 for _ in range(n - big)]
if sum(small) > total // 2:
    f = (total // 2) / sum(small)
    small = [max(1, int(x * f)) for x in small]
rest = max(0, total - sum(small))
sizes = small + [rest // big] * big
rng.shuffle(sizes)
# (directories: about 100 files each, nested up to 4 deep)
dirs = []
for k in range(max(1, n // 100)):
    parent = rng.choice(dirs) if dirs and rng.random() < 0.7 else ""
    if parent.count("/") >= 3:
        parent = ""
    d = os.path.join(parent, "d%05d" % k)
    os.makedirs(os.path.join(root, d), exist_ok=True)
    dirs.append(d)
exts = [".py", ".txt", ".ipynb", ".json", ".dat", ".csv", ".md", ""]
made = 0
for i, size in enumerate(sizes):
    p = os.path.join(root, dirs[i % len(dirs)], "f%06d%s" % (i, exts[i % len(exts)]))
    with open(p, "wb") as f:
        left = size
        while left > 0:
            # (pseudo-random bytes from the seeded generator: no two files share a chunk, nothing compresses)
            k = min(left, 1 << 22)
            f.write(rng.randbytes(k))
            left -= k
    made += size
print(len(sizes), made, len(dirs))
PY
}

# ---------- running and recording ----------
host_json() { python3 -I -c 'import json, os, platform, sys
mem = 0
try:
    for l in open("/proc/meminfo"):
        if l.startswith("MemTotal:"): mem = int(l.split()[1])
except OSError: pass
print(json.dumps({"run": sys.argv[1], "sb_sha256": sys.argv[2], "cores": os.cpu_count(), "mem_kb": mem,
  "kernel": platform.release(), "files": int(sys.argv[3]), "mb": int(sys.argv[4]), "seed": int(sys.argv[5]),
  "concurrent": int(sys.argv[6]), "generated": sys.argv[7]}))' "$STAMP" "$(sha256sum "$SB" | cut -c1-64)" "$FILES" "$MB" "$SEED" "$CONCURRENT" "$1"; }

# step NAME VOLUME CMD...: runs CMD with --progress (and /usr/bin/time when there is one) and appends one JSON line
step() {
  local name=$1 vol=$2; shift 2
  local d=$WORK/log/$name-$vol; mkdir -p "$d"
  local t0 t1 rc
  t0=$(date +%s.%N)
  if [ -n "$TIME" ]; then
    SBCLOUD_NAME=$vol "$TIME" -f '%M' -o "$d/rss" "$SB" --progress --json "$@" > "$d/out.json" 2> "$d/err"; rc=$?
  else
    SBCLOUD_NAME=$vol "$SB" --progress --json "$@" > "$d/out.json" 2> "$d/err"; rc=$?
  fi
  t1=$(date +%s.%N)
  python3 -I - "$name" "$vol" "$t0" "$t1" "$rc" "$d" >> "$OUT" <<'PY'
import json, os, sys
name, vol, t0, t1, rc, d = sys.argv[1], sys.argv[2], float(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
row = {"step": name, "volume": vol, "seconds": round(t1 - t0, 3), "exit_code": rc}
try:
    row["peak_rss_kb"] = int(open(os.path.join(d, "rss")).read().split()[-1])
except (OSError, ValueError, IndexError):
    pass
done = None
for line in open(os.path.join(d, "err"), errors="replace"):
    if line.startswith("{"):
        try:
            j = json.loads(line)
        except ValueError:
            continue
        if j.get("phase") == "done":
            done = j
if done:
    for k in ("bytes", "files", "head"):
        if k in done:
            row[k] = done[k]
try:
    out = json.load(open(os.path.join(d, "out.json")))
    for k in ("unchanged", "applied"):
        if k in out:
            row[k] = out[k]
    if isinstance(out.get("summary"), dict):
        s = out["summary"]
        row["summary"] = {k: s.get(k) for k in ("files_new", "files_changed", "files_unmodified", "data_added", "data_added_packed") if k in s}
except (OSError, ValueError):
    pass
print(json.dumps(row))
PY
  [ $rc = 0 ] || echo "measure: $name on $vol exited $rc: $(tail -n 2 "$d/err" | grep -v '^{' | tail -n 1)" >&2
}

# each STEP on each volume at once
each() {
  local name=$1; shift
  local k pids=()
  for k in $(seq "$CONCURRENT"); do
    ( "$@" "$k" ) & pids+=($!)
  done
  wait "${pids[@]}"
}
vol() { echo "measure-$STAMP-$1"; }
has() { [[ " $STEPS " == *" $1 "* ]]; }

echo "measure: generating $FILES files, $MB MB (seed $SEED) ..."
mkdir -p "$WORK/tree"
gen_out=$(gen "$WORK/tree") || { echo "measure: generating the tree failed"; exit 1; }
host_json "$gen_out" > "$OUT"
# (one copy of the tree per volume: each volume's folder state is its own)
for k in $(seq "$CONCURRENT"); do
  [ "$k" = 1 ] && ln -sfn tree "$WORK/src1" || cp -a "$WORK/tree" "$WORK/src$k"
done
src() { readlink -f "$WORK/src$1"; }

do_push0() { SBCLOUD_NAME=$(vol "$1") "$SB" init > /dev/null 2>&1; step push0 "$(vol "$1")" push "$(src "$1")"; }
do_push_same() { step push_same "$(vol "$1")" push "$(src "$1")"; }
do_sync_same() { step sync_same "$(vol "$1")" --fast-sync sync "$(src "$1")"; }
do_push_small() {
  # (100 files changed in place, 10 added, 10 removed: a 15-minute timer's typical change)
  python3 -I - "$(src "$1")" <<'PY'
import os, random, sys
root = sys.argv[1]; rng = random.Random(42)
files = sorted(os.path.join(r, f) for r, _, fs in os.walk(root) for f in fs)
for p in rng.sample(files, min(100, len(files))):
    with open(p, "ab") as f: f.write(os.urandom(64))
for p in rng.sample(files, min(10, len(files))):
    os.remove(p)
for i in range(10):
    with open(os.path.join(root, "new%02d.txt" % i), "wb") as f: f.write(os.urandom(4096))
PY
  step push_small "$(vol "$1")" push "$(src "$1")"
}
do_pull_cold() { rm -rf -- "$WORK/pull$1"; step pull_cold "$(vol "$1")" pull --to "$WORK/pull$1"; }
do_pull_same() { step pull_same "$(vol "$1")" pull --to "$WORK/pull$1" --delete; }
do_repair_index() { step repair_index "$(vol "$1")" repair-head --verify=index; }
do_repair_full() { step repair_full "$(vol "$1")" repair-head; }

for s in $STEPS; do
  has "$s" || continue
  echo "measure: $s x$CONCURRENT ..."
  each "$s" "do_$s"
done

# ---------- the table ----------
python3 -I - "$OUT" <<'PY'
import json, statistics, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
head, rows = rows[0], rows[1:]
print("run %s: %d files, %.1f MB generated; %d cores, %.1f GB RAM; concurrent %d" % (
    head["run"], int(head["generated"].split()[0]), int(head["generated"].split()[1]) / 2**20, head["cores"],
    head["mem_kb"] / 2**20, head["concurrent"]))
print("%-13s %9s %9s %11s %10s %s" % ("step", "median s", "max s", "MB counted", "peak MB", "exit codes"))
for step in dict.fromkeys(r["step"] for r in rows):
    rs = [r for r in rows if r["step"] == step]
    secs = [r["seconds"] for r in rs]
    mb = statistics.median([r.get("bytes", 0) for r in rs]) / 2**20
    rss = max((r.get("peak_rss_kb", 0) for r in rs), default=0) / 1024
    print("%-13s %9.1f %9.1f %11.1f %10.0f %s" % (step, statistics.median(secs), max(secs), mb, rss,
          ",".join(str(r["exit_code"]) for r in rs)))
PY
echo "measure: rows in $OUT"
