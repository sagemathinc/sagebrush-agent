#!/bin/bash
# Measures sb-cloud on a generated /home-like tree, for the CoCalc GPU /home pilot (gpu3's measurements).
#
#   SBCLOUD_CREDS=<creds file> SBCLOUD_BUCKET=<bucket> SB=<sb-cloud binary> cloud/tests/measure.sh [OUT.jsonl]
#
# Settings (environment):
#   SHAPE=uniform      uniform: FILES files coming to MB in all (most small, 0.2% large).
#                      gpu-home: CKPTS large files of CKPT_MB each (checkpoints) plus FILES small files coming to
#                      SMALL_MB (a venv: mostly .py, .pyc and .so)
#   FILES=150000       files in the tree, or its small files (a /home is 100-200k)
#   MB=2000            uniform: the total size in MB (a /home is 20-40 GB: MB=30000)
#   CKPTS=3 CKPT_MB=8192 SMALL_MB=4000   gpu-home's sizes
#   COMPRESSIBLE=      1: the small files hold text-like bytes that compress about 2x (zlib; real code often more);
#                      default: pseudo-random bytes, which neither compress nor dedup. Large files are always
#                      pseudo-random
#   SEED=1             the generator's seed: the same settings give the same tree, byte for byte
#   CONCURRENT=1       independent volumes pushed and pulled at once (up to 16 is sensible on one host)
#   COPIES=            1: each volume pushes its own copy of the tree; default: all push the one tree (folder state is
#                      kept per volume, so they don't interfere), which saves CONCURRENT - 1 copies of disk
#   PULLS=CONCURRENT   how many volumes pull_cold and pull_same pull (each into its own folder)
#   WORK=<dir>         an existing directory the run makes its own new directory in (default TMPDIR); only that new
#                      directory is removed at the end, never WORK or anything else in it. It needs about
#                      (1 + PULLS) x the tree's size, plus CONCURRENT - 1 trees with COPIES=1, plus CKPT_MB for push_ckpt
#   STEPS="..."        which steps to run (default: all, in order): push0 push_same sync_same push_small push_ckpt
#                      pull_cold pull_same repair_index repair_full
#   KEEP=1             keep the run's directory afterwards
#
# Each step is one line of JSON in OUT.jsonl (default measure-<time>.jsonl): the step, the volume, wall seconds,
# the peak RSS (kB), the exit code, and the --progress final line's bytes and HEAD (and its request counts, once the
# CLI reports them: #1053). A first line describes the run:
# the binary's sha256, the host (cores, memory, kernel) and the settings. A table goes to stdout at the end.
# No credential, bucket name or local path is written to OUT.jsonl. Volumes are named measure-<time>-<n>; nothing is
# deleted from the bucket (the volumes stay, for a later look and for retention).
# Exit: 0 when every step ran and recorded its row with exit 0; 4 when every row is recorded but a step's command
# failed (its row says how); 1 when the run itself failed (a copy, a change, or a row that couldn't be recorded:
# its results are incomplete); 2 for a setting or an output file it can't use.
set -uo pipefail
SB=${SB:?set SB to the sb-cloud binary}
: "${SBCLOUD_CREDS:?set SBCLOUD_CREDS}" "${SBCLOUD_BUCKET:?set SBCLOUD_BUCKET}"
FILES=${FILES:-150000} MB=${MB:-2000} SEED=${SEED:-1} CONCURRENT=${CONCURRENT:-1} PULLS=${PULLS:-${CONCURRENT:-1}}
SHAPE=${SHAPE:-uniform} CKPTS=${CKPTS:-3} CKPT_MB=${CKPT_MB:-8192} SMALL_MB=${SMALL_MB:-4000}
COMPRESSIBLE=${COMPRESSIBLE:-} COPIES=${COPIES:-}
STEPS=${STEPS:-push0 push_same sync_same push_small push_ckpt pull_cold pull_same repair_index repair_full}
case $SHAPE in uniform|gpu-home) ;; *) echo "measure: SHAPE is uniform or gpu-home"; exit 2;; esac
STAMP=$(date +%Y%m%d-%H%M%S)-$$
OUT=${1:-measure-$STAMP.jsonl}
# (the output file must be writable before anything runs: a run whose rows can't be kept measures nothing)
: >> "$OUT" 2>/dev/null || { echo "measure: can't write the output file (does its directory exist?)"; exit 2; }
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-measure-pass}
# (the run's own new directory inside WORK: the trap removes only it, so WORK may be any existing directory)
RUN_DIR=$(mktemp -d "${WORK:-${TMPDIR:-/tmp}}/measure.XXXXXX") || { echo "measure: can't make the run's directory in WORK (or TMPDIR)"; exit 2; }
[ -n "${KEEP:-}" ] || trap 'chmod -R u+rwX "$RUN_DIR" 2>/dev/null; rm -rf -- "$RUN_DIR"' EXIT
WORK=$RUN_DIR
# (a HOME of its own per volume: folder state, folder locks, key caches and clock probes stay apart from the person's,
#  and from the other volumes', which may push the same tree at the same time: a folder's lock is per directory)
mkdir -p -m 700 "$WORK/homes"
home_of() { local h=$WORK/homes/$1; mkdir -p -m 700 "$h"; echo "$h"; }
TIME=$(command -v /usr/bin/time || true)

# ---------- the tree ----------
# (file sizes like a /home: most files small (configs, sources, notebooks), a few large (datasets, checkpoints);
#  directories 3-4 deep with 20-200 entries; contents pseudo-random, so neither compression nor dedup flatters it)
gen() { python3 -I - "$1" "$SHAPE" "$FILES" "$MB" "$SEED" "$CKPTS" "$CKPT_MB" "$SMALL_MB" "${COMPRESSIBLE:-0}" <<'PY'
import os, random, sys
root, shape = sys.argv[1], sys.argv[2]
n, mb, seed, ckpts, ckpt_mb, small_mb, compressible = (int(x or 0) for x in sys.argv[3:10])
rng = random.Random(seed)
M = 1024 * 1024
if shape == "gpu-home":
    # (a venv and code: FILES small files coming to SMALL_MB; plus CKPTS checkpoints of CKPT_MB each)
    small = [int(rng.lognormvariate(8.3, 1.6)) + 1 for _ in range(n)]
    f = small_mb * M / max(1, sum(small))
    small = [max(1, int(x * f)) for x in small]
    big = [ckpt_mb * M] * ckpts
    exts = [".py", ".py", ".py", ".pyc", ".pyc", ".so", ".txt", ".json", ".h", ""]
else:
    # (sizes: lognormal around 4 KiB for most files; 0.2% large files take what is left of MB)
    total = mb * M
    nbig = max(1, n // 500)
    small = [int(rng.lognormvariate(8.3, 1.6)) + 1 for _ in range(n - nbig)]
    if sum(small) > total // 2:
        f = (total // 2) / sum(small)
        small = [max(1, int(x * f)) for x in small]
    big = [max(0, total - sum(small)) // nbig] * nbig
    exts = [".py", ".txt", ".ipynb", ".json", ".dat", ".csv", ".md", ""]
# (directories: about 100 files each, nested up to 4 deep)
dirs = []
for k in range(max(1, len(small) // 100)):
    parent = rng.choice(dirs) if dirs and rng.random() < 0.7 else ""
    if parent.count("/") >= 3:
        parent = ""
    d = os.path.join(parent, "d%05d" % k)
    os.makedirs(os.path.join(root, d), exist_ok=True)
    dirs.append(d)
words = [bytes(rng.choice(b"abcdefghijklmnopqrstuvwxyz_") for _ in range(rng.randint(2, 10))) for _ in range(5000)]
def text(size):
    # (text-like bytes: words from a 5000-word vocabulary, indented lines; it compresses about 2x (zlib), real code often more)
    out, left = [], size
    while left > 0:
        line = b"    " * rng.randint(0, 3) + b" ".join(rng.choice(words) for _ in range(rng.randint(3, 12))) + b"\n"
        out.append(line)
        left -= len(line)
    return b"".join(out)[:size]
def write(p, size, compress):
    with open(p, "wb") as f:
        left = size
        while left > 0:
            # (pseudo-random bytes from the seeded generator: no two files share a chunk, nothing compresses)
            k = min(left, 1 << 22)
            f.write(text(k) if compress else rng.randbytes(k))
            left -= k
made = 0
for i, size in enumerate(small):
    ext = exts[i % len(exts)]
    write(os.path.join(root, dirs[i % len(dirs)], "f%06d%s" % (i, ext)), size, compressible and ext != ".so")
    made += size
os.makedirs(os.path.join(root, "big"), exist_ok=True)
for i, size in enumerate(big):
    write(os.path.join(root, "big", ("ckpt%02d.pt" if shape == "gpu-home" else "big%04d.dat") % i), size, False)
    made += size
print(len(small) + len(big), made, len(dirs))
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
  "concurrent": int(sys.argv[6]), "generated": sys.argv[7], "shape": sys.argv[8], "ckpts": int(sys.argv[9]),
  "ckpt_mb": int(sys.argv[10]), "small_mb": int(sys.argv[11]), "compressible": sys.argv[12] == "1",
  "copies": sys.argv[13] == "1", "pulls": int(sys.argv[14])}))' "$STAMP" "$(sha256sum "$SB" | cut -c1-64)" "$FILES" "$MB" \
  "$SEED" "$CONCURRENT" "$1" "$SHAPE" "$CKPTS" "$CKPT_MB" "$SMALL_MB" "${COMPRESSIBLE:-0}" "${COPIES:-0}" "$PULLS"; }

# step NAME VOLUME CMD...: runs CMD with --progress (and /usr/bin/time when there is one) and appends one JSON line
step() {
  local name=$1 vol=$2; shift 2
  local d=$WORK/log/$name-$vol; mkdir -p "$d"
  local t0 t1 rc
  t0=$(date +%s.%N)
  if [ -n "$TIME" ]; then
    HOME=$(home_of "$vol") SBCLOUD_NAME=$vol "$TIME" -f '%M' -o "$d/rss" "$SB" --progress --json "$@" > "$d/out.json" 2> "$d/err"; rc=$?
  else
    HOME=$(home_of "$vol") SBCLOUD_NAME=$vol "$SB" --progress --json "$@" > "$d/out.json" 2> "$d/err"; rc=$?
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
    for k in ("bytes", "files", "head", "requests", "bytes_new", "bytes_uploaded"):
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
  [ $? = 0 ] || { echo "measure: recording $name on $vol failed: its row is missing" >&2; echo "$name $vol" >> "$WORK/lost"; }
  [ $rc = 0 ] || echo "measure: $name on $vol exited $rc: $(tail -n 2 "$d/err" | grep -v '^{' | tail -n 1)" >&2
}

# each STEP on each volume at once (the pulls: on the first PULLS volumes)
each() {
  local name=$1 n=$CONCURRENT; shift
  case $name in pull_*) n=$(( PULLS < CONCURRENT ? PULLS : CONCURRENT ));; esac
  EXPECTED=$((EXPECTED + n))
  local k pids=()
  for k in $(seq "$n"); do
    ( "$@" "$k" ) & pids+=($!)
  done
  wait "${pids[@]}"
}
EXPECTED=0
vol() { echo "measure-$STAMP-$1"; }
has() { [[ " $STEPS " == *" $1 "* ]]; }

echo "measure: generating the tree (shape $SHAPE, seed $SEED) ..."
mkdir -p "$WORK/tree"
gen_out=$(gen "$WORK/tree") || { echo "measure: generating the tree failed"; exit 1; }
host_json "$gen_out" > "$OUT" || { echo "measure: writing the output file failed"; exit 1; }
# (by default every volume pushes the one tree: folder state and the local index are kept per volume, so they don't
#  interfere; COPIES=1 gives each its own copy)
# (a copy is checked against the tree, file count and bytes: a short copy would be measured as a different tree)
tree_stats() { python3 -I -c 'import os, sys
n = b = 0
for r, _, fs in os.walk(sys.argv[1]):
    for f in fs:
        n += 1; b += os.lstat(os.path.join(r, f)).st_size
print(n, b)' "$1"; }
for k in $(seq "$CONCURRENT"); do
  if [ "$k" = 1 ] || [ -z "$COPIES" ]; then
    ln -sfn tree "$WORK/src$k" || { echo "measure: linking the tree for volume $k failed"; exit 1; }
  else
    cp -a "$WORK/tree" "$WORK/src$k" || { echo "measure: copying the tree for volume $k failed; stopping"; exit 1; }
    [ "$(tree_stats "$WORK/src$k")" = "$(tree_stats "$WORK/tree")" ] || { echo "measure: the copy for volume $k differs from the tree; stopping"; exit 1; }
  fi
done
src() { readlink -f "$WORK/src$1"; }
# (the distinct trees: a change is made once to each, before every volume pushes it)
trees() { local k t; for k in $(seq "$CONCURRENT"); do t=$(src "$k") && [ -n "$t" ] || return 1; echo "$t"; done | sort -u; }

do_push0() { HOME=$(home_of "$(vol "$1")") SBCLOUD_NAME=$(vol "$1") "$SB" init > /dev/null 2>&1; step push0 "$(vol "$1")" push "$(src "$1")"; }
do_push_same() { step push_same "$(vol "$1")" push "$(src "$1")"; }
do_sync_same() { step sync_same "$(vol "$1")" --fast-sync sync "$(src "$1")"; }
mutate_small() {
  # (100 files changed in place, 10 added, 10 removed: a 15-minute timer's typical change)
  python3 -I - "$1" <<'PY'
import os, random, sys
root = sys.argv[1]; rng = random.Random(42)
files = sorted(os.path.join(r, f) for r, _, fs in os.walk(root) for f in fs)
# (two disjoint sets: a file removed is never one of the changed ones; with fewer than 110 files, a tenth is removed)
pick = rng.sample(files, min(110, len(files)))
n_rm = min(10, len(pick) // 11)
changed, removed = pick[:len(pick) - n_rm][:100], pick[len(pick) - n_rm:]
for p in changed:
    with open(p, "ab") as f: f.write(os.urandom(64))
for p in removed:
    os.remove(p)
for i in range(10):
    with open(os.path.join(root, "new%02d.txt" % i), "wb") as f: f.write(os.urandom(4096))
PY
}
add_ckpt() {
  # (one new checkpoint of CKPT_MB: a training save, then the timer's or the stop's push)
  python3 -I - "$1/big/ckpt-new.pt" "$CKPT_MB" <<'PY'
import os, sys
p, mb = sys.argv[1], int(sys.argv[2])
os.makedirs(os.path.dirname(p), exist_ok=True)
with open(p, "wb") as f:
    for _ in range(mb // 4):
        f.write(os.urandom(4 << 20))
    f.write(os.urandom((mb % 4) << 20))
PY
}
# (each tree read as a whole line, so a path with spaces stays one path; a failed change fails the run, never measured)
# (the list of trees is read first and must be complete: a failed listing must not leave the change undone and then
#  measure an unchanged tree as the changed one)
each_tree() { local list t n=0; list=$(trees) || return 1; while IFS= read -r t; do [ -n "$t" ] || continue; "$1" "$t" || return 1; n=$((n + 1)); done <<< "$list"; [ $n -gt 0 ]; }
before_push_small() { each_tree mutate_small; }
before_push_ckpt() { each_tree add_ckpt; }
do_push_small() { step push_small "$(vol "$1")" push "$(src "$1")"; }
do_push_ckpt() { step push_ckpt "$(vol "$1")" push "$(src "$1")"; }
do_pull_cold() { rm -rf -- "$WORK/pull$1"; step pull_cold "$(vol "$1")" pull --to "$WORK/pull$1"; }
do_pull_same() { step pull_same "$(vol "$1")" pull --to "$WORK/pull$1" --delete; }
do_repair_index() { step repair_index "$(vol "$1")" repair-head --verify=index; }
do_repair_full() { step repair_full "$(vol "$1")" repair-head; }

for s in $STEPS; do
  has "$s" || continue
  echo "measure: $s ..."
  if declare -F "before_$s" > /dev/null; then "before_$s" || { echo "measure: preparing $s failed; stopping"; exit 1; }; fi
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
print("%-13s %9s %9s %11s %10s %13s %s" % ("step", "median s", "max s", "MB counted", "peak MB", "requests A/B", "exit codes"))
for step in dict.fromkeys(r["step"] for r in rows):
    rs = [r for r in rows if r["step"] == step]
    secs = [r["seconds"] for r in rs]
    mb = statistics.median([r.get("bytes", 0) for r in rs]) / 2**20
    rss = max((r.get("peak_rss_kb", 0) for r in rs), default=0) / 1024
    req = [r["requests"] for r in rs if isinstance(r.get("requests"), dict)]
    reqs = "%d/%d" % (statistics.median([q.get("class_a", 0) for q in req]), statistics.median([q.get("class_b", 0) for q in req])) if req else "-"
    print("%-13s %9.1f %9.1f %11.1f %10.0f %13s %s" % (step, statistics.median(secs), max(secs), mb, rss, reqs,
          ",".join(str(r["exit_code"]) for r in rs)))
PY
# (every step's row must be there: one missing makes the results incomplete, whatever the table shows)
got=$(($(wc -l < "$OUT") - 1))
if [ -s "$WORK/lost" ] || [ "$got" != "$EXPECTED" ]; then
  echo "measure: $got rows recorded of $EXPECTED: the results are incomplete"
  exit 1
fi
echo "measure: $got rows in the output file"
python3 -I -c 'import json, sys; sys.exit(4 if any(json.loads(l).get("exit_code") for l in list(open(sys.argv[1]))[1:]) else 0)' "$OUT"
