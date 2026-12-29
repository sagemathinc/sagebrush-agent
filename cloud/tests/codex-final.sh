#!/bin/bash
# The Codex final-round items on sagebrush-agent#570, one function each, against DEV R2. Every item runs on its own
# fresh volume, so one item's failure can't hide or cause another's. Each is a reproduction of its item: it fails on
# the head Codex reviewed (67ad802's code) and passes once the item is fixed.
# Needs SBCLOUD_CREDS and SBCLOUD_BUCKET (DEV) like e2e.sh; SB is the binary, and SBH one
# built with --features test-index-hooks, for the rows that need a test switch (they fail without it).
#   ITEMS="1 7" tests/codex-final.sh     (a subset; default: all)
#   KEEP_GOING=1 ...                     (run every item and report each failure, for a run against an old head)
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-e2e-pass}
ROOT=$(mktemp -d); STAMP=$(date +%s)-$$ # (the process too: runs started in one second must not share names, nor remove each other's state)
trap 'chmod -R u+rwX "$ROOT" 2>/dev/null; rm -rf "$ROOT"; rm -f ~/.sb-cloud/cf-$STAMP-*.json ~/.sb-cloud/cf-$STAMP-*.lock' EXIT
# (the state directory must be private: with group or other write access, the local index is refused and rows about
#  trust prove nothing (#821))
mkdir -p ~/.sb-cloud
case "$(stat -c %a ~/.sb-cloud 2>/dev/null || stat -f %Lp ~/.sb-cloud)" in
  *[2367][0-7]|*[0-7][2367]) echo "~/.sb-cloud is group- or world-writable: make it private (chmod 700) first"; exit 2;;
esac
FAILED=""; ITEM=""
fail() { echo "FAIL ($ITEM): $*"; return 1; }
# (on a failure, the last lines of stdout are shown, but never cat's: those are a stored file's own raw bytes)
expect() { local want=$1; shift; "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -eq $want ] || { case " $* " in *" cat "*) tail -n 3 err.txt;; *) tail -n 3 out.txt err.txt;; esac; fail "$* exited $rc, wanted $want"; }; }
expect_fail() { "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -ne 0 ] || { tail -n 3 out.txt err.txt; fail "$* succeeded, wanted a refusal"; }; }
# (portable: no GNU touch -d or find -printf, so the script also runs on macOS)
# (both fail closed: a python3 failure, or an mtime that didn't take, is an error the caller turns into a FAIL)
backdate() { python3 -c 'import os,sys,time
p=sys.argv[1]; t=time.time()-7200; os.utime(p,(t,t))
sys.exit(0 if os.stat(p).st_mtime < time.time()-3600 else 1)' "$1"; }
listing() { python3 -c 'import hashlib,os,sys
rows=[]
for r,ds,fs in os.walk(sys.argv[1]):
    for n in ds+fs:
        p=os.path.join(r,n); st=os.lstat(p)
        h=hashlib.sha256(open(p,"rb").read()).hexdigest() if os.path.isfile(p) and not os.path.islink(p) else "-"
        rows.append("%s %d %d %s"%(os.path.relpath(p,sys.argv[1]),st.st_size,st.st_mtime_ns,h))
st=os.lstat(sys.argv[1]); rows.append(". %d %d -"%(st.st_size,st.st_mtime_ns))
print("\n".join(sorted(rows)))' "$1"; }
gen() { $B --json status | python3 -c 'import json,sys;h=json.load(sys.stdin)["head"];print(h["generation"] if h else 0)'; }
# (a fresh volume and work directory; folder A holds x, d/k and z, pushed)
setup() {
  export SBCLOUD_NAME=cf-$STAMP-$ITEM
  mkdir -p "$ROOT/$ITEM" && cd "$ROOT/$ITEM" || return 1
  mkdir -p A/d && echo AAAA > A/x && echo keep > A/d/k && echo z > A/z
  expect 0 $B init && expect 0 $B push A
}

item1() { # pull trusted matching size and mtime: a destination file with other bytes, same size and mtime, is restored
  mkdir P1 && echo BBBB > P1/x && touch -r A/x P1/x
  expect 0 $B pull --to P1 --delete || return 1
  [ "$(cat P1/x)" = AAAA ] || fail "pull left other bytes with the same size and mtime"
}

item2() { # an unreadable tracked file was dropped and HEAD advanced: push and sync fail, HEAD unchanged
  [ "$(id -u)" != 0 ] || { echo "(2) skipped as root"; return 77; }
  echo u > A/u; expect 0 $B push A || return 1; local g; g=$(gen)
  chmod 000 A/u
  local ok=0
  expect_fail $B push A --hash && [ "$(gen)" = "$g" ] || { fail "a push with an unreadable file moved HEAD"; ok=1; }
  [ $ok = 0 ] && { expect_fail $B sync A --hash && [ "$(gen)" = "$g" ] || { fail "a sync with an unreadable file moved HEAD"; ok=1; }; }
  chmod 644 A/u
  return $ok
}

item6() { # `rm .` removed the volume root: the root, and any path that resolves to it, is refused, HEAD unchanged
  local g; g=$(gen)
  for p in . ./ / d/.. ./d/..; do expect_fail $B rm "$p" || return 1; done
  [ "$(gen)" = "$g" ] || { fail "a refused rm moved HEAD"; return 1; }
  expect 0 $B ls || return 1; grep -q "x" out.txt || fail "the root listing lost x"
}

item7() { # `pull .` panicked on an internal unwrap: it restores the root, like a plain pull
  mkdir P && cd P || return 1
  expect 0 $B pull .; local rc=$?; cd ..
  [ $rc = 0 ] || return 1
  cmp A/x P/x || fail "pull . did not restore the root"
}

item8() { # a dry run deleted a pre-existing file named like the case-folding probe: a dry run changes nothing
  mkdir Q && expect 0 $B pull --to Q || return 1
  for f in .sbcloud-Case-Probe-1 .sbcloud-case-probe-1 ".sbcloud-Case-Probe-$$" ".sbcloud-case-probe-$$"; do echo mine > "Q/$f"; done
  local before after; before=$(listing Q) || { fail "listing Q failed"; return 1; }
  expect 0 $B pull --to Q --plan || return 1
  after=$(listing Q) || { fail "listing Q failed"; return 1; }
  [ "$before" = "$after" ] || { diff <(echo "$before") <(echo "$after"); fail "pull --plan changed the destination"; }
}

item10() { # keep-both published a copy name longer than filesystems allow: it fails before anything changes
  local L g; L=$(printf 'L%.0s' $(seq 250))
  echo base > "A/$L"; expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  echo theirs > "A/$L"; expect 0 $B push A || return 1; g=$(gen)
  echo ours > "C/$L"
  expect_fail $B push C --keep-both || return 1
  [ "$(gen)" = "$g" ] || { fail "keep-both moved HEAD with an unrestorable name"; return 1; }
  [ "$(cat "C/$L")" = ours ] || fail "keep-both changed the local file"
}

item11() { # Trash failures came after the removal: with the Trash unwritable or unreadable, rm fails and HEAD stays
  needhooks || return 1; local g; g=$(gen)
  SBCLOUD_TEST_TRASH=fail expect_fail $SBH rm z || return 1
  grep -q "Trash list kept changing" err.txt || { tail -n 3 err.txt; fail "rm failed for another reason than the Trash's write"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "rm moved HEAD while the Trash could not be written"; return 1; }
  SBCLOUD_TEST_TRASH=corrupt expect_fail $SBH rm z || return 1
  grep -q "TRASH: malformed" err.txt || { tail -n 3 err.txt; fail "rm failed for another reason than the Trash's read"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "rm moved HEAD while the Trash could not be read"; return 1; }
  expect 0 $B rm z || return 1
  expect 0 $B restore || return 1; grep -q "/z" out.txt || fail "z is not in the Trash after rm"
}

item3() { # an edit right after a pull (same size and mtime) was overwritten when HEAD moved: it is kept, or a conflict
  # (x written two hours ago, so the racy rule doesn't re-read it; the edit comes within milliseconds of the pull
  #  returning, inside the old 0.5 s trust window: builtins and touch, no interpreter)
  backdate A/x || { fail "backdate A/x failed"; return 1; }; expect 0 $B push A || return 1
  $B pull --to C --delete >out.txt 2>err.txt && touch -r C/x ref && printf 'EDIT\n' > C/x && touch -r ref C/x || { fail "pull or edit failed"; return 1; }
  echo y > A/y; expect 0 $B push A || return 1
  $B sync C >sync.out 2>sync.err; local rc=$?
  [ "$(cat C/x)" = EDIT ] || { tail -n 3 sync.out sync.err; fail "the local edit was overwritten"; return 1; }
  [ $rc = 4 ] && return 0                          # (stopped on a reported conflict: fine)
  [ $rc = 0 ] || { tail -n 3 sync.out sync.err; fail "sync exited $rc"; return 1; }
  expect 0 $B cat x || return 1
  [ "$(cat out.txt)" = EDIT ] || fail "sync succeeded but HEAD lacks the local edit"
}

item4() { # edits made while a merge restored the folder were erased: they are kept (and synced by the next sync)
  needhooks || return 1
  expect 0 $B pull --to C --delete || return 1
  echo theirs > A/y; expect 0 $B push A || return 1
  echo ours > C/w
  needhooks || return 1                          # (the pause is a test hook: hooks build only)
  local hook="$PWD/pause"
  SBCLOUD_TEST_PAUSE_BEFORE_RESTORE="$hook" $SBH sync C >sync.out 2>sync.err & local pid=$!
  for _ in $(seq 600); do [ -e "$hook.ready" ] && break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; fail "the merge never reached its restore"; return 1; }
  echo late > C/w; echo new > C/late-new
  touch "$hook.go"; wait $pid
  [ "$(cat C/w)" = late ] || { tail -n 3 sync.out sync.err; fail "an edit made during the merge's restore was overwritten"; return 1; }
  [ -e C/late-new ] || { fail "a file added during the merge's restore was deleted"; return 1; }
  expect 0 $B sync C || return 1
  expect 0 $B cat w || return 1; [ "$(cat out.txt)" = late ] || { fail "the next sync did not push the late edit"; return 1; }
  expect 0 $B cat late-new || return 1
  expect 0 $B cat y || return 1; [ "$(cat out.txt)" = theirs ] || fail "theirs was lost"
}

item5() { # a deletion after pulling a tree-edit snapshot was missed: it reaches HEAD
  expect 0 $B rm z || return 1                     # (HEAD is now a tree edit: a snapshot without a backup summary)
  expect 0 $B pull --to C --delete || return 1
  rm C/x
  expect 0 $B sync C --hash || return 1
  expect 0 $B ls || return 1
  ! grep -qx "x\|/x\|volume/x" out.txt && ! grep -q "/x$" out.txt || fail "x is still in HEAD after its deletion was synced"
}

item9() { # a case collision was refused only after HEAD moved: it is refused before
  needhooks || return 1
  expect 0 $B pull --to C --delete || return 1
  echo upper > A/CASE; expect 0 $B push A || return 1; local g; g=$(gen)
  echo lower > C/case
  SBCLOUD_TEST_CASEFOLD=1 expect_fail $SBH sync C || return 1
  grep -q "differ only in case" err.txt || { fail "no case-collision refusal"; return 1; }
  [ "$(gen)" = "$g" ] || fail "HEAD moved before the case collision was refused"
}

item12() { # a permission-only change in a pulled folder was discarded: it reaches HEAD and the next pull
  [ "$(uname)" != Linux ] && [ "$(uname)" != Darwin ] && { echo "(12) skipped: no Unix modes"; return 77; }
  expect 0 $B pull --to C --delete || return 1
  chmod 755 C/x
  expect 0 $B sync C --hash || return 1
  expect 0 $B pull --to F || return 1
  [ "$(stat -c %a F/x 2>/dev/null || stat -f %Lp F/x)" = 755 ] || fail "the mode change did not reach HEAD"
}

item1b() { # (1, pinned for sync's clean pull) theirs rewrote x to other bytes with the same size and mtime: sync brings them
  backdate A/x || { fail "backdate A/x failed"; return 1; }; expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  touch -r A/x ref && printf 'TTTT\n' > A/x && touch -r ref A/x
  expect 0 $B push A || return 1
  expect 0 $B sync C || return 1
  [ "$(cat C/x)" = TTTT ] || fail "sync's pull kept the old bytes (same size and mtime)"
}

item1c() { # (1, pinned for a merge's restore) the same, while the folder also has a change of its own: the merge brings them
  backdate A/x || { fail "backdate A/x failed"; return 1; }; expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  touch -r A/x ref && printf 'TTTT\n' > A/x && touch -r ref A/x
  expect 0 $B push A || return 1
  echo mine > C/w
  expect 0 $B sync C || return 1
  [ "$(cat C/x)" = TTTT ] || { fail "the merge's restore kept the old bytes (same size and mtime)"; return 1; }
  [ "$(cat C/w)" = mine ] || fail "the merge lost the folder's own change"
}

counts() { python3 -c 'import json,sys;f=json.load(open(sys.argv[1])).get("restore_files");print("%(restore)d %(unchanged)d %(verified)d %(modify)d"%f if f else "none")' "$1"; }

item1d() { # (pull cost) a sync that brings one changed file reads no unchanged file: not the 20 MB one beside it
  head -c 20000000 /dev/urandom > A/big; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  echo TTTT > A/x; expect 0 $B push A || return 1
  $B $FAST --json sync C > sync.json 2>sync.err || { tail -n 3 sync.err; fail "sync failed"; return 1; }
  local c; c=$(counts sync.json); read -r restore unchanged verified modify <<< "$c"
  [ "$c" != none ] || { fail "sync's pull reported no restore counts"; return 1; }
  [ "$verified" = 0 ] || { fail "sync's pull read $verified unchanged file(s) (counts: $c)"; return 1; }
  [ $((restore + modify)) -ge 1 ] || { fail "sync's pull rewrote nothing (counts: $c)"; return 1; }
  [ "$(cat C/x)" = TTTT ] || fail "x wasn't brought in"
}

item1e() { # (pull cost) pulling HEAD again into an unchanged 10,000-file folder reads and rewrites nothing
  python3 -c 'import os
os.makedirs("A/many",exist_ok=True)
for i in range(10000): open("A/many/f%05d"%i,"w").write("file %d\n"%i)'
  expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  $B $FAST --json pull --to C --delete > pull.json 2>pull.err || { tail -n 3 pull.err; fail "the second pull failed"; return 1; }
  local c; c=$(counts pull.json); read -r restore unchanged verified modify <<< "$c"
  [ "$c" != none ] || { fail "the pull reported no restore counts"; return 1; }
  [ "$verified" = 0 ] && [ "$modify" = 0 ] && [ "$restore" = 0 ] || { fail "an unchanged folder's pull read or wrote files (counts: $c)"; return 1; }
  [ "$unchanged" -ge 10000 ] || fail "only $unchanged files trusted (counts: $c)"
}

# ---- #637's Codex round 1: the routine pull's fast path (--fast-pull: off by default, see the README)
# (rows written while fast pulls were opt-in: SBCLOUD_FAST_PULL=0 keeps every unflagged pull plain, as they assume, and
#  $FAST turns on both the fast pull and the no-op sync shortcut, as --fast-pull alone did then. Row fd1 checks the
#  defaults themselves)
export SBCLOUD_FAST_PULL=0
FAST="--fast-pull --fast-sync"
mt() { python3 -c 'import os,sys;print(os.stat(sys.argv[1]).st_mtime_ns)' "$1"; }

itemc0() { # by default a pull into a synced folder still reads every existing file (as before the fast path)
  expect 0 $B pull --to C --delete || return 1
  $B --json pull --to C --delete > pull.json 2>pull.err || { tail -n 3 pull.err; fail "the second pull failed"; return 1; }
  local c; c=$(counts pull.json); read -r restore unchanged verified modify <<< "$c"
  [ "$unchanged" = 0 ] && [ "$verified" -ge 3 ] || fail "a default pull trusted files without reading them (counts: $c)"
}

itemc1() { # a pull never touches a file outside the destination (through a directory replaced by a symlink)
  expect 0 $B $FAST pull --to C --delete || return 1
  echo KEEP > A/d/k; touch -d @1000000000 A/d/k; expect 0 $B push A || return 1
  mkdir S && echo keep > S/k && touch -d @1000000000 S/k
  rm -rf C/d && ln -s ../S C/d
  local before; before=$(mt S/k)
  $B $FAST pull --to C --delete >out.txt 2>err.txt
  [ "$(mt S/k)" = "$before" ] || fail "the pull changed the mtime of a file outside the destination"
}

itemc2() { # an epoch mtime doesn't hide changed bytes
  touch -d @0 A/x; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  echo BBBB > A/x; touch -d @0 A/x; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(cat C/x)" = BBBB ] || fail "the pull trusted the old bytes at mtime 0"
}

itemc3() { # a non-UTF-8 name doesn't hide changed bytes (the name ends in byte 0xff; made in Python, not the shell)
  nu() { python3 -c 'import os,sys
p = os.fsencode(sys.argv[1]) + b"/n\xff"
if sys.argv[2] == "read": sys.stdout.write(open(p).read())
else:
    st = os.stat(p) if os.path.exists(p) else None
    open(p, "w").write(sys.argv[2] + "\n")
    if st: os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))' "$@"; }
  nu A AAAA; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(nu C read)" = AAAA ] || { fail "the first pull didn't bring the non-UTF-8 name"; return 1; }
  nu A BBBB; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(nu C read)" = BBBB ] || fail "the pull trusted the old bytes under a non-UTF-8 name"
}

itemc4() { # a directory swapped in with older ctimes doesn't hide other bytes
  mkdir Q && echo KEEP > Q/k && touch -r A/d/k Q/k
  expect 0 $B $FAST pull --to C --delete || return 1
  rm -rf C/d && mv Q C/d
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(cat C/d/k)" = keep ] || fail "the pull trusted a swapped-in directory's file"
}

itemc5() { # an mtime-only change in HEAD doesn't hide a local edit
  expect 0 $B $FAST pull --to C --delete || return 1
  touch -d @1000000000 A/x; expect 0 $B push A || return 1
  echo BBBB > C/x; touch -r A/x C/x
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(cat C/x)" = AAAA ] || fail "the pull trusted a local edit at HEAD's new mtime"
}

itemc6() { # an edit during the previous pull survives no later pull
  expect 0 $B $FAST pull --to C --delete || return 1
  local m; m=$(mt C/x); echo BBBB > C/x; python3 -c 'import os,sys;os.utime(sys.argv[1],ns=(int(sys.argv[2]),int(sys.argv[2])))' C/x "$m"
  # (as if the edit came just before that pull returned: its recorded end moves after the edit)
  python3 - "$SBCLOUD_NAME" "$(cd C && pwd -P)" <<'PY'
import json,os,sys,glob,datetime
for f in glob.glob(os.path.expanduser("~/.sb-cloud/**/%s.json" % sys.argv[1]), recursive=True):
    st = json.load(open(f))
    if sys.argv[2] in st:
        st[sys.argv[2]]["restored_before"] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        json.dump(st, open(f, "w"))
PY
  sleep 3
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(cat C/x)" = AAAA ] || fail "the pull trusted an edit made during the previous pull"
}

itemc7() { # --plan counts what the pull will rewrite
  expect 0 $B $FAST pull --to C --delete || return 1
  echo BBBB > A/new && touch -r A/x A/new && mv A/new A/x; expect 0 $B push A || return 1
  $B $FAST --json pull --to C --delete --plan > plan.json 2>plan.err || { tail -n 3 plan.err; fail "the plan failed"; return 1; }
  local b; b=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["restore_bytes"])' plan.json)
  [ "$b" -ge 5 ] || fail "the plan reports $b bytes to restore for a changed 5-byte file"
}

itemc8() { # adding files doesn't re-read the tree per added file: 64 adds open the tree packs fewer than 32 times
  command -v strace >/dev/null || { fail "needs strace (Linux) to count tree-pack reads"; return 1; }
  expect 0 $B $FAST pull --to C --delete || return 1
  python3 -c 'import os
for i in range(64): open("A/d/n%02d" % i, "w").write("n%d\n" % i)'
  expect 0 $B push A || return 1
  strace -f -e trace=openat -o st.txt $B $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  local n; n=$(grep -c '/data/' st.txt)
  [ "$n" -lt 32 ] || fail "the pull opened the tree packs $n times for 64 added files"
}

# ---- the local index (--fast-pull): safe to lose or damage, and never vouching for a file it didn't prove
ixfile() { ls ~/.sb-cloud/index/"$SBCLOUD_NAME"-*.db 2>/dev/null | head -1; }
# (a fast pull with --json: prints its counts; pull.json keeps the rest, verify_all included)
fastpull() { $B $FAST --json pull --to C --delete > pull.json 2>pull.err || { tail -n 3 pull.err; fail "the pull failed"; return 1; }
  counts pull.json; }
# (the index is lost or damaged in the way given, then: the pull reads every file, says why, and the next one is fast)
recovers() {
  expect 0 $B $FAST pull --to C --delete || return 1
  local f; f=$(ixfile); [ -n "$f" ] || { fail "a fast pull left no index"; return 1; }
  "$@" "$f"
  local c; c=$(fastpull) || return 1; read -r restore unchanged verified modify <<< "$c"
  [ "$unchanged" = 0 ] && [ "$verified" -ge 3 ] || { fail "a pull trusted files with a lost or damaged index (counts: $c)"; return 1; }
  python3 -c 'import json,sys;sys.exit(0 if "index" in json.load(open(sys.argv[1])).get("verify_all","") else 1)' pull.json || { fail "the pull didn't say the index was unusable"; return 1; }
  diff -r A C >/dev/null || { fail "the folder differs from HEAD"; return 1; }
  c=$(fastpull) || return 1; read -r restore unchanged verified modify <<< "$c"
  [ "$verified" = 0 ] && [ "$unchanged" -ge 3 ] || fail "the pull after a rebuild still read files (counts: $c)"
}
itemi1() { # a deleted index
  recovers rm -f
}
itemi2() { # an index overwritten with random bytes
  corrupt() { head -c 65536 /dev/urandom > "$1"; rm -f "$1-wal" "$1-shm"; }
  recovers corrupt
}
itemi3() { # a truncated index (with enough records that the cut is inside the table)
  python3 -c 'import os
for i in range(3000): open("A/r%04d" % i, "w").write("r%d\n" % i)'
  expect 0 $B push A || return 1
  truncate_half() { rm -f "$1-wal" "$1-shm"; python3 -c 'import os,sys;os.truncate(sys.argv[1], os.path.getsize(sys.argv[1])//2)' "$1"; }
  recovers truncate_half
}
itemi4() { # a no-op fast pull leaves trusted files untouched: their ctime doesn't move
  expect 0 $B $FAST pull --to C --delete || return 1
  local before; before=$(python3 -c 'import os,sys;print(os.stat(sys.argv[1]).st_ctime_ns)' C/x)
  sleep 1
  local c; c=$(fastpull) || return 1
  [ "$(python3 -c 'import os,sys;print(os.stat(sys.argv[1]).st_ctime_ns)' C/x)" = "$before" ] || fail "a no-op pull changed a trusted file's ctime (counts: $c)"
}
itemi5() { # a pull killed mid-restore: the next pull brings every byte, and vouches only for what it proved
  python3 -c 'import os
os.makedirs("A/big", exist_ok=True)
for i in range(60): open("A/big/f%02d" % i, "wb").write(os.urandom(2 << 20))'
  expect 0 $B push A || return 1
  $B $FAST pull --to C --delete >/dev/null 2>&1 & local pid=$!
  # (killed once the restore has started writing: some files exist, not all)
  local n=0; for _ in $(seq 600); do n=$(ls C/big 2>/dev/null | wc -l); [ "$n" -ge 1 ] && break; sleep 0.05; done
  kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
  [ "$n" -ge 1 ] || { fail "the pull wrote nothing before it was killed (too fast to test)"; return 1; }
  # (some files are written but not proved; damage them, keeping size and mtime: a record must not vouch for them)
  for f in C/big/f0*; do [ -f "$f" ] && python3 -c 'import os,sys
p=sys.argv[1]; st=os.stat(p)
with open(p,"r+b") as h: h.write(b"\0"*16)
os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))' "$f"; done
  expect 0 $B $FAST pull --to C --delete || return 1
  diff -r A C >/dev/null || fail "after a killed pull, the next pull left bytes that differ from HEAD"
}

itemi6() { # records left ahead of the folder's base (a pull killed after committing them) vouch for no other version
  echo v1v1 > A/x; touch -d @1000000000 A/x; expect 0 $B push A || return 1
  local s1; s1=$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"]["snapshot"])')
  expect 0 $B $FAST pull --to C --delete || return 1
  echo v2v2 > A/x; touch -d @1000000000 A/x; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1   # (C/x is v2, recorded)
  # (as if that pull had been killed before recording its base: the folder's base goes back to the v1 snapshot)
  python3 - "$SBCLOUD_NAME" "$(cd C && pwd -P)" "$s1" <<'PY'
import json,os,sys,glob
for f in glob.glob(os.path.expanduser("~/.sb-cloud/**/%s.json" % sys.argv[1]), recursive=True):
    st = json.load(open(f))
    if sys.argv[2] in st:
        st[sys.argv[2]]["base"] = sys.argv[3]
        json.dump(st, open(f, "w"))
PY
  # (HEAD goes back to v1's bytes at v2's size and mtime: unchanged since that base, so only the record could vouch)
  echo v1v1 > A/x; touch -d @1000000000 A/x; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(cat C/x)" = v1v1 ] || fail "a record of another version vouched for the file"
}

itemi7() { # a state directory that can't hold an index (here a symlinked ~/.sb-cloud): the pull falls back, aloud
  mkdir -p H/real && mkdir H/home && ln -s ../real H/home/.sb-cloud
  local i
  for i in 1 2; do
    HOME=$PWD/H/home $B $FAST --json pull --to C --delete > pull.json 2>pull.err || { tail -n 3 pull.err; fail "pull $i failed instead of falling back"; return 1; }
    python3 -c 'import json,sys;sys.exit(0 if json.load(open(sys.argv[1])).get("index_unusable") else 1)' pull.json || { fail "pull $i didn't say it keeps no index"; return 1; }
    diff -r A C >/dev/null || { fail "pull $i left the folder unlike HEAD"; return 1; }
  done
}

itemm1() { # ls -r of 50,000 paths holds none of them: its peak memory is within 30 MB of a one-folder ls, --json too
  python3 -c 'import os
for d in range(50):
    os.makedirs("A/m%02d" % d, exist_ok=True)
    for i in range(1000): open("A/m%02d/f%04d" % (d, i), "w").write("")'
  expect 0 $B push A || return 1
  peak() { /usr/bin/time -f %M -o rss.txt "$@" > ls.out 2>ls.err || { tail -n 3 ls.err; return 1; }; echo $(( $(tail -n 1 rss.txt) / 1024 )); }
  local one all allj n
  one=$(peak $B ls) || { fail "ls failed"; return 1; }
  all=$(peak $B ls -r) || { fail "ls -r failed"; return 1; }
  [ "$(wc -l < ls.out)" -ge 50050 ] || { fail "ls -r listed $(wc -l < ls.out) paths"; return 1; }
  allj=$(peak $B --json ls -r) || { fail "ls -r --json failed"; return 1; }
  n=$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1]))["items"]))' ls.out) || { fail "ls -r --json isn't valid JSON"; return 1; }
  [ "$n" -ge 50050 ] || { fail "ls -r --json listed $n paths"; return 1; }
  [ $((all - one)) -le 30 ] && [ $((allj - one)) -le 30 ] || fail "ls -r grew with the listing: $one MB for one folder, $all MB (and $allj MB with --json) for 50,000 paths"
}

# ---- the no-op sync shortcut: a stat walk proves "unchanged" or the backup runs, and a change is never missed
proven() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("proven_unchanged"))' "$1"; }
# (sync C with --json into sync.json; prints proven_unchanged)
syncj() { $B $FAST --json sync C > sync.json 2>sync.err || { tail -n 3 sync.err; fail "sync failed"; return 1; }; proven sync.json; }
headcat() { $B cat "$1" 2>/dev/null; }
itemn1() { # a folder a fast pull recorded, untouched: proven unchanged, no backup
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(syncj)" = True ] || fail "an untouched pulled folder wasn't proven unchanged"
}
itemn2() { # a same-size, same-mtime edit: not proven, and the sync pushes the new bytes
  expect 0 $B $FAST pull --to C --delete || return 1
  python3 -c 'import os,sys
p=sys.argv[1]; st=os.stat(p); open(p,"w").write("BBBB\n"); os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))' C/x
  [ "$(syncj)" = False ] || { fail "a same-size, same-mtime edit was proven unchanged"; return 1; }
  [ "$(headcat x)" = BBBB ] || fail "the edit wasn't pushed (HEAD has $(headcat x))"
}
itemn3() { # a new file in an otherwise unchanged directory: not proven, and pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  echo new > C/d/n
  [ "$(syncj)" = False ] || { fail "a new file was proven unchanged"; return 1; }
  [ "$(headcat d/n)" = new ] || fail "the new file wasn't pushed"
}
itemn4() { # a deleted file: not proven, and the deletion is pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  rm C/z
  [ "$(syncj)" = False ] || { fail "a deletion was proven unchanged"; return 1; }
  $B ls | grep -qx z && fail "the deletion wasn't pushed"; return 0
}
itemn5() { # a permission change alone: not proven, and pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  chmod 755 C/x
  [ "$(syncj)" = False ] || { fail "a mode change was proven unchanged"; return 1; }
  rm -rf D && expect 0 $B pull --to D || return 1
  [ -x D/x ] || fail "the mode change wasn't pushed"
}
itemn6() { # the folder that pushed, untouched: proven unchanged by its own inodes and ctimes
  # (its files must be older than the push's start by the racy window, or the own rule rightly refuses them)
  sleep 3; echo w > A/w; sleep 3; expect 0 $B push A || return 1
  $B $FAST --json sync A > sync.json 2>sync.err || { tail -n 3 sync.err; fail "sync failed"; return 1; }
  [ "$(proven sync.json)" = True ] || fail "the pushing folder wasn't proven unchanged"
}
itemn7() { # a symlink retargeted: not proven, and pushed
  ln -s x A/l && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  rm C/l && ln -s z C/l
  [ "$(syncj)" = False ] || { fail "a retargeted symlink was proven unchanged"; return 1; }
  rm -rf D && expect 0 $B pull --to D || return 1
  [ "$(readlink D/l)" = z ] || fail "the new target wasn't pushed"
}

itemn8() { # a rename inside one directory (the entry count unchanged, same size and mtime): not proven, and pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  mv C/d/k C/d/k2
  [ "$(syncj)" = False ] || { fail "a rename was proven unchanged"; return 1; }
  [ "$(headcat d/k2)" = keep ] && ! $B ls d | grep -qx k || fail "the rename wasn't pushed"
}
itemn9() { # a file replaced by cp -p (other bytes, same size and mtime, a new inode): not proven, and pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  echo BBBB > ../n9-other && touch -r C/x ../n9-other && cp -p ../n9-other C/x.tmp && mv C/x.tmp C/x
  [ "$(syncj)" = False ] || { fail "a file replaced by cp -p was proven unchanged"; return 1; }
  [ "$(headcat x)" = BBBB ] || fail "the replacement wasn't pushed (HEAD has $(headcat x))"
}

itemn6b() { # the folder that pushed, right after the push: its files are within the racy window, not proven
  # (w's mtime is a minute ahead, so it is inside the window however late the push records its start on a loaded
  #  machine; a write just before the push could fall outside it, and then proving it unchanged is right, #1033)
  echo w > A/w && python3 -c 'import os,sys,time; t=time.time()+60; os.utime(sys.argv[1],(t,t))' A/w || { fail "setting the mtime failed"; return 1; }
  expect 0 $B push A || return 1
  $B $FAST --json sync A > sync.json 2>sync.err || { tail -n 3 sync.err; fail "sync failed"; return 1; }
  [ "$(proven sync.json)" = False ] || fail "files changed within 2 s of the push's start were proven unchanged"
}
# (A gains a symlink l to x, pushed; C is a fast pull of it, proven unchanged while untouched)
linked() { ln -s x A/l && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(syncj)" = True ] || { fail "an untouched pulled folder with a symlink wasn't proven unchanged"; return 1; }; }
itemfd1() { # fast pulls are on by default (unix): with no flag and no SBCLOUD_FAST_PULL, an unchanged pull into a synced
  # folder trusts its files without reading them; --no-fast-pull and SBCLOUD_FAST_PULL=0 read every one; --fast-pull
  # with --no-fast-pull is refused; and the default doesn't turn on the no-op sync shortcut (that stays --fast-sync)
  touch -d "2 hours ago" A/x A/z A/d/k && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  sleep 3
  fdcounts() { python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["restore_files"]; print(f["unchanged"], f["verified"])' "$1"; }
  env -u SBCLOUD_FAST_PULL $B --json pull --to C --delete >def.json 2>err.txt || { tail -n 3 err.txt; fail "the default pull failed"; return 1; }
  [ "$(fdcounts def.json)" = "3 0" ] || { fail "the default pull didn't trust the 3 unchanged files (unchanged, verified: $(fdcounts def.json))"; return 1; }
  env -u SBCLOUD_FAST_PULL $B --no-fast-pull --json pull --to C --delete >nf.json 2>err.txt || { tail -n 3 err.txt; fail "the --no-fast-pull pull failed"; return 1; }
  [ "$(fdcounts nf.json)" = "0 3" ] || { fail "--no-fast-pull didn't read every file (unchanged, verified: $(fdcounts nf.json))"; return 1; }
  SBCLOUD_FAST_PULL=0 $B --json pull --to C --delete >env0.json 2>err.txt || { tail -n 3 err.txt; fail "the SBCLOUD_FAST_PULL=0 pull failed"; return 1; }
  [ "$(fdcounts env0.json)" = "0 3" ] || { fail "SBCLOUD_FAST_PULL=0 didn't read every file (unchanged, verified: $(fdcounts env0.json))"; return 1; }
  expect 2 $B --fast-pull --no-fast-pull pull --to C || return 1
  grep -q "contradict" err.txt || { tail -n 3 err.txt; fail "the contradiction wasn't named"; return 1; }
  env -u SBCLOUD_FAST_PULL $B --json sync C >sync.json 2>err.txt || { tail -n 3 err.txt; fail "the default sync failed"; return 1; }
  [ "$(python3 -c 'import json; print(json.load(open("sync.json")).get("proven_unchanged"))')" = False ] || fail "the default sync used the no-op shortcut"
}
itemn20() { # the shortcut is off by default: a sync without --fast-sync runs the backup, even on an untouched folder
  expect 0 $B $FAST pull --to C --delete || return 1
  $B --json sync C > sync.json 2>sync.err || { tail -n 3 sync.err; fail "sync failed"; return 1; }
  [ "$(proven sync.json)" != True ] || { fail "a sync without --fast-sync used the no-op shortcut"; return 1; }
  [ "$(syncj)" = True ] || fail "with --fast-sync, the untouched folder wasn't proven unchanged"
}
itemn21() { # a new file at the folder's root (the last directory the walk closes): not proven, and pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  : > C/n
  [ "$(syncj)" = False ] || { fail "a new file at the root was proven unchanged"; return 1; }
  expect 0 $B cat n || fail "the new root file wasn't pushed"
}
itemn17() { # a symlink retargeted from x to x/ (equal as paths, different bytes): not proven, and pushed
  linked || return 1
  # (the link's own mtime kept, as rsync -a and cp -a do: only the target's bytes differ)
  python3 -c 'import os;st=os.lstat("C/l");os.unlink("C/l");os.symlink("x/","C/l");os.utime("C/l",ns=(st.st_atime_ns,st.st_mtime_ns),follow_symlinks=False);assert os.lstat("C/l").st_mtime_ns==st.st_mtime_ns' \
    || { fail "retargeting the link with its mtime kept failed"; return 1; }
  [ "$(syncj)" = False ] || { fail "a symlink retargeted to x/ was proven unchanged"; return 1; }
  rm -rf D && expect 0 $B pull --to D || return 1
  [ "$(readlink D/l)" = x/ ] || fail "the new target wasn't pushed (HEAD has $(readlink D/l))"
}
itemn18() { # only a symlink's own mtime changed: not proven, and pushed
  linked || return 1
  local g; g=$(gen0); touch -h -d @1000000000 C/l
  [ "$(syncj)" = False ] || { fail "a symlink's mtime change was proven unchanged"; return 1; }
  [ "$(gen0)" != "$g" ] || fail "the symlink's mtime change wasn't pushed"
}
itemn19() { # a record made after an mtime-only change (during the pull's proof) doesn't hide it: not proven, pushed
  needhooks || return 1
  touch -d @1500000000 A/x && expect 0 $B push A || return 1
  SBCLOUD_TEST_HOOK=before-wait:x SBCLOUD_TEST_HOOK_MTIME=1000000000 $SBH $FAST pull --to C --delete >out.txt 2>err.txt \
    || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  [ "$(stat -c %Y C/x)" = 1000000000 ] || { fail "the hook didn't change x's mtime ($(stat -c %Y C/x))"; return 1; }
  [ "$(syncj)" = False ] || { fail "an mtime-only change recorded during the proof was proven unchanged"; return 1; }
  rm -rf D && expect 0 $B pull --to D || return 1
  [ "$(stat -c %Y D/x)" = 1000000000 ] || fail "the mtime change wasn't pushed (HEAD has $(stat -c %Y D/x))"
}
gen0() { $B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"]["generation"])'; }
itemn10() { # two files swapped within one directory: not proven, and pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  mv C/x C/t && mv C/z C/x && mv C/t C/z
  [ "$(syncj)" = False ] || { fail "a swap was proven unchanged"; return 1; }
  [ "$(headcat x)" = z ] && [ "$(headcat z)" = AAAA ] || fail "the swap wasn't pushed"
}
itemn11() { # one file added and another removed in one directory (the count unchanged): not proven, and pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  rm C/z && echo q > C/q
  [ "$(syncj)" = False ] || { fail "an add and a remove were proven unchanged"; return 1; }
  [ "$(headcat q)" = q ] && ! $B ls | grep -qx z || fail "the add and remove weren't pushed"
}
itemn12() { # a new empty directory: not proven (whether sync then pushes it alone is the backup's clean check)
  expect 0 $B $FAST pull --to C --delete || return 1
  mkdir C/d/e
  [ "$(syncj)" = False ] || fail "a new empty directory was proven unchanged"
}
itemn13() { # a directory's mode changed: not proven, and pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  chmod 700 C/d
  [ "$(syncj)" = False ] || { fail "a directory mode change was proven unchanged"; return 1; }
  rm -rf D && expect 0 $B pull --to D || return 1
  [ "$(stat -c %a D/d)" = 700 ] || fail "the directory mode wasn't pushed ($(stat -c %a D/d))"
}
itemn14() { # a truncated index: nothing proven by it, so the backup runs and reads every file (#786: no folder-wide
  # stamp stands in; their new inodes and ctimes may make it push the same bytes again), and HEAD holds C's bytes
  expect 0 $B $FAST pull --to C --delete || return 1
  local f; f=$(ixfile); rm -f "$f-wal" "$f-shm"; python3 -c 'import os,sys;os.truncate(sys.argv[1], os.path.getsize(sys.argv[1])//2)' "$f"
  [ "$(syncj)" = False ] || { fail "a folder was proven unchanged by a truncated index"; return 1; }
  rm -rf D && expect 0 $B pull --to D || return 1
  diff -r --no-dereference C D >/dev/null || fail "after the sync, HEAD differs from the folder"
}
itemn15() { # a file replaced by a directory: not proven, and pushed
  expect 0 $B $FAST pull --to C --delete || return 1
  rm C/z && mkdir C/z && echo in > C/z/in
  [ "$(syncj)" = False ] || { fail "a file replaced by a directory was proven unchanged"; return 1; }
  [ "$(headcat z/in)" = in ] || fail "the directory wasn't pushed"
}
itemn16() { # a fifo in place of a file: not proven (an unknown kind of entry)
  expect 0 $B $FAST pull --to C --delete || return 1
  rm C/z && mkfifo C/z
  [ "$(syncj)" = False ] || fail "a fifo was proven unchanged"
}

# ---- the index's safety guards, each pinned by a row that fails when its guard is removed
# (the hook rows need SBH: this binary built with --features test-index-hooks; they fail without it)
SBH=${SBH:-}
needhooks() { [ -n "$SBH" ] && [ -x "$SBH" ] || { fail "needs SBH, a binary built with --features test-index-hooks"; return 1; }; }
# (whether the index has a row for path $1: yes/no)
hasrow() { python3 -c 'import sqlite3,sys
c=sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True)
print("yes" if c.execute("select count(*) from files where path=?", (sys.argv[2].encode(),)).fetchone()[0] else "no")' "$(ixfile)" "$1"; }
# (rewrite file $1 with $2, keeping its size and mtime)
samestat() { python3 -c 'import os,sys
p=sys.argv[1]; st=os.stat(p); open(p,"w").write(sys.argv[2]); os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))' "$1" "$2"; }
# (damage the index's pages: mode "interior" zeroes every page but the header page, the table's root and its
#  leftmost leaf, so it opens but lookups fail; mode "root" zeroes the table's root page, so it can't be opened)
damage() { python3 - "$(ixfile)" "$1" <<'PY'
import os, sqlite3, struct, sys
path, mode = sys.argv[1], sys.argv[2]
for ext in ("-wal", "-shm"):
    if os.path.exists(path + ext): os.remove(path + ext)
table = "pending" if mode == "pending" else "files"
c = sqlite3.connect(path)
root = c.execute("select rootpage from sqlite_master where name=?", (table,)).fetchone()[0]
proot = c.execute("select rootpage from sqlite_master where name='pending'").fetchone()[0]
c.close()
data = bytearray(open(path, "rb").read()); size = struct.unpack(">H", data[16:18])[0] or 65536
pages = len(data) // size
def page(n): return data[(n - 1) * size: n * size]
keep = {1, proot}  # (the pending table is kept: open() probes it, and interior damage must pass open's probes)
n = root
while True:  # (the leftmost path from the root down to a leaf: interior index pages are type 2)
    keep.add(n)
    pg = page(n); off = 100 if n == 1 else 0
    if pg[off] != 0x02:
        break
    cell = struct.unpack(">H", pg[off + 12: off + 14])[0]
    n = struct.unpack(">I", pg[cell: cell + 4])[0]
targets = [root] if mode in ("root", "pending") else [n for n in range(1, pages + 1) if n not in keep]
assert targets and pages > 3, (pages, keep)
for n in targets: data[(n - 1) * size: n * size] = bytes(size)
open(path, "wb").write(data)
PY
}
verify_all() { python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("verify_all",""))' "$1"; }
manyfiles() { python3 -c 'import os
for i in range(3000): open("A/r%04d" % i, "w").write("r%d\n" % i)'; }

itemi8() { # a lookup that fails (damaged interior pages, valid header) vouches for nothing: the file is read
  manyfiles; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  samestat C/r2999 $'XXXXX\n'; [ "$(stat -c %s C/r2999)" = 6 ] || { fail "the edit changed the size"; return 1; }
  damage interior || { fail "couldn't damage the index"; return 1; }
  $B $FAST --json pull --to C --delete > pull.json 2>pull.err || { tail -n 3 pull.err; fail "the pull failed"; return 1; }
  [ "$(cat C/r2999)" = r2999 ] || { fail "a file whose lookup failed was trusted"; return 1; }
  verify_all pull.json | grep -q damaged || fail "the pull didn't say the index is damaged ($(verify_all pull.json))"
}
itemi9() { # open() refuses an index whose table root is damaged, before any lookup, saying so
  manyfiles; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  damage root || { fail "couldn't damage the index"; return 1; }
  $B $FAST --json pull --to C --delete > pull.json 2>pull.err || { tail -n 3 pull.err; fail "the pull failed"; return 1; }
  verify_all pull.json | grep -q "^the local index is damaged (" || fail "open() didn't refuse the index ($(verify_all pull.json))"
}
itemi13() { # a damaged pending table: open() refuses the index (a full read, then a rebuild), the pull doesn't abort
  manyfiles; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  damage pending || { fail "couldn't damage the index"; return 1; }
  $B $FAST --json pull --to C --delete > pull.json 2>pull.err || { tail -n 3 pull.err; fail "the pull aborted on a damaged pending table"; return 1; }
  verify_all pull.json | grep -q "^the local index is damaged (" || { fail "open() didn't refuse the index ($(verify_all pull.json))"; return 1; }
  expect 0 $B $FAST pull --to C --delete || fail "the pull after the rebuild failed"
}
itemi14() { # an edit during the fast pull's proof wait (same size and mtime) was trusted as restored and overwritten
  needhooks || return 1
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  SBCLOUD_TEST_HOOK=before-wait:x $SBH $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  [ "$(cat C/x)" = XXXX ] || { fail "the hook didn't edit x ($(cat C/x))"; return 1; }
  echo y > A/y && expect 0 $B push A || return 1
  $B $FAST sync C >sync.out 2>sync.err; local rc=$?
  [ "$(cat C/x)" = XXXX ] || { tail -n 3 sync.out sync.err; fail "the edit made during the proof wait was overwritten"; return 1; }
  [ $rc = 4 ] && return 0                          # (stopped on a reported conflict: fine)
  [ $rc = 0 ] || { tail -n 3 sync.out sync.err; fail "sync exited $rc"; return 1; }
  expect 0 $B cat x || return 1
  [ "$(cat out.txt)" = XXXX ] || fail "sync succeeded but HEAD lacks the edit (HEAD has $(cat out.txt))"
}
itemi15() { # (#780, 1) an edit right after the pull's pending rows commit (same size and mtime) was trusted and overwritten
  needhooks || return 1
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  SBCLOUD_TEST_HOOK=after-commit:x $SBH $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  edit_kept
}
itemi16() { # (#780, 2) a repeated, unchanged fast pull: an edit to a file it didn't write was trusted by the folder's stamp
  needhooks || return 1
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  SBCLOUD_TEST_HOOK=after-trust:x $SBH $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  edit_kept
}
# (C/x was edited to XXXX during the pull: HEAD then advances elsewhere, and C's sync must keep the edit: pushed,
#  or stopped on a reported conflict)
edit_kept() {
  [ "$(cat C/x)" = XXXX ] || { fail "the hook didn't edit x ($(cat C/x))"; return 1; }
  echo y > A/y && expect 0 $B push A || return 1
  # (PLAIN_SYNC=1: a plain sync, and the disjoint change must merge: no conflict accepted)
  if [ -n "${PLAIN_SYNC:-}" ]; then $B sync C >sync.out 2>sync.err; else $B $FAST sync C >sync.out 2>sync.err; fi; local rc=$?
  [ "$(cat C/x)" = XXXX ] || { tail -n 3 sync.out sync.err; fail "the edit was overwritten"; return 1; }
  if [ $rc = 4 ] && [ -n "${PLAIN_SYNC:-}" ]; then
    tail -n 3 sync.out sync.err; fail "a disjoint change made the sync stop on a conflict"; return 1
  fi
  if [ $rc = 4 ]; then  # (stopped on a conflict: it must be reported, not just an exit code)
    grep -q "the merge has [1-9][0-9]* conflict" sync.out sync.err || { tail -n 3 sync.out sync.err; fail "sync exited 4 without its conflict report"; return 1; }
    return 0
  fi
  [ $rc = 0 ] || { tail -n 3 sync.out sync.err; fail "sync exited $rc"; return 1; }
  expect 0 $B cat x || return 1
  [ "$(cat out.txt)" = XXXX ] || fail "sync succeeded but HEAD lacks the edit (HEAD has $(cat out.txt))"
}
itemi17() { # (#780) a file deleted and recreated after the pull (other bytes, same size and mtime, its inode possibly reused):
  # its record no longer vouches (a new ctime), so the sync reads it and keeps the edit
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  touch -r C/x ref && rm C/x && printf 'XXXX\n' > C/x && touch -r ref C/x || { fail "recreating x failed"; return 1; }
  edit_kept
}
itemi18() { # (#780) files a fast pull wrote are trusted per file by their records: an untouched folder's plain sync (the backup
  # path, not the no-op shortcut) pushes nothing
  touch -d "2 hours ago" A/x A/z A/d/k && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  local g g2; g=$(gen_n) || return 1
  expect 0 $B sync C || return 1
  g2=$(gen_n) || return 1
  [ "$g2" = "$g" ] || fail "an untouched fast-pulled folder's sync pushed (generation $g -> $g2): its files weren't trusted"
}
# (HEAD's generation, which must be a number: a failed status read fails the row instead of comparing empty to empty)
gen_n() { local j g; j=$($B --json status 2>/dev/null) || { fail "status failed"; return 1; }
  g=$(printf '%s' "$j" | python3 -c 'import json,sys
g=json.load(sys.stdin)["head"]["generation"]
if not isinstance(g, int) or isinstance(g, bool): sys.exit(1)
print(g)' 2>/dev/null) || { fail "status gave no JSON number for the generation"; return 1; }; echo "$g"; }
itemi20() { # (#805) an in-place edit after the pull's proof (same inode, size and mtime; only ctime moves): the record no
  # longer vouches, so a plain sync with HEAD advanced (a disjoint change: it merges) keeps the edit and pushes it
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  local ino; ino=$(python3 -c 'import os;print(os.stat("C/x").st_ino)')
  python3 -c 'import os;st=os.stat("C/x");f=open("C/x","r+b");f.write(b"XXXX");f.close();os.utime("C/x",ns=(st.st_atime_ns,st.st_mtime_ns))' || { fail "the in-place edit failed"; return 1; }
  [ "$(python3 -c 'import os;print(os.stat("C/x").st_ino)')" = "$ino" ] || { fail "the edit changed the inode"; return 1; }
  echo y > A/y && expect 0 $B push A || return 1
  expect 0 $B sync C || return 1
  [ "$(cat C/x)" = XXXX ] || { fail "the edit was overwritten"; return 1; }
  expect 0 $B cat x || return 1
  [ "$(cat out.txt)" = XXXX ] || fail "HEAD lacks the edit (HEAD has $(cat out.txt))"
}
itemi20s() { # (#828) i20 with this machine's clock 10 s ahead of the filesystem's, for files whose records are stamped
  # on this machine's clock (files on another device than the clock probe, as on a mount inside the folder; faked by
  # the hook). The edit's ctime then looks old by the racy bound, and only the record's ctime comparison notices it
  needhooks || return 1
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  SBCLOUD_TEST_PROBE_OTHER_DEV=1 SBCLOUD_TEST_CLOCK_OFFSET_MS=10000 $SBH $FAST pull --to C --delete >out.txt 2>err.txt \
    || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  local ino; ino=$(python3 -c 'import os;print(os.stat("C/x").st_ino)')
  python3 -c 'import os;st=os.stat("C/x");f=open("C/x","r+b");f.write(b"XXXX");f.close();os.utime("C/x",ns=(st.st_atime_ns,st.st_mtime_ns))' || { fail "the in-place edit failed"; return 1; }
  [ "$(python3 -c 'import os;print(os.stat("C/x").st_ino)')" = "$ino" ] || { fail "the edit changed the inode"; return 1; }
  echo y > A/y && expect 0 $B push A || return 1
  expect 0 $B sync C || return 1
  [ "$(cat C/x)" = XXXX ] || { fail "the edit was overwritten"; return 1; }
  expect 0 $B cat x || return 1
  [ "$(cat out.txt)" = XXXX ] || fail "HEAD lacks the edit (HEAD has $(cat out.txt))"
}
itemi21() { # (#818) a plain pull's files are trusted by their own index records (#823: no folder-wide stamp on unix):
  # right after it, status sees every file unmodified
  expect 0 $B pull --to P --delete || return 1
  expect 0 $B status P || return 1
  grep -q "0 new, 0 changed, 3 unmodified" out.txt || { tail -n 3 out.txt; fail "a plain pull's files weren't trusted by their records"; }
}
itemi15x() { # (#786 HOLD) i15, then the local index is deleted: no folder-wide stamp may stand in for it
  needhooks || return 1
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  SBCLOUD_TEST_HOOK=after-commit:x $SBH $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  drop_index || return 1
  edit_kept
}
itemi16x() { # (#786 HOLD) i16, then the local index is deleted
  needhooks || return 1
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  SBCLOUD_TEST_HOOK=after-trust:x $SBH $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  drop_index || return 1
  edit_kept
}
drop_index() { local f; f=$(ixfile); [ -n "$f" ] || { fail "no local index to delete"; return 1; }; rm -f "$f" "$f-wal" "$f-shm"; }
itemi19() { # (#804) a folder fast-pulled by an older CLI (a saved folder-wide stamp), then its index truncated: the stamp
  # must not stand in, so an edit keeping size and mtime is read and kept
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  local m; m=$(mt C/x); printf 'XXXX\n' > C/x; python3 -c 'import os,sys;os.utime(sys.argv[1],ns=(int(sys.argv[2]),int(sys.argv[2])))' C/x "$m"
  # (the stamp an older CLI's fast pull saved, after this edit)
  python3 - "$SBCLOUD_NAME" "$(cd C && pwd -P)" <<'PY' || { fail "couldn't write the old stamp"; return 1; }
import json,os,sys,glob,datetime
n = 0
for f in glob.glob(os.path.expanduser("~/.sb-cloud/**/%s.json" % sys.argv[1]), recursive=True):
    st = json.load(open(f))
    if sys.argv[2] in st:
        st[sys.argv[2]]["restored_before"] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        st[sys.argv[2]].pop("state_version", None)  # (an older CLI wrote no version)
        json.dump(st, open(f, "w")); n += 1
sys.exit(0 if n else 1)
PY
  sleep 3
  local f; f=$(ixfile); [ -n "$f" ] || { fail "no local index"; return 1; }
  rm -f "$f-wal" "$f-shm"; python3 -c 'import os,sys;os.truncate(sys.argv[1], os.path.getsize(sys.argv[1])//2)' "$f"
  edit_kept
}
itemi22() { # (#783) an edit during a PLAIN pull, keeping size and mtime (its folder-wide stamp after the edit): no stamp may
  # stand in for proof, so the next sync with HEAD advanced reads x and keeps the edit
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  local m; m=$(mt C/x) && [ -n "$m" ] || { fail "couldn't read x's mtime"; return 1; }
  printf 'XXXX\n' > C/x; python3 -c 'import os,sys;os.utime(sys.argv[1],ns=(int(sys.argv[2]),int(sys.argv[2])))' C/x "$m" \
    && [ "$(mt C/x)" = "$m" ] && [ "$(stat -c %s C/x)" = 5 ] || { fail "the edit didn't keep x's size and mtime"; return 1; }
  # (the stamp a plain pull of this CLI's state format saves, after this edit: as if the edit came during the pull)
  python3 - "$SBCLOUD_NAME" "$(cd C && pwd -P)" <<'PY' || { fail "couldn't write the old stamp"; return 1; }
import json,os,sys,glob,datetime
n = 0
for f in glob.glob(os.path.expanduser("~/.sb-cloud/**/%s.json" % sys.argv[1]), recursive=True):
    st = json.load(open(f))
    if sys.argv[2] in st:
        st[sys.argv[2]]["restored_before"] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        json.dump(st, open(f, "w")); n += 1
sys.exit(0 if n else 1)
PY
  sleep 3
  edit_kept
}
itemi22b() { # (#863) as i22, with the local index removed before the sync: on unix no stamp is trusted even then, so
  # the edit is read and kept
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  local m; m=$(mt C/x) && [ -n "$m" ] || { fail "couldn't read x's mtime"; return 1; }
  printf 'XXXX\n' > C/x; python3 -c 'import os,sys;os.utime(sys.argv[1],ns=(int(sys.argv[2]),int(sys.argv[2])))' C/x "$m" \
    && [ "$(mt C/x)" = "$m" ] && [ "$(stat -c %s C/x)" = 5 ] || { fail "the edit didn't keep x's size and mtime"; return 1; }
  # (the stamp a plain pull of this CLI's state format saves, after this edit: as if the edit came during the pull)
  python3 - "$SBCLOUD_NAME" "$(cd C && pwd -P)" <<'PY' || { fail "couldn't write the old stamp"; return 1; }
import json,os,sys,glob,datetime
n = 0
for f in glob.glob(os.path.expanduser("~/.sb-cloud/**/%s.json" % sys.argv[1]), recursive=True):
    st = json.load(open(f))
    if sys.argv[2] in st:
        st[sys.argv[2]]["restored_before"] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        json.dump(st, open(f, "w")); n += 1
sys.exit(0 if n else 1)
PY
  sleep 3
  drop_index || return 1
  edit_kept
}
itemv1() { # (#824) a plain pull of an unchanged folder records the files it verified from that read: nothing read back,
  # and no proof wait
  touch -d "2 hours ago" A/x A/z A/d/k && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  SBCLOUD_TRACE=1 $B pull --to C --delete >out.txt 2>trace.txt || { tail -n 3 trace.txt; fail "the second plain pull failed"; return 1; }
  grep -q "proof: 3 recorded from the verifying read, 0 read back, no wait" trace.txt \
    || { grep "proof:" trace.txt; fail "an unchanged folder's plain pull read its files back or waited"; return 1; }
  expect 0 $B status C || return 1; grep -q " 0 changed" out.txt || { fail "after it, status sees changes"; return 1; }
  # (and a plain sync after it pushes nothing)
  local g g2; g=$(gen_n) || return 1
  expect 0 $B sync C || return 1
  g2=$(gen_n) || return 1
  [ "$g2" = "$g" ] || { fail "a plain sync after an unchanged plain pull pushed (generation $g -> $g2)"; return 1; }
  # (the probe that reads the filesystem's clock leaves nothing behind)
  [ -z "$(ls -A C | grep '^\.sb-cloud-clock')" ] || fail "the clock probe was left in the folder"
}
# (C is a plain pull of A, with x old; HEAD then gains w, and a plain pull of it, during which the hook edits x (a file
#  that pull only verifies), keeping size and mtime: the edit must reach the next sync)
verified_edit() {
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  echo w > A/w && expect 0 $B push A || return 1
  env "$@" SBCLOUD_TRACE=1 $SBH pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  # (x changed after its verifying read: it is read back with w, which the pull wrote, never recorded from that read,
  #  even where a later check would refuse the record anyway. WANT_READBACK=1: the edit comes after x's record, made
  #  before the wait, and only w is read back; the record no longer vouches)
  grep -q "proof: .*, ${WANT_READBACK:-2} read back" err.txt || { grep -E "proof:|^plan" err.txt; fail "x, changed after its verifying read, was recorded from it"; return 1; }
  sleep 1
  PLAIN_SYNC=1 edit_kept
}
itemv2() { # (#824, a) a verified file edited right after its verifying read, before the proof's wait: kept
  needhooks || return 1
  verified_edit SBCLOUD_TEST_HOOK=after-trust:x
}
itemv4() { # (#824 follow-up) an unchanged plain pull, which doesn't wait: a verified file edited just before its
  # stat (size and mtime kept) is not recorded from the earlier read, and the edit is kept
  needhooks || return 1
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  SBCLOUD_TRACE=1 SBCLOUD_TEST_HOOK=before-verified-stat:x $SBH pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  grep -q "proof: .*, 1 read back" err.txt || { grep "proof:" err.txt; fail "the edited file wasn't read back"; return 1; }
  sleep 1
  edit_kept
}
itemv2s() { # (#871 HOLD) v2 with this machine's clock 10 s ahead of the filesystem's (an NFS or SMB server behind):
  # the edit after the verifying read still looks old by this clock, but it changed the file's stat: kept
  needhooks || return 1
  verified_edit SBCLOUD_TEST_HOOK=after-trust:x SBCLOUD_TEST_CLOCK_OFFSET_MS=10000
}
itemv3s() { # (#871 HOLD) v3 with this machine's clock 10 s ahead of the filesystem's: kept
  needhooks || return 1
  WANT_READBACK=1 verified_edit SBCLOUD_TEST_HOOK=before-wait:x SBCLOUD_TEST_HOOK_DELAY_MS=50 SBCLOUD_TEST_CLOCK_OFFSET_MS=10000
}
# (x old, at a whole second M, plain-pulled into C; then a plain pull of the same HEAD with SBCLOUD_TRACE and the given
#  hook settings, which change only x's ctime (its mtime set to M again): x must be read back, not recorded from its
#  verifying read)
ctime_bumped_reread() {
  local m=$(( $(date +%s) - 7200 ))
  touch -d @$m A/x && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  env "$@" SBCLOUD_TEST_HOOK_MTIME=$m SBCLOUD_TRACE=1 $SBH pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  grep -q "proof: .* 1 read back" err.txt || { grep "proof:" err.txt; fail "x, changed within the racy window of t0, was recorded from its verifying read"; return 1; }
}
itemv5() { # (#871 HOLD) the racy bound, on the filesystem's clock: x's ctime moved 1.5 s before the clock is read (so
  # inside the 2 s window), with this machine's clock 10 s ahead: read back (a 0 or 1 s bound, or t0 from this
  # machine's clock, would record it from the read. The hold matters: changed in the same timestamp tick as the
  # probe, x's ctime would equal t0, and even a 0 s bound would refuse it)
  needhooks || return 1
  ctime_bumped_reread SBCLOUD_TEST_HOOK=before-probe:x SBCLOUD_TEST_HOOK_SLEEP_MS=1500 SBCLOUD_TEST_CLOCK_OFFSET_MS=10000
}
itemv6() { # (#871 HOLD) t0 is read before the verifying reads: x's ctime moved as the planner reaches it, then the
  # planner holds 2.5 s before reading it: read back (a t0 taken after the reads would be more than 2 s past it)
  needhooks || return 1
  ctime_bumped_reread SBCLOUD_TEST_HOOK=in-trust:x SBCLOUD_TEST_HOOK_SLEEP_MS=2500
}
itemx1() { # (#871 Codex HOLD) an extended attribute removed at the source: a plain pull removes it from a file it only
  # verifies (the file's metadata isn't "matching" while it has an attribute the node lacks), and the next backup
  # doesn't bring it back (x's mtime stays the same throughout, so only the attribute differs)
  python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.xdg.tags", b"draft")' A/x 2>/dev/null \
    || { echo "(user extended attributes unsupported here: x1 skipped)"; return 77; }
  local m=$(( $(date +%s) - 7200 ))
  touch -d @$m A/x && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  xattr_of() { python3 -c 'import os,sys
try: print(os.getxattr(sys.argv[1], "user.xdg.tags").decode())
except OSError: print("-")' "$1"; }
  [ "$(xattr_of C/x)" = draft ] || { fail "the first pull didn't restore the tag"; return 1; }
  python3 -c 'import os,sys; os.removexattr(sys.argv[1], "user.xdg.tags")' A/x && touch -d @$m A/x
  echo w > A/w && expect 0 $B push A || return 1
  expect 0 $B ${X1_PULL:-} pull --to C --delete || return 1
  [ "$(xattr_of C/x)" = - ] || { fail "a ${X1_PULL:-plain} pull kept a tag removed at the source ($(xattr_of C/x))"; return 1; }
  echo u > C/u && expect 0 $B sync C || return 1
  rm -rf D && expect 0 $B pull --to D || return 1
  [ "$(xattr_of D/x)" = - ] || fail "the backup after the pull brought the removed tag back ($(xattr_of D/x))"
}
itemv7() { # (#883) a verified file on another device than the clock probe (a mount inside the folder, faked by the
  # hook) is read back, never recorded from its read: another server's clock may lag the probe's
  needhooks || return 1
  touch -d "2 hours ago" A/x A/z A/d/k && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  SBCLOUD_TEST_PROBE_OTHER_DEV=1 SBCLOUD_TRACE=1 $SBH pull --to C --delete >out.txt 2>trace.txt || { tail -n 3 trace.txt; fail "the pull failed"; return 1; }
  grep -q "proof: 0 recorded from the verifying read, 3 read back" trace.txt \
    || { grep "proof:" trace.txt; fail "files on another device than the probe were recorded from their read"; return 1; }
  expect 0 $B status C || return 1; grep -q " 0 changed" out.txt || fail "after it, status sees changes"
}
itemv9() { # (#886) an unchanged plain pull reads each verified file once: the bytes it reads from the folder equal the
  # files' total size. On a build that reads a verified blob again in the restore, it reads more (needs strace, Linux)
  command -v strace >/dev/null || { echo "(v9) skipped: no strace"; return 77; }
  head -c 3000000 /dev/urandom > A/big && touch -d "2 hours ago" A/x A/z A/d/k A/big && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  # (past the racy window: the files the first pull wrote are then old enough to be recorded from one verifying read;
  #  their metadata is HEAD's already, so nothing is rewritten or read back)
  sleep 3
  strace -f -y -e trace=read,pread64,readv,preadv -o strace.txt $B pull --to C --delete >out.txt 2>err.txt \
    || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  local c want got; c=$(cd C && pwd -P)
  want=$(python3 -c 'import os,sys
print(sum(os.lstat(os.path.join(r,f)).st_size for r,_,fs in os.walk(sys.argv[1]) for f in fs if os.path.isfile(os.path.join(r,f))))' "$c")
  got=$(grep -F "<$c/" strace.txt | grep -oE '= [0-9]+$' | awk '{s+=$2} END {print s+0}')
  [ "$got" = "$want" ] || fail "an unchanged plain pull read $got bytes from the folder; its files hold $want"
}
itemp5() { # (#884, #877 HOLD) a clock probe this CLI recorded and a crash left behind is removed by its recorded name
  # on the next backup (also a dry one, so it isn't counted as a change) or pull, and never pushed; a person's own
  # files of probe-like names, empty or not, are never touched
  needhooks || return 1
  expect 0 $B pull --to C --delete || return 1
  : > C/.sb-cloud-clock-0007; : > C/.sb-cloud-clock-424242; echo mine > C/.sb-cloud-clock-7
  python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.xdg.tags", b"final")' C/.sb-cloud-clock-0007 2>/dev/null || true
  # (a pull that leaves its probe behind, as a crash would: the state directory is on another device here, or not;
  #  either way the leftover is recorded)
  SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  local left; left=$(ls -A C ~/.sb-cloud 2>/dev/null | grep -E '^\.sb-cloud-clock-[0-9]+-[0-9a-f]{16}$' | wc -l)
  [ "$left" -ge 1 ] || { fail "the hook left no probe behind"; return 1; }
  SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  [ "$(ls -A C ~/.sb-cloud 2>/dev/null | grep -cE '^\.sb-cloud-clock-[0-9]+-[0-9a-f]{16}$')" = 0 ] || { fail "a recorded probe survived a sync"; return 1; }
  for f in .sb-cloud-clock-0007 .sb-cloud-clock-424242 .sb-cloud-clock-7; do
    [ -e "C/$f" ] || { fail "the person's file $f was deleted"; return 1; }
  done
  rm -rf D && expect 0 $B pull --to D || return 1
  for f in .sb-cloud-clock-0007 .sb-cloud-clock-424242; do [ -e "D/$f" ] || { fail "the person's file $f wasn't pushed"; return 1; }; done
  [ "$(cat D/.sb-cloud-clock-7)" = mine ] || { fail "the person's file .sb-cloud-clock-7 lost its bytes"; return 1; }
  [ -z "$(ls -A D | grep -E '^\.sb-cloud-clock-[0-9]+-[0-9a-f]{16}$')" ] || fail "a probe was pushed"
}
# (the path of the probe a SBCLOUD_TEST_PROBE_KEEP pull left behind, from its record, the newest under the state
#  directory's probes/: never by name, since an earlier case's file of a probe-like name may be back from HEAD)
leftover_probe() { python3 -c 'import os
d = os.path.expanduser("~/.sb-cloud/probes")
rs = sorted((os.path.join(d, n) for n in os.listdir(d)), key=os.path.getmtime) if os.path.isdir(d) else []
print(open(rs[-1], "rb").read().split(b"\0")[0].decode() if rs else "")'; }
# (a state directory of the row's own, so rows that find a leftover probe through the newest record under probes/
#  never see another run's (#897); call it after `local HOME`, and the caller's HOME comes back when the row returns)
ownhome() { export HOME="$PWD/home"; mkdir -p "$HOME" && chmod 700 "$HOME"; }
# (the same, with this volume's folder state from the HOME $1: a row that damages a state, or that reads all of them, runs there)
ownstate() { ownhome && mkdir -m 700 "$HOME/.sb-cloud" && cp -p "$1/.sb-cloud/$SBCLOUD_NAME.json" "$HOME/.sb-cloud/"; }
itemp6() { # (#877 TESTS HOLD, #896) cleanup removes only the very file it recorded: a recorded probe replaced by the
  # person's own empty file (another inode), a probe that became non-empty, a record naming another path, a file made
  # under the probe's name that got its inode back, a copy of the probe in its place, the very file holding anything
  # but exactly its record's well-formed secret, and a record naming another device all leave the file in place
  needhooks || return 1
  local HOME; ownhome || { fail "couldn't make the row's HOME"; return 1; }
  expect 0 $B pull --to C --delete || return 1
  local p
  # (a) replaced: same name, another inode (made before the probe is gone, so it can't get the probe's inode back)
  SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  p=$(leftover_probe); [ -n "$p" ] || { fail "no leftover probe (a)"; return 1; }
  : > "$p.new" && mv -f "$p.new" "$p"
  SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  [ -e "$p" ] || { fail "a probe replaced by the person's own empty file was deleted"; return 1; }
  rm -f "$p"
  # (b) became non-empty
  SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  p=$(leftover_probe); [ -n "$p" ] || { fail "no leftover probe (b)"; return 1; }
  echo mine > "$p"
  SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  [ "$(cat "$p" 2>/dev/null)" = mine ] || { fail "a probe that became non-empty was deleted"; return 1; }
  rm -f "$p"
  # (c) a record naming another path (the person's C/keep, with its real device and inode, holding the record's secret)
  printf %s 0123456789abcdef0123456789abcdef > C/keep
  python3 - "$(cd C && pwd -P)/keep" <<'PY2' || { fail "couldn't write the forged record"; return 1; }
import os, sys
p = sys.argv[1]; st = os.stat(p)
d = os.path.expanduser("~/.sb-cloud/probes"); os.makedirs(d, exist_ok=True)
open(os.path.join(d, ".sb-cloud-clock-1-00000000deadbeef"), "wb").write(p.encode() + b"\0%d\0%d\0%s" % (st.st_dev, st.st_ino, open(p, "rb").read()))
PY2
  SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  [ -e C/keep ] || { fail "a record naming another path deleted the person's file"; return 1; }
  [ ! -e ~/.sb-cloud/probes/.sb-cloud-clock-1-00000000deadbeef ] || { fail "the forged record wasn't cleared"; return 1; }
  rm -f C/keep
  # (d) #896: the probe is gone and the person makes an empty, tagged file under its name, which gets the probe's inode
  #  back (ext4 often reuses a freed inode at once; the record is set to the new file's device and inode, so the row
  #  is the reuse case whatever the filesystem does)
  SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  p=$(leftover_probe); [ -n "$p" ] || { fail "no leftover probe (d)"; return 1; }
  rm -f "$p" && : > "$p"
  python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.xdg.tags", b"final")' "$p" 2>/dev/null || true
  python3 - "$p" <<'PY3' || { fail "couldn't point the record at the new file (d)"; return 1; }
import os, sys
p = sys.argv[1]; st = os.stat(p)
e = os.path.join(os.path.expanduser("~/.sb-cloud/probes"), os.path.basename(p))
f = open(e, "rb").read().split(b"\0")
assert len(f) >= 3, "the record is incomplete"
open(e, "wb").write(b"\0".join([f[0], b"%d" % st.st_dev, b"%d" % st.st_ino] + f[3:]))
PY3
  SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  [ -e "$p" ] || { fail "a file made under a gone probe's name, with its inode back, was deleted"; return 1; }
  rm -f "$p"
  # (e) a copy of the probe (the same secret) put in its place: another inode, so not the very file
  SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  p=$(leftover_probe); [ -n "$p" ] || { fail "no leftover probe (e)"; return 1; }
  cp "$p" "$p.new" && mv -f "$p.new" "$p"
  SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  [ -e "$p" ] || { fail "a copy of the probe in its place (another inode) was deleted"; return 1; }
  rm -f "$p"
  # (f)-(j) the very file (same device and inode) or its record changed so that it no longer holds the record's secret
  #  exactly, or the record is an older CLI's or malformed: each file is kept and its record cleared (#901 Codex, #912)
  local c
  for c in f g h i j; do
    SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
    p=$(leftover_probe); [ -n "$p" ] || { fail "no leftover probe ($c)"; return 1; }
    case $c in
      f) printf %s ffffffffffffffffffffffffffffffff > "$p";;   # another 32-hex value, written in place
      g) printf x >> "$p";;                                   # the secret with a byte appended
      h) : > "$p";;                                           # empty, under an older CLI's record (no secret)
      i) printf %s 0123456789abcdef0123456789abcdeg > "$p";;   # a malformed secret, held by both file and record
      j) ;;                                                   # untouched, its record naming another device
    esac
    python3 - "$p" $c <<'PY6' || { fail "couldn't edit the record ($c)"; return 1; }
import os, sys
p, c = sys.argv[1], sys.argv[2]
e = os.path.join(os.path.expanduser("~/.sb-cloud/probes"), os.path.basename(p))
f = open(e, "rb").read().split(b"\0")
assert len(f) == 4, "the record has no secret"
if c == "h": f = f[:3]
if c == "i": f[3] = open(p, "rb").read()
if c == "j": f[1] = b"%d" % (int(f[1]) + 1)
open(e, "wb").write(b"\0".join(f))
PY6
    SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
    [ -e "$p" ] || { fail "case ($c): a file not holding exactly a well-formed recorded secret, on the recorded device, was deleted"; return 1; }
    [ ! -e ~/.sb-cloud/probes/"$(basename "$p")" ] || { fail "case ($c): the record wasn't cleared"; return 1; }
    rm -f "$p"
  done
  # (k) two probes get two secrets, each held by its own probe, and both are cleaned up
  SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt && SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt \
    || { tail -n 3 err.txt; fail "the pulls failed"; return 1; }
  python3 - <<'PY7' >probes.txt || { fail "two probes don't each hold their own, distinct secret"; return 1; }
import os, sys
d = os.path.expanduser("~/.sb-cloud/probes")
recs = [open(os.path.join(d, n), "rb").read().split(b"\0") for n in os.listdir(d)]
recs = [r for r in recs if len(r) == 4]
assert len(recs) >= 2, recs
assert len({r[3] for r in recs}) == len(recs), "secrets repeat"
for r in recs:
    assert open(r[0], "rb").read() == r[3], "a probe doesn't hold its record's secret"
    print(r[0].decode())
PY7
  SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  while read -r p; do [ ! -e "$p" ] || { fail "a recorded probe (k) survived the sync"; return 1; }; done <probes.txt
}
itemp7() { # (#897) cleanup never resolves a recorded path: a complete record holding a relative path, and a leftover
  # probe replaced by a symlink to the person's file (the record holding the target's device and inode, the target
  # holding the secret), leave the person's files in place
  needhooks || return 1
  local HOME; ownhome || { fail "couldn't make the row's HOME"; return 1; }
  expect 0 $B pull --to C --delete || return 1
  local n=.sb-cloud-clock-9-00000000feedface s=0123456789abcdef0123456789abcdef p
  # (a) a relative path, C/<name>, which the CLI would resolve against its working directory (here, the one holding C)
  printf %s $s > "C/$n"
  python3 - "C/$n" $s <<'PY4' || { fail "couldn't write the relative record"; return 1; }
import os, sys
p, s = sys.argv[1], sys.argv[2]; st = os.stat(p)
d = os.path.expanduser("~/.sb-cloud/probes"); os.makedirs(d, exist_ok=True)
open(os.path.join(d, os.path.basename(p)), "wb").write(p.encode() + b"\0%d\0%d\0%s" % (st.st_dev, st.st_ino, s.encode()))
PY4
  SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  [ "$(cat "C/$n" 2>/dev/null)" = $s ] || { fail "a record holding a relative path deleted the person's file"; return 1; }
  [ ! -e ~/.sb-cloud/probes/$n ] || { fail "the relative record wasn't cleared"; return 1; }
  # (b) a leftover probe replaced by a symlink to the person's C/target, which holds the probe's secret; the record is
  #  set to the target's device and inode
  SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  p=$(leftover_probe); [ -n "$p" ] || { fail "no leftover probe (b)"; return 1; }
  cp "$p" C/target && ln -s "$(cd C && pwd -P)/target" "$p.new" && mv -f "$p.new" "$p" || { fail "couldn't put the symlink in place"; return 1; }
  python3 - "$p" <<'PY5' || { fail "couldn't point the record at the target"; return 1; }
import os, sys
p = sys.argv[1]; st = os.stat(p)
e = os.path.join(os.path.expanduser("~/.sb-cloud/probes"), os.path.basename(p))
f = open(e, "rb").read().split(b"\0")
assert len(f) >= 3, "the record is incomplete"
open(e, "wb").write(b"\0".join([f[0], b"%d" % st.st_dev, b"%d" % st.st_ino] + f[3:]))
PY5
  SBCLOUD_TEST_PROBE_AGE_0=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  [ -e C/target ] || { fail "a symlink in a probe's place led cleanup to delete its target"; return 1; }
  [ -L "$p" ] || fail "the symlink in the probe's place was deleted"
}
itemsp1() { # (#899) a folder pulled from a sub-path holds only that subtree: push --keep-both refuses it (no merge within
  # a sub-path yet), saying so, and HEAD doesn't move; a plain push sends only /d, and HEAD keeps everything outside it.
  # Emptied, it is still a sub-path folder: a sync empties /d, never the volume; a whole pull into it makes it whole
  local g; g=$(gen)
  expect 0 $B pull d --to S || return 1
  [ "$(cat S/k)" = keep ] || { fail "the sub-path pull didn't restore d/k"; return 1; }
  echo more > S/new
  $B push S --keep-both >out.txt 2>err.txt && { fail "push --keep-both of a sub-path folder succeeded"; return 1; }
  grep -q "merging within a sub-path isn't supported yet" err.txt || { tail -n 3 err.txt; fail "push --keep-both didn't say why"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "a refused command moved HEAD"; return 1; }
  expect 0 $B push S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/x)" = AAAA ] && [ "$(cat V/z)" = z ] && [ "$(cat V/d/k)" = keep ] && [ "$(cat V/d/new)" = more ] || { fail "HEAD lost files, or lacks the push"; return 1; }
  [ ! -e V/k ] && [ ! -e V/new ] || { fail "S's files landed at the volume's root"; return 1; }
  find S -mindepth 1 -delete && expect 0 $B sync S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ -d V/d ] && [ -z "$(ls -A V/d)" ] && [ "$(cat V/x)" = AAAA ] && [ "$(cat V/z)" = z ] || { fail "the sync of an emptied S didn't just empty /d"; return 1; }
  # (a whole pull into the same folder makes it a whole folder again)
  expect 0 $B pull --to S --delete || return 1
  echo more > S/new && expect 0 $B push S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/x)" = AAAA ] && [ "$(cat V/new)" = more ] || fail "the push after a whole pull lost files"
}
itemspp1() { # (#899 part 2) an edit in a sub-path folder, pushed: HEAD's /d has it, and nothing outside /d changes (x, z
  # and /e keep their trees and bytes); S's state then matches the new HEAD, so a second push sends nothing
  mkdir -p A/e && echo f > A/e/f && expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1
  echo edited > S/k && expect 0 $B push S || return 1
  local g; g=$(gen)
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/d/k)" = edited ] || { fail "HEAD's /d/k lacks the edit"; return 1; }
  [ "$(cat V/x)" = AAAA ] && [ "$(cat V/z)" = z ] && [ "$(cat V/e/f)" = f ] || { fail "HEAD changed outside /d"; return 1; }
  [ "$($B diff HEAD~1 HEAD | grep -c '^  ')" = 1 ] && $B diff HEAD~1 HEAD | grep -q "M /d/k" || { $B diff HEAD~1 HEAD; fail "the push changed more than /d/k"; return 1; }
  expect 0 $B push S || return 1
  [ "$(gen)" = "$g" ] || fail "a push with nothing changed moved HEAD"
}
itemspp2() { # (#899 part 2) a concurrent change outside the prefix (a whole folder pushes x) doesn't make the sub-path
  # folder's push stale: it succeeds, and HEAD keeps both
  expect 0 $B pull d --to S || return 1
  echo BBBB > A/x && expect 0 $B push A || return 1
  echo edited > S/k && expect 0 $B push S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/x)" = BBBB ] && [ "$(cat V/d/k)" = edited ] && [ "$(cat V/z)" = z ] || fail "HEAD doesn't keep both changes"
}
itemspp3() { # (#899 part 2) a concurrent change inside the prefix makes a plain push stale (exit 3, HEAD unmoved);
  # push --force replaces only /d: the other side's change outside it stays
  expect 0 $B pull d --to S || return 1
  echo theirs > A/d/k && echo BBBB > A/x && expect 0 $B push A || return 1
  local g; g=$(gen)
  echo mine > S/k && expect 3 $B push S || return 1
  grep -q "someone changed /d since" err.txt || { tail -n 3 err.txt; fail "the stale push didn't say /d changed"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "a stale push moved HEAD"; return 1; }
  expect 0 $B push S --force || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/d/k)" = mine ] && [ "$(cat V/x)" = BBBB ] && [ "$(cat V/z)" = z ] || fail "push --force didn't replace only /d"
}
itemspp4() { # (#899 part 2) sync of a sub-path folder, each case: nothing changed (up to date, also after HEAD moved
  # elsewhere), only S (a push into /d), only HEAD's /d (a pull of it, with deletions), both (exit 4, nothing changes)
  expect 0 $B pull d --to S || return 1
  expect 0 $B sync S || return 1
  grep -q "up to date with /d" out.txt || { tail -n 3 out.txt; fail "an unchanged S wasn't up to date"; return 1; }
  echo BBBB > A/x && expect 0 $B push A || return 1
  local g; g=$(gen)
  expect 0 $B sync S || return 1
  grep -q "up to date with /d" out.txt && [ "$(gen)" = "$g" ] || { tail -n 3 out.txt; fail "a change outside /d wasn't up to date for S"; return 1; }
  echo mine > S/new && expect 0 $B sync S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/d/new)" = mine ] && [ "$(cat V/x)" = BBBB ] || { fail "sync with only S changed didn't push into /d"; return 1; }
  expect 0 $B pull --to A --delete || return 1
  echo theirs > A/d/k && rm A/d/new && expect 0 $B push A || return 1
  expect 0 $B sync S || return 1
  [ "$(cat S/k)" = theirs ] && [ ! -e S/new ] || { fail "sync with only HEAD's /d changed didn't pull it"; return 1; }
  echo again > A/d/k && expect 0 $B push A || return 1
  g=$(gen)
  echo both > S/k && expect 4 $B sync S || return 1
  grep -q "both changed /d" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say both changed /d"; return 1; }
  [ "$(gen)" = "$g" ] && [ "$(cat S/k)" = both ] || fail "the refused sync changed HEAD or S"
}
itemspp5() { # (#899 part 2) deleting S's last file, pushed: /d stays in HEAD as an empty directory (deliberately: the
  # folder still stands for /d); the rest of the volume is untouched
  expect 0 $B pull d --to S || return 1
  rm S/k && expect 0 $B push S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ -d V/d ] && [ -z "$(ls -A V/d)" ] && [ "$(cat V/x)" = AAAA ] && [ "$(cat V/z)" = z ] || fail "HEAD's /d isn't an empty directory, or the rest changed"
}
itemspp6() { # (#899 part 2) the prefix's parent removed from HEAD (rm d): a plain push of S (pulled from d/e) is stale;
  # --force puts /d/e back, holding S's files, and leaves the rest as HEAD has it
  mkdir -p A/d/e && echo f > A/d/e/f && expect 0 $B push A || return 1
  expect 0 $B pull d/e --to S || return 1
  expect 0 $B rm d || return 1
  echo g > S/g && expect 3 $B push S || return 1
  expect 0 $B push S --force || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/d/e/f)" = f ] && [ "$(cat V/d/e/g)" = g ] && [ ! -e V/d/k ] && [ "$(cat V/x)" = AAAA ] || fail "push --force didn't put back just /d/e"
}
itemspp7() { # (#899 part 2) a sub-path folder that records no matched subtree (its pull didn't finish, or an older CLI
  # dropped the field) refuses push --force, sync and status, saying to pull it again, or into a new folder when files were changed there; HEAD doesn't move
  local g; g=$(gen)
  expect 0 $B pull d --to S || return 1
  python3 - "$(cd S && pwd -P)" "$SBCLOUD_NAME" <<'PY10' || { fail "couldn't drop prefix_base"; return 1; }
import json, os, sys
p = os.path.expanduser("~/.sb-cloud/%s.json" % sys.argv[2]); st = json.load(open(p))
assert "prefix_base" in st[sys.argv[1]]; del st[sys.argv[1]]["prefix_base"]; json.dump(st, open(p, "w"))
PY10
  echo more > S/new
  local c
  for c in "push S --force" "sync S" "status S"; do
    $B $c >out.txt 2>err.txt && { fail "$c succeeded without a matched subtree"; return 1; }
    grep -q "If you changed nothing in it since, pull it again: .sb-cloud pull d --to " err.txt && grep -q "if you did change something, pull into a new folder (.sb-cloud pull d --to NEW.), compare the two, copy there the files you changed or added here (" err.txt || { tail -n 3 err.txt; fail "$c didn't say how to go on"; return 1; }
  done
  # (what that says: the pull there takes HEAD's files, a new folder leaves the old one alone)
  echo mine > S/k && expect 0 $B pull d --to S.new && [ "$(cat S/k) $(cat S/new)" = "mine more" ] && expect 0 $B pull d --to S && [ "$(cat S/k)" = "$(cat S.new/k)" ] || { fail "a pull into it, or into a new folder"; return 1; }
  [ "$(gen)" = "$g" ] || fail "HEAD moved"
}
itemspp8() { # (#899 part 2) status of a sub-path folder lists its changes under /d, against the subtree it last matched,
  # and says when HEAD's /d has changed since
  expect 0 $B pull d --to S || return 1
  echo more > S/new && expect 0 $B status S || return 1
  grep -q "+ /d/new" out.txt || { cat out.txt; fail "status didn't list + /d/new"; return 1; }
  ! grep -q "HEAD's /d has changed" out.txt || { fail "status said HEAD's /d changed when it hadn't"; return 1; }
  echo theirs > A/d/k && expect 0 $B push A || return 1
  expect 0 $B status S || return 1
  grep -q "HEAD's /d has changed" out.txt || { cat out.txt; fail "status didn't say HEAD's /d changed"; }
}
itemspq1() { # (#979 Codex 1) deletions in a sub-path folder count as changes: a deleted file is pushed (not brought
  # back), also when HEAD's /d changed meanwhile (then both changed: exit 4, and b stays deleted); a deleted symlink too
  mkdir -p A/d && echo a > A/d/a && echo b > A/d/b && ln -s a A/d/current && expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1
  rm S/b && expect 0 $B sync S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ ! -e V/d/b ] && [ "$(cat V/d/a)" = a ] || { fail "sync didn't push the deletion of b"; return 1; }
  rm S/current && expect 0 $B sync S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ ! -L V/d/current ] || { fail "sync didn't push the deletion of the symlink"; return 1; }
  expect 0 $B pull --to A --delete || return 1
  echo theirs > A/d/a && expect 0 $B push A || return 1
  rm S/k && expect 4 $B sync S || return 1
  [ ! -e S/k ] || fail "the deleted file came back"
}
itemspq2() { # (#979 Codex 2) a new empty directory in a sub-path folder is a change: alone it is pushed; with HEAD's /d
  # changed too, sync stops (exit 4) and the directory stays
  expect 0 $B pull d --to S || return 1
  mkdir S/empty && expect 0 $B sync S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ -d V/d/empty ] || { fail "sync didn't push the new empty directory"; return 1; }
  mkdir S/empty2
  expect 0 $B pull --to A --delete || return 1
  echo theirs > A/d/k && expect 0 $B push A || return 1
  expect 4 $B sync S || return 1
  [ -d S/empty2 ] || fail "the new empty directory was removed"
}
itemspq3() { # (#979 Codex 3) a push right after a sub-path pull changes nothing: HEAD doesn't move, and /d keeps its
  # mode (0700) though the folder itself was made with another
  chmod 700 A/d && expect 0 $B push A || return 1
  local g; g=$(gen)
  expect 0 $B pull d --to S || return 1
  expect 0 $B push S || return 1
  [ "$(gen)" = "$g" ] || { fail "a push with nothing changed moved HEAD"; return 1; }
  echo more > S/new && expect 0 $B push S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(stat -c %a V/d)" = 700 ] || fail "/d's mode became $(stat -c %a V/d)"
}
itemspq4() { # (#979 Codex 4) HEAD's /d replaced by a file: sync and status of S refuse (exit 4), changing nothing in S or HEAD;
  # push --force puts the folder back and says it replaced a non-directory
  expect 0 $B pull d --to S || return 1
  expect 0 $B pull --to A --delete || return 1
  rm -rf A/d && echo now-a-file > A/d && expect 0 $B push A || return 1
  local g; g=$(gen)
  expect 4 $B sync S || return 1
  grep -q "no longer a directory" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say why"; return 1; }
  [ "$(cat S/k)" = keep ] && [ ! -e S/d ] && [ "$(gen)" = "$g" ] || { fail "the refused sync changed S or HEAD"; return 1; }
  expect 4 $B status S || return 1
  grep -q "no longer a directory" err.txt || { tail -n 3 err.txt; fail "status didn't say why"; return 1; }
  expect 0 $B push S --force || return 1
  grep -q "not a directory in HEAD" out.txt || { tail -n 3 out.txt; fail "push --force didn't say it replaced a file"; return 1; }
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/d/k)" = keep ] || fail "push --force didn't put the folder back"
}
itemspq5() { # (#979 Codex round 2) a timestamp-only edit in a sub-path folder is pushed: HEAD moves, and a fresh pull
  # has the new mtime
  expect 0 $B pull d --to S || return 1
  local g; g=$(gen)
  backdate S/k || { fail "couldn't set the mtime"; return 1; }
  local want; want=$(mt S/k)
  expect 0 $B push S || return 1
  [ "$(gen)" != "$g" ] || { fail "a push of a timestamp-only edit didn't move HEAD"; return 1; }
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(mt V/d/k)" = "$want" ] || fail "a fresh pull has mtime $(mt V/d/k), not $want"
}
itemspq6() { # (#979 Codex round 2) a tag-only edit (an extended attribute, user.xdg.tags) in a sub-path folder is pushed:
  # HEAD moves, and a fresh pull has the tag
  expect 0 $B pull d --to S || return 1
  python3 -c 'import os; os.setxattr("S/k", "user.xdg.tags", b"red")' 2>/dev/null || { echo "(spq6) skipped: no user xattrs here"; return 77; }
  local g; g=$(gen)
  expect 0 $B push S || return 1
  [ "$(gen)" != "$g" ] || { fail "a push of a tag-only edit didn't move HEAD"; return 1; }
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(python3 -c 'import os; print(os.getxattr("V/d/k", "user.xdg.tags").decode())' 2>/dev/null)" = red ] || fail "a fresh pull lacks the tag"
}
itemspq7() { # (#979 TESTS round 3) a chmod of the sub-path folder itself is pushed: HEAD moves, and a fresh pull has /d
  # at the new mode (the pull sets the folder's own mode from /d's, so a push right after it changes nothing: spq3)
  expect 0 $B pull d --to S || return 1
  local g; g=$(gen)
  chmod 700 S && expect 0 $B push S || return 1
  [ "$(gen)" != "$g" ] || { fail "a push of a chmod of the folder itself didn't move HEAD"; return 1; }
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(stat -c %a V/d)" = 700 ] || fail "/d's mode is $(stat -c %a V/d), not 700"
}
itemspq8() { # (#979 TESTS round 3) a timestamp-only edit of the sub-path folder itself is pushed
  expect 0 $B pull d --to S || return 1
  local g; g=$(gen)
  backdate S || { fail "couldn't set the folder's mtime"; return 1; }
  local want; want=$(mt S)
  expect 0 $B push S || return 1
  [ "$(gen)" != "$g" ] || { fail "a push of the folder's own new mtime didn't move HEAD"; return 1; }
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(mt V/d)" = "$want" ] || fail "/d's mtime is $(mt V/d), not $want"
}
itemspq9() { # (#979 TESTS round 3) a tag (user.xdg.tags) on the sub-path folder itself is pushed, and a sub-path pull
  # into a new folder sets it there too
  expect 0 $B pull d --to S || return 1
  python3 -c 'import os; os.setxattr("S", "user.xdg.tags", b"blue")' 2>/dev/null || { echo "(spq9) skipped: no user xattrs here"; return 77; }
  local g; g=$(gen)
  expect 0 $B push S || return 1
  [ "$(gen)" != "$g" ] || { fail "a push of a tag on the folder itself didn't move HEAD"; return 1; }
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(python3 -c 'import os; print(os.getxattr("V/d", "user.xdg.tags").decode())' 2>/dev/null)" = blue ] || { fail "a fresh pull lacks /d's tag"; return 1; }
  expect 0 $B pull d --to S2 || return 1
  [ "$(python3 -c 'import os; print(os.getxattr("S2", "user.xdg.tags").decode())' 2>/dev/null)" = blue ] || fail "a sub-path pull didn't set the folder's own tag"
}
itemspq10() { # (#979 Codex round 4) a change to /d's own mode in HEAD makes a push of S stale (exit 3), and /d keeps it
  expect 0 $B pull d --to S || return 1
  chmod 700 A/d && expect 0 $B push A || return 1
  local g; g=$(gen)
  expect 3 $B push S || return 1
  [ "$(gen)" = "$g" ] || { fail "a stale push moved HEAD"; return 1; }
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(stat -c %a V/d)" = 700 ] || fail "/d's mode became $(stat -c %a V/d)"
}
itemspq11() { # (#979 Codex round 4) a chmod of S is a local change for sync: alone it is pushed; with HEAD's /d changed
  # too, sync stops (exit 4) and S keeps its mode
  expect 0 $B pull d --to S || return 1
  chmod 700 S && expect 0 $B sync S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(stat -c %a V/d)" = 700 ] || { fail "sync didn't push the folder's chmod"; return 1; }
  chmod 750 S
  expect 0 $B pull --to A --delete || return 1
  echo theirs > A/d/k && expect 0 $B push A || return 1
  expect 4 $B sync S || return 1
  [ "$(stat -c %a S)" = 750 ] && [ "$(cat S/k)" = keep ] || fail "the refused sync changed S"
}
itemspq12() { # (#979 Codex round 4) a tag removed from /d in HEAD is removed from S by a sub-path pull, and a push after it
  # changes nothing
  python3 -c 'import os; os.setxattr("A/d", "user.xdg.tags", b"blue")' 2>/dev/null || { echo "(spq12) skipped: no user xattrs here"; return 77; }
  expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1
  python3 -c 'import os; os.removexattr("A/d", "user.xdg.tags")' && expect 0 $B push A || return 1
  expect 0 $B pull d --to S --delete || return 1
  python3 -c 'import os,sys; sys.exit("user.xdg.tags" in os.listxattr("S"))' || { fail "S kept the tag HEAD's /d no longer has"; return 1; }
  local g; g=$(gen)
  expect 0 $B push S || return 1
  [ "$(gen)" = "$g" ] || fail "a push after the pull moved HEAD"
}
itemspq13() { # (#979 Codex round 4 backlog) a read-only (0555), tagged /d: a sub-path pull gives S both, a push after it
  # changes nothing, and a second pull into S works
  python3 -c 'import os; os.setxattr("A/d", "user.xdg.tags", b"ro")' 2>/dev/null || { echo "(spq13) skipped: no user xattrs here"; return 77; }
  chmod 555 A/d && expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1
  [ "$(stat -c %a S)" = 555 ] || { fail "S's mode is $(stat -c %a S), not 555"; return 1; }
  [ "$(python3 -c 'import os; print(os.getxattr("S", "user.xdg.tags").decode())' 2>/dev/null)" = ro ] || { fail "S lacks the tag"; return 1; }
  local g; g=$(gen)
  expect 0 $B push S || return 1
  [ "$(gen)" = "$g" ] || { fail "a push after the pull moved HEAD"; return 1; }
  expect 0 $B pull d --to S --delete || return 1
  [ "$(cat S/k)" = keep ] && [ "$(stat -c %a S)" = 555 ] || fail "a second pull into the read-only S failed or changed its mode"
}
itemspq14() { # (#979 SEC round 4) a --to that is a symlink to a directory: the directory it leads to takes /d's own mode
  # and tag, as it takes /d's files
  python3 -c 'import os; os.setxattr("A/d", "user.xdg.tags", b"via")' 2>/dev/null || { echo "(spq14) skipped: no user xattrs here"; return 77; }
  chmod 750 A/d && expect 0 $B push A || return 1
  mkdir R && ln -s R L && expect 0 $B pull d --to L || return 1
  [ "$(cat R/k)" = keep ] && [ "$(stat -c %a R)" = 750 ] || { fail "R's files or mode aren't /d's"; return 1; }
  [ "$(python3 -c 'import os; print(os.getxattr("R", "user.xdg.tags").decode())' 2>/dev/null)" = via ] || fail "R lacks /d's tag"
}
itemfm1() { # (#984 item 2) a sub-path pull into a read-only (0555) folder that the space check refuses leaves the folder's
  # mode as it was (it says nothing changed), and a pull that fits afterwards works
  needhooks || return 1
  chmod 555 A/d && expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1
  [ "$(stat -c %a S)" = 555 ] || { fail "S's mode is $(stat -c %a S), not 555"; return 1; }
  expect 0 $B pull --to A --delete || return 1
  chmod 755 A/d && head -c 3000000 /dev/urandom > A/d/big && chmod 555 A/d && expect 0 $B push A || return 1
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH pull d --to S >out.txt 2>err.txt && { fail "a pull of about 3 MB into 1 MB of free space succeeded"; return 1; }
  grep -q "Nothing was changed" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say nothing changed"; return 1; }
  [ "$(stat -c %a S)" = 555 ] || { fail "the refused pull left S at $(stat -c %a S)"; return 1; }
  expect 0 $B pull d --to S || return 1
  [ -e S/big ] && [ "$(stat -c %a S)" = 555 ] || fail "the pull that fits didn't bring big, or changed S's mode"
}
itemfm2() { # (#984 item 3) a /d dated before 1970: a sub-path pull works, and the folder takes that mtime
  touch -d "1969-06-01 12:00:00.25 UTC" A/d && expect 0 $B push A || return 1
  local want; want=$(mt A/d)
  expect 0 $B pull d --to S || return 1
  [ "$(mt S)" = "$want" ] || fail "S's mtime is $(mt S), not $want"
}
itemfm3() { # (#984 item 5) push --force of S over a file now at /d says it replaced one, and the file stays in history
  expect 0 $B pull d --to S || return 1
  expect 0 $B pull --to A --delete || return 1
  rm -rf A/d && echo now-a-file > A/d && expect 0 $B push A || return 1
  expect 0 $B push S --force || return 1
  grep -q "not a directory in HEAD" out.txt || { tail -n 3 out.txt; fail "push --force didn't say it replaced a file"; return 1; }
  [ "$($B cat d --rev HEAD~1 2>/dev/null)" = now-a-file ] || fail "the replaced file isn't in HEAD~1"
}
itemspf1() { # (fast pulls, sub-path folders) with fast pulls at the default, a repeated sub-path pull trusts what the
  # folder's index vouches for and HEAD's /d didn't change: unchanged, nothing is read; after an edit of d/a in HEAD,
  # only d/a is rewritten (modify), the rest trusted, and S matches HEAD's /d
  echo a > A/d/a && echo b > A/d/b && touch -d "2 hours ago" A/d/k A/d/a A/d/b && expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1
  sleep 3
  spcounts() { python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["restore_files"]; print(f["restore"], f["modify"], f["unchanged"], f["verified"])' "$1"; }
  env -u SBCLOUD_FAST_PULL $B --json pull d --to S --delete >p1.json 2>err.txt || { tail -n 3 err.txt; fail "the repeated pull failed"; return 1; }
  [ "$(spcounts p1.json)" = "0 0 3 0" ] || { fail "the repeated sub-path pull didn't trust its 3 files (restore, modify, unchanged, verified: $(spcounts p1.json))"; return 1; }
  expect 0 $B pull --to A --delete || return 1
  echo edited > A/d/a && expect 0 $B push A || return 1
  env -u SBCLOUD_FAST_PULL $B --json pull d --to S --delete >p2.json 2>err.txt || { tail -n 3 err.txt; fail "the pull after the edit failed"; return 1; }
  [ "$(spcounts p2.json)" = "0 1 2 0" ] || { fail "after an edit of d/a, the pull's counts are $(spcounts p2.json), not 0 1 2 0"; return 1; }
  [ "$(cat S/a)" = edited ] && [ "$(cat S/b)" = b ] && [ "$(cat S/k)" = keep ] || fail "S doesn't match HEAD's /d"
}
itemfm4() { # (#986 Codex 1-2) /d with a POSIX access ACL (u:1234:r-x, mask r-x): a sub-path folder chmod'ed and pushed
  # keeps the ACL, its owner, mask and other entries set from the new mode as chmod sets them, the named user's entry
  # and the owning group's kept: chmod u-w at 0750 gives 0550 with mask r-x; chmod 700 gives 0700 with mask ---
  acl() { python3 - "$@" <<'PY11'
import os, struct, sys
U = 0xFFFFFFFF
if sys.argv[1] == "set":
    e = [(1, 7, U), (2, 5, 1234), (4, 5, U), (0x10, 5, U), (0x20, 0, U)]
    os.setxattr(sys.argv[2], "system.posix_acl_access", struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *x) for x in e))
else:
    b = os.getxattr(sys.argv[2], "system.posix_acl_access")
    print(" ".join("%x:%o:%s" % (t, p, "-" if i == U else i) for t, p, i in struct.iter_unpack("<HHI", b[4:])))
PY11
  }
  chmod 750 A/d && acl set A/d 2>/dev/null || { echo "(fm4) skipped: no POSIX ACLs here"; return 77; }
  expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1
  chmod u-w S && expect 0 $B push S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(stat -c %a V/d)" = 550 ] || { fail "chmod u-w: a whole-volume pull gives /d mode $(stat -c %a V/d), not 550"; return 1; }
  [ "$(acl get V/d)" = "1:5:- 2:5:1234 4:5:- 10:5:- 20:0:-" ] || { fail "chmod u-w: /d's ACL is $(acl get V/d)"; return 1; }
  chmod 700 S && expect 0 $B push S || return 1
  chmod -R u+w V; rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(stat -c %a V/d)" = 700 ] || { fail "chmod 700: a whole-volume pull gives /d mode $(stat -c %a V/d), not 700"; return 1; }
  [ "$(acl get V/d)" = "1:7:- 2:5:1234 4:5:- 10:0:- 20:0:-" ] || fail "chmod 700: /d's ACL is $(acl get V/d)"
}
itemfx1() { # (#987 item 1) a sub-path pull the space check refuses leaves the folder synced as it was: status and sync of
  # it work after the refusal (they don't ask to pull again)
  needhooks || return 1
  expect 0 $B pull d --to S || return 1
  head -c 3000000 /dev/urandom > A/d/big && expect 0 $B push A || return 1
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH pull d --to S >out.txt 2>err.txt && { fail "a pull of about 3 MB into 1 MB of free space succeeded"; return 1; }
  grep -q "Nothing was changed" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say nothing changed"; return 1; }
  expect 0 $B status S || return 1
  expect 0 $B sync S || return 1
  [ -e S/big ] || fail "the sync after the refusal didn't pull big"
}
itemfx2() { # (#987 item 2) a pull the space check refuses into an empty folder leaves the folder's mtime as it was (the
  # clock probe made there doesn't move it)
  needhooks || return 1
  head -c 3000000 /dev/urandom > A/big && expect 0 $B push A || return 1
  mkdir E && backdate E || { fail "couldn't set E's mtime"; return 1; }
  local want; want=$(mt E)
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH pull --to E >out.txt 2>err.txt && { fail "a pull of about 3 MB into 1 MB of free space succeeded"; return 1; }
  grep -q "Nothing was changed" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say nothing changed"; return 1; }
  [ "$(mt E)" = "$want" ] && [ -z "$(ls -A E)" ] || fail "the refused pull changed E (mtime $(mt E), was $want; entries: $(ls -A E))"
}
itemfx3() { # (#987 item 3) a change to HEAD's default ACL on /d alone isn't a change to /d for a sub-path folder: status
  # doesn't report it, and a local edit syncs (a push), not exit 4
  expect 0 $B pull d --to S || return 1
  python3 - <<'PY12' 2>/dev/null || { echo "(fx3) skipped: no POSIX ACLs here"; return 77; }
import os, struct
U = 0xFFFFFFFF
e = [(1, 7, U), (2, 5, 1234), (4, 5, U), (0x10, 5, U), (0x20, 5, U)]
os.setxattr("A/d", "system.posix_acl_default", struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *x) for x in e))
PY12
  expect 0 $B push A || return 1
  expect 0 $B status S || return 1
  ! grep -q "HEAD's /d has changed" out.txt || { fail "status reported a default-ACL-only change of /d"; return 1; }
  echo mine > S/k && expect 0 $B sync S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/d/k)" = mine ] || fail "the sync didn't push the local edit"
}
itemfm6() { # (#988 item 2) /d with the owning group at --- and the mask at r-x (u:1234:r-x): chmod u-w of the sub-path
  # folder and a push keep the owning group's entry at ---, the mask at r-x, the named user's entry as it was
  acl() { python3 - "$@" <<'PY13'
import os, struct, sys
U = 0xFFFFFFFF
if sys.argv[1] == "set":
    e = [(1, 7, U), (2, 5, 1234), (4, 0, U), (0x10, 5, U), (0x20, 0, U)]
    os.setxattr(sys.argv[2], "system.posix_acl_access", struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *x) for x in e))
else:
    b = os.getxattr(sys.argv[2], "system.posix_acl_access")
    print(" ".join("%x:%o:%s" % (t, p, "-" if i == U else i) for t, p, i in struct.iter_unpack("<HHI", b[4:])))
PY13
  }
  acl set A/d 2>/dev/null || { echo "(fm6) skipped: no POSIX ACLs here"; return 77; }
  expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1
  chmod u-w S && expect 0 $B push S || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  local got; got=$(acl get V/d)
  chmod -R u+w V
  [ "$got" = "1:5:- 2:5:1234 4:0:- 10:5:- 20:0:-" ] || fail "/d's ACL is $got"
}
itemfm5() { # (#984 item 1) a read-only directory (0555) and file (0444), each with a tag (user.xdg.tags): a whole-volume
  # pull gives both their mode and their tag (the restore sets attributes before the mode)
  mkdir -p A/ro && echo f > A/ro/f
  python3 -c 'import os; os.setxattr("A/ro", "user.xdg.tags", b"dir"); os.setxattr("A/ro/f", "user.xdg.tags", b"file")' 2>/dev/null || { echo "(fm5) skipped: no user xattrs here"; return 77; }
  chmod 444 A/ro/f && chmod 555 A/ro && expect 0 $B push A || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  local modes tags
  modes="$(stat -c %a V/ro) $(stat -c %a V/ro/f)"
  tags=$(python3 -c 'import os; print(os.getxattr("V/ro", "user.xdg.tags").decode(), os.getxattr("V/ro/f", "user.xdg.tags").decode())' 2>/dev/null)
  chmod -R u+w V A/ro 2>/dev/null
  [ "$modes" = "555 444" ] || { fail "modes: $modes"; return 1; }
  [ "$tags" = "dir file" ] || fail "a whole-volume pull lost a read-only entry's tag (got: $tags)"
}
itemro1() { # (#989 TESTS) a file and a directory read-only here (0444, 0555) that HEAD keeps writable, now with a new tag:
  # a pull gives both the mode and the tag
  mkdir -p A/w && echo f > A/w/f && expect 0 $B push A || return 1
  expect 0 $B pull --to C || return 1
  chmod 444 C/w/f && chmod 555 C/w
  python3 -c 'import os; os.setxattr("A/w", "user.xdg.tags", b"new"); os.setxattr("A/w/f", "user.xdg.tags", b"new")' 2>/dev/null || { chmod -R u+w C; echo "(ro1) skipped: no user xattrs here"; return 77; }
  expect 0 $B push A || { chmod -R u+w C; return 1; }
  expect 0 $B pull --to C --delete || { chmod -R u+w C; return 1; }
  local got; got="$(stat -c %a C/w) $(stat -c %a C/w/f) $(python3 -c 'import os; print(os.getxattr("C/w", "user.xdg.tags").decode(), os.getxattr("C/w/f", "user.xdg.tags").decode())' 2>/dev/null)"
  chmod -R u+w C
  [ "$got" = "755 644 new new" ] || fail "modes and tags after the pull: $got"
}
itemro2() { # (#989 TESTS) a file that stays read-only (0444) with a changed tag in HEAD: a pull gives the new tag
  echo f > A/ro && python3 -c 'import os; os.setxattr("A/ro", "user.xdg.tags", b"t1")' 2>/dev/null || { echo "(ro2) skipped: no user xattrs here"; return 77; }
  chmod 444 A/ro && expect 0 $B push A || return 1
  expect 0 $B pull --to C || return 1
  chmod 644 A/ro && python3 -c 'import os; os.setxattr("A/ro", "user.xdg.tags", b"t2")' && chmod 444 A/ro && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  local got; got="$(stat -c %a C/ro) $(python3 -c 'import os; print(os.getxattr("C/ro", "user.xdg.tags").decode())' 2>/dev/null)"
  [ "$got" = "444 t2" ] || fail "mode and tag after the pull: $got"
}
itemro3() { # (#989 Codex) a directory read-only here (0555, no ACL) that HEAD gives an access ACL (u:1234:r-x, owning group
  # ---, mask r-x) and a tag: a pull sets the ACL (the owning group gets no access) whatever happens to the tag
  mkdir -p A/acl && expect 0 $B push A || return 1
  expect 0 $B pull --to C || return 1
  chmod 555 C/acl
  python3 - <<'PY14' 2>/dev/null || { chmod -R u+w C; echo "(ro3) skipped: no POSIX ACLs here"; return 77; }
import os, struct
U = 0xFFFFFFFF
e = [(1, 7, U), (2, 5, 1234), (4, 0, U), (0x10, 5, U), (0x20, 0, U)]
os.setxattr("A/acl", "system.posix_acl_access", struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *x) for x in e))
os.setxattr("A/acl", "user.xdg.tags", b"a")
PY14
  expect 0 $B push A || { chmod -R u+w C; return 1; }
  expect 0 $B pull --to C --delete || { chmod -R u+w C; return 1; }
  local got; got=$(python3 -c '
import os, struct
b = os.getxattr("C/acl", "system.posix_acl_access")
print(oct(os.stat("C/acl").st_mode & 0o777), " ".join("%x:%o" % (t, p) for t, p, i in struct.iter_unpack("<HHI", b[4:])), os.getxattr("C/acl", "user.xdg.tags").decode())' 2>&1)
  chmod -R u+w C
  [ "$got" = "0o750 1:7 2:5 4:0 10:5 20:0 a" ] || fail "C/acl after the pull: $got"
}
itemrd1() { # (#989 follow-up) HEAD removes a file and a read-only directory (0555, with a file) from a directory that is read-only
  # here (0555): `pull --delete` removes both and the directory takes HEAD's mode. Before, the removals were only
  # logged: the pull exited 0, the folder was synced at HEAD with the file still there, and the next sync pushed it back
  mkdir -p A/w/sub && echo f > A/w/f && echo s > A/w/sub/s && expect 0 $B push A || return 1
  expect 0 $B pull --to C || return 1
  chmod 555 C/w/sub C/w
  rm -r A/w/f A/w/sub && expect 0 $B push A || { chmod -R u+w C; return 1; }
  expect 0 $B pull --to C --delete || { chmod -R u+w C; return 1; }
  local got; got="$(ls -A C/w | tr '\n' ' ')$(stat -c %a C/w)"
  chmod -R u+w C
  [ "$got" = "755" ] || { fail "C/w after the pull (entries, then mode): $got"; return 1; }
  expect 0 $B sync C || return 1
  mkdir V && expect 0 $B pull --to V || return 1
  [ -z "$(ls -A V/w)" ] || fail "HEAD's /w after a sync of C: $(ls -A V/w | tr '\n' ' ')"
}
itemrd2() { # (#989 follow-up) HEAD adds a directory with a file in a directory that is read-only here (0555): the pull makes it,
  # and the directory takes HEAD's mode (before, "Failed to create the directory", exit 1)
  mkdir -p A/w && expect 0 $B push A || return 1
  expect 0 $B pull --to C || return 1
  chmod 555 C/w
  mkdir A/w/s && echo k > A/w/s/k && expect 0 $B push A || { chmod -R u+w C; return 1; }
  expect 0 $B pull --to C --delete || { chmod -R u+w C; return 1; }
  local got; got="$(cat C/w/s/k) $(stat -c %a C/w)"
  chmod -R u+w C
  [ "$got" = "k 755" ] || fail "C/w/s/k and C/w's mode after the pull: $got"
}
itemrd3() { # (#989 follow-up) a sync of a folder whose directory is read-only here (0555) when HEAD removed a file in it: the file
  # goes, and isn't pushed back
  mkdir -p A/w && echo f > A/w/f && expect 0 $B push A || return 1
  expect 0 $B pull --to C || return 1
  chmod 555 C/w
  rm A/w/f && expect 0 $B push A || { chmod -R u+w C; return 1; }
  expect 0 $B sync C || { chmod -R u+w C; return 1; }
  local got; got="$(ls -A C/w | tr '\n' ' ')"
  chmod -R u+w C
  [ -z "$got" ] || { fail "C/w after the sync: $got"; return 1; }
  mkdir V && expect 0 $B pull --to V || return 1
  [ -z "$(ls -A V/w)" ] || fail "HEAD's /w after the sync: $(ls -A V/w | tr '\n' ' ')"
}
itemrd4() { # (#989 follow-up) a directory here that can't be read (0000), where HEAD removed a file: `pull --delete` can't see what
  # to remove, so it fails and names it, and the folder isn't taken as synced; once readable, a pull works. Before, the
  # pull exited 0 and kept the file
  [ "$(id -u)" != 0 ] || { echo "(rd4) skipped as root"; return 77; }
  mkdir -p A/w && echo f > A/w/f && expect 0 $B push A || return 1
  expect 0 $B pull --to C || return 1
  chmod 000 C/w
  rm A/w/f && expect 0 $B push A || { chmod -R u+rwx C; return 1; }
  expect_fail $B pull --to C --delete || { chmod -R u+rwx C; return 1; }
  chmod 755 C/w
  grep -q "inspect the destination" err.txt || { cat err.txt; fail "the refusal doesn't say what it couldn't read"; return 1; }
  expect 0 $B status C || return 1
  grep -q "HEAD has moved\|pull it again" out.txt || { cat out.txt; fail "after the refusal, C is taken as synced"; return 1; }
  expect 0 $B pull --to C --delete || return 1
  [ -z "$(ls -A C/w)" ] || fail "C/w after the second pull: $(ls -A C/w | tr '\n' ' ')"
}
itemrd5() { # (#989 follow-up, sub-path) a folder pulled from /d whose directory w is read-only here (0555): HEAD removes d/w/f, and
  # a sub-path `pull --delete` removes it
  mkdir -p A/d/w && echo f > A/d/w/f && expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1
  chmod 555 S/w
  rm A/d/w/f && expect 0 $B push A || { chmod -R u+w S; return 1; }
  expect 0 $B pull d --to S --delete || { chmod -R u+w S; return 1; }
  local got; got="$(ls -A S/w | tr '\n' ' ')"
  chmod -R u+w S
  [ -z "$got" ] || fail "S/w after the pull: $got"
}
itemrv1() { # (#928) `pull --rev HEAD~1` reports HEAD as HEAD (its own snapshot and generation) and the version it
  # restored separately, and the folder's base is the restored version. Before, `head` paired HEAD~1's snapshot with
  # HEAD's generation and time, a version that never existed
  local g1; g1=$(gen)
  echo v2 > A/x && expect 0 $B push A || return 1
  local g2; g2=$(gen)
  $B --json status > st.json 2>/dev/null || { fail "status failed"; return 1; }
  expect 0 $B --json pull --rev HEAD~1 --to R || return 1
  cp out.txt rv.json
  [ "$(cat R/x)" = AAAA ] || { fail "R/x is $(cat R/x), not HEAD~1's"; return 1; }
  expect 0 $B --json status R || return 1
  local got; got=$(python3 -c '
import json, sys
st, rv, rs = (json.load(open(f)) for f in sys.argv[1:4])
h = rv["head"]
print(h["snapshot"] == st["head"]["snapshot"], h["generation"], rv.get("restored") not in (None, h["snapshot"]), rs.get("base") == rv.get("restored"))
' st.json rv.json out.txt 2>&1)
  [ "$got" = "True $g2 True True" ] || fail "the pull's report (HEAD is HEAD, generation $g2; restored differs; base is the restored version): $got (HEAD~1 had generation $g1)"
}
itemfp1() { # (#981) a single file pulled into a folder that would record nothing of it is refused, changing nothing: a
  # plain directory, a path whose directory doesn't exist, or a whole folder where /d/k would land at /k. A file path
  # in an existing directory, and a sub-path folder of the file's own directory, still work; a missing `Live/` is refused too
  mkdir X
  expect_fail $B pull d/k --to X || return 1
  grep -q "isn't a synced folder" err.txt || { cat err.txt; fail "the refusal for a plain directory doesn't say why"; return 1; }
  [ -z "$(ls -A X)" ] || { fail "the refused pull wrote into X: $(ls -A X)"; return 1; }
  expect_fail $B pull d/k --to Y/k || return 1
  [ ! -e Y ] || { fail "the refused pull made Y"; return 1; }
  expect_fail $B pull d/k --to Live/ || return 1
  [ ! -e Live ] || { fail "the refused pull made Live ($(find Live | tr '\n' ' '))"; return 1; }
  expect 0 $B pull --to C || return 1
  expect_fail $B pull d/k --to C || return 1
  grep -q "wrong path" err.txt || { cat err.txt; fail "the refusal for a whole folder doesn't say why"; return 1; }
  [ ! -e C/k ] || { fail "the refused pull wrote C/k"; return 1; }
  expect 0 $B pull d/k --to F || return 1
  [ "$(cat F)" = keep ] || { fail "pull d/k --to F gave $(cat F)"; return 1; }
  expect 0 $B pull d --to S || return 1
  echo local > S/k && expect 0 $B pull d/k --to S || return 1
  [ "$(cat S/k)" = keep ] || fail "pull d/k --to S (a sub-path folder of /d) gave $(cat S/k)"
}
itemsc8() { # (#970 item 4) a refused pull, or a plan, into a destination that doesn't exist leaves it not existing: a
  # whole pull (with the missing parent N), a sub-path pull (and its folder isn't recorded), and a plan; a plan into an
  # existing empty directory keeps it
  needhooks || return 1
  head -c 3000000 /dev/urandom > A/d/big && expect 0 $B push A || return 1
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH pull --to N/C2 >out.txt 2>err.txt && { fail "a pull of about 3 MB into 1 MB succeeded"; return 1; }
  grep -q "this pull needs about" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say why"; return 1; }
  [ ! -e N ] || { fail "the refused pull made N ($(find N | tr '\n' ' '))"; return 1; }
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH pull d --to S2 >out.txt 2>err.txt && { fail "a sub-path pull of about 3 MB into 1 MB succeeded"; return 1; }
  [ ! -e S2 ] || { fail "the refused sub-path pull made S2"; return 1; }
  ! grep -q '/S2"' ~/.sb-cloud/"$SBCLOUD_NAME".json || { fail "the refused sub-path pull left S2 in the folder state"; return 1; }
  expect 0 $B pull --to P --plan || return 1
  [ ! -e P ] || { fail "a plan made P"; return 1; }
  mkdir Q && expect 0 $B pull --to Q --plan || return 1
  [ -d Q ] && [ -z "$(ls -A Q)" ] || fail "a plan into the empty directory Q removed it or wrote into it"
}
itemrs2() { # (#910) a pull as root doesn't restore setuid or setgid bits, and says so; a pull as the user keeps them.
  # Needs passwordless sudo (else skipped); root's state goes in a HOME of its own here, removed after
  sudo -n true 2>/dev/null || { echo "(rs2) skipped: no passwordless sudo"; return 77; }
  echo s > A/suid && echo g > A/sgid && chmod 4755 A/suid && chmod 2755 A/sgid
  [ "$(stat -c %a A/suid A/sgid | tr '\n' ' ')" = "4755 2755 " ] || { echo "(rs2) skipped: setuid/setgid bits can't be set here"; return 77; }
  expect 0 $B push A || return 1
  expect 0 $B pull --to C || return 1
  [ "$(stat -c %a C/suid C/sgid | tr '\n' ' ')" = "4755 2755 " ] || { fail "a pull as the user changed the modes: $(stat -c %a C/suid C/sgid | tr '\n' ' ')"; return 1; }
  mkdir -p rh && chmod 700 rh
  sudo -n env HOME="$PWD/rh" SBCLOUD_CREDS="$SBCLOUD_CREDS" SBCLOUD_BUCKET="$SBCLOUD_BUCKET" SBCLOUD_NAME="$SBCLOUD_NAME" \
    SBCLOUD_PASSWORD="$SBCLOUD_PASSWORD" SBCLOUD_FAST_PULL=0 $B pull --to R >out.txt 2>err.txt; local rc=$?
  local got; got="$(stat -c %a R/suid R/sgid 2>&1 | tr '\n' ' ')"
  local said; said=$(grep -c "setuid and setgid bits of 2 file" out.txt)
  # (a single file pulled alone as root: no setuid bit, and not the recorded owner either)
  sudo -n env HOME="$PWD/rh" SBCLOUD_CREDS="$SBCLOUD_CREDS" SBCLOUD_BUCKET="$SBCLOUD_BUCKET" SBCLOUD_NAME="$SBCLOUD_NAME" \
    SBCLOUD_PASSWORD="$SBCLOUD_PASSWORD" SBCLOUD_FAST_PULL=0 $B pull suid --to F1 >/dev/null 2>&1
  local one; one="$(stat -c '%a %u' F1 2>&1)"
  sudo -n rm -rf R rh F1
  [ "$one" = "755 0" ] || { fail "a single file pulled as root came back as $one (mode, owner)"; return 1; }
  [ $rc = 0 ] || { tail -n 3 out.txt err.txt; fail "the pull as root exited $rc"; return 1; }
  [ "$got" = "755 755 " ] || { fail "a pull as root restored the modes $got"; return 1; }
  [ "$said" = 1 ] || fail "the pull as root didn't say it left the bits out"
}
itemdm1() { # a sub-path folder's own mode is recorded and restored in the encoding every other directory's is: a setgid,
  # sticky folder (3775) pushed from S comes back 3775 in a whole pull and in a sub-path pull, and as root without its
  # setgid bit (1775, as for files, #910)
  expect 0 $B pull d --to S || return 1
  chmod 3775 S
  [ "$(stat -c %a S)" = 3775 ] || { echo "(dm1) skipped: setgid/sticky can't be set here"; return 77; }
  expect 0 $B push S || return 1
  expect 0 $B pull --to V || return 1
  [ "$(stat -c %a V/d)" = 3775 ] || { fail "a whole pull gave /d the mode $(stat -c %a V/d)"; return 1; }
  expect 0 $B pull d --to S2 || return 1
  [ "$(stat -c %a S2)" = 3775 ] || { fail "a sub-path pull gave the folder the mode $(stat -c %a S2)"; return 1; }
  sudo -n true 2>/dev/null || { echo "(dm1) as root: skipped (no passwordless sudo)"; return 77; }
  mkdir -p rh && chmod 700 rh
  sudo -n env HOME="$PWD/rh" SBCLOUD_CREDS="$SBCLOUD_CREDS" SBCLOUD_BUCKET="$SBCLOUD_BUCKET" SBCLOUD_NAME="$SBCLOUD_NAME" \
    SBCLOUD_PASSWORD="$SBCLOUD_PASSWORD" SBCLOUD_FAST_PULL=0 $B --json pull d --to S3 >out.txt 2>err.txt; local rc=$?
  local got; got="$(stat -c %a S3 2>&1)"
  sudo -n rm -rf S3 rh
  [ $rc = 0 ] || { tail -n 3 out.txt err.txt; fail "the sub-path pull as root exited $rc"; return 1; }
  [ "$got" = 1775 ] || { fail "a sub-path pull as root gave the folder the mode $got"; return 1; }
  # (#1001: the folder's own bit is counted, as a whole pull counts the directory's)
  [ "$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("setid_cleared"))' out.txt)" = 1 ] \
    || fail "the sub-path pull as root didn't count the folder's setgid bit: $(head -c 300 out.txt)"
}
itemdm2() { # (#999 Codex) a pull as root leaves a setgid directory (2775) without the bit, and an unchanged sync as root
  # then pushes nothing: the volume keeps 2775 (a later pull as the user restores it)
  sudo -n true 2>/dev/null || { echo "(dm2) skipped: no passwordless sudo"; return 77; }
  mkdir -p A/g && echo f > A/g/f && chmod 2775 A/g
  [ "$(stat -c %a A/g)" = 2775 ] || { echo "(dm2) skipped: setgid can't be set here"; return 77; }
  expect 0 $B push A || return 1
  local g1; g1=$(gen)
  mkdir -p rh && chmod 700 rh
  local as_root="sudo -n env HOME=$PWD/rh SBCLOUD_CREDS=$SBCLOUD_CREDS SBCLOUD_BUCKET=$SBCLOUD_BUCKET SBCLOUD_NAME=$SBCLOUD_NAME SBCLOUD_PASSWORD=$SBCLOUD_PASSWORD SBCLOUD_FAST_PULL=0"
  $as_root $B pull --to R >out.txt 2>err.txt || { sudo -n rm -rf R rh; tail -n 3 out.txt err.txt; fail "the pull as root failed"; return 1; }
  local m; m=$(stat -c %a R/g)
  $as_root $B sync R >out.txt 2>err.txt; local rc=$?
  sudo -n rm -rf R rh
  [ "$m" = 775 ] || { fail "the pull as root gave g the mode $m"; return 1; }
  [ $rc = 0 ] || { tail -n 3 out.txt err.txt; fail "the unchanged sync as root exited $rc"; return 1; }
  [ "$(gen)" = "$g1" ] || { fail "the unchanged sync as root pushed (generation $g1 -> $(gen))"; return 1; }
  expect 0 $B pull --to V || return 1
  [ "$(stat -c %a V/g)" = 2775 ] || fail "after it, a pull as the user gave g the mode $(stat -c %a V/g)"
}
itemmd1() { # (#1005 Codex) a planned pull removes only the directories its own mkdir made, each still the same one: another
  # process making the destination between two of its mkdirs (EEXIST midway), or replacing one it made, keeps that
  # directory (and its tag); the hook plays that process
  needhooks || return 1
  tag() { python3 -c 'import os,sys; print(os.getxattr(sys.argv[1], "user.xdg.tags").decode())' "$1" 2>/dev/null; }
  SBCLOUD_TEST_MKDIR_RACE=before:N/B $SBH pull --to N/B --plan >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the plan (EEXIST midway) failed"; return 1; }
  [ -d N/B ] || { fail "the plan removed N/B, which another process made (EEXIST)"; return 1; }
  [ -z "$(tag N/B)" ] || [ "$(tag N/B)" = theirs ] || { fail "N/B's tag is $(tag N/B)"; return 1; }
  SBCLOUD_TEST_MKDIR_RACE=after:M/B $SBH pull --to M/B --plan >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the plan (replaced) failed"; return 1; }
  [ -d M/B ] || { fail "the plan removed M/B, which another process put in place of the one it made"; return 1; }
  expect 0 $B pull --to P/Q --plan || return 1
  [ ! -e P ] || fail "a plain plan left P behind"
}
itempm1() { # (#1001) a repeated sub-path pull of an unchanged folder (its own mode, mtime and a tag) changes nothing in
  # it: the folder's ctime stays (its attributes, mtime and mode are set only when they differ). (The state directory is
  # put on the folder's filesystem: with it elsewhere, the pull probes that filesystem's clock with a file in the
  # folder, which moves its ctime)
  python3 -c 'import os; os.setxattr("A/d", "user.xdg.tags", b"t")' 2>/dev/null || { echo "(pm1) skipped: no user xattrs here"; return 77; }
  chmod 750 A/d && expect 0 $B push A || return 1
  mkdir -m 700 hh
  expect 0 env HOME="$PWD/hh" $B pull d --to S || return 1
  sleep 1.1
  local c1; c1=$(stat -c %Z.%z S)
  expect 0 env HOME="$PWD/hh" $B pull d --to S || return 1
  local c2; c2=$(stat -c %Z.%z S)
  [ "$c2" = "$c1" ] || fail "a repeated, unchanged sub-path pull changed the folder's ctime ($c1 -> $c2)"
}
# (a loopback "S3" that answers every request with one S3 error: for the credential rows, hooks build only; prints its port)
refuser() { python3 - "$1" > refuser.port 2>/dev/null <<'PYR' &
import http.server, sys, socketserver
code = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def _r(self):
        path = self.path.split("?")[0]
        head = path.endswith("/HEAD")
        with open("refuser.seen", "a") as f:
            f.write("%s %s %s\n" % (self.command, "HEAD-key" if head else "other",
                                     "token" if self.headers.get("x-amz-security-token") == "FAKETOKEN3X" else "no-token"))
        # (the volume's HEAD is "not there", so commands go on to the repository's own requests; everything else refused)
        c = "NoSuchKey" if head else code
        # (the error names all three credentials, as a careless server might echo them: none may reach any output, #1009 TESTS)
        body = ('<?xml version="1.0"?><Error><Code>%s</Code><Message>refused FAKETOKEN3X FAKESECRET9Z FAKEKEYID7Q</Message></Error>' % c).encode()
        self.send_response(404 if head else 403); self.send_header("Content-Type", "application/xml")
        # (and so do two headers, which the client's errors quote even when no body is read, as for a HEAD request)
        self.send_header("x-amz-request-id", "FAKETOKEN3X"); self.send_header("x-amz-id-2", "FAKESECRET9Z FAKEKEYID7Q")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = _r
    def log_message(self, *a): pass
s = socketserver.TCPServer(("127.0.0.1", 0), H); print(s.server_address[1], flush=True); s.serve_forever()
PYR
  REFUSER=$!; local i; for i in $(seq 50); do [ -s refuser.port ] && break; sleep 0.1; done; }
fakecreds() { printf 'access_key_id=FAKEKEYID7Q\nsecret_access_key=FAKESECRET9Z\ns3_endpoint=http://127.0.0.1:%s\nsession_token=FAKETOKEN3X\n' "$1" > fake.creds; chmod 600 fake.creds; }
# dropper N KIND [SKIP]: a relay in front of the S3 server (DROPPER, its port in dropper.port) that closes the connection on N
# requests of KIND for the volume's HEAD (-1: all) once it has the request, unanswered; SKIP: after that many of them.
# KIND: r (a read, S3's HEAD or GET), g (a GET), w (a write), a (a write that is done, only its answer is lost), s (a GET, but its answer stops one byte before the end and the
# connection stays open), p (a GET of a pack, instead of requests for HEAD), f (a write that the storage refuses, with 403), v (one that is answered with 503, and doesn't get there), t (a write that takes 8 s to get there), o (instead of requests for HEAD: a listing of the index files, a read of a
# snapshot's time, or a folder's registration, each of which takes 5 s to get there), b (only such a registration, and it takes 15 s).
# dropper.seen has one line per request for HEAD: r, g or w (r: S3's HEAD), and "dropped" or "relayed"
dropper() { rm -f dropper.port dropper.seen; touch dropper.seen; python3 - "$1" "$2" "${3:-0}" "$(sed -n 's,^s3_endpoint=http://,,p' "$SBCLOUD_CREDS")" > dropper.port 2>/dev/null <<'PYD' &
import os, re, socket, sys, threading, time
left, kind, skip, up = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), sys.argv[4].strip("/").split(":")
lock, parent = threading.Lock(), os.getppid()
def end(*socks):
    for x in socks:
        try: x.shutdown(socket.SHUT_RDWR)
        except OSError: pass
def back(s, c, stop):
    got = b""
    try:
        while (b := s.recv(65536)):
            if stop.is_set() and kind == "a": break
            if stop.is_set(): # (what came so far, but never the last byte of the answer)
                got += b; head, _, body = got.partition(b"\r\n\r\n")
                size = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
                if body and size and len(body) >= int(size[1]): c.sendall(got[:-1]); return
                continue
            c.sendall(b)
    except OSError: pass
    end(s, c)
def serve(c):
    global left, skip
    s = socket.create_connection((up[0], int(up[1])))
    stop = threading.Event(); threading.Thread(target=back, args=(s, c, stop), daemon=True).start()
    try:
        while (b := c.recv(65536)):
            # (HTTP/1.1: the next request comes only after the last answer, so a request starts what is read)
            m = re.match({"p": rb"(GET) [^ ?]*/data/[0-9a-f/]+[ ?]", "o": rb"(GET|HEAD|PUT) [^ ]*(?:prefix=[^ &]*index|/snapshots/[0-9a-f]{64}|/bases/)", "b": rb"(PUT) [^ ]*/bases/"}.get(kind, rb"(HEAD|GET|PUT) [^ ?]*/HEAD[ ?]"), b)
            if m:
                k = kind if kind in "pob" else {b"HEAD": "r", b"GET": "g", b"PUT": "w"}[m[1]]
                with lock:
                    drop = (k == kind or kind in "rs" and k == "g" or kind in "aftv" and k == "w") and left != 0
                    if drop and skip: skip -= 1; drop = False
                    if drop: left -= 1
                    with open("dropper.seen", "a") as f: f.write("%s %s\n" % (k, "dropped" if drop else "relayed"))
                if drop and kind == "t": time.sleep(8); s.sendall(b); time.sleep(2); break
                elif drop and kind in "ob": time.sleep(5 if kind == "o" else 15)
                elif drop and kind in "fv": c.sendall((b"HTTP/1.1 403 Forbidden\r\n" if kind == "f" else b"HTTP/1.1 503 Service Unavailable\r\n") + b"Content-Length: 0\r\nConnection: close\r\n\r\n"); break
                elif drop and kind in "sa": stop.set()
                elif drop: break
            s.sendall(b)
    except OSError: pass
    end(s, c)
l = socket.create_server(("127.0.0.1", 0)); print(l.getsockname()[1], flush=True); l.settimeout(1)
while os.getppid() == parent: # (and gone when the script is)
    try: c = l.accept()[0]
    except socket.timeout: continue
    c.settimeout(None); threading.Thread(target=serve, args=(c,), daemon=True).start()
PYD
  DROPPER=$!; local i; for i in $(seq 300); do [ -s dropper.port ] && break; sleep 0.1; done; [ -s dropper.port ] || { kill $DROPPER; fail "the relay didn't start"; return 1; }
  sed "s,^s3_endpoint=.*,s3_endpoint=http://127.0.0.1:$(cat dropper.port)," "$SBCLOUD_CREDS" > drop.creds; chmod 600 drop.creds; }
# dropped N KIND SKIP RC COMMAND...: sb-cloud COMMAND through that relay must exit RC
dropped() { local n=$1 k=$2 skip=$3 want=$4 ok=0; shift 4; dropper $n $k $skip || return 1
  SBCLOUD_CREDS=$PWD/drop.creds expect $want $SBH "$@" || ok=1; kill $DROPPER; wait $DROPPER 2>/dev/null; return $ok; }
itemhc1() { # (#1273) a read of HEAD whose connection drops, or that gets no answer, is made again: status, a push, a pull and
            # repair-head work. One that always drops is an error, and a write of HEAD is never repeated: HEAD stays either way
  needhooks || return 1
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "(hc1) needs a local S3 server: skipped"; return 0; }
  local cmd g n k
  # (r: the first request, which asks for its version; g: the second, which reads it)
  for k in r g; do
    echo drop $k > A/drop; rm -rf R
    for cmd in "status" "push A" "pull --to R" "repair-head"; do
      dropped 2 $k 0 0 $cmd || return 1
      [ "$(grep -c dropped dropper.seen)" = 2 ] && grep -q "$k relayed" dropper.seen || { fail "$cmd: not two reads of HEAD ($k) dropped and one answered: $(tr '\n' ' ' < dropper.seen)"; return 1; }
    done
    cmp A/drop R/drop || { fail "the pull with dropped reads differs"; return 1; }
  done
  # (a push that finds nothing changed asks once more whether HEAD is still the same: its last request, after two reads of HEAD)
  dropped 2 r 4 0 push A || return 1
  [ "$(grep -c relayed dropper.seen)" = 5 ] && [ "$(tail -n 3 dropper.seen | tr '\n' ' ')" = "r dropped r dropped r relayed " ] || { fail "an unchanged push: $(tr '\n' ' ' < dropper.seen)"; return 1; }
  # (an answer that stops halfway: read again after 30 s, not after the 10 minutes that a pack may take)
  n=$SECONDS; dropped 1 s 0 0 status || return 1
  n=$((SECONDS - n)); [ $n -ge 29 ] && [ $n -lt 120 ] && [ "$(tr '\n' ' ' < dropper.seen)" = "r relayed g dropped g relayed " ] || { fail "a read of HEAD whose answer stopped took $n s: $(tr '\n' ' ' < dropper.seen)"; return 1; }
  g=$(gen); echo more >> A/drop
  for cmd in "status" "push A" "repair-head"; do
    dropped -1 r 0 1 $cmd || return 1
    # (four tries; a push and repair-head read HEAD twice, at the same time, and may end before the second one has made its four)
    k=8; [ "$cmd" = status ] && k=4
    n=$(grep -c dropped dropper.seen); [ "$n" -ge 4 ] && [ "$n" -le $k ] && ! grep -q "^w" dropper.seen || { fail "$cmd, no read of HEAD answered: $(tr '\n' ' ' < dropper.seen)"; return 1; }
    grep -q "HEAD: .*tries: 4" err.txt || { tail -n 3 err.txt; fail "$cmd doesn't say that HEAD couldn't be read"; return 1; }
  done
  # (its version comes, what it holds never does: four tries of that too, and its version is asked for once)
  dropped -1 g 0 1 status || return 1
  [ "$(tr '\n' ' ' < dropper.seen)" = "r relayed g dropped g dropped g dropped g dropped " ] || { fail "status, HEAD's bytes never came: $(tr '\n' ' ' < dropper.seen)"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "HEAD moved though it couldn't be read"; return 1; }
  dropped -1 w 0 1 push A || return 1
  [ "$(grep -c "^w" dropper.seen)" = 1 ] || { fail "a write of HEAD was repeated: $(tr '\n' ' ' < dropper.seen)"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "HEAD moved by a write that never arrived"; return 1; }
  expect 0 $B push A || return 1; [ "$(gen)" != "$g" ] || { fail "the push after it didn't commit"; return 1; }
  # (a write that was done and whose answer is lost: not written again, and what was pushed is there)
  g=$(gen); echo once > A/once; dropped -1 a 0 1 push A || return 1
  [ "$(grep -c "^w" dropper.seen)" = 1 ] && [ "$(gen)" = $((g + 1)) ] || { fail "a write of HEAD whose answer was lost: generation $g, then $(gen): $(tr '\n' ' ' < dropper.seen)"; return 1; }
  expect 0 $B sync A && rm -rf R && expect 0 $B pull --to R && cmp -s R/once A/once || fail "after a write whose answer was lost, a sync or a pull failed"
}
itempw1() { # a NEW volume's password is at least 8 bytes: init with a 7-byte one refuses and creates nothing
            # (the same name then inits with a long one: "created"), never printing it; a volume made with a short one
            # before the rule (hooks build: SBCLOUD_TEST_SHORT_PASSWORD) still opens with the release binary: init
            # reports it there, and a push and a pull work
  needhooks || return 1
  local v1="$SBCLOUD_NAME-pw1" v2="$SBCLOUD_NAME-pw2" pw="sh0rt7x" rc
  SBCLOUD_NAME=$v1 SBCLOUD_PASSWORD=$pw $B init > pw.out 2> pw.err; rc=$?
  [ $rc != 0 ] && grep -q "at least 8 bytes" pw.err || { fail "(new, short) exit $rc: $(tail -n 2 pw.err | cut -c1-160)"; return 1; }
  grep -q "$pw" pw.out pw.err && { fail "the password was printed"; return 1; }
  SBCLOUD_NAME=$v1 SBCLOUD_PASSWORD=long-enough-pw expect 0 $B init || return 1
  grep -q "repository created" out.txt || { fail "the refused init had created something: $(head -c 200 out.txt)"; return 1; }
  SBCLOUD_NAME=$v2 SBCLOUD_PASSWORD=$pw SBCLOUD_TEST_SHORT_PASSWORD=1 expect 0 $SBH init || return 1
  SBCLOUD_NAME=$v2 SBCLOUD_PASSWORD=$pw expect 0 $B init || return 1
  grep -q "repository already there" out.txt || { fail "(existing, short) init: $(head -c 200 out.txt)"; return 1; }
  SBCLOUD_NAME=$v2 SBCLOUD_PASSWORD=$pw expect 0 $B push A || return 1
  SBCLOUD_NAME=$v2 SBCLOUD_PASSWORD=$pw expect 0 $B pull --to PW2 || return 1
  [ "$(cat PW2/x)" = AAAA ] || { fail "the short-password volume's pull lost x"; return 1; }
  echo "(pw1) a new volume refuses a 7-byte password (nothing created, nothing printed); one made with it still opens"
}

itempw2() { # (#1243 Codex) no race between the existence check and the create can make a volume with a short password:
            # a volume made with one (hooks build: SBCLOUD_TEST_SHORT_PASSWORD), then init with it paused right after
            # the check (SBCLOUD_TEST_PAUSE_AFTER_INIT_CHECK) while the row deletes the config: init writes nothing,
            # says nothing was created, and the config stays gone
  needhooks || return 1
  local v3="$SBCLOUD_NAME-pw3" pw="sh0rt7x" rc pid
  SBCLOUD_NAME=$v3 SBCLOUD_PASSWORD=$pw SBCLOUD_TEST_SHORT_PASSWORD=1 expect 0 $SBH init || return 1
  SBCLOUD_NAME=$v3 s3 get repo/config > /dev/null || { fail "the short-password volume has no config"; return 1; }
  rm -f pause.ready pause.go
  SBCLOUD_NAME=$v3 SBCLOUD_PASSWORD=$pw SBCLOUD_TEST_PAUSE_AFTER_INIT_CHECK=$PWD/pause $SBH init > pw2.out 2> pw2.err & pid=$!
  local i; for i in $(seq 1 300); do [ -e pause.ready ] && break; sleep 0.1; done
  [ -e pause.ready ] || { kill $pid 2>/dev/null; fail "init never reached the pause"; return 1; }
  SBCLOUD_NAME=$v3 s3 delete repo/config || { kill $pid 2>/dev/null; fail "deleting the config failed"; return 1; }
  touch pause.go; wait $pid; rc=$?
  # (the read saw the config: init reports the volume there, exit 0, and never reaches a create)
  [ $rc = 0 ] && grep -q "repository already there" pw2.out || { fail "init after the race: exit $rc: $(cat pw2.out pw2.err | head -c 300)"; return 1; }
  grep -q "repository created" pw2.out && { fail "init created a volume with the short password after the race"; return 1; }
  # (absent exactly: s3 get exits 3 on a 404 only; any other failure is not taken for absence)
  local grc; SBCLOUD_NAME=$v3 s3 get repo/config > /dev/null 2>&1; grc=$?
  [ $grc = 3 ] || { fail "the config after the race: s3 get exit $grc, not 3 (not found)"; return 1; }
  grep -q "$pw" pw2.out pw2.err && { fail "the password was printed"; return 1; }
  echo "(pw2) the config deleted between the check and the create: init created nothing (exit $rc), the config stays gone"
}

itempw3() { # (#1258 Codex) no wording of a create's error makes init report a volume that isn't there: a fresh volume whose
            # create fails (hooks build: SBCLOUD_TEST_INIT_FAIL) with a text quoting rustic's "Config file already exists":
            # init exits non-zero with the error, never "already there", and no config is written
  needhooks || return 1
  local v="$SBCLOUD_NAME-pw4" rc grc
  SBCLOUD_NAME=$v SBCLOUD_TEST_INIT_FAIL="backend diagnostic: Config file already exists for \`$v\`" $SBH init > pw3.out 2> pw3.err; rc=$?
  [ $rc != 0 ] || { fail "init exited 0 after a failed create: $(cat pw3.out | head -c 200)"; return 1; }
  grep -q "already there" pw3.out && { fail "init reported the volume there after a failed create"; return 1; }
  grep -q "Config file already exists" pw3.err || { fail "the create's own error wasn't shown: $(head -c 200 pw3.err)"; return 1; }
  SBCLOUD_NAME=$v s3 get repo/config > /dev/null 2>&1; grc=$?
  [ $grc = 3 ] || { fail "a config is there (s3 get exit $grc, not 3)"; return 1; }
  echo "(pw3) a create failing with a text that quotes rustic's: init exit $rc, its error shown, no 'already there', no config"
}

itempw4() { # (#1258 Codex backlog) another init wins the race: init reads "absent" and is paused right before its create (hooks
            # build: SBCLOUD_TEST_PAUSE_AFTER_INIT_CHECK) while a second init creates the volume; the first one's create
            # then fails, its re-read of the store finds the config, and it says "already there", exit 0; the config is
            # the second init's, byte for byte, and a push works
  needhooks || return 1
  local v="$SBCLOUD_NAME-pw5" rc pid i
  rm -f race.ready race.go
  SBCLOUD_NAME=$v SBCLOUD_TEST_PAUSE_AFTER_INIT_CHECK=$PWD/race $SBH init > pw4.out 2> pw4.err & pid=$!
  for i in $(seq 1 300); do [ -e race.ready ] && break; sleep 0.1; done
  [ -e race.ready ] || { kill $pid 2>/dev/null; fail "init never reached the pause"; return 1; }
  SBCLOUD_NAME=$v expect 0 $B init && grep -q "repository created" out.txt || { touch race.go; wait $pid; fail "the second init didn't create the volume"; return 1; }
  SBCLOUD_NAME=$v s3 get repo/config > config.second || { touch race.go; wait $pid; fail "no config after the second init"; return 1; }
  touch race.go; wait $pid; rc=$?
  [ $rc = 0 ] && grep -q "repository already there" pw4.out || { fail "the init that lost the race: exit $rc: $(cat pw4.out pw4.err | head -c 300)"; return 1; }
  grep -q "repository created" pw4.out && { fail "both inits said they created the volume"; return 1; }
  SBCLOUD_NAME=$v s3 get repo/config > config.after && cmp -s config.second config.after || { fail "the config changed after the race"; return 1; }
  SBCLOUD_NAME=$v expect 0 $B push A || return 1
  echo "(pw4) another init won the race: 'already there', exit 0, its config unchanged, a push works"
}

itemct1() { # (#1008) temporary credentials the endpoint refuses: one clear message per kind (expired or invalid; outside the
  # scope or revoked), exit 1, and none of the token, secret or key id in any output (stdout, stderr, --json, the trace) or
  # any file the run writes
  needhooks || return 1
  local code want rc k
  for code in ExpiredToken AccessDenied; do
    refuser $code; fakecreds "$(cat refuser.port)"
    # (each refusal said as such; when S3's response names why, the matching reason, never the other one)
    case $code in ExpiredToken) wrong="outside the credential's scope";; *) wrong="expired or invalid";; esac
    mkdir -p hc && chmod 700 hc
    # (HEAD reads as missing, so every command goes on to the repository, a missing HEAD's check of snapshots/ included
    #  (#1027), and is refused)
    for spec in "1:status" "1:--json status" "1:init" "1:--json init" "1:push A" "1:--json push A" "1:pull --to R"; do
      local want_rc=${spec%%:*} cmd=${spec#*:}
      HOME=$PWD/hc SBCLOUD_CREDS=$PWD/fake.creds SBCLOUD_TRACE=1 $SBH $cmd > ct.out 2> ct.err; rc=$?
      [ $rc = $want_rc ] || { kill $REFUSER; tail -n 3 ct.err; fail "$cmd against $code exited $rc, wanted $want_rc"; return 1; }
      case $cmd in *init*|*push*|*status*)
        grep -q "credentials were refused" ct.err || { kill $REFUSER; tail -n 3 ct.err; fail "$cmd against $code didn't say the credentials were refused"; return 1; }
        ! grep -q "$wrong" ct.err || { kill $REFUSER; fail "$cmd against $code gave the wrong reason ($wrong)"; return 1; };;
      esac
      for k in FAKETOKEN3X FAKESECRET9Z FAKEKEYID7Q; do
        if grep -rqa "$k" ct.out ct.err hc 2>/dev/null; then kill $REFUSER; fail "$cmd against $code wrote $k ($(grep -rla "$k" ct.out ct.err hc | tr '\n' ' '))"; return 1; fi
      done
    done
    kill $REFUSER; wait $REFUSER 2>/dev/null; rm -rf hc R
    # (every request carried the session token: both S3 clients send it)
    grep -q "other token" refuser.seen && ! grep -q "no-token" refuser.seen \
      || { fail "requests without the session token: $(sort refuser.seen | uniq -c | tr '\n' ' ')"; return 1; }
    rm -f refuser.seen
  done
}
itemct2() { # (#1008) a credential file whose token holds a CR (or a NUL) is refused at load, naming the key and nothing of
  # the value; one others can read draws a warning naming only its path
  printf 'access_key_id=FAKEKEYID7Q\nsecret_access_key=FAKESECRET9Z\ns3_endpoint=https://127.0.0.1:9\nsession_token=FAKE\rTOKEN3X\n' > cr.creds; chmod 600 cr.creds
  SBCLOUD_CREDS=$PWD/cr.creds $B status > ct.out 2> ct.err && { fail "a token with a CR was accepted"; return 1; }
  grep -q "session_token holds a control character" ct.err || { tail -n 3 ct.err; fail "the refusal doesn't name session_token"; return 1; }
  ! grep -qa "TOKEN3X\|FAKESECRET9Z\|FAKEKEYID7Q" ct.out ct.err || { fail "the refusal showed a credential"; return 1; }
  printf 'access_key_id=FAKEKEYID7Q\nsecret_access_key=FAKESECRET9Z\ns3_endpoint=https://127.0.0.1:9\nsession_token=FAKETOKEN3X\n' > open.creds; chmod 644 open.creds
  SBCLOUD_CREDS=$PWD/open.creds $B status > ct.out 2> ct.err
  grep -q "can be read by its group or others" ct.err || { tail -n 3 ct.err; fail "no warning for a credential file others can read"; return 1; }
  ! grep -qa "FAKETOKEN3X\|FAKESECRET9Z\|FAKEKEYID7Q" ct.out ct.err || fail "the warning or error showed a credential"
}
itemct3() { # (#1008) uploads that start failing part-way through a push (as when its temporary credentials expire): the
  # push exits non-zero and HEAD doesn't move; a later push with working ones completes
  needhooks || return 1
  local g; g=$(gen_n) || return 1
  for i in 1 2 3 4 5 6; do head -c 12000000 /dev/urandom > A/big$i; done
  SB_TEST_FAIL_PACK=2 $SBH push A > ct.out 2> ct.err && { fail "a push whose second pack upload failed succeeded"; return 1; }
  [ "$(gen_n)" = "$g" ] || { fail "a failed push moved HEAD ($g -> $(gen_n))"; return 1; }
  expect 0 $B push A || return 1
  [ "$(gen_n)" -gt "$g" ] || fail "the later push didn't commit"
}
itemct4() { # (#1009 Codex) with the library logs on (SBCLOUD_LOG=debug, then trace), no credential appears anywhere: not the
  # request signer's debug lines, nor any refusal's text, on stdout or stderr, plain or --json, before or after the server
  # answers
  needhooks || return 1
  local lvl cmd k
  refuser ExpiredToken; fakecreds "$(cat refuser.port)"; mkdir -p hc && chmod 700 hc
  for lvl in debug trace; do
    for cmd in "status" "--json status" "init" "push A" "ls -r" "--json ls -r" "pull --to R"; do
      HOME=$PWD/hc SBCLOUD_CREDS=$PWD/fake.creds SBCLOUD_LOG=$lvl $SBH $cmd > ct.out 2> ct.err
      for k in FAKETOKEN3X FAKESECRET9Z FAKEKEYID7Q; do
        if grep -qa "$k" ct.out ct.err; then kill $REFUSER; fail "SBCLOUD_LOG=$lvl $cmd wrote $k ($(grep -la "$k" ct.out ct.err | tr '\n' ' '))"; return 1; fi
      done
    done
  done
  grep -q . ct.err || { kill $REFUSER; fail "the logs wrote nothing (is SBCLOUD_LOG still read?)"; return 1; }
  kill $REFUSER; wait $REFUSER 2>/dev/null; rm -rf hc R refuser.seen
}
itempg1() { # (#1007) --progress: JSON lines on stderr (each line one object); a pull's phases include plan and restore, a
  # push's upload and commit; the final line has the exit code, the bytes, and the HEAD it ended with (the new one after a
  # push, the one found on a refusal, exit 3); --json's stdout stays one object; without --progress, no such line
  head -c 20000000 /dev/urandom > A/big && expect 0 $B push A || return 1
  $B --progress --json pull --to C > pg.out 2> pg.err || { tail -n 3 pg.err; fail "the pull failed"; return 1; }
  local got; got=$(python3 - pg.out pg.err <<'PYP'
import json, sys
out = json.load(open(sys.argv[1]))
lines = [json.loads(l) for l in open(sys.argv[2]) if l.startswith("{")]
phases = [l["phase"] for l in lines]
done = lines[-1]
print("plan" in phases, "restore" in phases, done["phase"], done["exit_code"], done["bytes"] >= 20000000,
      done["head"]["generation"] == out["head"]["generation"], done["head"]["snapshot"] == out["head"]["snapshot"])
PYP
)
  [ "$got" = "True True done 0 True True True" ] || { cat pg.err | head -n 20; fail "the pull's progress lines: $got"; return 1; }
  head -c 5000000 /dev/urandom > A/more && $B --progress push A > /dev/null 2> pg.err || { tail -n 3 pg.err; fail "the push failed"; return 1; }
  got=$(python3 -c '
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.startswith("{")]
ph = [l["phase"] for l in lines]; d = lines[-1]
print("upload" in ph, "commit" in ph, d["exit_code"], d["head"]["generation"])' pg.err)
  [ "$got" = "True True 0 $(gen_n)" ] || { head -n 20 pg.err; fail "the push's progress lines: $got (HEAD is $(gen_n))"; return 1; }
  echo s > C/new && $B --progress push C > /dev/null 2> pg.err; local rc=$?
  [ $rc = 3 ] || { tail -n 3 pg.err; fail "a stale push exited $rc"; return 1; }
  got=$(grep '^{' pg.err | tail -n 1 | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["exit_code"], d["head"]["generation"])')
  [ "$got" = "3 $(gen_n)" ] || { fail "the stale push's final line: $got (HEAD is $(gen_n))"; return 1; }
  $B --json pull --to C2 > /dev/null 2> pg.err || return 1
  ! grep -q '^{' pg.err || fail "without --progress, progress lines on stderr: $(head -n 2 pg.err)"
}
itemwq1() { # (#979 Codex 2, whole folder) a new empty directory is a local change for a whole folder's sync too: with
  # HEAD changed meanwhile, the sync merges, and the directory stays (in the folder and in HEAD)
  expect 0 $B pull --to C || return 1
  mkdir C/empty
  echo BBBB > A/x && expect 0 $B push A || return 1
  expect 0 $B sync C || return 1
  [ -d C/empty ] || { fail "the sync removed the new empty directory"; return 1; }
  rm -rf V && expect 0 $B pull --to V || return 1
  [ -d V/empty ] && [ "$(cat V/x)" = BBBB ] || fail "HEAD lacks the empty directory or the other side's change"
}
itemsp2() { # (#913 Codex 2) an older CLI rewrites the folder state without the prefix it doesn't know: the sentinel base
  # alone still marks S, and push --force refuses it
  local g; g=$(gen)
  expect 0 $B pull d --to S || return 1
  python3 - "$(cd S && pwd -P)" "$SBCLOUD_NAME" <<'PY8' || { fail "couldn't drop the prefix"; return 1; }
import json, os, sys
p = os.path.expanduser("~/.sb-cloud/%s.json" % sys.argv[2]); st = json.load(open(p))
assert "prefix" in st[sys.argv[1]]; del st[sys.argv[1]]["prefix"]; json.dump(st, open(p, "w"))
PY8
  $B push S --force >out.txt 2>err.txt && { fail "push --force of a sub-path folder whose prefix an older CLI dropped succeeded"; return 1; }
  grep -q "holds only a sub-path of the volume" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say why"; return 1; }
  [ "$(gen)" = "$g" ] || fail "HEAD moved"
}
itemsp3() { # (#913 Codex 3) the mark is saved before the subtree is written: when it can't be saved, the sub-path pull
  # fails and leaves a whole folder as it was, and a push of that folder afterwards keeps everything in HEAD
  expect 0 $B pull --to S || return 1
  mkdir ~/.sb-cloud/$SBCLOUD_NAME.tmp || { fail "couldn't block the state's temporary file"; return 1; }
  $B pull d --to S >out.txt 2>err.txt; local rc=$?
  rmdir ~/.sb-cloud/$SBCLOUD_NAME.tmp
  [ $rc != 0 ] || { fail "a sub-path pull whose mark couldn't be saved succeeded"; return 1; }
  $B push S >out.txt 2>err.txt   # (whatever it does, HEAD must keep everything)
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/x)" = AAAA ] && [ "$(cat V/z)" = z ] && [ "$(cat V/d/k)" = keep ] || fail "HEAD lost files outside /d"
}
itemsp4() { # (#913 Codex 4) a file or symlink pulled alone marks no folder: a file pulled into a whole folder, a dangling
  # symlink, and a symlink resolving to a whole folder each pull fine and leave that folder pushable
  ln -s nowhere A/dang && ln -s "$(pwd -P)/W" A/lnkW && expect 0 $B push A || return 1
  expect 0 $B pull --to W || return 1
  echo changed > W/x && expect 0 $B pull x --to W || return 1
  [ "$(cat W/x)" = AAAA ] || { fail "pull x --to W didn't restore x's bytes"; return 1; }
  expect 0 $B pull dang --to L1 || return 1
  [ "$(readlink L1)" = nowhere ] || { fail "the dangling symlink came back as $(readlink L1)"; return 1; }
  expect 0 $B pull lnkW --to L2 || return 1
  [ "$(readlink L2)" = "$(pwd -P)/W" ] || { fail "the symlink to W came back as $(readlink L2)"; return 1; }
  echo more > W/new && expect 0 $B push W || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/new)" = more ] && [ "$(cat V/x)" = AAAA ] && [ "$(cat V/d/k)" = keep ] || fail "the push of W lost files"
}
itemsp5() { # (#913 Codex 5) a folder state that can't be read refuses push and sync: it can't show the folder isn't a
  # sub-path one
  [ "$(id -u)" != 0 ] || { echo "(sp5) skipped as root"; return 77; }
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local g; g=$(gen); local st=~/.sb-cloud/$SBCLOUD_NAME.json c ok=0
  expect 0 $B pull d --to S || return 1
  chmod 000 "$st" || { fail "couldn't make the state unreadable"; return 1; }
  for c in "push S --force" "push S" "sync S"; do
    $B $c >out.txt 2>err.txt && { fail "$c succeeded with an unreadable folder state"; ok=1; break; }
  done
  chmod 600 "$st"
  [ $ok = 0 ] || return 1
  [ "$(gen)" = "$g" ] || fail "HEAD moved"
}
itemsp5b() { # (#913 Codex round 2) a damaged folder state (cut short, or one folder's entry not a state) refuses
  # push --force, push --keep-both, sync and status of a sub-path folder, and HEAD doesn't move
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local g; g=$(gen); local st=~/.sb-cloud/$SBCLOUD_NAME.json c how
  expect 0 $B pull d --to S || return 1
  cp "$st" state.good || return 1
  for how in cut entry; do
    case $how in
      cut) head -c 20 state.good > "$st";;
      entry) python3 - "$st" "$(cd S && pwd -P)" <<'PY9' || { fail "couldn't damage S's entry"; return 1; }
import json, sys
st = json.load(open(sys.argv[1])); st[sys.argv[2]] = 5; json.dump(st, open(sys.argv[1], "w"))
PY9
      ;;
    esac
    for c in "push S --force" "push S --keep-both" "sync S" "status S"; do
      $B $c >out.txt 2>err.txt && { cp state.good "$st"; fail "$c succeeded with a damaged folder state ($how)"; return 1; }
    done
    cp state.good "$st"
  done
  [ "$(gen)" = "$g" ] || fail "HEAD moved"
}
itemsp7() { # (#913 Codex round 2) two pulls into one folder at once: a whole pull holds the folder (here, in its proof
  # wait) and a sub-path pull into it refuses, saying another command is working there; S stays a whole folder, and a
  # push of it keeps everything in HEAD
  needhooks || return 1
  local g; g=$(gen)
  SBCLOUD_TEST_HOOK=before-wait:x SBCLOUD_TEST_HOOK_SLEEP_MS=8000 $SBH pull --to S >w.out 2>w.err & local wp=$!
  local i; for i in $(seq 1 600); do [ "$(head -c 4 S/x 2>/dev/null)" = XXXX ] && break; sleep 0.1; done
  [ "$(head -c 4 S/x 2>/dev/null)" = XXXX ] || { wait $wp; tail -n 3 w.err; fail "the whole pull never reached its proof wait"; return 1; }
  # (with --delete it is refused sooner: S is a folder of the whole volume from that pull's first file on)
  $B pull d --to S --delete >out.txt 2>err.txt && { wait $wp; fail "a sub-path pull with --delete into a folder a whole pull was working on succeeded"; return 1; }
  grep -q "S is synced with the whole volume" err.txt || { wait $wp; tail -n 3 err.txt; fail "the refusal with --delete didn't say why"; return 1; }
  $B pull d --to S >out.txt 2>err.txt && { wait $wp; fail "a sub-path pull into a folder a whole pull was working on succeeded"; return 1; }
  grep -q "another sb-cloud command" err.txt || { wait $wp; tail -n 3 err.txt; fail "the refusal didn't say why"; return 1; }
  wait $wp || { tail -n 3 w.err; fail "the whole pull failed"; return 1; }
  [ -e S/z ] && [ -e S/d/k ] || { fail "S isn't whole after the whole pull"; return 1; }
  $B push S >out.txt 2>err.txt   # (whatever it does, HEAD must keep everything)
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/z)" = z ] && [ "$(cat V/d/k)" = keep ] || fail "HEAD lost files"
}
itemsp6() { # (#913 Codex 1) two commands update the folder state at once: a whole pull into W holds after reading the
  # state, and a sub-path pull into S runs meanwhile. S's mark survives W's write: push --force of S sends only /d
  # (#899 part 2), and HEAD keeps everything outside it
  needhooks || return 1
  local g; g=$(gen)
  mkdir -p W && echo ready > W/sig
  SBCLOUD_TEST_HOOK=state-loaded:sig SBCLOUD_TEST_HOOK_SLEEP_MS=4000 $SBH pull --to W >w.out 2>w.err & local wp=$!
  local i; for i in $(seq 1 600); do [ "$(head -c 4 W/sig)" = XXXX ] && break; sleep 0.1; done
  [ "$(head -c 4 W/sig)" = XXXX ] || { wait $wp; tail -n 3 w.err; fail "the whole pull never reached its state write"; return 1; }
  $B pull d --to S >out.txt 2>err.txt || { wait $wp; tail -n 3 err.txt; fail "the sub-path pull failed"; return 1; }
  wait $wp || { tail -n 3 w.err; fail "the whole pull failed"; return 1; }
  echo more > S/new && expect 0 $B push S --force || return 1
  grep -q "into /d" out.txt || { tail -n 3 out.txt; fail "push --force of S didn't push into /d: W's state write dropped S's mark"; return 1; }
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(cat V/x)" = AAAA ] && [ "$(cat V/z)" = z ] && [ "$(cat V/d/new)" = more ] && [ ! -e V/new ] || fail "HEAD lost files outside /d, or S landed at the root"
}
itemsc1() { # (#898) a pull that clearly won't fit refuses before changing anything (free space faked by the hook; the
  # plan is made dry, so not even a folder is made):
  # a whole pull, sync's pull side, and a sub-path pull; a plan says so; enough space passes; --no-space-check proceeds;
  # the margin refuses 5 bytes into 7 free (a small pull needs twice its size) and passes 5 into 10
  needhooks || return 1
  head -c 3000000 /dev/urandom > A/big && expect 0 $B push A || return 1
  mkdir C
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH pull --to C >out.txt 2>err.txt && { fail "a pull of about 3 MB into 1 MB of free space succeeded"; return 1; }
  grep -q "this pull needs about" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say why"; return 1; }
  [ -z "$(ls -A C)" ] || { fail "the refused pull made $(ls -A C | tr '\n' ' ')"; return 1; }
  [ -z "$(ls ~/.sb-cloud/index/"$SBCLOUD_NAME"-* 2>/dev/null)" ] || { fail "the refused pull made a local index"; return 1; }
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH sync C >out.txt 2>err.txt && { fail "a sync pulling about 3 MB into 1 MB of free space succeeded"; return 1; }
  grep -q "this pull needs about" err.txt || { tail -n 3 err.txt; fail "sync's refusal didn't say why"; return 1; }
  [ -z "$(ls -A C)" ] || { fail "the refused sync made $(ls -A C | tr '\n' ' ')"; return 1; }
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH pull --to C --plan >out.txt 2>err.txt || { tail -n 3 err.txt; fail "a plan that wouldn't fit failed"; return 1; }
  grep -q "would be refused" out.txt || { tail -n 3 out.txt; fail "the plan didn't say the pull would be refused"; return 1; }
  [ -z "$(find C -type f)" ] || { fail "the plan wrote a file"; return 1; }
  SBCLOUD_TEST_FREE_BYTES=100000000 $SBH pull --to D >out.txt 2>err.txt || { tail -n 3 err.txt; fail "a pull with enough space failed"; return 1; }
  cmp -s A/big D/big || { fail "the pull with enough space differs"; return 1; }
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH --no-space-check pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "--no-space-check didn't proceed"; return 1; }
  cmp -s A/big C/big || { fail "the --no-space-check pull differs"; return 1; }
  # (a sub-path pull of d, whose one file is 5 bytes)
  SBCLOUD_TEST_FREE_BYTES=7 $SBH pull d --to S >out.txt 2>err.txt && { fail "5 bytes into 7 free passed (no check on a sub-path pull, or no margin)"; return 1; }
  [ -z "$(ls -A S 2>/dev/null)" ] || { fail "the refused sub-path pull made $(ls -A S | tr '\n' ' ')"; return 1; }
  SBCLOUD_TEST_FREE_BYTES=10 $SBH pull d --to S >out.txt 2>err.txt || { tail -n 3 err.txt; fail "5 bytes into 10 free was refused"; return 1; }
  [ "$(cat S/k)" = keep ] || fail "the sub-path pull with enough space didn't restore k"
}
itemsc2() { # (#969) a --delete pull refused for space removes nothing: the folder's own files and folders that HEAD
  # doesn't have are still there (the planner would have removed them before the plan's size was known), no file was
  # written, and the refusal is the early one; with --no-space-check the pull goes on and removes them
  needhooks || return 1
  expect 0 $B pull --to C --delete || return 1
  echo extra > C/extra.txt && mkdir -p C/sub && echo s > C/sub/f
  head -c 3000000 /dev/urandom > A/big && expect 0 $B push A || return 1
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH pull --to C --delete >out.txt 2>err.txt && { fail "a --delete pull of about 3 MB into 1 MB of free space succeeded"; return 1; }
  grep -q "this pull needs about" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say why"; return 1; }
  [ "$(cat C/extra.txt 2>/dev/null)" = extra ] && [ "$(cat C/sub/f 2>/dev/null)" = s ] || { fail "the refused --delete pull removed the folder's own files"; return 1; }
  [ ! -e C/big ] || { fail "the refused pull wrote big"; return 1; }
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH --no-space-check pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "--no-space-check didn't proceed"; return 1; }
  [ ! -e C/extra.txt ] && [ ! -e C/sub ] && cmp -s A/big C/big || fail "the --no-space-check --delete pull didn't take HEAD"
}
itemsc3() { # (#968 Codex) the case no size-and-mtime estimate covers: the folder's own extras, and a file whose bytes
  # differ from HEAD's with its size and mtime kept. A --delete pull that must rewrite it can't fit: refused before
  # anything changes, extras intact (the plan is exact and dry; its changes are made only once it fits)
  needhooks || return 1
  head -c 3000000 /dev/urandom > A/big && touch -d "2 hours ago" A/big && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  echo extra > C/extra.txt && mkdir -p C/sub && echo s > C/sub/f
  python3 -c 'import os,sys
p=sys.argv[1]; st=os.stat(p)
with open(p,"r+b") as f: f.write(os.urandom(4096))
os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))' C/big || { fail "couldn't change big in place"; return 1; }
  local sum; sum=$(cksum < C/big)
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH pull --to C --delete >out.txt 2>err.txt && { fail "a --delete pull that must rewrite 3 MB into 1 MB of free space succeeded"; return 1; }
  grep -q "this pull needs about" err.txt || { tail -n 3 err.txt; fail "the refusal didn't say why"; return 1; }
  [ "$(cat C/extra.txt 2>/dev/null)" = extra ] && [ "$(cat C/sub/f 2>/dev/null)" = s ] || { fail "the refused --delete pull removed the folder's own files"; return 1; }
  [ "$(cksum < C/big)" = "$sum" ] || fail "the refused pull changed big"
}
# (a folder's shape: each path with its type, and a file's hash or a symlink's target, for comparing two folders)
shape() { python3 -c 'import hashlib,os,sys
r=sys.argv[1]; out=[]
for d,ds,fs in os.walk(r):
    for n in ds+fs:
        p=os.path.join(d,n); rel=os.path.relpath(p,r)
        if os.path.islink(p): out.append(rel+" link "+os.readlink(p))
        elif os.path.isdir(p): out.append(rel+" dir")
        else: out.append(rel+" file "+hashlib.sha256(open(p,"rb").read()).hexdigest())
print("\n".join(sorted(out)))' "$1"; }
itemsc4() { # (#968 Codex round 2) a folder's directory replaced by a symlink to a local folder that holds an equal file:
  # the pull that puts the directory back restores that file into it, not 'already there' through the symlink it removes.
  # On a whole plain pull, a whole fast pull, a sub-path pull, and the restore after a keep-both merge (pull_snapshot)
  mkdir -p A/t/d && echo keep > A/t/d/k && expect 0 $B push A || return 1
  local c bad=""
  for c in plain fast; do
    rm -rf "C$c" && expect 0 $B pull --to "C$c" --delete || return 1
    rm -rf "C$c/d" && mkdir "C$c/shared" && echo keep > "C$c/shared/k" && ln -s shared "C$c/d"
    if [ $c = plain ]; then expect 0 $B pull --to "C$c" --delete || return 1; else expect 0 $B $FAST pull --to "C$c" --delete || return 1; fi
    [ -d "C$c/d" ] && [ ! -L "C$c/d" ] && [ "$(cat "C$c/d/k" 2>/dev/null)" = keep ] && [ ! -e "C$c/shared" ] \
      || bad="$bad $c"
  done
  rm -rf S && expect 0 $B pull t --to S || return 1
  rm -rf S/d && mkdir S/shared && echo keep > S/shared/k && ln -s shared S/d
  expect 0 $B pull t --to S --delete || return 1
  [ -d S/d ] && [ ! -L S/d ] && [ "$(cat S/d/k 2>/dev/null)" = keep ] && [ ! -e S/shared ] || bad="$bad sub-path"
  # (keep-both: HEAD's d/k changes to 'new'; the folder's d becomes a symlink to shared/, whose k is 'new' too. Whatever
  #  the merge keeps, the folder must end up exactly as a fresh pull of the new HEAD)
  rm -rf M && expect 0 $B pull --to M --delete || return 1
  echo new > A/d/k && expect 0 $B push A || return 1
  rm -rf M/d && mkdir M/shared && echo new > M/shared/k && ln -s shared M/d
  expect 0 $B push M --keep-both || return 1
  rm -rf V && expect 0 $B pull --to V || return 1
  [ "$(shape M)" = "$(shape V)" ] || bad="$bad keep-both"
  [ -z "$bad" ] || fail "d/k wasn't restored beneath the replaced symlink on:$bad"
}
itemsc5() { # (#968 Codex round 3) on a case-folding filesystem, the snapshot's d/k opens the folder's extra d/K, which a
  # --delete pull removes: k must not count as already there. Simulated with a hard link (one inode, two names), so
  # what's checked is the pull's own count: k isn't taken as unchanged or verified. Whole plain, whole fast, sub-path
  mkdir -p A/t/d && echo keep > A/t/d/k && expect 0 $B push A || return 1
  sccounts() { python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["restore_files"]; print(f["unchanged"] + f["verified"])' "$1"; }
  local c bad=""
  for c in plain fast; do
    rm -rf "C$c" && expect 0 $B pull --to "C$c" --delete || return 1
    ln "C$c/d/k" "C$c/d/K" || return 1
    if [ $c = plain ]; then $B --json pull --to "C$c" --delete >p.json 2>err.txt; else $B $FAST --json pull --to "C$c" --delete >p.json 2>err.txt; fi || { tail -n 3 err.txt; fail "($c) the pull failed"; return 1; }
    # (x, z and t/d/k are already there; d/k isn't, once its alias K is removed)
    [ "$(sccounts p.json)" = 3 ] || bad="$bad $c(unchanged+verified=$(sccounts p.json))"
    [ "$(cat "C$c/d/k")" = keep ] && [ ! -e "C$c/d/K" ] || bad="$bad $c(state)"
  done
  rm -rf S && expect 0 $B pull t --to S || return 1
  ln S/d/k S/d/K || return 1
  $B --json pull t --to S --delete >p.json 2>err.txt || { tail -n 3 err.txt; fail "(sub-path) the pull failed"; return 1; }
  [ "$(sccounts p.json)" = 0 ] || bad="$bad sub-path(unchanged+verified=$(sccounts p.json))"
  [ "$(cat S/d/k)" = keep ] && [ ! -e S/d/K ] || bad="$bad sub-path(state)"
  [ -z "$bad" ] || fail "d/k was taken as already there through the alias the pull removes:$bad"
}
itemsc6() { # (#968) the other name order: on a case-folding filesystem the snapshot's u/K is planned before the folder's
  # extra u/k, which is the same file; once the walk schedules k for removal, K must be restored, not taken as there.
  # Simulated with a hard link; what's checked is the pull's own count. Whole plain, whole fast, sub-path
  mkdir -p A/u && echo keep > A/u/K && expect 0 $B push A || return 1
  sccounts() { python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["restore_files"]; print(f["unchanged"] + f["verified"])' "$1"; }
  local c bad=""
  for c in plain fast; do
    rm -rf "C$c" && expect 0 $B pull --to "C$c" --delete || return 1
    ln "C$c/u/K" "C$c/u/k" || return 1
    if [ $c = plain ]; then $B --json pull --to "C$c" --delete >p.json 2>err.txt; else $B $FAST --json pull --to "C$c" --delete >p.json 2>err.txt; fi || { tail -n 3 err.txt; fail "($c) the pull failed"; return 1; }
    # (x, z and d/k are already there; u/K isn't, once its alias k is removed)
    [ "$(sccounts p.json)" = 3 ] || bad="$bad $c(unchanged+verified=$(sccounts p.json))"
    [ "$(cat "C$c/u/K")" = keep ] && [ ! -e "C$c/u/k" ] || bad="$bad $c(state)"
  done
  rm -rf S && expect 0 $B pull u --to S || return 1
  ln S/K S/k || return 1
  $B --json pull u --to S --delete >p.json 2>err.txt || { tail -n 3 err.txt; fail "(sub-path) the pull failed"; return 1; }
  [ "$(sccounts p.json)" = 0 ] || bad="$bad sub-path(unchanged+verified=$(sccounts p.json))"
  [ "$(cat S/K)" = keep ] && [ ! -e S/k ] || bad="$bad sub-path(state)"
  [ -z "$bad" ] || fail "u/K was taken as already there through the alias the pull removes later:$bad"
}
itemsc7() { # (#968 Codex round 5) a partial match against a file the pull removes: the snapshot's 9 MiB w/K matches the
  # folder's file in every chunk but the last, and that file is also the extra w/k the pull removes (one file on a
  # case-folding filesystem; a hard link here). No chunk may be taken from it: the pull writes all 9 MiB and its space
  # check counts them, so with 5 MiB free it refuses before anything changes. Whole plain, whole fast, sub-path
  needhooks || return 1
  mkdir -p A/w && head -c 9437184 /dev/urandom > A/w/K && expect 0 $B push A || return 1
  local size=9437184 c bad=""
  alias_it() { python3 -c 'import os,sys
p=sys.argv[1]
with open(p,"r+b") as f:
    f.seek(-1, 2); b=f.read(1); f.seek(-1, 2); f.write(bytes([b[0]^0xff]))' "$1/K" && ln "$1/K" "$1/k"; }
  bytes_of() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["restore_bytes"])' "$1"; }
  for c in plain fast sub; do
    local d="C$c" from="" to="--to C$c" fl=""
    [ $c = fast ] && fl="$FAST"
    if [ $c = sub ]; then rm -rf "$d" && expect 0 $B pull w --to "$d" || return 1; from=w; else rm -rf "$d" && expect 0 $B pull --to "$d" --delete || return 1; d="$d/w"; fi
    alias_it "$d" || return 1
    SBCLOUD_TEST_FREE_BYTES=5242880 $SBH $fl pull $from $to --delete >out.txt 2>err.txt && bad="$bad $c(5MiB-free-accepted)"
    [ -e "$d/k" ] || bad="$bad $c(refusal-removed-k)"
    $B $fl --json pull $from $to --delete >p.json 2>err.txt || { tail -n 3 err.txt; fail "($c) the pull failed"; return 1; }
    [ "$(bytes_of p.json)" -ge $size ] || bad="$bad $c(restore_bytes=$(bytes_of p.json))"
    cmp -s A/w/K "$d/K" && [ ! -e "$d/k" ] || bad="$bad $c(state)"
  done
  [ -z "$bad" ] || fail "chunks were taken from the file the pull removes:$bad"
}
itemp8() { # (#914) a clock probe whose exclusive create fails (a file is already at its name) leaves that file alone:
  # the probe's name is fixed by the hook, and a person's file waits there in the state directory and in the folder
  needhooks || return 1
  local HOME; ownhome || { fail "couldn't make the row's HOME"; return 1; }
  expect 0 $B pull --to C --delete || return 1
  local n=.sb-cloud-clock-1-00000000cafebabe
  mkdir -p ~/.sb-cloud && echo mine > ~/.sb-cloud/$n && echo mine > C/$n
  SBCLOUD_TEST_PROBE_NAME=$n $SBH pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  [ "$(cat ~/.sb-cloud/$n 2>/dev/null)" = mine ] || { fail "the file at the probe's name in the state directory was removed"; return 1; }
  [ "$(cat C/$n 2>/dev/null)" = mine ] || fail "the file at the probe's name in the folder was removed"
}
itemp9() { # (#903) cleanup re-checks the very file right before the unlink, against one handle on its directory: a file
  # renamed over a leftover probe after the checks (by the hook) is kept
  needhooks || return 1
  local HOME; ownhome || { fail "couldn't make the row's HOME"; return 1; }
  expect 0 $B pull --to C --delete || return 1
  SBCLOUD_TEST_PROBE_KEEP=1 $SBH pull --to C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  local p; p=$(leftover_probe); [ -n "$p" ] || { fail "no leftover probe"; return 1; }
  echo mine > "$p.swap"
  SBCLOUD_TEST_PROBE_AGE_0=1 SBCLOUD_TEST_PROBE_SWAP=1 $SBH sync C >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the sync failed"; return 1; }
  [ "$(cat "$p" 2>/dev/null)" = mine ] || fail "a file renamed over the probe between the checks and the unlink was removed"
}
itemp10() { # (#973) the state directory's probes/ replaced by a symlink to another folder: nothing there is touched (an
  # hour-old notes.txt stays), and pulls and syncs still work (without a clock probe, every verified file is read back)
  local HOME; ownhome || { fail "couldn't make the row's HOME"; return 1; }
  expect 0 $B pull --to C --delete || return 1
  mkdir X && echo notes > X/notes.txt && touch -d "1 hour ago" X/notes.txt
  rm -rf ~/.sb-cloud/probes && ln -s "$(pwd -P)/X" ~/.sb-cloud/probes
  expect 0 $B pull --to C --delete || return 1
  echo more > C/more && expect 0 $B sync C || return 1
  [ "$(cat X/notes.txt 2>/dev/null)" = notes ] || fail "a file in the folder probes/ points to was removed"
}
itemp11() { # (#973) an hour-old FIFO in probes/ is left alone and never opened: a pull doesn't block on it
  local HOME; ownhome || { fail "couldn't make the row's HOME"; return 1; }
  expect 0 $B pull --to C --delete || return 1
  mkdir -p ~/.sb-cloud/probes && mkfifo ~/.sb-cloud/probes/ff && touch -h -d "1 hour ago" ~/.sb-cloud/probes/ff
  timeout -k 5 60 $B pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed or blocked on the FIFO"; return 1; }
  [ -p ~/.sb-cloud/probes/ff ] || fail "the FIFO was removed"
}
itemp12() { # (#973 SEC) a probes/ that others can write to is not used: an hour-old file in it stays, and pulls and
  # syncs still work
  local HOME; ownhome || { fail "couldn't make the row's HOME"; return 1; }
  expect 0 $B pull --to C --delete || return 1
  mkdir -p ~/.sb-cloud/probes && chmod 0777 ~/.sb-cloud/probes
  echo notes > ~/.sb-cloud/probes/notes.txt && touch -d "1 hour ago" ~/.sb-cloud/probes/notes.txt
  expect 0 $B pull --to C --delete || return 1
  echo more > C/more && expect 0 $B sync C || return 1
  [ "$(cat ~/.sb-cloud/probes/notes.txt 2>/dev/null)" = notes ] || fail "a file in a probes/ others can write to was removed"
}
itemv8() { # (#877 Codex item 3) the read-back's record is stamped on the filesystem's clock: with this machine's clock
  # 10 s behind the filesystem's, files a pull wrote still get records that vouch, so the no-op sync after it is proven
  # unchanged (a record stamped on this machine's clock would be 10 s too early to vouch for anything)
  needhooks || return 1
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  SBCLOUD_TEST_CLOCK_OFFSET_MS=-10000 $SBH $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  [ "$(syncj)" = True ] || fail "a pull's records, stamped with a clock 10 s behind the filesystem's, didn't vouch"
}
itemx1f() { # as x1, with the second pull a fast pull
  X1_PULL=$FAST itemx1
}
itemx2() { # (#887) an extended attribute's value changed at the source (draft to final, mtime kept): the pull sets the
  # new value, and the next backup keeps it
  python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.xdg.tags", b"draft")' A/x 2>/dev/null \
    || { echo "(user extended attributes unsupported here: x2 skipped)"; return 77; }
  local m=$(( $(date +%s) - 7200 ))
  touch -d @$m A/x && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.xdg.tags", b"final")' A/x && touch -d @$m A/x
  echo w > A/w && expect 0 $B push A || return 1
  expect 0 $B ${X1_PULL:-} pull --to C --delete || return 1
  local v; v=$(python3 -c 'import os,sys; print(os.getxattr(sys.argv[1], "user.xdg.tags").decode())' C/x)
  [ "$v" = final ] || { fail "a ${X1_PULL:-plain} pull kept the old tag value ($v)"; return 1; }
  echo u > C/u && expect 0 $B sync C || return 1
  rm -rf D && expect 0 $B pull --to D || return 1
  v=$(python3 -c 'import os,sys; print(os.getxattr(sys.argv[1], "user.xdg.tags").decode())' D/x)
  [ "$v" = final ] || fail "the backup after the pull reverted the tag's value ($v)"
}
itemx2f() { # as x2, with the second pull a fast pull
  X1_PULL=$FAST itemx2
}
itemv3() { # (#824, b) a verified file edited during the proof's wait (50 ms in): kept
  needhooks || return 1
  WANT_READBACK=1 verified_edit SBCLOUD_TEST_HOOK=before-wait:x SBCLOUD_TEST_HOOK_DELAY_MS=50
}
itemp4() { # (#823) under the usual login umask 0002, a fresh state directory is made private (0700), so a plain pull keeps
  # its local index and the plain sync after it pushes nothing; its own HOME, since the harness refuses a shared one
  ( export HOME="$PWD/home" SBCLOUD_NAME="$SBCLOUD_NAME-h"; mkdir -p "$HOME"; umask 0002
    expect 0 $B init && expect 0 $B push A || exit 1
    [ "$(stat -c %a "$HOME/.sb-cloud")" = 700 ] || { fail "the state directory was made $(stat -c %a "$HOME/.sb-cloud"), not 700"; exit 1; }
    # (and one an older CLI left open to the group is made private again before the pull opens its index)
    chmod 775 "$HOME/.sb-cloud" || exit 1
    expect 0 $B pull --to C --delete || exit 1
    [ "$(stat -c %a "$HOME/.sb-cloud")" = 700 ] || { fail "an existing 775 state directory wasn't made private"; exit 1; }
    expect 0 $B status C || exit 1
    grep -q " 0 changed" out.txt || { tail -n 3 out.txt; fail "after a plain pull under umask 0002, status sees changes"; exit 1; }
    g=$(gen_n) || exit 1
    expect 0 $B sync C || exit 1
    g2=$(gen_n) || exit 1
    [ "$g2" = "$g" ] || { fail "a plain sync after a plain pull under umask 0002 pushed (generation $g -> $g2)"; exit 1; }
  )
}
itemp1() { # (#823) a damaged local index: a plain pull completes (the index is dropped), and the plain sync after it
  # neither loses nor invents changes
  manyfiles; expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  damage interior || { fail "couldn't damage the index"; return 1; }
  echo r2999-new > A/r2999 && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || { tail -n 3 err.txt; fail "a plain pull into a folder with a damaged index failed"; return 1; }
  [ "$(cat C/r2999)" = r2999-new ] || { fail "the plain pull didn't bring the change"; return 1; }
  expect 0 $B sync C || return 1
  expect 0 $B cat r2999 || return 1; [ "$(cat out.txt)" = r2999-new ] || fail "HEAD lost the change"
}
itemp2() { # (#823) a pulled symlink, untouched: a plain pull then a plain sync pushes nothing
  ln -s x A/l && expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  local g g2; g=$(gen_n) || return 1
  expect 0 $B sync C || return 1
  g2=$(gen_n) || return 1
  [ "$g2" = "$g" ] || { $B status C | tail -n 2; fail "a plain sync after a plain pull pushed an untouched symlink (generation $g -> $g2)"; }
}
itemp3() { # (#823) an equal empty file already in the folder before its first plain pull: the plain sync after it pushes
  # nothing (the file is proved and recorded, not dropped)
  : > A/e && expect 0 $B push A || return 1
  mkdir -p C && : > C/e
  expect 0 $B pull --to C --delete || return 1
  local g g2; g=$(gen_n) || return 1
  expect 0 $B sync C || return 1
  g2=$(gen_n) || return 1
  [ "$g2" = "$g" ] || { $B status C | tail -n 2; fail "a plain sync after a plain pull pushed a pre-existing equal empty file (generation $g -> $g2)"; }
}
itemi19b() { # (#804) as i19, but the whole local index removed (the .db, -wal and -shm all gone): the old stamp
  # must not stand in, so an edit keeping size and mtime is read and kept
  touch -d "2 hours ago" A/x && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  local m; m=$(mt C/x); printf 'XXXX\n' > C/x; python3 -c 'import os,sys;os.utime(sys.argv[1],ns=(int(sys.argv[2]),int(sys.argv[2])))' C/x "$m"
  # (the stamp an older CLI's fast pull saved, after this edit)
  python3 - "$SBCLOUD_NAME" "$(cd C && pwd -P)" <<'PY' || { fail "couldn't write the old stamp"; return 1; }
import json,os,sys,glob,datetime
n = 0
for f in glob.glob(os.path.expanduser("~/.sb-cloud/**/%s.json" % sys.argv[1]), recursive=True):
    st = json.load(open(f))
    if sys.argv[2] in st:
        st[sys.argv[2]]["restored_before"] = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        st[sys.argv[2]].pop("state_version", None)  # (an older CLI wrote no version)
        json.dump(st, open(f, "w")); n += 1
sys.exit(0 if n else 1)
PY
  sleep 3
  local f; f=$(ixfile); [ -n "$f" ] || { fail "no local index"; return 1; }
  rm -f "$f" "$f-wal" "$f-shm"
  edit_kept
}
itemi10() { # a file whose bytes don't match after the restore wrote it (changed before its record) gets no row
  needhooks || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  echo TTTT > A/x; expect 0 $B push A || return 1
  SBCLOUD_TEST_HOOK=before-stat:x $SBH $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  [ "$(hasrow x)" = no ] || { fail "a file that didn't match its node was recorded"; return 1; }
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(cat C/x)" = TTTT ] || fail "the next pull trusted the unmatched file"
}
itemi11() { # a file changed between the two stats gets no row
  needhooks || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  echo TTTT > A/x; expect 0 $B push A || return 1
  SBCLOUD_TEST_HOOK=between-stats:x $SBH $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  [ "$(hasrow x)" = no ] || fail "a file changed between its two stats was recorded"
}
itemi12() { # a trusted file changed before its record is written (trusted, but no longer proved) gets no row
  needhooks || return 1
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(hasrow d/k)" = yes ] || { fail "the first pull didn't record d/k"; return 1; }
  SBCLOUD_TEST_HOOK=after-trust:d/k $SBH $FAST pull --to C --delete >out.txt 2>err.txt || { tail -n 3 err.txt; fail "the pull failed"; return 1; }
  [ "$(hasrow d/k)" = no ] || { fail "a trusted file changed before its record was recorded"; return 1; }
  expect 0 $B $FAST pull --to C --delete || return 1
  [ "$(cat C/d/k)" = keep ] || fail "the next pull trusted the changed file"
}

# ---- index levels (#683): each command opens the level it needs, and the ids level still deduplicates
itemd1() { # a second push of the same bytes (mtimes moved) adds no data: the ids level knows the stored blobs
  touch -d @1500000000 A/x A/d/k A/z
  $B --json push A > push.json 2>push.err || { tail -n 3 push.err; fail "the push failed"; return 1; }
  local c; c=$(python3 -c 'import json,sys;m=json.load(open(sys.argv[1]))["summary"];print(m["data_blobs"], m["data_added_files"], m["files_changed"])' push.json)
  read -r blobs bytes changed <<< "$c"
  [ "$changed" -ge 3 ] || { fail "the push didn't see the files as changed ($c)"; return 1; }
  [ "$blobs" = 0 ] && [ "$bytes" = 0 ] || fail "a push of known bytes added data: $blobs blobs, $bytes bytes"
}
itemrs1() { # restore of a regular file failed ("isn't a usable node"): restore brings back its exact bytes
  printf 'abc' > A/r && printf '\000\001two\n' > A/d/b && expect 0 $B push A || return 1
  expect 0 $B rm r || return 1; expect 0 $B rm d || return 1
  expect 0 $B restore r || return 1
  expect 0 $B cat r || return 1; cmp -s out.txt A/r || { fail "restore r: cat gives other bytes"; return 1; }
  expect 0 $B restore d || return 1
  expect 0 $B cat d/b || return 1; cmp -s out.txt A/d/b || { fail "restore d: cat d/b gives other bytes"; return 1; }
  expect 0 $B pull --to P || return 1; cmp -s P/r A/r && cmp -s P/d/b A/d/b && cmp -s P/d/k A/d/k || fail "a pull after the restores differs"
}

itemo1() { # a failed final write (file size limit, SIGXFSZ ignored) exited 0 with truncated JSON: now non-zero
  # (stderr goes to a pipe, not a regular file: the size limit applies to every regular-file write, and a refused
  #  stderr write would fail the command whatever its exit-code logic does, #778)
  local f rc
  for f in "--json ls" "--json ls -r" "--json status"; do
    rc=$( ( trap '' XFSZ; ulimit -f 0; exec $B $f > o1.json ) 2>&1 >/dev/null | cat > o1.err; echo "${PIPESTATUS[0]}" )
    [ "$rc" != 0 ] || { fail "$f into a full file exited 0 (wrote $(wc -c < o1.json) bytes)"; return 1; }
    grep -q "panicked" o1.err && { fail "$f panicked writing its message: $(head -n 2 o1.err)"; return 1; }
  done
  rc=$( ( trap '' XFSZ; ulimit -f 0; exec $B ls -r > o1.txt ) 2>&1 >/dev/null | cat > o1.err; echo "${PIPESTATUS[0]}" )
  [ "$rc" != 0 ] || fail "ls -r into a full file exited 0"
}

itemlv1() { # each command opens the index once, at its level (SBCLOUD_TRACE)
  expect 0 $B pull --to P || return 1
  level() { SBCLOUD_TRACE=1 "$@" >/dev/null 2>trace.txt || true; grep -o "index loaded at [A-Za-z]*" trace.txt | sed 's/index loaded at //' | tr '\n' ' ' | sed 's/ $//'; }
  local bad=""
  # (restore with no path only lists the Trash: no index at all)
  for spec in "Trees:ls" "Trees:ls -r" "Trees:log" "Trees:diff HEAD HEAD" ":restore" "Trees:rm x --plan" \
              "Ids:status A" "Ids:push A" "Full:cat x" "Full:pull --to P" "Full:sync P"; do
    local want=${spec%%:*} cmd=${spec#*:} got
    got=$(level $B $cmd)
    [ "$got" = "$want" ] || bad="$bad [$cmd: $got, wanted $want]"
  done
  # (restore of a path: its plan reads trees only, and the restore itself opens the index once, in full, #775)
  expect 0 $B rm x || return 1
  for spec in "Trees:restore x --plan" "Full:restore x"; do
    local want=${spec%%:*} cmd=${spec#*:} got
    got=$(level $B $cmd)
    [ "$got" = "$want" ] || bad="$bad [$cmd: $got, wanted $want]"
  done
  [ -z "$bad" ] || fail "levels:$bad"
}

itemnc1() { # (#1050) a push with no change commits nothing: exit 0, unchanged in --json, HEAD's generation and the
            # snapshot count as they were; a change still commits; --force with no change commits nothing either
  local g n0; g=$(gen)
  n0=$($B --json log -n 1000 | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["log"]))') || { fail "log failed"; return 1; }
  $B --json push A > nc.json 2> nc.err || { tail -n 3 nc.err; fail "a push with no change failed"; return 1; }
  python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("unchanged") is True else 1)' nc.json \
    || { fail "no unchanged:true in --json: $(head -c 300 nc.json)"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "a push with no change moved HEAD ($g -> $(gen))"; return 1; }
  expect 0 $B push A --force || return 1
  [ "$(gen)" = "$g" ] || { fail "push --force with no change moved HEAD"; return 1; }
  [ "$($B --json log -n 1000 | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["log"]))')" = "$n0" ] || { fail "the history grew"; return 1; }
  # (a file that can't be read is no "nothing changed", though it is all that changed: a new one, and one HEAD has)
  if [ "$(id -u)" != 0 ]; then
    local f; echo s > A/secret
    for f in secret x; do
      chmod 000 A/$f; $B --json push A > nc.json 2> nc.err; local rc=$?; chmod 644 A/$f
      [ $rc = 1 ] && [ "$(report_rows nc.json unreadable)" = "$f permission" ] && ! grep -q '"unchanged"' nc.json && [ "$(gen)" = "$g" ] || { fail "a push with only $f unreadable exited $rc: $(head -c 300 nc.json)"; return 1; }
      rm -f A/secret
    done
  fi
  echo y >> A/x && expect 0 $B push A || return 1
  [ "$(gen)" -gt "$g" ] || fail "a push with a change didn't commit"
}

itemnc2() { # (#1051 Codex) a push with no change that races another client's commit: HEAD moved while it checked, so
            # it is stale (exit 3, not unchanged), and HEAD is the other client's
  needhooks || return 1
  mkdir B && expect 0 $B pull --to B || return 1
  local g; g=$(gen)
  # (A's no-change push pauses after its backup found nothing changed; B commits meanwhile)
  SBCLOUD_TEST_HOOK=push-unchanged:no-such-file SBCLOUD_TEST_HOOK_SLEEP_MS=6000 $SBH --json push A > nc.json 2> nc.err &
  local ap=$! rc
  sleep 2; echo b > B/b && expect 0 $B push B || { wait $ap; return 1; }
  wait $ap; rc=$?
  [ $rc = 3 ] || { tail -n 3 nc.err; fail "the racing no-change push exited $rc, wanted 3 ($(head -c 200 nc.json))"; return 1; }
  [ "$(jget nc.json stale_reason)" = moved ] || { fail "stale_reason is '$(jget nc.json stale_reason)', wanted moved"; return 1; }
  [ "$(gen)" = $((g + 1)) ] || fail "HEAD isn't B's commit"
}

itemnc4() { # a file newly over the size limit changes HEAD's record, not its tree (HEAD's version is kept): the push commits,
            # and HEAD says so; the same push again commits nothing (unchanged) and still reports the file
  local g; head -c 300000 /dev/urandom > A/big; backdate A/big; expect 0 $B push A || return 1; g=$(gen)
  expect 0 $B push A || return 1; [ "$(gen)" = "$g" ] || { fail "a push with no change moved HEAD"; return 1; }
  $B --json push A --skip-larger-than 256K > nc.json 2> nc.err || { tail -n 3 nc.err; fail "the skipping push failed"; return 1; }
  [ "$(gen)" = $((g + 1)) ] || { fail "a push whose skipped files changed committed nothing"; return 1; }
  $B --json push A --skip-larger-than 256K > nc.json 2> nc.err || { tail -n 3 nc.err; fail "the second skipping push failed"; return 1; }
  [ "$(gen)" = $((g + 1)) ] || { fail "the same push again moved HEAD"; return 1; }
  python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); sys.exit(0 if v.get("unchanged") is True and v.get("skipped_total") == 1 else 1)' nc.json \
    || { fail "the unchanged push doesn't report the file it skipped: $(head -c 300 nc.json)"; return 1; }
}

itemnc3() { # (#1051 Codex) a push with no change still registers its folder's base (the time refreshed, the record
            # written again if gone), and one whose HEAD names a snapshot no longer in the volume is a HEAD problem
            # (exit 5), even with the local cache still holding that snapshot
  local reg t0 t1 snap rc
  reg=$(s3 list bases/ | awk '{print $1}' | head -n 1)
  [ -n "$reg" ] || { fail "no base registered after the setup's push"; return 1; }
  t0=$(s3 get "$reg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["time"])')
  sleep 2
  expect 0 $B push A || return 1
  t1=$(s3 get "$reg" | python3 -c 'import json,sys; print(json.load(sys.stdin)["time"])')
  [ "$t1" -gt "$t0" ] || { fail "an unchanged push left the base registration's time at $t0"; return 1; }
  s3 delete "$reg" || return 1
  expect 0 $B push A || return 1
  s3 get "$reg" > /dev/null || { fail "an unchanged push didn't register its base again after it was removed"; return 1; }
  # (HEAD's snapshot removed from the volume after a log filled the local cache)
  expect 0 $B log || return 1
  snap=$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')
  s3 delete "repo/snapshots/$snap" || return 1
  $B --json push A > nc.json 2> nc.err; rc=$?
  [ $rc = 5 ] || { tail -n 3 nc.err; fail "an unchanged push with HEAD's snapshot gone exited $rc, wanted 5: $(head -c 200 nc.json)"; return 1; }
  grep -q '"error": *"head"' nc.json || { fail "no error \"head\": $(head -c 200 nc.json)"; return 1; }
}

# ---------- repair-head and exit 5 (#1011) ----------
# (a minimal S3 client for the volume's own objects: get, put, delete and list one key or prefix under the volume,
#  credentials read from the file, never printed; plain HTTP only for a loopback endpoint)
cat > "$ROOT/s3.py" <<'PY'
import datetime, hashlib, hmac, http.client, os, re, sys, urllib.parse
creds = {}
for line in open(os.environ["SBCLOUD_CREDS"]):
    m = re.match(r"\s*([A-Za-z0-9_]+)\s*[:=]\s*(.*?)\s*$", line)
    if m: creds[m.group(1)] = m.group(2).strip("\"'")
ep = creds["s3_endpoint"]; ep = ep if "://" in ep else "https://" + ep
u = urllib.parse.urlparse(ep); host, bucket = u.netloc, os.environ["SBCLOUD_BUCKET"]
plain = u.scheme == "http" and u.hostname == "127.0.0.1"
vol = "vols/%s/" % os.environ["SBCLOUD_NAME"]
def q(s): return urllib.parse.quote(s, safe="-_.~")
def req(method, key, query=None, body=b"", ok404=False):
    path = "/%s/%s" % (bucket, urllib.parse.quote(key, safe="/-_.~")) if key else "/%s" % bucket
    cq = "&".join("%s=%s" % (q(k), q(v)) for k, v in sorted((query or {}).items()))
    now = datetime.datetime.now(datetime.timezone.utc); amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    ph = hashlib.sha256(body).hexdigest()
    h = {"host": host, "x-amz-date": amz, "x-amz-content-sha256": ph}
    if "session_token" in creds and creds["session_token"]: h["x-amz-security-token"] = creds["session_token"]
    names = sorted(h)
    canon = "\n".join([method, path, cq, "".join("%s:%s\n" % (n, h[n]) for n in names), ";".join(names), ph])
    scope = "%s/auto/s3/aws4_request" % day
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + creds["secret_access_key"]).encode()
    for part in (day, "auto", "s3", "aws4_request"): k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    h["Authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (creds["access_key_id"], scope, ";".join(names), sig)
    c = (http.client.HTTPConnection if plain else http.client.HTTPSConnection)(host, timeout=60)
    c.request(method, path + ("?" + cq if cq else ""), body=body, headers=h)
    r = c.getresponse(); data = r.read()
    if r.status == 404 and ok404: return None
    if r.status >= 300: sys.exit("%s %s: HTTP %d" % (method, key[len(vol):], r.status))
    return data
def listing(prefix):
    out, tok = [], None
    while True:
        qs = {"list-type": "2", "prefix": prefix}
        if tok: qs["continuation-token"] = tok
        x = req("GET", "", qs).decode()
        out += re.findall(r"<Key>(.*?)</Key>.*?<Size>(\d+)</Size>", x, re.S)
        m = re.search(r"<NextContinuationToken>(.*?)</NextContinuationToken>", x)
        if not m: return sorted(out)
        tok = m.group(1)
cmd, key = sys.argv[1], vol + sys.argv[2]
if cmd == "get":
    d = req("GET", key, ok404=True)
    if d is None: sys.exit(3)
    sys.stdout.buffer.write(d)
elif cmd == "put": req("PUT", key, body=open(sys.argv[3], "rb").read())
elif cmd == "delete": req("DELETE", key)
elif cmd == "list":
    for k, n in listing(key): print(k[len(vol):], n)
PY
s3() { python3 -I "$ROOT/s3.py" "$@"; }
headsnap() { $B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"]["snapshot"])'; }
jget() { python3 -c 'import json,sys
v=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): v=v.get(k) if isinstance(v,dict) else v[int(k)] if isinstance(v,list) and k.isdigit() and int(k)<len(v) else None
print("" if v is None else v)' "$@"; }
# (--json output $1 has no stale_reason at all: not null, not empty)
noreason() { python3 -I -c 'import json,sys; sys.exit("stale_reason" in json.load(open(sys.argv[1])))' "$1"; }
sethead() { printf '%s' "$1" > head.new && s3 put HEAD head.new; }
# (HEAD's bytes are what they were: a dry run, a refusal or an exit 5 wrote nothing)
same_head() { s3 get HEAD > head.now 2>/dev/null; cmp -s head.now "$1"; }
# (the commands that read HEAD all stop with exit 5, writing nothing)
all_exit5() {
  local c
  for c in "ls" "status" "status A" "log" "push A" "sync A" "pull --to P5"; do
    $B $c >out.txt 2>err.txt; local rc=$?
    [ $rc = 5 ] || { tail -n 3 err.txt; fail "$c exited $rc on $1, wanted 5"; return 1; }
    grep -q "repair-head" err.txt || { fail "$c on $1 doesn't say what to run"; return 1; }
  done
  # (a folder that isn't there isn't made)
  for c in "sync new5/nested" "sync new5/nested --plan"; do
    $B $c > out.txt 2> err.txt; local rc=$?
    [ $rc = 5 ] && [ ! -e new5 ] || { tail -n 3 err.txt; fail "$c exited $rc on $1, wanted 5 and no folder made"; return 1; }
  done
  $B --json ls > ls5.json 2>/dev/null
  [ "$(jget ls5.json error)" = head ] || { fail "--json ls on $1 lacks error: head"; return 1; }
  # (a push that is stale as well, its folder's base being another version: the HEAD problem alone is reported)
  $B --json push A > ls5.json 2>/dev/null
  [ "$(jget ls5.json error)" = head ] && noreason ls5.json || { fail "--json push on $1: error $(jget ls5.json error), stale_reason '$(jget ls5.json stale_reason)'"; return 1; }
}

itemrh1() { # a HEAD of garbage: every command exits 5; repair-head is a dry run; --apply moves HEAD to the newest
  echo two > A/two && expect 0 $B push A || return 1
  local s2 g2; s2=$(headsnap) && g2=$(gen) || { fail "status failed"; return 1; }
  sethead 'not json at all' && cp head.new head.bad || { fail "writing HEAD failed"; return 1; }
  all_exit5 "a HEAD of garbage" || return 1
  same_head head.bad || { fail "a command wrote HEAD while it was broken"; return 1; }
  $B --json repair-head > rh.json 2>rh.err || { tail -n 3 rh.err; fail "the dry run failed"; return 1; }
  [ "$(jget rh.json chosen.snapshot)" = "$s2" ] || { fail "the dry run chose $(jget rh.json chosen.snapshot), not $s2"; return 1; }
  [ "$(jget rh.json verify)" = full ] && [ "$(jget rh.json head_found.state)" = unreadable ] && [ "$(jget rh.json applied)" = False ] \
    || { fail "the dry run's JSON: $(head -c 300 rh.json)"; return 1; }
  same_head head.bad || { fail "the dry run wrote HEAD"; return 1; }
  expect 0 $B repair-head --apply || return 1
  [ "$(headsnap)" = "$s2" ] || { fail "HEAD isn't $s2 after the repair"; return 1; }
  [ "$(gen)" -gt "$g2" ] || { fail "the repaired HEAD's generation $(gen) isn't above $g2"; return 1; }
  expect 0 $B sync A || return 1; grep -q "up to date" out.txt || { fail "the folder isn't up to date after the repair: $(cat out.txt)"; return 1; }
  # (HEAD now verifies: nothing to repair, nothing written)
  s3 get HEAD > head.ok || { fail "reading HEAD failed"; return 1; }
  expect 0 $B repair-head --apply || return 1
  grep -q "nothing to repair" out.txt && same_head head.ok || fail "a repair of a good HEAD wrote it"
}

itemrh2() { # HEAD naming a snapshot the volume doesn't have: exit 5. A person chooses, since what it held isn't known (#1272); the
            # repair's generation is above the broken one's
  echo two > A/two && expect 0 $B push A || return 1
  local s2 g; s2=$(headsnap) || { fail "status failed"; return 1; }
  for g in 3 7; do
    # (with HEAD's index list, as every HEAD this CLI writes has one)
    sethead "$(s3 get HEAD | python3 -c 'import json,sys;h=json.load(sys.stdin);print(json.dumps({"snapshot":"f"*64,"generation":int(sys.argv[1]),"host":"x","time":1,"index":h["index"]}))' $g)" && cp head.new head.bad || { fail "writing HEAD failed"; return 1; }
    [ $g = 7 ] || all_exit5 "a HEAD naming an absent snapshot" || return 1
    expect 1 $B --json repair-head && expect 1 $B --json repair-head --apply && same_head head.bad || { fail "with HEAD's snapshot gone, a repair chose by itself"; return 1; }
    [ "$(jget out.txt head_found.state)" = absent-snapshot ] && [ "$(jget out.txt choose_from.0.snapshot)" = "$s2" ] && grep -q "generation $g that isn't in the volume" err.txt || { fail "generation $g: the repair says HEAD is $(jget out.txt head_found.state), or doesn't say why it stopped"; return 1; }
    expect 0 $B repair-head --apply --snapshot "$s2" && [ "$(headsnap)" = "$s2" ] && [ "$(gen)" = $((g + 1)) ] || { fail "after --snapshot HEAD is $(headsnap) generation $(gen), wanted $s2 generation $((g + 1))"; return 1; }
  done
}

itemrh3() { # HEAD deleted while the volume has snapshots: a push exits 5 instead of starting a new history
  echo two > A/two && expect 0 $B push A || return 1
  local s2; s2=$(headsnap) || { fail "status failed"; return 1; }
  s3 delete HEAD || { fail "deleting HEAD failed"; return 1; }
  echo three > A/three
  expect 5 $B push A || return 1
  s3 get HEAD > /dev/null 2>&1; [ $? = 3 ] || { fail "the refused push wrote a HEAD"; return 1; }
  expect 0 $B repair-head --apply || return 1
  [ "$(headsnap)" = "$s2" ] && [ "$(gen)" = 3 ] || { fail "after the repair HEAD is $(headsnap) generation $(gen), wanted $s2 generation 3"; return 1; }
  expect 0 $B push A || return 1
  expect 0 $B cat three && [ "$(cat out.txt)" = three ] || fail "the push after the repair didn't reach HEAD"
}

# (the packs a push adds: data/ before and after)
packs() { s3 list repo/data/ | sort; }
# (interrupt a push of A at the upload of its tree pack, until it has left new packs beyond pb.txt; landed.txt lists
#  them. $1: the tree pack's place among the uploads, which must not depend on where the chunks fall (#1235): 4 after
#  new99 (a data pack ends at 34 to 43 MB, so its 99 MB are always exactly 3 data packs), 2 for up to 30 MB of new data.
#  The tree pack's failure doesn't cancel the data packs in flight before it in every case: up to 5 tries)
new99() { local i; for i in 1 2 3 4 5 6; do head -c 16500000 /dev/urandom > "A/$1$i"; done; packs > pb.txt; }
interrupted() {
  local t
  for t in 1 2 3 4 5; do
    SB_TEST_FAIL_PACK=$1 $SBH push A > out.txt 2> err.txt && { fail "a push whose upload $1 failed succeeded"; return 1; }
    sleep 2; comm -13 pb.txt <(packs) > landed.txt
    [ -s landed.txt ] && { echo "(interrupted push) try $t left $(awk '{printf "%s ", $2}' landed.txt)bytes"; return 0; }
  done
  fail "5 interrupted pushes stored no pack"; return 1
}
# (a person chooses: the dry run and --apply stop, say WHY ($2), write nothing and list ID ($1) first; then it is taken by name)
person_takes() {
  s3 get HEAD > head.was 2> /dev/null; local c
  for c in "repair-head" "repair-head --apply"; do
    $B --json $c > rh.json 2> rh.err && { fail "$c took $(jget rh.json chosen.snapshot) by itself"; return 1; }
    [ "$(jget rh.json choose_from.0.snapshot)" = "$1" ] && grep -q "$2" rh.err && same_head head.was || { tail -n 2 rh.err; fail "$c doesn't list $1 first, doesn't say '$2', or wrote HEAD"; return 1; }
  done
  expect 0 $B repair-head --apply --snapshot "$1" && [ "$(headsnap)" = "$1" ] || { fail "the version named wasn't taken"; return 1; }
}
itemrh4() { # the last version's packs gone: it is rejected (both verify levels), and the one before is offered, not taken
  local s1; s1=$(headsnap) || { fail "status failed"; return 1; }
  packs > p0.txt || { fail "listing packs failed"; return 1; }
  head -c 300000 /dev/urandom > A/big && expect 0 $B push A || return 1
  local s2; s2=$(headsnap)
  packs > p1.txt; comm -13 p0.txt p1.txt | cut -d' ' -f1 > new.txt
  [ -s new.txt ] || { fail "the push added no pack"; return 1; }
  while read -r k; do s3 delete "$k" || { fail "deleting a pack failed"; return 1; }; done < new.txt
  sethead 'garbage' || return 1
  local v
  for v in full index; do
    $B --json repair-head --verify=$v > rh.json 2>rh.err; [ $? = 1 ] && [ "$(jget rh.json choose_from.0.snapshot)" = "$s1" ] || { tail -n 3 rh.err; fail "the $v dry run doesn't stop and list $s1"; return 1; }
    python3 -c 'import json,sys
r=json.load(open(sys.argv[1]))["rejected"]
sys.exit(0 if any(c["snapshot"]==sys.argv[2] and c.get("reason")=="missing-data" and any("missing" in p for p in c["problems"]) for c in r) else 1)' rh.json "$s2" \
      || { fail "the $v dry run doesn't reject $s2 for its missing packs"; return 1; }
  done
  expect 1 $B repair-head --apply && grep -q "rejected ${s2:0:8}" out.txt || { fail "the text output doesn't name the rejected snapshot"; return 1; }
  person_takes "$s1" "named last, ${s2:0:8}, fails" || return 1
  expect 0 $B pull --to P || return 1
  [ ! -e P/big ] && cmp -s P/x A/x || fail "the repaired HEAD doesn't pull as the earlier snapshot"
}

itemrh5() { # a byte flipped in the newest snapshot's data pack (same size): the full verify rejects it, the index one doesn't
  local s1; s1=$(headsnap) || { fail "status failed"; return 1; }
  packs > p0.txt || { fail "listing packs failed"; return 1; }
  head -c 300000 /dev/urandom > A/big && expect 0 $B push A || return 1
  local s2; s2=$(headsnap)
  packs > p1.txt
  # (the largest new pack holds big's data)
  local k; k=$(comm -13 p0.txt p1.txt | sort -k2 -n | tail -n 1 | cut -d' ' -f1)
  [ -n "$k" ] || { fail "the push added no pack"; return 1; }
  s3 get "$k" > pack.bin && cp pack.bin pack.good && python3 -c 'import sys
b=bytearray(open(sys.argv[1],"rb").read()); b[len(b)//3]^=1; open(sys.argv[1],"wb").write(b)' pack.bin && s3 put "$k" pack.bin \
    || { fail "flipping a byte of the pack failed"; return 1; }
  sethead 'garbage' || return 1
  $B --json repair-head --verify=index > rh.json 2>rh.err || { tail -n 3 rh.err; fail "the index dry run failed"; return 1; }
  [ "$(jget rh.json chosen.snapshot)" = "$s2" ] || { fail "the index verify chose $(jget rh.json chosen.snapshot), not $s2 (its packs are all present)"; return 1; }
  # (--apply at the index level chooses the corrupt snapshot too, but its verify before the compare-and-swap is always
  #  full, against exactly the list it would publish: refused, nothing published, HEAD as it was)
  cp head.new bad.head; stored > st0.txt || return 1
  $B --json repair-head --apply --verify=index > ix.json 2> /dev/null; local rc=$?
  [ $rc = 1 ] && [ "$(jget ix.json error)" = index-damaged ] && [ "$(jget ix.json applied)" = False ] || { fail "an --apply whose verify before its write fails: exit $rc, error $(jget ix.json error)"; return 1; }
  cmp -s bad.head <(s3 get HEAD) || { fail "the refused --apply wrote HEAD"; return 1; }
  cmp -s st0.txt <(stored) || { fail "the refused --apply wrote or deleted a stored file: $(diff st0.txt <(stored) | head -3)"; return 1; }
  echo "(rh5) --apply --verify=index: exit $rc, $(jget ix.json error); HEAD unchanged; $(wc -l < st0.txt) index, pack and snapshot files unchanged (sha256 of the listing $(sha256sum < st0.txt | cut -c1-16) before and after)"
  person_takes "$s1" "named last, ${s2:0:8}, fails" || return 1
  # (HEAD went back to a version, by a repair, and that fails: the later one that it left is offered as well, and the one between is named)
  local s3 s4; rm A/big; echo 3 > A/f3 && expect 0 $B push A --force && s3=$(headsnap) && echo 4 > A/f4 && expect 0 $B push A && s4=$(headsnap) || return 1
  s3 put "$k" pack.good && expect 0 $B repair-head --apply --snapshot "$s2" && s3 put "$k" pack.bin && sethead garbage && expect 1 $B --json repair-head || return 1
  [ "$(for i in 0 1; do jget out.txt choose_from.$i.snapshot; done | xargs) $(jget out.txt choose_more.0.snapshot)" = "$s1 $s4 $s3" ] || { grep -v '^{' err.txt | tail -n 12; fail "the later versions ($s4, then $s3) aren't listed beside $s1, for $s2: $(jget out.txt choose_more.0.snapshot) $(tr -d '\n' < out.txt | head -c 1500)"; return 1; }
}

# (the base registry record naming snapshot $1)
base_record() { local k; for k in $(s3 list bases/ | cut -d' ' -f1); do s3 get "$k" | grep -q "$1" && echo "$k"; done; }
itemrh6() { # two snapshots at one depth (a push made on an older HEAD): the one a folder registered wins; with neither
            # registered, the choice is refused until --snapshot names one
  mkdir B && expect 0 $B pull --to B || return 1
  s3 get HEAD > head.s1 || { fail "reading HEAD failed"; return 1; }
  echo a > A/a && expect 0 $B push A || return 1
  local sa; sa=$(headsnap)
  # (HEAD put back to the first snapshot, so B's push is a second child of it: the shape a push that lost the race
  #  for HEAD leaves)
  s3 put HEAD head.s1 || return 1
  echo b > B/b && expect 0 $B push B || return 1
  local sb; sb=$(headsnap)
  [ "$sa" != "$sb" ] || { fail "the two pushes made one snapshot"; return 1; }
  local ra rb; ra=$(base_record "$sa"); rb=$(base_record "$sb")
  [ -n "$ra" ] && [ -n "$rb" ] || { fail "no base records for the two snapshots"; return 1; }
  s3 delete "$rb" || return 1
  sethead garbage && cp head.new head.bad || return 1
  expect 0 $B --json repair-head || return 1
  [ "$(jget out.txt chosen.snapshot)" = "$sa" ] || { fail "with only $sa registered, the dry run chose $(jget out.txt chosen.snapshot)"; return 1; }
  s3 delete "$ra" || return 1
  expect 1 $B repair-head --apply || return 1
  grep -q "ambiguous" err.txt && grep -q "$sa" err.txt && grep -q "$sb" err.txt \
    || { fail "the refusal doesn't name both candidates as ambiguous: $(cat err.txt)"; return 1; }
  same_head head.bad || { fail "the refused repair wrote HEAD"; return 1; }
  expect 0 $B repair-head --apply --snapshot "${sb:0:12}" || return 1
  [ "$(headsnap)" = "$sb" ] || fail "--snapshot didn't set HEAD to $sb"
}

itemrg1() { # two snapshots at one depth, both recorded as HEAD's: the later one is chosen. A failed read of the newer's
            # registration never lets the older win: the dry run and --apply stop with read-failed (exit 1), nothing
            # rejected, HEAD as it was
  needhooks || return 1
  mkdir B && expect 0 $B pull --to B || return 1
  s3 get HEAD > head.s1 || { fail "reading HEAD failed"; return 1; }
  echo a > A/a && expect 0 $B push A || return 1
  local sa sb rb c rc; sa=$(headsnap)
  # (HEAD goes back by a repair, so B's push is of a later generation)
  expect 0 $B repair-head --apply --snapshot "$(python3 -c 'import json; print(json.load(open("head.s1"))["snapshot"])')" || return 1
  sleep 1; echo b > B/b && expect 0 $B push B || return 1
  sb=$(headsnap)
  rb=$(base_record "$sb"); [ -n "$(base_record "$sa")" ] && [ -n "$rb" ] || { fail "no base records for the two snapshots"; return 1; }
  sethead garbage && cp head.new head.bad || return 1
  expect 0 $B --json repair-head || return 1
  [ "$(jget out.txt chosen.snapshot)" = "$sb" ] || { fail "with both registered, the dry run chose $(jget out.txt chosen.snapshot), not the newer $sb"; return 1; }
  # (--apply first: unprotected, it would publish the older leaf; then the dry run)
  for c in "repair-head --apply" "repair-head"; do
    SBCLOUD_TEST_FAIL_BASE_READ="${rb##*/}" $SBH --json $c > rg.json 2> rg.err; rc=$?
    [ $rc = 1 ] && [ "$(jget rg.json error)" = read-failed ] || { fail "$c with the newer's registration unreadable: exit $rc, error $(jget rg.json error), applied $(jget rg.json applied), chosen $(jget rg.json chosen.snapshot) (older $sa, newer $sb)"; return 1; }
    [ "$(jget rg.json rejected)" = "" ] || [ "$(jget rg.json rejected)" = "[]" ] || { fail "$c rejected a candidate"; return 1; }
    same_head head.bad || { fail "$c wrote HEAD"; return 1; }
  done
  echo "(rg1) the newer's registration unreadable: dry run and --apply read-failed, HEAD unchanged; readable: $sb chosen"
}

itemrg2() { # rg1's two recorded leaves, the newer's record overwritten with bytes that aren't JSON: --apply and the
            # dry run stop (exit 1), say so and list both, HEAD as it was; the one a person names is taken
  mkdir B && expect 0 $B pull --to B || return 1
  s3 get HEAD > head.s1 || { fail "reading HEAD failed"; return 1; }
  echo a > A/a && expect 0 $B push A || return 1
  local sa sb rb c rc; sa=$(headsnap)
  s3 put HEAD head.s1 || return 1
  sleep 1; echo b > B/b && expect 0 $B push B || return 1
  sb=$(headsnap); rb=$(base_record "$sb"); [ -n "$rb" ] || { fail "no base record for the newer snapshot"; return 1; }
  printf '{' > corrupt.json && s3 put "$rb" corrupt.json || return 1
  sethead garbage && cp head.new head.bad || return 1
  for c in "repair-head --apply" "repair-head"; do
    $B --json $c > rg.json 2> rg.err; rc=$?
    [ $rc = 1 ] && grep -q "can't be read ($rb)" rg.err && [ -z "$(jget rg.json chosen.snapshot)" ] && grep -q "$sa" rg.json && grep -q "$sb" rg.json || { cat rg.err; fail "$c with the newer's record corrupt: exit $rc, error $(jget rg.json error), applied $(jget rg.json applied), chosen $(jget rg.json chosen.snapshot) (older $sa, newer $sb)"; return 1; }
    same_head head.bad || { fail "$c wrote HEAD"; return 1; }
  done
  expect 0 $B repair-head --apply --snapshot "$sb" && [ "$(headsnap)" = "$sb" ] || fail "the version named wasn't taken"
}

itemrg3() { # retention left a gap in HEAD's history: the versions above it damaged, the kept one below it is offered,
             # since the forgotten list says what they were made from
  needhooks || return 1
  local i s2 k; echo 2 > A/f2 && expect 0 $B push A && s2=$(headsnap) && expect 0 $B pull --to B || return 1
  echo 3 > A/f3 && expect 0 $B push A && sleep 1.1 || return 1
  packs > p0.txt; for i in 4 5; do echo $i > A/f$i && expect 0 $B push A && sleep 1.1 || return 1; done; packs > p1.txt
  expect 0 $SBH forget "$SBCLOUD_NAME" --keep-last 2 --apply && [ "$(snapids | wc -l)" = 3 ] && snapids | grep -q "$s2" || { fail "the forget didn't leave the last two and the folder's base: $(snapids | cut -c1-8 | xargs)"; return 1; }
  # (an older client's record of that folder doesn't say when its base was HEAD: it is below the gap in the history of the last one, so
  #  that one is taken without asking)
  k=$(for k in $(s3 list bases/ | cut -d' ' -f1); do s3 get "$k" | grep -q "$s2" && echo "$k"; done | head -n 1); [ -n "$k" ] || { fail "the folder has no record"; return 1; }
  s3 get "$k" | python3 -c 'import json,sys; v=json.load(sys.stdin); v.pop("head", 0); v.pop("v", 0); print(json.dumps(v))' > rec && s3 put "$k" rec && i=$(headsnap) || return 1
  sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$i" ] || { fail "below the gap, a folder's base counts as a later version"; return 1; }
  for k in $(comm -13 p0.txt p1.txt | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  sethead garbage && expect 1 $B --json repair-head && [ "$(jget out.txt choose_from.0.snapshot)" = "$s2" ] && [ "$(python3 -c 'import json; print(len(json.load(open("out.txt"))["rejected"]))')" = 2 ] || { fail "the dry run: $(tail -n 2 err.txt)"; return 1; }
  person_takes "$s2" "fails verification" && expect 0 $B pull --to Q && diff -r B Q > /dev/null || fail "the repair didn't take the version below the gap"
}

itemrh7() { # HEAD moved by another writer between repair-head's read and its write (garbage HEAD, then a missing
            # one): --apply exits 3, writes nothing, and HEAD is still the other writer's
  needhooks || return 1
  echo two > A/two && expect 0 $B push A || return 1
  s3 get HEAD > racer.head || { fail "reading HEAD failed"; return 1; }
  local how
  for how in garbage missing; do
    case $how in garbage) sethead garbage || return 1;; missing) s3 delete HEAD || return 1;; esac
    SBCLOUD_TEST_HOOK=repair-before-cas:$PWD/racer.head $SBH --json repair-head --apply > rh.json 2> rh.err; local rc=$?
    [ $rc = 3 ] || { tail -n 3 rh.err; fail "with HEAD $how and moved meanwhile, --apply exited $rc, wanted 3"; return 1; }
    [ "$(jget rh.json applied)" = False ] && [ "$(jget rh.json error)" = stale ] || { fail "with HEAD $how: $(head -c 300 rh.json)"; return 1; }
    same_head racer.head || { fail "with HEAD $how, the repair overwrote the other writer's HEAD"; return 1; }
    # (nothing says that this repair may have moved HEAD: the next one doesn't ask about it, #1272)
    s3 get LAST_EDIT | python3 -c 'import json,sys; sys.exit(bool(json.load(sys.stdin).get("next")))' || { fail "with HEAD $how, the repair that didn't move HEAD left its intent"; return 1; }
  done
}

itemrn1() { # (#1272) the version of an rm, a restore or a repair is known to have been HEAD: repair-head takes it. With no
            # record of it (an older client's rm) it can't be told from a push that never became HEAD: --apply and the
            # dry run stop, HEAD as it was, and list it and the version before with their files and bytes; --snapshot
            # takes either
  local s1 s2 v c rc; echo two > A/two && expect 0 $B push A || return 1; s1=$(headsnap)
  for v in "rm two" "restore two"; do
    expect 0 $B $v && s2=$(headsnap) && sethead garbage || return 1
    expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s2" ] || { fail "the repair after $v didn't take its version"; return 1; }
  done
  expect 0 $B sync A && s1=$(headsnap) && expect 0 $B rm two && s2=$(headsnap) && s3 delete LAST_EDIT && sethead garbage && cp head.new head.bad || return 1
  for c in "repair-head" "repair-head --apply" "repair-head --verify=index"; do
    $B --json $c > rh.json 2> rh.err; rc=$?
    [ $rc = 1 ] && same_head head.bad || { fail "$c with no record of the rm exited $rc, or wrote HEAD"; return 1; }
    python3 - "$s2" "$s1" rh.json $(find A ! -type d | wc -l) $(find A -type f -printf '%s\n' | paste -sd+ | bc) <<'PY' || { head -c 900 rh.json; fail "$c doesn't list the two versions"; return 1; }
import json,sys
v=json.load(open(sys.argv[3])); a,b=v["choose_from"]
assert [a["snapshot"],b["snapshot"]]==sys.argv[1:3] and a["generation"] is None and b["generation"]>1
files,size=map(int,sys.argv[4:])
assert (b["files"],b["bytes"],a["files"],a["bytes"])==(files,size,files-1,size-4) and a["time"]>0 and v["applied"] is False, (a,b)
assert v["ambiguous"]==[b] and not v.get("chosen"), v
PY
  done
  $B repair-head > rh.txt 2> rh.err; grep "$s1" rh.txt | grep -q "file(s).*HEAD named it, generation" && grep "$s2" rh.txt | grep -q "not known" && grep -q -- "--snapshot" rh.err \
    || { cat rh.txt; fail "the text doesn't list both, or doesn't name --snapshot"; return 1; }
  expect 0 $B repair-head --apply --snapshot "$s2" && [ "$(headsnap)" = "$s2" ] || { fail "--snapshot didn't take the newest"; return 1; }
  # (what a person chose is known from then on: a HEAD that breaks again right after)
  sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s2" ] || { fail "a second repair didn't take the version chosen before"; return 1; }
  expect 0 $B repair-head --apply --snapshot "$s1" && [ "$(headsnap)" = "$s1" ] \
    || { fail "--snapshot doesn't take the one it names"; return 1; }
  # (a record that can't be read may name a later version)
  echo '{"snap' > rec && s3 put LAST_EDIT rec && sethead garbage && cp head.new head.bad || return 1
  expect 1 $B repair-head --apply && same_head head.bad && grep -q "can't be read" err.txt || { fail "with a damaged record, the repair wrote HEAD or doesn't say why it stopped"; return 1; }
  expect 0 $B repair-head --apply --snapshot "$s1" && sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s1" ] || fail "the choice didn't replace the damaged record"
}

# (a push of folder $1 killed when its snapshot is saved and HEAD isn't moved: $left)
leftover() {
  local pid i; snapids > n0; rm -f pause.*
  SBCLOUD_TEST_PAUSE_AFTER_BACKUP=$PWD/pause $SBH push "$1" > left.txt 2>&1 & pid=$!
  for i in $(seq 1 300); do [ -e pause.ready ] && break; sleep 0.1; done
  kill -9 $pid; wait $pid 2> /dev/null; [ -e pause.ready ] || { tail -n 3 left.txt; fail "the push of $1 never reached the pause"; return 1; }
  left=$(snapids | comm -13 n0 -); [ -n "$left" ] || { fail "the killed push of $1 left no snapshot"; return 1; }
}
# (a repair killed: it leaves the volume's lease, which would hold off the next one until it runs out)
killed_repair() { kill -9 $1; wait $1 2> /dev/null; s3 get prune.lock > /dev/null || { fail "the repair didn't hold the lease"; return 1; }; s3 delete prune.lock; }
itemrn2() { # (#1272) what a push killed after its backup leaves, one deeper than HEAD. A sub-path folder's has only that
            # folder's files: never chosen, nor taken when named. A whole folder's can't be told from a version whose record
            # is missing: a person chooses, and isn't asked about the same one again
  needhooks || return 1
  local s1 left; expect 0 $B pull d --to S && s1=$(headsnap) || return 1
  echo more > S/more; leftover S && [ "$(headsnap)" = "$s1" ] && sethead garbage && cp head.new head.bad || return 1
  expect 1 $B repair-head --apply --snapshot "$left" && same_head head.bad && grep -q "sub-path folder's own backup" err.txt || { fail "a sub-path folder's backup was taken as HEAD"; return 1; }
  $B --json repair-head --apply > rh.json 2> rh.err && [ "$(headsnap)" = "$s1" ] && [ "$(jget rh.json part_snapshots)" = 1 ] || { tail -n 3 rh.err; fail "after a killed sub-path push the repair didn't take HEAD's version"; return 1; }
  # (HEAD's new list has the index file of that backup too)
  expect 0 $B pull --rev "$left" --to look && [ "$(find look -name more -exec cat {} +)" = more ] || { fail "a sub-path folder's backup can't be read through the repaired HEAD"; return 1; }
  expect 0 $B push S && expect 0 $B pull --to P && cmp -s P/x A/x && [ "$(cat P/d/more)" = more ] && s1=$(headsnap) || { fail "after the repair the volume isn't whole"; return 1; }
  # (that push saved the sub-path's own backup and then the version made of it: HEAD's is the second)
  sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s1" ] || { fail "after a sub-path push the repair didn't take its version"; return 1; }
  rm P/x; leftover P && [ "$(headsnap)" = "$s1" ] && sethead garbage && cp head.new head.bad || return 1
  $B --json repair-head --apply > rh.json 2> rh.err && { fail "repair-head took $(jget rh.json chosen.snapshot), HEAD was $s1"; return 1; }
  same_head head.bad && python3 -c 'import json,sys
a,b=json.load(open(sys.argv[1]))["choose_from"]
sys.exit(not (a["snapshot"]==sys.argv[2] and b["snapshot"]==sys.argv[3] and a["files"]==b["files"]-1))' rh.json "$left" "$s1" || { head -c 900 rh.json; fail "the refusal wrote HEAD, or doesn't list both"; return 1; }
  expect 0 $B repair-head --apply --snapshot "$s1" && sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s1" ] || { fail "a second repair didn't take the version chosen before"; return 1; }
  expect 0 $B push P && expect 1 $B cat x || fail "the push after the repair didn't reach HEAD"
}

itemrn3() { # (#1272) records name the version HEAD named last: after a repair to an older version, that one or the rm made on it,
             # not the deeper ones from before; after a merge, the merge, though no folder's record is left. A pull --rev of
             # what a killed push left doesn't make it one; by an older client's records (no head) alone nothing is taken
  needhooks || return 1
  local s1 s2 left i k; s1=$(headsnap); expect 0 $B pull d --to S || return 1
  for i in 2 3; do echo $i > A/f$i && expect 0 $B push A || return 1; done
  takes() { # WHAT: with HEAD broken, --apply takes the snapshot it named
    s2=$(headsnap); sethead garbage && $B repair-head --apply > rh.txt 2> rh.err && [ "$(headsnap)" = "$s2" ] || { tail -n 3 rh.err; fail "after $1, the repair didn't take HEAD's version"; return 1; }; }
  takes "a push" && expect 0 $B repair-head --apply --snapshot "$s1" && [ "$(headsnap)" = "$s1" ] && takes "a repair to an older version" && expect 0 $B rm x && takes "an rm on it" || return 1
  expect 0 $B pull --to C && expect 0 $B pull --to D && echo c > C/c && echo d > D/d2 && expect 0 $B push C && expect 0 $B sync D || return 1
  for k in $(s3 list bases/ | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  takes "a merge" && expect 0 $B sync D && expect 0 $B pull d --to S && s2=$(headsnap) || return 1
  echo more > D/more; leftover D || return 1
  # (HEAD's list of index files doesn't have the killed push's: a repair's lists them all, and the pull can read it then)
  sethead garbage && expect 0 $B repair-head --apply --snapshot "$s2" && expect 0 $B pull --rev "$left" --to look && takes "a pull --rev of what a killed push left" || return 1
  s3 delete LAST_EDIT && sethead garbage && cp head.new head.bad || return 1
  $B --json repair-head --apply > rh.json 2> /dev/null && { fail "repair-head took what a killed push left"; return 1; }
  same_head head.bad && grep -q "$left" rh.json && expect 0 $B repair-head --apply --snapshot "$s2" || { fail "the refusal wrote HEAD, or doesn't name both"; return 1; }
  s3 delete LAST_EDIT && expect 0 $B sync D && echo e > D/e && expect 0 $B push D || return 1
  for k in $(s3 list bases/ | cut -d' ' -f1); do
    s3 get "$k" | python3 -c 'import json,sys; v=json.load(sys.stdin); del v["head"], v["v"]; print(json.dumps(v))' > rec && s3 put "$k" rec || { fail "a record without a head field"; return 1; }
  done
  # (nothing says what HEAD named then: a folder's base can be what a killed push left)
  s2=$(headsnap); sethead garbage && cp head.new head.bad || return 1
  $B --json repair-head --apply > rh.json 2> /dev/null && { fail "repair-head took a version that only older clients recorded"; return 1; }
  same_head head.bad && [ "$(jget rh.json choose_from.0.snapshot)" = "$s2" ] || { fail "the refusal wrote HEAD, or doesn't list the newest first"; return 1; }
  expect 0 $B repair-head --apply --snapshot "$s2" && takes "a choice in a volume of older clients"
}

itemrn4() { # (#1272) what a repair can't know it asks about, HEAD as it was, and once a person chose it doesn't ask again:
             # a repair to an older version that was killed before it recorded that; a damaged HEAD with a later generation;
             # a folder's record that can't be read; a LAST_EDIT that lacks a part, which would undo the repair it
             # is of. The generation never goes back. Every snapshot above the last recorded version is listed
  needhooks || return 1
  local s1 s2 s3 left pid i k first; s1=$(headsnap)
  for i in 2 3; do echo $i > A/f$i && expect 0 $B push A || return 1; done; s2=$(headsnap)
  asks() { # WHY: says so, lists HEAD's version $s2 too, and takes it when named; then a second break is repaired without asking
    cp head.new head.bad; $B --json repair-head --apply > rh.json 2> rh.err && { fail "repair-head took $(jget rh.json chosen.snapshot) by itself: $1"; return 1; }
    same_head head.bad && grep -q "$1" rh.err && grep -q "$s2" rh.err || { tail -n 3 rh.err; fail "the refusal wrote HEAD, or doesn't say '$1' and name $s2"; return 1; }
    expect 0 $B repair-head --apply --snapshot "$s2" && first=$(gen) && sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s2" ] || { fail "asked again after a choice, or took another: $1"; return 1; }; }
  sethead garbage; SBCLOUD_TEST_PAUSE_BEFORE_RECORD=$PWD/pause $SBH repair-head --apply --snapshot "$s1" > /dev/null 2>&1 & pid=$!
  for i in $(seq 1 300); do [ -e pause.ready ] && break; sleep 0.1; done
  killed_repair $pid && [ "$(headsnap)" = "$s1" ] || { fail "the repair never reached the pause"; return 1; }
  sethead garbage && $B repair-head > rh.txt 2> /dev/null; grep -q "$s1.*file(s)" rh.txt || { fail "HEAD's version, which a repair went back to, isn't listed"; return 1; }
  asks "a repair was about to move HEAD to ${s1:0:8}" || return 1
  # (records that can't be read for a moment are read again; when that doesn't help, the repair stops, also with --snapshot)
  sethead garbage && cp head.new head.bad || return 1
  for k in "" "--snapshot $s1"; do
    SBCLOUD_TEST_RECORD_READ_ERRORS=99 expect 1 $SBH repair-head --apply $k && same_head head.bad && grep -q "can't be read now" err.txt || { fail "with the records unread, repair-head --apply $k wrote HEAD or gave no reason"; return 1; }
  done
  SBCLOUD_TEST_RECORD_READ_ERRORS=2 expect 0 $SBH repair-head --apply && [ "$(headsnap)" = "$s2" ] || { fail "a record read at the second try didn't count"; return 1; }
  # (an older client's repair went back and left no record, and HEAD was cut short then: its generation can still be read)
  expect 0 $B repair-head --apply --snapshot "$s1" && i=$(gen) && s3 get LAST_EDIT > edit && s3 get HEAD > good && expect 0 $B repair-head --apply --snapshot "$s2" || return 1
  python3 - "$s1" $((i + 3)) > rec <<'PY' && s3 put HEAD rec && cp rec head.new || return 1
import sys
print('{"snapshot":"%s","generation":%s,"ho' % (sys.argv[1], sys.argv[2]), end="")
PY
  asks "the damaged HEAD has generation $((i + 3))" && [ "$first" -gt $((i + 3)) ] || { fail "generation $first after a cut HEAD's $((i + 3))"; return 1; }
  # (a repair on a damaged record that loses the race for HEAD, or is killed before it moves it, leaves the record damaged)
  for k in '{"snap' '{}' '{"next":null}' whole; do
    expect 0 $B repair-head --apply --snapshot "$s1" && echo "$k" > rec || return 1
    [ $k != whole ] || s3 get LAST_EDIT | python3 -c 'import json,sys; v=json.load(sys.stdin); v["next"]=None; print(json.dumps(v))' > rec || return 1
    s3 put LAST_EDIT rec && sethead garbage && echo other > racer || return 1
    SBCLOUD_TEST_HOOK=repair-before-cas:$PWD/racer expect 3 $SBH repair-head --apply --snapshot "$s2" && s3 get HEAD > head.new && asks "can't be read (LAST_EDIT)" || { echo "  (LAST_EDIT: $k)"; return 1; }
  done
  # (that repair was recorded, and its record is damaged: any version down the line can have been HEAD last)
  expect 0 $B repair-head --apply --snapshot "$s1" && echo '{"snap' > rec && s3 put LAST_EDIT rec && sethead garbage || return 1
  $B repair-head > rh.txt 2> /dev/null; grep -q "$s1.*file(s)" rh.txt || { fail "a version two before the last recorded one isn't listed"; return 1; }
  asks "can't be read (LAST_EDIT)" || return 1
  # (a part of it is damaged: it isn't taken as empty, nor an intent in it dropped, and the generation in it holds)
  for k in 'del v["snapshot"]' 'del v["generation"]' 'v["snapshot"]="s"' 'v["next"]=[{"generation":v["generation"]+1}]; v["repair"]=1' 'v={"next":[{"generation":v["generation"]+1}]}' \
      'v["next"]=[{"snapshot":v["snapshot"]}]' \
      'v["next"]=[{"snapshot":v["snapshot"],"generation":2**53-1}]' 'v["generation"]=2**53-1' 'v={}' cut; do
    expect 0 $B repair-head --apply --snapshot "$s1" && i=$(gen) && s3 get LAST_EDIT > edit || return 1
    if [ "$k" = cut ]; then head -c 40 edit > rec; else python3 -c "import json,sys; v=json.load(sys.stdin); $k; print(json.dumps(v))" < edit > rec; fi || return 1
    s3 put LAST_EDIT rec && sethead garbage && cp head.new head.bad || return 1
    expect 1 $B repair-head && same_head head.bad && asks "can't be read (LAST_EDIT)" || { echo "  (LAST_EDIT: $k)"; return 1; }
    case $k in *+1*) i=$((i + 1));; esac
    case $k in 'v={}'|'del v["generation"]'|'v["generation"]=2**53-1') ;; *) [ "$first" -gt "$i" ] || { fail "generation $first after $i, with LAST_EDIT: $k"; return 1; };; esac
  done
  # (a HEAD that no volume has)
  for k in "{\"snapshot\":\"aaaaaaa\u00e9bbbb\",\"generation\":$(gen),\"host\":\"x\",\"time\":1}" "{\"snapshot\":\"$s1\",\"generation\":18446744073709551615,\"host\":\"x\",\"time\":1}"; do
    sethead "$(printf "$k")" && expect 5 $B status && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s2" ] || { fail "with HEAD $k"; return 1; }
  done
  i=$(gen); sethead "{\"snapshot\":5,\"generation\":$((i + 40))}" && asks "the damaged HEAD has generation $((i + 40))" && [ "$(gen)" -gt $((i + 40)) ] || { fail "the generation went back to $(gen)"; return 1; }
  echo '{"base' > rec && s3 put bases/k.json rec && sethead garbage && asks "can't be read (bases/k.json)" || return 1
  # (what is in it now is not what was passed over: a folder's record that lost its head)
  printf '{"base":"%s","host":"x","time":1,"v":2}' "$s1" > rec && s3 put bases/k.json rec && sethead garbage && asks "can't be read (bases/k.json)" && s3 delete bases/k.json || return 1
  # (an rm doesn't write over a damaged record that has a later generation)
  echo '{"next":[{"generation": 90}]}' > rec && s3 put LAST_EDIT rec && expect 0 $B rm f3 && s2=$(headsnap) && s3 get LAST_EDIT | grep -q "90}" || { fail "an rm replaced a damaged record of a later generation"; return 1; }
  sethead garbage && asks "can't be read (LAST_EDIT)" && [ "$first" -gt 90 ] || { fail "generation $first after a damaged record's 90"; return 1; }
  # (a version without a record, and what a killed push left on top of it: both, and the recorded one)
  s3 get LAST_EDIT > edit && expect 0 $B rm x && s3=$(headsnap) && s3 put LAST_EDIT edit && expect 0 $B pull --to P && s3 delete bases/$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]]["client"])' "$HOME/.sb-cloud/$SBCLOUD_NAME.json" "$PWD/P").json || return 1
  echo p > P/p && leftover P && sethead garbage || return 1
  $B --json repair-head > rh.json 2> /dev/null; [ "$(for i in 0 1 2 3; do jget rh.json choose_from.$i.snapshot; done | xargs)" = "$left $s3 $s2" ] || { fail "the list isn't the killed push's, the rm's and the recorded one: $(head -c 600 rh.json)"; return 1; }
  asks "nothing shows that HEAD named the newest" || return 1
  # (a snapshot file that can't be read could be a later version, and the index files it needs aren't known: the repair stops, whatever is named)
  k=$(s3 list repo/snapshots/ | awk '{print $1}' | grep "$s3") && s3 get "$k" > snapfile && s3 put "$k" rec && sethead garbage && cp head.new head.bad || return 1
  for i in "" "--snapshot $s2"; do
    $B --json repair-head --apply $i > rh.json 2> /dev/null; [ $? = 1 ] && [ "$(jget rh.json error)" = read-failed ] && same_head head.bad || { fail "with a damaged snapshot file, repair-head --apply $i: $(jget rh.json error), or it wrote HEAD"; return 1; }
  done
  s3 put "$k" snapfile && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s2" ] || fail "with that file back, a snapshot passed over before isn't passed over"
}

itemrn6() { # (#1272) a storage that refuses LAST_EDIT: an rm says that it isn't recorded, and is asked about. A repair is recorded
             # in bases/, before HEAD moves and after it: the next one doesn't undo it for a later recorded version, nor
             # ask again; one that was killed is asked about, one that lost the race isn't
  needhooks || return 1
  local s0 s1 s2 k pid i how; s1=$(headsnap); for k in 2 3; do echo $k > A/f$k && expect 0 $B push A || return 1; done
  # (LAST_EDIT can be created and not replaced: the first repair already has a record in bases/ too)
  export SBCLOUD_TEST_RECORD_REFUSED=1; expect 0 $SBH repair-head --apply --snapshot "$s1" && s3 get LAST_EDIT | grep -q '"next"' && sethead garbage && expect 0 $SBH repair-head --apply && [ "$(headsnap)" = "$s1" ] || { fail "a repair whose record was refused at the end is asked about, or undone"; return 1; }
  unset SBCLOUD_TEST_RECORD_REFUSED; echo 4 > A/f4 && expect 0 $B sync A || return 1
  s0=$(headsnap) && expect 0 $B rm x && s1=$(headsnap) && export SBCLOUD_TEST_RECORD_REFUSED=1 || return 1
  $SBH repair-head --apply --snapshot "$s0" > rh.txt 2>&1 && [ "$(headsnap)" = "$s0" ] && grep -q "recorded in bases/" rh.txt || { cat rh.txt; fail "a version that was named wasn't taken"; return 1; }
  # (that record without a part of it, or with a null in its place: nothing is taken by itself, least of all what it undoes)
  for k in $(s3 list bases/ | cut -d' ' -f1); do
    s3 get "$k" > rec.good && python3 -c 'import json,sys; v=json.load(open("rec.good")); sys.exit([v.get("snapshot"),v.get("generation")]!=[sys.argv[1],int(sys.argv[2])])' "$s0" "$(gen)" && break; k=
  done
  [ -n "$k" ] && sethead garbage && cp head.new head.bad || { fail "the repair has no record of its own in bases/"; return 1; }
  for i in snapshot generation host time repair passed_over next; do
    for how in 'del v[p]' 'v[p]=None'; do
      python3 -c "import json,sys; v=json.load(open('rec.good')); p=sys.argv[1]; $how; print(json.dumps(v))" $i > rec && s3 put "$k" rec || return 1
      expect 1 $B repair-head && expect 1 $SBH repair-head --apply && same_head head.bad && grep -q "can't be read ($k)" err.txt || { fail "with its record damaged ($i: $how), a repair took a version, or doesn't say why it stopped"; return 1; }
    done
  done
  s3 put "$k" rec.good || return 1
  for k in 1 2; do
    sethead garbage && expect 0 $SBH repair-head --apply && [ "$(headsnap)" = "$s0" ] || { fail "repair $k after the choice undid it ($s0) for $(headsnap)"; return 1; }
  done
  # (one that lost the race for HEAD takes back what it said)
  sethead garbage && echo other > racer || return 1
  SBCLOUD_TEST_HOOK=repair-before-cas:$PWD/racer expect 3 $SBH repair-head --apply --snapshot "$s1" && expect 0 $SBH repair-head --apply && [ "$(headsnap)" = "$s0" ] || { fail "asked about a repair that lost the race"; return 1; }
  $SBH rm f4 > rm.txt 2>&1 && s2=$(headsnap) && [ "$s2" != "$s0" ] && grep -q "couldn't be written: LAST_EDIT" rm.txt || { cat rm.txt; fail "the rm failed, or doesn't say that it isn't recorded"; return 1; }
  sethead garbage && cp head.new head.bad && expect 1 $SBH repair-head --apply && same_head head.bad && grep -q "$s2" err.txt && grep -q "$s0" err.txt || { fail "the rm without a record was undone or taken"; return 1; }
  echo other > racer; SBCLOUD_TEST_HOOK=repair-before-cas:$PWD/racer expect 3 $SBH repair-head --apply --snapshot "$s1" && expect 0 $SBH repair-head --apply --snapshot "$s2" && sethead garbage \
    && expect 0 $SBH repair-head --apply && [ "$(headsnap)" = "$s2" ] || { fail "asked again after a choice, or about a repair that lost the race"; return 1; }
  SBCLOUD_TEST_PAUSE_BEFORE_RECORD=$PWD/pause $SBH repair-head --apply --snapshot "$s1" > /dev/null 2>&1 & pid=$!
  for i in $(seq 1 300); do [ -e pause.ready ] && break; sleep 0.1; done
  killed_repair $pid && [ "$(headsnap)" = "$s1" ] && sethead garbage && cp head.new head.bad || { fail "the repair never reached the pause"; return 1; }
  expect 1 $SBH repair-head --apply && same_head head.bad && grep -q "a repair was about to move HEAD to ${s1:0:8}" err.txt && grep -q "$s2" err.txt || { fail "a killed repair was undone, or isn't asked about"; return 1; }
  unset SBCLOUD_TEST_RECORD_REFUSED
}
itemrn7() { # (#1272) two versions without a record, and the first one's snapshot file is gone: the second one can have been HEAD
             # after the last recorded version, so a person is asked, once
  local s1 s2 s3 c k; echo 2 > A/f2 && expect 0 $B push A && s1=$(headsnap) || return 1
  expect 0 $B rm x && s2=$(headsnap) && expect 0 $B rm f2 && s3=$(headsnap) && s3 delete LAST_EDIT && s3 delete "repo/snapshots/$s2" && sethead garbage && cp head.new head.bad || return 1
  for c in "repair-head" "repair-head --apply"; do
    expect 1 $B $c && same_head head.bad && grep -q "nothing shows that HEAD named the newest" err.txt && grep -q "$s3" err.txt && grep -q "$s1" err.txt || { fail "$c took a version, or doesn't list both"; return 1; }
  done
  expect 0 $B repair-head --apply --snapshot "$s1" && sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s1" ] || { fail "asked again after a choice"; return 1; }
  # (the version of a recorded rm is gone, and HEAD: what was removed doesn't come back by itself)
  expect 0 $B rm x && s2=$(headsnap) && s3 delete "repo/snapshots/$s2" && s3 delete HEAD || return 1
  for c in "repair-head" "repair-head --apply"; do
    expect 1 $B $c && [ -z "$(s3 get HEAD 2> /dev/null)" ] && grep -q "that isn't in the volume" err.txt || { fail "$c undid an rm whose version is gone"; return 1; }
  done
  expect 0 $B repair-head --apply --snapshot "$s1" && sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s1" ] || { fail "asked again after that choice"; return 1; }
  # (a version without a record whose packs are gone: it is asked about too)
  packs > p0.txt; expect 0 $B rm d && s2=$(headsnap) && packs > p1.txt && s3 get LAST_EDIT > edit && sed -i "s/$s2/$s1/; s/\"generation\": *$(gen)/\"generation\":$(($(gen) - 1))/" edit && s3 put LAST_EDIT edit || return 1
  for k in $(comm -13 p0.txt p1.txt | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  sethead garbage && person_takes "$s1" "nothing shows that HEAD named the newest" && sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s1" ] || fail "a damaged version without a record: undone by itself, or asked about again"
}
itemrn8() { # (#1272) two versions without a record, and the first one's packs are gone: it is rejected while the choice is listed, so
             # that the version a person names gets a list of index files without it
  local s1 s2 s3 k; echo 2 > A/f2 && expect 0 $B push A && s1=$(headsnap) && packs > p0.txt || return 1
  expect 0 $B rm x && s2=$(headsnap) && packs > p1.txt && expect 0 $B rm f2 && s3=$(headsnap) && s3 delete LAST_EDIT || return 1
  for k in $(comm -13 p0.txt p1.txt | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  sethead garbage && cp head.new head.bad || return 1
  expect 1 $B --json repair-head && same_head head.bad && python3 -c 'import json,sys
v=json.load(open("out.txt")); f=[x["snapshot"] for x in v["choose_from"]]; r=[x["snapshot"] for x in v["rejected"]]
sys.exit(not (f==[sys.argv[3],sys.argv[1]] and r==[sys.argv[2]] and len(v["choose_more"])==1))' "$s1" "$s2" "$s3" || { python3 -c 'import json; v=json.load(open("out.txt")); print([[x["snapshot"][:8] for x in v[k]] for k in ("choose_from","choose_more","rejected")])'; echo "$s1 $s2 $s3"; fail "the versions listed and rejected"; return 1; }
  expect 0 $B repair-head --apply --snapshot "$s1" && [ "$(headsnap)" = "$s1" ] && expect 0 $B pull --to Q && diff -r A Q > /dev/null || fail "the version named wasn't taken"
}
itemrn5() { # (#1272) a volume that only older clients wrote: a person chooses, also when its newest snapshot is a folder's base and
             # alone at its depth, as what a killed push left is after a pull --rev of it; so too after a repair of it that was killed. A HEAD that can be read settles
             # it. A command that records late doesn't write over a later one's record
  needhooks || return 1
  local s1 s2 left pid i k; s1=$(headsnap)
  for i in 2 3; do echo $i > A/f$i && expect 0 $B push A || return 1; done; s2=$(headsnap)
  older() { # the volume's records as an older client's
    s3 delete LAST_EDIT > /dev/null 2>&1
    for k in $(s3 list bases/ | cut -d' ' -f1); do
      s3 get "$k" | python3 -c 'import json,sys; v=json.load(sys.stdin); v.pop("head", 0); v.pop("v", 0); print(json.dumps(v))' > rec && s3 put "$k" rec || return 1
    done; }
  asked() { # WHY ID...: stops, naming the ids, with and without --apply
    local why=$1 id; shift; cp head.new head.bad
    expect 1 $B repair-head && same_head head.bad || { fail "the dry run chose by itself: $why"; return 1; }
    $B repair-head --apply > rh.txt 2> rh.err && { fail "repair-head took $(headsnap) by itself: $why"; return 1; }
    same_head head.bad && grep -q "$why" rh.err || { tail -n 3 rh.err; fail "the refusal wrote HEAD, or doesn't say '$why'"; return 1; }
    for id in "$@"; do grep -q "$id" rh.txt || { fail "$id isn't listed: $why"; return 1; }; done; }
  # (each version before it is offered too, and one that nothing was made from is named: an rm, after an older client's repair went back)
  expect 0 $B repair-head --apply --snapshot "$s1" && expect 0 $B rm x && left=$(headsnap) && expect 0 $B repair-head --apply --snapshot "$s2" && older && sethead garbage || return 1
  $B --json repair-head > rh.json 2> /dev/null; python3 -c 'import json,sys
v=json.load(open(sys.argv[1])); f=[x["snapshot"] for x in v["choose_from"]]; m=[x["snapshot"] for x in v["choose_more"]]
sys.exit(not (len(f)==3 and f[0]==sys.argv[2] and f[2]==sys.argv[3] and m==[sys.argv[4]] and v["choose_more_total"]==1))' rh.json "$s2" "$s1" "$left" || { head -c 1500 rh.json; fail "the versions of a volume without records aren't all named"; return 1; }
  older && sethead garbage && asked "nothing shows that HEAD named the newest" "$s2" "$s1" && expect 0 $B repair-head --apply --snapshot "$s2" && [ "$(headsnap)" = "$s2" ] || return 1
  older && sethead garbage; rm -f pause.*
  SBCLOUD_TEST_PAUSE_BEFORE_RECORD=$PWD/pause $SBH repair-head --apply --snapshot "$s1" > /dev/null 2>&1 & pid=$!
  for i in $(seq 1 300); do [ -e pause.ready ] && break; sleep 0.1; done
  killed_repair $pid && [ "$(headsnap)" = "$s1" ] || { fail "the repair never reached the pause"; return 1; }
  sethead garbage && asked "a repair was about to move HEAD" "$s1" "$s2" && expect 0 $B repair-head --apply --snapshot "$s2" || return 1
  echo x > A/more; leftover A && older && sethead garbage && asked "nothing shows that HEAD named the newest" "$left" "$s2" && expect 0 $B repair-head --apply --snapshot "$s2" || return 1
  # (that one alone at its depth and some folder's base, after a pull --rev; then an rm at the same depth)
  expect 0 $B pull --rev "$left" --to look && older && sethead garbage && asked "nothing shows that HEAD named the newest" "$left" "$s2" || return 1
  [ "$($B --json repair-head 2> /dev/null | python3 -c 'import json,sys; a=json.load(sys.stdin)["choose_from"][0]; print(a["snapshot"], a["registered"])')" = "$left True" ] || { fail "the killed push's isn't a folder's base here"; return 1; }
  expect 0 $B repair-head --apply --snapshot "$s2" && [ "$(headsnap)" = "$s2" ] && packs > p0.txt && expect 0 $B rm x && s1=$(headsnap) && packs > p1.txt && older && sethead garbage && asked "nothing shows that HEAD named the newest" "$left" "$s1" "$s2" || return 1
  # (HEAD can be read, and its version is damaged: the one before it is offered first, not what killed pushes left on top)
  expect 0 $B repair-head --apply --snapshot "$s1" && rm -rf A && expect 0 $B pull --to A && echo y > A/more && leftover A && leftover A || return 1
  for k in $(comm -13 p0.txt p1.txt | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  person_takes "$s2" "named last, ${s1:0:8}, fails" && rm -rf A && expect 0 $B pull --to A && echo y > A/more || return 1
  # (an rm that records after a later rm)
  echo a > A/a1 && echo b > A/a2 && rm A/more && expect 0 $B sync A || return 1; rm -f pause.*
  SBCLOUD_TEST_PAUSE_BEFORE_RECORD=$PWD/pause $SBH rm a1 > /dev/null 2>&1 & pid=$!
  for i in $(seq 1 300); do [ -e pause.ready ] && break; sleep 0.1; done
  expect 0 $B rm a2 && s2=$(headsnap) && touch pause.go && wait $pid && s3 get LAST_EDIT | grep -q "$s2" || { fail "an earlier rm's record replaced a later one's"; return 1; }
  # (and what was left aside by the repairs above, an older client's base and what killed pushes left, stays so after an rm)
  sethead garbage && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$s2" ] || fail "after an rm it was asked again about what a repair had left aside"
}

itemhs1() { # (#1041) SBCLOUD_HOST is the host id in HEAD, the bases/ record and a keep-both conflict name; an invalid
            # value is refused (exit 2) before anything is read or written
  local g bad rc; g=$(gen)
  for bad in "" ".x" "a b" "../x" "a/b" "$(printf 'a%.0s' $(seq 65))"; do
    echo "c$RANDOM" > A/c; SBCLOUD_HOST="$bad" $B push A > out.txt 2> err.txt; rc=$?
    [ $rc = 2 ] || { fail "SBCLOUD_HOST='$bad': push exited $rc, wanted 2"; return 1; }
    grep -q "SBCLOUD_HOST must be" err.txt || { fail "SBCLOUD_HOST='$bad': no reason given: $(head -n 2 err.txt)"; return 1; }
  done
  [ "$(gen)" = "$g" ] || { fail "a refused SBCLOUD_HOST moved HEAD"; return 1; }
  expect 0 env SBCLOUD_HOST=vm-hs1.test_1 $B push A || return 1
  $B --json status | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin)["head"]["host"]=="vm-hs1.test_1" else 1)' \
    || { fail "HEAD's host isn't SBCLOUD_HOST"; return 1; }
  $B --json bases | python3 -c 'import json,sys; sys.exit(0 if any(r.get("host")=="vm-hs1.test_1" for r in json.load(sys.stdin)["bases"]) else 1)' \
    || { fail "no bases/ record with SBCLOUD_HOST"; return 1; }
  # (a keep-both merge: ours goes under NAME.conflict-HOST-TIME, HOST the id up to its first '.')
  mkdir B && expect 0 $B pull --to B || return 1
  echo theirs > A/x && expect 0 $B push A || return 1
  echo ours > B/x && expect 0 env SBCLOUD_HOST=vm-kb.test $B push B --keep-both || return 1
  expect 0 $B ls || return 1
  grep -q "x\.conflict-vm-kb-" out.txt || fail "the conflict copy isn't named with SBCLOUD_HOST: $(grep conflict out.txt | head -n 1)"
}

snapids() { s3 list repo/snapshots/ | awk '{print $1}' | sed 's|.*/||' | grep . | sort; }
# (rows of1-of13: a failed push's snapshot, which only a client from before strict backups (#1082) leaves: the hooks build
#  acts as one with SBCLOUD_TEST_OLD_CLIENT=1)
itemof1() { # a push that fails on an unreadable file leaves no snapshot repair-head may choose: with HEAD damaged
            # afterwards, repair-head proposes the last COMMITTED snapshot, never the failed push's partial one
  [ "$(id -u)" != 0 ] || { echo "(of1) skipped as root"; return 77; }
  needhooks || return 1
  local good n0 n1 chosen
  good=$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')
  n0=$(s3 list repo/snapshots/ | wc -l)
  echo s > A/secret && chmod 000 A/secret && echo more > A/more
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A > of.out 2> of.err && { fail "the push with an unreadable file succeeded"; return 1; }
  chmod 600 A/secret
  n1=$(s3 list repo/snapshots/ | wc -l)
  [ "$n1" = $((n0 + 1)) ] || { fail "the older client's failed push left $((n1 - n0)) snapshots, wanted 1"; return 1; }
  printf 'not json' > bad.head && s3 put HEAD bad.head || return 1
  $B --json repair-head > rh.json 2> rh.err
  chosen=$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("chosen") or {}).get("snapshot", ""))' rh.json)
  [ "$chosen" = "$good" ] || { fail "repair-head chose $chosen, not the last committed $good (failed push's snapshot?)"; return 1; }
}

itemof2() { # a fresh volume whose first push failed on an unreadable file: once the file is fixed, the next push
            # commits (no HEAD problem: the failed push committed nothing)
  [ "$(id -u)" != 0 ] || { echo "(of2) skipped as root"; return 77; }
  needhooks || return 1
  export SBCLOUD_NAME=$SBCLOUD_NAME-fresh
  mkdir F && echo a > F/a && echo s > F/secret && chmod 000 F/secret
  expect 0 $B init || return 1
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push F > of.out 2> of.err && { fail "the push with an unreadable file succeeded"; return 1; }
  chmod 600 F/secret
  s3 list repo/snapshots/ | grep -q . || { fail "the older client's failed push left no snapshot"; return 1; }
  $B push F > of.out 2> of.err; local rc=$?
  [ $rc = 0 ] || { tail -n 2 of.err; fail "the push after the fix exited $rc"; return 1; }
  $B status > /dev/null 2>&1 || { fail "status after the fix failed"; return 1; }
}

itemof3() { # a failed push's snapshot can't be pulled by id, and `latest` (rustic's newest by time, which would be it)
            # isn't a revision: both refused, nothing written
  [ "$(id -u)" != 0 ] || { echo "(of3) skipped as root"; return 77; }
  needhooks || return 1
  local good bad rc
  good=$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')
  echo s > A/secret && chmod 000 A/secret
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A > of.out 2> of.err && { fail "the push with an unreadable file succeeded"; return 1; }
  chmod 600 A/secret
  bad=$(s3 list repo/snapshots/ | awk '{print $1}' | sed 's|.*/||' | grep -v "^$good\$" | head -n 1)
  [ -n "$bad" ] || { fail "the failed push left no snapshot: update of1-of3"; return 1; }
  for rev in "$bad" "${bad:0:12}" latest; do
    $B pull --rev "$rev" --to P > of.out 2> of.err; rc=$?
    [ $rc = 1 ] || { fail "pull --rev ${rev:0:8} exited $rc, wanted 1"; return 1; }
    [ ! -e P/x ] || { fail "pull --rev ${rev:0:8} wrote files"; return 1; }
  done
  grep -q "never committed\|bad revision" of.err || { fail "no reason given: $(head -c 200 of.err)"; return 1; }
}

# HEAD at snapshot $1, generation $2, as an older repair-head wrote it: with every index file there is
headat() { s3 list repo/index/ | awk '{print $1}' | sed 's|.*/||' > at.index && python3 -I -c 'import json,sys
print(json.dumps({"snapshot": sys.argv[1], "generation": int(sys.argv[2]), "host": "h", "time": 1, "index": open("at.index").read().split()}))' "$1" "$2" > at.head && s3 put HEAD at.head; }
itemof4() { # (#1094 Codex) a failed push's snapshot reached another way is refused before any restore: as HEAD (an older
            # repair-head could commit one: pull exits 5, writes and deletes nothing, and repair-head names it
            # incomplete and offers the last complete snapshot), and as HEAD~1 under a later commit
  [ "$(id -u)" != 0 ] || { echo "(of4) skipped as root"; return 77; }
  needhooks || return 1
  local good bad g rc chosen rev
  good=$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')
  g=$(gen)
  echo s > A/secret && chmod 000 A/secret
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A > of.out 2> of.err && { fail "the push with an unreadable file succeeded"; return 1; }
  chmod 600 A/secret
  bad=$(s3 list repo/snapshots/ | awk '{print $1}' | sed 's|.*/||' | grep -v "^$good\$" | head -n 1)
  [ -n "$bad" ] || { fail "the failed push left no snapshot: update of1-of4"; return 1; }
  # (HEAD as an older repair-head would have left it)
  headat "$bad" $((g + 1)) || return 1
  $B pull --to P > of.out 2> of.err; rc=$?
  [ $rc = 5 ] || { tail -n 2 of.err; fail "pull of a HEAD naming a failed push's snapshot exited $rc, wanted 5"; return 1; }
  [ ! -e P/x ] || { fail "that pull wrote files"; return 1; }
  $B pull --to A --delete > of.out 2> of.err; rc=$?
  [ $rc = 5 ] && [ -e A/secret ] || { fail "pull --delete exited $rc, wanted 5, and must keep A/secret"; return 1; }
  # (an older, complete version named with --rev neither: exit 5 changes nothing, the folder's state included)
  for rev in HEAD~1 "$good"; do
    cp ~/.sb-cloud/"$SBCLOUD_NAME".json st.json || return 1
    $B pull --rev "$rev" --to A --delete > of.out 2> of.err; rc=$?
    [ $rc = 5 ] && [ -e A/secret ] || { tail -n 2 of.err; fail "pull --rev ${rev%"${rev#????????}"} --delete under that HEAD exited $rc, wanted 5, and must keep A/secret"; return 1; }
    cmp -s st.json ~/.sb-cloud/"$SBCLOUD_NAME".json || { fail "a refused pull --rev changed the folder's state"; return 1; }
  done
  $B --json repair-head > rh.json 2> rh.err
  python3 -c 'import json,sys; j=json.load(open(sys.argv[1])); sys.exit(0 if j["head_found"]["state"] == "incomplete" and not j.get("chosen") and j["choose_from"][0]["snapshot"] == sys.argv[2] else 1)' rh.json "$good" \
    || { fail "repair-head: $(head -c 300 rh.json)"; return 1; }
  # (a push on top of it is refused, --force too; a client from before this check could make one: HEAD~1 is then
  #  the failed push's snapshot)
  $B push A --force > of.out 2> of.err; rc=$?
  [ $rc = 5 ] || { fail "push --force on top of a failed push's snapshot exited $rc, wanted 5"; return 1; }
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A --force > of.out 2> of.err || { tail -n 2 of.err; fail "an old client's push --force on top failed"; return 1; }
  $B pull --rev HEAD~1 --to R > of.out 2> of.err; rc=$?
  [ $rc = 1 ] && [ ! -e R/x ] || { fail "pull --rev HEAD~1 (the failed push's snapshot) exited $rc, wanted 1, writing nothing"; return 1; }
}

itemof5() { # (#1094 SEC) HEAD naming a failed push's snapshot (missing a file the base has) is never built on: sync with
            # both sides changed and push --keep-both exit 5 without merging (the merge would take the missing file
            # for deleted by theirs, and delete it from the folder), and rm exits 5; HEAD stays, the folder keeps the file
  [ "$(id -u)" != 0 ] || { echo "(of5) skipped as root"; return 77; }
  needhooks || return 1
  local good bad g rc
  mkdir B && expect 0 $B pull --to B || return 1
  good=$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')
  g=$(gen)
  # (A's x, already in HEAD, unreadable: the failed push's snapshot lacks it)
  chmod 000 A/x
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A > of.out 2> of.err && { chmod 644 A/x; fail "the push with an unreadable file succeeded"; return 1; }
  chmod 644 A/x
  bad=$(s3 list repo/snapshots/ | awk '{print $1}' | sed 's|.*/||' | grep -v "^$good\$" | head -n 1)
  [ -n "$bad" ] || { fail "the failed push left no snapshot: update of1-of5"; return 1; }
  headat "$bad" $((g + 1)) || return 1
  echo b > B/b
  $B sync B > of.out 2> of.err; rc=$?
  [ $rc = 5 ] || { tail -n 2 of.err; fail "sync with both sides changed against that HEAD exited $rc, wanted 5"; return 1; }
  [ -e B/x ] || { fail "sync deleted B/x"; return 1; }
  $B push B --keep-both > of.out 2> of.err; rc=$?
  [ $rc = 5 ] && [ -e B/x ] || { fail "push --keep-both exited $rc, wanted 5, keeping B/x"; return 1; }
  $B rm z > of.out 2> of.err; rc=$?
  [ $rc = 5 ] || { tail -n 2 of.err; fail "rm on that HEAD exited $rc, wanted 5"; return 1; }
  [ "$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')" = "$bad" ] || { fail "HEAD moved"; return 1; }
}

itemof6() { # (#1094 Codex) a commit made on top of a failed push's snapshot keeps its depth: with history S1 -> S2 -> F
            # (failed push) -> C (a later commit adding a file) and HEAD damaged, repair-head chooses C, not S2 (which
            # would make the next pull --delete remove C's file)
  [ "$(id -u)" != 0 ] || { echo "(of6) skipped as root"; return 77; }
  needhooks || return 1
  local good bad g c chosen
  echo two > A/two && expect 0 $B push A || return 1
  good=$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')
  g=$(gen)
  snapids > snaps0.txt; echo s > A/secret && chmod 000 A/secret
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A > of.out 2> of.err && { fail "the push with an unreadable file succeeded"; return 1; }
  chmod 600 A/secret
  # (S1 is there too: the failed push's snapshot is the one that wasn't there before it)
  bad=$(snapids | comm -13 snaps0.txt -); [ "$(echo "$bad" | grep -c .)" = 1 ] || { fail "the failed push left $(echo "$bad" | grep -c .) snapshots, wanted 1"; return 1; }
  headat "$bad" $((g + 1)) || return 1
  echo new > A/cfile
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A --force > of.out 2> of.err || { tail -n 2 of.err; fail "an old client's push --force on top of it failed"; return 1; }
  c=$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')
  printf 'not json' > bad.head && s3 put HEAD bad.head || return 1
  $B --json repair-head > rh.json 2> rh.err
  chosen=$(python3 -c 'import json,sys; print((json.load(open(sys.argv[1])).get("chosen") or {}).get("snapshot", ""))' rh.json)
  [ "$chosen" = "$c" ] || { fail "repair-head chose ${chosen:0:8}, not the newest commit ${c:0:8} (S2 was ${good:0:8})"; return 1; }
}

itemof7() { # (#1094 Codex) repair-head --snapshot counts a failed push's snapshot when matching a prefix: a prefix naming
            # it and a complete one is ambiguous (exit 1, nothing applied), and one naming only it is refused
  [ "$(id -u)" != 0 ] || { echo "(of7) skipped as root"; return 77; }
  needhooks || return 1
  local good bad g n rc
  good=$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')
  g=$(gen)
  echo s > A/secret && chmod 000 A/secret
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A > of.out 2> of.err && { fail "the push with an unreadable file succeeded"; return 1; }
  chmod 600 A/secret
  bad=$(s3 list repo/snapshots/ | awk '{print $1}' | sed 's|.*/||' | grep -v "^$good\$" | head -n 1)
  # (the empty prefix names both of them; their real common prefix too, when they have one)
  n=0; while [ "${good:$n:1}" = "${bad:$n:1}" ]; do n=$((n + 1)); done
  for p in "" ${good:0:$n}; do
    $B repair-head --apply --snapshot "$p" > of.out 2> of.err; rc=$?
    [ $rc = 1 ] || { fail "repair-head --apply --snapshot '$p' (a prefix of both) exited $rc, wanted 1"; return 1; }
  done
  $B repair-head --apply --snapshot "$bad" > of.out 2> of.err; rc=$?
  [ $rc = 1 ] || { fail "repair-head --apply --snapshot <the failed push's id> exited $rc, wanted 1"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "HEAD moved"; return 1; }
}

# (of8-of10: HEAD made to name a failed push's snapshot that lacks A/x, as an older repair-head could leave it)
partial_head() { # -> sets $good, $bad, $g
  good=$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])'); g=$(gen)
  snapids > snaps0.txt; chmod 000 A/x
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A > of.out 2> of.err && { chmod 644 A/x; fail "the push with an unreadable file succeeded"; return 1; }
  chmod 644 A/x
  bad=$(snapids | comm -13 snaps0.txt - | head -n 1)
  [ -n "$bad" ] || { fail "the failed push left no snapshot"; return 1; }
  # (the good HEAD's fields, with every index file listed: the failed push's trees are in an index file of its own)
  s3 get HEAD > good.head || return 1
  s3 list repo/index/ | awk '{print $1}' | sed 's|.*/||' > index.ids
  python3 -I - good.head index.ids "$bad" $((g + 1)) > bad.head <<'PY' || return 1
import json, sys
h = json.load(open(sys.argv[1]))
h.update(snapshot=sys.argv[3], generation=int(sys.argv[4]), index=[l.strip() for l in open(sys.argv[2]) if l.strip()])
print(json.dumps(h))
PY
  s3 put HEAD bad.head
}

itemof8() { # (#1094 Codex) a folder that last matched a failed push's snapshot (pulled from it by an older client) lacks
            # its missing file: once HEAD is repaired, sync with both sides changed, push --keep-both and push --force
            # are refused (exit 1) and HEAD keeps the file
  [ "$(id -u)" != 0 ] || { echo "(of8) skipped as root"; return 77; }
  needhooks || return 1
  local good bad g rc cmd g2
  partial_head || return 1
  mkdir B && SBCLOUD_TEST_OLD_CLIENT=1 $SBH pull --to B > of.out 2> of.err || { tail -n 2 of.err; fail "the old client's pull failed"; return 1; }
  [ ! -e B/x ] || { fail "the failed push's snapshot has x after all"; return 1; }
  person_takes "$good" "named last, ${bad:0:8}, fails" || return 1
  g2=$(gen)
  echo b > B/b
  for cmd in "sync B" "push B --keep-both" "push B --force"; do
    $B $cmd > of.out 2> of.err; rc=$?
    [ $rc = 1 ] || { tail -n 2 of.err; fail "$cmd from a folder pulled from the failed push's snapshot exited $rc, wanted 1"; return 1; }
  done
  [ "$(gen)" = "$g2" ] || { fail "HEAD moved"; return 1; }
  mkdir C && expect 0 $B pull --to C && [ -e C/x ] || { fail "HEAD lost x"; return 1; }
}

itemof9() { # (#1094 Codex and SEC) a checkout pulled from a failed push's snapshot that is still HEAD (by an older client)
            # can't push a child of it: push and push --force exit 5, HEAD doesn't move
  [ "$(id -u)" != 0 ] || { echo "(of9) skipped as root"; return 77; }
  needhooks || return 1
  local good bad g rc cmd
  partial_head || return 1
  mkdir C && SBCLOUD_TEST_OLD_CLIENT=1 $SBH pull --to C > of.out 2> of.err || { tail -n 2 of.err; fail "the old client's pull failed"; return 1; }
  echo c > C/c
  for cmd in "push C" "push C --force"; do
    $B $cmd > of.out 2> of.err; rc=$?
    [ $rc = 5 ] || { tail -n 2 of.err; fail "$cmd on top of the failed push's snapshot exited $rc, wanted 5"; return 1; }
  done
  [ "$(s3 get HEAD | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])')" = "$bad" ] || { fail "HEAD moved"; return 1; }
}

itemof10() { # (#1094 Codex) a sub-path push while HEAD names a failed push's snapshot is refused before its backup stores
             # anything (exit 5, no new snapshot)
  [ "$(id -u)" != 0 ] || { echo "(of10) skipped as root"; return 77; }
  needhooks || return 1
  local good bad g rc n0
  expect 0 $B pull d --to S || return 1
  partial_head || return 1
  n0=$(s3 list repo/snapshots/ | wc -l)
  echo s > S/new
  $B push S > of.out 2> of.err; rc=$?
  [ $rc = 5 ] || { tail -n 2 of.err; fail "the sub-path push exited $rc, wanted 5"; return 1; }
  [ "$(s3 list repo/snapshots/ | wc -l)" = "$n0" ] || { fail "the refused sub-path push stored a snapshot"; return 1; }
}

itemof11() { # (#1094) a HEAD naming a failed push's snapshot, against folders that match it or could follow it: sync of a
             # whole folder with that base and no changes, sync and pull of sub-path folders each exit 5 and change
             # nothing; the sub-path folder still knows what it matched, and syncs once HEAD is repaired. And the
             # repaired HEAD's generation is past the failed push's place in history, with HEAD unreadable too
  [ "$(id -u)" != 0 ] || { echo "(of11) skipped as root"; return 77; }
  needhooks || return 1
  local good bad g rc cmd
  mkdir A/e && echo e > A/e/f && expect 0 $B push A || return 1
  expect 0 $B pull d --to S || return 1; expect 0 $B pull e --to T || return 1
  # (the failed push also changes d, so S has something to follow; T's subtree is the same there, and must not record
  #  that snapshot as what it matched)
  echo more > A/d/of11 && partial_head || return 1
  mkdir W && SBCLOUD_TEST_OLD_CLIENT=1 $SBH pull --to W > of.out 2> of.err || { tail -n 2 of.err; fail "the old client's pull failed"; return 1; }
  for cmd in "sync W" "sync T" "sync S" "pull d --to S"; do
    $B $cmd > of.out 2> of.err; rc=$?
    [ $rc = 5 ] || { tail -n 2 of.out of.err; fail "$cmd exited $rc, wanted 5"; return 1; }
    [ ! -e S/of11 ] || { fail "$cmd changed the folder"; return 1; }
  done
  for cmd in "sync new/nested" "sync new/nested --plan"; do
    $B $cmd > of.out 2> of.err; rc=$?
    [ $rc = 5 ] && [ ! -e new ] || { tail -n 2 of.err; fail "$cmd, a folder that isn't there, exited $rc, wanted 5 and no folder made"; return 1; }
  done
  printf 'not json' > bad.head && s3 put HEAD bad.head || return 1
  person_takes "$good" "named last, ${bad:0:8}, fails" || return 1
  [ "$(gen)" -gt $((g + 1)) ] || { fail "the repaired HEAD has generation $(gen), which a folder may have seen for the failed push's"; return 1; }
  echo mine > S/mine && expect 0 $B sync S || return 1
  cp out.txt sync.out; expect 0 $B cat d/mine || { tail -n 4 sync.out; return 1; }
  [ "$(cat out.txt)" = mine ] || { fail "HEAD has '$(head -c 80 out.txt)' as d/mine"; return 1; }
}

itemof12() { # (#1094 Codex, TESTS) a check that couldn't read the snapshot it checks refuses: a folder pulled from a failed
             # push's snapshot by an older client isn't pushed when that snapshot is there but the storage refuses it, or its
             # second read fails too: neither while HEAD names it, nor, with --force, once HEAD is the good one and only
             # the folder's base is it
  [ "$(id -u)" != 0 ] || { echo "(of12) skipped as root"; return 77; }
  needhooks || return 1
  local good bad g rc h f step
  # (refused WHAT ARGS...: exit 1 with the reason, and HEAD stays)
  refused() { local what=$1; shift
    for step in fetch again; do
      SBCLOUD_TEST_SNAPSHOT_READ_FAIL=$step:$bad $SBH push W "$@" > of.out 2> of.err; rc=$?
      [ $rc = 1 ] && grep -q "couldn't read snapshot $(echo "$bad" | cut -c1-8)" of.err || { tail -n 2 of.err; fail "push $* with $what it couldn't read ($step) exited $rc, wanted 1 and the reason"; return 1; }
      [ "$(s3 get HEAD)" = "$h" ] || { fail "push $* with $what it couldn't read ($step) moved HEAD"; return 1; }
    done; }
  expect 0 $B push A && partial_head || return 1
  mkdir W && SBCLOUD_TEST_OLD_CLIENT=1 $SBH pull --to W > of.out 2> of.err || { tail -n 2 of.err; fail "the old client's pull failed"; return 1; }
  h=$(s3 get HEAD) && echo edit > W/edit || return 1
  refused "a HEAD" && refused "a HEAD" --force || return 1
  $B push W > of.out 2> of.err; rc=$?
  [ $rc = 5 ] || { tail -n 2 of.err; fail "push onto the failed push's snapshot exited $rc, wanted 5"; return 1; }
  s3 put HEAD good.head && h=$(s3 get HEAD) && refused "a base" --force
}

itemof14() { # a HEAD without an index list (an older client's) that names a failed push's snapshot: a writer says HEAD is the
             # problem (exit 5), and repair-head puts no other snapshot in its place, dry run and --apply alike: a person decides
  [ "$(id -u)" != 0 ] || { echo "(of14) skipped as root"; return 77; }
  needhooks || return 1
  local good bad rc cmd
  good=$(snapids)
  echo s > A/secret && chmod 000 A/secret
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push A > of.out 2> of.err && { fail "the push with an unreadable file succeeded"; return 1; }
  chmod 600 A/secret; bad=$(snapids | grep -v "^$good\$")
  [ "$(echo "$bad" | grep -c .)" = 1 ] || { fail "not one more snapshot after the failed push"; return 1; }
  sethead "{\"snapshot\": \"$bad\", \"generation\": 9, \"host\": \"h\", \"time\": 1}" || return 1
  for cmd in "push A" "push A --force" "sync A" "rm x"; do
    $B $cmd > of.out 2> of.err; rc=$?
    [ $rc = 5 ] && same_head head.new || { tail -n 2 of.err; fail "$cmd exited $rc, wanted 5 and HEAD as it was"; return 1; }
  done
  for cmd in "repair-head" "repair-head --apply" "repair-head --apply --snapshot $good"; do
    $B --json $cmd > rh.json 2> rh.err; rc=$?
    [ $rc = 1 ] && [ "$(jget rh.json error)" = head-without-index-list ] && same_head head.new || { tail -n 2 rh.err; fail "${cmd%% --snapshot*} exited $rc, error $(jget rh.json error): wanted 1, head-without-index-list and HEAD as it was"; return 1; }
  done
}
itemof13() { # (#1094 ops) the manual way out the README gives when the failed push's snapshot is the volume's only one and
             # HEAD names it: push (--force too), pull and sync exit 5 and repair-head has nothing to choose; with HEAD
             # removed the volume is fresh, the next push of the folder whose push failed is its first, and another folder
             # pulls every file. A folder an older client pulled from that HEAD lacks a file: it isn't that first push
  [ "$(id -u)" != 0 ] || { echo "(of13) skipped as root"; return 77; }
  needhooks || return 1
  local bad rc cmd
  export SBCLOUD_NAME=$SBCLOUD_NAME-only; expect 0 $B init || return 1
  mkdir N && echo one > N/x && echo two > N/y && chmod 000 N/x
  SBCLOUD_TEST_OLD_CLIENT=1 $SBH push N > of.out 2> of.err && { fail "the push with an unreadable file succeeded"; return 1; }
  chmod 644 N/x; bad=$(snapids)
  [ "$(echo "$bad" | grep -c .)" = 1 ] || { fail "not one snapshot after the failed push"; return 1; }
  headat "$bad" 1 && cp at.head only.head || return 1
  mkdir W && SBCLOUD_TEST_OLD_CLIENT=1 $SBH pull --to W > of.out 2> of.err && [ ! -e W/x ] || { tail -n 2 of.err; fail "the old client's pull failed, or gave the file that couldn't be read"; return 1; }
  for cmd in "push N" "push N --force" "pull --to P13" "sync N" "repair-head --apply"; do
    $B $cmd > of.out 2> of.err; rc=$?
    [ $rc = 5 ] || { [ "${cmd%% *}" = repair-head ] && [ $rc != 0 ]; } || { tail -n 2 of.err; fail "$cmd exited $rc, wanted 5"; return 1; }
    s3 get HEAD | cmp -s - only.head || { fail "$cmd changed HEAD"; return 1; }
  done
  s3 delete HEAD || return 1
  for cmd in "push W" "push W --force"; do
    $B $cmd > of.out 2> of.err; rc=$?
    [ $rc = 1 ] && grep -q "from a push that failed" of.err && ! s3 get HEAD > /dev/null 2>&1 || { tail -n 2 of.err; fail "with HEAD removed, $cmd (pulled from the failed push's snapshot) exited $rc, wanted 1 and no HEAD"; return 1; }
  done
  expect 0 $B push N --fail-on-skip && expect 0 $B pull --to Q && diff -r N Q > /dev/null || { fail "with HEAD removed the volume doesn't take a first push and give it back"; return 1; }
}

# ---------- the per-file push report (#1082 PR i) ----------
# (the number of snapshot files in the volume's repository: a failed push adds none. A listing that fails prints a
#  token of its own instead of a count, so two failed listings never compare equal and the row fails)
nsnaps() {
  local l
  l=$(s3 list repo/snapshots/) || { echo "nsnaps: the snapshot listing failed" >&2; echo "listing-failed-$$-$RANDOM$RANDOM"; return 1; }
  printf '%s\n' "$l" | grep -c .
}
# (every object key in JSON file $1 is one of the field names $2..: a path is never a key, the #1081 guard)
keys_only() { python3 -c 'import json,sys
ks=set()
def walk(v):
    if isinstance(v,dict):
        for k,x in v.items(): ks.add(k); walk(x)
    elif isinstance(v,list):
        for x in v: walk(x)
walk(json.load(open(sys.argv[1])))
bad=sorted(ks-set(sys.argv[2:]))
print(" ".join(bad)); sys.exit(1 if bad else 0)' "$@"; }
# (the list $2 in JSON file $1 as "path class" lines, sorted)
report_rows() { python3 -c 'import json,sys
for e in json.load(open(sys.argv[1])).get(sys.argv[2]) or []: print(e["path"], e["class"])' "$1" "$2" | sort; }
itempr1() { # a file that can't be read (0000): the push exits 1, --json lists it as {path, class: permission} with the
            # total, the message names no file, the plain output summarizes it, and no snapshot file is written
  [ "$(id -u)" != 0 ] || { echo "(pr1) skipped as root"; return 77; }
  local g n; g=$(gen); n=$(nsnaps)
  mkdir -p A/d/e && echo u > A/d/e/u && echo v > A/v && chmod 000 A/d/e/u
  $B --json push A > pr.json 2> pr.err; local rc=$?
  chmod 644 A/d/e/u
  [ $rc = 1 ] || { fail "the push exited $rc, wanted 1"; return 1; }
  [ "$(report_rows pr.json unreadable)" = "d/e/u permission" ] || { fail "unreadable: $(report_rows pr.json unreadable)"; return 1; }
  [ "$(jget pr.json unreadable_total)" = 1 ] || { fail "unreadable_total: $(jget pr.json unreadable_total)"; return 1; }
  ! grep -q "d/e/u" pr.err && ! jget pr.json error | grep -q "d/e/u" || { fail "the error message names the file"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "the failed push moved HEAD"; return 1; }
  [ "$(nsnaps)" = "$n" ] || { fail "the failed push wrote a snapshot file ($n before, $(nsnaps) after)"; return 1; }
  chmod 000 A/d/e/u
  $B push A > pr.out 2> pr.err; rc=$?
  chmod 644 A/d/e/u
  [ $rc = 1 ] && grep -q "1 file(s) could not be read: d/e/u (permission)" pr.out || { fail "the plain summary: $(head -n 2 pr.out)"; return 1; }
  [ "$(nsnaps)" = "$n" ] || { fail "the failed plain push wrote a snapshot file"; return 1; }
  # (and once it is readable, the push works)
  expect 0 $B push A
}
itempr2() { # a file that vanishes between the backup's listing and its read (hooks build: removed as the backup asks the
            # local index about it): exit 1, listed as vanished, no snapshot file
  needhooks || return 1
  echo v > A/v && expect 0 $B push A || return 1
  expect 0 $B $FAST pull --to C || return 1
  echo "changed, longer" > C/v
  local g n; g=$(gen); n=$(nsnaps)
  SBCLOUD_TEST_HOOK=in-backup-trust:v SBCLOUD_TEST_HOOK_REMOVE=1 $SBH --json push C > pr.json 2> pr.err; local rc=$?
  [ ! -e C/v ] || { fail "the hook didn't remove C/v"; return 1; }
  [ $rc = 1 ] || { tail -n 3 pr.err; fail "the push exited $rc, wanted 1"; return 1; }
  [ "$(report_rows pr.json unreadable)" = "v vanished" ] || { fail "unreadable: $(report_rows pr.json unreadable)"; return 1; }
  [ "$(gen)" = "$g" ] && [ "$(nsnaps)" = "$n" ] || fail "the failed push moved HEAD or wrote a snapshot file"
}
itempr3() { # a path holding a registered secret (a synthetic marker, registered through the hooks build's
            # SBCLOUD_TEST_REDACT; nothing is derived from the real credentials): scrubbed from the --json list, the
            # plain summary and stderr. The marker is never printed, even on a failure
  needhooks || return 1
  [ "$(id -u)" != 0 ] || { echo "(pr3) skipped as root"; return 77; }
  local mk=SYNTHMARKERpr3Qx7Zk
  echo s > "A/k-$mk" && chmod 000 "A/k-$mk"
  SBCLOUD_TEST_REDACT=$mk $SBH --json push A > pr.json 2> pr.err; local rc1=$?
  SBCLOUD_TEST_REDACT=$mk $SBH push A > pr.out 2>> pr.err; local rc2=$?
  chmod 644 "A/k-$mk"; rm -f "A/k-$mk"
  [ $rc1 = 1 ] && [ $rc2 = 1 ] || { fail "the pushes exited $rc1 and $rc2, wanted 1"; return 1; }
  ! grep -qF "$mk" pr.json pr.out pr.err || { fail "the marker appeared in the output"; return 1; }
  [ "$(report_rows pr.json unreadable)" = "k-[redacted] permission" ] || { fail "the scrubbed entry is missing"; return 1; }
  grep -qF "k-[redacted] (permission)" pr.out || fail "the plain summary lacks the scrubbed entry"
}
itempr4() { # no --json object of a failed push uses a path as a key (the #1081 guard), even for paths named like fields
  [ "$(id -u)" != 0 ] || { echo "(pr4) skipped as root"; return 77; }
  mkdir -p A/error A/path && echo a > A/error/class && echo b > A/unreadable_total && echo c > A/path/x && echo big > A/big
  chmod 000 A/error/class A/unreadable_total A/path
  $B --json push A > pr.json 2> pr.err; local rc=$?
  chmod 755 A/path; chmod 644 A/error/class A/unreadable_total
  [ $rc = 1 ] || { fail "the push exited $rc, wanted 1"; return 1; }
  [ "$(jget pr.json unreadable_total)" = 3 ] || { fail "unreadable_total: $(jget pr.json unreadable_total)"; return 1; }
  keys_only pr.json error unreadable unreadable_total path class head_retries > bad.txt || { fail "keys that aren't field names: $(cat bad.txt)"; return 1; }
  $B --json push A --skip-larger-than 2 --fail-on-skip > ps.json 2> ps.err; rc=$?
  [ $rc = 1 ] || { fail "the --fail-on-skip push exited $rc, wanted 1"; return 1; }
  # (the failed push before it left its marker, so this one says what it adopted: resumed)
  keys_only ps.json error skipped skipped_total path class head_retries resumed index_files packs > bad.txt || { fail "keys that aren't field names: $(cat bad.txt)"; return 1; }
  # (a push that keeps HEAD's versions, and a pull that reports them stale)
  rm -rf A/error A/path A/unreadable_total
  head -c 3000 /dev/urandom > A/old && backdate A/old && expect 0 $B push A || return 1
  head -c 4000 /dev/urandom > A/old
  expect 0 $B --json push A --skip-larger-than 1K || return 1
  cp out.txt ps.json; [ "$(jget ps.json skipped_total)" -gt 0 ] || { fail "no skipped files reported"; return 1; }
  keys_only ps.json head summary skipped skipped_total path class kept generation host index snapshot time head_retries \
    $(python3 -c 'import json,sys; print(" ".join((json.load(open(sys.argv[1])).get("summary") or {}).keys()))' ps.json) > bad.txt \
    || { fail "push: keys that aren't field names: $(cat bad.txt)"; return 1; }
  expect 0 $B --json pull --to P || return 1
  cp out.txt pl.json; [ "$(jget pl.json stale_total)" -gt 0 ] || { fail "the pull reported no stale files"; return 1; }
  keys_only pl.json head restore_bytes restore_files restored stale stale_total path class generation host index snapshot time \
    modify restore unchanged verified not_set modes times attributes > bad.txt || fail "pull: keys that aren't field names: $(cat bad.txt)"
}
itempr5() { # --skip-larger-than: a file over the limit that HEAD has keeps HEAD's version in the new snapshot (never a
            # deletion), a new one is left out; both are reported (`skipped`, too-large, kept true/false), the snapshot
            # records them, and a pull restores the old bytes and reports the path as `stale`
  head -c 300000 /dev/urandom > A/big && backdate A/big && expect 0 $B push A || return 1
  cp A/big big.old && head -c 400000 /dev/urandom > A/big && head -c 500000 /dev/urandom > A/new && echo new > A/small
  local g; g=$(gen)
  $B --json push A --skip-larger-than 256K > pr.json 2> pr.err || { tail -n 3 pr.err; fail "the push failed"; return 1; }
  [ "$(report_rows pr.json skipped)" = "$(printf 'big too-large\nnew too-large')" ] && [ "$(jget pr.json skipped_total)" = 2 ] \
    || { fail "skipped: $(report_rows pr.json skipped)"; return 1; }
  python3 -c 'import json,sys; k={e["path"]:e["kept"] for e in json.load(open(sys.argv[1]))["skipped"]}; sys.exit(0 if k=={"big":True,"new":False} else 1)' pr.json \
    || { fail "kept: $(head -c 300 pr.json)"; return 1; }
  [ "$(gen)" = $((g + 1)) ] || { fail "the push didn't move HEAD"; return 1; }
  $B --json pull --to P > pl.json 2> pl.err || { tail -n 3 pl.err; fail "the pull failed"; return 1; }
  cmp -s P/big big.old || { fail "the skipped file doesn't restore with its old bytes"; return 1; }
  [ ! -e P/new ] && [ "$(cat P/small)" = new ] || { fail "new was committed, or small wasn't"; return 1; }
  [ "$(report_rows pl.json stale)" = "big too-large" ] && [ "$(jget pl.json stale_total)" = 1 ] \
    || { fail "the pull's stale list: $(report_rows pl.json stale)"; return 1; }
  rm -rf P && expect 0 $B pull --to P || return 1
  grep -q "1 file(s) restored at an older version.*big (too-large)" out.txt || { fail "the plain pull doesn't say big is stale"; return 1; }
  # (pushed under a limit it fits: committed whole, and no longer stale)
  expect 0 $B push A --skip-larger-than 1M || return 1
  rm -rf P && expect 0 $B --json pull --to P && cmp -s P/big A/big && cmp -s P/new A/new || { fail "the push under the limit didn't commit big and new"; return 1; }
  [ -z "$(jget out.txt stale_total)" ] || fail "still stale after a full push"
}
itempr6() { # --fail-on-skip (and --keep-both): a file over the limit fails the push before anything is uploaded, with the
            # `skipped` list; a kept file that the backup would read after all (--hash) fails it as too-large. No
            # snapshot file is written either way
  head -c 300000 /dev/urandom > A/big && backdate A/big && expect 0 $B push A || return 1
  head -c 400000 /dev/urandom > A/big
  local g n; g=$(gen); n=$(nsnaps)
  $B --json push A --skip-larger-than 256K --fail-on-skip > pr.json 2> pr.err; local rc=$?
  [ $rc = 1 ] && [ "$(report_rows pr.json skipped)" = "big too-large" ] || { fail "--fail-on-skip: exit $rc, $(head -c 300 pr.json)"; return 1; }
  $B --json push A --skip-larger-than 256K --keep-both > pr.json 2> pr.err; rc=$?
  [ $rc = 1 ] && [ "$(report_rows pr.json skipped)" = "big too-large" ] || { fail "--keep-both: exit $rc, $(head -c 300 pr.json)"; return 1; }
  $B --json push A --skip-larger-than 256K --hash > pr.json 2> pr.err; rc=$?
  [ $rc = 1 ] && [ "$(report_rows pr.json unreadable)" = "big too-large" ] || { fail "--hash: exit $rc, $(head -c 300 pr.json)"; return 1; }
  [ "$(gen)" = "$g" ] && [ "$(nsnaps)" = "$n" ] || fail "a refused push moved HEAD or wrote a snapshot file"
}
itempr8() { # a failed HEAD lookup while planning skips (an injected tree-read error) fails the push before upload: never
            # taken for "not in HEAD", which would leave HEAD's version of the skipped file out of the new snapshot (#1093)
  needhooks || return 1
  head -c 300000 /dev/urandom > A/big && backdate A/big && expect 0 $B push A || return 1
  cp A/big big.old && head -c 400000 /dev/urandom > A/big
  local g n; g=$(gen); n=$(nsnaps)
  SBCLOUD_TEST_HOOK_HEAD_LOOKUP_FAIL=1 $SBH --json push A --skip-larger-than 256K > pr.json 2> pr.err; local rc=$?
  [ $rc = 1 ] || { fail "an injected HEAD lookup error didn't fail the push (exit $rc)"; return 1; }
  [ "$(gen)" = "$g" ] && [ "$(nsnaps)" = "$n" ] || { fail "the failed push moved HEAD or wrote a snapshot"; return 1; }
  # (the next push, without the error, keeps HEAD's version; a pull restores it)
  expect 0 $B push A --skip-larger-than 256K || return 1
  rm -rf P && expect 0 $B pull --to P && cmp -s P/big big.old || fail "HEAD's version of the skipped file was lost"
}
itempr7() { # a sparse file (512 MiB, three 4 KiB data regions) restores sparse: under 16 MiB allocated, bytes identical.
            # Before, a pull wrote it dense (512 MiB)
  python3 -c 'import os,sys
f=open(sys.argv[1],"wb"); f.truncate(512<<20)
for off in (0, 100<<20, (512<<20)-4096-7): f.seek(off); f.write(os.urandom(4096))' A/sparse || return 1
  [ "$(du -k A/sparse | cut -f1)" -lt 16384 ] || { echo "(pr7) this filesystem doesn't keep holes: skipped"; return 77; }
  expect 0 $B push A || return 1
  expect 0 $B pull --to P || return 1
  local k; k=$(du -k P/sparse | cut -f1)
  [ "$k" -lt 16384 ] || { fail "the sparse file restored with $k KiB allocated"; return 1; }
  cmp -s A/sparse P/sparse || fail "the sparse file's bytes differ"
}


itempr9() { # (#1093) a kept file removed after the push planned its skips (hooks build): the snapshot still keeps HEAD's
            # version (kept:true is true: a pull restores the old bytes and reports it stale); one whose folder is
            # removed too can't be placed: the push fails (vanished), HEAD and the snapshot files unchanged
  needhooks || return 1
  mkdir -p A/d A/e && head -c 300000 /dev/urandom > A/d/big && head -c 300000 /dev/urandom > A/e/big2 \
    && backdate A/d/big && backdate A/e/big2 && expect 0 $B push A || return 1
  cp A/d/big big.old && head -c 400000 /dev/urandom > A/d/big
  SBCLOUD_TEST_HOOK=after-skip-plan:d/big SBCLOUD_TEST_HOOK_REMOVE=1 $SBH --json push A --skip-larger-than 256K > pr.json 2> pr.err \
    || { tail -n 3 pr.err; fail "the push failed"; return 1; }
  [ ! -e A/d/big ] || { fail "the hook didn't remove d/big"; return 1; }
  python3 -c 'import json,sys; k={e["path"]:e["kept"] for e in json.load(open(sys.argv[1]))["skipped"]}; sys.exit(0 if k.get("d/big") is True else 1)' pr.json \
    || { fail "skipped: $(head -c 300 pr.json)"; return 1; }
  $B --json pull --to P > pl.json 2> pl.err || { tail -n 3 pl.err; fail "the pull failed"; return 1; }
  cmp -s P/d/big big.old || { fail "the removed kept file was dropped from the snapshot"; return 1; }
  report_rows pl.json stale | grep -qx "d/big too-large" || { fail "the pull doesn't report d/big stale"; return 1; }
  # (its folder removed too)
  head -c 400000 /dev/urandom > A/e/big2
  local g n; g=$(gen); n=$(nsnaps)
  SBCLOUD_TEST_HOOK=after-skip-plan:e SBCLOUD_TEST_HOOK_REMOVE=1 $SBH --json push A --skip-larger-than 256K > pr.json 2> pr.err; local rc=$?
  [ ! -e A/e ] || { fail "the hook didn't remove e"; return 1; }
  [ $rc = 1 ] && report_rows pr.json unreadable | grep -qx "e/big2 vanished" || { fail "exit $rc, $(head -c 300 pr.json)"; return 1; }
  [ "$(gen)" = "$g" ] && [ "$(nsnaps)" = "$n" ] || fail "the refused push moved HEAD or wrote a snapshot file"
}
itempr10() { # (#1093) a first push that skips every file (one 10-byte file, --skip-larger-than 4), and one of an empty
             # folder: HEAD is a usable snapshot with an empty volume (ls and pull work); a later push under a higher
             # limit commits the file
  local v
  for v in skip empty; do
    export SBCLOUD_NAME=cf-$STAMP-$ITEM-$v
    rm -rf F G && mkdir F || return 1
    expect 0 $B init || return 1
    if [ $v = skip ]; then
      printf '0123456789' > F/f
      expect 0 $B --json push F --skip-larger-than 4 || return 1
      [ "$(report_rows out.txt skipped)" = "f too-large" ] || { fail "($v) skipped: $(head -c 300 out.txt)"; return 1; }
    else
      expect 0 $B push F || return 1
    fi
    expect 0 $B ls || return 1
    [ -z "$(cat out.txt)" ] || { fail "($v) ls of the empty volume: $(head -n 3 out.txt)"; return 1; }
    expect 0 $B pull --to G || return 1
    [ -d G ] && [ -z "$(ls -A G)" ] || { fail "($v) the pull of the empty volume: $(ls -A G | head -n 3)"; return 1; }
    printf '0123456789' > F/f
    expect 0 $B push F --skip-larger-than 1K || return 1
    rm -rf G && expect 0 $B pull --to G && [ "$(cat G/f)" = 0123456789 ] || { fail "($v) the later push didn't commit f"; return 1; }
  done
}
itempr11() { # backlog of #1093: --skip-larger-than 0 counts every nonempty file as over the limit (with --fail-on-skip,
             # the push fails); an oversized file whose name isn't UTF-8 is skipped, its bytes never uploaded
  local g n; g=$(gen); n=$(nsnaps)
  $B --json push A --skip-larger-than 0 --fail-on-skip > pr.json 2> pr.err; local rc=$?
  [ $rc = 1 ] && [ "$(jget pr.json skipped_total)" -gt 0 ] || { fail "--skip-larger-than 0 --fail-on-skip: exit $rc"; return 1; }
  [ "$(gen)" = "$g" ] && [ "$(nsnaps)" = "$n" ] || { fail "the refused push moved HEAD or wrote a snapshot file"; return 1; }
  python3 -c 'import os,sys; open(os.path.join(sys.argv[1].encode(), b"odd\xff"), "wb").write(b"0123456789"*100)' A || return 1
  expect 0 $B --json push A --skip-larger-than 100 || return 1
  [ "$(jget out.txt skipped_total)" = 1 ] || { fail "the odd name wasn't skipped: $(head -c 300 out.txt)"; return 1; }
  expect 0 $B pull --to P || return 1
  [ -z "$(ls P | grep '^odd')" ] || fail "the oversized odd-named file was uploaded and restored"
}

itemem1() { # (#1271) sync of a synced folder that is gone makes no version without files, and no folder: exit 1, refused:
            # folder-gone, by a path through a link too, HEAD moved meanwhile or not; --delete-gone does it. The pull
            # that the message names brings the files back. A gone sub-path folder is the same. sync --plan makes no folder
  local g cmd rc i how; expect 0 $B push A && expect 0 $B pull d --to S && expect 0 $B pull --to O || return 1; g=$(gen)
  mv A away && mv S sway && ln -s . here || return 1
  refused() { # WHAT CMD
    $B --json $2 > e.json 2> e.err; rc=$?
    [ $rc = 1 ] && [ "$(jget e.json refused)" = "$1" ] || { tail -n 2 e.err; fail "$2 exited $rc with refused '$(jget e.json refused)', wanted 1 and $1"; return 1; }
    [ "$(gen)" = "$g" ] || { fail "$2 moved HEAD"; return 1; }; }
  # (a link to a folder on a disk that is gone, too)
  ln -s A to-A
  for cmd in "sync A" "sync A --plan" "sync here/A" "sync nowhere/../A" "sync to-A" "sync to-A --plan" "sync S"; do
    refused folder-gone "$cmd" || return 1
    [ ! -e nowhere ] || { fail "$cmd left a folder"; return 1; }
    grep -q -- "--delete-gone" e.err && [ ! -e A ] && [ ! -e S ] || { fail "$cmd: made the folder, or doesn't name the option"; return 1; }
  done
  for cmd in "push A" "push A --force"; do $B $cmd > /dev/null 2>&1; rc=$?; [ $rc = 1 ] && [ "$(gen)" = "$g" ] || { fail "$cmd of a folder that is gone exited $rc"; return 1; }; done
  echo more > O/more && expect 0 $B push O && g=$(gen) && refused folder-gone "sync A" || return 1
  # (what the message says to run)
  $B sync S > /dev/null 2> s.err; grep -q "sb-cloud pull /d --to .*/S\`" s.err && expect 0 $B pull /d --to S && diff -r O/d S > /dev/null || { tail -n 2 s.err; fail "the way back given for a sub-path folder doesn't bring it back"; return 1; }
  # (a dry run, and one that fails, leave no empty folder for the next sync to push)
  expect 0 $B sync A --delete-gone --plan && [ ! -e A ] && [ "$(gen)" = "$g" ] || { fail "sync --delete-gone --plan made the folder or moved HEAD"; return 1; }
  $B --json sync neversynced/x --plan > p.json && [ ! -e neversynced ] && jget p.json restore_files | grep -q "'restore': [1-9]" || { fail "sync --plan made a folder, or doesn't say what it would pull"; return 1; }
  needhooks || return 1
  head -c 3000000 /dev/urandom > O/large && expect 0 $B push O && g=$(gen) || return 1
  SBCLOUD_TEST_FREE_BYTES=1000000 $SBH sync neversynced/x > /dev/null 2> s.err && { fail "a sync of 3 MB into 1 MB succeeded"; return 1; }
  [ ! -e neversynced ] && [ "$(gen)" = "$g" ] || { tail -n 2 s.err; fail "a failed sync left the folder it made, or moved HEAD"; return 1; }
  # (nor one that fails before that: at a name that is too long, at two names that this disk can't tell apart)
  for cmd in "sync neversynced/$(printf 'n%.0s' $(seq 300))" "pull --to neversynced/$(printf 'n%.0s' $(seq 300))"; do
    $B $cmd > /dev/null 2>&1 && { fail "${cmd:0:30}... succeeded"; return 1; }
    $B $cmd --plan > /dev/null 2>&1 && { fail "${cmd:0:30}... --plan succeeded"; return 1; }
    [ ! -e neversynced ] || { fail "${cmd:0:30}... left a folder"; return 1; }
  done
  echo 1 > O/SAME && echo 2 > O/same && expect 0 $B push O && g=$(gen) || return 1
  for cmd in "sync neversynced/x --plan" "sync neversynced/x" "pull --to neversynced/x --plan" "pull --to neversynced/x" "pull --to nowhere/../neversynced/x --plan" "pull --to nowhere/../neversynced/x"; do
    SBCLOUD_TEST_CASEFOLD=1 $SBH $cmd > /dev/null 2> s.err && { fail "$cmd of names that differ in case only succeeded"; return 1; }
    [ ! -e neversynced ] && [ ! -e nowhere ] && [ "$(gen)" = "$g" ] || { tail -n 2 s.err; fail "$cmd, failed, left a folder"; return 1; }
  done
  rm O/SAME O/same && expect 0 $B push O && g=$(gen) || return 1
  expect 0 $B sync neversynced/x && diff -r O neversynced/x > /dev/null && [ "$(gen)" = "$g" ] || { fail "sync of a folder never synced here didn't pull"; return 1; }
  # (one that is there is not gone, by whatever path)
  expect 0 $B sync nowhere/../O && [ ! -e nowhere ] || { fail "sync by a path through a missing folder failed"; return 1; }
  # (gone, but HEAD has nothing at its place: no loss, so not refused as such)
  rm -rf O/d S && expect 0 $B push O && g=$(gen) || return 1
  $B --json sync S --plan > e.json 2> e.err; [ "$(jget e.json refused)" != folder-gone ] || { fail "a gone sub-path folder that HEAD doesn't have is refused"; return 1; }
  expect 0 $B pull --to A && diff -r O A > /dev/null || { fail "a pull into a new folder didn't bring the files back"; return 1; }
  # (a state that says it is a sub-path's folder but not which: no whole volume in its place, nor a plan of it)
  mkdir -p O/d && echo 1 > O/d/one && expect 0 $B push O && expect 0 $B pull d --to S && rm -rf S && g=$(gen) || return 1
  python3 - "$PWD/S" "$HOME/.sb-cloud/$SBCLOUD_NAME.json" <<'PY' || return 1
import json, sys
p = sys.argv[2]; st = json.load(open(p)); del st[sys.argv[1]]["prefix"]; json.dump(st, open(p, "w"))
PY
  for cmd in "sync S" "sync S --plan" "sync S --delete-gone --plan"; do
    expect 1 $B $cmd && [ ! -e S ] && [ "$(gen)" = "$g" ] && grep -q "holds only a sub-path of the volume" err.txt || { fail "$cmd, its state without the sub-path, isn't refused as such"; return 1; }
  done
  # (someone changed a file the gone folder had: nothing is removed, and the advice fits a folder that isn't there)
  rm -rf A && echo new >> O/more && expect 0 $B push O && g=$(gen) || return 1
  $B sync A --delete-gone > /dev/null 2> s.err; rc=$?
  [ $rc = 4 ] && [ ! -e A ] && [ "$(gen)" = "$g" ] && grep -q "is gone, and HEAD's files there have changed" s.err || { tail -n 2 s.err; fail "sync --delete-gone over a changed file exited $rc"; return 1; }
  expect 0 $B pull --to A || return 1
  expect 0 $B pull --to had && rm -rf A && expect 0 $B sync A --delete-gone && [ "$(gen)" = $((g + 1)) ] && [ -d A ] && [ -z "$(ls -A A)" ] || { fail "sync --delete-gone didn't make the version without files"; return 1; }
  # (one this machine never synced is made and pulled into, as before; once HEAD has no files a gone one is no loss)
  rmdir A && expect 0 $B sync A && expect 0 $B sync never || return 1
  # (another folder put there meanwhile isn't synced in place of one that had files)
  rm -rf had; g=$(gen); SBCLOUD_TEST_MKDIR_RACE=setup:$PWD/had expect 1 $SBH sync had && grep -q "another folder is at" err.txt && [ -d had ] && [ "$(gen)" = "$g" ] && rmdir had || { fail "a folder put in place of a gone one that had files was synced: $(cat err.txt)"; return 1; }
  # (one that had no files when it was last synced: nothing of it can go missing, so HEAD's new files are pulled)
  rmdir A && expect 0 $B sync O && echo again > O/again && expect 0 $B push O && expect 0 $B sync A && [ "$(ls A)" = again ] || { fail "sync of a gone folder that had no files didn't pull"; return 1; }
  # (an empty version, and the pull can't record the folder: none is left, nor marked)
  local h=$PWD/home2; mkdir -p O/z O/y && echo 1 > O/y/one && expect 0 $B push O || return 1
  for cmd in "pull z --to fresh/child" "pull z --to fresh/child --plan"; do
    rm -rf "$h"; mkdir -p "$h/.sb-cloud/$SBCLOUD_NAME.lock" && chmod 700 "$h" "$h/.sb-cloud" || return 1
    case $cmd in *--plan) HOME=$h expect 0 $B $cmd || return 1;; *) HOME=$h $B $cmd > /dev/null 2> s.err && { fail "$cmd, its state not recorded, succeeded"; return 1; };; esac
    [ ! -e fresh ] || { tail -n 2 s.err; fail "$cmd, its state not recorded, left a folder"; return 1; }
  done
  cp "$HOME/.sb-cloud/$SBCLOUD_NAME.json" st.good; mkdir there || return 1
  for cmd in "pull z --to fresh/child" "pull z --to there"; do
    SBCLOUD_TEST_FAIL_RECORD=1 $SBH $cmd > /dev/null 2> s.err && { fail "$cmd succeeded, though the folder wasn't recorded"; return 1; }
    [ ! -e fresh ] && [ -d there ] && python3 -c 'import json,sys; a,b=(json.load(open(p)) for p in sys.argv[1:]); sys.exit(a != b)' "$HOME/.sb-cloud/$SBCLOUD_NAME.json" st.good || { tail -n 2 s.err; fail "$cmd, the folder not recorded, left it or its mark"; return 1; }
  done
  SBCLOUD_TEST_FAIL_RECORD=1 $SBH pull y --to there > /dev/null 2>&1; [ -n "$(ls there)" ] && expect 1 $B sync there && grep -q "didn't finish" err.txt && rm -r there || { fail "a filled folder that wasn't recorded lost its mark"; return 1; }
  # (and a sub-path folder that had none: its own mode and time, made anew, are no local change)
  mkdir O/e && chmod 750 O/e && touch -d 2001-01-01 O/e && expect 0 $B push O && expect 0 $B pull e --to E && expect 0 $B pull e --to E2 && g=$(gen) && rmdir E E2 || return 1
  expect 0 $B sync E2 && [ "$(gen)" = "$g" ] && [ "$(stat -c '%a %Y' E2)" = "750 $(date -d 2001-01-01 +%s)" ] || { fail "sync of a gone, empty sub-path folder pushed one, or didn't bring it back as it was"; return 1; }
  echo new > O/e/new && expect 0 $B push O && g=$(gen) && expect 0 $B sync E --plan && [ ! -e E ] || { fail "sync --plan of a gone, empty sub-path folder failed or made it"; return 1; }
  # (one that someone makes again meanwhile isn't this sync's to fill or to remove: it is synced as it is)
  SBCLOUD_TEST_MKDIR_RACE=before:$PWD/E expect 4 $SBH sync E && [ -d E ] && [ "$(gen)" = "$g" ] && rmdir E || { fail "a folder made meanwhile was filled, pushed or removed"; return 1; }
  for how in after setup planned; do
    SBCLOUD_TEST_MKDIR_RACE=$how:$PWD/E expect 4 $SBH sync E && [ -d E ] && [ -z "$(ls -A E)" ] && [ "$(gen)" = "$g" ] && { [ $how = planned ] || [ "$(stat -c %a E)" = 500 ]; } && rmdir E || { fail "a folder put in place of the one made ($how) was filled, changed, pushed or removed"; return 1; }
  done
  # (nor one that changed later, while the sync waited for the folder state's lock: replaced, or given a file that HEAD has too)
  for how in replaced edited; do
    rm -f s.rc; ( SBCLOUD_TEST_HOOK=state-loaded:unused SBCLOUD_TEST_HOOK_SLEEP_MS=3000 $SBH sync E > /dev/null 2> s.err; echo $? > s.rc ) &
    for i in $(seq 1 100); do [ -d E ] && break; sleep 0.05; done; sleep 0.7
    case $how in replaced) mv E moved && mkdir E;; edited) echo mine > E/new;; esac
    wait; [ "$(cat s.rc)" = 4 ] && [ "$(gen)" = "$g" ] && [ "$(cat E/new 2> /dev/null)" = "$([ $how = edited ] && echo mine)" ] || { tail -n 2 s.err; fail "a folder that was $how while the sync waited: exit $(cat s.rc), E has $(ls -A E), '$(cat E/new 2> /dev/null)'"; return 1; }
    rm -rf E moved
  done
  SBCLOUD_TEST_MKDIR_RACE=edit-after:$PWD/E expect 4 $SBH sync E && [ "$(ls -A E)" = theirs ] && [ "$(gen)" = "$g" ] && rm -r E || { fail "a folder that got a file meanwhile was filled, pushed or removed"; return 1; }
  # (one replaced once it was filled, or while that was recorded, isn't taken for a synced folder: its emptiness is no edit)
  cp "$HOME/.sb-cloud/$SBCLOUD_NAME.json" st.good || return 1
  for how in filled recorded; do
    SBCLOUD_TEST_MKDIR_RACE=$how:$PWD/E expect 1 $SBH sync E && grep -q "was replaced meanwhile" err.txt && [ -z "$(ls -A E)" ] && [ "$(stat -c %a E)" != 750 ] && [ "$(cat E.moved/new)" = new ] || { fail "a folder replaced when $how was changed or recorded as synced"; return 1; }
    expect 1 $B sync E && grep -q "didn't finish" err.txt && [ "$(gen)" = "$g" ] || { fail "a folder replaced when $how was pushed as emptied"; return 1; }
    rm -r E E.moved && cp st.good "$HOME/.sb-cloud/$SBCLOUD_NAME.json" || return 1
  done
  # (a pull or sync that fails before it writes, on a damaged folder state or a lock that can't be made, leaves no folder.
  #  In a home of its own: the real one's locks and states are other commands' too)
  local st=$HOME/.sb-cloud/$SBCLOUD_NAME.json; rm -rf "$h"; cp "$st" st.good && mkdir -p "$h/.sb-cloud" && chmod 700 "$h" "$h/.sb-cloud" && cp st.good "$h/.sb-cloud/$SBCLOUD_NAME.json" && touch "$h/.sb-cloud/locks" || return 1
  for cmd in "pull e --to fresh/child" "pull --to fresh/child" "sync E" "sync fresh/child"; do
    HOME=$h $B $cmd > /dev/null 2> s.err && { fail "$cmd without a folder lock succeeded"; return 1; }
    [ ! -e fresh ] && [ ! -e E ] || { tail -n 2 s.err; fail "$cmd, failed at the lock, left a folder"; return 1; }
  done
  # (a plan whose folder can't be locked for its removal leaves it: another command may be in it)
  HOME=$h expect 0 $B pull --to fresh/child --plan && [ -d fresh/child ] && rm -r fresh || { fail "a plan removed a folder that it couldn't lock"; return 1; }
  rm "$h/.sb-cloud/locks" && echo '{"x' > "$h/.sb-cloud/$SBCLOUD_NAME.json" || return 1
  for cmd in "pull e --to fresh/child" "pull --to fresh/child" "sync fresh/child" "pull --to fresh/child --plan"; do
    HOME=$h $B $cmd > /dev/null 2> s.err && { fail "$cmd with a damaged folder state succeeded"; return 1; }
    [ ! -e fresh ] || { tail -n 2 s.err; fail "$cmd, failed at the folder state, left a folder"; return 1; }
  done
  mkdir there3 && HOME=$h expect 1 $B pull --to there3 && rmdir there3 || { fail "a pull into a folder that is there, with a damaged folder state, wrote files into it"; return 1; }
  mkdir there2 && HOME=$h expect 0 $B pull --to there2 --plan && rmdir there2 || { fail "a plan for a folder that is there, with a damaged folder state, failed or put files into it"; return 1; }
  # (nor one that fails after it marked the folder: the state is as it was, so the next sync works)
  for cmd in "pull e --to fresh/child" "pull --to fresh/child" "sync E" "sync fresh/child"; do
    SBCLOUD_TEST_FAIL_RESTORE=1 $SBH $cmd > /dev/null 2> s.err && { fail "$cmd succeeded, though its restore failed"; return 1; }
    [ ! -e fresh ] && [ ! -e E ] || { tail -n 2 s.err; fail "$cmd, its restore failed, left a folder"; return 1; }
    python3 -c 'import json,sys; a,b=(json.load(open(p)) for p in sys.argv[1:]); sys.exit(a != b)' "$st" st.good || { fail "$cmd, its restore failed, left another folder state"; return 1; }
  done
  # (one that crashes while files may be in the folder leaves it marked: a sync would take it for the whole volume)
  expect 0 $B pull --to W || return 1; SBCLOUD_TEST_FAIL_RESTORE=panic $SBH pull e --to W > /dev/null 2> s.err; grep -q panicked s.err || { fail "the pull didn't crash"; return 1; }
  $B sync W > /dev/null 2> s.err; [ $? = 1 ] && [ "$(gen)" = "$g" ] && grep -q "didn't finish\|holds only" s.err || { tail -n 2 s.err; fail "a folder that a pull of a part crashed in is synced as the whole volume"; return 1; }
  # (one that another command has locked is in use, and stays)
  python3 - "$PWD/fresh/child" "$HOME/.sb-cloud/locks" <<'PY' & local pid=$!
import fcntl, hashlib, sys, time
f = open("%s/%s.lock" % (sys.argv[2], hashlib.sha256(sys.argv[1].encode()).digest()[:16].hex()), "w"); fcntl.flock(f, fcntl.LOCK_EX); open("locked", "w").close(); time.sleep(1800)
PY
  for i in $(seq 1 600); do [ -e locked ] && break; sleep 0.1; done; [ -e locked ] || { fail "the lock wasn't taken"; return 1; }
  for cmd in "pull e --to fresh/child --plan" "pull --to fresh/child --plan"; do
    expect 0 $B $cmd && [ -d fresh/child ] && rm -r fresh || { fail "$cmd removed a folder that another command has locked"; return 1; }
  done
  expect 0 $B pull e --to fresh/child/below --plan && [ -d fresh/child ] && [ ! -e fresh/child/below ] && rm -r fresh || { fail "a plan below a folder that another command has locked removed it"; return 1; }
  for cmd in "pull e --to fresh/child" "sync fresh/child"; do
    $B $cmd > /dev/null 2> s.err && { fail "$cmd of a locked folder succeeded"; return 1; }
    grep -q "another sb-cloud command" s.err && [ ! -e fresh ] || { tail -n 2 s.err; fail "$cmd made a folder that another command has locked"; return 1; }
    mkdir -p fresh/child; $B $cmd > /dev/null 2>&1; [ -d fresh/child ] && rm -r fresh || { fail "$cmd removed a folder that another command has locked"; return 1; }
  done
  kill $pid; wait $pid 2> /dev/null; rm locked
  expect 0 $B sync E && [ "$(cat E/new)" = new ] && [ "$(gen)" = "$g" ] || { fail "sync of a gone sub-path folder that had no files didn't pull"; return 1; }
  # (HEAD has no such folder any more: a stop, not a plan to make one)
  rm -r O/e E && expect 0 $B push O && expect 4 $B sync E2 && rmdir E2 && expect 4 $B sync E2 --plan && expect 4 $B sync E2 && [ ! -e E2 ] || fail "sync of an empty folder that HEAD doesn't have didn't stop"
}

itemem4() { # (#1271) a pull into a folder that is gone or empty, killed or not finished: the next sync takes nothing as deleted,
            # and a refused one leaves the state as it was, through a link too; one replaced meanwhile isn't recorded, by any pull
  local g how st=$HOME/.sb-cloud/$SBCLOUD_NAME.json; needhooks || return 1
  mkdir A/none && echo whole > A/whole && expect 0 $B push A && expect 0 $B pull d --to S && expect 0 $B pull none --to Z && expect 0 $B pull --to O || return 1; g=$(gen); cp "$st" st.good
  same() { python3 -c 'import json,sys; a,b=(json.load(open(p)) for p in sys.argv[1:]); sys.exit(a != b)' "$st" st.good; }
  # (A is as O again, and HEAD has every file it had; merging a folder that has some of them makes a version without changes)
  $B ls -r > ls.good || return 1
  back() { expect 0 $B sync A && diff -r O A > /dev/null && $B ls -r | cmp - ls.good && g=$(gen) || { fail "after $1, sync didn't bring the files back, or removed some from HEAD"; return 1; }; }
  rm -rf A; SBCLOUD_TEST_MKDIR_RACE=stop:$PWD/A $SBH pull --to A > /dev/null 2>&1; [ -d A ] && [ -z "$(ls -A A)" ] || { fail "the pull wasn't killed after its mkdir"; return 1; }
  back "a pull that was killed" || return 1
  for how in gone empty; do
    rm -rf A; [ $how = gone ] || mkdir A
    SBCLOUD_TEST_FAIL_RESTORE=panic $SBH pull --to A > /dev/null 2> s.err; grep -q panicked s.err || { fail "the pull didn't crash"; return 1; }
    mkdir -p A && cp -a O/d A/ && back "a crashed pull into a folder that was $how" || return 1
  done
  rm -rf S; SBCLOUD_TEST_MKDIR_RACE=stop:$PWD/S $SBH pull d --to S > /dev/null 2>&1; [ -d S ] || { fail "the pull of a part wasn't killed after its mkdir"; return 1; }
  expect 1 $B sync S && grep -q "didn't finish" err.txt && [ "$(gen)" = "$g" ] && expect 0 $B pull d --to S && diff -r O/d S > /dev/null || { fail "a pull of a part that was killed: sync pushed its emptiness"; return 1; }
  # (a plan of one that is gone makes it for a while: the same when it is killed; one that isn't leaves no trace)
  rm -rf A S; cp "$st" st.good
  for how in "pull --to A" "pull d --to S"; do expect 0 $B $how --plan && [ ! -e A ] && [ ! -e S ] && same || { fail "$how --plan left a folder or another state"; return 1; }; done
  SBCLOUD_TEST_MKDIR_RACE=stop:$PWD/A $SBH pull --to A --plan > /dev/null 2>&1; [ -d A ] && back "a plan that was killed" || return 1
  SBCLOUD_TEST_MKDIR_RACE=stop:$PWD/S $SBH pull d --to S --plan > /dev/null 2>&1; [ -d S ] && expect 1 $B sync S && [ "$(gen)" = "$g" ] || { fail "a killed plan of a part: sync pushed its emptiness"; return 1; }
  expect 0 $B pull d --to S || return 1
  # (nothing is made in one that is gone: that would make it too, with its files missing)
  rm -rf A
  for how in "pull d --to A/x/y" "pull --to A/x" "sync A/x" "pull d --to A/x --plan" "sync A/x --plan"; do
    $B --json $how > e.json 2> e.err; [ $? = 1 ] && [ "$(jget e.json refused)" = folder-gone ] && [ ! -e A ] && [ "$(gen)" = "$g" ] || { tail -n 2 e.err; fail "$how made a folder that is gone, or isn't refused as such"; return 1; }
  done
  # (a half-written file stops the sync, and the pull run again repairs it)
  SBCLOUD_TEST_FAIL_RESTORE=panic $SBH pull --to A > /dev/null 2>&1; mkdir -p A && cp -a O/. A/ && : > A/whole || return 1
  expect 4 $B sync A && [ "$(gen)" = "$g" ] && expect 0 $B pull --to A && diff -r O A > /dev/null && [ "$(gen)" = "$g" ] || { fail "a half-written file was pushed, or a pull didn't repair it"; return 1; }
  # (an older version, and the whole volume in a part's folder, not finished: neither is pushed over HEAD)
  expect 0 $B sync O && echo later > O/later && expect 0 $B push O && expect 0 $B sync A && g=$(gen) && $B ls -r > ls.good || return 1
  SBCLOUD_TEST_FAIL_RECORD=1 $SBH pull --rev HEAD~1 --to A --delete > /dev/null 2>&1; [ ! -e A/later ] || { fail "the older version wasn't pulled"; return 1; }
  back "a pull of an older version that didn't finish" || return 1
  SBCLOUD_TEST_FAIL_RECORD=1 $SBH pull --to S --delete > /dev/null 2>&1; [ -e S/later ] || { fail "the whole volume wasn't pulled"; return 1; }
  expect 1 $B sync S && grep -q "didn't finish" err.txt && $B ls -r | cmp - ls.good && [ "$(gen)" = "$g" ] || { fail "the whole volume in a part's folder was pushed as the part, or at the top"; return 1; }
  rm -r S && expect 0 $B pull d --to S && SBCLOUD_TEST_FAIL_RESTORE=1 $SBH pull --to S > /dev/null 2>&1; expect 1 $B sync S && [ "$(gen)" = "$g" ] || { fail "a part's folder was pushed at the volume's top after a pull of the whole volume that failed"; return 1; }
  # (one with files, at HEAD's version, that lost some: a pull that brings only part of them back is no edit; one that
  #  fails before it writes leaves the base as it was)
  cp "$st" st.good; SBCLOUD_TEST_FAIL_RESTORE=1 $SBH pull --rev HEAD~1 --to A > /dev/null 2>&1; same || { fail "a pull that failed before it wrote anything lost the folder's base"; return 1; }
  find A -mindepth 1 ! -name whole -delete; SBCLOUD_TEST_FAIL_RECORD=1 $SBH pull --to A > /dev/null 2>&1; [ -e A/later ] && rm A/later && back "a pull into a folder with one file that didn't finish" || return 1
  rm -r S && expect 0 $B pull d --to S || return 1
  # (a merge's restore looks too)
  for how in filled recorded; do
    rm -rf A.moved; expect 0 $B sync O && expect 0 $B sync A && echo $how > O/theirs && expect 0 $B push O && echo $how > A/ours || return 1
    SBCLOUD_TEST_MKDIR_RACE=$how:$PWD/A expect 1 $SBH sync A && grep -q "was replaced meanwhile" err.txt && [ -z "$(ls -A A)" ] && expect 0 $B sync O && [ "$(cat O/ours)" = $how ] || { fail "a folder replaced during a merge ($how) was recorded as synced"; return 1; }
    $B ls -r > ls.good; back "a merge whose folder was replaced ($how)" || return 1
  done
  # (one replaced once it was filled, or while that was recorded)
  for how in filled recorded; do
    rm -rf A S A.moved S.moved
    SBCLOUD_TEST_MKDIR_RACE=$how:$PWD/A expect 1 $SBH pull --to A && grep -q "was replaced meanwhile" err.txt && [ -z "$(ls -A A)" ] && diff -r O A.moved > /dev/null || { fail "a folder replaced when $how was recorded as synced"; return 1; }
    back "a pull whose folder was replaced when $how" || return 1
    # (one that had files, too)
    rm -r A.moved; SBCLOUD_TEST_MKDIR_RACE=$how:$PWD/A expect 1 $SBH pull --to A && [ -z "$(ls -A A)" ] && back "a pull into a full folder that was replaced when $how" || return 1
    SBCLOUD_TEST_MKDIR_RACE=$how:$PWD/S expect 1 $SBH pull d --to S && expect 1 $B sync S && grep -q "didn't finish" err.txt && [ "$(gen)" = "$g" ] || { fail "a part's folder replaced when $how was taken as emptied"; return 1; }
    expect 0 $B pull d --to S || return 1
  done
  # (a refused pull: the state as it was, its base record in the volume the same one, for a folder that is gone, empty, or empty
  #  and named by a link; and one that can't be opened after its mkdir is gone again)
  cp "$st" st.good; ln -s Z link; rm -rf A S; mkdir empty && expect 0 $B pull none --to empty && cp "$st" st.good || return 1
  for how in "pull --to A" "pull d --to S" "pull none --to empty" "pull none --to link" "pull --to never/x"; do
    SBCLOUD_TEST_FAIL_RESTORE=1 $SBH $how > /dev/null 2> s.err && { fail "$how succeeded, though its restore failed"; return 1; }
    [ ! -e A ] && [ ! -e S ] && [ ! -e never ] && [ -d empty ] && [ -d Z ] && same || { tail -n 2 s.err; fail "$how, refused, left a folder or another state"; return 1; }
  done
  # (one refused, and another folder in place of the one it made: that one is empty, and no edit)
  SBCLOUD_TEST_MKDIR_RACE=after:$PWD/A SBCLOUD_TEST_FAIL_RESTORE=1 $SBH pull --to A > /dev/null 2>&1; [ -d A ] && [ -z "$(ls -A A)" ] && [ "$(stat -c %a A)" = 500 ] && chmod 755 A && back "a refused pull whose folder was replaced" || return 1
  # (one that another replaced just after the mkdir isn't filled, nor its mode changed)
  SBCLOUD_TEST_MKDIR_RACE=after:$PWD/N2 expect 1 $SBH pull d --to N2 && [ -z "$(ls -A N2)" ] && [ "$(stat -c %a N2)" = 500 ] && rmdir N2 || { fail "a folder put in place of the one a pull made was filled: $(ls -ld N2; ls N2)"; return 1; }
  cp st.good "$st" && rm -r A || return 1
  rmdir Z; SBCLOUD_TEST_FAIL_RECORD=1 $SBH pull none --to Z > /dev/null 2>&1; [ ! -e Z ] && same || { fail "an empty version, not recorded, left its folder or another state"; return 1; }
  for how in "A:pull --to A" "S:pull d --to S" "never/x:pull --to never/x" "never/x:sync never/x"; do
    SBCLOUD_TEST_MKDIR_RACE=unheld:$PWD/${how%%:*} $SBH ${how#*:} > /dev/null 2> s.err && { fail "$how succeeded, though the folder couldn't be opened"; return 1; }
    grep -q unheld s.err && [ ! -e A ] && [ ! -e S ] && [ ! -e never ] && same || { tail -n 2 s.err; fail "$how, its folder not opened, left it or another state"; return 1; }
  done
  expect 0 $B pull --to A && python3 - "$st" st.good "$PWD/A" <<'PY' || { fail "a pull that brought a folder back gave it another base record"; return 1; }
import json, sys
a, b = (json.load(open(p))[sys.argv[3]]["client"] for p in sys.argv[1:3]); sys.exit(a != b or not a)
PY
  # (a gone folder of the whole volume that had no files: one that gets a file before or while the sync plans is merged, nothing removed)
  for how in prepared planned; do
    expect 0 $B sync O && rm -rf A O/* && expect 0 $B push O && expect 0 $B pull --to A && rmdir A && echo $how > O/one && expect 0 $B push O || return 1
    SBCLOUD_TEST_MKDIR_RACE=edit-$how:$PWD/A expect 0 $SBH sync A && [ "$(cat A/theirs)" = theirs ] && [ "$(cat A/one)" = $how ] || { fail "a file that came while a gone folder was synced ($how) was removed"; return 1; }
  done
}
itemem6() { # (#1271) with --fail-on-empty, a folder whose disk goes away during a sync isn't filled, and loses nothing once it is back
  local g how f; needhooks || return 1
  # (--fail-on-empty: its disk went away, and an empty folder is there. That one isn't filled, and the disk keeps what it last matched, so
  #  that a sync, once it is back, takes nothing for deleted)
  for how in "C compared pull" "S compared pull" "C prepared pull" "S prepared pull" "C planned pull" "S planned pull" "C compared edit" "C to-push edit" "S to-push edit" \
             "C to-push both" "C merged both" "C committed both" "C to-compare both" "C to-restore both" "C to-write both" "C pushed edit" "S pushed edit"; do
    set -- $how; rm -rf C S O C.moved S.moved; expect 0 $B pull --to C && expect 0 $B pull d --to S && expect 0 $B pull --to O || return 1
    [ $3 = pull ] || echo "$how" > $1/edit
    [ $3 = edit ] || { echo "$how" > O/d/new; expect 0 $B push O || return 1; }; g=$(gen)
    if [ $2 = pushed ]; then
      SBCLOUD_TEST_MKDIR_RACE=pushed:$PWD/$1 expect 0 $SBH --json sync $1 --fail-on-empty && [ "$(jget out.txt replaced)" = True ] && [ "$(gen)" = $((g + 1)) ]
    else
      SBCLOUD_TEST_MKDIR_RACE=$2:$PWD/$1 expect 1 $SBH --json sync $1 --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ]
    fi && [ -d $1.moved ] && [ -z "$(ls -A $1)" ] && g=$(gen) || { fail "a sync --fail-on-empty whose disk went away ($how): $(cat out.txt err.txt)"; return 1; }
    # (a part that both changed is a stop of its own: exit 4)
    if [ "$1 $3" = "S pull" ]; then expect 4 $B sync $1 --fail-on-empty; else expect 1 $B --json sync $1 --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ]; fi && [ -z "$(ls -A $1)" ] && [ "$(gen)" = "$g" ] || { fail "the place of a disk that went away ($how) was filled, or taken as emptied: $(cat out.txt)"; return 1; }
    rmdir $1 && mv $1.moved $1 && expect 0 $B sync $1 --fail-on-empty && rm -rf F && expect 0 $B pull --to F && [ "$(cat F/x)" = AAAA ] || return 1
    f=F; [ $1 = C ] || f=F/d
    [ $3 = edit ] || [ "$(cat F/d/new)" = "$how" ] || { fail "a disk that came back ($how) deleted what the others added"; return 1; }
    [ $3 = pull ] || [ "$(cat $f/edit)" = "$how" ] || { fail "the edit on a disk that came back ($how) is lost"; return 1; }
    diff -r $f $1 || { fail "a disk that came back ($how) isn't what HEAD has"; return 1; }
  done
}
itemem7() { # (#1271) what a push or a merge has put in HEAD is what a folder that goes away then matches, whatever stops the rest
  local how i f; needhooks || return 1
  # (what was pushed, or merged, is what the disk has: a file deleted there and put back in HEAD since comes back, instead of being deleted again)
  # (empty: with --fail-on-empty; gone: one that isn't there; fail: the comparison itself fails)
  for how in "pushed push empty" "pushed sync empty" "pushed push gone" "committed merge empty" "committed merge gone" "to-compare merge empty" "to-compare merge gone" "to-compare merge fail" "to-compare merge gonefail" \
             "after-compare merge fail" "after-compare merge gonefail" "to-restore merge empty" "to-restore merge gone" "to-write merge empty" "to-write merge gone" "filled merge empty" "filled merge gone" "recorded merge empty" "recorded merge gone"; do
    set -- $how; rm -rf C O C.moved; expect 0 $B pull --to C && echo "$how" > C/back && expect 0 $B push C && expect 0 $B pull --to O && rm C/back || return 1
    case $3 in gone*) f=gone-$1:$PWD/C;; *) f=$1:$PWD/C;; esac
    if [ $2 = merge ]; then
      i=; case $3 in *fail) i=SBCLOUD_TEST_FAIL_COMPARE=1;; esac
      echo "$how" > O/theirs && expect 0 $B push O && expect 1 env $i SBCLOUD_TEST_MKDIR_RACE=$f $SBH sync C --fail-on-empty && grep -q "HEAD has the merge" err.txt
    else SBCLOUD_TEST_MKDIR_RACE=$f expect 0 $SBH $2 C --fail-on-empty; fi && [ -d C.moved ] && [ -z "$(ls -A C 2> /dev/null)" ] && ! $B cat back > /dev/null 2>&1 || { fail "a $2 whose disk went away ($how): $(cat out.txt err.txt)"; return 1; }
    case $3 in gone*) [ ! -e C ];; *) rmdir C;; esac || { fail "a folder was made in place of one that is gone ($how)"; return 1; }
    mv O/back back.keep && expect 0 $B sync O && mv back.keep O/back && expect 0 $B push O && mv C.moved C && expect 0 $B sync C --fail-on-empty && [ "$(cat C/back) $($B cat back)" = "$how $how" ] || { fail "a disk that came back after a $2 ($how) deleted a file that was put back in HEAD"; return 1; }
    [ $2 != merge ] || [ "$(cat C/theirs)" = "$how" ] || { fail "the merge isn't in the folder that came back ($how)"; return 1; }
  done
}
itemem8() { # (#1271) a disk often goes away as a file that can't be read, or no space: whatever stops a command, the next sync doesn't take
            # what is missing in its mount point as deleted
  [ "$(id -u)" != 0 ] || { echo "(em8) skipped as root"; return 77; }
  local how flag g pid i; needhooks || return 1
  for flag in "" --fail-on-empty; do
    for how in "C push unread" "C sync unread" "C keep unread" "S push unread" "S sync unread" "C sync both" "S sync both" "C sync space" "S sync space" "C pull space" "S pull space"; do
      set -- $how; [ "$flag $2" != "--fail-on-empty pull" ] || continue
      chmod -R u+rwX C* S* 2> /dev/null; rm -rf C S O C.moved S.moved; expect 0 $B pull --to C && expect 0 $B pull d --to S && expect 0 $B pull --to O || return 1
      case $3 in both) echo mine > $1/$([ $1 = S ] || echo d/)k;; unread) echo "$how" > $1/edit; chmod 000 $1/edit;; esac
      [ "$3" = unread ] && [ $2 != keep ] || { echo "$how $flag" > O/d/k && expect 0 $B push O || return 1; }; g=$(gen)
      case $2 in keep) set -- $1 "push --keep-both" $3;; pull) set -- $1 "pull $([ $1 = C ] || echo d) --delete --to" $3;; esac
      SBCLOUD_TEST_FREE_BYTES=$([ $3 = space ] && echo 1) SBCLOUD_TEST_MKDIR_RACE=stopped:$PWD/$1 expect 1 $SBH --json $2 $1 $flag && [ -d $1.moved ] && [ -z "$(ls -A $1)" ] && [ "$(gen)" = "$g" ] || { fail "a command that stops once its disk went away ($how $flag): $(cat out.txt err.txt)"; return 1; }
      case $3 in unread) grep -q "edit" out.txt err.txt;; space) grep -q "space" out.txt err.txt;; both) grep -q "both changed" err.txt;; esac || { fail "it doesn't say what stopped it ($how $flag): $(cat out.txt err.txt)"; return 1; }
      [ -n "$(jget out.txt stopped_by)" ] && ! jget out.txt stopped_by | grep -q "replaced meanwhile\|another folder" || { fail "--json doesn't say what stopped it ($how $flag): $(cat out.txt)"; return 1; }
      if [ -z "$flag" ]; then
        [ "$(grep -o "was replaced meanwhile\|another folder is at" err.txt | wc -l)" = 1 ] && if [ $1 = C ]; then expect 0 $B sync C && [ "$(cat C/x)" = AAAA ]; else expect 1 $B sync S && grep -q "didn't finish" err.txt; fi && [ "$(gen)" = "$g" ] || { fail "a sync after a disk went away ($how) deleted what its mount point lacks: $(cat err.txt)"; return 1; }
        continue
      fi
      [ "$(jget out.txt refused)" = empty-folder ] && rmdir $1 && mv $1.moved $1 && { [ $3 != unread ] || chmod 600 $1/edit; } || { fail "a command whose disk went away ($how $flag): $(cat out.txt)"; return 1; }
      if [ $3 = both ]; then expect 4 $B sync $1; else expect 0 $B sync $1 --fail-on-empty; fi && [ "$($B cat x) $([ $3 != unread ] || $B cat $([ $1 = C ] || echo d/)edit)" = "AAAA $([ $3 != unread ] || echo "$how")" ] || { fail "a disk that came back ($how)"; return 1; }
    done
  done
  # (while the files are read: the pause is in the read of a folder without a pull's local index)
  chmod -R u+rwX C; rm -rf C C.orig pause.*; expect 0 $B pull --to C && rm -f ~/.sb-cloud/index/"$SBCLOUD_NAME"-* && for i in 1 2 3 4; do echo $i > C/e$i; done && g=$(gen) || return 1
  SBCLOUD_TEST_PAUSE_AFTER_OPEN="$PWD/pause" $SBH push C > s.out 2> s.err & pid=$!
  for i in $(seq 3000); do [ -e pause.ready ] && break; sleep 0.1; done
  [ -e pause.ready ] || { kill $pid 2> /dev/null; fail "the push never opened a file: $(cat s.out s.err)"; return 1; }
  mv C C.orig && mkdir C; touch pause.go; wait $pid; i=$?
  [ $i = 1 ] && [ "$(gen)" = "$g" ] && grep -q "was replaced meanwhile" s.err && expect 0 $B sync C && [ "$(gen)" = "$g" ] && [ "$(cat C/x)" = AAAA ] || { fail "a push whose disk went away while it was read exited $i: $(cat s.err)"; return 1; }
}
itemem9() { # (#1275 Codex) a path through a file is refused; a pull and a plan too refuse a folder that goes away, or is emptied, at once
  local how cmd dir g; needhooks || return 1
  # (`file/../D` is no path to the system, and isn't D: what is there stays. One through a folder that isn't there is made, as before)
  mkdir D && echo keep > D/mine && echo x > file && ln -s file tofile && g=$(gen) || return 1
  for dir in file/../D tofile/../D file/D; do
    for cmd in "pull --delete --to" "pull --to" "pull --delete --plan --to" "pull d --delete --to" "sync" "sync --plan" "sync --delete-gone"; do
      expect 1 $B $cmd $dir && [ "$(ls D) $(cat D/mine) $(cat file)" = "mine keep x" ] && [ "$(gen)" = "$g" ] || { fail "$cmd $dir went through a file: $(ls D)"; return 1; }
    done
  done
  expect 0 $B pull --to missing/../D2 && [ "$(cat D2/x)" = AAAA ] || { fail "a pull to missing/../D2"; return 1; }
  # (one replaced before a sync's pull has looked at anything is refused as such, not only as another folder)
  for dir in C S; do
    rm -rf C S O C.moved S.moved; expect 0 $B pull --to C && expect 0 $B pull d --to S && expect 0 $B pull --to O && echo $dir > O/d/new && expect 0 $B push O || return 1
    SBCLOUD_TEST_MKDIR_RACE=held:$PWD/$dir expect 1 $SBH --json sync $dir --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ] && [ -d $dir.moved ] && [ -z "$(ls -A $dir)" ] && rmdir $dir && mv $dir.moved $dir && expect 0 $B sync $dir --fail-on-empty || { fail "a sync whose folder was replaced as its pull began ($dir): $(cat out.txt err.txt)"; return 1; }
  done
  # (a plan reads the folder too: one emptied before that is refused, or said, as a push would)
  for dir in C S; do
    rm -rf C S; expect 0 $B pull --to C && expect 0 $B pull d --to S && g=$(gen) || return 1
    SBCLOUD_TEST_MKDIR_RACE=empty-to-plan:$PWD/$dir expect 1 $SBH --json push $dir --plan --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ] || { fail "a plan of a folder ($dir) that was emptied meanwhile isn't refused: $(cat out.txt)"; return 1; }
    rm -rf $dir; expect 0 $B pull $([ $dir = C ] || echo d) --to $dir && SBCLOUD_TEST_MKDIR_RACE=empty-to-plan:$PWD/$dir expect 0 $SBH --json push $dir --plan && [ "$(jget out.txt emptied)" = True ] && [ "$(gen)" = "$g" ] || { fail "a plan of a folder ($dir) that was emptied meanwhile doesn't say so: $(cat out.txt)"; return 1; }
  done
}
itemem10() { # (#1275 Codex) a plan whose folder is replaced meanwhile fails, and leaves the other one no base, unless that is another
             # command's own
  local how cmd dir want g i pid other st=$HOME/.sb-cloud/$SBCLOUD_NAME.json; needhooks || return 1
  # (a plan, its folder replaced by an empty one: what the state had isn't that one's, so the next sync deletes nothing. With
  #  --fail-on-empty it is the place of a disk that went away, whose record stays)
  for how in "C sync --plan" "C push --plan" "C push --keep-both --plan" "moved C push --keep-both --plan" "S sync --plan" "S push --plan" "C pull --plan --to" "S pull d --plan --to"; do
    set -- $how; i=; [ $1 != moved ] || { i=1; shift; }; dir=$1; shift; cmd="$*"
    for want in "" --fail-on-empty; do
      case "$cmd $want" in pull*--fail*) continue;; esac
      rm -rf C S O C.moved S.moved && expect 0 $B pull --to C && expect 0 $B pull d --to S && expect 0 $B pull --to O || return 1
      # (HEAD moved: a plan of a merge)
      [ -z "$i" ] || { echo "$want." > O/theirs && expect 0 $B push O || return 1; }; g=$(gen)
      SBCLOUD_TEST_MKDIR_RACE=stopped:$PWD/$dir expect 1 $SBH --json $cmd $dir $want && [ -d $dir.moved ] && [ -z "$(ls -A $dir)" ] && [ "$(gen)" = "$g" ] || { fail "$cmd $want of a folder ($dir) that was replaced: $(cat out.txt err.txt)"; return 1; }
      if [ -n "$want" ]; then
        [ "$(jget out.txt refused)" = empty-folder ] && rmdir $dir && mv $dir.moved $dir && echo more > $dir/more && rm $dir/$([ $dir = C ] && echo z || echo k) && expect 0 $B sync $dir && [ "$(gen)" = $((g + 1)) ] || { fail "$cmd $want: the disk's record is gone"; return 1; }
        rm $dir/more; expect 0 $B sync $dir && echo z > O.z && if [ $dir = C ]; then mv O.z C/z; else echo keep > S/k; fi && expect 0 $B sync $dir || return 1
        continue
      fi
      grep -q "was replaced meanwhile" err.txt || { fail "$cmd doesn't say that $dir was replaced: $(cat err.txt)"; return 1; }
      if [ $dir = C ]; then expect 0 $B sync C && [ "$(cat C/x)" = AAAA ]; else expect 1 $B sync S && grep -q "didn't finish" err.txt; fi && [ "$(gen)" = "$g" ] || { fail "after $cmd of a folder that was replaced, a sync deleted what the other one lacks: $(cat out.txt err.txt)"; return 1; }
    done
  done
  # (a plan leaves the folder's own mode, a pull that writes changes it meanwhile)
  rm -rf S S.moved && expect 0 $B pull d --to S && chmod 550 S && expect 0 $B pull d --plan --to S && [ "$(stat -c %a S)" = 550 ] && chmod 750 S || { chmod 750 S; fail "a plan changed the mode of the folder"; return 1; }
  # (one never synced here has no record: refused in the same way)
  rm -rf N N.moved && mkdir N && echo n > N/n && SBCLOUD_TEST_MKDIR_RACE=stopped:$PWD/N expect 1 $SBH --json sync N --plan --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ] || { fail "a plan of a folder never synced here that was replaced: $(cat out.txt err.txt)"; return 1; }
  # (one that is gone: the state stays. And one that another command has made and recorded meanwhile, or that
  #  another command has locked, keeps what that one recorded)
  rm -rf C C.moved && expect 0 $B pull --to C && cp "$st" st.good || return 1
  SBCLOUD_TEST_MKDIR_RACE=gone-stopped:$PWD/C expect 0 $SBH sync C --plan && [ ! -e C ] && cmp "$st" st.good && mv C.moved C || { fail "a plan of a folder that is gone changed the state"; return 1; }
  for how in recorded locked; do
    rm -rf C C.moved pause.* locked && expect 0 $B pull --to C || return 1
    SBCLOUD_TEST_PAUSE_PLANNED="$PWD/pause" $SBH sync C --plan > s.out 2> s.err & pid=$!
    for i in $(seq 3000); do [ -e pause.ready ] && break; sleep 0.1; done
    [ -e pause.ready ] || { kill $pid 2> /dev/null; fail "the plan never got to its end: $(cat s.out s.err)"; return 1; }
    other=; mv C C.moved && mkdir C && if [ $how = recorded ]; then expect 0 $B pull z --to F1 && expect 0 $B pull --to C --rev HEAD~1; else
      python3 - "$PWD/C" "$HOME/.sb-cloud/locks" <<'PY' &
import fcntl, hashlib, sys, time
f = open("%s/%s.lock" % (sys.argv[2], hashlib.sha256(sys.argv[1].encode()).digest()[:16].hex()), "w"); fcntl.flock(f, fcntl.LOCK_EX); open("locked", "w").close(); time.sleep(600)
PY
      other=$!; for i in $(seq 600); do [ -e locked ] && break; sleep 0.1; done; [ -e locked ]; fi && cp "$st" st.good || { kill $pid $other 2> /dev/null; fail "the other command ($how)"; return 1; }
    touch pause.go; wait $pid; i=$?; [ -z "$other" ] || { kill $other; wait $other 2> /dev/null; }
    [ $i = 1 ] && grep -q "was replaced meanwhile" s.err && cmp "$st" st.good || { fail "a plan changed what another command has for the folder ($how), or exited $i: $(cat s.err)"; return 1; }
  done
}
itemem11() { # (#1275 Codex) a disk that goes away just when a pull has filled it: nothing counts as deleted once it is back. A part's folder
             # may be marked as not finished then, which a pull ends
  local how dir want g; needhooks || return 1
  for how in "S restored" "S filled" "S recorded" "C filled" "C recorded" "S gone-restored" "S gone-filled" "S gone-recorded" "C gone-filled" "C gone-recorded"; do
    set -- $how; dir=$1; rm -rf C S O C.moved S.moved; expect 0 $B pull --to C && expect 0 $B pull d --to S && expect 0 $B pull --to O && echo "$how" > O/d/new && expect 0 $B push O && $B ls -r > ls.good && g=$(gen) || return 1
    SBCLOUD_TEST_MKDIR_RACE=$2:$PWD/$dir expect 1 $SBH sync $dir --fail-on-empty && [ -d $dir.moved ] && [ -z "$(ls -A $dir 2> /dev/null)" ] || { fail "a sync whose disk went away ($how): $(cat out.txt err.txt)"; return 1; }
    # (its place isn't filled, nor taken as emptied)
    expect 1 $B sync $dir --fail-on-empty && [ "$(gen)" = "$g" ] && [ -z "$(ls -A $dir 2> /dev/null)" ] || { fail "the place of a disk that went away ($how) was used: $(cat out.txt err.txt)"; return 1; }
    case $2 in gone*) [ ! -e $dir ];; *) rmdir $dir;; esac && mv $dir.moved $dir || return 1
    case $how in *recorded | C*) ;; *) expect 1 $B sync $dir --fail-on-empty && grep -q "didn't finish" err.txt && expect 0 $B pull d --to S || { fail "a part's disk that came back ($how): $(cat out.txt err.txt)"; return 1; };; esac
    want=O; [ $dir = C ] || want=O/d
    # (the whole volume's may merge: a version without changes)
    expect 0 $B sync $dir --fail-on-empty && { [ $dir = C ] || [ "$(gen)" = "$g" ]; } && $B ls -r | cmp - ls.good && diff -r $want $dir || { fail "a disk that came back ($how) isn't at the version pulled: $(cat out.txt err.txt)"; return 1; }
  done
}
itemem5() { # (#1271) a folder replaced while a merge or a push works on it gets no base: the next sync deletes nothing. A plan
            # writes no base record and leaves an entry of an older format as it is; one whose state can't be put back fails
  local g how id pid i f st=$HOME/.sb-cloud/$SBCLOUD_NAME.json; needhooks || return 1
  expect 0 $B pull --to C && expect 0 $B pull --to O && expect 0 $B pull d --to S || return 1
  # (x, d/k, z and what the others added; and what this folder added, if the merge got it into HEAD)
  whole() { rm -rf F && expect 0 $B pull --to F && [ "$(cat F/x F/d/k F/z F/other)" = "AAAA
keep
z
mine" ] && [ "$(cat F/y)" = "$1" ] && [ "$(cat F/w 2> /dev/null)" = "$2" ] || { fail "after a merge whose folder was replaced ($1), a sync took files from HEAD: $(ls F)"; return 1; }; }
  local w=
  for how in changed compare merged to-restore to-write; do
    rm -rf C C.orig C.moved; expect 0 $B sync O && expect 0 $B pull --to C || return 1
    echo "$how" > O/y; expect 0 $B push O || return 1; g=$(gen); echo "$how" > C/w
    case $how in
      changed|compare)
        rm -f pause.*; [ $how = changed ] && f= || f=SBCLOUD_TEST_FAIL_COMPARE=1
        env $f SBCLOUD_TEST_PAUSE_BEFORE_RESTORE="$PWD/pause" $SBH sync C > /dev/null 2> s.err & pid=$!
        for i in $(seq 3000); do [ -e pause.ready ] && break; sleep 0.1; done
        [ -e pause.ready ] || { kill $pid 2> /dev/null; fail "the merge never reached its restore"; return 1; }
        mv C C.orig && mkdir C && echo mine > C/other; touch pause.go; wait $pid; i=$?;;
      *) SBCLOUD_TEST_MKDIR_RACE=$how:$PWD/C $SBH sync C > /dev/null 2> s.err; i=$?; [ -d C.moved ] && [ -z "$(ls -A C)" ] || { fail "the folder put in place of the merged one ($how) was filled"; return 1; }; echo mine > C/other;;
    esac
    [ $how = merged ] || { w=$how; g=$((g + 1)); }
    [ $i = 1 ] && [ "$(gen)" = "$g" ] && grep -q "was replaced meanwhile" s.err && [ "$(ls C)" = other ] || { tail -n 2 s.err; fail "a merge whose folder was replaced ($how) exited $i"; return 1; }
    grep -q "$([ $how = merged ] && echo "isn't committed" || echo "HEAD has the merge")" s.err || { tail -n 2 s.err; fail "it doesn't say whether HEAD has the merge ($how)"; return 1; }
    expect 0 $B sync C --fail-on-empty && whole "$how" "$w" || return 1
  done
  # (a push: HEAD has what it read, and the other folder is as one never synced here)
  echo more > C/more; rm -rf C.moved; SBCLOUD_TEST_MKDIR_RACE=pushed:$PWD/C expect 0 $SBH --json push C && [ "$(jget out.txt replaced)" = True ] && [ -z "$(ls -A C)" ] && g=$(gen) || { fail "a push whose folder was replaced doesn't say so"; return 1; }
  expect 0 $B sync C && [ "$(gen)" = "$g" ] && [ "$(cat C/more C/x)" = "more
AAAA" ] || { fail "a folder put in place of the one pushed was taken as emptied"; return 1; }
  for how in push sync; do
    # (/d in HEAD as C has it, then a change elsewhere)
    rm -rf S S.moved; expect 0 $B push C && expect 0 $B pull d --to S && echo $how > C/$how && expect 0 $B push C && { [ $how = sync ] || echo more > S/more; } || return 1
    SBCLOUD_TEST_MKDIR_RACE=pushed:$PWD/S expect 0 $SBH --json $how S && [ "$(jget out.txt replaced)" = True ] && [ -z "$(ls -A S)" ] && g=$(gen) || { fail "a $how of a part whose folder was replaced doesn't say so"; return 1; }
    expect 1 $B sync S && grep -q "didn't finish" err.txt && [ "$(gen)" = "$g" ] || { fail "a folder put in place of a part's ($how) was taken as emptied"; return 1; }
    expect 0 $B sync C || return 1
  done
  # (one that is gone after the push is recorded as pushed: a sync refuses it as gone)
  rm -rf C C.moved && expect 0 $B pull --to C && echo last > C/last && SBCLOUD_TEST_MKDIR_RACE=gone-pushed:$PWD/C expect 0 $SBH --json push C && [ "$(jget out.txt replaced 2> /dev/null)" != True ] && [ ! -e C ] && g=$(gen) || { fail "a push whose folder is gone after it: $(cat out.txt err.txt)"; return 1; }
  expect 1 $B --json sync C && [ "$(jget out.txt refused)" = folder-gone ] && [ "$(gen)" = "$g" ] || { fail "a folder gone after its push isn't refused as gone: $(cat out.txt)"; return 1; }
  # (an empty folder replaced before a pull that is refused: the other one doesn't get its state back)
  rm -rf E E.moved && expect 0 $B pull --to E && rm -rf E && mkdir E || return 1
  SBCLOUD_TEST_FREE_BYTES=1 SBCLOUD_TEST_MKDIR_RACE=prepared:$PWD/E expect 1 $SBH pull --to E && grep -q "was replaced meanwhile" err.txt && [ -z "$(ls -A E)" ] && expect 0 $B sync E && [ "$(gen)" = "$g" ] && [ "$(cat E/x)" = AAAA ] || { fail "a folder put in place of an empty one was taken as emptied: $(ls E; cat err.txt)"; return 1; }
  # (a part's folder replaced once it is filled: the other one doesn't get /d's mode and tags)
  chmod 750 E/d && expect 0 $B push E && rm -rf S S.moved || return 1
  SBCLOUD_TEST_MKDIR_RACE=restored:$PWD/S expect 1 $SBH pull d --to S && [ -d S.moved ] && [ "$(stat -c %a S)" = 755 ] || { fail "a folder put in place of a part's got its mode: $(ls -ld S; cat err.txt)"; return 1; }
  rm -rf S S.moved; expect 0 $B pull d --to S && rm -rf C && expect 0 $B pull --to C || return 1
  # (another folder in its place before a push, or a sync, reads it: it isn't pushed, and a sync's pull removes nothing from it)
  swap() { # swap FOLDER COMMAND...  (the folder is replaced by one with a file of its own just before the backup)
    local f=$1 pid i; shift; rm -rf pause.* $f.orig; SBCLOUD_TEST_PAUSE_BEFORE_BACKUP="$PWD/pause" $SBH "$@" > s.out 2> s.err & pid=$!
    for i in $(seq 3000); do [ -e pause.ready ] && break; sleep 0.1; done
    [ -e pause.ready ] || { kill $pid 2> /dev/null; return 9; }
    mv $f $f.orig && mkdir $f && { [ -n "${bare:-}" ] || echo mine > $f/own; }; touch pause.go; wait $pid
  }
  # (with --fail-on-empty too: this one has a file, so it is no disk that went away)
  for how in "C push C" "C sync C" "C sync C --fail-on-empty" "S push S" "S sync S"; do
    set -- $how; rm -rf C S; expect 0 $B pull --to C && expect 0 $B pull d --to S && echo "$how" > $1/edit && g=$(gen) || return 1
    swap "$@"; i=$?
    [ $i = 1 ] && [ "$(gen)" = "$g" ] && grep -q "nothing was pushed.*was replaced meanwhile" s.err && [ "$(ls $1)" = own ] || { fail "a $2 of a folder replaced before it was read exited $i: $(cat s.err)"; return 1; }
    if [ $1 = C ]; then expect 0 $B sync C && [ "$(cat C/own C/x)" = "mine
AAAA" ] && $B rm own > /dev/null; else expect 1 $B sync S && grep -q "didn't finish" err.txt; fi || { fail "the folder put in place of $1 was taken for it"; return 1; }
  done
  for how in "C compared edit" "C compared moved" "C compared same" "S compared edit" "S compared moved" "S compared same" "C to-pull moved" "S to-pull moved" \
             "C prepared moved" "S prepared moved" "C planned moved" "S planned moved" "C to-push edit" "C to-push both" "S to-push edit"; do
    set -- $how; rm -rf C S O C.moved S.moved; expect 0 $B pull --to C && expect 0 $B pull d --to S && expect 0 $B pull --to O || return 1
    case $3 in edit|both) echo "$how" > $1/edit;; esac
    case $3 in moved|both) echo "$how" > O/d/edit; expect 0 $B push O || return 1;; esac; g=$(gen)
    SBCLOUD_TEST_MKDIR_RACE=$2:$PWD/$1 expect 1 $SBH sync $1 && [ "$(grep -o "was replaced meanwhile\|another folder is at" err.txt | wc -l)" = 1 ] && [ -d $1.moved ] && [ -z "$(ls -A $1)" ] && [ "$(gen)" = "$g" ] || { fail "a sync whose folder was replaced ($how): $(cat err.txt)"; return 1; }
    if [ $1 = C ]; then expect 0 $B sync C && [ "$(gen)" = "$g" ] && [ -e C/x ]; else expect 1 $B sync S && grep -q "didn't finish" err.txt; fi || { fail "the folder put in place of the one synced ($how) was taken for it"; return 1; }
  done
  # (replaced after a merge looked at it, with nothing to merge, and before a first version)
  rm -rf C C.moved; expect 0 $B pull --to C && echo kb > C/kb && SBCLOUD_TEST_MKDIR_RACE=to-push:$PWD/C expect 1 $SBH push --keep-both C && grep -q "was replaced meanwhile" err.txt && [ -z "$(ls -A C)" ] && [ "$(gen)" = "$g" ] || { fail "a push --keep-both whose folder was replaced: $(cat err.txt)"; return 1; }
  ( export SBCLOUD_NAME=$SBCLOUD_NAME-n; rm -rf N N.moved; mkdir N && echo n > N/n && expect 0 $B init && SBCLOUD_TEST_MKDIR_RACE=to-push:$PWD/N expect 1 $SBH sync N && grep -q "was replaced meanwhile" err.txt && [ "$(gen)" = 0 ] ) || { fail "a first sync whose folder was replaced: $(cat err.txt)"; return 1; }
  # (one with a file of its own, put there while the pull was planned: that file stays)
  for how in "C prepared" "C planned" "S prepared" "S planned"; do
    set -- $how; rm -rf C S O C.moved S.moved; expect 0 $B pull --to C && expect 0 $B pull d --to S && expect 0 $B pull --to O && echo "$how" > O/d/edit && expect 0 $B push O || return 1
    SBCLOUD_TEST_MKDIR_RACE=own-$2:$PWD/$1 expect 1 $SBH sync $1 --fail-on-empty && grep -q "was replaced meanwhile" err.txt && [ "$(ls -A $1) $(cat $1/own)" = "own mine" ] || { fail "a folder put in place of the one a sync pulls into ($how) was filled: $(ls $1; cat err.txt)"; return 1; }
    # (a part's has to be pulled again: with the record it had, what is missing in it would count as deleted)
    [ $1 = C ] || { expect 1 $B sync S --fail-on-empty && grep -q "didn't finish" err.txt; } || { fail "a folder put in place of a part's ($how) was taken for it: $(cat err.txt)"; return 1; }
    # (gone: nothing is put at its path, and it is what it was once it is back)
    rm -rf $1; mv $1.moved $1; if [ $1 = S ]; then expect 0 $B pull d --to S; else expect 0 $B pull --to C; fi && echo "$how 2" > O/d/edit && expect 0 $B push O && g=$(gen) || return 1
    SBCLOUD_TEST_MKDIR_RACE=gone-$2:$PWD/$1 expect 1 $SBH sync $1 && grep -q "was removed meanwhile" err.txt && [ ! -e $1 ] && expect 1 $B --json sync $1 && [ "$(jget out.txt refused)" = folder-gone ] && [ ! -e $1 ] && [ "$(gen)" = "$g" ] || { fail "a folder gone while a pull into it was planned ($how): $(cat out.txt err.txt)"; return 1; }
    mv $1.moved $1 && expect 0 $B sync $1 && [ "$($B cat d/edit) $(cat $([ $1 = C ] && echo C/d || echo S)/edit)" = "$how 2 $how 2" ] || { fail "a folder that came back after a pull ($how) lost files"; return 1; }
  done
  # (a direct pull whose folder is replaced just before, or after, it is opened: nothing goes into the other one, and it doesn't get the record)
  for how in "C held" "C own-held" "S own-reopened" "S held"; do
    set -- $how; rm -rf C S O C.moved S.moved; expect 0 $B pull --to C && expect 0 $B pull d --to S && expect 0 $B pull --to O && g=$(gen) || return 1
    [ $1 = C ] || { echo "$how" > O/d/edit && expect 0 $B push O && g=$(gen); } || return 1
    SBCLOUD_TEST_MKDIR_RACE=$2:$PWD/$1 expect 1 $SBH pull $([ $1 = C ] || echo d) --delete --to $1 && grep -q "replaced\|another folder is at" err.txt && [ -d $1.moved ] || { fail "a pull whose folder was replaced ($how): $(cat out.txt err.txt)"; return 1; }
    case $2 in own-*) [ "$(ls -A $1) $(cat $1/own)" = "own mine" ];; *) [ -z "$(ls -A $1)" ];; esac || { fail "a folder put in place of the one a pull opens ($how) was filled: $(ls -A $1)"; return 1; }
    if [ $1 = C ]; then
      expect 0 $B sync C && [ "$(cat C/x) $($B cat x)" = "AAAA AAAA" ] && case $2 in own-*) [ "$($B cat own)" = mine ] && $B rm own > /dev/null;; *) [ "$(gen)" = "$g" ];; esac
    else expect 1 $B sync S && grep -q "didn't finish" err.txt && [ "$(gen)" = "$g" ]; fi || { fail "a sync after that ($how) took what is missing as deleted: $(cat err.txt)"; return 1; }
  done
  # (a link that names the folder is pointed elsewhere: before the pull has looked, it refuses, and changes neither folder nor the record; after,
  #  it fills the one it looked at)
  for how in HELD LOOKED; do
    rm -rf A1 B1 O L pause.*; expect 0 $B pull --to A1 && expect 0 $B pull --to O && cp -a A1 B1 && echo own > B1/own && echo $how > O/link && expect 0 $B push O && ln -s A1 L && g=$(gen) || return 1
    env SBCLOUD_TEST_PAUSE_$how="$PWD/pause" $SBH pull --delete --to L > s.out 2> s.err & pid=$!
    for i in $(seq 3000); do [ -e pause.ready ] && break; sleep 0.1; done
    [ -e pause.ready ] || { kill $pid 2> /dev/null; fail "a pull through a link never paused ($how): $(cat s.err)"; return 1; }
    ln -sfn B1 L; touch pause.go; wait $pid; i=$?
    [ ! -e B1/link ] && [ "$(cat B1/own)" = own ] || { fail "a pull through a link that was pointed elsewhere ($how) changed that folder: $(ls B1)"; return 1; }
    if [ $how = HELD ]; then
      [ $i = 1 ] && [ ! -e A1/link ] || { fail "a pull through a link that was pointed elsewhere exited $i: $(ls A1; cat s.err)"; return 1; }
      # (its record is as it was: what is deleted there is deleted, not brought back)
      expect 0 $B sync A1 && [ "$(cat A1/link)" = HELD ] && [ "$(gen)" = "$g" ] && rm A1/link && expect 0 $B sync A1 && ! $B cat link > /dev/null 2>&1 || { fail "the folder that a link had named lost its record: $(cat out.txt err.txt)"; return 1; }
    else
      [ $i = 0 ] && [ "$(cat A1/link)" = LOOKED ] && expect 0 $B sync A1 && [ "$(gen)" = "$g" ] || { fail "a pull through a link exited $i: $(ls A1; cat s.err)"; return 1; }
    fi
    $B rm link > /dev/null 2>&1
  done; rm -rf A1 B1 L
  # (a merge whose folder is replaced once HEAD has it, and that crashes right after: the other one doesn't get the record)
  rm -rf C O C.moved; expect 0 $B pull --to C && expect 0 $B pull --to O && echo o > O/crash && expect 0 $B push O && echo c > C/crash2 || return 1
  SBCLOUD_TEST_FAIL_COMPARE=panic SBCLOUD_TEST_MKDIR_RACE=own-committed:$PWD/C expect 1 $SBH sync C && grep -q "HEAD has the merge" err.txt && ! grep -q panicked err.txt && [ "$(ls -A C)" = own ] && expect 0 $B sync C && [ "$($B cat x) $($B cat crash) $($B cat crash2)" = "AAAA o c" ] || { fail "a merge whose folder was replaced went on with the other: $(cat err.txt)"; return 1; }
  $B rm own > /dev/null; $B rm crash > /dev/null; $B rm crash2 > /dev/null; rm -rf C S O S.moved; expect 0 $B pull d --to S || return 1
  # (a part's folder without owner write gets its mode back, and the one in its place keeps its own)
  chmod 500 S && rm -rf S.moved && SBCLOUD_TEST_MKDIR_RACE=planned:$PWD/S expect 1 $SBH pull d --to S && [ "$(stat -c %a S S.moved | xargs)" = "755 500" ] || { fail "the modes of a replaced folder: $(stat -c %a S S.moved)"; return 1; }
  chmod 700 S.moved
  # (a folder whose files are gone from HEAD is made again; another put in its place doesn't get its record, by which files that come back to
  #  HEAD would be deleted)
  rm -rf C O C.moved keep; expect 0 $B pull --to C && expect 0 $B pull --to O && mkdir keep && mv O/* keep/ && expect 0 $B push O && rm -rf C || return 1
  SBCLOUD_TEST_MKDIR_RACE=planned:$PWD/C $SBH sync C > out.txt 2> err.txt; [ -d C ] && [ -z "$(ls -A C)" ] && mv keep/* O/ && expect 0 $B push O && g=$(gen) || return 1
  expect 0 $B sync C && [ "$(cat C/x)" = AAAA ] && [ "$(gen)" = "$g" ] || { fail "a folder put in place of one that a sync made again deleted files that came back: $(cat err.txt)"; return 1; }
  # (one that can't be looked at isn't another: it keeps its state, or gets the push's, so a file deleted there stays deleted)
  for how in compared read pushed; do
    rm -rf D O; mkdir D && expect 0 $B pull --to D/C && expect 0 $B pull --to O && echo "$how" > O/gone && expect 0 $B push O && expect 0 $B sync D/C && rm D/C/gone && g=$(gen) || return 1
    [ $how = compared ] || expect 0 $B sync O || return 1
    SBCLOUD_TEST_MKDIR_RACE=deny-$how:$PWD/D/C $SBH sync D/C > out.txt 2> err.txt; i=$?; chmod 755 D
    ! grep -q "replaced meanwhile" out.txt err.txt && { [ $how != compared ] || { [ $i = 1 ] && grep -q "can't be looked at" err.txt && [ "$(gen)" = "$g" ]; }; } || { fail "a sync whose folder can't be looked at ($how) exited $i: $(cat err.txt)"; return 1; }
    expect 0 $B sync D/C && [ ! -e D/C/gone ] && [ -e D/C/x ] && ! $B cat gone > /dev/null 2>&1 || { fail "a folder that couldn't be looked at ($how) got a deleted file back"; return 1; }
  done; rm -rf D
  # (an empty folder in its place before a push: the push doesn't say that the files are deleted)
  rm -rf C C.moved; expect 0 $B pull --to C && echo e > C/edit && g=$(gen) || return 1; bare=1 swap C --json push C
  [ $? = 1 ] && [ -z "$(ls -A C)" ] && [ "$(gen)" = "$g" ] && [ "$(jget s.out emptied 2> /dev/null)" != True ] || { fail "a push that stops says that the files are deleted: $(cat s.out)"; return 1; }
  # (emptied once a push has read it: the version has the files, and nothing says that they are deleted)
  rm -rf C; expect 0 $B pull --to C && echo read > C/edit && SBCLOUD_TEST_MKDIR_RACE=empty-read:$PWD/C expect 0 $SBH --json push C && [ -z "$(ls -A C)" ] && [ "$(jget out.txt emptied 2> /dev/null)" != True ] && [ "$($B cat edit)" = read ] || { fail "a push whose folder was emptied after it was read: $(cat out.txt err.txt)"; return 1; }
  rm -rf C
  # (gone during a merge: it keeps its state, so a sync refuses it, and once it is back takes nothing for deleted)
  for how in merged to-restore to-write; do
    rm -rf C O C.moved; expect 0 $B pull --to C && expect 0 $B pull --to O && echo "$how" > O/y2 && expect 0 $B push O && echo "$how" > C/w2 || return 1
    SBCLOUD_TEST_MKDIR_RACE=gone-$how:$PWD/C expect 1 $SBH sync C && grep -q "was removed meanwhile" err.txt && [ ! -e C ] && g=$(gen) || { fail "a merge whose folder was removed ($how): $(cat err.txt)"; return 1; }
    expect 1 $B --json sync C && [ "$(jget out.txt refused)" = folder-gone ] && [ ! -e C ] && [ "$(gen)" = "$g" ] || { fail "a folder removed during a merge ($how) isn't refused as gone: $(cat out.txt)"; return 1; }
    mv C.moved C; expect 0 $B sync C && [ "$($B cat y2) $($B cat w2) $(cat C/y2)" = "$how $how $how" ] || { fail "a folder that came back after a merge ($how) lost files"; return 1; }
  done
  # (a plan for a gone folder that comes back meanwhile says that its state isn't put back)
  rm -rf C; SBCLOUD_TEST_MKDIR_RACE=before:$PWD/C expect 1 $SBH pull --to C --plan && grep -q "another folder is at" err.txt && rm -rf C && expect 0 $B pull --to C || { fail "a plan whose folder came back: $(cat err.txt)"; return 1; }
  # (a plan for a gone folder, and a pull that is refused, write no base record, nor change the state's format)
  entry() { python3 - "$st" "$PWD/$1" "$2" <<'PY'
import json, sys
st, d, how = sys.argv[1:]; s = json.load(open(st)); e = s[d]
if how == "client": print(e["client"])
if how == "base": s[d] = e["base"]
if how == "old": s[d] = {"base": e["base"]}
if how == "part": s[d] = {"base": "none: pulled from a sub-path"}
if how in ("base", "old", "part"): json.dump(s, open(st, "w"))
PY
  }
  same() { python3 -c 'import json,sys; a,b=(json.load(open(p)) for p in sys.argv[1:]); sys.exit(a != b)' "$st" st.good; }
  bases() { s3 list bases/ | sort > "$1" && for i in $(awk '{print $1}' "$1" | sed 's|.*/||'); do s3 get "bases/$i"; done >> "$1" 2>&1; }
  id=$(entry C client) && s3 get "bases/$id.json" > base.good && grep -q base base.good && rm -rf C && entry O base && entry S old && rm -rf S || return 1
  for how in client base old; do
    entry C $how > /dev/null && cp "$st" st.good && bases b0 && sleep 1.1 || return 1
    for f in "pull --to C --plan" "pull d --to S --plan" "pull --to C" "pull d --to S"; do
      case $f in *--plan) expect 0 $B $f || return 1;; *) SBCLOUD_TEST_FAIL_RESTORE=1 expect 1 $SBH $f || return 1;; esac
      bases b1 && cmp -s b0 b1 && same && [ ! -e C ] && [ ! -e S ] || { fail "$f changed a base record or the folder state ($how)"; return 1; }
    done
    expect 0 $B pull --to C && rm -rf C || return 1
  done
  g=$(gen)
  # (a part's folder whose state doesn't say which, gone: refused as that)
  cp "$st" st.good && entry S part && for i in "" --plan; do expect 1 $B sync S $i && grep -q "holds only a sub-path of the volume" err.txt && [ ! -e S ] || { fail "a gone folder of an unknown part (sync $i): $(cat err.txt)"; return 1; }; done && cp st.good "$st" || return 1
  SBCLOUD_TEST_FAIL_UNDO=1 expect 1 $SBH pull --to C --plan && grep -q "nothing was restored (a plan), but the folder's state couldn't be put back" err.txt && [ ! -e C ] || { fail "a plan whose state wasn't put back doesn't say so"; return 1; }
  # (its entry is that of a pull that didn't finish then, and it is gone, or on a disk that is away: not made anew by a sync, but by a pull)
  gone_anew() { expect 1 $B --json sync C && [ "$(jget out.txt refused)" = folder-gone ] && [ ! -e C ] && expect 0 $B pull --to C && [ "$(gen)" = "$g" ] && rm -rf F && expect 0 $B pull --to F && diff -r F C && [ -e C/more ]; }
  gone_anew && rm -rf C || { cat out.txt err.txt; fail "a plan whose state wasn't put back: a sync makes the folder that is gone, or a pull doesn't"; return 1; }
  SBCLOUD_TEST_FAIL_UNDO=1 SBCLOUD_TEST_FAIL_RESTORE=1 expect 1 $SBH pull --to C && grep -q "FAIL_RESTORE.*couldn't be put back.*FAIL_UNDO" err.txt && [ ! -e C ] || { fail "a refused pull whose state wasn't put back doesn't say both"; return 1; }
  # (one that stops where it begins to write: the missing file is no edit, whether anything was written or not)
  gone_anew && $B ls -r > ls.good && rm C/x C/more && SBCLOUD_TEST_FAIL_APPLY=1 expect 1 $SBH pull --to C && [ ! -e C/x ] && expect 0 $B sync C && [ "$(cat C/x C/more)" = "AAAA
more" ] && $B ls -r | cmp - ls.good && g=$(gen) || { fail "a pull that stopped where it begins to write: the next sync took the missing files as deleted"; return 1; }
  # (a part's folder never pulled here, whose pull was killed before it made it: not finished, which isn't a folder that is gone)
  rm -rf N; SBCLOUD_TEST_MKDIR_RACE=stop:$PWD/N $SBH pull d --to N > /dev/null 2>&1; rmdir N || return 1
  for how in "sync N" "sync N --plan"; do
    expect 1 $B --json $how && [ -z "$(jget out.txt refused)" ] && grep -q "didn't finish" err.txt && [ ! -e N ] || { fail "$how of a part whose first pull didn't finish is refused as gone, or makes it"; return 1; }
  done
  expect 0 $B pull d --to N && diff -r C/d N > /dev/null && [ "$(gen)" = "$g" ] || fail "a part whose first pull didn't finish isn't pulled again"
}

itemem2() { # (#1271) an empty folder is an edit: pushed and synced, saying so (emptied), --plan too, a sub-path folder and a
            # merge too; with --fail-on-empty push, --force, --keep-both and sync refuse it. One stray file is no empty
            # folder, a new volume takes an empty one, and an empty folder that never had files pulls HEAD's
  local g rc cmd; expect 0 $B push A && expect 0 $B pull --to O && expect 0 $B pull --to M && expect 0 $B pull --to Q && expect 0 $B pull d --to S && mkdir N || return 1; g=$(gen)
  find A S M Q -mindepth 1 -delete && snapids > n0 || return 1
  for cmd in "push A" "push A --plan" "push A --force" "push A --keep-both" "sync A" "sync A --plan" "push S" "push S --force" "sync S"; do
    $B --json $cmd --fail-on-empty > e.json 2> e.err; rc=$?
    [ $rc = 1 ] && [ "$(jget e.json refused)" = empty-folder ] && [ "$(gen)" = "$g" ] || { tail -n 2 e.err; fail "$cmd --fail-on-empty exited $rc with refused '$(jget e.json refused)'"; return 1; }
    snapids | cmp -s - n0 || { fail "$cmd --fail-on-empty left a snapshot"; return 1; }
  done
  emptied() { # CMD: takes an empty folder and says so
    $B --json $1 > p.json 2> p.err; rc=$?; [ $rc = 0 ] && [ "$(jget p.json emptied)" = True ] || { tail -n 2 p.err; fail "$1 of an empty folder exited $rc, emptied '$(jget p.json emptied)'"; return 1; }; }
  emptied "push S --plan" && emptied "sync A --plan" && [ "$(gen)" = "$g" ] && emptied "sync S" && [ "$(gen)" = $((g + 1)) ] || return 1
  # (HEAD's /d changed too: a stop as for any folder where both changed, exit 4, with or without the option)
  expect 0 $B pull d --to S2 && echo 1 > S2/one && expect 0 $B push S2 && expect 0 $B pull d --to S3 && echo 2 > S2/two && expect 0 $B push S2 && g=$(gen) || return 1
  find S3 -mindepth 1 -delete; expect 4 $B sync S3 && expect 4 $B sync S3 --fail-on-empty && [ "$(gen)" = "$g" ] || return 1
  rm S2/one S2/two && expect 0 $B push S2 || return 1
  # (HEAD moved: a merge removes what the others left unchanged)
  expect 0 $B sync O && echo more > O/more && expect 0 $B push O && g=$(gen) || return 1
  snapids > n0
  for cmd in "sync A" "sync A --plan" "sync M" "push M --keep-both"; do
    $B --json $cmd --fail-on-empty > e.json 2> e.err; rc=$?
    [ $rc = 1 ] && [ "$(jget e.json refused)" = empty-folder ] && [ "$(gen)" = "$g" ] || { fail "$cmd --fail-on-empty with HEAD moved exited $rc"; return 1; }
    # (M has a pull's local index: a backup by it would save a first snapshot before it finds the folder empty)
    snapids | cmp -s - n0 || { fail "$cmd --fail-on-empty with HEAD moved left a snapshot"; return 1; }
  done
  emptied "sync M" && [ "$(find M -type f)" = M/more ] && [ "$(gen)" = $((g + 1)) ] || { fail "the merge of an empty folder isn't what the others added"; return 1; }
  expect 0 $B sync O && find O -mindepth 1 -delete && g=$(gen) && emptied "push O --plan" && [ "$(gen)" = "$g" ] || return 1
  $B push O > p.txt 2> /dev/null && grep -q "is empty: every file it had is taken as deleted" p.txt && [ "$(gen)" = $((g + 1)) ] || { fail "push of an empty folder failed or doesn't say what it does"; return 1; }
  # (its files are gone from HEAD already: an empty folder deletes nothing, so nothing is refused)
  find S -mindepth 1 -delete; expect 0 $B sync A && expect 0 $B sync N && expect 0 $B sync Q --fail-on-empty && expect 0 $B sync O && expect 0 $B push O --fail-on-empty && echo stray > O/stray && expect 0 $B push O --fail-on-empty && g=$(gen) || return 1
  # (N was empty in the version it last matched: nothing went away, it takes HEAD's files; --force would delete them)
  $B --json push N --force --fail-on-empty > e.json 2> e.err; rc=$?
  [ $rc = 1 ] && [ "$(jget e.json refused)" = empty-folder ] || { fail "push --force --fail-on-empty of an empty folder over files exited $rc"; return 1; }
  expect 0 $B sync N --fail-on-empty && [ "$(ls N)" = stray ] && [ "$(gen)" = "$g" ] || { fail "sync --fail-on-empty of a folder that was empty before didn't pull"; return 1; }
  export SBCLOUD_NAME=$SBCLOUD_NAME-em2; expect 0 $B init && mkdir E && expect 0 $B push E --fail-on-empty && [ "$(gen)" = 1 ] || { fail "the first push of an empty folder failed"; return 1; }
  # (that volume pulled, and the folder can't be recorded: none is left)
  mkdir -p "$PWD/home2/.sb-cloud/$SBCLOUD_NAME.lock" && chmod 700 "$PWD/home2" "$PWD/home2/.sb-cloud" || return 1
  HOME=$PWD/home2 $B pull --to fresh/child > /dev/null 2> s.err && { fail "a pull that can't record the folder succeeded"; return 1; }
  [ ! -e fresh ] || { tail -n 2 s.err; fail "a pull of an empty version that can't record the folder left it"; return 1; }
  expect 0 $B pull --to fresh/child && [ -d fresh/child ] || fail "a pull of an empty version left no folder"
}

itemem3() { # (#1271) a disk that goes away while a push or sync reads the folder: emptied, it is refused with --fail-on-empty
            # and said (emptied) without; removed, it is always refused. Nothing refused leaves a snapshot that
            # repair-head could choose, nor moves HEAD
  needhooks || return 1
  local g rc cmd pid i how want; expect 0 $B push A && expect 0 $B pull --to K && expect 0 $B pull --to P && expect 0 $B pull d --to S || return 1; g=$(gen)
  while read -r how want cmd; do
    if [ $want = said ]; then
      # (what the refused ones left is nothing that repair-head would choose over the version HEAD named)
      headsnap > hs && s3 get HEAD > head.good && sethead garbage && $B --json repair-head > rh.json 2> rh.err && s3 put HEAD head.good || { tail -n 2 rh.err; fail "the repair's dry run failed"; return 1; }
      [ "$(jget rh.json chosen.snapshot)" = "$(cat hs)" ] || { fail "repair-head would choose $(jget rh.json chosen.snapshot), not HEAD's $(cat hs)"; return 1; }
    fi
    # (S without a pull's local index: P is the folder with one)
    set -- $cmd; [ $2 != S ] || rm -f ~/.sb-cloud/index/"$SBCLOUD_NAME"-*; echo "x$RANDOM$RANDOM" > $2/more; rm -f pause.*; snapids > n0
    SBCLOUD_TEST_PAUSE_BEFORE_BACKUP=$PWD/pause $SBH --json $cmd > e.json 2> e.err & pid=$!
    for i in $(seq 1 300); do [ -e pause.ready ] && break; sleep 0.1; done
    [ -e pause.ready ] || { kill $pid 2>/dev/null; tail -n 2 e.err; fail "$cmd never reached the pause"; return 1; }
    find $2 -mindepth 1 -delete; [ $how = emptied ] || rmdir $2; touch pause.go; wait $pid; rc=$?
    if [ $want = said ]; then
      [ $rc = 0 ] && [ "$(jget e.json emptied)" = True ] && [ "$(gen)" = $((g + 1)) ] || { tail -n 2 e.err; fail "$cmd of a folder emptied meanwhile exited $rc, emptied '$(jget e.json emptied)'"; return 1; }
      g=$(gen)
    else
      [ $rc = 1 ] && [ "$(jget e.json refused)" = $want ] && [ "$(gen)" = "$g" ] || { tail -n 2 e.err; fail "$cmd of a folder $how meanwhile exited $rc, refused '$(jget e.json refused)'"; return 1; }
      # (a folder with a pull's local index can leave the snapshot of a walk that found nothing: see below)
      snapids | comm -13 n0 - > left; [ ! -s left ] || [ $2 = P ] || { fail "$cmd, refused, left a snapshot ($how)"; return 1; }
    fi
    mkdir -p $2; case $2 in S) cp -a K/d/. S;; *) cp -a K/. $2;; esac
  done << 'EOF'
emptied empty-folder push A --fail-on-empty
emptied empty-folder sync A --fail-on-empty
emptied empty-folder sync P --fail-on-empty
emptied empty-folder push S --fail-on-empty
removed folder-gone push A
removed folder-gone sync P
removed folder-gone push S
emptied said push A
EOF
  # (the folder went away after its walk, while the only changed file was read: the version is whole, so it counts, and
  #  no file is said to be deleted. With another in its place, nothing is pushed: what was read may be from that one)
  expect 0 $B push A && g=$(gen) || return 1
  for how in emptied removed; do
    echo "x$RANDOM$RANDOM" > A/more; cp A/more more; rm -f pause.*
    SBCLOUD_TEST_PAUSE_AFTER_OPEN=$PWD/pause $SBH --json push A > e.json 2> e.err & pid=$!
    for i in $(seq 1 300); do [ -e pause.ready ] && break; sleep 0.1; done
    [ -e pause.ready ] || { kill $pid 2>/dev/null; tail -n 2 e.err; fail "a push never opened its file"; return 1; }
    sleep 1; rm -rf W; mv A W; [ $how = removed ] || mkdir A; touch pause.go; wait $pid; rc=$?
    if [ $how = removed ]; then
      [ $rc = 0 ] && ! grep -q emptied e.json && [ "$(gen)" = $((g + 1)) ] && $B cat more | cmp -s - more && [ -z "$(jget e.json replaced)" ] || { tail -n 2 e.err; fail "a push of a folder removed after its walk exited $rc: $(head -c 300 e.json)"; return 1; }
    else
      # (the empty one isn't recorded as synced)
      [ $rc = 1 ] && [ "$(gen)" = "$g" ] && grep -q "nothing was pushed.*was replaced meanwhile" e.err && expect 0 $B sync A && [ "$(gen)" = "$g" ] && [ -e A/x ] || { tail -n 2 e.err; fail "a push of a folder replaced after its walk exited $rc"; return 1; }
    fi
    rm -rf A; mv W A; expect 0 $B push A --force || return 1; g=$(gen)
    # (without that merge's local index, with which the next push reads its files another way)
    rm -f ~/.sb-cloud/index/"$SBCLOUD_NAME"-*
  done
}

itemic5() { # a volume holding a second key file: one the password also opens (a concurrent-init race left it), then one
            # that isn't a key file. It opens with the key its config was sealed with, the other listed first or last,
            # from a fresh HOME (no cached key); the other is removed whatever the outcome, since later rows use the volume
  local v=$SBCLOUD_NAME-ic5 k own other at name home rc bad=
  SBCLOUD_NAME=$v expect 0 $B init || return 1
  k=$(SBCLOUD_NAME=$v s3 list repo/keys/ | awk '{print $1}' | sed 's|.*/||' | head -n 1)
  own=$(s3 list repo/keys/ | awk '{print $1}' | sed 's|.*/||' | head -n 1)
  [ -n "$k" ] && [ -n "$own" ] || { fail "a volume has no key"; return 1; }
  SBCLOUD_NAME=$v s3 get "repo/keys/$k" > stray.src || return 1
  echo 'not a key file' > broken.src
  for other in stray broken; do for at in first last; do
    # (a key file is named by its content's hash, or it isn't tried: spaces are added, which JSON allows, until the name
    #  sorts before the volume's own key, or after it)
    name=$(python3 -I -c 'import hashlib, sys
d, own, at = open(sys.argv[1], "rb").read(), sys.argv[2], sys.argv[3]
while (hashlib.sha256(d).hexdigest() < own) != (at == "first"): d += b" "
open(sys.argv[4], "wb").write(d); print(hashlib.sha256(d).hexdigest())' $other.src "$own" $at $other.key) || return 1
    home=$PWD/fresh-$other-$at
    s3 put "repo/keys/$name" $other.key || return 1
    mkdir -p "$home" && chmod 700 "$home"
    HOME=$home $B ls > ic.out 2> ic.err; rc=$?
    s3 delete "repo/keys/$name" || return 1
    [ $rc = 0 ] || { grep -v '^ ' ic.err | sed 's#https\?://[^ ]*#<url>#g' | tail -n 1; bad="$bad, with a $other key listed $at ls exited $rc"; continue; }
    grep -q x ic.out || bad="$bad, ls with a $other key listed $at lists nothing"
  done; done
  [ -z "$bad" ] || fail "${bad#, }"
}

# ---------- forget, prune and squash (#1082 PR ii) ----------
# (rows that age objects use the hooks build's SBCLOUD_TEST_SERVER_CLOCK_SHIFT: the server's clock as read, moved on)
logids() { $B --json log -n 1000 | python3 -c 'import json,sys;print(" ".join(r["snapshot"] for r in json.load(sys.stdin)["log"]))'; }
pushes() { local i; for i in $(seq "$1"); do echo "v$i-$RANDOM$RANDOM" > A/x; expect 0 $B push A || return 1; done; }
aged() { local d=$1; shift; SBCLOUD_TEST_SERVER_CLOCK_SHIFT=$d "$@"; }
# (the plan in --json file $1 as "action reasons id" lines, reasons joined by +)
planrows() { python3 -c 'import json,sys
for r in json.load(open(sys.argv[1]))["plan"]: print(r["action"], "+".join(r["reasons"]), r["snapshot"])' "$1"; }
# (the fake S3's bucket lock rule, on a loopback endpoint only: "lock PREFIX SECS" refuses deletes under the volume's
#  PREFIX of objects younger than SECS, "unlock" lifts it, "age PREFIX SECS" makes those objects SECS older; elsewhere
#  it fails and the caller skips that part)
fakectl() { python3 -I - "$@" <<'PYC'
import http.client, os, re, sys, urllib.parse
ep = [m.group(1).strip("\"'") for m in (re.match(r"\s*s3_endpoint\s*[:=]\s*(.*?)\s*$", l) for l in open(os.environ["SBCLOUD_CREDS"])) if m][0]
u = urllib.parse.urlparse(ep)
if u.scheme != "http" or u.hostname != "127.0.0.1": sys.exit(9)
q = "" if sys.argv[1] == "unlock" else "?" + urllib.parse.urlencode({"prefix": "vols/%s/%s" % (os.environ["SBCLOUD_NAME"], sys.argv[2]), "secs": sys.argv[3]})
c = http.client.HTTPConnection(u.netloc, timeout=10); c.request("PUT", "/__ctl__/" + sys.argv[1] + q, body=b"")
sys.exit(0 if c.getresponse().status == 200 else 1)
PYC
}
# (the hub's own key, which no VM gets: it signs the tombstones the hub writes)
head -c 48 /dev/urandom | base64 | tr -d '\n' > "$ROOT/hub.key"
hub() { SBCLOUD_HUB_KEY_FILE="$ROOT/hub.key" "$@"; }
# (JSON file $1's keys are all forget/prune/squash summary fields: a path is never a key)
RETENTION_KEYS="new_index_unread layout server_time applied head snapshot generation host time index plan action reasons counts snapshots rescued not_rescued not_rescued_why reason history_shift
  kept forget forgotten_earlier bases_expired snapshot_files delete wait after trash_lost removal state bytes_until
  repository_bytes prune used_bytes unused_bytes repack_packs repack_bytes repack_unused_bytes unused_packs
  partly_used_packs kept_packs unreferenced_packs unreferenced_bytes marked_delete_packs marked_delete_bytes
  marked_kept_packs recovered_packs index_files index_files_rewritten packs_within_grace snapshot_files_deleted
  snapshot_files_refused prune_result packs_deleted pack_bytes_deleted index_files_deleted packs_kept pack_bytes_kept
  index_files_kept head_index_updated history_orphaned history_ends older_beside grace newest named refused head-moved error"

itemrt1() { # forget --policy counts only HEAD's history: 8 newer orphans (pushes that lost the race for HEAD) never
            # fill a keep-last slot, are kept within the grace and forgotten past it; readers hide forgotten ids at once
  needhooks || return 1
  pushes 11 || return 1                                  # (12 in HEAD's history)
  s3 get HEAD > head.keep || { fail "reading HEAD failed"; return 1; }
  pushes 8 || return 1
  s3 put HEAD head.keep || { fail "putting HEAD back failed"; return 1; }   # (the 8 newer ones are orphans now)
  # (the folder's base is an orphan now, outside HEAD's list: a pull into it is refused (base-not-in-head, bh1); the
  #  way out: emptied, then pulled, its registered base is HEAD again)
  rm -rf A && mkdir A && expect 0 $B pull --to A || return 1
  local hist; hist=($(logids)) || return 1
  [ ${#hist[@]} = 12 ] || { fail "history has ${#hist[@]} snapshots, wanted 12"; return 1; }
  expect 0 $SBH --json forget "$SBCLOUD_NAME" --keep-last 8 --apply || return 1
  planrows out.txt > plan1 || return 1
  [ "$(grep -c '^kept grace ' plan1)" = 8 ] || { fail "the 8 orphans aren't kept within the grace: $(grep -v history plan1 | head -n 3)"; return 1; }
  local i
  for i in 0 1 2 3 4 5 6 7; do grep -q "^kept .*policy last.* ${hist[$i]}$\|^kept HEAD ${hist[$i]}$" plan1 || { fail "history snapshot $i isn't kept by the policy"; return 1; }; done
  for i in 8 9 10 11; do grep -q "^forget policy ${hist[$i]}$" plan1 || { fail "history snapshot $i isn't forgotten"; return 1; }; done
  # (orphans: HEAD is VM-writable, so they wait 7 days, not the 48 h grace)
  expect 0 aged 6d $SBH --json forget "$SBCLOUD_NAME" --keep-last 8 --apply || return 1
  planrows out.txt > plan2 || return 1
  [ "$(grep -c '^kept grace ' plan2)" = 8 ] || { fail "an orphan went within 7 days"; return 1; }
  # (past 7 days: the orphans go, the 8 newest of history stay)
  expect 0 aged 8d $SBH --json forget "$SBCLOUD_NAME" --keep-last 8 --apply || return 1
  planrows out.txt > plan2 || return 1
  [ "$(grep -c '^forget orphan ' plan2)" = 8 ] && [ "$(grep -c '^kept ' plan2)" = 8 ] || { fail "past the grace: $(sort plan2 | cut -c1-30 | uniq -c)"; return 1; }
  # (readers: log lists the 8 and says history was removed; HEAD~8, and --rev of a forgotten one, are refused)
  [ "$(logids | wc -w)" = 8 ] || { fail "log lists $(logids | wc -w) snapshots"; return 1; }
  expect 0 $B log || return 1; grep -q "history before this point was removed" out.txt || { fail "log doesn't say history was removed"; return 1; }
  expect 0 $B --json log x || return 1; [ "$(python3 -c 'import json,sys;print(len(json.load(open("out.txt"))["versions"]))')" -le 8 ] || { fail "log x lists forgotten versions"; return 1; }
  expect 0 $B cat x --rev HEAD~7 || return 1
  expect_fail $B cat x --rev HEAD~8 || return 1; grep -q "removed" err.txt || { fail "HEAD~8: $(cat err.txt)"; return 1; }
  for c in "cat x" "ls" "pull x --to Q"; do
    expect_fail $B $c --rev "${hist[9]}" || return 1
  done
  [ ! -e Q ] || fail "a refused pull --rev wrote its destination"
}

itemrt2() { # the locked layout (--lock-age): the forgotten snapshots' files stay until the lock age, yet every reader
            # hides them (pull/cat/ls --rev refuse them); deletes the bucket refuses (403) are kept, then done once
            # allowed, and their (hub-signed) tombstones dropped
  needhooks || return 1
  pushes 2 || return 1
  local h; h=($(logids)) || return 1
  expect 0 hub aged 3d $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  planrows out.txt > plan || return 1
  grep -q "^forget policy ${h[1]}$" plan && grep -q "^forget policy ${h[2]}$" plan || { fail "the plan: $(cat plan)"; return 1; }
  [ "$(jget out.txt layout)" = locked ] || { fail "the layout isn't reported locked"; return 1; }
  [ "$(nsnaps)" = 3 ] || { fail "a snapshot file inside the lock age was deleted"; return 1; }
  s3 get forgotten.json | grep -q '"mac":' || { fail "the hub's tombstones aren't signed"; return 1; }
  [ "$(logids)" = "${h[0]}" ] || { fail "log lists $(logids)"; return 1; }
  local c
  for c in "cat x" "ls" "pull --to Q"; do
    expect_fail $B $c --rev "${h[1]}" || return 1; grep -q "removed from history" err.txt || { fail "$c --rev: $(cat err.txt)"; return 1; }
  done
  expect_fail $B pull --to Q --rev "${h[2]:0:12}" || return 1
  [ ! -e Q ] || { fail "a refused pull --rev wrote its destination"; return 1; }
  # (past the lock age by our clock, but the bucket still refuses: kept, and the run succeeds)
  if fakectl lock repo/ 3600; then
    expect 0 hub aged 8d $SBH --json prune "$SBCLOUD_NAME" --lock-age 7d --apply || { fakectl unlock; return 1; }
    fakectl unlock
    [ "$(python3 -c 'import json;print(len(json.load(open("out.txt"))["snapshot_files_refused"]))')" = 2 ] && [ "$(nsnaps)" = 3 ] \
      || { fail "the refused deletes: $(head -c 400 out.txt)"; return 1; }
  else
    echo "(rt2) not a loopback fake S3: the bucket-refusal part is skipped"; local partial=1
  fi
  expect 0 hub aged 8d $SBH prune "$SBCLOUD_NAME" --lock-age 7d --apply || return 1
  [ "$(nsnaps)" = 1 ] || { fail "$(nsnaps) snapshot files after the lock age"; return 1; }
  s3 get forgotten.json > fl.json && python3 -c 'import json,sys;sys.exit(len(json.load(open("fl.json"))["forgotten"]))' \
    || { fail "tombstones of deleted files remain: $(head -c 300 fl.json)"; return 1; }
  [ -z "${partial:-}" ] || return 78
}

itemrt3() { # prune frees the packs of forgotten history (marked, then deleted past the grace by the server's clock), a
            # dry run changes nothing, and pull still restores HEAD byte-identically
  needhooks || return 1
  head -c 300000 /dev/urandom > A/big && expect 0 $B push A || return 1
  rm A/big && echo y > A/y && expect 0 $B push A || return 1
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  s3 list "" > before.txt || { fail "listing failed"; return 1; }
  local d
  # (--immediate alone is refused, even for a dry run: it needs --no-push-in-flight)
  expect 2 aged 3d $SBH prune "$SBCLOUD_NAME" --immediate || return 1
  for d in "" "--immediate --no-push-in-flight"; do
    expect 0 aged 3d $SBH prune "$SBCLOUD_NAME" $d || return 1
    expect 0 aged 3d $SBH squash "$SBCLOUD_NAME" --prune $d || return 1
    expect 0 aged 3d $SBH forget "$SBCLOUD_NAME" --policy home --prune $d || return 1
  done
  s3 list "" > after.txt; cmp -s before.txt after.txt || { diff before.txt after.txt | head -n 5; fail "a dry run changed the volume"; return 1; }
  # (inside the grace nothing goes; past it, marked; past it again, deleted)
  expect 0 $SBH --json prune "$SBCLOUD_NAME" --apply || return 1
  [ "$(jget out.txt prune_result.packs_deleted)" = 0 ] || { fail "a pack inside the grace was deleted"; return 1; }
  expect 0 aged 3d $SBH prune "$SBCLOUD_NAME" --apply || return 1
  expect 0 aged 6d $SBH --json prune "$SBCLOUD_NAME" --apply || return 1
  [ "$(jget out.txt repository_bytes)" -lt 300000 ] || { fail "the forgotten data is still stored: $(jget out.txt repository_bytes) bytes"; return 1; }
  expect 0 $B pull --to P || return 1
  diff -r A P > /dev/null || fail "the pull after the prune isn't byte-identical"
}

itemrt4() { # squash on the plain layout with --immediate --no-push-in-flight: removed now, in one run; the Trash entries
            # it drops are listed (by snapshot in --json: no paths, no path as a key); pull restores HEAD
  head -c 300000 /dev/urandom > A/zq-private-name && expect 0 $B push A || return 1
  expect 0 $B rm zq-private-name && expect 0 $B sync A || return 1
  echo z2 > A/z && expect 0 $B push A || return 1
  expect 0 $B --json squash "$SBCLOUD_NAME" --prune --immediate --no-push-in-flight || return 1
  [ "$(python3 -c 'import json;print(len(json.load(open("out.txt"))["trash_lost"]))')" = 1 ] || { fail "the dry run doesn't list the Trash entry lost"; return 1; }
  ! grep -q zq-private-name out.txt || { fail "the --json plan holds a path"; return 1; }
  keys_only out.txt $RETENTION_KEYS > /dev/null || { fail "a key that isn't a field: $(keys_only out.txt $RETENTION_KEYS)"; return 1; }
  expect 0 $B squash "$SBCLOUD_NAME" --prune --immediate --no-push-in-flight || return 1
  grep -q "Trash entry lost: /zq-private-name" out.txt || { fail "the plain plan doesn't name the lost Trash entry"; return 1; }
  expect 0 $B --json squash "$SBCLOUD_NAME" --prune --immediate --no-push-in-flight --apply || return 1
  [ "$(jget out.txt removal.state)" = removed ] || { fail "not removed now: $(jget out.txt removal)"; return 1; }
  [ "$(jget out.txt repository_bytes)" -lt 300000 ] || { fail "the squashed data is still stored"; return 1; }
  keys_only out.txt $RETENTION_KEYS > /dev/null || { fail "a key that isn't a field: $(keys_only out.txt $RETENTION_KEYS)"; return 1; }
  expect 0 $B restore || return 1; grep -q "the Trash is empty" out.txt || { fail "the lost entry is still in the Trash"; return 1; }
  [ "$(logids | wc -w)" = 1 ] || { fail "log lists more than HEAD"; return 1; }
  expect 0 $B pull --to P || return 1
  diff -r A P > /dev/null || fail "the pull after the squash isn't byte-identical"
}

itemrtm1() { # --max-unused must be below 100%: refused before anything changes (no snapshot dropped, no lease left),
             # and a valid run afterwards isn't blocked by a lease
  head -c 200000 /dev/urandom > A/a && expect 0 $B push A || return 1
  echo b > A/b && expect 0 $B push A || return 1
  s3 list "" > before.txt || { fail "listing failed"; return 1; }
  local m ids; ids=$(logids)
  for m in 100% 150%; do
    expect 2 $B forget "$SBCLOUD_NAME" --keep-last 1 --prune --max-unused $m --apply || return 1
    grep -q "below 100%" err.txt || { fail "--max-unused $m: $(cat err.txt)"; return 1; }
    expect 2 $B prune "$SBCLOUD_NAME" --max-unused $m --apply || return 1
  done
  s3 list "" > after.txt; cmp -s before.txt after.txt || { diff before.txt after.txt | head -n 5; fail "a refused --max-unused changed the volume"; return 1; }
  leasefree || { fail "the lease was left behind"; return 1; }
  [ "$(logids)" = "$ids" ] || { fail "a refused run changed the history"; return 1; }
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --prune --max-unused unlimited --apply || return 1
  leasefree || { fail "the lease was left behind after a run"; return 1; }
}

itemrtm2() { # a dropped snapshot whose data shares a pack with HEAD, not repacked (--max-unused unlimited): even with
             # --immediate --no-push-in-flight the bytes stay in that pack, so the run says "hidden", not "removed"
  head -c 100000 /dev/urandom > A/keep && head -c 100000 /dev/urandom > A/drop && expect 0 $B push A || return 1
  rm A/drop && expect 0 $B push A || return 1
  expect 0 $B --json forget "$SBCLOUD_NAME" --keep-last 1 --prune --max-unused unlimited --immediate --no-push-in-flight || return 1
  [ "$(jget out.txt removal.state)" = hidden ] || { fail "dry run: $(jget out.txt removal)"; return 1; }
  expect 0 $B --json forget "$SBCLOUD_NAME" --keep-last 1 --prune --max-unused unlimited --immediate --no-push-in-flight --apply || return 1
  [ "$(jget out.txt removal.state)" = hidden ] || { fail "said removed while the shared pack holds the bytes: $(jget out.txt removal)"; return 1; }
  expect 0 $B pull --to P || return 1
  diff -r A P > /dev/null || fail "the pull isn't byte-identical"
}

itemrtm3() { # packs marked by an earlier prune and deleted by an immediate squash: "removed" (nothing unused is left),
             # not "hidden" from counting the marked packs' unused bytes
  needhooks || return 1
  local i
  for i in 1 2 3; do head -c 100000 /dev/urandom > A/v && expect 0 $B push A || return 1; done
  expect 0 aged 3d $SBH forget "$SBCLOUD_NAME" --keep-last 2 --prune --apply || return 1
  expect 0 aged 3d $SBH --json squash "$SBCLOUD_NAME" --prune --immediate --no-push-in-flight --apply || return 1
  [ "$(jget out.txt removal.state)" = removed ] || { fail "said hidden though nothing unused is left: $(jget out.txt removal)"; return 1; }
  expect 0 $B pull --to P || return 1
  diff -r A P > /dev/null || fail "the pull isn't byte-identical"
}

itemrt5() { # squash without --immediate: "removed from history now; the bytes stay ... until DATE"; the next prunes
            # repack with max-unused 0 until done (a kept pack can't still hold the dropped blobs), then pull
  needhooks || return 1
  head -c 200000 /dev/urandom > A/s && head -c 200000 /dev/urandom > A/t && expect 0 $B push A || return 1
  rm A/s && expect 0 $B push A || return 1
  expect 0 $SBH squash "$SBCLOUD_NAME" --apply || return 1
  grep -q "removed from history now; the bytes stay in storage, readable only with this volume's password, at least until 20" out.txt \
    || { fail "the squash doesn't say when: $(tail -n 2 out.txt)"; return 1; }
  s3 get forgotten.json | grep -q '"purge":true' || { fail "the squash left no purge for the next prune"; return 1; }
  expect 0 aged 3d $SBH prune "$SBCLOUD_NAME" --apply || return 1
  expect 0 aged 6d $SBH --json prune "$SBCLOUD_NAME" --apply || return 1
  [ "$(jget out.txt repository_bytes)" -lt 300000 ] || { fail "s is still stored: $(jget out.txt repository_bytes) bytes"; return 1; }
  ! s3 get forgotten.json | grep -q '"purge":true' || { fail "the purge wasn't cleared once done"; return 1; }
  expect 0 $B pull --to P || return 1
  diff -r A P > /dev/null || fail "the pull isn't byte-identical"
}

# (rows about a history that was cut off: HEAD, or a version in its history, has no parent, though there were versions before)
cutoff() { # A's next push makes a version without a parent, and HEAD: the volume's versions so far aren't there while it runs. HEAD's generation goes on
  local f g; g=$(gen_n) && s3 get HEAD > cut.head && s3 delete HEAD || return 1
  for f in $(s3 list repo/snapshots/ | sed 's# .*##'); do s3 get "$f" > "cut.${f##*/}" && s3 delete "$f" || return 1; done
  echo "after $g" > A/after && expect 0 env HOME="$PWD/hc" $B push A && for f in cut.????????????????????????????????????????????????????????????????; do s3 put "repo/snapshots/${f#cut.}" "$f" || return 1; done
  # (its list has the older index files too, as a push over them would leave it)
  s3 get HEAD > head.cut && sethead "$(python3 -I -c 'import json; o, h = (json.load(open(f)) for f in ("cut.head", "head.cut")); h["generation"] = o["generation"] + 1; h["index"] = sorted({*o["index"], *h["index"]}); print(json.dumps(h))')" && rm -f cut.* && [ "$(gen_n)" = $((g + 1)) ] && [ "$(logids | wc -w)" = 1 ]
}
places() { expect 0 $B --json log --all && python3 -I -c 'import json; print(*(r["place"] + ("" if r["parent"] else "-") for r in json.load(open("out.txt"))["log"]))'; }
nothingdone() { # $1: how many older versions there are; the rest is the command, which stops and changes nothing in the volume
  local n=$1; shift; s3 list "" | grep -v '^prune.lock ' > before.txt; expect 1 aged 9d $SBH --json "$@" && s3 list "" | grep -v '^prune.lock ' > after.txt && cmp -s before.txt after.txt \
    && [ "$(jget out.txt error)" = history-orphaned ] && [ "$(jget out.txt older_beside)" = "$n" ] && [ "$(jget out.txt history_ends)" = "$end" ] && grep -q "log --all" err.txt || { cat out.txt err.txt; fail "$*: not stopped"; return 1; }
}
itemho1() { # a forget, a prune and a squash stop for a person when HEAD's history ends at a version without a parent and older ones lie beside it: from one such
            # version on, and with newer versions on top. `log --all` lists them all. With --allow-orphaned-history they go on
  needhooks || return 1
  local end old rc n; old=$(headsnap); mkdir -m 700 hc && cutoff && end=$(headsnap) && [ "$end" != "$old" ] || { cat out.txt err.txt; fail "no history that was cut off"; return 1; }
  nothingdone 1 forget "$SBCLOUD_NAME" --keep-last 5 --apply && nothingdone 1 forget "$SBCLOUD_NAME" --keep-last 5 && nothingdone 1 forget "$SBCLOUD_NAME" --policy home --prune --apply && nothingdone 1 prune "$SBCLOUD_NAME" --apply && nothingdone 1 squash "$SBCLOUD_NAME" --apply || return 1
  [ "$(places)" = "head- beside-" ] && expect 0 $B log --all && grep -q "not in HEAD's history.*no parent" out.txt && grep -q "$(cut -c1-8 <<< "$old")" out.txt && expect 0 $B cat x --rev "$old" && [ "$(cat out.txt)" = AAAA ] || { cat out.txt err.txt; fail "log --all"; return 1; }
  # (the option is for this alone: a version that can't be read, and a list of forgotten ones that can't, stop it as ever, though what can't be read may be the older one)
  for rc in "3 snapshots-unreadable repo/snapshots/$old" "1 forgotten-list forgotten.json"; do
    set -- $rc; s3 get "$3" > kept 2> /dev/null || : > kept; head -c 400 /dev/urandom > bad && s3 put "$3" bad
    for n in "" --allow-orphaned-history; do expect "$1" $B --json forget "$SBCLOUD_NAME" --keep-last 5 --apply $n && [ "$(jget out.txt error)" = "$2" ] || { cat out.txt err.txt; fail "$2 $n"; return 1; }; done
    if [ -s kept ]; then s3 put "$3" kept; else s3 delete "$3"; fi
  done
  # (newer versions on top, and one more before)
  expect 0 $B push A --force && pushes 3 && [ "$(places)" = "head history history history- beside-" ] && nothingdone 1 forget "$SBCLOUD_NAME" --keep-last 2 --apply && [ "$($B log --all -n 2 | grep -c "^[0-9a-f]\{8\}  ")" = 2 ] && $B log --all -n 2 | grep -q "and 3 older" || { cat out.txt; fail "with newer versions on top"; return 1; }
  expect 0 aged 9d $SBH --json forget "$SBCLOUD_NAME" --keep-last 5 --apply --allow-orphaned-history && planrows out.txt > plan && grep -q "^forget orphan $old$" plan && [ "$(jget out.txt history_orphaned)" = True ] || { cat out.txt err.txt; fail "--allow-orphaned-history"; return 1; }
  # (nothing of them is there any more: the next one needs no option)
  expect 0 aged 9d $SBH --json forget "$SBCLOUD_NAME" --keep-last 5 --apply && [ "$(places)" = "head history history history-" ] || { cat out.txt err.txt; fail "the forget after it"; return 1; }
  # (a version in the middle isn't stored any more, and nobody removed it: the ones before it are older)
  local gone; gone=$(places > /dev/null; python3 -I -c 'import json; print(json.load(open("out.txt"))["log"][1]["snapshot"])') && s3 get "repo/snapshots/$gone" > gone && s3 delete "repo/snapshots/$gone" && end=$(headsnap) \
    && nothingdone 2 forget "$SBCLOUD_NAME" --keep-last 5 --apply && grep -q "whose parent $gone isn't stored" err.txt && s3 put "repo/snapshots/$gone" gone && expect 0 aged 9d $SBH --json forget "$SBCLOUD_NAME" --keep-last 5 --apply || { cat out.txt err.txt; fail "a version in the middle"; return 1; }
}
itemho2() { # what isn't cut off, and is forgotten as ever: a volume's first version beside one that lost the race with it, a push that lost HEAD on top of the
            # history, and a history that a forget has shortened, or removed the first version of
  needhooks || return 1
  local n pid a name=$SBCLOUD_NAME; mkdir -m 700 hc h2
  # (two first pushes: the one that began before the other loses HEAD, and its version is the older one)
  export SBCLOUD_NAME=$name-first; expect 0 $B init && mkdir F G && echo f > F/f && echo g > G/g || return 1
  rm -f lo.*; HOME="$PWD/h2" SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/lo" $SBH push F > lo.out 2>&1 & pid=$!
  waitpause "$PWD/lo" $pid; a=$(s3 list repo/snapshots/ | sed 's#.*/##; s# .*##'); s3 get "repo/snapshots/$a" > lost && s3 delete "repo/snapshots/$a" && sleep 1.1 && expect 0 env HOME="$PWD/hc" $B push G; touch lo.go; wait $pid; n=$?
  [ $n = 3 ] && s3 put "repo/snapshots/$a" lost && [ "$(places)" = "head- beside-" ] && [ "$(gen_n)" = 1 ] || { cat out.txt err.txt lo.out; fail "two first pushes: exit $n"; return 1; }
  # (the volume's first version is kept, as a folder is at it, and those after it are removed: that the history is shorter than HEAD's generation says is no cut)
  expect 0 env HOME="$PWD/hc" $B pull --to G1 || return 1
  for n in 2 3 4 5; do echo "g$n" > G/g; expect 0 env HOME="$PWD/hc" $B push G || return 1; done
  for n in 1 2; do expect 0 $B --json forget "$SBCLOUD_NAME" --keep-last 2 --apply && [ -z "$(jget out.txt history_orphaned)" ] && [ "$(places)" = "head history history- beside-" ] && [ "$(gen_n)" = 5 ] || { cat out.txt err.txt; places; fail "the first version kept, those after it removed ($n)"; return 1; }; done
  expect 0 aged 9d $SBH --json forget "$SBCLOUD_NAME" --keep-last 5 --apply && planrows out.txt | grep -q "^forget orphan $a$" || { cat out.txt err.txt; fail "a volume's first version"; return 1; }
  export SBCLOUD_NAME=$name
  # (on top of the history: whatever its clock said)
  pushes 3 && expect 0 $B pull --to F2 && echo f > F2/f && rm -f lo.* || return 1
  SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/lo" $SBH push F2 > lo.out 2>&1 & pid=$!
  waitpause "$PWD/lo" $pid; pushes 1; touch lo.go; wait $pid; n=$?
  [ $n = 3 ] && [ "$(places | tr ' ' '\n' | sort | uniq -c | xargs)" = "1 beside 1 head 3 history 1 history-" ] && s3 get HEAD > head.now && sethead "$(python3 -I -c 'import json; h = json.load(open("head.now")); h["generation"] += 7; print(json.dumps(h))')" || { cat out.txt lo.out; places; fail "a push that lost HEAD: exit $n"; return 1; }
  expect 0 aged 9d $SBH --json forget "$SBCLOUD_NAME" --keep-last 3 --apply && [ "$(planrows out.txt | grep -c "^forget orphan")" = 1 ] || { cat out.txt err.txt; fail "a version on top of the history"; return 1; }
  # (the first version was removed: the history says so)
  [ "$(places)" = "head history history" ] && expect 0 aged 9d $SBH --json forget "$SBCLOUD_NAME" --keep-last 2 --apply && pushes 1 && expect 0 aged 9d $SBH --json forget "$SBCLOUD_NAME" --keep-last 2 --apply || { cat out.txt err.txt; places; fail "after a forget"; return 1; }
  # (a forget removed the version that a push which lost HEAD was made on: the history's end is newer than that push, and nothing says that it was cut off. As long as the
  #  removed ones are there, and when a prune has deleted them)
  export SBCLOUD_NAME=$name-removed; expect 0 $B init && pushes 2 && expect 0 $B pull --to F4 && echo f > F4/f && rm -f lo.* || return 1
  SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/lo" $SBH push F4 > lo.out 2>&1 & pid=$!
  waitpause "$PWD/lo" $pid; sleep 1.1; pushes 4; touch lo.go; wait $pid; n=$?
  # (HEAD's generation is further on than the versions are, as after a repair: so it is the forgotten list, and the history that a forget recorded, that say why it ends there)
  # (F4's sync takes it to HEAD, so that its base isn't kept; what the sync read is stored on top of that base too)
  [ $n = 3 ] && expect 0 $B sync F4 && s3 get HEAD > head.now && sethead "$(python3 -I -c 'import json; h = json.load(open("head.now")); h["generation"] += 7; print(json.dumps(h))')" && expect 0 $B --json log --all || { cat out.txt err.txt; places; fail "a push on top of an older version: exit $n"; return 1; }
  a=$(python3 -I -c 'import json; print(json.load(open("out.txt"))["log"][-1]["snapshot"])'); s3 get "repo/snapshots/$a" > was
  expect 0 $B --json forget "$SBCLOUD_NAME" --keep-last 2 --apply && [ "$(places)" = "head beside history beside" ] && expect 0 $B --json forget "$SBCLOUD_NAME" --keep-last 2 --apply && [ -z "$(jget out.txt history_orphaned)" ] || { cat out.txt err.txt; places; fail "a push on top of a version that was removed"; return 1; }
  # (a version that was removed from history isn't listed, though its file is still there, as under a lock)
  s3 get forgotten.json > fl.was && a=$a python3 -I -c 'import json, os; f = json.load(open("fl.was")); f["forgotten"].append({"id": os.environ["a"], "after": "2099-01-01T00:00:00Z"}); print(json.dumps(f))' > fl.more && s3 put forgotten.json fl.more && s3 put "repo/snapshots/$a" was \
    && [ "$(places)" = "head beside history beside" ] && [ "$(jget out.txt removed)" = 1 ] && s3 delete "repo/snapshots/$a" && s3 put forgotten.json fl.was || { cat out.txt; places; fail "a removed version is listed"; return 1; }
  expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply && expect 0 $B --json forget "$SBCLOUD_NAME" --keep-last 2 --apply && [ "$(places)" = "head beside history beside" ] || { cat out.txt err.txt; places; fail "the same after a prune"; return 1; }
}
itemho3() { # histories that are shorter than HEAD's generation says, and weren't cut off: after a squash, one that was stopped too, after HEAD was set back to an older version, and
            # after a push --force over somebody else's HEAD. All go on, before the grace is over and after it
  needhooks || return 1
  local n d pid a name=$SBCLOUD_NAME
  # (HEAD's generation counts every move; here more of them than there are versions, as after repairs)
  ahead() { s3 get HEAD > head.now && sethead "$(python3 -I -c 'import json, sys; h = json.load(open("head.now")); h["generation"] += 7; h["snapshot"] = sys.argv[1] or h["snapshot"]; print(json.dumps(h))' "${1:-}")"; }
  # (a policy forget and a prune, before the grace is over and after it, with a push between)
  goeson3() { for d in 0d 9d; do
      expect 0 aged $d $SBH --json forget "$SBCLOUD_NAME" --keep-last 3 --prune --apply && [ -z "$(jget out.txt history_orphaned)" ] && expect 0 aged $d $SBH --json prune "$SBCLOUD_NAME" --apply && [ -z "$(jget out.txt history_orphaned)" ] && pushes 1 || { cat out.txt err.txt; places; fail "$1, $d"; return 1; }
    done; rm -rf P; expect 0 $B pull --to P && diff -r A P > /dev/null || fail "$1: the pull"; }
  # (a squash keeps HEAD's version as it is, whose parent is named, and writes the others down as removed; HEAD doesn't move. Their files go at once, or later when the
  #  bucket keeps them)
  for n in "" snapshots; do
    export SBCLOUD_NAME=$name-sq$n; expect 0 $B init && pushes 4 && ahead && a=$(headsnap) && expect 0 env ${n:+SBCLOUD_TEST_REFUSE_DELETE=$n} $SBH --json squash "$SBCLOUD_NAME" --apply && [ "$(headsnap)" = "$a" ] && [ "$(places)" = head ] && [ "$(jget out.txt removed)" = $([ -z "$n" ] && echo 0 || echo 3) ] || { cat out.txt err.txt; places; fail "a squash $n"; return 1; }
    goeson3 "after a squash $n" || return 1
  done
  # (a squash that is killed: before that write nothing is done, and after it all that counts is)
  for n in AFTER_PLAN BEFORE_PACK_DELETES; do
    export SBCLOUD_NAME=$name-k${n:0:1}; rm -f sq.*; head -c 200000 /dev/urandom > A/big; expect 0 $B init && pushes 1 && rm A/big && pushes 3 && ahead || return 1
    env "SBCLOUD_TEST_PAUSE_$n=$PWD/sq" SBCLOUD_TEST_SERVER_CLOCK_SHIFT=9d $SBH --json squash "$SBCLOUD_NAME" --prune --immediate --no-push-in-flight --apply > sq.out 2>&1 & pid=$!
    waitpause "$PWD/sq" $pid && kill -9 $pid; wait $pid 2> /dev/null; [ "$(places)" = "$([ $n = AFTER_PLAN ] && echo "head history history history-" || echo head)" ] || { cat sq.out; places; fail "a squash that was killed, $n: $(cat out.txt)"; return 1; }
    s3 delete prune.lock; goeson3 "after a squash that was killed, $n" || return 1
  done
  # (HEAD set back to the volume's second version, as by a person: what is beside it is newer than the end)
  export SBCLOUD_NAME=$name-back; expect 0 $B init && pushes 2 && a=$(headsnap) && pushes 3 && ahead "$a" && expect 0 $B push A --force && pushes 1 && [ "$(places | tr ' ' '\n' | sort | uniq -c | xargs)" = "3 beside 1 head 2 history 1 history-" ] || { cat out.txt err.txt; places; fail "HEAD set back"; return 1; }
  goeson3 "HEAD set back" || return 1
  # (a folder that is still at the first version, pushed with --force over the others')
  export SBCLOUD_NAME=$name-force; expect 0 $B init && pushes 1 && rm -rf O && expect 0 $B pull --to O && pushes 3 && ahead && echo o > O/o && expect 0 $B push O --force && [ "$(places | grep -o 'history-')" = history- ] || { cat out.txt err.txt; places; fail "a push --force"; return 1; }
  rm -rf A && cp -a O A && expect 0 $B push A --force && goeson3 "after a push --force"
}
itemho4() { # a version that was stored before a volume had a HEAD, by a push that the folder's disk stopped: the next push makes HEAD, and that one isn't in its history. Nothing tells it
            # from a push that lost a race. It is listed, and can be read, until a forget and a prune remove it, a week later at the earliest
  needhooks || return 1
  local how again versions one d; note_start first || return 1
  SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v --json push V && one=$(jget out.txt stored) && [ -n "$one" ] || { cat out.txt err.txt; fail "the first one"; return 1; }
  # (a file is gone from the folder, as after a disk's error)
  rm V/mine; echo 2 > V/two; expect 0 v push V && [ "$(gen_n)" = 1 ] && [ "$(places)" = "head- beside-" ] || { cat out.txt err.txt; places; fail "HEAD at last"; return 1; }
  # (before that nothing is removed, though the rule keeps one version)
  for d in 0d 6d; do expect 0 aged $d $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --prune --apply && [ -z "$(jget out.txt history_orphaned)" ] && [ "$(places)" = "head- beside-" ] && expect 0 $B cat mine --rev "$one" && [ "$(cat out.txt)" = mine ] || { cat out.txt err.txt; places; fail "$d"; return 1; }; done
  expect 0 aged 9d $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --prune --apply && [ "$(planrows out.txt | grep -c "^forget orphan $one$")" = 1 ] && [ "$(places)" = head- ] || { cat out.txt err.txt; places; fail "a week later"; return 1; }
}
nine() { # a new volume with nine versions, v1 to v9, and a forget that keeps 9, 8, 6, 5, 4 and 3: the files of the others are gone, and their lines in the forgotten list too
  local i; rm -rf K?; expect 0 $B init && pushes 1 && v1=$(headsnap) || return 1
  for i in 2 3 4 5 6 7 8 9; do pushes 1 && eval "v$i=$(headsnap)" || return 1; case $i in [${AT:-3456}]) expect 0 $B pull --to "K$i" || return 1;; esac; done
}
nineforgotten() { # (the versions in between are kept because folders are at them. Then these don't count any more, as a month later)
  local f; expect 0 $B --json forget "$SBCLOUD_NAME" --keep-last 2 --apply && for f in $(s3 list bases/ | sed 's# .*##'); do s3 delete "$f" || return 1; done
  [ "$(s3 list repo/snapshots/ | wc -l)" = 6 ] && [ "$(s3 get forgotten.json | python3 -I -c 'import json, sys; f = json.load(sys.stdin); n = {v: i for i, v in enumerate(sys.argv[1:], 1)}; print(len(f["forgotten"]), *(str(n[c["id"]]) + ("-" if c.get("gap") else "") for c in f["chain"]))' "$v1" "$v2" "$v3" "$v4" "$v5" "$v6" "$v7" "$v8" "$v9")" = "0 8- 6 3-" ] && [ "$(gen_n)" = 9 ] \
    || { cat out.txt err.txt; s3 get forgotten.json; fail "the forget before it"; return 1; }
}
lose() { local v; for v in "$@"; do s3 get "repo/snapshots/$v" > "lost.$v" && s3 delete "repo/snapshots/$v" || return 1; done; }
bringback() { local v; for v in "$@"; do s3 put "repo/snapshots/$v" "lost.$v" || return 1; done; }
passes() { expect 0 aged 9d $SBH --json "$@" && [ -z "$(jget out.txt history_orphaned)" ] || { cat out.txt err.txt; fail "$*: stopped, or a warning"; return 1; }; }
itemho5() { # a version that is lost after a forget: the history that this forget recorded doesn't hide it. A forget, a prune and a squash stop when the version that is lost is the
            # parent of one that the walk ends at, though HEAD's recorded depth is as high as its generation; or of one after which it goes on at the next that was recorded; or when it
            # is itself one that was recorded. What a forget removed stops nothing, also when it is gone from the list. A file that was put back needs no option
  needhooks || return 1
  local v1 v2 v3 v4 v5 v6 v7 v8 v9 n lost what end; export SBCLOUD_NAME=$SBCLOUD_NAME-nine; nine || return 1
  # (before the forget, to compare with)
  end=$v6; lose "$v5" && nothingdone 4 forget "$SBCLOUD_NAME" --keep-last 2 --apply && bringback "$v5" && nineforgotten || return 1
  for what in "1 $v5 $v4" "1 $v6 $v5" "2 $v8 $v6" "2 $v8 $v6 $v3"; do
    read -r n end lost <<< "$what"; lose $lost && nothingdone $n forget "$SBCLOUD_NAME" --keep-last 2 --apply && nothingdone $n forget "$SBCLOUD_NAME" --keep-last 2 --prune --apply && nothingdone $n forget "$SBCLOUD_NAME" --keep-last 9 \
      && nothingdone $n prune "$SBCLOUD_NAME" --apply && nothingdone $n squash "$SBCLOUD_NAME" --apply || { fail "lost: $lost"; return 1; }
    bringback $lost; passes forget "$SBCLOUD_NAME" --keep-last 9 && passes prune "$SBCLOUD_NAME" && passes squash "$SBCLOUD_NAME" || return 1
  done
  # (nothing is beside the history: 5 and 4 are lost, and 3 is still reached)
  lose "$v5" "$v4" && passes forget "$SBCLOUD_NAME" --keep-last 9 && passes prune "$SBCLOUD_NAME" --apply && [ "$(places)" = "head history history history" ] && bringback "$v5" "$v4" || { places; fail "nothing beside it"; return 1; }
  # (one that is lost for a while, and has a gap under it, while the bucket keeps the files of the removed ones, so that they stay on the list: nothing is beside the
  #  history then, and a forget goes on. When the file is back, so is that version, with what comes after its gap)
  export SBCLOUD_NAME=${SBCLOUD_NAME%-nine}-gap SBCLOUD_TEST_REFUSE_DELETE=snapshots; AT=2356 nine && expect 0 $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --apply && [ "$(places)" = "head history history history history" ] && [ "$(jget out.txt removed)" = 4 ] \
    && lose "$v5" && passes forget "$SBCLOUD_NAME" --keep-last 9 --apply && [ "$(places)" = "head history history history" ] && bringback "$v5" && passes forget "$SBCLOUD_NAME" --keep-last 9 --apply && [ "$(places)" = "head history history history history" ] || { cat out.txt err.txt; places; fail "one with a gap under it, back again"; return 1; }
  # (HEAD is moved to a version whose parent was removed, and nothing recorded says that HEAD's history had that one: the others are older. A run
  #  with the option doesn't settle that for the next one)
  end=$v8; s3 get HEAD > head.was && sethead "$(python3 -I -c 'import json, sys; h = json.load(open("head.was")); h["generation"] += 1; h["snapshot"] = sys.argv[1]; print(json.dumps(h))' "$v8")" && nothingdone 4 forget "$SBCLOUD_NAME" --keep-last 9 --apply \
    && grep -q "whose parent $v7 was removed, though" err.txt && nothingdone 4 prune "$SBCLOUD_NAME" --apply \
    && s3 get forgotten.json > list.was && expect 0 aged 0d $SBH --json forget "$SBCLOUD_NAME" --keep-last 9 --apply --allow-orphaned-history && nothingdone 4 forget "$SBCLOUD_NAME" --keep-last 9 --apply && s3 put forgotten.json list.was && s3 put HEAD head.was && passes forget "$SBCLOUD_NAME" --keep-last 9 || { cat out.txt err.txt; fail "HEAD on a version whose parent was removed"; return 1; }
  unset SBCLOUD_TEST_REFUSE_DELETE; export SBCLOUD_NAME=${SBCLOUD_NAME%-gap}-nine
  # (what was removed: three more forgets, as time goes on)
  for n in 5 4 3; do passes forget "$SBCLOUD_NAME" --keep-last $n --prune --apply && pushes 1 && passes prune "$SBCLOUD_NAME" --apply || return 1; done
  rm -rf P; expect 0 $B pull --to P && diff -r A P > /dev/null || fail "the pull"
}
itemho6() { # --allow-orphaned-history goes on after such a loss, and an applied run with it doesn't write down as removed what nobody removed: the same run without it stops again, until
            # the older versions are gone; and when the file is back, the versions are in the history again. But for a run that removes the version above the cut itself
  needhooks || return 1
  local v1 v2 v3 v4 v5 v6 v7 v8 v9 n end lost beside after what pid rc name=$SBCLOUD_NAME
  moved() { sethead "$(python3 -I -c 'import json, sys; h = json.load(open("head.was")); h["generation"] += int(sys.argv[1]); h["snapshot"] = sys.argv[2]; print(json.dumps(h))' "$@")"; }
  allowed() { expect 0 aged "$1" $SBH --json forget "$SBCLOUD_NAME" --keep-last "$2" --apply --allow-orphaned-history && [ "$(jget out.txt history_orphaned)" = True ] || { cat out.txt err.txt; fail "the option, $lost"; return 1; }; }
  # (the parent of one that is recorded; and one that is recorded itself)
  for what in 5 6; do
    export SBCLOUD_NAME=$name-$what; nine && nineforgotten || return 1
    if [ $what = 5 ]; then n=1 end=$v6 lost=$v5 beside="head history history beside history" after="head history history history"; else n=2 end=$v8 lost=$v6 beside="head history beside beside history" after="head history history"; fi
    lose "$lost" && allowed 0d 9 && [ "$(jget out.txt older_beside)" = $n ] && [ "$(jget out.txt history_ends)" = "$end" ] && [ "$(places)" = "$beside" ] && nothingdone $n forget "$SBCLOUD_NAME" --keep-last 9 --apply && nothingdone $n prune "$SBCLOUD_NAME" --apply || { places; fail "inside the waits, $what"; return 1; }
    bringback "$lost" && passes forget "$SBCLOUD_NAME" --keep-last 9 && [ "$(places)" = "head history history history history history" ] || { cat out.txt err.txt; places; fail "the file is back, $what"; return 1; }
    # (a week later the older ones go, and then nothing stops)
    lose "$lost" && allowed 9d 9 && [ "$(planrows out.txt | grep -c "^forget orphan ")" = $n ] && [ "$(places)" = "$after" ] && passes forget "$SBCLOUD_NAME" --keep-last 9 --apply && [ "$(places)" = "$after" ] || { cat out.txt err.txt; places; fail "a week later, $what"; return 1; }
  done
  # (the version above the cut is removed by the run with the option: the next one can't see the cut any more, as the README says)
  export SBCLOUD_NAME=$name-above; nine && nineforgotten && lost=$v5 && lose "$v5" && allowed 0d 2 && [ "$(places)" = "head history beside" ] && passes forget "$SBCLOUD_NAME" --keep-last 2 || { cat out.txt err.txt; places; fail "the version above the cut"; return 1; }
  # (HEAD is moved to another line, from v3 on, and a forget goes by that one. When HEAD is back, nothing recorded explains any more what was removed on its line, or is lost: it
  #  stops, also when the file is back)
  export SBCLOUD_NAME=$name-line; nine && nineforgotten && lose "$v6" && s3 get HEAD > head.was && moved 1 "$v3" && echo line > K3/x && expect 0 $B push K3 --force && [ "$(places | tr ' ' '\n' | sort | uniq -c | xargs)" = "4 beside 1 head 1 history" ] && allowed 0d 9 \
    && end=$v8 && moved 3 "$v9" && nothingdone 3 forget "$SBCLOUD_NAME" --keep-last 9 --apply && bringback "$v6" && nothingdone 4 forget "$SBCLOUD_NAME" --keep-last 9 --apply || { cat out.txt err.txt; places; fail "HEAD on another line, and back"; return 1; }
  # (the record is written once more when a folder registers a version while the forget runs: the lost one is in that too)
  export SBCLOUD_NAME=$name-again; rm -f again.*; nine && nineforgotten && lose "$v6" "$v5" "$v4" || return 1
  SBCLOUD_TEST_PAUSE_AFTER_PLAN="$PWD/again" $SBH --json forget "$SBCLOUD_NAME" --keep-last 2 --apply > again.out 2>&1 & pid=$!
  waitpause "$PWD/again" $pid && expect 0 $B pull --rev "$v3" --to Q; rc=$?; touch again.go; wait $pid && [ $rc = 0 ] && grep -q "\"rescued\":\[\"$v3\"\]" again.out && [ "$(places)" = "head history history" ] \
    && s3 get forgotten.json | grep -q "$v6" && bringback "$v6" "$v5" "$v4" && passes forget "$SBCLOUD_NAME" --keep-last 9 && [ "$(places)" = "head history history history history history" ] || { cat again.out out.txt err.txt; places; s3 get forgotten.json; fail "the second write"; return 1; }
}
itemho8() { # a lost version with a gap under it, on which later ones were pushed: a run with --allow-orphaned-history keeps in the record what was recorded below it, too. So the
            # next run goes on there without the option; and when the file is back, the older version is in the history, and a forget after the waits keeps it
  needhooks || return 1
  stopsprune() { s3 list repo/ | sort > before.txt; expect 1 aged 9d $SBH --json prune "$SBCLOUD_NAME" --apply && grep -q "Tree ID .* not found in index" err.txt && s3 list repo/ | sort | comm -23 before.txt - > gone.txt && [ ! -s gone.txt ] || { cat out.txt err.txt gone.txt; fail "a prune with that version back"; return 1; }; }
  local three six end f name=$SBCLOUD_NAME back; for back in at-once later pruned; do
    export SBCLOUD_NAME=$name-$back; rm -rf K3; expect 0 $B init && pushes 3 && three=$(headsnap) && expect 0 $B pull --to K3 && pushes 3 && six=$(headsnap) && expect 0 $B --json forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
    # (3 is kept because a folder is at it. Then that one doesn't count any more)
    for f in $(s3 list bases/ | sed 's# .*##'); do s3 delete "$f" || return 1; done
    pushes 1 && end=$(headsnap) && pushes 3 && [ "$(places)" = "head history history history history history" ] && lose "$six" && nothingdone 1 forget "$SBCLOUD_NAME" --keep-last 9 --apply && [ "$(places)" = "head history history history beside" ] || { cat out.txt err.txt; places; fail "before it, $back"; return 1; }
    expect 0 aged 0d $SBH --json forget "$SBCLOUD_NAME" --keep-last 9 --apply --allow-orphaned-history && [ "$(jget out.txt older_beside)" = 1 ] && s3 get forgotten.json > list.now && grep -q "$six" list.now && grep -q "$three" list.now || { cat out.txt err.txt list.now; fail "the option, $back"; return 1; }
    # (no prune here: what only the lost one had is unused for it)
    if [ $back = later ]; then passes forget "$SBCLOUD_NAME" --keep-last 9 --apply && passes prune "$SBCLOUD_NAME" && [ "$(places)" = "head history history history history" ] || { places; fail "while it is lost"; return 1; }; fi
    # (put back after a prune that deleted what only the lost one had: a prune stops, and deletes nothing, until a forget has dropped that version and its file is gone)
    if [ $back = pruned ]; then
      passes prune "$SBCLOUD_NAME" --apply && passes prune "$SBCLOUD_NAME" --apply && bringback "$six" && stopsprune \
        && passes forget "$SBCLOUD_NAME" --keep-last 9 --apply && stopsprune && passes forget "$SBCLOUD_NAME" --keep-last 2 --apply && [ "$(places)" = "head history" ] && passes prune "$SBCLOUD_NAME" --apply && rm -rf P && expect 0 $B pull --to P && diff -r A P > /dev/null || { cat out.txt err.txt; places; fail "a prune came first"; return 1; }
      continue
    fi
    # (a prune comes first: it alone took the older version away, without a stop)
    bringback "$six" && passes prune "$SBCLOUD_NAME" --apply && passes forget "$SBCLOUD_NAME" --keep-last 9 --prune --apply && passes prune "$SBCLOUD_NAME" --apply && [ "$(places)" = "head history history history history history" ] || { cat out.txt err.txt; places; fail "the file is back, $back"; return 1; }
    expect 0 $B cat x --rev "$three" && diff -q out.txt K3/x > /dev/null || { cat out.txt; fail "the older version, $back"; return 1; }
  done
}
itemho9() { # a recorded version that is lost has its place behind the versions that hang on the last recorded one above it by their parents, though these have no entry: also
            # when the run that writes it down removes that one. When the file is back, the walk doesn't jump over a version that this run kept
  needhooks || return 1
  local v1 v2 v3 v4 v5 v6 v7 v8 v9 what want f name=$SBCLOUD_NAME; for what in both one; do
    export SBCLOUD_NAME=$name-$what; rm -rf Q; nine && nineforgotten && expect 0 $B pull --rev "$v5" --to Q && lose "$v4" "$v3" || return 1
    # (5 is kept because a folder is at it. 8 and 6 are removed)
    expect 0 $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --apply && [ -z "$(jget out.txt history_orphaned)" ] && [ "$(places)" = "head history" ] || { cat out.txt err.txt; places; fail "the forget, $what"; return 1; }
    s3 get forgotten.json | python3 -I -c 'import json, sys; c = [x["id"] for x in json.load(sys.stdin)["chain"]]; sys.exit(c.index(sys.argv[1]) > c.index(sys.argv[2]))' "$v5" "$v3" || { s3 get forgotten.json; fail "the order, $what"; return 1; }
    if [ $what = both ]; then bringback "$v4" "$v3"; want="$v9 $v5 $v4 $v3"; else bringback "$v3"; want="$v9 $v5 $v3"; fi
    for f in $(s3 list bases/ | sed 's# .*##'); do s3 delete "$f" || return 1; done
    expect 0 $B --json log -n 99 && [ "$(python3 -I -c 'import json; print(*(r["snapshot"] for r in json.load(open("out.txt"))["log"]))')" = "$want" ] || { cat out.txt; fail "the history, $what"; return 1; }
    passes forget "$SBCLOUD_NAME" --keep-last 9 --prune --apply && passes prune "$SBCLOUD_NAME" --apply && expect 0 $B --json log -n 99 && [ "$(python3 -I -c 'import json; print(*(r["snapshot"] for r in json.load(open("out.txt"))["log"]))')" = "$want" ] && expect 0 $B cat x --rev "$v5" || { cat out.txt err.txt; fail "a run after it, $what"; return 1; }
  done
}
itemho7() { # log --all asks for each stored version once, and for several at a time: not for one after the other along HEAD's history
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "($ITEM) needs a local S3 server: skipped"; return 77; }
  needhooks || return 1
  local rc want; pushes 8 && want=$($B --json log --all | python3 -I -c 'import json, sys; print(*(r["snapshot"] + r["place"] for r in json.load(sys.stdin)["log"]))') && [ "$(wc -w <<< "$want")" = "$(s3 list repo/snapshots/ | wc -l)" ] || { fail "the versions: $want"; return 1; }
  rm -rf fresh; WHERE='^GET .*/repo/snapshots/[0-9a-f]' HOLD=0.5 denier r 9999 || return 1
  SBCLOUD_CREDS=$PWD/deny.creds XDG_CACHE_HOME=$PWD/fresh $SBH --json log --all -n 2 > out.txt 2> err.txt; rc=$?; kill $DENIER; wait $DENIER 2>/dev/null
  [ $rc = 0 ] && [ "$(python3 -I -c 'import json; print(*(r["snapshot"] + r["place"] for r in json.load(open("out.txt"))["log"]))')" = "$(cut -d' ' -f1,2 <<< "$want")" ] || { cat out.txt err.txt; fail "through the relay: exit $rc"; return 1; }
  [ "$(cut -d' ' -f2 denier.held | sort | uniq -c | awk '{print $1}' | xargs)" = "$(wc -w <<< "$want" | xargs -I{} seq {} | sed 's/.*/1/' | xargs)" ] && [ "$(cut -d' ' -f1 denier.held | sort -n | tail -1)" -gt 1 ] || { cat denier.held; fail "how it asked for them"; return 1; }
  echo "(ho7) $(wc -l < denier.held) versions, $(cut -d' ' -f1 denier.held | sort -n | tail -1) at a time"
}
itemrt6() { # a push during a prune: HEAD moved after the plan, exit 3 and nothing written; moved before the packs'
            # deletes, exit 3 with every pack kept; a safe result either way (HEAD verifies, pull byte-identical)
  needhooks || return 1
  head -c 200000 /dev/urandom > A/big && expect 0 $B push A || return 1
  rm A/big && expect 0 $B push A || return 1
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  local hook point fl
  for point in AFTER_PLAN BEFORE_PACK_DELETES; do
    hook="$PWD/pause-$point"; rm -f "$hook".*
    s3 get forgotten.json > fl.before 2>/dev/null
    env "SBCLOUD_TEST_PAUSE_$point=$hook" SBCLOUD_TEST_SERVER_CLOCK_SHIFT=3d $SBH --json prune "$SBCLOUD_NAME" --immediate --no-push-in-flight --apply > pr.json 2> pr.err & local pid=$!
    for _ in $(seq 600); do [ -e "$hook.ready" ] && break; sleep 0.1; done
    [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; fail "the prune never reached $point"; return 1; }
    echo "$point" > A/during && expect 0 $B push A || { touch "$hook.go"; wait $pid; return 1; }
    touch "$hook.go"; wait $pid; local rc=$?
    [ $rc = 3 ] && [ "$(jget pr.json error)" = stale ] && [ "$(jget pr.json stale_reason)" = moved ] || { tail -n 3 pr.err; fail "($point) the prune exited $rc"; return 1; }
    if [ $point = AFTER_PLAN ]; then
      s3 get forgotten.json > fl.after 2>/dev/null; cmp -s fl.before fl.after || { fail "a prune stopped after the plan wrote the forgotten list"; return 1; }
    else
      [ "$(jget pr.json prune_result.packs_deleted)" = 0 ] || { fail "a pack was deleted after HEAD moved"; return 1; }
    fi
    expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "($point) HEAD doesn't verify: $(tail -n 2 out.txt)"; return 1; }
    rm -rf P && expect 0 $B pull --to P || return 1
    diff -r A P > /dev/null || { fail "($point) the pull isn't byte-identical"; return 1; }
  done
  # (the next prune finishes the job)
  expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --immediate --no-push-in-flight --apply || return 1
  [ "$(jget out.txt repository_bytes)" -lt 200000 ] || { fail "the forgotten data is still stored"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || fail "HEAD doesn't verify after the prune"
}

itemrt14() { # the home preset as the hub checks it: forget --show-policy home --json needs no volume or credentials
             # and reports exactly v2, last 3 and no time tiers, the 48 h default grace and that --no-lock-age is accepted
  env -u SBCLOUD_NAME -u SBCLOUD_CREDS $B --json forget --show-policy home > sp.json 2> sp.err || { fail "show-policy: $(cat sp.err)"; return 1; }
  python3 - sp.json <<'PY' || { fail "show-policy said $(cat sp.json)"; return 1; }
import json, sys
d = json.load(open(sys.argv[1]))
assert d == {"v": 2, "policy": "home", "last": 3, "hourly": 0, "daily": 0, "weekly": 0, "monthly": 0,
             "grace_hours": 48, "cli_flags": ["--no-lock-age"]}, d
PY
  expect 2 $B forget --show-policy home --prune || return 1
}

itemrt15() { # a prune during a push (SA 12574), the order made certain by a hook: the push's packs and snapshot are
             # stored and it waits before moving HEAD; a forget --policy home --prune --no-lock-age then deletes no
             # pack (the grace), keeps the 3 newest saves and updates HEAD's index list (same snapshot and generation,
             # new ETag). The released push loses its compare-and-swap to that index-only rewrite, reads HEAD again,
             # finds the same snapshot and generation, and publishes with the index files there now (#1183, SA 12592):
             # exit 0, 4 saves (it and those 3), generation +1, HEAD verifies, a pull by a client with no cache of its
             # own is byte-identical, and the next forget keeps the 3 newest
  needhooks || return 1
  pushes 3 || return 1 # (with setup's push, 4 saves)
  local h0 g0 n0 hook="$PWD/pause-head"; h0=($(logids)) || { fail "log failed"; return 1; }
  [ "${#h0[@]}" = 4 ] || { fail "4 pushes left ${#h0[@]} saves"; return 1; }
  g0=$(gen_n) || return 1
  n0=$(s3 list repo/data/ | grep -c .)
  head -c 20000000 /dev/urandom > A/big || return 1
  rm -f "$hook".*
  SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hook" $SBH push A > push.out 2>&1 & local pid=$!
  local release='touch "$hook.go"; wait $pid'
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; wait $pid; fail "the push never reached the pause before HEAD"; return 1; }
  local g n k
  g=$(gen_n) || { eval "$release"; return 1; }
  [ "$g" = "$g0" ] || { eval "$release"; fail "HEAD moved before the pause (generation $g0 -> $g)"; return 1; }
  n=$(s3 list repo/data/ | grep -c .)
  [ "$n" -gt "$n0" ] || { eval "$release"; fail "no new pack landed before the pause ($n0 -> $n)"; return 1; }
  expect 0 $SBH --json forget "$SBCLOUD_NAME" --policy home --prune --no-lock-age --apply || { eval "$release"; return 1; }
  [ "$(jget out.txt prune_result.packs_deleted)" = 0 ] || { eval "$release"; fail "a pack was deleted while a push was uploading"; return 1; }
  [ "$(jget out.txt prune_result.head_index_updated)" = True ] || { eval "$release"; fail "the prune didn't update HEAD's index list: the race isn't the one this row is about"; return 1; }
  k=($(logids)) || { eval "$release"; fail "log failed"; return 1; }
  [ "${k[*]}" = "${h0[*]:0:3}" ] || { eval "$release"; fail "forget kept ${k[*]}, not the newest 3 of ${h0[*]}"; return 1; }
  touch "$hook.go"; wait $pid; local rc=$?
  [ $rc = 0 ] && grep -q "index-only HEAD rewrite" push.out || { fail "the paused push exited $rc, wanted 0 after an index-only retry"; return 1; }
  k=($(logids)) || { fail "log failed"; return 1; }
  [ "${#k[@]}" = 4 ] && [ "${k[*]:1:3}" = "${h0[*]:0:3}" ] || { fail "after the push: ${k[*]}, wanted a new HEAD then ${h0[*]:0:3}"; return 1; }
  g=$(gen_n) || return 1
  [ "$g" = $((g0 + 1)) ] || { fail "HEAD's generation is $g, wanted $((g0 + 1))"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
  freshpull A || return 1
  expect 0 $B --json forget "$SBCLOUD_NAME" --policy home --apply || return 1
  local k2; k2=($(logids)) || { fail "log failed"; return 1; }
  [ "${k2[*]}" = "${k[*]:0:3}" ] || { fail "the second forget kept ${k2[*]}, not the newest 3 of ${k[*]}"; return 1; }
}

# (a client with no state or cache of its own pulls the volume; it must be byte-identical to folder $1)
freshpull() { local hm="$PWD/fresh-$RANDOM/home"; mkdir -p "$hm" && chmod 700 "$hm" || return 1
  rm -rf FP && HOME="$hm" $B pull --to FP > /dev/null 2>&1 || { fail "a pull by a new client failed"; return 1; }
  diff -r "$1" FP > /dev/null || { fail "a pull by a new client isn't byte-identical"; return 1; }; }

itemrt18() { # (#1183, SA 12592) a real competing save during the pause is never overwritten: another client pushes (HEAD
             # moves to its snapshot, generation +1) while a push waits before HEAD; the released push exits 3 and HEAD
             # stays the other client's
  needhooks || return 1
  local hook="$PWD/pause-head" g0 hm="$PWD/other/home" w
  g0=$(gen_n) || return 1
  mkdir -p "$hm" && chmod 700 "$hm" || return 1
  HOME="$hm" $B pull --to Q > /dev/null 2>&1 || { fail "the other client's pull failed"; return 1; }
  echo mine > A/mine; rm -f "$hook".*
  SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hook" $SBH --json push A > push.json 2> push.out & local pid=$!
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; wait $pid; fail "the push never reached the pause before HEAD"; return 1; }
  echo theirs > Q/theirs
  HOME="$hm" $B push Q > /dev/null 2>&1 || { touch "$hook.go"; wait $pid; fail "the other client's push failed"; return 1; }
  w=$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"]["snapshot"])')
  touch "$hook.go"; wait $pid; local rc=$?
  [ $rc = 3 ] && [ "$(jget push.json head_retries)" = 0 ] || { fail "the paused push exited $rc after a real competing save, wanted 3 with no retry"; return 1; }
  [ "$(jget push.json stale_reason)" = moved ] || { fail "stale_reason is '$(jget push.json stale_reason)', wanted moved"; return 1; }
  [ "$(gen_n)" = $((g0 + 1)) ] || { fail "HEAD's generation isn't the other client's"; return 1; }
  [ "$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"]["snapshot"])')" = "$w" ] || { fail "the other client's HEAD was overwritten"; return 1; }
}

itemrt19() { # (#1183, SA 12592) the other order, and the bound: a prune that listed the index files before this push wrote
             # its own rewrites HEAD's index list without them (simulated: SBCLOUD_TEST_INDEX_ONLY_REWRITE=once); the
             # push retries with the index files there now, its own among them, and a new client's pull is
             # byte-identical. With a rewrite before every attempt (=always), the push gives up after the bounded
             # retries: exit 3, HEAD unmoved
  needhooks || return 1
  pushes 2 || return 1
  local g0 rc; g0=$(gen_n) || return 1
  echo once > A/once
  SBCLOUD_TEST_INDEX_ONLY_REWRITE=once $SBH push A > push.out 2>&1; rc=$?
  [ $rc = 0 ] && [ "$(grep -c 'index-only HEAD rewrite' push.out)" = 1 ] || { fail "with one index-only rewrite the push exited $rc, wanted 0 after one retry"; return 1; }
  [ "$(gen_n)" = $((g0 + 1)) ] || { fail "the generation didn't move by one"; return 1; }
  freshpull A || return 1
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
  echo always > A/always
  SBCLOUD_TEST_INDEX_ONLY_REWRITE=always $SBH push A > push.out 2>&1; rc=$?
  [ $rc = 3 ] && [ "$(grep -c 'index-only HEAD rewrite' push.out)" = 3 ] && grep -q "giving up" push.out \
    || { fail "with a rewrite before every attempt the push exited $rc, wanted 3 after 3 retries"; return 1; }
  # (nobody pushed: the version is the same)
  SBCLOUD_TEST_INDEX_ONLY_REWRITE=always $SBH --json push A > push.json 2> push.out; rc=$?
  [ $rc = 3 ] && [ "$(jget push.json stale_reason)" = other ] && ! grep -q "someone pushed first" push.out || { fail "that push exited $rc with '$(jget push.json stale_reason)', wanted 3 and other: $(tail -n 2 push.out)"; return 1; }
  # (a push that begins afresh, not one that resumes the last)
  expect 0 $B push A && echo again > A/always || return 1
  SBCLOUD_TEST_INDEX_ONLY_REWRITE=always $SBH --json push A > push.json 2> push.out; rc=$?
  [ $rc = 3 ] && [ "$(jget push.json stale_reason)" = other ] && [ "$(jget push.json head_retries)" = 3 ] && grep -q "giving up" push.out || { fail "a push after 3 retries exited $rc with '$(jget push.json stale_reason)', wanted 3 and other: $(tail -n 2 push.out)"; return 1; }
  [ "$(gen_n)" = $((g0 + 2)) ] || { fail "HEAD moved although the push gave up"; return 1; }
}

itemrt20() { # (#1184) a lost HEAD is retried only when the prune removed nothing the push could have used: a save is
             # forgotten, then a push of the same content (deduplicated against the forgotten save's pack) waits
             # after loading its index and before its backup; a prune deletes that pack and the index file that named
             # it; the released push loses its compare-and-swap and must exit 3, not retry: HEAD unmoved and verifying
  needhooks || return 1
  head -c 300000 /dev/urandom > old.bin && cp old.bin A/old && expect 0 $B push A || return 1
  rm A/old && expect 0 $B push A || return 1
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  local g0 s0 rc hook="$PWD/pause-backup"; g0=$(gen_n) || return 1
  s0=$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"]["snapshot"])')
  cp old.bin A/old; rm -f "$hook".*
  SBCLOUD_TEST_PAUSE_BEFORE_BACKUP="$hook" $SBH --json push A > push.json 2> push.out & local pid=$!
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; wait $pid; fail "the push never reached the pause before its backup"; return 1; }
  aged 3d $SBH --json prune "$SBCLOUD_NAME" --immediate --no-push-in-flight --apply > pr.json 2> /dev/null || { touch "$hook.go"; wait $pid; fail "the prune failed"; return 1; }
  [ "$(jget pr.json prune_result.packs_deleted)" -gt 0 ] && [ "$(jget pr.json prune_result.head_index_updated)" = True ] \
    || { touch "$hook.go"; wait $pid; fail "the prune deleted no pack or didn't update HEAD's index list: the case isn't exercised"; return 1; }
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 3 ] && [ "$(jget push.json head_retries)" = 0 ] || { fail "the push exited $rc, wanted 3 with no retry (it used a pack the prune deleted)"; return 1; }
  [ "$(jget push.json stale_reason)" = other ] || { fail "stale_reason is '$(jget push.json stale_reason)', wanted other (HEAD is the same version)"; return 1; }
  [ "$(gen_n)" = "$g0" ] || { fail "HEAD moved"; return 1; }
  [ "$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"]["snapshot"])')" = "$s0" ] || { fail "HEAD names another snapshot"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
}

# (volume $1: one base index file of over 10,000 blobs, which prune leaves as it is, from folder BIG)
bigvol() {
  mkdir -p BIG/many && python3 -c 'import os,sys
for i in range(10500): open(os.path.join(sys.argv[1], "f%05d" % i), "w").write("unique %d %s\n" % (i, os.urandom(8).hex()))' BIG/many || return 1
  ( export SBCLOUD_NAME=$1; set -e
    $B init > /dev/null 2>&1
    $B push BIG > /dev/null 2>&1
    [ "$(s3 list repo/index/ | grep -c .)" = 1 ]
  ) || { fail "the base volume (one index file of over 10,000 blobs) couldn't be made"; return 1; }
}
# (wait for the pause $1 of the push $2, then for a pack not in the listing $3 to be stored; prints it)
pausedpack() {
  local n
  for _ in $(seq 1200); do [ -e "$1.ready" ] && break; kill -0 $2 2>/dev/null || break; sleep 0.1; done
  [ -e "$1.ready" ] || { fail "the push never reached the pause"; return 1; }
  for _ in $(seq 300); do
    n=$(comm -13 <(echo "$3") <(packs) | head -1 | cut -d' ' -f1); [ -n "$n" ] && { echo "$n"; return 0; }; sleep 0.2
  done
  fail "no new pack was stored by the pause"; return 1
}

itemrt21() { # a push's own index file, written and not yet published, survives a prune (only index files the replaced
             # HEAD named are retired): on a volume whose base index prune leaves as it is, a push pauses before its
             # snapshot; a prune (the clock 3 days on) runs to completion, adding an index file to HEAD's list (an
             # index-only rewrite) and deleting none; released, the push retries its compare-and-swap and publishes
             # (exit 0); its index file is still there, HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  local v=$SBCLOUD_NAME-big hook="$PWD/pause-snap" rc w
  bigvol "$v" || return 1
  head -c 400000 /dev/urandom > BIG/new; rm -f "$hook".*
  SBCLOUD_NAME=$v SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hook" $SBH push BIG > push.out 2>&1 & local pid=$!
  waitpause "$hook" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the push never reached the pause before its snapshot"; return 1; }
  w=$(comm -13 <(SBCLOUD_NAME=$v s3 get HEAD | python3 -c 'import json,sys;print("\n".join(sorted(json.load(sys.stdin)["index"])))') <(SBCLOUD_NAME=$v s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort))
  [ -n "$w" ] || { touch "$hook.go"; wait $pid; fail "the push wrote no index file before its pause"; return 1; }
  SBCLOUD_NAME=$v aged 3d $SBH --json prune "$v" --no-lock-age --apply > pr.json 2> /dev/null || { touch "$hook.go"; wait $pid; fail "the prune failed"; return 1; }
  [ "$(jget pr.json prune_result.index_files_deleted)" = 0 ] || { touch "$hook.go"; wait $pid; fail "the prune deleted $(jget pr.json prune_result.index_files_deleted) index files"; return 1; }
  for x in $w; do SBCLOUD_NAME=$v s3 get "repo/index/$x" > /dev/null 2>&1 || { touch "$hook.go"; wait $pid; fail "the push's index file $x was deleted"; return 1; }; done
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 0 ] || { fail "the push exited $rc, wanted 0: $(tail -n 2 push.out)"; return 1; }
  rm -rf R && SBCLOUD_NAME=$v $B --json repair-head > rh.json 2> /dev/null
  [ "$(jget rh.json head_found.state)" = ok ] || { fail "HEAD fails full verification: $(head -c 300 rh.json)"; return 1; }
  SBCLOUD_NAME=$v $B pull --to R > /dev/null 2>&1 && cmp -s R/new BIG/new && [ "$(ls R/many | wc -l)" = 10500 ] || { fail "HEAD doesn't pull byte for byte"; return 1; }
}

itemrt22() { # (#1184) a push older than the prune grace doesn't publish: a push paused after its first packs, while
             # the storage server's clock moves on 3 days (a stopped machine); released, it must exit 3, saying why,
             # with HEAD unmoved and verifying
  needhooks || return 1
  local g0 rc hook="$PWD/pause-ix" shift="$PWD/shift" before; g0=$(gen_n) || return 1
  before=$(packs) || return 1
  echo 0s > "$shift"; head -c 300000 /dev/urandom > A/late; rm -f "$hook".*
  SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE="$shift" SBCLOUD_TEST_PAUSE_BEFORE_INDEX="$hook" $SBH push A > push.out 2>&1 & local pid=$!
  pausedpack "$hook" $pid "$before" > /dev/null || { kill $pid 2>/dev/null; wait $pid; return 1; }
  echo 3d > "$shift"
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 3 ] && grep -q "older than the prune grace" push.out || { fail "the push exited $rc, wanted 3: older than the prune grace"; return 1; }
  [ "$(gen_n)" = "$g0" ] || { fail "HEAD moved"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
}

# (rows about what a disk refuses, and what it can't keep. `canmount`: sudo without a password, for disks of their own under disk/)
canmount() { [ "$(uname)" = Linux ] && sudo -n true 2> /dev/null || { echo "($ITEM) skipped: needs Linux and sudo"; return 1; }; }
nomore() { local m; for m in disk disk2; do mountpoint -q $m && sudo -n umount $m; done; true; }
tmpdisk() { mountpoint -q disk && { sudo -n umount disk || return 1; }; mkdir -p disk; sudo -n mount -t tmpfs -o "mode=755,uid=$(id -u),gid=$(id -g),$1" tmpfs disk; }
extdisk() { # $1: MB, $2: mount options, $3..: for mkfs. An ext4 of its own, which belongs to this user
  local mb=$1 o=$2; shift 2; mountpoint -q disk && { sudo -n umount disk || return 1; }
  mkdir -p disk; rm -f disk.img; truncate -s "${mb}M" disk.img && mkfs.ext4 -q -m 0 -E root_owner="$(id -u):$(id -g)" "$@" disk.img && sudo -n mount -o "loop,$o" disk.img disk
}
notset() { # the answer's three numbers
  python3 -I -c 'import json, sys; n = json.load(open("out.txt")).get("not_set"); print("unknown" if n is None else "%d %d %d" % (n["modes"], n["times"], n["attributes"]))'; }
itemln1() { # a link that can't be made ends a pull (and a sync): a disk with 1 to 5 inodes too few for the volume's links, and one where the user's quota
            # ends there. `disk-full`, the folder isn't recorded as having the version, and the same again with room for them brings them all
  canmount || return 77
  local k n nd n1 how links was; was=$(headsnap)
  for k in 1 2 3 4 5; do ln -s "to $k" A/d/zz-l$k; done; mkfifo A/d/zz-p; expect 0 $B push A || return 1
  tmpdisk nr_inodes=1000 && expect 0 $B pull --to disk/T && n=$(df --output=iused disk | tail -1) && tmpdisk nr_inodes=1000 && expect 0 $B pull d --to disk/T && nd=$(df --output=iused disk | tail -1) || { nomore; return 1; }
  links=$(cd A && find . -type l -o -type p | sort)
  for how in "pull --to disk/T" "pull d --to disk/T" "sync disk/T"; do
    for k in 1 2 3 4 5; do
      case $how in *" d "*) n1=$nd;; *) n1=$n;; esac
      case $how in
        sync*) expect 0 $B pull --rev $was --to U$k > /dev/null || { nomore; return 1; }; tmpdisk nr_inodes=1000; expect 0 $B pull --rev $was --to disk/T && sudo -n mount -o "remount,nr_inodes=$((n - k))" disk || { nomore; return 1; } ;;
        *) tmpdisk "nr_inodes=$((n1 - k))" || { nomore; return 1; } ;;
      esac
      expect 1 $B --json $how && [ "$(jget out.txt error)" = disk-full ] && [ -z "$(jget out.txt not_set)" ] || { cat out.txt err.txt; ls -lR disk; nomore; fail "$how with $k inodes too few"; return 1; }
      sudo -n mount -o remount,nr_inodes=1000 disk && expect 0 $B --json $how && [ "$(notset)" = "0 0 0" ] || { cat out.txt err.txt; nomore; fail "$how with room again"; return 1; }
      case $how in *" d "*) [ -z "$(diff <(cd A/d && ls -l | awk '{print $1, $9, $10, $11}') <(cd disk/T && ls -l | awk '{print $1, $9, $10, $11}'))" ];; *) [ "$(cd disk/T && find . -type l -o -type p | sort)" = "$links" ];; esac || { ls -lR disk; nomore; fail "$how: links are missing"; return 1; }
    done
  done
  # (one that is there and has to be replaced, which takes an inode for a moment: another link, and a pipe that has a second name)
  for how in "ln -sfn other disk/T/d/zz-l1" "ln disk/T/d/zz-p disk/T/two"; do
    tmpdisk nr_inodes=1000 && expect 0 $B pull --to disk/T && eval "$how" && sudo -n mount -o "remount,nr_inodes=$(df --output=iused disk | tail -1 | tr -d ' ')" disk || { nomore; return 1; }
    expect 1 $B --json pull --to disk/T && [ "$(jget out.txt error)" = disk-full ] && [ -z "$(ls -A disk/T/d | grep rustic)" ] || { cat out.txt err.txt; ls -la disk/T/d; nomore; fail "no room to replace one: $how"; return 1; }
    sudo -n mount -o remount,nr_inodes=1000 disk && expect 0 $B --json pull --to disk/T && [ "$(readlink disk/T/d/zz-l1)" = "to 1" ] && [ "$(stat -c '%h %F' disk/T/d/zz-p)" = "1 fifo" ] || { cat out.txt err.txt; ls -la disk/T/d; nomore; fail "room to replace one: $how"; return 1; }
  done
  if tmpdisk "usrquota,usrquota_inode_hardlimit=$((n - 2)),nr_inodes=1000" 2> /dev/null; then
    expect 1 $B --json pull --to disk/T && [ "$(jget out.txt error)" = disk-full ] || { cat out.txt err.txt; nomore; fail "a quota"; return 1; }
  else echo "(ln1) no quota on a tmpfs here"; nomore; return 78; fi
  nomore
}
itemln2() { # an extended attribute that has no room: on a full disk `disk-full`; one that is larger than ext4's block, on a disk with room,
            # `attribute-too-large`, and stderr names the file and the attribute. For a path's own folder too
  canmount || return 77
  local how
  mkdir A/e && echo e > A/e/e && python3 -I -c 'import os; os.setxattr("A/e/e", "user.large", b"l" * 3000)' && expect 0 $B push A || return 1
  # (blocks of 1 kB: 3,000 bytes have no place)
  extdisk 20 defaults -b 1024 || { nomore; fail "no disk"; return 1; }
  for how in "pull --to disk/T" "pull e --to disk/T2"; do
    expect 1 $B --json $how && [ "$(jget out.txt error)" = attribute-too-large ] && grep -q "user.large of .*e.* is too large" err.txt && [ "$(ls -A disk | grep -vc '^T\|lost+found')" = 0 ] || { cat out.txt err.txt; nomore; fail "$how: an attribute that is too large"; return 1; }
  done
  python3 -I -c 'import os; os.removexattr("A/e/e", "user.large"); os.setxattr("A/e", "user.large", b"l" * 3000)' && expect 0 $B push A || { nomore; return 1; }
  rm -rf disk/T disk/T2; expect 1 $B --json pull e --to disk/T && [ "$(jget out.txt error)" = attribute-too-large ] && grep -q "user.large of the folder itself" err.txt || { cat out.txt err.txt; nomore; fail "the folder's own attribute"; return 1; }
  # (blocks of 4 kB: it has a place, but the disk has no block left for it)
  python3 -I -c 'import os; os.removexattr("A/e", "user.large"); os.setxattr("A/e/e", "user.large", b"l" * 3000)' && expect 0 $B push A && extdisk 20 defaults -b 4096 && expect 0 $B pull --to disk/T || { cat out.txt err.txt; nomore; return 1; }
  python3 -I -c 'import os; os.removexattr("disk/T/e/e", "user.large")' && sync && { head -c 100M /dev/zero > disk/fill 2> /dev/null; sync; true; }
  expect 1 $B --json pull --to disk/T && [ "$(jget out.txt error)" = disk-full ] || { cat out.txt err.txt; df disk; nomore; fail "an attribute without room"; return 1; }
  rm disk/fill && expect 0 $B --json pull --to disk/T && [ "$(notset)" = "0 0 0" ] || { cat out.txt err.txt; nomore; return 1; }
  nomore
}
itemln8() { # the same for a folder on which another filesystem is mounted, which is the one that is asked: full under a disk with room; and with room, too
            # large. For a path's own folder on a disk that has room, but less than the attribute needs: `disk-full`. And one that the
            # disk doesn't let go of ends the pull too
  canmount || return 77
  mounts() { [ ! -d T/m ] || ! mountpoint -q T/m || sudo -n umount T/m; nomore; }
  mkdir A/m && python3 -I -c 'import os; os.setxattr("A/m", "user.large", b"l" * 3000)' && expect 0 $B push A && expect 0 $B pull --to T || return 1
  extdisk 20 defaults -b 4096 && { head -c 100M /dev/zero > disk/fill 2> /dev/null; sync; true; } && sudo -n mount --bind disk T/m || { mounts; return 1; }
  expect 1 $B --json pull --to T && [ "$(jget out.txt error)" = disk-full ] || { cat out.txt err.txt; df disk; mounts; fail "a full disk mounted in the folder"; return 1; }
  sudo -n umount T/m && extdisk 20 defaults -b 1024 && sudo -n mount --bind disk T/m || { mounts; return 1; }
  expect 1 $B --json pull --to T && [ "$(jget out.txt error)" = attribute-too-large ] && grep -q "user.large of .*m.* is too large" err.txt || { cat out.txt err.txt; mounts; fail "a disk mounted in the folder, with small blocks"; return 1; }
  mounts
  # (attributes with blocks of their own, so that one needs more than one)
  extdisk 20 defaults -b 4096 -O ea_inode && mkdir -p disk/S/e && echo e > disk/S/e/e && python3 -I -c 'import os; os.setxattr("disk/S/e", "user.large", b"l" * 60000)' && expect 0 $B push disk/S --force || { cat err.txt; nomore; fail "no disk for large attributes"; return 1; }
  extdisk 20 defaults -b 4096 -O ea_inode && expect 0 $B --json pull e --to disk/T && [ "$(notset)" = "0 0 0" ] && python3 -I -c 'import os; os.removexattr("disk/T", "user.large")' && sync || { cat out.txt err.txt; nomore; return 1; }
  head -c 100M /dev/zero > disk/fill 2> /dev/null; sync; truncate -s -12K disk/fill; sync; echo "(ln8) $(df --output=avail -B1 disk | tail -1) bytes free"
  [ "$(df --output=avail -B1 disk | tail -1)" -gt 0 ] && expect 1 $B --json pull e --to disk/T && [ "$(jget out.txt error)" = disk-full ] || { cat out.txt err.txt; df disk; nomore; fail "less room than the attribute needs"; return 1; }
  rm disk/fill && expect 0 $B --json pull e --to disk/T && [ "$(notset)" = "0 0 0" ] || { cat out.txt err.txt; nomore; return 1; }
  python3 -I -c 'import os; os.setxattr("disk/T", "user.extra", b"x")' && sync && sudo -n mount -o remount,ro disk || { nomore; return 1; }
  expect 1 $B --json pull e --to disk/T && grep -q "removing the extended attribute user.extra of the folder itself.*Read-only" err.txt && [ -z "$(jget out.txt not_set)" ] || { cat out.txt err.txt; nomore; fail "an attribute that can't be removed"; return 1; }
  sudo -n mount -o remount,rw disk && python3 -I -c 'import os; os.removexattr("disk/T", "user.large"); os.removexattr("disk/T", "user.extra")' && sync && sudo -n mount -o remount,ro disk || { nomore; return 1; }
  expect 1 $B --json pull e --to disk/T && grep -q "setting the extended attribute user.large of the folder itself.*Read-only" err.txt && [ -z "$(jget out.txt not_set)" ] || { cat out.txt err.txt; nomore; fail "an attribute that can't be set"; return 1; }
  sudo -n mount -o remount,rw disk && expect 0 $B --json pull e --to disk/T && [ "$(notset)" = "0 0 0" ] && [ "$(python3 -I -c 'import os; print(os.listxattr("disk/T"))')" = "['user.large']" ] || { cat out.txt err.txt; nomore; return 1; }
  nomore
}
itemlnb() { # a push with --last-save of a folder with a filesystem in it that can't be opened (a device's own mount): the answer says so, also the
            # one that is given when the disk holds up the record. A disk that has an error, or no room, keeps its word beside it
  needhooks && canmount || return 77
  local rc g took e
  unseen() { [ "$(jget out.txt disk_errors_unseen)" = "$1" ] && if [ -n "$1" ]; then grep -q "V/null.*couldn't be seen" err.txt; else ! grep -q "couldn't be seen" err.txt; fi; }
  bad() { cat out.txt err.txt; sudo -n umount V/null; fail "$1: exit $rc"; }
  note_start push && expect 0 v --json push V --last-save u0 --disk-wait 20 && unseen "" && touch V/null && sudo -n mount --bind /dev/null V/null || { cat out.txt err.txt; fail "the folder"; return 1; }
  for how in "" "--last-save u1 --disk-wait 20"; do echo "$how" > V/how; v --json push V $how > out.txt 2> err.txt; rc=$?; [ $rc = 0 ] && unseen 1 && [ -z "$(jget out.txt not_recorded)" ] || { bad "push $how"; return 1; }; done
  echo plain > V/how; v push V --last-save u2 --disk-wait 20 > out.txt 2> err.txt; rc=$?; [ $rc = 0 ] && grep -q "V/null.*couldn't be seen" err.txt || { bad "without --json"; return 1; }
  echo late > V/how; g=$(gen_n); held record 2 late-unseen --json; [ "$rc" = 0 ] && moves late-unseen && notrec && unseen 1 && [ "$(wc -l < out.txt)" = 1 ] || { bad "the record is held up"; return 1; }
  sudo -n umount V/null
  for e in "5 not-on-disk" "28 disk-full"; do
    note_start push && touch V/null && sudo -n mount --bind /dev/null V/null || { fail "the folder again"; return 1; }
    SBCLOUD_TEST_FAIL_SYNCFS=${e% *} v --json push V > out.txt 2> err.txt; rc=$?
    [ $rc = 1 ] && [ "$(jget out.txt error)" = "${e#* }" ] || { bad "$e"; return 1; }
    SBCLOUD_TEST_FAIL_SYNCFS=${e% *} v --json push V --last-save "u-${e% *}" --disk-wait 20 --force > out.txt 2> err.txt; rc=$?
    [ $rc = 0 ] && notrec "${e#* }" || { bad "$e, --last-save"; return 1; }
    sudo -n umount V/null
  done
}
itemlna() { # the folder itself. A path's: an access control list, or an attribute that isn't the user's, that is there already isn't counted, and a list that
            # the version doesn't have is. The whole volume's: it keeps its permissions, attributes and lists, none of them is counted, and a push doesn't store them
  canmount && [ "$(id -u)" != 0 ] || return 77
  setfacl -m u:1234:r A/x 2> /dev/null && setfacl -b A/x || { echo "(lna) skipped: no ACLs here"; return 77; }
  security() { sudo -n python3 -I -c 'import os, sys; os.setxattr(sys.argv[1], "security.mine", b"s")' $1; }
  own() { expect 0 $B --json pull d --to D && [ "$(notset)" = "$1" ] || { cat out.txt err.txt; getfacl D; fail "$2: wanted $1"; return 1; }; }
  setfacl -m u:1234:rx A/d && expect 0 $B push A && own "1 0 0" "a list that isn't there" && getfacl -c A/d 2> /dev/null | setfacl --set-file=- D && own "0 0 0" "the same list" || return 1
  setfacl -m u:1235:rwx D && own "1 0 0" "another list" && setfacl -b A/d && expect 0 $B push A && own "1 0 0" "a list that the version doesn't have" && setfacl -b D && own "0 0 0" "none" || return 1
  setfacl -d -m u:1234:r D && own "1 0 0" "a list for what is made in it" && setfacl -b D || return 1
  security A/d && expect 0 $B push A --force && own "0 0 1" "an attribute that isn't the user's" && security D && own "0 0 0" "the same attribute" && sudo -n python3 -I -c 'import os; os.removexattr("A/d", "security.mine")' || return 1
  # (the volume's top folder)
  chmod 700 A && python3 -I -c 'import os; os.setxattr("A", "user.top", b"t")' && setfacl -m u:1234:rwx A && echo top > A/top && expect 0 $B push A && mkdir T && chmod 755 T && setfacl -m u:1235:r T || return 1
  local was=$(stat -c %a T; getfacl -c T 2> /dev/null)
  expect 0 $B --json pull --to T && [ "$(notset)" = "0 0 0" ] && [ "$(stat -c %a T; getfacl -c T 2> /dev/null)" = "$was" ] && [ "$(python3 -I -c 'import os; print(os.listxattr("T"))')" = "['system.posix_acl_access']" ] && [ -e T/top ] || { cat out.txt err.txt; getfacl T; fail "the top folder"; return 1; }
}
itemln3() { # an ordinary user pulls a volume with root's files, attributes that only root may set, and a device: it ends with 0, the numbers say how
            # many lack something, stderr names the device; with a local index and without one. The next push takes the device out of HEAD
  canmount && [ "$(id -u)" != 0 ] || return 77
  local h
  mkdir R && for f in 1 2 3; do echo $f > R/$f; done && mkfifo R/pipe && ln -s 1 R/link || return 1
  sudo -n chown -R 0:0 R && sudo -n python3 -I -c 'import os
os.setxattr("R/1", "trusted.mine", b"1"); os.setxattr("R/2", "security.capability", bytes.fromhex("0100000200200000000000000000000000000000"))' && sudo -n mknod R/null c 1 3 && sudo -n mknod R/loop b 7 200 || return 1
  sudo -n env "HOME=$PWD/rh" "SBCLOUD_NAME=$SBCLOUD_NAME" "SBCLOUD_CREDS=$SBCLOUD_CREDS" "SBCLOUD_BUCKET=$SBCLOUD_BUCKET" "SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-}" bash -c 'umask 077; mkdir -p "$HOME"; "$0" push R --force' $B > out.txt 2> err.txt || { cat out.txt err.txt; fail "root's push"; return 1; }
  sudo -n rm -rf rh
  for h in with without; do
    rm -rf T h2 && mkdir -m 700 h2 && if [ $h = without ]; then mkdir other && ln -s ../other h2/.sb-cloud; else true; fi || return 1
    HOME="$PWD/h2" expect 0 $B --json pull --to T && [ "$(notset)" = "0 0 2" ] && [ "$(jget out.txt devices_left_out)" = 2 ] && grep -q "2 without the extended attributes" err.txt && grep -q "device files, so 2 were left out: .*null" err.txt \
      && [ "$(ls T | xargs)" = "1 2 3 link pipe" ] || { cat out.txt err.txt; ls -la T; fail "an ordinary user's pull, $h an index"; return 1; }
    if [ $h = with ]; then HOME="$PWD/h2" expect 0 $B push T && [ "$($B ls | xargs)" = "1 2 3 link pipe" ] && expect 0 $B push R --force --plan || { cat out.txt err.txt; fail "the push after it"; return 1; }; fi
    [ $h = without ] || { sudo -n env "HOME=$PWD/rh" "SBCLOUD_NAME=$SBCLOUD_NAME" "SBCLOUD_CREDS=$SBCLOUD_CREDS" "SBCLOUD_BUCKET=$SBCLOUD_BUCKET" "SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-}" bash -c 'umask 077; mkdir -p "$HOME"; "$0" push R --force' $B > out.txt 2> err.txt && sudo -n rm -rf rh; } || { cat err.txt; fail "root's second push"; return 1; }
  done
  # (root that may not make one, as in a container)
  sudo -n setpriv --bounding-set=-mknod --inh-caps=-mknod env "HOME=$PWD/rh" "SBCLOUD_NAME=$SBCLOUD_NAME" "SBCLOUD_CREDS=$SBCLOUD_CREDS" "SBCLOUD_BUCKET=$SBCLOUD_BUCKET" "SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-}" bash -c 'umask 077; mkdir -p "$HOME"; "$0" --json pull --to RT' $B > out.txt 2> err.txt; h=$?
  [ $h = 0 ] && [ "$(jget out.txt devices_left_out)" = 2 ] && [ "$(notset)" = "0 0 0" ] && grep -q "2 were left out: .*null" err.txt && [ "$(sudo -n ls RT | xargs)" = "1 2 3 link pipe" ] || { cat out.txt err.txt; sudo -n ls -la RT; sudo -n rm -rf rh RT; fail "root that may not make devices: exit $h"; return 1; }
  sudo -n rm -rf rh RT
}
itemln4() { # links that are there already: the same one is left as it is, by a pull with --delete and without; another one there is replaced where
            # the pull may do that, else the pull ends with an error that names it
  ln -s one A/l && mkfifo A/p && expect 0 $B push A && expect 0 $B pull --to T || return 1
  # (the time it was made, too, where the filesystem has it: what is made anew can get the same number)
  local was=$(stat -c '%i %Y %w' T/l T/p) how rc
  for how in "" --delete; do expect 0 $B --json pull --to T $how && [ "$(notset)" = "0 0 0" ] && [ "$(stat -c '%i %Y %w' T/l T/p)" = "$was" ] || { cat out.txt err.txt; stat T/l T/p; echo "$was"; fail "the same links, pull $how"; return 1; }; done
  for how in "ln -sfn two T/l" "rm T/p; echo file > T/p" "rm T/l; mkfifo T/l"; do
    expect 0 $B pull --to T --delete; eval "$how"; $B --json pull --to T > out.txt 2> err.txt; rc=$?; echo "(ln4) $how: exit $rc, $(readlink T/l) $(stat -c %F T/l T/p | xargs)"
    case "$(readlink T/l) $(stat -c %F T/p)" in "one fifo") ;; *) grep -Eq '\b[lp]\b' err.txt && [ $rc != 0 ] || { cat out.txt err.txt; fail "$how: nothing is said"; return 1; } ;; esac
  done
  expect 0 $B pull --to T --delete && [ "$(readlink T/l)" = one ] && [ -p T/p ] || { ls -l T; fail "with --delete"; return 1; }
}
# looks DIR...: what each file there is: its content, mode, time, attributes and access control list, and the first of the names there that is the same file
looks() { python3 -I - "$@" <<'PYL'
import hashlib, os, sys
for top in sys.argv[1:]:
    first = {}
    for n in sorted(os.path.relpath(os.path.join(r, f), top) for r, _, fs in os.walk(top) for f in fs):
        p = os.path.join(top, n); st = os.lstat(p)
        with open(p, "rb") as f: h = hashlib.file_digest(f, "sha256").hexdigest()[:12] if hasattr(hashlib, "file_digest") else hashlib.sha256(f.read()).hexdigest()[:12]
        x = [(k, os.getxattr(p, k).hex()) for k in sorted(os.listxattr(p)) if k.startswith(("user.", "system.posix_acl"))] if hasattr(os, "listxattr") else []
        print(n, h, st.st_size, oct(st.st_mode & 0o7777), st.st_mtime_ns, x, first.setdefault((st.st_dev, st.st_ino), n))
PYL
}
# begun: files a and b of A as the arguments make them, pushed and pulled into T; O is a folder beside it
begun() { rm -rf T O H; rm -f A/a A/b A/c; mkdir O; echo "one text" > A/a; "$@" && expect 0 $B push A && expect 0 $B pull --to T; }
# asis HOW WHAT: after a pull (or sync) into T like HOW: T is like A, O as it was (O.was), nothing else lies there; and after a push of T, HEAD is like A too
asis() { local how=$1 what=$2
  expect 0 $B --json $how || return 1
  diff <(looks A) <(looks T) && [ -z "$(find T -name '.rustic*')" ] || { fail "$what, $how: the folder isn't like the version"; return 1; }
  diff O.was <(looks O) || { fail "$what, $how: another name got something of it"; return 1; }
  rm -rf H; expect 0 $B push T && expect 0 $B pull --to H && diff <(looks A) <(looks H) || { fail "$what, $how: a push afterwards stored something else"; return 1; }
  expect 0 $B push A --force
}
three() { ln A/a A/b && ln A/a A/c; }
twice() { cp -p A/a A/b; }
itemhl1() { # a file here with several names, and the version has them as different files: each gets its own content, mode and time, and a push afterwards
            # brings nothing wrong into the volume. For names that were linked in the volume before, and for ones that were linked only here
  local how
  for how in "pull --to T" "pull --to T --delete" "sync T"; do
    begun ln A/a A/b && looks O > O.was && echo "a NEW TX" > A/n && mv A/n A/a && expect 0 $B push A && asis "$how" "linked before, one saved anew" || return 1
    begun three && looks O > O.was && echo "a NEW TX" > A/n && mv A/n A/b && expect 0 $B push A && asis "$how" "one taken out of a group of three" || return 1
    begun three && looks O > O.was && rm A/c && echo "a NEW TX" > A/a && expect 0 $B push A && { [ "$how" != "pull --to T" ] || rm T/c; } && asis "$how" "one of three removed, the others changed" || return 1
    begun twice && looks O > O.was && ln -f T/a T/b && echo "a NEW TX" > A/a && expect 0 $B push A && asis "$how" "linked here, one changed" || return 1
    begun twice && looks O > O.was && ln -f T/a T/b && echo "a NEW TX" > A/a && echo "b NEW TX" > A/b && expect 0 $B push A && asis "$how" "linked here, both changed" || return 1
    begun twice && looks O > O.was && ln -f T/a T/b && : > A/a && expect 0 $B push A && asis "$how" "linked here, one emptied" || return 1
    begun twice && looks O > O.was && chmod 600 A/a && expect 0 $B push A && ln -f T/a T/b && asis "$how" "linked here, one is private" || return 1
  done
  # (changed on both sides, elsewhere and here)
  begun ln A/a A/b && looks O > O.was && echo "a NEW TX" > A/n && mv A/n A/a && expect 0 $B push A && echo here > T/other && expect 0 $B --json sync T && [ "$(cat T/a T/b)" = "$(cat A/a A/b)" ] && [ "$($B cat b)" = "one text" ] || { cat T/a T/b; fail "a sync of two changes"; return 1; }
  expect 0 $B push A --force || return 1
  # (a pull of one file alone, which the version links to another: that one isn't restored, so it keeps what it has)
  begun ln A/a A/b && echo "a NEW TX" > A/a && expect 0 $B push A && expect 0 $B --json pull a --to T && [ "$(cat T/a)" = "a NEW TX" ] && [ "$(cat T/b)" = "one text" ] || { tail -n 2 T/a T/b; fail "a pull of one name alone"; return 1; }
}
itemhl2() { outside "pull --to T"; }
itemhl10() { outside "pull --to T --delete"; }
itemhl11() { outside "sync T"; }
outside() { # a name outside of the folder keeps the old content, mode, time and attributes, whatever changes of the file: a backup made of links, say
  local how=$1 what
  for what in 'echo "a NEW TX" > A/a' 'echo "a longer text than before" > A/a' 'echo less > A/a' ': > A/a' 'chmod 600 A/a' 'chmod 755 A/a' 'touch -d "2020-01-02 03:04:05" A/a' \
    'python3 -I -c "import os; os.setxattr(\"A/a\", \"user.k\", b\"new\")"' 'python3 -I -c "import os; os.removexattr(\"A/a\", \"user.old\")"' 'chmod 600 A/a; echo private > A/a'; do
    begun python3 -I -c 'import os; os.setxattr("A/a", "user.old", b"old")' && ln T/a O/a && looks O > O.was && eval "$what" && expect 0 $B push A && asis "$how" "$what" || return 1
  done
  # (an empty one that gets content; a group of three with a fourth name outside: the three are one file again; and a whole copy made of links)
  begun touch A/b && ln T/b O/b && looks O > O.was && echo "not empty" > A/b && expect 0 $B push A && asis "$how" "an empty file" || return 1
  begun three && ln T/b O/a && looks O > O.was && echo "a NEW TX" > A/a && expect 0 $B push A && asis "$how" "a group of three" || return 1
  begun three && ln T/b O/a && looks O > O.was && chmod 600 A/a && expect 0 $B push A && asis "$how" "a group of three, its mode" || return 1
  begun three && cp -al T O/T && looks O > O.was && echo "a NEW TX" > A/a && echo new > A/d/k && expect 0 $B push A && asis "$how" "cp -al" || return 1
  # (of two that the version links, one is another file here, and the other has a name outside)
  begun ln A/a A/b && cp -p T/b T/n && mv T/n T/b && ln T/a O/a && looks O > O.was && echo "a NEW TX" > A/a && expect 0 $B push A && asis "$how" "one of the group is another file" || return 1
  # (two files here that are one, with a third name outside)
  begun twice && ln -f T/a T/b && ln T/a O/a && looks O > O.was && echo "a NEW TX" > A/a && chmod 600 A/b && expect 0 $B push A && asis "$how" "two, and one outside" || return 1
}
large() { python3 -I -c 'import random, sys; random.seed(int(sys.argv[1])); sys.stdout.buffer.write(random.randbytes(int(sys.argv[2])))' "$1" "$2"; }
part() { printf changed | dd "of=$1" bs=1 "seek=$2" conv=notrunc 2> /dev/null; }
itemhl3() { # large files: a part changes, one gets longer, shorter; many small ones at the same time; parts that two of them share; one with holes
  local how
  many() { rm -rf A/many; mkdir A/many; local k; for k in $(seq 60); do large $k 70000 > A/many/$k; done; large 7 9000000 > A/b; { large 8 3000000; head -c 5000000 /dev/zero; large 9 3000000; } > A/c; }
  for how in "pull --to T" "sync T"; do
    begun many && cp -al T O/T && looks O > O.was || return 1
    part A/b 5000000; part A/c 1000000; for k in $(seq 2 60); do part A/many/$k 60000; done; { cat A/b; cat A/many/1; } > A/a; cp A/b A/many/b; expect 0 $B push A && asis "$how" "parts of large files" || return 1
    rm -rf O/T; cp -al T O/T; looks O > O.was; truncate -s 100 A/a; truncate -s 4000000 A/b; large 10 2000000 >> A/c; expect 0 $B push A && asis "$how" "large files, longer and shorter" || return 1
    [ "$(stat -c %b T/c)" -lt "$((10000000 / 512 + 1500))" ] || { stat T/c; fail "$how: the holes took room"; return 1; }
    rm -rf O/T; cp -al T O/T; looks O > O.was; chmod 600 A/c; expect 0 $B push A && asis "$how" "the mode of a large file" && [ "$(stat -c %b T/c)" -lt "$((10000000 / 512 + 1500))" ] || { stat T/c; fail "$how: the holes took room, the mode alone"; return 1; }
  done
}
itemhl4() { # what has no other name than those that the version gives it is written where it is, and needs no more room: a file with one, and a group. On a
            # disk that just fits, too, when a pull was cut off in the middle of them. And a file that is the same in all isn't touched, whatever names it has
  local was how
  begun three && was=$(stat -c %i T/a) && echo "a NEW TX" > A/a && echo new > A/x && chmod 600 A/a && expect 0 $B push A && looks O > O.was && set -- "$(stat -c %i T/x)" && asis "pull --to T" "a group" && [ "$(stat -c '%i %h' T/a T/b T/c T/x | xargs)" = "$was 3 $was 3 $was 3 $1 1" ] || { stat -c '%i %h %n' T/*; fail "made anew without need"; return 1; }
  begun twice && ln -f T/a T/b && ln T/a O/a && was=$(stat -c '%i %z' T/a) && echo new > A/x && expect 0 $B push A && expect 0 $B --json pull --to T && [ "$(stat -c '%i %z' T/a)" = "$was" ] && [ "$(stat -c %h T/b)" = 3 ] || { stat T/a; fail "touched without need"; return 1; }
  # (a path of the volume too, and one file alone, which is asked for its content and gets what differs)
  rm -rf A/p; mkdir A/p; echo one > A/p/a; echo one > A/p/b; expect 0 $B push A && expect 0 $B pull p --to T3 && ln T3/a O/p && was=$(stat -c %i T3/a) && echo two > A/p/b && expect 0 $B push A && expect 0 $B --json pull p --to T3 && [ "$(stat -c '%i %h' T3/a) $(cat T3/b)" = "$was 2 two" ] && expect 0 $B --json pull p/a --to T3 && [ "$(stat -c '%i %h' T3/a)" = "$was 2" ] || { stat T3/a; fail "a path, or one file: made anew without need"; return 1; }
  rm -rf A/p
  # (an empty one, too)
  begun touch A/b && ln T/b O/b && was=$(stat -c '%i %z' T/b) && echo newer > A/x && expect 0 $B push A && expect 0 $B --json pull --to T && [ "$(stat -c '%i %z' T/b)" = "$was" ] || { stat T/b; fail "an empty file touched without need"; return 1; }
  canmount || return 78
  for how in "" "ln A/a A/b"; do
    rm -f A/b A/c; large 20 9000000 > A/a; eval "$how"; expect 0 $B push A && tmpdisk size=10m && expect 0 $B pull --to disk/T --no-space-check && python3 -I -c 'import sys
with open("disk/T/a", "r+b") as f: f.seek(4000000); f.write(b"\0" * 5000000)' && expect 0 $B --json pull --to disk/T --no-space-check && diff <(looks A) <(looks disk/T) || { cat out.txt err.txt; df disk; nomore; fail "a file that was half there, on a disk that just fits ($how)"; return 1; }
    fallocate -p -o 4000000 -l 5000000 disk/T/a && expect 0 $B --json pull --to disk/T --no-space-check && diff <(looks A) <(looks disk/T) || { cat out.txt err.txt; df disk; nomore; fail "a file that was half there with a hole, on a disk that just fits ($how)"; return 1; }
  done
  nomore
}
itemhl5() { # no room for a file that has to be made anew: the pull ends, the old file is whole with all its names, and nothing lies beside it
  canmount || return 77
  local bad; bad() { cat out.txt err.txt; df disk; ls -laR disk | tail -n 20; nomore; fail "$1"; return 1; }
  rm -f A/a; large 20 9000000 > A/a; expect 0 $B push A && tmpdisk size=20m && expect 0 $B pull --to disk/T && mkdir disk/O && ln disk/T/a disk/O/a && looks disk > was.txt || { nomore; return 1; }
  # (known before it begins, when content changes: what is reused of the old one takes room as well)
  part A/a 5000000; expect 0 $B push A && expect 1 $B --json pull --to disk/T && [ -n "$(jget out.txt too_big)" ] && diff was.txt <(looks disk) || { bad "a part of it changed"; return 1; }
  expect 0 $B --json pull --to disk/T --plan && [ -n "$(jget out.txt too_big)" ] || { bad "the plan says nothing"; return 1; }
  large 20 9000000 > A/a; chmod 600 A/a; touch -d "2021-01-02 03:04:05" A/a; expect 0 $B push A && head -c 5m /dev/zero > disk/fill && expect 1 $B --json pull --to disk/T && rm disk/fill && [ "$(jget out.txt error)" = disk-full ] && grep -q "\ba\b" err.txt && diff was.txt <(looks disk) || { bad "its mode"; return 1; }
  # (with room)
  sudo -n mount -o remount,size=40m disk && expect 0 $B --json pull --to disk/T && diff <(looks A) <(looks disk/T) && [ "$(looks disk/O)" = "$(grep '^O/' was.txt | sed 's,O/a,a,g')" ] || { bad "with room"; return 1; }
  nomore
}
# known FOLDER: a cache of its own that has the version's folders, so that what a pull into FOLDER still reads is content
known() { rm -rf cache; expect 0 env XDG_CACHE_HOME="$PWD/cache" $SBH pull --to "$1" --plan; }
# killwhile COMMAND...: it is killed as soon as it waits for the relay
killwhile() { local n p; n=$(cat denier.held 2> /dev/null | wc -l); SBCLOUD_CREDS=deny.creds "$@" > k.txt 2>&1 & p=$!
  for _ in $(seq 300); do [ "$(cat denier.held 2> /dev/null | wc -l)" -gt "$n" ] && break; sleep 0.1; done; sleep 1; kill -0 $p 2> /dev/null || { cat k.txt; fail "$*: it had ended"; return 1; }; kill -9 $p; wait $p 2> /dev/null; true; }
itemhl6() { # a pull that is killed in the middle of a large file leaves no name that the version doesn't have (Linux), the other name has the old content, and the next
            # pull goes through: for a file that is made anew, and for one that is written where it is. And killed while it links files
  needhooks || return 1
  [ "$(uname)" = Linux ] || { echo "(hl6) skipped: Linux"; return 77; }
  local k
  : > A/b; begun eval 'large 20 9000000 > A/a' && ln T/a O/a && looks O > O.was && { large 21 9000000 | cat - A/x > A/a; } && expect 0 $B push A || return 1
  WHERE='/repo/data/[0-9a-f]' HOLD=4 denier r 9999 || return 1
  known T && XDG_CACHE_HOME=$PWD/cache killwhile $SBH pull --to T && [ -z "$(find T -name '.rustic*')" ] && [ "$(looks O)" = "$(cat O.was)" ] && [ "$(looks T | grep '^a ')" = "$(grep '^a ' O.was)" ] || { kill $DENIER; ls -la T O; fail "killed while a file was made anew"; return 1; }
  asis "pull --to T" "after a killed one" || { kill $DENIER; return 1; }
  rm -rf T; known T && XDG_CACHE_HOME=$PWD/cache killwhile $SBH pull --to T; kill $DENIER
  [ -d T ] || { fail "killed before it began"; return 1; }
  asis "pull --to T" "after a killed first one" || return 1
  mkdir A/l; for k in $(seq 1500); do echo $k > A/l/$k.a; ln A/l/$k.a A/l/$k.b; done; expect 0 $B push A || return 1
  for k in 1 2 3 4 5 6; do
    rm -rf T; python3 -I - $B pull --to T <<'PYK'
import os, signal, subprocess, sys
p = subprocess.Popen(sys.argv[1:], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
while p.poll() is None:
    try:
        if os.stat("T/l/700.a").st_nlink > 1: p.send_signal(signal.SIGKILL); break
    except OSError: pass
p.wait()
PYK
    [ "$(find T/l -links 1 -name '*.a' | wc -l)" -gt 0 ] && [ "$(find T/l -links 2 -name '*.a' | wc -l)" -gt 0 ] && break
    [ $k != 6 ] || { fail "never killed while it linked"; return 1; }
  done
  echo "(hl6) killed while it linked: $(find T/l -links 2 -name '*.a' | wc -l) of 1500"
  asis "pull --to T" "after one that was killed while it linked"
}
itemhl7() { # a file that gets another name while a pull waits for its content: nothing is written into it, the pull ends and names it
  needhooks || return 1
  begun eval 'large 20 9000000 > A/a' && large 21 9000000 > A/a && expect 0 $B push A && WHERE='/repo/data/[0-9a-f]' HOLD=4 denier r 9999 || return 1
  local rc p; known T || return 1; XDG_CACHE_HOME=$PWD/cache SBCLOUD_CREDS=deny.creds $SBH --json pull --to T > out.txt 2> err.txt & p=$!
  for _ in $(seq 300); do [ -s denier.held ] && break; sleep 0.1; done; ln T/a O/a; looks O > O.was; wait $p; rc=$?; kill $DENIER
  [ $rc = 1 ] && grep -q "\ba\b.*another name\|another name.*\ba\b\|AnotherName" err.txt && diff O.was <(looks O) || { cat out.txt err.txt; fail "exit $rc: a name made meanwhile"; return 1; }
  asis "pull --to T" "the next one"
}
itemhl8() { # a folder that has an access control list for new files, one that may not be written, one that is mounted at two places of the folder
  local d d2
  if command -v setfacl > /dev/null; then
    begun touch A/b && ln T/a O/a && looks O > O.was && setfacl -d -m u:12345:rwx,g::rwx T && chmod 640 A/a && echo "a NEW TX" > A/a && touch -r T/b A/b && expect 0 $B push A && expect 0 $B --json pull --to T && [ "$(looks A)" = "$(looks T)" ] && diff O.was <(looks O) || { getfacl T T/a; diff <(looks A) <(looks T); fail "the folder's list for new files"; return 1; }
    begun touch A/b && ln T/a O/a && looks O > O.was && setfacl -d -m u:12345:rwx,g::rwx T && chmod 640 A/a && expect 0 $B push A && expect 0 $B --json pull --to T && [ "$(looks A)" = "$(looks T)" ] && diff O.was <(looks O) || { getfacl T T/a; fail "the folder's list for new files, the mode alone"; return 1; }
  else echo "(hl8) no setfacl here"; d=78; fi
  if [ "$(id -u)" != 0 ]; then
    begun true && ln T/d/k O/a && looks O > O.was && looks T > T.was && echo "a NEW TX" > A/d/k && expect 0 $B push A && chmod 555 T/d && expect 1 $B --json pull --to T && grep -q "d/k" err.txt && diff O.was <(looks O) && diff T.was <(looks T) || { chmod 755 T/d; cat out.txt err.txt; fail "a folder that may not be written"; return 1; }
    chmod 755 T/d; asis "pull --to T" "the folder may be written" || return 1
  fi
  canmount || return 78
  rm -rf T O; rm -f A/a A/b; mkdir O A/e A/m; echo "one text" > A/e/a; ln A/e/a A/m/a; expect 0 $B push A && expect 0 $B pull --to T || return 1
  rm T/m/a; sudo -n mount --bind T/e T/m && ln T/e/a O/a && looks O > O.was && echo "a NEW TX" > A/e/a && expect 0 $B push A; $B --json pull --to T > out.txt 2> err.txt; d2=$?; diff O.was <(looks O) && [ $d2 = 0 ] && [ "$(cat T/e/a)" = "a NEW TX" ] && [ "$(stat -c %h T/e/a)" = 1 ] || { cat out.txt err.txt; sudo -n umount T/m; fail "a folder that is mounted twice: exit $d2"; return 1; }
  sudo -n umount T/m
  # (a file that is mounted by itself isn't a name of the folder's: the pull may end there, but nothing outside changes)
  begun ln A/a A/b; rm T/a T/b; touch T/a; echo "one text" > O/a; ln O/a T/b; sudo -n mount --bind O/a T/a; looks O > O.was; echo "a NEW TX" > A/a; expect 0 $B push A; $B --json pull --to T > out.txt 2> err.txt; d2=$?; sudo -n umount T/a; echo "(hl8) a file mounted by itself: exit $d2"
  diff O.was <(looks O) || { cat out.txt err.txt; fail "a file that is mounted by itself"; return 1; }
  return ${d:-0}
}
itemhl9() { # a filesystem that has no files without a name (bindfs): the same, and a pull that ends early removes what it began
  canmount && command -v bindfs > /dev/null || { echo "(hl9) skipped: needs bindfs"; return 77; }
  needhooks || return 1
  local rc bad; bad() { cat out.txt err.txt; ls -la disk/T; fusermount -u disk; fail "$1"; return 1; }
  mkdir -p disk real; bindfs --no-allow-other real disk && mkdir disk/O || return 1
  python3 -I -c 'import os, sys
try: os.open("disk", os.O_TMPFILE | os.O_RDWR); sys.exit(1)
except OSError: pass' || { bad "it has files without a name"; return 1; }
  rm -f A/a; large 20 9000000 > A/a; echo "one text" > A/b; expect 0 $B push A && expect 0 $B pull --to disk/T && ln disk/T/a disk/O/a && ln disk/T/b disk/O/b && looks disk/O > O.was && part A/a 5000000 && chmod 600 A/b && expect 0 $B push A || { bad begun; return 1; }
  WHERE='/repo/data/[0-9a-f]' denier r 1 || { bad relay; return 1; }
  known disk/T && XDG_CACHE_HOME=$PWD/cache SBCLOUD_CREDS=deny.creds $SBH --json pull --to disk/T > out.txt 2> err.txt; rc=$?; kill $DENIER
  [ $rc != 0 ] && [ -z "$(find disk -name '.rustic*')" ] && diff O.was <(looks disk/O) && [ "$(looks disk/T | grep '^a ')" = "$(grep '^a ' O.was)" ] || { bad "a refused read: exit $rc"; return 1; }
  expect 0 $B --json pull --to disk/T && diff <(looks A) <(looks disk/T) && diff O.was <(looks disk/O) && [ -z "$(find disk -name '.rustic*')" ] || { bad "the pull"; return 1; }
  fusermount -u disk
}
itemhl12() { # a disk that fails while a file is made anew: the pull ends with `not-on-disk`, the old file is whole with both names, nothing lies beside it, and the next
             # pull there ends so as well. And one that turns out to be full only when the file is written out: `disk-full`. (Devices of their own)
  canmount && sudo -n dmsetup version > /dev/null 2>&1 && sudo -n losetup -f > /dev/null 2>&1 && { sudo -n modprobe dm-flakey 2> /dev/null; sudo -n dmsetup targets | grep -q flakey; } || { echo "(hl12) needs sudo, losetup, dmsetup and dm-flakey: skipped"; return 77; }
  local n=hl12-$$ l z what rc
  off() { mountpoint -q disk && sudo -n umount disk; sudo -n dmsetup remove --retry "$n" 2> /dev/null; sudo -n losetup -d "$l"; }
  bad() { cat out.txt err.txt; ls -la disk/T disk/O; fail "$1"; off; }
  for what in "large 31 3000000 > A/a" "chmod 600 A/a"; do
    rm -rf A/a; large 30 3000000 > A/a; expect 0 $B push A || return 1
    rm -f img; truncate -s 60M img; mkdir -p disk; l=$(sudo -n losetup -f --show img) && z=$(sudo -n blockdev --getsz "$l") && echo "0 $z flakey $l 0 1 0" | sudo -n dmsetup create "$n" && sudo -n mkfs.ext4 -q -O ^has_journal -E "root_owner=$(id -u):$(id -g)" "/dev/mapper/$n" && sudo -n mount "/dev/mapper/$n" disk || { off; fail "no disk"; return 1; }
    expect 0 $B pull --to disk/T && mkdir disk/O && ln disk/T/a disk/O/a && sync -f disk && looks disk > was.txt && eval "$what" && expect 0 $B push A || { bad "before it"; return 1; }
    echo "0 $z flakey $l 0 0 1 1 error_writes" | sudo -n dmsetup reload "$n" && sudo -n dmsetup suspend --nolockfs --noflush "$n" && sudo -n dmsetup resume "$n" || { bad "the disk goes on"; return 1; }
    $B --json pull --to disk/T > out.txt 2> err.txt; rc=$?
    [ $rc = 1 ] && [ "$(jget out.txt error)" = not-on-disk ] && diff was.txt <(looks disk) || { bad "$what, on a disk that fails: exit $rc"; return 1; }
    $B --json pull --to disk/T > out.txt 2> err.txt; rc=$?; [ $rc = 1 ] && [ "$(jget out.txt error)" = not-on-disk ] || { bad "$what, the next pull there: exit $rc"; return 1; }
    off
  done
  # (a disk that lies on one with less room than it has: it hears of that when it writes. Few inodes: the system fills their tables afterwards, and that would take the room)
  local under=$PWD/under; off() { mountpoint -q disk && sudo -n umount disk; sudo -n losetup -d "$l"; sudo -n umount "$under"; }
  rm -rf A/a; large 30 3000000 > A/a; expect 0 $B push A && mkdir -p "$under" && sudo -n mount -t tmpfs -o "size=8m,uid=$(id -u)" tmpfs "$under" && truncate -s 200M "$under/img" && l=$(sudo -n losetup -f --show "$under/img") && sudo -n mkfs.ext4 -q -O ^has_journal -N 128 -E "root_owner=$(id -u):$(id -g)" "$l" && sudo -n mount "$l" disk || { off; fail "no disk on a small one"; return 1; }
  expect 0 $B pull --to disk/T && mkdir disk/O && ln disk/T/a disk/O/a && sync -f disk && looks disk > was.txt && large 31 3000000 > A/a && large 32 3000000 >> A/a && expect 0 $B push A || { bad "before that"; return 1; }
  $B --json pull --to disk/T > out.txt 2> err.txt; rc=$?; [ $rc = 1 ] && [ "$(jget out.txt error)" = disk-full ] && diff was.txt <(looks disk) || { df "$under" disk; bad "a disk on a full one: exit $rc"; return 1; }
  off
}
itemhl13() { # a file that is saved while a pull makes it anew keeps what was saved: the pull ends and names it, and the next one goes on as with any change here
  needhooks || return 1
  local rc p
  begun eval 'large 20 9000000 > A/a' && ln T/a O/a && large 21 9000000 > A/a && expect 0 $B push A && WHERE='/repo/data/[0-9a-f]' HOLD=4 denier r 9999 && known T || return 1
  XDG_CACHE_HOME=$PWD/cache SBCLOUD_CREDS=deny.creds $SBH --json pull --to T > out.txt 2> err.txt & p=$!
  for _ in $(seq 300); do [ -s denier.held ] && break; sleep 0.1; done; sleep 1; echo saved > T/n; mv T/n T/a; looks O > O.was; wait $p; rc=$?; kill $DENIER
  [ $rc = 1 ] && [ "$(cat T/a)" = saved ] && grep -q "\ba\b" err.txt && diff O.was <(looks O) && [ -z "$(find T -name '.rustic*')" ] || { cat out.txt err.txt; ls -la T; fail "saved meanwhile: exit $rc"; return 1; }
  asis "pull --to T" "the next one"
}
# meanwhile COMMAND...: a pull into T with all of its content waiting at the relay, and COMMAND is run once it waits: after its plan has compared the files,
# before it writes any. $rc is the pull's
meanwhile() {
  needhooks && WHERE='/repo/data/[0-9a-f]' HOLD=4 denier r 9999 && known T || return 1
  local p
  XDG_CACHE_HOME=$PWD/cache SBCLOUD_CREDS=deny.creds $SBH --json pull --to T > out.txt 2> err.txt & p=$!
  for _ in $(seq 300); do [ -s denier.held ] && break; sleep 0.1; done
  sleep 0.5; "$@"; wait $p; rc=$?; kill $DENIER
  [ -s denier.held ] || { cat out.txt err.txt; fail "the pull didn't wait for any content"; return 1; }
}
# saved WHAT: that pull ended with 1 and names a, which has what was saved
saved() { [ $rc = 1 ] && cmp -s T/a saved && grep -q "\ba\b" err.txt && diff O.was <(looks O) && [ -z "$(find T -name '.rustic*')" ] || { cat out.txt err.txt; ls -la T; fail "$1: exit $rc"; return 1; }; }
save() { eval "$1"; looks O > O.was; }
itemhl14() { # a file with other names that is saved after the pull has compared it, and before it begins to make it anew: nothing of the pull is mixed with it
  local rc how; large 24 9000000 > saved; large 25 7000000 > other
  for how in "cat saved > T/a" "cp saved T/n; mv T/n T/a" "rm T/a; cp saved T/a"; do
    begun eval 'large 20 9000000 > A/a; large 22 3000000 > A/b' && ln T/a O/a && part A/a 4500000 && large 23 3000000 > A/b && expect 0 $B push A && meanwhile save "$how" && saved "$how" && asis "pull --to T" "the next one, $how" || return 1
  done
  # (one whose size and time stay as they were: that can't be seen, but the file is the version's then, and no mixture)
  begun eval 'large 20 9000000 > A/a; large 22 3000000 > A/b' && cp -p A/a was && ln T/a O/a && part A/a 4500000 && large 23 3000000 > A/b && expect 0 $B push A && meanwhile save "cp saved T/n; touch -r was T/n; mv T/n T/a" && [ $rc = 0 ] && cmp A/a T/a \
    || { cat out.txt err.txt; cmp T/a saved; fail "the same size and time: exit $rc"; return 1; }
  # (one that is shorter then, and one that is gone)
  for how in "cp other T/n; mv T/n T/a; cp other saved" "rm T/a"; do
    begun eval 'large 20 9000000 > A/a; large 22 3000000 > A/b' && ln T/a O/a && part A/a 4500000 && large 23 3000000 > A/b && expect 0 $B push A && meanwhile save "$how" || return 1
    if [ "$how" = "rm T/a" ]; then [ $rc = 1 ] && [ ! -e T/a ] && grep -q "\ba\b" err.txt || { cat out.txt err.txt; fail "$how: exit $rc"; return 1; }; else saved "$how" || return 1; fi
    asis "pull --to T" "the next one, $how" || return 1
  done
}
itemhl15() { # the same for a file without other names, which is written in place: it is looked at before the first write
  local rc how; large 24 9000000 > saved
  for how in "cat saved > T/a" "cp saved T/n; mv T/n T/a" "large 25 7000000 > saved; cat saved > T/a" "rm T/a"; do
    begun eval 'large 20 9000000 > A/a' && part A/a 4500000 && expect 0 $B push A && meanwhile save "$how" || return 1
    if [ "$how" = "rm T/a" ]; then [ $rc = 1 ] && [ ! -e T/a ] && grep -q "\ba\b" err.txt || { cat out.txt err.txt; ls -la T; fail "$how: exit $rc"; return 1; }; else saved "$how" || return 1; fi
    asis "pull --to T" "the next one, $how" || return 1
  done
}
itemhl16() { # a file that has what another one needs, and is saved after the pull has read it: nothing of what was saved gets into that other one, whose content
             # comes from the storage. The pull goes through, and the saved file is there with what was saved. Also when its size and time stay as they were
  local rc how; large 24 3000000 > saved
  for how in "cat saved > T/b" "cp saved T/n; mv T/n T/b" "cat saved > T/b; touch -r was T/b" "rm T/b"; do
    begun eval 'large 20 3000000 > A/a; large 21 3000000 > A/b; large 22 3000000 > A/c' && ln T/a O/a && cat A/b > A/a && large 23 3000000 > A/c && expect 0 $B push A && touch T/b && cp -p T/b was && meanwhile save "$how" || return 1
    [ $rc = 0 ] && cmp A/a T/a && cmp A/c T/c && { [ "$how" = "rm T/b" ] || cmp T/b saved; } || { cat out.txt err.txt; ls -la T; fail "$how: exit $rc"; return 1; }
    # (a push right after it stores what was saved: the pull doesn't take that for its own)
    rm -rf H; expect 0 $B push T && expect 0 $B pull --to H && { [ "$how" != "rm T/b" ] && cmp H/b saved || [ ! -e H/b ]; } || { ls -la T H; fail "$how: a push after it stored something else"; return 1; }
    expect 0 $B push A --force || return 1
    asis "pull --to T" "the next one, $how" || return 1
  done
}
itemhl17() { # one file here that is two of the version's, by a folder that is mounted at two places of the target: that the pull itself writes to it as the one
             # doesn't count as a change when it comes to the other. Without another name, and with one outside
  canmount || return 77
  local n how rc
  for how in "" yes; do
    # (many of them, small and large, since the order in which they are written isn't fixed)
    rm -rf A/a A/b A/e A/m T O; mkdir A/e A/m O; for n in 1 2 3 4 5 6; do large $n $((n * 300000)) > A/e/$n; cp A/e/$n A/m/$n; done; expect 0 $B push A && expect 0 $B pull --to T || return 1
    [ -z "$how" ] || ln T/e/* O; looks O > O.was
    for n in 1 2 3 4 5 6; do part A/e/$n $((n * 150000)); cp A/e/$n A/m/$n; done; rm -r T/m/*; sudo -n mount --bind T/e T/m && expect 0 $B push A; $B --json pull --to T > out.txt 2> err.txt; rc=$?
    # (with one outside, both are made anew at the same time, and the pull may end when one finds the other's: the next ones go on)
    for n in 1 2 3 4 5 6 7; do [ "$how $rc" = "yes 1" ] || break; $B --json pull --to T > out.txt 2> err.txt; rc=$?; done
    [ $rc = 0 ] && diff -r A/e T/e && diff O.was <(looks O) || { cat out.txt err.txt; sudo -n umount T/m; fail "a folder that is mounted twice, $how: exit $rc"; return 1; }
    sudo -n umount T/m
  done
}
itemln5() { # the three numbers, for files that aren't this user's: a mode for one among many; an entry that lacks all three; words for both
  canmount && [ "$(id -u)" != 0 ] || return 77
  local n
  for n in $(seq 30); do echo $n > A/f$n; done; python3 -I -c 'import os; os.setxattr("A/f8", "user.a", b"a")' && chmod 600 A/f7 && expect 0 $B push A && expect 0 $B --json pull --to T && [ "$(notset)" = "0 0 0" ] && ! grep -q "could be set" err.txt || { cat out.txt err.txt; fail "an ordinary pull"; return 1; }
  chmod 644 T/f7 && sudo -n chown 0:0 T/f7 && expect 0 $B --json pull --to T && [ "$(notset)" = "1 0 0" ] && [ "$(stat -c %a T/f7)" = 644 ] && grep -q "1 without the permissions that" err.txt || { cat out.txt err.txt; fail "one mode"; return 1; }
  chmod 600 T/f8 && touch T/f8 && python3 -I -c 'import os; os.removexattr("T/f8", "user.a")' && sudo -n chown 0:0 T/f8 && sudo -n chmod 604 T/f8 && expect 0 $B --json pull --to T && [ "$(notset)" = "2 1 1" ] && grep -q "2 without the permissions, 1 without the times, 1 without the extended attributes" err.txt || { cat out.txt err.txt; fail "all three"; return 1; }
  # (a path's own folder, which is another user's: neither its mode nor its time ends the pull)
  expect 0 $B pull d --to D && echo new > A/d/new && expect 0 $B push A && sudo -n chown 0:0 D && sudo -n chmod 777 D && expect 0 $B --json pull d --to D && [ "$(notset)" = "1 1 0" ] && [ "$(cat D/new)" = new ] || { cat out.txt err.txt; ls -la D; fail "another user's folder"; return 1; }
  # (another filesystem in the folder that this user can't open: it is waited for, and the answer says that its errors couldn't be seen)
  mkdir W && echo a > W/a && expect 0 $B push W --force && expect 0 $B --json pull --to W2 && [ "$(jget out.txt disk_errors_unseen)" = "" ] && mkdir W2/m && sudo -n mount -t tmpfs -o mode=700,uid=0 tmpfs W2/m && expect 0 $B --json pull --to W2; local rc=$?
  sudo -n umount W2/m; [ $rc = 0 ] && [ "$(jget out.txt disk_errors_unseen)" = 1 ] && grep -q "W2/m.*couldn't be seen" err.txt || { cat out.txt err.txt; fail "a filesystem that can't be opened"; return 1; }
}
itemln6() { # an access control list that can't be set counts as a mode that isn't, though the mode is set. A set-group-id bit that the system takes away
            # without a word, too. A sync and a merge say the numbers
  canmount && [ "$(id -u)" != 0 ] || return 77
  setfacl -m u:1234:r A/x 2> /dev/null && [ "$(python3 -I -c 'import os; print(len(os.listxattr("A/x")))')" = 1 ] || { echo "(ln6) skipped: no ACLs here"; return 77; }
  # (ramfs keeps modes, and no lists)
  expect 0 $B push A && mkdir -p disk && sudo -n mount -t ramfs ramfs disk && sudo -n chown "$(id -u):$(id -g)" disk && expect 0 $B --json pull --to disk/H --no-space-check && [ "$(notset)" = "1 0 0" ] && [ "$(stat -c %a disk/H/x)" = "$(stat -c %a A/x)" ] \
    || { cat out.txt err.txt; nomore; fail "an ACL on a disk without them"; return 1; }
  # (a single file; and a path's own folder, with an attribute that ramfs doesn't keep either)
  expect 0 $B --json pull x --to disk/one --no-space-check && [ "$(notset)" = "1 0 0" ] || { cat out.txt err.txt; nomore; fail "a single file"; return 1; }
  setfacl -m u:1234:r A/d && python3 -I -c 'import os; os.setxattr("A/d", "user.a", b"a")' && expect 0 $B push A && expect 0 $B --json pull d --to disk/D --no-space-check && [ "$(notset)" = "1 0 1" ] || { cat out.txt err.txt; nomore; fail "a path's own folder"; return 1; }
  # (what is made there belongs to a group that this user isn't in)
  setfacl -b A/d && chmod 2755 A/x && expect 0 $B push A && extdisk 50 defaults && sudo -n chgrp 4242 disk && sudo -n chmod 2755 disk && expect 0 $B pull --to disk/H && expect 0 $B --json pull d --to disk/D && [ "$(notset)" = "0 0 0" ] || { cat out.txt err.txt; nomore; return 1; }
  chmod 2755 A/d/k && expect 0 $B push A && expect 0 $B --json sync disk/D && [ "$(notset)" = "1 0 0" ] || { cat out.txt err.txt; nomore; fail "a sync"; return 1; }
  # (a merge)
  expect 0 $B pull --to disk/M && echo mine > disk/M/mine && chmod 2755 A/z && expect 0 $B push A && expect 0 $B --json sync disk/M && [ -f disk/M/mine ] && [ "$(notset)" != unknown ] && [ "$(jget out.txt not_set.modes)" -ge 1 ] || { cat out.txt err.txt; nomore; fail "a merge"; return 1; }
  nomore
}
itemln7() { # a filesystem that keeps no permissions (vfat): the pull ends with 0, the numbers say it, and stderr says that none could be changed
  canmount && command -v mkfs.vfat > /dev/null || { nomore; return 77; }
  mkdir -p disk && truncate -s 40M disk.img && mkfs.vfat disk.img > /dev/null && sudo -n mount -o "loop,uid=$(id -u),gid=$(id -g),fmask=0077,dmask=0077" disk.img disk || { nomore; fail "no disk"; return 1; }
  chmod 640 A/x && expect 0 $B push A && expect 0 $B --json pull --to disk/T && [ "$(jget out.txt not_set.modes)" -ge 1 ] && grep -q "No permissions could be changed at all" err.txt && [ "$(cat disk/T/x)" = AAAA ] || { cat out.txt err.txt; nomore; fail "vfat"; return 1; }
  # (a path's own folder counts too)
  chmod 711 A/d && chmod 700 A/d/k && expect 0 $B push A && expect 0 $B --json pull d --to disk/D && [ "$(notset)" = "1 0 0" ] && cmp -s A/d/k disk/D/k || { cat out.txt err.txt; nomore; fail "vfat: a path's own folder"; return 1; }
  # (and no links: that ends the pull, and it names the link)
  ln -s k A/d/link && expect 0 $B push A && expect 1 $B --json pull --to disk/L && grep -q "d/link" err.txt && [ -z "$(jget out.txt not_set)" ] || { cat out.txt err.txt; nomore; fail "vfat: a link"; return 1; }
  nomore
}
itemsx1() { # `stale_reason` with --json, on every way out of a refused publish: a command that waited 3 days on the storage
            # server's clock says `age` (push, push --keep-both that merges, rm, restore and the push of a sub-path exit 3; a
            # sync that pushes, a whole folder or a sub-path, exits 1, one that merges exits 4), with HEAD unmoved
            # each time; a folder that is behind says `moved`, whole or a sub-path, and so do an rm that loses HEAD to
            # a push, and one whose own pack is gone when HEAD has moved too; a merge
            # whose folder changed meanwhile says `other`; a sync that stops at a file changed on both sides says none
  needhooks || return 1
  local hook="$PWD/pause-ix" shift="$PWD/shift" hm="$PWD/other/home" g0 how want rc pid before cmd gone= pack
  mkdir -p A/d "$hm" && chmod 700 "$hm" && echo 1 > A/d/f && echo 1 > A/both && echo 1 > A/gone && expect 0 $B push A || return 1
  expect 0 $B pull d --to S && HOME="$hm" expect 0 $B pull --to Q || return 1
  for how in push sync rm restore sub subsync keep merge; do
    want=3
    case $how in
      push)  echo $how > A/$how; cmd="push A" ;;
      sync)  echo $how > A/$how; cmd="sync A"; want=1 ;;
      rm)    cmd="rm both" ;;
      restore) [ -n "$gone" ] || { expect 0 $B rm gone && expect 0 $B sync A && echo $how > A/$how && expect 0 $B push A || return 1; gone=1; }
             cmd="restore gone" ;; # (the file pushed after the rm: a tree that was stored before would need no pack, and so no pause)
      sub)   echo $how > S/$how; cmd="push S" ;;
      subsync) echo $how > S/$how; cmd="sync S"; want=1 ;;
      keep)  # (from here on both sides have changed: these two merge)
             HOME="$hm" expect 0 $B sync Q && echo theirs > Q/theirs && HOME="$hm" expect 0 $B push Q || return 1
             echo $how > A/$how; cmd="push A --keep-both" ;;
      merge) echo $how > A/$how; cmd="sync A"; want=4 ;;
    esac
    g0=$(gen_n) && before=$(packs) || return 1
    echo 0s > "$shift"; rm -f "$hook".*
    SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE="$shift" SBCLOUD_TEST_PAUSE_BEFORE_INDEX="$hook" $SBH --json $cmd > sx.json 2> sx.err & pid=$!
    pausedpack "$hook" $pid "$before" > /dev/null || { kill $pid 2>/dev/null; wait $pid; fail "($how) $(tail -n 2 sx.err)"; return 1; }
    echo 3d > "$shift"; touch "$hook.go"; wait $pid; rc=$?
    [ $rc = $want ] && [ "$(jget sx.json stale_reason)" = age ] \
      || { tail -n 3 sx.err; fail "($how) exited $rc with stale_reason '$(jget sx.json stale_reason)', wanted $want and age"; return 1; }
    [ $want != 3 ] || [ "$(jget sx.json error)" = stale ] || { fail "($how) error is $(jget sx.json error)"; return 1; }
    [ "$(gen_n)" = "$g0" ] || { fail "($how) HEAD moved"; return 1; }
  done
  # (A is behind Q's push)
  $B --json push A > sx.json 2> sx.err; rc=$?
  [ $rc = 3 ] && [ "$(jget sx.json stale_reason)" = moved ] || { fail "a push of a folder that is behind exited $rc with '$(jget sx.json stale_reason)'"; return 1; }
  # (rm while Q pushes: it loses the compare-and-swap; and with the pack it wrote deleted as well, it is refused before that,
  #  and HEAD at another version still says `moved`)
  # (`old`: too old as well, which stays `age`: the command run again says what else there is)
  for how in lost gone old; do
    before=$(packs) || return 1; rm -f "$hook".*; echo 0s > "$shift"; want=moved
    SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE="$shift" SBCLOUD_TEST_PAUSE_BEFORE_INDEX="$hook" $SBH --json rm both > sx.json 2> sx.err & pid=$!
    pack=$(pausedpack "$hook" $pid "$before") || { kill $pid 2>/dev/null; wait $pid; fail "(rm, $how) $(tail -n 2 sx.err)"; return 1; }
    echo $how > Q/$how; HOME="$hm" expect 0 $B push Q || { touch "$hook.go"; wait $pid; return 1; }
    [ $how != old ] || { want=age; echo 3d > "$shift"; }
    [ $how != gone ] || s3 delete "$pack" || { touch "$hook.go"; wait $pid; fail "the pack couldn't be removed"; return 1; }
    touch "$hook.go"; wait $pid; rc=$?
    [ $rc = 3 ] && [ "$(jget sx.json stale_reason)" = $want ] || { tail -n 3 sx.err; fail "(rm, $how) exited $rc with '$(jget sx.json stale_reason)', wanted 3 and $want"; return 1; }
    [ $how != gone ] || grep -q "aren't stored as written" sx.err || { tail -n 3 sx.err; fail "(rm, gone) wasn't refused for its pack"; return 1; }
  done
  # (and the sub-path: Q changes d)
  echo theirs > Q/d/f; HOME="$hm" expect 0 $B push Q || return 1
  $B --json push S > sx.json 2> sx.err; rc=$?
  [ $rc = 3 ] && [ "$(jget sx.json stale_reason)" = moved ] || { fail "a push of a sub-path that is behind exited $rc with '$(jget sx.json stale_reason)'"; return 1; }
  # (again without waiting: the same command goes through, which is what `age` promises)
  $B --json sync A > sx.json 2> sx.err; rc=$?
  [ $rc = 0 ] && noreason sx.json || { tail -n 3 sx.err; fail "the sync run again exited $rc with '$(jget sx.json stale_reason)'"; return 1; }
  # (A changes while its merge is made: HEAD has the merge, and the rest is for another sync)
  HOME="$hm" expect 0 $B sync Q && echo t > Q/t && HOME="$hm" expect 0 $B push Q && echo m > A/m && g0=$(gen_n) || return 1
  rm -f "$hook".*; SBCLOUD_TEST_PAUSE_BEFORE_RESTORE="$hook" $SBH --json sync A > sx.json 2> sx.err & pid=$!
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; wait $pid; fail "the sync never reached the pause before its restore"; return 1; }
  echo m2 > A/m2; touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 4 ] && [ "$(jget sx.json stale_reason)" = other ] && grep -q "changed while it was merged" sx.err && [ "$(gen_n)" = $((g0 + 1)) ] \
    || { tail -n 3 sx.err; fail "a sync whose folder changed meanwhile exited $rc with '$(jget sx.json stale_reason)', wanted 4 and other"; return 1; }
  # (a gone folder's deletion that is too old: not the advice for files changed on both sides, and no folder left)
  expect 0 $B sync A && HOME="$hm" expect 0 $B sync Q && rm -rf A && echo t2 > Q/t2 && HOME="$hm" expect 0 $B push Q && g0=$(gen_n) && before=$(packs) || return 1
  echo 0s > "$shift"; rm -f "$hook".*
  SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE="$shift" SBCLOUD_TEST_PAUSE_BEFORE_INDEX="$hook" $SBH --json sync A --delete-gone > sx.json 2> sx.err & pid=$!
  pausedpack "$hook" $pid "$before" > /dev/null || { kill $pid 2>/dev/null; wait $pid; fail "(--delete-gone) $(tail -n 2 sx.err)"; return 1; }
  echo 3d > "$shift"; touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 4 ] && [ "$(jget sx.json stale_reason)" = age ] && [ ! -e A ] && [ "$(gen_n)" = "$g0" ] && ! grep -q "have changed since" sx.err \
    || { tail -n 3 sx.err; fail "sync --delete-gone exited $rc with '$(jget sx.json stale_reason)', wanted 4 and age, HEAD unmoved and no folder"; return 1; }
  expect 0 $B pull --to A && HOME="$hm" expect 0 $B sync Q || return 1
  echo theirs > Q/both; HOME="$hm" expect 0 $B push Q || return 1
  echo mine > A/both; $B --json sync A > sx.json 2> sx.err; rc=$?
  [ $rc = 4 ] && [ "$(jget sx.json error)" = both-changed ] && noreason sx.json \
    || { fail "a sync with a real conflict exited $rc with '$(jget sx.json stale_reason)', wanted 4 and none"; return 1; }
}
sxreason() { # FILE WANT: the stop's code (in rc), class and reason
  [ $rc = 3 ] && [ "$(jget "$1" error)" = stale ] && [ "$(jget "$1" stale_reason)" = "$2" ] || { fail "($how) exited $rc with '$(jget "$1" stale_reason)', wanted 3 and $2: $(tail -n 3 sx.err)"; return 1; }
}
itemsx2() { # `stale_reason` says what the command has seen: a publish that may not be tried again says `other` while HEAD is at the same version
            # and `moved` once another is there, also one with an empty index list; and a HEAD problem found after a stop has none
  needhooks || return 1
  local hook="$PWD/pause-lh" hm="$PWD/other/home" how want says rc pid v h1 h2 p1 p2 id shift="$PWD/shift"
  mkdir -p "$hm" && chmod 700 "$hm" && pushes 3 && HOME="$hm" expect 0 $B pull --to Q || return 1
  # (HEAD's index list is written anew once, and before the push looks again something else happens. `last`: at every try, and somebody pushes
  #  right before the push gives up; `blind`: the same, and HEAD can't be read then)
  for how in own loaded snapshot unknown theirs nohead last blind; do
    echo "$how" > "A/$how"; rm -f "$hook".*; s3 list repo/index/ | sort > ix0; s3 list repo/snapshots/ | sort > sn0
    v="once SBCLOUD_TEST_PAUSE_LOST_HEAD"; [[ $how != last && $how != blind ]] || v="always SBCLOUD_TEST_PAUSE_LAST_LOST_HEAD"
    env SBCLOUD_TEST_HEAD_UNREADABLE="$PWD/unread" SBCLOUD_TEST_INDEX_ONLY_REWRITE=$v="$hook" $SBH --json push A > sx.json 2> sx.err & pid=$!
    waitpause "$hook" $pid || { kill $pid 2> /dev/null; wait $pid; fail "($how) the push didn't lose HEAD: $(tail -n 2 sx.err)"; return 1; }
    want=other; s3 get HEAD > head.was || return 1
    case $how in
      own) says="this push wrote"; id=$(comm -13 ix0 <(s3 list repo/index/ | sort) | head -1 | sed 's# .*##; s#.*/##'); [ -n "$id" ] && s3 delete "repo/index/$id" ;;
      loaded) says="no longer in HEAD's list"; sethead "$(python3 -I -c 'import json; h=json.load(open("head.was")); h["index"]=h["index"][1:]; print(json.dumps(h))')" ;;
      snapshot) says="is gone"; id=$(comm -13 sn0 <(s3 list repo/snapshots/ | sort) | head -1 | sed 's# .*##; s#.*/##'); [ -n "$id" ] && s3 delete "repo/snapshots/$id" ;;
      unknown) says="aren't known" ;; # (the push before this one stopped, so this one resumes it)
      theirs|last) says="someone pushed first" want=moved; [ $how = theirs ] || says="giving up"; HOME="$hm" expect 0 $B sync Q && echo t > Q/t && HOME="$hm" expect 0 $B push Q ;;
      blind) says="giving up"; touch unread ;;
      nohead) says="HEAD is missing" want=; s3 delete HEAD ;; # (a HEAD problem, exit 5, as for every command)
    esac || { touch "$hook.go"; wait $pid; fail "($how) couldn't be set up"; return 1; }
    touch "$hook.go"; wait $pid; rc=$?; rm -f unread
    case $how in loaded|nohead) s3 put HEAD head.was || return 1 ;; esac
    if [ -n "$want" ]; then sxreason sx.json $want; else [ $rc = 5 ] && [ "$(jget sx.json error)" = head ] && noreason sx.json; fi && grep -qF "$says" sx.err || { fail "($how) said: $(tail -n 3 sx.err)"; return 1; }
    [ "$want" = moved ] || ! grep -q "someone pushed first" sx.err || { fail "($how) says that someone pushed"; return 1; }
    case $how in last) grep -q "Run sync" sx.err ;; own|blind) grep -q "Push again" sx.err ;; esac || { fail "($how) gives the wrong advice: $(tail -n 3 sx.err)"; return 1; }
    case $how in snapshot) ! grep -q "is stored" sx.err ;; nohead) ;; *) grep -q "is stored but is not HEAD" sx.err ;; esac || { fail "($how) says the wrong thing of its snapshot: $(tail -n 3 sx.err)"; return 1; }
    [ $how = snapshot ] || expect 0 $B sync A || return 1
  done
  # (first pushes whose index files are gone by the time they would publish: another one is there, or none)
  # (`bare`: its own version is gone as well, and isn't said to be stored)
  for how in won alone bare; do
    v=$SBCLOUD_NAME-$how h1="$PWD/p1-$how" h2="$PWD/p2-$how"; mkdir -p F1 F2 && echo one > F1/one && echo two > F2/two
    SBCLOUD_NAME=$v expect 0 $B init || return 1
    HOME="$hm" SBCLOUD_NAME=$v SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$h1" $SBH push F1 > f1.out 2>&1 & p1=$!
    waitpause "$h1" $p1 || { kill $p1 2> /dev/null; wait $p1; fail "($how) the first push never paused"; return 1; }
    SBCLOUD_NAME=$v SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$h2" $SBH --json push F2 > sx.json 2> sx.err & p2=$!
    waitpause "$h2" $p2 || { kill $p1 $p2 2> /dev/null; wait $p1 $p2; fail "($how) the second push never paused"; return 1; }
    want=other; : > named
    if [ $how = won ]; then
      want=moved; touch "$h1.go"; wait $p1 || { kill $p2; fail "the push that should win: $(cat f1.out)"; return 1; }
      SBCLOUD_NAME=$v s3 get HEAD | python3 -I -c 'import json,sys; print("\n".join(json.load(sys.stdin)["index"]))' > named
    fi
    for id in $(SBCLOUD_NAME=$v s3 list repo/index/ | sed 's# .*##; s#.*/##' | grep -vxFf named); do SBCLOUD_NAME=$v s3 delete "repo/index/$id" || { kill $p1 $p2 2> /dev/null; return 1; }; done
    [ $how != bare ] || for id in $(SBCLOUD_NAME=$v s3 list repo/snapshots/ | sed 's# .*##; s#.*/##'); do SBCLOUD_NAME=$v s3 delete "repo/snapshots/$id" || { kill $p1 $p2 2> /dev/null; return 1; }; done
    touch "$h2.go"; wait $p2; rc=$?
    [ $how = won ] || { kill $p1; wait $p1 2> /dev/null; }
    sxreason sx.json $want && grep -q "empty index list" sx.err || { fail "($how) said: $(tail -n 3 sx.err)"; return 1; }
    if [ $how = bare ]; then ! grep -q "is stored" sx.err; else grep -q "is stored but is not HEAD" sx.err; fi || { fail "($how) says the wrong thing of its snapshot: $(tail -n 3 sx.err)"; return 1; }
  done
  # (a first push that is too old: its version is there, and no HEAD, as the README says)
  v=$SBCLOUD_NAME-old how=old; SBCLOUD_NAME=$v expect 0 $B init || return 1
  echo 0s > "$shift"; rm -f "$hook".*
  SBCLOUD_NAME=$v SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE="$shift" SBCLOUD_TEST_PAUSE_BEFORE_INDEX="$hook" $SBH --json --progress push F1 > sx.json 2> sx.err & pid=$!
  waitpause "$hook" $pid || { kill $pid 2> /dev/null; wait $pid; fail "the first push never paused"; return 1; }
  echo 3d > "$shift"; touch "$hook.go"; wait $pid; rc=$?; sxreason sx.json age || return 1
  grep '"phase":"done"' sx.err > done.json && ! grep -q '"head"' done.json || { fail "the last line of a first push that stopped: $(tail -n 2 sx.err)"; return 1; }
  SBCLOUD_NAME=$v $B --json push F1 > sx.json 2> sx.err; rc=$?
  [ $rc = 5 ] && [ "$(jget sx.json error)" = head ] && noreason sx.json || { fail "the push after it exited $rc: $(cat sx.json)"; return 1; }
  SBCLOUD_NAME=$v expect 1 $B repair-head --apply && id=$(SBCLOUD_NAME=$v s3 list repo/snapshots/ | sed 's# .*##; s#.*/##') && grep -q "choose one of $id" err.txt || { fail "repair-head doesn't name the version to choose: $(cat err.txt)"; return 1; }
  SBCLOUD_NAME=$v expect 0 $B repair-head --apply --snapshot "$id" && SBCLOUD_NAME=$v expect 0 $B sync F1 && SBCLOUD_NAME=$v expect 0 $B push F1 || return 1
  # (the last progress line names the HEAD a refused push began from, and none for a refused repair-head, as the README says)
  echo Q > Q/pl && HOME="$hm" expect 0 $B sync Q && $B --json --progress push A > sx.json 2> sx.err; rc=$?; how="behind"; id=$(gen_n)
  sxreason sx.json moved && [ "$(grep '"phase":"done"' sx.err | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["head"]["generation"])')" = "$id" ] || { fail "the last line of a push that is behind: $(tail -n 2 sx.err)"; return 1; }
  $B --json --progress repair-head --apply --expect-head nope > sx.json 2> sx.err; rc=$?
  [ $rc = 3 ] && [ "$(jget sx.json error)" = head_changed ] && grep '"phase":"done"' sx.err > done.json && ! grep -q '"head"' done.json || { fail "the last line of a refused repair-head (exit $rc): $(tail -n 2 sx.err)"; return 1; }
  # (a push that loses HEAD, when the snapshot of the version it began from is gone by then: HEAD names another one, which is there. When
  #  that one is gone too, it is a HEAD problem, and it names the new one)
  for how in "its old version gone" "both versions gone"; do
    expect 0 $B sync A && HOME="$hm" expect 0 $B sync Q && echo "$how" > A/lost && id=$(headsnap) && rm -f "$hook".* || return 1
    SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hook" $SBH --json push A > sx.json 2> sx.err & pid=$!
    waitpause "$hook" $pid && echo "$how" > Q/t3 && HOME="$hm" expect 0 $B push Q && v=$(headsnap) && s3 get "repo/snapshots/$id" > snap.was && s3 get "repo/snapshots/$v" > snap.new && s3 delete "repo/snapshots/$id" || { touch "$hook.go"; wait $pid; fail "($how) couldn't be set up"; return 1; }
    [ "$how" != "both versions gone" ] || s3 delete "repo/snapshots/$v" || { touch "$hook.go"; wait $pid; return 1; }
    touch "$hook.go"; wait $pid; rc=$?; s3 put "repo/snapshots/$id" snap.was && s3 put "repo/snapshots/$v" snap.new || return 1
    if [ "$how" = "both versions gone" ]; then [ $rc = 5 ] && [ "$(jget sx.json error)" = head ] && noreason sx.json && grep -q "names snapshot ${v:0:8}" sx.err || { fail "($how) exited $rc: $(tail -n 2 sx.err)"; return 1; }
    else sxreason sx.json moved || return 1; fi
    expect 0 $B sync A || return 1
  done
  # (`status` alone, when another version became HEAD just after it had read it, and the old one's snapshot is gone: it says the new one)
  HOME="$hm" expect 0 $B sync Q && echo st > Q/st && id=$(headsnap) && rm -f "$hook".* || return 1
  SBCLOUD_TEST_PAUSE_STATUS="$hook" $SBH --json --progress status > sx.json 2> sx.err & pid=$!
  waitpause "$hook" $pid && HOME="$hm" expect 0 $B push Q && v=$(headsnap) && s3 get "repo/snapshots/$id" > snap.was && s3 delete "repo/snapshots/$id" || { touch "$hook.go"; wait $pid; fail "(status) couldn't be set up"; return 1; }
  touch "$hook.go"; wait $pid; rc=$?; s3 put "repo/snapshots/$id" snap.was || return 1
  [ $rc = 0 ] && [ "$(jget sx.json head.snapshot)" = "$v" ] && grep '"phase":"done"' sx.err | grep -q "$v" || { fail "status, when HEAD was replaced, exited $rc: $(cat sx.json; tail -n 2 sx.err)"; return 1; }
  # (and when the snapshot of the HEAD that is there is gone, a HEAD problem, with that HEAD in the answer)
  s3 get "repo/snapshots/$v" > snap.new && s3 delete "repo/snapshots/$v" || return 1
  $B --json status > sx.json 2> sx.err; rc=$?; s3 put "repo/snapshots/$v" snap.new || return 1
  [ $rc = 5 ] && [ "$(jget sx.json error)" = head ] && [ "$(jget sx.json head.snapshot)" = "$v" ] || { fail "status of a HEAD whose snapshot is gone exited $rc: $(cat sx.json)"; return 1; }
  expect 0 $B sync A || return 1
  # (a push from an older version, when the newer one's snapshot is gone: that is a HEAD problem, and the stop's reason goes)
  HOME="$hm" expect 0 $B sync Q && echo t2 > Q/t2 && HOME="$hm" expect 0 $B push Q && echo mine > A/mine && id=$(headsnap) && s3 get "repo/snapshots/$id" > snap.was && s3 delete "repo/snapshots/$id" || return 1
  $B --json push A > sx.json 2> sx.err; rc=$?; s3 put "repo/snapshots/$id" snap.was || return 1
  [ $rc = 5 ] && [ "$(jget sx.json error)" = head ] && noreason sx.json || { fail "a HEAD problem after a stop exited $rc: $(cat sx.json sx.err)"; return 1; }
  expect 0 $B sync A || return 1
}
itemsx3() { # a prune that can't read HEAD again at some point stops there, with nothing more deleted: `stale_reason` is `other`, and no line says that
            # HEAD moved. (AFTER_HEAD_REWRITE comes after the prune's own write of HEAD; a push at that point is seen, and says `moved`, and so
            # is a HEAD that is gone). What it kept for that is counted as `head-unread` or `head-moved`
  needhooks || return 1
  local hook="$PWD/pause-lh" how want rc pid v point before id
  pushes 3 || return 1
  for point in idle AFTER_PLAN AFTER_TOMBSTONES AFTER_BASES_REREAD BEFORE_INDEX_DELETES BEFORE_PACK_DELETES AFTER_HEAD_REWRITE AFTER_RELIST push gone; do
    how="prune, $point"; v=$point; [[ $point != push && $point != gone ]] || v=AFTER_HEAD_REWRITE
    if [ $point = idle ]; then # (one with nothing left to do, so HEAD's list stays as it is)
      v=BEFORE_PACK_DELETES; expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
      for id in 1 2 3; do expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --immediate --no-push-in-flight --apply || return 1; [ "$(jget out.txt prune_result.head_index_updated)" = True ] || break; done
      [ "$(jget out.txt prune_result.head_index_updated)" != True ] || { fail "three prunes, and HEAD's list is still written anew: $(cat out.txt)"; return 1; }
    else
      head -c 200000 /dev/urandom > A/big && expect 0 $B push A && rm A/big && expect 0 $B push A && expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
    fi
    before=$(packs); rm -f "$hook".* unread
    env "SBCLOUD_TEST_PAUSE_$v=$hook" SBCLOUD_TEST_HEAD_UNREADABLE="$PWD/unread" SBCLOUD_TEST_SERVER_CLOCK_SHIFT=3d $SBH --json prune "$SBCLOUD_NAME" --immediate --no-push-in-flight --apply > sx.json 2> sx.err & pid=$!
    waitpause "$hook" $pid || { kill $pid 2> /dev/null; wait $pid; fail "($how) never got there: $(tail -n 2 sx.err)"; return 1; }
    case $point in
      push) want=moved; echo p > A/p; expect 0 $B push A || { touch "$hook.go"; wait $pid; return 1; } ;;
      gone) want=moved; s3 get HEAD > head.was && s3 delete HEAD || { touch "$hook.go"; wait $pid; return 1; } ;;
      *) want=other; touch unread ;;
    esac
    touch "$hook.go"; wait $pid; rc=$?; rm -f unread; [ $point != gone ] || s3 put HEAD head.was || return 1
    sxreason sx.json $want || return 1
    case $point in
      BEFORE_INDEX_DELETES|BEFORE_PACK_DELETES|AFTER_RELIST) grep -q '"head-unread"' sx.json && ! grep -q '"head-moved"' sx.json ;;
      push|gone) grep -q '"head-moved"' sx.json && ! grep -q '"head-unread"' sx.json ;;
    esac || { fail "($how) counts what it kept under another reason: $(cat sx.json)"; return 1; }
    [ $point != idle ] || [ "$(jget sx.json prune_result.head_index_updated)" != True ] || { fail "($how) wrote HEAD's list anew"; return 1; }
    if [ $want = other ]; then grep -q "HEAD couldn't be read again" sx.err && ! grep -q "HEAD moved" sx.err; else grep -q "HEAD moved while" sx.err; fi || { fail "($how) said: $(tail -n 3 sx.err)"; return 1; }
    [ -z "$(comm -13 <(packs) <(echo "$before"))" ] || { fail "($how) a pack is gone"; return 1; }
    expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "($how) HEAD doesn't verify"; return 1; }
  done
  expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --immediate --no-push-in-flight --apply && noreason out.txt && rm -rf P && expect 0 $B pull --to P && diff -r A P > /dev/null || { fail "the prune run again: $(cat out.txt err.txt)"; return 1; }
  # (and right before an interrupted forget's snapshot comes back)
  local reg; pushes 3 && interrupted_forget 1 && rm -f "$hook".* || return 1; how="forget, before the rescue"
  SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT_DELETES="$hook" SBCLOUD_TEST_HEAD_UNREADABLE="$PWD/unread" hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > sx.json 2> sx.err & pid=$!
  waitpause "$hook" $pid || { kill $pid 2> /dev/null; wait $pid; fail "($how) never got there: $(tail -n 2 sx.err)"; return 1; }
  touch unread "$hook.go"; wait $pid; rc=$?; rm -f unread
  sxreason sx.json other && grep -q "HEAD couldn't be read again" sx.err && ! grep -q "HEAD moved" sx.err && tombstoned "$reg" || { fail "($how) said: $(tail -n 3 sx.err)"; return 1; }
}

itemod1() { # a single file into a folder with --delete, which has nothing else to compare the folder with: refused before anything is
            # changed, with --plan too. Without it the other files stay, one that was never pushed too, and the next sync removes nothing
  local how; echo x > A/f && expect 0 $B push A && expect 0 $B pull --to E && expect 0 $B pull d --to S && echo y > A/f && expect 0 $B push A || return 1
  echo own > E/own && echo own > S/own || return 1
  for how in "f --to E" "f --to E --plan" "d/k --to S" "f --to E --rev HEAD~1"; do
    expect 1 $B $FAST pull $how --delete && grep -q "would remove everything else in it; nothing was changed" err.txt out.txt || { fail "pull $how --delete: $(cat out.txt err.txt)"; return 1; }
  done
  [ "$(ls -A E | xargs)" = "d f own x z" ] && [ "$(cat E/f E/d/k E/own | xargs)" = "x keep own" ] && [ "$(ls -A S | xargs)" = "k own" ] || { fail "a refused pull changed $(ls -A E S | xargs)"; return 1; }
  # (to the file's own path, and into the folder without it)
  expect 0 $B pull f --to E/f --delete && expect 0 $B pull d/k --to S || return 1
  [ "$(ls -A E | xargs)" = "d f own x z" ] && [ "$(cat E/f E/d/k E/own | xargs)" = "y keep own" ] && [ "$(ls -A S | xargs)" = "k own" ] || { fail "after one file was pulled: $(ls -A E S | xargs)"; return 1; }
  expect 0 $B sync E && expect 0 $B pull --to N && [ "$(ls -A N | xargs)" = "d f own x z" ] && [ "$(cat N/f N/d/k N/own | xargs)" = "y keep own" ] || { fail "the volume after a sync: $(ls -A N | xargs)"; return 1; }
}

itemod2() { # a path pulled with --delete into a folder that is synced with the whole volume or with another path, or into another one's place
            # in such a folder: refused before anything is changed, with --plan and by a link too, and when the folder's base
            # isn't known. Its own path, its own place, a folder never synced or emptied, and the whole volume into a path's
            # folder go as before; and one file with --delete is restored where it is missing
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local how pid rc here part="" st=$HOME/.sb-cloud/$SBCLOUD_NAME.json; here=$(pwd -P)
  needhooks || return 1
  mkdir -p A/e A/d/s && echo e > A/e/k && echo s > A/d/s/k && echo x > A/f && expect 0 $B push A && expect 0 $B pull --to E && expect 0 $B pull d --to S || return 1
  echo own > E/own && echo own > S/own && echo own > E/e/own && mkdir S/s2 E/loose && echo own > S/s2/own && echo own > E/loose/own && ln -s E L && ln -s E/gone/.. LG || return 1
  refuses() { # PULL-ARGS|WHAT THE FOLDER HAS|OWN PLACE
    local a=${1%%|*} r=${1#*|}; cp "$st" st0.json; ls -RA E S > ls0.txt
    expect 1 $B $FAST pull $a --delete && grep -qF "is synced with ${r%%|*}: with --delete" err.txt && grep -q "never pushed too; nothing was changed" err.txt || { fail "pull $a --delete: $(cat out.txt err.txt)"; return 1; }
    [ -z "${r#*|}" ] || grep -qF "its own place ($here/${r#*|})" err.txt || { fail "pull $a --delete gives another place: $(cat err.txt)"; return 1; }
    cmp -s "$st" st0.json && [ "$(ls -RA E S)" = "$(cat ls0.txt)" ] || { fail "the refused pull $a --delete changed something"; return 1; }
  }
  for how in "d --to E|the whole volume|E/d" "d --to E --plan|the whole volume|E/d" "d --to L|the whole volume|E/d" "d --to E --rev HEAD~1|the whole volume|E/d" "d --to E/gone/..|the whole volume|E/d" "d --to E/gone/.. --plan|the whole volume|E/d" "d --to LG --plan|the whole volume|E/d" \
             "e --to S|/d|" "e --to S --plan|/d|" "d/s --to S|/d|S/s" "d --to E/e|/e|E/d" "e --to E/loose|/loose|E/e" "d/s --to S/s2|/d/s2|S/s" "--to E/e|/e|"; do
    refuses "$how" || return 1
  done
  # (the base isn't known, when recording it failed: the folder is synced all the same)
  cp "$st" st1.json; python3 -I -c 'import json,sys
p,e,f=sys.argv[1:]; s=json.load(open(p)); s[e]["base"]=""; s[f].pop("prefix_base"); json.dump(s,open(p,"w"))' "$st" "$here/E" "$here/S" && refuses "d --to E|the whole volume|E/d" && refuses "e --to S|/d|" && cp st1.json "$st" || return 1
  # (nor which path it has, when an older version wrote its entry: no path is its own then)
  python3 -I -c 'import json,sys
p,f=sys.argv[1:]; s=json.load(open(p)); s[f].pop("prefix"); s[f].pop("prefix_base"); json.dump(s,open(p,"w"))' "$st" "$here/S" || return 1
  cp "$st" st0.json; ls -RA S > ls0.txt
  for how in "d --to S" "e --to S" "e --to S --plan" "d/s --to S/s"; do
    expect 1 $B $FAST pull $how --delete && grep -qF "$here/S is synced with a path of the volume, and its entry doesn't say which" err.txt && cmp -s "$st" st0.json && [ "$(ls -RA S)" = "$(cat ls0.txt)" ] || { fail "pull $how --delete, its path not known: $(cat out.txt err.txt)"; return 1; }
  done
  cp st1.json "$st" && expect 0 $B status E && expect 0 $B status S || return 1
  # (a folder that can't be listed may have files; and one that another command pulls into just before this one has it)
  if [ "$(id -u)" != 0 ]; then
    chmod 300 S; $B $FAST pull e --to S --delete > out.txt 2> err.txt; rc=$?; chmod 700 S
    [ $rc = 1 ] && grep -qF "is synced with /d: with --delete" err.txt || { fail "a folder that can't be listed: exit $rc, $(cat err.txt)"; return 1; }
  else
    echo "(od2) as root every folder can be listed: that part is skipped"; part=1
  fi
  mkdir R1 && echo own > R1/own || return 1
  SBCLOUD_TEST_PAUSE_BEFORE_LOCK="$PWD/lk" $SBH $FAST pull e --to R1 --delete > r1.out 2> r1.err & pid=$!
  waitpause lk $pid && expect 0 $B pull d --to R1 || { kill $pid 2> /dev/null; fail "the pull didn't wait before its lock"; return 1; }
  touch lk.go; wait $pid; rc=$?
  [ $rc = 1 ] && grep -qF "is synced with /d: with --delete" r1.err && [ "$(ls -A R1 | xargs)" = "k own s" ] || { fail "a folder another command had pulled into: exit $rc, $(ls -A R1 | xargs), $(cat r1.err)"; return 1; }
  # (what stays allowed)
  expect 0 $B pull d --to E/new --delete --plan && [ ! -e E/new ] && expect 0 $B pull d --to E/new --delete && [ "$(ls -A E/new | xargs)" = "k s" ] || { fail "a folder that isn't there yet: $(cat out.txt err.txt)"; return 1; }
  expect 0 $B pull d --to G && rm -r G E/new && expect 0 $B pull e --to G --delete && [ "$(ls -A G)" = k ] && [ "$(cat G/k)" = e ] || { fail "a folder that is gone: $(cat out.txt err.txt)"; return 1; }
  expect 0 $B pull d --to E/d --rev HEAD~1 --delete && [ "$(ls -A E/d)" = k ] && [ -e E/own ] || { fail "an older version of d to its own place in E: $(ls -A E E/d | xargs)"; return 1; }
  echo more > E/d/more && expect 0 $B pull d --to E/d --delete && [ "$(ls -A E/d | xargs)" = "k s" ] && [ -e E/own ] || { fail "d to its own place in E: $(ls -A E E/d | xargs)"; return 1; }
  expect 0 $B pull d --to S --delete && expect 0 $B pull d --to S --delete && [ "$(ls -A S | xargs)" = "k s" ] || { fail "the path S is synced with: $(ls -A S | xargs)"; return 1; }
  mkdir U && echo u > U/u && expect 0 $B pull e --to U --delete && [ "$(ls -A U)" = k ] && rm U/k && expect 0 $B pull d --to U --delete && [ "$(ls -A U | xargs)" = "k s" ] || { fail "a folder never synced, then emptied: $(ls -A U | xargs)"; return 1; }
  expect 0 $B pull --to S --delete && [ "$(ls -A S | xargs)" = "d e f x z" ] || { fail "the whole volume into S: $(ls -A S | xargs)"; return 1; }
  rm E/f && expect 0 $B pull f --to E/f --delete --plan && [ ! -e E/f ] && expect 0 $B pull f --to E/f --delete && [ "$(cat E/f)" = x ] && [ -e E/own ] || { fail "one file that was missing: $(cat out.txt err.txt)"; return 1; }
  expect 0 $B sync E && expect 0 $B pull --to N && [ "$(ls -A N | xargs)" = "d e f loose own x z" ] || { fail "the volume after a sync: $(ls -A N | xargs)"; return 1; }
  [ -z "$part" ] || return 78
}
itemod3() { # a path, or the whole volume, pulled with --delete into a folder that was never synced and has a synced one in it, or into one
            # that is synced with another volume: refused before anything is changed, with --plan and when that one's base isn't known. Without --delete, with the inner folder
            # empty or gone, and into a folder beside it, the pull goes
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local how pid rc part="" st=$HOME/.sb-cloud/$SBCLOUD_NAME.json here; here=$(pwd -P)
  needhooks || return 1
  mkdir -p A/e A/g/s P/in Pd && echo e > A/e/k && echo g > A/g/s/k && expect 0 $B push A && expect 0 $B pull --to P/in/E && expect 0 $B pull e --to Pd/S || return 1
  echo own > P/in/E/own && echo own > P/own && echo own > Pd/S/own || return 1
  refused() { # PULL-ARGS|THE FOLDER IN IT
    cp "$st" st0.json; ls -RA P Pd > ls0.txt
    expect 1 $B $FAST pull ${1%|*} --delete && grep -qF "$here/${1#*|} is a synced folder and lies in $here/" err.txt && grep -q "never pushed too; nothing was changed" err.txt || { fail "pull ${1%|*} --delete: $(cat out.txt err.txt)"; return 1; }
    cmp -s "$st" st0.json && [ "$(ls -RA P Pd)" = "$(cat ls0.txt)" ] || { fail "the refused pull ${1%|*} --delete changed something"; return 1; }
  }
  refusedby() { # WHAT IT SAYS|PULL-ARGS
    local w=$1; shift
    expect 1 $B $FAST pull "$@" --delete && grep -qF "$here/$w" err.txt || { fail "pull $* --delete: $(cat out.txt err.txt)"; return 1; }
  }
  for how in "d --to P|P/in/E" "d --to P --plan|P/in/E" "--to P|P/in/E" "d --to P/in|P/in/E" "d --to Pd|Pd/S" "e --to Pd|Pd/S"; do refused "$how" || return 1; done
  # (synced with a path whose base isn't known, and as an older version leaves it, which doesn't say the path)
  cp "$st" st1.json
  for how in 'e.pop("prefix_base")' 'e.pop("prefix"); e.pop("prefix_base")'; do
    python3 -I -c 'import json,sys
p,f,how=sys.argv[1:]; s=json.load(open(p)); e=s[f]; exec(how); json.dump(s,open(p,"w"))' "$st" "$here/Pd/S" "$how" && refused "d --to Pd|Pd/S" && cp st1.json "$st" || return 1
  done
  # (what goes: into a folder beside it, one whose name begins the same, without --delete, and once the inner one is empty or gone)
  mkdir P/in/E2 P/i && echo u > P/in/E2/u && echo u > P/i/u && expect 0 $B pull d --to P/in/E2 --delete && expect 0 $B pull d --to P/i --delete && [ "$(ls -A P/in/E2)" = k ] && [ "$(ls -A P/i)" = k ] || { fail "a folder beside it: $(cat out.txt err.txt)"; return 1; }
  expect 0 $B pull d --to Pd && [ -e Pd/k ] && [ -e Pd/S/own ] || { fail "without --delete: $(ls -A Pd | xargs)"; return 1; }
  # (Pd is synced with /d now, and still has the folder of /e in it; one that has its own place in the target goes with it; and
  #  what a link leads to stays, so it refuses nothing)
  refused "d --to Pd|Pd/S" || return 1
  expect 0 $B pull --to H && expect 0 $B pull d --to H/d && echo own > H/d/own && expect 0 $B pull --to H --delete && [ "$(ls -A H/d)" = k ] || { fail "a folder at its own place: $(cat out.txt err.txt)"; return 1; }
  # (that place counts where the target stays what it is, not when a path's folder becomes a whole one)
  expect 0 $B pull d --to F && expect 0 $B pull e --to F/e && echo own > F/e/own && expect 1 $B $FAST pull --to F --delete && grep -qF "$here/F/e is a synced folder" err.txt && [ -e F/e/own ] || { fail "a path's folder made whole, with a synced one in it: $(cat out.txt err.txt)"; return 1; }
  cp "$st" st1.json; python3 -I -c 'import json,sys
p,f=sys.argv[1:]; s=json.load(open(p)); s[f].pop("prefix"); s[f].pop("prefix_base"); json.dump(s,open(p,"w"))' "$st" "$here/F" && expect 1 $B $FAST pull --to F --delete && grep -qF "$here/F/e is a synced folder" err.txt && [ -e F/e/own ] && cp st1.json "$st" || { fail "the same, its path not known: $(cat out.txt err.txt)"; return 1; }
  # (a sync of the folder that has it in it goes, with --plan too: it has pushed those files. A pull with --delete doesn't)
  expect 0 $B pull e --to H/in && expect 0 $B sync H && expect 0 $B pull --to N && echo n > N/n && expect 0 $B push N && expect 1 $B $FAST pull --to H --delete && grep -qF "$here/H/in is a synced folder" err.txt \
    && expect 0 $B sync H --plan && expect 0 $B sync H && [ "$(cat H/n)" = n ] && [ -e H/in/k ] && echo n2 > N/n && expect 0 $B push N && echo own > H/in/own && expect 0 $B sync H && [ "$(cat H/n H/in/own | xargs)" = "n2 own" ] || { fail "a sync of a folder with a synced one in it: $(cat out.txt err.txt)"; return 1; }
  mkdir far M && mkdir M/in && expect 0 $B pull e --to M/in/S && mv M/in far/in && ln -s "$here/far/in" M/in && expect 0 $B pull d --to M --delete && [ "$(ls -A M)" = k ] && [ -e far/in/S/k ] || { fail "a folder behind a link: $(cat out.txt err.txt)"; return 1; }
  mkdir Q && expect 0 $B pull e --to Q/S && rm Q/S/k && echo u > Q/u && expect 0 $B pull d --to Q --delete && [ "$(ls -A Q)" = k ] || { fail "with the inner folder empty: $(cat out.txt err.txt)"; return 1; }
  # (folders synced with another volume: into one, into a folder in it, into one that has it in it; and a damaged state of that
  #  volume refuses by name, but not a plan, nor a pull into an empty folder)
  local v2=$SBCLOUD_NAME-other s2; s2=$HOME/.sb-cloud/$v2.json
  SBCLOUD_NAME=$v2 expect 0 $B init && mkdir -p B/sub T && echo b > B/sub/b && SBCLOUD_NAME=$v2 expect 0 $B push B && SBCLOUD_NAME=$v2 expect 0 $B pull --to T/V && SBCLOUD_NAME=$v2 expect 0 $B pull sub --to T/W || return 1
  echo own > T/V/own && echo own > T/V/sub/own && echo own > T/W/own || return 1; cp "$st" st0.json; cp "$s2" st2.json; ls -RA T > ls0.txt
  for how in "d --to T/V|T/V is synced with the volume $v2" "d --to T/V --plan|T/V is synced with the volume $v2" "--to T/V|T/V is synced with the volume $v2" \
             "d --to T/V/sub|T/V is synced with the volume $v2" "d --to T/W|T/W is synced with the volume $v2" "d --to T|T/V is a synced folder (with the volume $v2) and lies in"; do
    expect 1 $B $FAST pull ${how%%|*} --delete && grep -qF "$here/${how#*|}" err.txt && grep -q "with the volume $v2" err.txt && grep -q "never pushed too; nothing was changed" err.txt || { fail "another volume's folder: pull ${how%%|*} --delete: $(cat out.txt err.txt)"; return 1; }
    cmp -s "$st" st0.json && cmp -s "$s2" st2.json && [ "$(ls -RA T)" = "$(cat ls0.txt)" ] || { fail "the refused pull ${how%%|*} --delete changed something"; return 1; }
  done
  mkdir X Y && echo u > X/u && echo '{' > "$s2" && echo '{' > "$HOME/.sb-cloud/._x.json" || return 1   # (the second isn't a volume's)
  expect 1 $B $FAST pull d --to X --delete && grep -qF "$s2 is damaged" err.txt && [ "$(ls -A X)" = u ] || { fail "another volume's damaged state: $(cat out.txt err.txt)"; return 1; }
  expect 0 $B pull d --to X --delete --plan && grep -q "the pull would stop: which folders are synced with the volume $v2 isn't known" out.txt err.txt \
    && $B --json pull d --to X --delete --plan > j.json 2> /dev/null && jget j.json would_refuse | grep -q "the volume $v2 isn't known" && expect 0 $B pull d --to Y --delete || { fail "a plan with another volume's damaged state: $(cat out.txt err.txt)"; return 1; }
  # (nor does a plan pass over the volume's own list)
  mv "$st" own.json && echo '{' > "$st" && expect 0 $B pull --to X --delete --plan && grep -qF "the pull would stop: the folder state $st is damaged" out.txt err.txt && [ "$(ls -A X)" = u ] && mv own.json "$st" || { fail "a plan with its own state damaged: $(cat out.txt err.txt)"; return 1; }
  # (a list that can't be read doesn't hide the others from a plan)
  mv "$s2" bad.json && cp st2.json "$s2" && cp bad.json "$HOME/.sb-cloud/a.json" && cp bad.json "$HOME/.sb-cloud/zz.json" && expect 1 $B $FAST pull d --to T/V --delete --plan && grep -q "T/V is synced with the volume $v2" err.txt || { fail "a plan with one damaged state and one that says no: $(cat out.txt err.txt)"; return 1; }
  rm "$HOME/.sb-cloud/a.json" "$HOME/.sb-cloud/zz.json" || return 1
  # (nor one that is a link to a disk that isn't there, nor what isn't a file, which isn't opened: a pipe would wait for ever)
  for how in "ln -s $here/away/gone.json" "mkfifo" "mkdir"; do
    # (the volume's own list too)
    mv "$st" own.json && $how "$st" || return 1
    $B $FAST pull d --to X --delete > out.txt 2> err.txt & pid=$!
    for _ in $(seq 300); do kill -0 $pid 2> /dev/null || break; sleep 0.1; done
    ! kill $pid 2> /dev/null || { wait $pid; fail "its own state made with $how: the pull waited on it"; return 1; }
    wait $pid; rc=$?; rm -r "$st"; mv own.json "$st"
    [ $rc = 1 ] && grep -q "the folder state $st" err.txt && [ "$(ls -A X)" = u ] || { fail "its own state made with $how: exit $rc, $(cat out.txt err.txt)"; return 1; }
    $how "$HOME/.sb-cloud/odd.json" || return 1
    $B $FAST pull d --to X --delete > out.txt 2> err.txt & pid=$!
    for _ in $(seq 300); do kill -0 $pid 2> /dev/null || break; sleep 0.1; done
    ! kill $pid 2> /dev/null || { wait $pid; fail "a state made with $how: the pull waited on it"; return 1; }
    wait $pid; rc=$?; rm -r "$HOME/.sb-cloud/odd.json"
    [ $rc = 1 ] && grep -q "synced with the volume odd isn't known" err.txt && [ "$(ls -A X)" = u ] || { fail "a state made with $how: exit $rc, $(cat out.txt err.txt)"; return 1; }
  done
  expect 0 $B pull d --to Y --delete && cp st2.json "$s2" && expect 0 $B pull d --to X --delete && [ "$(ls -A X)" = k ] || { fail "with another volume's state damaged, then whole: $(cat out.txt err.txt)"; return 1; }
  # (a folder of a volume that a browser wrote; and one that can't be looked into may have files)
  mkdir -p BV/S && echo own > BV/S/own && python3 -I -c 'import json,sys
json.dump({sys.argv[2]: {"base": "x", "state_version": 2}}, open(sys.argv[1], "w"))' "$HOME/.sb-cloud/v.abcdefghijklmnopqrstuvwxyz.json" "$here/BV/S" && refusedby "BV/S is a synced folder (with the volume v.abcdefghijklmnopqrstuvwxyz)" d --to BV && rm "$HOME/.sb-cloud/v.abcdefghijklmnopqrstuvwxyz.json" || return 1
  if [ "$(id -u)" != 0 ]; then
    mkdir CL && expect 0 $B pull e --to CL/S && chmod 000 CL/S || return 1
    refusedby "CL/S is a synced folder and lies in" d --to CL; rc=$?; chmod 700 CL/S; [ $rc = 0 ] && [ -e CL/S/k ] || return 1
    mkdir -p CM/in && expect 0 $B pull e --to CM/in/S && chmod 000 CM/in || return 1
    refusedby "CM/in/S is a synced folder and lies in" d --to CM; rc=$?; chmod 700 CM/in; [ $rc = 0 ] && [ -e CM/in/S/k ] || return 1
  else
    echo "(od3) as root every folder can be looked into: that part is skipped"; part=1
  fi
  # (one at its own place in the target, synced with both volumes)
  expect 0 $B pull --to TB && expect 0 $B pull d --to TB/d && SBCLOUD_NAME=$v2 expect 0 $B pull sub --to TB/d && echo own > TB/d/own && refusedby "TB/d is a synced folder (with the volume $v2)" --to TB && [ -e TB/d/own ] || return 1
  # (one that another volume's pull puts into the target once this pull has looked, while it is planned: by an older sb-cloud, which doesn't
  #  look whether another one removes files there. It has other locks here, and the same states)
  older() { # ARGS...
    rm -rf H2; mkdir -p H2/.sb-cloud && cp "$HOME"/.sb-cloud/*.json H2/.sb-cloud/ && expect 0 env HOME="$here/H2" "$@" && cp H2/.sb-cloud/*.json "$HOME/.sb-cloud/"
  }
  mkdir -p Q1/S && echo own > Q1/S/own && echo own > Q1/own && cp "$st" st0.json || return 1
  SBCLOUD_TEST_PAUSE_LOOKED="$here/lk" $SBH $FAST pull d --to Q1 --delete > q1.out 2> q1.err & pid=$!
  waitpause lk $pid && older SBCLOUD_NAME=$v2 $B pull sub --to Q1/S || { kill $pid 2> /dev/null; wait $pid; fail "the pull didn't wait before its plan"; return 1; }
  touch lk.go; wait $pid; rc=$?
  [ $rc = 1 ] && grep -qF "Q1/S is a synced folder (with the volume $v2)" q1.err && [ -e Q1/S/own ] && [ -e Q1/own ] && [ ! -e Q1/k ] && cmp -s "$st" st0.json || { fail "a folder that came into the target meanwhile: exit $rc, $(ls -RA Q1 | xargs), $(cat q1.err)"; return 1; }
  # (one that comes in at its own place refuses too: the target wasn't synced when the pull began, and that counts, not the entry that
  #  the pull has made for it since)
  mkdir -p Q2/s && echo own > Q2/s/own && rm -f lk.* || return 1
  SBCLOUD_TEST_PAUSE_LOOKED="$here/lk" $SBH $FAST pull g --to Q2 --delete > q2.out 2> q2.err & pid=$!
  waitpause lk $pid && older $B pull g/s --to Q2/s || { kill $pid 2> /dev/null; wait $pid; fail "the pull of /g didn't wait before its plan"; return 1; }
  touch lk.go; wait $pid; rc=$?
  [ $rc = 1 ] && grep -qF "$here/Q2/s is a synced folder and lies in" q2.err && [ -e Q2/s/own ] || { fail "a folder that came in at its own place meanwhile: exit $rc, $(ls -RA Q2 | xargs), $(cat q2.err)"; return 1; }
  # (and one that its own volume's pull is just refreshing: its entry is put aside, and it stays a synced folder, also when that
  #  pull is killed; a sync then merges, and takes nothing as deleted. The other volume's pull, and this one's)
  local v rf f says
  for v in "$v2" "$SBCLOUD_NAME"; do
    if [ "$v" = "$v2" ]; then rf=RF2 f=sub/b says="RF2/d is a synced folder (with the volume $v2) and lies in"; else rf=RF1 f=x says="RF1/d is a synced folder and lies in"; fi
    expect 0 env SBCLOUD_NAME="$v" $B pull --to $rf/d && echo own > $rf/d/own && rm $rf/d/$f || return 1
    for how in on kill; do
      rm -f lk.*; SBCLOUD_NAME=$v SBCLOUD_TEST_PAUSE_BEFORE_SET_STATE="$here/lk" $SBH pull --to $rf/d > rf.out 2> rf.err & pid=$!
      waitpause lk $pid || { kill $pid 2> /dev/null; wait $pid; fail "the refresh didn't wait before its entry: $(cat rf.err)"; return 1; }
      refusedby "$says" d --to $rf && refusedby "$says" d --to $rf --plan || { kill $pid 2> /dev/null; wait $pid; return 1; }
      if [ $how = on ]; then touch lk.go; wait $pid || { fail "the refresh: $(cat rf.err)"; return 1; }; else kill -9 $pid; wait $pid 2> /dev/null; fi
      refusedby "$says" d --to $rf && [ "$(cat $rf/d/own)" = own ] || return 1
    done
    rm $rf/d/$f && expect 0 env SBCLOUD_NAME="$v" $B sync $rf/d && [ -e $rf/d/$f ] && expect 0 env SBCLOUD_NAME="$v" $B cat $f && expect 0 env SBCLOUD_NAME="$v" $B cat own || { fail "a sync after a killed refresh: $(ls -RA $rf | xargs), $(cat out.txt err.txt)"; return 1; }
  done
  # (a folder synced with both goes by the volume of the command: once without --delete, then with it)
  expect 0 $B pull d --to T/W && expect 0 $B pull d --to T/W --delete && [ "$(ls -A T/W)" = k ] || { fail "a folder synced with both volumes: $(cat out.txt err.txt)"; return 1; }
  mkdir R && expect 0 $B pull e --to R/S && rm -r R/S && echo u > R/u && expect 0 $B pull d --to R --delete && [ "$(ls -A R)" = k ] || { fail "with the inner folder gone: $(cat out.txt err.txt)"; return 1; }
  [ -z "$part" ] || return 78
}
itemod4() { # an entry that a pull has marked: from a first pull's first file on, while a folder is filled again, after a pull that
            # was killed, and what plans, refused pulls and other folders in the place do to it
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local st=$HOME/.sb-cloud/$SBCLOUD_NAME.json here pid how; here=$(pwd -P)
  needhooks || return 1
  mkdir -p A/d && echo x > A/x && echo k > A/d/k && expect 0 $B push A || return 1
  # (true: marked; none: no entry; else the entry has a version)
  mark() { python3 -I -c 'import json,sys; e=json.load(open(sys.argv[1])).get(sys.argv[2]); print("none" if e is None else str(e.get("aside", False)).lower())' "$st" "$here/$1"; }
  field() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]].get(sys.argv[3], "not there"))' "$st" "$here/$1" "$2"; }
  marked() { [ "$(mark "$1")" = "$2" ] || { fail "$3: the entry of $1 is \"$(mark "$1")\", wanted $2: $(cat out.txt err.txt | tail -n 3)"; return 1; }; }
  paused() { # FOLDER: a pull of the whole volume into it, waiting before its new entry
    rm -f lk.*; SBCLOUD_TEST_PAUSE_BEFORE_SET_STATE="$here/lk" $SBH pull --to "$1" > pp.out 2> pp.err & pid=$!
    waitpause lk $pid || { kill $pid 2> /dev/null; wait $pid; fail "the pull into $1 didn't wait before its entry: $(cat pp.err)"; return 1; }
  }
  stopit() { kill -9 $pid; wait $pid 2> /dev/null; return 0; }
  refusedin() { # OUTER INNER: pull d --to OUTER --delete is refused for INNER, with --plan too, and changes nothing
    local plan; cp "$st" r0.json; ls -RA "$1" > r0.txt
    for plan in "" --plan; do
      expect 1 $B $FAST pull d --to "$1" --delete $plan && grep -qF "$here/$2 is " err.txt && cmp -s "$st" r0.json && [ "$(ls -RA "$1")" = "$(cat r0.txt)" ] || { fail "pull d --to $1 --delete $plan, $2 in it: $(cat out.txt err.txt)"; return 1; }
    done
  }
  # (a first pull, into a folder that has files and into one that isn't there: while it runs, and when it was killed. The next pull then
  #  ends it, marked all the time, and so does a sync, which deletes nothing in HEAD)
  for how in has new; do
    mkdir -p F$how && { [ $how = new ] || { mkdir F$how/v && echo own > F$how/v/own; }; } && paused F$how/v || return 1
    marked F$how/v true "a first pull ($how)" && refusedin F$how F$how/v && stopit && marked F$how/v true "a first pull that was killed ($how)" && refusedin F$how F$how/v || { kill $pid 2> /dev/null; return 1; }
    paused F$how/v && marked F$how/v true "a second pull ($how)" && refusedin F$how F$how/v || { kill $pid 2> /dev/null; return 1; }
    touch lk.go; wait $pid || { fail "the second pull ($how): $(cat pp.err)"; return 1; }
    marked F$how/v false "a second pull that ended ($how)" && [ -e F$how/v/d/k ] && { [ $how = new ] || [ "$(cat F$how/v/own)" = own ]; } || { fail "after the second pull ($how): $(ls F$how/v | xargs)"; return 1; }
  done
  mkdir G && echo own > G/own && paused G && stopit && rm G/x && expect 0 $B sync G && [ -e G/x ] && [ "$($B cat x) $($B cat own)" = "x own" ] && marked G false "a sync after a first pull that was killed" || { fail "a sync after a killed first pull: $(cat out.txt err.txt)"; return 1; }
  expect 0 $B rm own && rm -r G || return 1
  # (one that is refused, or fails with nothing written, leaves no mark; one that fails later does)
  mkdir N1 && echo own > N1/own || return 1
  for how in N1 N2; do SBCLOUD_TEST_FAIL_RESTORE=1 expect 1 $SBH pull --to $how && marked $how none "a first pull that was refused" || return 1; done
  # (stopped where the first file would be written: the entry is there already, and goes when the folder was empty and is again)
  SBCLOUD_TEST_FAIL_APPLY=1 expect 1 $SBH pull --to N2 && [ ! -e N2 ] && marked N2 none "a first pull that wrote nothing" || return 1
  SBCLOUD_TEST_FAIL_APPLY=1 expect 1 $SBH pull --to N1 && marked N1 true "a first pull that stopped at its first file" || return 1
  SBCLOUD_TEST_FAIL_RECORD=1 expect 1 $SBH pull --to N1 && marked N1 true "a first pull that wasn't recorded" || return 1
  # (a folder that was emptied, while it is filled again, and when that was killed)
  mkdir RF && expect 0 $B pull --to RF/v && rm -r RF/v/* && paused RF/v && marked RF/v true "a folder being filled again" && refusedin RF RF/v && stopit && refusedin RF RF/v || { kill $pid 2> /dev/null; return 1; }
  # (a marked folder as the target itself)
  refusedin RF/v RF/v || return 1
  # (plans of a marked folder, and a refused pull, leave the list as it is)
  same() { cmp -s "$st" st0.json || { fail "$1 changed the list: $(cat out.txt err.txt)"; return 1; }; }
  expect 0 $B pull --to D && echo own > D/own && how=$(field D client) && paused D && stopit && cp "$st" st0.json && cp -r D D.keep || return 1
  # (it has the folder's id, which the next pull keeps, and an empty base, by which an older version takes it for one never synced)
  [ -n "$how" ] && [ "$(field D client)" = "$how" ] && [ -z "$(field D base)" ] && expect 0 $B pull --to D && [ "$(field D client)" = "$how" ] && marked D false "a pull of a marked folder" && [ -n "$(field D base)" ] || { fail "the folder's id was $how: $(cat "$st")"; return 1; }
  cp st0.json "$st" || return 1
  for how in "pull --to D --plan" "pull --to D --plan --delete" "sync D --plan"; do expect 0 $B $how && same "$how" || return 1; done
  expect 3 $B push D --plan && same "push D --plan" || return 1
  SBCLOUD_TEST_FAIL_RESTORE=1 expect 1 $SBH pull --to D && same "a refused pull" || return 1
  rm -r D && for how in RESTORE APPLY; do expect 1 env SBCLOUD_TEST_FAIL_$how=1 $SBH pull --to D && same "a refused pull into a marked folder that is gone ($how)" || return 1; done
  [ ! -e D ] || { fail "a refused pull made D: $(ls -d D 2>&1)"; return 1; }
  # (with another folder put in the place meanwhile, the mark goes)
  for how in "pull --to D --plan" "pull --to D --plan --delete" "sync D --plan" "push D --plan" "pull --to D"; do   # (the last one fails too, after its files are written)
    rm -rf D D.moved; cp -r D.keep D && cp st0.json "$st" && marked D true "$how, before" || return 1
    SBCLOUD_TEST_FAIL_RECORD=1 SBCLOUD_TEST_MKDIR_RACE=stopped:$here/D expect 1 $SBH $how && [ -d D.moved ] && marked D none "$how, with another folder there" || { fail "$how, with another folder there"; return 1; }
  done
  expect 0 $B pull --to U && rm -r U/* && SBCLOUD_TEST_FAIL_RESTORE=1 SBCLOUD_TEST_MKDIR_RACE=held:$here/U expect 1 $SBH pull --to U && grep -q "another folder is at" err.txt && marked U none "an undo with another folder there" || return 1
  # (a plan of a folder that is gone, and another comes into its place)
  expect 0 $B pull --to Z && rm -r Z && SBCLOUD_TEST_MKDIR_RACE=before:$here/Z expect 1 $SBH pull --to Z --plan && [ -d Z ] && marked Z none "a plan of a folder that came back as another" || return 1
  # (the same for one that fails after it filled the emptied folder, and for a path's pull that is refused in a marked folder)
  mkdir W && expect 0 $B pull --to W/v && rm -r W/v/* && SBCLOUD_TEST_FAIL_RECORD=1 SBCLOUD_TEST_MKDIR_RACE=stopped:$here/W/v expect 1 $SBH pull --to W/v && [ -d W/v.moved ] && marked W/v none "a pull into an emptied folder that failed, with another folder there" || return 1
  rm -rf W && mkdir W && paused W/v && stopit && marked W/v true "before a path's pull" && SBCLOUD_TEST_MKDIR_RACE=held:$here/W/v expect 1 $SBH pull d --to W/v && [ -d W/v.moved ] && marked W/v none "a path's pull that was refused, with another folder there" || return 1
  # (a marked folder is the whole volume's in the look before the first removal too: one in it that has its own place there may go)
  mkdir Y && paused Y/v && stopit && marked Y/v true "before a pull of the whole volume with --delete" && expect 0 $B pull d --to Y/v/d && echo own > Y/v/own && expect 0 $B pull --to Y/v --delete && [ ! -e Y/v/own ] && marked Y/v false "a pull of the whole volume with --delete" || return 1
  # (an empty version that isn't recorded, into a new folder: nothing is left of it. Another volume, so its own list)
  export SBCLOUD_NAME=$SBCLOUD_NAME-em; st=$HOME/.sb-cloud/$SBCLOUD_NAME.json
  expect 0 $B init && mkdir E && expect 0 $B push E && SBCLOUD_TEST_FAIL_RECORD=1 expect 1 $SBH pull --to fresh && [ ! -e fresh ] && marked fresh none "an empty version that wasn't recorded" || return 1
}
# (for od5 to od8, whose locals they use)
odhelpers() {
  entry() { python3 -I -c 'import json,os,sys; p=sys.argv[1]; print(json.dumps((json.load(open(p)) if os.path.exists(p) else {}).get(sys.argv[2])))' "$HOME/.sb-cloud/$1.json" "$here/$2"; }
  unsynced() { # O/v has no entry, in either volume's list
    python3 -I -c 'import json,os,sys
for p in sys.argv[2:]:
    if os.path.exists(p):
        d=json.load(open(p)); d.pop(sys.argv[1], None); json.dump(d, open(p, "w"))' "$here/O/v" "$HOME/.sb-cloud/$v1.json" "$HOME/.sb-cloud/$v2.json"
  }
  outer() { # POINT ARGS...: a command that waits there (op)
    local point=$1; shift; rm -f ou.*; env "SBCLOUD_TEST_PAUSE_$point=$here/ou" $SBH "$@" > o.out 2> o.err & op=$!
    waitpause ou $op || { kill $op 2> /dev/null; wait $op; fail "$* didn't wait at $point: $(cat o.err)"; return 1; }
  }
  inner() { # POINT VOLUME ARGS...: the same (ip)
    local point=$1 v=$2; shift 2; rm -f in.*; env "SBCLOUD_TEST_PAUSE_$point=$here/in" SBCLOUD_NAME="$v" $SBH "$@" > i.out 2> i.err & ip=$!
    waitpause in $ip || { kill $ip 2> /dev/null; wait $ip; fail "$* didn't wait at $point: $(cat i.err)"; return 1; }
  }
  stopall() { kill -9 $op $ip 2> /dev/null; wait $op $ip 2> /dev/null; return 1; }
  goes() { # o|i WANTED WHAT: it goes on, and ends so
    local pid; if [ $1 = o ]; then pid=$op; touch ou.go; else pid=$ip; touch in.go; fi
    wait $pid; rc=$?; [ $rc = $2 ] || { fail "$3: exit $rc, wanted $2: $(cat $1.err)"; return 1; }
  }
}
itemod5() { # a pull into a folder in one that another pull removes files in: whichever comes second, at least one refuses, and nothing
            # that a pull has written is removed
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local v2=$SBCLOUD_NAME-2 v1=$SBCLOUD_NAME here v how what op ip rc e0; here=$(pwd -P)
  needhooks || return 1
  mkdir -p A/d A2 && echo x > A/x && echo k > A/d/k && echo two > A2/two && expect 0 $B push A && SBCLOUD_NAME=$v2 expect 0 $B init && SBCLOUD_NAME=$v2 expect 0 $B push A2 || return 1
  mkdir -p A2/d && echo k2 > A2/d/k2 && SBCLOUD_NAME=$v2 expect 0 $B push A2 || return 1
  odhelpers
  local above="is making $here/O equal to a version" within="is pulling into $here/O/v, which lies in $here/O"
  for v in "$v1" "$v2"; do for how in "" d; do
    [ "$v$how" != "${v2}d" ] || continue   # (says nothing new)
    what="$v, path \"$how\""
    # (the outer one has looked: one that begins in it now is refused, and makes nothing. One beside it isn't)
    rm -rf O Ob; unsynced && mkdir O Ob && echo own > O/own && outer FIRST_WRITE pull d --to O --delete || return 1
    expect 1 env SBCLOUD_NAME="$v" $B pull $how --to O/v && grep -qF "$above" err.txt && [ ! -e O/v ] && [ "$(entry "$v" O/v)" = null ] || { fail "($what) a pull into a folder that files are being removed in: $(ls -RA O | xargs), $(cat out.txt err.txt)"; stopall; return 1; }
    expect 0 env SBCLOUD_NAME="$v" $B pull $how --to Ob/v || { stopall; return 1; }
    goes o 0 "($what) the outer pull" && [ "$(ls -A O)" = k ] || { fail "($what) after the outer pull: $(ls -RA O | xargs)"; return 1; }
    expect 0 env SBCLOUD_NAME="$v" $B pull $how --to O/v && [ "$(entry "$v" O/v)" != null ] || { fail "($what) once the outer pull has ended"; return 1; }
    # (a plan of the inner one isn't refused; into a folder that is there, since the outer one stops when its own folder has changed)
    rm -rf O; mkdir -p O/v && echo own > O/own && outer FIRST_WRITE pull d --to O --delete && expect 0 env SBCLOUD_NAME="$v" $B pull $how --to O/v --plan && goes o 0 "($what) the outer pull, beside a plan" || { stopall; return 1; }
    # (whichever has begun, the other is refused before it makes or changes anything: a folder that isn't there, one with files, one that was
    #  synced and emptied. Its entry stays as it was)
    for what in new has emptied; do for e0 in o i; do
      rm -rf O; mkdir O && echo own > O/own || return 1
      case $what in has) mkdir O/v && echo own > O/v/own;; emptied) expect 0 env SBCLOUD_NAME="$v" $B pull $how --to O/v && rm -r O/v/* || return 1;; esac
      [ $what = emptied ] || unsynced || return 1
      local was0="$(entry "$v" O/v) $(ls -lAR --time-style=full-iso O)"
      if [ $e0 = o ]; then
        outer FIRST_WRITE pull d --to O --delete && expect 1 env SBCLOUD_NAME="$v" $B pull $how --to O/v && grep -qF "$above" err.txt && [ "$(entry "$v" O/v) $(ls -lAR --time-style=full-iso O)" = "$was0" ] && goes o 0 "($v, path \"$how\", $what) the outer pull" && [ "$(ls -A O)" = k ]
      else
        inner LOOKED "$v" pull $how --to O/v && expect 1 $B pull d --to O --delete && grep -qF -e "$within" -e "O/v is a synced folder" err.txt && [ ! -e O/k ] && [ -e O/own ] && goes i 0 "($v, path \"$how\", $what) the inner pull" && [ -n "$(ls -A O/v)" ]
      fi || { fail "($v, path \"$how\", $what, $e0 first): $(ls -RA O | xargs), $(cat out.txt err.txt)"; stopall; return 1; }
    done; done
    what="$v, path \"$how\""
    # (the inner one has its entry, and no file yet: a plan of the outer one goes, and the outer one refuses, one into a folder that has no other files too)
    for e0 in own ""; do
      rm -rf O; mkdir O && { [ -z "$e0" ] || echo own > O/own; } && inner FIRST_WRITE "$v" pull $how --to O/v && expect 0 $B pull d --to O --delete --plan && rm -f out.txt && expect 1 $B pull d --to O --delete && grep -qF "$within" err.txt && [ -d O/v ] && [ ! -e O/k ] && { [ -z "$e0" ] || [ -e O/own ]; } \
        || { fail "($what) the outer pull, with one in it that has begun: $(ls -RA O | xargs), $(cat out.txt err.txt)"; stopall; return 1; }
      goes i 0 "($what) the inner pull" && [ -n "$(ls -A O/v)" ] || return 1
    done
    # (the same moment: each has said what it does before either looks. Never both go on, whichever looks first)
    for e0 in "o i" "i o" "both"; do
      rm -rf O; mkdir -p O/v && echo own > O/own && unsynced && inner MARKED "$v" pull $how --to O/v && outer MARKED pull d --to O --delete || { stopall; return 1; }
      case $e0 in "o i") touch ou.go; sleep 1; touch in.go;; "i o") touch in.go; sleep 1; touch ou.go;; *) touch in.go ou.go;; esac
      wait $op; rc=$?; wait $ip; e0="$e0: $rc $?"
      case $e0 in *": 0 1"|*": 1 0"|*": 1 1") ;; *) fail "($what) both at the same moment, $e0: $(cat o.err i.err)"; return 1;; esac
      # (one that went on has its files, all of them)
      case $e0 in *" 0") case $v$how in "$v2") [ "$(cat O/v/two O/v/d/k2 | xargs)" = "two k2" ];; "$v1") [ "$(cat O/v/x O/v/d/k | xargs)" = "x k" ];; *) [ "$(cat O/v/k)" = k ];; esac;; *) true;; esac && case $e0 in *": 0 "*) [ "$(ls -A O)" = k ];; *) [ -e O/own ];; esac || { fail "($what) both at the same moment, $e0: $(ls -RA O | xargs)"; return 1; }
    done
    # (an inner one that was killed: before it wrote anything the outer one goes on. After that its files are a synced folder's, od4)
    rm -rf O; mkdir -p O/v && echo own > O/own && unsynced && inner FIRST_WRITE "$v" pull $how --to O/v && ! stopall && expect 0 $B pull d --to O --delete && [ "$(ls -A O)" = k ] || { fail "($what) an outer pull after a killed inner one: $(ls -RA O | xargs), $(cat out.txt err.txt)"; return 1; }
    # (without --delete neither refuses; and an outer one that was killed is in nobody's way)
    rm -rf O; mkdir -p O/v && echo own > O/own && outer FIRST_WRITE pull d --to O && expect 0 env SBCLOUD_NAME="$v" $B pull $how --to O/v || { stopall; return 1; }
    goes o 0 "($what) an outer pull without --delete" && [ -n "$(ls -A O/v)" ] || return 1
    rm -rf O; mkdir O && echo own > O/own && outer FIRST_WRITE pull d --to O --delete && ! stopall && expect 0 env SBCLOUD_NAME="$v" $B pull $how --to O/v || return 1
  done; done
  # (and with nothing that waits: what an inner pull that ended well has written is there, whatever the outer one did)
  for how in "0.6 0" "0.3 0" "0 0" "0 0.2" "0 0.4" "0 0.6" "0 0.9" "0 1.2"; do   # (when the outer one starts, and the inner one)
    rm -rf O; mkdir O && echo own > O/own && unsynced || return 1
    { sleep ${how% *}; exec $B pull d --to O --delete; } > o.out 2> o.err & op=$!
    sleep ${how#* }; SBCLOUD_NAME=$v2 $B pull --to O/v > i.out 2> i.err; rc=$?; wait $op; e0=$?
    [ $rc != 0 ] || [ "$(cat O/v/two O/v/d/k2 | xargs)" = "two k2" ] || { fail "a pull that ended well lost files (started after $how s; the outer one ended with $e0): $(ls -RA O | xargs)"; return 1; }
    echo "(od5) started after $how s: outer $e0, inner $rc"
  done
  # (a path at its own place in the whole volume's folder, too)
  mkdir -p W/d && echo own > W/own && outer FIRST_WRITE pull --to W --delete && expect 1 $B pull d --to W/d && grep -qF "is making $here/W equal" err.txt && goes o 0 "the whole volume's pull" && [ ! -e W/own ] && [ -e W/d/k ] || { stopall; return 1; }
  # (one that is synced there, and has files: the refused pull leaves its entry as it was, not as one of a pull that didn't end)
  expect 0 $B pull d --to W/d && e0=$(entry "$v1" W/d) && outer FIRST_WRITE pull --to W --delete && expect 1 $B pull d --to W/d && grep -qF "is making $here/W equal" err.txt || { stopall; return 1; }
  [ "$(entry "$v1" W/d)" = "$e0" ] && goes o 0 "the whole volume's pull" && [ -e W/d/k ] || { fail "the refused pull left the entry $(entry "$v1" W/d), it was $e0"; stopall; return 1; }
  # (a `sync` that pulls removes files as well: both ways. A push of a folder in it writes nothing there, and is in nobody's way)
  mkdir -p A/in && expect 0 $B push A && expect 0 $B pull --to S && rm A/x && echo y > A/y && expect 0 $B push A || return 1
  outer FIRST_WRITE sync S && expect 1 env SBCLOUD_NAME=$v2 $B pull --to S/in && grep -qF "is making $here/S equal" err.txt && goes o 0 "the sync" && [ ! -e S/x ] && [ -e S/y ] || { fail "a pull into a folder that is being synced: $(cat out.txt err.txt o.err)"; stopall; return 1; }
  rm A/y && echo z > A/z && expect 0 $B push A && inner FIRST_WRITE "$v2" pull --to S/in && expect 1 $B sync S && grep -qF "is pulling into $here/S/in, which lies in $here/S" err.txt && [ -e S/y ] && goes i 0 "the pull in a synced folder" && [ -e S/in/two ] || { fail "a sync of a folder that is being pulled into: $(cat out.txt err.txt i.err)"; stopall; return 1; }
  rm -r S && expect 0 $B pull --to S && rm A/z && expect 0 $B push A && expect 0 env SBCLOUD_NAME=$v2 $B pull --to T/in || return 1
  echo n > T/in/n && inner BEFORE_BACKUP "$v2" push T/in && rm -r T/in/* && expect 0 $B pull d --to T --delete || { fail "a pull with a push in it: $(cat out.txt err.txt)"; stopall; return 1; }
  touch in.go; wait $ip; return 0
}
odvolumes() { # the volume has a file a, whose time is an old one, and an empty d; the volume v2 has two and d/k2
  needhooks && odhelpers && rm -r A/* && mkdir -p A/d A2/d && echo a > A/a && touch -d @1700000000 A/a && echo two > A2/two && echo k2 > A2/d/k2 && expect 0 $B push A && SBCLOUD_NAME=$v2 expect 0 $B init && SBCLOUD_NAME=$v2 expect 0 $B push A2
}
itemod6() { # a pull into a folder in one that a sync or a pull --delete still looks at or plans for: refused. (It could begin and end
            # there, unseen, and its files were in the plan of what goes)
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local v2=$SBCLOUD_NAME-2 v1=$SBCLOUD_NAME here how op ip rc e0; here=$(pwd -P); odvolumes || return 1
  for how in "sync N" "pull --to N --delete"; do
    rm -rf N; mkdir N && outer LOOKED $how || return 1
    SBCLOUD_NAME=$v2 $B pull --to N/d > out.txt 2> err.txt; e0=$?; goes o 0 "$how" || return 1
    [ $e0 = 1 ] && grep -qF "is making $here/N equal" err.txt && [ "$(ls -A N | xargs)" = "a d" ] || { fail "($how) a pull into N/d beside its planning, which ended with $e0: $(ls -RA N | xargs), $(cat out.txt err.txt)"; return 1; }
    expect 0 env SBCLOUD_NAME=$v2 $B pull --to N/d && [ "$(cat N/d/two N/d/d/k2 | xargs)" = "two k2" ] || return 1
    python3 -I -c 'import json,sys; p,k=sys.argv[1:]; d=json.load(open(p)); d.pop(k, None); json.dump(d, open(p, "w"))' "$HOME/.sb-cloud/$v1.json" "$here/N" || return 1
  done
  # (a sync of a synced folder and one of a path's, which take HEAD's version: also between the comparison and the pull)
  echo k > A/d/k && expect 0 $B push A && expect 0 $B pull --to N1 && expect 0 $B pull d --to N2 && echo k3 > A/d/k && mkdir A/d/in && expect 0 $B push A || return 1
  for how in N1 N2; do
    outer COMPARED sync $how && { SBCLOUD_NAME=$v2 $B pull --to $how/in > out.txt 2> err.txt; e0=$?; goes o 0 "sync $how"; } || return 1
    [ $e0 = 1 ] && grep -qF "is making $here/$how equal" err.txt && [ "$(cat $how/d/k $how/k 2> /dev/null)" = k3 ] || { fail "a pull into $how/in once it was compared, which ended with $e0: $(ls -RA $how | xargs), $(cat out.txt err.txt)"; return 1; }
  done
}
itemod7() { # the same for a path at its own place in the whole volume's folder, of another version: refused while the whole one is planned
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local v2=$SBCLOUD_NAME-2 v1=$SBCLOUD_NAME here op ip rc e0; here=$(pwd -P); odvolumes || return 1
  echo keep > A/d/keep && expect 0 $B push A && rm A/d/keep && echo b > A/b && expect 0 $B push A && expect 0 $B pull --rev HEAD~2 --to P && outer LOOKED pull --to P --delete || return 1
  $B pull d --rev HEAD~1 --to P/d > out.txt 2> err.txt; e0=$?; goes o 0 "the whole volume's pull" || return 1
  [ $e0 = 1 ] && grep -qF "is making $here/P equal" err.txt && [ "$(ls -A P | xargs)" = "a b d" ] || { fail "an older version of a path beside the whole one's planning, which ended with $e0: $(ls -RA P | xargs), $(cat out.txt err.txt)"; return 1; }
}
itemod8() { # a merge is put into its folder as a pull --delete is: a pull into a folder in it is refused, or the merge is
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local v2=$SBCLOUD_NAME-2 v1=$SBCLOUD_NAME here op ip rc e0 g; here=$(pwd -P); odvolumes || return 1
  # (it begins once the folder was compared with what the merge took in)
  expect 0 $B pull --to M && echo mine > M/mine && echo c > A/c && expect 0 $B push A && outer COMPARED push --keep-both M || return 1
  SBCLOUD_NAME=$v2 $B pull --to M/d > out.txt 2> err.txt; rc=$?; touch ou.go; wait $op; e0=$?
  [ $rc = 1 ] && [ $e0 = 0 ] && grep -qF "is making $here/M equal" err.txt && [ "$(ls -A M | xargs)" = "a c d mine" ] || { fail "a pull into M/d while a merge is put into M: inner $rc, outer $e0: $(ls -RA M | xargs), $(cat err.txt o.err)"; return 1; }
  # (one that has begun when a sync that would merge does: a plan goes, and the merge is refused before anything is pushed, and so is a push --keep-both)
  echo mine2 > M/mine2 && echo e > A/e && rm A/c && { expect 0 $B sync A || return 1; } && g=$(gen_n) && inner FIRST_WRITE "$v2" pull --to M/n || return 1
  expect 0 $B sync M --plan && expect 0 $B push --keep-both M --plan || { stopall; return 1; }
  for how in "sync M" "push --keep-both M"; do
    expect 1 $B $how && grep -qF "is pulling into $here/M/n, which lies in $here/M" err.txt && [ "$(gen_n)" = "$g" ] && [ -e M/c ] && [ ! -e M/e ] || { fail "($how) a merge with a pull in its folder: $(ls -RA M | xargs), $(cat out.txt err.txt)"; stopall; return 1; }
  done
  goes i 0 "the pull into the merge's folder" && outer BEFORE_BACKUP push --keep-both M && expect 1 env SBCLOUD_NAME=$v2 $B pull --to M/n2 && grep -qF "is making $here/M equal" err.txt && goes o 0 "push --keep-both" || { stopall; return 1; }
  [ "$(cat M/n/two M/n/d/k2 M/e M/mine2 | xargs)" = "two k2 e mine2" ] && [ ! -e M/c ] || { fail "after the merge was run again: $(ls -RA M | xargs)"; return 1; }
  # (a folder below one that files are removed in, which was never synced: whichever comes second is refused, a merge before it pushes anything)
  mkdir -p T/m && echo t > T/m/t && outer FIRST_WRITE pull d --to T --delete && g=$(gen_n) && expect 1 $B push --keep-both T/m && grep -qF "is making $here/T equal" err.txt && [ "$(gen_n)" = "$g" ] && goes o 0 "the pull above" || { stopall; return 1; }
  rm -rf T; mkdir -p T/m && echo t > T/m/t && inner BEFORE_BACKUP "$v1" push --keep-both T/m && expect 1 $B pull d --to T --delete && grep -qF "is pulling into $here/T/m, which lies in $here/T" err.txt && goes i 0 "a merge below a pull --delete" && [ "$(cat T/m/t T/m/e | xargs)" = "t e" ] || { fail "a merge below a pull --delete: $(ls -RA T | xargs), $(cat err.txt i.err)"; stopall; return 1; }
}
itemod9() { # a pull that is refused undoes nothing that the one above it has put there: it is refused before it makes or changes anything,
            # or the one above is
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local v2=$SBCLOUD_NAME-2 v1=$SBCLOUD_NAME here op ip rc what; here=$(pwd -P); odvolumes || return 1
  local v3=$SBCLOUD_NAME-3; mkdir E && SBCLOUD_NAME=$v3 expect 0 $B init && SBCLOUD_NAME=$v3 expect 0 $B push E || return 1
  chmod 700 A/d && echo b > A/b && expect 0 $B push A || return 1
  for what in made mode back; do
    rm -rf O; mkdir O; rm -f in.* ou.*
    # (the inner one has made its folder; or has made one of mode 0555 writable: held there by a hook; or is a sync that has made a folder
    #  again that is gone, and had no files)
    if [ $what = made ]; then inner LOOKED "$v2" pull --to O/d || return 1
    elif [ $what = back ]; then
      SBCLOUD_NAME=$v3 expect 0 $B pull --to O/d && rmdir O/d && echo n > E/n && SBCLOUD_NAME=$v3 expect 0 $B push E && inner BEFORE_LOCK "$v3" sync O/d && [ -d O/d ] || return 1
    else
      mkdir -m 555 O/d; env SBCLOUD_NAME=$v2 SBCLOUD_TEST_HOOK=before-probe:none SBCLOUD_TEST_HOOK_SLEEP_MS=12000 $SBH pull d --to O/d > i.out 2> i.err & ip=$!
      for _ in $(seq 300); do [ "$(stat -c %a O/d)" = 555 ] && kill -0 $ip 2> /dev/null || break; sleep 0.1; done
    fi
    # (the outer one to its end, if it goes on; it still says that it removes files there while the inner one is refused)
    env SBCLOUD_TEST_PAUSE_BEFORE_SET_STATE="$here/ou" $SBH pull --to O --delete > o.out 2> o.err & op=$!
    waitpause ou $op; touch in.go; wait $ip; rc=$?; touch ou.go; wait $op; rc="$rc $?"
    if [ "$rc" = "0 1" ]; then
      grep -qF "is pulling into $here/O/d, which lies in $here/O" o.err && [ ! -e O/a ] && [ -n "$(ls -A O/d)" ]
    else false; fi || { fail "($what) the inner and the outer one ended with $rc, $(ls -lRA O 2>&1 | xargs), $(cat i.err o.err)"; return 1; }
  done
}
itemrt23() { # (#1184) a push publishes only with every pack it wrote still stored at its size: one of them removed
             # while the push was paused (the clock unmoved) refuses the publish, exit 3, HEAD unmoved and verifying
  needhooks || return 1
  local g0 rc hook="$PWD/pause-ix" before gone; g0=$(gen_n) || return 1
  before=$(packs) || return 1
  head -c 300000 /dev/urandom > A/late2; rm -f "$hook".*
  SBCLOUD_TEST_PAUSE_BEFORE_INDEX="$hook" $SBH --json push A > push.json 2> push.out & local pid=$!
  gone=$(pausedpack "$hook" $pid "$before") || { kill $pid 2>/dev/null; wait $pid; return 1; }
  s3 delete "$gone" || { touch "$hook.go"; wait $pid; fail "the pack couldn't be removed"; return 1; }
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 3 ] && grep -q "aren't stored as written" push.out || { fail "the push exited $rc, wanted 3: a pack it wrote is gone"; return 1; }
  [ "$(jget push.json stale_reason)" = other ] || { fail "stale_reason is '$(jget push.json stale_reason)', wanted other"; return 1; }
  [ "$(gen_n)" = "$g0" ] || { fail "HEAD moved"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
}

itemrt24() { # (#1184) the age bound with a prune: on a volume whose base index prune leaves as it is, a push paused
             # after its first packs while the storage server's clock moves on 3 days, and a prune (--immediate
             # --no-push-in-flight, misused here: the push must still refuse)
             # runs that leaves HEAD as it is; released, the push must exit 3, with HEAD unmoved, verifying and pulling
  needhooks || return 1
  local v=$SBCLOUD_NAME-big hook="$PWD/pause-ix" shift="$PWD/shift" before rc g0
  bigvol "$v" || return 1
  g0=$(SBCLOUD_NAME=$v gen_n) || return 1
  before=$(SBCLOUD_NAME=$v packs) || return 1
  echo 0s > "$shift"; head -c 300000 /dev/urandom > BIG/new; rm -f "$hook".*
  SBCLOUD_NAME=$v SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE="$shift" SBCLOUD_TEST_PAUSE_BEFORE_INDEX="$hook" $SBH push BIG > push.out 2>&1 & local pid=$!
  SBCLOUD_NAME=$v pausedpack "$hook" $pid "$before" > /dev/null || { kill $pid 2>/dev/null; wait $pid; return 1; }
  echo 3d > "$shift"
  SBCLOUD_NAME=$v aged 3d $SBH --json prune "$v" --immediate --no-push-in-flight --apply > pr.json 2> /dev/null || { touch "$hook.go"; wait $pid; fail "the prune failed"; return 1; }
  [ "$(jget pr.json prune_result.packs_deleted)" -ge 1 ] && [ "$(jget pr.json prune_result.head_index_updated)" = False ] \
    || { touch "$hook.go"; wait $pid; fail "the prune didn't run as this row needs (packs deleted $(jget pr.json prune_result.packs_deleted), HEAD's index list updated $(jget pr.json prune_result.head_index_updated)): the case isn't exercised"; return 1; }
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 3 ] || { fail "the push exited $rc, wanted 3"; return 1; }
  [ "$(SBCLOUD_NAME=$v gen_n)" = "$g0" ] || { fail "HEAD moved"; return 1; }
  SBCLOUD_NAME=$v expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
  rm -rf R && SBCLOUD_NAME=$v $B pull --to R > /dev/null 2>&1 && [ "$(ls R/many | wc -l)" = 10500 ] || { fail "HEAD doesn't pull"; return 1; }
}

itemrp1() { # a fresh index file around old packs isn't reused: an interrupted push leaves packs, then a resumed push
            # (the storage server's clock 2 days on) adopts them into a new index file (an add-only repair); the
            # packs are older than a push may reuse, so that file isn't loaded: the push uploads its data again and
            # publishes (exit 0), HEAD verifies and pulls byte for byte
  needhooks || return 1
  local g0; g0=$(gen_n) || return 1
  new99 big && interrupted 4 || return 1
  aged 2d $SBH --json push A > push.json 2> push.err || { tail -n 3 push.err; fail "the resumed push failed (refused, or an error)"; return 1; }
  [ "$(jget push.json summary.data_added)" -ge 98000000 ] || { fail "the resumed push added $(jget push.json summary.data_added) bytes: it reused the old packs"; return 1; }
  [ "$(gen_n)" -gt "$g0" ] || { fail "HEAD didn't move"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
  rm -rf P && expect 0 $B pull --to P || return 1
  for i in 1 2 3 4 5 6; do cmp -s P/big$i A/big$i || { fail "big$i differs after the pull"; return 1; }; done
}

itemrq1() { # an old orphan index file doesn't block a push: a push killed after its packs and index file are stored, before
            # its snapshot (named by no HEAD); 2 days later (the storage server's clock) the next push doesn't load that
            # file, uploads again what it needs and publishes (exit 0), HEAD verifies and pulls byte for byte
  needhooks || return 1
  local hook="$PWD/pause-snap" g0 pid; g0=$(gen_n) || return 1
  head -c 400000 /dev/urandom > A/late; rm -f "$hook".*
  SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hook" $SBH push A > push1.out 2>&1 & pid=$!
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; wait $pid; fail "the first push never reached the pause"; return 1; }
  kill -9 $pid; wait $pid 2>/dev/null
  aged 2d $SBH --json push A > push.json 2> push.err || { tail -n 3 push.err; fail "the next push failed (refused, or an error)"; return 1; }
  [ "$(gen_n)" -gt "$g0" ] || { fail "HEAD didn't move"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
  rm -rf P && expect 0 $B pull --to P || return 1
  cmp -s P/late A/late || { fail "late differs after the pull"; return 1; }
}

itemrp2() { # a crashed push's index file is never deleted by a prune (only index files the replaced HEAD named are
            # retired): a push killed after its packs and index file are stored, before its snapshot; the next push
            # doesn't load that file (HEAD doesn't name it) and publishes; a prune (the clock 3 days on) runs to
            # completion; the crashed push's index file is still there, and HEAD verifies in full and pulls byte for
            # byte
  needhooks || return 1
  local hook="$PWD/pause-snap" pid w
  head -c 400000 /dev/urandom > A/late; rm -f "$hook".*
  # (another client's push: one of this client's would be adopted by its next push, and named by HEAD)
  mkdir -p hl/home && chmod 700 hl/home || return 1
  HOME=$PWD/hl/home SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hook" $SBH push A --force > push1.out 2>&1 & pid=$!
  waitpause "$hook" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the first push never paused"; return 1; }
  w=$(comm -13 <(s3 get HEAD | python3 -c 'import json,sys;print("\n".join(sorted(json.load(sys.stdin)["index"])))') <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort))
  kill -9 $pid; wait $pid 2>/dev/null
  [ -n "$w" ] || { fail "the killed push left no index file"; return 1; }
  expect 0 $B push A || return 1
  aged 3d $SBH --json prune "$SBCLOUD_NAME" --immediate --no-push-in-flight --apply > pr.json 2> /dev/null || { fail "the prune failed"; return 1; }
  for x in $w; do s3 get "repo/index/$x" > /dev/null 2>&1 || { fail "the crashed push's index file $x was deleted"; return 1; }; done
  verified A
}

itemrk10() { # rh7 with --expect-head: the reviewed version matches when compared, then another writer moves HEAD before
             # the conditional write (a damaged HEAD, then a missing one with --expect-head absent): exit 3
             # head_changed, nothing written, and HEAD is still the other writer's
  needhooks || return 1
  echo two > A/two && expect 0 $B push A || return 1
  s3 get HEAD > racer.head || { fail "reading HEAD failed"; return 1; }
  local how v rc
  for how in garbage missing; do
    case $how in garbage) sethead garbage || return 1;; missing) s3 delete HEAD || return 1;; esac
    $B --json repair-head > dry.json 2> /dev/null; v=$(jget dry.json head_validator)
    [ -n "$v" ] || { fail "with HEAD $how: no head_validator"; return 1; }
    [ $how = missing ] && [ "$v" != absent ] && { fail "with no HEAD, head_validator is $v"; return 1; }
    SBCLOUD_TEST_HOOK=repair-before-cas:$PWD/racer.head $SBH --json repair-head --apply --expect-head "$v" > rh.json 2> rh.err; rc=$?
    [ $rc = 3 ] && [ "$(jget rh.json error)" = head_changed ] && [ "$(jget rh.json stale_reason)" = moved ] && [ "$(jget rh.json applied)" = False ] \
      || { tail -n 3 rh.err; fail "with HEAD $how, --expect-head matched, then HEAD moved: exit $rc, $(head -c 200 rh.json)"; return 1; }
    same_head racer.head || { fail "with HEAD $how, the repair overwrote the other writer's HEAD"; return 1; }
  done
}

itemrk1() { # repair-head --apply needs the volume's lease: a credential the store won't let write it (simulated) is
            # refused, exit 1, saying who may run it, HEAD untouched; the dry run needs no lease
  needhooks || return 1
  echo garbage > bad.head && s3 put HEAD bad.head || return 1
  SBCLOUD_TEST_LEASE_REFUSED=1 $SBH repair-head > out.txt 2> err.txt; [ $? = 0 ] || { fail "the dry run needed the lease"; return 1; }
  SBCLOUD_TEST_LEASE_REFUSED=1 $SBH repair-head --apply > out.txt 2> err.txt; local rc=$?
  [ $rc = 1 ] && grep -q "owner or the hub" err.txt || { fail "--apply without the lease exited $rc, wanted 1 naming the owner or hub"; return 1; }
  cmp -s bad.head <(s3 get HEAD) || { fail "HEAD was written"; return 1; }
}

itemrk2() { # --expect-head binds --apply to the reviewed HEAD, a damaged one included: the dry run's head_validator,
            # passed back, repairs it (exit 0, HEAD verifies); the same value against a healthy HEAD it matches is a
            # no-op; without --expect-head --apply warns
  echo garbage > bad.head && s3 put HEAD bad.head || return 1
  $B --json repair-head > dry.json 2> /dev/null; local v; v=$(jget dry.json head_validator)
  [ -n "$v" ] && [ "$v" != absent ] || { fail "the dry run gave no head_validator for a damaged HEAD"; return 1; }
  expect 0 $B repair-head --apply --expect-head "$v" || return 1
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify after the repair"; return 1; }
  $B --json repair-head > dry2.json 2> /dev/null; v=$(jget dry2.json head_validator)
  expect 0 $B repair-head --apply --expect-head "$v" || return 1
  echo garbage2 > bad.head && s3 put HEAD bad.head || return 1
  $B repair-head --apply > out.txt 2> err.txt || { fail "--apply without --expect-head failed"; return 1; }
  grep -q "without --expect-head" err.txt || { fail "--apply without --expect-head didn't warn"; return 1; }
}

itemrk3() { # a mismatch is refused and nothing written: the dry run reviewed one damaged HEAD, then another was
            # written; --apply --expect-head with the reviewed value exits 3 (head_changed), HEAD left as the store has it
  echo garbage1 > bad1.head && s3 put HEAD bad1.head || return 1
  $B --json repair-head > dry.json 2> /dev/null; local v rc; v=$(jget dry.json head_validator)
  echo garbage2 > bad2.head && s3 put HEAD bad2.head || return 1
  $B --json repair-head --apply --expect-head "$v" > ap.json 2> /dev/null; rc=$?
  [ $rc = 3 ] && [ "$(jget ap.json error)" = head_changed ] && [ "$(jget ap.json stale_reason)" = moved ] || { fail "a stale --expect-head exited $rc, wanted 3 head_changed"; return 1; }
  cmp -s bad2.head <(s3 get HEAD) || { fail "HEAD was written"; return 1; }
}

itemrk4() { # absent: with no HEAD the dry run says head_validator "absent", and --expect-head absent creates HEAD (exit 0,
            # verifies); --expect-head absent while a HEAD exists exits 3, nothing written
  s3 delete HEAD || return 1
  $B --json repair-head > dry.json 2> /dev/null; [ "$(jget dry.json head_validator)" = absent ] || { fail "no HEAD, but head_validator isn't absent"; return 1; }
  expect 0 $B repair-head --apply --expect-head absent || return 1
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
  s3 get HEAD > before.head || return 1
  $B --json repair-head --apply --expect-head absent > ap.json 2> /dev/null; local rc=$?
  [ $rc = 3 ] && [ "$(jget ap.json error)" = head_changed ] || { fail "--expect-head absent with a HEAD exited $rc, wanted 3"; return 1; }
  cmp -s before.head <(s3 get HEAD) || { fail "HEAD was written"; return 1; }
}

itemrk5() { # HEAD changes after the dry run and before --apply (another repair ran): the reviewed value no longer
            # matches, exit 3, and the other repair's HEAD stays
  echo garbage > bad.head && s3 put HEAD bad.head || return 1
  $B --json repair-head > dry.json 2> /dev/null; local v rc g; v=$(jget dry.json head_validator)
  $B repair-head --apply > /dev/null 2>&1 || { fail "the other repair failed"; return 1; }
  g=$(gen_n) || return 1
  $B --json repair-head --apply --expect-head "$v" > ap.json 2> /dev/null; rc=$?
  [ $rc = 3 ] && [ "$(jget ap.json error)" = head_changed ] || { fail "a value reviewed before another repair exited $rc, wanted 3"; return 1; }
  [ "$(gen_n)" = "$g" ] || { fail "HEAD moved"; return 1; }
}

itemrk6() { # repair-head and forget can't overlap: a repair holding the lease, paused right before it writes HEAD,
            # makes a forget refuse (nothing forgotten); released, the repair finishes and HEAD verifies. One whose lease was
            # taken over meanwhile doesn't write HEAD, and takes back what it said that it was about to do
  needhooks || return 1
  pushes 3 || return 1
  local hook="$PWD/pause-rep" pid rc; rm -f "$hook".*
  echo garbage > bad.head && s3 put HEAD bad.head || return 1
  s3 get forgotten.json > fl.before 2> /dev/null
  SBCLOUD_TEST_PAUSE_REPAIR_BEFORE_CAS="$hook" $SBH repair-head --apply > rep.out 2>&1 & pid=$!
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; wait $pid; fail "the repair never reached its pause"; return 1; }
  $B forget "$SBCLOUD_NAME" --keep-last 1 --apply > fg.out 2>&1; rc=$?
  [ $rc != 0 ] && grep -q "lease" fg.out || { touch "$hook.go"; wait $pid; fail "a forget ran while a repair held the lease (exit $rc)"; return 1; }
  s3 get forgotten.json > fl.after 2> /dev/null; cmp -s fl.before fl.after || { touch "$hook.go"; wait $pid; fail "the forgotten list changed"; return 1; }
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 0 ] || { fail "the repair exited $rc"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify"; return 1; }
  rm -f "$hook".*; s3 put HEAD bad.head || return 1
  SBCLOUD_TEST_PAUSE_REPAIR_BEFORE_CAS="$hook" $SBH --json repair-head --apply > rep.json 2> /dev/null & pid=$!
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  s3 get LAST_EDIT | python3 -c 'import json,sys; sys.exit(len(json.load(sys.stdin)["next"]) != 1)' || { touch "$hook.go"; wait $pid; fail "the repair didn't say what it was about to do"; return 1; }
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock && touch "$hook.go"; wait $pid; rc=$?
  [ $rc != 0 ] && [ "$(jget rep.json error)" = lease-lost ] && [ "$(jget rep.json applied)" = False ] && cmp -s bad.head <(s3 get HEAD) && cmp -s other.lock <(s3 get prune.lock) || { s3 delete prune.lock; fail "a repair whose lease was taken over: exit $rc, $(head -c 300 rep.json)"; return 1; }
  s3 delete prune.lock; s3 get LAST_EDIT | python3 -c 'import json,sys; sys.exit(bool(json.load(sys.stdin)["next"]))' || { fail "its intent is left"; return 1; }
  expect 0 $B repair-head --apply
}

itemrk7() { # the other order: a forget holding the lease (paused after its plan) makes repair-head --apply refuse,
            # exit 1, HEAD untouched; the forget then finishes
  needhooks || return 1
  pushes 3 || return 1
  local hook="$PWD/pause-fg" pid rc; rm -f "$hook".*
  SBCLOUD_TEST_PAUSE_AFTER_PLAN="$hook" $SBH forget "$SBCLOUD_NAME" --keep-last 1 --apply > fg.out 2>&1 & pid=$!
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; wait $pid; fail "the forget never reached its pause"; return 1; }
  s3 get HEAD > before.head || { touch "$hook.go"; wait $pid; return 1; }
  $B repair-head --apply > rep.out 2>&1; rc=$?
  [ $rc = 1 ] && grep -q "lease" rep.out || { touch "$hook.go"; wait $pid; fail "repair-head --apply ran while a forget held the lease (exit $rc)"; return 1; }
  cmp -s before.head <(s3 get HEAD) || { touch "$hook.go"; wait $pid; fail "HEAD was written"; return 1; }
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 0 ] || { fail "the forget exited $rc"; return 1; }
}

itemrk8() { # a base registered while a forget runs is kept: the forget, paused after its plan, would remove HEAD~1;
            # meanwhile HEAD~1 is pulled into another folder (its base); released, the forget keeps that snapshot (its
            # file stays, and it isn't forgotten)
  needhooks || return 1
  pushes 3 || return 1
  local hook="$PWD/pause-fg" pid rc s1; rm -f "$hook".*
  s1=$($B --json log 2>/dev/null | python3 -c 'import json,sys;v=json.load(sys.stdin);l=v.get("log") or v.get("history") or v;print(l[1]["snapshot"] if isinstance(l[1],dict) else l[1])') || { fail "no HEAD~1"; return 1; }
  SBCLOUD_TEST_PAUSE_AFTER_PLAN="$hook" $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --apply > fg.json 2> fg.err & pid=$!
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; wait $pid; fail "the forget never reached its pause"; return 1; }
  $B pull --rev HEAD~1 --to Q > pl.out 2>&1 || { touch "$hook.go"; wait $pid; fail "the pull of HEAD~1 failed"; return 1; }
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 0 ] || { fail "the forget exited $rc"; return 1; }
  s3 get "repo/snapshots/$s1" > /dev/null 2>&1 || { fail "the newly registered base's snapshot was deleted"; return 1; }
  ! s3 get forgotten.json 2>/dev/null | python3 -c 'import json,sys;sys.exit(0 if sys.argv[1] in [t["id"] for t in json.load(sys.stdin).get("forgotten",[])] else 1)' "$s1" \
    || { fail "the newly registered base is still forgotten"; return 1; }
  logids | grep -q "$s1" || { fail "the rescued snapshot isn't in the history: $(logids)"; return 1; }
}

itemrk9() { # the reverse: a base registered after the forget read bases/ (paused there) sees its snapshot forgotten;
            # the folder records no base (a warning; its next sync merges two-way) or the pull refuses it, and the
            # forget deletes the snapshot
  needhooks || return 1
  pushes 3 || return 1
  local hook="$PWD/pause-fg" pid rc prc; rm -f "$hook".*
  SBCLOUD_TEST_PAUSE_AFTER_BASES_REREAD="$hook" $SBH forget "$SBCLOUD_NAME" --keep-last 1 --apply > fg.out 2>&1 & pid=$!
  for _ in $(seq 1200); do [ -e "$hook.ready" ] && break; kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; wait $pid; fail "the forget never reached its pause"; return 1; }
  $B pull --rev HEAD~1 --to Q > pl.out 2>&1; prc=$?
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 0 ] || { fail "the forget exited $rc"; return 1; }
  [ $prc != 0 ] || grep -q "records no base" pl.out || { fail "the pull relied on a base being forgotten (exit $prc, no warning)"; return 1; }
}

itemrk12() { # a pull whose base is forgotten while it runs, the snapshot's file still there: the pull pauses before it records
             # its state, a forget puts the snapshot on the forgotten list and pauses before it deletes the file; the pull
             # goes on, and only the list says the base is going: it records no base, and says why
  needhooks || return 1
  pushes 3 || return 1
  local h1="$PWD/pause-state" h2="$PWD/pause-tomb" p1 p2 rc; rm -f "$h1".* "$h2".*
  SBCLOUD_TEST_PAUSE_BEFORE_SET_STATE="$h1" $SBH pull --rev HEAD~1 --to Q > pl.out 2>&1 & p1=$!
  waitpause "$h1" $p1 || { kill $p1 2>/dev/null; wait $p1; fail "the pull never paused"; return 1; }
  SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT_DELETES="$h2" $SBH forget "$SBCLOUD_NAME" --keep-last 1 --apply > fg.out 2>&1 & p2=$!
  waitpause "$h2" $p2 || { kill $p2 2>/dev/null; touch "$h1.go"; wait; fail "the forget never paused: $(tail -n 2 fg.out)"; return 1; }
  touch "$h1.go"; wait $p1; rc=$?
  touch "$h2.go"; wait $p2
  [ $rc = 0 ] && grep -q "it was removed from history meanwhile" pl.out || { fail "the pull (exit $rc) recorded a base being forgotten: $(tail -n 2 pl.out)"; return 1; }
}

# (a fence row's start: x pushed by setup; a 200000-byte file pushed, removed and pushed again, its version forgotten;
#  then the same bytes put back in A/big, so a push may deduplicate against what was forgotten)
fenceprep() {
  head -c 200000 /dev/urandom > big.bytes && cp big.bytes A/big && expect 0 $B push A || return 1
  rm A/big && expect 0 $B push A || return 1
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  cp big.bytes A/big
}
# (HEAD verifies in full (repair-head's head_found.state is "ok", not only its exit code) and a new client's pull of it
#  is byte-identical to folder $1)
verified() {
  $B --json repair-head > rh.json 2> /dev/null
  [ "$(jget rh.json head_found.state)" = ok ] || { fail "HEAD fails full verification: $(head -c 300 rh.json)"; return 1; }
  freshpull "$1"
}
# (wait for pause $1 of process $2)
waitpause() { for _ in $(seq 1200); do [ -e "$1.ready" ] && return 0; kill -0 $2 2>/dev/null || break; sleep 0.1; done; [ -e "$1.ready" ]; }

itemrf1() { # a push that loaded HEAD's index files publishes while a prune that replaces them waits before moving HEAD:
            # the push publishes (exit 0), the prune then loses its compare-and-swap and deletes nothing (exit 3), and
            # HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  fenceprep || return 1
  local hp="$PWD/pause-push" hq="$PWD/pause-prune" pp pq rc; rm -f "$hp".* "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_INDEX="$hp" $SBH push A > push.out 2>&1 & pp=$!
  waitpause "$hp" $pp || { kill $pp 2>/dev/null; wait $pp; fail "the push never paused"; return 1; }
  SBCLOUD_TEST_PAUSE_BEFORE_PACK_DELETES="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> /dev/null & pq=$!
  waitpause "$hq" $pq || { touch "$hp.go"; wait $pp; kill $pq 2>/dev/null; wait $pq; fail "the prune never paused"; return 1; }
  touch "$hp.go"; wait $pp; rc=$?
  [ $rc = 0 ] || { touch "$hq.go"; wait $pq; fail "the push exited $rc, wanted 0"; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget pr.json prune_result.index_files_deleted)" = 0 ] || { fail "the prune exited $rc, deleted $(jget pr.json prune_result.index_files_deleted) index files: wanted 3 and none"; return 1; }
  verified A
}

itemrf2() { # the other order: a push loaded HEAD's index files, then a prune replaced them and finished; the push must refuse
            # (exit 3, HEAD as the prune left it); pushed again, it publishes, and HEAD verifies and pulls byte for byte
  needhooks || return 1
  fenceprep || return 1
  local hp="$PWD/pause-push" pp rc g; rm -f "$hp".*
  SBCLOUD_TEST_PAUSE_BEFORE_INDEX="$hp" $SBH push A > push.out 2>&1 & pp=$!
  waitpause "$hp" $pp || { kill $pp 2>/dev/null; wait $pp; fail "the push never paused"; return 1; }
  aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> /dev/null || { touch "$hp.go"; wait $pp; fail "the prune failed"; return 1; }
  [ "$(jget pr.json prune_result.head_index_updated)" = True ] || { touch "$hp.go"; wait $pp; fail "the prune didn't replace index files: the case isn't exercised"; return 1; }
  g=$(gen_n) || { touch "$hp.go"; wait $pp; return 1; }
  touch "$hp.go"; wait $pp; rc=$?
  [ $rc = 3 ] || { fail "the push exited $rc, wanted 3 (what it loaded was replaced)"; return 1; }
  [ "$(gen_n)" = "$g" ] || { fail "HEAD moved"; return 1; }
  expect 0 $B push A || return 1
  verified A
}

itemrf3() { # a push about to move HEAD while a prune has won its compare-and-swap and not yet deleted the replaced index
            # files: the push must refuse (exit 3), never publish them again; the prune then finishes, and the next push
            # publishes; HEAD verifies and pulls byte for byte
  needhooks || return 1
  fenceprep || return 1
  local hp="$PWD/pause-push" hq="$PWD/pause-prune" pp pq rc; rm -f "$hp".* "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hp" $SBH push A > push.out 2>&1 & pp=$!
  waitpause "$hp" $pp || { kill $pp 2>/dev/null; wait $pp; fail "the push never paused"; return 1; }
  SBCLOUD_TEST_PAUSE_AFTER_HEAD_REWRITE="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> /dev/null & pq=$!
  waitpause "$hq" $pq || { touch "$hp.go"; wait $pp; kill $pq 2>/dev/null; wait $pq; fail "the prune never paused"; return 1; }
  touch "$hp.go"; wait $pp; rc=$?
  [ $rc = 3 ] || { touch "$hq.go"; wait $pq; fail "the push exited $rc, wanted 3 (HEAD no longer names what it loaded)"; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 0 ] || { fail "the prune exited $rc"; return 1; }
  expect 0 $B push A || return 1
  verified A
}

itemrf4() { # a push that STARTS after a prune won its compare-and-swap, before the replaced index files are deleted: it
            # loads only HEAD's list, so it never uses or names a replaced file; it publishes (exit 0), the prune
            # deletes them, and HEAD verifies and pulls byte for byte
  needhooks || return 1
  fenceprep || return 1
  local hq="$PWD/pause-prune" pq rc; rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_HEAD_REWRITE="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> /dev/null & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune never paused"; return 1; }
  $B push A > push.out 2>&1; rc=$?
  [ $rc = 0 ] || { touch "$hq.go"; wait $pq; fail "the push after the prune's compare-and-swap exited $rc"; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 0 ] || { fail "the prune exited $rc"; return 1; }
  [ "$(jget pr.json prune_result.index_files_deleted)" -ge 1 ] || { fail "the prune deleted no index file: the case isn't exercised"; return 1; }
  verified A
}

itemrf5() { # review's schedule on this build: an interrupted push (its saved state from before the prune); a prune wins its
            # compare-and-swap and waits before its deletes; then the resumed push, and an ordinary push of the
            # reintroduced bytes, both publish; the prune deletes; HEAD verifies and pulls byte for byte
  needhooks || return 1
  fenceprep || return 1
  local hq="$PWD/pause-prune" pq rc
  head -c 12000000 /dev/urandom > A/big2; packs > pb.txt || return 1
  interrupted 2 || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_HEAD_REWRITE="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> /dev/null & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune never paused"; return 1; }
  echo unrelated > A/unrelated
  $B push A > push1.out 2>&1; rc=$?
  [ $rc = 0 ] || { touch "$hq.go"; wait $pq; fail "the resumed push exited $rc"; return 1; }
  echo more > A/more
  $B push A > push2.out 2>&1; rc=$?
  [ $rc = 0 ] || { touch "$hq.go"; wait $pq; fail "the ordinary push exited $rc"; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 0 ] || [ $rc = 3 ] || { fail "the prune exited $rc"; return 1; }
  verified A
}

itemow1() { # an older CLI's push (the build hosts run today) while a prune waits before moving HEAD: the push publishes,
            # the prune loses its compare-and-swap and deletes nothing, and HEAD verifies and pulls byte for byte
  needhooks || return 1
  [ -x "${SB_OLD:-}" ] || { echo "(ow1) skipped: SB_OLD names no older build"; return 77; }
  fenceprep || return 1
  local hq="$PWD/pause-prune" pq rc; rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_PACK_DELETES="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> /dev/null & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune never paused"; return 1; }
  $SB_OLD push A > push.out 2>&1; rc=$?
  [ $rc = 0 ] || { touch "$hq.go"; wait $pq; fail "the older push exited $rc"; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget pr.json prune_result.index_files_deleted)" = 0 ] || { fail "the prune exited $rc and deleted $(jget pr.json prune_result.index_files_deleted) index files: wanted 3 and none"; return 1; }
  verified A
}

itemow2() { # an older CLI's push after a prune finished: it publishes, and HEAD verifies and pulls byte for byte
  needhooks || return 1
  [ -x "${SB_OLD:-}" ] || { echo "(ow2) skipped: SB_OLD names no older build"; return 77; }
  fenceprep || return 1
  aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> /dev/null || { fail "the prune failed"; return 1; }
  $SB_OLD push A > push.out 2>&1 || { fail "the older push failed"; return 1; }
  verified A
}

# a read that fails doesn't mean "it isn't there": each command, with its 1st, 2nd, 3rd... read of a pack failing once (by a client
# whose cache can't be used), stops with an error about that read, HEAD unchanged, and gives no other reason. The one exception: a
# push's backup that can't read one of the folders of its base down to S reads the files again, and ends as it does without the failure
# (the folders for them, and in hm the home of that client; HEAD and TRASH are kept to go back to)
readsfail_start() {
  local hm="$PWD/hm" n
  mkdir -p A/p/q && echo side > A/p/side && echo f > A/p/q/f && echo z > A/z && expect 0 $B push A && expect 0 $B rm x && rm A/x && expect 0 $B sync A && echo newer > A/x && expect 0 $B push A || return 1
  mkdir -p "$hm" && chmod 700 "$hm" && HOME="$hm" expect 0 $B pull --to G && expect 0 $B rm z && HOME="$hm" expect 0 $B pull --to V || return 1
  for n in S E M Z; do HOME="$hm" expect 0 $B pull p/q --to $n || return 1; done
  # (S has a new file, E no change, M only a new mode, and Z is empty now; V, the whole volume, lacks a file, and HEAD's snapshot is an rm's,
  #  which has no summary, so its files are counted. G has a new file and the version before that)
  echo mine > S/mine; echo mine > G/mine; chmod 600 M/f; rm Z/f V/p/side; cp -a G G.was && rm -rf "$hm/.cache/rustic" && : > "$hm/.cache/rustic" && s3 get HEAD > head.was && s3 get TRASH > trash.was || return 1
}
# (what $1 leaves. HEAD's files: contents, sizes, times and modes; for the sync that brings something, its folder's too. And how many
#  versions HEAD's history has, and the files' names in the one before)
files() { rm -rf got; expect 0 $B pull --to got && listing got | grep -v '^\. ' && ls -lR got && if [ "$1" = "sync G" ]; then listing G | grep -v '^\. '; fi; }
left() { files "$1" && logids | wc -w && $B ls -r --rev HEAD~1; }
# (all as it was before $1)
before() {
  s3 put HEAD head.was && s3 put TRASH trash.was && rm -rf h1 P && cp -a "$PWD/hm" h1 || return 1
  if [ "$1" = "sync G" ]; then find G -mindepth 1 -delete && cp -a G.was/. G/; fi
}
# (diff's default is the folder it runs in. $CACHE: the folder for the client's cache, on a disk that is full)
sbh() { ( [ "$1" != diff ] || cd V; [ -z "${CACHE:-}" ] || export XDG_CACHE_HOME=$CACHE; exec "$SBH" "$@" ); }
# (what a pull brought)
pulled() { listing P | grep -v '^\. '; }
# $@: the commands
readsfail() {
  needhooks && readsfail_start || return 1
  local how n rc hit good moved
  for how; do
    before "$how" && HOME="$PWD/h1" sbh $how > lk.good 2> lk.err; rc=$?
    [ $rc = $([ "$how" = "restore x" ] && echo 1 || echo 0) ] || { fail "$how exited $rc: $(tail -n 2 lk.err)"; return 1; }
    left "$how" > want.txt && files "$how" > want.f || { cat want.txt; return 1; }
    [[ $how != pull* ]] || pulled > want.txt
    # (with a cache that works, all is the same)
    if [[ $how =~ ^(push|sync|status|pull) ]]; then
      before "$how" && rm h1/.cache/rustic && HOME="$PWD/h1" expect 0 $SBH $how && [ -d h1/.cache/rustic ] || return 1
      case $how in status*) cp out.txt now.txt && cp lk.good want.txt ;; pull*) pulled > now.txt ;; *) left "$how" > now.txt ;; esac
      cmp -s want.txt now.txt || { fail "$how, with and without a cache: $(diff now.txt want.txt)"; return 1; }
    fi
    hit=0; good=0
    for n in $(seq 200); do
      before "$how" || return 1
      HOME="$PWD/h1" SBCLOUD_TEST_FAIL_READ=${KIND:-any}@$n sbh $how > lk.out 2> lk.err; rc=$?
      grep -q "^(test: a read of" lk.err || break
      hit=$((hit + 1))
      if [ $rc != 0 ]; then
        # (HEAD unchanged; or a sync says that HEAD has its merge, and the folder not all of it: the next one brings the rest)
        moved=0; cmp -s head.was <(s3 get HEAD) || { moved=1; [ "$how" = "sync G" ] && grep -q "HEAD has the merge" lk.err && { ! grep -q "nothing in it was overwritten" lk.err || cmp -s <(listing G.was) <(listing G); }; } ||
          { fail "$how, read $n failing, exited $rc and moved HEAD: $(tail -n 2 lk.err)"; return 1; }
        [ $rc = 1 ] && grep -Eq "injected read failure|couldn't read snapshot" lk.err || { fail "$how, read $n failing, exited $rc and doesn't say so: $(cat lk.err)"; return 1; }
        # (and the same command works after it)
        case "${KIND:-}$moved $how" in "snapshot0 push"*|"snapshot0 sync"*|*"1 "*)
          # (after a merge that came to the folder only in part, it can store one more version, with the same files)
          HOME="$PWD/h1" expect 0 $SBH $how && if [ $moved = 1 ]; then files "$how" > now.txt && cmp -s want.f now.txt; else left "$how" > now.txt && cmp -s want.txt now.txt; fi ||
            { fail "$how again, after read $n failed: $(diff want.txt now.txt)"; return 1; } ;;
        esac
        continue
      fi
      good=$((good + 1))
      [ "$how" != "restore x" ] || { fail "$how, read $n failing, ended with 0, though x is in HEAD"; return 1; }
      case $how in
        log*|diff|*--plan) cmp -s lk.good lk.out || { fail "$how, read $n failing, says: $(cat lk.out)"; return 1; } ;;
        status*) [ "$(grep -o "^  [-+M] /.*\|; some files deleted" lk.good)" = "$(grep -o "^  [-+M] /.*\|; some files deleted" lk.out)" ] || { fail "$how, read $n failing, says: $(cat lk.out)"; return 1; } ;;
        pull*) pulled > now.txt; cmp -s want.txt now.txt || { fail "$how, read $n failing, exited 0, and brought: $(diff want.txt now.txt)"; return 1; } ;;
        *) left "$how" > now.txt && cmp -s want.txt now.txt || { fail "$how, read $n failing, exited 0, and HEAD isn't what it should be: $(diff want.txt now.txt)"; return 1; } ;;
      esac
    done
    [ $hit -ge 1 ] && [ $n -lt 200 ] || { fail "$how: only $hit reads failed, or it never ended"; return 1; }
    # (the folders the backup of a push, or of a sync with changes, opens in its base: 4 down to p/q; d too for the whole volume; only the
    #  topmost for Z, which is empty. --fast-sync: a failed read of its shortcut (4 more) proves nothing, and isn't one of the comparison that is made then.
    #  G: the 5, and the base's topmost for the pull after the merge, which reads every file in the folder when it can't have that.
    #  A snapshot file: a push that failed isn't built on, so HEAD's is looked at first, by a sync again before its merge, with the folder's
    #  version, and its merge's before it is brought to the folder; and that look reads it a second time, another way, when it can't at first)
    case ${KIND:-}$how in "push S"|"sync S"|"sync M") n=4 ;; "sync V"|"push V") n=5 ;; --fast*) n=9 ;; "push Z") n=1 ;; "sync G") n=6 ;;
      "snapshotsync G") n=4 ;; "snapshotsync G --plan") n=3 ;; snapshotsync*) n=2 ;; snapshotpush*) n=1 ;; *) n=0 ;; esac
    [ $good = $n ] || { fail "$how ended with 0 after $good different failed reads, not $n"; return 1; }
    echo "($ITEM) $how: each of its $hit reads failed once, $good of them made up for"
    before "$how" || return 1
  done
}
itemlk1() { readsfail "push S" "push Z" "sync S"; }
itemlk2() { readsfail "sync E" "sync M" "rm p/side" "restore x" "status S" "log x" "log none"; }
itemlk3() { readsfail "status V" "sync V" "--fast-sync sync V" "push V --plan" "push S --plan" "pull --to P"; }
itemlk5() { # and a read of a snapshot file: HEAD never moves to a version without its parent, where its history would end
  KIND=snapshot readsfail "push V" "push V --force" "push S" "sync V" "sync S" "sync G" "status V" "push V --plan" "sync G --plan" diff "log none" "pull --to P" || return 1
  # (as it was: a volume's first push has no parent, and the second one has that; so has a push after the history before HEAD was removed)
  export SBCLOUD_NAME=$SBCLOUD_NAME-n; mkdir F && echo 1 > F/one && expect 0 $B init && expect 0 $B push F && [ "$(logids | wc -w)" = 1 ] || { fail "a first push: $(logids)"; return 1; }
  echo 2 > F/two && expect 0 $B push F && [ "$(logids | wc -w)" = 2 ] && [ "$($B ls -r --rev HEAD~1 | grep -c .)" = 1 ] || { fail "a second push: $(logids)"; return 1; }
  expect 0 aged 3d $SBH forget "$SBCLOUD_NAME" --keep-last 1 --apply && [ "$(logids | wc -w)" = 1 ] || { fail "forget left $(logids): $(cat out.txt err.txt)"; return 1; }
  echo 3 > F/three && expect 0 $B push F && [ "$(logids | wc -w)" = 2 ] && [ "$($B ls -r --rev HEAD~1 | grep -c .)" = 2 ] || { fail "a push after a forget: $(logids)"; return 1; }
}
# the client's disk is full: its cache can't be written. All is as with one, and with a read failing after that as well: the same again, or an
# error with HEAD unchanged. Needs passwordless sudo (else skipped)
fulldisk() {
  sudo -n true 2> /dev/null || { echo "($ITEM) skipped: no passwordless sudo"; return 77; }
  local rc CACHE="$PWD/full"
  mkdir full && sudo -n mount -t tmpfs -o size=256k,mode=700,uid=$(id -u) tmpfs full || return 1
  dd if=/dev/zero of=full/rest bs=4k 2> dd.err; mkdir full/rustic
  if grep -q "No space" dd.err && ! echo x 2> /dev/null > full/rustic/x; then
    readsfail "push V" "sync G" "status V" "pull --to P"; rc=$?
  else fail "the disk isn't full"; rc=1; fi
  sudo -n umount full; return $rc
}
itemlk7() { fulldisk; }
itemlk8() { KIND=snapshot fulldisk; }
itemlk9() { # diff without arguments compares with the folder's own version: where a pull from a path didn't finish that isn't known, and
            # it says so, rather than show what the last push changed. (A folder never synced here has none: HEAD~1 then)
  needhooks || return 1
  echo more > A/more && expect 0 $B push A && mkdir N || return 1
  (cd N && $B diff) > out.txt 2> err.txt && grep -q "1 change" out.txt && grep -q "+ /more" out.txt || { fail "in a folder never synced here: $(cat out.txt err.txt)"; return 1; }
  local how; for how in RESTORE=panic RECORD=1; do
    rm -rf S; env SBCLOUD_TEST_FAIL_$how $SBH pull d --to S > out.txt 2> err.txt && { fail "the pull ended with 0"; return 1; }
    mkdir -p S; (cd S && $B diff) > out.txt 2> err.txt; [ $? = 1 ] && [ ! -s out.txt ] && grep -q "pull" err.txt || { fail "after a pull that didn't finish ($how): $(cat out.txt err.txt)"; return 1; }
  done
}
# what a command writes from before it moves HEAD to after it (the note, HEAD, the folder's record), stopped at every step, or with the disk
# full from that step on: the next command knows its own version, and nobody else's
# $1: push (the whole volume), first (its first push), path (a folder pulled from a path), merge. V: the folder, mine: its new file;
# in A, whose pushes are somebody else's, z is there and V has removed it. h: the home of V's client, kept in h.was
note_start() {
  how=$1; rm -rf h/* h/.sb-cloud h.was V V.was; mkdir -p h h.was && chmod 700 h; export XDG_CACHE_HOME="$PWD/cache"
  case $how in
    first) export SBCLOUD_NAME=$SBCLOUD_NAME-n; expect 0 $B init && mkdir V && echo 1 > V/one || return 1; again="push V" ;;
    path) HOME="$PWD/h" expect 0 $B pull d --to V || return 1; again="push V" ;;
    *) HOME="$PWD/h" expect 0 $B pull --to V && rm -f V/z || return 1; again="push V" ;;
  esac
  [ $how != merge ] || { rm -rf T && expect 0 $B pull --to T && echo theirs > T/theirs-$RANDOM && expect 0 $B push T || return 1; again="sync V"; }
  echo mine > V/mine; cp -a h/. h.was/ && cp -a V V.was && { s3 get HEAD > head.was 2> /dev/null || rm -f head.was; }
  versions=$([ -f head.was ] && logids | wc -w || echo 0)
}
note_back() { # all as it was before the command
  if [ -f head.was ]; then s3 put HEAD head.was; else s3 delete HEAD; for k in $(s3 list repo/snapshots/); do s3 delete $k; done; fi || return 1
  # (inplace: V stays the same folder)
  [ -n "${inplace:-}" ] && find V -mindepth 1 -delete || rm -rf V
  rm -rf h/* h/.sb-cloud got && cp -a h.was/. h/ && mkdir -p V && cp -a V.was/. V/
}
moved() { if [ -f head.was ]; then ! cmp -s head.was <(s3 get HEAD); else s3 get HEAD > /dev/null 2>&1; fi; }
v() { HOME="$PWD/h" $SBH "$@"; }
# (the same command again. A volume's first version that is stored and that no HEAD names is a HEAD problem: repair-head takes it)
onwards() {
  [ $how = first ] && ! moved && [ "$(nsnaps)" -gt 0 ] || { expect 0 v $again; return; }
  expect 5 v $again && expect 0 v repair-head --apply --snapshot "$(s3 list repo/snapshots/ | sed 's#.*/##; s# .*##')" && expect 0 v sync V || { cat out.txt; fail "$how, $where: after repair-head"; }
}
note_done() { # HEAD and V's folder are the same, all of it is there, and the note is gone. $1: the most versions HEAD's history may have
  local at=.; [ $how != path ] || at=d
  rm -rf got; expect 0 $B pull --to got && [ -z "$(diff -r got/$at V)" ] && [ -f V/mine ] || { fail "$how, $where: HEAD and the folder differ: $(diff -r got/$at V)"; return 1; }
  [ $how != merge ] || ls V/theirs-* > /dev/null || { fail "$how, $where: theirs is missing"; return 1; }
  [ -z "$(ls h/.sb-cloud/*.publishing* 2> /dev/null)" ] || { fail "$how, $where: $(ls h/.sb-cloud) is left"; return 1; }
  [ $(($(logids | wc -w) - versions)) -le $1 ] || { fail "$how, $where: $(logids | wc -w) versions, $versions before"; return 1; }
  v --json status V > st.json && { [ "$(jget st.json base)$(jget st.json prefix)" != "" ]; } && ! grep -q "HEAD has moved" st.json || { cat st.json; fail "$how, $where: status"; return 1; }
}
killed() { # $1: killed at every step: the same command again ends well, and stores nothing twice once HEAD has it
  needhooks || return 1
  local how again versions where n was
  note_start $1 || return 1; was=0
  for n in $(seq 40); do
    note_back || return 1
    where="stopped at $n"; SBCLOUD_TEST_STEP=stop@$n v $again > nt.out 2> nt.err; [ $? != 0 ] || break
    grep -q "^(test: stop at" nt.err || { fail "$how, $where: $(cat nt.err)"; return 1; }
    where="$where ($(grep -o "the step.*" nt.err | tr -d ')'))"
    if moved; then
      was=$((was + 1)); expect 0 v status V || return 1
      [ $how = merge ] || ! grep -q "HEAD has moved" out.txt || { cat out.txt; fail "$how, $where: status takes HEAD for somebody else's"; return 1; }
      expect 0 v $again && note_done $([ $how = merge ] && echo 2 || echo 1) || return 1
    # (after repair-head, a folder with no record yet is merged with HEAD, though both are the same: one more version)
    else onwards && note_done $([ $how = first ] && echo 2 || echo 1) || return 1; fi
  done
  [ $n -ge 9 ] && [ $n -lt 40 ] && [ $was -ge 5 ] || { fail "$how: only $n steps, $was of them after HEAD had moved"; return 1; }
  echo "($ITEM) $how: stopped at each of $((n - 1)) steps, $was of them after HEAD had moved"
}
itemnt1() { killed push; }
itemnt2() { killed path; }
itemnt3() { killed merge; }
itemnt4() { killed first; }
noroom() { # $1: no room from every step on, for bytes or for files: HEAD moves only when that is noted. The same command again, still without
            # room, never takes HEAD for somebody else's, and with room ends well. Needs passwordless sudo (else skipped)
  needhooks || return 1
  sudo -n true 2> /dev/null || { echo "($ITEM) skipped: no passwordless sudo"; return 77; }
  local rc; mkdir h && sudo -n mount -t tmpfs -o size=2m,nr_inodes=400,mode=700,uid=$(id -u) tmpfs h || return 1
  nofill $1; rc=$?; sudo -n umount h; return $rc
}
nofill() {
  local how again versions where n kind rc full pending
  for kind in fill inodes; do
    note_start $1 || return 1; full=0; pending=0
    for n in $(seq 40); do
      note_back || return 1
      where="$kind at $n"; SBCLOUD_TEST_STEP=$kind@$n:$PWD/h/rest v --json $again > nt.out 2> nt.err; rc=$?
      grep -q "^(test: $kind at" nt.err || break
      where="$where ($(grep -o "the step.*" nt.err | head -1 | tr -d ')'))"
      if [ $rc = 0 ]; then
        moved || { fail "$how, $where: exit 0, and HEAD is as it was"; return 1; }
        [ -z "$(jget nt.out record_pending)" ] || { pending=$((pending + 1)); grep -q "no room to record it" nt.err || { fail "$how, $where: $(cat nt.err)"; return 1; }; }
      else
        full=$((full + 1))
        # (the first version of a volume, stored with no HEAD, would need a person)
        [ $how != first ] || [ "$(nsnaps)" = 0 ] || { fail "$how, $where: a version is stored, and HEAD isn't there"; return 1; }
        [ $rc = 1 ] && [ "$(jget nt.out error)" = disk-full ] || { fail "$how, $where: exit $rc: $(cat nt.out nt.err)"; return 1; }
        ! moved || { [ $how = merge ] && grep -q "HEAD has the merge" nt.err; } || { fail "$how, $where: exit $rc, and HEAD moved: $(cat nt.err)"; return 1; }
      fi
      s3 get HEAD > head.now 2> /dev/null; v --json $again > nt.out 2> nt.err; rc=$?
      [ $rc = 0 ] || { [ $rc = 1 ] && [ "$(jget nt.out error)" = disk-full ] && { [ $how = merge ] || cmp -s head.now <(s3 get HEAD 2> /dev/null); }; } || { fail "$how, $where, again without room: exit $rc: $(cat nt.out nt.err)"; return 1; }
      rm -f h/rest*; onwards && note_done $([ $how = merge ] && echo 3 || echo 1) || return 1
    done
    [ $n -ge 9 ] && [ $n -lt 40 ] && [ $full -ge 1 ] && { [ $how = merge ] || [ $pending -ge 1 ]; } || { fail "$how, $kind: $n steps, $full without room, $pending pending"; return 1; }
    echo "($ITEM) $how, $kind: no room from each of $((n - 1)) steps on, $full times an error, $pending times noted only"
  done
}
itemnt5() { noroom push; }
itemnt6() { noroom path; }
itemnt7() { noroom merge; }
itemnt8() { noroom first; }
theirs() { # $1: killed at every step, and then somebody else pushes: their HEAD is never taken for one's own, whatever the note says, and nothing
            # of theirs is undone
  needhooks || return 1
  local how again versions where n
  note_start $1 || return 1
  for n in $(seq 40); do
    note_back || return 1
    where="stopped at $n"; SBCLOUD_TEST_STEP=stop@$n v $again > nt.out 2> nt.err; [ $? != 0 ] || break
    # (counted before that push: whether HEAD had V's version)
    moved && echo 1 > z.back || echo 0 > z.back
    # (z, which V has removed, is put back once that is in HEAD, by somebody else)
    rm -rf T; expect 0 $B pull --to T && echo z > T/z && echo new > T/new && expect 0 $B push T || return 1
    expect 3 v push V && expect 0 v sync V && [ -f V/new ] && [ -f V/mine ] || { fail "$how, $where, then somebody's push: $(ls V)"; return 1; }
    [ $(cat z.back) = $([ -f V/z ] && echo 1 || echo 0) ] || { fail "$how, $where: z, put back after it was removed ($(cat z.back)): $(ls V)"; return 1; }
    rm -rf got; expect 0 $B pull --to got && [ -z "$(diff -r got V)" ] || { fail "$how, $where: HEAD and the folder differ: $(diff -r got V)"; return 1; }
  done
  [ $n -ge 9 ] && [ $n -lt 40 ] || { fail "$how: only $n steps"; return 1; }
  echo "($ITEM) $how: stopped at each of $((n - 1)) steps, and somebody pushed"
}
itemnt9() { theirs push; }
itemnt10() { theirs merge; }
v_entry() { # V's entry must have a stamp. $1: older, it is taken out, as an older client leaves the entry
  python3 -I -c 'import json,sys
p,how=sys.argv[1:]; s=json.load(open(p)); e=next(e for k,e in s.items() if k.endswith("/V")); assert "stamp" in e
if how == "older": del e["stamp"]
open(p,"w").write(json.dumps(s))' h/.sb-cloud/$SBCLOUD_NAME.json $1; }
v_base() { v --json status V > st.json && jget st.json base; }
stopat() { # everything as it was before, and V's command $2... is killed at the step $1. (The number that was right the last time is tried first)
  local w=$1 n; shift
  for n in ${stopn:-} $(seq 40); do
    note_back && { [ -z "${entry:-}" ] || v_entry $entry; } && ! SBCLOUD_TEST_STEP=stop@$n v "$@" > nt.out 2> nt.err || return 1
    ! grep -q "the step $w" nt.err || { stopn=$n; return 0; }
  done
  fail "$* never got to the step $w: $(cat nt.err)"
}
# (a push killed when HEAD has just moved: not recorded, and the note is there, and kept aside. $1: older, the folder's entry is an older client's)
unrecorded() {
  entry=${1:-} stopat "HEAD moved" push V || return 1
  rm -rf kept; mkdir kept && cp h/.sb-cloud/*.publishing kept/ || { fail "no note is left: $(ls h/.sb-cloud; cat nt.err)"; return 1; }
  id=$(headsnap); [ "$(v_base)" = "$id" ] || { fail "status, HEAD moved and not recorded: $(jget st.json base)"; return 1; }
}
renote() { # changes V's note by the Python statement $1 (the note is n), with the sum that belongs to it
  python3 -I -c 'import hashlib,json,os,sys,glob
p=glob.glob("h/.sb-cloud/*.publishing")[0]; n=json.loads(open(p,"rb").read().split(b"\n",1)[1]); exec(sys.argv[1])
b=json.dumps(n).encode(); open(p,"wb").write(hashlib.sha256(b).hexdigest().encode()+b"\n"+b)' "$1"; }
notes() { rm -f h/.sb-cloud/*.publishing; cp kept/* h/.sb-cloud/; }
itemnt11() { # a note says nothing of another version, of another folder in its place, or once the folder's entry was written again
  needhooks || return 1
  local how again versions id n
  note_start push && unrecorded || return 1
  # (with one digit of the version's id another, or with another folder in its place, it says nothing)
  renote 'pass' && [ "$(v_base)" = "$id" ] || { fail "a note written by the row doesn't count"; return 1; }
  renote 'i=n["snapshot"]; n["snapshot"]=i[:-1]+("0" if i[-1]!="0" else "1")'
  [ "$(v_base)" != "$id" ] || { fail "a note of another version counts"; return 1; }
  # (nor a damaged one, and that is said. Its sum shows it: also with one letter of it another)
  for how in cut empty other nosum letter fifo; do
    notes; n=$(ls h/.sb-cloud/*.publishing)
    case $how in cut) head -c 100 kept/* > "$n" ;; empty) : > "$n" ;; other) echo '{"dir": 1}' > "$n" ;; nosum) tail -n +2 kept/* > "$n" ;; letter) sed 's/"generation"/"generatiom"/' kept/* > "$n" ;; fifo) rm "$n"; mkfifo "$n" ;; esac
    expect 0 timeout 60 env HOME="$PWD/h" $SBH status V && grep -q "noted.*is damaged, so it isn't gone by" err.txt && [ "$(v_base)" != "$id" ] && expect 3 v push V && grep -q "is damaged, so it isn't gone by" err.txt && [ ! -e "$n" ] || { cat out.txt err.txt; fail "a note that is $how"; return 1; }
  done
  how=push; notes; mv V V.old && cp -a V.old V && [ "$(v_base)" != "$id" ] || { fail "a note of another folder counts"; return 1; }
  # (one made anew with the same inode's number: a filesystem gives that out again)
  renote 'n["is"][0]=os.stat("V").st_ino'
  [ "$(v_base)" != "$id" ] || { fail "a note of a folder that was made anew counts"; return 1; }
  cp kept/* h/.sb-cloud/; rm -r V && mv V.old V && [ "$(v_base)" = "$id" ] || { fail "the note of this folder doesn't count"; return 1; }
  # (an older client doesn't know the note, and leaves no stamp in the entry it writes, here for the very same version)
  v_entry older && [ "$(v_base)" != "$id" ] && expect 3 v push V || { fail "a note counts, though an older client wrote the folder's entry since"; return 1; }
  # (and a push of a folder whose entry is an older client's gives it a stamp first)
  unrecorded older && v_entry older && [ "$(v_base)" != "$id" ] || { fail "a note counts, though older clients wrote the entry before and since"; return 1; }
  # (a pull of the version before, that doesn't finish: its older files don't go over HEAD's as changes)
  unrecorded || return 1
  SBCLOUD_TEST_FAIL_RECORD=1 v pull --rev HEAD~1 --delete --to V > out.txt 2> err.txt && return 1
  [ -f V/z ] && [ ! -f V/mine ] || { fail "an unfinished pull brought nothing: $(ls V h/.sb-cloud; cat err.txt)"; return 1; }
  [ "$(v_base)" != "$id" ] && expect 0 v sync V && [ "$(cat V/mine)" = mine ] && [ "$($B cat mine)" = mine ] || { fail "older files over HEAD's, after a pull that didn't finish: $(ls V)"; return 1; }
  # (the folder is brought to another version, and then the note is there once more)
  unrecorded && rm -rf T && expect 0 $B pull --to T && echo later > T/later && expect 0 $B push T && expect 0 v pull --delete --to V && [ -f V/later ] || return 1
  [ -z "$(ls h/.sb-cloud/*.publishing* 2> /dev/null)" ] || { fail "a pull leaves the note: $(ls h/.sb-cloud)"; return 1; }
  cp kept/* h/.sb-cloud/; [ "$(v_base)" = "$(headsnap)" ] || { fail "an old note counts, though the folder was pulled since"; return 1; }
  expect 0 v push V && rm -rf got && expect 0 $B pull --to got && [ -f got/later ] && [ -z "$(diff -r got V)" ] || { fail "a push after that: $(diff -r got V)"; return 1; }
}
itemnt12() { # versions were removed from the history since the kill, somebody else having put a file back that V had removed: V's version is known as
             # HEAD's parent, or the sync stops and says what to do, and never takes that file out again. And another volume's pull into V
  needhooks || return 1
  local how again versions id n name k
  for n in parent older cut; do
    note_start push && unrecorded || return 1
    if [ $n = cut ]; then
      # (HEAD's version names no parent: a client from before the check of that made it, when it couldn't read its parent's file)
      rm -rf T hm; mkdir -p hm/.cache && chmod 700 hm && : > hm/.cache/rustic && XDG_CACHE_HOME="$PWD/hm/.cache" HOME="$PWD/hm" expect 0 $B pull --to T && echo z > T/z && cp -a hm hm.was && s3 get HEAD > t.was || return 1
      for k in $(seq 8); do
        rm -rf hm; cp -a hm.was hm && s3 put HEAD t.was || return 1
        XDG_CACHE_HOME="$PWD/hm/.cache" HOME="$PWD/hm" SBCLOUD_TEST_OLD_CLIENT=1 SBCLOUD_TEST_FAIL_READ=snapshot@$k $SBH push T > out.txt 2> err.txt; [ "$(logids | wc -w)" != 1 ] || break
      done
      [ "$(logids | wc -w)" = 1 ] || { fail "no version without a parent"; return 1; }
    else
      rm -rf T; expect 0 $B pull --to T && echo z > T/z && expect 0 $B push T || return 1
      [ $n = parent ] || { echo more > T/more && expect 0 $B push T || return 1; }
      # (the versions of the pushes that the row undid are there too, more than HEAD's own)
      expect 0 aged 3d $SBH forget "$SBCLOUD_NAME" --keep-last 1 --allow-orphaned-history --apply && ! logids | grep -q "$id" && ! s3 get "repo/snapshots/$id" > /dev/null 2>&1 || { fail "forget left $(logids), and V's version"; return 1; }
    fi
    if [ $n = parent ]; then expect 0 v sync V; else
      s3 get HEAD > head.now; listing V > v.now
      for how in "sync V" "push V" "status V" "push V --keep-both"; do
        expect 1 v $how && grep -q "can't be told.*sb-cloud pull --to NEW" err.txt && cmp -s head.now <(s3 get HEAD) && cmp -s v.now <(listing V) || { cat err.txt; fail "$how, with V's version gone from the history"; return 1; }
      done
      # (what it says to do; and a folder without a note, or whose note is void, isn't stopped)
      rm -rf NEW; expect 0 v pull --to NEW && [ -f NEW/z ] && expect 0 $B sync A && [ -f A/mine ] || { fail "what the error says, or another folder"; return 1; }
      cp h/.sb-cloud/$SBCLOUD_NAME.json st.now; v_entry older && expect 0 v status V && cp st.now h/.sb-cloud/$SBCLOUD_NAME.json || { fail "a void note stops the folder"; return 1; }
      # (a pull and a push --force don't go by what the folder last matched)
      rm -rf h.now; cp -a h h.now; expect 0 v pull --delete --to V
    fi && [ -f V/z ] && [ "$($B cat z)" = z ] || { fail "($n) z, put back by somebody, is gone again: $(ls V)"; return 1; }
    [ $n = parent ] || { rm -rf h/.sb-cloud && cp -a h.now/.sb-cloud h/ && expect 0 v push V --force; } || return 1
  done
  # (another volume's folder has V's place since: that one's files aren't changes of this)
  note_start push && unrecorded && name=$SBCLOUD_NAME && export SBCLOUD_NAME=$name-o && mkdir O && echo o > O/o && expect 0 $B init && expect 0 $B push O && expect 0 v pull --to V || return 1
  export SBCLOUD_NAME=$name; for how in "status V" "push V" "sync V"; do expect 1 v $how && grep -q "can't be told.*another volume was pulled" err.txt || break; done
  [ "$how" = "sync V" ] && [ -f V/o ] && [ -f V/mine ] || { cat out.txt err.txt; fail "a note counts, though another volume was pulled into the folder"; return 1; }
  # (which folders another volume has can't be read)
  note_start push && unrecorded && echo x > h/.sb-cloud/other.json && expect 0 v status V && grep -q "noted.*other.json is damaged; fix or remove it" err.txt && [ "$(v_base)" != "$id" ] || { cat err.txt; fail "a note counts, though another volume's folders can't be read"; return 1; }
}
itemnt13() { # HEAD was repaired since the kill: an older version was taken, under a new generation, and V's version, which was HEAD, isn't in HEAD's
             # history. V's changes count as not pushed yet: a sync merges them, and nobody's change is lost
  needhooks || return 1
  local how again versions id n old z
  for n in short alone pushed changed; do
    # (versions enough before V's: without them, where the count of generations leads is before the first)
    [ $n = short ] || { expect 0 $B sync A && rm -f A/mine A/new && echo z > A/z && echo $n > A/older && expect 0 $B push A && echo $n-2 > A/older && expect 0 $B push A || return 1; }
    note_start push && old=$(headsnap) && unrecorded && expect 0 $B repair-head --apply --snapshot "$old" && [ "$(headsnap)" = "$old" ] || { cat out.txt err.txt; fail "($n) repair-head"; return 1; }
    if [ $n != alone ]; then
      rm -rf T; expect 0 $B pull --to T && [ -f T/z ] && [ ! -e T/mine ] && echo new > T/new && { [ $n != changed ] || echo theirs > T/z; } && expect 0 $B push T || return 1
    fi
    case $n in
      changed) # (V removed z, and somebody else changed it)
        s3 get HEAD > head.now; listing V > v.now
        expect 4 v sync V && grep -q "z" err.txt out.txt && cmp -s head.now <(s3 get HEAD) && cmp -s v.now <(listing V) || { cat out.txt err.txt; fail "($n) z, removed here and changed there"; return 1; } ;;
      short)
        s3 get HEAD > head.now; listing V > v.now
        expect 1 v sync V && grep -q "can't be told" err.txt && cmp -s head.now <(s3 get HEAD) && cmp -s v.now <(listing V) || { cat out.txt err.txt; fail "($n) a history that ends before"; return 1; } ;;
      *)
        [ $n = alone ] || expect 3 v push V || return 1
        expect 0 v sync V && [ -f V/mine ] && [ ! -e V/z ] && { [ $n = alone ] || [ -f V/new ]; } && [ "$(v_base)" != "$id" ] || { ls V; cat out.txt; fail "($n) the sync lost a change"; return 1; }
        rm -rf got; expect 0 $B pull --to got && [ -z "$(diff -r got V)" ] || { fail "($n) HEAD and the folder differ: $(diff -r got V)"; return 1; } ;;
    esac
  done
}
itemnt14() { # a pull --delete doesn't take away the files of a folder whose push was stopped before it was recorded, one of another volume or of this
             # one, at the target, above it or in it; nor while a note can't be read. The room for a note that was never written is no note
  needhooks || return 1
  local how again versions id n name=$SBCLOUD_NAME own
  # (V's first push, of a volume of its own: nothing but the note says that the folder is synced)
  note_start first && unrecorded && own=$SBCLOUD_NAME && export SBCLOUD_NAME=$name && mkdir -p V/in && echo i > V/in/i && echo unpushed > V/mine2 || return 1
  for n in "pull --to V" "pull d --to V/in" "pull d --to V" "pull --to ."; do
    expect 1 v $n --delete && grep -q "nothing was changed" err.txt && [ "$(cat V/mine2)" = unpushed ] || { cat out.txt err.txt; fail "$n --delete over a folder of another volume"; return 1; }
    expect 1 v $n --delete --plan && grep -q "nothing was changed" err.txt || { cat out.txt err.txt; fail "$n --delete --plan"; return 1; }
  done
  # (into a folder beside it there is nothing in the way; and a note that can't be read or is damaged refuses, with its name)
  mkdir W && echo w > W/w && expect 0 v pull --delete --to W && echo w > W/w || return 1
  n=$(ls h/.sb-cloud/*.publishing); : > "$n.x"; mv "$n.x" "$n"; expect 1 v pull --delete --to W && grep -qF "$n is damaged" err.txt && [ -f W/w ] || { cat err.txt; fail "a damaged note of another folder"; return 1; }
  mv "$n" "$n-tmp" && expect 0 v pull --delete --to W && [ ! -f W/w ] || { fail "the room for a note is taken for one"; return 1; }
  # (the way on from "can't be told", with a note alone; and not with a path of the volume into the folder of all of it)
  rm -rf h/.sb-cloud V W; export SBCLOUD_NAME=$name-b; note_start first && unrecorded && expect 1 v pull d --delete --to V && echo x > h/.sb-cloud/other.json && expect 1 v sync V && rm h/.sb-cloud/other.json && expect 0 v pull --delete --to V && [ ! -f V/z ] || { cat out.txt err.txt; fail "pull --delete into a folder with a note alone"; return 1; }
  export SBCLOUD_NAME=$name
  # (this volume's: a path's folder in the target that has no record yet)
  rm -rf h/.sb-cloud V && mkdir -p h P && expect 0 v pull d --to P/V && echo mine > P/V/mine && python3 -I -c 'import glob, json
p = glob.glob("h/.sb-cloud/*.json"); [open(f, "w").write("{}") for f in p]' || return 1
  for n in $(seq 40); do rm -rf h/.sb-cloud/*.publishing*; SBCLOUD_TEST_STEP=stop@$n v push P/V --force > nt.out 2> nt.err; ls h/.sb-cloud/*.publishing > /dev/null 2>&1 && break; done
  echo unpushed > P/V/mine2; expect 1 v pull --delete --to P && [ -f P/V/mine2 ] || { cat nt.err out.txt err.txt; fail "a folder of this volume in the target"; return 1; }
}
itemnt15() { # the note is of the folder that was read: with another in its place meanwhile HEAD isn't moved, or, just after that look, the note isn't of
             # the other one. And a push that can't be recorded is only done when its folder is still there
  needhooks || return 1
  local how again versions id n rc
  note_start push || return 1; s3 get HEAD > head.now
  SBCLOUD_TEST_MKDIR_RACE=noted:$PWD/V expect 1 v push V && grep -q "nothing was pushed" err.txt && cmp -s head.now <(s3 get HEAD) || { cat err.txt; fail "a folder that was replaced before the note"; return 1; }
  rm -rf V.moved; note_back || return 1
  for n in $(seq 40); do
    rm -rf V.moved; note_back || return 1
    SBCLOUD_TEST_MKDIR_RACE=noting:$PWD/V SBCLOUD_TEST_STEP=stop@$n v push V > nt.out 2> nt.err; ! grep -q "step HEAD moved" nt.err || break
  done
  id=$(headsnap); [ -d V.moved ] && [ "$(v_base)" != "$id" ] || { cat nt.err; fail "the note is of the folder that was put in the place"; return 1; }
  rm -rf V && mv V.moved V && [ "$(v_base)" = "$id" ] && expect 0 v sync V && [ -f V/mine ] || { fail "back in its place, the folder's note doesn't count"; return 1; }
  # (replaced once HEAD has moved, and then there is no room to record that)
  sudo -n true 2> /dev/null || { echo "(nt15) a part skipped: no passwordless sudo"; return 78; }
  rm -rf h; mkdir h && sudo -n mount -t tmpfs -o size=2m,nr_inodes=400,mode=700,uid=$(id -u) tmpfs h || return 1
  note_start push && for n in $(seq 40); do
    rm -rf V.moved h/rest*; note_back || break
    SBCLOUD_TEST_MKDIR_RACE=pushed:$PWD/V SBCLOUD_TEST_STEP=fill@$n:$PWD/h/rest v --json push V > nt.out 2> nt.err; rc=$?; ! moved || ! grep -q "step register" nt.err || break
  done
  rm -f h/rest*; sudo -n umount h
  [ $rc = 1 ] && [ -d V.moved ] && [ -z "$(jget nt.out record_pending)" ] || { cat nt.out nt.err; fail "a push whose folder was replaced, with no room to say so: exit $rc"; return 1; }
}
itemnt16() { # a note that says another path of the volume than its push had is damaged; and another volume's pull makes it void whatever the clock says
  needhooks || return 1
  local how again versions id n name
  mkdir A/e && echo e > A/e/k && expect 0 $B push A && note_start path || return 1
  stopat "HEAD moved" push V || return 1
  expect 0 v --json push V --plan && [ "$(jget out.txt prefix)" = d ] && sed -i 's/"prefix":"d"/"prefix":"e"/' h/.sb-cloud/*.publishing && grep -q '"prefix":"e"' h/.sb-cloud/*.publishing || return 1
  v --json push V --plan > out.txt 2> err.txt; [ "$(jget out.txt prefix)" != e ] && grep -q "is damaged" err.txt || { cat out.txt err.txt; fail "a note of /e is gone by, and V is /d"; return 1; }
  note_start push && unrecorded && name=$SBCLOUD_NAME && export SBCLOUD_NAME=$name-o && mkdir O && echo o > O/o && expect 0 $B init && expect 0 $B push O || return 1
  SBCLOUD_TEST_CLOCK_OFFSET_MS=-60000 expect 0 v pull --to V && export SBCLOUD_NAME=$name && expect 1 v push V && grep -q "can't be told.*another volume was pulled" err.txt || { fail "a note counts, though another volume was pulled into the folder, with the clock set back"; return 1; }
}
putback() { rm -rf T; expect 0 $B pull --to T && echo z > T/z && expect 0 $B push T; }
stands() { # $1: a sync of V stops, with these words, and nothing is changed
  s3 get HEAD > head.now; listing V > v.now
  expect 1 v sync V && grep -q "$1" err.txt && cmp -s head.now <(s3 get HEAD) && cmp -s v.now <(listing V) || { cat out.txt err.txt; fail "$where: the sync goes on"; return 1; }
}
settled() { # then it goes on, and what somebody put back stays
  expect 0 v sync V && [ -f V/z ] && [ -f V/mine ] && [ "$($B cat z)" = z ] || { fail "$where: z, put back by somebody, is gone again: $(ls V)"; return 1; }
}
itemnt17() { # what stands against a note and can pass stops the sync, and the note stays: then nothing that others have put back is taken out. (The
             # folder is away, another volume's folders or the note can't be read, a pull that was refused)
  needhooks || return 1
  local how again versions id n where p
  where="the folder was away"; note_start push && unrecorded && mv V V.away && mkdir V && expect 1 v sync V --fail-on-empty && rmdir V && mv V.away V && putback && settled || return 1
  where="another volume's state"; note_start push && unrecorded && putback && echo x > h/.sb-cloud/other.json && stands "other.json is damaged; fix or remove it.*Run it again" && expect 1 v push V --keep-both && expect 0 v status V && grep -q "isn't gone by" err.txt && [ -f h/.sb-cloud/other.json ] && rm h/.sb-cloud/other.json && settled || return 1
  if [ "$(id -u)" != 0 ]; then
    where="the note"; note_start push && unrecorded && putback && p=$(ls h/.sb-cloud/*.publishing) && chmod 000 "$p" && stands "Run it again" && expect 0 v status V && grep -q "isn't gone by" err.txt && [ -f "$p" ] && chmod 600 "$p" && settled || return 1
  fi
  # (a version that HEAD never had is of no weight, whatever can't be read)
  where="never published"; note_start push || return 1
  stopat "move HEAD" push V || return 1
  ! moved && [ -n "$(ls h/.sb-cloud/*.publishing)" ] && echo x > h/.sb-cloud/other.json && putback && expect 0 v sync V && [ ! -f V/z ] && [ -f V/mine ] || { cat out.txt err.txt; fail "$where: $(ls V)"; return 1; }
  # (B's files in V: a z like the one that V removed is B's, and the sync doesn't take it out)
  where="another volume's z"; note_start push && unrecorded && export SBCLOUD_NAME=$SBCLOUD_NAME-o && mkdir -p O && cp -p A/z O/z && expect 0 $B init && expect 0 $B push O && expect 0 v pull --to V && export SBCLOUD_NAME=${SBCLOUD_NAME%-o} && [ -f V/z ] && stands "can't be told" && [ -f V/z ] || return 1
  # (a pull that had begun to write its files, and stopped with another folder in the place: V comes back with older files, and they are no changes)
  where="a pull that began"; note_start push && rm -f h/.sb-cloud/*.json h.was/.sb-cloud/*.json && echo v2 > V/x && cp -p V/x V.was/x || return 1
  stopat "HEAD moved" push V --force || return 1
  [ "$(v_base)" = "$(headsnap)" ] && echo x > h/.sb-cloud/other.json || { fail "$where: the note doesn't count"; return 1; }
  SBCLOUD_TEST_MKDIR_RACE=filled:$PWD/V v pull --rev HEAD~1 --to V > out.txt 2> err.txt && return 1
  rm h/.sb-cloud/other.json && [ -d V.moved ] && rm -rf V && mv V.moved V && [ "$(cat V/x)" = AAAA ] || { cat err.txt; fail "$where: V has $(cat V/x)"; return 1; }
  v sync V > out.txt 2> err.txt; [ "$($B cat x)" = v2 ] || { cat out.txt err.txt; fail "$where: older files over HEAD's"; return 1; }
  # (one that had begun, over a record from before the push, and was killed: nothing is taken out by that record.
  #  HEAD needs z before it for V to have removed it)
  where="a pull that was killed"; putback && note_start push && unrecorded && putback && echo x > h/.sb-cloud/other.json && SBCLOUD_TEST_FAIL_APPLY=panic expect_fail v pull --to V && rm h/.sb-cloud/other.json || return 1
  grep -q SBCLOUD_TEST_FAIL_APPLY err.txt && [ ! -e V/z ] && [ -z "$(ls h/.sb-cloud/*.publishing 2> /dev/null)" ] || { cat err.txt; fail "$where: it didn't get so far"; return 1; }
  v sync V > out.txt 2> err.txt; [ "$($B cat z)" = z ] || { cat out.txt err.txt; fail "$where: z, put back by somebody, is gone again"; return 1; }
  # (a pull and a push --force go on: they don't go by what the folder last matched)
  where="pull and push --force"; for n in "pull --delete --to V" "push V --force"; do note_start push && unrecorded && p=$(ls h/.sb-cloud/*.publishing) && echo x > "$p" && expect 0 v $n && [ ! -e "$p" ] || return 1; done
  # (it couldn't be read when the note was written: what came since can't be told, and it isn't "again" that helps)
  where="unread when it was noted"; note_start push && echo x > h/.sb-cloud/other.json && cp h/.sb-cloud/other.json h.was/.sb-cloud/ || return 1
  stopat "HEAD moved" push V || return 1
  putback && rm h/.sb-cloud/other.json && stands "can't be told.*sb-cloud pull --to NEW" || return 1
  # (HEAD's history can't tell; a pull into the folder is refused, and one into a path's folder; the folder is as it was, and so is what is known of it)
  for how in whole path; do
    where="$how, a pull that was refused"; if [ $how = whole ]; then note_start push; else note_start path; fi || return 1
    stopat "HEAD moved" push V || return 1
    id=$(headsnap); putback && echo "more $how" > T/d/more && expect 0 $B push T && expect 0 aged 3d $SBH forget "$SBCLOUD_NAME" --keep-last 1 --allow-orphaned-history --apply || return 1
    p="pull --to V"; [ $how = whole ] || p="pull d --to V"
    stands "can't be told" && SBCLOUD_TEST_FREE_BYTES=0 expect 1 v $p --rev HEAD && stands "can't be told" || return 1
    [ $how = path ] || { SBCLOUD_TEST_FREE_BYTES=0 expect 1 v pull d --to V && stands "can't be told"; } || return 1
  done
  # (a push --force that loses HEAD: what couldn't be told before still can't be)
  where="a push --force that lost HEAD"; note_start push && unrecorded && putback && echo more > T/more && expect 0 $B push T && expect 0 aged 3d $SBH forget "$SBCLOUD_NAME" --keep-last 1 --allow-orphaned-history --apply || return 1
  rm -f lost.*; SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/lost" v push V --force > nt.out 2> nt.err & n=$!
  waitpause "$PWD/lost" $n || { kill $n 2> /dev/null; wait $n; fail "the push never got to its pause"; return 1; }
  echo again > T/more && expect 0 $B push T; touch lost.go; wait $n; [ $? = 3 ] || { cat nt.err; fail "the push didn't lose HEAD"; return 1; }
  stands "can't be told"
}
itemnt18() { # `disk-full` in --json for a pull that finds too little room before it begins, with nothing changed, and never for what a file's name says
  needhooks || return 1
  expect 0 $B pull --to F && listing F > f.was && head -c 100000 /dev/urandom > A/big && expect 0 $B push A || return 1
  for how in "pull --to N" "pull --to F" "sync F"; do
    SBCLOUD_TEST_FREE_BYTES=0 expect 1 $SBH --json $how && [ "$(jget out.txt error)" = disk-full ] && [ -n "$(jget out.txt too_big)" ] && [ ! -e N ] && cmp -s f.was <(listing F) || { cat out.txt err.txt; fail "$how without room"; return 1; }
  done
  # (and the room for a note is given back by a push that is refused before it uploads)
  head -c 5000 /dev/urandom > A/large; expect_fail $B push A --skip-larger-than 4000 --fail-on-skip && [ -z "$(ls ~/.sb-cloud/$SBCLOUD_NAME.*.publishing* 2> /dev/null)" ] || { ls ~/.sb-cloud; fail "a refused push leaves the room for its note"; return 1; }
  expect_fail $B --json push "none (os error 28)" --plan && [ "$(jget out.txt error)" != disk-full ] || { cat out.txt; fail "a file's name makes it disk-full"; return 1; }
}
order() { # $1: a trace. The calls that count, one letter each: r, V's file `mine` is read; w, a file in V is written, or takes its place; s, syncfs of V's
          # filesystem; m, of one in V; n, the note takes its place; R, the record does; o, V's filesystem is opened for syncfs, and one opened
          # after the first `w` is `late`, not `s` (it may not be told of what failed before)
  python3 -I - "$1" "$PWD/V" <<'EOF'
import re, sys
t, v = sys.argv[1:]; out = ""; good = set(); begun = {}
for l in open(t, errors="replace"):
    # (a call that another thread's came in between is on two lines)
    pid, half = l.split(" ")[0], l.find(" <unfinished ...>")
    if half >= 0:
        # (a close counts from its first line: another thread's open may have the number again before the second)
        if shut := re.match(r"\d+ +close\((\d+)", l): good.discard(shut[1])
        else: begun[pid] = l[:half]
        continue
    if again := re.match(r"\d+ +<\.\.\. \w+ resumed>(.*)", l): l = begun.pop(pid, pid) + again[1]
    call = re.match(r"\d+ +(\w+)\(", l)
    if not call or "= -1" in l: continue
    call = call[1]
    if call.startswith("open") or call == "close":
        fd = (re.search(r"= (\d+)<", l) if call != "close" else re.search(r"close\((\d+)", l)); fd = fd and fd[1]
        if call != "close" and "w" not in out and "O_PATH" not in l: good.add(fd)
        else: good.discard(fd)
        if call == "openat" and re.search(r'/V>, "\.", ', l): out += "o"
    elif call == "syncfs": out += "m" if "<" + v + "/mnt" in l else "s" if re.search(r"\((\d+)", l)[1] in good else "late"
    elif call.startswith("rename"):
        to = re.findall(r'"([^"]*)"', l)[-1]
        out += "n" if to.endswith(".publishing") else "R" if re.search(r"/\.sb-cloud/[^/]*\.json$", to) else "w" if re.search(r"/V(/|>)", l) else ""
    elif "write" in call and "<" + v + "/" in l.split(",")[0]: out += "w"
    elif "read" in call and "/mine>" in l or "/mnt/" in l and "read" in call: out += "r"
print(re.sub(r"(.)\1+", r"\1", out))
EOF
}
traced() { HOME="$PWD/h" strace -f -y -e trace=openat,close,syncfs,rename,renameat,renameat2,linkat,read,pread64,readv,write,pwrite64 -o st.txt $B "$@" > out.txt 2> err.txt; }
itemnt19() { # what a version has of the folder's files is on the disk before a note or a record says that the folder has that version: a push has read
             # them by then, a pull and a merge have written them. When that fails, nothing is recorded. (The order of the calls; no power is cut)
  needhooks || return 1
  local how again versions o f part=0
  if command -v strace > /dev/null; then
    note_start push && traced push V && o=$(order st.txt) && [[ $o =~ o.*r[^n]*s[^r]*n.*R ]] || { cat err.txt; fail "a push: $o"; return 1; }
    traced push V && o=$(order st.txt) && [[ ! $o =~ s ]] || { cat err.txt; fail "a push with nothing new: $o"; return 1; }
    rm -f h/.sb-cloud/*.json; traced push V --force && grep -q "nothing to push" out.txt && o=$(order st.txt) && [[ $o =~ s.*R ]] || { cat out.txt err.txt; fail "a folder that is HEAD's already, and wasn't recorded: $o"; return 1; }
    rm -rf T; expect 0 $B pull --to T && echo t > T/theirs && expect 0 $B push T && traced sync V && o=$(order st.txt) && [ -f V/theirs ] && [[ $o =~ o.*w[^s]*s[^s]*R$ ]] || { cat out.txt err.txt; fail "a pull: $o"; return 1; }
    echo t2 > T/theirs && expect 0 $B push T && echo mine2 > V/mine && traced sync V && o=$(order st.txt) && [ "$(cat V/theirs)" = t2 ] && [[ $o =~ o.*r[^n]*s[^r]*n.*R.*w.*s[^s]*R$ ]] || { cat out.txt err.txt; fail "a merge: $o"; return 1; }
    note_start path && traced push V && o=$(order st.txt) && [[ $o =~ r[^n]*s[^r]*n.*R ]] || { cat err.txt; fail "a push of a path: $o"; return 1; }
    if sudo -n true 2> /dev/null; then
      # (another filesystem in the folder, at a place with a blank in its name)
      note_start push && mkdir "V/mnt a" && sudo -n mount -t tmpfs -o size=1m,mode=700,uid=$(id -u) tmpfs "V/mnt a" && echo m > "V/mnt a/f" && traced push V; o=$(order st.txt); sudo -n umount "V/mnt a"
      [[ $o =~ r.*sm.*n.*R ]] || { cat err.txt; fail "a push of a folder with another filesystem in it: $o"; return 1; }
    else echo "(nt19) without sudo"; part=78; fi
  else echo "(nt19) without strace"; part=78; fi
  # (it fails: HEAD, or the folder's record, stays)
  # (5, EIO: a word of its own in --json. 28, ENOSPC: for want of room, as anywhere)
  for f in "5 not-on-disk" "28 disk-full"; do
    note_start push && s3 get HEAD > head.now && SBCLOUD_TEST_FAIL_SYNCFS=${f% *} expect 1 v --json push V && [ "$(jget out.txt error)" = "${f#* }" ] && grep -q "nothing was committed.*sure that the files of .* are on the disk" err.txt \
      && cmp -s head.now <(s3 get HEAD) && [ ! -e "$(echo h/.sb-cloud/*.publishing)" ] && expect 0 v push V || { cat out.txt err.txt; fail "$f: a push whose files don't get to the disk"; return 1; }
    # (that folder isn't synced any more, though a push goes on: see ls8. Another one here)
    expect 1 v --json sync V && [ "$(jget out.txt error)" = not-on-disk ] && grep -q "Nothing was changed" err.txt && rm -rf V && expect 0 v pull --to V || { cat out.txt err.txt; fail "a sync after a push whose files didn't get to the disk"; return 1; }
    expect 0 $B sync A && echo "a $f" > A/x && expect 0 $B push A && cp h/.sb-cloud/"$SBCLOUD_NAME".json rec.was && SBCLOUD_TEST_FAIL_SYNCFS=${f% *} expect 1 v --json sync V && [ "$(jget out.txt error)" = "${f#* }" ] && grep -q "isn't recorded as synced.*into a new folder" err.txt \
      && cmp -s rec.was h/.sb-cloud/"$SBCLOUD_NAME".json && rm -rf V && expect 0 v pull --to V && [ "$(v_base)" = "$(headsnap)" ] && [ "$(cat V/x)" = "a $f" ] || { cat out.txt err.txt; fail "$f: a pull whose files don't get to the disk"; return 1; }
  done
  # (and where the folder becomes another version's without a push or a pull: it holds HEAD's files already, or its path didn't change)
  rm -f h/.sb-cloud/*.json; SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v push V --force && [ ! -e h/.sb-cloud/"$SBCLOUD_NAME".json ] && expect 0 v push V --force && [ "$(v_base)" = "$(headsnap)" ] || { cat out.txt err.txt; fail "a folder that is HEAD's already"; return 1; }
  note_start path && expect 0 v push V && expect 0 $B sync A && echo a3 > A/beside && expect 0 $B push A && expect 0 v sync V && echo a4 > A/beside && expect 0 $B push A && cp h/.sb-cloud/"$SBCLOUD_NAME".json rec.was || return 1
  # (each of the two marks the folder: taken away, for the next)
  SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v sync V && ! grep -q "into a new folder" err.txt && cmp -s rec.was h/.sb-cloud/"$SBCLOUD_NAME".json && rm h/.sb-cloud/*.not-on-disk && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v push V && cmp -s rec.was h/.sb-cloud/"$SBCLOUD_NAME".json \
    && rm h/.sb-cloud/*.not-on-disk && expect 0 v push V && ! cmp -s rec.was h/.sb-cloud/"$SBCLOUD_NAME".json || { cat out.txt err.txt; fail "a path that HEAD changed beside"; return 1; }
  # (a path's folder that its owner may not enter, or not read, is pulled into all the same: the pull gives it the rights first)
  for f in 600 300 000; do
    rm -rf N && expect 0 $B pull d --to N && echo "more $f" > A/d/more && expect 0 $B push A && chmod $f N && expect 0 $B pull d --to N && [ "$(cat N/more)" = "more $f" ] || { chmod 700 N; cat out.txt err.txt; fail "a path's folder with the mode $f"; return 1; }
  done
  return $part
}
itemnt20() { once list; }
itemnt21() { once stat; }
itemnt22() { once write; }
once() { # a storage that fails just once when a folder is recorded: a push whose version is HEAD leaves it to the next command, so it is nobody else's
             # push, and what others remove or put back stays so. A pull or a merge has changed the folder, and records no base, as does a version that was removed
  needhooks || return 1
  local where how=$1 n=0 name=$SBCLOUD_NAME bad=(SBCLOUD_TEST_NONE=1)
  # (the folder's record can't be made: the list of removed versions can't be read, the version's file not asked for, or the registration not written)
  rl_breaks() { case $how in list) printf '{"v":9}' > bad.json && s3 put forgotten.json bad.json ;; stat) bad=(SBCLOUD_TEST_FAIL_BASE_STAT=5) ;; write) bad=(SBCLOUD_TEST_FAIL_BASE_WRITE=5) ;; esac; }
  rl_mends() { bad=(SBCLOUD_TEST_NONE=1); [ $how != list ] || s3 delete forgotten.json; }
  rl_b() { env HOME="$PWD/h" "${bad[@]}" $SBH --json "$@"; }
  rl_why() { python3 -I -c 'import json; print((json.load(open("out.txt")).get("no_base") or {}).get("error", ""))'; }
  rl_pending() { expect 0 rl_b "$@" && [ "$(jget out.txt record_pending)" = True ] && [ -z "$(rl_why)" ] && grep -q "it is noted, and the next command here records it" err.txt \
    || { cat out.txt err.txt; fail "$where: $* with a record that failed"; return 1; }; }
  rl_baseless() { expect 0 rl_b "$@" && [ "$(rl_why)" = unchecked ] && [ -z "$(jget out.txt record_pending)$(rl_entry_base V)" ] && grep -q "records no base" err.txt || { cat out.txt err.txt; fail "$where: $* with a record that failed"; return 1; }; }
  rl_recorded() { expect 0 rl_b "$@" && [ -z "$(jget out.txt record_pending)$(rl_why)" ] && [ -z "$(ls h/.sb-cloud/*.publishing 2> /dev/null)" ] && rl_same || { cat out.txt err.txt; fail "$where: $* once the storage answers"; return 1; }; }
  rl_same() { [ "$(v_base)" = "$(headsnap)" ] || { cat st.json; fail "$where: the folder's base isn't HEAD"; return 1; }; }
  rl_entry_base() { python3 -I -c 'import json,sys; print(next(e for k, e in json.load(open(sys.argv[1])).items() if k.endswith("/" + sys.argv[2])).get(sys.argv[3]) or "")' h/.sb-cloud/$SBCLOUD_NAME.json $1 ${2:-base}; }
  rl_new() { rm -rf A V W h; mkdir -p A/d h; n=$((n + 1)); export SBCLOUD_NAME=$name-$n; echo a > A/a; echo z > A/z; echo d > A/d/d; expect 0 $B init && expect 0 $B push A && expect 0 rl_b pull --to V && expect 0 $B pull --to W; }
  rl_forgotten() { python3 -I -c 'import json,sys; print(json.dumps({"v": 1, "forgotten": [{"id": sys.argv[1], "after": "2099-01-01T00:00:00Z"}]}))' "$1" > fl.rm && s3 put forgotten.json fl.rm; }
  rl_others() { expect 0 $B sync W && "$@" && expect 0 $B push W; }
  # (twice in a row, at the push and at what the next one goes by; then one with nothing new)
  where="$how, a push"; rl_new && rl_breaks && echo 1 > V/1 && rl_pending push V && rl_same && [ "$(rl_entry_base V)" != "$(headsnap)" ] && echo 2 > V/2 && rl_pending push V && rl_same && rl_pending push V && [ "$(jget out.txt unchanged)" = True ] && rl_same || return 1
  rl_mends; echo 3 > V/3; rl_recorded push V && [ "$(rl_entry_base V)" = "$(headsnap)" ] || return 1
  # (nothing new, and the entry has that version already)
  where="$how, nothing new"; rl_breaks; rl_pending push V && rl_same && [ -z "$(ls h/.sb-cloud/*.publishing 2> /dev/null)" ] || return 1; rl_mends; echo 4 > V/4; rl_recorded push V || return 1
  # (others remove z after such a push: a sync takes that. Without a base it would stop, or put z back)
  where="$how, others' changes"; rl_breaks; echo 5 > V/5; rl_pending push V && rl_mends && rl_others rm W/z && echo 6 > V/6 && rl_recorded sync V && [ ! -e V/z ] && ! $B cat z > /dev/null 2>&1 && [ "$($B cat 6)" = 6 ] || { ls V; fail "$where: not merged as from its base"; return 1; }
  # (nothing new, but the entry has an older version: V took out y as somebody else did. What is put back then isn't taken out by that older one)
  where="$how, nothing new, older entry"; rl_others cp -p V/a W/y && rl_recorded sync V && rl_others rm W/y && rm V/y && touch -r W V && rl_breaks && rl_pending push V --force && rl_same && [ "$(rl_entry_base V)" != "$(headsnap)" ] || return 1
  rl_mends; rl_others cp -p W/a W/y && rl_recorded sync V && [ -e V/y ] && $B cat y > /dev/null 2>&1 || { fail "$where: y, put back by somebody, is gone again"; return 1; }
  # (a pull into the folder, which has HEAD's files then and records no base; and what somebody puts back stays)
  where="$how, a pull"; rl_others rm W/y && rl_breaks && rl_baseless pull --to V --delete && [ ! -e V/y ] && rl_mends && rl_others cp -p W/a W/y && rl_recorded sync V && [ -e V/y ] && $B cat y > /dev/null 2>&1 || { ls V; fail "$where: y, put back by somebody, is gone again"; return 1; }
  # (the merge as well: the next sync merges two-way)
  where="$how, a merge"; echo 7 > V/7; rl_others cp W/a W/8 && rl_breaks && rl_baseless sync V && [ -e V/8 ] && rl_mends && rl_recorded sync V && [ -e V/7 ] && [ -e V/8 ] || return 1
  # (what doesn't go by the note goes on while the storage still fails)
  where="$how, a pull after it"; rl_breaks; echo 9 > V/9; rl_pending push V && rl_baseless pull --to V && rl_mends && rl_recorded sync V || return 1
  # (and one that is killed there: what is known of the folder is from before that push then, and what was put back since isn't taken out by it)
  where="$how, a pull after it that was killed"; rm V/y && rl_breaks && rl_pending push V && rl_mends && rl_others cp -p W/a W/y && rl_breaks && SBCLOUD_TEST_FAIL_APPLY=panic expect_fail rl_b pull --to V && grep -q SBCLOUD_TEST_FAIL_APPLY err.txt && rl_mends || { cat out.txt err.txt; fail "$where: it didn't get so far"; return 1; }
  rl_b sync V > out.txt 2> err.txt; $B cat y > /dev/null 2>&1 || { cat out.txt err.txt; fail "$where: y, put back by somebody, is gone again"; return 1; }
  expect 0 rl_b pull --to V && rl_same || return 1
  where="$how, --force after it"; rl_breaks; echo 10 > V/10; rl_pending push V && echo 11 > V/11 && rl_pending push V --force && rl_mends && echo 12 > V/12 && rl_recorded push V || return 1
  # (a pull that is recorded ends the note)
  where="$how, a pull ends it"; rl_breaks; echo 15 > V/15; rl_pending push V && [ -n "$(ls h/.sb-cloud/*.publishing)" ] && rl_mends && rl_recorded pull --to V && [ "$(rl_entry_base V)" = "$(headsnap)" ] || return 1
  # (a version that is removed while the note waits is no base any more, also while the storage still fails: the push is as of a folder without one)
  where="$how, removed since"; rl_breaks; echo 16 > V/16; rl_pending push V || return 1; [ $how != list ] || rl_mends
  rl_forgotten "$(headsnap)" && echo 17 > V/17 && expect 3 rl_b push V && [ "$(rl_why)" = removed ] && [ -z "$(jget out.txt record_pending)$(rl_entry_base V)" ] && rl_mends && { [ $how = list ] || s3 delete forgotten.json; } && rl_recorded sync V \
    || { cat out.txt err.txt; fail "$where: the push goes by a version that was removed"; return 1; }
  # (another folder in its place has none of it)
  where="$how, another folder"; rl_breaks; echo 13 > V/13; rl_pending push V && rl_mends && mv V V.old && cp -a V.old V && echo x > V/x && expect 3 rl_b push V && rm -rf V V.old || { cat out.txt err.txt; fail "$where"; return 1; }
  # (its copy there, when the files moved to another disk, say: a sync of it doesn't go by the version from before that push either, by which y, put back by
  #  somebody, would be taken out again)
  where="$how, its copy, synced"; expect 0 rl_b pull --to V && rl_others cp -p W/a W/y && rl_recorded sync V && cp -p W/y y.keep && rl_breaks && rm V/y && rl_pending push V && rl_mends && rl_others cp -p y.keep W/y && mv V V.old && cp -a V.old V \
    && expect 0 rl_b status V && [ -z "$(jget out.txt base)" ] && expect 0 rl_b sync V && [ -e V/y ] && $B cat y > /dev/null 2>&1 && rl_same && rm -rf V.old || { cat out.txt err.txt; ls V; fail "$where: y, put back by somebody, is gone again"; return 1; }
  # (and once the folder that was pushed is back in its place, its note counts still)
  where="$how, back in its place"; rl_breaks; echo 18 > V/18; rl_pending push V && rl_mends && mv V V.own && cp -a V.own V && echo x > V/x && expect 3 rl_b push V && expect 0 rl_b status V && rm -rf V && mv V.own V && echo 19 > V/19 && rl_recorded push V \
    || { cat out.txt err.txt; fail "$where"; return 1; }
  rm -rf V
  # (a path's folder: with changes, with nothing new, and with nothing new there while HEAD moved elsewhere)
  where="$how, a path"; expect 0 rl_b pull d --to V && rl_breaks && echo 1 > V/1 && rl_pending push V && echo 2 > V/2 && rl_pending push V && rl_pending push V && rl_mends && expect 0 $B rm a && rl_breaks && rl_pending push V && rl_mends && echo 3 > V/3 \
    && expect 0 rl_b push V && [ -z "$(jget out.txt record_pending)$(rl_why)" ] && [ "$(rl_entry_base V prefix_base)" = "$(headsnap)" ] && [ "$($B cat d/3)" = 3 ] || { cat out.txt err.txt; fail "$where: its base"; return 1; }
  # (a copy of it is as one whose pull didn't finish)
  rl_breaks; echo 4 > V/4; rl_pending push V && rl_mends && mv V V.own && cp -a V.own V && echo x > V/x && expect 1 rl_b push V && expect 1 rl_b sync V && ! $B cat d/x > /dev/null 2>&1 && rm -rf V && mv V.own V && echo 5 > V/5 && expect 0 rl_b push V \
    && [ -z "$(jget out.txt record_pending)$(rl_why)" ] && [ "$($B cat d/5)" = 5 ] || { cat out.txt err.txt; fail "$where: its copy"; return 1; }
  # (removed while the push records it: no base, not by the note either)
  [ $how = stat ] || return 0
  where="removed meanwhile"; rl_new || return 1
  echo 1 > V/1; rm -f rm.*; HOME="$PWD/h" SBCLOUD_TEST_PAUSE_BEFORE_SET_STATE="$PWD/rm" $SBH --json push V > out.txt 2> err.txt & n=$!
  waitpause "$PWD/rm" $n || { kill $n 2> /dev/null; wait $n; fail "$where: the push never got to its pause"; return 1; }
  rl_forgotten "$(headsnap)"; touch rm.go; wait $n
  [ $? = 0 ] && [ "$(rl_why)" = removed ] && [ -z "$(jget out.txt record_pending)$(rl_entry_base V)" ] || { cat out.txt err.txt; fail "$where: what the push says"; return 1; }
  s3 delete forgotten.json; echo 2 > V/2; expect 3 rl_b push V || { cat out.txt err.txt; fail "$where: the next push goes by a base that was removed"; return 1; }
}
itemnt23() { second steps ""; }
itemnt24() { second steps d/; }
itemnt25() { second commands; }
itemnt26() { second relay "" && second late; }
itemnt27() { second relay d/; }
itemnt28() { second place; }
itemnt29() { second place_empty; }
itemnt30() { second place_pull; }
itemnt31() { second place_gone; }
second() { # after a push whose record failed, one that doesn't get to HEAD, or of which nobody knows. The folder's entry has the version from before the first: by that
              # one, y, which the first took out and somebody has put back since, would be taken out again. So the folder has another base then, or none
  needhooks || return 1
  local sub="" n=0 s k c first old last where bad=(SBCLOUD_TEST_NONE=1) name=$SBCLOUD_NAME kept=0 lost=0
  af_v() { env HOME="$PWD/h" "${bad[@]}" $SBH --json "$@"; }
  af_new() { sub=$1; rm -rf A V V.own W h/* h/.sb-cloud; mkdir -p A/d h; chmod 700 h; n=$((n + 1)); export SBCLOUD_NAME=$name-$n; echo a > A/a; echo d > A/d/d; echo y > A/${sub}y; cp -p A/${sub}y y.keep; expect 0 $B init && expect 0 $B push A && expect 0 af_v pull ${sub%/} --to V && expect 0 $B pull --to W; }
  # (something new in V, under a name of its own: with no base, two versions of one file would stop the sync)
  af_edit() { last=n$RANDOM$RANDOM; echo $last > V/$last; }
  # the first: y is out in HEAD, the folder's entry has the version from before that, and a note says so
  af_first() { old=$(af_base); bad=(SBCLOUD_TEST_FAIL_BASE_${1:-STAT}=5); rm V/y && expect 0 af_v push V && [ "$(jget out.txt record_pending)" = True ] && first=$(headsnap) && [ "$first" != "$old" ] || { cat out.txt err.txt; fail "$where: the first push"; return 1; }; }
  af_others() { expect 0 $B sync W && echo o > W/o$RANDOM$RANDOM && expect 0 $B push W; }
  af_base() { if af_v status V > st.json 2> st.err; then jget st.json base; elif [ -z "$sub" ] || ! grep -q "its pull didn't finish" st.err; then echo unknown; fi; }
  af_is() { [ "$(af_base)" = "$1" ] || { cat st.json st.err; fail "$where: the folder's base isn't ${1:-none}"; return 1; }; }
  # a command that is killed just before it moves HEAD
  af_killed() { af_edit; SBCLOUD_TEST_STEP="stop@move HEAD" af_v "$@" > out.txt 2> err.txt; grep -q "step move HEAD" err.txt || { cat out.txt err.txt; fail "$where: $* wasn't killed there"; return 1; }; }
  # one through the relay (KIND: w, v no write of HEAD, a: HEAD moves and the answer is lost)
  af_lost() { local kind=$1 rc; shift; af_edit; dropper 1 $kind 0 || return 1; SBCLOUD_CREDS=$PWD/drop.creds af_v "$@" > out.txt 2> err.txt; rc=$?; kill $DROPPER; wait $DROPPER 2> /dev/null
    [ $rc = 1 ] && [ "$(grep -c "w dropped" dropper.seen)" = 1 ] || { cat out.txt err.txt dropper.seen; fail "$where: exit $rc, wanted 1 at the write of HEAD"; return 1; }; }
  # somebody puts y back, and V is pushed, and synced. (A path's folder without a base is as one whose pull didn't finish)
  af_after() { local base rc; bad=(SBCLOUD_TEST_NONE=1); expect 0 $B sync W && cp -p y.keep W/${sub}y && expect 0 $B push W && base=$(af_base) || return 1
    af_v push V > out.txt 2> err.txt; rc=$?; if [ -n "$sub" ] && [ -z "$base" ]; then
      [ $rc = 1 ] && expect 1 af_v sync V && $B cat ${sub}y > /dev/null 2>&1 && expect 0 af_v pull ${sub%/} --to V || { cat out.txt err.txt; fail "$where: a push ($rc) and a sync, before a pull"; return 1; }
    elif [ $rc != 3 ]; then cat out.txt err.txt; fail "$where: a push after that: exit $rc"; return 1; fi
    # (nor is one with changes of its own merged: it takes HEAD's)
    if [ -n "$sub" ] && [ -n "$base" ]; then af_v sync V > out.txt 2> err.txt; [ $? = 0 ] || { [ "$(jget out.txt error)" = both-changed ] && expect 0 af_v pull ${sub%/} --to V --delete && last=; } || { cat out.txt err.txt; fail "$where: a sync"; return 1; }; fi
    expect 0 af_v sync V && [ -e V/y ] && $B cat ${sub}y > /dev/null 2>&1 || { cat out.txt err.txt; ls V; fail "$where: y, put back by somebody, is gone again"; return 1; }
    [ -z "$last" ] || [ "$($B cat ${sub}$last)" = "$last" ] || { fail "$where: V's own file isn't in HEAD"; return 1; }
    [ -z "$(ls h/.sb-cloud/*.publishing 2> /dev/null)" ] && af_is "$(headsnap)"; }
  # V's disk is away, and an empty folder is there; and the disk is back
  af_away() { mv V V.own && mkdir V && bad=(SBCLOUD_TEST_NONE=1); }
  af_back() { rmdir V && mv V.own V; }
  af_entry() { cat h/.sb-cloud/"$SBCLOUD_NAME".json; ls h/.sb-cloud/*.publishing 2> /dev/null; }
  # with --fail-on-empty nothing is done there, whatever has become of the folder's version, and nothing is recorded. What somebody adds stays when the disk is back
  af_place() { local c k; af_entry > entry.was; af_away && expect 0 $B sync W && echo remote > W/remote && expect 0 $B push W && k=$(headsnap) || return 1
    for c in "sync V" "sync V --plan" "push V --keep-both" "push V --keep-both --plan" "push V --force"; do
      expect 1 af_v $c --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ] && [ -z "$(ls -A V)" ] && [ "$(headsnap)" = "$k" ] && af_entry | cmp -s - entry.was || { cat out.txt err.txt; ls V; fail "$where: $c --fail-on-empty of an empty folder in its place"; return 1; }
    done
    af_back && expect 0 af_v sync V --fail-on-empty && [ "$(cat V/remote)" = remote ] && $B cat remote > /dev/null 2>&1 && [ "$(cat V/a)" = a ] && [ "$($B cat "$last")" = "$last" ] && af_is "$(headsnap)" || { cat out.txt err.txt; fail "$where: the disk is back"; return 1; }; }
  # what somebody pushes between V's reading of HEAD and its write
  af_race() { af_new "" && af_first && expect 0 $B sync W && echo o > W/others && af_edit || return 1
    rm -f lost.*; env SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/lost" ${1:+SBCLOUD_TEST_STEP="$1"} HOME="$PWD/h" "${bad[@]}" $SBH --json push V > out.txt 2> err.txt & k=$!
    waitpause "$PWD/lost" $k && $B push W > w.txt 2>&1; touch lost.go; wait $k; [ $? = 3 ] || { cat out.txt err.txt w.txt; fail "$where: it didn't get so far"; return 1; }; }
  second_$1 "${2:-}"
}
second_steps() {
  # (killed at each step, from the room for the note on: what is known of the folder is HEAD's version, or nothing)
  af_new "$1" || return 1; kept=0; lost=0
  for s in $(seq 40); do
    where="/$sub, stopped at $s"; af_first && af_edit || return 1
    SBCLOUD_TEST_STEP=stop@$s af_v push V > out.txt 2> err.txt; grep -q "(test: stop" err.txt; k=$?; c=$(af_base)
    case $c in "") lost=$((lost + 1)) ;; "$(headsnap)") kept=$((kept + 1)) ;; *) cat st.json; fail "$where: the folder's base is an older version"; return 1 ;; esac
    af_after || return 1; [ $k = 0 ] || break
  done
  [ $s -lt 40 ] && [ $kept -ge 8 ] && [ $lost -ge 5 ] || { fail "$where: with a base $kept times, without $lost times"; return 1; }
}
second_commands() {
  # (a push that is killed, and one more, after one that was recorded: HEAD never had them, so the entry is right)
  where="two that were killed"; af_new "" && old=$(af_base) && [ -n "$old" ] && af_killed push V && af_is "$old" && af_killed push V && af_is "$old" && af_after || return 1
  # (several in a row, each killed just before it moves HEAD)
  where="three that are killed"; af_first WRITE && af_killed push V && af_killed push V --force && af_killed push V --force && af_is "" && af_after || return 1
  # (each other command that moves HEAD)
  for c in "push V --force" "push V --keep-both" "sync V"; do where="$c, killed"; af_first && af_others && af_killed $c && af_is "" && af_after || return 1; done
  # (another folder in its place has none of it, also when it was pushed itself, and HEAD never got that; nor has the first one, back there, the older version)
  for c in "push V --force" "push V --keep-both" "sync V"; do
    where="a copy, $c"; af_new "" && af_first && mv V V.own && cp -a V.own V && af_is "" && af_killed $c && af_is "" && af_after || return 1
    where="the first one after a copy, $c"; rm -rf V.own && af_first && mv V V.own && cp -a V.own V && af_killed $c && rm -rf V && mv V.own V && last= && af_is "" && af_after || return 1
  done
  # (nor an empty one, the place of a disk that isn't there, say. With --fail-on-empty nothing is done)
  where="an empty folder in its place"; af_first && mv V V.own && mkdir V && last= || return 1
  bad=(SBCLOUD_TEST_NONE=1); k=$(headsnap); expect 1 af_v sync V --fail-on-empty && expect 3 af_v push V --fail-on-empty && [ -z "$(ls -A V)" ] && expect 3 af_v push V && [ "$(headsnap)" = "$k" ] && af_after && [ -e V/a ] || { fail "$where"; return 1; }
  # (an entry that can't be written: HEAD isn't moved, and the first note still counts. A push with --last-save goes on)
  af_new "" && where="no way to write the entry" && af_first && af_edit && mkdir "h/.sb-cloud/$SBCLOUD_NAME.tmp" || return 1
  k=$(headsnap); expect 1 af_v push V && grep -q "HEAD isn't moved" err.txt && [ "$(headsnap)" = "$k" ] && af_is "$k" || { cat out.txt err.txt; fail "$where"; return 1; }
  af_v push V --last-save id --disk-wait 20 > out.txt 2> err.txt; [ "$(headsnap)" != "$k" ] && [ "$($B cat $last)" = "$last" ] || { cat out.txt err.txt; fail "$where, --last-save"; return 1; }
  rmdir "h/.sb-cloud/$SBCLOUD_NAME.tmp"; last=; af_after || return 1
  # (somebody else is first: the first note is there again, and counts)
  where="somebody was first"; af_race && af_is "$first" && af_after && [ -e V/others ] || return 1
}
second_place() {
  # (the disk of a folder whose entry has no version any more, or never had one since its pull wasn't recorded, is away)
  where="its push was killed"; af_new "" && af_first && af_killed push V && af_place || return 1
  where="killed before its note"; af_new "" && af_first && af_edit && { SBCLOUD_TEST_STEP="stop@lost" af_v push V > out.txt 2> err.txt; grep -q "step lost" err.txt; } && expect 3 af_v push V && af_place || return 1
  where="after a pull"; af_new "" && af_edit && bad=(SBCLOUD_TEST_FAIL_BASE_STAT=5) && expect 0 af_v pull --to V && af_is "" && af_place || return 1
  # (one never synced is filled with the option too, and V's place is without it)
  where="what is filled"; af_new "" && af_first && af_killed push V && af_away && mkdir -p N && expect 0 af_v sync N --fail-on-empty && [ -e N/a ] && expect 0 af_v sync V && [ -e V/a ] && rm -rf N || { cat out.txt err.txt; fail "$where"; return 1; }
  where="emptied by its owner"; af_new "" && af_first && af_killed push V && bad=(SBCLOUD_TEST_NONE=1) && rm -rf V/* && expect 1 af_v sync V --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ] && expect 0 af_v push V --force && [ -z "$($B ls)" ] && af_is "$(headsnap)" || { cat out.txt err.txt; $B ls; fail "$where"; return 1; }
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "($ITEM) skipped: the relay needs a local S3 server"; return 78; }
  where="HEAD isn't written"; af_new "" && af_first && af_lost w push V && af_place
}
second_place_empty() {
  # (HEAD has no files either: nothing to do, and the empty one isn't recorded in V's place, by which it would be filled later. Also when the entry still has
  #  its version, and a note says which folder was pushed)
  local c how; for how in lost noted; do
    where="an empty HEAD, $how"; af_new "" && af_first || return 1; if [ $how = lost ]; then af_killed push V; else last=a; fi && af_entry > entry.was && af_away && expect 0 $B sync W && rm -rf W && mkdir W && expect 0 $B push W --force && k=$(headsnap) || return 1
    for c in "sync V" "sync V --plan" "push V --keep-both" "push V --force"; do expect 0 af_v $c --fail-on-empty && [ "$(headsnap)" = "$k" ] && af_entry | cmp -s - entry.was || { cat out.txt err.txt; fail "$where: $c is recorded"; return 1; }; done
    # (nor when the note can't be read: --force goes on past it)
    if [ $how = noted ] && [ "$(id -u)" != 0 ]; then
      chmod 000 h/.sb-cloud/*.publishing && expect 1 af_v sync V --fail-on-empty || return 1
      for c in "" --plan; do expect 1 af_v push V --force --fail-on-empty $c && [ "$(jget out.txt refused)" = empty-folder ] && grep -q "\.publishing) can't be read" err.txt || { cat out.txt err.txt; fail "$where: a note that can't be read, --force $c"; return 1; }; done
      [ "$(headsnap)" = "$k" ] && af_entry | cmp -s - entry.was && chmod 600 h/.sb-cloud/*.publishing || { cat out.txt err.txt; fail "$where: a note that can't be read"; return 1; }
    fi
    # (V comes back: what somebody adds then stays, whatever V had)
    if [ $how = lost ]; then af_back && af_place || return 1; continue; fi
    expect 0 $B sync W && echo remote > W/remote && expect 0 $B push W && k=$(headsnap) && expect 1 af_v sync V --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ] && [ "$(headsnap)" = "$k" ] && af_entry | cmp -s - entry.was && af_back && expect 0 af_v sync V --fail-on-empty \
      && [ "$(cat V/remote)" = remote ] && $B cat remote > /dev/null 2>&1 && af_is "$(headsnap)" || { cat out.txt err.txt; ls V; fail "$where: the disk is back"; return 1; }
  done
  # (a path's folder that had no files, and whose push of some was noted; they were taken out since. It is up to date with that, and isn't V)
  where="an empty path"; af_new d/ && rm V/* && expect 0 af_v push V && bad=(SBCLOUD_TEST_FAIL_BASE_STAT=5) && echo 1 > V/1 && expect 0 af_v push V && [ "$(jget out.txt record_pending)" = True ] && af_entry > entry.was && af_away && expect 0 $B sync W && rm W/d/1 && expect 0 $B push W && k=$(headsnap) || return 1
  for c in "0 sync V" "3 push V" "0 push V --force" "0 sync V --plan"; do expect ${c%% *} af_v ${c#* } --fail-on-empty && [ "$(headsnap)" = "$k" ] && af_entry | cmp -s - entry.was || { cat out.txt err.txt; fail "$where: $c is recorded"; return 1; }; done
  echo remote > W/d/remote && expect 0 $B push W && k=$(headsnap) && expect 1 af_v sync V --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ] && grep -q "pull d --to" err.txt && [ "$(headsnap)" = "$k" ] && af_entry | cmp -s - entry.was && af_back || { cat out.txt err.txt; fail "$where"; return 1; }
  af_v sync V --fail-on-empty > out.txt 2> err.txt; $B cat d/remote > /dev/null 2>&1 || { cat out.txt err.txt; fail "$where: the disk is back, and what somebody added is gone"; return 1; }
}
second_place_pull() {
  # (a first pull that was cut off once it had written some files: the disk has a part of them, and what it lacks was never deleted. One that is refused before
  #  it writes leaves nothing, and its folder is filled with the option as before)
  local pull k=0; af_new "" && rm -rf V h/.sb-cloud && where="its first pull was cut off" || return 1; mkdir V
  SBCLOUD_TEST_FAIL_RESTORE=1 expect 1 af_v pull --to V && [ -z "$(ls -A V)" ] && expect 0 af_v sync V --fail-on-empty && [ -e V/a ] || { cat out.txt err.txt; fail "a first pull that was refused"; return 1; }
  rm -rf V h/.sb-cloud cut.*; HOME="$PWD/h" SBCLOUD_TEST_PAUSE_FIRST_WRITE="$PWD/cut" $SBH pull --to V > out.txt 2> err.txt & pull=$!
  waitpause "$PWD/cut" $pull || k=1; kill -9 $pull; wait $pull 2> /dev/null; [ $k = 0 ] && [ -z "$(ls -A V)" ] || { cat out.txt err.txt; fail "$where"; return 1; }
  # (with none written it can't be told from that: refused with the option, and filled without it)
  af_entry > entry.was; expect 1 af_v sync V --fail-on-empty && [ "$(jget out.txt refused)" = empty-folder ] && grep -q "pull --to" err.txt && [ -z "$(ls -A V)" ] && af_entry | cmp -s - entry.was && cp h/.sb-cloud/"$SBCLOUD_NAME".json st.keep && expect 0 af_v sync V && [ "$(cat V/a V/y V/d/d)" = "$(printf 'a\ny\nd')" ] \
    || { cat out.txt err.txt; fail "$where before its first file"; return 1; }
  rm -rf V && mkdir V && cp st.keep h/.sb-cloud/"$SBCLOUD_NAME".json && cp -p A/a V/ && last=a && $B ls -r > ls.was && af_place || { cat out.txt err.txt; fail "$where"; return 1; }
  $B ls -r | grep -v remote | cmp - ls.was && [ "$(cat V/y) $(cat V/d/d)" = "y d" ] || { fail "$where: what the pull hadn't written is out of HEAD"; return 1; }
}
second_place_gone() {
  # (a folder whose last pull was cut off, or whose entry has no version, isn't there at all: V is a folder on the disk that is away. It isn't made anew and recorded:
  #  the one on the disk would have its state then, and what the pull hadn't written would count as deleted)
  local pull k c how; for how in cut lost; do
    af_new "" && where="gone, $how" || return 1
    if [ $how = cut ]; then
      rm -rf V h/.sb-cloud cut.*; HOME="$PWD/h" SBCLOUD_TEST_PAUSE_FIRST_WRITE="$PWD/cut" $SBH pull --to V > out.txt 2> err.txt & pull=$!
      waitpause "$PWD/cut" $pull; k=$?; kill -9 $pull; wait $pull 2> /dev/null; [ $k = 0 ] && cp -p A/a V/ && last=a || { cat out.txt err.txt; fail "$where"; return 1; }
    else af_first && af_killed push V || return 1; fi
    bad=(SBCLOUD_TEST_NONE=1); af_entry > entry.was; mv V V.own && expect 0 $B sync W && echo remote > W/remote && expect 0 $B push W && $B ls -r > ls.was && k=$(headsnap) || return 1
    for c in "sync V" "sync V --fail-on-empty" "sync V --plan" "sync V --delete-gone" "sync V/in" "pull d --to V/in"; do
      expect 1 af_v $c && [ "$(jget out.txt refused)" = folder-gone ] && [ ! -e V ] && [ "$(headsnap)" = "$k" ] && af_entry | cmp -s - entry.was || { cat out.txt err.txt; ls V; fail "$where: $c"; return 1; }
    done
    [ $how = lost ] || { expect 1 af_v sync V; grep -q "didn't finish.*If its disk isn't mounted, mount it.*pull --to" err.txt || { cat err.txt; fail "$where: what it says"; return 1; }; }
    # (HEAD has no files either: nothing to do, and nothing is made or recorded)
    expect 0 $B sync W && mkdir -p E && expect 0 $B push E --force && k=$(headsnap) || return 1
    for c in "sync V" "sync V --plan" "sync V --delete-gone"; do expect 0 af_v $c && [ "$(jget out.txt unchanged)" = True ] && [ ! -e V ] && [ "$(headsnap)" = "$k" ] && af_entry | cmp -s - entry.was || { cat out.txt err.txt; ls V; fail "$where: $c with an empty HEAD"; return 1; }; done
    expect 0 $B push W --force || return 1
    # (whoever removed it has it anew with a pull)
    cp -a h h.keep && expect 0 af_v pull --to V && [ "$(cat V/a V/remote)" = "$(printf 'a\nremote')" ] && expect 0 af_v sync V && rm -rf V h && mv h.keep h || { cat out.txt err.txt; fail "$where: a pull makes it anew"; return 1; }
    # (the disk is back)
    mv V.own V && expect 0 af_v sync V && [ "$(cat V/remote)" = remote ] || { cat out.txt err.txt; fail "$where: the disk is back"; return 1; }
    $B ls -r > ls.now; ! comm -23 <(sort ls.was) <(sort ls.now) | grep . || { fail "$where: what the folder lacked is out of HEAD"; return 1; }
  done
}
second_relay() {
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "($ITEM) skipped: the relay needs a local S3 server"; return 77; }
  af_new "$1" || return 1
  for k in w v; do for c in "push V" "push V --force" "sync V"; do where="/$sub, $c, HEAD isn't written ($k)"; af_first && af_lost $k $c && [ "$(headsnap)" = "$first" ] && af_is "" && af_after || return 1; done; done
  where="/$sub, HEAD is written, and the answer lost"; af_first && af_lost a push V && [ "$(headsnap)" != "$first" ] && af_is "$(headsnap)" && af_after || return 1
  # (with refused ones between)
  where="/$sub, refused ones between"; af_first && expect 0 $B sync W && echo o > W/${sub}o$RANDOM$RANDOM && expect 0 $B push W && af_edit && expect 3 af_v push V && af_is "$first" && af_lost w push V --force && af_is "" && af_after || return 1
  # (a path's folder without a base isn't pushed at all, before a pull)
  [ -z "$sub" ] || { where="/$sub, one more"; af_first && af_lost w push V && expect 1 af_v push V --force && grep -q "its pull didn't finish" err.txt && af_after; return; }
  where="four in a row"; af_first WRITE && af_lost w push V && af_lost v push V --force && af_lost a push V --force && [ "$(headsnap)" != "$first" ] && af_is "$(headsnap)" && af_lost w push V --force && af_lost v push V --force && af_is "" && af_after
}
second_late() {
  # (a push with --last-save whose entry can't be written, and which doesn't get to HEAD: the first note still counts)
  af_new "" && where="--last-save, no way to write the entry, HEAD isn't written" && af_first && mkdir "h/.sb-cloud/$SBCLOUD_NAME.tmp" && af_lost w push V --last-save id --disk-wait 20 && [ "$(headsnap)" = "$first" ] && rmdir "h/.sb-cloud/$SBCLOUD_NAME.tmp" && af_is "$first" && af_after || { cat out.txt err.txt; fail "$where"; return 1; }
  # (HEAD can't be read any more, from each time on: before the note, and between that and the write)
  af_new "" || return 1; lost=0
  for s in $(seq 8); do
    where="HEAD can't be read after $s times"; af_first && af_edit && dropper -1 g $s || return 1
    SBCLOUD_CREDS=$PWD/drop.creds af_v push V > out.txt 2> err.txt; k=$?; kill $DROPPER; wait $DROPPER 2> /dev/null; [ -n "$(af_base)" ] || lost=$((lost + 1)); af_after || return 1
    [ $k != 0 ] || break
  done
  [ $k = 0 ] && [ $lost -ge 1 ] || { cat dropper.seen; fail "$where: exit $k, without a base $lost times"; return 1; }
  # (a write of HEAD that arrives when the push after it was stopped too)
  where="a write that arrives late"; af_first && s3 get HEAD > head.first && af_lost a push V && s3 get HEAD > head.late && s3 put HEAD head.first && af_is "" && af_lost w push V --force && af_is "" && s3 put HEAD head.late && af_after || return 1
  # (the folder's entry gets a version from somebody else while a push reads the folder, as from a copy of ~/.sb-cloud that is put back: the first note is of
  #  the entry before that and says nothing any more. The push loses HEAD, and the entry stays as it is)
  where="another entry meanwhile"; af_first && bad=(SBCLOUD_TEST_NONE=1) && mv V V.own && cp -a V.own V && expect 0 $B sync W && echo o > W/o$RANDOM$RANDOM && af_edit || return 1
  rm -f lost.*; SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/lost" af_v push V --force > out.txt 2> err.txt & k=$!
  waitpause "$PWD/lost" $k && python3 -I -c 'import json, sys
p = sys.argv[1]; st = json.load(open(p)); e = next(e for k, e in st.items() if k.endswith("/V")); e["base"], e["stamp"] = sys.argv[2], e["stamp"] + 1; json.dump(st, open(p, "w"))' h/.sb-cloud/"$SBCLOUD_NAME".json "$first" \
    && cp h/.sb-cloud/"$SBCLOUD_NAME".json entry.was && $B push W > w.txt 2>&1; s=$?; touch lost.go; wait $k; k=$?
  [ $s = 0 ] && [ $k = 3 ] && cmp h/.sb-cloud/"$SBCLOUD_NAME".json entry.was && [ -z "$(ls h/.sb-cloud/*.publishing 2> /dev/null)" ] && af_is "$first" && af_after && rm -rf V.own || { cat out.txt err.txt w.txt; af_entry; fail "$where: exit $k"; return 1; }
  # (and then there is no room to put the first note back)
  canmount || return 78
  where="no room for the first note"; rm -rf h && mkdir h && sudo -n mount -t tmpfs -o size=2m,nr_inodes=400,mode=700,uid=$(id -u) tmpfs h || return 1
  af_race "fill@undo:$PWD/h/rest" && grep -q "step undo" err.txt && [ -e h/rest ] && rm h/rest && af_is "" && af_after && [ -e V/others ]; k=$?; sudo -n umount h; return $k
}
# (rows about `push --last-save`: the folder is given up after it, with its disk)
canmount() { [ "$(uname)" = Linux ] && sudo -n true 2> /dev/null || { echo "($ITEM) skipped: needs Linux and sudo"; return 1; }; }
nomore() { local m; for m in disk disk2; do mountpoint -q $m && sudo -n umount $m; done; true; }
last() { local id=$1; shift; v --json push V --last-save "$id" --disk-wait 20 "$@"; }
headid() { $B --json status | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["head"].get("last_save", "none"))'; }
unnoted() { [ ! -e "$(echo h/.sb-cloud/*.publishing)" ]; }
# (the mark of a folder whose disk didn't say that it has the files; what the state file has as V's base; whether an answer says that V isn't recorded)
themark() { echo h/.sb-cloud/*.not-on-disk; }
unmarked() { [ ! -e "$(themark)" ]; }
inmark() { python3 -I -c 'import json, sys
v = json.loads(open(sys.argv[1]).read().split("\n", 1)[1])
for k in sys.argv[2].split("."): v = v.get(k) if isinstance(v, dict) else None
print("" if v is None else v)' "$(themark)" "$1"; }
recorded() { [ ! -f h/.sb-cloud/"$SBCLOUD_NAME".json ] || python3 -I -c 'import json, sys
s = json.load(open(sys.argv[1])); print(next((e.get("prefix_base") or e.get("base", "") for k, e in s.items() if k.endswith("/V")), ""))' h/.sb-cloud/"$SBCLOUD_NAME".json; }
notrec() { [ "$(jget out.txt not_recorded.error)" = "${1:-not-on-disk}" ]; }
files() { find V -type f -exec md5sum {} + | sort | md5sum; }
# (V's command ends with $1, says not-on-disk if that is 1 and `moved` if it is 3, and has changed nothing: no HEAD, no file, no mark, no record)
stays() { local want=$1 g f m r; shift; g=$(s3 get HEAD 2> /dev/null | md5sum); f=$(files); m=$(md5sum "$(themark)"); r=$(recorded)
  expect $want v --json "$@" && [ "$(s3 get HEAD 2> /dev/null | md5sum)" = "$g" ] && [ "$(files)" = "$f" ] && [ "$(md5sum "$(themark)")" = "$m" ] && [ "$(recorded)" = "$r" ] \
    && case $want in 1) [ "$(jget out.txt error)" = not-on-disk ];; 3) [ "$(jget out.txt stale_reason)" = moved ];; esac && grep -q "Pull into a new folder" err.txt || { cat out.txt err.txt; fail "$*: not as it was"; return 1; }; }
# (V's push goes on, and says that it isn't recorded; the mark stays, HEAD is one generation on, or as before with $1 = same)
goeson() { local by=1 g r; [ "${1:-}" != same ] || { by=0; shift; }; g=$(gen_n); r=$(recorded); expect 0 v --json push V "$@" && [ "$(gen_n)" = $((g + by)) ] && notrec && ! unmarked && unnoted && [ "$(recorded)" = "$r" ] || { cat out.txt err.txt; fail "push $*: goes on"; return 1; }; }
# (a sync, and a pull into it, stop)
unsure() { local f; for f in "sync V" "sync V --plan" "pull --to V" "pull --to V --delete" "pull d --to V"; do stays 1 $f || { fail "$1: $f"; return 1; }; done; }
# (V, marked by a pull that wrote HEAD's version into it)
marked() { note_start push && expect 0 v push V && expect 0 $B sync A && echo "a $RANDOM" > A/x && expect 0 $B push A && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v sync V && [ "$(inmark had.Version)" = "$(headsnap)" ] && [ -z "$(inmark next)" ]; }
somebody() { expect 0 $B sync A && echo "by A $RANDOM" > A/x && expect 0 $B push A; }
itemls1() { # on a disk that is all right the option changes nothing but HEAD's id: the same record, no word of it in the answer. The id belongs to that version
            # alone: a push without the option, a merge and a repair leave it out; a prune that only writes the list of index files anew keeps it
  needhooks || return 1
  local how again versions w g c
  note_start push && expect 0 last try-1 && [ -z "$(jget out.txt not_recorded)" ] && [ "$(headid)" = try-1 ] && [ "$(v_base)" = "$(headsnap)" ] && unnoted && cp out.txt with.txt || { cat out.txt err.txt; fail "a healthy disk"; return 1; }
  note_start push && expect 0 v --json push V && [ "$(headid)" = none ] && python3 -I -c 'import json, sys
def keys(v, at=""):
    return {at + k for k in v} | {q for k, x in v.items() if isinstance(x, dict) and k != "summary" for q in keys(x, at + k + ".")}
a, b = (keys(json.load(open(f))) for f in ("with.txt", "out.txt")); assert a - {"head.last_save"} == b, a ^ b' || { cat with.txt out.txt; fail "the same without it"; return 1; }
  # (nothing new: HEAD stays, so its id does; the folder is recorded)
  echo a > V/a && expect 0 last try_2 && expect 0 last try-3 && [ "$(jget out.txt unchanged)" = True ] && [ "$(headid)" = try_2 ] && [ -z "$(jget out.txt not_recorded)" ] || { cat out.txt; fail "nothing new"; return 1; }
  # (an index file that HEAD's list doesn't need any more: the prune writes the list, for the same version)
  g=$(gen_n) && w=$(headsnap) && aged 30d $SBH prune "$SBCLOUD_NAME" --apply > pr.txt 2>&1 && [ "$(gen_n)" = "$g" ] && [ "$(headsnap)" = "$w" ] && [ "$(headid)" = try_2 ] || { cat pr.txt; fail "after a prune: $(headid)"; return 1; }
  s3 get HEAD > head.now && python3 -I -c 'import json; h = json.load(open("head.now")); del h["index"]; json.dump(h, open("head.new", "w"))' && s3 put HEAD head.new && expect 0 $B repair-head --apply && [ "$(headsnap)" = "$w" ] && [ "$(headid)" = none ] || { cat out.txt; fail "after a repair: $(headid)"; return 1; }
  echo b > V/b && expect 0 last try-4 && rm -rf T && expect 0 $B pull --to T && echo t > T/t && echo c > V/c && expect 0 v push V && [ "$(headid)" = none ] && echo e > V/e && expect 0 last try-5 && expect 0 $B sync T && [ "$(headid)" = none ] && expect 0 v sync V || { fail "a push without it, or a merge: $(headid)"; return 1; }
  # (what it is refused with; nothing is pushed then)
  g=$(gen_n); echo d > V/new
  for c in "--last-save x" "--disk-wait 5" "--last-save a/b --disk-wait 5" "--last-save x --disk-wait 0" "--last-save x --disk-wait 5 --plan" "--last-save x --disk-wait 5 --keep-both" "--last-save $(printf 'x%.0s' $(seq 65)) --disk-wait 5"; do expect 2 v push V $c || { cat out.txt; fail "push $c"; return 1; }; done
  expect 0 $B pull d --to D && echo x > D/x && ! $B push D --last-save x --disk-wait 5 > out.txt 2> err.txt && grep -q "for a whole one" err.txt && [ "$(gen_n)" = "$g" ] || { cat err.txt; fail "a path's folder"; return 1; }
}
itemls2() { # the disk says that it lost something: without the option HEAD stays; with it HEAD moves, and the answer says that the folder isn't recorded, with the
            # class: no note, no new base. What the disk lost or emptied never replaces HEAD's by a sync
  needhooks || return 1
  local how again versions g f was n
  for f in "5 not-on-disk" "28 disk-full"; do
    n=lost-${f% *}; note_start push && echo lost > V/$n && echo "kept $f" > V/x && g=$(gen_n) && was=$(recorded) || return 1
    SBCLOUD_TEST_FAIL_SYNCFS=${f% *} expect 1 v --json push V && [ "$(jget out.txt error)" = "${f#* }" ] && [ "$(gen_n)" = "$g" ] || { cat out.txt; fail "$f, without it"; return 1; }
    SBCLOUD_TEST_FAIL_SYNCFS=${f% *} expect 0 last "try-${f% *}" && [ "$(jget out.txt not_recorded.error)" = "${f#* }" ] && grep -q "couldn't be made sure" <(jget out.txt not_recorded.why) && [ "$(gen_n)" = $((g + 1)) ] && [ "$(headid)" = "try-${f% *}" ] \
      && [ "$(jget out.txt head.snapshot)" = "$(headsnap)" ] && unnoted && [ "$(recorded)" = "$was" ] && [ "$(inmark next)" = "$(headsnap)" ] && [ -z "$(jget out.txt restarted_since_mark)" ] && grep -q "go on in a new folder" err.txt || { cat out.txt err.txt; ls h/.sb-cloud; fail "$f"; return 1; }
    # (the disk has lost one new file, and emptied another: that never gets to HEAD by a sync)
    rm V/$n && : > V/x && stays 1 sync V && rm -rf got && expect 0 $B pull --to got && [ "$(cat got/$n got/x | xargs)" = "lost kept $f" ] || { cat out.txt err.txt; fail "$f: a file that was lost, and one that was emptied"; return 1; }
  done
  # (what is new since a push that ended like that is little: its packs are used again)
  note_start push && head -c 9000000 /dev/urandom > V/big && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v --json push V && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 0 last used && [ "$(jget out.txt summary.data_added_files_packed)" -lt 100000 ] || { cat out.txt; fail "the try after one without it uploads all again"; return 1; }
  # (a file that can't be read, and one over the limit with --fail-on-skip: HEAD stays, whatever the option says)
  note_start push && g=$(gen_n) && echo no > V/no && chmod 000 V/no && if [ "$(id -u)" != 0 ]; then expect 1 last unread && [ "$(jget out.txt unreadable_total)" = 1 ] && [ "$(gen_n)" = "$g" ]; fi && rm -f V/no && expect 1 last skip --skip-larger-than 1 --fail-on-skip && [ "$(gen_n)" = "$g" ] || { cat out.txt; fail "a file that isn't read"; return 1; }
}
itemls3() { # the disk doesn't answer: after --disk-wait HEAD moves all the same, the answer comes, and nothing on this machine is touched any more. The process that still
            # asks the disk holds nothing but that: no output, no lock
  needhooks || return 1
  local how again versions g t0 took p pid was
  note_start push && g=$(gen_n) && was=$(v_base) || return 1
  # (its output is read to the end)
  t0=$(date +%s); { SBCLOUD_TEST_HANG_SYNCFS=1 v --json push "$PWD/V" --last-save hung --disk-wait 5 2> err.txt 8> held.lock | cat > out.txt; } & pid=$!
  for p in $(seq 200); do p=$(pgrep -f "push $PWD/V --last-save hung " | while read -r q; do [ "$(ls /proc/$q/fd 2> /dev/null | wc -l)" = 1 ] && echo $q; done); [ -z "$p" ] || break; sleep 0.05; done
  [ -n "$p" ] && [ "$(readlink /proc/$p/fd/*)" = "$PWD/V" ] || { pgrep -af "push $PWD/V"; wait $pid; fail "the process that asks isn't there, or holds something else"; return 1; }
  wait $pid; took=$(( $(date +%s) - t0 ))
  [ "$(jget out.txt not_recorded.error)" = not-on-disk ] && grep -q "no answer in time (--disk-wait 5)" <(jget out.txt not_recorded.why) && [ "$(headid)" = hung ] && [ "$(gen_n)" = $((g + 1)) ] && [ $took -lt 30 ] || { cat out.txt err.txt; fail "after $took s"; return 1; }
  [ "$(v_base)" = "$was" ] && unnoted && unmarked && expect 0 v sync V && [ "$(v_base)" = "$(headsnap)" ] || { cat out.txt err.txt; fail "the folder afterwards"; return 1; }
  # (stopped at the disk's answer, the files of this machine are as they were when the answer was asked for: nothing was removed or written after it.
  #  Nor when there is nothing new to push: a folder that isn't recorded, and has just what HEAD has; nor a marked folder)
  for p in new nothing marked marked-nothing; do
  case $p in new) note_start push;; nothing) note_start push && expect 0 v push V && rm h/.sb-cloud/"$SBCLOUD_NAME".json;; marked) marked && echo "$p" > V/new;; marked-nothing) marked && goeson;; esac || return 1
  [ $p = new ] || was=$(headid); [ $p != marked ] || was=
  HOME="$PWD/h" SBCLOUD_TEST_HANG_SYNCFS=1 strace -f -y -e trace=openat,unlink,unlinkat,rename,renameat,renameat2,mkdir,rmdir,ftruncate,write,exit_group,kill -o st.txt $SBH --json push V $([ $p != nothing ] || echo --force) --last-save hung-$p --disk-wait 2 > out.txt 2> err.txt \
    && case $p in *nothing) [ "$(jget out.txt unchanged)" = True ] && [ "$(headid)" = "$was" ];; *) [ "$(headid)" = hung-$p ];; esac && notrec && grep -q "no answer in time (--disk-wait 2)" err.txt && { case $p in marked*) true;; *) unmarked;; esac; } && python3 -I -c '
import re, sys
here = sys.argv[1]; after = False
for l in open("st.txt", errors="replace"):
    if re.search(r"\bkill\(\d+, SIGKILL\)", l): after = True; continue
    if after and here + "/" in l and not (re.search(r"write\(\d+<" + re.escape(here) + "/(out|err).txt>", l) or "O_RDONLY" in l): sys.exit("touched after the limit: " + l)
sys.exit(0 if after else "the limit was never reached")' "$PWD" || { cat out.txt err.txt; fail "after the limit, $p"; return 1; }
  done
}
itemls4() { # nothing can be written on this machine: a full disk, a full one for ~/.sb-cloud alone, and a read-only one. Without the option HEAD stays, with it HEAD
            # moves; a write that a read-only disk refuses is `not-on-disk`
  needhooks && canmount || return 77
  local how again versions g f
  unset XDG_CACHE_HOME
  for f in full state-full read-only; do
    mkdir -p disk && sudo -n mount -t tmpfs -o "size=20m,mode=755,uid=$(id -u),gid=$(id -g)" tmpfs disk && mkdir -m 700 disk/h && HOME="$PWD/disk/h" expect 0 $B pull --to disk/V && echo "mine $f" > disk/V/mine || { nomore; return 1; }
    [ $f != state-full ] || { mkdir -p disk2 && sudo -n mount -t tmpfs -o "size=2m,mode=700,uid=$(id -u),gid=$(id -g)" tmpfs disk2 && cp -a disk/h/. disk2/ && rm -rf disk/h && ln -s "$PWD/disk2" disk/h; } || { nomore; return 1; }
    case $f in full) head -c 30M /dev/zero > disk/fill 2> /dev/null;; state-full) head -c 30M /dev/zero > disk2/fill 2> /dev/null;; read-only) sudo -n mount -o remount,ro disk || { nomore; return 1; };; esac
    g=$(gen_n)
    HOME="$PWD/disk/h" expect 1 $SBH --json push disk/V && [ "$(jget out.txt error)" = "$([ $f = read-only ] && echo not-on-disk || echo disk-full)" ] && [ "$(gen_n)" = "$g" ] || { cat out.txt err.txt; nomore; fail "$f, without it"; return 1; }
    HOME="$PWD/disk/h" expect 0 $SBH --json push disk/V --last-save "$f" --disk-wait 20 && [ "$(jget out.txt not_recorded.error)" = "$([ $f = read-only ] && echo not-on-disk || echo disk-full)" ] && [ "$(gen_n)" = $((g + 1)) ] && [ "$(headid)" = "$f" ] || { cat out.txt err.txt; nomore; fail "$f"; return 1; }
    rm -rf got; expect 0 $B pull --to got && [ "$(cat got/mine)" = "mine $f" ] || { nomore; return 1; }
    nomore; mountpoint -q disk && { sudo -n umount -l disk; }; rm -rf disk disk2
  done
  # (a pull that finds no room half-way makes no mark: nobody knows what is there. With room the same pull goes through)
  mkdir -p disk && sudo -n mount -t tmpfs -o "nr_inodes=60,mode=755,uid=$(id -u),gid=$(id -g)" tmpfs disk && expect 0 $B pull --to disk/V && expect 0 $B sync A && for f in $(seq 100); do echo $f > A/many-$f; done && expect 0 $B push A && g=$(headsnap) \
    && expect 1 $SBH --json pull --to disk/V && [ "$(jget out.txt error)" = disk-full ] && [ "$(ls disk/V | wc -l)" -gt 20 ] && [ ! -e "$(echo "$HOME"/.sb-cloud/*.not-on-disk)" ] && expect 3 $SBH push disk/V && expect 3 $SBH push disk/V --last-save half --disk-wait 20 && [ "$(headsnap)" = "$g" ] \
    && sudo -n mount -o remount,nr_inodes=1000 disk && expect 0 $SBH pull --to disk/V && [ "$(cat disk/V/many-100)" = 100 ] && expect 0 $SBH sync disk/V || { cat out.txt err.txt; nomore; fail "no room half-way"; return 1; }
  nomore
}
itemls5() { # a disk that became read-only since the command began (as after an error): it answers that all is well, and isn't believed
  needhooks && canmount || return 77
  local how again versions g hook="$PWD/pause-ro" pid rc
  mkdir -p disk && truncate -s 40M disk.img && mkfs.ext4 -q -E root_owner="$(id -u):$(id -g)" disk.img && sudo -n mount -o loop disk.img disk && expect 0 $B pull --to disk/V && echo mine > disk/V/mine && g=$(gen_n) || { nomore; return 1; }
  rm -f "$hook".*; SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hook" $SBH --json push disk/V > out.txt 2> err.txt & pid=$!
  waitpause "$hook" $pid && sudo -n mount -o remount,ro disk; touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 1 ] && [ "$(jget out.txt error)" = not-on-disk ] && [ "$(gen_n)" = "$g" ] || { cat out.txt err.txt; nomore; fail "a disk that became read-only: exit $rc"; return 1; }
  # (the next push brings the files to HEAD, and says that the folder isn't recorded)
  expect 0 $B --json push disk/V && [ "$(gen_n)" = $((g + 1)) ] && notrec || { cat out.txt err.txt; nomore; fail "a folder that is read-only by now"; return 1; }
  # (a limit: that a disk was read-only before the command began isn't noticed. Without the mark the folder is recorded)
  rm "${HOME}"/.sb-cloud/"$SBCLOUD_NAME".*.not-on-disk && expect 0 $B --json push disk/V --force && [ -z "$(jget out.txt not_recorded)" ] || { cat out.txt err.txt; nomore; fail "a read-only folder"; return 1; }
  nomore
}
itemls6() { # the disk said that a pull's files, a sync's or a merge's may not be there. It says so once: the same command again, which would find all well,
            # stops as well, a pull into that folder too. A push of the folder's files goes on, time and again, but it doesn't end that; another folder
            # at the place does
  needhooks || return 1
  local how again versions g
  marked && unsure "after a sync that pulled" || return 1
  goeson && goeson same && [ "$(jget out.txt unchanged)" = True ] && unsure "after a push with nothing new" && echo one > V/n1 && goeson && [ "$(inmark next)" = "$(headsnap)" ] && [ "$(v_base)" = "$(headsnap)" ] && echo two > V/n2 && goeson && [ "$(inmark had.Version)" = "$(logids | cut -d' ' -f2)" ] && unsure "after two pushes" || { fail "pushes, one after the other"; return 1; }
  # (status says so, and a plan of a push goes on too and writes nothing)
  expect 0 v --json status V && [ "$(jget out.txt not_on_disk.restarted_since_mark)" = False ] && expect 0 v status V && grep -q "can't be synced any more" out.txt && ! grep -q "started anew" out.txt || { cat out.txt; fail "status"; return 1; }
  echo three > V/n3 && g=$(s3 get HEAD | md5sum)$(md5sum "$(themark)") && expect 0 v push V --plan && [ "$g" = "$(s3 get HEAD | md5sum)$(md5sum "$(themark)")" ] && expect 0 v push V --keep-both && [ "$(headsnap)" = "$(inmark next)" ] || { cat out.txt err.txt; fail "a plan, and --keep-both with HEAD as this folder left it"; return 1; }
  # (somebody else's push between: all but --force stop, and that goes over theirs)
  somebody && echo four > V/n4 && stays 3 push V && stays 3 push V --plan && stays 3 push V --last-save x --disk-wait 9 && stays 1 push V --keep-both && stays 1 push V --keep-both --plan && unsure "after somebody's push" && goeson --force && goeson same || { fail "somebody else's push"; return 1; }
  # (a folder that was never synced; and then another one at its place)
  rm -rf V && SBCLOUD_TEST_FAIL_SYNCFS=28 expect 1 v pull --to V && rm -f out.txt && unsure "after a first pull" && rm -rf V && mkdir V && expect 0 v pull --to V && unmarked && expect 0 v sync V && echo five > V/n5 && expect 0 v --json push V && [ -z "$(jget out.txt not_recorded)" ] || { cat out.txt err.txt; fail "a new folder there"; return 1; }
  # (a merge: HEAD has it, and it isn't said to sync again)
  expect 0 $B sync A && echo a2 > A/z && expect 0 $B push A && echo own > V/own && g=$(gen_n) && SBCLOUD_TEST_FAIL_SYNCFS=5@2 expect 1 v --json sync V && [ "$(gen_n)" = $((g + 1)) ] && [ "$(jget out.txt error)" = not-on-disk ] && grep -q "HEAD has the merge" err.txt && ! grep -q "run .sb-cloud sync" err.txt \
    && [ "$(inmark had.Version)" = "$(headsnap)" ] && unsure "after a merge" && echo more > V/more && goeson || { cat out.txt err.txt; fail "a merge"; return 1; }
  rm -rf N && expect 0 v pull --to N && [ "$(cat N/own N/z N/more | xargs)" = "own a2 more" ] || { cat out.txt err.txt; fail "a new folder"; return 1; }
}
itemls8() { # the same begun by a push, an ordinary one, whose files the disk may not have; a path's folder; a pull that broke off half-way
            # makes no mark; and a caller that ignores its children's end
  needhooks || return 1
  local how again versions g n name=$SBCLOUD_NAME
  note_start push && g=$(headsnap) && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v --json push V && [ "$(jget out.txt error)" = not-on-disk ] && [ "$(headsnap)" = "$g" ] && [ "$(inmark had.Version)" = "$g" ] && [ "$(inmark next)" != "$g" ] && unsure "after a push" && goeson && echo b > V/b && goeson && unsure "after its pushes" || { cat out.txt err.txt; fail "begun by a push"; return 1; }
  # (a merge that stops before HEAD moves, and a forced push: the version that this folder had, not the one in HEAD)
  for n in "sync V" "push V --force"; do
    note_start push && g=$(recorded) && somebody && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v $n && [ "$(inmark had.Version)" = "$g" ] && [ "$(headsnap)" != "$g" ] && stays 3 push V || { cat out.txt err.txt; fail "$n over somebody else's HEAD"; return 1; }
  done
  # (and what stands in the mark as stored is the folder's own side, not the merge: HEAD is lost, a repair takes the merge, and the folder doesn't go on from that)
  sids() { s3 list repo/snapshots/ | sed 's#.*/##; s# .*##' | sort; }
  note_start push && somebody && n=$(cat A/x) && sids > ids.was && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v sync V && g=$(inmark next) && [ ${#g} = 64 ] && g=$(comm -13 ids.was <(sids) | grep -v "$g") && [ ${#g} = 64 ] && s3 delete HEAD && expect 0 $B repair-head --apply --snapshot "$g" && [ "$(headsnap)" = "$g" ] \
    && rm -rf got && expect 0 $B pull --to got && [ "$(cat got/x)" = "$n" ] && [ -f got/mine ] && [ "$(cat V/x)" != "$n" ] && stays 3 push V && [ "$(headsnap)" = "$g" ] || { cat out.txt err.txt; fail "a merge that was stopped, and made HEAD by a repair"; return 1; }
  # (a folder with the path d of the volume: HEAD may move elsewhere, here by a folder with the path e)
  expect 0 $B sync A && mkdir A/e && echo 1 > A/e/f && expect 0 $B push A && rm -rf E && expect 0 $B pull e --to E || return 1
  note_start path && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v push V && unsure "a path's push" && goeson && echo 2 > E/f && expect 0 $B push E && goeson same && echo c > V/c && goeson && ! grep -q "last push" err.txt && unsure "after a path's pushes" || { cat out.txt err.txt; fail "a path's folder"; return 1; }
  expect 0 $B sync A && [ "$(cat A/d/c)" = c ] && echo theirs > A/d/theirs && expect 0 $B push A && stays 3 push V && grep -q "pull d --to NEW" err.txt && goeson --force && expect 0 $B sync A && [ ! -e A/d/theirs ] && [ -f A/x ] && [ -f A/e/f ] || { cat out.txt err.txt; fail "a path's folder, and somebody's push there"; return 1; }
  # (half-way: nobody knows what is there, and the same pull goes through later)
  note_start push && rm V/mine && expect 0 v push V && somebody && g=$(headsnap) && SBCLOUD_TEST_FAIL_APPLY=1 expect 1 v pull --to V && unmarked && expect 3 v push V && expect 3 last half && [ "$(headsnap)" = "$g" ] && expect 0 v pull --to V && expect 0 v sync V && [ "$(v_base)" = "$g" ] || { cat out.txt err.txt; fail "a pull that broke off half-way"; return 1; }
  note_start push && expect 0 python3 -I -c 'import os, signal, sys; signal.signal(signal.SIGCHLD, signal.SIG_IGN); os.environ["HOME"] = os.getcwd() + "/h"; os.execv(sys.argv[1], sys.argv[1:])' $SBH --json push V --last-save ign --disk-wait 20 && [ -z "$(jget out.txt not_recorded)" ] && unmarked || { cat out.txt err.txt; fail "SIGCHLD ignored"; return 1; }
}
anew() { SBCLOUD_TEST_BOOT_ID=$1 "${@:2}"; }
itemls9() { # the machine was started anew since the mark, or that can't be told: a push stops too, but for --force, after which the next goes on; and --last-save
            # goes on and says so, with the version that HEAD was before the first push since
  needhooks || return 1
  local how again versions b m
  before() { [ "$(jget out.txt restarted_since_mark.head_before)" = "$1" ] && [ ${#1} = 64 ]; }
  marked && echo new > V/new && anew s2 expect 0 v --json status V && [ "$(jget out.txt not_on_disk.restarted_since_mark)" = True ] && anew s2 expect 0 v status V && grep -q "started anew" out.txt || { cat out.txt; fail "status"; return 1; }
  for m in s2 ""; do for b in "" --plan --keep-both "--keep-both --plan"; do anew "$m" stays 1 push V $b && grep -q "started anew" err.txt || { fail "push $b after another start ($m)"; return 1; }; done; anew "$m" unsure "after another start" || return 1; done
  b=$(headsnap); anew s2 goeson --last-save r1 --disk-wait 20 && before "$b" && grep -q "$b" err.txt && [ "$(headid)" = r1 ] && anew s2 stays 1 push V && echo n2 > V/n2 && anew s2 goeson --last-save r2 --disk-wait 20 && before "$b" && anew s2 goeson same --last-save r3 --disk-wait 20 && before "$b" || { cat out.txt; fail "--last-save, one after the other: before them $b"; return 1; }
  somebody && anew s2 stays 3 push V --last-save r4 --disk-wait 20 && anew s2 stays 1 push V && anew s2 stays 1 push V --keep-both || { fail "another start, and somebody's push"; return 1; }
  anew s2 goeson --force && [ -z "$(jget out.txt restarted_since_mark)" ] && echo n3 > V/n3 && anew s2 goeson && anew s2 unsure "after --force" && anew s3 stays 1 push V && anew s3 goeson same --force && echo n4 > V/n4 && anew s3 goeson && anew s3 goeson same --last-save r --disk-wait 20 && [ -z "$(jget out.txt restarted_since_mark)" ] || { fail "--force"; return 1; }
  # (with both options HEAD goes over somebody else's, and the answer says what it was, also at a second try)
  somebody && b=$(headsnap) && anew s4 goeson --force --last-save r5 --disk-wait 20 && before "$b" && echo n5 > V/n5 && anew s4 goeson --last-save r6 --disk-wait 20 && before "$b" || { cat out.txt; fail "--force --last-save: before them $b"; return 1; }
  # (a start that couldn't be told when the mark was made, nor now)
  anew "" marked && anew "" stays 1 push V || { fail "a start that can't be told"; return 1; }
  # (without a restart --last-save says nothing of one)
  marked && echo new > V/new && goeson --last-save r7 --disk-wait 20 && [ -z "$(jget out.txt restarted_since_mark)" ] || { cat out.txt; fail "--last-save on the same start"; return 1; }
}
itemls10() { # what a push of a marked folder is about to make HEAD stands in the mark before it is: killed right after that, or before, the next goes on; one that
            # loses HEAD puts back what stood there; and where it can't be written HEAD stays, but for --last-save
  needhooks || return 1
  local how again versions a b c g n hook="$PWD/pause-mk" pid rc inplace=1
  markkept() { rm -rf h.was V.was && cp -a h h.was && cp -a V V.was && s3 get HEAD > head.was; }
  marked && echo new > V/new && markkept && a=$(headsnap) || return 1
  stopat "HEAD moved" push V && [ "$(headsnap)" != "$a" ] && unnoted && [ "$(inmark next)" = "$(headsnap)" ] && [ "$(inmark had.Version)" = "$a" ] && expect 0 v status V && grep -q "can't be synced" out.txt && unsure "killed after HEAD moved" && goeson same && echo m > V/m && goeson || { cat out.txt err.txt; fail "killed right after HEAD moved"; return 1; }
  # (one push done, and the second killed just before HEAD moves)
  markkept; b=$(headsnap); echo k > V.was/k; stopat "move HEAD" push V && [ "$(headsnap)" = "$b" ] && [ "$(inmark had.Version)" = "$b" ] && [ "$(inmark next)" != "$b" ] && goeson || { cat out.txt err.txt nt.err; fail "the second killed before HEAD moved"; return 1; }
  # (--force over somebody else's HEAD, killed before HEAD moves: theirs isn't this folder's)
  marked && a=$(headsnap) && somebody && echo f > V/f && markkept && stopat "move HEAD" push V --force && [ "$(inmark had.Version)" = "$a" ] && stays 3 push V || { cat out.txt err.txt; fail "--force, killed before HEAD moved"; return 1; }
  # (a push of the version before gets to HEAD late, while the next push is under way: that one stops, and the one after it goes on)
  marked && echo late > V/late && markkept && stopat "move HEAD" push V && [ "$(headsnap)" = "$(inmark had.Version)" ] && b=$(inmark next) && s3 get HEAD > head.old && cp "$(themark)" m.was || { fail "a push that was killed"; return 1; }
  python3 -I -c 'import json, sys; h = json.load(open("head.old")); h["snapshot"] = sys.argv[1]; h["generation"] += 1; h["index"] = sys.argv[2].split(); json.dump(h, open("head.late", "w"))' "$b" "$(s3 list repo/index/ | sed 's#.*/##; s# .*##')"
  echo later > V/later; rm -f "$hook".*; SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hook" v --json push V > out.txt 2> err.txt & pid=$!
  waitpause "$hook" $pid && s3 put HEAD head.late; touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 3 ] && cmp "$(themark)" m.was && [ "$(headsnap)" = "$b" ] && goeson && [ "$(inmark had.Version)" = "$b" ] || { cat out.txt err.txt; fail "a push that lost HEAD to the one before it: exit $rc"; return 1; }
  # (what can't be written, with no room for the new mark; and with the directory's sync failing)
  marked && echo w > V/w && cp "$(themark)" m.was && g=$(headsnap) && SBCLOUD_TEST_FAIL_DIRSYNC=5 expect 1 v push V && [ "$(headsnap)" = "$g" ] && python3 -I -c 'import json, sys
a, b = (json.loads(open(f).read().split("\n", 1)[1]) for f in sys.argv[1:]); sys.exit(a != b)' "$(themark)" m.was && SBCLOUD_TEST_FAIL_DIRSYNC=5 expect 0 last wr && [ "$(headsnap)" != "$g" ] && notrec other || { cat out.txt err.txt; fail "a mark that can't be written"; return 1; }
}
itemls12() { # a volume without a HEAD, whose first push stores its version, and then the disk doesn't say that it has the files: the folder's next push makes HEAD, the last
             # one too, as long as every version that is stored is one of its own
  needhooks || return 1
  local how again versions n a name=$SBCLOUD_NAME
  nohead() { export SBCLOUD_NAME=$name-$1; note_start first && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v --json push V && [ "$(jget out.txt error)" = not-on-disk ] && a=$(jget out.txt stored) && [ ${#a} = 64 ] && [ "$(s3 list repo/snapshots/ | sed 's#.*/##; s# .*##')" = "$a" ] && grep -q "$a" err.txt && [ "$(inmark had)" = NoHead ] && [ "$(inmark next)" = "$a" ] || { cat out.txt err.txt; fail "$1: the first push"; return 1; }; }
  head1() { cp out.txt ans.txt && cp err.txt ans.err && [ "$(gen_n)" = 1 ] && notrec && ! unmarked && [ "$(inmark next)" = "$(headsnap)" ] && [ -f V/one ] && rm -rf got && expect 0 $B pull --to got && [ "$(cat got/one)" = 1 ]; } # (HEAD is there, and has V's files. The answer is in ans.txt)
  nowhere() { local f=$1 n; shift; n=$(nsnaps); expect $f v --json "$@" && ! s3 get HEAD > /dev/null 2>&1 && [ "$(nsnaps)" = "$n" ] || { cat out.txt err.txt; fail "$*: HEAD is there, or something was stored"; return 1; }; }
  nohead push && nowhere 5 sync V && nowhere 5 status V && nowhere 5 pull --to V && mkdir T1 && echo t > T1/t && nowhere 5 push T1 && nowhere 0 push V --plan && expect 0 v --json push V && head1 && [ "$(inmark had)" = NoHead ] || { cat out.txt err.txt; fail "a push"; return 1; }
  echo b > V/b && goeson && [ -z "$(inmark word)" ] && [ "$(inmark stored)" = "[]" ] && expect 0 $B pull --to T2 && [ "$(cat T2/b)" = b ] && stays 1 sync V && stays 1 pull --to V || { fail "the push after it"; return 1; }
  nohead last && expect 0 last l1 && head1 && [ "$(headid)" = l1 ] && [ -z "$(jget ans.txt restarted_since_mark)" ] || { cat out.txt err.txt; fail "--last-save"; return 1; }
  # (after another start: an ordinary push stops, --last-save names the version from before it, at a second try too)
  nohead restart && anew s2 nowhere 1 push V && echo 2 > V/two && anew s2 killstored push V --last-save l2 --disk-wait 20 && [ "$(nsnaps)" = 2 ] && anew s2 expect 0 last l3 && head1 && [ "$(jget ans.txt restarted_since_mark.stored_before)" = "$a" ] && [ -z "$(jget ans.txt restarted_since_mark.head_before)" ] && grep -q "no HEAD before it; the last version that was stored is $a" ans.err || { cat out.txt err.txt; fail "after another start"; return 1; }
  # (two that failed, with something new each time; and one that was killed when its version was stored, and before anything was noted of it)
  nohead twice && echo 2 > V/two && expect 1 env HOME="$PWD/h" SBCLOUD_TEST_FAIL_DIRSYNC=5 $SBH --json push V && [ "$(jget out.txt stored)" != "$a" ] && [ "$(nsnaps)" = 2 ] && echo 3 > V/three && expect 0 last l4 && head1 && [ "$(cat got/three)" = 3 ] || { cat out.txt err.txt; fail "two that failed"; return 1; }
  nohead killed && echo 2 > V/two && killstored push V && [ "$(nsnaps)" = 2 ] && [ "$(inmark next)" = "$a" ] && expect 0 last l5 && head1 && [ "$(cat got/two)" = 2 ] || { cat out.txt err.txt nt.err; fail "one that was killed"; return 1; }
  # (a version that isn't whole, of an older client's push that failed, beside its own)
  if [ "$(id -u)" != 0 ]; then
    export SBCLOUD_NAME=$name-part; note_start first && mkdir T3 && echo t > T3/t && echo u > T3/u && chmod 000 T3/u && ! SBCLOUD_TEST_OLD_CLIENT=1 $SBH push T3 > /dev/null 2>&1 && [ "$(nsnaps)" = 1 ] && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v push V && [ "$(nsnaps)" = 2 ] && expect 0 last l6 && head1 || { cat out.txt err.txt; fail "beside one that isn't whole"; return 1; }
  fi
  # (a version of somebody else's, stopped as well, and one that can't be read: a person decides. And somebody else's HEAD)
  for n in other unread; do
    nohead $n && { [ $n = unread ] || { rm -rf T4 h4 && mkdir -m 700 h4 && mkdir T4 && echo t > T4/t && for f in $(s3 list repo/snapshots/ | sed 's# .*##'); do s3 get "$f" > keep.snap && s3 delete "$f"; done && HOME="$PWD/h4" SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 $SBH push T4 && s3 put "$f" keep.snap && [ "$(nsnaps)" = 2 ]; }; } || { fail "$n: the start"; return 1; }
    [ $n = other ] || { echo damaged > dam && s3 put "repo/snapshots/$(printf '%064d' 7)" dam; }
    nowhere 5 push V && nowhere 5 push V --last-save l7 --disk-wait 9 && nowhere 5 push V --force || { fail "$n beside its own"; return 1; }
  done
  nohead theirs && rm -f hd.*; SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/hd" v --json push V > out.txt 2> err.txt & n=$!
  waitpause "$PWD/hd" $n && for f in $(s3 list repo/snapshots/ | sed 's# .*##'); do s3 get "$f" > "keep.${f##*/}" && s3 delete "$f"; done && mkdir T5 && echo t > T5/t && expect_quiet 0 $B push T5; touch hd.go; wait $n; n=$?
  [ $n = 3 ] && [ "$(inmark had)" = NoHead ] && rm -rf got && expect 0 $B pull --to got && [ "$(cat got/t)" = t ] && stays 3 push V && stays 3 push V --last-save l8 --disk-wait 9 || { cat out.txt err.txt; fail "somebody else's HEAD: exit $n"; return 1; }
  # (a person makes the stored version HEAD)
  nohead repair && expect 0 v repair-head --apply --snapshot "$a" && goeson same && echo b > V/b && goeson || { cat out.txt err.txt; fail "after a repair"; return 1; }
  export SBCLOUD_NAME=$name
}
expect_quiet() { local want=$1 rc; shift; "$@" > quiet.out 2>&1; rc=$?; [ $rc = $want ] || { cat quiet.out; fail "$* exited $rc, wanted $want"; }; }
killstored() { # V's command is killed when its version is stored, and nothing was noted of it yet
  local pid; rm -f "$PWD"/kl.*; HOME="$PWD/h" SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/kl" $SBH "$@" > nt.out 2> nt.err & pid=$!
  waitpause "$PWD/kl" $pid && kill -9 $pid; wait $pid 2> /dev/null; [ $? = 137 ] || { cat nt.err; fail "$* wasn't killed"; }
}
itemls13() { # a new volume's first push is killed when its version is stored and before HEAD, in a folder that isn't marked; a person makes that version HEAD, and
             # meanwhile a file of the folder was changed and one deleted. Killed before it had noted what it was about to publish: a push ends with exit 3, and one with
             # --force makes the folder HEAD as it is, unless somebody else's HEAD comes meanwhile. After it had: a push goes on by itself. The folder is only read
  needhooks || return 1
  local how again versions a n f g pid rc name=$SBCLOUD_NAME
  first() { export SBCLOUD_NAME=$name-$1; note_start first && echo gone > V/gone; }
  # (the version $a is stored, and nothing else; a person takes it. The folder isn't as it was then)
  repaired() { ! s3 get HEAD > /dev/null 2>&1 && [ "$(nsnaps)" = 1 ] && unmarked && a=$(s3 list repo/snapshots/ | sed 's#.*/##; s# .*##') && nohd 5 push V && expect 0 $B repair-head --apply --snapshot "$a" && [ "$(headsnap)" = "$a" ] && echo newer > V/one && rm V/gone && f=$(files) && g=$(gen_n); }
  nohd() { expect $1 v "${@:2}" && ! s3 get HEAD > /dev/null 2>&1; }
  same() { [ "$(files)" = "$f" ] && [ "$(cat V/one)" = newer ] && [ ! -e V/gone ]; }
  saved() { rm -rf got && expect 0 $B pull --to got && [ -z "$(diff -r V got)" ] && [[ " $(logids) " = *" $a "* ]] && rm -rf got && expect 0 $B pull --rev "$a" --to got && [ "$(cat got/one got/gone | xargs)" = "1 gone" ]; }
  # a) before the note
  first a && killstored push V && unnoted && repaired && expect 3 v --json push V && same && [ "$(headsnap)" = "$a" ] || { cat out.txt err.txt; fail "killed before the note: a push"; return 1; }
  # (a status shows what a --force would take away and change)
  expect 0 v --json status V && [ "$(python3 -I -c 'import json; print(*sorted(c["kind"] + c["path"] for c in json.load(open("out.txt"))["local_changes"]))')" = "-/gone M/one" ] && same || { cat out.txt err.txt; fail "killed before the note: status"; return 1; }
  expect 0 v --json push V --force --plan && same && [ "$(headsnap)" = "$a" ] && expect 0 v --json push V --force && same && [ "$(gen_n)" = $((g + 1)) ] && saved && echo more > V/more && expect 0 v --json push V && [ "$(gen_n)" = $((g + 2)) ] && saved || { cat out.txt err.txt; fail "killed before the note: push --force"; return 1; }
  # (somebody else's HEAD while that --force runs)
  first c && killstored push V && repaired && rm -f fo.* && expect 0 $B pull --to T6 && echo theirs > T6/theirs || return 1
  SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/fo" v --json push V --force > out.txt 2> err.txt & pid=$!
  waitpause "$PWD/fo" $pid && expect_quiet 0 $B push T6 && n=$(headsnap); touch fo.go; wait $pid; rc=$?
  [ $rc = 3 ] && [ "$(headsnap)" = "$n" ] && same && rm -rf got && expect 0 $B pull --to got && [ "$(cat got/theirs)" = theirs ] || { cat out.txt err.txt; fail "somebody else's HEAD while --force runs: exit $rc"; return 1; }
  # b) after the note (at which step that is differs: a new volume for each try)
  for n in $(seq 40); do
    first b$n && ! SBCLOUD_TEST_STEP=stop@$n v push V > nt.out 2> nt.err || return 1
    ! grep -q "the step move HEAD" nt.err || break
  done
  ! unnoted && repaired && expect 0 v --json push V && same && [ "$(gen_n)" = $((g + 1)) ] && saved && expect 0 v sync V && same && echo more > V/more && expect 0 v --json push V && [ "$(gen_n)" = $((g + 2)) ] && saved || { cat out.txt err.txt nt.err; fail "killed after the note"; return 1; }
  export SBCLOUD_NAME=$name
}
itemls11() { # a mark that is damaged or can't be read: nothing is known of the folder, so every command stops but --force
  needhooks || return 1
  local how again versions n m
  for n in damaged empty unreadable; do
    marked && echo d > V/dd && m=$(themark) || return 1
    case $n in damaged) printf x >> "$m";; empty) : > "$m";; *) [ "$(id -u)" != 0 ] || continue; chmod 000 "$m";; esac
    for f in "push V" "push V --plan" "push V --last-save x --disk-wait 20" "push V --keep-both" "sync V" "pull --to V" "pull d --to V"; do
      g=$(headsnap) && expect 1 v --json $f && [ "$(jget out.txt error)" = not-on-disk ] && [ "$(headsnap)" = "$g" ] && [ -f V/dd ] || { chmod 600 "$m"; cat out.txt err.txt; fail "$n: $f"; return 1; }
    done
    expect 0 v --json status V && [ "$(jget out.txt not_on_disk.restarted_since_mark)" = True ] && somebody && goeson --force && echo e > V/e && goeson && unsure "$n, after --force" || { chmod 600 "$m"; cat out.txt err.txt; fail "$n: --force"; return 1; }
  done
}
# (V's push is refused just before HEAD moves: too old by then. The volume's HEAD, or that it has none, is as it was)
tooold() {
  local pid rc g; rm -f "$PWD"/rf.*; echo 0s > rf.shift; g=$(s3 get HEAD 2> /dev/null | md5sum)
  SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE="$PWD/rf.shift" SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/rf" v --json push V "$@" > out.txt 2> err.txt & pid=$!
  waitpause "$PWD/rf" $pid; echo 3d > rf.shift; touch rf.go; wait $pid; rc=$?
  [ $rc = 3 ] && [ "$(jget out.txt stale_reason)" = age ] && [ "$(s3 get HEAD 2> /dev/null | md5sum)" = "$g" ] || { cat out.txt err.txt; fail "push $*: exit $rc, wanted 3 for its age"; }
}
itemls14() { # a push of a marked folder that doesn't get to HEAD, refused or killed, is nobody's word for the files after another start of the machine, nor does it
             # lose what the mark knows: which HEAD is the folder's own, which versions it has stored, and what was there before that start
  needhooks || return 1
  local how again versions a b n pid rc name=$SBCLOUD_NAME inplace=1
  own() { [ "$(inmark had.Version)" = "$1" ] && [ "$(inmark start)" != s2 ]; }
  force() { marked && echo f > V/f && note_keep && a=$(headsnap); }
  # --force after another start: refused, killed just before HEAD moves, and just after. An ordinary push stops as before
  force && anew s2 tooold --force && own "$a" && [ -z "$(inmark next)" ] && anew s2 stays 1 push V && anew s2 goeson --force || { fail "--force, refused"; return 1; }
  force && anew s2 stopat "move HEAD" push V --force && [ "$(headsnap)" = "$a" ] && own "$a" && anew s2 stays 1 push V && anew s2 goeson --force && echo g > V/g && anew s2 goeson || { cat nt.err; fail "--force, killed before HEAD moved"; return 1; }
  force && anew s2 stopat pushed push V --force && b=$(headsnap) && [ "$b" != "$a" ] && [ "$(inmark next)" = "$b" ] && own "$a" && anew s2 stays 1 push V && anew s2 goeson same --force && echo g > V/g && anew s2 goeson || { cat nt.err; fail "--force, killed after HEAD moved"; return 1; }
  # (and that can't be written: HEAD has moved, so the push is done, and says so)
  force; rm -f mv.*; anew s2 env SBCLOUD_TEST_PAUSE_HEAD_MOVED="$PWD/mv" HOME="$PWD/h" $SBH --json push V --force > out.txt 2> err.txt & pid=$!
  waitpause "$PWD/mv" $pid; n=$(themark); mkdir "${n%.not-on-disk}.tmp"; touch mv.go; wait $pid; rc=$?; b=$(headsnap)
  [ $rc = 0 ] && [ "$b" != "$a" ] && [ "$(jget out.txt head.snapshot)" = "$b" ] && notrec && grep -q "warning: HEAD has the folder, but .*may need it once more" err.txt && [ "$(inmark next)" = "$b" ] && own "$a" && rmdir "${n%.not-on-disk}.tmp" && anew s2 stays 1 push V || { cat out.txt err.txt; fail "--force, and nothing can be written after HEAD moved: exit $rc"; return 1; }
  # (that HEAD is the folder's own, though only as the version that was to be HEAD, and the next push writes over that: killed, and refused, before HEAD moves)
  echo b > V/b && note_keep && anew s2 stopat "move HEAD" push V --last-save b1 --disk-wait 20 && [ "$(headsnap)" = "$b" ] && own "$b" && [ "$(inmark next)" != "$b" ] && anew s2 goeson --last-save b2 --disk-wait 20 && [ "$(jget out.txt restarted_since_mark.head_before)" = "$a" ] || { cat out.txt err.txt nt.err; fail "the push after it, killed"; return 1; }
  note_back && anew s2 tooold --last-save b3 --disk-wait 20 && own "$b" && [ "$(inmark next)" = "$b" ] && anew s2 goeson --last-save b4 --disk-wait 20 && [ "$(jget out.txt restarted_since_mark.head_before)" = "$a" ] || { cat out.txt err.txt; fail "the push after it, refused"; return 1; }
  # a volume without a HEAD: its first push, in a folder that isn't marked, is refused when the disk has said that it lost something. The version stays the folder's own
  first() { export SBCLOUD_NAME=$name-$1; note_start first; }
  only() { ! s3 get HEAD > /dev/null 2>&1 && [ "$(nsnaps)" = "$1" ] && [ "$(inmark had)" = NoHead ] && [ -n "$(inmark word)" ]; }
  first a && SBCLOUD_TEST_FAIL_SYNCFS=5 tooold --last-save f1 --disk-wait 20 && a=$(jget out.txt stored) && [ ${#a} = 64 ] && only 1 && [ "$(inmark stored)" = "['$a']" ] && [ -z "$(inmark next)" ] && echo 2 > V/two && expect 0 last f2 && notrec && [ "$(gen_n)" = 1 ] && rm -rf got && expect 0 $B pull --to got && [ "$(cat got/one got/two | xargs)" = "1 2" ] || { cat out.txt err.txt; fail "a first push that was refused"; return 1; }
  # (after another start: the last version from before it stays the one that is named, though a later one is stored)
  first b && SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v --json push V && a=$(jget out.txt stored) && echo 2 > V/two && anew s2 tooold --last-save f3 --disk-wait 20 && [ "$(jget out.txt stored)" != "$a" ] && only 2 && [ "$(inmark stored_before)" = "$a" ] && anew s2 expect 0 last f4 && [ "$(jget out.txt restarted_since_mark.stored_before)" = "$a" ] && [ "$(gen_n)" = 1 ] && grep -q "the last version that was stored is $a" err.txt || { cat out.txt err.txt; fail "a first push that was refused after another start"; return 1; }
  # (and the answer names the version of an ordinary one that is refused)
  first c && tooold && a=$(jget out.txt stored) && [ ${#a} = 64 ] && [ "$(s3 list repo/snapshots/ | sed 's#.*/##; s# .*##')" = "$a" ] && unmarked || { cat out.txt err.txt; fail "the answer of a first push that is refused"; return 1; }
  export SBCLOUD_NAME=$name
}
itemls15() { # a mark that is damaged or can't be read, and its folder is gone: any folder there would count as it, so a pull to that place stops before it writes
             # anything, and names the file; another place works, and so does this one once a person has deleted that file
  needhooks || return 1
  local how again versions n m g f
  for n in damaged empty unreadable; do
    marked && m=$(themark) && rm -rf V W || return 1
    case $n in damaged) printf x >> "$m";; empty) : > "$m";; *) [ "$(id -u)" != 0 ] || continue; chmod 000 "$m";; esac
    g=$(ls -la --time-style=full-iso "$m")
    halts() { expect 1 v --json "$@" && [ "$(jget out.txt error)" = not-on-disk ] && grep -qF "$m" err.txt && [ "$(ls -la --time-style=full-iso "$m")" = "$g" ]; }
    for f in "pull --to V" "pull --to V --plan" "pull --to V/../V" "pull d --to V" "sync V --delete-gone"; do halts $f && [ ! -e V ] || { chmod 600 "$m"; cat out.txt err.txt; fail "$n: $f"; return 1; }; done
    mkdir V && halts pull --to V && [ -z "$(ls -A V)" ] && rmdir V && expect 0 v pull --to W && expect 0 v sync W && rm "$m" && expect 0 v pull --to V && [ -z "$(diff -r V W)" ] && unmarked && expect 0 v sync V || { chmod 600 "$m" 2> /dev/null; cat out.txt err.txt; fail "$n: the ways on"; return 1; }
  done
}
note_keep() { rm -rf h.was V.was && cp -a h h.was && cp -a V V.was && s3 get HEAD > head.was; } # as it is now, for note_back
itemls7() { # notes of pushes that were stopped: the folder's own, damaged, and a path's --delete into it; one of a push that never got to HEAD doesn't make a later
            # pull that stops forget the folder's record; another volume's entry of an older version counts as changed; the words when the states can't be
            # listed; and an earlier note is there again when the next one's couldn't be made sure
  needhooks || return 1
  local how again versions n name=$SBCLOUD_NAME
  note_start first && stopat "move HEAD" push V; n=$(echo h/.sb-cloud/*.publishing); [ -f "$n" ] && ! grep -q "$PWD/V" h/.sb-cloud/"$SBCLOUD_NAME".json 2> /dev/null || { ls h/.sb-cloud; fail "no note of a first push"; return 1; }
  export SBCLOUD_NAME=$name; mv "$n" "h/.sb-cloud/$name.${n#*"$name"-n.}"; n=$(echo h/.sb-cloud/*.publishing); echo damaged > "$n"
  expect 1 v pull d --to V --delete && grep -q "Pull into a new folder" err.txt && [ -f V/one ] && [ -f V/mine ] && cp "$n" n.was && expect 1 v pull d --to V --delete || { cat err.txt; ls V; fail "a path's --delete over the folder's own damaged note"; return 1; }
  if [ "$(id -u)" != 0 ]; then chmod 000 "$n"; expect 1 v pull d --to V --delete && [ -f V/one ] || { chmod 600 "$n"; cat err.txt; fail "a note that can't be read"; return 1; }; chmod 600 "$n"; fi
  expect 0 v pull --to V --delete && [ ! -f V/one ] || { cat err.txt; fail "the whole volume goes on"; return 1; }
  # (stopped before HEAD moved, its change taken back, x changed by somebody else, and a pull that is stopped after it began)
  note_start push && rm V/mine && expect 0 v push V && expect 0 $B sync A && n=$(v_base) && echo mine > V/mine && note_keep && stopat renamed push V && [ "$(headsnap)" = "$(v_base)" ] && rm V/mine && echo theirs > A/x && expect 0 $B push A || { cat nt.err; fail "no stopped push"; return 1; }
  SBCLOUD_TEST_FAIL_APPLY=1 expect 1 v pull --to V && [ "$(v_base)" = "$n" ] && expect 0 v sync V && [ "$(cat V/x)" = theirs ] && [ "$(v_base)" = "$(headsnap)" ] || { cat out.txt err.txt; fail "a pull that was stopped, after a push that never got to HEAD"; return 1; }
  # (another volume's entry for the folder, as an older version wrote it: without a stamp)
  note_start push && printf '{"%s": {"base": "%064d", "state_version": 1}}' "$PWD/V" 0 > h/.sb-cloud/other.json && note_keep && stopat register push V && expect 1 v sync V && grep -q "or may have been" err.txt || { cat out.txt err.txt; fail "another volume's entry without a stamp"; return 1; }
  # (the states can't be listed: a sync says that, and nothing of --delete)
  if [ "$(id -u)" != 0 ]; then
    note_start push && note_keep && stopat register push V && chmod 300 h/.sb-cloud; expect 1 v sync V; n=$?; chmod 700 h/.sb-cloud
    [ $n = 0 ] && grep -q "can't list the folder states" err.txt && ! grep -q -- "--delete" err.txt || { cat err.txt; fail "states that can't be listed"; return 1; }
  fi
  # (the directory of the next note couldn't be synced: HEAD stays, and the earlier note is there)
  note_start push && note_keep && stopat renamed push V && n=$(echo h/.sb-cloud/*.publishing) && cp "$n" n.was && echo more > V/more && SBCLOUD_TEST_FAIL_DIRSYNC=5 expect 1 v push V && cmp "$n" n.was && expect 0 v push V || { cat out.txt err.txt; fail "the earlier note"; return 1; }
}
itemlk6() { # damaged data in the store, or in the client's cache: a comparison with a version never takes what it can't load for "not there".
            # Every pack with folders damaged in turn, HEAD at the folder's version and moved: the same answer as before, or an error
  needhooks && readsfail_start || return 1
  local cmds=("status S" "status V" "push V --plan" "sync V --plan" "sync S --plan") at where f i rc stopped key
  # (hc: the home with a cache that works)
  rm hm/.cache/rustic && cp -a hm hc && : > hm/.cache/rustic || return 1
  spoil() { python3 -I -c 'import sys; b=open(sys.argv[1],"rb").read(); open(sys.argv[1],"wb").write(bytes(x^255 for x in b))' "$1"; }
  for at in same moved; do
    # (more files where V and S have some, so that HEAD's folders are others than theirs)
    [ $at = same ] || { expect 0 $B sync A && echo more > A/p/more && echo more > A/d/more && expect 0 $B push A; } || return 1
    for i in ${!cmds[@]}; do HOME="$PWD/hc" $SBH ${cmds[i]} > good.$i 2> lk.err; echo $? > rc.$i; done
    for where in store cache; do
      stopped=()
      for f in $(cd hc/.cache/rustic && find . -path '*/data/*' -type f); do
        key=repo/data/$(basename "$(dirname "$f")")/$(basename "$f")
        [ $where = cache ] || { s3 get $key > pack.was && cp pack.was pack.bad && spoil pack.bad && s3 put $key pack.bad; } || return 1
        for i in ${!cmds[@]}; do
          rm -rf h1; if [ $where = store ]; then cp -a hm h1; else cp -a hc h1 && spoil "h1/.cache/rustic/$f"; fi || return 1
          HOME="$PWD/h1" $SBH ${cmds[i]} > lk.out 2> lk.err; rc=$?
          if [ $rc = 1 ] && [ "$(cat rc.$i)" != 1 ]; then
            ! grep -Eq "someone changed|both changed|is gone from HEAD" lk.err || { fail "$at, $where, ${cmds[i]}: $(cat lk.err)"; return 1; }
            # (and no line of the log is shown, unless it is asked for. What stops doesn't hang on that)
            ! grep -q "WARN" lk.err && { SBCLOUD_LOG=info HOME="$PWD/h1" $SBH ${cmds[i]} > lk.out 2> lk.err; [ $? = 1 ] && grep -q " \[INFO\] " lk.err; } || { fail "$at, $where, ${cmds[i]}, with $f damaged, and SBCLOUD_LOG: $(cat lk.err)"; return 1; }
            stopped[i]=$((${stopped[i]:-0} + 1))
          else
            [ $rc = "$(cat rc.$i)" ] && cmp -s good.$i lk.out || { fail "$at, $where, ${cmds[i]}, with $f damaged, exited $rc (was $(cat rc.$i)) and says: $(diff good.$i lk.out; tail -n 2 lk.err)"; return 1; }
          fi
        done
        [ $where = cache ] || s3 put $key pack.was || return 1
      done
      echo "(lk6) HEAD $at, $where: stopped with $(for i in ${!cmds[@]}; do echo -n "${cmds[i]}: ${stopped[i]:-0}, "; done)of $(cd hc/.cache/rustic && find . -path '*/data/*' -type f | wc -l) packs"
      # (each of them needs some pack, but for a push of a folder that HEAD has moved on from: it is refused before it reads any)
      for i in ${!cmds[@]}; do [ "${stopped[i]:-0}" -ge 1 ] || [ "$(cat rc.$i)" = 3 ] || { fail "$at, $where: ${cmds[i]} never stopped"; return 1; }; done
    done
  done
}
itemlk4() { # a read of a pack whose connection drops, and that is answered when it is made again, isn't a failed one: the same answers
  needhooks && readsfail_start || return 1
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "(lk4) needs a local S3 server: skipped"; return 77; }
  local how n
  for how in "status S" "status V" "push V --plan"; do
    rm -rf h1 && cp -a hm h1 && HOME="$PWD/h1" expect 0 $SBH $how && cp out.txt lk.good || return 1
    for n in $(seq 0 99); do
      rm -rf h1 && cp -a hm h1 && HOME="$PWD/h1" dropped 1 p $n 0 $how || return 1
      grep -q "p dropped" dropper.seen || break
      cmp -s lk.good out.txt || { fail "$how, read $((n + 1)) dropped once, says: $(cat out.txt)"; return 1; }
    done
    [ $n -ge 5 ] && [ $n -lt 99 ] || { fail "$how: only $n reads dropped, or it never ended"; return 1; }
    echo "(lk4) $how: each of its $n reads dropped once"
  done
}

itemxc1() { # a command ends with its own exit code each time, though threads of the network client still run by then (a refused one aborted,
            # 134, in up to half of such runs): 160 pushes that have to end with 5, eight at a time; then 40 that succeed
  local rc
  s3 delete HEAD || { fail "deleting HEAD failed"; return 1; }
  seq 160 | xargs -P 8 -I{} sh -c 'mkdir W{} && echo {} > W{}/f && { '"$B"' push W{} > w{}.out 2>&1; echo $?; }' > codes.txt
  [ "$(sort codes.txt | uniq -c | xargs)" = "160 5" ] || { fail "the exit codes: $(sort codes.txt | uniq -c | xargs)"; return 1; }
  printf 'no newline' > A/n
  expect 0 $B repair-head --apply && expect 0 $B push A || return 1
  seq 40 | xargs -P 8 -I{} sh -c "$B"' cat n > c{}.out 2> c{}.err; echo "$? $(cmp c{}.out A/n 2>&1 && echo same)"' > codes.txt
  [ "$(sort codes.txt | uniq -c | xargs)" = "40 0 same" ] || { fail "cat, exit codes and output: $(sort codes.txt | uniq -c | xargs)"; return 1; }
  # (and what can't be written out to the end is no success: 1, not an abort's or a panic's code)
  [ -c /dev/full ] || { echo "(xc1) no /dev/full here: a full disk wasn't tried"; return 78; }
  $B cat n > /dev/full 2> /dev/null; rc=$?
  [ $rc = 1 ] || { fail "cat to a full disk ended with $rc"; return 1; }
  # (the last progress line has the same code, and stderr says why)
  local how
  for how in "cat n" status log ls "forget --show-policy home" "pull --to F1" "push A" "--json status" "--json log" "--json ls" "--json forget --show-policy home"; do
    $B --progress $how > /dev/full 2> p.err; rc=$?
    [ $rc = 1 ] && grep -Eq "writing the output failed|No space left" p.err && [ "$(tail -n 1 p.err | python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d["phase"], d["exit_code"])')" = "done 1" ] || { fail "--progress $how to a full disk ended with $rc: $(tail -n 3 p.err)"; return 1; }
  done
  # (nor does a command stop half-way for it: all is done, to a full disk and into a pipe that nobody reads, and with stderr there as well, which
  #  doesn't count as a failure)
  [ -e F1/n ] && expect 0 $B status F1 || { fail "a pull whose output couldn't be written didn't end"; return 1; }
  echo more > A/more; $B push A > /dev/full 2> p.err; rc=$?
  [ $rc = 1 ] && expect 0 $B cat more && [ "$(cat out.txt)" = more ] || { fail "a push whose output couldn't be written ended with $rc: $(cat p.err)"; return 1; }
  for how in log status "pull --to F1" ls; do
    { sleep 0.2; $B $how 2> p.err; echo $? > rc.txt; } | true
    [ "$(cat rc.txt)" = 1 ] && grep -Eq "writing the output failed|Broken pipe" p.err || { fail "$how into a closed pipe ended with $(cat rc.txt): $(cat p.err)"; return 1; }
  done
  [ "$(cat F1/more)" = more ] || { fail "a pull into a closed pipe didn't end"; return 1; }
  echo again > A/more; $B --progress push A > push.out 2> /dev/full; rc=$?
  [ $rc = 0 ] && expect 0 $B cat more && [ "$(cat out.txt)" = again ] || { fail "a push whose messages couldn't be written ended with $rc"; return 1; }
  $B cat none > /dev/null 2> /dev/full; rc=$?
  [ $rc = 1 ] || { fail "a cat of what isn't there, its message not written, ended with $rc"; return 1; }
}

itemnb1() { # a base a forget removed while a pull registered it: HEAD~2 and HEAD hold the same files (a path removed, then
            # restored); HEAD~2 is pulled into another folder, the pull waits before recording it, and a forget runs to
            # completion (that snapshot's file and its tombstone gone); released, the pull records no base and warns;
            # the folder's next sync, with a change of its own only, succeeds (two-way, no empty-id lookup), and the
            # result pulls byte for byte
  needhooks || return 1
  pushes 1 || return 1
  expect 0 $B rm z || return 1
  expect 0 $B restore z || return 1
  # (A's registration moves to HEAD, so no folder keeps HEAD~2 as its base)
  expect 0 $B pull --to A || return 1
  local hp="$PWD/pause-pull" pp rc; rm -f "$hp".*
  SBCLOUD_TEST_PAUSE_BEFORE_SET_STATE="$hp" $SBH pull --rev HEAD~2 --to Q > pl.out 2>&1 & pp=$!
  waitpause "$hp" $pp || { kill $pp 2>/dev/null; wait $pp; fail "the pull never paused"; return 1; }
  $B --json forget "$SBCLOUD_NAME" --keep-last 1 --apply > fg.json 2> fg.err || { touch "$hp.go"; wait $pp; fail "the forget failed"; return 1; }
  touch "$hp.go"; wait $pp; rc=$?
  [ $rc = 0 ] || { fail "the pull exited $rc"; return 1; }
  grep -q "records no base" pl.out || { fail "no warning that the folder records no base (forget's plan: $(planrows fg.json | tr "\n" "|"))"; return 1; }
  echo mine > Q/mine
  $B sync Q > sy.out 2>&1; rc=$?
  ! grep -qi "not unique" sy.out || { fail "the sync looked up an empty id"; return 1; }
  [ $rc = 0 ] || { fail "the next sync exited $rc: $(grep -v "^ *$" sy.out | tail -n 8 | tr "\n" "|")"; return 1; }
  freshpull Q
}

# (HEAD rewritten without its index list, as an older client wrote it)
makelegacy() { s3 get HEAD | python3 -c 'import json,sys;h=json.load(sys.stdin);h.pop("index",None);sys.stdout.write(json.dumps(h))' > legacy.head && s3 put HEAD legacy.head; }

itemlg1() { # a HEAD with no index list (an older client's) is refused by every writer and every deleting command, before
            # anything is written: push, a resumed push, sync, rm, forget, prune and squash exit 1 with error
            # "head-without-index-list"; HEAD and the index files are as they were; reads still work
  needhooks || return 1
  local rc c
  head -c 12000000 /dev/urandom > A/big1; packs > pb.txt || return 1
  interrupted 2 || return 1
  makelegacy || return 1
  s3 list repo/index/ | sort > ix.before
  for c in "push A" "sync A" "rm z" "forget $SBCLOUD_NAME --keep-last 1 --apply" "prune $SBCLOUD_NAME --apply" "squash $SBCLOUD_NAME --apply"; do
    $B --json $c > lg.json 2> lg.err; rc=$?
    [ $rc = 1 ] && [ "$(jget lg.json error)" = head-without-index-list ] || { fail "$c: exit $rc, error $(jget lg.json error); wanted 1, head-without-index-list"; return 1; }
    cmp -s legacy.head <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  s3 list repo/index/ | sort | cmp -s ix.before - || { fail "index files changed"; return 1; }
  expect 0 $B status || return 1
  rm -rf P && expect 0 $B pull --to P || return 1
}

itemlg2() { # the migration: repair-head's dry run on a HEAD with no index list says so (head_found.state "ok", index_list
            # "missing"); --apply writes the list (the same snapshot, the next generation); the next push publishes, and
            # HEAD verifies in full and pulls byte for byte. An older version whose packs are gone doesn't stand in the way: it is
            # rejected, which the dry run says too
  local g k old; packs > p0.txt; head -c 5000 /dev/urandom > A/old && expect 0 $B push A && old=$(headsnap) && packs > p1.txt && rm A/old && expect 0 $B push A || return 1
  for k in $(comm -13 p0.txt p1.txt | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  makelegacy || return 1
  g=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["generation"])' legacy.head)
  $B --json repair-head > dry.json 2> /dev/null || { fail "the dry run failed"; return 1; }
  [ "$(jget dry.json head_found.state)" = ok ] && [ "$(jget dry.json head_found.index_list)" = missing ] || { fail "the dry run: $(head -c 300 dry.json)"; return 1; }
  [ "$(jget dry.json rejected.0.snapshot)" = "$old" ] || { fail "the dry run doesn't reject the version without its packs"; return 1; }
  $B --json repair-head --apply --expect-head "$(jget dry.json head_validator)" > ap.json 2> /dev/null || { fail "the migration failed: $(head -c 300 ap.json)"; return 1; }
  [ "$(jget ap.json applied)" = True ] && [ "$(gen_n)" = $((g + 1)) ] || { fail "the migration didn't write HEAD at the next generation"; return 1; }
  s3 get HEAD | python3 -c 'import json,sys;sys.exit(0 if json.load(sys.stdin).get("index") else 1)' || { fail "HEAD still has no index list"; return 1; }
  [ "$(s3 get LAST_EDIT | python3 -c 'import json,sys; print(json.load(sys.stdin)["generation"])')" = $((g + 1)) ] || { fail "the move to generation $((g + 1)) isn't recorded"; return 1; }
  echo after > A/after && expect 0 $B push A || return 1
  verified A
}

itemlg3() { # the migration loses its compare-and-swap: another writer moves HEAD between its read and its write; exit 3
            # (head_changed with --expect-head), nothing written, no retry; HEAD is the other writer's
  needhooks || return 1
  s3 get HEAD > racer.head || return 1
  makelegacy || return 1
  $B --json repair-head > dry.json 2> /dev/null
  SBCLOUD_TEST_HOOK=repair-before-cas:$PWD/racer.head $SBH --json repair-head --apply --expect-head "$(jget dry.json head_validator)" > ap.json 2> ap.err; local rc=$?
  [ $rc = 3 ] && [ "$(jget ap.json error)" = head_changed ] || { fail "the raced migration exited $rc, error $(jget ap.json error); wanted 3 head_changed"; return 1; }
  same_head racer.head || { fail "the migration overwrote the other writer's HEAD"; return 1; }
}

itemfr1() { # two first pushes to a fresh volume (no HEAD, no snapshots), both held after loading (nothing) and before
            # writing a snapshot: the first released publishes; the second's conditional create of HEAD fails, and it
            # exits 3 without retrying; HEAD verifies in full and pulls byte for byte as the winner's folder
  needhooks || return 1
  local v=$SBCLOUD_NAME-fp h1="$PWD/pause-1" h2="$PWD/pause-2" p1 p2 rc; rm -f "$h1".* "$h2".*
  SBCLOUD_NAME=$v $B init > /dev/null 2>&1 || { fail "init failed"; return 1; }
  mkdir -p F1 F2 && echo one > F1/one && echo two > F2/two
  ( export HOME="$PWD/c1/home"; mkdir -p "$HOME"; chmod 700 "$HOME"; SBCLOUD_NAME=$v SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$h1" exec $SBH push F1 ) > f1.out 2>&1 & p1=$!
  ( export HOME="$PWD/c2/home"; mkdir -p "$HOME"; chmod 700 "$HOME"; SBCLOUD_NAME=$v SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$h2" exec $SBH push F2 ) > f2.out 2>&1 & p2=$!
  waitpause "$h1" $p1 && waitpause "$h2" $p2 || { kill $p1 $p2 2>/dev/null; wait; fail "the pushes never both paused"; return 1; }
  touch "$h1.go"; wait $p1; rc=$?
  [ $rc = 0 ] || { touch "$h2.go"; wait $p2; fail "the first push exited $rc"; return 1; }
  touch "$h2.go"; wait $p2; rc=$?
  [ $rc = 3 ] || { fail "the second push exited $rc, wanted 3: $(tail -n 2 f2.out)"; return 1; }
  ! grep -q "publishing again" f2.out || { fail "the second push retried"; return 1; }
  # (the losing push's own index files stay, named by no HEAD: no writer loads them (only HEAD's list) and no prune
  #  deletes them (only what a replaced HEAD named); listed here for the record)
  echo "(fr1) index files no HEAD names (the losing push's): $(comm -13 <(SBCLOUD_NAME=$v s3 get HEAD | python3 -c 'import json,sys;print("\n".join(sorted(json.load(sys.stdin)["index"])))') <(SBCLOUD_NAME=$v s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort) | tr '\n' ' ')"
  SBCLOUD_NAME=$v $B --json repair-head > rh.json 2> /dev/null
  [ "$(jget rh.json head_found.state)" = ok ] || { fail "HEAD fails full verification: $(head -c 300 rh.json)"; return 1; }
  rm -rf FPV && ( export HOME="$PWD/c3/home"; mkdir -p "$HOME" && chmod 700 "$HOME" && SBCLOUD_NAME=$v exec $B pull --to FPV ) > /dev/null 2>&1 && diff -r F1 FPV > /dev/null \
    || { fail "a new client's pull isn't the winner's folder"; return 1; }
}

itemlg4() { # volumes an older build made: one with an empty folder pushed (its HEAD still names the index file holding
            # the empty tree: a push always writes one), and one only initialized (no HEAD, no snapshots); this build
            # pushes to both (exit 0), and HEAD verifies in full and pulls byte for byte
  [ -x "${SB_OLD:-}" ] || { echo "(lg4) skipped: SB_OLD names no older build"; return 77; }
  local v rc
  mkdir -p E && v=$SBCLOUD_NAME-o1
  ( export SBCLOUD_NAME=$v; $SB_OLD init && $SB_OLD push E ) > old.out 2>&1 || { fail "the older build couldn't push an empty folder"; return 1; }
  SBCLOUD_NAME=$v s3 get HEAD | python3 -c 'import json,sys;sys.exit(0 if json.load(sys.stdin).get("index") else 1)' \
    || { fail "the older build's HEAD for an empty folder names no index list"; return 1; }
  echo now > E/now && SBCLOUD_NAME=$v $B push E > p.out 2>&1 || { fail "this build couldn't push to the older empty volume: $(tail -n 2 p.out)"; return 1; }
  ( export SBCLOUD_NAME=$v; $B --json repair-head ) > rh.json 2> /dev/null
  [ "$(jget rh.json head_found.state)" = ok ] || { fail "HEAD fails full verification"; return 1; }
  v=$SBCLOUD_NAME-o2; mkdir -p E2 && echo one > E2/one
  ( export SBCLOUD_NAME=$v; $SB_OLD init ) > /dev/null 2>&1 || { fail "the older build couldn't init"; return 1; }
  SBCLOUD_NAME=$v $B push E2 > p2.out 2>&1 || { fail "this build couldn't make the first push to an initialized volume: $(tail -n 2 p2.out)"; return 1; }
  SBCLOUD_NAME=$v s3 get HEAD | python3 -c 'import json,sys;sys.exit(0 if "index" in json.load(sys.stdin) else 1)' || { fail "this build's HEAD has no index field"; return 1; }
}

itemlg5() { # the migration leaves out an index file naming a pack that's gone: a crashed push leaves its index file and
            # packs (named by no HEAD), one of those packs is then removed, and HEAD is an older client's (no list); the
            # migration publishes a list without that index file (reported); pushing the same data again uploads it, and
            # HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  local hook="$PWD/pause-snap" pid w pk
  head -c 400000 /dev/urandom > A/late; rm -f "$hook".*; packs > pb.txt || return 1
  SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hook" $SBH push A > push1.out 2>&1 & pid=$!
  waitpause "$hook" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the push never paused"; return 1; }
  w=$(comm -13 <(s3 get HEAD | python3 -c 'import json,sys;print("\n".join(sorted(json.load(sys.stdin)["index"])))') <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort) | head -1)
  kill -9 $pid; wait $pid 2>/dev/null
  pk=$(comm -13 pb.txt <(packs) | head -1 | cut -d' ' -f1)
  [ -n "$w" ] && [ -n "$pk" ] && s3 delete "$pk" || { fail "no crashed push's index file and pack to work with"; return 1; }
  makelegacy || return 1
  $B --json repair-head --apply > ap.json 2> ap.err || { fail "the migration failed: $(tail -n 2 ap.err)"; return 1; }
  python3 -c 'import json,sys;sys.exit(0 if sys.argv[2] in json.load(open(sys.argv[1])).get("index_dropped",[]) else 1)' ap.json "$w" \
    || { fail "the migration didn't report leaving out the index file naming the removed pack"; return 1; }
  ! s3 get HEAD | grep -q "$w" || { fail "HEAD names the index file whose pack is gone"; return 1; }
  $B --json push A > p.json 2> p.err || { fail "the push after the migration failed: $(tail -n 2 p.err)"; return 1; }
  [ "$(jget p.json summary.data_added)" -ge 300000 ] || { fail "the push reused the removed pack's data ($(jget p.json summary.data_added) bytes added)"; return 1; }
  verified A
}

itemvs1() { # verification sees only HEAD's list: HEAD's list made to omit an index file its snapshot needs, which is
            # still in the store unlisted; repair-head's full verify must not say ok (index_source "list"), and a new
            # client's pull fails too: the verdict matches what a reader gets
  local before rc
  before=$(s3 get HEAD | python3 -c 'import json,sys;print(" ".join(json.load(sys.stdin)["index"]))')
  head -c 300000 /dev/urandom > A/only && expect 0 $B push A || return 1
  s3 get HEAD | python3 -c 'import json,sys
h=json.load(sys.stdin); old=set(sys.argv[1].split())
new=[i for i in h["index"] if i not in old]
assert new, "no new index file"
h["index"]=[i for i in h["index"] if i not in new]; sys.stdout.write(json.dumps(h))' "$before" > cut.head || { fail "the push wrote no index file of its own"; return 1; }
  s3 put HEAD cut.head || return 1
  $B --json repair-head > rh.json 2> /dev/null
  [ "$(jget rh.json head_found.state)" != ok ] && [ "$(jget rh.json head_found.index_source)" = list ] \
    || { fail "verify said $(jget rh.json head_found.state) with a needed index file left out of HEAD's list"; return 1; }
  ( export HOME="$PWD/vs1/home"; mkdir -p "$HOME"; chmod 700 "$HOME"; exec $B pull --to VP ) > vp.out 2>&1; rc=$?
  [ $rc != 0 ] || { fail "a new client's pull succeeded, though verify said not ok"; return 1; }
}

itemvs2() { # an older client's HEAD (no list) beside a crashed push's index file whose packs were removed: repair-head
            # --apply --snapshot is refused (no other republish of a HEAD with no list); the migration publishes a list
            # without that file; the same bytes pushed again are uploaded, and HEAD verifies in full and pulls byte for
            # byte
  needhooks || return 1
  local hook="$PWD/pause-snap" pid w rc snap
  head -c 400000 /dev/urandom > A/late; rm -f "$hook".*; packs > pb.txt || return 1
  SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hook" $SBH push A > push1.out 2>&1 & pid=$!
  waitpause "$hook" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the push never paused"; return 1; }
  w=$(comm -13 <(s3 get HEAD | python3 -c 'import json,sys;print("\n".join(sorted(json.load(sys.stdin)["index"])))') <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort) | head -1)
  kill -9 $pid; wait $pid 2>/dev/null
  for k in $(comm -13 pb.txt <(packs) | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  [ -n "$w" ] || { fail "no crashed push's index file"; return 1; }
  makelegacy || return 1
  snap=$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["snapshot"])' legacy.head)
  $B --json repair-head > dry.json 2> /dev/null
  $B --json repair-head --apply --snapshot "$snap" --expect-head "$(jget dry.json head_validator)" > ap.json 2> /dev/null; rc=$?
  [ $rc = 1 ] && [ "$(jget ap.json error)" = head-without-index-list ] || { fail "--apply --snapshot on a HEAD with no list: exit $rc, error $(jget ap.json error)"; return 1; }
  cmp -s legacy.head <(s3 get HEAD) || { fail "HEAD was written"; return 1; }
  $B --json repair-head --apply --expect-head "$(jget dry.json head_validator)" > mig.json 2> mig.err || { fail "the migration failed: $(tail -n 2 mig.err)"; return 1; }
  ! s3 get HEAD | grep -q "$w" || { fail "the migration published the index file whose packs were removed"; return 1; }
  rm -f "$HOME"/.sb-cloud/*.pushing 2>/dev/null
  $B --json push A > p.json 2> p.err || { fail "pushing the same bytes again failed: $(tail -n 2 p.err)"; return 1; }
  [ "$(jget p.json summary.data_added)" -ge 300000 ] || { fail "the push reused the removed packs' data"; return 1; }
  verified A
}

# (a prune of a forgotten version that replaces index files, killed at pause $1: right after its winning
#  compare-and-swap, or between its index deletes and its pack deletes)
crashprune() {
  fenceprep || return 1; rm -f A/big
  local hq="$PWD/pause-crash" pq; rm -f "$hq".*
  env "SBCLOUD_TEST_PAUSE_$1=$hq" SBCLOUD_TEST_SERVER_CLOCK_SHIFT=3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> /dev/null & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune never reached $1"; return 1; }
  kill -9 $pq; wait $pq 2>/dev/null
  return 0
}

itemcr1() { # a prune killed right after its compare-and-swap of HEAD's list, before any delete: HEAD verifies in full and
            # pulls byte for byte; then an older CLI's push (the build hosts run today), and HEAD still verifies and pulls
  needhooks || return 1
  crashprune AFTER_HEAD_REWRITE || return 1
  verified A || return 1
  [ -x "${SB_OLD:-}" ] || { echo "(cr1) the older CLI's push skipped: SB_OLD names no older build"; return 77; }
  echo after > A/after && $SB_OLD push A > old.out 2>&1 || { fail "the older CLI's push failed: $(tail -n 2 old.out)"; return 1; }
  verified A
}

itemcr2() { # a prune killed between its index deletes and its pack deletes (index files go first): HEAD verifies in full
            # and pulls byte for byte; then an older CLI's push, and HEAD still verifies and pulls
  needhooks || return 1
  crashprune AFTER_INDEX_DELETES || return 1
  verified A || return 1
  [ -x "${SB_OLD:-}" ] || { echo "(cr2) the older CLI's push skipped: SB_OLD names no older build"; return 77; }
  echo after > A/after && $SB_OLD push A > old.out 2>&1 || { fail "the older CLI's push failed: $(tail -n 2 old.out)"; return 1; }
  verified A
}

itemmg1() { # the migration covers every snapshot, and only what they need: three snapshots with unique bytes each, a
            # crashed push's index file whose packs were removed, HEAD an older client's (no list); the migration
            # publishes a list without that file, and each of the three snapshots pulls byte for byte (an older one's
            # data held only by an index file HEAD's snapshot doesn't need)
  needhooks || return 1
  local i hook="$PWD/pause-snap" pid w
  for i in 1 2 3; do head -c 200000 /dev/urandom > A/u$i && expect 0 $B push A || return 1; rm -rf S$i && cp -a A S$i; done
  head -c 300000 /dev/urandom > A/late; rm -f "$hook".*; packs > pb.txt || return 1
  SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hook" $SBH push A > push1.out 2>&1 & pid=$!
  waitpause "$hook" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the push never paused"; return 1; }
  w=$(comm -13 <(s3 get HEAD | python3 -c 'import json,sys;print("\n".join(sorted(json.load(sys.stdin)["index"])))') <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort) | head -1)
  kill -9 $pid; wait $pid 2>/dev/null; rm -f A/late
  for k in $(comm -13 pb.txt <(packs) | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  makelegacy || return 1
  $B --json repair-head --apply > mig.json 2> mig.err || { fail "the migration failed: $(tail -n 2 mig.err)"; return 1; }
  ! s3 get HEAD | grep -q "$w" || { fail "the migration published the crashed push's index file"; return 1; }
  for i in 1 2 3; do
    rm -rf G && ( export HOME="$PWD/mg$i/home"; mkdir -p "$HOME"; chmod 700 "$HOME"; exec $B pull --rev "HEAD~$((3 - i))" --to G ) > /dev/null 2>&1 \
      && diff -r S$i G > /dev/null || { fail "snapshot HEAD~$((3 - i)) doesn't pull byte for byte after the migration"; return 1; }
  done
}

itemlg6() { # a HEAD whose index list is present but empty while the volume has index files is an older client's too:
            # a push and a prune exit 1 with error "head-without-index-list", HEAD as it was
  local rc c
  s3 get HEAD | python3 -c 'import json,sys;h=json.load(sys.stdin);h["index"]=[];sys.stdout.write(json.dumps(h))' > empty.head && s3 put HEAD empty.head || return 1
  for c in "push A" "prune $SBCLOUD_NAME --apply"; do
    $B --json $c > lg.json 2> lg.err; rc=$?
    [ $rc = 1 ] && [ "$(jget lg.json error)" = head-without-index-list ] || { fail "$c: exit $rc, error $(jget lg.json error); wanted 1, head-without-index-list"; return 1; }
    cmp -s empty.head <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
}

# (every index file of the volume removed)
noindex() { local k; for k in $(s3 list repo/index/ | cut -d' ' -f1); do s3 delete "$k" || return 1; done; }

itemlg7() { # a HEAD naming a snapshot with an empty index list, and no index file at all: a push and a prune exit 1 with
            # error "head-without-index-list", HEAD as it was; repair-head's verify against that empty list is not ok
            # (index_source "list")
  local rc c
  s3 get HEAD | python3 -c 'import json,sys;h=json.load(sys.stdin);h["index"]=[];sys.stdout.write(json.dumps(h))' > empty.head && s3 put HEAD empty.head || return 1
  noindex || return 1
  for c in "push A" "prune $SBCLOUD_NAME --apply"; do
    $B --json $c > lg.json 2> lg.err; rc=$?
    [ $rc = 1 ] && [ "$(jget lg.json error)" = head-without-index-list ] || { fail "$c: exit $rc, error $(jget lg.json error); wanted 1, head-without-index-list"; return 1; }
    cmp -s empty.head <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  $B --json repair-head > rh.json 2> /dev/null
  [ "$(jget rh.json head_found.state)" != ok ] && [ "$(jget rh.json head_found.index_source)" = list ] \
    || { fail "verify of a HEAD with an empty list said $(jget rh.json head_found.state) ($(jget rh.json head_found.index_source))"; return 1; }
  cmp -s empty.head <(s3 get HEAD) || { fail "repair-head wrote HEAD"; return 1; }
  echo "(lg7) verify: $(jget rh.json head_found.state); HEAD sha256 before $(sha256sum < empty.head | cut -c1-16), after $(s3 get HEAD | sha256sum | cut -c1-16)"
}

itemlg8() { # a HEAD with no index field (an older client's) and no index file at all: refused just the same (exit 1,
            # "head-without-index-list"), whatever the store holds; HEAD as it was
  local rc
  makelegacy || return 1
  noindex || return 1
  $B --json push A > lg.json 2> lg.err; rc=$?
  [ $rc = 1 ] && [ "$(jget lg.json error)" = head-without-index-list ] || { fail "push: exit $rc, error $(jget lg.json error)"; return 1; }
  cmp -s legacy.head <(s3 get HEAD) || { fail "the push wrote HEAD"; return 1; }
}

itemrh8() { # a damaged HEAD's dry run is a reviewable plan: the chosen snapshot verified against exactly the covering set
            # --apply would publish (index_source "covering", with its hash); --apply bound to that plan publishes the
            # same snapshot and set, and HEAD's list is that set
  sethead garbage || return 1
  $B --json repair-head > dry.json 2> /dev/null || { fail "the dry run failed"; return 1; }
  [ "$(jget dry.json index_source)" = covering ] && [ -n "$(jget dry.json covering_id)" ] || { fail "the dry run's source is $(jget dry.json index_source)"; return 1; }
  $B --json repair-head --apply --expect-head "$(jget dry.json head_validator)" --expect-covering-id "$(jget dry.json covering_id)" > ap.json 2> ap.err \
    || { fail "the bound --apply failed: $(tail -n 2 ap.err)"; return 1; }
  [ "$(jget ap.json applied)" = True ] && [ "$(jget ap.json chosen.snapshot)" = "$(jget dry.json chosen.snapshot)" ] && [ "$(jget ap.json covering_id)" = "$(jget dry.json covering_id)" ] \
    || { fail "the apply didn't publish the plan's snapshot and set"; return 1; }
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1])); h=json.loads(sys.stdin.read())
sys.exit(0 if sorted(h["index"])==sorted(d["covering_index"]) else 1)' dry.json < <(s3 get HEAD) || { fail "HEAD's list isn't the plan's covering set"; return 1; }
  verified A
}

itemrk11() { # --apply bound to a plan refuses when the covering set changed since the dry run (a snapshot's file went,
             # and with it the index file only it needed): exit 3, error "plan_changed", nothing written
  local i s1 rc
  echo u1 > A/u1 && expect 0 $B push A || return 1; s1=$(headsnap) || return 1
  rm A/u1 && echo u2 > A/u2 && expect 0 $B push A || return 1
  rm A/u2 && echo u3 > A/u3 && expect 0 $B push A || return 1
  sethead garbage && cp head.new bad.head || return 1
  $B --json repair-head > dry.json 2> /dev/null || { fail "the dry run failed"; return 1; }
  s3 delete "repo/snapshots/$s1" || return 1
  $B --json repair-head --apply --expect-head "$(jget dry.json head_validator)" --expect-covering-id "$(jget dry.json covering_id)" > ap.json 2> /dev/null; rc=$?
  [ $rc = 3 ] && [ "$(jget ap.json error)" = plan_changed ] || { fail "the apply after the set changed: exit $rc, error $(jget ap.json error); wanted 3 plan_changed"; return 1; }
  cmp -s bad.head <(s3 get HEAD) || { fail "HEAD was written"; return 1; }
}

itemid1() { # an index file naming a pack no longer stored is never published, so a blob a snapshot needs that only such
            # a file holds makes the list unbuildable: the dry run and --apply both stop with error "index-damaged"
            # (exit 1), nothing written, HEAD as it was. (Made here: push 1's index file names its data pack, which push 2
            #  reuses, and its tree pack, which only push 1's snapshot needed; that snapshot is removed and its tree pack
            #  deleted, so push 2 still verifies while its data blob is held only by a file naming a missing pack)
  local s1 rc p tp
  head -c 100000 /dev/urandom > A/ida && packs > p0.txt && expect 0 $B push A || return 1
  s1=$(headsnap) && packs > p1.txt || return 1
  echo b > A/idb && expect 0 $B push A || return 1
  # (push 1's packs: the data pack the larger, the tree pack the smaller)
  tp=$(comm -13 p0.txt p1.txt | sort -k2 -n | head -1 | cut -d' ' -f1)
  [ "$(comm -13 p0.txt p1.txt | wc -l)" = 2 ] && [ -n "$tp" ] || { fail "push 1 didn't write a data and a tree pack: $(comm -13 p0.txt p1.txt | wc -l)"; return 1; }
  s3 delete "repo/snapshots/$s1" && s3 delete "$tp" && sethead garbage && cp head.new bad.head && stored > st0.txt || return 1
  $B --json repair-head > dry.json 2> /dev/null; rc=$?
  [ $rc = 1 ] && [ "$(jget dry.json error)" = index-damaged ] || { fail "the dry run: exit $rc, error $(jget dry.json error)"; return 1; }
  $B --json repair-head --apply > ap.json 2> /dev/null; rc=$?
  [ $rc = 1 ] && [ "$(jget ap.json error)" = index-damaged ] && [ "$(jget ap.json applied)" = False ] || { fail "--apply: exit $rc, error $(jget ap.json error)"; return 1; }
  cmp -s bad.head <(s3 get HEAD) || { fail "HEAD was written"; return 1; }
  cmp -s st0.txt <(stored) || { fail "a stored file was written or deleted"; return 1; }
  echo "(id1) dry run and --apply: $(jget dry.json error), $(jget ap.json error); HEAD and $(wc -l < st0.txt) stored files unchanged"
}

# (a folder whose base HEAD's list no longer names: HEAD put back past it. In A: x edited locally, "gone" deleted
#  locally (HEAD still has it), "newfile" added locally; HEAD's list names push 2's index files only)
bhsetup() {
  pushes 2 && echo old > A/gone && expect 0 $B push A || return 1
  s3 get HEAD > head.keep || return 1
  rm A/gone && pushes 2 || return 1
  expect 0 $B $FAST pull --to A || return 1              # (A's local index, at its base: HEAD now)
  s3 put HEAD head.keep || return 1
  echo local-edit > A/x && echo local > A/newfile && rm -rf A.snap && cp -a A A.snap || return 1
}
# (the volume's stored files, by name and size: index, data and snapshots)
stored() { for p in index data snapshots; do s3 list repo/$p/; done | awk '{print $1, $2}' | sort; }

itembh1() { # a folder whose base HEAD's list doesn't name: pull, pull --delete, sync and push --keep-both each exit 1 with
            # error "base-not-in-head" (its way out named), before anything is restored, merged, deleted or written:
            # the folder byte for byte as it was (a local edit, a local-only file, a local deletion), HEAD and the
            # stored files as they were. The way out it names: push --force publishes the folder as it is, which
            # pulls back byte for byte
  local c rc
  bhsetup || return 1
  stored > st0.txt || return 1
  for c in "pull --to A" "pull --to A --delete" "sync A" "push A --keep-both"; do
    $B --json $c > bh.json 2> bh.err; rc=$?
    [ $rc = 1 ] && [ "$(jget bh.json error)" = base-not-in-head ] || { fail "$c: exit $rc, error $(jget bh.json error)"; return 1; }
    python3 -c 'import sys;m=open(sys.argv[1]).read();l=m.find("pull --to");f=m.find("--force");sys.exit(0 if -1<l<f and "DISCARDING" in m else 1)' bh.err \
      || { fail "$c: the ways out aren't named, the lossless one first: $(tail -c 400 bh.err)"; return 1; }
    diff -r A.snap A > /dev/null || { fail "$c changed the folder: $(diff -r A.snap A | head -3)"; return 1; }
    cmp -s head.keep <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  cmp -s st0.txt <(stored) || { fail "a refused command wrote or deleted a stored file: $(diff st0.txt <(stored) | head -3)"; return 1; }
  echo "(bh1) pull, pull --delete, sync, push --keep-both: exit 1, base-not-in-head; folder, HEAD and $(wc -l < st0.txt) stored files unchanged"
  # (what --force costs, on record: HEAD's files that differ from the folder's or that it lacks)
  rm -rf H0 && expect 0 $B pull --to H0 || return 1
  local lost; lost=$(cd H0 && find . -type f | sed 's#^\./##' | sort | while read -r f; do cmp -s "$f" "../A/$f" || echo "$f"; done | tr '\n' ' ')
  [ "$lost" = "gone x " ] || { fail "HEAD's files the folder lacks or differs in: '$lost', wanted 'gone x '"; return 1; }
  expect 0 $B push A --force || return 1
  rm -rf G && expect 0 $B pull --to G && diff -r A.snap G > /dev/null || { fail "the forced push doesn't pull back byte for byte"; return 1; }
  echo "(bh1) push --force discarded HEAD's versions of: $lost(the remote-only file gone, and x, whose local edit replaced HEAD's)"
}

itembh2() { # the other way out base-not-in-head names: the folder moved aside, pulled again into an empty folder (no
            # files to lose: allowed, every file read), the kept files copied back, then sync. Nothing is inferred
            # deleted: HEAD's file the folder had deleted, the local edit and the local-only file all survive, and a
            # cold pull matches the folder
  bhsetup || return 1
  mv A A.aside && mkdir A && expect 0 $B $FAST pull --to A || return 1
  [ -f A/gone ] || { fail "HEAD's file isn't pulled"; return 1; }
  cp A.aside/x A.aside/newfile A/ && expect 0 $B sync A || return 1
  [ "$(cat A/x)" = local-edit ] && [ "$(cat A/newfile)" = local ] && [ "$(cat A/gone)" = old ] || { fail "a file didn't survive"; return 1; }
  rm -rf G && expect 0 $B pull --to G && diff -r A G > /dev/null || { fail "a cold pull doesn't match the folder"; return 1; }
}

# (a resume/prune interaction, at pause $1 of the prune; prints what the resume wrote and HEAD names)
resumerace() {
  local hq="$PWD/pause-prune" bq="$PWD/pause-push" pq p rc
  head -c 200000 /dev/urandom > big.bytes && cp big.bytes A/big && expect 0 $B push A || return 1
  rm A/big && expect 0 $B push A || return 1
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply || return 1
  rm -f "$hq".* "$bq".*
  env "SBCLOUD_TEST_PAUSE_$1=$hq" SBCLOUD_TEST_SERVER_CLOCK_SHIFT=6d $SBH --json prune "$SBCLOUD_NAME" --apply > rr-prune.json 2> rr-prune.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune never reached $1"; return 1; }
  echo edit > A/edit
  SBCLOUD_TEST_PAUSE_BEFORE_BACKUP="$bq" SBCLOUD_TEST_SERVER_CLOCK_SHIFT=6d $SBH push A > rr-p1.out 2>&1 & p=$!
  waitpause "$bq" $p || { kill $p $pq 2>/dev/null; wait; fail "the push never reached its backup"; return 1; }
  kill -9 $p; wait $p 2>/dev/null
  s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort > rr-pre.txt
  SBCLOUD_TRACE=1 SBCLOUD_TEST_SERVER_CLOCK_SHIFT=6d $SBH push A > rr-p2.out 2>&1; rc=$?
  [ $rc = 0 ] || { touch "$hq.go"; wait $pq; fail "the resume exited $rc: $(tail -n 2 rr-p2.out)"; return 1; }
  $B --json repair-head > rr-v.json 2> /dev/null
  [ "$(jget rr-v.json head_found.state)" = ok ] || { touch "$hq.go"; wait $pq; fail "HEAD right after the resume: $(jget rr-v.json head_found.state)"; return 1; }
  local new inhead
  new=$(comm -13 rr-pre.txt <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort))
  inhead=$(for i in $new; do s3 get HEAD | grep -q "$i" && echo "$i"; done | wc -l)
  touch "$hq.go"; wait $pq; local prc=$?
  echo "(rr) resume exit $rc; it wrote $(echo $new | wc -w) index file(s), HEAD names $inhead; prune exit $prc, packs kept: $(python3 -c 'import json,sys;d=json.load(open(sys.argv[1]));print(d.get("prune",{}).get("kept_packs",d.get("kept_packs","?")))' rr-prune.json 2>/dev/null)"
  grep -q "orphan index file(s) not loaded" rr-p2.out || { fail "the resume loaded an index file it shouldn't"; return 1; }
  [ "$inhead" -lt "$(echo $new | wc -w)" ] || { fail "HEAD names an index file the resume may not name"; return 1; }
  [ $prc = 0 ] || [ $prc = 3 ] || { fail "the prune exited $prc"; return 1; }
  cp big.bytes A/big && SBCLOUD_TEST_SERVER_CLOCK_SHIFT=6d $SBH push A > rr-p3.out 2>&1 || { fail "the push of the reintroduced bytes failed: $(tail -n 2 rr-p3.out)"; return 1; }
  verified A
}

itemrr1() { # a resume/prune interaction (#1210 review): HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  resumerace AFTER_INDEX_DELETES
}

itemrr2() { # the same at a later prune pause: HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  resumerace AFTER_RELIST
}

itemrr3() { # the reduced wait (--immediate --no-push-in-flight, the only way under the default: threshold 0; also with a
            # shorter --grace, which needs them): a push that
            # lands after the prune's compare-and-swap makes the prune keep every pack and exit 3 (HEAD read again right
            # before the deletes); HEAD verifies and pulls byte for byte
  needhooks || return 1
  local hq="$PWD/pause-prune" pq rc o
  for o in "--immediate --no-push-in-flight" "--immediate --no-push-in-flight --grace 1h"; do
    fenceprep || return 1; rm -f A/big
    expect 0 $B push A || return 1
    rm -f "$hq".*
    SBCLOUD_TEST_PAUSE_AFTER_INDEX_DELETES="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply $o > pr.json 2> pr.err & pq=$!
    waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "($o) the prune never paused"; return 1; }
    echo "after $RANDOM" > A/after && $B push A > p.out 2>&1 || { touch "$hq.go"; wait $pq; fail "($o) the push failed"; return 1; }
    packs > pk0.txt
    touch "$hq.go"; wait $pq; rc=$?
    [ $rc = 3 ] || { fail "($o) the prune exited $rc, wanted 3 (HEAD moved after its CAS)"; return 1; }
    cmp -s pk0.txt <(packs) || { fail "($o) a pack was deleted after HEAD moved"; return 1; }
    verified A || return 1
  done
  # (and with HEAD unchanged the same run deletes as planned)
  fenceprep || return 1; rm -f A/big
  expect 0 $B push A || return 1
  packs > pk0.txt
  aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply --immediate --no-push-in-flight > pr.json 2> pr.err; rc=$?
  [ $rc = 0 ] || { fail "with HEAD unchanged the prune exited $rc: $(tail -n 2 pr.err)"; return 1; }
  [ "$(jget pr.json prune_result.packs_deleted)" -gt 0 ] && ! cmp -s pk0.txt <(packs) || { fail "with HEAD unchanged nothing was deleted"; return 1; }
  echo "(rr3) HEAD unchanged: $(jget pr.json prune_result.packs_deleted) pack(s) deleted"
  verified A
}

itemrr4() { # the reduced wait, a push landing DURING the pack deletes (after the first): HEAD is read again before each
            # delete, so the prune keeps the rest and exits 3 (or had none left: exit 0); the push publishes or is
            # refused; HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  local hq="$PWD/pause-del" pq rc prc
  head -c 300000 /dev/urandom > A/b1 && expect 0 $B push A || return 1
  head -c 300000 /dev/urandom > A/b2 && expect 0 $B push A || return 1
  rm A/b1 A/b2 && expect 0 $B push A || return 1
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_FIRST_PACK_DELETE="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply --immediate --no-push-in-flight > pr.json 2> pr.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune deleted no pack (never paused)"; return 1; }
  echo "during $RANDOM" > A/during && $B push A > p.out 2>&1; rc=$?
  touch "$hq.go"; wait $pq; prc=$?
  [ $rc = 0 ] || [ $rc = 3 ] || { fail "the push exited $rc"; return 1; }
  [ $prc = 3 ] || { [ $prc = 0 ] && [ "$(jget pr.json prune_result.packs_deleted)" = 1 ]; } || { fail "the prune exited $prc after HEAD moved, deleted $(jget pr.json prune_result.packs_deleted)"; return 1; }
  echo "(rr4) push exit $rc; prune exit $prc, $(jget pr.json prune_result.packs_deleted) pack(s) deleted, kept $(jget pr.json prune_result.packs_kept)"
  verified A
}

itemri1() { # a planned index-file delete the bucket refuses (403, injected in the hooks build): the delete is attempted
            # (index_files_kept.refused), the file stays listed, no pack is deleted (the refused file still names its
            # packs), and HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  fenceprep || return 1; rm -f A/big
  expect 0 $B push A || return 1
  s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort > ix0.txt; packs > pk0.txt
  SBCLOUD_TEST_REFUSE_DELETE=index aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> pr.err; local rc=$?
  [ $rc = 0 ] || [ $rc = 3 ] || { fail "the prune exited $rc: $(tail -n 2 pr.err)"; return 1; }
  [ "$(jget pr.json prune_result.index_files_kept.refused)" -ge 1 ] 2>/dev/null || { fail "no index delete was attempted and refused: $(jget pr.json prune_result)"; return 1; }
  [ -z "$(comm -23 ix0.txt <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort))" ] || { fail "an index file went though its delete was refused"; return 1; }
  [ -z "$(comm -23 <(cut -d' ' -f1 pk0.txt) <(packs | cut -d' ' -f1))" ] || { fail "a pack went while the index file naming it stayed"; return 1; }
  echo "(ri1) $(jget pr.json prune_result.index_files_kept.refused) index delete(s) refused; every index file and pack before the prune still stored; HEAD list retired $(jget pr.json prune_result.head_index_updated)"
  verified A
}

itemmc1() { # a healthy OLD pack HEAD still names is reused (its bytes pushed again under another name, the storage
            # server's clock 4 days on): the push publishes (exit 0) without uploading them again, not refused by the
            # orphans' age bound; HEAD verifies and pulls byte for byte
  needhooks || return 1
  head -c 300000 /dev/urandom > A/old1 && expect 0 $B push A || return 1
  cp A/old1 A/old2
  aged 4d $SBH --json push A > mc.json 2> mc.err || { fail "the push reusing an old HEAD-named pack failed: $(tail -n 2 mc.err)"; return 1; }
  [ "$(jget mc.json summary.data_added)" -lt 100000 ] || { fail "the push uploaded $(jget mc.json summary.data_added) bytes: it didn't reuse the old pack"; return 1; }
  verified A
}

itemyo1() { # a young orphan is reused: an interrupted push leaves packs, the resumed push right after adopts them (an
            # add-only repair) and loads that file (its packs are young); it publishes, HEAD names the file, every pack
            # it names was checked as stored; HEAD verifies and pulls byte for byte
  needhooks || return 1
  new99 yo && interrupted 4 || return 1
  s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort > yo-pre.txt
  SBCLOUD_TRACE=1 $SBH --json push A > yo.json 2> yo.err || { tail -n 3 yo.err; fail "the resumed push failed"; return 1; }
  ! grep -q "orphan index file(s) not loaded" yo.err || { fail "the young repair file wasn't loaded"; return 1; }
  reusedall yo.json 99000000 || return 1
  local new; new=$(comm -13 yo-pre.txt <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort))
  for i in $new; do s3 get HEAD | grep -q "$i" || { fail "HEAD doesn't name index file $i the push wrote and loaded"; return 1; }; done
  verified A
}

ixids() { s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort; }
pushmarker() { ls "$HOME/.cache/sb-cloud/"*"-$SBCLOUD_NAME."*pushing; } # (one for each folder)
# (the push whose --json is $1 reused every pack in landed.txt: it says so, and uploaded only the rest of $2 bytes)
reusedall() {
  local n b; n=$(wc -l < landed.txt); b=$(awk '{s+=$2} END {print s+0}' landed.txt)
  [ "$(jget "$1" resumed.packs)" = "$n" ] || { fail "$n packs were left, the push reused $(jget "$1" resumed.packs)"; return 1; }
  [ "$(jget "$1" summary.data_added_files)" -le $(($2 - b + 1000000)) ] || { fail "the push added $(jget "$1" summary.data_added_files) of $2 bytes, though $b were stored: not reused"; return 1; }
}

itemyo2() { # interrupted twice: the first push leaves packs, the second (a resume) indexes them and fails at its first
            # upload; the third reuses them all, its HEAD names that index file, and a new client pulls byte for byte
  needhooks || return 1
  new99 yp && interrupted 4 || return 1
  ixids > ix0.txt
  SB_TEST_FAIL_PACK=1 $SBH push A > out.txt 2> err.txt && { fail "the second push succeeded"; return 1; }
  sleep 2; comm -13 pb.txt <(packs) > landed.txt; ixids | comm -13 ix0.txt - > mine.txt
  [ "$(wc -l < mine.txt)" = 1 ] || { fail "the second push left $(wc -l < mine.txt) index files, wanted its repair's one"; return 1; }
  # (what a crash between the record and the file leaves, an unreadable line, and one cut short: all passed over)
  printf '%064d\nnot an id\n%s' 7 abcdef >> "$(pushmarker)" || return 1
  $SBH --json push A > yo.json 2> yo.err || { tail -n 3 yo.err; fail "the third push failed"; return 1; }
  reusedall yo.json 99000000 || return 1
  s3 get HEAD > yo.head; grep -q "$(cat mine.txt)" yo.head || { fail "HEAD doesn't name the index file it reuses"; return 1; }
  ! grep -q "$(printf '%064d' 7)" yo.head || { fail "HEAD names an index file that was never stored"; return 1; }
  ! pushmarker 2> /dev/null || { fail "the marker is still there after the push"; return 1; }
  verified A
}

itemyo3() { # interrupted once, after it saved an index file mid-push (a push saves one every 5 minutes, or 50,000 blobs:
            # here 52,000 small files, 6 data packs of up to 10,000): the next push reuses every data pack
  needhooks || return 1
  packs > pb.txt || return 1; ixids > ix0.txt
  python3 -c 'import os
for d in range(52):
    os.mkdir(f"A/m{d}")
    for i in range(1000): open(f"A/m{d}/{i}","wb").write(os.urandom(100))' || return 1
  SB_TEST_FAIL_PACK=7 $SBH push A > out.txt 2> err.txt && { fail "a push whose 7th pack upload failed succeeded"; return 1; }
  sleep 2; comm -13 pb.txt <(packs) > landed.txt; ixids | comm -13 ix0.txt - > mine.txt
  [ "$(wc -l < mine.txt)" = 1 ] && [ "$(wc -l < landed.txt)" -ge 5 ] \
    || { fail "the interrupted push left $(wc -l < landed.txt) packs and $(wc -l < mine.txt) index files: not a save mid-push"; return 1; }
  $SBH --json push A > yo.json 2> yo.err || { tail -n 3 yo.err; fail "the next push failed"; return 1; }
  [ "$(jget yo.json resumed.packs)" = "$(wc -l < landed.txt)" ] || { fail "$(wc -l < landed.txt) packs were left, the push reused $(jget yo.json resumed.packs)"; return 1; }
  [ "$(jget yo.json summary.data_added_files)" -le 500000 ] || { fail "the push added $(jget yo.json summary.data_added_files) bytes of file data again"; return 1; }
  s3 get HEAD | grep -q "$(cat mine.txt)" || { fail "HEAD doesn't name the index file saved mid-push"; return 1; }
  verified A
}

# (the bytes of the packs stored since the listing in file $1)
newbytes() { comm -13 "$1" <(packs) | awk '{s+=$2} END {print s+0}'; }
itemyo4() { # what a push uploaded is reused whenever HEAD didn't move, by whatever comes next: (a) a push killed when all is
            # stored but HEAD hasn't moved, then a push; (b) one that lost HEAD to two other pushes (exit 3), then
            # push --force; (c) the same, then the sync that merges, as the message says. Each stores almost nothing new
  needhooks || return 1
  local hk="$PWD/pause-head" pid rc c
  for c in a b c; do
    rm -rf B2 && expect 0 $B pull --to B2 || return 1
    head -c 3000000 /dev/urandom > A/late$c; rm -f "$hk".*
    SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hk" $SBH push A > p1.out 2>&1 & pid=$!
    waitpause "$hk" $pid || { kill $pid 2> /dev/null; wait $pid; fail "($c) the push never paused"; return 1; }
    if [ $c = a ]; then kill -9 $pid; wait $pid 2> /dev/null; else
      ( export HOME="$PWD/other$c/home"; mkdir -p "$HOME"; chmod 700 "$HOME"
        for n in 1 2; do echo $n > B2/other$c; $B push --force B2 > /dev/null 2>&1 || exit 1; done ) \
        || { kill -9 $pid; wait $pid 2> /dev/null; fail "($c) the other pushes failed"; return 1; }
      touch "$hk.go"; wait $pid; rc=$?
      [ $rc = 3 ] || { fail "($c) the push that lost HEAD exited $rc, wanted 3"; return 1; }
    fi
    packs > pb.txt || return 1
    case $c in a) set -- push A;; b) set -- push --force A;; c) set -- sync A;; esac
    $SBH --json "$@" > yo.json 2> yo.err || { tail -n 3 yo.err; fail "($c) $* failed"; return 1; }
    [ "$(jget yo.json resumed.packs)" -ge 1 ] || { fail "($c) $* adopted nothing"; return 1; }
    [ "$(newbytes pb.txt)" -le 500000 ] || { fail "($c) $* stored $(newbytes pb.txt) new bytes: not reused"; return 1; }
    ! pushmarker 2> /dev/null || { fail "($c) the marker is still there after $*"; return 1; }
    [ $c != c ] || cmp -s A/otherc B2/otherc || { fail "(c) the merge lacks the other push's file"; return 1; }
    verified A || return 1
  done
}

itemyo5() { # what a resume must not adopt: (old) a recorded index file whose packs are too old to reuse (2 days, by the
            # storage server's clock); (unrecorded) one written but never recorded (nothing says whose it is). The push
            # commits, HEAD doesn't name the file, and a new client pulls byte for byte. And (stale) the marker of a push
            # whose HEAD did move, put back: the next push commits, HEAD naming no file twice
  needhooks || return 1
  local c m keep
  for c in old unrecorded; do
    head -c 3000000 /dev/urandom > A/n$c; ixids > ix0.txt; rm -f "$PWD"/pause-snap.*
    SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$PWD/pause-snap" $SBH push A > p.out 2>&1 & m=$!
    waitpause "$PWD/pause-snap" $m || { kill $m 2> /dev/null; wait $m; fail "($c) the push never paused"; return 1; }
    kill -9 $m; wait $m 2> /dev/null
    ixids | comm -13 ix0.txt - > mine.txt; [ "$(wc -l < mine.txt)" = 1 ] || { fail "($c) the killed push left $(wc -l < mine.txt) index files"; return 1; }
    keep=$(pushmarker) && grep -q "$(cat mine.txt)" "$keep" || { fail "($c) the marker doesn't record the index file"; return 1; }
    if [ $c = old ]; then aged 2d $SBH --json push A > yo.json 2> yo.err; else : > "$keep"; $SBH --json push A > yo.json 2> yo.err; fi \
      || { tail -n 3 yo.err; fail "($c) the next push failed"; return 1; }
    [ "$(jget yo.json resumed.packs)" = 0 ] && [ "$(jget yo.json summary.data_added_files)" -ge 3000000 ] || { fail "($c) it reused $(jget yo.json resumed.packs) packs"; return 1; }
    ! s3 get HEAD | grep -q "$(cat mine.txt)" || { fail "($c) HEAD names the index file"; return 1; }
    verified A || return 1
  done
  head -c 3000000 /dev/urandom > A/npub; rm -f "$PWD"/pause-head.*
  SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$PWD/pause-head" $SBH push A > p.out 2>&1 & m=$!
  waitpause "$PWD/pause-head" $m || { kill $m 2> /dev/null; wait $m; fail "(stale) the push never paused"; return 1; }
  cp "$(pushmarker)" marker.kept; touch "$PWD/pause-head.go"; wait $m || { fail "(stale) the push failed"; return 1; }
  s3 get HEAD | grep -qf <(grep . marker.kept) || { fail "(stale) HEAD doesn't name what the marker records"; return 1; }
  cp marker.kept "$keep"; echo more > A/more
  $SBH --json push A > yo.json 2> yo.err || { tail -n 3 yo.err; fail "(stale) the next push failed"; return 1; }
  [ "$(jget yo.json resumed.packs)" = 0 ] || { fail "(stale) it counts $(jget yo.json resumed.packs) packs HEAD already names as reused"; return 1; }
  s3 get HEAD | python3 -c 'import json,sys; v=json.load(sys.stdin)["index"]; sys.exit(len(v) != len(set(v)))' || { fail "(stale) HEAD names an index file twice"; return 1; }
  verified A
}

itemyo6() { # each folder's unfinished pushes are its own: while folder A's push is stopped before its snapshot, folder B2,
            # on the same machine, pushes: it adopts nothing of A's, its HEAD doesn't name A's index file, and A's record
            # stays. A's push is then killed, and the sync that merges A reuses what it uploaded
  needhooks || return 1
  local hk="$PWD/pause-snap" pid rc keep
  rm -rf B2 && expect 0 $B pull --to B2 || return 1
  head -c 3000000 /dev/urandom > A/six; ixids > ix0.txt; rm -f "$hk".*
  SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hk" $SBH push A > p.out 2>&1 & pid=$!
  waitpause "$hk" $pid || { kill $pid 2> /dev/null; wait $pid; fail "the push never paused"; return 1; }
  ixids | comm -13 ix0.txt - > mine.txt; keep=$(pushmarker)
  echo b > B2/two; $SBH --json push B2 > b2.json 2> b2.err; rc=$?
  kill -9 $pid; wait $pid 2> /dev/null
  [ $rc = 0 ] || { fail "the other folder's push exited $rc: $(tail -n 2 b2.err)"; return 1; }
  [ -s mine.txt ] && [ -n "$keep" ] || { fail "the stopped push left no index file, or no marker"; return 1; }
  ! grep -q '"resumed"' b2.json || { fail "the other folder's push resumed this one's"; return 1; }
  ! s3 get HEAD | grep -qf mine.txt || { fail "HEAD names the stopped push's index file"; return 1; }
  [ "$(pushmarker)" = "$keep" ] && grep -qf mine.txt "$keep" || { fail "the stopped push's record is gone after the other folder's push"; return 1; }
  packs > pb.txt || return 1
  $SBH --json sync A > yo.json 2> yo.err || { fail "the sync failed: $(tail -n 2 yo.err)"; return 1; }
  [ "$(jget yo.json resumed.packs)" -ge 1 ] && [ "$(newbytes pb.txt)" -le 500000 ] || { fail "the sync adopted $(jget yo.json resumed.packs) packs and stored $(newbytes pb.txt) bytes: not reused"; return 1; }
  [ "$(cat A/two)" = b ] || { fail "the merge lacks the other folder's file"; return 1; }
  verified A
}

itemyo7() { # what a sync that stops on a conflict uploaded is reused by the push --keep-both, or the push --force, that
            # the user then chooses; and no marker is left once HEAD has moved
  needhooks || return 1
  local c rc
  for c in keep-both force; do
    rm -rf B2 && expect 0 $B pull --to B2 || return 1
    echo theirs $c > B2/both && expect 0 $B push B2 || return 1
    echo ours $c > A/both; head -c 3000000 /dev/urandom > A/seven$c
    $SBH --json sync A > yo.json 2> yo.err; rc=$?
    [ $rc = 4 ] || { fail "($c) the sync exited $rc, wanted 4 (a conflict): $(tail -n 2 yo.err)"; return 1; }
    pushmarker > /dev/null 2>&1 || { fail "($c) the stopped sync left no marker"; return 1; }
    packs > pb.txt || return 1
    $SBH --json push --$c A > yo.json 2> yo.err || { fail "($c) the push failed: $(tail -n 2 yo.err)"; return 1; }
    [ "$(jget yo.json resumed.packs)" -ge 1 ] && [ "$(newbytes pb.txt)" -le 500000 ] || { fail "($c) the push adopted $(jget yo.json resumed.packs) packs and stored $(newbytes pb.txt) bytes: not reused"; return 1; }
    ! pushmarker 2> /dev/null || { fail "($c) the marker is still there"; return 1; }
    verified A || return 1
  done
}

itemyo8() { # a merge that uploaded everything but didn't move HEAD, (lost) because HEAD moved meanwhile (exit 3) or (killed),
            # leaves its marker, and the next sync reuses what it uploaded and merges
  needhooks || return 1
  local hk="$PWD/pause-snap" pid rc c
  for c in lost killed; do
    rm -rf B2 && expect 0 $B pull --to B2 || return 1
    echo $c > B2/one$c && expect 0 $B push B2 || return 1
    head -c 3000000 /dev/urandom > A/eight$c; rm -f "$hk".*
    SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hk" $SBH push --keep-both A > m.out 2>&1 & pid=$!
    waitpause "$hk" $pid || { kill $pid 2> /dev/null; wait $pid; fail "($c) the merge never paused"; return 1; }
    if [ $c = killed ]; then kill -9 $pid; wait $pid 2> /dev/null; else
      ( export HOME="$PWD/o8/home"; mkdir -p "$HOME"; chmod 700 "$HOME"; echo 2 > B2/two$c; $B push --force B2 > /dev/null 2>&1 ) \
        || { kill -9 $pid; wait $pid 2> /dev/null; fail "($c) the other push failed"; return 1; }
      touch "$hk.go"; wait $pid; rc=$?
      [ $rc = 3 ] || { fail "($c) the merge that lost HEAD exited $rc, wanted 3: $(tail -n 2 m.out)"; return 1; }
    fi
    pushmarker > /dev/null 2>&1 || { fail "($c) the merge left no marker"; return 1; }
    packs > pb.txt || return 1
    $SBH --json sync A > yo.json 2> yo.err || { fail "($c) the sync failed: $(tail -n 2 yo.err)"; return 1; }
    [ "$(jget yo.json resumed.packs)" -ge 1 ] && [ "$(newbytes pb.txt)" -le 500000 ] || { fail "($c) the sync adopted $(jget yo.json resumed.packs) packs and stored $(newbytes pb.txt) bytes: not reused"; return 1; }
    [ "$(cat A/one$c)" = $c ] || { fail "($c) the merge lacks the other folder's file"; return 1; }
    ! pushmarker 2> /dev/null || { fail "($c) the marker is still there"; return 1; }
    verified A || return 1
  done
}

itemyo9() { # two folders of one machine, both interrupted: B2's resume writes the index file that names A's packs, then
            # stops too, so no HEAD names it; A's next push still reuses all of A's packs
  needhooks || return 1
  local t; rm -rf B2 && expect 0 $B pull --to B2 || return 1
  new99 nine && interrupted 4 || return 1
  ixids > ix0.txt; head -c 300000 /dev/urandom > B2/b
  for t in 1 2; do SB_TEST_FAIL_PACK=1 $SBH push B2 > out.txt 2> err.txt && { fail "B2's push $t succeeded"; return 1; }; done
  sleep 2; ixids | comm -13 ix0.txt - > mine.txt
  [ -s mine.txt ] || { fail "B2's resume wrote no index file: nothing to test"; return 1; }
  comm -13 pb.txt <(packs) > landed.txt
  $SBH --json push A > yo.json 2> yo.err || { tail -n 3 yo.err; fail "A's push failed"; return 1; }
  reusedall yo.json 99000000 || return 1
  verified A
}

itemyo10() { # a push killed when all but its snapshot is stored, and one of its packs lost since: the next push doesn't load the
             # index file it left, uploads what is missing again and commits a HEAD that verifies, without that index file
  needhooks || return 1
  local hq="$PWD/pause-yo10" pid gone
  packs > pb.txt || return 1; ixids > ix0.txt; head -c 3000000 /dev/urandom > A/late; rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hq" $SBH push A > p1.out 2>&1 & pid=$!
  waitpause "$hq" $pid || { kill $pid 2> /dev/null; wait $pid; fail "the push never paused"; return 1; }
  kill -9 $pid; wait $pid 2> /dev/null
  comm -13 pb.txt <(packs) > landed.txt; ixids | comm -13 ix0.txt - > mine.txt
  [ -s landed.txt ] && [ -s mine.txt ] || { fail "the killed push left $(wc -l < landed.txt) packs and $(wc -l < mine.txt) index files"; return 1; }
  gone=$(sort -k2 -n landed.txt | tail -n 1 | awk '{print $1}'); gone=${gone##*/}
  s3 delete "repo/data/${gone:0:2}/$gone" || return 1
  $SBH --json push A > yo.json 2> yo.err || { tail -n 3 yo.err; fail "the push after it failed"; return 1; }
  [ "$(newbytes pb.txt)" -ge 3000000 ] || { fail "the lost pack's data isn't stored again"; return 1; }
  s3 get HEAD > yo.head; ! grep -qFf mine.txt yo.head || { fail "HEAD names the index file whose pack is gone"; return 1; }
  verified A
}

itemyo11() { # a push killed once HEAD has moved, before it removed its marker: the next push has nothing to push, HEAD stays, and
             # the marker goes, so the push after it doesn't resume what is done
  needhooks || return 1
  local hq="$PWD/pause-yo11" pid g m
  head -c 2000000 /dev/urandom > A/late; rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hq" $SBH push A > p1.out 2>&1 & pid=$!
  waitpause "$hq" $pid || { kill $pid 2> /dev/null; wait $pid; fail "the push never paused"; return 1; }
  m=$(pushmarker 2> /dev/null) && [ -f "$m" ] && cp -p "$m" marker.keep || { touch "$hq.go"; wait $pid; fail "the push has no marker while it runs"; return 1; }
  touch "$hq.go"; wait $pid || { tail -n 3 p1.out; fail "the push failed"; return 1; }
  [ ! -e "$m" ] && cp -p marker.keep "$m" || { fail "the marker is still there after the push"; return 1; }
  g=$(gen); $SBH --json push A > yo.json 2> yo.err || { tail -n 3 yo.err; fail "the push after it failed"; return 1; }
  [ "$(jget yo.json unchanged)" = True ] && [ "$(gen)" = "$g" ] || { fail "a push with nothing to push: unchanged $(jget yo.json unchanged), HEAD $g -> $(gen)"; return 1; }
  [ ! -e "$m" ] || { fail "the marker is still there after a push with nothing to push"; return 1; }
  echo more > A/y11; $SBH --json push A > yo.json 2> yo.err || { tail -n 3 yo.err; fail "the push of a change failed"; return 1; }
  [ -z "$(jget yo.json resumed)" ] || { fail "the push of a change resumed the one that was done"; return 1; }
  verified A
}

itemnb2() { # a folder that records no base (its version was forgotten): gone, its sync is refused, HEAD as it was and no folder
            # made, as for any folder that is gone; pulled again it is HEAD, plan first; and there, a file only it has is kept
  needhooks || return 1
  local st=~/.sb-cloud/"$SBCLOUD_NAME".json g rc
  nobase2() { python3 -I -c 'import json,sys; p=sys.argv[1]; s=json.load(open(p)); s[sys.argv[2]]["base"]=""; json.dump(s,open(p,"w"))' "$st" "$PWD/Q"; }
  expect 0 $B pull --to Q && nobase2 || return 1; g=$(gen)
  # (while it is there, with files: a pull goes ahead, as into any folder that was never synced, and records HEAD)
  expect 0 $B pull --to Q && cmp A/x Q/x && expect 0 $B status Q && nobase2 || { fail "a pull into a folder with files and no base"; return 1; }
  rm -rf Q; $B --json sync Q > nb.json 2> nb.err; rc=$?
  [ $rc = 1 ] && [ "$(jget nb.json refused)" = folder-gone ] && [ ! -e Q ] && [ "$(gen)" = "$g" ] || { tail -n 2 nb.err; fail "sync of a gone folder without a base exited $rc, refused $(jget nb.json refused), HEAD $g -> $(gen)"; return 1; }
  # (--delete-gone neither: which files were its can't be told. It isn't offered)
  ! grep -q -- "--delete-gone" nb.err || { fail "the refusal offers --delete-gone: $(cat nb.err)"; return 1; }
  local c; for c in "sync Q --delete-gone" "sync Q --delete-gone --plan"; do
    $B --json $c > nb.json 2> nb.err; rc=$?
    [ $rc = 1 ] && [ "$(jget nb.json refused)" = folder-gone ] && [ ! -e Q ] && [ "$(gen)" = "$g" ] || { tail -n 2 nb.err; fail "$c without a base exited $rc, refused $(jget nb.json refused), HEAD $g -> $(gen)"; return 1; }
  done
  expect 0 $B pull --plan --to Q && [ ! -e Q ] || { fail "a plan of its pull failed or made it"; return 1; }
  expect 0 $B pull --to Q && cmp A/x Q/x || { fail "the pull into it differs"; return 1; }
  nobase2 && echo mine > Q/mine && expect 0 $B sync Q || return 1
  [ -e Q/mine ] && [ -e Q/x ] && expect 0 $B cat mine && [ "$(cat out.txt)" = mine ] || { fail "a sync without a base lost a file"; return 1; }
  verified Q
}

itemsh1() { # SHOULD-1: candidates are read through the intact index files only. A crashed push's index file names a
            # pack that is gone, for a blob the newest snapshot also has in an intact file: with HEAD broken, the
            # newest is chosen (not rejected for that file), the file is reported not intact, and HEAD repaired to it
            # verifies and pulls byte for byte
  needhooks || return 1
  local hk="$PWD/pause-snap" pid want
  rm -rf B2 && expect 0 $B pull --to B2 || return 1
  head -c 200000 /dev/urandom > dup.bytes && cp dup.bytes A/dup && cp dup.bytes B2/dup
  packs > pb.txt || return 1; rm -f "$hk".*
  # (another client's push: one of this client's would be adopted by its next push, whose HEAD would need its pack)
  mkdir -p hl/home && chmod 700 hl/home || return 1
  HOME=$PWD/hl/home SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hk" $SBH push A --force > sh-p1.out 2>&1 & pid=$!
  waitpause "$hk" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the push never paused"; return 1; }
  packs > pa.txt
  expect 0 $B push B2 || { kill -9 $pid; wait $pid 2>/dev/null; return 1; }
  kill -9 $pid; wait $pid 2>/dev/null
  for k in $(comm -13 pb.txt pa.txt | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  want=$(headsnap) || return 1
  sethead garbage || return 1
  $B --json repair-head > sh.json 2> /dev/null
  [ "$(jget sh.json chosen.snapshot)" = "$want" ] || { fail "the newest snapshot wasn't chosen: $(jget sh.json chosen.snapshot), rejected $(python3 -c 'import json,sys;print([r.get("problems") for r in json.load(open(sys.argv[1])).get("rejected",[])])' sh.json)"; return 1; }
  [ -n "$(jget sh.json index_not_intact)" ] && [ "$(jget sh.json index_not_intact)" != "[]" ] || { fail "the crashed push's file wasn't reported not intact"; return 1; }
  local V C; V=$(jget sh.json head_validator); C=$(jget sh.json covering_id)
  expect 0 $B --json repair-head --apply --expect-head "$V" --expect-covering-id "$C" || return 1
  [ "$(jget out.txt chosen.snapshot)" = "$want" ] && [ "$(jget out.txt covering_id)" = "$C" ] || { fail "--apply decided differently from the dry run"; return 1; }
  verified B2
}

itemsh2() { # SHOULD-2: --snapshot keeps the walk's rejections. The newest snapshot's packs gone: the dry run rejects it and
            # lists the one before first; a dry run with --snapshot makes the plan for that; --apply --snapshot <chosen> --expect-head <validator> --expect-covering-id <plan's>
            # succeeds, and HEAD's list is the plan's covering_index
  local s1 V C
  s1=$(headsnap) || return 1; packs > p0.txt || return 1; rm -rf S1 && cp -a A S1
  head -c 50000 /dev/urandom > A/n2 && expect 0 $B push A || return 1
  for k in $(comm -13 p0.txt <(packs) | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  sethead garbage || return 1
  expect 1 $B --json repair-head || return 1
  [ "$(jget out.txt choose_from.0.snapshot)" = "$s1" ] || { fail "the dry run doesn't list $s1 first"; return 1; }
  expect 0 $B --json repair-head --snapshot "$s1" || return 1; cp out.txt plan.json
  [ "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["rejected"][0].get("reason"))' plan.json)" = missing-data ] || { fail "the rejection isn't classed missing-data"; return 1; }
  V=$(jget plan.json head_validator); C=$(jget plan.json covering_id)
  $B --json repair-head --apply --snapshot "$s1" --expect-head "$V" --expect-covering-id "$C" > ap.json 2> ap.err; local rc=$?
  [ $rc = 0 ] && [ "$(jget ap.json applied)" = True ] || { fail "--apply --snapshot with the plan's ids: exit $rc, error $(jget ap.json error) $(tail -c 200 ap.err)"; return 1; }
  [ "$(python3 -c 'import json,sys;print(sorted(json.load(open(sys.argv[1]))["covering_index"]))' plan.json)" = "$(s3 get HEAD | python3 -c 'import json,sys;print(sorted(json.load(sys.stdin)["index"]))')" ] || { fail "HEAD's list isn't the plan's covering_index"; return 1; }
  verified S1
}

itemsh3() { # SHOULD-3: a HEAD with no index list naming a snapshot the volume doesn't have: the dry run refuses too (exit 1,
            # head-without-index-list), as --apply does; HEAD as it was
  local rc
  sethead "{\"snapshot\":\"$(printf '0%.0s' $(seq 64))\",\"generation\":5,\"host\":\"x\",\"time\":1}" && cp head.new l.head || return 1
  for c in "repair-head" "repair-head --apply"; do
    $B --json $c > sh3.json 2> /dev/null; rc=$?
    [ $rc = 1 ] && [ "$(jget sh3.json error)" = head-without-index-list ] || { fail "$c: exit $rc, error $(jget sh3.json error)"; return 1; }
    cmp -s l.head <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
}

itembh3() { # SHOULD-4: a folder's base snapshot file gone (deleted by hand): sync, a pull into the folder and push
            # --keep-both exit 1 with base-not-in-head before anything changes (folder, HEAD, stored files as they
            # were); a pull into the folder emptied is allowed
  local c rc sb
  rm -rf B2 && expect 0 $B pull --to B2 || return 1
  sb=$(headsnap) || return 1
  echo more > A/more && expect 0 $B push A || return 1
  echo b2-edit > B2/x && echo b2-new > B2/b2new && rm -rf B2.snap && cp -a B2 B2.snap
  s3 delete "repo/snapshots/$sb" || return 1
  s3 get HEAD > h.keep; stored > st0.txt
  for c in "sync B2" "pull --to B2" "push B2 --keep-both"; do
    $B --json $c > bh.json 2> /dev/null; rc=$?
    [ $rc = 1 ] && [ "$(jget bh.json error)" = base-not-in-head ] || { fail "$c: exit $rc, error $(jget bh.json error)"; return 1; }
    diff -r B2.snap B2 > /dev/null || { fail "$c changed the folder"; return 1; }
    cmp -s h.keep <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  cmp -s st0.txt <(stored) || { fail "a refused command changed the stored files"; return 1; }
  mv B2 B2.aside && mkdir B2 && expect 0 $B pull --to B2 || return 1
  diff -r A B2 > /dev/null || { fail "the pull into the emptied folder isn't HEAD"; return 1; }
}

itembh4() { # a pull/base interaction (#1210 final review): three pulls into a folder whose base HEAD's list doesn't
            # name each exit 1 with error "base-not-in-head" before anything changes: the folder byte for byte as it
            # was, HEAD and the stored files as they were; a control folder outside it pulls
  local c rc
  mkdir -p A/d && echo old > A/d/x && echo keep > A/d/y || return 1
  bhsetup || return 1
  echo local-edit > A/d/x && echo unpublished > A/d/new && rm -rf A.snap && cp -a A A.snap || return 1
  stored > st0.txt || return 1
  for c in "pull d/x --to A/d/x" "pull d --to A/d" "pull d --to A/d --delete"; do
    $B --json $c > bh.json 2> bh.err; rc=$?
    [ $rc = 1 ] && [ "$(jget bh.json error)" = base-not-in-head ] || { fail "$c: exit $rc, error $(jget bh.json error)"; return 1; }
    diff -r A.snap A > /dev/null || { fail "$c changed the folder: $(diff -r A.snap A | head -3)"; return 1; }
    cmp -s head.keep <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  cmp -s st0.txt <(stored) || { fail "a refused pull wrote or deleted a stored file"; return 1; }
  echo "(bh4) pull d/x --to A/d/x, pull d --to A/d (plain, --delete): exit 1, base-not-in-head; folder unchanged"
  rm -rf E && mkdir -p E/d && expect 0 $B pull d/x --to E/d/x && expect 0 $B pull d --to E/d --delete || return 1
}

# (folder $1 registered in this client's folder state with no base yet, as a pull of it that didn't finish leaves it:
#  a whole folder ($2 empty) or a sub-path folder of /$2)
nobase() { python3 -c 'import json,os,sys
p=os.path.expanduser("~/.sb-cloud/"+os.environ["SBCLOUD_NAME"]+".json")
try: st=json.load(open(p))
except FileNotFoundError: st={}
e={"base": "none: pulled from a sub-path", "state_version": 1}
if sys.argv[2]: e["prefix"]=sys.argv[2]
st[os.path.realpath(sys.argv[1])]=e
json.dump(st, open(p, "w"))' "$1" "$2"; }

itembh5() { # a pull/base interaction (#1210 final review): a folder registered with its path but no base yet is treated exactly
            # as an unregistered one, and one whose entry doesn't say the path either is refused with --delete. A folder with a local file, pull d --delete: the same outcome as into an
            # unregistered folder with that file (both stated). One nested in a folder whose base HEAD's list doesn't
            # name: pull d --delete into it exits 1, base-not-in-head, the folder unchanged
  local rcn rcu c
  rm -rf N U && mkdir N U && echo mine > N/local && echo mine > U/local || return 1
  nobase N "" || return 1
  expect 1 $B pull d --to N --delete && [ "$(ls -A N)" = local ] || { fail "registered with neither path nor base: $(ls -A N | xargs), $(cat err.txt)"; return 1; }
  nobase N d || return 1
  $B --json pull d --to N --delete > bn.json 2> /dev/null; rcn=$?
  $B --json pull d --to U --delete > bu.json 2> /dev/null; rcu=$?
  local on ou
  on="exit $rcn error '$(jget bn.json error)' local $( [ -e N/local ] && echo kept || echo deleted)"
  ou="exit $rcu error '$(jget bu.json error)' local $( [ -e U/local ] && echo kept || echo deleted)"
  [ "$on" = "$ou" ] || { fail "registered with no base: $on; unregistered: $ou"; return 1; }
  diff -r N U > /dev/null || { fail "the two folders differ after the same pull: $(diff -r N U | head -3)"; return 1; }
  echo "(bh5) pull d --delete into a folder registered with no base, and into an unregistered one with the same file: both $on"
  # (nested: A's base unusable, A/d registered as a sub-path folder with no base)
  bhsetup || return 1
  echo unpublished > A/d/new && nobase A/d d || return 1
  rm -rf A.snap && cp -a A A.snap
  for c in "pull d --to A/d --delete" "pull d --to A/d" "pull d --to A/d/gone/.. --delete" "pull d --to A/d/gone/.." "pull d --to A/d/gone/.. --delete --plan"; do
    $B --json $c > bh.json 2> /dev/null; rcn=$?
    [ $rcn = 1 ] && [ "$(jget bh.json error)" = base-not-in-head ] || { fail "$c: exit $rcn, error $(jget bh.json error)"; return 1; }
    diff -r A.snap A > /dev/null || { fail "$c changed the folder"; return 1; }
  done
  echo "(bh5) nested in a folder with an unusable base, registered with no base: pull d (plain, --delete) exit 1, base-not-in-head"
}

itemcx1() { # a prune/push interaction (#1210 final review): HEAD verifies in full and pulls byte for byte after each of
            # two prunes (the plan's choice follows the index files' order: tried on fresh volumes until it comes up;
            # never: 78)
  needhooks || return 1
  local t bq="$PWD/pause-loser" p hit=0 name0=$SBCLOUD_NAME
  for t in 1 2 3 4 5 6 7 8; do
    export SBCLOUD_NAME=$name0-t$t
    rm -rf L W hl && mkdir -p L W hl/home && chmod 700 hl/home && echo seed > W/seed || return 1
    expect 0 $B init && expect 0 $B push W || return 1
    echo shared > L/x && python3 -c 'import sys
for i in range(10500): open(f"{sys.argv[1]}/f{i}", "w").write(f"f{i}\n")' L || return 1
    rm -f "$bq".*
    HOME=$PWD/hl/home SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$bq" $SBH push L --force > cx-l.out 2>&1 & p=$!
    waitpause "$bq" $p || { kill $p 2>/dev/null; wait $p; fail "the loser's push never reached HEAD"; return 1; }
    rm W/seed && echo shared > W/x && expect 0 $B push W || { kill -9 $p; wait $p 2>/dev/null; return 1; }
    kill -9 $p; wait $p 2>/dev/null
    aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > cx-p1.json 2> cx-p1.err \
      || { fail "prune 1 exited $?: $(tail -n 2 cx-p1.err)"; return 1; }
    verified W || { echo "(cx1 try $t) unused packs planned: $(jget cx-p1.json prune.unused_packs)"; return 1; }
    echo "(cx1 try $t) prune 1: unused packs $(jget cx-p1.json prune.unused_packs), index files rewritten $(jget cx-p1.json prune.index_files_rewritten); HEAD verifies"
    [ "$(jget cx-p1.json prune.unused_packs)" -gt 0 ] || continue
    hit=1
    aged 6d $SBH --json prune "$SBCLOUD_NAME" --apply > cx-p2.json 2> cx-p2.err \
      || { fail "prune 2 exited $?: $(tail -n 2 cx-p2.err)"; return 1; }
    verified W || return 1
    echo "(cx1 try $t) exercised: unused packs $(jget cx-p1.json prune.unused_packs), then deleted $(jget cx-p2.json prune_result.packs_deleted) pack(s); HEAD verifies"
    break
  done
  export SBCLOUD_NAME=$name0
  [ $hit = 1 ] || { echo "(cx1) not exercised in 8 tries"; return 78; }
}

# (a push from another client that stops before its snapshot: its index file and packs stored, named by no HEAD and
#  used by no snapshot; prints the index file's id; its packs are left in orphan-packs.txt)
orphan_push() {
  local bq="$PWD/pause-orphan" p
  rm -rf OL hl && mkdir -p OL hl/home && chmod 700 hl/home && head -c 300000 /dev/urandom > OL/orphan-data || return 1
  s3 list repo/index/ | awk '{print $1}' | sed 's#.*/##' | sort > oi0.txt; packs > op0.txt
  rm -f "$bq".*
  HOME=$PWD/hl/home SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$bq" $SBH push OL --force > op.out 2>&1 & p=$!
  waitpause "$bq" $p || { kill $p 2>/dev/null; wait $p; fail "the push never reached its snapshot"; return 1; }
  kill -9 $p; wait $p 2>/dev/null
  comm -13 op0.txt <(packs) > orphan-packs.txt
  comm -13 oi0.txt <(s3 list repo/index/ | awk '{print $1}' | sed 's#.*/##' | sort)
}

itemrc1() { # (#1211) prune --reclaim: an index file no HEAD names, from a push that stopped before its snapshot, older
            # than the publish bound plus the grace: the dry run counts it and changes nothing; --apply deletes it, and
            # with the next prune every pack only it named is gone; HEAD's files stay; HEAD verifies in full and pulls
            # byte for byte
  needhooks || return 1
  local o; o=$(orphan_push) || return 1
  [ -n "$o" ] || { fail "the stopped push left no index file"; return 1; }
  s3 get HEAD | grep -q "$o" && { fail "HEAD names the stopped push's index file"; return 1; }
  stored > st0.txt
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim > rc.json 2> rc.err || { fail "the dry run exited $?: $(tail -n 2 rc.err)"; return 1; }
  [ "$(jget rc.json reclaim.index_files)" -ge 1 ] \
    || { fail "the dry run planned $(jget rc.json reclaim.index_files) index file(s)"; return 1; }
  [ -s orphan-packs.txt ] || { fail "the stopped push stored no pack"; return 1; }
  cmp -s st0.txt <(stored) || { fail "the dry run changed the stored files"; return 1; }
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err || { fail "--apply exited $?: $(tail -n 2 rc.err)"; return 1; }
  s3 list repo/index/ | grep -q "$o" && { fail "the stopped push's index file is still there"; return 1; }
  local r1; r1=$(jget rc.json reclaim.packs_deleted)
  # (the packs the stopped push stored: gone with the reclaim, or with the next prune (marked by this one's rewrite))
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --apply > rc2.json 2> rc2.err || { fail "the next prune exited $?: $(tail -n 2 rc2.err)"; return 1; }
  [ -z "$(comm -12 <(cut -d' ' -f1 orphan-packs.txt) <(packs | cut -d' ' -f1))" ] \
    || { fail "$(comm -12 <(cut -d' ' -f1 orphan-packs.txt) <(packs | cut -d' ' -f1) | wc -l) pack(s) of the stopped push are still stored"; return 1; }
  local f; for f in $(s3 get HEAD | python3 -c 'import json,sys;print(" ".join(json.load(sys.stdin)["index"]))'); do
    s3 list repo/index/ | grep -q "$f" || { fail "HEAD's index file $f was deleted"; return 1; }
  done
  echo "(rc1) reclaimed $(jget rc.json reclaim.index_files_deleted) index file(s) and $r1 pack(s), bound $(jget rc.json reclaim.bound_hours) h; all $(wc -l < orphan-packs.txt) pack(s) of the stopped push gone after the next prune"
  verified A
}

itemrc2() { # (#1211) the same stopped push, younger than the bound (3 days: past the 48 h grace, so only the reclaim's
            # own 90 h bound keeps it): prune --reclaim --apply reclaims nothing
  needhooks || return 1
  local o; o=$(orphan_push) || return 1
  stored > st0.txt
  aged 3d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err || { fail "--apply exited $?: $(tail -n 2 rc.err)"; return 1; }
  [ "$(jget rc.json reclaim.index_files)" = 0 ] && [ "$(jget rc.json reclaim.packs)" = 0 ] || { fail "a younger file was planned: $(jget rc.json reclaim)"; return 1; }
  s3 list repo/index/ | grep -q "$o" || { fail "the younger stopped push's index file was deleted"; return 1; }
  verified A
}

itemrc3() { # (#1211) the lease taken over after the reclaim's index deletes, before its packs: no pack is deleted, exit 3
            # (lease-lost), the new holder's lease untouched; HEAD verifies in full
  needhooks || return 1
  local o hq="$PWD/pause-rc3" pq rc; o=$(orphan_push) || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_PACKS="$hq" aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim never reached its packs"; return 1; }
  packs > pk0.txt
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget rc.json error)" = lease-lost ] || { fail "the reclaim exited $rc, error $(jget rc.json error)"; return 1; }
  cmp -s pk0.txt <(packs) || { fail "a pack was deleted after the lease was lost"; return 1; }
  cmp -s other.lock <(s3 get prune.lock) || { fail "the new holder's lease was changed"; return 1; }
  s3 delete prune.lock
  verified A
}

# (#1211) a push stopped AFTER writing its snapshot (10500 files, so a prune keeps its index file as it is): sets
# $snap (its snapshot) and $orphan (its index files), and orphan-packs.txt (its packs); both sets non-empty
stopped_after_snapshot() {
  local bq="$PWD/pause-sa" p
  rm -rf OL hl && mkdir -p OL hl/home && chmod 700 hl/home || return 1
  python3 -c 'import sys
for i in range(10500): open(f"{sys.argv[1]}/f{i}", "w").write(f"rc4-{i}\n")' OL || return 1
  s3 list repo/snapshots/ | awk '{print $1}' | sed 's#.*/##' | sort > s0.txt; s3 list repo/index/ | awk '{print $1}' | sed 's#.*/##' | sort > oi0.txt; packs > op0.txt
  rm -f "$bq".*
  HOME=$PWD/hl/home SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$bq" $SBH push OL --force > op.out 2>&1 & p=$!
  waitpause "$bq" $p || { kill $p 2>/dev/null; wait $p; fail "the push never reached HEAD"; return 1; }
  kill -9 $p; wait $p 2>/dev/null
  comm -13 op0.txt <(packs) | cut -d' ' -f1 > orphan-packs.txt
  snap=$(comm -13 s0.txt <(s3 list repo/snapshots/ | awk '{print $1}' | sed 's#.*/##' | sort) | head -1)
  orphan=$(comm -13 oi0.txt <(s3 list repo/index/ | awk '{print $1}' | sed 's#.*/##' | sort) | tr '\n' ' ')
  [ -n "$snap" ] || { fail "the stopped push wrote no snapshot"; return 1; }
  [ -n "${orphan// /}" ] || { fail "the stopped push wrote no index file"; return 1; }
  [ -s orphan-packs.txt ] || { fail "the stopped push stored no pack"; return 1; }
  s3 get HEAD | grep -q "$snap" && { fail "HEAD names the stopped push's snapshot"; return 1; }
  return 0
}

# (the stopped push's snapshot, index files and packs are all still stored; $1 names the step)
stopped_push_intact() {
  s3 list repo/snapshots/ | grep -q "$snap" || { fail "($1) the stopped push's snapshot is gone"; return 1; }
  local o; for o in $orphan; do s3 list repo/index/ | grep -q "$o" || { fail "($1) the stopped push's snapshot is stored but its index file $o is gone"; return 1; }; done
  [ -z "$(comm -23 <(sort orphan-packs.txt) <(packs | cut -d' ' -f1 | sort))" ] \
    || { fail "($1) the stopped push's snapshot is stored but $(comm -23 <(sort orphan-packs.txt) <(packs | cut -d' ' -f1 | sort) | wc -l) of its $(wc -l < orphan-packs.txt) packs are gone"; return 1; }
}

# (the reclaim in rc.json was held for exactly the stopped push's snapshot)
held_exactly() {
  python3 -c 'import json,sys
r=json.load(open(sys.argv[1])).get("reclaim") or {}
sys.exit(0 if r.get("held_for_snapshots")==[sys.argv[2]] and r.get("index_files_deleted")==0 and r.get("packs_deleted")==0 else 1)' rc.json "$snap" \
    || { fail "($1) the reclaim wasn't held for exactly the stopped push's snapshot: $(jget rc.json reclaim)"; return 1; }
}

itemrc4() { # (#1211) a push stopped AFTER writing its snapshot (10500 files, so a prune keeps its index file as it is),
            # aged past the bound (4 days, so retention keeps it in its grace): prune --reclaim --apply is held for
            # exactly that snapshot, deletes nothing, and its index file(s) and every pack the push stored are still
            # there; a second prune exits 0 with all of it still there, and HEAD verifies in full
  needhooks || return 1
  local rc snap orphan
  stopped_after_snapshot || return 1
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err; rc=$?
  [ $rc = 0 ] || { fail "prune --reclaim --apply exited $rc: $(tail -n 2 rc.err)"; return 1; }
  held_exactly rc4 && stopped_push_intact "rc4, the reclaim" || return 1
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --apply > rc2.json 2> rc2.err; rc=$?
  [ $rc = 0 ] || { fail "the next prune exited $rc: $(tail -n 2 rc2.err)"; return 1; }
  stopped_push_intact "rc4, the next prune" || return 1
  echo "(rc4) held for the stopped push's snapshot; it is still stored, with its $(echo $orphan | wc -w) index file(s) and all $(wc -l < orphan-packs.txt) packs"
  verified A
}

itemrc12() { # (#1211) the stopped push's snapshot (as rc4) put on the forgotten list by a VM (an unsigned tombstone),
             # 4 days old: retention keeps it (the tombstone isn't the hub's and the file is young), so the prune
             # counts it as used. prune --reclaim --apply is held for exactly it and deletes nothing; the next prune
             # exits 0, and its index file(s) and packs are still stored
  needhooks || return 1
  local rc snap orphan
  stopped_after_snapshot || return 1
  { s3 get forgotten.json 2>/dev/null || echo '{"v":1,"forgotten":[]}'; } | python3 -c 'import json,sys
f=json.load(sys.stdin); f.setdefault("forgotten",[]).append({"id":sys.argv[1],"after":"2026-01-01T00:00:00Z","mac":"0"*64}); print(json.dumps(f))' "$snap" > fl.vm || return 1
  s3 put forgotten.json fl.vm || { fail "writing the list failed"; return 1; }
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err; rc=$?
  [ $rc = 0 ] || { fail "prune --reclaim --apply exited $rc: $(tail -n 2 rc.err)"; return 1; }
  planrows rc.json | grep -q "^kept unsigned tombstone $snap$" || { fail "retention didn't keep the tombstoned snapshot: $(planrows rc.json | grep "$snap")"; return 1; }
  held_exactly rc12 && stopped_push_intact "rc12, the reclaim" || return 1
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --apply > rc2.json 2> rc2.err; rc=$?
  [ $rc = 0 ] || { fail "the next prune exited $rc: $(tail -n 2 rc2.err)"; return 1; }
  stopped_push_intact "rc12, the next prune" || return 1
  echo "(rc12) held for the tombstoned snapshot; its index file(s) and all $(wc -l < orphan-packs.txt) packs still stored"
  verified A
}

# (rc13, rc14: the stopped push's snapshot dropped at 8 days, its file's delete refused by the bucket: forgotten,
#  but still stored, so the prune counts it as used. $1: also tombstoned by a VM first)
forgotten_but_stored() {
  needhooks || return 1
  local rc snap orphan tag=$2
  stopped_after_snapshot || return 1
  if [ "$1" = vm ]; then
    { s3 get forgotten.json 2>/dev/null || echo '{"v":1,"forgotten":[]}'; } | python3 -c 'import json,sys
f=json.load(sys.stdin); f.setdefault("forgotten",[]).append({"id":sys.argv[1],"after":"2026-01-01T00:00:00Z","mac":"0"*64}); print(json.dumps(f))' "$snap" > fl.vm || return 1
    s3 put forgotten.json fl.vm || { fail "writing the list failed"; return 1; }
  fi
  SBCLOUD_TEST_REFUSE_DELETE=snapshots aged 8d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err; rc=$?
  [ $rc = 0 ] || { fail "prune --reclaim --apply exited $rc: $(tail -n 2 rc.err)"; return 1; }
  python3 -c 'import json,sys
r=json.load(open(sys.argv[1])); sys.exit(0 if sys.argv[2] in r.get("snapshot_files_refused",[]) else 1)' rc.json "$snap" \
    || { fail "($tag) the snapshot's file delete wasn't refused: $(jget rc.json snapshot_files_refused)"; return 1; }
  s3 get forgotten.json | grep -q "$snap" || { fail "($tag) the snapshot isn't on the forgotten list"; return 1; }
  held_exactly $tag && stopped_push_intact "$tag, the reclaim" || return 1
  SBCLOUD_TEST_REFUSE_DELETE=snapshots aged 8d $SBH --json prune "$SBCLOUD_NAME" --apply > rc2.json 2> rc2.err; rc=$?
  [ $rc = 0 ] || { fail "($tag) the next prune exited $rc: $(tail -n 2 rc2.err)"; return 1; }
  stopped_push_intact "$tag, the next prune" || return 1
  # (the bucket lets the file go: the next run deletes it, and the reclaim then takes what only that push used)
  aged 8d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc3.json 2> rc3.err; rc=$?
  [ $rc = 0 ] || { fail "($tag) the run after the refusal exited $rc: $(tail -n 2 rc3.err)"; return 1; }
  s3 list repo/snapshots/ | grep -q "$snap" && { fail "($tag) the snapshot's file is still stored once deletes are allowed"; return 1; }
  local o left=0; for o in $orphan; do s3 list repo/index/ | grep -q "$o" && left=$((left + 1)); done
  [ $left = 0 ] || { fail "($tag) $left of the stopped push's index file(s) still stored after its snapshot went: $(jget rc3.json reclaim)"; return 1; }
  echo "($tag) held while the forgotten snapshot's file was stored (index file(s) and all $(wc -l < orphan-packs.txt) packs kept); reclaimed once it went: $(jget rc3.json reclaim.index_files_deleted) index file(s), $(jget rc3.json reclaim.packs_deleted) pack(s)"
  verified A
}

itemrc13() { # (#1211) the stopped push's snapshot (as rc4) dropped by retention at 8 days, its file's delete refused:
             # on the forgotten list but still stored. prune --reclaim --apply is held for exactly it and deletes
             # nothing, and so is the next prune; once the bucket lets the file go, the reclaim takes the push's index
             # file(s); HEAD verifies
  forgotten_but_stored hub rc13
}

itemrc14() { # (#1211) as rc13, with the snapshot tombstoned by a VM first (an unsigned tombstone, then past the VM age):
             # the same hold, the same release
  forgotten_but_stored vm rc14
}

# (the index files and packs stored, for an unchanged-sets check)
ixdata() { for p in index data; do s3 list repo/$p/; done | awk '{print $1}' | sort; }

itemrc15() { # (#1211) the reclaim's listing of the snapshot files fails (hooks build: SBCLOUD_TEST_FAIL_LIST=snapshots),
             # with the stopped push of rc4 past the bound: exit 3 (reclaim-inconclusive), nothing reclaimed, the index
             # files and packs stored unchanged; never a reclaim with the snapshots it could read
  needhooks || return 1
  local rc snap orphan
  stopped_after_snapshot || return 1
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --apply > rc0.json 2> rc0.err || { fail "the settling prune exited $?: $(tail -n 2 rc0.err)"; return 1; }
  ixdata > ix0.txt
  SBCLOUD_TEST_FAIL_LIST=snapshots aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err; rc=$?
  [ $rc = 3 ] && [ "$(jget rc.json error)" = reclaim-inconclusive ] \
    || { fail "a failed snapshot listing: exit $rc, error $(jget rc.json error), reclaim $(jget rc.json reclaim)"; return 1; }
  cmp -s ix0.txt <(ixdata) || { fail "the index files or packs changed: $(diff ix0.txt <(ixdata) | grep -c '^[<>]') line(s)"; return 1; }
  stopped_push_intact rc15 || return 1
  echo "(rc15) a failed snapshot listing: exit 3, $(jget rc.json reclaim.inconclusive); $(wc -l < ix0.txt) index files and packs unchanged"
  verified A
}

itemrc16() { # (#1211) the stopped push's snapshot file (rc4) is corrupted while the reclaim runs (after the prune, before
             # the reclaim reads the snapshots): exit 3 (reclaim-inconclusive), the index files and packs stored
             # unchanged. A run that starts with it corrupted stops too (non-zero), deleting nothing
  needhooks || return 1
  local rc snap orphan hq="$PWD/pause-rc16" pq
  stopped_after_snapshot || return 1
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --apply > rc0.json 2> rc0.err || { fail "the settling prune exited $?: $(tail -n 2 rc0.err)"; return 1; }
  s3 get "repo/snapshots/$snap" > snap.orig && [ -s snap.orig ] || { fail "reading the snapshot file failed"; return 1; }
  head -c 400 /dev/urandom > snap.bad
  ixdata > ix0.txt
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_SNAPSHOTS="$hq" aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim never reached its snapshot check"; return 1; }
  s3 put "repo/snapshots/$snap" snap.bad || { touch "$hq.go"; wait $pq; fail "corrupting the snapshot file failed"; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget rc.json error)" = reclaim-inconclusive ] \
    || { fail "a corrupted snapshot file: exit $rc, error $(jget rc.json error), reclaim $(jget rc.json reclaim)"; s3 put "repo/snapshots/$snap" snap.orig; return 1; }
  cmp -s ix0.txt <(ixdata) || { fail "the index files or packs changed: $(diff ix0.txt <(ixdata) | grep -c '^[<>]') line(s)"; s3 put "repo/snapshots/$snap" snap.orig; return 1; }
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc2.json 2> rc2.err; rc=$?
  [ $rc != 0 ] || { fail "a run starting with a corrupted snapshot file exited 0"; s3 put "repo/snapshots/$snap" snap.orig; return 1; }
  cmp -s ix0.txt <(ixdata) || { fail "a run starting with a corrupted snapshot file changed the index files or packs"; s3 put "repo/snapshots/$snap" snap.orig; return 1; }
  s3 put "repo/snapshots/$snap" snap.orig || return 1
  stopped_push_intact rc16 || return 1
  echo "(rc16) corrupted mid-run: exit 3, $(jget rc.json reclaim.inconclusive); corrupted from the start: exit $rc; $(wc -l < ix0.txt) index files and packs unchanged"
  verified A
}

itemrc17() { # (#1211) every pack of the stopped push (rc4) is lost while the reclaim runs (before it reads the
             # snapshots): that snapshot verifies with neither the remaining files nor every listed one, so the reclaim
             # stops (exit 3, reclaim-inconclusive) instead of counting it as held or as needing nothing; the index files
             # are unchanged
  needhooks || return 1
  local rc snap orphan hq="$PWD/pause-rc17" pq p
  stopped_after_snapshot || return 1
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --apply > rc0.json 2> rc0.err || { fail "the settling prune exited $?: $(tail -n 2 rc0.err)"; return 1; }
  s3 list repo/index/ | awk '{print $1}' | sort > ixi0.txt
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_SNAPSHOTS="$hq" aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim never reached its snapshot check"; return 1; }
  for p in $(cat orphan-packs.txt); do s3 delete "$p" || { touch "$hq.go"; wait $pq; return 1; }; done
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget rc.json error)" = reclaim-inconclusive ] \
    || { fail "a snapshot broken mid-run: exit $rc, error $(jget rc.json error), reclaim $(jget rc.json reclaim)"; return 1; }
  cmp -s ixi0.txt <(s3 list repo/index/ | awk '{print $1}' | sort) || { fail "the index files changed"; return 1; }
  echo "(rc17) a snapshot that verifies with no file set: exit 3, $(jget rc.json reclaim.inconclusive); index files unchanged"
}

itemrc5() { # (#1211) two stopped pushes past the bound; the lease taken over after the reclaim's FIRST index delete: the
            # other index file and every pack stay (the index listing and the packs at the pause and after are the
            # same), exit 3 (lease-lost), the new holder's lease untouched; HEAD verifies in full
  needhooks || return 1
  local hq="$PWD/pause-rc5" pq rc o1 o2
  o1=$(orphan_push) || return 1; o2=$(orphan_push) || return 1
  [ -n "$o1" ] && [ -n "$o2" ] || { fail "two stopped pushes didn't leave two index files"; return 1; }
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_FIRST_RECLAIM_INDEX_DELETE="$hq" aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim deleted no index file (never paused)"; return 1; }
  s3 list repo/index/ | awk '{print $1}' | sort > ix0.txt; packs > pk0.txt
  { grep -q "$o1" ix0.txt || grep -q "$o2" ix0.txt; } || { touch "$hq.go"; wait $pq; fail "no second planned index file left at the pause"; return 1; }
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget rc.json error)" = lease-lost ] || { fail "the reclaim exited $rc, error $(jget rc.json error)"; return 1; }
  cmp -s ix0.txt <(s3 list repo/index/ | awk '{print $1}' | sort) || { fail "an index file was deleted after the lease was lost"; return 1; }
  cmp -s pk0.txt <(packs) || { fail "a pack was deleted after the lease was lost"; return 1; }
  cmp -s other.lock <(s3 get prune.lock) || { fail "the new holder's lease was changed"; return 1; }
  s3 delete prune.lock
  verified A
}

itemrc6() { # (#1211) with the reduced wait (so the prune's rewrite leaves the stopped push's packs to the reclaim), the
            # lease taken over after the reclaim's FIRST pack delete: exactly that pack deleted, the rest kept, exit 3
            # (lease-lost). The packs left, named by no index file now, are collected by a later prune --reclaim once
            # eligible (kept while a 7-day lock age isn't past, removed past it); HEAD verifies in full
  needhooks || return 1
  local hq="$PWD/pause-rc6" pq rc o n0 n1
  o=$(orphan_push) || return 1
  rm -f "$hq".*; n0=$(packs | wc -l)
  SBCLOUD_TEST_PAUSE_AFTER_FIRST_RECLAIM_PACK_DELETE="$hq" aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --immediate --no-push-in-flight > rc.json 2> rc.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim deleted no pack (never paused): $(tail -n 2 rc.err)"; return 1; }
  packs > pk0.txt
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget rc.json error)" = lease-lost ] || { fail "the reclaim exited $rc, error $(jget rc.json error)"; return 1; }
  [ "$(jget rc.json reclaim.packs_deleted)" = 1 ] && cmp -s pk0.txt <(packs) || { fail "deleted $(jget rc.json reclaim.packs_deleted) pack(s), or one after the takeover"; return 1; }
  s3 delete prune.lock
  # (the packs left: no index file names them now. A later reclaim keeps them while not eligible (a 7-day lock age
  #  needs more than 9 days) and removes them once eligible)
  local left; left=$(comm -12 <(cut -d' ' -f1 orphan-packs.txt | sort) <(packs | cut -d' ' -f1 | sort) | wc -l)
  [ "$left" -ge 1 ] || { fail "no pack of the stopped push was left to collect"; return 1; }
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --lock-age 7d > rc2.json 2> rc2.err || { fail "the later reclaim (lock age 7d) exited $?: $(tail -n 2 rc2.err)"; return 1; }
  [ "$(comm -12 <(cut -d' ' -f1 orphan-packs.txt | sort) <(packs | cut -d' ' -f1 | sort) | wc -l)" = "$left" ] \
    || { fail "a leftover pack was removed before it was eligible (lock age 7d at 4 days)"; return 1; }
  aged 10d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --lock-age 7d > rc3.json 2> rc3.err || { fail "the later reclaim at 10 days exited $?: $(tail -n 2 rc3.err)"; return 1; }
  [ -z "$(comm -12 <(cut -d' ' -f1 orphan-packs.txt | sort) <(packs | cut -d' ' -f1 | sort))" ] \
    || { fail "leftover packs of the interrupted reclaim are still stored once eligible: $(jget rc3.json reclaim)"; return 1; }
  echo "(rc6) lease lost after the first reclaim pack delete: 1 deleted, exit 3; $left left, kept at 4 days (lock age 7d), collected at 10 days"
  verified A
}

itemrc18() { # (#1211) HEAD's own snapshot is checked too: as rc6, the reclaim interrupted after its first pack delete
             # leaves packs no index file names; at 10 days (lock age 7d) only they are eligible. A pack HEAD's
             # snapshot uses is lost while the reclaim runs (before it reads the snapshots): HEAD's snapshot verifies
             # with no file set, so the reclaim stops (exit 3, reclaim-inconclusive) and the index files and packs
             # stored are unchanged
  needhooks || return 1
  local hq="$PWD/pause-rc18" pq rc o hp
  o=$(orphan_push) || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_FIRST_RECLAIM_PACK_DELETE="$hq" aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --immediate --no-push-in-flight > rc.json 2> rc.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim deleted no pack (never paused): $(tail -n 2 rc.err)"; return 1; }
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget rc.json error)" = lease-lost ] || { fail "the interrupted reclaim exited $rc, error $(jget rc.json error)"; return 1; }
  s3 delete prune.lock
  [ -n "$(comm -12 <(cut -d' ' -f1 orphan-packs.txt | sort) <(packs | cut -d' ' -f1 | sort))" ] || { fail "no pack of the stopped push was left to collect"; return 1; }
  hp=$(head -1 op0.txt | cut -d' ' -f1)
  [ -n "$hp" ] || { fail "no pack of HEAD's recorded"; return 1; }
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_SNAPSHOTS="$hq" aged 10d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --lock-age 7d > rc2.json 2> rc2.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim never reached its snapshot check: $(tail -n 2 rc2.err)"; return 1; }
  s3 delete "$hp" || { touch "$hq.go"; wait $pq; fail "removing HEAD's pack failed"; return 1; }
  ixdata > ix0.txt
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget rc2.json error)" = reclaim-inconclusive ] \
    || { fail "HEAD's snapshot broken mid-run: exit $rc, error $(jget rc2.json error), reclaim $(jget rc2.json reclaim)"; return 1; }
  cmp -s ix0.txt <(ixdata) || { fail "the index files or packs changed: $(diff ix0.txt <(ixdata) | grep -c '^[<>]') line(s)"; return 1; }
  echo "(rc18) HEAD's snapshot broken mid-run with only loose packs eligible: exit 3, $(jget rc2.json reclaim.inconclusive); $(wc -l < ix0.txt) index files and packs unchanged"
}

itemrc7() { # (#1211) the bucket refuses the index file's delete (its lock): that file stays, and so does every pack it
            # names, in the same run; exit 0; HEAD verifies in full
  needhooks || return 1
  local o; o=$(orphan_push) || return 1
  SBCLOUD_TEST_REFUSE_DELETE=index aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --immediate --no-push-in-flight > rc.json 2> rc.err \
    || { fail "the reclaim exited $?: $(tail -n 2 rc.err)"; return 1; }
  s3 list repo/index/ | grep -q "$o" || { fail "the refused index file is gone"; return 1; }
  [ "$(jget rc.json reclaim.packs)" -ge 1 ] || { fail "the reclaim planned no pack (the row can't tell): $(jget rc.json reclaim)"; return 1; }
  [ -z "$(comm -23 <(cut -d' ' -f1 orphan-packs.txt | sort) <(packs | cut -d' ' -f1 | sort))" ] \
    || { fail "a pack the refused index file names was deleted"; return 1; }
  echo "(rc7) index delete refused: the file and its $(wc -l < orphan-packs.txt) pack(s) kept, $(jget rc.json reclaim.packs) planned"
  verified A
}

itemrc8() { # (#1211) HEAD names a planned index file by the time the reclaim deletes (adopted since its plan): nothing is
            # deleted, exit 3 (reclaim-inconclusive); HEAD verifies in full
  needhooks || return 1
  local hq="$PWD/pause-rc8" pq rc o
  o=$(orphan_push) || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_INDEX="$hq" aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim never reached its index deletes"; return 1; }
  s3 get HEAD | python3 -c 'import json,sys;h=json.load(sys.stdin);h["index"]=sorted(set(h["index"])|{sys.argv[1]});print(json.dumps(h))' "$o" > adopted.head \
    && s3 put HEAD adopted.head || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget rc.json error)" = reclaim-inconclusive ] || { fail "the reclaim exited $rc, error $(jget rc.json error)"; return 1; }
  s3 list repo/index/ | grep -q "$o" || { fail "the index file HEAD now names was deleted"; return 1; }
  verified A
}

itemrc9() { # (#1211) the lock age is honoured: a stopped push 8 days old with --lock-age 7d (eligible only past 9 days)
            # is not reclaimed; at 10 days it is
  needhooks || return 1
  local o; o=$(orphan_push) || return 1
  aged 8d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --lock-age 7d > rc.json 2> rc.err || { fail "at 8 days: exit $?: $(tail -n 2 rc.err)"; return 1; }
  [ "$(jget rc.json reclaim.index_files)" = 0 ] && s3 list repo/index/ | grep -q "$o" || { fail "reclaimed at 8 days with a 7-day lock age: $(jget rc.json reclaim)"; return 1; }
  aged 10d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --lock-age 7d > rc.json 2> rc.err || { fail "at 10 days: exit $?: $(tail -n 2 rc.err)"; return 1; }
  s3 list repo/index/ | grep -q "$o" && { fail "not reclaimed at 10 days with a 7-day lock age: $(jget rc.json reclaim)"; return 1; }
  echo "(rc9) lock age 7d: kept at 8 days, reclaimed at 10"
  verified A
}

itemrc10() { # (#1211) HEAD rewritten at the reclaim's pack pause to name an index file it just deleted (adopted
             # meanwhile): no pack is deleted, exit 3 (reclaim-inconclusive); with HEAD put back, it verifies in full
  needhooks || return 1
  local hq="$PWD/pause-rc10" pq rc o
  o=$(orphan_push) || return 1
  s3 get HEAD > h0.head || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_PACKS="$hq" aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --immediate --no-push-in-flight > rc.json 2> rc.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim never reached its packs"; return 1; }
  s3 get HEAD > h1.head; packs > pk0.txt
  python3 -c 'import json,sys;h=json.load(open(sys.argv[1]));h["index"]=sorted(set(h["index"])|{sys.argv[2]});print(json.dumps(h))' h1.head "$o" > adopted.head \
    && s3 put HEAD adopted.head || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget rc.json error)" = reclaim-inconclusive ] || { fail "the reclaim exited $rc, error $(jget rc.json error)"; return 1; }
  cmp -s pk0.txt <(packs) || { fail "a pack was deleted though HEAD named a reclaimed file"; return 1; }
  s3 put HEAD h1.head || return 1
  verified A
}

itemrcc() { # (#1211) a folder registers s2 as its base, then HEAD is moved back to s1, so s2's index file is named
            # by no HEAD; aged 4 days: --reclaim --apply may delete that index file, but both of s2's packs stay (the
            # prune covered them in HEAD's index first), and survive the next prune; HEAD verifies
  local p0 i0 s2packs
  s3 get HEAD > h1.head || return 1
  packs | cut -d' ' -f1 | sort > p0.txt
  echo s2-data-$RANDOM > A/s2file && head -c 200000 /dev/urandom > A/s2big && expect 0 $B push A || return 1
  comm -13 p0.txt <(packs | cut -d' ' -f1 | sort) > s2packs.txt
  [ -s s2packs.txt ] || { fail "s2 stored no pack"; return 1; }
  s3 put HEAD h1.head || return 1
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err || { fail "prune --reclaim exited $?: $(tail -n 2 rc.err)"; return 1; }
  [ -z "$(comm -23 s2packs.txt <(packs | cut -d' ' -f1 | sort))" ] || { fail "a pack of s2 (a registered base) was reclaimed: $(jget rc.json reclaim)"; return 1; }
  aged 4d $SBH --json prune "$SBCLOUD_NAME" --apply > rc2.json 2> rc2.err || { fail "the next prune exited $?: $(tail -n 2 rc2.err)"; return 1; }
  [ -z "$(comm -23 s2packs.txt <(packs | cut -d' ' -f1 | sort))" ] || { fail "a pack of s2 (a registered base) didn't survive the next prune"; return 1; }
  echo "(rcc) s2's $(wc -l < s2packs.txt) pack(s) kept; reclaim: $(jget rc.json reclaim.index_files_deleted) index file(s) deleted"
  $B --json repair-head > rh.json 2> /dev/null
  [ "$(jget rh.json head_found.state)" = ok ] || { fail "HEAD fails full verification"; return 1; }
}

itemrc19() { # (#1211) packs the reclaim planned are adopted while it runs: the stopped push's own client pushes again at the
             # reclaim's pack pause (its index file is deleted by then, so its index repair writes a new one naming those
             # packs) and stops before HEAD moves; the reclaim keeps every one of them, the push then publishes, and HEAD
             # verifies in full and pulls byte for byte. (With the reduced wait, as rc6: otherwise the prune's own
             # rewrite names those packs, and the reclaim plans none)
  needhooks || return 1
  local hq="$PWD/pause-rc19" hp="$PWD/pause-rc19p" pq pp rc o; o=$(orphan_push) || return 1
  rm -f "$hq".* "$hp".*
  SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_PACKS="$hq" aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply --immediate --no-push-in-flight > rc.json 2> rc.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the reclaim never reached its packs"; return 1; }
  s3 list repo/index/ | grep -q "$o" && { touch "$hq.go"; wait $pq; fail "the stopped push's index file wasn't deleted: nothing to adopt"; return 1; }
  HOME=$PWD/hl/home SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hp" $SBH push OL --force > op2.out 2>&1 & pp=$!
  waitpause "$hp" $pp || { kill $pp 2>/dev/null; touch "$hq.go"; wait; fail "the push never reached HEAD: $(tail -n 2 op2.out)"; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ -z "$(comm -23 orphan-packs.txt <(packs))" ] || { touch "$hp.go"; wait $pp; fail "the reclaim deleted a pack an index file written since its plan names"; return 1; }
  # (kept because the re-check saw it named, not because the reclaim gave up)
  [ $rc = 0 ] || { touch "$hp.go"; wait $pp; fail "the reclaim exited $rc: $(tail -n 2 rc.err)"; return 1; }
  touch "$hp.go"; wait $pp || { fail "the push failed: $(tail -n 2 op2.out)"; return 1; }
  [ "$(jget rc.json reclaim.index_files_deleted)" -ge 1 ] && [ "$(jget rc.json reclaim.packs)" -ge "$(wc -l < orphan-packs.txt)" ] \
    || { fail "the reclaim didn't plan the stopped push's files: $(jget rc.json reclaim)"; return 1; }
  verified OL
}

itemrc11() { # (#1211) HEAD names an index file that isn't stored (lost): prune --reclaim --apply, past every bound,
             # refuses before deleting anything (exit 5, a HEAD problem): every pack is still stored, so the volume
             # stays repairable
  needhooks || return 1
  local f rc
  f=$(s3 get HEAD | python3 -c 'import json,sys;print(json.load(sys.stdin)["index"][0])')
  [ -n "$f" ] || { fail "HEAD names no index file"; return 1; }
  packs > pk0.txt
  s3 delete "repo/index/$f" || return 1
  aged 10d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply > rc.json 2> rc.err; rc=$?
  cmp -s pk0.txt <(packs) || { fail "$(comm -23 pk0.txt <(packs) | wc -l) pack(s) deleted though HEAD names an index file that isn't stored (exit $rc)"; return 1; }
  [ $rc = 5 ] || { fail "prune --reclaim with a HEAD index file missing exited $rc (packs kept): $(tail -n 2 rc.err | cut -c1-200)"; return 1; }
  echo "(rc11) HEAD's index file missing: exit 5, all $(wc -l < pk0.txt) packs still stored"
}

itemdd1() { # a snapshot is rejected only on proven missing data: every byte the newest needs is stored, but its blob's
            # only good entry is in a file naming another pack that is gone, and an orphan file maps the same blob to a
            # deleted pack. Both reads fail, yet it isn't rolled back past: the dry run and --apply stop with
            # index-damaged (exit 1), HEAD and the stored files as they were
  needhooks || return 1
  local s1 rc tp hk="$PWD/pause-snap" pid c
  s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort > ix0.txt
  head -c 100000 /dev/urandom > ida.bytes && cp ida.bytes A/ida && packs > p0.txt && expect 0 $B push A || return 1
  s1=$(headsnap) && packs > p1.txt || return 1
  comm -13 ix0.txt <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort) > ix1.txt
  echo b > A/idb && expect 0 $B push A || return 1
  s3 get HEAD > good.head || return 1
  # (the orphan: a push whose HEAD's list leaves out push 1's index file (so it uploads the blob again), killed
  #  before its snapshot, its packs then deleted; HEAD put back)
  python3 -c 'import json,sys;h=json.load(open(sys.argv[1]));x=set(open(sys.argv[2]).read().split());h["index"]=[i for i in h["index"] if i not in x];sys.stdout.write(json.dumps(h))' good.head ix1.txt > nolist.head
  rm -rf B3 && expect 0 $B pull --to B3 || return 1
  s3 put HEAD nolist.head || return 1
  packs > pb.txt; rm -f "$hk".*
  echo "z$RANDOM" > B3/z
  SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT="$hk" $SBH push B3 --force > dd-p.out 2>&1 & pid=$!
  waitpause "$hk" $pid || { kill $pid 2>/dev/null; wait $pid; s3 put HEAD good.head; fail "the orphan push never paused: $(tail -n 2 dd-p.out)"; return 1; }
  kill -9 $pid; wait $pid 2>/dev/null
  for k in $(comm -13 pb.txt <(packs) | cut -d' ' -f1); do s3 delete "$k" || return 1; done
  s3 put HEAD good.head || return 1
  # (the mixed file: push 1's names its data pack (the blob, stored) and its tree pack, deleted with push 1's snapshot)
  tp=$(comm -13 p0.txt p1.txt | sort -k2 -n | head -1 | cut -d' ' -f1)
  [ "$(comm -13 p0.txt p1.txt | wc -l)" = 2 ] && [ -n "$tp" ] || { fail "push 1 didn't write a data and a tree pack"; return 1; }
  s3 delete "repo/snapshots/$s1" && s3 delete "$tp" && sethead garbage && cp head.new bad.head && stored > st0.txt || return 1
  for c in "repair-head" "repair-head --apply"; do
    $B --json $c > dd.json 2> dd.err; rc=$?
    [ $rc = 1 ] && [ "$(jget dd.json error)" = index-damaged ] || { fail "$c: exit $rc, error $(jget dd.json error), chosen $(jget dd.json chosen.snapshot) (s1 $s1), rejected $(python3 -c 'import json,sys;print([(r["snapshot"][:8],r.get("reason"),r.get("problems")) for r in json.load(open(sys.argv[1])).get("rejected",[])])' dd.json), not intact $(jget dd.json index_not_intact) $(tail -c 300 dd.err)"; return 1; }
    cmp -s bad.head <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  cmp -s st0.txt <(stored) || { fail "a stored file changed"; return 1; }
  echo "(dd1) dry run and --apply: index-damaged; $(grep -o 'not for missing data: [^.]*' dd.err | head -1 | cut -c1-160)"
}

itemtr1() { # a read that fails while a candidate is judged (injected: every read of the newest snapshot's tree pack) stops
            # the whole repair: exit 1, error read-failed, no candidate rejected, HEAD and the stored files as they were
  needhooks || return 1
  local rc tp
  packs > p0.txt || return 1
  head -c 50000 /dev/urandom > A/t1 && expect 0 $B push A || return 1
  tp=$(comm -13 p0.txt <(packs) | sort -k2 -n | head -1 | cut -d' ' -f1 | sed 's#.*/##')
  [ -n "$tp" ] || { fail "the push added no pack"; return 1; }
  sethead garbage && cp head.new bad.head && stored > st0.txt || return 1
  for c in "repair-head" "repair-head --apply"; do
    SBCLOUD_TEST_FAIL_READ="$tp" $SBH --json $c > tr.json 2> tr.err; rc=$?
    [ $rc = 1 ] && [ "$(jget tr.json error)" = read-failed ] || { fail "$c: exit $rc, error $(jget tr.json error), chosen $(jget tr.json chosen.snapshot) $(tail -c 300 tr.err)"; return 1; }
    [ "$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1])).get("rejected") or []))' tr.json)" = 0 ] || { fail "$c recorded a rejection on a failed read"; return 1; }
    cmp -s bad.head <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  cmp -s st0.txt <(stored) || { fail "a stored file changed"; return 1; }
  echo "(tr1) dry run and --apply: read-failed, nothing rejected, HEAD unchanged"
}

itemdr1() { # a root tree whose only stored copy is in a mixed file (the file names the root's pack, stored, and a data pack
            # that is gone, whose blobs another, intact file also holds): the snapshot isn't rolled back past; the dry
            # run and --apply stop with index-damaged, HEAD and the stored files as they were
  local rc c s1 sn
  s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort > ix0.txt; packs > p0.txt
  head -c 80000 /dev/urandom > A/f1 && expect 0 $B push A || return 1
  s1=$(headsnap) && s3 get HEAD > s1.head || return 1
  comm -13 ix0.txt <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort) > x.txt; comm -13 p0.txt <(packs) > p1.txt
  # (the same data written again by a push that doesn't load push 1's index file; that push's snapshot then removed)
  python3 -c 'import json,sys;h=json.load(open(sys.argv[1]));x=set(open(sys.argv[2]).read().split());h["index"]=[i for i in h["index"] if i not in x];sys.stdout.write(json.dumps(h))' s1.head x.txt > nox.head
  s3 put HEAD nox.head || return 1
  echo n2 > A/new2 && expect 0 $B push A --force || { s3 put HEAD s1.head; return 1; }
  sn=$(s3 get HEAD | python3 -c 'import json,sys;print(json.load(sys.stdin)["snapshot"])')
  s3 delete "repo/snapshots/$sn" && s3 put HEAD s1.head || return 1
  # (push 1's data pack gone: its index file is mixed, the root's tree pack still stored)
  [ "$(wc -l < p1.txt)" = 2 ] || { fail "push 1 wrote $(wc -l < p1.txt) packs, wanted a data and a tree pack"; return 1; }
  s3 delete "$(sort -k2 -n p1.txt | tail -1 | cut -d' ' -f1)" && sethead garbage && cp head.new bad.head && stored > st0.txt || return 1
  for c in "repair-head" "repair-head --apply"; do
    $B --json $c > dr.json 2> dr.err; rc=$?
    [ $rc = 1 ] && [ "$(jget dr.json error)" = index-damaged ] || { fail "$c: exit $rc, error $(jget dr.json error), chosen $(jget dr.json chosen.snapshot) (s1 ${s1:0:8}), rejected $(python3 -c 'import json,sys;print([(r["snapshot"][:8],r.get("reason"),[p[:90] for p in r.get("problems",[])]) for r in json.load(open(sys.argv[1])).get("rejected",[])])' dr.json) $(tail -c 300 dr.err)"; return 1; }
    cmp -s bad.head <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  cmp -s st0.txt <(stored) || { fail "a stored file changed"; return 1; }
  echo "(dr1) dry run and --apply: index-damaged; $(grep -o 'not for missing data: [^.]*' dr.err | head -1 | cut -c1-160)"
}

itemus1() { # a snapshot file that can't be read (the newest's, garbage): whether it is newer than the one a repair would
            # choose can't be known, so the dry run and --apply stop with read-failed (exit 1), nothing rejected, HEAD
            # and the stored files as they were
  local rc c sn
  echo "u$RANDOM" > A/u && expect 0 $B push A || return 1
  sn=$(headsnap) || return 1
  printf 'not a snapshot' > junk.snap && s3 put "repo/snapshots/$sn" junk.snap || return 1
  sethead garbage && cp head.new bad.head && stored > st0.txt || return 1
  for c in "repair-head" "repair-head --apply"; do
    $B --json $c > us.json 2> us.err; rc=$?
    [ $rc = 1 ] && [ "$(jget us.json error)" = read-failed ] || { fail "$c: exit $rc, error $(jget us.json error), chosen $(jget us.json chosen.snapshot)"; return 1; }
    [ "$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1])).get("rejected") or []))' us.json)" = 0 ] || { fail "$c recorded a rejection"; return 1; }
    cmp -s bad.head <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  cmp -s st0.txt <(stored) || { fail "a stored file changed"; return 1; }
}

itemrr5() { # HEAD malformed while a prune waits after its index deletes (before its re-list): the re-read is inconclusive,
            # so every pack is kept (index-unread), none deleted
  needhooks || return 1
  local hq="$PWD/pause-prune" pq rc
  fenceprep || return 1; rm -f A/big
  expect 0 $B push A || return 1
  expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_INDEX_DELETES="$hq" aged 6d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> pr.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune never paused"; return 1; }
  packs > pk0.txt; printf '{"snapshot": ' > bad.head; s3 put HEAD bad.head || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] || { fail "the prune exited $rc, wanted 3 (everything kept, the re-check inconclusive)"; return 1; }
  cmp -s pk0.txt <(packs) || { fail "a pack was deleted with HEAD malformed: $(comm -23 pk0.txt <(packs) | head -2)"; return 1; }
  [ "$(jget pr.json prune_result.packs_kept.index-unread)" -ge 1 ] 2>/dev/null || { fail "packs not kept as index-unread: $(jget pr.json prune_result.packs_kept)"; return 1; }
  echo "(rr5) HEAD malformed: prune exit $rc, packs kept $(jget pr.json prune_result.packs_kept), none deleted"
}

itemac1() { # a pack an added (repair) index file names, removed between the resume's load and its publish: the push is
            # refused (exit 3), HEAD unchanged, every index file kept
  needhooks || return 1
  local hk="$PWD/pause-head" pid rc
  new99 ac && interrupted 4 || return 1
  cp landed.txt adopted.txt
  s3 get HEAD > h0.head; s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort > ix0.txt; rm -f "$hk".*
  SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hk" $SBH --json push A > ac.json 2> ac.err & pid=$!
  waitpause "$hk" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the resume never reached its publish: $(tail -n 2 ac.err)"; return 1; }
  s3 delete "$(head -1 adopted.txt | cut -d' ' -f1)" || { touch "$hk.go"; wait $pid; return 1; }
  touch "$hk.go"; wait $pid; rc=$?
  [ $rc = 3 ] || { fail "the push exited $rc, wanted 3: $(tail -n 2 ac.err)"; return 1; }
  cmp -s h0.head <(s3 get HEAD) || { fail "HEAD moved"; return 1; }
  [ -z "$(comm -23 ix0.txt <(s3 list repo/index/ | sed 's#.*/##; s# .*##' | sort))" ] || { fail "an index file went"; return 1; }
  echo "(ac1) resume refused (exit 3): $(grep -o "aren't stored[^;]*" ac.err | head -1 | cut -c1-120)"
}

itemcp1() { # a directory named like a parse failure, and a read of its tree that fails (injected): never proof of missing
            # data; the dry run and --apply stop with read-failed, the trace showing that tree's read failure with the
            # crafted path, nothing rejected, HEAD unchanged
  needhooks || return 1
  local d="x) doesn't parse: y" tp="" p rc c
  mkdir -p "A/$d" && echo f > "A/$d/f" && packs > p0.txt && expect 0 $B push A || return 1
  comm -13 p0.txt <(packs) | cut -d' ' -f1 | sed 's#.*/##' > cp-new.txt
  echo root > A/rootfile && expect 0 $B push A || return 1
  sethead garbage && cp head.new bad.head && stored > st0.txt || return 1
  # (the tree pack, found by kind: the one whose failed read gives the crafted directory's tree diagnostic)
  for p in $(cat cp-new.txt); do
    SBCLOUD_TRACE=1 SBCLOUD_TEST_FAIL_READ="$p" $SBH --json repair-head > cp.json 2> cp.err
    grep -q "(/volume/$d) can't be read: " cp.err && { tp=$p; break; }
  done
  [ -n "$tp" ] || { fail "no pack's failed read gave the crafted tree's diagnostic"; return 1; }
  for c in "repair-head" "repair-head --apply"; do
    SBCLOUD_TRACE=1 SBCLOUD_TEST_FAIL_READ="$tp" $SBH --json $c > cp.json 2> cp.err; rc=$?
    [ $rc = 1 ] && [ "$(jget cp.json error)" = read-failed ] || { fail "$c: exit $rc, error $(jget cp.json error), chosen $(jget cp.json chosen.snapshot)"; return 1; }
    grep -q "(/volume/$d) can't be read: " cp.err || { fail "$c: no tree diagnostic with the crafted path"; return 1; }
    [ "$(python3 -c 'import json,sys;print(len(json.load(open(sys.argv[1])).get("rejected") or []))' cp.json)" = 0 ] || { fail "$c recorded a rejection"; return 1; }
    cmp -s bad.head <(s3 get HEAD) || { fail "$c wrote HEAD"; return 1; }
  done
  cmp -s st0.txt <(stored) || { fail "a stored file changed"; return 1; }
  echo "(cp1) the crafted tree's failed read: read-failed in the dry run and --apply"
}

itemfp2() { # two first pushes sharing a file: the second's opener reads HEAD after the first stored its snapshot (not
            # yet published), its own HEAD read having seen none: the second never deduplicates against the first's
            # unpublished index file; whichever publishes, a cold pull of HEAD gives the shared file byte for byte
  needhooks || return 1
  local v=$SBCLOUD_NAME-fp2 ho="$PWD/pause-open" hb="$PWD/pause-b" pa pb rca rcb; rm -f "$ho".* "$hb".*
  SBCLOUD_NAME=$v $B init > /dev/null 2>&1 || { fail "init failed"; return 1; }
  rm -rf FA FB && mkdir FA FB && head -c 200000 /dev/urandom > FA/shared && cp FA/shared FB/shared && echo a > FA/a && echo b > FB/b
  ( export HOME="$PWD/fa/home"; mkdir -p "$HOME"; chmod 700 "$HOME"; SBCLOUD_NAME=$v SBCLOUD_TEST_PAUSE_IN_OPENER="$ho" exec $SBH push FA ) > fa.out 2>&1 & pa=$!
  waitpause "$ho" $pa || { kill $pa 2>/dev/null; wait $pa; fail "A's opener never paused: $(tail -n 2 fa.out)"; return 1; }
  ( export HOME="$PWD/fb/home"; mkdir -p "$HOME"; chmod 700 "$HOME"; SBCLOUD_NAME=$v SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hb" exec $SBH push FB ) > fb.out 2>&1 & pb=$!
  waitpause "$hb" $pb || { kill $pa $pb 2>/dev/null; wait; fail "B never reached its publish: $(tail -n 2 fb.out)"; return 1; }
  touch "$ho.go"; wait $pa; rca=$?
  touch "$hb.go"; wait $pb; rcb=$?
  echo "(fp2) A exit $rca, B exit $rcb"
  { [ $rca = 0 ] || [ $rcb = 0 ]; } || { fail "neither push published: $(tail -n 1 fa.out) / $(tail -n 1 fb.out)"; return 1; }
  rm -rf G && ( export HOME="$PWD/fp2c/home"; mkdir -p "$HOME"; chmod 700 "$HOME"; SBCLOUD_NAME=$v exec $B pull --to G ) > fp2pull.out 2>&1 \
    || { fail "a cold pull of HEAD failed: $(tail -n 2 fp2pull.out)"; return 1; }
  cmp -s G/shared FA/shared || { fail "the shared file doesn't pull back"; return 1; }
}

itempc1() { # a prune killed after writing its index files and before its compare-and-swap, then run again: the second
            # plans only through HEAD's list (the first's unpublished files invisible to it), never publishes an empty
            # list, and HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  local hq="$PWD/pause-pc" pq rc
  fenceprep || return 1; rm -f A/big
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_PACK_DELETES="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr1.json 2> /dev/null & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune never reached its compare-and-swap"; return 1; }
  kill -9 $pq; wait $pq 2>/dev/null
  aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr2.json 2> pr2.err; rc=$?
  [ $rc = 0 ] || [ $rc = 3 ] || { fail "the second prune exited $rc: $(tail -n 2 pr2.err)"; return 1; }
  [ "$(s3 get HEAD | python3 -c 'import json,sys;print(len(json.load(sys.stdin)["index"]))')" -gt 0 ] || { fail "HEAD's list is empty"; return 1; }
  verified A
}

# (index files the replaced HEAD (list in $1) named that the current HEAD doesn't, and that are still stored: retired,
#  not yet deleted)
retired_left() { comm -23 <(sort "$1") <(s3 get HEAD | python3 -c 'import json,sys;print("\n".join(json.load(sys.stdin)["index"]))' | sort) \
  | grep -xF -f <(s3 list repo/index/ | awk '{print $1}' | sed 's#.*/##'); }
itemll1() { # a prune whose lease is taken over after its compare-and-swap (as an expired one would be): nothing more is
            # deleted, exit 3 (lease-lost); HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  local hq="$PWD/pause-ll" pq rc
  fenceprep || return 1; rm -f A/big
  rm -f "$hq".*; s3 get HEAD | python3 -c 'import json,sys;print("\n".join(json.load(sys.stdin)["index"]))' > h0.txt
  SBCLOUD_TEST_PAUSE_AFTER_HEAD_REWRITE="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> pr.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune never paused"; return 1; }
  # (what is stored at the pause: HEAD's list rewritten, nothing deleted yet; the index files the replaced HEAD named
  #  are still there)
  s3 list repo/index/ | awk '{print $1, $2}' | sort > ix0.txt; packs > pk0.txt
  [ -n "$(retired_left h0.txt)" ] \
    || { touch "$hq.go"; wait $pq; fail "no index file the replaced HEAD named was retired (nothing for the row to keep)"; return 1; }
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget pr.json error)" = lease-lost ] || { fail "the prune exited $rc, error $(jget pr.json error): $(tail -n 2 pr.err | cut -c1-300)"; return 1; }
  cmp -s ix0.txt <(s3 list repo/index/ | awk '{print $1, $2}' | sort) || { fail "an index file was deleted after the lease was lost: $(comm -23 ix0.txt <(s3 list repo/index/ | awk '{print $1, $2}' | sort) | head -2)"; return 1; }
  cmp -s pk0.txt <(packs) || { fail "a pack was deleted after the lease was lost"; return 1; }
  s3 delete prune.lock
  verified A
}

itemhd1() { # a HEAD whose list names an index file that isn't stored (a well-formed id): repair-head says it fails
            # verification (never "nothing to repair"), and --apply republishes a list that verifies
  local rc
  s3 get HEAD | python3 -c 'import json,sys;h=json.load(sys.stdin);h["index"].append("0"*64);sys.stdout.write(json.dumps(h))' > absent.head && s3 put HEAD absent.head || return 1
  $B --json repair-head > hd.json 2> /dev/null; rc=$?
  [ "$(jget hd.json head_found.state)" = fails-verification ] || { fail "repair-head said $(jget hd.json head_found.state) (exit $rc)"; return 1; }
  expect 0 $B --json repair-head --apply || return 1
  ! s3 get HEAD | grep -q "$(printf '0%.0s' $(seq 64))" || { fail "the repaired HEAD still names the absent file"; return 1; }
  verified A
}

itemh6r() { # HEAD's own verify failing on a read that failed (injected: HEAD's newest data pack) stops the repair with
            # read-failed before any other snapshot is considered; HEAD unchanged
  needhooks || return 1
  local rc dp
  packs > p0.txt || return 1
  head -c 80000 /dev/urandom > A/h6 && expect 0 $B push A || return 1
  dp=$(comm -13 p0.txt <(packs) | sort -k2 -n | tail -1 | cut -d' ' -f1 | sed 's#.*/##')
  s3 get HEAD > h0.head
  SBCLOUD_TEST_FAIL_READ="$dp" $SBH --json repair-head --apply > h6.json 2> h6.err; rc=$?
  [ $rc = 1 ] && [ "$(jget h6.json error)" = read-failed ] || { fail "exit $rc, error $(jget h6.json error), chosen $(jget h6.json chosen.snapshot)"; return 1; }
  grep -q "HEAD's snapshot .* couldn't be judged" h6.err || { fail "not stopped at HEAD's own verdict: $(tail -c 300 h6.err)"; return 1; }
  [ -z "$(jget h6.json rejected)" ] || [ "$(jget h6.json rejected)" = "[]" ] || { fail "candidates were processed after HEAD's failure"; return 1; }
  cmp -s h0.head <(s3 get HEAD) || { fail "HEAD was written"; return 1; }
}

itemsl1() { # a single file pulled into a synced folder whose base can't be used: refused, base-not-in-head, the local
            # edit kept
  local rc
  bhsetup || return 1
  $B --json pull x --to A > sl.json 2> /dev/null; rc=$?
  [ $rc = 1 ] && [ "$(jget sl.json error)" = base-not-in-head ] || { fail "exit $rc, error $(jget sl.json error)"; return 1; }
  diff -r A.snap A > /dev/null || { fail "the folder changed"; return 1; }
}

itemds1() { # a damaged folder-state file: a whole-folder pull --delete stops with an error before changing anything
  local was=$HOME; local HOME; ownstate "$was" || { fail "couldn't make the row's HOME"; return 1; }
  local rc st
  echo local > A/localonly && rm -rf A.snap && cp -a A A.snap
  st=~/.sb-cloud/$SBCLOUD_NAME.json
  [ -n "$st" ] || { echo "(ds1) no folder-state file found here: skipped"; return 77; }
  printf '{ not json' > "$st"
  $B pull --to A --delete > ds.out 2>&1; rc=$?
  [ $rc != 0 ] || { fail "the pull succeeded with a damaged state file"; return 1; }
  diff -r A.snap A > /dev/null || { fail "the pull changed the folder before reporting the damaged state"; return 1; }
}

itemfg1() { # a base registered while a forget with a lock age runs: the snapshot is rescued (its tombstone gone) and
            # HEAD~1 is it again
  needhooks || return 1
  pushes 3 || return 1
  local hook="$PWD/pause-fg" pid rc s1; rm -f "$hook".*
  s1=$(logids | cut -d' ' -f2)
  SBCLOUD_TEST_PAUSE_AFTER_PLAN="$hook" hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > fg.json 2> fg.err & pid=$!
  waitpause "$hook" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the forget never paused: $(tail -n 2 fg.err)"; return 1; }
  $B pull --rev HEAD~1 --to Q > pl.out 2>&1 || { touch "$hook.go"; wait $pid; fail "the pull of HEAD~1 failed"; return 1; }
  touch "$hook.go"; wait $pid; rc=$?
  [ $rc = 0 ] || { fail "the forget exited $rc: $(tail -n 2 fg.err)"; return 1; }
  ! s3 get forgotten.json 2>/dev/null | python3 -c 'import json,sys;sys.exit(0 if sys.argv[1] in [t["id"] for t in json.load(sys.stdin).get("forgotten",[])] else 1)' "$s1" \
    || { fail "the newly registered base is still forgotten"; return 1; }
  [ "$(logids | cut -d' ' -f2)" = "$s1" ] || { fail "HEAD~1 isn't the rescued snapshot: $(logids)"; return 1; }
}

# (#1227 rows) a forget (--keep-last 1, lock age 7d) that registers HEAD~$1 as a base at its plan pause and has HEAD
# moved by a push at its after-tombstones pause: it exits 3 with that snapshot tombstoned; sets $reg to it
interrupted_forget() {
  local h1="$PWD/pause-if-a" h2="$PWD/pause-if-b" pid rc; rm -f "$h1".* "$h2".*
  reg=$(logids | cut -d' ' -f$(( $1 + 1 )))
  [ -n "$reg" ] || { fail "no HEAD~$1 to register"; return 1; }
  SBCLOUD_TEST_PAUSE_AFTER_PLAN="$h1" SBCLOUD_TEST_PAUSE_AFTER_TOMBSTONES="$h2" hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > fg.json 2> fg.err & pid=$!
  waitpause "$h1" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the forget never paused after its plan: $(tail -n 2 fg.err)"; return 1; }
  $B pull --rev "HEAD~$1" --to "Q$RANDOM" > pl.out 2>&1 || { touch "$h1.go" "$h2.go"; wait $pid; fail "the pull of HEAD~$1 failed"; return 1; }
  touch "$h1.go"
  waitpause "$h2" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the forget never paused after its tombstones: $(tail -n 2 fg.err)"; return 1; }
  echo moved-$RANDOM > A/moved && $B push A > mv.out 2>&1 || { touch "$h2.go"; wait $pid; fail "the push moving HEAD failed"; return 1; }
  touch "$h2.go"; wait $pid; rc=$?
  [ $rc = 3 ] || { fail "the forget whose HEAD moved exited $rc: $(tail -n 2 fg.err)"; return 1; }
  tombstoned "$reg" || { fail "the interrupted forget left the registered snapshot untombstoned (the row can't tell)"; return 1; }
}
why() { python3 -c 'import json,sys
o=json.load(open(sys.argv[1])); print(" ".join(w["reason"] for w in o.get("not_rescued_why") or [] if w["snapshot"]==sys.argv[2]))' "$1" "$2"; }
tombstoned() { s3 get forgotten.json 2>/dev/null | python3 -c 'import json,sys;sys.exit(0 if sys.argv[1] in [t["id"] for t in json.load(sys.stdin).get("forgotten",[])] else 1)' "$1"; }
# (the visible log after a rescue, without the rescued ids, is the log before it restricted to what the plan in
#  out.txt keeps: nothing kept drops out of HEAD's history, nothing moves except by the rescued ones)
same_history() {
  python3 -c 'import json,sys
o=json.load(open("out.txt")); kept={r["snapshot"] for r in o["plan"] if r["action"] in ("kept","keep")}; resc=set(o.get("rescued") or [])
before=[x for x in sys.argv[1].split() if x in kept]; after=[x for x in sys.argv[2].split() if x not in resc]
sys.exit(0 if before==after else 1)' "$1" "$(logids)" || { fail "($2) the kept history changed: before $1, after $(logids), plan $(planrows out.txt | tr '\n' ';')"; return 1; }
}

itemfg2() { # (#1227) a base registered while a forget runs, and HEAD moved after its tombstones are written, before its
            # own rescue: that forget exits 3 with the registered snapshot tombstoned. The next forget rescues it (its
            # tombstone gone) and it is in the log again
  needhooks || return 1
  pushes 3 || return 1
  local h1="$PWD/pause-fg2a" h2="$PWD/pause-fg2b" pid rc s1; rm -f "$h1".* "$h2".*
  s1=$(logids | cut -d' ' -f2)
  SBCLOUD_TEST_PAUSE_AFTER_PLAN="$h1" SBCLOUD_TEST_PAUSE_AFTER_TOMBSTONES="$h2" hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > fg.json 2> fg.err & pid=$!
  waitpause "$h1" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the forget never paused after its plan: $(tail -n 2 fg.err)"; return 1; }
  $B pull --rev HEAD~1 --to Q > pl.out 2>&1 || { touch "$h1.go" "$h2.go"; wait $pid; fail "the pull of HEAD~1 failed"; return 1; }
  touch "$h1.go"
  waitpause "$h2" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the forget never paused after its tombstones: $(tail -n 2 fg.err)"; return 1; }
  echo moved-$RANDOM > A/moved && $B push A > mv.out 2>&1 || { touch "$h2.go"; wait $pid; fail "the push moving HEAD failed"; return 1; }
  touch "$h2.go"; wait $pid; rc=$?
  [ $rc = 3 ] || { fail "the forget whose HEAD moved exited $rc: $(tail -n 2 fg.err)"; return 1; }
  s3 get forgotten.json 2>/dev/null | python3 -c 'import json,sys;sys.exit(0 if sys.argv[1] in [t["id"] for t in json.load(sys.stdin).get("forgotten",[])] else 1)' "$s1" \
    || { fail "the interrupted forget left the registered snapshot untombstoned (the row can't tell)"; return 1; }
  local before; before=$(logids)
  expect 0 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  ! s3 get forgotten.json 2>/dev/null | python3 -c 'import json,sys;sys.exit(0 if sys.argv[1] in [t["id"] for t in json.load(sys.stdin).get("forgotten",[])] else 1)' "$s1" \
    || { fail "the registered snapshot is still tombstoned after the next forget: $(jget out.txt rescued)"; return 1; }
  same_history "$before" fg2 || return 1
  logids | tr ' ' '\n' | grep -qx "$s1" || { fail "the registered snapshot isn't in the log: $(logids)"; return 1; }
  echo "(fg2) the interrupted forget (exit 3) left it tombstoned; the next forget rescued it: $(jget out.txt rescued)"
}

# (fg3, fg4) s1 registered as a base (kept beyond a gap), s2 forgotten and its file deleted, then s3, s4, s5: the
# interrupted forget registers HEAD~$1 (s4 for fg3: s3, tombstoned and stored, sits on the deleted gap; s3 for fg4:
# its own parent s2 was deleted). The next forget rescues it, and s1 stays in HEAD's history, in order
rescue_over_gap() {
  needhooks || return 1
  local s1 s2 reg before tag=$2
  pushes 1 || return 1; s1=$(headsnap)
  $B pull --rev HEAD --to "Q1$RANDOM" > pl1.out 2>&1 || { fail "($tag) registering s1 failed"; return 1; }
  pushes 1 || return 1; s2=$(headsnap); pushes 1 || return 1
  expect 0 hub aged 3d $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  s3 list repo/snapshots/ | grep -q "$s2" && { fail "($tag) s2's file wasn't deleted (the row can't tell)"; return 1; }
  logids | tr ' ' '\n' | grep -qx "$s1" || { fail "($tag) s1 isn't in the log before: $(logids)"; return 1; }
  pushes 2 || return 1
  interrupted_forget "$1" || return 1
  before=$(logids)
  expect 0 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  tombstoned "$reg" && { fail "($tag) the registered snapshot is still tombstoned: $(jget out.txt rescued)"; return 1; }
  logids | tr ' ' '\n' | grep -qx "$reg" || { fail "($tag) the rescued snapshot isn't in the log: $(logids)"; return 1; }
  logids | tr ' ' '\n' | grep -qx "$s1" || { fail "($tag) s1 (kept as a base, beyond the gap) dropped out of HEAD's history: $(logids)"; return 1; }
  same_history "$before" "$tag" || return 1
  echo "($tag) rescued over a deleted gap; log $(logids | wc -w) deep, s1 kept in order; $(jget out.txt history_shift) back"
}
itemfg3() { # (#1227) a rescue whose line crosses a tombstoned, stored snapshot sitting on a deleted gap: kept history
            # beyond the gap stays in HEAD's history, in order
  rescue_over_gap 1 fg3
}
itemfg4() { # (#1227) a rescued snapshot whose own parent was deleted earlier: kept history beyond it stays, in order
  rescue_over_gap 2 fg4
}

itemfg5() { # (#1227) the interrupted forget's registered snapshot, whose base is removed between the next forget's plan
            # and its re-read: not rescued (it stays tombstoned)
  needhooks || return 1
  local reg hq="$PWD/pause-fg5" pid k
  pushes 3 || return 1
  interrupted_forget 1 || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_PLAN="$hq" hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > out.txt 2> fg5.err & pid=$!
  waitpause "$hq" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the forget never paused: $(tail -n 2 fg5.err)"; return 1; }
  for k in $(base_record "$reg"); do s3 delete "$k" || { touch "$hq.go"; wait $pid; return 1; }; done
  touch "$hq.go"; wait $pid || { fail "the forget exited $?: $(tail -n 2 fg5.err)"; return 1; }
  tombstoned "$reg" || { fail "a snapshot no longer named was rescued: $(jget out.txt rescued)"; return 1; }
  echo "(fg5) base removed after the plan: not rescued, still tombstoned"
}

itemfg6() { # (#1227) the interrupted forget's registered snapshot loses its data (every pack only its push stored is
            # lost out of band; an --immediate prune can't do it: an erasure retires the mark): the next forget doesn't
            # un-forget it (it doesn't verify against HEAD's index), keeps its file, and exits 3 (rescue-unverified)
            # with nothing deleted; run D then exits 0 with it still forgotten (the mark was retired)
  needhooks || return 1
  local reg rc p
  pushes 3 || return 1
  packs | cut -d' ' -f1 | sort > fg6p0.txt
  head -c 200000 /dev/urandom > A/fg6-only && echo "fg6-$RANDOM" > A/x && expect 0 $B push A || return 1
  comm -13 fg6p0.txt <(packs | cut -d' ' -f1 | sort) > fg6own.txt
  [ -s fg6own.txt ] || { fail "the push stored no pack"; return 1; }
  rm -f A/fg6-only && pushes 1 || return 1
  interrupted_forget 1 || return 1
  for p in $(cat fg6own.txt); do s3 delete "$p" || return 1; done
  hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > out.txt 2> fg6.err; rc=$?
  [ $rc = 3 ] && [ "$(jget out.txt error)" = rescue-unverified ] || { fail "a snapshot without its data: exit $rc, error $(jget out.txt error), rescued $(jget out.txt rescued)"; return 1; }
  [ "$(why out.txt "$reg")" = data-missing ] || { fail "the reason given: $(why out.txt "$reg")"; return 1; }
  tombstoned "$reg" || { fail "a snapshot without its data was un-forgotten"; return 1; }
  s3 list repo/snapshots/ | grep -q "$reg" || { fail "the unverified snapshot's file was deleted"; return 1; }
  # (run D: the failure retired the marker, so it doesn't repeat: exit 0, still tombstoned, its file kept by the base)
  hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > out2.txt 2> fg6d.err; rc=$?
  [ $rc = 0 ] && [ -z "$(jget out2.txt error)" ] || { fail "the run after the unverified rescue: exit $rc, error $(jget out2.txt error)"; return 1; }
  tombstoned "$reg" || { fail "the run after the unverified rescue un-forgot it"; return 1; }
  s3 list repo/snapshots/ | grep -q "$reg" || { fail "the run after the unverified rescue deleted its file (a base names it)"; return 1; }
  echo "(fg6) data gone: not rescued ($(jget out.txt not_rescued)), file kept, exit 3; the next run exits 0 with it still forgotten"
}

itemfg7() { # (#1227) a late registration after a COMPLETED forget (a pull resolved S before the forget and registers it
            # after): the completed forget retired its marks, so the next forget leaves S forgotten (deletes are final)
  needhooks || return 1
  local hq="$PWD/pause-fg7" pid s rc
  pushes 3 || return 1
  s=$(logids | cut -d' ' -f2); rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_BEFORE_SET_STATE="$hq" $SBH pull --rev HEAD~1 --to "Q7$RANDOM" > pl7.out 2>&1 & pid=$!
  waitpause "$hq" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the pull never paused: $(tail -n 2 pl7.out)"; return 1; }
  expect 0 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || { touch "$hq.go"; wait $pid; return 1; }
  tombstoned "$s" || { touch "$hq.go"; wait $pid; fail "the forget didn't tombstone S (the row can't tell)"; return 1; }
  touch "$hq.go"; wait $pid
  [ -n "$(base_record "$s")" ] || { fail "the late pull left no bases/ entry naming S (the row can't tell)"; return 1; }
  expect 0 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  tombstoned "$s" || { fail "a completed forget was undone by a late registration: $(jget out.txt rescued)"; return 1; }
  echo "(fg7) late registration after a completed forget: S stays forgotten (rescued $(jget out.txt rescued))"
}

itemfg8() { # (#1227) two interrupted forgets in a row, then a prune: the second keeps the first's pending mark, and the
            # prune rescues both registered snapshots
  needhooks || return 1
  local reg r1
  pushes 3 || return 1
  interrupted_forget 1 || return 1; r1=$reg
  interrupted_forget 1 || return 1
  tombstoned "$r1" || { fail "the second interrupted forget un-forgot the first's snapshot (the row can't tell)"; return 1; }
  expect 0 hub $SBH --json prune "$SBCLOUD_NAME" --apply --lock-age 7d || return 1
  tombstoned "$r1" && { fail "the prune didn't rescue the first interrupted forget's snapshot: $(jget out.txt rescued)"; return 1; }
  tombstoned "$reg" && { fail "the prune didn't rescue the second interrupted forget's snapshot: $(jget out.txt rescued)"; return 1; }
  echo "(fg8) two interruptions, then a prune rescued both: $(jget out.txt rescued)"
}

itemfg9() { # (#1227) an interrupted retention forget, then a squash with its snapshot still named: the squash never
            # rescues (deletes are final); the snapshot stays forgotten, its file kept while a base names it, and its
            # mark is retired (a later forget doesn't rescue it either)
  needhooks || return 1
  local reg
  pushes 3 || return 1
  interrupted_forget 1 || return 1
  expect 0 hub $SBH --json squash "$SBCLOUD_NAME" --apply --lock-age 7d || return 1
  tombstoned "$reg" || { fail "the squash rescued a snapshot: $(jget out.txt rescued)"; return 1; }
  s3 get forgotten.json | python3 -c 'import json,sys;sys.exit(1 if any(t.get("pending") for t in json.load(sys.stdin)["forgotten"]) else 0)' \
    || { fail "the squash left a pending mark"; return 1; }
  s3 list repo/snapshots/ | grep -q "$reg" || { fail "the squash deleted a snapshot file a base names"; return 1; }
  expect 0 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  tombstoned "$reg" || { fail "a forget after the squash rescued it: $(jget out.txt rescued)"; return 1; }
  echo "(fg9) the squash didn't rescue; the file kept (named); the next forget didn't either"
}

itemfg10() { # (#1227) a pending mark a VM rewrote (its MAC no longer valid): not pending, so not rescued
  needhooks || return 1
  local reg
  pushes 3 || return 1
  interrupted_forget 1 || return 1
  s3 get forgotten.json | python3 -c 'import json,sys
f=json.load(sys.stdin)
for t in f["forgotten"]:
    if t["id"]==sys.argv[1] and t.get("pending"): t["pending"]["mac"]="0"*64
print(json.dumps(f))' "$reg" > fl.vm && s3 put forgotten.json fl.vm || return 1
  expect 0 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  tombstoned "$reg" || { fail "a pending mark without a valid MAC was honoured: $(jget out.txt rescued)"; return 1; }
  echo "(fg10) an invalid pending MAC: not rescued"
}

itemfg11() { # (#1227) a replay of a retired pending mark: an interrupted forget, its forgotten list saved; a completed
             # forget (the snapshot not named then) retires the mark; the old list and the base are put back (as a VM
             # could), and a forget past the bound (2 days) leaves the snapshot forgotten
  needhooks || return 1
  local reg k
  pushes 3 || return 1
  interrupted_forget 1 || return 1
  s3 get forgotten.json > fl.saved || return 1
  mkdir -p fg11b; for k in $(base_record "$reg"); do s3 get "$k" > "fg11b/$(basename "$k")" && s3 delete "$k" || return 1; done
  [ -n "$(ls fg11b)" ] || { fail "no base record named the snapshot"; return 1; }
  expect 0 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  tombstoned "$reg" || { fail "the completing forget rescued an unnamed snapshot"; return 1; }
  s3 put forgotten.json fl.saved || return 1
  for k in fg11b/*; do s3 put "bases/$(basename "$k")" "$k" || return 1; done
  expect 0 hub aged 2d $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  tombstoned "$reg" || { fail "a replayed pending mark past the bound was honoured: $(jget out.txt rescued)"; return 1; }
  echo "(fg11) a replayed mark past the bound: not rescued"
}

itemfg12() { # (#1227) the lease taken over after the rescue's verifies, before its write: nothing is written (the
             # snapshot stays forgotten), the run stops (lease-lost), the new holder's lease untouched
  needhooks || return 1
  local reg hq="$PWD/pause-fg12" pid rc
  pushes 3 || return 1
  interrupted_forget 1 || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_BASES_REREAD="$hq" hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > out.txt 2> fg12.err & pid=$!
  waitpause "$hq" $pid || { kill $pid 2>/dev/null; wait $pid; fail "the forget never paused: $(tail -n 2 fg12.err)"; return 1; }
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock || { touch "$hq.go"; wait $pid; return 1; }
  touch "$hq.go"; wait $pid; rc=$?
  [ $rc != 0 ] && [ "$(jget out.txt error)" = lease-lost ] || { fail "a lost lease at the rescue: exit $rc, error $(jget out.txt error)"; s3 delete prune.lock; return 1; }
  cmp -s other.lock <(s3 get prune.lock) || { fail "the new holder's lease was changed"; s3 delete prune.lock; return 1; }
  s3 delete prune.lock
  tombstoned "$reg" || { fail "the rescue was written after the lease was lost"; return 1; }
  echo "(fg12) lease lost before the rescue's write: nothing written, exit $rc (lease-lost)"
}

itemfg13() { # (#1227) a verify that fails to read (hooks build: SBCLOUD_TEST_FAIL_RESCUE_VERIFY): fail closed: the
             # snapshot stays forgotten, its file kept, exit 3 with nothing deleted; the mark is retired, so the next run
             # exits 0 with it still forgotten
  needhooks || return 1
  local reg rc
  pushes 3 || return 1
  interrupted_forget 1 || return 1
  SBCLOUD_TEST_FAIL_RESCUE_VERIFY=1 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > out.txt 2> fg13.err; rc=$?
  [ $rc = 3 ] && [ "$(jget out.txt error)" = rescue-unverified ] || { fail "a failed read at the verify: exit $rc, error $(jget out.txt error)"; return 1; }
  [ "$(why out.txt "$reg")" = unreadable ] || { fail "the reason given: $(why out.txt "$reg")"; return 1; }
  tombstoned "$reg" || { fail "a snapshot whose verify failed was un-forgotten"; return 1; }
  [ "$(jget out.txt snapshot_files_deleted)" = "" ] || [ "$(jget out.txt snapshot_files_deleted)" = 0 ] || { fail "files deleted in the stopped run"; return 1; }
  hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > out2.txt 2> fg13d.err; rc=$?
  [ $rc = 0 ] || { fail "the run after the failed verify exited $rc: $(jget out2.txt error)"; return 1; }
  tombstoned "$reg" || { fail "the run after the failed verify un-forgot it"; return 1; }
  echo "(fg13) a failed read: not rescued, exit 3, nothing deleted; the next run exits 0, still forgotten"
}

itemfg14() { # (#1227) a rescue candidate the rebuilt line can't reach (its newer child deleted earlier): S1 and S2
             # registered, S3 (S2's child) forgotten and deleted; the interrupted forget tombstones S2 while Qtwo
             # registers it again; the next forget can't put S2 back on HEAD's history, so it doesn't un-forget it
             # (file kept, exit 3 rescue-unverified, nothing deleted), HEAD~N and the kept order are unchanged, and
             # run D exits 0 with S2 still forgotten
  needhooks || return 1
  local s1 s2 s3 reg rc before qtwo="Qtwo$RANDOM"
  pushes 1 || return 1; s1=$(headsnap); cp A/x x.s1; $B pull --rev HEAD --to "Qone$RANDOM" > pq1.out 2>&1 || { fail "pull to Qone failed"; return 1; }
  pushes 1 || return 1; s2=$(headsnap); $B pull --rev HEAD --to "$qtwo" > pq2.out 2>&1 || { fail "pull to Qtwo failed"; return 1; }
  pushes 1 || return 1; s3=$(headsnap); pushes 1 || return 1
  expect 0 hub aged 3d $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  s3 list repo/snapshots/ | grep -q "$s3" && { fail "S3's file wasn't deleted (the row can't tell)"; return 1; }
  [ "$(logids | cut -d' ' -f2-3)" = "$s2 $s1" ] || { fail "the log before isn't S4 S2 S1: $(logids)"; return 1; }
  $B pull --to "$qtwo" > pq3.out 2>&1 || { fail "advancing Qtwo failed"; return 1; }
  interrupted_forget 1 || return 1
  [ "$reg" = "$s2" ] || { fail "the interrupted forget registered $reg, not S2 (the row can't tell)"; return 1; }
  before=$(logids)
  hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > out.txt 2> fg14.err; rc=$?
  [ $rc = 3 ] && [ "$(jget out.txt error)" = rescue-unverified ] || { fail "an unplaceable rescue: exit $rc, error $(jget out.txt error), rescued $(jget out.txt rescued), log $(logids)"; return 1; }
  tombstoned "$s2" || { fail "S2 was un-forgotten without coming back into HEAD's history: log $(logids)"; return 1; }
  s3 list repo/snapshots/ | grep -q "$s2" || { fail "S2's file was deleted (a base names it)"; return 1; }
  [ "$(logids)" = "$before" ] || { fail "the log changed: before $before, after $(logids)"; return 1; }
  [ "$(why out.txt "$s2")" = not-on-history ] || { fail "the reason given for S2: $(why out.txt "$s2")"; return 1; }
  [ "$(logids | cut -d' ' -f3)" = "$s1" ] && expect 0 $B cat x --rev HEAD~2 && cmp -s out.txt x.s1 || { fail "HEAD~2 isn't S1 (with S1's bytes): $(logids)"; return 1; }
  $B cat x --rev "$s2" > /dev/null 2>&1 && { fail "S2 reads by id though it stays forgotten"; return 1; }
  logids | tr ' ' '\n' | grep -qx "$s1" || { fail "S1 dropped out of the log"; return 1; }
  hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply > out2.txt 2> fg14d.err; rc=$?
  [ $rc = 0 ] || { fail "run D exited $rc: $(jget out2.txt error)"; return 1; }
  tombstoned "$s2" || { fail "run D un-forgot S2"; return 1; }
  echo "(fg14) unplaceable rescue: not rescued, exit 3, log unchanged ($(echo $before | wc -w) deep, S1 kept); run D exit 0"
}

itemfg15() { # (#1227) a forget run without the hub key after an interrupted forget: it can't assess the mark, so it
             # leaves it (and the snapshot forgotten); the next hub forget rescues it
  needhooks || return 1
  local reg
  pushes 3 || return 1
  interrupted_forget 1 || return 1
  expect 0 $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  tombstoned "$reg" || { fail "a run without the hub key rescued: $(jget out.txt rescued)"; return 1; }
  s3 get forgotten.json | python3 -c 'import json,sys;sys.exit(0 if any(t["id"]==sys.argv[1] and t.get("pending") for t in json.load(sys.stdin)["forgotten"]) else 1)' "$reg" \
    || { fail "a run without the hub key retired the mark"; return 1; }
  expect 0 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  tombstoned "$reg" && { fail "the next hub forget didn't rescue it: $(jget out.txt rescued)"; return 1; }
  echo "(fg15) a keyless run left the mark; the next hub run rescued it"
}

itemfg16() { # (#1236) a snapshot file that can't be read (corrupted): forget, prune and squash stop before planning or
             # writing anything (exit 3, snapshots-unreadable, no plan, applied not true); every stored object, HEAD and
             # the forgotten list are byte-for-byte unchanged; a registered redact marker (the snapshot's short id,
             # which the read error names) never reaches stderr or the JSON
  needhooks || return 1
  local s1 cmd rc
  pushes 3 || return 1
  s1=$(logids | cut -d' ' -f2)
  s3 get "repo/snapshots/$s1" > snap.orig && [ -s snap.orig ] || { fail "reading the snapshot file failed"; return 1; }
  head -c 400 /dev/urandom > snap.bad && s3 put "repo/snapshots/$s1" snap.bad || return 1
  state16() { stored; for k in HEAD forgotten.json; do echo "$k $(s3 get "$k" 2>/dev/null | sha256sum | cut -d' ' -f1)"; done; s3 get "repo/snapshots/$s1" | sha256sum; }
  state16 > st0.txt
  for cmd in "forget $SBCLOUD_NAME --keep-last 1 --apply" "prune $SBCLOUD_NAME --apply" "squash $SBCLOUD_NAME --apply"; do
    SBCLOUD_TEST_REDACT=${s1:0:8} hub $SBH --json $cmd > out.txt 2> fg16.err; rc=$?
    [ $rc = 3 ] && [ "$(jget out.txt error)" = snapshots-unreadable ] || { fail "($cmd) exit $rc, error $(jget out.txt error)"; s3 put "repo/snapshots/$s1" snap.orig; return 1; }
    [ -z "$(jget out.txt plan)" ] && [ "$(jget out.txt applied)" != True ] || { fail "($cmd) a plan or applied in the output"; s3 put "repo/snapshots/$s1" snap.orig; return 1; }
    grep -q "${s1:0:8}" fg16.err out.txt && { fail "($cmd) the registered marker reached the output"; s3 put "repo/snapshots/$s1" snap.orig; return 1; }
    cmp -s st0.txt <(state16) || { fail "($cmd) the stored objects, HEAD or the forgotten list changed"; s3 put "repo/snapshots/$s1" snap.orig; return 1; }
  done
  s3 put "repo/snapshots/$s1" snap.orig || return 1
  echo "(fg16) a corrupted snapshot file: forget, prune and squash each exit 3 (snapshots-unreadable), no plan, nothing changed, the marker scrubbed"
  verified A
}

itemsr1() { # every line to stderr and the JSON goes through the scrubber: a sub-path folder whose name carries a registered
            # redact marker (hooks build: SBCLOUD_TEST_REDACT). HEAD's /d replaced by a file: status and sync refuse (exit 4)
            # with messages naming the folder; then both changed /d: sync refuses (exit 4). The message is there each
            # time, the marker never: not on stderr, not on stdout, not in the JSON
  needhooks || return 1
  local mk="scrubmark$RANDOM$RANDOM" d rc f e why
  d="S$mk"
  expect 0 $B pull d --to "$d" || return 1
  expect 0 $B pull --to A --delete || return 1
  rm -rf A/d && echo now-a-file > A/d && expect 0 $B push A || return 1
  for f in "status:not-a-directory" "sync:both-changed"; do
    e=${f#*:} f=${f%%:*}
    SBCLOUD_TEST_REDACT=$mk $SBH $f "$d" > sr-$f.out 2> sr-$f.err; rc=$?
    [ $rc = 4 ] && grep -q "no longer a directory" sr-$f.err || { fail "($f) exit $rc: $(tail -n 2 sr-$f.err | cut -c1-160)"; return 1; }
    SBCLOUD_TEST_REDACT=$mk $SBH --json $f "$d" > sr-$f.json 2> sr-$f.jerr; rc=$?
    [ $rc = 4 ] || { fail "($f --json) exit $rc, wanted 4"; return 1; }
    why=$(jshape sr-$f.json "$e" 2>&1) || { fail "($f --json) $why"; return 1; }
    grep -q "$mk" sr-$f.out sr-$f.err sr-$f.json sr-$f.jerr && { fail "($f) the registered marker reached the output"; return 1; }
    grep -q '\[redacted\]' sr-$f.err || { fail "($f) the folder name wasn't redacted in the message (the row can't tell)"; return 1; }
  done
  expect 0 $B push "$d" --force || return 1
  expect 0 $B pull --to A --delete || return 1
  echo theirs > A/d/k && expect 0 $B push A || return 1
  echo mine > "$d/k"
  SBCLOUD_TEST_REDACT=$mk $SBH sync "$d" > sr-both.out 2> sr-both.err; rc=$?
  [ $rc = 4 ] && grep -q "both changed /d" sr-both.err || { fail "(both) exit $rc: $(tail -n 2 sr-both.err | cut -c1-160)"; return 1; }
  SBCLOUD_TEST_REDACT=$mk $SBH --json sync "$d" > sr-both.json 2> sr-both.jerr; rc=$?
  [ $rc = 4 ] || { fail "(both --json) exit $rc, wanted 4"; return 1; }
  why=$(jshape sr-both.json both-changed 2>&1) || { fail "(both --json) $why"; return 1; }
  grep -q "$mk" sr-both.out sr-both.err sr-both.json sr-both.jerr && { fail "(both) the registered marker reached the output"; return 1; }
  grep -q '\[redacted\]' sr-both.err || { fail "(both) the folder name wasn't redacted (the row can't tell)"; return 1; }
  echo "(sr1) not-a-directory (status, sync) and both-changed (sync): the messages shown, the marker redacted everywhere"
}

# (the --json output in $1 is one JSON object whose "error" is $2: an empty or unparseable file, another shape or
#  another error fails, with the reason on stderr)
jshape() { python3 -I -c 'import json,sys
t=open(sys.argv[1]).read()
if not t.strip(): sys.exit("empty JSON")
v=json.loads(t)
if not isinstance(v,dict): sys.exit("not one JSON object")
if v.get("error")!=sys.argv[2]: sys.exit("error is %r, wanted %r" % (v.get("error"),sys.argv[2]))' "$1" "$2"; }

itemsr3() { # the plain lines on stdout (say_out) and a streamed listing (ls, plain and --json) go through the scrubber
            # too: a sub-path folder and a file in it whose names carry a registered redact marker (hooks build:
            # SBCLOUD_TEST_REDACT). status names the folder, ls the file; each shows [redacted] where the name was,
            # and the marker is nowhere in stdout, stderr or the JSON
  needhooks || return 1
  local mk="listmark$RANDOM$RANDOM" d rc why
  d="L$mk"
  expect 0 $B pull d --to "$d" || return 1
  echo x > "$d/f$mk" && expect 0 $B push "$d" || return 1
  SBCLOUD_TEST_REDACT=$mk $SBH status "$d" > sr3-status.out 2> sr3-status.err; rc=$?
  [ $rc = 0 ] || { fail "(status) exit $rc: $(tail -n 2 sr3-status.err | cut -c1-160)"; return 1; }
  grep -q '^folder .*L\[redacted\]' sr3-status.out || { fail "(status) the folder line didn't show the name redacted (the row can't tell)"; return 1; }
  SBCLOUD_TEST_REDACT=$mk $SBH ls d > sr3-ls.out 2> sr3-ls.err; rc=$?
  [ $rc = 0 ] && grep -qx 'f\[redacted\]' sr3-ls.out || { fail "(ls) exit $rc, or no line f[redacted]: $(head -c 300 sr3-ls.out)"; return 1; }
  SBCLOUD_TEST_REDACT=$mk $SBH --json ls d > sr3-ls.json 2> sr3-ls.jerr; rc=$?
  [ $rc = 0 ] || { fail "(ls --json) exit $rc"; return 1; }
  why=$(python3 -I -c 'import json,sys
t=open(sys.argv[1]).read()
if not t.strip(): sys.exit("empty JSON")
v=json.loads(t)
if not isinstance(v,dict) or not isinstance(v.get("items"),list): sys.exit("not an object with an items list")
if not any(i.get("path")=="f[redacted]" for i in v["items"]): sys.exit("no item f[redacted]: %r" % v["items"][:5])' sr3-ls.json 2>&1) || { fail "(ls --json) $why"; return 1; }
  grep -q "$mk" sr3-status.out sr3-status.err sr3-ls.out sr3-ls.err sr3-ls.json sr3-ls.jerr && { fail "the registered marker reached the output"; return 1; }
  rm "$d/f$mk" && expect 0 $B push "$d" || return 1
  echo "(sr3) status's folder line, ls's plain lines and its JSON items: the names shown redacted, the marker nowhere"
}

itemsr4() { # --progress lines go through the scrubber too, as JSON: HEAD's snapshot id registered as a redact marker
            # (hooks build: SBCLOUD_TEST_REDACT), a --progress --json pull: every progress line on stderr still one JSON
            # object, the final line's head.snapshot "[redacted]" and its numbers (exit_code, bytes, head.generation)
            # still numbers; the id nowhere on stderr or stdout
  needhooks || return 1
  local s rc why
  s=$(headsnap) && [ ${#s} -ge 16 ] || { fail "no HEAD snapshot id"; return 1; }
  rm -rf P4 && SBCLOUD_TEST_REDACT=$s $SBH --progress --json pull --to P4 > sr4.out 2> sr4.err; rc=$?
  [ $rc = 0 ] || { fail "the pull: exit $rc: $(tail -n 2 sr4.err | cut -c1-160)"; return 1; }
  grep -q "$s" sr4.out sr4.err && { fail "the snapshot id reached the output"; return 1; }
  why=$(python3 -I -c 'import json,sys
lines=[l for l in open(sys.argv[1]) if l.startswith("{")]
if not lines: sys.exit("no progress lines")
objs=[json.loads(l) for l in lines]
d=objs[-1]
if d.get("phase")!="done": sys.exit("the last line is not the final one: %r" % d)
if d["head"]["snapshot"]!="[redacted]": sys.exit("head.snapshot is %r" % d["head"]["snapshot"])
for k in (d["exit_code"], d["bytes"], d["head"]["generation"]):
    if type(k) is not int: sys.exit("a number is no longer a number: %r" % d)
out=json.load(open(sys.argv[2]))
if out["head"]["snapshot"]!="[redacted]" or type(out["head"]["generation"]) is not int: sys.exit("the --json result: %r" % out["head"])' sr4.err sr4.out 2>&1) || { fail "$why"; return 1; }
  rm -rf P4
  echo "(sr4) --progress: each line one JSON object, HEAD's snapshot [redacted], the numbers still numbers, the id nowhere"
}

itemsr5() { # a panic while the scrubber's lock is held (hooks build: SBCLOUD_TEST_PANIC_HELD, its text carrying a registered
            # marker) prints the hook's fixed line, promptly, with no part of its message: the hook never waits for the
            # lock its own thread holds
  needhooks || return 1
  local mk="heldmark$RANDOM$RANDOM" rc
  SBCLOUD_TEST_REDACT=$mk SBCLOUD_TEST_PANIC_HELD="boom $mk boom" python3 -I -c 'import subprocess,sys
try: sys.exit(subprocess.run(sys.argv[1:], timeout=60).returncode)
except subprocess.TimeoutExpired: sys.exit(124)' $SBH status > sr5.out 2> sr5.err; rc=$?
  [ $rc != 124 ] || { fail "the panic hook hung (it waited for the scrubber its own thread held)"; return 1; }
  [ $rc != 0 ] && grep -q "its message is withheld: the scrubber was busy" sr5.err || { fail "the held panic: exit $rc: $(tail -n 2 sr5.err | cut -c1-160)"; return 1; }
  grep -q "boom" sr5.out sr5.err && { fail "part of the held panic's message was printed"; return 1; }
  grep -q "$mk" sr5.out sr5.err && { fail "the marker was printed"; return 1; }
  echo "(sr5) a panic inside the scrubber: the fixed line, promptly, nothing of its message (exit $rc)"
}

itemsr2() { # a panic's message goes through the scrubber too: a panic (hooks build: SBCLOUD_TEST_PANIC) whose text carries a
            # registered redact marker prints "internal error" with the marker redacted, on stderr only
  needhooks || return 1
  local mk="panicmark$RANDOM$RANDOM" rc
  SBCLOUD_TEST_REDACT=$mk SBCLOUD_TEST_PANIC="boom $mk boom" $SBH status > sr2.out 2> sr2.err; rc=$?
  [ $rc != 0 ] && grep -q "internal error" sr2.err || { fail "the panic: exit $rc: $(tail -n 2 sr2.err | cut -c1-160)"; return 1; }
  grep -q "$mk" sr2.out sr2.err && { fail "the panic's message carried the marker"; return 1; }
  grep -q '\[redacted\]' sr2.err || { fail "the marker wasn't redacted in the panic line (the row can't tell)"; return 1; }
  echo "(sr2) a panic's message: shown, the marker redacted (exit $rc)"
}

itemlg9() { # a HEAD whose list is present but empty is migrated by repair-head --apply like a missing one: the same
            # snapshot, a list that verifies; a push works after
  local s0
  s0=$(headsnap) || return 1
  s3 get HEAD | python3 -c 'import json,sys;h=json.load(sys.stdin);h["index"]=[];sys.stdout.write(json.dumps(h))' > empty.head && s3 put HEAD empty.head || return 1
  expect 0 $B --json repair-head --apply || return 1
  [ "$(s3 get HEAD | python3 -c 'import json,sys;h=json.load(sys.stdin);print(h["snapshot"], len(h["index"])>0)')" = "$s0 True" ] || { fail "not migrated as the same snapshot with a list"; return 1; }
  echo after > A/after && expect 0 $B push A || return 1
  verified A
}

# (rr5's setup for ll2: a big file pushed, removed and forgotten, then a +3d prune: the +6d prune's pack candidates)
l2setup() {
  fenceprep || return 1; rm -f A/big
  head -c 300000 /dev/urandom > A/l2 && expect 0 $B push A || return 1
  rm A/l2 && expect 0 $B push A || return 1
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply
}

itemll2() { # the lease taken over after the prune's re-list, before its first pack delete: nothing deleted, exit 3
            # (lease-lost), the new holder's lease untouched. The control, the same setup on a fresh volume without
            # the takeover, deletes at least 2 packs. HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  local hq="$PWD/pause-ll2" pq rc v0=$SBCLOUD_NAME v2=$SBCLOUD_NAME-ll2c
  # (the control first, on its own volume and folder)
  ( export SBCLOUD_NAME=$v2 HOME="$PWD/ll2c/home"; mkdir -p "$HOME"; chmod 700 "$HOME"; rm -rf A.c; mkdir A.c; cd A.c && mkdir A && echo x > A/x \
      && $B init > /dev/null 2>&1 && $B push A > /dev/null 2>&1 && l2setup > /dev/null 2>&1 \
      && aged 6d $SBH --json prune "$SBCLOUD_NAME" --apply > ../ll2c.json 2> ../ll2c.err ) || { fail "the control: $(tail -n 2 ll2c.err)"; return 1; }
  [ "$(jget ll2c.json prune_result.packs_deleted)" -ge 2 ] || { fail "the control deleted $(jget ll2c.json prune_result.packs_deleted) packs, wanted at least 2"; return 1; }
  l2setup || return 1
  rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_RELIST="$hq" aged 6d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> pr.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune never reached its re-list"; return 1; }
  # (the lease is the running prune's before the takeover)
  s3 get prune.lock > ours.lock && [ -s ours.lock ] || { touch "$hq.go"; wait $pq; fail "no lease held by the prune"; return 1; }
  packs > pk0.txt
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget pr.json error)" = lease-lost ] || { fail "the prune exited $rc, error $(jget pr.json error): $(tail -n 2 pr.err | cut -c1-300)"; return 1; }
  cmp -s pk0.txt <(packs) || { fail "a pack was deleted after the lease was lost: $(comm -23 pk0.txt <(packs) | head -2)"; return 1; }
  cmp -s other.lock <(s3 get prune.lock) || { fail "the new holder's lease was changed"; return 1; }
  echo "(ll2) lease lost after the re-list: 0 of $(wc -l < pk0.txt) packs deleted, exit 3, the new lease intact; control: $(jget ll2c.json prune_result.packs_deleted) deleted"
  s3 delete prune.lock
  verified A
}

itemli1() { # the lease taken over after the prune's FIRST index-file delete: the other retired index files stay (the
            # index listing and the packs at the pause and after are the same), exit 3 (lease-lost); HEAD verifies in
            # full and pulls byte for byte
  needhooks || return 1
  local hq="$PWD/pause-li1" pq rc
  fenceprep || return 1; rm -f A/big
  rm -f "$hq".*; s3 get HEAD | python3 -c 'import json,sys;print("\n".join(json.load(sys.stdin)["index"]))' > h0.txt
  SBCLOUD_TEST_PAUSE_AFTER_FIRST_INDEX_DELETE="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> pr.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune deleted no index file (never paused)"; return 1; }
  s3 list repo/index/ | awk '{print $1, $2}' | sort > ix0.txt; packs > pk0.txt
  # (an index file the replaced HEAD named, retired and still stored: the second delete the row holds back)
  [ -n "$(retired_left h0.txt)" ] \
    || { touch "$hq.go"; wait $pq; fail "no second index file of the replaced HEAD was left to delete: the row needs two"; return 1; }
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  [ $rc = 3 ] && [ "$(jget pr.json error)" = lease-lost ] || { fail "the prune exited $rc, error $(jget pr.json error): $(tail -n 2 pr.err | cut -c1-300)"; return 1; }
  cmp -s ix0.txt <(s3 list repo/index/ | awk '{print $1, $2}' | sort) || { fail "an index file was deleted after the lease was lost: $(comm -23 ix0.txt <(s3 list repo/index/ | awk '{print $1, $2}' | sort) | head -2)"; return 1; }
  cmp -s pk0.txt <(packs) || { fail "a pack was deleted after the lease was lost"; return 1; }
  cmp -s other.lock <(s3 get prune.lock) || { fail "the new holder's lease was changed"; return 1; }
  echo "(li1) lease lost after the first index delete: $(jget pr.json prune_result.index_files_deleted) deleted, the rest kept ($(jget pr.json prune_result.index_files_kept)), exit 3"
  s3 delete prune.lock
  verified A
}

itemlm1() { # the lease taken over after the FIRST pack delete: at most that one is deleted, the rest kept, exit 3
            # (lease-lost); HEAD verifies in full and pulls byte for byte
  needhooks || return 1
  local hq="$PWD/pause-lm1" pq rc n0 n1
  fenceprep || return 1; rm -f A/big
  head -c 300000 /dev/urandom > A/m1 && expect 0 $B push A || return 1
  rm A/m1 && expect 0 $B push A || return 1
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply || return 1
  rm -f "$hq".*; n0=$(packs | wc -l)
  SBCLOUD_TEST_PAUSE_AFTER_FIRST_PACK_DELETE="$hq" aged 6d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> pr.err & pq=$!
  waitpause "$hq" $pq || { kill $pq 2>/dev/null; wait $pq; fail "the prune deleted no pack (never paused)"; return 1; }
  printf '{"holder":"someone else"}' > other.lock && s3 put prune.lock other.lock || { touch "$hq.go"; wait $pq; return 1; }
  touch "$hq.go"; wait $pq; rc=$?
  n1=$(packs | wc -l)
  [ $rc = 3 ] && [ "$(jget pr.json error)" = lease-lost ] || { fail "the prune exited $rc, error $(jget pr.json error): $(tail -n 2 pr.err | cut -c1-300)"; return 1; }
  [ "$(jget pr.json prune_result.packs_deleted)" = 1 ] && [ $((n0 - n1)) = 1 ] || { fail "deleted $(jget pr.json prune_result.packs_deleted) (inventory $n0 -> $n1), wanted exactly the one before the takeover"; return 1; }
  [ "$(jget pr.json prune_result.packs_kept.lease-lost)" -ge 1 ] 2>/dev/null || { fail "no pack kept as lease-lost: $(jget pr.json prune_result.packs_kept)"; return 1; }
  echo "(lm1) lease lost after the first delete: 1 deleted, kept $(jget pr.json prune_result.packs_kept), exit 3"
  s3 delete prune.lock
  verified A
}

itemrt16() { # the negative of rt15: the same orphaned packs (a push killed after they landed) past the grace, with no
             # push in flight, go with --no-lock-age (no lock wait, the grace alone); HEAD still verifies and restores
  needhooks || return 1
  pushes 2 || return 1
  head -c 150000000 /dev/urandom > A/big || return 1
  local n0 g0; n0=$(s3 list repo/data/ | grep -c .); g0=$(gen_n) || return 1
  $SBH push A > kill.out 2>&1 & local pid=$!
  for _ in $(seq 300); do [ "$(s3 list repo/data/ 2>/dev/null | grep -c .)" -gt "$n0" ] && break; sleep 0.1; done
  # (the interruption must happen: a new pack landed and the push is still running when it is killed)
  [ "$(s3 list repo/data/ | grep -c .)" -gt "$n0" ] || { kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null; fail "no pack landed before the kill"; return 1; }
  kill -9 $pid 2>/dev/null || { wait $pid; fail "the push finished before it was killed: not interrupted"; return 1; }
  local rc; wait $pid 2>/dev/null; rc=$?; [ $rc = 137 ] || { fail "the push wasn't killed (exit $rc)"; return 1; }
  [ "$(gen_n)" = "$g0" ] || { fail "HEAD moved: the killed push published"; return 1; }
  rm A/big
  # (within the grace: kept)
  expect 0 $SBH --json prune "$SBCLOUD_NAME" --no-lock-age --apply || return 1
  [ "$(jget out.txt prune_result.packs_deleted)" = 0 ] || { fail "orphaned packs went within the grace"; return 1; }
  # (past it: gone)
  expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --no-lock-age --apply || return 1
  [ "$(jget out.txt prune_result.packs_deleted)" -gt 0 ] || { fail "no orphaned pack went past the grace: $(jget out.txt prune)"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || { fail "HEAD doesn't verify after the prune"; return 1; }
  rm -rf P && expect 0 $B pull --to P || return 1
  diff -r A P > /dev/null || fail "HEAD doesn't restore after the prune"
}

itemrt17() { # home keeps the last 3 complete saves, HEAD counted: 6 saves leave HEAD and the 2 before it, and a
             # second forget takes none. (Only healthy pushes here: a failed save not taking a place is the unit test
             # a_failed_save_never_takes_one_of_the_3; a legacy HEAD with read errors isn't promised to restore)
  pushes 6 || return 1
  local h; h=($(logids)) || return 1
  expect 0 $B --json forget "$SBCLOUD_NAME" --policy home --apply || return 1
  local k; k=($(logids))
  [ "${#k[@]}" = 3 ] && [ "${k[*]}" = "${h[*]:0:3}" ] || { fail "home kept ${k[*]}, not the newest 3 of ${h[*]}"; return 1; }
  # (3 or fewer: nothing forgotten)
  expect 0 $B --json forget "$SBCLOUD_NAME" --policy home --apply || return 1
  [ "$(logids | wc -w)" = 3 ] || fail "a second forget took a complete save"
}

itemrt7() { # one prune per volume: a second --apply finds the lease held (exit 1, error lease-held, nothing done) while
            # a dry run still plans; an expired lease is taken over, and the run that lost it stops before deleting more
  needhooks || return 1
  expect 0 $B forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  local hook="$PWD/pause-lease"; rm -f "$hook".*
  SBCLOUD_TEST_PAUSE_AFTER_PLAN=$hook $SBH prune "$SBCLOUD_NAME" --apply > p1.out 2> p1.err & local pid=$!
  for _ in $(seq 600); do [ -e "$hook.ready" ] && break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; fail "the first prune never paused"; return 1; }
  expect 1 $SBH --json prune "$SBCLOUD_NAME" --apply || { touch "$hook.go"; wait $pid; return 1; }
  [ "$(jget out.txt error)" = lease-held ] || { touch "$hook.go"; wait $pid; fail "the second prune's error: $(cat out.txt)"; return 1; }
  expect 0 $SBH prune "$SBCLOUD_NAME" || { touch "$hook.go"; wait $pid; return 1; }
  expect 0 aged 7h $SBH prune "$SBCLOUD_NAME" --apply || { touch "$hook.go"; wait $pid; return 1; }
  touch "$hook.go"; wait $pid; local rc=$?
  [ $rc = 1 ] && grep -q "taken over" p1.err || { fail "the prune whose lease was taken over exited $rc: $(tail -n 2 p1.err)"; return 1; }
  leasefree || { fail "the lease was left behind"; return 1; }
  expect 0 $B pull --to P || return 1
}

itemrt26() { # a push with no change while a prune writes HEAD again with another index list: nobody committed, so it isn't stale
             # (exit 0, unchanged), and its marker and its folder's record are as after any such push. (Another commit: nc2)
  needhooks || return 1
  pushes 2 || return 1
  local g; g=$(gen)
  SBCLOUD_TEST_HOOK=push-unchanged:no-such-file SBCLOUD_TEST_HOOK_SLEEP_MS=5000 $SBH --json push A > nc.json 2> nc.err &
  local ap=$! rc
  sleep 2; s3 get HEAD > head.old && python3 -I -c 'import json; h=json.load(open("head.old")); h["index"].reverse(); open("head.pruned","w").write(json.dumps(h,indent=1))' && s3 put HEAD head.pruned || { wait $ap; fail "writing HEAD again failed"; return 1; }
  ! cmp -s head.old head.pruned || { wait $ap; fail "HEAD wasn't written as another object"; return 1; }
  wait $ap; rc=$?
  [ $rc = 0 ] && [ "$(jget nc.json unchanged)" = True ] || { tail -n 3 nc.err; fail "the no-change push exited $rc, wanted 0 ($(head -c 200 nc.json))"; return 1; }
  same_head head.pruned && [ "$(gen)" = "$g" ] || fail "that push changed HEAD"
}
itemrt25() { # repair-head takes a snapshot's place in the history from what forget recorded, once the older ones' files are
             # gone: HEAD's own (the fifth) wins over a later push that lost HEAD long before it (the second)
  needhooks || return 1
  s3 get HEAD > head.first || { fail "reading HEAD failed"; return 1; }
  pushes 4 && s3 get HEAD > head.last || return 1
  local newest orphan; newest=$(python3 -c 'import json;print(json.load(open("head.last"))["snapshot"])')
  s3 put HEAD head.first && expect 0 $B pull --to B && echo later > B/x && sleep 1.1 && expect 0 $B push B || return 1
  orphan=$(s3 get HEAD | python3 -c 'import json,sys;print(json.load(sys.stdin)["snapshot"])')
  s3 put HEAD head.last || return 1
  expect 0 $SBH forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  [ "$(snapids | tr '\n' ' ')" = "$(printf '%s\n' "$newest" "$orphan" | sort | tr '\n' ' ')" ] || { fail "the snapshot files after the forget: $(snapids | cut -c1-8 | tr '\n' ' ')"; return 1; }
  sethead 'garbage' || return 1
  $B --json repair-head > out.txt 2> err.txt
  [ "$(jget out.txt chosen.snapshot)" = "$newest" ] || { fail "repair-head chose $(jget out.txt chosen.snapshot), wanted $newest, not the older push $orphan: $(tail -n 2 err.txt)"; return 1; }
  expect 0 $B repair-head --apply || return 1
  expect 0 $B pull --to Q && diff -r A Q > /dev/null || fail "the pull after the repair isn't A"
}
itemrt8() { # refusals: forget with no rule (exit 2), NAME other than SBCLOUD_NAME, --no-push-in-flight without
            # --immediate and --immediate without --no-push-in-flight (exit 2), a grace under the default without it; a malformed forgotten list stops readers and forget, never read as "nothing forgotten"
  expect 2 $B forget "$SBCLOUD_NAME" || return 1
  expect 2 $B forget "$SBCLOUD_NAME" --keep-last 0 || return 1
  expect 2 $B forget other-volume --keep-last 1 || return 1
  expect 2 $B prune "$SBCLOUD_NAME" --no-push-in-flight || return 1
  # (the push's publish bound assumes the default grace: --immediate, or a grace under the default, only when no
  #  writer can be mid-push, --no-push-in-flight)
  expect 2 $B prune "$SBCLOUD_NAME" --immediate || return 1
  expect_fail $B prune "$SBCLOUD_NAME" --grace 1h || return 1
  grep -q -- "--no-push-in-flight" err.txt out.txt || { fail "the short-grace refusal doesn't say why"; return 1; }
  pushes 2 || return 1
  printf 'not json' > fl.bad && s3 put forgotten.json fl.bad || { fail "writing the list failed"; return 1; }
  expect_fail $B log || return 1; grep -q "forgotten list" err.txt || { fail "log: $(cat err.txt)"; return 1; }
  expect_fail $B cat x --rev HEAD~1 || return 1
  expect_fail $B repair-head || return 1
  expect 1 $B --json forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  [ "$(jget out.txt error)" = forgotten-list ] || { fail "forget's error: $(cat out.txt)"; return 1; }
  [ "$(logids 2>/dev/null | wc -w)" = 0 ] && [ "$(nsnaps)" = 3 ] || fail "forget on a malformed list deleted a snapshot"
}

itemrt9() { # gpu3's resume row: a push killed after some packs landed (no index names them), a prune past the grace
            # deletes those packs, then the rerun resumes (its index rebuilt from the packs that remain) and HEAD
            # restores byte-identically
  needhooks || return 1
  head -c 150000000 /dev/urandom > A/big || return 1
  local n0; n0=$(s3 list repo/data/ | grep -c .)
  SB_TEST_PUT_DELAY_MS=3000 $SBH push A > kill.out 2>&1 & local pid=$!
  for _ in $(seq 300); do [ "$(s3 list repo/data/ 2>/dev/null | grep -c .)" -gt "$n0" ] && break; sleep 0.1; done
  kill -9 $pid 2>/dev/null; wait $pid 2>/dev/null
  if [ "$(logids | wc -w)" != 1 ]; then echo "(rt9) the push finished before the kill: resume not exercised"; return 0; fi
  local before; before=$(( $(s3 list repo/data/ | grep -c .) - n0 ))
  expect 0 aged 3d $SBH --json prune "$SBCLOUD_NAME" --immediate --no-push-in-flight --apply || return 1
  [ "$(jget out.txt prune_result.packs_deleted)" -gt 0 ] || { fail "the prune deleted none of the $before packs: $(jget out.txt prune)"; return 1; }
  expect 0 $B push A || return 1
  rm -rf P && expect 0 $B pull --to P || return 1
  cmp -s A/big P/big || { fail "the resumed push doesn't restore byte-identically"; return 1; }
  expect 0 $B repair-head || return 1; grep -q "nothing to repair" out.txt || fail "HEAD doesn't verify after the resume"
}

itemrt10() { # repair-head never picks a forgotten snapshot: with HEAD's own snapshot gone, the forgotten ones (their
             # files kept by the lock) are no candidates, and --snapshot refuses one; HEAD is left as it is
  needhooks || return 1
  pushes 2 || return 1
  local h; h=($(logids)) || return 1
  expect 0 hub aged 3d $SBH forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  s3 delete "repo/snapshots/${h[0]}" && sethead 'garbage' || { fail "breaking HEAD failed"; return 1; }
  expect 1 $B --json repair-head || return 1
  [ "$(jget out.txt forgotten_skipped)" = 2 ] && [ -z "$(jget out.txt chosen.snapshot)" ] || { fail "repair-head: $(head -c 300 out.txt)"; return 1; }
  expect_fail $B repair-head --apply --snapshot "${h[1]}" || return 1
  grep -q "removed from history" err.txt || { fail "--snapshot of a forgotten one: $(cat err.txt)"; return 1; }
  expect_fail $B repair-head --apply || return 1
  same_head head.new || fail "repair-head moved HEAD to a forgotten snapshot"
}

itemrt11() { # what a VM can write never drives an early drop: HEAD moved (by a VM) to a parentless snapshot (the first
             # commit) orphans the history; a scheduled forget --prune stops (history-orphaned) and changes nothing;
             # even with the override, orphans within max(7 days, lock age + 48 h) stay; HEAD put back, the newest
             # pre-attack snapshot restores fully
  needhooks || return 1
  pushes 3 || return 1
  local h; h=($(logids)) || return 1
  cp A/x x.pre && s3 get HEAD > head.pre || { fail "reading HEAD failed"; return 1; }
  # (the VM's HEAD carries an index list, as any current client's does: one without is refused before this check,
  #  head-without-index-list, lg rows)
  sethead "{\"snapshot\":\"${h[3]}\",\"generation\":99,\"host\":\"vm\",\"time\":1,\"index\":$(python3 -c 'import json,sys;print(json.dumps(json.load(open(sys.argv[1]))["index"]))' head.pre)}" || { fail "writing HEAD failed"; return 1; }
  s3 list "" | grep -v '^prune.lock ' > before.txt
  local lock
  for lock in 0 7d; do
    expect 1 hub aged 6d $SBH --json forget "$SBCLOUD_NAME" --policy home --prune --apply --lock-age $lock || return 1
    [ "$(jget out.txt error)" = history-orphaned ] || { fail "($lock) not stopped: $(head -c 300 out.txt)"; return 1; }
  done
  # (but for its lease, which it let go)
  s3 list "" | grep -v '^prune.lock ' > after.txt; letgo || { fail "the stopped run kept its lease"; return 1; }; cmp -s before.txt after.txt || { diff before.txt after.txt | head -n 5; fail "the stopped run changed the volume"; return 1; }
  for lock in 0 7d; do
    expect 0 hub aged 6d $SBH --json forget "$SBCLOUD_NAME" --policy home --prune --apply --lock-age $lock --allow-orphaned-history || return 1
    planrows out.txt > plan || return 1
    [ "$(grep -c '^kept grace' plan)" = 3 ] || { fail "($lock) orphans dropped within the VM-driven age: $(cat plan)"; return 1; }
  done
  # (the locked layout: 8 days is past the lock age, not past it + 48 h)
  expect 0 hub aged 8d $SBH --json forget "$SBCLOUD_NAME" --policy home --prune --apply --lock-age 7d --allow-orphaned-history || return 1
  [ "$(planrows out.txt | grep -c '^kept grace')" = 3 ] || { fail "orphans dropped before lock age + 48 h"; return 1; }
  [ "$(nsnaps)" = 4 ] || { fail "a snapshot file went"; return 1; }
  s3 put HEAD head.pre || { fail "putting HEAD back failed"; return 1; }
  expect 0 $B cat x --rev "${h[0]}" || return 1; cmp -s out.txt x.pre || { fail "the pre-attack snapshot doesn't restore"; return 1; }
  rm -rf P && expect 0 $B pull --to P || return 1
  diff -r A P > /dev/null || fail "the pull after the attack isn't byte-identical"
}

itemrt12() { # a tombstone a VM adds (unsigned) drops nothing before max(7 days, grace, lock age + 48 h): the snapshot
             # stays and restores once the tombstone is gone; the hub's own tombstones carry its MAC. No forget recorded a gap there,
             # so a run stops and changes nothing, goes on with --allow-orphaned-history, and stops again without it
  needhooks || return 1
  pushes 3 || return 1
  local h; h=($(logids)) || return 1
  expect 0 $B cat x --rev "${h[2]}" && cp out.txt x.h2 || return 1
  printf '{"v":1,"forgotten":[{"id":"%s","after":"2026-01-01T00:00:00Z","mac":"%s"}]}' "${h[2]}" "$(printf '0%.0s' $(seq 64))" > fl.vm
  s3 put forgotten.json fl.vm || { fail "writing the list failed"; return 1; }
  local run d l
  stops12() { s3 list "" | grep -v '^prune.lock ' > before.txt; expect 1 hub aged $1 $SBH --json forget "$SBCLOUD_NAME" --keep-last 8 --prune --apply --lock-age $2 && [ "$(jget out.txt error)" = history-orphaned ] \
    && s3 list "" | grep -v '^prune.lock ' > after.txt && cmp -s before.txt after.txt || { cat out.txt err.txt; fail "($run) a parent that no forget recorded as removed: not stopped"; return 1; }; }
  for run in "6d 0" "8d 7d"; do
    read -r d l <<< "$run"
    stops12 $d $l || return 1
    expect 0 hub aged $d $SBH --json forget "$SBCLOUD_NAME" --keep-last 8 --prune --apply --lock-age $l --allow-orphaned-history || return 1
    planrows out.txt | grep -q "^kept unsigned tombstone ${h[2]}$" || { fail "($run) the VM's tombstone: $(planrows out.txt)"; return 1; }
    [ "$(nsnaps)" = 4 ] && [ "$(jget out.txt prune_result.packs_deleted)" = 0 ] || { fail "($run) something was deleted"; return 1; }
    stops12 $d $l || return 1
  done
  s3 delete forgotten.json || { fail "deleting the list failed"; return 1; }
  expect 0 $B cat x --rev "${h[2]}" && cmp -s out.txt x.h2 || fail "the snapshot a VM tombstoned doesn't restore"
}

itemrt13() { # a forgotten snapshot whose file the lock still holds stays live for prune: an old pack only it (and other
             # lock-held ones) uses is neither repacked nor deleted, so within the lock window a person can still
             # restore it (here: by taking the tombstones out)
  needhooks || return 1
  fakectl age repo/data/ 0 || { echo "(rt13) not a loopback fake S3 (it ages the packs): skipped"; return 77; }
  head -c 300000 /dev/urandom > A/c && cp A/c c.keep && expect 0 $B push A || return 1
  rm A/c && expect 0 $B push A || return 1
  cp c.keep A/c && expect 0 $B push A || return 1        # (c's blobs again: the old pack, deduplicated)
  local sc; sc=$(headsnap) || return 1
  rm A/c && echo y > A/y && expect 0 $B push A || return 1
  # (the packs and index files: 20 days old; the snapshots, new)
  fakectl age repo/data/ 1728000 && fakectl age repo/index/ 1728000 || { fail "ageing the packs failed"; return 1; }
  expect 0 hub $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --prune --apply || return 1
  [ "$(python3 -c 'import json;print(len(json.load(open("out.txt"))["snapshot_files"]["wait"]))')" = 4 ] || { fail "the files aren't lock-held: $(head -c 300 out.txt)"; return 1; }
  expect 0 hub aged 3d $SBH --json prune "$SBCLOUD_NAME" --lock-age 7d --apply || return 1
  printf '{"v":1,"forgotten":[]}' > fl.empty && s3 put forgotten.json fl.empty || { fail "writing the list failed"; return 1; }
  expect 0 $B cat c --rev "$sc" || return 1
  cmp -s out.txt c.keep || fail "the lock-held snapshot's data was pruned"
}

itemco1() { # (#1044) create-only writes: each pack written a second time (a retry after a lost answer), answered 412
            # (a taken key) and then, simulated, 409 (a bucket lock): both are taken as the write's own; the push commits
  needhooks || return 1
  local g mode; g=$(gen)
  for mode in SB_TEST_PUT_TWICE SB_TEST_LOCKED_409; do
    head -c 300000 /dev/urandom > A/big-$mode
    env $mode=1 $SBH push A > out.txt 2> err.txt || { tail -n 3 err.txt; fail "a push with $mode failed"; return 1; }
  done
  [ "$(gen)" = $((g + 2)) ] || { fail "the pushes didn't commit"; return 1; }
  expect 0 $B pull --to P || return 1
  cmp -s P/big-SB_TEST_PUT_TWICE A/big-SB_TEST_PUT_TWICE && cmp -s P/big-SB_TEST_LOCKED_409 A/big-SB_TEST_LOCKED_409 || fail "a pull gives other bytes"
}

itemco2() { # (#1044) a create-only write that finds another object at its key (of another size) fails: the push exits
            # non-zero, HEAD doesn't move, and every object found at a key is left as it was (its original byte)
  needhooks || return 1
  local g; g=$(gen)
  packs > p0.txt || { fail "listing packs failed"; return 1; }
  head -c 300000 /dev/urandom > A/big
  SB_TEST_PACK_TAKEN=1 $SBH push A > out.txt 2> err.txt && { fail "a push whose pack key was taken succeeded"; return 1; }
  grep -q "another size" err.txt || { fail "the failure doesn't say the key holds another object"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "the failed push moved HEAD"; return 1; }
  packs > p1.txt || { fail "listing packs failed"; return 1; }
  comm -13 p0.txt p1.txt > taken.txt
  [ -s taken.txt ] || { fail "no object was found at a taken key: the row didn't exercise a conflict"; return 1; }
  printf '\0' > zero.bin; local k n
  while read -r k n; do
    [ "$n" = 1 ] && s3 get "$k" > obj.bin && cmp -s obj.bin zero.bin || { fail "a taken key's object was replaced: $k"; return 1; }
  done < taken.txt
}

itemco3() { # (#1044) an interrupted push resumes by adding an index file: every index file there before is kept byte for
            # byte, a new one is added, every pack already uploaded is kept and adopted (the resumed push adds less than
            # the whole folder), and the resumed push commits every byte
  needhooks || return 1
  local g k n; g=$(gen)
  new99 big && interrupted 4 || return 1
  packs > p0.txt || { fail "listing packs failed"; return 1; }
  local landed; landed=$(awk '{s+=$2} END {print s+0}' landed.txt)
  s3 list repo/index/ | sort > i0.txt || { fail "listing index files failed"; return 1; }
  [ -s i0.txt ] || { fail "no index file before the resume"; return 1; }
  : > i0.sha; while read -r k n; do s3 get "$k" | sha256sum | sed "s#-#$k#" >> i0.sha || return 1; done < i0.txt
  expect 0 $B --json push A || return 1
  [ "$(jget out.txt summary.data_added)" -le $((99000000 - landed + 2000000)) ] \
    || { fail "the resumed push added $(jget out.txt summary.data_added) bytes, though $landed were stored before: not adopted"; return 1; }
  s3 list repo/index/ | sort > i1.txt
  [ -n "$(comm -13 i0.txt i1.txt)" ] || { fail "the resume added no index file"; return 1; }
  while read -r h k; do
    [ "$(s3 get "$k" | sha256sum | cut -d' ' -f1)" = "$h" ] || { fail "an index file there before was rewritten or removed: $k"; return 1; }
  done < i0.sha
  packs > p1.txt; [ -z "$(comm -23 p0.txt p1.txt)" ] || { fail "a pack uploaded before the resume is gone or changed"; return 1; }
  [ "$(gen)" -gt "$g" ] || { fail "the resumed push didn't commit"; return 1; }
  expect 0 $B pull --to P || return 1
  for i in 1 2 3 4 5 6; do cmp -s P/big$i A/big$i || { fail "big$i differs after the resumed push"; return 1; }; done
}

itemco4() { # (#1044 with #1093) a pulled folder emptied while its push starts: the walk finds nothing, and the snapshot made
            # without /volume can't be removed on create-only storage: it is left (named by nothing) and the push
            # commits an empty volume. With HEAD then unreadable, repair-head refuses the leftover when it is named,
            # skips exactly it, and re-points HEAD at the empty volume's snapshot
  needhooks || return 1
  local g s0 s1 se left rc
  s0=$(headsnap) && rm -rf A/* && echo only > A/x && expect 0 $B push A && s1=$(headsnap) && g=$(gen) || return 1
  expect 0 $B pull --to P || return 1
  SBCLOUD_TEST_HOOK=after-skip-plan:x SBCLOUD_TEST_HOOK_REMOVE=1 $SBH push P > out.txt 2> err.txt || { tail -n 2 err.txt; fail "the push of a folder emptied meanwhile failed"; return 1; }
  [ "$(gen)" -gt "$g" ] || { fail "the push of the emptied folder didn't commit"; return 1; }
  se=$(headsnap) || return 1
  rm -rf Q && expect 0 $B pull --to Q && [ -z "$(ls -A Q)" ] || { fail "the empty volume doesn't pull as empty"; return 1; }
  left=$(s3 list repo/snapshots/ | awk '{print $1}' | sed 's#.*/##' | grep -vx -e "$s0" -e "$s1" -e "$se")
  [ "$(printf '%s\n' "$left" | grep -c .)" = 1 ] || { fail "not exactly one snapshot without /volume was left: the row didn't reach the empty walk"; return 1; }
  printf 'not a head' > badhead && s3 put HEAD badhead || return 1
  $B --json repair-head --apply --snapshot "$left" > rh.json 2>/dev/null && { fail "repair-head re-pointed HEAD at the snapshot without /volume"; return 1; }
  s3 get HEAD | cmp -s - badhead || { fail "a refused repair-head changed HEAD"; return 1; }
  $B --json repair-head --apply > rh.json 2>/dev/null; rc=$?
  python3 -c 'import json,sys
j=json.load(open(sys.argv[1]))
sys.exit(0 if (j.get("chosen") or {}).get("snapshot") == sys.argv[2] and j.get("skipped_no_volume") == [sys.argv[3]] else 1)' rh.json "$se" "$left" \
    && [ $rc = 0 ] || { fail "repair-head (exit $rc) didn't choose the empty volume's snapshot, skipping exactly the leftover"; return 1; }
  [ "$(headsnap)" = "$se" ] || { fail "HEAD isn't the empty volume's snapshot after the repair"; return 1; }
}

itemnc5() { # (#1051 Codex) unchanged pushes store no snapshot for an empty folder either: one whose files are deleted
            # after a pull (that push commits, once) and one pulled from an empty volume, with --force too; nor for a
            # folder with files
  local n g c
  # (nsame N CMD...: each command says unchanged and leaves N snapshots)
  nsame() { local n=$1 c; shift; for c in "$@"; do
    expect 0 $B --json $c || return 1
    python3 -c 'import json,sys; sys.exit(json.load(open("out.txt")).get("unchanged") is not True)' || { fail "$c isn't unchanged: $(head -c 300 out.txt)"; return 1; }
    [ "$(nsnaps)" = "$n" ] || { fail "after $c the volume holds $(nsnaps) snapshots, not $n"; return 1; }
  done; }
  expect 0 $B pull --to P || return 1
  # (the first push of a pulled folder can commit: its files have other inodes and times of change than HEAD records)
  expect 0 $B push P && n=$(nsnaps) && nsame "$n" "push P" "push P --force" || return 1
  g=$(gen); rm -rf P/* && expect 0 $B push P || return 1
  [ "$(gen)" = $((g + 1)) ] && [ "$(nsnaps)" = $((n + 1)) ] || { fail "deleting every file: generation $(gen) and $(nsnaps) snapshots, wanted $((g + 1)) and $((n + 1))"; return 1; }
  nsame $((n + 1)) "push P" "push P" "push P --force" || return 1
  expect 0 $B pull --to Q && nsame $((n + 1)) "push Q" "push Q" "push Q --force" || return 1
}

itemnc6() { # (#1051 TESTS) a file written just before the push that stores it can't be told unchanged by its times, so the
            # next push reads it again: once, not on every push that changes nothing. From then on an edit that keeps its
            # size and mtime is still found, and the size limit keeps HEAD's version of such a file
  local t
  # (settled FILE: written, pushed, and pushed again with no change until it is no longer read)
  settled() {
    local f=$1 i n try
    for try in 1 2 3 4 5; do
      head -c 300000 /dev/urandom > "$f"; expect 0 $B push A && rehashed || return 1
      [ "$n" = 0 ] || break # (0: over 2 s between the write and the start of the push that stored it, so once more)
    done
    case "$n" in [1-9]*) ;; *) fail "the push after the one that stored $f re-read: $n"; return 1;; esac
    sleep 2.2; rehashed || return 1 # (this one begins over 2 s after the file was written)
    [ "$n" != "a commit" ] && rehashed && [ "$n" = 0 ] || { fail "a later push that changes nothing re-read: $n"; return 1; }
  }
  rehashed() { expect 0 $B --json push A || return 1
    n=$(python3 -c 'import json; j=json.load(open("out.txt")); print(j["summary"].get("files_rehashed", 0) if j.get("unchanged") is True else "a commit")'); }
  settled A/big || return 1
  t=$(python3 -c 'import os; print(os.stat("A/big").st_mtime_ns)')
  python3 -c 'import os,sys; t=int(sys.argv[1]); f=open("A/big","r+b"); f.write(b"edit"); f.close(); os.utime("A/big",ns=(t,t))' "$t" || return 1
  expect 0 $B push A && expect 0 $B pull --to Q && cmp -s A/big Q/big || { fail "an edit that kept the size and mtime wasn't pushed"; return 1; }
  settled A/big2 && expect 0 $B push A --skip-larger-than 100000 || return 1
  rm -rf Q && expect 0 $B pull --to Q && cmp -s A/big Q/big && cmp -s A/big2 Q/big2 || fail "a push with a size limit lost HEAD's version of a larger file"
}
itemnc7() { # (#1051 with #1271) a push that finds nothing changed, and whose folder is replaced meanwhile, records nothing for the other
            # one: the next sync takes nothing in it as deleted. With --fail-on-empty the record stays for the disk
  local how flag g i; needhooks || return 1
  for how in read pushed "pushed --fail-on-empty"; do
    set -- $how; flag=${2:-}
    # (the first push of a folder just pulled commits)
    rm -rf C C.moved && expect 0 $B pull --to C && expect 0 $B push C && expect 0 $B --json push C && [ "$(jget out.txt unchanged)" = True ] && g=$(gen) || return 1
    SBCLOUD_TEST_MKDIR_RACE=$1:$PWD/C $SBH --json push C $flag > out.txt 2> err.txt; i=$?
    [ -d C.moved ] && [ -z "$(ls -A C)" ] && [ "$(gen)" = "$g" ] && if [ $1 = read ]; then [ $i = 1 ] && grep -q "was replaced meanwhile" err.txt; else [ $i = 0 ] && [ "$(jget out.txt unchanged) $(jget out.txt replaced)" = "True True" ]; fi \
      || { fail "an unchanged push whose folder was replaced ($how) exited $i: $(cat out.txt err.txt)"; return 1; }
    [ -z "$flag" ] || { rmdir C && mv C.moved C || return 1; }
    expect 0 $B sync C $flag && [ "$(gen)" = "$g" ] && [ "$(cat C/x)" = AAAA ] || { fail "a sync after an unchanged push whose folder was replaced ($how) took files as deleted: $(cat err.txt)"; return 1; }
  done
}

itemco5() { # (#1044) the config's name isn't a content hash, so the same-size rule doesn't apply to it: a second
            # create-only write of the config, at a key that already holds a same-size config, is refused (412, and a
            # simulated 409), never taken as done: init doesn't say it created the volume. It then reads the store again
            # (#1258), finds the volume, says "already there", exit 0; the volume is whole: a push to it works
  needhooks || return 1
  local mode v rc
  for mode in SB_TEST_PUT_TWICE SB_TEST_LOCKED_409; do
    v=$SBCLOUD_NAME-$mode
    SBCLOUD_NAME=$v env $mode=1 $SBH init > out.txt 2> err.txt; rc=$?
    ! grep -q "repository created" out.txt || { fail "init with $mode: a second config write was taken as done"; return 1; }
    [ $rc = 0 ] && grep -q "repository already there" out.txt || { fail "init with $mode: exit $rc, wanted 0 and 'already there': $(head -c 200 err.txt)"; return 1; }
    SBCLOUD_NAME=$v expect 0 $B push A || return 1
  done
}

itemco6() { # (#1172 Codex) a resumed push whose index names a pack that is gone, or truncated: refused, nothing committed
            # (a push then would reuse the pack's blobs and commit a snapshot that can't be restored), every index file kept
  needhooks || return 1
  local mode v
  for mode in remove truncate; do
    v=$SBCLOUD_NAME-$mode
    ( export SBCLOUD_NAME=$v; set -e
      $B init > /dev/null 2>&1
      head -c 300000 /dev/urandom > A/f$mode
      packs > q0.txt; $B push A > /dev/null 2>&1; packs > q1.txt
      k=$(comm -13 q0.txt q1.txt | sort -k2 -n | tail -n 1 | cut -d' ' -f1)
      [ -n "$k" ]
      if [ $mode = remove ]; then s3 delete "$k"; else s3 get "$k" > full.bin && head -c 128 full.bin > short.bin && s3 put "$k" short.bin; fi
      echo g > A/g$mode
      SB_TEST_FAIL_PACK=1 $SBH push A > /dev/null 2>&1 && exit 1
      g=$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"]["generation"])')
      s3 list repo/index/ | sort > j0.txt
      $B push --hash A > out.txt 2> err.txt && exit 1
      grep -q "missing or have another size" err.txt
      [ "$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"]["generation"])')" = "$g" ]
      s3 list repo/index/ | sort > j1.txt
      [ -z "$(comm -23 j0.txt j1.txt)" ]
    ) || { fail "($mode) the resumed push wasn't refused with HEAD and the index files kept"; return 1; }
  done
}

itemco7() { # (#1172 Codex) repair-head fails closed: with an index file that can't be read, no snapshot can be shown to hold
            # /volume, so none is chosen (automatically or by name) and HEAD is left as it is
  # (the leftover is made as in co4: the folder is emptied while its push starts)
  needhooks || return 1
  local s0 s1 se left
  s0=$(headsnap) && rm -rf A/* && echo only > A/x && expect 0 $B push A && s1=$(headsnap) || return 1
  expect 0 $B pull --to P || return 1
  SBCLOUD_TEST_HOOK=after-skip-plan:x SBCLOUD_TEST_HOOK_REMOVE=1 $SBH push P > out.txt 2> err.txt || { tail -n 2 err.txt; fail "the push of a folder emptied meanwhile failed"; return 1; }
  se=$(headsnap) || return 1
  left=$(s3 list repo/snapshots/ | awk '{print $1}' | sed 's#.*/##' | grep -vx -e "$s0" -e "$s1" -e "$se")
  [ "$(printf '%s\n' "$left" | grep -c .)" = 1 ] || { fail "no leftover snapshot: the row didn't reach the empty walk"; return 1; }
  printf 'not an index file' > badindex && s3 put repo/index/0000000000000000000000000000000000000000000000000000000000000000 badindex || return 1
  printf 'not a head' > badhead && s3 put HEAD badhead || return 1
  $B --json repair-head --apply > rh.json 2>/dev/null && { fail "repair-head chose a snapshot it couldn't show holds /volume"; return 1; }
  $B --json repair-head --apply --snapshot "$left" > rh.json 2>/dev/null && { fail "repair-head took the named leftover"; return 1; }
  s3 get HEAD | cmp -s - badhead || { fail "a refused repair-head changed HEAD"; return 1; }
}

itempk1() { # a guard, not the cap's evidence (a small volume's target, 32 MiB, is under the cap anyway; the unit test
            # the_cap_ends_a_data_pack_whose_target_is_larger is the evidence): 150 MB of new data in one push to a new
            # volume, no data pack over 72 MiB
  head -c 150000000 /dev/urandom > A/big || return 1
  expect 0 $B push A || return 1
  local max; max=$(s3 list repo/data/ | awk 'BEGIN{m=0} {if ($2+0>m) m=$2+0} END{print m}')
  [ "$max" -gt 0 ] && [ "$max" -le 75497472 ] || { fail "the largest pack is $max bytes, over 72 MiB"; return 1; }
}

# (a lease let go: none stored, or one that says it is released)
leasefree() { local rc; s3 get prune.lock > lease.now 2> /dev/null; rc=$?; [ $rc != 3 ] || return 0; [ $rc = 0 ] && letgo; }
letgo() { s3 get prune.lock 2> /dev/null | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin).get("released") is not True)' 2> /dev/null; }
itemrz1() { # (#1292 Codex) a HEAD put back by hand to an earlier generation, without its index list: the migration goes past every
            # recorded generation and is recorded as the latest move, so a repair of a HEAD lost after it takes that
            # version, not the later one that was undone. The same when it was killed before it could record the move
  needhooks || return 1
  local s1 s3v hq="$PWD/pause-rz1" pid
  s3 get HEAD > one.head && s1=$(headsnap) && expect 0 $B rm x && expect 0 $B rm z || return 1
  s3v=$(headsnap); [ "$(gen_n)" = 3 ] || { fail "HEAD isn't at generation 3"; return 1; }
  s3 put HEAD one.head && makelegacy || return 1
  expect 0 $B --json repair-head || return 1
  [ "$(jget out.txt would_set.generation)" = 4 ] || { fail "the dry run would publish generation $(jget out.txt would_set.generation), wanted 4"; return 1; }
  expect 0 $B --json repair-head --apply || return 1
  [ "$(jget out.txt later_recorded.snapshot)" = "$s3v" ] || { fail "it doesn't say that a later version is recorded"; return 1; }
  [ "$(gen_n)" = 4 ] && [ "$(headsnap)" = "$s1" ] || { fail "HEAD is at generation $(gen_n), snapshot $(headsnap)"; return 1; }
  s3 get LAST_EDIT | python3 -c 'import json,sys; v=json.load(sys.stdin); sys.exit((v["generation"], v["snapshot"], v["next"]) != (4, sys.argv[1], []))' "$s1" || { fail "the migration isn't recorded: $(s3 get LAST_EDIT)"; return 1; }
  s3 delete HEAD && expect 0 $B --json repair-head --apply || return 1
  [ "$(headsnap)" = "$s1" ] && [ "$(gen_n)" = 5 ] || { fail "a lost HEAD went to $(headsnap) (generation $(gen_n)), not to the version it named last"; return 1; }
  verified A || return 1
  # (killed between HEAD's write and the record: the next repair of a lost HEAD doesn't take the undone version by itself)
  expect 0 $B rm x && expect 0 $B rm z || return 1
  s3v=$(headsnap); s3 put HEAD one.head && makelegacy || return 1
  rm -f "$hq".*; SBCLOUD_TEST_PAUSE_BEFORE_RECORD="$hq" $SBH repair-head --apply > ap.out 2>&1 & pid=$!
  waitpause "$hq" $pid || { kill $pid 2> /dev/null; wait $pid; fail "the migration never reached its record: $(tail -n 2 ap.out)"; return 1; }
  kill -9 $pid; wait $pid 2> /dev/null; s3 delete prune.lock; s3 delete HEAD || return 1
  $B --json repair-head --apply > ap.json 2> /dev/null
  [ "$(s3 get HEAD 2> /dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["snapshot"])' 2> /dev/null)" != "$s3v" ] || { fail "a killed migration was undone: HEAD went to the later version by itself"; return 1; }
}
itemrz2() { # (#1292 Codex) repair-head --snapshot counts a forgotten version when it matches a prefix, its file still stored (the
            # lock) or gone: a prefix of it and of a visible one is ambiguous, and HEAD stays. Its own full id is refused
  local head old n rc
  pushes 2 || return 1; head=$(headsnap)
  expect 0 $B --json forget "$SBCLOUD_NAME" --keep-last 1 --lock-age 7d --apply || return 1
  old=$(s3 get forgotten.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["forgotten"][0]["id"])') && s3 get "repo/snapshots/$old" > /dev/null || { fail "no forgotten version whose file is still stored"; return 1; }
  echo garbage > bad.head && s3 put HEAD bad.head || return 1
  n=0; while [ "${head:$n:1}" = "${old:$n:1}" ]; do n=$((n + 1)); done
  for p in "" ${head:0:$n} "$old"; do
    $B --json repair-head --apply --snapshot "$p" > ap.json 2> ap.err; rc=$?
    [ $rc = 1 ] && cmp -s bad.head <(s3 get HEAD) || { fail "--snapshot '$p' exited $rc, HEAD $(s3 get HEAD | head -c 100)"; return 1; }
  done
  grep -q "removed from history" ap.err || { fail "the forgotten version's id: $(tail -n 1 ap.err)"; return 1; }
  expect 0 $B repair-head --apply --snapshot "$head" || return 1
  verified A
}
itemrz3() { # (#1292 Codex) a prune reads the index files it wrote back from the storage before HEAD names them: one that is gone, or
            # holds other bytes, stops it (exit 3, new-index-unread) with HEAD as it was and nothing deleted; the next one works
  needhooks || return 1
  local hq="$PWD/pause-rz3" how pq rc new
  for how in gone other; do
    fenceprep || return 1; rm A/big
    s3 list repo/index/ | sort > ix0.txt; packs > pk0.txt; s3 get HEAD > h0; rm -f "$hq".*
    SBCLOUD_TEST_PAUSE_BEFORE_OWN_INDEX_READ="$hq" aged 3d $SBH --json prune "$SBCLOUD_NAME" --apply > pr.json 2> pr.err & pq=$!
    waitpause "$hq" $pq || { kill $pq 2> /dev/null; wait $pq; fail "the prune never wrote its index files"; return 1; }
    new=$(comm -13 ix0.txt <(s3 list repo/index/ | sort) | awk '{print $1}')
    [ -n "$new" ] || { touch "$hq.go"; wait $pq; fail "the prune wrote no index file"; return 1; }
    for f in $new; do case $how in gone) s3 delete "$f";; *) echo other > other.bytes; s3 put "$f" other.bytes;; esac; done
    touch "$hq.go"; wait $pq; rc=$?
    [ $rc = 3 ] && [ "$(jget pr.json error)" = new-index-unread ] && grep -q "isn't stored as it was written (repo/index/$(jget pr.json new_index_unread)" pr.err || { fail "($how) the prune exited $rc, error $(jget pr.json error)"; return 1; }
    cmp -s h0 <(s3 get HEAD) || { fail "($how) HEAD was written"; return 1; }
    [ -z "$(comm -23 ix0.txt <(s3 list repo/index/ | sort))" ] && [ -z "$(comm -23 pk0.txt <(packs))" ] || { fail "($how) something was deleted"; return 1; }
    [ $how = gone ] || for f in $new; do s3 delete "$f"; done
    verified A || return 1
    expect 0 aged 3d $SBH prune "$SBCLOUD_NAME" --apply && verified A || return 1
  done
}
itemrz4() { # (#1292 Codex) letting a lease go never takes the next holder's: a prune paused while it lets its lease go, which has
            # expired meanwhile and was taken over, leaves the new holder's, and a third one is refused. One let go is free at once
  needhooks || return 1
  local a="$PWD/pause-rz4a" b="$PWD/pause-rz4b" p1 p2 rc
  rm -f "$a".* "$b".*
  SBCLOUD_TEST_PAUSE_IN_LEASE_RELEASE="$a" $SBH prune "$SBCLOUD_NAME" --apply > p1.out 2>&1 & p1=$!
  waitpause "$a" $p1 || { kill $p1 2> /dev/null; wait $p1; fail "the first prune never let its lease go"; return 1; }
  SBCLOUD_TEST_PAUSE_AFTER_PLAN="$b" aged 7h $SBH prune "$SBCLOUD_NAME" --apply > p2.out 2>&1 & p2=$!
  waitpause "$b" $p2 || { touch "$a.go"; kill $p2 2> /dev/null; wait $p1 $p2; fail "the second prune didn't take the lease over: $(tail -n 2 p2.out)"; return 1; }
  s3 get prune.lock > second.lock; touch "$a.go"; wait $p1; rc=$?
  [ $rc = 0 ] || { touch "$b.go"; wait $p2; fail "the first prune exited $rc"; return 1; }
  cmp -s second.lock <(s3 get prune.lock 2> /dev/null) || { touch "$b.go"; wait $p2; fail "the first prune took the second one's lease away"; return 1; }
  $B --json prune "$SBCLOUD_NAME" --apply > p3.json 2> /dev/null; rc=$?
  touch "$b.go"; wait $p2 || { fail "the second prune failed: $(tail -n 2 p2.out)"; return 1; }
  [ $rc = 1 ] && [ "$(jget p3.json error)" = lease-held ] || { fail "a third prune beside the second one exited $rc"; return 1; }
  # (marked, never deleted: a delete sent after the check of whose it is could take the next holder's)
  letgo || { fail "the second prune didn't mark its lease released: $(s3 get prune.lock 2>&1 | head -c 200)"; return 1; }
  expect 0 $B prune "$SBCLOUD_NAME" --apply && expect 0 $B repair-head --apply && expect 0 $B prune "$SBCLOUD_NAME" --apply && letgo || { fail "a lease let go isn't free"; return 1; }
}
itemrz5() { # (#1292 Codex) base:DIR of a version that a forget removed is refused, though this machine's cache still has it: its file is
            # gone and its id is off the forgotten list
  needhooks || return 1
  local s; s=$(headsnap) && expect 0 $B pull --to Q || return 1
  pushes 2 && expect 0 $B cat d/k --rev base:Q || return 1
  expect 0 aged 31d $SBH forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  s3 get "repo/snapshots/$s" > /dev/null 2>&1 && { fail "the version is still stored"; return 1; }
  ! s3 get forgotten.json | grep -q "\"id\":\"$s\"" || { fail "its id is still on the forgotten list, so this shows nothing"; return 1; }
  $B cat d/k --rev base:Q > cat.out 2> cat.err; local rc=$?
  [ $rc = 1 ] && [ ! -s cat.out ] || { fail "a removed version was read by base: (exit $rc)"; return 1; }
  for r in "$s" HEAD~1; do $B cat d/k --rev "$r" > cat.out 2>&1 && { fail "a removed version was read by $r"; return 1; }; done
  expect 0 $B cat d/k --rev HEAD
}
itemrz6() { # (#1292 Codex) a squash whose snapshot file the bucket keeps: every prune after it repacks with no unused space tolerated,
            # until the file is gone and with it the bytes that only it needed, also from a pack that HEAD needs too
  needhooks || return 1
  local n; purge() { s3 get forgotten.json | python3 -c 'import json,sys; print(json.load(sys.stdin).get("purge", False))'; }
  head -c 100000 /dev/urandom > A/keep && head -c 100000 /dev/urandom > A/drop && expect 0 $B push A && rm A/drop && expect 0 $B push A || return 1
  expect 0 env SBCLOUD_TEST_REFUSE_DELETE=snapshots SBCLOUD_TEST_SERVER_CLOCK_SHIFT=4d $SBH --json squash "$SBCLOUD_NAME" --prune --apply || return 1
  [ "$(python3 -c 'import json; print(len(json.load(open("out.txt"))["snapshot_files_refused"]))')" -ge 1 ] || { fail "no snapshot file was refused"; return 1; }
  [ "$(purge)" = True ] || { fail "the squash's purge is done while a dropped version is still stored"; return 1; }
  for n in 8d 12d 16d; do expect 0 aged $n $SBH --json prune "$SBCLOUD_NAME" --max-unused unlimited --apply || return 1; done
  [ "$(jget out.txt repository_bytes)" -lt 170000 ] || { fail "the dropped bytes are still stored: $(jget out.txt repository_bytes) bytes"; return 1; }
  [ "$(purge)" = False ] || { fail "the purge never ends"; return 1; }
  verified A
}
itemrz7() { # (#1292 Codex) repository_bytes of a prune --reclaim is what is stored after the reclaim
  needhooks || return 1
  local o n; o=$(orphan_push) && [ -n "$o" ] || { fail "the stopped push left no index file"; return 1; }
  expect 0 aged 4d $SBH --json prune "$SBCLOUD_NAME" --reclaim --apply || return 1
  [ "$(jget out.txt reclaim.index_files_deleted)" -ge 1 ] || { fail "nothing was reclaimed"; return 1; }
  n=$(s3 list repo/ | awk '{s += $2} END {print s}')
  [ "$(jget out.txt repository_bytes)" = "$n" ] || { fail "repository_bytes is $(jget out.txt repository_bytes), stored are $n"; return 1; }
}
itemrz8() { # (#1292 Codex) a forget whose only version to forget became a folder's base meanwhile says nothing of a removal
  needhooks || return 1
  local hq="$PWD/pause-rz8" pid
  pushes 1 || return 1; rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_PLAN="$hq" $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --apply > fg.json 2> fg.err & pid=$!
  waitpause "$hq" $pid || { kill $pid 2> /dev/null; wait $pid; fail "the forget never reached its pause"; return 1; }
  $B pull --rev HEAD~1 --to Q > pl.out 2>&1 || { touch "$hq.go"; wait $pid; fail "the pull of HEAD~1 failed"; return 1; }
  touch "$hq.go"; wait $pid || { fail "the forget failed: $(tail -n 2 fg.err)"; return 1; }
  python3 -c 'import json,sys; v=json.load(open("fg.json")); sys.exit(len(v["rescued"]) != 1 or "removal" in v)' || { fail "it says that something was removed: $(jget fg.json removal)"; return 1; }
  [ "$(logids | wc -w)" = 2 ]
}
itemrz9() { # a forget killed while it deletes snapshot files: HEAD verifies and pulls byte for byte, history shows no version that
            # was forgotten, and once the lease is gone a later one deletes the rest
  needhooks || return 1
  local hq="$PWD/pause-rz9" pid head n
  pushes 4 || return 1; head=$(headsnap); rm -f "$hq".*
  SBCLOUD_TEST_PAUSE_AFTER_FIRST_SNAPSHOT_DELETE="$hq" $SBH --json forget "$SBCLOUD_NAME" --keep-last 1 --apply > fg.json 2> fg.err & pid=$!
  waitpause "$hq" $pid || { kill $pid 2> /dev/null; wait $pid; fail "the forget never deleted a snapshot file"; return 1; }
  kill -9 $pid; wait $pid 2> /dev/null
  n=$(s3 list repo/snapshots/ | wc -l); [ "$n" -gt 1 ] || { fail "nothing was left to delete"; return 1; }
  verified A && [ "$(logids)" = "$head" ] || { fail "after the kill, log shows $(logids)"; return 1; }
  expect 1 $B --json forget "$SBCLOUD_NAME" --keep-last 1 --apply && [ "$(jget out.txt error)" = lease-held ] || { fail "the killed one's lease isn't held"; return 1; }
  # (without the hub's key an earlier run's list counts only once the versions are 7 days old)
  s3 delete prune.lock && expect 0 aged 10d $SBH forget "$SBCLOUD_NAME" --keep-last 1 --prune --apply || return 1
  [ "$(s3 list repo/snapshots/ | wc -l)" = 1 ] || { fail "the next forget left $(s3 list repo/snapshots/ | wc -l) snapshot files"; return 1; }
  verified A
}

itemrz10() { # (#1292) a squash whose prune can't delete an index file it replaced: that file still names a pack with dropped bytes, so
             # the purge isn't done until they are gone
  needhooks || return 1
  local n; purge() { s3 get forgotten.json | python3 -c 'import json,sys; print(json.load(sys.stdin).get("purge", False))'; }
  head -c 100000 /dev/urandom > A/keep && head -c 100000 /dev/urandom > A/drop && expect 0 $B push A && rm A/drop && expect 0 $B push A || return 1
  expect 0 env SBCLOUD_TEST_REFUSE_DELETE=index SBCLOUD_TEST_SERVER_CLOCK_SHIFT=4d $SBH --json squash "$SBCLOUD_NAME" --prune --apply || return 1
  [ "$(jget out.txt prune_result.index_files_kept.refused)" -ge 1 ] || { fail "no index file was refused"; return 1; }
  [ "$(purge)" = True ] || { fail "the purge is done while an index file it replaced is stored"; return 1; }
  for n in 8d 12d 16d; do expect 0 aged $n $SBH --json prune "$SBCLOUD_NAME" --max-unused unlimited --reclaim --apply || return 1; echo "(rz10) $n: $(jget out.txt repository_bytes) bytes, purge $(purge)"; done
  [ "$(jget out.txt repository_bytes)" -lt 170000 ] && [ "$(purge)" = False ] || { fail "the dropped bytes are still stored, or the purge never ends"; return 1; }
  verified A
}
itemrz11() { # (#1292) REV~N never leaves the volume for this machine's cache: a version left by a push that lost the race keeps its
             # own parent's id, which a forget removed; nothing shows that parent any more
  needhooks || return 1
  local hq="$PWD/pause-rz11" pid old lost
  echo removed-text > A/x && expect 0 $B push A && old=$(headsnap) && expect 0 $B pull --to Q || return 1
  snaps() { s3 list repo/snapshots/ | awk '{print $1}' | sed 's#.*/##' | sort; }
  snaps > sn0.txt; echo lost > Q/x; rm -f "$hq".*; SBCLOUD_TEST_PAUSE_BEFORE_HEAD="$hq" $SBH push Q > lost.out 2>&1 & pid=$!
  waitpause "$hq" $pid || { kill $pid 2> /dev/null; wait $pid; fail "the losing push never reached HEAD"; return 1; }
  lost=$(comm -13 sn0.txt <(snaps)); echo won > A/x; expect 0 $B push A || { touch "$hq.go"; wait $pid; return 1; }
  touch "$hq.go"; wait $pid && { fail "the losing push won"; return 1; }
  [ "$(echo "$lost" | wc -w)" = 1 ] || { fail "the losing push left '$lost'"; return 1; }
  expect 0 $B cat x --rev "$lost~1" && grep -q removed-text out.txt || { fail "the control: its parent isn't readable"; return 1; }
  # (Q's record would keep the parent)
  local f; for f in $(s3 list bases/ | awk '{print $1}'); do s3 get "$f" | grep -q "\"base\":\"$old\"" && s3 delete "$f"; done
  expect 0 aged 5d $SBH forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
  s3 get "repo/snapshots/$old" > /dev/null 2>&1 && { fail "the parent is still stored, so this shows nothing"; return 1; }
  s3 get "repo/snapshots/$lost" > /dev/null 2>&1 || { fail "the losing push's version is gone, so this shows nothing"; return 1; }
  $B cat x --rev "$lost~1" > cat.out 2> cat.err && { fail "a removed version was read: $(cat cat.out)"; return 1; }
  grep -q "history is shorter" cat.err || { fail "$(tail -n 1 cat.err)"; return 1; }
}

# held STEP WAIT ID OPTIONS...: V's push --last-save ID, which hangs at that step (hooks build), with --disk-wait WAIT. Its exit code is in rc, its seconds in took.
# It counts as ended when its outputs are at their end
held() { local step=$1 wait=$2 id=$3 t0; shift 3; t0=$(date +%s); { { SBCLOUD_TEST_STEP="hang@$step" v push V --last-save "$id" --disk-wait "$wait" "$@"; echo $? > rc.txt; } | cat > out.txt; } 2>&1 | cat > err.txt; rc=$(cat rc.txt); took=$(( $(date +%s) - t0 )); }
# (nobody else pushes: whether HEAD has moved since it was at generation $g)
moves() { [ "$(gen_n)" = $((g + 1)) ] && [ "$(headid)" = "$1" ]; }
nomove() { [ "$(gen_n)" = "$g" ] && [ "$(headid)" != "$1" ]; }
itemls16() { # what a push --last-save answers when this machine's disk holds it up, wherever that is: in time, and what is true. Only the first process decides
             # whether HEAD may move, so it doesn't later either. The same when the process that does the push is killed
  needhooks || return 1
  local how again versions g rc took step pid w n id
  new() { note_start push && echo "$RANDOM" > V/new && g=$(gen_n); }
  bad() { cat out.txt err.txt; fail "$1: exit $rc after $took s, generation $g, then $(gen_n)"; }
  # before HEAD: the note (its room taken, or itself), what is looked at once the files are read, and just when all is ready for HEAD
  # (an id of this run's own, since its processes are looked for by it)
  for step in reserve read note ask; do
    id=late-$step-$$; new && held $step 2 $id --json
    [ "$rc" = 1 ] && [ "$(jget out.txt error)" = not-on-disk ] && grep -q "HEAD isn't moved" err.txt && [ $took -ge 4 ] && [ $took -lt 15 ] && nomove $id && sleep 2 && nomove $id && [ -z "$(pgrep -f "last-save $id")" ] || { bad "$step"; return 1; }
    expect 0 v push V && [ "$(gen_n)" = $((g + 1)) ] && expect 0 v sync V || { fail "$step: the push after it"; return 1; }
  done
  # (the limit is over, and the process that does the push is back from the disk and asks before it can be killed: there is no yes any more)
  rm -f kill.*; new && { SBCLOUD_TEST_PAUSE_BEFORE_KILL=$PWD/kill held ask:7 2 late-yes --json & pid=$!; waitpause "$PWD/kill" $pid && sleep 5; n=$(gen_n); touch kill.go; wait $pid; rc=$(cat rc.txt) took=0; }
  [ "$n" = "$g" ] && [ "$rc" = 1 ] && [ "$(jget out.txt error)" = not-on-disk ] && nomove late-yes && expect 0 v push V || { bad "a question after the limit"; return 1; }
  # (the time that HEAD itself takes doesn't count)
  new && held "move HEAD:8" 2 slow-head --json; [ "$rc" = 0 ] && [ $took -ge 8 ] && moves slow-head && [ -z "$(jget out.txt not_recorded)" ] && [ "$(v_base)" = "$(headsnap)" ] || { bad "a slow HEAD"; return 1; }
  # (nor what the reading and the upload take, between the note's room and the note)
  rm -f slow.*; new && { SBCLOUD_TEST_PAUSE_AFTER_BACKUP=$PWD/slow held none 2 slow-read --json & pid=$!; waitpause "$PWD/slow" $pid && sleep 8; touch slow.go; wait $pid; rc=$(cat rc.txt) took=8; }
  [ "$rc" = 0 ] && moves slow-read && [ -z "$(jget out.txt not_recorded)" ] && [ "$(v_base)" = "$(headsnap)" ] || { bad "a slow upload"; return 1; }
  # after HEAD: the record, in both outputs
  new && held record 2 late-record --json; [ "$rc" = 0 ] && [ $took -lt 15 ] && moves late-record && notrec && [ "$(jget out.txt head.snapshot)" = "$(headsnap)" ] && [ "$(wc -l < out.txt)" = 1 ] && [ "$(jget out.txt restarted_since_mark)" = "" ] || { bad "the record"; return 1; }
  new && held record 2 late-plain; [ "$rc" = 0 ] && moves late-plain && grep -q "^pushed .*V: HEAD is $(headsnap | cut -c1-8)" out.txt && grep -q "isn't recorded" err.txt || { bad "the record, without --json"; return 1; }
  # (nothing new to push, and no record; a marked folder after another start, with --force)
  new && expect 0 v push V && rm h/.sb-cloud/"$SBCLOUD_NAME".json && g=$(gen_n) && held record 2 late-same --json --force; [ "$rc" = 0 ] && nomove late-same && [ "$(jget out.txt unchanged)" = True ] && notrec || { bad "nothing new"; return 1; }
  marked && n=$(headsnap) && g=$(gen_n) && echo m > V/m && anew s2 held pushed 2 late-mark --json --force; [ "$rc" = 0 ] && moves late-mark && notrec && [ "$(jget out.txt restarted_since_mark.head_before)" = "$n" ] && ! unmarked || { bad "a marked folder"; return 1; }
  # the process that does the push is killed: before HEAD, while HEAD is asked for, after it. And the first one: then the other ends too, and HEAD stays
  for step in note "move HEAD" record first; do
    new; id=killed-${step%% *}; n=$step; [ "$step" != first ] || n="move HEAD:4"
    SBCLOUD_TEST_STEP="hang@$n" HOME="$PWD/h" $SBH --json push V --last-save "$id" --disk-wait 60 > out.txt 2> err.txt & pid=$!
    for w in $(seq 600); do grep -q "test: hang" err.txt && break; sleep 0.1; done; w=$(pgrep -P $pid); [ -n "$w" ] || { fail "$step: no second process"; return 1; }
    took=0; if [ "$step" = first ]; then kill -9 $pid; else kill -9 $w; fi; wait $pid 2> /dev/null; rc=$?
    case $step in
      note) [ $rc = 1 ] && [ "$(jget out.txt error)" = ended ] && grep -q "HEAD isn't moved" err.txt && nomove "$id";;
      "move HEAD") [ $rc = 1 ] && [ "$(jget out.txt error)" = head-unknown ] && [ "$(jget out.txt last_save)" = "$id" ] && grep -q "isn't known" err.txt && nomove "$id";;
      record) [ $rc = 0 ] && notrec && moves "$id";;
      first) sleep 6; [ $rc = 137 ] && ! kill -0 $w 2> /dev/null && nomove "$id";;
    esac || { bad "$step, killed"; return 1; }
  done
}
itemls17() { # the same on a real disk that stops answering once the version is stored: V and ~/.sb-cloud on it, only one of them, only the other. The command ends in time, though
             # the process that waits for the disk can't. (A device of its own: needs sudo, losetup and dmsetup)
  needhooks || return 1
  sudo -n dmsetup version > /dev/null 2>&1 && sudo -n losetup -f > /dev/null 2>&1 || { echo "(ls17) needs sudo, losetup and dmsetup: skipped"; return 77; }
  local on
  for on in both state folder; do one_hangs $on || return 1; done
}
one_hangs() { # ON [WHEN]: the disk of V and ~/.sb-cloud (both), or of one of them, hangs once the version is stored; WHEN: yes..., when HEAD may be moved; upload8, once the version
              # is stored and 8 s before the push goes on, with something on its way to that disk; same, as upload8 with a folder that has nothing new
  local on=$1 n=ls17-$$-$1${2:-} l z d=$PWD/disk-$1${2:-} vd pid t0 took rc g ok=0 at=BEFORE_HEAD moved=1 want=0
  case ${2:-} in yes*) at=AFTER_YES;; same) at=AFTER_BACKUP moved=0;; *) [ $on != state ] || moved=0 want=1;; esac
  mkdir "$d" "$d/m" "$d/ok"; truncate -s 60M "$d/img"; l=$(sudo -n losetup -f --show "$d/img") && z=$(sudo -n blockdev --getsz "$l") && echo "0 $z linear $l 0" | sudo -n dmsetup create "$n" \
    && sudo -n mkfs.ext4 -q -E root_owner="$(id -u):$(id -g)" "/dev/mapper/$n" && sudo -n mount "/dev/mapper/$n" "$d/m" || { fail "no such disk"; return 1; }
  vd=$d/m; [ $on != state ] || vd=$d/ok
  local home=$d/m/h; [ $on != folder ] || home=$d/ok/h
  mkdir -m 700 "$home"; mkdir "$vd/V"; echo 1 > "$vd/V/one"
  export SBCLOUD_NAME=cf-$STAMP-ls17-$on${2:-}; expect 0 $B init && HOME=$home expect 0 $SBH push "$vd/V"; [ "${2:-}" = same ] || for g in $(seq 200); do head -c 2000 /dev/urandom > "$vd/V/f$g"; done; g=$(gen_n)
  # (its outputs, and another one that it is given besides, are read to the end: the process that is left behind must hold none of them)
  { { HOME=$home env SBCLOUD_TEST_PAUSE_$at=$PWD/p-$on${2:-} $SBH --json push "$vd/V" --last-save real --disk-wait 3 8>&1; echo $? > rc.txt; } | cat > out.txt; } 2>&1 | cat > err.txt & pid=$!
  waitpause "$PWD/p-$on${2:-}" $pid || { fail "$on: never got there"; ok=1; }
  [ $at != AFTER_YES ] || { rm -rf "$home"/.cache/rustic/*/index; sync -f "$home"; sudo -n blockdev --flushbufs "/dev/mapper/$n"; }
  # (nothing of the files there is in memory any more)
  [ "${2:-}" != upload8 ] || find "$home" -type f -exec dd of={} oflag=nocache conv=notrunc,fdatasync count=0 status=none \;
  sudo -n dmsetup suspend --nolockfs --noflush "$n"; case ${2:-} in upload8 | same) echo x > "$d/m/dirty"; sleep 8;; esac; t0=$(date +%s); touch "p-$on${2:-}.go"
  for _ in $(seq 200); do kill -0 $pid 2> /dev/null || break; sleep 0.1; done; took=$(( $(date +%s) - t0 ))
  kill -0 $pid 2> /dev/null && { fail "$on: still there after $took s"; ok=1; }
  cp out.txt "out-$on.txt"
  if [ "${2:-}" = same ]; then nomove real && [ "$(jget out.txt unchanged)" = True ] && notrec && [ "$(jget out.txt head.snapshot)" = "$(headsnap)" ]
  elif [ $moved = 0 ]; then nomove real && [ "$(jget out.txt error)" = not-on-disk ]; else moves real && notrec && [ "$(jget out.txt head.snapshot)" = "$(headsnap)" ] && { [ $at = AFTER_YES ] || [ -n "$(jget out.txt summary)" ]; }; fi || { cat out.txt err.txt; fail "$on: what it says, or HEAD"; ok=1; }
  sudo -n dmsetup resume "$n"; wait $pid; rc=$(cat rc.txt)
  [ $rc = $want ] && sleep 2 && { if [ $moved = 0 ]; then nomove real; else moves real; fi; } || { cat out.txt err.txt; fail "$on: exit $rc, or HEAD once the disk answers"; ok=1; }
  rm -rf got-$on; [ $moved = 1 ] || HOME=$home expect 0 $SBH push "$vd/V" || ok=1
  expect 0 $B pull --to got-$on && [ -z "$(diff -r got-$on "$vd/V")" ] || { fail "$on: HEAD and the folder"; ok=1; }
  sudo -n umount "$d/m"; sudo -n dmsetup remove "$n"; sudo -n losetup -d "$l"
  [ $ok = 0 ] && echo "($([ -z "${2:-}" ] && echo ls17 || echo "ls23, $2")) $on: exit $rc after $took s"; return $ok
}
itemls23() { # as ls17, but the disk of ~/.sb-cloud, or both, stop answering when HEAD may be moved, and the cache there lacks index files: HEAD moves, also when it was only written anew before
  needhooks || return 1
  sudo -n dmsetup version > /dev/null 2>&1 && sudo -n losetup -f > /dev/null 2>&1 || { echo "(ls23) needs sudo, losetup and dmsetup: skipped"; return 77; }
  local on
  for on in both state; do one_hangs $on yes && SBCLOUD_TEST_INDEX_ONLY_REWRITE=once one_hangs $on yes2 || return 1; done
}
itemls24() { # and it hangs a while before the push goes on, once the version is stored: every read there, and the listing of a folder, can wait then. With a folder that has nothing new, too
  needhooks || return 1
  sudo -n dmsetup version > /dev/null 2>&1 && sudo -n losetup -f > /dev/null 2>&1 || { echo "(ls24) needs sudo, losetup and dmsetup: skipped"; return 77; }
  local on
  for on in both state; do one_hangs $on upload8 && one_hangs $on same || return 1; done
}
itemls18() { # a marked folder has files that may be nowhere else, and no record: no pull --delete reaches it, from any volume, into it, or a folder above or below it, wherever it is
             # by now. A folder beside it is pulled as ever
  needhooks || return 1
  local how again versions n=$SBCLOUD_NAME t m kind; mkdir -m 700 h; mkdir A/d/e; echo e > A/d/e/f; expect 0 $B push A || return 1
  # (P/V, marked by a push that its disk didn't confirm, with a file that was never pushed)
  mk() { rm -rf P W Q h/.sb-cloud; mkdir -p P/V/sub Q; echo 1 > P/V/one; echo 1 > P/V/sub/f; export SBCLOUD_NAME=$n; [ "$1" = same ] || { export SBCLOUD_NAME=$n-$1; $B init > /dev/null 2>&1; }
    SBCLOUD_TEST_FAIL_SYNCFS=5 expect 1 v push P/V --force && expect 0 v push P/V --force && echo unsaved > P/V/sub/unsaved && expect 0 $B push A --force && m=$(themark) && ! unmarked; export SBCLOUD_NAME=$n; }
  no() { local want=$1; shift; expect 1 v "$@" && grep -q "$want" err.txt && [ -n "$(find P W -name unsaved 2> /dev/null)" ] || { cat out.txt err.txt; fail "$kind: $*"; return 1; }; }
  for kind in other same; do
    mk $kind || { cat err.txt; fail "$kind: no marked folder"; return 1; }
    [ $kind = same ] || { no "$PWD/P/V was synced with the volume $n-other" pull --to P/V --delete || return 1; }
    for t in "pull --to P --delete" "pull d --to P --delete" "pull --to P --delete --plan" "pull --to P/V/sub --delete" "pull d --to P/V/sub --delete"; do no "$PWD/P/V was synced with the volume" $t || return 1; done
    # beside it, and without --delete elsewhere
    echo x > Q/x; expect 0 v pull --to Q && echo gone > Q/gone && expect 0 v sync Q && rm A/x && { expect 0 $B sync A; } && expect 0 v pull --to Q --delete && [ ! -e Q/x ] && echo AAAA > A/x && expect 0 $B push A || { cat err.txt; fail "$kind: the folder beside it"; return 1; }
    # moved: to the target itself, above it, below it; and gone for good
    mkdir W && mv P/V W/x
    no "$PWD/W/x was synced" pull --to W/x --delete && no "$PWD/W/x was synced" pull --to W/x/sub --delete && no "$PWD/W/x was synced" pull --to W --delete && mkdir -p W/a/b && mv W/x W/a/b/x && no "$PWD/W/a/b/x was synced" pull --to W --delete && mv W/a/b/x W/x && rm -r W/a || return 1
    cp -a W/x keep; rm -rf W/x; mkdir -p W/y; echo y > W/y/y; expect 0 v pull --to W --delete && [ ! -e W/y/y ] || { cat err.txt; fail "$kind: the marked folder is gone"; return 1; }
    # another folder at its path: refused, with the ways out, and one of them
    mkdir P/V; echo z > P/V/z; expect 1 v pull --to P --delete && grep -q "Another folder is at that path now" err.txt && grep -qF "$m" err.txt && [ -f P/V/z ] || { cat err.txt; fail "$kind: another folder at its path"; return 1; }
    [ $kind = same ] || export SBCLOUD_NAME=$n-other; expect 0 v pull --to P/V && unmarked && export SBCLOUD_NAME=$n || { cat err.txt; fail "$kind: a pull there"; return 1; }
    rm -rf P/V keep; expect 0 v pull --to P --delete || { cat err.txt; fail "$kind: and then"; return 1; }
    mk $kind && rm -rf P/V && echo p > P/p && expect 0 v pull --to P --delete && [ ! -e P/p ] || { cat err.txt; fail "$kind: gone for good, a pull above it"; return 1; }
    # a mark that can't be used says nothing of where its folder is
    mk $kind || return 1; echo q > Q/q; for t in damaged unreadable; do
      case $t in damaged) printf x >> "$m";; *) [ "$(id -u)" != 0 ] || continue; chmod 000 "$m";; esac
      expect 1 v pull --to Q --delete && grep -qF "$m" err.txt && [ -f Q/q ] || { chmod 600 "$m"; cat err.txt; fail "$kind: a mark that is $t"; return 1; }
    done; chmod 600 "$m"; expect 0 v pull --to Q && rm "$m" && expect 0 v pull --to Q --delete && [ ! -e Q/q ] || { cat err.txt; fail "$kind: without that mark"; return 1; }
  done
  # the volume's own mark at the target counts where its folder is now, too: in the target, or the target in it. Beside it: pulled as ever
  kind=own
  mk same && mv P/V W && mkdir P/V && mv W P/V/old && no "$PWD/P/V/old was synced" pull --to P/V --delete && no "$PWD/P/V/old was synced" pull --to P/V --delete --plan || return 1
  mk same && mv P/V W && rm -r P && mv W P && mkdir P/V && echo x > P/V/stray && no "$PWD/P was synced" pull --to P/V --delete && [ -f P/V/stray ] || return 1
  mk same && mv P/V W && mkdir P/V && echo x > P/V/stray && expect 0 v pull --to P/V --delete && [ ! -e P/V/stray ] && [ -f W/sub/unsaved ] || { cat out.txt err.txt; fail "the marked folder is beside the target"; return 1; }
}
itemls19() { # a folder that should be marked, and the mark can't be written: a warning, and not_marked in the answer. Not in any other answer
  needhooks || return 1
  local how again versions t cmd f
  t=$SBCLOUD_NAME.$(printf %s "$PWD/V" | python3 -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:32])').tmp
  for cmd in "sync V" "push V" "pull --to V" "push V --last-save nm --disk-wait 20"; do
    note_start push; case $cmd in pull*|sync*) echo more >> A/x; expect 0 $B push A;; esac; mkdir "h/.sb-cloud/$t"
    SBCLOUD_TEST_FAIL_SYNCFS=5 v --json $cmd > out.txt 2> err.txt; f=$?; case $cmd in *last-save*) [ $f = 0 ] && notrec;; *) [ $f = 1 ] && [ "$(jget out.txt error)" = not-on-disk ];; esac && unmarked && [ "$(jget out.txt not_marked)" = True ] \
      && [ "$(grep -c "couldn't be noted in ~/.sb-cloud" err.txt)" = 1 ] || { cat out.txt err.txt; ls h/.sb-cloud; fail "$cmd: exit $f"; return 1; }
    rmdir "h/.sb-cloud/$t" || return 1
  done
  marked && goeson && [ -z "$(jget out.txt not_marked)" ] || { cat out.txt; fail "a mark that is there"; return 1; }
}
itemls20() { # one limit for all that waits for a disk: what the note's room took is gone for the question to the folder's disk, and that one leaves a fifth for what follows it
  needhooks || return 1
  local how again versions g rc took
  # one WAIT STEP:SECONDS SECONDS:ERRNO ID: the step that takes long, and when and how the folder's disk answers. HEAD has moved
  one() { note_start push && echo "$RANDOM" > V/new && g=$(gen_n) && SBCLOUD_TEST_HANG_SYNCFS=$3 held "$2" "$1" "$4" --json; [ "$rc" = 0 ] && moves "$4"; }
  is() { cat out.txt err.txt; fail "$1: exit $rc after $took s, generation $g, then $(gen_n)"; }
  # the note's room takes most of it, or nearly all, and the folder's disk never answers
  one 8 reserve:5 60:0 room-5 && notrec && [ $took -le 9 ] && unmarked && unnoted || { is "5 of 8 seconds are gone"; return 1; }
  one 8 reserve:7 60:0 room-7 && notrec && [ $took -le 9 ] && unmarked && unnoted || { is "7 of 8 seconds are gone"; return 1; }
  # the disk answers just in time, with a yes or with an error, and the note, or the mark, takes long, but not longer than what is left
  one 10 note:3 7:0 late-yes && [ -z "$(jget out.txt not_recorded)" ] && [ "$(v_base)" = "$(headsnap)" ] && [ $took -ge 10 ] && unnoted && unmarked || { is "a late yes, and a slow note"; return 1; }
  one 10 mark:3 7:5 late-no && notrec && [ $took -ge 10 ] && ! unmarked && unnoted || { is "a late error, and a slow mark"; return 1; }
  # it answers when only what is kept for the rest is left: that is no answer any more, and nothing is written
  one 10 note:5 9:0 later-yes && notrec && [ $took -le 11 ] && unmarked && unnoted || { is "a yes that is too late"; return 1; }
  one 10 mark:5 9:5 later-no && notrec && unmarked && unnoted || { is "an error that is too late"; return 1; }
}
itemls25() { # a storage that is slow, and a disk that is all right: no answer speaks of the disk. For a push, and one with nothing new
  needhooks || return 1
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "(ls25) needs a local S3 server: skipped"; return 0; }
  local how again versions g rc took kind want
  for kind in new same; do
    note_start push && expect 0 v push V && g=$(gen_n) || return 1; want=$(headid); [ $kind = same ] || { echo "$RANDOM" > V/new; want=slow-new; }
    dropper -1 o 0 || return 1; SBCLOUD_CREDS=$PWD/drop.creds held none 1 slow-$kind --json; kill $DROPPER; wait $DROPPER 2> /dev/null
    [ "$rc" = 0 ] && [ $took -ge 10 ] && [ "$(headid)" = "$want" ] && [ -z "$(jget out.txt not_recorded)" ] && [ "$(v_base)" = "$(headsnap)" ] && [ "$(jget out.txt unchanged)" = "$([ $kind = new ] || echo True)" ] || { cat out.txt err.txt dropper.seen; fail "$kind: exit $rc after $took s"; return 1; }
  done
}
itemls26() { # only the answer to the write of HEAD itself says what came of it, and the write is sent once: a read of HEAD that found none before it, or a write that lost to a prune's, says
             # nothing. And that HEAD has moved is known at once, not only when the push is done
  needhooks || return 1
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "(ls26) needs a local S3 server: skipped"; return 0; }
  local how again versions g rc took kind
  new() { note_start push && echo "$RANDOM" > V/new && g=$(gen_n); }
  bad() { cat out.txt err.txt dropper.seen; fail "$1: exit $rc after $took s"; return 1; }
  unknown() { [ "$rc" = 1 ] && [ "$(jget out.txt error)" = head-unknown ] && [ "$(jget out.txt last_save)" = "$1" ]; }
  # through ID KIND SKIP
  through() { dropper 1 $2 $3 || return 1; SBCLOUD_CREDS=$PWD/drop.creds held none 9 "$1" --json; kill $DROPPER; wait $DROPPER 2> /dev/null; }
  writes() { [ "$(grep "^w" dropper.seen | tr '\n' ' ')" = "$1" ]; }
  # no answer, or 503: one write was sent
  for kind in w v a; do new && through once-$kind $kind 0; unknown once-$kind && writes "w dropped " || bad "$kind" || return 1; done
  # (the first write here is the prune's. A push that goes on from an unfinished one isn't tried again, so one is finished first)
  new && expect 0 v push V && echo again > V/again && g=$(gen_n) && SBCLOUD_TEST_INDEX_ONLY_REWRITE=once through again w 2; unknown again && writes "w relayed w relayed w dropped " && nomove again || bad "the second write" || return 1
  # HEAD has moved, and the process that did it ends before it has said so; and it says so before anything else
  new && SBCLOUD_TEST_HEAD_SECONDS=3 held "HEAD moved" 2 unsaid --json; unknown unsaid && moves unsaid || bad "moved, and not said" || return 1
  new && SBCLOUD_TEST_HEAD_SECONDS=9 held register 2 said --json; [ "$rc" = 0 ] && moves said && notrec || bad "moved, and said" || return 1
  # a volume without a HEAD
  note_start first && through none w 0; unknown none && writes "w dropped " || bad "no HEAD yet" || return 1
}
itemls27() { # what the start of a push read of a folder's mark is what counts, also when the disk hangs later: the mark is as it was, and so is what the answer says of it
  needhooks || return 1
  local how again versions g rc took m n
  for n in "" s2; do
    marked && echo m > V/m && m=$(md5sum "$(themark)") && was=$(headsnap) && g=$(gen_n) || return 1
    SBCLOUD_TEST_HANG_SYNCFS=1 ${n:+anew $n} held none 2 late-mark --json --force
    [ "$rc" = 0 ] && moves late-mark && notrec && [ "$(md5sum "$(themark)")" = "$m" ] && [ "$(jget out.txt restarted_since_mark.head_before)" = "$([ -z "$n" ] || echo "$was")" ] || { cat out.txt err.txt; fail "start '$n': exit $rc after $took s"; return 1; }
    # (as after any such push: the folder is still marked, by the start of the machine that it was)
    expect 1 v sync V && expect 1 anew s3 v --json push V && [ "$(jget out.txt error)" = not-on-disk ] && [ "$(md5sum "$(themark)")" = "$m" ] || { cat out.txt err.txt; fail "start '$n': the push after it"; return 1; }
  done
}
itemls21() { # from the yes until it is known what came of HEAD nothing touches ~/.sb-cloud or the cache, whose disk may hang by then: with a cache that lacks index files, when HEAD
             # was only written anew meanwhile, and when packs of a stopped push are used, whose index file is read again
  needhooks || return 1
  local how again versions kind pid new
  for kind in plain rewritten resumed; do
    rm -f yes.*; note_start push && echo "$kind $RANDOM" > V/new || return 1; new=
    [ $kind != resumed ] || { head -c 300000 /dev/urandom > V/big; SBCLOUD_TEST_STEP=stop@note v push V > nt.out 2> nt.err; grep -q "stop at the step note" nt.err || { cat nt.err; fail "no stopped push"; return 1; }; echo more > V/more; }
    [ $kind != rewritten ] || new=once
    HOME="$PWD/h" SBCLOUD_TRACE=1 ${new:+env SBCLOUD_TEST_INDEX_ONLY_REWRITE=$new} env SBCLOUD_TEST_PAUSE_AFTER_YES="$PWD/yes" strace -f -y -s 100 -e trace=%file,%desc -o st.txt $SBH --json push V --last-save yes-$kind --disk-wait 60 > out.txt 2> err.txt & pid=$!
    waitpause "$PWD/yes" $pid; find h cache -path "*index*" -type f -delete; touch yes.go; wait $pid || { cat out.txt err.txt; fail "$kind"; return 1; }
    [ "$(headid)" = yes-$kind ] && [ "$(jget out.txt head_retries)" = "$([ $kind = rewritten ] && echo 1 || echo 0)" ] && { [ $kind != resumed ] || [ "$(jget out.txt resumed.packs)" -gt 0 ]; } || { cat out.txt; fail "$kind: not what it should show"; return 1; }
    python3 -I - "$PWD" <<'PY' || { fail "$kind: a local file is touched before it is known what came of HEAD"; return 1; }
import re, sys
here = sys.argv[1]; on = False; seen = 0
for l in open("st.txt", errors="replace"):
    if "write(2" in l and "HEAD may be moved" in l: on = True; seen += 1
    elif "write(2" in l and "it is known what came of HEAD" in l: on = False; seen += 1
    # (nor the system's certificates)
    elif on and re.search(re.escape(here) + "/(h|cache)/|/etc/(ssl|pki)/|/ca-certificates", l): sys.exit(l)
# (each is written twice: by the process that does the push into a pipe, and then by the first one)
sys.exit(0 if seen >= 2 else "the two marks aren't there")
PY
  done
}
itemls22() { # what is said when it isn't known what came of HEAD: within the limit for that, and when the storage doesn't say. A refusal, or an error before HEAD is written, is no such case
  needhooks || return 1
  local how again versions g rc took kind d t
  new() { rm -f yes.* unread; note_start push && echo "$RANDOM" > V/new && g=$(gen_n); }
  bad() { cat out.txt err.txt; fail "$1: exit $rc after $took s, generation $g, then $(gen_n)"; }
  unknown() { [ "$rc" = 1 ] && [ "$(jget out.txt error)" = head-unknown ] && [ "$(jget out.txt last_save)" = "$1" ] && grep -q "ask again some minutes later" err.txt && [ -z "$(jget out.txt credentials_refused)" ]; }
  export SBCLOUD_TEST_HEAD_SECONDS=5
  new && held yes 2 never --json; unknown never && [ $took -ge 5 ] && [ $took -lt 12 ] && nomove never && grep -q "didn't say within" err.txt && sleep 2 && nomove never || { bad "it hangs for good"; return 1; }
  new && held "move HEAD:3" 2 slow --json; [ "$rc" = 0 ] && moves slow && [ -z "$(jget out.txt not_recorded)" ] && [ "$(v_base)" = "$(headsnap)" ] || { bad "a slow one"; return 1; }
  # through a relay: ID N KIND
  through() { dropper $2 $3 0 || return 1; SBCLOUD_CREDS=$PWD/drop.creds held none 9 "$1" --json; }
  if grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS"; then
    # (the write is on its way when the limit ends, and arrives later)
    new && through late 1 t; unknown late && nomove late || { kill $DROPPER; bad "on its way"; return 1; }
    for _ in $(seq 100); do [ "$(headid)" != late ] || break; sleep 0.1; done; d=$DROPPER; moves late || { kill $d; bad "on its way, and never there"; return 1; }; kill $d; wait $d 2> /dev/null
    # (HEAD has moved, and to register the folder's version there takes too long: that isn't this machine's disk)
    new && through reg 1 b; kill $DROPPER; wait $DROPPER 2> /dev/null; [ "$rc" = 0 ] && moves reg && notrec other && [ $took -lt 12 ] && grep -q "the storage didn't answer in time" err.txt || { bad "a slow registration"; return 1; }
    unset SBCLOUD_TEST_HEAD_SECONDS
    for kind in a w f; do
      new && through "$kind" 1 $kind; kill $DROPPER; wait $DROPPER 2> /dev/null; [ "$(grep -c "w dropped" dropper.seen)" = 1 ] || { bad "$kind: no write of HEAD"; return 1; }
      case $kind in a) unknown a && moves a;; w) unknown w && nomove w;; f) [ "$rc" = 1 ] && [ "$(jget out.txt error)" != head-unknown ] && [ -z "$(jget out.txt last_save)" ] && [ -n "$(jget out.txt credentials_refused)" ] && nomove f;; esac || { bad "a write of HEAD, $kind"; return 1; }
      expect 0 v push V || { cat err.txt; fail "$kind: the push after it"; return 1; }
    done
  else echo "(ls22) in part: the relay needs a local S3 server"; fi
  unset SBCLOUD_TEST_HEAD_SECONDS
  # an error of the checks before it; the same when the disk then holds the push up on its way out
  for kind in none room; do
    new && { SBCLOUD_TEST_PAUSE_AFTER_YES=$PWD/yes SBCLOUD_TEST_HEAD_UNREADABLE=$PWD/unread held $kind 2 unread --json & d=$!; waitpause "$PWD/yes" $d; touch unread yes.go; t=$(date +%s); wait $d; took=$(( $(date +%s) - t )); rc=$(cat rc.txt); rm unread; }
    [ "$rc" = 1 ] && [ $took -lt 15 ] && [ "$(jget out.txt error)" = "HEAD: SBCLOUD_TEST_HEAD_UNREADABLE" ] && [ -z "$(jget out.txt last_save)" ] && nomove unread || { bad "a check before it, $kind"; return 1; }
  done
  # emptied while it is read: that is looked at in the volume, without the cache
  new && { SBCLOUD_TEST_PAUSE_BEFORE_BACKUP=$PWD/yes held none 9 emptied --json & d=$!; waitpause "$PWD/yes" $d; find V -mindepth 1 -delete; touch yes.go; wait $d; rc=$(cat rc.txt) took=0; }
  [ "$rc" = 0 ] && moves emptied && [ "$(jget out.txt emptied)" = True ] || { bad "emptied while it is read"; return 1; }
  # a volume's first push that may not publish, being too old, and is then held up by the disk where it takes the note back: the version is named, as without that
  for kind in none undo; do
    rm -f yes.*; note_start first && : > shift && { SBCLOUD_TEST_PAUSE_AFTER_YES=$PWD/yes SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE=$PWD/shift held $kind 2 old --json & d=$!; waitpause "$PWD/yes" $d; echo 100d > shift; touch yes.go; wait $d; rc=$(cat rc.txt) took=0; }
    [ "$rc" = 3 ] && [ "$(jget out.txt stale_reason)" = age ] && [ "$(jget out.txt stored | wc -c)" = 65 ] && [ -z "$(headid 2> /dev/null)" ] && { [ $kind = none ] || grep -q "HEAD isn't moved" err.txt; } || { cat out.txt err.txt; fail "a first push that is refused, $kind: exit $rc"; return 1; }
  done
}

# denier KIND N: a relay in front of the S3 server (DENIER) that answers the Nth request of KIND (r: GET and HEAD, w: the others) and
# all of KIND after it with S3's "AccessDenied". denier.seen has a line for each of these. ALSO="N REGEX|ANSWER": the Nth request that
# REGEX matches (0: each) gets this other answer, and denier.also has a line for it
denier() { rm -f denier.port denier.seen denier.held denier.also; touch denier.seen denier.also; python3 - "$1" "$2" "$(sed -n 's,^s3_endpoint=http://,,p' "$SBCLOUD_CREDS")" > denier.port 2>/dev/null <<'PYN' &
import http.client, http.server, os, re, socketserver, sys, threading, time
kind, left, up, parent, lock = sys.argv[1], int(sys.argv[2]), sys.argv[3].strip("/"), os.getppid(), threading.Lock()
held = 0
also, _, other = os.environ.get("ALSO", "").partition("|")
nth, _, also = also.partition(" ")
nth = int(nth or 0)
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _r(self):
        global left, nth
        sent = self.rfile.read(int(self.headers.get("content-length") or 0))
        with lock:
            deny = False
            if (self.command in ("GET", "HEAD")) == (kind == "r") and re.search(os.environ.get("WHERE", ""), self.command + " " + self.path):
                left -= 1; deny = left == 0 if os.environ.get("ONLY") else left <= 0
            if deny:
                with open("denier.seen", "a") as f: f.write(self.command + " " + self.path + "\n")
            answer = os.environ.get("ANSWER", "403 AccessDenied")
            if not deny and also and re.search(also, self.command + " " + self.path):
                nth -= 1
                if nth <= 0 and (nth == 0 or os.environ["ALSO"][0] == "0"):
                    deny, answer = True, other
                    with open("denier.also", "a") as f: f.write(self.command + " " + self.path + "\n")
        # (HOLD: each such request waits so long, and denier.held has how many of them were there at that time, this one too)
        if os.environ.get("HOLD") and (self.command in ("GET", "HEAD")) == (kind == "r") and re.search(os.environ.get("WHERE", ""), self.command + " " + self.path):
            global held
            with lock:
                held += 1
                with open("denier.held", "a") as f: f.write("%d %s\n" % (held, self.path))
            time.sleep(float(os.environ["HOLD"]))
            with lock: held -= 1
        if deny and answer == "none":
            self.close_connection = True; return
        if deny and answer != "damaged":
            status, name = answer.split()
            code, heads = int(status), [("Content-Type", "application/xml"), ("Date", self.date_time_string())]
            body = b"" if os.environ.get("BARE") else ("<?xml version=\"1.0\"?><Error><Code>%s</Code><Message>No</Message></Error>" % name).encode()
        else:
            c = http.client.HTTPConnection(up); c.putrequest(self.command, self.path, skip_host=True, skip_accept_encoding=True)
            for k, v in self.headers.items(): c.putheader(k, v)
            c.endheaders(sent); a = c.getresponse(); code, heads, body = a.status, a.getheaders(), a.read(); c.close()
            if deny: body = bytes(b ^ 1 for b in body)
        size = str(len(body))
        self.send_response_only(code)
        for k, v in heads:
            if k.lower() == "content-length" and self.command == "HEAD": size = v
            if k.lower() not in ("content-length", "transfer-encoding", "connection"): self.send_header(k, v)
        self.send_header("Content-Length", size); self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)
    do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = _r
    def log_message(self, *a): pass
class S(socketserver.ThreadingMixIn, http.server.HTTPServer): daemon_threads = True
s = S(("127.0.0.1", 0), H); print(s.server_address[1], flush=True); s.timeout = 1
while os.getppid() == parent: s.handle_request()
PYN
  DENIER=$!; local i; for i in $(seq 300); do [ -s denier.port ] && break; sleep 0.1; done; [ -s denier.port ] || { kill $DENIER; fail "the relay didn't start"; return 1; }
  sed "s,^s3_endpoint=.*,s3_endpoint=http://127.0.0.1:$(cat denier.port)," "$SBCLOUD_CREDS" > deny.creds; chmod 600 deny.creds; }
# refusal: "error|path|credentials_refused" of the answer in lr.json (- where there is none, "yes" for the last)
refusal() { python3 -c 'import json
d = json.load(open("lr.json")); print("|".join([str(d.get("error", "-")).split("\n")[0], str(d.get("path", "-")), "yes" if "credentials_refused" in d else "-"]))'; }
# refused_here PATH COMMAND...: it must end with 1 and say that this machine refused PATH, in --json and on the screen, and nothing of credentials
refused_here() { local p=$1 rc; shift
  $B --json "$@" > lr.json 2> lr.err; rc=$?
  [ $rc = 1 ] && [ "$(refusal)" = "local-refused|$p|-" ] || { tail -n 3 lr.err; fail "$*: exit $rc, $(refusal), wanted $p"; return 1; }
  ! grep -qi "credential.* refused" lr.err || { fail "$* speaks of refused credentials: $(tail -n 2 lr.err)"; return 1; }
  $B "$@" > lr.out 2> lr.err; rc=$?
  [ $rc = 1 ] && cat lr.out lr.err | grep -qF -e "${p##*/}" -e "read: . (permission)" && ! grep -qi "credential.* refused" lr.err || { fail "$* without --json: exit $rc, $(tail -n 2 lr.err)"; return 1; }; }

itemlr1() { stored_refusals 12 "push A"; } # a refusal by the storage is said as credentials_refused, whichever request of a push, a pull or a
itemlr4() { stored_refusals 7 "pull --to R"; } # sync it begins with, reading or writing, and in no case as one by this machine's own system
itemlr5() { stored_refusals 10 "sync C"; }
itemlr9() { # (a plan too, when it is a folder of the version to compare with that can't be read: the library only logs that. With an answer
            # that has no words as well; and one that is no refusal isn't said as one, whatever the folder's name is)
  local XDG_CACHE_HOME # (each time without a cache: the version's folders are read from the storage)
  mkdir -p A/AccessDenied/PermissionDenied; echo 1 > "A/AccessDenied/PermissionDenied/code: \"ExpiredToken\""; expect 0 $B push A || return 1
  export FRESH=1; stored_refusals 5 "push A --plan" || return; BARE=1 stored_refusals 5 "push A --plan" || return; unset FRESH
  [ "$(grep -c "couldn't read all of snapshot" said.txt)" -ge 2 ] || { fail "too few of the version's folders were refused: $(cut -c1-200 said.txt | sort | uniq -c)"; return 1; }
  local n answer seen
  for answer in "404 NoSuchKey" damaged none; do
    seen=0
    for n in 2 3 4 5 6 7 8 9 10 11 12 13 14; do
      echo $n > A/w; rm -rf fresh; export XDG_CACHE_HOME=$PWD/fresh; ONLY=${answer#none} ANSWER=$answer denier r $n || return 1
      SBCLOUD_CREDS=$PWD/deny.creds $SBH --json push A --plan > lr.json 2> lr.err; kill $DENIER; wait $DENIER 2>/dev/null
      ! grep -qi "credential.* refused" lr.err && [ "$(refusal | cut -d'|' -f3)" = - ] || { fail "its read $n ($answer): $(refusal), $(tail -n 2 lr.err)"; return 1; }
      ! grep -q "couldn't read all of snapshot" lr.err || { seen=1; break; }
    done
    [ $seen = 1 ] || { fail "$answer: no folder of the version was such a one: $(tail -n 2 lr.err)"; return 1; }
  done
}
itemlr6() { stored_refusals 8 "rm d/k"; }
itemlr7() { stored_refusals 12 "push A --last-save shut --disk-wait 20"; } # (it reads the volume without a cache, and its answer goes through another process)
# stored_refusals N COMMAND: at least N of them
stored_refusals() {
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "($ITEM) needs a local S3 server: skipped"; return 77; }
  needhooks || return 1
  local least=$1 cmd=$2 kind n rc seen=0 creds=$SBCLOUD_CREDS
  mkdir -p C; rm -f seen.txt
  for kind in r w; do
    for n in 1 2 3 4 5 6 7 8 ${FRESH:+9} 10 ${FRESH:+11 12} 13 17 22 30; do
      [ "$cmd $kind" != "pull --to R w" ] || break # (it writes nothing there)
      [ "$cmd" != "sync C" ] || { rm -rf C; expect 0 $B pull --to C --delete || return 1; }
      echo $kind $n > A/w; echo $kind $n > C/new-$kind-$n; rm -rf R
      [[ "$cmd" = "push A"* ]] || { SBCLOUD_CREDS=$creds $B push A --force > /dev/null 2>&1 || { fail "a push between"; return 1; }; }
      denier $kind $n || return 1; [ -z "${FRESH:-}" ] || { rm -rf fresh; export XDG_CACHE_HOME=$PWD/fresh; }
      SBCLOUD_CREDS=$PWD/deny.creds $SBH --json $cmd > lr.json 2> lr.err; rc=$?
      kill $DENIER; wait $DENIER 2>/dev/null
      [ -s denier.seen ] || { [ $rc = 0 ] || [[ "$cmd" = "push A"* ]] || { fail "$cmd, nothing refused: exit $rc, $(tail -n 2 lr.err)"; return 1; }; break; }
      echo "$cmd $kind $n: exit $rc $(refusal) $(grep -c . denier.seen)" >> seen.txt; cat lr.err >> said.txt
      # (all is done when only the record of the version that the folder has now is refused, and a warning says so)
      [ $rc = 0 ] && grep -q "warning: this folder's base .*couldn't be \(checked\|written\)" lr.err && [ "$(refusal)" = "-|-|-" ] && continue
      # (nor when it is the record of who moved HEAD last, which only repair-head goes by)
      [ $rc = 0 ] && ! grep -qv "/LAST_EDIT$" denier.seen && [ "$(refusal)" = "-|-|-" ] && continue
      [ $rc != 0 ] && [ "$(refusal | sed 's/.*|-|/|/')" = "|yes" ] && grep -q "credentials were refused" lr.err || { head -c 1500 lr.err; fail "$cmd, its request $n ($kind) refused: exit $rc, $(refusal)"; return 1; }
      seen=$((seen + 1))
    done
  done
  [ $seen -ge $least ] || { fail "only $seen refusals were tried: $(cat seen.txt)"; return 1; }
  echo "($ITEM) $cmd: $seen refusals by the storage"
}

itemlr2() { # what this machine's own system refuses is local-refused with the full path in `path`: a file or a folder of a push or a sync
            # that can't be read, a folder of a pull that can't be written. It says nothing of credentials, whatever the file's name is
  [ "$(id -u)" != 0 ] || { echo "(lr2) skipped as root"; return 77; }
  local n=PermissionDenied g; g=$(gen); local here=$PWD
  echo secret > A/d/$n; chmod 000 A/d/$n
  refused_here "$here/A/d/$n" push A && refused_here "$here/A/d/$n" sync A && refused_here "$here/A/d/$n" push A --hash && refused_here "$here/A/d/$n" push A --last-save shut --disk-wait 20 || return 1
  $B --json push A > lr.json 2> lr.err
  [ "$(python3 -c 'import json; print(json.load(open("lr.json"))["unreadable"])')" = "[{'class': 'permission', 'path': 'd/$n'}]" ] || { fail "its list of unreadable files: $(cat lr.json)"; return 1; }
  chmod 644 A/d/$n; mkdir A/shut; chmod 000 A/shut
  refused_here "$here/A/shut" push A || { chmod 755 A/shut; return 1; }
  chmod 755 A/shut; [ "$(gen)" = "$g" ] || { fail "a refused push moved HEAD"; return 1; }
  # (a folder that can't be listed at all)
  chmod 000 A; refused_here "$here/A" push A; local rc=$?; chmod 755 A; [ $rc = 0 ] || return 1
  # (the push that leaves files out by itself answers as before: no error)
  expect 0 $B push A || return 1
  # (a pull: a new folder in one that can't be written, and a folder of it that can't)
  mkdir ro; chmod 555 ro
  refused_here "$here/ro/R" pull --to ro/R || return 1
  expect 0 $B pull --to P || return 1
  echo more > A/d/k; echo more > A/d/k2; expect 0 $B push A || return 1; chmod 555 P/d
  $B --json pull --to P > lr.json 2> lr.err; rc=$?; chmod 755 P/d
  case "$rc $(refusal)" in "1 local-refused|$here/P/d|-"|"1 local-refused|$here/P/d/"*"|-") ;; *) fail "a pull into a folder that can't be written: exit $rc, $(refusal), $(tail -n 2 lr.err)"; return 1;; esac
  ! grep -qi "credential.* refused" lr.err && grep -qF "P/d" lr.err || { fail "what it said: $(tail -n 2 lr.err)"; return 1; }
  # (another error about a file with that name is neither)
  rm -rf A/d/$n; mkfifo $n
  $B --json push $n > lr.json 2> lr.err; rc=$?
  [ $rc != 0 ] && [ "$(refusal | sed 's/.*|//')" = - ] && ! refusal | grep -q "^local-refused" || { fail "a push of a pipe named $n: exit $rc, $(refusal)"; return 1; }
  $B --json push nothing/$n > lr.json 2> lr.err; rc=$?
  [ $rc != 0 ] && [ "$(refusal | sed 's/.*|//')" = - ] && ! refusal | grep -q "^local-refused" || { fail "a push of a folder $n that isn't there: exit $rc, $(refusal)"; return 1; }
}

itemlr3() { # the same for the program's own files: the credential file, the password file, the state directory and a file in it
  [ "$(id -u)" != 0 ] || { echo "(lr3) skipped as root"; return 77; }
  local here=$PWD rc
  ( umask 077; cp "$SBCLOUD_CREDS" own.creds; printf %s "$SBCLOUD_PASSWORD" > own.pass; mkdir -p hh/.sb-cloud )
  chmod 000 own.creds; SBCLOUD_CREDS=$here/own.creds refused_here "$here/own.creds" status || return 1
  chmod 000 own.pass; ( unset SBCLOUD_PASSWORD; SBCLOUD_PASSWORD_FILE=own.pass refused_here "$here/own.pass" status own.pass ) || return 1
  export HOME=$here/hh
  expect 0 $B pull --to C --delete || return 1
  local note; note=$(ls hh/.sb-cloud/*.json | head -n 1)
  echo "(the state: $(ls hh/.sb-cloud | tr '\n' ' '))"
  echo c > C/new; chmod 500 hh/.sb-cloud
  $B --json push C > lr.json 2> lr.err; rc=$?; chmod 700 hh/.sb-cloud
  case "$rc $(refusal)" in "1 local-refused|$here/hh/.sb-cloud"*"|-") ;; *) fail "a push with a state directory that can't be written: exit $rc, $(refusal), $(tail -n 2 lr.err)"; return 1;; esac
  chmod 000 "$note"
  $B --json push C > lr.json 2> lr.err; rc=$?; chmod 600 "$note"
  case "$rc $(refusal)" in "1 local-refused|$here/$note|-") ;; *) fail "a push with a note that can't be read: exit $rc, $(refusal), $(tail -n 2 lr.err)"; return 1;; esac
  expect 0 $B push C
}

itemlr8() { # one file pulled alone: `path` is the file that this machine refused, whether --to names the file or the folder it goes into
  [ "$(id -u)" != 0 ] || { echo "(lr8) skipped as root"; return 77; }
  local here=$PWD to rc
  mkdir -p A/d/e; echo one > A/x; echo one > A/d/e/y; expect 0 $B push A || return 1
  # (it goes into a folder of the whole volume, or into one of the folder that it is in: any other is refused before)
  expect 0 $B pull --to D && expect 0 $B pull d/e --to S || return 1
  echo two > A/x; echo two > A/d/e/y; expect 0 $B push A || return 1
  chmod 444 D/x D/d/e/y S/y
  for to in D D/ "$here/D" D/x; do refused_here "$here/D/x" pull x --to "$to" || return 1; done
  for to in S S/ S/y; do refused_here "$here/S/y" pull d/e/y --to "$to" || return 1; done
  refused_here "$here/D/d/e/y" pull d/e/y --to D/d/e/y || return 1
  [ "$(cat D/x D/d/e/y S/y | tr '\n' ' ')" = "one one one " ] || { fail "a refused pull changed a file"; return 1; }
  # (a file that isn't there yet, in a folder that can't be written)
  rm -f D/x S/y; chmod 555 D S
  for to in D D/x; do refused_here "$here/D/x" pull x --to "$to" || { chmod 755 D S; return 1; }; done
  for to in S S/y; do refused_here "$here/S/y" pull d/e/y --to "$to" || { chmod 755 D S; return 1; }; done
  refused_here "$here/D/new" pull x --to D/new; rc=$?; chmod 755 D S; [ $rc = 0 ] || return 1
  # (no refusal by the system: a folder that isn't there, one that isn't the file's, and a folder pulled to a path that is a file)
  echo here > f; chmod 444 f
  for to in "x --to none/" "d/e/y --to D/d/e" "d --to f"; do
    $B --json pull $to > lr.json 2> lr.err; rc=$?
    [ $rc != 0 ] && [ "$(refusal | cut -d'|' -f2-)" = "-|-" ] && ! refusal | grep -q "^local-refused" || { fail "pull $to: exit $rc, $(refusal), $(tail -n 1 lr.err)"; return 1; }
  done
  [ ! -e none ] && [ "$(cat f)" = here ] || { fail "a refused pull made or changed something"; return 1; }
  # (with the permission given back, both forms go through)
  chmod 644 D/d/e/y; expect 0 $B pull x --to D && expect 0 $B pull d/e/y --to D/d/e/y && expect 0 $B pull d/e/y --to S || return 1
  [ "$(cat D/x D/d/e/y S/y | tr '\n' ' ')" = "two two two " ] || fail "a pull after the repair brought $(cat D/x D/d/e/y S/y | tr '\n' ' ')"
}

itemlr10() { # repair-head says on the screen that the storage refused, also when it was a read of the version that it verifies (the library lists
             # those as text); its error stays a class of its own
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "($ITEM) needs a local S3 server: skipped"; return 77; }
  needhooks || return 1
  local n rc seen=0 verify=0; echo 2 > A/two; expect 0 $B push A || return 1
  sethead garbage; s3 get HEAD > head.bad
  for n in 1 10 20 30 36 38 40 42 44 46 48 50; do
    rm -rf fresh; denier r $n || return 1
    SBCLOUD_CREDS=$PWD/deny.creds XDG_CACHE_HOME=$PWD/fresh $SBH --json repair-head > lr.json 2> lr.err; rc=$?; kill $DENIER; wait $DENIER 2>/dev/null
    [ -s denier.seen ] || break
    echo "$n: exit $rc $(refusal)" >> seen.txt; seen=$((seen + 1))
    # (other steps say only that they couldn't read)
    ! grep -q "read in full\|couldn't be judged\|while verifying" lr.err || { verify=$((verify + 1)); grep -q "credentials were refused" lr.err || rc=0; }
    [ $rc != 0 ] || { fail "its read $n refused: exit $rc, $(refusal), $(tail -n 2 lr.err | cut -c1-600)"; return 1; }
  done
  s3 get HEAD > head.now; cmp -s head.bad head.now || { fail "HEAD moved"; return 1; }
  [ $seen -ge 10 ] && [ $verify -ge 1 ] || { fail "$seen refusals, $verify of them in a verify: $(cat seen.txt)"; return 1; }
  echo "(lr10) $seen refusals by the storage, $verify in a verify"
}

# relayed ARGS: repair-head ARGS through the relay that was just started, without a cache; "exit|error (text: no class)|whether it speaks of
# refused credentials|versions rejected" in $got. HEAD must be what head.was has
relayed() { local rc
  rm -rf fresh; SBCLOUD_CREDS=$PWD/deny.creds XDG_CACHE_HOME=$PWD/fresh $SBH --json repair-head "$@" > lr.json 2> lr.err; rc=$?; kill $DENIER; wait $DENIER 2>/dev/null
  got="$rc|$(python3 -c 'import json; d = json.load(open("lr.json")); e = str(d.get("error", "-")); print(("text" if " " in e else e) + "|" + str(len(d.get("rejected") or [])))')"
  got="${got%|*}|$(grep -q "credentials were refused" lr.err && echo refused || echo -)|${got##*|}"
  s3 get HEAD > head.now; cmp -s head.was head.now || { fail "HEAD moved: $got"; return 1; }; }
# versions N: whose folders differ, and are in packs of their own
versions() { local i
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "($ITEM) needs a local S3 server: skipped"; return 77; }
  needhooks || return 1
  for i in $(seq 2 $1); do mkdir -p A/v$i; echo $i > A/v$i/f; expect 0 $B push A || return 1; done; }
itemlr13() { # repair-head with a HEAD that can't be read, and one read of a pack refused, whichever it is: it ends as a read that failed and
             # says that the storage refused, never as a damaged index, and rejects nothing
  versions 2 || return; sethead garbage; s3 get HEAD > head.was
  local n got tree="" root="" last="" answer
  for n in $(seq 1 90); do
    ONLY=1 WHERE='^GET .*/repo/data/[0-9a-f]' denier r $n || return 1; relayed || return 1
    [ -s denier.seen ] || break
    [ "$got" != "0|-|-|0" ] || [ -z "$(jget lr.json unconfirmed_volume.0)" ] || continue # (the root of an older version, which isn't chosen)
    [ "$got" = "1|read-failed|refused|0" ] || { fail "read $n refused: $got, $(tail -n 2 lr.err | cut -c1-600)"; return 1; }
    ! grep -q "a snapshot's tree" lr.err || tree=$n
    ! grep -q "its root couldn't be read" lr.err || root=$n
    ! grep -q "read in full against the list" lr.err || last=$n
  done
  [ -n "$tree" ] && [ -n "$root" ] && [ -n "$last" ] && [ $n -lt 90 ] || { fail "$n reads; a tree's for the choice of index files: $tree, a root's: $root, in the last check: $last"; return 1; }
  # (with --apply, which would write HEAD)
  for n in $root $tree $last; do
    ONLY=1 WHERE='^GET .*/repo/data/[0-9a-f]' denier r $n || return 1; relayed --apply || return 1
    [ "$got" = "1|read-failed|refused|0" ] || { fail "--apply, read $n refused: $got, $(tail -n 2 lr.err | cut -c1-600)"; return 1; }
  done
  # (the same read of a tree with other answers: the pack is gone since it was listed, or holds something else. Nothing is said of
  #  credentials, and nothing written or rejected)
  for answer in "404 NoSuchKey" damaged; do
    ONLY=1 ANSWER=$answer WHERE='^GET .*/repo/data/[0-9a-f]' denier r $tree || return 1; relayed --apply || return 1
    [ "$got" = "1|index-damaged|-|0" ] && grep -q "a snapshot's tree" lr.err || { fail "$answer: $got: $(tail -n 2 lr.err | cut -c1-600)"; return 1; }
  done
  # (and the index files, which are read more than once)
  for n in $(seq 1 40); do
    ONLY=1 WHERE='^GET .*/repo/index/[0-9a-f]' denier r $n || return 1; relayed || return 1
    [ -s denier.seen ] || break
    echo "index $n: $got $(grep -v "credentials were refused" lr.err | head -n 1 | cut -c1-160)" >> index.txt
    [[ "$got" = "1|read-failed|refused|0" || "$got" = "1|text|refused|0" ]] || { fail "read $n of an index file refused: $got, $(tail -n 2 lr.err | cut -c1-600)"; return 1; }
  done
  grep -q "its root couldn't be read" index.txt || { fail "the index was never what the roots couldn't be read for: $(cat index.txt)"; return 1; }
  # (and without the relay it writes HEAD)
  expect 0 $B repair-head --apply && ! { s3 get HEAD > head.now; cmp -s head.was head.now; } || { fail "the repair itself"; return 1; }
  echo "(lr13) of the reads of packs, $root was a root's, $tree a tree's and $last in the last check"
}
itemlr14() { # a HEAD that is right, and a read of its own version refused: said so too, and no other version is considered
  versions 2 || return; s3 get HEAD > head.was
  local n got judged=0
  for n in $(seq 1 90); do
    ONLY=1 WHERE='^GET .*/repo/data/[0-9a-f]' denier r $n || return 1; relayed || return 1
    [ -s denier.seen ] || break
    [ "$got" != "0|-|-|0" ] || continue
    [ "$got" = "1|read-failed|refused|0" ] || { fail "read $n refused: $got, $(tail -n 2 lr.err | cut -c1-600)"; return 1; }
    ! grep -q "HEAD's snapshot .* couldn't be judged" lr.err || judged=$((judged + 1))
  done
  [ $judged -ge 1 ] && [ $n -lt 90 ] || { fail "$n reads, $judged of them in the check of HEAD's version"; return 1; }
  echo "(lr14) $judged reads of HEAD's version refused"
}
itemlr15() { # a version's own file that the storage refuses: said so, also when another one's can't be read for a reason of its own
  versions 3 || return; s3 get HEAD > head.was
  local got ids; ids=($(s3 list repo/snapshots/ | sed 's,.*/,,' | sort)); [ ${#ids[@]} -ge 3 ] || { fail "versions: ${ids[*]}"; return 1; }
  WHERE='^GET .*/repo/snapshots/[0-9a-f]' denier r 1 || return 1; relayed || return 1
  [ "$got" = "1|read-failed|refused|0" ] && grep -q "snapshot file .* can't be read" lr.err || { fail "all refused: $got, $(tail -n 2 lr.err)"; return 1; }
  ANSWER=damaged WHERE="^GET .*/repo/snapshots/${ids[0]}" denier r 1 || return 1; relayed || return 1
  [ "$got" = "1|read-failed|-|0" ] && grep -q "snapshot file ${ids[0]:0:8}.* can't be read" lr.err || { fail "one damaged: $got, $(tail -n 2 lr.err)"; return 1; }
  ALSO="0 ^GET .*/repo/snapshots/${ids[0]}|damaged" WHERE="^GET .*/repo/snapshots/${ids[2]}" denier r 1 || return 1; relayed || return 1
  [ "$got" = "1|read-failed|refused|0" ] && grep -q "snapshot file ${ids[2]:0:8}.* can't be read" lr.err || { fail "one damaged, one refused: $got, $(tail -n 2 lr.err)"; return 1; }
}
itemlr16() { # a refusal that was got over (the versions' files are read once more, each alone) isn't blamed for a later read that failed otherwise
  versions 2 || return; local n got head judged last=0
  for head in right garbage; do
    [ $head = right ] || sethead garbage; s3 get HEAD > head.was; judged=0
    for n in $(seq 1 2 90); do # (every other one: each takes a second or two)
      ALSO="$n ^GET .*/repo/data/[0-9a-f]|404 NoSuchKey" ONLY=1 WHERE='^GET .*/repo/snapshots/[0-9a-f]' denier r 1 || return 1; relayed || return 1
      [ -s denier.seen ] || { fail "no version's file was refused"; return 1; }
      [ -s denier.also ] || break
      [ "$(cut -d'|' -f3 <<< "$got")" = - ] || { fail "HEAD $head, read $n not there: $got, $(tail -n 2 lr.err | cut -c1-600)"; return 1; }
      ! grep -q "couldn't be judged" lr.err || judged=$((judged + 1))
      ! grep -q "read in full against the list" lr.err || last=$((last + 1))
    done
    [ $judged -ge 1 ] && [ $n -lt 90 ] || { fail "HEAD $head: $n reads, $judged in a check"; return 1; }
  done
  [ $last -ge 1 ] || { fail "none was in the last check"; return 1; }
}
itemlr18() { # an older version that lacks data, its packs being gone, is passed over all the same (missing-data), and HEAD is written
  needhooks || return 1
  local old n rc; echo 1 > A/x; expect 0 $B push A || return 1
  packs | cut -d' ' -f1 > p1; echo 2 > A/x; expect 0 $B push A || return 1; packs | cut -d' ' -f1 > p2; old=$(headsnap)
  echo 3 > A/x; expect 0 $B push A || return 1
  comm -13 p1 p2 > gone; [ -s gone ] || { fail "no packs of the second version alone"; return 1; }
  for n in $(cat gone); do s3 delete "$n" || { fail "deleting $n"; return 1; }; done
  sethead garbage; $B --json repair-head --apply > lr.json 2> lr.err; rc=$?
  python3 -c 'import json, sys
d = json.load(open("lr.json")); r = d.get("rejected") or []
sys.exit(0 if d.get("applied") and [(x["snapshot"], x["reason"]) for x in r] == [(sys.argv[1], "missing-data")] else 1)' "$old" && [ $rc = 0 ] || { fail "exit $rc: $(head -c 1200 lr.json) $(tail -n 2 lr.err)"; return 1; }
  rm -rf R; expect 0 $B pull --to R && [ "$(cat R/x)" = 3 ] || { fail "HEAD isn't the newest version"; return 1; }
}
itemlr17() { # the same for a push's plan: one read of the volume that was refused and got over, then a folder of the version to compare with
             # that isn't there
  versions 2 || return; local n rc over=0
  for n in $(seq 1 12); do
    rm -rf fresh; ALSO="1 ^GET .*/repo/data/[0-9a-f]|404 NoSuchKey" ONLY=1 WHERE='^GET .*/repo/(config|index/[0-9a-f]|snapshots/[0-9a-f])' denier r $n || return 1
    XDG_CACHE_HOME=$PWD/fresh SBCLOUD_CREDS=$PWD/deny.creds $SBH --json push A --plan > lr.json 2> lr.err; rc=$?; kill $DENIER; wait $DENIER 2>/dev/null
    [ -s denier.seen ] || break
    grep -q "couldn't read all of snapshot" lr.err || continue
    over=$((over + 1))
    [ $rc != 0 ] && ! grep -q "credentials were refused" lr.err && [[ "$(refusal)" = *"|-" ]] || { fail "after $(cat denier.seen): exit $rc, $(refusal | cut -c1-200), $(head -n 2 lr.err | cut -c1-400)"; return 1; }
  done
  [ $over -ge 1 ] && [ $n -lt 12 ] || { fail "$n reads refused, $over of them got over"; return 1; }
  echo "(lr17) $over refusals got over"
}
itemlr11() { refused_prune prune; } # a prune and a squash too say on the screen that the storage refused the credentials, when it was the write of a pack or
itemlr12() { refused_prune squash; } # of an index file (these go another way than a push's) or a delete, and which way: `error` is a class of its own there
refused_prune() { # COMMAND
  grep -q "^s3_endpoint=http://127.0.0.1" "$SBCLOUD_CREDS" || { echo "($ITEM) needs a local S3 server: skipped"; return 77; }
  needhooks || return 1
  local rc i=0 what where answer class why name=$SBCLOUD_NAME
  # (a delete refused with 403 is no error: the file is kept for the next run)
  for what in "PUT data 403 ExpiredToken" "PUT data 403 AccessDenied" "PUT data 400 ExpiredToken" "PUT index 403 ExpiredToken" "PUT index 403 AccessDenied" "PUT index 400 ExpiredToken" \
              "DELETE index 400 ExpiredToken" "DELETE data 400 ExpiredToken"; do
    read -r where class answer <<< "$what"; where="$where .*/repo/$class/"
    why="expired or invalid"; [ "$answer" != "403 AccessDenied" ] || why="outside the credential's scope"; class=prune-failed; [ "${what%% *}" = PUT ] || class=delete-failed
    i=$((i + 1)); export SBCLOUD_NAME=$name-$i
    # (a pack of which a part is still used: it is packed anew)
    head -c 300000 /dev/urandom > A/kept; head -c 900000 /dev/urandom > A/gone; expect 0 $B init && pushes 1 && rm A/gone && pushes 2 || return 1
    [ $1 = squash ] || expect 0 aged 9d $SBH forget "$SBCLOUD_NAME" --keep-last 1 --apply || return 1
    s3 get HEAD > head.was; WHERE=$where ANSWER=$answer denier w 1 || return 1
    SBCLOUD_CREDS=$PWD/deny.creds aged 20d $SBH --json $1 "$SBCLOUD_NAME" $([ $1 = prune ] || echo --prune) --immediate --no-push-in-flight --apply > lr.json 2> lr.err; rc=$?; kill $DENIER; wait $DENIER 2>/dev/null
    [ -s denier.seen ] || { fail "$1: no $what: exit $rc, $(tail -n 2 lr.err)"; return 1; }
    [ $rc = 1 ] && [ "$(refusal)" = "$class|-|-" ] && grep -q "credentials were refused: $why" lr.err || { fail "$1, refused: $what: exit $rc, $(refusal), $(cut -c1-600 lr.err | tail -n 4)"; return 1; }
    rm -rf P; expect 0 $B pull --to P && diff -r A P > /dev/null || { fail "$1, refused: $what: HEAD's files aren't as before"; return 1; }
    [ "${what%% *}" = DELETE ] || same_head head.was || { fail "$1, refused: $what: HEAD moved"; return 1; }
    # (the next one goes through)
    expect 0 aged 20d $SBH prune "$SBCLOUD_NAME" --immediate --no-push-in-flight --apply || return 1
  done
}

# (expected failures, if any: each is run and must fail; one that passes is reported, to move it to the list)
XFAIL=${XFAIL-}
for ITEM in $XFAIL; do
  if setup && "item$ITEM" >/dev/null; then echo "item $ITEM passes now: move it from XFAIL to the items"; FAILED="$FAILED $ITEM"; else echo "xfail ($ITEM)"; fi
  cd "$ROOT"
done

for ITEM in ${ITEMS:-1 1b 1c 1d 1e 2 3 4 5 6 7 8 9 10 11 12 c0 c1 c2 c3 c4 c5 c6 c7 c8 i1 i2 i3 i4 i5 i6 i7 i8 i9 i10 i11 i12 i13 i14 i15 i16 i17 i18 i15x i16x i19 i19b i20 i20s i21 i22 i22b p1 p2 p3 p4 v1 v2 v3 v2s v3s v5 v6 x1 x1f x2 x2f v4 v7 v8 v9 p5 p6 p7 p8 p9 p10 p11 p12 sp1 sp2 sp3 sp4 sp5 sp5b sp6 sp7 spp1 spp2 spp3 spp4 spp5 spp6 spp7 spp8 spq1 spq2 spq3 spq4 spq5 spq6 spq7 spq8 spq9 spq10 spq11 spq12 spq13 spq14 spf1 fm1 fm2 fm3 fm4 fm5 fm6 fx1 fx2 fx3 ro1 ro2 ro3 rd1 rd2 rd3 rd4 rd5 rv1 fp1 sc8 md1 rs2 dm1 dm2 pm1 pg1 pw1 pw2 pw3 pw4 hc1 ct1 ct2 ct3 ct4 wq1 sc1 sc2 sc3 sc4 sc5 sc6 sc7 d1 lv1 rs1 m1 o1 n1 n2 n3 n4 n5 n6 n6b n7 n8 n9 n10 n11 n12 n13 n14 n15 n16 n17 n18 n19 n20 n21 fd1 hs1 rh1 rh2 rh3 rh4 rh5 rh6 rg1 rg2 rg3 rh7 nc1 nc2 nc3 nc4 nc5 nc6 nc7 of1 of2 of3 of4 of5 of6 of7 of8 of9 of10 of11 of12 of13 of14 em1 em2 em3 em4 em5 em6 em7 em8 em9 em10 em11 pr1 pr2 pr3 pr4 pr5 pr6 pr7 pr8 pr9 pr10 pr11 ic5 rt1 rt2 rt3 rt4 rt5 rt6 rt7 rt8 rt9 rt10 rt11 rt12 rt13 rt14 rt15 rt16 rt17 rt18 rt19 rt20 rt21 rt22 rt23 rt24 rt25 rt26 rp1 rp2 rk1 rk2 rk3 rk4 rk5 rk6 rk7 rk8 rk9 rk10 rk11 rk12 rh8 id1 bh1 bh2 bh3 bh4 bh5 cx1 rc1 rc2 rc3 rc4 rc5 rc6 rc7 rc8 rc9 rc10 rc11 rc12 rc13 rc14 rc15 rc16 rc17 rc18 rc19 rcc sh1 sh2 sh3 rr1 rr2 rr3 rr4 ri1 dd1 dr1 tr1 us1 rr5 ac1 cp1 fp2 pc1 ll1 ll2 lm1 li1 hd1 h6r sl1 ds1 fg1 fg2 fg3 fg4 fg5 fg6 fg7 fg8 fg9 fg10 fg11 fg12 fg13 fg14 fg15 fg16 sr1 sr2 sr3 sr4 sr5 lg9 mc1 yo1 yo2 yo3 yo4 yo5 yo6 yo7 yo8 yo9 yo10 yo11 nb2 rq1 rf1 rf2 rf3 rf4 rf5 ow1 ow2 nb1 lg1 lg2 lg3 lg4 lg5 lg6 lg7 lg8 vs1 vs2 mg1 cr1 cr2 fr1 co1 co2 co3 co4 co5 co6 co7 pk1 rn1 rn2 rn3 rn4 rn5 rn6 rn7 rn8 rtm1 rtm2 rtm3 rz1 rz2 rz3 rz4 rz5 rz6 rz7 rz8 rz9 rz10 rz11 od1 od2 od3 xc1 od4 od5 od6 od7 od8 od9 lk1 lk2 lk3 lk4 lk5 lk6 lk7 lk8 lk9 nt1 nt2 nt3 nt4 nt5 nt6 nt7 nt8 nt9 nt10 nt11 nt12 nt13 nt14 nt15 nt16 nt17 nt18 nt19 nt20 nt21 nt22 nt23 nt24 nt25 nt26 nt27 nt28 nt29 nt30 nt31 ls1 ls2 ls3 ls4 ls5 ls6 ls7 ls8 ls9 ls10 ls11 ls12 ls13 ls14 ls15 ls16 ls17 ls18 ls19 ls20 ls21 ls22 ls23 ls24 ls25 ls26 ls27 sx1 sx2 sx3 lr1 lr2 lr3 lr4 lr5 lr6 lr7 ho1 ho2 ho3 ho4 ho5 ho6 ho7 ho8 ho9 lr8 lr9 lr10 lr11 lr12 lr13 lr14 lr15 lr16 lr17 lr18 hl1 hl2 hl3 hl4 hl5 hl6 hl7 hl8 hl9 hl10 hl11 hl12 hl13 hl14 hl15 hl16 hl17 ln1 ln2 ln3 ln4 ln5 ln6 ln7 ln8 lna lnb}; do
  # (an item returns 77 when it was skipped here, 78 when part of it was: neither counts as ok)
  if setup; then "item$ITEM"; rc=$?; else rc=1; fi
  case $rc in
    0) echo "ok   ($ITEM)" ;;
    77) echo "skip ($ITEM)" ;;
    78) echo "part ($ITEM): ran, a part of it skipped" ;;
    *) FAILED="$FAILED $ITEM"; [ -n "${KEEP_GOING:-}" ] || break ;;
  esac
  cd "$ROOT"
done
[ -z "$FAILED" ] || { echo "FAILED items:$FAILED"; exit 1; }
echo "PASS (codex-final, items ${ITEMS:-1 1b 1c 1d 1e 2 3 4 5 6 7 8 9 10 11 12 c0 c1 c2 c3 c4 c5 c6 c7 c8 i1 i2 i3 i4 i5 i6 i7 i8 i9 i10 i11 i12 i13 i14 i15 i16 i17 i18 i15x i16x i19 i19b i20 i20s i21 i22 i22b p1 p2 p3 p4 v1 v2 v3 v2s v3s v5 v6 x1 x1f x2 x2f v4 v7 v8 v9 p5 p6 p7 p8 p9 p10 p11 p12 sp1 sp2 sp3 sp4 sp5 sp5b sp6 sp7 spp1 spp2 spp3 spp4 spp5 spp6 spp7 spp8 spq1 spq2 spq3 spq4 spq5 spq6 spq7 spq8 spq9 spq10 spq11 spq12 spq13 spq14 spf1 fm1 fm2 fm3 fm4 fm5 fm6 fx1 fx2 fx3 ro1 ro2 ro3 rd1 rd2 rd3 rd4 rd5 rv1 fp1 sc8 md1 rs2 dm1 dm2 pm1 pg1 pw1 pw2 pw3 pw4 hc1 ct1 ct2 ct3 ct4 wq1 sc1 sc2 sc3 sc4 sc5 sc6 sc7 d1 lv1 rs1 m1 o1 n1 n2 n3 n4 n5 n6 n6b n7 n8 n9 n10 n11 n12 n13 n14 n15 n16 n17 n18 n19 n20 n21 fd1 hs1 rh1 rh2 rh3 rh4 rh5 rh6 rg1 rg2 rg3 rh7 nc1 nc2 nc3 nc4 nc5 nc6 nc7 of1 of2 of3 of4 of5 of6 of7 of8 of9 of10 of11 of12 of13 of14 em1 em2 em3 em4 em5 em6 em7 em8 em9 em10 em11 pr1 pr2 pr3 pr4 pr5 pr6 pr7 pr8 pr9 pr10 pr11 ic5 rt1 rt2 rt3 rt4 rt5 rt6 rt7 rt8 rt9 rt10 rt11 rt12 rt13 rt14 rt15 rt16 rt17 rt18 rt19 rt20 rt21 rt22 rt23 rt24 rt25 rt26 rp1 rp2 rk1 rk2 rk3 rk4 rk5 rk6 rk7 rk8 rk9 rk10 rk11 rk12 rh8 id1 bh1 bh2 bh3 bh4 bh5 cx1 rc1 rc2 rc3 rc4 rc5 rc6 rc7 rc8 rc9 rc10 rc11 rc12 rc13 rc14 rc15 rc16 rc17 rc18 rc19 rcc sh1 sh2 sh3 rr1 rr2 rr3 rr4 ri1 dd1 dr1 tr1 us1 rr5 ac1 cp1 fp2 pc1 ll1 ll2 lm1 li1 hd1 h6r sl1 ds1 fg1 fg2 fg3 fg4 fg5 fg6 fg7 fg8 fg9 fg10 fg11 fg12 fg13 fg14 fg15 fg16 sr1 sr2 sr3 sr4 sr5 lg9 mc1 yo1 yo2 yo3 yo4 yo5 yo6 yo7 yo8 yo9 yo10 yo11 nb2 rq1 rf1 rf2 rf3 rf4 rf5 ow1 ow2 nb1 lg1 lg2 lg3 lg4 lg5 lg6 lg7 lg8 vs1 vs2 mg1 cr1 cr2 fr1 co1 co2 co3 co4 co5 co6 co7 pk1 rn1 rn2 rn3 rn4 rn5 rn6 rn7 rn8 rtm1 rtm2 rtm3 rz1 rz2 rz3 rz4 rz5 rz6 rz7 rz8 rz9 rz10 rz11 od1 od2 od3 xc1 od4 od5 od6 od7 od8 od9 lk1 lk2 lk3 lk4 lk5 lk6 lk7 lk8 lk9 nt1 nt2 nt3 nt4 nt5 nt6 nt7 nt8 nt9 nt10 nt11 nt12 nt13 nt14 nt15 nt16 nt17 nt18 nt19 nt20 nt21 nt22 nt23 nt24 nt25 nt26 nt27 nt28 nt29 nt30 nt31 ls1 ls2 ls3 ls4 ls5 ls6 ls7 ls8 ls9 ls10 ls11 ls12 ls13 ls14 ls15 ls16 ls17 ls18 ls19 ls20 ls21 ls22 ls23 ls24 ls25 ls26 ls27 sx1 sx2 sx3 lr1 lr2 lr3 lr4 lr5 lr6 lr7 ho1 ho2 ho3 ho4 ho5 ho6 ho7 ho8 ho9 lr8 lr9 lr10 lr11 lr12 lr13 lr14 lr15 lr16 lr17 lr18 hl1 hl2 hl3 hl4 hl5 hl6 hl7 hl8 hl9 hl10 hl11 hl12 hl13 hl14 hl15 hl16 hl17 ln1 ln2 ln3 ln4 ln5 ln6 ln7 ln8 lna lnb})"
