#!/bin/bash
# The Codex final-round items on sagebrush-agent#570, one function each, against DEV R2. Every item runs on its own
# fresh volume, so one item's failure can't hide or cause another's. Each is a reproduction of its item: it fails on
# the head Codex reviewed (67ad802's code) and passes once the item is fixed.
# Needs SBCLOUD_CREDS and SBCLOUD_BUCKET (DEV) like e2e.sh; SB is the binary.
#   ITEMS="1 7" tests/codex-final.sh     (a subset; default: all)
#   KEEP_GOING=1 ...                     (run every item and report each failure, for a run against an old head)
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-e2e-pass}
ROOT=$(mktemp -d); STAMP=$(date +%s)
trap 'chmod -R u+rwX "$ROOT" 2>/dev/null; rm -rf "$ROOT"; rm -f ~/.sb-cloud/cf-$STAMP-*.json' EXIT
FAILED=""; ITEM=""
fail() { echo "FAIL ($ITEM): $*"; return 1; }
expect() { local want=$1; shift; "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -eq $want ] || { tail -3 out.txt err.txt; fail "$* exited $rc, wanted $want"; }; }
expect_fail() { "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -ne 0 ] || { tail -3 out.txt err.txt; fail "$* succeeded, wanted a refusal"; }; }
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
  [ "$(id -u)" != 0 ] || { echo "(2) skipped as root"; return 0; }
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
  local g; g=$(gen)
  SBCLOUD_TEST_TRASH=fail expect_fail $B rm z || return 1
  [ "$(gen)" = "$g" ] || { fail "rm moved HEAD while the Trash could not be written"; return 1; }
  SBCLOUD_TEST_TRASH=corrupt expect_fail $B rm z || return 1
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
  [ "$(cat C/x)" = EDIT ] || { tail -3 sync.out sync.err; fail "the local edit was overwritten"; return 1; }
  [ $rc = 4 ] && return 0                          # (stopped on a reported conflict: fine)
  [ $rc = 0 ] || { tail -3 sync.out sync.err; fail "sync exited $rc"; return 1; }
  expect 0 $B cat x || return 1
  [ "$(cat out.txt)" = EDIT ] || fail "sync succeeded but HEAD lacks the local edit"
}

item4() { # edits made while a merge restored the folder were erased: they are kept (and synced by the next sync)
  expect 0 $B pull --to C --delete || return 1
  echo theirs > A/y; expect 0 $B push A || return 1
  echo ours > C/w
  local hook="$PWD/pause"
  SBCLOUD_TEST_PAUSE_BEFORE_RESTORE="$hook" $B sync C >sync.out 2>sync.err & local pid=$!
  for _ in $(seq 600); do [ -e "$hook.ready" ] && break; sleep 0.1; done
  [ -e "$hook.ready" ] || { kill $pid 2>/dev/null; fail "the merge never reached its restore"; return 1; }
  echo late > C/w; echo new > C/late-new
  touch "$hook.go"; wait $pid
  [ "$(cat C/w)" = late ] || { tail -3 sync.out sync.err; fail "an edit made during the merge's restore was overwritten"; return 1; }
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
  expect 0 $B pull --to C --delete || return 1
  echo upper > A/CASE; expect 0 $B push A || return 1; local g; g=$(gen)
  echo lower > C/case
  SBCLOUD_TEST_CASEFOLD=1 expect_fail $B sync C || return 1
  grep -q "differ only in case" err.txt || { fail "no case-collision refusal"; return 1; }
  [ "$(gen)" = "$g" ] || fail "HEAD moved before the case collision was refused"
}

item12() { # a permission-only change in a pulled folder was discarded: it reaches HEAD and the next pull
  [ "$(uname)" != Linux ] && [ "$(uname)" != Darwin ] && { echo "(12) skipped: no Unix modes"; return 0; }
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

for ITEM in ${ITEMS:-1 1b 1c 2 3 4 5 6 7 8 9 10 11 12}; do
  if setup && "item$ITEM"; then echo "ok   ($ITEM)"; else FAILED="$FAILED $ITEM"; [ -n "${KEEP_GOING:-}" ] || break; fi
  cd "$ROOT"
done
[ -z "$FAILED" ] || { echo "FAILED items:$FAILED"; exit 1; }
echo "PASS (codex-final, items ${ITEMS:-1 1b 1c 2 3 4 5 6 7 8 9 10 11 12})"
