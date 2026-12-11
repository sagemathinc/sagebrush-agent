#!/bin/bash
# Codex backlog items from sagebrush-agent#570, one function each, against DEV R2, each on its own fresh volume
# (the same harness as codex-final.sh). Each reproduces its item: it fails before the item's fix and passes after.
# Needs SBCLOUD_CREDS and SBCLOUD_BUCKET (DEV); SB is the binary.
#   ITEMS="renames" tests/backlog.sh     (a subset; default: all)
#   KEEP_GOING=1 ...                     (run every item and report each failure)
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-e2e-pass}
ROOT=$(mktemp -d); STAMP=$(date +%s)
trap 'chmod -R u+rwX "$ROOT" 2>/dev/null; rm -rf "$ROOT"; rm -f ~/.sb-cloud/bl-$STAMP-*.json' EXIT
FAILED=""; ITEM=""
fail() { echo "FAIL ($ITEM): $*"; return 1; }
expect() { local want=$1; shift; "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -eq $want ] || { tail -3 out.txt err.txt; fail "$* exited $rc, wanted $want"; }; }
expect_fail() { "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -ne 0 ] || { tail -3 out.txt err.txt; fail "$* succeeded, wanted a refusal"; }; }
gen() { $B --json status | python3 -c 'import json,sys;h=json.load(sys.stdin)["head"];print(h["generation"] if h else 0)'; }
# (a fresh volume and work directory; folder A holds x, d/k and z, pushed)
setup() {
  export SBCLOUD_NAME=bl-$STAMP-$ITEM
  mkdir -p "$ROOT/$ITEM" && cd "$ROOT/$ITEM" || return 1
  mkdir -p A/d && echo AAAA > A/x && echo keep > A/d/k && echo z > A/z
  expect 0 $B init && expect 0 $B push A
}

item_renames() { # divergent renames merged silently: x renamed to x1 on one side and to x2 on the other is a conflict
  expect 0 $B pull --to C --delete || return 1
  mv A/x A/x1; expect 0 $B push A || return 1; local g; g=$(gen)
  mv C/x C/x2
  expect 4 $B sync C || return 1
  grep -q "renamed two ways" err.txt || { tail -3 err.txt; fail "the conflict isn't named"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "sync moved HEAD despite the conflict"; return 1; }
  expect 0 $B push C --keep-both || return 1
  expect 0 $B cat x1 || return 1; [ "$(cat out.txt)" = AAAA ] || { fail "keep-both lost x1"; return 1; }
  expect 0 $B cat x2 || return 1; [ "$(cat out.txt)" = AAAA ] || fail "keep-both lost x2"
}

item_emptydirs() { # empty-directory changes were ignored: an added empty folder reaches HEAD, survives a pull, and a removed one leaves
  mkdir A/e
  expect 0 $B sync A --hash || return 1
  expect 0 $B ls || return 1; grep -qx "e/\|/e/\|volume/e/" out.txt || grep -q "e/$" out.txt || { cat out.txt; fail "the empty folder didn't reach HEAD"; return 1; }
  # (an empty folder made while HEAD moved survives the sync, and reaches HEAD)
  expect 0 $B pull --to C --delete || return 1
  echo theirs > A/t; expect 0 $B push A || return 1
  mkdir C/f
  expect 0 $B sync C || return 1
  [ -d C/f ] || { fail "sync deleted the folder's new empty folder"; return 1; }
  expect 0 $B ls || return 1; grep -q "f/$" out.txt || { cat out.txt; fail "the new empty folder didn't reach HEAD"; return 1; }
  # (a removed empty folder leaves HEAD)
  expect 0 $B sync A || return 1
  rmdir A/e
  expect 0 $B sync A || return 1
  expect 0 $B ls || return 1; ! grep -q "^e/$\|/e/$" out.txt || { fail "the removed empty folder is still in HEAD"; return 1; }
  # (folders are counted right against a tree edit's snapshot too: a pulled, untouched folder is up to date)
  expect 0 $B rm z || return 1
  expect 0 $B pull --to D --delete || return 1
  expect 0 $B sync D || return 1; grep -q "up to date" out.txt || { tail -3 out.txt; fail "an untouched folder pulled from a tree edit isn't up to date"; }
}

item_missingbase() { # a folder whose base snapshot is gone (retention) errored: sync reports the conflict, keep-both keeps both
  echo base > A/x; expect 0 $B push A || return 1
  expect 0 $B pull --to C --delete || return 1
  echo theirs > A/x; expect 0 $B push A || return 1; local g; g=$(gen)
  echo ours > C/x
  # (the folder's recorded base now names a snapshot that doesn't exist, as after retention dropped it)
  python3 - "$SBCLOUD_NAME" "$(cd C && pwd -P)" <<'PY'
import json,os,sys
p=os.path.expanduser("~/.sb-cloud/%s.json"%sys.argv[1]); st=json.load(open(p))
st[sys.argv[2]]["base"]="ab"*32; json.dump(st,open(p,"w"))
PY
  expect 4 $B sync C || return 1
  grep -q "x" err.txt && grep -qi "two-way\|base.*gone" out.txt err.txt || { tail -3 out.txt err.txt; fail "the two-way fallback didn't report x"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "sync moved HEAD despite the conflict"; return 1; }
  expect 0 $B push C --keep-both || return 1
  expect 0 $B cat x || return 1; [ "$(cat out.txt)" = theirs ] || { fail "keep-both didn't keep theirs at x"; return 1; }
  ls C/x.conflict-* >/dev/null 2>&1 && [ "$(cat C/x.conflict-*)" = ours ] || fail "keep-both didn't keep ours beside"
}

# (the folder's recorded base now names a snapshot that doesn't exist, as after retention dropped it)
gone_base() { python3 - "$SBCLOUD_NAME" "$(cd "$1" && pwd -P)" <<'PY'
import json,os,sys
p=os.path.expanduser("~/.sb-cloud/%s.json"%sys.argv[1]); st=json.load(open(p))
st[sys.argv[2]]["base"]="ab"*32; json.dump(st,open(p,"w"))
PY
}

item_gonebase() { # with the base gone, every difference is a conflict: one-sided files, an emptied folder, folder modes; a 403 is no "gone"
  local g
  # (a file only HEAD has, i.e. deleted here or added there: a conflict; nothing changes on either side)
  expect 0 $B pull --to C --delete || return 1
  rm C/x; gone_base C; g=$(gen)
  expect 4 $B sync C || return 1
  grep -q "/x" err.txt || { tail -3 err.txt; fail "the one-sided x isn't listed"; return 1; }
  [ "$(gen)" = "$g" ] && [ ! -e C/x ] || { fail "a one-sided difference was merged silently"; return 1; }
  # (a file only here: a conflict too)
  expect 0 $B pull --to D --delete || return 1
  echo mine > D/only-here; gone_base D
  expect 4 $B sync D || return 1
  grep -q "only-here" err.txt || { tail -3 err.txt; fail "the local-only file isn't listed"; return 1; }
  # (an emptied folder: a conflict, and it stays empty)
  expect 0 $B pull --to E --delete || return 1
  rm -rf E/* ; gone_base E
  expect 4 $B sync E || return 1
  [ -z "$(ls -A E)" ] || { fail "the emptied folder was filled from HEAD"; return 1; }
  # (a folder mode that differs: a conflict; the local mode stays)
  if [ "$(uname)" = Linux ] || [ "$(uname)" = Darwin ]; then
    expect 0 $B pull --to F --delete || return 1
    chmod 700 F/d; gone_base F
    expect 4 $B sync F || return 1
    grep -q "/d" err.txt || { tail -3 err.txt; fail "the folder mode difference isn't listed"; return 1; }
    [ "$(stat -c %a F/d 2>/dev/null || stat -f %Lp F/d)" = 700 ] || { fail "the local folder mode changed"; return 1; }
  fi
  # (a permission error reading the base is an error, exit 1: not "gone", and no merge)
  expect 0 $B pull --to G --delete || return 1
  echo g > G/x; g=$(gen)
  SBCLOUD_TEST_BASE_ERROR='S3Error { code: "AccessDenied", message: "policy not found" }' expect 1 $B sync G || return 1
  ! grep -q "base_gone\|two-way" out.txt err.txt || { fail "a permission error was taken for a gone base"; return 1; }
  [ "$(gen)" = "$g" ] || fail "sync moved HEAD after a permission error"
}

item_neversynced() { # a never-synced folder takes the union with HEAD when paths don't overlap (no base: not "gone")
  mkdir -p A/d && echo dx > A/d/x && echo a > A/a; expect 0 $B push A || return 1
  mkdir C && echo b > C/b
  expect 0 $B sync C || { tail -3 err.txt; return 1; }
  [ -e C/a ] && [ -e C/d/x ] && [ -e C/b ] || { fail "the never-synced folder didn't get the union"; return 1; }
  expect 0 $B cat b || return 1; [ "$(cat out.txt)" = b ] || fail "HEAD didn't get the folder's own file"
}

item_gonemodes() { # with the base gone: keep-both refuses to widen a folder's mode, and modes compare by exact name bytes
  [ "$(uname)" = Linux ] || { echo "(gonemodes) Linux only"; return 0; }
  local g
  expect 0 $B pull --to F --delete || return 1
  chmod 700 F/d; gone_base F; g=$(gen)
  expect_fail $B push F --keep-both || return 1
  [ "$(gen)" = "$g" ] || { fail "keep-both moved HEAD over a folder mode conflict"; return 1; }
  [ "$(stat -c %a F/d)" = 700 ] || fail "keep-both widened the local folder mode"
}

item_bytemodes() { # with the base gone, folder modes compare by exact name bytes (d\x80 and d\x81 are two folders)
  [ "$(uname)" = Linux ] || { echo "(bytemodes) Linux only"; return 0; }
  mkdir "A/d"$'\x80' "A/d"$'\x81'; echo p > "A/d"$'\x80'/p; echo q > "A/d"$'\x81'/q; expect 0 $B push A || return 1
  expect 0 $B pull --to H --delete || return 1
  # (the first of the two: under a lossy name the second would overwrite its entry and hide the difference)
  chmod 700 "H/d"$'\x80'; gone_base H
  expect 4 $B sync H || return 1
  [ "$(stat -c %a "H/d"$'\x80')" = 700 ] || fail "the local mode of the byte-named folder changed"
}

for ITEM in ${ITEMS:-renames emptydirs missingbase gonebase neversynced gonemodes bytemodes}; do
  if setup && "item_$ITEM"; then echo "ok   ($ITEM)"; else FAILED="$FAILED $ITEM"; [ -n "${KEEP_GOING:-}" ] || break; fi
  cd "$ROOT"
done
[ -z "$FAILED" ] || { echo "FAILED items:$FAILED"; exit 1; }
echo "PASS (backlog, items ${ITEMS:-renames emptydirs missingbase gonebase neversynced gonemodes bytemodes})"
