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

item_planconflicts() { # sync --plan hid conflicts: the plan names the paths both sides changed, and exits 4 like sync would
  expect 0 $B pull --to C --delete || return 1
  echo theirs > A/x; echo theirs-only > A/t; expect 0 $B push A || return 1; local g; g=$(gen)
  echo ours-is-longer > C/x; echo ours-only > C/o
  expect 4 $B sync C --plan --hash || return 1
  grep -q "/x" err.txt out.txt || { tail -3 out.txt err.txt; fail "the plan didn't name x"; return 1; }
  ! grep -q "/t\b\|/o\b" err.txt || { tail -3 err.txt; fail "the plan named a path only one side changed"; return 1; }
  [ "$(gen)" = "$g" ] || { fail "the plan moved HEAD"; return 1; }
  [ "$(cat C/x)" = ours-is-longer ] || { fail "the plan changed the folder"; return 1; }
  # (with only different paths changed, the plan says the merge is clean, exit 0)
  echo ours-is-longer > C/x.keep; cp A/x C/x
  expect 0 $B sync C --plan || return 1
}

for ITEM in ${ITEMS:-renames emptydirs missingbase planconflicts}; do
  if setup && "item_$ITEM"; then echo "ok   ($ITEM)"; else FAILED="$FAILED $ITEM"; [ -n "${KEEP_GOING:-}" ] || break; fi
  cd "$ROOT"
done
[ -z "$FAILED" ] || { echo "FAILED items:$FAILED"; exit 1; }
echo "PASS (backlog, items ${ITEMS:-renames emptydirs missingbase planconflicts})"
