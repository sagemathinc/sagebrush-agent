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

for ITEM in ${ITEMS:-renames}; do
  if setup && "item_$ITEM"; then echo "ok   ($ITEM)"; else FAILED="$FAILED $ITEM"; [ -n "${KEEP_GOING:-}" ] || break; fi
  cd "$ROOT"
done
[ -z "$FAILED" ] || { echo "FAILED items:$FAILED"; exit 1; }
echo "PASS (backlog, items ${ITEMS:-renames})"
