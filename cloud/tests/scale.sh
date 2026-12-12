#!/bin/bash
# The 10 TB requirement (William, Dec 11): routine commands cost in proportion to what changed and stream instead of
# holding whole files or whole-volume state in memory. One function per behaviour, each on its own fresh DEV volume
# (the same harness as codex-final.sh). Needs SBCLOUD_CREDS and SBCLOUD_BUCKET (DEV); SB is the binary.
#   ITEMS="cat" tests/scale.sh     (a subset; default: all)
#   KEEP_GOING=1 ...               (run every item and report each failure)
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-e2e-pass}
ROOT=$(mktemp -d); STAMP=$(date +%s)
trap 'rm -rf "$ROOT"; rm -f ~/.sb-cloud/sc-$STAMP-*.json' EXIT
FAILED=""; ITEM=""
fail() { echo "FAIL ($ITEM): $*"; return 1; }
expect() { local want=$1; shift; "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -eq $want ] || { tail -3 out.txt err.txt; fail "$* exited $rc, wanted $want"; }; }
# (peak resident memory of a command, in MB, via GNU time; its stdout goes to $1)
peak_mb() { local o=$1; shift; /usr/bin/time -f "%M" -o rss.txt "$@" > "$o" 2>err.txt || return 1; echo $(( $(tail -1 rss.txt) / 1024 )); }
setup() {
  export SBCLOUD_NAME=sc-$STAMP-$ITEM
  mkdir -p "$ROOT/$ITEM" && cd "$ROOT/$ITEM" || return 1
  mkdir -p A && echo small > A/small
  expect 0 $B init && expect 0 $B push A
}

item_cat() { # cat held the whole file in memory (a 50 GB file: out of memory): it streams, in bounded memory
  head -c 300000000 /dev/urandom > A/big; expect 0 $B push A || return 1
  local mb; mb=$(peak_mb big.out $B cat big) || { tail -3 err.txt; fail "cat failed"; return 1; }
  cmp -s A/big big.out || { fail "cat's bytes differ"; return 1; }
  echo "  cat of 300 MB: peak $mb MB"
  [ "$mb" -lt 150 ] || { fail "cat of a 300 MB file peaked at $mb MB"; return 1; }
  mb=$(peak_mb range.out $B cat big --range 1000:250001000) || { fail "cat --range failed"; return 1; }
  cmp -s <(tail -c +1001 A/big | head -c 250000000) range.out || { fail "cat --range's bytes differ"; return 1; }
  echo "  cat --range of 250 MB: peak $mb MB"
  [ "$mb" -lt 150 ] || fail "cat --range of 250 MB peaked at $mb MB"
}

for ITEM in ${ITEMS:-cat}; do
  if setup && "item_$ITEM"; then echo "ok   ($ITEM)"; else FAILED="$FAILED $ITEM"; [ -n "${KEEP_GOING:-}" ] || break; fi
  cd "$ROOT"
done
[ -z "$FAILED" ] || { echo "FAILED items:$FAILED"; exit 1; }
echo "PASS (scale, items ${ITEMS:-cat})"
