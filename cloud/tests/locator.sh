#!/bin/bash
# The chunk locator's deltas (src/locator.rs), against DEV R2 like e2e.sh (SBCLOUD_CREDS, SBCLOUD_BUCKET; SB is the
# binary). Each row runs on its own fresh volume. A storage provider's tampering is played by s3obj.mjs, which can
# touch only sbx/ objects of test volumes.
#   ITEMS="l1 l3" tests/locator.sh     (a subset; default: all)
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
S3="node $(cd "$(dirname "$0")" && pwd)/s3obj.mjs"
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-e2e-pass}
ROOT=$(mktemp -d); STAMP=$(date +%s)
trap 'rm -rf "$ROOT"; rm -f ~/.sb-cloud/lx-$STAMP-*.json' EXIT
FAILED=""; ITEM=""
fail() { echo "FAIL ($ITEM): $*"; return 1; }
expect() { local want=$1; shift; "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -eq $want ] || { tail -3 out.txt err.txt; fail "$* exited $rc, wanted $want"; }; }
# (the JSON field $2 of file $1, as a compact string)
field() { python3 -c 'import json,sys;v=json.load(open(sys.argv[1]));[v:=v[k] if isinstance(v,dict) else v[int(k)] for k in sys.argv[2].split(".")];print(json.dumps(v) if isinstance(v,(dict,list)) else v)' "$1" "$2"; }
check() { $B --json locator-check > check.json 2>check.err || { tail -3 check.err; fail "locator-check failed"; return 1; }; }
setup() {
  export SBCLOUD_NAME=lx-$STAMP-$ITEM
  mkdir -p "$ROOT/$ITEM" && cd "$ROOT/$ITEM" || return 1
  python3 -c 'import os
os.makedirs("A/d", exist_ok=True)
for i in range(300): open("A/d/f%03d" % i, "wb").write(os.urandom(3000 + i))'
  expect 0 $B init && $B --json push A > push1.json 2>push1.err || { tail -3 push1.err; fail "the first push failed"; return 1; }
}

itemlx1() { # a push writes deltas, and a reader finds every blob of HEAD's index files through them
  [ "$(field push1.json locator_written.objects)" -ge 1 ] || { fail "the push wrote no locator objects"; return 1; }
  check || return 1
  local blobs found; blobs=$(field check.json locator.blobs); found=$(field check.json locator.found)
  [ "$blobs" -ge 300 ] && [ "$found" = "$blobs" ] || fail "found $found of $blobs blobs ($(field check.json locator))"
}

itemlx2() { # a second push writes deltas for its own new index file(s) only: O(the blobs it added)
  local first; first=$(field push1.json locator_written.blobs)
  for i in 0 1 2; do head -c 5000 /dev/urandom > A/d/new$i; done
  $B --json push A > push2.json 2>push2.err || { tail -3 push2.err; fail "the second push failed"; return 1; }
  local second; second=$(field push2.json locator_written.blobs)
  [ "$second" -ge 3 ] && [ "$second" -lt "$first" ] || { fail "the second push wrote $second blob entries (the first wrote $first)"; return 1; }
  check || return 1
  [ "$(field check.json locator.found)" = "$(field check.json locator.blobs)" ] || fail "not every blob found ($(field check.json locator))"
}

# (one of HEAD's index files, and one of its delta shard keys)
some_shard() { $S3 list "$SBCLOUD_NAME" "sbx/loc/" | head -1; }

itemlx3() { # (b) a shard swapped to another name, or between index files, is refused, never believed
  for i in 0 1 2; do head -c 5000 /dev/urandom > A/d/new$i; done
  expect 0 $B push A || return 1
  local keys a b; keys=$($S3 list "$SBCLOUD_NAME" "sbx/loc/")
  a=$(echo "$keys" | head -1)
  # (another object's shard with the same name, if there is one, else another name of the same object)
  b=$(echo "$keys" | awk -F/ -v obj="$(echo "$a" | cut -d/ -f3)" -v sh="$(echo "$a" | cut -d/ -f4)" '$3!=obj && $4==sh {print; exit}')
  [ -n "$b" ] || b=$(echo "$keys" | awk -F/ -v obj="$(echo "$a" | cut -d/ -f3)" -v sh="$(echo "$a" | cut -d/ -f4)" '$3==obj && $4!=sh {print; exit}')
  [ -n "$b" ] || { fail "no second shard to swap with"; return 1; }
  $S3 get "$SBCLOUD_NAME" "$a" a.bin && $S3 put "$SBCLOUD_NAME" "$b" a.bin || { fail "couldn't swap the shard"; return 1; }
  check || return 1
  [ "$(field check.json locator.mismatched)" = 0 ] || { fail "a swapped shard was believed ($(field check.json locator))"; return 1; }
  [ "$(field check.json locator.refused)" -ge 1 ] || fail "the swapped shard wasn't refused ($(field check.json locator))"
}

itemlx4() { # (d) a damaged shard (other bytes) is refused, never believed; the rest still found
  local k; k=$(some_shard)
  head -c 4000 /dev/urandom > junk.bin && $S3 put "$SBCLOUD_NAME" "$k" junk.bin || { fail "couldn't damage the shard"; return 1; }
  check || return 1
  local blobs found refused; blobs=$(field check.json locator.blobs); found=$(field check.json locator.found); refused=$(field check.json locator.refused)
  [ "$(field check.json locator.mismatched)" = 0 ] && [ "$refused" -ge 1 ] && [ $((found + refused)) = "$blobs" ] || fail "damaged: $(field check.json locator)"
}

itemlx5() { # a deleted shard: its blobs are missing from the locator (the reader uses the index file), none mismatched
  local k; k=$(some_shard)
  $S3 del "$SBCLOUD_NAME" "$k" || { fail "couldn't delete the shard"; return 1; }
  check || return 1
  [ "$(field check.json locator.mismatched)" = 0 ] && [ "$(field check.json locator.missing)" -ge 1 ] || fail "deleted: $(field check.json locator)"
}

itemlx6() { # shard names are keyed: no name is a blob id's own prefix pattern across the volume (they spread over all 256)
  local names; names=$($S3 list "$SBCLOUD_NAME" "sbx/loc/" | cut -d/ -f4 | sort -u | wc -l)
  [ "$names" -ge 100 ] || fail "only $names distinct shard names for 300+ blobs"
}

for ITEM in ${ITEMS:-lx1 lx2 lx3 lx4 lx5 lx6}; do
  if setup && "item$ITEM"; then echo "ok   ($ITEM)"; else FAILED="$FAILED $ITEM"; fi
  cd "$ROOT"
done
[ -z "$FAILED" ] || { echo "FAILED items:$FAILED"; exit 1; }
echo "PASS (locator, items ${ITEMS:-lx1 lx2 lx3 lx4 lx5 lx6})"
