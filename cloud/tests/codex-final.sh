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
  local before after; before=$(cd Q && find . -printf '%p %s %T@\n' | sort)
  expect 0 $B pull --to Q --plan || return 1
  after=$(cd Q && find . -printf '%p %s %T@\n' | sort)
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

for ITEM in ${ITEMS:-1 2 6 7 8 10 11}; do
  if setup && "item$ITEM"; then echo "ok   ($ITEM)"; else FAILED="$FAILED $ITEM"; [ -n "${KEEP_GOING:-}" ] || break; fi
  cd "$ROOT"
done
[ -z "$FAILED" ] || { echo "FAILED items:$FAILED"; exit 1; }
echo "PASS (codex-final, items ${ITEMS:-1 2 6 7 8 10 11})"
