#!/bin/bash
# hook-names.sh's own rows, on byte fixtures (the check reads bytes, so a fixture stands for a binary): each must give
# the expected exit, or this exits 1 naming it (#1043 Codex).
set -uo pipefail
cd "$(dirname "$0")"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
mkdir "$T/src"
# (the sources' names, as the real ones spell them: the five required ones and the three longer SBCLOUD_TEST_HOOK_*)
printf '"SB_TEST_FAIL_PACK" "SB_TEST_PUT_DELAY_MS" "SBCLOUD_TEST_MKDIR_RACE" "SBCLOUD_TEST_HOOK" "SBCLOUD_TEST_FREE_BYTES"
"SBCLOUD_TEST_HOOK_DELAY_MS" "SBCLOUD_TEST_HOOK_MTIME" "SBCLOUD_TEST_HOOK_SLEEP_MS"\n' > "$T/src/a.rs"
OTHERS=SB_TEST_FAIL_PACKSB_TEST_PUT_DELAY_MSSBCLOUD_TEST_MKDIR_RACESBCLOUD_TEST_FREE_BYTES
LONGER=SBCLOUD_TEST_HOOK_DELAY_MSSBCLOUD_TEST_HOOK_MTIMESBCLOUD_TEST_HOOK_SLEEP_MS
printf 'plain release bytes' > "$T/rel"
printf 'xx%sSBCLOUD_TEST_HOOK%syy' "$OTHERS" "$LONGER" > "$T/good"
printf 'xx%s%syy' "$OTHERS" "$LONGER" > "$T/nobare"
printf 'xx%s%sSBCLOUD_TEST_HOOKyy' "$OTHERS" "$LONGER" > "$T/barelast"
printf 'release with SB_TEST_FAIL_PACK in it' > "$T/relhook"
: > "$T/empty"
bad=0
row() { # WANT RELEASE HOOKS: hook-names.sh's exit must be WANT
  local want=$1 rc=0; shift
  bash hook-names.sh "$T/$1" "$T/$2" "$T/src" 2> "$T/err" || rc=$?
  [ $rc = "$want" ] || { echo "hook-names-test: release=$1 hooks=$2 exited $rc, wanted $want: $(cat "$T/err")"; bad=1; }
}
row 0 rel good
row 0 rel barelast
row 1 rel nobare     # (the bare name only inside the longer ones: Codex's fixture)
row 1 relhook good
row 1 rel empty
row 1 rel missing
row 1 empty good
[ $bad = 0 ] && echo "hook-names-test: ok"
exit $bad
