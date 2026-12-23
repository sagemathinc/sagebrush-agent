#!/bin/bash
# hook-names.sh's own rows, on byte fixtures (the check reads bytes, so a fixture stands for a binary): each must give
# the expected exit, or this exits 1 naming it (#1043 Codex).
set -uo pipefail
cd "$(dirname "$0")"
# (no directory, no run: with an empty T the fixtures would be written at /src, /rel and so on, #1043 Codex)
T=$(mktemp -d) && [ -n "$T" ] && [ -d "$T" ] || { echo "hook-names-test: can't make a temporary directory" >&2; exit 1; }
trap 'rm -rf "$T"' EXIT
mkdir "$T/src"
# (the sources' names, as the real ones spell them: the required ones and the three longer SBCLOUD_TEST_HOOK_*)
printf '"SB_TEST_FAIL_PACK" "SB_TEST_PUT_DELAY_MS" "SBCLOUD_TEST_MKDIR_RACE" "SBCLOUD_TEST_HOOK" "SBCLOUD_TEST_FREE_BYTES" "SBCLOUD_TEST_OLD_CLIENT" "SBCLOUD_TEST_SNAPSHOT_READ_FAIL" "SBCLOUD_TEST_FAIL_RESTORE" "SBCLOUD_TEST_FAIL_RECORD" "SBCLOUD_TEST_PAUSE_HELD" "SBCLOUD_TEST_PAUSE_LOOKED" "SBCLOUD_TEST_FAIL_APPLY" "SBCLOUD_TEST_FAIL_COMPARE" "SBCLOUD_TEST_FAIL_UNDO" "SBCLOUD_TEST_PAUSE_AFTER_OPEN" "SBCLOUD_TEST_PAUSE_BEFORE_BACKUP" "SBCLOUD_TEST_PAUSE_PLANNED" "SBCLOUD_TEST_TRASH" "SBCLOUD_TEST_CASEFOLD" "SBCLOUD_TEST_PAUSE_BEFORE_RESTORE" "SBCLOUD_TEST_PAUSE_AFTER_INIT_CHECK"
"SBCLOUD_TEST_HOOK_DELAY_MS" "SBCLOUD_TEST_HOOK_MTIME" "SBCLOUD_TEST_HOOK_SLEEP_MS"\n' > "$T/src/a.rs"
OTHERS=SB_TEST_FAIL_PACKSB_TEST_PUT_DELAY_MSSBCLOUD_TEST_MKDIR_RACESBCLOUD_TEST_FREE_BYTESSBCLOUD_TEST_OLD_CLIENTSBCLOUD_TEST_SNAPSHOT_READ_FAILSBCLOUD_TEST_FAIL_RESTORESBCLOUD_TEST_FAIL_RECORDSBCLOUD_TEST_PAUSE_HELDSBCLOUD_TEST_PAUSE_LOOKEDSBCLOUD_TEST_FAIL_APPLYSBCLOUD_TEST_FAIL_COMPARESBCLOUD_TEST_FAIL_UNDOSBCLOUD_TEST_PAUSE_AFTER_OPENSBCLOUD_TEST_PAUSE_BEFORE_BACKUPSBCLOUD_TEST_PAUSE_PLANNEDSBCLOUD_TEST_TRASHSBCLOUD_TEST_CASEFOLDSBCLOUD_TEST_PAUSE_BEFORE_RESTORESBCLOUD_TEST_PAUSE_AFTER_INIT_CHECK
LONGER=SBCLOUD_TEST_HOOK_DELAY_MSSBCLOUD_TEST_HOOK_MTIMESBCLOUD_TEST_HOOK_SLEEP_MS
printf 'plain release bytes' > "$T/rel"
printf 'xx%sSBCLOUD_TEST_HOOK%syy' "$OTHERS" "$LONGER" > "$T/good"
printf 'xx%s%syy' "$OTHERS" "$LONGER" > "$T/nobare"
printf 'xx%s%sSBCLOUD_TEST_HOOKyy' "$OTHERS" "$LONGER" > "$T/barelast"
printf 'release with SB_TEST_FAIL_PACK in it' > "$T/relhook"
printf 'release with SBCLOUD_TEST_HOOK_SLEEP_MS in it' > "$T/relother"
printf 'release with SBCLOUD_TEST_FROM_A_DEPENDENCY in it' > "$T/relnew"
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
row 1 relother good  # (a name the sources spell, but not a required one)
row 1 relnew good    # (a name the sources don't spell)
row 1 rel empty
row 1 rel missing
row 1 empty good
# (this script itself, with a TMPDIR it can't use: it must fail before writing anything)
if [ -z "${HNT_NESTED:-}" ]; then
  # (the script by its own name: this runs after the cd above, where "$0" as given may not resolve; and the exit must be
  #  the guard's 1 with its message, not any failure, #1043 Codex)
  rc=0; HNT_NESTED=1 TMPDIR="$T/no/such/dir" bash "./${0##*/}" > "$T/nested.out" 2>&1 || rc=$?
  [ $rc = 1 ] && grep -q "hook-names-test: can't make a temporary directory" "$T/nested.out" \
    && ! grep -q "hook-names-test: ok" "$T/nested.out" \
    || { echo "hook-names-test: with an unusable TMPDIR it exited $rc: $(head -c 200 "$T/nested.out")"; bad=1; }
fi
[ $bad = 0 ] && echo "hook-names-test: ok"
exit $bad
