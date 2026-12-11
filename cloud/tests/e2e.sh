#!/bin/bash
# End-to-end test against DEV R2: two "devices" (folders A and B) on one fresh volume. Exits non-zero on the first failure.
# Needs SBCLOUD_PASSWORD (any value). Uses a fresh volume name each run (vols/e2e-<time>/).
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
. "$(dirname "$0")/lib.sh"
export SBCLOUD_NAME=$(sb_vol e2e) SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-e2e-pass}
# (the volume, if this run created it, is destroyed on exit, pass or fail; a failed teardown fails the run;
#  SBCLOUD_KEEP=1 keeps it)
W=$(mktemp -d); cd "$W"; trap 'rc=$?; sb_destroy_owned || rc=1; rm -rf "$W" "$(sb_state_file "$SBCLOUD_NAME")"; exit $rc' EXIT
fail() { echo "FAIL: $*"; exit 1; }
expect() { local want=$1; shift; "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -eq $want ] || { cat out.txt err.txt; fail "$* exited $rc, wanted $want"; }; }
mkdir -p A/sub && echo one > A/a.txt && head -c 3000000 /dev/urandom > A/sub/big.bin
sb_init_owned || fail "init"
expect 0 $B push A --plan
[ "$($B --json status | python3 -c 'import json,sys;print(json.load(sys.stdin)["head"])')" = None ] || fail "--plan moved HEAD"
expect 0 $B push A
expect 0 $B sync B
cmp A/a.txt B/a.txt && cmp A/sub/big.bin B/sub/big.bin || fail "pull differs"
$B --json status B | python3 -c 'import json,sys;d=json.load(sys.stdin);s=d["vs_head"];assert s["files_new"]==0 and s["files_changed"]==0, s' || fail "a pulled folder looks changed"
expect 0 $B sync B; grep -q "up to date" out.txt || fail "sync of an unchanged folder did something"
echo "A edit" >> A/a.txt
expect 0 $B sync A
echo "B edit" >> B/a.txt
expect 3 $B push B
expect 4 $B sync B
expect 0 $B pull --to B --delete
cmp A/a.txt B/a.txt || fail "pull --delete did not take HEAD"
rm A/a.txt; expect 0 $B sync A; expect 0 $B sync B; [ ! -e B/a.txt ] || fail "a deletion did not propagate"
expect 0 $B cat sub/big.bin --range 100:116; [ "$(cat out.txt | od -An -tx1)" = "$(head -c 116 A/sub/big.bin | tail -c 16 | od -An -tx1)" ] || fail "cat --range bytes differ"
expect 0 $B ls -r; grep -q "sub/big.bin" out.txt || fail "ls -r"
expect 0 $B log; [ "$(wc -l < out.txt)" -ge 3 ] || fail "log too short"
# two racing pushes from one base: exactly one wins, the other exits 3 (CAS)
echo x > A/r1; cp -r A C; set_base_c() { python3 - "$@" <<'PY'
import json,os,sys
p=os.path.expanduser("~/.sb-cloud/%s/%s.json"%(os.environ["SBCLOUD_BUCKET"],os.environ["SBCLOUD_NAME"])); st=json.load(open(p))
st[os.path.realpath("C")]=st[os.path.realpath("A")]; json.dump(st,open(p,"w"))
PY
}; set_base_c; echo y > C/r2
( $B push A >/dev/null 2>&1; echo $? > rcA ) & ( $B push C >/dev/null 2>&1; echo $? > rcC ) & wait
[ "$(sort rcA rcC | tr '\n' ' ')" = "0 3 " ] || fail "racing pushes: $(cat rcA) $(cat rcC), wanted one 0 and one 3"
# racy files (git's rule): a file recorded within the parent's scan tick is re-read; unchanged -> unmodified, changed -> changed
mkdir -p R && echo future > R/fut.txt && touch -d "+1 hour" R/fut.txt && echo old > R/old.txt && touch -d "2 hours ago" R/old.txt
expect 0 $B push R --force
chg() { $B --json status R "$@" | python3 -c 'import json,sys;print(json.load(sys.stdin)["vs_head"]["files_changed"])'; }
[ "$(chg)" = 0 ] || fail "an unchanged racy file counted as changed"
[ "$(chg --hash)" = 0 ] || fail "--hash counted unchanged files as changed"
printf 'FUTURE\n' > R/fut.txt; touch -d "+1 hour" R/fut.txt
[ "$(chg)" = 1 ] || fail "a same-size edit to a racy file was missed"
# step 2: rm to Trash and restore (tree edits), push --keep-both (three-way merge)
expect 0 $B push A --force; expect 0 $B pull --to B --delete
expect 0 $B rm sub; expect 0 $B ls; grep -q "^sub/" out.txt && fail "rm left sub/ in HEAD"
expect 0 $B restore; grep -q "/sub" out.txt || fail "sub not listed in the Trash"
expect 0 $B restore sub; expect 0 $B ls -r; grep -q "sub/big.bin" out.txt || fail "restore did not bring sub/big.bin back"
expect 0 $B sync A; expect 0 $B sync B
echo "A side" > A/k.txt; echo new > A/new.txt; expect 0 $B push A
echo "B side" > B/k.txt; expect 3 $B push B
expect 0 $B push B --keep-both
[ "$(cat B/k.txt)" = "A side" ] || fail "keep-both: theirs not at the name"
[ "$(cat B/k.txt.conflict-*)" = "B side" ] || fail "keep-both: ours not kept beside"
[ -e B/new.txt ] || fail "keep-both: their new file missing"
expect 0 $B sync A; [ -e A/k.txt.conflict-* ] 2>/dev/null || ls A/k.txt.conflict-* >/dev/null || fail "the merge did not reach A"
# sync merges automatically when both changed different paths (exit 0), and stops only on a real conflict (exit 4)
expect 0 $B push A --force; expect 0 $B pull --to B --delete
echo x1 > A/onlyA.txt; expect 0 $B push A
echo y1 > B/onlyB.txt; expect 0 $B sync B
[ -e B/onlyA.txt ] && [ -e B/onlyB.txt ] || fail "clean merge in sync: both files should be in B"
expect 0 $B sync A; [ -e A/onlyB.txt ] || fail "the merge did not reach A"
# exact renames are followed: A moves m/x -> n/x, B edits m/x: the edit lands at n/x, cleanly (sync exit 0)
expect 0 $B push A --force; expect 0 $B pull --to B --delete
mkdir -p A/m && echo "orig x" > A/m/x && expect 0 $B push A && expect 0 $B sync B
mkdir -p A/n && mv A/m/x A/n/x && expect 0 $B push A
echo "edited by B" > B/m/x; expect 0 $B sync B
[ "$(cat B/n/x)" = "edited by B" ] && [ ! -e B/m/x ] || fail "the edit did not follow the rename"
# file vs directory at one name: a conflict; keep-both keeps both
expect 0 $B sync A; echo f > A/fv; expect 0 $B push A; expect 0 $B sync B
rm A/fv; mkdir A/fv; echo in > A/fv/inner; expect 0 $B push A
echo "B edit" > B/fv; expect 4 $B sync B; expect 0 $B push B --keep-both
[ -f B/fv/inner ] && ls B/fv.conflict-* >/dev/null 2>&1 || fail "file vs dir: both not kept"
# case collisions: on a case-folding filesystem (simulated), a pull refuses paths that differ only in case
expect 0 $B sync A; echo a > A/Case.txt; echo b > A/case.txt; expect 0 $B push A
SBCLOUD_TEST_CASEFOLD=1 expect 1 $B pull --to CF; grep -q "differ only in case" err.txt || fail "no case-collision refusal"
# diff: what the others changed since this folder last synced (base:DIR -> HEAD), renames included
expect 0 $B sync A; expect 0 $B sync B
mv A/n/x A/moved_x; echo dnew > A/dnew; expect 0 $B push A
( cd B && expect 0 $B diff ) ; grep -q "R /n/x -> /moved_x" out.txt 2>/dev/null || (cd B && $B diff | grep -q "R /n/x -> /moved_x") || fail "diff did not show the rename"
(cd B && $B diff | grep -q "+ /dnew") || fail "diff did not show the added file"
# status lists the local changes a push would send (against the folder's base)
expect 0 $B sync A; echo changed >> A/dnew; echo brandnew > A/bn; rm A/moved_x
$B --json status A | python3 -c '
import json,sys
c={(x["kind"],x["path"]) for x in json.load(sys.stdin)["local_changes"]}
want={("M","/dnew"),("+","/bn"),("-","/moved_x")}
assert want<=c, c' || fail "status did not list the local changes"
# versions: log PATH lists the versions where it changed; cat/ls/pull --rev read an older version
expect 0 $B sync A; echo v1 > A/hist; expect 0 $B push A; echo v2 > A/hist; expect 0 $B push A
expect 0 $B log hist; [ "$(grep -c "added\|changed" out.txt)" -ge 2 ] || fail "log PATH missed versions"
[ "$($B cat hist --rev HEAD~1)" = v1 ] || fail "cat --rev HEAD~1"
echo "PASS ($SBCLOUD_NAME)"
