#!/bin/bash
# The test scripts' teardown (tests/lib.sh), against DEV R2: a volume that already existed is never destroyed, and a
# failed teardown fails the run. Needs SBCLOUD_CREDS and SBCLOUD_BUCKET (DEV); SB is the binary.
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
export SBCLOUD_PASSWORD=${SBCLOUD_PASSWORD:-e2e-pass}
T=$(cd "$(dirname "$0")" && pwd); W=$(mktemp -d); cd "$W" || exit 1
fail() { echo "FAIL: $*"; exit 1; }
# (1) a volume that exists before the run: sb_init_owned refuses it and teardown leaves it alone
PRE=e2e-teardown-pre-$(date +%s)-$$-$RANDOM
SBCLOUD_NAME=$PRE $B init >/dev/null || fail "creating the pre-existing volume"
trap 'SBCLOUD_NAME=$PRE $B destroy "$PRE" --yes >/dev/null 2>&1; rm -rf "$W"' EXIT
( . "$T/lib.sh"; export SBCLOUD_NAME=$PRE
  sb_init_owned && exit 3          # (must refuse: it already existed)
  [ ${#SB_OWNED[@]} = 0 ] || exit 4
  sb_destroy_owned || exit 5 ) ; rc=$?
[ $rc = 0 ] || fail "lib.sh took or destroyed a pre-existing volume (rc $rc)"
SBCLOUD_NAME=$PRE $B --json status >/dev/null || fail "the pre-existing volume is gone"
# (2) names are unique within a second
( . "$T/lib.sh"; a=$(sb_vol x); b=$(sb_vol x); [ "$a" != "$b" ] ) || fail "two sb_vol names in a row are equal"
# (3) a failed teardown fails the run: a binary whose destroy always fails
cat > fakesb <<SH
#!/bin/bash
[ "\$1" = destroy ] && { echo "AccessDenied" >&2; exit 1; }
exec "$B" "\$@"
SH
chmod +x fakesb
SB="$W/fakesb" ITEMS=7 "$T/codex-final.sh" > cf.out 2>&1; rc=$?
grep -q "TEARDOWN FAILED" cf.out || { cat cf.out; fail "a failed teardown wasn't reported"; }
[ $rc != 0 ] || { cat cf.out; fail "a failed teardown still exited 0"; }
# (the volume that run left behind: destroyed here with the real binary)
v=$(grep -o "volume [^ ]* was not destroyed" cf.out | head -1 | cut -d' ' -f2)
[ -n "$v" ] && SBCLOUD_NAME=$v $B destroy "$v" --yes >/dev/null 2>&1
echo "PASS (teardown)"
