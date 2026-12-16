#!/bin/bash
# CI for cloud/ (sb-cloud and cloud/search), with no R2 bucket and no secret: the unit tests, the release binary's hygiene, and the
# codex-final rows that need no DEV bucket, against SeaweedFS on loopback with throwaway credentials (#1010).
#   WEED=<path to the pinned weed, scripts/fetch-test-s3.sh> cloud/tests/ci.sh
# Every row in CI_ITEMS must print "ok"; a row that skips, or is missing, fails the job. Rows that need R2 run on the
# review VMs and in the DEV suite (tests/codex-final.sh with SBCLOUD_CREDS for DEV).
set -euo pipefail
cd "$(dirname "$0")/.."
CI_ITEMS="md1 ct1 ct2 ct3 ct4"
WEED=${WEED:?set WEED to the pinned weed binary (scripts/fetch-test-s3.sh)}
die() { echo "cloud ci: $*" >&2; exit 1; }

cargo test --release --locked --target-dir target
# (the search index crate beside the CLI, cloud/search: its own tests, in debug as before #1010)
cargo test --locked --manifest-path search/Cargo.toml --target-dir target-search
cargo build --release --locked --target-dir target
cargo build --release --locked --features test-index-hooks --target-dir target-hooks
B=$PWD/target/release/sb-cloud H=$PWD/target-hooks/release/sb-cloud

# (the release binary holds none of the test hooks' names: they exist only in a test-index-hooks build)
# (both binaries must be there and readable: grep's "no match" (1) is told apart from its failure to read (2))
for f in "$B" "$H"; do [ -f "$f" ] && [ -r "$f" ] && [ -s "$f" ] || die "no readable binary at $f"; done
for n in SB_TEST_FAIL_PACK SB_TEST_PUT_DELAY_MS SBCLOUD_TEST_MKDIR_RACE SBCLOUD_TEST_HOOK SBCLOUD_TEST_FREE_BYTES; do
  rc=0; grep -aq "$n" "$B" || rc=$?
  case $rc in 0) die "the release binary holds the test hook name $n";; 1) ;; *) die "couldn't read the release binary ($rc)";; esac
  rc=0; grep -aq "$n" "$H" || rc=$?
  [ $rc = 0 ] || die "the hooks build lacks $n, or couldn't be read ($rc): is this check still checking anything?"
done

# (SeaweedFS on loopback: S3 on 18333, its other ports beside it, all below the ephemeral range)
W=$(mktemp -d); trap 'kill $WP 2>/dev/null; wait $WP 2>/dev/null; rm -rf "$W"' EXIT
KEY=ci$$ SECRET=s$(date +%s%N)
AWS_ACCESS_KEY_ID=$KEY AWS_SECRET_ACCESS_KEY=$SECRET "$WEED" mini -bucket=sbci -dir="$W" -ip=127.0.0.1 -ip.bind=127.0.0.1 \
  -master.port=18330 -volume.port=18331 -filer.port=18332 -s3.port=18333 -admin.port=18334 -admin.ui=false \
  -master.telemetry=false -webdav=false -volume.max=16 -master.volumeSizeLimitMB=64 > "$W/weed.log" 2>&1 & WP=$!
for _ in $(seq 300); do
  curl -fs -o /dev/null http://127.0.0.1:18332/buckets/sbci/ && curl -s -o /dev/null http://127.0.0.1:18333/ && break
  kill -0 $WP 2>/dev/null || { tail -n 20 "$W/weed.log"; die "weed exited"; }
  sleep 0.3
done
printf 'access_key_id=%s\nsecret_access_key=%s\ns3_endpoint=http://127.0.0.1:18333\n' "$KEY" "$SECRET" > "$W/creds"
chmod 600 "$W/creds"

# (both binaries the hooks build: only it may use a plain-HTTP loopback endpoint)
out=$(SBCLOUD_CREDS=$W/creds SBCLOUD_BUCKET=sbci SB=$H SBH=$H ITEMS="$CI_ITEMS" bash tests/codex-final.sh 2>&1) || { echo "$out"; die "codex-final failed"; }
echo "$out"
for i in $CI_ITEMS; do
  grep -qx "ok   ($i)" <<<"$out" || die "row $i didn't run to ok (skipped or missing)"
  # (a row that skipped part of itself, saying so, and then printed ok, still skipped: any line saying "skip" that
  #  names the row as a word fails, in each form the rows use: "(v9) skipped: ...", "(dm1) as root: skipped",
  #  "(...: x1 skipped)")
  skips=$(grep -i 'skip' <<<"$out" | grep -E "(^|[^A-Za-z0-9])$i([^A-Za-z0-9]|\$)" || true)
  [ -z "$skips" ] || die "row $i skipped: $(head -n 1 <<<"$skips")"
done
echo "cloud ci: PASS ($CI_ITEMS)"
