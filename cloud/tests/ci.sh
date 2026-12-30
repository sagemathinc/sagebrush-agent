#!/bin/bash
# CI for cloud/ (sb-cloud and cloud/search), with no R2 bucket and no secret: the unit tests, the release binary's hygiene, and the
# codex-final rows that need no DEV bucket, against SeaweedFS on loopback with throwaway credentials (#1010).
#   WEED=<path to the pinned weed, scripts/fetch-test-s3.sh> cloud/tests/ci.sh [static]
# With `static`: the unit tests and a few rows with a static build (musl), where some calls of Rust's standard library do less than in a
# normal one and say so nowhere. It needs musl-tools, the Rust target x86_64-unknown-linux-musl, strace and sudo.
# Every row in CI_ITEMS and CI_SLOW must print "ok"; a row that skips, or is missing, fails the job. Rows that need R2 run on the
# review VMs and in the DEV suite (tests/codex-final.sh with SBCLOUD_CREDS for DEV).
set -euo pipefail
cd "$(dirname "$0")/.."
CI_ITEMS="md1 hc1 ct1 ct2 ct3 ct4 in1"
CI_SLOW="em6 em7 em8 em9 em10 em11" # (minutes each, mostly waiting: run at the same time, after the others)
WEED=${WEED:?set WEED to the pinned weed binary (scripts/fetch-test-s3.sh)}
die() { echo "cloud ci: $*" >&2; exit 1; }

if [ "${1:-}" = static ]; then
  CI_ITEMS="nt11 nt19" CI_SLOW="nt20 nt21 nt22 nt23 nt24 nt25 nt26 nt27 nt28 nt29 nt30 nt31 nt32 nt33 wf1 wf5 wf7 wf10 wf11" T=x86_64-unknown-linux-musl; export CC_x86_64_unknown_linux_musl=musl-gcc
  cargo test --release --locked --features test-index-hooks --bin sb-cloud --target $T --target-dir target-static
  cargo build --release --locked --features test-index-hooks --target $T --target-dir target-static
  H=$PWD/target-static/$T/release/sb-cloud
  ../scripts/backup-static-check.sh "$H" || die "the static build isn't static"
else
cargo test --release --locked --target-dir target
# (the search index crate beside the CLI, cloud/search: its own tests, in debug as before #1010)
cargo test --locked --manifest-path search/Cargo.toml --target-dir target-search
cargo build --release --locked --target-dir target
cargo build --release --locked --features test-index-hooks --target-dir target-hooks
B=$PWD/target/release/sb-cloud H=$PWD/target-hooks/release/sb-cloud

# (the release binary holds none of the test hooks' names: they exist only in a test-index-hooks build. The check's
#  own rows run first; a missing, empty or unreadable binary fails it)
bash tests/hook-names-test.sh || die "hook-names.sh's own rows failed"
bash tests/hook-names.sh "$B" "$H" src ../backup/src || die "the test hooks' names are wrong in a build"
fi

# (SeaweedFS on loopback: S3 on 18333, its other ports beside it, all below the ephemeral range)
# (the cleanup never stops at a process that already exited: kill and wait may fail, rm still runs, and the exit status
#  stays the script's)
W=$(mktemp -d); WP=; trap 'rc=$?; [ -z "$WP" ] || { kill $WP 2>/dev/null; wait $WP 2>/dev/null; } || true; rm -rf "$W"; exit $rc' EXIT
KEY=ci$$ SECRET=s$(date +%s%N)
AWS_ACCESS_KEY_ID=$KEY AWS_SECRET_ACCESS_KEY=$SECRET "$WEED" mini -bucket=sbci -dir="$W" -ip=127.0.0.1 -ip.bind=127.0.0.1 \
  -master.port=18330 -volume.port=18331 -filer.port=18332 -s3.port=18333 -admin.port=18334 -admin.ui=false \
  -master.telemetry=false -webdav=false -volume.max=16 -master.volumeSizeLimitMB=64 > "$W/weed.log" 2>&1 & WP=$!
ready=
for _ in $(seq 300); do
  curl -fs -o /dev/null http://127.0.0.1:18332/buckets/sbci/ && curl -s -o /dev/null http://127.0.0.1:18333/ && { ready=1; break; }
  kill -0 $WP 2>/dev/null || { tail -n 20 "$W/weed.log"; die "weed exited"; }
  sleep 0.3
done
[ -n "$ready" ] || { tail -n 20 "$W/weed.log"; die "weed didn't answer within 90 s"; }
printf 'access_key_id=%s\nsecret_access_key=%s\ns3_endpoint=http://127.0.0.1:18333\n' "$KEY" "$SECRET" > "$W/creds"
chmod 600 "$W/creds"

# (both binaries the hooks build: only it may use a plain-HTTP loopback endpoint)
rows() { SBCLOUD_CREDS=$W/creds SBCLOUD_BUCKET=sbci SB=$H SBH=$H ITEMS="$1" bash tests/codex-final.sh > "$W/rows.$2" 2>&1; }
rows "$CI_ITEMS" 0 || { cat "$W/rows.0"; die "codex-final failed"; }
pids=; for i in $CI_SLOW; do rows "$i" "$i" & pids="$pids $!"; done
bad=; for p in $pids; do wait "$p" || bad=1; done
out=$(cat "$W"/rows.*); echo "$out"
[ -z "$bad" ] || die "codex-final failed"
for i in $CI_ITEMS $CI_SLOW; do
  grep -qx "ok   ($i)" <<<"$out" || die "row $i didn't run to ok (skipped or missing)"
  # (a row that skipped part of itself, saying so, and then printed ok, still skipped: any line saying "skip" that
  #  names the row as a word fails, in each form the rows use: "(v9) skipped: ...", "(dm1) as root: skipped",
  #  "(...: x1 skipped)")
  skips=$(grep -i 'skip' <<<"$out" | grep -E "(^|[^A-Za-z0-9])$i([^A-Za-z0-9]|\$)" || true)
  [ -z "$skips" ] || die "row $i skipped: $(head -n 1 <<<"$skips")"
done
echo "cloud ci: PASS (${1:-normal build}: $CI_ITEMS $CI_SLOW)"
