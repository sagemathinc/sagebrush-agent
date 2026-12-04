#!/usr/bin/env bash
# apt-install.sh PACKAGE...: apt-get update and install with a bound on each try, 3 tries each.  On GitHub's runners
# apt-get has hung silently until the job's timeout (musl-tools in the backup and launcher jobs, about 35-40 min each
# time, Dec 3 2026); a passing update takes seconds and the install of a small package under a minute, so each try gets
# a timeout and the next try starts clean.  Run as root (sudo scripts/apt-install.sh ...): timeout then signals apt-get
# itself, so a killed try leaves no apt-get holding the lists or dpkg lock.
set -euo pipefail
[ "$#" -gt 0 ] || { echo "usage: apt-install.sh PACKAGE..." >&2; exit 2; }
opts=(-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o DPkg::Lock::Timeout=60)
try() {   # try LABEL SECONDS COMMAND...
  local label=$1 secs=$2; shift 2
  for n in 1 2 3; do
    if timeout -k 10 "$secs" "$@"; then return 0; fi
    [ "$n" = 3 ] && { echo "::error::apt-get $label failed or stalled 3 times"; return 1; }
    echo "::warning::apt-get $label try $n failed or stalled (${secs}s); trying again"
    sleep 5
  done
}
try update 90 apt-get "${opts[@]}" update
try install 300 env DEBIAN_FRONTEND=noninteractive apt-get "${opts[@]}" install -y --no-install-recommends "$@"
