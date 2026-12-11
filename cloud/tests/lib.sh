# Shared by the live test scripts (sourced). Test volumes are created fresh, and destroyed only if this run created
# them: never a volume that already existed, never an inherited SBCLOUD_NAME. A failed teardown fails the run.
# Needs B (the binary) and SBCLOUD_BUCKET set.

unset SBCLOUD_NAME
SB_OWNED=()

# A fresh, unique volume name: PREFIX-<seconds>-<pid>-<random> (two runs in the same second can't share one).
sb_vol() { echo "$1-$(date +%s)-$$-$RANDOM"; }

# init the volume SBCLOUD_NAME; it becomes this run's (destroyed at the end) only if this init created it. A volume
# that already exists is refused: the run fails without touching it.
sb_init_owned() {
  local out
  out=$($B --json init) || { echo "init of $SBCLOUD_NAME failed"; return 1; }
  if python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("created") is True else 1)' <<< "$out"; then
    SB_OWNED+=("$SBCLOUD_NAME")
  else
    echo "volume $SBCLOUD_NAME already existed: not this run's, left alone"; return 1
  fi
}

# Destroy every volume this run created (SBCLOUD_KEEP=1: keep them). Returns non-zero if any teardown failed.
sb_destroy_owned() {
  [ -n "${SBCLOUD_KEEP:-}" ] && { SB_OWNED=(); return 0; }
  local rc=0 v
  for v in "${SB_OWNED[@]}"; do
    SBCLOUD_NAME="$v" $B destroy "$v" --yes >/dev/null 2>&1 || { echo "TEARDOWN FAILED: volume $v was not destroyed"; rc=1; }
  done
  SB_OWNED=()
  return $rc
}

# This machine's folder-state file for a volume (keyed by bucket and volume).
sb_state_file() { echo "$HOME/.sb-cloud/$SBCLOUD_BUCKET/$1.json"; }
