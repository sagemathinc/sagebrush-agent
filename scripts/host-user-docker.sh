#!/usr/bin/env bash
# The user-mode host inside a plain container (ruling Dec 1 2026: the host package runs inside a Docker container or a
# VM, unprivileged, without systemd and without root). A stock Node image, a non-root uid, no systemd, no capabilities.
#   scripts/host-user-docker.sh               the user-mode rows, the end-to-end one included (fake CLI), with no network
#   scripts/host-user-docker.sh --real-turn   one REAL turn (scripts/host-user-real-turn.mjs) with the real `claude`,
#                                             installed in the container, the network on for the model's API. Its
#                                             credential: SB_ENV_FILE, a 0600 file of `ANTHROPIC_API_KEY=...` (an API key,
#                                             passed with --env-file, never on a command line or in an image layer), else
#                                             the person's own login on this machine (~/.claude and ~/.claude.json
#                                             mounted). This script never reads, copies or prints either.
# The repository is mounted read-only and copied inside; the container is removed afterwards.
set -euo pipefail
IMAGE="node:24.21.0-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20"
CLAUDE_PKG="@anthropic-ai/claude-code"
root="$(cd "$(dirname "$0")/.." && pwd)"
# (HOME is a tmpfs the container's user owns: a login mounted under it would otherwise leave it root's, unwritable)
common=(--rm --init --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges -e HOME=/tmp/home
  --tmpfs "/tmp/home:uid=$(id -u),gid=$(id -g),mode=0700" -v "$root:/src:ro")
prelude='test "$(id -u)" != 0
  if command -v systemctl >/dev/null 2>&1; then echo "systemctl is present: not a plain container" >&2; exit 1; fi
  mkdir -p /tmp/home /tmp/w && cp -r /src/. /tmp/w && cd /tmp/w'
if [ "${1:-}" = "--real-turn" ]; then
  if [ -n "${SB_ENV_FILE:-}" ]; then
    [ -f "$SB_ENV_FILE" ] && [ "$(stat -c %a "$SB_ENV_FILE")" = 600 ] || { echo "SB_ENV_FILE must be a 0600 file" >&2; exit 2; }
    cred=(--env-file "$SB_ENV_FILE")
  else
    [ -d "$HOME/.claude" ] || { echo "no credential: set SB_ENV_FILE, or sign in here first (claude auth login)" >&2; exit 2; }
    cred=(-v "$HOME/.claude:/tmp/home/.claude")
    [ -f "$HOME/.claude.json" ] && cred+=(-v "$HOME/.claude.json:/tmp/home/.claude.json")
  fi
  docker run "${common[@]}" "${cred[@]}" -e NPM_CONFIG_PREFIX=/tmp/npm "$IMAGE" sh -euc "$prelude
    npm install -g --silent $CLAUDE_PKG >/dev/null || { echo 'installing the claude CLI failed' >&2; exit 1; }
    PATH=/tmp/npm/bin:\$PATH node scripts/host-user-real-turn.mjs"
else
  docker run "${common[@]}" --network none "$IMAGE" sh -euc "$prelude
    node --test test/fleet-host-user-*.test.mjs"
fi
