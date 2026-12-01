#!/usr/bin/env bash
# The user-mode host inside a plain container (ruling Dec 1 2026: the host package runs inside a Docker container or a
# VM, unprivileged, without systemd and without root). A stock Node image, a non-root uid, no systemd, no capabilities.
#   scripts/host-user-docker.sh               the user-mode rows, the end-to-end one included (fake CLI), with no network
#   scripts/host-user-docker.sh --real-turn   one REAL turn (scripts/host-user-real-turn.mjs) with the person's own
#                                             `claude`, signed in as them on this machine: their ~/.claude and
#                                             ~/.claude.json are mounted (never read or copied by this script), the CLI
#                                             is installed in the container, and the network is on for the model's API
# The repository is mounted read-only and copied inside; the container is removed afterwards.
set -euo pipefail
IMAGE="node:24.21.0-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20"
CLAUDE_PKG="@anthropic-ai/claude-code"
root="$(cd "$(dirname "$0")/.." && pwd)"
common=(--rm --init --user "$(id -u):$(id -g)" --cap-drop ALL --security-opt no-new-privileges -e HOME=/tmp/home -v "$root:/src:ro")
prelude='test "$(id -u)" != 0
  if command -v systemctl >/dev/null 2>&1; then echo "systemctl is present: not a plain container" >&2; exit 1; fi
  mkdir -p /tmp/home /tmp/w && cp -r /src/. /tmp/w && cd /tmp/w'
if [ "${1:-}" = "--real-turn" ]; then
  [ -d "$HOME/.claude" ] || { echo "no ~/.claude here: sign in first (claude, then /login)" >&2; exit 2; }
  docker run "${common[@]}" -v "$HOME/.claude:/tmp/home/.claude" \
    $( [ -f "$HOME/.claude.json" ] && echo "-v $HOME/.claude.json:/tmp/home/.claude.json" ) \
    -e NPM_CONFIG_PREFIX=/tmp/npm "$IMAGE" sh -euc "$prelude
    npm install -g --silent $CLAUDE_PKG >/dev/null
    PATH=/tmp/npm/bin:\$PATH node scripts/host-user-real-turn.mjs"
else
  docker run "${common[@]}" --network none "$IMAGE" sh -euc "$prelude
    node --test test/fleet-host-user-*.test.mjs"
fi
