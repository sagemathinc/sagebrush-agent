#!/usr/bin/env bash
# The user-mode host inside a plain container (ruling Dec 1 2026: the host package runs inside a Docker container or a
# VM, unprivileged, without systemd and without root). A stock Node image, a non-root uid, no systemd, no capabilities.
#   scripts/host-user-docker.sh               the user-mode rows, the end-to-end one included (fake CLI), with no network
#   scripts/host-user-docker.sh --real-turn [real-turn args...]
#       one REAL turn (scripts/host-user-real-turn.mjs, its args passed: --cli claude|codex|opencode, --model,
#       --ollama) with the real CLI installed in the container, on the host's network (the model's API, or a local
#       Ollama on this machine). The credential: SB_ENV_FILE, a 0600 file of KEY=value lines (an API key, passed with
#       --env-file, never on a command line or in an image layer); else the person's own login on this machine for that
#       CLI (~/.claude and ~/.claude.json, or ~/.codex, mounted); opencode with --ollama needs none. This script never
#       reads, copies or prints a credential.
# The repository is mounted read-only and copied inside; the container is removed afterwards.
# Runs under Docker, or podman as `docker` (podman-docker, or a link to podman), told apart by `docker info`. Not
# covered: Docker's own CLI pointed at podman's socket, which would be taken for Docker (podman then refuses uid=).
set -euo pipefail
IMAGE="node:24.21.0-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20"
pkg_of() { case "$1" in claude) echo "@anthropic-ai/claude-code";; codex) echo "@openai/codex";; opencode) echo "opencode-ai";; esac; }
root="$(cd "$(dirname "$0")/.." && pwd)"
# (HOME is a tmpfs the container's user owns: a login mounted under it would otherwise leave it root's, unwritable;
#  exec, since the pinned CLIs are installed on first use under HOME's tool cache and run from there: Docker's and
#  podman's tmpfs default to noexec, where they can't be run at all. Podman, as `docker` too, refuses uid= and gid=
#  there: its U gives the tmpfs to the container's user instead. Rootless, keep-id makes that user this one, as Docker's
#  --user does, not a subordinate uid that can't read this checkout's owner-only files. Podman is told by its own
#  field, Host.BuildahVersion, which Docker's info doesn't have: its template fails there, so a word in a Docker
#  daemon's labels can't be taken for it. Only a query that succeeds with one version-shaped line counts: a wrapper's
#  banner on stdout, or anything else, is Docker)
own="uid=$(id -u),gid=$(id -g)"; userns=(); version_re='^[0-9]+(\.[0-9]+)+([-+~][0-9A-Za-z.]+)?$'
if bv="$(docker info --format '{{.Host.BuildahVersion}}' 2>/dev/null)" && [[ "$bv" =~ $version_re ]]; then
  own=U; userns=(--userns=keep-id)
fi
common=(--rm --init --user "$(id -u):$(id -g)" ${userns[@]+"${userns[@]}"} --cap-drop ALL --security-opt no-new-privileges
  -e HOME=/tmp/home --tmpfs "/tmp/home:$own,mode=0700,exec" -v "$root:/src:ro")
# (one command per line: under sh -e a failure inside an && list doesn't stop the script, so a copy that failed went on
#  from / with a misleading error)
prelude='test "$(id -u)" != 0
  if command -v systemctl >/dev/null 2>&1; then echo "systemctl is present: not a plain container" >&2; exit 1; fi
  mkdir -p /tmp/home /tmp/w
  cp -r /src/. /tmp/w
  cd /tmp/w'
if [ "${1:-}" = "--real-turn" ]; then
  shift
  cli=claude; prev=""
  for a in "$@"; do [ "$prev" = "--cli" ] && cli="$a"; prev="$a"; done
  pkg="$(pkg_of "$cli")"; [ -n "$pkg" ] || { echo "--cli: claude, codex or opencode" >&2; exit 2; }
  cred=()
  if [ -n "${SB_ENV_FILE:-}" ]; then
    [ -f "$SB_ENV_FILE" ] && [ "$(stat -c %a "$SB_ENV_FILE")" = 600 ] || { echo "SB_ENV_FILE must be a 0600 file" >&2; exit 2; }
    cred=(--env-file "$SB_ENV_FILE")
  elif [ "$cli" = claude ] && [ -d "$HOME/.claude" ]; then
    cred=(-v "$HOME/.claude:/tmp/home/.claude")
    [ -f "$HOME/.claude.json" ] && cred+=(-v "$HOME/.claude.json:/tmp/home/.claude.json")
  elif [ "$cli" = codex ] && [ -d "$HOME/.codex" ]; then
    cred=(-v "$HOME/.codex:/tmp/home/.codex")
  fi
  # (the real-turn args, each quoted for the inner shell)
  q=""; for a in "$@"; do q="$q '$(printf %s "$a" | sed "s/'/'\\\\''/g")'"; done
  # (the slim image has no CA certificates: a CLI that uses the system's roots, as codex does, gets this machine's,
  #  read-only; claude and opencode carry their own)
  certs=(); [ -d /etc/ssl/certs ] && certs=(-v /etc/ssl/certs:/etc/ssl/certs:ro)
  docker run "${common[@]}" --network host ${certs[@]+"${certs[@]}"} ${cred[@]+"${cred[@]}"} -e NPM_CONFIG_PREFIX=/tmp/npm "$IMAGE" sh -euc "$prelude
    npm install -g --silent $pkg >/dev/null || { echo 'installing the $cli CLI failed' >&2; exit 1; }
    PATH=/tmp/npm/bin:\$PATH node scripts/host-user-real-turn.mjs $q"
else
  docker run "${common[@]}" --network none "$IMAGE" sh -euc "$prelude
    node --test test/fleet-host-user-*.test.mjs"
fi
