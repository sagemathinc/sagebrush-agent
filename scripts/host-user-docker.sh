#!/usr/bin/env bash
# The user-mode host inside a plain container (ruling Dec 1 2026: the host package runs inside a Docker container or a
# VM, unprivileged, without systemd and without root). A stock Node image, a non-root uid, no network, no systemd, no
# capabilities: the user-mode rows run there, the end-to-end one included (pair on a keyless state directory, run,
# a device-signed grant, the agent's turn answering the person through the fake CLI, SIGTERM's drain).
#   scripts/host-user-docker.sh            (needs docker; the repository is mounted read-only and copied inside)
set -euo pipefail
IMAGE="node:24.21.0-bookworm-slim@sha256:d6aa754f16b3197301076f047b5def2f02ea1dbbc2ca920407d46d7ec7f87b20"
root="$(cd "$(dirname "$0")/.." && pwd)"
docker run --rm --init --user 1000:1000 --network none --cap-drop ALL --security-opt no-new-privileges \
  -e HOME=/tmp/home -v "$root:/src:ro" "$IMAGE" sh -euc '
    test "$(id -u)" != 0
    if command -v systemctl >/dev/null 2>&1; then echo "systemctl is present: not a plain container" >&2; exit 1; fi
    mkdir -p /tmp/home /tmp/w && cp -r /src/. /tmp/w && cd /tmp/w
    node --test test/fleet-host-user-*.test.mjs'
