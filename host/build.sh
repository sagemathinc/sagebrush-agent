#!/usr/bin/env bash
# Build sagebrush-host for one target with Bun 1.4.5 (`bun build --compile`). The output file is always named
# sagebrush-host (Bun embeds the name), so two builds of one commit are byte-identical.
#   host/build.sh [bun-linux-x64|bun-linux-arm64|bun-darwin-arm64|bun-darwin-x64|bun-windows-x64]  -> dist/<target>/sagebrush-host
set -euo pipefail
cd "$(dirname "$0")/.."
target="${1:-bun-linux-x64}"
BUN="${BUN:-bun}"
v="$("$BUN" --version)"; [ "$v" = "1.4.5" ] || { echo "host/build.sh: Bun 1.4.5 required (found $v); set BUN=/path/to/bun" >&2; exit 2; }
out="dist/$target"; mkdir -p "$out"
"$BUN" build --compile --target="$target" host/main.ts --outfile "$out/sagebrush-host"
sha256sum "$out/sagebrush-host" 2>/dev/null || shasum -a 256 "$out/sagebrush-host"
