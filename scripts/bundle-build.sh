#!/bin/sh
# The agent as one self-contained, pinned file (the boot-install plan's agent bundle; the coordinator's ruling, Dec 4
# 2026): this checkout's package (npm pack) with its production dependencies installed from the shrinkwrap, packed so
# that the same commit gives the same bytes. A host is installed from it by scripts/user-install.sh, with no npm and no
# registry at install time.
#   scripts/bundle-build.sh OUT.tgz      (from a clean checkout; node and npm on PATH)
# - npm runs with an empty environment (HOME a fresh directory, no user or global npmrc), the public registry named
#   explicitly, --ignore-scripts and --omit=dev: nothing the build machine's settings choose, and no package's
#   install scripts. A dependency that declares one (preinstall, install, postinstall) fails the build, since the bundle
#   must work without it.
# - The tarball: names sorted, every mtime the commit's time, uid/gid 0, modes u+rwX,go+rX,go-w, gzip -n.
# - It prints the file count and the sha256, for matching the CI run's artifact.
set -eu
out=${1:?usage: scripts/bundle-build.sh OUT.tgz}
case $out in /*) ;; *) out=$(pwd)/$out ;; esac
root=$(git rev-parse --show-toplevel)
cd "$root"
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "bundle-build: the checkout has changes" >&2; exit 1; }
epoch=$(git log -1 --format=%ct)
node=$(command -v node) npm=$(command -v npm)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/sb-bundle.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/home" "$work/pack"
: > "$work/npmrc-user"; : > "$work/npmrc-global"
run_npm() { env -i HOME="$work/home" PATH="$(dirname "$node"):/usr/bin:/bin" npm_config_userconfig="$work/npmrc-user" npm_config_globalconfig="$work/npmrc-global" \
  "$npm" --registry=https://registry.npmjs.org/ --ignore-scripts --no-audit --no-fund --no-update-notifier "$@"; }
run_npm pack --pack-destination "$work/pack" >/dev/null 2>&1
tar -xzf "$work/pack"/*.tgz -C "$work"
(cd "$work/package" && run_npm ci --omit=dev >/dev/null)
# (a dependency whose install scripts the bundle skipped: refused, never shipped half-installed)
bad=$(cd "$work/package" && "$node" -e '
  const fs = require("fs"), path = require("path");
  const out = [];
  const walk = (d) => { for (const n of fs.readdirSync(d)) { const p = path.join(d, n);
    if (n.startsWith("@")) { walk(p); continue; }
    let j; try { j = JSON.parse(fs.readFileSync(path.join(p, "package.json"), "utf8")); } catch { continue; }
    const s = j.scripts || {};
    if (s.preinstall || s.install || s.postinstall) out.push(j.name);
    if (fs.existsSync(path.join(p, "node_modules"))) walk(path.join(p, "node_modules")); } };
  walk("node_modules");
  process.stdout.write(out.join(" "));')
[ -z "$bad" ] || { echo "bundle-build: dependencies with install scripts the bundle would skip: $bad" >&2; exit 1; }
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' --format=gnu \
  -C "$work" -cf - package | gzip -9n > "$out"
count=$(tar -tzf "$out" | wc -l)
echo "bundle-build: $(basename "$out") files=$count sha256=$(sha256sum "$out" | cut -d' ' -f1)"
