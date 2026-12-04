#!/bin/sh
# The agent as one self-contained, pinned file (the boot-install plan's agent bundle; the coordinator's ruling, Dec 4
# 2026): this checkout's package (npm pack) with its production dependencies installed from the shrinkwrap, packed so
# that the same commit gives the same bytes. A host is installed from it by scripts/user-install.sh, with no npm and no
# registry at install time.
#   [VERSION=X] [FLAVOR=full|pod] scripts/bundle.sh OUT.tgz      (from a clean checkout; node and npm on PATH)
# - FLAVOR: full (the default), the agent for a person's own computer; or pod, the agent for a GPU pod, without the
#   Claude Agent SDK and its platform binaries (scripts/bundle-prune.mjs: about 390 of the full bundle's 426 MB), so
#   the pod's install at boot is quick. A pod's host runs no Claude turns itself.
# - VERSION: the release's version (a tag's, without its v), stamped into the packed copy's package.json and
#   npm-shrinkwrap.json, never into the checkout: a pre-release's version isn't committed.
# - Built from the commit's own files (git archive HEAD): nothing untracked or modified can reach the package.
# - Not a release build recipe of the root (lease) path: the bundle is a user-mode host's install, outside that release.
# - npm runs with an empty environment (HOME a fresh directory, no user or global npmrc), the public registry named
#   explicitly, --ignore-scripts and --omit=dev: nothing the build machine's settings choose, and no package's
#   install scripts. A dependency that needs one (a preinstall, install or postinstall script, or a binding.gyp that
#   npm would build) fails the build, since the bundle must work without it (scripts/bundle-install-scripts.mjs).
# - The tarball: names sorted, every mtime the commit's time, uid/gid 0, modes u+rwX,go+rX,go-w, gzip -n.
# - It prints the file count and the sha256, for matching the CI run's artifact.
set -eu
# (no ambient archiver options: TAR_OPTIONS could drop a member, GZIP change the bytes)
unset TAR_OPTIONS GZIP XZ_OPT XZ_DEFAULTS
out=${1:?usage: scripts/bundle.sh OUT.tgz}
flavor=${FLAVOR:-full}
case $flavor in full|pod) ;; *) echo "bundle: FLAVOR is full or pod, not $flavor" >&2; exit 1 ;; esac
# (VERSION, checked first: SemVer exactly as written, no leading zeros, no build metadata; npm would otherwise normalize
#  it, and the release's check of the stamped version against its tag would only catch that after the build)
id='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
if [ -n "${VERSION:-}" ]; then
  case $VERSION in *[!0-9A-Za-z.-]*) echo "bundle: VERSION is not a version: $VERSION" >&2; exit 1 ;; esac
  printf '%s\n' "$VERSION" | grep -Exq "(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-$id(\.$id)*)?" \
    || { echo "bundle: VERSION is not a version: $VERSION" >&2; exit 1; }
fi
case $out in /*) ;; *) out=$(pwd)/$out ;; esac
root=$(git rev-parse --show-toplevel)
cd "$root"
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "bundle: the checkout has changes" >&2; exit 1; }
epoch=$(git log -1 --format=%ct)
node=$(command -v node) npm=$(command -v npm)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/sb-bundle.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/home" "$work/pack" "$work/src"
# (the commit's files only)
git archive --format=tar HEAD | tar -xf - -C "$work/src"
: > "$work/npmrc-user"; : > "$work/npmrc-global"
run_npm() { env -i HOME="$work/home" PATH="$(dirname "$node"):/usr/bin:/bin" npm_config_userconfig="$work/npmrc-user" npm_config_globalconfig="$work/npmrc-global" \
  "$npm" --registry=https://registry.npmjs.org/ --ignore-scripts --no-audit --no-fund --no-update-notifier "$@"; }
(cd "$work/src" && run_npm pack --pack-destination "$work/pack" >/dev/null 2>&1)
tar -xzf "$work/pack"/*.tgz -C "$work"
if [ -n "${VERSION:-}" ]; then
  (cd "$work/package" && run_npm version "$VERSION" --no-git-tag-version --allow-same-version >/dev/null)
fi
[ "$flavor" != pod ] || "$node" "$work/src/scripts/bundle-prune.mjs" "$work/package" @anthropic-ai/claude-agent-sdk >/dev/null
(cd "$work/package" && run_npm ci --omit=dev >/dev/null)
# (anywhere in it, nested too: a kept dependency's own @anthropic-ai package is refused, not shipped)
if [ "$flavor" = pod ]; then
  sdk=$(find "$work/package" -path '*/node_modules/@anthropic-ai' -print -quit)
  [ -z "$sdk" ] || { echo "bundle: the pod flavor still holds ${sdk#$work/}" >&2; exit 1; }
fi
# (a dependency whose install scripts the bundle skipped: refused, never shipped half-installed)
bad=$("$node" "$work/src/scripts/bundle-install-scripts.mjs" "$work/package/node_modules")
[ "$bad" = none ] || { echo "bundle: dependencies with install scripts the bundle would skip: ${bad:-(the check printed nothing)}" >&2; exit 1; }
# (tar to a file first: a member it can't read fails the build, rather than being dropped behind a pipe's status)
tar --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' --format=gnu \
  -C "$work" -cf "$work/bundle.tar" package || { echo "bundle: tar failed" >&2; exit 1; }
gzip -9n < "$work/bundle.tar" > "$out"
count=$(tar -tzf "$out" | wc -l)
echo "bundle: $(basename "$out") flavor=$flavor files=$count sha256=$(sha256sum "$out" | cut -d' ' -f1)"
