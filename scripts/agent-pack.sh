#!/bin/sh
# The release's npm package, sagebrush-agent-<VERSION>.tgz: `npm pack` of the commit's files, its package.json stamped
# with the release's version. What a pinned install (sagebrush-gpu's pins.json "agent") fetches; until now it was made
# by hand at the tag, and bundle-release.yml now builds it on the release event beside the bundles.
#
#   VERSION=X scripts/agent-pack.sh OUT_DIR      (from a clean checkout; node and npm on PATH)
#
# As scripts/bundle.sh: the commit's files only (git archive), npm with no user or global config, no scripts, the
# public registry named; the version checked as SemVer exactly as written first. npm pack's own archive is fixed (sorted
# entries, fixed mtimes and owners), so two packs of one commit are byte-identical (the workflow checks it). Prints the
# file's name.
set -eu
[ "$#" -eq 1 ] || { echo "usage: VERSION=X scripts/agent-pack.sh OUT_DIR" >&2; exit 2; }
out=$1
id='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'
VERSION=${VERSION:-}
case $VERSION in ''|*[!0-9A-Za-z.-]*) echo "agent-pack: VERSION is not a version: $VERSION" >&2; exit 1 ;; esac
printf '%s\n' "$VERSION" | grep -Exq "(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-$id(\.$id)*)?" \
  || { echo "agent-pack: VERSION is not a version: $VERSION" >&2; exit 1; }
case $out in /*) ;; *) out=$(pwd)/$out ;; esac
[ -d "$out" ] || { echo "agent-pack: no directory $out" >&2; exit 1; }
root=$(git rev-parse --show-toplevel)
cd "$root"
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "agent-pack: the checkout has changes" >&2; exit 1; }
node=$(command -v node) npm=$(command -v npm)
work=$(mktemp -d "${RUNNER_TEMP:-/tmp}/sb-pack.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/home" "$work/pack" "$work/src"
git archive --format=tar HEAD | tar -xf - -C "$work/src"
: > "$work/npmrc-user"; : > "$work/npmrc-global"
run_npm() { env -i HOME="$work/home" PATH="$(dirname "$node"):/usr/bin:/bin" npm_config_userconfig="$work/npmrc-user" npm_config_globalconfig="$work/npmrc-global" \
  "$npm" --registry=https://registry.npmjs.org/ --ignore-scripts --no-audit --no-fund --no-update-notifier "$@"; }
(cd "$work/src" && run_npm version "$VERSION" --no-git-tag-version --allow-same-version >/dev/null)
(cd "$work/src" && run_npm pack --pack-destination "$work/pack" >/dev/null 2>&1)
name=sagebrush-agent-$VERSION.tgz
[ -f "$work/pack/$name" ] || { echo "agent-pack: npm pack made no $name" >&2; exit 1; }
# (the stamped version, read back from the packed package.json)
got=$(tar -xzOf "$work/pack/$name" package/package.json | "$node" -e 'let s="";process.stdin.on("data",(d)=>(s+=d)).on("end",()=>process.stdout.write(JSON.parse(s).version))')
[ "$got" = "$VERSION" ] || { echo "agent-pack: the packed version is $got, not $VERSION" >&2; exit 1; }
mv "$work/pack/$name" "$out/$name"
echo "$name"
