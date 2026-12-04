#!/bin/sh
# The agent bundle's smoke check, one for CI's bundle job and the release (bundle-release.yml): the bundle runs with
# nothing but Node.
#   scripts/bundle-check.sh BUNDLE.tgz FLAVOR [TAG]
# - every dependency package.json names and the user-mode host import, in an empty environment (no npm, no PATH but
#   /usr/bin:/bin);
# - the CLI prints its usage (its exit status 2, as for any usage);
# - the installer travels inside it (a caller that checked the bundle's sha256 runs covered bytes);
# - FLAVOR pod: no Claude Agent SDK in it (no @anthropic-ai package anywhere; the agent finds no Claude Code and says
#   it isn't installed), and not over 80 MB;
# - TAG: the stamped version is the tag's.
set -eu
bundle=${1:?usage: scripts/bundle-check.sh BUNDLE.tgz FLAVOR [TAG]} flavor=${2:?usage: scripts/bundle-check.sh BUNDLE.tgz FLAVOR [TAG]} tag=${3:-}
case $flavor in full|pod) ;; *) echo "bundle-check: FLAVOR is full or pod, not $flavor" >&2; exit 2 ;; esac
# (the archive by its absolute path: the checks below run from inside the extracted copy; and no ambient tar options,
#  which could leave a member out of what's checked)
case $bundle in /*) ;; *) bundle=$(pwd)/$bundle ;; esac
unset TAR_OPTIONS GZIP XZ_OPT XZ_DEFAULTS
node=$(command -v node)
x=$(mktemp -d "${RUNNER_TEMP:-/tmp}/sb-bundle-check.XXXXXX")
trap 'rm -rf -- "$x"' EXIT
tar -xzf "$bundle" -C "$x"
cd "$x/package"
env -i HOME="$x" PATH=/usr/bin:/bin "$node" --input-type=module -e '
  import { readFileSync } from "node:fs";
  import { pathToFileURL } from "node:url";
  const pkg = JSON.parse(readFileSync("package.json", "utf8"));
  const tag = process.argv[1];
  if (tag && `v${pkg.version}` !== tag) throw new Error(`version ${pkg.version}, tag ${tag}`);
  const deps = Object.keys(pkg.dependencies ?? {});
  // (each from the node_modules of the bundle itself, never one a directory above it happens to have)
  for (const d of deps) {
    const at = import.meta.resolve(d);
    if (!at.startsWith(pathToFileURL(`${process.cwd()}/node_modules/`).href)) throw new Error(`${d} resolves outside the bundle: ${at}`);
    await import(d);
  }
  await import("./lib/fleet/host/user-mode.mjs");
  // (the pod flavor: no Claude Code, said as such: a turn fails with the typed not-installed error)
  if (process.argv[2] === "pod") {
    const { claudeBinary, claudeVersionProblem, NOT_INSTALLED_TEXT } = await import("./lib/claude-cli.mjs");
    if (claudeBinary() !== null || claudeVersionProblem(null) !== NOT_INSTALLED_TEXT) throw new Error("the pod flavor finds a Claude Code");
  }
  console.log(`bundle-check: ${deps.length} dependencies and the user-mode host load`);' "$tag" "$flavor"
# (its usage, and exit status 2 as for any usage: a CLI that prints its usage and then crashes fails here)
st=0; usage=$(env -i HOME="$x" PATH=/usr/bin:/bin "$node" bin/sagebrush-agent.mjs host --help 2>&1) || st=$?
case $usage in "usage: sagebrush-agent host "*) ;; *) echo "bundle-check: no usage: $usage" >&2; exit 1 ;; esac
[ "$st" = 2 ] || { echo "bundle-check: host --help exited $st, not 2" >&2; exit 1; }
test -f scripts/user-install.sh || { echo "bundle-check: no scripts/user-install.sh" >&2; exit 1; }
if [ "$flavor" = pod ]; then
  sdk=$(find . -path '*/node_modules/@anthropic-ai' -print -quit)
  [ -z "$sdk" ] || { echo "bundle-check: the pod bundle holds $sdk" >&2; exit 1; }
  size=$(wc -c < "$bundle")
  [ "$size" -le 83886080 ] || { echo "bundle-check: the pod bundle is $size bytes, over 80 MB" >&2; exit 1; }
fi
echo "bundle-check: $flavor $(basename "$bundle") ok"
