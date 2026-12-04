#!/bin/sh
# A user-mode host's install (the boot-install plan's installer, item (a); the security review's B1-B4 and S1-S6): the SAME script a
# GPU pod's agent runs at boot and a person runs on their own machine. It installs from files already on this machine,
# each named with the sha256 it must have, and fetches nothing:
#   scripts/user-install.sh --node NODE.tar.xz SHA256 --bundle AGENT-BUNDLE.tgz SHA256 --engine ENGINE SHA256 --prefix DIR
# - NODE: Node's official linux tarball (.tar.xz or .tar.gz); AGENT-BUNDLE: the agent with its production dependencies
#   (scripts/bundle-build.sh); ENGINE: the backup engine, which must also be the bundle's own pin
#   (lib/fleet/host/backup.sha256).
# - Each input must be a regular file, not a link. It is copied into a fresh private directory, and only that copy is
#   hashed and used (S2). The hashes come from the caller's reviewed pins (a pod's pins.json, a release's notes), never
#   from a file next to the artifact (B1).
# - Extracted into a fresh staging directory under DIR, checked (no absolute or escaping link, no hard link, device,
#   FIFO, socket, setuid or setgid file), then moved into place by rename: DIR/node, DIR/sagebrush-agent, and the
#   launcher DIR/bin/sagebrush-agent. An existing install is left untouched until its rename (S3, S5).
# - As root: everything root-owned, no group or other write, and it refuses an input or DIR's parent that a non-root
#   principal can change (S1, B4). As anyone else: the user's own prefix.
# - Nothing from the bundle runs (no npm, no install scripts); afterwards only `node --version` (S4).
# - Any failure: exit 1 and one line on stderr, `user-install: <word>: <detail>`, the staging and temp directories
#   removed. The words: usage, not_regular, untrusted_path, hash_mismatch, unsafe_member, extract_failed, not_a_bundle,
#   engine_pin, node_broken, io. A caller may report the word as it is.
# - Shipped inside the bundle (package/scripts/user-install.sh), so a caller that has checked the bundle's sha256 runs
#   bytes it covers.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
umask 022
set -eu

die() { w=$1; shift; echo "user-install: $w: $*" >&2; exit 1; }
node_in='' node_sha='' bundle_in='' bundle_sha='' engine_in='' engine_sha='' prefix=''
while [ $# -gt 0 ]; do
  case $1 in
    --node) [ $# -ge 3 ] || die usage "--node FILE SHA256"; node_in=$2 node_sha=$3; shift 3 ;;
    --bundle) [ $# -ge 3 ] || die usage "--bundle FILE SHA256"; bundle_in=$2 bundle_sha=$3; shift 3 ;;
    --engine) [ $# -ge 3 ] || die usage "--engine FILE SHA256"; engine_in=$2 engine_sha=$3; shift 3 ;;
    --prefix) [ $# -ge 2 ] || die usage "--prefix DIR"; prefix=$2; shift 2 ;;
    *) die usage "unknown argument: $1" ;;
  esac
done
[ -n "$node_in" ] && [ -n "$bundle_in" ] && [ -n "$engine_in" ] && [ -n "$prefix" ] || die usage "--node FILE SHA256 --bundle FILE SHA256 --engine FILE SHA256 --prefix DIR"
for h in "$node_sha" "$bundle_sha" "$engine_sha"; do
  case $h in *[!0-9a-f]*|'') die usage "a sha256 is 64 lowercase hex digits" ;; esac
  [ ${#h} -eq 64 ] || die usage "a sha256 is 64 lowercase hex digits"
done
case $prefix in /*) ;; *) die usage "--prefix must be an absolute path" ;; esac
case $prefix in */..|*/../*|*/.|*/./*) die usage "--prefix must not contain . or .. components" ;; esac
# (the prefix is written into the launcher's shell text: only characters that mean nothing to sh there)
case $prefix in *[!A-Za-z0-9._/+-]*) die usage "--prefix may hold only A-Z a-z 0-9 . _ / + -" ;; esac
prefix=${prefix%/}
[ -n "$prefix" ] || die usage "--prefix must not be /"
case $node_in in *.tar.xz) node_z=J ;; *.tar.gz|*.tgz) node_z=z ;; *) die usage "--node: a .tar.xz or .tar.gz" ;; esac

uid=$(id -u)
# (as root, only paths no other principal can change: the file and each directory up to /, owned by root, no group or
#  other write. The prefix's parent likewise, and the prefix itself if it exists)
trusted() {
  p=$1
  while :; do
    [ -L "$p" ] && return 1
    set -- $(stat -c '%u %a' -- "$p") || return 1
    [ "$1" = 0 ] || return 1
    case $2 in *[2367]?|*?[2367]) return 1 ;; esac
    [ "$p" = / ] && return 0
    p=$(dirname -- "$p")
  done
}
inputs_ok() {
  for f in "$node_in" "$bundle_in" "$engine_in"; do
    [ -f "$f" ] && [ ! -L "$f" ] || die not_regular "not a regular file (or a link): $f"
    if [ "$uid" = 0 ]; then
      case $f in /*) ;; *) die usage "as root, inputs must be absolute paths: $f" ;; esac
      trusted "$f" || die untrusted_path "as root, an input or a directory above it is not root-only: $f"
    fi
  done
}
inputs_ok
parent=$(dirname -- "$prefix")
[ -d "$parent" ] && [ ! -L "$parent" ] || die usage "the prefix's parent is not a directory: $parent"
if [ "$uid" = 0 ]; then
  trusted "$parent" || die untrusted_path "as root, the prefix's parent is not root-only: $parent"
  if [ -e "$prefix" ] || [ -L "$prefix" ]; then trusted "$prefix" || die untrusted_path "as root, the prefix is not root-only: $prefix"; fi
fi
mkdir -p -- "$prefix"
[ ! -L "$prefix" ] || die untrusted_path "the prefix is a link: $prefix"

tmp='' stage='' moving='' moved_aside=''
# (an interrupted run that had moved a previous part aside puts it back before the staging directory goes)
cleanup() {
  if [ -n "$moved_aside" ] && [ -e "$moved_aside" ] && [ ! -e "$prefix/$moving" ] && [ ! -L "$prefix/$moving" ]; then mv -- "$moved_aside" "$prefix/$moving" 2>/dev/null || true; fi
  [ -z "$tmp" ] || rm -rf -- "$tmp"; [ -z "$stage" ] || rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
tmp=$(mktemp -d "$prefix/.install-tmp.XXXXXX")
chmod 0700 "$tmp"
stage=$(mktemp -d "$prefix/.install-stage.XXXXXX")
chmod 0700 "$stage"

# (S2: the copy, never the original, is hashed and used)
take() { # NAME FILE SHA
  cp -- "$2" "$tmp/$1" 2>/dev/null || die io "can't copy $2"
  got=$(sha256sum -- "$tmp/$1" | cut -d' ' -f1)
  [ "$got" = "$3" ] || die hash_mismatch "$2: sha256 $got, expected $3"
}
take node.tar "$node_in" "$node_sha"
take bundle.tgz "$bundle_in" "$bundle_sha"
take engine "$engine_in" "$engine_sha"

# (S3: names first, before anything is written: none absolute, none with a .. component)
names_ok() { # TARFILE Z
  tar -t"$2"f "$1" 2>/dev/null | while IFS= read -r n; do
    case $n in /*|..|../*|*/..|*/../*) echo "$n"; exit 0 ;; esac
  done
}
# (and each member's type and mode from the listing, as the archive states them: only regular files, directories and
#  symbolic links, none setuid or setgid. Extraction would quietly drop those bits; the archive is refused instead)
kinds_ok() { # TARFILE Z
  tar -tv"$2"f "$1" 2>/dev/null | while IFS= read -r line; do
    m=${line%% *}
    case $m in [-dl]?????????) ;; *) echo "not a file, directory or link: $line"; exit 0 ;; esac
    case $m in *[sS]*) echo "setuid or setgid: $line"; exit 0 ;; esac
  done
}
bad=$(names_ok "$tmp/node.tar" "$node_z"); [ -z "$bad" ] || die unsafe_member "Node tarball: unsafe member name: $bad"
bad=$(names_ok "$tmp/bundle.tgz" z); [ -z "$bad" ] || die unsafe_member "agent bundle: unsafe member name: $bad"
bad=$(kinds_ok "$tmp/node.tar" "$node_z"); [ -z "$bad" ] || die unsafe_member "Node tarball: $bad"
bad=$(kinds_ok "$tmp/bundle.tgz" z); [ -z "$bad" ] || die unsafe_member "agent bundle: $bad"
mkdir "$stage/node" "$stage/agent"
# (tar's own messages kept out of the one line: the reason is the word, and the last line tar said)
tar -x"$node_z"f "$tmp/node.tar" -C "$stage/node" --no-same-owner --no-same-permissions --strip-components=1 2>"$tmp/tar.err" || die extract_failed "Node tarball: $(tail -n 1 "$tmp/tar.err")"
tar -xzf "$tmp/bundle.tgz" -C "$stage/agent" --no-same-owner --no-same-permissions --strip-components=1 2>"$tmp/tar.err" || die extract_failed "agent bundle: $(tail -n 1 "$tmp/tar.err")"

# (S3: the extracted tree: links stay inside it and are relative; nothing but directories, regular files and links;
#  no hard link, no setuid or setgid file)
tree_ok() { # ROOT
  # (the root's real path: links are resolved to real paths, so it is compared as one too, whatever links lie above it)
  r=$(realpath -- "$1")
  odd=$(find "$r" ! -type d ! -type f ! -type l -print -quit); [ -z "$odd" ] || { echo "not a file, directory or link: ${odd#$r/}"; return; }
  odd=$(find "$r" -type f -links +1 -print -quit); [ -z "$odd" ] || { echo "a hard link: ${odd#$r/}"; return; }
  odd=$(find "$r" -perm /6000 -print -quit); [ -z "$odd" ] || { echo "setuid or setgid: ${odd#$r/}"; return; }
  find "$r" -type l | while IFS= read -r l; do
    t=$(readlink -- "$l")
    case $t in /*) echo "an absolute link: ${l#$r/} -> $t"; exit 0 ;; esac
    real=$(realpath -m -- "$(dirname -- "$l")/$t")
    case $real in "$r"|"$r"/*) ;; *) echo "a link out of the tree: ${l#$r/} -> $t"; exit 0 ;; esac
  done
}
why=$(tree_ok "$stage/node"); [ -z "$why" ] || die unsafe_member "Node tarball: $why"
why=$(tree_ok "$stage/agent"); [ -z "$why" ] || die unsafe_member "agent bundle: $why"
[ -f "$stage/node/bin/node" ] && [ ! -L "$stage/node/bin/node" ] || die not_a_bundle "Node tarball: no bin/node"
[ -f "$stage/agent/bin/sagebrush-agent.mjs" ] || die not_a_bundle "agent bundle: no bin/sagebrush-agent.mjs"
[ -d "$stage/agent/node_modules" ] || die not_a_bundle "agent bundle: no node_modules (not a bundle)"

# (B4: the engine, the bundle's own pin)
pin=$(cut -d' ' -f1 "$stage/agent/lib/fleet/host/backup.sha256" 2>/dev/null || true)
[ "$pin" = "$engine_sha" ] || die engine_pin "the engine's sha256 $engine_sha is not the bundle's pin ${pin:-(none)}"
cp -- "$tmp/engine" "$stage/agent/bin/sagebrush-agent-backup"
chmod 0755 "$stage/agent/bin/sagebrush-agent-backup"

mkdir "$stage/bin"
cat > "$stage/bin/sagebrush-agent" <<EOF
#!/bin/sh
exec "$prefix/node/bin/node" "$prefix/sagebrush-agent/bin/sagebrush-agent.mjs" "\$@"
EOF
chmod 0755 "$stage/bin/sagebrush-agent"

# (the modes, explicitly: no group or other write anywhere; as root, root-owned)
chmod -R u+rwX,go+rX,go-w "$stage/node" "$stage/agent" "$stage/bin"
[ "$uid" != 0 ] || chown -R -h 0:0 "$stage/node" "$stage/agent" "$stage/bin"
"$stage/node/bin/node" --version >/dev/null 2>&1 || die node_broken "Node doesn't run on this machine"

# (S5: each part moved into place by rename. What was there before is moved aside first and put back if the new one
#  can't be moved in, so a failure leaves it as it was. SB_USER_INSTALL_TEST_FAIL_PLACE=<name>: tests only, that move
#  fails, as a full or read-only directory would make it)
place() { # NAME STAGED
  old=''
  moving=$1
  if [ -e "$prefix/$1" ] || [ -L "$prefix/$1" ]; then
    old="$stage/old-$1"
    moved_aside=$old
    mv -- "$prefix/$1" "$old" 2>/dev/null || die io "can't move the previous $1 aside"
  fi
  if [ "${SB_USER_INSTALL_TEST_FAIL_PLACE:-}" = "$1" ] || ! mv -- "$stage/$2" "$prefix/$1" 2>/dev/null; then
    [ -z "$old" ] || mv -- "$old" "$prefix/$1" 2>/dev/null || die io "can't move $1 into place, nor put the previous one back"
    moved_aside=''
    die io "can't move $1 into place; the previous one is back"
  fi
  moved_aside=
}
place node node
place sagebrush-agent agent
mkdir -p -- "$prefix/bin"
mv -f -- "$stage/bin/sagebrush-agent" "$prefix/bin/sagebrush-agent"
[ "$uid" != 0 ] || chown 0:0 "$prefix" "$prefix/bin"
chmod go-w "$prefix" "$prefix/bin"
echo "user-install: installed node $("$prefix/node/bin/node" --version) and the agent ($(sha256sum -- "$tmp/bundle.tgz" | cut -c1-12)) under $prefix"
