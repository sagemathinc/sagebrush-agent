#!/bin/sh
# The reproducible builds' binutils (scripts/backup-build.sh and scripts/launcher-build.sh require 2.42-4ubuntu2.10),
# installed by hash on a CI runner whose image has moved on (#248: the runner image now ships 2.42-4ubuntu2.11).
#
#   sudo scripts/pin-binutils.sh
#
# The eight .debs of binutils 2.42-4ubuntu2.10, each fetched from an ordered list of sources (our own mirror of the
# eight, a sagebrush-agent pre-release's assets, first: the archive and the security pocket have dropped this version
# and the dated snapshot fails at times; then the Ubuntu snapshot of 2026-11-25, the archive, the security pocket and
# Launchpad's file link) and kept only if its
# sha256 is the one below, checked BEFORE anything reads it, then its Package, Version and Architecture, as
# scripts/seccomp-policy-ci.sh does. The hash, not the source, makes a .deb the pin's. Then all eight are installed
# together (dpkg -i; a downgrade is allowed, since the eight depend on each other at exactly this version) and held.
# The build scripts still check the installed versions themselves; this only provides them.
set -eu
[ "$(id -u)" = 0 ] || { echo "pin-binutils: run as root (sudo)" >&2; exit 2; }
VER=2.42-4ubuntu2.10
SNAP=https://snapshot.ubuntu.com/ubuntu/20261125T000000Z
MIRROR=https://github.com/sagemathinc/sagebrush-agent/releases/download/ci-binutils-2.42-4ubuntu2.10
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

verify() {
  echo "$2  $1" | sha256sum -c --quiet - >/dev/null 2>&1 || { echo "pin-binutils: $1: sha256 isn't the pin's" >&2; return 1; }
  [ "$(dpkg-deb -f "$1" Package)" = "$3" ] || { echo "pin-binutils: $1: Package isn't $3" >&2; return 1; }
  [ "$(dpkg-deb -f "$1" Version)" = "$VER" ] || { echo "pin-binutils: $1: Version isn't $VER" >&2; return 1; }
  [ "$(dpkg-deb -f "$1" Architecture)" = amd64 ] || { echo "pin-binutils: $1: Architecture isn't amd64" >&2; return 1; }
}

# The sources are tried in an order that learns: the one that gave the last package goes first for the next (so after
# one success, a package normally costs one request), and one that timed out or couldn't be reached goes last (never
# dropped: it may still be the only source of a later package). Each request: 10 s to connect, 90 s in all. And the
# whole fetch has a deadline, FETCH_S, checked before each request, so slow failures can't use up the job.
FETCH_S=${PIN_BINUTILS_FETCH_S:-1200}
t0=$(date +%s)
order="0 1 2 3 4"
src() {
  case "$1" in
    0) echo "$MIRROR/$file" ;;
    1) echo "$SNAP/$pool" ;; 2) echo "https://archive.ubuntu.com/ubuntu/$pool" ;; 3) echo "https://security.ubuntu.com/ubuntu/$pool" ;;
    4) echo "https://launchpad.net/ubuntu/+archive/primary/+files/$file" ;;
  esac
}
first() { order="$1 $(for k in $order; do [ "$k" = "$1" ] || printf '%s ' "$k"; done)"; }
last() { order="$(for k in $order; do [ "$k" = "$1" ] || printf '%s ' "$k"; done)$1"; }
fetch() {
  pkg=$1 sha=$2
  file=${pkg}_${VER}_amd64.deb
  pool=pool/main/b/binutils/$file
  for i in $order; do
    if [ $(($(date +%s) - t0)) -ge "$FETCH_S" ]; then echo "pin-binutils: past the fetch deadline (${FETCH_S} s)" >&2; return 1; fi
    u=$(src "$i")
    rm -f "$work/$file"
    rc=0
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 90 -o "$work/$file" "$u" 2>/dev/null || rc=$?
    if [ "$rc" = 0 ]; then
      if verify "$work/$file" "$sha" "$pkg"; then first "$i"; return 0; fi
      echo "pin-binutils: $u: refused; trying the next source" >&2
    else
      # (6, 7, 28: no name, no connection, timed out: tried last from now on; an HTTP error keeps its place)
      case "$rc" in 6 | 7 | 28) last "$i" ;; esac
      echo "pin-binutils: $u: no answer (curl $rc); trying the next source" >&2
    fi
  done
  rm -f "$work/$file"
  echo "pin-binutils: $file: no source gave the pinned bytes" >&2
  return 1
}

# (package, sha256), from the snapshot's noble-updates Packages index of 2026-11-25
while read -r pkg sha; do
  fetch "$pkg" "$sha" || exit 1
done <<PINS
binutils b3b5a84181a38fd191820b2cdcc1a3eeb1cd6333ad472f2092f96e81047e9c74
binutils-common d136073f5e2153f3df11c1d08d66727b9466b28ff483f50085f14bbe3464b5ee
binutils-x86-64-linux-gnu 1e510a15f30208d39edcd840e48f26a77bbca7c417805eeccb1e3f7de198ef29
libbinutils 064dce00ce94e1fc2d33779cb0071088f4c8aac79e85345f2e78a020f7d14699
libctf0 7ec86d697c3668503c85f308a6832f092075b5880ad002f22185264da0bd4645
libctf-nobfd0 da352eb7fa6c4369d2a6c1e5e680f574eda2e38576563326b18d9e47e61c4078
libgprofng0 1b7e3c2fc162e8358ca6e5a3fffdb4d0d632f790630323215841bb36a63c0ab8
libsframe1 72093fb456864db55f1352bfa5e952a94f7abaff64e71dff1fbf001db1984564
PINS

# The control: the same check refuses a corrupted hash.
f=$(ls "$work"/binutils-common_*.deb)
if verify "$f" 0000000000000000000000000000000000000000000000000000000000000000 binutils-common 2>/dev/null; then
  echo "pin-binutils: control: a corrupted hash was accepted" >&2; exit 1
fi

DEBIAN_FRONTEND=noninteractive dpkg -i "$work"/*.deb
apt-mark hold binutils binutils-common binutils-x86-64-linux-gnu libbinutils libctf0 libctf-nobfd0 libgprofng0 libsframe1 >/dev/null
[ "$(dpkg-query -W -f '${Version}' binutils)" = "$VER" ] || { echo "pin-binutils: binutils isn't $VER after the install" >&2; exit 1; }
echo "pin-binutils: binutils $VER installed and held"
