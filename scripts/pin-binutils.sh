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
# scripts/seccomp-policy-ci.sh does (scripts/pin-debs.sh). The hash, not the source, makes a .deb the pin's. Then all eight are installed
# together (dpkg -i; a downgrade is allowed, since the eight depend on each other at exactly this version) and held.
# The build scripts still check the installed versions themselves; this only provides them.
set -eu
[ "$(id -u)" = 0 ] || { echo "pin-binutils: run as root (sudo)" >&2; exit 2; }
VER=2.42-4ubuntu2.10
SNAP=https://snapshot.ubuntu.com/ubuntu/20261125T000000Z
MIRROR=https://github.com/sagemathinc/sagebrush-agent/releases/download/ci-binutils-2.42-4ubuntu2.10
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

NAME=pin-binutils FETCH_S=${PIN_BINUTILS_FETCH_S:-1200} MAX_S=90
. "$(dirname "$0")/pin-debs.sh"

# (package, sha256), from the snapshot's noble-updates Packages index of 2026-11-25
while read -r pkg sha; do
  fetch "$pkg" "$sha" pool/main/b/binutils || exit 1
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

control binutils-common

DEBIAN_FRONTEND=noninteractive dpkg -i "$work"/*.deb
apt-mark hold binutils binutils-common binutils-x86-64-linux-gnu libbinutils libctf0 libctf-nobfd0 libgprofng0 libsframe1 >/dev/null
[ "$(dpkg-query -W -f '${Version}' binutils)" = "$VER" ] || { echo "pin-binutils: binutils isn't $VER after the install" >&2; exit 1; }
echo "pin-binutils: binutils $VER installed and held"
