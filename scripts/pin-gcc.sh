#!/bin/sh
# The reproducible builds' gcc (scripts/backup-build.sh and scripts/launcher-build.sh require gcc-13
# 13.3.0-6ubuntu2~24.04.1), installed by hash on a CI runner whose image has moved on. Ubuntu 24.04 has ~24.04.2, a security
# update, since December 2026.
#
#   sudo scripts/pin-gcc.sh
#
# Nothing to do while gcc-13 and every other installed package of Ubuntu's source package gcc-13 are at exactly the pinned
# version. If the system's packages can't all be listed, nothing is done.
# Else all of them are replaced by it, since they depend on each other at exactly one version. Each .deb is fetched
# from the Ubuntu snapshot of 2026-11-25, the archive, the security pocket or Launchpad, and kept only if its sha256 is the
# one below (scripts/pin-debs.sh). An installed one that isn't in the list below is refused, before anything is installed.
# Then all are installed together (dpkg -i; a downgrade is allowed) and held. The build scripts still check the version
# themselves; this only provides it.
set -eu
[ "$(id -u)" = 0 ] || { echo "pin-gcc: run as root (sudo)" >&2; exit 2; }
VER=13.3.0-6ubuntu2~24.04.1
SNAP=https://snapshot.ubuntu.com/ubuntu/20261125T000000Z
MIRROR=
# installed: every package of the source that is on the system, one half installed too, as NAME|STATE|VERSION. The query's own
# exit status is checked before its output is used: a list cut short would replace only some of them
list() {
  installed=$(dpkg-query -W -f '${db:Status-Abbrev}|${source:Package}|${Package}|${Version}\n') ||
    { echo "pin-gcc: dpkg-query couldn't list the installed packages" >&2; exit 1; }
  installed=$(printf '%s\n' "$installed" | awk -F'|' '$1 !~ /^.[nc]/ && $2 == "gcc-13" { print $3 "|" substr($1, 2, 1) "|" $4 }')
}
# whether gcc-13 is among them, and all are fully installed at exactly VER
pinned() { printf '%s\n' "$installed" | awk -F'|' -v ver="$VER" '$1 == "gcc-13" { gcc = 1 } $2 != "i" || $3 != ver { other = 1 } END { exit !gcc || other }'; }
list
if pinned; then echo "pin-gcc: gcc-13 $VER is installed already"; exit 0; fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# (its largest package has 21 MB. The jobs that call this end after 30 minutes)
NAME=pin-gcc FETCH_S=${PIN_GCC_FETCH_S:-600} MAX_S=240
. "$(dirname "$0")/pin-debs.sh"

# (package, sha256, component), from the snapshot's noble-updates Packages indexes of 2026-11-25, whose own hashes are in the
# InRelease that Ubuntu signed
pins() {
  cat <<'PINS'
cpp-13 c7535331fbb183c802c3bf4b6b210872dcc12d0421b3212b3c4b940f2c59ed3a main
cpp-13-x86-64-linux-gnu 2ca48bf0c2d6465bc39322899715a85d934b4d7442dd5586a7bebbe3ce0f806b main
g++-13 0f3ef964b8a91a9cd7bebfd126839a21941c55547cadcf4aa00204bc8cc43985 main
g++-13-multilib 6edfd9d4a98d8d9b7ee84e9cf52ba42ca64d70a9e9e3338c7392be2611708dfe main
g++-13-x86-64-linux-gnu 0bd6af6164252d4ea9170d201ee4c10a3120fe0fc04985a00be3bc9076353844 main
gcc-13 7438ff160b020a74970672189ecae25d0ca650de6d7f543f12a3134192cffbd9 main
gcc-13-base e859aca26585bb91113a451f1e66bc0e5283cb08797d679aacc1d936ae6dff8e main
gcc-13-multilib 64831d1b25f7d9dbf820ab81d69adb3df8a2c362c71434aa29988eca707fac84 main
gcc-13-x86-64-linux-gnu a134b0319a82d14581b3a14820d2832af4ec9778ed8b9b4ddaeecfb0555ec325 main
gfortran-13 23670555cfd600f46307adddedd65eba8fd21928c52a69d16a2e69755ae5c462 main
gfortran-13-x86-64-linux-gnu 82382cb8506616ef7df5b9927694bfaacf97bdfb317b1f995453cc17c96aa071 main
lib32gcc-13-dev 0850e0555c86f2ce7a954158eb47df42d7645bfa4f12f29ea2df76459c930ac0 main
lib32stdc++-13-dev b4ebe1e2095e5d4377fa916abeded686ec76832bf593f06afda5ad1302037e2c main
libgcc-13-dev cd689db2691edaa10f37329307292796bb599e722e0505c79e14caaa1fe9a93a main
libgfortran-13-dev ce0fdf0d9e7eadb33947ca7cdd0fc3477b570603cb721b108c96ebdfbb7cd80a main
libobjc-13-dev 6757dc7e223f69c6c41f9aba133f0b54fe4babc8f38a9e1a51d9b03a9a28e8a6 universe
libstdc++-13-dev ee5633e863e19c3381ed97842ce35ed32ede96a3d1ae4e94c051d3036fe21347 main
libx32gcc-13-dev 30ff020727f21b2b9bc8b8adb8d6250a387ea8c8a1519803171bce222b16ac0f main
libx32stdc++-13-dev 661187dff56b7ca552157c33d379f796ef76b63960535b5365bfb8332184941b main
PINS
}

# (the installed ones, and gcc-13 with what it needs, should none be installed)
want=$(printf '%s\n' $(printf '%s\n' "$installed" | cut -d'|' -f1) cpp-13 cpp-13-x86-64-linux-gnu gcc-13 gcc-13-base gcc-13-x86-64-linux-gnu libgcc-13-dev | sort -u)
for pkg in $want; do
  pins | grep -q "^$pkg " || { echo "pin-gcc: $pkg is installed, and has no pin here: add it from the snapshot's index" >&2; exit 1; }
done
for pkg in $want; do
  set -- $(pins | grep "^$pkg ")
  fetch "$1" "$2" "pool/$3/g/gcc-13" || exit 1
done
control gcc-13-base

DEBIAN_FRONTEND=noninteractive dpkg -i "$work"/*.deb
apt-mark hold $want >/dev/null
list
pinned || { echo "pin-gcc: gcc-13 and its packages aren't all $VER after the install:" $installed >&2; exit 1; }
echo "pin-gcc: gcc-13 $VER installed and held"
