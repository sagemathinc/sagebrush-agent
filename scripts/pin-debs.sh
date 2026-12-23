# Sourced by scripts/pin-binutils.sh and scripts/pin-gcc.sh, not run: fetching .debs that are pinned by hash.
# The caller sets NAME (for messages), VER (the packages' version), SNAP (a dated Ubuntu snapshot), MIRROR (our own copy, or
# empty) and work (an empty directory), may set FETCH_S (seconds for all of it) and MAX_S (for one request), and calls `fetch PACKAGE SHA256 POOL-DIRECTORY` for each, then `control PACKAGE`.
#
# Each .deb comes from an ordered list of sources and is kept only if its sha256 is the pin's, checked BEFORE anything reads
# it, then its Package, Version and Architecture. The hash, not the source, makes a .deb the pin's.

verify() {
  echo "$2  $1" | sha256sum -c --quiet - >/dev/null 2>&1 || { echo "$NAME: $1: sha256 isn't the pin's" >&2; return 1; }
  [ "$(dpkg-deb -f "$1" Package)" = "$3" ] || { echo "$NAME: $1: Package isn't $3" >&2; return 1; }
  [ "$(dpkg-deb -f "$1" Version)" = "$VER" ] || { echo "$NAME: $1: Version isn't $VER" >&2; return 1; }
  [ "$(dpkg-deb -f "$1" Architecture)" = amd64 ] || { echo "$NAME: $1: Architecture isn't amd64" >&2; return 1; }
}

# The sources are tried in an order that learns: the one that gave the last package goes first for the next (so after
# one success, a package normally costs one request), and one that timed out or couldn't be reached goes last (never
# dropped: it may still be the only source of a later package). Each request: 10 s to connect, MAX_S in all. And the
# whole fetch has a deadline, FETCH_S, checked before each request, so slow failures can't use up the job.
FETCH_S=${FETCH_S:-1200} MAX_S=${MAX_S:-90}
t0=$(date +%s)
order="${MIRROR:+0 }1 2 3 4"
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
  pool=$3/$file
  for i in $order; do
    if [ $(($(date +%s) - t0)) -ge "$FETCH_S" ]; then echo "$NAME: past the fetch deadline (${FETCH_S} s)" >&2; return 1; fi
    u=$(src "$i")
    rm -f "$work/$file"
    rc=0
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time "$MAX_S" -o "$work/$file" "$u" 2>/dev/null || rc=$?
    if [ "$rc" = 0 ]; then
      if verify "$work/$file" "$sha" "$pkg"; then first "$i"; return 0; fi
      echo "$NAME: $u: refused; trying the next source" >&2
    else
      # (6, 7, 28: no name, no connection, timed out: tried last from now on; an HTTP error keeps its place)
      case "$rc" in 6 | 7 | 28) last "$i" ;; esac
      echo "$NAME: $u: no answer (curl $rc); trying the next source" >&2
    fi
  done
  rm -f "$work/$file"
  echo "$NAME: $file: no source gave the pinned bytes" >&2
  return 1
}

# The control: the same check refuses a corrupted hash.
control() {
  f=$(ls "$work/$1"_*.deb) || exit 1
  if verify "$f" 0000000000000000000000000000000000000000000000000000000000000000 "$1" 2>/dev/null; then
    echo "$NAME: control: a corrupted hash was accepted" >&2; exit 1
  fi
}
