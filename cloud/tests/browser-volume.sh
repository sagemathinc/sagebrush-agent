#!/bin/bash
# A volume the browser wrote (#900), read by the CLI with SBCLOUD_VID, against DEV R2. The fixture is a copy of one
# v/<vid>/ prefix (config, keys/, data/, index/, snapshots/, HEAD) written through the browser path; it is uploaded
# under a fresh volume id, read, and removed at the end. Needs SBCLOUD_CREDS and SBCLOUD_BUCKET (DEV) like e2e.sh.
#   FIXTURE=<dir holding v/<vid>/> PASSFILE=<its passphrase file> MANIFEST=<sha256sum lines of HEAD's files> \
#     [PARENT_MANIFEST=<the same for HEAD~1>] SB=<binary> tests/browser-volume.sh
# (PARENT_MANIFEST defaults to MANIFEST.parent.sha256 beside the fixture when it is there; with it, the HEAD~1 pull and
#  the diff from HEAD~1 to HEAD are checked exactly)
# Checks: pull restores every file of HEAD byte for byte (and only those); ls, cat, log and diff read it; init,
# push (plain, --force, --keep-both), sync, rm and restore each refuse, and nothing under v/<vid>/ changes.
set -u
B=${SB:-$(cd "$(dirname "$0")/.." && pwd)/target/release/sb-cloud}
: "${FIXTURE:?set FIXTURE}" "${PASSFILE:?set PASSFILE}" "${MANIFEST:?set MANIFEST}"
PARENT_MANIFEST=${PARENT_MANIFEST:-$( [ -f "$FIXTURE/MANIFEST.parent.sha256" ] && echo "$FIXTURE/MANIFEST.parent.sha256")}
SRC=$(ls -d "$FIXTURE"/v/*/ | head -1); [ -d "$SRC" ] || { echo "FIXTURE has no v/<vid>/"; exit 2; }
W=$(mktemp -d); PY=$(mktemp -d)
VID=$(python3 -c 'import secrets; print("".join(secrets.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(26)))')
# (a HOME of its own: folder state, key caches and clock probes stay apart from other runs)
export HOME=$W/home SBCLOUD_VID=$VID SBCLOUD_PASSWORD_FILE=$PASSFILE; unset SBCLOUD_NAME SBCLOUD_PASSWORD
mkdir -p -m 700 "$HOME"
# (a minimal S3 client: PUT, DELETE and LIST of the volume's objects, credentials read from the file, never printed)
cat > "$PY/s3.py" <<'PY'
import datetime, hashlib, hmac, http.client, os, re, sys, urllib.parse
creds = {}
for line in open(os.environ["SBCLOUD_CREDS"]):
    m = re.match(r"\s*([A-Za-z0-9_]+)\s*[:=]\s*(.*?)\s*$", line)
    if m: creds[m.group(1)] = m.group(2).strip("\"'")
ep = creds["s3_endpoint"]; ep = ep if "://" in ep else "https://" + ep
host, bucket = urllib.parse.urlparse(ep).netloc, os.environ["SBCLOUD_BUCKET"]
def q(s): return urllib.parse.quote(s, safe="-_.~")
def req(method, key, query=None, body=b""):
    path = "/%s/%s" % (bucket, urllib.parse.quote(key, safe="/-_.~")) if key else "/%s" % bucket
    cq = "&".join("%s=%s" % (q(k), q(v)) for k, v in sorted((query or {}).items()))
    now = datetime.datetime.now(datetime.timezone.utc); amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    ph = hashlib.sha256(body).hexdigest()
    h = {"host": host, "x-amz-date": amz, "x-amz-content-sha256": ph}
    names = sorted(h)
    canon = "\n".join([method, path, cq, "".join("%s:%s\n" % (n, h[n]) for n in names), ";".join(names), ph])
    scope = "%s/auto/s3/aws4_request" % day
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + creds["secret_access_key"]).encode()
    for part in (day, "auto", "s3", "aws4_request"): k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    h["Authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (creds["access_key_id"], scope, ";".join(names), sig)
    c = http.client.HTTPSConnection(host, timeout=60)
    c.request(method, path + ("?" + cq if cq else ""), body=body, headers=h)
    r = c.getresponse(); data = r.read()
    if r.status >= 300: sys.exit("%s %s: HTTP %d" % (method, key, r.status))
    return data
def listing(prefix):
    out, tok = [], None
    while True:
        qs = {"list-type": "2", "prefix": prefix}
        if tok: qs["continuation-token"] = tok
        x = req("GET", "", qs).decode()
        out += re.findall(r"<Key>(.*?)</Key>.*?<ETag>(.*?)</ETag>", x, re.S)
        m = re.search(r"<NextContinuationToken>(.*?)</NextContinuationToken>", x)
        if not m: return sorted(out)
        tok = m.group(1)
cmd, prefix = sys.argv[1], sys.argv[2]
if cmd == "put":
    src = sys.argv[3]
    for r, _, fs in os.walk(src):
        for f in fs:
            p = os.path.join(r, f); req("PUT", prefix + os.path.relpath(p, src), body=open(p, "rb").read())
elif cmd == "list":
    for k, e in listing(prefix): print(k, e)
elif cmd == "delete":
    for k, _ in listing(prefix): req("DELETE", k)
PY
s3() { python3 -I "$PY/s3.py" "$@"; }
NAMED=v-$VID   # (a named volume whose name looks like the browser volume's: they must share nothing locally)
trap 's3 delete "v/$VID/" 2>/dev/null; s3 delete "vols/$NAMED/" 2>/dev/null; rm -rf "$W" "$PY"' EXIT
cd "$W" || exit 1
fail() { echo "FAIL: $*"; exit 1; }
expect() { local want=$1; shift; "$@" >out.txt 2>err.txt; local rc=$?; [ $rc -eq $want ] || { tail -3 out.txt err.txt; fail "$* exited $rc, wanted $want"; }; }
# (the manifest's paths, whole: sha256sum lines are "<hash>  <path>" or "<hash> *<path>")
paths() { python3 -I -c 'import sys
for l in open(sys.argv[1], encoding="utf-8"):
    l = l.rstrip("\n")
    if l: print(l[66:] if l[64:66] in ("  ", " *") else sys.exit("bad manifest line: " + l))' "$MANIFEST"; }
# (DIR holds exactly the manifest's files, each with its hash)
matches() { python3 -I -c 'import hashlib, os, sys
want = {}
for l in open(sys.argv[2], encoding="utf-8"):
    l = l.rstrip("\n")
    if l: want[l[66:]] = l[:64]
got = {}
for r, _, fs in os.walk(sys.argv[1]):
    for f in fs:
        p = os.path.join(r, f); got[os.path.relpath(p, sys.argv[1])] = hashlib.sha256(open(p, "rb").read()).hexdigest()
sys.exit(0 if got == want else "got %s, wanted %s" % (sorted(got), sorted(want)))' "$1" "${2:-$MANIFEST}"; }

# configuration: an empty or malformed SBCLOUD_VID, or both variables set, is refused before anything is opened
for v in "" "BAD" "abcdefghijklmnopqrstuvwxy1"; do
  SBCLOUD_VID="$v" $B ls >out.txt 2>err.txt && fail "SBCLOUD_VID='$v' was accepted"
  grep -q "SBCLOUD_VID must be a volume id" err.txt || { tail -3 err.txt; fail "SBCLOUD_VID='$v' wasn't refused as a bad id"; }
done
SBCLOUD_NAME=play $B ls >out.txt 2>err.txt && fail "SBCLOUD_NAME with SBCLOUD_VID was accepted"
grep -q "not both" err.txt || { tail -3 err.txt; fail "SBCLOUD_NAME with SBCLOUD_VID wasn't refused"; }

s3 put "v/$VID/" "$SRC" || fail "uploading the fixture failed"
s3 list "v/$VID/" > before.txt || fail "listing the volume failed"
[ "$(wc -l < before.txt)" -ge 5 ] || fail "the upload left $(wc -l < before.txt) objects"
GEN=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["generation"])' "$SRC/HEAD") || fail "the fixture's HEAD has no generation"

# reads
expect 0 $B pull --to P
matches P || fail "pull didn't restore exactly HEAD's files, byte for byte"
expect 0 $B ls -r
while IFS= read -r f; do grep -qxF -- "$f" out.txt || fail "ls -r lacks $f"; done < <(paths)
f=$(paths | head -1)
$B cat "$f" > cat.out 2>err.txt || fail "cat $f failed"; cmp -s cat.out "P/$f" || fail "cat $f differs from the pull"
expect 0 $B log; [ "$(grep -c . out.txt)" -ge 2 ] || fail "log shows fewer than 2 versions"
expect 0 $B diff HEAD~1 HEAD
if [ -n "$PARENT_MANIFEST" ]; then
  # (the diff names exactly what the two manifests differ in: - gone, + new, M changed)
  expect 0 $B --json diff HEAD~1 HEAD
  python3 -I -c 'import json, sys
def m(f):
    out = {}
    for l in open(f, encoding="utf-8"):
        l = l.rstrip("\n")
        if l: out[l[66:]] = l[:64]
    return out
a, b = m(sys.argv[1]), m(sys.argv[2])
want = {"- " + p for p in a if p not in b} | {"+ " + p for p in b if p not in a} | {"M " + p for p in a if p in b and a[p] != b[p]}
got = {c["change"].replace(" /", " ", 1) for c in json.load(open("out.txt"))["changes"]}
sys.exit(0 if got == want else "diff gave %s, wanted %s" % (sorted(got), sorted(want)))' "$PARENT_MANIFEST" "$MANIFEST" || fail "diff HEAD~1 HEAD isn't the manifests' difference"
fi
expect 0 $B --json status
python3 -I -c 'import json,sys; h=json.load(open("out.txt"))["head"]; sys.exit(0 if h["generation"] == int(sys.argv[1]) else "status read generation %s" % h["generation"])' "$GEN" \
  || fail "status didn't read HEAD's generation ($GEN)"
expect 0 $B restore   # (listing the Trash reads only)

# writes refuse, saying why, and leave the volume as it was
# (P matches HEAD, edited; R matches the version before it, so a keep-both there is a real three-way merge; Q never
#  synced; E empty and never synced; C clean at HEAD)
expect 0 $B pull --rev HEAD~1 --to R
[ -z "$PARENT_MANIFEST" ] || matches R "$PARENT_MANIFEST" || fail "pull --rev HEAD~1 didn't restore exactly that version's files"
expect 0 $B pull --to C
mkdir -p Q E && echo mine > Q/new && echo more >> "P/$f" && echo mine > R/new
for c in "init" "push Q" "push P --force" "push P --keep-both" "push R --keep-both" "sync P" "sync Q" "sync R" "sync E" "sync C" "rm $f" "restore $f"; do
  $B $c >out.txt 2>err.txt && fail "$c on a browser volume succeeded"
  grep -q "browser volume (SBCLOUD_VID), read-only" err.txt || { tail -3 err.txt; fail "$c didn't say the volume is read-only"; }
done
s3 list "v/$VID/" > after.txt || fail "listing the volume failed"
diff before.txt after.txt >/dev/null || fail "a refused command wrote to the volume: $(diff before.txt after.txt | head -5)"

# a named volume named like the browser volume (v-<vid>) shares no local state with it: a folder synced with the named
# volume, then pulled from the browser volume, still pushes to the named volume (#921 Codex item 2)
( unset SBCLOUD_VID; export SBCLOUD_NAME=$NAMED SBCLOUD_PASSWORD=named-pass; unset SBCLOUD_PASSWORD_FILE
  mkdir -p N && echo n > N/n && expect 0 $B init && expect 0 $B push N && expect 0 $B pull --to F ) || exit 1
expect 0 $B pull --to F
( unset SBCLOUD_VID; export SBCLOUD_NAME=$NAMED SBCLOUD_PASSWORD=named-pass; unset SBCLOUD_PASSWORD_FILE
  echo more > F/more && expect 0 $B push F ) || fail "the named volume's folder lost its base to the browser volume's pull"

# clean up, and check that it took
s3 delete "v/$VID/" && s3 delete "vols/$NAMED/" || fail "removing the uploaded volume failed"
[ -z "$(s3 list "v/$VID/")" ] && [ -z "$(s3 list "vols/$NAMED/")" ] || fail "objects were left behind"
echo "PASS (browser-volume)"
