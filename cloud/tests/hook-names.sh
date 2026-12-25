#!/bin/bash
# The test hooks' names in the two CLI builds (#1010): the release binary holds no test hook's name at all (#1191), and
# the hooks build (--features test-index-hooks) holds each of the required ones.
#   hook-names.sh RELEASE HOOKS SRC_DIR...
# In the hooks build a name counts only where it stands on its own, not inside a longer hook name that starts with it
# (SBCLOUD_TEST_HOOK in SBCLOUD_TEST_HOOK_DELAY_MS): a binary packs string literals with nothing between them, so the
# occurrences are matched longest name first, against every hook name the sources (SRC_DIR...) spell (#1043 Codex).
# Exit 0 when both hold; 1, with the reason, otherwise (a missing, empty or unreadable binary included).
set -euo pipefail
exec python3 -I - "$@" <<'PY'
import pathlib, re, sys
REQUIRED = ["SB_TEST_FAIL_PACK", "SB_TEST_PUT_DELAY_MS", "SBCLOUD_TEST_MKDIR_RACE", "SBCLOUD_TEST_HOOK", "SBCLOUD_TEST_FREE_BYTES",
            "SBCLOUD_TEST_OLD_CLIENT", "SBCLOUD_TEST_SNAPSHOT_READ_FAIL",
            "SBCLOUD_TEST_FAIL_RESTORE", "SBCLOUD_TEST_FAIL_RECORD", "SBCLOUD_TEST_PAUSE_HELD", "SBCLOUD_TEST_PAUSE_LOOKED",
            "SBCLOUD_TEST_FAIL_APPLY", "SBCLOUD_TEST_FAIL_COMPARE", "SBCLOUD_TEST_FAIL_UNDO",
            "SBCLOUD_TEST_PAUSE_AFTER_OPEN", "SBCLOUD_TEST_PAUSE_BEFORE_BACKUP", "SBCLOUD_TEST_PAUSE_PLANNED",
            "SBCLOUD_TEST_TRASH", "SBCLOUD_TEST_CASEFOLD", "SBCLOUD_TEST_PAUSE_BEFORE_RESTORE", "SBCLOUD_TEST_PAUSE_AFTER_INIT_CHECK"]
def die(why):
    print("hook-names: " + why, file=sys.stderr)
    sys.exit(1)
if len(sys.argv) < 4:
    die("usage: hook-names.sh RELEASE HOOKS SRC_DIR...")
release, hooks, srcs = sys.argv[1], sys.argv[2], sys.argv[3:]
names = set()
for d in srcs:
    for p in pathlib.Path(d).rglob("*.rs"):
        names |= set(re.findall(r'"((?:SB_TEST|SBCLOUD_TEST)_[A-Z0-9_]*)"', p.read_text(errors="replace")))
gone = [n for n in REQUIRED if n not in names]
if gone:
    die("the sources no longer spell %s: update REQUIRED" % ", ".join(gone))
# (longest first: at each position the alternation takes the longest name, so a longer one is never counted as a
#  shorter one it starts with)
pat = re.compile(b"|".join(re.escape(n.encode()) for n in sorted(names, key=len, reverse=True)))
def alone(data):
    found = {}
    for m in pat.finditer(data):
        found[m.group().decode()] = found.get(m.group().decode(), 0) + 1
    return found
def read(f):
    try:
        data = open(f, "rb").read()
    except OSError as e:
        die("can't read %s: %s" % (f, e.strerror))
    if not data:
        die("%s is empty" % f)
    return data
rel, h = read(release), alone(read(hooks))
# (any name of this form, so a new hook needs no line here, and one from a dependency is found too. The start of the
#  name is enough: a string built from parts would hold only that)
any_name = re.search(rb"(?:SB|SBCLOUD)_TEST_[A-Z0-9_]*", rel)
if any_name:
    die("the release binary holds a test hook's name: %s" % any_name.group()[:80].decode())
for n in REQUIRED:
    if not h.get(n):
        die("the hooks build lacks %s (on its own, not only inside a longer name): is this check still checking anything?" % n)
PY
