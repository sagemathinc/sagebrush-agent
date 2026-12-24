# sb-cloud

A volume is one restic-format repository on R2, written with our rustic_core fork, plus **HEAD**: a small object
`{snapshot, generation, host, time}` that moves only by compare-and-swap (an R2 conditional PUT). A push is a backup
with HEAD as its parent, then a swap of HEAD. If anyone pushed first, the push stops with exit 3 and nothing changes.
Data stays readable by stock restic/rustic with the password: there is no lock-in.

Layout in the bucket: `vols/<name>/repo/` (the restic repository), `vols/<name>/HEAD`, `vols/<name>/TRASH` and
`vols/<name>/bases/`, and `vols/<name>/LAST_EDIT`.

## Setup

```bash
export SBCLOUD_CREDS=~/.config/sb-cloud/creds SBCLOUD_BUCKET=your-bucket   # key=value: access_key_id, secret_access_key, s3_endpoint[, session_token]
export SBCLOUD_NAME=yourname SBCLOUD_PASSWORD='pick-one'                  # or SBCLOUD_PASSWORD_FILE=...
B=target/release/sb-cloud                                                 # cargo build --release (debug is ~10x slower)
$B init
$B push ~/some-folder --plan && $B push ~/some-folder
```

The S3/R2 credential comes from the file `SBCLOUD_CREDS` names. It is read at runtime only, never printed, and never
put on a command line. Temporary credentials add a `session_token` line. The token, the secret and the access key id
are redacted from every message, and a value with a control character or any non-printable byte is refused when the
file is read. A file that its group or others can read draws a warning. When S3 refuses the credentials, the command
exits 1 and says so: expired or invalid, outside the credential's scope or revoked, or with no reason given. It never
falls back to other credentials. The repository goes through the backup binary's S3 backend (shared source: a typed OpenDAL
builder that never reads the AWS environment or instance metadata, parallel pack uploads, retries).

**A volume the browser wrote** (`v/<vid>/` in the bucket) is opened with `SBCLOUD_VID=<vid>` instead of
`SBCLOUD_NAME`, read-only: `pull`, `ls`, `cat`, `log`, `diff` and `status` work; `init`, `push`, `sync`, `rm` and
`restore <path>` refuse, since its commits go through the volume's server. Its password is the passphrase the page
stored the volume's key file with. Like any volume's, its master key is then cached on this machine
(`~/.cache/sb-cloud/<bucket>-v.<vid>.masterkey`, 0600; see below): anyone who can read that file can read the volume
without the passphrase, so on a shared or untrusted machine set `SBCLOUD_NO_KEY_CACHE=1`, or delete the file after use.

## Commands (all take `--json`)

| | |
|---|---|
| `init` | create the repository (idempotent) |
| `push DIR [--plan] [--force] [--hash] [--skip-larger-than SIZE] [--fail-on-skip] [--fail-on-empty]` | back up DIR with HEAD as parent, then CAS HEAD; exit 3 if HEAD moved since DIR last matched it. When DIR's tree and its record of too-large files equal HEAD's, nothing is committed: no snapshot, HEAD unchanged, exit 0, `--json` `unchanged: true` (a folder just restored from HEAD still differs in its ctimes and inodes, so its first push commits once). Unreadable and too-large files are listed (see below) |
| `pull [PATH] [--to DIR] [--delete] [--plan] [--rev REV]` | restore HEAD (or one path in it), or an older version; a single file goes to a file path in a directory that exists, or into a folder synced where it lands at its own path (else it is refused); `--json`: `head` is HEAD, `restored` the version pulled, which becomes the folder's base |
| `sync DIR [--plan] [--hash] [--delete-gone] [--fail-on-empty]` | nothing to do / only local changes: push / only HEAD moved: pull / both changed: three-way merge if no path conflicts (checked by a dry run first), else exit 4 listing the conflicts and the choices |
| `status [DIR] [--hash]` | HEAD; the counts a push of DIR would send (rustic's comparison, racy rule included); and the files changed since DIR's base (`+` new, `M` size or mtime differs, `-` gone; up to 200 shown, all in `--json`) |
| `log [PATH] [-n N]` | HEAD's history along the snapshot parents, each with its kind; with PATH, only the versions where that file changed (a file's history) |
| `ls [PATH] [-r] [--rev REV]` | list HEAD's tree (or an older version's) |
| `cat PATH [--range a:b] [--rev REV]` | a file or a byte range; only the chunks under the range are fetched |
| `rm PATH [--plan]` | a new snapshot without PATH; the Trash (an R2 object moved by CAS) records where it was |
| `diff [FROM] [TO]` | files changed between two versions (`HEAD`, `HEAD~N`, `base:DIR`, a snapshot id); default `base:.` to `HEAD`, i.e. what the others changed since this folder last synced; renames shown as `R from -> to` |
| `bases` | the base registry: each synced folder's base snapshot (what retention must keep) |
| `restore [PATH] [--plan]` | list the Trash, or graft PATH back from the snapshot it was removed from |
| `repair-head [--apply] [--verify=full\|index] [--snapshot ID]` | for a broken HEAD (exit 5): find the version that HEAD named last and check it; with `--apply`, move HEAD to it by CAS. Lists the versions when a person has to choose (see below) |
| `push DIR --keep-both` | when HEAD moved: three-way merge with HEAD against DIR's base; a file both changed keeps theirs at its name and yours at `NAME.conflict-HOST-TIME`; DIR then matches the merge |

`--progress` (any command) writes progress as JSON lines on stderr, one object per line, while stdout (and `--json`'s
single object) is unchanged:
- A line starts each phase (`{"phase": ...}`). The phases are `plan` (a pull's plan), `restore` (file contents
  written), `metadata`, `upload` (a push or sync's backup), `commit` (moving HEAD), `verify` (`repair-head`'s checks)
  and `read` (index and snapshot reads).
- Within a phase, at most about one line a second: `bytes_done` and `bytes_total` (or `files_done` and
  `files_total`), and a smoothed `bytes_per_second`. A total is left out until it is known.
- Each phase ends with a line carrying `"end": true` and its final counts.
- A final `{"phase": "done", "exit_code", "bytes", "head": {"generation", "snapshot"}}` names the HEAD the command
  ended with: the new one after a push or sync, the one it found on a refusal (exit 3).

`SBCLOUD_HOST=<id>` sets the host id sb-cloud records: in HEAD (`host`), the `bases/` records, the Trash, and the names
`--keep-both` gives conflict copies (`NAME.conflict-HOST-TIME`, HOST up to its first `.`). Use it for a stable id, such as a
VM's, in place of the machine's hostname, which is what is recorded when it is unset. It must be 1 to 64 characters of
letters, digits, `.`, `_` and `-`, not starting with `.`. Any other value, empty included, is refused with exit 2 before
anything is read or written. The snapshots' own host stays `sbcloud`.

Exit codes: 0 ok, 1 error, 2 usage, 3 stale base (someone pushed first), 4 both changed, 5 a HEAD problem (HEAD
missing while the volume has snapshots, HEAD that doesn't parse, or HEAD naming a snapshot the volume doesn't have or an
incomplete one; `--json`: `error` is `head`). Exit 5 changes nothing: run `repair-head`.

**A folder that is gone or empty.** `sync` of a folder that was synced here before and is gone stops (exit 1, `--json`: `refused`
is `folder-gone`) when HEAD has files there: no version is made and no folder. `pull --to DIR` gets the files back (for a
folder of part of the volume, `pull PATH --to DIR`), and `sync DIR --delete-gone` removes them from the volume (exit 4, nothing
removed, when one of them changed there since). `push` of a
folder that isn't there always fails. One that is removed while it is read is refused, except when it was listed whole before that
and every file could still be read: the version is complete then, and can be pushed.

`sync --plan`, `pull --plan`, and a `sync` or `pull` that fails before it writes a file, remove the folders they made: each only while it
is still empty and still the one they made, and none if another `sb-cloud` command is working on the folder. Each of these is a look and
then a step by the folder's path: an empty folder that another program puts there in the moment between them is removed too (on Windows,
one put there at any time).

A `pull` that stops after it began to write, killed too, leaves no folder whose missing files a later `sync` would take as deleted if the
folder was gone or empty, or was at HEAD's version, or with `--rev`. A folder of the whole volume is then as one never synced here: `sync`
merges it with HEAD, or stops (exit 4) at a file or folder that wasn't finished. One of a sub-path is refused until it is pulled again. If
the folder had files and HEAD has moved since it was last synced, files that were missing before still count as deleted: run the `pull`
again before a `sync`. A `pull` that fails before it writes leaves the folder as it was, its missing files too. Neither `pull` nor `sync`
makes a folder inside one of the same volume that is gone and had files, since that would make the gone one too (exit 1, `folder-gone`): pull
into another place, or get that one back. While a pull writes there is no protection against other programs: don't change files in a folder
that a pull is writing.

**A folder that is replaced while a command works on it**, by a rename or a mount say, isn't recorded as synced (on Windows this can't be
told). The command stops (exit 1), and it says the same when something else stops it, such as a file that can't be read, and another folder
is there by then (`--json`: `stopped_by`). If that is seen before HEAD moves, nothing is pushed and a merge isn't committed; after that,
HEAD has the version, and the message of a merge says so. Only a `push` whose folder is replaced once HEAD has it ends as done (exit 0,
`--json`: `replaced`). The other folder is then as one never synced here (one of a sub-path: refused until it is pulled again), so nothing
missing in it is taken as deleted. Look at it, then pull again. When a plan, or a pull that is refused, finds another folder in the place it
looked at, that is left the same way, and the command says so (exit 1); a plan leaves it alone if another command recorded another version for it
meanwhile, or is at work in it. A folder that is *removed* while it is pushed or merged keeps its record, and the next `sync` refuses it as gone.

**The command looks when it ends:** if the disk goes away later, or the command is killed or crashes, the record stays, and the next `sync`
of the empty mount point takes every file as deleted, unless it has `--fail-on-empty`. HEAD and the record are written one after the other,
too: a push or merge that is killed between the two leaves the record of the version before. So a program that syncs a disk that can go away
should always pass `--fail-on-empty`.
A `pull` of the whole volume into a folder with files reads the folder's record just before it opens the folder: if the folder is
replaced between the two and that pull then stops part-way, the old record can stay on the other folder.

A disk that goes away often leaves an empty folder in its place. If that happens while a command works on it, then with `--fail-on-empty`
the empty folder isn't filled, and the record stays for the disk (exit 1, `refused` is `empty-folder`; a `push` that HEAD has already: exit
0, `replaced`). Mount the disk, then `sync`. (A folder of part of the volume whose disk goes away just when a pull has filled it says that the
pull didn't finish: run that `pull` again.) Before that, keep `--fail-on-empty`: a `sync` without it takes every file as deleted. To have
the files in the empty folder instead, use `sb-cloud pull --to` it.
**When the command had no `--fail-on-empty`, or the folder there has any file, the next `sync` of a whole-volume folder fills it and records it. When the
disk is mounted there again, files that it lacks count as deleted.** `pull` into it before a `sync` then: that brings those files back, but
replaces files that were edited on the disk and never pushed, so save a copy of them first.

A `sync` that makes a gone folder again looks at it before it writes the first file: one that was replaced, or has files, is synced as it
is, not filled (on Windows it always is).

An **empty** folder is taken as it is, every file it had deleted, and the command says so (`--json`: `emptied`). With
`--fail-on-empty`, `push` and `sync` don't make a version from it that deletes files (exit 1, `refused` is `empty-folder`), also
when it becomes empty while it is read: use that where an empty folder can be a disk that isn't mounted. A folder with
anything in it, one stray file too, isn't empty; and a folder that had no files
when it was last synced, or whose files are gone from HEAD too, deletes nothing and syncs as usual. The versions before keep their files either way.

An **incomplete snapshot** is what a push by an older client left when it failed because it couldn't read some files: they
are missing from it. No command restores one, builds on one or commits one, and it doesn't count as the volume having a
snapshot. A HEAD that names one (an older `repair-head` could do that) gives exit 5 from `push`, `pull`, `sync`, `rm` and
`restore`; `status`, `log`, `ls` and `cat` still show it as it is.

Folder state: `~/.sb-cloud/<volume>.json` records, per folder, the HEAD it last matched and, after a pull, when the
pull finished.

**A folder pulled from a sub-path** (`pull foo/blah --to S`) holds only that subtree, fetching only its chunks, like a
sparse checkout. Its state records the prefix (`foo/blah`) and the snapshot whose `/foo/blah` it last matched, and
`push`, `sync` and `status` work on that subtree only:

- `push S` backs S up as `/foo/blah` and grafts it into HEAD's tree; nothing else in HEAD changes. It is stale (exit
  3) only when HEAD's `/foo/blah` changed since S last matched it: others' changes elsewhere in the volume don't
  count. `--force` replaces `/foo/blah` only (if someone removed `/foo`, it comes back holding just `blah`).
- `sync S`: up to date, a push of the subtree, or a pull of it (with `--delete`), as for a whole folder. When both S
  and HEAD's `/foo/blah` changed, it stops with exit 4: a merge within a sub-path, and `push --keep-both`, aren't
  supported yet.
- `status S` lists S's changes as paths under `/foo/blah`, and says whether HEAD's `/foo/blah` changed since.
- Deleting every file in S and pushing leaves `/foo/blah` as an empty directory in HEAD; `rm foo/blah` removes it.
- A whole pull into S (`pull --to S --delete`) makes it a whole folder again.

## How changes are detected

A file is unchanged if its size, mtime, ctime and inode all match its node in HEAD, as restic does. Two refinements:

- **After a pull,** the files the pull wrote have a new ctime and inode. On unix every pull records, per file, what
  it proved in the folder's local index (below): after a 2.1 s wait, each written file is checked again (stat, read
  back, stat), and a file the pull only verified is recorded from that verifying read if its ctime and mtime are
  older than the read (#824). The next sync trusts a file only by its own record, never by a folder-wide time, so a
  freshly pulled folder shows 0 changed and any change made during or after the pull is compared as usual. (On other
  systems, which have no local index, the pull's end time still stands in; see fast pulls below.)
- **Permissions:** a change of permission bits alone counts as a local change, so `sync` pushes it (or merges it).
- **Racy files (git's rule):** a file whose recorded mtime is within 2 s of, or after, the start of the scan that
  recorded it might have been written again in the same timestamp tick, with the same size and mtime. Such files are
  re-read and hashed, and count as changed only if their content differs. This costs almost nothing, because
  only files written just before a push are racy, and a push that finds nothing changed, begun more than 2 s after
  the file was written, has re-read it: later pushes trust it.
- **`--hash`** re-reads and hashes every file, for when you don't trust the metadata at all.
- **A no-op `sync` skips the backup when it can prove nothing changed** (opt-in with `--fast-sync`; by default every sync runs the backup, until the shortcut also checks device boundaries and the index's contents, #736). One single-threaded walk beside the
  base snapshot's listing checks that every entry exists with the same type, mode and symlink target. Every file
  must be vouched for by its local-index record (its stat, plus the base node's content) or by the base node's own
  inode and ctime. Every directory must have exactly the base's entries. Anything uncertain runs the dry-run
  backup as before (`proven_unchanged` in `--json` says which ran). On 100k files at load 58: 2.5 s instead of
  18 s.
- **Pulls verify content:** a file already in the folder is never trusted on size and mtime alone, so a pull never
  leaves other bytes behind. Every whole-folder pull (on unix) records what it proved in the folder's local index
  (below), and the next sync trusts a file only by its own record, never by a folder-wide time (#783).
  - **Fast pulls (on by default on unix)** read only what may differ, for a whole-folder pull or a repeated sub-path pull (against the subtree the folder last matched): a file the local index
    vouches for, and HEAD didn't change, isn't read again. `--no-fast-pull` (or `SBCLOUD_FAST_PULL=0`, also `false`, `no` or `off` in any case, in the
    environment) makes a pull read every existing file, as before; a flag wins over the environment. `--fast-pull` is
    still accepted. Before this became the default, a 72-round trial of fast pulls found no mismatch.
    sb cloud is built for unix (Linux, macOS). On other systems there is no local index: every pull reads every file,
    `--fast-pull` is refused, and the next sync after a pull trusts the pulled files by the pull's end time, so an
    edit made during a pull that keeps size and mtime can be taken for the pull's write.
    The pull keeps a **local index** for the folder: a SQLite file under `~/.sb-cloud/index/`, keyed by path. It
    records each file's inode, ctime, size and mtime at the moment the pull proved the file equal to HEAD's
    version. A later pull trusts a file without reading it only if:
    - HEAD didn't change it since the folder's base (a tree diff);
    - its inode, ctime, size and mtime all equal the record, or its inode and ctime are the ones the folder pushed.

    The kernel sets ctime on every change, so an equal record means the same bytes. A file the pull wrote is
    recorded only if a stat, a read-back of its bytes and a second stat all agree. A file the pull only read and
    found equal is recorded from that read when its stat is unchanged since just before the read and its times are
    older than the filesystem's clock at the start of the pull by 2 s (the clock is read from a probe file's
    ctime, so a skewed NFS or SMB server's clock is the one compared); otherwise it is read back like a written
    file. A server clock stepped backwards by more than 2 s during a pull is outside this guarantee (#884).
    A trusted or verified file whose metadata (permissions, mtime, extended attributes) already matches is left
    untouched, so its ctime stays valid. Owners are never restored, and a pull as root restores no setuid or setgid bit (anyone who can write the volume could otherwise place such a binary for root to restore; the pull says how many it left out).
  - **The index is a cache: deleting it is always safe.** A missing, damaged or other-version index makes the pull
    read every file, say why (`verify_all` in `--json`), and rebuild the index.
- **Unreadable files stop a push:** a file or folder that can't be read would be missing from the snapshot, and so
  deleted for everyone; the push (or sync) fails instead (exit 1), before HEAD moves, and writes no snapshot file (the
  backup is strict: it reads everything else, reports every file it couldn't read, and refuses before saving the
  snapshot). Packs it uploaded before refusing stay, named by no snapshot, until a prune collects them.
  - `--json` lists them: `"unreadable": [{"path": "d/e/u", "class": "permission"}], "unreadable_total": 1`. Paths are
    relative to the folder and always values, never object keys; the list holds the first 100, the total counts all.
    `class` is one of `permission` (EACCES, EPERM), `vanished` (ENOENT: removed during the push), `not-a-file`
    (ENOTDIR, EISDIR, ENXIO, ELOOP, a filesystem loop), `too-large` (see below) or `io` (anything else). The OS's
    error text is never shown.
  - The plain output prints a summary on stdout: `2 file(s) could not be read: d/e/u (permission), v (vanished)`, up to
    10 named.
  - The paths go to stdout only, through the credentials' scrub; the error message (stderr, `--json` `error`) names
    none, not even the folder's, so a caller that keeps stderr or the error keeps no paths.
- **Large files (`push --skip-larger-than SIZE`):** SIZE is bytes or a number with K, M, G or T (powers of 1024).
  Without it, `push` uses a 1 TB (10^12 bytes) ceiling on Linux, where files are read hole-aware (a sparse file costs
  its data, not its size), and none elsewhere. A regular file whose apparent size is strictly greater is not read:
  - if HEAD has a regular file at that path, the new snapshot keeps HEAD's version (a stale copy, never a deletion);
    otherwise it is left out;
  - the push reports them: `"skipped": [{"path", "class": "too-large", "kept": true|false}], "skipped_total"`
    (first 100), or a plain summary;
  - the snapshot's description records them (`SBCLOUD_SKIPPED_FILES {"max_file_bytes", "count", "kept_count",
    "files": [{"path", "size", "kept"}]}`, the first 100), and a pull of that snapshot reports each kept one:
    `"stale": [{"path", "class": "too-large"}], "stale_total"` (plain: "N file(s) restored at an older version").
    A malformed record is an error, never "nothing skipped", and refuses a pull before it changes anything;
  - `--fail-on-skip` fails the push instead (exit 1, `skipped` listed, nothing uploaded); so does any skip with
    `--keep-both` or in a sub-path folder;
  - a kept file the backup would read after all (`--hash`, or one HEAD recorded within 2 s of its own push: racy)
    fails the push, reported `too-large` in `unreadable`.
  The limit is checked by a metadata-only walk before the backup; a file that grows past it after that walk is
  backed up whole. A kept file removed after that walk still keeps HEAD's version (the push reports it kept; the
  next push records the removal); if its folder was removed too, or is no longer a folder (a link, say), the push
  fails (`vanished`) and writes no snapshot. A kept file replaced by a folder, a link or anything else but a regular
  file fails the push (`not-a-file`), so the replacement is never committed as if HEAD's version were kept.
  A sub-path pull whose snapshot's record left out kept files (more than 100 skipped) adds `"stale_incomplete": true`,
  since some of them may be under that path. `--skip-larger-than 0` skips every nonempty file. `sync` applies no limit.
- **The folder must be a folder with a UTF-8 path:** a push (or sync or status) of a file given as DIR is refused, and
  so is a push from, or a pull into, a folder whose path isn't valid UTF-8 (the backup would read, or the restore
  write, the folder its lossy form names). Neither refusal changes anything.
- **An empty volume is a usable one:** a push of an empty folder, or of one whose files are all skipped or all
  removed while the push starts, publishes a snapshot with an empty `/volume`, which `ls` and `pull` read. Emptiness
  is decided by what the backup's walk found, never by a look at the folder before it.
- **Sparse files restore sparse:** a pull punches holes for zero ranges instead of writing them, so a large sparse
  file takes about its data's space. On Linux a filesystem that can't punch holes fails the pull rather than writing
  the zeros dense.
- **A merge never overwrites what changed during it:** after committing a merge, `sync` and `--keep-both` compare the
  folder with the backup they merged. If anything changed meanwhile, the folder is left as it is (its base becomes
  that backup) and the command says to run `sync` again. A file over `--skip-larger-than` that appeared meanwhile is
  such a change; any failure of that comparison says HEAD has the merge, and also makes that backup the base.
- The plan line and `--json` (`files_rehashed`) say how many files were re-hashed.


## Speed

A warm command takes about 0.3–0.4 s (`SBCLOUD_TRACE=1` shows the phases; `SBCLOUD_LOG=debug` shows each R2
request). What makes it fast:

- **One session per command:** the repository is opened once, and HEAD is read at the same time as the repository
  opens.
- **A cached master key** (`~/.cache/sb-cloud/<bucket>-<volume>.masterkey`, 0600) skips the key listing, the key file
  read and scrypt, about 0.5 s. `SBCLOUD_NO_KEY_CACHE=1` turns it off; a stale cache falls back to the password.
- **Snapshots are read by full id,** not found by listing.
- **No listings on a warm command:** HEAD carries the ids of the repository's index files at its commit. The
  repository opens in parallel from the ids last seen here (`<volume>.index.json`), and reopens from HEAD's ids only
  if HEAD names files it didn't load. A missing file (a prune replaced it) falls back to listing.
- **What remains:** two requests for the config (stat and read) plus HEAD's stat and conditional GET, on two
  connections in parallel. That's about 0.3 s from this machine (most of it TLS setup and about 70 ms R2 round trips).

## Tests

`tests/e2e.sh` and `tests/faults.sh` run against a real bucket (`SBCLOUD_CREDS`, `SBCLOUD_BUCKET`), each on fresh volumes. It covers:
- two folders sharing a volume;
- a stale push (exit 3) and a both-changed sync (exit 4);
- deletions;
- `cat --range`;
- a CAS race between two pushes, where exactly one wins;
- racy files.

## Measuring (`tests/measure.sh`)

For the GPU `/home` pilot's measurements: `tests/measure.sh` generates a `/home`-like tree and times each step against
a bucket. The tree has `FILES` files, 150k by default; most are small and lognormal around 4 KiB, a few are large, and
they come to `MB` in total. The contents are seeded and pseudo-random, so neither compression nor dedup flatters them,
and the same settings give the same tree.

With `SHAPE=gpu-home`, the tree is instead `CKPTS` checkpoints of `CKPT_MB` each (3 × 8 GB by default) plus `FILES`
small files coming to `SMALL_MB` (a venv: mostly `.py`, `.pyc` and `.so`). `COMPRESSIBLE=1` makes the small files
text-like, compressing about 2× (zlib; real code often compresses more). All volumes push the one tree, with a `HOME` of their own each;
`COPIES=1` gives each volume a copy instead. `PULLS=n` limits the pulls to the first n volumes, to save disk.

The steps, on `CONCURRENT` independent volumes at once:
- **`push0`:** the first push;
- **`push_same`:** a push with no change;
- **`sync_same`:** `--fast-sync sync` with no change;
- **`push_small`:** 100 files edited, 10 added and 10 removed;
- **`push_ckpt`:** one new checkpoint of `CKPT_MB` added, as after a training save;
- **`pull_cold`:** a pull into an empty folder, as on a VM's start;
- **`pull_same`:** a pull with no change;
- **`repair_index` and `repair_full`:** `repair-head` dry runs, at both verify levels.

Each step is one JSON line: its wall time, the peak RSS, the exit code, and the `--progress` final line's bytes and
HEAD. Bucket request counts per class are added once the CLI reports them (#1053). The first line describes the host and the settings, and a table is printed at the end. The output holds no
credential, bucket name or local path.

    SBCLOUD_CREDS=... SBCLOUD_BUCKET=... SB=target/release/sb-cloud FILES=150000 MB=30000 CONCURRENT=4 \
      tests/measure.sh out.jsonl

It needs about (1 + `PULLS`) × the tree's size of free space, plus `CKPT_MB` for `push_ckpt`. The run makes its own new directory inside `WORK` (default
`TMPDIR`) and removes only that one at the end. Volumes are named `measure-<time>-<n>`, and nothing is deleted from the
bucket. **Never point it at a bucket that holds real volumes:** use a test bucket, or credentials scoped to a test
prefix.

## Case-folding filesystems

Before a pull restores a directory, it probes whether the target filesystem folds case, as macOS and Windows do. It
writes a probe file and checks for the same name in the other case. If the filesystem folds case and HEAD holds paths
that differ only in case (`Case.txt` and `case.txt`), the pull refuses and names each pair, rather than letting one
overwrite the other. (In a build with the tests' switches, `--features test-index-hooks`, `SBCLOUD_TEST_CASEFOLD=1` simulates a case-folding filesystem.)

## The base registry (for retention)

A three-way merge needs the folder's base snapshot. Each folder therefore registers its base on every push or pull:
`vols/<name>/bases/<client>.json` = `{base, host, time, head, v}`, with `v` = 2 and `head` = `{snapshot, generation}` of HEAD at that time, where `<client>` is a random id per folder (no local paths).
(A record with `repair`, `moved`, `next` and `passed_over` isn't a folder's: it is a repair's, see below, and says what `LAST_EDIT` can't.)
`sb-cloud bases` lists the registry. Retention (slice 3) must keep every base registered by a folder seen within its
window. A folder whose base was dropped anyway falls back to a two-way merge, where every difference is a conflict
and both versions are kept, so nothing is lost silently.

## Repairing HEAD

`repair-head` is for a HEAD that is broken (exit 5) or names a snapshot that no longer verifies. It never deletes or
rewrites anything. Without `--apply` it is a dry run: it says what it found and what `--apply` would do.

- **What it reads:** HEAD as raw bytes, so a broken one is reported rather than an error. The repository is read from
  the volume alone, with no local cache, and every index file is listed rather than taken from HEAD.
- **If HEAD names a snapshot that verifies,** there is nothing to repair, and nothing is written.
- **Otherwise it takes the version that HEAD named last,** if records show which that was and it verifies. That is the only version that it takes
  by itself. In every other case a person chooses.
  - `--verify=full` (the default) reads every object the snapshot uses, decrypts it and checks it against its id;
  - `--verify=index` (fast triage) reads and checks its trees, and checks that its blobs are in the index and its packs
    are present at the index's size.
  The output says why each snapshot that fails was rejected. Problems in other snapshots' packs don't count against it.
- **The records:** each folder's in `bases/` (see below), and `LAST_EDIT` for the last `rm`, `restore`, merge or
  `repair-head`. They say which snapshot HEAD named, and at which generation, and are written after HEAD moved. The highest
  generation is the last version.
- **When a person has to choose,** `repair-head` stops (exit 1, with or without `--apply`), writes nothing, says why, and lists the versions
  with their time, host, number of files and bytes. `--apply --snapshot ID` takes the one you name, after checking it as `--verify` says. It stops when
  - the last version fails verification: the one before it that verifies is listed first, and what an `rm` removed doesn't come back by itself;
  - a snapshot was made on top of the last recorded version (or on one whose file is gone), other than an incomplete one. It is either a version without a record (an
    older `sb-cloud`'s), or one that HEAD never named: a push that was refused or killed after its snapshot was saved, or that
    lost the race for HEAD, leaves one, and it can lack files. The two can't be told apart;
  - any record can't be read, or a part of it is missing, or two disagree;
  - HEAD or a record names a later version that the volume doesn't have or that can't be read;
  - HEAD's generation is later than every record, or earlier than one;
  - an earlier repair was stopped at the moment it moved HEAD, or the version that a repair chose is gone.

  What you didn't choose isn't asked about again, unless an older `sb-cloud`'s folder has something new made on it, or something else is written there.
- **Never chosen:** incomplete snapshots, and a sub-path folder's own backup, which holds only that part of the volume (each
  sub-path push leaves one; it is marked with the tag `part`).
- **In a volume without such records** (only older versions of `sb-cloud` wrote to it), the newest is the one latest in history:
  each HEAD move makes a child of the previous HEAD, so a snapshot's depth along its parents is its place. That doesn't show that HEAD
  named it, and neither does a folder's record that has it as its base (`pull --rev` makes a base of any snapshot). So a person has
  to choose; the newest is listed first, then those before it.
- **An older `sb-cloud`'s own `repair-head` left no record.** If it went back to an earlier version and HEAD broke before the next push,
  pull or edit, the later version looks like the last one: look at the times before you use `--apply`.
- **`--apply`** moves HEAD with the same conditional PUT as a push (exit 3 if HEAD changed meanwhile). The new
  generation is one more than HEAD's own (when it can be read), every recorded one (also one that can still be read in a damaged
  record) and the depth of every snapshot. The new HEAD
  lists every index file. If the storage refuses to write `LAST_EDIT`, the repair has a record of its own in `bases/`.
- **`--json`:**
  - `head_found` (`state`: `ok`, `missing`, `unreadable`, `absent-snapshot`, `incomplete` or `fails-verification`);
  - `incomplete_snapshots` (their ids);
  - `verify`;
  - `rejected` (each with its `problems`);
  - `chosen`;
  - `choose_from` when a person has to choose (those that may be the last version first, each with `files`, `bytes`, `time`, `checked` (`full` or
    `index`) and `generation`, which is null if no record says that HEAD named it), `ambiguous` (the same without the first) and
    `choose_more` (up to 100 others, not checked, of `choose_more_total`);
    `chosen` isn't there then;
  - `part_snapshots` (how many there are);
  - `would_set` (a dry run) or `head` (applied);
  - `applied`.
- **Folders synced to the old HEAD** see HEAD as moved. Their next sync merges against the repaired HEAD, from their
  base in `bases/`. A folder whose base is an incomplete snapshot is different: with changes of its own, its push and sync
  are refused, because it may lack the files that snapshot does.

The hub's flow on exit 5 is `repair-head` (logged), then `repair-head --apply`. Have a person decide on the second step:
don't automate `--apply` until the case below has its own way out.

**If HEAD names an incomplete snapshot and the volume has no complete one** (its first push failed, and an older
`repair-head --apply` then took what it left), `push`, `push --force`, `pull` and `sync` exit 5 and `repair-head` has nothing
to choose. The way out is by hand. It deletes the `HEAD` object, so on storage that refuses deletes (create-only or locked)
it doesn't exist.

1. Stop every other client of the volume, and check that `repair-head` still reports no snapshot but incomplete ones. If
   it reports one that can't be read, see to that first: it may be a complete one.
2. Keep a copy of the volume's `HEAD` object and of the local folder.
3. Delete the `HEAD` object. The volume then counts as fresh, and its generations start at 1 again.
4. At once, `push --fail-on-skip` the folder whose push failed. That is the volume's first version.
5. Before anyone resumes, `pull --to` a new folder and compare the two with `diff -r`.

Don't use a folder that was pulled from the incomplete snapshot: it lacks the files the failed push couldn't read, so its
push is refused. If it is all that is left, copy its files to a new folder and push that, knowing that files are missing.
(Row of13 deletes such a HEAD, pushes, pulls and compares; and checks that a folder pulled from the snapshot is refused.)

## Interrupted pushes resume

A push writes a marker (`~/.cache/sb-cloud/<bucket>-<volume>.pushing`) while it uploads. If the push is killed, the
packs it already uploaded are on R2 but no index names them. The next push sees the marker and runs rustic's
`repair index`, which writes index entries for those packs. The backup then reuses their blobs instead of uploading
them again. HEAD never moves until the commit, so readers never see a half-pushed state.

A first version adopted the packs only in memory (`to_indexed_checked`). The snapshot then referenced blobs that no
saved index named, so `cat` failed. `tests/faults.sh` caught it, and it now checks the resumed content byte for byte.

## Tree edits (step 2)

`rm`, `restore` and `--keep-both` never re-read or re-upload file data. They load only the trees on the changed paths,
write new tree blobs for those directories, and reuse every existing blob. That's O(depth) for `rm` and `restore`, and
O(changed directories) for a merge. The fork's `Repository::edit_tree_paths` and `merge3_trees` do this. The merge is
three-way against the folder's base:
- a change on one side only wins, deletions included;
- the same change on both sides is taken once;
- a directory changed on both sides is merged inside;
- a file changed differently on both sides keeps both versions;
- a file deleted on one side and changed on the other keeps the changed version;
- **exact renames are followed:** a file moved with identical content on one side, while the other side edited it,
  ends up at the new path with the edit. A rename isn't a conflict, so `sync` merges it cleanly. Only identical,
  nonempty, unique content counts; there's no fuzzy matching.
- a file on one side and a directory on the other at one name is a conflict; `--keep-both` keeps both.

## Not yet

- Index ids in HEAD (no listings), and a hashed-file count in `--plan --json`.
- Keys from the account keyring instead of a password.

## Build

`cargo build --release`. rustic_core comes from sagemathinc/rustic_core, branch `sbcloud` (pinned by rev): racy
parents, tree edits, the three-way merge with rename following, tree diff, and loading the index from given ids.

**A static Linux build:** `scripts/backup-build.sh OUT cloud` makes one program that needs no system libraries. It is meant to give the same
bytes for the same commit everywhere, since it takes only one version each of Rust, gcc, musl and binutils. So far this is shown for
different directories, and for two virtual machines of the same kind. On Ubuntu 24.04 (x86-64), from the repository's root:

    rustup toolchain install 1.99.0 --profile minimal && rustup target add --toolchain 1.99.0 x86_64-unknown-linux-musl
    sudo scripts/apt-install.sh musl-tools
    sudo scripts/pin-binutils.sh   # replaces the system's binutils by the pinned version and holds it: use a container or a throwaway VM
    cargo fetch --locked --manifest-path cloud/Cargo.toml
    scripts/backup-build.sh OUT cloud

The versions of gcc-13 and musl-dev are checked, but no copy of these packages is kept here. Ubuntu has had a newer gcc-13 (`~24.04.2`) since
9 December 2026, which the script refuses: until its version is changed, install the packages of `~24.04.1`, for example from Ubuntu's snapshot
service (`snapshot.ubuntu.com`, `20261125T000000Z`).

The workflow `cloud-release` does this twice for a commit of `main`, compares the two, and gives the program with its SHA-256. The program is kept
for 7 days only. For a commit that others are to use, add its line to `cloud/static-sha256` (a PR), which stays: that is what a rebuild is
compared with. The static program uses mimalloc, since musl's allocator makes a push much slower. It needs more memory than the normal
build: about 0.8 GB at most for a push and 1.0 GB for a pull of 20,000 small files and 600 MB, instead of 0.5 and 0.7 GB.
