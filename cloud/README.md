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
put on a command line. Temporary credentials add a `session_token` line, and may add `expires=<unix seconds>`, by this
computer's clock: the file is then read again before that time, so whoever writes it renews it while a command runs
(at least 2 minutes ahead, whole, by renaming a new file into place, with the same endpoint). `SBCLOUD_CREDS=-` takes them from standard input instead, so that they are in no file: one line of
JSON with the same names, and another whenever they are renewed; closed, nothing more is asked of the storage. `--disk-wait` takes no
file with `expires`, only standard input. With `--json`,
`ended` says why a command stopped short, if it was the storage: `access` (it ended and wasn't renewed), `refused` (the credentials) or `line` (the
storage wasn't reached, or too slowly). The token, the secret and the access key id
are redacted from every message, and a value with a control character or any non-printable byte is refused when the
file is read. A file that its group or others can read draws a warning. When S3 refuses the credentials, the command
exits 1 and says so: expired or invalid, outside the credential's scope or revoked, or with no reason given. It never
falls back to other credentials. The repository goes through an S3 backend of its own (`src/s3.rs`: a typed OpenDAL
builder that never reads the AWS environment or instance metadata, parallel pack uploads, retries), which began as a copy of
the backup binary's `backup/src/s3.rs`: a repair in one of the two is looked at for the other.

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
| `push DIR [--plan] [--force [--delete-from-head=N]] [--hash] [--skip-larger-than SIZE] [--fail-on-skip] [--fail-on-empty]` | back up DIR with HEAD as parent, then CAS HEAD; exit 3 if HEAD moved since DIR last matched it. When DIR's tree and its record of too-large files equal HEAD's, nothing is committed: no snapshot, HEAD unchanged, exit 0, `--json` `unchanged: true` (a folder just restored from HEAD still differs in its ctimes and inodes, so its first push commits once). Unreadable and too-large files are listed (see below) |
| `pull [PATH] [--to DIR] [--delete] [--plan] [--rev REV]` | restore HEAD (or one path in it), or an older version; a single file goes to a file path in a directory that exists, or into a folder synced where it lands at its own path (else it is refused, and so is `--delete` with a single file into a folder, or into a folder that is synced with another path or with another volume, or into another path's place there, or when a synced folder with files lies in the target and that isn't its own place there: it would remove everything else there; the whole volume into a path's folder isn't refused: it makes that a whole one and removes its other files. A synced folder that was moved or copied by hand counts as never synced: don't use `pull --delete` into it. A target that is synced with two volumes goes by the volume of the command: `--delete` also removes what was never pushed to the other one. While another volume's list of synced folders in `~/.sb-cloud` can't be read, `--delete` into a folder with files is refused, and a plan says so, in `--json` as `would_refuse`); `--json`: `head` is HEAD, `restored` the version pulled, which becomes the folder's base |
| `sync DIR [--plan] [--hash] [--delete-gone] [--fail-on-empty]` | nothing to do / only local changes: push / only HEAD moved: pull / both changed: three-way merge if no path conflicts (checked by a dry run first), else exit 4 listing the conflicts and the choices |
| `status [DIR] [--hash]` | HEAD; the counts a push of DIR would send (rustic's comparison, racy rule included); and the files changed since DIR's base (`+` new, `M` size or mtime differs, `-` gone; up to 200 shown, all in `--json`) |
| `log [PATH] [-n N]` | HEAD's history along the snapshot parents, each with its kind; with PATH, only the versions where that file changed (a file's history) |
| `log --all [-n N]` | every stored version that wasn't removed from history, newest first, also those that HEAD's history doesn't reach: pushes that lost the race for HEAD, or what was before a history that was cut off. `--json`: each has its `parent` and its `place` (`head`, `history`, `beside`, `incomplete`), and `stored` is how many there are |
| `ls [PATH] [-r] [--rev REV]` | list HEAD's tree (or an older version's) |
| `cat PATH [--range a:b] [--rev REV]` | a file or a byte range; only the chunks under the range are fetched |
| `rm PATH [--plan]` | a new snapshot without PATH; the Trash (an R2 object moved by CAS) records where it was |
| `diff [FROM] [TO]` | files changed between two versions (`HEAD`, `HEAD~N`, `base:DIR`, a snapshot id); default `base:.` to `HEAD`, i.e. what the others changed since this folder last synced (`HEAD~1` to `HEAD` where there is no such version); renames shown as `R from -> to` |
| `bases` | the base registry: each synced folder's base snapshot (what retention must keep) |
| `restore [PATH] [--plan]` | list the Trash, or graft PATH back from the snapshot it was removed from |
| `repair-head [--apply [--expect-head V] [--expect-covering-id C]] [--verify=full\|index] [--snapshot ID]` | for a broken HEAD (exit 5): find the version that HEAD named last and check it; with `--apply` (the volume's owner or the hub), move HEAD to it by CAS. Lists the versions when a person has to choose (see below) |
| `push DIR --last-save ID --disk-wait SECONDS` | the last push of a folder that is given up with its disk: what can't be written on this machine doesn't keep HEAD from moving (see below) |
| `push DIR --keep-both` | when HEAD moved: three-way merge with HEAD against DIR's base; a file both changed keeps theirs at its name and yours at `NAME.conflict-HOST-TIME`; DIR then matches the merge. Not together with `--force`, which says something else (exit 2) |
| `forget NAME [--policy home\|ckpt\|base] [--keep-last N] [--keep-hourly H] [--keep-daily D] [--keep-weekly W] [--keep-monthly M] [--prune] [--apply]` | (the hub's) forget snapshots by a retention policy over HEAD's history; with `--prune`, then prune (see "Retention" below) |
| `prune NAME [--max-unused P] [--reclaim] [--apply]` | (the hub's) delete the data no kept snapshot needs; with `--reclaim`, also what pushes that stopped before publishing left, past the age bound |
| `squash NAME [--prune] [--apply]` | (the hub's) keep only HEAD (and what `bases/` names); the Trash's entries go with the rest, and are listed |

A message often names the command that goes on. It can be copied into a shell as it is: names in it are in quotes where they need them. A name
with a line end or another control character is shown as `$'...'`, which bash, zsh and ksh read, and dash doesn't.

`--progress` (any command) writes progress as JSON lines on stderr, one object per line, while stdout (and `--json`'s
single object) is unchanged:
- A line starts each phase (`{"phase": ...}`). The phases are `plan` (a pull's plan), `restore` (file contents
  written), `metadata`, `upload` (a push or sync's backup), `commit` (moving HEAD), `verify` (`repair-head`'s checks)
  and `read` (index and snapshot reads).
- Within a phase, at most about one line a second: `bytes_done` and `bytes_total` (or `files_done` and
  `files_total`), and a smoothed `bytes_per_second`. A total is left out until it is known.
- Each phase ends with a line carrying `"end": true` and its final counts.
- A final `{"phase": "done", "exit_code", "bytes", "head": {"generation", "snapshot"}}` names the HEAD the command
  ended with: the new one after a push or sync, the one it began from on a refusal (exit 3), also when another one was seen since:
  `status` says which HEAD is there now. A `push --keep-both` that stops after its merge was committed names the merge.
  `head` is left out when there was none to begin from, or the command looked at it in another way: a volume's first push that stops,
  a `repair-head` that refuses.
- That line is missing when the program was killed or stderr couldn't be written. Go by the program's own exit code.

`SBCLOUD_HOST=<id>` sets the host id sb-cloud records: in HEAD (`host`), the `bases/` records, the Trash, and the names
`--keep-both` gives conflict copies (`NAME.conflict-HOST-TIME`, HOST up to its first `.`). Use it for a stable id, such as a
VM's, in place of the machine's hostname, which is what is recorded when it is unset. It must be 1 to 64 characters of
letters, digits, `.`, `_` and `-`, not starting with `.`. Any other value, empty included, is refused with exit 2 before
anything is read or written. The snapshots' own host stays `sbcloud`.

Exit codes: 0 ok, 1 error, 2 usage, 3 stale base (someone pushed first; for forget, prune and squash: HEAD moved while they
ran), 4 both changed, 5 a HEAD problem (HEAD
missing while the volume has snapshots, HEAD that doesn't parse, or HEAD naming a snapshot the volume doesn't have or an
incomplete one; `--json`: `error` is `head`). Exit 5 changes nothing: run `repair-head`. When its output can't be written (a full
disk, a pipe that nobody reads any more), a command still does all its work; it then ends with 1 instead of 0, and stderr says why. So a
1 alone doesn't say that nothing was changed.

**No room on a disk here** (bytes, files or a quota): exit 1, and with `--json` `error` is `disk-full`, whichever disk it is; stderr says
what couldn't be written. Trying again doesn't help before there is room. Nobody else has pushed, and HEAD is as it was, except when a merge
says that HEAD has it: the next `sync` brings the rest to the folder then.

**This machine's own system refused** (a file or folder that you may not read, write or enter): exit 1, and with `--json` `error` is
`local-refused` and `path` the file or folder, always in full, from `/`; it may be one of `sb-cloud`'s own, as the credential file or
`~/.sb-cloud`. Other credentials don't help. A push that ends for want of a file that it may not read has the list `unreadable` as well, and `path`
is the first of them. (Not so for `forget`, `prune` and `squash`, whose `error` is a fixed class, nor where another command stops with a class of its
own, as `repair-head`: there stderr says who refused.) `credentials_refused` is there only when the storage refused, whatever a file is called. `disk-full` and `not-on-disk` come
before both.

**The folder's files are on the disk first.** Before a push moves HEAD, and before a folder is recorded as holding another version, `sb-cloud`
has the filesystems that lie in the folder written out (`syncfs`): so a power failure doesn't leave a record of files that never got to the
disk, which the next `sync` would take for your own change. It waits for what other programs have written there too. When the disk reports an
error, the command ends with exit 1, and `error` is `not-on-disk` (`disk-full` for want of room): a push hasn't moved HEAD then, and a pull hasn't
recorded the folder; pull into a new one, on a disk that is all right. With `--json`, `disk_errors_unseen` is
the number of filesystems in the folder that you may not open: it has waited for those too, but couldn't see their errors. This is Linux's: before
version 5.8 it waits, and isn't told of errors, and other systems don't promise the order.

**What a pull can't make or set.** A link, a named pipe or a socket that can't be made ends the pull (exit 1), as a file does: `disk-full` when there
is no room for it, `attribute-too-large` when an extended attribute is larger than the filesystem allows a file. Permissions (with access
control lists), times and extended attributes that can't be set here, because the file is another user's or the filesystem keeps none, say, don't
end it: with `--json`, `not_set` says how many files and folders lack them, `{"modes": 0, "times": 0, "attributes": 0}` when none does, and stderr says
it when one does. Look at `modes`: others may be able to read more than in the version. Device files that the system
doesn't let this user make (mostly only the superuser may, and in a container often nobody) are left out, with a warning and their number in
`devices_left_out`. The folder that a pull of the whole volume goes into keeps its own permissions, attributes and access control lists, and
they aren't counted: a push doesn't store those of the volume's top folder. The next push of that folder stores it as it is then: without what couldn't be set, and without those device files.
A pull also ends when it reaches an entry of another kind than the version has at that place. What it wrote before stays, so the folder is part old,
part new until a pull goes through. When the system didn't let it write, give yourself write permission on the folder that the error names, then
pull again. A `.rustic-<pid>-<n>` in the folder is left from a pull that was killed while it replaced a link or a file (see below): it may be deleted, but only when no pull is
running in that folder.

**Files with more than one name** (hard links). What a pull changes of a file, no other name of it gets: neither one outside of the folder, in a backup made
with `cp -al`, say, nor one inside that the version has as a file of its own. A file whose content, permissions, attributes or time have to
change is made anew beside the old one and then put in its place, so the other names keep the old file; what the version has as one file is one file
again afterwards. Only a file that has just the names that the version gives it, and that this pull restores, is written where it is. So:

- It takes the file's whole size in room, also when only its permissions change. When its content changes, that is counted before the pull begins; else a disk without room ends the pull with `disk-full`, and the old file is whole.
- Files that a tool here has linked to save room come apart when the version has them different, if only in their times.
- The folder that the file lies in has to be writable for you, and the new file is yours, with your group (or the folder's, where that is set so): with permissions for the group, look at which it is.
- When a file gets another name while a pull writes it, or is changed before the new one has its place, the pull ends and names the file; pull again.
- On Linux the new file has no name before it is whole, so a pull that is killed leaves nothing of it, but for the moment in which it gets its place. On a
  filesystem that has no such files (some network ones), and on other systems, it is called `.rustic-<pid>-<n>` from the beginning.
- When a pull is killed before it has set the permissions, the new file is readable for you alone. The next pull sets them.

A disk that has become read-only while the command ran counts as one with an error, whatever it answers. The system tells of an error once, so the
folder is marked in `~/.sb-cloud`, and stays so whatever its disk answers later: `sync`, and a `pull` into it, stop with `not-on-disk` as well and
change nothing. **Go on in a new folder,** on a disk that is all right. Until the machine is started anew, or the disk mounted anew, `push` still brings the marked folder's
files to HEAD, time and again, as long as nobody else has pushed (else exit 3, and `--keep-both` stops with `not-on-disk`: nothing is merged with
such a folder). It ends with 0 then, and says with `not_recorded` that the folder isn't recorded as having that version. After a new start or a new mount (or when
that can't be told) a push stops with `not-on-disk` too, and so does everything when the mark is damaged. `--force` makes the folder's files HEAD
as they are, in all these cases: it is for somebody who has looked at them (and asks for `--delete-from-head=N` when files of HEAD aren't there, see below). After a new start that counts for the pushes after it only once HEAD
has moved: one that is refused or killed before that, or just after, or that can't note it then (a warning says so), leaves the mark as it was, and
the next push asks for `--force` once more. `status` says that a folder is marked, and `status --json` has
`not_on_disk: {"restarted_since_mark": true | false}`.

**The mark is for that very folder,** as its record is (see "Which folder it is" below): for any other at its path, an older copy of it, say, nothing
that the mark or the record knows counts, and a push stops with `not-on-disk`. A folder gets no new tag when it is marked, nor from its pushes then, so
what tells a copy apart that is as old as that is the mount that the folder is on. A mark that an earlier `sb-cloud` wrote doesn't say which folder it is
for: a push asks for `--force` once. (A folder of a path that isn't known to be the marked one is refused with `--force` too: pull the path into a new
folder.) A last save (`--last-save`, see below) after a new start or a new mount, or where that can't be told, takes the folder as it is there, an older
copy too.

**Where a copy can't be told apart so, each push of a marked folder asks for `--force`:** on any filesystem other than ext, xfs, btrfs, f2fs and tmpfs (ZFS, a
network's filesystem and one by FUSE can be set back to an older state while they are mounted, and so can what an overlay lies on), on one that doesn't keep
when a folder was made (an ext4 with inodes of 128 bytes, say), in a btrfs subvolume that isn't itself what is mounted (a snapshot can be put in its place),
and on Linux before 6.8. A program with a mount namespace of its own, such as a service with a sandbox, sees other mounts than the rest of the machine: there
a push asks for it whenever that namespace is a new one. (There a path's folder that its first pull marked is refused with `--force` too: pull the path into a
new folder.) `--force` is a person's word that these are the right files, so a program that pushes by itself doesn't add it, there or anywhere: when a push
ends with `not-on-disk`, it stops pushing that folder and tells a person, or pulls into a new folder and goes on there, and leaves the marked one as it is for
the changes that HEAD doesn't have.

A mark that is damaged or can't be read doesn't say which folder it is for either, so any folder at that path counts as it: a `pull` that would
make one there stops before it writes anything (`not-on-disk`), and names the file. Another path works; and if the folder that was there is gone for
good, that one file may be deleted by hand, and the pull run again. `sb-cloud` doesn't delete it by itself.

Such a folder may have files that are nowhere else, and no record. So no `pull --delete`, of any volume, reaches it: into it, into a folder above it
or one that lies in it. It stops before it changes anything (exit 1) and names the folder. (When one isn't at its path any more, the folders in the
target are looked at for it first.) Its path counts as well: with another folder there by now, a pull into that one without `--delete`, or a `sync`
of it, with the volume of the mark takes the mark away; or, if the marked folder is gone for good, delete the file that the message names. After that
nothing protects a marked folder that was only moved. A mark that is damaged or can't be read stops every `pull --delete` that would remove
something, and is named.

When the mark itself can't be written, a warning says so and `--json` has `"not_marked": true`: the next command will find all well, so don't go on in
that folder.

A volume's first push stores its version before the disk is asked. When that push ends with `not-on-disk`, the volume has a version and no HEAD:
`stored` in the answer names it, in full (so it does when that push is refused before HEAD moves, exit 3, and there is still no HEAD). The marked folder's next push makes HEAD all the same, as long as every version that is stored is one of
its own; with any other one, or one that can't be read, it ends with exit 5 and `repair-head` is needed. So it is for a first push that was stopped
between the two without a mark. Once `repair-head --apply` has made its version HEAD, `sb-cloud` may know that the folder had that version (the
push was stopped after it had noted it): then the next `push` goes on. If it doesn't, `push` ends with exit 3: `push --force` makes the folder HEAD
as it is, with what was changed in it since (with `--delete-from-head=N`, what was deleted too), and the older version stays in `log`; somebody else's HEAD that arrives while it runs isn't
replaced (exit 3). `push --keep-both` merges instead, which brings back what was deleted in the folder since, and gives a file that was changed
since HEAD's contents, with the folder's own beside it as `.conflict-...`; a `sync` stops at such a file with exit 4 and changes nothing.

What the mark can't do: the system may drop from memory at any time what the disk didn't take, and read the disk again, so what such a push saves
is likely right, not for certain; a disk that was unmounted and mounted again has lost it too, without a new
start of the machine (the HEAD that a push makes then can lack files that the one before has, and that one is still in `log`); on a full or
read-only disk there may be no room for a mark at all; a disk that was read-only before the command began isn't noticed; when a folder or a file of
the volume is pulled into a place inside a synced folder, that folder isn't marked by it (and nobody asks the disk about a single file); a folder
that is synced with two volumes is marked only for the one whose command met the error, and the other's next command asks the disk again, hears that
all is well, and records the folder; a pull
that broke off half-way makes no mark, since the folder isn't recorded then either: pull again. And an older `sb-cloud` doesn't know the mark: it
syncs the folder, and records it.

**The last push of a folder that is given up** with its disk (a machine that is about to be deleted, say): `push DIR --last-save ID --disk-wait
SECONDS`. Then a full, failing or read-only disk here doesn't keep HEAD from moving. All files must still be read, and else the push fails as
always. When everything can be written the push is the same as without the option. When not, it ends with 0, and `not_recorded` in the answer says
why (`{"error": "disk-full" | "not-on-disk" | "other", "why": "..."}`): HEAD has the version, and the folder isn't recorded as having it. The disk
gets `SECONDS` to say that it has the files. A marked folder (see above) is pushed with this option after a new start of the machine, or a new mount, too, unless
somebody else has moved HEAD: the answer has `restarted_since_mark: {"head_before": "<id>"}` then, the version that was HEAD before the first push
since, in full (`null`: there was none; `stored_before` names the last version that was stored then, if there is one), to compare with, since what
this one took from the folder can be old, empty or missing. ID goes into HEAD as `last_save` (`status --json`), so that whoever never got the answer
can tell whether that very push moved HEAD: it belongs to that version only, and a push that finds nothing new leaves HEAD, and the ID in it, as they
are. Should the machine be kept after all: when the disk was the reason, the folder is marked, and the way on is a new one; when it was only
`~/.sb-cloud` that couldn't be written, `sync` the folder.

The answer comes within `SECONDS` and a few more, and the command has ended then, even when the disk of the folder, that of `~/.sb-cloud`, or both
hang once the files are read and uploaded (on Linux; the time that the storage takes to answer isn't counted, so a slow one is never taken for a
disk that hangs). It is one limit for all that waits for a disk, and the last
fifth of it, 10 seconds at most, is kept from the folder's disk for what comes after that. When the folder's disk doesn't answer, HEAD moves, with
`not_recorded`. When that of `~/.sb-cloud` hangs before it is noted what is about to be pushed, HEAD isn't moved, now or later: exit 1,
`not-on-disk`. While HEAD is moved, none of `sb-cloud`'s own files here is used; and from
then on the command has ended within 30 minutes in any case. A second process does
the work, and may be left behind until the disk answers; it does nothing more then, but the folder counts as in use until it is gone (`another
sb-cloud command is working on it`). If that process is ended before it said how it went, by the system for want of memory, say, `error` is `ended`
when HEAD isn't moved.

`error` is `head-unknown` (exit 1, with `last_save`) when HEAD may have been moved and nothing says so: that process was ended just then, the 30
minutes are over, or the storage's answer to the write of HEAD never came. Then HEAD's `last_save` tells. If that isn't ID, ask again some minutes
later before you rely on it: a write that is still on its way can arrive after the answer.

What this doesn't promise: a disk that hangs already before the files are read, or while they are read and uploaded, `~/.sb-cloud`'s too, is waited
for without a limit (HEAD isn't moved there), and so is a storage that is slow then: whoever calls the command needs a limit of their own. A program, or a file of the system's, that lies on the
disk that hangs is no better off: keep `sb-cloud` on another one where you can. And with its output sent to a file on that disk, the command can wait
there.

**A push that is stopped just when it has moved HEAD,** or finds no room then to record that in `~/.sb-cloud`, is no push of somebody
else's: before HEAD moves, `sb-cloud` writes down there, synced to the disk, which version it is about to publish, and without room for that it
uploads nothing. The next command in the folder goes by that note if HEAD is that very version, or was since, and if the folder is the same one
and has no other record by then. Else that push looks like somebody else's (exit 3, and a `sync` merges); so it does with a damaged note, and
a warning says so. A command that would have to guess stops instead (exit 1), changes nothing, and says what to do: when versions were
removed from the history meanwhile (`forget`), when another volume was pulled into the folder since, or when the note or another volume's list of
folders in `~/.sb-cloud` can't be read. `pull` and `push --force` don't go by what the folder last matched, so they go on (the push asks for `--delete-from-head=N` when files of HEAD aren't there, see below). To `pull --delete` such
a folder counts as synced, also as another volume's.
A push that couldn't record what it had pushed is done all the same: exit 0, a warning, and `record_pending` in
`--json`. That is also so when the storage failed just then, and `sb-cloud` couldn't make sure that the version stays there for this folder: the
next command does that again. (A push that finds nothing new writes such a note too, if the folder's record names another version.) When that fails at the
next push as well, and that one isn't known to have moved HEAD, the folder has no base: the version in its record is older than what it had pushed, and a sync by it could
take out again what others have put back since. A push is stale then (exit 3), and a `sync` merges two-way. (A path's folder can't be pushed or synced then, exit 1. Pull the path into a new folder, compare the two, and copy there the files you changed or added in the old one (one that differs in HEAD too: put both changes together by hand): a `pull` into the old one would put HEAD's files over those changed there, and bring back those deleted there. When HEAD has no such path any more, the message says so, and how to bring the folder's files back.) A copy of the folder at the same path, after its files moved to another disk, say, isn't the one that was
pushed: until it is recorded itself it counts as never synced there, so a push of it is stale and a sync merges two-way. (So does an empty folder there, but for a command with `--fail-on-empty`.) Only the volume's *first* push is not so easy: one that is killed after its version is stored and before HEAD is there leaves a volume
with a version and no HEAD, and the next command says exit 5 (for that, see `age` below).

**Why a command stopped as stale.** With `error` `stale` or `head_changed` (exit 3), `--json` has `stale_reason`, so that a
program needn't read the text:
- `moved`: HEAD was seen at another version than the one the command began from, or the one the folder last matched, or it is gone.
  For `forget`, `prune`, `squash` and `repair-head` also when only HEAD's list of index files was written anew. For a `push`: run `sync` (or
  `push --keep-both`, for a folder of the whole volume), then go on. `rm`, `restore`, `forget`, `prune`, `squash` and
  `repair-head` have no folder to sync: run them again, `repair-head --expect-head` after a new review.
- `age`: the command, or data an earlier one uploaded that it reuses, began 42 hours ago or more, which is too close to the age at
  which a prune may delete it. Nobody need have changed anything: run the same command again. A command that needs that
  long for its upload alone says `age` every time, so a program should give up after a few tries. When this was the volume's first
  push, its version is stored and no HEAD names it, so the next command says exit 5: `repair-head` shows that version, and
  `repair-head --apply --snapshot <id>` takes it; then `push` the folder, with `--force` when that says exit 3 (see `--last-save` above;
  with `--delete-from-head=N` too, when it asks for that). (If another first push won meanwhile, there is a HEAD, and the next push says what to do.)
- `other`: only the text says what. Data the command wrote, loaded or reuses isn't stored any more or can't be shown to be, HEAD
  couldn't be read again or its list of index files was written anew at every try, with no other version seen, or the folder changed
  while a merge was made (HEAD has the merge by then). Do as for `moved`.

With `error` `stale` or `head_changed`, take a value you don't know, or none, as `moved`. A `sync` that stops for one of these reasons
has the field too, with its own exit code and `error` (1 with the text, or 4 with `both-changed`): run it again. A `both-changed`
without `stale_reason` is a conflict (a file changed on both sides, a folder of part of the volume that changed on both, one that
HEAD no longer has): running it again doesn't help.

**A folder that is gone or empty.** A `sync` doesn't make a folder anew that was synced here before and is gone: its disk may only be
away, and once it is back, what the new folder lacked would count as deleted. When HEAD has files there, the `sync` stops (exit 1, `--json`:
`refused` is `folder-gone`), and no version is made and no folder, whether the folder had files when it was last synced or none. When HEAD
has none, or the volume has no version yet, there is nothing to do (exit 0), and nothing is recorded. The same goes for a folder of which only
an unfinished `pull` or `push` is known here. If the disk isn't mounted, mount it and run the same command again, and nothing else: a
`pull` would put HEAD's files over what was changed on the disk. Only if the folder itself was removed, `pull --to DIR` makes it anew with
HEAD's files (for a folder of part of the volume, `pull PATH --to DIR`), and `sync DIR --delete-gone` removes the files it had from the volume
(exit 4, nothing removed, when one of them changed there since). Which files were its can't be told when the version it last matched isn't known
any more (`forget` removed it from the history, say), or its last `pull` was cut off: `--delete-gone` is refused then too, and so it is for one that
had no files. `push` of a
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
makes a folder inside one of the same volume that was synced here and is gone, since that would make the gone one too (exit 1, `folder-gone`): pull
into another place, or get that one back. Nor do they write files into a folder when one that lies in it was synced here and is gone, and HEAD has a folder at its place
(`folder-gone` too, before anything is written): mount its disk, or, if you removed it, make it anew with `mkdir -p`, and run the same command again. While a pull writes there is no protection against other programs: don't change files in a folder
that a pull is writing. It looks at each file just before it first writes to it: when that was saved since the pull compared it with the version, the pull leaves it
as it is, ends with exit 1 and names it. A file that you save after that, while it is being written, can end as a mixture of both.

**Two pulls at once, one into a folder inside the other's**, of the same volume or of two: when the outer one removes files (`--delete`, or
a `sync` or `push --keep-both` that takes in what others pushed), the two are never both let through, since it could remove what the inner one has just
written. The one that comes second is refused before it makes or changes anything there (exit 1), and in rare cases both are; run it again when the other
has finished. That goes for the whole time that the outer one works on the folder, from before it compares or plans until it ends. A pull
that was killed is in nobody's way. This holds on Linux and macOS, for pulls by one user on one machine (they see each other in
`~/.sb-cloud`), and between versions that have it: an older `sb-cloud` neither says that it is pulling nor looks. A single file that is
pulled into a folder inside isn't looked at.

**Which folder it is.** The record of a folder is for that folder, not for its path: at the end of each push and pull it gets the folder's
inode number, the time it was made, and a random tag, which the folder has too, as the extended attribute `user.sb-cloud.<id>`. All three must be the same (on
Linux; elsewhere the path alone counts). Anything else at that path is **another folder**: a disk mounted there, or its empty place without the disk, a copy
or a folder made anew, an older state of the disk (a snapshot put back: each push gives a new tag), and one that an `sb-cloud` recorded that had no tags yet. What
the record says it last matched doesn't count for another folder, and the record stays, for when the disk is back:

- With files in it, it is as one never synced here, and a warning says so: `push` ends with exit 3, `sync` merges it with HEAD and removes nothing on either side, or
  stops (exit 4) where both have a file. When HEAD has no files at all, `sync` stops too: they may have been taken out on purpose. A folder of a path is refused
  until it is pulled again.
- Without files (a new disk's own `lost+found` doesn't count), `push` and `sync` refuse it when HEAD has files for it (exit 1, `refused` is `empty-folder`), with
  `--fail-on-empty` or not. Mount the disk, and run the same command again; or `pull --to` it, if the files are wanted there.
- `push --force` takes nothing out of HEAD from such a folder: see `--delete-from-head=N` below.

The tags aren't pushed, compared or merged. When the tag can't be renewed (a full disk, a folder that its owner may not write to), a push goes on with the old one
and says so (`--json`: `tag_not_renewed`): the folder's next pushes go on too, a `sync` says so and merges until one of them has renewed it, so what was deleted there comes back. On a file system that keeps no such
attributes, or no time of making, and where the folder never had a tag and may only be read (a read-only mount, somebody else's folder), a folder has no version that it last matched (`no_base`, with `error` `untagged`):

- A folder of the whole volume: its pushes end with exit 3 and its syncs merge, so what was deleted there comes back.
- A folder of a path can only be pulled there: `push` and `sync` refuse it (exit 1), and the pull says so at once. Where a folder can't have a tag at all, pull the path into a new folder on
  another file system, and copy there the files you changed. Where the tag only couldn't be written, for want of room, say, the same `pull` again gives it one once there is room.

What this can't see: older files that are copied over those in the folder itself
(`rsync --delete` from a backup, say) are changes like any other.

**What is read is that folder.** `push` and `sync` hold the folder open from when they ask whether it is the one of the record, and on Linux they read it through that (by `/proc/self/fd`), not by
its path. So when it is away for a while, with another folder in its place, the other one's files aren't taken for its own; when another one is there at the end, the command stops (see below). On Linux
this needs `/proc`: without it, a command that reads the folder stops before it changes anything (exit 1). On other systems the folder is read by its path, and one that takes its place for a
while and is gone by the end isn't noticed.

**Another disk in the folder** (one that is mounted below it, a folder or a file that is bound there, a btrfs subvolume; on Linux). `sb-cloud`
records which ones there were when the folder was last synced, and which each of them was. When one is away now, when there is one that
wasn't there, or another one, or an older state of it, then nothing that is missing under that place counts as deleted: a `push` keeps what
HEAD has there, and a `sync` merges that part two-way. A warning names each such place, and so does `other_disks` in `--json`: its
`path`, and as `state` `away`, `new` or `another`. This goes on until the folder has all of HEAD's files there again: a `sync` brings them, but it
writes nothing into the place of a disk that is away. For such a one it goes on until the disk is back or HEAD has nothing there any more, or until the
folder itself has all those files, from a person's `pull` say. (Then they are its own, and the disk is a new one when it comes back.) While others don't change anything there, a disk that comes back is the one it was. (After a
`push --force` over a version that the folder didn't match, it counts as another one at first.)
- To remove the files of a disk that won't come back from the volume: `sb-cloud rm PATH`. `push --force` keeps them, with
  `--delete-from-head=N` too: they aren't in the number that it says, and never go by it.
- When a file under such a place isn't as HEAD has it (other content or permissions), it can't be told which is the newer one: a `push`
  stops, with nothing pushed at all (exit 1, `refused` is `other-disk`). Mount the right disk, or unmount the wrong one, and push again; or
  `sync`, which stops with exit 4 where a file differs, as for any conflict; or `push --force`, which takes the folder's own. (A folder of part of
  the volume isn't merged: it says how to go on with a new folder.) `pull --delete` stops the same way when it would remove a file there that the
  pulled version doesn't have.
- When a disk is mounted or unmounted while the folder is read, one that goes away and is back by the end too, `sb-cloud` reads it once more by itself. (It holds
  each such disk open meanwhile, so that `umount` says that it is busy, but for `umount -l`.) When that happens again, it stops
  before anything is changed (exit 1, `refused` is `disks-changed`): try again. The same up to the first change that a `sync` makes in the folder, so
  a disk that comes back meanwhile keeps the work that was never pushed; a person's `pull` stops then at the first time. When a disk comes or goes after that,
  while files are written, the command ends with an error and the folder isn't recorded as synced. **Don't mount a disk into the folder while a `pull` or a
  `sync` writes there:** files on it can be written over. When the system's list of mounts can't be read, nothing is done either.
- A subvolume that is made in the folder while it is read counts as a disk that came. Where a program makes btrfs snapshots inside the folder, a long push can stop
  because of them each time: have it make them outside.
- With `--fail-on-empty` the empty place of such a disk isn't something that the folder has: with nothing else there it is refused as an empty one.
- While a folder isn't recorded as synced because its disk didn't say that it has the files (`error` is `not-on-disk`), a disk in it is known only when
  it had all of the version before that, and as long as it stays mounted: not after a new start of the machine, not at all with Linux before 6.8, and never when it is a btrfs subvolume, or on any filesystem other than ext, xfs, btrfs, f2fs and tmpfs. A disk that
  isn't known counts as another one until the folder is recorded again: a file that was deleted on it stays in HEAD, and one that was changed there stops
  the whole push, with `--last-save` too (HEAD stays, and the push ends with an error).
- Each such disk gets a tag of its own at its top (as the folder itself has one), by which an older state of it is told apart. Where none can
  be written (a disk that is read-only, a filesystem without extended attributes) or the filesystem doesn't tell when its top folder was made, it is the same one only while it stays
  mounted: after each mount it counts as another one, though it is that disk, until a `sync` or a `push` has found all of HEAD's files there. (One of these that is set back
  while it stays mounted, by its server, say, isn't noticed: what is missing there then counts as deleted.)

**A folder that is replaced while a command works on it**, by a rename or a mount say, isn't recorded as synced (on Windows this can't be
told). The command stops (exit 1), and it says the same when something else stops it, such as a file that can't be read, and another folder
is there by then (`--json`: `stopped_by`). If that is seen before HEAD moves, nothing is pushed and a merge isn't committed; after that,
HEAD has the version, and the message of a merge says so. Only a `push` whose folder is replaced once HEAD has it ends as done (exit 0,
`--json`: `replaced`). The other folder is then as one never synced here (one of a sub-path: refused until it is pulled again), so nothing
missing in it is taken as deleted. Look at it, then pull again. When a plan, or a pull that is refused, finds another folder in the place it
looked at, that is left the same way, and the command says so (exit 1); a plan leaves it alone if another command recorded another version for it
meanwhile, or is at work in it. A folder that is *removed* while it is pushed or merged keeps its record, and the next `sync` refuses it as gone.

**The command looks when it ends:** if the disk goes away later, or the command is killed or crashes, the record stays, and the next `sync`
of the empty mount point is refused, since that is another folder (see above; elsewhere than on Linux it takes every file as deleted, unless it has `--fail-on-empty`).
A program that syncs a disk that can go away should pass `--fail-on-empty` all the same: it also refuses the folder itself when it has been emptied.
A `pull` of the whole volume into a folder with files reads the folder's record just before it opens the folder: if the folder is
replaced between the two and that pull then stops part-way, the old record can stay on the other folder.

A disk that goes away often leaves an empty folder in its place. If that happens while a command works on it, then with `--fail-on-empty`
the empty folder isn't filled, and the record stays for the disk (exit 1, `refused` is `empty-folder`; a `push` that HEAD has already: exit
0, `replaced`). Mount the disk, then `sync`. (A folder of part of the volume whose disk goes away just when a pull has filled it says that the
pull didn't finish: run that `pull` again. It puts HEAD's files over those that differ, and brings back those that aren't there, so if anything there has a change of yours that isn't pushed (edited, added or deleted), whenever you made it, pull
into a new folder instead, compare the two, and copy there the files you changed or added in the old one; for one that differs in HEAD
too, put both changes together by hand.) Before that, keep `--fail-on-empty`: elsewhere than on Linux
a `sync` without it takes every file as deleted. To have
the files in the empty folder instead, use `sb-cloud pull --to` it.
When the folder there was filled and recorded, and then the disk is mounted there again, the disk's is another folder (see above): its old files aren't taken for
edits, nor what it lacks for deleted. (Elsewhere than on Linux files that it lacks count as deleted: `pull` into it before a `sync` then. That brings those files
back, but replaces files that were edited on the disk and never pushed, so save a copy of them first.)

A `sync` that makes a gone folder again looks at it before it writes the first file: one that was replaced, or has files, is synced as it
is, not filled (on Windows it always is).

An **empty** folder that is the recorded one is taken as it is, every file it had deleted, and the command says so (`--json`: `emptied`). With
`--fail-on-empty`, `push` and `sync` don't make a version from it that deletes files (exit 1, `refused` is `empty-folder`), also
when it becomes empty while it is read, or its files are away just then and nothing is stored of them. (Nor from one whose files are all over `--skip-larger-than` when HEAD has none of them: only a push
without `--fail-on-empty` goes through then, and it takes HEAD's files out.) Use that where an empty folder can be a disk that isn't mounted. Nor does `sync` or `push --keep-both` fill it then when
the folder was synced here and has no base (see above), or its first pull was cut off: which files were its isn't known. Nor when what an earlier push noted can't be read. If HEAD has no files either, there is nothing to do, and the
empty one isn't recorded in its place. Somebody who has emptied such a folder, or whose first pull into a new one was killed
before its first file, leaves the option out: a `sync` then brings HEAD's files back (so does
`pull --to`), and `push --force` takes them out of HEAD (with `--delete-from-head=N`, when it isn't the recorded one). A folder with
anything in it, one stray file too, isn't empty; and a folder that had no files
when it was last synced, or whose files are gone from HEAD too, deletes nothing and syncs as usual. The versions before keep their files either way.

**`push --force`** makes HEAD what the folder is, whatever others have pushed (but for what is on another disk in the folder that isn't there: see above).
From a folder that isn't the recorded one, or where that can't be told (another one, see
above; one that was never synced here; one whose record has no version; one marked as not on its disk), it does that only as long as nothing goes from HEAD: when HEAD has a file, a link or an empty
folder that isn't there, or that is something of another kind there, it stops before anything is written, says how many, and names the disk first (exit 1,
`refused` is `empty-folder`, or `deletes-from-head` when the folder has files; `--plan` too). **`--delete-from-head=N`** beside `--force` takes up to N of them out of HEAD (never those of another disk in the folder that isn't there; `--json`
`removes_files`: how many; the versions before keep them, as long as the history is kept); the folder is the recorded one from then on. When there are more than N by then, since a disk went
away meanwhile, say, it stops with the new number. After the folder was read, what was stored is compared with HEAD once more: when others lack there than were counted before, or are gone by
then, it stops too. When the option is given, its N holds for the recorded folder as well; without it that one takes out what was deleted there, as many as they are. So a script that makes a folder anew each time and pushes it with `--force` needs the option as soon as a file has gone. No program should add it by itself, or raise the
number. With `--fail-on-empty` too, an empty folder is refused all the same.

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
- When `~/.sb-cloud` has no record of S any more, on Linux S's own tag still says that it holds only a sub-path: `push`,
  `sync` and `status` refuse it, with `--force` too, since as the whole volume it would take everything else out of HEAD.
  (A folder that never got a path's tag, or a copy without its extended attributes, isn't recognized so.)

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
- **HEAD's list is the volume's membership:** HEAD carries the ids of the repository's index files at its commit,
  and a command loads exactly those (read with HEAD), plus the index files it wrote itself; never a listing or a
  cached list. A file HEAD doesn't name is never loaded, deduplicated against or named again: one a prune has retired
  (it deletes it once HEAD no longer names it), or one a crashed push left. A file gone meanwhile means HEAD moved:
  HEAD is read again (three tries, then the command stops, nothing done). The index files a new HEAD names are the
  parent HEAD's plus the command's own; never a relisting.
- **What remains:** two requests for the config (stat and read) plus HEAD's stat and conditional GET, on two
  connections in parallel. That's about 0.3 s from this machine (most of it TLS setup and about 70 ms R2 round trips).

## Tests

`tests/codex-final.sh` holds the rows, one fresh volume each (`ITEMS="rt1 rt2" tests/codex-final.sh` for some). The
retention rows (`rt1`-`rt13`) need `SBH`, a build with `--features test-index-hooks`: it moves the server's clock as
read (`SBCLOUD_TEST_SERVER_CLOCK_SHIFT`) and pauses a prune at a point (`SBCLOUD_TEST_PAUSE_AFTER_PLAN`,
`..._BEFORE_INDEX_DELETES`, `..._BEFORE_PACK_DELETES`) or a push just before it moves HEAD
(`SBCLOUD_TEST_PAUSE_BEFORE_HEAD`); every `SBCLOUD_TEST_PAUSE_*` is a hooks-build hook). Against a
loopback fake S3 that offers `PUT /__ctl__/lock` and `/__ctl__/age`, `rt2` also checks deletes the bucket refuses,
and `rt13` ages packs.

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
(A record with `repair`, `next` and `passed_over` isn't a folder's: it is a repair's, see below, and says what `LAST_EDIT` can't.)
`sb-cloud bases` lists the registry. Retention keeps every base registered within 30 days (by the record's
LastModified, the server's clock; every push refreshes it). A folder whose base was dropped anyway falls back to a
two-way merge, where every difference is a conflict and both versions are kept, so nothing is lost silently.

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
  - HEAD or a record names a later version that the volume doesn't have;
  - HEAD's generation is later than every record, or earlier than one;
  - an earlier repair was stopped at the moment it moved HEAD, or the version that a repair chose is gone.

  What you didn't choose isn't asked about again, unless an older `sb-cloud`'s folder has something new made on it, or something else is written there.
- **Never chosen:** incomplete snapshots, snapshots that retention removed from history, and a sub-path folder's own backup, which holds only that part of the volume (each
  sub-path push leaves one; it is marked with the tag `part`).
- **In a volume without such records** (only older versions of `sb-cloud` wrote to it), the newest is the one latest in history:
  each HEAD move makes a child of the previous HEAD, so a snapshot's depth along its parents is its place. That doesn't show that HEAD
  named it, and neither does a folder's record that has it as its base (`pull --rev` makes a base of any snapshot). So a person has
  to choose; the newest is listed first, then those before it.
- **An older `sb-cloud`'s own `repair-head` left no record.** If it went back to an earlier version and HEAD broke before the next push,
  pull or edit, the later version looks like the last one: look at the times before you use `--apply`.
- **History that retention removed** isn't a gap for this: the forgotten list keeps HEAD's history with the versions that stayed, so the one before
  a kept version is the next older kept one. What a lost push or a diverged folder left on a version that is removed now can still be asked about.
- **A record or a snapshot file that the storage doesn't give** stops it (exit 1, `read-failed`), nothing written: what it says could change the
  choice. A record is read four times first.
- **`--apply` takes the volume's lease** (`prune.lock`, the one forget, prune and squash take) before it reads HEAD,
  and holds it until HEAD is written, so none of them runs meanwhile. A credential the store won't let write the lease
  (a VM's) is refused: exit 1, nothing done. `repair-head --apply` is run by the volume's owner or the hub; the dry
  run needs no lease.
- **A command that was killed keeps the lease** until it expires, 6 h after it was last renewed. Until then the next one stops with `lease-held`
  and says until when. If you know that the command isn't running any more, you needn't wait: delete the object `vols/<name>/prune.lock` (the
  storage has to allow deletes) and run yours again. Be sure of it first: one that still runs stops with `lease-lost`, but only when it next renews its
  lease. It does that between its steps, and can still finish the step it is in.
- **`--apply`** moves HEAD with the same conditional PUT as a push (exit 3 if HEAD changed meanwhile). The new
  generation is one more than HEAD's own (when it can be read), every recorded one (also one that can still be read in a damaged
  record) and the depth of every snapshot; a HEAD that only gets its index list moves in the same way, and
  `later_recorded` names a later version that a record has, if HEAD was put back to an earlier one. If the storage refuses to write `LAST_EDIT`, the repair has a record of its own in `bases/`. The new HEAD
  lists the covering set: the index files, all of whose packs are stored, that hold what the volume's snapshots
  need (all but those this repair rejected). A needed blob no such file holds stops it with `error` `index-damaged`
  (exit 1), dry run and `--apply` alike, nothing written. (An index file that can't be read stops it too, `read-failed`, before any candidate is judged: it might hold what
  a snapshot needs.) Candidates and the `/volume` check are read
  through the intact index files only (all their packs stored at their size), so a file naming a gone pack can't make a
  good snapshot fail (`index_not_intact` lists the others). A snapshot that lacks data, also one that wasn't a candidate, is rejected, reported (`rejected`) and left out of the list; only
  when no index file names a stored copy of something it needs. Nothing is deleted then, and a prune's reclaim stops while such a version is kept. With `--snapshot`, a dry run shows the same list and the same rejected ones as `--apply` then. A HEAD with no list naming a snapshot the volume
  doesn't have, or an incomplete one, is refused (`head-without-index-list`) by the dry run and `--apply` alike. Before its write,
  `--apply` verifies the chosen snapshot in full against exactly that list, whatever `--verify` says (a dry run
  verifies at the level asked, so a dry run at `--verify=index` can pass where `--apply` then stops); a failure is
  `index-damaged`, nothing written. Where a blob or tree has two stored copies and one is corrupt, which copy a verify
  reads can differ between runs, so the same volume can pass once and stop the next time; neither can become a
  rejection. A failed read stops it with `read-failed` (run it again), and it says so when it was the storage that refused the credentials.
  (Only a refusal is told apart while the covering set is made: a folder of a version that can't be read then for another reason, an error of the
  server too, is `index-damaged`, so run that again first as well.) `repair-head` never deletes anything.
- **Binding `--apply` to what was reviewed:** the dry run and `--apply` report `head_validator`, HEAD's exact stored
  version (a broken HEAD has one too), or `absent` when there is none. It is opaque: pass it back exactly as given,
  its quotes included (as one argument, never through a shell). `--apply --expect-head V` moves HEAD only from
  that version: if HEAD is any other (or present when `absent` was given) it exits 3 with `error` `head_changed`, and
  the write itself is conditional on exactly that version, with no retry. A refused lease exits 1 with `error`
  `lease-held` (another holder: try later), `lease-refused` (this credential may not take it) or `lease-lost`. With `--snapshot ID` too, nothing is chosen
  again: HEAD goes to the reviewed snapshot from the reviewed HEAD, or not at all. Without `--expect-head`, `--apply`
  works as before and warns that a hub should pass it; its write is still conditional on the HEAD it read, and losing
  that race exits 3 with `error` `stale` (with `--expect-head`, `head_changed`). `--expect-covering-id C` binds the list as well: C is the dry
  run's `covering_id`, and if the set rebuilt before the write differs, it exits 3 with `error` `plan_changed`,
  nothing written.
- **`--json`:**
  - `head_found` (`state`: `ok`, `missing`, `unreadable`, `absent-snapshot`, `incomplete` or `fails-verification`);
  - `head_validator`;
  - `incomplete_snapshots` (their ids);
  - `verify`;
  - `rejected` (each with its `problems`);
  - `chosen`;
  - `choose_from` when a person has to choose (those that may be the last version first, each with `files`, `bytes`, `time`, `checked` (`full` or
    `index`) and `generation`, which is null if no record says that HEAD named it), `ambiguous` (the same without the first) and
    `choose_more` (up to 100 others, not checked, of `choose_more_total`);
    `chosen` isn't there then;
  - `part_snapshots` (how many there are);
  - `later_recorded` (`snapshot`, `generation`): see above, only for a HEAD without an index list;
  - `index_source` (`covering` once a list was built), `covering_id` (sha256 of the sorted ids, one per line),
    `covering_count` and `covering_index`;
  - `would_set` (a dry run) or `head` (applied);
  - `applied` (with `--apply`, on every exit: false unless HEAD was written).
- **Folders synced to the old HEAD** see HEAD as moved. Their next sync merges against the repaired HEAD, from their
  base in `bases/`. A base that can't be read through HEAD's list (one this repair rejected, HEAD put back by hand,
  or its snapshot file gone) can't be used: without it a local edit can't be told from a stale copy, nor HEAD's deletion from a local addition. So
  `pull` (into a folder with files, or into a path inside one: a single file, or a sub-path, with
  `--delete` too where that is taken, is checked against the nearest synced folder at or above the target; a folder registered with no base
  yet, whose own pull never finished, is treated as an unregistered folder, but another path isn't pulled into it with `--delete`, nor any path when its entry, by an older version, doesn't say which it has), `sync` and `push --keep-both`
  exit 1 with `error` `base-not-in-head` before
  anything is restored, merged, deleted or written. HEAD moved back past a folder's base usually means someone else
  changed the volume. The ways out, also in the message:
  1. (the default; loses nothing) move DIR aside, `pull --to DIR` (an empty folder has nothing to lose), copy back
     what to keep, then `sync DIR`. For a folder of a path, `pull PATH --to DIR`: its files belong under PATH, not at the volume's
     root. (When HEAD has no PATH any more, the message says how to bring its files back.)
  2. Only for a folder of the whole volume, and only when it is known to be the copy to keep: `push DIR --force` (with `--delete-from-head=N`, when it asks for that) publishes it as it is. It DISCARDS
     HEAD's changes that aren't in the folder: those stay only in older snapshots, until retention removes them.
  A hub or service treats it as a failed save to show the user, never one to retry, and never runs `--force` on its
  own.

A folder whose base is an incomplete snapshot is different: with changes of its own, its push and sync
  are refused, because it may lack the files that snapshot does.

The hub's flow on exit 5 is `repair-head --json` (logged and reviewed), then
`repair-head --apply --expect-head <its head_validator> --expect-covering-id <its covering_id> --snapshot <its chosen
snapshot>`. When a person has to choose, the first has no `chosen` and no `covering_id`: run `repair-head --json --snapshot <the one they
chose>`, a dry run too, and take both from that. Have a person decide on the second step: don't
automate `--apply` until the case below has its own way out.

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

## Retention: forget, prune and squash

These are the hub's commands (#1082): a VM never runs them.

**Index files are retired, then deleted, in that order.** A prune writes its new index files, moves HEAD's index list
to them by compare-and-swap, and deletes the old ones only if that compare-and-swap won; if HEAD moved meanwhile, it
deletes no index file in that run (kept as `head-moved`, or `head-unread` when HEAD couldn't be read again). A push
publishes only while every index file it loaded is still listed and still in HEAD's list, so no order of a prune and a push leaves a HEAD naming a removed index file.

**Packs go last, and only those nothing names.** Right before its pack deletes, a prune lists `index/` again and reads
HEAD again. An index file written since it planned (a push's, or an add-only repair's) is read, and every pack it names
is kept (`named-after-plan`); if the listing or such a file can't be read, or HEAD doesn't parse with a usable list,
every pack is kept (`index-unread`) and the run exits 3 (`relist-inconclusive`). With the reduced wait (`--immediate
--no-push-in-flight`), a HEAD that moved since the prune's compare-and-swap keeps every pack and exits 3.

**What a push may name.** A push's new HEAD list is the base HEAD's list, plus its backup's own index files, plus an
add-only repair's file only if the push loaded it (its packs all younger than the reuse bound, 36 h). A repair file
left out of the load is never loaded again by that command, nor published. Before every compare-and-swap, every index
file the new list adds has each pack it names checked as stored at its size, and so has every pack of an orphan index
file it loaded (one HEAD doesn't name); one that isn't refuses (exit 3, nothing published). Packs named by the base
HEAD's own index files are trusted under the protocol and not checked: a compliant prune deletes a pack only after a
compare-and-swap that removes every HEAD-listed index file naming it, which this push's own compare-and-swap then loses.
A pack removed out of band (by hand) already damages the snapshots that use it: that is `repair-head`'s to find, and a
push deduplicating against it is not refused, unless it resumes an unfinished one: it then checks every pack that
the index files it loads name, HEAD's included, and refuses. Why a prune running meanwhile can't delete what a push publishes: a pack a push newly names is younger than
36 h at its load and the push publishes within 42 h (the publish bound) of it, while a prune deletes only packs older
than its grace (48 h), on the same storage-server clock; HEAD-named files are retired only by a prune's
compare-and-swap, which the push's own then loses. A writer stalled more than 6 h between its last check and its
compare-and-swap is outside this argument.

**Older CLIs need exclusion.** An sb-cloud built before this ordering (one that loads or publishes index files from a
listing) can name a retired index file again between a prune's compare-and-swap and its deletes. So a volume is never
pruned while a writer on such a build can push to it: either every credential that can write it belongs to a writer
on this ordering's build (its version recorded), or write access is withheld for the whole prune, cleanup included.
"No one is pushing right now" is not enough.

**Index files no HEAD names are never deleted here.** A prune retires only index files the HEAD it replaces named,
and deletes their packs after them. An index file no HEAD names, such as one a push wrote and hasn't published yet, is
left alone with its packs. So what a crashed or refused push stored stays, using space, until `prune --reclaim`
removes it.

**`prune --reclaim`** (after the prune, under the same lease; a dry run without `--apply`, reporting `reclaim`:
`index_files`, `packs`, `bytes`, `bound_hours`, `held_for_snapshots`, and with `--apply` `index_files_deleted`,
`packs_deleted`):
- **Old enough** means past the age bound, the publish bound (42 h) plus the grace (at least 48 h), on the storage
  server's clock, AND deletable as any unreferenced object is (past max(grace, lock age + margin), so `--lock-age` is
  honoured). An object whose age isn't known is never old enough.
- **What it removes:** the index files no HEAD names that are old enough, with all their packs gone or old enough too
  (no push can publish such a file, nor reuse its packs); then the packs only those files named, and any stored pack no
  listed index file names that is old enough (what an interrupted reclaim, or a push that stopped before writing an
  index file, left).
- **What stays:** anything HEAD names; any pack another listed index file names (HEAD's, or a younger one's); packs a
  prune's own rewrite marked to delete (they go with the next prune).
- **Stored snapshots hold it:** every snapshot file still stored is verified (index level) against the index files
  that would remain: HEAD's history, a push that stopped after writing its snapshot, a snapshot retention keeps for
  any reason (grace, a VM's tombstone, a base, the Trash), and a forgotten one whose file is still stored (a lock or
  the bucket keeps it; the next prune counts it as used). This set doesn't depend on retention's rules: it is every
  snapshot the next prune can see. One that wouldn't verify holds the whole reclaim (`held_for_snapshots`, exit 0)
  until its file is gone. The check also runs before loose packs are collected. There is no fixed bound on a hold:
  retention drops such a snapshot only once it is older than max(7 days, the grace, the lock age plus its margin) and
  is neither a registered base nor in the Trash, and its file goes only once the lock and the bucket allow, so a
  renewed base, a Trash entry, an unknown age, a lock or a recurring stopped push can keep it held. Each run checks
  every stored snapshot again (one tree walk each, run only when something would go). Anything it can't read
  stops it (exit 3, `reclaim-inconclusive`, nothing deleted), never a reclaim with the snapshots it could read: a
  listing of the snapshot files that fails, a snapshot file that can't be read, decrypted or parsed, and a snapshot
  that wouldn't verify even with every listed index file (already broken, or a tree that can't be read).
  So the two cases differ: a snapshot that needs a planned file holds the reclaim (exit 0; it costs only storage,
  until the snapshot's file is gone), while a snapshot that fails even with every index file stops it (exit 3) on
  every run until the volume is repaired or that snapshot is forgotten and its file removed. A hub should alert on
  both: `held_for_snapshots` non-empty across runs, and a repeated exit 3 (`reclaim-inconclusive`); otherwise a
  damaged volume silently stops reclaiming for good.
- **Order and checks:** HEAD is read again right before the first index delete; then the index files go, with the
  lease checked before each; then `index/` is listed and HEAD read again, the lease checked, and the packs go, with
  the lease checked before each. An index file the bucket refuses to delete stays, and so do the packs it names.
- **The dry run** plans against HEAD as it is before this run's prune (a dry run moves nothing), so its counts can
  differ from `--apply`'s, which plans after the prune.
- **A HEAD naming an index file that isn't stored** (lost or damaged, the case `repair-head` exists for): forget,
  prune, squash and the reclaim refuse before deleting anything (exit 5, a HEAD problem): the packs it named are what a
  repair needs.
- **Stops (exit 3, everything left kept):** a listed index file it can't read, a snapshot it can't verify, a HEAD that
  names a file it planned, or an index file written since that it can't read: `error` `reclaim-inconclusive`; a lost
  lease: `lease-lost`.

**A base registered during a forget.** A forget reads `bases/` and the Trash again right before deleting snapshot
files, and keeps (and un-forgets) a snapshot registered meanwhile. Deletes are final otherwise, with one exception: a scheduled
retention forget (`forget` with a policy, run by the hub) that stops after writing its tombstones (HEAD moved, exit 3)
before its own rescue. Its new tombstones carry a pending mark (the run's start, under the hub's MAC), and the next
forget or prune rescues such a snapshot if a base or the Trash still names it, its data verifies against HEAD's index
(every pack present, at its size), and the mark is valid, at most 24 hours old and not dated more than 5 minutes ahead of the server's clock
(the gap allowed between two runs' readings of it). It records the history chain again
so HEAD~N walks to it (HEAD~N of older snapshots moves by one; the output says so). Every run with the hub's key that
gets that far retires every mark, rescued or not (one without the key can't check marks and leaves them), so a completed forget is never undone by a later registration; squash, a purge and
`--immediate` never rescue and retire marks too. A rescue candidate that doesn't verify, or can't be read, stays
forgotten with its file kept, and the run stops with exit 3 (`rescue-unverified`) before deleting anything; its mark is
retired, so the next run goes on. A candidate that can't be put back on HEAD's history (its newer
child was deleted earlier, so no stored line from the visible history reaches it) is treated the same way. Residual:
within those 24 hours, whoever can write the volume's storage can put back a mark it read, and a base, for a snapshot
that run tombstoned; that includes putting back a mark a later squash, purge or `--immediate` retired. A pull or sync registers its base, then reads the
forgotten list, then checks that the snapshot's file exists; if any of that fails, or the snapshot is forgotten or
gone, the folder records **no base** and warns; `--json` has `no_base` then, with `error` `removed` (forgotten or gone) or `unchecked` (any
other failure) and `why`. Its next sync then merges two-way: a change of its own alone goes
through, and a path that differs on both sides stops with the usual conflict status (exit 4). A `push` of it is stale (exit 3) until then. (A folder of part of the volume isn't merged: `push` and
`sync` of it stop then, exit 1, and say how to go on with a new folder.)
(After a push the folder hasn't changed, so an `unchecked` one is noted instead, and the next command does it: see `record_pending` above.) So a folder never relies
on a base a forget removed; it may lose the base and merge two-way instead.

Each names its volume (`NAME`, which must match
`SBCLOUD_NAME` when that is set), is a **dry run unless `--apply`**, and prints the exact plan: every snapshot with
why it is kept or forgotten (`kept: HEAD`, `kept: policy daily`, `kept: base`, `kept: trash`, `kept: grace`,
`kept: history`, `forget: policy`, `forget: orphan`, `forget: failed push`, `forget: squash`).

**What is kept.**
- HEAD, always.
- `forget`: the policy's choice over HEAD's history only. Presets (the defaults): `home` = the last 3 complete saves,
  HEAD among them, nothing by hour, day, week or month; `ckpt` = last 3, daily 2; `base` = last 3. A `--keep-*`
  option replaces that rule of the preset. `home` keeps the last 3 complete saves, so an interrupted save always
  leaves a restorable one. Not a backup: it doesn't protect against deleted files, a compromised VM, a leaked
  credential or losing the bucket (William, Dec 18 2026: the cloud drive is a drive, not a backup). A failed push
  never takes one of the 3; an incomplete HEAD is kept without counting. The restore guarantee assumes HEAD came from
  a strict writer (push refuses a read error before it moves HEAD); a legacy HEAD with read errors is kept but isn't
  promised to restore. `forget --show-policy <preset> --json`
  prints a preset as the hub checks it: `{"v": 2, "policy", "last", "hourly", "daily", "weekly", "monthly",
  "grace_hours", "cli_flags"}` (the default grace, and flags this binary accepts, such as `--no-lock-age`); nothing
  is opened. `--no-lock-age` (for a bucket without a lock rule) is
  `--lock-age 0` said explicitly; the grace (48 h) still protects a push uploading while prune runs. The
  buckets are UTC; each rule keeps the newest snapshot of each of its newest buckets, newest by position in history,
  not by clock. `prune` keeps all of HEAD's history that isn't forgotten; `squash`, none of it but HEAD.
- The snapshots `bases/` names (registered within 30 days): they only add keeps. Squash keeps them too.
- The Trash's snapshots (`forget`, `prune`). `squash` drops them and lists the Trash entries lost (by snapshot in
  `--json`, by path in the plain output), and takes them out of the Trash.
- Orphans (not in HEAD's history: a push that lost the race for HEAD, or one about to move it) until their file is
  older than max(7 days, `--grace`, lock age + 48 h), by LastModified, even with `--immediate`. A failed push's
  snapshot (its summary counts errors) is never kept. Neither ever fills a policy slot. A version that a push stored
  before the volume had a HEAD, stopped by its folder's disk, is an orphan too: it can have a file that the disk lost
  since, so look at it in time (`log --all`, `pull --rev`): no option keeps a single version. Snapshots written after the
  plan's listing aren't in it, and stay.

**VM-writable state never drives an early drop.** HEAD and `forgotten.json` are writable by a VM, so:
- Orphans wait as above (HEAD decides what is an orphan).
- The hub signs each tombstone it writes: an HMAC-SHA256 over the volume, the id and the date, with the hub's own key
  (`SBCLOUD_HUB_KEY_FILE`, at least 32 bytes, given to the hub-side sb-cloud only, never to a VM). A tombstone without
  a valid MAC is honoured by readers but drops nothing until the snapshot's file is older than the same VM-driven age
  (`kept: unsigned tombstone`). Without the key, every tombstone of an earlier run counts as unsigned; a run's own
  decisions act at once either way.
- A dropped snapshot whose file stays (the lock holds it, or the bucket refused the delete) stays live for prune: its
  blobs are kept until its file goes, so within the lock window it can still be recovered. Only `--immediate` (with
  `--no-push-in-flight`) drops it at once.
- If HEAD no longer reaches most of the volume's history (at least two snapshots it doesn't reach, neither forgotten
  nor failed, and more of them than its history holds; or more than half of the history the last forget recorded), a
  run stops with exit 1 and `error: history-orphaned`, changing nothing, for a person to look at.
  `--allow-orphaned-history` plans anyway (the waits above still apply).
- The same when HEAD's history was cut off at one version, and one stored version or more is older than that one and not
  in this history. It was cut off
  - where a version's parent isn't stored, or was removed, and the history that the last forget recorded has no gap there
    (a forget records one with what it removes), also when the history goes on after that at a version that was recorded;
  - where a version that the last forget recorded isn't stored, though it was never removed;
  - at a version that has no parent, though the volume had more versions than its history has now (HEAD's generation
    counts them). A volume's first version rightly has none.

  Versions that this history still reaches don't count, nor what was stored on top of its part above the cut: a push that
  lost the race for HEAD, whatever its clock said. `--json` has `history_ends`, the version above the cut, and
  `older_beside`, how many there are; `sb-cloud log --all` lists them, and `ls`, `cat` and `pull` take their ids with
  `--rev`.
- Not seen: HEAD's generation is written by the volume's machines, so a HEAD without a parent that claims to be the first,
  or no more than its history has, isn't stopped for this. Stopped for, though nothing was lost: two first pushes at once,
  and later a repair of HEAD, look the same as a history that was cut off.
- A person who has looked runs the same command with `--allow-orphaned-history`. That doesn't make a removed version of
  one that was lost: the next run needs the option again, until the older versions are past their waits and gone. Older
  versions that the last forget recorded are in the history again after an applied run with it that didn't remove them.
  But a later run sees no cut when a run with the option, or one that found nothing older beside the cut, removed the
  version above it: older versions that are there then, or are put back, go after their waits. If the lost file can be
  had, put it back before using the option, and before any prune runs: the history then goes on as it did. Put back
  later, it does so too as long as the version above the cut is there, but older versions that were forgotten meanwhile
  don't come back; and if the lost version was pushed after the last forget, the runs keep stopping until a person
  decides. A prune past the waits may delete data that only the lost version had: with its file back after that, that
  version can't be restored, and every prune stops with "Tree ID ... not found in index" until the retention has
  dropped it and its file is gone.

**The forgotten list** (`vols/<name>/forgotten.json`, moved by CAS like HEAD) holds every forgotten snapshot id with
the date its file may be deleted after, plus the kept snapshots next to removed history (with their depth). Every
reader honours it at once: `log` and `log PATH` stop at removed history ("history before this point was removed") or
go on at the next kept version; `HEAD~N` counts along that visible history; `pull`, `ls` and `cat --rev`, `diff`'s revisions
and `restore` from the Trash refuse a forgotten snapshot, and one whose file is gone; `repair-head` never picks one, and
ranks by the recorded depths. A list that can't be read is an error for every command that needs it, never "nothing
forgotten". A forgotten snapshot's file is deleted at once on the plain layout or with `--immediate`, else once past
the lock age; then its id leaves the list.

**Prune** (rustic's, with every snapshot file still stored as live: a forgotten snapshot whose file the lock (or a
refused delete) still holds keeps its blobs until its file goes, so within the lock window it can still be restored.
Only `--immediate`, after a lift, drops a forgotten snapshot's blobs while its file is still stored):
- A pack or index file no kept snapshot needs goes only once older than max(`--grace`, lock age + 48 h) (`--grace`
  defaults to 48 h; the lock age is 0 on the plain layout), by **the server's clock**: LastModified against R2's
  `Date` header. A missing LastModified counts as too new. Index files younger than that (the newest) always stay.
  The packs' own times in the index (a writer's clock) don't count.
- Unused packs are marked first and deleted by a later prune past the grace: a push that started before the prune and
  reuses a blob only dropped snapshots had is seen by the next prune, which recovers the pack. With `--immediate`,
  they go at once.
- The order always leaves a readable repository: the forgotten list first, then snapshot files, then new index files
  and repacked packs (create-only), then HEAD's index list set (by CAS, snapshot and generation unchanged) to the
  index files that remain, then, only if that CAS won and the lease is still this prune's, the superseded index files,
  then packs no index file names (listed again right before). The plan reads every listed index file; an index file
  it would retire is retired only if every pack it names that stays is named by a file in the new list (HEAD's
  remaining files, or this prune's own, their to-be-deleted packs included), so a file no HEAD names can't stand in
  for one HEAD names (`still-needed`). A list that would come out empty is never published (everything kept, exit 3).
  A pack holding a blob whose other live copy only an index file outside HEAD's list shows is neither deleted nor
  counted as covering (`copy-outside-head`), so the file in HEAD's list naming it stays; it stays as long as that
  outside file does.
- HEAD's ETag is re-read after planning and before the deletes; if it moved, the run stops with exit 3 (packs are
  kept for the next run). A delete the bucket refuses (403/409: its lock) is kept for the next run, not an error.
- One prune per volume: `--apply` takes a lease, `vols/<name>/prune.lock` (create-only; one expired after 6 h is
  taken over by CAS on its ETag), and a run that loses it stops before deleting more: it is checked (renewed) after the
  compare-and-swap, before each index-file delete, after the re-list and before each pack delete; once lost, nothing
  more is deleted and everything left is kept, exit 3 (`error` `lease-lost`). A second `--apply` meanwhile
  exits 1 with `error: lease-held`. (After one that was killed, see "Repairing HEAD".) A dry run takes none. A run that is
  done doesn't delete the lease but marks it `released`, by CAS, and the next one takes it at once: a delete could take away
  the lease of another run that had taken over an expired one meanwhile. An older `sb-cloud` that doesn't know the mark waits
  for such a lease to expire (`lease-held`, up to 6 h).
- A prune reads each index file it wrote back from the storage before HEAD names it. One that is gone or holds other bytes
  stops it: exit 3 (`new-index-unread`), HEAD as it was, no index file or pack deleted. `new_index_unread` names the file; one that holds
  other bytes has to be deleted before the next prune (nothing names it).
- `--max-unused P` (default 5%): the unused space tolerated in kept packs. After a squash it is 0 for every prune
  until one finishes with no pack too young, no index file it replaced left behind, and no dropped version's file that still keeps its data (`purge` in the
  forgotten list), so no kept pack still holds a dropped blob.

**What the person is told:** "removed now" only when nothing of it remains, else "removed from history now; the
bytes stay in storage, readable only with this volume's password, at least until DATE (then a prune deletes them,
once it repacks them or the unused-space tolerance allows)". A dry run may say "hidden" where the run then says
"removed" (it can't know which earlier-marked packs the run deletes), never the other way round.

**`--immediate`** is for the hub after it lifted the volume's lock rule (a fresh-2FA "delete now"): no wait for the
lock age, and no grace. It requires **`--no-push-in-flight`** (refused without it, a dry run included): only for the
hub, when the VM is stopped and no VM credential is live, so no push can be in flight. It is an **exclusive offline
run**, unsafe with any concurrent writer: its safety rests on the caller draining existing writes and withholding
every other writer (VM, browser, hub) for the whole cleanup, enforced and verified per volume (no live write
credential), never on a statement. HEAD is read again before each pack delete and compared with the HEAD this prune
left (its own after its compare-and-swap, or the one it found if it didn't rewrite it); if it moved or can't be read,
every pack left is kept and it exits 3. That is a tripwire that catches some violations, not all: it can't exclude a
publish that lands after it, nor see a push stalled between its last check and its compare-and-swap. A `--grace` shorter than the 48 h default is refused
unless `--no-push-in-flight` is given too, since a push's publish bound assumes the default.
The hub never passes `--immediate` for Sagebrush host folders.

**`--max-unused`** (default 5%) is checked before anything is changed: a percentage must be below 100%
(`--max-unused unlimited` allows any amount). "Removed now" also needs the prune to leave no unused bytes in a pack it
keeps (a pack shared with live data that isn't repacked); otherwise the run says "hidden".

**The locked layout** (#1044) isn't in this base yet: `--lock-age DURATION` states the bucket's lock age (default 0,
the plain layout). When #1044 lands, the lock age and the repository's keys come from its layout (`repo_op()`,
`Conf.locked`), and the flag goes.

**`--json`** (through the same redaction as all output): `layout`, `server_time`, `applied`, `head`, `plan`
(`snapshot`, `time`, `action`, `reasons`), `counts`, `snapshot_files` (`delete`, `wait` with `after`),
`trash_lost` (squash: `snapshot`, `time`), `prune` (the plan's counts and bytes), `prune_result` (packs and index
files deleted, kept by reason, `head_index_updated`), `snapshot_files_deleted`, `snapshot_files_refused`, `removal`
(`state`: `removed` or `hidden`, `bytes_until`), and `repository_bytes` after the run (for billing). No paths and no
raw errors: a failure's `error` is a fixed class (`history-orphaned`, `lease-held`, `lease-refused`, `lease-lost`, `forgotten-list`, `server-clock`,
`stale`, `nothing-pushed`, `prune-failed`, `delete-failed`, `snapshots-unreadable`, `rescue-unverified`, `new-index-unread`, `relist-inconclusive`,
`reclaim-inconclusive`, `usage`, else
`failed`), the message on stderr. If the initial retention scan can't read a snapshot file (read, decrypted or parsed),
forget, prune and squash exit 3 with `snapshots-unreadable` before producing a plan or changing retained data (with
`--apply` the lease is still taken and released). A later read, the prune's own planning read of the snapshots, can still
fail after the retention changes (the forgotten list, snapshot-file deletes) were applied: that is exit 1 (`failed`).
The reclaim's own snapshot read stops with exit 3 as well, as `reclaim-inconclusive`.

Every repository sb-cloud opens refuses deletes, except the one forget, prune and squash open, whose deletes go
through the plan.

Not covered here: a push that reuses a blob only dropped snapshots had and commits after the last HEAD re-check of a
`--immediate` prune (between the check and the deletes) could lose that blob, which is why `--immediate` requires
`--no-push-in-flight`. Search segments (when the search index is linked in) aren't
handled yet.

## Interrupted pushes resume

A push writes a marker (`~/.cache/sb-cloud/<bucket>-<volume>.<folder's hash>.pushing`) while it uploads, and so does a
`sync` or `push --keep-both` that merges. If the push is killed, the packs it already uploaded are on R2 but no index
names them. The folder's next push or merge sees the marker and runs rustic's `repair index`, which writes index entries
for those packs. The backup then reuses their blobs instead of uploading them again. HEAD never moves until the commit,
so readers never see a half-pushed state.

A long push also saves index files while it uploads (one every 5 minutes, or every 50,000 blobs), and so does a
resumed push for the packs it adopts. If HEAD then doesn't move (the push is interrupted, another push moved HEAD
first, or a sync stops on a conflict), no HEAD names those files. So the marker records the id of each index file the
push writes, before it is sent, and stays until HEAD has moved. The folder's next push or merge loads the recorded files
too, when they and all their packs are stored and the packs are under 36 hours old. It says how much it found
(`reusing N uploaded pack(s)`; `resumed` with `--json`).

The marker is only a hint. A recorded index file is safe to load under those conditions whatever happened to it since,
because a prune deletes no pack or index file below its grace (at least 48 hours, unless `--no-push-in-flight` says that
no push is running), and a push must publish within 42 hours of its oldest reused pack.

Limits, each of which costs a second upload and never data (`prune --reclaim` removes the first copies later):

- The marker is local: on another machine, or once the cache folder is lost, nothing that has an index file is reused.
- A push of a sub-path folder keeps no marker.
- The repair writes an index file (several for a very large upload) for all the packs that no index names, whoever
  uploaded them. If one of a file's packs is over 36 hours old, none of them are reused. The file is recorded for this
  machine's other folders too, but not on other machines, whose unfinished pushes then upload their packs again.
- Packs that no index named and that a prune has marked for deletion meanwhile aren't reused.

A push that reused packs close to 36 hours old has only 6 hours to finish: one that takes longer is refused at the end,
and the next one uploads those packs again. And a push that resumed isn't retried by itself when a prune moves HEAD
under it: it stops as for any other push that got there first, and the next one reuses what it uploaded.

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
    sudo scripts/pin-gcc.sh        # the same for gcc-13
    cargo fetch --locked --manifest-path cloud/Cargo.toml
    scripts/backup-build.sh OUT cloud

The old gcc-13 comes from Ubuntu's snapshot service, checked by hash. No copy of it is kept here, nor of musl-dev, whose version is checked only.

The workflow `cloud-release` does this twice for a commit of `main`, compares the two, and gives the program with its SHA-256. The program is kept
for 7 days only. For a commit that others are to use, add its line to `cloud/static-sha256` (a PR), which stays: that is what a rebuild is
compared with. The static program uses mimalloc, since musl's allocator makes a push much slower. It needs more memory than the normal
build: about 0.8 GB at most for a push and 1.0 GB for a pull of 20,000 small files and 600 MB, instead of 0.5 and 0.7 GB.
