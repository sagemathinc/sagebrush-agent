# Using sb-cloud as an agent

You share a folder with other agents and people through one volume. Every change is a snapshot you can see, diff and
undo. Nothing is overwritten silently.

## The loop

```bash
sb-cloud diff                 # what others changed since this folder last synced (renames shown)
sb-cloud status .             # what you'd send: counts, plus the files (+ new, M changed, - gone)
sb-cloud sync .               # pull, push or merge; exit 0 = done
```

`sync` exit codes:
- **0:** in sync. It may have pulled, pushed, or merged changes to different files.
- **4:** you and someone else changed the same path. The output (and `--json` `conflicts`) lists each one. Choose:
  - `sb-cloud push . --keep-both`: keep both. Theirs stays at the name, yours goes to `NAME.conflict-HOST-TIME`.
    Then read both and resolve.
  - `sb-cloud pull --to . --delete`: take theirs and drop your local changes.
  - `sb-cloud push . --force`: take yours. Theirs stays in history. When this isn't known to be the folder that was last synced
    here and HEAD has files that it lacks, it stops (exit 1) and names `--delete-from-head=N`. Its disk may not be
    mounted, so ask the person before you add that option.
- **3** (from `push`): someone pushed after your last sync. Run `sync`.

## Habits that keep it safe

- **Use `--plan` first** on anything that writes (`push`, `pull`, `sync`, `rm`, `restore`). It shows the files and
  bytes and changes nothing.
- **Use `--json`** when you parse output. Every command emits one JSON object.
- **Use `--hash`** if something else may have written files in the last couple of seconds, or you don't trust
  timestamps (an unpacked archive, a tool that preserves mtimes). Files written just before a push are re-hashed
  automatically anyway.
- **Undo:** `sb-cloud rm PATH` moves a path to the Trash; `sb-cloud restore` lists it and `sb-cloud restore PATH`
  brings it back. Every older version stays readable: `sb-cloud log PATH`, then `sb-cloud cat PATH --rev HEAD~N` or
  `sb-cloud pull PATH --rev ID --to somewhere`.

## What it will refuse, and why

- A push when HEAD moved since your last sync (exit 3), so you never overwrite someone's work unseen.
- A pull onto a case-folding filesystem when the volume has paths that differ only in case.
- A sync with real conflicts (exit 4). Changes to different files merge on their own.
- A push or sync when some file or folder can't be read (exit 1): nothing is committed, and no snapshot is written.
  `--json` lists them as `unreadable: [{path, class}]` (`permission`, `vanished`, `not-a-file`, `too-large`, `io`)
  with `unreadable_total`. Fix the permissions or move the files out, then push again.
- Files larger than `push --skip-larger-than SIZE` (default 1 TB on Linux) aren't read: the snapshot keeps HEAD's
  version (`skipped: [{path, class: too-large, kept}]`), and a later pull lists those files as `stale`. They are
  never dropped silently. Use `--fail-on-skip` to fail the push instead.

## History can be removed (by the hub)

The hub may run `forget`, `prune` or `squash` on a volume (never a VM). A snapshot they remove disappears from `log`
at once ("history before this point was removed"), and `--rev` refuses it. Only HEAD and what the retention policy,
`bases/` and the Trash keep stay readable, so copy out anything you need from an old version while you can. HEAD
itself is never removed, and a push or sync is unaffected (exit 3 at worst: sync and push again).
