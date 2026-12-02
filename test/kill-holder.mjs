// Killing the flock that holds a test's own lock (as an OOM kill or a crash would), for the rows that prove a lost
// lock stops the operation. Tests share the project's uid with every other process on the machine, so this fails
// closed. A target is only a process that is
// - a direct child of this test process,
// - really flock (its executable, not only its argv[0]),
// - naming exactly `path` as its lock file (its first operand, not any word of the command it runs),
// - and holding that lock now, by the kernel's own record (/proc/locks: a waiter, or a flock whose lock was released,
//   holds nothing),
// with everything under it. `path` must be an absolute, normalized path strictly inside the system's temporary
// directory, and stay inside it once every symlink on the way is resolved. An empty, missing, relative or outside
// path, a waiter, a flock that unlocks (-u) or has an option this doesn't know, a flock on another lock, a process
// that only calls itself flock, or a flock some other process started, is never a target; there is no scan-and-kill
// by name alone.
import assert from "node:assert/strict";
import { lstatSync, readdirSync, readFileSync, readlinkSync, realpathSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, normalize, resolve, sep } from "node:path";

const procs = () => readdirSync("/proc").filter((p) => /^[0-9]+$/.test(p));
const ppidOf = (pid) => {
  try {
    const st = readFileSync(`/proc/${pid}/stat`, "utf8");
    return st.slice(st.lastIndexOf(")") + 2).split(" ")[1];
  } catch { return null; }
};
const argvOf = (pid) => { try { return readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0"); } catch { return null; } };
/** Whether the process's executable is flock (argv[0] is the caller's to choose; /proc/<pid>/exe isn't). */
const isFlock = (pid) => { try { return basename(readlinkSync(`/proc/${pid}/exe`)) === "flock"; } catch { return false; } };
const stateOf = (pid) => { try { const st = readFileSync(`/proc/${pid}/stat`, "utf8"); return st[st.lastIndexOf(")") + 2]; } catch { return "X"; } };
const dead = (pid) => "ZX".includes(stateOf(pid));
/** The pids the kernel records as holding a lock on inode `ino` now (/proc/locks; a waiter's "->" line is no hold). */
const lockedBy = (ino) => {
  const pids = new Set();
  let text = "";
  try { text = readFileSync("/proc/locks", "utf8"); } catch { return pids; }
  for (const line of text.split("\n")) {
    const f = line.trim().split(/\s+/);
    if (f.length < 6 || f[1] === "->") continue;
    if (f[5].split(":")[2] === String(ino)) pids.add(f[4]);
  }
  return pids;
};
const inodeOf = (path) => { try { return statSync(path).ino; } catch { return null; } };
/**
 * A path with every symlink resolved; for a path not (all) there yet, its nearest existing ancestor's, plus the rest.
 * null when a name on the way is there but can't be resolved (a dangling symlink: where it leads isn't known yet).
 */
const realOf = (path) => {
  const rest = [];
  for (let p = path; ; p = dirname(p)) {
    try { return join(realpathSync(p), ...rest.reverse()); } catch { /* not there yet, or a link that leads nowhere */ }
    try { lstatSync(p); return null; } catch { /* not there at all */ }
    if (dirname(p) === p) return null;
    rest.push(basename(p));
  }
};

// flock's options (util-linux; it stops at its first operand). -u (--unlock) is in neither list: a flock with it
// holds nothing, so it is never a target, and neither is a flock with an option this doesn't know.
const SHORT_FLAGS = new Set(["s", "x", "e", "n", "o", "F"]);
const SHORT_VALUED = new Set(["w", "E"]); // (the value is the rest of the word, or else the next argument)
const LONG_FLAGS = new Set(["--shared", "--exclusive", "--nonblock", "--nb", "--close", "--no-fork", "--verbose"]);
const LONG_VALUED = new Set(["--wait", "--timeout", "--conflict-exit-code"]); // (--name=value, or --name value)
/** A flock command line's lock file: its first operand after the options, or null when it isn't a flock that locks. */
export function flockLockFile(argv) {
  if (!Array.isArray(argv) || typeof argv[0] !== "string" || !/(^|\/)flock$/.test(argv[0])) return null;
  let i = 1;
  for (; i < argv.length && argv[i].startsWith("-") && argv[i] !== "-"; i++) {
    const a = argv[i];
    if (a === "--") { i++; break; }
    if (a.startsWith("--")) {
      if (LONG_VALUED.has(a.split("=")[0])) { if (!a.includes("=")) i++; continue; }
      if (!LONG_FLAGS.has(a)) return null;
      continue;
    }
    for (let k = 1; k < a.length; k++) {
      if (SHORT_VALUED.has(a[k])) { if (k === a.length - 1) i++; break; }
      if (!SHORT_FLAGS.has(a[k])) return null;
    }
  }
  return i < argv.length ? argv[i] : null;
}

/**
 * Whether `path` may name a test's lock: absolute, already normalized, strictly inside the temporary directory, as
 * written and again with every symlink resolved (a link inside the root may lead out of it).
 */
export function lockPathOk(path) {
  if (typeof path !== "string" || !isAbsolute(path) || normalize(path) !== path) return false;
  const inside = (p, root) => { const prefix = root.endsWith(sep) ? root : root + sep; return p.startsWith(prefix) && p.length > prefix.length; };
  const root = resolve(tmpdir()); // (the root itself may be "/")
  const real = realOf(path), realRoot = realOf(root);
  return inside(path, root) && real !== null && realRoot !== null && inside(real, realRoot);
}

/**
 * The holders of `path`: the flocks that are direct children of this process, are really flock, lock exactly `path` and
 * hold it now (/proc/locks), then every descendant of those flocks (the helper, and anything the helper started: each
 * inherited the locked file), all found before anything is killed, since a killed process's children are reparented at
 * once and could no longer be found by their parent. [] when `path` isn't a test's lock path.
 */
export function holderPids(path, { self = String(process.pid) } = {}) {
  const { held, helpers } = holders(path, self);
  return [...held, ...helpers];
}
function holders(path, self = String(process.pid)) {
  if (!lockPathOk(path)) return { held: [], helpers: [] };
  const ino = inodeOf(path);
  if (ino === null) return { held: [], helpers: [] };
  const holding = lockedBy(ino);
  const all = procs();
  const held = all.filter((pid) => ppidOf(pid) === self && flockLockFile(argvOf(pid)) === path && isFlock(pid) && holding.has(pid));
  return { held, helpers: descendants(held, all) };
}
/** Every descendant of `roots` among `all` (the process list read once, each parent read once), breadth first. */
function descendants(roots, all = procs()) {
  const kids = new Map();
  for (const p of all) { const pp = ppidOf(p); if (pp !== null) kids.set(pp, [...(kids.get(pp) ?? []), p]); }
  const children = (pid) => kids.get(pid) ?? [];
  const out = [];
  for (let next = roots.flatMap(children); next.length; next = next.flatMap(children)) out.push(...next);
  return out;
}

/**
 * Kill the flock holding `path` (only that flock, this process's child: never its helper, even a helper that is itself
 * a flock of the same path; the helper ends when the lock's owner sees the flock go). Returns its pids.
 */
export function killHolder(path) {
  const flocks = holders(path).held;
  assert.ok(flocks.length > 0, `a holder of ${path} was found`);
  for (const pid of flocks) { try { process.kill(Number(pid), "SIGKILL"); } catch { /* gone */ } }
  return flocks;
}

/**
 * Kill the flock holding `path` and everything under it, and wait (synchronously) until all are dead: the lock is free
 * on return (checked: otherwise this fails). The tree is frozen first (SIGSTOP, top down, read again until nothing in
 * it is new and every process in it is stopped: a stopped process can't start another), so no child started between
 * the reading and the kill escapes it. Returns the pids killed.
 */
export function killHolderNow(path) {
  const ino = inodeOf(path);
  const { held } = holders(path);
  assert.ok(held.length > 0, `a holder of ${path} was found`);
  const frozen = new Set();
  const until = Date.now() + 5000;
  for (;;) {
    // (every process frozen so far confirmed stopped BEFORE the tree is read: a process still running while it was
    //  read could have started a child just after; once all are stopped, a reading with nothing new is the whole tree)
    const stopped = [...frozen].every((pid) => "tTZX".includes(stateOf(pid)));
    const fresh = [...held, ...descendants(held)].filter((pid) => !frozen.has(pid));
    if (stopped && fresh.length === 0) break;
    for (const pid of fresh) { try { process.kill(Number(pid), "SIGSTOP"); } catch { /* gone */ } frozen.add(pid); }
    if (Date.now() > until) assert.fail("the holder's tree didn't stop");
  }
  const pids = [...frozen];
  for (const pid of pids) { try { process.kill(Number(pid), "SIGKILL"); } catch { /* gone */ } }
  while (!pids.every(dead)) if (Date.now() > until) assert.fail("the holder didn't die");
  // (a process the tree lost before it was frozen, reparented away, could still hold the lock: never return then. A
  //  holder this test process started itself, such as a waiter that took the lock once it was free, is no such process)
  const self = String(process.pid);
  const strays = [...lockedBy(ino)].filter((pid) => ppidOf(pid) !== self);
  assert.deepEqual(strays, [], `no process the holder's tree lost holds ${path}`);
  return pids;
}
