// Killing the flock that holds a test's own lock (as an OOM kill or a crash would), for the rows that prove a lost
// lock stops the operation. Tests share the project's uid with every other process on the machine, so this fails
// closed: a target is only a flock that is a direct child of this test process, whose lock file (its first operand,
// not any word of the command it runs) is exactly `path`, and that holds the lock (it has started its helper: a
// flock still waiting has none), with everything under it. `path` must be an absolute, normalized path strictly inside the
// system's temporary directory (where every test makes its own). An empty, missing, relative or outside path, a
// waiter, a flock that unlocks (-u) or has an option this doesn't know, a flock on another lock, or a flock some
// other process started, is never a target; there is no scan-and-kill by name alone.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, normalize, resolve, sep } from "node:path";

const procs = () => readdirSync("/proc").filter((p) => /^[0-9]+$/.test(p));
const ppidOf = (pid) => {
  try {
    const st = readFileSync(`/proc/${pid}/stat`, "utf8");
    return st.slice(st.lastIndexOf(")") + 2).split(" ")[1];
  } catch { return null; }
};
const argvOf = (pid) => { try { return readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0"); } catch { return null; } };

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

/** Whether `path` may name a test's lock: absolute, already normalized, strictly inside the temporary directory. */
export function lockPathOk(path) {
  if (typeof path !== "string" || !isAbsolute(path) || normalize(path) !== path) return false;
  const root = resolve(tmpdir());
  const prefix = root.endsWith(sep) ? root : root + sep; // (the root itself may be "/")
  return path.startsWith(prefix) && path.length > prefix.length;
}

/**
 * The holders of `path`: the flocks that are direct children of this process, lock exactly `path` and hold it (they
 * have a helper), then every descendant of those flocks (the helper, and anything the helper started: each inherited
 * the locked file), all found before anything is killed, since a killed process's children are reparented at once and
 * could no longer be found by their parent. [] when
 * `path` isn't a test's lock path.
 */
export function holderPids(path, { self = String(process.pid) } = {}) {
  const { held, helpers } = holders(path, self);
  return [...held, ...helpers];
}
function holders(path, self = String(process.pid)) {
  if (!lockPathOk(path)) return { held: [], helpers: [] };
  const all = procs();
  const children = (pid) => all.filter((p) => ppidOf(p) === pid);
  const flocks = all.filter((pid) => ppidOf(pid) === self && flockLockFile(argvOf(pid)) === path);
  const held = flocks.filter((pid) => children(pid).length > 0);
  // (the whole tree under each holding flock: a helper's own children hold the lock too, until they exit)
  const helpers = [];
  for (let next = held.flatMap(children); next.length; next = next.flatMap(children)) helpers.push(...next);
  return { held, helpers };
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

/** Kill the flock holding `path` and everything under it, and wait (synchronously) until all are dead: the lock is free on return. */
export function killHolderNow(path) {
  const pids = holderPids(path);
  assert.ok(pids.length > 0, `a holder of ${path} was found`);
  for (const pid of pids) { try { process.kill(Number(pid), "SIGKILL"); } catch { /* gone */ } }
  const dead = (pid) => { try { return /\) [ZX] /.test(readFileSync(`/proc/${pid}/stat`, "utf8")); } catch { return true; } };
  const until = Date.now() + 5000;
  while (!pids.every(dead)) if (Date.now() > until) assert.fail("the holder didn't die");
  return pids;
}
