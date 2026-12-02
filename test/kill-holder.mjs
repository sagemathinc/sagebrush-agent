// Killing the flock that holds a test's own lock (as an OOM kill or a crash would), for the rows that prove a lost
// lock stops the operation. Tests share the project's uid with every other process on the machine, so this fails
// closed: a target is only a flock that is a direct child of this test process AND names `path`, an absolute path
// inside the system's temporary directory (where every test makes its own), with that flock's helper. An empty,
// missing or outside path, or a flock some other process started, is never a target; there is no scan-and-kill by
// name alone.
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";

const procs = () => readdirSync("/proc").filter((p) => /^[0-9]+$/.test(p));
const ppidOf = (pid) => {
  try {
    const st = readFileSync(`/proc/${pid}/stat`, "utf8");
    return st.slice(st.lastIndexOf(")") + 2).split(" ")[1];
  } catch { return null; }
};
const argvOf = (pid) => { try { return readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0"); } catch { return null; } };

/** Whether `path` may name a test's lock: a string, absolute, strictly inside the temporary directory. */
export function lockPathOk(path) {
  const root = `${tmpdir()}/`;
  return typeof path === "string" && path.startsWith(root) && path.length > root.length && !path.split("/").includes("..");
}

/**
 * The holders of `path`: the flocks that are direct children of this process and name it, then their helpers (the
 * flock's child, which inherited the locked file), all found before anything is killed, since a killed flock's helper
 * is reparented at once and could no longer be found by its parent. [] when `path` isn't a test's lock path.
 */
export function holderPids(path, { self = String(process.pid) } = {}) {
  if (!lockPathOk(path)) return [];
  const all = procs();
  const flocks = all.filter((pid) => {
    if (ppidOf(pid) !== self) return false;
    const argv = argvOf(pid);
    return argv !== null && argv[0].endsWith("flock") && argv.includes(path);
  });
  return [...flocks, ...all.filter((pid) => flocks.includes(ppidOf(pid)))];
}

/** Kill the flock holding `path` (only the flock: its helper ends when the lock's owner sees it go). Returns its pids. */
export function killHolder(path) {
  const flocks = holderPids(path).filter((pid) => argvOf(pid)?.[0].endsWith("flock"));
  assert.ok(flocks.length > 0, `a holder of ${path} was found`);
  for (const pid of flocks) { try { process.kill(Number(pid), "SIGKILL"); } catch { /* gone */ } }
  return flocks;
}

/** Kill the flock holding `path` and its helper, and wait (synchronously) until both are dead: the lock is free on return. */
export function killHolderNow(path) {
  const pids = holderPids(path);
  assert.ok(pids.length > 0, `a holder of ${path} was found`);
  for (const pid of pids) { try { process.kill(Number(pid), "SIGKILL"); } catch { /* gone */ } }
  const dead = (pid) => { try { return /\) [ZX] /.test(readFileSync(`/proc/${pid}/stat`, "utf8")); } catch { return true; } };
  const until = Date.now() + 5000;
  while (!pids.every(dead)) if (Date.now() > until) assert.fail("the holder didn't die");
  return pids;
}
