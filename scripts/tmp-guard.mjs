#!/usr/bin/env node
// Runs a test command with a temporary directory of its own and fails it if the command leaves sb-* entries there:
// the tests' own directories (test/tmp-dirs.mjs) are removed when each test process exits, so any one left is a leak.
// Tests that made them and never removed them filled a shared machine's /tmp with about 700,000 (Dec 1 2026).
//
//   node scripts/tmp-guard.mjs -- COMMAND [ARGS...]
//
// The command's temporary directory (TMPDIR, TMP and TEMP) is a fresh one under the guard's own, so only this run's
// entries are counted (not another run's on the same machine), and it is removed with everything in it when the run
// ends, a run stopped part way included.  The command's own exit status wins when it fails; otherwise the guard's.
// Entries left are listed by prefix (the name without its random suffix), most first.
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync } from "node:fs";
import { constants as osConstants, tmpdir } from "node:os";
import { join } from "node:path";
import { removeTree } from "../test/tmp-dirs.mjs";

export const prefixOf = (name) => name.replace(/[-_]?[A-Za-z0-9]{6}$/, "");

export function leaks(before, after) {
  const was = new Set(before);
  const by = new Map();
  for (const n of after) if (!was.has(n)) by.set(prefixOf(n), (by.get(prefixOf(n)) ?? 0) + 1);
  return [...by].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
}


if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split(/[\\/]/).pop())) {
  const i = process.argv.indexOf("--");
  if (i < 0 || i === process.argv.length - 1) {
    console.error("usage: node scripts/tmp-guard.mjs -- COMMAND [ARGS...]");
    process.exit(2);
  }
  // (the stop signals are taken before the directory is made: a signal before the command has started removes the
  // directory and ends the guard as the signal would; after, it goes to the command's group, below)
  let own = null, child = null, got = null;
  const stopEarly = (sig) => {
    if (own) removeTree(own);
    process.exit(128 + (osConstants.signals[sig] ?? 0));
  };
  for (const sig of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(sig, () => ((got ??= sig), child ? group("SIGTERM") : stopEarly(sig)));
  own = mkdtempSync(join(tmpdir(), "sb-guard-"));
  // (a turn of the event loop before the command starts: a signal that came while the directory was made is handled
  // here, and the command never starts)
  await new Promise((res) => setImmediate(res));
  const list = () => readdirSync(own).filter((n) => n.startsWith("sb-"));
  // (the command runs in a process group of its own, so its test workers are in it too; a SIGTERM, SIGINT or SIGHUP
  // the guard gets goes to the whole group as SIGTERM (node --test dies of a SIGHUP without stopping its workers), and
  // the guard checks only once every process of the group has ended: a runner can exit before its workers, which go
  // on cleaning up, or writing)
  const posix = process.platform !== "win32";
  child = spawn(process.argv[i + 1], process.argv.slice(i + 2), {
    stdio: "inherit",
    detached: posix,
    env: { ...process.env, TMPDIR: own, TMP: own, TEMP: own },
  });
  const group = (sig) => {
    try {
      if (posix) process.kill(-child.pid, sig);
      else child.kill(sig);
    } catch {}
  };
  const r = await new Promise((res) => {
    child.once("error", (error) => res({ error }));
    child.once("exit", (status, signal) => res({ status, signal }));
  });
  if (posix && !r.error) {
    const alive = () => {
      try {
        process.kill(-child.pid, 0);
        return true;
      } catch {
        return false;
      }
    };
    for (let t = 0; alive() && t < 300; t++) await new Promise((res) => setTimeout(res, 100));
    if (alive()) {
      console.error("tmp-guard: the command's processes outlived it by 30 s; stopped");
      group("SIGKILL");
    }
  }
  const found = leaks([], list());
  if (found.length) {
    console.error(`tmp-guard: the tests left ${found.reduce((s, [, n]) => s + n, 0)} sb-* entries in their temporary directory (make them with test/tmp-dirs.mjs tmpDir, or remove them):`);
    for (const [p, n] of found.slice(0, 40)) console.error(`  ${n}  ${p}`);
  } else console.log("tmp-guard: no sb-* entries left in the run's temporary directory");
  removeTree(own);
  if (r.error) throw r.error;
  // (a guard that was stopped ends as its signal would, whatever the command's own status)
  const stoppedBy = got ?? r.signal;
  process.exit(stoppedBy ? 128 + (osConstants.signals[stoppedBy] ?? 0) : r.status !== 0 ? (r.status ?? 1) : found.length ? 1 : 0);
}
