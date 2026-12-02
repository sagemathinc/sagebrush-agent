// test/kill-holder.mjs, the helper the lost-lock rows kill a flock with: it fails closed on the shared uid (only a
// flock this test process started, naming the test's own lock path), and it finds the flock's helper before killing,
// so the lock is really free when killHolderNow returns.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { lockFile } from "../lib/fleet/host/store.mjs";
import { holderPids, killHolder, killHolderNow, lockPathOk } from "./kill-holder.mjs";

const dirFor = (t) => {
  const dir = mkdtempSync(join(tmpdir(), "sb-killholder-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
};
const alive = (pid) => { try { return !/\) [ZX] /.test(readFileSync(`/proc/${pid}/stat`, "utf8")); } catch { return false; } };
const until = async (f, ms = 5000) => { const t0 = Date.now(); while (!f()) { if (Date.now() - t0 > ms) return false; await new Promise((r) => setTimeout(r, 10)); } return true; };
/** Every flock naming `path`, whoever started it (read only: this never kills). */
const flocksNaming = (path) => readdirSync("/proc").filter((p) => /^[0-9]+$/.test(p)).filter((pid) => {
  try { const argv = readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0"); return argv[0].endsWith("flock") && argv.includes(path); } catch { return false; }
});

test("fails closed: an empty, missing, relative, root or outside path names no holder and kills nothing; a live holder of a real lock stays alive", async (t) => {
  const path = join(dirFor(t), "held.lock");
  const lock = await lockFile(path);
  t.after(() => lock.release());
  const real = holderPids(path);
  assert.equal(real.length, 2, "the flock and its helper");
  for (const bad of [undefined, null, "", "/", "held.lock", "relative/held.lock", tmpdir(), `${tmpdir()}/`, "/etc/passwd", `${tmpdir()}/../held.lock`, 42]) {
    assert.equal(lockPathOk(bad), false, String(bad));
    assert.deepEqual(holderPids(bad), [], String(bad));
    assert.throws(() => killHolderNow(bad), /a holder of/, String(bad));
    assert.throws(() => killHolder(bad), /a holder of/, String(bad));
  }
  // (the right path, but as seen from another process: not its child, so not its target)
  assert.deepEqual(holderPids(path, { self: "1" }), []);
  assert.ok(real.every(alive), "nothing was killed");
  assert.equal(lock.held(), true);
});

test("only this process's own flock: a holder of the same path that another process started (a shell between) is never a target", async (t) => {
  const path = join(dirFor(t), "theirs.lock");
  // (its own process group, so the cleanup ends exactly the group this test made)
  const other = spawn("sh", ["-c", `flock '${path}' sleep 30; true`], { detached: true, stdio: "ignore" });
  t.after(() => { try { process.kill(-other.pid, "SIGKILL"); } catch { /* gone */ } });
  assert.ok(await until(() => flocksNaming(path).length === 1), "the other holder started");
  const [theirs] = flocksNaming(path);
  assert.deepEqual(holderPids(path), []);
  assert.throws(() => killHolderNow(path), /a holder of/);
  assert.throws(() => killHolder(path), /a holder of/);
  assert.equal(alive(theirs), true, "the other process's holder is alive");
});

test("killHolderNow finds the helper before the kill: both are dead on return and the lock is free at once (a no-wait lock right after succeeds), every time", async (t) => {
  const dir = dirFor(t);
  for (let i = 0; i < 20; i++) {
    const path = join(dir, `n${i}.lock`);
    const lock = await lockFile(path);
    const pids = killHolderNow(path);
    assert.equal(pids.length, 2, "the flock and its helper");
    assert.ok(!pids.some(alive));
    const again = await lockFile(path, { waitMs: 0 });
    await again.release();
    await lock.release();
  }
});

test("killHolder kills only the flock (a crash of the holder); its helper ends once the lock's owner sees it go, and the lock is lost", async (t) => {
  const path = join(dirFor(t), "crash.lock");
  const lock = await lockFile(path);
  t.after(() => lock.release());
  const [flock, helper] = holderPids(path);
  assert.deepEqual(killHolder(path), [flock]);
  assert.ok(await until(() => !alive(flock) && !alive(helper)), "both gone");
  assert.equal(lock.held(), false);
  const again = await lockFile(path, { waitMs: 0 });
  await again.release();
});
