// test/kill-holder.mjs, the helper the lost-lock rows kill a flock with: it fails closed on the shared uid (only a
// flock this test process started, naming the test's own lock path), and it finds the flock's helper before killing,
// so the lock is really free when killHolderNow returns.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { test } from "./host-linux-only.mjs";
import { lockFile } from "../lib/fleet/host/store.mjs";
import { flockLockFile, holderPids, killHolder, killHolderNow, lockPathOk } from "./kill-holder.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const dirFor = () => tmpDir("sb-killholder-"); // (removed at exit: tmp-dirs.mjs)
const alive = (pid) => { try { return !/\) [ZX] /.test(readFileSync(`/proc/${pid}/stat`, "utf8")); } catch { return false; } };
const until = async (f, ms = 5000) => { const t0 = Date.now(); while (!f()) { if (Date.now() - t0 > ms) return false; await new Promise((r) => setTimeout(r, 10)); } return true; };
/** Whether `pid` has a child process (a flock that holds its lock has started its command). */
const hasChild = (pid) => readdirSync("/proc").some((p) => {
  if (!/^[0-9]+$/.test(p)) return false;
  try { const st = readFileSync(`/proc/${p}/stat`, "utf8"); return st.slice(st.lastIndexOf(")") + 2).split(" ")[1] === pid; } catch { return false; }
});
/** Every flock naming `path`, whoever started it (read only: this never kills). */
const flocksNaming = (path) => readdirSync("/proc").filter((p) => /^[0-9]+$/.test(p)).filter((pid) => {
  try { const argv = readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0"); return argv[0].endsWith("flock") && argv.includes(path); } catch { return false; }
});

test("fails closed: an empty, missing, relative, root or outside path names no holder and kills nothing; a live holder of a real lock stays alive", async (t) => {
  const path = join(dirFor(), "held.lock");
  const lock = await lockFile(path);
  t.after(() => lock.release());
  const real = holderPids(path);
  assert.equal(real.length, 2, "the flock and its helper");
  assert.equal(lockPathOk(path), true);
  // (not normalized: a "." or ".." segment, or a doubled slash, could name the temporary root itself or leave it)
  // (paths outside the root, made from the root itself (never a fixed path, which some TMPDIR could contain): its
  //  sibling, when it has an outside at all; under a root of "/" every absolute path is inside)
  const root = resolve(tmpdir());
  const outside = root === sep ? [] : [join(dirname(root), "outside.lock"), join(dirname(root), `${basename(root)}x`, "held.lock")];
  for (const bad of [undefined, null, "", "/", "held.lock", "relative/held.lock", tmpdir(), `${tmpdir()}/`, ...outside, `${tmpdir()}/../held.lock`,
    `${tmpdir()}/./held.lock`, `${tmpdir()}//held.lock`, `${tmpdir()}/x/..`, 42]) {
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
  const path = join(dirFor(), "theirs.lock");
  // (its own process group, so the cleanup ends exactly the group this test made)
  // (the path as a positional argument: no quoting of it in the script, whatever the temporary directory's name holds)
  const other = spawn("sh", ["-c", 'flock "$1" sleep 30; true', "sh", path], { detached: true, stdio: "ignore" });
  t.after(() => { try { process.kill(-other.pid, "SIGKILL"); } catch { /* gone */ } });
  assert.ok(await until(() => flocksNaming(path).length === 1), "the other holder started");
  const [theirs] = flocksNaming(path);
  assert.deepEqual(holderPids(path), []);
  assert.throws(() => killHolderNow(path), /a holder of/);
  assert.throws(() => killHolder(path), /a holder of/);
  assert.equal(alive(theirs), true, "the other process's holder is alive");
});

test("killHolderNow finds the helper before the kill: both are dead on return and the lock is free at once (a no-wait lock right after succeeds), every time", async (t) => {
  const dir = dirFor();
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
  const path = join(dirFor(), "crash.lock");
  const lock = await lockFile(path);
  t.after(() => lock.release());
  const [flock, helper] = holderPids(path);
  assert.deepEqual(killHolder(path), [flock]);
  // (the helper isn't signalled: it ends only once this process sees the flock go and closes its stdin, which can't
  //  happen while this waits synchronously, so it is still alive after the wait)
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
  assert.equal(alive(flock), false, "the flock is dead");
  assert.equal(alive(helper), true, "the helper wasn't signalled");
  assert.ok(await until(() => !alive(flock) && !alive(helper)), "both gone");
  assert.equal(lock.held(), false);
  const again = await lockFile(path, { waitMs: 0 });
  await again.release();
});

test("flockLockFile: the lock file is flock's first operand, after its options (a valued option's value is never it); anything else is null", () => {
  assert.equal(flockLockFile(["flock", "-n", "-E", "75", "/t/a.lock", "sh", "-c", "x"]), "/t/a.lock");
  assert.equal(flockLockFile(["/usr/bin/flock", "-w", "5.000", "-s", "-E", "75", "/t/b.lock", "sh"]), "/t/b.lock");
  assert.equal(flockLockFile(["flock", "--", "-odd.lock", "true"]), "-odd.lock");
  assert.equal(flockLockFile(["flock", "/t/a.lock", "sh", "-c", "echo /t/b.lock"]), "/t/a.lock");
  // (short options cluster, and a valued one takes the rest of the word or else the next argument; --name=value too)
  assert.equal(flockLockFile(["flock", "-nE", "75", "/t/a.lock", "sh"]), "/t/a.lock");
  assert.equal(flockLockFile(["flock", "-nE75", "/t/a.lock", "sh"]), "/t/a.lock");
  assert.equal(flockLockFile(["flock", "-sw5", "/t/a.lock", "sh"]), "/t/a.lock");
  assert.equal(flockLockFile(["flock", "--wait=5", "--conflict-exit-code", "75", "/t/a.lock", "sh"]), "/t/a.lock");
  // (an unlocking flock holds nothing; an option this doesn't know isn't guessed at)
  assert.equal(flockLockFile(["flock", "-u", "/t/a.lock", "sh"]), null);
  assert.equal(flockLockFile(["flock", "-nu", "/t/a.lock", "sh"]), null);
  assert.equal(flockLockFile(["flock", "--unlock", "/t/a.lock", "sh"]), null);
  assert.equal(flockLockFile(["flock", "-Z", "/t/a.lock", "sh"]), null);
  assert.equal(flockLockFile(["sh", "-c", "flock /t/a.lock true"]), null);
  assert.equal(flockLockFile(["notflock", "/t/a.lock"]), null);
  assert.equal(flockLockFile(null), null);
});

test("a waiter on the same path is not a holder: it isn't killed, and acquires the lock once the holder is gone", async (t) => {
  const path = join(dirFor(), "waited.lock");
  const lock = await lockFile(path);
  t.after(() => lock.release());
  const waiter = spawn("flock", [path, "true"], { stdio: "ignore" });
  const exited = new Promise((r) => waiter.once("exit", (code, signal) => r({ code, signal })));
  t.after(() => { try { waiter.kill("SIGKILL"); } catch { /* gone */ } });
  assert.ok(await until(() => flocksNaming(path).length === 2), "the waiter started");
  const pids = killHolderNow(path);
  assert.equal(pids.length, 2, "the holding flock and its helper only");
  assert.ok(!pids.includes(String(waiter.pid)), "not the waiter");
  assert.deepEqual(await exited, { code: 0, signal: null }, "the waiter acquired the lock and exited normally");
});

test("only the flock of this lock: a flock of this process on another lock, whose command merely names the path, and a second lock of this process are untouched", async (t) => {
  const dir = dirFor();
  const path = join(dir, "target.lock"), other = join(dir, "other.lock"), second = join(dir, "second.lock");
  const lock = await lockFile(path);
  const lock2 = await lockFile(second);
  t.after(() => { lock.release(); lock2.release(); });
  // (a direct child holding `other`, the target path only an argument of the command it runs; its own process group)
  const mentions = spawn("flock", [other, "sh", "-c", 'sleep 30 # "$1"', "sh", path], { detached: true, stdio: "ignore" });
  t.after(() => { try { process.kill(-mentions.pid, "SIGKILL"); } catch { /* gone */ } });
  assert.ok(await until(() => hasChild(String(mentions.pid))), "the other flock holds its lock (its command has started)");
  const secondHolders = holderPids(second);
  assert.equal(secondHolders.length, 2);
  const pids = killHolderNow(path);
  assert.ok(!pids.includes(String(mentions.pid)), "not the flock of the other lock");
  assert.equal(alive(String(mentions.pid)), true);
  await assert.rejects(lockFile(other, { waitMs: 0 }), (e) => e.code === "in_progress", "the other lock is still held");
  assert.ok(secondHolders.every(alive), "the second lock's holders are alive");
  assert.equal(lock2.held(), true);
});

test("lockPathOk under an unusual TMPDIR: a root spelled with a trailing /. still admits its normalized paths, a root of / admits the paths under it, and a relative TMPDIR admits no relative path", (t) => {
  const was = process.env.TMPDIR;
  t.after(() => { if (was === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = was; });
  const root = tmpdir();
  process.env.TMPDIR = `${root}/.`;
  assert.equal(lockPathOk(join(root, "sb-x", "a.lock")), true, "the normalized path under the aliased root");
  assert.equal(lockPathOk(`${root}/./sb-x/a.lock`), false, "the unnormalized spelling");
  process.env.TMPDIR = "/";
  assert.equal(lockPathOk("/sb-x/a.lock"), true, "a path under a root of /");
  assert.equal(lockPathOk("/"), false, "the root itself");
  process.env.TMPDIR = "reltmp";
  assert.equal(lockPathOk("reltmp/sb-x/a.lock"), false, "a relative path under a relative TMPDIR");
  assert.equal(lockPathOk("reltmp"), false);
});

test("an unlocking flock of the same path (-u: it holds nothing, and runs its command at once) is never a target", async (t) => {
  const path = join(dirFor(), "unlock.lock");
  const lock = await lockFile(path);
  t.after(() => lock.release());
  const unlocker = spawn("flock", ["-u", path, "sh", "-c", "sleep 30"], { detached: true, stdio: "ignore" });
  t.after(() => { try { process.kill(-unlocker.pid, "SIGKILL"); } catch { /* gone */ } });
  assert.ok(await until(() => hasChild(String(unlocker.pid))), "the unlocking flock runs its command");
  const pids = killHolderNow(path);
  assert.equal(pids.length, 2, "the holding flock and its helper only");
  assert.ok(!pids.includes(String(unlocker.pid)));
  assert.equal(alive(String(unlocker.pid)), true, "the unlocking flock is alive");
});

test("killHolder signals only this process's flock, never its helper, even when the helper is itself a flock of the same path", async (t) => {
  const path = join(dirFor(), "nested.lock");
  // (shared, so the inner flock takes the lock too and runs its command; its own process group for the cleanup)
  const outer = spawn("flock", ["-s", path, "flock", "-s", path, "sh", "-c", "sleep 30"], { detached: true, stdio: "ignore" });
  t.after(() => { try { process.kill(-outer.pid, "SIGKILL"); } catch { /* gone */ } });
  const inner = () => readdirSync("/proc").find((p) => /^[0-9]+$/.test(p) && (() => {
    try { const st = readFileSync(`/proc/${p}/stat`, "utf8"); return st.slice(st.lastIndexOf(")") + 2).split(" ")[1] === String(outer.pid); } catch { return false; }
  })());
  assert.ok(await until(() => inner() && hasChild(inner())), "the inner flock holds the lock and runs its command");
  const innerPid = inner();
  assert.deepEqual(killHolder(path), [String(outer.pid)]);
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 200);
  assert.equal(alive(String(outer.pid)), false, "the outer flock is dead");
  assert.equal(alive(innerPid), true, "the inner flock, its helper, wasn't signalled");
});

test("killHolderNow kills everything under the holding flock, so a helper's own child that inherited the lock can't keep it held: a no-wait lock right after succeeds", async (t) => {
  const path = join(dirFor(), "tree.lock");
  // (the helper starts a background child and waits: the grandchild holds the lock too; its own process group for the cleanup)
  const holder = spawn("flock", [path, "sh", "-c", "sleep 30 & wait"], { detached: true, stdio: "ignore" });
  t.after(() => { try { process.kill(-holder.pid, "SIGKILL"); } catch { /* gone */ } });
  const kids = (pid) => readdirSync("/proc").filter((p) => /^[0-9]+$/.test(p) && (() => {
    try { const st = readFileSync(`/proc/${p}/stat`, "utf8"); return st.slice(st.lastIndexOf(")") + 2).split(" ")[1] === pid; } catch { return false; }
  })());
  assert.ok(await until(() => kids(String(holder.pid)).some((sh) => kids(sh).length > 0)), "the helper's child is running");
  const pids = killHolderNow(path);
  assert.equal(pids.length, 3, "the flock, its helper and the helper's child");
  assert.ok(!pids.some(alive));
  const again = await lockFile(path, { waitMs: 0 });
  await again.release();
});

test("killHolderNow freezes the holder's tree before the kill: a helper starting children as fast as it can loses none of them, and the lock is free on return", async (t) => {
  const path = join(dirFor(), "forking.lock");
  // (the helper keeps starting children that inherit the locked file, one every 10 ms until it is stopped; its own
  //  process group for the cleanup, which ends any child that escaped)
  const holder = spawn("flock", [path, "sh", "-c", "while :; do sleep 30 & sleep 0.01; done"], { detached: true, stdio: "ignore" });
  t.after(() => { try { process.kill(-holder.pid, "SIGKILL"); } catch { /* gone */ } });
  assert.ok(await until(() => holderPids(path).length >= 20), "the helper is starting children");
  const pids = killHolderNow(path);
  assert.ok(pids.length >= 4);
  assert.ok(!pids.some(alive));
  const again = await lockFile(path, { waitMs: 0 });
  await again.release();
});

test("a lock path inside the temporary directory that a symlink leads out of it is refused, for a directory or the file itself", (t) => {
  const was = process.env.TMPDIR;
  t.after(() => { if (was === undefined) delete process.env.TMPDIR; else process.env.TMPDIR = was; });
  const root = dirFor(), outside = dirFor(); // (two siblings: `outside` is outside `root`)
  mkdirSync(join(root, "real"));
  symlinkSync(outside, join(root, "link"));
  writeFileSync(join(outside, "target.lock"), "");
  symlinkSync(join(outside, "target.lock"), join(root, "file.lock"));
  process.env.TMPDIR = root;
  assert.equal(lockPathOk(join(root, "real", "a.lock")), true, "a plain directory inside");
  assert.equal(lockPathOk(join(root, "a.lock")), true);
  assert.equal(lockPathOk(join(root, "link", "a.lock")), false, "through a directory link leading out");
  assert.equal(lockPathOk(join(root, "link", "target.lock")), false, "an existing file through it");
  assert.equal(lockPathOk(join(root, "file.lock")), false, "the lock file itself a link leading out");
  assert.deepEqual(holderPids(join(root, "link", "target.lock")), []);
  // (a dangling link to a file not there yet outside the root: flock would follow it and create that file)
  symlinkSync(join(outside, "not-yet.lock"), join(root, "dangling.lock"));
  assert.equal(lockPathOk(join(root, "dangling.lock")), false, "a dangling link leading out");
});

test("a process that only calls itself flock (its argv[0]) is never a target, even holding the lock on exactly that path", { skip: spawnSync("/usr/bin/python3", ["-c", "0"]).status !== 0 && "no /usr/bin/python3" }, async (t) => {
  const path = join(dirFor(), "impostor.lock");
  // (the lock file is also the script: argv is ["flock", path], and it has a child, as a holding flock has, so only
  //  the executable tells it apart; it really holds the lock)
  writeFileSync(path, "import fcntl, subprocess, sys, time\nf = open(sys.argv[0], 'r')\nfcntl.flock(f, fcntl.LOCK_EX)\nsubprocess.Popen(['sleep', '30'])\nprint('locked', flush=True)\ntime.sleep(30)\n");
  const impostor = spawn("/usr/bin/python3", [path], { argv0: "flock", detached: true, stdio: ["ignore", "pipe", "ignore"] });
  t.after(() => { try { process.kill(-impostor.pid, "SIGKILL"); } catch { /* gone */ } });
  await new Promise((r) => impostor.stdout.once("data", r));
  assert.deepEqual(readFileSync(`/proc/${impostor.pid}/cmdline`, "utf8").split("\0").slice(0, 2), ["flock", path], "it calls itself flock, naming the path");
  await assert.rejects(lockFile(path, { waitMs: 0 }), (e) => e.code === "in_progress", "and really holds the lock");
  assert.deepEqual(holderPids(path), []);
  assert.throws(() => killHolder(path), /a holder of/);
  assert.throws(() => killHolderNow(path), /a holder of/);
  assert.equal(alive(String(impostor.pid)), true, "untouched");
});

test("a real flock whose helper released the lock holds nothing: it isn't a target, and both stay alive", async (t) => {
  const path = join(dirFor(), "released.lock");
  // (the helper unlocks the descriptor it inherited (3), then lives on)
  const holder = spawn("flock", [path, "sh", "-c", "flock -u 3; echo released; sleep 30"], { detached: true, stdio: ["ignore", "pipe", "ignore"] });
  t.after(() => { try { process.kill(-holder.pid, "SIGKILL"); } catch { /* gone */ } });
  await new Promise((r) => holder.stdout.once("data", r));
  assert.ok(hasChild(String(holder.pid)), "its helper is alive");
  const again = await lockFile(path, { waitMs: 0 }); // (the lock is free)
  await again.release();
  assert.deepEqual(holderPids(path), []);
  assert.throws(() => killHolder(path), /a holder of/);
  assert.equal(alive(String(holder.pid)), true);
});

test("only the flock naming exactly this path: a second flock holding the same file through a hard link, whose command merely names this path, is untouched", async (t) => {
  const { linkSync } = await import("node:fs");
  const dir = dirFor();
  const path = join(dir, "a.lock"), other = join(dir, "b.lock");
  writeFileSync(path, "");
  linkSync(path, other); // (one file, two names: both flocks hold the same inode)
  const first = spawn("flock", ["-s", path, "sh", "-c", "sleep 30"], { detached: true, stdio: "ignore" });
  const second = spawn("flock", ["-s", other, "sh", "-c", 'sleep 30 # "$1"', "sh", path], { detached: true, stdio: "ignore" });
  t.after(() => { for (const p of [first, second]) { try { process.kill(-p.pid, "SIGKILL"); } catch { /* gone */ } } });
  assert.ok(await until(() => hasChild(String(first.pid)) && hasChild(String(second.pid))), "both hold the file");
  const pids = killHolderNow(path);
  assert.ok(pids.includes(String(first.pid)));
  assert.ok(!pids.includes(String(second.pid)), "not the flock naming the other name");
  assert.equal(alive(String(second.pid)), true, "it still holds the file");
});
