// A held retry's one-shot save, `sagebrush-agent host --user save` (user-mode.mjs userSaveOnly; plans/held-save-retry.md,
// sagebrush-gpu#280): the host's lock first, containment re-proved, the stop's restored gate (last-stop.json, read
// strictly, failing closed), then the stop's own save with the same inputs, end lines and exits; never saved:null.

import assert from "node:assert/strict";
import * as realFs from "node:fs";
import { chmodSync, existsSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { tmpDir } from "./tmp-dirs.mjs";
import { LAST_STOP_FILE, clearLastStop, readLastStop, recordLastStop, userSaveOnly } from "../lib/fleet/host/user-mode.mjs";
import { markKeyUnproven, sweepUid } from "../lib/fleet/host/user-save.mjs";
import { DEV_AUD } from "../lib/fleet/host/listener.mjs";

const NOW = Date.now();
const KEY_TEXT = Buffer.alloc(32, 5).toString("base64url");
const HOST = "h".repeat(25) + "a";
const SNAP = "a".repeat(64);
const CRED = { v: 1, endpoint: "https://r2.example", bucket: "homes-w", prefix: "p/prj_0123456789abcdefghjk/m/mbr_mnpqrstvwxyz01234567/mch_89abcdefghjkmnpqrstv/", access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };
const STOP = { v: 1, stop: { deadline_at_ms: NOW + 600_000, uploads: 8 } };
const SAVED = { ok: true, value: { snapshot: { id: SNAP, summary: { total_bytes_processed: 5 } }, cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } };
const put = (p, t, mode = 0o600) => { writeFileSync(p, t); chmodSync(p, mode); };

/** A state dir after a failed stop: the stop's gate, a DEV key, and a fresh stop.json + save.json for the retry. */
function setup({ restored = true, key = true, gate = true } = {}) {
  const root = tmpDir("sb-save-only-");
  const s = join(root, "state"), home = join(root, "home"), shm = join(root, "shm");
  for (const d of [s, home, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  if (gate) recordLastStop(s, { restored });
  if (key) put(join(s, "repo.key"), `${KEY_TEXT}\n`);
  put(join(s, "host.json"), JSON.stringify({ dev_repo_key: true }));
  put(join(s, "stop.json"), JSON.stringify(STOP));
  put(join(shm, "save.json"), JSON.stringify(CRED));
  return { s, home, shm };
}

/** userSaveOnly with stand-ins for the lock, the turn groups, the identity and the engine. */
async function run(env, { locked = false, settled = true, state = "PAIRED", answers = [SAVED], sweep, podUid, cfgSweep, held = () => true, lockPid, gateOff: _g } = {}) {
  if (cfgSweep) put(join(env.s, "host.json"), JSON.stringify({ dev_repo_key: true, stop_sweep: true }));
  const lines = [], calls = [], events = [];
  const code = await userSaveOnly(env.s, {
    home: env.home, shm: env.shm, isTmpfs: () => true, out: (l) => lines.push(JSON.parse(l)),
    takeOwnership: async () => { if (locked) throw Object.assign(new Error("held"), { code: "in_progress" }); events.push("lock"); return { held, pid: lockPid, release: async () => { events.push("release"); } }; },
    procs: { settle: () => (settled === "throw" ? (() => { throw new Error("EIO"); })() : settled) },
    // (as identity.mjs answers: PAIRED with a pin and its cert; PAIRING with a pin but no cert yet; others neither)
    classify: async () => (state === "PAIRED" ? { state, pin: { aud: DEV_AUD }, cert: { body: { host: HOST } } } : state === "PAIRING" ? { state, pin: { aud: DEV_AUD } } : { state }),
    run: async (req) => { calls.push(req); return answers[calls.length - 1] ?? answers.at(-1); },
    every: () => 0, clearEvery: () => {}, ...(sweep ? { sweep } : {}), ...(podUid !== undefined ? { podUid } : {}),
  });
  return { code, lines, calls, events };
}

test("a held retry saves as the stop does: exit 0, saved{snapshot} tagged with the host, the inputs taken, the lock released", async () => {
  const env = setup();
  const { code, lines, calls, events } = await run(env);
  assert.equal(code, 0);
  assert.equal(lines.at(-1).saved.snapshot, SNAP);
  assert.deepEqual(calls.map((c) => c.op), ["backup"]);
  assert.deepEqual(calls[0].tags, [`sagebrush.host=${HOST}`]);
  assert.ok(!existsSync(join(env.shm, "save.json")) && !existsSync(join(env.s, "stop.json")), "each input taken once");
  assert.deepEqual(events, ["lock", "release"]);
});

test("the lock first: held by a host or another run, exit 3 with save_failed error reason locked, and nothing else said or touched", async () => {
  const env = setup();
  const { code, lines, calls } = await run(env, { locked: true });
  assert.equal(code, 3);
  assert.deepEqual(lines, [{ v: 1, save_failed: "error", reason: "locked" }], "no saving line before it");
  assert.equal(calls.length, 0);
  assert.ok(existsSync(join(env.shm, "save.json")), "the credential is left for the run that holds the lock");
});

test("containment re-proved: a recorded turn group still live, or an opted-in sweep that can't prove the uid empty, is exit 3 and no save", async () => {
  const env = setup();
  const a = await run(env, { settled: false });
  assert.equal(a.code, 3);
  assert.deepEqual(a.lines.at(-1), { v: 1, containment: "unproven" });
  assert.equal(a.calls.length, 0);
  assert.deepEqual(a.events, ["lock", "release"]);
  const env2 = setup();
  const b = await run(env2, { cfgSweep: true, podUid: process.getuid(), sweep: async () => ({ proven: false }) });
  assert.equal(b.code, 3);
  assert.deepEqual(b.lines.at(-1), { v: 1, containment: "unproven" });
  assert.equal(b.calls.length, 0);
});

test("the stop's gate fails closed: restored false, missing, a link, another mode, malformed or extra keys is save_failed not_restored, exit 4, no engine call", async () => {
  const cases = [
    ["restored false", (s) => recordLastStop(s, { restored: false })],
    ["missing", (s) => clearLastStop(s)],
    ["a link", (s) => { clearLastStop(s); put(join(s, "real.json"), '{"restored":true}'); symlinkSync(join(s, "real.json"), join(s, LAST_STOP_FILE)); }],
    ["0644", (s) => chmodSync(join(s, LAST_STOP_FILE), 0o644)],
    ["malformed", (s) => put(join(s, LAST_STOP_FILE), "{restored:true")],
    ["an extra key", (s) => put(join(s, LAST_STOP_FILE), '{"restored":true,"x":1}')],
    ["a string true", (s) => put(join(s, LAST_STOP_FILE), '{"restored":"true"}')],
    ["too large", (s) => put(join(s, LAST_STOP_FILE), `{"restored":true}${" ".repeat(100)}`)],
  ];
  for (const [what, mess] of cases) {
    const env = setup();
    mess(env.s);
    const { code, lines, calls } = await run(env);
    assert.equal(code, 4, what);
    assert.deepEqual(lines.at(-1), { v: 1, save_failed: "not_restored" }, what);
    assert.equal(calls.length, 0, what);
  }
});

test("never saved:null: no key, or an unpaired host, is save_failed no_key (exit 4); an unreadable key is error", async () => {
  for (const [what, env, state] of [["no key file", setup({ key: false }), "PAIRED"], ["unpaired", setup(), "FRESH"], ["revoked", setup(), "REVOKED"], ["pairing (a pin, no cert)", setup(), "PAIRING"]]) {
    const { code, lines, calls } = await run(env, { state });
    assert.equal(code, 4, what);
    assert.deepEqual(lines.at(-1), { v: 1, save_failed: "no_key" }, what);
    assert.equal(calls.length, 0, what);
  }
  const env = setup();
  put(join(env.s, "repo.key"), "not a key\n");
  const { code, lines } = await run(env);
  assert.equal(code, 4);
  assert.deepEqual(lines.at(-1), { v: 1, save_failed: "error" });
});

test("each retry needs its own credential: a second run with no new save.json is save_failed storage, never the old credential reused", async () => {
  const env = setup();
  assert.equal((await run(env)).code, 0);
  put(join(env.s, "stop.json"), JSON.stringify(STOP));
  const again = await run(env);
  assert.equal(again.code, 4);
  assert.deepEqual(again.lines.at(-1), { v: 1, save_failed: "storage" });
  assert.equal(again.calls.length, 0);
});

test("the gate's file: recordLastStop writes exactly {restored}, 0600, atomically; readLastStop is true only for that; clearLastStop removes it", () => {
  const s = tmpDir("sb-last-stop-");
  assert.equal(readLastStop(s), false);
  recordLastStop(s, { restored: true });
  assert.equal(realFs.readFileSync(join(s, LAST_STOP_FILE), "utf8"), '{"restored":true}');
  assert.equal(realFs.statSync(join(s, LAST_STOP_FILE)).mode & 0o777, 0o600);
  assert.equal(readLastStop(s), true);
  recordLastStop(s, { restored: "yes" });
  assert.equal(readLastStop(s), false, "only a true restored is true");
  assert.deepEqual(realFs.readdirSync(s), [LAST_STOP_FILE], "no temp file left");
  clearLastStop(s);
  assert.equal(existsSync(join(s, LAST_STOP_FILE)), false);
  assert.equal(readLastStop(s, { uid: process.getuid() + 1 }), false);
});

test("the CLI: `host --user save` on a state with no gate says not_restored and exits 4, under the real lock", () => {
  const root = tmpDir("sb-save-only-cli-");
  const bin = fileURLToPath(new URL("../bin/sagebrush-agent.mjs", import.meta.url));
  const r = spawnSync(process.execPath, [bin, "host", "--user", "save"], { env: { PATH: process.env.PATH, HOME: join(root, "home"), XDG_STATE_HOME: join(root, "xdg") }, encoding: "utf8", timeout: 30_000 });
  assert.equal(r.status, 4, r.stderr);
  assert.deepEqual(r.stderr.trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)).at(-1), { v: 1, save_failed: "not_restored" });
});

test("user mode: a host's start clears the last gate, and its recordStop writes the gate the save-only run reads", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const s = tmpDir("sb-save-only-deps-");
  recordLastStop(s, { restored: true }); // (an earlier run's)
  const d = await userDeps(s, { terminated: new Promise(() => {}), out: () => {}, listen: [] });
  assert.equal(existsSync(join(s, LAST_STOP_FILE)), true, "not cleared before the host holds its lock");
  d.clearStop();
  assert.equal(existsSync(join(s, LAST_STOP_FILE)), false, "the host's clearStop (under its lock) removes it");
  d.recordStop({ restored: true });
  assert.equal(readLastStop(s), true);
  d.recordStop({ restored: false });
  assert.equal(readLastStop(s), false);
});

test("once the lock is held, the run's inputs are taken on every path: a refusal (containment, the gate, a throw) leaves no save.json or stop.json", async () => {
  for (const [what, opts, mess] of [
    ["containment unproven", { settled: false }, () => {}],
    ["not restored", {}, (e) => recordLastStop(e.s, { restored: false })],
    ["an early throw", { settled: "throw" }, () => {}],
  ]) {
    const env = setup();
    mess(env);
    const r = await run(env, opts);
    assert.ok(r.code !== 0, what);
    assert.equal(r.calls.length, 0, what);
    assert.ok(!existsSync(join(env.shm, "save.json")), `${what}: the credential is taken`);
    assert.ok(!existsSync(join(env.s, "stop.json")), `${what}: the stop file is taken`);
    assert.deepEqual(r.events, ["lock", "release"], what);
  }
  // (a handoff directory that isn't private is never touched, even here)
  const env = setup();
  chmodSync(env.shm, 0o755);
  await run(env, { settled: false });
  assert.ok(existsSync(join(env.shm, "save.json")), "not ours to take from");
});

test("an early throw still ends with one end line: save_failed error, exit 4", async () => {
  const env = setup();
  const r = await run(env, { settled: "throw" });
  assert.equal(r.code, 4);
  assert.deepEqual(r.lines, [{ v: 1, save_failed: "error" }]);
});

test("the sweep spares the lock's helper; a lock lost anyway is exit 3, lock_lost, and no save (another run could hold it now)", async () => {
  const env = setup();
  let spared = null;
  const r = await run(env, { cfgSweep: true, podUid: process.getuid(), lockPid: 4242, sweep: async ({ spare }) => { spared = spare; return { proven: true }; }, held: () => false });
  assert.deepEqual(spared, [4242], "the helper's pid handed to the sweep");
  assert.equal(r.code, 3);
  assert.deepEqual(r.lines.at(-1), { v: 1, save_failed: "error", reason: "lock_lost" });
  assert.equal(r.calls.length, 0);
  // (a run that lost its lock takes nothing: the files there may be a successor's, who holds the lock now)
  assert.ok(existsSync(join(env.shm, "save.json")) && existsSync(join(env.s, "stop.json")), "the successor's inputs are left");
});

test("sweepUid spares the given pids and their children (the lock's flock and its cat), and still kills the rest", async () => {
  const me = process.getuid();
  // (init 1 -> host 10 (self) -> flock 20 -> cat 21; a member's 30 and its child 31)
  let procs = [
    { pid: 1, ppid: 0, uid: 0 }, { pid: 10, ppid: 1, uid: me }, { pid: 20, ppid: 10, uid: me }, { pid: 21, ppid: 20, uid: me },
    { pid: 30, ppid: 1, uid: me }, { pid: 31, ppid: 30, uid: me },
  ];
  const killed = [];
  const r = await sweepUid({ uid: me, self: 10, spare: [20], list: () => procs, kill: (pid) => { killed.push(pid); procs = procs.filter((p) => p.pid !== pid); }, sleep: async () => {} });
  assert.equal(r.proven, true);
  assert.deepEqual(killed.sort(), [30, 31]);
  // (without the spare, the helper goes too)
  procs = [{ pid: 1, ppid: 0, uid: 0 }, { pid: 10, ppid: 1, uid: me }, { pid: 20, ppid: 10, uid: me }, { pid: 21, ppid: 20, uid: me }];
  const k2 = [];
  await sweepUid({ uid: me, self: 10, list: () => procs, kill: (pid) => { k2.push(pid); procs = procs.filter((p) => p.pid !== pid); }, sleep: async () => {} });
  assert.deepEqual(k2.sort(), [20, 21]);
});

test("K3 in a save-only run: an unproven key whose repository won't open is repo_key_unproven, exit 4, and never an init", async () => {
  const env = setup();
  markKeyUnproven(env.s, new Uint8Array(Buffer.from(KEY_TEXT, "base64url")));
  for (const code of ["open_failed", "repository_missing"]) {
    const e = setup();
    markKeyUnproven(e.s, new Uint8Array(Buffer.from(KEY_TEXT, "base64url")));
    const r = await run(e, { answers: [{ ok: false, code }] });
    assert.equal(r.code, 4, code);
    assert.deepEqual(r.lines.at(-1), { v: 1, save_failed: "repo_key_unproven" }, code);
    assert.deepEqual(r.calls.map((c) => c.op), ["backup"], `${code}: no init`);
  }
});

test("the stop path too: a stop whose lock was lost during its sweep doesn't save (exit 3, lock_lost); the helper's pid is spared", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const env = setup();
  put(join(env.s, "host.json"), JSON.stringify({ dev_repo_key: true, stop_sweep: true }));
  let spared = null, engine = 0;
  const out = [];
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: (l) => out.push(JSON.parse(l)), listen: [], shm: env.shm, home: env.home, isTmpfs: () => true,
    podUid: process.getuid(), sweep: async ({ spare }) => { spared = spare; return { proven: true }; }, backupBin: "/nonexistent" });
  const r = await d.stopSave({ pin: { aud: DEV_AUD }, host: HOST, restored: true, lock: { pid: 777, held: () => false, release: async () => {} } });
  assert.equal(r.code, 3);
  assert.deepEqual(out.at(-1), { v: 1, save_failed: "error", reason: "lock_lost" });
  assert.deepEqual(spared, [777]);
  assert.equal(engine, 0);
});

test("the lock names its helper: lock.pid is the live flock holding it, for the sweep to spare", async () => {
  const { lockFile } = await import("../lib/fleet/host/store.mjs");
  const dir = tmpDir("sb-save-only-lock-");
  const lock = await lockFile(join(dir, "l"));
  try {
    assert.ok(Number.isSafeInteger(lock.pid) && lock.pid > 1);
    assert.equal(realFs.readFileSync(`/proc/${lock.pid}/comm`, "utf8").trim(), "flock");
    assert.equal(lock.held(), true);
  } finally { await lock.release(); }
});

test("containment comes first: an opted-in sweep that doesn't prove the uid empty (unproven, or refused for this uid) is exit 3, even with no gate", async () => {
  for (const [what, opts] of [
    ["unproven, no gate", { cfgSweep: true, podUid: process.getuid(), sweep: async () => ({ proven: false }), gateOff: true }],
    ["refused for this uid", { cfgSweep: true, podUid: process.getuid() + 1, sweep: async () => ({ proven: true }) }],
  ]) {
    const env = setup({ gate: !opts.gateOff });
    const r = await run(env, opts);
    assert.equal(r.code, 3, what);
    assert.deepEqual(r.lines.at(-1), { v: 1, containment: "unproven" }, what);
    assert.equal(r.calls.length, 0, what);
  }
});

test("a turn-group record that's there but can't be read, or isn't a list, is unproven containment, never 'no turns'", async () => {
  const { groupsRecordReadable } = await import("../lib/fleet/host/user-mode.mjs");
  for (const [what, mess] of [
    ["malformed", (run) => put(join(run, "groups.json"), "[{")],
    ["not a list", (run) => put(join(run, "groups.json"), '{"pgid":5}')],
    ["unreadable (a directory)", (run) => mkdirSync(join(run, "groups.json"))],
  ]) {
    const env = setup();
    const runDir = join(env.s, "run");
    mkdirSync(runDir, { recursive: true });
    mess(runDir);
    assert.equal(groupsRecordReadable(runDir), false, what);
    const lines = [], calls = [];
    const code = await userSaveOnly(env.s, { home: env.home, shm: env.shm, isTmpfs: () => true, out: (l) => lines.push(JSON.parse(l)),
      takeOwnership: async () => ({ held: () => true, release: async () => {} }), run: async (req) => { calls.push(req); return SAVED; }, every: () => 0, clearEvery: () => {} });
    assert.equal(code, 3, what);
    assert.deepEqual(lines.at(-1), { v: 1, containment: "unproven" }, what);
    assert.equal(calls.length, 0, what);
  }
  const ok = tmpDir("sb-groups-ok-");
  assert.equal(groupsRecordReadable(ok), true, "no record: no turn ran");
  put(join(ok, "groups.json"), "[]");
  assert.equal(groupsRecordReadable(ok), true);
});

test("the gate is written 0600 whatever the umask, and read as exactly the writer's bytes at mode 0600", () => {
  const s = tmpDir("sb-gate-umask-");
  const old = process.umask(0o277);
  try { recordLastStop(s, { restored: true }); } finally { process.umask(old); }
  assert.equal(realFs.statSync(join(s, LAST_STOP_FILE)).mode & 0o777, 0o600);
  assert.equal(readLastStop(s), true);
  for (const [what, mode] of [["0400", 0o400], ["0700", 0o700]]) {
    chmodSync(join(s, LAST_STOP_FILE), mode);
    assert.equal(readLastStop(s), false, what);
  }
  chmodSync(join(s, LAST_STOP_FILE), 0o600);
  for (const [what, text] of [["duplicate keys", '{"restored":false,"restored":true}'], ["spaces", '{ "restored": true }'], ["a newline", '{"restored":true}\n']]) {
    put(join(s, LAST_STOP_FILE), text);
    assert.equal(readLastStop(s), false, what);
  }
  // (a file that grows while it's read: the read takes one byte past the length and refuses)
  put(join(s, LAST_STOP_FILE), '{"restored":true}');
  const fsx = { ...realFs, readSync: (fd, buf, off, len, pos) => { const n = realFs.readSync(fd, buf, off, len, pos); if (pos + n >= 17 && off + n < buf.length) { buf[off + n] = 0x20; return n + 1; } return n; } };
  assert.equal(readLastStop(s, { fsx }), false, "grew while read");
});
