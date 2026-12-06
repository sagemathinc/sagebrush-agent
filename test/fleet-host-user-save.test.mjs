// The user-mode host's stop-and-save (lib/fleet/host/user-save.mjs; plans/host-stop-save-protocol.md): the stop file,
// the save credential, the repository key's DEV-only source, the engine's request, the one end line, and nothing of
// the credential left behind.

import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpDir } from "./tmp-dirs.mjs";
import { join } from "node:path";
import { EventEmitter } from "node:events";
import { test } from "./host-linux-only.mjs";
import { DEFAULT_STOP_MS, HOME_EXCLUDE_BYTES, SAVE_PROGRESS_MS, failWord, parseCredential, parseStop, procList, stopSave, sweepUid } from "../lib/fleet/host/user-save.mjs";
import { HOST_JSON_EXTRA, POD_UID, stopSweep, untilSigtermKept, userDeps, userStopSave } from "../lib/fleet/host/user-mode.mjs";
import { MAX_REQUEST, checkRequest, userBackupBinary } from "../lib/fleet/host/backup-binary.mjs";
import { DEV_AUD } from "../lib/fleet/host/listener.mjs";

const NOW = 1_800_000_000_000;
// (a repository key: 32 bytes; a DEV repo.key holds it as its rustic password, base64url)
const KEY_TEXT = Buffer.alloc(32, 5).toString("base64url");
const ID = "a".repeat(64), TREE = "b".repeat(64);
const snap = (id = ID) => ({ id, time: "t", tree: TREE, host: "sagebrush-host", paths: ["/h"], tags: [], summary: { files_new: 1, files_changed: 0, files_unmodified: 0, total_files_processed: 1, total_bytes_processed: 1234, data_added_packed: 99 } });
const CRED = { v: 1, endpoint: "https://r2.example", bucket: "homes-w", prefix: "p/prj_0123456789abcdefghjk/m/mbr_mnpqrstvwxyz01234567/mch_89abcdefghjkmnpqrstv/", access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };

/** A state dir, a home, a tmpfs stand-in, and the files a stop finds; `o`: { stop, cred, key, mode (the credential's) }. */
function setup(o = {}) {
  const root = tmpDir("sb-user-save-");
  const s = join(root, "state"), home = join(root, "home"), shm = join(root, "shm");
  for (const d of [s, home, shm]) mkdirSync(d, { mode: 0o700 });
  const put = (p, t, mode = 0o600) => { writeFileSync(p, t); chmodSync(p, mode); };
  if (o.stop !== undefined) put(join(s, "stop.json"), typeof o.stop === "string" ? o.stop : JSON.stringify(o.stop));
  if (o.cred !== undefined) put(join(shm, "save.json"), typeof o.cred === "string" ? o.cred : JSON.stringify(o.cred), o.mode ?? 0o600);
  if (o.key !== null) { writeFileSync(join(s, "repo.key"), `${o.key ?? KEY_TEXT}\n`); chmodSync(join(s, "repo.key"), 0o600); }
  return { s, home, shm };
}

/** stopSave with an engine stand-in: `answers` (per call) and what each call saw (its request, and its files). */
const HOST = "h".repeat(25) + "a";
async function save(env, { answers = [{ ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 99, uploads_peak: 3 } }], pin = { aud: DEV_AUD }, devRepoKey = true, progress = [], host = HOST } = {}) {
  const lines = [], calls = [], ticks = [];
  const r = await stopSave({
    s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin, host, devRepoKey, isTmpfs: () => true,
    say: (x) => lines.push(x), now: () => NOW,
    every: (fn, ms) => { ticks.push({ fn, ms }); return ticks.length; }, clearEvery: () => {},
    run: async (req, { ctx, ms, onProgress }) => {
      const files = {
        dest: JSON.parse(readFileSync(join(ctx.state, "dest.json"), "utf8")),
        key: readFileSync(join(ctx.state, "host.key"), "utf8"),
        secret: JSON.parse(readFileSync(join(ctx.secrets, "dest"), "utf8")),
      };
      calls.push({ req, ms, ctx, files });
      for (const n of progress) onProgress(n);
      for (const t of ticks) t.fn();
      return answers[calls.length - 1] ?? answers[answers.length - 1];
    },
  });
  return { r, lines, calls, ticks };
}
const STOP = { v: 1, stop: { deadline_at_ms: NOW + 600_000, uploads: 8 } };

test("a stop with its file, a credential and a key: one backup of the home, said as saved, and every input deleted", async () => {
  const env = setup({ stop: STOP, cred: CRED });
  const { r, lines, calls, ticks } = await save(env, { progress: [10, 20] });
  assert.equal(r.code, 0);
  assert.deepEqual(lines.at(-1), { saved: { snapshot: ID, bytes: 1234, uploaded_bytes: 99, uploads_peak: 3 } });
  assert.equal(calls.length, 1);
  const { req, files, ms } = calls[0];
  assert.deepEqual(req.sources, [env.home]);
  assert.equal(req.excludes, undefined, "the state directory and cache are outside this home: nothing to exclude");
  assert.equal(req.uploads, 8);
  // (each snapshot names the host that wrote it, so a restore can tell whose save it is)
  assert.deepEqual(req.tags, [`sagebrush.host=${HOST}`]);
  // (the engine ends 5 s before the stop's deadline; the call's own bound a little after that)
  assert.equal(req.deadline_ms, 600_000 - 5000);
  assert.ok(ms > req.deadline_ms && ms < 600_000);
  assert.deepEqual(files.dest, { type: "s3", endpoint: CRED.endpoint, bucket: CRED.bucket, prefix: CRED.prefix.slice(0, -1), region: "auto", credential: { secret: "dest" } });
  assert.deepEqual(files.secret, { access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st" });
  assert.equal(files.key, `${KEY_TEXT}\n`);
  // (progress every 5 s, from the engine's count)
  assert.equal(ticks[0].ms, SAVE_PROGRESS_MS);
  assert.deepEqual(lines.filter((l) => l.saving), [{ saving: { done_bytes: 20, total_bytes: null } }]);
  // (the stop file and the credential are gone, and so is the engine's tmpfs directory: nothing of the credential is left)
  assert.ok(!existsSync(join(env.s, "stop.json")) && !existsSync(join(env.shm, "save.json")));
  assert.deepEqual(readdirSync(env.shm), []);
  assert.ok(!existsSync(calls[0].ctx.state));
});

test("no stop file: the save runs to the default hour, and the end line says stop_file missing", async () => {
  const env = setup({ cred: { ...CRED, expires_at: NOW + 7_200_000 } });
  const { r, lines, calls } = await save(env);
  assert.equal(r.code, 0);
  assert.equal(calls[0].req.deadline_ms, DEFAULT_STOP_MS - 5000);
  assert.equal(calls[0].req.uploads, 16);
  assert.equal(lines.at(-1).stop_file, "missing");
  assert.ok(lines.at(-1).saved);
});

test("an invalid stop file still saves, under the defaults, and says stop_file invalid", async () => {
  for (const bad of ["not json", JSON.stringify({ v: 1, stop: { deadline_at_ms: NOW, uploads: 99 } }), JSON.stringify({ v: 1, stop: { deadline_at_ms: NOW, extra: 1 } })]) {
    const env = setup({ stop: bad, cred: CRED });
    const { r, lines, calls } = await save(env);
    assert.equal(r.code, 0);
    assert.equal(lines.at(-1).stop_file, "invalid", bad);
    assert.equal(calls[0].req.uploads, 16);
    assert.ok(!existsSync(join(env.s, "stop.json")), "deleted even when invalid");
  }
});

test("saved:null only without a key: unpaired, no dev key, or a PROD-audience host (which never reads repo.key)", async () => {
  for (const [name, opts, warning] of [["unpaired", { pin: null }, null], ["dev key off", { devRepoKey: false }, null],
    ["prod audience", { pin: { aud: "https://sagebrush.space" } }, "dev_repo_key_refused"]]) {
    const env = setup({ stop: STOP, cred: CRED });
    const { r, lines, calls } = await save(env, opts);
    assert.equal(r.code, 0, name);
    assert.deepEqual(lines.at(-1), { saved: null }, name);
    assert.equal(calls.length, 0, name);
    if (warning) assert.deepEqual(lines[0], { warning }, name);
    // (the stop file and the credential are taken and deleted either way)
    assert.ok(!existsSync(join(env.s, "stop.json")) && !existsSync(join(env.shm, "save.json")), name);
  }
  const env = setup({ stop: STOP, cred: CRED, key: null });
  assert.deepEqual((await save(env)).lines.at(-1), { saved: null }, "no repo.key file");
});

test("with a key, a missing, malformed, expired or not-private credential is save_failed storage (exit 4), never saved:null", async () => {
  const cases = [["missing", {}], ["malformed", { cred: "{" }], ["extra key", { cred: { ...CRED, region: "auto" } }],
    ["expired", { cred: { ...CRED, expires_at: NOW + 10_000 } }], ["group-readable", { cred: CRED, mode: 0o640 }]];
  for (const [name, o] of cases) {
    const env = setup({ stop: STOP, ...o });
    const { r, lines, calls } = await save(env);
    assert.equal(r.code, 4, name);
    assert.deepEqual(lines.at(-1), { save_failed: "storage" }, name);
    assert.equal(calls.length, 0, name);
  }
});

test("the credential's expiry bounds the save: 30 s before it, when that comes before the stop's deadline", async () => {
  const env = setup({ stop: STOP, cred: { ...CRED, expires_at: new Date(NOW + 120_000).toISOString() } });
  const { calls } = await save(env);
  assert.equal(calls[0].req.deadline_ms, 120_000 - 30_000);
});

test("a repository's first save: missing, then init, then the backup; a fresh home after restored:null saves too", async () => {
  const env = setup({ stop: STOP, cred: CRED });
  const ok = { ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 5, uploads_peak: 1 } };
  const { r, lines, calls } = await save(env, { answers: [{ ok: false, code: "repository_missing" }, { ok: true, value: { initialized: true } }, ok] });
  assert.equal(r.code, 0);
  assert.deepEqual(calls.map((c) => c.req.op), ["backup", "init", "backup"]);
  assert.equal(lines.at(-1).saved.snapshot, ID);
});

test("an engine failure is save_failed with the protocol's word, exit 4", async () => {
  for (const [code, word] of [["quota_exceeded", "over_quota"], ["destination_unavailable", "storage"], ["open_failed", "storage"], ["backup_failed", "error"], ["timed_out", "error"]]) {
    const env = setup({ stop: STOP, cred: CRED });
    const { r, lines } = await save(env, { answers: [{ ok: false, code }] });
    assert.equal(r.code, 4, code);
    assert.deepEqual(lines.at(-1), { save_failed: word }, code);
    assert.deepEqual(readdirSync(env.shm), [], `${code}: the engine's directory is removed on failure too`);
  }
  assert.equal(failWord("init_failed"), "storage");
});

test("parseStop and parseCredential: exact shapes only", () => {
  assert.deepEqual(parseStop(JSON.stringify({ v: 1, stop: { deadline_at_ms: 5, uploads: 32, inflight_mib: 64 } })), { deadline_at_ms: 5, uploads: 32, inflight_mib: 64 });
  for (const bad of [{ v: 2, stop: { deadline_at_ms: 5 } }, { v: 1, stop: { uploads: 4 } }, { v: 1, stop: { deadline_at_ms: 5, inflight_mib: 2000 } }, { v: 1, stop: null }]) {
    assert.equal(parseStop(JSON.stringify(bad)), null, JSON.stringify(bad));
  }
  assert.equal(parseCredential(JSON.stringify({ ...CRED, endpoint: "http://plain" })), null);
  assert.equal(parseCredential(JSON.stringify({ ...CRED, session_token: "has space" })), null);
  assert.equal(parseCredential(JSON.stringify({ ...CRED, expires_at: "never" })), null);
  assert.equal(parseCredential(JSON.stringify(CRED)).expires_at_ms, CRED.expires_at);
});

test("SIGTERM: the first resolves the stop; a second during the save is caught (a listener stays), not the default death", async () => {
  const proc = new EventEmitter();
  let resolved = 0;
  untilSigtermKept(proc).then(() => { resolved++; });
  proc.emit("SIGTERM");
  await new Promise((r) => setImmediate(r));
  assert.equal(resolved, 1);
  assert.equal(proc.listenerCount("SIGTERM"), 1, "still listening: a second SIGTERM can't kill the save");
  proc.emit("SIGTERM");
  await new Promise((r) => setImmediate(r));
  assert.equal(resolved, 1);
});

test("end to end through the engine runner: the engine sees its three directories, the files, and an empty environment", async () => {
  const env = setup({ stop: { v: 1, stop: { deadline_at_ms: Date.now() + 600_000 } }, cred: { ...CRED, expires_at: Date.now() + 3_600_000 } });
  const dir = tmpDir("sb-user-save-bin-");
  const bin = join(dir, "sagebrush-agent-backup");
  // (a stand-in engine: it records what it was given, reports progress, and answers one backup)
  writeFileSync(bin, `#!${process.execPath}
const fs = require("node:fs"), path = require("node:path");
const req = JSON.parse(fs.readFileSync(0, "utf8"));
const a = process.argv.slice(2), at = (k) => a[a.indexOf(k) + 1];
fs.writeFileSync(${JSON.stringify(join(dir, "seen.json"))}, JSON.stringify({ req, argv: a, env: Object.keys(process.env).filter((k) => !k.startsWith("NODE_") && !["PWD", "SHLVL", "_"].includes(k)),
  dest: JSON.parse(fs.readFileSync(path.join(at("--state"), "dest.json"), "utf8")), key: fs.readFileSync(path.join(at("--state"), "host.key"), "utf8"),
  secret: JSON.parse(fs.readFileSync(path.join(at("--secrets"), "dest"), "utf8")) }));
fs.writeSync(2, '{"v":1,"progress":{"done_bytes":4096}}\\n');
process.stdout.write(JSON.stringify({ ok: true, snapshot: ${JSON.stringify(snap())}, cache_full: false, uploaded_bytes: 4096, uploads_peak: 1 }) + "\\n");
`);
  chmodSync(bin, 0o755);
  const lines = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, isTmpfs: () => true,
    say: (x) => lines.push(x), every: (fn, ms) => setInterval(fn, ms), clearEvery: (t) => clearInterval(t), run: userBackupBinary("/nonexistent", { bin }) });
  assert.equal(r.code, 0);
  assert.deepEqual(lines.at(-1), { saved: { snapshot: ID, bytes: 1234, uploaded_bytes: 4096, uploads_peak: 1 } });
  const seen = JSON.parse(readFileSync(join(dir, "seen.json"), "utf8"));
  assert.equal(seen.req.op, "backup");
  assert.deepEqual(seen.argv.filter((x, i) => i % 2 === 0), ["--state", "--secrets", "--cache", "--parent-pid"]);
  assert.ok(seen.argv[1].startsWith(`${env.shm}/save-`) && seen.argv[3].startsWith(`${env.shm}/save-`), "the engine's state and secrets are on the tmpfs");
  assert.deepEqual(seen.env, [], "nothing of the credential in the engine's environment");
  assert.equal(seen.secret.session_token, "TOKEN-st");
  assert.equal(seen.key, `${KEY_TEXT}\n`);
  assert.deepEqual(readdirSync(env.shm), [], "the engine's tmpfs directory is gone after");
});

// ---- the stop's sweep (pod plan N2): opt-in, the pod's uid only, never by default

test("the sweep is never made by default: no host.json flag, and a real user-mode host's stop doesn't call it", async () => {
  const lines = [];
  let called = 0;
  const sweep = async () => { called++; return { proven: true }; };
  assert.equal(await stopSweep({ cfg: {}, uid: POD_UID, sweep, say: (x) => lines.push(x) }), "off");
  assert.equal(await stopSweep({ cfg: { stop_sweep: false }, uid: POD_UID, sweep, say: (x) => lines.push(x) }), "off");
  assert.equal(called, 0);
  assert.deepEqual(lines, []);
  // (and through the host's own wiring: a state directory without the flag, a stop's save, no sweep)
  const env = setup({ stop: STOP, cred: CRED, key: null });
  const out = [];
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: (l) => out.push(JSON.parse(l)), listen: [], shm: env.shm, home: env.home, sweep });
  const r = await d.stopSave({ pin: null });
  assert.equal(r.code, 0);
  assert.equal(called, 0, "no sweep without the flag");
  assert.deepEqual(out.at(-1), { v: 1, saved: null });
});

test("the sweep with the flag: refused as root or as any uid but the pod's; made as the pod's uid", async () => {
  for (const uid of [0, 1001, process.getuid() === POD_UID ? 4242 : process.getuid()]) {
    const lines = [];
    let called = 0;
    const r = await stopSweep({ cfg: { stop_sweep: true }, uid, sweep: async () => { called++; return { proven: true }; }, say: (x) => lines.push(x) });
    assert.equal(r, "refused", `uid ${uid}`);
    assert.equal(called, 0, `uid ${uid}`);
    assert.deepEqual(lines, [{ warning: "sweep_refused" }]);
  }
  const lines = [];
  assert.equal(await stopSweep({ cfg: { stop_sweep: true }, uid: POD_UID, sweep: async ({ uid }) => ({ proven: uid === POD_UID }), say: (x) => lines.push(x) }), "proven");
  assert.deepEqual(lines, []);
  assert.equal(await stopSweep({ cfg: { stop_sweep: true }, uid: POD_UID, sweep: async () => ({ proven: false }), say: (x) => lines.push(x) }), "unproven");
  assert.deepEqual(lines, [{ warning: "sweep_unproven" }]);
});

test("sweepUid: kills only the uid's other processes, spares itself, its ancestors and zombies, and proves none left", async () => {
  // (pid 10 the agent (root), 20 a shell of the member that started the host, 30 the host, 40 an ssh session, 41 its
  //  child, 50 a nohup job, 60 another user's, 70 a zombie of the member)
  let procs = [
    { pid: 10, ppid: 1, uid: 0 }, { pid: 20, ppid: 10, uid: 1000 }, { pid: 30, ppid: 20, uid: 1000 }, { pid: 40, ppid: 1, uid: 1000 },
    { pid: 41, ppid: 40, uid: 1000 }, { pid: 50, ppid: 1, uid: 1000 }, { pid: 60, ppid: 1, uid: 1001 }, { pid: 70, ppid: 1, uid: 1000, zombie: true },
  ];
  const killed = [];
  const r = await sweepUid({ uid: 1000, self: 30, list: () => procs, kill: (pid) => { killed.push(pid); procs = procs.filter((p) => p.pid !== pid); }, sleep: async () => {} });
  assert.deepEqual(r, { proven: true, killed: 3 });
  assert.deepEqual(killed.sort(), [40, 41, 50]);
  // (a process that won't go: unproven at the bound, never a hang)
  let t = 0;
  const stuck = await sweepUid({ uid: 1000, self: 30, list: () => [{ pid: 30, ppid: 1, uid: 1000 }, { pid: 99, ppid: 1, uid: 1000 }], kill: () => {}, sleep: async () => {}, now: () => (t += 1000), ms: 5000 });
  assert.equal(stuck.proven, false);
});

test("procList reads uid, ppid and zombie state from a /proc stand-in, skipping what doesn't read", () => {
  const root = tmpDir("sb-user-save-proc-");
  const put = (pid, status) => { mkdirSync(join(root, String(pid))); if (status) writeFileSync(join(root, String(pid), "status"), status); };
  put(5, "Name:\tsh\nState:\tS (sleeping)\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n");
  put(6, "Name:\tz\nState:\tZ (zombie)\nPPid:\t5\nUid:\t1000\t1000\t1000\t1000\n");
  put(7, null);
  mkdirSync(join(root, "self"));
  assert.deepEqual(procList({ root }).sort((a, b) => a.pid - b.pid), [{ pid: 5, ppid: 1, uids: [1000, 1000, 1000, 1000], zombie: false }, { pid: 6, ppid: 5, uids: [1000, 1000, 1000, 1000], zombie: true }]);
  assert.throws(() => procList({ root: join(root, "missing") }), "an unreadable process table throws: nothing is proven from it");
});

test("a snapshot is tagged with the writing host's id only when that id is a valid one", async () => {
  for (const host of [null, "not-an-id", "A".repeat(26)]) {
    const env = setup({ stop: STOP, cred: CRED });
    const { calls } = await save(env, { host });
    assert.equal(calls[0].req.tags, undefined, String(host));
  }
});

// ---- round 1's findings: each input and path the save could trust wrongly

test("a FIFO in place of stop.json, save.json or repo.key never blocks the stop: each is refused and the stop ends", async () => {
  for (const which of ["stop", "cred", "key"]) {
    const env = setup({ stop: STOP, cred: CRED, key: which === "key" ? null : undefined });
    const fifo = { stop: join(env.s, "stop.json"), cred: join(env.shm, "save.json"), key: join(env.s, "repo.key") }[which];
    spawnSync("rm", ["-f", fifo]);
    assert.equal(spawnSync("mkfifo", ["-m", "600", fifo]).status, 0);
    const t0 = Date.now();
    const { r, lines } = await save(env);
    assert.ok(Date.now() - t0 < 5000, `${which}: no wait for a writer`);
    assert.ok([0, 4].includes(r.code), which);
    const last = lines.at(-1);
    if (which === "stop") assert.equal(last.stop_file, "invalid");
    if (which === "cred") assert.deepEqual(last, { save_failed: "storage" });
    if (which === "key") assert.deepEqual(last, { save_failed: "error" }, "a FIFO is a key file that can't be read: never no key");
  }
});

test("the staging directory must be this user's own real directory on a tmpfs: a link, or another filesystem, writes nothing secret", async () => {
  // (a link to a directory on disk in place of the handoff directory)
  const env = setup({ stop: STOP, cred: CRED });
  const disk = tmpDir("sb-user-save-disk-");
  const linked = join(env.s, "handoff-link");
  symlinkSync(disk, linked);
  writeFileSync(join(disk, "save.json"), JSON.stringify(CRED));
  chmodSync(join(disk, "save.json"), 0o600);
  const lines = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: linked, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST,
    isTmpfs: () => true, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.slice(-2), [{ warning: "handoff_not_private" }, { save_failed: "error" }]);
  assert.deepEqual(readdirSync(disk), ["save.json"], "nothing staged on the disk, and nothing there read or deleted");
  // (a real directory, but not on a tmpfs)
  const env2 = setup({ stop: STOP, cred: CRED });
  const lines2 = [];
  const r2 = await stopSave({ s: env2.s, home: env2.home, shm: env2.shm, cache: join(env2.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true,
    isTmpfs: () => false, say: (x) => lines2.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
  assert.equal(r2.code, 4);
  assert.deepEqual(lines2.at(-2), { warning: "staging_not_private_tmpfs" });
  assert.deepEqual(readdirSync(env2.shm), []);
});

test("cleanup that fails is said before the end line: an input left behind, and a staging directory left behind", async () => {
  const env = setup({ stop: STOP, cred: CRED });
  // (an fs whose unlink and rm do nothing: every input and the staging directory stay)
  const fsx = { ...(await import("node:fs")), unlinkSync: () => {}, rmSync: () => {} };
  const lines = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST,
    isTmpfs: () => true, fsx, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {},
    run: async () => ({ ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } }) });
  assert.equal(r.code, 0);
  const warnings = lines.filter((l) => l.warning).map((l) => l.warning);
  assert.deepEqual(warnings, ["stop_file_left", "save_file_left", "staging_left"]);
  assert.ok(lines.at(-1).saved, "the end line comes last, after the warnings");
});

test("past the cutoff, a first save makes no further engine call: repository_missing just after the end is save_failed", async () => {
  const env = setup({ stop: STOP, cred: CRED });
  let t = NOW;
  const calls = [], lines = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST,
    isTmpfs: () => true, now: () => t, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {},
    run: async (req) => { calls.push(req.op); t = NOW + 600_000; return { ok: false, code: "repository_missing" }; } });
  assert.equal(r.code, 4);
  assert.deepEqual(calls, ["backup"], "no init and no second backup after the cutoff");
  assert.deepEqual(lines.at(-1), { save_failed: "error" });
});

test("the state directory inside the home is excluded by its literal path; one that can't be named literally fails the save", async () => {
  const root = tmpDir("sb-user-save-inhome-");
  const home = join(root, "home"), s = join(home, ".local", "state", "sagebrush"), shm = join(root, "shm");
  for (const d of [home, s, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  const put = (p, t) => { writeFileSync(p, t); chmodSync(p, 0o600); };
  put(join(s, "repo.key"), `${KEY_TEXT}\n`);
  put(join(shm, "save.json"), JSON.stringify(CRED));
  const reqs = [];
  const go = (sdir) => stopSave({ s: sdir, home, shm, cache: join(sdir, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST, isTmpfs: () => true,
    now: () => NOW, say: (x) => reqs.push(x), every: () => 0, clearEvery: () => {},
    run: async (req) => { reqs.push(req); return { ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } }; } });
  assert.equal((await go(s)).code, 0);
  assert.deepEqual(reqs.find((x) => x.op === "backup").excludes, [s, join(s, "backup-cache")]);
  // (the agent CLIs' install cache in the home: left out too, re-fetched on first use, never saved and restored)
  reqs.length = 0;
  put(join(shm, "save.json"), JSON.stringify(CRED));
  const tools = join(home, ".cache", "sagebrush-agent");
  mkdirSync(join(tools, "claude", "0.3.330-linux-x64"), { recursive: true, mode: 0o700 });
  mkdirSync(join(tools, "opencode", "1.19.6-linux-x64.bad-0123abcd"), { recursive: true, mode: 0o700 });
  mkdirSync(join(tools, "opencode", ".fetch-AbC123"), { recursive: true, mode: 0o700 });
  chmodSync(join(tools, "claude"), 0o700);
  chmodSync(join(tools, "opencode"), 0o700);
  // (automated final round at f649614 (1): anything else in a tool's folder, as a document, is saved)
  mkdirSync(join(tools, "opencode", "notes"), { mode: 0o700 });
  writeFileSync(join(tools, "opencode", "notes", "doc.txt"), "mine");
  writeFileSync(join(tools, "opencode", "doc.txt"), "mine");
  assert.equal((await stopSave({ s, home, shm, cache: join(s, "backup-cache"), toolCache: tools, pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST, isTmpfs: () => true,
    now: () => NOW, say: (x) => reqs.push(x), every: () => 0, clearEvery: () => {},
    run: async (req) => { reqs.push(req); return { ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } }; } })).code, 0);
  assert.deepEqual(reqs.find((x) => x.op === "backup").excludes, [s, join(s, "backup-cache"), join(tools, "claude", "0.3.330-linux-x64"), join(tools, "opencode", ".fetch-AbC123"), join(tools, "opencode", "1.19.6-linux-x64.bad-0123abcd")]);
  // (review round 1 (b): a CLI cache that is a link (here, to the member's own folder) is never excluded; one that
  //  can't be named literally, or isn't there, is simply saved: the save goes on)
  const work = join(home, "work");
  mkdirSync(work, { recursive: true });
  writeFileSync(join(work, "doc.txt"), "mine");
  const linked = join(home, ".cache2");
  mkdirSync(linked, { recursive: true });
  symlinkSync(work, join(linked, "sagebrush-agent"));
  // (automated final round at c7c014d (1): a cache base that is a link to a workspace whose sagebrush-agent/ holds a
  //  document, or the workspace itself as the base, or a tool folder the installer didn't make (not private): saved)
  const ws = join(home, "ws");
  mkdirSync(join(ws, "sagebrush-agent", "claude"), { recursive: true, mode: 0o700 });
  writeFileSync(join(ws, "sagebrush-agent", "doc.txt"), "mine");
  symlinkSync(ws, join(home, ".cache3"));
  const loose = join(home, "loose", "sagebrush-agent");
  mkdirSync(join(loose, "opencode"), { recursive: true, mode: 0o755 });
  chmodSync(join(loose, "opencode"), 0o755);
  for (const toolCache of [join(linked, "sagebrush-agent"), join(home, "c,d", "sagebrush-agent"), join(home, "missing", "sagebrush-agent"), join(home, ".cache3", "sagebrush-agent"), loose]) {
    reqs.length = 0;
    put(join(shm, "save.json"), JSON.stringify(CRED));
    if (toolCache.includes("c,d")) mkdirSync(join(toolCache, "claude"), { recursive: true, mode: 0o700 });
    assert.equal((await stopSave({ s, home, shm, cache: join(s, "backup-cache"), toolCache, pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST, isTmpfs: () => true,
      now: () => NOW, say: (x) => reqs.push(x), every: () => 0, clearEvery: () => {},
      run: async (req) => { reqs.push(req); return { ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } }; } })).code, 0, toolCache);
    assert.deepEqual(reqs.find((x) => x.op === "backup").excludes, [s, join(s, "backup-cache")], toolCache);
  }
  for (const bad of ["a,b", "a[1]", "a*"]) {
    const sb = join(home, bad);
    mkdirSync(sb, { mode: 0o700 });
    put(join(sb, "repo.key"), `${KEY_TEXT}\n`);
    put(join(shm, "save.json"), JSON.stringify(CRED));
    reqs.length = 0;
    const r = await go(sb);
    assert.equal(r.code, 4, bad);
    assert.deepEqual(reqs.slice(-2), [{ warning: "state_path_unexcludable" }, { save_failed: "error", stop_file: "missing" }], bad);
    assert.ok(!reqs.some((x) => x.op), `${bad}: no engine call`);
  }
});

test("expiry: epoch ms or an ISO 8601 instant only; other date forms are refused", () => {
  for (const ok of ["2099-01-01T00:00:00Z", "2099-01-01T00:00:00.5+01:00"]) assert.ok(parseCredential(JSON.stringify({ ...CRED, expires_at: ok })), ok);
  for (const bad of ["Jan 1 2099", "2099-01-01", "2099-01-01 00:00:00Z", "1 January 2099"]) assert.equal(parseCredential(JSON.stringify({ ...CRED, expires_at: bad })), null, bad);
});

test("the sweep proves nothing from a table it can't read or that doesn't list itself, and counts any of a process's uids", async () => {
  const sleep = async () => {};
  assert.deepEqual(await sweepUid({ uid: 1000, self: 30, list: () => { throw new Error("EACCES"); }, kill: () => {}, sleep }), { proven: false, killed: 0 });
  assert.deepEqual(await sweepUid({ uid: 1000, self: 30, list: () => [], kill: () => {}, sleep }), { proven: false, killed: 0 }, "an empty table is no proof");
  // (a member process whose real uid differs but whose effective uid is the member's)
  let procs = [{ pid: 30, ppid: 1, uids: [1000, 1000, 1000, 1000] }, { pid: 77, ppid: 1, uids: [0, 1000, 1000, 1000] }];
  const killed = [];
  const r = await sweepUid({ uid: 1000, self: 30, list: () => procs, kill: (pid) => { killed.push(pid); procs = procs.filter((p) => p.pid !== pid); }, sleep });
  assert.deepEqual(r, { proven: true, killed: 1 });
  assert.deepEqual(killed, [77]);
});

test("the sweep finishes before the save reads anything: a late sweep holds the engine back", async () => {
  const env = setup({ stop: STOP, cred: CRED, key: null });
  const order = [];
  let release;
  const sweep = () => new Promise((r) => { release = () => { order.push("sweep done"); r({ proven: true }); }; });
  const { stopSweep } = await import("../lib/fleet/host/user-mode.mjs");
  const p = (async () => { await stopSweep({ cfg: { stop_sweep: true }, uid: POD_UID, sweep, say: () => {} }); order.push("save starts"); })();
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(order, [], "nothing past the sweep while it runs");
  release();
  await p;
  assert.deepEqual(order, ["sweep done", "save starts"]);
  // (and through the host's own stopSave, with the sweep turned on in host.json: no end line until the sweep is done)
  writeFileSync(join(env.s, "host.json"), JSON.stringify({ stop_sweep: true }));
  chmodSync(join(env.s, "host.json"), 0o600);
  const seen = [];
  let rel2 = null;
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: (l) => seen.push(JSON.parse(l)), listen: [], shm: env.shm, home: env.home,
    podUid: process.getuid(), sweep: () => new Promise((r) => { rel2 = () => { seen.push("swept"); r({ proven: true }); }; }) });
  const save = d.stopSave({ pin: null, host: null });
  await new Promise((r) => setTimeout(r, 30));
  assert.ok(rel2, "the sweep was started");
  assert.ok(!seen.some((x) => x?.saved !== undefined), "no end line while the sweep runs");
  rel2();
  assert.equal((await save).code, 0);
  assert.deepEqual(seen.slice(-2), ["swept", { v: 1, saved: null }]);
});

// ---- the final round's findings

test("a home that is a link: the save and its exclusions use the canonical paths, so host state inside it is still left out", async () => {
  const root = tmpDir("sb-user-save-link-");
  const real = join(root, "real-home"), s = join(real, ".local", "state", "sagebrush"), shm = join(root, "shm"), link = join(root, "home");
  for (const d of [real, s, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  symlinkSync(real, link);
  writeFileSync(join(s, "repo.key"), `${KEY_TEXT}\n`); chmodSync(join(s, "repo.key"), 0o600);
  writeFileSync(join(shm, "save.json"), JSON.stringify(CRED)); chmodSync(join(shm, "save.json"), 0o600);
  const reqs = [];
  // (the host is given the link as its home, and its state directory through the link too)
  const r = await stopSave({ s: join(link, ".local", "state", "sagebrush"), home: link, shm, cache: join(link, ".local", "state", "sagebrush", "backup-cache"),
    pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST, isTmpfs: () => true, now: () => NOW, say: () => {}, every: () => 0, clearEvery: () => {},
    run: async (req) => { reqs.push(req); return { ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } }; } });
  assert.equal(r.code, 0);
  const b = reqs.find((x) => x.op === "backup");
  assert.deepEqual(b.sources, [real], "the canonical home is saved");
  assert.ok(b.excludes?.includes(s), `the canonical state directory is excluded: ${JSON.stringify(b.excludes)}`);
});

test("the sweep can't prove the uid empty while a process it can't read is there; one that goes away is fine", async () => {
  const sleep = async () => {};
  let t = 0;
  const stuck = await sweepUid({ uid: 1000, self: 30, sleep, now: () => (t += 1000), ms: 5000, kill: () => {},
    list: () => [{ pid: 30, ppid: 1, uids: [1000, 1000, 1000, 1000] }, { pid: 88, ppid: null, uids: null, unknown: true }] });
  assert.equal(stuck.proven, false, "an unreadable process isn't assumed to be someone else's");
  let procs = [{ pid: 30, ppid: 1, uids: [1000, 1000, 1000, 1000] }, { pid: 88, ppid: null, uids: null, unknown: true }];
  const gone = await sweepUid({ uid: 1000, self: 30, sleep, list: () => procs, kill: (pid) => { procs = procs.filter((p) => p.pid !== pid); } });
  assert.equal(gone.proven, true);
});

test("procList: a status that can't be read (not a process that ended) is an unknown entry, never skipped", () => {
  const root = tmpDir("sb-user-save-proc2-");
  mkdirSync(join(root, "9"));
  mkdirSync(join(root, "9", "status")); // (reading it fails with EISDIR, as EACCES would)
  assert.deepEqual(procList({ root }), [{ pid: 9, ppid: null, uids: null, unknown: true, zombie: false }]);
});

test("a stop after a restore that didn't complete saves nothing, even with a key: saved:null, inputs still taken", async () => {
  const env = setup({ stop: STOP, cred: CRED });
  const lines = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST,
    restored: false, isTmpfs: () => true, now: () => NOW, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
  assert.equal(r.code, 0);
  assert.deepEqual(lines.at(-1), { saved: null });
  assert.ok(!existsSync(join(env.s, "stop.json")) && !existsSync(join(env.shm, "save.json")));
});

test("the sweep kills nothing when the host's ancestry can't be traced (an unreadable parent); pid 1 is always spared", async () => {
  const sleep = async () => {};
  const killed = [];
  // (30 the host, its parent 20 unreadable, 10 a member grandparent above it: 10 may be an ancestor, so nobody dies)
  const r = await sweepUid({ uid: 1000, self: 30, sleep, kill: (pid) => killed.push(pid),
    list: () => [{ pid: 30, ppid: 20, uids: [1000, 1000, 1000, 1000] }, { pid: 20, ppid: null, uids: null, unknown: true }, { pid: 10, ppid: 1, uids: [1000, 1000, 1000, 1000] }] });
  assert.deepEqual(r, { proven: false, killed: 0 });
  assert.deepEqual(killed, []);
  // (a container whose init runs as the member: pid 1 is never killed)
  let procs = [{ pid: 1, ppid: 0, uids: [1000, 1000, 1000, 1000] }, { pid: 30, ppid: 1, uids: [1000, 1000, 1000, 1000] }, { pid: 40, ppid: 1, uids: [1000, 1000, 1000, 1000] }];
  const k2 = [];
  const r2 = await sweepUid({ uid: 1000, self: 30, sleep, list: () => procs, kill: (pid) => { k2.push(pid); procs = procs.filter((x) => x.pid !== pid); } });
  assert.equal(r2.proven, true);
  assert.deepEqual(k2, [40]);
});

test("a handoff directory inside the home is refused: the staged key and credential would be saved with it", async () => {
  const root = tmpDir("sb-user-save-shminhome-");
  const home = join(root, "home"), s = join(root, "state"), shm = join(home, "handoff");
  for (const d of [home, s, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  writeFileSync(join(s, "repo.key"), `${KEY_TEXT}\n`); chmodSync(join(s, "repo.key"), 0o600);
  writeFileSync(join(shm, "save.json"), JSON.stringify(CRED)); chmodSync(join(shm, "save.json"), 0o600);
  const lines = [];
  const r = await stopSave({ s, home, shm, cache: join(s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST, isTmpfs: () => true,
    now: () => NOW, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.slice(-2), [{ warning: "handoff_not_private" }, { save_failed: "error", stop_file: "missing" }]);
  assert.deepEqual(readdirSync(shm), ["save.json"], "nothing staged in the home, and the member's file there kept");
});

test("a key that is there but can't be read is save_failed, never 'nothing to save': an I/O error opening or reading it, or not a private file", async () => {
  const realFs = await import("node:fs");
  const eio = () => Object.assign(new Error("EIO"), { code: "EIO" });
  for (const [name, patch] of [
    ["EIO on open", { openSync: (p, ...a) => (String(p).endsWith("repo.key") ? (() => { throw eio(); })() : realFs.openSync(p, ...a)) }],
    ["EIO on read", { readFileSync: (f, ...a) => (typeof f === "number" && readsKey.has(f) ? (() => { throw eio(); })() : realFs.readFileSync(f, ...a)),
      openSync: (p, ...a) => { const fd = realFs.openSync(p, ...a); if (String(p).endsWith("repo.key")) readsKey.add(fd); return fd; } }],
  ]) {
    var readsKey = new Set();
    const env = setup({ stop: STOP, cred: CRED });
    const lines = [];
    const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST,
      isTmpfs: () => true, fsx: { ...realFs, ...patch }, now: () => NOW, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
    assert.equal(r.code, 4, name);
    assert.deepEqual(lines.at(-1), { save_failed: "error" }, name);
    assert.ok(lines.some((l) => l.warning === "dev_repo_key_unreadable"), `${name}: said why`);
  }
  // (a key file that isn't private: there, but not usable)
  const env = setup({ stop: STOP, cred: CRED });
  chmodSync(join(env.s, "repo.key"), 0o644);
  const lines = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST,
    isTmpfs: () => true, now: () => NOW, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { save_failed: "error" });
  // (and a key file that isn't there at all is still 'no key')
  const none = setup({ stop: STOP, cred: CRED, key: null });
  const l2 = [];
  assert.equal((await stopSave({ s: none.s, home: none.home, shm: none.shm, pin: { aud: DEV_AUD }, devRepoKey: true, isTmpfs: () => true, now: () => NOW,
    say: (x) => l2.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") })).code, 0);
  assert.deepEqual(l2.at(-1), { saved: null });
});

test("a handoff directory that isn't this user's private real one is never read from or deleted in: a link into the home, or one others can read", async () => {
  // (a link to a directory in the home, holding a member's file named save.json)
  const root = tmpDir("sb-user-save-handoff-");
  const home = join(root, "home"), s = join(root, "state"), mine = join(home, "notes"), shm = join(root, "shm-link");
  for (const d of [home, s, mine]) mkdirSync(d, { recursive: true, mode: 0o700 });
  writeFileSync(join(s, "repo.key"), `${KEY_TEXT}\n`); chmodSync(join(s, "repo.key"), 0o600);
  writeFileSync(join(mine, "save.json"), "the member's own"); chmodSync(join(mine, "save.json"), 0o600);
  symlinkSync(mine, shm);
  const lines = [];
  const r = await stopSave({ s, home, shm, cache: join(s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST, isTmpfs: () => true,
    now: () => NOW, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
  assert.equal(r.code, 4);
  assert.deepEqual(lines, [{ warning: "handoff_not_private" }, { save_failed: "error", stop_file: "missing" }]);
  assert.equal(readFileSync(join(mine, "save.json"), "utf8"), "the member's own");
  // (a real directory others can read: its save.json is left as it is)
  const env = setup({ stop: STOP, cred: CRED });
  chmodSync(env.shm, 0o755);
  const out = await save(env);
  assert.equal(out.r.code, 4);
  assert.deepEqual(out.lines, [{ warning: "handoff_not_private" }, { save_failed: "error" }]);
  assert.equal(out.calls.length, 0);
  assert.ok(existsSync(join(env.shm, "save.json")), "not taken");
  // (unpaired, the same directory is still not touched, and there is nothing to save)
  const env2 = setup({ stop: STOP, cred: CRED, key: null });
  chmodSync(env2.shm, 0o755);
  const out2 = await save(env2, { pin: null });
  assert.deepEqual(out2.lines.at(-1), { saved: null });
  assert.ok(existsSync(join(env2.shm, "save.json")));
});

test("a paired host whose host.json can't be read at the stop is save_failed error, never saved:null; unpaired, nothing changes", async () => {
  const env = setup({ stop: STOP, cred: CRED });
  const lines = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, configError: true,
    host: HOST, isTmpfs: () => true, now: () => NOW, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { save_failed: "error" });
  // (through the host's own wiring: a host.json that is there but not a readable file, with a pin)
  const env2 = setup({ stop: STOP, cred: CRED });
  mkdirSync(join(env2.s, "host.json"));
  const out = [];
  const d = await userDeps(env2.s, { terminated: new Promise(() => {}), out: (l) => out.push(JSON.parse(l)), listen: [], shm: env2.shm, home: env2.home });
  const r2 = await d.stopSave({ pin: { aud: DEV_AUD }, host: HOST });
  assert.equal(r2.code, 4);
  assert.deepEqual(out.at(-1), { v: 1, save_failed: "error" });
  // (unpaired, an unreadable config changes nothing: there is no key to save with)
  const env3 = setup({ stop: STOP, cred: CRED, key: null });
  mkdirSync(join(env3.s, "host.json"));
  const out3 = [];
  const d3 = await userDeps(env3.s, { terminated: new Promise(() => {}), out: (l) => out3.push(JSON.parse(l)), listen: [], shm: env3.shm, home: env3.home });
  assert.equal((await d3.stopSave({ pin: null })).code, 0);
  assert.deepEqual(out3.at(-1), { v: 1, saved: null });
});

test("a start whose restore didn't complete still says saved:null at the stop, even when host.json can't be read then", async () => {
  const env = setup({ stop: STOP, cred: CRED });
  const lines = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, configError: true, restored: false,
    host: HOST, isTmpfs: () => true, now: () => NOW, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
  assert.equal(r.code, 0);
  assert.deepEqual(lines.at(-1), { saved: null });
});

test("a handoff path owned by another user, or a plain file in its place, is never the handoff: save_failed error, nothing taken", async () => {
  const realFs = await import("node:fs");
  // (another user's directory: the lstat stand-in reports a foreign owner, all else real)
  const env = setup({ stop: STOP, cred: CRED });
  const fsx = { ...realFs, lstatSync: (p, ...a) => { const st = realFs.lstatSync(p, ...a); return String(p) === env.shm ? Object.assign(Object.create(Object.getPrototypeOf(st)), st, { uid: st.uid + 1 }) : st; } };
  const lines = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST,
    isTmpfs: () => true, fsx, now: () => NOW, say: (x) => lines.push(x), every: () => 0, clearEvery: () => {}, run: async () => assert.fail("no engine call") });
  assert.equal(r.code, 4);
  assert.deepEqual(lines, [{ warning: "handoff_not_private" }, { save_failed: "error" }]);
  assert.ok(existsSync(join(env.shm, "save.json")), "not taken");
  // (a private regular file where the directory should be)
  const env2 = setup({ stop: STOP });
  realFs.rmdirSync(env2.shm);
  writeFileSync(env2.shm, "not a directory"); chmodSync(env2.shm, 0o600);
  const out = await save(env2);
  assert.equal(out.r.code, 4);
  assert.deepEqual(out.lines, [{ warning: "handoff_not_private" }, { save_failed: "error" }]);
  assert.equal(readFileSync(env2.shm, "utf8"), "not a directory");
});

test("a DEV repo.key that isn't a 32-byte key (base64url) is unreadable: save_failed error, never a save with it", async () => {
  for (const [text, what] of [["k", "plain text"], [Buffer.alloc(31, 5).toString("base64url"), "31 bytes"], [Buffer.alloc(33, 5).toString("base64url"), "33 bytes"],
    [`${KEY_TEXT.slice(0, -1)}9`, "non-canonical last character"], [`${KEY_TEXT}=`, "padded"], [KEY_TEXT.replace(/[A-Za-z]/, "+"), "the standard alphabet"]]) {
    const env = setup({ stop: STOP, cred: CRED, key: text });
    const { r, lines, calls } = await save(env);
    assert.equal(r.code, 4, what);
    assert.deepEqual(lines.at(-1), { save_failed: "error" }, what);
    assert.ok(lines.some((l) => l.warning === "dev_repo_key_unreadable"), `${what}: said why`);
    assert.equal(calls.length, 0, `${what}: no engine call`);
  }
});

test("GPU layout C: host.json's backup_exclude takes \"~/<path>\" literals only; bad forms are refused", () => {
  const ok = ["~/local", "~/.cache", "~/team", "~/project", "~/scratch.lock", "~/.boot-notes", "~/a/b c"];
  assert.deepEqual(HOST_JSON_EXTRA.backup_exclude(ok), ok);
  for (const bad of [["local"], ["~"], ["~/"], ["/home/x/local"], ["~/a,b"], ["~/a*"], ["~/a?"], ["~/a[1]"], ["~/{a}"], ["~/a\\b"], ["~/!a"], ["~/foo "], ["~/ foo"], ["~/a /b"], ["~/a/\tb"], ["~/line\nbreak"], ["~/a\x01"], ["~/a\x7f"], ["~/\ud800"],
    ["~/../x"], ["~//x"], ["~/./x"], ["~/x/"], ["~/a\0b"], ["~/" + "x".repeat(255)], "~/local", [1], Array(65).fill("~/a")]) {
    assert.throws(() => HOST_JSON_EXTRA.backup_exclude(bad), undefined, JSON.stringify(bad));
  }
});

test("GPU layout C: the save leaves ~/local, ~/.cache, ~/team and ~/project out by their literal paths below the home, never canonicalised", async () => {
  const root = tmpDir("sb-user-save-layoutc-");
  const home = join(root, "home"), s = join(root, "state"), shm = join(root, "shm"), scratch = join(root, "local", "mbr");
  for (const d of [home, s, shm, scratch]) mkdirSync(d, { recursive: true, mode: 0o700 });
  const put = (p, t) => { writeFileSync(p, t); chmodSync(p, 0o600); };
  put(join(s, "repo.key"), `${KEY_TEXT}\n`);
  // (~/local is the member's link to its scratch outside the home: realpath would name /…/local/mbr, outside the home)
  symlinkSync(scratch, join(home, "local"));
  mkdirSync(join(home, ".cache"), { mode: 0o700 });
  // (files too: a file entry, ~/scratch.lock or ~/.boot-notes, is left out)
  writeFileSync(join(home, "scratch.lock"), "boot");
  writeFileSync(join(home, ".boot-notes"), "boot");
  // (nested lookalikes are the member's own files: never named by an exclude, so saved)
  for (const d of ["proj/.cache", "proj/local", "proj/team"]) { mkdirSync(join(home, d), { recursive: true }); writeFileSync(join(home, d, "keep"), "mine"); }
  writeFileSync(join(home, "proj", "scratch.lock"), "mine");
  const homeExcludes = ["~/local", "~/.cache", "~/team", "~/project", "~/scratch.lock", "~/.boot-notes"];
  const reqs = [], said = [];
  const go = (h, extra = {}) => {
    put(join(shm, "save.json"), JSON.stringify(CRED));
    reqs.length = 0; said.length = 0;
    return stopSave({ s, home: h, shm, cache: join(s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST, isTmpfs: () => true,
      now: () => NOW, say: (x) => said.push(x), every: () => 0, clearEvery: () => {}, ...extra,
      run: async (req) => { reqs.push(req); return { ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } }; } });
  };
  const literal = (h) => homeExcludes.map((x) => join(h, x.slice(2)));
  assert.equal((await go(home, { homeExcludes })).code, 0);
  assert.deepEqual(reqs.find((x) => x.op === "backup").excludes, literal(home), "the link's literal path, not its target; files; absent ones too");
  // (each exclude is one absolute path at the home's top level: nothing below proj/ is named (the engine anchors each
  //  at its path; backup/tests/s3.rs excludes_are_anchored_at_their_paths checks that on the real binary))
  assert.ok(reqs.find((x) => x.op === "backup").excludes.every((e) => e.startsWith(home + "/") && !e.slice(home.length + 1).includes("/") && !e.includes("/proj/")));
  // (a member who replaced the link with a real directory: still left out, by the same literal path)
  rmSync(join(home, "local"));
  mkdirSync(join(home, "local"), { mode: 0o700 });
  writeFileSync(join(home, "local", "big.bin"), "x");
  assert.equal((await go(home, { homeExcludes })).code, 0);
  assert.deepEqual(reqs.find((x) => x.op === "backup").excludes, literal(home));
  // (no backup_exclude in host.json: nothing new is excluded, as before)
  assert.equal((await go(home)).code, 0);
  assert.equal(reqs.find((x) => x.op === "backup").excludes, undefined);
  // (a home whose own path can't be named literally: those entries are saved rather than fail the save, and it's said)
  const odd = join(root, "h,ome");
  mkdirSync(odd, { mode: 0o700 });
  assert.equal((await go(odd, { homeExcludes })).code, 0);
  assert.equal(reqs.find((x) => x.op === "backup").excludes, undefined);
  assert.ok(said.some((x) => x.warning === "home_exclude_unexcludable"), JSON.stringify(said));
});

test("GPU layout C: an exclude the backup request can't carry is saved, never a failed save (the final round's inputs)", async () => {
  const root = tmpDir("sb-user-save-layoutc-carry-");
  const s = join(root, "state"), shm = join(root, "shm");
  for (const d of [s, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  const put = (p, t) => { writeFileSync(p, t); chmodSync(p, 0o600); };
  put(join(s, "repo.key"), `${KEY_TEXT}\n`);
  const reqs = [], said = [];
  // (the engine's own request check stands in front of the stub: a bad_form would be the failed save)
  const go = (h, homeExcludes) => {
    put(join(shm, "save.json"), JSON.stringify(CRED));
    reqs.length = 0; said.length = 0;
    return stopSave({ s, home: h, shm, cache: join(s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: HOST, isTmpfs: () => true,
      now: () => NOW, say: (x) => said.push(x), every: () => 0, clearEvery: () => {}, homeExcludes,
      run: async (req) => { checkRequest(req); reqs.push(req); return { ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } }; } });
  };
  const sent = () => reqs.find((x) => x.op === "backup").excludes ?? [];
  const homeOf = (name) => { const h = join(root, name); mkdirSync(h, { mode: 0o700 }); return h; };
  // (1) an accepted entry whose joined path is longer than the request takes (256): saved, the others still left out
  const long = homeOf("long");
  const tooLong = `~/${"x".repeat(256 - long.length)}`;
  assert.equal(HOST_JSON_EXTRA.backup_exclude([tooLong, "~/team"]).length, 2, "the config takes it");
  assert.equal((await go(long, [tooLong, "~/team"])).code, 0);
  assert.deepEqual(sent(), [join(long, "team")]);
  assert.ok(said.some((x) => x.warning === "home_exclude_unexcludable"), JSON.stringify(said));
  // (2) a home with a newline in its path: no entry can be carried; all saved, the save completes
  const nl = homeOf("h\nome");
  assert.equal((await go(nl, ["~/team", "~/local"])).code, 0);
  assert.deepEqual(sent(), []);
  assert.ok(said.some((x) => x.warning === "home_exclude_unexcludable"));
  // (3) 64 entries whose JSON is large (control characters in the home's name escape to 6 bytes each): those past
  //     HOME_EXCLUDE_BYTES are saved, the request stays inside the binary's 64 KiB
  const wide = homeOf(`h${"\x01".repeat(180)}`);
  const many = Array.from({ length: 64 }, (_, i) => `~/omit${i}`);
  assert.equal(HOST_JSON_EXTRA.backup_exclude(many).length, 64);
  assert.equal((await go(wide, many)).code, 0);
  const kept = sent();
  assert.ok(kept.length > 0 && kept.length < 64, `${kept.length} carried`);
  assert.deepEqual(kept, many.slice(0, kept.length).map((x) => join(wide, x.slice(2))), "the first ones, in order");
  assert.ok(kept.reduce((n, e) => n + Buffer.byteLength(JSON.stringify(e)) + 1, 0) <= HOME_EXCLUDE_BYTES);
  assert.ok(said.some((x) => x.warning === "home_exclude_over_budget"), JSON.stringify(said));
  assert.ok(Buffer.byteLength(JSON.stringify(reqs.find((x) => x.op === "backup"))) <= MAX_REQUEST);
});

test("GPU layout C: user mode's stop save passes host.json's backup_exclude to the save", async () => {
  const root = tmpDir("sb-user-save-layoutc-wire-");
  const home = join(root, "home"), s = join(root, "state"), shm = join(root, "shm");
  for (const d of [home, s, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  const put = (p, t) => { writeFileSync(p, t); chmodSync(p, 0o600); };
  put(join(s, "repo.key"), `${KEY_TEXT}\n`);
  put(join(s, "host.json"), JSON.stringify({ dev_repo_key: true, backup_exclude: ["~/local", "~/team"] }));
  put(join(shm, "save.json"), JSON.stringify(CRED));
  const reqs = [];
  const r = await userStopSave({ s, uid: process.getuid(), home, shm, isTmpfs: () => true, pin: { aud: DEV_AUD }, host: HOST, restored: true, out: () => {},
    every: () => 0, clearEvery: () => {},
    run: async (req) => { reqs.push(req); return { ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } }; } });
  assert.equal(r.code, 0);
  assert.deepEqual(reqs.find((x) => x.op === "backup").excludes, [join(home, "local"), join(home, "team")]);
});
