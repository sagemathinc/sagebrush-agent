// The user-mode host's stop-and-save (lib/fleet/host/user-save.mjs; plans/host-stop-save-protocol.md): the stop file,
// the save credential, the repository key's DEV-only source, the engine's request, the one end line, and nothing of
// the credential left behind.

import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EventEmitter } from "node:events";
import { test } from "./host-linux-only.mjs";
import { DEFAULT_STOP_MS, SAVE_PROGRESS_MS, failWord, parseCredential, parseStop, procList, stopSave, sweepUid } from "../lib/fleet/host/user-save.mjs";
import { POD_UID, stopSweep, untilSigtermKept, userBackupEngine, userDeps } from "../lib/fleet/host/user-mode.mjs";
import { DEV_AUD } from "../lib/fleet/host/listener.mjs";

const NOW = 1_800_000_000_000;
const ID = "a".repeat(64), TREE = "b".repeat(64);
const snap = (id = ID) => ({ id, time: "t", tree: TREE, host: "sagebrush-host", paths: ["/h"], tags: [], summary: { files_new: 1, files_changed: 0, files_unmodified: 0, total_files_processed: 1, total_bytes_processed: 1234, data_added_packed: 99 } });
const CRED = { v: 1, endpoint: "https://r2.example", bucket: "homes-w", prefix: "p/x/m/y/z", access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };

/** A state dir, a home, a tmpfs stand-in, and the files a stop finds; `o`: { stop, cred, key, mode (the credential's) }. */
function setup(o = {}) {
  const root = mkdtempSync(join(tmpdir(), "user-save-"));
  const s = join(root, "state"), home = join(root, "home"), shm = join(root, "shm");
  for (const d of [s, home, shm]) mkdirSync(d, { mode: 0o700 });
  const put = (p, t, mode = 0o600) => { writeFileSync(p, t); chmodSync(p, mode); };
  if (o.stop !== undefined) put(join(s, "stop.json"), typeof o.stop === "string" ? o.stop : JSON.stringify(o.stop));
  if (o.cred !== undefined) put(join(shm, "save.json"), typeof o.cred === "string" ? o.cred : JSON.stringify(o.cred), o.mode ?? 0o600);
  if (o.key !== null) { writeFileSync(join(s, "repo.key"), `${o.key ?? "the-repo-password"}\n`); chmodSync(join(s, "repo.key"), 0o600); }
  return { s, home, shm };
}

/** stopSave with an engine stand-in: `answers` (per call) and what each call saw (its request, and its files). */
const HOST = "h".repeat(25) + "a";
async function save(env, { answers = [{ ok: true, value: { snapshot: snap(), cache_full: false, uploaded_bytes: 99, uploads_peak: 3 } }], pin = { aud: DEV_AUD }, devRepoKey = true, progress = [], host = HOST } = {}) {
  const lines = [], calls = [], ticks = [];
  const r = await stopSave({
    s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin, host, devRepoKey,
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
  assert.deepEqual(req.excludes, [env.s, join(env.s, "backup-cache")], "the host's own state and the cache are never in the home's snapshot");
  assert.equal(req.uploads, 8);
  // (each snapshot names the host that wrote it, so a restore can tell whose save it is)
  assert.deepEqual(req.tags, [`sagebrush.host=${HOST}`]);
  // (the engine ends 5 s before the stop's deadline; the call's own bound a little after that)
  assert.equal(req.deadline_ms, 600_000 - 5000);
  assert.ok(ms > req.deadline_ms && ms < 600_000);
  assert.deepEqual(files.dest, { type: "s3", endpoint: CRED.endpoint, bucket: CRED.bucket, prefix: CRED.prefix, region: "auto", credential: { secret: "dest" } });
  assert.deepEqual(files.secret, { access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st" });
  assert.equal(files.key, "the-repo-password\n");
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
  const dir = mkdtempSync(join(tmpdir(), "user-save-bin-"));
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
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true,
    say: (x) => lines.push(x), every: (fn, ms) => setInterval(fn, ms), clearEvery: (t) => clearInterval(t), run: userBackupEngine("/nonexistent", { bin }) });
  assert.equal(r.code, 0);
  assert.deepEqual(lines.at(-1), { saved: { snapshot: ID, bytes: 1234, uploaded_bytes: 4096, uploads_peak: 1 } });
  const seen = JSON.parse(readFileSync(join(dir, "seen.json"), "utf8"));
  assert.equal(seen.req.op, "backup");
  assert.deepEqual(seen.argv.filter((x, i) => i % 2 === 0), ["--state", "--secrets", "--cache", "--parent-pid"]);
  assert.ok(seen.argv[1].startsWith(`${env.shm}/save-`) && seen.argv[3].startsWith(`${env.shm}/save-`), "the engine's state and secrets are on the tmpfs");
  assert.deepEqual(seen.env, [], "nothing of the credential in the engine's environment");
  assert.equal(seen.secret.session_token, "TOKEN-st");
  assert.equal(seen.key, "the-repo-password\n");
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
  const root = mkdtempSync(join(tmpdir(), "user-save-proc-"));
  const put = (pid, status) => { mkdirSync(join(root, String(pid))); if (status) writeFileSync(join(root, String(pid), "status"), status); };
  put(5, "Name:\tsh\nState:\tS (sleeping)\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n");
  put(6, "Name:\tz\nState:\tZ (zombie)\nPPid:\t5\nUid:\t1000\t1000\t1000\t1000\n");
  put(7, null);
  mkdirSync(join(root, "self"));
  assert.deepEqual(procList({ root }).sort((a, b) => a.pid - b.pid), [{ pid: 5, ppid: 1, uid: 1000, zombie: false }, { pid: 6, ppid: 5, uid: 1000, zombie: true }]);
});

test("a snapshot is tagged with the writing host's id only when that id is a valid one", async () => {
  for (const host of [null, "not-an-id", "A".repeat(26)]) {
    const env = setup({ stop: STOP, cred: CRED });
    const { calls } = await save(env, { host });
    assert.equal(calls[0].req.tags, undefined, String(host));
  }
});
