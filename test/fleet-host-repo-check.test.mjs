// The repository-key put's repository check (lib/fleet/host/repo-check.mjs, ruling B with the security review's K1-K4): restore.json
// peeked (never deleted) and the repository opened with the put's key; no restore.json, "ok" and the key recorded as
// unproven; the engine's answers mapped (K4: repository_missing is "empty" only when control recorded no save); open
// failures bounded (K2); and a save with an unproven key that won't open says repo_key_unproven (K3).

import assert from "node:assert/strict";
import * as realFs from "node:fs";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { tmpDir } from "./tmp-dirs.mjs";
import { REPO_OPEN_CAP, peekFile, repoChecker } from "../lib/fleet/host/repo-check.mjs";
import { UNPROVEN_FILE, keyUnproven, markKeyUnproven, stopSave } from "../lib/fleet/host/user-save.mjs";
import { startRestore } from "../lib/fleet/host/user-restore.mjs";
import { DEV_AUD } from "../lib/fleet/host/listener.mjs";

const NOW = 1_800_000_000_000;
const REPO = "e".repeat(64), OTHER = "f".repeat(64), SNAP = "a".repeat(64);
const CRED = { v: 1, endpoint: "https://r2.example", bucket: "homes-w", prefix: "p/x/m/y/z", access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };

function setup({ snapshot = SNAP, file } = {}) {
  const root = tmpDir("sb-repo-check-");
  const s = join(root, "state"), home = join(root, "home"), shm = join(root, "shm");
  for (const d of [s, home, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  if (file !== null) {
    writeFileSync(join(shm, "restore.json"), file ?? JSON.stringify({ ...CRED, snapshot }));
    chmodSync(join(shm, "restore.json"), 0o600);
  }
  return { s, home, shm };
}

/** A checker over `env` whose engine answers `answer` (a value or a function of the call), recording each call. */
function checker(env, answer = { ok: true, value: { repo_id: REPO, snapshots: 2 } }, o = {}) {
  const calls = [], lines = [];
  const check = repoChecker({
    s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), isTmpfs: () => true, now: () => NOW, say: (x) => lines.push(x),
    run: async (req, { ctx }) => {
      calls.push({ req, key: readFileSync(join(ctx.state, "host.key"), "utf8"), dest: JSON.parse(readFileSync(join(ctx.state, "dest.json"), "utf8")) });
      return typeof answer === "function" ? answer(req, calls.length) : answer;
    },
    ...o,
  });
  return { check, calls, lines };
}

test("restore.json present: the repository is opened with the put's key, restore.json is left for the restore, and the binding's id is ok", async () => {
  const env = setup();
  const { check, calls } = checker(env);
  assert.equal(await check(Buffer.from("the-put-key"), { repo_id: REPO }), "ok");
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].req, { op: "repo" });
  assert.equal(calls[0].key, "the-put-key\n", "the put's key, not one of the host's");
  assert.equal(calls[0].dest.prefix, CRED.prefix);
  assert.ok(existsSync(join(env.shm, "restore.json")), "peeked, never taken: the restore still reads it");
  assert.deepEqual(readdirSync(env.shm), ["restore.json"], "the engine's staging is gone");
  assert.equal(keyUnproven(env.s), false);
});

test("the engine's answers: another id or a recorded save with none in the repo is mismatch; repository_missing is empty only with no recorded save (K4)", async () => {
  assert.equal(await checker(setup()).check("k", { repo_id: OTHER }), "mismatch", "another repository");
  assert.equal(await checker(setup(), { ok: true, value: { repo_id: REPO, snapshots: 0 } }).check("k", { repo_id: REPO }), "mismatch", "control recorded a save the repo lacks");
  assert.equal(await checker(setup({ snapshot: null }), { ok: true, value: { repo_id: REPO, snapshots: 0 } }).check("k", { repo_id: REPO }), "ok", "bound, never saved");
  const missing = { ok: false, code: "repository_missing" };
  assert.equal(await checker(setup({ snapshot: null }), missing).check("k", { repo_id: REPO }), "empty", "no recorded save: a first start");
  assert.equal(await checker(setup(), missing).check("k", { repo_id: REPO }), "mismatch", "a recorded save and no repository: fail closed");
});

test("no restore.json (a re-key to a serving host): ok on the binding alone, no engine call, and the key recorded as unproven (K3)", async () => {
  const env = setup({ file: null });
  const { check, calls } = checker(env);
  assert.equal(await check("k", { repo_id: REPO }), "ok");
  assert.equal(calls.length, 0);
  assert.equal(keyUnproven(env.s), true);
  // (a later check that does open the repository proves it)
  writeFileSync(join(env.shm, "restore.json"), JSON.stringify({ ...CRED, snapshot: SNAP })); chmodSync(join(env.shm, "restore.json"), 0o600);
  assert.equal(await check("k", { repo_id: REPO }), "ok");
  assert.equal(keyUnproven(env.s), false);
});

test("a repository that won't open is busy, bounded: after REPO_OPEN_CAP in a row the throw is repo_open_failed, said once (K2); a success resets it", async () => {
  const env = setup();
  let answer = { ok: false, code: "open_failed" };
  const { check, lines } = checker(env, () => answer);
  for (let i = 1; i < REPO_OPEN_CAP; i++) await assert.rejects(check("k", { repo_id: REPO }), (e) => e.code === "busy", `failure ${i}`);
  await assert.rejects(check("k", { repo_id: REPO }), (e) => e.code === "repo_open_failed");
  await assert.rejects(check("k", { repo_id: REPO }), (e) => e.code === "repo_open_failed", "stays failed, never ok");
  assert.deepEqual(lines, [{ repo_key: "repo_open_failed" }], "said once");
  answer = { ok: true, value: { repo_id: REPO, snapshots: 1 } };
  assert.equal(await check("k", { repo_id: REPO }), "ok");
  answer = { ok: false, code: "destination_unavailable" };
  await assert.rejects(check("k", { repo_id: REPO }), (e) => e.code === "busy", "the count started again");
  // (never a mismatch or empty from an open failure: the engine can't tell a wrong key from a failed store)
});

test("bad inputs throw: no key, a repo_id that isn't 64-hex, a malformed or expired restore.json, a handoff directory that isn't private", async () => {
  const { check } = checker(setup());
  await assert.rejects(check(null, { repo_id: REPO }));
  await assert.rejects(check("k", { repo_id: "x" }));
  await assert.rejects(checker(setup({ file: "{nope" })).check("k", { repo_id: REPO }), (e) => e.code === "invalid");
  const expired = setup({ file: JSON.stringify({ ...CRED, expires_at: NOW + 10_000, snapshot: SNAP }) });
  await assert.rejects(checker(expired).check("k", { repo_id: REPO }), (e) => e.code === "busy");
  // (a link into the home in place of the handoff directory: never read from, and its file kept)
  const env = setup({ file: null });
  const mine = join(env.home, "notes");
  mkdirSync(mine, { mode: 0o700 });
  writeFileSync(join(mine, "restore.json"), "the member's"); chmodSync(join(mine, "restore.json"), 0o600);
  realFs.rmdirSync(env.shm); symlinkSync(mine, env.shm);
  const c = checker(env);
  await assert.rejects(c.check("k", { repo_id: REPO }), (e) => e.code === "invalid");
  assert.equal(c.calls.length, 0);
  assert.equal(readFileSync(join(mine, "restore.json"), "utf8"), "the member's");
  assert.equal(keyUnproven(env.s), false, "a refused check records nothing");
});

test("peekFile: a private file is read and left; a link, a FIFO or another mode is refused and left; none is null", () => {
  const dir = tmpDir("sb-repo-check-peek-");
  const p = join(dir, "f");
  assert.equal(peekFile(p), null);
  writeFileSync(p, "x"); chmodSync(p, 0o600);
  assert.equal(peekFile(p), "x");
  assert.ok(existsSync(p));
  chmodSync(p, 0o644);
  assert.throws(() => peekFile(p), (e) => e.code === "invalid");
  assert.ok(existsSync(p), "refused, never deleted");
  symlinkSync(p, join(dir, "l"));
  assert.throws(() => peekFile(join(dir, "l")), (e) => e.code === "invalid");
});

// ---- K3 at the save and the restore ------------------------------------------------------------------------------

const STOP = { v: 1, stop: { deadline_at_ms: NOW + 600_000, uploads: 8 } };
function saveEnv() {
  const root = tmpDir("sb-repo-check-save-");
  const s = join(root, "state"), home = join(root, "home"), shm = join(root, "shm");
  for (const d of [s, home, shm]) mkdirSync(d, { mode: 0o700 });
  const put = (p, t) => { writeFileSync(p, t); chmodSync(p, 0o600); };
  put(join(s, "stop.json"), JSON.stringify(STOP));
  put(join(shm, "save.json"), JSON.stringify(CRED));
  put(join(s, "repo.key"), "the-repo-password\n");
  return { s, home, shm };
}
async function save(env, answers) {
  const lines = [], calls = [];
  const r = await stopSave({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin: { aud: DEV_AUD }, devRepoKey: true, host: "h".repeat(25) + "a",
    isTmpfs: () => true, say: (x) => lines.push(x), now: () => NOW, every: () => 0, clearEvery: () => {},
    run: async (req) => { calls.push(req.op); return answers[calls.length - 1] ?? answers.at(-1); } });
  return { r, lines, calls };
}
const SAVED = { ok: true, value: { snapshot: { id: SNAP, summary: { total_bytes_processed: 5 } }, cache_full: false, uploaded_bytes: 1, uploads_peak: 1 } };

test("K3: with the key unproven, a repository that won't open (or isn't there) is save_failed repo_key_unproven, exit 4, and never an init", async () => {
  for (const code of ["open_failed", "repository_missing", "config_invalid"]) {
    const env = saveEnv();
    markKeyUnproven(env.s);
    const { r, lines, calls } = await save(env, [{ ok: false, code }]);
    assert.equal(r.code, 4, code);
    assert.deepEqual(lines.at(-1), { save_failed: "repo_key_unproven" }, code);
    assert.deepEqual(calls, ["backup"], `${code}: no init with an unproven key`);
    assert.equal(keyUnproven(env.s), true, "still unproven");
  }
  // (a proven key's failures are as before: repository_missing is a first save, open_failed storage)
  const env = saveEnv();
  const first = await save(env, [{ ok: false, code: "repository_missing" }, { ok: true, value: {} }, SAVED]);
  assert.deepEqual(first.calls, ["backup", "init", "backup"]);
  assert.equal(first.r.code, 0);
  assert.deepEqual((await save(saveEnv(), [{ ok: false, code: "open_failed" }])).lines.at(-1), { save_failed: "storage" });
});

test("K3: a save that succeeds with an unproven key proves it (the record goes); a save that fails otherwise keeps it", async () => {
  const env = saveEnv();
  markKeyUnproven(env.s);
  const { r, lines } = await save(env, [SAVED]);
  assert.equal(r.code, 0);
  assert.equal(lines.at(-1).saved.snapshot, SNAP);
  assert.equal(existsSync(join(env.s, UNPROVEN_FILE)), false);
  const env2 = saveEnv();
  markKeyUnproven(env2.s);
  await save(env2, [{ ok: false, code: "quota_exceeded" }]);
  assert.equal(keyUnproven(env2.s), true);
});

test("K3: a restore that opens the repository with the key proves it; a failed one keeps the record", async () => {
  const run = (answers) => async (req, { ctx }) => {
    if (req.op === "repo") return answers.repo;
    if (req.op === "snapshots") return { ok: true, value: { snapshots: [] } };
    void ctx;
    return { ok: false, code: "request_invalid" };
  };
  for (const [repo, proven] of [[{ ok: true, value: { repo_id: REPO, snapshots: 0 } }, true], [{ ok: false, code: "open_failed" }, false]]) {
    const env = setup({ snapshot: null });
    markKeyUnproven(env.s);
    const lines = [];
    await startRestore({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), isTmpfs: () => true,
      binding: async () => ({ repo_id: REPO, key_fp: "k" }), repoKey: () => "pw", whenKey: async () => {}, say: (x) => lines.push(x),
      now: () => NOW, sleep: async () => {}, every: () => 1, clearEvery: () => {}, run: run({ repo }) });
    assert.equal(keyUnproven(env.s), !proven, JSON.stringify(lines.at(-1)));
  }
});

test("user mode: hub.checkRepo is the repository check, made once", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const env = setup({ file: null });
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: () => {}, listen: [], shm: env.shm, home: env.home, isTmpfs: () => true });
  assert.equal(typeof d.hub.checkRepo, "function");
  assert.equal(await d.hub.checkRepo("k", { repo_id: REPO }), "ok");
  assert.equal(keyUnproven(env.s), true);
});
