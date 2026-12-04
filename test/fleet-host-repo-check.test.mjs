// The repository-key put's repository check (lib/fleet/host/repo-check.mjs, ruling B with the security review's
// K1-K4, and rulings G1/G2): restore.json peeked (never deleted) and the repository opened with the put's key, as
// base64url of its bytes; the repository's id checked against the binding's by the derived engine id; no restore.json,
// "ok" and the key recorded as unproven; the engine's answers mapped (K4: repository_missing is "empty" only when
// control recorded no save); every failure bounded (K2); and a save with an unproven key that won't open says
// repo_key_unproven (K3), per key.

import assert from "node:assert/strict";
import * as realFs from "node:fs";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { tmpDir } from "./tmp-dirs.mjs";
import "../lib/fleet/index.mjs"; // (the crypto backend the core derivations use)
import { REPO_OPEN_CAP, peekFile, repoChecker } from "../lib/fleet/host/repo-check.mjs";
import { repoEngineId, repoPassword } from "../lib/fleet/core/repo-ids.mjs";
import { UNPROVEN_DIR, keyTag, keyUnproven, markKeyUnproven, stopSave } from "../lib/fleet/host/user-save.mjs";
import { startRestore } from "../lib/fleet/host/user-restore.mjs";
import { DEV_AUD } from "../lib/fleet/host/listener.mjs";

const NOW = 1_800_000_000_000;
// (the chain binding's repo_id: 64 lowercase hex digits, the chain's own form)
const REPO = "0123456789abcdef".repeat(4), OTHER = "fedcba9876543210".repeat(4), SNAP = "a".repeat(64);
const KEY = new Uint8Array(32).fill(7), KEY_B = new Uint8Array(32).fill(9);
const CRED = { v: 1, endpoint: "https://r2.example", bucket: "homes-w", prefix: "p/prj_0123456789abcdefghjk/m/mbr_mnpqrstvwxyz01234567/mch_89abcdefghjkmnpqrstv/", access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };
const IDS = { [REPO]: await repoEngineId(REPO), [OTHER]: await repoEngineId(OTHER) };
const OPENED = (snapshots = 2, id = REPO) => ({ ok: true, value: { repo_id: IDS[id], snapshots } });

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
function checker(env, answer = OPENED(), o = {}) {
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

test("the put handler's shapes: a 32-byte key and a 64-hex repo_id; the repository opened with base64url(key) (G2), restore.json left for the restore", async () => {
  const env = setup();
  const { check, calls } = checker(env);
  assert.equal(await check(KEY, { repo_id: REPO }), "ok");
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0].req, { op: "repo" });
  assert.equal(calls[0].key, `${Buffer.from(KEY).toString("base64url")}\n`);
  assert.equal(calls[0].key.length, 44, "43 characters, unpadded");
  assert.equal(calls[0].dest.prefix, CRED.prefix.slice(0, -1), "control's prefix less its one trailing \"/\"");
  assert.ok(existsSync(join(env.shm, "restore.json")), "peeked, never taken: the restore still reads it");
  assert.deepEqual(readdirSync(env.shm), ["restore.json"], "the engine's staging is gone");
  assert.equal(keyUnproven(env.s, KEY), false);
});

test("the spec's vectors (one module, repo-ids.mjs): the password and the engine id; a key that isn't 32 bytes is refused", async () => {
  const v = JSON.parse(readFileSync(new URL("./fixtures/fleet/repo-ids-vectors.json", import.meta.url), "utf8"));
  for (const p of v.password) assert.equal(repoPassword(Uint8Array.from(Buffer.from(p.key_hex, "hex"))), p.password);
  for (const r of v.repo_id) assert.equal(await repoEngineId(r.repo_id), r.engine_id);
  for (const n of [0, 31, 33]) assert.throws(() => repoPassword(new Uint8Array(n)), (e) => e.code === "bad_form");
  for (const bad of ["AAECAwQFBgcICQoLDA0ODw", "A".repeat(64), "a".repeat(63), "a".repeat(65), ` ${"a".repeat(63)}`]) await assert.rejects(repoEngineId(bad), (e) => e.code === "bad_form", bad);
});

test("distinct binary keys are distinct passwords, invalid UTF-8 included; a key view into a larger buffer is its own bytes", async () => {
  const a = new Uint8Array(32).fill(0xff), b = new Uint8Array(32).fill(0xfe);
  assert.notEqual(repoPassword(a), repoPassword(b));
  const seen = [];
  for (const k of [a, b]) { const c = checker(setup()); await c.check(k, { repo_id: REPO }); seen.push(c.calls[0].key); }
  assert.notEqual(seen[0], seen[1]);
  const big = new Uint8Array(64).fill(1); big.set(KEY, 16);
  assert.equal(repoPassword(big.subarray(16, 48)), repoPassword(KEY));
});

test("G1: the repository's id is the binding's derived engine id; another repository, or a recorded save with none in it, is mismatch; repository_missing is empty only with no recorded save (K4)", async () => {
  assert.match(IDS[REPO], /^[0-9a-f]{64}$/);
  assert.notEqual(IDS[REPO], IDS[OTHER]);
  assert.equal(await checker(setup(), OPENED(2, OTHER)).check(KEY, { repo_id: REPO }), "mismatch", "another repository");
  assert.equal(await checker(setup(), { ok: true, value: { repo_id: REPO, snapshots: 2 } }).check(KEY, { repo_id: REPO }), "mismatch", "the binding's own id, not derived, is never a match");
  // (the derived id exactly: an engine id that differs only in case, or is cut short, is another repository)
  assert.equal(await checker(setup(), { ok: true, value: { repo_id: IDS[REPO].toUpperCase(), snapshots: 2 } }).check(KEY, { repo_id: REPO }), "mismatch", "uppercase");
  assert.equal(await checker(setup(), { ok: true, value: { repo_id: IDS[REPO].slice(0, 63), snapshots: 2 } }).check(KEY, { repo_id: REPO }), "mismatch", "truncated");
  assert.equal(await checker(setup(), { ok: true, value: { repo_id: `${IDS[REPO]}0`, snapshots: 2 } }).check(KEY, { repo_id: REPO }), "mismatch", "one too long");
  assert.equal(await checker(setup(), OPENED(0)).check(KEY, { repo_id: REPO }), "mismatch", "control recorded a save the repo lacks");
  assert.equal(await checker(setup({ snapshot: null }), OPENED(0)).check(KEY, { repo_id: REPO }), "ok", "bound, never saved");
  const missing = { ok: false, code: "repository_missing" };
  assert.equal(await checker(setup({ snapshot: null }), missing).check(KEY, { repo_id: REPO }), "empty", "no recorded save: a first start");
  assert.equal(await checker(setup(), missing).check(KEY, { repo_id: REPO }), "mismatch", "a recorded save and no repository: fail closed");
});

test("no restore.json (a re-key to a serving host): ok on the binding alone, no engine call, and THAT key recorded as unproven (K3)", async () => {
  const env = setup({ file: null });
  const { check, calls } = checker(env);
  assert.equal(await check(KEY, { repo_id: REPO }), "ok");
  assert.equal(calls.length, 0);
  assert.equal(keyUnproven(env.s, KEY), true);
  assert.equal(keyUnproven(env.s, KEY_B), false, "per key");
  assert.deepEqual(readdirSync(join(env.s, UNPROVEN_DIR)), [keyTag(KEY)]);
  assert.ok(!readdirSync(join(env.s, UNPROVEN_DIR))[0].includes(repoPassword(KEY)), "named by a hash, never the key or its password");
  // (a later check that does open the repository with it proves it)
  writeFileSync(join(env.shm, "restore.json"), JSON.stringify({ ...CRED, snapshot: SNAP })); chmodSync(join(env.shm, "restore.json"), 0o600);
  assert.equal(await check(KEY, { repo_id: REPO }), "ok");
  assert.equal(keyUnproven(env.s, KEY), false);
});

test("K2: every failure counts (open failures, an expired credential, an engine that throws); after REPO_OPEN_CAP in a row the throw is repo_open_failed, said once; a success resets it", async () => {
  const env = setup();
  let answer = { ok: false, code: "open_failed" };
  const { check, lines } = checker(env, () => (answer instanceof Error ? (() => { throw answer; })() : answer));
  for (let i = 1; i < REPO_OPEN_CAP; i++) await assert.rejects(check(KEY, { repo_id: REPO }), (e) => e.code === "busy", `failure ${i}`);
  await assert.rejects(check(KEY, { repo_id: REPO }), (e) => e.code === "repo_open_failed");
  await assert.rejects(check(KEY, { repo_id: REPO }), (e) => e.code === "repo_open_failed", "stays failed, never ok or busy");
  assert.deepEqual(lines, [{ repo_key: "repo_open_failed" }], "said once");
  answer = OPENED(1);
  assert.equal(await check(KEY, { repo_id: REPO }), "ok");
  answer = new Error("spawn");
  await assert.rejects(check(KEY, { repo_id: REPO }), (e) => e.code === "busy", "an engine that throws counts, from zero again");
  // (a credential that stays expired reaches the cap too)
  const expired = checker(setup({ file: JSON.stringify({ ...CRED, expires_at: NOW + 10_000, snapshot: SNAP }) }));
  const codes = [];
  for (let i = 0; i < REPO_OPEN_CAP + 1; i++) await expired.check(KEY, { repo_id: REPO }).catch((e) => codes.push(e.code));
  assert.deepEqual(codes, [...Array(REPO_OPEN_CAP - 1).fill("busy"), "repo_open_failed", "repo_open_failed"]);
  assert.equal(expired.calls.length, 0);
});

test("a handoff directory that can't be looked at (not ENOENT) is a counted failure, never 'no credential': no ok, no mark", async () => {
  const env = setup();
  const fsx = { ...realFs, lstatSync: (p, ...a) => (String(p) === env.shm ? (() => { throw Object.assign(new Error("EIO"), { code: "EIO" }); })() : realFs.lstatSync(p, ...a)) };
  const c = checker(env, OPENED(), { fsx });
  await assert.rejects(c.check(KEY, { repo_id: REPO }), (e) => e.code === "busy");
  assert.equal(c.calls.length, 0);
  assert.equal(keyUnproven(env.s, KEY), false);
  // (a handoff directory that isn't there at all is no credential: ok and unproven, as above)
  const gone = setup({ file: null });
  realFs.rmdirSync(gone.shm);
  assert.equal(await checker(gone).check(KEY, { repo_id: REPO }), "ok");
  assert.equal(keyUnproven(gone.s, KEY), true);
});

test("K2 for the handoff file and the mark: an I/O error reading restore.json, or a mark that can't be written, counts toward the cap, never invalid or busy forever", async () => {
  const eio = (code) => () => { throw Object.assign(new Error(code), { code }); };
  const capped = [...Array(REPO_OPEN_CAP - 1).fill("busy"), "repo_open_failed", "repo_open_failed"];
  for (const [what, patch, file] of [
    ["EIO opening restore.json", (env) => ({ openSync: (p, ...a) => (String(p) === join(env.shm, "restore.json") ? eio("EIO")() : realFs.openSync(p, ...a)) }), undefined],
    ["EIO reading restore.json", (env) => { const fds = new Set(); return {
      openSync: (p, ...a) => { const fd = realFs.openSync(p, ...a); if (String(p) === join(env.shm, "restore.json")) fds.add(fd); return fd; },
      readFileSync: (f, ...a) => (typeof f === "number" && fds.has(f) ? eio("EIO")() : realFs.readFileSync(f, ...a)) }; }, undefined],
    ["ENOSPC writing the mark", (env) => ({ writeFileSync: (p, ...a) => (String(p).includes(`/${UNPROVEN_DIR}/`) ? eio("ENOSPC")() : realFs.writeFileSync(p, ...a)) }), null],
  ]) {
    const env = setup({ file });
    const c = checker(env, OPENED(), { fsx: { ...realFs, ...patch(env) } });
    const codes = [];
    for (let i = 0; i < REPO_OPEN_CAP + 1; i++) await c.check(KEY, { repo_id: REPO }).then((v) => codes.push(v), (e) => codes.push(e.code));
    assert.deepEqual(codes, capped, what);
    assert.deepEqual(c.lines.filter((l) => l.repo_key), [{ repo_key: "repo_open_failed" }], `${what}: said once`);
    assert.equal(c.calls.length, 0, what);
  }
  // (a restore.json that is a link, or not this user's private file, is still a bad input)
  const env = setup({ file: null });
  writeFileSync(join(env.home, "x.json"), "{}"); chmodSync(join(env.home, "x.json"), 0o600);
  symlinkSync(join(env.home, "x.json"), join(env.shm, "restore.json"));
  await assert.rejects(checker(env).check(KEY, { repo_id: REPO }), (e) => e.code === "invalid");
});

test("a staging write that fails, and whose cleanup fails, is said (staging_left) and counted", async () => {
  const env = setup();
  const fsx = { ...realFs,
    writeFileSync: (p, ...a) => (String(p).endsWith("/secrets/dest") ? (() => { throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" }); })() : realFs.writeFileSync(p, ...a)),
    rmSync: (p, ...a) => (String(p).includes("/check-") ? undefined : realFs.rmSync(p, ...a)) };
  const c = checker(env, OPENED(), { fsx });
  await assert.rejects(c.check(KEY, { repo_id: REPO }), (e) => e.code === "busy");
  assert.ok(c.lines.some((l) => l.warning === "staging_left"));
  assert.equal(c.calls.length, 0);
});

test("bad inputs are invalid, never a pass: an empty or missing key, a repo_id that isn't one string of the grammar, a malformed restore.json, a handoff directory that isn't private", async () => {
  for (const [key, args, what] of [
    ["k".repeat(32), { repo_id: REPO }, "a text key"], [new Uint8Array(0), { repo_id: REPO }, "empty"], [new Uint8Array(31), { repo_id: REPO }, "31 bytes"], [new Uint8Array(33), { repo_id: REPO }, "33 bytes"],
    [null, { repo_id: REPO }, "no key"], [Array(32).fill(1), { repo_id: REPO }, "an array key"],
    [KEY, { repo_id: [REPO] }, "a one-element array"], [KEY, { repo_id: "x" }, "too short"], [KEY, { repo_id: "Rp0-repo_id_22chars_xy" }, "22 base64url (the withdrawn form)"], [KEY, { repo_id: REPO.toUpperCase() }, "uppercase"], [KEY, { repo_id: REPO.slice(0, 63) }, "63 digits"], [KEY, {}, "none"], [KEY, undefined, "no args"],
  ]) {
    const env = setup({ file: null });
    await assert.rejects(checker(env).check(key, args), (e) => e.code === "invalid", what);
    assert.equal(existsSync(join(env.s, UNPROVEN_DIR)), false, `${what}: nothing recorded`);
  }
  await assert.rejects(checker(setup({ file: "{nope" })).check(KEY, { repo_id: REPO }), (e) => e.code === "invalid");
  // (a link into the home in place of the handoff directory: never read from, and its file kept)
  const env = setup({ file: null });
  const mine = join(env.home, "notes");
  mkdirSync(mine, { mode: 0o700 });
  writeFileSync(join(mine, "restore.json"), "the member's"); chmodSync(join(mine, "restore.json"), 0o600);
  realFs.rmdirSync(env.shm); symlinkSync(mine, env.shm);
  const c = checker(env);
  await assert.rejects(c.check(KEY, { repo_id: REPO }), (e) => e.code === "invalid");
  assert.equal(c.calls.length, 0);
  assert.equal(readFileSync(join(mine, "restore.json"), "utf8"), "the member's");
  assert.equal(keyUnproven(env.s, KEY), false, "a refused check records nothing");
});

test("a key's unproven mark is named by its 32 bytes only: any other form is refused, never a mark that nothing looks up", () => {
  const env = setup({ file: null });
  for (const bad of [repoPassword(KEY), new Uint8Array(31), new Uint8Array(33), Array.from(KEY)]) {
    assert.throws(() => keyTag(bad), TypeError);
    assert.throws(() => markKeyUnproven(env.s, bad), TypeError);
  }
  assert.equal(existsSync(join(env.s, UNPROVEN_DIR)), false);
  assert.equal(keyUnproven(env.s, null), false);
});

test("peekFile: a private file is read and left; a link or another mode is refused and left; none is null", () => {
  const dir = tmpDir("sb-repo-check-peek-");
  const p = join(dir, "f");
  assert.equal(peekFile(p), null);
  writeFileSync(p, "x"); chmodSync(p, 0o600);
  assert.equal(peekFile(p), "x");
  assert.ok(existsSync(p));
  chmodSync(p, 0o644);
  assert.throws(() => peekFile(p), (e) => e.code === "invalid");
  assert.throws(() => peekFile(p, { fsx: { ...realFs, openSync: () => { throw Object.assign(new Error("EIO"), { code: "EIO" }); } } }), (e) => e.code === "io");
  assert.ok(existsSync(p), "refused, never deleted");
  symlinkSync(p, join(dir, "l"));
  assert.throws(() => peekFile(join(dir, "l")), (e) => e.code === "invalid");
});

// ---- K3 at the save and the restore, per key ---------------------------------------------------------------------

const STOP = { v: 1, stop: { deadline_at_ms: NOW + 600_000, uploads: 8 } };
const SAVE_KEY = new Uint8Array(32).fill(3);
function saveEnv() {
  const root = tmpDir("sb-repo-check-save-");
  const s = join(root, "state"), home = join(root, "home"), shm = join(root, "shm");
  for (const d of [s, home, shm]) mkdirSync(d, { mode: 0o700 });
  const put = (p, t) => { writeFileSync(p, t); chmodSync(p, 0o600); };
  put(join(s, "stop.json"), JSON.stringify(STOP));
  put(join(shm, "save.json"), JSON.stringify(CRED));
  put(join(s, "repo.key"), `${repoPassword(SAVE_KEY)}\n`);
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

test("K3: with the save's key unproven, a repository that won't open (or isn't there) is save_failed repo_key_unproven, exit 4, and never an init", async () => {
  for (const code of ["open_failed", "repository_missing", "config_invalid"]) {
    const env = saveEnv();
    markKeyUnproven(env.s, SAVE_KEY);
    const { r, lines, calls } = await save(env, [{ ok: false, code }]);
    assert.equal(r.code, 4, code);
    assert.deepEqual(lines.at(-1), { save_failed: "repo_key_unproven" }, code);
    assert.deepEqual(calls, ["backup"], `${code}: no init with an unproven key`);
    assert.equal(keyUnproven(env.s, SAVE_KEY), true, "still unproven");
  }
  // (another key's mark says nothing about this one: a first save as before)
  const env = saveEnv();
  markKeyUnproven(env.s, KEY_B);
  const first = await save(env, [{ ok: false, code: "repository_missing" }, { ok: true, value: {} }, SAVED]);
  assert.deepEqual(first.calls, ["backup", "init", "backup"]);
  assert.equal(first.r.code, 0);
  assert.equal(keyUnproven(env.s, KEY_B), true, "the other key's mark is left");
  assert.deepEqual((await save(saveEnv(), [{ ok: false, code: "open_failed" }])).lines.at(-1), { save_failed: "storage" });
});

test("K3: a save that succeeds with its unproven key proves that key only; a save that fails otherwise keeps it", async () => {
  const env = saveEnv();
  markKeyUnproven(env.s, SAVE_KEY);
  markKeyUnproven(env.s, KEY_B);
  const { r } = await save(env, [SAVED]);
  assert.equal(r.code, 0);
  assert.equal(keyUnproven(env.s, SAVE_KEY), false);
  assert.equal(keyUnproven(env.s, KEY_B), true);
  const env2 = saveEnv();
  markKeyUnproven(env2.s, SAVE_KEY);
  await save(env2, [{ ok: false, code: "quota_exceeded" }]);
  assert.equal(keyUnproven(env2.s, SAVE_KEY), true);
});

test("K3: a restore that opens the repository proves ITS key, never another's; a failed one keeps the record", async () => {
  const run = (repo) => async (req) => (req.op === "repo" ? repo : req.op === "snapshots" ? { ok: true, value: { snapshots: [] } } : { ok: false, code: "request_invalid" });
  for (const [repo, proven] of [[{ ok: true, value: { repo_id: "a".repeat(64), snapshots: 0 } }, true], [{ ok: false, code: "open_failed" }, false]]) {
    const env = setup({ snapshot: null });
    markKeyUnproven(env.s, SAVE_KEY);
    markKeyUnproven(env.s, KEY_B);
    const lines = [];
    await startRestore({ s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), isTmpfs: () => true,
      binding: async () => ({ repo_id: "a".repeat(64), key_fp: "k" }), repoKey: () => SAVE_KEY, whenKey: async () => {}, say: (x) => lines.push(x),
      now: () => NOW, sleep: async () => {}, every: () => 1, clearEvery: () => {}, run: run(repo) });
    assert.equal(keyUnproven(env.s, SAVE_KEY), !proven, JSON.stringify(lines.at(-1)));
    assert.equal(keyUnproven(env.s, KEY_B), true, "another key's mark is never cleared by this restore");
  }
});

test("end to end: a put with no restore.json, then a save with that same key whose repository won't open, is repo_key_unproven, held, never an init", async () => {
  const env = saveEnv();
  // (the save holds the key as its rustic password: here a DEV key file, as the put's key would be once wired (G3))
  writeFileSync(join(env.s, "repo.key"), `${repoPassword(KEY)}\n`); chmodSync(join(env.s, "repo.key"), 0o600);
  const c = checker({ ...env, shm: join(env.s, "no-handoff") });
  assert.equal(await c.check(KEY, { repo_id: REPO }), "ok");
  assert.equal(c.calls.length, 0, "accepted without the open proof");
  for (const code of ["open_failed", "repository_missing"]) {
    const { r, lines, calls } = await save(env, [{ ok: false, code }]);
    assert.equal(r.code, 4, code);
    assert.deepEqual(lines.at(-1), { save_failed: "repo_key_unproven" }, code);
    assert.deepEqual(calls, ["backup"], `${code}: never an init with the unproven key`);
    writeFileSync(join(env.s, "stop.json"), JSON.stringify(STOP)); chmodSync(join(env.s, "stop.json"), 0o600);
    writeFileSync(join(env.shm, "save.json"), JSON.stringify(CRED)); chmodSync(join(env.shm, "save.json"), 0o600);
  }
  // (and once a save opens the repository with it, the key is proven)
  assert.equal((await save(env, [SAVED])).r.code, 0);
  assert.equal(keyUnproven(env.s, KEY), false);
});

test("user mode: hub.checkRepo is the repository check, made once", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const env = setup({ file: null });
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: () => {}, listen: [], shm: env.shm, home: env.home, isTmpfs: () => true });
  assert.equal(typeof d.hub.checkRepo, "function");
  assert.equal(await d.hub.checkRepo(KEY, { repo_id: REPO }), "ok");
  assert.equal(keyUnproven(env.s, KEY), true);
});
