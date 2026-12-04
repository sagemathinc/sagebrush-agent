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
import { DEV_AUD } from "../lib/fleet/host/listener.mjs";

const NOW = Date.now();
const KEY_TEXT = Buffer.alloc(32, 5).toString("base64url");
const HOST = "h".repeat(25) + "a";
const SNAP = "a".repeat(64);
const CRED = { v: 1, endpoint: "https://r2.example", bucket: "homes-w", prefix: "p/x/m/y/z", access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };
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
async function run(env, { locked = false, settled = true, state = "PAIRED", answers = [SAVED], sweep, podUid, cfgSweep } = {}) {
  if (cfgSweep) put(join(env.s, "host.json"), JSON.stringify({ dev_repo_key: true, stop_sweep: true }));
  const lines = [], calls = [], events = [];
  const code = await userSaveOnly(env.s, {
    home: env.home, shm: env.shm, isTmpfs: () => true, out: (l) => lines.push(JSON.parse(l)),
    takeOwnership: async () => { if (locked) throw Object.assign(new Error("held"), { code: "in_progress" }); events.push("lock"); return { release: async () => { events.push("release"); } }; },
    procs: { settle: () => settled },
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
  assert.equal(existsSync(join(s, LAST_STOP_FILE)), false, "a host's start clears the last stop's gate");
  d.recordStop({ restored: true });
  assert.equal(readLastStop(s), true);
  d.recordStop({ restored: false });
  assert.equal(readLastStop(s), false);
});
