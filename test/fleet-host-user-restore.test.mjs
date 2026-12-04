// The user-mode host's start-restore (lib/fleet/host/user-restore.mjs; plans/host-stop-save-protocol.md (2) and the
// rulings in plans/g3b-host-build.md): the chain's binding decides, the recorded snapshot exactly, an empty home only on
// positive proof, and the restored entries moved into the home.

import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { tmpDir } from "./tmp-dirs.mjs";
import { STAGE_DIR, parseRestoreFile, startRestore } from "../lib/fleet/host/user-restore.mjs";

const NOW = 1_800_000_000_000;
const REPO = "e".repeat(64), OTHER = "f".repeat(64);
const SNAP = "a".repeat(64), SNAP2 = "b".repeat(64);
const CRED = { v: 1, endpoint: "https://r2.example", bucket: "homes-w", prefix: "p/x/m/y/z", access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };
const snap = (id, path, host = "h") => ({ id, time: "t", tree: "c".repeat(64), host: "sagebrush-host", paths: [path], tags: [`sagebrush.host=${host}`],
  summary: { files_new: 1, files_changed: 0, files_unmodified: 0, total_files_processed: 2, total_bytes_processed: 11, data_added_packed: 9 } });

/** A home, a tmpfs stand-in with restore.json, and an engine stand-in answering by op. */
function setup({ snapshot = SNAP, file } = {}) {
  const root = tmpDir("sb-user-restore-");
  const s = join(root, "state"), home = join(root, "home"), shm = join(root, "shm");
  for (const d of [s, home, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  if (file !== null) {
    writeFileSync(join(shm, "restore.json"), file ?? JSON.stringify({ ...CRED, snapshot }));
    chmodSync(join(shm, "restore.json"), 0o600);
  }
  return { s, home, shm };
}

async function restore(env, { binding = { repo_id: REPO, key_fp: "k" }, key = "pw", whenKey, answers = {}, staleMs, nowFn } = {}) {
  const lines = [], calls = [], ticks = [];
  let held = key;
  const r = await startRestore({
    s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), isTmpfs: () => true,
    binding: typeof binding === "function" ? binding : async () => binding,
    repoKey: () => held, whenKey: whenKey ?? (async () => { held = "pw"; }),
    say: (x) => lines.push(x), now: nowFn ?? (() => NOW), sleep: async () => {}, staleMs,
    every: (fn, ms) => { ticks.push({ fn, ms }); return ticks.length; }, clearEvery: () => {},
    run: async (req, { ctx }) => {
      calls.push(req);
      const a = answers[req.op];
      if (typeof a === "function") return a(req, ctx, ticks);
      if (a) return a;
      if (req.op === "repo") return { ok: true, value: { repo_id: REPO, snapshots: 1 } };
      if (req.op === "snapshots") return { ok: true, value: { snapshots: [snap(SNAP, env.home)] } };
      return { ok: false, code: "request_invalid" };
    },
  });
  return { r, lines, calls, ticks };
}

/** An engine restore that writes the snapshot's home into dest, as the real one does (its entries at the top). */
const writes = (files) => (req, _ctx, ticks) => {
  for (const [name, body] of Object.entries(files)) {
    const p = join(req.dest, name);
    mkdirSync(join(p, ".."), { recursive: true });
    writeFileSync(p, body);
  }
  for (const t of ticks) t.fn();
  writeFileSync(req.digests, "[]");
  return { ok: true, value: { snapshot: req.snapshot, skipped_special: 0, digests_sha256: "d".repeat(64) } };
};

test("never bound (at a fresh head): restored:null, no engine call, but only once the key is held (#258: a host that serves can always make its first save)", async () => {
  const env = setup();
  const { r, lines, calls } = await restore(env, { binding: "never" });
  assert.equal(r.code, 0);
  assert.deepEqual(lines, [{ restored: null }]);
  assert.equal(calls.length, 0);
  // (no key yet: waiting_for_key first, then restored:null once it arrives; never serving without one)
  const waited = await restore(setup(), { binding: "never", key: null });
  assert.deepEqual(waited.lines, [{ restoring: "waiting_for_key" }, { restored: null }]);
  let started = false;
  const p = restore(setup(), { binding: "never", key: null, whenKey: () => new Promise(() => {}) }).then(() => { started = true; });
  await new Promise((res) => setTimeout(res, 30));
  assert.equal(started, false, "no restored line while no key is held");
  void p;
});

test("ended is repo_ended; stale past its bound is stale_chain; a stale answer that turns fresh goes on", async () => {
  assert.deepEqual((await restore(setup(), { binding: "ended" })).lines, [{ restore_failed: "repo_ended" }]);
  let t = NOW;
  const stale = await restore(setup(), { binding: "stale", staleMs: 10_000, nowFn: () => (t += 3000) });
  assert.equal(stale.r.code, 4);
  assert.deepEqual(stale.lines, [{ restore_failed: "stale_chain" }]);
  assert.equal(stale.calls.length, 0, "never acted on");
  let n = 0;
  const later = await restore(setup(), { binding: async () => (n++ < 2 ? "stale" : "never") });
  assert.deepEqual(later.lines, [{ restored: null }]);
});

test("no key yet: waiting_for_key, said again every 60 s, then the restore goes on once the key arrives", async () => {
  const env = setup();
  const { r, lines, ticks } = await restore(env, { key: null, answers: { restore: writes({ "notes.txt": "hi" }) } });
  assert.equal(r.code, 0);
  assert.deepEqual(lines[0], { restoring: "waiting_for_key" });
  assert.equal(ticks[0].ms, 60_000);
});

test("restore.json: missing is storage; without the recorded snapshot, or with a bad one, it is a bad file (error), never 'use the newest'", async () => {
  assert.deepEqual((await restore(setup({ file: null }))).lines.at(-1), { restore_failed: "storage" });
  for (const file of [JSON.stringify(CRED), JSON.stringify({ ...CRED, snapshot: "latest" }), JSON.stringify({ ...CRED, snapshot: "snp_1" })]) {
    const { lines, calls } = await restore(setup({ file }));
    assert.deepEqual(lines.at(-1), { restore_failed: "error" }, file);
    assert.equal(calls.length, 0);
  }
  assert.equal(parseRestoreFile(JSON.stringify({ ...CRED, snapshot: null })).snapshot, null);
});

test("the repository must be the binding's: another repo id, or one that doesn't open, fails; an unreachable store is storage", async () => {
  assert.deepEqual((await restore(setup(), { answers: { repo: { ok: true, value: { repo_id: OTHER, snapshots: 1 } } } })).lines.at(-1), { restore_failed: "repo_mismatch" });
  assert.deepEqual((await restore(setup(), { answers: { repo: { ok: false, code: "open_failed" } } })).lines.at(-1), { restore_failed: "repo_mismatch" });
  assert.deepEqual((await restore(setup(), { answers: { repo: { ok: false, code: "repository_missing" } } })).lines.at(-1), { restore_failed: "repo_mismatch" });
  assert.deepEqual((await restore(setup(), { answers: { repo: { ok: false, code: "destination_unavailable" } } })).lines.at(-1), { restore_failed: "storage" });
});

test("bound with no recorded save: empty ONLY on positive proof (opened, the binding's id, a listing that succeeded with zero)", async () => {
  // (1) zero snapshots: an empty home, said as restored with a null snapshot (not restored:null, which is 'never bound')
  const empty = await restore(setup({ snapshot: null }), { answers: { repo: { ok: true, value: { repo_id: REPO, snapshots: 0 } } } });
  assert.equal(empty.r.code, 0);
  assert.deepEqual(empty.lines.at(-1), { restored: { snapshot: null, bytes: 0 } });
  // (2) any snapshot: never pick one, never serve empty over data
  assert.deepEqual((await restore(setup({ snapshot: null }), { answers: { repo: { ok: true, value: { repo_id: REPO, snapshots: 3 } } } })).lines.at(-1), { restore_failed: "repo_mismatch" });
  // (3) a listing that fails: never empty
  const listing = await restore(setup({ snapshot: null }), { answers: { repo: { ok: false, code: "list_failed" } } });
  assert.equal(listing.r.code, 4);
  assert.ok(listing.lines.at(-1).restore_failed, "a failing listing is restore_failed");
  // (4) a repository that doesn't open, or isn't the binding's: never empty
  assert.deepEqual((await restore(setup({ snapshot: null }), { answers: { repo: { ok: false, code: "open_failed" } } })).lines.at(-1), { restore_failed: "repo_mismatch" });
  assert.deepEqual((await restore(setup({ snapshot: null }), { answers: { repo: { ok: true, value: { repo_id: OTHER, snapshots: 0 } } } })).lines.at(-1), { restore_failed: "repo_mismatch" });
});

test("the recorded snapshot, exactly: two hosts' snapshots in one repo, the recorded one restored; a recorded one that's missing is repo_mismatch", async () => {
  const env = setup({ snapshot: SNAP });
  const { r, calls } = await restore(env, { answers: {
    snapshots: { ok: true, value: { snapshots: [snap(SNAP2, env.home, "other"), snap(SNAP, env.home, "this")] } },
    restore: writes({ "notes.txt": "hi" }) } });
  assert.equal(r.code, 0);
  assert.equal(calls.find((c) => c.op === "restore").snapshot, SNAP, "the recorded one, not the newest");
  const missing = await restore(setup({ snapshot: SNAP }), { answers: { snapshots: { ok: true, value: { snapshots: [snap(SNAP2, env.home)] } } } });
  assert.deepEqual(missing.lines.at(-1), { restore_failed: "repo_mismatch" });
  assert.ok(!missing.calls.some((c) => c.op === "restore"));
});

test("a restore: the saved home's path restored into a staging dir in the home, its entries moved in (replacing a fresh pod's), progress said, staging gone", async () => {
  const env = setup();
  writeFileSync(join(env.home, ".bashrc"), "the image's");
  writeFileSync(join(env.home, "kept.txt"), "not in the snapshot");
  const { r, lines, calls } = await restore(env, { answers: { restore: writes({ ".bashrc": "the student's", "work/a.py": "print(1)" }) } });
  assert.equal(r.code, 0);
  const req = calls.find((c) => c.op === "restore");
  assert.equal(req.path, env.home.replace(/^\/+/, ""));
  assert.equal(req.dest, join(env.home, STAGE_DIR, "home"));
  assert.equal(readFileSync(join(env.home, ".bashrc"), "utf8"), "the student's");
  assert.equal(readFileSync(join(env.home, "work", "a.py"), "utf8"), "print(1)");
  assert.equal(readFileSync(join(env.home, "kept.txt"), "utf8"), "not in the snapshot");
  assert.ok(!existsSync(join(env.home, STAGE_DIR)), "the staging directory is gone");
  assert.ok(lines.some((l) => l.restoring?.total_bytes === 11), "progress against the snapshot's size");
  assert.deepEqual(lines.at(-1), { restored: { snapshot: SNAP, bytes: 11 } });
  assert.deepEqual(readdirSync(env.shm), [], "the credential and its staging are gone from the tmpfs");
});

test("a restore that fails: no_space and others as their words; nothing moved into the home", async () => {
  const env = setup();
  const { r, lines } = await restore(env, { answers: { restore: { ok: false, code: "no_space" } } });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { restore_failed: "no_space" });
  assert.deepEqual(readdirSync(env.home).filter((n) => n !== STAGE_DIR), []);
});

test("a snapshot holding an entry named like the staging directory: never moved over the staging directory itself", async () => {
  const env = setup();
  const { r } = await restore(env, { answers: { restore: writes({ [`${STAGE_DIR}/x`]: "odd", "notes.txt": "hi" }) } });
  assert.equal(r.code, 0);
  assert.equal(readFileSync(join(env.home, "notes.txt"), "utf8"), "hi");
  assert.ok(!existsSync(join(env.home, STAGE_DIR)), "the staging directory is gone, and nothing was moved onto it");
});
