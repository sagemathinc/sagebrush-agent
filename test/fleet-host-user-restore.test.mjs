// The user-mode host's start-restore (lib/fleet/host/user-restore.mjs; plans/host-stop-save-protocol.md (2) and the
// rulings in plans/g3b-host-build.md): the chain's binding decides, the recorded snapshot exactly, an empty home only on
// positive proof, and the restored entries moved into the home.

import assert from "node:assert/strict";
import * as realFs from "node:fs";
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, readlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { tmpDir } from "./tmp-dirs.mjs";
import { STAGE_DIR, STAGE_MARK, STAGE_RECORDS, parseRestoreFile, startRestore } from "../lib/fleet/host/user-restore.mjs";

const NOW = 1_800_000_000_000;
// (a repository key: its 32 bytes, as save and restore hold it; a DEV repo.key holds its base64url)
const KEYB = new Uint8Array(32).fill(5), KEY_TEXT = Buffer.from(KEYB).toString("base64url");
const REPO = "e".repeat(64), OTHER = "f".repeat(64);
const SNAP = "a".repeat(64), SNAP2 = "b".repeat(64);
const CRED = { v: 1, endpoint: "https://r2.example", bucket: "homes-w", prefix: "p/prj_0123456789abcdefghjk/m/mbr_mnpqrstvwxyz01234567/mch_89abcdefghjkmnpqrstv/", access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };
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

async function restore(env, { binding = { repo_id: REPO, key_fp: "k" }, key = KEYB, whenKey, answers = {}, staleMs, nowFn, signal, fsx, homeLinks } = {}) {
  const lines = [], calls = [], ticks = [], signals = [];
  let held = key;
  const r = await startRestore({
    s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), isTmpfs: () => true,
    binding: typeof binding === "function" ? binding : async () => binding,
    repoKey: () => (held instanceof Uint8Array ? new Uint8Array(held) : held), whenKey: whenKey ?? (async () => { held = KEYB; }),
    say: (x) => lines.push(x), now: nowFn ?? (() => NOW), sleep: async () => {}, staleMs, signal, ...(fsx ? { fsx } : {}), ...(homeLinks ? { homeLinks } : {}),
    every: (fn, ms) => { ticks.push({ fn, ms }); return ticks.length; }, clearEvery: () => {},
    run: async (req, { ctx, signal: sg }) => {
      calls.push(req);
      signals.push(sg);
      const a = answers[req.op];
      if (typeof a === "function") return a(req, ctx, ticks);
      if (a) return a;
      if (req.op === "repo") return { ok: true, value: { repo_id: REPO, snapshots: 1 } };
      if (req.op === "snapshots") return { ok: true, value: { snapshots: [snap(SNAP, env.home)] } };
      return { ok: false, code: "request_invalid" };
    },
  });
  return { r, lines, calls, ticks, signals };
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
  const env = setup({ snapshot: null });
  const { r, lines, calls } = await restore(env, { binding: "never" });
  assert.equal(r.code, 0);
  assert.deepEqual(lines, [{ restored: null }]);
  assert.equal(calls.length, 0);
  assert.ok(!existsSync(join(env.shm, "restore.json")), "read and deleted");
  // (no restore.json at all: a new machine, still restored:null)
  assert.deepEqual((await restore(setup({ file: null }), { binding: "never" })).lines, [{ restored: null }]);
  // (no key yet: waiting_for_key first, then restored:null once it arrives; never serving without one)
  const waited = await restore(setup({ snapshot: null }), { binding: "never", key: null });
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
  const later = await restore(setup({ snapshot: null }), { binding: async () => (n++ < 2 ? "stale" : "never") });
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
  // (a repository that won't open: a store failing mid-open, as the engine reports it; never served)
  assert.deepEqual((await restore(setup(), { answers: { repo: { ok: false, code: "open_failed" } } })).lines.at(-1), { restore_failed: "storage" });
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
  assert.deepEqual((await restore(setup({ snapshot: null }), { answers: { repo: { ok: false, code: "open_failed" } } })).lines.at(-1), { restore_failed: "storage" });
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
  assert.ok(req.dest.startsWith(join(env.home, `${STAGE_DIR}-`)) && req.dest.endsWith("/home"), req.dest);
  assert.equal(readFileSync(join(env.home, ".bashrc"), "utf8"), "the student's");
  assert.equal(readFileSync(join(env.home, "work", "a.py"), "utf8"), "print(1)");
  assert.equal(readFileSync(join(env.home, "kept.txt"), "utf8"), "not in the snapshot");
  assert.deepEqual(readdirSync(env.home).filter((n) => n.startsWith(STAGE_DIR)), [], "the staging directory is gone");
  assert.ok(lines.some((l) => l.restoring?.total_bytes === 11), "progress against the snapshot's size");
  assert.deepEqual(lines.at(-1), { restored: { snapshot: SNAP, bytes: 11 } });
  assert.deepEqual(readdirSync(env.shm), [], "the credential and its staging are gone from the tmpfs");
});

test("GPU layout C: a snapshot's real ~/local is kept as local.saved-<date> and our link put back before serving; the restored line says so", async () => {
  const env = setup();
  const homeLinks = [{ name: "local", target: "/local/mbr_one" }];
  const { r, lines } = await restore(env, { homeLinks, answers: { restore: writes({ "local/keep": "work", "notes.md": "n" }) } });
  assert.equal(r.code, 0);
  const date = new Date(NOW).toISOString().slice(0, 10);
  assert.equal(readFileSync(join(env.home, `local.saved-${date}`, "keep"), "utf8"), "work");
  assert.equal(readlinkSync(join(env.home, "local")), "/local/mbr_one");
  assert.equal(lines.at(-1).restored.local_saved, `local.saved-${date}`);
  // (without local_link in host.json: today's behaviour, the snapshot's ~/local as it was, no local_saved)
  const plain = setup();
  const p = await restore(plain, { answers: { restore: writes({ "local/keep": "work" }) } });
  assert.equal(p.r.code, 0);
  assert.ok(lstatSync(join(plain.home, "local")).isDirectory());
  assert.equal(p.lines.at(-1).restored.local_saved, undefined);
});

test("GPU layout C: a rescue that can't be done safely fails the restore (held: nothing saved over the member's ~/local)", async () => {
  const env = setup();
  const date = new Date(NOW).toISOString().slice(0, 10);
  for (let i = 1; i <= 16; i++) mkdirSync(join(env.home, `local.saved-${date}${i === 1 ? "" : `-${i}`}`));
  const { r, lines } = await restore(env, { homeLinks: [{ name: "local", target: "/local/mbr_one" }], answers: { restore: writes({ "local/keep": "work" }) } });
  assert.equal(r.code, 4);
  assert.ok(lines.some((l) => l.warning === "home_link_rescue_failed"));
  assert.deepEqual(lines.at(-1), { restore_failed: "error" });
  assert.equal(readFileSync(join(env.home, "local", "keep"), "utf8"), "work", "the member's ~/local is untouched");
});

test("GPU layout C: the host's state under ~/local (XDG_STATE_HOME=~/local/state) fails the restore, the lock still at its configured path", async () => {
  const root = tmpDir("sb-user-restore-xdglocal-");
  const home = join(root, "home"), s = join(home, "local", "state", "sagebrush"), shm = join(root, "shm");
  for (const d of [s, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  writeFileSync(join(s, "lock"), "held");
  writeFileSync(join(shm, "restore.json"), JSON.stringify({ ...CRED, snapshot: SNAP })); chmodSync(join(shm, "restore.json"), 0o600);
  const { r, lines } = await restore({ s, home, shm }, { homeLinks: [{ name: "local", target: "/local/mbr_one" }], answers: { restore: writes({ "local/keep": "work" }) } });
  assert.equal(r.code, 4);
  assert.ok(lines.some((l) => l.warning === "home_link_rescue_failed"));
  assert.deepEqual(lines.at(-1), { restore_failed: "error" });
  assert.equal(readFileSync(join(s, "lock"), "utf8"), "held", "the lock is where it was configured");
  assert.ok(lstatSync(join(home, "local")).isDirectory(), "~/local not moved");
});

test("GPU layout C: the host's state reached through a ~/local link (configured under ~/local): the link is never replaced, the restore fails", async () => {
  const root = tmpDir("sb-user-restore-xdglink-");
  const home = join(root, "home"), elsewhere = join(root, "scratch"), shm = join(root, "shm");
  for (const d of [home, join(elsewhere, "state", "sagebrush"), shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  realFs.symlinkSync(elsewhere, join(home, "local"));
  const s = join(home, "local", "state", "sagebrush");
  mkdirSync(join(s, "backup-cache"));
  writeFileSync(join(s, "lock"), "held");
  writeFileSync(join(shm, "restore.json"), JSON.stringify({ ...CRED, snapshot: SNAP })); chmodSync(join(shm, "restore.json"), 0o600);
  const { r, lines } = await restore({ s, home, shm }, { homeLinks: [{ name: "local", target: "/local/mbr_one" }], answers: { restore: writes({ "notes.md": "n" }) } });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { restore_failed: "error" });
  assert.equal(readlinkSync(join(home, "local")), elsewhere, "the link the state is reached through is untouched");
  assert.equal(readFileSync(join(s, "lock"), "utf8"), "held");
});

test("GPU layout C: the engine cache reached through a foreign ~/local link: the restore fails, the link intact, the cache still reachable", async () => {
  const root = tmpDir("sb-user-restore-cachelink-");
  const home = join(root, "home"), s = join(root, "state"), elsewhere = join(root, "scratch"), shm = join(root, "shm");
  for (const d of [home, s, join(elsewhere, "cache"), shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  writeFileSync(join(elsewhere, "cache", "marker"), "m");
  realFs.symlinkSync(elsewhere, join(home, "local"));
  realFs.symlinkSync(join(home, "local", "cache"), join(s, "backup-cache"));
  writeFileSync(join(shm, "restore.json"), JSON.stringify({ ...CRED, snapshot: SNAP })); chmodSync(join(shm, "restore.json"), 0o600);
  const { r, lines } = await restore({ s, home, shm }, { homeLinks: [{ name: "local", target: "/local/mbr_one" }], answers: { restore: writes({ "notes.md": "n" }) } });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { restore_failed: "error" });
  assert.equal(readlinkSync(join(home, "local")), elsewhere);
  assert.equal(readFileSync(join(s, "backup-cache", "marker"), "utf8"), "m");
});

test("a restore that fails: no_space and others as their words; nothing moved into the home", async () => {
  const env = setup();
  const { r, lines } = await restore(env, { answers: { restore: { ok: false, code: "no_space" } } });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { restore_failed: "no_space" });
  assert.deepEqual(readdirSync(env.home).filter((n) => n !== STAGE_DIR), []);
});

test("a member's entry named like the staging directory is the member's: the snapshot's version installed, the fresh one replaced", async () => {
  const env = setup();
  mkdirSync(join(env.home, STAGE_DIR));
  writeFileSync(join(env.home, STAGE_DIR, "x"), "the image's");
  const { r } = await restore(env, { answers: { restore: writes({ [`${STAGE_DIR}/x`]: "the student's", "notes.txt": "hi" }) } });
  assert.equal(r.code, 0);
  assert.equal(readFileSync(join(env.home, STAGE_DIR, "x"), "utf8"), "the student's");
  assert.equal(readFileSync(join(env.home, "notes.txt"), "utf8"), "hi");
  assert.deepEqual(readdirSync(env.home).filter((n) => n.startsWith(`${STAGE_DIR}-`)), [], "the host's own staging is gone");
});
// ---- round 1's findings (TESTS and Codex)

test("a failed snapshots listing is restore_failed, the home untouched (never 'restored')", async () => {
  const env = setup();
  writeFileSync(join(env.home, "mine.txt"), "x");
  const { r, lines, calls } = await restore(env, { answers: { snapshots: { ok: false, code: "list_failed" } } });
  assert.equal(r.code, 4);
  assert.ok(lines.at(-1).restore_failed, JSON.stringify(lines.at(-1)));
  assert.ok(!calls.some((c) => c.op === "restore"));
  assert.deepEqual(readdirSync(env.home), ["mine.txt"]);
});

test("a stopped start: the engine call gets the signal; once stopped nothing is moved in and nothing is said", async () => {
  const env = setup();
  const stop = new AbortController();
  let seen = null;
  const { r, lines } = await restore(env, { signal: stop.signal, answers: { restore: (req, ctx, ticks) => { stop.abort(); return writes({ "notes.txt": "hi" })(req, ctx, ticks); } },
    run: undefined });
  assert.equal(r.code, 4);
  assert.equal(r.aborted, true);
  assert.ok(!lines.some((l) => l.restored !== undefined || l.restore_failed), "no end line from a stopped start");
  assert.ok(!existsSync(join(env.home, "notes.txt")), "nothing moved in");
  assert.deepEqual(readdirSync(env.home).filter((n) => n.startsWith(STAGE_DIR)), []);
  void seen;
});

test("a move that fails part way puts everything back: the originals intact, nothing of the snapshot in the home", async () => {
  // (directories, so an undone step can't be papered over by a rename that replaces a file)
  const env = setup();
  for (const d of ["a", "b"]) { mkdirSync(join(env.home, d)); writeFileSync(join(env.home, d, "orig"), `orig ${d}`); }
  let installs = 0;
  const fsx = { ...realFs, renameSync: (from, to) => {
    if (String(from).includes(`/${STAGE_DIR}-`) && String(from).includes("/home/") && !String(to).includes(`/${STAGE_DIR}-`) && ++installs === 2) throw Object.assign(new Error("EIO"), { code: "EIO" });
    return realFs.renameSync(from, to);
  } };
  const { r, lines } = await restore(env, { fsx, answers: { restore: writes({ "a/new": "new a", "b/new": "new b" }) } });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { restore_failed: "error" });
  for (const d of ["a", "b"]) assert.deepEqual(readdirSync(join(env.home, d)), ["orig"], `${d}: the original, and nothing restored`);
  assert.deepEqual(readdirSync(env.home).filter((n) => n.startsWith(STAGE_DIR)), [], "rolled back: staging gone");
});
test("names are moved by their own bytes: a name that isn't UTF-8 and a different one that decodes alike both survive", async () => {
  const env = setup();
  const lossy = Buffer.concat([Buffer.from("f"), Buffer.from([0xff])]);   // (raw 0xff: not UTF-8)
  writeFileSync(join(env.home, "f\ufffd"), "the fresh one");               // (U+FFFD, what 0xff decodes to)
  const writeRaw = (req, _ctx, ticks) => {
    writeFileSync(Buffer.concat([Buffer.from(`${req.dest}/`), lossy]), "the saved one");
    for (const t of ticks) t.fn();
    writeFileSync(req.digests, "[]");
    return { ok: true, value: { snapshot: req.snapshot, skipped_special: 0, digests_sha256: "d".repeat(64) } };
  };
  const { r } = await restore(env, { answers: { restore: writeRaw } });
  assert.equal(r.code, 0);
  assert.equal(readFileSync(join(env.home, "f\ufffd"), "utf8"), "the fresh one");
  assert.equal(readFileSync(Buffer.concat([Buffer.from(`${env.home}/`), lossy]), "utf8"), "the saved one");
});

test("a staging write that fails leaves no key or credential behind", async () => {
  const env = setup();
  const fsx = { ...realFs, writeFileSync: (p, ...a) => { if (String(p).endsWith("/secrets/dest")) throw Object.assign(new Error("EIO"), { code: "EIO" }); return realFs.writeFileSync(p, ...a); } };
  const { r, lines } = await restore(env, { fsx });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { restore_failed: "error" });
  assert.deepEqual(readdirSync(env.shm), [], "no staged key or credential");
});

test("a full home filesystem is no_space; the byte count is what was restored, not what was already there", async () => {
  const env = setup();
  const fsx = { ...realFs, mkdtempSync: (p, ...a) => { if (String(p).includes(STAGE_DIR)) throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" }); return realFs.mkdtempSync(p, ...a); } };
  assert.deepEqual((await restore(env, { fsx })).lines.at(-1), { restore_failed: "no_space" });
  const env2 = setup();
  writeFileSync(join(env2.home, "unrelated"), "12345678");
  const nosummary = { ok: true, value: { snapshots: [{ ...snap(SNAP, env2.home), summary: null }] } };
  const { lines } = await restore(env2, { answers: { snapshots: nosummary, restore: writes({ "two": "ab" }) } });
  assert.deepEqual(lines.at(-1), { restored: { snapshot: SNAP, bytes: 2 } });
});

test("user mode reads start_restore when the start reaches the restore (after the lock): a setting written late is the one acted on; off, nothing is said", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const { DEV_AUD } = await import("../lib/fleet/host/listener.mjs");
  const env = setup({ snapshot: null });
  const out = [];
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: (l) => out.push(JSON.parse(l)), listen: [], shm: env.shm, home: env.home, isTmpfs: () => true });
  const hostJson = (o) => { writeFileSync(join(env.s, "host.json"), JSON.stringify(o)); chmodSync(join(env.s, "host.json"), 0o600); };
  // (off: the start goes on, no restore line)
  hostJson({ start_restore: false });
  assert.deepEqual(await d.startRestore({ pin: { aud: DEV_AUD }, signal: new AbortController().signal }), { code: 0 });
  assert.deepEqual(out, []);
  // (turned on after the host's dependencies were built: still acted on, here a DEV binding that says the repo ended)
  hostJson({ start_restore: true, dev_binding: "never", dev_repo_key: true });
  writeFileSync(join(env.s, "repo.key"), `${KEY_TEXT}\n`); chmodSync(join(env.s, "repo.key"), 0o600);
  const r = await d.startRestore({ pin: { aud: DEV_AUD }, signal: new AbortController().signal });
  assert.equal(r.code, 0);
  assert.deepEqual(out.at(-1), { v: 1, restored: null });
  // (a host.json that is there but can't be read is never "restore off": the start fails, so nothing empty is served)
  realFs.rmSync(join(env.s, "host.json"));
  mkdirSync(join(env.s, "host.json"));
  assert.deepEqual(await d.startRestore({ pin: { aud: DEV_AUD }, signal: new AbortController().signal }), { code: 4 });
  assert.deepEqual(out.at(-1), { v: 1, restore_failed: "error" });
  // (and a missing one is every option off: no restore, no line)
  realFs.rmdirSync(join(env.s, "host.json"));
  const before = out.length;
  assert.deepEqual(await d.startRestore({ pin: { aud: DEV_AUD }, signal: new AbortController().signal }), { code: 0 });
  assert.equal(out.length, before);
});

test("the host's own state inside the home is never replaced: ~/.local is merged into, ~/.local/state/sagebrush untouched", async () => {
  const root = tmpDir("sb-user-restore-statehome-");
  const home = join(root, "home"), s = join(home, ".local", "state", "sagebrush"), shm = join(root, "shm");
  for (const d of [s, shm, join(home, ".local", "bin")]) mkdirSync(d, { recursive: true, mode: 0o700 });
  writeFileSync(join(s, "host.json"), "{}");
  writeFileSync(join(s, "repo.key"), "the host's");
  writeFileSync(join(home, ".local", "bin", "tool"), "the image's");
  writeFileSync(join(shm, "restore.json"), JSON.stringify({ ...CRED, snapshot: SNAP })); chmodSync(join(shm, "restore.json"), 0o600);
  const lines = [];
  const r = await startRestore({
    s, home, shm, cache: join(s, "backup-cache"), isTmpfs: () => true, binding: async () => ({ repo_id: REPO, key_fp: "k" }), repoKey: () => KEYB, whenKey: async () => {},
    say: (x) => lines.push(x), now: () => NOW, sleep: async () => {}, every: (fn) => { fn(); return 1; }, clearEvery: () => {},
    run: async (req, { ctx }) => {
      if (req.op === "repo") return { ok: true, value: { repo_id: REPO, snapshots: 1 } };
      if (req.op === "snapshots") return { ok: true, value: { snapshots: [snap(SNAP, home)] } };
      // (the snapshot's .local, with its own share/ and, oddly, a file where the host's state lives)
      return writes({ ".local/share/notes": "the student's", ".local/state/other": "kept too", ".local/state/sagebrush/evil": "never written", "top.txt": "hi" })(req, ctx, []);
    },
  });
  assert.equal(r.code, 0, JSON.stringify(lines.at(-1)));
  assert.equal(readFileSync(join(s, "repo.key"), "utf8"), "the host's", "the host's state is untouched");
  assert.equal(readFileSync(join(s, "host.json"), "utf8"), "{}");
  assert.ok(!existsSync(join(s, "evil")), "nothing written into the host's state");
  assert.equal(readFileSync(join(home, ".local", "share", "notes"), "utf8"), "the student's");
  assert.equal(readFileSync(join(home, ".local", "state", "other"), "utf8"), "kept too");
  assert.equal(readFileSync(join(home, ".local", "bin", "tool"), "utf8"), "the image's", "merged: the image's other entries stay");
  assert.equal(readFileSync(join(home, "top.txt"), "utf8"), "hi");
});

test("a move that fails after merging into a directory it had to make (above a cache not there yet) removes that directory", async () => {
  const root = tmpDir("sb-user-restore-made-");
  const home = join(root, "home"), s = join(root, "state"), shm = join(root, "shm"), cache = join(home, ".cache", "sagebrush-backup");
  for (const d of [home, s, shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  writeFileSync(join(home, "z.txt"), "orig z");
  writeFileSync(join(shm, "restore.json"), JSON.stringify({ ...CRED, snapshot: SNAP })); chmodSync(join(shm, "restore.json"), 0o600);
  let installs = 0;
  const fsx = { ...realFs, renameSync: (from, to) => {
    if (String(to).endsWith("/z.txt") && String(from).includes(`/${STAGE_DIR}-`) && ++installs === 1) throw Object.assign(new Error("EIO"), { code: "EIO" });
    return realFs.renameSync(from, to);
  } };
  const lines = [];
  const r = await startRestore({
    s, home, shm, cache, fsx, isTmpfs: () => true, binding: async () => ({ repo_id: REPO, key_fp: "k" }), repoKey: () => KEYB, whenKey: async () => {},
    say: (x) => lines.push(x), now: () => NOW, sleep: async () => {}, every: () => 1, clearEvery: () => {},
    run: async (req, { ctx }) => {
      if (req.op === "repo") return { ok: true, value: { repo_id: REPO, snapshots: 1 } };
      if (req.op === "snapshots") return { ok: true, value: { snapshots: [snap(SNAP, home)] } };
      return writes({ ".cache/other": "x", "z.txt": "new z" })(req, ctx, []);
    },
  });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { restore_failed: "error" });
  assert.ok(!existsSync(join(home, ".cache")), "the directory the merge made is gone");
  assert.equal(readFileSync(join(home, "z.txt"), "utf8"), "orig z");
});

test("restore.json is only taken from the agent's own private handoff directory: one others can read, or a link into the home, is never read from or deleted in", async () => {
  const env = setup();
  chmodSync(env.shm, 0o755);
  const { r, lines, calls } = await restore(env);
  assert.equal(r.code, 4);
  assert.deepEqual(lines.slice(-2), [{ warning: "handoff_not_private" }, { restore_failed: "error" }]);
  assert.equal(calls.length, 0);
  assert.ok(existsSync(join(env.shm, "restore.json")), "not taken");
  // (a link to a directory in the home, holding a member's file of that name)
  const env2 = setup();
  const mine = join(env2.home, "notes");
  mkdirSync(mine, { mode: 0o700 });
  writeFileSync(join(mine, "restore.json"), "the member's own"); chmodSync(join(mine, "restore.json"), 0o600);
  realFs.rmSync(join(env2.shm, "restore.json"));
  realFs.rmdirSync(env2.shm);
  realFs.symlinkSync(mine, env2.shm);
  const out = await restore(env2);
  assert.equal(out.r.code, 4);
  assert.deepEqual(out.lines.at(-1), { restore_failed: "error" });
  assert.equal(readFileSync(join(mine, "restore.json"), "utf8"), "the member's own");
  // (a real private directory, but inside the home)
  const env3 = setup();
  const inHome = join(env3.home, "handoff");
  mkdirSync(inHome, { mode: 0o700 });
  writeFileSync(join(inHome, "restore.json"), "the member's own too"); chmodSync(join(inHome, "restore.json"), 0o600);
  const out3 = await restore({ ...env3, shm: inHome });
  assert.deepEqual(out3.lines.slice(-2), [{ warning: "handoff_not_private" }, { restore_failed: "error" }]);
  assert.equal(readFileSync(join(inHome, "restore.json"), "utf8"), "the member's own too");
});

test("a start stopped while the repository is checked says nothing: each engine call gets the stop, and a late zero-snapshot answer isn't 'restored'", async () => {
  for (const op of ["repo", "snapshots"]) {
    const env = setup({ snapshot: op === "repo" ? null : SNAP });
    const stop = new AbortController();
    const answer = op === "repo" ? { ok: true, value: { repo_id: REPO, snapshots: 0 } } : { ok: true, value: { snapshots: [snap(SNAP, env.home)] } };
    const { r, lines, calls, signals } = await restore(env, { signal: stop.signal, answers: { [op]: () => { stop.abort(); return answer; } } });
    assert.equal(r.code, 4, op);
    assert.equal(r.aborted, true, op);
    assert.ok(!lines.some((l) => l.restored !== undefined || l.restore_failed), `${op}: no end line`);
    assert.ok(signals.every((sg) => sg === stop.signal), `${op}: every engine call got the stop`);
    assert.ok(!calls.some((c) => c.op === "restore"), `${op}: no restore after the stop`);
  }
});

test("a summary-less snapshot's byte count walks names by their bytes: a two-byte file named with a raw 0xff is 2", async () => {
  const env = setup();
  const lossy = Buffer.concat([Buffer.from("g"), Buffer.from([0xff])]);
  const writeRaw = (req, _ctx, ticks) => {
    writeFileSync(Buffer.concat([Buffer.from(`${req.dest}/`), lossy]), "ab");
    for (const t of ticks) t.fn();
    writeFileSync(req.digests, "[]");
    return { ok: true, value: { snapshot: req.snapshot, skipped_special: 0, digests_sha256: "d".repeat(64) } };
  };
  const { summary: _drop, ...bare } = snap(SNAP, env.home);
  const { r, lines } = await restore(env, { answers: { snapshots: { ok: true, value: { snapshots: [bare] } }, restore: writeRaw } });
  assert.equal(r.code, 0);
  assert.deepEqual(lines.at(-1), { restored: { snapshot: SNAP, bytes: 2 } });
  assert.equal(readFileSync(Buffer.concat([Buffer.from(`${env.home}/`), lossy]), "utf8"), "ab");
});

test("a member's directory with the staging prefix and a file named as the mark is never cleared: only staging the host recorded making", async () => {
  const env = setup();
  const theirs = join(env.home, `${STAGE_DIR}-abc123`);
  mkdirSync(theirs);
  writeFileSync(join(theirs, STAGE_MARK), "");
  writeFileSync(join(theirs, "diary.txt"), "personal");
  const { r, lines } = await restore(env, { answers: { restore: { ok: false, code: "no_space" } } });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { restore_failed: "no_space" });
  assert.equal(readFileSync(join(theirs, "diary.txt"), "utf8"), "personal");
  // (the host's own, recorded, marked and holding no original: cleared at the next start, and its record with it)
  const env2 = setup();
  const mine = join(env2.home, `${STAGE_DIR}-XyZ789`);
  mkdirSync(join(mine, "home"), { recursive: true });
  writeFileSync(join(mine, STAGE_MARK), "");
  mkdirSync(join(env2.s, STAGE_RECORDS));
  writeFileSync(join(env2.s, STAGE_RECORDS, `${STAGE_DIR}-XyZ789`), "");
  // (a recorded name whose entry has no mark now: not the host's staging any more, so left as it is)
  const unmarked = join(env2.home, `${STAGE_DIR}-Unm4rk`);
  mkdirSync(unmarked);
  writeFileSync(join(unmarked, "work.txt"), "the member's");
  writeFileSync(join(env2.s, STAGE_RECORDS, `${STAGE_DIR}-Unm4rk`), "");
  const out = await restore(env2, { answers: { restore: { ok: false, code: "no_space" } } });
  assert.deepEqual(out.lines.at(-1), { restore_failed: "no_space" });
  assert.ok(!existsSync(mine), "cleared");
  assert.equal(readFileSync(join(unmarked, "work.txt"), "utf8"), "the member's");
  assert.deepEqual(readdirSync(join(env2.s, STAGE_RECORDS)), [`${STAGE_DIR}-Unm4rk`], "only the cleared one's record goes");
});

test("a rollback that couldn't put an original back keeps it: a later start that fails (no_space) never deletes the staging holding it", async () => {
  const env = setup();
  mkdirSync(join(env.home, "a"));
  writeFileSync(join(env.home, "a", "orig"), "the only copy");
  const fsx = { ...realFs, renameSync: (from, to) => {
    const f = String(from), t = String(to);
    if (f.includes(`/${STAGE_DIR}-`) && f.endsWith("/home/a") && t === join(env.home, "a")) throw Object.assign(new Error("EIO"), { code: "EIO" });
    if (f.endsWith("/aside/0")) throw Object.assign(new Error("EIO"), { code: "EIO" });
    return realFs.renameSync(from, to);
  } };
  const first = await restore(env, { fsx, answers: { restore: writes({ "a/new": "new" }) } });
  assert.equal(first.r.code, 4);
  assert.ok(first.lines.some((l) => l.warning === "restore_rollback_incomplete"));
  const [kept] = readdirSync(env.home).filter((n) => n.startsWith(`${STAGE_DIR}-`));
  assert.equal(readFileSync(join(env.home, kept, "aside", "0", "orig"), "utf8"), "the only copy");
  // (the retry: a fresh restore.json, and an engine that fails)
  writeFileSync(join(env.shm, "restore.json"), JSON.stringify({ ...CRED, snapshot: SNAP })); chmodSync(join(env.shm, "restore.json"), 0o600);
  const again = await restore(env, { answers: { restore: { ok: false, code: "no_space" } } });
  assert.deepEqual(again.lines.at(-1), { restore_failed: "no_space" }, JSON.stringify(again.lines));
  assert.ok(again.lines.some((l) => l.warning === "restore_originals_kept"));
  assert.equal(readFileSync(join(env.home, kept, "aside", "0", "orig"), "utf8"), "the only copy", "the original survives the retry");
});

test("a link above the host's state (~/.local -> elsewhere) is never replaced: the restore fails and rolls back, the state and lock still reachable", async () => {
  const root = tmpDir("sb-user-restore-linkabove-");
  const home = join(root, "home"), elsewhere = join(root, "elsewhere", "local"), shm = join(root, "shm");
  for (const d of [home, join(elsewhere, "state", "sagebrush"), shm]) mkdirSync(d, { recursive: true, mode: 0o700 });
  realFs.symlinkSync(elsewhere, join(home, ".local"));
  const s = join(home, ".local", "state", "sagebrush");
  writeFileSync(join(s, "lock"), "held");
  mkdirSync(join(s, "backup-cache")); // (the cache there too: both kept paths resolve outside the home)
  writeFileSync(join(home, "z.txt"), "orig z");
  writeFileSync(join(shm, "restore.json"), JSON.stringify({ ...CRED, snapshot: SNAP })); chmodSync(join(shm, "restore.json"), 0o600);
  const lines = [];
  const r = await startRestore({
    s, home, shm, cache: join(s, "backup-cache"), isTmpfs: () => true, binding: async () => ({ repo_id: REPO, key_fp: "k" }), repoKey: () => KEYB, whenKey: async () => {},
    say: (x) => lines.push(x), now: () => NOW, sleep: async () => {}, every: () => 1, clearEvery: () => {},
    run: async (req, { ctx }) => {
      if (req.op === "repo") return { ok: true, value: { repo_id: REPO, snapshots: 1 } };
      if (req.op === "snapshots") return { ok: true, value: { snapshots: [snap(SNAP, home)] } };
      return writes({ ".local/share/notes": "the student's", "z.txt": "new z" })(req, ctx, []);
    },
  });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { restore_failed: "error" });
  assert.ok(realFs.lstatSync(join(home, ".local")).isSymbolicLink(), "the link is still there");
  assert.equal(readFileSync(join(s, "lock"), "utf8"), "held", "the configured lock path still reaches the lock");
  assert.ok(existsSync(join(s, "backup-cache")), "and the configured cache path its cache");
  assert.equal(readFileSync(join(home, "z.txt"), "utf8"), "orig z", "rolled back");
});

test("user mode's restoreOff: host.json's start_restore off (or absent) is true, on is false, unreadable is null", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const env = setup();
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: () => {}, listen: [], shm: env.shm, home: env.home, isTmpfs: () => true });
  assert.equal(d.restoreOff(), true, "no host.json");
  const hostJson = (o) => { writeFileSync(join(env.s, "host.json"), JSON.stringify(o)); chmodSync(join(env.s, "host.json"), 0o600); };
  hostJson({ start_restore: false });
  assert.equal(d.restoreOff(), true);
  hostJson({ start_restore: true });
  assert.equal(d.restoreOff(), false);
  realFs.rmSync(join(env.s, "host.json"));
  mkdirSync(join(env.s, "host.json"));
  assert.equal(d.restoreOff(), null);
});

test("never bound, but control recorded a snapshot: repo_mismatch, never an empty home served over it; a bad file is error", async () => {
  const env = setup(); // (restore.json names SNAP)
  const { r, lines, calls } = await restore(env, { binding: "never" });
  assert.equal(r.code, 4);
  assert.deepEqual(lines, [{ restore_failed: "repo_mismatch" }]);
  assert.equal(calls.length, 0);
  const bad = await restore(setup({ file: "{not json" }), { binding: "never" });
  assert.deepEqual(bad.lines, [{ restore_failed: "error" }]);
});
