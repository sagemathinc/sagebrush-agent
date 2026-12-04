// The repo key the host holds, wired into the start and the stop (plans/repo-key-op.md "Hooks for the save and
// restore", R3; sagebrush-agent #329 items 2 and 3): the listener is up, restoring, while the start waits for the key
// (every open but the repokey put refused, no turn started); the restore takes the chain's binding and the key put; the
// stop saves with the key put; and before either, the binding is read again and must still name the key.

import assert from "node:assert/strict";
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { tmpDir } from "./tmp-dirs.mjs";
import "../lib/fleet/index.mjs";
import { idOfBytes, random } from "../lib/fleet/bytes.mjs";
import { keyFromSeed } from "../lib/fleet/index.mjs";
import { DEV_AUD } from "../lib/fleet/host/listener.mjs";
import { keyFp, keyNamedBy } from "../lib/fleet/host/repo-key.mjs";
import { MATRIX, OWNER_TYPES, decideOpen } from "../lib/fleet/host/dispatch.mjs";
import { stopSave } from "../lib/fleet/host/user-save.mjs";
import { startRestore } from "../lib/fleet/host/user-restore.mjs";

const NOW = 1_800_000_000_000;
const id = () => idOfBytes(random(16));
const FLEET = id(), PROJECT = "proj_7", MACHINE = "machine-a";
const REPO = "e".repeat(64), OTHER = "f".repeat(64), SNAP = "a".repeat(64);
const HELD = new Uint8Array(32).fill(7), DEVKEY = new Uint8Array(32).fill(5);
const b64u = (k) => Buffer.from(k).toString("base64url");
const CRED = { v: 1, endpoint: "https://r2.example", bucket: "homes-w", prefix: "p/prj_0123456789abcdefghjk/m/mbr_mnpqrstvwxyz01234567/mch_89abcdefghjkmnpqrstv/", access_key_id: "AKID", secret_access_key: "SECRET-sak", session_token: "TOKEN-st", expires_at: NOW + 3_600_000 };
const PROD = { aud: "https://sagebrush.space" };
const okSave = { ok: true, value: { snapshot: { id: SNAP, summary: { total_bytes_processed: 10 } }, cache_full: false, uploaded_bytes: 9, uploads_peak: 1 } };

/** A state dir, a home and a tmpfs stand-in; `o`: { stop, cred, devKey, restoreFile }. */
function setup(o = {}) {
  const root = tmpDir("sb-held-key-");
  const s = join(root, "state"), home = join(root, "home"), shm = join(root, "shm");
  for (const d of [s, home, shm]) mkdirSync(d, { mode: 0o700 });
  const put = (p, t) => { writeFileSync(p, t); chmodSync(p, 0o600); };
  if (o.stop) put(join(s, "stop.json"), JSON.stringify(o.stop));
  if (o.cred) put(join(shm, "save.json"), JSON.stringify(o.cred));
  if (o.devKey) put(join(s, "repo.key"), `${b64u(o.devKey)}\n`);
  if (o.restoreFile !== undefined) put(join(shm, "restore.json"), JSON.stringify(o.restoreFile));
  return { s, home, shm };
}

/** stopSave with an engine stand-in; heldKey hands out a fresh copy of `held` each call, and keeps what it handed. */
async function save(env, { held = HELD, keyNamed, pin = PROD, devRepoKey = false, restored, answers = [okSave] } = {}) {
  const lines = [], calls = [], handed = [], named = [];
  const r = await stopSave({
    s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), pin, host: "h".repeat(26), devRepoKey, restored, isTmpfs: () => true,
    heldKey: () => { if (held === null) return null; const k = new Uint8Array(held); handed.push(k); return k; },
    ...(keyNamed === undefined ? {} : { keyNamed: keyNamed === null ? undefined : async (k) => { named.push(new Uint8Array(k)); return typeof keyNamed === "function" ? keyNamed(k) : keyNamed; } }),
    say: (x) => lines.push(x), now: () => NOW, every: () => 0, clearEvery: () => {},
    run: async (req, { ctx }) => { calls.push({ req, key: readFileSync(join(ctx.state, "host.key"), "utf8") }); return answers[calls.length - 1] ?? answers.at(-1); },
  });
  return { r, lines, calls, handed, named };
}
const BOUND = { binding: { repo_id: REPO, key_fp: "x", seq: 3 } };
const STOP = { v: 1, stop: { deadline_at_ms: NOW + 600_000 } };

test("the stop saves with the key the host holds (put over the repokey stream), on a PROD host with no repo.key, once the binding still names it", async () => {
  const { r, lines, calls, named } = await save(setup({ stop: STOP, cred: CRED }), { keyNamed: BOUND });
  assert.equal(r.code, 0);
  assert.equal(lines.at(-1).saved.snapshot, SNAP);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].key, `${b64u(HELD)}\n`, "the engine's key file is the held key's password");
  assert.deepEqual(named, [HELD], "R3 was asked about the held key's own bytes");
});

test("#329 item 3: a held key, a completed restore and no storage handoff is save_failed storage, exit 4, never saved:null", async () => {
  const { r, lines, calls } = await save(setup({ stop: STOP }), { keyNamed: BOUND });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { save_failed: "storage" });
  assert.equal(calls.length, 0);
});

test("the held key comes first: a DEV host's repo.key is read only when the host holds none", async () => {
  const env = setup({ stop: STOP, cred: CRED, devKey: DEVKEY });
  const held = await save(env, { keyNamed: BOUND, pin: { aud: (await import("../lib/fleet/host/listener.mjs")).DEV_AUD }, devRepoKey: true });
  assert.equal(held.calls[0].key, `${b64u(HELD)}\n`);
  const env2 = setup({ stop: STOP, cred: CRED, devKey: DEVKEY });
  const dev = await save(env2, { held: null, keyNamed: "other", pin: { aud: (await import("../lib/fleet/host/listener.mjs")).DEV_AUD }, devRepoKey: true });
  assert.equal(dev.r.code, 0);
  assert.equal(dev.calls[0].key, `${b64u(DEVKEY)}\n`);
  assert.deepEqual(dev.named, [], "R3 is for a held key: a DEV repo.key is no binding's");
});

test("R3 at the stop: a binding that ended, was never made, or names another key is no_key; a stale or failed read, or none, is error; no engine call", async () => {
  for (const [answer, word] of [["ended", "no_key"], ["never", "no_key"], ["other", "no_key"], ["stale", "error"], [() => { throw new Error("x"); }, "error"], [null, "error"]]) {
    const { r, lines, calls } = await save(setup({ stop: STOP, cred: CRED }), { keyNamed: answer });
    assert.equal(r.code, 4, String(answer));
    assert.deepEqual(lines.at(-1), { save_failed: word }, String(answer));
    assert.equal(calls.length, 0, String(answer));
  }
});

test("R3 at the stop is bounded by the stop's deadline: a binding read that never settles is error, in time to say it", async () => {
  // (the engine's end is 5 s before the deadline; the read gets what's left of it, less a second: 100 ms here)
  const stop = { v: 1, stop: { deadline_at_ms: NOW + 6100 } };
  const t0 = Date.now();
  const { r, lines } = await save(setup({ stop, cred: CRED }), { keyNamed: () => new Promise(() => {}) });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { save_failed: "error" });
  assert.ok(Date.now() - t0 < 5000);
});

test("every copy of the held key the save took is zeroed when it returns, whatever its end", async () => {
  for (const [env, o] of [[setup({ stop: STOP, cred: CRED }), { keyNamed: BOUND }], [setup({ stop: STOP }), { keyNamed: BOUND }], [setup({ stop: STOP, cred: CRED }), { keyNamed: "other" }]]) {
    const { handed } = await save(env, o);
    assert.equal(handed.length, 1);
    assert.ok(handed[0].every((x) => x === 0));
  }
});

test("a start whose restore didn't complete saves nothing, even holding a key: saved:null, and no copy of it is taken", async () => {
  const { r, lines, handed } = await save(setup({ stop: STOP, cred: CRED }), { keyNamed: BOUND, restored: false });
  assert.equal(r.code, 0);
  assert.deepEqual(lines.at(-1), { saved: null });
  assert.equal(handed.length, 0);
});

/** startRestore with the hub's shape: `held` (or null until whenKey), keyNamed, and an engine stand-in. */
async function restore(env, { binding = { repo_id: REPO, key_fp: "x" }, keyNamed, held = HELD, answers = {}, staleMs, signal } = {}) {
  const lines = [], calls = [], handed = [], named = [];
  let cur = held;
  const r = await startRestore({
    s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), isTmpfs: () => true, signal,
    binding: typeof binding === "function" ? binding : async () => binding,
    repoKey: () => { if (cur === null) return null; const k = new Uint8Array(cur); handed.push(k); return k; },
    whenKey: async () => { cur = HELD; },
    ...(keyNamed === undefined ? {} : { keyNamed: async (k) => { named.push(new Uint8Array(k)); return typeof keyNamed === "function" ? keyNamed(k) : keyNamed; } }),
    say: (x) => lines.push(x), now: () => NOW, sleep: async () => {}, staleMs,
    every: () => 0, clearEvery: () => {},
    run: async (req) => {
      calls.push(req);
      if (answers[req.op]) return answers[req.op];
      if (req.op === "repo") return { ok: true, value: { repo_id: REPO, snapshots: 0 } };
      return { ok: false, code: "request_invalid" };
    },
  });
  return { r, lines, calls, handed, named };
}

test("R3 at the start: with the key held the binding is read again and must name it; a new machine bound while the key was awaited stays new", async () => {
  // (never bound at the first read; the device binds, then puts: restored:null, the first save makes the repository)
  const fresh = await restore(setup({ restoreFile: { ...CRED, snapshot: null } }), { binding: "never", held: null, keyNamed: { binding: { repo_id: REPO, key_fp: "x" } } });
  assert.deepEqual(fresh.lines, [{ restoring: "waiting_for_key" }, { restored: null }]);
  assert.deepEqual(fresh.named, [HELD]);
  // (bound: the binding read again is the one checked against the repository, so a rotate while waiting is seen)
  const rotated = await restore(setup({ restoreFile: { ...CRED, snapshot: null } }), { keyNamed: { binding: { repo_id: OTHER, key_fp: "y" } } });
  assert.deepEqual(rotated.lines.at(-1), { restore_failed: "repo_mismatch" }, "the repository is REPO, the binding now OTHER");
  const same = await restore(setup({ restoreFile: { ...CRED, snapshot: null } }), { keyNamed: { binding: { repo_id: REPO, key_fp: "x" } } });
  assert.deepEqual(same.lines.at(-1), { restored: { snapshot: null, bytes: 0 } });
});

test("a first bind made while the key was awaited: with control's credential, the repository must be missing or empty, else repo_mismatch (review 5)", async () => {
  const bound = { keyNamed: { binding: { repo_id: REPO, key_fp: "x" } }, binding: "never", held: null };
  for (const [repo, want] of [
    [{ ok: true, value: { repo_id: REPO, snapshots: 0 } }, { restored: null }],
    [{ ok: false, code: "repository_missing" }, { restored: null }],
    [{ ok: true, value: { repo_id: REPO, snapshots: 1 } }, { restore_failed: "repo_mismatch" }],
    [{ ok: false, code: "open_failed" }, { restore_failed: "storage" }],
  ]) {
    const r = await restore(setup({ restoreFile: { ...CRED, snapshot: null } }), { ...bound, answers: { repo } });
    assert.deepEqual(r.lines.at(-1), want, JSON.stringify(repo));
    assert.deepEqual(r.calls.map((c) => c.op), ["repo"]);
  }
  // (never bound at either read: no engine call, as before)
  const never = await restore(setup({ restoreFile: { ...CRED, snapshot: null } }), { binding: "never", keyNamed: "dev_key" });
  assert.deepEqual(never.lines.at(-1), { restored: null });
  assert.equal(never.calls.length, 0);
});

test("the start's stale bound: no read is started past it (review 10)", async () => {
  let t = 0, reads = 0;
  const env = setup({ restoreFile: { ...CRED, snapshot: null } });
  const lines = [];
  const r = await startRestore({
    s: env.s, home: env.home, shm: env.shm, cache: join(env.s, "backup-cache"), isTmpfs: () => true,
    binding: async () => { reads++; t += 8; return "stale"; }, repoKey: () => new Uint8Array(HELD), whenKey: async () => {},
    say: (x) => lines.push(x), now: () => t, sleep: async (ms) => { t += ms; }, staleMs: 10, retryMs: 5,
    every: () => 0, clearEvery: () => {}, run: async () => ({ ok: false, code: "request_invalid" }),
  });
  assert.equal(r.code, 4);
  assert.deepEqual(lines, [{ restore_failed: "stale_chain" }]);
  assert.equal(reads, 1, "the second read would start at 13 ms, past the 10 ms bound");
});

test("R3 at the start: ended is repo_ended; never or another key is error; stale is read again, then stale_chain; nothing restored", async () => {
  for (const [answer, word] of [["ended", "repo_ended"], ["never", "error"], ["other", "error"], [null, "error"], ["stale", "stale_chain"], [() => { throw new Error("x"); }, "stale_chain"]]) {
    const { lines, calls } = await restore(setup({ restoreFile: { ...CRED, snapshot: SNAP } }), { keyNamed: answer, staleMs: 0 });
    assert.deepEqual(lines.at(-1), { restore_failed: word }, String(answer));
    assert.equal(calls.length, 0, String(answer));
  }
  // (stale, then the binding: the restore goes on)
  let n = 0;
  const later = await restore(setup({ restoreFile: { ...CRED, snapshot: null } }), { keyNamed: () => (n++ < 2 ? "stale" : { binding: { repo_id: REPO, key_fp: "x" } }) });
  assert.deepEqual(later.lines.at(-1), { restored: { snapshot: null, bytes: 0 } });
  assert.equal(n, 3);
  // (a DEV host's own repo.key: no binding names it, so the check says so and the restore goes on as before)
  const dev = await restore(setup({ restoreFile: { ...CRED, snapshot: null } }), { keyNamed: "dev_key" });
  assert.deepEqual(dev.lines.at(-1), { restored: { snapshot: null, bytes: 0 } });
});

test("a start stopped while R3 reads a stale binding ends at once, saying nothing", async () => {
  const stop = new AbortController();
  const { r, lines } = await restore(setup({ restoreFile: { ...CRED, snapshot: null } }), { keyNamed: () => { stop.abort(); return "stale"; }, signal: stop.signal });
  assert.deepEqual(r, { code: 4, aborted: true });
  assert.deepEqual(lines, []);
});

test("every copy of the key the restore took is zeroed when it returns", async () => {
  const ok = await restore(setup({ restoreFile: { ...CRED, snapshot: null } }), { keyNamed: { binding: { repo_id: REPO, key_fp: "x" } } });
  const failed = await restore(setup({ restoreFile: { ...CRED, snapshot: SNAP } }), { keyNamed: "other" });
  for (const h of [ok, failed]) {
    assert.ok(h.handed.length >= 1);
    for (const k of h.handed) assert.ok(k.every((x) => x === 0));
  }
});

test("keyNamedBy: the key's fingerprint from its own bytes, compared in full with the binding's; never and ended pass through; anything else is stale", async () => {
  const fp = await keyFp(FLEET, PROJECT, MACHINE, HELD);
  const placement = () => ({ project: PROJECT, machine: MACHINE });
  const named = (b, p = placement) => keyNamedBy({ binding: async () => b, placement: p, fleet: FLEET });
  const b = { repo_id: REPO, key_fp: fp, seq: 4 };
  assert.deepEqual(await named(b)(HELD), { binding: b });
  assert.equal(await named(b)(DEVKEY), "other");
  assert.equal(await named({ ...b, key_fp: fp.slice(0, -1) + (fp.endsWith("A") ? "B" : "A") })(HELD), "other");
  assert.equal(await named(b)(new Uint8Array(31)), "other", "not a key");
  assert.equal(await named("never")(HELD), "never");
  assert.equal(await named("ended")(HELD), "ended");
  assert.equal(await named("stale")(HELD), "stale");
  assert.equal(await named(null)(HELD), "stale");
  assert.equal(await named(b, () => null)(HELD), "stale", "no placement");
  // (the fingerprint is the placement's: another machine's binding of the same key is another key)
  assert.equal(await named(b, () => ({ project: PROJECT, machine: "machine-b" }))(HELD), "other");
});

test("restoring: every stream open but the repokey put is refused, in either scope; the put is still the owner's alone", () => {
  const rec = { mode: "streams" };
  const sess = (scope) => ({ mode: "streams", scope, record: { ...rec, scope, ...(scope === "agent" ? { agent: "a" } : {}) }, agent: scope === "agent" ? "a" : undefined });
  const ctx = (restoring, ownerLive = true) => ({ restoring: () => restoring, hostEngine: () => true, ownerLive: () => ownerLive, agentExists: () => true });
  for (const type of Object.keys(MATRIX)) {
    for (const scope of MATRIX[type]) {
      const d = decideOpen(type, sess(scope), ctx(true), { agent: "a" });
      if (OWNER_TYPES.includes(type)) assert.equal(d.ok, true, `${type}/${scope}`);
      else assert.deepEqual(d, { ok: false, reason: "restoring" }, `${type}/${scope}`);
      // (and not restoring: as before)
      assert.notEqual(decideOpen(type, sess(scope), ctx(false), { agent: "a" }).reason, "restoring");
    }
  }
  assert.deepEqual(decideOpen("repokey", sess("host"), ctx(true, false)), { ok: false, reason: "not-owner" });
});

test("user mode: the inputs started restoring hold every turn and refuse every open but the put, until served(); started plainly, neither", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const s = tmpDir("sb-held-key-inputs-");
  const d = await userDeps(s, { terminated: new Promise(() => {}), out: () => {}, listen: [] });
  let starts = 0;
  const start = d.turns.start.bind(d.turns);
  d.turns.start = () => { starts++; start(); };
  const stop = d.inputs({ restoring: true });
  assert.equal(d.hub.restoring, true);
  assert.equal(starts, 0, "no turn while restoring");
  stop.served();
  assert.equal(d.hub.restoring, false);
  assert.equal(starts, 1);
  stop.served();
  assert.equal(starts, 1, "served once");
  await stop();
  const d2 = await userDeps(tmpDir("sb-held-key-inputs-"), { terminated: new Promise(() => {}), out: () => {}, listen: [] });
  let starts2 = 0;
  const start2 = d2.turns.start.bind(d2.turns);
  d2.turns.start = () => { starts2++; start2(); };
  const stop2 = d2.inputs({});
  assert.equal(d2.hub.restoring, false);
  assert.equal(starts2, 1);
  await stop2();
});

test("user mode's restore takes the chain's binding and the key put from the hub (no DEV files), and waits for a put", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  // (no restore.json: a new machine with no credential to look at the repository with; that check is the row above's)
  const env = setup();
  const out = [];
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: (l) => out.push(JSON.parse(l)), listen: [], shm: env.shm, home: env.home, isTmpfs: () => true });
  writeFileSync(join(env.s, "host.json"), JSON.stringify({ start_restore: true })); chmodSync(join(env.s, "host.json"), 0o600);
  // (the binding is the hub's: ended here, so the restore fails on it before any key is awaited)
  d.hub.binding = async () => "ended";
  assert.deepEqual(await d.startRestore({ pin: PROD, signal: new AbortController().signal }), { code: 4 });
  assert.deepEqual(out.at(-1), { v: 1, restore_failed: "repo_ended" });
  // (never bound: it waits for the key put, then R3 asks the hub about exactly that key)
  d.hub.binding = async () => "never";
  const asked = [];
  d.hub.keyNamed = async (k) => { asked.push(new Uint8Array(k)); return { binding: { repo_id: REPO, key_fp: "x" } }; };
  const p = d.startRestore({ pin: PROD, signal: new AbortController().signal });
  await new Promise((r) => { setTimeout(r, 50); });
  assert.deepEqual(out.at(-1), { v: 1, restoring: "waiting_for_key" });
  d.hub.repoKeys.put(new Uint8Array(HELD), { repo_id: REPO, key_fp: "x" });
  // (bounded: a wait the put doesn't end fails here rather than hanging the file)
  assert.deepEqual(await Promise.race([p, new Promise((r) => { setTimeout(() => r("hung: the put didn't end the wait"), 5000).unref(); })]), { code: 0 });
  assert.deepEqual(out.at(-1), { v: 1, restored: null });
  assert.deepEqual(asked, [HELD]);
  // (a start stopped while it waits for the key ends at once)
  d.hub.repoKeys.drop();
  const stop = new AbortController();
  const q = d.startRestore({ pin: PROD, signal: stop.signal });
  await new Promise((r) => { setTimeout(r, 20); });
  stop.abort();
  assert.equal((await q).code, 4);
});

test("user mode's stop saves with the key the hub holds: with one put and no storage handoff it is save_failed storage (#329 item 3), never saved:null", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const env = setup({ stop: STOP });
  const out = [];
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: (l) => out.push(JSON.parse(l)), listen: [], shm: env.shm, home: env.home, isTmpfs: () => true });
  assert.deepEqual(await d.stopSave({ pin: PROD, host: "h".repeat(26), restored: true }), { code: 0 });
  assert.deepEqual(out.at(-1), { v: 1, saved: null }, "no key held: nothing to save");
  d.hub.repoKeys.put(new Uint8Array(HELD), { repo_id: REPO, key_fp: "x" });
  assert.deepEqual(await d.stopSave({ pin: PROD, host: "h".repeat(26), restored: true }), { code: 4 });
  assert.equal(out.at(-1).save_failed, "storage");
});

test("freshKeyNamed (review 7, 8): each check makes its own signed chain read from the pinned state, never joined to another; current, the binding is checked against the key's own fp; a failed read is stale", async () => {
  const { freshKeyNamed } = await import("../lib/fleet/host/user-mode.mjs");
  const fleet = id(), host = id();
  const fp = await keyFp(fleet, PROJECT, MACHINE, HELD);
  const rec = Object.freeze({ repo_id: REPO, key_fp: fp, seq: 4, seq_ended: null, supersedes: null });
  const snapshot = { seq: 5, repos: new Map([[`${PROJECT}/${MACHINE}`, rec]]) };
  const base = { snapshot, pin: { aud: DEV_AUD, fleet }, host, signer: keyFromSeed(random(32)), certValid: async () => {}, placement: () => ({ project: PROJECT, machine: MACHINE }) };
  const urls = [];
  const fetch = async (url, init) => { urls.push({ url, sig: init.headers["sagebrush-sig"] }); return new Response('{"entries":[],"head":5}', { status: 200 }); };
  const named = await freshKeyNamed({ ...base, fetch });
  assert.deepEqual(await named(HELD), { binding: { repo_id: REPO, key_fp: fp, seq: 4 } });
  assert.ok(urls.length === 1 && urls[0].url.startsWith(`${DEV_AUD}/`) && urls[0].sig.length > 0, "one signed read of the pin's own service");
  // (two checks at once: two reads, neither joined to the other)
  urls.length = 0;
  const [a, b] = await Promise.all([(await freshKeyNamed({ ...base, fetch }))(HELD), (await freshKeyNamed({ ...base, fetch }))(DEVKEY)]);
  assert.deepEqual([a.binding.repo_id, b], [REPO, "other"]);
  assert.equal(urls.length, 2);
  const failing = await freshKeyNamed({ ...base, fetch: async () => new Response("no", { status: 503 }) });
  assert.equal(await failing(HELD), "stale");
});

test("hostKeyNamed (review 7): the serving host's check reads from its pinned state now, never through the host's own sync (closed with the executor at the stop)", async () => {
  const { hostKeyNamed } = await import("../lib/fleet/host/user-mode.mjs");
  const fleet = id();
  const fp = await keyFp(fleet, PROJECT, MACHINE, HELD);
  let snapshot = { seq: 5, repos: new Map() };
  const hostSync = { snapshot: () => snapshot, sync: async () => { throw Object.assign(new Error("closed"), { code: "in_progress" }); } };
  const fetch = async () => new Response(`{"entries":[],"head":${snapshot.seq}}`, { status: 200 });
  const named = hostKeyNamed({ sync: hostSync, pin: { aud: DEV_AUD, fleet }, host: id(), signer: keyFromSeed(random(32)), certValid: async () => {}, placement: () => ({ project: PROJECT, machine: MACHINE }), fetch });
  assert.equal(await named(HELD), "never");
  // (the host's state moved on since: the next check starts from it)
  snapshot = { seq: 6, repos: new Map([[`${PROJECT}/${MACHINE}`, Object.freeze({ repo_id: REPO, key_fp: fp, seq: 6, seq_ended: null, supersedes: null })]]) };
  assert.deepEqual(await named(HELD), { binding: { repo_id: REPO, key_fp: fp, seq: 6 } });
});

test("memoryAdopter: a chain state is adopted (in memory) only while this host's certificate is valid in it; else not, and nothing swapped", async () => {
  const { memoryAdopter } = await import("../lib/fleet/host/user-mode.mjs");
  const swapped = [];
  const ok = memoryAdopter({ certValid: async () => {}, swap: (st) => swapped.push(st) });
  const bad = memoryAdopter({ certValid: async () => { throw new Error("revoked"); }, swap: (st) => swapped.push(st) });
  const op = { kind: "chain-adopt", candidate: { state: { seq: 9 } } };
  assert.deepEqual(await bad(op), { status: "revoked" });
  assert.deepEqual(swapped, []);
  assert.deepEqual(await ok({ kind: "other" }), { status: "refused" });
  assert.deepEqual(await ok(op), { status: "adopted" });
  assert.deepEqual(swapped, [{ seq: 9 }]);
});

test("review 11: on a DEV host with dev_binding, a key put is still checked against the chain's binding (R3); only its own repo.key isn't", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const env = setup();
  const out = [];
  const d = await userDeps(env.s, { terminated: new Promise(() => {}), out: (l) => out.push(JSON.parse(l)), listen: [], shm: env.shm, home: env.home, isTmpfs: () => true });
  writeFileSync(join(env.s, "host.json"), JSON.stringify({ start_restore: true, dev_binding: "never" })); chmodSync(join(env.s, "host.json"), 0o600);
  const asked = [];
  d.hub.keyNamed = async (k) => { asked.push(new Uint8Array(k)); return "other"; };
  d.hub.repoKeys.put(new Uint8Array(HELD), { repo_id: REPO, key_fp: "x" });
  assert.deepEqual(await d.startRestore({ pin: { aud: DEV_AUD }, signal: new AbortController().signal }), { code: 4 });
  assert.deepEqual(out.at(-1), { v: 1, restore_failed: "error" });
  assert.deepEqual(asked, [HELD]);
});

test("heldRepoNamed (final round 1): a binding naming another repository than the key was put for is another key, so no save goes to the old one", async () => {
  const { heldRepoNamed } = await import("../lib/fleet/host/user-mode.mjs");
  const B = { binding: { repo_id: REPO, key_fp: "x", seq: 3 } };
  const wrap = (answer, held) => heldRepoNamed(async () => answer, () => held);
  assert.deepEqual(await wrap(B, { repo_id: REPO, key_fp: "x" })(HELD), B);
  assert.equal(await wrap(B, { repo_id: "f".repeat(64), key_fp: "x" })(HELD), "other", "rotated to another repository, same key");
  assert.equal(await wrap(B, null)(HELD), "other", "no key held: nothing names it");
  for (const a of ["stale", "never", "ended", "other"]) assert.equal(await wrap(a, { repo_id: REPO })(HELD), a);
  // (and at the stop: another key is no_key, with no engine call)
  const { r, lines, calls } = await save(setup({ stop: STOP, cred: CRED }), { keyNamed: () => wrap(B, { repo_id: "f".repeat(64), key_fp: "x" })(HELD) });
  assert.equal(r.code, 4);
  assert.deepEqual(lines.at(-1), { save_failed: "no_key" });
  assert.equal(calls.length, 0);
});
