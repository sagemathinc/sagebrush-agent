// The repo key on a user-mode host (repo-key.mjs; plans/repo-key-op.md and its addendum): the key store (copies out,
// zeroed when replaced or dropped), the binding reader's four answers ("never" only as a positive proof of absence at a
// freshly re-read head, for the placement's own ids), and the repokey put: every check in order, each refusal storing
// nothing and zeroing the opened key, the limits, and the dispatch rule (host scope and a live owner, no host_engine).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "./host-linux-only.mjs";
import "../lib/fleet/index.mjs";
import { b64, idOfBytes, random, unb64 } from "../lib/fleet/bytes.mjs";
import { replayChain } from "../lib/fleet/index.mjs";
import { nodeSync } from "../lib/fleet/node-crypto.mjs";
import { keyFromSeed, keyId } from "../lib/fleet/core/ed25519.mjs";
import { open as hpkeOpen, seal as hpkeSeal } from "../lib/fleet/core/hpke.mjs";
import { canonText } from "../lib/fleet/core/canonical.mjs";
import { LABEL, LIMITS, bindingReader, keyFp, keyStore, ownPlacement, putMessage, repoKeyProvider, sealInfo } from "../lib/fleet/host/repo-key.mjs";
import { decideOpen, MATRIX, OWNER_TYPES } from "../lib/fleet/host/dispatch.mjs";

const id = () => idOfBytes(random(16));
const AUD = "https://sagebrush.space";
// (the project and machine as the chain names them: opaque control-plane ids, chain.mjs REPO_ID_PART, not fleet ids)
const FLEET = id(), HOST = id(), PROJECT = "proj_7", MACHINE = "machine-a", OTHER = id();
const REPO = Buffer.from(random(32)).toString("hex"); // (the chain's repo_id: 64 lowercase hex, repo-ids.mjs REPO_ID)
const self = { host: HOST, aud: AUD, fleet: FLEET };
const own = { project: PROJECT, machine: MACHINE };
const fresh = { admit: async () => true };

async function world({ removed = null } = {}) {
  const encKey = nodeSync.x25519FromPrivate(random(32));
  const dev = await keyFromSeed(random(32));
  const devId = id();
  const key = random(32);
  const fp = await keyFp(FLEET, PROJECT, MACHINE, key);
  const repos = new Map([[`${PROJECT}/${MACHINE}`, { repo_id: REPO, key_fp: fp, seq: 7 }]]);
  const devices = new Map([[devId, { id: devId, raw: dev.raw, keyId: dev.key, tier: "browser", removed }]]);
  const state = { seq: 9, devices, repos };
  return { encKey, dev, devId, key, fp, state };
}

/** A put as the page makes it; `ctx` and `body` override fields to make the wrong ones. */
async function makePut(w, { ctx = {}, body = {}, key = w.key, version = 1, sealedLen = 81, signer = w.dev } = {}) {
  const info = sealInfo({
    aud: AUD, fleet: FLEET, project: PROJECT, machine: MACHINE, repo_id: REPO, key_fp: w.fp,
    host: { id: HOST, kem: await keyId("x25519", w.encKey.raw) }, sender: { id: w.devId, key: w.dev.key }, ...ctx,
  });
  const { enc, ct } = await hpkeSeal(w.encKey.raw, info, new TextEncoder().encode(LABEL.aad), key);
  let sealed = new Uint8Array([version, ...enc, ...ct]);
  if (sealedLen < 81) sealed = sealed.subarray(0, sealedLen);
  if (sealedLen > 81) sealed = new Uint8Array([...sealed, ...new Uint8Array(sealedLen - 81)]);
  const m = { v: 1, op: "put", fleet: FLEET, project: PROJECT, machine: MACHINE, repo_id: REPO, key_fp: w.fp, host: HOST, sealed: b64(sealed), ...body };
  const sig = await signer.sign(putMessage({ ...m, aud: AUD }));
  return { ...m, sig: b64(sig) };
}

/** A one-message stream: what the host sent, and whether it closed. */
function stream(msg) {
  const sent = [];
  let closed = false;
  return {
    sent, get closed() { return closed; },
    async send(b) { sent.push(JSON.parse(new TextDecoder().decode(b))); },
    close() { closed = true; },
    async *[Symbol.asyncIterator]() { if (msg !== undefined) yield typeof msg === "string" ? new TextEncoder().encode(msg) : new TextEncoder().encode(JSON.stringify(msg)); },
  };
}

function provider(w, o = {}) {
  const store = o.store ?? keyStore();
  const checked = [];
  const p = repoKeyProvider({
    self, encKey: w.encKey, chain: () => w.state, placement: () => own, store,
    binding: o.binding ?? bindingReader({ freshness: fresh, chain: () => w.state, placement: () => own }),
    checkRepo: o.checkRepo ?? (async (k) => { checked.push(k); return "ok"; }),
    now: o.now, log: o.log ?? (() => {}), ...(o.open ? { open: o.open } : {}),
  });
  const session = { signer: { device: o.device ?? w.devId } };
  return { store, checked, put: async (msg) => { const s = stream(msg); await p(session).run(s); return s.sent[0]; } };
}

// ---- the store

test("key store: repoKey() hands out copies; a replaced or dropped key is zeroed; whenRepoKey() settles once one is held", async () => {
  const s = keyStore();
  assert.equal(s.repoKey(), null);
  let got = null;
  const waiting = s.whenRepoKey().then((k) => { got = k; });
  const k1 = random(32), want = k1.slice();
  s.put(k1, { repo_id: REPO, key_fp: await keyFp(FLEET, PROJECT, MACHINE, want) });
  await waiting;
  assert.deepEqual(got, want);
  const c = s.repoKey();
  c.fill(0);
  assert.deepEqual(s.repoKey(), want, "zeroing a copy leaves the held key");
  s.put(random(32), { repo_id: REPO, key_fp: "x" });
  assert.ok(k1.every((x) => x === 0), "the replaced key is zeroed");
  const held = s.repoKey();
  s.drop();
  assert.equal(s.repoKey(), null);
  assert.ok(!held.every((x) => x === 0), "the caller's copy is its own");
});

// ---- the placement

test("placement: the certificate's, only when host.json equals it; none: a DEV host's host.json alone, a PROD host nothing", () => {
  const cfg = { project: PROJECT, machine: MACHINE };
  assert.deepEqual(ownPlacement({ placement: () => own, config: cfg, dev: false }), own);
  assert.equal(ownPlacement({ placement: () => own, config: { ...cfg, machine: OTHER }, dev: true }), null, "host.json differs: none, even on DEV");
  assert.equal(ownPlacement({ placement: () => ({ project: PROJECT, machine: OTHER }), config: cfg, dev: false }), null);
  assert.equal(ownPlacement({ placement: () => null, config: cfg, dev: false }), null, "PROD without a placement: none");
  assert.deepEqual(ownPlacement({ placement: () => null, config: cfg, dev: true }), own, "DEV without a placement: host.json's");
  assert.equal(ownPlacement({ placement: () => null, config: { project: "x" }, dev: true }), null);
  assert.equal(ownPlacement({ placement: () => { throw new Error("x"); }, config: cfg, dev: false }), null);
});

// ---- the reader

test("binding: a fresh head gives the live binding, \"never\" with no record, \"ended\" (not \"never\") for an ended one", async () => {
  const w = await world();
  const read = (state, placement = () => own) => bindingReader({ freshness: fresh, chain: () => state, placement })();
  assert.deepEqual(await read(w.state), { repo_id: REPO, key_fp: w.fp, seq: 7 });
  assert.equal(await read({ ...w.state, repos: new Map() }), "never");
  const ended = new Map([[`${PROJECT}/${MACHINE}`, { repo_id: REPO, key_fp: w.fp, seq: 7, seq_ended: 8, supersedes: null }]]);
  assert.equal(await read({ ...w.state, repos: ended }), "ended");
  // (another machine's binding is never this host's: its own key has no record)
  assert.equal(await read(w.state, () => ({ project: PROJECT, machine: OTHER })), "never");
  // (a later entry replaces an earlier one: the map holds the latest)
  w.state.repos.set(`${PROJECT}/${MACHINE}`, { repo_id: REPO, key_fp: "B".repeat(43), seq: 12, seq_ended: null, supersedes: REPO });
  assert.deepEqual(await read(w.state), { repo_id: REPO, key_fp: "B".repeat(43), seq: 12 });
});

test("binding: \"stale\", never \"never\", for a stale head (even with no record), a re-read that throws, no placement, no repos in the chain", async () => {
  const w = await world();
  const empty = { ...w.state, repos: new Map() };
  const r = (o) => bindingReader({ freshness: fresh, chain: () => empty, placement: () => own, ...o })();
  assert.equal(await r({ freshness: { admit: async () => false } }), "stale");
  assert.equal(await r({ freshness: { admit: async () => { throw new Error("net"); } } }), "stale");
  assert.equal(await r({ placement: () => null }), "stale");
  assert.equal(await r({ chain: () => ({ seq: 1, devices: new Map() }) }), "stale", "a chain without repos (before the record type) is stale");
  assert.equal(await r({ chain: () => { throw new Error("x"); } }), "stale");
  assert.equal(await r({ chain: () => ({ repos: new Map([[`${PROJECT}/${MACHINE}`, { repo_id: "short" }]]) }) }), "stale", "a malformed record");
});

test("binding (SEC C1): a real chain, replayed from the fixtures, is read through chain.mjs's repoBinding: a bound machine never reads \"never\"", async () => {
  const F = JSON.parse(readFileSync(new URL("./fixtures/fleet-fixtures.json", import.meta.url), "utf8"));
  const c = F.chain.cases.find((x) => x.name.startsWith("repo: the repo chain replays"));
  const state = await replayChain(c.entries.map((e) => new TextEncoder().encode(e)), { aud: F.aud, fleet: F.ids.fleet });
  const read = (machine) => bindingReader({ freshness: fresh, chain: () => state, placement: () => ({ project: "proj_7", machine }) })();
  const a = state.repos.get("proj_7/machine-a");
  assert.deepEqual(await read("machine-a"), { repo_id: a.repo_id, key_fp: a.key_fp, seq: a.seq }, "the live (replaced) binding of machine-a");
  assert.equal((await read("machine-b")).repo_id, state.repos.get("proj_7/machine-b").repo_id);
  assert.equal(await read("machine-c"), "never", "no binding for machine-c on this chain: the positive absence");
  // (a record without the shape the reader needs is "stale", never a binding and never "never")
  const odd = { ...state, repos: new Map([...state.repos].map(([k, v]) => [k, k === "proj_7/machine-a" ? { ...v, repo_id: v.repo_id.toUpperCase() } : v])) };
  assert.equal(await bindingReader({ freshness: fresh, chain: () => odd, placement: () => ({ project: "proj_7", machine: "machine-a" }) })(), "stale");
});

test("fingerprint (SEC C2): keyFp is the pod plan's repoKeyFp, on the fixtures' vectors (fleet, project, machine and key bound)", async () => {
  const F = JSON.parse(readFileSync(new URL("./fixtures/fleet-fixtures.json", import.meta.url), "utf8"));
  const vs = F.repo_bindings.fingerprints.filter((v) => v.expect === "ok");
  assert.ok(vs.length > 0);
  for (const v of vs) assert.equal(await keyFp(F.ids.fleet, v.project, v.machine, unb64(v.key)), v.fp, v.name);
  const k = random(32);
  const base = await keyFp(FLEET, PROJECT, MACHINE, k);
  for (const [f, p, m] of [[OTHER, PROJECT, MACHINE], [FLEET, OTHER, MACHINE], [FLEET, PROJECT, OTHER]]) assert.notEqual(await keyFp(f, p, m, k), base);
});

test("binding: one snapshot decides; a binding appended after the read changes the next answer, not this one", async () => {
  const w = await world();
  let state = { ...w.state, repos: new Map() };
  let release;
  const gate = new Promise((r) => { release = r; });
  let reads = 0;
  const read = bindingReader({ freshness: { admit: async () => { if (reads++ === 0) await gate; return true; } }, chain: () => state, placement: () => own });
  const first = read();
  const snap = state;
  release();
  const a = await first;
  state = w.state;
  assert.equal(a, "never");
  assert.ok(snap.repos.size === 0);
  assert.deepEqual(await read(), { repo_id: REPO, key_fp: w.fp, seq: 7 });
});

// ---- the put

test("put: a good one opens, checks the repo, stores the key and answers ok with key_fp; a repeat is idempotent", async () => {
  const w = await world();
  const p = provider(w);
  assert.deepEqual(await p.put(await makePut(w)), { v: 1, ok: true, key_fp: w.fp });
  assert.deepEqual(p.store.repoKey(), w.key);
  assert.ok(p.checked[0].every((x) => x === 0), "the copy lent to the repo check is zeroed after it");
  assert.deepEqual(await p.put(await makePut(w)), { v: 1, ok: true, key_fp: w.fp });
  assert.equal(p.checked.length, 1, "a repeat of the held key isn't checked again");
});

test("put: each wrong context field (host, machine, project, repo_id, key_fp, sender) fails to open: bad-seal, nothing stored", async () => {
  const w = await world();
  const kem = await keyId("x25519", nodeSync.x25519FromPrivate(random(32)).raw);
  for (const ctx of [{ host: { id: OTHER, kem } }, { machine: OTHER }, { project: OTHER }, { repo_id: Buffer.from(random(32)).toString("hex") }, { key_fp: "A".repeat(43) }, { sender: { id: OTHER, key: w.dev.key } }, { fleet: OTHER }, { aud: "https://other" }]) {
    const p = provider(w);
    assert.equal((await p.put(await makePut(w, { ctx }))).why, "bad-seal", JSON.stringify(ctx));
    assert.equal(p.store.repoKey(), null);
  }
});

test("put: version 0x02, length 80 or 82: bad-seal; a seal of ANOTHER key under the right info: refused by key_fp", async () => {
  const w = await world();
  for (const o of [{ version: 2 }, { sealedLen: 80 }, { sealedLen: 82 }, { key: random(32) }]) {
    const p = provider(w);
    assert.equal((await p.put(await makePut(w, o))).why, "bad-seal", JSON.stringify(o));
    assert.equal(p.store.repoKey(), null);
  }
});

test("put (SEC K1'): a valid-looking key_fp, the binding's own, over a seal of a DIFFERENT key: bad-seal, nothing stored, the repo never checked", async () => {
  const w = await world();
  const put = await makePut(w, { key: random(32) });
  assert.equal(put.key_fp, w.fp, "the put names the binding's key_fp");
  let checked = 0;
  const p = provider(w, { checkRepo: async () => { checked++; return "ok"; } });
  assert.equal((await p.put(put)).why, "bad-seal");
  assert.equal(p.store.repoKey(), null);
  assert.equal(checked, 0);
});

test("put (SEC K2): checkRepo's repo_open_failed is its own word, never busy or ok; invalid likewise; both count toward the backoff", async () => {
  const w = await world();
  const coded = (code) => async () => { throw Object.assign(new Error(code), { code }); };
  assert.equal((await provider(w, { checkRepo: coded("repo_open_failed") }).put(await makePut(w))).why, "repo-open-failed");
  assert.equal((await provider(w, { checkRepo: coded("invalid") }).put(await makePut(w))).why, "repo-check-invalid");
  assert.equal((await provider(w, { checkRepo: coded("busy") }).put(await makePut(w))).why, "busy");
  const p = provider(w, { checkRepo: coded("repo_open_failed") });
  for (let i = 0; i < 3; i++) assert.equal((await p.put(await makePut(w))).why, "repo-open-failed");
  assert.equal((await p.put(await makePut(w))).why, "busy", "3 failures in a row: the backoff holds the 4th");
  assert.equal(p.store.repoKey(), null);
});

test("put (SEC N3): an unexpected throw logs its code only, never its message (an engine's stderr could carry the password)", async () => {
  const w = await world();
  const logs = [];
  const secret = "PASSWORD-abcdefghijklmnopqrstuvwxyz0123456789-_AB";
  const p = provider(w, { log: (x) => logs.push(x), checkRepo: async () => { throw Object.assign(new Error(`rustic: wrong password ${secret}`), { code: "EIO" }); } });
  assert.equal((await p.put(await makePut(w))).why, "busy");
  assert.ok(logs.some((x) => x.repo_key === "error" && x.code === "EIO"));
  assert.ok(!JSON.stringify(logs).includes(secret), "no log line carries the message");
});

test("key store (Codex 7): a Buffer key is held in its own memory; zeroing any handed-out copy never zeroes it", async () => {
  const s = keyStore();
  const k = Buffer.from(random(32)), want = Uint8Array.from(k);
  const early = s.whenRepoKey();
  s.put(k, { repo_id: REPO, key_fp: "A".repeat(43) });
  for (const c of [s.repoKey(), await early, await s.whenRepoKey()]) c.fill(0);
  assert.deepEqual(Uint8Array.from(s.repoKey()), want);
});

test("put (Codex 7): an opened key that is a Buffer survives the lent copy's zeroing: the stored key is the opened bytes", async () => {
  const w = await world();
  const p = provider(w, { open: async (...a) => Buffer.from(await hpkeOpen(...a)) });
  assert.equal((await p.put(await makePut(w))).ok, true);
  assert.deepEqual(Uint8Array.from(p.store.repoKey()), Uint8Array.from(w.key));
});

test("put (Codex 4): the chain's opaque project and machine ids (not fleet ids) are accepted in the put and the placement", async () => {
  const w = await world();
  assert.equal((await provider(w).put(await makePut(w))).ok, true);
  assert.deepEqual(ownPlacement({ placement: () => null, config: { project: "proj_7", machine: "machine-a" }, dev: true }), { project: "proj_7", machine: "machine-a" });
  assert.equal(ownPlacement({ placement: () => null, config: { project: "proj/7", machine: "machine-a" }, dev: true }), null);
});

test("put (Codex 5): a signer removed by the time either binding refresh reads the head puts nothing (no ok, no repeat ack)", async () => {
  for (const at of [1, 2]) {
    const w = await world();
    let n = 0;
    const read = bindingReader({ freshness: fresh, chain: () => w.state, placement: () => own });
    const binding = async () => { if (++n === at) w.state.devices.get(w.devId).removed = 9; return read(); };
    const p = provider(w, { binding });
    assert.equal((await p.put(await makePut(w))).why, "stale-chain", `removed at refresh ${at}`);
    assert.equal(p.store.repoKey(), null);
  }
  // (and a repeat of an already held key is not acknowledged when the first refresh finds the signer gone)
  const w = await world();
  const store = keyStore();
  assert.equal((await provider(w, { store }).put(await makePut(w))).ok, true);
  const read = bindingReader({ freshness: fresh, chain: () => w.state, placement: () => own });
  const removing = async () => { w.state.devices.get(w.devId).removed = 9; return read(); };
  assert.equal((await provider(w, { store, binding: removing }).put(await makePut(w))).why, "stale-chain");
});

test("put: the closed shape (bad-form); the signature (bad-sig) over its own label and over sealed; a removed device (stale-chain)", async () => {
  const w = await world();
  const good = await makePut(w);
  for (const m of ["not json", { ...good, extra: 1 }, { ...good, v: 2 }, { ...good, op: "get" }, { ...good, repo_id: "x" }, (({ sealed, ...r }) => r)(good)]) {
    assert.equal((await provider(w).put(m)).why, "bad-form", JSON.stringify(m).slice(0, 60));
  }
  // (sig without sealed: a signature over the other fields alone doesn't verify the put)
  const { sealed, ...rest } = good;
  const noSealed = await w.dev.sign(new TextEncoder().encode(LABEL.put + canonText({ v: 1, op: "put", aud: AUD, fleet: FLEET, project: PROJECT, machine: MACHINE, repo_id: REPO, key_fp: w.fp, host: HOST })));
  assert.equal((await provider(w).put({ ...good, sig: b64(noSealed) })).why, "bad-sig");
  // (SEC R2: the same fields signed under another label, a chain entry's or an epoch wrapper's, aren't a put)
  for (const label of ["sagebrush.sig.v1\n", "sagebrush.seal.v1\n", ""]) {
    const bytes = putMessage({ ...good, aud: AUD });
    const other = new Uint8Array([...new TextEncoder().encode(label), ...bytes.subarray(LABEL.put.length)]);
    assert.equal((await provider(w).put({ ...good, sig: b64(await w.dev.sign(other)) })).why, "bad-sig", JSON.stringify(label));
  }
  // (signed by another device than the session's)
  const other = await keyFromSeed(random(32));
  assert.equal((await provider(w).put(await makePut(w, { signer: other }))).why, "bad-sig");
  const removed = await world({ removed: 8 });
  assert.equal((await provider(removed).put(await makePut(removed))).why, "stale-chain");
});

test("put: another host, fleet, project or machine: wrong-host; a binding that doesn't name it: not-bound; never, ended: not-bound; stale: stale-chain", async () => {
  const w = await world();
  for (const body of [{ host: OTHER }, { fleet: OTHER }, { project: OTHER }, { machine: OTHER }]) {
    assert.equal((await provider(w).put(await makePut(w, { body }))).why, "wrong-host", JSON.stringify(body));
  }
  for (const [b, why] of [["never", "not-bound"], ["ended", "not-bound"], ["stale", "stale-chain"], [{ repo_id: REPO, key_fp: "B".repeat(43), seq: 9 }, "not-bound"], [{ repo_id: Buffer.from(random(32)).toString("hex"), key_fp: w.fp, seq: 9 }, "not-bound"]]) {
    const p = provider(w, { binding: async () => b });
    assert.equal((await p.put(await makePut(w))).why, why, JSON.stringify(b));
    assert.equal(p.store.repoKey(), null);
  }
});

test("put: the repo check: a definite no is repo-mismatch, an error is busy, empty is accepted; a binding moved meanwhile stores nothing", async () => {
  const w = await world();
  assert.equal((await provider(w, { checkRepo: async () => "mismatch" }).put(await makePut(w))).why, "repo-mismatch");
  assert.equal((await provider(w, { checkRepo: async () => { throw new Error("net"); } }).put(await makePut(w))).why, "busy");
  assert.equal((await provider(w, { checkRepo: async () => "maybe" }).put(await makePut(w))).why, "busy");
  assert.equal((await provider(w, { checkRepo: async () => "empty" }).put(await makePut(w))).ok, true);
  let n = 0;
  const moving = async () => (n++ === 0 ? { repo_id: REPO, key_fp: w.fp, seq: 7 } : { repo_id: REPO, key_fp: "B".repeat(43), seq: 12 });
  const p = provider(w, { binding: moving });
  assert.equal((await p.put(await makePut(w))).why, "not-bound");
  assert.equal(p.store.repoKey(), null);
});

test("put: the opened key is zeroed on every failure path after the open (SEC R3), and the held key is never replaced by a refused one", async () => {
  const w = await world();
  const opened = [];
  const store = keyStore();
  const before = random(32), beforeCopy = before.slice();
  store.put(before, { repo_id: REPO, key_fp: "C".repeat(43) });
  // (after the open: another key (key_fp), a definite no, a check that throws, a check that answers nonsense, a binding
  //  that moved, and a binding read that throws)
  const cases = [
    [{ key: random(32) }, {}],
    [{}, { checkRepo: async () => "mismatch" }],
    [{}, { checkRepo: async () => { throw new Error("net"); } }],
    [{}, { checkRepo: async () => "maybe" }],
    [{}, { binding: (() => { let n = 0; return async () => (n++ === 0 ? { repo_id: REPO, key_fp: w.fp, seq: 7 } : "stale"); })() }],
    [{}, { binding: (() => { let n = 0; return async () => { if (n++ === 0) return { repo_id: REPO, key_fp: w.fp, seq: 7 }; throw new Error("x"); }; })() }],
  ];
  for (const [put, o] of cases) {
    const p = repoKeyProvider({
      self, encKey: w.encKey, chain: () => w.state, placement: () => own, store, log: () => {},
      binding: o.binding ?? (async () => ({ repo_id: REPO, key_fp: w.fp, seq: 7 })), checkRepo: o.checkRepo ?? (async () => "ok"),
      open: async (...a) => { const k = await hpkeOpen(...a); opened.push(k); return k; },
    });
    const s = stream(await makePut(w, put));
    await p({ signer: { device: w.devId } }).run(s);
    assert.equal(s.sent[0].ok, false, JSON.stringify(s.sent[0]));
  }
  assert.equal(opened.length, cases.length, "every case opened the seal");
  for (const k of opened) assert.ok(k.every((x) => x === 0), "zeroed");
  assert.deepEqual(store.repoKey(), beforeCopy, "the held key stays");
});

test("put: one in flight per host (busy), 6 a minute per device, 60 s of backoff after 3 consecutive failures", async () => {
  const w = await world();
  let t = 0;
  const now = () => t;
  let release;
  const gate = new Promise((r) => { release = r; });
  let entered;
  const inCheck = new Promise((r) => { entered = r; });
  let calls = 0;
  const p = provider(w, { now, checkRepo: async () => { if (calls++ > 0) return "ok"; entered(); await gate; return "ok"; } });
  const first = p.put(await makePut(w));
  await inCheck;
  assert.equal((await p.put(await makePut(w))).why, "busy", "a second while one is in flight");
  release();
  assert.equal((await first).ok, true);
  // (the rate: 6 a minute per device, counting the two above)
  const q = provider(w, { now });
  for (let i = 0; i < LIMITS.perMinute; i++) assert.equal((await q.put(await makePut(w))).ok, true, `put ${i}`);
  assert.equal((await q.put(await makePut(w))).why, "busy", "the 7th within the minute");
  t += 60_000;
  assert.equal((await q.put(await makePut(w))).ok, true, "a minute later");
  // (the backoff: 3 failures in a row, then busy for 60 s, then a good one passes and resets the count)
  const r = provider(w, { now });
  for (let i = 0; i < LIMITS.failures; i++) assert.equal((await r.put("junk")).why, "bad-form");
  assert.equal((await r.put(await makePut(w))).why, "busy");
  t += LIMITS.backoffMs;
  assert.equal((await r.put(await makePut(w))).ok, true);
  assert.equal((await r.put("junk")).why, "bad-form", "a good put reset the count");
  assert.equal((await r.put(await makePut(w))).ok, true);
});

test("put: a stream that sends nothing within readMs is refused bad-form, and the next put isn't held busy by it", async () => {
  const w = await world();
  const p = repoKeyProvider({ self, encKey: w.encKey, chain: () => w.state, placement: () => own, store: keyStore(), readMs: 50,
    binding: bindingReader({ freshness: fresh, chain: () => w.state, placement: () => own }), checkRepo: async () => "ok", log: () => {} });
  const silent = { sent: [], async send(b) { this.sent.push(JSON.parse(new TextDecoder().decode(b))); }, close() {}, [Symbol.asyncIterator]: () => ({ next: () => new Promise(() => {}) }) };
  await p({ signer: { device: w.devId } }).run(silent);
  assert.equal(silent.sent[0].why, "bad-form");
  const s = stream(await makePut(w));
  await p({ signer: { device: w.devId } }).run(s);
  assert.equal(s.sent[0].ok, true);
});

// ---- dispatch

test("dispatch: repokey in host scope with a live owner, host_engine NOT needed; never agent scope; not-owner without a live owner", () => {
  assert.deepEqual(MATRIX.repokey, ["host"]);
  assert.ok(OWNER_TYPES.includes("repokey"));
  const H = { mode: "streams", scope: "host", record: { mode: "streams", scope: "host" } };
  const AG = { mode: "streams", scope: "agent", agent: "a", record: { mode: "streams", scope: "agent", agent: "a" } };
  const ctx = { hostEngine: () => false, ownerLive: () => true };
  assert.deepEqual(decideOpen("repokey", H, ctx), { ok: true }, "engine off: still open");
  assert.deepEqual(decideOpen("repokey", H, { ...ctx, ownerLive: () => false }), { ok: false, reason: "not-owner" });
  assert.deepEqual(decideOpen("repokey", AG, { ...ctx, hostEngine: () => true }), { ok: false, reason: "scope" });
});
