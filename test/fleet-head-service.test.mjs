// The fleet Worker's freshness receipt (lib/fleet/core/fleet-head-service.mjs; fleet reachability r2.2 §9 #2b, the
// service key's custody plan) against an in-memory Worker state that follows the module's contract. Every receipt the
// route signs is checked by the HOST's own verifier (verifyFleetHead, and finalizeFleetHead after a fetch) from the
// host's own chain, so a row passes only when a real host would accept or refuse the answer as stated.
import assert from "node:assert/strict";
import { test } from "node:test";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, verifyFleetHead, finalizeFleetHead } from "../lib/fleet/index.mjs";
import { signRequest } from "../lib/fleet/request.mjs";
import { CHAIN_NONCE_KEEP_MS } from "../lib/fleet/core/chain-service.mjs";
import { FLEET_HEAD_RATE, FLEET_HEAD_ROUTE, fleetHeadTarget, handleFleetHead, parseFleetHeadTarget } from "../lib/fleet/core/fleet-head-service.mjs";

const AUD = "https://dev.sagebrush.space";
const NOW = 1_800_000_000_000;
const text = (b) => new TextDecoder().decode(b);
let n = 150;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++ & 255));
const nonce = () => b64(new Uint8Array(16).fill(n++ & 255)).slice(0, 22);
const poll = () => b64(new Uint8Array(32).fill(n++ & 255));
const errorOf = (r) => (r.body.length ? JSON.parse(text(r.body)) : null);

/** A fleet's chain with an author: entry(op, extra) appends one signed by its native device. */
async function fleetOf(fleet = newId()) {
  const N = key(), nId = newId(), rec = key();
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  let state = null;
  const entry = async (op, extra) => {
    const body = { fleet, aud: AUD, seq: state ? state.seq + 1 : 0, prev: state ? state.head : "", op, at_ms: 1, auth_time_ms: 1, ...extra };
    state = (await apply(state, seal("sb.device-chain.v1", sN, body, N), { aud: AUD, fleet })).state;
    return state;
  };
  await entry("genesis", { device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } });
  const pin = (K) => entry("service-key", { service_key: { id: K.id, alg: "ed25519", key: b64(K.raw) } });
  return { fleet, entry, pin, get state() { return state; } };
}
/** A service key as the Worker holds it: { id, raw, sign }. */
const serviceKey = () => { const k = key(); return { id: newId(), raw: k.raw, sign: (b) => k.sign(b) }; };

/** The Worker's state as the handler's ctx sees it, for one host in fleet F. */
async function world() {
  const F = await fleetOf();
  const H = key(), host = newId(), K1 = serviceKey();
  await F.pin(K1);
  const st = { now: NOW, held: [K1], hostRow: { fleet: F.fleet, sign_key: H.raw, revoked: false }, gen: 1, grant: null, nonces: new Map(), counts: new Map(), spends: 0, failChain: false };
  // (every read names the polling host's own fleet, and host where it takes one: a read for another is the handler's
  //  fault, so it throws here and the row's status shows it)
  const own = (fl, h = host) => { if (fl !== F.fleet || h !== host) throw new Error(`a read for ${fl}/${h}`); };
  const ctx = (over = {}) => ({
    aud: AUD, get now() { return st.now; },
    host: async (h) => (h === host ? st.hostRow : null),
    currentGen: async (fl, h) => { own(fl, h); return st.gen; },
    bucket: async (k, limit) => { const c = (st.counts.get(k) ?? 0) + 1; st.counts.set(k, c); return c <= limit; },
    peek: async (k, limit) => (st.counts.get(k) ?? 0) < limit,
    nonces: {
      spend: async ({ fleet, host: h, nonce: nc, now }) => {
        own(fleet, h);
        st.spends++;
        for (const [k, t] of st.nonces) if (k.startsWith(`${fleet}/${h}/`) && t < now - CHAIN_NONCE_KEEP_MS) st.nonces.delete(k);
        const k = `${fleet}/${h}/${nc}`;
        if (st.nonces.has(k)) return false;
        st.nonces.set(k, now);
        return true;
      },
    },
    chain: async (fl) => { own(fl); if (st.failChain) throw new Error("D1 down"); return F.state; },
    grant: async (fl, h) => { own(fl, h); return st.grant; },
    get serviceKeys() { return st.held; },
    ...over,
  });
  /** The host's signed poll for `pn` (its 32 random bytes). */
  const send = (pn = poll(), { c = ctx(), q = {}, over = {} } = {}) => {
    const target = q.target ?? fleetHeadTarget(pn);
    const header = signRequest({ aud: q.aud ?? AUD, method: "GET", target, host, key: q.signer ?? H, fields: { gen: q.gen ?? st.gen, ts: q.ts ?? st.now, nonce: q.nonce ?? nonce(), ...(q.fields ?? {}) } });
    return handleFleetHead({ method: "GET", target, scheme: "https", source: "198.51.100.7", header, body: new Uint8Array(0), ...over }, c);
  };
  /** The host's own check of a receipt, from its own chain and pins. */
  const hostCheck = (bytes, pn, known, chain = F.state) => verifyFleetHead(bytes, { aud: AUD, fleet: F.fleet, chain, host, nonce: pn, nonceSeen: () => false, now: st.now, known });
  return { F, host, H, K1, st, ctx, send, hostCheck };
}

test("a poll's receipt is signed by the key in force at the head, binds the poll's nonce, the head and the grant, and the host accepts it", async () => {
  const W = await world();
  const pn = poll();
  const r = await W.send(pn);
  assert.equal(r.status, 200);
  const env = JSON.parse(text(r.body));
  assert.equal(env.type, "sb.fleet-head.v1");
  assert.deepEqual([env.signer.kind, env.signer.id], ["service", W.K1.id]);
  assert.deepEqual(env.body, { fleet: W.F.fleet, aud: AUD, host: W.host, nonce: pn, chain_seq: W.F.state.seq, head_hash: W.F.state.head, grant_gen: null, grant_digest: null, issued_at_ms: NOW, expires_at_ms: NOW + 60_000 });
  const known = { chain_seq: W.F.state.seq, head_hash: W.F.state.head, grant_gen: null, grant_digest: null };
  assert.equal((await W.hostCheck(r.body, pn, known)).status, "equal");
  // (with a grant: its gen and digest, as the host pins them)
  W.st.grant = { gen: 3, digest: "G".repeat(42) + "A" };
  const pn2 = poll();
  const r2 = await W.send(pn2);
  assert.deepEqual([JSON.parse(text(r2.body)).body.grant_gen, JSON.parse(text(r2.body)).body.grant_digest], [3, "G".repeat(42) + "A"]);
  assert.equal((await W.hostCheck(r2.body, pn2, { ...known, grant_gen: 3, grant_digest: "G".repeat(42) + "A" })).status, "equal");
});

test("a fleet with no service key pinned, or whose key in force the Worker doesn't hold, is not_granted: nothing is signed", async () => {
  const W = await world();
  // (the same fleet's chain, with no service-key entry)
  const bare = await fleetOf(W.F.fleet);
  let r = await W.send(poll(), { c: W.ctx({ chain: async () => bare.state }) });
  assert.deepEqual([r.status, errorOf(r)], [403, { error: "not_granted", reason: "no_service_key" }]);
  W.st.held = [serviceKey()];
  r = await W.send();
  assert.deepEqual([r.status, errorOf(r)], [403, { error: "not_granted", reason: "service_key_not_held" }]);
  // (the same id with another key: not the pinned key)
  W.st.held = [{ ...serviceKey(), id: W.K1.id }];
  r = await W.send();
  assert.deepEqual(errorOf(r).reason, "service_key_not_held");
  W.st.held = [];
  assert.equal(errorOf(await W.send()).reason, "service_key_not_held");
});

test("rotation: the Worker signs with the key the fleet's chain has in force at its head, never just the newest it holds", async () => {
  const W = await world();
  const K2 = serviceKey();
  W.st.held = [W.K1, K2];
  // (the fleet hasn't pinned K2 yet: K1 signs)
  let pn = poll();
  let env = JSON.parse(text((await W.send(pn)).body));
  assert.equal(env.signer.id, W.K1.id);
  const before = W.F.state;
  await W.F.pin(K2);
  pn = poll();
  const r = await W.send(pn);
  env = JSON.parse(text(r.body));
  assert.equal(env.signer.id, K2.id);
  // (a host pinned before the rotation sees "ahead", then accepts after fetching the newer chain)
  const known = { chain_seq: before.seq, head_hash: before.head, grant_gen: null, grant_digest: null };
  const v = await W.hostCheck(r.body, pn, known, before);
  assert.equal(v.status, "ahead");
  const fin = await finalizeFleetHead(r.body, W.F.state, { aud: AUD, fleet: W.F.fleet, host: W.host, nonce: pn, nonceSeen: () => false, now: NOW, grant: null });
  assert.equal(fin.finalized, true);
  // (the old key alone, after the fleet moved to K2: not held)
  W.st.held = [W.K1];
  assert.equal(errorOf(await W.send()).reason, "service_key_not_held");
});

test("the poll's authentication and form: target, body, header, host, generation, skew, replay; failures charge the source", async () => {
  const W = await world();
  const src = () => W.st.counts.get("fleet-head-src:198.51.100.7") ?? 0;
  const code = async (args) => { const r = await W.send(poll(), args); return [r.status, errorOf(r)?.error ?? null]; };
  for (const t of [FLEET_HEAD_ROUTE + "?nonce=x", FLEET_HEAD_ROUTE + "?nonce=" + "A".repeat(43) + "&x", FLEET_HEAD_ROUTE + "?nonce=" + "A".repeat(42) + "B"])
    assert.deepEqual(await code({ q: { target: t } }), [400, "bad_form"], t);
  assert.equal(src(), 3);
  assert.deepEqual(await code({ over: { body: new Uint8Array(1) } }), [400, "bad_form"]);
  assert.deepEqual(await code({ q: { signer: key() } }), [401, "bad_signature"]);
  assert.deepEqual(await code({ q: { gen: 2 } }), [409, "stale_generation"]);
  assert.deepEqual(await code({ q: { ts: NOW + 300_001 } }), [401, "clock_skew"]);
  assert.deepEqual(await code({ q: { fields: { agent: newId() } } }), [400, "bad_form"]);
  assert.deepEqual(await code({ over: { header: undefined } }), [400, "bad_form"]);
  const before = src();
  const nc = nonce();
  assert.equal((await W.send(poll(), { q: { nonce: nc } })).status, 200);
  assert.deepEqual(await code({ q: { nonce: nc } }), [409, "replay"]);
  assert.equal(src(), before, "an authenticated request never charges its source");
  // (the route's own gates, for a host in good standing: so a 403 here is the scheme's, not a revocation's)
  assert.equal((await W.send(poll(), { over: { method: "POST" } })).status, 405);
  assert.equal((await W.send(poll(), { over: { scheme: "http" } })).status, 403);
  assert.equal((await W.send(poll(), { over: { target: FLEET_HEAD_ROUTE } })).status, 404);
  W.st.hostRow = { ...W.st.hostRow, revoked: true };
  assert.deepEqual(await code({}), [403, "host_revoked"]);
  assert.throws(() => parseFleetHeadTarget([fleetHeadTarget("A".repeat(43))]), (e) => e.code === "bad_form");
});

test("rates and faults: the host's own bucket; a store fault is a 503, a malformed grant or a missing chain a 500", async () => {
  assert.deepEqual(FLEET_HEAD_RATE, { limit: 12, windowMs: 60_000 });
  const W = await world();
  for (let i = 0; i < FLEET_HEAD_RATE.limit; i++) assert.equal((await W.send()).status, 200);
  assert.equal(errorOf(await W.send()).error, "rate");
  W.st.counts.clear();
  W.st.failChain = true;
  assert.equal((await W.send()).status, 503);
  W.st.failChain = false;
  assert.equal((await W.send(poll(), { c: W.ctx({ chain: async () => null }) })).status, 500);
  W.st.grant = { gen: 0, digest: "x" };
  assert.equal((await W.send()).status, 500);
  assert.equal((await W.send(poll(), { c: W.ctx({ peek: async () => { throw new Error("D1 down"); } }) })).status, 500);
});

test("a fault after the signature verified (the host's bucket) is a 500 and is not charged to the source", async () => {
  const W = await world();
  const bucket = async (k, limit) => { if (k.startsWith("fleet-head:")) throw new Error("D1 down"); const c = (W.st.counts.get(k) ?? 0) + 1; W.st.counts.set(k, c); return c <= limit; };
  assert.equal((await W.send(poll(), { c: W.ctx({ bucket }) })).status, 500);
  assert.equal(W.st.counts.get("fleet-head-src:198.51.100.7") ?? 0, 0);
});

// (more rows: the receipt's clock, the held key's id, each bucket's owner, the form's edges, and a key pinned past the head)
const body = (r) => JSON.parse(text(r.body));

test("receipt times come from the Worker's clock, not the poll's ts", async () => {
  const W = await world();
  const r = await W.send(poll(), { q: { ts: NOW + 299_000 } });
  assert.equal(r.status, 200);
  const rec = body(r).body;
  assert.deepEqual([rec.issued_at_ms, rec.expires_at_ms], [NOW, NOW + 60_000], "issued at the Worker's now, 60 s life");
});
test("a held key with the in-force raw key but another id is not used", async () => {
  const W = await world();
  W.st.held = [{ ...W.K1, id: newId() }];
  const r = await W.send();
  assert.deepEqual([r.status, body(r).reason], [403, "service_key_not_held"]);
});
test("the bucket is the host's, not the source's", async () => {
  const W = await world();
  for (let i = 0; i < FLEET_HEAD_RATE.limit; i++) assert.equal((await W.send()).status, 200);
  assert.equal(body(await W.send(poll(), { over: { source: "203.0.113.9" } })).error, "rate");
});
test("an authenticated poll never charges the source", async () => {
  const W = await world();
  assert.equal((await W.send()).status, 200);
  assert.equal(W.st.counts.get("fleet-head-src:198.51.100.7") ?? 0, 0);
  W.st.failChain = true;
  assert.equal((await W.send()).status, 503);
  assert.equal(W.st.counts.get("fleet-head-src:198.51.100.7") ?? 0, 0);
});
test("a cap field is bad_form", async () => { const W = await world(); assert.equal(body(await W.send(poll(), { q: { fields: { cap: newId() } } })).error, "bad_form"); });
test("skew edge accepted", async () => { const W = await world(); assert.equal((await W.send(poll(), { q: { ts: NOW - 300_000 } })).status, 200); });

test("the Worker's state and keys can't yield an unverifiable or malformed receipt: each fault is a bounded 500", async () => {
  const W = await world();
  // (a malformed grant digest or head hash from the store: the receipt's schema refuses it before it is answered)
  for (const g of [{ gen: 2, digest: "short" }, { gen: 2, digest: "A".repeat(42) + "B" }]) {
    W.st.grant = g;
    assert.equal((await W.send()).status, 500, JSON.stringify(g));
  }
  W.st.grant = null;
  const state = W.F.state;
  assert.equal((await W.send(poll(), { c: W.ctx({ chain: async () => ({ ...state, head: "short" }) }) })).status, 500, "a short head hash");
  // (another fleet's chain, a missing key list, a throwing key getter, a held key with no public bytes)
  const other = await fleetOf();
  assert.equal((await W.send(poll(), { c: W.ctx({ chain: async () => other.state }) })).status, 500, "another fleet's chain");
  assert.equal((await W.send(poll(), { c: W.ctx({ chain: async () => ({ ...state, serviceKeys: undefined }) }) })).status, 500);
  const c = W.ctx(); Object.defineProperty(c, "serviceKeys", { get() { throw new Error("the secret store"); } });
  assert.equal((await W.send(poll(), { c })).status, 500);
  W.st.held = [{ ...W.K1, raw: undefined }];
  assert.equal((await W.send()).status, 500);
  // (a signer that returns a wrong signature: the self-check refuses it)
  W.st.held = [{ ...W.K1, sign: () => new Uint8Array(64).fill(7) }];
  assert.equal((await W.send()).status, 500);
  W.st.held = [W.K1];
  assert.equal((await W.send()).status, 200);
});

test("a grant from the store that is neither null nor an object is a fault, never a receipt saying no grant", async () => {
  const W = await world();
  for (const g of [undefined, false, 0, "", [], "x", 1]) {
    W.st.grant = g;
    assert.equal((await W.send()).status, 500, JSON.stringify(g) ?? "undefined");
  }
  W.st.grant = { gen: 1 };
  assert.equal((await W.send()).status, 500, "an object with no digest");
  W.st.grant = null;
  assert.equal((await W.send()).status, 200);
});
