// The fleet Worker's candidate-list routes (lib/fleet/core/candidates-service.mjs; fleet reachability r2.2 §9 #2)
// against an in-memory store that follows the module's contract: the nonce's prune and insert as one decision, the
// list's write as one compare on rev. A fake can't prove the real store's atomicity: the Worker's D1 rows do. Every list
// the GET serves is opened by the READER's own openHostCandidates, from its own chain and its own key.
import assert from "node:assert/strict";
import { test } from "node:test";
import { b64, newId, keyFromSeed, seal, hostFingerprint, applyChainEntry as apply, verifyHostCert, deriveKeyPair, sealHostCandidates, openHostCandidates, enc } from "../lib/fleet/index.mjs";
import { signRequest } from "../lib/fleet/request.mjs";
import { CHAIN_NONCE_KEEP_MS } from "../lib/fleet/core/chain-service.mjs";
import {
  CANDIDATES_RATE_GET, CANDIDATES_RATE_PUT, CANDIDATES_ROUTE, candidatesTarget, handleCandidatesGet, handleCandidatesPut, parseCandidatesTarget,
} from "../lib/fleet/core/candidates-service.mjs";

const AUD = "https://dev.sagebrush.space";
const NOW = 1_800_000_000_000;
const text = (b) => new TextDecoder().decode(b);
let n = 90;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++ & 255));
const nonce = () => b64(new Uint8Array(16).fill(n++ & 255)).slice(0, 22);
const errorOf = (r) => (r.body.length ? JSON.parse(text(r.body)).error : null);
const tunnel = { audience: "browser", kind: "tunnel", addr: "wss://h1.agents.sagebrush.dev", proto: "wss" };
const priv = { audience: "host", kind: "private", addr: "ws://10.128.0.5:7780", net: "gcp:projects/lab/networks/default", proto: "wss+noise" };

/** A fleet with one native device and its chain; mkHost certifies a host in it (or, with `other`, in another fleet). */
async function fleetOf() {
  const fleet = newId();
  const N = key(), nId = newId(), rec = key();
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const genesis = seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N);
  const chain = (await apply(null, genesis, { aud: AUD, fleet })).state;
  const mkHost = async (host = newId()) => {
    const H = key(), encKey = await deriveKeyPair(new Uint8Array(32).fill(n++ & 255));
    const fp = await hostFingerprint(host, H.raw, encKey.raw);
    const bytes = seal("sb.host-cert.v1", sN, { fleet, aud: AUD, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "box", at_ms: 1 }, N);
    const cert = await verifyHostCert(bytes, { aud: AUD, fleet, chain });
    return { host, H, encKey, bytes, cert, fleet, signer: { kind: "host", id: host, alg: "ed25519", key: H.key } };
  };
  return { fleet, chain, mkHost };
}

/** A Worker's state as the handlers' ctx sees it: two fleets, hosts A and C in the first and B in the second. */
async function world() {
  const F = await fleetOf(), G = await fleetOf();
  const A = await F.mkHost(), C = await F.mkHost(), B = await G.mkHost();
  const all = [A, B, C];
  const st = {
    now: NOW,
    hosts: new Map(all.map((h) => [h.host, { fleet: h.fleet, sign_key: h.H.raw, revoked: false }])),
    gens: new Map(all.map((h) => [h.host, 1])),
    certs: new Map(all.map((h) => [h.host, h.bytes])),
    hashes: new Map(all.map((h) => [h.host, h.cert.hash])),
    chains: new Map([[F.fleet, F.chain], [G.fleet, G.chain]]),
    lists: new Map(), nonces: new Map(), counts: new Map(),
    spends: 0, reads: 0, writes: 0, failSpend: false, race: null,
  };
  const ctx = (over = {}) => ({
    aud: AUD, get now() { return st.now; },
    host: async (h) => st.hosts.get(h) ?? null,
    currentGen: async (_f, h) => st.gens.get(h),
    bucket: async (k, limit) => { const c = (st.counts.get(k) ?? 0) + 1; st.counts.set(k, c); return c <= limit; },
    peek: async (k, limit) => (st.counts.get(k) ?? 0) < limit,
    nonces: {
      spend: async ({ fleet, host, nonce: nc, now }) => {
        st.spends++;
        if (st.failSpend) throw new Error("the batch failed");
        for (const [k, t] of st.nonces) if (k.startsWith(`${fleet}/${host}/`) && t < now - CHAIN_NONCE_KEEP_MS) st.nonces.delete(k);
        const k = `${fleet}/${host}/${nc}`;
        if (st.nonces.has(k)) return false;
        st.nonces.set(k, now);
        return true;
      },
    },
    hostCert: async (_f, h) => { st.reads++; return st.certs.get(h) ?? null; },
    chain: async (f) => st.chains.get(f) ?? null,
    candidates: {
      get: async (f, h) => st.lists.get(`${f}/${h}`) ?? null,
      // (the contract's one compare: written when none is held or the held rev is lower)
      put: async ({ fleet, host, cert, rev, bytes, not_after_ms }) => {
        st.writes++;
        if (st.race) st.race();
        const k = `${fleet}/${host}`, cur = st.lists.get(k);
        // (the store's own check of the host's current pairing, in the same step as the compare)
        if (st.hashes.get(host) !== cert) return "stale";
        if (cur && cur.cert === cert && cur.rev >= rev) return cur.rev === rev && text(cur.bytes) === text(bytes) ? "same" : "stale";
        st.lists.set(k, { cert, rev, bytes, not_after_ms });
        return "written";
      },
    },
    ...over,
  });
  /** A host's signed request: { header, target }. */
  const sig = (h, { method = "PUT", target = CANDIDATES_ROUTE, body = new Uint8Array(0), aud = AUD, gen = st.gens.get(h.host) ?? 1, ts = st.now, nonce: nc = nonce(), signer = h.H, ...fields } = {}) =>
    ({ target, header: signRequest({ aud, method, target, host: h.host, key: signer, body, fields: { gen, ts, nonce: nc, ...fields } }) });
  /** host h's list, sealed to `peers` ([host] objects), with header fields overridden. */
  const listOf = (h, { rev = 1, at_ms = st.now - 1_000, not_after_ms = st.now + 3_600_000, cert = h.cert.hash, browser = [tunnel], peers = [C], signer = h.signer, k = h.H } = {}) =>
    sealHostCandidates({ fleet: h.fleet, aud: AUD, host: h.host, cert, rev, at_ms, not_after_ms }, browser,
      peers.map((p) => ({ to: p.host, encRaw: p.encKey.raw, candidates: [priv] })), signer, k);
  const put = async (h, body, { c = ctx(), q = {}, over = {} } = {}) =>
    handleCandidatesPut({ method: "PUT", scheme: "https", source: "198.51.100.7", body, ...sig(h, { body, ...q }), ...over }, c);
  const get = async (h, peer, { c = ctx(), q = {}, over = {} } = {}) => {
    const target = q.target ?? candidatesTarget(peer.host);
    return handleCandidatesGet({ method: "GET", scheme: "https", source: "198.51.100.7", body: new Uint8Array(0), ...sig(h, { method: "GET", target, ...q }), ...over }, c);
  };
  return { F, G, A, B, C, st, ctx, sig, listOf, put, get };
}

test("PUT: a host's own list is stored; the same bytes again are a re-delivery; an older or rival list loses", async () => {
  const W = await world();
  const l1 = await W.listOf(W.A, { rev: 3 });
  let r = await W.put(W.A, l1);
  assert.equal(r.status, 200);
  assert.deepEqual(JSON.parse(text(r.body)), { rev: 3, stored: "written" });
  assert.equal(text(W.st.lists.get(`${W.F.fleet}/${W.A.host}`).bytes), text(l1));
  r = await W.put(W.A, l1);
  assert.deepEqual([r.status, JSON.parse(text(r.body)).stored], [200, "same"]);
  assert.deepEqual([(r = await W.put(W.A, await W.listOf(W.A, { rev: 2 }))).status, errorOf(r)], [409, "stale_generation"]);
  // (the same rev, other bytes: not the held list)
  assert.deepEqual([(r = await W.put(W.A, await W.listOf(W.A, { rev: 3, browser: [] }))).status, errorOf(r)], [409, "stale_generation"]);
  r = await W.put(W.A, await W.listOf(W.A, { rev: 4 }));
  assert.deepEqual(JSON.parse(text(r.body)), { rev: 4, stored: "written" });
  assert.equal(W.st.lists.get(`${W.F.fleet}/${W.A.host}`).rev, 4);
});

test("PUT: the list must be the requesting host's own, under its current certificate, in force", async () => {
  const W = await world();
  const code = async (body, h = W.A) => { const r = await W.put(h, body); return [r.status, errorOf(r)]; };
  // (C's list, sent by A: the list's signer isn't A's certificate's host)
  assert.deepEqual(await code(await W.listOf(W.C, { peers: [W.A] })), [401, "bad_signature"]);
  // (A's header and host, signed by C's key)
  assert.deepEqual(await code(await W.listOf(W.A, { k: W.C.H, signer: { ...W.A.signer, key: W.C.signer.key } })), [401, "bad_signature"]);
  assert.deepEqual(await code(await W.listOf(W.A, { cert: "A".repeat(43) })), [403, "not_granted"]);
  assert.deepEqual(await code(await W.listOf(W.A, { at_ms: NOW - 3_600_000, not_after_ms: NOW })), [409, "grant_expired"]);
  assert.deepEqual(await code(await W.listOf(W.A, { at_ms: NOW + 3_600_000, not_after_ms: NOW + 7_200_000 })), [409, "grant_expired"]);
  assert.deepEqual(await code(enc("{}")), [400, "bad_form"]);
  assert.equal(W.st.lists.size, 0, "nothing stored");
});

test("PUT: a stored certificate that no longer verifies against the chain refuses every list (not_granted)", async () => {
  const W = await world();
  // (A's certificate, but the fleet's chain is now another fleet's: its device is unknown there)
  W.st.chains.set(W.F.fleet, W.G.chain);
  const r = await W.put(W.A, await W.listOf(W.A));
  assert.deepEqual([r.status, errorOf(r)], [403, "not_granted"]);
  W.st.certs.delete(W.A.host);
  W.st.chains.set(W.F.fleet, W.F.chain);
  assert.equal((await W.put(W.A, await W.listOf(W.A))).status, 500, "a paired host with no certificate is a store fault");
});

test("PUT: the request's authentication: host, generation, signature over the body, nonce, scheme, method and bounds", async () => {
  const W = await world();
  const l = await W.listOf(W.A);
  const st = async (q = {}, over = {}, c) => { const r = await W.put(W.A, l, { q, over, c }); return [r.status, errorOf(r)]; };
  assert.deepEqual(await st({ signer: W.C.H }), [401, "bad_signature"]);
  // (the header signs another body)
  assert.deepEqual(await st({ body: await W.listOf(W.A, { rev: 9 }) }), [401, "bad_signature"]);
  assert.deepEqual(await st({ gen: 2 }), [409, "stale_generation"]);
  assert.deepEqual(await st({ ts: NOW - 300_001 }), [401, "clock_skew"]);
  assert.deepEqual(await st({ aud: "https://sagebrush.space" }), [401, "bad_signature"]);
  assert.deepEqual(await st({ agent: newId() }), [400, "bad_form"]);
  assert.deepEqual(await st({}, { header: undefined }), [400, "bad_form"]);
  W.st.hosts.set(W.A.host, { ...W.st.hosts.get(W.A.host), revoked: true });
  assert.deepEqual(await st(), [403, "host_revoked"]);
  W.st.hosts.delete(W.A.host);
  assert.deepEqual(await st(), [401, "unknown_host"]);
  assert.equal(W.st.spends + W.st.writes, 0, "no nonce spent, nothing written, before authentication");
  const V = await world();
  const lv = await V.listOf(V.A);
  const nc = nonce();
  assert.equal((await V.put(V.A, lv, { q: { nonce: nc } })).status, 200);
  const r = await V.put(V.A, lv, { q: { nonce: nc } });
  assert.deepEqual([r.status, errorOf(r)], [409, "replay"]);
  assert.equal((await V.put(V.A, lv, { over: { scheme: "http" } })).status, 403);
  assert.equal((await V.put(V.A, lv, { over: { method: "POST" } })).status, 405);
  assert.equal((await V.put(V.A, lv, { over: { target: CANDIDATES_ROUTE + "?x" } })).status, 404);
  const big = new Uint8Array(384 * 1024 + 1);
  assert.deepEqual([(await V.put(V.A, big)).status, errorOf(await V.put(V.A, big))], [413, "limit"]);
  assert.deepEqual(errorOf(await V.put(V.A, new Uint8Array(0))), "bad_form");
});

test("PUT: a newer list landing between the read and the write wins; a store fault is a 503", async () => {
  const W = await world();
  const l2 = await W.listOf(W.A, { rev: 2 }), l3 = await W.listOf(W.A, { rev: 3 });
  W.st.race = () => { W.st.race = null; W.st.lists.set(`${W.F.fleet}/${W.A.host}`, { cert: W.A.cert.hash, rev: 3, bytes: l3, not_after_ms: NOW + 3_600_000 }); };
  const r = await W.put(W.A, l2);
  assert.deepEqual([r.status, errorOf(r)], [409, "stale_generation"]);
  assert.equal(W.st.lists.get(`${W.F.fleet}/${W.A.host}`).rev, 3);
  W.st.failSpend = true;
  assert.equal((await W.put(W.A, await W.listOf(W.A, { rev: 5 }))).status, 503);
});

test("GET: a fleet host reads a peer's list exactly as stored, and opens its own sealed section from it", async () => {
  const W = await world();
  const l = await W.listOf(W.A, { peers: [W.C] });
  assert.equal((await W.put(W.A, l)).status, 200);
  const r = await W.get(W.C, W.A);
  assert.equal(r.status, 200);
  assert.equal(text(r.body), text(l));
  const opened = await openHostCandidates(r.body, { aud: AUD, fleet: W.F.fleet, cert: W.A.cert, hostRevoked: () => false, now: NOW, current: null, self: { host: W.C.host, encKey: W.C.encKey } });
  assert.deepEqual(opened.host.map((c) => c.addr), [priv.addr]);
  assert.deepEqual(opened.browser.map((c) => c.addr), [tunnel.addr]);
  // (a host reads its own list too)
  assert.equal((await W.get(W.A, W.A)).status, 200);
});

test("GET: another fleet's host, a revoked or unknown peer, no list and a list run out are all not_found, alike", async () => {
  const W = await world();
  assert.equal((await W.put(W.A, await W.listOf(W.A, { not_after_ms: NOW + 10_000 }))).status, 200);
  const nf = async (h, peer, q) => { const r = await W.get(h, peer, { q }); return [r.status, errorOf(r)]; };
  assert.deepEqual(await nf(W.B, W.A), [404, "not_found"], "a host of another fleet");
  assert.deepEqual(await nf(W.A, W.C), [404, "not_found"], "no list held");
  assert.deepEqual(await nf(W.C, { host: newId() }), [404, "not_found"], "an unknown host");
  W.st.hosts.set(W.A.host, { ...W.st.hosts.get(W.A.host), revoked: true });
  assert.deepEqual(await nf(W.C, W.A), [404, "not_found"], "a revoked peer");
  W.st.hosts.set(W.A.host, { ...W.st.hosts.get(W.A.host), revoked: false });
  assert.equal((await W.get(W.C, W.A)).status, 200);
  W.st.now = NOW + 10_000;
  assert.deepEqual(await nf(W.C, W.A, { ts: W.st.now }), [404, "not_found"], "a list past its not_after_ms");
});

test("GET: the fleet check holds even over a store that keys lists by host alone; an oversized stored row is a fault", async () => {
  const W = await world();
  assert.equal((await W.put(W.A, await W.listOf(W.A))).status, 200);
  const held = W.st.lists.get(`${W.F.fleet}/${W.A.host}`);
  const c = W.ctx({ candidates: { get: async (_f, h) => (h === W.A.host ? held : null), put: async () => "stale" } });
  const r = await W.get(W.B, W.A, { c });
  assert.deepEqual([r.status, errorOf(r)], [404, "not_found"]);
  W.st.lists.set(`${W.F.fleet}/${W.A.host}`, { ...held, bytes: new Uint8Array(384 * 1024 + 1) });
  assert.equal((await W.get(W.C, W.A)).status, 500);
});

test("GET: the target, the body, the nonce and the request's authentication", async () => {
  const W = await world();
  assert.equal((await W.put(W.A, await W.listOf(W.A))).status, 200);
  const r = async (q = {}, over = {}) => { const x = await W.get(W.C, W.A, { q, over }); return [x.status, errorOf(x)]; };
  for (const t of [CANDIDATES_ROUTE + "?host=", CANDIDATES_ROUTE + `?host=${W.A.host}&x=1`, CANDIDATES_ROUTE + `?host=${W.A.host.toUpperCase()}`, CANDIDATES_ROUTE + "?peer=" + W.A.host])
    assert.deepEqual(await r({ target: t }), [400, "bad_form"], t);
  assert.equal((await W.get(W.C, W.A, { over: { target: CANDIDATES_ROUTE } })).status, 404);
  assert.deepEqual(await r({}, { body: new Uint8Array(1) }), [400, "bad_form"]);
  assert.deepEqual(await r({ signer: W.A.H }), [401, "bad_signature"]);
  assert.equal((await W.get(W.C, W.A, { over: { method: "PUT" } })).status, 405);
  const nc = nonce();
  assert.equal((await W.get(W.C, W.A, { q: { nonce: nc } })).status, 200);
  assert.deepEqual(await r({ nonce: nc }), [409, "replay"]);
  assert.equal(parseCandidatesTarget(candidatesTarget(W.A.host)), W.A.host);
});

test("rates: a failing source is bounded before any work; each host's PUTs and GETs have their own bucket", async () => {
  const W = await world();
  const l = await W.listOf(W.A);
  for (let i = 0; i < 3; i++) assert.equal((await W.put(W.A, l, { q: { signer: W.C.H } })).status, 401);
  assert.equal(W.st.counts.get("candidates-src:198.51.100.7"), 3, "each failed authentication is charged to its source");
  const c = W.ctx({ sourceFailLimit: 60 });
  W.st.counts.set("candidates-src:198.51.100.7", 60);
  let r = await W.put(W.A, l, { c });
  assert.deepEqual([r.status, errorOf(r)], [429, "rate"]);
  assert.equal(W.st.spends, 0);
  W.st.counts.clear();
  for (let i = 0; i < CANDIDATES_RATE_PUT.limit; i++) assert.equal((await W.put(W.A, l)).status, 200);
  r = await W.put(W.A, l);
  assert.deepEqual([r.status, errorOf(r)], [429, "rate"]);
  assert.equal(W.st.counts.get("candidates-src:198.51.100.7") ?? 0, 0, "authenticated requests never charge the source");
  for (let i = 0; i < CANDIDATES_RATE_GET.limit; i++) assert.equal((await W.get(W.C, W.A)).status, 200);
  assert.equal(errorOf(await W.get(W.C, W.A)), "rate");
});

// (more rows: the bounds' edges, each route's own bucket, and the store's faults)
const S = async (W, h, l, q = {}, over = {}, c) => { const r = await W.put(h, l, { q, over, c }); return [r.status, errorOf(r)]; };

test("future ts refused with clock_skew and the service time", async () => {
  const W = await world(); const l = await W.listOf(W.A);
  const r = await W.put(W.A, l, { q: { ts: NOW + 300_001 } });
  assert.deepEqual([r.status, errorOf(r)], [401, "clock_skew"]);
  assert.equal(JSON.parse(text(r.body)).service_time_ms, NOW);
});
test("skew window edges accepted", async () => {
  const W = await world();
  assert.equal((await W.put(W.A, await W.listOf(W.A, { rev: 1 }), { q: { ts: NOW - 300_000 } })).status, 200);
  assert.equal((await W.put(W.A, await W.listOf(W.A, { rev: 2 }), { q: { ts: NOW + 300_000 } })).status, 200);
});
test("a cap field is bad_form", async () => {
  const W = await world(); const l = await W.listOf(W.A);
  assert.deepEqual(await S(W, W.A, l, { cap: newId() }), [400, "bad_form"]);
});
test("idem+op fields are bad_form", async () => {
  const W = await world(); const l = await W.listOf(W.A);
  assert.deepEqual(await S(W, W.A, l, { idem: nonce(), op: String(NOW) }), [400, "bad_form"]);
});
test("one host's GETs leave its PUT budget alone", async () => {
  const W = await world();
  assert.equal((await W.put(W.A, await W.listOf(W.A))).status, 200);
  for (let i = 0; i < CANDIDATES_RATE_PUT.limit + 2; i++) assert.equal((await W.get(W.A, W.A)).status, 200);
  assert.equal((await W.put(W.A, await W.listOf(W.A, { rev: 2 }))).status, 200);
});
test("the PUT bucket is per host, not per source", async () => {
  const W = await world();
  for (let i = 0; i < CANDIDATES_RATE_PUT.limit; i++) await W.put(W.A, await W.listOf(W.A, { rev: i + 1 }));
  assert.equal(errorOf(await W.put(W.A, await W.listOf(W.A, { rev: 50 }))), "rate");
  assert.equal((await W.put(W.C, await W.listOf(W.C, { peers: [W.A] }))).status, 200, "another host from the same source");
  assert.equal(errorOf(await W.put(W.A, await W.listOf(W.A, { rev: 51 }), { over: { source: "203.0.113.9" } })), "rate", "a new source doesn't reset the host's bucket");
});
test("GET over http is 403", async () => {
  const W = await world();
  assert.equal((await W.put(W.A, await W.listOf(W.A))).status, 200);
  assert.equal((await W.get(W.C, W.A, { over: { scheme: "http" } })).status, 403);
});
test("size boundary: MAX bytes is not 'limit', MAX+1 is", async () => {
  const W = await world();
  const r = await W.put(W.A, new Uint8Array(384 * 1024).fill(32));
  assert.notEqual(errorOf(r), "limit");
  assert.equal(errorOf(await W.put(W.A, new Uint8Array(384 * 1024 + 1).fill(32))), "limit");
});
test("an unknown store answer is a 500", async () => {
  const W = await world();
  const c = W.ctx(); c.candidates.put = async () => "weird";
  assert.equal((await W.put(W.A, await W.listOf(W.A), { c })).status, 500);
});
test("a store fault in authentication is a 500, not a refusal", async () => {
  const W = await world();
  const c = W.ctx({ host: async () => { throw new Error("D1 down"); } });
  const r = await W.put(W.A, await W.listOf(W.A), { c });
  assert.equal(r.status, 500);
});
test("a stored certificate for another host is a fault", async () => {
  const W = await world();
  W.st.certs.set(W.A.host, W.C.bytes);
  const r = await W.put(W.A, await W.listOf(W.A));
  assert.equal(r.status, 500);
});

test("authentication's own faults: a failing admission store or a bad source bound is the handler's 500, never a rejection", async () => {
  const W = await world();
  const l = await W.listOf(W.A);
  let r = await W.put(W.A, l, { c: W.ctx({ peek: async () => { throw new Error("D1 down"); } }) });
  assert.equal(r.status, 500);
  r = await W.put(W.A, l, { c: W.ctx({ sourceFailLimit: 1 }) });
  assert.equal(r.status, 500);
  r = await W.get(W.C, W.A, { c: W.ctx({ peek: async () => { throw new Error("D1 down"); } }) });
  assert.equal(r.status, 500);
  assert.equal(W.st.spends, 0);
});

test("a fault after the signature verified (the host's bucket) is a 500 and is not charged to the source", async () => {
  const W = await world();
  const bucket = async (k, limit) => { if (k.startsWith("candidates-put:")) throw new Error("D1 down"); const c = (W.st.counts.get(k) ?? 0) + 1; W.st.counts.set(k, c); return c <= limit; };
  const r = await W.put(W.A, await W.listOf(W.A), { c: W.ctx({ bucket }) });
  assert.equal(r.status, 500);
  assert.equal(W.st.counts.get("candidates-src:198.51.100.7") ?? 0, 0);
});

test("re-paired under the same id: the new certificate's first list replaces the old one's, whatever its rev; an old list is never served", async () => {
  const W = await world();
  assert.equal((await W.put(W.A, await W.listOf(W.A, { rev: 9_007_199_254_740_991 }))).status, 200);
  // (A re-paired: a new certificate and sign key under the same host id, as the writers leave the rows)
  const A2 = await W.F.mkHost(W.A.host);
  W.st.hosts.set(A2.host, { fleet: A2.fleet, sign_key: A2.H.raw, revoked: false });
  W.st.certs.set(A2.host, A2.bytes);
  W.st.hashes.set(A2.host, A2.cert.hash);
  let r = await W.get(W.C, A2);
  assert.deepEqual([r.status, errorOf(r)], [404, "not_found"], "the old certificate's list isn't the re-paired host's");
  r = await W.put(A2, await W.listOf(A2, { rev: 1 }));
  assert.deepEqual(JSON.parse(text(r.body)), { rev: 1, stored: "written" });
  r = await W.get(W.C, A2);
  assert.equal(r.status, 200);
  assert.equal(W.st.lists.get(`${W.F.fleet}/${A2.host}`).cert, A2.cert.hash);
});

test("GET: a list under a certificate that no longer verifies against the chain (its issuing device gone) is not_found, as the PUT refuses it", async () => {
  const W = await world();
  assert.equal((await W.put(W.A, await W.listOf(W.A))).status, 200);
  assert.equal((await W.get(W.C, W.A)).status, 200);
  // (the fleet's chain no longer carries the device that certified A)
  W.st.chains.set(W.F.fleet, W.G.chain);
  const r = await W.get(W.C, W.A);
  assert.deepEqual([r.status, errorOf(r)], [404, "not_found"]);
  assert.deepEqual(errorOf(await W.put(W.A, await W.listOf(W.A, { rev: 2 }))), "not_granted");
});

test("a PUT verified under the old certificate that reaches the store after a re-pair is stale; the new pairing's list stays served", async () => {
  const W = await world();
  const A2 = await W.F.mkHost(W.A.host);
  const late = await W.listOf(W.A, { rev: 8 });
  const fresh = await W.listOf(A2, { rev: 1 });
  // (between the PUT's verification and its write: A is re-paired as A2, and A2 publishes rev 1)
  W.st.race = () => {
    W.st.race = null;
    W.st.hosts.set(A2.host, { fleet: A2.fleet, sign_key: A2.H.raw, revoked: false });
    W.st.certs.set(A2.host, A2.bytes);
    W.st.hashes.set(A2.host, A2.cert.hash);
    W.st.lists.set(`${W.F.fleet}/${A2.host}`, { cert: A2.cert.hash, rev: 1, bytes: fresh, not_after_ms: NOW + 3_600_000 });
  };
  const r = await W.put(W.A, late);
  assert.deepEqual([r.status, errorOf(r)], [409, "stale_generation"]);
  const g = await W.get(W.C, A2);
  assert.equal(g.status, 200);
  assert.equal(text(g.body), text(fresh));
});

test("GET's own form is charged to the source like any failed authentication; an array target and an empty stored row are refused", async () => {
  const W = await world();
  const src = () => W.st.counts.get("candidates-src:198.51.100.7") ?? 0;
  let r = await W.get(W.C, W.A, { q: { target: CANDIDATES_ROUTE + "?host=x" } });
  assert.deepEqual([r.status, errorOf(r), src()], [400, "bad_form", 1]);
  r = await W.get(W.C, W.A, { over: { body: new Uint8Array(1) } });
  assert.deepEqual([r.status, errorOf(r), src()], [400, "bad_form", 2]);
  assert.throws(() => parseCandidatesTarget([candidatesTarget(W.A.host)]), (e) => e.code === "bad_form");
  assert.equal((await W.put(W.A, await W.listOf(W.A))).status, 200);
  const k = `${W.F.fleet}/${W.A.host}`;
  W.st.lists.set(k, { ...W.st.lists.get(k), bytes: new Uint8Array(0) });
  assert.equal((await W.get(W.C, W.A)).status, 500);
});

test("the routes' bounds as documented, and one nonce domain across PUT, GET and the chain read", async () => {
  assert.deepEqual(CANDIDATES_RATE_PUT, { limit: 6, windowMs: 60_000 });
  assert.deepEqual(CANDIDATES_RATE_GET, { limit: 120, windowMs: 60_000 });
  const W = await world();
  const nc = nonce();
  assert.equal((await W.put(W.A, await W.listOf(W.A), { q: { nonce: nc } })).status, 200);
  const r = await W.get(W.A, W.A, { q: { nonce: nc } });
  assert.deepEqual([r.status, errorOf(r)], [409, "replay"]);
});
