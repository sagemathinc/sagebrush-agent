// The host self-revoke route (lib/fleet/core/host-revoke-service.mjs): only the signing host can revoke, only itself,
// in one store write; a retry or a second stop succeeds (idempotent); bad requests are refused as on the other host
// routes, and charged to their source.
import assert from "node:assert/strict";
import { test } from "node:test";
import { b64, newId, keyFromSeed, enc } from "../lib/fleet/index.mjs";
import { signRequest } from "../lib/fleet/request.mjs";
import { HOST_REVOKE_RATE, HOST_REVOKE_ROUTE, REVOKE_BODY_MAX, handleHostRevoke, hostRevokeBody } from "../lib/fleet/core/host-revoke-service.mjs";

const AUD = "https://dev.sagebrush.space";
const NOW = 1_800_000_000_000;
let n = 40;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++ & 255));
const nonce = () => b64(new Uint8Array(16).fill(n++ & 255)).slice(0, 22);
const out = (r) => (r.body.length ? JSON.parse(new TextDecoder().decode(r.body)) : null);

function world() {
  const fleet = newId(), A = { host: newId(), H: key() }, B = { host: newId(), H: key() };
  const st = { now: NOW, hosts: new Map([[A.host, { fleet, sign_key: A.H.raw, revoked: false }], [B.host, { fleet, sign_key: B.H.raw, revoked: false }]]),
    gens: new Map([[A.host, 3], [B.host, 1]]), nonces: new Set(), counts: new Map(), writes: [], failWrite: false };
  const ctx = {
    aud: AUD, get now() { return st.now; },
    host: async (h) => st.hosts.get(h) ?? null,
    currentGen: async (_f, h) => st.gens.get(h),
    bucket: async (k, limit) => { const c = (st.counts.get(k) ?? 0) + 1; st.counts.set(k, c); return c <= limit; },
    peek: async (k, limit) => (st.counts.get(k) ?? 0) < limit,
    nonces: { spend: async ({ fleet: f, host, nonce: nc }) => { const k = `${f}/${host}/${nc}`; if (st.nonces.has(k)) return false; st.nonces.add(k); return true; } },
    // (one conditional statement, as the store's contract: only the pairing this request authenticated, by key and gen)
    revokeHost: async ({ fleet: f, host, sign_key, gen }) => {
      if (st.failWrite) throw new Error("store");
      st.race?.();
      st.writes.push(host);
      const h = st.hosts.get(host);
      if (!h || h.fleet !== f) throw new Error("no such pairing");
      if (!(sign_key instanceof Uint8Array) || h.sign_key.length !== sign_key.length || !h.sign_key.every((b, i) => b === sign_key[i])) return "stale";
      if (!Number.isSafeInteger(gen) || gen < 1) throw new Error("gen");
      if (h.revoked) return "already";
      h.revoked = true; return "revoked";
    },
  };
  // (a request as the host's CLI sends it: signed at its current generation, the body naming itself)
  const req = (who, o = {}) => {
    const body = o.body ?? hostRevokeBody(who.host);
    const header = o.header ?? signRequest({ aud: o.aud ?? AUD, method: "POST", target: HOST_REVOKE_ROUTE, body, host: who.host, key: o.key ?? who.H,
      fields: { gen: o.gen ?? st.gens.get(who.host) ?? 1, ts: o.ts ?? st.now, nonce: o.nonce ?? nonce() } });
    return { method: o.method ?? "POST", target: o.target ?? HOST_REVOKE_ROUTE, scheme: o.scheme ?? "https", source: "203.0.113.7", header, body };
  };
  return { st, ctx, A, B, req };
}

test("a host revokes itself: one store write, 200 {revoked, already: false}; then the pairing is revoked", async () => {
  const W = world();
  const r = await handleHostRevoke(W.req(W.A), W.ctx);
  assert.equal(r.status, 200);
  assert.deepEqual(out(r), { already: false, revoked: true });
  assert.deepEqual(W.st.writes, [W.A.host]);
  assert.equal(W.st.hosts.get(W.A.host).revoked, true);
  assert.equal(W.st.hosts.get(W.B.host).revoked, false, "no other host touched");
});

test("idempotent: a retry, or a second stop, of a revoked host succeeds with already: true; an exact replay is refused by its nonce", async () => {
  const W = world();
  const first = W.req(W.A);
  assert.equal((await handleHostRevoke(first, W.ctx)).status, 200);
  const again = await handleHostRevoke(W.req(W.A), W.ctx);
  assert.equal(again.status, 200);
  assert.deepEqual(out(again), { already: true, revoked: true });
  const replay = await handleHostRevoke(first, W.ctx);
  assert.equal(replay.status, 409);
  assert.equal(out(replay).error, "replay");
});

test("only the signer, only itself: a body naming another host, another key, or a non-canonical body is refused before any write", async () => {
  const W = world();
  const cases = [
    ["another host in the body", W.req(W.A, { body: hostRevokeBody(W.B.host) }), 400, "bad_form"],
    ["signed by another host's key", W.req(W.A, { key: W.B.H }), 401, "bad_signature"],
    ["a body with extra keys", W.req(W.A, { body: enc(JSON.stringify({ host: W.A.host, x: 1 })) }), 400, "bad_form"],
    ["an empty body", W.req(W.A, { body: new Uint8Array(0) }), 400, "bad_form"],
    ["an unknown host", (() => { const X = { host: newId(), H: key() }; return W.req(X, { gen: 1 }); })(), 401, "unknown_host"],
    ["a generation ahead of the current", W.req(W.A, { gen: 4 }), 409, "stale_generation"],
    ["another audience", W.req(W.A, { aud: "https://other.example" }), 401, null],
    ["a clock far off", W.req(W.A, { ts: NOW - 10 * 60_000 }), 401, "clock_skew"],
  ];
  for (const [what, req, status, code] of cases) {
    const r = await handleHostRevoke(req, W.ctx);
    assert.equal(r.status, status, what);
    if (code) assert.equal(out(r).error, code, what);
  }
  assert.deepEqual(W.st.writes, [], "no write for any refused request");
  assert.equal(W.st.counts.get("revoke-src:203.0.113.7"), cases.length, "each failed authentication charged to its source");
});

test("route, method, scheme and size: 404, 405, 403, 413; a store fault is 503", async () => {
  const W = world();
  assert.equal((await handleHostRevoke(W.req(W.A, { target: "/api/fleet/v1/host/revoke?x=1" }), W.ctx)).status, 404);
  assert.equal((await handleHostRevoke(W.req(W.A, { method: "PUT" }), W.ctx)).status, 405);
  assert.equal((await handleHostRevoke(W.req(W.A, { scheme: "http" }), W.ctx)).status, 403);
  assert.equal((await handleHostRevoke(W.req(W.A, { body: new Uint8Array(REVOKE_BODY_MAX + 1) }), W.ctx)).status, 413);
  W.st.failWrite = true;
  assert.equal((await handleHostRevoke(W.req(W.A), W.ctx)).status, 503);
  assert.equal(W.st.hosts.get(W.A.host).revoked, false);
});

test("rate: at most HOST_REVOKE_RATE a minute per host, after authentication", async () => {
  const W = world();
  for (let i = 0; i < HOST_REVOKE_RATE.limit; i++) assert.equal((await handleHostRevoke(W.req(W.A), W.ctx)).status, 200);
  const r = await handleHostRevoke(W.req(W.A), W.ctx);
  assert.equal(r.status, 429);
  assert.equal(out(r).error, "rate");
});

test("Codex H1: the write revokes only the pairing that authenticated: a re-pair between authentication and the write is stale_generation, and the new pairing stays", async () => {
  const W = world();
  const fresh = key();
  // (the host re-paired under the same id while the request was in flight: a new key, a new generation)
  W.st.race = () => { W.st.hosts.set(W.A.host, { fleet: W.st.hosts.get(W.A.host).fleet, sign_key: fresh.raw, revoked: false }); W.st.gens.set(W.A.host, 4); W.st.race = null; };
  const r = await handleHostRevoke(W.req(W.A), W.ctx);
  assert.equal(r.status, 409);
  assert.equal(out(r).error, "stale_generation");
  assert.equal(W.st.hosts.get(W.A.host).revoked, false, "the new pairing is not revoked by the old key");
  // (the store is given exactly what authenticated)
  let seen = null;
  const W2 = world();
  W2.ctx.revokeHost = async (d) => { seen = d; return "revoked"; };
  await handleHostRevoke(W2.req(W2.A), W2.ctx);
  assert.deepEqual([seen.fleet, seen.host, seen.gen, Buffer.from(seen.sign_key).equals(Buffer.from(W2.A.H.raw))], [W2.st.hosts.get(W2.A.host).fleet, W2.A.host, 3, true]);
});

test("Codex final: the write gets the key bytes that authenticated, even if the store refreshes its row in place; a host lookup fault is 503", async () => {
  const W = world();
  const fresh = key();
  // (the store adapter returns a row it later refreshes IN PLACE with a replacement key at the same generation)
  const row = W.st.hosts.get(W.A.host);
  // (between authentication and the write: while the nonce is spent, the adapter refreshes the row in place)
  const spend = W.ctx.nonces.spend;
  W.ctx.nonces.spend = async (d) => { row.sign_key = fresh.raw; return spend(d); };
  const r = await handleHostRevoke(W.req(W.A), W.ctx);
  assert.equal(r.status, 409, "the replacement key never authenticated: stale");
  assert.equal(row.revoked, false);
  // (a store fault reading the host is the store's: 503, and not charged to the source as a failed authentication)
  const W2 = world();
  W2.ctx.host = async () => { throw new Error("db"); };
  assert.equal((await handleHostRevoke(W2.req(W2.A), W2.ctx)).status, 503);
  assert.equal(W2.st.counts.get("revoke-src:203.0.113.7") ?? 0, 0);
});

test("the rate's documented values: 6 a minute", () => {
  assert.deepEqual({ ...HOST_REVOKE_RATE }, { limit: 6, windowMs: 60_000 });
});

test("a stopped host's older generation: any from 1 up to the current revokes (same key); above the current is stale", async () => {
  const W = world(); // (A's current generation is 3)
  let seen = null;
  const write = W.ctx.revokeHost;
  W.ctx.revokeHost = async (d) => { seen = d.gen; return write(d); };
  const r = await handleHostRevoke(W.req(W.A, { gen: 1 }), W.ctx);
  assert.equal(r.status, 200);
  assert.deepEqual(out(r), { already: false, revoked: true });
  assert.equal(seen, 1, "the request's own generation goes to the store, for the record");
  const W2 = world();
  assert.equal((await handleHostRevoke(W2.req(W2.A, { gen: 2 }), W2.ctx)).status, 200);
  const W3 = world();
  const ahead = await handleHostRevoke(W3.req(W3.A, { gen: 4 }), W3.ctx);
  assert.equal(ahead.status, 409);
  assert.equal(out(ahead).error, "stale_generation");
  assert.equal(W3.st.hosts.get(W3.A.host).revoked, false);
});

test("SEC O1: an older generation is honoured only under the CURRENT pairing's key: the previous pairing's key, after a re-pair, revokes nothing", async () => {
  const W = world();
  const previous = W.A.H;
  // (the host was re-paired under the same id: a new key, the generation moved on)
  const fresh = key();
  W.st.hosts.set(W.A.host, { fleet: W.st.hosts.get(W.A.host).fleet, sign_key: fresh.raw, revoked: false });
  W.st.gens.set(W.A.host, 5);
  for (const gen of [1, 3, 5]) {
    const r = await handleHostRevoke(W.req(W.A, { key: previous, gen }), W.ctx);
    assert.equal(r.status, 401, `previous key at gen ${gen}`);
    assert.equal(out(r).error, "bad_signature");
  }
  assert.equal(W.st.hosts.get(W.A.host).revoked, false, "the new pairing stands");
  assert.deepEqual(W.st.writes, [], "no write at all");
  // (and the current key at an older generation is honoured)
  const r = await handleHostRevoke(W.req({ host: W.A.host, H: fresh }, { gen: 2 }), W.ctx);
  assert.equal(r.status, 200);
  assert.equal(W.st.hosts.get(W.A.host).revoked, true);
});
