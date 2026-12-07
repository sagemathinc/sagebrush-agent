// The host's self-revoke command (lib/fleet/host/self-revoke.mjs) against the fleet service's own handler
// (core/host-revoke-service.mjs): the host revokes its own pairing, then marks it here; every state answers in one line
// with the documented exit code.
import assert from "node:assert/strict";
import { test } from "node:test";
import { b64, newId, keyFromSeed } from "../lib/fleet/index.mjs";
import { handleHostRevoke } from "../lib/fleet/core/host-revoke-service.mjs";
import { requestRevoke, userRevoke } from "../lib/fleet/host/self-revoke.mjs";

const AUD = "https://dev.sagebrush.space";
const NOW = 1_800_000_000_000;
let n = 70;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++ & 255));

/** A service holding one host's pairing, reached by fetch as the handler's Response. */
function service() {
  const fleet = newId(), host = newId(), H = key();
  const st = { revoked: false, gen: 2, calls: 0, nonces: new Set() };
  const ctx = {
    aud: AUD, now: NOW,
    host: async (h) => (h === host ? { fleet, sign_key: H.raw, revoked: st.revoked } : null),
    currentGen: async () => st.gen,
    bucket: async () => true, peek: async () => true,
    nonces: { spend: async ({ nonce }) => { if (st.nonces.has(nonce)) return false; st.nonces.add(nonce); return true; } },
    revokeHost: async ({ sign_key, gen }) => {
      if (!Buffer.from(sign_key).equals(Buffer.from(H.raw)) || gen !== st.gen) return "stale";
      if (st.revoked) return "already";
      st.revoked = true; return "revoked";
    },
  };
  const fetch = async (url, init) => {
    st.calls++;
    const u = new URL(url);
    const r = await handleHostRevoke({ method: init.method, target: u.pathname + u.search, scheme: "https", source: "203.0.113.5", header: init.headers["sagebrush-sig"], body: init.body }, ctx);
    return new Response(r.body.length ? r.body : null, { status: r.status });
  };
  return { fleet, host, H, st, fetch };
}

test("requestRevoke: the service revokes this host; a second request is already: true", async () => {
  const S = service();
  const o = { origin: AUD, aud: AUD, host: S.host, key: S.H, gen: 2, fetch: S.fetch, now: () => NOW };
  assert.deepEqual(await requestRevoke(o), { ok: true, already: false });
  assert.equal(S.st.revoked, true);
  assert.deepEqual(await requestRevoke(o), { ok: true, already: true });
  assert.deepEqual(await requestRevoke({ ...o, gen: 1 }), { ok: false, code: "stale_generation" });
});

test("requestRevoke: only the service's own direct answer counts; https only; a hung service times out", async () => {
  const S = service();
  const o = { origin: AUD, aud: AUD, host: S.host, key: S.H, gen: 2, now: () => NOW };
  let redirect = null;
  assert.equal((await requestRevoke({ ...o, fetch: async (u, i) => { redirect = i.redirect; return new Response("<html>", { status: 200 }); } })).ok, false, "a 200 that isn't the answer");
  assert.equal(redirect, "manual");
  assert.equal((await requestRevoke({ ...o, fetch: async () => ({ status: 200, redirected: true, arrayBuffer: async () => new TextEncoder().encode('{"already":false,"revoked":true}').buffer }) })).ok, false, "a redirected answer");
  assert.deepEqual(await requestRevoke({ ...o, origin: "http://dev.sagebrush.space", fetch: S.fetch }), { ok: false, code: "bad_origin" });
  const r = await requestRevoke({ ...o, fetch: (u, i) => new Promise((_, no) => i.signal.addEventListener("abort", () => no(Object.assign(new Error("x"), { name: "AbortError" })))), setTimer: (f) => { queueMicrotask(f); return 1; }, clearTimer: () => {} });
  assert.deepEqual(r, { ok: false, code: "timed_out" });
  assert.equal(S.st.calls, 0);
});

/** userRevoke's injected world: a paired identity, its store's generation, the lock, the local mark. */
function cli(over = {}) {
  const S = service();
  const lines = [], marks = [];
  const w = { released: 0, S, lines, marks };
  const o = {
    uid: 1000, paths: {}, out: (l) => lines.push(JSON.parse(l)), now: () => NOW,
    takeOwnership: async () => ({ release: async () => { w.released++; } }),
    classify: async () => ({ state: "PAIRED", pin: { aud: AUD, fleet: S.fleet }, cert: { body: { host: S.host } }, keys: { sign: S.H } }),
    machineId: () => "m", openStore: async () => ({ grants: { highwater: { gen: S.st.gen } }, close: async () => {} }),
    markRevoked: () => marks.push(1), fetch: S.fetch, ...over,
  };
  w.run = () => userRevoke("/tmp/unused", o);
  return w;
}

test("the command: a paired host is revoked at the service, then marked here; exit 0, one line", async () => {
  const w = cli();
  assert.equal(await w.run(), 0);
  assert.deepEqual(w.lines, [{ v: 1, revoked: true, already: false }]);
  assert.deepEqual(w.marks, [1]);
  assert.equal(w.S.st.revoked, true);
  assert.equal(w.released, 1);
});

test("the command: already revoked here, nothing paired, a held state, a refusal, a failed local mark", async () => {
  const r1 = cli({ classify: async () => ({ state: "REVOKED", keys: {} }) });
  assert.equal(await r1.run(), 0);
  assert.deepEqual(r1.lines, [{ v: 1, revoked: true, already: true }]);
  assert.equal(r1.S.st.calls, 0, "no request for a host already marked");
  const r2 = cli({ classify: async () => ({ state: "FRESH", keys: {} }) });
  assert.equal(await r2.run(), 0);
  assert.deepEqual(r2.lines, [{ v: 1, revoked: false, nothing: "fresh" }]);
  const r3 = cli({ takeOwnership: async () => { throw Object.assign(new Error("held"), { code: "in_progress" }); } });
  assert.equal(await r3.run(), 3);
  assert.deepEqual(r3.lines, [{ v: 1, revoke_failed: "locked" }]);
  const r4 = cli({ openStore: async () => ({ grants: { highwater: { gen: 1 } }, close: async () => {} }) });
  assert.equal(await r4.run(), 1);
  assert.deepEqual(r4.lines, [{ v: 1, revoke_failed: "stale_generation" }]);
  assert.deepEqual(r4.marks, [], "not marked when the service didn't confirm");
  const r5 = cli({ markRevoked: () => { throw new Error("disk"); } });
  assert.equal(await r5.run(), 1);
  assert.deepEqual(r5.lines, [{ v: 1, revoked: true, already: false, local: "unmarked" }]);
  // (the rerun, against the same service: it answers already, and the mark is made)
  const rerun = cli({ fetch: r5.S.fetch, classify: async () => ({ state: "PAIRED", pin: { aud: AUD }, cert: { body: { host: r5.S.host } }, keys: { sign: r5.S.H } }),
    openStore: async () => ({ grants: { highwater: { gen: r5.S.st.gen } }, close: async () => {} }) });
  assert.equal(await rerun.run(), 0);
  assert.deepEqual(rerun.lines, [{ v: 1, revoked: true, already: true }]);
  assert.deepEqual(rerun.marks, [1]);
});
