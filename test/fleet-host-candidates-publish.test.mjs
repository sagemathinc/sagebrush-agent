// The host's candidates publisher (candidates-publish.mjs), against the fleet service's own PUT handler
// (candidates-service.mjs handleCandidatesPut): a list it puts is one the service stores, its rev keeps rising across
// restarts, and failures retry without ever going quiet.
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpDir } from "./tmp-dirs.mjs";
import { test } from "node:test";
import { b64, newId, keyFromSeed, seal, hostFingerprint, applyChainEntry as apply, verifyHostCert, deriveKeyPair, openHostCandidates } from "../lib/fleet/index.mjs";
import { CHAIN_NONCE_KEEP_MS } from "../lib/fleet/core/chain-service.mjs";
import { handleCandidatesGet, handleCandidatesPut } from "../lib/fleet/core/candidates-service.mjs";
import { CANDIDATES_LIFE_MS } from "../lib/fleet/core/candidates.mjs";
import { REPUBLISH_MS, RETRY_MAX_MS, RETRY_MS, REV_FILE, browserCandidatesOf, candidatesPublisher, readRev } from "../lib/fleet/host/candidates-publish.mjs";

const AUD = "https://dev.sagebrush.space";
const NOW = 1_800_000_000_000;
let n = 140;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++ & 255));
const WAY_IN = [{ kind: "url", addr: "wss://pod1-7780.proxy.runpod.net" }];

/** A fleet with one device, a certified host in it, and a service whose PUT is the real handler over an in-memory store. */
async function world() {
  const fleet = newId(), N = key(), nId = newId(), rec = key();
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const genesis = seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N);
  const chain = (await apply(null, genesis, { aud: AUD, fleet })).state;
  const host = newId(), H = key(), encKey = await deriveKeyPair(new Uint8Array(32).fill(n++ & 255));
  const fp = await hostFingerprint(host, H.raw, encKey.raw);
  const certBytes = seal("sb.host-cert.v1", sN, { fleet, aud: AUD, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "gpu", at_ms: 1 }, N);
  const cert = await verifyHostCert(certBytes, { aud: AUD, fleet, chain });
  const st = { now: NOW, lists: new Map(), nonces: new Map(), counts: new Map(), puts: 0, fail: null };
  const ctx = {
    aud: AUD, get now() { return st.now; },
    host: async (h) => (h === host ? { fleet, sign_key: H.raw, revoked: false } : null),
    currentGen: async () => 1,
    bucket: async (k, limit) => { const c = (st.counts.get(k) ?? 0) + 1; st.counts.set(k, c); return c <= limit; },
    peek: async (k, limit) => (st.counts.get(k) ?? 0) < limit,
    nonces: { spend: async ({ fleet: f, host: h, nonce: nc, now }) => {
      for (const [k, t] of st.nonces) if (t < now - CHAIN_NONCE_KEEP_MS) st.nonces.delete(k);
      const k = `${f}/${h}/${nc}`; if (st.nonces.has(k)) return false; st.nonces.set(k, now); return true;
    } },
    hostCert: async () => certBytes,
    chain: async () => chain,
    candidates: {
      get: async (f, h) => st.lists.get(`${f}/${h}`) ?? null,
      put: async ({ fleet: f, host: h, cert: c, rev, bytes, not_after_ms }) => {
        const k = `${f}/${h}`, cur = st.lists.get(k);
        if (cur && cur.cert === c && cur.rev >= rev) return "stale";
        st.lists.set(k, { cert: c, rev, bytes, not_after_ms });
        return "written";
      },
    },
  };
  // (the service as fetch sees it: the handler's answer as a Response)
  const fetch = async (url, init) => {
    st.puts++;
    if (st.fail) return st.fail();
    const u = new URL(url);
    const handle = init.method === "GET" ? handleCandidatesGet : handleCandidatesPut;
    const r = await handle({ method: init.method, target: u.pathname + u.search, scheme: "https", source: "203.0.113.9",
      header: init.headers["sagebrush-sig"], body: init.body ? new Uint8Array(init.body) : new Uint8Array(0) }, ctx);
    return new Response(r.body?.length ? r.body : null, { status: r.status });
  };
  const s = tmpDir("sb-cand-pub-");
  const timers = [];
  const pub = (over = {}) => candidatesPublisher({
    aud: AUD, origin: AUD, fleet, host, certHash: cert.hash, keys: { sign: H }, gen: () => 1, browser: browserCandidatesOf(WAY_IN), s, fetch,
    now: () => st.now, setTimer: (fn, ms) => { timers.push({ fn, ms }); return timers.length; }, clearTimer: () => {}, ...over,
  });
  const held = () => st.lists.get(`${fleet}/${host}`);
  return { st, s, pub, held, cert, fleet, host, chain, timers };
}

test("a published list is the one the service stores, and it opens as this host's, carrying the way in", async () => {
  const W = await world();
  const r = await W.pub().publish();
  assert.deepEqual(r, { ok: true, rev: NOW });
  const held = W.held();
  assert.equal(held.rev, NOW);
  assert.equal(held.not_after_ms, NOW + CANDIDATES_LIFE_MS);
  const list = await openHostCandidates(held.bytes, { aud: AUD, fleet: W.fleet, cert: W.cert, hostRevoked: () => false, now: NOW, current: null });
  assert.deepEqual(list.browser, [{ audience: "browser", kind: "url", addr: "wss://pod1-7780.proxy.runpod.net", proto: "wss" }]);
  assert.equal(readRev(W.s), NOW, "the rev is kept once the service has it");
});

test("rev only rises: a restart with the clock set back still puts above the last, and the service takes it", async () => {
  const W = await world();
  assert.equal((await W.pub().publish()).ok, true);
  W.st.now = NOW - 3_600_000; // (the clock moved back an hour; a fresh publisher, as after a restart)
  const r = await W.pub().publish();
  assert.deepEqual(r, { ok: true, rev: NOW + 1 });
  assert.equal(W.held().rev, NOW + 1);
  // (a rev file lost or behind the service's: refused once as stale, then the next try goes above it)
  writeFileSync(join(W.s, REV_FILE), "5\n");
  W.st.now = NOW + 10;
  assert.deepEqual(await W.pub().publish(), { ok: true, rev: NOW + 10 });
});

test("no candidates configured: nothing is put; a bad host.json value is refused", async () => {
  const W = await world();
  const p = W.pub({ browser: [] });
  assert.deepEqual(await p.publish(), { ok: false, code: "no_candidates" });
  p.start();
  assert.equal(W.timers.length, 0, "nothing scheduled");
  assert.equal(W.st.puts, 0);
  for (const bad of [null, {}, [{ kind: "url" }], [{ kind: "private", addr: "wss://a.example" }], [{ kind: "url", addr: "https://a.example" }],
    [{ kind: "url", addr: "wss://127.0.0.1" }], [{ kind: "url", addr: "wss://a.example", x: 1 }], [WAY_IN[0], WAY_IN[0]], Array(17).fill(WAY_IN[0])]) {
    assert.throws(() => browserCandidatesOf(bad), undefined, JSON.stringify(bad));
  }
  assert.equal(browserCandidatesOf([{ kind: "tunnel", addr: "wss://words.trycloudflare.com" }])[0].kind, "tunnel");
});

test("the cycle: republish well inside the list's life; a failure retries, doubling to a cap, and says so", async () => {
  const W = await world();
  const said = [];
  const p = W.pub({ say: (x) => said.push(x) });
  p.start();
  assert.equal(W.timers.at(-1).ms, 0);
  await W.timers.at(-1).fn();
  assert.equal(W.timers.at(-1).ms, REPUBLISH_MS);
  assert.ok(REPUBLISH_MS * 2 < CANDIDATES_LIFE_MS, "a failed republish still leaves time before the list runs out");
  W.st.fail = () => new Response(null, { status: 503 });
  const waits = [];
  for (let i = 0; i < 8; i++) { await W.timers.at(-1).fn(); waits.push(W.timers.at(-1).ms); }
  assert.equal(waits[0], RETRY_MS);
  assert.equal(waits[1], RETRY_MS * 2);
  assert.equal(waits.at(-1), RETRY_MAX_MS, "capped, never silent");
  assert.ok(said.length === 8 && said.every((x) => x.warning === "candidates_publish_failed" && x.code === "status_503"), "one warning per failed try");
  W.st.fail = null;
  await W.timers.at(-1).fn();
  assert.equal(W.timers.at(-1).ms, REPUBLISH_MS, "back to the long period after a success");
  await p.stop();
});

test("a lost rev file under a fixed clock behind the service's held rev: one publish learns the held rev and puts just above it", async () => {
  const W = await world();
  W.st.now = NOW + 5_000_000; // (an earlier run, its clock ahead, put a high rev)
  assert.equal((await W.pub().publish()).ok, true);
  const high = W.held().rev;
  writeFileSync(join(W.s, REV_FILE), "1\n"); // (the file lost or reset)
  W.st.now = NOW; // (and this clock is behind the held rev, and stays put)
  const puts = W.st.puts;
  const r = await W.pub().publish();
  assert.deepEqual(r, { ok: true, rev: high + 1 }, "recovered in the same publish, not one rev per retry");
  assert.equal(W.held().rev, high + 1);
  assert.equal(W.st.puts - puts, 3, "a stale put, one read of the held list, then the put above it");
});

test("Codex (#415): a 200 is published only when it is the service's own answer for THIS rev; a redirect or a wrong answer retries", async () => {
  const W = await world();
  const said = [];
  const p = W.pub({ say: (x) => said.push(x) });
  const before = readRev(W.s);
  const html = () => new Response("<html>login</html>", { status: 200, headers: { "content-type": "text/html" } });
  // (a 200 that came by way of a redirect, though its body looks like the service's answer)
  const redirected = () => ({ status: 200, redirected: true, body: null, arrayBuffer: async () => new TextEncoder().encode(`{"rev":${NOW},"stored":"written"}`).buffer });
  const wrongRev = () => new Response(JSON.stringify({ rev: NOW - 1, stored: "written" }), { status: 200 });
  const asRedirect = () => new Response(null, { status: 302, headers: { location: "https://elsewhere.example/" } });
  for (const [fail, code] of [[html, "bad_answer"], [redirected, "status_200"], [wrongRev, "bad_answer"], [asRedirect, "status_302"]]) {
    W.st.fail = fail;
    p.start();
    await W.timers.at(-1).fn();
    assert.equal(said.at(-1)?.code, code, fail.name);
    assert.ok(W.timers.at(-1).ms < REPUBLISH_MS, `${fail.name}: retried soon, not in six hours`);
    assert.equal(readRev(W.s), before, `${fail.name}: no rev recorded as published`);
  }
  let seen = null;
  W.st.fail = null;
  const p2 = W.pub({ fetch: async (url, init) => { seen = init.redirect; return new Response(null, { status: 503 }); } });
  await p2.publish();
  assert.equal(seen, "manual", "redirects are never followed");
});

test("Codex (#415): stop() never waits on the service: a request still out is aborted, and the drain goes on at once", async () => {
  const W = await world();
  let signal = null;
  // (an answer whose body never comes and ignores cancellation)
  const hang = async (url, init) => { signal = init.signal; return { status: 503, redirected: false, body: { getReader: () => ({ read: () => new Promise(() => {}), cancel: async () => {} }) } }; };
  const said = [];
  const p = W.pub({ fetch: hang, say: (x) => said.push(x) });
  p.start();
  const cycle = W.timers.at(-1).fn();
  for (let i = 0; i < 5 && !signal; i++) await new Promise((r) => setImmediate(r));
  assert.ok(signal, "the PUT is out");
  const n = W.timers.length;
  const stopped = await Promise.race([p.stop().then(() => "stopped"), new Promise((r) => setTimeout(() => r("waited"), 200))]);
  assert.equal(stopped, "stopped", "stop() returned without the answer");
  assert.equal(signal.aborted, true, "the request aborted");
  assert.equal(W.timers.length, n, "nothing scheduled after stop");
  assert.deepEqual(said, [], "no failure said for a stop");
  void cycle;
  // (a fetch that rejects once aborted, as fetch does: the cycle ends, and says and schedules nothing)
  const W2 = await world();
  const said2 = [];
  const p2 = W2.pub({ say: (x) => said2.push(x), fetch: (url, init) => new Promise((_, no) => init.signal.addEventListener("abort", () => no(Object.assign(new Error("aborted"), { name: "AbortError" })))) });
  p2.start();
  const c2 = W2.timers.at(-1).fn();
  await new Promise((r) => setImmediate(r));
  const n2 = W2.timers.length;
  await p2.stop();
  await c2;
  assert.deepEqual(said2, [], "an aborted request after stop is no failure");
  assert.equal(W2.timers.length, n2, "and schedules no retry");
});

test("Codex (#415): an answer's body is read to a cap: a padded error is a bare status, not buffered", async () => {
  const W = await world();
  const pad = JSON.stringify({ error: "rate", pad: "x".repeat(128 * 1024) });
  const r = await W.pub({ fetch: async () => new Response(pad, { status: 503 }) }).publish();
  assert.deepEqual(r, { ok: false, code: "status_503" });
  const small = await W.pub({ fetch: async () => new Response(JSON.stringify({ error: "rate" }), { status: 503 }) }).publish();
  assert.deepEqual(small, { ok: false, code: "rate" }, "a small error is still read");
});

// ---- checkBrowserCandidates is exactly the list signer's rule (Codex on the page mirror #6794): what it passes, the
// signer seals; what the signer refuses (bad_form), it refuses first
import { checkBrowserCandidates as cbc } from "../lib/fleet/core/candidates.mjs";
test("checkBrowserCandidates: the signer's own shape (an array of exactly-shaped candidates) before the section rules", () => {
  const good = { audience: "browser", kind: "url", addr: "wss://pod-7780.proxy.runpod.net", proto: "wss" };
  cbc([good]);
  cbc([]);
  const no = (v, why) => assert.throws(() => cbc(v), (e) => e.code === "bad_form", why);
  no("", "an empty string, not an array");
  no({ length: 0 }, "an array-like object");
  no([{ ...good, label: "x" }], "an extra field on a candidate");
  no([{ ...good, proto: undefined }], "a missing field");
  no(Array.from({ length: 17 }, (_, i) => ({ ...good, addr: `wss://p${i}.example.com` })), "17 candidates");
  no([good, good], "an addr twice (the section rule)");
});
