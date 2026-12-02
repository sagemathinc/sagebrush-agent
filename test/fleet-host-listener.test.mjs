// The host listener (lib/fleet/host/listener.mjs; fleet reachability r2.2 #3) over real WebSockets on loopback: a
// browser admitted by its signed session record through the channel origin only, its replay refused, its resume
// accepted; a peer host admitted by its certificate in the same fleet, with no Origin; everything else refused before
// any session exists, looking the same (404 before the upgrade, 1008 after it); the pre-auth bounds.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import WebSocket from "ws";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, hostFingerprint, verifyHostCert, canonText, enc } from "../lib/fleet/index.mjs";
import { lockDir } from "../lib/fleet/host/store.mjs";
import { openChannelStore, prologueBytes } from "../lib/fleet/channel/accept.mjs";
import { initiator, x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { openBrowserSession } from "../lib/fleet/core/verify.mjs";
import { BROWSER_PATH, CHANNEL_ORIGINS, PEER_PATH, parseListen, parseOpenQuery, peerPrologue, startListener } from "../lib/fleet/host/listener.mjs";

const AUD = "https://dev.sagebrush.space";
const ORIGIN = CHANNEL_ORIGINS[AUD];
let n = 140;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++));

/** A fleet with a native device, two hosts (each a certificate and an X25519 key), an agent, the host's store. */
async function setup(t, { bounds, devPageOrigins } = {}) {
  const fleet = newId(), agent = newId(), ctx = { aud: AUD, fleet };
  const N = key(), nId = newId(), rec = key();
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const chain = (await apply(null, seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N), ctx)).state;
  const mkHost = async (aud = AUD, fl = fleet, ch = chain) => {
    const host = newId(), H = key(), encKey = x25519Generate();
    const fp = await hostFingerprint(host, H.raw, encKey.raw);
    const bytes = seal("sb.host-cert.v1", sN, { fleet: fl, aud, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "box", at_ms: 1 }, N);
    return { host, encKey, bytes, cert: await verifyHostCert(bytes, { aud, fleet: fl, chain: ch }) };
  };
  const me = await mkHost(), other = await mkHost();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-"));
  const lock = await lockDir(dir);
  const store = openChannelStore(dir, lock);
  const sessions = [], events = [];
  const revoked = new Set();
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: me.host, aud: AUD, fleet }, encKey: me.encKey, cert: me.cert, chain: () => chain, store,
    live: () => {}, peerLive: (c) => { if (revoked.has(c.body.host)) throw Object.assign(new Error("revoked"), { code: "revoked" }); },
    recheckRecord: (x) => openBrowserSession(x.recordBytes, x.suite, { aud: AUD, fleet, chain, now: Date.now() }),
    onSession: (s) => sessions.push(s), log: (e) => events.push(e), ...(bounds ? { bounds } : {}), ...(devPageOrigins ? { devPageOrigins } : {}) });
  t.after(async () => { await L.close(); await lock.release(); rmSync(dir, { recursive: true, force: true }); });
  const port = L.addresses()[0].port;
  let gen = 1;
  return {
    fleet, agent, chain, me, other, store, sessions, events, revoked, L, port, sN, N, mkHost,
    session(extra = {}) {
      const app = x25519Generate();
      const now = Date.now();
      const body = { fleet, aud: AUD, at_ms: now - 1000, not_before_ms: now - 1000, not_after_ms: now + 3_600_000, session: newId(), host: me.host, agent,
        browser_gen: gen++, host_gen: 3, chain_seq: 0, app_session_pub: b64(app.raw), account_origins_manifest_sha256: b64(new Uint8Array(32).fill(1)),
        exceptions_sha256: b64(new Uint8Array(32).fill(2)), ...extra };
      return { app, body, record: seal("sb.browser-session.v1", sN, body, N) };
    },
  };
}

const query = (s, sess, resume_n = 0, suite = "chachapoly") => new URLSearchParams({ fleet: s.fleet, aud: AUD, session: sess.body.session, host: s.me.host, agent: s.agent,
  browser_gen: String(sess.body.browser_gen), host_gen: String(sess.body.host_gen), resume_n: String(resume_n), suite }).toString();

/** Open a ws; resolves { ws, status } once open, or { status } on an HTTP refusal. */
function open(port, path, headers = {}) {
  return new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}${path}`, { headers, perMessageDeflate: false });
    ws.once("open", () => resolve({ ws, status: 101 }));
    ws.once("unexpected-response", (_req, res) => resolve({ status: res.statusCode }));
    ws.once("error", () => resolve({ status: 0 }));
  });
}
const next = (ws) => new Promise((resolve) => { ws.once("message", (d) => resolve(new Uint8Array(d))); ws.once("close", (code) => resolve({ closed: code })); });

/** A browser's whole open: message 1 with the record, message 2 read. Resolves { ws, i2 } or { closed }. */
async function browserOpen(s, sess, { resume_n = 0, origin = ORIGIN, suite = "chachapoly" } = {}) {
  const p = { fleet: s.fleet, aud: AUD, session: sess.body.session, host: s.me.host, agent: s.agent, browser_gen: sess.body.browser_gen, host_gen: sess.body.host_gen, resume_n };
  const o = await open(s.port, `${BROWSER_PATH}?${query(s, sess, resume_n, suite)}`, origin ? { origin } : {});
  if (o.status !== 101) return { status: o.status };
  const I = initiator({ s: sess.app, rs: s.me.encKey.raw, prologue: prologueBytes(p), suite });
  o.ws.send(I.writeMessage1(sess.record));
  const m2 = await next(o.ws);
  if (m2.closed) return { closed: m2.closed };
  return { ws: o.ws, i2: I.readMessage2(m2) };
}

test("a browser through the channel origin: admitted by its signed record, message 2 carries the committed values, and the transport carries frames both ways", async (t) => {
  const s = await setup(t);
  const sess = s.session();
  const r = await browserOpen(s, sess);
  assert.ok(r.ws, JSON.stringify(r));
  assert.deepEqual(JSON.parse(new TextDecoder().decode(r.i2.payload)), { browser_gen: sess.body.browser_gen, host_gen: 3, resume_n: 0 });
  assert.equal(s.sessions.length, 1);
  const hs = s.sessions[0];
  assert.deepEqual([hs.kind, hs.record.agent], ["browser", s.agent]);
  // a frame from the browser, decrypted by the host's session; one back
  const got = new Promise((resolve) => hs.deliver((ct) => resolve(hs.cipher.receive.decrypt(new Uint8Array(0), ct))));
  r.ws.send(r.i2.send.encrypt(new Uint8Array(0), enc("hello host")));
  assert.equal(new TextDecoder().decode(await got), "hello host");
  hs.sink.write(hs.cipher.send.encrypt(new Uint8Array(0), enc("hello browser")), () => {});
  assert.equal(new TextDecoder().decode(r.i2.receive.decrypt(new Uint8Array(0), await next(r.ws))), "hello browser");
  r.ws.close();
});

test("the same session opened again gets the one authenticated resume_n answer and no session; an older session is refused (browser_gen stale); its resume at resume_n 1 is admitted", async (t) => {
  const s = await setup(t);
  const sess = s.session();
  const a = await browserOpen(s, sess);
  assert.ok(a.ws);
  // (the same live record at resume_n 0 again: accept.mjs (7)'s one authenticated answer, naming the stored counter,
  //  then the close; no session, nothing committed. An attacker replaying message 1 can't read it: it has no app key)
  const b = await browserOpen(s, sess);
  assert.deepEqual(JSON.parse(new TextDecoder().decode(b.i2.payload)), { refused: "resume_n", host_gen: 3, browser_gen: sess.body.browser_gen, resume_n: 0 });
  assert.deepEqual(await next(b.ws), { closed: 1008 });
  assert.equal(s.sessions.length, 1);
  // a fresh open of an OLDER session (a lower browser_gen) is refused silently: browser_gen stale
  const older = s.session({ browser_gen: 0 });
  assert.deepEqual(await browserOpen(s, older), { closed: 1008 });
  const c = await browserOpen(s, sess, { resume_n: 1 });
  assert.ok(c.ws, "the resume");
  assert.equal(s.sessions.length, 2);
  a.ws.close(); c.ws.close();
});

test("refused before the upgrade, all alike (404): another or no Origin on the browser path, an Origin on the peer path, another path, a query that isn't the nine fields, a plain request", async (t) => {
  const s = await setup(t);
  const sess = s.session();
  const q = query(s, sess);
  for (const [what, path, headers] of [
    ["no Origin", `${BROWSER_PATH}?${q}`, {}],
    ["the app origin", `${BROWSER_PATH}?${q}`, { origin: "https://dev.sagebrush.space" }],
    ["the PROD channel origin on DEV", `${BROWSER_PATH}?${q}`, { origin: CHANNEL_ORIGINS["https://sagebrush.space"] }],
    ["an Origin on the peer path", PEER_PATH, { origin: ORIGIN }],
    ["another path", "/fleet/v1/other", { origin: ORIGIN }],
    ["an extra field", `${BROWSER_PATH}?${q}&x=1`, { origin: ORIGIN }],
    ["a bad suite", `${BROWSER_PATH}?${q.replace("suite=chachapoly", "suite=none")}`, { origin: ORIGIN }],
    ["a query on the peer path", `${PEER_PATH}?a=1`, {}],
  ]) assert.equal((await open(s.port, path, headers)).status, 404, what);
  const res = await fetch(`http://127.0.0.1:${s.port}${BROWSER_PATH}`);
  assert.equal(res.status, 404, "a plain request");
  assert.equal(s.sessions.length, 0);
});

test("a peer host of the same fleet: admitted by its certificate (no Origin); one of another fleet, one claiming this host, one whose Noise key isn't its certificate's, a revoked one, or a stale clock: refused, 1008", async (t) => {
  const s = await setup(t);
  const dial = async (from, { encKey = from.encKey, certBytes = from.bytes, at = Date.now(), to = s.me.host } = {}) => {
    const o = await open(s.port, PEER_PATH);
    assert.equal(o.status, 101);
    const I = initiator({ s: encKey, rs: s.me.encKey.raw, prologue: peerPrologue({ fleet: s.fleet, aud: AUD, to }) });
    o.ws.send(I.writeMessage1(enc(canonText({ cert: b64(certBytes), at_ms: at }))));
    const m2 = await next(o.ws);
    if (m2.closed) return { closed: m2.closed };
    const i2 = I.readMessage2(m2);
    o.ws.close();
    return { payload: JSON.parse(new TextDecoder().decode(i2.payload)) };
  };
  assert.deepEqual(await dial(s.other), { payload: { host: s.me.host } });
  assert.equal(s.sessions.at(-1).kind, "peer");
  assert.equal(s.sessions.at(-1).peer.body.host, s.other.host);
  const n0 = s.sessions.length;
  const otherFleetChain = s.chain; // (a cert sealed for another fleet id doesn't verify against this chain)
  const foreign = await s.mkHost(AUD, newId(), otherFleetChain).catch(() => null);
  if (foreign) assert.deepEqual(await dial(foreign), { closed: 1008 }, "another fleet");
  assert.deepEqual(await dial(s.me), { closed: 1008 }, "claiming this host");
  assert.deepEqual(await dial(s.other, { encKey: x25519Generate() }), { closed: 1008 }, "a Noise key that isn't the certificate's");
  assert.deepEqual(await dial(s.other, { at: Date.now() - 10 * 60_000 }), { closed: 1008 }, "a stale clock");
  assert.deepEqual(await dial(s.other, { to: s.other.host }), { closed: 1008 }, "a prologue for another host");
  s.revoked.add(s.other.host);
  assert.deepEqual(await dial(s.other), { closed: 1008 }, "revoked");
  assert.equal(s.sessions.length, n0, "no session from any refusal");
});

test("the pre-auth bounds: past `pending` handshakes in flight the next open is refused; a handshake without message 1 within handshakeMs is closed (1008); a text message 1 is refused", async (t) => {
  const s = await setup(t, { bounds: { pending: 2, handshakeMs: 300 } });
  const sess = s.session();
  const path = `${BROWSER_PATH}?${query(s, sess)}`;
  const a = await open(s.port, path, { origin: ORIGIN });
  const b = await open(s.port, path, { origin: ORIGIN });
  assert.deepEqual([a.status, b.status], [101, 101]);
  const [ea, eb] = [next(a.ws), next(b.ws)]; // (both listened for now: they time out together)
  assert.equal((await open(s.port, path, { origin: ORIGIN })).status, 404, "the third, past the bound");
  assert.deepEqual(await ea, { closed: 1008 }, "the handshake deadline");
  await eb;
  const c = await open(s.port, path, { origin: ORIGIN });
  assert.equal(c.status, 101, "room again once they're gone");
  c.ws.send("text");
  assert.deepEqual(await next(c.ws), { closed: 1008 });
});

test("listen: address:port literals only (IPv4, bracketed IPv6), at most 8; the default is loopback 7780; the open's query parser", () => {
  assert.deepEqual(parseListen(), [{ host: "127.0.0.1", port: 7780 }]);
  assert.deepEqual(parseListen(["10.1.2.3:7780", "[::1]:9"]), [{ host: "10.1.2.3", port: 7780 }, { host: "::1", port: 9 }]);
  for (const bad of [["localhost:7780"], ["10.1.2.3"], ["10.1.2.3:0"], ["10.1.2.3:70000"], ["[zz]:1"], new Array(9).fill("127.0.0.1:1"), "127.0.0.1:1"]) {
    assert.throws(() => parseListen(bad), (e) => e.code === "bad_form", JSON.stringify(bad));
  }
  assert.throws(() => parseOpenQuery("a=1"), (e) => e.code === "bad_form");
});

test("freshness: a handshake re-reads first and is refused when the heads aren't fresh; a live session is closed (4001) on revocation or when the heads go stale", async (t) => {
  const { Freshness } = await import("../lib/fleet/host/freshness.mjs");
  let chainStatus = "current", clock = Date.now();
  const fr = new Freshness({ readChain: async () => ({ status: chainStatus }), now: () => clock });
  // (a setup with this freshness: the same fixture, its listener restarted with it)
  const s = await setup(t);
  await s.L.close();
  const revokedAgents = new Set();
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: s.me.host, aud: AUD, fleet: s.fleet }, encKey: s.me.encKey, cert: s.me.cert,
    chain: () => s.chain, store: s.store, live: (r) => { if (revokedAgents.has(r.agent)) throw Object.assign(new Error("revoked"), { code: "revoked" }); },
    recheckRecord: (x) => openBrowserSession(x.recordBytes, x.suite, { aud: AUD, fleet: s.fleet, chain: s.chain, now: Date.now() }),
    peerLive: () => {}, onSession: (x) => s.sessions.push(x), freshness: fr, intervalMs: 3_600_000 });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  chainStatus = "failed";
  assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, "not fresh: refused");
  chainStatus = "current";
  const a = await browserOpen(s, s.session());
  assert.ok(a.ws, "fresh: admitted");
  const closedA = next(a.ws);
  revokedAgents.add(s.agent);
  await L.recheck();
  assert.deepEqual(await closedA, { closed: 4001 }, "revoked: closed");
  revokedAgents.clear();
  const b = await browserOpen(s, s.session());
  assert.ok(b.ws);
  const closedB = next(b.ws);
  chainStatus = "failed";
  clock += 6 * 60_000; // (the last good read is now older than 5 minutes, and the re-read fails)
  await L.recheck();
  assert.deepEqual(await closedB, { closed: 4001 }, "stale: closed");
});

test("a browser whose record is revoked in the await gap before publication is not published: its live rule is checked again after the last await, synchronously with publication", async (t) => {
  const s = await setup(t);
  await s.L.close();
  const revokedAgents = new Set();
  let calls = 0;
  const before = s.sessions.length;
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: s.me.host, aud: AUD, fleet: s.fleet }, encKey: s.me.encKey, cert: s.me.cert,
    chain: () => s.chain, store: s.store,
    // (the accept's own checks pass (its first, and its commit-time one) and the commit-time one schedules a revocation
    //  as a microtask: it lands while the accept's awaits resume, after every check of the accept and before
    //  publication, so only the listener's final synchronous check sees it)
    live: (r) => { if (calls++ === 1) queueMicrotask(() => revokedAgents.add(r.agent)); if (revokedAgents.has(r.agent)) throw Object.assign(new Error("revoked"), { code: "revoked" }); },
    recheckRecord: (x) => openBrowserSession(x.recordBytes, x.suite, { aud: AUD, fleet: s.fleet, chain: s.chain, now: Date.now() }),
    peerLive: () => {}, onSession: (x) => s.sessions.push(x), intervalMs: 3_600_000 });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  await browserOpen(s, s.session()).catch(() => {});
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(calls, 3, "checked once more after the accept's two checks");
  assert.equal(s.sessions.length, before, "nothing published");
});

test("a browser whose device is removed by a chain replaced in the await gap before publication is not published: its record is verified again against the chain now, repeating while the chain changes", async (t) => {
  const s = await setup(t);
  await s.L.close();
  const chain0 = s.chain;
  t.after(() => { s.chain = chain0; });
  const revokedIn = new Set();
  // (a re-read as a microtask: it lands while an awaited step resumes, after that step's check)
  const swap = (revoke) => queueMicrotask(() => { const next = { ...s.chain }; if (revoke) revokedIn.add(next); s.chain = next; });
  let lives = 0, rechecks = 0;
  const before = s.sessions.length;
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: s.me.host, aud: AUD, fleet: s.fleet }, encKey: s.me.encKey, cert: s.me.cert,
    chain: () => s.chain, store: s.store,
    // (the accept verifies the record against the chain it began with; its commit-time live check schedules a swap that
    //  still admits the device; the recheck against that chain passes and schedules one that removes it, so only a
    //  recheck repeated until the chain holds still sees it)
    live: () => { if (lives++ === 1) swap(false); },
    recheckRecord: async ({ recordBytes }) => {
      assert.ok(recordBytes instanceof Uint8Array);
      if (rechecks++ === 0) swap(true);
      if (revokedIn.has(s.chain)) throw Object.assign(new Error("device removed"), { code: "device_removed" });
    },
    peerLive: () => {}, onSession: (x) => s.sessions.push(x), intervalMs: 3_600_000 });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  await browserOpen(s, s.session()).catch(() => {});
  await new Promise((r) => setTimeout(r, 150));
  assert.equal(rechecks, 2, "verified again against each new chain");
  assert.equal(s.sessions.length, before, "nothing published");
});

test("the user mode's listener (startHostListener): a browser is admitted only for an agent whose grant entry carries the browser right, at the grant's generation, active on this host; listen [] binds nothing but still dials", async (t) => {
  const { startHostListener, UserAgents } = await import("../lib/fleet/host/user-mode.mjs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-um-"));
  const agents = new UserAgents(join(dir, "run"));
  let broker = [];
  const grantBody = () => ({ gen: 3, agents: [{ agent: s.agent, broker }] });
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: grantBody() })), highwater: { gen: 3 } } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store,
    sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  const hub = { handlers: new Set(), sessions: new Set() };
  const events = [];
  const stop = Object.assign(async () => {}, { reread: async () => ({ status: "current" }) }); // (the grant reader: its cycle, current)
  // (listen []: a host that only dials out binds nothing, but has the dial path: hub.peers and hub.dial)
  const D = await startHostListener(x, { s: dir, agents, stop, hub, uid: process.getuid(), out: (e) => events.push(e), listenOverride: [] });
  assert.deepEqual(D.addresses(), [], "listen []: no address bound");
  assert.equal(typeof hub.dial, "function", "listen []: hub.dial all the same");
  assert.ok(hub.peers, "listen []: hub.peers all the same");
  await D.close();
  delete hub.dial;
  const L = await startHostListener(x, { s: dir, agents, stop, hub, uid: process.getuid(), out: (e) => events.push(e), listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  agents.set(s.agent, { active: true });
  assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, "no browser right");
  broker = ["browser"];
  agents.set(s.agent, { active: false });
  assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, "not active");
  agents.set(s.agent, { active: true });
  assert.deepEqual(await browserOpen(s, s.session({ host_gen: 2 })), { closed: 1008 }, "another host_gen");
  const ok = await browserOpen(s, s.session());
  assert.ok(ok.ws, "the browser right, the grant's gen, active: admitted");
  assert.equal(hub.sessions.size, 1);
  ok.ws.close();
  rmSync(dir, { recursive: true, force: true });
});

test("a plain browser's suite (aesgcm, WebCrypto has no ChaCha20-Poly1305): admitted with its record naming aesgcm; a suite the record doesn't name fails message 1", async (t) => {
  const s = await setup(t);
  const sess = s.session({ suite: "aesgcm" });
  const r = await browserOpen(s, sess, { suite: "aesgcm" });
  assert.ok(r.ws, JSON.stringify(r));
  r.ws.close();
  assert.deepEqual(await browserOpen(s, s.session({ suite: "aesgcm" }), { suite: "chachapoly" }), { closed: 1008 });
});

test("the session as the frame layer sees it: the verified signer (device, binding), the record's bytes and suite, resume_n; a removed device closes it at the recheck", async (t) => {
  const s = await setup(t);
  await s.L.close();
  let removed = false;
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: s.me.host, aud: AUD, fleet: s.fleet }, encKey: s.me.encKey, cert: s.me.cert,
    chain: () => s.chain, store: s.store, live: () => {}, peerLive: () => {}, onSession: (x) => s.sessions.push(x), intervalMs: 3_600_000,
    recheckRecord: async (x) => { if (removed) throw Object.assign(new Error("removed"), { code: "device_unknown" }); await openBrowserSession(x.recordBytes, x.suite, { aud: AUD, fleet: s.fleet, chain: s.chain, now: Date.now() }); } });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  const sess = s.session();
  const r = await browserOpen(s, sess);
  assert.ok(r.ws);
  const hs = s.sessions.at(-1);
  assert.deepEqual([hs.signer.binding, typeof hs.signer.device, hs.suite, hs.resume_n], [null, "string", "chachapoly", 0]);
  assert.equal(hs.signer.device, s.sN.id, "the device that signed the record");
  assert.equal(hs.signer.label, "mac", "its name in the chain, for display");
  assert.deepEqual([...hs.recordBytes], [...sess.record]);
  const closed = next(r.ws);
  await L.recheck();
  assert.equal(hs.closed, false, "still valid: open");
  const calls = [];
  hs.onClose(() => calls.push(1));
  hs.onClose(() => calls.push(2));
  removed = true;
  await L.recheck();
  assert.deepEqual(await closed, { closed: 4001 });
  await hs.whenClosed;
  assert.deepEqual(calls, [1, 2], "every close callback, once");
});

/** A promise and its resolve, for holding an awaited step open. */
const held = () => { let resolve; const p = new Promise((r) => { resolve = r; }); return { p, resolve }; };
/** Resolves once the listener has logged an event matching pred. */
const logged = (events, pred) => new Promise((resolve) => { const t = setInterval(() => { if (events.some(pred)) { clearInterval(t); resolve(); } }, 5); });

test("SEC B at b0faba2 (1): a socket that closes while an awaited step is pending (the freshness re-read on the browser path, the peer's live check on the peer path) is never published: no onSession, no live session", async (t) => {
  const s = await setup(t);
  await s.L.close();
  let fresh = held(), entered = held(), peerHold = null, peerEntered = held();
  const freshness = { admit: () => { entered.resolve(); return fresh.p; }, refresh: async () => true, fresh: () => true };
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: s.me.host, aud: AUD, fleet: s.fleet }, encKey: s.me.encKey, cert: s.me.cert,
    chain: () => s.chain, store: s.store, live: () => {}, onSession: (x) => s.sessions.push(x), log: (e) => s.events.push(e), freshness, intervalMs: 3_600_000,
    recheckRecord: (x) => openBrowserSession(x.recordBytes, x.suite, { aud: AUD, fleet: s.fleet, chain: s.chain, now: Date.now() }),
    peerLive: () => { if (!peerHold) return; peerEntered.resolve(); return peerHold.p; } });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  // the browser: message 1 sent, the re-read held, the client gone and its close seen by the listener, then the re-read answers fresh
  const sess = s.session();
  const p = { fleet: s.fleet, aud: AUD, session: sess.body.session, host: s.me.host, agent: s.agent, browser_gen: sess.body.browser_gen, host_gen: sess.body.host_gen, resume_n: 0 };
  const o = await open(s.port, `${BROWSER_PATH}?${query(s, sess)}`, { origin: ORIGIN });
  o.ws.send(initiator({ s: sess.app, rs: s.me.encKey.raw, prologue: prologueBytes(p), suite: "chachapoly" }).writeMessage1(sess.record));
  await entered.p;
  o.ws.terminate();
  await logged(s.events, (e) => e.ended === "browser");
  fresh.resolve(true);
  await logged(s.events, (e) => e.refused === "browser" && e.why === "closed");
  assert.equal(s.sessions.length, 0, "the closed browser candidate never reaches onSession");
  assert.equal(L.sessions().length, 0);
  // the peer: the re-read answers at once; its certificate's live check is held while the client goes
  fresh = { p: Promise.resolve(true) };
  peerHold = held();
  const q = await open(s.port, PEER_PATH);
  q.ws.send(initiator({ s: s.other.encKey, rs: s.me.encKey.raw, prologue: peerPrologue({ fleet: s.fleet, aud: AUD, to: s.me.host }) }).writeMessage1(enc(canonText({ cert: b64(s.other.bytes), at_ms: Date.now() }))));
  await peerEntered.p;
  q.ws.terminate();
  await logged(s.events, (e) => e.ended === "peer");
  peerHold.resolve();
  await logged(s.events, (e) => e.refused === "peer" && e.why === "closed");
  assert.equal(s.sessions.length, 0, "the closed peer candidate never reaches onSession");
  // (and an open one still is admitted: the same steps, nobody leaving)
  peerHold = null;
  const ok = await browserOpen(s, s.session());
  assert.ok(ok.ws);
  assert.equal(s.sessions.length, 1);
  ok.ws.close();
});

test("SEC B at b0faba2 (2): the per-handshake grant reread is the grant reader's own cycle, nudged and awaited: a browser right revoked at the service but still in the local grant is refused at the next handshake; a reread that fails, stops or can't finish refuses (fail closed)", async (t) => {
  const { startHostListener, UserAgents } = await import("../lib/fleet/host/user-mode.mjs");
  const { GrantPoller } = await import("../lib/fleet/host/grant-intake.mjs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-reread-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const agents = new UserAgents(join(dir, "run"));
  agents.set(s.agent, { active: true });
  // (the service's grant and the host's local copy: an intake cycle copies the one into the other)
  let remote = ["browser"], local = ["browser"], cycles = 0, cycle = async () => { cycles++; local = [...remote]; return { status: "applied", gen: 3 }; };
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: 3, agents: [{ agent: s.agent, broker: local }] } })), highwater: { gen: 3 } } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  // (the real poller, its background poll an hour away: only the reread can bring the revocation in)
  const poller = new GrantPoller({ cycle: () => cycle(), stop() {} }, { pollMs: 3_600_000 });
  poller.start({ first: 3_600_000 });
  const stop = Object.assign(async () => { await poller.stop(); }, { nudge: () => poller.nudge(), reread: () => poller.reread() });
  t.after(() => stop());
  const hub = { handlers: new Set(), sessions: new Set() };
  const L = await startHostListener(x, { s: dir, agents, stop, hub, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true, rereadMs: 300 });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  const a = await browserOpen(s, s.session());
  assert.ok(a.ws, "the right, current: admitted");
  assert.equal(cycles, 1, "the handshake ran one grant cycle");
  a.ws.close();
  remote = []; // (revoked at the service; the local grant still carries the right)
  assert.deepEqual(local, ["browser"]);
  assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, "revoked remotely, still cached: the reread brings it in, refused");
  assert.equal(cycles, 2);
  assert.deepEqual(local, []);
  // fail closed: the right back at the service and brought in (admitted, the last good read just now), then a cycle
  // that can't complete: refused however recent that read, the local grant still carrying the right
  remote = ["browser"];
  const back = await browserOpen(s, s.session());
  assert.ok(back.ws, "the right restored: admitted");
  back.ws.close();
  assert.deepEqual(local, ["browser"]);
  const hung = held();
  for (const [what, c] of [
    ["a transport failure", async () => ({ status: "transport", cls: "status_503" })],
    ["a refusal", async () => ({ status: "refused", why: "service" })],
    ["a fault", async () => ({ status: "fault", why: "grant_fork" })],
    ["a cycle that throws (the poller's transport)", async () => { throw new Error("boom"); }],
    ["a cycle that never ends (past rereadMs)", () => hung.p],
  ]) {
    cycle = c;
    assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, what);
  }
  hung.resolve({ status: "current" }); // (the hung cycle let go, so the poller's stop can settle)
  assert.equal(hub.sessions.size, 0, "no session from any of them");
});

test("SEC B at b0faba2 (2): no grant reader at all (stop null) refuses every handshake; a stopped reader's reread resolves stopped, which isn't fresh", async (t) => {
  const { startHostListener, UserAgents } = await import("../lib/fleet/host/user-mode.mjs");
  const { GrantPoller } = await import("../lib/fleet/host/grant-intake.mjs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-noreader-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const agents = new UserAgents(join(dir, "run"));
  agents.set(s.agent, { active: true });
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: 3, agents: [{ agent: s.agent, broker: ["browser"] }] } })), highwater: { gen: 3 } } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  const L = await startHostListener(x, { s: dir, agents, stop: null, hub: { handlers: new Set(), sessions: new Set() }, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, "no grant reader: refused");
  const poller = new GrantPoller({ cycle: async () => ({ status: "current" }), stop() {} }, { pollMs: 3_600_000 });
  poller.start({ first: 3_600_000 });
  await poller.stop();
  assert.deepEqual(await poller.reread(), { status: "stopped" }, "a stopped reader's reread");
});

test("DEV ONLY dev_page_origins: a dev host given a loopback page origin admits a browser from it (and still the channel origin); without it the same Origin is refused before the upgrade", async (t) => {
  const PAGE = "http://127.0.0.1:7783";
  const s = await setup(t, { devPageOrigins: [PAGE] });
  const a = await browserOpen(s, s.session(), { origin: PAGE });
  assert.ok(a.ws, JSON.stringify(a));
  const b = await browserOpen(s, s.session(), { origin: ORIGIN });
  assert.ok(b.ws, "the channel origin as before");
  a.ws.close(); b.ws.close();
  // (another loopback port, or https, is still refused)
  for (const origin of ["http://127.0.0.1:7784", "https://127.0.0.1:7783"]) assert.deepEqual(await browserOpen(s, s.session(), { origin }), { status: 404 }, origin);
  const plain = await setup(t);
  assert.deepEqual(await browserOpen(plain, plain.session(), { origin: PAGE }), { status: 404 }, "off by default");
});

test("DEV ONLY dev_page_origins: only exact loopback http origins, at most 4, and only on the dev audience (refused for PROD, by the parser and by the listener itself)", async () => {
  const { parseDevPageOrigins, startListener } = await import("../lib/fleet/host/listener.mjs");
  assert.deepEqual(parseDevPageOrigins(undefined, AUD), []);
  assert.deepEqual(parseDevPageOrigins(["http://127.0.0.1:7783", "http://localhost:1"], AUD), ["http://127.0.0.1:7783", "http://localhost:1"]);
  for (const bad of ["http://127.0.0.1:80", "http://localhost:80", "https://127.0.0.1:7783", "http://127.0.0.1", "http://127.0.0.2:7783", "http://127.0.0.1:0", "http://127.0.0.1:65536", "http://127.0.0.1:7783/", "http://evil.example:80", "*", 7783]) {
    assert.throws(() => parseDevPageOrigins([bad], AUD), (e) => e.code === "bad_form", String(bad));
  }
  assert.throws(() => parseDevPageOrigins("http://127.0.0.1:7783", AUD), (e) => e.code === "bad_form");
  assert.throws(() => parseDevPageOrigins(Array.from({ length: 5 }, (_, i) => `http://127.0.0.1:${7780 + i}`), AUD), (e) => e.code === "bad_form");
  assert.throws(() => parseDevPageOrigins(["http://127.0.0.1:7783"], "https://sagebrush.space"), (e) => e.code === "bad_form", "PROD");
  await assert.rejects(startListener({ listen: [], self: { host: newId(), aud: "https://sagebrush.space", fleet: newId() }, devPageOrigins: ["http://127.0.0.1:7783"] }), (e) => e.code === "bad_form", "the listener refuses it for PROD too");
  // (no audience at all, with an explicit channel origin: still refused, the dev audience must be named)
  await assert.rejects(startListener({ listen: [], origin: "https://channel-dev.sagebrush.space", self: { host: newId(), fleet: newId() }, devPageOrigins: ["http://127.0.0.1:7783"] }), (e) => e.code === "bad_form", "no audience");
});

test("the listener requires recheckRecord: without it (or with a non-function) it refuses to start, so a browser session can't outlive its device", async () => {
  const self = { host: newId(), aud: "https://dev.sagebrush.space", fleet: newId() };
  for (const recheckRecord of [undefined, null, true, {}]) {
    await assert.rejects(startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self, live: () => {}, peerLive: () => {}, recheckRecord }),
      (e) => e.code === "bad_form" && /recheckRecord/.test(e.message), String(recheckRecord));
  }
});
