// The host listener (lib/fleet/host/listener.mjs; fleet reachability r2.2 #3) over real WebSockets on loopback: a
// browser admitted by its signed session record through the channel origin only, its replay refused, its resume
// accepted; a peer host admitted by its certificate in the same fleet, with no Origin; everything else refused before
// any session exists, looking the same (404 before the upgrade, 1008 after it); the pre-auth bounds.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import WebSocket from "ws";
import net from "node:net";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, sealAdd, applyChainEntry as apply, hostFingerprint, verifyHostCert, canonText, enc } from "../lib/fleet/index.mjs";
import { lockDir } from "../lib/fleet/host/store.mjs";
import { openChannelStore, prologueBytes } from "../lib/fleet/channel/accept.mjs";
import { initiator, x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { openBrowserSession } from "../lib/fleet/core/verify.mjs";
import { SYNC_MS } from "../lib/fleet/host/chain-sync.mjs";
import { GRANT_REREAD_MS } from "../lib/fleet/host/user-mode.mjs";
import { BOUNDS, BROWSER_ORIGINS, BROWSER_PATH, CHANNEL_ORIGINS, PEER_PATH, parseListen, parseOpenQuery, peerPrologue, startListener } from "../lib/fleet/host/listener.mjs";

const AUD = "https://dev.sagebrush.space";
const ORIGIN = CHANNEL_ORIGINS[AUD];
let n = 140;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++));

/** A fleet with a native device, two hosts (each a certificate and an X25519 key), an agent, the host's store. */
async function setup(t, { bounds, live = () => {}, devPageOrigins, extra = () => ({}), aud: AUDX = AUD } = {}) {
  const AUD = AUDX;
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
  const grantState = { body: null, allow: true };
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: me.host, aud: AUD, fleet }, encKey: me.encKey, cert: me.cert, chain: () => chain, store,
    live: (r, sc) => live(r, sc), currentGrant: () => grantState.body, allowHostScope: () => grantState.allow, peerLive: (c) => { if (revoked.has(c.body.host)) throw Object.assign(new Error("revoked"), { code: "revoked" }); },
    recheckRecord: (x) => openBrowserSession(x.recordBytes, x.suite, { aud: AUD, fleet, chain, now: Date.now() }),
    onSession: (s) => sessions.push(s), log: (e) => events.push(e), ...(bounds ? { bounds } : {}), ...(devPageOrigins ? { devPageOrigins } : {}), ...extra(chain) });
  t.after(async () => { await L.close(); await lock.release(); rmSync(dir, { recursive: true, force: true }); });
  const port = L.addresses()[0].port;
  let gen = 1;
  return {
    fleet, agent, chain, me, other, store, sessions, events, revoked, L, port, sN, N, mkHost, grantState, aud: AUD,
    session(extra = {}) {
      const app = x25519Generate();
      const now = Date.now();
      const body = { fleet, aud: AUD, at_ms: now - 1000, not_before_ms: now - 1000, not_after_ms: now + 3_600_000, session: newId(), host: me.host, agent,
        browser_gen: gen++, host_gen: 3, chain_seq: 0, app_session_pub: b64(app.raw), account_origins_manifest_sha256: b64(new Uint8Array(32).fill(1)),
        exceptions_sha256: b64(new Uint8Array(32).fill(2)), ...extra };
      // (a host-scope record names no agent; its stream's agent field is "@host")
      if (body.scope === "host") delete body.agent;
      return { app, body, key: body.scope === "host" ? "@host" : agent, record: seal("sb.browser-session.v1", sN, body, N) };
    },
  };
}

const query = (s, sess, resume_n = 0, suite = "chachapoly") => new URLSearchParams({ fleet: s.fleet, aud: s.aud ?? AUD, session: sess.body.session, host: s.me.host, agent: sess.key ?? s.agent,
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
/** The socket's next message or its close, or { timeout } after ms: a missed close fails a row, never hangs the file. */
const next = (ws, ms = 15_000) => new Promise((resolve) => {
  const t = setTimeout(() => resolve({ timeout: ms }), ms);
  ws.once("message", (d) => { clearTimeout(t); resolve(new Uint8Array(d)); });
  ws.once("close", (code) => { clearTimeout(t); resolve({ closed: code }); });
});

/** A browser's whole open: message 1 with the record, message 2 read. Resolves { ws, i2 } or { closed }. */
async function browserOpen(s, sess, { resume_n = 0, origin = ORIGIN, suite = "chachapoly" } = {}) {
  const p = { fleet: s.fleet, aud: s.aud ?? AUD, session: sess.body.session, host: s.me.host, agent: sess.key ?? s.agent, browser_gen: sess.body.browser_gen, host_gen: sess.body.host_gen, resume_n };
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

test("SEC (Dec 9 DEV allowance): a DEV host admits exactly the channel origin and the site origin, as exact strings; nothing like them", async (t) => {
  const s = await setup(t);
  assert.deepEqual([...BROWSER_ORIGINS["https://dev.sagebrush.space"]], ["https://channel-dev.sagebrush.space", "https://dev.sagebrush.space"]);
  assert.ok(Object.isFrozen(BROWSER_ORIGINS) && Object.isFrozen(BROWSER_ORIGINS["https://dev.sagebrush.space"]), "the lists are frozen");
  // (admitted: the whole open, message 2 read, through each of the two)
  for (const origin of ["https://channel-dev.sagebrush.space", "https://dev.sagebrush.space"]) {
    const b = await browserOpen(s, s.session(), { origin });
    assert.ok(b.ws && b.i2, `${origin}: admitted`);
    b.ws.close();
  }
  const q = query(s, s.session());
  for (const [what, headers] of [
    ["a subdomain of the site", { origin: "https://evil.dev.sagebrush.space" }],
    ["the site as a prefix", { origin: "https://dev.sagebrush.space.evil.test" }],
    ["http", { origin: "http://dev.sagebrush.space" }],
    ["a trailing slash", { origin: "https://dev.sagebrush.space/" }],
    ["another case", { origin: "https://DEV.sagebrush.space" }],
    ["an explicit port", { origin: "https://dev.sagebrush.space:443" }],
    ['"null"', { origin: "null" }],
    ["no Origin", {}],
    ["the PROD site", { origin: "https://sagebrush.space" }],
    ["the PROD channel origin", { origin: "https://channel.sagebrush.space" }],
  ]) assert.equal((await open(s.port, `${BROWSER_PATH}?${q}`, headers)).status, 404, what);
});

test("SEC (Dec 9): a PROD host admits only the PROD channel origin: not the PROD site, not DEV's site or channel origin", async (t) => {
  const s = await setup(t, { aud: "https://sagebrush.space" });
  assert.deepEqual([...BROWSER_ORIGINS["https://sagebrush.space"]], ["https://channel.sagebrush.space"]);
  const b = await browserOpen(s, s.session(), { origin: "https://channel.sagebrush.space" });
  assert.ok(b.ws && b.i2, "the PROD channel origin: admitted (the control)");
  b.ws.close();
  const q = query(s, s.session());
  for (const origin of ["https://sagebrush.space", "https://dev.sagebrush.space", "https://channel-dev.sagebrush.space", "null"])
    assert.equal((await open(s.port, `${BROWSER_PATH}?${q}`, { origin })).status, 404, origin);
  // (dev_page_origins stays DEV only: a PROD host refuses to start with one)
  await assert.rejects(setup(t, { aud: "https://sagebrush.space", devPageOrigins: ["http://127.0.0.1:5173"] }), /dev_page_origins|bad_form/);
});

test("refused before the upgrade, all alike (404): another or no Origin on the browser path, an Origin on the peer path, another path, a query that isn't the nine fields, a plain request", async (t) => {
  const s = await setup(t);
  const sess = s.session();
  const q = query(s, sess);
  for (const [what, path, headers] of [
    ["no Origin", `${BROWSER_PATH}?${q}`, {}],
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

test("the pre-auth bounds: past `pending` handshakes in flight, the oldest that hasn't sent message 1 is closed (1008) to make room; a handshake without message 1 within handshakeMs is closed (1008); a text message 1 is refused", async (t) => {
  const s = await setup(t, { bounds: { pending: 2, handshakeMs: 300 } });
  const sess = s.session();
  const path = `${BROWSER_PATH}?${query(s, sess)}`;
  const a = await open(s.port, path, { origin: ORIGIN });
  const ea = next(a.ws);
  const b = await open(s.port, path, { origin: ORIGIN });
  assert.deepEqual([a.status, b.status], [101, 101]);
  const eb = next(b.ws);
  const c = await open(s.port, path, { origin: ORIGIN });
  assert.equal(c.status, 101, "the third, past the bound, is let in");
  const ec = next(c.ws); // (listened for at once: c's own deadline is nearly as old as b's)
  c.ws.send("text");
  assert.deepEqual(await ea, { closed: 1008 }, "the oldest idle one was evicted for it");
  assert.deepEqual(await eb, { closed: 1008 }, "the handshake deadline");
  assert.deepEqual(await ec, { closed: 1008 }, "a text message 1 is refused");
  assert.ok(s.events.some((e) => e.why === "evicted"), "the eviction is logged");
});

test("Codex r1 3 (pre-auth): at capacity, an upgrade the WebSocket server rejects (a bad Sec-WebSocket-Key) evicts no one; a valid open still evicts the oldest", async (t) => {
  const s = await setup(t, { bounds: { pending: 2, handshakeMs: 3000 } });
  const path = `${BROWSER_PATH}?${query(s, s.session())}`;
  const a = await open(s.port, path, { origin: ORIGIN }), b = await open(s.port, path, { origin: ORIGIN });
  const [ea, eb] = [next(a.ws, 4000), next(b.ws, 4000)];
  const status = await new Promise((resolve) => {
    const c = net.connect(s.port, "127.0.0.1", () => c.write(`GET ${path} HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: ${ORIGIN}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: not-a-key\r\n\r\n`));
    let buf = "";
    c.on("data", (d) => { buf += d; });
    c.on("close", () => resolve(Number(/^HTTP\/1\.1 (\d+)/.exec(buf)?.[1] ?? 0)));
    c.on("error", () => resolve(0));
  });
  assert.equal(status, 400, "the WebSocket server's own refusal");
  const early = await Promise.race([ea.then(() => "a closed"), eb.then(() => "b closed"), new Promise((r) => setTimeout(() => r("none"), 300))]);
  assert.equal(early, "none", "no incumbent was evicted for it");
  const c = await open(s.port, path, { origin: ORIGIN });
  assert.equal(c.status, 101, "a valid open still gets in");
  assert.deepEqual(await ea, { closed: 1008 }, "by evicting the oldest");
  for (const w of [b.ws, c.ws]) w.terminate();
});

test("SEC P1 (pre-auth): the default deadline for message 1 is a few seconds (4 s), not 10", () => {
  assert.equal(BOUNDS.handshakeMs, 4_000);
});

/** A browser's open with a valid message 1 sent and nothing awaited: { ws, closed } (closed: its close code, when it comes). */
async function sendMessage1(s, sess) {
  const p = { fleet: s.fleet, aud: s.aud ?? AUD, session: sess.body.session, host: s.me.host, agent: sess.key ?? s.agent, browser_gen: sess.body.browser_gen, host_gen: sess.body.host_gen, resume_n: 0 };
  const o = await open(s.port, `${BROWSER_PATH}?${query(s, sess, 0, "chachapoly")}`, { origin: ORIGIN });
  if (o.status !== 101) return { status: o.status };
  const closed = next(o.ws);
  o.ws.send(initiator({ s: sess.app, rs: s.me.encKey.raw, prologue: prologueBytes(p), suite: "chachapoly" }).writeMessage1(sess.record));
  return { ws: o.ws, closed };
}

test("SEC P1 (pre-auth): with every place held by valid handshakes in verification (a stalled freshness re-read), the next open is refused, not evicted", async (t) => {
  let hold;
  const held = new Promise((r) => (hold = r));
  const s = await setup(t, { bounds: { pending: 2, handshakeMs: 2000 }, extra: () => ({ freshness: { admit: () => held.then(() => true), fresh: () => true, refresh: async () => true } }) });
  const a = await sendMessage1(s, s.session()), b = await sendMessage1(s, s.session());
  await new Promise((r) => setTimeout(r, 150)); // (both past the local checks, waiting on the re-read)
  assert.equal((await open(s.port, `${BROWSER_PATH}?${query(s, s.session())}`, { origin: ORIGIN })).status, 404, "none idle: refused");
  hold();
  for (const x of [a, b]) x.ws?.terminate();
});

test("SEC P1 (pre-auth, round 1 C1): junk message 1 is refused by the local checks before any freshness re-read: it never calls admit", async (t) => {
  let admits = 0;
  const s = await setup(t, { bounds: { pending: 4, handshakeMs: 2000 }, extra: () => ({ freshness: { admit: async () => { admits++; return true; }, fresh: () => true, refresh: async () => true } }) });
  const path = `${BROWSER_PATH}?${query(s, s.session())}`;
  for (let i = 0; i < 5; i++) {
    const o = await open(s.port, path, { origin: ORIGIN });
    const closed = next(o.ws);
    o.ws.send(new Uint8Array(96).fill(i + 1));
    assert.deepEqual(await closed, { closed: 1008 });
  }
  assert.equal(admits, 0, "junk never reached the re-read");
  const r = await browserOpen(s, s.session());
  assert.ok(r.ws, "an honest one still gets in");
  assert.equal(admits, 1, "and it alone is re-read");
  r.ws.close();
});

test("SEC P1 (pre-auth, round 1 C1): junk message 1 on the peer path is refused by the local checks too, before any freshness re-read", async (t) => {
  let admits = 0;
  const s = await setup(t, { bounds: { pending: 4, handshakeMs: 2000 }, extra: () => ({ freshness: { admit: async () => { admits++; return true; }, fresh: () => true, refresh: async () => true } }) });
  for (let i = 0; i < 3; i++) {
    const o = await open(s.port, PEER_PATH);
    assert.equal(o.status, 101);
    const closed = next(o.ws);
    o.ws.send(new Uint8Array(96).fill(i + 9));
    assert.deepEqual(await closed, { closed: 1008 });
  }
  assert.equal(admits, 0, "junk never reached the re-read");
});

test("SEC P1 (pre-auth, round 1 C1): a handshake that sends a valid message 1 but never gets to message 2 (the re-read stalls) is closed (1008) at verifyMaxMs, and its place freed", async (t) => {
  const s = await setup(t, { bounds: { pending: 1, handshakeMs: 2000, verifyMs: 60_000, verifyMaxMs: 300 }, extra: () => ({ freshness: { admit: () => new Promise(() => {}), fresh: () => true, refresh: async () => true } }) });
  const a = await sendMessage1(s, s.session());
  assert.equal((await open(s.port, `${BROWSER_PATH}?${query(s, s.session())}`, { origin: ORIGIN })).status, 404, "its place held while it verifies");
  const bounded = await Promise.race([a.closed, new Promise((r) => setTimeout(() => r("not closed within 3 s"), 3000))]);
  assert.deepEqual(bounded, { closed: 1008 }, "closed at the deadline");
  const c = await open(s.port, `${BROWSER_PATH}?${query(s, s.session())}`, { origin: ORIGIN });
  assert.equal(c.status, 101, "its place freed");
  c.ws.terminate();
  assert.ok(s.events.some((e) => e.why === "verify_timeout"));
});

/** A setup whose chain the re-read advances: `cur.c` is the host's chain, and admit() moves it to `cur.next` once set. */
async function aheadSetup(t, { bounds, admitHold = null, recheckHold = null, live = () => {} } = {}) {
  const cur = { c: null, next: null };
  const s = await setup(t, { bounds, live: (r, sc) => live(cur, r, sc), extra: (chain) => {
    cur.c = chain;
    return {
      chain: () => cur.c,
      recheckRecord: async (x) => { if (recheckHold) await recheckHold; return openBrowserSession(x.recordBytes, x.suite, { aud: AUD, fleet: cur.c.fleet ?? undefined, chain: cur.c, now: Date.now() }); },
      freshness: { admit: async () => { if (admitHold) await admitHold; if (cur.next) cur.c = cur.next; return true; }, fresh: () => true, refresh: async () => true },
    };
  } });
  // (a second native device, added at seq 1: the host's local chain doesn't have it until the re-read)
  const D = key(), dId = newId();
  const add = sealAdd(s.sN, { fleet: s.fleet, aud: AUD, seq: s.chain.seq + 1, prev: s.chain.head, op: "add", at_ms: Date.now(), auth_time_ms: Date.now(),
    device: { id: dId, alg: "ed25519", key: b64(D.raw), name: "pod", tier: "native" } }, s.N, D);
  cur.next = (await apply(s.chain, add, { aud: AUD, fleet: s.fleet })).state;
  const sD = { kind: "device", id: dId, alg: "ed25519", key: D.key };
  const aheadSession = () => { const x = s.session({ chain_seq: cur.next.seq }); return { ...x, record: seal("sb.browser-session.v1", sD, x.body, D) }; };
  return { s, cur, aheadSession };
}

test("Codex final (2): a record signed at a chain seq past the local head is checked after the re-read, as on main, and admitted when the re-read brings that seq", async (t) => {
  const { s, aheadSession } = await aheadSetup(t);
  const r = await browserOpen(s, aheadSession());
  assert.ok(r.ws, `admitted, not refused before the re-read: ${JSON.stringify(r)}`);
  r.ws.close();
});

test("Codex final (2): such a record stays evictable until the re-read is done: with the bound full, a new open evicts it rather than being refused", async (t) => {
  let release;
  const admitHold = new Promise((r) => (release = r));
  const { s, aheadSession } = await aheadSetup(t, { bounds: { pending: 1, handshakeMs: 2000 }, admitHold });
  t.after(() => release());
  const a = await sendMessage1(s, aheadSession());
  await new Promise((r) => setTimeout(r, 150)); // (past the local checks, waiting on the re-read)
  const c = await open(s.port, `${BROWSER_PATH}?${query(s, s.session())}`, { origin: ORIGIN });
  assert.equal(c.status, 101, "the new open takes the place");
  assert.deepEqual(await a.closed, { closed: 1008 }, "the unverified one is evicted");
  c.ws.terminate();
});

test("Codex final (2): once its re-read has brought the seq, it is being verified like any other and is never evicted: with the bound full, a new open is refused", async (t) => {
  let release;
  const recheckHold = new Promise((r) => (release = r));
  t.after(() => release());
  // (the chain replaced while the record is accepted, so the listener rechecks it against the new one: held there)
  let swapped = false;
  const live = (cur) => { if (!swapped) { swapped = true; cur.c = { ...cur.c }; } };
  const { s, aheadSession } = await aheadSetup(t, { bounds: { pending: 1, handshakeMs: 2000 }, recheckHold, live });
  const a = await sendMessage1(s, aheadSession());
  await new Promise((r) => setTimeout(r, 150)); // (past the re-read, held in the recheck)
  assert.equal((await open(s.port, `${BROWSER_PATH}?${query(s, s.session())}`, { origin: ORIGIN })).status, 404, "refused, not evicting it");
  release();
  const m2 = await a.closed;
  assert.ok(m2 instanceof Uint8Array, `it gets message 2: ${JSON.stringify(m2)}`);
  a.ws.terminate();
});

test("Codex final (3): the hard close comes after two overlapping re-read cycles' own bounds (a chain page and the grant re-read, twice)", () => {
  assert.ok(BOUNDS.verifyMaxMs > 2 * (SYNC_MS + GRANT_REREAD_MS), `${BOUNDS.verifyMaxMs} vs 2 x (${SYNC_MS} + ${GRANT_REREAD_MS})`);
  assert.ok(BOUNDS.verifyMs < BOUNDS.verifyMaxMs);
});

test("Codex final (3): a slow re-read that succeeds after verifyMs still admits when nobody needs its place", async (t) => {
  const s = await setup(t, { bounds: { pending: 2, handshakeMs: 2000, verifyMs: 100, verifyMaxMs: 5000 },
    extra: () => ({ freshness: { admit: () => new Promise((r) => setTimeout(() => r(true), 700)), fresh: () => true, refresh: async () => true } }) });
  const r = await browserOpen(s, s.session());
  assert.ok(r.ws, `admitted after a 700 ms re-read with verifyMs 100: ${JSON.stringify(r)}`);
  r.ws.close();
});

test("Codex final (3): past verifyMs a handshake still waiting on its re-read is evictable: with the bound full, a new open takes its place", async (t) => {
  const s = await setup(t, { bounds: { pending: 1, handshakeMs: 2000, verifyMs: 100, verifyMaxMs: 60_000 },
    extra: () => ({ freshness: { admit: () => new Promise(() => {}), fresh: () => true, refresh: async () => true } }) });
  const a = await sendMessage1(s, s.session());
  await new Promise((r) => setTimeout(r, 300)); // (past verifyMs, still verifying)
  const c = await open(s.port, `${BROWSER_PATH}?${query(s, s.session())}`, { origin: ORIGIN });
  assert.equal(c.status, 101, "the new open takes the place");
  assert.deepEqual(await a.closed, { closed: 1008 }, "the overdue one is evicted");
  c.ws.terminate();
});

test("Codex final (1): a host-scope handshake is decided on the grant the re-read brings, not the cached one (host_engine enabled meanwhile)", async (t) => {
  let flip = null;
  const s = await setup(t, { extra: () => ({ freshness: { admit: async () => { flip?.(); return true; }, fresh: () => true, refresh: async () => true } }) });
  s.grantState.body = { gen: 3 }; // (cached: host_engine absent)
  flip = () => { s.grantState.body = { gen: 4, host_engine: true }; };
  const h = await browserOpen(s, s.session({ mode: "streams", scope: "host" }));
  assert.ok(h.ws, `admitted on the fresh grant: ${JSON.stringify(h)}`);
  h.ws.close();
});

test("Codex final (2): a record signed by a binding that only the re-read brings is checked after it, and admitted", async (t) => {
  const cur = { c: null, next: null };
  const s = await setup(t, { extra: (chain) => { cur.c = chain; return {
    chain: () => cur.c,
    recheckRecord: (x) => openBrowserSession(x.recordBytes, x.suite, { aud: AUD, fleet: cur.c.fleet ?? undefined, chain: cur.c, now: Date.now() }),
    freshness: { admit: async () => { if (cur.next) cur.c = cur.next; return true; }, fresh: () => true, refresh: async () => true },
  }; } });
  const C = key(), bindingId = newId(), now = Date.now();
  const bind = seal("sb.device-chain.v1", s.sN, { fleet: s.fleet, aud: AUD, seq: s.chain.seq + 1, prev: s.chain.head, op: "bind", at_ms: now - 1000, auth_time_ms: now - 1000,
    binding: bindingId, device: s.sN.id, bound: [{ purpose: "channel-sign", alg: "ed25519", key: b64(C.raw) }], not_after_ms: now + 86_400_000, request: b64(new Uint8Array(32).fill(n++)) }, s.N);
  cur.next = (await apply(s.chain, bind, { aud: AUD, fleet: s.fleet })).state;
  const x = s.session();
  const sess = { ...x, record: seal("sb.browser-session.v1", { kind: "bound", id: bindingId, alg: "ed25519", key: C.key }, x.body, C) };
  const r = await browserOpen(s, sess);
  assert.ok(r.ws, `admitted after the re-read brings the binding: ${JSON.stringify(r)}`);
  r.ws.close();
});

test("SEC P1 (pre-auth, round 1 C1): a flood of junk message 1 (with a 2 s freshness re-read for honest ones) never starves an honest handshake: a retry completes in under 15 s", async (t) => {
  const s = await setup(t, { bounds: { pending: 4, handshakeMs: 2000 }, extra: () => ({ freshness: { admit: () => new Promise((r) => setTimeout(() => r(true), 2000)), fresh: () => true, refresh: async () => true } }) });
  const sess = s.session();
  const path = `${BROWSER_PATH}?${query(s, sess)}`;
  let flooding = true, sent = 0;
  const flood = Promise.all(Array.from({ length: 4 }, async () => {
    while (flooding) {
      const o = await open(s.port, path, { origin: ORIGIN });
      if (o.ws) { try { o.ws.send(new Uint8Array(96).fill(7)); sent++; } catch { /* (closed) */ } await next(o.ws); }
      else await new Promise((r) => setTimeout(r, 5));
    }
  }));
  await new Promise((r) => setTimeout(r, 300));
  const t0 = Date.now();
  let got = null;
  while (!got && Date.now() - t0 < 15_000) {
    const r = await browserOpen(s, sess);
    if (r.ws) got = r; else await new Promise((res) => setTimeout(res, 50 + Math.random() * 100));
  }
  flooding = false;
  await flood;
  assert.ok(got, `the honest handshake completed under the junk flood (${sent} junk message 1s)`);
  assert.ok(sent > 20, "the flood really ran");
  got.ws.close();
});

test("SEC P1 (pre-auth): a flood of idle connections never starves an honest handshake: a retry completes in under 15 s while the flood goes on", async (t) => {
  const s = await setup(t, { bounds: { pending: 4, handshakeMs: 2000 } });
  const sess = s.session();
  const path = `${BROWSER_PATH}?${query(s, sess)}`;
  let flooding = true, opened = 0;
  const sockets = [];
  const flood = (async () => {
    while (flooding) {
      const o = await open(s.port, path, { origin: ORIGIN });
      if (o.ws) { sockets.push(o.ws); opened++; }
      await new Promise((r) => setTimeout(r, 5));
    }
  })();
  // (the flood really running before the honest attempts start: more than 20 idle sockets opened, so the bound has been
  //  full and evicting for a while; bounded, so a flood that can't open fails the row rather than hanging it)
  const w0 = Date.now();
  while (opened <= 20 && Date.now() - w0 < 10_000) await new Promise((r) => setTimeout(r, 20));
  assert.ok(opened > 20, `the flood really ran (${opened} opened in 10 s)`);
  const t0 = Date.now();
  let got = null;
  while (!got && Date.now() - t0 < 15_000) {
    const r = await browserOpen(s, sess);
    if (r.ws) got = r; else await new Promise((res) => setTimeout(res, 50 + Math.random() * 100));
  }
  flooding = false;
  await flood;
  for (const w of sockets) w.terminate();
  assert.ok(got, `the honest handshake completed under the flood (${opened} idle sockets opened)`);
  assert.ok(Date.now() - t0 < 15_000);
  got.ws.close();
});

test("SEC P1 (pre-auth): one address's bound evicts that address's own oldest idle connection, never another address's", async (t) => {
  const s = await setup(t, { bounds: { pending: 32, pendingPerSource: 2, handshakeMs: 2000 } });
  const path = `${BROWSER_PATH}?${query(s, s.session())}`;
  const from = (addr) => new Promise((resolve) => {
    const ws = new WebSocket(`ws://127.0.0.1:${s.port}${path}`, { headers: { origin: ORIGIN }, perMessageDeflate: false, localAddress: addr });
    ws.once("open", () => resolve(ws)); ws.once("error", () => resolve(null)); ws.once("unexpected-response", () => resolve(null));
  });
  const other = await from("127.0.0.3");
  const x1 = await from("127.0.0.2"), x2 = await from("127.0.0.2");
  assert.ok(other && x1 && x2, "three idle connections from two addresses");
  const [e1, eo] = [next(x1), next(other)];
  const x3 = await from("127.0.0.2");
  assert.ok(x3, "the third from 127.0.0.2 is let in");
  assert.deepEqual(await e1, { closed: 1008 }, "its own oldest was evicted");
  const otherStill = await Promise.race([eo.then(() => false), new Promise((r) => setTimeout(() => r(true), 300))]);
  assert.ok(otherStill, "the other address's connection was left alone");
  for (const w of [other, x2, x3]) w.terminate();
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
  const sb = s.session();
  const b = await browserOpen(s, sb);
  assert.ok(b.ws);
  const closedB = next(b.ws);
  chainStatus = "failed";
  const hb = s.sessions.at(-1);
  assert.equal(hb.suspended, false, "fresh: not suspended");
  clock += 6 * 60_000; // (the last good read is now older than 5 minutes, and the re-read fails)
  assert.equal(hb.suspended, true, "R3: past the deadline, suspended at once, before any recheck");
  await L.recheck();
  assert.deepEqual(await closedB, { closed: 4001 }, "stale: closed");
  // (R3, SEC's acceptance: coming back needs a normal admission with a fresh read: its resume is refused while stale)
  assert.deepEqual(await browserOpen(s, sb, { resume_n: 1 }), { closed: 1008 }, "stale: the resume refused");
  chainStatus = "current";
  const back = await browserOpen(s, sb, { resume_n: 1 });
  assert.ok(back.ws, "fresh again: readmitted through the full admission");
  assert.equal(s.sessions.at(-1).suspended, false);
  back.ws.close();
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
  const hub = { handlers: new Set(), sessions: new Set(), providers: new Map(), on(fn) { this.handlers.add(fn); return () => this.handlers.delete(fn); } };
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
/** A grant reader whose per-handshake reread (SEC B) finds the grant current: for tests about something else. */
const currentReader = () => Object.assign(async () => {}, { reread: async () => ({ status: "current" }) });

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
  const p = { fleet: s.fleet, aud: s.aud ?? AUD, session: sess.body.session, host: s.me.host, agent: s.agent, browser_gen: sess.body.browser_gen, host_gen: sess.body.host_gen, resume_n: 0 };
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
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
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
  const hub = makeHub();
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
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const { GrantPoller } = await import("../lib/fleet/host/grant-intake.mjs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-noreader-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const agents = new UserAgents(join(dir, "run"));
  agents.set(s.agent, { active: true });
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: 3, agents: [{ agent: s.agent, broker: ["browser"] }] } })), highwater: { gen: 3 } } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  const L = await startHostListener(x, { s: dir, agents, stop: null, hub: makeHub(), uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, "no grant reader: refused");
  const poller = new GrantPoller({ cycle: async () => ({ status: "current" }), stop() {} }, { pollMs: 3_600_000 });
  poller.start({ first: 3_600_000 });
  await poller.stop();
  assert.deepEqual(await poller.reread(), { status: "stopped" }, "a stopped reader's reread");
});

test("SEC (#235 host wiring): a host-scope streams session is admitted only while the current grant says host_engine (and the local switch allows it); the live check branches on scope and never looks up an agent for host scope; host_engine turned off closes the whole host-scope session at the next recheck", async (t) => {
  const seen = [];
  const s = await setup(t, { live: (r, sc) => {
    seen.push(sc.scope);
    if (sc.scope === "host") { assert.equal(r.agent, undefined); return; }
    assert.equal(typeof r.agent, "string", "an agent-scope check looks up a named agent only");
  } });
  const host = () => s.session({ mode: "streams", scope: "host" });
  assert.deepEqual(await browserOpen(s, host()), { closed: 1008 }, "no grant: refused");
  s.grantState.body = { gen: 3 };
  assert.deepEqual(await browserOpen(s, host()), { closed: 1008 }, "host_engine absent: refused");
  s.grantState.body = { gen: 3, host_engine: true };
  s.grantState.allow = false;
  assert.deepEqual(await browserOpen(s, host()), { closed: 1008 }, "the local switch off: refused");
  s.grantState.allow = true;
  const h = await browserOpen(s, host());
  assert.ok(h.ws, "host_engine true: admitted");
  const hs = s.sessions.at(-1);
  assert.deepEqual([hs.mode, hs.scope, hs.key], ["streams", "host", "@host"]);
  assert.ok(seen.length > 0 && seen.every((x) => x === "host"));
  // (an agent-scope session beside it: another key, so neither replaces the other)
  const a = await browserOpen(s, s.session({ mode: "streams", scope: "agent" }));
  assert.ok(a.ws);
  const as = s.sessions.at(-1);
  assert.deepEqual([as.mode, as.scope, as.key, as.slot], ["streams", "agent", s.agent, `${s.agent}#streams`]);
  assert.equal(hs.slot, "@host");
  // (#235's slots: the same agent's drive session beside its streams session; neither replaces the other)
  const d = await browserOpen(s, s.session());
  assert.ok(d.ws);
  assert.equal(s.sessions.at(-1).slot, s.agent, "drive: the bare agent id");
  assert.equal(as.closed, false, "a drive session doesn't replace the agent's streams session");
  assert.equal(hs.closed, false);
  d.ws.close();
  await s.L.recheck();
  assert.equal(hs.closed, false, "host_engine still on: open");
  const closed = next(h.ws);
  s.grantState.body = { gen: 3, host_engine: false };
  await s.L.recheck();
  assert.deepEqual(await closed, { closed: 4001 }, "host_engine off: the host-scope session closed");
  assert.equal(as.closed, false, "the agent-scope session isn't host scope: open");
  a.ws.close();
});

test("one live session per key (#237): a newer fresh session under the same key closes the older socket at once (4009), and a resume replaces the socket it resumes; another key is untouched", async (t) => {
  const s = await setup(t);
  const first = await browserOpen(s, s.session());
  assert.ok(first.ws);
  const firstClosed = next(first.ws);
  const sess2 = s.session();
  const second = await browserOpen(s, sess2);
  assert.ok(second.ws);
  assert.deepEqual(await firstClosed, { closed: 4009 }, "replaced");
  const secondClosed = next(second.ws);
  const resumed = await browserOpen(s, sess2, { resume_n: 1 });
  assert.ok(resumed.ws, "its resume admitted");
  assert.deepEqual(await secondClosed, { closed: 4009 }, "the socket it resumes: replaced");
  assert.ok(s.events.some((e) => e.why === "replaced"));
  resumed.ws.close();
});

test("a session ends at its record's not_after_ms (4001), not only at the next recheck", async (t) => {
  const s = await setup(t);
  const now = Date.now();
  const r = await browserOpen(s, s.session({ not_after_ms: now + 1500 }));
  assert.ok(r.ws);
  const t0 = Date.now();
  assert.deepEqual(await next(r.ws), { closed: 4001 });
  assert.ok(Date.now() - t0 < 5000, "at the window's end");
  assert.ok(s.events.some((e) => e.why === "expired"));
});

test("the recheck ends a session past its record's not_after_ms too (4001), whatever the timer did", async (t) => {
  const s = await setup(t);
  await s.L.close();
  let clock = Date.now();
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self: { host: s.me.host, aud: AUD, fleet: s.fleet }, encKey: s.me.encKey, cert: s.me.cert,
    chain: () => s.chain, store: s.store, live: () => {}, peerLive: () => {}, onSession: (x) => s.sessions.push(x), intervalMs: 3_600_000, now: () => clock,
    recheckRecord: (x) => openBrowserSession(x.recordBytes, x.suite, { aud: AUD, fleet: s.fleet, chain: s.chain, now: clock }) });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  const r = await browserOpen(s, s.session());
  assert.ok(r.ws);
  const closed = next(r.ws);
  await L.recheck();
  assert.equal(s.sessions.at(-1).closed, false, "inside its window: open");
  clock += 2 * 3_600_000; // (past not_after_ms; the timer, set for an hour of real time, hasn't fired)
  await L.recheck();
  assert.deepEqual(await closed, { closed: 4001 });
  assert.equal(s.sessions.at(-1).closeCode, 4001, "the code this end closed it with");
});

test("SEC A's carry (#235 slots): every retire path (revocation, deprovision, removal from the grant, transfer away) clears BOTH <agent> and <agent>#streams and closes the live session in each; another agent's slots stay", async (t) => {
  const { startHostListener, UserAgents, makeHub, userEffects } = await import("../lib/fleet/host/user-mode.mjs");
  const { raiseFence } = await import("../lib/fleet/host/fence.mjs");
  const { readFileSync } = await import("node:fs");
  const s = await setup(t);
  await s.L.close();
  const other = newId();
  for (const path of ["revocation", "deleted", "deprovision", "removed from the grant", "transferred"]) {
    const dir = mkdtempSync(join(tmpdir(), "fleet-listener-retire-"));
    const agents = new UserAgents(join(dir, "run"));
    let granted = [s.agent, other];
    const grantBody = () => ({ gen: 3, agents: granted.map((agent) => ({ agent, broker: ["browser"] })) });
    const reg = new Map(), dpRecords = new Map();
    const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: grantBody() })), highwater: { gen: 3 } },
      deprovision: { ensure: (a) => { const r = { steps_done: [] }; dpRecords.set(a, r); return r; }, markStep: () => {}, record: (a) => dpRecords.get(a) ?? null },
      registry: { agent: (a) => ({ state: reg.get(a) ?? "running" }) } };
    const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store,
      sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
    const hub = makeHub();
    const L = await startHostListener(x, { s: dir, agents, stop: currentReader(), hub, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
    t.after(() => L.close().catch(() => {}));
    s.port = L.addresses()[0].port;
    agents.set(s.agent, { active: true });
    agents.set(other, { active: true });
    const drive = await browserOpen(s, s.session());
    const streams = await browserOpen(s, s.session({ mode: "streams", scope: "agent" }));
    const otherSess = { ...s.session({ agent: other }), key: other };
    const kept = await browserOpen(s, otherSess);
    assert.ok(drive.ws && streams.ws && kept.ws, path);
    const file = join(dir, "channels", "browser-channels.json");
    const slots = () => Object.keys(JSON.parse(readFileSync(file, "utf8")).agents ?? {});
    assert.deepEqual(slots().sort(), [s.agent, `${s.agent}#streams`, other].sort(), `${path}: both slots before`);
    const closed = [next(drive.ws), next(streams.ws)];
    const fx = userEffects({ store, agents, procs: null, turns: null, fenceDir: join(dir, "fence"), s: dir, hub });
    // (each path as the executor leaves the durable state: revoked or deleted in the registry, a deprovision record,
    //  the grant without the agent, the transferred fence; the grant otherwise still at host_gen 3, the agent active)
    if (path === "revocation") { reg.set(s.agent, "revoked"); await fx.brokerRevoke(s.agent); }
    else if (path === "deleted") { reg.set(s.agent, "deleted"); await fx.brokerRevoke(s.agent); }
    else if (path === "deprovision") await fx.deprovision(s.agent); // (its record alone refuses: the registry's "deleted" is checked by the revocation path's twin)
    else if (path === "removed from the grant") { granted = [other]; await hub.grantChanged(); }
    else { raiseFence("transferred", s.agent, { dir: join(dir, "fence") }); await hub.grantChanged(); }
    assert.deepEqual(await Promise.all(closed), [{ closed: 4001 }, { closed: 4001 }], `${path}: no session survives`);
    assert.deepEqual(slots(), [other], `${path}: neither slot remains; the other agent's stays`);
    assert.equal(kept.ws.readyState, 1, `${path}: the other agent's session stays open`);
    // (and it stays retired: with no slot left, admission itself refuses it, drive and streams alike, after the grant change too)
    await hub.grantChanged();
    assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, `${path}: a new drive session refused`);
    assert.deepEqual(await browserOpen(s, s.session({ mode: "streams", scope: "agent" })), { closed: 1008 }, `${path}: a new streams session refused`);
    assert.deepEqual(slots(), [other], `${path}: the refusals wrote nothing`);
    await L.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("SEC HOLD at 03bc1ef: the transferred fence is read strictly; a fence directory that can't be read refuses admission (fails closed), with or without a transferred fence in it", { skip: process.getuid?.() === 0 ? "chmod 000 doesn't stop root" : false }, async (t) => {
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const { chmodSync, mkdirSync, writeFileSync } = await import("node:fs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-fence-"));
  const fence = join(dir, "fence");
  t.after(() => { try { chmodSync(fence, 0o700); } catch { /* (absent) */ } rmSync(dir, { recursive: true, force: true }); });
  const agents = new UserAgents(join(dir, "run"));
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: 3, agents: [{ agent: s.agent, broker: ["browser"] }] } })), highwater: { gen: 3 } },
    registry: { agent: () => ({ state: "running" }) }, deprovision: { record: () => null } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  const L = await startHostListener(x, { s: dir, agents, stop: currentReader(), hub: makeHub(), uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(() => L.close().catch(() => {}));
  s.port = L.addresses()[0].port;
  agents.set(s.agent, { active: true });
  const ok = await browserOpen(s, s.session());
  assert.ok(ok.ws, "no fence directory at all: no fence, admitted");
  ok.ws.close();
  mkdirSync(join(fence, "transferred"), { recursive: true });
  const ok2 = await browserOpen(s, s.session());
  assert.ok(ok2.ws, "a readable fence directory without the agent's fence: admitted");
  ok2.ws.close();
  chmodSync(fence, 0o000);
  assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, "unreadable, no transferred fence in it: refused");
  chmodSync(fence, 0o700);
  writeFileSync(join(fence, "transferred", s.agent), "");
  chmodSync(fence, 0o000);
  assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, "unreadable, with the transferred fence (SEC's repro): refused");
  chmodSync(fence, 0o700);
  assert.deepEqual(await browserOpen(s, s.session()), { closed: 1008 }, "readable, with the transferred fence: refused");
});

/** A close awaited at most ms: a hang fails by name instead of stalling the run. */
const closedWithin = (p, what, ms = 5000) => Promise.race([p, new Promise((_, reject) => setTimeout(() => reject(new Error(`${what}: not closed within ${ms} ms`)), ms).unref?.())]);

/** startHostListener with a mutable grant (body and highwater gen), the user-mode hub and effects. */
async function userHost(t, s, { gen = 3, hostEngine = true, agents: list = [] } = {}) {
  const { startHostListener, UserAgents, makeHub, userEffects } = await import("../lib/fleet/host/user-mode.mjs");
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-uh-"));
  const g = { gen, hostEngine, agents: list };
  const agents = new UserAgents(join(dir, "run"));
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: g.gen, host_engine: g.hostEngine, agents: g.agents.map((agent) => ({ agent, broker: ["browser"] })) } })),
    get highwater() { return { gen: g.gen }; } }, registry: { agent: () => ({ state: "running" }) }, deprovision: { record: () => null } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  const hub = makeHub();
  const L = await startHostListener(x, { s: dir, agents, stop: currentReader(), hub, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(async () => { await L.close().catch(() => {}); rmSync(dir, { recursive: true, force: true }); });
  s.port = L.addresses()[0].port;
  for (const a of list) agents.set(a, { active: true });
  const fx = userEffects({ store, agents, procs: null, turns: null, fenceDir: join(dir, "fence"), s: dir, hub });
  return { dir, g, hub, L, fx, agents };
}

test("TESTS T1: a grant applied with host_engine false (the effects' sendAck, applied(N)) closes the host-scope session at once (4001), with no direct recheck; an onGrant handler sees it closed", async (t) => {
  const s = await setup(t);
  await s.L.close();
  const u = await userHost(t, s);
  const h = await browserOpen(s, s.session({ mode: "streams", scope: "host" }));
  assert.ok(h.ws, "host_engine true: admitted");
  const sess = [...u.hub.sessions].find((x) => x.scope === "host");
  const seen = new Promise((resolve) => u.hub.onGrant(() => resolve(sess.closed)));
  const closed = next(h.ws);
  u.g.hostEngine = false; // (grant N: host_engine off; the listener's minute loop is far away)
  await u.fx.sendAck(4, { ack: "applied" });
  assert.deepEqual(await closedWithin(closed, "the host-scope session"), { closed: 4001 });
  assert.equal(await closedWithin(seen, "the onGrant handler"), true, "the handler runs after the recheck closed it");
});

test("TESTS T2: user-mode live()'s host-scope branch keeps the host_gen check: a host-scope record at an old host_gen is refused at admission, and a live one is closed (4001) at the recheck once the grant moves on", async (t) => {
  const s = await setup(t);
  await s.L.close();
  const u = await userHost(t, s, { gen: 4 });
  assert.deepEqual(await browserOpen(s, s.session({ mode: "streams", scope: "host", host_gen: 3 })), { closed: 1008 }, "host_gen 3 under grant 4: refused");
  const h = await browserOpen(s, s.session({ mode: "streams", scope: "host", host_gen: 4 }));
  assert.ok(h.ws, "the grant's gen, host_engine true: admitted");
  const closed = next(h.ws);
  u.g.gen = 5; // (grant 5, host_engine still true)
  await u.L.recheck();
  assert.deepEqual(await closedWithin(closed, "the host-scope session"), { closed: 4001 });
});

test("host.json unreadable while listening: host scope fails closed (allowHostScope reads false), agent scope is unaffected", { skip: process.getuid?.() === 0 ? "chmod 000 doesn't stop root" : false }, async (t) => {
  const { chmodSync, writeFileSync } = await import("node:fs");
  const s = await setup(t);
  await s.L.close();
  const u = await userHost(t, s, { agents: [s.agent] });
  const hj = join(u.dir, "host.json");
  writeFileSync(hj, JSON.stringify({ allowHostScope: true }), { mode: 0o600 });
  const h = await browserOpen(s, s.session({ mode: "streams", scope: "host" }));
  assert.ok(h.ws, "readable: admitted");
  const closed = next(h.ws);
  chmodSync(hj, 0o000);
  t.after(() => { try { chmodSync(hj, 0o600); } catch { /* (gone) */ } });
  assert.deepEqual(await browserOpen(s, s.session({ mode: "streams", scope: "host" })), { closed: 1008 }, "unreadable: refused");
  await u.L.recheck();
  assert.deepEqual(await closedWithin(closed, "the host-scope session"), { closed: 4001 }, "and the live one closed at the recheck");
  const a = await browserOpen(s, s.session());
  assert.ok(a.ws, "agent scope doesn't read the switch");
  a.ws.close();
});

test("the sweep at the listener's start: a slot left by an agent retired while the listener was down is cleared before anything is admitted", async (t) => {
  const { lockDir: lk } = await import("../lib/fleet/host/store.mjs");
  const { readFileSync, mkdirSync } = await import("node:fs");
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-sweep-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const gone = newId();
  // (a slot for `gone`, written while no listener runs: the store as a past session left it)
  const cdir = join(dir, "channels");
  mkdirSync(cdir, { recursive: true, mode: 0o700 });
  const lock = await lk(cdir);
  const st = openChannelStore(cdir, lock);
  st.commit((x) => { x.agents[gone] = { high: 1, live: null }; x.agents[`${gone}#streams`] = { high: 1, live: null }; x.agents[s.agent] = { high: 1, live: null }; });
  await lock.release();
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: 3, agents: [{ agent: s.agent, broker: ["browser"] }] } })), highwater: { gen: 3 } },
    registry: { agent: () => ({ state: "running" }) }, deprovision: { record: () => null } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  const L = await startHostListener(x, { s: dir, agents: new UserAgents(join(dir, "run")), stop: currentReader(), hub: makeHub(), uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(() => L.close().catch(() => {}));
  assert.deepEqual(Object.keys(JSON.parse(readFileSync(join(cdir, "browser-channels.json"), "utf8")).agents), [s.agent], "the retired agent's two slots cleared at start; the granted one kept");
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

test("Codex at 02cd069: a channel store that can't be read refuses the start and leaves the lock free, so the repaired store starts in the same process", async (t) => {
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const { STORE_NAME } = await import("../lib/fleet/channel/accept.mjs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-badstore-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const agents = new UserAgents(join(dir, "run"));
  const store = { grants: { currentBytes: () => null, highwater: { gen: 3 } } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  const o = { s: dir, agents, stop: null, hub: makeHub(), uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true };
  mkdirSync(join(dir, "channels"), { recursive: true, mode: 0o700 });
  writeFileSync(join(dir, "channels", STORE_NAME), "{ not json", { mode: 0o600 });
  await assert.rejects(startHostListener(x, o), (e) => e?.code === "bad_form", "the unreadable store");
  rmSync(join(dir, "channels", STORE_NAME));
  const L = await startHostListener(x, { ...o, hub: makeHub() });
  t.after(() => L.close());
  assert.ok(L.addresses().length, "the retry listens");
});

test("SEC B at bc68bb6: host scope turned off (the local switch, or the grant's host_engine) while a host-scope handshake awaits is refused before message 2, and nothing is published", async (t) => {
  let s, flip = null;
  s = await setup(t, { live: (r, sc) => { if (sc.scope === "host" && flip) { flip(); flip = null; } } });
  const host = () => s.session({ mode: "streams", scope: "host" });
  for (const [what, off, on] of [
    ["the local switch", () => { s.grantState.allow = false; }, () => { s.grantState.allow = true; s.grantState.body = { gen: 3, host_engine: true }; }],
    ["the grant's host_engine", () => { s.grantState.body = { gen: 3 }; }, () => { s.grantState.body = { gen: 3, host_engine: true }; }],
  ]) {
    on();
    const n = s.sessions.length;
    flip = off; // (inside acceptMessage1, after it sampled the grant and the switch)
    assert.deepEqual(await browserOpen(s, host()), { closed: 1008 }, `${what} off in the await gap: refused`);
    assert.equal(s.sessions.length, n, `${what}: nothing published`);
    on();
    assert.ok((await browserOpen(s, host())).ws, `${what} on: admitted (the control)`);
  }
});

test("Codex at aad2fc6: a handshake that commits, then waits (its recheck) while a newer session of the same slot commits and goes live, is refused (1008) and never displaces the newer one", async (t) => {
  // (the chain object changes once gen 1 has committed, so its recheck runs, and that recheck waits on a gate)
  let gate = null, chainNow = null, flip = false;
  const s = await setup(t, { extra: (chain) => { chainNow = chain; return {
    chain: () => (flip ? { ...chainNow } : chainNow),
    recheckRecord: async () => { if (gate) { const g = gate; gate = null; await g.p; } },
  }; }, live: () => { if (holdNext) { holdNext = false; flip = true; } } });
  let holdNext = false;
  const g = {}; g.p = new Promise((r) => { g.release = r; });
  holdNext = true; gate = g;
  const s1 = s.session({ mode: "streams", scope: "agent", browser_gen: 10 });
  const first = browserOpen(s, s1);
  for (let i = 0; gate && i < 500; i++) await new Promise((r) => setTimeout(r, 10)); // (until gen 10 has committed and waits in its recheck)
  assert.equal(gate, null, "gen 10 reached its recheck");
  flip = false;
  const s2 = s.session({ mode: "streams", scope: "agent", browser_gen: 11 });
  const second = await browserOpen(s, s2);
  assert.ok(second.ws, "gen 11 admitted");
  g.release();
  const f1 = await first;
  assert.deepEqual(f1, { closed: 1008 }, "gen 10: refused, no message 2");
  assert.equal(s.sessions.length, 1, "only gen 11 published");
  assert.equal(s.sessions[0].record.browser_gen, 11);
  assert.equal(s.sessions[0].closed, false, "gen 11 still live");
});

test("Codex at aad2fc6: a startup sweep that fails (the store's write faults) refuses the start and releases the listener and the lock; repaired, the same process starts", async (t) => {
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const { STORE_NAME } = await import("../lib/fleet/channel/accept.mjs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-sweepfault-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const chDir = join(dir, "channels");
  mkdirSync(chDir, { recursive: true, mode: 0o700 });
  { // (a slot for an agent the grant no longer has: the startup sweep must retire it, a write)
    const l = await lockDir(chDir), st = openChannelStore(chDir, l);
    st.commit((x) => { x.agents[s.agent] = { high: 1, live: null }; });
    await l.release();
  }
  const blocker = join(chDir, `.${STORE_NAME}.${process.pid}.tmp`);
  mkdirSync(blocker); // (the store's temp path is a directory: the sweep's write fails EISDIR)
  const agents = new UserAgents(join(dir, "run"));
  const store = { grants: { currentBytes: () => null, highwater: { gen: 3 } } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  const o = { s: dir, agents, stop: null, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true };
  await assert.rejects(startHostListener(x, { ...o, hub: makeHub() }), (e) => e?.code === "EISDIR", "the sweep's fault");
  rmSync(blocker, { recursive: true });
  const L = await startHostListener(x, { ...o, hub: makeHub() });
  t.after(() => L.close());
  assert.ok(L.addresses().length, "the retry listens: the lock was released");
});

test("TESTS at 017a47e: user mode's hub.recheckOne (what an engine open asks) re-verifies the session against the chain NOW: true for a live device, false (ownerLive cleared) once the chain no longer has the signer", async (t) => {
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-recheckone-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const agents = new UserAgents(join(dir, "run"));
  agents.set(s.agent, { active: true });
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: 3, agents: [{ agent: s.agent, broker: ["browser"] }] } })), highwater: { gen: 3 } } };
  // (the chain the host reads now: first the fixture's; then one of the same fleet whose only device is another one)
  let chainNow = s.chain;
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => chainNow, sync: async () => ({ status: "current" }) } };
  const hub = makeHub();
  const stop = Object.assign(async () => {}, { reread: async () => ({ status: "current" }) });
  const L = await startHostListener(x, { s: dir, agents, stop, hub, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  const ok = await browserOpen(s, s.session({ mode: "streams", scope: "agent" }));
  assert.ok(ok.ws, "admitted");
  const [sess] = [...hub.sessions];
  assert.equal(await hub.recheckOne(sess), true, "a live device: the engine may open (the hook is installed, not the default)");
  const M = keyFromSeed(new Uint8Array(32).fill(222)), mId = newId(), rec2 = keyFromSeed(new Uint8Array(32).fill(223));
  const sM = { kind: "device", id: mId, alg: "ed25519", key: M.key };
  chainNow = (await apply(null, seal("sb.device-chain.v1", sM, { fleet: s.fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: mId, alg: "ed25519", key: b64(M.raw), name: "other", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec2.raw) } }, M), { aud: AUD, fleet: s.fleet })).state;
  assert.equal(await hub.recheckOne(sess), false, "the signer is gone from the chain now: no engine");
  assert.equal(sess.ownerLive, false, "and the session's cached flag follows");
  ok.ws.close();
});

test("Codex at aca1abb: hub.recheckOne answers for the chain as it is when the check settles: a chain replaced (the signer gone) while the signature is being verified is checked again, and the answer is false", async (t) => {
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-recheckrace-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const agents = new UserAgents(join(dir, "run"));
  agents.set(s.agent, { active: true });
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: 3, agents: [{ agent: s.agent, broker: ["browser"] }] } })), highwater: { gen: 3 } } };
  // (the chain the host reads: the fixture's, until armed; then the FIRST read gives the old chain, as a read just before a
  //  re-read lands would, and every later read the new one, whose only device is another. The old chain handed out is a
  //  view that counts what the verification reads of it: the check must really run against it first)
  let chainNow = s.chain, armedOld = null, oldReads = 0;
  const snapshot = () => { if (armedOld) { const c = armedOld; armedOld = null; return c; } return chainNow; };
  const counted = (c) => new Proxy(c, { get: (o, k) => { oldReads++; const v = o[k]; return typeof v === "function" ? v.bind(o) : v; } });
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot, sync: async () => ({ status: "current" }) } };
  const hub = makeHub();
  const stop = Object.assign(async () => {}, { reread: async () => ({ status: "current" }) });
  const L = await startHostListener(x, { s: dir, agents, stop, hub, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(() => L.close());
  s.port = L.addresses()[0].port;
  const ok = await browserOpen(s, s.session({ mode: "streams", scope: "agent" }));
  assert.ok(ok.ws, "admitted");
  const [sess] = [...hub.sessions];
  const M = keyFromSeed(new Uint8Array(32).fill(224)), mId = newId(), rec2 = keyFromSeed(new Uint8Array(32).fill(225));
  const sM = { kind: "device", id: mId, alg: "ed25519", key: M.key };
  const other = (await apply(null, seal("sb.device-chain.v1", sM, { fleet: s.fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: mId, alg: "ed25519", key: b64(M.raw), name: "other", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec2.raw) } }, M), { aud: AUD, fleet: s.fleet })).state;
  armedOld = counted(s.chain);
  chainNow = other;
  assert.equal(await hub.recheckOne(sess), false, "the old chain passed, but the chain changed meanwhile: checked again, the signer is gone");
  assert.ok(oldReads > 0, "the signer was verified against the old chain first (the race this row is about)");
  assert.equal(sess.ownerLive, false);
  ok.ws.close();
});

test("agent#273: with startHostListener running, user mode's own files provider (userDeps) takes dispatch's rule for a named agent: a host-scope files stream naming a granted agent that is stopped is served from that agent's workspace; a retired agent and one not in the grant are refused", async (t) => {
  const { startHostListener, UserAgents, userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const { chmodSync } = await import("node:fs");
  const s = await setup(t);
  await s.L.close();
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-files-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  chmodSync(dir, 0o700);
  const stopped = s.agent, retired = newId(), stranger = newId();
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: 3, host_engine: true, agents: [stopped, retired].map((agent) => ({ agent, broker: ["browser"] })) } })),
    highwater: { gen: 3 } }, registry: { agent: () => ({ state: "running" }) }, deprovision: { record: () => null } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey }, store, sync: { snapshot: () => s.chain, sync: async () => ({ status: "current" }) } };
  const d = await userDeps(dir, { terminated: new Promise(() => {}), out: () => {} });
  const files = d.hub.providers.get("files");
  // (a files stream as the page sends it: one request, the answer kept; or the stream's close)
  const ask = async (agent) => {
    const sent = [];
    let closed = null;
    const st = { async *[Symbol.asyncIterator]() { yield new TextEncoder().encode(JSON.stringify({ id: 1, verb: "workspace.read", params: { path: "/notes.txt" } })); },
      async send(b) { sent.push(JSON.parse(new TextDecoder().decode(b))); }, close(reason, detail) { closed = { reason, detail }; } };
    await files({ scope: "host", record: {} }).run(st, { agent });
    return { sent, closed };
  };
  const agents = new UserAgents(join(dir, "run"));
  agents.set(stopped, { active: false }); // (granted, its runner stopped)
  mkdirSync(join(dir, "fence", "transferred"), { recursive: true });
  writeFileSync(join(dir, "fence", "transferred", retired), ""); // (retired here: transferred away)
  mkdirSync(join(dir, "agents", stopped, "home"), { recursive: true });
  writeFileSync(join(dir, "agents", stopped, "home", "notes.txt"), "the stopped agent's file");
  assert.equal((await ask(stopped)).closed?.detail, "no such agent", "no listener yet: the hub knows no agent");
  const L = await startHostListener(x, { s: dir, agents, stop: currentReader(), hub: d.hub, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(() => L.close().catch(() => {}));
  const ok = await ask(stopped);
  assert.equal(ok.closed, null, JSON.stringify(ok));
  assert.equal(ok.sent[0]?.ok, true, JSON.stringify(ok.sent));
  assert.match(JSON.stringify(ok.sent[0].result), /the stopped agent's file/, "served from the stopped agent's workspace");
  for (const [agent, why] of [[retired, "retired (transferred away)"], [stranger, "not in the grant"]]) {
    const r = await ask(agent);
    assert.deepEqual([r.sent.length, r.closed?.detail], [0, "no such agent"], why);
  }
});

test("the listener's R3 for a key put (#330 final round 1): hub.keyNamed answers 'other' when the binding names another repository than the key was put for, through the listener's own wiring", async (t) => {
  const s = await setup(t);
  await s.L.close();
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const { keyFp } = await import("../lib/fleet/host/repo-key.mjs");
  const { randomBytes } = await import("node:crypto");
  const dir = mkdtempSync(join(tmpdir(), "fleet-listener-r3-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  // (a dev-audience host: its (project, machine) from host.json, as the pod agent writes them)
  writeFileSync(join(dir, "host.json"), JSON.stringify({ project: "proj_7", machine: "machine-a" }), { mode: 0o600 });
  const key = new Uint8Array(randomBytes(32));
  const A = "a".repeat(64), B = "b".repeat(64);
  const fp = await keyFp(s.fleet, "proj_7", "machine-a", key);
  // (the host's pinned state binds machine-a to repository A with this key; the service has nothing newer)
  const state = { ...s.chain, repos: new Map([["proj_7/machine-a", Object.freeze({ repo_id: A, key_fp: fp, seq: s.chain.seq, seq_ended: null, supersedes: null })]]) };
  const store = { grants: { currentBytes: () => Buffer.from(JSON.stringify({ body: { gen: 3, host_engine: true, agents: [] } })), get highwater() { return { gen: 3 }; } }, registry: { agent: () => null }, deprovision: { record: () => null } };
  const x = { pin: { aud: AUD, fleet: s.fleet }, cert: s.me.cert, keys: { enc: s.me.encKey, sign: keyFromSeed(randomBytes(32)) }, store, sync: { snapshot: () => state, sync: async () => ({ status: "current" }) } };
  const hub = makeHub();
  const fetch = async () => new Response(`{"entries":[],"head":${s.chain.seq}}`, { status: 200 });
  const L = await startHostListener(x, { s: dir, agents: new UserAgents(join(dir, "run")), stop: currentReader(), hub, uid: process.getuid(), out: () => {}, listenOverride: [], fetch });
  t.after(async () => { await L.close().catch(() => {}); });
  hub.repoKeys.put(new Uint8Array(key), { repo_id: A, key_fp: fp });
  assert.deepEqual(await hub.keyNamed(new Uint8Array(key)), { binding: { repo_id: A, key_fp: fp, seq: s.chain.seq } }, "put for A, bound to A: named");
  hub.repoKeys.put(new Uint8Array(key), { repo_id: B, key_fp: fp });
  assert.equal(await hub.keyNamed(new Uint8Array(key)), "other", "put for B, bound to A: another key");
});
