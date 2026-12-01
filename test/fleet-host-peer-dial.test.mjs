// Host to host (fleet reachability r2.2 §3, PR plan #6a): dialPeer, the initiator's side of the listener's peer path,
// over real WebSockets on loopback, and peerSessions, at most one live session per peer host. A dial yields one session
// on each side with the same handshake hash (what a host message's `channel` binds to) and a working cipher both ways;
// the peer's Noise key is its certificate's, never a candidate's; every refusal is a FleetError and every transport
// fault a PeerUnreachable. Two hosts dialing each other at once keep the same one session on both sides.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WebSocketServer } from "ws";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, hostFingerprint, verifyHostCert, canonText, enc, FleetError } from "../lib/fleet/index.mjs";
import { lockDir } from "../lib/fleet/host/store.mjs";
import { openChannelStore } from "../lib/fleet/channel/accept.mjs";
import { responder, x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { PEER_RACE_MS, PeerUnreachable, SUPERSEDED, dialPeer, peerPrologue, peerSessions, startListener } from "../lib/fleet/host/listener.mjs";

const AUD = "https://dev.sagebrush.space";
let n = 60;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++));
const AD = new Uint8Array(0);

/** A fleet with one native device, and a way to make hosts (a certificate and an X25519 key each) in it. */
async function fleetOf() {
  const fleet = newId(), ctx = { aud: AUD, fleet };
  const N = key(), nId = newId(), rec = key();
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const chain = (await apply(null, seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N), ctx)).state;
  const mkHost = async (fl = fleet) => {
    const host = newId(), H = key(), encKey = x25519Generate();
    const fp = await hostFingerprint(host, H.raw, encKey.raw);
    const bytes = seal("sb.host-cert.v1", sN, { fleet: fl, aud: AUD, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "box", at_ms: 1 }, N);
    return { host, encKey, bytes, cert: fl === fleet ? await verifyHostCert(bytes, { aud: AUD, fleet: fl, chain }) : null };
  };
  return { fleet, chain, mkHost };
}

/** One host's listener on an ephemeral loopback port, its accepted sessions, and its peerSessions registry. */
async function hostOn(t, F, h, { revoked = new Set(), freshness = null } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "fleet-peer-"));
  const lock = await lockDir(dir);
  const accepted = [], events = [];
  const self = { host: h.host, aud: AUD, fleet: F.fleet };
  const peerLive = (c) => { if (revoked.has(c.body.host)) throw new FleetError("host_revoked", "revoked"); };
  const peers = peerSessions({ self });
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self, encKey: h.encKey, cert: h.cert, chain: () => F.chain, store: openChannelStore(dir, lock),
    live: () => {}, peerLive, onSession: (s) => { accepted.push(s); peers.add(s); }, log: (e) => events.push(e), freshness, intervalMs: 3_600_000 });
  t.after(async () => { await L.close(); await lock.release(); rmSync(dir, { recursive: true, force: true }); });
  const url = `ws://127.0.0.1:${L.addresses()[0].port}`;
  const dial = (to, extra = {}) => dialPeer({ self, encKey: h.encKey, certBytes: h.bytes, target: { certBytes: to.bytes, url: to.url }, chain: F.chain, peerLive, freshness, handshakeMs: 2000, ...extra });
  return Object.assign(h, { self, url, accepted, events, peers, revoked, L, dial });
}

const until = async (f, ms = 3000) => { const t0 = Date.now(); while (!f()) { if (Date.now() - t0 > ms) return false; await new Promise((r) => setTimeout(r, 10)); } return true; };
const recv = (s) => new Promise((resolve) => { const off = s.deliver((ct) => { off(); resolve(s.cipher.receive.decrypt(AD, ct)); }); });
const sendOn = (s, text) => s.sink.write(s.cipher.send.encrypt(AD, enc(text)));
const dec = (b) => new TextDecoder().decode(b);

test("dialPeer: one session on each side, the same handshake hash, the cipher working both ways; the dialer's is dialed, the listener's isn't", async (t) => {
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await hostOn(t, F, await F.mkHost());
  const sa = await A.dial(B);
  assert.ok(await until(() => B.accepted.length === 1));
  const sb = B.accepted[0];
  assert.equal(sa.kind, "peer"); assert.equal(sb.kind, "peer");
  assert.equal(sa.dialed, true); assert.equal(sb.dialed, false);
  assert.equal(sa.peer.body.host, B.host); assert.equal(sb.peer.body.host, A.host);
  assert.match(sa.hash, /^[A-Za-z0-9_-]{43}$/, "the handshake hash, base64url");
  assert.equal(sa.hash, sb.hash, "both sides bind to the same channel");
  const gotB = recv(sb); sendOn(sa, "from A");
  assert.equal(dec(await gotB), "from A");
  const gotA = recv(sa); sendOn(sb, "from B");
  assert.equal(dec(await gotA), "from B");
  // (another dial is another channel)
  const sa2 = await A.dial(B);
  assert.notEqual(sa2.hash, sa.hash);
  sa2.close();
});

test("dialPeer refuses before any socket: a peer certificate outside the chain, this host as the target, a revoked peer, a candidate that isn't ws:// or wss:// (or carries a query, a fragment, a path or credentials)", async (t) => {
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await hostOn(t, F, await F.mkHost());
  const foreign = await F.mkHost(newId());
  const code = async (p) => { try { await p; return "dialed"; } catch (e) { return e instanceof FleetError ? e.code : e.name; } };
  assert.notEqual(await code(A.dial({ bytes: foreign.bytes, url: B.url })), "dialed", "another fleet's certificate");
  assert.equal(await code(A.dial({ bytes: A.bytes, url: B.url })), "not_granted", "this host");
  A.revoked.add(B.host);
  assert.equal(await code(A.dial(B)), "host_revoked", "a revoked peer (peerLive, before any socket)");
  A.revoked.clear();
  for (const url of [B.url.replace("ws:", "http:"), `${B.url}/?x=1`, `${B.url}/#f`, `${B.url}/some/path`, B.url.replace("ws://", "ws://u:p@")]) {
    assert.equal(await code(A.dial({ bytes: B.bytes, url })), "bad_form", url);
  }
  assert.equal(B.accepted.length, 0, "no session from any of these");
});

test("the peer's Noise key is its certificate's, never the candidate's: a candidate pointing at another host's listener fails the handshake (PeerUnreachable), and so do a closed port and a peer that never answers", async (t) => {
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await hostOn(t, F, await F.mkHost()), C = await hostOn(t, F, await F.mkHost());
  const name = async (p) => { try { await p; return "dialed"; } catch (e) { return e instanceof PeerUnreachable ? (e.transient ? "unreachable" : "?") : e.code; } };
  // (B's certificate, C's address: C can't decrypt message 1, which was sealed to B's certified key, and closes 1008)
  assert.equal(await name(A.dial({ bytes: B.bytes, url: C.url })), "unreachable");
  assert.equal(C.accepted.length, 0);
  // (a closed port)
  const gone = await hostOn(t, F, await F.mkHost());
  const goneUrl = gone.url;
  await gone.L.close();
  assert.equal(await name(A.dial({ bytes: B.bytes, url: goneUrl })), "unreachable");
  // (a server that accepts the socket and never answers)
  const mute = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  t.after(() => mute.close());
  await new Promise((r) => mute.once("listening", r));
  const t0 = Date.now();
  assert.equal(await name(A.dial({ bytes: B.bytes, url: `ws://127.0.0.1:${mute.address().port}` }, { handshakeMs: 300 })), "unreachable");
  assert.ok(Date.now() - t0 < 5000, "within the dial's own bound (300 ms, with slack for a loaded machine)");
});

test("message 2 must name the dialed host: a responder holding the right key that answers as another host is refused (not_granted)", async (t) => {
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await F.mkHost(), other = await F.mkHost();
  const fake = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  t.after(() => fake.close());
  await new Promise((r) => fake.once("listening", r));
  fake.on("connection", (ws) => ws.once("message", (d) => {
    const R = responder({ s: B.encKey, prologue: peerPrologue({ fleet: F.fleet, aud: AUD, to: B.host }) });
    R.readMessage1(new Uint8Array(d));
    ws.send(R.writeMessage2(enc(canonText({ host: other.host }))).message, { binary: true });
  }));
  await assert.rejects(A.dial({ bytes: B.bytes, url: `ws://127.0.0.1:${fake.address().port}` }), (e) => e.code === "not_granted");
});

/** A fake peer session for the registry rows: what peerSessions reads (kind, peer, dialed, at, closed, close, onClose). */
function fakeSession(peerHost, { dialed, at }) {
  const s = { kind: "peer", peer: { body: { host: peerHost } }, dialed, at, closed: false, code: null, fns: [],
    close(c) { if (!s.closed) { s.closed = true; s.code = c; for (const f of s.fns) f(); } }, onClose(f) { s.fns.push(f); } };
  return s;
}

test("peerSessions: a newer session replaces the older (4009) in either direction; a closed one is forgotten; one held per host", () => {
  const me = { host: newId() }, h = newId();
  const P = peerSessions({ self: me });
  const s1 = fakeSession(h, { dialed: true, at: 1_000 });
  assert.equal(P.add(s1), s1); assert.equal(P.get(h), s1);
  const s2 = fakeSession(h, { dialed: true, at: 1_000 + PEER_RACE_MS + 1 });
  assert.equal(P.add(s2), s2, "same direction: the newer stays");
  assert.equal(s1.code, SUPERSEDED);
  const s3 = fakeSession(h, { dialed: false, at: 1_000 + 3 * PEER_RACE_MS });
  assert.equal(P.add(s3), s3, "a reconnect in the other direction, outside the race window: the newer stays");
  assert.equal(s2.code, SUPERSEDED);
  s3.close(1000);
  assert.equal(P.get(h), null, "closed: forgotten");
  assert.deepEqual(P.hosts(), []);
});

test("peerSessions: a simultaneous dial (opposite directions within the race window) keeps the session dialed by the lower host id, on both hosts alike, whichever arrives first", () => {
  const [lo, hi] = [newId(), newId()].sort();
  for (const firstDialed of [true, false]) {
    // (the two sessions as each host sees them: the lower host's dial is `dialed` at lo and accepted at hi)
    const atLo = peerSessions({ self: { host: lo } }), atHi = peerSessions({ self: { host: hi } });
    const loDialAtLo = fakeSession(hi, { dialed: true, at: 100 }), hiDialAtLo = fakeSession(hi, { dialed: false, at: 101 });
    const loDialAtHi = fakeSession(lo, { dialed: false, at: 100 }), hiDialAtHi = fakeSession(lo, { dialed: true, at: 102 });
    const orderLo = firstDialed ? [loDialAtLo, hiDialAtLo] : [hiDialAtLo, loDialAtLo];
    const orderHi = firstDialed ? [hiDialAtHi, loDialAtHi] : [loDialAtHi, hiDialAtHi];
    for (const x of orderLo) atLo.add(x);
    for (const x of orderHi) atHi.add(x);
    assert.equal(atLo.get(hi), loDialAtLo, "the lower host keeps its own dial");
    assert.equal(atHi.get(lo), loDialAtHi, "the higher host keeps the lower host's dial");
    assert.equal(hiDialAtLo.code, SUPERSEDED); assert.equal(hiDialAtHi.code, SUPERSEDED);
  }
});

test("a real simultaneous dial between two hosts: both end with exactly one live session with each other, the same one (equal hashes)", async (t) => {
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await hostOn(t, F, await F.mkHost());
  const [da, db] = await Promise.all([A.dial(B), B.dial(A)]);
  A.peers.add(da); B.peers.add(db);
  assert.ok(await until(() => A.accepted.length === 1 && B.accepted.length === 1));
  assert.ok(await until(() => A.peers.get(B.host) && B.peers.get(A.host)));
  const ka = A.peers.get(B.host), kb = B.peers.get(A.host);
  assert.equal(ka.hash, kb.hash, "both hosts kept the same channel");
  const lower = A.host < B.host ? A : B;
  assert.equal((lower === A ? ka : kb).dialed, true, "the lower host's dial");
  assert.ok(await until(() => [da, db, ...A.accepted, ...B.accepted].filter((x) => !x.closed).length === 2), "the other channel is closed on both sides");
  const got = recv(kb); sendOn(ka, "still up");
  assert.equal(dec(await got), "still up");
});

test("the user mode's hub (startHostListener): accepted peer sessions go through hub.peers; a newer one replaces the older (4009), and one that loses a simultaneous dial is closed (4009) and never reaches a handler", async (t) => {
  const { startHostListener, UserAgents } = await import("../lib/fleet/host/user-mode.mjs");
  const F = await fleetOf();
  // (other's host id above this host's, so the simultaneous dial below is decided for this host's own dial)
  const me = await F.mkHost();
  let oh = await F.mkHost();
  while (oh.host < me.host) oh = await F.mkHost();
  const other = await hostOn(t, F, oh);
  const dir = mkdtempSync(join(tmpdir(), "fleet-peer-um-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const store = { grants: { currentBytes: () => null, highwater: { gen: 0 } } };
  const x = { pin: { aud: AUD, fleet: F.fleet }, cert: me.cert, certBytes: me.bytes, keys: { enc: me.encKey }, store, sync: { snapshot: () => F.chain, sync: async () => ({ status: "current" }) } };
  const seen = [];
  const hub = { handlers: new Set([(s) => seen.push(s)]), sessions: new Set() };
  const L = await startHostListener(x, { s: dir, agents: new UserAgents(join(dir, "run")), hub, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
  t.after(() => L.close());
  me.url = `ws://127.0.0.1:${L.addresses()[0].port}`;
  const d1 = await other.dial(me);
  assert.ok(await until(() => seen.length === 1));
  const first = seen[0];
  assert.equal(hub.peers.get(other.host), first);
  const d2 = await other.dial(me);
  assert.ok(await until(() => seen.length === 2), "the newer reaches the handlers");
  assert.equal(hub.peers.get(other.host), seen[1]);
  assert.ok(await until(() => first.closed), "the older is closed");
  assert.ok(await until(() => d1.closed), "and its other end with it");
  d2.close();
  assert.ok(await until(() => hub.peers.get(other.host) === null));
  // (a simultaneous dial: this host's own dial to `other`, held just now, against an incoming one from `other`)
  const mine = await dialPeer({ self: { host: me.host, aud: AUD, fleet: F.fleet }, encKey: me.encKey, certBytes: me.bytes, target: { certBytes: other.bytes, url: other.url }, chain: F.chain, peerLive: () => {} });
  hub.peers.add(mine);
  const n0 = seen.length;
  const incoming = await other.dial(me);
  assert.ok(await until(() => incoming.closed), "the incoming one (dialed by the higher host) lost the race: closed");
  assert.equal(seen.length, n0, "and it never reached a handler");
  assert.equal(hub.peers.get(other.host), mine, "this host's own dial is kept");
  assert.equal(mine.closed, false);
  mine.close();
  assert.ok(await until(() => hub.peers.get(other.host) === null));
  // (hub.dial: the way every host to host dial goes; adopted (rechecked), through hub.peers, then the handlers)
  const n1 = seen.length;
  const viaHub = await hub.dial({ certBytes: other.bytes, url: other.url });
  assert.equal(viaHub.dialed, true);
  assert.ok(L.sessions().includes(viaHub), "in the listener's live set: the minute loop rechecks it");
  assert.equal(hub.peers.get(other.host), viaHub);
  assert.equal(seen.length, n1 + 1, "the handlers see a dialed session too");
  assert.ok(hub.sessions.has(viaHub));
  viaHub.close();
  assert.ok(await until(() => !L.sessions().includes(viaHub) && !hub.sessions.has(viaHub)), "gone from both once closed");
});

test("a dialed session is rechecked like an accepted one once adopted: a revoked peer or stale heads close it (4001) at the recheck; a dial while stale is refused (stale_generation) before any socket; adopt takes only a dialed peer session", async (t) => {
  const F = await fleetOf();
  let fresh = true;
  const freshness = { refresh: async () => fresh };
  const A = await hostOn(t, F, await F.mkHost(), { freshness }), B = await hostOn(t, F, await F.mkHost());
  // (revoked)
  const s1 = A.L.adopt(await A.dial(B));
  assert.ok(A.L.sessions().includes(s1));
  A.revoked.add(B.host);
  await A.L.recheck();
  assert.equal(s1.closed, true, "a revoked peer: closed");
  assert.ok(A.events.some((e) => e.closed === "peer" && e.why === "revoked"));
  assert.ok(await until(() => !A.L.sessions().includes(s1)), "and out of the live set once its socket has closed");
  A.revoked.clear();
  // (stale)
  const s2 = A.L.adopt(await A.dial(B));
  fresh = false;
  await A.L.recheck();
  assert.equal(s2.closed, true, "stale heads: closed");
  assert.ok(A.events.some((e) => e.closed === "peer" && e.why === "stale"));
  // (a dial while stale: refused before any socket)
  const before = B.accepted.length;
  await assert.rejects(A.dial(B), (e) => e.code === "stale_generation");
  assert.equal(B.accepted.length, before, "no socket reached the peer");
  fresh = true;
  // (adopt: a dialed peer session only)
  assert.ok(await until(() => B.accepted.length > 0));
  assert.throws(() => B.L.adopt(B.accepted[0]), (e) => e.code === "bad_form", "an accepted session");
  assert.throws(() => A.L.adopt({ kind: "browser", dialed: true }), (e) => e.code === "bad_form", "not a peer session");
});
