// Host to host (fleet reachability r2.2 §3, PR plan #6a): dialPeer, the initiator's side of the listener's peer path,
// over real WebSockets on loopback, and peerSessions, at most one live session per peer host. A dial yields one session
// on each side with the same handshake hash (what a host message's `channel` binds to) and a working cipher both ways;
// the peer's Noise key is its certificate's, never a candidate's; every refusal is a FleetError and every transport
// fault a PeerUnreachable. Two hosts dialing each other at once keep the same one session on both sides.
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { WebSocket as WsClient, WebSocketServer } from "ws";
import { test } from "./host-linux-only.mjs";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, hostFingerprint, verifyHostCert, canonText, enc, FleetError } from "../lib/fleet/index.mjs";
import { lockDir } from "../lib/fleet/host/store.mjs";
import { openChannelStore } from "../lib/fleet/channel/accept.mjs";
import { responder, x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { EventEmitter } from "node:events";
import { EARLY_FRAMES_MAX, PEER_RACE_MS, PeerUnreachable, SUPERSEDED, dialPeer, liveSession, peerPrologue, peerSessions, startListener } from "../lib/fleet/host/listener.mjs";

const AUD = "https://dev.sagebrush.space";
// (these rows admit no browser: a browser record reaching the recheck is refused)
const noBrowsers = () => { throw new FleetError("bad_form", "no browser in these rows"); };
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
async function hostOn(t, F, h, { revoked = new Set(), freshness = null, peerLive: live = null } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "fleet-peer-"));
  const lock = await lockDir(dir);
  const accepted = [], events = [];
  const self = { host: h.host, aud: AUD, fleet: F.fleet };
  const peerLive = live ?? ((c) => { if (revoked.has(c.body.host)) throw new FleetError("host_revoked", "revoked"); });
  const peers = peerSessions({ self });
  const L = await startListener({ listen: ["127.0.0.1:0"], ephemeral: true, self, encKey: h.encKey, cert: h.cert, chain: () => F.chain, store: openChannelStore(dir, lock),
    live: () => {}, peerLive, recheckRecord: noBrowsers, onSession: (s) => { accepted.push(s); peers.add(s); }, log: (e) => events.push(e), freshness, intervalMs: 3_600_000 });
  t.after(async () => { await L.close(); await lock.release(); rmSync(dir, { recursive: true, force: true }); });
  const url = `ws://127.0.0.1:${L.addresses()[0].port}`;
  const dial = (to, extra = {}) => dialPeer({ self, encKey: h.encKey, certBytes: h.bytes, target: { certBytes: to.bytes, url: to.url }, chain: F.chain, peerLive, freshness, handshakeMs: 2000, ...extra });
  return Object.assign(h, { self, url, accepted, events, peers, revoked, L, dial });
}

const until = async (f, ms = 3000) => { const t0 = Date.now(); while (!f()) { if (Date.now() - t0 > ms) return false; await new Promise((r) => setTimeout(r, 10)); } return true; };
const recv = (s) => new Promise((resolve) => { const off = s.deliver((ct) => { off(); resolve(s.cipher.receive.decrypt(AD, ct)); }); });
const sendOn = (s, text) => s.sink.write(s.cipher.send.encrypt(AD, enc(text)));
const dec = (b) => new TextDecoder().decode(b);
// (the user mode's grant reader, its cycle current: the listener's per-handshake reread, which without one refuses)
const grantReader = Object.assign(async () => {}, { reread: async () => ({ status: "current" }) });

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
  // (the stamp is the dialer's at_ms, the same number on both ends: here the dialer's clock is a minute behind)
  const past = Date.now() - 60_000;
  const sa3 = await A.dial(B, { now: () => past });
  assert.ok(await until(() => B.accepted.length === 3));
  assert.equal(sa3.stamp, past, "the dialer's stamp is what it sent");
  assert.equal(B.accepted[2].stamp, past, "the acceptor's stamp is the dialer's at_ms, not its own clock");
  sa3.close();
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
  for (const url of [B.url.replace("ws:", "http:"), `${B.url}/?x=1`, `${B.url}/#f`, `${B.url}/some/path`, B.url.replace("ws://", "ws://u:p@"),
    `${B.url}/?`, `${B.url}/#`, `${B.url}/segment/..`, `${B.url}?`, `${B.url}//`, ` ${B.url}`]) {
    assert.equal(await code(A.dial({ bytes: B.bytes, url })), "bad_form", url);
  }
  assert.equal(B.accepted.length, 0, "no session from any of these");
  // (a single trailing slash is the same origin: accepted)
  const ok = await A.dial({ bytes: B.bytes, url: `${B.url}/` });
  assert.equal(ok.peer.body.host, B.host);
  ok.close();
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

/** A fake peer session for the registry rows: what peerSessions reads (kind, peer, dialed, stamp, hash, closed, close, onClose). */
function fakeSession(peerHost, { dialed, stamp, hash = "h" }) {
  const s = { kind: "peer", peer: { body: { host: peerHost } }, dialed, stamp, hash, closed: false, code: null, fns: [],
    close(c) { if (!s.closed) { s.closed = true; s.code = c; for (const f of s.fns) f(); } }, onClose(f) { s.fns.push(f); } };
  return s;
}

/**
 * One connection between lo and hi as both ends hold it: two linked halves (closing one closes the other, as a socket
 * close crosses), with the shared stamp (the dialer's at_ms), dialer and hash.
 */
function connection(lo, hi, { dialer, stamp, hash }) {
  const atLo = fakeSession(hi, { dialed: dialer === lo, stamp, hash }), atHi = fakeSession(lo, { dialed: dialer === hi, stamp, hash });
  atLo.onClose(() => atHi.close(atLo.code)); atHi.onClose(() => atLo.close(atHi.code));
  return { atLo, atHi };
}

test("peerSessions: a newer dial (higher stamp) replaces the older (4009) in either direction; a closed one is forgotten; one held per host", () => {
  const me = { host: newId() }, h = newId();
  const P = peerSessions({ self: me });
  const s1 = fakeSession(h, { dialed: true, stamp: 1_000 });
  assert.equal(P.add(s1), s1); assert.equal(P.get(h), s1);
  const s2 = fakeSession(h, { dialed: true, stamp: 1_000 + PEER_RACE_MS + 1 });
  assert.equal(P.add(s2), s2, "same dialer: the newer stays");
  assert.equal(s1.code, SUPERSEDED);
  const s3 = fakeSession(h, { dialed: false, stamp: 1_000 + 3 * PEER_RACE_MS });
  assert.equal(P.add(s3), s3, "a reconnect by the other host, outside the race window: the newer stays");
  assert.equal(s2.code, SUPERSEDED);
  const s4 = fakeSession(h, { dialed: false, stamp: 1_000 });
  assert.equal(P.add(s4), s3, "an older dial that arrives later loses: the order of arrival doesn't decide");
  assert.equal(s4.code, SUPERSEDED);
  s3.close(1000);
  assert.equal(P.get(h), null, "closed: forgotten");
  assert.deepEqual(P.hosts(), []);
  assert.throws(() => P.add(fakeSession(h, { dialed: true, stamp: undefined })), (e) => e.code === "bad_form", "a session without a stamp");
});

test("peerSessions: a session already closed never displaces the held one, and is never held", () => {
  const me = { host: newId() }, h = newId();
  const P = peerSessions({ self: me });
  const dead = fakeSession(h, { dialed: true, stamp: 99 });
  dead.close(1000);
  assert.equal(P.add(dead), null, "nothing held: null");
  assert.equal(P.get(h), null);
  const live = fakeSession(h, { dialed: true, stamp: 100 });
  assert.equal(P.add(live), live);
  const closed = fakeSession(h, { dialed: true, stamp: 101 });
  closed.close(1000);
  assert.equal(P.add(closed), live, "the held one is answered");
  assert.equal(live.closed, false, "and stays open");
  assert.equal(P.get(h), live);
});

test("peerSessions: a simultaneous dial (different dialers, stamps within the race window) keeps the session dialed by the lower host id, on both hosts alike, whichever arrives first", () => {
  const [lo, hi] = [newId(), newId()].sort();
  for (const loFirst of [true, false]) {
    const atLo = peerSessions({ self: { host: lo } }), atHi = peerSessions({ self: { host: hi } });
    const c1 = connection(lo, hi, { dialer: lo, stamp: 100, hash: "a" }), c2 = connection(lo, hi, { dialer: hi, stamp: 101, hash: "b" });
    for (const x of loFirst ? [c1.atLo, c2.atLo] : [c2.atLo, c1.atLo]) atLo.add(x);
    for (const x of loFirst ? [c2.atHi, c1.atHi] : [c1.atHi, c2.atHi]) atHi.add(x);
    assert.equal(atLo.get(hi), c1.atLo, "the lower host keeps its own dial");
    assert.equal(atHi.get(lo), c1.atHi, "the higher host keeps the lower host's dial");
    assert.equal(c2.atLo.code, SUPERSEDED); assert.equal(c2.atHi.code, SUPERSEDED);
  }
});

test("the two hosts can't disagree: the same two connections, arriving at local times that straddle the race window differently on each host (4 s at one, 6 s at the other), with closes crossing between the ends, leave both hosts holding the same live connection", () => {
  const [lo, hi] = [newId(), newId()].sort();
  // (stamps are the dialers' at_ms; whatever each host's arrival times, both ends of a connection carry the same stamp)
  for (const [s1, s2, want] of [[0, 4_000, "c1"], [0, PEER_RACE_MS + 1_000, "c2"], [0, PEER_RACE_MS, "c1"], [0, PEER_RACE_MS + 1, "c2"]]) {
    const atLo = peerSessions({ self: { host: lo } }), atHi = peerSessions({ self: { host: hi } });
    const c1 = connection(lo, hi, { dialer: lo, stamp: s1, hash: "x1" }), c2 = connection(lo, hi, { dialer: hi, stamp: s2, hash: "x2" });
    // (both hosts hold c1 first; c2 arrives at lo at local 4 s and at hi at local 6 s: the local times play no part)
    c1.atLo.at = 0; c1.atHi.at = 0; c2.atLo.at = 4_000; c2.atHi.at = 6_000;
    atLo.add(c1.atLo); atHi.add(c1.atHi);
    atLo.add(c2.atLo); atHi.add(c2.atHi);
    const kept = want === "c1" ? c1 : c2, lost = want === "c1" ? c2 : c1;
    assert.equal(atLo.get(hi), kept.atLo, `${s2}: lo keeps ${want}`);
    assert.equal(atHi.get(lo), kept.atHi, `${s2}: hi keeps ${want}`);
    assert.equal(kept.atLo.closed || kept.atHi.closed, false, `${s2}: after the closes crossed, ${want} is live at both ends`);
    assert.equal(lost.atLo.closed && lost.atHi.closed, true, `${s2}: the other is closed at both ends`);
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
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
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
  const hub = makeHub(); // (the user mode's own hub: the listener also serves its streams sessions)
  hub.handlers.add((s) => seen.push(s));
  const L = await startHostListener(x, { s: dir, agents: new UserAgents(join(dir, "run")), hub, stop: grantReader, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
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
  // (the loser is closed 4009 right after message 2: its dialer sees a closed session, or, when message 2 and the close
  //  arrive in one read, a refused dial; either way it never becomes a working session)
  const incoming = await other.dial(me).catch((e) => e);
  assert.ok(incoming instanceof PeerUnreachable || await until(() => incoming.closed), "the incoming one (dialed by the higher host) lost the race: refused or closed");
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
  const freshness = { refresh: async () => fresh, fresh: () => fresh };
  const A = await hostOn(t, F, await F.mkHost(), { freshness }), B = await hostOn(t, F, await F.mkHost());
  // (revoked)
  const s1 = await A.L.adopt(await A.dial(B));
  assert.ok(A.L.sessions().includes(s1));
  A.revoked.add(B.host);
  await A.L.recheck();
  assert.equal(s1.closed, true, "a revoked peer: closed");
  assert.ok(A.events.some((e) => e.closed === "peer" && e.why === "revoked"));
  assert.ok(await until(() => !A.L.sessions().includes(s1)), "and out of the live set once its socket has closed");
  A.revoked.clear();
  // (stale)
  const s2 = await A.L.adopt(await A.dial(B));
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
  await assert.rejects(B.L.adopt(B.accepted[0]), (e) => e.code === "bad_form", "an accepted session");
  await assert.rejects(A.L.adopt({ kind: "browser", dialed: true }), (e) => e.code === "bad_form", "not a peer session");
  // (the publish point: a peer revoked while its dial was pending is refused at adopt, closed 4001, never live)
  const s3 = await A.dial(B);
  A.revoked.add(B.host);
  await assert.rejects(A.L.adopt(s3), (e) => e.code === "host_revoked");
  assert.equal(s3.closed, true);
  assert.ok(!A.L.sessions().includes(s3));
  A.revoked.clear();
  // (a session that closed before adopt isn't taken)
  const s4 = await A.dial(B);
  s4.close();
  await assert.rejects(A.L.adopt(s4), (e) => e instanceof PeerUnreachable);
  assert.ok(!A.L.sessions().includes(s4));
});

test("the accepting side publishes nothing a waiting handshake no longer may: the listener closed during its freshness read (refused, no session), and a peer revoked by a re-read that landed during its check (checked again against the new chain: refused)", async (t) => {
  const F = await fleetOf();
  const B = await hostOn(t, F, await F.mkHost());
  // (shutdown)
  let release, reached;
  const gate = new Promise((r) => { release = r; }), atRefresh = new Promise((r) => { reached = r; });
  const A = await hostOn(t, F, await F.mkHost(), { freshness: { admit: async () => { reached(); await gate; return true; }, refresh: async () => true, fresh: () => true } });
  const pending = B.dial(A);
  pending.catch(() => {});
  await atRefresh;
  // (close doesn't wait for the handshake: that socket is ended with the rest, well inside the dial's 2 s)
  assert.equal(await Promise.race([A.L.close().then(() => "closed"), new Promise((r) => setTimeout(() => r("hung"), 1000))]), "closed");
  release();
  await assert.rejects(pending, (e) => e instanceof PeerUnreachable);
  assert.equal(A.accepted.length, 0, "no session published");
  // (a re-read during the check: the first check passes against the chain it began with, the new chain revokes)
  const chain0 = F.chain;
  t.after(() => { F.chain = chain0; });
  let calls = 0;
  const C = await hostOn(t, F, await F.mkHost(), { peerLive: () => {
    if (calls++ === 0) { F.chain = { ...F.chain }; return; } // (a recheck's re-read replaced the chain meanwhile)
    throw new FleetError("host_revoked", "revoked in the new chain");
  } });
  await assert.rejects(B.dial(C), (e) => e instanceof PeerUnreachable);
  assert.equal(calls, 2, "checked again against the new chain");
  assert.equal(C.accepted.length, 0, "no session published");
  F.chain = chain0;
});

test("nothing is published once the heads have gone stale or the socket has gone: a dial adopted after the heads went stale is refused (stale_generation, closed 4001); a handshake whose heads went stale while it waited, or whose socket closed while its peer check waited, publishes nothing and never evicts the working session", async (t) => {
  const F = await fleetOf();
  // (outbound: dialed while fresh, adopted after a failed recheck)
  let fresh = true;
  const A = await hostOn(t, F, await F.mkHost(), { freshness: { refresh: async () => fresh, fresh: () => fresh } }), B = await hostOn(t, F, await F.mkHost());
  const s1 = await A.dial(B);
  fresh = false;
  await A.L.recheck();
  await assert.rejects(A.L.adopt(s1), (e) => e.code === "stale_generation");
  assert.equal(s1.closed, true);
  assert.equal(A.L.sessions().length, 0);
  // (inbound: the heads go stale while the handshake waits in its re-read, which itself still answered fresh)
  let release, reached, heads = true;
  const gate = new Promise((r) => { release = r; }), atRefresh = new Promise((r) => { reached = r; });
  const C = await hostOn(t, F, await F.mkHost(), { freshness: { admit: async () => { reached(); await gate; return true; }, refresh: async () => true, fresh: () => heads } });
  const pending = B.dial(C);
  pending.catch(() => {});
  await atRefresh;
  heads = false;
  release();
  await assert.rejects(pending, (e) => e instanceof PeerUnreachable && /closed the socket/.test(e.message), "refused before message 2: no handshake completes on stale heads");
  assert.equal(C.accepted.length, 0, "nothing published");
  // (inbound: a newer dial whose socket closes while its peer check waits never evicts the working session)
  let hold = null, held;
  const D = await hostOn(t, F, await F.mkHost(), { peerLive: async () => { if (hold) { const h = hold; hold = null; held(); await h; } } });
  const working = await B.dial(D);
  assert.ok(await until(() => D.accepted.length === 1 && D.peers.get(B.host)));
  let free;
  hold = new Promise((r) => { free = r; });
  const atCheck = new Promise((r) => { held = r; });
  const newer = B.dial(D, { handshakeMs: 300 });
  newer.catch(() => {});
  await atCheck;
  await assert.rejects(newer, (e) => e instanceof PeerUnreachable); // (the dialer gave up and ended its socket)
  await new Promise((r) => setTimeout(r, 100)); // (the listener has seen the close)
  free();
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(D.accepted.length, 1, "the disconnected handshake published nothing");
  assert.equal(D.peers.get(B.host), D.accepted[0], "the working session is still held");
  assert.equal(working.closed, false);
});

/** A responder holding B's key that answers message 1 only once `gate` resolves (a dial held pending at message 2). */
async function heldResponder(t, F, B, gate, got) {
  const srv = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  t.after(() => srv.close());
  await new Promise((r) => srv.once("listening", r));
  srv.on("connection", (ws) => ws.once("message", async (d) => {
    const R = responder({ s: B.encKey, prologue: peerPrologue({ fleet: F.fleet, aud: AUD, to: B.host }) });
    R.readMessage1(new Uint8Array(d));
    got();
    await gate;
    ws.send(R.writeMessage2(enc(canonText({ host: B.host }))).message, { binary: true });
  }));
  return `ws://127.0.0.1:${srv.address().port}`;
}

test("hub.dial publishes nothing a pending dial no longer may: the peer removed from the chain while message 2 was held (refused, no session, no handler); the listener closed during the dial's freshness read (no session, no handler); and the chain is read after that re-read, so a peer it enrolls connects on the first dial", async (t) => {
  const { startHostListener, UserAgents, makeHub } = await import("../lib/fleet/host/user-mode.mjs");
  const F = await fleetOf(), G = await fleetOf();
  const me = await F.mkHost(), other = await F.mkHost();
  let chainNow = F.chain, onSync = async () => {};
  const mkL = async () => {
    const dir = mkdtempSync(join(tmpdir(), "fleet-peer-pub-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const x = { pin: { aud: AUD, fleet: F.fleet }, cert: me.cert, certBytes: me.bytes, keys: { enc: me.encKey }, store: { grants: { currentBytes: () => null, highwater: { gen: 0 } } },
      sync: { snapshot: () => chainNow, sync: async () => { await onSync(); return { status: "current" }; } } };
    const seen = [];
    const hub = makeHub(); // (the user mode's own hub: the listener also serves its streams sessions)
    hub.handlers.add((s) => seen.push(s));
    const L = await startHostListener(x, { s: dir, agents: new UserAgents(join(dir, "run")), hub, stop: grantReader, uid: process.getuid(), out: () => {}, listenOverride: ["127.0.0.1:0"], ephemeral: true });
    return { L, hub, seen };
  };
  // (revocation while message 2 is held: the existing session is closed by the recheck, the pending one never opens)
  {
    const { L, hub, seen } = await mkL();
    t.after(() => L.close());
    let release, reached;
    const gate = new Promise((r) => { release = r; }), atM1 = new Promise((r) => { reached = r; });
    const url = await heldResponder(t, F, other, gate, reached);
    const pending = hub.dial({ certBytes: other.bytes, url });
    await atM1;
    chainNow = G.chain; // (the peer's signer is no longer in this host's chain)
    release();
    await assert.rejects(pending, (e) => e instanceof FleetError);
    assert.equal(L.sessions().length, 0, "no live session");
    assert.equal(seen.length, 0, "no handler ran");
    assert.equal(hub.peers.get(other.host), null);
    chainNow = F.chain;
  }
  // (shutdown during the dial's freshness read)
  {
    const O = await hostOn(t, F, other);
    const { L, hub, seen } = await mkL();
    let release, reached;
    const gate = new Promise((r) => { release = r; }), atSync = new Promise((r) => { reached = r; });
    onSync = async () => { reached(); await gate; };
    const pending = hub.dial({ certBytes: other.bytes, url: O.url });
    await atSync;
    await L.close();
    release();
    await assert.rejects(pending, (e) => e instanceof PeerUnreachable);
    assert.equal(L.sessions().length, 0, "no live session");
    assert.equal(seen.length, 0, "no handler ran");
    assert.ok(await until(() => O.accepted.every((s) => s.closed)), "the peer's end is closed too");
    onSync = async () => {};
  }
  // (the chain the dial verifies against is the one after its own re-read)
  {
    const O = await hostOn(t, F, other);
    const { L, hub, seen } = await mkL();
    t.after(() => L.close());
    chainNow = G.chain;
    onSync = async () => { chainNow = F.chain; };
    const s = await hub.dial({ certBytes: other.bytes, url: O.url });
    assert.equal(s.closed, false, "connected on the first attempt");
    assert.equal(seen.length, 1);
    s.close();
    onSync = async () => {};
  }
});

/** A responder holding B's key that answers message 1 and then sends `frames` (encrypted) in the same turn as message 2. */
async function eagerResponder(t, F, B, frames) {
  const srv = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  t.after(() => srv.close());
  await new Promise((r) => srv.once("listening", r));
  srv.on("connection", (ws) => ws.once("message", (d) => {
    const R = responder({ s: B.encKey, prologue: peerPrologue({ fleet: F.fleet, aud: AUD, to: B.host }) });
    R.readMessage1(new Uint8Array(d));
    const r2 = R.writeMessage2(enc(canonText({ host: B.host })));
    ws.send(r2.message, { binary: true });
    for (const f of frames) ws.send(r2.send.encrypt(AD, enc(f)), { binary: true });
  }));
  return `ws://127.0.0.1:${srv.address().port}`;
}

test("frames sent in the same turn as message 2 are not lost: the dialer delivers the first and second encrypted frames in order to its first subscriber", async (t) => {
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await F.mkHost();
  const url = await eagerResponder(t, F, B, ["first frame", "second frame", "third frame"]);
  const s = await A.dial({ bytes: B.bytes, url });
  // (the subscriber comes a little later, as a handler would)
  await new Promise((r) => setTimeout(r, 50));
  const got = [];
  s.deliver((ct) => got.push(dec(s.cipher.receive.decrypt(AD, ct))));
  assert.ok(await until(() => got.length === 3), JSON.stringify(got));
  assert.deepEqual(got, ["first frame", "second frame", "third frame"]);
  s.close();
});

test("a session holds at most EARLY_FRAMES_MAX frames before its first subscriber: one more closes it (1008) rather than growing", async (t) => {
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await F.mkHost();
  const url = await eagerResponder(t, F, B, Array.from({ length: EARLY_FRAMES_MAX + 1 }, (_, i) => `f${i}`));
  // (where the 65th frame lands depends on the reads: still in dialPeer's handoff (the dial refused, limit) or after
  //  the session exists (closed 1008); never an open session holding 65)
  let s = null;
  try { s = await A.dial({ bytes: B.bytes, url }); } catch (e) { assert.equal(e.code, "limit", String(e)); }
  if (s) assert.ok(await until(() => s.closed), "closed past the bound");
  const ok = await A.dial({ bytes: B.bytes, url: await eagerResponder(t, F, B, Array.from({ length: EARLY_FRAMES_MAX }, (_, i) => `g${i}`)) });
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(ok.closed, false, "exactly the bound is held");
  const got = [];
  ok.deliver((ct) => got.push(dec(ok.cipher.receive.decrypt(AD, ct))));
  assert.equal(got.length, EARLY_FRAMES_MAX);
  assert.equal(got.at(-1), `g${EARLY_FRAMES_MAX - 1}`);
  ok.close();
});

/** A stand-in ws for liveSession: an EventEmitter with what liveSession and wsSink use; close/terminate record the code. */
function fakeWs() {
  const ws = new EventEmitter();
  Object.assign(ws, { readyState: 1, bufferedAmount: 0, closedWith: null, resumed: false,
    send(_d, _o, cb) { cb?.(null); }, close(code) { ws.closedWith = code; queueMicrotask(() => ws.emit("close")); }, terminate() { ws.close(1006); }, resume() { ws.resumed = true; } });
  return ws;
}
const fakeReply = () => ({ send: { encrypt: (_a, p) => p }, receive: { decrypt: (_a, c) => c }, handshakeHash: new Uint8Array(32).fill(7) });
const frames = (n) => Array.from({ length: n }, (_, i) => enc(`e${i}`));

test("the handoff's backlog is bounded too (deterministic, no socket timing): a session that inherits more than EARLY_FRAMES_MAX early frames closes 1008 and delivers none; exactly the bound is delivered in order; one more arrival on a full backlog closes it; the socket resumes only once the session exists", async () => {
  const over = fakeWs();
  const s1 = liveSession(over, { kind: "peer", reply: fakeReply(), at: 0, early: frames(EARLY_FRAMES_MAX + 1) });
  assert.equal(over.closedWith, 1008, "an oversized handoff closes 1008");
  const got1 = [];
  s1.deliver((b) => got1.push(b));
  assert.equal(got1.length, 0, "and delivers nothing");
  const full = fakeWs();
  const s2 = liveSession(full, { kind: "peer", reply: fakeReply(), at: 0, early: frames(EARLY_FRAMES_MAX) });
  assert.equal(full.resumed, true);
  assert.equal(full.closedWith, null, "exactly the bound: open");
  const got2 = [];
  s2.deliver((b) => got2.push(dec(b)));
  assert.equal(got2.length, EARLY_FRAMES_MAX);
  assert.equal(got2[0], "e0"); assert.equal(got2.at(-1), `e${EARLY_FRAMES_MAX - 1}`);
  const late = fakeWs();
  liveSession(late, { kind: "peer", reply: fakeReply(), at: 0, early: frames(EARLY_FRAMES_MAX) });
  late.emit("message", enc("one more"));
  assert.equal(late.closedWith, 1008, "one more arrival on a full backlog closes it");
});

test("keepalive: pings a peer that answers keep the session open; a peer gone silent (no pong for deadMs) has its socket ended and the session closed; no ping after the close, and a second keepalive adds none", async () => {
  const pinged = (answer) => {
    const ws = fakeWs();
    ws.pings = 0;
    ws.ping = () => { ws.pings++; if (answer()) queueMicrotask(() => ws.emit("pong")); };
    return ws;
  };
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  let answering = true;
  const ws = pinged(() => answering);
  const s = liveSession(ws, { kind: "peer", reply: fakeReply(), at: 0 });
  const closes = [];
  s.onClose(() => closes.push("closed"));
  s.keepalive(10, 60);
  s.keepalive(10, 60); // (a second call: no second timer)
  await wait(150);
  assert.equal(s.closed, false, "answered: open");
  assert.ok(ws.pings >= 5 && ws.pings <= 16, `one timer's pings (${ws.pings})`);
  answering = false;
  await wait(150);
  assert.equal(s.closed, true, "silent past deadMs: closed");
  assert.equal(ws.closedWith, 1006, "the socket terminated, not a close handshake with a gone peer");
  await wait(5);
  assert.deepEqual(closes, ["closed"]);
  const after = ws.pings;
  await wait(60);
  assert.equal(ws.pings, after, "no ping after the close");
  // (the deadline is its own: with pings far apart, a silent peer is ended deadMs after the start, not at a later tick)
  const ws3 = pinged(() => false);
  const s3 = liveSession(ws3, { kind: "peer", reply: fakeReply(), at: 0 });
  s3.keepalive(400, 40);
  await wait(150);
  assert.equal(s3.closed, true, "ended at its deadline, before the first ping tick");
  // (a session already closed starts none)
  const ws2 = pinged(() => true);
  const s2 = liveSession(ws2, { kind: "peer", reply: fakeReply(), at: 0 });
  s2.close(1000);
  s2.keepalive(10, 60);
  await wait(50);
  assert.equal(ws2.pings, 0);
});

test("keepalive with deadMs 0 (a browser page's): pings, but a session silent past any deadline is never ended by it", async () => {
  const ws = fakeWs();
  ws.pings = 0;
  ws.ping = () => { ws.pings++; }; // (no pong, no frame: an idle page behind a proxy that drops pongs)
  const s = liveSession(ws, { kind: "browser", reply: fakeReply(), at: 0 });
  s.keepalive(10, 0);
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(s.closed, false);
  assert.ok(ws.pings >= 5);
  s.close(1000);
});

test("keepalive: a peer whose pongs never arrive (a proxy drops them) but who keeps sending frames is not cut; once it is silent too, it is", async () => {
  const ws = fakeWs();
  ws.ping = () => {}; // (no pong, ever)
  const s = liveSession(ws, { kind: "browser", reply: fakeReply(), at: 0 });
  s.keepalive(10, 60);
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  for (let i = 0; i < 10; i++) { ws.emit("message", new Uint8Array([1])); await wait(20); } // (200 ms of traffic, past deadMs)
  assert.equal(s.closed, false, "talking: open");
  await wait(150);
  assert.equal(s.closed, true, "silent past deadMs: closed");
});

test("dialPeer's own collection is bounded (deterministic): message 2 and EARLY_FRAMES_MAX + 1 frames in one synchronous burst, before the handoff can run, refuse the dial (limit) and end the socket; exactly the bound is handed over", async (t) => {
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await F.mkHost();
  const fakeClass = (n, ended) => class extends EventEmitter {
    constructor() { super(); queueMicrotask(() => this.emit("open")); }
    send(m1) {
      const R = responder({ s: B.encKey, prologue: peerPrologue({ fleet: F.fleet, aud: AUD, to: B.host }) });
      R.readMessage1(new Uint8Array(m1));
      const r2 = R.writeMessage2(enc(canonText({ host: B.host })));
      this.emit("message", Buffer.from(r2.message), true);
      for (let i = 0; i < n; i++) this.emit("message", Buffer.from(r2.send.encrypt(AD, enc(`b${i}`))), true);
    }
    pause() {} resume() {} close() { ended.push("close"); } terminate() { ended.push("terminate"); }
    get readyState() { return 1; } get bufferedAmount() { return 0; }
  };
  const ended = [];
  await assert.rejects(A.dial({ bytes: B.bytes, url: "ws://127.0.0.1:1" }, { WebSocket: fakeClass(EARLY_FRAMES_MAX + 1, ended) }), (e) => e.code === "limit");
  assert.ok(ended.includes("terminate"), "the socket is ended");
  const ok = await A.dial({ bytes: B.bytes, url: "ws://127.0.0.1:1" }, { WebSocket: fakeClass(EARLY_FRAMES_MAX, []) });
  const got = [];
  ok.deliver((ct) => got.push(dec(ok.cipher.receive.decrypt(AD, ct))));
  assert.equal(got.length, EARLY_FRAMES_MAX);
  assert.equal(got.at(-1), `b${EARLY_FRAMES_MAX - 1}`);
});

test("a socket that is no longer OPEN never becomes a session: message 2 and a close in one read refuse the dial (PeerUnreachable); a dialed session whose socket begins closing before adopt isn't adopted; peerSessions never holds or weighs a closing session, so the working one stays", async (t) => {
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await F.mkHost();
  // (a stand-in socket: message 2, then the close begins at once (CLOSING), or only when told)
  const fakeClass = (state) => class extends EventEmitter {
    constructor() { super(); queueMicrotask(() => this.emit("open")); }
    send(m1) {
      const R = responder({ s: B.encKey, prologue: peerPrologue({ fleet: F.fleet, aud: AUD, to: B.host }) });
      R.readMessage1(new Uint8Array(m1));
      this.emit("message", Buffer.from(R.writeMessage2(enc(canonText({ host: B.host }))).message), true);
      if (state.closeWithM2) state.ready = 2;
    }
    pause() {} resume() {} close() { state.ready = 2; } terminate() { state.ended = true; state.ready = 3; }
    get readyState() { return state.ready; } get bufferedAmount() { return 0; }
  };
  const s1 = { ready: 1, closeWithM2: true };
  await assert.rejects(A.dial({ bytes: B.bytes, url: "ws://127.0.0.1:1" }, { WebSocket: fakeClass(s1) }), (e) => e instanceof PeerUnreachable);
  assert.equal(s1.ended, true, "the socket is ended");
  const s2 = { ready: 1 };
  const sess = await A.dial({ bytes: B.bytes, url: "ws://127.0.0.1:1" }, { WebSocket: fakeClass(s2) });
  s2.ready = 2; // (the close begins before adopt)
  await assert.rejects(A.L.adopt(sess), (e) => e instanceof PeerUnreachable);
  assert.equal(A.L.sessions().length, 0);
  // (the registry: a working session stays when a closing one arrives)
  const me = { host: newId() }, h = newId();
  const P = peerSessions({ self: me });
  const live = fakeSession(h, { dialed: true, stamp: 100 });
  P.add(live);
  const closing = Object.assign(fakeSession(h, { dialed: true, stamp: 101 }), { open: false });
  assert.equal(P.add(closing), live);
  assert.equal(live.closed, false, "the working session isn't evicted (4009)");
  assert.equal(P.get(h), live);
  // (the held one begins closing: it is weighed as gone; a fresh session takes its place and is not closed)
  live.open = false;
  assert.equal(P.get(h), null, "a closing held session isn't answered");
  assert.deepEqual(P.hosts(), [], "nor listed");
  const fresh = fakeSession(h, { dialed: true, stamp: 50 }); // (an older stamp: it would lose to a live held one)
  assert.equal(P.add(fresh), fresh, "kept");
  assert.equal(fresh.closed, false, "not closed 4009");
  assert.equal(P.get(h), fresh);
});

// A test-only self-signed certificate for 127.0.0.1 (not in any trust store; it protects nothing).
const UNTRUSTED_KEY = `-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgxhfCoHMjvKbVMfZF
5qFDGVO3eRJkoSnJBCGH4bAQRtChRANCAAQmueZDcptj0lTNhygQkUG4MYhDR7Uw
g2HLLfi4fSHv6zCHpqu8fYgdJCPtZ/OCDQfdGOZb/veRFwbucDtPciIA
-----END PRIVATE KEY-----`;
const UNTRUSTED_CERT = `-----BEGIN CERTIFICATE-----
MIIBkDCCATagAwIBAgIUe5qecFArKsk0Ts6jAIyNZKUsaRIwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJMTI3LjAuMC4xMCAXDTI2MTIwMjA1MzI1N1oYDzIxMjYxMTA4
MDUzMjU3WjAUMRIwEAYDVQQDDAkxMjcuMC4wLjEwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQmueZDcptj0lTNhygQkUG4MYhDR7Uwg2HLLfi4fSHv6zCHpqu8fYgd
JCPtZ/OCDQfdGOZb/veRFwbucDtPciIAo2QwYjAdBgNVHQ4EFgQUM4LBtq+06tZr
gEml2Db4vjqc8agwHwYDVR0jBBgwFoAUM4LBtq+06tZrgEml2Db4vjqc8agwDwYD
VR0TAQH/BAUwAwEB/zAPBgNVHREECDAGhwR/AAABMAoGCCqGSM49BAMCA0gAMEUC
ICFFByRCCA4ro512gGVo0x2Uks3SSCSfkqte+qcINS98AiEAmnf8FlH6DuvWNR8H
H7oKGp+CVgIa0p/CaM4d89MID1s=
-----END CERTIFICATE-----`;

test("a wss:// candidate's TLS certificate is verified (kept on as defence in depth, beside Noise): a server whose certificate Node doesn't trust fails the dial (PeerUnreachable) before any Noise message reaches it", async (t) => {
  const { createServer } = await import("node:https");
  const F = await fleetOf();
  const A = await hostOn(t, F, await F.mkHost()), B = await F.mkHost();
  const srv = createServer({ key: UNTRUSTED_KEY, cert: UNTRUSTED_CERT });
  const wss = new WebSocketServer({ server: srv });
  let reached = 0;
  wss.on("connection", (ws) => ws.once("message", () => { reached++; }));
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  t.after(() => { wss.close(); srv.close(); });
  await assert.rejects(A.dial({ bytes: B.bytes, url: `wss://127.0.0.1:${srv.address().port}` }), (e) => e instanceof PeerUnreachable);
  assert.equal(reached, 0, "no Noise message 1 was sent");
});

test("a dial its dialer closes gracefully while the listener checks the peer never displaces the working session (reads aren't paused while it waits, so the close is seen and nothing is published); an outbound dial whose heads pass their deadline during the peer check makes no socket (stale_generation)", async (t) => {
  const F = await fleetOf();
  const B = await hostOn(t, F, await F.mkHost());
  // (inbound: a working session, then a newer dial whose dialer sends a normal close while D's peer check is held)
  let hold = null, held;
  const D = await hostOn(t, F, await F.mkHost(), { peerLive: async () => { if (hold) { const h = hold; hold = null; held(); await h; } } });
  await B.dial(D);
  assert.ok(await until(() => D.accepted.length === 1 && D.peers.get(B.host)));
  const working = D.accepted[0];
  let free;
  hold = new Promise((r) => { free = r; });
  const atCheck = new Promise((r) => { held = r; });
  const Closing = class extends WsClient { send(d, o, cb) { super.send(d, o, cb); setTimeout(() => this.close(1000), 30); } };
  const newer = B.dial(D, { WebSocket: Closing });
  newer.catch(() => {});
  await atCheck;
  await new Promise((r) => setTimeout(r, 150)); // (the close frame arrives while D's peer check is held)
  free();
  await assert.rejects(newer, (e) => e instanceof PeerUnreachable);
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(D.accepted.length, 1, "nothing published");
  assert.equal(working.closed, false, "the working session isn't closed (4009)");
  assert.equal(D.peers.get(B.host), working);
  // (outbound: fresh at the start, stale by the end of the peer check)
  let heads = true, made = 0;
  const A = await hostOn(t, F, await F.mkHost());
  const Count = class extends EventEmitter { constructor() { super(); made++; } };
  await assert.rejects(A.dial(B, { freshness: { refresh: async () => true, fresh: () => heads }, peerLive: () => { heads = false; }, WebSocket: Count }), (e) => e.code === "stale_generation");
  assert.equal(made, 0, "no socket");
});

test("a re-read that replaces the chain in the await gap before publication is caught, inbound and outbound: the peer is checked again against the chain now, synchronously with publication, and nothing is published", async (t) => {
  const F = await fleetOf();
  const B = await hostOn(t, F, await F.mkHost());
  const chain0 = F.chain;
  t.after(() => { F.chain = chain0; });
  const revokedIn = new Set();
  // (a re-read as a microtask: it lands while the awaited check resumes, after the check and before publication)
  const swap = (revoke = true) => queueMicrotask(() => { const next = { ...F.chain }; if (revoke) revokedIn.add(next); F.chain = next; });
  // (inbound: the accept's check passes against the chain it began with and schedules a swap that still admits the
  //  peer; that recheck passes and schedules one that revokes it, so only a recheck repeated while the chain changes
  //  sees it)
  let calls = 0;
  const C = await hostOn(t, F, await F.mkHost(), { peerLive: () => {
    const n = calls++;
    if (n < 2) swap(n === 1);
    if (revokedIn.has(F.chain)) throw new FleetError("host_revoked", "revoked in the new chain");
  } });
  await assert.rejects(B.dial(C), (e) => e instanceof PeerUnreachable);
  await new Promise((r) => setTimeout(r, 100));
  assert.equal(calls, 3, "checked again against each new chain");
  assert.equal(C.accepted.length, 0, "nothing published");
  // (outbound: a dialed session whose adopt check passes and schedules the swap isn't adopted)
  F.chain = chain0;
  let armed = false, checks = 0;
  const A = await hostOn(t, F, await F.mkHost(), { peerLive: () => {
    if (!armed) return;
    if (checks++ === 0) swap();
    if (revokedIn.has(F.chain)) throw new FleetError("host_revoked", "revoked in the new chain");
  } });
  const s = await A.dial(B);
  armed = true;
  await assert.rejects(A.L.adopt(s), (e) => e.code === "host_revoked");
  assert.equal(checks, 2, "adopt checked again against the new chain");
  assert.equal(s.closed, true);
  assert.equal(A.L.sessions().length, 0, "not adopted");
});
