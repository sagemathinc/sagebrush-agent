// The host listener (fleet reachability r2.2, approved Nov 30 2026; PR plan #3): the user-mode host's one way in, for
// browsers and for the person's other hosts. It replaces the relay's admission: the host admits every peer itself.
//
// - Where it listens: `listen` in <state>/host.json, a list of "addr:port" literals. The default is 127.0.0.1:7780,
//   where the way in points (our Cloudflare tunnel's connector, `tailscale serve`, the person's proxy, an ssh forward).
//   A VPC or LAN address is listened on only when the person adds it. Plain WebSocket: the protection is Noise IK
//   inside, and TLS, when there is one, ends at the way in.
// - Two paths, nothing else (anything else is a bare 404, before any work):
//   GET /fleet/v1/channel?fleet&aud&session&host&agent&browser_gen&host_gen&resume_n&suite: a browser, through the
//     channel origin only. Origin must be exactly the environment's channel origin (https://channel-dev.sagebrush.space
//     for DEV, https://channel.sagebrush.space for PROD). Message 1 is checked by channel/accept.mjs acceptMessage1
//     (the signed sb.browser-session.v1 record against the pinned chain, the live checks, and the durable
//     compare-and-set that rejects a replayed or stale session) with the prologue built from the query.
//   GET /fleet/v1/peer: another host of the same fleet. No Origin header at all (a browser can't open it). Message 1's
//     payload is that host's certificate: valid in this host's pinned chain, for another host of the same fleet, its
//     enc_key exactly the Noise initiator's static key, its at_ms within PEER_SKEW_MS; then the live check (not
//     revoked).
// - Bounded before authentication (F5): at most `pending` handshakes in flight, `pendingPerSource` from one remote
//   address (loopback, where every tunnel connection arrives, counts only against the global bound), message 1 within
//   handshakeMs of the open (4 s), at most MAX_MESSAGE bytes, one message before message 2. When a bound is full, the
//   oldest connection that hasn't sent message 1 yet (from the same address, if that's the bound hit) is closed to make
//   room, rather than the new one refused: a flood of idle sockets can delay an honest handshake but never starve it
//   (behind a provider's proxy every connection shares one address). One that has sent message 1 is being verified and
//   is never evicted; with none idle, the new one is refused. Message 1's local checks (Noise, the record or the
//   certificate against the pinned chain) run before any freshness re-read, so junk is refused at once and frees its
//   place. A record the local chain can't check yet (device_unknown: a device or binding the re-read may bring) goes on
//   to the re-read, as on main, but stays evictable like an idle connection until the re-read is done. From message 1,
//   after verifyMs (10 s) a handshake still verifying becomes evictable too, so a stalled re-read never holds places a
//   newcomer needs, while a slow re-read that succeeds (two overlapping cycles, several chain pages) still admits when
//   nobody needs its place; after verifyMaxMs (120 s) it is closed (1008) whatever. Every failure before message 2
//   looks the same from outside: the socket closes with 1008 and no reason.
// - After message 2: onSession({ kind, record | peer, cipher: { send, receive }, sink, deliver(fn), closed, close() })
//   hands the transport to the session's owner (the channel's inbox bridge, the remote kernel and terminal, host to
//   host delivery). The freshness loop (freshness.mjs) closes it on revocation or staleness.

import { createServer } from "node:http";
import { isIP } from "node:net";
import WebSocket, { WebSocketServer } from "ws";
import { FleetError, b64, canonText, enc, isId, parseCanonical, refuse, unb64, verifyHostCert } from "../index.mjs";
import { acceptMessage1, hostScopeAllowed, precheckMessage1 } from "../channel/accept.mjs";
import { HOST_SCOPE_KEY, sessionSlot } from "../core/verify.mjs";
import { MAX_MESSAGE, initiator, responder } from "../channel/noise.mjs";

export const LISTEN_DEFAULT = Object.freeze(["127.0.0.1:7780"]);
export const BROWSER_PATH = "/fleet/v1/channel";
export const PEER_PATH = "/fleet/v1/peer";
/** The channel origin per audience (the designed home of the browser's channel). */
export const CHANNEL_ORIGINS = Object.freeze({
  "https://dev.sagebrush.space": "https://channel-dev.sagebrush.space",
  "https://sagebrush.space": "https://channel.sagebrush.space",
});
/**
 * The browser Origins a host admits on its browser path, per its OWN enrolled audience (o.self.aud, never anything in
 * the request), each matched as an exact string: no wildcard, no prefix or suffix, no normalising; a missing Origin or
 * "null" is refused. Security review ruling, Dec 9 2026:
 *   - PROD: the channel origin only, unchanged.
 *   - DEV: the channel origin, and ALSO the site origin, as a DEV ALLOWANCE. The site page holds the bound browser key and
 *     drives the channel today (sagebrush web/workspace/fleet-site-key.ts, fleet/client/web-channel.mjs), so admitting
 *     its origin on DEV gives no page a capability it doesn't already have. The Origin check only keeps other pages from
 *     driving a host's socket; the channel is authenticated by Noise to the certificate's key, the bound key's signature
 *     and the binding live in the verified chain.
 * PROD browser access to hosts is BLOCKED until the channel moves to its own origin (the bound key and the socket in a
 * channel-*.sagebrush.space page, the site talking to it by postMessage): sagemathinc/sagebrush#7864, a launch blocker.
 * Then the DEV allowance goes.
 */
export const BROWSER_ORIGINS = Object.freeze({
  "https://dev.sagebrush.space": Object.freeze(["https://channel-dev.sagebrush.space", "https://dev.sagebrush.space"]),
  "https://sagebrush.space": Object.freeze(["https://channel.sagebrush.space"]),
});
/** The dev audience: the only one a host may admit a loopback page origin for (devPageOrigins). */
export const DEV_AUD = "https://dev.sagebrush.space";
/** A loopback page origin, exactly: http, 127.0.0.1 or localhost, an explicit port, nothing else. */
const LOOPBACK_ORIGIN = /^http:\/\/(127\.0\.0\.1|localhost):([1-9][0-9]{0,4})$/;

/**
 * host.json `dev_page_origins` (DEV ONLY, off by default): the loopback page origins a dev host also admits as a
 * browser's Origin, for a page served from this machine before the channel origin's page exists. At most 4, each
 * exactly http://127.0.0.1:<port> or http://localhost:<port>. Refused outside the dev audience (`aud`, when given).
 */
export function parseDevPageOrigins(v, aud) {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > 4) refuse("bad_form", "dev_page_origins: a list of at most 4 loopback origins");
  for (const x of v) {
    const m = typeof x === "string" ? LOOPBACK_ORIGIN.exec(x) : null;
    // (not port 80: a browser serializes http's default port away, so that Origin would never match)
    if (!m || Number(m[2]) > 65535 || m[2] === "80") refuse("bad_form", "dev_page_origins: each is http://127.0.0.1:<port> or http://localhost:<port> (a port other than 80)");
  }
  if (v.length && aud !== undefined && aud !== DEV_AUD) refuse("bad_form", "dev_page_origins: only a dev host (the dev audience) may admit a loopback page");
  return [...new Set(v)];
}

export const BOUNDS = Object.freeze({ pending: 32, pendingPerSource: 4, handshakeMs: 4_000, verifyMs: 10_000, verifyMaxMs: 120_000, queryMax: 2048 });
export const PEER_SKEW_MS = 5 * 60_000;
/** The close code for a browser session a newer one under the same key replaced (the remote relay's "replaced" too). */
export const CLOSE_REPLACED = 4009;
export const SUITES = Object.freeze(["chachapoly", "aesgcm"]);
const QUERY_KEYS = ["fleet", "aud", "session", "host", "agent", "browser_gen", "host_gen", "resume_n", "suite"];
const COUNT = /^(0|[1-9][0-9]{0,15})$/;

/** `listen` entries, "addr:port" (an IPv6 address in brackets): [{ host, port }], or a FleetError (bad_form). */
export function parseListen(list = LISTEN_DEFAULT, { ephemeral = false } = {}) {
  if (!Array.isArray(list) || list.length > 8) refuse("bad_form", "listen: a list of at most 8 addresses");
  return list.map((x) => {
    const m = typeof x === "string" ? /^(?:\[([0-9a-fA-F:.]+)\]|([0-9.]+)):([0-9]{1,5})$/.exec(x) : null;
    const host = m ? (m[1] ?? m[2]) : null;
    const port = m ? Number(m[3]) : NaN;
    if (!host || isIP(host) === 0 || !((ephemeral ? port >= 0 : port >= 1) && port <= 65535)) refuse("bad_form", `listen: "${String(x).slice(0, 64)}" isn't an address:port literal`);
    return { host, port };
  });
}

/** The browser path's query, exactly its nine fields: the prologue (accept.mjs) and the suite. */
export function parseOpenQuery(search) {
  if (typeof search !== "string" || search.length > BOUNDS.queryMax) refuse("bad_form", "the open's query");
  const q = new URLSearchParams(search);
  const keys = [...q.keys()];
  if (keys.length !== QUERY_KEYS.length || new Set(keys).size !== keys.length || !QUERY_KEYS.every((k) => q.has(k))) refuse("bad_form", "the open's fields");
  const n = (k) => { const v = q.get(k); if (!COUNT.test(v) || !Number.isSafeInteger(Number(v))) refuse("bad_form", `the open's ${k}`); return Number(v); };
  for (const k of ["fleet", "session", "host"]) if (!isId(q.get(k))) refuse("bad_form", `the open's ${k}`);
  // (the agent, or for a host-scope session "@host", which no id can be: accept.mjs matches it to the signed record's scope)
  if (!(isId(q.get("agent")) || q.get("agent") === HOST_SCOPE_KEY)) refuse("bad_form", "the open's agent");
  const suite = q.get("suite");
  if (!SUITES.includes(suite)) refuse("bad_form", "the open's suite");
  return {
    prologue: { fleet: q.get("fleet"), aud: q.get("aud"), session: q.get("session"), host: q.get("host"), agent: q.get("agent"),
      browser_gen: n("browser_gen"), host_gen: n("host_gen"), resume_n: n("resume_n") },
    suite,
  };
}

/** The peer path's prologue: both hosts build it from what each knows (the fleet, the audience and the dialled host). */
export const peerPrologue = ({ fleet, aud, to }) => enc(canonText({ proto: "sagebrush-peer/1", fleet, aud, to }));

/**
 * Check a peer host's message 1 (the responder's side of host to host). ctx: { self: { host, aud, fleet }, encKey,
 * chain, now, peerLive(cert) }. Returns { peer: the verified certificate, reply() } where reply() writes message 2 and
 * returns { message, send, receive }. Every refusal is a FleetError.
 */
/** acceptPeer's local part: Noise, the payload, the clock, the certificate against the pinned chain; no live check
 * (SEC P1: run before the freshness re-read, so junk is refused at once). Returns what acceptPeer goes on with. */
export async function precheckPeer(message1, ctx) {
  const R = responder({ s: ctx.encKey, prologue: peerPrologue({ fleet: ctx.self.fleet, aud: ctx.self.aud, to: ctx.self.host }) });
  const { rs, payload } = R.readMessage1(message1);
  let p;
  try { p = parseCanonical(payload, 32768); } catch { refuse("bad_form", "the peer's payload"); }
  if (!p || typeof p !== "object" || Array.isArray(p) || Object.keys(p).sort().join() !== "at_ms,cert" || typeof p.cert !== "string" || !Number.isSafeInteger(p.at_ms)) refuse("bad_form", "the peer's payload");
  if (Math.abs(ctx.now - p.at_ms) > PEER_SKEW_MS) refuse("clock_skew", "the peer's handshake time");
  const cert = await verifyHostCert(unb64(p.cert), { aud: ctx.self.aud, fleet: ctx.self.fleet, chain: ctx.chain });
  if (cert.body.host === ctx.self.host) refuse("not_granted", "a peer claiming this host");
  if (b64(cert.encRaw) !== b64(rs)) refuse("bad_signature", "the peer's Noise key isn't its certificate's");
  return { R, rs, p, cert };
}

export async function acceptPeer(message1, ctx) {
  const { R, p, cert } = await precheckPeer(message1, ctx);
  await ctx.peerLive(cert, unb64(p.cert));
  let written = false;
  return Object.freeze({
    peer: cert,
    peerBytes: unb64(p.cert),
    /** The dialer's at_ms from message 1: authenticated by the handshake, and the same number on both ends. */
    stamp: p.at_ms,
    reply: () => { if (written) refuse("bad_form", "message 2 is written once"); written = true; return R.writeMessage2(enc(canonText({ host: ctx.self.host }))); },
  });
}

/** A dial that never reached a peer's answer: local and transient (not a refusal; no reasons.json code). */
export class PeerUnreachable extends Error {
  constructor(why) { super(`peer unreachable: ${why}`); this.name = "PeerUnreachable"; this.transient = true; }
}

/** A candidate as dialPeer takes it: ws:// or wss://, a host (a name, an IPv4 literal or a bracketed IPv6), an optional port, an optional single trailing slash; nothing else. */
export const CANDIDATE_URL = /^wss?:\/\/(?:\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?)(?::[0-9]{1,5})?\/?$/;

/** How long dialPeer waits for message 2 (and the socket's open) before it gives up. */
export const DIAL_MS = 10_000;

/**
 * Dial a peer host (the initiator's side of host to host; acceptPeer's mirror). o: { self: { host, aud, fleet },
 * encKey (this host's certified X25519 key), certBytes (this host's sb.host-cert.v1 bytes, message 1's payload),
 * target: { certBytes (the peer's certificate), url (the candidate a caller chose with dialAllowed: ws:// or wss://,
 * no path) }, chain (the pinned chain state, or a function answering it: read AFTER the freshness re-read, so a peer
 * that re-read enrolled is known on the first dial), now, peerLive(cert, certBytes), freshness (freshness.mjs
 * Freshness, as the listener's: re-read first, and refused stale_generation unless fresh), handshakeMs, WebSocket (the
 * rows only: a stand-in client class) }.
 *
 * The session it returns is NOT yet published: the caller must hand it to the listener's adopt(session), which
 * rechecks it against the chain now (the dial may have waited while a recheck revoked the peer) and puts it in the
 * live set the minute loop rechecks (peerLive, freshness: 4001), and then to peerSessions.add. In user mode, hub.dial
 * does all three; dial through it.
 *
 * The peer's Noise key comes from its CERTIFICATE, verified here against the chain, never from the candidate: a bad
 * candidate only fails the handshake. A wss:// candidate's TLS certificate is ALSO verified, by Node's default trust
 * store: an untrusted one fails before any Noise byte (a PeerUnreachable). Noise alone authenticates the peer; the TLS
 * check is kept on as defence in depth, so a wss:// way in needs a publicly trusted certificate (a private network
 * uses ws://, which Noise alone protects). Message 2 must name exactly that host. No Origin header is sent (the listener
 * refuses one on the peer path). Resolves the session (liveSession's shape, kind "peer", dialed: true), or rejects
 * with a FleetError (a refusal: bad_form, not_granted, bad_signature, host_revoked, limit (more than EARLY_FRAMES_MAX
 * frames before the session), ...) or a PeerUnreachable (no
 * socket, no message 2 in time, the socket closed first: a transport fault, never a protocol answer).
 */
export async function dialPeer(o) {
  const now = o.now ?? Date.now;
  if (o.freshness && !(await o.freshness.refresh())) refuse("stale_generation", "the chain and grant heads aren't fresh");
  const chain = typeof o.chain === "function" ? o.chain() : o.chain;
  const peer = await verifyHostCert(o.target.certBytes, { aud: o.self.aud, fleet: o.self.fleet, chain });
  if (peer.body.host === o.self.host) refuse("not_granted", "dialing this host");
  await o.peerLive(peer, o.target.certBytes);
  // (the candidate itself, before the peer path is put on it: a relative resolution would drop its query silently)
  // (the raw string first: URL parsing would normalize away an empty `?` or `#` and resolve `..` segments)
  if (typeof o.target.url !== "string" || !CANDIDATE_URL.test(o.target.url)) refuse("bad_form", "the candidate's url: ws:// or wss://, host and port only");
  let url;
  try { url = new URL(PEER_PATH, o.target.url); } catch { refuse("bad_form", "the candidate's url"); }
  // (the peer check may have taken the heads past their deadline: no socket is made once they are stale)
  if (o.freshness && !o.freshness.fresh()) refuse("stale_generation", "the heads went stale while the peer was checked");
  const I = initiator({ s: o.encKey, rs: peer.encRaw, prologue: peerPrologue({ fleet: o.self.fleet, aud: o.self.aud, to: peer.body.host }) });
  const stamp = now();
  const m1 = I.writeMessage1(enc(canonText({ cert: b64(o.certBytes), at_ms: stamp })));
  const ws = new (o.WebSocket ?? WebSocket)(url, { maxPayload: MAX_MESSAGE, perMessageDeflate: false, followRedirects: false, handshakeTimeout: o.handshakeMs ?? DIAL_MS });
  const unreachable = (why) => new PeerUnreachable(why);
  // (frames after message 2 can arrive in the same read as it: collected here until the session takes the socket over)
  const early = [];
  let gotM2 = false;
  let earlyOver = false;
  const onMessage = (data, isBinary) => {
    if (gotM2) {
      if (earlyOver) return;
      if (early.length >= EARLY_FRAMES_MAX) { earlyOver = true; early.length = 0; ws.terminate(); return; }
      early.push(new Uint8Array(data));
      return;
    }
    gotM2 = true;
    m2Arrived(data, isBinary);
  };
  let m2Arrived;
  const m2 = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { ws.terminate(); reject(unreachable("no message 2 in time")); }, o.handshakeMs ?? DIAL_MS);
    timer.unref?.();
    const done = (f) => { clearTimeout(timer); ws.off("close", onClose); ws.off("error", onError); f(); };
    m2Arrived = (data, isBinary) => done(() => (isBinary ? resolve(new Uint8Array(data)) : (ws.off("message", onMessage), ws.terminate(), reject(unreachable("a text message 2")))));
    const onClose = () => done(() => reject(unreachable("the peer closed the socket")));
    const onError = () => done(() => { ws.terminate(); reject(unreachable("the socket failed")); });
    ws.once("open", () => ws.send(m1, { binary: true }));
    ws.on("message", onMessage); ws.on("close", onClose); ws.on("error", onError);
  });
  let reply, answered;
  try {
    reply = I.readMessage2(m2);
    answered = parseCanonical(reply.payload, 1024);
  } catch (e) { ws.off("message", onMessage); ws.terminate(); throw e instanceof FleetError ? e : new FleetError("bad_form", "the peer's message 2"); }
  if (!answered || typeof answered !== "object" || Array.isArray(answered) || Object.keys(answered).join() !== "host" || answered.host !== peer.body.host) {
    ws.off("message", onMessage); ws.terminate(); refuse("not_granted", "message 2 names another host");
  }
  ws.on("error", () => {});
  if (earlyOver) { ws.off("message", onMessage); refuse("limit", "more frames before the session than EARLY_FRAMES_MAX"); }
  // (message 2 and a close can arrive in one read: a socket no longer OPEN never becomes a session)
  if (ws.readyState !== 1) { ws.off("message", onMessage); ws.terminate(); throw unreachable("the socket closed with message 2"); }
  const sess = liveSession(ws, { kind: "peer", peer, peerBytes: o.target.certBytes, reply, dialed: true, at: now(), stamp, early });
  ws.off("message", onMessage); // (liveSession's own listener is on: nothing is missed between the two)
  return sess;
}

/** Two connections dialed by different hosts whose stamps (the dialers' at_ms) are within this window are a simultaneous dial. */
export const PEER_RACE_MS = 5_000;
/** The close code of a peer session replaced by another with the same host. */
export const SUPERSEDED = 4009;

/**
 * At most one live session per peer host (both directions together). add(session) keeps either the new session or
 * the one already held and closes the other with 4009 (SUPERSEDED). The choice uses ONLY what both ends of each
 * connection hold identically, never a local clock or arrival order, so the two hosts always keep the same one:
 * - each connection's `stamp` (the dialer's at_ms, authenticated in message 1), its dialer (a host id) and its `hash`;
 * - two connections dialed by DIFFERENT hosts with stamps within raceMs are a simultaneous dial: the one dialed by the
 *   lower host id stays;
 * - otherwise the higher stamp (the newer dial) stays; equal stamps fall to the higher hash.
 * Returns the session kept. A session already closed (or whose socket is closing) is never held, never displaces one,
 * and, when it is the one held, is weighed as gone (a fresh session takes its place; get answers null for it): add answers the one held
 * (or null). get(host) answers the live session or null. Every peer session, accepted or dialed, goes through add
 * (user mode: the listener's onSession, and hub.dial for dialed ones).
 */
export function peerSessions({ self, raceMs = PEER_RACE_MS, log = () => {} }) {
  const held = new Map();
  const dialer = (x) => (x.dialed ? self.host : x.peer.body.host);
  /** A session that can still carry frames: not closed, and its socket not closing (`open` false from CLOSING on). */
  const live = (x) => !!x && !x.closed && x.open !== false;
  /** Which of two sessions with one peer stays: a pure function of both connections' shared fields. */
  const winner = (a, b) => {
    const da = dialer(a), db = dialer(b);
    if (da !== db && Math.abs(a.stamp - b.stamp) <= raceMs) return da < db ? a : b;
    if (a.stamp !== b.stamp) return a.stamp > b.stamp ? a : b;
    return a.hash > b.hash ? a : b;
  };
  return Object.freeze({
    add(x) {
      if (x.kind !== "peer") refuse("bad_form", "not a peer session");
      if (!Number.isSafeInteger(x.stamp)) refuse("bad_form", "a peer session's stamp");
      const host = x.peer.body.host;
      const old = held.get(host);
      if (!live(x)) return live(old) ? old : null;
      let keep = x;
      // (a held session whose socket is closing is weighed as gone: a fresh one replaces it rather than lose to it)
      if (live(old) && old !== x) {
        keep = winner(x, old);
        const drop = keep === x ? old : x;
        log({ superseded: host, kept: keep.dialed ? "dialed" : "accepted" });
        drop.close(SUPERSEDED);
      }
      if (keep === x && !x.closed) {
        held.set(host, x);
        x.onClose(() => { if (held.get(host) === x) held.delete(host); });
      }
      return keep;
    },
    get(host) { const x = held.get(host); return live(x) ? x : null; },
    hosts: () => [...held].filter(([, x]) => live(x)).map(([h]) => h),
  });
}

/** A link sink (channel/link.mjs) over a ws socket: write(ct, cb), once(event, fn), end(), destroy(). */
export function wsSink(ws) {
  return {
    write(ct, cb) { ws.send(ct, { binary: true }, (err) => cb?.(err ?? null)); return ws.bufferedAmount < 1 << 20; },
    once(event, fn) { if (event === "drain") { const t = setInterval(() => { if (ws.bufferedAmount === 0 || ws.readyState !== 1) { clearInterval(t); fn(); } }, 20); t.unref?.(); } },
    end() { try { ws.close(1000); } catch { /* (closed) */ } },
    destroy() { try { ws.terminate(); } catch { /* (gone) */ } },
  };
}

/** Frames a session holds before its first deliver() subscriber. */
export const EARLY_FRAMES_MAX = 64;
/** A peer session's keepalive (user mode): a WebSocket ping this often, so a NAT's mapping stays open... */
export const PEER_KEEPALIVE_MS = 25_000;
/** ...and the socket is ended when no pong has come for this long (the peer is gone; the sender dials again). */
export const PEER_DEAD_MS = 90_000;

/**
 * A transport session over an open ws, after message 2, on either side of a handshake: { kind, record, signer,
 * recordBytes, suite, resume_n, peer, peerBytes, cipher: { send, receive }, sink, hash (the Noise handshake hash,
 * base64url: what a host message's `channel` binds to), dialed (this host dialed it), at (when it was established,
 * by this host's clock: local only), stamp (a peer session's: the dialer's at_ms from message 1, the same on both ends),
 * deliver(fn), closed, whenClosed, onClose(fn), close(code), keepalive(intervalMs, deadMs) }. `live`, when given, holds it while it is open.
 */
export function liveSession(ws, f, live = null) {
  const listeners = new Set();
  // (frames before the first deliver() subscriber wait here, in order, at most EARLY_FRAMES_MAX of them; more closes
  //  the session (1008) rather than growing without bound. `f.early`: frames read before the session existed.)
  const inherited = f.early ?? [];
  let backlog = inherited.length <= EARLY_FRAMES_MAX ? [...inherited] : [];
  let over = inherited.length > EARLY_FRAMES_MAX; // (an oversized handoff: closed below, once the session exists)
  let s = null;
  const take = (b) => {
    if (over) return;
    if (backlog === null) { for (const fn of listeners) fn(b); return; }
    if (backlog.length >= EARLY_FRAMES_MAX) { over = true; backlog = []; s?.close(1008); return; }
    backlog.push(b);
  };
  ws.on("message", (d) => take(new Uint8Array(d)));
  let closed = false, closedNow, pinging = null;
  const closedP = new Promise((r) => { closedNow = r; });
  const onClose = new Set();
  s = {
    kind: f.kind, record: f.record ?? null, signer: f.signer ?? null, recordBytes: f.recordBytes ?? null, suite: f.suite ?? null, resume_n: f.resume_n ?? null,
    peer: f.peer ?? null, peerBytes: f.peerBytes ?? null, cipher: { send: f.reply.send, receive: f.reply.receive }, sink: wsSink(ws),
    hash: b64(f.reply.handshakeHash), dialed: f.dialed === true, at: f.at, stamp: f.stamp ?? null,
    // (a browser session's mode, scope and key, from the signed record only (accept.mjs): mode "streams" is the only
    //  one that opens streams; key is its agent, or "@host"; slot is the channel store's: the agent's id for drive,
    //  `<agent>#streams` for its streams, "@host")
    mode: f.scoped?.mode ?? null, scope: f.scoped?.scope ?? null, key: f.scoped?.key ?? null, slot: f.scoped?.slot ?? null,
    /** The signer still an owner (B3): true from admission, false once a recheck of the record against the chain fails. */
    ownerLive: true,
    /** R3: the heads' last fresh read is older than the deadline (staleMs). While suspended, nothing a stream sends is
     *  applied to a kernel or terminal and no stream opens; the next recheck closes the session (4001). */
    get suspended() { return f.freshness ? !f.freshness.fresh() : false; },
    /** The code this end closed it with (4001 revoked, expired, stale or host scope off; 4009 replaced; 1001 the
     *  listener's own shutdown), or null when the transport dropped or the peer closed it. */
    closeCode: null,
    deliver(fn) {
      listeners.add(fn);
      if (over) return () => listeners.delete(fn);
      if (backlog !== null) { const b = backlog; backlog = null; for (const x of b) fn(x); }
      return () => listeners.delete(fn);
    },
    get closed() { return closed; },
    /** Whether the socket is still OPEN: false from the moment a close begins (CLOSING), before `closed` is set. */
    get open() { return !closed && ws.readyState === 1; },
    /** Resolves once the session has closed (the socket ended, a recheck failed, or close()). */
    whenClosed: closedP,
    /**
     * Keep the session alive: a WebSocket ping every intervalMs (the peer's socket answers with a pong by itself, so
     * no frame changes), and the socket ended at once when neither a pong nor any frame has come for deadMs (deadMs 0:
     * no deadline, pings only). Stops when the session closes.
     */
    keepalive(intervalMs = PEER_KEEPALIVE_MS, deadMs = PEER_DEAD_MS) {
      if (closed || pinging) return;
      // (the deadline is its own timer, reset at every pong: the socket ends deadMs after the last sign of life, not
      //  at the next ping tick after it)
      let dead = null;
      const arm = () => {
        if (!deadMs) return;
        if (dead) clearTimeout(dead);
        dead = setTimeout(() => { if (!closed) { closed = true; try { ws.terminate(); } catch { /* (gone) */ } } }, deadMs);
        dead.unref?.();
      };
      arm();
      // (any sign of life resets it: a pong, or any frame from the peer, so a peer whose pongs a proxy drops but who
      //  is talking is never cut)
      ws.on("pong", arm);
      ws.on("message", arm);
      pinging = setInterval(() => { if (!closed) { try { ws.ping(); } catch { /* (closing) */ } } }, intervalMs);
      pinging.unref?.();
      ws.on("close", () => { if (dead) clearTimeout(dead); });
    },
    /** Call fn once the session closes (any number of callbacks); returns an unsubscribe. */
    onClose(fn) { if (closed) { queueMicrotask(fn); return () => {}; } onClose.add(fn); return () => onClose.delete(fn); },
    close(code = 1000) { if (!closed) { closed = true; s.closeCode = code; try { ws.close(code); } catch { /* (gone) */ } } },
  };
  live?.add(s);
  ws.on("close", () => {
    closed = true; live?.delete(s); closedNow();
    if (pinging) { clearInterval(pinging); pinging = null; }
    for (const fn of onClose) { try { fn(); } catch { /* (a callback's own failure) */ } }
  });
  if (over) s.close(1008); // (the handoff already held more than EARLY_FRAMES_MAX frames)
  ws.resume?.(); // (only now: every frame that arrives finds the session in place)
  return s;
}

/**
 * Start the listener. o: { listen (parseListen's input), self: { host, aud, fleet }, encKey, cert (this host's verified
 * certificate), chain() (the pinned chain state now), store (accept.mjs openChannelStore), live(record, { mode, scope, key })
 * (the browser live checks: throws to refuse; host scope has no agent grant to check), currentGrant() (the current verified
 * grant body, or null: host scope is admitted, and kept, only while it says host_engine), allowHostScope() (the local
 * switch, default true: false only narrows), recheckRecord({ recordBytes, suite }) (required, async: the browser's record
 * re-verified against the chain now, so a removed device or an ended binding closes a session, or refuses a handshake whose
 * chain was replaced while it was accepted; a live session is passed itself), peerLive(cert, certBytes) (may be async: the peer's certificate against the chain now), onSession(s), now = Date.now, bounds, origin (default: the
 * audience's channel origin), log(event), freshness (freshness.mjs Freshness, or null in the rows that don't test it),
 * devPageOrigins (parseDevPageOrigins: loopback page origins also admitted, dev audience only), intervalMs }. With
 * freshness: every handshake re-reads first (freshness.admit(), its own read) and is refused unless that read
 * succeeded; every intervalMs while a
 * session is live, a re-read, then every session is rechecked (live or peerLive against the new state) and closed
 * (4001) when it fails or the heads went stale. Resolves { addresses: [{ host, port }], sessions(), recheck(), close() }.
 */
export async function startListener(o) {
  const bounds = { ...BOUNDS, ...(o.bounds ?? {}) };
  // (the admitted Origins, from this host's own audience: BROWSER_ORIGINS; o.origin is a test's single stand-in)
  const admitted = o.origin !== undefined ? [o.origin] : Object.hasOwn(BROWSER_ORIGINS, o.self.aud) ? BROWSER_ORIGINS[o.self.aud] : null;
  if (!admitted || !admitted.length) refuse("bad_form", "listener: no channel origin for this audience");
  // (the browser's Origin: the channel origin, or on a dev host one of its loopback page origins, checked again here)
  const devOrigins = parseDevPageOrigins(o.devPageOrigins, o.self.aud);
  if (devOrigins.length && o.self.aud !== DEV_AUD) refuse("bad_form", "dev_page_origins: only a dev host (the dev audience) may admit a loopback page");
  const origins = new Set([...admitted, ...devOrigins]);
  // (required: without it a removed device or an ended binding would keep its browser session, so there is no default)
  if (typeof o.recheckRecord !== "function") refuse("bad_form", "listener: recheckRecord (the browser's record against the chain now)");
  const now = o.now ?? Date.now;
  const log = o.log ?? (() => {});
  const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_MESSAGE, perMessageDeflate: false });
  let pending = 0;
  const perSource = new Map();
  const idle = new Set(); // (pending connections that haven't sent message 1, oldest first: the ones a full bound evicts)
  const live = new Set();
  let stopped = false;
  const shaking = new Set(); // (sockets whose handshake is under way: close() ends them too)
  const deny = (socket) => { try { socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"); } catch { /* (gone) */ } socket.destroy(); };

  const onUpgrade = (req, socket, head) => {
    let url;
    try { url = new URL(req.url, "http://listener.invalid"); } catch { return deny(socket); }
    const kind = url.pathname === BROWSER_PATH ? "browser" : url.pathname === PEER_PATH ? "peer" : null;
    if (kind === null) return deny(socket);
    // (the browser path: exactly the channel origin; the peer path: no Origin at all, so no page can open it)
    const hasOrigin = Object.hasOwn(req.headers, "origin");
    // (the browser path: exactly one of this host's admitted Origins, as a string; none, "null" or any other is refused)
    const o0 = req.headers.origin;
    if (kind === "browser" ? (typeof o0 !== "string" || o0 === "null" || !origins.has(o0)) : hasOrigin) return deny(socket);
    let open = null;
    if (kind === "browser") { try { open = parseOpenQuery(url.search.slice(1)); } catch { return deny(socket); } } else if (url.search) return deny(socket);
    // (the pre-auth bounds: global, and per remote address unless it's loopback, where a tunnel's connections arrive)
    const src = req.socket.remoteAddress ?? "";
    const loop = src === "127.0.0.1" || src === "::1" || src === "::ffff:127.0.0.1";
    const srcFull = !loop && (perSource.get(src) ?? 0) >= bounds.pendingPerSource;
    // (the oldest idle connection, from this address when its own bound is the one hit, makes room; with none idle the
    //  new one is refused. It is evicted only once this upgrade has succeeded (below), so a request the WebSocket
    //  server rejects (a bad key, version or extension header) never evicts anyone)
    let victim = null;
    if (pending >= bounds.pending || srcFull) {
      for (const e of idle) {
        if (e.released()) { idle.delete(e); continue; } // (never a place already given back: evicting it frees nothing)
        if (!srcFull || e.src === src) { victim = e; break; }
      }
      if (!victim) return deny(socket);
    }
    pending++;
    if (!loop) perSource.set(src, (perSource.get(src) ?? 0) + 1);
    let released = false;
    const entry = { src, evict: null, released: () => released };
    const release = () => {
      if (released) return;
      released = true;
      idle.delete(entry);
      pending--;
      if (!loop) { const n = (perSource.get(src) ?? 1) - 1; if (n > 0) perSource.set(src, n); else perSource.delete(src); }
    };
    entry.evict = () => { release(); socket.destroy(); };
    idle.add(entry);
    // (handleUpgrade calls back synchronously when the upgrade succeeds (no verifyClient here) and not at all when it
    //  rejects the request: then this place is released at once and nobody was evicted. The victim's place is released
    //  synchronously too, and it came from the bound that was hit, so there is room without a second check)
    let upgraded = false;
    wss.handleUpgrade(req, socket, head, (ws) => {
      upgraded = true;
      victim?.evict();
      handshake(ws, kind, open, release, entry);
    });
    if (!upgraded) release();
  };

  const handshake = (ws, kind, open, release, entry) => {
    const fail = (why) => { release(); log({ refused: kind, why }); try { ws.close(1008); } catch { /* (gone) */ } setTimeout(() => ws.terminate(), 1000).unref?.(); };
    if (entry) entry.evict = () => fail("evicted");
    shaking.add(ws);
    // (a socket that closed, or began closing, during an awaited step is never published: checked after every await of
    //  the accept path, so a dead candidate reaches neither message 2 nor onSession)
    let ended = false, published = false;
    const gone = () => ended || ws.readyState !== ws.OPEN;
    const timer = setTimeout(() => fail("timeout"), bounds.handshakeMs);
    timer.unref?.();
    ws.once("message", async (data, isBinary) => {
      clearTimeout(timer);
      if (entry) idle.delete(entry); // (message 1 is here: it's being verified now, and is never evicted)
      // (from message 1 to message 2, verifyMs at most: a handshake stuck in verification gives its place back)
      const evictable = () => { if (entry && !entry.released() && !gone() && !published) idle.add(entry); };
      const verifyTimer = setTimeout(evictable, bounds.verifyMs);
      const verifyMaxTimer = setTimeout(() => { if (!published) { ended = true; fail("verify_timeout"); } }, bounds.verifyMaxMs ?? BOUNDS.verifyMaxMs);
      verifyTimer.unref?.(); verifyMaxTimer.unref?.();
      ws.once("close", () => { clearTimeout(verifyTimer); clearTimeout(verifyMaxTimer); });
      if (!isBinary) return fail("text");
      // (not paused while the accept awaits, so a close is seen at once; a second message before message 2 is
      //  refused, as no initiator has transport keys before it: the one-message bound)
      const early = () => fail("early");
      ws.once("message", early);
      const m1 = new Uint8Array(data);
      let reply, record = null, peer = null, peerBytes = null, signer = null, recordBytes = null, suite = null, scoped = null, stamp = null;
      try {
        // (SEC P1: message 1's local checks first, against the pinned chain, before any re-read over the network:
        //  junk is refused here, at once, and gives its place back)
        // (one signed at a chain seq past the local head can't be checked until the re-read: it goes on to it, as on
        //  main, but stays evictable until it's verified, so such records, forged or not, can't hold places an honest
        //  handshake needs)
        try {
          if (kind === "browser") await precheckMessage1(m1, { self: o.self, prologue: open.prologue, suite: open.suite, encKey: o.encKey, cert: o.cert, chain: o.chain(), now: now(),
            currentGrant: o.currentGrant ?? (() => null), allowHostScope: o.allowHostScope?.() ?? true });
          else await precheckPeer(m1, { self: o.self, encKey: o.encKey, chain: o.chain(), now: now() });
        } catch (e) {
          if (e?.code !== "device_unknown") throw e;
          evictable();
        }
        if (gone()) return fail("closed");
        if (o.freshness && !(await o.freshness.admit())) refuse("stale_generation", "the chain and grant heads aren't fresh");
        if (gone()) return fail("closed");
        if (entry) idle.delete(entry);
        clearTimeout(verifyTimer); // (past the re-read: being verified, never evicted again)
        if (kind === "browser") {
          const chain = o.chain();
          const a = await acceptMessage1(m1, { self: o.self, prologue: open.prologue, suite: open.suite, encKey: o.encKey, cert: o.cert, chain, store: o.store, now: now(), live: o.live,
            currentGrant: o.currentGrant ?? (() => null), allowHostScope: o.allowHostScope?.() ?? true });
          if (gone()) return fail("closed");
          if (a.refused) { ws.send(a.reply().message, { binary: true }); return fail("resume_n"); }
          // (as for a peer: a re-read may have replaced the chain while the record was verified, so the record is
          //  verified again against the chain now (a removed device or an ended binding), repeating while it changes;
          //  the loop's last test is synchronous with publication)
          for (let c = chain; c !== o.chain();) {
            c = o.chain();
            await o.recheckRecord({ recordBytes: a.recordBytes, suite: open.suite });
            if (gone()) return fail("closed");
          }
          record = a.record; signer = a.signer; recordBytes = a.recordBytes; suite = open.suite; reply = a.reply();
          const key = a.scope === "host" ? HOST_SCOPE_KEY : a.record.agent;
          scoped = Object.freeze({ mode: a.mode, scope: a.scope, key, slot: sessionSlot({ mode: a.mode, scope: a.scope, key }) });
        } else {
          const chain = o.chain();
          const a = await acceptPeer(m1, { self: o.self, encKey: o.encKey, chain, now: now(), peerLive: o.peerLive });
          if (gone()) return fail("closed");
          // (a re-read may have replaced the chain while the peer was checked: checked again against the chain now,
          //  repeating while it changes. The loop's last test is synchronous with everything after it, so no unchecked
          //  chain can slip in between the check and the publication)
          for (let c = chain; c !== o.chain();) {
            c = o.chain();
            await o.peerLive(a.peer, a.peerBytes);
            if (gone()) return fail("closed");
          }
          peer = a.peer; peerBytes = a.peerBytes; stamp = a.stamp; reply = a.reply();
        }
        if (kind === "browser") o.live(record, scoped); // (the record's live rule once more, after the last await, with its scope)
        // (and host scope's admission once more: acceptMessage1 sampled the grant and the local switch before its awaits)
        if (kind === "browser" && scoped?.scope === "host" && !hostScopeAllowed(o.currentGrant?.() ?? null, o.allowHostScope?.() ?? true)) refuse("not_granted", "host-scope sessions aren't granted on this host");
        // (and the slot still this session's, at this counter: a newer session (or resume) committed while this handshake
        //  awaited is the slot's now, and this one is refused rather than published over it)
        if (kind === "browser") {
          const cur = o.store.get?.()?.agents?.[scoped.slot]?.live;
          if (!cur || cur.session !== record.session || cur.browser_gen !== record.browser_gen || cur.resume_n !== (open?.prologue.resume_n ?? 0)) refuse("browser_gen_stale", "a newer session holds the slot");
        }
      } catch (e) { return fail(e instanceof FleetError ? e.code : "error"); }
      // (and once more right before committing: nothing awaits after this point. Heads that went stale while the
      //  handshake waited (a recheck closed every session meanwhile) get no message 2 either)
      if (gone()) return fail("closed");
      if (o.freshness && !o.freshness.fresh()) return fail("stale_generation");
      ws.off("message", early);
      ws.send(reply.message, { binary: true });
      release();
      shaking.delete(ws);
      published = true;
      const s = liveSession(ws, { kind, record, signer, recordBytes, suite, resume_n: open?.prologue.resume_n ?? null, peer, peerBytes, reply, dialed: false, at: now(), stamp, scoped, freshness: o.freshness }, live);
      // (one live session per slot, as the channel store keeps it: a newer session in the same slot ends the older socket
      //  at once, 4009, rather than leaving a cipher the store no longer holds live; an agent's drive and streams
      //  sessions are two slots, so neither replaces the other)
      if (kind === "browser") for (const o2 of live) if (o2.kind === "browser" && o2.slot === s.slot && o2 !== s) { log({ closed: "browser", why: "replaced" }); o2.close(CLOSE_REPLACED); }
      // (and the record's own window: the session ends at not_after_ms, not only at the next recheck)
      const expiry = kind === "browser" ? setTimeout(() => { log({ closed: "browser", why: "expired" }); s.close(4001); }, Math.max(0, Math.min(record.not_after_ms - now(), 2 ** 31 - 1))) : null;
      expiry?.unref?.();
      s.onClose(() => clearTimeout(expiry));
      log({ accepted: kind, agent: record?.agent ?? null, host: peer?.body?.host ?? null });
      o.onSession(s);
    });
    // (a candidate gone before message 2 is logged, so an awaited step's later answer finds it ended)
    ws.on("close", () => { if (!ended) { ended = true; if (!published) log({ ended: kind }); } clearTimeout(timer); release(); shaking.delete(ws); });
    ws.on("error", () => {});
  };

  // (the re-read loop: every intervalMs while any session is live)
  const recheck = async () => {
    if (live.size === 0) return;
    const fresh = o.freshness ? await o.freshness.refresh() : true;
    for (const s of [...live]) {
      let ok = fresh;
      if (ok) {
        try {
          if (s.kind === "browser") {
            if (now() >= s.record.not_after_ms) refuse("grant_expired", "outside the record's window");
            try { await o.recheckRecord(s); } catch (e) { s.ownerLive = false; throw e; }
            o.live(s.record, { mode: s.mode, scope: s.scope, key: s.key });
            // (host scope exists only while the current grant says host_engine and the local switch allows it: off, the
            //  whole host-scope session ends, not only its kernel and terminal streams)
            if (s.scope === "host" && !hostScopeAllowed(o.currentGrant?.() ?? null, o.allowHostScope?.() ?? true)) refuse("not_granted", "host scope is off");
          } else await o.peerLive(s.peer, s.peerBytes);
        } catch { ok = false; }
      }
      if (!ok) { log({ closed: s.kind, why: fresh ? "revoked" : "stale" }); s.close(4001); }
    }
  };
  const loop = setInterval(() => { recheck().catch(() => {}); }, o.intervalMs ?? 60_000);
  loop.unref?.();

  const servers = [];
  for (const a of parseListen(o.listen, { ephemeral: o.ephemeral === true })) { // (ephemeral: port 0, the rows only)
    const srv = createServer((req, res) => { res.writeHead(404, { "content-length": "0", connection: "close" }); res.end(); });
    srv.headersTimeout = 5000; srv.requestTimeout = 5000; srv.maxHeadersCount = 32;
    srv.on("upgrade", onUpgrade);
    await new Promise((resolve, reject) => { srv.once("error", reject); srv.listen(a.port, a.host, () => { srv.off("error", reject); resolve(); }); });
    servers.push(srv);
  }
  return {
    addresses: () => servers.map((s) => { const x = s.address(); return { host: x.address, port: x.port }; }),
    sessions: () => [...live],
    /**
     * A peer session this host dialed (dialPeer), into the live set: the minute loop rechecks it as it does an accepted
     * one (peerLive, freshness), and close() ends it. First it is rechecked against the chain now, since the dial may
     * have waited while a recheck revoked the peer: refused, it is closed (4001) and the refusal thrown. Heads gone stale
     * meanwhile (Freshness.fresh(), no re-read) close it too (4001, stale_generation). A listener closed meanwhile closes
     * it (1001), and a session already closed isn't taken: both a PeerUnreachable. Resolves the session.
     */
    async adopt(s) {
      if (s?.kind !== "peer" || s.dialed !== true) refuse("bad_form", "adopt: a dialed peer session");
      const gone = (why, code) => { s.close(code); throw new PeerUnreachable(why); };
      // (peerLive against the chain now, again while a re-read replaces it; the loop's last test is synchronous with
      //  the publication below, so no unchecked chain can slip in after the last await)
      try { for (let c = null; c !== o.chain();) { c = o.chain(); await o.peerLive(s.peer, s.peerBytes); } } catch (e) { log({ closed: "peer", why: "revoked" }); s.close(4001); throw e; }
      if (stopped) gone("the listener has closed", 1001);
      if (o.freshness && !o.freshness.fresh()) { s.close(4001); refuse("stale_generation", "the heads went stale while the dial was pending"); }
      if (s.closed || s.open === false) gone("the session's socket closed before it was adopted", 1000);
      live.add(s); s.onClose(() => live.delete(s));
      return s;
    },
    recheck,
    async close() {
      stopped = true;
      clearInterval(loop);
      for (const s of live) s.close(1001);
      for (const ws of shaking) ws.terminate();
      wss.close();
      await Promise.all(servers.map((srv) => new Promise((r) => { srv.close(() => r()); srv.closeAllConnections?.(); })));
    },
  };
}
