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
//   handshakeMs of the open, at most MAX_MESSAGE bytes, one message before message 2. Every failure before message 2
//   looks the same from outside: the socket closes with 1008 and no reason.
// - After message 2: onSession({ kind, record | peer, cipher: { send, receive }, sink, deliver(fn), closed, close() })
//   hands the transport to the session's owner (the channel's inbox bridge, the remote kernel and terminal, host to
//   host delivery). The freshness loop (freshness.mjs) closes it on revocation or staleness.

import { createServer } from "node:http";
import { isIP } from "node:net";
import { WebSocketServer } from "ws";
import { FleetError, b64, canonText, enc, isId, parseCanonical, refuse, unb64, verifyHostCert } from "../index.mjs";
import { acceptMessage1, hostScopeAllowed } from "../channel/accept.mjs";
import { HOST_SCOPE_KEY, sessionSlot } from "../core/verify.mjs";
import { MAX_MESSAGE, responder } from "../channel/noise.mjs";

export const LISTEN_DEFAULT = Object.freeze(["127.0.0.1:7780"]);
export const BROWSER_PATH = "/fleet/v1/channel";
export const PEER_PATH = "/fleet/v1/peer";
/** The channel origin per audience: the only Origin a browser handshake may carry. */
export const CHANNEL_ORIGINS = Object.freeze({
  "https://dev.sagebrush.space": "https://channel-dev.sagebrush.space",
  "https://sagebrush.space": "https://channel.sagebrush.space",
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

export const BOUNDS = Object.freeze({ pending: 32, pendingPerSource: 4, handshakeMs: 10_000, queryMax: 2048 });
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
export async function acceptPeer(message1, ctx) {
  const R = responder({ s: ctx.encKey, prologue: peerPrologue({ fleet: ctx.self.fleet, aud: ctx.self.aud, to: ctx.self.host }) });
  const { rs, payload } = R.readMessage1(message1);
  let p;
  try { p = parseCanonical(payload, 32768); } catch { refuse("bad_form", "the peer's payload"); }
  if (!p || typeof p !== "object" || Array.isArray(p) || Object.keys(p).sort().join() !== "at_ms,cert" || typeof p.cert !== "string" || !Number.isSafeInteger(p.at_ms)) refuse("bad_form", "the peer's payload");
  if (Math.abs(ctx.now - p.at_ms) > PEER_SKEW_MS) refuse("clock_skew", "the peer's handshake time");
  const cert = await verifyHostCert(unb64(p.cert), { aud: ctx.self.aud, fleet: ctx.self.fleet, chain: ctx.chain });
  if (cert.body.host === ctx.self.host) refuse("not_granted", "a peer claiming this host");
  if (b64(cert.encRaw) !== b64(rs)) refuse("bad_signature", "the peer's Noise key isn't its certificate's");
  await ctx.peerLive(cert, unb64(p.cert));
  let written = false;
  return Object.freeze({
    peer: cert,
    peerBytes: unb64(p.cert),
    reply: () => { if (written) refuse("bad_form", "message 2 is written once"); written = true; return R.writeMessage2(enc(canonText({ host: ctx.self.host }))); },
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

/**
 * Start the listener. o: { listen (parseListen's input), self: { host, aud, fleet }, encKey, cert (this host's verified
 * certificate), chain() (the pinned chain state now), store (accept.mjs openChannelStore), live(record, { mode, scope, key })
 * (the browser live checks: throws to refuse; host scope has no agent grant to check), currentGrant() (the current verified
 * grant body, or null: host scope is admitted, and kept, only while it says host_engine), allowHostScope() (the local
 * switch, default true: false only narrows), recheckRecord(session) (optional, async: the browser's record re-verified against
 * the chain now, so a removed device or an ended binding closes it), peerLive(cert, certBytes) (may be async: the peer's certificate against the chain now), onSession(s), now = Date.now, bounds, origin (default: the
 * audience's channel origin), log(event), freshness (freshness.mjs Freshness, or null in the rows that don't test it),
 * devPageOrigins (parseDevPageOrigins: loopback page origins also admitted, dev audience only), intervalMs }. With
 * freshness: every handshake re-reads first (freshness.admit(), its own read) and is refused unless that read
 * succeeded; every intervalMs while a
 * session is live, a re-read, then every session is rechecked (live or peerLive against the new state) and closed
 * (4001) when it fails or the heads went stale. Resolves { addresses: [{ host, port }], sessions(), recheck(), close() }.
 */
export async function startListener(o) {
  const bounds = { ...BOUNDS, ...(o.bounds ?? {}) };
  const origin = o.origin ?? CHANNEL_ORIGINS[o.self.aud];
  if (!origin) refuse("bad_form", "listener: no channel origin for this audience");
  // (the browser's Origin: the channel origin, or on a dev host one of its loopback page origins, checked again here)
  const devOrigins = parseDevPageOrigins(o.devPageOrigins, o.self.aud);
  if (devOrigins.length && o.self.aud !== DEV_AUD) refuse("bad_form", "dev_page_origins: only a dev host (the dev audience) may admit a loopback page");
  const origins = new Set([origin, ...devOrigins]);
  const now = o.now ?? Date.now;
  const log = o.log ?? (() => {});
  const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_MESSAGE, perMessageDeflate: false });
  let pending = 0;
  const perSource = new Map();
  const live = new Set();
  const deny = (socket) => { try { socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"); } catch { /* (gone) */ } socket.destroy(); };

  const onUpgrade = (req, socket, head) => {
    let url;
    try { url = new URL(req.url, "http://listener.invalid"); } catch { return deny(socket); }
    const kind = url.pathname === BROWSER_PATH ? "browser" : url.pathname === PEER_PATH ? "peer" : null;
    if (kind === null) return deny(socket);
    // (the browser path: exactly the channel origin; the peer path: no Origin at all, so no page can open it)
    const hasOrigin = Object.hasOwn(req.headers, "origin");
    if (kind === "browser" ? !origins.has(req.headers.origin) : hasOrigin) return deny(socket);
    let open = null;
    if (kind === "browser") { try { open = parseOpenQuery(url.search.slice(1)); } catch { return deny(socket); } } else if (url.search) return deny(socket);
    // (the pre-auth bounds: global, and per remote address unless it's loopback, where a tunnel's connections arrive)
    const src = req.socket.remoteAddress ?? "";
    const loop = src === "127.0.0.1" || src === "::1" || src === "::ffff:127.0.0.1";
    if (pending >= bounds.pending || (!loop && (perSource.get(src) ?? 0) >= bounds.pendingPerSource)) return deny(socket);
    pending++;
    if (!loop) perSource.set(src, (perSource.get(src) ?? 0) + 1);
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      pending--;
      if (!loop) { const n = (perSource.get(src) ?? 1) - 1; if (n > 0) perSource.set(src, n); else perSource.delete(src); }
    };
    wss.handleUpgrade(req, socket, head, (ws) => handshake(ws, kind, open, release));
  };

  const handshake = (ws, kind, open, release) => {
    const fail = (why) => { release(); log({ refused: kind, why }); try { ws.close(1008); } catch { /* (gone) */ } setTimeout(() => ws.terminate(), 1000).unref?.(); };
    // (SEC B at b0faba2: a socket that closed, or began closing, during an awaited step is never published; checked
    //  after every await of the accept path, so a dead candidate reaches neither onSession nor message 2)
    let ended = false, published = false;
    const gone = () => ended || ws.readyState !== ws.OPEN;
    const timer = setTimeout(() => fail("timeout"), bounds.handshakeMs);
    timer.unref?.();
    ws.once("message", async (data, isBinary) => {
      clearTimeout(timer);
      if (!isBinary) return fail("text");
      // (not paused while the accept awaits, so a close is seen at once; a second message before message 2 is
      //  refused, as no initiator has transport keys before it: the one-message bound)
      const early = () => fail("early");
      ws.once("message", early);
      const m1 = new Uint8Array(data);
      let reply, record = null, peer = null, peerBytes = null, signer = null, recordBytes = null, suite = null, scoped = null;
      try {
        if (o.freshness && !(await o.freshness.admit())) refuse("stale_generation", "the chain and grant heads aren't fresh");
        if (gone()) return fail("closed");
        if (kind === "browser") {
          const a = await acceptMessage1(m1, { self: o.self, prologue: open.prologue, suite: open.suite, encKey: o.encKey, cert: o.cert, chain: o.chain(), store: o.store, now: now(), live: o.live,
            currentGrant: o.currentGrant ?? (() => null), allowHostScope: o.allowHostScope?.() ?? true });
          if (gone()) return fail("closed");
          if (a.refused) { ws.send(a.reply().message, { binary: true }); return fail("resume_n"); }
          record = a.record; signer = a.signer; recordBytes = a.recordBytes; suite = open.suite; reply = a.reply();
          const key = a.scope === "host" ? HOST_SCOPE_KEY : a.record.agent;
          scoped = Object.freeze({ mode: a.mode, scope: a.scope, key, slot: sessionSlot({ mode: a.mode, scope: a.scope, key }) });
        } else {
          const a = await acceptPeer(m1, { self: o.self, encKey: o.encKey, chain: o.chain(), now: now(), peerLive: o.peerLive });
          if (gone()) return fail("closed");
          peer = a.peer; peerBytes = a.peerBytes; reply = a.reply();
        }
      } catch (e) { return fail(e instanceof FleetError ? e.code : "error"); }
      if (gone()) return fail("closed"); // (and once more right before committing to the session: nothing awaits after it)
      ws.off("message", early);
      ws.send(reply.message, { binary: true });
      release();
      published = true;
      const listeners = new Set();
      ws.on("message", (d) => { for (const fn of listeners) fn(new Uint8Array(d)); });
      let closed = false, closedNow;
      const closedP = new Promise((r) => { closedNow = r; });
      const onClose = new Set();
      const s = {
        kind, record, signer, recordBytes, suite, resume_n: open?.prologue.resume_n ?? null, peer, peerBytes, cipher: { send: reply.send, receive: reply.receive }, sink: wsSink(ws),
        // (a browser session's mode, scope and key, from the signed record only (accept.mjs): mode "streams" is the only
        //  one that opens streams; key is its agent, or "@host"; slot is the channel store's: the agent's id for drive,
        //  `<agent>#streams` for its streams, "@host")
        mode: scoped?.mode ?? null, scope: scoped?.scope ?? null, key: scoped?.key ?? null, slot: scoped?.slot ?? null,
        /** The signer still an owner (B3): true from admission, false once a recheck of the record against the chain fails. */
        ownerLive: true,
        /** R3: the heads' last fresh read is older than the deadline (staleMs). While suspended, nothing a stream sends is
         *  applied to a kernel or terminal and no stream opens; the next recheck closes the session (4001). */
        get suspended() { return o.freshness ? !o.freshness.fresh() : false; },
        deliver(fn) { listeners.add(fn); return () => listeners.delete(fn); },
        get closed() { return closed; },
        /** Resolves once the session has closed (the socket ended, a recheck failed, or close()). */
        whenClosed: closedP,
        /** Call fn once the session closes (any number of callbacks); returns an unsubscribe. */
        onClose(fn) { if (closed) { queueMicrotask(fn); return () => {}; } onClose.add(fn); return () => onClose.delete(fn); },
        /** The code this end closed it with (4001 revoked, expired, stale or host scope off; 4009 replaced; 1001 the
         *  listener's own shutdown), or null when the transport dropped or the peer closed it. */
        closeCode: null,
        close(code = 1000) { if (!closed) { closed = true; s.closeCode = code; try { ws.close(code); } catch { /* (gone) */ } } },
      };
      // (one live session per slot, as the channel store keeps it: a newer session in the same slot ends the older socket
      //  at once, 4009, rather than leaving a cipher the store no longer holds live; an agent's drive and streams
      //  sessions are two slots, so neither replaces the other)
      if (kind === "browser") for (const o2 of live) if (o2.kind === "browser" && o2.slot === s.slot && o2 !== s) { log({ closed: "browser", why: "replaced" }); o2.close(CLOSE_REPLACED); }
      live.add(s);
      // (and the record's own window: the session ends at not_after_ms, not only at the next recheck)
      const expiry = kind === "browser" ? setTimeout(() => { log({ closed: "browser", why: "expired" }); s.close(4001); }, Math.max(0, Math.min(record.not_after_ms - now(), 2 ** 31 - 1))) : null;
      expiry?.unref?.();
      ws.on("close", () => {
        clearTimeout(expiry);
        closed = true; live.delete(s); closedNow();
        for (const fn of onClose) { try { fn(); } catch { /* (a callback's own failure) */ } }
      });
      log({ accepted: kind, agent: record?.agent ?? null, host: peer?.body?.host ?? null });
      o.onSession(s);
    });
    // (a candidate gone before message 2 is logged, so an awaited step's later answer finds it ended)
    ws.on("close", () => { if (!ended) { ended = true; if (!published) log({ ended: kind }); } clearTimeout(timer); release(); });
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
            if (o.recheckRecord) { try { await o.recheckRecord(s); } catch (e) { s.ownerLive = false; throw e; } }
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
    recheck,
    async close() {
      clearInterval(loop);
      for (const s of live) s.close(1001);
      wss.close();
      await Promise.all(servers.map((srv) => new Promise((r) => { srv.close(() => r()); srv.closeAllConnections?.(); })));
    },
  };
}
