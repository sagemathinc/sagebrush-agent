// The host-local relay (remote engine over the host channel d2, PR #7b): the routing subset of the cloud relay
// (sagebrush web/cloud/remote/relay.ts, a port) for ONE runner, the host's own `sagebrush remote --relay-fd 3` child
// (remote-runner.mjs), and pages that are #8a channel streams instead of WebSockets. The runner's protocol is
// unchanged (sagebrush/remote/relay.py's header): the host plays the relay.
//
// Kept from relay.ts, each with its tests (SEC B: the dropped list below is exhaustive):
// - controls recognized only by the exact leading bytes {"relay":", strict-parsed (<= 256 bytes, `relay` first, the op's
//   keys in order, values checked, the one serialization); each op from one side only (runner: close, ack, ping; page:
//   ack, ping); an application message from a page with a top-level `relay` key is refused 1008 (R17-CONTROL);
// - generations: each page's gen is never reused while this host's state lives (the high-water mark persisted under
//   <state>/remote/gen before the page-open goes out); `<gen>\n` on every application message on the runner leg, added
//   to a page's and taken off the runner's; a runner message for no live page is answered dropped {gen, bytes};
// - channels and their leg limits: `kernel` (the gateway: the page's hello, then g.* RPCs; M1's kernel stream), one page
//   at a time, a newer one replacing the older (its page-close first, 4009, "superseded" on the old stream); `terminal`,
//   at most 4 (a fifth is refused "limit", #8a §8, where relay.ts made the oldest give way); `engine` (kept with its
//   tests, served only with `engine: true`, routed from no stream yet): sgen per notebook (persisted, increasing) and
//   cgen assigned here, the newer page for a notebook replacing the older, at most ENGINE_PAGES notebooks;
// - caps per channel and direction (1009); text, and binary only for engine pages and only from a runner that serves
//   them (1003; 1008 for a runner's binary to another page); per-leg rate buckets (4008);
// - receiver windows and receipts: everything sent to a receiver is charged its bytes + 256; a receipt after every
//   min(1 MiB, window/4); acks only of tokens issued to that receiver, cumulative; a message that would overrun the
//   receiver's window (or find 16 tokens out) closes its SENDER 1013, unsent;
// - heartbeats and dead legs: pings answered here with a pong charged like any control; a leg with no valid ping for
//   40 s is dead (the runner 4001, a page 1001); relay.py pings every 15 s;
// - close codes: 4000 closed by the runner, 4001 the runner gone, 4009 replaced, 1001/1003/1007/1008/1009/1013/4008
//   as relay.ts; plus, here, 4403 (the stream closed "engine-off") when the engine right goes (B4) and 4401 when the
//   session's owner is no longer live or a resume is refused.
// Dropped (no meaning on a single person-owned host, design d2 "What it drops"): account and session auth (the
// channel's admission replaces it), the day budget and its byte leases and queues (4429), multi-runner replacement
// (4009 for the peer), enrollment and challenges, D1 usage rows, the sync generation checks (cgen therefore never
// advances here: it is the persisted value, 1 by default).
//
// The engine right (B4, settled Dec 1): the host's CURRENT signed grant's `host_engine === true` (absent: false), AND the
// local switch (host.json; it can only narrow, never enable). Losing either ends every page ("engine-off"): at once for
// the local switch, and at the next recheckEngine() (called by tick()) for a new grant.
// TODO(fleet2): a grant-change event from the grant executor, so a grant turning it off closes pages at once. Until it
// exists the daemon MUST call relay.tick() every 5 s or less: tick() is also what re-checks every session's owner and
// its record's and binding's expiry (registerRemote's recheck), and finds dead legs.
//
// Admission (SEC A's R2/B1-B4 and SEC's final conditions): registerRemote below. Three-client rule (claude, codex,
// opencode): n/a, the kernel and terminal path involves no agent runtime.

import fs from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { allowsStreams, sessionScope as coreSessionScope } from "../index.mjs";
import { writeDurable } from "./store.mjs";

// ---- caps, copied from sagebrush web/cloud/remote/relay-caps.ts (RELAY_CAPS.runner, RUNNER_ENGINE_FRAME,
//      ENGINE_ENTRIES, PEER_WINDOW.runner, ENGINE_BUDGET_DEFAULTS.pages) and relay.ts (RELAY_LIMITS, RELAY_ACCOUNTING)
export const ENGINE_FRAME = 4 * 1024 * 1024 - 2048;
export const ENGINE_ENTRIES = Object.freeze(["sagebrush-python", "sagebrush-sage", "sagebrush-magma", "sagebrush-matlab", "python"]);
export const RELAY_CAPS = Object.freeze({
  kernel: Object.freeze({ legs: 1, pageToPeer: Math.round(2.25 * 1024 * 1024) + 64 * 1024, peerToPage: 1024 * 1024, window: 8 * 1024 * 1024 }),
  engine: Object.freeze({ legs: 1, pageToPeer: ENGINE_FRAME, peerToPage: ENGINE_FRAME, window: 8 * 1024 * 1024 }), // (legs: per notebook)
  terminal: Object.freeze({ legs: 4, pageToPeer: 65536, peerToPage: 65536, window: 1024 * 1024 }),
});
export const PEER_WINDOW = 8 * 1024 * 1024;
export const ENGINE_PAGES = 64;
export const RELAY_LIMITS = Object.freeze({ control: 256, prefix: 17, tokens: 16, receiptEvery: 1024 * 1024, overhead: 256 });
export const RELAY_ACCOUNTING = Object.freeze({ rate: 50, burst: 200, deadMs: 40_000 });
export const CLOSE = Object.freeze({ closedByPeer: 4000, runnerGone: 4001, replaced: 4009, engineOff: 4403, ownerGone: 4401 });
/** The relay channel each #8a stream type opens (M1: the kernel stream is the gateway's kernel channel).
 * TODO(remote-compute): engine pages once the runner has a kernel factory (remote r3.3 P2). */
export const STREAM_CHAN = Object.freeze({ kernel: "kernel", terminal: "terminal" });
export const NB = /^[A-Za-z0-9_-]{1,43}$/;

const SAFE = 2 ** 53 - 1;
const CONTROL = '{"relay":"';
const PREFIX = /^([1-9][0-9]{0,15})\n/;
const PING = '{"relay":"ping"}';
const PONG = '{"relay":"pong"}';
const enc = new TextEncoder();
const bytes = (s) => (typeof s === "string" ? enc.encode(s).length : s.byteLength);
const isBytes = (x) => x instanceof Uint8Array;
/** Bytes after an ASCII prefix (relay.ts prefixed). */
const prefixed = (head, body) => {
  const out = new Uint8Array(head.length + body.length);
  for (let i = 0; i < head.length; i++) out[i] = head.charCodeAt(i);
  out.set(body, head.length);
  return out;
};
const b64url = (b) => Buffer.from(b).toString("base64url");
const own = (o, k) => Object.hasOwn(o, k);

export const PEER_OPS = Object.freeze({ close: ["gen"], ack: ["r"], ping: [] });
export const PAGE_OPS = Object.freeze({ ack: ["r"], ping: [] });

/** A control message, strictly (relay.ts parseControl), or null. `ops`: the ops this side may send, with their keys. */
export function parseControl(text, ops) {
  if (typeof text !== "string" || !text.startsWith(CONTROL) || bytes(text) > RELAY_LIMITS.control) return null;
  let v;
  try { v = JSON.parse(text); } catch { return null; }
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  const op = v.relay;
  if (typeof op !== "string" || !own(ops, op)) return null;
  if (Object.keys(v).join() !== ["relay", ...ops[op]].join()) return null;
  for (const k of ops[op]) {
    const x = v[k];
    if (k === "gen" && !(Number.isInteger(x) && x >= 1 && x <= SAFE)) return null;
    if (k === "r" && !(typeof x === "string" && /^[A-Za-z0-9_-]{22}$/.test(x))) return null;
  }
  // (the one serialization: no whitespace, no escapes, no duplicate keys, integers only)
  return JSON.stringify(v) === text ? v : null;
}

/** A runner's text: { control }, { gen, payload }, or null (1008). */
export function classifyPeer(text) {
  if (text.startsWith(CONTROL)) {
    const c = parseControl(text, PEER_OPS);
    return c ? { control: c } : null;
  }
  const m = PREFIX.exec(text.slice(0, RELAY_LIMITS.prefix));
  const gen = m ? Number(m[1]) : NaN;
  return m && gen <= SAFE ? { gen, payload: text.slice(m[0].length) } : null;
}

/** A runner's binary message (engine pages only): its generation from the same ASCII prefix in its first 17 bytes, and
 * the rest, unread; or null (1008). Never a control: controls are text. */
export function classifyPeerBinary(raw) {
  const head = String.fromCharCode(...raw.subarray(0, Math.min(RELAY_LIMITS.prefix, raw.length)));
  const m = PREFIX.exec(head);
  const gen = m ? Number(m[1]) : NaN;
  return m && gen <= SAFE ? { gen, payload: raw.subarray(m[0].length) } : null;
}

/** Whether a page's application message has a top-level `relay` key (R17-CONTROL: never forwarded). */
export function hasRelayKey(text) {
  if (!text.includes('"relay"') && !text.includes("\\u")) return false; // (cheap: the key can't be there)
  let v;
  try { v = JSON.parse(text); } catch { return false; }
  return v !== null && typeof v === "object" && !Array.isArray(v) && own(v, "relay");
}

const newRx = () => ({ sent: 0, acked: 0, since: 0, tokens: [] });

/** The engine right in a host grant body: `host_engine === true`; absent, or anything else, is false. */
export const grantHostEngine = (grant) => grant !== null && typeof grant === "object" && grant.host_engine === true;

/**
 * The relay. o: { dir (the state's remote/ directory, made 0700), now = Date.now, rate ({ rate, burst }), token()
 * (a receipt token: 22 base64url chars), hostGrant() (the host's current verified grant body, or null), localEngine
 * (host.json's switch; default true: it only narrows), engine (whether engine pages are served, and so binary taken
 * from the runner; default false in M1) }. Its runner leg: attachRunner(sink); its pages: openPage(...). A sink is
 * { send(text | Uint8Array), close(code, reason) }.
 */
export class HostRelay {
  constructor({ dir, now = Date.now, rate = RELAY_ACCOUNTING, token = () => b64url(randomBytes(16)), hostGrant = () => null, localEngine = true, engine = false } = {}) {
    this.dir = dir;
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.now = now;
    this.rate = rate;
    this.token = token;
    this.hostGrant = hostGrant;
    this.localEngine = localEngine === true;
    this.engine = engine === true;
    this.runner = null;
    this.pages = new Map(); // gen -> page
    this.checks = new Set(); // (each registered session's recheck(), run by tick())
    this.stats = { suspendedDrops: { kernel: 0, engine: 0, terminal: 0 }, dropped: 0 };
    this.genHigh = readCount(join(dir, "gen"));
    this.cgen = readCount(join(dir, "cgen")) || 1;
    this.sgens = readSgens(join(dir, "sgen.json"));
  }

  // ---- generations: persisted before they are used, so never reused across a daemon restart
  nextGen() {
    if (this.genHigh >= SAFE) throw new Error("generations exhausted"); // (checked before anything is written)
    const g = this.genHigh + 1;
    writeDurable(this.dir, "gen", `${g}\n`);
    this.genHigh = g;
    return g;
  }
  nextSgen(nb) {
    if (!NB.test(nb)) throw new Error("a notebook id");
    const prev = own(this.sgens, nb) ? this.sgens[nb] : 0; // (the map was checked whole at load: a positive safe integer)
    if (prev >= SAFE) throw new Error(`the notebook's session generations are exhausted`);
    const next = { ...this.sgens, [nb]: prev + 1 };
    writeDurable(this.dir, "sgen.json", JSON.stringify(next));
    this.sgens = next;
    return prev + 1;
  }

  // ---- legs
  /** The runner leg (one at a time: a new one ends the old, its pages with it). Returns { receive(text), gone(), fail(code, reason) }. */
  attachRunner(sink) {
    if (this.runner) this.endRunner(this.runner, CLOSE.runnerGone, "another runner leg");
    const r = { leg: "runner", sink, pending: [], busy: false, dropped: false, closeAfter: null, rx: newRx(), ping: this.now(), bucket: { t: this.rate.burst, at: this.now() }, ended: false };
    this.runner = r;
    return { receive: (text) => this.fromRunner(r, text), gone: () => this.runnerGone(r), fail: (code, reason) => this.endRunner(r, code, reason) };
  }

  /**
   * A page: { chan: "engine" | "terminal", nb, entry (engine only), sink, owner (any key: closePagesOf's), suspended()
   * }. Returns { page: { gen, receive(text), gone() } }, or { refused: "limit" }, or { error: { code, reason } }.
   */
  openPage({ chan, nb, entry, sink, owner = null, suspended = () => false }) {
    if (!own(RELAY_CAPS, chan) || (chan === "engine" && !this.engine)) return { error: { code: 1008, reason: "an unknown channel" } };
    if (chan === "engine" && !(typeof nb === "string" && NB.test(nb) && ENGINE_ENTRIES.includes(entry))) return { error: { code: 1008, reason: "an engine page's notebook and entry" } };
    if (!this.engineAllowed()) return { error: { code: CLOSE.engineOff, reason: "engine-off" } };
    const runner = this.runner;
    if (!runner || runner.ended) return { error: { code: CLOSE.runnerGone, reason: "the remote isn't connected" } };
    const live = [...this.pages.values()].filter((p) => !p.ended && p.chan === chan);
    let mine = [];
    if (chan === "engine") {
      mine = live.filter((p) => p.nb === nb);
      if (live.length - mine.length >= ENGINE_PAGES) return { refused: "limit" };
    } else if (chan === "terminal" && live.length >= RELAY_CAPS[chan].legs) return { refused: "limit" };
    // (the kernel channel: at most `legs`, the oldest giving way, as relay.ts's acceptPage)
    if (chan === "kernel") mine = live.sort((a, b) => a.gen - b.gen).slice(0, Math.max(0, live.length - RELAY_CAPS.kernel.legs + 1));
    let gen, sgen;
    try {
      gen = this.nextGen();
      if (chan === "engine") sgen = this.nextSgen(nb);
    } catch { return { error: { code: 1011, reason: "the host's generations can't advance" } }; }
    const t0 = this.now();
    const p = { leg: "page", gen, conn: b64url(randomBytes(12)), chan, sink, owner, suspended, pending: [], busy: false, dropped: false, closeAfter: null, rx: newRx(), ping: t0, bucket: { t: this.rate.burst, at: t0 }, ended: false };
    if (chan === "engine") Object.assign(p, { nb, entry, sgen, cgen: this.cgen });
    // (the notebook's older page, whatever its entry (or the older kernel page), ends first: its page-close first)
    for (const old of mine) this.endPage(old, CLOSE.replaced, "opened in another page", true);
    this.pages.set(gen, p);
    const open = chan === "engine"
      ? { relay: "page-open", conn: p.conn, kind: "runner", chan, gen, nb, entry, sgen: p.sgen, cgen: p.cgen }
      : { relay: "page-open", conn: p.conn, kind: "runner", chan, gen };
    this.sendControl(runner, runner, JSON.stringify(open));
    if (chan === "engine" && !p.ended) this.sendControl(p, p, JSON.stringify({ relay: "engine", sgen: p.sgen, cgen: p.cgen }));
    return { page: { gen, chan, sgen: p.sgen, cgen: p.cgen, receive: (text) => this.fromPage(p, text), gone: () => this.pageGone(p), fail: (code, reason) => this.endPage(p, code, reason, true), get ended() { return p.ended; } } };
  }

  /** The engine right now: the current grant's host_engine AND the local switch. A failing grant read is false. */
  engineAllowed() {
    if (!this.localEngine) return false;
    try { return grantHostEngine(this.hostGrant()); } catch { return false; }
  }
  /** The local switch (host.json): off ends every page and refuses new ones; on admits again only with the grant's. */
  setLocalEngine(on) {
    this.localEngine = on === true;
    this.recheckEngine();
  }
  /** Without the engine right, every page ends (4403, "engine-off" on its stream). Returns the right. */
  recheckEngine() {
    const ok = this.engineAllowed();
    if (!ok) for (const p of this.livePages()) this.endPage(p, CLOSE.engineOff, "engine-off", true);
    return ok;
  }
  /** End every page of `owner` (a session's close or revocation; the kernels keep running: the runner decides). */
  closePagesOf(owner, code = 1001, reason = "the session closed") {
    for (const p of this.livePages()) if (p.owner === owner) this.endPage(p, code, reason, true);
  }
  /** The relay's own limit for a new page of `chan`, known before the open is accepted: "limit", or null. (The kernel
   *  channel and a notebook's own engine page replace instead.) */
  limitFor(chan, nb) {
    const live = this.livePages().filter((p) => p.chan === chan);
    if (chan === "terminal") return live.length >= RELAY_CAPS.terminal.legs ? "limit" : null;
    if (chan === "engine") return live.filter((p) => p.nb !== nb).length >= ENGINE_PAGES ? "limit" : null;
    return null;
  }
  livePages() { return [...this.pages.values()].filter((p) => !p.ended); }

  /** Dead legs (relay.ts alarm): call every few seconds. The runner 4001, a page 1001, after deadMs without a ping. */
  tick() {
    this.recheckEngine();
    for (const check of [...this.checks]) { try { check(); } catch { /* (a session's own failure) */ } }
    const now = this.now();
    const r = this.runner;
    if (r && !r.ended && now - r.ping >= RELAY_ACCOUNTING.deadMs) this.endRunner(r, CLOSE.runnerGone, "no ping for 40 s");
    for (const p of this.livePages()) if (now - p.ping >= RELAY_ACCOUNTING.deadMs) this.endPage(p, 1001, "no ping for 40 s", true);
  }

  // ---- inbound
  bucketOk(leg) {
    const { rate, burst } = this.rate;
    const now = this.now();
    const t = Math.min(burst, leg.bucket.t + ((now - leg.bucket.at) * rate) / 1000);
    if (t < 1) return false;
    leg.bucket = { t: t - 1, at: now };
    return true;
  }

  fromRunner(r, text) {
    if (r.ended || r !== this.runner) return;
    const binary = typeof text !== "string";
    if (binary && !(this.engine && isBytes(text))) return this.endRunner(r, 1003, "text messages only");
    if (!this.bucketOk(r)) return this.endRunner(r, 4008, "rate");
    const k = binary ? classifyPeerBinary(text) : classifyPeer(text);
    if (!k) return this.endRunner(r, 1008, "neither a control nor a prefixed application message");
    if (k.control) {
      const c = k.control;
      if (c.relay === "ping") { r.ping = this.now(); this.sendControl(r, r, PONG); return; }
      if (c.relay === "close") {
        const p = this.pages.get(c.gen);
        if (p && !p.ended) this.endPage(p, CLOSE.closedByPeer, "closed by the remote", true);
        return;
      }
      return this.ack(r, c.r);
    }
    const { gen, payload } = k;
    const n = bytes(payload);
    const p = this.pages.get(gen);
    if (!p || p.ended) {
      this.stats.dropped++;
      this.sendControl(r, r, JSON.stringify({ relay: "dropped", gen, bytes: n }));
      return;
    }
    if (binary && p.chan !== "engine") return this.endRunner(r, 1008, "a binary message for a page that isn't an engine page");
    const caps = RELAY_CAPS[p.chan];
    if (n > caps.peerToPage) return this.endRunner(r, 1009, "a message over its channel's cap");
    this.forward(r, p, payload, n, caps.window);
  }

  fromPage(p, text) {
    if (p.ended) return;
    const binary = typeof text !== "string";
    if (binary && !(p.chan === "engine" && isBytes(text))) return this.endPage(p, 1003, "text messages only", true);
    if (!this.bucketOk(p)) return this.endPage(p, 4008, "rate", true);
    if (!binary && text.startsWith(CONTROL)) {
      const c = parseControl(text, PAGE_OPS);
      if (!c) return this.endPage(p, 1008, "a malformed control", true);
      if (c.relay === "ping") { p.ping = this.now(); this.sendControl(p, p, PONG); return; }
      return this.ack(p, c.r);
    }
    // (R17-CONTROL: a page can't forge the relay's controls toward the runner)
    if (!binary && hasRelayKey(text)) return this.endPage(p, 1008, "an application message with a top-level relay key", true);
    // (R3: while the session is suspended, nothing a page sends reaches the kernel or terminal; the relay never parses
    //  application messages, so it can't tell an execute or a keystroke from the rest: it drops them all, counted)
    if (p.suspended()) { this.stats.suspendedDrops[p.chan]++; return; }
    const r = this.runner;
    if (!r || r.ended) return this.endPage(p, CLOSE.runnerGone, "the remote isn't connected", false);
    const n = bytes(text);
    if (n > RELAY_CAPS[p.chan].pageToPeer) return this.endPage(p, 1009, "a message over its channel's cap", true);
    const head = `${p.gen}\n`; // (ASCII: its bytes are its length)
    this.forward(p, r, binary ? prefixed(head, text) : head + text, head.length + n, PEER_WINDOW);
  }

  ack(leg, r) {
    const i = leg.rx.tokens.findIndex(([t]) => t === r);
    if (i < 0) return this.end(leg, 1008, "an unknown receipt");
    leg.rx.acked = Math.max(leg.rx.acked, leg.rx.tokens[i][1]);
    leg.rx.tokens.splice(0, i + 1);
  }

  // ---- outbound, charged (relay.ts forward, push, sendControl)
  forward(from, to, text, n, window) {
    const rx = to.rx;
    const w = n + RELAY_LIMITS.overhead;
    if (rx.sent - rx.acked + w > window || rx.tokens.length >= RELAY_LIMITS.tokens) {
      this.end(from, 1013, "the receiver isn't reading");
      return false;
    }
    return this.push(to, text, w, window);
  }
  push(to, text, w, window) {
    if (to.ended || to.dropped) return false;
    if (!this.deliver(to, text)) return false;
    const rx = to.rx;
    rx.sent += w;
    rx.since += w;
    if (rx.since >= Math.min(RELAY_LIMITS.receiptEvery, window / 4) && rx.tokens.length < RELAY_LIMITS.tokens) {
      const r = this.token();
      rx.tokens.push([r, rx.sent]);
      rx.since = 0;
      this.deliver(to, JSON.stringify({ relay: "receipt", r, upto: rx.sent }));
    }
    return true;
  }

  // ---- delivery: a sink's send may be asynchronous (#8a's st.send resolves once queued within credit). Each leg's
  //      sends are serialized: the next starts only when the one before has resolved, so a lost message is never
  //      followed by a later one; a send that throws or rejects fails its leg with the relay's backpressure code
  //      (a page 1013 and its page-close to the runner; the runner leg 1013), and whatever waited behind it is dropped.
  //      What waits here is bounded by the leg's window: every queued message was charged against it.
  deliver(to, msg) {
    if (to.dropped) return false;
    if (to.busy) { to.pending.push(msg); return true; }
    return this.sendNow(to, msg);
  }
  sendNow(to, msg) {
    let r;
    try { r = to.sink.send(msg); } catch { this.sendFailed(to); return false; }
    if (r && typeof r.then === "function") {
      to.busy = true;
      r.then(() => this.drainOut(to), () => this.sendFailed(to));
    }
    return true;
  }
  drainOut(to) {
    to.busy = false;
    while (!to.dropped && !to.busy && to.pending.length) this.sendNow(to, to.pending.shift());
    if (!to.busy && !to.dropped && to.closeAfter) this.finalClose(to);
  }
  sendFailed(to) {
    if (to.dropped) return;
    const was = to.ended;
    to.dropped = true;
    to.busy = false;
    to.pending = [];
    if (to.leg === "runner") this.endRunner(to, 1013, "the runner's leg isn't taking messages");
    else if (!was) this.endPage(to, 1013, "the page isn't reading", true);
    else if (to.closeAfter) this.finalClose(to); // (ended gracefully, its tail lost: the close goes now)
  }
  /** The sink's close, once: after the queued sends for a graceful end (closed by the runner), else at once. */
  finalClose(to) {
    const c = to.closeAfter;
    to.closeAfter = null;
    to.dropped = true;
    to.pending = [];
    if (c) { try { to.sink.close(c.code, c.reason); } catch { /* (gone) */ } }
  }
  sendControl(offender, to, text) {
    const window = to.leg === "page" ? RELAY_CAPS[to.chan].window : PEER_WINDOW;
    const w = bytes(text) + RELAY_LIMITS.overhead;
    if (to.rx.sent - to.rx.acked + w > window) {
      this.end(offender, 1013, "the receiver isn't reading");
      return false;
    }
    return this.push(to, text, w, window);
  }

  // ---- ends
  end(leg, code, reason) { if (leg.leg === "runner") this.endRunner(leg, code, reason); else this.endPage(leg, code, reason, true); }
  /** End a page from here: marked first; `announce` sends the runner its page-close. */
  endPage(p, code, reason, announce) {
    if (p.ended) return;
    p.ended = true;
    this.pages.delete(p.gen);
    p.closeAfter = { code, reason };
    // (closed by the runner: what it sent before its close is delivered first; any other end is at once, the rest
    //  dropped)
    if (!(code === CLOSE.closedByPeer && p.busy && !p.dropped)) this.finalClose(p);
    if (announce) this.pageClose(p);
  }
  /** The page's own end (its stream closed): its page-close to the runner, once. */
  pageGone(p) {
    if (p.ended) return;
    p.ended = true;
    p.dropped = true; // (its stream is gone: nothing more is sent to it)
    p.pending = [];
    this.pages.delete(p.gen);
    this.pageClose(p);
  }
  pageClose(p) {
    const r = this.runner;
    if (r && !r.ended) this.sendControl(r, r, JSON.stringify({ relay: "page-close", conn: p.conn, gen: p.gen }));
  }
  endRunner(r, code, reason) {
    if (r.ended) return;
    r.ended = true;
    if (this.runner === r) this.runner = null;
    r.closeAfter = { code, reason };
    this.finalClose(r);
    for (const p of this.livePages()) this.endPage(p, CLOSE.runnerGone, "the remote disconnected", false);
  }
  runnerGone(r) { this.endRunner(r, CLOSE.runnerGone, "the remote disconnected"); }
}

function readCount(path) {
  try {
    const t = fs.readFileSync(path, "utf8");
    if (!/^(0|[1-9][0-9]{0,15})\n?$/.test(t) || !Number.isSafeInteger(Number(t.trim()))) throw new Error(`${path}: not a count`);
    return Number(t.trim());
  } catch (e) {
    if (e?.code === "ENOENT") return 0;
    throw e; // (a damaged high-water mark: never guess one, which could reuse a generation)
  }
}

/**
 * The persisted session generations: a closed map, checked WHOLE at load (every key a notebook id, every value a
 * positive safe integer, nothing else); any damage throws, as the gen high-water mark does: a guessed value could
 * reuse a generation. Absent: {}.
 */
function readSgens(path) {
  let text;
  try { text = fs.readFileSync(path, "utf8"); } catch (e) { if (e?.code === "ENOENT") return Object.create(null); throw e; }
  let v;
  try { v = JSON.parse(text); } catch { throw new Error(`${path}: not JSON`); }
  if (v === null || typeof v !== "object" || Array.isArray(v) || Object.getPrototypeOf(v) !== Object.prototype) throw new Error(`${path}: not a map`);
  const out = Object.create(null);
  for (const [k, n] of Object.entries(v)) {
    if (!NB.test(k)) throw new Error(`${path}: a key that isn't a notebook id`);
    if (!Number.isSafeInteger(n) || n < 1) throw new Error(`${path}: ${k}'s generation isn't a positive safe integer`);
    out[k] = n;
  }
  return out;
}

// ---- admission and the stream handlers ------------------------------------------------------------------------------

// The person's kernel and terminal versus an agent's own computation (SEC, Dec 1). The person-only rule here is ONLY
// channel admission for `kernel` and `terminal` streams: an agent may still run the engine as its own processes in its
// own workspace (the sagebrush CLI or Python package, its own notebooks and kernels, under its permission tiers), and
// nothing here sees or touches those. What an agent can't do is open, attach to or resume the person's host-scope
// kernel or terminal; and no local process of its can be attached or rebound to a person's session: the only way a page
// (and so a kernel binding) comes into being is a host-scope channel stream through registerRemote. No API here takes a
// local pid, socket or fd; the runner's one socket is the supervisor's (remote-runner.mjs), close-on-exec on the host's
// side. Results reach the person through chat, artifacts or files.
//
// The dispatch matrix (SEC final #4, corrected): the channel's stream types are a closed set of five (chat, fleet,
// files, kernel, terminal); host scope may open all five, agent scope never kernel or terminal. #7b owns only kernel and
// terminal, so only they are here: each needs host scope AND the grant's host_engine AND a live owner, re-checked at
// every open. chat, fleet and files are other PRs' handlers and their own matrices.
export const STREAM_SCOPES = Object.freeze({ kernel: "host", terminal: "host" });

/**
 * A hub session's scope, by #235's one definition (SEC N2; never the open's meta, nothing local): the host's verified
 * accept result carries `mode` and `scope` (acceptMessage1, from core's sessionScope of the signed record) beside the
 * `record`. Its scope counts only when ALL hold: allowsStreams(session) (the result's mode and the signed record's both
 * "streams"), and core's sessionScope(session.record) (its refusal: null) agreeing with session.scope. "host" or
 * "agent"; anything missing, unknown or disagreeing is null, which no kernel or terminal admits.
 */
export function verifiedScope(session) {
  if (session === null || typeof session !== "object" || !allowsStreams(session)) return null;
  let core;
  try { core = coreSessionScope(session.record); } catch { return null; }
  return core && (core.scope === "host" || core.scope === "agent") && session.scope === core.scope ? core.scope : null;
}

/** For #7b's types: null when `type` may open on this session's verified scope, else the refuse reason
 * ("no-engine-right"; a type that isn't kernel or terminal is "unknown-type" here: never this module's to admit). */
export function admitType(type, session) {
  if (typeof type !== "string" || !own(STREAM_SCOPES, type)) return "unknown-type";
  return verifiedScope(session) === STREAM_SCOPES[type] ? null : "no-engine-right";
}

/**
 * A relay close code as the stream's close (#233's CLOSE_REASONS: done, error, cancel, superseded), the code and the
 * relay's reason in its detail (#233 at 24efab9): 4000 and 1000 "done"; 4009 "superseded"; losing the engine right
 * "engine-off" (both server-only close reasons); anything else "error".
 */
export function streamClose(code, reason) {
  const r = code === CLOSE.closedByPeer || code === 1000 ? "done" : code === CLOSE.replaced ? "superseded" : code === CLOSE.engineOff ? "engine-off" : "error";
  return { reason: r, detail: `${code} ${reason}`.slice(0, 512) };
}

// (the open's meta: kernel {} or {nb, entry}, validated but selecting nothing in M1; terminal {})
const META_KEYS = Object.freeze({ kernel: ["", "entry,nb"], terminal: [""] });
const metaOk = (type, meta) => meta !== null && typeof meta === "object" && !Array.isArray(meta) && META_KEYS[type].includes(Object.keys(meta).sort().join())
  && (!own(meta, "nb") || (typeof meta.nb === "string" && NB.test(meta.nb) && ENGINE_ENTRIES.includes(meta.entry)));
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Register the kernel and terminal handlers on ONE session's streams (#233's streams({ role: "server" }), per session):
 * handle(type, run, { accept }). accept(meta, type) decides every open before open_ok and before any data can flow:
 * the type's scope from the verified accept result (verifiedScope), then the session still usable, then the engine right (the grant's
 * host_engine AND the local switch: "engine-off"), then the owner live ("no-engine-right"), then the meta ("forbidden"), then the relay's own limit ("limit").
 * run(stream, meta) then binds the stream to one relay page. o: { session (the listener's: mode, scope, record, signer),
 * isOwnerLive(session) (the signer still an enrolled, unremoved owner device or a live binding rooted in one, B3;
 * default: refuse), isSuspended() (default: session.suspended === true), audit(event), now }. Returns { recheck(),
 * resume(resumed), close(), pages() }.
 */
export function registerRemote(streams, relay, o) {
  const session = o.session;
  const now = o.now ?? Date.now;
  // TODO(fleet2): the hub's own liveness for a host-scope signer (openByDevice/openByBound against the chain now); until
  // then the caller injects it, and without one every open is refused.
  const isOwnerLive = o.isOwnerLive ?? (() => false);
  // TODO(fleet2): the session's suspend signal (R3: the 5-minute freshness deadline); until then `session.suspended`
  // or an injected isSuspended().
  const isSuspended = o.isSuspended ?? (() => session.suspended === true);
  const audit = o.audit ?? (() => {});
  const original = { scope: verifiedScope(session), fleet: session.record?.fleet, host: session.record?.host };
  const key = {}; // (this session's pages, for closePagesOf)
  let dead = false;
  const owner = () => {
    const w = session.signer ?? {};
    const id = (x, k) => (typeof x === "string" ? x : x?.id ?? x?.[k] ?? null);
    return w.binding ? `binding:${id(w.binding, "binding")}` : w.device ? `device:${id(w.device, "device")}` : null;
  };
  // (R4: who, which session and generation, what, and the outcome; never a message's contents)
  const event = (type, outcome, reason) => {
    try {
      audit({ remote: outcome, session: session.record?.session ?? null, browser_gen: session.record?.browser_gen ?? null, owner: owner(), host: original.host ?? null,
        scope: original.scope, type, ...(reason ? { reason } : {}), at: now() });
    } catch { /* (the audit sink's own failure) */ }
  };
  // (R3: the record's not_after_ms, and a bound signer's binding's; a record without one is expired: fail closed)
  const expiresAt = () => {
    const r = session.record?.not_after_ms;
    let at = Number.isSafeInteger(r) ? r : -Infinity;
    const b = session.signer?.binding;
    if (b && typeof b === "object") at = Math.min(at, Number.isSafeInteger(b.not_after_ms) ? b.not_after_ms : -Infinity);
    return at;
  };
  const expired = () => now() >= expiresAt();
  const decide = (meta, type) => {
    const by = admitType(type, session);
    if (by) return by;
    if (dead || expired()) return "forbidden";
    // (R3, the accepted ruling: a suspended session, past the 5-minute freshness deadline, opens nothing either)
    if (isSuspended()) return "forbidden";
    if (!relay.engineAllowed()) return "engine-off";
    if (!isOwnerLive(session)) return "no-engine-right";
    if (!metaOk(type, meta)) return "forbidden";
    // (the relay's own limit, known now: refused before open_ok, #233's refuse "limit")
    return relay.limitFor(STREAM_CHAN[type], meta.nb) ?? true;
  };
  const accept = (meta, type) => {
    let ok;
    try { ok = decide(meta, type); } catch { ok = "forbidden"; }
    if (ok !== true) event(type, "refuse", ok);
    return ok;
  };

  const run = (type) => async (st, meta) => {
    let closed = false;
    const closeStream = (code, reason) => {
      if (closed) return;
      closed = true;
      const c = streamClose(code, reason);
      event(type, "close", c.detail);
      try { st.close(c.reason, c.detail); } catch { /* (gone) */ }
    };
    // (a send's promise goes back to the relay, which serializes them and fails the page on a rejection)
    const sink = { send: (msg) => st.send(typeof msg === "string" ? enc.encode(msg) : msg), close: closeStream };
    // (the engine right and the owner again, at the bind: accept may have been decided a moment ago)
    const again = decide(meta, type);
    if (again === "limit") return closeStream(1013, `limit: at most ${RELAY_CAPS[STREAM_CHAN[type]].legs} ${type} pages`);
    if (again !== true) return closeStream(again === "engine-off" ? CLOSE.engineOff : CLOSE.ownerGone, again);
    const r = relay.openPage({ chan: STREAM_CHAN[type], nb: meta.nb, entry: meta.entry, sink, owner: key, suspended: isSuspended });
    // (a limit reached between accept and here, by another session's open: the stream closes with it named)
    if (r.refused) return closeStream(1013, `limit: at most ${RELAY_CAPS[STREAM_CHAN[type]].legs} ${type} pages`);
    if (r.error) return closeStream(r.error.code, r.error.reason);
    const page = r.page;
    event(type, "open");
    try {
      for await (const chunk of st) {
        if (page.ended) break;
        // (#233's data messages are bytes: text on the kernel and terminal channels, so UTF-8 or 1007; an engine page's
        //  text/binary distinction needs a flag #233 doesn't have yet)
        let msg = chunk;
        if (typeof chunk !== "string" && page.chan !== "engine") { try { msg = utf8.decode(chunk); } catch { page.fail(1007, "a message that isn't UTF-8"); break; } }
        page.receive(msg);
      }
    } catch { /* (the stream failed: as its close) */ }
    if (!page.ended) { page.gone(); if (!closed) { closed = true; event(type, "close", "done"); } }
  };
  for (const type of Object.keys(STREAM_CHAN)) streams.handle(type, run(type), { accept });

  const closeAll = (code, reason) => relay.closePagesOf(key, code, reason);
  // (session.close(reason): the hub's 4001 on revocation, or any fatal close; every stream has ended with it, and
  //  every page of this session ends here, its page-close to the runner; the kernels keep running)
  const ended = () => { dead = true; relay.checks.delete(ctl.recheck); closeAll(1001, "the session closed"); };
  streams.closed?.then?.(ended, ended);
  const ctl = {
    /** Re-check the engine right, the expiry and the owner now (relay.tick() runs it): failing, this session's kernel
     *  and terminal pages end (only those: the session, and its chat, go on). */
    recheck() {
      if (!relay.engineAllowed()) { closeAll(CLOSE.engineOff, "engine-off"); return false; }
      if (expired()) { closeAll(CLOSE.ownerGone, "the session's record or binding expired"); return false; }
      if (dead || !isOwnerLive(session) || verifiedScope(session) !== "host") { closeAll(CLOSE.ownerGone, "the session's owner isn't live"); return false; }
      return true;
    },
    /** A resume: the same scope, fleet and host, and still allowed; anything else fails closed for good. */
    resume(resumed) {
      // (`resumed`: the resumed session's verified accept result, { mode, scope, record }, as the original's)
      const same = verifiedScope(resumed) === original.scope && resumed?.record?.fleet === original.fleet && resumed?.record?.host === original.host;
      if (!same || dead || expired() || original.scope !== "host" || !relay.engineAllowed() || !isOwnerLive(session)) {
        dead = true;
        const off = !relay.engineAllowed();
        closeAll(off ? CLOSE.engineOff : CLOSE.ownerGone, off ? "engine-off" : "resume refused");
        return false;
      }
      return true;
    },
    close() { ended(); },
    pages: () => relay.livePages().filter((p) => p.owner === key).map((p) => p.gen),
  };
  relay.checks.add(ctl.recheck);
  return ctl;
}
