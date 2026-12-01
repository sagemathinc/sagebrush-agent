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
//   at a time, a newer one replacing the older (its page-close first, 4009, "replaced" on the old stream); `terminal`,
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
//   as relay.ts; plus, here, 4403 ("engine-off" on the stream) when the engine right goes (B4) and 4401 when the
//   session's owner is no longer live or a resume is refused.
// Dropped (no meaning on a single person-owned host, design d2 "What it drops"): account and session auth (the
// channel's admission replaces it), the day budget and its byte leases and queues (4429), multi-runner replacement
// (4009 for the peer), enrollment and challenges, D1 usage rows, the sync generation checks (cgen therefore never
// advances here: it is the persisted value, 1 by default).
//
// The engine right (B4, settled Dec 1): the host's CURRENT signed grant's `host_engine === true` (absent: false), AND the
// local switch (host.json; it can only narrow, never enable). Losing either ends every page ("engine-off"): at once for
// the local switch, and at the next recheckEngine() (called by tick()) for a new grant.
// TODO(fleet2): a grant-change event from the grant executor, so a grant turning it off closes pages at once.
//
// Admission (SEC A's R2/B1-B4 and SEC's final conditions): registerRemote below. Three-client rule (claude, codex,
// opencode): n/a, the kernel and terminal path involves no agent runtime.

import fs from "node:fs";
import { randomBytes } from "node:crypto";
import { join } from "node:path";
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
    this.stats = { suspendedDrops: { kernel: 0, engine: 0, terminal: 0 }, dropped: 0 };
    this.genHigh = readCount(join(dir, "gen"));
    this.cgen = readCount(join(dir, "cgen")) || 1;
    try { this.sgens = JSON.parse(fs.readFileSync(join(dir, "sgen.json"), "utf8")); } catch { this.sgens = {}; }
    if (!this.sgens || typeof this.sgens !== "object" || Array.isArray(this.sgens)) this.sgens = {};
  }

  // ---- generations: persisted before they are used, so never reused across a daemon restart
  nextGen() {
    const g = this.genHigh + 1;
    if (g > SAFE) throw new Error("generations exhausted");
    writeDurable(this.dir, "gen", `${g}\n`);
    this.genHigh = g;
    return g;
  }
  nextSgen(nb) {
    const prev = own(this.sgens, nb) && Number.isSafeInteger(this.sgens[nb]) ? this.sgens[nb] : 0;
    const next = { ...this.sgens, [nb]: prev + 1 };
    writeDurable(this.dir, "sgen.json", JSON.stringify(next));
    this.sgens = next;
    return prev + 1;
  }

  // ---- legs
  /** The runner leg (one at a time: a new one ends the old, its pages with it). Returns { receive(text), gone(), fail(code, reason) }. */
  attachRunner(sink) {
    if (this.runner) this.endRunner(this.runner, CLOSE.runnerGone, "another runner leg");
    const r = { leg: "runner", sink, rx: newRx(), ping: this.now(), bucket: { t: this.rate.burst, at: this.now() }, ended: false };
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
    const gen = this.nextGen();
    const t0 = this.now();
    const p = { leg: "page", gen, conn: b64url(randomBytes(12)), chan, sink, owner, suspended, rx: newRx(), ping: t0, bucket: { t: this.rate.burst, at: t0 }, ended: false };
    if (chan === "engine") Object.assign(p, { nb, entry, sgen: this.nextSgen(nb), cgen: this.cgen });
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
  livePages() { return [...this.pages.values()].filter((p) => !p.ended); }

  /** Dead legs (relay.ts alarm): call every few seconds. The runner 4001, a page 1001, after deadMs without a ping. */
  tick() {
    this.recheckEngine();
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
    if (to.ended) return false;
    try { to.sink.send(text); } catch { return false; }
    const rx = to.rx;
    rx.sent += w;
    rx.since += w;
    if (rx.since >= Math.min(RELAY_LIMITS.receiptEvery, window / 4) && rx.tokens.length < RELAY_LIMITS.tokens) {
      const r = this.token();
      rx.tokens.push([r, rx.sent]);
      rx.since = 0;
      try { to.sink.send(JSON.stringify({ relay: "receipt", r, upto: rx.sent })); } catch { /* (its close does the rest) */ }
    }
    return true;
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
    try { p.sink.close(code, reason); } catch { /* (gone) */ }
    if (announce) this.pageClose(p);
  }
  /** The page's own end (its stream closed): its page-close to the runner, once. */
  pageGone(p) {
    if (p.ended) return;
    p.ended = true;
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
    try { r.sink.close(code, reason); } catch { /* (gone) */ }
    for (const p of this.livePages()) this.endPage(p, CLOSE.runnerGone, "the remote disconnected", false);
  }
  runnerGone(r) { this.endRunner(r, CLOSE.runnerGone, "the remote disconnected"); }
}

function readCount(path) {
  try {
    const t = fs.readFileSync(path, "utf8");
    if (!/^(0|[1-9][0-9]{0,15})\n?$/.test(t)) throw new Error(`${path}: not a count`);
    return Number(t.trim());
  } catch (e) {
    if (e?.code === "ENOENT") return 0;
    throw e; // (a damaged high-water mark: never guess one, which could reuse a generation)
  }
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
 * A session's scope, from its VERIFIED signed record only (never the open's meta) (B1, SEC final #1): "host" for a streams-mode record with
 * scope "host" and no `agent` field; "agent" for scope "agent" with an agent; anything else (absent, unknown, a drive-mode
 * record) null, which no host stream admits.
 */
export function sessionScope(record) {
  if (!record || typeof record !== "object" || record.mode !== "streams") return null;
  if (record.scope === "host") return own(record, "agent") ? null : "host";
  if (record.scope === "agent") return typeof record.agent === "string" ? "agent" : null;
  return null;
}

/** For #7b's types: null when `type` may open on this record's scope, else the refuse reason ("no-engine-right"; a
 * type that isn't kernel or terminal is "unknown-type" here: never this module's to admit). */
export function admitType(type, record) {
  if (typeof type !== "string" || !own(STREAM_SCOPES, type)) return "unknown-type";
  return sessionScope(record) === STREAM_SCOPES[type] ? null : "no-engine-right";
}

/** A relay close code as the stream's close: { reason: "done" | "error" | "replaced" | "engine-off", detail }. */
export function streamClose(code, reason) {
  const r = code === CLOSE.engineOff ? "engine-off" : code === CLOSE.closedByPeer || code === 1000 ? "done" : code === CLOSE.replaced ? "replaced" : "error";
  return { reason: r, detail: `${code} ${reason}`.slice(0, 512) };
}

// (the open's meta: kernel {} or {nb, entry}, validated but selecting nothing in M1; terminal {})
const META_KEYS = Object.freeze({ kernel: ["", "entry,nb"], terminal: [""] });
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Register the kernel and terminal handlers on ONE session's streams (#8a: streams({ role: "server" }) is per session).
 * o: { session (the listener's: record, signer), isOwnerLive(session)
 * (the signer still an enrolled, unremoved owner device or a live binding rooted in one, B3; default: refuse),
 * isSuspended() (default: session.suspended === true), audit(event), now }. Returns { recheck(), resume(record),
 * close(), pages() }.
 */
export function registerRemote(streams, relay, o) {
  const session = o.session;
  const now = o.now ?? Date.now;
  const engineEnabled = () => relay.engineAllowed();
  // TODO(fleet2): the hub's own liveness for a host-scope signer (openByDevice/openByBound against the chain now); until
  // then the caller injects it, and without one every open is refused.
  const isOwnerLive = o.isOwnerLive ?? (() => false);
  // TODO(fleet2): the session's suspend signal (R3: the 5-minute freshness deadline); until then `session.suspended`
  // or an injected isSuspended().
  const isSuspended = o.isSuspended ?? (() => session.suspended === true);
  const audit = o.audit ?? (() => {});
  const original = { scope: sessionScope(session.record), fleet: session.record?.fleet, host: session.record?.host };
  const key = {}; // (this session's pages, for closePagesOf)
  let dead = false;
  const owner = (who) => {
    const w = who ?? session.signer ?? {};
    return w.binding ? `binding:${typeof w.binding === "string" ? w.binding : w.binding.id ?? w.binding.binding}` : w.device ? `device:${typeof w.device === "string" ? w.device : w.device.id ?? w.device.device}` : null;
  };
  const event = (who, type, outcome, reason) => {
    try { audit({ remote: outcome, owner: owner(who), host: original.host ?? null, scope: original.scope, type, ...(reason ? { reason } : {}), at: now() }); } catch { /* (the audit sink's own failure) */ }
  };
  const allowed = (type) => admitType(type, session.record) ?? (!dead && engineEnabled() && isOwnerLive(session) ? null : "no-engine-right");

  const handler = (type) => async (st, meta, who) => {
    const why = allowed(type);
    if (why) { event(who, type, "refuse", why); st.refuse(why); return; }
    const metaOk = meta && typeof meta === "object" && !Array.isArray(meta) && META_KEYS[type].includes(Object.keys(meta).sort().join())
      && (!own(meta, "nb") || (typeof meta.nb === "string" && NB.test(meta.nb) && ENGINE_ENTRIES.includes(meta.entry)));
    if (!metaOk) {
      event(who, type, "close", "1008 the open's meta");
      st.close("error", "1008 the open's meta");
      return;
    }
    let closedOnce = false;
    const closeStream = (code, reason) => {
      if (closedOnce) return;
      closedOnce = true;
      const c = streamClose(code, reason);
      event(who, type, "close", c.detail);
      try { st.close(c.reason, c.detail); } catch { /* (gone) */ }
    };
    const sink = {
      send(msg) { const p = st.send(typeof msg === "string" ? enc.encode(msg) : msg); p?.catch?.(() => {}); },
      close: closeStream,
    };
    const r = relay.openPage({ chan: STREAM_CHAN[type], nb: meta.nb, entry: meta.entry, sink, owner: key, suspended: isSuspended });
    if (r.refused) { event(who, type, "refuse", r.refused); st.refuse(r.refused); return; }
    if (r.error) return closeStream(r.error.code, r.error.reason);
    const page = r.page;
    event(who, type, "open");
    try {
      for await (const chunk of st) {
        if (page.ended) break;
        // (#8a's data messages are bytes: text on the kernel and terminal channels, so UTF-8 or 1007; an engine page's
        //  text/binary distinction needs a flag #8a doesn't have yet)
        let msg = chunk;
        if (typeof chunk !== "string" && page.chan !== "engine") { try { msg = utf8.decode(chunk); } catch { page.fail(1007, "a message that isn't UTF-8"); break; } }
        page.receive(msg);
      }
    } catch { /* (the stream failed: as its close) */ }
    if (!page.ended) { page.gone(); closedOnce || event(who, type, "close", "done"); closedOnce = true; }
  };
  for (const type of Object.keys(STREAM_CHAN)) streams.handle(type, handler(type));

  const closeAll = (code, reason) => relay.closePagesOf(key, code, reason);
  // (the whole session's close, a 4001 revocation included: every page ends; the kernels keep running)
  streams.closed?.then?.(() => { dead = true; closeAll(1001, "the session closed"); }, () => { dead = true; closeAll(1001, "the session closed"); });
  return {
    /** Re-check the engine switch and the owner now (the freshness loop's tick): failing, every page ends. */
    recheck() {
      if (!engineEnabled()) { closeAll(CLOSE.engineOff, "engine-off"); return false; }
      if (dead || !isOwnerLive(session) || sessionScope(session.record) !== "host") { closeAll(CLOSE.ownerGone, "the session's owner isn't live"); return false; }
      return true;
    },
    /** A resume (#8a §3): the same scope, fleet and host, and still allowed; anything else fails closed for good. */
    resume(record) {
      const same = sessionScope(record) === original.scope && record?.fleet === original.fleet && record?.host === original.host;
      if (!same || dead || original.scope !== "host" || !engineEnabled() || !isOwnerLive(session)) {
        dead = true;
        closeAll(engineEnabled() ? CLOSE.ownerGone : CLOSE.engineOff, engineEnabled() ? "resume refused" : "engine-off");
        return false;
      }
      return true;
    },
    close() { dead = true; closeAll(1001, "the session closed"); },
    pages: () => relay.livePages().filter((p) => p.owner === key).map((p) => p.gen),
  };
}
