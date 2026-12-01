// The browser channel's streams mode (reachability #8a; frames.mjs's st kind): one session per
// browser and host, carrying many streams (kernel, terminal, chat, files), across its transports (links). The client
// (the browser) opens streams; the server (the host) answers each open with open_ok or refuse, and runs one handler
// per stream type. The rules:
//   - every st message is numbered by one seq per direction, and the owned header field acknowledges the peer's st
//     cumulatively. A sent st is kept until the peer acknowledges it; on a new link each side first sends ctl ping
//     (its acknowledgement), waits for the peer's first frame, then replays every st above the peer's
//     acknowledgement, in order. So a stream's data and control ops keep their send order across a resume;
//   - a stream's messages are split into data chunks of at most CHUNK bytes. A chunk's first byte is its flags
//     (bit 0: the message's last chunk), and the receiver reassembles a message before delivering it, up to its
//     type's cap (CAPS);
//   - credit: each direction of each stream starts with INITIAL bytes of credit, consumed by chunk payloads. The
//     receiver grants received bytes back (window, once half the window is due) while its consumer keeps up: never
//     while a complete message waits untaken, so a slow consumer holds back its sender. A message larger than the
//     window still flows, chunk by chunk. Data on an unopened or closed stream, data beyond its credit, or credit
//     past the cap is a protocol error;
//   - at most STREAMS streams open at once: the server refuses the next with "limit", and an unknown type with
//     "unknown-type". A stream id is never reused within the session; a reused one ends it;
//   - chunks from streams with credit go out round-robin, so one stream's flood never holds up another's;
//   - a lost link may resume within RESUME_MS; past that, and on any protocol error, every stream ends.
// Losing the grant is the hub's: it closes the whole session (4001), never a single stream.

import { FleetError } from "../bytes.mjs";
import { BODY_MAX, CLOSE_REASONS, STREAM_TYPES } from "./frames.mjs";
import { CAP, link, SYSTEM_CLOCK } from "./link.mjs";

export const STREAMS = 16;
export const INITIAL = 256 * 1024;
export const CHUNK = BODY_MAX - 6; // (one frame: the st head and the flags byte)
export const CAPS = Object.freeze({ kernel: 4 * 1024 * 1024, terminal: 1024 * 1024, chat: 1024 * 1024, files: 1024 * 1024, fleet: 1024 * 1024 });
export const RESUME_MS = 60_000;
export const ACK_MS = 50;
const HIGH = 1024 * 1024; // pump no further while this much is queued on the link
const PUMP_MS = 10;

const FIN = 1;

/** A queue that an async iterator drains. */
function inbox(onTake) {
  const items = [], waiters = [];
  let done = null;
  return {
    get waiting() { return items.length; },
    push(x) { if (done) return; const w = waiters.shift(); if (w) { w.resolve({ value: x, done: false }); onTake(x); } else items.push(x); },
    end(reason) {
      if (done) return;
      done = reason;
      for (const w of waiters.splice(0)) w.resolve({ value: undefined, done: true });
    },
    next() {
      if (items.length) { const x = items.shift(); onTake(x); return Promise.resolve({ value: x, done: false }); }
      if (done) return Promise.resolve({ value: undefined, done: true });
      return new Promise((resolve) => waiters.push({ resolve }));
    },
  };
}

/**
 * A streams session. role: "client" or "server". Returns { attach, open (client), handle (server), close, closed,
 * state }. attach({ cipher, sink, onReadPause }) starts a link for a transport and returns it (the caller delivers
 * the peer's Noise messages with link.deliver(ct) and reports a dropped transport with link.lost()).
 */
export function streams({ role, clock = SYSTEM_CLOCK, resumeMs = RESUME_MS, initial = INITIAL, onSend = () => {} }) {
  if (role !== "client" && role !== "server") throw new Error("a streams session is the client's or the server's");
  const owns = role === "client" ? "recv" : "rack";
  const ack = () => (owns === "recv" ? { recv: recvSeq, rack: 0 } : { recv: 0, rack: recvSeq });

  let outSeq = 0, recvSeq = 0, peerAck = 0, ctlSeq = 0, highWater = 0;
  const sent = []; // { seq, value }: st not yet acknowledged
  let cur = null, synced = false, ended = null, resumeTimer = null, ackTimer = null, pumpTimer = null;
  let nextId = 1, rr = 0;
  const live = new Map(); // id -> stream state
  const seen = new Set(); // every id this session has used
  const ourClose = new Set(); // ids this end closed: the peer's frames may cross the close in flight
  const handlers = new Map();
  let resolveClosed;
  const closed = new Promise((r) => { resolveClosed = r; });

  const fail = (code) => {
    if (ended) return;
    if (cur && !cur.ended) cur.fail(code);
    finish(code, false);
  };
  const finish = (reason, resumable) => {
    if (ended) return;
    ended = { reason, resumable };
    for (const t of [resumeTimer, ackTimer, pumpTimer]) if (t !== null) clock.clearTimeout(t);
    for (const st of live.values()) endStream(st, reason);
    live.clear();
    resolveClosed(ended);
  };

  // ---- sending

  const transmit = (seq, value) => {
    if (!cur || cur.ended || !synced) return;
    if (!cur.send("st", seq, value, ack())) fail("limit");
    else onSend(value);
  };
  const sendSt = (value) => {
    if (ended) return;
    const seq = ++outSeq;
    sent.push({ seq, value });
    transmit(seq, value);
  };
  const sendCtl = (value) => {
    if (!cur || cur.ended) return;
    cur.send("ctl", ++ctlSeq, value, ack());
  };
  const scheduleAck = () => {
    if (ackTimer !== null || ended) return;
    ackTimer = clock.setTimeout(() => { ackTimer = null; if (synced) sendCtl({ ctl: "ping", t: clock.now() }); }, ACK_MS);
  };

  const pump = () => {
    pumpTimer = null;
    if (ended) return;
    const ids = [...live.keys()];
    let moved = true;
    while (moved) {
      moved = false;
      if (cur && synced && cur.queued > HIGH) { pumpTimer = clock.setTimeout(pump, PUMP_MS); return; }
      for (let i = 0; i < ids.length; i++) {
        const st = live.get(ids[(rr + i) % ids.length]);
        if (!st || !st.ready || !st.outq.length || st.sendCredit <= 0) continue;
        const m = st.outq[0];
        const n = Math.min(CHUNK, st.sendCredit, m.bytes.length - m.at);
        const last = m.at + n === m.bytes.length;
        const chunk = new Uint8Array(n + 1);
        chunk[0] = last ? FIN : 0;
        chunk.set(m.bytes.subarray(m.at, m.at + n), 1);
        m.at += n;
        st.sendCredit -= n;
        sendSt({ op: "data", stream: st.id, bytes: chunk });
        if (ended) return;
        if (last) { st.outq.shift(); m.resolve(); }
        moved = true;
      }
      rr = (rr + 1) % Math.max(1, ids.length);
    }
  };
  const kick = () => { if (pumpTimer === null && !ended) pumpTimer = clock.setTimeout(pump, 0); };

  // ---- streams

  const endStream = (st, reason) => {
    if (st.done) return;
    st.done = true;
    for (const m of st.outq.splice(0)) m.reject(new FleetError(reason, `the stream ended (${reason})`));
    st.in.end(reason);
    st.resolveClosed({ reason });
    if (st.resolveOpen) st.resolveOpen.reject(new FleetError(reason, `the stream ended (${reason})`));
  };

  const makeStream = (id, type, meta) => {
    let resolveClosed;
    const st = {
      id, type, meta, ready: false, done: false, sendCredit: initial, recvCredit: initial, granted: 0,
      outq: [], parts: [], size: 0, resolveOpen: null,
      closed: new Promise((r) => { resolveClosed = r; }),
    };
    st.resolveClosed = resolveClosed;
    st.in = inbox(() => grant(st));
    st.api = Object.freeze({
      id, type, meta,
      send(bytes) {
        if (!(bytes instanceof Uint8Array)) return Promise.reject(new TypeError("a stream sends bytes"));
        if (st.done || ended) return Promise.reject(new FleetError("closed", "the stream has ended"));
        if (bytes.length > CAPS[type]) return Promise.reject(new FleetError("limit", `a ${type} message over its cap`));
        return new Promise((resolve, reject) => { st.outq.push({ bytes: bytes.slice(), at: 0, resolve, reject }); kick(); });
      },
      [Symbol.asyncIterator]() { return { next: () => st.in.next(), return: () => { st.api.close("cancel"); return Promise.resolve({ done: true, value: undefined }); } }; },
      close(reason = "done", detail) {
        if (st.done) return;
        if (!CLOSE_REASONS.includes(reason)) throw new Error("a close reason");
        sendSt(detail === undefined ? { op: "close", stream: id, reason } : { op: "close", stream: id, reason, detail: String(detail).slice(0, 512) });
        live.delete(id);
        ourClose.add(id);
        endStream(st, reason);
      },
      closed: st.closed,
    });
    return st;
  };

  // (received bytes come back as credit once half the window is due, but not while a message waits untaken)
  const grant = (st) => {
    if (st.done || !live.has(st.id) || st.in.waiting > 0 || st.granted < initial / 2) return;
    const credit = st.granted;
    st.granted = 0;
    st.recvCredit += credit;
    sendSt({ op: "window", stream: st.id, credit });
  };

  // ---- receiving

  const onSt = (v) => {
    const st = live.get(v.stream);
    switch (v.op) {
      case "open": { // (server)
        if (seen.has(v.stream)) return fail("bad_form");
        seen.add(v.stream);
        const h = handlers.get(v.type);
        if (!h) return sendSt({ op: "refuse", stream: v.stream, reason: "unknown-type" });
        if (live.size >= STREAMS) return sendSt({ op: "refuse", stream: v.stream, reason: "limit" });
        const s = makeStream(v.stream, v.type, v.meta);
        s.ready = true;
        live.set(v.stream, s);
        sendSt({ op: "open_ok", stream: v.stream });
        Promise.resolve().then(() => h(s.api, v.meta)).catch(() => { if (!s.done) s.api.close("error"); });
        return;
      }
      case "open_ok": case "refuse": { // (client)
        if (!st || st.ready || !st.resolveOpen) return fail("bad_form");
        const p = st.resolveOpen;
        st.resolveOpen = null;
        if (v.op === "refuse") { live.delete(v.stream); endStream(st, v.reason); p.reject(new FleetError(v.reason, `the host refused the ${st.type} stream`)); return; }
        st.ready = true;
        p.resolve(st.api);
        kick();
        return;
      }
      case "data": {
        if (!st && ourClose.has(v.stream)) return; // (crossed our close)
        if (!st || !st.ready) return fail("bad_form");
        const n = v.bytes.length - 1;
        if (n < 0 || (v.bytes[0] & ~FIN) !== 0) return fail("bad_form");
        if (n > st.recvCredit) return fail("credits");
        st.recvCredit -= n;
        st.size += n;
        if (st.size > CAPS[st.type]) return fail("limit");
        st.parts.push(v.bytes.subarray(1));
        st.granted += n;
        if (v.bytes[0] & FIN) {
          const msg = new Uint8Array(st.size);
          let at = 0;
          for (const p of st.parts) { msg.set(p, at); at += p.length; }
          st.parts = [];
          st.size = 0;
          st.in.push(msg);
        }
        grant(st);
        return;
      }
      case "window": {
        if (!st) return ourClose.has(v.stream) ? undefined : fail("bad_form"); // (a grant may cross our close)
        st.sendCredit += v.credit;
        let total = 0;
        for (const s of live.values()) total += Math.max(0, s.sendCredit);
        if (total > CAP) return fail("credits");
        kick();
        return;
      }
      case "close": {
        if (!st) return ourClose.has(v.stream) ? undefined : fail("bad_form"); // (both ends may close at once)
        live.delete(v.stream);
        endStream(st, v.reason);
        return;
      }
    }
  };

  const onMessage = (m) => {
    if (ended) return;
    const a = m.ack;
    if (a > peerAck) { peerAck = a; while (sent.length && sent[0].seq <= peerAck) sent.shift(); }
    if (!synced) {
      // (the peer's first frame on this link: its acknowledgement is applied; now replay what it hasn't got)
      synced = true;
      for (const s of sent) transmit(s.seq, s.value);
      kick();
    }
    if (m.kind === "st") {
      if (m.seq !== recvSeq + 1) return fail("bad_form");
      recvSeq = m.seq;
      onSt(m.value);
      scheduleAck();
    }
  };

  return Object.freeze({
    get state() { return ended ? "closed" : !cur || cur.ended ? (outSeq || recvSeq ? "resuming" : "connecting") : synced ? "open" : "connecting"; },
    closed,
    /** Start a link on a new transport of this session. */
    attach({ cipher, sink, onReadPause }) {
      if (ended) throw new FleetError(ended.reason, "this session has ended");
      if (cur && !cur.ended) cur.lost("replaced");
      if (resumeTimer !== null) { clock.clearTimeout(resumeTimer); resumeTimer = null; }
      synced = false;
      ctlSeq = 0;
      const l = link({
        role, cipher, sink, clock, onReadPause, highWater,
        ackLimit: () => outSeq,
        onMessage,
        onEnd: (reason, fatal) => {
          highWater = l.highWater;
          if (cur !== l) return;
          synced = false;
          if (fatal) return finish(reason, false);
          if (reason === "closed" || ended) return;
          resumeTimer = clock.setTimeout(() => { resumeTimer = null; finish("transport-lost", false); }, resumeMs);
        },
      });
      cur = l;
      sendCtl({ ctl: "ping", t: clock.now() });
      return l;
    },
    /** (client) Open a stream: resolves to it once the server accepts, or rejects with the server's reason. */
    open(type, meta = {}) {
      if (role !== "client") return Promise.reject(new Error("only the client opens streams"));
      if (ended) return Promise.reject(new FleetError(ended.reason, "this session has ended"));
      if (!STREAM_TYPES.includes(type)) return Promise.reject(new FleetError("unknown-type", "an unknown stream type"));
      if (live.size >= STREAMS) return Promise.reject(new FleetError("limit", "too many open streams"));
      const id = nextId++;
      seen.add(id);
      const st = makeStream(id, type, meta);
      live.set(id, st);
      return new Promise((resolve, reject) => {
        st.resolveOpen = { resolve, reject };
        sendSt({ op: "open", stream: id, type, meta });
      });
    },
    /** (server) The handler for one stream type: fn(stream, meta), called once per accepted open. */
    handle(type, fn) {
      if (role !== "server") throw new Error("only the server handles streams");
      if (!STREAM_TYPES.includes(type)) throw new Error("an unknown stream type");
      handlers.set(type, fn);
    },
    /** End the session for good: the terminal ctl, then every stream ends. */
    close(reason = "closed") {
      if (ended) return;
      if (cur && !cur.ended) cur.sendTerminal(++ctlSeq, { ctl: "paused" }, ack(), reason);
      finish(reason, false);
    },
  });
}
