// Agent to agent (fleet reachability r2 §3): the sender, which carries the outbox's messages (outbox.mjs) to their
// hosts and records each one's answer. Per receiving host, one message at a time, oldest first:
//
// 1. A message past its not_after_ms is finished `expired`, never sent.
//    A message to an agent on THIS host goes no further than local(m) (peer-messages.mjs): the receiving checks under
//    this host's own grant, then the inbox. Its answer is a receipt like a peer's, handled as in 4.
// 2. The session: the live one with that host (hub.peers), else a dial. resolve(host) (peer-resolve.mjs) names the
//    host's certificate and urls; each url is dialed in order through hub.dial (which verifies the certificate against
//    the chain, rechecks the session and publishes it) until one answers. Unknown host, no url, or no dial answering:
//    try again later (backoff).
// 3. The message, signed now (signHostMessage), bound to THIS session's handshake hash, this host's chain head and
//    its own grant's generation and digest, under the message's own id (so a resend after a lost receipt is the same
//    message to the receiver's ledger, which answers `delivered` again rather than delivering twice).
// 4. The receipt (peer-messages.mjs onReceipt): delivered → finished delivered. refused → finished refused, with the
//    receiver's reason. retry → again after: `rate` its retry_after_ms; `grant_first` this host's grant sent first;
//    otherwise the backoff. No receipt within receiptMs, or the session closed first: the backoff, and a new session.
//
// The backoff is per host: BACKOFF_MIN_MS doubling to BACKOFF_MAX_MS, back to the minimum at any receipt. A refusal
// of the dial itself (the certificate not verifying, the host revoked) waits the backoff too: peers.json is a lookup,
// and a bad entry only ever fails closed here.

import { FleetError, b64 } from "../index.mjs";
import { FRAME_VERSION, writeFrame } from "./peer-messages.mjs";
import { PeerUnreachable } from "./listener.mjs";

export const RECEIPT_MS = 30_000;
/** At most this many messages to this host's own agents go in one batch (one ledger batch, one outcome batch). */
export const LOCAL_BATCH = 256;
export const BACKOFF_MIN_MS = 1_000;
export const BACKOFF_MAX_MS = 5 * 60_000;
/** After a `grant_first` (this host's grant sent) or `chain_first`, the resend waits this long. */
export const RESEND_MS = 1_000;

const realTimers = Object.freeze({
  set: (fn, ms) => { const t = setTimeout(fn, ms); t.unref?.(); return t; },
  clear: (t) => clearTimeout(t),
});

/**
 * o: { self: { host, aud, fleet }, outbox (Outbox), local(m) -> receipt (a message to this host's own agent),
 * localMany(ms) -> a promise of receipts (many such at once; when given, this host's own messages go in batches),
 * localDelivered(id) -> whether such a message is already in its agent's inbox (throws: unknown for now),
 * resolve(host) -> { certBytes, urls } | null, hub ({ peers, dial,
 * peerMessages }), sign(body) -> envelope bytes (signHostMessage with this host's key), chain() (the pinned chain
 * state), ownGrant() -> { gen, digest } | null, or a promise of it (this host's grant now), now, timers ({ set, clear }: the rows only),
 * receiptMs, log(event) }. Returns { kick(host?), onReceipt(session, frame), stop(), idle() }.
 */
export function sender(o) {
  const now = o.now ?? Date.now;
  const timers = o.timers ?? realTimers;
  const log = o.log ?? (() => {});
  const receiptMs = o.receiptMs ?? RECEIPT_MS;
  const running = new Map(); // host -> the worker's promise
  const timer = new Map(); // host -> its wake-up
  const delay = new Map(); // host -> its next backoff
  const waiting = new Map(); // `${session.hash}/${id}` -> settle(receipt | null)
  const answers = new Map(); // id -> { status, reason }: a final answer received, not yet recorded
  const later = new Map(); // id -> when a message told to wait alone may go again (the others go meanwhile)
  const laterBy = new Map(); // `${host}/${from_agent}` -> when that agent's messages to that host may go again (its rate there)
  const held = new Set(); // hosts waiting as a whole (a backoff, a resend): a kick doesn't wake them early
  let stopped = false;

  const backoff = (host) => {
    const d = delay.get(host) ?? BACKOFF_MIN_MS;
    delay.set(host, Math.min(d * 2, BACKOFF_MAX_MS));
    return d;
  };
  const answered = (host) => delay.delete(host);

  /** Run host's worker in `ms`; `hold`: the host waits as a whole (a kick meanwhile doesn't run it). */
  const wake = (host, ms, hold = false) => {
    if (stopped) return;
    const t = timer.get(host);
    if (t) timers.clear(t);
    if (hold) held.add(host); else held.delete(host);
    timer.set(host, timers.set(() => { timer.delete(host); held.delete(host); run(host); }, ms));
  };
  /** When message x to host may go: after its own wait and its sender's there, but never past its end (it expires then). */
  const until = (host, x) => Math.max(later.get(x.id) ?? 0, Math.min(laterBy.get(`${host}/${x.from_agent}`) ?? 0, x.not_after_ms));

  /** One msg frame on session s and its receipt: the receipt frame, or null (no answer in time, or the session closed). */
  const exchange = (s, id, env, deadline) => new Promise((resolve) => {
    const key = `${s.hash}/${id}`;
    let settled = false, t = null, off = () => {};
    const settle = (r) => {
      if (settled) return;
      settled = true;
      if (t) timers.clear(t);
      off();
      if (waiting.get(key) === settle) waiting.delete(key);
      resolve(r);
    };
    waiting.set(key, settle);
    off = s.onClose(() => settle(null));
    // (no later than the message's own end: an answer after it can't change that it expired, and the next waits)
    t = timers.set(() => settle(null), Math.max(0, Math.min(receiptMs, deadline - now())));
    try { writeFrame(s, { v: FRAME_VERSION, op: "msg", id, env: b64(env) }); } catch { settle(null); }
  });

  /** The session with host: the live one, else one dialed from resolve(host)'s urls in order; or null. */
  const sessionFor = async (host) => {
    const held = o.hub.peers?.get(host);
    if (held) return held;
    if (typeof o.hub.dial !== "function") return null;
    let target;
    try { target = await o.resolve(host); } catch (e) { log({ resolve_failed: host, code: e?.code ?? "error" }); return null; }
    if (!target) { log({ unknown_host: host }); return null; }
    for (const url of target.urls) {
      if (stopped) return null;
      try {
        const s = (await o.hub.dial({ certBytes: target.certBytes, url })) ?? o.hub.peers?.get(host) ?? null;
        // (the dial authenticates whichever host the certificate names: a lookup entry naming another host's
        //  certificate gives a good session with THAT host, never this one's. Not used for this host; the same
        //  certificate stands behind every url, so no other is tried)
        if (s && s.peer?.body?.host !== host) { log({ dial_failed: host, url, code: "peer_mismatch" }); return null; }
        if (s) return s;
      } catch (e) {
        log({ dial_failed: host, url, code: e instanceof PeerUnreachable ? "unreachable" : (e?.code ?? "error") });
        // (a refusal (the certificate, the chain, the host revoked) is the same at every url: no other url is tried)
        if (!(e instanceof PeerUnreachable)) return null;
      }
    }
    return null;
  };

  /** A receipt's outcome for message m (a peer's, or local's): { wait: ms } to try again later, or {} when finished. */
  const answer = (m, r) => {
    answered(m.to_host);
    log({ message: m.id, status: r.status, reason: r.reason ?? null });
    if (r.status === "delivered" || r.status === "refused") {
      // (a final answer is kept until it is recorded: a failure to record it is retried, never a resend, and nothing,
      //  not even the message's end, replaces it)
      answers.set(m.id, { status: r.status, reason: r.status === "refused" ? r.reason : null });
      o.outbox.finish(m.id, r.status, r.status === "refused" ? r.reason : null);
      answers.delete(m.id);
      later.delete(m.id);
      return {};
    }
    // (the receiver's rate is its sender's: that agent's messages to this host wait, the other agents' go)
    if (r.reason === "rate") return { wait: r.retry_after_ms ?? BACKOFF_MAX_MS, alone: true };
    if (r.reason === "chain_first") return { wait: RESEND_MS };
    return { wait: backoff(m.to_host) };
  };

  /** One attempt at message m: { wait: ms } to try again later, or {} when it is finished. */
  const attempt = async (m) => {
    // (an agent on this host: no session, nothing signed; the same checks and the same answers)
    if (m.to_host === o.self.host) {
      if (typeof o.local !== "function") return { wait: backoff(m.to_host) };
      let r;
      try { r = await o.local(m); } catch (e) { log({ message: m.id, error: e?.code ?? "error" }); return { wait: backoff(m.to_host) }; }
      if (stopped && r.status !== "delivered" && r.status !== "refused") return { wait: 0 };
      return answer(m, r);
    }
    if (!(await o.ownGrant())) return { wait: backoff(m.to_host) }; // (no grant yet: nothing this host signs can be checked)
    const s = await sessionFor(m.to_host);
    if (!s) return { wait: backoff(m.to_host) };
    // (this host's grant as it is NOW, after the dial: the dial's own re-read may have brought a newer generation, which
    //  is the one the session just sent the receiver)
    const g = await o.ownGrant();
    if (!g) return { wait: backoff(m.to_host) };
    const c = o.chain();
    const body = {
      fleet: o.self.fleet, aud: o.self.aud, from_host: o.self.host, from_agent: m.from_agent, to_host: m.to_host, to_agent: m.to_agent,
      id: m.id, at_ms: m.at_ms, not_after_ms: m.not_after_ms, channel: s.hash, chain_seq: c.seq, head_hash: c.hashes[c.seq],
      grant_gen: g.gen, grant_digest: g.digest, text: m.text,
    };
    let env;
    try { env = await o.sign(body); } catch (e) {
      // (a form the receiver must refuse: final, with that reason; the outbox's own checks make this rare)
      if (e instanceof FleetError) { o.outbox.finish(m.id, "refused", e.code); log({ message: m.id, status: "refused", reason: e.code }); return {}; }
      throw e;
    }
    // (after every await, before the frame: a stop meanwhile sends nothing, and a message whose end passed meanwhile
    //  is finished expired here, never sent late)
    if (stopped) return { wait: 0 };
    // (fail closed: a frame for this host goes only on a session authenticated as this host)
    if (s.peer?.body?.host !== m.to_host) { log({ message: m.id, status: "peer_mismatch" }); return { wait: backoff(m.to_host) }; }
    if (now() >= m.not_after_ms) { o.outbox.finish(m.id, "expired", null); log({ message: m.id, status: "expired" }); return {}; }
    if (s.closed) return { wait: backoff(m.to_host) };
    const r = await exchange(s, m.id, env, m.not_after_ms);
    if (!r) { log({ message: m.id, status: "no_receipt" }); return { wait: backoff(m.to_host) }; }
    // (a refusal for a stale generation while this host's grant has moved on since the signature is a race, not an
    //  answer: sent again under the grant as it is now)
    if (r.status === "refused" && r.reason === "stale_generation") {
      const cur = await o.ownGrant();
      if (cur && cur.gen !== g.gen) { answered(m.to_host); log({ message: m.id, status: r.status, reason: r.reason }); return { wait: RESEND_MS }; }
    }
    if (r.status === "retry" && r.reason === "grant_first") {
      answered(m.to_host);
      log({ message: m.id, status: r.status, reason: r.reason });
      if (!stopped) { try { o.hub.peerMessages?.sendGrant(s); } catch { /* (closing) */ } }
      return { wait: RESEND_MS };
    }
    return answer(m, r);
  };

  /**
   * One batch to this host's own agents: localMany's receipts, every final one recorded in ONE finishMany (kept in
   * `answers` until recorded, as answer() keeps one). A message told to wait waits alone (`later`, never past its
   * end): the others, and the next batch, go meanwhile, so one agent's backlog never holds another's messages.
   */
  const localBatch = async (batch) => {
    const host = o.self.host;
    const defer = (m, ms) => later.set(m.id, Math.min(now() + ms, m.not_after_ms));
    let rs;
    try { rs = await o.localMany(batch); } catch (e) {
      log({ batch: batch.length, error: e?.code ?? "error" });
      const ms = backoff(host);
      for (const m of batch) defer(m, ms);
      return;
    }
    const finals = [];
    rs.forEach((r, i) => {
      const m = batch[i];
      log({ message: m.id, status: r.status, reason: r.reason ?? null });
      if (r.status === "delivered" || r.status === "refused") {
        const f = { status: r.status, reason: r.status === "refused" ? r.reason : null };
        answers.set(m.id, f);
        later.delete(m.id);
        finals.push({ id: m.id, ...f });
      } else defer(m, r.reason === "rate" ? (r.retry_after_ms ?? BACKOFF_MAX_MS) : r.reason === "chain_first" ? RESEND_MS : backoff(host));
    });
    if (finals.length) {
      answered(host);
      // (recorded, or kept in answers: a failure is recorded one at a time by the loop's next pass, never a resend)
      try { await o.outbox.finishMany(finals); } catch (e) { log({ batch: finals.length, error: e?.code ?? "error" }); }
      for (const f of finals) if (o.outbox.outcome(f.id)?.status !== "pending") answers.delete(f.id);
    }
  };

  /** A host's worker: its messages in order until none is left, or one must wait (a wake-up is set). */
  const run = (host) => {
    if (stopped || running.has(host)) return running.get(host);
    const p = (async () => {
      for (;;) {
        if (stopped) return;
        // (the oldest message not told to wait; every one waiting: woken when the first may go)
        const t = now(), all = o.outbox.pending(host);
        for (const [k, v] of laterBy) if (v <= t) laterBy.delete(k);
        const m = all.find((x) => !(until(host, x) > t));
        // (a loop, not a spread: the queue can be far longer than a call's arguments may be)
        if (!m) { if (all.length) wake(host, Math.max(0, all.reduce((min, x) => Math.min(min, until(host, x)), Infinity) - t)); return; }
        const known = answers.get(m.id);
        if (known) {
          try { o.outbox.finish(m.id, known.status, known.reason); answers.delete(m.id); } catch (e) { log({ message: m.id, error: e?.code ?? "error" }); if (!stopped) wake(host, backoff(host), true); return; }
          continue;
        }
        if (now() >= m.not_after_ms) {
          // (a message to this host's own agent that is already in its inbox (a crash before its outcome was recorded)
          //  is delivered, not expired: the delivery ledger says so)
          let status = "expired";
          if (m.to_host === o.self.host && typeof o.localDelivered === "function") {
            // (unknown, the inbox unreadable: nothing recorded, asked again after the backoff; never concluded expired)
            try { if (o.localDelivered(m.id) === true) status = "delivered"; } catch (e) { log({ message: m.id, error: e?.code ?? "error" }); if (!stopped) wake(host, backoff(host), true); return; }
          }
          // (recording the outcome can fail (the disk): tried again after the backoff, and never sent meanwhile)
          try { o.outbox.finish(m.id, status, null); } catch (e) { log({ message: m.id, error: e?.code ?? "error" }); if (!stopped) wake(host, backoff(host), true); return; }
          later.delete(m.id);
          log({ message: m.id, status });
          continue;
        }
        // (this host's own agents: the oldest LOCAL_BATCH unanswered, unexpired messages not told to wait, m first, at
        //  once, as one ledger batch and one outcome batch; each is answered or told to wait, so every pass moves on)
        if (host === o.self.host && typeof o.localMany === "function") {
          const batch = all.filter((x) => !answers.has(x.id) && t < x.not_after_ms && !(until(host, x) > t)).slice(0, LOCAL_BATCH);
          await localBatch(batch);
          if (stopped) return;
          continue;
        }
        let out;
        try { out = await attempt(m); } catch (e) { log({ message: m.id, error: e?.code ?? "error" }); out = { wait: backoff(host) }; }
        // (an attempt that answered without finishing the message waits too: never a busy loop on one message)
        if (out.wait === undefined && o.outbox.outcome(m.id)?.status === "pending") out = { wait: backoff(host) };
        if (out.alone) {
          // (its sender's rate there: this agent's messages to this host wait, never past their own ends; the next goes)
          const t2 = now(), key = `${host}/${m.from_agent}`;
          later.set(m.id, Math.min(t2 + out.wait, m.not_after_ms));
          laterBy.set(key, Math.max(laterBy.get(key) ?? 0, t2 + out.wait));
          if (stopped) return;
          continue;
        }
        if (out.wait !== undefined) {
          // (never past the message's own end: it expires at its time, not a backoff later)
          if (!stopped) wake(host, Math.max(0, Math.min(out.wait, m.not_after_ms - now())), true);
          return;
        }
      }
    })().finally(() => running.delete(host));
    running.set(host, p);
    return p;
  };

  return Object.freeze({
    /** Carry what is waiting: for one host (a message was just queued for it), or for every host (at start). */
    kick(host = null) {
      // (a host waiting on its backoff or a receiver's retry_after_ms keeps waiting: its messages go in order, oldest
      //  first, and a new one is no reason to retry the waiting one early. One whose messages wait alone (an agent's
      //  rate there, a message told to wait) runs: those keep waiting, and the new one goes)
      for (const h of host === null ? o.outbox.hosts() : [host]) if (!held.has(h)) run(h);
    },
    /** The receipts of this host's messages (peer-messages.mjs onReceipt), matched by session and id. */
    onReceipt(session, f) { waiting.get(`${session.hash}/${f.id}`)?.(f); },
    /** Stop: no new attempt or wake-up; an exchange under way settles when its session closes or its time runs out. */
    stop() {
      stopped = true;
      for (const t of timer.values()) timers.clear(t);
      timer.clear();
      for (const settle of [...waiting.values()]) settle(null);
    },
    /** Resolves once no worker is running (the rows). */
    idle: () => Promise.all([...running.values()]),
  });
}
