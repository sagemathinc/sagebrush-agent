// Host to host messages (fleet reachability r2.2 §3; PR plan #6, slice 6a part 2): the frames a peer session carries,
// the receiving host's checks, delivery into the recipient's inbox, and the receipts. The transport underneath is
// listener.mjs (dialPeer, acceptPeer, peerSessions); the sending side's outbox and retry loop are 6b.
//
// - Frames: canonical JSON, split across Noise transport messages. Each plaintext is one header byte (0: the frame's
//   last part, 1: more follows) and at most CHUNK bytes; a frame is at most FRAME_MAX bytes assembled.
//     { v: 1, op: "grant", grant }   the sender's current signed sb.host-grant.v1 (base64url): sent on every peer
//                                    session's open, and again (broadcastGrant) when this host's grant changes
//     { v: 1, op: "msg", id, env }   one sb.host-message.v1 envelope (base64url); `id` is the envelope's, for the receipt
//     { v: 1, op: "receipt", id, status: "delivered" | "refused" | "retry", reason?, retry_after_ms? }
//   A frame that isn't one of these, a decryption failure, more than FRAMES_PER_MIN frames in a minute, or a frame
//   over its bound closes the session (1008).
// - Peer grants (PeerGrants): the highest-generation grant of each peer host this host has verified, kept durably,
//   verified exactly as this host verifies its own (grant.mjs verifyGrant, the device keys from the pinned chain), for
//   that host and its certificate. A lower generation, or the same generation with other bytes, is stale_generation.
// - The receiver, per msg, in order:
//   1. the envelope verifies against the peer session's certificate (verifyHostMessage), and its id is the frame's;
//   2. an id already delivered from that host answers `delivered` again (idempotent: a lost receipt costs a resend);
//   3. the sender's grant: not held yet, or a newer generation than held -> `retry`, reason `grant_first` (send the
//      grant frame, then the same id); an older generation than held -> `refused`, stale_generation (final);
//   4. checkAgentMessage against both grants as held (this host and channel = the session's handshake hash, the
//      lifetime, the `messages` right on both entries, a shared tag, the recipient active, the per-agent rate); a
//      chain ahead of this host's -> `retry`, reason `chain_first` (and a chain sync is asked for);
//   5. text over the inbox's BODY_MAX -> `refused`, limit;
//   6. delivery through the ledger into inbox v1, from { kind: "agent", name: "<from_agent>@<from_host>" }, thread
//      "peer:<from_host>:<from_agent>", then `delivered`.
//   Every outcome gets a receipt and a metadata-only audit line (never the text). The text is untrusted input: the
//   inbox frames it as the agent's message, never as the person's instruction.
// - The delivery ledger (<state>/peer/delivered.jsonl, O_APPEND + fsync): `pending` (the seq chosen and the inbox
//   message itself) before the inbox file is written with O_EXCL at exactly that seq, then `done`. At open, a pending
//   entry is done if its file is there, in refused/, or the turn marks have its seq delivered; otherwise the file was
//   never written and is written now. Entries are kept until their message's not_after has passed.

import fs from "node:fs";
import { join } from "node:path";
import { FleetError, b64, unb64, canonText, enc, concat, isId, parseCanonical, refuse, deviceKey, verifyHostMessage, checkAgentMessage, SIGNED_MAX, MESSAGE_RATE_PER_MIN } from "../index.mjs";
import { verifyGrant } from "./grant.mjs";
import { sha256b64 } from "../bytes.mjs";
import { writeDurable } from "./store.mjs";
import { BODY_MAX, validInboxMessage } from "./user-turns.mjs";
import { MAX_MESSAGE } from "../channel/noise.mjs";

export const FRAME_VERSION = 1;
/** One Noise plaintext: the header byte and at most CHUNK bytes of the frame (the AEAD tag stays within MAX_MESSAGE). */
export const CHUNK = MAX_MESSAGE - 16 - 1;
/** A frame assembled: a grant (base64url of at most SIGNED_MAX bytes) and its fields. */
export const FRAME_MAX = Math.ceil(SIGNED_MAX / 3) * 4 + 1024;
/** A msg frame's envelope (base64url): a host message with its text, signature and fields. */
export const ENV_MAX = 96 * 1024;
/** Frames one peer session may send in a minute; more closes it. */
export const FRAMES_PER_MIN = 600;
/** Frames one peer session may have received and not yet handled; more closes it. */
export const BACKLOG_MAX = 16;
/** How long a sender is told to wait after a `rate` refusal of one of its agents. */
export const RATE_RETRY_MS = 60_000;
const AD = new Uint8Array(0);
const RECEIPT_STATUS = new Set(["delivered", "refused", "retry"]);
const CODE = /^[a-z][a-z0-9_]{0,47}$/;

// ---- frames -------------------------------------------------------------------------------------------------------------

/** Send one frame on a peer session: canonical JSON, split into chunks, each encrypted as one Noise message. */
export function writeFrame(session, frame) {
  checkFrame(frame);
  const bytes = enc(canonText(frame));
  if (bytes.length > FRAME_MAX) refuse("limit", "a frame over FRAME_MAX");
  for (let at = 0; at < bytes.length || at === 0; at += CHUNK) {
    const part = bytes.subarray(at, at + CHUNK);
    const last = at + CHUNK >= bytes.length;
    session.sink.write(session.cipher.send.encrypt(AD, concat(new Uint8Array([last ? 0 : 1]), part)));
    if (last) break;
  }
}

/** A frame's shape, exactly: the op's keys, typed and bounded. Throws bad_form. */
export function checkFrame(f) {
  if (!f || typeof f !== "object" || Array.isArray(f) || f.v !== FRAME_VERSION) refuse("bad_form", "a frame");
  const keys = Object.keys(f).sort().join();
  if (f.op === "grant") {
    if (keys !== "grant,op,v" || typeof f.grant !== "string" || f.grant.length === 0 || f.grant.length > FRAME_MAX - 64) refuse("bad_form", "a grant frame");
  } else if (f.op === "msg") {
    if (keys !== "env,id,op,v" || !isId(f.id) || typeof f.env !== "string" || f.env.length === 0 || f.env.length > ENV_MAX) refuse("bad_form", "a msg frame");
  } else if (f.op === "receipt") {
    const allowed = new Set(["v", "op", "id", "status", "reason", "retry_after_ms"]);
    if (!Object.keys(f).every((k) => allowed.has(k)) || !isId(f.id) || !RECEIPT_STATUS.has(f.status)) refuse("bad_form", "a receipt frame");
    if (f.reason !== undefined && !(typeof f.reason === "string" && CODE.test(f.reason))) refuse("bad_form", "a receipt's reason");
    if (f.retry_after_ms !== undefined && !(Number.isSafeInteger(f.retry_after_ms) && f.retry_after_ms >= 0 && f.retry_after_ms <= 3_600_000)) refuse("bad_form", "a receipt's retry_after_ms");
    if (f.status !== "delivered" && f.reason === undefined) refuse("bad_form", "a refused or retry receipt names its reason");
  } else refuse("bad_form", "an unknown frame op");
}

/** Reassembles a session's frames from its decrypted plaintexts: push(pt) returns the frame it completes, or null. Throws bad_form or limit. */
export function frameReader() {
  let parts = [], size = 0;
  return {
    push(pt) {
      if (!(pt instanceof Uint8Array) || pt.length < 1 || pt[0] > 1) refuse("bad_form", "a frame part's header");
      size += pt.length - 1;
      if (size > FRAME_MAX) refuse("limit", "a frame over FRAME_MAX");
      parts.push(pt.subarray(1));
      if (pt[0] === 1) return null;
      const bytes = concat(...parts);
      parts = []; size = 0;
      let f;
      try { f = parseCanonical(bytes, FRAME_MAX); } catch { refuse("bad_form", "a frame that isn't canonical JSON"); }
      checkFrame(f);
      return f;
    },
  };
}

// ---- peer grants ----------------------------------------------------------------------------------------------------

/**
 * The highest-generation verified grant of each peer host CERTIFICATE, in `dir` (one 0600 file per host and
 * certificate hash): a grant binds one certificate, so a session under another certificate of the same host never
 * uses it, and a new certificate's grants are ordered among themselves (its first grant isn't held back by the old
 * certificate's generation). held(host, certHash) answers { gen, digest (the SHA-256 of the signed bytes: what a
 * message's grant_digest names), body } or null. offer(host, bytes, { certHash, chain, aud, fleet, now }) verifies
 * and keeps a newer grant, and answers what is held after it; the exact bytes already held answer at once.
 */
export class PeerGrants {
  constructor(dir, { fsx = fs } = {}) { this.dir = dir; this.fsx = fsx; fsx.mkdirSync(dir, { recursive: true, mode: 0o700 }); this.cache = new Map(); }

  #name(host, certHash) {
    if (!isId(host)) refuse("bad_form", "a host id");
    if (typeof certHash !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(certHash)) refuse("bad_form", "a certificate hash");
    return `${host}.${certHash}.json`;
  }

  held(host, certHash) {
    const name = this.#name(host, certHash);
    if (this.cache.has(name)) return this.cache.get(name);
    let v = null;
    try {
      const j = JSON.parse(this.fsx.readFileSync(join(this.dir, name), "utf8"));
      if (Number.isSafeInteger(j?.gen) && typeof j.digest === "string" && j.body?.host === host && j.body?.cert === certHash) v = { gen: j.gen, digest: j.digest, env: j.env ?? null, body: j.body };
    } catch { v = null; }
    this.cache.set(name, v);
    return v;
  }

  offer(host, bytes, ctx) {
    const name = this.#name(host, ctx.certHash);
    const cur = this.held(host, ctx.certHash);
    if (cur && cur.env === sha256b64(bytes)) return cur; // (the same bytes again: verified when first held)
    const v = verifyGrant(bytes, { aud: ctx.aud, fleet: ctx.fleet, host, cert: ctx.certHash, now: ctx.now,
      resolveKey: (signer, _type, body) => deviceKey(ctx.chain, signer, body?.chain_seq).raw, hostInfo: {} });
    if (cur) {
      if (v.body.gen < cur.gen) refuse("stale_generation", "an older grant than the one held");
      if (v.body.gen === cur.gen) {
        if (v.hash !== cur.digest) refuse("stale_generation", "the same generation, other bytes");
        return cur;
      }
    }
    const next = { gen: v.body.gen, digest: v.hash, env: v.digest, body: v.body };
    writeDurable(this.dir, name, JSON.stringify(next));
    this.cache.set(name, next);
    return next;
  }
}

// ---- the delivery ledger --------------------------------------------------------------------------------------------

/**
 * Exactly-once delivery of peer messages into inbox v1, across crashes. `stateDir`: the host's state (inbox/<agent>/
 * lives there); `dir`: the ledger's own directory; `marks`: the turn marks (isDelivered(agent, seq)). state(host, id)
 * answers "done", "pending" or null. deliver(...) writes the message and answers its seq.
 */
export class DeliveryLedger {
  constructor(dir, { stateDir, marks, now = Date.now, fsx = fs } = {}) {
    Object.assign(this, { dir, stateDir, marks, now, fsx });
    fsx.mkdirSync(dir, { recursive: true, mode: 0o700 });
    this.path = join(dir, "delivered.jsonl");
    this.entries = new Map();
    this.#load();
  }

  #key(host, id) { return `${host}/${id}`; }

  #append(rec) {
    const fd = this.fsx.openSync(this.path, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW, 0o600);
    try { this.fsx.writeSync(fd, `${JSON.stringify(rec)}\n`); this.fsx.fsyncSync(fd); } finally { this.fsx.closeSync(fd); }
  }

  #load() {
    let text = "";
    try { text = this.fsx.readFileSync(this.path, "utf8"); } catch (e) { if (e?.code !== "ENOENT") throw e; }
    for (const line of text.split("\n")) {
      let r;
      try { r = JSON.parse(line); } catch { continue; } // (a torn last line: nothing it named was done)
      if (!r || typeof r !== "object" || !isId(r.from_host) || !isId(r.id)) continue;
      const k = this.#key(r.from_host, r.id);
      if (r.k === "pending") this.entries.set(k, { state: "pending", ...r });
      else if (r.k === "done" && this.entries.has(k)) this.entries.get(k).state = "done";
    }
    // (finish what a crash left: the pending entry's own message, at its own seq, unless it got there or has expired:
    //  an expired message is never delivered late)
    const at = this.now();
    for (const e of this.entries.values()) {
      if (e.state !== "pending") continue;
      if (e.not_after_ms > at && !this.#landed(e)) e.seq = this.#writeFree(e.agent, e.seq, e.m);
      e.state = "done";
    }
    // (compaction: keep every entry whose message can still be resent, i.e. its not_after hasn't passed)
    for (const [k, e] of this.entries) if (e.not_after_ms <= at) this.entries.delete(k);
    const keep = [...this.entries.values()].map(({ state: _s, k: _k, ...r }) => JSON.stringify({ k: "pending", ...r }) + "\n" + JSON.stringify({ k: "done", from_host: r.from_host, id: r.id }) + "\n").join("");
    writeDurable(this.dir, "delivered.jsonl", keep);
  }

  #inbox(agent) { return join(this.stateDir, "inbox", agent); }

  /** Did this entry's own message land at its seq? A file there that isn't ours (another writer took the seq) doesn't count. */
  #landed(e) {
    const dir = this.#inbox(e.agent);
    for (const p of [join(dir, `${e.seq}.json`), join(dir, "refused", `${e.seq}.json`)]) {
      let x;
      try { x = JSON.parse(this.fsx.readFileSync(p, "utf8")); } catch (err) { if (err?.code === "ENOENT") continue; return true; } // (unreadable: never overwrite it)
      return x?.body === e.m.body && x?.thread === e.m.thread && x?.from?.name === e.m.from?.name;
    }
    return this.marks?.isDelivered(e.agent, e.seq) === true;
  }

  #write(agent, seq, m) {
    const dir = this.#inbox(agent);
    this.fsx.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const fd = this.fsx.openSync(join(dir, `${seq}.json`), fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    try { this.fsx.writeSync(fd, JSON.stringify({ seq, ...m })); this.fsx.fsyncSync(fd); } finally { this.fsx.closeSync(fd); }
  }

  /** Write m at `seq`, or at the next free seq when another writer holds it; answers the seq used. */
  #writeFree(agent, seq, m) {
    for (; ; seq++) { try { this.#write(agent, seq, m); return seq; } catch (err) { if (err?.code !== "EEXIST") throw err; } }
  }

  state(host, id) { return this.entries.get(this.#key(host, id))?.state ?? null; }

  /** Deliver m ({ at, thread, body, from }) to `agent`, as message `id` from `from_host`: pending, the file, done. */
  deliver({ from_host, id, agent, not_after_ms, m }) {
    if (!isId(agent)) refuse("bad_form", "an agent id");
    if (validInboxMessage({ seq: 0, ...m }) !== "ok") refuse("bad_form", "not an inbox message");
    const k = this.#key(from_host, id);
    if (this.entries.get(k)?.state === "done") return this.entries.get(k).seq;
    const dir = this.#inbox(agent);
    this.fsx.mkdirSync(dir, { recursive: true, mode: 0o700 });
    for (let seq = this.now(); ; seq++) {
      // (the person's `host send --user` takes seqs the same way, O_EXCL: a held seq only costs the next one, and a
      //  pending entry whose seq another writer took is re-delivered at a free seq on recovery)
      const rec = { from_host, id, agent, seq, not_after_ms, m };
      this.#append({ k: "pending", ...rec });
      this.entries.set(k, { state: "pending", ...rec });
      try { this.#write(agent, seq, m); } catch (e) { if (e?.code === "EEXIST") continue; throw e; }
      this.#append({ k: "done", from_host, id });
      this.entries.get(k).state = "done";
      return seq;
    }
  }
}

// ---- the receiver ---------------------------------------------------------------------------------------------------

/**
 * Host to host messaging over peer sessions. deps: { self: { host, aud, fleet }, stateDir, chain() (the pinned chain
 * state), peerLive(cert, certBytes) (the listener's: throws unless the peer's certificate still verifies against the
 * chain now; every frame is checked with it, so a revoked peer is refused before the session's next recheck),
 * ownGrant() ({ gen, body } of this host's grant, or null), ownGrantBytes() (its signed bytes, or null), active(agent),
 * marks (the turn marks), syncChain() (optional: a chain ahead was named), audit(line), now }.
 * Returns { handler(session) (for the hub: every peer session), grants, ledger, sendGrant(session),
 * broadcastGrant(sessions) }.
 */
export function peerMessages(deps) {
  if (typeof deps.peerLive !== "function") refuse("bad_form", "peerMessages: peerLive");
  const now = deps.now ?? Date.now;
  const audit = deps.audit ?? (() => {});
  const grants = new PeerGrants(join(deps.stateDir, "peer", "grants"));
  const ledger = new DeliveryLedger(join(deps.stateDir, "peer"), { stateDir: deps.stateDir, marks: deps.marks, now });
  const sent = new Map(); // `${from_host}/${from_agent}` -> times accepted in the last minute

  const inWindow = (key) => { const t = now(); const xs = (sent.get(key) ?? []).filter((x) => x > t - 60_000); sent.set(key, xs); return xs.length; };

  const sendGrant = (session) => {
    const bytes = deps.ownGrantBytes?.();
    if (bytes && !session.closed) writeFrame(session, { v: FRAME_VERSION, op: "grant", grant: b64(bytes) });
  };

  /** One msg frame's outcome: the receipt to send. */
  const receive = async (session, f) => {
    const peerHost = session.peer.body.host;
    const receipt = (status, reason, extra = {}) => ({ v: FRAME_VERSION, op: "receipt", id: f.id, status, ...(reason ? { reason } : {}), ...extra });
    let m;
    try {
      // (hostRevoked: the frame's peerLive check, just before, is the revocation check against the chain now)
      m = (await verifyHostMessage(unb64(f.env), { aud: deps.self.aud, fleet: deps.self.fleet, cert: session.peer, hostRevoked: () => false })).body;
    } catch (e) { return receipt("refused", e instanceof FleetError ? e.code : "bad_form"); }
    if (m.id !== f.id) return receipt("refused", "bad_form");
    if (ledger.state(peerHost, m.id) === "done") return receipt("delivered");
    const sg = grants.held(peerHost, session.peer.hash);
    if (!sg || m.grant_gen > sg.gen) return receipt("retry", "grant_first");
    if (m.grant_gen < sg.gen) return receipt("refused", "stale_generation");
    const own = deps.ownGrant();
    if (!own) return receipt("retry", "grant_first"); // (this host has no grant yet: nothing can be checked)
    let r;
    try {
      r = checkAgentMessage(m, { host: deps.self.host, channel: session.hash, chain: deps.chain(), senderGrant: sg,
        recipientGrant: { gen: own.gen, digest: null, body: own.body }, now: now(), seen: (h, id) => ledger.state(h, id) !== null,
        sentInWindow: (a) => inWindow(`${peerHost}/${a}`), active: (a) => deps.active(a) === true });
    } catch (e) {
      if (!(e instanceof FleetError)) throw e;
      return e.code === "rate" ? receipt("retry", "rate", { retry_after_ms: RATE_RETRY_MS }) : receipt("refused", e.code);
    }
    if (!r.deliver) {
      if (r.fetch?.chain) { try { deps.syncChain?.(); } catch { /* (the next resend finds out) */ } return receipt("retry", "chain_first"); }
      return receipt("retry", "grant_first");
    }
    if (Buffer.byteLength(m.text, "utf8") > BODY_MAX) return receipt("refused", "limit");
    ledger.deliver({ from_host: peerHost, id: m.id, agent: m.to_agent, not_after_ms: m.not_after_ms,
      m: { at: new Date(now()).toISOString(), thread: `peer:${peerHost}:${m.from_agent}`, body: m.text, from: { kind: "agent", name: `${m.from_agent}@${peerHost}` } } });
    sent.get(`${peerHost}/${m.from_agent}`)?.push(now()) ?? sent.set(`${peerHost}/${m.from_agent}`, [now()]);
    return receipt("delivered");
  };

  const handler = (session) => {
    if (session.kind !== "peer") return;
    const reader = frameReader();
    const peerHost = session.peer.body.host;
    let frames = [];
    let chain = Promise.resolve(); // (frames are handled one at a time, in order)
    let backlog = 0; // (frames received and not yet handled: bounded, so a stalled check can't queue FRAMES_PER_MIN of them)
    const fail = (why) => { audit({ peer_session: { host: peerHost, closed: why } }); session.close(1008); };
    session.deliver((ct) => {
      if (session.closed) return;
      const t = now();
      frames = frames.filter((x) => x > t - 60_000);
      if (frames.length >= FRAMES_PER_MIN) return fail("rate");
      frames.push(t);
      let f;
      try { f = reader.push(session.cipher.receive.decrypt(AD, ct)); } catch (e) { return fail(e instanceof FleetError ? e.code : "bad_form"); }
      if (!f) return;
      if (backlog >= BACKLOG_MAX) return fail("limit");
      backlog++;
      chain = chain.then(async () => {
        if (session.closed) return;
        let revoked = false;
        try { await deps.peerLive(session.peer, session.peerBytes); } catch { revoked = true; }
        if (session.closed) return;
        if (revoked) {
          audit({ peer_session: { host: peerHost, refused: "host_revoked", op: f.op } });
          if (f.op === "msg") { try { writeFrame(session, { v: FRAME_VERSION, op: "receipt", id: f.id, status: "refused", reason: "host_revoked" }); } catch { /* (closing) */ } }
          return;
        }
        if (f.op === "grant") {
          try {
            const held = grants.offer(peerHost, unb64(f.grant), { certHash: session.peer.hash, chain: deps.chain(), aud: deps.self.aud, fleet: deps.self.fleet, now: now() });
            audit({ peer_grant: { host: peerHost, gen: held.gen } });
          } catch (e) { audit({ peer_grant: { host: peerHost, refused: e instanceof FleetError ? e.code : "error" } }); }
          return;
        }
        if (f.op === "receipt") { deps.onReceipt?.(session, f); return; }
        let out;
        try { out = await receive(session, f); } catch { out = { v: FRAME_VERSION, op: "receipt", id: f.id, status: "retry", reason: "outcome_unknown" }; }
        audit({ peer_message: { host: peerHost, id: f.id, status: out.status, reason: out.reason ?? null } });
        try { writeFrame(session, out); } catch { session.close(1011); }
      }).catch(() => session.close(1011)).finally(() => { backlog--; });
    });
    sendGrant(session);
  };

  return Object.freeze({ handler, grants, ledger, sendGrant, broadcastGrant: (sessions) => { for (const s of sessions) if (s.kind === "peer") sendGrant(s); } });
}
