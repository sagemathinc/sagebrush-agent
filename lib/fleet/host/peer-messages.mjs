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
import { dirname, join } from "node:path";
import { FleetError, b64, unb64, canonText, enc, concat, isId, parseCanonical, refuse, deviceKey, verifyHostMessage, checkAgentMessage, checkAgentRights, SIGNED_MAX, MESSAGE_LIFE_MS, MESSAGE_RATE_PER_MIN, MESSAGE_SKEW_MS, MESSAGE_TEXT_MAX } from "../index.mjs";
import { verifyGrant } from "./grant.mjs";
import { sha256b64 } from "../bytes.mjs";
import { writeDurable } from "./store.mjs";
import { BODY_MAX, validInboxMessage } from "./user-turns.mjs";
import { BROADCASTS_PER_MIN } from "./outbox.mjs";
import { inboxFingerprint } from "./turn-runner.mjs";
import { MAX_MESSAGE } from "../channel/noise.mjs";

export const FRAME_VERSION = 1;
/** One Noise plaintext: the header byte and at most CHUNK bytes of the frame (the AEAD tag stays within MAX_MESSAGE). */
export const CHUNK = MAX_MESSAGE - 16 - 1;
/** A frame assembled: a grant (base64url of its envelope: at most SIGNED_MAX signed bytes and the signature's fields) and its own fields. */
export const FRAME_MAX = Math.ceil((SIGNED_MAX + 4096) / 3) * 4 + 1024;
/**
 * A msg frame's envelope (base64url): a host message whose text is at most MESSAGE_TEXT_MAX bytes, in canonical JSON,
 * where a control character escapes to 6 bytes, plus its fields and signature. An envelope over it is refused `limit`.
 */
export const ENV_MAX = Math.ceil((6 * MESSAGE_TEXT_MAX + 8192) / 3) * 4;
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
  const bytes = enc(canonText(frame, FRAME_MAX));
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
    if (keys !== "env,id,op,v" || !isId(f.id) || typeof f.env !== "string" || f.env.length === 0) refuse("bad_form", "a msg frame");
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
      if (pt[0] === 1 && pt.length - 1 !== CHUNK) refuse("bad_form", "a frame part before the last that isn't a full CHUNK");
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

/** Write all of `text` at fd: a short write continues where it stopped; a write of nothing (or a bad count) throws. */
function writeAll(fsx, fd, text) {
  const buf = Buffer.from(text, "utf8");
  for (let at = 0; at < buf.length;) {
    const n = fsx.writeSync(fd, buf, at, buf.length - at);
    if (!Number.isSafeInteger(n) || n <= 0 || n > buf.length - at) throw new Error("a write that wrote nothing");
    at += n;
  }
}

/** Make a directory's entries durable (a new name in it, linked or created). */
function fsyncDir(fsx, dir) {
  const fd = fsx.openSync(dir, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY);
  try { fsx.fsyncSync(fd); } finally { fsx.closeSync(fd); }
}

/** How many files a batch writes and syncs at once (the syncs of concurrent writes are batched by the filesystem). */
export const BATCH_IO = 32;

/**
 * How long a delivered entry's claim on its seq is kept: as long as any other message could still name that seq. One
 * that names seq s was tried no later than s, and is valid until at most its try + MESSAGE_SKEW_MS + MESSAGE_LIFE_MS
 * (checkAgentMessage admits an at_ms that far ahead), so until s + both; and a minute more, for the clock's steps.
 */
export const CLAIM_MS = MESSAGE_LIFE_MS + MESSAGE_SKEW_MS + 60_000;

/**
 * Exactly-once delivery of peer messages into inbox v1, across crashes. `stateDir`: the host's state (inbox/<agent>/
 * lives there); `dir`: the ledger's own directory; `marks`: the turn marks (isDelivered(agent, seq), heardAs(agent,
 * seq); either may throw: unknown). state(host, id) answers "done", "pending" or null. deliver(...) writes the message
 * and answers its seq.
 *
 * THE INVARIANT: only deliver() writes a message, and its callers check the rights first (peer-messages' receive and
 * local). Recovery (the load, and settle) only CONFIRMS what is already on disk: a pending entry whose file is there (or
 * was acknowledged, by its fingerprint) is recorded done; anything else stays as it is, to be written by the sender's
 * next attempt (through the rights, as they are then) or to expire. Nothing a read can't establish (an I/O error, an
 * unreadable mark) is concluded: the entry stays pending and is asked again.
 *
 * Each seq a message is tried at is recorded `pending` BEFORE its file is written, so the ledger's last pending entry
 * for an id always names the one seq its message can be at. A file is written whole or not at all (a temporary file,
 * then a hard link under the seq's name, which fails if the name is taken). A seq is free only if no file holds it and
 * the turn marks don't call it delivered: a seq another writer took (and whoever acknowledged) costs the next one.
 */
export class DeliveryLedger {
  constructor(dir, { stateDir, marks, now = Date.now, fsx = fs, keep = () => false } = {}) {
    Object.assign(this, { dir, stateDir, marks, now, fsx, keep });
    fsx.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fsyncDir(fsx, dirname(dir)); fsyncDir(fsx, dir);
    this.tmp = join(dir, "tmp");
    fsx.rmSync(this.tmp, { recursive: true, force: true }); // (a crash's half-written temporaries: never linked anywhere)
    fsx.mkdirSync(this.tmp, { recursive: true, mode: 0o700 });
    this.path = join(dir, "delivered.jsonl");
    this.entries = new Map();
    this.claims = new Map(); // (`${agent}/${seq}` -> the id key whose pending record named that seq first: its owner)
    this.#load();
  }

  #key(host, id) { return `${host}/${id}`; }

  /**
   * Append one record. Any failure, even after some of its bytes reached the file, marks the ledger `torn`: no record
   * is appended after a possible fragment, since the next deliver reloads first (the reload's compaction rewrites the
   * journal whole, without the fragment, and finishes what was pending).
   */
  #append(...recs) {
    if (recs.length === 0) return;
    try {
      const fd = this.fsx.openSync(this.path, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW, 0o600);
      try { writeAll(this.fsx, fd, recs.map((r) => `${JSON.stringify(r)}\n`).join("")); this.fsx.fsyncSync(fd); } finally { this.fsx.closeSync(fd); }
    } catch (e) { this.torn = true; throw e; }
    if (!this.journaled) { fsyncDir(this.fsx, this.dir); this.journaled = true; } // (the journal's own name, once)
  }

  #load() {
    let text = "";
    try { text = this.fsx.readFileSync(this.path, "utf8"); } catch (e) { if (e?.code !== "ENOENT") throw e; }
    for (const line of text.split("\n")) {
      let r;
      try { r = JSON.parse(line); } catch { continue; } // (a torn last line: nothing it named was done)
      if (!r || typeof r !== "object" || !isId(r.from_host) || !isId(r.id)) continue;
      const k = this.#key(r.from_host, r.id);
      if (r.k === "claim") { if (isId(r.agent) && Number.isSafeInteger(r.seq)) this.#claim(r.agent, r.seq, k); continue; } // (a rewrite's: who claimed a seq first)
      if (r.k === "pending") { this.entries.set(k, { state: "pending", ...r }); this.#claim(r.agent, r.seq, k); } // (the last one names the seq)
      else if (r.k === "done" && this.entries.has(k)) this.entries.get(k).state = "done";
    }
    // (compaction: keep every entry whose message can still be resent, i.e. its not_after hasn't passed; an expired
    //  pending message is never delivered late)
    const at = this.now();
    // (and a delivered entry its sender still asks after, keep(from_host, id): a message to this host's own agent whose
    //  outcome a crash left unrecorded is answered delivered from here, however late the restart. One still pending
    //  whose inbox file is there (the crash came after the file, before `done`) was delivered too: marked done, never
    //  written again; one whose file is surely not there is dropped, never delivered late; one whose inbox can't be
    //  read (EIO) is uncertain: kept pending, never finished, and asked again by settle. A sender that can't say
    //  whether it still asks (its outbox unreadable) keeps the entry too)
    for (const [k, e] of this.entries) {
      if (e.not_after_ms > at) continue;
      // (a pending entry past its deadline is first confirmed, whoever still asks after it: its file there (made
      //  durable) makes it done, and its claim is then kept below; its file surely not there drops it (never delivered
      //  late); a read or sync that fails leaves it unknown, kept and asked again)
      if (e.state === "pending") {
        try { if (this.#at(e, e.seq) === "ours") { this.#durable(e.agent); e.state = "done"; } } catch { continue; }
        if (e.state === "pending") { this.entries.delete(k); continue; }
      }
      // (a delivered entry's claim on its seq is kept while any other message could still name that seq: one names a
      //  seq no earlier than its try, and is valid until at most its try + MESSAGE_SKEW_MS + MESSAGE_LIFE_MS, so past
      //  seq + CLAIM_MS no entry can. Dropped sooner, another message with the same content would confirm against this
      //  one's file)
      if (e.seq + CLAIM_MS > at) continue;
      let kept = true;
      try { kept = this.keep(e.from_host, e.id) === true; } catch { /* (unknown: kept) */ }
      if (!kept) this.entries.delete(k);
    }
    // (each seq's claim first, as its first claimer, before any pending line: a rewrite never reorders who claimed a seq
    //  first, whatever order the entries are kept in)
    const claimed = [...this.claims].filter(([, owner]) => this.entries.has(owner)).map(([c, owner]) => {
      const e = this.entries.get(owner), cut = c.lastIndexOf("/");
      return JSON.stringify({ k: "claim", from_host: e.from_host, id: e.id, agent: c.slice(0, cut), seq: Number(c.slice(cut + 1)) }) + "\n";
    }).join("");
    const keep = claimed + [...this.entries.values()].map(({ state, k: _k, ...r }) => JSON.stringify({ k: "pending", ...r }) + "\n" + (state === "done" ? JSON.stringify({ k: "done", from_host: r.from_host, id: r.id }) + "\n" : "")).join("");
    writeDurable(this.dir, "delivered.jsonl", keep);
    // (finish what a crash left)
    // (confirm only, never write: a pending entry whose file is there was delivered, and is recorded done; one whose
    //  file isn't waits for its sender's next attempt, whose rights are checked before deliver writes. A read that
    //  can't be made (an inbox or mark unreadable) leaves it pending. A failed append is not that: the journal may end
    //  in a fragment (torn), so the load fails, as a reload does, and nothing is appended after it)
    for (const e of this.entries.values()) {
      if (e.state !== "pending" || e.not_after_ms <= at) continue;
      try { this.#confirm(e); } catch (err) { if (this.torn) throw err; }
    }
  }

  /** After a failed append (`torn`), the journal reloaded before anything else is recorded; throws, still torn, if it can't. */
  #reload() {
    if (!this.torn) return;
    this.torn = false; this.entries = new Map(); this.claims = new Map();
    try { this.#load(); } catch (e) { this.torn = true; throw e; }
  }

  #inbox(agent) { return join(this.stateDir, "inbox", agent); }

  #claim(agent, seq, k) { const c = `${agent}/${seq}`; if (!this.claims.has(c)) this.claims.set(c, k); }

  /**
   * What holds `seq` in e's agent's inbox: "ours" (e's own message), "taken" (anything else), or "free". A seq whose
   * first pending record is another id's is that id's: taken, whatever the file there holds (two messages with the
   * same content in the same millisecond are still two). An inbox file that can't be read (anything but ENOENT) throws:
   * whether it is ours is unknown, so nothing is concluded and nothing written (no second copy, no expired outcome).
   */
  #at(e, seq) {
    const owner = this.claims.get(`${e.agent}/${seq}`);
    if (owner !== undefined && owner !== this.#key(e.from_host, e.id)) return "taken";
    const dir = this.#inbox(e.agent);
    for (const p of [join(dir, `${seq}.json`), join(dir, "refused", `${seq}.json`)]) {
      let text, x;
      try { text = this.fsx.readFileSync(p, "utf8"); } catch (err) { if (err?.code === "ENOENT") continue; throw err; }
      try { x = JSON.parse(text); } catch { return "taken"; } // (not a whole message: never ours, which is written whole)
      const m = e.m;
      return x?.seq === seq && x.at === m.at && x.body === m.body && x.thread === m.thread && x.from?.kind === m.from?.kind && x.from?.name === m.from?.name ? "ours" : "taken";
    }
    // (no file, but marked delivered: a message was there and its turn acknowledged it, removing its file. It was e's
    //  only when the mark's fingerprint is e's message's (its link landed, only its `done` was lost): not written again,
    //  and delivered. Otherwise (another writer's message, or a mark without a fingerprint) it can't be proven ours: the
    //  seq is never reused and the message goes to a fresh one, at worst a duplicate, never a loss)
    if (this.marks?.isDelivered(e.agent, seq) !== true) return "free";
    const fp = this.marks.heardAs?.(e.agent, seq) ?? null;
    return fp !== null && fp === inboxFingerprint(e.m) ? "ours" : "taken";
  }

  /** Write m at `seq`, whole or not at all; EEXIST when the seq is taken meanwhile. */
  #write(agent, seq, m) {
    const dir = this.#inbox(agent);
    if (this.fsx.mkdirSync(dir, { recursive: true, mode: 0o700 }) !== undefined) { fsyncDir(this.fsx, dirname(dir)); fsyncDir(this.fsx, dirname(dirname(dir))); } // (a new inbox directory's own name)
    const t = join(this.tmp, `${agent}.${seq}.json`);
    const fd = this.fsx.openSync(t, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW, 0o600);
    try { writeAll(this.fsx, fd, JSON.stringify({ seq, ...m })); this.fsx.fsyncSync(fd); } finally { this.fsx.closeSync(fd); }
    try { this.fsx.linkSync(t, join(dir, `${seq}.json`)); } finally { this.fsx.rmSync(t, { force: true }); }
    this.#durable(agent); // (the new name, and the directory's own, durable before `done` is appended)
  }

  /** Put e's message in the inbox: at e.seq, or the next seq that holds it or is free, each recorded before its write; then done. */
  #finish(e) {
    for (let seq = e.seq; ; seq++) {
      // (recorded first, then taken: a failed append leaves e at its last recorded seq)
      if (seq !== e.seq) { this.#append({ k: "pending", from_host: e.from_host, id: e.id, agent: e.agent, seq, not_after_ms: e.not_after_ms, m: e.m }); this.#claim(e.agent, seq, this.#key(e.from_host, e.id)); e.seq = seq; }
      const there = this.#at(e, seq);
      if (there === "taken") continue;
      if (there === "free") { try { this.#write(e.agent, seq, e.m); } catch (err) { if (err?.code === "EEXIST") continue; throw err; } }
      else this.#durable(e.agent); // (already there: made durable before it is recorded done)
      this.#append({ k: "done", from_host: e.from_host, id: e.id });
      e.state = "done";
      return seq;
    }
  }

  state(host, id) { return this.entries.get(this.#key(host, id))?.state ?? null; }

  /** e recorded done when its message is at its seq (or was, acknowledged): "done", else e's state. Never writes. */
  #confirm(e) {
    if (e.state === "done" || this.#at(e, e.seq) !== "ours") return e.state;
    this.#durable(e.agent);
    this.#append({ k: "done", from_host: e.from_host, id: e.id });
    e.state = "done";
    return "done";
  }

  /**
   * A message's delivery as the disk shows it, confirmed: "done" when its file is in the inbox (or was, acknowledged)
   * though a crash or a failed append lost its `done` (recorded now), else its state as it stands, or null. Never
   * writes a message: asked before the rights (a message already delivered stays delivered whatever the rights are
   * now) and at the deadline (never delivered late). Throws when the disk can't be read: unknown, asked again.
   */
  settle(host, id, want = null) {
    this.#reload();
    const e = this.entries.get(this.#key(host, id));
    if (e && want && !this.#same(e, want.agent, want.m)) refuse("bad_form", "this message id is held for another message");
    return e ? this.#confirm(e) : null;
  }

  /** Whether entry e holds this message: the same target, text, thread and sender (`at` is each attempt's own). */
  #same(e, agent, m) {
    return e.agent === agent && e.m.body === m?.body && e.m.thread === m?.thread && e.m.from?.kind === m?.from?.kind && e.m.from?.name === m?.from?.name;
  }

  /**
   * The agent's inbox directory synced, and its parents (inbox/ and the state directory), so a file confirmed there
   * survives a power loss even when the directory itself is new and an earlier sync of its name failed. No inbox
   * directory: nothing to sync.
   */
  #durable(agent) {
    const dir = this.#inbox(agent);
    try { fsyncDir(this.fsx, dir); } catch (err) { if (err?.code === "ENOENT") return; throw err; }
    fsyncDir(this.fsx, dirname(dir));
    fsyncDir(this.fsx, dirname(dirname(dir)));
  }

  /**
   * Deliver many messages at once, each as deliver() would, with deliver()'s durability order kept across the batch:
   * every new pending record in ONE append (one sync), then each file written and synced (concurrently, at most
   * BATCH_IO at a time) and linked, then each inbox directory synced once, then every done record in ONE append. So no
   * file is written before its pending record is durable, and no done is recorded before its file and directory are.
   * An item off the fast path (its id already held, its seq taken, a link that collides) goes through deliver() itself.
   * items: [{ from_host, id, agent, not_after_ms, m }]. Returns, per item, { seq } or { error } (the FleetError or I/O
   * error that item met: it stays pending, asked again). A failed append fails the whole batch (torn, as deliver).
   */
  async deliverMany(items) {
    this.#reload();
    const out = new Array(items.length), fresh = [], slow = [], keys = new Set(), last = new Map(); // (agent -> the batch's last seq)
    // (an agent's messages stay in the batch's order: once one goes the slow way (deliver), or waits, its later ones do)
    const slowAgents = new Set(), heldAgents = new Set();
    const wait = () => Object.assign(new Error("waits behind an earlier message to the same agent"), { code: "EAGAIN" });
    // (each agent's seqs start past every seq the ledger holds for it, so none of the batch lands before an earlier one)
    const agents = new Set(items.map((x) => x.agent));
    for (const e of this.entries.values()) if (agents.has(e.agent) && e.seq > (last.get(e.agent) ?? -1)) last.set(e.agent, e.seq);
    items.forEach((x, i) => {
      try {
        if (!isId(x.agent)) refuse("bad_form", "an agent id");
        const ok = validInboxMessage({ seq: Number.MAX_SAFE_INTEGER, ...x.m });
        if (ok === "size") refuse("limit", "the stored message would be over INBOX_MAX");
        if (ok !== "ok") refuse("bad_form", "not an inbox message");
      } catch (e) { out[i] = { error: e }; return; }
      const k = this.#key(x.from_host, x.id);
      if (this.entries.has(k) || keys.has(k) || slowAgents.has(x.agent)) { slow.push(i); slowAgents.add(x.agent); return; }
      keys.add(k);
      // (each agent's messages at distinct seqs, increasing, from now on)
      const seq = Math.max(this.now(), (last.get(x.agent) ?? -1) + 1);
      last.set(x.agent, seq);
      fresh.push({ i, k, e: { state: "pending", from_host: x.from_host, id: x.id, agent: x.agent, seq, not_after_ms: x.not_after_ms, m: x.m } });
    });
    // (each seq checked before anything is recorded: one taken (another file there) sends its item, and the agent's
    //  later ones, the slow way, unrecorded, so deliver gives them fresh seqs in the batch's order)
    const writes = [], there = [], go = [];
    for (const f of fresh) {
      if (slowAgents.has(f.e.agent)) { slow.push(f.i); continue; }
      if (heldAgents.has(f.e.agent)) { out[f.i] = { error: wait() }; continue; }
      let at;
      try { at = this.#at(f.e, f.e.seq); } catch (e) { out[f.i] = { error: e }; heldAgents.add(f.e.agent); continue; }
      if (at === "taken") { slow.push(f.i); slowAgents.add(f.e.agent); continue; }
      (at === "free" ? writes : there).push(f);
      go.push(f);
    }
    // (1) every pending record, durable before any file
    this.#append(...go.map(({ e: { state: _s, ...r } }) => ({ k: "pending", ...r })));
    for (const { k, e } of go) { this.#claim(e.agent, e.seq, k); this.entries.set(k, e); }
    // (2) each file, whole: every temporary written and synced (concurrently), then each linked under its seq, in the
    //     batch's order, only once all are written: no reader sees a later message before an earlier one
    const P = this.fsx.promises ?? (this.fsx === fs ? fs.promises : null);
    const tmpOf = (f) => join(this.tmp, `${f.e.agent}.${f.e.seq}.json`);
    const writeOne = async (f) => {
      const t = tmpOf(f);
      if (P) {
        const h = await P.open(t, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW, 0o600);
        try { await h.writeFile(JSON.stringify({ seq: f.e.seq, ...f.e.m })); await h.sync(); } finally { await h.close(); }
      } else {
        const fd = this.fsx.openSync(t, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW, 0o600);
        try { writeAll(this.fsx, fd, JSON.stringify({ seq: f.e.seq, ...f.e.m })); this.fsx.fsyncSync(fd); } finally { this.fsx.closeSync(fd); }
      }
    };
    const written = new Set();
    for (let at = 0; at < writes.length; at += BATCH_IO) {
      const part = writes.slice(at, at + BATCH_IO);
      const rs = await Promise.allSettled(part.map(writeOne));
      rs.forEach((r, j) => { if (r.status === "fulfilled") written.add(part[j]); else out[part[j].i] = { error: r.reason }; });
    }
    // (an item whose write failed, or whose seq was taken meanwhile, holds its agent's later ones: they wait (answered
    //  retry), never overtaking it with the lower seqs they were given)
    const behind = new Set();
    const linked = [];
    for (const f of writes) {
      const t = tmpOf(f);
      try {
        if (heldAgents.has(f.e.agent) || behind.has(f.e.agent)) { out[f.i] ??= { error: wait() }; continue; }
        if (!written.has(f)) { heldAgents.add(f.e.agent); continue; }
        // (never delivered late: its end passed while it was being written)
        if (this.now() >= f.e.not_after_ms) { out[f.i] = { error: Object.assign(new Error("its deadline passed"), { code: "expired" }) }; continue; }
        const dir = this.#inbox(f.e.agent);
        this.fsx.mkdirSync(dir, { recursive: true, mode: 0o700 });
        try { this.fsx.linkSync(t, join(dir, `${f.e.seq}.json`)); linked.push(f); } catch (e) {
          if (e?.code === "EEXIST") { slow.push(f.i); behind.add(f.e.agent); } // (taken meanwhile: the next seq, through deliver)
          else { out[f.i] = { error: e }; heldAgents.add(f.e.agent); }
        }
      } finally { this.fsx.rmSync(t, { force: true }); }
    }
    // (3) each inbox directory, and its parents, once; (4) then every done record, in one append
    const ready = [...linked, ...there], synced = new Map();
    for (const f of ready) {
      if (!synced.has(f.e.agent)) { try { this.#durable(f.e.agent); synced.set(f.e.agent, null); } catch (e) { synced.set(f.e.agent, e); } }
      const err = synced.get(f.e.agent);
      if (err) out[f.i] = { error: err };
    }
    const done = ready.filter((f) => !out[f.i]);
    this.#append(...done.map((f) => ({ k: "done", from_host: f.e.from_host, id: f.e.id })));
    for (const f of done) { f.e.state = "done"; out[f.i] = { seq: f.e.seq }; }
    // (the rest, one at a time, as deliver() does, in the batch's order; an agent held by a failure waits)
    for (const i of slow.sort((x, y) => x - y)) {
      if (heldAgents.has(items[i].agent)) { out[i] ??= { error: wait() }; continue; }
      // (never delivered late, this way either)
      if (this.now() >= items[i].not_after_ms) { out[i] = { error: Object.assign(new Error("its deadline passed"), { code: "expired" }) }; continue; }
      try { out[i] = { seq: this.deliver(items[i]) }; } catch (e) { out[i] = { error: e }; heldAgents.add(items[i].agent); }
    }
    return out;
  }

  /**
   * Deliver m ({ at, thread, body, from }) to `agent`, as message `id` from `from_host`: pending, the file, done. An id
   * still pending (an earlier attempt failed after its pending record) is finished with its own message, not written
   * again; an id held for another message (another target or content) is refused bad_form, never finished. Refuses
   * `limit` when the stored record would be over the inbox's INBOX_MAX (JSON escapes can make it larger than the body).
   */
  deliver({ from_host, id, agent, not_after_ms, m }) {
    this.#reload(); // (as at start)
    if (!isId(agent)) refuse("bad_form", "an agent id");
    // (at the longest seq a file can carry: the stored record, as the inbox reader measures it, at any seq)
    const ok = validInboxMessage({ seq: Number.MAX_SAFE_INTEGER, ...m });
    if (ok === "size") refuse("limit", "the stored message would be over INBOX_MAX");
    if (ok !== "ok") refuse("bad_form", "not an inbox message");
    const k = this.#key(from_host, id);
    const cur = this.entries.get(k);
    // (an id held for another message (another target, or other text, thread or sender; `at` is each attempt's own) is
    //  never finished with this one: the caller checked the rights of THIS message, not of the one the entry holds)
    if (cur && !this.#same(cur, agent, m)) {
      refuse("bad_form", "this message id is held for another message");
    }
    if (cur?.state === "done") return cur.seq;
    if (cur) return this.#finish(cur);
    const e = { state: "pending", from_host, id, agent, seq: this.now(), not_after_ms, m };
    this.#append({ k: "pending", from_host, id, agent, seq: e.seq, not_after_ms, m });
    this.#claim(agent, e.seq, k);
    this.entries.set(k, e);
    return this.#finish(e);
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
/**
 * The broadcasts admitted on this host (peerMessages): a broadcast is admitted at its first recipient delivered here,
 * and stays admitted for a message's whole life (MESSAGE_LIFE_MS + MESSAGE_SKEW_MS). Journaled in
 * <dir>/admissions.jsonl: each admission appended and synced BEFORE the delivery it admits, the journal rewritten at
 * open without the expired ones, so a restart neither forgets an admitted broadcast nor starts its sender's minute
 * empty. A failed append marks the journal torn: the next admission rewrites it whole first.
 */
class Admissions {
  constructor(dir, { now, fsx = fs }) {
    Object.assign(this, { dir, now, fsx });
    this.path = join(dir, "admissions.jsonl");
    this.byBid = new Map(); // bid -> { key, at }
    let text = "";
    try { text = fsx.readFileSync(this.path, "utf8"); } catch (e) { if (e?.code !== "ENOENT") throw e; }
    for (const line of text.split("\n")) {
      let r;
      try { r = JSON.parse(line); } catch { continue; } // (a torn line: its delivery never followed)
      if (r && isId(r.bid) && typeof r.key === "string" && Number.isSafeInteger(r.at) && !this.byBid.has(r.bid)) this.byBid.set(r.bid, { key: r.key, at: r.at });
    }
    this.#rewrite();
  }

  #rewrite() {
    const keep = this.now() - (MESSAGE_LIFE_MS + MESSAGE_SKEW_MS);
    for (const [bid, a] of this.byBid) if (a.at <= keep) this.byBid.delete(bid);
    writeDurable(this.dir, "admissions.jsonl", [...this.byBid].map(([bid, a]) => `${JSON.stringify({ bid, ...a })}\n`).join(""));
    this.torn = false;
  }

  has(bid) { return this.byBid.has(bid); }

  /** Sender `key`'s admissions in the last minute. */
  inWindow(key) { const t = this.now() - 60_000; let n = 0; for (const a of this.byBid.values()) if (a.key === key && a.at > t) n++; return n; }

  /** Admit [{ bid, key }], durably; throws on an I/O failure (then none is admitted). */
  add(list) {
    if (!list.length) return;
    if (this.torn) this.#rewrite();
    const at = this.now();
    try {
      const fd = this.fsx.openSync(this.path, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | fs.constants.O_NOFOLLOW, 0o600);
      try { writeAll(this.fsx, fd, list.map((x) => `${JSON.stringify({ bid: x.bid, key: x.key, at })}\n`).join("")); this.fsx.fsyncSync(fd); } finally { this.fsx.closeSync(fd); }
    } catch (e) { this.torn = true; throw e; }
    for (const x of list) this.byBid.set(x.bid, { key: x.key, at });
  }
}

export function peerMessages(deps) {
  if (typeof deps.peerLive !== "function") refuse("bad_form", "peerMessages: peerLive");
  const now = deps.now ?? Date.now;
  const audit = deps.audit ?? (() => {});
  const grants = new PeerGrants(join(deps.stateDir, "peer", "grants"));
  const ledger = new DeliveryLedger(join(deps.stateDir, "peer"), { stateDir: deps.stateDir, marks: deps.marks, now, fsx: deps.fsx,
    keep: (h, id) => h === deps.self.host && deps.keepLocal?.(id) === true });
  const sent = new Map(); // `${from_host}/${from_agent}` -> times accepted in the last minute
  // (broadcasts, from this host's own outbox: a broadcast's first recipient delivered ADMITS it, which counts once
  //  against its sender's rate and is one of its BROADCASTS_PER_MIN admissions a minute; its other recipients then go
  //  without counting. The cap is here, where the deliveries are, not only where broadcasts are queued: broadcasts
  //  queued behind a full minute are admitted at most BROADCASTS_PER_MIN a minute, and a restart keeps the count)
  const admissions = new Admissions(join(deps.stateDir, "peer"), { now, fsx: deps.fsx });

  const inWindow = (key) => { const t = now(); const xs = (sent.get(key) ?? []).filter((x) => x > t - 60_000); sent.set(key, xs); return xs.length; };

  const sendGrant = (session) => {
    const bytes = deps.ownGrantBytes?.();
    if (bytes && !session.closed) writeFrame(session, { v: FRAME_VERSION, op: "grant", grant: b64(bytes) });
  };

  /** The inbox record of message m from `host`, but its `at` (each attempt's own). */
  const recordOf = (host, m) => ({ thread: `peer:${host}:${m.from_agent}`, body: m.text, from: { kind: "agent", name: `${m.from_agent}@${host}` } });

  /** One msg frame's outcome: the receipt to send. */
  const receive = async (session, f) => {
    const peerHost = session.peer.body.host;
    const receipt = (status, reason, extra = {}) => ({ v: FRAME_VERSION, op: "receipt", id: f.id, status, ...(reason ? { reason } : {}), ...extra });
    if (f.env.length > ENV_MAX) return receipt("refused", "limit");
    let m;
    try {
      // (hostRevoked: the frame's peerLive check, just before, is the revocation check against the chain now)
      m = (await verifyHostMessage(unb64(f.env), { aud: deps.self.aud, fleet: deps.self.fleet, cert: session.peer, hostRevoked: () => false })).body;
    } catch (e) { return receipt("refused", e instanceof FleetError ? e.code : "bad_form"); }
    if (m.id !== f.id) return receipt("refused", "bad_form");
    // (already delivered, the disk says: so it stays, whatever the rights are now; but only for this very message)
    try { if (ledger.settle(peerHost, m.id, { agent: m.to_agent, m: recordOf(peerHost, m) }) === "done") return receipt("delivered"); }
    catch (e) { if (e instanceof FleetError) return receipt("refused", e.code); throw e; }
    const sg = grants.held(peerHost, session.peer.hash);
    if (!sg || m.grant_gen > sg.gen) return receipt("retry", "grant_first");
    if (m.grant_gen < sg.gen) return receipt("refused", "stale_generation");
    const own = deps.ownGrant();
    if (!own) return receipt("retry", "grant_first"); // (this host has no grant yet: nothing can be checked)
    let r;
    try {
      r = checkAgentMessage(m, { host: deps.self.host, channel: session.hash, chain: deps.chain(), senderGrant: sg,
        recipientGrant: { gen: own.gen, digest: null, body: own.body }, now: now(), seen: (h, id) => ledger.state(h, id) === "done",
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
    try {
      ledger.deliver({ from_host: peerHost, id: m.id, agent: m.to_agent, not_after_ms: m.not_after_ms, m: { at: new Date(now()).toISOString(), ...recordOf(peerHost, m) } });
    } catch (e) { if (e instanceof FleetError) return receipt("refused", e.code); throw e; }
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
      let f;
      try { f = reader.push(session.cipher.receive.decrypt(AD, ct)); } catch (e) { return fail(e instanceof FleetError ? e.code : "bad_form"); }
      if (!f) return;
      // (the rate counts frames, not their parts: a frame's parts are bounded by the reader, every one but the last a full CHUNK)
      const t = now();
      frames = frames.filter((x) => x > t - 60_000);
      if (frames.length >= FRAMES_PER_MIN) return fail("rate");
      frames.push(t);
      if (backlog >= BACKLOG_MAX) return fail("limit");
      backlog++;
      chain = chain.then(async () => {
        if (session.closed) return;
        let revoked = false;
        // (against the chain as it is at the end: again while a re-read replaced the chain during the check)
        try { for (let c = null; c !== deps.chain();) { c = deps.chain(); await deps.peerLive(session.peer, session.peerBytes); } } catch { revoked = true; }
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

  /**
   * A message between two agents of THIS host (the outbox's, to_host this host): the same rights as a peer's, under
   * this host's own grant on both sides (checkAgentRights), the same rate, the same ledger (keyed by this host and the
   * id, so a resend after a crash delivers once) and the same inbox record. Nothing is signed or framed. Returns the
   * receipt a peer would send: { status: delivered | refused | retry, reason?, retry_after_ms? }.
   */
  const localOnce = (m) => {
    const self = deps.self.host;
    const receipt = (status, reason, extra = {}) => ({ status, ...(reason ? { reason } : {}), ...extra });
    // (already delivered, the disk says: so it stays, whatever the rights are now; but only for this very message)
    try { if (ledger.settle(self, m.id, { agent: m.to_agent, m: recordOf(self, m) }) === "done") return receipt("delivered"); }
    catch (e) { if (e instanceof FleetError) return receipt("refused", e.code); throw e; }
    if (now() >= m.not_after_ms) return receipt("refused", "grant_expired");
    const own = deps.ownGrant();
    if (!own) return receipt("retry", "grant_first");
    try {
      checkAgentRights(m, { senderGrant: own.body, recipientGrant: own.body, now: now(), sentInWindow: (a) => (admitted(m) ? 0 : inWindow(`${self}/${a}`)), active: (a) => deps.active(a) === true });
    } catch (e) {
      if (!(e instanceof FleetError)) throw e;
      return e.code === "rate" ? receipt("retry", "rate", { retry_after_ms: RATE_RETRY_MS }) : receipt("refused", e.code);
    }
    if (Buffer.byteLength(m.text, "utf8") > BODY_MAX) return receipt("refused", "limit");
    const key = `${self}/${m.from_agent}`;
    if (m.bid && !admitted(m)) {
      // (a broadcast's first delivery admits it: within its sender's admissions a minute, and recorded before it)
      if (admissions.inWindow(key) >= BROADCASTS_PER_MIN) return receipt("retry", "rate", { retry_after_ms: RATE_RETRY_MS });
      admissions.add([{ bid: m.bid, key }]);
      count(key);
    }
    try {
      ledger.deliver({ from_host: self, id: m.id, agent: m.to_agent, not_after_ms: m.not_after_ms, m: { at: new Date(now()).toISOString(), ...recordOf(self, m) } });
    } catch (e) { if (e instanceof FleetError) return receipt("refused", e.code); throw e; }
    if (!m.bid) count(key);
    return receipt("delivered");
  };
  // (the sender's rate: a message counts once delivered; a broadcast once, when admitted, the rest of it never)
  const admitted = (m) => !!m.bid && admissions.has(m.bid);
  const count = (key) => { sent.get(key)?.push(now()) ?? sent.set(key, [now()]); };

  /**
   * Many messages to agents of this host at once, each checked exactly as localOnce checks one (the identity, the
   * deadline, the rights and the rate, counting the batch's own earlier admissions), then delivered in ONE
   * ledger.deliverMany. Resolves to a receipt per message, in order; an item whose delivery met an I/O error is
   * answered retry (outcome_unknown): it stays pending, asked again. Rejects when the ledger can't record at all (torn).
   */
  const localMany = async (ms) => {
    const self = deps.self.host;
    const receipt = (status, reason, extra = {}) => ({ status, ...(reason ? { reason } : {}), ...extra });
    const out = new Array(ms.length), items = [], at = [], extra = new Map(), batchBids = new Set(), admits = [], newAdmits = new Map();
    const own = deps.ownGrant();
    ms.forEach((m, i) => {
      try { if (ledger.settle(self, m.id, { agent: m.to_agent, m: recordOf(self, m) }) === "done") { out[i] = receipt("delivered"); return; } }
      catch (e) { if (e instanceof FleetError) { out[i] = receipt("refused", e.code); return; } out[i] = receipt("retry", "outcome_unknown"); return; }
      if (now() >= m.not_after_ms) { out[i] = receipt("refused", "grant_expired"); return; }
      if (!own) { out[i] = receipt("retry", "grant_first"); return; }
      const key = `${self}/${m.from_agent}`;
      try {
        checkAgentRights(m, { senderGrant: own.body, recipientGrant: own.body, now: now(), sentInWindow: () => (admitted(m) || (m.bid && batchBids.has(m.bid)) ? 0 : inWindow(key) + (extra.get(key) ?? 0)), active: (a) => deps.active(a) === true });
      } catch (e) {
        if (!(e instanceof FleetError)) { out[i] = receipt("retry", "outcome_unknown"); return; }
        out[i] = e.code === "rate" ? receipt("retry", "rate", { retry_after_ms: RATE_RETRY_MS }) : receipt("refused", e.code);
        return;
      }
      if (Buffer.byteLength(m.text, "utf8") > BODY_MAX) { out[i] = receipt("refused", "limit"); return; }
      // (a broadcast not yet admitted is admitted by its first recipient here: within its sender's admissions a
      //  minute, the batch's own included; it counts once against the rate, in this batch or before)
      if (m.bid && !admitted(m) && !batchBids.has(m.bid)) {
        if (admissions.inWindow(key) + (newAdmits.get(key) ?? 0) >= BROADCASTS_PER_MIN) { out[i] = receipt("retry", "rate", { retry_after_ms: RATE_RETRY_MS }); return; }
        newAdmits.set(key, (newAdmits.get(key) ?? 0) + 1);
        admits.push({ bid: m.bid, key });
      }
      if (!admitted(m) && !(m.bid && batchBids.has(m.bid))) extra.set(key, (extra.get(key) ?? 0) + 1);
      if (m.bid) batchBids.add(m.bid);
      items.push({ from_host: self, id: m.id, agent: m.to_agent, not_after_ms: m.not_after_ms, m: { at: new Date(now()).toISOString(), ...recordOf(self, m) } });
      at.push(i);
    });
    // (the admissions recorded before any delivery they admit, each counted once against its sender's rate; when
    //  they can't be recorded, their broadcasts' recipients wait, asked again)
    let go = items.map((_, j) => j);
    try { admissions.add(admits); for (const a of admits) count(a.key); } catch {
      const bids = new Set(admits.map((a) => a.bid));
      go = go.filter((j) => { const m = ms[at[j]]; if (m.bid && bids.has(m.bid)) { out[at[j]] = receipt("retry", "outcome_unknown"); return false; } return true; });
    }
    const rs = await ledger.deliverMany(go.map((j) => items[j]));
    rs.forEach((r, k) => {
      const i = at[go[k]], m = ms[i];
      if (r.error) { out[i] = r.error instanceof FleetError ? receipt("refused", r.error.code) : receipt("retry", "outcome_unknown"); return; }
      if (!m.bid) count(`${self}/${m.from_agent}`);
      out[i] = receipt("delivered");
    });
    for (let i = 0; i < ms.length; i++) audit({ local_message: { id: ms[i].id, status: out[i].status, reason: out[i].reason ?? null } }); // (metadata only, never the text)
    return out;
  };
  const local = (m) => {
    const r = localOnce(m);
    audit({ local_message: { id: m.id, status: r.status, reason: r.reason ?? null } }); // (metadata only, never the text)
    return r;
  };

  /**
   * Whether this host's own message `id` was delivered to its agent (the ledger's record, kept until it is recorded,
   * and its inbox file); throws when that can't be known now (the inbox unreadable).
   */
  const localDelivered = (id) => ledger.settle(deps.self.host, id) === "done";

  return Object.freeze({ handler, local, localMany, localDelivered, grants, ledger, sendGrant, broadcastGrant: (sessions) => { for (const s of sessions) if (s.kind === "peer") sendGrant(s); } });
}
