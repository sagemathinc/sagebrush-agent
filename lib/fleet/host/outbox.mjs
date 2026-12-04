// Agent to agent (fleet reachability r2 §3): the outbox, where an agent's message to another agent waits until it is
// answered (sender.mjs carries it: to the receiving host, or, for an agent on THIS host, straight into its inbox).
// Durable: a message enqueued survives a restart, and its outcome is kept for the sending agent to read.
//
//   <state>/outbox/pending/<id>.json   { id, from_agent, to_host, to_agent, text, at_ms, not_after_ms }
//   <state>/outbox/done/<id>.json      { id, from_agent, to_host, to_agent, status, reason, at_ms }
//
// - A message is written whole or not at all, under a fresh id, never replacing one (writeExclusive). stage() writes
//   the messages queued together in one group (writeDurableEach: each file synced, then the directory once); each is
//   pending, and its id answered, only once its file is durable.
// - Its outcome (delivered, refused with the receiver's reason, or expired) is written durably BEFORE the pending file
//   is removed, so a crash between the two leaves both, and the next load removes the pending one: it is never sent
//   again once an outcome is recorded.
// - A message lives at most MESSAGE_LIFE_MS (the receiver's bound), and is never sent after not_after_ms.
// - Bounded: PENDING_MAX records waiting, PENDING_PER_AGENT per sending agent (a broadcast is ONE record, whatever its
//   recipients); DONE_KEEP outcomes, the newest.
// - A broadcast: ONE pending file { id, kind: "broadcast", from_agent, to: [{ host, agent }], text, at_ms,
//   not_after_ms }, carried as one message per recipient (its id derived from the broadcast's and the recipient's, so
//   the same at every load), each with its own outcome file. When the last recipient's outcome is recorded, the
//   broadcast's summary (every recipient's outcome) is written to done/<broadcast id>.json, then its pending file goes.

import { createHash } from "node:crypto";
import fs from "node:fs";
import { join } from "node:path";
import { idOfBytes, isId, newId, refuse, FleetError, MESSAGE_LIFE_MS, MESSAGE_TEXT_MAX } from "../index.mjs";
import { writeDurable, writeDurableEach, writeExclusive } from "./store.mjs";
import { validInboxMessage } from "./user-turns.mjs";

export const PENDING_MAX = 4096;
export const PENDING_PER_AGENT = 256;
export const DONE_KEEP = 4096;
/** A broadcast's recipients, at most. */
export const BROADCAST_MAX = 200;
/** An agent's broadcasts, at most, per minute: queued (agent-send.mjs) and first delivered (peer-messages.mjs). */
export const BROADCASTS_PER_MIN = 10;
/** What a full outbox asks the sending agent to wait before it tries again. */
export const BUSY_RETRY_MS = 5_000;

/** A broadcast recipient's message id: derived, so every load gives the same one. */
export const recipientId = (bid, host, agent) => idOfBytes(new Uint8Array(createHash("sha256").update(`${bid}/${host}/${agent}`).digest().subarray(0, 16)));

/** A refusal the agent should retry after `ms` (backpressure, not failure). */
const busy = (message, ms = BUSY_RETRY_MS) => { throw Object.assign(new FleetError("limit", `${message}: retry after ${ms} ms`), { retry_after_ms: ms }); };
// (a message's file at most: JSON escapes a control character to six bytes, \u0001, so 32 KiB of text can take six
//  times that; enqueue checks every file against this same bound before writing it, so none it accepted is unread)
const FILE_MAX = 6 * MESSAGE_TEXT_MAX + 4096;
const STATUS = new Set(["delivered", "refused", "expired"]);
const CODE = /^[a-z][a-z0-9_]{0,47}$/;
const utf8Length = (s) => Buffer.byteLength(s, "utf8");

const fsyncDir = (fsx, dir) => { const fd = fsx.openSync(dir, "r"); try { fsx.fsyncSync(fd); } finally { fsx.closeSync(fd); } };

export class Outbox {
  /** stateDir: the host's state directory; self: this host's id; now; fsx (the rows only). */
  constructor(stateDir, { self, now = Date.now, fsx = fs } = {}) {
    if (!isId(self)) refuse("bad_form", "outbox: this host's id");
    Object.assign(this, { self, now, fsx });
    this.dir = join(stateDir, "outbox");
    this.pendingDir = join(this.dir, "pending");
    this.doneDir = join(this.dir, "done");
    for (const d of [this.dir, this.pendingDir, this.doneDir]) fsx.mkdirSync(d, { recursive: true, mode: 0o700 });
    fsyncDir(fsx, stateDir); fsyncDir(fsx, this.dir);
    this.pending_ = new Map(); // id -> message (a broadcast's: one per recipient, each with its bid)
    this.broadcasts_ = new Map(); // bid -> the broadcast's pending record
    this.results_ = new Map(); // bid -> Map(recipient id -> { status, reason }): its recipients' outcomes so far
    this.staged_ = new Map(); // id -> { m, bytes, done }: staged, counted by the caps, its file not yet durable
    this.writing_ = false;
    this.#load();
  }

  /**
   * A file's JSON: { value }; { bad: true } for what isn't one of ours (another kind of file, over the bound, not JSON:
   * a crash's half-written file is one); { io: true } when it couldn't be read (an I/O error: it may be whole).
   */
  #read(dir, name) {
    let st;
    try { st = this.fsx.lstatSync(join(dir, name)); } catch (e) { return e?.code === "ENOENT" ? { bad: true } : { io: true }; }
    if (!st.isFile() || st.size > FILE_MAX) return { bad: true };
    let text;
    try { text = this.fsx.readFileSync(join(dir, name), "utf8"); } catch { return { io: true }; }
    try { return { value: JSON.parse(text) }; } catch { return { bad: true }; }
  }

  #load() {
    const done = new Set();
    const unread = new Set(); // (outcome files that couldn't be read: their messages are deferred, never made sendable)
    this.unread_ = new Set(); // (the ids of every file, pending or outcome, that couldn't be read: their state is unknown)
    this.outcomes_ = []; // (the outcomes kept, oldest first: { name, at })
    // (a file that couldn't be read is left as it is: it may be whole, and a later load can use it)
    for (const name of this.fsx.readdirSync(this.doneDir)) {
      const r = name.endsWith(".json") ? this.#read(this.doneDir, name) : { bad: true };
      if (r.io) { unread.add(name); this.unread_.add(name.slice(0, -".json".length)); continue; }
      const o = r.value;
      if (o && isId(o.id) && `${o.id}.json` === name) { done.add(o.id); this.outcomes_.push({ name, at: o.at_ms ?? 0, bid: isId(o.bid) ? o.bid : null }); }
      else this.#unlink(this.doneDir, name); // (a crash's temporary, or anything that isn't an outcome)
    }
    // (the outcomes seen made durable before any pending file is removed for one: an outcome whose name a crash left
    //  visible but unsynced could still be lost with the power. If they can't be synced, no leftover is removed, and
    //  their messages are neither sent nor answered: unknown, for a later load)
    let outcomesDurable = true;
    try { fsyncDir(this.fsx, this.doneDir); } catch { outcomesDurable = false; }
    // (the pending files first: one whose outcome is recorded is a cleanup left undone, removed before any outcome is
    //  pruned, so pruning can never bring an answered message back)
    for (const name of this.fsx.readdirSync(this.pendingDir)) {
      // (a message whose outcome file is there but unreadable may be answered: not loaded, kept for a later load)
      if (unread.has(name)) continue;
      const r = name.endsWith(".json") ? this.#read(this.pendingDir, name) : { bad: true };
      if (r.io) { this.unread_.add(name.slice(0, -".json".length)); continue; }
      const m = r.value;
      if (m && isId(m.id) && done.has(m.id) && !outcomesDurable) { this.unread_.add(m.id); continue; }
      if (!m || !isId(m.id) || `${m.id}.json` !== name || done.has(m.id)) { this.#unlink(this.pendingDir, name); continue; }
      if (m.kind === "broadcast") { this.#expand(m, done, unread); continue; }
      this.pending_.set(m.id, m);
    }
    // (a broadcast whose recipients all have outcomes, its summary not yet written (a crash between): completed now)
    for (const bid of [...this.broadcasts_.keys()]) this.#complete(bid, this.now());
    // (the leftovers' removal durable before any outcome is pruned)
    fsyncDir(this.fsx, this.pendingDir);
    this.outcomes_.sort((a, b) => a.at - b.at);
    // (pruning removes leftovers too: only once the outcomes seen are durable)
    if (outcomesDurable) this.#prune();
    fsyncDir(this.fsx, this.pendingDir); fsyncDir(this.fsx, this.doneDir);
  }

  /**
   * Whether a pending file named `name` may still be there after trying to remove it (an answered message's leftover).
   * Only ENOENT proves it gone: any other error keeps the outcome that protects it.
   */
  #leftover(name) {
    const p = join(this.pendingDir, name);
    const there = () => { try { this.fsx.lstatSync(p); return true; } catch (e) { return e?.code !== "ENOENT"; } };
    if (!there()) return false;
    this.#unlink(this.pendingDir, name);
    if (there()) return true;
    // (gone: made durable before its outcome may go, or a crash could bring back the file and lose the outcome)
    try { fsyncDir(this.fsx, this.pendingDir); return false; } catch { return true; }
  }

  /**
   * Keep the newest DONE_KEEP outcomes, the oldest going first; never one whose pending file is still there (its
   * outcome is what keeps that message answered across a reload).
   */
  #prune() {
    // (never the outcome of a recipient of a broadcast whose pending file is still there, read or not: without it, a
    //  load would carry that recipient again, and a final refusal would be reversed)
    const pendingBroadcast = (bid) => { try { this.fsx.lstatSync(join(this.pendingDir, `${bid}.json`)); return true; } catch (e) { return e?.code !== "ENOENT"; } };
    for (let i = 0; this.outcomes_.length > DONE_KEEP && i < this.outcomes_.length;) {
      const o = this.outcomes_[i];
      if ((o.bid && pendingBroadcast(o.bid)) || this.#leftover(o.name)) { i++; continue; }
      // (a removal that fails keeps the outcome listed and stops here: the next completion's prune tries the oldest
      //  again, rather than dropping a newer outcome in its place)
      try { this.fsx.unlinkSync(join(this.doneDir, o.name)); } catch (e) { if (e?.code !== "ENOENT") break; }
      this.outcomes_.splice(i, 1);
    }
  }

  #unlink(dir, name) { try { this.fsx.unlinkSync(join(dir, name)); } catch { /* (gone) */ } }

  /**
   * Queue one message: { from_agent, to_host, to_agent, text, life_ms (default and at most MESSAGE_LIFE_MS) }. Throws
   * bad_form (ids, life), limit (text over 32 KiB of UTF-8, or the outbox or the agent's share full).
   * Returns the message (its id is the one the agent asks about, and the one the receiver deduplicates by).
   */
  enqueue(req) {
    const m = this.#message(req);
    writeExclusive(this.pendingDir, `${m.id}.json`, JSON.stringify(m));
    this.pending_.set(m.id, m);
    return m;
  }

  /** enqueue's message, checked (its refusals thrown), not yet written. */
  #message({ from_agent, to_host, to_agent, text, life_ms = MESSAGE_LIFE_MS }) {
    if (!isId(from_agent) || !isId(to_host) || !isId(to_agent)) refuse("bad_form", "outbox: an agent or host id");
    // (well-formed Unicode only, the receiver's own inbox rules on the record it will store, at most an hour, and room:
    //  a text it must refuse is refused here, before anything is sent; a full outbox is busy, retried later)
    this.#checkText(from_agent, text, life_ms);
    const at = this.now();
    const m = { id: newId(), from_agent, to_host, to_agent, text, at_ms: at, not_after_ms: at + life_ms };
    const bytes = JSON.stringify(m);
    if (Buffer.byteLength(bytes, "utf8") > FILE_MAX) refuse("limit", "outbox: a message whose file is over its bound");
    return m;
  }

  /**
   * enqueue(), its file written with the others staged meanwhile (a group: written and synced concurrently, the
   * directory synced once). The checks and caps are enqueue's, counting the messages staged; it throws their refusals
   * at once. Resolves to the message once its file is durable (only then is it pending, for the sender); rejects when
   * its file couldn't be made durable (the file, if it reached its name, removed as far as it can be, as a load would
   * otherwise carry it).
   */
  stage(req) {
    const m = this.#message(req);
    return new Promise((resolve, reject) => {
      this.staged_.set(m.id, { m, bytes: JSON.stringify(m), done: { resolve, reject } });
      if (!this.writing_) { this.writing_ = true; setImmediate(() => this.#writeStaged()); }
    });
  }

  /** The staged messages' files, a group at a time until none is left (the ones staged during a write: the next group). */
  async #writeStaged() {
    try {
      while (this.staged_.size) {
        const group = [...this.staged_.values()];
        let rs;
        try { rs = await writeDurableEach(this.pendingDir, group.map((x) => [`${x.m.id}.json`, x.bytes]), { mode: 0o600 }); } catch (e) { rs = group.map(() => ({ error: e })); }
        group.forEach((x, i) => {
          this.staged_.delete(x.m.id);
          if (rs[i].error) { this.#unlink(this.pendingDir, `${x.m.id}.json`); return x.done.reject(rs[i].error); }
          this.pending_.set(x.m.id, x.m);
          x.done.resolve(x.m);
        });
      }
    } finally { this.writing_ = false; }
  }

  /** The messages waiting, oldest first (by at_ms, then id); for one receiving host when `host` is given. */
  pending(host = null) {
    return [...this.pending_.values()].filter((m) => host === null || m.to_host === host).sort((a, b) => a.at_ms - b.at_ms || (a.id < b.id ? -1 : 1));
  }

  /** The hosts that have messages waiting. */
  hosts() { return [...new Set([...this.pending_.values()].map((m) => m.to_host))]; }

  /**
   * Many outcomes recorded as finish() records one, the files written and synced concurrently, each directory synced
   * once (writeDurableEach): outcomes [{ id, status, reason }]. An outcome is durable before its pending file goes, as
   * in finish(). Resolves to the ids finished; on an I/O failure, finishes those reported durable and rejects (the
   * others, a failed directory sync's included, stay pending).
   */
  async finishMany(outcomes) {
    const at = this.now(), files = [], ids = [];
    for (const { id, status, reason = null } of outcomes) {
      if (!STATUS.has(status)) refuse("bad_form", "outbox: an outcome");
      if (reason !== null && !(typeof reason === "string" && CODE.test(reason))) refuse("bad_form", "outbox: a reason");
      const m = this.pending_.get(id);
      if (!m || ids.includes(id)) continue;
      ids.push(id);
      files.push([`${id}.json`, JSON.stringify({ id, ...(m.bid ? { bid: m.bid } : {}), from_agent: m.from_agent, to_host: m.to_host, to_agent: m.to_agent, status, reason, at_ms: at })]);
    }
    // (only the outcomes reported durable are finished: a file at its name whose directory sync failed may still be
    //  lost with the power, so its message stays pending, its pending file kept, and is asked again)
    const rs = await writeDurableEach(this.doneDir, files);
    const written = rs.filter((r) => r.name).map((r) => r.name);
    this.#finished(written, at);
    const bad = rs.find((r) => r.error);
    if (bad) throw bad.error;
    return written.map((n) => n.slice(0, -".json".length));
  }

  /** The outcomes in `names` durable: their messages finished here, their pending files removed (cleanup only). */
  #finished(names, at) {
    const touched = new Set();
    for (const name of names) {
      const id = name.slice(0, -".json".length), m = this.pending_.get(id);
      if (m?.bid) { touched.add(m.bid); const o = this.#read(this.doneDir, name).value; this.results_.get(m.bid)?.set(id, { status: o?.status ?? "unknown", reason: o?.reason ?? null }); }
      this.pending_.delete(id);
      this.outcomes_.push({ name, at, bid: m?.bid ?? null });
    }
    for (const bid of touched) this.#complete(bid, at);
    try {
      for (const name of names) this.#unlink(this.pendingDir, name);
      if (names.length) fsyncDir(this.fsx, this.pendingDir);
      this.#prune();
    } catch { /* (cleanup only: a leftover pending file is removed at the next load, which honours the outcome) */ }
  }

  /**
   * Record a message's outcome and stop carrying it: status delivered | refused | expired, reason (a refusal's code).
   * The outcome is durable before the pending file goes. A message not pending is left alone (false).
   */
  finish(id, status, reason = null) {
    if (!STATUS.has(status)) refuse("bad_form", "outbox: an outcome");
    if (reason !== null && !(typeof reason === "string" && CODE.test(reason))) refuse("bad_form", "outbox: a reason");
    const m = this.pending_.get(id);
    if (!m) return false;
    const at = this.now();
    writeDurable(this.doneDir, `${id}.json`, JSON.stringify({ id, ...(m.bid ? { bid: m.bid } : {}), from_agent: m.from_agent, to_host: m.to_host, to_agent: m.to_agent, status, reason, at_ms: at }));
    // (the outcome is durable: from here the message is finished, whatever the cleanup does. A pending file a failed
    //  cleanup leaves behind is removed at the next load, which honours the outcome)
    this.#finished([`${id}.json`], at);
    return true;
  }

  /**
   * A broadcast whose recipients all have outcomes, completed: its summary (every recipient's outcome) written durably
   * to done/<bid>.json, then its pending file removed. A failure leaves it to the next completion or load.
   */
  #complete(bid, at) {
    const b = this.broadcasts_.get(bid);
    if (!b || [...this.pending_.values()].some((m) => m.bid === bid)) return;
    // (a recipient whose outcome couldn't be read is unknown, not answered: completed only by a load that reads it)
    if (b.to.some((t) => this.unread_.has(recipientId(bid, t.host, t.agent)))) return;
    const results = this.results_.get(bid) ?? new Map();
    const recipients = Object.fromEntries(b.to.map((t) => { const r = results.get(recipientId(bid, t.host, t.agent)); return [`${t.agent}@${t.host}`, { status: r?.status ?? "unknown", ...(r?.reason ? { reason: r.reason } : {}) }]; }));
    try {
      writeDurable(this.doneDir, `${bid}.json`, JSON.stringify({ id: bid, kind: "broadcast", from_agent: b.from_agent, status: "done", recipients, at_ms: at }));
      this.broadcasts_.delete(bid);
      this.results_.delete(bid);
      this.outcomes_.push({ name: `${bid}.json`, at });
      this.#unlink(this.pendingDir, `${bid}.json`);
      fsyncDir(this.fsx, this.pendingDir);
    } catch { /* (kept: completed again at the next outcome or load) */ }
  }


  /**
   * A message's state: { status: "pending" } while waiting, its outcome once finished, or null (unknown). With
   * `from_agent`, only that agent's own message: another's is unknown (null), as is an outcome that names no sender.
   */
  /**
   * Whether message `id` may still want its outcome: pending, or its file couldn't be read at load (unknown, so
   * whatever records its delivery elsewhere is kept until a later load reads it).
   */
  keeps(id) { return this.pending_.has(id) || this.unread_.has(id); }

  /** A broadcast's pending record carried: one message per recipient not yet answered (done: the ids with outcomes). */
  #expand(b, done = new Set(), unread = new Set()) {
    if (!Array.isArray(b.to) || !b.to.every((t) => isId(t?.host) && isId(t?.agent))) { this.#unlink(this.pendingDir, `${b.id}.json`); return; }
    this.broadcasts_.set(b.id, b);
    const results = this.results_.get(b.id) ?? new Map();
    this.results_.set(b.id, results);
    for (const t of b.to) {
      const id = recipientId(b.id, t.host, t.agent);
      if (done.has(id)) {
        if (!results.has(id)) { const o = this.#read(this.doneDir, `${id}.json`).value; results.set(id, { status: o?.status ?? "unknown", reason: o?.reason ?? null }); }
        continue;
      }
      // (an outcome that couldn't be read may be final: that recipient isn't sent to again, but kept unknown)
      if (unread.has(`${id}.json`)) { this.unread_.add(id); continue; }
      this.pending_.set(id, { id, bid: b.id, from_agent: b.from_agent, to_host: t.host, to_agent: t.agent, text: b.text, at_ms: b.at_ms, not_after_ms: b.not_after_ms });
    }
  }

  /** The records waiting (a broadcast counted once) or staged, all or one agent's. */
  #records(agent = null) {
    const seen = new Set();
    for (const m of this.pending_.values()) if (agent === null || m.from_agent === agent) seen.add(m.bid ?? m.id);
    for (const { m } of this.staged_.values()) if (agent === null || m.from_agent === agent) seen.add(m.id);
    return seen.size;
  }

  /**
   * Queue a broadcast: ONE record, to `to` [{ host, agent }] (1..BROADCAST_MAX, each once), the same checks as enqueue.
   * A full outbox refuses `limit` with retry_after_ms (backpressure: the agent waits and tries again).
   */
  enqueueBroadcast({ from_agent, to, text, life_ms = MESSAGE_LIFE_MS }) {
    if (!isId(from_agent)) refuse("bad_form", "outbox: an agent id");
    if (!Array.isArray(to) || to.length === 0 || to.length > BROADCAST_MAX) refuse("bad_form", `outbox: a broadcast to 1..${BROADCAST_MAX} recipients`);
    const keys = new Set();
    for (const t of to) {
      if (!isId(t?.host) || !isId(t?.agent)) refuse("bad_form", "outbox: a recipient's agent or host id");
      if (keys.has(`${t.host}/${t.agent}`)) refuse("bad_form", "outbox: a recipient twice");
      keys.add(`${t.host}/${t.agent}`);
    }
    this.#checkText(from_agent, text, life_ms);
    const at = this.now();
    const b = { id: newId(), kind: "broadcast", from_agent, to: to.map((t) => ({ host: t.host, agent: t.agent })), text, at_ms: at, not_after_ms: at + life_ms };
    const bytes = JSON.stringify(b);
    if (Buffer.byteLength(bytes, "utf8") > FILE_MAX + BROADCAST_MAX * 128) refuse("limit", "outbox: a broadcast whose file is over its bound");
    writeExclusive(this.pendingDir, `${b.id}.json`, bytes);
    this.#expand(b);
    return b;
  }

  /** enqueue's checks of the text, the life and the room left (a full outbox: busy, retry later). */
  #checkText(from_agent, text, life_ms) {
    if (typeof text !== "string") refuse("bad_form", "outbox: text");
    if (!text.isWellFormed()) refuse("bad_form", "outbox: text that isn't well-formed Unicode");
    if (utf8Length(text) > MESSAGE_TEXT_MAX) refuse("limit", "outbox: text over 32 KiB");
    const ok = validInboxMessage({ seq: Number.MAX_SAFE_INTEGER, at: new Date(this.now()).toISOString(), thread: `peer:${this.self}:${from_agent}`,
      body: text, from: { kind: "agent", name: `${from_agent}@${this.self}` } });
    if (ok === "size") refuse("limit", "outbox: the stored message would be over the inbox's bound");
    if (ok !== "ok") refuse("bad_form", `outbox: not an inbox message (${ok})`);
    if (!Number.isSafeInteger(life_ms) || life_ms <= 0 || life_ms > MESSAGE_LIFE_MS) refuse("bad_form", "outbox: a life of at most an hour");
    if (this.#records() >= PENDING_MAX) busy("outbox: full");
    if (this.#records(from_agent) >= PENDING_PER_AGENT) busy("outbox: this agent's share is full");
  }

  outcome(id, from_agent = null) {
    if (!isId(id)) return null;
    // (a broadcast: pending while any recipient is, with every recipient's outcome so far)
    const b = this.broadcasts_.get(id);
    if (b) {
      if (from_agent !== null && b.from_agent !== from_agent) return null;
      const results = this.results_.get(id) ?? new Map();
      return { status: "pending", recipients: Object.fromEntries(b.to.map((t) => {
        const rid = recipientId(id, t.host, t.agent), r = results.get(rid);
        return [`${t.agent}@${t.host}`, r ? { status: r.status, ...(r.reason ? { reason: r.reason } : {}) } : { status: "pending" }];
      })) };
    }
    const p = this.pending_.get(id);
    if (p) return from_agent === null || p.from_agent === from_agent ? { status: "pending" } : null;
    const r = this.#read(this.doneDir, `${id}.json`).value;
    if (!r || r.id !== id || (from_agent !== null && r.from_agent !== from_agent)) return null;
    if (r.kind === "broadcast") return { status: "done", recipients: r.recipients, at_ms: r.at_ms };
    return { status: r.status, reason: r.reason ?? null, at_ms: r.at_ms };
  }
}
