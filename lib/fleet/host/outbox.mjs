// Agent to agent (fleet reachability r2 §3): the outbox, where an agent's message to another agent waits until it is
// answered (sender.mjs carries it: to the receiving host, or, for an agent on THIS host, straight into its inbox).
// Durable: a message enqueued survives a restart, and its outcome is kept for the sending agent to read.
//
//   <state>/outbox/pending/<id>.json   { id, from_agent, to_host, to_agent, text, at_ms, not_after_ms }
//   <state>/outbox/done/<id>.json      { id, from_agent, to_host, to_agent, status, reason, at_ms }
//
// - A message is written whole or not at all, under a fresh id, never replacing one (writeExclusive).
// - Its outcome (delivered, refused with the receiver's reason, or expired) is written durably BEFORE the pending file
//   is removed, so a crash between the two leaves both, and the next load removes the pending one: it is never sent
//   again once an outcome is recorded.
// - A message lives at most MESSAGE_LIFE_MS (the receiver's bound), and is never sent after not_after_ms.
// - Bounded: PENDING_MAX messages waiting, PENDING_PER_AGENT per sending agent; DONE_KEEP outcomes, the newest.

import fs from "node:fs";
import { join } from "node:path";
import { isId, newId, refuse, MESSAGE_LIFE_MS, MESSAGE_TEXT_MAX } from "../index.mjs";
import { writeDurable, writeDurableMany, writeExclusive } from "./store.mjs";
import { validInboxMessage } from "./user-turns.mjs";

export const PENDING_MAX = 1024;
export const PENDING_PER_AGENT = 64;
export const DONE_KEEP = 1024;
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
    this.pending_ = new Map(); // id -> message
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
      if (o && isId(o.id) && `${o.id}.json` === name) { done.add(o.id); this.outcomes_.push({ name, at: o.at_ms ?? 0 }); }
      else this.#unlink(this.doneDir, name); // (a crash's temporary, or anything that isn't an outcome)
    }
    // (the pending files first: one whose outcome is recorded is a cleanup left undone, removed before any outcome is
    //  pruned, so pruning can never bring an answered message back)
    for (const name of this.fsx.readdirSync(this.pendingDir)) {
      // (a message whose outcome file is there but unreadable may be answered: not loaded, kept for a later load)
      if (unread.has(name)) continue;
      const r = name.endsWith(".json") ? this.#read(this.pendingDir, name) : { bad: true };
      if (r.io) { this.unread_.add(name.slice(0, -".json".length)); continue; }
      const m = r.value;
      if (!m || !isId(m.id) || `${m.id}.json` !== name || done.has(m.id)) { this.#unlink(this.pendingDir, name); continue; }
      this.pending_.set(m.id, m);
    }
    // (the leftovers' removal durable before any outcome is pruned)
    fsyncDir(this.fsx, this.pendingDir);
    this.outcomes_.sort((a, b) => a.at - b.at);
    this.#prune();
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
    for (let i = 0; this.outcomes_.length > DONE_KEEP && i < this.outcomes_.length;) {
      const o = this.outcomes_[i];
      if (this.#leftover(o.name)) { i++; continue; }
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
  enqueue({ from_agent, to_host, to_agent, text, life_ms = MESSAGE_LIFE_MS }) {
    if (!isId(from_agent) || !isId(to_host) || !isId(to_agent)) refuse("bad_form", "outbox: an agent or host id");
    if (typeof text !== "string") refuse("bad_form", "outbox: text");
    // (well-formed Unicode only: a lone surrogate has no UTF-8 form, and the signed route refuses it, so every route does)
    if (!text.isWellFormed()) refuse("bad_form", "outbox: text that isn't well-formed Unicode");
    if (utf8Length(text) > MESSAGE_TEXT_MAX) refuse("limit", "outbox: text over 32 KiB");
    // (the receiver's own inbox rules, on the record it will store (at the longest seq, this host as the sender): a
    //  text it must refuse is refused here, before anything is sent. Empty text isn't a message; JSON escapes can make
    //  a record over the inbox's bound from text under 32 KiB)
    const ok = validInboxMessage({ seq: Number.MAX_SAFE_INTEGER, at: new Date(this.now()).toISOString(), thread: `peer:${this.self}:${from_agent}`,
      body: text, from: { kind: "agent", name: `${from_agent}@${this.self}` } });
    if (ok === "size") refuse("limit", "outbox: the stored message would be over the inbox's bound");
    if (ok !== "ok") refuse("bad_form", `outbox: not an inbox message (${ok})`);
    if (!Number.isSafeInteger(life_ms) || life_ms <= 0 || life_ms > MESSAGE_LIFE_MS) refuse("bad_form", "outbox: a life of at most an hour");
    if (this.pending_.size >= PENDING_MAX) refuse("limit", "outbox: full");
    if ([...this.pending_.values()].filter((m) => m.from_agent === from_agent).length >= PENDING_PER_AGENT) refuse("limit", "outbox: this agent's share is full");
    const at = this.now();
    const m = { id: newId(), from_agent, to_host, to_agent, text, at_ms: at, not_after_ms: at + life_ms };
    const bytes = JSON.stringify(m);
    if (Buffer.byteLength(bytes, "utf8") > FILE_MAX) refuse("limit", "outbox: a message whose file is over its bound");
    writeExclusive(this.pendingDir, `${m.id}.json`, bytes);
    this.pending_.set(m.id, m);
    return m;
  }

  /** The messages waiting, oldest first (by at_ms, then id); for one receiving host when `host` is given. */
  pending(host = null) {
    return [...this.pending_.values()].filter((m) => host === null || m.to_host === host).sort((a, b) => a.at_ms - b.at_ms || (a.id < b.id ? -1 : 1));
  }

  /** The hosts that have messages waiting. */
  hosts() { return [...new Set([...this.pending_.values()].map((m) => m.to_host))]; }

  /**
   * Record a message's outcome and stop carrying it: status delivered | refused | expired, reason (a refusal's code).
   * The outcome is durable before the pending file goes. A message not pending is left alone (false).
   */
  /**
   * Many outcomes recorded as finish() records one, the files written and synced concurrently, each directory synced
   * once (writeDurableMany): outcomes [{ id, status, reason }]. An outcome is durable before its pending file goes, as
   * in finish(). Resolves to the ids finished; rejects (nothing for the failed ones recorded) on an I/O failure.
   */
  async finishMany(outcomes) {
    const at = this.now(), files = [], ids = [];
    for (const { id, status, reason = null } of outcomes) {
      if (!STATUS.has(status)) refuse("bad_form", "outbox: an outcome");
      if (reason !== null && !(typeof reason === "string" && CODE.test(reason))) refuse("bad_form", "outbox: a reason");
      const m = this.pending_.get(id);
      if (!m || ids.includes(id)) continue;
      ids.push(id);
      files.push([`${id}.json`, JSON.stringify({ id, from_agent: m.from_agent, to_host: m.to_host, to_agent: m.to_agent, status, reason, at_ms: at })]);
    }
    let written;
    try { written = await writeDurableMany(this.doneDir, files); } catch (e) {
      // (those renamed are durable outcomes all the same: finished; the rest stay pending, asked again)
      written = files.map(([n]) => n).filter((n) => { try { this.fsx.lstatSync(join(this.doneDir, n)); return true; } catch { return false; } });
      this.#finished(written, at);
      throw e;
    }
    this.#finished(written, at);
    return written.map((n) => n.slice(0, -".json".length));
  }

  /** The outcomes in `names` durable: their messages finished here, their pending files removed (cleanup only). */
  #finished(names, at) {
    for (const name of names) { this.pending_.delete(name.slice(0, -".json".length)); this.outcomes_.push({ name, at }); }
    try {
      for (const name of names) this.#unlink(this.pendingDir, name);
      if (names.length) fsyncDir(this.fsx, this.pendingDir);
      this.#prune();
    } catch { /* (cleanup only: a leftover pending file is removed at the next load, which honours the outcome) */ }
  }

  finish(id, status, reason = null) {
    if (!STATUS.has(status)) refuse("bad_form", "outbox: an outcome");
    if (reason !== null && !(typeof reason === "string" && CODE.test(reason))) refuse("bad_form", "outbox: a reason");
    const m = this.pending_.get(id);
    if (!m) return false;
    const at = this.now();
    writeDurable(this.doneDir, `${id}.json`, JSON.stringify({ id, from_agent: m.from_agent, to_host: m.to_host, to_agent: m.to_agent, status, reason, at_ms: at }));
    // (the outcome is durable: from here the message is finished, whatever the cleanup below does. A pending file a
    //  failed cleanup leaves behind is removed at the next load, which honours the outcome)
    this.pending_.delete(id);
    // (the newest DONE_KEEP outcomes, always: the oldest goes as each new one is recorded, not only at the next load)
    this.outcomes_.push({ name: `${id}.json`, at });
    try {
      this.#unlink(this.pendingDir, `${id}.json`);
      fsyncDir(this.fsx, this.pendingDir);
      this.#prune();
    } catch { /* (cleanup only: see above) */ }
    return true;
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

  outcome(id, from_agent = null) {
    if (!isId(id)) return null;
    const p = this.pending_.get(id);
    if (p) return from_agent === null || p.from_agent === from_agent ? { status: "pending" } : null;
    const r = this.#read(this.doneDir, `${id}.json`).value;
    if (!r || r.id !== id || (from_agent !== null && r.from_agent !== from_agent)) return null;
    return { status: r.status, reason: r.reason ?? null, at_ms: r.at_ms };
  }
}
