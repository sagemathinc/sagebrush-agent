// The user-mode host's agents (user-mode host d1; ruling Dec 1 2026: the host runs as the invoking user, no root, no
// systemd, agents as child processes): the process groups its turns run in, the person's local inbox, and one turn
// runner (turn-runner.mjs AgentRunner) per active agent, its CLI the person's own `claude`, signed in as them.
//
// - Procs: every turn is spawned detached, so its process group's id is its leader's pid. Each group is recorded in
//   <state>/run/groups.json (with the leader's start time) before anything else happens to it, and removed once proven
//   empty, so a group left by a crashed host is still found, killed and proven gone at the next start. "Empty" is read
//   from /proc: no process of that group but zombies.
// - The inbox, interface v1 (frozen Dec 1 2026; the E2E channel's host side writes it, as `host --user send` does):
//   one file per message, <state>/inbox/<agent>/<seq>.json, made with O_CREAT|O_EXCL|O_NOFOLLOW, 0600, written whole
//   and fsynced: { seq, at, thread, body, from? }. seq: a non-negative safe integer, unique per agent, the file's name;
//   delivery is in seq order. at: an ISO time; thread: a string; body: the text (at most 32768 bytes). from: optional
//   { kind: "human" | "agent", name } of the VERIFIED sender (the writer's verification, never the body's claim);
//   absent, the sender is the person ("human", "person"): the host user is the person here, the host their boundary.
//   A message is removed once acked (delivered into a turn); a refused one moves to inbox/<agent>/refused/.
// - The agent's output: <state>/agents/<agent>/replies.jsonl, one JSON line per reply, turn end, failure or refusal.
// - The turn's CLI: the agent's runtime (user-clis.mjs: claude, codex or opencode) in the agent's home, resumed in the
//   session the agent's previous turn reported, so an agent keeps its conversation. It inherits the host's environment,
//   so its credential is whatever the user's CLI uses there: their own login, or an API key in the environment.

import fs from "node:fs";
import { join } from "node:path";
import { isId } from "../index.mjs";
import { AgentRunner } from "./turn-runner.mjs";
import { cliAdapter } from "./user-clis.mjs";
import { socketPath } from "./agent-endpoint.mjs";
import { writeDurable } from "./store.mjs";

/** The tick: the runners' scheduling quantum (turn-runner.mjs: at least every second), and the inbox's poll. */
export const TICK_MS = 1000;
export const INBOX_MAX = 64 * 1024; // (one message's file)
const SEQ = /^(0|[1-9][0-9]{0,15})\.json$/;

// ---- the process groups ---------------------------------------------------------------------------------------------

/**
 * One /proc/<pid>/stat: { state, pgrp, start } (after the command's closing parenthesis); null when the process is gone
 * (ENOENT, ESRCH); { unknown: true } when it is there but its stat can't be read, which proves nothing about its group.
 */
export function procStat(pid, fsx = fs) {
  let text;
  try { text = fsx.readFileSync(`/proc/${pid}/stat`, "utf8"); } catch (e) { return e?.code === "ENOENT" || e?.code === "ESRCH" ? null : { unknown: true }; }
  const f = text.slice(text.lastIndexOf(")") + 2).split(" ");
  return { state: f[0], pgrp: Number(f[2]), start: f[19] };
}

/** Whether the kernel has any process in group `pgid`: only ESRCH from signal 0 to the group says none. */
export function groupExists(pgid, kill = process.kill) {
  try { kill(-pgid, 0); return true; } catch (e) { return e?.code !== "ESRCH"; }
}

/** The live (non-zombie) members of each process group in `pgids`: a Map pgid -> count. A group the kernel says has no
 * process is empty, whatever /proc shows; for any other, a process whose stat can't be read could be in it, so it
 * counts: that group is never proven empty while it is there. */
export function groupCounts(pgids, fsx = fs, exists = groupExists) {
  const all = new Set(pgids), out = new Map([...all].map((g) => [g, 0]));
  const want = new Set([...all].filter((g) => exists(g)));
  if (want.size === 0) return out;
  for (const n of fsx.readdirSync("/proc")) {
    if (!/^[0-9]+$/.test(n)) continue;
    const s = procStat(n, fsx);
    if (s?.unknown) { for (const g of want) out.set(g, out.get(g) + 1); continue; }
    if (s && want.has(s.pgrp) && s.state !== "Z" && s.state !== "X") out.set(s.pgrp, out.get(s.pgrp) + 1);
  }
  return out;
}

const sleepSync = (ms) => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);

/** The recorded process groups (<run>/groups.json: [{ agent, pgid, start }]), durable at every change. */
export class Procs {
  constructor(runDir, { fsx = fs, exists = groupExists } = {}) {
    Object.assign(this, { runDir, fsx, exists });
    fsx.mkdirSync(runDir, { recursive: true, mode: 0o700 });
    let list = [];
    try { list = JSON.parse(fsx.readFileSync(join(runDir, "groups.json"), "utf8")); } catch { list = []; }
    this.groups = Array.isArray(list) ? list.filter((g) => isId(g?.agent) && Number.isSafeInteger(g?.pgid) && g.pgid > 1) : [];
  }

  #save() { writeDurable(this.runDir, "groups.json", JSON.stringify(this.groups)); }

  add(agent, pgid) {
    const s = procStat(pgid, this.fsx);
    this.groups.push({ agent, pgid, start: s?.start ?? null });
    this.#save();
  }

  of(agent) { return this.groups.filter((g) => agent === null || g.agent === agent); }

  /** The live members of `agent`'s groups (null: every agent's). */
  count(agent) {
    let n = 0;
    for (const c of groupCounts(this.of(agent).map((g) => g.pgid), this.fsx, this.exists).values()) n += c;
    return n;
  }

  /** Forget the groups of `agent` (null: all) that are proven empty; true when none is left. */
  settle(agent) {
    const counts = groupCounts(this.of(agent).map((g) => g.pgid), this.fsx, this.exists);
    const before = this.groups.length;
    this.groups = this.groups.filter((g) => !((agent === null || g.agent === agent) && counts.get(g.pgid) === 0));
    if (this.groups.length !== before) this.#save();
    return this.of(agent).length === 0;
  }

  /** SIGKILL every group of `agent` (null: all). A group whose leader is alive under another start time isn't ours. */
  kill(agent) {
    for (const g of this.of(agent)) {
      const s = procStat(g.pgid, this.fsx);
      if (s && g.start !== null && s.start !== g.start) continue; // (the pid reused by another process: never killed)
      try { process.kill(-g.pgid, "SIGKILL"); } catch { /* (gone already) */ }
    }
  }

  /** Kill, then wait (synchronously, at most `ms`) until the groups are proven empty. True when they are. */
  stopSync(agent, ms) {
    const end = Date.now() + Math.max(0, ms);
    this.kill(agent);
    for (;;) {
      if (this.settle(agent)) return true;
      if (Date.now() >= end) return false;
      sleepSync(Math.min(20, Math.max(1, end - Date.now())));
    }
  }

  /** Kill, then wait (asynchronously, at most `ms`). */
  async stop(agent, ms) {
    const end = Date.now() + Math.max(0, ms);
    this.kill(agent);
    for (;;) {
      if (this.settle(agent)) return true;
      if (Date.now() >= end) return false;
      await new Promise((r) => { setTimeout(r, 20); });
    }
  }
}

// ---- the durable marks ----------------------------------------------------------------------------------------------

/**
 * One agent's turn state, <state>/turns/<agent>.json: { writing, delivered (seqs), heard { seq: the delivered message's
 * inboxFingerprint }, spend { day: n }, session }.
 * Written durably at every change (the marks are what makes a redelivery visible, d3 §4).
 */
/**
 * The turn marks as the delivery ledger reads them: fresh from disk each time, and strictly. A file that can't be read
 * (anything but ENOENT) or isn't whole JSON throws, so whether a seq was acknowledged is unknown and the ledger
 * concludes nothing; TurnMarks itself reads a bad file as empty, which is right for the runner, never for the ledger.
 */
export function ledgerMarks(dir, fsx = fs) {
  const read = (agent) => {
    if (!isId(agent)) throw Object.assign(new Error("not an agent id"), { code: "EINVAL" });
    let text;
    try { text = fsx.readFileSync(join(dir, `${agent}.json`), "utf8"); } catch (e) { if (e?.code === "ENOENT") return { delivered: [], heard: {} }; throw e; }
    const v = JSON.parse(text);
    return { delivered: Array.isArray(v?.delivered) ? v.delivered : [], heard: v?.heard && typeof v.heard === "object" && !Array.isArray(v.heard) ? v.heard : {} };
  };
  return Object.freeze({
    isDelivered: (agent, seq) => read(agent).delivered.includes(seq),
    heardAs: (agent, seq) => { const s = read(agent); const fp = s.heard[seq]; return s.delivered.includes(seq) && typeof fp === "string" ? fp : null; },
  });
}

export class TurnMarks {
  #s = new Map();
  constructor(dir) { this.dir = dir; fs.mkdirSync(dir, { recursive: true, mode: 0o700 }); }

  #of(agent) {
    if (!this.#s.has(agent)) {
      let v = null;
      try { v = JSON.parse(fs.readFileSync(join(this.dir, `${agent}.json`), "utf8")); } catch { v = null; }
      const heard = v?.heard && typeof v.heard === "object" && !Array.isArray(v.heard) ? v.heard : {};
      this.#s.set(agent, { writing: Array.isArray(v?.writing) ? v.writing : [], delivered: Array.isArray(v?.delivered) ? v.delivered : [], heard,
        spend: v?.spend && typeof v.spend === "object" ? v.spend : {}, session: typeof v?.session === "string" ? v.session : null });
    }
    return this.#s.get(agent);
  }

  #save(agent) { writeDurable(this.dir, `${agent}.json`, JSON.stringify(this.#of(agent))); }

  writingMark(agent, seq) { const s = this.#of(agent); if (!s.writing.includes(seq)) { s.writing.push(seq); this.#save(agent); } }
  deliveredMark(agent, seq, fp = null) {
    const s = this.#of(agent);
    if (!s.delivered.includes(seq)) s.delivered.push(seq);
    if (typeof fp === "string") s.heard[seq] = fp;
    s.writing = s.writing.filter((x) => x !== seq);
    // (bounded: the newest 1024 seqs are enough to recognize a redelivery from the inbox)
    if (s.delivered.length > 1024) {
      s.delivered = s.delivered.slice(-1024);
      for (const k of Object.keys(s.heard)) if (!s.delivered.includes(Number(k))) delete s.heard[k];
    }
    this.#save(agent);
  }
  /** The fingerprint of the message delivered at `seq`, or null (not delivered, or marked before fingerprints). */
  heardAs(agent, seq) { const fp = this.#of(agent).heard[seq]; return this.isDelivered(agent, seq) && typeof fp === "string" ? fp : null; }
  hasIntent(agent, seq) { return this.#of(agent).writing.includes(seq); }
  isDelivered(agent, seq) { return this.#of(agent).delivered.includes(seq); }
  spendOn(agent, day) { return this.#of(agent).spend[day] ?? 0; }
  addSpend(agent, day, cost) { const s = this.#of(agent); s.spend[day] = (s.spend[day] ?? 0) + cost; this.#save(agent); }
  session(agent) { return this.#of(agent).session; }
  setSession(agent, sid) { const s = this.#of(agent); if (s.session !== sid) { s.session = sid; this.#save(agent); } }
}

// ---- the inbox ------------------------------------------------------------------------------------------------------

/** A message's sender: its verified `from`, or the person when absent; null when `from` isn't one. */
export function fromOf(m) {
  if (m.from === undefined) return { kind: "human", name: "person" };
  const f = m.from;
  return f && typeof f === "object" && ["human", "agent"].includes(f.kind) && typeof f.name === "string" && f.name.length > 0 && f.name.length <= 128
    && Object.keys(f).length === 2 ? { kind: f.kind, name: f.name } : null;
}

/** Write one message for `agent` (the person's `host send --user`): a new seq above every one in its inbox. */
export function sendLocal(stateDir, agent, body, { now = Date.now, thread = "local", from } = {}) {
  if (!isId(agent)) throw Object.assign(new Error("not an agent id"), { code: "bad_form" });
  const why = validInboxMessage({ seq: 0, at: "", thread, body, ...(from !== undefined ? { from } : {}) });
  if (why !== "ok") throw Object.assign(new Error(`not an inbox message: ${why}`), { code: "bad_form" });
  const dir = join(stateDir, "inbox", agent);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  for (let seq = now(); ; seq++) {
    // (checked again as written, with its real seq and time: the file the reader bounds is this one, not the check's)
    const m = { seq, at: new Date(now()).toISOString(), thread, body, ...(from !== undefined ? { from } : {}) };
    const whyFile = validInboxMessage(m, seq);
    if (whyFile !== "ok") throw Object.assign(new Error(`not an inbox message: ${whyFile}`), { code: "bad_form" });
    try {
      const fd = fs.openSync(join(dir, `${seq}.json`), fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
      try { fs.writeSync(fd, JSON.stringify(m)); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      return seq;
    } catch (e) { if (e?.code !== "EEXIST") throw e; }
  }
}

/** One message's body bound (UTF-8 bytes). */
export const BODY_MAX = 32768;
const KEYS = new Set(["seq", "at", "thread", "body", "from"]);

/**
 * Inbox v1's rules for one message object (what readInbox delivers and sendLocal writes): "ok", or the reason it isn't
 * one. A writer checks with this before writing, so it never writes a file the host ignores. `fileSeq`: the number in
 * the file's name, when there is one.
 */
export function validInboxMessage(m, fileSeq) {
  if (!m || typeof m !== "object" || Array.isArray(m)) return "not an object";
  for (const k of Object.keys(m)) if (!KEYS.has(k)) return `unknown key ${k}`;
  if (!Number.isSafeInteger(m.seq) || m.seq < 0) return "seq";
  if (fileSeq !== undefined && m.seq !== fileSeq) return "seq differs from the file's name";
  if (typeof m.at !== "string") return "at";
  if (typeof m.thread !== "string") return "thread";
  if (typeof m.body !== "string" || m.body.length === 0 || Buffer.byteLength(m.body) > BODY_MAX) return "body";
  if (fromOf(m) === null) return "from";
  if (Buffer.byteLength(JSON.stringify(m)) > INBOX_MAX) return "size"; // (the file, as JSON.stringify writes it: 64 KiB)
  return "ok";
}

/**
 * The messages waiting for `agent`, in seq order. A file that isn't one (validInboxMessage) is ignored where it lies,
 * never delivered: it may be one still being written (O_EXCL, then the write), so it's read again at the next poll.
 */
export function readInbox(stateDir, agent) {
  const dir = join(stateDir, "inbox", agent);
  let names;
  try { names = fs.readdirSync(dir).filter((n) => SEQ.test(n)); } catch { return []; }
  const out = [];
  for (const n of names) {
    let m = null;
    try {
      const st = fs.lstatSync(join(dir, n));
      if (st.isFile() && st.size <= INBOX_MAX) m = JSON.parse(fs.readFileSync(join(dir, n), "utf8"));
    } catch { m = null; }
    if (m && validInboxMessage(m, Number(n.slice(0, -5))) === "ok") out.push(m);
  }
  return out.sort((a, b) => a.seq - b.seq);
}

// ---- the host's runners ---------------------------------------------------------------------------------------------

/**
 * One AgentRunner per active agent. `procs`: Procs; `marks`: TurnMarks; `bins`: { <cli>: binary } (default: the CLI's
 * name, on PATH); `homeOf(agent)`: its working directory; `endpoints` (agent-endpoint.mjs, optional) and `mcp`
 * ({ command, args(socket) }: the agent's messaging tools' MCP server) give each active agent its endpoint and each turn
 * its tools. activate(agent, runtime) and deactivate follow the executor's start and stop (the runtime: user-clis.mjs
 * runtimeOf's); start() runs the tick, stop() ends it.
 */
export class TurnHost {
  #runners = new Map(); #timer = null; #drained = false;
  #bins = new Map(); // (agent -> the binary activate gave its turns)

  constructor({ stateDir, procs, marks, bins = {}, homeOf, clock = { mono: () => performance.now(), utcMs: () => Date.now() }, spawnFn, policy = () => ({}), endpoints = null, mcp = null }) {
    Object.assign(this, { stateDir, procs, marks, bins, homeOf, clock, spawnFn, policy, endpoints, mcp });
  }

  /** The agent's endpoint opened (not awaited by activate: a turn before it listens runs without the tools). */
  #openEndpoint(agent) {
    if (!this.endpoints) return;
    // (not opened at all when the runner is already gone: a drain meanwhile)
    Promise.resolve().then(() => (this.#runners.has(agent) ? this.endpoints.open(agent) : undefined)).then(() => {
      // (stopped meanwhile: closed again, so no endpoint outlives its agent's runner)
      if (!this.#runners.has(agent)) this.endpoints.close(agent);
    }, (e) => this.#post(agent, { type: "cli_error", cli: "host", message: `the messaging tools are off for this agent: ${e?.code ?? "error"}${e?.code === "limit" ? " (the state directory's path is too long for a socket)" : ""}` }));
  }

  /** This turn's messaging tools: the MCP server, when the agent's endpoint is listening. */
  #tools(agent) {
    if (!this.endpoints || !this.mcp || !this.endpoints.has(agent)) return null;
    return { command: this.mcp.command, args: this.mcp.args(socketPath(this.stateDir, agent)) };
  }

  #post(agent, rec) {
    const dir = join(this.stateDir, "inbox", agent);
    if (rec.type === "ack") { try { fs.unlinkSync(join(dir, `${rec.seq}.json`)); } catch { /* (gone) */ } return; }
    if (rec.type === "refused" && Number.isSafeInteger(rec.seq)) {
      try { fs.mkdirSync(join(dir, "refused"), { recursive: true, mode: 0o700 }); fs.renameSync(join(dir, `${rec.seq}.json`), join(dir, "refused", `${rec.seq}.json`)); } catch { /* (gone) */ }
    }
    const out = rec.type === "reply" ? { type: "reply", seq_in_reply_to: rec.seq_in_reply_to, text: textOf(rec.message) } : rec;
    const home = join(this.stateDir, "agents", agent);
    fs.mkdirSync(home, { recursive: true, mode: 0o700 });
    appendLine(join(home, "replies.jsonl"), `${JSON.stringify({ at: new Date(this.clock.utcMs()).toISOString(), ...out })}\n`);
  }

  /** `bin`: the binary resolved for this agent (cli-bins.mjs), else the test seam's bins, else the CLI's name. */
  /** The binary this agent's turns run (activate's), or null when it isn't active. */
  binOf(agent) { return this.#runners.has(agent) ? this.#bins.get(agent) ?? null : null; }

  /** Whether the drain has run: no runner is given out after it (a start or a recovery whose binary resolved late). */
  get drained() { return this.#drained; }

  activate(agent, runtime = { cli: "claude", model: null, args: [] }, bin = null) {
    if (this.#runners.has(agent) || this.#drained) return;
    let runner = null;
    const b = bin ?? this.bins[runtime.cli];
    this.#bins.set(agent, b ?? runtime.cli);
    const cli = cliAdapter({
      runtime, ...(b ? { bin: b } : {}), cwd: this.homeOf(agent), session: () => this.marks.session(agent),
      tools: () => this.#tools(agent),
      ...(this.spawnFn ? { spawnFn: this.spawnFn } : {}),
      onNote: (message) => this.#post(agent, { type: "cli_error", cli: runtime.cli, message: String(message).slice(0, 2000) }),
      onGroup: (pgid) => this.procs.add(agent, pgid),
      onEvent: (ev, h) => {
        if (ev?.type === "system" && ev.subtype === "init" && typeof ev.session_id === "string") this.marks.setSession(agent, ev.session_id);
        runner.event(ev, h);
      },
      onExit: (h) => runner.exited(h),
    });
    runner = new AgentRunner({
      agent, clock: this.clock, cli, store: this.marks, policy: this.policy(agent),
      unit: { provenEmpty: async () => this.procs.settle(agent), fencedStop: async () => { await this.procs.stop(agent, 10_000); } },
      verify: (m) => fromOf(m),
      post: (rec) => this.#post(agent, rec),
    });
    this.#runners.set(agent, runner);
    this.#openEndpoint(agent);
  }

  /** The agent's runner removed and its running turn's groups killed (the executor's stop proves them empty itself). */
  deactivate(agent) {
    const r = this.#runners.get(agent);
    this.#runners.delete(agent);
    // (paused as well as dropped, as at the drain: the killed turn still ends through the runner, whose tick would
    //  otherwise wake the next queued message into a new CLI for an agent the grant just removed)
    if (r) r.paused = true;
    if (r?.turn) r.turn.accepting = false;
    this.endpoints?.close(agent);
    this.procs.kill(agent);
  }

  pause(agent) { this.#runners.get(agent)?.pause(); }
  resume(agent) { this.#runners.get(agent)?.resume(); }
  active(agent) { return this.#runners.has(agent); }

  /** One pass: every active agent's inbox delivered (the runner dedups), then its tick. */
  poll() {
    for (const [agent, r] of this.#runners) {
      for (const m of readInbox(this.stateDir, agent)) r.deliver(m);
      r.tick();
    }
  }

  start() { if (this.#timer === null) { this.#timer = setInterval(() => { try { this.poll(); } catch { /* (the next tick tries again) */ } }, TICK_MS); this.#timer.unref?.(); } }
  stop() { if (this.#timer !== null) { clearInterval(this.#timer); this.#timer = null; } }

  /**
   * The drain (user mode's SIGTERM): no tick and no runner, so no turn starts; then every recorded group killed and
   * proven empty within `ms`. True when proven. The agents stay active in UserAgents: the next host's start gives them
   * their runners back.
   */
  async drain(ms) {
    this.#drained = true;
    this.stop();
    // (each runner paused, not only dropped: a turn KILLed here still ends through the runner, whose tick would
    //  otherwise wake the next queued message into a new CLI during the drain)
    for (const r of this.#runners.values()) { r.paused = true; if (r?.turn) r.turn.accepting = false; }
    this.#runners.clear();
    this.endpoints?.closeAll();
    return this.procs.stop(null, ms);
  }
}

/**
 * One line appended whole (inbox v1's replies.jsonl): ONE write(2) on an O_APPEND descriptor of the complete line, its
 * final "\n" included. A short write is an error (never a second write), so a reader that consumes up to the last
 * newline sees only whole lines.
 */
export function appendLine(path, line, fsx = fs) {
  const buf = Buffer.from(line);
  const fd = fsx.openSync(path, fs.constants.O_WRONLY | fs.constants.O_APPEND | fs.constants.O_CREAT | fs.constants.O_NOFOLLOW, 0o600);
  try {
    const n = fsx.writeSync(fd, buf, 0, buf.length);
    if (n !== buf.length) throw Object.assign(new Error("a short append"), { code: "EIO" });
  } finally { fsx.closeSync(fd); }
}

/** The text of a stream-json assistant message (its text blocks joined), for the replies file. */
export function textOf(message) {
  const c = message?.message?.content;
  if (typeof c === "string") return c;
  return Array.isArray(c) ? c.filter((b) => b?.type === "text" && typeof b.text === "string").map((b) => b.text).join("") : "";
}
