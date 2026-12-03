// Agent to agent (fleet reachability r2 §3): each active agent's endpoint, the unix socket its `message_send` and
// `message_status` tools reach this host by (agent-mcp.mjs is the tools' side). The CALLER is the agent whose socket
// was reached: the host made that socket for that agent, and no request field names the sender.
//
//   <state>/agents/<agent>/run/host.sock   (run/ 0700, the socket 0600; run/ is a sibling of the agent's home, never
//                                           under it, so nothing that serves the agent's files reaches it, and no
//                                           save of agent state includes it)
//
// - A socket exists only while its agent is active here: made at the agent's start, closed and unlinked at its stop
//   and at every retirement (revoked, deleted, deprovisioned, transferred, removed from the grant). A client of a
//   closed one gets ECONNREFUSED or ENOENT.
// - Before binding, the path is lstat'ed: only a socket there (a crashed host's) is removed; anything else (a file, a
//   directory, a symlink) refuses, and no symlink is ever followed. The agents' root, agents/<agent> and its run/ are
//   each lstat'ed: real directories of this user (the last two 0700, the root writable by no one else), never a
//   symlink.
// - A path over sun_path's bound refuses, saying so, rather than failing in bind (a long $HOME in user mode).
// - The protocol: one JSON object per line, each way. A request { id (an integer or a short string), op: "send" |
//   "status", ...its fields }; the answer { id, ok: true, result } or { id, ok: false, code, message }. A line over
//   LINE_MAX, or one that isn't JSON, closes the connection. At most CONNS_MAX connections per agent, each closed
//   after IDLE_MS without a request. Every request is checked against the grant as it is NOW (agent-send.mjs): a
//   right revoked takes effect at the next call.
// - User mode is one uid: another of the user's processes can reach any agent's socket, as it can any of their files.
//   The host is user mode's boundary. A per-agent uid (SO_PEERCRED) is the system mode's broker.

import fs from "node:fs";
import net from "node:net";
import { join } from "node:path";
import { FleetError, isId, refuse } from "../index.mjs";

/** sun_path is 108 bytes on Linux, its last the terminating NUL. */
export const SUN_PATH_MAX = 107;
/** One request or answer line: a send's 32 KiB of text, each character at most a 6-byte JSON escape, and its fields. */
export const LINE_MAX = 6 * 32 * 1024 + 4096;
export const CONNS_MAX = 4;
export const IDLE_MS = 60_000;
const REQUEST_ID = (v) => (Number.isSafeInteger(v) && v >= 0) || (typeof v === "string" && v.length > 0 && v.length <= 64);

/** The agent's socket path. */
export const socketPath = (stateDir, agent) => join(stateDir, "agents", agent, "run", "host.sock");

/**
 * stateDir; api() -> { send(agent, req), status(agent, id) } | null (agent-send.mjs's, once the host has one; null:
 * every call answers `unavailable`); uid (this user); log(event). Returns { open(agent), close(agent), closeAll(),
 * has(agent) }. open refuses (FleetError) when the socket can't be made safely; it never leaves one half made.
 */
export function agentEndpoints({ stateDir, api, uid = process.getuid(), log = () => {}, fsx = fs, netx = net }) {
  const servers = new Map(); // agent -> { server, conns, path, ready, closed }
  const closing = new Map(); // agent -> its last close, settled once that server is gone (a reopen waits for it)
  const closes = new Map(); // agent -> how many closes it has had: an open asked before the latest one never opens
  let shut = false; // (closeAll: the host is stopping, and nothing opens after it)

  /** A real directory (never through a symlink) of this user, 0700; false when it isn't, or isn't there. */
  const ownDir = (dir) => {
    let st;
    try { st = fsx.lstatSync(dir); } catch { return false; }
    return st.isDirectory() && st.uid === uid && (st.mode & 0o777) === 0o700;
  };
  /** The agents' root: a real directory (never through a symlink) of this user, that no one else can write. */
  const rootDir = () => {
    let st;
    try { st = fsx.lstatSync(join(stateDir, "agents")); } catch { return false; }
    return st.isDirectory() && st.uid === uid && (st.mode & 0o022) === 0;
  };
  // (agents/<agent> and its run/, each checked itself: neither may be a symlink, so nothing here reaches outside them)
  const dirsOf = (agent) => [join(stateDir, "agents", agent), join(stateDir, "agents", agent, "run")];

  /** The socket at `path` removed, only a socket, and only when both its directories are this user's own. */
  const removeSocket = (agent, path) => {
    if (!rootDir() || !dirsOf(agent).every(ownDir)) refuse("bad_form", "agent endpoint: its directories aren't this user's 0700 directories");
    let st;
    try { st = fsx.lstatSync(path); } catch (e) { if (e?.code === "ENOENT") return; throw e; }
    if (!st.isSocket()) refuse("bad_form", "agent endpoint: something other than a socket is at its path");
    fsx.unlinkSync(path);
  };

  const runDir = (agent) => {
    const [home, run] = dirsOf(agent);
    fsx.mkdirSync(join(stateDir, "agents"), { recursive: true, mode: 0o700 }); // (the state directory itself is trusted)
    if (!rootDir()) refuse("bad_form", "agent endpoint: agents/ isn't this user's own directory");
    for (const dir of [home, run]) {
      try { fsx.mkdirSync(dir, { mode: 0o700 }); } catch (e) { if (e?.code !== "EEXIST") throw e; }
      if (!ownDir(dir)) refuse("bad_form", "agent endpoint: run/ isn't this user's 0700 directory");
    }
    return run;
  };

  const answer = async (agent, req) => {
    const a = api();
    if (!a) refuse("unavailable", "this host's messages aren't running");
    if (req.op === "send") { const { id: _id, op: _op, ...fields } = req; return a.send(agent, fields); }
    if (req.op === "broadcast") { const { id: _id, op: _op, ...fields } = req; return a.broadcast(agent, fields); }
    if (req.op === "status") { if (Object.keys(req).some((k) => !["id", "op", "message"].includes(k))) refuse("bad_form", "a status's fields"); return a.status(agent, req.message); }
    refuse("bad_form", "an unknown op");
  };

  const serve = (agent, entry) => (conn) => {
    if (entry.closed || entry.conns.size >= CONNS_MAX) { conn.destroy(); return; }
    entry.conns.add(conn);
    conn.on("close", () => entry.conns.delete(conn));
    conn.on("error", () => {});
    conn.setTimeout(IDLE_MS, () => conn.destroy());
    let buf = "", queue = Promise.resolve();
    conn.setEncoding("utf8");
    conn.on("data", (chunk) => {
      buf += chunk;
      if (buf.length > LINE_MAX && !buf.slice(0, LINE_MAX + 1).includes("\n")) { conn.destroy(); return; }
      for (let i; (i = buf.indexOf("\n")) >= 0;) {
        const line = buf.slice(0, i);
        buf = buf.slice(i + 1);
        if (Buffer.byteLength(line, "utf8") > LINE_MAX) { conn.destroy(); return; }
        let req;
        try { req = JSON.parse(line); } catch { conn.destroy(); return; }
        if (!req || typeof req !== "object" || Array.isArray(req) || !REQUEST_ID(req.id)) { conn.destroy(); return; }
        // (one request at a time, in order: an answer never overtakes an earlier one)
        queue = queue.then(async () => {
          let out;
          try { out = { id: req.id, ok: true, result: await answer(agent, req) }; } catch (e) {
            // (a refusal worth retrying says when: retry_after_ms)
            out = e instanceof FleetError ? { id: req.id, ok: false, code: e.code, message: String(e.message).slice(0, 200), ...(Number.isSafeInteger(e.retry_after_ms) ? { retry_after_ms: e.retry_after_ms } : {}) }
              : { id: req.id, ok: false, code: "error", message: "the host couldn't answer" };
          }
          log({ endpoint: { agent, op: typeof req.op === "string" ? req.op.slice(0, 16) : null, ok: out.ok, code: out.code ?? null } }); // (never the text)
          if (!conn.destroyed) conn.write(`${JSON.stringify(out)}\n`);
        });
      }
    });
  };

  return Object.freeze({
    /**
     * The agent's socket, made (resolves once it listens, or once a close that came meanwhile has ended it); refuses
     * when its path is too long or not safely ours. A reopen waits for the previous close to finish, and opens nothing
     * if another close came after it was asked.
     */
    async open(agent) {
      if (!isId(agent)) refuse("bad_form", "agent endpoint: an agent id");
      const asked = closes.get(agent) ?? 0;
      while (closing.has(agent)) await closing.get(agent);
      // (a close came after this open was asked: it wins, and this open settles without a socket)
      if (shut || servers.has(agent) || (closes.get(agent) ?? 0) !== asked) return;
      const path = socketPath(stateDir, agent);
      if (Buffer.byteLength(path, "utf8") > SUN_PATH_MAX) refuse("limit", `agent endpoint: the socket path is over ${SUN_PATH_MAX} bytes (a shorter state directory, XDG_STATE_HOME, fixes it)`);
      runDir(agent);
      removeSocket(agent, path);
      const entry = { server: null, conns: new Set(), path, ready: null, closed: false, listening: false };
      const server = netx.createServer(serve(agent, entry));
      entry.server = server;
      entry.ready = new Promise((resolve, reject) => { server.once("error", reject); server.listen(path, () => { server.off("error", reject); entry.listening = true; resolve(); }); });
      servers.set(agent, entry);
      try {
        await entry.ready;
        if (!entry.closed) fsx.chmodSync(path, 0o600);
      } catch (e) {
        if (servers.get(agent) === entry) servers.delete(agent);
        try { server.close(); } catch { /* (never listened) */ }
        throw e instanceof FleetError ? e : new FleetError("unavailable", `agent endpoint: ${e?.code ?? "error"}`);
      }
      // (closed while it opened: close() ends the server once it listens; this open has settled all the same)
    },
    /**
     * The agent's socket closed, its connections ended and its path unlinked (only a socket, only in this user's own
     * directories). One still opening is ended once it listens; a reopen waits for that.
     */
    close(agent) {
      if (isId(agent)) closes.set(agent, (closes.get(agent) ?? 0) + 1);
      const entry = servers.get(agent);
      if (entry) {
        servers.delete(agent);
        entry.closed = true;
        for (const c of entry.conns) c.destroy();
        const end = () => {
          const gone = new Promise((resolve) => { try { entry.server.close(() => resolve()); } catch { resolve(); } });
          try { removeSocket(agent, entry.path); } catch { /* (gone, or not ours) */ }
          return gone;
        };
        // (listening: ended now, its path gone before close returns; still opening: ended once it listens)
        const done = entry.listening ? end() : entry.ready.catch(() => {}).then(end);
        const last = done.finally(() => { if (closing.get(agent) === last) closing.delete(agent); });
        closing.set(agent, last);
        return;
      }
      if (isId(agent) && !closing.has(agent)) { try { removeSocket(agent, socketPath(stateDir, agent)); } catch { /* (not a socket, or not ours: left, and open refuses it) */ } }
    },
    /** Every endpoint closed, those still closing (a reopen waiting on one) included, and none opened after. */
    closeAll() { shut = true; for (const a of new Set([...servers.keys(), ...closing.keys()])) this.close(a); },
    has: (agent) => servers.has(agent),
    /** The agents with an endpoint open (or opening). */
    agents: () => [...servers.keys()],
  });
}
