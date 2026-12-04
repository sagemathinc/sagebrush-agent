// The host's "replies" stream (sagemathinc/sagebrush#3787, its contract posted there): a read-only view, for the person,
// of one agent's <state>/agents/<agent>/replies.jsonl (user-turns.mjs appends it: replies, turn ends and failures, and
// the CLI's install lines, installing / cli_bin / cli_error). Who may open it is dispatch.mjs's (host scope and a live
// owner device: the person only); this serves it.
//
// - meta: { agent, from? }. from: the byte offset to resume at (the `next` of the last record taken); absent, the last
//   TAIL_BYTES of the file from its first whole line, then live.
// - host -> page, each data message one UTF-8 JSON object, at the stream's credit:
//     {"t":"rec","next":N,"rec":{…}}   one line, as written; N the offset just past it
//     {"t":"skipped","next":N,"bytes":B} a line over LINE_MAX bytes, or one that isn't a JSON object, left out
//     {"t":"caught_up","next":N}        everything so far sent; new lines follow as they're written
//     {"t":"reset","reason":"truncated"} the file is now shorter than the cursor: records start again at 0
//   A partial last line (still being written) waits for its newline.
// - page -> host: nothing; any data closes "error" "protocol".
// - closes: the page's "cancel"; "error" with "protocol", "gone" (the agent left this host) or "io" (the file can't be
//   read). Never "done": it lives until it's closed.

import fs from "node:fs";
import { join } from "node:path";

export const PER_SESSION = 4;
export const TAIL_BYTES = 256 * 1024;
export const LINE_MAX = 60_000;
export const POLL_MS = 500;
/** The largest message sent: the stream type's cap (streams.mjs CAPS.replies, 64 KiB, which binds both ways). A line
 *  under LINE_MAX and its envelope always fit; a record whose message wouldn't is sent as skipped all the same. */
export const MESSAGE_MAX = 64 * 1024;
const READ_MAX = 1024 * 1024; // (bytes read per pass)
const enc = (o) => new TextEncoder().encode(JSON.stringify(o));
const isOffset = (v) => Number.isSafeInteger(v) && v >= 0;

/** Whether meta is { agent } or { agent, from }, nothing else; agent a string. */
export function metaOk(meta) {
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) return false;
  const keys = Object.keys(meta);
  if (!keys.includes("agent") || keys.some((k) => k !== "agent" && k !== "from")) return false;
  return typeof meta.agent === "string" && meta.agent.length > 0 && (meta.from === undefined || isOffset(meta.from));
}

/** Where a resume starts with no cursor: 0 for a short file, else just past the first newline in its last TAIL_BYTES. */
export function tailStart(file, size, { fsx = fs } = {}) {
  if (size <= TAIL_BYTES) return 0;
  const start = size - TAIL_BYTES;
  const fd = fsx.openSync(file, "r");
  try {
    // (the whole window: its first newline may come after a long line's end)
    const buf = Buffer.alloc(TAIL_BYTES);
    const n = fsx.readSync(fd, buf, 0, buf.length, start);
    const i = buf.subarray(0, n).indexOf(10);
    return i < 0 ? size : start + i + 1;
  } finally { fsx.closeSync(fd); }
}

/**
 * The provider: (session) => { accept(meta), run(stream, meta) }. o: { stateDir, agentExists(agent) -> boolean,
 * pollMs, sleep(ms), fsx, messageMax } (the last four for tests).
 */
export function repliesProvider(o) {
  const sleep = o.sleep ?? ((ms) => new Promise((r) => { setTimeout(r, ms).unref?.(); }));
  const fsx = o.fsx ?? fs;
  const pollMs = o.pollMs ?? POLL_MS;
  const messageMax = o.messageMax ?? MESSAGE_MAX;
  const open = new WeakMap();
  const count = (sess) => (sess && typeof sess === "object" ? open.get(sess) ?? 0 : 0);
  return (session) => ({
    accept(meta) {
      if (!metaOk(meta) || o.agentExists(meta.agent) !== true) return "forbidden";
      return count(session) >= PER_SESSION ? "limit" : true;
    },
    async run(stream, meta) {
      if (!metaOk(meta)) { stream.close("error", "protocol"); return; }
      const keyed = session && typeof session === "object";
      if (count(session) >= PER_SESSION) { stream.close("error", "limit"); return; }
      if (keyed) open.set(session, count(session) + 1);
      try { await serve(stream, meta); } finally { if (keyed) open.set(session, Math.max(0, count(session) - 1)); }
    },
  });

  async function serve(stream, meta) {
    const file = join(o.stateDir, "agents", meta.agent, "replies.jsonl");
    let done = false;
    const close = (reason, detail) => { if (done) return; done = true; try { stream.close(reason, detail); } catch {} };
    stream.closed?.then?.(() => { done = true; }, () => { done = true; });
    // (the page sends nothing: any data is a protocol error)
    (async () => {
      try { for await (const _ of stream) { close("error", "protocol"); break; } } catch {}
    })();
    const sizeOf = () => { try { return fsx.statSync(file).size; } catch (e) { if (e?.code === "ENOENT") return 0; throw e; } };
    // (a send that fails on a stream still open is closed "error" "io", never left silent)
    const send = async (obj) => {
      if (done) return false;
      try { await stream.send(enc(obj)); return true; } catch { close("error", "io"); return false; }
    };
    let pos, told = false;
    try { pos = meta.from ?? tailStart(file, sizeOf(), { fsx }); } catch { close("error", "io"); return; }
    while (!done) {
      if (o.agentExists(meta.agent) !== true) { close("error", "gone"); return; }
      let size;
      try { size = sizeOf(); } catch { close("error", "io"); return; }
      if (size < pos) {
        if (!(await send({ t: "reset", reason: "truncated" }))) return;
        pos = 0;
      }
      if (size > pos) {
        let chunk;
        try {
          const fd = fsx.openSync(file, "r");
          try {
            chunk = Buffer.alloc(Math.min(READ_MAX, size - pos));
            chunk = chunk.subarray(0, fsx.readSync(fd, chunk, 0, chunk.length, pos));
          } finally { fsx.closeSync(fd); }
        } catch { close("error", "io"); return; }
        let at = 0;
        for (;;) {
          const nl = chunk.indexOf(10, at);
          if (nl < 0) break;
          const line = chunk.subarray(at, nl);
          const next = pos + nl + 1;
          let rec = null;
          if (line.length <= LINE_MAX) { try { rec = JSON.parse(line.toString("utf8")); } catch {} }
          const msg = rec && typeof rec === "object" && !Array.isArray(rec) ? { t: "rec", next, rec } : null;
          const ok = msg && enc(msg).length <= messageMax ? await send(msg) : await send({ t: "skipped", next, bytes: line.length });
          if (!ok) return;
          at = nl + 1;
        }
        // (a line longer than one read, with no newline yet in it: past LINE_MAX it's skipped up to its newline later;
        //  here the cursor moves only over whole lines)
        if (at === 0 && chunk.length === READ_MAX) {
          // (one line over READ_MAX: skipped whole, its end found by reading on)
          let end = pos + chunk.length;
          for (;;) {
            const more = (() => { const fd = fsx.openSync(file, "r"); try { const b = Buffer.alloc(READ_MAX); return b.subarray(0, fsx.readSync(fd, b, 0, b.length, end)); } finally { fsx.closeSync(fd); } })();
            const nl = more.indexOf(10);
            if (nl >= 0) { end += nl + 1; break; }
            if (more.length === 0) { end = -1; break; }
            end += more.length;
          }
          if (end > 0) { if (!(await send({ t: "skipped", next: end, bytes: end - pos - 1 }))) return; pos = end; continue; }
        }
        pos += at;
        if (size > pos && at > 0) continue; // (more already written: read on before saying caught up)
      }
      if (!told) { if (!(await send({ t: "caught_up", next: pos }))) return; told = true; }
      await sleep(pollMs);
    }
  }
}
