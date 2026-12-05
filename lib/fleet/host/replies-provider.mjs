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
import { isId } from "../core/bytes.mjs";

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
  // (an agent id's own form, as well as one the host knows: security review N2)
  return isId(meta.agent) && (meta.from === undefined || isOffset(meta.from));
}

/** Where a resume starts with no cursor: { pos, skipping }. A short file: 0. Else the first whole line in its last
 *  TAIL_BYTES: at the window's start if a line begins exactly there, else just past the window's first newline; and a
 *  window with no newline at all is inside one long line, still being written: skipped from its real start (found by
 *  reading back, a read at a time, yielding between reads (security review N3): a line of many megabytes never holds
 *  the host's event loop; `stopped()` ends the look early, the stream gone meanwhile) to its end. */
export async function tailStart(file, size, { fsx = fs, pause = () => new Promise((r) => { setImmediate(r); }), stopped = () => false } = {}) {
  if (size <= TAIL_BYTES) return { pos: 0, skipping: null };
  const start = size - TAIL_BYTES;
  const fd = fsx.openSync(file, "r");
  try {
    // (the byte before the window too: a newline there means a line starts exactly at the window)
    const buf = Buffer.alloc(TAIL_BYTES + 1);
    const n = fsx.readSync(fd, buf, 0, buf.length, start - 1);
    if (n > 0 && buf[0] === 10) return { pos: start, skipping: null };
    const i = buf.subarray(1, n).indexOf(10);
    if (i >= 0) return { pos: start + i + 1, skipping: null };
    // (the long line's start: back from the window to the newline before it, or the file's start)
    let at = start - 1;
    while (at > 0) {
      await pause();
      if (stopped()) return { pos: 0, skipping: size };
      const len = Math.min(READ_MAX, at), b = Buffer.alloc(len);
      const got = fsx.readSync(fd, b, 0, len, at - len);
      const nl = b.subarray(0, got).lastIndexOf(10);
      if (nl >= 0) return { pos: at - len + nl + 1, skipping: size };
      at -= len;
    }
    return { pos: 0, skipping: size };
  } finally { fsx.closeSync(fd); }
}

/**
 * The provider: (session) => { accept(meta), run(stream, meta) }. o: { stateDir, agentExists(agent) -> boolean,
 * pollMs, sleep(ms), fsx, messageMax, reserveMs } (the last five for tests).
 */
export function repliesProvider(o) {
  const sleep = o.sleep ?? ((ms) => new Promise((r) => { setTimeout(r, ms).unref?.(); }));
  const fsx = o.fsx ?? fs;
  const pollMs = o.pollMs ?? POLL_MS;
  const messageMax = o.messageMax ?? MESSAGE_MAX;
  const reserveMs = o.reserveMs ?? 30_000;
  // (per host session: the streams running, and the opens accepted but not yet run. accept reserves the slot, so a
  //  fifth open at the same moment is refused "limit" at once; a reservation run never takes is let go after reserveMs)
  const slots = new WeakMap();
  const of = (sess) => { let s = slots.get(sess); if (!s) { s = { running: 0, reserved: [] }; slots.set(sess, s); } return s; };
  return (session) => {
    const keyed = session && typeof session === "object";
    const used = () => (keyed ? of(session).running + of(session).reserved.length : 0);
    return {
      accept(meta) {
        if (!metaOk(meta) || o.agentExists(meta.agent) !== true) return "forbidden";
        if (used() >= PER_SESSION) return "limit";
        if (keyed) {
          const r = { t: null };
          r.t = setTimeout(() => { const q = of(session).reserved, i = q.indexOf(r); if (i >= 0) q.splice(i, 1); }, reserveMs);
          r.t.unref?.();
          of(session).reserved.push(r);
        }
        return true;
      },
      async run(stream, meta) {
        if (!metaOk(meta)) { stream.close("error", "protocol"); return; }
        if (keyed) {
          const s = of(session), r = s.reserved.shift();
          if (r) clearTimeout(r.t);
          else if (used() >= PER_SESSION) { stream.close("error", "limit"); return; }
          s.running++;
        }
        try { await serve(stream, meta); } finally { if (keyed) of(session).running = Math.max(0, of(session).running - 1); }
      },
    };
  };

  async function serve(stream, meta) {
    const file = join(o.stateDir, "agents", meta.agent, "replies.jsonl");
    let done = false;
    const close = (reason, detail) => { if (done) return; done = true; try { stream.close(reason, detail); } catch {} };
    stream.closed?.then?.(() => { done = true; }, () => { done = true; });
    const gone = () => o.agentExists(meta.agent) !== true;
    // (the page sends nothing: any data is a protocol error)
    (async () => {
      try { for await (const _ of stream) { close("error", "protocol"); break; } } catch {}
    })();
    // (the file's size and identity: another file put in its place starts the records again, as a truncation does)
    const look = () => { try { const st = fsx.statSync(file); return { size: st.size, ino: st.ino }; } catch (e) { if (e?.code === "ENOENT") return { size: 0, ino: null }; throw e; } };
    // (a message: encoded first (a record that can't be is sent as skipped by the caller); sent at the stream's credit,
    //  the agent's leaving watched meanwhile, so a page that stops reading doesn't hold "gone" back; a send that fails
    //  on a stream still open closes "error" "io", never silence)
    const send = async (bytes) => {
      if (done) return false;
      let waiting = true;
      (async () => { while (waiting && !done) { await sleep(pollMs); if (waiting && gone()) close("error", "gone"); } })();
      try { await stream.send(bytes); return !done; } catch { close("error", "io"); return false; } finally { waiting = false; }
    };
    const sendObj = (obj) => send(enc(obj));
    const strict = new TextDecoder("utf-8", { fatal: true });
    if (gone()) { close("error", "gone"); return; }
    let pos, ino, told = false, skipping = null; // (skipping: where the look for a long line's end resumes)
    // (the last bytes before the cursor, and before where a long line's end is being looked for, as they were READ:
    //  another file put in this one's place, even under the same inode number (a filesystem may give a deleted file's
    //  number to the next), or the file rewritten in place while a send waited, shows up as other bytes there)
    let seen = null, seenSkip = null; // ({ at, bytes })
    const bytesBefore = (at, n = Math.min(64, at)) => {
      if (n === 0) return Buffer.alloc(0); // (nothing before the start, and maybe no file yet)
      const fd = fsx.openSync(file, "r");
      try { const b = Buffer.alloc(n); return b.subarray(0, fsx.readSync(fd, b, 0, n, at - n)); } finally { fsx.closeSync(fd); }
    };
    // (the fingerprint at `at` after reading buf, which ends there: the last 64 bytes, carried over from the one before
    //  when buf began where that one ended)
    const after = (prev, at, buf) => {
      const from = at - buf.length, joined = prev && prev.at === from ? Buffer.concat([prev.bytes, buf]) : buf;
      return { at, bytes: Buffer.from(joined.subarray(Math.max(0, joined.length - 64))) };
    };
    const changed = (f, size) => f !== null && size >= f.at && !bytesBefore(f.at, f.bytes.length).equals(f.bytes);
    try {
      const l = look();
      ino = l.ino;
      if (meta.from !== undefined) pos = meta.from;
      else ({ pos, skipping } = await tailStart(file, l.size, { fsx, stopped: () => done }));
      // (the bytes before the starting cursor, as they are at the open: a file rewritten while the first message
      //  waits for credit shows up as other bytes there)
      if (pos <= l.size) seen = { at: pos, bytes: bytesBefore(pos) };
    } catch { close("error", "io"); return; }
    while (!done) {
      if (gone()) { close("error", "gone"); return; }
      let size;
      try {
        const l = look();
        size = l.size;
        const replaced = (ino !== null && l.ino !== null && l.ino !== ino)
          || (seen?.at === pos && changed(seen, size))
          || (skipping !== null && seenSkip?.at === skipping && changed(seenSkip, size));
        if (replaced) pos = size + 1; // (so the truncation path below resets)
        ino = l.ino ?? ino;
      } catch { close("error", "io"); return; }
      if (size < pos) {
        if (!(await sendObj({ t: "reset", reason: "truncated" }))) return;
        pos = 0;
        skipping = null;
        seen = seenSkip = null;
      }
      const readAt = (at) => {
        const fd = fsx.openSync(file, "r");
        try { const b = Buffer.alloc(Math.min(READ_MAX, size - at)); return b.subarray(0, fsx.readSync(fd, b, 0, b.length, at)); } finally { fsx.closeSync(fd); }
      };
      // (security review N1: a line already past LINE_MAX with no newline yet is skipped; its end is looked for from
      //  where the last read stopped, never from its start again, a read at a time, yielding between reads)
      // (a long line cut back by a truncation, to or before where its end was being looked for: read again from the
      //  cursor, whatever is there now)
      if (skipping !== null && size < skipping) skipping = null;
      if (skipping !== null && size > skipping) {
        let more;
        try { more = readAt(skipping); } catch { close("error", "io"); return; }
        const nl = more.indexOf(10);
        if (nl >= 0) {
          const end = skipping + nl + 1;
          seen = after(seenSkip, end, more.subarray(0, nl + 1));
          if (!(await sendObj({ t: "skipped", next: end, bytes: end - pos - 1 }))) return;
          pos = end;
          skipping = null;
          seenSkip = null;
        } else { seenSkip = after(seenSkip, skipping + more.length, more); skipping += more.length; }
        await new Promise((r) => { setImmediate(r); });
        continue;
      }
      if (skipping === null && size > pos) {
        let chunk;
        try { chunk = readAt(pos); } catch { close("error", "io"); return; }
        let at = 0;
        for (;;) {
          const nl = chunk.indexOf(10, at);
          if (nl < 0) break;
          const line = chunk.subarray(at, nl);
          const next = pos + nl + 1;
          // (strict UTF-8, a JSON object, and a message that encodes within the cap; anything else is skipped)
          let bytes = null;
          if (line.length <= LINE_MAX) {
            try {
              const rec = JSON.parse(strict.decode(line));
              if (rec && typeof rec === "object" && !Array.isArray(rec)) { const b = enc({ t: "rec", next, rec }); if (b.length <= messageMax) bytes = b; }
            } catch { /* (not one) */ }
          }
          if (!(bytes ? await send(bytes) : await sendObj({ t: "skipped", next, bytes: line.length }))) return;
          at = nl + 1;
        }
        if (at > 0) seen = after(seen, pos + at, chunk.subarray(0, at));
        pos += at;
        // (what's left is a line without its newline yet: past LINE_MAX, skipping from the end of this read; else it
        //  waits, and a line that short is cheap to read again)
        if (chunk.length - at > LINE_MAX) { skipping = pos + (chunk.length - at); seenSkip = after(null, skipping, chunk.subarray(at)); continue; }
        if (size > pos && at > 0) continue; // (more already written: read on before saying caught up)
      }
      if (!told) { if (!(await sendObj({ t: "caught_up", next: pos }))) return; told = true; }
      // (a cursor reached without reading up to it (a resume's from, or a reset to 0): its bytes as they are now)
      if (seen?.at !== pos) { try { seen = { at: pos, bytes: bytesBefore(pos) }; } catch { close("error", "io"); return; } }
      await sleep(pollMs);
    }
  }
}
