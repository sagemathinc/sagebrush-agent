// The channel's inbox bridge (fleet reachability r2.2, PR plan #5): a person's chat from their paired browser (or
// `sagebrush-agent say`, lib/fleet/client/say.mjs) into the host's inbox (interface v1, user-turns.mjs), its receipt,
// and the agent's replies back. The browser's frame layer (OPEN { stream, type: "chat" }) isn't defined yet: attachChat
// speaks M0's framing (m0Codec: one JSON object per Noise transport message), its decode and encode injectable so the
// frame layer replaces them; everything else here is files.
//
// - In: deliverChat checks the message with validInboxMessage, built exactly as sendLocal writes it, BEFORE writing, so
//   a message the host would ignore is refused to the browser instead of lying in the inbox; then sendLocal writes it.
//   `from` is the caller's verification (the session's paired device), never anything in the payload.
// - Receipt: the message's file removed is delivered; moved to refused/ is refused (both atomic on the host's side, so
//   a poll never sees a third state). Polled: fs.watch misses events on some filesystems.
// - Out: replies.jsonl tailed from a byte offset, whole lines only (the append rule: one write(2) per line, its "\n"
//   included), so a partial tail waits for the next read. Each read and each line is bounded; a line that isn't JSON,
//   or is longer than LINE_MAX, is skipped and counted, never emitted, and never stops the tail.
// - Three-client rule (claude, codex, opencode): n/a because this module reads and writes only the inbox v1 files; the
//   turn runner, whatever CLI it runs, is on the other side of them. Nothing here may depend on the agent's runtime.

import fs from "node:fs";
import { join } from "node:path";
import { isId } from "../index.mjs";
import { sendLocal, validInboxMessage } from "./user-turns.mjs";
import { MAX_MESSAGE } from "../channel/noise.mjs";

export const POLL_MS = 500;
export const READ_MAX = 1024 * 1024; // (one read of replies.jsonl)
export const LINE_MAX = 256 * 1024; // (one reply line; a longer one is skipped)
const PAYLOAD_KEYS = new Set(["thread", "body"]);
const NL = 0x0a;
const EMPTY = new Uint8Array(0);

const aborted = (signal) => signal?.reason ?? Object.assign(new Error("aborted"), { name: "AbortError" });

/** Sleep `ms`, woken early by `signal`'s abort; true when aborted. */
function nap(ms, signal) {
  if (signal?.aborted) return Promise.resolve(true);
  return new Promise((resolve) => {
    const done = () => { clearTimeout(t); signal?.removeEventListener("abort", done); resolve(signal?.aborted === true); };
    const t = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });
}

/**
 * One chat message from a verified sender into `agent`'s inbox. payload: exactly { thread, body }. from: the VERIFIED
 * sender ({ kind: "human", name: <device label> } for the person's paired browser). Returns { seq }, or { refused:
 * reason } with nothing written. `now`: sendLocal's clock (tests).
 */
export function deliverChat(stateDir, agent, payload, from, { now = Date.now } = {}) {
  if (!isId(agent)) return { refused: "agent" };
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) return { refused: "not an object" };
  // (the payload's own keys only: a "from" or "seq" in it is refused, never merged into the message)
  for (const k of Object.keys(payload)) if (!PAYLOAD_KEYS.has(k)) return { refused: `unknown key ${k}` };
  const { thread, body } = payload;
  const t = now();
  const why = validInboxMessage({ seq: t, at: new Date(t).toISOString(), thread, body, ...(from !== undefined ? { from } : {}) });
  if (why !== "ok") return { refused: why };
  return { seq: sendLocal(stateDir, agent, body, { now, thread, ...(from !== undefined ? { from } : {}) }) };
}

/**
 * The receipt of `agent`'s message `seq`: "delivered" once its file is gone and not under refused/, "refused" once it
 * is there. Polls every pollMs; rejects with the signal's reason on abort; "pending" when timeoutMs passes first.
 */
export async function receipt(stateDir, agent, seq, { signal, pollMs = POLL_MS, timeoutMs = Infinity } = {}) {
  const dir = join(stateDir, "inbox", agent);
  const exists = (p) => { try { fs.lstatSync(p); return true; } catch (e) { if (e?.code === "ENOENT") return false; throw e; } };
  const end = Date.now() + timeoutMs;
  for (;;) {
    if (signal?.aborted) throw aborted(signal);
    // (the host renames into refused/ or unlinks: either is atomic, so a missing file has one answer)
    if (!exists(join(dir, `${seq}.json`))) return exists(join(dir, "refused", `${seq}.json`)) ? "refused" : "delivered";
    if (Date.now() >= end) return "pending";
    if (await nap(Math.min(pollMs, Math.max(1, end - Date.now())), signal)) throw aborted(signal);
  }
}

/**
 * Tail `agent`'s replies.jsonl from byte `offset` (the start of a line): onLine(obj, nextOffset) for each whole line
 * in order (awaited), nextOffset the byte after its "\n", where a later tail resumes without re-emitting it. The file
 * may not exist yet. onSkip(reason, nextOffset): a malformed or oversized line, skipped. Resolves { offset, skipped }
 * on abort: offset is past the last whole line seen.
 */
export async function tailReplies(stateDir, agent, { offset = 0, onLine, onSkip = () => {}, signal, pollMs = POLL_MS } = {}) {
  const path = join(stateDir, "agents", agent, "replies.jsonl");
  let pos = offset; // (the next byte to read; offset + the partial tail's length)
  let tail = []; // (the partial line's chunks, at most LINE_MAX bytes)
  let tailLen = 0, oversized = false, skipped = 0;
  const chunk = Buffer.allocUnsafe(READ_MAX);

  /** One bounded read at pos: the bytes read (0: nothing new, or no file yet). */
  const readSome = () => {
    let fd;
    try { fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW); } catch (e) { if (e?.code === "ENOENT") return 0; throw e; }
    try { return fs.readSync(fd, chunk, 0, READ_MAX, pos); } finally { fs.closeSync(fd); }
  };

  const line = async (buf, next) => {
    let obj;
    try { obj = JSON.parse(buf.toString("utf8")); } catch { skipped++; onSkip("malformed", next); return; }
    await onLine(obj, next);
  };

  while (!signal?.aborted) {
    const n = readSome();
    if (n === 0) { if (await nap(pollMs, signal)) break; continue; }
    const data = chunk.subarray(0, n);
    let start = 0;
    for (let i = data.indexOf(NL); i !== -1; i = data.indexOf(NL, start)) {
      const piece = data.subarray(start, i);
      const next = pos + i + 1;
      if (oversized || tailLen + piece.length > LINE_MAX) { skipped++; onSkip("oversized", next); } else await line(tail.length ? Buffer.concat([...tail, piece]) : piece, next);
      offset = next; tail = []; tailLen = 0; oversized = false; start = i + 1;
      if (signal?.aborted) return { offset, skipped };
    }
    // (the partial tail: kept, copied out of the shared chunk, until it passes LINE_MAX; then only its end is awaited)
    const rest = data.subarray(start);
    if (!oversized && tailLen + rest.length > LINE_MAX) { oversized = true; tail = []; tailLen = 0; }
    if (!oversized && rest.length) { tail.push(Buffer.from(rest)); tailLen += rest.length; }
    pos += n;
  }
  return { offset, skipped };
}

/** The M0 framing, attachChat's default (no frame layer yet): one JSON object, UTF-8, per Noise transport message. */
export const PLAINTEXT_MAX = MAX_MESSAGE - 16; // (one transport message, less its tag)
export const m0Codec = Object.freeze({
  /** A browser's message (ciphertext) to its payload; a decryption failure throws (the session is broken). */
  decode(ct, session) {
    const pt = session.cipher.receive.decrypt(EMPTY, ct);
    // (not JSON: its text, which deliverChat refuses as "not an object")
    const text = new TextDecoder().decode(pt);
    try { return JSON.parse(text); } catch { return text; }
  },
  /** An outbound object to its ciphertext; one over PLAINTEXT_MAX throws "too_big" before any nonce is spent. */
  encode(obj, session) {
    const pt = new TextEncoder().encode(JSON.stringify(obj));
    if (pt.length > PLAINTEXT_MAX) throw Object.assign(new Error("over one transport message"), { code: "too_big" });
    return session.cipher.send.encrypt(EMPTY, pt);
  },
});

/** The sender's display name: the signer's device label (listener.mjs session.signer), else the person. */
const labelOf = (session) => { const l = session.signer?.label; return typeof l === "string" && l.length > 0 && l.length <= 128 ? l : "person"; };

/**
 * One browser session's chat (listener.mjs's session: { kind, record, signer, cipher, sink, deliver(fn), closed,
 * onclose }); a peer host's session throws. The agent is the record's; the sender { kind: "human", name: the signer's
 * label } (display only). decode(bytes, session): what deliver hands over to a payload { thread, body } (null: not a
 * chat message, ignored; a throw: the session is broken and closed). encode(obj, session): an outbound object to the
 * bytes for session.sink.write (a "too_big" throw: { type: "reply_truncated", seq_in_reply_to } goes instead). Both
 * default to m0Codec; the frame layer replaces them. Sends { type: "accepted", seq } or { type: "refused", reason },
 * then { type: "receipt", seq, state: "delivered" | "refused" }, and every replies.jsonl line from `offset` (default:
 * the file's end now) as it is. Everything stops when the session closes, or at stop(). Returns { stop(), done } (done:
 * settles once everything has stopped).
 */
export function attachChat(session, { stateDir, agent = session?.record?.agent, deviceLabel, decode = m0Codec.decode, encode = m0Codec.encode, offset, pollMs = POLL_MS, now } = {}) {
  if (session?.kind !== "browser") throw Object.assign(new Error("a chat is a browser session's"), { code: "bad_form" });
  if (!isId(agent)) throw Object.assign(new Error("not an agent id"), { code: "bad_form" });
  const from = { kind: "human", name: deviceLabel ?? labelOf(session) };
  const ac = new AbortController();
  const { signal } = ac;
  const stop = () => ac.abort();
  // (encrypted and written in one step, so the sink's order is the nonces' order)
  const send = (obj) => {
    if (signal.aborted) return;
    let bytes;
    try { bytes = encode(obj, session); } catch (e) {
      if (e?.code !== "too_big") throw e;
      bytes = encode({ type: "reply_truncated", seq_in_reply_to: obj?.seq_in_reply_to ?? null }, session);
    }
    session.sink.write(bytes, () => {});
  };
  const work = new Set();
  const track = (p) => { const q = p.catch(() => {}).finally(() => work.delete(q)); work.add(q); };

  // (the session's close: the listener's `closed` with its onclose hook, or a promise)
  if (typeof session.closed?.then === "function") session.closed.then(stop, stop);
  else if (session.closed === true) stop();
  else { const prev = session.onclose; session.onclose = () => { stop(); prev?.(); }; }

  if (offset === undefined) { try { offset = fs.statSync(join(stateDir, "agents", agent, "replies.jsonl")).size; } catch { offset = 0; } }
  const tailing = tailReplies(stateDir, agent, { offset, signal, pollMs, onLine: (obj) => send(obj) });

  const off = session.deliver((bytes) => {
    if (signal.aborted) return;
    let payload;
    try { payload = decode(bytes, session); } catch { stop(); session.close?.(1008); return; }
    if (payload == null) return;
    let r;
    try { r = deliverChat(stateDir, agent, payload, from, now ? { now } : {}); } catch { r = { refused: "error" }; } // (the write failed: nothing to wait for)
    if (r.refused !== undefined) return send({ type: "refused", reason: r.refused });
    send({ type: "accepted", seq: r.seq });
    track(receipt(stateDir, agent, r.seq, { signal, pollMs }).then((state) => send({ type: "receipt", seq: r.seq, state })));
  });
  const done = (async () => {
    try { await tailing; } finally { stop(); off?.(); await Promise.all([...work]); }
  })();
  return { stop, done };
}
