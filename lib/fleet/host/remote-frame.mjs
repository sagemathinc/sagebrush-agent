// The runner leg's framing (remote engine over the host channel d2, R1; PR #7b), matching #7a's FdLeg exactly
// (sagebrush engine/py/python/sagebrush/remote/relay.py, `sagebrush remote --relay-fd N`, 79e4a2615). The host and its
// child talk over one connected AF_UNIX stream socket, and this is the whole wire format on it, both ways:
//
//   message = W (4 bytes, big-endian) + exactly L = W & 0x7fffffff bytes of payload
//   W's top bit clear: a TEXT message, UTF-8 (every control and every page's text message);
//   W's top bit set: a BINARY message (an engine page's kernel byte stream; only where engine pages are served).
//
// - The payload is the relay message byte for byte: a control, or `<gen>\n` then the page's bytes.
// - No fragments, no masking, no close or ping frames at this layer (pings are relay controls).
// - The reader ends the connection, checked in this order, at the header before any body is buffered: L = 0 (1002),
//   L over its inbound cap (1009: the largest channel's cap + 17), binary where no engine pages are served (1003); then
//   text that isn't UTF-8 (1007). The same checks as the runner's FdLeg.feed, mirrored.
//
// Three-client rule (claude, codex, opencode): n/a, no agent runtime is involved on this path.

export const LENGTH_BYTES = 4;
export const BINARY = 0x80000000;
/** The largest message either way: the engine channel's frame (relay-caps.ts RUNNER_ENGINE_FRAME) and its prefix. */
export const FRAME_MAX = 4 * 1024 * 1024 - 2048 + 17;

export class FrameError extends Error {
  constructor(message, code) { super(message); this.code = code; }
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const enc = new TextEncoder();

/**
 * One message's bytes: a string is a text message (UTF-8), a Uint8Array a binary one. A FrameError for an empty
 * message, or one over `max` bytes.
 */
export function encodeFrame(msg, max = FRAME_MAX) {
  const binary = typeof msg !== "string";
  if (binary && !(msg instanceof Uint8Array)) throw new FrameError("a string or bytes", 1003);
  const body = binary ? msg : enc.encode(msg);
  if (body.length === 0) throw new FrameError("an empty message", 1002);
  if (body.length > max || body.length >= BINARY) throw new FrameError("a message over the cap", 1009);
  const out = Buffer.allocUnsafe(LENGTH_BYTES + body.length);
  out.writeUInt32BE((body.length | (binary ? BINARY : 0)) >>> 0, 0);
  out.set(body, LENGTH_BYTES);
  return out;
}

/**
 * The reading side: push(chunk) returns the whole messages the bytes so far complete, in order (a string for text, a
 * Buffer for binary), and keeps the rest. o: { max = FRAME_MAX, binary = false (whether binary messages are taken: only
 * where engine pages are served) }. A violation throws FrameError (1002, 1009, 1003 or 1007) and the decoder is dead
 * after it: the caller ends the connection. At most one message's body is held at a time, never over `max` bytes.
 */
export class FrameDecoder {
  constructor({ max = FRAME_MAX, binary = false } = {}) {
    this.max = max;
    this.binary = binary;
    this.chunks = [];
    this.have = 0;
    this.head = null; // ({ n, binary } once the current message's header is read)
    this.dead = false;
  }

  push(chunk) {
    if (this.dead) throw new FrameError("the connection already failed", 1002);
    const out = [];
    if (chunk.length) { this.chunks.push(Buffer.from(chunk.buffer, chunk.byteOffset, chunk.length)); this.have += chunk.length; }
    try {
      for (;;) {
        if (this.head === null) {
          if (this.have < LENGTH_BYTES) break;
          const w = this.take(LENGTH_BYTES).readUInt32BE(0);
          const binary = (w & BINARY) !== 0, n = w & (BINARY - 1);
          if (n === 0) throw new FrameError("a zero-length message", 1002);
          if (n > this.max) throw new FrameError("message too big", 1009);
          if (binary && !this.binary) throw new FrameError("text messages only", 1003);
          this.head = { n, binary };
        }
        if (this.have < this.head.n) break;
        const { n, binary } = this.head;
        const body = this.take(n);
        this.head = null;
        if (binary) { out.push(body); continue; }
        let text;
        try { text = utf8.decode(body); } catch { throw new FrameError("not UTF-8", 1007); }
        out.push(text);
      }
    } catch (e) {
      this.dead = true;
      this.chunks = [];
      this.have = 0;
      throw e;
    }
    return out;
  }

  /** The next n buffered bytes, removed. */
  take(n) {
    const all = this.chunks.length === 1 ? this.chunks[0] : Buffer.concat(this.chunks, this.have);
    const head = Buffer.from(all.subarray(0, n));
    const rest = all.subarray(n);
    this.chunks = rest.length ? [rest] : [];
    this.have = rest.length;
    return head;
  }
}
