// The runner leg's framing (lib/fleet/host/remote-frame.mjs), as #7a's FdLeg: a 4-byte big-endian word (top bit:
// binary; low 31 bits: the length) then the payload, both ways; length 0 (1002), over the cap (1009), binary where no
// engine pages are served (1003), text that isn't UTF-8 (1007) end the connection, at the header where they can; split
// and coalesced reads; at most one body held.
import assert from "node:assert/strict";
import { test } from "./host-linux-only.mjs";
import { BINARY, FRAME_MAX, FrameDecoder, FrameError, encodeFrame } from "../lib/fleet/host/remote-frame.mjs";

const word = (w) => { const h = Buffer.alloc(4); h.writeUInt32BE(w >>> 0); return h; };

test("encode: text is the length big-endian then UTF-8; binary sets the top bit; nothing else", () => {
  assert.deepEqual([...encodeFrame("hi")], [0, 0, 0, 2, 0x68, 0x69]);
  assert.deepEqual([...encodeFrame("é")], [0, 0, 0, 2, 0xc3, 0xa9]);
  assert.deepEqual([...encodeFrame(new Uint8Array([1, 2, 3]))], [0x80, 0, 0, 3, 1, 2, 3]);
  const big = encodeFrame("x".repeat(70000));
  assert.equal(big.readUInt32BE(0), 70000);
  assert.equal(big.length, 70004);
  assert.equal(BINARY, 0x80000000);
  assert.equal(FRAME_MAX, 4 * 1024 * 1024 - 2048 + 17);
});

test("encode refuses an empty message, one over the cap, and anything but text or bytes", () => {
  assert.throws(() => encodeFrame(""), (e) => e instanceof FrameError && e.code === 1002);
  assert.throws(() => encodeFrame(new Uint8Array(0)), (e) => e.code === 1002);
  assert.throws(() => encodeFrame("x".repeat(11), 10), (e) => e.code === 1009);
  assert.throws(() => encodeFrame("é".repeat(6), 11), (e) => e.code === 1009); // (bytes, not characters)
  assert.throws(() => encodeFrame({}), (e) => e.code === 1003);
});

test("decode: whole messages in order, text and binary, across split and coalesced chunks", () => {
  const all = Buffer.concat([encodeFrame("one"), encodeFrame(new Uint8Array([7, 0, 255])), encodeFrame("two é"), encodeFrame("3\n{}")]);
  for (const step of [1, 2, 3, 5, 7, all.length]) {
    const d = new FrameDecoder({ binary: true });
    const got = [];
    for (let i = 0; i < all.length; i += step) got.push(...d.push(all.subarray(i, i + step)));
    assert.deepEqual(got.map((m) => (typeof m === "string" ? m : [...m])), ["one", [7, 0, 255], "two é", "3\n{}"], `step ${step}`);
  }
});

test("decode: length 0 ends the connection 1002 (text or binary), and the decoder is dead after it", () => {
  const d = new FrameDecoder();
  assert.throws(() => d.push(word(0)), (e) => e.code === 1002);
  assert.throws(() => d.push(encodeFrame("ok")), (e) => e.code === 1002);
  assert.throws(() => new FrameDecoder({ binary: true }).push(word(BINARY)), (e) => e.code === 1002);
});

test("decode: a length over the cap ends it 1009 at the header, before any body is buffered", () => {
  const d = new FrameDecoder({ max: 10 });
  assert.deepEqual(d.push(encodeFrame("x".repeat(10))), ["x".repeat(10)]);
  assert.throws(() => d.push(word(11)), (e) => e.code === 1009);
  assert.throws(() => new FrameDecoder().push(word(FRAME_MAX + 1)), (e) => e.code === 1009);
  assert.throws(() => new FrameDecoder().push(word(0x7fffffff)), (e) => e.code === 1009);
  assert.throws(() => new FrameDecoder({ binary: true }).push(word(BINARY | (FRAME_MAX + 1))), (e) => e.code === 1009);
});

test("decode: binary where no engine pages are served ends it 1003 at the header", () => {
  assert.throws(() => new FrameDecoder().push(word(BINARY | 3)), (e) => e.code === 1003);
  // (the runner's order: zero and oversize before binary)
  assert.throws(() => new FrameDecoder().push(word(BINARY)), (e) => e.code === 1002);
  assert.throws(() => new FrameDecoder().push(word(BINARY | (FRAME_MAX + 1))), (e) => e.code === 1009);
});

test("decode: text that isn't UTF-8 ends the connection 1007; the same bytes as binary are fine", () => {
  assert.throws(() => new FrameDecoder().push(Buffer.from([0, 0, 0, 2, 0xc3, 0x28])), (e) => e.code === 1007);
  assert.throws(() => new FrameDecoder().push(Buffer.from([0, 0, 0, 3, 0xed, 0xa0, 0x80])), (e) => e.code === 1007); // (a lone surrogate)
  assert.deepEqual([...new FrameDecoder({ binary: true }).push(Buffer.from([0x80, 0, 0, 2, 0xc3, 0x28]))[0]], [0xc3, 0x28]);
});

test("decode: a partial message waits; the next chunk completes it", () => {
  const d = new FrameDecoder();
  const f = encodeFrame("hello");
  assert.deepEqual(d.push(f.subarray(0, 3)), []);
  assert.deepEqual(d.push(f.subarray(3, 6)), []);
  assert.deepEqual(d.push(f.subarray(6)), ["hello"]);
  assert.equal(d.have, 0);
});
