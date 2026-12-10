// client/web-channel.mjs (a browser's side of the host's channel) against an in-test host: a ws server, the node
// Noise responder, and streams.mjs as the server. The host here checks what the listener would check of the open:
// the suite in the query equals the record's, the record's signature by the device, and the prologue's fields equal
// the record's. Also: no node: import reaches web-channel.mjs (it goes into a browser bundle).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import WebSocket, { WebSocketServer } from "ws";
import { applyChainEntry, b64, keyFromSeed, newId, seal as sealSync } from "../lib/fleet/index.mjs";
import { open } from "../lib/fleet/core/envelope.mjs";
import { canonText } from "../lib/fleet/core/canonical.mjs";
import { HOST_SCOPE_KEY, openBrowserSession } from "../lib/fleet/core/verify.mjs";
import { responder, x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { prologueBytes } from "../lib/fleet/channel/prologue.mjs";
import { CAPS, streams } from "../lib/fleet/channel/streams.mjs";
import { closeReason, HELD, openWebChannel, RECORD_MS, sessionRecord, socketSink, streamSocket } from "../lib/fleet/client/web-channel.mjs";


const AUD = "https://dev.sagebrush.space";
/** Every module specifier in `src`: `import … from`, `export … from`, a side-effect `import "x"`, and `import("x")`
 *  (as fleet-channel-noise-noble.test.mjs's walk). */
const uncomment = (src) => src.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1");
const specifiers = (raw, src = uncomment(raw)) => [
  ...src.matchAll(/^\s*(?:import|export)\b[^;]*?\bfrom\s+["']([^"']+)["']/gm),
  ...src.matchAll(/^\s*import\s+["']([^"']+)["']/gm),
  ...src.matchAll(/\bimport\s*\(\s*["'`]([^"'`]+)["'`]/g), // (with or without options after it)
].map((m) => m[1]);
const device = { id: newId(), key: keyFromSeed(Uint8Array.from({ length: 32 }, (_, i) => i + 7)) };

/** A host that admits one session per socket after checking the open; `onRecord` sees the opened record. */
function testHost({ refuse = false, stall = false, answer = null, keyRaw = null, fleet: given = null } = {}) {
  const hostKey = x25519Generate(), fleet = given ?? newId(), host = newId();
  const seen = [];
  const wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  const stalled = [], closes = [];
  wss.on("connection", (ws, req) => {
    closes.push(new Promise((r) => ws.on("close", () => r("closed"))));
    if (stall) { stalled.push(new Promise((r) => ws.on("close", () => r("closed")))); ws.on("message", () => {}); return; } // (accepts, reads, never answers)
    const q = new URL(req.url, "http://x").searchParams;
    const suite = q.get("suite");
    const prologue = { fleet: q.get("fleet"), aud: q.get("aud"), session: q.get("session"), host: q.get("host"), agent: q.get("agent"),
      browser_gen: Number(q.get("browser_gen")), host_gen: Number(q.get("host_gen")), resume_n: Number(q.get("resume_n")) };
    const R = responder({ s: hostKey, prologue: prologueBytes(prologue), suite });
    ws.once("message", async (m1) => {
      try {
        const { payload } = R.readMessage1(new Uint8Array(m1));
        const rec = await open(payload, { aud: AUD, fleet, resolveKey: () => keyRaw ?? device.key.raw });
        seen.push({ suite, prologue, record: rec });
        assert.equal(rec.body.suite ?? "chachapoly", suite, "the record's suite is the query's");
        for (const k of ["fleet", "aud", "session", "host", "browser_gen", "host_gen"]) assert.equal(rec.body[k], prologue[k], k);
        if (refuse) { ws.close(1008); return; }
        // (the host's committed values, as acceptMessage1 answers; `answer` replaces them for a row)
        const committed = { host_gen: prologue.host_gen, browser_gen: prologue.browser_gen, resume_n: prologue.resume_n };
        const r2 = R.writeMessage2(new TextEncoder().encode(canonText(answer ? answer(committed) : committed)));
        ws.send(r2.message);
        const s = streams({ role: "server" });
        s.handle("kernel", async (st, meta) => {
          if (meta?.echo === "text") { for await (const m of st) { const t = new TextDecoder().decode(m); if (t === "bye") return st.close("done"); st.send(new TextEncoder().encode(t.toUpperCase())); } return; }
          for await (const m of st) st.send(Uint8Array.from([...m].reverse()));
        }, { accept: () => true });
        const l = s.attach({ cipher: { send: r2.send, receive: r2.receive }, sink: { write: (ct, cb) => { ws.send(ct, cb); return true; }, once() {}, end: () => ws.close(1000), destroy: () => ws.terminate() } });
        ws.on("message", (ct) => l.deliver(new Uint8Array(ct)));
      } catch (e) { seen.push({ error: e.message }); ws.close(1008); }
    });
  });
  return new Promise((r) => wss.on("listening", () => r({ url: `ws://127.0.0.1:${wss.address().port}/fleet/v1/channel`, hostKey: hostKey.raw, fleet, host, seen, stalled, closes, close: () => wss.close() })));
}

const opts = (h, more = {}) => ({ url: h.url, connect: (u) => new WebSocket(u), aud: AUD, fleet: h.fleet, host: h.host, hostKey: h.hostKey, host_gen: 3, device, ...more });

for (const suite of ["aesgcm", "chachapoly"]) {
  test(`${suite}: a host-scope streams session opens, a kernel stream round-trips, and the record says what the open says`, async () => {
    const h = await testHost();
    try {
      const ch = await openWebChannel(opts(h, { suite }));
      assert.deepEqual(ch.said, { host_gen: 3, browser_gen: h.seen[0].prologue.browser_gen, resume_n: 0 }, "message 2 is the committed values");
      const st = await ch.session.open("kernel", { nb: "n1", entry: "python" });
      await st.send(Uint8Array.of(1, 2, 3));
      const it = st[Symbol.asyncIterator]();
      assert.deepEqual([...(await it.next()).value], [3, 2, 1]);
      const { suite: qs, prologue, record } = h.seen[0];
      assert.equal(qs, suite);
      assert.equal(prologue.agent, HOST_SCOPE_KEY, "host scope: the prologue's agent is @host");
      assert.equal(record.body.mode, "streams");
      assert.equal(record.body.scope, "host");
      assert.ok(!("agent" in record.body), "a host-scope record names no agent");
      assert.equal(record.signer.id, device.id);
      ch.close();
    } finally { h.close(); }
  });
}

test("streamSocket: a kernel stream as a WebSocket-shaped text socket (the page tunnel's shape): send, onmessage, the host's done as 1000, close", async () => {
  const h = await testHost();
  try {
    const ch = await openWebChannel(opts(h));
    const sock = streamSocket(await ch.session.open("kernel", { echo: "text" }));
    assert.equal(sock.readyState, 1);
    const got = [];
    const closed = new Promise((r) => { sock.onclose = r; });
    const two = new Promise((r) => { sock.onmessage = (e) => { got.push(e.data); if (got.length === 2) r(); }; });
    sock.send('{"id":"t1"}');
    sock.send("é ok");
    await two;
    assert.deepEqual(got, ['{"ID":"T1"}', "É OK"], "text both ways, in order, UTF-8");
    assert.throws(() => sock.send(new Uint8Array(1)), /text/);
    sock.send("bye");
    const c = await closed;
    assert.equal(c.code, 1000, "the host's done is a normal close");
    assert.equal(sock.readyState, 3);
    assert.throws(() => sock.send("late"), /ended/);
    // (and the page's own close: 1000 ends the stream done, and onclose follows once)
    const sock2 = streamSocket(await ch.session.open("kernel", { echo: "text" }));
    const closed2 = new Promise((r) => { sock2.onclose = r; });
    sock2.close(1000);
    assert.equal(sock2.readyState, 2);
    assert.equal((await closed2).reason, "1000 done");
    ch.close();
  } finally { h.close(); }
});

test("a refusal before message 2 is the socket closing: rejected with code refused; a bad url or key is refused unopened", async () => {
  const h = await testHost({ refuse: true });
  try {
    await assert.rejects(openWebChannel(opts(h)), (e) => e.code === "refused");
    await assert.rejects(openWebChannel(opts(h, { url: "http://x" })), (e) => e.code === "bad_form");
    await assert.rejects(openWebChannel(opts(h, { hostKey: new Uint8Array(31) })), (e) => e.code === "bad_form");
    await assert.rejects(openWebChannel(opts(h, { scope: "agent" })), (e) => e.code === "bad_form", "agent scope names its agent");
  } finally { h.close(); }
});

test("message 2 must be this open's: another host_gen, browser_gen or resume_n, another shape, or a resume refusal is refused", async () => {
  for (const [what, answer, code] of [
    ["another host_gen", (c) => ({ ...c, host_gen: c.host_gen + 1 }), "bad_form"],
    ["another browser_gen", (c) => ({ ...c, browser_gen: c.browser_gen - 1 }), "bad_form"],
    ["another resume_n", (c) => ({ ...c, resume_n: 1 }), "bad_form"],
    ["an extra key", (c) => ({ ...c, ok: true }), "bad_form"],
    ["the old { ok } shape", () => ({ ok: true }), "bad_form"],
    ["a resume_n refusal", (c) => ({ refused: "resume_n", ...c }), "refused"],
  ]) {
    const h = await testHost({ answer });
    try {
      await assert.rejects(openWebChannel(opts(h)), (e) => e.code === code, what);
    } finally { h.close(); }
  }
});

test("socketSink: a write is done only once its bytes leave the socket's buffer, so a stalled transport stays stalled", async () => {
  const ws = { readyState: 1, bufferedAmount: 0, sent: 0, send(ct) { this.bufferedAmount += ct.byteLength; this.sent += ct.byteLength; } };
  const sink = socketSink(ws);
  const done = [];
  const tick = (ms) => new Promise((r) => setTimeout(r, ms));
  for (let i = 0; i < 3; i++) sink.write(new Uint8Array(100), (err) => done.push(err ? `err${i}` : i));
  await tick(60);
  assert.deepEqual(done, [], "nothing flushed: no write is done");
  ws.bufferedAmount = 100; // (200 of 300 bytes have left)
  await tick(60);
  assert.deepEqual(done, [0, 1], "the writes whose bytes have left are done, in order");
  ws.bufferedAmount = 0;
  await tick(60);
  assert.deepEqual(done, [0, 1, 2]);
  ws.bufferedAmount = 2 << 20;
  assert.equal(sink.write(new Uint8Array(1), (err) => done.push(err ? "late-failed" : "late-done")), false, "past the high water the sink says so");
  ws.readyState = 3;
  await tick(60);
  assert.deepEqual(done, [0, 1, 2, "late-failed"], "a write still waiting when the socket closes fails");
});

test("the url: ws:// or wss:// with a host and a path only; a bad one is bad_form, a socket that can't be made is unreachable", async () => {
  const base = { connect: () => { throw new Error("no"); }, aud: AUD, fleet: newId(), host: newId(), hostKey: new Uint8Array(32), host_gen: 1, device };
  for (const url of ["ws://", "wss://", "http://127.0.0.1/x", "ws://127.0.0.1/x?y=1", "ws://127.0.0.1/x#f", "ws://u:p@127.0.0.1/x", "not a url", "ws://127.0.0.1/x?", "ws://127.0.0.1/x#", "ws://@127.0.0.1/x"]) {
    await assert.rejects(openWebChannel({ ...base, url }), (e) => e.code === "bad_form", url);
  }
  const handed = [];
  await assert.rejects(openWebChannel({ ...base, url: "ws://127.0.0.1:9/fleet/v1/channel", connect: (url) => { handed.push(url); throw new Error("no"); } }), (e) => e.code === "unreachable", "the socket constructor throws");
  assert.equal(handed.length, 1);
  assert.ok(handed[0].startsWith("ws://127.0.0.1:9/fleet/v1/channel?"), "the socket's URL is the parsed one, then the open's query");
  assert.equal(handed[0].split("?").length, 2, "one query, the open's");
  assert.ok(!handed[0].includes("#"));
});

test("a host that accepts and never answers message 2: the open is bounded (timeout) and the socket closed", async () => {
  const h = await testHost({ stall: true });
  try {
    const t0 = Date.now();
    await assert.rejects(openWebChannel(opts(h, { handshakeMs: 300 })), (e) => e.code === "timeout");
    assert.ok(Date.now() - t0 < 5000, "rejected at the deadline, not left pending");
    assert.equal(h.stalled.length, 1);
    assert.equal(await h.stalled[0], "closed", "the page closed its socket");
  } finally { h.close(); }
});

/** A streams.mjs-shaped stream for streamSocket's fault paths: messages pushed in, sends recorded, close recorded. */
function fakeStream(type = "kernel") {
  const inbox = [];
  let wake = null, resolveClosed;
  const closed = new Promise((r) => { resolveClosed = r; });
  const st = {
    type, sent: [], closedWith: null, sendResult: () => Promise.resolve(),
    send(b) { st.sent.push(b); return st.sendResult(b); },
    close(reason) { if (st.closedWith) return; st.closedWith = reason; wake?.(); resolveClosed({ reason }); },
    closed,
    push(b) { inbox.push(b); wake?.(); },
    [Symbol.asyncIterator]() {
      return {
        next: async () => {
          while (!inbox.length && !st.closedWith) await new Promise((r) => { wake = r; });
          return inbox.length ? { value: inbox.shift(), done: false } : { value: undefined, done: true };
        },
        return: async () => ({ value: undefined, done: true }),
      };
    },
  };
  return st;
}
const tick = (ms = 20) => new Promise((r) => setTimeout(r, ms));
/** A socket over `st` with its events recorded. */
function watched(st) {
  const sock = streamSocket(st);
  const ev = { errors: 0, closes: [], messages: [] };
  sock.onerror = () => { ev.errors++; };
  sock.onclose = (e) => { ev.closes.push(e); };
  sock.onmessage = (e) => { ev.messages.push(e.data); };
  return { sock, ev };
}

test("streamSocket: a message over the stream type's cap is refused at send and ends the socket (no later send, onclose 1006)", async () => {
  const st = fakeStream("terminal"); // (1 MiB)
  const { sock, ev } = watched(st);
  assert.throws(() => sock.send("x".repeat(CAPS.terminal + 1)), /over the terminal stream/);
  assert.equal(st.closedWith, "error");
  assert.equal(st.sent.length, 0, "nothing over the cap reaches the stream");
  assert.throws(() => sock.send("after"), /ended/, "no send follows a refused one");
  await tick();
  assert.equal(ev.errors, 1);
  assert.deepEqual(ev.closes.map((c) => [c.code, c.reason]), [[1006, "1006 error"]]);
  assert.equal(sock.readyState, 3);
});

test("streamSocket: a send the stream refuses later ends the socket, so the next send can't leave a gap", async () => {
  const st = fakeStream();
  const { sock, ev } = watched(st);
  st.sendResult = () => Promise.reject(Object.assign(new Error("limit"), { code: "limit" }));
  sock.send("a");
  await tick();
  assert.equal(st.closedWith, "error");
  assert.throws(() => sock.send("c"), /ended/, "the host never sees c without a");
  assert.equal(st.sent.length, 1);
  assert.equal(ev.errors, 1);
  assert.deepEqual(ev.closes.map((c) => c.code), [1006]);
});

test("streamSocket: send(\"a\"); send(\"c\") in one turn, a refused: c is never handed to the stream (no tick between them)", async () => {
  const st = fakeStream();
  const { sock, ev } = watched(st);
  st.sendResult = (b) => (b.length === 1 && b[0] === 0x61 ? Promise.reject(Object.assign(new Error("limit"), { code: "limit" })) : Promise.resolve());
  sock.send("a");
  sock.send("c");
  await tick();
  assert.deepEqual(st.sent.map((b) => new TextDecoder().decode(b)), ["a"], "the host never sees c without a");
  assert.equal(st.closedWith, "error");
  assert.equal(ev.errors, 1);
  assert.deepEqual(ev.closes.map((c) => c.reason), ["1006 error"]);
});

test("streamSocket: send(\"aa\"); send(\"c\"); close(1000) in one turn, aa refused: the close can't hide the refusal (error, not done)", async () => {
  const st = fakeStream();
  const { sock, ev } = watched(st);
  st.sendResult = (b) => (b.length === 2 ? Promise.reject(Object.assign(new Error("limit"), { code: "limit" })) : Promise.resolve());
  sock.send("aa");
  sock.send("c");
  sock.close(1000);
  await tick();
  assert.deepEqual(st.sent.map((b) => new TextDecoder().decode(b)), ["aa"]);
  assert.equal(st.closedWith, "error", "the peer sees error, never done");
  assert.equal(ev.errors, 1);
  assert.deepEqual(ev.closes.map((c) => c.code), [1006]);
});

test("streamSocket: a burst in one turn is handed over in order, each after the one before was taken; close(1000) waits for them all", async () => {
  const st = fakeStream();
  const { sock, ev } = watched(st);
  let release;
  const written = new Promise((r) => { release = r; });
  st.sendResult = (b) => (new TextDecoder().decode(b) === "m99" ? written : Promise.resolve());
  for (let i = 0; i < 100; i++) sock.send(`m${i}`);
  sock.close(1000);
  assert.equal(sock.readyState, 2);
  assert.throws(() => sock.send("late"), /ended/);
  await tick();
  assert.deepEqual(st.sent.map((b) => new TextDecoder().decode(b)), Array.from({ length: 100 }, (_, i) => `m${i}`), "all of them, in order");
  assert.equal(st.closedWith, null, "not closed while the last send is still being written");
  release();
  await tick();
  assert.equal(st.closedWith, "done");
  assert.equal(ev.errors, 0);
  assert.deepEqual(ev.closes.map((c) => c.reason), ["1000 done"]);
});

test("streamSocket: close with another code ends the stream cancel at once, dropping what waits", async () => {
  const st = fakeStream();
  const { sock, ev } = watched(st);
  sock.send("a");
  sock.send("b");
  sock.close(4000);
  await tick();
  assert.deepEqual(st.sent.map((b) => new TextDecoder().decode(b)), ["a"]);
  assert.equal(st.closedWith, "cancel");
  assert.equal(ev.errors, 0);
});

test("streamSocket: past HELD sends waiting in one turn, the next is refused and ends the socket", async () => {
  const st = fakeStream();
  const { sock, ev } = watched(st);
  for (let i = 0; i <= HELD; i++) sock.send("x"); // (one handed, HELD waiting)
  assert.throws(() => sock.send("x"), /too many sends waiting/);
  await tick();
  assert.equal(st.sent.length, 1, "nothing that waited is handed over after the refusal");
  assert.equal(st.closedWith, "error");
  assert.equal(ev.errors, 1);
});

/** A real kernel stream's socket on the test host (the host's handler is `run`), with every handoff recorded. */
async function realSocket(run) {
  const wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  const hostKey = x25519Generate(), fleet = newId(), host = newId(), seen = { calls: [] };
  wss.on("connection", (ws, req) => {
    const q = new URL(req.url, "http://x").searchParams;
    const prologue = { fleet: q.get("fleet"), aud: q.get("aud"), session: q.get("session"), host: q.get("host"), agent: q.get("agent"),
      browser_gen: Number(q.get("browser_gen")), host_gen: Number(q.get("host_gen")), resume_n: Number(q.get("resume_n")) };
    const R = responder({ s: hostKey, prologue: prologueBytes(prologue), suite: q.get("suite") });
    ws.once("message", (m1) => {
      R.readMessage1(new Uint8Array(m1));
      const r2 = R.writeMessage2(new TextEncoder().encode(canonText({ host_gen: prologue.host_gen, browser_gen: prologue.browser_gen, resume_n: prologue.resume_n })));
      ws.send(r2.message);
      const s = streams({ role: "server" });
      s.handle("kernel", (st) => run(st, seen), { accept: () => true });
      const l = s.attach({ cipher: { send: r2.send, receive: r2.receive }, sink: { write: (ct, cb) => { ws.send(ct, cb); return true; }, once() {}, end: () => ws.close(1000), destroy: () => ws.terminate() } });
      ws.on("message", (ct) => l.deliver(new Uint8Array(ct)));
    });
  });
  await new Promise((r) => wss.on("listening", r));
  const ch = await openWebChannel({ url: `ws://127.0.0.1:${wss.address().port}/fleet/v1/channel`, connect: (u) => new WebSocket(u), aud: AUD, fleet, host, hostKey: hostKey.raw, host_gen: 3, device });
  const real = await ch.session.open("kernel", {});
  const spy = { type: real.type, closed: real.closed, close: (r) => real.close(r), [Symbol.asyncIterator]: () => real[Symbol.asyncIterator](),
    send: (b) => { seen.calls.push(b.length); return real.send(b); } };
  const { sock, ev } = watched(spy);
  return { sock, ev, seen, done: () => { ch.close(); wss.close(); } };
}

test("streamSocket on a real stream: with 4 bytes of waiting room left, a refused 4 MiB send and a 1-byte send in one turn: the 1 byte is never handed over", async () => {
  // (the host never reads: 2 sends fill the stream's queue (QUEUE_BYTES), 4 its waiting room (WAITING_BYTES) less 4 bytes)
  const r = await realSocket(() => new Promise(() => {}));
  try {
    const big = "x".repeat(CAPS.kernel - 1);
    for (let i = 0; i < 6; i++) { r.sock.send(big); await tick(5); } // (each taken before the next: the stream fills)
    r.sock.send(big);
    r.sock.send("c");
    await tick(200);
    assert.deepEqual(r.seen.calls, Array(7).fill(CAPS.kernel - 1), "six taken, the seventh refused, and c never handed over");
    assert.equal(r.ev.errors, 1);
    assert.deepEqual(r.ev.closes.map((c) => c.reason), ["1006 error"]);
  } finally { r.done(); }
});

test("streamSocket on a real stream: the peer's done while a 4 MiB send is pending is a clean close (no onerror), as a WebSocket's", async () => {
  const r = await realSocket(async (st) => { await tick(50); st.close("done"); });
  try {
    r.sock.send("x".repeat(CAPS.kernel - 1));
    await tick(300);
    assert.equal(r.ev.errors, 0, "the tunnel would take an onerror for a dropped connection");
    assert.deepEqual(r.ev.closes, [{ code: 1000, reason: "1000 done" }]);
  } finally { r.done(); }
});

test("streamSocket on a real stream: send then close(1000) in one turn: the host gets the message, then done", async () => {
  const got = [];
  let hostEnd;
  const r = await realSocket(async (st) => { for await (const m of st) got.push(new TextDecoder().decode(m)); hostEnd = (await st.closed).reason; });
  try {
    r.sock.send("last words");
    r.sock.close(1000);
    await tick(200);
    assert.deepEqual(got, ["last words"]);
    assert.equal(hostEnd, "done");
    assert.deepEqual(r.ev.closes.map((c) => c.reason), ["1000 done"]);
  } finally { r.done(); }
});

test("streamSocket on a real stream: the host's three messages and its done in one batch: all three are delivered, in order, then close 1000", async () => {
  const enc = new TextEncoder();
  const r = await realSocket(async (st) => {
    await Promise.all([1, 2, 3].map((i) => st.send(enc.encode(`{"result":${i}}`))));
    st.close("done");
  });
  try {
    await tick(200);
    assert.deepEqual(r.ev.messages, ['{"result":1}', '{"result":2}', '{"result":3}']);
    assert.deepEqual(r.ev.closes, [{ code: 1000, reason: "1000 done" }], "onclose after the last message");
    assert.equal(r.ev.errors, 0);
  } finally { r.done(); }
});

test("streamSocket on a real stream: a fault while draining what a done left (bad UTF-8, or a throwing onmessage) is an error end: onerror once, 1006, the rest not delivered", async () => {
  const enc = new TextEncoder();
  for (const how of ["utf8", "throw"]) {
    const r = await realSocket(async (st) => {
      const second = how === "utf8" ? Uint8Array.of(0xff, 0xfe) : enc.encode("boom");
      await Promise.all([enc.encode("ok"), second, enc.encode("after")].map((b) => st.send(b)));
      st.close("done");
    });
    try {
      if (how === "throw") { const keep = r.sock.onmessage; r.sock.onmessage = (e) => { keep(e); if (e.data === "boom") throw new Error("the page's handler failed"); }; }
      await tick(200);
      assert.deepEqual(r.ev.messages, how === "utf8" ? ["ok"] : ["ok", "boom"], how);
      assert.equal(r.ev.errors, 1, `${how}: onerror once`);
      assert.deepEqual(r.ev.closes, [{ code: 1006, reason: "1006 error" }], `${how}: never a clean 1000`);
    } finally { r.done(); }
  }
});

test("streamSocket on a real stream: a reply sent while draining what a done left is no fault (the end's, as a WebSocket's): no onerror, 1000", async () => {
  const enc = new TextEncoder();
  const r = await realSocket(async (st) => {
    await Promise.all(["one", "two", "three"].map((m) => st.send(enc.encode(m))));
    st.close("done");
  });
  try {
    const keep = r.sock.onmessage;
    const thrown = [];
    r.sock.onmessage = (e) => { keep(e); if (e.data !== "one") try { r.sock.send(`re: ${e.data}`); } catch (x) { thrown.push(x.message); } };
    await tick(200);
    assert.deepEqual(r.ev.messages, ["one", "two", "three"]);
    assert.equal(r.ev.errors, 0);
    assert.deepEqual(r.ev.closes, [{ code: 1000, reason: "1000 done" }]);
  } finally { r.done(); }
});

test("streamSocket on a real stream: three sends then close(1000) in one turn, the host reading slowly: it gets all three, then done", async () => {
  const got = [];
  let hostEnd;
  const r = await realSocket(async (st) => { for await (const m of st) { got.push(new TextDecoder().decode(m)); await tick(30); } hostEnd = (await st.closed).reason; });
  try {
    for (const i of [1, 2, 3]) r.sock.send(`{"result":${i}}`);
    r.sock.close(1000);
    await tick(400);
    assert.deepEqual(got, ['{"result":1}', '{"result":2}', '{"result":3}']);
    assert.equal(hostEnd, "done");
    assert.deepEqual(r.ev.closes.map((c) => c.reason), ["1000 done"]);
  } finally { r.done(); }
});

test("streamSocket: bytes that aren't UTF-8, or an onmessage that throws, end the stream with error", async () => {
  {
    const st = fakeStream();
    const { ev } = watched(st);
    st.push(Uint8Array.of(0xff, 0xfe));
    await tick();
    assert.equal(st.closedWith, "error");
    assert.deepEqual(ev.messages, []);
    assert.deepEqual(ev.closes.map((c) => c.reason), ["1006 error"]);
  }
  {
    const st = fakeStream();
    const sock = streamSocket(st);
    sock.onmessage = () => { throw new Error("the page's handler failed"); };
    st.push(new TextEncoder().encode("one"));
    st.push(new TextEncoder().encode("two"));
    await tick();
    assert.equal(st.closedWith, "error", "a throwing handler ends the stream, not just the read loop");
    assert.equal(sock.readyState, 3);
  }
});

test("streamSocket: a read that rejects (kept messages expired unread) is an error end: onerror once, 1006, never a clean done", async () => {
  let resolveClosed;
  const st = {
    type: "kernel", closed: new Promise((r) => { resolveClosed = r; }), send: () => Promise.resolve(), close() {},
    [Symbol.asyncIterator]() { return { next: () => Promise.reject(Object.assign(new Error("expired"), { code: "limit" })), return: async () => ({ done: true }) }; },
  };
  const { ev } = watched(st);
  resolveClosed({ reason: "done" });
  await tick();
  assert.equal(ev.errors, 1);
  assert.deepEqual(ev.closes, [{ code: 1006, reason: "1006 error" }]);
});

test("closeReason: \"<code> <reason>\", at most 120 bytes, never splitting a character", () => {
  assert.equal(closeReason(1006, "error"), "1006 error");
  const long = closeReason(1006, "é".repeat(200));
  const bytes = new TextEncoder().encode(long);
  assert.ok(bytes.length <= 120 && bytes.length >= 118, `${bytes.length} bytes`);
  assert.ok(!long.includes("\uFFFD"), "no half character");
  assert.ok(long.startsWith("1006 é"));
});

test("the deadline ends with the open: a session that opened outlives handshakeMs (the timer is cleared)", async () => {
  const h = await testHost();
  try {
    const ch = await openWebChannel(opts(h, { handshakeMs: 200 }));
    await new Promise((r) => setTimeout(r, 450));
    const st = await ch.session.open("kernel", {});
    await st.send(Uint8Array.of(1, 2));
    assert.deepEqual([...(await st[Symbol.asyncIterator]().next()).value], [2, 1], "still open past the deadline");
    ch.close();
  } finally { h.close(); }
});

test("a failure before the session is up closes the socket (the host sees it close)", async () => {
  const h = await testHost({ answer: (c) => ({ ...c, host_gen: c.host_gen + 1 }) });
  try {
    await assert.rejects(openWebChannel(opts(h)), (e) => e.code === "bad_form");
    assert.equal(h.closes.length, 1);
    assert.equal(await Promise.race([h.closes[0], new Promise((r) => setTimeout(() => r("open"), 2000))]), "closed");
  } finally { h.close(); }
});

test("an upgrade that never completes (a TCP peer that says nothing) is bounded by the same deadline", async () => {
  const sockets = [];
  const srv = createServer((c) => { sockets.push(c); }); // (accepts, never answers the upgrade)
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  try {
    const t0 = Date.now();
    await assert.rejects(openWebChannel(opts({ url: `ws://127.0.0.1:${srv.address().port}/fleet/v1/channel`, fleet: newId(), host: newId(), hostKey: new Uint8Array(32).fill(9) }, { handshakeMs: 300 })), (e) => e.code === "timeout");
    assert.ok(Date.now() - t0 < 5000);
  } finally { for (const c of sockets) c.destroy(); srv.close(); }
});

test("browser-safe at run time: a fresh Node process loads web-channel.mjs with node:, ws and zod imports from lib/ refused", () => {
  const hook = `data:text/javascript,${encodeURIComponent('export async function resolve(s, c, n) { if ((s.startsWith("node:") || s === "ws" || s === "zod") && String(c.parentURL ?? "").includes("/lib/fleet/")) throw new Error("BROWSER-UNSAFE " + s + " from " + c.parentURL); return n(s, c); }')}`;
  const reg = `data:text/javascript,${encodeURIComponent(`import { register } from "node:module"; register(${JSON.stringify(hook)});`)}`;
  const r = spawnSync(process.execPath, ["--import", reg, "--input-type=module", "-e", 'await import("./lib/fleet/client/web-channel.mjs"); console.log("loaded");'],
    { cwd: new URL("..", import.meta.url), encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stdout.trim(), "loaded");
});

test("browser-safe: no node: import, ws or zod reaches web-channel.mjs", () => {
  const seen = new Set();
  const walk = (url) => {
    if (seen.has(url.href)) return;
    seen.add(url.href);
    for (const spec of specifiers(readFileSync(url, "utf8"))) {
      assert.ok(!spec.startsWith("node:") && spec !== "ws" && spec !== "zod", `${url.pathname} imports ${spec}`);
      if (spec.startsWith(".")) walk(new URL(spec, url));
    }
  };
  walk(new URL("../lib/fleet/client/web-channel.mjs", import.meta.url));
  assert.ok(seen.size > 8, "the walk reached streams, link, frames and the core");
});

// ---- a bound key's record (device-binding-and-browser-channel-d1.md §2): the site page's own key, bound by a device,
// signs the session as kind "bound", its window clamped inside the binding's; the host's openBrowserSession decides

const seedKey = (n) => keyFromSeed(Uint8Array.from({ length: 32 }, (_, i) => (i * 7 + n) & 255));
/** A fleet whose device N bound C (channel-sign) for [at, notAfter): { fleet, chain, binding, C, N, nId }. */
async function boundFleet(at, notAfter) {
  const fleet = newId(), N = seedKey(1), rec = seedKey(2), C = seedKey(3), nId = newId(), binding = newId(), ctx = { aud: AUD, fleet };
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  let chain = (await applyChainEntry(null, sealSync("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N), ctx)).state;
  chain = (await applyChainEntry(chain, sealSync("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 1, prev: chain.head, op: "bind", at_ms: at, auth_time_ms: at,
    binding, device: nId, bound: [{ purpose: "channel-sign", alg: "ed25519", key: b64(C.raw) }], not_after_ms: notAfter, request: b64(new Uint8Array(32).fill(5)) }, N), ctx)).state;
  return { fleet, chain, binding, C, N, nId };
}
const boundOpts = (f, more = {}) => ({ aud: AUD, fleet: f.fleet, host: newId(), host_gen: 3, scope: "host", suite: "aesgcm", device: { id: f.nId, key: f.C }, ...more });
const hostOpens = (f, record, now) => openBrowserSession(record, "aesgcm", { aud: AUD, fleet: f.fleet, chain: f.chain, now });
const T0 = 1_800_000_000_000;

test("bound: a record signed by the bound key, made just after the binding, is admitted by the host (kind bound, window clamped)", async () => {
  const f = await boundFleet(T0 - 1000, T0 + 7 * 86_400_000);
  const { record } = await sessionRecord(boundOpts(f, { binding: { id: f.binding, at_ms: T0 - 1000, not_after_ms: T0 + 7 * 86_400_000 } }), new Uint8Array(32).fill(9), T0);
  const r = await hostOpens(f, record, T0);
  assert.deepEqual([r.signer.kind, r.signer.id, r.binding.id, r.scope], ["bound", f.binding, f.binding, "host"]);
  assert.equal(r.body.not_before_ms, T0 - 1000, "not_before is the binding's start, not a minute before now");
  assert.equal(r.body.not_after_ms, T0 + RECORD_MS);
  // (the control: the device record's window, a minute back, is refused under this young binding, so the clamp is needed)
  const raw = await sessionRecord(boundOpts(f), new Uint8Array(32).fill(9), T0);
  const unclamped = sealSync("sb.browser-session.v1", { kind: "bound", id: f.binding, alg: "ed25519", key: f.C.key }, JSON.parse(new TextDecoder().decode(raw.record)).body, f.C);
  await assert.rejects(hostOpens(f, unclamped, T0), (e) => e.code === "grant_expired");
});

test("bound: a binding ending within the hour caps the record at its end; past it the host refuses (no widening)", async () => {
  const end = T0 + 600_000;
  const f = await boundFleet(T0 - 86_400_000, end);
  const { record } = await sessionRecord(boundOpts(f, { binding: { id: f.binding, at_ms: T0 - 86_400_000, not_after_ms: end } }), new Uint8Array(32).fill(9), T0);
  const r = await hostOpens(f, record, T0);
  assert.equal(r.body.not_after_ms, end);
  assert.equal(r.body.not_before_ms, T0 - 60_000);
  await assert.rejects(hostOpens(f, record, end), (e) => e.code === "grant_expired", "at the binding's end the same record is refused");
  // (a record whose window reaches past the binding's, signed by hand: still refused, whatever the signer did)
  const body = { ...r.body, not_after_ms: end + 1 };
  await assert.rejects(hostOpens(f, sealSync("sb.browser-session.v1", { kind: "bound", id: f.binding, alg: "ed25519", key: f.C.key }, body, f.C), T0), (e) => e.code === "grant_expired");
});

test("bound: a binding not live now, or misshapen, is refused before anything is signed; a device record is unchanged", async () => {
  const f = await boundFleet(T0 - 1000, T0 + 86_400_000);
  const app = new Uint8Array(32).fill(9);
  const no = (binding, why) => assert.rejects(sessionRecord(boundOpts(f, { binding }), app, T0), (e) => e.code === "bad_form", why);
  await no({ id: f.binding, at_ms: T0 - 2000, not_after_ms: T0 }, "ended at now");
  await no({ id: f.binding, at_ms: T0 + 1, not_after_ms: T0 + 86_400_000 }, "not started");
  await no({ id: "nope", at_ms: T0 - 1000, not_after_ms: T0 + 1000 }, "not an id");
  await no({ id: f.binding, at_ms: T0 - 1000 }, "no end");
  await no(null, "null");
  const ok3 = { id: f.binding, at_ms: T0 - 1000, not_after_ms: T0 + 1000 };
  await no(Object.assign([], ok3), "an array carrying the fields");
  await no({ ...ok3, extra: 1 }, "an extra field");
  await no(Object.assign(Object.create({ extra: 1 }), ok3), "inherited fields");
  await no(Object.assign(Object.create(ok3), {}), "the fields only inherited");
  await no({ ...ok3, at_ms: -1 }, "a negative at_ms");
  await no(Object.defineProperty({ ...ok3 }, "hidden", { value: 1, enumerable: false }), "a non-enumerable extra field");
  await no({ ...ok3, [Symbol("x")]: 1 }, "a symbol extra field");
  await no(Object.defineProperty({ id: ok3.id, at_ms: ok3.at_ms }, "not_after_ms", { get: () => ok3.not_after_ms, enumerable: true }), "a getter for a field");
  await no(Object.defineProperty({ id: ok3.id, at_ms: ok3.at_ms }, "not_after_ms", { value: ok3.not_after_ms, enumerable: false }), "a field present but non-enumerable");
  await no({ ...ok3, at_ms: 1.5 }, "a fractional at_ms");
  const d = JSON.parse(new TextDecoder().decode((await sessionRecord(boundOpts(f), app, T0)).record));
  assert.deepEqual([d.signer.kind, d.signer.id, d.body.not_before_ms, d.body.not_after_ms], ["device", f.nId, T0 - 60_000, T0 + RECORD_MS]);
});

test("bound, through openWebChannel: the binding is forwarded (the host admits the bound record); a binding not live, or misshapen, signs and connects nothing", async () => {
  const f = await boundFleet(T0 - 1000, T0 + 86_400_000);
  const h = await testHost({ keyRaw: f.C.raw, fleet: f.fleet });
  try {
    let signs = 0, connects = 0;
    const key = { ...f.C, sign: (m) => { signs++; return f.C.sign(m); } };
    const base = { url: h.url, connect: (u) => { connects++; return new WebSocket(u); }, aud: AUD, fleet: h.fleet, host: h.host, hostKey: h.hostKey, host_gen: 3, device: { id: f.nId, key }, now: () => T0 };
    // (the test host opens the record with the bound key, then the real host verifier decides on the same bytes)
    const ch = await openWebChannel({ ...base, binding: { id: f.binding, at_ms: T0 - 1000, not_after_ms: T0 + 86_400_000 } });
    ch.close(); // (closed before any assertion: a failing row never leaves a socket holding the run open)
    const rec = h.seen.at(-1).record;
    assert.deepEqual([rec.signer.kind, rec.signer.id], ["bound", f.binding], "the binding reached the record");
    assert.equal([signs, connects].join(), "1,1");
    for (const binding of [{ id: f.binding, at_ms: T0 - 1000, not_after_ms: T0 }, Object.assign([], { id: f.binding, at_ms: T0 - 1000, not_after_ms: T0 + 1000 }), { id: f.binding, at_ms: -1, not_after_ms: T0 + 1000 }]) {
      await assert.rejects(openWebChannel({ ...base, binding }), (e) => e.code === "bad_form");
    }
    assert.equal([signs, connects].join(), "1,1", "nothing more signed or connected");
  } finally { h.close(); }
});
