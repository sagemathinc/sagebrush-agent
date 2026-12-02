// client/web-channel.mjs (a browser's side of the host's channel) against an in-test host: a ws server, the node
// Noise responder, and streams.mjs as the server. The host here checks what the listener would check of the open:
// the suite in the query equals the record's, the record's signature by the device, and the prologue's fields equal
// the record's. Also: no node: import reaches web-channel.mjs (it goes into a browser bundle).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import WebSocket, { WebSocketServer } from "ws";
import { keyFromSeed, newId } from "../lib/fleet/index.mjs";
import { open } from "../lib/fleet/core/envelope.mjs";
import { HOST_SCOPE_KEY } from "../lib/fleet/core/verify.mjs";
import { responder, x25519Generate } from "../lib/fleet/channel/noise.mjs";
import { prologueBytes } from "../lib/fleet/channel/prologue.mjs";
import { streams } from "../lib/fleet/channel/streams.mjs";
import { openWebChannel, streamSocket } from "../lib/fleet/client/web-channel.mjs";

const AUD = "https://dev.sagebrush.space";
const device = { id: newId(), key: keyFromSeed(Uint8Array.from({ length: 32 }, (_, i) => i + 7)) };

/** A host that admits one session per socket after checking the open; `onRecord` sees the opened record. */
function testHost({ refuse = false, stall = false } = {}) {
  const hostKey = x25519Generate(), fleet = newId(), host = newId();
  const seen = [];
  const wss = new WebSocketServer({ port: 0, host: "127.0.0.1" });
  const stalled = [];
  wss.on("connection", (ws, req) => {
    if (stall) { stalled.push(new Promise((r) => ws.on("close", () => r("closed")))); ws.on("message", () => {}); return; } // (accepts, reads, never answers)
    const q = new URL(req.url, "http://x").searchParams;
    const suite = q.get("suite");
    const prologue = { fleet: q.get("fleet"), aud: q.get("aud"), session: q.get("session"), host: q.get("host"), agent: q.get("agent"),
      browser_gen: Number(q.get("browser_gen")), host_gen: Number(q.get("host_gen")), resume_n: Number(q.get("resume_n")) };
    const R = responder({ s: hostKey, prologue: prologueBytes(prologue), suite });
    ws.once("message", async (m1) => {
      try {
        const { payload } = R.readMessage1(new Uint8Array(m1));
        const rec = await open(payload, { aud: AUD, fleet, resolveKey: () => device.key.raw });
        seen.push({ suite, prologue, record: rec });
        assert.equal(rec.body.suite ?? "chachapoly", suite, "the record's suite is the query's");
        for (const k of ["fleet", "aud", "session", "host", "browser_gen", "host_gen"]) assert.equal(rec.body[k], prologue[k], k);
        if (refuse) { ws.close(1008); return; }
        const r2 = R.writeMessage2(new TextEncoder().encode(JSON.stringify({ ok: true })));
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
  return new Promise((r) => wss.on("listening", () => r({ url: `ws://127.0.0.1:${wss.address().port}/fleet/v1/channel`, hostKey: hostKey.raw, fleet, host, seen, stalled, close: () => wss.close() })));
}

const opts = (h, more = {}) => ({ url: h.url, connect: (u) => new WebSocket(u), aud: AUD, fleet: h.fleet, host: h.host, hostKey: h.hostKey, host_gen: 3, device, ...more });

for (const suite of ["aesgcm", "chachapoly"]) {
  test(`${suite}: a host-scope streams session opens, a kernel stream round-trips, and the record says what the open says`, async () => {
    const h = await testHost();
    try {
      const ch = await openWebChannel(opts(h, { suite }));
      assert.deepEqual(ch.said, { ok: true });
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

test("browser-safe: no node: import, ws or zod reaches web-channel.mjs", () => {
  const seen = new Set();
  const walk = (url) => {
    if (seen.has(url.href)) return;
    seen.add(url.href);
    for (const m of readFileSync(url, "utf8").matchAll(/^\s*(?:import|export)\b[^;]*?from\s+["']([^"']+)["']/gm)) {
      assert.ok(!m[1].startsWith("node:") && m[1] !== "ws" && m[1] !== "zod", `${url.pathname} imports ${m[1]}`);
      if (m[1].startsWith(".")) walk(new URL(m[1], url));
    }
  };
  walk(new URL("../lib/fleet/client/web-channel.mjs", import.meta.url));
  assert.ok(seen.size > 8, "the walk reached streams, link, frames and the core");
});
