// The browser channel's streams mode (lib/fleet/channel/streams.mjs; frames.mjs's st kind): open, data and credit,
// limits, refusals, the frame rules (who may send which op), and resume across a new transport.

import test from "node:test";
import assert from "node:assert/strict";
import { decodeSt, encodeBody, fragment, reader, ST_OPS } from "../lib/fleet/channel/frames.mjs";
import { CAPS, INITIAL, RESUME_MS, STREAMS, streams } from "../lib/fleet/channel/streams.mjs";
import { handshake, manualClock, settle, sink, code } from "./fleet-channel-harness.mjs";

/** A client and a server session over one transport; run() moves both directions and the clock until quiet. */
function pair({ clock = manualClock() } = {}) {
  const client = streams({ role: "client", clock });
  const server = streams({ role: "server", clock });
  const w = { clock, client, server, toServer: [], toClient: [], cut: false };
  w.connect = () => {
    const c = handshake();
    w.toServer = []; w.toClient = []; w.cut = false;
    w.cl = client.attach({ cipher: c.app, sink: sink(w.toServer) });
    w.sl = server.attach({ cipher: c.broker, sink: sink(w.toClient) });
  };
  w.run = async (rounds = 50) => {
    for (let i = 0; i < rounds; i++) {
      clock.advance(60);
      if (w.cut) { w.toServer.length = 0; w.toClient.length = 0; }
      const a = w.toServer.splice(0), b = w.toClient.splice(0);
      for (const ct of a) w.sl.deliver(ct);
      for (const ct of b) w.cl.deliver(ct);
      await settle(3);
      if (!a.length && !b.length && !w.toServer.length && !w.toClient.length && clock.pending === 0) break;
    }
  };
  w.connect();
  return w;
}

const bytes = (n, fill = 7) => new Uint8Array(n).fill(fill);
const text = (s) => new TextEncoder().encode(s);
const read = (b) => new TextDecoder().decode(b);

async function echoServer(w, type = "chat") {
  w.server.handle(type, async (st) => { for await (const m of st) await st.send(m); });
}

test("open, a message each way, close: the server's handler echoes", async () => {
  const w = pair();
  await echoServer(w);
  const p = w.client.open("chat", { agent: "a1" });
  await w.run();
  const st = await p;
  const it = st[Symbol.asyncIterator]();
  const got = it.next();
  st.send(text("hello"));
  await w.run();
  assert.equal(read((await got).value), "hello");
  st.close("done");
  await w.run();
  assert.deepEqual(await st.closed, { reason: "done" });
  assert.equal(w.client.state, "open");
});

test("an unknown type is refused with unknown-type; a 17th stream with limit", async () => {
  const w = pair();
  w.server.handle("chat", async () => {});
  const p = w.client.open("terminal", {}).catch((e) => e);
  await w.run();
  assert.equal((await p).code, "unknown-type");
  const opens = [];
  for (let i = 0; i < STREAMS; i++) opens.push(w.client.open("chat", { i }));
  await w.run();
  await Promise.all(opens);
  assert.equal(await code(() => w.client.open("chat", {})), "limit");
});

test("a kernel message of 4 MiB flows within a 256 KiB window and arrives whole", async () => {
  const w = pair();
  let got = null;
  w.server.handle("kernel", async (st) => { for await (const m of st) { got = m; } });
  const p = w.client.open("kernel", { nb: "n1", entry: "python" });
  await w.run();
  const st = await p;
  const big = new Uint8Array(CAPS.kernel);
  for (let i = 0; i < big.length; i++) big[i] = i & 0xff;
  const done = st.send(big);
  await w.run(400);
  await done;
  assert.equal(got.length, big.length);
  assert.deepEqual(got.subarray(0, 1000), big.subarray(0, 1000));
  assert.equal(got[big.length - 1], big[big.length - 1]);
  assert.equal(await code(() => st.send(new Uint8Array(CAPS.kernel + 1))), "limit");
});

test("round-robin: a terminal keystroke is not held behind a kernel flood", async () => {
  const w = pair();
  const order = [];
  w.server.handle("kernel", async (st) => { for await (const m of st) order.push(`k${m.length}`); });
  w.server.handle("terminal", async (st) => { for await (const m of st) order.push(`t${m.length}`); });
  const pk = w.client.open("kernel", { nb: "n1", entry: "python" }), pt = w.client.open("terminal", {});
  await w.run();
  const k = await pk, t = await pt;
  k.send(bytes(3 * 1024 * 1024));
  t.send(bytes(1));
  await w.run(400);
  assert.deepEqual(order, ["t1", "k3145728"]);
});

test("resume: a dropped transport, messages sent meanwhile, a new transport: each arrives once, in order", async () => {
  const w = pair();
  const got = [];
  w.server.handle("chat", async (st) => { for await (const m of st) got.push(read(m)); });
  const p = w.client.open("chat", {});
  await w.run();
  const st = await p;
  st.send(text("one"));
  await w.run();
  w.cut = true;
  st.send(text("two"));
  await w.run();
  w.cl.lost(); w.sl.lost();
  st.send(text("three"));
  assert.equal(w.client.state, "resuming");
  w.connect();
  await w.run();
  assert.deepEqual(got, ["one", "two", "three"]);
  assert.equal(w.client.state, "open");
});

test("past the resume window every stream ends transport-lost, not resumable", async () => {
  const w = pair();
  w.server.handle("chat", async () => {});
  const p = w.client.open("chat", {});
  await w.run();
  const st = await p;
  w.cl.lost(); w.sl.lost();
  w.clock.advance(RESUME_MS + 1);
  assert.deepEqual(await st.closed, { reason: "transport-lost" });
  assert.deepEqual(await w.client.closed, { reason: "transport-lost", resumable: false });
});

// ---- the frame rules, against a raw peer

const st = (v) => encodeBody("st", v);

test("st ops are held to their sender: a client may not send open_ok, a server may not send open", () => {
  assert.throws(() => decodeSt(st({ op: "open_ok", stream: 1 }), "client"), { code: "bad_form" });
  assert.throws(() => decodeSt(st({ op: "open", stream: 1, type: "chat", meta: {} }), "server"), { code: "bad_form" });
  assert.equal(decodeSt(st({ op: "open", stream: 1, type: "chat", meta: {} }), "client").op, "open");
  const bad = st({ op: "window", stream: 1, credit: 1 });
  bad[0] = 99;
  assert.throws(() => decodeSt(bad, "client"), { code: "bad_form" });
  assert.throws(() => encodeBody("st", { op: "open", stream: 0, type: "chat", meta: {} }), { code: "bad_form" });
  assert.throws(() => encodeBody("st", { op: "open", stream: 1, type: "shell", meta: {} }), { code: "bad_form" });
  assert.equal(Object.keys(ST_OPS).length, 6);
  assert.equal(decodeSt(st({ op: "close", stream: 1, reason: "replaced" }), "server").reason, "replaced"); // (a newer kernel page)
  assert.throws(() => encodeBody("st", { op: "close", stream: 1, reason: "gone" }), { code: "bad_form" });
});

test("modes don't mix: a drive reader refuses st, a streams reader refuses cmd", () => {
  const ack = { recv: 0, rack: 0 };
  const stFrame = fragment("st", 1, st({ op: "window", stream: 1, credit: 1 }), ack)[0];
  assert.throws(() => reader({ from: "broker", ackLimit: () => 0 }).push(stFrame), { code: "bad_form" });
  const cmd = fragment("cmd", 1, encodeBody("cmd", { command: {} }), ack)[0];
  assert.throws(() => reader({ from: "server", ackLimit: () => 0 }).push(cmd), { code: "bad_form" });
  assert.equal(reader({ from: "server", ackLimit: () => 0 }).push(stFrame).kind, "st");
});

test("a protocol error ends the session: data beyond credit, a reused stream id", async () => {
  // (a raw client: the server session must refuse what an honest client never sends)
  const clock = manualClock();
  const server = streams({ role: "server", clock });
  server.handle("chat", async () => {});
  const c = handshake();
  const out = [];
  const sl = server.attach({ cipher: c.broker, sink: sink(out) });
  let seq = 0;
  const send = (v) => { for (const f of fragment("st", ++seq, st(v), { recv: 0, rack: 0 })) sl.deliver(c.app.send.encrypt(new Uint8Array(0), f)); };
  send({ op: "open", stream: 1, type: "chat", meta: {} });
  const over = new Uint8Array(INITIAL + 2);
  over[0] = 1;
  send({ op: "data", stream: 1, bytes: over });
  assert.deepEqual(await server.closed, { reason: "credits", resumable: false });

  const s2 = streams({ role: "server", clock });
  s2.handle("chat", async () => {});
  const c2 = handshake();
  const sl2 = s2.attach({ cipher: c2.broker, sink: sink([]) });
  seq = 0;
  const send2 = (v) => { for (const f of fragment("st", ++seq, st(v), { recv: 0, rack: 0 })) sl2.deliver(c2.app.send.encrypt(new Uint8Array(0), f)); };
  send2({ op: "open", stream: 1, type: "chat", meta: {} });
  send2({ op: "close", stream: 1, reason: "done" });
  send2({ op: "open", stream: 1, type: "chat", meta: {} });
  assert.deepEqual(await s2.closed, { reason: "bad_form", resumable: false });
});

/** A server session against a raw client: the test writes the client's frames itself. */
function rawClient(clock = manualClock()) {
  const server = streams({ role: "server", clock });
  server.handle("chat", async () => {});
  const c = handshake();
  const out = [];
  const sl = server.attach({ cipher: c.broker, sink: sink(out) });
  let seq = 0;
  const send = (v, s = ++seq) => { for (const f of fragment("st", s, st(v), { recv: 0, rack: 0 })) sl.deliver(c.app.send.encrypt(new Uint8Array(0), f)); };
  /** What the server wrote, decoded. */
  const got = () => { const rd = reader({ from: "server", ackLimit: () => seq }); return out.map((ct) => rd.push(c.app.receive.decrypt(new Uint8Array(0), ct))).filter(Boolean); };
  return { server, send, out, clock, got };
}

test("the server refuses a 17th open with limit, even from a client that doesn't count", async () => {
  const r = rawClient();
  for (let i = 1; i <= STREAMS + 1; i++) r.send({ op: "open", stream: i, type: "chat", meta: {} });
  await settle();
  const ops = r.got().filter((m) => m.kind === "st").map((m) => m.value.op + (m.value.reason ? `:${m.value.reason}` : ""));
  assert.deepEqual(ops, [...Array(STREAMS).fill("open_ok"), "refuse:limit"]);
});

test("a message over its type's cap ends the session (limit), even within credit", async () => {
  const r = rawClient();
  r.send({ op: "open", stream: 1, type: "chat", meta: {} });
  const chunk = new Uint8Array(100_001); // (flags 0: never the last chunk)
  for (let i = 0; i < 11; i++) r.send({ op: "data", stream: 1, bytes: chunk });
  assert.deepEqual(await r.server.closed, { reason: "limit", resumable: false });
});

test("a first st on a new link that skips the expected seq ends the session", async () => {
  const r = rawClient();
  r.send({ op: "open", stream: 1, type: "chat", meta: {} }, 2);
  assert.deepEqual(await r.server.closed, { reason: "bad_form", resumable: false });
});

test("window grants past the link's cap end the session (credits)", async () => {
  // (a raw server: the client session must refuse credit it could never be owed)
  const clock = manualClock();
  const client = streams({ role: "client", clock });
  const c = handshake();
  const cl = client.attach({ cipher: c.app, sink: sink([]) });
  const p = client.open("chat", {}).catch((e) => e);
  let seq = 0;
  const send = (v) => { for (const f of fragment("st", ++seq, st(v), { recv: 0, rack: 1 })) cl.deliver(c.broker.send.encrypt(new Uint8Array(0), f)); };
  send({ op: "open_ok", stream: 1 });
  for (let i = 0; i < 3; i++) send({ op: "window", stream: 1, credit: 4 * 1024 * 1024 });
  assert.deepEqual(await client.closed, { reason: "credits", resumable: false });
  assert.equal((await p).id, 1);
});

test("a close crossing the peer's data in flight is not an error: the late frames are dropped", async () => {
  const w = pair();
  let serverStream;
  w.server.handle("chat", async (s) => { serverStream = s; });
  const p = w.client.open("chat", {});
  await w.run();
  const s = await p;
  await w.run();
  serverStream.send(text("late"));
  s.close("cancel"); // (before the server's data and window arrive)
  await w.run();
  assert.equal(w.client.state, "open");
  assert.equal(w.server.state, "open");
  assert.deepEqual(await s.closed, { reason: "cancel" });
});
