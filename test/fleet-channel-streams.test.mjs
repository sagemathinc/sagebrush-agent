// The browser channel's streams mode (lib/fleet/channel/streams.mjs; frames.mjs's st kind): open, data and credit,
// limits, refusals, the frame rules (who may send which op), and resume across a new transport.

import test from "node:test";
import assert from "node:assert/strict";
import { decodeSt, encodeBody, fragment, reader, ST_OPS, STREAM_TYPES } from "../lib/fleet/channel/frames.mjs";
import { CAPS, CHUNK, INBOX, INBOX_BYTES, INITIAL, KEEP_MS, RESUME_MS, SENT_COUNT, STREAMS, WAITING, streams } from "../lib/fleet/channel/streams.mjs";
import { handshake, manualClock, settle, sink, code } from "./fleet-channel-harness.mjs";

const OPEN = { accept: () => true };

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
  w.server.handle(type, async (st) => { for await (const m of st) await st.send(m); }, OPEN);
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
  w.server.handle("chat", async () => {}, OPEN);
  const p = w.client.open("terminal", {}).catch((e) => e);
  await w.run();
  assert.equal((await p).code, "unknown-type");
  const opens = [];
  for (let i = 0; i < STREAMS; i++) opens.push(w.client.open("chat", { i }));
  await w.run();
  await Promise.all(opens);
  assert.equal(await code(() => w.client.open("chat", {})), "limit");
});

for (const type of ["kernel", "browser"]) test(`a ${type} message of 4 MiB flows within a 256 KiB window and arrives whole`, async () => {
  assert.equal(CAPS[type], 4 * 1024 * 1024);
  const w = pair();
  const all = [];
  w.server.handle(type, async (st) => { for await (const m of st) all.push(m); }, OPEN);
  const p = w.client.open(type, type === "kernel" ? { nb: "n1", entry: "python" } : {});
  await w.run();
  const st = await p;
  const big = new Uint8Array(CAPS[type]);
  for (let i = 0; i < big.length; i++) big[i] = i & 0xff;
  const done = st.send(big);
  await w.run(400);
  await done;
  await w.run();
  assert.equal(all.length, 1, "exactly one delivery per send");
  const got = all[0];
  assert.equal(got.length, big.length);
  assert.ok(Buffer.from(got.buffer, got.byteOffset, got.byteLength).equals(Buffer.from(big.buffer)), "every byte arrives, in order");
  assert.equal(await code(() => st.send(new Uint8Array(CAPS[type] + 1))), "limit");
});

test("repokey (Codex 6): every stream type has a cap; a repokey message is at most 4 KiB, whole at 4,096 bytes and refused at 4,097", async () => {
  for (const type of STREAM_TYPES) assert.ok(Number.isSafeInteger(CAPS[type]) && CAPS[type] > 0, `${type} has a cap`);
  assert.equal(CAPS.repokey, 4096);
  const w = pair();
  const all = [];
  w.server.handle("repokey", async (st) => { for await (const m of st) all.push(m); }, OPEN);
  const p = w.client.open("repokey", {});
  await w.run();
  const st = await p;
  const done = st.send(new Uint8Array(4096));
  await w.run();
  await done;
  await w.run();
  assert.equal(all.length, 1);
  assert.equal(all[0].length, 4096);
  assert.equal(await code(() => st.send(new Uint8Array(4097))), "limit");
});

test("round-robin: a terminal keystroke is not held behind a kernel flood", async () => {
  const w = pair();
  const order = [];
  w.server.handle("kernel", async (st) => { for await (const m of st) order.push(`k${m.length}`); }, OPEN);
  w.server.handle("terminal", async (st) => { for await (const m of st) order.push(`t${m.length}`); }, OPEN);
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
  w.server.handle("chat", async (st) => { for await (const m of st) got.push(read(m)); }, OPEN);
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
  w.server.handle("chat", async () => {}, OPEN);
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
  assert.equal(decodeSt(st({ op: "close", stream: 1, reason: "superseded" }), "server").reason, "superseded"); // (a newer kernel page)
  assert.throws(() => encodeBody("st", { op: "close", stream: 1, reason: "gone" }), { code: "bad_form" });
  assert.throws(() => decodeSt(st({ op: "close", stream: 1, reason: "superseded" }), "client"), { code: "bad_form" });
  assert.throws(() => decodeSt(st({ op: "close", stream: 1, reason: "engine-off" }), "client"), { code: "bad_form" });
  assert.equal(decodeSt(st({ op: "close", stream: 1, reason: "engine-off" }), "server").reason, "engine-off");
  assert.throws(() => encodeBody("st", { op: "window", stream: 1, credit: 0 }), { code: "bad_form" });
  assert.throws(() => encodeBody("st", { op: "window", stream: 1, credit: 2 ** 32 }), { code: "bad_form" });
  assert.throws(() => decodeSt(st({ op: "open", stream: 1, type: "chat", meta: { x: "y".repeat(5000) } }), "client"), { code: "limit" });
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
  server.handle("chat", async () => {}, OPEN);
  const c = handshake();
  const out = [];
  const sl = server.attach({ cipher: c.broker, sink: sink(out) });
  let seq = 0;
  const send = (v) => { for (const f of fragment("st", ++seq, st(v), { recv: 0, rack: 0 })) sl.deliver(c.app.send.encrypt(new Uint8Array(0), f)); };
  send({ op: "open", stream: 1, type: "chat", meta: {} });
  const chunk = new Uint8Array(CHUNK + 1);
  chunk[0] = 1; // (each a whole message: the handler never reads, so none is granted back)
  for (let i = 0; i < 5; i++) send({ op: "data", stream: 1, bytes: chunk }); // (5 x 59995 > 256 KiB)
  assert.deepEqual(await server.closed, { reason: "credits", resumable: false });

  const s2 = streams({ role: "server", clock });
  s2.handle("chat", async () => {}, OPEN);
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
function rawClient(clock = manualClock(), opts = {}) {
  const server = streams({ role: "server", clock, ...opts });
  server.handle("chat", async () => {}, OPEN);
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
  const chunk = new Uint8Array(CHUNK + 1); // (flags 0: never the last chunk)
  for (let i = 0; i < 20; i++) r.send({ op: "data", stream: 1, bytes: chunk });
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
  w.server.handle("chat", async (s) => { serverStream = s; }, OPEN);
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

// ---- bounds (SEC and owner reviews)

test("empty chunks: a non-last empty chunk ends the session; an empty message pays one credit byte, so empties are bounded by credit (#286)", async () => {
  const r = rawClient();
  r.send({ op: "open", stream: 1, type: "chat", meta: {} });
  r.send({ op: "data", stream: 1, bytes: new Uint8Array([0]) });
  assert.deepEqual(await r.server.closed, { reason: "bad_form", resumable: false });
  // (past the old INBOX of 256: still within credit, so held, the session open)
  const r2 = rawClient();
  r2.send({ op: "open", stream: 1, type: "chat", meta: {} });
  for (let i = 0; i < INBOX + 1; i++) r2.send({ op: "data", stream: 1, bytes: new Uint8Array([1]) });
  await settle();
  assert.equal(r2.server.state, "open");
  // (a raw client with a small credit: empties beyond it end the session "credits", never an unbounded queue)
  const r3 = rawClient(manualClock(), { initial: 64 });
  r3.send({ op: "open", stream: 1, type: "chat", meta: {} });
  for (let i = 0; i < 64; i++) r3.send({ op: "data", stream: 1, bytes: new Uint8Array([1]) });
  await settle();
  assert.equal(r3.server.state, "open");
  r3.send({ op: "data", stream: 1, bytes: new Uint8Array([1]) });
  assert.deepEqual(await r3.server.closed, { reason: "credits", resumable: false });
});

test("INITIAL one-byte messages to a receiver that doesn't read: the session stays open, and the inbox holds them packed in under 1.5 MB (#286)", async () => {
  const r = rawClient();
  r.send({ op: "open", stream: 1, type: "chat", meta: {} });
  const one = new Uint8Array([1, 7]); // (flags FIN, one byte: costs two credit bytes)
  const n = INITIAL / 2;
  for (let i = 0; i < n; i++) r.send({ op: "data", stream: 1, bytes: one });
  await settle();
  assert.equal(r.server.state, "open");
  assert.ok(r.server.inboxBytes > 0 && r.server.inboxBytes < 1.5 * 1024 * 1024, `inbox ${r.server.inboxBytes} bytes for ${n} messages`);
  // (and the empties' worst case, one credit byte each: INITIAL of them)
  const r2 = rawClient();
  r2.send({ op: "open", stream: 1, type: "chat", meta: {} });
  for (let i = 0; i < INITIAL; i++) r2.send({ op: "data", stream: 1, bytes: new Uint8Array([1]) });
  await settle();
  assert.equal(r2.server.state, "open");
  assert.ok(r2.server.inboxBytes < 1.5 * 1024 * 1024, `inbox ${r2.server.inboxBytes} bytes for ${INITIAL} empty messages`);
});

test("the session's cap on all its untaken messages (INBOX_BYTES, here a small one): past it the session ends limit (#286)", async () => {
  assert.equal(INBOX_BYTES, STREAMS * (4 * 1024 * 1024 + 5 * INITIAL));
  const r = rawClient(manualClock(), { inboxBytes: 256 * 1024 });
  for (let s = 1; s <= 4; s++) r.send({ op: "open", stream: s, type: "chat", meta: {} });
  const big = new Uint8Array(32 * 1024 + 1); big[0] = 1; // (FIN, 32 KiB)
  for (let k = 0; k < 7; k++) for (let s = 1; s <= 4; s++) r.send({ op: "data", stream: s, bytes: big });
  await settle();
  assert.equal(r.server.state, "closed", `the session is ${r.server.state} with ${r.server.inboxBytes} bytes untaken`);
  assert.deepEqual(await r.server.closed, { reason: "limit", resumable: false });
});

test("an active reader and many tiny messages: never stalls, every message arrives in order (#286)", async () => {
  const w = pair();
  const got = [];
  w.server.handle("chat", async (st) => { for await (const m of st) got.push(m[0] | (m[1] << 8)); }, OPEN);
  const p = w.client.open("chat", {});
  await w.run();
  const st = await p;
  // (in batches under WAITING, the sender's own bound on sends not yet queued)
  for (let i = 0; i < 5000; i += 50) {
    const sends = [];
    for (let j = i; j < i + 50; j++) sends.push(st.send(new Uint8Array([j & 255, j >> 8])));
    await w.run(20);
    await Promise.all(sends);
  }
  await w.run(100);
  assert.equal(got.length, 5000);
  assert.ok(got.every((v, i) => v === i));
  assert.equal(w.server.state, "open");
});

test("a window beyond what was spent ends the session; so does one before open_ok", async () => {
  const mk = () => {
    const clock = manualClock();
    const client = streams({ role: "client", clock });
    const c = handshake();
    const cl = client.attach({ cipher: c.app, sink: sink([]) });
    const p = client.open("chat", {}).catch((e) => e);
    let seq = 0;
    const send = (v) => { for (const f of fragment("st", ++seq, st(v), { recv: 0, rack: 1 })) cl.deliver(c.broker.send.encrypt(new Uint8Array(0), f)); };
    return { client, send, p };
  };
  const a = mk();
  a.send({ op: "open_ok", stream: 1 });
  a.send({ op: "window", stream: 1, credit: 1 }); // (nothing was spent: the stream already holds INITIAL)
  assert.deepEqual(await a.client.closed, { reason: "credits", resumable: false });
  const b = mk();
  b.send({ op: "window", stream: 1, credit: 1 });
  assert.deepEqual(await b.client.closed, { reason: "bad_form", resumable: false });
});

test("a peer that withholds its acknowledgement can't grow what is kept: unique refused opens end the session", async () => {
  const r = rawClient();
  for (let i = 1; i <= SENT_COUNT + 1; i++) r.send({ op: "open", stream: i, type: "terminal", meta: {} }); // (no handler: each is refused)
  assert.deepEqual(await r.server.closed, { reason: "limit", resumable: false });
});

test("the accept hook decides before any data: refused forbidden, or accepted later (async)", async () => {
  const w = pair();
  let ran = 0;
  w.server.handle("files", async () => { ran++; }, { accept: (meta) => meta.agent === "mine" });
  w.server.handle("kernel", async () => { ran++; }, { accept: () => "no-engine-right" });
  w.server.handle("terminal", async () => { ran++; }, { accept: () => "limit" }); // (a handler's own limit, before open_ok)
  w.server.handle("fleet", async () => { ran++; }, { accept: () => "unknown-type" }); // (not the hook's to give: forbidden)
  w.server.handle("chat", async () => { ran++; }, { accept: async (meta) => meta.ok === true });
  const no = w.client.open("files", { agent: "other" }).catch((e) => e);
  const no2 = w.client.open("chat", { ok: false }).catch((e) => e);
  const yes = w.client.open("chat", { ok: true });
  const k = w.client.open("kernel", {}).catch((e) => e);
  const t = w.client.open("terminal", {}).catch((e) => e);
  const f = w.client.open("fleet", {}).catch((e) => e);
  await w.run();
  assert.equal((await no).code, "forbidden");
  assert.equal((await no2).code, "forbidden");
  assert.equal((await yes).type, "chat");
  assert.equal((await k).code, "no-engine-right");
  assert.equal((await t).code, "limit");
  assert.equal((await f).code, "forbidden");
  assert.equal(ran, 1);
});

test("closing the session tells the peer, which ends at once (not after the resume window)", async () => {
  const w = pair();
  w.server.handle("chat", async () => {}, OPEN);
  const p = w.client.open("chat", {});
  await w.run();
  const s = await p;
  w.server.close("access-removed");
  await w.run();
  assert.deepEqual(await w.client.closed, { reason: "peer-closed", resumable: false });
  assert.deepEqual(await s.closed, { reason: "peer-closed" });
});

test("a bad open is refused locally and the session stays usable; a close detail is cut on a code point", async () => {
  const w = pair();
  let got = null;
  w.server.handle("chat", async (s) => { for await (const m of s) got = read(m); }, OPEN);
  const bad = w.client.open("chat", { big: "x".repeat(5000) }).catch((e) => e);
  assert.equal((await bad).code, "limit");
  const p = w.client.open("chat", {});
  await w.run();
  const s = await p;
  s.send(text("still fine"));
  await w.run();
  assert.equal(got, "still fine");
  s.close("done", "a".repeat(511) + "\u{1F600}"); // (the emoji would straddle 512: it's dropped, not split)
  await w.run();
  assert.equal(w.client.state, "open");
});

test("sends wait for room uncopied, and at most WAITING wait per stream", async () => {
  const w = pair();
  w.server.handle("kernel", async () => {}, OPEN); // (reads nothing)
  const p = w.client.open("kernel", {});
  await w.run();
  const s = await p;
  const big = new Uint8Array(CAPS.kernel);
  const pending = [];
  for (let i = 0; i < WAITING + 3; i++) pending.push(s.send(big).catch((e) => e.code));
  await w.run();
  const codes = await Promise.race([Promise.all(pending.slice(-1)), new Promise((r) => setTimeout(() => r(["pending"]), 50))]);
  assert.deepEqual(codes, ["limit"]);
});

test("at most WAITING sends wait per stream, by count alone (zero-byte sends behind one waiting send)", async () => {
  const w = pair();
  w.server.handle("kernel", async () => {}, OPEN); // (reads nothing)
  const p = w.client.open("kernel", {});
  await w.run();
  const s = await p;
  const big = new Uint8Array(CAPS.kernel);
  const settled = [];
  const track = (p, i) => p.then(() => settled.push(i), (e) => settled.push(`${i}:${e.code}`));
  for (let i = 0; i < 3; i++) track(s.send(big), i); // (the queue holds two; the third waits)
  for (let i = 3; i < WAITING + 2; i++) track(s.send(new Uint8Array(0)), i); // (WAITING wait, far under WAITING_BYTES)
  await w.run();
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(settled.filter((x) => typeof x === "string"), [], "no send up to the WAITINGth waiter is refused early");
  const over = await Promise.race([code(() => s.send(new Uint8Array(0))), new Promise((r) => setTimeout(() => r("waits"), 50))]);
  assert.equal(over, "limit", "the WAITING+1th send is refused, not queued");
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(settled.filter((x) => x !== 0 && x !== 1), [], "the WAITING waiters still wait (only the two queued sends may settle)");
});

test("resume after a large backlog: the replay is paced under the link's queue and arrives whole", async () => {
  const w = pair();
  const got = [];
  w.server.handle("kernel", async (s) => { for await (const m of s) got.push(m.length); }, OPEN);
  const p = w.client.open("kernel", {});
  await w.run();
  const s = await p;
  w.cut = true;
  s.send(new Uint8Array(3 * 1024 * 1024));
  await w.run(20);
  w.cl.lost(); w.sl.lost();
  w.connect();
  await w.run(400);
  assert.deepEqual(got, [3 * 1024 * 1024]);
});

// ---- owner re-review (B1-B3)

test("a server's superseded close round-trips: the client's answer is done, and both sessions stay open", async () => {
  const w = pair();
  w.server.handle("kernel", async (s) => { s.close("superseded"); }, OPEN);
  const p = w.client.open("kernel", {});
  await w.run();
  const s = await p;
  await w.run();
  assert.deepEqual(await s.closed, { reason: "superseded" });
  assert.equal(w.client.state, "open");
  assert.equal(w.server.state, "open");
  const again = w.client.open("kernel", {}); // (and its slot is free again)
  await w.run();
  assert.equal((await again).type, "kernel");
});

test("a slow sink over HIGH: one pump timer at most, and the session finishes cleanly", async () => {
  const clock = manualClock();
  const client = streams({ role: "client", clock });
  const server = streams({ role: "server", clock });
  const got = [];
  server.handle("kernel", async (s) => { for await (const m of s) got.push(m.length); }, OPEN);
  const c = handshake();
  const toServer = [], toClient = [], held = [];
  const slow = { write(ct, cb) { toServer.push(ct); held.push(cb); return true; }, once() {}, end() {}, destroy() {} };
  const cl = client.attach({ cipher: c.app, sink: slow });
  const sl = server.attach({ cipher: c.broker, sink: sink(toClient) });
  const move = async () => { for (const ct of toServer.splice(0)) sl.deliver(ct); for (const ct of toClient.splice(0)) cl.deliver(ct); await settle(2); };
  const opens = [];
  for (let i = 0; i < 8; i++) opens.push(client.open("kernel", { i }));
  await move(); clock.advance(60); await move();
  const ss = await Promise.all(opens);
  for (const s of ss) s.send(new Uint8Array(1024 * 1024));
  let maxPending = 0;
  for (let i = 0; i < 400; i++) {
    clock.advance(10);
    maxPending = Math.max(maxPending, clock.pending);
    if (i % 3 === 0) for (const cb of held.splice(0)) cb(); // (the sink drains, slowly)
    await move();
  }
  for (const cb of held.splice(0)) cb();
  for (let i = 0; i < 100; i++) { clock.advance(60); await move(); }
  assert.ok(maxPending <= 6, `pending timers stay small (${maxPending})`);
  assert.deepEqual(got, Array(8).fill(1024 * 1024));
  client.close("done");
  assert.equal(clock.pending <= 1, true); // (link's bounded-close timer at most)
});

test("room freed in the session goes to every waiting stream", async () => {
  const w = pair();
  const got = [];
  for (const t of ["kernel", "files", "chat"]) w.server.handle(t, async (s) => { for await (const m of s) got.push(`${t}:${m.length}`); }, OPEN);
  const [b, c2, a] = await (async () => { const ps = [w.client.open("kernel", {}), w.client.open("files", {}), w.client.open("chat", {})]; await w.run(); return Promise.all(ps); })();
  const sends = [];
  for (let i = 0; i < 2; i++) sends.push(b.send(new Uint8Array(4 * 1024 * 1024)));
  for (let i = 0; i < 8; i++) sends.push(c2.send(new Uint8Array(1024 * 1024)));
  const small = a.send(new Uint8Array(10)); // (waits: the session's queue is full)
  await w.run(800);
  await Promise.all(sends);
  await small;
  assert.ok(got.includes("chat:10"));
});

test("closing a stream with queued sends frees session room for the others", async () => {
  const w = pair();
  w.server.handle("kernel", async () => {}, OPEN); // (reads nothing: its queue never drains)
  w.server.handle("chat", async (s) => { for await (const m of s) void m; }, OPEN);
  const ps = [w.client.open("kernel", {}), w.client.open("kernel", {}), w.client.open("chat", {})];
  await w.run();
  const [k1, k2, a] = await Promise.all(ps);
  for (const k of [k1, k2]) for (let i = 0; i < 2; i++) k.send(new Uint8Array(4 * 1024 * 1024)).catch(() => {});
  let done = false;
  a.send(new Uint8Array(10)).then(() => { done = true; });
  await w.run(50);
  assert.equal(done, false); // (the session's queue is full of kernel bytes the peer won't take)
  k1.close("cancel");
  k2.close("cancel");
  await w.run(50);
  assert.equal(done, true);
});

test("a close answer that arrives after CLOSE_MS is dropped quietly (frames held, then released)", async () => {
  const w = pair();
  w.server.handle("chat", async () => {}, OPEN);
  const p = w.client.open("chat", {});
  await w.run();
  const s = await p;
  s.close("done");
  const held = []; // (the server's answer, held back)
  w.clock.advance(60);
  for (const ct of w.toServer.splice(0)) w.sl.deliver(ct);
  await settle(3);
  held.push(...w.toClient.splice(0));
  w.clock.advance(31_000);
  for (const ct of held) w.cl.deliver(ct);
  await w.run();
  assert.equal(w.client.state, "open");
  assert.equal(w.server.state, "open");
});

test("a close made while resuming, replayed after more than CLOSE_MS, doesn't end the session", async () => {
  const w = pair();
  w.server.handle("chat", async () => {}, OPEN);
  const p = w.client.open("chat", {});
  await w.run();
  const s = await p;
  w.cl.lost(); w.sl.lost();
  s.close("done");
  w.clock.advance(45_000);
  w.connect();
  await w.run();
  assert.equal(w.client.state, "open");
  assert.equal(w.server.state, "open");
  const again = w.client.open("chat", {});
  await w.run();
  assert.equal((await again).type, "chat");
});

test("frames for a retired close are still checked: data past its credit, or a window past what was spent, end the session", async () => {
  const mk = () => {
    const clock = manualClock();
    const client = streams({ role: "client", clock });
    const c = handshake();
    const cl = client.attach({ cipher: c.app, sink: sink([]) });
    const p = client.open("chat", {});
    let seq = 0;
    const send = (v) => { for (const f of fragment("st", ++seq, st(v), { recv: 0, rack: 1 })) cl.deliver(c.broker.send.encrypt(new Uint8Array(0), f)); };
    return { client, send, p, clock };
  };
  const a = mk();
  a.send({ op: "open_ok", stream: 1 });
  (await a.p).close("done");
  a.clock.advance(31_000); // (unanswered: retired)
  const chunk = new Uint8Array(CHUNK + 1);
  for (let i = 0; i < 5; i++) a.send({ op: "data", stream: 1, bytes: chunk }); // (5 x 59995 > 256 KiB)
  assert.deepEqual(await a.client.closed, { reason: "credits", resumable: false });
  const b = mk();
  b.send({ op: "open_ok", stream: 1 });
  (await b.p).close("done");
  b.clock.advance(31_000);
  b.send({ op: "window", stream: 1, credit: 1 }); // (nothing was spent)
  assert.deepEqual(await b.client.closed, { reason: "credits", resumable: false });
  const c = mk();
  c.send({ op: "open_ok", stream: 1 });
  (await c.p).close("done");
  c.clock.advance(31_000);
  c.send({ op: "open_ok", stream: 1 }); // (no open answer was owed)
  assert.deepEqual(await c.client.closed, { reason: "bad_form", resumable: false });
});

test("a handler can't be registered without its accept hook (fail closed)", () => {
  const server = streams({ role: "server", clock: manualClock() });
  assert.throws(() => server.handle("chat", async () => {}), /accept/);
  assert.throws(() => server.handle("chat", async () => {}, {}), /accept/);
});

test("a graceful close keeps what came before it: messages not yet read are still read after the peer's done; cancel drops them", async () => {
  for (const [reason, want] of [["done", ["one", "two", "three"]], ["cancel", []]]) {
    const w = pair();
    let server;
    w.server.handle("chat", async (st) => { server = st; }, OPEN);
    const p = w.client.open("chat", {});
    await w.run();
    const st = await p;
    const sent = ["one", "two", "three"].map((m) => server.send(text(m)));
    await w.run();
    await Promise.all(sent); // (each written: a close drops what is still queued, so the sender waits for these)
    server.close(reason);
    await w.run(); // (all three and the close have arrived before the client reads any)
    const got = [];
    for await (const m of st) got.push(read(m));
    assert.deepEqual(got, want, reason);
    assert.deepEqual(await st.closed, { reason });
  }
});

test("only the peer's per-stream done keeps unread messages: the session's own end discards them, whatever its reason", async () => {
  const w = pair();
  let server;
  w.server.handle("chat", async (st) => { server = st; }, OPEN);
  const p = w.client.open("chat", {});
  await w.run();
  const st = await p;
  const sent = ["one", "two"].map((m) => server.send(text(m)));
  await w.run();
  await Promise.all(sent);
  w.client.close("done"); // (a session end named "done" is still a session end)
  const got = [];
  for await (const m of st) got.push(read(m));
  assert.deepEqual(got, []);
});

test("a session end discards what a peer's done kept: before any read nothing is delivered; during a read, nothing past it", async () => {
  for (const readFirst of [0, 1]) {
    const w = pair();
    let server;
    w.server.handle("chat", async (st) => { server = st; }, OPEN);
    const p = w.client.open("chat", {});
    await w.run();
    const st = await p;
    const sent = ["authorized-before-done", "two", "three"].map((m) => server.send(text(m)));
    await w.run();
    await Promise.all(sent);
    server.close("done");
    await w.run(); // (the peer's done has arrived: the client's stream is draining)
    const it = st[Symbol.asyncIterator]();
    const got = [];
    for (let i = 0; i < readFirst; i++) got.push(read((await it.next()).value));
    w.client.close("engine-off"); // (the session ends: the grant gone)
    for (let r = await it.next(); !r.done; r = await it.next()) got.push(read(r.value));
    assert.deepEqual(got, readFirst ? ["authorized-before-done"] : [], `${readFirst} read before the session end`);
  }
});

test("kept inboxes count toward STREAMS: open, send, done, repeat can't hold more than STREAMS streams' data; reading one through frees its slot", async () => {
  const w = pair(), t0 = w.clock.now();
  const held = [];
  w.server.handle("chat", (st) => { held.push(st); return new Promise(() => {}); }, OPEN); // (handlers that hold their streams and never read)
  for (let i = 0; i < STREAMS; i++) {
    const p = w.client.open("chat", { i });
    await w.run(4);
    const st = await p;
    const sent = st.send(bytes(1000, i));
    await w.run(4);
    await sent;
    st.close("done");
    await w.run(4);
  }
  assert.equal(held.length, STREAMS);
  assert.ok(w.clock.now() - t0 < KEEP_MS, "all of it inside KEEP_MS");
  const over = code(() => w.client.open("chat", { i: "over" }));
  await w.run(4);
  assert.equal(await over, "limit", "the host refuses a stream past STREAMS while every slot holds a kept inbox");
  for await (const m of held[0]) assert.equal(m.length, 1000); // (one kept inbox read through: its slot is free)
  const again = w.client.open("chat", { i: "again" });
  await w.run(4);
  assert.equal((await again).type, "chat");
});

test("kept inboxes count toward STREAMS on the client too: STREAMS streams the host ended done, unread, leave no room for another open", { timeout: 10_000 }, async () => {
  const w = pair(), t0 = w.clock.now();
  w.server.handle("chat", async (st) => { const s = st.send(text("kept")); await s; st.close("done"); }, OPEN);
  const mine = [];
  for (let i = 0; i < STREAMS; i++) { const p = w.client.open("chat", { i }); await w.run(4); mine.push(await p); await w.run(4); }
  assert.ok(w.clock.now() - t0 < KEEP_MS, "all of it inside KEEP_MS");
  const over = code(() => w.client.open("chat", { i: "over" }));
  const toServer = w.toServer.length;
  await w.run(4);
  assert.equal(await over, "limit", "refused");
  assert.equal(toServer, 0, "at the client: no open frame was sent");
  for await (const m of mine[0]) assert.equal(read(m), "kept");
  const again = w.client.open("chat", { i: "again" });
  await w.run(4);
  assert.equal((await again).type, "chat");
});

test("no leak from a handler that never reads: it returns, the client sends 2x100 kB then done, past STREAMS times: every open is still admitted", async () => {
  const w = pair(), t0 = w.clock.now();
  let ran = 0;
  w.server.handle("chat", async () => { ran++; }, OPEN); // (returns at once, reading nothing)
  const cycles = STREAMS + 4;
  for (let i = 0; i < cycles; i++) {
    const p = w.client.open("chat", { i });
    await w.run(3);
    const st = await p; // (a leaked kept inbox would count toward STREAMS, and an open past it would be refused)
    const sent = [st.send(bytes(100_000, 1)), st.send(bytes(100_000, 2))];
    await w.run(3);
    await Promise.all(sent);
    st.close("done");
    await w.run(3);
  }
  assert.equal(ran, cycles);
  assert.ok(w.clock.now() - t0 < KEEP_MS, "inside KEEP_MS: no timer freed them");
});

/** A client stream the host ended "done" after sending `msgs`, nothing read yet. */
async function keptStream(msgs) {
  const w = pair();
  w.server.handle("chat", async (st) => { await Promise.all(msgs.map((m) => st.send(text(m)))); st.close("done"); }, OPEN);
  const p = w.client.open("chat", {});
  await w.run(4);
  const st = await p;
  await w.run(4);
  return { w, st };
}

test("a reader letting go (break) releases what a done kept: a later read gets nothing", async () => {
  const { st } = await keptStream(["one", "two", "three"]);
  for await (const m of st) { assert.equal(read(m), "one"); break; }
  const rest = [];
  for await (const m of st) rest.push(read(m));
  assert.deepEqual(rest, []);
  assert.deepEqual(await st.closed, { reason: "done" }, "the end is still the peer's done");
});

test("KEEP_MS bounds what a done kept: read inside the bound, it's all there; past it, it's gone, and the read says so (limit, expired), once", async () => {
  {
    const { w, st } = await keptStream(["one", "two"]);
    w.clock.advance(KEEP_MS - 1000);
    const got = [];
    for await (const m of st) got.push(read(m));
    assert.deepEqual(got, ["one", "two"]);
  }
  {
    const { w, st } = await keptStream(["one", "two"]);
    w.clock.advance(KEEP_MS + 1000);
    const it = st[Symbol.asyncIterator]();
    await assert.rejects(it.next(), (e) => e.code === "limit" && /expired/.test(e.message), "the loss is seen, never a clean end");
    assert.deepEqual(await it.next(), { value: undefined, done: true }, "once: then the end");
  }
});

test("a host handler slower than KEEP_MS: what the client's done kept is gone when it reads, and its read rejects (limit, expired)", async () => {
  const w = pair();
  let reading;
  w.server.handle("chat", (st) => new Promise((resolve) => { reading = async () => { const got = []; try { for await (const m of st) got.push(read(m)); return { got }; } catch (e) { return { got, code: e.code }; } finally { resolve(); } }; }), OPEN);
  const p = w.client.open("chat", {});
  await w.run(4);
  const st = await p;
  const sent = ["one", "two"].map((m) => st.send(text(m)));
  await w.run(4);
  await Promise.all(sent);
  st.close("done");
  await w.run(4);
  w.clock.advance(KEEP_MS + 1000); // (the handler is still busy elsewhere)
  assert.deepEqual(await reading(), { got: [], code: "limit" });
});

test("a close's detail reaches the peer's closed result; a detail with a lone surrogate (a byte cut through an emoji) is sent well-formed, never left unsent", async () => {
  for (const [detail, expect] of [["1013 slow", "1013 slow"], ["a".repeat(3) + "\ud83d", "aaa�"]]) {
    const w = pair();
    w.server.handle("kernel", async (st) => { st.close("error", detail); }, OPEN);
    const p = w.client.open("kernel", {});
    await w.run();
    const st = await p;
    await w.run();
    assert.deepEqual(await st.closed, { reason: "error", detail: expect });
  }
});

test("legitimate traffic never reaches the session cap: 16 kernel streams each holding one 4 MB message, or INITIAL empties each, to a handler that doesn't read (#286)", async () => {
  for (const kind of ["big", "empties"]) {
    const w = pair();
    w.server.handle("kernel", async () => {}, OPEN);
    const opened = [];
    for (let i = 0; i < STREAMS; i++) opened.push(w.client.open("kernel", {}));
    await w.run();
    const sts = await Promise.all(opened);
    if (kind === "big") for (const st of sts) st.send(new Uint8Array(CAPS.kernel));
    else for (const st of sts) for (let k = 0; k < 64; k++) st.send(new Uint8Array(0));
    await w.run(400);
    assert.equal(w.server.state, "open", `${kind}: the session holds ${w.server.inboxBytes} bytes`);
    assert.ok(w.server.inboxBytes <= INBOX_BYTES);
    // (every message held, none dropped: the exact count)
    assert.equal(w.server.inboxBytes, kind === "big" ? STREAMS * (CAPS.kernel + 4) : STREAMS * 64 * 4);
    w.client.close(); w.server.close();
  }
});

test("the session's count drops back when a message is taken, and to 0 when a stream ends unread (cancel) (#286)", async () => {
  const w = pair();
  let it = null;
  w.server.handle("chat", async (st) => { it = st[Symbol.asyncIterator](); await new Promise(() => {}); }, OPEN);
  const p = w.client.open("chat", {});
  await w.run();
  const st = await p;
  for (let i = 0; i < 3; i++) st.send(new Uint8Array(1000).fill(i));
  await w.run();
  const before = w.server.inboxBytes;
  assert.equal(before, 3 * (1000 + 4));
  await it.next();
  assert.equal(w.server.inboxBytes, 2 * (1000 + 4), "a take releases its bytes");
  st.close("cancel");
  await w.run();
  assert.equal(w.server.inboxBytes, 0, "a non-keep end releases the rest");
});

test("packedQueue: take-one-push-one at steady state keeps its allocation bounded; empty, it shrinks back (#286)", async () => {
  const { packedQueue } = await import("../lib/fleet/channel/streams.mjs");
  const q = packedQueue();
  for (let i = 0; i < 1000; i++) q.push(new Uint8Array(1));
  const t0 = Date.now();
  for (let i = 0; i < 300_000; i++) { q.shift(); q.push(new Uint8Array(1)); }
  assert.ok(q.allocated() < 256 * 1024, `allocated ${q.allocated()} bytes at steady state`);
  assert.ok(Date.now() - t0 < 5000, "linear, not quadratic");
  while (q.length) q.shift();
  assert.ok(q.allocated() <= 64 * 4, `allocated ${q.allocated()} bytes once empty`);
  // (a large backlog at steady state compacts once per half-array taken, never per push)
  const big = packedQueue();
  for (let i = 0; i < 131_072; i++) big.push(new Uint8Array(1));
  const c0 = big.compactions;
  for (let i = 0; i < 256; i++) { big.shift(); big.push(new Uint8Array(1)); }
  assert.ok(big.compactions - c0 <= 1, `${big.compactions - c0} compactions in 256 take-one-push-one steps`);
});

test("packedQueue's growth with fewer than half taken (push 64, take 10, push 60, take all): every message comes back in order (#286)", async () => {
  const { packedQueue } = await import("../lib/fleet/channel/streams.mjs");
  const q = packedQueue(), ref = [];
  const msg = (i) => new Uint8Array([i & 255, i >> 8, 7]).subarray(0, 1 + (i % 3));
  let i = 0;
  for (; i < 64; i++) { q.push(msg(i)); ref.push(msg(i)); }
  for (let k = 0; k < 10; k++) assert.deepEqual(q.shift(), ref.shift());
  for (; i < 124; i++) { q.push(msg(i)); ref.push(msg(i)); } // (the lengths array is full with 10 taken: it grows)
  let wrong = 0;
  while (ref.length) { const a = q.shift(), b = ref.shift(); if (a.length !== b.length || a.some((v, j) => v !== b[j])) wrong++; }
  assert.equal(wrong, 0);
  assert.equal(q.length, 0);
});

test("packedQueue: a one-message backlog that refills never allocates a whole block per refill; a consumed large message isn't held by an empty one behind it (#286)", async () => {
  const { packedQueue, BLOCK } = await import("../lib/fleet/channel/streams.mjs");
  const q = packedQueue();
  let peak = 0;
  for (let i = 0; i < 10_000; i++) { q.push(new Uint8Array([i & 255])); peak = Math.max(peak, q.allocated()); q.shift(); }
  assert.ok(peak < 1024, `peak allocation ${peak} bytes for a one-message backlog`);
  const q2 = packedQueue();
  q2.push(new Uint8Array(4 * 1024 * 1024));
  q2.push(new Uint8Array(0));
  assert.equal(q2.shift().length, 4 * 1024 * 1024);
  assert.ok(q2.allocated() < BLOCK, `allocated ${q2.allocated()} bytes with only an empty message left`);
  assert.equal(q2.memory(), 4);
  assert.equal(q2.shift().length, 0);
});

// ---- the host's keepalive (keepaliveMs): an encrypted ctl ping under a proxy's idle cut (RunPod's, about 100 s)

/** A pair under a proxy that cuts the transport when nothing has passed either way for cutMs. */
function proxied({ keepaliveMs, cutMs = 100_000 }) {
  const clock = manualClock();
  const client = streams({ role: "client", clock });
  const server = streams({ role: "server", clock, keepaliveMs });
  const c = handshake();
  const w = { clock, client, server, toServer: [], toClient: [], last: clock.now(), cuts: 0, framesToClient: 0 };
  w.cl = client.attach({ cipher: c.app, sink: sink(w.toServer) });
  w.sl = server.attach({ cipher: c.broker, sink: sink(w.toClient) });
  w.step = async (ms) => {
    clock.advance(ms);
    const a = w.toServer.splice(0), b = w.toClient.splice(0);
    if (a.length || b.length) w.last = clock.now();
    w.framesToClient += b.length;
    if (!w.cuts && clock.now() - w.last >= cutMs) { w.cuts++; w.cl.lost("idle cut"); w.sl.lost("idle cut"); return; }
    if (w.cuts) return;
    for (const ct of a) w.sl.deliver(ct);
    for (const ct of b) w.cl.deliver(ct);
    await settle(3);
  };
  return w;
}

test("the host keepalive: one encrypted ctl ping every keepaliveMs while idle, none when off; no stream data, no credit", async () => {
  const left = [];
  for (const [keepaliveMs, want] of [[30_000, 10], [0, 0]]) {
    const w = proxied({ keepaliveMs, cutMs: Infinity });
    for (let i = 0; i < 20; i++) await w.step(60); // (the link's first pings, both ways)
    const before = w.framesToClient;
    for (let i = 0; i < 300; i++) await w.step(1000);
    assert.equal(w.framesToClient - before, want, `keepaliveMs ${keepaliveMs}`);
    assert.equal(w.client.state, "open");
    w.server.close(); w.client.close();
    left.push(w.clock.pending);
  }
  // (the keepalive timer ends with its session: after close the clock holds only what it holds with the keepalive off)
  assert.equal(left[0], left[1], `timers left after close: ${left}`);
});

test("the keepalive waits for the link's sync (no ping before the peer's first frame); keepaliveMs must be 0 or a positive integer", async () => {
  const clock = manualClock();
  const server = streams({ role: "server", clock, keepaliveMs: 1000 });
  const c = handshake();
  const out = [];
  server.attach({ cipher: c.broker, sink: sink(out) });
  const first = out.length; // (the attach's own ping)
  clock.advance(10_000);
  assert.equal(out.length, first, "no keepalive before the peer's first frame");
  server.close();
  for (const bad of [-1, 1.5, "30000", NaN, 2 ** 31]) assert.throws(() => streams({ role: "server", keepaliveMs: bad }), /keepaliveMs/);
  assert.doesNotThrow(() => streams({ role: "server", keepaliveMs: 2 ** 31 - 1 }).close());
});

test("the keepalive timer: none for a session never attached; none left when a keepalive write itself ends the session", async () => {
  const clock = manualClock();
  const idle = streams({ role: "server", clock, keepaliveMs: 30_000 });
  assert.equal(clock.pending, 0, "built, never attached: no timer");
  idle.close();
  // (a sink that ends the session from inside a write, armed after the link is up)
  const clock2 = manualClock();
  const client = streams({ role: "client", clock: clock2 });
  const server = streams({ role: "server", clock: clock2, keepaliveMs: 30_000 });
  const c = handshake();
  const toServer = [], toClient = [];
  let armed = false;
  const closing = { ...sink(toClient), write(ct, cb) { toClient.push(ct); if (armed) { armed = false; server.close(); } cb(); return true; } };
  const cl = client.attach({ cipher: c.app, sink: sink(toServer) });
  const sl = server.attach({ cipher: c.broker, sink: closing });
  for (let i = 0; i < 5; i++) { clock2.advance(60); for (const x of toServer.splice(0)) sl.deliver(x); for (const x of toClient.splice(0)) cl.deliver(x); await settle(3); }
  armed = true;
  clock2.advance(30_000); // (the keepalive's write closes the session)
  assert.equal(server.state, "closed");
  clock2.advance(5_000); // (past the link's close grace)
  client.close();
  clock2.advance(5_000);
  assert.equal(clock2.pending, 0, `timers left: ${clock2.pending}`);
});

test("an idle session past 150 s under a proxy that cuts at 100 s: it stays up with the keepalive (and is cut without it)", async () => {
  for (const [keepaliveMs, cut] of [[30_000, 0], [0, 1]]) {
    const w = proxied({ keepaliveMs });
    w.server.handle("chat", async (st) => { for await (const m of st) await st.send(m); }, OPEN);
    const p = w.client.open("chat", {});
    for (let i = 0; i < 20; i++) await w.step(60);
    const st = await p;
    for (let i = 0; i < 300; i++) await w.step(1000); // (300 s with no stream traffic)
    assert.equal(w.cuts, cut, `keepaliveMs ${keepaliveMs}`);
    if (!cut) {
      const it = st[Symbol.asyncIterator]();
      const got = it.next();
      st.send(text("still here"));
      for (let i = 0; i < 20; i++) await w.step(60);
      assert.equal(read((await got).value), "still here");
      assert.equal(w.client.state, "open");
    }
    w.server.close(); w.client.close();
  }
});
