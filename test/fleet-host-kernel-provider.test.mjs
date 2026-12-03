// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404): the host's kernel provider (lib/fleet/host/
// kernel-provider.mjs) against a stand-in gateway child (test/helpers/fake-gateway-fd.mjs) under the real shell leader,
// and a fake stream.  Every signal goes through a killGroup that only passes the group of a leader this test spawned
// (the shared uid: never a sweep, never another process).
import nodeTest, { after } from "node:test";
// (the provider is POSIX only: a /bin/sh leader and process groups; on Windows every row is skipped, as the repo's
//  other process-group tests are)
const test = process.platform === "win32"
  ? (name, ...rest) => nodeTest(name, { skip: "POSIX process groups" }, () => {})
  : nodeTest;
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { tmpDir } from "./tmp-dirs.mjs";
import { kernelProvider, metaError, closeRecord, capBytes, FRAME, LOG_BYTES } from "../lib/fleet/host/kernel-provider.mjs";

const FAKE = fileURLToPath(new URL("./helpers/fake-gateway-fd.mjs", import.meta.url));
const enc = new TextEncoder(), dec = new TextDecoder();

function fakeStream() {
  const q = [], waiters = [];
  let done = false, closedRes;
  const s = {
    id: 7, sent: [], closes: [], closed: new Promise((r) => (closedRes = r)),
    push(m) { const b = typeof m === "string" ? enc.encode(m) : m; if (waiters.length) waiters.shift()({ value: b, done: false }); else q.push(b); },
    end() { done = true; closedRes(); while (waiters.length) waiters.shift()({ value: undefined, done: true }); },
    send(bytes) { s.sent.push(JSON.parse(dec.decode(bytes))); return Promise.resolve(); },
    close(reason, detail) { s.closes.push(detail === undefined ? [reason] : [reason, detail]); s.end(); },
    [Symbol.asyncIterator]() {
      return { next: () => q.length ? Promise.resolve({ value: q.shift(), done: false }) : done ? Promise.resolve({ value: undefined, done: true }) : new Promise((r) => waiters.push(r)) };
    },
  };
  return s;
}

/** A provider whose engine is the fake gateway (under the real shell leader); its signals only reach its leaders' groups. */
function setup(env = {}, extra = {}) {
  const pids = new Set(), signals = [], logs = [], kills = [];
  const p = kernelProvider({
    ...extra,
    cmd: [process.execPath, FAKE],
    log: (l) => logs.push(l),
    spawn: (cmd, args, opts) => { const c = spawn(cmd, args, { ...opts, env: { ...process.env, ...env } }); pids.add(c.pid); allPids.add(c.pid); return c; },
    killGroup: (pgid, sig) => {
      assert.ok(pids.has(pgid), `a signal for a group this test didn't start: ${pgid}`);
      signals.push(sig);
      kills.push([sig, Date.now()]);
      try { process.kill(-pgid, sig); } catch {}
    },
  })({});
  return { p, pids, signals, logs, kills };
}
const gone = (pid) => { try { process.kill(pid, 0); return false; } catch { return true; } };
// (every leader this file starts, killed and proved gone when the file ends: the provider's TERM and KILL are timers,
//  which die with the test process under --test-force-exit, and the leader traps TERM)
const allPids = new Set();
after(async () => {
  for (const pid of allPids) { try { process.kill(-pid, "SIGKILL"); } catch {} }
  for (const pid of allPids) await until(() => { try { process.kill(-pid, 0); return false; } catch { return true; } }, `group ${pid} gone`);
});
const until = async (f, what, ms = 10000) => { for (let t = 0; t < ms / 20; t++) { if (f()) return; await new Promise((r) => setTimeout(r, 20)); } throw new Error(`not within ${ms} ms: ${what}`); };

test("meta: at most {lang}, one of the four modes; anything else refused", () => {
  for (const ok of [undefined, null, {}, { lang: "sage" }, { lang: "matlab" }]) assert.equal(metaError(ok), null, JSON.stringify(ok));
  for (const bad of [[], "x", { lang: "r" }, { lang: "python", x: 1 }]) assert.ok(metaError(bad), JSON.stringify(bad));
  const { p } = setup();
  assert.equal(p.accept({ lang: "r" }), "forbidden");
  assert.equal(p.accept({ lang: "magma" }), true);
});

test("one message per line both ways; the child's close 1000 ends the stream done", async () => {
  const { p, logs } = setup();
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ echo: "2+3" }));
  s.push(JSON.stringify({ echo: { nested: [1, 2] } }));
  await until(() => s.sent.length === 2, "two echoes");
  assert.deepEqual(s.sent, [{ echoed: "2+3" }, { echoed: { nested: [1, 2] } }]);
  s.push(JSON.stringify({ bye: 1 }));
  await ran;
  assert.deepEqual(s.closes, [["done"]]);
  assert.ok(logs.some((l) => l.includes("fake gateway up")), "stdout to the host log");
});

test("the child's other closes, and an exit without a close line, are data: one exit message, then done (#283)", async () => {
  {
    const { p } = setup();
    const s = fakeStream();
    const ran = p.run(s, {});
    s.push(JSON.stringify({ fail: 1 }));
    await ran;
    assert.deepEqual(s.closes, [["done"]]); assert.deepEqual(s.sent.at(-1), { exit: { code: 1013, reason: "slow" } });
  }
  {
    const { p } = setup();
    const s = fakeStream();
    const ran = p.run(s, {});
    s.push(JSON.stringify({ die: 3 }));
    await ran;
    assert.deepEqual(s.closes, [["done"]]); assert.deepEqual(s.sent.at(-1), { exit: { code: 3, reason: "the kernel exited" } });
  }
});

test("refused in words: a message with a newline, and one over the frame bound", async () => {
  for (const [msg, why] of [['{"echo":\n1}', /no newline/], ["{" + " ".repeat(FRAME) + "}", /at most/]]) {
    const { p } = setup();
    const s = fakeStream();
    const ran = p.run(s, {});
    s.push(msg);
    await ran;
    assert.equal(s.closes[0][0], "error");
    assert.match(s.closes[0][1], why);
  }
});

test("the stream's end: input closed, then SIGTERM and SIGKILL to the child's group; nothing it started survives", async () => {
  const { p, signals } = setup({ FAKE_GW_IGNORE_END: "1", FAKE_GW_IGNORE_TERM: "1" });
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ spawn: 1 }));
  await until(() => s.sent.length === 1, "the grandchild's pid");
  const grandchild = s.sent[0].child;
  s.end(); // the page closed the stream
  await ran;
  assert.deepEqual(signals.slice(0, 2), ["SIGTERM", "SIGKILL"]);
  await until(() => { try { process.kill(grandchild, 0); return false; } catch { return true; } }, "the grandchild gone");
});

test("the child's output in the log is bounded, then one line that the rest was dropped", async () => {
  const { p, logs } = setup();
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ loud: LOG_BYTES }));
  s.push(JSON.stringify({ loud: LOG_BYTES }));
  s.push(JSON.stringify({ bye: 1 }));
  await ran;
  const text = logs.join("\n");
  assert.ok(text.length < LOG_BYTES + 4096, String(text.length));
  assert.equal(logs.filter((l) => l.includes("dropped")).length, 1);
});

test("a close line read while a reply waits for credit is the child's close, not 'exited'", async () => {
  const { p } = setup();
  const s = fakeStream();
  let release;
  const gate = new Promise((r) => (release = r));
  const plain = s.send;
  s.send = async (b) => { await gate; return plain(b); };
  const ran = p.run(s, {});
  s.push(JSON.stringify({ burst: 1, then_bye: 1 }));
  await new Promise((r) => setTimeout(r, 300)); // (the child has written both lines and exited)
  release();
  await ran;
  assert.deepEqual(s.closes, [["done"]]);
  assert.deepEqual(s.sent, [{ n: 0 }]);
});

test("fd 3 is read at the stream's pace: one send in flight, never ahead of credit", async () => {
  const { p } = setup();
  const s = fakeStream();
  let inflight = 0, most = 0;
  const plain = s.send;
  s.send = async (b) => { inflight++; most = Math.max(most, inflight); await new Promise((r) => setTimeout(r, 5)); inflight--; return plain(b); };
  const ran = p.run(s, {});
  s.push(JSON.stringify({ burst: 200 }));
  await until(() => s.sent.length === 200, "200 messages");
  assert.equal(most, 1);
  assert.deepEqual(s.sent.map((m) => m.n), Array.from({ length: 200 }, (_, k) => k));
  s.push(JSON.stringify({ bye: 1 }));
  await ran;
});

test("a line from the child over the frame bound is never forwarded: the stream closes in words", async () => {
  const { p } = setup();
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ big: FRAME + 10 }));
  await ran;
  assert.deepEqual(s.sent, []);
  assert.equal(s.closes[0][0], "error");
  assert.match(s.closes[0][1], /over the frame bound/);
});

test("kernel_env: the child's environment is this process's with host.json's kernel_env over it (SAGEBRUSH_ENGINE=native and the addon's pin reach the engine)", async () => {
  let seen = null;
  const p = kernelProvider({ cmd: ["engine"], env: { SAGEBRUSH_ENGINE: "native", SAGEBRUSH_ADDON: "/opt/a.node" },
    spawn: (cmd, args, opts) => { seen = opts; throw new Error("not started in this row"); } });
  const closes = [];
  await p({}).run({ id: 1, close: (r, d) => closes.push([r, d]), [Symbol.asyncIterator]: async function* () {} }, {});
  assert.equal(seen.env.SAGEBRUSH_ENGINE, "native");
  assert.equal(seen.env.SAGEBRUSH_ADDON, "/opt/a.node");
  assert.equal(seen.env.PATH, process.env.PATH, "the rest inherited");
  assert.equal(closes[0][0], "error");
  let plain = null;
  await kernelProvider({ cmd: ["engine"], spawn: (c, a, o) => { plain = o; throw new Error("x"); } })({}).run({ id: 2, close: () => {}, [Symbol.asyncIterator]: async function* () {} }, {});
  assert.equal(plain.env, undefined, "no kernel_env: the environment is inherited as is");
});

test("a big reply and the close line, then exit 0, while credit comes back after 2 s: the whole reply, then done", async () => {
  const { p } = setup();
  const s = fakeStream();
  let release;
  const gate = new Promise((r) => (release = r));
  const plain = s.send;
  s.send = async (b) => { await gate; return plain(b); };
  const ran = p.run(s, {});
  s.push(JSON.stringify({ reply_then_bye: 263000 }));
  setTimeout(release, 2100);
  await ran;
  assert.equal(s.sent.length, 1);
  assert.equal(s.sent[0].reply.length, 263000);
  assert.deepEqual(s.closes, [["done"]]);
});

test("a close record over the frame bound (its newline in a later chunk) is refused in words, not taken", async () => {
  const { p } = setup();
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ bigclose: FRAME + 10 }));
  await ran;
  assert.equal(s.closes[0][0], "error");
  assert.match(s.closes[0][1], /over the frame bound/);
});

test("a close record is one at any length and in any JSON spelling: a 4,097-byte close 1000, an escaped key, padding", async () => {
  assert.deepEqual(closeRecord(JSON.stringify({ close: 1000, reason: "r".repeat(5000) })), { close: 1000, reason: "r".repeat(5000) });
  assert.deepEqual(closeRecord('{"\\u0063lose":1000}'), { close: 1000 });
  assert.deepEqual(closeRecord('  {"close" : 1000 , "reason":"x"}  '), { close: 1000, reason: "x" });
  assert.equal(closeRecord('{"reply":"close"}'), null);
  // (end to end: a 4,097-byte close-1000 record from an engine that stays up: no reply forwarded, the stream done)
  const { p } = setup();
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ bigclose: 4097 }));
  await ran;
  assert.equal(s.sent.length, 0, "the close record isn't a reply");
  assert.deepEqual(s.closes, [["done"]]);
});

test("the log cap counts bytes, not characters: multibyte output past it gives one notice", async () => {
  const { p, logs } = setup();
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ utf8: LOG_BYTES / 4 + 1 })); // (2 bytes each, on stdout and stderr: LOG_BYTES + 4 bytes in all)
  await new Promise((r) => setTimeout(r, 300));
  s.push(JSON.stringify({ bye: 1 }));
  await ran;
  const bytes = logs.filter((l) => !l.includes("dropped")).reduce((n, l) => n + Buffer.byteLength(l.replace(/^kernel [^)]*\) (stdout|stderr): /, "")), 0);
  assert.ok(bytes <= LOG_BYTES, String(bytes));
  assert.equal(logs.filter((l) => l.includes("dropped")).length, 1);
});

test("after the engine exits on its own, what it left in its group gets the same end: SIGTERM at 2 s, SIGKILL at 4 s, by killpg", async () => {
  const t = setup();
  const s = fakeStream();
  const ran = t.p.run(s, {});
  s.push(JSON.stringify({ spawn: 1 }));
  await until(() => s.sent.length === 1, "the subprocess's pid");
  const sub = s.sent[0].child;
  s.push(JSON.stringify({ die: 0 }));
  await ran;
  assert.deepEqual(s.closes, [["done"]]); assert.deepEqual(s.sent.at(-1), { exit: { code: 0, reason: "the kernel exited" } });
  await until(() => t.signals.includes("SIGKILL"), "the group's SIGKILL", 6000);
  assert.deepEqual(t.signals, ["SIGTERM", "SIGKILL"]);
  await until(() => gone(sub), "the subprocess gone");
});

test("grace: a member that ignores SIGTERM gets the group's SIGKILL 4 s after the end, not sooner", async () => {
  const t = setup({ FAKE_GW_IGNORE_END: "1" });
  const s = fakeStream();
  const ran = t.p.run(s, {});
  s.push(JSON.stringify({ spawn_stubborn: 1 }));
  await until(() => s.sent.length === 1, "the stubborn member's pid");
  const member = s.sent[0].child;
  s.push(JSON.stringify({ exit_on_term: 1 }));
  await until(() => s.sent.length === 2, "exit_on_term set");
  const t0 = Date.now();
  s.end(); // the stream's end: the engine exits at the group's SIGTERM, 2 s in; the member doesn't
  await ran;
  await until(() => gone(member), "the member gone", 8000);
  const k = t.kills.find(([sig]) => sig === "SIGKILL");
  assert.ok(k && k[1] - t0 >= 3900, `SIGKILL ${k && k[1] - t0} ms after the end`);
});

test("a subprocess forked after the SIGTERM dies with the group's SIGKILL (the leader holds the group, one killpg)", async () => {
  const { readFileSync } = await import("node:fs");
  const file = tmpDir("sb-kp-") + "/fork.pid";
  const t = setup({ FAKE_GW_IGNORE_END: "1", FAKE_GW_FORK_ON_TERM: "1", FAKE_GW_FORK_FILE: file });
  const s = fakeStream();
  const ran = t.p.run(s, {});
  s.push(JSON.stringify({ echo: 1 }));
  await until(() => s.sent.length === 1, "up");
  s.end();
  await ran;
  await until(() => t.signals.includes("SIGKILL"), "the group's SIGKILL", 6000);
  let late = 0;
  try { late = Number(readFileSync(file, "utf8")); } catch (e) { throw new Error(`no fork file; log: ${t.logs.join(" | ").slice(0, 600)}; signals ${t.signals}`); }
  assert.ok(late > 1, "the fake forked after the SIGTERM");
  await until(() => gone(late), "the late fork gone");
});

test("fd 3 that doesn't drain: the next message waits for room, and the stream's end still brings SIGTERM and SIGKILL", async () => {
  const writes = [], signals = [];
  const { PassThrough } = await import("node:stream");
  const { EventEmitter } = await import("node:events");
  const io = new PassThrough(), status = new PassThrough();
  io.write = (b) => { writes.push(Buffer.from(b).toString()); return false; };
  const child = Object.assign(new EventEmitter(), { pid: 424242, stdio: [null, null, null, io, status], stdout: null, stderr: null });
  const p = kernelProvider({ cmd: ["x"], spawn: () => child, killGroup: (g, sig) => signals.push([g, sig]) })({});
  const s = fakeStream();
  p.run(s, {});
  s.push('{"a":1}');
  s.push('{"a":2}');
  s.push('{"a":3}');
  await new Promise((r) => setTimeout(r, 200));
  assert.deepEqual(writes, ['{"a":1}\n']);
  io.emit("drain");
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(writes, ['{"a":1}\n', '{"a":2}\n']);
  s.end(); // the page goes away while fd 3 is still full
  await until(() => signals.length === 2, "SIGTERM and SIGKILL", 6000);
  assert.deepEqual(signals, [[424242, "SIGTERM"], [424242, "SIGKILL"]]);
  status.write("exit 143\n");
  io.emit("end");
});

test("a missing kernel command: the stream closes in words and the handler settles", async () => {
  const t = setup();
  const p = kernelProvider({ cmd: ["/nonexistent/sagebrush-kernel"], spawn: (c, a, o) => { const k = spawn(c, a, o); t.pids.add(k.pid); allPids.add(k.pid); return k; },
    killGroup: (g, sig) => { assert.ok(t.pids.has(g)); try { process.kill(-g, sig); } catch {} } })({});
  const s = fakeStream();
  const ran = p.run(s, {});
  const r = await Promise.race([ran.then(() => "settled"), new Promise((r) => setTimeout(() => r("pending"), 8000))]);
  assert.equal(r, "settled");
  assert.deepEqual(s.closes, [["done"]]); assert.deepEqual(s.sent.at(-1), { exit: { code: 127, reason: "the kernel exited" } });
});

test("exit statuses are reported as given: 200 is 200, not a signal", async () => {
  const { p } = setup();
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ die: 200 }));
  await ran;
  assert.deepEqual(s.closes, [["done"]]); assert.deepEqual(s.sent.at(-1), { exit: { code: 200, reason: "the kernel exited" } });
});

test("a leader that's gone (unexpectedly) is never signalled again: its group id isn't held any more", async () => {
  const signals = [];
  const { PassThrough } = await import("node:stream");
  const { EventEmitter } = await import("node:events");
  const io = new PassThrough(), status = new PassThrough();
  const leader = Object.assign(new EventEmitter(), { pid: 515151, stdio: [null, null, null, io, status], stdout: null, stderr: null });
  const p = kernelProvider({ cmd: ["x"], spawn: () => leader, killGroup: (g, sig) => signals.push([g, sig]) })({});
  const s = fakeStream();
  const ran = p.run(s, {});
  await new Promise((r) => setTimeout(r, 50));
  leader.emit("exit", null, "SIGKILL"); // (killed by someone else)
  io.emit("end");
  s.end();
  await ran;
  await new Promise((r) => setTimeout(r, 4500));
  assert.deepEqual(signals, []);
});

test("the log cap holds at a UTF-8 boundary: never a byte past it, never a partial character", async () => {
  const { p, logs } = setup();
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ ascii_then_e: LOG_BYTES - 1 })); // (65,535 ASCII bytes, then a 2-byte character)
  await new Promise((r) => setTimeout(r, 300));
  s.push(JSON.stringify({ bye: 1 }));
  await ran;
  const payload = logs.filter((l) => !l.includes("dropped")).map((l) => l.replace(/^kernel [^)]*\) (stdout|stderr): /, ""));
  const bytes = payload.reduce((n, l) => n + Buffer.byteLength(l), 0);
  assert.ok(bytes <= LOG_BYTES, String(bytes));
  assert.ok(!payload.join("").includes("\ufffd"), "no partial character");
  assert.equal(logs.filter((l) => l.includes("dropped")).length, 1);
});

test("page input after the child's close line, while the reply waits for credit, is dropped: the reply is delivered, then done", async () => {
  const { p } = setup();
  const s = fakeStream();
  let release;
  const gate = new Promise((r) => (release = r));
  const plain = s.send;
  s.send = async (b) => { await gate; return plain(b); };
  const ran = p.run(s, {});
  s.push(JSON.stringify({ reply_then_bye: 263000 }));
  await new Promise((r) => setTimeout(r, 300)); // (the reply and the close line are in; the child has exited)
  s.push(JSON.stringify({ echo: "late" })); // (the page sends more before credit returns)
  setTimeout(release, 500);
  await ran;
  assert.equal(s.sent.length, 1);
  assert.equal(s.sent[0].reply.length, 263000);
  assert.deepEqual(s.closes, [["done"]]);
});

test("the log cap holds when a UTF-8 character splits across chunks: never a byte past it", async () => {
  const logs = [];
  const { PassThrough } = await import("node:stream");
  const { EventEmitter } = await import("node:events");
  const io = new PassThrough(), status = new PassThrough(), out = new PassThrough();
  const leader = Object.assign(new EventEmitter(), { pid: 616161, stdio: [null, null, null, io, status], stdout: out, stderr: null });
  const p = kernelProvider({ cmd: ["x"], spawn: () => leader, killGroup: () => {}, log: (l) => logs.push(l) })({});
  const s = fakeStream();
  const ran = p.run(s, {});
  out.write(Buffer.concat([Buffer.alloc(LOG_BYTES - 1, 0x61), Buffer.from([0xc3])])); // (65,535 ASCII, then é's first byte)
  out.write(Buffer.from([0xa9, 0x62]));                                            // (é's second byte, then more)
  await new Promise((r) => setTimeout(r, 50));
  status.write("exit 0\n");
  io.end();
  leader.emit("exit", 0, null);
  await ran;
  const payload = logs.filter((l) => !l.includes("dropped")).map((l) => l.replace(/^kernel [^)]*\) (stdout|stderr): /, ""));
  const bytes = payload.reduce((n, l) => n + Buffer.byteLength(l), 0);
  assert.ok(bytes <= LOG_BYTES, String(bytes));
  assert.ok(!payload.join("").includes("\ufffd"));
  assert.equal(logs.filter((l) => l.includes("dropped")).length, 1);
});

test("invalid UTF-8 can't inflate the log: 64 KiB of 0xff logs at most 64 KiB (U+FFFD counted as written), one notice", async () => {
  const logs = [];
  const { PassThrough } = await import("node:stream");
  const { EventEmitter } = await import("node:events");
  const io = new PassThrough(), status = new PassThrough(), out = new PassThrough();
  const leader = Object.assign(new EventEmitter(), { pid: 717171, stdio: [null, null, null, io, status], stdout: out, stderr: null });
  const p = kernelProvider({ cmd: ["x"], spawn: () => leader, killGroup: () => {}, log: (l) => logs.push(l) })({});
  const s = fakeStream();
  const ran = p.run(s, {});
  out.write(Buffer.alloc(LOG_BYTES, 0xff));
  await new Promise((r) => setTimeout(r, 50));
  status.write("exit 0\n");
  io.end();
  leader.emit("exit", 0, null);
  await ran;
  const payload = logs.filter((l) => !l.includes("dropped")).map((l) => l.replace(/^kernel [^)]*\) (stdout|stderr): /, ""));
  const bytes = payload.reduce((n, l) => n + Buffer.byteLength(l), 0);
  assert.ok(bytes <= LOG_BYTES, String(bytes));
  assert.equal(logs.filter((l) => l.includes("dropped")).length, 1);
});

/** The provider behind the real streams layer (a client and a server over a handshake): sends `first` on a kernel
 * stream and returns what the page read and its closed result. */
async function viaStreams(first) {
  const { streams } = await import("../lib/fleet/channel/streams.mjs");
  const { handshake, manualClock, settle, sink } = await import("./fleet-channel-harness.mjs");
  const clock = manualClock();
  const client = streams({ role: "client", clock }), server = streams({ role: "server", clock });
  const toServer = [], toClient = [];
  const c = handshake();
  const cl = client.attach({ cipher: c.app, sink: sink(toServer) });
  const sl = server.attach({ cipher: c.broker, sink: sink(toClient) });
  const { p } = setup();
  server.handle("kernel", (st, meta) => p.run(st, meta), { accept: () => true });
  let stop = false;
  const pump = (async () => {
    while (!stop) {
      clock.advance(60);
      for (const ct of toServer.splice(0)) sl.deliver(ct);
      for (const ct of toClient.splice(0)) cl.deliver(ct);
      await settle(3);
      await new Promise((r) => setTimeout(r, 10));
    }
  })();
  const st = await client.open("kernel", {});
  const got = [];
  const reading = (async () => { for await (const m of st) got.push(JSON.parse(new TextDecoder().decode(m))); })();
  await st.send(new TextEncoder().encode(JSON.stringify(first)));
  const closed = await Promise.race([st.closed, new Promise((r) => setTimeout(() => r({ reason: "timeout" }), 15000))]);
  await reading.catch(() => {});
  stop = true;
  await pump;
  return { got, closed };
}

test("behind the real streams layer, every reply before the child's close reaches the page, then done", async () => {
  const { got, closed } = await viaStreams({ burst: 5, then_bye: 1 });
  assert.deepEqual(closed, { reason: "done" });
  assert.deepEqual(got.map((m) => m.n), [0, 1, 2, 3, 4]);
});

test("behind the real streams layer, the child's error close and its exit status reach the page as its last message, then done (#283)", async () => {
  { const r = await viaStreams({ fail: 1 }); assert.deepEqual(r.closed, { reason: "done" }); assert.deepEqual(r.got.at(-1), { exit: { code: 1013, reason: "slow" } }); }
  // (#283's case: replies, then an error close in the same write; every reply is read, then the exit, then done)
  { const r = await viaStreams({ burst: 3, then_fail: 1 }); assert.deepEqual(r.got, [{ n: 0 }, { n: 1 }, { n: 2 }, { exit: { code: 1013, reason: "slow" } }]); assert.deepEqual(r.closed, { reason: "done" }); }
  { const r = await viaStreams({ die: 127 }); assert.deepEqual(r.closed, { reason: "done" }); assert.deepEqual(r.got.at(-1), { exit: { code: 127, reason: "the kernel exited" } }); }

});

test("a close detail is at most 120 bytes of UTF-8, cut on a code point and well-formed (61 é, emoji, a lone surrogate)", async () => {
  const B = (x) => Buffer.byteLength(x);
  for (const [s, want] of [["é".repeat(61), "é".repeat(60)], ["😀".repeat(40), "😀".repeat(30)], ["a".repeat(119) + "😀", "a".repeat(119)],
                           ["x\uD83D".repeat(50), "x\uFFFD".repeat(30)], ["short", "short"]]) {
    const c = capBytes(s);
    assert.equal(c, want);
    assert.ok(B(c) <= 120 && c.isWellFormed());
  }
  // the child's close with an emoji reason: an error whose detail is well-formed and at most 120 bytes, at the provider
  // and through the real streams layer to the page
  const raw_line = JSON.stringify({ close: 4000, reason: "😀".repeat(40) });
  const want = "😀".repeat(30);
  {
    const { p } = setup();
    const s = fakeStream();
    const ran = p.run(s, {});
    s.push(JSON.stringify({ raw_line, then_exit: 1 }));
    await ran;
    assert.deepEqual(s.closes, [["done"]]);
    assert.deepEqual(s.sent.at(-1), { exit: { code: 4000, reason: want } });
    assert.ok(B(want) <= 120 && want.isWellFormed());
  }
  assert.deepEqual((await viaStreams({ raw_line, then_exit: 1 })).got.at(-1), { exit: { code: 4000, reason: want } });
});

test("a close record whose code isn't an integer: the exit message's code is 255 (Codex, 8ca4c870)", async () => {
  for (const raw_line of ['{"close":1013.5,"reason":"slow"}', '{"close":1e309,"reason":"slow"}', '{"close":-0.5}']) {
    const { p } = setup();
    const s = fakeStream();
    const ran = p.run(s, {});
    s.push(JSON.stringify({ raw_line, then_exit: 1 }));
    await ran;
    assert.deepEqual(s.closes, [["done"]], raw_line);
    assert.deepEqual(s.sent.at(-1), { exit: { code: 255, reason: raw_line.includes("slow") ? "slow" : "" } }, raw_line);
  }
});

async function tempBin(name, body) {
  const { writeFileSync, chmodSync } = await import("node:fs");
  const dir = tmpDir("sb-kp-bin-");
  writeFileSync(dir + "/" + name, body);
  chmodSync(dir + "/" + name, 0o755);
  return dir;
}

test("no kernel_cmd and no sagebrush on PATH: the stream is refused in words, nothing started", async () => {
  let spawned = false;
  const p = kernelProvider({ env: { PATH: "/nonexistent-dir" }, spawn: () => { spawned = true; throw new Error("x"); }, killGroup: () => {} })({});
  const s = fakeStream();
  await p.run(s, {});
  assert.equal(spawned, false);
  assert.deepEqual(s.closes, [["error", "no kernel command: set kernel_cmd in host.json (no sagebrush on PATH)"]]);
});

test("no kernel_cmd: the sagebrush on PATH is run directly, with fd 3", async () => {
  const dir = await tempBin("sagebrush", `#!/bin/sh\nexec "${process.execPath}" "${FAKE}" "$@"\n`);
  const pids = new Set();
  const p = kernelProvider({ env: { PATH: dir + ":/usr/bin:/bin" },
    spawn: (c, a, o) => { const k = spawn(c, a, o); pids.add(k.pid); allPids.add(k.pid); return k; },
    killGroup: (g, sig) => { assert.ok(pids.has(g)); try { process.kill(-g, sig); } catch {} } })({});
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ echo: "via PATH" }));
  await until(() => s.sent.length === 1, "the echo");
  assert.deepEqual(s.sent, [{ echoed: "via PATH" }]);
  s.push(JSON.stringify({ bye: 1 }));
  await ran;
  assert.deepEqual(s.closes, [["done"]]);
});

test("an npx-shaped wrapper (the bin run in a child with only fds 0-2) can't serve: the gateway never gets fd 3", async () => {
  const dir = await tempBin("npxlike", `#!/bin/sh\nexec "${process.execPath}" -e 'const r=require("child_process").spawnSync(process.argv[1], process.argv.slice(2), {stdio:"inherit"}); process.exit(r.status ?? 1)' "${process.execPath}" "${FAKE}" "$@"\n`);
  const t = setup();
  const p = kernelProvider({ cmd: [dir + "/npxlike"], spawn: (c, a, o) => { const k = spawn(c, a, o); t.pids.add(k.pid); allPids.add(k.pid); return k; },
    killGroup: (g, sig) => { assert.ok(t.pids.has(g)); try { process.kill(-g, sig); } catch {} } })({});
  const s = fakeStream();
  const ran = p.run(s, {});
  await ran;
  assert.deepEqual(s.closes, [["done"]]);
  assert.equal(s.sent.length, 1, "nothing but the exit message");
  assert.equal(s.sent[0].exit.reason, "the kernel exited");
});

test("a close record is any JSON object with exactly close (and reason), in any key order and spacing; never forwarded", async () => {
  assert.deepEqual(closeRecord('{"close":1000}'), { close: 1000 });
  assert.deepEqual(closeRecord(' { "reason" : "bye", "close" : 1000 } '), { reason: "bye", close: 1000 });
  for (const no of ['{"close":"1000"}', '{"close":1000,"x":1}', '{"echoed":"close"}', '[1000]', '{"close":1000,"reason":5}']) assert.equal(closeRecord(no), null, no);
  const { p } = setup();
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ raw_line: ' { "reason": "bye",  "close": 1000 }', then_exit: 1 }));
  await ran;
  assert.deepEqual(s.sent, []);
  assert.deepEqual(s.closes, [["done"]]);
});

test("a character left incomplete at the end of the child's output is flushed to the log (U+FFFD), within the cap", async () => {
  const logs = [];
  const { PassThrough } = await import("node:stream");
  const { EventEmitter } = await import("node:events");
  const io = new PassThrough(), status = new PassThrough(), out = new PassThrough();
  const leader = Object.assign(new EventEmitter(), { pid: 818181, stdio: [null, null, null, io, status], stdout: out, stderr: null });
  const p = kernelProvider({ cmd: ["x"], spawn: () => leader, killGroup: () => {}, log: (l) => logs.push(l) })({});
  const s = fakeStream();
  const ran = p.run(s, {});
  out.write(Buffer.from([0x61, 0xc3]));
  out.end();
  await new Promise((r) => setTimeout(r, 50));
  status.write("exit 0\n");
  io.end();
  leader.emit("exit", 0, null);
  await ran;
  assert.ok(logs.join("").includes("a"), logs.join("|"));
  assert.ok(logs.join("").includes("\ufffd"), logs.join("|"));
});

test("backpressured writes for a long stream subscribe to the stream's close once, not once per write", async () => {
  const { PassThrough } = await import("node:stream");
  const { EventEmitter } = await import("node:events");
  const io = new PassThrough(), status = new PassThrough();
  let writes = 0;
  io.write = () => { writes++; setImmediate(() => io.emit("drain")); return false; };
  const leader = Object.assign(new EventEmitter(), { pid: 919191, stdio: [null, null, null, io, status], stdout: null, stderr: null });
  const p = kernelProvider({ cmd: ["x"], spawn: () => leader, killGroup: () => {} })({});
  const s = fakeStream();
  // (count the registrations on the stream's close promise: a race per write added one per write)
  let closedThens = 0;
  const realClosed = s.closed;
  s.closed = { then: (a, b) => { closedThens++; return realClosed.then(a, b); } };
  p.run(s, {});
  for (let i = 0; i < 2000; i++) s.push(JSON.stringify({ i }));
  await until(() => writes === 2000, "2000 writes", 20000);
  await new Promise((r) => setTimeout(r, 20));
  assert.ok(closedThens <= 2, `stream.closed subscribed ${closedThens} times`);
  assert.ok(io.listenerCount("drain") <= 1 && io.listenerCount("close") <= 2, `drain ${io.listenerCount("drain")} close ${io.listenerCount("close")}`);
  s.end();
  status.write("exit 0\n");
  io.emit("end");
  leader.emit("exit", 0, null);
});

test("no /bin/sleep or /usr/bin/sleep for the leader: refused in words, nothing spawned (never a PATH lookup)", async () => {
  let spawned = false;
  const p = kernelProvider({ cmd: ["x"], leaderSleep: () => null, spawn: () => { spawned = true; throw new Error("x"); }, killGroup: () => {} })({});
  const s = fakeStream();
  await p.run(s, {});
  assert.equal(spawned, false);
  assert.match(s.closes[0][1], /no \/bin\/sleep or \/usr\/bin\/sleep/);
});

test("kernel_env's PATH, even empty, is the PATH searched for the default command", async () => {
  const dir = await tempBin("sagebrush", "#!/bin/sh\nexit 0\n");
  const oldPath = process.env.PATH;
  process.env.PATH = dir + ":" + oldPath; // (the parent has one; kernel_env's empty PATH must still win)
  try {
    const p = kernelProvider({ env: { PATH: "" }, spawn: () => { throw new Error("must not spawn"); }, killGroup: () => {} })({});
    const s = fakeStream();
    await p.run(s, {});
    assert.deepEqual(s.closes, [["error", "no kernel command: set kernel_cmd in host.json (no sagebrush on PATH)"]]);
  } finally { process.env.PATH = oldPath; }
});

test("the exit message's code is always an integer: a leader killed by a signal reads 128 + its number", async () => {
  const t = setup();
  const s = fakeStream();
  const ran = t.p.run(s, {});
  s.push(JSON.stringify({ echo: 1 }));
  await until(() => s.sent.length === 1, "the first reply");
  for (const pid of t.pids) process.kill(-pid, "SIGKILL"); // (the whole group, the leader included, from outside)
  await ran;
  const last = s.sent.at(-1);
  assert.ok(last.exit && Number.isInteger(last.exit.code), JSON.stringify(last));
  assert.equal(last.exit.code, 137);
  assert.deepEqual(s.closes, [["done"]]);
});

test("a 1 GB file the kernel writes in kernel_workdir stays there: the stream carries only the run's reply (William, Dec 2: pod files never reach project storage)", async () => {
  const { statSync, readdirSync } = await import("node:fs");
  const workdir = tmpDir("sb-kp-work-");
  const t = setup({}, { workdir });
  const s = fakeStream();
  const run = t.p.run(s);
  s.push(JSON.stringify({ write_file: "weights.bin", bytes: 1024 ** 3 }));
  s.push(JSON.stringify({ bye: 1 }));
  await run;
  assert.equal(statSync(workdir + "/weights.bin").size, 1024 ** 3, "the file is on the host, in the kernel's working directory");
  assert.deepEqual(readdirSync(workdir), ["weights.bin"]);
  assert.deepEqual(s.sent, [{ wrote: 1024 ** 3 }], "the stream carried the reply and nothing of the file");
  assert.ok(JSON.stringify(s.sent).length < 100);
});
