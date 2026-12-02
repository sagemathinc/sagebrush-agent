// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404): the host's kernel provider (lib/fleet/host/
// kernel-provider.mjs) against a stand-in gateway child (test/helpers/fake-gateway-fd.mjs) and a fake stream.  Every
// signal goes through a killGroup that only passes the pid of a child this test spawned (the shared uid: never a
// sweep, never another process).
import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { kernelProvider, metaError, FRAME, LOG_BYTES } from "../lib/fleet/host/kernel-provider.mjs";

const FAKE = fileURLToPath(new URL("./helpers/fake-gateway-fd.mjs", import.meta.url));
const enc = new TextEncoder(), dec = new TextDecoder();

function fakeStream() {
  const q = [], waiters = [];
  let done = false;
  const s = {
    id: 7, sent: [], closes: [],
    push(m) { const b = typeof m === "string" ? enc.encode(m) : m; if (waiters.length) waiters.shift()({ value: b, done: false }); else q.push(b); },
    end() { done = true; while (waiters.length) waiters.shift()({ value: undefined, done: true }); },
    send(bytes) { s.sent.push(JSON.parse(dec.decode(bytes))); return Promise.resolve(); },
    close(reason, detail) { s.closes.push(detail === undefined ? [reason] : [reason, detail]); s.end(); },
    [Symbol.asyncIterator]() {
      return { next: () => q.length ? Promise.resolve({ value: q.shift(), done: false }) : done ? Promise.resolve({ value: undefined, done: true }) : new Promise((r) => waiters.push(r)) };
    },
  };
  return s;
}

/** A provider spawning the fake gateway; its signals only reach the children it spawned. */
function setup(env = {}, extra = {}) {
  const pids = new Set(), signals = [], logs = [], killed = [], kills = [];
  const allowed = new Set(); // (pids a fake gateway reported: its own subprocesses)
  const p = kernelProvider({
    ...extra,
    killPid: (pid, sig) => {
      assert.ok(allowed.has(pid) || pids.has(pid), `a kill for a pid this test didn't start: ${pid}`);
      killed.push(pid);
      kills.push([pid, sig, Date.now()]);
      try { process.kill(pid, sig); } catch {}
    },
    cmd: [process.execPath, FAKE],
    log: (l) => logs.push(l),
    spawn: (cmd, args, opts) => { const c = spawn(cmd, args, { ...opts, env: { ...process.env, ...env } }); pids.add(c.pid); return c; },
    killGroup: (pid, sig) => {
      assert.ok(pids.has(pid), `a signal for a pid this test didn't spawn: ${pid}`);
      signals.push(sig);
      try { process.kill(-pid, sig); } catch {}
    },
  })({});
  return { p, pids, signals, logs, killed, kills, allowed };
}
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

test("the child's other closes, and an exit without a close line, end the stream with an error", async () => {
  {
    const { p } = setup();
    const s = fakeStream();
    const ran = p.run(s, {});
    s.push(JSON.stringify({ fail: 1 }));
    await ran;
    assert.deepEqual(s.closes, [["error", "1013 slow"]]);
  }
  {
    const { p } = setup();
    const s = fakeStream();
    const ran = p.run(s, {});
    s.push(JSON.stringify({ die: 3 }));
    await ran;
    assert.deepEqual(s.closes, [["error", "the kernel exited (3)"]]);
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

test("after a child exits on its own, what it left in its group is killed by exact pid (never a group signal after the reap)", async () => {
  const t = setup();
  const s = fakeStream();
  const ran = t.p.run(s, {});
  s.push(JSON.stringify({ spawn: 1 }));
  await until(() => s.sent.length === 1, "the grandchild's pid");
  const grandchild = s.sent[0].child;
  t.allowed.add(grandchild);
  s.push(JSON.stringify({ die: 0 }));
  await ran;
  assert.deepEqual(s.closes, [["error", "the kernel exited (0)"]]);
  // (with the same grace as a stream's end: SIGTERM at 2 s, to that pid only)
  await until(() => t.killed.includes(grandchild), "the grandchild signalled", 6000);
  assert.deepEqual(t.signals, [], "no group signal after the reap");
  await until(() => { try { process.kill(grandchild, 0); return false; } catch { return true; } }, "the grandchild gone");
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

test("grace: a leader that exits on SIGTERM doesn't shorten its group's: a member that ignores it gets SIGKILL at 4 s, not 2 s", async () => {
  const t = setup({ FAKE_GW_IGNORE_END: "1" });
  const s = fakeStream();
  const ran = t.p.run(s, {});
  s.push(JSON.stringify({ spawn_stubborn: 1 }));
  await until(() => s.sent.length === 1, "the stubborn member's pid");
  const member = s.sent[0].child;
  t.allowed.add(member);
  s.push(JSON.stringify({ exit_on_term: 1 }));
  await until(() => s.sent.length === 2, "exit_on_term set");
  const t0 = Date.now();
  s.end(); // the stream's end: the leader exits at the group's SIGTERM, 2 s in
  await ran;
  await until(() => { try { process.kill(member, 0); return false; } catch { return true; } }, "the member gone", 8000);
  const k = t.kills.find(([pid, sig]) => pid === member && sig === "SIGKILL");
  assert.ok(k, JSON.stringify(t.kills));
  assert.ok(k[2] - t0 >= 3900, `SIGKILL ${k[2] - t0} ms after the end`);
});

test("a pid recycled after the reap's scan is never signalled: each member is re-checked (group and start time) first", async () => {
  const signalled = [];
  let real;
  const p = kernelProvider({
    cmd: [process.execPath, FAKE],
    spawn: (c, a, o) => (real = spawn(c, a, o)),
    killGroup: () => {},
    groupMembers: () => [{ pid: 999999, start: "100" }],
    stillMember: (m) => m.start === "200", // (the table now says another process holds that pid)
    killPid: (pid, sig) => signalled.push([pid, sig]),
  })({});
  const s = fakeStream();
  const ran = p.run(s, {});
  s.push(JSON.stringify({ die: 0 }));
  await ran;
  await new Promise((r) => setTimeout(r, 4500));
  assert.deepEqual(signalled, []);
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

test("fd 3 that doesn't drain: the next stream message waits for room", async () => {
  const writes = [];
  // (a fake child whose fd 3 never drains: write returns false, so only the first message is taken)
  const { PassThrough } = await import("node:stream");
  const { EventEmitter } = await import("node:events");
  const io = new PassThrough();
  io.write = (b) => { writes.push(Buffer.from(b).toString()); return false; };
  const child = Object.assign(new EventEmitter(), { pid: 424242, exitCode: null, signalCode: null, stdio: [null, null, null, io], stdout: null, stderr: null });
  const p = kernelProvider({ cmd: ["x"], spawn: () => child, killGroup: () => {}, groupMembers: () => [], killPid: () => {} })({});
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
  child.exitCode = 0;
  child.emit("exit", 0, null);
  io.emit("end");
  s.end();
});

test("a missing executable: the stream closes in words and the handler settles", async () => {
  const p = kernelProvider({ cmd: ["/nonexistent/sagebrush-kernel"], killGroup: () => {}, killPid: () => {} })({});
  const s = fakeStream();
  const ran = p.run(s, {});
  const r = await Promise.race([ran.then(() => "settled"), new Promise((r) => setTimeout(() => r("pending"), 5000))]);
  assert.equal(r, "settled");
  assert.deepEqual(s.closes, [["error", "the kernel could not start"]]);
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
