// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404): the host's shared kernel sessions
// (lib/fleet/host/kernel-sessions.mjs) against a stand-in `--gateway-fd 3 --pages` child (test/helpers/
// fake-gateway-pages.mjs) under the real shell leader. Every signal goes through a killGroup that only passes the group
// of a leader this test spawned (the shared uid: never a sweep, never another process).
// (Linux only, as the host is: process groups and a shell leader)
import { test } from "./host-linux-only.mjs";
import { after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { kernelProvider, metaError } from "../lib/fleet/host/kernel-provider.mjs";
import { kernelSessions, MAX_ATTACH, MAX_SESSIONS, QUEUE_BYTES, LINE_MAX } from "../lib/fleet/host/kernel-sessions.mjs";

const FAKE = fileURLToPath(new URL("./helpers/fake-gateway-pages.mjs", import.meta.url));
const enc = new TextEncoder(), dec = new TextDecoder();
const KEY = "a".repeat(52), KEY2 = "b".repeat(52);

function fakeStream() {
  const q = [], waiters = [];
  let done = false, closedRes;
  const closedP = new Promise((r) => (closedRes = r));
  const s = {
    // (closed resolves {reason}, as the channel's does; its subscriptions are counted)
    id: 7, sent: [], closes: [], closedThens: 0, closed: { then: (f, r) => { s.closedThens++; return closedP.then(f, r); } },
    push(m) { if (done) return; const b = typeof m === "string" ? enc.encode(m) : enc.encode(JSON.stringify(m)); if (waiters.length) waiters.shift()({ value: b, done: false }); else q.push(b); },
    // (end(): the page cancels, its unread messages dropped; endDone(): the page's "done", its unread messages still read)
    end(reason = "cancel") { if (reason !== "done") q.length = 0; done = true; closedRes({ reason }); while (waiters.length) waiters.shift()({ value: undefined, done: true }); },
    endDone() { s.end("done"); },
    // (hold(): sends wait, as a stream with no credit does, until release())
    gate: null, opening: null, unread: () => q.length,
    hold() { s.gate = new Promise((r) => (s.opening = r)); },
    release() { s.gate = null; s.opening?.(); },
    // (as the channel's: a send after the stream ended is refused)
    async send(bytes) { if (done) throw new Error("the stream has ended"); const v = JSON.parse(dec.decode(bytes)); while (s.gate) await s.gate; if (done) throw new Error("the stream has ended"); s.sent.push(v); },
    close(reason, detail) { s.closes.push(detail === undefined ? [reason] : [reason, detail]); s.end(reason); },
    [Symbol.asyncIterator]() {
      return { next: () => q.length ? Promise.resolve({ value: q.shift(), done: false }) : done ? Promise.resolve({ value: undefined, done: true }) : new Promise((r) => waiters.push(r)) };
    },
  };
  return s;
}

// (every leader this file starts, killed and proved gone when the file ends: the table's own TERM and KILL are timers,
//  which die with the test process under --test-force-exit, and the leader traps TERM)
const allPids = new Set(), allTables = new Set();
after(async () => {
  for (const table of allTables) table.stop();
  for (const pid of allPids) { try { process.kill(-pid, "SIGKILL"); } catch {} }
  for (const pid of allPids) await until(() => { try { process.kill(-pid, 0); return false; } catch { return true; } }, `group ${pid} gone`);
});

/** A provider with a session table whose children are the fake pages gateway; signals only to its own leaders. */
function setup(extra = {}, clockFor = null) {
  const pids = new Set(), signals = [], logs = [], audits = [];
  const o = { cmd: [process.execPath, FAKE], log: (l) => logs.push(l), audit: (l) => audits.push(l), ...extra };
  // (a clock that counts the table's long timers, the idle grace and share expiry: none may outlive stop())
  const long = new Set();
  const clock = clockFor ?? {
    setTimeout: (f, ms) => { const h = setTimeout(() => { long.delete(h); f(); }, ms); if (ms >= 60_000) long.add(h); return h; },
    clearTimeout: (h) => { long.delete(h); clearTimeout(h); },
    now: () => Date.now(),
  };
  const deps = {
    clock,
    spawn: (cmd, args, opts) => { const c = spawn(cmd, args, opts); pids.add(c.pid); allPids.add(c.pid); return c; },
    killGroup: (pgid, sig) => { assert.ok(pids.has(pgid), `a signal for a group this test didn't start: ${pgid}`); signals.push(sig); try { process.kill(-pgid, sig); } catch {} },
  };
  const sessions = kernelSessions(o, deps);
  allTables.add(sessions);
  const provide = kernelProvider({ ...o, sessions, spawn: deps.spawn, killGroup: deps.killGroup });
  return { sessions, provide, pids, signals, logs, audits, longTimers: () => long.size };
}
const host = { scope: "host", record: { not_after_ms: Date.now() + 3600_000 } };
/** A promise settled within ms, else a failure (never a hang: a mutant that never closes a stream fails the row). */
const within = (p, what, ms = 15000) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`not within ${ms} ms: ${what}`)), ms).unref())]);
const until = async (f, what, ms = 10000) => { for (let t = 0; t < ms / 20; t++) { if (f()) return; await new Promise((r) => setTimeout(r, 20)); } throw new Error(`not within ${ms} ms: ${what}`); };
/** A person's kernel stream on a session, opened through the provider as the hub would. */
function openPerson(t, meta = { session: KEY }, hubSession = host) {
  const p = t.provide(hubSession);
  const s = fakeStream();
  assert.equal(p.accept(meta), true);
  const ran = p.run(s, meta);
  return { s, ran };
}
const seenBy = async (stream) => {
  stream.push({ seen: 1 });
  await until(() => stream.sent.some((m) => m.seen), "the child's seen list");
  return stream.sent.find((m) => m.seen).seen;
};

test("meta: {lang, session, title}; a session key is 52 base32; a title only with a session; only host scope names one", () => {
  for (const ok of [{ session: KEY }, { lang: "python", session: KEY, title: "notes.ipynb" }, { session: KEY, title: "x".repeat(64) }, { session: KEY, title: "😀".repeat(32) }]) assert.equal(metaError(ok), null, JSON.stringify(ok));
  for (const bad of [{ session: "short" }, { session: KEY.toUpperCase() }, { session: "1".repeat(52) }, { session: KEY + "a" }, { title: "x" }, { session: KEY, title: "x".repeat(65) }, { session: KEY, title: "a\nb" }, { session: KEY, title: "" }, { session: KEY, title: "😀".repeat(33) },
    // (Codex on #3632: NUL, a lone surrogate either way round, DEL and a C1 control are refused too)
    { session: KEY, title: "a\u0000b" }, { session: KEY, title: "a\uD800b" }, { session: KEY, title: "\uDC00" }, { session: KEY, title: "a\u007fb" }, { session: KEY, title: "a\u0085b" }])
    assert.ok(metaError(bad), JSON.stringify(bad));
  const t = setup();
  for (const title of ["", "a\u0000b", "a\uD800b"]) assert.equal(t.provide(host).accept({ session: KEY, title }), "forbidden", JSON.stringify(title));
  assert.equal(t.provide({ scope: "agent", record: {} }).accept({ session: KEY }), "forbidden");
  assert.equal(kernelProvider({})({ scope: "host" }).accept({ session: KEY }), "forbidden"); // (no session table)
});

test("two person pages, one child; each page gets only its own replies; another lang is refused in words", async () => {
  const t = setup();
  const a = openPerson(t, { session: KEY });
  const b = openPerson(t, { session: KEY, lang: "sage" });
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "both opened");
  assert.equal(t.pids.size, 1);
  a.s.push({ echo: "from a" });
  b.s.push({ echo: "from b" });
  await until(() => a.s.sent.some((m) => m.echoed) && b.s.sent.some((m) => m.echoed), "both echoes");
  assert.deepEqual(a.s.sent.filter((m) => m.echoed), [{ echoed: "from a", actor: "person" }]);
  assert.deepEqual(b.s.sent.filter((m) => m.echoed), [{ echoed: "from b", actor: "person" }]);
  const c = openPerson(t, { session: KEY, lang: "python" });
  await within(c.ran, "the other lang's refusal");
  assert.deepEqual(c.s.closes, [["error", "the session is sage"]]);
  t.sessions.stop();
});

test("shares: an agent attaches only under a live share, once; Stop sharing closes it at once and nothing more reaches the child", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  const agent0 = fakeStream();
  await t.sessions.attachAgent({ key: KEY, agent: "a1", stream: agent0 });
  assert.deepEqual(agent0.closes, [["error", "this session isn't shared with this agent"]]);
  const owner = [...t.sessions._sessions.get(KEY).attachments.values()][0];
  assert.ok(t.sessions.share({ key: KEY, agent: "a1", owner }).gen >= 1);
  assert.deepEqual(t.sessions.list("a1"), [{ key: KEY, lang: "sage", title: null }]);
  assert.deepEqual(t.sessions.list("a2"), []);
  const ag = fakeStream();
  const ran = t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
  await until(() => ag.sent.some((m) => m.opened === "agent:a1"), "the agent's attachment, actor from the host");
  const twice = fakeStream();
  await t.sessions.attachAgent({ key: KEY, agent: "a1", stream: twice });
  assert.deepEqual(twice.closes, [["error", "this agent is attached to this session already"]]);
  // (only a person's page shares: the agent's own attachment, by object or by page number, is refused)
  const agentPage = [...t.sessions._sessions.get(KEY).attachments.values()].find((x) => x.actor === "agent:a1");
  for (const owner of [agentPage, agentPage.p]) assert.deepEqual(t.sessions.share({ key: KEY, agent: "a3", owner }), { error: "only a person's page on the session shares it" });
  assert.deepEqual(t.sessions.list("a3"), []);
  ag.push({ echo: "agent says" });
  await until(() => ag.sent.some((m) => m.echoed), "the agent's echo");
  assert.deepEqual(ag.sent.find((m) => m.echoed), { echoed: "agent says", actor: "agent:a1" });
  assert.equal(t.sessions.unshare({ key: KEY, agent: "a1" }).revoked, true);
  assert.deepEqual(ag.closes, [["error", "revoked: stop sharing"]]);
  ag.push({ echo: "after revocation" }); // (its stream ended: never read, never written)
  await ran;
  const seen = await seenBy(a.s);
  assert.ok(seen.some((x) => x.close && x.p === 2), "the child was told the agent's page closed");
  assert.ok(!seen.some((x) => x.m?.echo === "after revocation"));
  assert.deepEqual(t.sessions.list("a1"), []);
  t.sessions.stop();
});

test("the share op's lookup: a person attachment by its hub session and stream id; only its own hub session unshares", async () => {
  const t = setup();
  const hubA = { scope: "host", record: { not_after_ms: Date.now() + 3600_000 } }, hubB = { scope: "host", record: { not_after_ms: Date.now() + 3600_000 } };
  const a = openPerson(t, { session: KEY }, hubA);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  assert.equal(t.sessions.personAttachment(hubB, a.s.id, KEY), null);
  assert.equal(t.sessions.personAttachment(hubA, a.s.id, KEY2), null);
  const owner = t.sessions.personAttachment(hubA, a.s.id, KEY);
  assert.ok(owner && owner.actor === "person");
  t.sessions.share({ key: KEY, agent: "a1", owner });
  assert.deepEqual(t.sessions.unshare({ key: KEY, agent: "a1", hub: hubB }), { error: "only the page that shared it stops sharing it" });
  assert.deepEqual(t.sessions.list("a1"), [{ key: KEY, lang: "sage", title: null }]);
  assert.equal(t.sessions.unshare({ key: KEY, agent: "a1", hub: hubA }).revoked, true);
  assert.deepEqual(t.sessions.list("a1"), []);
  t.sessions.stop();
});

test("revocation: the sharing page's close, and the last person leaving, close the agent's attachment", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  const [pa, pb] = [...t.sessions._sessions.get(KEY).attachments.values()];
  t.sessions.share({ key: KEY, agent: "a1", owner: pa });
  const ag = fakeStream();
  t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
  await until(() => ag.sent.some((m) => m.opened), "the agent attached");
  a.s.end(); // (the sharing page leaves)
  await until(() => ag.closes.length === 1, "the agent closed");
  assert.deepEqual(ag.closes, [["error", "revoked: the sharing page closed"]]);
  // (b shares; then b, the last person, leaves)
  t.sessions.share({ key: KEY, agent: "a2", owner: pb });
  const ag2 = fakeStream();
  t.sessions.attachAgent({ key: KEY, agent: "a2", stream: ag2 });
  await until(() => ag2.sent.some((m) => m.opened), "the second agent attached");
  b.s.end();
  await until(() => ag2.closes.length === 1, "the second agent closed");
  assert.match(ag2.closes[0][1], /^revoked: /);
  assert.deepEqual(t.sessions.list("a2"), []);
  t.sessions.stop();
  // (the last person's detach revoked a share, detaching the agent first: one idle timer, cleared by stop())
  assert.equal(t.longTimers(), 0);
});

test("the child closes one page (1013): only that page; the child's exit closes them all, in words", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  a.s.push({ slow: 1 });
  await until(() => a.s.closes.length === 1, "a closed");
  // (as #252: the child's close is data, the exit message, then "done", so the channel keeps what came before it)
  assert.deepEqual(a.s.sent.at(-1), { exit: { code: 1013, reason: "slow" } });
  assert.deepEqual(a.s.closes, [["done"]]);
  b.s.push({ echo: "still here" });
  await until(() => b.s.sent.some((m) => m.echoed), "b's echo");
  b.s.push({ die: 3 });
  await until(() => b.s.closes.length === 1, "b closed");
  assert.deepEqual(b.s.sent.at(-1), { exit: { code: 3, reason: "the kernel exited" } });
  assert.deepEqual(b.s.closes, [["done"]]);
  assert.equal(t.sessions._sessions.size, 0);
});

const attachmentOf = (t, stream, key = KEY) => [...(t.sessions._sessions.get(key)?.attachments.values() ?? [])].find((x) => x.stream === stream);

test("a session's end delivers each page's queued replies first: the child's exit (then the exit message) or its close 1000 (then done) (fleet2 1)", async () => {
  for (const [ending, last] of [[{ die: 3 }, { exit: { code: 3, reason: "the kernel exited" } }], [{ endall: 1 }, null]]) {
    const t = setup();
    const a = openPerson(t);
    await until(() => a.s.sent.some((m) => m.opened), "opened");
    a.s.hold();
    a.s.push({ flood: 5 });
    // (all five read from fd 3 and waiting for the page's credit: one in its send, four queued)
    await until(() => attachmentOf(t, a.s)?.queue.length === 4, "four queued behind the held send");
    a.s.push(ending);
    await until(() => t.sessions._sessions.size === 0, "the session over");
    assert.deepEqual(a.s.closes, [], "no close before the queue is delivered");
    a.s.release();
    await within(a.ran, "the page's end");
    const ns = a.s.sent.filter((m) => "n" in m).map((m) => m.n);
    assert.deepEqual(ns, [0, 1, 2, 3, 4], JSON.stringify(ending));
    if (last) assert.deepEqual(a.s.sent.at(-1), last); else assert.ok(!a.s.sent.some((m) => m.exit));
    assert.deepEqual(a.s.closes, [["done"]]);
  }
});

test("the child's exit while fd 3 is still open elsewhere: what arrives on it within TERM_MS still reaches the page, then the exit message", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.push({ late_die: 400 });
  await within(a.ran, "the page's end");
  assert.ok(a.s.sent.some((m) => m.late), "the line written after the child's exit");
  assert.deepEqual(a.s.sent.at(-1), { exit: { code: 5, reason: "the kernel exited" } });
  assert.deepEqual(a.s.closes, [["done"]]);
});

test("the child's close 1000 of one page while its credit is out: its replies first, then done (Codex 1)", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  a.s.hold();
  a.s.push({ echo: 1 });
  a.s.push({ echo: 2 });
  a.s.push({ bye: 1 });
  await until(() => !attachmentOf(t, a.s), "a out of the table");
  assert.deepEqual(a.s.closes, []);
  a.s.release();
  await within(a.ran, "a's end");
  assert.deepEqual(a.s.sent.filter((m) => m.echoed).map((m) => m.echoed), [1, 2]);
  assert.deepEqual(a.s.closes, [["done"]]);
  b.s.push({ echo: "b" });
  await until(() => b.s.sent.some((m) => m.echoed), "b still served");
  t.sessions.stop();
});

test("a page that doesn't read: its queue is bounded in UTF-8 bytes, it alone is closed 1013 (Codex 2)", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  a.s.hold();
  // (five replies of 2.2 MB in UTF-8, 1.1 M UTF-16 units each: one in the held send, four queued is 8.8 MB > QUEUE_BYTES,
  //  but 4.4 M units, which a count of units would let through)
  const big = "é".repeat(1_100_000);
  for (let i = 0; i < 5; i++) a.s.push({ echo: big });
  await until(() => a.s.closes.length === 1, "a closed", 20000);
  assert.deepEqual(a.s.closes, [["error", "1013 the page isn't reading its answers"]]);
  assert.ok(4 * Buffer.byteLength(JSON.stringify({ echoed: big, actor: "person" })) > QUEUE_BYTES);
  b.s.push({ echo: "b" });
  await until(() => b.s.sent.some((m) => m.echoed), "b still served");
  t.sessions.stop();
});

test("fd 3 that doesn't take a page's input: the next message waits for room, so the host never buffers them (fleet2 2, Codex 3)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.push({ deaf: 1 });
  await until(() => a.s.sent.some((m) => m.deaf), "the child stopped reading");
  const io = t.sessions._sessions.get(KEY).child.io;
  const pad = "x".repeat(1024 * 1024);
  for (let i = 0; i < 20; i++) a.s.push({ echo: pad, i });
  await new Promise((r) => setTimeout(r, 1500));
  // (the pipe and one write past it at most, never twenty: the rest wait in the stream, unread, at its credit)
  assert.ok(io.writableLength <= 2 * 1024 * 1024, `fd 3 holds ${io.writableLength} bytes`);
  assert.ok(a.s.unread() >= 15, `the stream's messages wait unread: ${a.s.unread()}`);
  t.sessions.stop();
  await within(a.ran, "the page's end");
});

test("fd 3 that fills and drains again and again: its drain and close listeners never pile up", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  const io = t.sessions._sessions.get(KEY).child.io;
  const base = io.listenerCount("close");
  a.s.push({ sip: 1 });
  await until(() => a.s.sent.some((m) => m.sip), "the child reads in bursts");
  const pad = "x".repeat(512 * 1024);
  for (let i = 0; i < 40; i++) a.s.push({ echo: pad, i });
  await until(() => a.s.unread() === 0 && !t.sessions._sessions.get(KEY).full, "every message written", 30000);
  assert.ok(io.listenerCount("close") <= base + 1 && io.listenerCount("drain") <= 1, `close ${io.listenerCount("close")} (was ${base}), drain ${io.listenerCount("drain")}`);
  assert.ok(a.s.closedThens <= 1, `the page's closed subscribed ${a.s.closedThens} times, not once`);
  t.sessions.stop();
  await within(a.ran, "the page's end");
});

test("a valid page message that grows past the line bound once re-serialized closes only that page (fleet2 3)", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  const raw = "[" + Array(470_000).fill("9e20").join(",") + "]"; // (2.35 MB as sent; 21 characters a number once re-serialized)
  assert.ok(Buffer.byteLength(raw) < 2.42 * 1024 * 1024 && JSON.stringify(JSON.parse(raw)).length > LINE_MAX);
  a.s.push(raw);
  await until(() => a.s.closes.length === 1, "a closed");
  assert.match(a.s.closes[0][1], /at most \d+ bytes as the kernel reads it/);
  b.s.push({ echo: "b" });
  await until(() => b.s.sent.some((m) => m.echoed), "the session lives: b still served");
  t.sessions.stop();
});

test("a sharing page that ends while its input waits for fd 3: its shares are revoked and the agent closed at once (Codex 9d756941 1)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  const ag = fakeStream();
  const agRan = t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
  await until(() => ag.sent.some((m) => m.opened), "the agent attached");
  a.s.push({ deaf: 1 });
  await until(() => a.s.sent.some((m) => m.deaf), "the child stopped reading");
  const pad = "x".repeat(1024 * 1024);
  for (let i = 0; i < 6; i++) a.s.push({ echo: pad, i });
  await until(() => t.sessions._sessions.get(KEY).full, "fd 3 full, the page's feed waiting");
  a.s.end(); // (the sharing page cancels)
  await until(() => ag.closes.length === 1, "the agent closed");
  assert.deepEqual(ag.closes, [["error", "revoked: the sharing page closed"]]);
  assert.deepEqual(t.sessions.list("a1"), []);
  await within(agRan, "the agent's end");
  // (the page's own feed ends too, without fd 3 ever draining)
  await within(a.ran, "the page's end while fd 3 is still full", 5000);
  t.sessions.stop();
});

test("the same key opened after the engine exited, while fd 3 still drains: a new child for the new page; the old page gets its own end (Codex 9d756941 2)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  const old = t.sessions._sessions.get(KEY);
  a.s.push({ late_die: 1500 });
  await until(() => old.exited, "the engine's exit known (fd 3 still held open)");
  const b = openPerson(t);
  await until(() => b.s.sent.some((m) => m.opened), "b opened");
  assert.equal(t.pids.size, 2, "a new child for the new page");
  b.s.push({ echo: "new" });
  await until(() => b.s.sent.some((m) => m.echoed), "b served by the new child");
  await within(a.ran, "a's end");
  assert.ok(a.s.sent.some((m) => m.late), "a still got the line fd 3 held");
  assert.deepEqual(a.s.sent.at(-1), { exit: { code: 5, reason: "the kernel exited" } });
  assert.deepEqual(a.s.closes, [["done"]]);
  assert.ok(!b.s.sent.some((m) => m.exit) && b.s.closes.length === 0, "b never saw the old engine's exit");
  t.sessions.stop();
  await within(b.ran, "b's end");
});

test("in the engine's exit window (fd 3 still held): stop() closes its pages at once, and Stop sharing still revokes (fleet2 cb2cc2b1 1, 2)", async () => {
  {
    const t = setup();
    const a = openPerson(t);
    await until(() => a.s.sent.some((m) => m.opened), "opened");
    const old = t.sessions._sessions.get(KEY);
    a.s.push({ late_die: 1000 });
    await until(() => old.exited, "the exit known");
    t.sessions.stop();
    assert.deepEqual(a.s.closes, [["error", "the host is stopping"]]);
    await within(a.ran, "a's end");
    await new Promise((r) => setTimeout(r, 1200));
    assert.ok(!a.s.sent.some((m) => m.late || m.exit), "nothing after the stop");
    assert.equal(t.longTimers(), 0);
  }
  {
    const t = setup();
    const a = openPerson(t);
    await until(() => a.s.sent.some((m) => m.opened), "opened");
    t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
    const ag = fakeStream();
    const agRan = t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
    await until(() => ag.sent.some((m) => m.opened), "the agent attached");
    const old = t.sessions._sessions.get(KEY);
    a.s.push({ late_die: 1000 });
    await until(() => old.exited, "the exit known");
    assert.equal(t.sessions.unshare({ key: KEY, agent: "a1" }).revoked, true);
    assert.deepEqual(ag.closes, [["error", "revoked: stop sharing"]]);
    await within(agRan, "the agent's end");
    await within(a.ran, "a's end");
    assert.ok(!ag.sent.some((m) => m.late || m.exit), "the agent got nothing of the old engine's end");
    t.sessions.stop();
  }
});

test("a page's done close keeps its unread messages: the child still gets them all (fleet2 cb2cc2b1 3)", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  b.s.push({ sip: 1 }); // (fd 3 read in short bursts: a's messages wait for room, so its done close comes before they're written)
  await until(() => b.s.sent.some((m) => m.sip), "the child reads in bursts");
  const pad = "x".repeat(64 * 1024); // (the child's seen list echoes these back: under the line bound in all)
  for (let i = 0; i < 10; i++) a.s.push({ echo: pad, i });
  await until(() => t.sessions._sessions.get(KEY).full, "fd 3 full");
  for (const k of ["k1", "k2", "k3"]) a.s.push({ echo: k });
  a.s.endDone();
  await within(a.ran, "a's feed reads its kept messages, then ends", 20000);
  const seen = await seenBy(b.s);
  assert.deepEqual(seen.filter((x) => typeof x.m?.echo === "string" && /^k/.test(x.m.echo)).map((x) => x.m.echo), ["k1", "k2", "k3"]);
  t.sessions.stop();
});

test("an old child that exits after its key was reopened never touches the new session", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.push({ endall: 1 }); // (its close line ends the session; its exit follows)
  await within(a.ran, "a's end");
  const b = openPerson(t);
  await until(() => b.s.sent.some((m) => m.opened), "b opened on a new child");
  await new Promise((r) => setTimeout(r, 500)); // (the old child's exit lands)
  assert.ok(t.sessions._sessions.has(KEY), "the new session is still the key's");
  b.s.push({ echo: "still" });
  await until(() => b.s.sent.some((m) => m.echoed), "b served");
  assert.equal(b.s.closes.length, 0);
  t.sessions.stop();
});

test("the sharing page's done close revokes at once, while its kept messages are still written; nothing the agent sends after reaches the child (fleet2 6d2f0275)", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  const ag = fakeStream();
  const agRan = t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
  await until(() => ag.sent.some((m) => m.opened), "the agent attached");
  b.s.push({ sip: 1 });
  await until(() => b.s.sent.some((m) => m.sip), "the child reads in bursts");
  const pad = "x".repeat(64 * 1024);
  for (let i = 0; i < 10; i++) a.s.push({ echo: pad, i });
  await until(() => t.sessions._sessions.get(KEY).full, "fd 3 full");
  for (const k of ["k1", "k2", "k3"]) a.s.push({ echo: k });
  a.s.endDone();
  await until(() => ag.closes.length === 1, "the agent closed", 500);
  assert.deepEqual(ag.closes, [["error", "revoked: the sharing page closed"]]);
  assert.deepEqual(t.sessions.list("a1"), []);
  for (let i = 0; i < 3; i++) ag.push({ echo: `agent${i}` }); // (after its close: never read)
  await within(agRan, "the agent's end");
  await within(a.ran, "a's kept messages written, then its end", 20000);
  const seen = await seenBy(b.s);
  const echoes = seen.filter((x) => typeof x.m?.echo === "string" && /^(k|agent)/.test(x.m.echo)).map((x) => x.m.echo);
  assert.deepEqual(echoes, ["k1", "k2", "k3"]);
  t.sessions.stop();
});

test("the sharing page's done close revokes in the same turn, even with fd 3 not read at all", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  const ag = fakeStream();
  const agRan = t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
  await until(() => ag.sent.some((m) => m.opened), "the agent attached");
  a.s.push({ deaf: 1 });
  await until(() => a.s.sent.some((m) => m.deaf), "the child stopped reading");
  const pad = "x".repeat(1024 * 1024);
  for (let i = 0; i < 4; i++) a.s.push({ echo: pad, i });
  await until(() => t.sessions._sessions.get(KEY).full, "fd 3 full");
  a.s.endDone();
  await new Promise((r) => setTimeout(r, 30));
  assert.deepEqual(ag.closes, [["error", "revoked: the sharing page closed"]]);
  assert.deepEqual(t.sessions.list("a1"), []);
  await within(agRan, "the agent's end");
  t.sessions.stop();
  await within(a.ran, "a's end");
});

test("an exited session that ended frees its place: eight more keys open after it (the exiting set cleaned)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.push({ late_die: 300 });
  await within(a.ran, "a's end after the exit window");
  const keys = Array.from({ length: 8 }, (_, i) => String.fromCharCode(98 + i).repeat(52));
  const opened = keys.map((k) => openPerson(t, { session: k }));
  await until(() => opened.every((x) => x.s.sent.some((m) => m.opened) || x.s.closes.length), "all answered");
  assert.deepEqual(opened.filter((x) => x.s.closes.length).map((x) => x.s.closes[0]), []);
  t.sessions.stop();
});

test("stop() while a page's exit message waits for credit: error, the host is stopping, and no exit after (Codex cb2cc2b1 2)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.hold();
  a.s.push({ slow: 1 }); // (the child closes the page 1013: its exit message waits in the held send)
  await until(() => !attachmentOf(t, a.s), "a ended by the child");
  await new Promise((r) => setTimeout(r, 50));
  t.sessions.stop();
  assert.deepEqual(a.s.closes, [["error", "the host is stopping"]]);
  a.s.release();
  await within(a.ran, "a's end");
  assert.ok(!a.s.sent.some((m) => m.exit), "no exit message after the stop");
});

test("after the engine's exit, a page's message is never written to fd 3 (Codex cb2cc2b1 4)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  const old = t.sessions._sessions.get(KEY);
  const io = old.child.io, write = io.write.bind(io);
  let written = 0;
  io.write = (...args) => { if (old.exited) written++; return write(...args); };
  a.s.push({ late_die: 1000 });
  await until(() => old.exited, "the exit known");
  a.s.push({ echo: "after the exit" });
  await within(a.ran, "a's end");
  assert.equal(written, 0);
  t.sessions.stop();
});

test("a page's next message is taken only once fd 3 has room again: one message read ahead at most (Codex cb2cc2b1 3)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.push({ deaf: 1 });
  await until(() => a.s.sent.some((m) => m.deaf), "the child stopped reading");
  const pad = "x".repeat(1024 * 1024);
  for (let i = 0; i < 5; i++) a.s.push({ echo: pad, i });
  await new Promise((r) => setTimeout(r, 500));
  assert.equal(a.s.unread(), 4, "only the first message taken while fd 3 is full");
  t.sessions.stop();
  await within(a.ran, "a's end");
});

test("a person page that closed done shares nothing more, and the share op's lookup no longer finds it (Codex f8defe7e 1)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.push({ deaf: 1 });
  await until(() => a.s.sent.some((m) => m.deaf), "the child stopped reading");
  const pad = "x".repeat(1024 * 1024);
  for (let i = 0; i < 3; i++) a.s.push({ echo: pad, i });
  await until(() => t.sessions._sessions.get(KEY).full, "fd 3 full");
  const page = attachmentOf(t, a.s);
  a.s.endDone();
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(t.sessions.share({ key: KEY, agent: "a1", owner: page }), { error: "only a person's page on the session shares it" });
  assert.equal(t.sessions.personAttachment(host, a.s.id, KEY), null);
  assert.deepEqual(t.sessions.list("a1"), []);
  t.sessions.stop();
  await within(a.ran, "a's end");
});

test("Stop sharing from the old owner after the key was re-opened: its share revoked, the new owner's kept (Codex f8defe7e 2)", async () => {
  const t = setup();
  const hubA = { scope: "host", record: { not_after_ms: Date.now() + 3600_000 } }, hubB = { scope: "host", record: { not_after_ms: Date.now() + 3600_000 } };
  const a = openPerson(t, { session: KEY }, hubA);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  const ag = fakeStream();
  const agRan = t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
  await until(() => ag.sent.some((m) => m.opened), "the agent attached");
  const old = t.sessions._sessions.get(KEY);
  a.s.push({ late_die: 1500 });
  await until(() => old.exited, "the old engine's exit known");
  const b = openPerson(t, { session: KEY }, hubB);
  await until(() => b.s.sent.some((m) => m.opened), "b on a new child");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, b.s) });
  assert.equal(t.sessions.unshare({ key: KEY, agent: "a1", hub: hubA }).revoked, true);
  assert.deepEqual(ag.closes, [["error", "revoked: stop sharing"]]);
  await within(agRan, "the old agent's end");
  assert.equal(t.sessions.list("a1").length, 1, "the new owner's share is kept");
  t.sessions.stop();
  await within(a.ran, "a's end");
  await within(b.ran, "b's end");
});

test("Stop sharing while the agent's ended page still waits for credit: closed at once, nothing more delivered (Codex f8defe7e 3)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  const ag = fakeStream();
  const agRan = t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
  await until(() => ag.sent.some((m) => m.opened), "the agent attached");
  ag.hold();
  for (const k of [1, 2, 3]) ag.push({ echo: k });
  ag.push({ slow: 1 }); // (the child closes the agent's page 1013 behind its three replies)
  await until(() => !attachmentOf(t, ag), "the agent's page ended by the child");
  assert.equal(t.sessions.unshare({ key: KEY, agent: "a1" }).revoked, true);
  assert.deepEqual(ag.closes, [["error", "revoked: stop sharing"]]);
  ag.release();
  await within(agRan, "the agent's end");
  assert.ok(!ag.sent.some((m) => m.exit || m.echoed === 2 || m.echoed === 3), "nothing after the revoke");
  t.sessions.stop();
  await within(a.ran, "a's end");
});

test("stop() also closes pages the child ended that still wait for credit: error, the host is stopping (Codex 9d756941 3)", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.hold();
  for (const k of [1, 2, 3]) a.s.push({ echo: k });
  a.s.push({ bye: 1 });
  await until(() => !attachmentOf(t, a.s), "a ended by the child, still draining");
  t.sessions.stop();
  assert.deepEqual(a.s.closes, [["error", "the host is stopping"]]);
  a.s.release();
  await within(a.ran, "a's end");
  assert.ok(!a.s.sent.some((m) => m.echoed === 3), "nothing delivered after the stop");
});

/** A clock whose time the test sets; long timers (the idle grace, share expiry) are only recorded, short ones real. */
function fakeClock(start) {
  const c = { t: start, long: [], now: () => c.t,
    setTimeout: (f, ms) => { if (ms < 60_000) return setTimeout(f, ms); const h = { f, ms, live: true }; c.long.push(h); return h; },
    clearTimeout: (h) => { if (h && typeof h === "object" && "live" in h) h.live = false; else clearTimeout(h); } };
  return c;
}

test("a share's expiry past 24.8 days: the timer re-arms until the real not_after_ms (fleet2 4)", async () => {
  const T0 = 1_800_000_000_000, DAY = 86_400_000;
  const c = fakeClock(T0);
  const t = setup({}, c);
  const hub = { scope: "host", record: { not_after_ms: T0 + 30 * DAY } };
  const a = openPerson(t, { session: KEY }, hub);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  const first = c.long.find((h) => h.live && h.ms === 2 ** 31 - 1);
  assert.ok(first, "the first timer is setTimeout's longest");
  c.t += first.ms; first.live = false; first.f();
  assert.deepEqual(t.sessions.list("a1").length, 1, "still shared at 24.8 days");
  const second = c.long.find((h) => h.live && h.ms === 30 * DAY - (2 ** 31 - 1));
  assert.ok(second, "re-armed for the rest of the window");
  c.t = T0 + 30 * DAY; second.live = false; second.f();
  assert.deepEqual(t.sessions.list("a1"), []);
  t.sessions.stop();
});

test("an agent's message past its share's window, before the expiry timer: refused and never written (the check before the write)", async () => {
  const T0 = 1_800_000_000_000;
  const c = fakeClock(T0);
  const t = setup({}, c);
  const a = openPerson(t, { session: KEY }, { scope: "host", record: { not_after_ms: T0 + 3_600_000 } });
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  const ag = fakeStream();
  const ran = t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
  await until(() => ag.sent.some((m) => m.opened === "agent:a1"), "the agent attached");
  c.t = T0 + 3_600_000; // (the window over; its timer not run)
  assert.deepEqual(t.sessions.list("a1"), [], "not live past its window");
  ag.push({ echo: "too late" });
  await within(ran, "the agent's refusal");
  assert.deepEqual(ag.closes, [["error", "the share was revoked"]]);
  const seen = await seenBy(a.s);
  assert.ok(!seen.some((x) => x.m?.echo === "too late"), "the child never got it");
  t.sessions.stop();
});

test("a page's malformed message closes that page only; caps: a ninth page and a ninth session are refused in words", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  a.s.push("{not json");
  await until(() => a.s.closes.length === 1, "a closed");
  assert.deepEqual(a.s.closes, [["error", "a kernel message is one JSON message"]]);
  b.s.push({ echo: "fine" });
  await until(() => b.s.sent.some((m) => m.echoed), "b's echo");
  const more = [];
  for (let i = 0; i < MAX_ATTACH; i++) more.push(openPerson(t));
  await until(() => more.filter((x) => x.s.closes.length).length >= 1, "a refusal");
  assert.ok(more.some((x) => x.s.closes[0]?.[1] === `at most ${MAX_ATTACH} pages on a session`));
  t.sessions.stop();
  const t2 = setup();
  const keys = Array.from({ length: 9 }, (_, i) => String.fromCharCode(97 + i).repeat(52));
  const opened = keys.map((k) => openPerson(t2, { session: k }));
  await within(opened[8].ran, "the ninth session's refusal");
  assert.deepEqual(opened[8].s.closes, [["error", "at most 8 named sessions on this host"]]);
  t2.sessions.stop();
});

test("the idle grace: with no page left the child lives idleMs, then ends (TERM to its group); a page back within it keeps it", async () => {
  const t = setup({ idleMs: 300 });
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.end();
  await new Promise((r) => setTimeout(r, 100));
  const b = openPerson(t);
  await until(() => b.s.sent.some((m) => m.opened), "b opened on the same child");
  assert.equal(t.pids.size, 1);
  b.s.end();
  await until(() => t.sessions._sessions.size === 0, "the session ended after its grace", 5000);
  await until(() => t.signals.includes("SIGTERM"), "the group's SIGTERM", 10000);
});

test("unnamed streams are as before: a private child each, no session table", async () => {
  const t = setup();
  const p = t.provide(host);
  assert.equal(p.accept({ lang: "sage" }), true);
  assert.equal(t.sessions._sessions.size, 0);
  void KEY2;
});

// ---- #294: a session the kernel ended while an agent's page still drains keeps its shares reachable ----------------

/** A shared session whose agent page holds replies at no credit, then the kernel ends the whole session (endall). */
async function endedWhileAgentDrains(t, hub = host) {
  const a = openPerson(t, { session: KEY }, hub);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  const ag = fakeStream();
  const agRan = t.sessions.attachAgent({ key: KEY, agent: "a1", stream: ag });
  await until(() => ag.sent.some((m) => m.opened), "the agent attached");
  ag.hold();
  const agAtt = attachmentOf(t, ag);
  for (const k of [1, 2, 3]) ag.push({ echo: k });
  await until(() => agAtt.queue.length >= 2, "the agent's replies waiting for credit");
  a.s.push({ endall: 1 });
  await until(() => t.sessions._lingering.size === 1, "the session ended, the agent's page still draining");
  return { a, ag, agRan };
}

test("#294: the kernel ended the session while the agent's page waits for credit: Stop sharing still revokes, at once, and nothing more reaches it", async () => {
  const t = setup();
  const { a, ag, agRan } = await endedWhileAgentDrains(t);
  assert.deepEqual(t.sessions.unshare({ key: KEY, agent: "a1", hub: host }).revoked, true);
  assert.deepEqual(ag.closes, [["error", "revoked: stop sharing"]]);
  assert.equal(t.sessions._lingering.size, 0, "its shares gone with its last agent page");
  ag.release();
  await within(agRan, "the agent's end");
  assert.ok(!ag.sent.some((m) => m.echoed === 2 || m.echoed === 3 || m.exit), "nothing after the revoke");
  await within(a.ran, "a's end");
  t.sessions.stop();
});

test("#294: the share's window ends while the ended session's agent page waits for credit: revoked, closed error at once", async () => {
  const T0 = 1_800_000_000_000;
  const c = fakeClock(T0);
  const t = setup({}, c);
  const { ag, agRan } = await endedWhileAgentDrains(t, { scope: "host", record: { not_after_ms: T0 + 3_600_000 } });
  const expiry = c.long.find((h) => h.live);
  assert.ok(expiry, "the share's expiry is still armed after the session's end");
  c.t = T0 + 3_600_000; expiry.live = false; expiry.f();
  assert.deepEqual(ag.closes, [["error", "revoked: the sharing session expired"]]);
  ag.release();
  await within(agRan, "the agent's end");
  assert.ok(!ag.sent.some((m) => m.echoed === 2 || m.echoed === 3), "nothing after the expiry");
  t.sessions.stop();
});

test("#294: once the ended session's agent page is done, its shares go too: nothing lingers, no timer is left", async () => {
  const T0 = 1_800_000_000_000;
  const c = fakeClock(T0);
  const t = setup({}, c);
  const { ag, agRan } = await endedWhileAgentDrains(t, { scope: "host", record: { not_after_ms: T0 + 3_600_000 } });
  ag.release();
  await within(agRan, "the agent's page delivered, then its end");
  assert.ok([1, 2, 3].every((k) => ag.sent.some((m) => m.echoed === k)), "every reply the share allowed");
  assert.deepEqual(ag.closes.at(-1), ["done"]);
  assert.equal(t.sessions._lingering.size, 0);
  assert.equal(t.sessions.unshare({ key: KEY, agent: "a1", hub: host }).revoked, false, "no share left to stop");
  assert.equal(c.long.filter((h) => h.live).length, 0, "the expiry timer cleared");
  t.sessions.stop();
});

// ---- #293: the guards from #289's reviews, one row each -----------------------------------------------------------

test("#293 1: two person pages that each shared, both closed done: no share is left live", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  t.sessions.share({ key: KEY, agent: "a2", owner: attachmentOf(t, b.s) });
  a.s.endDone(); b.s.endDone();
  await until(() => t.sessions.list("a1").length === 0 && t.sessions.list("a2").length === 0, "no share live");
  assert.equal(t.sessions._sessions.get(KEY)?.shares.size ?? 0, 0);
  t.sessions.stop();
});

test("#293 2: a page closed done gets no more replies, even while its kept messages are still being written", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  a.s.push({ sip: 1 }); // (the child now reads fd 3 in sips, so the feed is still writing kept messages for a while)
  await until(() => a.s.sent.some((m) => m.sip), "the child sipping");
  let sendsAfter = 0, closedDone = false;
  const send = a.s.send.bind(a.s);
  a.s.send = (bytes) => { if (closedDone) sendsAfter++; return send(bytes); };
  const pad = "y".repeat(256 * 1024);
  for (let k = 0; k < 24; k++) a.s.push({ echo: pad, k });
  closedDone = true;
  a.s.endDone(); // (its kept messages still reach the child, which answers each while the feed is still writing)
  const att = attachmentOf(t, a.s);
  await until(() => !attachmentOf(t, a.s), "the feed done with the kept messages", 30000);
  assert.ok(att, "it was attached while the replies came");
  assert.equal(sendsAfter, 0, `${sendsAfter} sends to a page closed done`);
  t.sessions.stop();
});

test("#293 3: in the engine's exit window, the share op's lookup still finds the person page", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  const old = t.sessions._sessions.get(KEY);
  a.s.push({ late_die: 1500 });
  await until(() => old.exited, "the engine exited, fd 3 still held");
  assert.equal(t.sessions._sessions.get(KEY), undefined, "out of the table");
  assert.equal(t.sessions.personAttachment(host, a.s.id, KEY), attachmentOf({ sessions: { _sessions: new Map([[KEY, old]]) } }, a.s));
  t.sessions.stop();
  await within(a.ran, "a's end");
});

test("#293 4: a session in its exit window still holds its place: with eight, a ninth key is refused until it ends", async () => {
  const t = setup();
  const keys = Array.from({ length: MAX_SESSIONS }, (_, i) => String.fromCharCode(97 + i).repeat(52));
  const pages = keys.map((k) => openPerson(t, { session: k }));
  await until(() => pages.every((x) => x.s.sent.some((m) => m.opened)), "eight opened");
  const old = t.sessions._sessions.get(keys[0]);
  pages[0].s.push({ late_die: 3000 });
  await until(() => old.exited, "the first in its exit window");
  const ninth = openPerson(t, { session: "z".repeat(52) });
  await within(ninth.ran, "the ninth's refusal");
  assert.deepEqual(ninth.s.closes, [["error", `at most ${MAX_SESSIONS} named sessions on this host`]]);
  t.sessions.stop();
});

test("#293 5: a feed waiting for fd 3's room ends at its page's own end, and at the session's close", async () => {
  const t = setup();
  const a = openPerson(t), b = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened) && b.s.sent.some((m) => m.opened), "opened");
  a.s.push({ deaf: 1 });
  await until(() => a.s.sent.some((m) => m.deaf), "the child stopped reading");
  const pad = "x".repeat(1024 * 1024);
  for (let i = 0; i < 6; i++) { a.s.push({ echo: pad, i }); b.s.push({ echo: pad, i }); }
  await until(() => t.sessions._sessions.get(KEY).full, "fd 3 full");
  await new Promise((r) => setTimeout(r, 300));
  a.s.end(); // (the page's cancel, while its feed waits)
  await within(a.ran, "a's feed ended at its own end", 5000);
  t.sessions.stop(); // (the session's close, while b's feed waits)
  await within(b.ran, "b's feed ended at the session's close", 5000);
});

test("#293 6: Stop sharing revokes every share the caller made: on the key's exiting session and on its re-opened one", async () => {
  const t = setup();
  const a = openPerson(t);
  await until(() => a.s.sent.some((m) => m.opened), "opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, a.s) });
  const old = t.sessions._sessions.get(KEY);
  a.s.push({ late_die: 3000 });
  await until(() => old.exited, "the first session in its exit window");
  const b = openPerson(t); // (the same person's hub session re-opens the key)
  await until(() => b.s.sent.some((m) => m.opened), "b opened");
  t.sessions.share({ key: KEY, agent: "a1", owner: attachmentOf(t, b.s) });
  const fresh = t.sessions._sessions.get(KEY);
  assert.ok(old.shares.has("a1") && fresh.shares.has("a1"), "a share on each");
  assert.equal(t.sessions.unshare({ key: KEY, agent: "a1", hub: host }).revoked, true);
  assert.ok(!old.shares.has("a1") && !fresh.shares.has("a1"), "both revoked");
  t.sessions.stop();
});

test("host.json's kernel_sessions_max: the table's cap in force; a session past it is refused in its words", async () => {
  assert.equal(setup().sessions.maxSessions, MAX_SESSIONS, "none given: the module's");
  const t = setup({ maxSessions: 2 });
  assert.equal(t.sessions.maxSessions, 2);
  const pages = ["a", "b"].map((c) => openPerson(t, { session: c.repeat(52) }));
  await until(() => pages.every((x) => x.s.sent.some((m) => m.opened)), "two opened");
  const third = openPerson(t, { session: "z".repeat(52) });
  await within(third.ran, "the third's refusal");
  assert.deepEqual(third.s.closes, [["error", "at most 2 named sessions on this host"]]);
  t.sessions.stop();
});
