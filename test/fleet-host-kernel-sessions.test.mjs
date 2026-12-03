// UNREVIEWED (tech debt, tracked in sagemathinc/sagebrush#3404): the host's shared kernel sessions
// (lib/fleet/host/kernel-sessions.mjs) against a stand-in `--gateway-fd 3 --pages` child (test/helpers/
// fake-gateway-pages.mjs) under the real shell leader. Every signal goes through a killGroup that only passes the group
// of a leader this test spawned (the shared uid: never a sweep, never another process).
// (Linux only, as the host is: process groups and a shell leader)
import { test } from "./host-linux-only.mjs";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { kernelProvider, metaError } from "../lib/fleet/host/kernel-provider.mjs";
import { kernelSessions, MAX_ATTACH } from "../lib/fleet/host/kernel-sessions.mjs";

const FAKE = fileURLToPath(new URL("./helpers/fake-gateway-pages.mjs", import.meta.url));
const enc = new TextEncoder(), dec = new TextDecoder();
const KEY = "a".repeat(52), KEY2 = "b".repeat(52);

function fakeStream() {
  const q = [], waiters = [];
  let done = false, closedRes;
  const s = {
    id: 7, sent: [], closes: [], closed: new Promise((r) => (closedRes = r)),
    push(m) { const b = typeof m === "string" ? enc.encode(m) : enc.encode(JSON.stringify(m)); if (waiters.length) waiters.shift()({ value: b, done: false }); else q.push(b); },
    end() { done = true; closedRes(); while (waiters.length) waiters.shift()({ value: undefined, done: true }); },
    send(bytes) { s.sent.push(JSON.parse(dec.decode(bytes))); return Promise.resolve(); },
    close(reason, detail) { s.closes.push(detail === undefined ? [reason] : [reason, detail]); s.end(); },
    [Symbol.asyncIterator]() {
      return { next: () => q.length ? Promise.resolve({ value: q.shift(), done: false }) : done ? Promise.resolve({ value: undefined, done: true }) : new Promise((r) => waiters.push(r)) };
    },
  };
  return s;
}

/** A provider with a session table whose children are the fake pages gateway; signals only to its own leaders. */
function setup(extra = {}) {
  const pids = new Set(), signals = [], logs = [], audits = [];
  const o = { cmd: [process.execPath, FAKE], log: (l) => logs.push(l), audit: (l) => audits.push(l), ...extra };
  // (a clock that counts the table's long timers, the idle grace and share expiry: none may outlive stop())
  const long = new Set();
  const clock = {
    setTimeout: (f, ms) => { const h = setTimeout(() => { long.delete(h); f(); }, ms); if (ms >= 60_000) long.add(h); return h; },
    clearTimeout: (h) => { long.delete(h); clearTimeout(h); },
    now: () => Date.now(),
  };
  const deps = {
    clock,
    spawn: (cmd, args, opts) => { const c = spawn(cmd, args, opts); pids.add(c.pid); return c; },
    killGroup: (pgid, sig) => { assert.ok(pids.has(pgid), `a signal for a group this test didn't start: ${pgid}`); signals.push(sig); try { process.kill(-pgid, sig); } catch {} },
  };
  const sessions = kernelSessions(o, deps);
  const provide = kernelProvider({ ...o, sessions, spawn: deps.spawn, killGroup: deps.killGroup });
  return { sessions, provide, pids, signals, logs, audits, longTimers: () => long.size };
}
const host = { scope: "host", record: { not_after_ms: Date.now() + 3600_000 } };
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
  await c.ran;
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
  assert.deepEqual(a.s.closes, [["error", "1013 slow"]]);
  b.s.push({ echo: "still here" });
  await until(() => b.s.sent.some((m) => m.echoed), "b's echo");
  b.s.push({ die: 3 });
  await until(() => b.s.closes.length === 1, "b closed");
  assert.deepEqual(b.s.closes, [["error", "the kernel exited (3)"]]);
  assert.equal(t.sessions._sessions.size, 0);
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
  await opened[8].ran;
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
