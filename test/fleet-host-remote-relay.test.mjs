// The host-local relay (lib/fleet/host/remote-relay.mjs; remote engine over the host channel d2, #7b): relay.ts's
// routing cases ported (R6) where they apply, on a temp state dir, a logical clock and recording sinks; then the
// kernel and terminal stream handlers over a stub of #8a's streams (test/helpers/fake-streams.mjs): the closed
// dispatch matrix, the scope from the signed record only, the grant's host_engine and the local narrowing, the owner's
// liveness, suspend, revocation, resume and the audit events. The dropped cases are listed by name at the end, skipped.
import assert from "node:assert/strict";
import fs, { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "./host-linux-only.mjs";
import {
  CLOSE, ENGINE_FRAME, ENGINE_PAGES, HostRelay, PAGE_OPS, PEER_OPS, PEER_WINDOW, RELAY_CAPS, RELAY_LIMITS, STREAM_SCOPES,
  admitType, classifyPeer, grantHostEngine, hasRelayKey, parseControl, registerRemote, streamClose, verifiedScope,
} from "../lib/fleet/host/remote-relay.mjs";
import { fakeStreams } from "./helpers/fake-streams.mjs";
import { sessionScope as coreSessionScope } from "../lib/fleet/index.mjs";

const prefixedBytes = (gen, body) => new Uint8Array([...Buffer.from(`${gen}\n`), ...body]);
const settle = () => new Promise((r) => { setImmediate(r); });
const sink = () => ({ sent: [], closed: null, send(t) { this.sent.push(t); }, close(code, reason) { this.closed = { code, reason }; } });
const controls = (s) => s.sent.filter((t) => t.startsWith('{"relay":"')).map((t) => JSON.parse(t));
const apps = (s) => s.sent.filter((t) => !t.startsWith('{"relay":"'));

function setup(t, o = {}) {
  const top = mkdtempSync(join(tmpdir(), "sb-remote-relay-"));
  t.after(() => rmSync(top, { recursive: true, force: true }));
  let clock = 1_000_000, tok = 0;
  const x = {
    top, dir: join(top, "remote"), grant: { host_engine: true, ...(o.grant ?? {}) },
    advance(ms) { clock += ms; },
  };
  x.make = () => new HostRelay({
    dir: x.dir, now: () => clock, token: () => `tok${String(++tok).padStart(19, "0")}`, hostGrant: () => x.grant,
    rate: o.rate ?? { rate: 1e9, burst: 1e9 }, localEngine: o.localEngine ?? true, engine: o.engine ?? true,
  });
  x.relay = x.make();
  x.runner = sink();
  x.leg = x.relay.attachRunner(x.runner);
  x.page = (chan = "terminal", more = {}) => {
    const s = sink();
    const r = x.relay.openPage({ chan, sink: s, ...(chan === "engine" ? { nb: "nb1", entry: "python" } : {}), ...more });
    return { s, ...r };
  };
  return x;
}

// ---- the grammar -----------------------------------------------------------------------------------------------------

test("controls: strict, by the exact prefix, each op from its own side", () => {
  assert.deepEqual(parseControl('{"relay":"ping"}', PEER_OPS), { relay: "ping" });
  assert.deepEqual(parseControl('{"relay":"close","gen":7}', PEER_OPS), { relay: "close", gen: 7 });
  assert.ok(parseControl('{"relay":"ack","r":"AAAAAAAAAAAAAAAAAAAAAA"}', PAGE_OPS));
  for (const bad of [
    '{ "relay":"ping"}', '{"relay": "ping"}', '{"relay":"ping" }', '{"relay":"ping","x":1}', '{"gen":1,"relay":"close"}',
    '{"relay":"close","gen":0}', '{"relay":"close","gen":1.5}', '{"relay":"close","gen":1.0}', '{"relay":"close","gen":"1"}',
    '{"relay":"close","gen":9007199254740992}', '{"relay":"close","gen":1,"gen":2}', '{"relay":"p\\u0069ng"}',
    '{"relay":"nope"}', '{"relay":"ack","r":"short"}', '{"relay":"ack","r":"AAAAAAAAAAAAAAAAAAAA+/"}', '{"relay":"ping"',
    `{"relay":"ack","r":"${"A".repeat(300)}"}`, '["relay"]', '{"relay":"close"}',
  ]) assert.equal(parseControl(bad, PEER_OPS), null, bad);
  // (a page may not send the runner's close; the runner may not send the relay's page-open)
  assert.equal(parseControl('{"relay":"close","gen":1}', PAGE_OPS), null);
  assert.equal(parseControl('{"relay":"page-open","conn":"a","kind":"runner","chan":"terminal","gen":1}', PEER_OPS), null);
  assert.equal(parseControl('{"relay":"ping"}', { constructor: [] }), null);
});

test("the runner's application messages: the generation prefix, canonical", () => {
  assert.deepEqual(classifyPeer("12\nhello"), { gen: 12, payload: "hello" });
  assert.deepEqual(classifyPeer("1\n"), { gen: 1, payload: "" });
  for (const bad of ["0\nx", "01\nx", "1x\n", "1", "\nx", "-1\nx", "12345678901234567\nx", "9007199254740992\nx", " 1\nx"]) assert.equal(classifyPeer(bad), null, bad);
});

test("R17-CONTROL: a top-level relay key, and only a top-level one", () => {
  assert.equal(hasRelayKey('{"relay":1}'), true);
  assert.equal(hasRelayKey('{"a":1,"relay":"x"}'), true);
  assert.equal(hasRelayKey('{"r\\u0065lay":1}'), true);
  assert.equal(hasRelayKey('{"a":{"relay":1}}'), false);
  assert.equal(hasRelayKey('["relay"]'), false);
  assert.equal(hasRelayKey("plain relay text"), false);
});

// ---- routing ---------------------------------------------------------------------------------------------------------

test("a page's open: page-open to the runner, its generation on every message both ways", (t) => {
  const x = setup(t);
  const { s, page } = x.page("terminal");
  assert.equal(page.gen, 1);
  const [open] = controls(x.runner);
  assert.deepEqual(Object.keys(open), ["relay", "conn", "kind", "chan", "gen"]);
  assert.equal(open.relay, "page-open");
  assert.equal(open.chan, "terminal");
  assert.match(open.conn, /^[A-Za-z0-9_-]{16}$/);
  page.receive('{"keys":"ls\\n"}');
  assert.equal(apps(x.runner).at(-1), '1\n{"keys":"ls\\n"}');
  x.leg.receive('1\n{"out":"a b"}');
  assert.deepEqual(apps(s), ['{"out":"a b"}']);
});

test("an engine page: its identity in page-open, and the page told its sgen and cgen", (t) => {
  const x = setup(t);
  const { s, page } = x.page("engine", { nb: "nb_A-1", entry: "sagebrush-sage" });
  const open = controls(x.runner)[0];
  assert.deepEqual(Object.keys(open), ["relay", "conn", "kind", "chan", "gen", "nb", "entry", "sgen", "cgen"]);
  assert.deepEqual({ ...open, conn: 0 }, { relay: "page-open", conn: 0, kind: "runner", chan: "engine", gen: 1, nb: "nb_A-1", entry: "sagebrush-sage", sgen: 1, cgen: 1 });
  assert.equal(s.sent[0], '{"relay":"engine","sgen":1,"cgen":1}');
  assert.equal(page.sgen, 1);
});

test("an engine page's meta: nb and entry checked", (t) => {
  const x = setup(t);
  for (const [nb, entry] of [["", "python"], ["a".repeat(44), "python"], ["a/b", "python"], ["nb", "bash"], ["nb", undefined], [1, "python"]]) {
    const r = x.page("engine", { nb, entry });
    assert.equal(r.error?.code, 1008, `${nb} ${entry}`);
  }
  assert.equal(x.relay.genHigh, 0);
});

test("generations: monotonic, persisted before use, never reused across a restart", (t) => {
  const x = setup(t);
  x.page("terminal");
  const b = x.page("terminal");
  b.page.gone();
  x.page("engine");
  assert.equal(fs.readFileSync(join(x.dir, "gen"), "utf8"), "3\n");
  assert.equal(fs.statSync(join(x.dir, "gen")).mode & 0o777, 0o600);
  const again = x.make();
  again.attachRunner(sink());
  const r = again.openPage({ chan: "terminal", sink: sink() });
  assert.equal(r.page.gen, 4);
  // (sgen: per notebook, persisted, increasing)
  const e = again.openPage({ chan: "engine", nb: "nb1", entry: "python", sink: sink() });
  assert.equal(e.page.sgen, 2);
  assert.equal(again.openPage({ chan: "engine", nb: "nb2", entry: "python", sink: sink() }).page.sgen, 1);
  // (a damaged high-water mark is never guessed at)
  fs.writeFileSync(join(x.dir, "gen"), "x\n");
  assert.throws(() => x.make());
});

// ---- H1 (SEC B): the persisted generations fail closed on any damage, and refuse to advance at the maximum -------------

test("H1: sgen.json checked whole at load: corrupt JSON, a string, a negative, zero, a fraction, an unsafe number, a bad key refuse to load", (t) => {
  const x = setup(t);
  assert.equal(x.page("engine", { nb: "nb" }).page.sgen, 1);
  assert.equal(x.page("engine", { nb: "nb" }).page.sgen, 2);
  const path = join(x.dir, "sgen.json");
  assert.deepEqual(JSON.parse(fs.readFileSync(path, "utf8")), { nb: 2 });
  // (SEC B's reproducer: a damaged value no longer reads as 0, so sgen 1 is never handed out again)
  for (const bad of ['{"nb":"damaged"}', "{", "", "null", "[]", '"x"', '{"nb":-1}', '{"nb":0}', '{"nb":1.5}', '{"nb":9007199254740992}',
    '{"nb":1e400}', '{"nb":null}', '{"nb":true}', '{"a/b":1}', '{"":1}', `{"${"n".repeat(44)}":1}`, '{"nb":2,"x y":3}', '{"nb":{"n":1}}']) {
    fs.writeFileSync(path, bad);
    assert.throws(() => x.make(), undefined, bad);
  }
  fs.writeFileSync(path, '{"nb":2}');
  const again = x.make();
  again.attachRunner(sink());
  assert.equal(again.openPage({ chan: "engine", nb: "nb", entry: "python", sink: sink() }).page.sgen, 3);
  // (a notebook id that is also an Object.prototype name is just a key)
  assert.equal(again.openPage({ chan: "engine", nb: "__proto__", entry: "python", sink: sink() }).page.sgen, 1);
  assert.equal(x.make().sgens.__proto__, 1);
});

test("H1: at the maximum, sgen and gen refuse to advance; nothing is written and no generation is reused", (t) => {
  const x = setup(t);
  const sg = join(x.dir, "sgen.json"), gp = join(x.dir, "gen");
  fs.writeFileSync(sg, `{"nb":${Number.MAX_SAFE_INTEGER}}`);
  const r = x.make();
  r.attachRunner(sink());
  assert.equal(r.openPage({ chan: "engine", nb: "nb", entry: "python", sink: sink() }).error.code, 1011);
  assert.equal(fs.readFileSync(sg, "utf8"), `{"nb":${Number.MAX_SAFE_INTEGER}}`);
  assert.equal(r.openPage({ chan: "engine", nb: "other", entry: "python", sink: sink() }).page.sgen, 1);
  fs.writeFileSync(gp, `${Number.MAX_SAFE_INTEGER}\n`);
  const g = x.make();
  const rs = sink();
  g.attachRunner(rs);
  assert.equal(g.openPage({ chan: "terminal", sink: sink() }).error.code, 1011);
  assert.equal(fs.readFileSync(gp, "utf8"), `${Number.MAX_SAFE_INTEGER}\n`);
  assert.equal(rs.sent.length, 0);
  for (const bad of ["9999999999999999\n", "9007199254740992\n", "-1\n", "x\n", "01\n"]) {
    fs.writeFileSync(gp, bad);
    assert.throws(() => x.make(), undefined, bad);
  }
});

// ---- H2 (SEC B): asynchronous sends, serialized per leg; a lost send fails its leg, and nothing after it crosses -------

/** A sink whose sends are promises the test settles: each send waits in `calls` until ok(i) or fail(i). */
const asyncSink = () => {
  const s = { sent: [], calls: [], closed: null };
  s.send = (m) => new Promise((resolve, reject) => { s.calls.push({ m, resolve, reject }); });
  s.close = (code, reason) => { s.closed = { code, reason }; };
  s.ok = () => { const c = s.calls.shift(); s.sent.push(c.m); c.resolve(); };
  s.fail = () => { const c = s.calls.shift(); c.reject(Object.assign(new Error("the stream's queue is full"), { code: "limit" })); };
  return s;
};
const noUnhandled = (t) => {
  const seen = [];
  const on = (e) => seen.push(e);
  process.on("unhandledRejection", on);
  t.after(() => process.off("unhandledRejection", on));
  return seen;
};

test("H2: a page sink that rejects: its page ends 1013 with page-close, and no later message is delivered", async (t) => {
  const seen = noUnhandled(t);
  const x = setup(t);
  const s = asyncSink();
  const { page } = x.relay.openPage({ chan: "terminal", sink: s });
  for (const i of [1, 2, 3, 4, 5]) x.leg.receive(`${page.gen}\nm${i}`);
  assert.equal(s.calls.length, 1); // (one send at a time: the next waits for this one)
  s.ok(); await settle();
  s.ok(); await settle();
  s.fail(); await settle(); // (m3 lost)
  assert.deepEqual(s.sent, ["m1", "m2"]);
  assert.equal(s.calls.length, 0); // (m4 and m5 were never handed to the sink)
  assert.deepEqual(s.closed, { code: 1013, reason: "the page isn't reading" });
  assert.deepEqual(controls(x.runner).at(-1), { relay: "page-close", conn: controls(x.runner)[0].conn, gen: page.gen });
  x.leg.receive(`${page.gen}\nm6`);
  assert.deepEqual(controls(x.runner).at(-1), { relay: "dropped", gen: page.gen, bytes: 2 });
  assert.equal(s.calls.length, 0);
  await settle();
  assert.deepEqual(seen, []);
});

test("H2: a full queue (a send that never completes) holds what follows within the window, then the sender closes 1013; a late rejection crosses nothing", async (t) => {
  const seen = noUnhandled(t);
  const x = setup(t);
  const s = asyncSink();
  const { page } = x.relay.openPage({ chan: "terminal", sink: s });
  const chunk = "f".repeat(60000);
  let n = 0;
  while (!x.runner.closed && n++ < 100) x.leg.receive(`${page.gen}\n${chunk}`);
  assert.equal(x.runner.closed.code, 1013); // (relay.ts: the receiver isn't reading, its sender closed)
  assert.equal(s.closed.code, CLOSE.runnerGone);
  assert.equal(s.calls.length, 1);
  assert.equal(s.sent.length, 0);
  s.fail();
  await settle();
  assert.equal(s.calls.length, 0);
  assert.equal(s.sent.length, 0);
  assert.deepEqual(seen, []);
});

test("H2: a sink that throws, and a runner sink that rejects: each fails its own leg 1013, no unhandled rejection", async (t) => {
  const seen = noUnhandled(t);
  const x = setup(t);
  const s = { closed: null, send() { throw new Error("gone"); }, close(code) { this.closed = { code }; } };
  const { page } = x.relay.openPage({ chan: "terminal", sink: s });
  x.leg.receive(`${page.gen}\nx`);
  assert.equal(s.closed.code, 1013);
  // (the runner leg: a rejected send ends it, and with it the pages)
  const y = setup(t);
  const r = asyncSink();
  y.relay.endRunner(y.relay.runner, 4001, "test");
  const leg = y.relay.attachRunner(r);
  const p = sink();
  y.relay.openPage({ chan: "terminal", sink: p }); // (page-open: the runner's first send, pending)
  y.relay.openPage({ chan: "terminal", sink: sink() });
  assert.equal(r.calls.length, 1);
  r.fail();
  await settle();
  assert.equal(r.closed.code, 1013);
  assert.equal(p.closed.code, CLOSE.runnerGone);
  assert.equal(r.calls.length, 0);
  leg.receive('{"relay":"ping"}');
  assert.equal(r.calls.length, 0);
  assert.deepEqual(seen, []);
});

test("H2: the runner's close {gen} is graceful: what it sent first is delivered, then the close", async (t) => {
  const x = setup(t);
  const s = asyncSink();
  const { page } = x.relay.openPage({ chan: "terminal", sink: s });
  x.leg.receive(`${page.gen}\na`);
  x.leg.receive(`${page.gen}\nb`);
  x.leg.receive(`{"relay":"close","gen":${page.gen}}`);
  assert.equal(s.closed, null);
  s.ok(); await settle();
  s.ok(); await settle();
  assert.deepEqual(s.sent, ["a", "b"]);
  assert.deepEqual(s.closed, { code: CLOSE.closedByPeer, reason: "closed by the remote" });
  // (any other end is at once: what waits is dropped)
  const t2 = asyncSink();
  const q = x.relay.openPage({ chan: "terminal", sink: t2 }).page;
  x.leg.receive(`${q.gen}\na`);
  x.leg.receive(`${q.gen}\nb`);
  x.relay.setLocalEngine(false);
  assert.equal(t2.closed.code, CLOSE.engineOff);
  t2.ok(); await settle();
  assert.deepEqual(t2.sent, ["a"]);
  assert.equal(t2.calls.length, 0);
});

test("the newer page for a notebook replaces the older: its page-close first, 4009", (t) => {
  const x = setup(t);
  const a = x.page("engine");
  const other = x.page("engine", { nb: "nb2" });
  const b = x.page("engine", { entry: "sagebrush-python" });
  assert.deepEqual(a.s.closed, { code: CLOSE.replaced, reason: "opened in another page" });
  assert.equal(other.s.closed, null);
  const ops = controls(x.runner).map((c) => `${c.relay}:${c.gen}`);
  assert.deepEqual(ops, ["page-open:1", "page-open:2", "page-close:1", "page-open:3"]);
  assert.equal(b.page.sgen, 2);
  // (a late runner message for the old page: dropped, not delivered)
  x.leg.receive("1\nlate");
  assert.deepEqual(controls(x.runner).at(-1), { relay: "dropped", gen: 1, bytes: 4 });
  assert.equal(apps(a.s).length, 0);
});

test("terminal pages: at most 4; the fifth refused limit, nothing sent, no generation used", (t) => {
  const x = setup(t);
  const four = [1, 2, 3, 4].map(() => x.page("terminal"));
  assert.ok(four.every((p) => p.page));
  const n = x.runner.sent.length;
  const fifth = x.page("terminal");
  assert.equal(fifth.refused, "limit");
  assert.equal(fifth.page, undefined);
  assert.equal(x.runner.sent.length, n);
  assert.equal(x.relay.genHigh, 4);
  four[0].page.gone();
  assert.ok(x.page("terminal").page);
});

test("engine pages: at most ENGINE_PAGES notebooks; a notebook replacing its own page is never refused", (t) => {
  const x = setup(t);
  for (let i = 0; i < ENGINE_PAGES; i++) assert.ok(x.page("engine", { nb: `n${i}` }).page);
  assert.equal(x.page("engine", { nb: "one-more" }).refused, "limit");
  assert.ok(x.page("engine", { nb: "n0" }).page);
});

test("no runner: the page ends 4001 at the open", (t) => {
  const x = setup(t);
  x.leg.gone();
  assert.deepEqual(x.page("terminal").error, { code: CLOSE.runnerGone, reason: "the remote isn't connected" });
});

test("caps per channel and direction, in UTF-8 bytes: 1009", (t) => {
  const x = setup(t);
  // (kernel: page -> runner 2.25 MiB + 64 KiB, runner -> page 1 MiB)
  assert.deepEqual([RELAY_CAPS.kernel.pageToPeer, RELAY_CAPS.kernel.peerToPage], [Math.round(2.25 * 1024 * 1024) + 65536, 1048576]);
  const kp = x.page("kernel");
  kp.page.receive("k".repeat(RELAY_CAPS.kernel.pageToPeer));
  assert.equal(kp.s.closed, null);
  kp.page.receive("k".repeat(RELAY_CAPS.kernel.pageToPeer + 1));
  assert.equal(kp.s.closed.code, 1009);
  const kq = x.page("kernel");
  x.leg.receive(`${kq.page.gen}\n${"o".repeat(1048576)}`);
  assert.equal(kq.s.closed, null);
  const tp = x.page("terminal");
  const n0 = apps(x.runner).length;
  tp.page.receive("x".repeat(RELAY_CAPS.terminal.pageToPeer));
  assert.equal(apps(x.runner).length, n0 + 1);
  tp.page.receive("é".repeat(32769)); // (65538 bytes)
  assert.equal(tp.s.closed.code, 1009);
  assert.equal(controls(x.runner).at(-1).relay, "page-close");
  const ep = x.page("engine");
  ep.page.receive("y".repeat(ENGINE_FRAME));
  assert.equal(ep.s.closed, null);
  ep.page.receive("y".repeat(ENGINE_FRAME + 1));
  assert.equal(ep.s.closed.code, 1009);
  // (the runner's: over a terminal page's cap closes the runner leg, and with it every page, 4001)
  const t2 = x.page("terminal");
  x.leg.receive(`${t2.page.gen}\n${"z".repeat(65537)}`);
  assert.equal(x.runner.closed.code, 1009);
  assert.equal(t2.s.closed.code, CLOSE.runnerGone);
});

test("binary: none from the runner where no engine pages are served (1003), and no engine page then", (t) => {
  const x = setup(t, { engine: false });
  assert.equal(x.page("engine").error.code, 1008);
  const p = x.page("terminal");
  p.page.receive(new Uint8Array([1, 2]));
  assert.equal(p.s.closed.code, 1003);
  x.leg.receive(new Uint8Array([0x31, 0x0a, 1]));
  assert.equal(x.runner.closed.code, 1003);
});

test("binary with engine pages: prefixed both ways for an engine page; another page's binary is refused", (t) => {
  const x = setup(t);
  const e = x.page("engine");
  const k = x.page("kernel");
  e.page.receive(new Uint8Array([0, 255, 10]));
  const out = x.runner.sent.at(-1);
  assert.ok(out instanceof Uint8Array);
  assert.deepEqual([...out], [0x31, 0x0a, 0, 255, 10]); // ("1\n" then the bytes)
  x.leg.receive(new Uint8Array([0x31, 0x0a, 9, 8]));
  assert.deepEqual([...e.s.sent.at(-1)], [9, 8]);
  // (a page that isn't an engine page sends no binary: 1003; a binary for it from the runner: the runner 1008)
  k.page.receive(new Uint8Array([1]));
  assert.equal(k.s.closed.code, 1003);
  const t2 = x.page("terminal");
  x.leg.receive(prefixedBytes(t2.page.gen, [1]));
  assert.equal(x.runner.closed.code, 1008);
  // (a binary with no generation prefix: 1008)
  const y = setup(t);
  y.leg.receive(new Uint8Array([0x30, 0x0a, 1]));
  assert.equal(y.runner.closed.code, 1008);
  // (one for no page: dropped {gen, bytes})
  const z = setup(t);
  z.leg.receive(new Uint8Array([0x37, 0x0a, 1, 2, 3]));
  assert.deepEqual(controls(z.runner).at(-1), { relay: "dropped", gen: 7, bytes: 3 });
});

test("the kernel channel (M1's kernel stream): one page; a newer one replaces the older, its page-close first", (t) => {
  const x = setup(t);
  const a = x.page("kernel");
  const open = controls(x.runner)[0];
  assert.deepEqual({ ...open, conn: 0 }, { relay: "page-open", conn: 0, kind: "runner", chan: "kernel", gen: 1 });
  const b = x.page("kernel");
  assert.deepEqual(a.s.closed, { code: CLOSE.replaced, reason: "opened in another page" });
  assert.equal(streamClose(CLOSE.replaced, "x").reason, "superseded");
  assert.deepEqual(controls(x.runner).map((c) => `${c.relay}:${c.gen}`), ["page-open:1", "page-close:1", "page-open:2"]);
  assert.equal(b.s.closed, null);
  assert.deepEqual(x.relay.livePages().map((p) => p.gen), [2]);
});

test("R17-CONTROL: a page's application message with a top-level relay key is refused 1008, never forwarded", (t) => {
  const x = setup(t);
  const p = x.page("terminal");
  const n = x.runner.sent.length;
  p.page.receive('{"data":"x","relay":"page-close"}');
  assert.equal(p.s.closed.code, 1008);
  assert.equal(apps(x.runner).length, 0);
  assert.equal(x.runner.sent.slice(n).map((t) => JSON.parse(t).relay).join(), "page-close");
  // (a forged control by its prefix: strict-parsed as the page's own ops, and refused)
  const q = x.page("terminal");
  q.page.receive('{"relay":"page-open","gen":9}');
  assert.equal(q.s.closed.code, 1008);
  // (nested is the page's business)
  const r = x.page("terminal");
  r.page.receive('{"a":{"relay":1}}');
  assert.equal(r.s.closed, null);
  assert.equal(apps(x.runner).at(-1), `${r.page.gen}\n{"a":{"relay":1}}`);
});

test("the runner: a malformed control or an unprefixed message is 1008, and its pages end 4001", (t) => {
  for (const bad of ['{"relay":"close","gen":1,"x":2}', "hello", '{"relay":"page-open","gen":1}']) {
    const x = setup(t);
    const p = x.page("terminal");
    x.leg.receive(bad);
    assert.equal(x.runner.closed.code, 1008, bad);
    assert.equal(p.s.closed.code, CLOSE.runnerGone);
    assert.equal(x.relay.runner, null);
  }
});

test("the runner closes one page: close {gen} ends it 4000, page-close answered; an unknown gen is ignored", (t) => {
  const x = setup(t);
  const p = x.page("terminal");
  x.leg.receive('{"relay":"close","gen":99}');
  assert.equal(x.runner.closed, null);
  x.leg.receive(`{"relay":"close","gen":${p.page.gen}}`);
  assert.deepEqual(p.s.closed, { code: CLOSE.closedByPeer, reason: "closed by the remote" });
  assert.equal(controls(x.runner).at(-1).relay, "page-close");
  assert.equal(streamClose(4000, "x").reason, "done");
});

test("a page's own close sends page-close once; the runner's leg loss ends the pages without one", (t) => {
  const x = setup(t);
  const a = x.page("terminal"), b = x.page("terminal");
  a.page.gone();
  a.page.gone();
  assert.equal(controls(x.runner).filter((c) => c.relay === "page-close").length, 1);
  const n = x.runner.sent.length;
  x.leg.gone();
  assert.equal(b.s.closed.code, CLOSE.runnerGone);
  assert.equal(x.runner.sent.length, n);
});

test("receipts and windows: a receipt every quarter window; acks cumulative, own tokens only", (t) => {
  const x = setup(t);
  const p = x.page("terminal"); // (window 1 MiB: a receipt every 256 KiB charged)
  const chunk = "q".repeat(60000);
  for (let i = 0; i < 5; i++) x.leg.receive(`${p.page.gen}\n${chunk}`);
  const rc = controls(p.s).filter((c) => c.relay === "receipt");
  assert.equal(rc.length, 1);
  assert.deepEqual(Object.keys(rc[0]), ["relay", "r", "upto"]);
  assert.equal(rc[0].upto, 5 * (60000 + RELAY_LIMITS.overhead));
  // (an unknown token ends the page 1008; a good one moves acked)
  p.page.receive(`{"relay":"ack","r":"${rc[0].r}"}`);
  assert.equal(x.relay.pages.get(p.page.gen).rx.acked, rc[0].upto);
  p.page.receive('{"relay":"ack","r":"AAAAAAAAAAAAAAAAAAAAAA"}');
  assert.equal(p.s.closed.code, 1008);
});

test("a receiver that doesn't read: the sender closed 1013, unsent", (t) => {
  const x = setup(t);
  const p = x.page("terminal");
  const chunk = "w".repeat(65000);
  let i = 0;
  while (!x.runner.closed && i++ < 100) x.leg.receive(`${p.page.gen}\n${chunk}`);
  assert.equal(x.runner.closed.code, 1013);
  const got = apps(p.s).length;
  assert.ok(got * (65000 + 256) <= RELAY_CAPS.terminal.window && (got + 1) * (65000 + 256) > RELAY_CAPS.terminal.window, `${got}`);
  // (the runner as receiver: its window is PEER_WINDOW, and a page that overruns it is the one closed)
  const y = setup(t);
  const e = y.page("engine");
  const big = "b".repeat(1024 * 1024);
  let j = 0;
  while (!e.s.closed && j++ < 20) e.page.receive(big);
  assert.equal(e.s.closed.code, 1013);
  assert.equal(y.runner.closed, null);
  assert.ok(apps(y.runner).length * (1024 * 1024 + 256) <= PEER_WINDOW);
  // (the runner acks its receipts and the window opens again)
  const z = setup(t);
  const f = z.page("engine");
  for (let k = 0; k < 20; k++) {
    f.page.receive(big);
    for (const c of controls(z.runner).filter((c) => c.relay === "receipt")) z.leg.receive(`{"relay":"ack","r":"${c.r}"}`);
    z.runner.sent = z.runner.sent.filter((t) => !t.includes('"receipt"'));
  }
  assert.equal(f.s.closed, null);
});

test("heartbeats: pings answered with a pong; a leg with no ping for 40 s is dead", (t) => {
  const x = setup(t);
  const p = x.page("terminal"), q = x.page("terminal");
  x.leg.receive('{"relay":"ping"}');
  assert.equal(x.runner.sent.at(-1), '{"relay":"pong"}');
  p.page.receive('{"relay":"ping"}');
  assert.equal(p.s.sent.at(-1), '{"relay":"pong"}');
  x.advance(30_000);
  x.leg.receive('{"relay":"ping"}');
  p.page.receive('{"relay":"ping"}');
  x.advance(15_000);
  x.relay.tick();
  assert.equal(x.runner.closed, null);
  assert.equal(p.s.closed, null);
  assert.equal(q.s.closed.code, 1001); // (no ping since its open, 45 s ago)
  x.advance(30_000);
  x.relay.tick();
  assert.equal(x.runner.closed.code, CLOSE.runnerGone);
  assert.equal(p.s.closed.code, CLOSE.runnerGone);
});

test("rate: a leg over its bucket is closed 4008", (t) => {
  const x = setup(t, { rate: { rate: 50, burst: 200 } });
  const p = x.page("terminal");
  for (let i = 0; i < 200; i++) p.page.receive("k");
  assert.equal(p.s.closed, null);
  p.page.receive("k");
  assert.equal(p.s.closed.code, 4008);
  for (let i = 0; i < 201; i++) x.leg.receive('{"relay":"ping"}');
  assert.equal(x.runner.closed.code, 4008);
});

test("suspend (R3): a suspended page's application messages are dropped and counted; its controls still answered", (t) => {
  const x = setup(t);
  let sus = true;
  const tp = x.page("terminal", { suspended: () => sus });
  const ep = x.page("engine", { suspended: () => sus });
  const n = apps(x.runner).length;
  tp.page.receive('{"keys":"rm -rf ~\\n"}');
  ep.page.receive('{"execute":"2+3"}');
  ep.page.receive('{"relay":"ping"}');
  assert.equal(apps(x.runner).length, n);
  assert.deepEqual(x.relay.stats.suspendedDrops, { kernel: 0, engine: 1, terminal: 1 });
  assert.equal(ep.s.sent.at(-1), '{"relay":"pong"}');
  sus = false;
  tp.page.receive('{"keys":"ls\\n"}');
  assert.equal(apps(x.runner).length, n + 1);
});

test("the engine right: the grant's host_engine AND the local switch; losing either ends every page engine-off", (t) => {
  assert.equal(grantHostEngine({ host_engine: true }), true);
  for (const g of [null, {}, { host_engine: false }, { host_engine: "true" }, { host_engine: 1 }]) assert.equal(grantHostEngine(g), false);
  const x = setup(t);
  const a = x.page("terminal"), b = x.page("engine");
  x.grant = { host_engine: false };
  x.relay.tick();
  assert.deepEqual(a.s.closed, { code: CLOSE.engineOff, reason: "engine-off" });
  assert.deepEqual(b.s.closed, { code: CLOSE.engineOff, reason: "engine-off" });
  assert.deepEqual(streamClose(CLOSE.engineOff, "engine-off"), { reason: "engine-off", detail: "4403 engine-off" });
  assert.equal(x.page("terminal").error.code, CLOSE.engineOff);
  x.grant = { host_engine: true };
  const c = x.page("terminal");
  x.relay.setLocalEngine(false);
  assert.equal(c.s.closed.code, CLOSE.engineOff);
  assert.equal(x.page("terminal").error.code, CLOSE.engineOff);
  x.relay.setLocalEngine(true);
  assert.ok(x.page("terminal").page);
});

// ---- the stream handlers ---------------------------------------------------------------------------------------------

const FLEET = "f".repeat(26), HOST = "h".repeat(26);
const hostRecord = (more = {}) => ({ mode: "streams", scope: "host", fleet: FLEET, host: HOST, session: "s".repeat(26), browser_gen: 42, not_after_ms: 10_000, ...more });
const WHO = { device: "d".repeat(26), label: "laptop", binding: null };
/** A session as the host's accept result carries it (acceptMessage1): mode and scope from core's sessionScope of the
 *  signed record (a refused record: null), beside the record. */
const accepted = (record) => {
  let ms = { mode: null, scope: null };
  try { ms = coreSessionScope(record); } catch { /* (refused: neither) */ }
  return { mode: ms.mode, scope: ms.scope, record };
};

function session(t, o = {}) {
  const x = o.x ?? setup(t, o);
  const streams = fakeStreams();
  const sess = { ...accepted(o.record ?? hostRecord()), ...(o.over ?? {}), signer: WHO, suspended: false };
  const events = [];
  x.ownerLive = true;
  const clock = { t: 5 };
  const ctl = registerRemote(streams, x.relay, { session: sess, isOwnerLive: () => x.ownerLive, audit: (e) => events.push(e), now: () => clock.t, ...(o.isSuspended ? { isSuspended: o.isSuspended } : {}) });
  return { x, streams, sess, events, ctl, clock };
}

test("#7b's dispatch matrix: kernel and terminal only, both host scope; nothing else is this module's to admit", () => {
  assert.deepEqual(STREAM_SCOPES, { kernel: "host", terminal: "host" });
  const agent = accepted({ mode: "streams", scope: "agent", agent: "a".repeat(26) });
  const host = accepted(hostRecord());
  assert.equal(admitType("kernel", host), null);
  assert.equal(admitType("terminal", host), null);
  assert.equal(admitType("kernel", agent), "no-engine-right");
  assert.equal(admitType("terminal", agent), "no-engine-right");
  for (const type of ["chat", "fleet", "files", "constructor", "__proto__", "toString", "", undefined]) {
    assert.equal(admitType(type, host), "unknown-type", String(type));
    assert.equal(admitType(type, agent), "unknown-type", String(type));
  }
});

test("scope from the signed record only, through core (#235): absent, unknown, drive mode or an agent field is never host", () => {
  assert.equal(verifiedScope(accepted(hostRecord())), "host");
  for (const r of [
    hostRecord({ scope: undefined }), (() => { const r = hostRecord(); delete r.scope; return r; })(), hostRecord({ scope: "HOST" }),
    hostRecord({ mode: undefined }), hostRecord({ mode: "drive" }), hostRecord({ agent: "a".repeat(26) }),
  ]) {
    assert.notEqual(verifiedScope(accepted(r)), "host", JSON.stringify(r));
    assert.equal(admitType("kernel", accepted(r)), "no-engine-right");
    assert.equal(admitType("terminal", accepted(r)), "no-engine-right");
  }
  for (const x of [null, "host", {}, { record: hostRecord() }, accepted(null)]) assert.equal(verifiedScope(x), null);
  assert.equal(verifiedScope(accepted({ mode: "streams", scope: "agent" })), null);
  assert.equal(verifiedScope(accepted({ mode: "streams", scope: "agent", agent: "a".repeat(26) })), "agent");
});

test("one definition (SEC N2): no mode laid over a result, none missing, and the scope cross-checked against the record", async (t) => {
  // (the result's mode isn't "streams" while its record says streams: refused)
  for (const over of [{ mode: "drive" }, { mode: "STREAMS" }]) {
    const s = session(t, { over });
    assert.equal(verifiedScope(s.sess), null, JSON.stringify(over));
    assert.equal((await s.streams.open("terminal", {})).refused, "no-engine-right");
    assert.equal((await s.streams.open("kernel", {})).refused, "no-engine-right");
  }
  // (mode or scope missing from the result: refused)
  for (const over of [{ mode: undefined }, { scope: undefined }, { mode: undefined, scope: undefined }]) {
    const s = session(t, { over });
    assert.equal((await s.streams.open("terminal", {})).refused, "no-engine-right", JSON.stringify(over));
  }
  // (scope "host" on the result, an agent-scope record: the cross-check refuses it)
  const s = session(t, { record: { mode: "streams", scope: "agent", agent: "a".repeat(26), fleet: FLEET, host: HOST, not_after_ms: 10_000 }, over: { scope: "host" } });
  assert.equal(s.sess.scope, "host");
  assert.equal(verifiedScope(s.sess), null);
  assert.equal((await s.streams.open("kernel", {})).refused, "no-engine-right");
  assert.equal((await s.streams.open("terminal", {})).refused, "no-engine-right");
  // (and the reverse: a host record under a result that says agent)
  const r = session(t, { over: { scope: "agent" } });
  assert.equal((await r.streams.open("terminal", {})).refused, "no-engine-right");
  assert.equal(s.x.relay.genHigh + r.x.relay.genHigh, 0);
});

test("an agent-scope session's kernel and terminal opens are refused no-engine-right; host scope is accepted", async (t) => {
  const ag = session(t, { record: { mode: "streams", scope: "agent", agent: "a".repeat(26), fleet: FLEET, host: HOST } });
  for (const type of ["kernel", "terminal"]) {
    const st = await ag.streams.open(type, type === "kernel" ? { nb: "nb1", entry: "python" } : {}, WHO);
    assert.equal(st.refused, "no-engine-right");
  }
  assert.equal(ag.x.relay.genHigh, 0);
  assert.equal((await ag.streams.open("files", {}, WHO)).refused, "unknown-type");
  const ok = session(t);
  const k = await ok.streams.open("kernel", { nb: "nb1", entry: "python" }, WHO);
  const term = await ok.streams.open("terminal", {}, WHO);
  assert.equal(k.refused, null);
  assert.equal(term.refused, null);
  assert.deepEqual(controls(ok.x.runner).map((c) => `${c.relay}:${c.chan}`), ["page-open:kernel", "page-open:terminal"]);
  assert.deepEqual(ok.ctl.pages(), [1, 2]);
  // (kernel meta: {} too; nb and entry select nothing in M1)
  const k2 = await ok.streams.open("kernel", {}, WHO);
  assert.equal(k2.refused, null);
  assert.equal(k.closedWith.reason, "superseded");
});

test("authority never comes from the open's meta: extra or bad keys are refused at accept, unopened", async (t) => {
  const s = session(t, { record: { mode: "streams", scope: "agent", agent: "a".repeat(26) } });
  assert.equal((await s.streams.open("kernel", { nb: "nb1", entry: "python", scope: "host" }, WHO)).refused, "no-engine-right");
  const h = session(t);
  for (const [type, meta] of [["kernel", { nb: "nb1", entry: "python", scope: "host" }], ["terminal", { scope: "host" }], ["kernel", { scope: "host" }], ["kernel", { nb: "nb1" }], ["kernel", { entry: "python" }], ["terminal", null], ["kernel", ["nb1", "python"]], ["kernel", { nb: "../x", entry: "python" }], ["kernel", { nb: "nb1", entry: "bash" }], ["terminal", { nb: "nb1", entry: "python" }]]) {
    const st = await h.streams.open(type, meta, WHO);
    assert.equal(st.refused, "forbidden", JSON.stringify(meta));
  }
  assert.equal(h.x.relay.genHigh, 0);
});

test("the grant's host_engine: absent or false refused, true accepted; local off refuses with the grant on, local on can't enable", async (t) => {
  for (const [grant, local, want] of [[{}, true, "engine-off"], [{ host_engine: false }, true, "engine-off"], [{ host_engine: true }, true, null], [{ host_engine: true }, false, "engine-off"], [{ host_engine: false }, true, "engine-off"]]) {
    const s = session(t, { grant, localEngine: local });
    if (!Object.hasOwn(grant, "host_engine")) s.x.grant = {};
    for (const type of ["kernel", "terminal"]) {
      const st = await s.streams.open(type, type === "kernel" ? { nb: "nb1", entry: "python" } : {}, WHO);
      assert.equal(st.refused, want, `${JSON.stringify(grant)} local ${local} ${type}`);
    }
  }
});

test("a grant update to host_engine false closes the open kernel and terminal streams engine-off", async (t) => {
  const s = session(t);
  const k = await s.streams.open("kernel", { nb: "nb1", entry: "python" }, WHO);
  const term = await s.streams.open("terminal", {}, WHO);
  s.x.grant = { host_engine: false };
  s.x.relay.tick(); // (TODO(fleet2): a grant-change event; until then the tick)
  // (#233's server-only close reason "engine-off"; the session, and its chat, go on)
  assert.deepEqual([k.closedWith.reason, k.closedWith.detail], ["engine-off", "4403 engine-off"]);
  assert.deepEqual([term.closedWith.reason, term.closedWith.detail], ["engine-off", "4403 engine-off"]);
  assert.deepEqual(controls(s.x.runner).filter((c) => c.relay === "page-close").map((c) => c.gen), [1, 2]);
  assert.equal(s.ctl.recheck(), false);
  assert.equal((await s.streams.open("terminal", {}, WHO)).refused, "engine-off");
});

test("the owner re-checked at every open; recheck ends the pages when the owner is gone", async (t) => {
  const s = session(t);
  const term = await s.streams.open("terminal", {}, WHO);
  s.x.ownerLive = false;
  assert.equal((await s.streams.open("terminal", {}, WHO)).refused, "no-engine-right");
  assert.equal(s.ctl.recheck(), false);
  assert.equal(term.closedWith.reason, "error");
  assert.match(term.closedWith.detail, /^4401 /);
  // (no isOwnerLive given: fail closed)
  const streams = fakeStreams();
  registerRemote(streams, s.x.relay, { session: { ...accepted(hostRecord({ not_after_ms: Date.now() + 3_600_000 })), signer: WHO } });
  assert.equal((await streams.open("terminal", {}, WHO)).refused, "no-engine-right");
});

test("a stream is one page: its messages are the page's, the runner's answer comes back, its close is page-close", async (t) => {
  const s = session(t);
  const term = await s.streams.open("terminal", {}, WHO);
  term.push('{"keys":"echo hi\\n"}');
  await settle();
  assert.equal(apps(s.x.runner).at(-1), '1\n{"keys":"echo hi\\n"}');
  s.x.leg.receive('1\n{"out":"hi"}');
  assert.equal(term.sent.at(-1), '{"out":"hi"}');
  term.pageClose();
  await settle();
  assert.deepEqual(controls(s.x.runner).at(-1), { relay: "page-close", conn: controls(s.x.runner)[0].conn, gen: 1 });
  // (the runner's close {gen}: the stream closes "done")
  const t2 = await s.streams.open("terminal", {}, WHO);
  s.x.leg.receive('{"relay":"close","gen":2}');
  assert.deepEqual(t2.closedWith, { reason: "done", detail: "4000 closed by the remote", by: "host" });
  // (bad UTF-8 from the page: 1007)
  const t3 = await s.streams.open("terminal", {}, WHO);
  t3.push(new Uint8Array([0xc3, 0x28]));
  await settle();
  assert.match(t3.closedWith.detail, /^1007 /);
});

test("H2 over a stream: a send the stream rejects closes it error 1013, page-close to the runner, nothing later crosses", async (t) => {
  const seen = noUnhandled(t);
  const s = session(t);
  const term = await s.streams.open("terminal", {});
  let n = 0;
  term.sendImpl = (bytes) => (++n === 2 ? Promise.reject(Object.assign(new Error("too many sends waiting"), { code: "limit" })) : (term.sent.push(new TextDecoder().decode(bytes)), Promise.resolve()));
  for (const i of [1, 2, 3, 4]) s.x.leg.receive(`1\nout${i}`);
  await settle();
  await settle();
  assert.deepEqual(term.sent, ["out1"]);
  assert.deepEqual(term.closedWith, { reason: "error", detail: "1013 the page isn't reading", by: "host" });
  assert.equal(controls(s.x.runner).at(-1).relay, "page-close");
  assert.deepEqual(s.events.map((e) => `${e.remote}:${e.reason ?? ""}`), ["open:", "close:1013 the page isn't reading"]);
  assert.deepEqual(seen, []);
});

test("relay limits known at open are refused in accept, before open_ok: the fifth terminal is refused \"limit\"", async (t) => {
  const s = session(t);
  const four = [];
  for (let i = 0; i < 4; i++) four.push(await s.streams.open("terminal", {}));
  assert.ok(four.every((st) => st.refused === null && st.closedWith === null));
  const n = s.x.runner.sent.length, g = s.x.relay.genHigh;
  const fifth = await s.streams.open("terminal", {});
  assert.equal(fifth.refused, "limit");
  assert.equal(s.x.runner.sent.length, n); // (no page-open, no generation)
  assert.equal(s.x.relay.genHigh, g);
  assert.equal(`${s.events.at(-1).remote}:${s.events.at(-1).reason}`, "refuse:limit");
  // (another session counts too: the relay's limit is the runner's)
  const o = session(t, { x: s.x });
  assert.equal((await o.streams.open("terminal", {})).refused, "limit");
  // (the kernel channel replaces instead of refusing)
  assert.equal((await o.streams.open("kernel", {})).refused, null);
  assert.equal((await o.streams.open("kernel", {})).refused, null);
  four[0].pageClose();
  await settle();
  assert.equal((await o.streams.open("terminal", {})).refused, null);
});

test("suspend (R3 ruling): a suspended session's kernel and terminal opens are refused, and allowed again once fresh", async (t) => {
  let sus = true;
  const s = session(t, { isSuspended: () => sus });
  for (const type of ["kernel", "terminal"]) {
    const st = await s.streams.open(type, type === "kernel" ? { nb: "nb1", entry: "python" } : {}, WHO);
    assert.equal(st.refused, "forbidden", `${type} opened while suspended`);
  }
  assert.equal(s.x.relay.genHigh, 0, "no page-open while suspended");
  assert.ok(s.events.some((e) => e.outcome === "refuse" || e.remote === "refuse"), "the refusals are audited");
  sus = false;
  const st = await s.streams.open("terminal", {}, WHO);
  assert.equal(st.refused, null, "a fresh session opens again");
});

test("suspend over a stream: terminal input and kernel execute not delivered, nothing sent back, counted", async (t) => {
  let sus = false;
  const s = session(t, { isSuspended: () => sus });
  const term = await s.streams.open("terminal", {}, WHO);
  const k = await s.streams.open("kernel", { nb: "nb1", entry: "python" }, WHO);
  sus = true;
  const n = s.x.runner.sent.length, m = term.sent.length, j = k.sent.length;
  term.push('{"keys":"x"}');
  k.push('{"execute":"2+3"}');
  await settle();
  assert.equal(s.x.runner.sent.length, n);
  assert.equal(term.sent.length, m);
  assert.equal(k.sent.length, j);
  assert.deepEqual(s.x.relay.stats.suspendedDrops, { kernel: 1, engine: 0, terminal: 1 });
  // (the session's own flag works too)
  const s2 = session(t);
  const t2 = await s2.streams.open("terminal", {}, WHO);
  s2.sess.suspended = true;
  t2.push("x");
  await settle();
  assert.equal(apps(s2.x.runner).length, 0);
});

test("R3 expiry: an open at or past the record's not_after_ms is refused; recheck() and tick() past it close the live pages", async (t) => {
  const s = session(t);
  const term = await s.streams.open("terminal", {});
  const k = await s.streams.open("kernel", {});
  s.clock.t = 9_999;
  assert.equal(s.ctl.recheck(), true);
  assert.equal(term.closedWith, null);
  s.clock.t = 10_000;
  assert.equal((await s.streams.open("terminal", {})).refused, "forbidden");
  assert.equal(s.ctl.recheck(), false);
  assert.deepEqual([term.closedWith.reason, term.closedWith.detail], ["error", "4401 the session's record or binding expired"]);
  assert.ok(k.closedWith);
  assert.deepEqual(controls(s.x.runner).filter((c) => c.relay === "page-close").map((c) => c.gen), [1, 2]);
  assert.equal(s.ctl.resume(accepted(hostRecord())), false);
  // (tick() runs every session's recheck)
  const y = session(t);
  const yt = await y.streams.open("terminal", {});
  y.clock.t = 20_000;
  y.x.relay.tick();
  assert.match(yt.closedWith.detail, /expired/);
  // (a bound signer: the binding's own not_after_ms too, the earlier of the two)
  const b = session(t);
  b.sess.signer = { device: "d".repeat(26), binding: { id: "b".repeat(26), not_after_ms: 50 } };
  b.clock.t = 49;
  const bt = await b.streams.open("terminal", {});
  assert.equal(bt.refused, null);
  b.clock.t = 50;
  assert.equal((await b.streams.open("terminal", {})).refused, "forbidden");
  b.x.relay.tick();
  assert.match(bt.closedWith.detail, /expired/);
  // (a record without not_after_ms is expired: fail closed)
  const n = session(t, { record: (() => { const r = hostRecord(); delete r.not_after_ms; return r; })() });
  assert.equal((await n.streams.open("terminal", {})).refused, "forbidden");
  // (a closed session's recheck leaves tick())
  const c = session(t);
  c.streams.close("revoked");
  await settle();
  assert.ok(![...c.x.relay.checks].includes(c.ctl.recheck));
});

test("session.close(\"revoked\") closes all of that session's pages, page-close for each; the kernels aren't killed", async (t) => {
  const s = session(t);
  const k = await s.streams.open("kernel", { nb: "nb1", entry: "python" }, WHO);
  const term = await s.streams.open("terminal", {}, WHO);
  const other = session(t, { x: s.x });
  const ot = await other.streams.open("terminal", {}, WHO);
  s.streams.close("revoked");
  await settle();
  await settle();
  assert.deepEqual([k.closedWith.reason, term.closedWith.reason], ["revoked", "revoked"]);
  assert.deepEqual(controls(s.x.runner).filter((c) => c.relay === "page-close").map((c) => c.gen).sort(), [1, 2]);
  assert.equal(s.x.runner.closed, null);
  assert.equal(ot.closedWith, null);
  assert.deepEqual(other.ctl.pages(), [3]);
  assert.deepEqual(s.ctl.pages(), []);
  assert.equal((await s.streams.open("terminal", {}, WHO)).refused, "closed");
  // (the runner was told page-close only: no close {gen} of its own, nothing that stops a kernel)
  assert.equal(controls(s.x.runner).filter((c) => !["page-open", "page-close"].includes(c.relay)).length, 0);
});

test("resume: the same scope, fleet and host only; any change, or the right gone, fails closed for good", async (t) => {
  const s = session(t);
  await s.streams.open("terminal", {}, WHO);
  assert.equal(s.ctl.resume(accepted(hostRecord())), true);
  // (a resume is a verified accept result too: a bare record, with no mode or scope, never matches)
  const bare = session(t);
  await bare.streams.open("terminal", {});
  assert.equal(bare.ctl.resume(hostRecord()), false);
  for (const r of [hostRecord({ host: "x".repeat(26) }), hostRecord({ fleet: "x".repeat(26) }), { mode: "streams", scope: "agent", agent: "a".repeat(26), fleet: FLEET, host: HOST }, hostRecord({ agent: "a".repeat(26) })]) {
    const y = session(t);
    const st = await y.streams.open("terminal", {}, WHO);
    assert.equal(y.ctl.resume(accepted(r)), false, JSON.stringify(r));
    assert.ok(st.closedWith);
    assert.equal((await y.streams.open("terminal", {}, WHO)).refused, "forbidden");
    assert.equal(y.ctl.resume(accepted(hostRecord())), false);
  }
  // (an agent-scope session's resume carrying a host-scope record: refused)
  const ag = session(t, { record: { mode: "streams", scope: "agent", agent: "a".repeat(26), fleet: FLEET, host: HOST } });
  assert.equal(ag.ctl.resume(accepted(hostRecord())), false);
  // (engine off, then a resume: fails closed)
  const z = session(t);
  const zt = await z.streams.open("terminal", {}, WHO);
  z.x.grant = {};
  assert.equal(z.ctl.resume(accepted(hostRecord())), false);
  assert.deepEqual([zt.closedWith.reason, zt.closedWith.detail], ["engine-off", "4403 engine-off"]);
});

test("audit (R4): open, refuse and close with their reasons; owner, host, scope, type, outcome and time only", async (t) => {
  const s = session(t);
  const term = await s.streams.open("terminal", {}, WHO);
  term.push("SECRET-KEYSTROKES");
  s.x.leg.receive("1\nSECRET-OUTPUT");
  await settle();
  term.pageClose();
  await settle();
  s.x.ownerLive = false;
  s.sess.signer = { binding: "b".repeat(26), device: "d".repeat(26) };
  await s.streams.open("kernel", { nb: "nb1", entry: "python" });
  s.sess.signer = WHO;
  s.x.ownerLive = true;
  const k = await s.streams.open("kernel", { nb: "nb1", entry: "python" }, WHO);
  s.x.leg.receive('{"relay":"close","gen":2}');
  assert.ok(k.closedWith);
  assert.deepEqual(s.events.map((e) => [e.remote, e.type, e.reason ?? null, e.owner]), [
    ["open", "terminal", null, `device:${WHO.device}`],
    ["close", "terminal", "done", `device:${WHO.device}`],
    ["refuse", "kernel", "no-engine-right", `binding:${"b".repeat(26)}`],
    ["open", "kernel", null, `device:${WHO.device}`],
    ["close", "kernel", "4000 closed by the remote", `device:${WHO.device}`],
  ]);
  for (const e of s.events) {
    assert.deepEqual(Object.keys(e).filter((k) => k !== "reason"), ["remote", "session", "browser_gen", "owner", "host", "scope", "type", "at"]);
    assert.equal(e.session, "s".repeat(26));
    assert.equal(e.browser_gen, 42);
    assert.equal(e.host, HOST);
    assert.equal(e.scope, "host");
    assert.equal(e.at, 5);
  }
  assert.doesNotMatch(JSON.stringify(s.events), /SECRET|nb1|python/);
});

// ---- an agent's own computation versus the person's kernel and terminal (SEC, Dec 1) ---------------------------------

const AGENT = "a".repeat(26);
const agentRecord = () => ({ mode: "streams", scope: "agent", agent: AGENT, fleet: FLEET, host: HOST, session: "t".repeat(26) });

// (the positive row, an agent's own process beside a live runner child: fleet-host-remote-runner.test.mjs)

test("the same agent identity can't reach the person's kernel or terminal: open, resume, or naming an open page", async (t) => {
  const host = session(t);
  const k = await host.streams.open("kernel", { nb: "nb1", entry: "python" }, WHO);
  const sentBefore = host.x.runner.sent.length;
  const ag = session(t, { x: host.x, record: agentRecord() });
  // (kernel, then terminal: refused)
  assert.equal((await ag.streams.open("kernel", { nb: "nb2", entry: "python" }, { device: AGENT })).refused, "no-engine-right");
  assert.equal((await ag.streams.open("terminal", {}, { device: AGENT })).refused, "no-engine-right");
  // (naming the person's open page's notebook and entry: refused, and that page untouched)
  assert.equal((await ag.streams.open("kernel", { nb: "nb1", entry: "python" }, { device: AGENT })).refused, "no-engine-right");
  assert.equal(k.closedWith, null);
  assert.equal(host.x.runner.sent.length, sentBefore);
  assert.deepEqual(host.x.relay.livePages().map((p) => [p.gen, p.chan]), [[1, "kernel"]]);
  assert.deepEqual(host.ctl.pages(), [1]);
  // (resuming into a host-scope record: refused, for good)
  assert.equal(ag.ctl.resume(accepted(hostRecord())), false);
  assert.equal((await ag.streams.open("kernel", { nb: "nb1", entry: "python" }, { device: AGENT })).refused, "no-engine-right");
  assert.equal(k.closedWith, null);
  assert.equal(host.x.relay.genHigh, 1);
});

test("no rebinding: only a host-scope channel stream makes a page; no API takes a pid, socket or fd", async () => {
  const mod = await import("../lib/fleet/host/remote-relay.mjs");
  assert.deepEqual(Object.getOwnPropertyNames(mod.HostRelay.prototype).sort(), [
    "ack", "attachRunner", "bucketOk", "constructor", "deliver", "drainOut", "end", "endPage", "finalClose", "sendFailed", "sendNow", "endRunner", "engineAllowed", "forward", "fromPage", "fromRunner",
    "limitFor", "livePages", "nextGen", "nextSgen", "openPage", "pageClose", "pageGone", "push", "recheckEngine", "runnerGone", "sendControl",
    "setLocalEngine", "closePagesOf", "tick",
  ].sort());
  // (openPage's one caller in the host is registerRemote's handler, after admission; attachRunner's is the supervisor,
  //  with the socket it made itself)
  const lib = join(dirname(fileURLToPath(import.meta.url)), "..", "lib");
  const callers = (re) => {
    const out = [];
    const walk = (d) => { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); if (e.isDirectory()) walk(p); else if (p.endsWith(".mjs") && re.test(fs.readFileSync(p, "utf8"))) out.push(p.slice(lib.length + 1)); } };
    walk(lib);
    return out.sort();
  };
  assert.deepEqual(callers(/\.openPage\(/), ["fleet/host/remote-relay.mjs"]);
  assert.deepEqual(callers(/\.attachRunner\(/), ["fleet/host/remote-runner.mjs"]);
  const src = fs.readFileSync(join(lib, "fleet/host/remote-relay.mjs"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/.*$/gm, "");
  assert.doesNotMatch(src, /\bpid\b|\bfd\b|net\.|node:net|node:child_process/);
});

// ---- dropped from relay.ts (design d2 "What it drops"; R6: visibly absent) -------------------------------------------
for (const name of [
  "dropped: account/session auth (the channel's admission replaces it)",
  "dropped: budget/4429 (the account's day budget, its byte leases and queues)",
  "dropped: multi-runner/4009 (a newer peer replacing the runner)",
  "dropped: enrollment/challenge (the runner's device flow and its consumed challenges)",
  "dropped: D1 usage (remote_usage rows)",
  "dropped: sync generation checks (H5: 4412, 409 stale cgen, 503 sync changed)",
]) test(name, { skip: "dropped by design d2: no meaning on a single person-owned host" }, () => {});
