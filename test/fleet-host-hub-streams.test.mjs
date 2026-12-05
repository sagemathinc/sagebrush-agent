// The hub's streams sessions (lib/fleet/host/hub-streams.mjs): dispatch is the gate on every open, before open_ok and
// any data (SEC's #235 host-wiring conditions); a provider adds conditions but can't skip it; a drive session gets no
// streams; a resume carries the same streams session; a fresh session under the key supersedes the old one; a fatal
// close (4001) ends every stream at once.
import assert from "node:assert/strict";
import { test } from "./host-linux-only.mjs";
import { streams } from "../lib/fleet/channel/streams.mjs";
import { FATAL_CLOSE, KEEPALIVE_MS, refuseReason, serveStreams } from "../lib/fleet/host/hub-streams.mjs";
import { handshake, manualClock, settle, sink, code } from "./fleet-channel-harness.mjs";

/** A hub as user-mode's, its state set by the row. */
function hubOf() {
  const h = { handlers: new Set(), engine: true, owner: true };
  h.on = (fn) => { h.handlers.add(fn); return () => h.handlers.delete(fn); };
  h.engineOn = () => h.engine;
  h.isOwnerLive = (s) => s.closed === false && h.owner;
  // (the chain now, as user mode's recheckOne re-verifies it: `chainOwner` false is a signer removed since the last recheck)
  h.chainOwner = true;
  h.rechecks = 0;
  h.recheckOne = async (s) => { h.rechecks++; return s.closed === false && h.owner && h.chainOwner; };
  h.admit = (sess) => { for (const fn of h.handlers) fn(sess); };
  return h;
}

/** A listener session (the fields the hub reads) over an in-memory transport, and the browser's client end. */
function world({ clock = manualClock() } = {}) {
  const w = { clock, toServer: [], toClient: [] };
  w.session = ({ mode = "streams", scope = "host", agent = "a", session = "s1", browser_gen = 1, resume_n = 0, client } = {}) => {
    const c = handshake();
    const listeners = new Set(), closers = new Set();
    const record = { mode, scope, session, browser_gen, ...(scope === "agent" ? { agent } : {}) };
    if (mode === "drive") delete record.mode;
    const s = {
      kind: "browser", mode, scope, key: scope === "host" ? "@host" : agent, slot: scope === "host" ? "@host" : mode === "streams" ? `${agent}#streams` : agent, record, resume_n, signer: { device: "dev1" }, suspended: false,
      closed: false, closeCode: null, cipher: c.broker, sink: sink(w.toClient),
      deliver(fn) { listeners.add(fn); },
      onClose(fn) { closers.add(fn); },
      close(code) { if (s.closed) return; s.closed = true; s.closeCode = code; for (const fn of closers) fn(); },
      drop() { if (s.closed) return; s.closed = true; for (const fn of closers) fn(); },
      toServer: (ct) => { for (const fn of listeners) fn(ct); },
    };
    const cl = client ?? streams({ role: "client", clock });
    const link = cl.attach({ cipher: c.app, sink: sink(w.toServer) });
    w.s = s; w.cl = cl; w.clink = link;
    return { s, cl };
  };
  w.run = async (rounds = 50) => {
    for (let i = 0; i < rounds; i++) {
      clock.advance(60);
      const a = w.toServer.splice(0), b = w.toClient.splice(0);
      for (const ct of a) w.s.toServer(ct);
      for (const ct of b) w.clink.deliver(ct);
      await settle(3);
      if (!a.length && !b.length && !w.toServer.length && !w.toClient.length && clock.pending === 0) break;
    }
  };
  return w;
}

const echo = (runs) => () => ({ run: async (st, meta) => { runs.push(meta); for await (const m of st) await st.send(m); } });
const providers = (runs, extra = {}) => new Map(["chat", "files", "kernel", "terminal"].map((t) => [t, extra[t] ?? echo(runs)]));

test("dispatch gates every open before open_ok (audited, every refusal included): kernel/terminal only in host scope with host_engine and a live owner; agent scope only its own agent; an unserved type unknown-type; a provider's accept adds, never skips", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  const kernelAccept = { ok: true };
  const H = serveStreams(hub, { providers: providers(runs, { kernel: () => ({ run: echo(runs)().run, accept: () => (kernelAccept.ok ? true : "forbidden") }) }),
    agentExists: (a) => a === "a", audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const open = async (type, meta = {}) => { const r = code(() => cl.open(type, meta)); await w.run(); return r; };
  assert.equal(await open("kernel"), "ok", "host scope, host_engine, live owner");
  hub.engine = false;
  assert.equal(await open("kernel"), "engine-off", "the grant turned it off: this open sees it");
  assert.equal(await open("terminal"), "engine-off");
  hub.engine = true; hub.owner = false;
  assert.equal(await open("terminal"), "no-engine-right", "the owner isn't live");
  hub.owner = true; kernelAccept.ok = false;
  assert.equal(await open("kernel"), "forbidden", "the provider's own accept refuses after dispatch admitted");
  hub.engine = false;
  const before = lines.length;
  assert.equal(await open("kernel"), "engine-off", "dispatch first: the provider can't admit what dispatch refused");
  assert.equal(lines.length, before + 1);
  hub.engine = true;
  assert.equal(await open("fleet"), "unknown-type", "no provider serves it");
  assert.equal(await open("chat", { agent: "nope" }), "forbidden", "host scope: an agent that isn't here");
  assert.equal(await open("chat", { agent: "a" }), "ok");
  s.suspended = true;
  assert.equal(await open("chat", { agent: "a" }), "forbidden", "suspended (R3): nothing opens");
  assert.ok(lines.every((l) => l.op === "stream" && l.device === "dev1" && l.host === "h1" && l.scope === "host"));
  // (the audit records no content: an open's meta never reaches it, whatever it holds)
  s.suspended = false;
  await open("chat", { agent: "a", text: "SECRET-CONTENT" });
  await open("chat", { agent: "nope", text: "SECRET-CONTENT" });
  assert.ok(!JSON.stringify(lines).includes("SECRET"), "no meta in the audit");
  for (const l of lines) assert.ok(Object.keys(l).every((k) => ["op", "device", "host", "scope", "type", "outcome", "reason"].includes(k)), JSON.stringify(l));
  assert.deepEqual(lines.filter((l) => l.outcome === "refuse").map((l) => l.reason), ["engine-off", "engine-off", "not-owner", "forbidden", "engine-off", "no-agent", "suspended", "no-agent"]);
  assert.equal(runs.length, 3, "a handler runs only for an accepted open");
  H.stop();
});

test("while the start restores (hub.restoring), every open but the repokey put is refused, audited as restoring; served, they open again", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  const H = serveStreams(hub, { providers: new Map([...providers(runs), ["repokey", echo(runs)]]), agentExists: (a) => a === "a", audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  hub.restoring = true;
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const open = async (type, meta = {}) => { const r = code(() => cl.open(type, meta)); await w.run(); return r; };
  for (const [type, meta] of [["chat", { agent: "a" }], ["files", {}], ["kernel", {}], ["terminal", {}]]) assert.equal(await open(type, meta), "forbidden", type);
  assert.equal(await open("repokey"), "ok", "the put opens: the start waits for it");
  assert.deepEqual(lines.filter((l) => l.outcome === "refuse").map((l) => l.reason), ["restoring", "restoring", "restoring", "restoring"]);
  hub.restoring = false;
  assert.equal(await open("chat", { agent: "a" }), "ok");
  assert.equal(await open("kernel"), "ok");
  H.stop();
});

test("an agent-scope streams session: its own agent's chat and files only, never kernel or terminal (no-engine-right), whatever the grant says", async () => {
  const w = world(), hub = hubOf(), runs = [];
  const H = serveStreams(hub, { providers: providers(runs), agentExists: () => true, streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "agent", agent: "a" });
  hub.admit(s);
  const open = async (type, meta = {}) => { const r = code(() => cl.open(type, meta)); await w.run(); return r; };
  for (const t of ["kernel", "terminal"]) assert.equal(await open(t), "no-engine-right", t);
  assert.equal(await open("chat", { agent: "b" }), "forbidden", "another agent: not-own");
  assert.equal(await open("chat", { agent: "a" }), "ok");
  assert.equal(await open("files", {}), "ok", "its own workspace");
  H.stop();
});

test("a drive session, or a peer, gets no streams session: every open goes unanswered by the hub", async () => {
  const w = world(), hub = hubOf();
  const H = serveStreams(hub, { providers: providers([]), streamsOpts: { clock: w.clock } });
  const { s } = w.session({ mode: "drive", scope: "agent" });
  hub.admit(s);
  hub.admit({ kind: "peer" });
  assert.equal(H.live().size, 0);
  H.stop();
});

test("a fatal close (4001: revoked, expired, stale, host scope off) ends the streams session and every stream at once; a dropped transport is lost and its resume carries the same streams on", async () => {
  const w = world(), hub = hubOf(), runs = [];
  const H = serveStreams(hub, { providers: providers(runs), agentExists: () => true, streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const p = cl.open("chat", { agent: "a" });
  await w.run();
  const st = await p;
  const l = H.live().get("@host");
  // (a drop: lost, resumable; the resume attaches to the same streams session)
  s.drop();
  w.session({ scope: "host", resume_n: 1, client: cl });
  hub.admit(w.s);
  assert.equal(H.live().get("@host"), l, "the same streams session");
  const it = st[Symbol.asyncIterator]();
  const got = it.next();
  st.send(new TextEncoder().encode("after the resume"));
  await w.run();
  assert.equal(new TextDecoder().decode((await got).value), "after the resume");
  // (4001: every stream ends at once, and the browser is told)
  assert.ok(FATAL_CLOSE.includes(4001));
  w.s.close(4001);
  await w.run();
  assert.equal((await st.closed).reason !== undefined, true);
  assert.equal(H.live().size, 0);
  assert.notEqual(cl.state, "open", "the browser's session ended too");
  // (R3: after a fatal close nothing is carried over: the session's next admitted transport gets a NEW streams session,
  //  and every stream must be opened again, through dispatch)
  w.session({ scope: "host", resume_n: 2 });
  hub.admit(w.s);
  assert.ok(H.live().get("@host") && H.live().get("@host") !== l, "a new streams session, none of the old streams");
  H.stop();
});

test("a fresh session under the same key supersedes the old streams session (it ends at once); another key is untouched", async () => {
  const w = world(), hub = hubOf();
  const H = serveStreams(hub, { providers: providers([]), agentExists: () => true, streamsOpts: { clock: w.clock } });
  const first = w.session({ scope: "host", session: "s1", browser_gen: 1 });
  hub.admit(first.s);
  const p = first.cl.open("chat", { agent: "a" });
  await w.run();
  const st = await p;
  const old = H.live().get("@host");
  const w2 = world({ clock: w.clock });
  const other = w2.session({ scope: "agent", agent: "a" });
  hub.admit(other.s);
  const w3 = world({ clock: w.clock });
  const second = w3.session({ scope: "host", session: "s2", browser_gen: 2 });
  hub.admit(second.s);
  assert.notEqual(H.live().get("@host"), old);
  assert.ok(H.live().has("a#streams"), "the agent-scope session: another slot");
  await w.run();
  assert.equal((await st.closed).reason, "peer-closed", "the old session ended, and its browser was told");
  assert.notEqual(first.cl.state, "open");
  H.stop();
});

test("dispatch's reasons as streams refuse reasons", () => {
  assert.equal(refuseReason("kernel", "engine-off"), "engine-off");
  assert.equal(refuseReason("kernel", "scope"), "no-engine-right");
  assert.equal(refuseReason("terminal", "not-owner"), "no-engine-right");
  for (const r of ["not-own", "no-agent", "mode", "suspended", "scope", "unknown-type"]) assert.equal(refuseReason("chat", r), "forbidden", r);
});

test("Codex at cb0c2e5: an open the provider refuses is audited as a refusal, never 'open'; a provider check that outlives host_engine turning off ends in engine-off, the handler never run", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  let release;
  const gate = new Promise((r) => { release = r; });
  const H = serveStreams(hub, { providers: providers(runs, {
    kernel: () => ({ run: echo(runs)().run, accept: async () => { await gate; return true; } }),
    terminal: () => ({ run: echo(runs)().run, accept: () => "forbidden" }),
  }), agentExists: (a) => a === "a", audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const t = code(() => cl.open("terminal", {}));
  await w.run();
  assert.equal(await t, "forbidden");
  assert.deepEqual(lines.map((l) => [l.type, l.outcome, l.reason ?? null]), [["terminal", "refuse", "forbidden"]], "one line, the refusal");
  // (the kernel's provider check is still pending when the grant turns host_engine off)
  const k = code(() => cl.open("kernel", {}));
  await w.run();
  hub.engine = false;
  release();
  await w.run();
  assert.equal(await k, "engine-off");
  assert.equal(runs.length, 0, "no handler ran");
  assert.deepEqual(lines.at(-1), { op: "stream", device: "dev1", host: "h1", scope: "host", type: "kernel", outcome: "refuse", reason: "engine-off" });
  H.stop();
});

test("SEC at 485d356: a provider whose accept throws, rejects, or answers its own text is audited once, as the refusal the client is sent", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  const H = serveStreams(hub, { providers: providers(runs, {
    kernel: () => ({ run: echo(runs)().run, accept: () => { throw new Error("boom"); } }),
    terminal: () => ({ run: echo(runs)().run, accept: async () => { throw new Error("boom"); } }),
    chat: () => ({ run: echo(runs)().run, accept: () => "provider-private-reason" }),
  }), agentExists: (a) => a === "a", audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  for (const type of ["kernel", "terminal", "chat"]) {
    const n = lines.length;
    const r = code(() => cl.open(type, type === "chat" ? { agent: "a" } : {}));
    await w.run();
    assert.equal(await r, "forbidden", type);
    assert.deepEqual(lines.slice(n), [{ op: "stream", device: "dev1", host: "h1", scope: "host", type, outcome: "refuse", reason: "forbidden" }], `${type}: one line, the wire's reason`);
  }
  assert.equal(runs.length, 0, "no handler ran");
  H.stop();
});

test("Codex at 02cd069: a kernel open whose provider check outlives its streams session (superseded meanwhile) is audited as a refusal, never 'open', and runs no handler", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  let release;
  const gate = new Promise((r) => { release = r; });
  const H = serveStreams(hub, { providers: providers(runs, { kernel: () => ({ run: echo(runs)().run, accept: async () => { await gate; return true; } }) }),
    agentExists: () => true, audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const first = w.session({ scope: "host", session: "s1", browser_gen: 1 });
  hub.admit(first.s);
  const k = code(() => first.cl.open("kernel", {}));
  await w.run();
  const w3 = world({ clock: w.clock });
  hub.admit(w3.session({ scope: "host", session: "s2", browser_gen: 2 }).s);
  release();
  await w.run();
  assert.equal(await k, "peer-closed");
  assert.equal(runs.length, 0, "no handler ran");
  assert.deepEqual(lines.map((l) => [l.type, l.outcome, l.reason ?? null]), [["kernel", "refuse", "closed"]], "one line, the refusal");
  H.stop();
});

test("Codex at e7bf42c: an engine open re-verifies the signer against the chain now: a device removed since the session's last recheck gets no-engine-right (audited not-owner), with the session's cached flag still true; chat is not rechecked", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  const H = serveStreams(hub, { providers: providers(runs), agentExists: (a) => a === "a", audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  hub.chainOwner = false; // (the chain removed the signer; isOwnerLive, the cached flag, still says true)
  for (const type of ["kernel", "terminal"]) {
    const r = code(() => cl.open(type, {}));
    await w.run();
    assert.equal(await r, "no-engine-right", type);
    assert.deepEqual(lines.at(-1), { op: "stream", device: "dev1", host: "h1", scope: "host", type, outcome: "refuse", reason: "not-owner" });
  }
  const n = hub.rechecks;
  const c = code(() => cl.open("chat", { agent: "a" }));
  await w.run();
  assert.notEqual(await c, "no-engine-right");
  assert.equal(hub.rechecks, n, "chat needs no chain recheck");
  assert.equal(runs.length, 1, "only the chat handler ran");
  H.stop();
});

test("Codex at 615a10c (1): a fault in the decision itself (an agent lookup that throws) is refused forbidden with one audit line, and no handler runs", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  const H = serveStreams(hub, { providers: providers(runs), agentExists: () => { throw new Error("lookup fault"); }, audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const r = code(() => cl.open("chat", { agent: "a" }));
  await w.run();
  assert.equal(await r, "forbidden");
  assert.deepEqual(lines, [{ op: "stream", device: "dev1", host: "h1", scope: "host", type: "chat", outcome: "refuse", reason: "error" }]);
  assert.equal(runs.length, 0);
  H.stop();
});

test("Codex at 615a10c (2): a provider's session is the live transport: after a drop and resume it sees the resumed one (open, resume 1), not the closed first", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], seen = [];
  let sessionOfProvider = null;
  const H = serveStreams(hub, { providers: providers(runs, {
    chat: (sess) => { sessionOfProvider = sess; return { run: echo(runs)().run, accept: () => { seen.push([sess.closed, sess.resume_n]); return sess.closed === false ? true : "forbidden"; } }; },
  }), agentExists: () => true, streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const a = code(() => cl.open("chat", { agent: "a" }));
  await w.run();
  assert.notEqual(await a, "forbidden");
  s.drop();
  w.session({ scope: "host", resume_n: 1, client: cl });
  hub.admit(w.s);
  const b = code(() => cl.open("chat", { agent: "a" }));
  await w.run();
  assert.notEqual(await b, "forbidden", "the second open, after the resume, is accepted");
  assert.deepEqual(seen, [[false, 0], [false, 1]], "the provider saw the live transport each time");
  assert.equal(sessionOfProvider.resume_n, 1);
  H.stop();
});

test("Codex at 615a10c (3): an engine open whose signer is removed while the provider's check is pending gets no-engine-right, and no handler runs", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  let release;
  const gate = new Promise((r) => { release = r; });
  const H = serveStreams(hub, { providers: providers(runs, { kernel: () => ({ run: echo(runs)().run, accept: async () => { await gate; return true; } }) }),
    agentExists: () => true, audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const k = code(() => cl.open("kernel", {}));
  await w.run();
  hub.chainOwner = false; // (removed while the provider decides; the cached flag still says owner)
  release();
  await w.run();
  assert.equal(await k, "no-engine-right");
  assert.equal(runs.length, 0);
  assert.deepEqual(lines.at(-1), { op: "stream", device: "dev1", host: "h1", scope: "host", type: "kernel", outcome: "refuse", reason: "not-owner" });
  H.stop();
});

test("Codex at 27e94ae (1): a superseded streams session's provider keeps its own session: it reads its own record and closed, never the replacement's that took the slot", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], held = [];
  const chat = (session) => { held.push(session); return echo(runs)(); };
  const H = serveStreams(hub, { providers: providers(runs, { chat }), agentExists: () => true, streamsOpts: { clock: w.clock } });
  const first = w.session({ scope: "host", session: "s1", browser_gen: 1 });
  hub.admit(first.s);
  const c = code(() => first.cl.open("chat", { agent: "a" }));
  await w.run();
  assert.equal(await c, "ok");
  const old = held[0];
  assert.equal(old.record.session, "s1");
  assert.equal(old.closed, false);
  const w3 = world({ clock: w.clock });
  hub.admit(w3.session({ scope: "host", session: "s2", browser_gen: 2 }).s);
  await w.run();
  assert.equal(held.length, 2, "the replacement got its own provider");
  assert.equal(old.record.session, "s1", "the old provider still sees its own record");
  assert.equal(old.closed, true, "and its session reads closed, though its transport is still up");
  assert.equal(held[1].record.session, "s2");
  assert.equal(held[1].closed, false);
  H.stop();
});

test("Codex at 541f10f: a chat open whose session ends after the decision but before the open commits is audited refuse/closed, never 'open': no open_ok, no handler", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  // (the session ends in the last step of the decision (the re-check's agent lookup): streams.mjs drops the open at commit,
  //  and the hub's own entry for the session is cleared only a turn later, so the decision itself still answers true)
  let calls = 0, endNow = false;
  const agentExists = (a) => { calls++; if (endNow && calls === 2) w.s.close(4001); return a === "a"; };
  const H = serveStreams(hub, { providers: providers(runs), agentExists, audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  endNow = true;
  const c = code(() => cl.open("chat", { agent: "a" }));
  await w.run();
  assert.equal(calls, 2, "the decision and its re-check");
  assert.ok(s.closed);
  assert.notEqual(await c, "ok");
  assert.equal(runs.length, 0, "no handler ran");
  assert.deepEqual(lines.map((l) => [l.type, l.outcome, l.reason ?? null]), [["chat", "refuse", "closed"]], "one line, the refusal");
  H.stop();
});

test("Codex at 541f10f: an accepted open is audited 'open' exactly once, when it commits (open_ok sent, its handler run)", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  let release;
  const gate = new Promise((r) => { release = r; });
  const chat = () => ({ run: echo(runs)().run, accept: async () => { await gate; return true; } });
  const H = serveStreams(hub, { providers: providers(runs, { chat }), agentExists: () => true, audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const c = code(() => cl.open("chat", { agent: "a" }));
  await w.run();
  assert.deepEqual(lines, [], "nothing yet: the decision is pending");
  release();
  await w.run();
  assert.equal(await c, "ok");
  assert.equal(runs.length, 1);
  assert.deepEqual(lines, [{ op: "stream", device: "dev1", host: "h1", scope: "host", type: "chat", outcome: "open" }]);
  H.stop();
});

test("SEC at 6a82aad (H1): a host-scope files open re-verifies the signer against the chain now, like an engine open: a device removed since the last recheck is refused (audited not-owner); agent-scope files are not rechecked", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  const H = serveStreams(hub, { providers: providers(runs), agentExists: (a) => a === "a", audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const open = async (c, type, meta) => { const r = code(() => c.open(type, meta)); await w.run(); return r; };
  assert.equal(await open(cl, "files", {}), "ok", "the signer still in the chain");
  const n = hub.rechecks;
  assert.ok(n >= 1, "rechecked");
  hub.chainOwner = false; // (removed from the chain; the session's cached flag still says live)
  assert.equal(await open(cl, "files", {}), "forbidden");
  assert.deepEqual(lines.at(-1), { op: "stream", device: "dev1", host: "h1", scope: "host", type: "files", outcome: "refuse", reason: "not-owner" });
  assert.equal(await open(cl, "files", { agent: "a" }), "forbidden", "naming an agent: still host scope");
  H.stop();
  // (agent scope: its own workspace, no chain recheck)
  const w2 = world({ clock: manualClock() }), hub2 = hubOf(), runs2 = [];
  hub2.chainOwner = false;
  const H2 = serveStreams(hub2, { providers: providers(runs2), agentExists: () => true, streamsOpts: { clock: w2.clock } });
  const a = w2.session({ scope: "agent", agent: "a" });
  hub2.admit(a.s);
  const r = code(() => a.cl.open("files", {}));
  await w2.run();
  assert.equal(await r, "ok");
  assert.equal(hub2.rechecks, 0, "agent-scope files: no recheck");
  H2.stop();
});

test("a repokey open (the repo key put) opens with host_engine OFF, re-verifies the signer against the chain now, and never opens in agent scope", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  hub.engine = false;
  const H = serveStreams(hub, { providers: new Map([...providers(runs), ["repokey", echo(runs)]]), agentExists: () => true, audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const open = async (c, type, meta) => { const r = code(() => c.open(type, meta)); await w.run(); return r; };
  const n = hub.rechecks;
  assert.equal(await open(cl, "repokey", {}), "ok", "engine off: the key can still arrive");
  assert.ok(hub.rechecks > n, "rechecked at open");
  hub.chainOwner = false; // (removed from the chain; the session's cached flag still says live)
  assert.equal(await open(cl, "repokey", {}), "forbidden");
  assert.deepEqual(lines.at(-1), { op: "stream", device: "dev1", host: "h1", scope: "host", type: "repokey", outcome: "refuse", reason: "not-owner" });
  H.stop();
  const w2 = world({ clock: manualClock() }), hub2 = hubOf();
  const H2 = serveStreams(hub2, { providers: new Map([["repokey", echo([])]]), agentExists: () => true, streamsOpts: { clock: w2.clock } });
  const a = w2.session({ scope: "agent", agent: "a" });
  hub2.admit(a.s);
  const r = code(() => a.cl.open("repokey", {}));
  await w2.run();
  assert.equal(await r, "forbidden");
  H2.stop();
});

test("every browser streams session the hub serves sends the host's encrypted keepalive every KEEPALIVE_MS (30 s) while idle", async () => {
  assert.equal(KEEPALIVE_MS, 30_000);
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [];
  serveStreams(hub, { providers: providers(runs), agentExists: () => true, audit: () => {}, host: "h1", streamsOpts: { clock: w.clock } });
  const { s } = w.session({ scope: "host" });
  hub.admit(s);
  await w.run(5);
  let frames = 0;
  for (let i = 0; i < 120; i++) {
    w.clock.advance(1000);
    const b = w.toClient.splice(0), a = w.toServer.splice(0);
    frames += b.length;
    for (const ct of a) w.s.toServer(ct);
    for (const ct of b) w.clink.deliver(ct);
    await settle(3);
  }
  assert.equal(frames, 4, "4 keepalives in 120 idle seconds");
  assert.equal(w.cl.state, "open");
});

test("user mode runs the listener's WebSocket keepalive on peers (with its deadline) and browser sessions (pings only, no deadline)", async () => {
  const { KEEPALIVE_KINDS, keepAliveFor } = await import("../lib/fleet/host/user-mode.mjs");
  assert.deepEqual([...KEEPALIVE_KINDS].sort(), ["browser", "peer"]);
  const calls = [];
  for (const kind of ["peer", "browser", "drive"]) keepAliveFor({ kind, keepalive: (...a) => calls.push([kind, ...a]) });
  assert.deepEqual(calls, [["peer"], ["browser", undefined, 0]]);
});

test("replies (automated review at cc8a532, 1): an open re-verifies the signer against the chain now, as kernel and terminal do: a device removed since the last recheck is refused, audited not-owner", async () => {
  const w = world({ clock: manualClock() }), hub = hubOf(), runs = [], lines = [];
  const H = serveStreams(hub, { providers: new Map([["replies", echo(runs)]]), agentExists: (a) => a === "a", audit: (l) => lines.push(l), host: "h1", streamsOpts: { clock: w.clock } });
  const { s, cl } = w.session({ scope: "host" });
  hub.admit(s);
  const open = async (c, type, meta) => { const r = code(() => c.open(type, meta)); await w.run(); return r; };
  assert.equal(await open(cl, "replies", { agent: "a" }), "ok", "the signer still in the chain");
  const n = hub.rechecks;
  assert.ok(n >= 1, "rechecked");
  hub.chainOwner = false; // (removed from the chain; the session's cached flag still says live)
  assert.equal(await open(cl, "replies", { agent: "a" }), "forbidden");
  assert.deepEqual(lines.at(-1), { op: "stream", device: "dev1", host: "h1", scope: "host", type: "replies", outcome: "refuse", reason: "not-owner" });
  H.stop();
});
