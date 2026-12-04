// Agent to agent, the agent's side (fleet reachability r2 §3): its endpoint socket (agent-endpoint.mjs), its send and
// status (agent-send.mjs), its MCP tools (agent-mcp.mjs), the CLI arguments that give a turn those tools
// (user-clis.mjs), and delivery to an agent on the same host (peer-messages.mjs local, sender.mjs): refused exactly as
// a peer host refuses, delivered into the same inbox record. No process is killed anywhere.
import assert from "node:assert/strict";
import fs, { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "./host-linux-only.mjs";
import { FleetError, newId, MESSAGE_LIFE_MS, MESSAGE_RATE_PER_MIN, MESSAGE_SKEW_MS } from "../lib/fleet/index.mjs";
import { CONNS_MAX, LINE_MAX, SUN_PATH_MAX, agentEndpoints, socketPath } from "../lib/fleet/host/agent-endpoint.mjs";
import { BROADCASTS_PER_MIN, agentSend, parseAddress } from "../lib/fleet/host/agent-send.mjs";
import { TOOLS, callTool, serveMcp } from "../lib/fleet/host/agent-mcp.mjs";
import { MCP_NAME, argvOf, cliAdapter, toolArgs, toolEnv } from "../lib/fleet/host/user-clis.mjs";
import { BROADCAST_MAX, DONE_KEEP, Outbox, PENDING_PER_AGENT, recipientId } from "../lib/fleet/host/outbox.mjs";
import { sender } from "../lib/fleet/host/sender.mjs";
import { inboxFingerprint } from "../lib/fleet/host/turn-runner.mjs";
import { CLAIM_MS, DeliveryLedger, peerMessages } from "../lib/fleet/host/peer-messages.mjs";
import { TurnMarks, ledgerMarks } from "../lib/fleet/host/user-turns.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const SELF = { host: newId(), aud: "https://dev.sagebrush.space", fleet: newId() };
const until = async (f, ms = 4000) => { const t0 = Date.now(); while (!(await f())) { if (Date.now() - t0 > ms) return false; await new Promise((r) => setTimeout(r, 10)); } return true; };

/** One request over a socket: the answer line, parsed; or the connection's error code. */
function ask(path, req) {
  return new Promise((resolve) => {
    const c = net.createConnection(path);
    let buf = "";
    c.setEncoding("utf8");
    c.on("connect", () => c.write(typeof req === "string" ? req : `${JSON.stringify(req)}\n`));
    c.on("data", (d) => { buf += d; const i = buf.indexOf("\n"); if (i >= 0) { c.destroy(); resolve(JSON.parse(buf.slice(0, i))); } });
    c.on("error", (e) => resolve({ error: e.code }));
    c.on("close", () => resolve({ closed: true }));
  });
}

/** A grant body for this host: agents [{ agent, broker, tags }], and each tag they hold as a full network. */
const grantOf = (agents) => ({ host: SELF.host, not_before_ms: Date.now() - 1000, not_after_ms: Date.now() + 3_600_000,
  tags: [...new Set(agents.flatMap((a) => a.tags))].map((tag) => ({ tag, name: "n" })),
  agents: agents.map((a) => ({ agent: a.agent, broker: a.broker, tags: a.tags })) });

// ---- the endpoint ---------------------------------------------------------------------------------------------------

test("an agent's endpoint: its socket 0600 in a 0700 run/ beside its home; the caller is the socket's agent, never a field; refused when the host's messages are off; closed and unlinked at close, a stale client refused", async (t) => {
  const s = tmpDir("sb-ep-");
  const calls = [];
  let api = { send: (agent, req) => { calls.push({ agent, req }); return { id: "m1" }; }, status: (agent, id) => ({ status: "pending", agent, id }) };
  const ep = agentEndpoints({ stateDir: s, api: () => api });
  t.after(() => ep.closeAll());
  const a = newId(), b = newId();
  await ep.open(a); await ep.open(b);
  const pa = socketPath(s, a);
  assert.equal(pa, join(s, "agents", a, "run", "host.sock"));
  assert.ok(lstatSync(pa).isSocket());
  assert.equal(lstatSync(pa).mode & 0o777, 0o600);
  assert.equal(lstatSync(join(s, "agents", a, "run")).mode & 0o777, 0o700);
  assert.equal(existsSync(join(s, "agents", a, "home", "run")), false, "never under the agent's home");
  // (the caller: whichever socket was reached; a `from`/`agent` field is refused by the send's own field check)
  assert.deepEqual(await ask(pa, { id: 1, op: "send", to: "x", text: "hi" }), { id: 1, ok: true, result: { id: "m1" } });
  assert.deepEqual(await ask(socketPath(s, b), { id: "r", op: "send", to: "y", text: "yo" }), { id: "r", ok: true, result: { id: "m1" } });
  assert.deepEqual(calls.map((c) => c.agent), [a, b]);
  assert.deepEqual(calls[0].req, { to: "x", text: "hi" }, "the request's id and op aren't passed on");
  assert.deepEqual((await ask(pa, { id: 2, op: "status", message: "m9" })).result, { status: "pending", agent: a, id: "m9" });
  assert.equal((await ask(pa, { id: 3, op: "status", message: "m9", agent: b })).code, "bad_form", "a status naming another agent");
  assert.equal((await ask(pa, { id: 4, op: "drop" })).code, "bad_form");
  // (a refusal carries its code)
  api = { send: () => { throw new FleetError("not_granted", "no right"); }, status: () => ({}) };
  assert.equal((await ask(pa, { id: 5, op: "send", to: "x", text: "hi" })).code, "not_granted");
  // (an error that isn't a refusal says nothing of itself)
  api = { send: () => { throw new Error(`/secret/path`); }, status: () => ({}) };
  assert.deepEqual(await ask(pa, { id: 6, op: "send", to: "x", text: "hi" }), { id: 6, ok: false, code: "error", message: "the host couldn't answer" });
  api = null;
  assert.equal((await ask(pa, { id: 7, op: "send", to: "x", text: "hi" })).code, "unavailable");
  // (closed: the socket unlinked; a client then finds nothing)
  ep.close(a);
  assert.equal(existsSync(pa), false);
  assert.ok(["ENOENT", "ECONNREFUSED"].includes((await ask(pa, { id: 8, op: "send" })).error));
  assert.ok(ep.has(b) && !ep.has(a), "another agent's endpoint stays");
});

test("an agent's endpoint is made only where it's safe: a stale socket is replaced, anything else at its path (a file, a directory, a symlink) refuses and is left as it was; run/ must be this user's 0700 directory; a path over sun_path refuses saying so", async (t) => {
  const s = tmpDir("sb-ep-");
  const ep = agentEndpoints({ stateDir: s, api: () => null });
  t.after(() => ep.closeAll());
  // (a crashed host's socket: replaced)
  const a = newId();
  mkdirSync(join(s, "agents", a, "run"), { recursive: true, mode: 0o700 });
  const old = net.createServer();
  await new Promise((r) => old.listen(socketPath(s, a), r));
  old.close(); // (Node unlinks its own socket at close: put one back, as a crash leaves it)
  const stale = net.createServer();
  await new Promise((r) => stale.listen(socketPath(s, a), r));
  stale.unref();
  await ep.open(a);
  assert.equal((await ask(socketPath(s, a), { id: 1, op: "send" })).code, "unavailable", "the new socket answers");
  // (a file, a directory, a symlink at the path: refused, left there)
  const target = join(s, "elsewhere");
  writeFileSync(target, "keep", { mode: 0o600 });
  for (const [what, make] of [["file", (p) => writeFileSync(p, "x")], ["directory", (p) => mkdirSync(p)], ["symlink", (p) => symlinkSync(target, p)]]) {
    const b = newId();
    mkdirSync(join(s, "agents", b, "run"), { recursive: true, mode: 0o700 });
    make(socketPath(s, b));
    await assert.rejects(ep.open(b), (e) => e.code === "bad_form", what);
    assert.ok(lstatSync(socketPath(s, b)), `${what} left there`);
    assert.equal(ep.has(b), false);
  }
  assert.equal(readFileSync(target, "utf8"), "keep", "a symlink's target is never touched");
  // (close() of an agent whose path holds something else: left as it is)
  const f = newId();
  mkdirSync(join(s, "agents", f, "run"), { recursive: true, mode: 0o700 });
  writeFileSync(socketPath(s, f), "x");
  ep.close(f);
  assert.ok(existsSync(socketPath(s, f)));
  // (run/ a symlink, or too open: refused)
  const c = newId();
  mkdirSync(join(s, "agents", c), { recursive: true, mode: 0o700 });
  mkdirSync(join(s, "real-run"), { mode: 0o700 });
  symlinkSync(join(s, "real-run"), join(s, "agents", c, "run"));
  await assert.rejects(ep.open(c), (e) => e.code === "bad_form", "run/ a symlink");
  assert.deepEqual(readdirSync(join(s, "real-run")), []);
  const d = newId();
  mkdirSync(join(s, "agents", d, "run"), { recursive: true, mode: 0o700 });
  chmodSync(join(s, "agents", d, "run"), 0o755);
  await assert.rejects(ep.open(d), (e) => e.code === "bad_form", "run/ 0755");
  // (a state directory too long for a socket path: refused with limit, saying so; nothing made)
  const long = join(s, "x".repeat(SUN_PATH_MAX));
  const epLong = agentEndpoints({ stateDir: long, api: () => null });
  const e = newId();
  await assert.rejects(epLong.open(e), (x) => x.code === "limit" && /over 107 bytes/.test(x.message));
  assert.equal(existsSync(join(long, "agents", e)), false);
});

test("an agent's endpoint bounds its connections: a line over LINE_MAX or not JSON closes the connection; at most CONNS_MAX at once; answers in request order", async (t) => {
  const s = tmpDir("sb-ep-");
  let slow = null;
  const ep = agentEndpoints({ stateDir: s, api: () => ({ send: async (_a, req) => { if (req.text === "slow") await slow; return { id: req.text }; }, status: () => ({}) }) });
  t.after(() => ep.closeAll());
  const a = newId();
  await ep.open(a);
  const p = socketPath(s, a);
  assert.deepEqual(await ask(p, "not json\n"), { closed: true });
  assert.deepEqual(await ask(p, "[1]\n"), { closed: true }, "not an object");
  assert.deepEqual(await ask(p, `${JSON.stringify({ id: -1, op: "send" })}\n`), { closed: true }, "a bad request id");
  assert.deepEqual(await ask(p, "x".repeat(LINE_MAX + 2)), { closed: true }, "over LINE_MAX without a newline");
  // (in order on one connection: the slow first answer before the fast second)
  let release; slow = new Promise((r) => { release = r; });
  const answers = await new Promise((resolve) => {
    const c = net.createConnection(p);
    let buf = "";
    c.setEncoding("utf8");
    c.on("connect", () => { c.write(`${JSON.stringify({ id: 1, op: "send", text: "slow" })}\n${JSON.stringify({ id: 2, op: "send", text: "fast" })}\n`); setTimeout(release, 50); });
    c.on("data", (d) => { buf += d; const lines = buf.split("\n").filter(Boolean); if (lines.length === 2) { c.destroy(); resolve(lines.map((l) => JSON.parse(l).id)); } });
  });
  assert.deepEqual(answers, [1, 2]);
  // (CONNS_MAX held open: the next one is closed at once)
  const held = [];
  for (let i = 0; i < CONNS_MAX; i++) held.push(await new Promise((r) => { const c = net.createConnection(p, () => r(c)); }));
  t.after(() => held.forEach((c) => c.destroy()));
  await new Promise((r) => setTimeout(r, 50));
  const over = await ask(p, { id: 9, op: "status" });
  assert.ok(over.closed === true || ["EPIPE", "ECONNRESET"].includes(over.error), `over CONNS_MAX: closed unanswered (${JSON.stringify(over)})`);
  held.pop().destroy();
  assert.ok(await until(async () => (await ask(p, { id: 10, op: "status", message: "x" })).ok === true), "a freed slot serves again");
});

// ---- the send -------------------------------------------------------------------------------------------------------

test("an agent's send: its own messages right, read from the grant at each call (a revoked right refuses the next call), and its being active; the address <agent>@<host> or <agent> on this host; its status only of its own messages", async () => {
  const s = tmpDir("sb-send-");
  const outbox = new Outbox(s, { self: SELF.host });
  const a = newId(), b = newId(), other = newId();
  let broker = ["messages"], active = true;
  const kicks = [];
  const api = agentSend({ self: SELF.host, outbox, sender: { kick: (h) => kicks.push(h) }, grantEntry: (x) => (x === a ? { agent: a, broker, tags: [] } : null), active: () => active });
  const H = newId();
  const r = await api.send(a, { to: `${b}@${H}`, text: "the run finished" });
  assert.deepEqual(outbox.pending().map((m) => [m.id, m.from_agent, m.to_host, m.to_agent]), [[r.id, a, H, b]]);
  assert.deepEqual(kicks, [H]);
  const r2 = await api.send(a, { to: b, text: "same host" });
  assert.equal(outbox.pending().find((m) => m.id === r2.id).to_host, SELF.host, "a bare agent id is on this host");
  assert.deepEqual(api.status(a, r.id), { status: "pending" });
  assert.deepEqual(api.status(other, r.id), { status: "unknown" }, "another agent's message");
  assert.deepEqual(api.status(a, "nope"), { status: "unknown" });
  outbox.finish(r.id, "refused", "not_granted");
  assert.deepEqual(api.status(a, r.id), { status: "refused", reason: "not_granted" });
  // (the right revoked in the grant: the very next call is refused, nothing queued)
  const before = outbox.pending().length;
  broker = ["browser"];
  assert.throws(() => api.send(a, { to: b, text: "x" }), (e) => e.code === "not_granted");
  broker = ["messages"]; active = false;
  assert.throws(() => api.send(a, { to: b, text: "x" }), (e) => e.code === "not_granted", "not active");
  active = true;
  assert.throws(() => api.send(other, { to: b, text: "x" }), (e) => e.code === "not_granted", "not in the grant");
  assert.equal(outbox.pending().length, before);
  // (forms)
  for (const req of [{ to: "nope", text: "x" }, { to: `${b}@${H}@${H}`, text: "x" }, { to: `${b}@`, text: "x" }, { to: 5, text: "x" }, { to: b, text: "x", from: other }, null, [b]]) {
    assert.throws(() => api.send(a, req), (e) => e.code === "bad_form", JSON.stringify(req));
  }
  assert.throws(() => api.send(a, { to: b, text: "" }), (e) => e.code === "bad_form", "empty text");
  assert.deepEqual(parseAddress(`${b}@${H}`, SELF.host), { agent: b, host: H });
  assert.deepEqual(parseAddress(b, SELF.host), { agent: b, host: SELF.host });
});

// ---- the same host --------------------------------------------------------------------------------------------------

/** A host's local delivery: peerMessages over a synthetic grant, an outbox, and its sender with local(). */
function localHost(t, agents, { activeSet } = {}) {
  const s = tmpDir("sb-local-");
  let grant = grantOf(agents);
  const active = activeSet ?? new Set(agents.map((a) => a.agent));
  const audits = [];
  const pm = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => (grant ? { gen: 1, body: grant } : null),
    active: (a) => active.has(a), marks: { isDelivered: () => false }, audit: (l) => audits.push(l) });
  const outbox = new Outbox(s, { self: SELF.host });
  const snd = sender({ self: SELF, outbox, local: (m) => pm.local(m), resolve: async () => null, hub: { peers: new Map() }, sign: async () => { throw new Error("never signed"); },
    chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
  t.after(() => snd.stop());
  const inbox = (agent) => { const d = join(s, "inbox", agent); return existsSync(d) ? readdirSync(d).filter((x) => x.endsWith(".json")).map((x) => JSON.parse(readFileSync(join(d, x), "utf8"))) : []; };
  return { s, pm, outbox, snd, inbox, audits, active, setGrant: (g) => { grant = g; } };
}

test("a message to an agent on the same host: the receiving checks under this host's own grant, into the inbox as a peer's message is (from <agent>@<host>, thread peer:<host>:<agent>), delivered once however often it is retried; nothing signed", async (t) => {
  const tag = newId(), a = newId(), b = newId();
  const h = localHost(t, [{ agent: a, broker: ["messages"], tags: [tag] }, { agent: b, broker: ["messages"], tags: [tag] }]);
  const m = h.outbox.enqueue({ from_agent: a, to_host: SELF.host, to_agent: b, text: "the lattice run finished" });
  h.snd.kick(SELF.host);
  await h.snd.idle();
  assert.deepEqual(h.outbox.outcome(m.id, a)?.status, "delivered");
  const got = h.inbox(b);
  assert.equal(got.length, 1);
  assert.equal(got[0].body, "the lattice run finished");
  assert.deepEqual(got[0].from, { kind: "agent", name: `${a}@${SELF.host}` });
  assert.equal(got[0].thread, `peer:${SELF.host}:${a}`);
  // (a resend of the same id, as after a crash before the outcome was recorded: delivered, not again)
  assert.deepEqual(h.pm.local(m), { status: "delivered" });
  assert.equal(h.inbox(b).length, 1);
  // (and after the delivery, the ledger answers first: the recipient retired and the right gone since, the resend is
  // still the delivered message, not a refusal of a new one, and nothing more lands)
  h.active.delete(b);
  h.setGrant(grantOf([{ agent: a, broker: [], tags: [tag] }, { agent: b, broker: [], tags: [tag] }]));
  assert.deepEqual(h.pm.local(m), { status: "delivered" });
  assert.equal(h.inbox(b).length, 1);
  assert.deepEqual(h.audits.at(-1), { local_message: { id: m.id, status: "delivered", reason: null } }, "metadata only");
  assert.ok(!JSON.stringify(h.audits).includes("lattice"), "never the text");
});

test("a message to an agent on the same host is refused exactly as a peer host refuses one: the recipient without the messages right, retired (not active), unknown, or sharing no tag; the sender without the right; the grant gone or expired; over the rate it waits", async (t) => {
  const tag = newId(), a = newId(), b = newId(), quiet = newId(), stopped = newId(), apart = newId(), noRight = newId();
  const agents = [{ agent: a, broker: ["messages"], tags: [tag] }, { agent: b, broker: ["messages"], tags: [tag] }, { agent: quiet, broker: ["browser"], tags: [tag] },
    { agent: stopped, broker: ["messages"], tags: [tag] }, { agent: apart, broker: ["messages"], tags: [newId()] }, { agent: noRight, broker: ["browser"], tags: [tag] }];
  const h = localHost(t, agents, { activeSet: new Set([a, b, quiet, apart, noRight]) });
  const one = (from, to) => ({ id: newId(), from_agent: from, to_agent: to, text: "x", at_ms: Date.now(), not_after_ms: Date.now() + 60_000 });
  // (the same codes checkAgentMessage gives a peer's message, in checkAgentMessage's own order)
  assert.deepEqual(h.pm.local(one(a, quiet)), { status: "refused", reason: "not_granted" }, "the recipient hasn't opted in");
  assert.deepEqual(h.pm.local(one(a, stopped)), { status: "refused", reason: "not_granted" }, "the recipient isn't active (stopped, retired)");
  assert.deepEqual(h.pm.local(one(a, newId())), { status: "refused", reason: "not_granted" }, "an unknown recipient");
  assert.deepEqual(h.pm.local(one(a, apart)), { status: "refused", reason: "not_granted" }, "no shared tag");
  assert.deepEqual(h.pm.local(one(noRight, b)), { status: "refused", reason: "not_granted" }, "the sender without the right");
  assert.deepEqual(h.pm.local({ ...one(a, b), not_after_ms: Date.now() - 1 }), { status: "refused", reason: "grant_expired" }, "past its end");
  h.setGrant({ ...grantOf(agents), not_after_ms: Date.now() - 1 });
  assert.deepEqual(h.pm.local(one(a, b)), { status: "refused", reason: "grant_expired" }, "this host's grant expired");
  h.setGrant(null);
  assert.deepEqual(h.pm.local(one(a, b)), { status: "retry", reason: "grant_first" }, "no grant yet");
  h.setGrant(grantOf(agents));
  assert.equal(h.inbox(quiet).length + h.inbox(stopped).length + h.inbox(apart).length + h.inbox(b).length, 0, "nothing delivered");
  // (the rate: MESSAGE_RATE_PER_MIN from one agent, then retry with retry_after_ms)
  for (let i = 0; i < MESSAGE_RATE_PER_MIN; i++) assert.equal(h.pm.local(one(a, b)).status, "delivered");
  const over = h.pm.local(one(a, b));
  assert.equal(over.status, "retry"); assert.equal(over.reason, "rate"); assert.ok(over.retry_after_ms > 0);
  // (through the outbox and the sender: a refusal is the message's recorded outcome, as a peer's receipt is)
  const m = h.outbox.enqueue({ from_agent: a, to_host: SELF.host, to_agent: quiet, text: "hello" });
  h.snd.kick(SELF.host);
  await h.snd.idle();
  assert.deepEqual(h.outbox.outcome(m.id, a), { status: "refused", reason: "not_granted", at_ms: h.outbox.outcome(m.id).at_ms });
});

// ---- the tools ------------------------------------------------------------------------------------------------------

test("the agent's MCP server: initialize, tools/list (message_send, message_status), a call carried to the endpoint and its answer; a refusal is a tool error naming its code; an endpoint that isn't there is `unavailable`", async (t) => {
  const s = tmpDir("sb-mcp-");
  const sent = [];
  const ep = agentEndpoints({ stateDir: s, api: () => ({ send: (agent, req) => { sent.push({ agent, req }); if (req.text === "no") throw new FleetError("not_granted", "no right"); return { id: "M1" }; }, status: (_a, id) => ({ status: id === "M1" ? "delivered" : "unknown" }) }) });
  t.after(() => ep.closeAll());
  const a = newId();
  await ep.open(a);
  const input = new PassThrough(), output = new PassThrough();
  const lines = [];
  output.setEncoding("utf8");
  let obuf = "";
  output.on("data", (d) => { obuf += d; let i; while ((i = obuf.indexOf("\n")) >= 0) { lines.push(JSON.parse(obuf.slice(0, i))); obuf = obuf.slice(i + 1); } });
  const done = serveMcp({ socket: socketPath(s, a), input, output });
  const rpc = async (id, method, params) => { input.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`); assert.ok(await until(() => lines.some((l) => l.id === id))); return lines.find((l) => l.id === id); };
  const init = await rpc(1, "initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } });
  assert.equal(init.result.serverInfo.name, MCP_NAME);
  assert.deepEqual(init.result.capabilities, { tools: {} });
  input.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  assert.deepEqual((await rpc(2, "tools/list")).result.tools.map((x) => x.name), ["message_send", "message_broadcast", "message_status"]);
  const call = await rpc(3, "tools/call", { name: "message_send", arguments: { to: "B", text: "hi" } });
  assert.deepEqual(call.result.structuredContent, { id: "M1" });
  assert.equal(call.result.isError, undefined);
  assert.deepEqual(sent, [{ agent: a, req: { to: "B", text: "hi" } }], "the agent is the endpoint's");
  assert.deepEqual((await rpc(4, "tools/call", { name: "message_status", arguments: { id: "M1" } })).result.structuredContent, { status: "delivered" });
  const refused = await rpc(5, "tools/call", { name: "message_send", arguments: { to: "B", text: "no" } });
  assert.equal(refused.result.isError, true);
  assert.match(refused.result.content[0].text, /^refused: not_granted/);
  assert.equal((await rpc(6, "tools/call", { name: "other", arguments: {} })).result.isError, true);
  assert.equal((await rpc(7, "nope")).error.code, -32601);
  input.end();
  await done;
  // (an endpoint that isn't there: unavailable, not a hang)
  ep.close(a);
  const gone = await callTool(socketPath(s, a), "message_send", { to: "B", text: "hi" });
  assert.equal(gone.isError, true);
  assert.match(gone.content[0].text, /^refused: unavailable/);
  assert.deepEqual(TOOLS.map((x) => x.inputSchema.required), [["to", "text"], ["to", "text"], ["id"]]);
});

test("a turn's CLI is given the agent's tools: claude's --mcp-config and --allowedTools (each one value), codex's config overrides before its subcommand, opencode's inline config in its environment (never over the person's); no tools, no change", () => {
  const tools = { command: "/usr/bin/node", args: ["/opt/sb/bin/sagebrush-agent.mjs", "host", "--user", "mcp", "--socket", "/s/agents/A/run/host.sock"] };
  const claude = argvOf({ cli: "claude", model: null, args: ["--x"] }, "sid", tools);
  const cfg = claude.find((x) => x.startsWith("--mcp-config="));
  assert.deepEqual(JSON.parse(cfg.slice("--mcp-config=".length)), { mcpServers: { sagebrush: { type: "stdio", command: tools.command, args: tools.args } } });
  assert.ok(claude.includes("--allowedTools=mcp__sagebrush__message_send,mcp__sagebrush__message_broadcast,mcp__sagebrush__message_status"));
  assert.deepEqual(claude.slice(-3), ["--x", "--resume", "sid"], "the person's args and the resume after them");
  const codex = argvOf({ cli: "codex", model: null, args: [] }, null, tools);
  assert.deepEqual(codex.slice(0, 5), ["-c", `mcp_servers.sagebrush.command="/usr/bin/node"`, "-c", `mcp_servers.sagebrush.args=${JSON.stringify(tools.args)}`, "exec"]);
  assert.deepEqual(argvOf({ cli: "opencode", model: null, args: [] }, null, tools), argvOf({ cli: "opencode", model: null, args: [] }, null));
  assert.deepEqual(toolArgs("claude", null), []);
  // (opencode: an inline config layer in its environment, the released v1 shape; never over the person's own)
  const base = { PATH: "/usr/bin" };
  const oc = toolEnv("opencode", tools, base);
  assert.deepEqual(JSON.parse(oc.env.OPENCODE_CONFIG_CONTENT), { mcp: { sagebrush: { type: "local", command: [tools.command, ...tools.args], enabled: true } } });
  assert.equal(oc.env.PATH, "/usr/bin");
  assert.equal(base.OPENCODE_CONFIG_CONTENT, undefined, "the host's environment isn't changed");
  const mine = toolEnv("opencode", tools, { OPENCODE_CONFIG_CONTENT: "{\"theme\":\"x\"}" });
  assert.equal(mine.env.OPENCODE_CONFIG_CONTENT, "{\"theme\":\"x\"}");
  assert.match(mine.note, /OPENCODE_CONFIG_CONTENT is already set/);
  for (const cli of ["claude", "codex"]) assert.deepEqual(toolEnv(cli, tools, base), { env: base });
  assert.deepEqual(toolEnv("opencode", null, base), { env: base });
  assert.deepEqual(argvOf({ cli: "claude", model: null, args: [] }, null), ["-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"]);
});

test("the agent's endpoint follows its runner: opened at activate (the turn's CLI then gets the tools), closed at deactivate and at the drain, never left open for an agent stopped while it opened", async (t) => {
  const { TurnHost, TurnMarks, Procs } = await import("../lib/fleet/host/user-mode.mjs");
  const s = tmpDir("sb-th-");
  const ep = agentEndpoints({ stateDir: s, api: () => null });
  t.after(() => ep.closeAll());
  const th = new TurnHost({ stateDir: s, procs: new Procs(join(s, "run")), marks: new TurnMarks(join(s, "turns")), homeOf: (a) => join(s, "agents", a, "home"),
    endpoints: ep, mcp: { command: "/n", args: (sock) => ["mcp", sock] } });
  const a = newId(), b = newId();
  th.activate(a);
  assert.ok(await until(() => ep.has(a)));
  assert.ok(lstatSync(socketPath(s, a)).isSocket());
  th.deactivate(a);
  assert.equal(ep.has(a), false);
  assert.equal(existsSync(socketPath(s, a)), false);
  // (stopped before its endpoint was made: closed as soon as it is)
  th.activate(b); th.deactivate(b);
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(ep.has(b), false);
  assert.equal(existsSync(socketPath(s, b)), false);
  th.activate(a);
  assert.ok(await until(() => ep.has(a)));
  await th.drain(1000);
  assert.equal(ep.has(a), false);
  assert.equal(existsSync(socketPath(s, a)), false);
});

test("an opencode turn is spawned with its tools in OPENCODE_CONFIG_CONTENT (and the person's own variable kept, noted once); its argv is unchanged", () => {
  const tools = { command: "/n", args: ["mcp", "/s/host.sock"] };
  const spawned = [], notes = [];
  const fakeProc = () => ({ pid: undefined, stdout: new PassThrough(), on() { return this; } });
  const spawnFn = (bin, argv, opts) => { spawned.push({ argv, env: opts.env }); return fakeProc(); };
  const s = tmpDir("sb-oc-");
  for (const env of [{ PATH: "/usr/bin" }, { PATH: "/usr/bin", OPENCODE_CONFIG_CONTENT: "{}" }]) {
    const cli = cliAdapter({ runtime: { cli: "opencode", model: null, args: [] }, cwd: s, env, tools: () => tools, spawnFn, onEvent: () => {}, onExit: () => {}, onNote: (n) => notes.push(n) });
    for (let i = 0; i < 2; i++) { try { cli.spawn().write(JSON.stringify({ type: "user", message: { role: "user", content: "hi" } })); } catch { /* (no pid: EPIPE) */ } }
  }
  assert.equal(spawned.length, 4);
  assert.deepEqual(JSON.parse(spawned[0].env.OPENCODE_CONFIG_CONTENT).mcp.sagebrush.command, ["/n", "mcp", "/s/host.sock"]);
  assert.deepEqual(spawned[0].argv, argvOf({ cli: "opencode", model: null, args: [] }, null));
  assert.equal(spawned[2].env.OPENCODE_CONFIG_CONTENT, "{}", "the person's own kept");
  assert.equal(notes.filter((n) => /OPENCODE_CONFIG_CONTENT/.test(n)).length, 1, "noted once for that agent's CLI");
});

test("a retirement closes an endpoint this host never opened (a crashed host's socket at its path): unlinked, so a client finds nothing", async (t) => {
  const s = tmpDir("sb-ep-");
  const a = newId();
  mkdirSync(join(s, "agents", a, "run"), { recursive: true, mode: 0o700 });
  // (a socket left by a host that crashed: bound by another server, its file still there once that one is gone)
  const old = net.createServer();
  await new Promise((r) => old.listen(socketPath(s, a), r));
  const ep = agentEndpoints({ stateDir: s, api: () => null });
  t.after(() => { ep.closeAll(); old.close(); });
  assert.equal(ep.has(a), false);
  ep.close(a);
  assert.equal(existsSync(socketPath(s, a)), false, "unlinked");
});

// ---- the review's rows (each a case that once went wrong) ---------------------------------------------------------------

test("an endpoint never reaches through a symlink: an agent's run/ or its own directory linked to another agent's leaves that agent's socket in place; an agents/ root that is a symlink makes no endpoint", async (t) => {
  const s = tmpDir("sb-ep-");
  const ep = agentEndpoints({ stateDir: s, api: () => null });
  t.after(() => ep.closeAll());
  const victim = newId();
  await ep.open(victim);
  const vs = socketPath(s, victim);
  // (run/ a symlink to the victim's run/)
  const a = newId();
  mkdirSync(join(s, "agents", a), { mode: 0o700 });
  symlinkSync(join(s, "agents", victim, "run"), join(s, "agents", a, "run"));
  ep.close(a);
  assert.ok(lstatSync(vs).isSocket(), "run/ linked: the victim's socket stays");
  // (the agent's own directory a symlink to the victim's)
  const b = newId();
  symlinkSync(join(s, "agents", victim), join(s, "agents", b));
  ep.close(b);
  assert.ok(lstatSync(vs).isSocket(), "agents/<b> linked: the victim's socket stays");
  await assert.rejects(ep.open(b), (e) => e.code === "bad_form", "and opening through it is refused");
  assert.ok(lstatSync(vs).isSocket());
  assert.equal((await ask(vs, { id: 1, op: "status", message: "x" })).code, "unavailable", "the victim still answers");
  // (the agents' root itself a symlink: no endpoint is made through it, and nothing appears in its target)
  const s2 = tmpDir("sb-ep-"), target = tmpDir("sb-ep-target-");
  symlinkSync(target, join(s2, "agents"));
  const ep2 = agentEndpoints({ stateDir: s2, api: () => null });
  t.after(() => ep2.closeAll());
  await assert.rejects(ep2.open(newId()), (e) => e.code === "bad_form", "agents/ a symlink");
  assert.deepEqual(readdirSync(target), [], "nothing made in the target");
});

test("an endpoint closed while it was still opening: that open settles, and a reopen serves", async (t) => {
  const s = tmpDir("sb-ep-");
  const ep = agentEndpoints({ stateDir: s, api: () => ({ send: () => ({}), status: () => ({ status: "unknown" }) }) });
  t.after(() => ep.closeAll());
  const a = newId();
  let settled = false;
  const first = ep.open(a).then(() => { settled = true; }, () => { settled = true; });
  ep.close(a);
  await ep.open(a);
  assert.ok(await until(() => settled, 150), "the first open settled");
  await first;
  assert.ok(ep.has(a));
  assert.deepEqual((await ask(socketPath(s, a), { id: 1, op: "status", message: "x" })).result, { status: "unknown" }, "the reopened endpoint serves");
});

test("a close after a reopen was asked wins: open, close, reopen (still waiting), close; both opens settle and no endpoint is left", async (t) => {
  const s = tmpDir("sb-ep-");
  const ep = agentEndpoints({ stateDir: s, api: () => ({ send: () => ({}), status: () => ({ status: "unknown" }) }) });
  t.after(() => ep.closeAll());
  const a = newId();
  const first = ep.open(a).catch(() => {});
  ep.close(a);
  const second = ep.open(a).catch(() => {});
  ep.close(a);
  await Promise.all([first, second]);
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(ep.has(a), false);
  assert.equal(existsSync(socketPath(s, a)), false, "no socket left");
  const r = await ask(socketPath(s, a), { id: 1, op: "status", message: "x" });
  assert.ok(r.error === "ENOENT" || r.error === "ECONNREFUSED", JSON.stringify(r));
  // (and a later open, asked after the last close, serves)
  await ep.open(a);
  assert.deepEqual((await ask(socketPath(s, a), { id: 2, op: "status", message: "x" })).result, { status: "unknown" });
});

test("text that isn't well-formed Unicode (a lone surrogate) is refused at the send, bad_form, whichever route it would take; supplementary characters are fine", async () => {
  const s = tmpDir("sb-send-");
  const outbox = new Outbox(s, { self: SELF.host });
  const a = newId();
  const api = agentSend({ self: SELF.host, outbox, sender: { kick: () => {} }, grantEntry: () => ({ agent: a, broker: ["messages"], tags: [] }), active: () => true });
  for (const to of [newId(), `${newId()}@${newId()}`]) {
    assert.throws(() => api.send(a, { to, text: "half \ud800 a pair" }), (e) => e.code === "bad_form", to);
    assert.throws(() => api.send(a, { to, text: "\udc00" }), (e) => e.code === "bad_form", to);
    assert.ok((await api.send(a, { to, text: "a pair 😀 is fine" })).id);
  }
  assert.equal(outbox.pending().length, 2, "only the well-formed ones are queued");
});

test("a message to this host's own agent delivered just before a crash (its outcome unrecorded, or even the journal's done), is delivered after a restart at or past its deadline, never expired; one whose file never landed is dropped, never written late", async (t) => {
  const s = tmpDir("sb-local-");
  const tag = newId(), a = newId(), b = newId();
  const grant = grantOf([{ agent: a, broker: ["messages"], tags: [tag] }, { agent: b, broker: ["messages"], tags: [tag] }]);
  grant.tags = [{ tag, name: "n" }];
  let clock = Date.now();
  const now = () => clock;
  const build = () => {
    const outbox = new Outbox(s, { self: SELF.host, now });
    const pm = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
      active: () => true, marks: { isDelivered: () => false }, now, keepLocal: (id) => outbox.outcome(id)?.status === "pending" });
    const snd = sender({ self: SELF, outbox, now, local: (m) => pm.local(m), localDelivered: (id) => pm.localDelivered(id), resolve: async () => null, hub: { peers: new Map() },
      sign: async () => { throw new Error("never signed"); }, chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
    t.after(() => snd.stop());
    return { outbox, pm, snd };
  };
  const ledgerPath = join(s, "peer", "delivered.jsonl");
  for (const [late, cut] of [[0, false], [1, false], [3_600_000, false], [0, true], [3_600_000, true]]) {
    const h = build();
    const m = h.outbox.enqueue({ from_agent: a, to_host: SELF.host, to_agent: b, text: `run ${late} ${cut}`, life_ms: 60_000 });
    // (delivered into the inbox and the ledger, then the crash: the outbox never hears of it. `cut`: the crash came
    //  after the inbox file was durable but before the ledger's `done`, which is dropped from the journal)
    assert.equal(h.pm.local(m).status, "delivered");
    if (cut) writeFileSync(ledgerPath, readFileSync(ledgerPath, "utf8").split("\n").filter((l) => !(l.includes('"k":"done"') && l.includes(m.id))).join("\n"));
    clock = m.not_after_ms + late;
    const r = build();
    r.snd.kick(SELF.host);
    await r.snd.idle();
    assert.equal(r.outbox.outcome(m.id, a)?.status, "delivered", `restarted ${late} ms past the deadline${cut ? ", done not journaled" : ""}`);
    clock = Date.now();
  }
  const inbox = readdirSync(join(s, "inbox", b)).filter((x) => x.endsWith(".json"));
  assert.equal(inbox.length, 5, "each delivered once, never written again");
  // (and one whose file never reached the inbox (pending, no file) is dropped at the deadline: never delivered late)
  const h = build();
  const m = h.outbox.enqueue({ from_agent: a, to_host: SELF.host, to_agent: b, text: "never written", life_ms: 60_000 });
  h.pm.local(m);
  const seqFile = readdirSync(join(s, "inbox", b)).filter((x) => x.endsWith(".json")).find((x) => readFileSync(join(s, "inbox", b, x), "utf8").includes("never written"));
  rmSync(join(s, "inbox", b, seqFile));
  writeFileSync(ledgerPath, readFileSync(ledgerPath, "utf8").split("\n").filter((l) => !(l.includes('"k":"done"') && l.includes(m.id))).join("\n"));
  clock = m.not_after_ms + 1;
  const r = build();
  r.snd.kick(SELF.host);
  await r.snd.idle();
  assert.equal(r.outbox.outcome(m.id, a)?.status, "expired");
  assert.equal(readdirSync(join(s, "inbox", b)).filter((x) => x.endsWith(".json")).length, 5, "not written late");
});

test("a restart at the deadline that can't read the inbox (EIO) keeps the delivery's evidence and never concludes expired: the message waits, and is delivered once the inbox reads again; the journal still names it after a second restart", async (t) => {
  const s = tmpDir("sb-local-eio-");
  const tag = newId(), a = newId(), b = newId();
  const grant = grantOf([{ agent: a, broker: ["messages"], tags: [tag] }, { agent: b, broker: ["messages"], tags: [tag] }]);
  grant.tags = [{ tag, name: "n" }];
  let clock = Date.now(), eio = false;
  const now = () => clock;
  const inbox = join(s, "inbox", b);
  // (the inbox's message files unreadable while `eio`; everything else, the journal included, as it is)
  const fsx = { ...fs, readFileSync: (p, ...r) => { if (eio && String(p).startsWith(inbox)) throw Object.assign(new Error("EIO"), { code: "EIO" }); return fs.readFileSync(p, ...r); } };
  const wakes = [];
  const timers = { set: (fn) => { wakes.push(fn); return wakes.length; }, clear: () => {} }; // (a backoff's wake-up, fired by the row)
  const build = () => {
    const outbox = new Outbox(s, { self: SELF.host, now });
    const pm = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
      active: () => true, marks: { isDelivered: () => false }, now, fsx, keepLocal: (id) => outbox.outcome(id)?.status === "pending" });
    const snd = sender({ self: SELF, outbox, now, timers, local: (m) => pm.local(m), localDelivered: (id) => pm.localDelivered(id), resolve: async () => null, hub: { peers: new Map() },
      sign: async () => { throw new Error("never signed"); }, chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
    t.after(() => snd.stop());
    return { outbox, pm, snd };
  };
  const ledgerPath = join(s, "peer", "delivered.jsonl");
  const h = build();
  const m = h.outbox.enqueue({ from_agent: a, to_host: SELF.host, to_agent: b, text: "delivered, then EIO", life_ms: 60_000 });
  assert.equal(h.pm.local(m).status, "delivered");
  // (the crash came after the file, before `done`: the journal's done dropped; the restart is exactly at the deadline)
  writeFileSync(ledgerPath, readFileSync(ledgerPath, "utf8").split("\n").filter((l) => !(l.includes('"k":"done"') && l.includes(m.id))).join("\n"));
  clock = m.not_after_ms;
  eio = true;
  const r = build();
  assert.ok(readFileSync(ledgerPath, "utf8").includes(m.id), "the pending record survives the restart's compaction");
  r.snd.kick(SELF.host);
  await r.snd.idle();
  assert.equal(r.outbox.outcome(m.id, a)?.status, "pending", "unknown: neither expired nor delivered");
  // (another restart, the inbox still unreadable: the evidence is still kept)
  const r2 = build();
  r2.snd.kick(SELF.host);
  await r2.snd.idle();
  assert.equal(r2.outbox.outcome(m.id, a)?.status, "pending");
  assert.ok(readFileSync(ledgerPath, "utf8").includes(m.id));
  // (the inbox reads again: delivered, and nothing written a second time)
  eio = false;
  wakes.at(-1)();
  await r2.snd.idle();
  assert.equal(r2.outbox.outcome(m.id, a)?.status, "delivered");
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).length, 1, "delivered once");
});

test("recovery never doubles, drops or expires a delivered message: an unreadable inbox just before the deadline writes no second copy; an unreadable outbox keeps the ledger's record; a message its turn acknowledged after a lost `done` is delivered; a file that never landed is never written late, even past a failed read; every unreadable read is bounded", async (t) => {
  const s = tmpDir("sb-local-rec-");
  const tag = newId(), a = newId(), b = newId();
  const grant = grantOf([{ agent: a, broker: ["messages"], tags: [tag] }, { agent: b, broker: ["messages"], tags: [tag] }]);
  grant.tags = [{ tag, name: "n" }];
  let clock = Date.now(), eioInbox = false, eioOutbox = false, eioOnce = 0, reads = 0;
  const now = () => clock;
  const inbox = join(s, "inbox", b), acked = new Map(); // (seq -> the acknowledged message's fingerprint)
  // (EIO on the inbox's or the outbox's files while asked, or on the next `eioOnce` inbox reads; past 1000 of them a
  //  loop is what's running, and every write then fails too, which no loop swallows: the row fails, never hangs)
  const loop = () => { if (reads > 1000) throw Object.assign(new Error("unbounded"), { code: "ELOOP" }); };
  const fsx = { ...fs,
    readFileSync: (p, ...r) => {
      const inInbox = String(p).startsWith(inbox);
      const io = (eioInbox && inInbox) || (eioOutbox && String(p).startsWith(join(s, "outbox"))) || (inInbox && eioOnce > 0 && eioOnce--);
      if (io) { reads++; loop(); throw Object.assign(new Error("EIO"), { code: "EIO" }); }
      return fs.readFileSync(p, ...r);
    },
    openSync: (...x) => { loop(); return fs.openSync(...x); },
    linkSync: (...x) => { loop(); return fs.linkSync(...x); },
  };
  const wakes = [];
  const timers = { set: (fn) => { wakes.push(fn); return wakes.length; }, clear: () => {} };
  const build = () => {
    const outbox = new Outbox(s, { self: SELF.host, now, fsx });
    const pm = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
      active: () => true, marks: { isDelivered: (_x, seq) => acked.has(seq), heardAs: (_x, seq) => acked.get(seq) ?? null }, now, fsx, keepLocal: (id) => outbox.keeps(id) });
    const snd = sender({ self: SELF, outbox, now, timers, local: (m) => pm.local(m), localDelivered: (id) => pm.localDelivered(id), resolve: async () => null, hub: { peers: new Map() },
      sign: async () => { throw new Error("never signed"); }, chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
    t.after(() => snd.stop());
    return { outbox, pm, snd };
  };
  const ledgerPath = join(s, "peer", "delivered.jsonl");
  const dropDone = (id) => writeFileSync(ledgerPath, readFileSync(ledgerPath, "utf8").split("\n").filter((l) => !(l.includes('"k":"done"') && l.includes(id))).join("\n"));
  const files = () => (existsSync(inbox) ? readdirSync(inbox).filter((x) => x.endsWith(".json")) : []);
  const fileOf = (text) => files().find((x) => fs.readFileSync(join(inbox, x), "utf8").includes(text));
  const run = async (h) => { h.snd.kick(SELF.host); await h.snd.idle(); };
  const send = (text) => { const h = build(); const m = h.outbox.enqueue({ from_agent: a, to_host: SELF.host, to_agent: b, text, life_ms: 60_000 }); assert.equal(h.pm.local(m).status, "delivered"); return m; };

  // (1) the file landed, `done` was lost, the restart is 1 ms before the deadline with the inbox unreadable: nothing
  //     is written, the outcome waits, and once the inbox reads it is delivered with its one copy
  const m1 = send("one");
  dropDone(m1.id);
  clock = m1.not_after_ms - 1;
  eioInbox = true;
  const r1 = build();
  await run(r1);
  assert.equal(r1.outbox.outcome(m1.id, a)?.status, "pending");
  eioInbox = false;
  clock = m1.not_after_ms;
  wakes.at(-1)?.();
  await r1.snd.idle();
  assert.equal(r1.outbox.outcome(m1.id, a)?.status, "delivered");
  assert.equal(files().filter((x) => fs.readFileSync(join(inbox, x), "utf8").includes('"body":"one"')).length, 1, "one copy, never a second");
  clock = Date.now();

  // (2) delivered and `done` recorded, the outcome not: a restart at the deadline that can't read the outbox keeps
  //     the ledger's record; the next, healthy restart answers delivered
  const m2 = send("two");
  clock = m2.not_after_ms;
  eioOutbox = true;
  build();
  eioOutbox = false;
  assert.ok(readFileSync(ledgerPath, "utf8").includes(m2.id), "the record survives a restart that couldn't read the outbox");
  const r2 = build();
  await run(r2);
  assert.equal(r2.outbox.outcome(m2.id, a)?.status, "delivered");
  clock = Date.now();

  // (3) `done` was lost after the file landed, then the turn acknowledged it (marked delivered, its file removed): at
  //     the deadline delivered, and before it nothing is written again
  for (const late of [-1, 0]) {
    const m3 = send(`three ${late}`);
    dropDone(m3.id);
    const name = fileOf(`three ${late}`);
    acked.set(Number(name.slice(0, -".json".length)), inboxFingerprint(JSON.parse(fs.readFileSync(join(inbox, name), "utf8"))));
    rmSync(join(inbox, name));
    const before = files().length;
    clock = m3.not_after_ms + late;
    const r3 = build();
    await run(r3);
    if (late < 0) { clock = m3.not_after_ms; wakes.at(-1)?.(); await r3.snd.idle(); }
    assert.equal(r3.outbox.outcome(m3.id, a)?.status, "delivered", `restarted ${late} ms from the deadline`);
    assert.equal(files().length, before, "never written again");
    clock = Date.now();
  }

  // (4) a message whose file never landed (pending, no file, `done` never written), restarted past its deadline with
  //     its inbox read failing once: kept as unknown, never written late, and expired once the inbox reads
  const m4 = send("four");
  rmSync(join(inbox, fileOf("four")));
  dropDone(m4.id);
  const before4 = files().length;
  clock = m4.not_after_ms + 1;
  eioOnce = 1;
  const r4 = build();
  await run(r4);
  assert.equal(r4.outbox.outcome(m4.id, a)?.status, "expired");
  assert.equal(files().length, before4, "never written late");
  clock = Date.now();
  assert.ok(reads < 1000, `the unreadable reads stayed bounded (${reads})`);
});

test("the MCP server answers anything but a JSON-RPC 2.0 request (another version, an id neither string nor integer, a non-object) with -32600 and goes on; a batch gets its answers in order; it negotiates a version it speaks; a call whose arguments its schema refuses is -32602, never sent to the host", async (t) => {
  const s = tmpDir("sb-mcp-");
  const calls = [];
  const ep = agentEndpoints({ stateDir: s, api: () => ({ send: (agent, req) => { calls.push(req); return { id: "M" }; }, status: (_a, id) => { calls.push({ id }); return { status: "unknown" }; } }) });
  t.after(() => ep.closeAll());
  const a = newId();
  await ep.open(a);
  const input = new PassThrough(), output = new PassThrough();
  const lines = [];
  output.setEncoding("utf8");
  let obuf = "";
  output.on("data", (d) => { obuf += d; let i; while ((i = obuf.indexOf("\n")) >= 0) { lines.push(JSON.parse(obuf.slice(0, i))); obuf = obuf.slice(i + 1); } });
  const done = serveMcp({ socket: socketPath(s, a), input, output });
  const raw = async (text, pick) => { const n = lines.length; input.write(`${text}\n`); assert.ok(await until(() => lines.length > n)); return pick ? lines.find(pick) : lines.at(-1); };
  const rpc = (id, method, params) => raw(JSON.stringify({ jsonrpc: "2.0", id, method, params }), (l) => l.id === id);
  assert.equal((await rpc(1, "initialize", { protocolVersion: "1900-01-01" })).result.protocolVersion, "2025-06-18", "an unknown version: our newest");
  assert.equal((await rpc(2, "initialize", { protocolVersion: "2025-03-26" })).result.protocolVersion, "2025-03-26", "a version we speak: kept");
  for (const bad of ['"just a string"', "42", "null", "[]", '{"jsonrpc":"2.0","id":7}', '{"jsonrpc":"1.0","id":8,"method":"ping"}', '{"id":9,"method":"ping"}']) {
    const r = await raw(bad);
    assert.equal(r.error.code, -32600, bad);
  }
  // (an id that is neither a string nor an integer: invalid, answered with a null id)
  for (const id of ["true", "{}", "[]", "1.5"]) {
    const r = await raw(`{"jsonrpc":"2.0","id":${id},"method":"ping"}`);
    assert.deepEqual([r.id, r.error?.code], [null, -32600], id);
  }
  // (params, when present, is an object or an array: anything else is invalid, and the next request is still served)
  for (const [i, params] of ["false", "1", '"x"', "null"].entries()) {
    const r = await raw(`{"jsonrpc":"2.0","id":"p${i}","method":"ping","params":${params}}`, (l) => l.id === `p${i}`);
    assert.equal(r.error.code, -32600, params);
    assert.deepEqual((await rpc(`ok-${params}`, "ping", {})).result, {}, `after params ${params}`);
  }
  // (a batch: each request answered in order, notifications left out; an invalid member answered invalid)
  const batch = await raw('[{"jsonrpc":"2.0","id":"b1","method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":"b2","method":"ping"},5]');
  assert.deepEqual(batch.map((x) => [x.id, x.result ?? x.error.code]), [["b1", {}], ["b2", {}], [null, -32600]]);
  assert.deepEqual((await rpc(3, "ping")).result, {}, "and the server goes on");
  for (const [name, args] of [["message_status", { id: "M", label: "x" }], ["message_status", {}], ["message_status", { id: 5 }], ["message_send", { to: "B" }], ["message_send", { to: "B", text: "x", from: "C" }], ["message_send", null]]) {
    assert.equal((await rpc(`c-${name}-${JSON.stringify(args)}`, "tools/call", { name, arguments: args })).error.code, -32602, `${name} ${JSON.stringify(args)}`);
  }
  assert.deepEqual(calls, [], "none reached the host");
  assert.deepEqual((await rpc(4, "tools/call", { name: "message_status", arguments: { id: "M" } })).result.structuredContent, { status: "unknown" });
  input.end();
  await done;
});

test("a delivered mark keeps the message's fingerprint: the ledger calls an acknowledged seq with no file its own only when the fingerprint is its message's (not written again, done); another message's, or none, costs the next seq when its sender sends again", () => {
  const s = tmpDir("sb-heard-");
  const marks = new TurnMarks(join(s, "turns"));
  const a = newId(), msg = { at: "2026-12-01T00:00:00.000Z", thread: "peer:h:x", body: "hi", from: { kind: "agent", name: "x@h" } };
  marks.deliveredMark(a, 7, inboxFingerprint(msg));
  marks.deliveredMark(a, 8);
  const again = new TurnMarks(join(s, "turns"));
  assert.equal(again.heardAs(a, 7), inboxFingerprint(msg), "kept durably");
  assert.equal(again.heardAs(a, 8), null, "marked without one");
  assert.equal(again.heardAs(a, 9), null, "not delivered");
  for (let i = 0; i < 1030; i++) again.deliveredMark(a, 100 + i, "f");
  assert.equal(again.heardAs(a, 7), null, "bounded with the delivered seqs");
  assert.notEqual(inboxFingerprint(msg), inboxFingerprint({ ...msg, body: "ho" }));
  // (the ledger: a pending entry at a seq with no file, acknowledged)
  const host = newId(), agent = newId(), now = Date.now();
  for (const [fp, files] of [[inboxFingerprint(msg), []], [inboxFingerprint({ ...msg, body: "another" }), ["5001.json"]], [null, ["5001.json"]]]) {
    const st = tmpDir("sb-heard-l-"), pdir = join(st, "peer"), id = newId();
    mkdirSync(pdir, { recursive: true });
    mkdirSync(join(st, "inbox", agent), { recursive: true });
    writeFileSync(join(pdir, "delivered.jsonl"), `${JSON.stringify({ k: "pending", from_host: host, id, agent, seq: 5000, not_after_ms: now + 60_000, m: msg })}\n`);
    const L = new DeliveryLedger(pdir, { stateDir: st, marks: { isDelivered: (_x, q) => q === 5000, heardAs: (_x, q) => (q === 5000 ? fp : null) }, now: () => now });
    // (confirmed at the start when the fingerprint is its own; otherwise written by its sender's next attempt)
    if (files.length) { assert.equal(L.state(host, id), "pending", String(fp)); L.deliver({ from_host: host, id, agent, not_after_ms: now + 60_000, m: msg }); }
    assert.equal(L.state(host, id), "done", String(fp));
    assert.deepEqual(readdirSync(join(st, "inbox", agent)).filter((x) => x.endsWith(".json")), files, String(fp));
  }
});

test("a journal append that fails partway while recovering is never swallowed: the load fails (torn), nothing is appended after the fragment, and a later healthy start delivers and reports both messages", async (t) => {
  const s = tmpDir("sb-torn-");
  const dir = join(s, "peer"), journal = join(dir, "delivered.jsonl");
  let clock = 1000;
  const host = newId(), agent = newId(), a = newId();
  const outbox = new Outbox(s, { self: host, now: () => clock });
  const options = { stateDir: s, now: () => clock, keep: () => true, marks: { isDelivered: () => false } };
  const msg = (body) => ({ at: "2026-12-03T00:00:00.000Z", thread: "peer:x:y", body, from: { kind: "agent", name: "a@h" } });
  // (fs whose append of `id`'s done writes 12 bytes, then fails: at most `n` times)
  const partial = (id, n) => {
    let left = n;
    return new Proxy(fs, { get: (o, k) => (k === "writeSync" ? (fd, buf, off, len) => {
      const text = String(buf);
      if (left > 0 && text.includes('"k":"done"') && text.includes(id)) { left--; o.writeSync(fd, buf, off, Math.min(12, len)); throw Object.assign(new Error("partial"), { code: "EIO" }); }
      return o.writeSync(fd, buf, off, len);
    } : o[k]) });
  };
  const wellFormed = () => fs.readFileSync(journal, "utf8").split("\n").filter(Boolean).every((l) => { try { JSON.parse(l); return true; } catch { return false; } });

  // (A delivered, its done lost: the recovering start's done append fails partway, and the start fails)
  new DeliveryLedger(dir, options).deliver({ from_host: host, id: a, agent, not_after_ms: 61_000, m: msg("first") });
  fs.writeFileSync(journal, fs.readFileSync(journal, "utf8").split("\n").filter((l) => !l.includes('"k":"done"')).join("\n"));
  assert.throws(() => new DeliveryLedger(dir, { ...options, fsx: partial(a, 1) }), (e) => e.code === "EIO");
  // (on the live path too: B's done fails partway, then the reload at C's deliver fails the same way; neither appends
  //  after the fragment)
  const L = new DeliveryLedger(dir, options);
  assert.equal(L.state(host, a), "done", "a healthy start finishes A");
  clock = 1001;
  const b = outbox.enqueue({ from_agent: newId(), to_host: host, to_agent: agent, text: "second", life_ms: 60_000 });
  const live = new DeliveryLedger(dir, { ...options, fsx: partial(b.id, 2) });
  assert.throws(() => live.deliver({ from_host: host, id: b.id, agent, not_after_ms: b.not_after_ms, m: msg("second") }), (e) => e.code === "EIO");
  const c = newId();
  assert.throws(() => live.deliver({ from_host: host, id: c, agent, not_after_ms: b.not_after_ms, m: msg("third") }), (e) => e.code === "EIO", "the reload fails, never appending C after the fragment");
  assert.equal(live.state(host, c), null);
  const seq = live.deliver({ from_host: host, id: c, agent, not_after_ms: b.not_after_ms, m: msg("third") });
  assert.ok(fs.existsSync(join(s, "inbox", agent, `${seq}.json`)));
  assert.ok(wellFormed(), "every journal line whole");
  // (a healthy start at B's deadline: B and C done, and the sender reports B delivered)
  clock = b.not_after_ms;
  const healthy = new DeliveryLedger(dir, options);
  assert.deepEqual([healthy.state(host, b.id), healthy.state(host, c)], ["done", "done"]);
  const snd = sender({ self: { host }, outbox, now: () => clock, localDelivered: (id) => healthy.settle(host, id) === "done" });
  t.after(() => snd.stop());
  snd.kick(host);
  await snd.idle();
  assert.equal(outbox.outcome(b.id).status, "delivered");
});

test("recovery only confirms what is on disk; only deliver writes, after the rights: every combination of (file never landed / landed / landed and acknowledged) x (done appended?) x (recipient's rights now?) x (marks readable?) x (restart before or at the deadline) ends as the table says, with no second copy and no late write", async (t) => {
  const tag = newId(), a = newId(), b = newId();
  const rows = [];
  for (const file of ["none", "landed", "acked"]) for (const done of [false, true]) for (const rights of [true, false]) for (const marksOk of [true, false]) for (const at of ["before", "deadline"]) {
    if (done && file === "none") continue; // (a done is appended only after its file landed)
    rows.push({ file, done, rights, marksOk, at });
  }
  for (const row of rows) {
    const { file, done, rights, marksOk, at } = row, name = JSON.stringify(row);
    const s = tmpDir("sb-table-");
    const grant = grantOf([{ agent: a, broker: ["messages"], tags: [tag] }, { agent: b, broker: ["messages"], tags: [tag] }]);
    grant.tags = [{ tag, name: "n" }];
    let clock = Date.now(), active = true, readable = true;
    const now = () => clock;
    const inbox = join(s, "inbox", b), acked = new Map();
    const unreadable = () => { if (!readable) throw Object.assign(new Error("marks unreadable"), { code: "EACCES" }); };
    const marks = { isDelivered: (_x, q) => { unreadable(); return acked.has(q); }, heardAs: (_x, q) => { unreadable(); return acked.get(q) ?? null; } };
    const wakes = [];
    const build = () => {
      const outbox = new Outbox(s, { self: SELF.host, now });
      const pm = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
        active: (x) => x !== b || active, marks, now, keepLocal: (id) => outbox.keeps(id) });
      const snd = sender({ self: SELF, outbox, now, timers: { set: (fn) => { wakes.push(fn); return wakes.length; }, clear: () => {} }, local: (m) => pm.local(m),
        localDelivered: (id) => pm.localDelivered(id), resolve: async () => null, hub: { peers: new Map() }, sign: async () => { throw new Error("never signed"); },
        chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
      t.after(() => snd.stop());
      return { outbox, pm, snd };
    };
    const files = () => (existsSync(inbox) ? readdirSync(inbox).filter((x) => x.endsWith(".json")) : []);
    // (delivered once, live; then the state the row names, as a crash would leave it)
    const h = build();
    const m = h.outbox.enqueue({ from_agent: a, to_host: SELF.host, to_agent: b, text: `row ${name}`, life_ms: 60_000 });
    assert.equal(h.pm.local(m).status, "delivered", name);
    const ledgerPath = join(s, "peer", "delivered.jsonl");
    if (!done) writeFileSync(ledgerPath, readFileSync(ledgerPath, "utf8").split("\n").filter((l) => !(l.includes('"k":"done"') && l.includes(m.id))).join("\n"));
    const [f] = files();
    if (file === "acked") acked.set(Number(f.slice(0, -5)), inboxFingerprint(JSON.parse(readFileSync(join(inbox, f), "utf8"))));
    if (file !== "landed") rmSync(join(inbox, f));
    const before = files().length;
    active = rights;
    readable = marksOk;
    clock = at === "before" ? m.not_after_ms - 30_000 : m.not_after_ms;
    // (restarted: the outcome while the marks can't be read, then once they can)
    const r = build();
    r.snd.kick(SELF.host);
    await r.snd.idle();
    const unknown = !done && file !== "landed" && !marksOk;
    if (unknown) {
      assert.equal(r.outbox.outcome(m.id, a)?.status, "pending", `${name}: unknown while the marks can't be read`);
      assert.equal(files().length, before, `${name}: nothing written meanwhile`);
      readable = true;
      wakes.at(-1)?.();
      await r.snd.idle();
    }
    const delivered = done || file !== "none";
    const want = delivered ? "delivered" : at === "deadline" ? "expired" : rights ? "delivered" : "refused";
    const out = r.outbox.outcome(m.id, a);
    assert.equal(out?.status, want, name);
    if (want === "refused") assert.equal(out.reason, "not_granted", name);
    assert.equal(files().length, before + (!delivered && at === "before" && rights ? 1 : 0), `${name}: files`);
  }
});

test("the ledger's marks are read strictly: a marks file that can't be read, or isn't whole, throws (unknown); a missing one is no marks; a fingerprint counts only for a delivered seq", () => {
  const s = tmpDir("sb-lmarks-");
  const dir = join(s, "turns"), a = newId();
  mkdirSync(dir, { recursive: true });
  const fail = { ...fs, readFileSync: () => { throw Object.assign(new Error("EACCES"), { code: "EACCES" }); } };
  assert.throws(() => ledgerMarks(dir, fail).isDelivered(a, 1), (e) => e.code === "EACCES");
  assert.equal(ledgerMarks(dir).isDelivered(a, 1), false, "no file: no marks");
  writeFileSync(join(dir, `${a}.json`), "{\"delivered\":[1");
  assert.throws(() => ledgerMarks(dir).heardAs(a, 1), SyntaxError, "a file that isn't whole");
  writeFileSync(join(dir, `${a}.json`), JSON.stringify({ delivered: [1], heard: { 1: "f", 2: "g" } }));
  assert.deepEqual([ledgerMarks(dir).isDelivered(a, 1), ledgerMarks(dir).heardAs(a, 1), ledgerMarks(dir).heardAs(a, 2)], [true, "f", null]);
  assert.throws(() => ledgerMarks(dir).isDelivered("../x", 1), (e) => e.code === "EINVAL");
});

test("closeAll ends a reopen waiting behind a close, and nothing opens after it (the drain): no socket is left or rebound", async (t) => {
  const s = tmpDir("sb-ep-");
  const ep = agentEndpoints({ stateDir: s, api: () => ({ send: () => ({}), status: () => ({ status: "unknown" }) }) });
  t.after(() => ep.closeAll());
  const a = newId(), b = newId();
  await ep.open(b);
  const first = ep.open(a).catch(() => {});
  ep.close(a);
  const second = ep.open(a).catch(() => {});
  ep.closeAll();
  await Promise.all([first, second, ep.open(newId()).catch(() => {})]);
  await new Promise((r) => setTimeout(r, 50));
  assert.deepEqual(ep.agents(), []);
  for (const x of [a, b]) assert.equal(existsSync(socketPath(s, x)), false, "no socket left");
});

test("live, no restart: a message whose file landed but whose `done` append failed stays delivered when its recipient retires before the sender retries (the disk is asked before the rights)", async (t) => {
  const s = tmpDir("sb-live-done-");
  const tag = newId(), a = newId(), b = newId();
  const grant = grantOf([{ agent: a, broker: ["messages"], tags: [tag] }, { agent: b, broker: ["messages"], tags: [tag] }]);
  grant.tags = [{ tag, name: "n" }];
  let active = true, failDone = true;
  const fsx = new Proxy(fs, { get: (o, k) => (k === "writeSync" ? (fd, buf, ...r) => {
    if (failDone && String(buf).includes('"k":"done"')) { failDone = false; throw Object.assign(new Error("EIO"), { code: "EIO" }); }
    return o.writeSync(fd, buf, ...r);
  } : o[k]) });
  const outbox = new Outbox(s, { self: SELF.host });
  const pm = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
    active: (x) => x !== b || active, marks: { isDelivered: () => false }, fsx, keepLocal: (id) => outbox.keeps(id) });
  const wakes = [];
  const snd = sender({ self: SELF, outbox, timers: { set: (fn) => { wakes.push(fn); return wakes.length; }, clear: () => {} }, local: (m) => pm.local(m),
    localDelivered: (id) => pm.localDelivered(id), resolve: async () => null, hub: { peers: new Map() }, sign: async () => { throw new Error("never signed"); },
    chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
  t.after(() => snd.stop());
  const m = outbox.enqueue({ from_agent: a, to_host: SELF.host, to_agent: b, text: "landed, done failed", life_ms: 60_000 });
  snd.kick(SELF.host);
  await snd.idle();
  assert.equal(outbox.outcome(m.id, a)?.status, "pending", "the first attempt failed at its done");
  assert.equal(readdirSync(join(s, "inbox", b)).filter((x) => x.endsWith(".json")).length, 1, "its file landed");
  active = false;
  wakes.at(-1)();
  await snd.idle();
  assert.equal(outbox.outcome(m.id, a)?.status, "delivered");
  assert.equal(readdirSync(join(s, "inbox", b)).filter((x) => x.endsWith(".json")).length, 1, "one copy");
});

test("an id held by a pending entry for one recipient is never finished for another: a retry of that id to B (active) while the entry names A (inactive) is refused, nothing is written at A or B, and A's entry still waits", async () => {
  const s = tmpDir("sb-held-");
  const tag = newId(), a = newId(), A = newId(), B = newId();
  const grant = grantOf([{ agent: a, broker: ["messages"], tags: [tag] }, { agent: A, broker: ["messages"], tags: [tag] }, { agent: B, broker: ["messages"], tags: [tag] }]);
  grant.tags = [{ tag, name: "n" }];
  const id = newId(), now = Date.now();
  // (a pending reservation for A whose file never landed, as a crash leaves it)
  mkdirSync(join(s, "peer"), { recursive: true });
  const held = { at: new Date(now).toISOString(), thread: `peer:${SELF.host}:${a}`, body: "for A", from: { kind: "agent", name: `${a}@${SELF.host}` } };
  writeFileSync(join(s, "peer", "delivered.jsonl"), `${JSON.stringify({ k: "pending", from_host: SELF.host, id, agent: A, seq: now, not_after_ms: now + 60_000, m: held })}\n`);
  const pm = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
    active: (x) => x !== A, marks: { isDelivered: () => false }, now: () => now, keepLocal: () => true });
  const files = (x) => (existsSync(join(s, "inbox", x)) ? readdirSync(join(s, "inbox", x)).filter((f) => f.endsWith(".json")) : []);
  // (the same id, to B, with B's own text: B passes the rights; the entry is A's)
  for (const text of ["for A", "for B"]) {
    const r = pm.local({ id, from_agent: a, to_host: SELF.host, to_agent: B, text, not_after_ms: now + 60_000 });
    assert.deepEqual([r.status, r.reason], ["refused", "bad_form"], text);
  }
  assert.deepEqual([files(A), files(B)], [[], []], "nothing written at A or B");
  assert.equal(pm.ledger.state(SELF.host, id), "pending", "A's entry still waits (for its own sender's retry, under A's rights)");
  // (the same id to A itself, A now active, with other text: still another message, refused, nothing written)
  const pm2 = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
    active: () => true, marks: { isDelivered: () => false }, now: () => now, keepLocal: () => true });
  const other = pm2.local({ id, from_agent: a, to_host: SELF.host, to_agent: A, text: "not what A's entry holds", not_after_ms: now + 60_000 });
  assert.deepEqual([other.status, other.reason], ["refused", "bad_form"]);
  assert.deepEqual([files(A), files(B)], [[], []], "nothing written for the other text");
  // (and A's own retry, A inactive, is refused by the rights before anything is written)
  const r = pm.local({ id, from_agent: a, to_host: SELF.host, to_agent: A, text: "for A", not_after_ms: now + 60_000 });
  assert.deepEqual([r.status, r.reason], ["refused", "not_granted"]);
  assert.deepEqual(files(A), []);
});

// (A delivered at S, B with the same content tried at S too: [A's deadline, B's, the restarts' time]. B can be valid
//  until S + MESSAGE_SKEW_MS + MESSAGE_LIFE_MS: checkAgentMessage admits an at_ms that far ahead of the receiver)
const LIFE_AND_SKEW = MESSAGE_LIFE_MS + MESSAGE_SKEW_MS;
for (const [aEnd, bEnd, at] of [[1000, 3_000_000, 2000], [MESSAGE_LIFE_MS, LIFE_AND_SKEW, MESSAGE_LIFE_MS + 120_000], [MESSAGE_LIFE_MS, LIFE_AND_SKEW, LIFE_AND_SKEW - 1]]) {
  test(`two messages with the same content at one seq stay two: a delivered entry keeps its claim on its seq past its own deadline (while another could still name that seq, a skewed one's included), so the other, restarted twice between their deadlines, never confirms against the first one's file (A until S+${aEnd}, B until S+${bEnd}, restarted at S+${at})`, () => {
    const s = tmpDir("sb-claim-"), pdir = join(s, "peer"), host = newId(), agent = newId(), A = newId(), B = newId();
    const S = 9_000_000, m = { at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body: "the same", from: { kind: "agent", name: "x@h" } };
    mkdirSync(pdir, { recursive: true });
    mkdirSync(join(s, "inbox", agent), { recursive: true });
    writeFileSync(join(s, "inbox", agent, `${S}.json`), JSON.stringify({ seq: S, ...m }));
    // (A delivered at S; B, the same content, recorded at S too, its move to the next seq never recorded; A's deadline first)
    const P = (id, notAfter) => JSON.stringify({ k: "pending", from_host: host, id, agent, seq: S, not_after_ms: notAfter, m });
    writeFileSync(join(pdir, "delivered.jsonl"), [P(A, S + aEnd), JSON.stringify({ k: "done", from_host: host, id: A }), P(B, S + bEnd)].join("\n") + "\n");
    const open = () => new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => S + at, keep: (_h, id) => id === B });
    open();
    const L = open(); // (twice: the first compaction's rewrite is what a lost claim would not survive)
    assert.equal(L.state(host, B), "pending", "B isn't A's file");
    assert.equal(L.settle(host, B), "pending");
    assert.equal(L.deliver({ from_host: host, id: B, agent, not_after_ms: S + bEnd, m }), S + 1, "B gets a file of its own");
    assert.equal(readdirSync(join(s, "inbox", agent)).filter((x) => x.endsWith(".json")).length, 2);
  });
}

test("a claim is kept as long as the receiver's own check can admit another message naming its seq: CLAIM_MS covers a message's life and the at_ms skew checkAgentMessage allows", () => {
  assert.ok(CLAIM_MS > MESSAGE_LIFE_MS + MESSAGE_SKEW_MS, `${CLAIM_MS}`);
});

test("a confirmed delivery is durable first: while the inbox directory can't be synced, a file already there is not recorded done (the outcome stays unknown, nothing reported delivered); once it syncs, delivered, one copy", async (t) => {
  const s = tmpDir("sb-durable-");
  const tag = newId(), a = newId(), b = newId();
  const grant = grantOf([{ agent: a, broker: ["messages"], tags: [tag] }, { agent: b, broker: ["messages"], tags: [tag] }]);
  const inbox = join(s, "inbox", b);
  let failSync = true;
  const dirs = new Map();
  const fsx = new Proxy(fs, { get: (o, k) => {
    if (k === "openSync") return (p, ...r) => { const fd = o.openSync(p, ...r); dirs.set(fd, String(p)); return fd; };
    if (k === "closeSync") return (fd) => { dirs.delete(fd); return o.closeSync(fd); };
    if (k === "fsyncSync") return (fd) => { if (failSync && dirs.get(fd) === inbox) throw Object.assign(new Error("EIO"), { code: "EIO" }); return o.fsyncSync(fd); };
    return o[k];
  } });
  const outbox = new Outbox(s, { self: SELF.host });
  const pm = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
    active: () => true, marks: { isDelivered: () => false }, fsx, keepLocal: (id) => outbox.keeps(id) });
  const wakes = [];
  const snd = sender({ self: SELF, outbox, timers: { set: (fn) => { wakes.push(fn); return wakes.length; }, clear: () => {} }, local: (m) => pm.local(m),
    localDelivered: (id) => pm.localDelivered(id), resolve: async () => null, hub: { peers: new Map() }, sign: async () => { throw new Error("never signed"); },
    chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
  t.after(() => snd.stop());
  const m = outbox.enqueue({ from_agent: a, to_host: SELF.host, to_agent: b, text: "durable first", life_ms: 60_000 });
  snd.kick(SELF.host);
  await snd.idle();
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).length, 1, "its file linked");
  assert.equal(outbox.outcome(m.id, a)?.status, "pending", "the sync failed: unknown");
  wakes.at(-1)();
  await snd.idle();
  assert.equal(outbox.outcome(m.id, a)?.status, "pending", "a retry finds the file but can't make it durable: still unknown");
  assert.equal(pm.ledger.state(SELF.host, m.id), "pending", "never recorded done");
  failSync = false;
  wakes.at(-1)();
  await snd.idle();
  assert.equal(outbox.outcome(m.id, a)?.status, "delivered");
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).length, 1, "one copy");
});

test("a retry of a delivered id with other text is refused bad_form, never answered delivered: with its done recorded, and with the done lost", async () => {
  for (const doneLost of [false, true]) {
    const s = tmpDir("sb-retext-"), tag = newId(), a = newId(), b = newId();
    const grant = grantOf([{ agent: a, broker: ["messages"], tags: [tag] }, { agent: b, broker: ["messages"], tags: [tag] }]);
    const build = () => peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
      active: () => true, marks: { isDelivered: () => false }, keepLocal: () => true });
    const id = newId(), not_after_ms = Date.now() + 60_000;
    assert.equal(build().local({ id, from_agent: a, to_host: SELF.host, to_agent: b, text: "the original", not_after_ms }).status, "delivered");
    const ledgerPath = join(s, "peer", "delivered.jsonl");
    if (doneLost) writeFileSync(ledgerPath, readFileSync(ledgerPath, "utf8").split("\n").filter((l) => !l.includes('"k":"done"')).join("\n"));
    const pm = build();
    const r = pm.local({ id, from_agent: a, to_host: SELF.host, to_agent: b, text: "changed text", not_after_ms });
    assert.deepEqual([r.status, r.reason], ["refused", "bad_form"], `done lost: ${doneLost}`);
    assert.equal(pm.local({ id, from_agent: a, to_host: SELF.host, to_agent: b, text: "the original", not_after_ms }).status, "delivered", "the message itself still is");
    const files = readdirSync(join(s, "inbox", b)).filter((x) => x.endsWith(".json"));
    assert.deepEqual(files.map((x) => JSON.parse(readFileSync(join(s, "inbox", b, x), "utf8")).body), ["the original"]);
  }
});

test("a tools/call without a tool name, or with a non-string one, is invalid params (-32602), never a tool's result; the next request is served", async (t) => {
  const s = tmpDir("sb-mcp-name-");
  const ep = agentEndpoints({ stateDir: s, api: () => ({ send: () => ({ id: "M" }), status: () => ({ status: "unknown" }) }) });
  t.after(() => ep.closeAll());
  const a = newId();
  await ep.open(a);
  const input = new PassThrough(), output = new PassThrough(), lines = [];
  output.setEncoding("utf8");
  let buf = "";
  output.on("data", (d) => { buf += d; let i; while ((i = buf.indexOf("\n")) >= 0) { lines.push(JSON.parse(buf.slice(0, i))); buf = buf.slice(i + 1); } });
  serveMcp({ socket: socketPath(s, a), input, output });
  const rpc = async (id, method, params) => { input.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`); assert.ok(await until(() => lines.some((l) => l.id === id))); return lines.find((l) => l.id === id); };
  for (const [i, params] of [{}, { name: 42 }, { name: null, arguments: {} }].entries()) {
    const r = await rpc(`n${i}`, "tools/call", params);
    assert.equal(r.error?.code, -32602, JSON.stringify(params));
    assert.deepEqual((await rpc(`p${i}`, "ping", {})).result, {});
  }
  input.end();
});

test("deliver's own retry of a message whose file is already there makes it durable first: while the inbox directory can't be synced, deliver throws and the entry stays pending; once it syncs, done, at that seq, with no second copy", () => {
  const s = tmpDir("sb-durable-finish-"), pdir = join(s, "peer"), host = newId(), agent = newId(), id = newId(), S = 7_000_000;
  const m = { at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body: "already there", from: { kind: "agent", name: "x@h" } };
  const inbox = join(s, "inbox", agent);
  mkdirSync(pdir, { recursive: true });
  mkdirSync(inbox, { recursive: true });
  writeFileSync(join(inbox, `${S}.json`), JSON.stringify({ seq: S, ...m }));
  writeFileSync(join(pdir, "delivered.jsonl"), `${JSON.stringify({ k: "pending", from_host: host, id, agent, seq: S, not_after_ms: S + 60_000, m })}\n`);
  let failSync = true, armed = false;
  const dirs = new Map();
  const fsx = new Proxy(fs, { get: (o, k) => {
    if (k === "openSync") return (p, ...r) => { const fd = o.openSync(p, ...r); dirs.set(fd, String(p)); return fd; };
    if (k === "closeSync") return (fd) => { dirs.delete(fd); return o.closeSync(fd); };
    if (k === "fsyncSync") return (fd) => { if (armed && failSync && dirs.get(fd) === inbox) throw Object.assign(new Error("EIO"), { code: "EIO" }); return o.fsyncSync(fd); };
    return o[k];
  } });
  // (the start confirms nothing while it can't sync: built with the sync failing, so the entry is left pending)
  armed = true;
  const L = new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => S, fsx });
  assert.equal(L.state(host, id), "pending");
  assert.throws(() => L.deliver({ from_host: host, id, agent, not_after_ms: S + 60_000, m }), (e) => e.code === "EIO", "deliver can't make it durable");
  assert.equal(L.state(host, id), "pending", "never recorded done");
  failSync = false;
  assert.equal(L.deliver({ from_host: host, id, agent, not_after_ms: S + 60_000, m }), S);
  assert.equal(L.state(host, id), "done");
  assert.deepEqual(readdirSync(inbox).filter((x) => x.endsWith(".json")), [`${S}.json`], "one copy");
});

test("a seq's first claimer survives every journal rewrite: a message whose move to a seq another identical message had already claimed and filled was recorded (its append reached the file, then failed) never confirms against that file, however often it restarts", () => {
  const s = tmpDir("sb-claim-order-"), pdir = join(s, "peer"), host = newId(), agent = newId(), A = newId(), B = newId(), S = 6_000_000;
  const m = { at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body: "identical", from: { kind: "agent", name: "x@h" } };
  const inbox = join(s, "inbox", agent);
  mkdirSync(pdir, { recursive: true });
  mkdirSync(inbox, { recursive: true });
  // (S holds another writer's file; B, identical, claimed S+1 and was delivered there; then A's move to S+1 was recorded)
  writeFileSync(join(inbox, `${S}.json`), JSON.stringify({ seq: S, ...m, body: "another writer" }));
  writeFileSync(join(inbox, `${S + 1}.json`), JSON.stringify({ seq: S + 1, ...m }));
  const P = (id, seq) => JSON.stringify({ k: "pending", from_host: host, id, agent, seq, not_after_ms: S + 600_000, m });
  writeFileSync(join(pdir, "delivered.jsonl"), [P(A, S), P(B, S + 1), JSON.stringify({ k: "done", from_host: host, id: B }), P(A, S + 1)].join("\n") + "\n");
  const open = () => new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => S + 1000, keep: () => true });
  for (let i = 0; i < 3; i++) {
    const L = open();
    assert.deepEqual([L.state(host, A), L.state(host, B)], ["pending", "done"], `restart ${i + 1}: A never takes B's file`);
  }
  assert.equal(open().deliver({ from_host: host, id: A, agent, not_after_ms: S + 600_000, m }), S + 2, "A gets a file of its own");
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).length, 3);
});

test("a restart at the deadline records a file it finds done only once the inbox directory syncs: while it can't, the outcome stays unknown (asked again by settle); once it syncs, done", () => {
  const s = tmpDir("sb-deadline-sync-"), pdir = join(s, "peer"), host = newId(), agent = newId(), id = newId(), S = 5_000_000;
  const m = { at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body: "landed", from: { kind: "agent", name: "x@h" } };
  const inbox = join(s, "inbox", agent);
  mkdirSync(pdir, { recursive: true });
  mkdirSync(inbox, { recursive: true });
  writeFileSync(join(inbox, `${S}.json`), JSON.stringify({ seq: S, ...m }));
  writeFileSync(join(pdir, "delivered.jsonl"), `${JSON.stringify({ k: "pending", from_host: host, id, agent, seq: S, not_after_ms: S + 60_000, m })}\n`);
  let failSync = true;
  const dirs = new Map();
  const fsx = new Proxy(fs, { get: (o, k) => {
    if (k === "openSync") return (p, ...r) => { const fd = o.openSync(p, ...r); dirs.set(fd, String(p)); return fd; };
    if (k === "closeSync") return (fd) => { dirs.delete(fd); return o.closeSync(fd); };
    if (k === "fsyncSync") return (fd) => { if (failSync && dirs.get(fd) === inbox) throw Object.assign(new Error("EIO"), { code: "EIO" }); return o.fsyncSync(fd); };
    return o[k];
  } });
  const L = new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => S + 60_000, keep: () => true, fsx });
  assert.equal(L.state(host, id), "pending", "at the deadline, unsynced: not done");
  assert.throws(() => L.settle(host, id), (e) => e.code === "EIO", "asked again: still unknown");
  failSync = false;
  assert.equal(L.settle(host, id), "done");
});

test("a peer's message that landed is confirmed at its deadline even though no sender of this host asks after it: its claim is kept, so an identical message at the same seq, restarted twice between their deadlines, never confirms against its file", () => {
  const s = tmpDir("sb-peer-claim-"), pdir = join(s, "peer"), host = newId(), agent = newId(), A = newId(), B = newId(), S = 4_000_000;
  const m = { at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body: "identical", from: { kind: "agent", name: "x@h" } };
  const inbox = join(s, "inbox", agent);
  mkdirSync(pdir, { recursive: true });
  mkdirSync(inbox, { recursive: true });
  // (A, the shorter-lived, landed at S without its done; B, identical, recorded at S too, its move on never recorded)
  writeFileSync(join(inbox, `${S}.json`), JSON.stringify({ seq: S, ...m }));
  const P = (id, notAfter) => JSON.stringify({ k: "pending", from_host: host, id, agent, seq: S, not_after_ms: notAfter, m });
  writeFileSync(join(pdir, "delivered.jsonl"), [P(A, S + 1000), P(B, S + 3_000_000)].join("\n") + "\n");
  // (a peer's messages: no sender on this host asks after them, keep() is false for both)
  const open = () => new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => S + 2000, keep: () => false });
  open();
  const L = open();
  assert.deepEqual([L.state(host, A), L.state(host, B)], ["done", "pending"], "A confirmed at its deadline; B isn't A's file");
  assert.equal(L.deliver({ from_host: host, id: B, agent, not_after_ms: S + 3_000_000, m }), S + 1, "B gets a file of its own");
  assert.equal(readdirSync(inbox).filter((x) => x.endsWith(".json")).length, 2);
});

test("a delivery makes its inbox directory's own name durable too: when syncing a new inbox directory's parent fails, the retry syncs the parents again before recording done", () => {
  const s = tmpDir("sb-parent-sync-"), pdir = join(s, "peer"), host = newId(), agent = newId(), id = newId();
  const parent = join(s, "inbox");
  let failParent = true, parentSyncsAfter = 0;
  const dirs = new Map();
  const fsx = new Proxy(fs, { get: (o, k) => {
    if (k === "openSync") return (p, ...r) => { const fd = o.openSync(p, ...r); dirs.set(fd, String(p)); return fd; };
    if (k === "closeSync") return (fd) => { dirs.delete(fd); return o.closeSync(fd); };
    if (k === "fsyncSync") return (fd) => {
      if (dirs.get(fd) === parent) { if (failParent) throw Object.assign(new Error("EIO"), { code: "EIO" }); parentSyncsAfter++; }
      return o.fsyncSync(fd);
    };
    return o[k];
  } });
  const L = new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => 3_000_000, fsx });
  const m = { at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body: "a new inbox", from: { kind: "agent", name: "x@h" } };
  assert.throws(() => L.deliver({ from_host: host, id, agent, not_after_ms: 3_060_000, m }), (e) => e.code === "EIO", "the new directory's name couldn't be synced");
  assert.equal(L.state(host, id), "pending");
  failParent = false;
  assert.equal(L.deliver({ from_host: host, id, agent, not_after_ms: 3_060_000, m }), 3_000_000);
  assert.equal(L.state(host, id), "done");
  assert.ok(parentSyncsAfter >= 1, "the retry synced the inbox directory's parent before recording done");
});

test("deliverMany keeps deliver's durability order across a batch, wherever a crash comes: during the pending append, partway through the files, during the directory sync, or during the done append; after the restart every done has its file, no file lacks its pending record, and re-delivering the batch leaves each message exactly once", async () => {
  const CRASH = Object.assign(new Error("crash"), { code: "ECRASH" });
  const mk = (n, host, agents) => Array.from({ length: n }, (_, i) => ({ from_host: host, id: newId(), agent: agents[i % agents.length], not_after_ms: 9_000_000,
    m: { at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body: `batch ${i}`, from: { kind: "agent", name: "x@h" } } }));
  // (a crash at `stage`: the n-th time it is reached, it throws CRASH; the ledger is then abandoned, as a process would be.
  //  A power loss goes with it: a name linked since its directory's last sync is lost, see powerLoss)
  const unsynced = new Set();
  const powerLoss = () => { for (const p of unsynced) rmSync(p, { force: true }); unsynced.clear(); };
  const crashing = (stage, n, inboxRoot) => {
    let hits = 0;
    const hit = (s) => { if (s === stage && ++hits === n) throw CRASH; };
    const dirs = new Map();
    const promises = { open: async (...a) => { hit("file"); return fs.promises.open(...a); } };
    return new Proxy(fs, { get: (o, k) => {
      if (k === "promises") return promises;
      if (k === "openSync") return (p, ...r) => { const fd = o.openSync(p, ...r); dirs.set(fd, String(p)); return fd; };
      if (k === "closeSync") return (fd) => { dirs.delete(fd); return o.closeSync(fd); };
      if (k === "writeSync") return (fd, buf, ...r) => {
        const text = String(buf);
        if (text.includes('"k":"pending"')) hit("pending");
        if (text.includes('"k":"done"')) hit("done");
        return o.writeSync(fd, buf, ...r);
      };
      if (k === "fsyncSync") return (fd) => {
        const d = String(dirs.get(fd) ?? "");
        if (d.startsWith(inboxRoot)) hit("dir");
        const r = o.fsyncSync(fd);
        for (const p of unsynced) if (dirname(p) === d) unsynced.delete(p);
        return r;
      };
      if (k === "linkSync") return (from, to) => { const r = o.linkSync(from, to); unsynced.add(String(to)); return r; };
      return o[k];
    } });
  };
  for (const [stage, n] of [["pending", 1], ["file", 3], ["dir", 1], ["done", 1]]) {
    const s = tmpDir(`sb-batch-${stage}-`), pdir = join(s, "peer"), host = newId(), agents = [newId(), newId(), newId()];
    const items = mk(9, host, agents);
    const marks = { isDelivered: () => false };
    const crashed = new DeliveryLedger(pdir, { stateDir: s, marks, now: () => 9_000_000 - 60_000, fsx: crashing(stage, n, join(s, "inbox")) });
    await assert.rejects(crashed.deliverMany(items).then((r) => { if (r.some((x) => x.error?.code === "ECRASH")) throw CRASH; return r; }), (e) => e.code === "ECRASH", stage);
    powerLoss();
    // (after the restart: the journal's done lines each have a file; every file has its pending record)
    const L = new DeliveryLedger(pdir, { stateDir: s, marks, now: () => 9_000_000 - 50_000 });
    const files = () => agents.flatMap((a) => (existsSync(join(s, "inbox", a)) ? readdirSync(join(s, "inbox", a)).filter((f) => f.endsWith(".json")).map((f) => JSON.parse(readFileSync(join(s, "inbox", a, f), "utf8")).body) : []));
    const bodies = new Set(files());
    for (const x of items) if (L.state(host, x.id) === "done") assert.ok(bodies.has(x.m.body), `${stage}: ${x.m.body} done with its file`);
    for (const b of bodies) assert.ok(items.some((x) => x.m.body === b && L.state(host, x.id) !== null), `${stage}: ${b} has its record`);
    // (re-delivered, as the sender's next attempt: each exactly once)
    const r = await L.deliverMany(items);
    assert.ok(r.every((x) => Number.isSafeInteger(x.seq)), `${stage}: ${JSON.stringify(r.filter((x) => !x.seq))}`);
    assert.deepEqual(files().sort(), items.map((x) => x.m.body).sort(), `${stage}: exactly once`);
  }
});

test("deliverMany: one batch to many agents and many messages to one agent, each at its own seq and once; an id it already holds (pending or done) goes through deliver's rules, an id held for another message is refused; the journal gets two appends for the whole fresh batch", async () => {
  const s = tmpDir("sb-batch-"), pdir = join(s, "peer"), host = newId(), A = newId(), B = newId();
  let appends = 0;
  const fsx = new Proxy(fs, { get: (o, k) => (k === "writeSync" ? (fd, buf, ...r) => { if (String(buf).includes('"k":')) appends++; return o.writeSync(fd, buf, ...r); } : o[k]) });
  const L = new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => 8_000_000, fsx });
  const m = (body) => ({ at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body, from: { kind: "agent", name: "x@h" } });
  const items = [...Array.from({ length: 50 }, (_, i) => ({ from_host: host, id: newId(), agent: A, not_after_ms: 8_060_000, m: m(`a${i}`) })),
    ...Array.from({ length: 20 }, (_, i) => ({ from_host: host, id: newId(), agent: B, not_after_ms: 8_060_000, m: m(`b${i}`) }))];
  appends = 0;
  const r = await L.deliverMany(items);
  assert.equal(appends, 2, "one append of pending records, one of done records");
  assert.ok(r.every((x) => Number.isSafeInteger(x.seq)));
  assert.equal(new Set(r.filter((_, i) => items[i].agent === A).map((x) => x.seq)).size, 50, "A's at distinct seqs");
  assert.equal(readdirSync(join(s, "inbox", A)).length, 50);
  // (again: all already done, nothing written; and an id held for another message)
  const again = await L.deliverMany([items[0], { ...items[1], m: m("other text") }]);
  assert.equal(again[0].seq, r[0].seq);
  assert.equal(again[1].error?.code, "bad_form");
  assert.equal(readdirSync(join(s, "inbox", A)).length, 50);
});

test("deliverMany keeps an agent's messages in order: a batch at the tick of an earlier delivery lands after it, in the batch's order, and no later message of the batch is visible before an earlier one is linked", async () => {
  const s = tmpDir("sb-batch-order-"), pdir = join(s, "peer"), host = newId(), A = newId(), S = 8_000_000;
  let release, paused = 0;
  const gate = new Promise((r) => { release = r; });
  // (the first item's temporary held open until released: the second's is written meanwhile)
  const promises = new Proxy(fs.promises, { get: (o, k) => (k === "open" ? async (t, ...r) => { if (String(t).endsWith(`${A}.${S + 1}.json`)) { paused++; await gate; } return o.open(t, ...r); } : o[k]) });
  const fsx = new Proxy(fs, { get: (o, k) => (k === "promises" ? promises : o[k]) });
  const L = new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => S, fsx });
  const m = (body) => ({ at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body, from: { kind: "agent", name: "x@h" } });
  assert.equal(L.deliver({ from_host: host, id: newId(), agent: A, not_after_ms: S + 60_000, m: m("prior") }), S);
  const run = L.deliverMany(["first", "second"].map((body) => ({ from_host: host, id: newId(), agent: A, not_after_ms: S + 60_000, m: m(body) })));
  for (let i = 0; i < 50 && !paused; i++) await new Promise((r) => setTimeout(r, 10));
  await new Promise((r) => setTimeout(r, 50));
  const inbox = () => readdirSync(join(s, "inbox", A)).filter((f) => f.endsWith(".json")).map((f) => [Number(f.slice(0, -5)), JSON.parse(readFileSync(join(s, "inbox", A, f), "utf8")).body]).sort((a, b) => a[0] - b[0]).map(([, b]) => b);
  assert.deepEqual(inbox(), ["prior"], "the second isn't visible while the first is still being written");
  release();
  const r = await run;
  assert.ok(r.every((x) => Number.isSafeInteger(x.seq)), JSON.stringify(r));
  assert.deepEqual(inbox(), ["prior", "first", "second"]);
});

test("deliverMany never delivers late: an item whose end passes while it is being written isn't linked (answered for a retry, which finds it expired), and the others are delivered", async () => {
  const s = tmpDir("sb-batch-late-"), pdir = join(s, "peer"), host = newId(), A = newId(), B = newId();
  let clock = 8_000_000;
  const promises = new Proxy(fs.promises, { get: (o, k) => (k === "open" ? async (t, ...r) => { if (String(t).includes(A)) clock += 120_000; return o.open(t, ...r); } : o[k]) });
  const fsx = new Proxy(fs, { get: (o, k) => (k === "promises" ? promises : o[k]) });
  const L = new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => clock, fsx });
  const m = (body) => ({ at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body, from: { kind: "agent", name: "x@h" } });
  const late = { from_host: host, id: newId(), agent: A, not_after_ms: 8_060_000, m: m("late") };
  const fine = { from_host: host, id: newId(), agent: B, not_after_ms: 9_000_000, m: m("fine") };
  const r = await L.deliverMany([late, fine]);
  assert.equal(r[0].error?.code, "expired");
  assert.ok(!(r[0].error instanceof FleetError), "not final: the sender's next pass records it expired");
  assert.ok(Number.isSafeInteger(r[1].seq));
  assert.equal(existsSync(join(s, "inbox", A)) ? readdirSync(join(s, "inbox", A)).filter((f) => f.endsWith(".json")).length : 0, 0, "nothing written late");
  assert.notEqual(L.settle(host, late.id), "done");
});

test("a reopen makes the outcomes it sees durable before it removes any pending file for them; if that sync fails, it removes none: the message is neither sent nor answered (unknown) until a load that can sync them answers it", () => {
  const leftover = () => {
    const s = tmpDir("sb-outcome-reopen-"), outbox = new Outbox(s, { self: SELF.host });
    const m = outbox.enqueue({ from_agent: newId(), to_host: SELF.host, to_agent: newId(), text: "answered" });
    // (its outcome at its name, as a crash after the rename and before the directory sync leaves it)
    writeFileSync(join(s, "outbox", "done", `${m.id}.json`), JSON.stringify({ id: m.id, from_agent: m.from_agent, to_host: m.to_host, to_agent: m.to_agent, status: "delivered", reason: null, at_ms: Date.now() }));
    return { s, m, done: fs.realpathSync(join(s, "outbox", "done")), pending: join(s, "outbox", "pending", `${m.id}.json`) };
  };
  // (the order: the done directory synced before the pending file goes)
  const a = leftover(), ops = [];
  const fsx = new Proxy(fs, { get: (o, k) => {
    if (k === "fsyncSync") return (fd) => { if (fs.readlinkSync(`/proc/self/fd/${fd}`) === a.done) ops.push("sync done"); return o.fsyncSync(fd); };
    if (k === "unlinkSync") return (p) => { if (String(p) === a.pending) ops.push("unlink pending"); return o.unlinkSync(p); };
    return o[k];
  } });
  assert.equal(new Outbox(a.s, { self: SELF.host, fsx }).outcome(a.m.id)?.status, "delivered");
  assert.ok(ops.indexOf("sync done") >= 0 && ops.indexOf("sync done") < ops.indexOf("unlink pending"), ops.join(", "));
  // (that sync failing: nothing removed, the message unknown; the next load, healthy, answers it)
  const b = leftover();
  let failOnce = true;
  const fsy = new Proxy(fs, { get: (o, k) => (k === "fsyncSync" ? (fd) => { if (failOnce && fs.readlinkSync(`/proc/self/fd/${fd}`) === b.done) { failOnce = false; throw Object.assign(new Error("EIO"), { code: "EIO" }); } return o.fsyncSync(fd); } : o[k]) });
  const reopened = new Outbox(b.s, { self: SELF.host, fsx: fsy });
  assert.ok(existsSync(b.pending), "its pending file kept");
  assert.equal(reopened.pending().length, 0, "not sent");
  assert.equal(reopened.keeps(b.m.id), true, "unknown, kept");
  const healthy = new Outbox(b.s, { self: SELF.host });
  assert.equal(healthy.outcome(b.m.id)?.status, "delivered");
  assert.equal(existsSync(b.pending), false, "removed once the outcome is durable");
});

test("a pending broadcast's recipients' outcomes are never pruned: a final refusal stays final through DONE_KEEP newer outcomes and reloads, and that recipient isn't carried again; an outcome unreadable at load isn't carried again either", async () => {
  const s = tmpDir("sb-bcast-prune-"), outbox = new Outbox(s, { self: SELF.host });
  const from = newId(), r1 = newId(), r2 = newId();
  const b = outbox.enqueueBroadcast({ from_agent: from, to: [r1, r2].map((agent) => ({ host: SELF.host, agent })), text: "to two" });
  const id1 = recipientId(b.id, SELF.host, r1), id2 = recipientId(b.id, SELF.host, r2);
  await outbox.finishMany([{ id: id1, status: "refused", reason: "not_granted" }]);
  // (DONE_KEEP newer outcomes of other messages)
  for (let i = 0; i < DONE_KEEP + 5; i++) { const id = newId(); writeFileSync(join(s, "outbox", "done", `${id}.json`), JSON.stringify({ id, from_agent: newId(), to_host: SELF.host, to_agent: newId(), status: "delivered", reason: null, at_ms: Date.now() + 1000 + i })); }
  new Outbox(s, { self: SELF.host });
  const again = new Outbox(s, { self: SELF.host });
  assert.ok(existsSync(join(s, "outbox", "done", `${id1}.json`)), "the refusal kept");
  assert.deepEqual(again.pending().map((m) => m.id), [id2], "the refused recipient isn't carried again");
  assert.equal(again.outcome(b.id).recipients[`${r1}@${SELF.host}`].status, "refused");
  // (an unreadable outcome at load: that recipient is kept unknown, not carried)
  const s2 = tmpDir("sb-bcast-unread-"), o2 = new Outbox(s2, { self: SELF.host });
  const b2 = o2.enqueueBroadcast({ from_agent: from, to: [r1, r2].map((agent) => ({ host: SELF.host, agent })), text: "to two" });
  const j1 = recipientId(b2.id, SELF.host, r1);
  await o2.finishMany([{ id: j1, status: "refused", reason: "not_granted" }]);
  const unreadable = join(s2, "outbox", "done", `${j1}.json`);
  const fsx = new Proxy(fs, { get: (o, k) => (k === "readFileSync" ? (p, ...r) => { if (String(p) === unreadable) throw Object.assign(new Error("EIO"), { code: "EIO" }); return o.readFileSync(p, ...r); } : o[k]) });
  const o3 = new Outbox(s2, { self: SELF.host, fsx });
  assert.deepEqual(o3.pending().map((m) => m.id), [recipientId(b2.id, SELF.host, r2)], "not carried while its outcome is unknown");
  assert.equal(o3.keeps(j1), true);
});

test("parallel tool calls queue at the MCP side, never past the endpoint's connections: 32 simultaneous message_send calls through the real endpoint and staged sends are all accepted", async (t) => {
  const s = tmpDir("sb-mcp-par-"), a = newId(), to = newId();
  const outbox = new Outbox(s, { self: SELF.host });
  const api = agentSend({ self: SELF.host, outbox, sender: { kick: () => {} }, grantEntry: (x) => (x === a ? { agent: a, broker: ["messages"], tags: [] } : null), active: () => true });
  const ep = agentEndpoints({ stateDir: s, api: () => api });
  t.after(() => ep.closeAll());
  await ep.open(a);
  const rs = await Promise.all(Array.from({ length: 32 }, (_, i) => callTool(socketPath(s, a), "message_send", { to, text: `p${i}` })));
  assert.equal(rs.filter((r) => !r.isError).length, 32, JSON.stringify(rs.find((r) => r.isError)));
  assert.equal(outbox.pending().length, 32);
});

test("deliverMany keeps order past a file the ledger doesn't know: a batch whose first seq another inbox message holds lands after it, in the batch's order", async () => {
  const s = tmpDir("sb-batch-foreign-"), pdir = join(s, "peer"), host = newId(), A = newId(), S = 8_000_000;
  const L = new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => S });
  const m = (body) => ({ at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body, from: { kind: "agent", name: "x@h" } });
  mkdirSync(join(s, "inbox", A), { recursive: true });
  writeFileSync(join(s, "inbox", A, `${S}.json`), JSON.stringify({ seq: S, ...m("regular") }));
  const r = await L.deliverMany(["first", "second"].map((body) => ({ from_host: host, id: newId(), agent: A, not_after_ms: S + 60_000, m: m(body) })));
  assert.ok(r.every((x) => Number.isSafeInteger(x.seq)), JSON.stringify(r));
  const inbox = readdirSync(join(s, "inbox", A)).filter((f) => f.endsWith(".json")).map((f) => [Number(f.slice(0, -5)), JSON.parse(readFileSync(join(s, "inbox", A, f), "utf8")).body]).sort((x, y) => x[0] - y[0]).map(([, b]) => b);
  assert.deepEqual(inbox, ["regular", "first", "second"]);
});

test("deliverMany never delivers late the slow way either: an item sent to deliver by a taken seq, whose end passes while the batch writes, isn't delivered", async () => {
  const s = tmpDir("sb-batch-slow-late-"), pdir = join(s, "peer"), host = newId(), A = newId(), B = newId(), S = 8_000_000;
  let clock = S;
  const promises = new Proxy(fs.promises, { get: (o, k) => (k === "open" ? async (t, ...r) => { if (String(t).includes(B)) clock += 120_000; return o.open(t, ...r); } : o[k]) });
  const fsx = new Proxy(fs, { get: (o, k) => (k === "promises" ? promises : o[k]) });
  const L = new DeliveryLedger(pdir, { stateDir: s, marks: { isDelivered: () => false }, now: () => clock, fsx });
  const m = (body) => ({ at: "2026-12-03T00:00:00.000Z", thread: "peer:h:x", body, from: { kind: "agent", name: "x@h" } });
  mkdirSync(join(s, "inbox", A), { recursive: true });
  writeFileSync(join(s, "inbox", A, `${S}.json`), JSON.stringify({ seq: S, ...m("regular") }));
  const late = { from_host: host, id: newId(), agent: A, not_after_ms: S + 60_000, m: m("late") };
  const r = await L.deliverMany([late, { from_host: host, id: newId(), agent: B, not_after_ms: S + 900_000, m: m("fine") }]);
  assert.equal(r[0].error?.code, "expired", JSON.stringify(r));
  assert.ok(Number.isSafeInteger(r[1].seq));
  assert.deepEqual(readdirSync(join(s, "inbox", A)).filter((f) => f.endsWith(".json")), [`${S}.json`], "only the regular message");
});

test("recovery keeps what it can't prove answered: with the outcomes' sync failing at reopen, pruning past DONE_KEEP removes no leftover pending file; an unreadable pending broadcast keeps its recipients' outcomes; an unreadable refusal isn't completed as unknown", async () => {
  const filler = (s, n) => { for (let i = 0; i < n; i++) { const id = newId(); writeFileSync(join(s, "outbox", "done", `${id}.json`), JSON.stringify({ id, from_agent: newId(), to_host: SELF.host, to_agent: newId(), status: "delivered", reason: null, at_ms: Date.now() + 1000 + i })); } };
  const failing = (pred) => new Proxy(fs, { get: (o, k) => (k === "fsyncSync" && pred.sync ? (fd) => { if (pred.sync(fd)) throw Object.assign(new Error("EIO"), { code: "EIO" }); return o.fsyncSync(fd); }
    : k === "readFileSync" && pred.read ? (p, ...r) => { if (pred.read(String(p))) throw Object.assign(new Error("EIO"), { code: "EIO" }); return o.readFileSync(p, ...r); } : o[k]) });
  // (a leftover pending file whose outcome is old, DONE_KEEP newer outcomes, and the outcomes' sync failing once at reopen)
  {
    const s = tmpDir("sb-rec-prune-"), outbox = new Outbox(s, { self: SELF.host });
    const m = outbox.enqueue({ from_agent: newId(), to_host: SELF.host, to_agent: newId(), text: "answered" });
    writeFileSync(join(s, "outbox", "done", `${m.id}.json`), JSON.stringify({ id: m.id, from_agent: m.from_agent, to_host: m.to_host, to_agent: m.to_agent, status: "delivered", reason: null, at_ms: 1 }));
    filler(s, DONE_KEEP + 5);
    const done = fs.realpathSync(join(s, "outbox", "done"));
    let once = true;
    new Outbox(s, { self: SELF.host, fsx: failing({ sync: (fd) => once && fs.readlinkSync(`/proc/self/fd/${fd}`) === done && !(once = false) }) });
    assert.ok(existsSync(join(s, "outbox", "pending", `${m.id}.json`)), "the leftover pending file kept");
  }
  // (a pending broadcast unreadable at reopen, with DONE_KEEP newer outcomes: its refusal is kept, and never carried after)
  {
    const s = tmpDir("sb-rec-bcast-"), outbox = new Outbox(s, { self: SELF.host });
    const r1 = newId(), r2 = newId();
    const b = outbox.enqueueBroadcast({ from_agent: newId(), to: [r1, r2].map((agent) => ({ host: SELF.host, agent })), text: "to two" });
    const id1 = recipientId(b.id, SELF.host, r1);
    await outbox.finishMany([{ id: id1, status: "refused", reason: "not_granted" }]);
    filler(s, DONE_KEEP + 5);
    const pend = join(s, "outbox", "pending", `${b.id}.json`);
    new Outbox(s, { self: SELF.host, fsx: failing({ read: (p) => p === pend }) });
    assert.ok(existsSync(join(s, "outbox", "done", `${id1}.json`)), "its refusal kept");
    assert.deepEqual(new Outbox(s, { self: SELF.host }).pending().map((x) => x.id), [recipientId(b.id, SELF.host, r2)], "the refused recipient never carried");
  }
  // (a one-recipient broadcast whose refusal is unreadable at reopen: not completed as unknown; a healthy load completes it with the refusal)
  {
    const s = tmpDir("sb-rec-unknown-"), outbox = new Outbox(s, { self: SELF.host });
    const r1 = newId();
    const b = outbox.enqueueBroadcast({ from_agent: newId(), to: [{ host: SELF.host, agent: r1 }], text: "to one" });
    const id1 = recipientId(b.id, SELF.host, r1);
    // (its refusal recorded, the broadcast left pending as a crash before its summary would)
    writeFileSync(join(s, "outbox", "done", `${id1}.json`), JSON.stringify({ id: id1, bid: b.id, from_agent: b.from_agent, to_host: SELF.host, to_agent: r1, status: "refused", reason: "not_granted", at_ms: Date.now() }));
    const out = join(s, "outbox", "done", `${id1}.json`);
    const o2 = new Outbox(s, { self: SELF.host, fsx: failing({ read: (p) => p === out }) });
    assert.equal(o2.outcome(b.id)?.status, "pending", "not completed while a recipient is unknown");
    assert.equal(o2.pending().length, 0, "and not carried");
    const healthy = new Outbox(s, { self: SELF.host });
    assert.equal(healthy.outcome(b.id)?.status, "done");
    assert.equal(healthy.outcome(b.id).recipients[`${r1}@${SELF.host}`].status, "refused");
  }
});

test("an outcome batch whose done directory can't be synced finishes none of them: each message stays pending, its pending file kept (an outcome at its name, not yet durable, could be lost with the power), and is recorded at the next try; a healthy batch is finished and survives a load", async () => {
  for (const fail of [false, true]) {
    const s = tmpDir("sb-outcome-sync-"), outbox = new Outbox(s, { self: SELF.host });
    const ms = [1, 2, 3].map((i) => outbox.enqueue({ from_agent: newId(), to_host: SELF.host, to_agent: newId(), text: `o${i}` }));
    const done = fs.realpathSync(join(s, "outbox", "done"));
    const real = fs.fsyncSync;
    let failed = 0;
    // (patched for the modules' namespace imports too: syncBuiltinESMExports)
    fs.fsyncSync = (fd) => { if (fail && fs.readlinkSync(`/proc/self/fd/${fd}`) === done) { failed++; throw Object.assign(new Error("EIO"), { code: "EIO" }); } return real(fd); };
    syncBuiltinESMExports();
    try {
      const run = outbox.finishMany(ms.map((m) => ({ id: m.id, status: "delivered" })));
      if (fail) await assert.rejects(run, (e) => e.code === "EIO"); else assert.equal((await run).length, 3);
    } finally { fs.fsyncSync = real; syncBuiltinESMExports(); }
    if (!fail) {
      for (const m of ms) assert.equal(new Outbox(s, { self: SELF.host }).outcome(m.id)?.status, "delivered");
      continue;
    }
    assert.equal(failed, 1, "one directory sync for the batch");
    for (const m of ms) {
      assert.equal(outbox.outcome(m.id)?.status, "pending", "not finished on an uncertain sync");
      assert.ok(existsSync(join(s, "outbox", "pending", `${m.id}.json`)), "its pending file kept");
    }
    // (the next try, the disk healthy: recorded durably, then the pending files go; a load agrees)
    for (const m of ms) assert.equal(outbox.finish(m.id, "delivered"), true);
    const again = new Outbox(s, { self: SELF.host });
    for (const m of ms) assert.equal(again.outcome(m.id)?.status, "delivered");
    assert.equal(readdirSync(join(s, "outbox", "pending")).length, 0);
  }
});

test("staged sends (Outbox.stage): one group written together; none pending (seen by the sender) before its file is durable, each counted by the caps while staged; a group whose files can't be written is refused, nothing left that a load would carry", async () => {
  const s = tmpDir("sb-stage-");
  const outbox = new Outbox(s, { self: SELF.host });
  const a = newId(), to = newId();
  const staged = Array.from({ length: 50 }, (_, i) => outbox.stage({ from_agent: a, to_host: SELF.host, to_agent: to, text: `s${i}` }));
  assert.equal(outbox.pending().length, 0, "not pending before its file is durable");
  const ms = await Promise.all(staged);
  assert.deepEqual(outbox.pending().map((m) => m.id).sort(), ms.map((m) => m.id).sort());
  assert.deepEqual(readdirSync(join(s, "outbox", "pending")).sort(), ms.map((m) => `${m.id}.json`).sort(), "each file at its name, no temporary left");
  assert.equal(new Outbox(s, { self: SELF.host }).pending().length, 50, "a load carries them");
  // (the caps count the staged: the agent's share full while its last ones are still being written)
  const rest = Array.from({ length: PENDING_PER_AGENT - 50 }, (_, i) => outbox.stage({ from_agent: a, to_host: SELF.host, to_agent: to, text: `r${i}` }));
  assert.throws(() => outbox.stage({ from_agent: a, to_host: SELF.host, to_agent: to, text: "one more" }), (e) => e.code === "limit" && e.retry_after_ms > 0);
  await Promise.all(rest);
  // (a write that fails: refused, not pending, and nothing a load would carry)
  const b = newId(), dir = join(s, "outbox", "pending");
  chmodSync(dir, 0o500);
  let failed;
  try { failed = await Promise.allSettled([1, 2, 3].map((i) => outbox.stage({ from_agent: b, to_host: SELF.host, to_agent: to, text: `f${i}` }))); } finally { chmodSync(dir, 0o700); }
  assert.ok(failed.every((r) => r.status === "rejected"), "each refused");
  assert.equal(outbox.pending().filter((m) => m.from_agent === b).length, 0);
  assert.equal(new Outbox(s, { self: SELF.host }).pending().filter((m) => m.from_agent === b).length, 0);
});

test("same-host messages in batches (localMany, the sender's batch path): every message exactly once with its own outcome, a refused one refused; the rate counts the batch's own earlier admissions; an outcome batch that fails to record is recorded later, never sent again", async (t) => {
  const s = tmpDir("sb-local-batch-");
  const tag = newId(), senders = [newId(), newId(), newId()], recips = Array.from({ length: 40 }, newId), off = newId();
  const grant = grantOf([...senders, ...recips, off].map((agent) => ({ agent, broker: ["messages"], tags: [tag] })));
  let failFinish = 1;
  const outbox = new Outbox(s, { self: SELF.host });
  const realFinishMany = outbox.finishMany.bind(outbox);
  outbox.finishMany = async (xs) => { if (failFinish-- > 0) throw Object.assign(new Error("EIO"), { code: "EIO" }); return realFinishMany(xs); };
  const pm = peerMessages({ self: SELF, stateDir: s, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
    active: (x) => x !== off, marks: { isDelivered: () => false }, keepLocal: (id) => outbox.keeps(id) });
  const wakes = [];
  const snd = sender({ self: SELF, outbox, timers: { set: (fn) => { wakes.push(fn); return wakes.length; }, clear: () => {} }, local: (m) => pm.local(m), localMany: (ms) => pm.localMany(ms),
    localDelivered: (id) => pm.localDelivered(id), resolve: async () => null, hub: { peers: new Map() }, sign: async () => { throw new Error("never signed"); },
    chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
  t.after(() => snd.stop());
  const ms = [];
  for (const from of senders) for (const to of recips) ms.push(outbox.enqueue({ from_agent: from, to_host: SELF.host, to_agent: to, text: `${from} to ${to}` }));
  const refused = outbox.enqueue({ from_agent: senders[0], to_host: SELF.host, to_agent: off, text: "to an inactive agent" });
  snd.kick(SELF.host);
  await snd.idle();
  // (the first outcome batch failed to record: nothing sent twice, all recorded on the next pass)
  wakes.at(-1)?.();
  await snd.idle();
  for (const m of ms) assert.equal(outbox.outcome(m.id)?.status, "delivered", m.text);
  assert.deepEqual([outbox.outcome(refused.id)?.status, outbox.outcome(refused.id)?.reason], ["refused", "not_granted"]);
  for (const r of recips) assert.equal(readdirSync(join(s, "inbox", r)).filter((f) => f.endsWith(".json")).length, senders.length, "each once");
  // (the rate: 70 from one sender in one batch, 60 admitted, the rest retry rate)
  const many = Array.from({ length: 70 }, (_, i) => ({ id: newId(), from_agent: senders[1], to_host: SELF.host, to_agent: recips[i % recips.length], text: `r${i}`, not_after_ms: Date.now() + 60_000 }));
  const pm2 = peerMessages({ self: SELF, stateDir: tmpDir("sb-local-rate-"), chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
    active: () => true, marks: { isDelivered: () => false }, keepLocal: () => true });
  const rs = await pm2.localMany(many);
  assert.equal(rs.filter((r) => r.status === "delivered").length, 60);
  assert.ok(rs.slice(60).every((r) => r.status === "retry" && r.reason === "rate" && r.retry_after_ms > 0));
});

/** One host's messaging, same-host, through the real outbox, peerMessages, sender (batched) and agentSend. */
function broadcastHost(t, agents, { stateDir = tmpDir("sb-bcast-"), activeSet, wrap = (fn) => fn, clock = null } = {}) {
  const now = clock ? () => clock.now : Date.now;
  const tag = newId();
  const grant = grantOf(agents.map((agent) => ({ agent, broker: ["messages"], tags: [tag] })));
  const outbox = new Outbox(stateDir, { self: SELF.host });
  const pm = peerMessages({ self: SELF, stateDir, now, chain: () => ({ seq: 0, hashes: [""] }), peerLive: async () => {}, ownGrant: () => ({ gen: 1, body: grant }),
    active: (x) => !activeSet || activeSet.has(x), marks: { isDelivered: () => false }, keepLocal: (id) => outbox.keeps(id) });
  const snd = sender({ self: SELF, outbox, now, local: (m) => pm.local(m), localMany: wrap((ms) => pm.localMany(ms)), localDelivered: (id) => pm.localDelivered(id), resolve: async () => null,
    timers: { set: () => 0, clear: () => {} }, hub: { peers: new Map() }, sign: async () => { throw new Error("never signed"); }, chain: () => ({ seq: 0, hashes: [""] }), ownGrant: async () => ({ gen: 1, digest: "d" }) });
  t.after(() => snd.stop());
  const api = agentSend({ self: SELF.host, outbox, sender: snd, now, grantEntry: (a) => grant.agents.find((e) => e.agent === a) ?? null, active: () => true });
  const files = (a) => (existsSync(join(stateDir, "inbox", a)) ? readdirSync(join(stateDir, "inbox", a)).filter((f) => f.endsWith(".json")) : []);
  return { stateDir, outbox, pm, snd, api, files };
}

test("a broadcast: ONE call to 100 agents of this host is ONE outbox record, delivered to each exactly once; its status gives every recipient's outcome; it counts once against the sender's rate (59 more sends pass, the next waits)", async (t) => {
  const from = newId(), recips = Array.from({ length: 100 }, newId);
  const H = broadcastHost(t, [from, ...recips]);
  const t0 = performance.now();
  const b = H.api.broadcast(from, { to: recips, text: "to everyone" });
  assert.equal(b.recipients, 100);
  assert.equal(readdirSync(join(H.stateDir, "outbox", "pending")).length, 1, "one record");
  await H.snd.idle();
  const ms = performance.now() - t0;
  for (const r of recips) assert.equal(H.files(r).length, 1, "each once");
  const st = H.api.status(from, b.id);
  assert.equal(st.status, "done");
  assert.equal(Object.keys(st.recipients).length, 100);
  assert.ok(Object.values(st.recipients).every((x) => x.status === "delivered"));
  assert.equal(readdirSync(join(H.stateDir, "outbox", "pending")).length, 0, "its record gone once all answered");
  assert.ok(ms < 30_000, `delivered in ${Math.round(ms)} ms`);
  // (counted once: 59 more messages pass in the same minute, the 60th after them waits for the rate)
  const more = (await Promise.all(Array.from({ length: 60 }, (_, i) => H.api.send(from, { to: recips[i], text: `after ${i}` })))).map((r) => r.id);
  await H.snd.idle();
  assert.equal(more.filter((id) => H.api.status(from, id).status === "delivered").length, 59);
  assert.equal(more.filter((id) => H.api.status(from, id).status === "pending").length, 1, "the 61st this minute waits");
});

test("broadcasts queued behind a full minute are released at most BROADCASTS_PER_MIN a minute, where they are delivered, not all at once; the count survives a restart (admissions are journaled before their deliveries)", async (t) => {
  const from = newId(), recips = Array.from({ length: 20 }, newId), stateDir = tmpDir("sb-bcast-release-");
  const clock = { now: Date.now() };
  const H = broadcastHost(t, [from, ...recips], { stateDir, clock });
  // (the sender's minute full: MESSAGE_RATE_PER_MIN messages delivered)
  for (let i = 0; i < MESSAGE_RATE_PER_MIN; i++) await H.api.send(from, { to: recips[i % recips.length], text: `m${i}` });
  await H.snd.idle();
  // (30 broadcasts queued (straight into the outbox: the queue's own cap is agent-send's), none delivered yet)
  const bs = Array.from({ length: 30 }, (_, i) => H.outbox.enqueueBroadcast({ from_agent: from, to: recips.map((agent) => ({ host: SELF.host, agent })), text: `b${i}` }));
  H.snd.kick(SELF.host); await H.snd.idle();
  const delivered = () => bs.filter((b) => H.api.status(from, b.id).status === "done").length;
  const got = () => recips.reduce((n, r) => n + H.files(r).filter((f) => !f.startsWith(".")).length, 0) - MESSAGE_RATE_PER_MIN;
  assert.equal(got(), 0, "none while the minute is full");
  // (the minute passes: BROADCASTS_PER_MIN admitted, all their recipients delivered; the rest wait)
  clock.now += 61_000;
  H.snd.kick(SELF.host); await H.snd.idle();
  assert.equal(delivered(), BROADCASTS_PER_MIN);
  assert.equal(got(), BROADCASTS_PER_MIN * recips.length, "the release is bounded: not 30 broadcasts in one minute");
  // (a restart within that minute admits none: the count is the journal's)
  H.snd.stop();
  const again = broadcastHost(t, [from, ...recips], { stateDir, clock });
  again.snd.kick(SELF.host); await again.snd.idle();
  assert.equal(bs.filter((b) => again.api.status(from, b.id).status === "done").length, BROADCASTS_PER_MIN, "none more after the restart");
  // (each next minute, BROADCASTS_PER_MIN more, each recipient once)
  for (let k = 2; k <= 3; k++) {
    clock.now += 61_000;
    again.snd.kick(SELF.host); await again.snd.idle();
    assert.equal(bs.filter((b) => again.api.status(from, b.id).status === "done").length, k * BROADCASTS_PER_MIN);
  }
  for (const r of recips) assert.equal(again.files(r).length, MESSAGE_RATE_PER_MIN / recips.length + bs.length, "each once");
});

test("broadcast bounds: at most BROADCASTS_PER_MIN a minute (the next refused rate, saying when to retry), 1..BROADCAST_MAX recipients each once; a broadcast is ONE record toward PENDING_PER_AGENT, and a full share is refused limit with retry_after_ms", (t) => {
  const from = newId(), recips = Array.from({ length: 3 }, newId);
  const H = broadcastHost(t, [from, ...recips]);
  H.snd.stop(); // (nothing carried: the records stay pending)
  for (let i = 0; i < BROADCASTS_PER_MIN; i++) H.api.broadcast(from, { to: recips, text: `b${i}` });
  assert.throws(() => H.api.broadcast(from, { to: recips, text: "one too many" }), (e) => e.code === "rate" && e.retry_after_ms > 0 && /retry after/.test(e.message));
  assert.throws(() => H.api.broadcast(from, { to: [], text: "x" }), (e) => e.code === "bad_form");
  assert.throws(() => H.api.broadcast(from, { to: Array.from({ length: BROADCAST_MAX + 1 }, newId), text: "x" }), (e) => e.code === "bad_form");
  assert.throws(() => H.api.broadcast(newId(), { to: [recips[0], recips[0]], text: "x" }), (e) => e.code === "not_granted" || e.code === "bad_form");
  assert.throws(() => H.outbox.enqueueBroadcast({ from_agent: from, to: [{ host: SELF.host, agent: recips[0] }, { host: SELF.host, agent: recips[0] }], text: "x" }), (e) => e.code === "bad_form", "a recipient twice");
  // (the share: BROADCASTS_PER_MIN broadcasts count as that many records; fill the rest, then one more is busy)
  for (let i = BROADCASTS_PER_MIN; i < PENDING_PER_AGENT; i++) H.outbox.enqueue({ from_agent: from, to_host: SELF.host, to_agent: recips[0], text: `m${i}` });
  assert.throws(() => H.outbox.enqueue({ from_agent: from, to_host: SELF.host, to_agent: recips[0], text: "one more" }), (e) => e.code === "limit" && e.retry_after_ms > 0 && /retry after/.test(e.message));
});

test("a broadcast survives a restart partway: the recipients answered keep their outcomes, only the rest are carried by the next host, each delivered exactly once, and its summary is written once all are answered", async (t) => {
  const from = newId(), recips = Array.from({ length: 30 }, newId), stateDir = tmpDir("sb-bcast-restart-");
  // (the first host delivers 10 recipients, then stops (as a crash would) with the other 20 still pending)
  const partway = (fn) => async (ms) => { const rs = await fn(ms.slice(0, 10)); return [...rs, ...ms.slice(10).map(() => ({ status: "retry", reason: "outcome_unknown" }))]; };
  const first = broadcastHost(t, [from, ...recips], { stateDir, wrap: partway });
  const b = first.api.broadcast(from, { to: recips, text: "partway" });
  await first.snd.idle();
  first.snd.stop();
  const st1 = first.api.status(from, b.id);
  assert.equal(st1.status, "pending");
  assert.equal(Object.values(st1.recipients).filter((x) => x.status === "delivered").length, 10);
  // (the next host loads the same state: the 10 keep their outcomes, the 20 are carried, none written twice)
  const again = broadcastHost(t, [from, ...recips], { stateDir });
  assert.equal(Object.values(again.api.status(from, b.id).recipients).filter((x) => x.status === "delivered").length, 10, "kept across the restart");
  assert.equal(again.outbox.pending(SELF.host).length, 20, "only the rest carried");
  again.snd.kick(SELF.host);
  await again.snd.idle();
  const st2 = again.api.status(from, b.id);
  assert.equal(st2.status, "done");
  assert.ok(Object.values(st2.recipients).every((x) => x.status === "delivered"));
  for (const r of recips) assert.equal(again.files(r).length, 1, "each exactly once");
  assert.equal(readdirSync(join(stateDir, "outbox", "pending")).length, 0);
});
