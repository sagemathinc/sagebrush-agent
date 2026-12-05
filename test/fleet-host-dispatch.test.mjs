// The host's stream dispatch matrix (dispatch.mjs; SEC conditions 1-4 and the pairing ruling): closed types, scope from
// the signed record only, kernel/terminal never in agent scope (categorically), host scope needing host_engine and a
// live owner at every engine open, metadata-only audit, and engine-off closing the open engine streams.
import assert from "node:assert/strict";
import { test } from "./host-linux-only.mjs";
import { ENGINE_TYPES, MATRIX, OPS, auditLine, closeOnEngineOff, decideOp, decideOpen, opAudited, openAudited } from "../lib/fleet/host/dispatch.mjs";

const on = { hostEngine: () => true, ownerLive: () => true, agentExists: (a) => ["a", "z"].includes(a) };
// (sessions as the listener builds them: mode and scope from the verified record, which is the session's record)
const sess = (scope, extra = {}) => {
  const record = { mode: "streams", scope, ...(scope === "agent" ? { agent: "a" } : {}) };
  return { mode: "streams", scope, record, ...(scope === "agent" ? { agent: "a" } : {}), ...extra };
};
const H = sess("host"), AG = sess("agent");

test("kernel and terminal: never in agent scope (whatever else holds); in host scope only with host_engine true and a live owner", () => {
  for (const type of ENGINE_TYPES) {
    assert.deepEqual(decideOpen(type, AG, on), { ok: false, reason: "scope" });
    assert.deepEqual(decideOpen(type, H, on), { ok: true });
    assert.deepEqual(decideOpen(type, H, { ...on, hostEngine: () => false }), { ok: false, reason: "engine-off" });
    assert.deepEqual(decideOpen(type, H, { ...on, hostEngine: () => undefined }), { ok: false, reason: "engine-off" }, "absent is off");
    assert.deepEqual(decideOpen(type, H, { ...on, ownerLive: () => false }), { ok: false, reason: "not-owner" });
  }
});

test("seven stream types, closed: unknown types refused; agent scope gets chat and files for its own agent only, and fleet; host scope gets all seven", () => {
  assert.deepEqual(Object.keys(MATRIX).sort(), ["chat", "files", "fleet", "kernel", "replies", "repokey", "terminal"]);
  for (const t of ["", "Kernel", "agents", "shell", "x".repeat(17), 7, null, "__proto__", "constructor"]) assert.equal(decideOpen(t, H, on).reason, "unknown-type", String(t));
  for (const scope of [undefined, "both", "HOST"]) assert.equal(decideOpen("chat", { mode: "streams", scope, record: { mode: "streams" } }, on, { agent: "a" }).reason, "scope", String(scope));
  const ag = AG;
  assert.deepEqual(decideOpen("chat", ag, on, { agent: "a" }), { ok: true, agent: "a" });
  assert.deepEqual(decideOpen("chat", ag, on, {}), { ok: true, agent: "a" }, "agent scope, none named: the record's agent");
  assert.equal(decideOpen("chat", ag, on, { agent: "b" }).reason, "not-own", "agent scope naming ANOTHER agent: refused");
  assert.equal(decideOpen("files", ag, on, { agent: "b" }).reason, "not-own");
  assert.deepEqual(decideOpen("files", ag, on, {}), { ok: true, agent: "a" });
  // host scope: chat must name an agent that exists here; files may name a path root instead
  assert.equal(decideOpen("chat", H, on, {}).reason, "no-agent");
  assert.equal(decideOpen("chat", H, on, { agent: "nope" }).reason, "no-agent");
  assert.deepEqual(decideOpen("files", H, on, {}), { ok: true, agent: null });
  assert.equal(decideOpen("fleet", ag, on).ok, true);
  for (const t of Object.keys(MATRIX)) assert.equal(decideOpen(t, H, on, { agent: "z" }).ok, true, t);
});

test("fleet ops, per request: unknown ops refused; host-wide ops host scope only; per-agent ops in agent scope for its own agent only; the request can't name the scope", () => {
  const ag = AG, host = H;
  for (const op of ["", "agents.nuke", "__proto__", undefined, 7]) assert.equal(decideOp({ op }, host, on).reason, "unknown-op", String(op));
  for (const op of ["agents.start", "agents.list", "pools.set", "host.status", "audit.query", "team.post"]) {
    assert.equal(decideOp({ op, args: { agent: "a" } }, ag, on).reason, "scope", op);
    assert.equal(decideOp({ op }, host, on).ok, true, op);
  }
  for (const [op, rule] of Object.entries(OPS)) if (rule.own) {
    assert.deepEqual(decideOp({ op, args: { agent: "a" } }, ag, on), { ok: true, agent: "a" }, op);
    assert.deepEqual(decideOp({ op, args: {} }, ag, on), { ok: true, agent: "a" }, `${op}: none named, the record's`);
    assert.equal(decideOp({ op, args: { agent: "b" } }, ag, on).reason, "not-own", `${op}: another agent refused`);
    assert.deepEqual(decideOp({ op, args: { agent: "z" } }, host, on), { ok: true, agent: "z" }, `${op} in host scope`);
    assert.equal(decideOp({ op, args: {} }, host, on).reason, "no-agent", `${op}: host scope must name one`);
    assert.equal(decideOp({ op, args: { agent: "nope" } }, host, on).reason, "no-agent", `${op}: one that exists here`);
  }
  assert.equal(decideOp({ op: "agents.start", scope: "host" }, ag, on).reason, "scope", "a scope in the request is ignored");
});

test("the audit line carries metadata only; engine-off closes exactly the open kernel and terminal streams", () => {
  assert.deepEqual(auditLine({ device: "d", host: "h", scope: "host", type: "kernel", outcome: "refuse", reason: "engine-off" }),
    { op: "stream", device: "d", host: "h", scope: "host", type: "kernel", outcome: "refuse", reason: "engine-off" });
  const closed = [];
  const streams = ["kernel", "chat", "terminal", "files"].map((type) => ({ type, close: (why) => closed.push([type, why]) }));
  assert.equal(closeOnEngineOff(streams, true), 0);
  assert.equal(closeOnEngineOff(streams, false), 2);
  assert.deepEqual(closed, [["kernel", "engine-off"], ["terminal", "engine-off"]]);
});

// ---- SEC's paired rows (Dec 1 2026): the person-only rule is a channel-admission rule, nothing more

test("paired 1: an agent computes on its host as its own process (its turn runs the engine-like child and answers with the result), under its normal permissions", async () => {
  const { readFileSync, mkdirSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { spawn } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const { newId } = await import("../lib/fleet/index.mjs");
  const { Procs, TurnHost, TurnMarks, sendLocal } = await import("../lib/fleet/host/user-turns.mjs");
  const FAKE = fileURLToPath(new URL("./fixtures/host-user/fake-claude.mjs", import.meta.url));
  const s = (await import("./tmp-dirs.mjs")).tmpDir("sb-dispatch-compute-");
  const A = newId();
  const turns = new TurnHost({ stateDir: s, procs: new Procs(join(s, "run")), marks: new TurnMarks(join(s, "turns")),
    homeOf: (a) => { const h = join(s, "agents", a, "home"); mkdirSync(h, { recursive: true }); return h; },
    spawnFn: (bin, argv, o) => spawn(process.execPath, [FAKE, ...argv], { ...o, env: { ...process.env, FAKE_CLAUDE_MODE: "compute" } }) });
  turns.activate(A);
  sendLocal(s, A, "check 2+3");
  turns.poll();
  const replies = () => { try { return readFileSync(join(s, "agents", A, "replies.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)); } catch { return []; } };
  for (let i = 0; i < 400 && !replies().some((r) => r.type === "turn_ended"); i++) await new Promise((r) => { setTimeout(r, 25); });
  assert.equal(replies().find((r) => r.type === "reply")?.text, "computed 5");
});

test("paired 2: the same agent's identity (an agent-scope session) is refused opening, and on every re-open after a resume, the person's kernel or terminal; nothing in the hub can attach a local process to a person session", async () => {
  const agentSession = AG;
  for (const type of ENGINE_TYPES) {
    for (let open = 0; open < 3; open++) assert.deepEqual(decideOpen(type, agentSession, on), { ok: false, reason: "scope" }, `${type} open ${open}`);
  }
  // (the hub's only entry is the listener's admission; it has no way to adopt a process or socket as a session)
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const d = await userDeps((await import("./tmp-dirs.mjs")).tmpDir("sb-dispatch-hub-"), { terminated: new Promise(() => {}), out: () => {}, listen: [] });
  // (its hooks read state or subscribe; none takes a pid, socket, fd or session object to adopt. checkRepo takes only a
  //  repository key and id: the repository-key put's check, repo-check.mjs)
  assert.deepEqual(Object.keys(d.hub).sort(), ["agentKnown", "binding", "checkRepo", "engineOn", "grantChanged", "grantHandlers", "handlers", "isOwnerLive", "keyNamed", "on", "onGrant", "providers", "recheck", "recheckOne", "repoKey", "repoKeys", "restoring", "retire", "sessions", "sweep", "whenRepoKey"]);
  assert.equal(d.hub.isOwnerLive({ closed: false }), false, "a session the listener didn't admit is no owner");
});

test("every decision is audited, a not-own refusal included: an agent-scope open or op naming ANOTHER agent writes a refuse line (metadata only)", () => {
  const lines = [];
  const who = { audit: (l) => lines.push(l), device: "dev1", host: "h1" };
  const ag = AG;
  assert.equal(openAudited("chat", ag, on, { agent: "b" }, who).reason, "not-own");
  assert.equal(opAudited({ op: "memory.read", args: { agent: "b", q: "secret query" } }, ag, on, who).reason, "not-own");
  assert.equal(openAudited("chat", ag, on, {}, who).ok, true);
  assert.deepEqual(lines, [
    { op: "stream", device: "dev1", host: "h1", scope: "agent", type: "chat", outcome: "refuse", reason: "not-own" },
    { op: "stream", device: "dev1", host: "h1", scope: "agent", type: "fleet:memory.read", outcome: "refuse", reason: "not-own" },
    { op: "stream", device: "dev1", host: "h1", scope: "agent", type: "chat", outcome: "open" },
  ]);
  assert.ok(!JSON.stringify(lines).includes("secret query"), "never the request's contents");
});

test("SEC (#235 host wiring): every open needs a signed streams session (allowsStreams), so a drive session, or a mode not in its signed record, opens nothing; an engine open also needs host scope and the grant's host_engine, at that open; nothing opens while suspended", () => {
  const drive = { mode: "drive", scope: "agent", agent: "a", record: { agent: "a" } };
  for (const t of Object.keys(MATRIX)) assert.equal(decideOpen(t, drive, on, { agent: "a" }).reason, "mode", t);
  // (the session's mode must be the signed record's: a session object claiming streams over a drive record is refused)
  const forged = { ...H, record: { scope: "host" } };
  for (const t of ENGINE_TYPES) assert.equal(decideOpen(t, forged, on).reason, "mode", t);
  for (const t of ENGINE_TYPES) {
    assert.equal(decideOpen(t, H, on).ok, true, t);
    assert.equal(decideOpen(t, AG, on).reason, "scope", t);
    let engine = true;
    const ctx = { ...on, hostEngine: () => engine };
    assert.equal(decideOpen(t, H, ctx).ok, true);
    engine = false; // (a grant turned it off since the last open: this open sees it)
    assert.equal(decideOpen(t, H, ctx).reason, "engine-off");
  }
  for (const t of Object.keys(MATRIX)) assert.equal(decideOpen(t, sess("host", { suspended: true }), on, { agent: "a" }).reason, "suspended", t);
});
