// The user-mode host's turns (user-turns.mjs), against test/fixtures/host-user/fake-claude.mjs as the CLI: a message
// from the inbox wakes a turn in the agent's home, the reply is recorded and the message acked (its file removed), the
// turn's process group is proven empty and forgotten; the next turn resumes the session; a turn that hangs is stopped
// (Stop's interrupt, then the fenced kill) and its group proven gone; groups left by an earlier host are killed; a
// message for another agent or a file that isn't one is never delivered.
import assert from "node:assert/strict";
import { after } from "node:test";
import fs, { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { test } from "./host-linux-only.mjs";
import { newId } from "../lib/fleet/index.mjs";
import { BODY_MAX, Procs, TurnHost, TurnMarks, appendLine, groupCounts, groupExists, readInbox, sendLocal, validInboxMessage } from "../lib/fleet/host/user-turns.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const FAKE = fileURLToPath(new URL("./fixtures/host-user/fake-claude.mjs", import.meta.url));
const until = async (f, ms = 10_000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 20); }); } };

function setup({ env = {}, clock, bins: seen } = {}) {
  const s = tmpDir("sb-user-turns-");
  const procs = new Procs(join(s, "run"));
  const marks = new TurnMarks(join(s, "turns"));
  const homeOf = (a) => { const h = join(s, "agents", a, "home"); fs.mkdirSync(h, { recursive: true }); return h; };
  // (the fake runs under node; spawnFn keeps the adapter's argv after the binary)
  const spawnFn = (bin, argv, o) => { seen?.push(bin); return spawn(process.execPath, [FAKE, ...argv], { ...o, env: { ...process.env, ...env } }); };
  const turns = new TurnHost({ stateDir: s, procs, marks, homeOf, spawnFn, ...(clock ? { clock } : {}) });
  const replies = (a) => { try { return readFileSync(join(s, "agents", a, "replies.jsonl"), "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)); } catch { return []; } };
  return { s, procs, marks, turns, replies };
}

test("a message wakes a turn: the reply recorded, the message acked, the group proven empty and forgotten; the next turn resumes the session", async () => {
  const h = setup();
  const A = newId();
  h.turns.activate(A);
  const seq = sendLocal(h.s, A, "hello");
  h.turns.poll();
  await until(() => h.replies(A).some((r) => r.type === "turn_ended"));
  const r = h.replies(A);
  const reply = r.find((x) => x.type === "reply");
  assert.match(reply.text, /^echo: hello \(session [0-9a-f-]+, resumed false\)$/);
  assert.equal(reply.seq_in_reply_to, seq);
  assert.deepEqual(readInbox(h.s, A), [], "acked: the message's file removed");
  assert.equal(h.procs.of(A).length, 0, "the turn's group proven empty and forgotten");
  const sid = h.marks.session(A);
  assert.ok(sid);
  // the next turn (past the wake spacing) resumes that session
  const clock = { t: performance.now() + 60_000, mono() { return this.t; }, utcMs: () => Date.now() };
  const h2 = new TurnHost({ stateDir: h.s, procs: h.procs, marks: new TurnMarks(join(h.s, "turns")), homeOf: (a) => join(h.s, "agents", a, "home"),
    spawnFn: (bin, argv, o) => spawn(process.execPath, [FAKE, ...argv], o), clock });
  h2.activate(A);
  sendLocal(h.s, A, "again");
  h2.poll();
  await until(() => h.replies(A).filter((x) => x.type === "turn_ended").length === 2);
  assert.match(h.replies(A).filter((x) => x.type === "reply")[1].text, new RegExp(`^echo: again \\(session ${sid}, resumed true\\)$`));
});

test("a turn that hangs is stopped: Stop's interrupt, then past its wait the fenced kill; turn_failed (stopped); its group proven gone", async () => {
  let t = 0;
  const clock = { mono: () => t, utcMs: () => Date.now() };
  const h = setup({ env: { FAKE_CLAUDE_MODE: "hang" }, clock });
  const A = newId();
  h.turns.activate(A);
  sendLocal(h.s, A, "work");
  h.turns.poll();
  await until(() => h.procs.of(A).length === 1);
  const [g] = h.procs.of(A);
  assert.equal(groupCounts([g.pgid]).get(g.pgid), 1, "running");
  // the person's stop (pause stops the running turn), then Stop's 10 s wait passes
  h.turns.pause(A);
  t += 11_000;
  h.turns.poll();
  await until(() => h.replies(A).some((r) => r.type === "turn_failed"));
  assert.deepEqual(h.replies(A).filter((r) => r.type === "turn_failed").map((r) => r.reason), ["stopped"]);
  assert.equal(groupCounts([g.pgid]).get(g.pgid), 0, "the group is gone");
  assert.equal(h.procs.of(A).length, 0);
});

test("groups an earlier host left are killed and proven empty (stopSync); a recorded pid now another process's is never killed", async () => {
  const s = tmpDir("sb-user-procs-");
  const A = newId();
  const p = spawn("sleep", ["30"], { detached: true, stdio: "ignore" });
  const procs = new Procs(join(s, "run"));
  procs.add(A, p.pid);
  // a second record whose leader's start time doesn't match: some other process now
  const other = spawn("sleep", ["30"], { detached: true, stdio: "ignore" });
  const list = JSON.parse(readFileSync(join(s, "run", "groups.json"), "utf8"));
  list.push({ agent: A, pgid: other.pid, start: "1" });
  writeFileSync(join(s, "run", "groups.json"), JSON.stringify(list));
  const again = new Procs(join(s, "run")); // (the next host's view)
  assert.equal(again.count(A), 2);
  assert.equal(again.stopSync(A, 2000), false, "the other process's group isn't killed, so it can't be proven empty");
  assert.equal(groupCounts([p.pid]).get(p.pid), 0, "ours is gone");
  assert.equal(groupCounts([other.pid]).get(other.pid), 1, "the other is untouched");
  other.kill("SIGKILL");
  await until(() => again.settle(A));
});

test("the inbox: a message for another agent isn't this one's; a file that isn't a message is never delivered; send refuses a bad id or an empty body", async () => {
  const h = setup();
  const A = newId(), B = newId();
  sendLocal(h.s, B, "for B");
  fs.mkdirSync(join(h.s, "inbox", A), { recursive: true });
  writeFileSync(join(h.s, "inbox", A, "5.json"), JSON.stringify({ seq: 6, at: "x", thread: "t", body: "mismatched seq" }));
  writeFileSync(join(h.s, "inbox", A, "x.json"), "{}");
  assert.deepEqual(readInbox(h.s, A), []);
  assert.equal(readInbox(h.s, B).length, 1);
  assert.throws(() => sendLocal(h.s, "nope", "x"), (e) => e.code === "bad_form");
  assert.throws(() => sendLocal(h.s, A, ""), (e) => e.code === "bad_form");
  assert.throws(() => sendLocal(h.s, A, "x", { from: { kind: "system", name: "x" } }), (e) => e.code === "bad_form");
  assert.deepEqual(readInbox(h.s, A), [], "a refused send leaves no file");
  // a sender other than "human"/"agent", or extra keys, makes the file no message at all
  writeFileSync(join(h.s, "inbox", A, "7.json"), JSON.stringify({ seq: 7, at: "x", thread: "t", body: "b", from: { kind: "human", name: "p", extra: 1 } }));
  assert.deepEqual(readInbox(h.s, A), []);
});

test("inbox v1's verified sender: an agent's message is framed kind agent with its name; without from, the person", async () => {
  const h = setup();
  const A = newId();
  h.turns.activate(A);
  sendLocal(h.s, A, "from a peer", { from: { kind: "agent", name: "helper" } });
  h.turns.poll();
  await until(() => h.replies(A).some((r) => r.type === "turn_ended"));
  assert.match(h.replies(A).find((r) => r.type === "reply").text, /^echo: from a peer /);
  const frames = readFileSync(join(h.s, "agents", A, "home", ".frames"), "utf8");
  assert.match(frames, /kind: "agent"\nfrom: "helper"/);
});

test("inbox v1's validator: exactly the host's rules, each failure named; readInbox and sendLocal use it", () => {
  const ok = { seq: 3, at: "2026-12-01T00:00:00.000Z", thread: "t", body: "b" };
  assert.equal(validInboxMessage(ok), "ok");
  assert.equal(validInboxMessage({ ...ok, from: { kind: "agent", name: "a" } }), "ok");
  assert.equal(validInboxMessage({ ...ok, body: "x".repeat(BODY_MAX) }), "ok");
  const cases = [[null, "not an object"], [[], "not an object"], [{ ...ok, extra: 1 }, "unknown key extra"], [{ ...ok, seq: -1 }, "seq"], [{ ...ok, seq: 1.5 }, "seq"],
    [{ ...ok, at: 1 }, "at"], [{ ...ok, thread: null }, "thread"], [{ ...ok, body: "" }, "body"], [{ ...ok, body: "é".repeat(BODY_MAX / 2 + 1) }, "body"],
    [{ ...ok, from: { kind: "human" } }, "from"], [{ ...ok, from: { kind: "x", name: "n" } }, "from"],
    [{ ...ok, body: "\u0001".repeat(BODY_MAX) }, "size"]]; // (within the body's bytes, but its file over 64 KiB escaped)
  for (const [m, why] of cases) assert.equal(validInboxMessage(m), why, JSON.stringify(m)?.slice(0, 60));
  assert.equal(validInboxMessage(ok, 4), "seq differs from the file's name");
  const s = tmpDir("sb-user-valid-");
  const A = newId();
  assert.throws(() => sendLocal(s, A, "x".repeat(BODY_MAX + 1)), (e) => e.code === "bad_form" && /body/.test(e.message));
  fs.mkdirSync(join(s, "inbox", A), { recursive: true });
  writeFileSync(join(s, "inbox", A, "3.json"), JSON.stringify({ ...ok, extra: 1 }));
  writeFileSync(join(s, "inbox", A, "4.json"), JSON.stringify({ ...ok, seq: 4 }));
  assert.deepEqual(readInbox(s, A).map((m) => m.seq), [4]);
});

test("replies.jsonl: each line appended whole by one write on an O_APPEND descriptor; a short write is an error, never a second write", () => {
  const s = tmpDir("sb-user-append-");
  const p = join(s, "r.jsonl");
  const writes = [];
  const spy = { ...fs, openSync: (path, flags, mode) => { assert.ok(flags & fs.constants.O_APPEND, "O_APPEND"); return fs.openSync(path, flags, mode); },
    writeSync: (fd, b, o, l) => { writes.push(l); return fs.writeSync(fd, b, o, l); } };
  appendLine(p, '{"a":1}\n', spy);
  appendLine(p, '{"b":2}\n', spy);
  assert.deepEqual(writes, [8, 8]);
  assert.equal(readFileSync(p, "utf8"), '{"a":1}\n{"b":2}\n');
  assert.equal(fs.statSync(p).mode & 0o777, 0o600);
  const short = { ...fs, writeSync: (fd, b, o, l) => fs.writeSync(fd, b, o, l - 1) };
  assert.throws(() => appendLine(p, '{"c":3}\n', short), (e) => e.code === "EIO");
});

/** The second message's fate after a drain or deactivate: still queued, or written into the first (still running)
 *  turn before its result arrived (the runner accepts until then); either way never lost and never a new turn. */
const keptOrWritten = (h, A, seq, body) => readInbox(h.s, A).some((m) => m.seq === seq)
  || (() => { try { return readFileSync(join(h.s, "agents", A, "home", ".frames"), "utf8").includes(body); } catch { return false; } })();

test("SEC B at 139f7ef: the SIGTERM drain (userDeps' inputs stop) kills a turn still running and proves its group gone before it resolves; no turn starts after it", async () => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const s = tmpDir("sb-user-drain-");
  const spawnFn = (bin, argv, o) => spawn(process.execPath, [FAKE, ...argv], { ...o, env: { ...process.env, FAKE_CLAUDE_MODE: "hang" } });
  const d = await userDeps(s, { spawnFn, terminated: new Promise(() => {}), out: () => {} });
  const A = newId();
  fs.mkdirSync(join(s, "agents", A, "home"), { recursive: true });
  d.turns.activate(A);
  const stop = d.inputs({}); // (no audit stream: no grant reader, the turn host alone)
  sendLocal(s, A, "work");
  d.turns.poll();
  await until(() => d.procs.of(A).length === 1);
  const [g] = d.procs.of(A);
  // (whatever the outcome, this row's own group is gone after it: a failing drain must not leave the hanging CLI)
  after(() => { try { process.kill(-g.pgid, "SIGKILL"); } catch {} });
  assert.equal(groupCounts([g.pgid]).get(g.pgid), 1, "the turn's CLI is running");
  assert.deepEqual(await stop(), { proven: true });
  assert.equal(groupCounts([g.pgid]).get(g.pgid), 0, "the group is gone when the drain resolves");
  assert.equal(d.procs.of(null).length, 0);
  // (after the drain nothing starts: a new message and a poll leave no group)
  sendLocal(s, A, "again");
  d.turns.poll();
  await new Promise((r) => { setTimeout(r, 200); });
  assert.equal(d.procs.of(null).length, 0);
});

test("TurnHost.drain answers the group stop's proof: every agent's groups (null), within the drain's wait; false when unproven", async () => {
  const s = tmpDir("sb-user-drain-");
  const calls = [];
  const procs = { stop: async (agent, ms) => { calls.push([agent, ms]); return false; } }; // (a fake: nothing is signalled)
  const turns = new TurnHost({ stateDir: s, procs, marks: new TurnMarks(join(s, "turns")), homeOf: (a) => join(s, "agents", a, "home"), spawnFn: () => { throw new Error("no turn may start"); } });
  turns.start();
  assert.equal(await turns.drain(1234), false);
  assert.deepEqual(calls, [[null, 1234]]);
});

test("Codex at 139f7ef: a turn CLI that can't be started (no such binary) delivers nothing: the message stays queued, never marked delivered", async () => {
  const s = tmpDir("sb-user-nobin-");
  const procs = new Procs(join(s, "run"));
  const marks = new TurnMarks(join(s, "turns"));
  const turns = new TurnHost({ stateDir: s, procs, marks, bins: { claude: join(s, "no-such-claude") }, homeOf: (a) => { const h = join(s, "agents", a, "home"); fs.mkdirSync(h, { recursive: true }); return h; } });
  const A = newId();
  turns.activate(A);
  const seq = sendLocal(s, A, "hello");
  turns.poll();
  await new Promise((r) => { setTimeout(r, 300); });
  turns.poll();
  assert.deepEqual(readInbox(s, A).map((m) => m.seq), [seq], "still queued");
  assert.equal(marks.delivered?.(A)?.includes?.(seq) ?? false, false);
  await turns.drain(1000);
});

test("Codex at 139f7ef: sendLocal refuses a message whose FILE (with its real seq and time) is over the inbox bound, writing nothing", () => {
  const s = tmpDir("sb-user-big-");
  const A = newId();
  // (a body and thread that pass the placeholder check but not the written file: within ~40 bytes of the bound)
  let thread = "t", n = 0;
  for (;;) {
    const m = { seq: 0, at: "", thread, body: "x" };
    if (validInboxMessage(m) !== "ok") { thread = thread.slice(0, -1); break; }
    thread += "a"; if (++n > 70_000) break;
  }
  assert.equal(validInboxMessage({ seq: 0, at: "", thread, body: "x" }), "ok", "the placeholder check alone would pass it");
  assert.throws(() => sendLocal(s, A, "x", { thread }), (e) => e.code === "bad_form");
  assert.deepEqual(readInbox(s, A), []);
  assert.deepEqual(fs.existsSync(join(s, "inbox", A)) ? fs.readdirSync(join(s, "inbox", A)) : [], []);
});

test("Codex at 5c6e335: a turn KILLed by the drain doesn't wake the next queued message: no new CLI, the message stays queued", async () => {
  let t = 0;
  const clock = { mono: () => t, utcMs: () => Date.now() };
  const h = setup({ env: { FAKE_CLAUDE_MODE: "linger" }, clock });
  const A = newId();
  h.turns.activate(A);
  sendLocal(h.s, A, "first");
  h.turns.poll();
  // (the turn answers and ends its input, but its CLI lingers: the turn is still running)
  await until(() => h.procs.of(A).length === 1 && h.replies(A).some((r) => r.type === "reply"));
  const [g] = h.procs.of(A);
  // (this row's own groups, whatever happens: a regression's second CLI lingers too and must not outlive the row)
  after(() => { for (const x of [g, ...h.procs.of(null)]) { try { process.kill(-x.pgid, "SIGKILL"); } catch {} } });
  const second = sendLocal(h.s, A, "second");
  h.turns.poll(); // (delivered to the runner, pending: the running turn no longer accepts)
  t += 60_000; // (past the wake spacing: only the drain may keep the second from waking a turn)
  assert.equal(await h.turns.drain(10_000), true);
  await new Promise((r) => { setTimeout(r, 300); });
  assert.equal(h.procs.of(null).length, 0, "no CLI started during or after the drain");
  assert.ok(keptOrWritten(h, A, second, "second"), `the second message is kept (queued, or in the first turn): ${JSON.stringify({ inbox: readInbox(h.s, A).map((m) => m.seq), second, replies: h.replies(A).map((r) => r.type) })}`);
});

test("Codex at 93ef53e: deactivating an agent (its grant removed) with a lingering CLI and a queued message starts no new turn; the message stays queued", async () => {
  let t = 0;
  const clock = { mono: () => t, utcMs: () => Date.now() };
  const h = setup({ env: { FAKE_CLAUDE_MODE: "linger" }, clock });
  const A = newId();
  h.turns.activate(A);
  sendLocal(h.s, A, "first");
  h.turns.poll();
  await until(() => h.procs.of(A).length === 1 && h.replies(A).some((r) => r.type === "reply"));
  after(() => { for (const x of h.procs.of(null)) { try { process.kill(-x.pgid, "SIGKILL"); } catch {} } });
  const second = sendLocal(h.s, A, "second");
  h.turns.poll();
  t += 60_000;
  h.turns.deactivate(A);
  assert.equal(await h.procs.stop(A, 10_000), true, "the agent's group proven gone");
  await new Promise((r) => { setTimeout(r, 300); });
  h.turns.poll();
  assert.equal(h.procs.of(null).length, 0, "no CLI started for the removed agent");
  assert.ok(keptOrWritten(h, A, second, "second"), "the second message is kept (queued, or in the first turn)");
});

test("a process whose stat can't be read (not one that ended) keeps every group unproven: the record is kept and the stop is unproven", () => {
  // (after the command: state, ppid, pgrp, ... and the start time 20th)
  const stat = (pgrp, start = "77") => `${pgrp} (x) ${["S", "1", String(pgrp), ...Array(16).fill("0"), start].join(" ")}`;
  const err = (code) => Object.assign(new Error(code), { code });
  // (pid 300's stat: EACCES; pid 400's: gone (ENOENT); 500's: gone (ESRCH))
  const table = { 100: () => stat(7001), 200: () => stat(9999), 300: () => { throw err("EACCES"); }, 400: () => { throw err("ENOENT"); }, 500: () => { throw err("ESRCH"); } };
  const fsx = {
    ...fs,
    readdirSync: (p, ...a) => (p === "/proc" ? Object.keys(table).concat(["self"]) : fs.readdirSync(p, ...a)),
    // (a pid not in the listing, the recorded leader's: another process's now, by its start time, so never killed)
    readFileSync: (p, ...a) => { const m = /^\/proc\/([0-9]+)\/stat$/.exec(String(p)); return m ? (table[m[1]] ?? (() => stat(1, "88")))() : fs.readFileSync(p, ...a); },
  };
  // (the kernel's answer stands in too: both groups still have a process)
  const live = new Set([7001, 7002]), exists = (g) => live.has(g);
  const counts = groupCounts([7001, 7002], fsx, exists);
  assert.equal(counts.get(7001), 2, "its own member, and the one that can't be read");
  assert.equal(counts.get(7002), 1, "no member seen, but one that can't be read could be");
  // (the ended ones alone prove nothing is left)
  delete table[300];
  assert.equal(groupCounts([7002], fsx, exists).get(7002), 0);
  table[300] = () => { throw err("EACCES"); };
  // (a recorded group: never forgotten while that process is there, so the stop is unproven and the record kept)
  const s = tmpDir("sb-user-procs-unknown-");
  const A = newId();
  writeFileSync(join(s, "groups.json"), JSON.stringify([{ agent: A, pgid: 7002, start: "77" }]));
  const procs = new Procs(s, { fsx, exists });
  assert.equal(procs.settle(A), false);
  assert.equal(procs.stopSync(A, 50), false);
  assert.deepEqual(JSON.parse(readFileSync(join(s, "groups.json"), "utf8")).map((g) => g.pgid), [7002], "the record is kept");
  delete table[300];
  assert.equal(procs.settle(A), true);
});

test("a group the kernel says has no process is empty, even while an unrelated process's stat can't be read (hidepid=1)", () => {
  const err = (code) => Object.assign(new Error(code), { code });
  const fsx = {
    ...fs,
    readdirSync: (p, ...a) => (p === "/proc" ? ["300"] : fs.readdirSync(p, ...a)),
    readFileSync: (p, ...a) => (/^\/proc\/[0-9]+\/stat$/.test(String(p)) ? (() => { throw err("EACCES"); })() : fs.readFileSync(p, ...a)),
  };
  const gone = () => false;
  assert.equal(groupCounts([7002], fsx, gone).get(7002), 0);
  const s = tmpDir("sb-user-procs-gone-");
  const A = newId();
  writeFileSync(join(s, "groups.json"), JSON.stringify([{ agent: A, pgid: 7002, start: "77" }]));
  const procs = new Procs(s, { fsx, exists: gone });
  assert.equal(procs.stopSync(A, 50), true, "the record is cleared: the stop is proven");
  assert.deepEqual(JSON.parse(readFileSync(join(s, "groups.json"), "utf8")), []);
});

test("groupExists: the kernel's answer for a group of our own, while it runs and once it is gone", async () => {
  const p = spawn("sleep", ["30"], { detached: true, stdio: "ignore" });
  await until(() => groupCounts([p.pid]).get(p.pid) === 1);
  assert.equal(groupExists(p.pid), true);
  const done = new Promise((r) => { p.on("exit", r); });
  process.kill(-p.pid, "SIGKILL");
  await done;
  await until(() => !groupExists(p.pid));
  assert.equal(groupCounts([p.pid]).get(p.pid), 0);
  // (a group of another user's: EPERM, so it is there; only ESRCH says it isn't)
  const throws = (code) => () => { throw Object.assign(new Error(code), { code }); };
  assert.equal(groupExists(7002, throws("EPERM")), true);
  assert.equal(groupExists(7002, throws("ESRCH")), false);
});

test("install on first use: a turn runs the binary activate was given (the resolved one), not the CLI's name", async () => {
  const seen = [];
  const h = setup({ bins: seen });
  const A = newId();
  h.turns.activate(A, { cli: "claude", model: null, args: [] }, "/cache/claude/0.3.330-linux-x64/claude");
  assert.equal(h.turns.binOf(A), "/cache/claude/0.3.330-linux-x64/claude");
  sendLocal(h.s, A, "hello");
  h.turns.poll();
  await until(() => h.replies(A).some((r) => r.type === "turn_ended"));
  assert.deepEqual([...new Set(seen)], ["/cache/claude/0.3.330-linux-x64/claude"]);
  h.turns.stop();
});
