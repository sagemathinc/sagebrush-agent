// The remote kernel's and terminal's wiring in user mode (user-mode.mjs): host.json's kernel_* and terminal_* keys,
// the providers in the hub, and the drain that stops the kernel sessions. The kernel child is the stand-in pages
// gateway (test/helpers/fake-gateway-pages.mjs); every child this file starts ends with its table's stop().
// (Linux only, as the host is: process groups and a shell leader)
import { test } from "./host-linux-only.mjs";
import { after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpDir, removeTree } from "./tmp-dirs.mjs";
import { userDeps, drainHost, HOST_JSON_EXTRA, USER_CAPS, USER_CONFIG_MAX } from "../lib/fleet/host/user-mode.mjs";
import { CONFIG_MAX } from "../lib/fleet/host/host-main.mjs";
import { groupEnded, trackLeader, findOnPath } from "../lib/fleet/host/kernel-provider.mjs";
import { spawn } from "node:child_process";

const FAKE = fileURLToPath(new URL("./helpers/fake-gateway-pages.mjs", import.meta.url));
const KEY = "c".repeat(52);
const enc = new TextEncoder(), dec = new TextDecoder();

/** A state directory, with host.json when given (the user's own file, 0600, as readHostConfig requires). */
function state(t, hostJson) {
  const s = tmpDir("sb-engine-wiring-");
  t.after(() => removeTree(s));
  fs.chmodSync(s, 0o700);
  if (hostJson !== undefined) fs.writeFileSync(join(s, "host.json"), typeof hostJson === "string" ? hostJson : JSON.stringify(hostJson), { mode: 0o600 });
  return s;
}
function fakeStream() {
  const q = [], waiters = [];
  let done = false, res;
  const closed = new Promise((r) => (res = r));
  const s = {
    id: 3, sent: [], closes: [], closed,
    push(m) { const b = enc.encode(JSON.stringify(m)); if (waiters.length) waiters.shift()({ value: b, done: false }); else q.push(b); },
    end(reason = "cancel") { if (reason !== "done") q.length = 0; done = true; res({ reason }); while (waiters.length) waiters.shift()({ value: undefined, done: true }); },
    async send(b) { if (done) throw new Error("the stream has ended"); s.sent.push(JSON.parse(dec.decode(b))); },
    close(reason, detail) { s.closes.push(detail === undefined ? [reason] : [reason, detail]); s.end(reason); },
    [Symbol.asyncIterator]() { return { next: () => q.length ? Promise.resolve({ value: q.shift(), done: false }) : done ? Promise.resolve({ value: undefined, done: true }) : new Promise((r) => waiters.push(r)) }; },
  };
  return s;
}
const until = async (f, what, ms = 10000) => { for (let i = 0; i < ms / 20; i++) { if (f()) return; await new Promise((r) => setTimeout(r, 20)); } throw new Error(`not within ${ms} ms: ${what}`); };
const within = (p, what, ms = 10000) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`not within ${ms} ms: ${what}`)), ms).unref())]);
const noOut = () => {};
// (every session table this file makes is stopped when the file ends, whatever a row did: a row that fails before its
//  own stop (a mutant's) leaves no kernel child behind, and the file still exits; a stopped child's fd 3 closes, and
//  the stand-in exits on that)
const tables = new Set();
after(() => { for (const tb of tables) { try { tb.stop(); } catch { /* (already stopped) */ } } });
const deps = async (s, o) => { const d = await userDeps(s, o); if (d.kernelTable) tables.add(d.kernelTable); return d; };

test("host.json's kernel and terminal keys: each checked; anything else is refused", () => {
  const ok = { kernel_cmd: ["/usr/bin/sagebrush"], terminal_cmd: ["/bin/bash", "-c", ""], kernel_env: { SAGEBRUSH_ENGINE: "native", PATH: "/usr/bin" },
    kernel_workdir: "/home/me/work", terminal_bun: "/opt/bun/bin/bun", kernel_session_idle_ms: 0 };
  for (const [k, v] of Object.entries(ok)) assert.deepEqual(HOST_JSON_EXTRA[k](v), v, k);
  const bad = [["kernel_cmd", []], ["kernel_cmd", "sagebrush"], ["kernel_cmd", [""]], ["terminal_cmd", ["a\0b"]], ["kernel_env", ["X"]],
    ["kernel_env", { "1BAD": "x" }], ["kernel_env", { OK: 1 }], ["kernel_workdir", "work"], ["terminal_bun", "bun"],
    ["kernel_session_idle_ms", -1], ["kernel_session_idle_ms", 1.5], ["kernel_session_idle_ms", 8 * 86_400_000]];
  for (const [k, v] of bad) assert.throws(() => HOST_JSON_EXTRA[k](v), undefined, `${k} ${JSON.stringify(v)}`);
});

test("user mode registers the kernel (with its session table) and the terminal beside files; no host.json means the defaults", async (t) => {
  const d = await deps(state(t), { terminated: new Promise(() => {}), out: noOut });
  for (const type of ["files", "kernel", "terminal"]) assert.ok(d.hub.providers.has(type), type);
  assert.equal(typeof d.kernelTable?.stop, "function");
  d.kernelTable.stop();
});

test("a host.json that doesn't read: userDeps registers no kernel and no terminal, said once (the host's startup refuses such a file anyway)", async (t) => {
  const said = [];
  const d = await deps(state(t, { kernel_cmd: "not an argv" }), { terminated: new Promise(() => {}), out: (l) => said.push(JSON.parse(l)) });
  assert.ok(d.hub.providers.has("files"));
  assert.ok(!d.hub.providers.has("kernel") && !d.hub.providers.has("terminal"));
  assert.equal(d.kernelTable, null);
  assert.equal(said.filter((x) => x.warning === "engine_off").length, 1);
});

test("host.json's kernel_cmd runs the named session's child; the drain closes its page 'the host is stopping'", async (t) => {
  const d = await deps(state(t, { kernel_cmd: [process.execPath, FAKE] }), { terminated: new Promise(() => {}), out: noOut });
  const p = d.hub.providers.get("kernel")({ scope: "host", record: {} });
  const page = fakeStream();
  assert.equal(p.accept({ session: KEY }), true);
  const ran = p.run(page, { session: KEY });
  await until(() => page.sent.some((m) => m.opened === "person"), "the stand-in child opened the page");
  page.push({ echo: "hi" });
  await until(() => page.sent.some((m) => m.echoed === "hi"), "served by kernel_cmd's child");
  const order = [];
  const drained = await drainHost({
    listening: Promise.resolve({ close: async () => { order.push("listener"); } }),
    kernelTable: { stop: () => { order.push("kernel"); d.kernelTable.stop(); } },
    turns: { drain: async () => { order.push("turns"); return true; } },
    stop: async () => { order.push("grants"); },
  });
  assert.deepEqual(order, ["listener", "kernel", "turns", "grants"]);
  assert.deepEqual(drained, { proven: true });
  assert.deepEqual(page.closes, [["error", "the host is stopping"]]);
  await within(ran, "the page's end");
});

test("the drain goes on when the listener's close or the table's stop throws", async () => {
  const order = [];
  const r = await drainHost({
    listening: Promise.resolve({ close: async () => { order.push("listener"); throw new Error("x"); } }),
    kernelTable: { stop: () => { order.push("kernel"); throw new Error("y"); } },
    turns: { drain: async () => { order.push("turns"); return false; } },
    stop: null,
  });
  assert.deepEqual(order, ["listener", "kernel", "turns"]);
  assert.deepEqual(r, { proven: false });
});

// (an engine that ignores the end of fd 3 and traps TERM: only the group's SIGKILL ends it)
const STUBBORN = "process.on('SIGTERM', () => {}); require('fs').createReadStream(null, { fd: 3 }).on('data', () => {}).on('end', () => {}); setInterval(() => {}, 1 << 30);";
const groupGone = (pgid) => { try { process.kill(-pgid, 0); return false; } catch { return true; } };

test("SEC C1: the drain waits until every engine's group is gone, a named session's and a private kernel's that ignore EOF", async (t) => {
  const d = await deps(state(t, { kernel_cmd: [process.execPath, "-e", STUBBORN] }), { terminated: new Promise(() => {}), out: noOut });
  const p = d.hub.providers.get("kernel")({ scope: "host", record: {} });
  const named = fakeStream(), priv = fakeStream();
  const ranNamed = p.run(named, { session: KEY });
  const ranPriv = p.run(priv, {});
  await until(() => d.engineLeaders.size === 2, "two engine leaders");
  const pgid = d.kernelTable._sessions.get(KEY).child.pgid;
  assert.ok(Number.isSafeInteger(pgid) && !groupGone(pgid));
  const t0 = Date.now();
  const r = await drainHost({
    // (the listener's close ends every stream, as served.stop does: the private kernel's end starts here)
    listening: Promise.resolve({ close: async () => { priv.end(); } }),
    kernelTable: d.kernelTable, leaders: d.engineLeaders,
    turns: { drain: async () => true }, stop: null,
  });
  assert.deepEqual(r, { proven: true });
  assert.ok(groupGone(pgid), "the named session's group is gone when the drain returns");
  assert.equal(d.engineLeaders.size, 0, "every engine leader gone");
  assert.ok(Date.now() - t0 >= 3500, "it took the TERM and the KILL (a stubborn engine)");
  await within(Promise.all([ranNamed, ranPriv]), "both runs ended");
});

test("SEC C1: an engine group not gone within the bound: the drain still returns, unproven", async () => {
  const never = new Promise(() => {});
  const r = await drainHost({ listening: Promise.resolve(null), kernelTable: null, leaders: new Set([never]), turns: { drain: async () => true }, stop: null, engineMs: 200 });
  assert.deepEqual(r, { proven: false });
});

test("host.json's terminal_cmd and terminal_bun reach the terminal provider (refused in words, each by its own key)", async (t) => {
  const run = async (hostJson) => {
    const d = await deps(state(t, hostJson), { terminated: new Promise(() => {}), out: noOut });
    const p = d.hub.providers.get("terminal")({ scope: "host", record: {} });
    const s = fakeStream();
    await within(p.run(s, {}), "the refusal");
    return s.closes;
  };
  assert.deepEqual(await run({ terminal_cmd: ["/nonexistent/sb-shell"] }), [["error", "no terminal: /nonexistent/sb-shell is not an executable file"]]);
  assert.deepEqual(await run({ terminal_cmd: ["/bin/sh"], terminal_bun: "/nonexistent/sb-bun" }), [["error", "no terminal: terminal_bun in host.json is not an executable file"]]);
});

// (a real terminal runs under the bun helper: skipped where there is none, as the terminal provider's own rows are)
const BUN = findOnPath("bun");
// (one real terminal under host.json's keys: what its command printed)
const termOut = async (t, hostJson) => {
    const d = await deps(state(t, hostJson), { terminated: new Promise(() => {}), out: noOut });
    const p = d.hub.providers.get("terminal")({ scope: "host", record: {} });
    let out = "", done = false, wake = null;
    const s = {
      id: 7, closes: [],
      async send(b) { if (b[0] === 0) out += dec.decode(b.subarray(1)); },
      close(reason, detail) { s.closes.push([reason, detail]); done = true; wake?.(); },
      [Symbol.asyncIterator]() { return { next: () => done ? Promise.resolve({ done: true }) : new Promise((r) => { wake = () => r({ done: true }); }) }; },
    };
    await within(p.run(s, {}), "the terminal's run");
    return out;
};
test("host.json's kernel_env reaches the terminal too, and terminal_env overrides it (a GPU machine's CUDA variables in its shells)", { skip: !BUN && "no bun" }, async (t) => {
  const run = (hostJson) => termOut(t, { terminal_cmd: ["/bin/sh", "-c", 'printf "SB_T=%s;" "$SB_T"'], ...hostJson });
  // (the inherited case controlled: the runner's own SB_T, if any, set aside for the row)
  const had = process.env.SB_T;
  delete process.env.SB_T;
  t.after(() => { if (had !== undefined) process.env.SB_T = had; });
  assert.match(await run({ kernel_env: { SB_T: "from-kernel" } }), /SB_T=from-kernel;/);
  assert.match(await run({ kernel_env: { SB_T: "from-kernel" }, terminal_env: { SB_T: "from-terminal" } }), /SB_T=from-terminal;/);
  assert.match(await run({}), /SB_T=;/, "neither: the host's own environment (no SB_T)");
  process.env.SB_T = "parent";
  assert.match(await run({}), /SB_T=parent;/, "neither: the host's own environment, inherited");
  delete process.env.SB_T;
});

test("Codex (#427): a bare terminal_cmd is found on the configured PATH, then the host's, and started by its path; host.json's TERM is the terminal's", { skip: !BUN && "no bun" }, async (t) => {
  const venv = tmpDir("sb-term-venv-"), own = tmpDir("sb-term-own-");
  t.after(() => { removeTree(venv); removeTree(own); });
  // (a venv-only PATH with no sh in it: sh still found on the host's PATH, and runs under the configured PATH)
  assert.match(await termOut(t, { terminal_cmd: ["sh", "-c", 'printf "PATH=%s;" "$PATH"'], kernel_env: { PATH: venv } }), new RegExp(`PATH=${venv};`));
  // (a shell only on terminal_env's PATH: found there, though the host's PATH has none)
  fs.writeFileSync(join(own, "only-here-sh"), '#!/bin/sh\nprintf "mine;"\n', { mode: 0o755 });
  assert.match(await termOut(t, { terminal_cmd: ["only-here-sh"], terminal_env: { PATH: own } }), /mine;/);
  const term = ["/bin/sh", "-c", 'printf "TERM=%s;X=%s;" "$TERM" "$SB_TERMINAL_TERM"'];
  assert.match(await termOut(t, { terminal_cmd: term, terminal_env: { TERM: "dumb" } }), /TERM=dumb;X=;/, "an explicit TERM kept; the hand-off variable not left in the shell");
  assert.match(await termOut(t, { terminal_cmd: term, terminal_env: { SB_Y: "1" } }), /TERM=xterm-256color;X=;/, "no TERM set: the terminal's own");
});

test("the host's own drain (userDeps' inputs stop) stops the named sessions: the page closed 'the host is stopping', the engine's group gone", async (t) => {
  const d = await deps(state(t, { kernel_cmd: [process.execPath, "-e", STUBBORN] }), { terminated: new Promise(() => {}), out: noOut });
  const p = d.hub.providers.get("kernel")({ scope: "host", record: {} });
  const page = fakeStream();
  const ran = p.run(page, { session: KEY });
  await until(() => d.engineLeaders.size === 1, "the engine's leader");
  const pgid = d.kernelTable._sessions.get(KEY).child.pgid;
  const stop = d.inputs({}); // (no audit stream: no grant reader; the listener, the table, the engines, the turns)
  assert.deepEqual(await stop(), { proven: true });
  assert.deepEqual(page.closes, [["error", "the host is stopping"]]);
  assert.ok(groupGone(pgid), "the engine's group is gone when the drain resolves");
  await within(ran, "the page's end");
});

/** A process group whose leader exits at once, leaving a member that ignores TERM and lives `secs` more. */
function orphanedGroup(secs) {
  const c = spawn("/bin/sh", ["-c", `trap '' TERM; (trap '' TERM; exec sleep ${secs}) & exit 0`], { detached: true, stdio: "ignore" });
  const pgid = c.pid;
  after(() => { try { process.kill(-pgid, "SIGKILL"); } catch { /* (gone) */ } });
  return { pgid, leaderExit: new Promise((r) => c.on("exit", r)) };
}

test("TESTS C1 (1): the drain waits for a TERM-ignoring member that outlives its leader, then the group is gone", async () => {
  const { pgid, leaderExit } = orphanedGroup(1.5);
  await leaderExit;
  assert.ok(!groupGone(pgid), "the member still runs after its leader's exit");
  const t0 = Date.now();
  const r = await drainHost({ listening: Promise.resolve(null), kernelTable: null, leaders: new Set([groupEnded(pgid)]),
    turns: { drain: async () => true }, stop: null });
  assert.deepEqual(r, { proven: true });
  assert.ok(groupGone(pgid), "gone when the drain returns");
  assert.ok(Date.now() - t0 >= 1000, "it waited for the member");
});

test("TESTS C1 (2): a group still alive at groupEnded's bound is not proven gone: false, and the drain unproven", async () => {
  const { pgid, leaderExit } = orphanedGroup(30);
  await leaderExit;
  assert.equal(await groupEnded(pgid, 300), false);
  const r = await drainHost({ listening: Promise.resolve(null), kernelTable: null, leaders: new Set([groupEnded(pgid, 300)]),
    turns: { drain: async () => true }, stop: null });
  assert.deepEqual(r, { proven: false });
});

test("Codex final: a leader's wait that timed out before the drain is not lost: the tracker keeps its group, and the drain is unproven while it's present", async () => {
  const { pgid, leaderExit } = orphanedGroup(30);
  await leaderExit;
  const leaders = new Set();
  trackLeader(leaders, groupEnded(pgid, 200), pgid);
  await until(() => leaders.size === 0, "the wait settled (false) and left the set");
  assert.ok(leaders.stale?.has(pgid), "its group kept as stale");
  const r = await drainHost({ listening: Promise.resolve(null), kernelTable: null, leaders, turns: { drain: async () => true }, stop: null, engineMs: 300 });
  assert.deepEqual(r, { proven: false });
});

test("Codex final: a stale group that ended before the drain counts as gone, and leaves the stale set", async () => {
  const { pgid, leaderExit } = orphanedGroup(1);
  await leaderExit;
  const leaders = new Set();
  trackLeader(leaders, groupEnded(pgid, 100), pgid);
  await until(() => leaders.stale?.has(pgid), "kept as stale");
  await until(() => groupGone(pgid), "the member ended on its own", 5000);
  const r = await drainHost({ listening: Promise.resolve(null), kernelTable: null, leaders, turns: { drain: async () => true }, stop: null, engineMs: 300 });
  assert.deepEqual(r, { proven: true });
  assert.equal(leaders.stale.size, 0);
});

test("a one-person host's caps (William, Dec 6): pod-sized defaults, each a host.json key, checked; reaching the kernel table, the terminal and the files", async (t) => {
  for (const [k, bad] of [["kernel_sessions_max", [0, 257, 1.5, "8"]], ["terminals_max", [0, 65]], ["files_stage_max_mb", [0, 65_537]], ["files_list_max", [999, 10_000_001]]]) {
    for (const v of bad) assert.throws(() => HOST_JSON_EXTRA[k](v), undefined, `${k} ${JSON.stringify(v)}`);
  }
  assert.deepEqual(USER_CAPS, { kernel_sessions_max: 32, terminals_max: 16, files_stage_max_mb: 1024, files_list_max: 500_000 });
  const d0 = await deps(state(t, {}), { terminated: new Promise(() => {}), out: noOut });
  assert.equal(d0.kernelTable.maxSessions, 32, "the default, not a shared machine's 8");
  assert.equal(d0.hub.providers.get("terminal").perSession, 16);
  const d = await deps(state(t, { kernel_sessions_max: 3, terminals_max: 5, files_stage_max_mb: 1 }), { terminated: new Promise(() => {}), out: noOut });
  assert.equal(d.kernelTable.maxSessions, 3);
  assert.equal(d.hub.providers.get("terminal").perSession, 5);
  // (the files provider's stage cap: 1 MiB here, so a stage of 1 MiB + 1 byte is refused with it; the host-scope root is
  //  the home, so the row has its own, never the runner's)
  const home = tmpDir("sb-caps-home-"), was = process.env.HOME;
  process.env.HOME = home;
  t.after(() => { process.env.HOME = was; removeTree(home); });
  const part = (n, len, last) => ({ id: n, verb: "workspace.write", params: { path: "/big", content: { base64: Buffer.alloc(len).toString("base64") }, stage: { id: "caps-stage-0000000001", part: n, ...(last ? { last } : {}) } } });
  const s = fakeStream();
  const run = d.hub.providers.get("files")({ scope: "host", record: {} }).run(s, {});
  s.push(part(0, 512 * 1024)); s.push(part(1, 512 * 1024)); s.push(part(2, 1, true));
  await until(() => s.sent.length === 3, "three answers");
  s.end();
  await within(run, "the files stream's end");
  assert.deepEqual(s.sent.map((m) => m.ok), [true, true, false]);
  assert.deepEqual(s.sent[2].detail, { size: 1024 * 1024 + 1, stage_max: 1024 * 1024 });
  assert.deepEqual(fs.readdirSync(home), [], "nothing left in the home");
});

test("host.json in user mode may be larger than the root host's CONFIG_MAX (candidates, envs, links), up to USER_CONFIG_MAX", async (t) => {
  assert.ok(USER_CONFIG_MAX > CONFIG_MAX);
  const env = Object.fromEntries(Array.from({ length: 4 }, (_, i) => [`SB_BIG_${i}`, "x".repeat(4000)]));
  const d = await deps(state(t, { kernel_env: env }), { terminated: new Promise(() => {}), out: noOut });
  assert.ok(d.kernelTable, "a 16 KB host.json reads: the engine is on");
  const lines = [];
  const huge = await deps(state(t, JSON.stringify({ kernel_env: { A: "y".repeat(4000) }, pad: "z".repeat(USER_CONFIG_MAX) })), { terminated: new Promise(() => {}), out: (l) => lines.push(l) });
  assert.equal(huge.kernelTable ?? null, null, "over USER_CONFIG_MAX: refused, no engine");
});

test("Codex (#427 final): host.json's env is the shell's alone, as given; the leader and helper run in the host's own; $0 is as configured", { skip: !BUN && "no bun" }, async (t) => {
  // (1) BUN_OPTIONS in kernel_env doesn't reach the bun helper: the terminal still starts
  assert.match(await termOut(t, { terminal_cmd: ["/bin/sh", "-c", "printf started"], kernel_env: { BUN_OPTIONS: "--version" } }), /started/);
  // (2) an inherited SB_TERMINAL_TERM is the shell's ordinary variable: TERM stays the default, the variable stays
  const had = process.env.SB_TERMINAL_TERM;
  process.env.SB_TERMINAL_TERM = "ordinary";
  t.after(() => { if (had === undefined) delete process.env.SB_TERMINAL_TERM; else process.env.SB_TERMINAL_TERM = had; });
  assert.match(await termOut(t, { terminal_cmd: ["/bin/sh", "-c", 'printf "TERM=<%s>;marker=<%s>" "$TERM" "$SB_TERMINAL_TERM"'] }), /TERM=<xterm-256color>;marker=<ordinary>/);
  delete process.env.SB_TERMINAL_TERM;
  // (3) a bare command's $0 is the name it was given, not its resolved path
  assert.match(await termOut(t, { terminal_cmd: ["sh", "-c", 'case "$0" in sh) printf bare;; *) printf changed;; esac'] }), /bare/);
  // (4) an empty TERM stays empty
  assert.match(await termOut(t, { terminal_cmd: ["/bin/sh", "-c", 'printf "<%s>" "$TERM"'], terminal_env: { TERM: "" } }), /<>/);
  // (5) a configured S is the shell's, whatever the leader names its own variables
  assert.match(await termOut(t, { terminal_cmd: ["/bin/sh", "-c", 'if [ "$S" = assigned ]; then printf S=assigned; else printf S=changed; fi'], terminal_env: { S: "assigned" } }), /S=assigned/);
  // (the provider's reserved variable never reaches the shell)
  assert.match(await termOut(t, { terminal_cmd: ["/bin/sh", "-c", 'printf "spawn=<%s>" "$SB_TERMINAL_SPAWN"'], terminal_env: { X: "1" } }), /spawn=<>/);
});
