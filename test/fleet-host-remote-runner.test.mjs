// The runner child's supervisor (lib/fleet/host/remote-runner.mjs; d2 R1, R5): the scrubbed environment, the argv
// (setpriv's parent-death signal), the restart backoff, stop; then end to end with a FAKE runner
// (test/helpers/fake-runner.mjs, a Node script with its own copy of the framing) on the other end of the real socketpair:
// the child's fd 3 is a socket, its environment scrubbed, its ping answered with a pong, `2+3` answered `5` through a
// kernel stream (M1: the relay's kernel channel), a terminal echoes, the stream's close reaches the runner as page-close, revocation closes the pages and leaves the child
// running, and a bad frame from the child ends the leg and restarts it.
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import fs, { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "./host-linux-only.mjs";
import { BACKOFF, RUNNER_ARGS, RunnerSupervisor, SETPRIV, STABLE_MS, backoffMs, runnerArgv, scrubEnv } from "../lib/fleet/host/remote-runner.mjs";
import { HostRelay, registerRemote } from "../lib/fleet/host/remote-relay.mjs";
import { fakeStreams } from "./helpers/fake-streams.mjs";

const FAKE = join(dirname(fileURLToPath(import.meta.url)), "helpers", "fake-runner.mjs");
const until = async (f, ms = 5000) => { const end = Date.now() + ms; while (!(await f())) { if (Date.now() > end) throw new Error("timed out"); await new Promise((r) => { setTimeout(r, 5); }); } };

test("the child's environment: the host's credentials scrubbed", () => {
  const env = {
    PATH: "/usr/bin", HOME: "/h", LANG: "C", XDG_STATE_HOME: "/s",
    ANTHROPIC_API_KEY: "x", GITHUB_TOKEN: "x", my_secret: "x", DB_PASSWORD: "x", AWS_CREDENTIALS_FILE: "x", SSH_AUTH_SOCK_KEY: "x",
    SB_FLEET_HOST: "x", SB_LEASE_ID: "x", KEYRING: "x", Tokenizer: "x",
  };
  assert.deepEqual(Object.keys(scrubEnv(env)).sort(), ["HOME", "LANG", "PATH", "XDG_STATE_HOME"]);
});

test("the argv: sagebrush remote --relay-fd 3, under setpriv --pdeathsig SIGKILL when asked", () => {
  assert.deepEqual(RUNNER_ARGS, ["remote", "--relay-fd", "3"]);
  assert.deepEqual(runnerArgv(), ["sagebrush", ["remote", "--relay-fd", "3"]]);
  assert.deepEqual(runnerArgv({ command: "/opt/sb/bin/sagebrush", pdeathsig: true }), [SETPRIV, ["--pdeathsig", "SIGKILL", "--", "/opt/sb/bin/sagebrush", "remote", "--relay-fd", "3"]]);
});

test("backoff: 1, 2, 4 ... 60 s", () => {
  assert.deepEqual([1, 2, 3, 4, 5, 6, 7, 8, 30].map(backoffMs), [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000]);
  assert.equal(BACKOFF.maxMs, 60000);
});

/** A spawn that records its calls and hands back children the test ends. */
function fakeSpawn() {
  const calls = [];
  const fn = (file, args, opts) => {
    const c = new EventEmitter();
    c.stdio = [null, null, null, null];
    c.exitCode = null; c.signalCode = null;
    c.kills = [];
    c.kill = (sig) => { c.kills.push(sig); return true; };
    c.exit = (code = 1) => { c.exitCode = code; c.emit("exit", code, null); };
    calls.push({ file, args, opts, child: c });
    return c;
  };
  return { fn, calls };
}

test("restarts after each exit with the backoff; a stable run resets it; stop ends the cycle", async (t) => {
  const top = mkdtempSync(join(tmpdir(), "sb-remote-runner-"));
  t.after(() => rmSync(top, { recursive: true, force: true }));
  const sp = fakeSpawn();
  let clock = 0;
  const timers = [];
  const sup = new RunnerSupervisor({
    relay: new HostRelay({ dir: join(top, "remote") }), spawnFn: sp.fn, pdeathsig: false, env: { PATH: "/bin", FOO_TOKEN: "x" },
    now: () => clock, setTimer: (fn, ms) => { timers.push(ms); return { fn }; }, clearTimer: () => {},
  });
  const hooks = process.listenerCount("exit");
  sup.start();
  sup.start(); // (N3: a second start adds no exit hook and no second child)
  assert.equal(process.listenerCount("exit"), hooks + 1);
  t.after(() => sup.stop());
  const run = () => { const tm = sup.timer; tm.fn(); };
  assert.equal(sp.calls.length, 1);
  const { file, args, opts } = sp.calls[0];
  assert.equal(file, "sagebrush");
  assert.deepEqual(args, ["remote", "--relay-fd", "3"]);
  assert.deepEqual(opts.stdio, ["ignore", "inherit", "inherit", "pipe"]);
  assert.equal(opts.detached, false);
  assert.deepEqual(opts.env, { PATH: "/bin" });
  for (let i = 0; i < 8; i++) { sp.calls.at(-1).child.exit(1); run(); }
  assert.deepEqual(timers, [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000]);
  clock += STABLE_MS;
  sp.calls.at(-1).child.exit(0);
  assert.equal(timers.at(-1), 1000);
  run();
  const last = sp.calls.at(-1).child;
  const stopping = sup.stop();
  assert.deepEqual(last.kills, ["SIGTERM"]);
  last.exit(0);
  await stopping;
  assert.equal(process.listenerCount("exit"), hooks);
  assert.equal(timers.length, 9);
  assert.equal(sp.calls.length, 10);
});

function e2e(t, args = []) {
  const top = mkdtempSync(join(tmpdir(), "sb-remote-e2e-"));
  const report = join(top, "report.json");
  const relay = new HostRelay({ dir: join(top, "remote"), hostGrant: () => ({ host_engine: true }) });
  const log = [];
  const timers = [];
  const sup = new RunnerSupervisor({
    relay, command: process.execPath, args: [FAKE, report, ...args, "--relay-fd", "3"], log: (e) => log.push(e),
    env: { ...process.env, SB_FLEET_SECRET: "x", ANTHROPIC_API_KEY: "x", SB_LEASE_X: "x", REMOTE_TEST_OK: "1" },
    setTimer: (fn, ms) => { timers.push(ms); return { fn }; }, clearTimer: () => {},
  });
  t.after(async () => { await sup.stop(); rmSync(top, { recursive: true, force: true }); });
  sup.start();
  return { top, report, relay, sup, log, timers };
}

test("end to end over a real socketpair: a kernel stream runs 2+3 and gets 5; a terminal echoes; revocation leaves the child", async (t) => {
  const x = e2e(t);
  await until(() => fs.existsSync(x.report) && fs.statSync(x.report).size > 0);
  const rep = JSON.parse(fs.readFileSync(x.report, "utf8"));
  assert.equal(rep.fd3Socket, true);
  assert.ok(rep.env.includes("REMOTE_TEST_OK"));
  for (const k of ["SB_FLEET_SECRET", "ANTHROPIC_API_KEY", "SB_LEASE_X"]) assert.ok(!rep.env.includes(k), k);
  // (the runner's ping is answered with a pong: #7a drops a leg after 2 unanswered)
  await until(() => fs.existsSync(`${x.report}.pong`));
  assert.equal(fs.readFileSync(`${x.report}.pong`, "utf8"), "pong\n");

  const streams = fakeStreams();
  const session = { mode: "streams", scope: "host", record: { mode: "streams", scope: "host", fleet: "f".repeat(26), host: "h".repeat(26), not_after_ms: Date.now() + 3_600_000 }, signer: { device: "d".repeat(26) } };
  const audit = [];
  registerRemote(streams, x.relay, { session, isOwnerLive: () => true, audit: (e) => audit.push(e) });
  const k = await streams.open("kernel", {}, session.signer);
  assert.equal(k.refused, null);
  k.push('{"execute":"2+3"}');
  await until(() => k.sent.length >= 1);
  assert.deepEqual(JSON.parse(k.sent[0]), { result: "5", chan: "kernel" });

  const term = await streams.open("terminal", {}, session.signer);
  term.push('{"keys":"echo hi\\n"}');
  await until(() => term.sent.length >= 1);
  assert.equal(term.sent[0], '{"keys":"echo hi\\n"}');

  // (the runner ends one page: the stream closes "done")
  k.push('{"close":true}');
  await until(() => k.closedWith);
  assert.equal(k.closedWith.reason, "done");

  // (revocation: the session's close ends its pages; the child, and so its kernels, keep running)
  const pid = x.sup.child.pid;
  streams.close("revoked");
  await until(() => term.closedWith);
  await new Promise((r) => { setTimeout(r, 100); });
  assert.equal(x.sup.child?.pid, pid);
  assert.equal(x.sup.child.exitCode, null);
  assert.equal(x.sup.starts, 1);
  assert.deepEqual(audit.map((e) => `${e.remote}:${e.type}`), ["open:kernel", "open:terminal", "close:kernel", "close:terminal"]);
});

test("an agent's own process beside the live relay and runner: it runs, the relay sees nothing, no runner-leg fd reaches it", async (t) => {
  const x = e2e(t);
  await until(() => fs.existsSync(`${x.report}.pong`));
  const host = fs.readlinkSync(`/proc/self/fd/${x.sup.child.stdio[3]._handle.fd}`);
  const child = JSON.parse(fs.readFileSync(x.report, "utf8")).fd3;
  assert.match(host, /^socket:\[\d+\]$/);
  assert.match(child, /^socket:\[\d+\]$/);
  const ws = join(x.top, "agents", "a".repeat(26), "home");
  fs.mkdirSync(ws, { recursive: true });
  const before = { gen: x.relay.genHigh, sent: x.relay.runner.rx.sent, pages: x.relay.livePages().length };
  const { spawnSync } = await import("node:child_process");
  const r = spawnSync(process.execPath, ["-e", "console.log(2+3); const fs = require('fs'); console.log(fs.readdirSync('/proc/self/fd').map((n) => { try { return fs.readlinkSync('/proc/self/fd/' + n); } catch { return ''; } }).join(' '))"], { cwd: ws, encoding: "utf8" });
  assert.equal(r.status, 0);
  const [out, fds] = r.stdout.split("\n");
  assert.equal(out, "5");
  assert.ok(!fds.split(" ").includes(host) && !fds.split(" ").includes(child), fds); // (the host's end is close-on-exec)
  assert.deepEqual({ gen: x.relay.genHigh, sent: x.relay.runner.rx.sent, pages: x.relay.livePages().length }, before);
  assert.equal(x.sup.starts, 1);
});

test("end to end: a frame of length 0 from the child ends the leg 1002, kills the child and schedules its restart", async (t) => {
  const x = e2e(t, ["--bad-frame"]);
  await until(() => x.log.some((e) => e.runner === "exit"));
  assert.deepEqual(x.log.find((e) => e.runner === "leg_closed"), { runner: "leg_closed", code: 1002, reason: "a zero-length message" });
  assert.equal(x.relay.runner, null);
  assert.deepEqual(x.timers, [1000]);
});
