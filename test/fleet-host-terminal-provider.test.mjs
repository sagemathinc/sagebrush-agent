// The host's terminal provider (lib/fleet/host/terminal-provider.mjs) with the real bun helper and a real shell under
// the real leader, and a fake stream.  Every signal goes through a killGroup that only passes the group of a leader
// this test spawned (never a kill or a sweep on the shared uid).
// (Linux only, as the host is: process groups, a pseudo-terminal and a shell leader)
import { test } from "./host-linux-only.mjs";
import { after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpDir } from "./tmp-dirs.mjs";
import { terminalProvider, parseControl, loginShell, OUT_MAX, PER_SESSION } from "../lib/fleet/host/terminal-provider.mjs";
import { findOnPath } from "../lib/fleet/host/kernel-provider.mjs";

const BUN = findOnPath("bun");
const enc = new TextEncoder(), dec = new TextDecoder();
const data = (s) => new Uint8Array([0, ...enc.encode(s)]);
const ctrl = (o) => new Uint8Array([1, ...enc.encode(JSON.stringify(o))]);

function fakeStream() {
  const q = [], waiters = [];
  let done = false, closedRes;
  const s = {
    id: 9, out: "", ctrls: [], closes: [], sizes: [], closed: new Promise((r) => (closedRes = r)), credit: Infinity, held: [],
    push(m) { if (waiters.length) waiters.shift()({ value: m, done: false }); else q.push(m); },
    end() { done = true; closedRes(); while (waiters.length) waiters.shift()({ value: undefined, done: true }); },
    async send(bytes) {
      s.sizes.push(bytes.length);
      while (s.credit <= 0) await new Promise((r) => s.held.push(r));
      s.credit--;
      if (bytes[0] === 0) s.out += dec.decode(bytes.subarray(1)); else s.ctrls.push(JSON.parse(dec.decode(bytes.subarray(1))));
    },
    give(n) { s.credit = n; while (s.held.length) s.held.shift()(); },
    close(reason, detail) { s.closes.push(detail === undefined ? [reason] : [reason, detail]); s.end(); },
    [Symbol.asyncIterator]() {
      return { next: () => q.length ? Promise.resolve({ value: q.shift(), done: false }) : done ? Promise.resolve({ value: undefined, done: true }) : new Promise((r) => waiters.push(r)) };
    },
  };
  return s;
}

// (every leader this file starts, killed and proved gone when the file ends: the provider's TERM and KILL are timers,
//  which die with the test process under --test-force-exit, and the leader traps TERM)
const allPids = new Set();
after(async () => {
  for (const pid of allPids) { try { process.kill(-pid, "SIGKILL"); } catch {} }
  for (const pid of allPids) await until(() => { try { process.kill(-pid, 0); return false; } catch { return true; } }, `group ${pid} gone`);
});

function setup(extra = {}, session = {}) {
  const pids = new Set(), signals = [], logs = [];
  const p = terminalProvider({
    cmd: ["/bin/bash", "--norc", "--noprofile", "-i"],
    ...extra,
    log: (l) => logs.push(l),
    spawn: (cmd, args, opts) => { const c = spawn(cmd, args, opts); pids.add(c.pid); allPids.add(c.pid); return c; },
    killGroup: (pgid, sig) => {
      assert.ok(pids.has(pgid), `a signal for a group this test didn't start: ${pgid}`);
      signals.push(sig);
      try { process.kill(-pgid, sig); } catch {}
    },
  });
  return { p: p(session), provide: p, pids, signals, logs };
}
const until = async (f, what, ms = 15000) => { for (let t = 0; t < ms / 20; t++) { if (f()) return; await new Promise((r) => setTimeout(r, 20)); } throw new Error(`not within ${ms} ms: ${what}`); };
const alive = (pid) => { try { process.kill(pid, 0); return true; } catch { return false; } };

test("controls: exactly {t:resize, cols, rows}, each 1..1000", () => {
  assert.deepEqual(parseControl(enc.encode('{"t":"resize","cols":80,"rows":24}')), { t: "resize", cols: 80, rows: 24 });
  for (const bad of ['{"t":"resize","cols":0,"rows":24}', '{"t":"resize","cols":80,"rows":1001}', '{"t":"resize","cols":80}',
    '{"t":"resize","cols":80,"rows":24,"x":1}', '{"t":"exit","code":0}', '[1]', 'nope', '{"t":"resize","cols":1.5,"rows":2}']) {
    assert.equal(parseControl(enc.encode(bad)), null, bad);
  }
  assert.equal(parseControl(new Uint8Array([0xff, 0xfe])), null, "not UTF-8");
});

test("the login shell comes from passwd; else /bin/bash -l", () => {
  const d = tmpDir("sb-term-pw-");
  writeFileSync(join(d, "passwd"), "root:x:0:0::/root:/bin/sh\nme:x:4242:4242::/home/me:/usr/bin/zsh\n");
  assert.deepEqual(loginShell(4242, join(d, "passwd")), ["/usr/bin/zsh", "-l"]);
  assert.deepEqual(loginShell(7, join(d, "passwd")), ["/bin/bash", "-l"]);
  assert.deepEqual(loginShell(7, join(d, "absent")), ["/bin/bash", "-l"]);
});

test("a session: resize, input, output, and the exit control then close done 'exited 3'", { skip: !BUN && "no bun" }, async () => {
  const { p } = setup();
  const s = fakeStream();
  s.push(ctrl({ t: "resize", cols: 100, rows: 30 }));
  s.push(data("stty size; echo hi-$((40+2)); exit 3\n"));
  await p.run(s);
  assert.match(s.out, /30 100/);
  assert.match(s.out, /hi-42/);
  assert.deepEqual(s.ctrls, [{ t: "exit", code: 3, signal: null }]);
  assert.deepEqual(s.closes, [["done", "exited 3"]]);
  assert.ok(s.sizes.every((n) => n <= OUT_MAX + 1), "every message at most 64 KiB plus the tag");
});

test("a bad tag, an oversize data message or a bad control closes error 'protocol', and the terminal ends", { skip: !BUN && "no bun" }, async () => {
  for (const bad of [new Uint8Array([7, 1, 2]), new Uint8Array(0), new Uint8Array(64 * 1024 + 2), ctrl({ t: "resize", cols: 0, rows: 1 }), ctrl({ t: "kill" })]) {
    const { p, pids } = setup();
    const s = fakeStream();
    s.push(bad);
    await p.run(s);
    assert.deepEqual(s.closes[0], ["error", "protocol"], `${bad[0]} len ${bad.length}`);
    for (const pid of pids) await until(() => !alive(pid), "the leader ends");
  }
});

test("the page's close: the shell and a job that ignores HUP are gone (the tree rule)", { skip: !BUN && "no bun" }, async () => {
  const { p, pids } = setup();
  const s = fakeStream();
  s.push(data("trap '' HUP; (trap '' HUP TERM; sleep 300) & echo bg=$!\n"));
  const run = p.run(s);
  await until(() => /bg=\d+/.test(s.out), "the job started");
  const bg = Number(/bg=(\d+)/.exec(s.out)[1]);
  assert.ok(alive(bg));
  s.end(); // (the page closes the stream)
  await run;
  await until(() => !alive(bg), "the job that traps HUP and TERM is killed");
  for (const pid of pids) await until(() => !alive(pid), "the leader ends");
});

test("output goes at the stream's credit: with none, the backlog is bounded (dropped, said once); the command still finishes", { skip: !BUN && "no bun" }, async () => {
  const { p } = setup();
  const s = fakeStream();
  s.credit = 1;
  s.push(data("head -c 3000000 /dev/zero | tr '\\0' x; echo; echo END; exit 0\n"));
  const run = p.run(s);
  await new Promise((r) => setTimeout(r, 1500));
  const n = s.out.length;
  assert.ok(n < 200000, `held at the credit: ${n}`);
  s.give(Infinity);
  await run;
  assert.match(s.out, /END/);
  // (either way is bounded: the helper's fd 3 writes block it, so the PTY fills and the command waits, or, past
  //  HOLD_MAX of backlog, output is dropped and said once)
  assert.ok(/x{1000}/.test(s.out));
  assert.deepEqual(s.closes, [["done", "exited 0"]]);
});

test("no bun: refused in words", async () => {
  const { p } = setup({ bun: "relative/bun" });
  const s = fakeStream();
  const saved = process.env.PATH;
  process.env.PATH = "/nonexistent";
  try { await p.run(s); } finally { process.env.PATH = saved; }
  assert.deepEqual(s.closes, [["error", "no terminal: set terminal_bun in host.json (no bun on PATH)"]]);
});

test("at most 4 terminals per host session: a fifth is refused 'limit', another session isn't, and a closed one frees its place", { skip: !BUN && "no bun" }, async () => {
  assert.equal(PER_SESSION, 4);
  const sess = {}, other = {};
  const { provide } = setup({}, sess);
  const runs = [], streams = [];
  for (let i = 0; i < 4; i++) {
    const p = provide(sess);
    assert.equal(p.accept({}), true, `terminal ${i + 1}`);
    const s = fakeStream(); streams.push(s); runs.push(p.run(s, {}));
  }
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(provide(sess).accept({}), "limit", "the fifth");
  // (two opens that both passed accept: run checks again)
  const late = fakeStream();
  await provide(sess).run(late, {});
  assert.deepEqual(late.closes, [["error", "limit"]]);
  assert.equal(provide(other).accept({}), true, "another session has its own four");
  streams[0].push(data("exit 0\n"));
  await runs[0];
  assert.equal(provide(sess).accept({}), true, "a closed terminal frees its place");
  for (const s of streams.slice(1)) s.end();
  await Promise.all(runs);
});
