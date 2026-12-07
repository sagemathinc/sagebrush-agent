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
import { terminalProvider, parseControl, loginShell, killSessionDefault, trustedSid, OUT_MAX, PER_SESSION } from "../lib/fleet/host/terminal-provider.mjs";
import { outputSender, HOLD_MAX } from "../lib/fleet/host/terminal-helper.mjs";
import { findOnPath } from "../lib/fleet/host/kernel-provider.mjs";

const BUN = findOnPath("bun");
const enc = new TextEncoder(), dec = new TextDecoder();
const data = (s) => new Uint8Array([0, ...enc.encode(s)]);
const ctrl = (o) => new Uint8Array([1, ...enc.encode(JSON.stringify(o))]);

function fakeStream() {
  const q = [], waiters = [];
  let done = false, closedRes;
  const s = {
    id: 9, out: "", ctrls: [], closes: [], sizes: [], closed: new Promise((r) => (closedRes = r)), credit: Infinity, held: [], inFlight: 0, maxInFlight: 0,
    push(m) { if (waiters.length) waiters.shift()({ value: m, done: false }); else q.push(m); },
    end() { done = true; closedRes(); while (waiters.length) waiters.shift()({ value: undefined, done: true }); },
    // (a send waits for credit, as the channel's does; maxInFlight counts sends not yet settled, which a provider that
    //  awaits each send keeps at 1)
    async send(bytes) {
      s.sizes.push(bytes.length);
      s.inFlight++; s.maxInFlight = Math.max(s.maxInFlight, s.inFlight);
      try { while (s.credit <= 0) await new Promise((r) => s.held.push(r)); } finally { s.inFlight--; }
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
const allPids = new Set(), allSids = new Set();
after(async () => {
  for (const sid of allSids) { try { process.kill(-sid, "SIGKILL"); } catch {} }
  for (const pid of allPids) { try { process.kill(-pid, "SIGKILL"); } catch {} }
  for (const pid of allPids) await until(() => { try { process.kill(-pid, 0); return false; } catch { return true; } }, `group ${pid} gone`);
});

function setup(extra = {}, session = {}) {
  const pids = new Set(), signals = [], logs = [], sids = [];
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
    // (the PTY session the helper reported: recorded, and signalled only if it still has a process)
    killSession: (sid, sig) => { sids.push([sid, sig]); allSids.add(sid); killSessionDefault(sid, sig); },
  });
  return { p: p(session), provide: p, pids, signals, logs, sids };
}
/** A promise settled within ms, else a failure (a hang fails the row instead of the file). */
const within = (p, what, ms = 20000) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`not within ${ms} ms: ${what}`)), ms).unref())]);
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
  await within(p.run(s), "the run");
  assert.match(s.out, /30 100/);
  assert.match(s.out, /hi-42/);
  assert.deepEqual(s.ctrls, [{ t: "exit", code: 3, signal: null }]);
  assert.deepEqual(s.closes, [["done", "exited 3"]]);
  assert.ok(s.sizes.every((n) => n <= OUT_MAX + 1), "every message at most 64 KiB plus the tag");
});

test("a bad tag, an oversize data message or a bad control closes error 'protocol', and the terminal ends", { skip: !BUN && "no bun" }, async () => {
  const padded = new Uint8Array([1, ...enc.encode('{"t":"resize","cols":80,"rows":24}' + " ".repeat(300))]); // (valid JSON, over CTRL_MAX)
  for (const bad of [new Uint8Array([7, 1, 2]), new Uint8Array(0), new Uint8Array(64 * 1024 + 2), ctrl({ t: "resize", cols: 0, rows: 1 }), ctrl({ t: "kill" }), padded]) {
    const { p, pids } = setup();
    const s = fakeStream();
    s.push(bad);
    await within(p.run(s), "the run");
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
  await within(run, "the run");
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
  await within(run, "the run");
  assert.match(s.out, /END/);
  // (either way is bounded: the helper's fd 3 writes block it, so the PTY fills and the command waits, or, past
  //  HOLD_MAX of backlog, output is dropped and said once)
  assert.ok(/x{1000}/.test(s.out));
  assert.equal(s.maxInFlight, 1, "each send awaited before the next (credit)");
  assert.deepEqual(s.closes, [["done", "exited 0"]]);
});

test("no bun: refused in words", async () => {
  const { p } = setup({ bun: "relative/bun" });
  const s = fakeStream();
  const saved = process.env.PATH;
  process.env.PATH = "/nonexistent";
  try { await within(p.run(s), "the run"); } finally { process.env.PATH = saved; }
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
  await within(provide(sess).run(late, {}), "the late open's refusal");
  assert.deepEqual(late.closes, [["error", "limit"]]);
  assert.equal(provide(other).accept({}), true, "another session has its own four");
  streams[0].push(data("exit 0\n"));
  await within(runs[0], "the first terminal's end");
  assert.equal(provide(sess).accept({}), true, "a closed terminal frees its place");
  for (const s of streams.slice(1)) s.end();
  await within(Promise.all(runs), "every terminal's end");
});

test("the helper's output past HOLD_MAX unsent is dropped, not held, and said once when the page catches up", () => {
  const writes = [];
  const chan = { writableLength: 0, destroyed: false, write: (b) => writes.push(Buffer.from(b)) };
  const send = outputSender(chan);
  send(Buffer.from("a"));
  chan.writableLength = HOLD_MAX + 1; // (the page stopped taking: fd 3 backed up)
  send(Buffer.from("b")); send(Buffer.from("c"));
  chan.writableLength = 0; // (caught up)
  send(Buffer.from("d")); send(Buffer.from("e"));
  const bodies = writes.map((w) => w.subarray(5).toString());
  assert.deepEqual(bodies, ["a", "\r\n[output dropped: the page fell behind]\r\n", "d", "e"]);
  // (a drop at the very end, with no output after it: said by last(), before the exit frame)
  const w2 = [];
  const chan2 = { writableLength: HOLD_MAX + 1, destroyed: false, write: (b) => w2.push(Buffer.from(b)) };
  const send2 = outputSender(chan2);
  send2(Buffer.from("x"));
  send2.last(); send2.last();
  assert.deepEqual(w2.map((w) => w.subarray(5).toString()), ["\r\n[output dropped: the page fell behind]\r\n"]);
});

test("input after the helper is gone (a slow page, the shell printed and exited): the exit still arrives, then done, and run ends", { skip: !BUN && "no bun" }, async () => {
  const { p, pids } = setup();
  const s = fakeStream();
  s.credit = 1;
  s.push(data("head -c 150000 /dev/zero | tr '\\0' z; exit 4\n"));
  const run = p.run(s);
  await new Promise((r) => setTimeout(r, 2000)); // (the helper has written everything and exited; the page took one message)
  for (let i = 0; i < 3; i++) { s.push(data("k")); s.push(ctrl({ t: "resize", cols: 90, rows: 30 })); }
  await new Promise((r) => setTimeout(r, 300));
  s.give(Infinity);
  await within(run, "the run");
  assert.ok((s.out.match(/z/g) ?? []).length >= 150000, "every byte of output (plus the command's echo)");
  assert.deepEqual(s.ctrls.at(-1), { t: "exit", code: 4, signal: null });
  assert.deepEqual(s.closes, [["done", "exited 4"]]);
  for (const pid of pids) await until(() => !alive(pid), "the leader ends");
});

test("a kernel_workdir that doesn't exist: the open fails in words, run ends, and no slot is held (a fifth open is still accepted)", { skip: !BUN && "no bun" }, async () => {
  const sess = {};
  const { provide } = setup({ workdir: "/nonexistent/sb-terminal-workdir" }, sess);
  for (let i = 0; i < 5; i++) {
    const p = provide(sess);
    assert.equal(p.accept({}), true, `open ${i + 1}`);
    const s = fakeStream();
    await within(p.run(s, {}), `open ${i + 1}'s end`);
    assert.deepEqual(s.closes, [["error", "the terminal could not start"]]);
  }
});

test("a terminal_bun or a shell that isn't an executable file: refused in words before anything starts", async () => {
  for (const [extra, want] of [[{ bun: "/nonexistent/bun" }, "no terminal: terminal_bun in host.json is not an executable file"],
    [{ cmd: ["/nonexistent/shell"] }, "no terminal: /nonexistent/shell is not an executable file"]]) {
    const { p, pids } = setup(extra);
    const s = fakeStream();
    await within(p.run(s), "the refusal");
    assert.deepEqual(s.closes, [["error", want]]);
    assert.equal(pids.size, 0, "nothing spawned");
  }
});

test("the helper killed before its own end (OOM, a crash): the run ends 'without an exit', and the provider ends the PTY session itself", { skip: !BUN && "no bun" }, async () => {
  const { p, pids, sids } = setup();
  const s = fakeStream();
  s.push(data("trap '' HUP TERM; (trap '' HUP TERM; sleep 300) & echo bg=$!\n"));
  const run = p.run(s);
  await until(() => /bg=\d+/.test(s.out), "the job started");
  const bg = Number(/bg=(\d+)/.exec(s.out)[1]);
  for (const pid of pids) process.kill(-pid, "SIGKILL"); // (the leader's group: bun and the leader, never the PTY session)
  await within(run, "the run");
  assert.deepEqual(s.closes, [["error", "the terminal ended without an exit"]]);
  await until(() => !alive(bg), "the PTY session's job, which traps HUP and TERM, is killed");
  assert.ok(sids.some(([, sig]) => sig === "SIGKILL"), "the session was signalled");
});

test("the PTY session id is trusted only when it is this terminal's: a session leader whose parent is in the leader's group", { skip: !BUN && "no bun" }, async () => {
  const { p, pids, sids } = setup();
  const s = fakeStream();
  s.push(data("echo sid=$(ps -o sid= -p $$ | tr -d ' ')\n"));
  const run = p.run(s);
  await until(() => /sid=\d+/.test(s.out), "the shell's session id");
  const sid = Number(/sid=(\d+)/.exec(s.out)[1]);
  const [pgid] = [...pids];
  assert.equal(trustedSid(sid, pgid), true, "the terminal's own session");
  assert.equal(trustedSid(process.pid, pgid), false, "a process outside the terminal");
  assert.equal(trustedSid(sid, process.pid), false, "another group's");
  assert.equal(trustedSid(1, pgid), false);
  s.push(data("exit 0\n"));
  await within(run, "the run");
  assert.ok(sids.every(([x]) => x === sid), "only that session was ever signalled");
});

// (a stand-in helper: node running `script` in the leader's place, with the provider's own stdio (fd 3 out, fd 4
//  status, fd 5 in) and group; bun isn't needed)
function standIn(script) {
  const pids = new Set(), signals = [];
  const p = terminalProvider({
    cmd: ["/bin/sh"],
    bun: process.execPath,
    log: () => {},
    spawn: (_cmd, _args, opts) => { const c = spawn(process.execPath, ["-e", script], opts); pids.add(c.pid); allPids.add(c.pid); return c; },
    killGroup: (pgid, sig) => { assert.ok(pids.has(pgid)); signals.push(sig); try { process.kill(-pgid, sig); } catch {} },
    killSession: () => {},
  });
  return { p: p({}), pids, signals };
}

test("the helper's output ends inside a frame (EOF after 3 of 8 payload bytes): closed error 'without an exit', and run ends", async () => {
  const { p } = standIn("require('fs').writeSync(3, Buffer.from([0, 0, 0, 0, 8, 97, 98, 99]))");
  const s = fakeStream();
  await within(p.run(s), "run's end");
  assert.deepEqual(s.closes, [["error", "the terminal ended without an exit"]]);
  assert.equal(s.out, "");
});

test("the page cancels while an input write waits on a full fd 5 (the helper reads nothing): the group gets SIGTERM, and run ends", async () => {
  const { p, pids, signals } = standIn("setInterval(() => {}, 1e6)");
  const s = fakeStream();
  const ran = p.run(s);
  for (let i = 0; i < 8; i++) s.push(new Uint8Array([0, ...new Uint8Array(65536).fill(120)])); // 512 KiB: far past a pipe
  await new Promise((r) => setTimeout(r, 300));
  s.end(); // (the page's cancel: the stream's closed settles and its messages end)
  await within(ran, "run's end after the cancel", 10000);
  assert.ok(signals.includes("SIGTERM"), `signals: ${signals}`);
  for (const pid of pids) assert.equal(alive(pid), false, "the stand-in helper is gone");
});

test("host.json's terminals_max: the provider's cap in force (else PER_SESSION); with 1, a second open is refused 'limit'", { skip: !BUN && "no bun" }, async () => {
  assert.equal(terminalProvider({}).perSession, PER_SESSION);
  assert.equal(terminalProvider({ perSession: 9 }).perSession, 9);
  const sess = {};
  const { provide } = setup({ perSession: 1 }, sess);
  const p = provide(sess);
  assert.equal(p.accept({}), true);
  const s = fakeStream(); const run = p.run(s, {});
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(provide(sess).accept({}), "limit", "the second");
  s.end();
  await within(run, "the first's end");
});
