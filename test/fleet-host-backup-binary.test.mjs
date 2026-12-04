// Host backup r3.3 §1, §6: the client of the backup binary, against fake binaries (small executable scripts): closed
// requests only, an empty environment, exactly one JSON result agreeing with the exit status, bounded output, a
// deadline, and the whole process group killed when the call settles.
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { FleetError } from "../lib/fleet/index.mjs";
import { CODES, checkRequest, parseResult, runBackupOp, stderrAudit, stderrSplitter } from "../lib/fleet/host/backup-binary.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const refused = (fn, code) => assert.throws(fn, (e) => e instanceof FleetError && e.code === code, code);
const SNAP = "a".repeat(64);

/**
 * Whether a process is gone, waiting up to `ms`: no such process, or a zombie (state Z in /proc/<pid>/stat: killed,
 * only not yet reaped by init, which can take a while on a loaded host).
 */
async function gone(pid, ms = 5000) {
  const t0 = Date.now();
  for (;;) {
    try { process.kill(pid, 0); } catch (e) { if (e.code === "ESRCH") return true; }
    try { if (/^\d+ \(.*\) Z /.test(readFileSync(`/proc/${pid}/stat`, "utf8"))) return true; } catch { return true; }
    if (Date.now() - t0 > ms) return false;
    await new Promise((r) => setTimeout(r, 50));
  }
}

/** A fake binary: `body` is the JavaScript it runs; it sees the request on stdin. Returns { ctx, dir }. */
function fake(body) {
  const dir = tmpDir("sb-bbin-");
  const bin = join(dir, "sagebrush-agent-backup");
  writeFileSync(bin, `#!${process.execPath}\nconst fs = require("node:fs");\nconst dir = ${JSON.stringify(dir)};\nconst input = fs.readFileSync(0, "utf8");\n${body}\n`);
  chmodSync(bin, 0o755);
  return { dir, ctx: { bin, state: join(dir, "state"), secrets: join(dir, "secrets"), cache: join(dir, "cache") } };
}

test("a success: the request arrives on stdin exactly, argv names the three directories, the environment is empty", async () => {
  const { dir, ctx } = fake(`fs.writeFileSync(dir + "/seen.json", JSON.stringify({ input, argv: process.argv.slice(2), env: process.env }));
process.stdout.write(JSON.stringify({ ok: true, snapshots: [] }) + "\\n");`);
  const r = await runBackupOp({ op: "snapshots" }, ctx, { ms: 10000 });
  assert.deepEqual(r, { ok: true, value: { snapshots: [] }, stderr: "" });
  const seen = JSON.parse(readFileSync(join(dir, "seen.json"), "utf8"));
  assert.equal(seen.input, JSON.stringify({ op: "snapshots" }));
  assert.deepEqual(seen.argv, ["--state", ctx.state, "--secrets", ctx.secrets, "--cache", ctx.cache, "--parent-pid", String(process.pid)]);
  assert.deepEqual(Object.keys(seen.env).filter((k) => !k.startsWith("NODE_") && k !== "PWD" && k !== "SHLVL" && k !== "_"), []);
});

test("the binary's own error, with a code it can give, is kept; quota and full-disk codes come through as themselves", async () => {
  for (const code of ["quota_exceeded", "no_space", "repository_missing"]) {
    const { ctx } = fake(`process.stdout.write(JSON.stringify({ ok: false, error: { code: ${JSON.stringify(code)}, message: "m" } }) + "\\n"); process.exitCode = 1;`);
    assert.deepEqual(await runBackupOp({ op: "prune" }, ctx, { ms: 10000 }), { ok: false, code, message: "m", stderr: "" });
  }
});

test("anything but one closed JSON result agreeing with the exit status is bad_result", async () => {
  const cases = {
    "two lines": `process.stdout.write('{"ok":true}\\n{"ok":true}\\n');`,
    "garbage": `process.stdout.write("hello\\n");`,
    "nothing": ``,
    "ok with exit 1": `process.stdout.write('{"ok":true}\\n'); process.exitCode = 1;`,
    "error with exit 0": `process.stdout.write('{"ok":false,"error":{"code":"usage","message":"m"}}\\n');`,
    "an unknown code": `process.stdout.write('{"ok":false,"error":{"code":"made_up","message":"m"}}\\n'); process.exitCode = 1;`,
    "an extra field in the error": `process.stdout.write('{"ok":false,"error":{"code":"usage","message":"m","x":1}}\\n'); process.exitCode = 1;`,
    "an array": `process.stdout.write('[1]\\n');`,
    "a crash by signal": `process.kill(process.pid, "SIGSEGV");`,
  };
  for (const [name, body] of Object.entries(cases)) {
    const { ctx } = fake(body);
    const r = await runBackupOp({ op: "snapshots" }, ctx, { ms: 10000 });
    assert.equal(r.ok, false, name); assert.equal(r.code, "bad_result", name);
  }
});

test("stdout past its limit is bad_result and the binary is killed; stderr keeps only its first 64 KiB", async () => {
  {
    const { ctx } = fake(`process.stdout.write("x".repeat(5000)); setTimeout(() => {}, 60000);`);
    const t0 = Date.now();
    const r = await runBackupOp({ op: "snapshots" }, ctx, { ms: 30000, outMax: 1000 });
    assert.equal(r.code, "bad_result"); assert.ok(Date.now() - t0 < 10000, "killed, not waited out");
  }
  {
    const { ctx } = fake(`process.stderr.write("e".repeat(200000)); process.stdout.write('{"ok":true,"snapshots":[]}\\n');`);
    const r = await runBackupOp({ op: "snapshots" }, ctx, { ms: 10000 });
    assert.equal(r.ok, true); assert.equal(r.stderr.length, 64 * 1024);
  }
});

test("a deadline kills the whole process group, a grandchild included", async () => {
  const { dir, ctx } = fake(`const { spawn } = require("node:child_process");
const g = spawn(process.execPath, ["-e", "setInterval(() => require('fs').writeFileSync(" + JSON.stringify(dir + "/alive") + ", String(Date.now())), 50)"], { stdio: "ignore" });
fs.writeFileSync(dir + "/gpid", String(g.pid));
setTimeout(() => {}, 60000);`);
  const r = await runBackupOp({ op: "snapshots" }, ctx, { ms: 600 });
  assert.equal(r.code, "timed_out");
  const gpid = Number(readFileSync(join(dir, "gpid"), "utf8"));
  const dead = await gone(gpid);
  if (!dead) { try { process.kill(gpid, "SIGKILL"); } catch {} }
  assert.ok(dead, "the grandchild is gone (or a zombie awaiting its reaper)");
});

test("a normal settlement kills the group too: a descendant left behind by a binary that succeeded or failed cleanly is gone", async () => {
  for (const [name, result, exit] of [["success", '{"ok":true,"forgotten":1}', 0], ["closed error", '{"ok":false,"error":{"code":"forget_failed","message":"m"}}', 1]]) {
    const { dir, ctx } = fake(`const { spawn } = require("node:child_process");
const g = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
fs.writeFileSync(dir + "/gpid", String(g.pid));
process.stdout.write(${JSON.stringify(result + "\n")});
process.exitCode = ${exit};
setImmediate(() => process.exit(${exit}));`);
    const r = await runBackupOp({ op: "forget", snapshots: [SNAP] }, ctx, { ms: 10000 });
    assert.equal(r.ok, exit === 0, name);
    if (exit !== 0) assert.equal(r.code, "forget_failed", name);
    const gpid = Number(readFileSync(join(dir, "gpid"), "utf8"));
    const dead = await gone(gpid);
    if (!dead) { try { process.kill(gpid, "SIGKILL"); } catch {} }
    assert.ok(dead, `${name}: the descendant is killed when the call settles (gone, or a zombie awaiting its reaper)`);
  }
});

test("an abort kills it; an abort before the start never spawns", async () => {
  const { dir, ctx } = fake(`fs.writeFileSync(dir + "/ran", "1"); setTimeout(() => {}, 60000);`);
  const ac = new AbortController();
  const p = runBackupOp({ op: "snapshots" }, ctx, { ms: 30000, signal: ac.signal });
  setTimeout(() => ac.abort(), 300);
  assert.equal((await p).code, "aborted");
  const pre = fake(`fs.writeFileSync(dir + "/ran", "1");`);
  const ac2 = new AbortController(); ac2.abort();
  assert.equal((await runBackupOp({ op: "snapshots" }, pre.ctx, { ms: 30000, signal: ac2.signal })).code, "aborted");
  assert.equal(existsSync(join(pre.dir, "ran")), false);
});

test("a binary that can't be started is spawn_failed", async () => {
  const { ctx } = fake(``);
  const r = await runBackupOp({ op: "snapshots" }, { ...ctx, bin: "/nonexistent/sagebrush-agent-backup" }, { ms: 5000 });
  assert.equal(r.code, "spawn_failed");
});

test("closed requests: each op's exact fields; restore is never one; refused before any process starts", () => {
  const ok = [
    { op: "init" }, { op: "snapshots" }, { op: "prune" },
    { op: "backup", sources: ["/srv/sagebrush/agents/x/home"], host: "h1" },
    { op: "backup", sources: ["/a"], host: "h1", tags: ["sb-state=warm", "sb-run=r1"], parent: SNAP, excludes: ["*.tmp"] },
    { op: "backup", sources: ["/a"], host: "h1", parent: null },
    { op: "backup", sources: ["/a"], host: "h1", uploads: 1, deadline_ms: 1 },
    { op: "backup", sources: ["/a"], host: "h1", uploads: 32, deadline_ms: 7 * 24 * 3600 * 1000 },
    { op: "backup", sources: ["/a"], host: "h1", inflight_mib: 64 }, { op: "backup", sources: ["/a"], host: "h1", inflight_mib: 1024 },
    { op: "readback", snapshot: SNAP }, { op: "check-data", part: 3, of: 30 },
    { op: "dump", snapshot: SNAP, path: "manifest.json" }, { op: "forget", snapshots: [SNAP] },
    { op: "add-key", password_file: "/run/sagebrush/pw" },
  ];
  for (const r of ok) assert.equal(checkRequest(r), r, JSON.stringify(r));
  const bad = [
    null, [], {}, { op: "restore", snapshot: SNAP, dest: "/d" }, { op: "auto-init" }, { op: "init", force: true },
    { op: "backup", sources: [], host: "h" }, { op: "backup", sources: ["rel"], host: "h" }, { op: "backup", sources: ["/a/../b"], host: "h" },
    { op: "backup", sources: ["/a"], host: "" }, { op: "backup", sources: ["/a"], host: "h", tags: ["a,b=c"] },
    { op: "backup", sources: ["/a"], host: "h", parent: "abc" }, { op: "backup", sources: ["/a"], host: "h", ignore_ctime: true },
    { op: "backup", sources: ["/a"], host: "h", uploads: 0 }, { op: "backup", sources: ["/a"], host: "h", uploads: 33 }, { op: "backup", sources: ["/a"], host: "h", uploads: 2.5 },
    { op: "backup", sources: ["/a"], host: "h", inflight_mib: 63 }, { op: "backup", sources: ["/a"], host: "h", inflight_mib: 1025 },
    { op: "backup", sources: ["/a"], host: "h", deadline_ms: 0 }, { op: "backup", sources: ["/a"], host: "h", deadline_ms: 7 * 24 * 3600 * 1000 + 1 },
    { op: "readback", snapshot: "ABC" }, { op: "check-data", part: 0, of: 30 }, { op: "check-data", part: 31, of: 30 },
    { op: "dump", snapshot: SNAP, path: "/abs" }, { op: "dump", snapshot: SNAP, path: "a/../b" },
    { op: "forget", snapshots: [] }, { op: "forget", snapshots: [SNAP, SNAP] }, { op: "prune", instant: true },
    { op: "add-key", password_file: "rel" },
  ];
  for (const r of bad) refused(() => checkRequest(r), "bad_form");
  refused(() => runBackupOp({ op: "restore", snapshot: SNAP, dest: "/d" }, { bin: "/b", state: "/s", secrets: "/x", cache: "/c" }, { ms: 1 }), "bad_form");
  refused(() => runBackupOp({ op: "init" }, { bin: "rel", state: "/s", secrets: "/x", cache: "/c" }, { ms: 1 }), "bad_form");
  refused(() => runBackupOp({ op: "init" }, { bin: "/b", state: "/s", secrets: "/x", cache: "/c" }, {}), "bad_form");
});

test("parseResult on its own: closed errors only, and the codes list matches the binary's", () => {
  assert.deepEqual(parseResult('{"ok":true,"forgotten":2}\n', 0, null, "", "forget"), { ok: true, value: { forgotten: 2 }, stderr: "" });
  assert.equal(parseResult('{"ok":false,"error":{"code":"usage","message":"m"},"extra":1}\n', 1, null, "", "forget").code, "bad_result");
  assert.ok(CODES.includes("quota_exceeded") && CODES.includes("no_space") && CODES.includes("capability_refused"));
});

test("success is each op's exact shape, bound to the op asked: extra fields, an error beside ok, another op's shape are bad_result", () => {
  const snap = { id: SNAP, time: "2026-11-24T03:00:00Z", tree: "b".repeat(64), host: "h1", paths: ["/a"], tags: ["sb-state=good"], summary: null };
  const ok = (op, v) => parseResult(JSON.stringify({ ok: true, ...v }) + "\n", 0, null, "", op);
  assert.equal(ok("backup", { snapshot: snap, cache_full: false, uploaded_bytes: 7, uploads_peak: 3 }).ok, true);
  assert.equal(ok("readback", { snapshot: snap, findings: 0 }).ok, true);
  assert.equal(ok("snapshots", { snapshots: [snap, { ...snap, summary: { files_new: 1, files_changed: 0, files_unmodified: 2, total_files_processed: 3, total_bytes_processed: 10, data_added_packed: 5 } }] }).ok, true);
  for (const [op, v] of [
    ["forget", { forgotten: 1, error: { code: "usage", message: "m" } }],
    ["forget", { forgotten: 1, unexpected: true }],
    ["snapshots", { forgotten: 1 }],
    ["forget", { snapshots: [] }],
    ["backup", { snapshot: { ...snap, id: "short" }, cache_full: false, uploaded_bytes: 0, uploads_peak: 0 }],
    ["backup", { snapshot: { ...snap, extra: 1 }, cache_full: false, uploaded_bytes: 0, uploads_peak: 0 }],
    // (the parallel uploader's counters: both there, whole and in range)
    ["backup", { snapshot: snap, cache_full: false }],
    ["backup", { snapshot: snap, cache_full: false, uploaded_bytes: -1, uploads_peak: 0 }],
    ["backup", { snapshot: snap, cache_full: false, uploaded_bytes: 0.5, uploads_peak: 0 }],
    ["backup", { snapshot: snap, cache_full: false, uploaded_bytes: 0, uploads_peak: 33 }],
    ["backup", { snapshot: snap }],
    ["readback", { snapshot: snap, findings: -1 }],
    ["snapshots", { snapshots: [{ ...snap, summary: { files_new: 1 } }] }],
    ["init", { initialized: false }],
    ["prune", { stats: 5 }],
    ["restore", { snapshot: SNAP, skipped_special: 0 }],
  ]) assert.equal(ok(op, v).code, "bad_result", `${op} ${JSON.stringify(v).slice(0, 60)}`);
});

test("requests match the binary's own rules: host 1-64 of [A-Za-z0-9-], tags 1-128 with '=', at most 64 KiB serialized", () => {
  const b = (x) => ({ op: "backup", sources: ["/a"], host: "h1", ...x });
  for (const host of [" ".repeat(200), "", "a".repeat(65), "h_1", "h.1", "h 1"]) refused(() => checkRequest(b({ host })), "bad_form");
  checkRequest(b({ host: "a".repeat(64) })); checkRequest(b({ host: "Host-1" }));
  for (const tag of ["noequals", "a=b,c", "a b=c", "=" + "x".repeat(128), "a=b/c"]) refused(() => checkRequest(b({ tags: [tag] })), "bad_form");
  checkRequest(b({ tags: ["a=b=c", "sb-run=20261124T030000Z-abcdefgh", "x".repeat(126) + "=y"] }));
  refused(() => checkRequest({ op: "check-data", part: 1, of: 2 ** 33 }), "bad_form");
  const big = b({ excludes: Array.from({ length: 300 }, (_, i) => "x".repeat(250) + i) });
  refused(() => checkRequest(big), "bad_form"); // 300 globs is over 256 anyway; and the serialized size:
  const near = { op: "forget", snapshots: Array.from({ length: 1100 }, (_, i) => i.toString(16).padStart(64, "0")) };
  assert.ok(JSON.stringify(near).length > 64 * 1024);
  refused(() => checkRequest(near), "bad_form");
});

/** With SB_TEST_BACKUP_BIN set to a built binary, the real one answers through this client with a closed error. */
test("the real binary (when SB_TEST_BACKUP_BIN is set): a closed error through the client", { skip: !process.env.SB_TEST_BACKUP_BIN && "SB_TEST_BACKUP_BIN is not set" }, async () => {
  const dir = tmpDir("sb-bbin-real-");
  const ctx = { bin: process.env.SB_TEST_BACKUP_BIN, state: join(dir, "state"), secrets: join(dir, "secrets"), cache: join(dir, "cache") };
  const r = await runBackupOp({ op: "snapshots" }, ctx, { ms: 30000 });
  assert.equal(r.ok, false); assert.ok(CODES.includes(r.code), r.code);
});

test("usage: the request's and the result's closed shapes", () => {
  const S = "a".repeat(64);
  checkRequest({ op: "usage", snapshot: S });
  checkRequest({ op: "usage", snapshot: S, path: "srv/sagebrush/agents/x/home" });
  for (const r of [{ op: "usage" }, { op: "usage", snapshot: "latest" }, { op: "usage", snapshot: S, path: "/abs" }, { op: "usage", snapshot: S, path: "a/../b" },
    { op: "usage", snapshot: S, path: "" }, { op: "usage", snapshot: S, exact: true }]) refused(() => checkRequest(r), "bad_form");
  const ok = (v) => parseResult(JSON.stringify({ ok: true, ...v }) + "\n", 0, null, "", "usage");
  const good = { snapshot: S, entries: 306, inodes: 305, blocks_upper: 262_903, peak_inodes: 308, peak_blocks_upper: 262_920, block_size: 4096 };
  assert.deepEqual(ok(good), { ok: true, value: good, stderr: "" });
  for (const bad of [{ ...good, inodes: 307 }, { ...good, peak_inodes: 304 }, { ...good, peak_blocks_upper: 262_902 }, { ...good, block_size: 1024 }, { ...good, entries: -1 }, { ...good, blocks_upper: 1.5 }, { ...good, extra: 1 }, { ...good, snapshot: "x" }]) {
    assert.equal(ok(bad).code, "bad_result", JSON.stringify(bad));
  }
  assert.ok(CODES.includes("usage_failed"));
});

test("the console command's signals (init/run d3 §5.2): the first aborts the call in flight and kills its group; a second is ignored; later calls answer aborted unstarted", async () => {
  const { EventEmitter } = await import("node:events");
  const { installCommandSignals } = await import("../lib/fleet/host/backup-binary.mjs");
  const { mkdtempSync, writeFileSync, chmodSync, readFileSync, existsSync } = await import("node:fs");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const d = tmpDir("sb-sig-");
  const bin = join(d, "bin");
  // A binary that records its pid, then a grandchild in its own group (as the real one may fork), and waits.
  writeFileSync(bin, `#!/bin/sh\necho $$ > ${d}/pid\nsleep 60 &\necho $! > ${d}/child\nwait\n`);
  chmodSync(bin, 0o755);
  const ctx = { bin, state: d, secrets: d, cache: d };
  const proc = new EventEmitter();
  const controller = new AbortController();
  const remove = installCommandSignals(controller, proc);
  try {
    assert.equal(proc.listenerCount("SIGTERM"), 1, "installed before any spawn");
    const p = runBackupOp({ op: "snapshots" }, ctx, { ms: 30_000 });
    const until = Date.now() + 5000;
    while (!existsSync(join(d, "child")) && Date.now() < until) await new Promise((r) => { setTimeout(r, 20); });
    const pids = ["pid", "child"].map((f) => Number(readFileSync(join(d, f), "utf8")));
    proc.emit("SIGINT");
    proc.emit("SIGTERM"); // (a second signal: ignored, no exit)
    const r = await p;
    assert.deepEqual([r.ok, r.code], [false, "aborted"]);
    // Gone or a zombie (a killed grandchild waits for init to reap it), within a short bound.
    const exited = (pid) => { try { return /\) [ZX] /.test(readFileSync(`/proc/${pid}/stat`, "utf8")); } catch { return true; } };
    for (const pid of pids) {
      const t0 = Date.now();
      while (!exited(pid) && Date.now() - t0 < 3000) await new Promise((r) => { setTimeout(r, 20); });
      assert.equal(exited(pid), true, `pid ${pid} gone with its group`);
    }
    // Every later call answers aborted without starting a process.
    const later = await runBackupOp({ op: "snapshots" }, { ...ctx, bin: join(d, "never-run") }, { ms: 30_000 });
    assert.deepEqual([later.ok, later.code], [false, "aborted"]);
  } finally { remove(); }
  assert.equal(proc.listenerCount("SIGTERM"), 0);
});

test("a backup's progress: the binary's progress lines go to onProgress, each value larger than the one before, and never into the result's stderr; other stderr text is kept, a last line without its newline included", async () => {
  // (the lines come in pieces, one split mid-line, with a lower value and a malformed one among them)
  const { ctx } = fake(`const w = (s) => fs.writeSync(2, s);
w('[WARN] one\\n{"v":1,"progress":{"done_bytes":0}}\\n{"v":1,"progress":{"done_by');
setTimeout(() => {
  w('tes":1048576}}\\n{"v":1,"progress":{"done_bytes":500}}\\n{"v":1,"progress":{"done_bytes":-1}}\\n{"v":1,"progress":{"done_bytes":2097152}}\\n');
  w('[WARN] two\\nlast words');
  process.stdout.write(JSON.stringify({ ok: true, snapshots: [] }) + "\\n");
}, 50);`);
  const seen = [];
  const r = await runBackupOp({ op: "snapshots" }, ctx, { ms: 10000, onProgress: (n) => seen.push(n) });
  assert.equal(r.ok, true);
  assert.deepEqual(seen, [0, 1048576, 2097152], "each larger than the last; the lower and the malformed ones aren't progress");
  assert.equal(r.stderr, '[WARN] one\n{"v":1,"progress":{"done_bytes":-1}}\n[WARN] two\nlast words', "the audit's text without the progress lines");
});

test("stderrSplitter: an over-long partial line is passed on as text, never held or read as progress; a progress line padded or with a field more is text", () => {
  const seen = [];
  const t = stderrSplitter((n) => seen.push(n));
  const long = Buffer.alloc(5000, 0x61);
  assert.equal(t(long).length, 5000, "an over-long partial line: passed on");
  assert.equal(t(Buffer.from(' {"v":1,"progress":{"done_bytes":1}}\n{"v":1,"progress":{"done_bytes":2,"x":1}}\n')).toString(), ' {"v":1,"progress":{"done_bytes":1}}\n{"v":1,"progress":{"done_bytes":2,"x":1}}\n');
  assert.deepEqual(seen, []);
  assert.equal(t(Buffer.from('{"v":1,"progress":{"done_bytes":7}}\n')).length, 0);
  assert.deepEqual(seen, [7]);
});

test("stderrSplitter (Codex at 14e7e88): the tail of an over-long line is text even when it looks like progress; progress values up to 20 digits are never audit text", () => {
  const seen = [];
  const t = stderrSplitter((n) => seen.push(n));
  const head = t(Buffer.alloc(4097, 0x61));
  const tail = t(Buffer.from('{"v":1,"progress":{"done_bytes":7}}\n'));
  assert.deepEqual(seen, [], "the rest of a line that began as text is text");
  assert.equal(head.length + tail.length, 4097 + 36, "every byte kept for the audit");
  const after = t(Buffer.from('{"v":1,"progress":{"done_bytes":8}}\n'));
  assert.deepEqual([seen, after.length], [[8], 0], "the next whole line is progress again");
  const u = stderrSplitter((n) => seen.push(n));
  const big = u(Buffer.from('{"v":1,"progress":{"done_bytes":9999999999999999}}\n{"v":1,"progress":{"done_bytes":10000000000000000}}\n{"v":1,"progress":{"done_bytes":18446744073709551615}}\n'));
  assert.equal(big.length, 0, "no progress line (any u64) reaches the audit text");
  const over = u(Buffer.from('{"v":1,"progress":{"done_bytes":18446744073709551616}}\n'));
  assert.equal(over.toString(), '{"v":1,"progress":{"done_bytes":18446744073709551616}}\n', "a value beyond u64::MAX is not the engine's: kept as text");
  assert.deepEqual(seen, [8], "values beyond a safe integer are dropped, not reported");
});

test("stderrAudit (Codex at 06d4436): a chunk that was all progress keeps no entry; text after it, and the 64 KiB cap, as before", () => {
  let calls = 0;
  const a = stderrAudit(() => { calls++; });
  for (let i = 1; i <= 3000; i++) a.add(Buffer.from(`{"v":1,"progress":{"done_bytes":${i}}}\n`));
  assert.equal(a.parts(), 0, "3000 progress chunks: nothing held");
  a.add(Buffer.from("warning: a diagnostic\n"));
  assert.deepEqual([calls, a.parts(), a.text()], [3000, 1, "warning: a diagnostic\n"]);
  const c = stderrAudit(undefined, 10);
  c.add(Buffer.from("0123456789abc\n"));
  c.add(Buffer.from("more\n"));
  assert.deepEqual([c.text(), c.parts()], ["0123456789", 1], "past the cap: dropped, not held");
});

test("restore: refused unless the caller allows it (only a user-mode host's start does); then checked as the binary checks it", () => {
  const ok = { op: "restore", snapshot: "a".repeat(64), dest: "/h/.r/home", digests: "/h/.r/digests.json" };
  assert.throws(() => checkRequest(ok), /unknown op/, "the supervisor's callers never send a restore");
  assert.equal(checkRequest(ok, { allowRestore: true }), ok);
  for (const bad of [{ ...ok, digests: "/elsewhere/digests.json" }, { ...ok, digests: "/h/.r/home/digests.json" }, { ...ok, dest: "rel/home" },
    { ...ok, snapshot: "latest" }, { ...ok, extra: 1 }, { ...ok, path: "../up" }]) {
    assert.throws(() => checkRequest(bad, { allowRestore: true }), /not a valid restore request/, JSON.stringify(bad));
  }
  assert.equal(parseResult(JSON.stringify({ ok: true, snapshot: "b".repeat(64), skipped_special: 2, digests_sha256: "c".repeat(64) }), 0, null, "", "restore").ok, true);
  assert.equal(parseResult(JSON.stringify({ ok: true, snapshot: "b".repeat(64), skipped_special: 2 }), 0, null, "", "restore").ok, false);
});

test("restore requests match the binary's own parser: the snapshot a string (an array that stringifies to one is refused), a path absent, null or relative", () => {
  const ok = { op: "restore", snapshot: "a".repeat(64), dest: "/h/.r/home", digests: "/h/.r/digests.json" };
  assert.throws(() => checkRequest({ ...ok, snapshot: ["a".repeat(64)] }, { allowRestore: true }), /not a valid restore request/);
  assert.equal(checkRequest({ ...ok, path: null }, { allowRestore: true }).path, null);
  assert.equal(checkRequest({ ...ok, path: "home/s" }, { allowRestore: true }).path, "home/s");
});
