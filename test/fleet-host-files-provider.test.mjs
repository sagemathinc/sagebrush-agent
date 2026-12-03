// The files provider (lib/fleet/host/files-provider.mjs): the workspace verbs over a real directory, the path rules
// (no "..", no symlink anywhere on the path), the bounds, and the stream protocol with the agent's root.
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { filesAt, filesProvider, READ_MAX, WRITE_MAX, LIST_PAGE, segments } from "../lib/fleet/host/files-provider.mjs";

const skip = process.platform === "win32" ? "POSIX paths and symlinks" : false;
const tmp = (t) => { const d = fs.mkdtempSync(join(tmpdir(), "fleet-files-")); t.after(() => fs.rmSync(d, { recursive: true, force: true })); return d; };
const err = (f) => { try { f(); } catch (e) { return e.code; } return "no error"; };

test("paths: absolute, real names only; '.', '..', empty segments, NUL and over-long names are bad_form", { skip }, () => {
  assert.deepEqual(segments("/"), []);
  assert.deepEqual(segments("/a/b c/d.ipynb"), ["a", "b c", "d.ipynb"]);
  for (const p of ["", "a", "/a/../b", "/./a", "/a//b", "/a/", "/a\0b", `/${"x".repeat(256)}`, 7, null]) assert.equal(err(() => segments(p)), "bad_form", JSON.stringify(p));
});

test("write, stat, read, list, rename, remove: the verbs over a directory, with revisions and the trash", { skip }, (t) => {
  const root = tmp(t), call = filesAt(root, { now: () => 1000 });
  assert.equal(call("workspace.stat", { path: "/n.txt" }), null);
  const e1 = call("workspace.write", { path: "/n.txt", content: { text: "héllo" } });
  assert.deepEqual([e1.path, e1.kind, e1.size], ["/n.txt", "file", 6]);
  assert.equal(err(() => call("workspace.write", { path: "/n.txt", content: { text: "x" } })), "conflict", "no base: must not exist");
  assert.equal(err(() => call("workspace.write", { path: "/n.txt", content: { text: "x" }, base: "0-0" })), "conflict", "a stale base");
  const e2 = call("workspace.write", { path: "/n.txt", content: { base64: Buffer.from([0xff, 0]).toString("base64") }, base: e1.revision });
  assert.notEqual(e2.revision, e1.revision);
  assert.deepEqual(call("workspace.read", { path: "/n.txt" }).content, { base64: "/wA=" }, "not UTF-8: base64");
  call("workspace.write", { path: "/t.txt", content: { text: "abc" } });
  assert.deepEqual(call("workspace.read", { path: "/t.txt" }).content, { text: "abc" });
  assert.equal(call("workspace.mkdir", { path: "/d/e" }).kind, "folder");
  call("workspace.write", { path: "/d/e/f", content: { text: "1" } });
  assert.deepEqual(call("workspace.list", { folder: "/" }).entries.map((x) => x.path), ["/d", "/n.txt", "/t.txt"]);
  assert.deepEqual(call("workspace.list", { folder: "/", recursive: true }).entries.map((x) => x.path), ["/d", "/d/e", "/d/e/f", "/n.txt", "/t.txt"]);
  assert.equal(err(() => call("workspace.rename", { from: "/t.txt", to: "/n.txt" })), "exists");
  assert.equal(err(() => call("workspace.rename", { from: "/d", to: "/d/e/x" })), "bad_form", "into itself");
  assert.equal(call("workspace.rename", { from: "/t.txt", to: "/d/t.txt" }).path, "/d/t.txt");
  const r = call("workspace.remove", { path: "/d" });
  assert.match(r.trashed, /^\/\.Trash\/1000-[0-9a-f]{8}\/d$/);
  const slot = r.trashed.split("/")[2];
  assert.deepEqual(call("workspace.list", { folder: "/" }).entries.map((x) => x.path), ["/n.txt"], "the trash is not listed at the root");
  assert.deepEqual(call("workspace.list", { folder: "/.Trash" }).entries.map((x) => x.path), [`/.Trash/${slot}`], "only when listed itself");
  assert.ok(fs.existsSync(join(root, ".Trash", slot, "d", "e", "f")), "nothing of its contents removed");
  // (tests at 6a82aad: the same path removed twice in the same millisecond keeps both, each in its own folder)
  call("workspace.write", { path: "/twice.txt", content: { text: "first" } });
  const a = call("workspace.remove", { path: "/twice.txt" });
  call("workspace.write", { path: "/twice.txt", content: { text: "second" } });
  const b = call("workspace.remove", { path: "/twice.txt" });
  assert.notEqual(a.trashed, b.trashed);
  assert.deepEqual([a.trashed, b.trashed].map((x) => call("workspace.read", { path: x }).content), [{ text: "first" }, { text: "second" }], "both kept");
  assert.equal(err(() => call("workspace.bogus", {})), "bad_form");
  assert.equal(err(() => call("workspace.stat", { path: "/x", extra: 1 })), "bad_form", "closed params");
});

test("a symbolic link anywhere on a path is refused, never followed; one inside a listed folder is skipped", { skip }, (t) => {
  const root = tmp(t), outside = tmp(t), call = filesAt(root);
  fs.writeFileSync(join(outside, "secret"), "s");
  fs.symlinkSync(outside, join(root, "link"));
  fs.symlinkSync(join(outside, "secret"), join(root, "file-link"));
  for (const [verb, params] of [["workspace.read", { path: "/link/secret" }], ["workspace.read", { path: "/file-link" }], ["workspace.stat", { path: "/file-link" }],
    ["workspace.write", { path: "/link/new", content: { text: "x" } }], ["workspace.mkdir", { path: "/link/d" }], ["workspace.list", { folder: "/link" }],
    ["workspace.write", { path: "/file-link", content: { text: "x" }, base: "1-1" }]]) {
    assert.equal(err(() => call(verb, params)), "symlink", `${verb} ${JSON.stringify(params)}`);
  }
  assert.deepEqual(call("workspace.list", { folder: "/" }).entries, [], "links are not listed");
  assert.equal(fs.readFileSync(join(outside, "secret"), "utf8"), "s");
  assert.deepEqual(fs.readdirSync(outside), ["secret"], "nothing written outside");
});

test("bounds: a whole read or a write over its cap is too_large; ranged reads cover a big file; a long list pages", { skip }, (t) => {
  const root = tmp(t), call = filesAt(root);
  const big = Buffer.alloc(READ_MAX * 2 + 10, 7);
  fs.writeFileSync(join(root, "big"), big);
  const e = (() => { try { call("workspace.read", { path: "/big" }); } catch (x) { return x; } })();
  assert.deepEqual([e.code, e.detail.size], ["too_large", big.length]);
  let off = 0, parts = [];
  for (;;) { const r = call("workspace.read", { path: "/big", offset: off, length: READ_MAX }); parts.push(Buffer.from(r.content.base64, "base64")); off += READ_MAX; if (r.eof) break; }
  assert.ok(Buffer.concat(parts).equals(big), "three ranges, the whole file");
  assert.equal(err(() => call("workspace.read", { path: "/big", length: READ_MAX + 1 })), "bad_form");
  assert.equal(err(() => call("workspace.write", { path: "/w", content: { base64: Buffer.alloc(WRITE_MAX + 1).toString("base64") } })), "too_large");
  fs.mkdirSync(join(root, "many"));
  for (let i = 0; i < LIST_PAGE + 5; i++) fs.writeFileSync(join(root, "many", String(i).padStart(5, "0")), "");
  const p1 = call("workspace.list", { folder: "/many" });
  assert.equal(p1.entries.length, LIST_PAGE);
  const p2 = call("workspace.list", { folder: "/many", cursor: p1.cursor });
  assert.deepEqual([p2.entries.length, p2.cursor], [5, null]);
});

/** A fake stream: the requests given, the answers kept. */
function fakeStream(reqs) {
  const sent = [];
  let closed = null;
  return { sent, get closed() { return closed; },
    async *[Symbol.asyncIterator]() { for (const r of reqs) yield typeof r === "string" ? new TextEncoder().encode(r) : new TextEncoder().encode(JSON.stringify(r)); },
    async send(b) { sent.push(JSON.parse(new TextDecoder().decode(b))); }, close(reason, detail) { closed = { reason, detail }; } };
}

test("the stream: answers in order with the request's id; a malformed request is bad_form; host scope roots at the home, an agent at its workspace, a host-scope stream naming an agent at that agent's", { skip }, async (t) => {
  const home = tmp(t), ws = tmp(t);
  const o = { root: () => home, agentRoot: (a) => join(ws, a), agentExists: (a) => a === "agent1" };
  const p = filesProvider(o);
  const s1 = fakeStream([{ id: 1, verb: "workspace.write", params: { path: "/h.txt", content: { text: "home" } } }, "not json", { id: "x", verb: "workspace.stat", params: { path: "/h.txt" } }, { verb: "workspace.stat", params: { path: "/" } }]);
  await p({ scope: "host", record: {} }).run(s1, {});
  assert.deepEqual(s1.sent.map((m) => [m.id, m.ok, m.error ?? null]), [[1, true, null], [null, false, "bad_form"], ["x", true, null], [null, false, "bad_form"]]);
  assert.ok(fs.existsSync(join(home, "h.txt")));
  const s2 = fakeStream([{ id: 1, verb: "workspace.write", params: { path: "/a.txt", content: { text: "agent" } } }]);
  await p({ scope: "agent", record: { agent: "agent1" } }).run(s2, {});
  assert.ok(fs.existsSync(join(ws, "agent1", "a.txt")), "an agent's own workspace");
  const s3 = fakeStream([{ id: 1, verb: "workspace.stat", params: { path: "/a.txt" } }]);
  await p({ scope: "host", record: {} }).run(s3, { agent: "agent1" });
  assert.equal(s3.sent[0].result.path, "/a.txt", "the person, naming the agent, sees its workspace");
  const s4 = fakeStream([]);
  await p({ scope: "agent", record: { agent: "agent1" } }).run(s4, { agent: "agent2" });
  assert.deepEqual(s4.closed, { reason: "error", detail: "no such agent" }, "another agent's: refused");
});

test("a remote view only: a 1 GB file written on the host puts nothing on the stream until asked, and a whole read of it is refused too_large with no content", { skip }, async (t) => {
  const home = tmp(t);
  const fd = fs.openSync(join(home, "weights.bin"), "w");
  fs.ftruncateSync(fd, 2 ** 30); // (sparse: 1 GB without the disk)
  fs.closeSync(fd);
  const p = filesProvider({ root: () => home, agentRoot: () => home, agentExists: () => false });
  const idle = fakeStream([]);
  await p({ scope: "host", record: {} }).run(idle, {});
  assert.deepEqual(idle.sent, [], "no request, no bytes");
  const s = fakeStream([{ id: 1, verb: "workspace.list", params: { folder: "/" } }, { id: 2, verb: "workspace.read", params: { path: "/weights.bin" } }]);
  await p({ scope: "host", record: {} }).run(s, {});
  assert.equal(s.sent[0].result.entries[0].size, 2 ** 30, "listed by size only");
  assert.deepEqual([s.sent[1].ok, s.sent[1].error, s.sent[1].result], [false, "too_large", undefined]);
  assert.ok(JSON.stringify(s.sent).length < 4096, "nothing of the file's bytes");
});

test("user mode serves files: userDeps registers the provider", { skip }, async (t) => {
  const { userDeps } = await import("../lib/fleet/host/user-mode.mjs");
  const s = tmp(t);
  fs.chmodSync(s, 0o700);
  const d = await userDeps(s, { terminated: new Promise(() => {}), out: () => {} });
  assert.ok(d.hub.providers.has("files"));
});

test("SEC at 6a82aad (N1): a read of a FIFO or a device never waits and is refused not_a_file; the host goes on serving", { skip }, async (t) => {
  const { execFileSync, spawnSync } = await import("node:child_process");
  const home = tmp(t);
  execFileSync("mkfifo", [join(home, "pipe")]);
  // (in a child process: a blocking open would freeze this process's event loop, and no timer here could report it)
  const mod = new URL("../lib/fleet/host/files-provider.mjs", import.meta.url).href;
  const script = `
    const { filesProvider } = await import(${JSON.stringify(mod)});
    const home = ${JSON.stringify(home)};
    const sent = [];
    const reqs = [{ id: 1, verb: "workspace.read", params: { path: "/pipe" } }, { id: 2, verb: "workspace.read", params: { path: "/pipe", offset: 0, length: 10 } }, { id: 3, verb: "workspace.stat", params: { path: "/" } }];
    const st = { async *[Symbol.asyncIterator]() { for (const r of reqs) yield new TextEncoder().encode(JSON.stringify(r)); },
      async send(b) { sent.push(JSON.parse(new TextDecoder().decode(b))); }, close() {} };
    await filesProvider({ root: () => home, agentRoot: () => home, agentExists: () => false })({ scope: "host", record: {} }).run(st, {});
    process.stdout.write(JSON.stringify(sent.map((m) => [m.id, m.ok, m.error ?? null])));`;
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", script], { encoding: "utf8", timeout: 5000 });
  assert.equal(r.signal, null, "no wait on the FIFO (no writer): the read returned within 5 s");
  assert.deepEqual(JSON.parse(r.stdout), [[1, false, "not_a_file"], [2, false, "not_a_file"], [3, true, null]], r.stderr);
  // (a character device: /dev/null, read through a root at /dev)
  const d = filesProvider({ root: () => "/dev", agentRoot: () => "/dev", agentExists: () => false });
  const s2 = fakeStream([{ id: 1, verb: "workspace.read", params: { path: "/null" } }]);
  await d({ scope: "host", record: {} }).run(s2, {});
  assert.deepEqual([s2.sent[0].ok, s2.sent[0].error], [false, "not_a_file"]);
});
