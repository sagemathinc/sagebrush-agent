// test/tmp-dirs.mjs and scripts/tmp-guard.mjs: a test process's directories are gone when it exits, a read-only one
// included, and SB_KEEP_TMP keeps them; the guard names the new sb-* entries by prefix and passes when there are none.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { leaks, prefixOf } from "../scripts/tmp-guard.mjs";

// (a file: URL, not a path: on Windows an absolute path in an import is read as a URL scheme, "d:")
const helper = new URL("./tmp-dirs.mjs", import.meta.url).href;
// (each child's mode set explicitly: an SB_KEEP_TMP=1 in the runner's own environment isn't inherited)
const envWith = (over = {}) => {
  const env = { ...process.env, ...over };
  if (!over.SB_KEEP_TMP) delete env.SB_KEEP_TMP;
  delete env.NODE_TEST_CONTEXT; // (a node --test started from a test runs as a runner of its own, not as this run's worker)
  return env;
};
const child = (env = {}) => {
  const src = `import { tmpDir } from ${JSON.stringify(helper)}; import { mkdirSync, writeFileSync, chmodSync } from "node:fs"; import { join } from "node:path";
const a = tmpDir("sb-tmpdirs-a-"), b = tmpDir("sb-tmpdirs-b-");
mkdirSync(join(b, "ro")); writeFileSync(join(b, "ro", "f"), "x"); if (process.platform !== "win32") chmodSync(join(b, "ro"), 0o500);
console.log(JSON.stringify([a, b]));`;
  const r = spawnSync(process.execPath, ["--input-type=module", "-e", src], { encoding: "utf8", env: envWith(env) });
  assert.equal(r.status, 0, r.stderr);
  return JSON.parse(r.stdout);
};

test("a test process's temporary directories are removed when it exits, a read-only subdirectory included", () => {
  const dirs = child();
  for (const d of dirs) assert.equal(existsSync(d), false, d);
});

test("a test process stopped by SIGTERM (the runner's timeout) removes them too, and still dies of the signal", { skip: process.platform === "win32" }, async () => {
  const { spawn } = await import("node:child_process");
  const src = `import { tmpDir } from ${JSON.stringify(helper)}; console.log(JSON.stringify(tmpDir("sb-tmpdirs-sig-"))); setInterval(() => {}, 1000);`;
  // (this test's own child, by its pid: no other process is signalled)
  const p = spawn(process.execPath, ["--input-type=module", "-e", src], { stdio: ["ignore", "pipe", "inherit"], env: envWith() });
  const dir = await new Promise((res) => p.stdout.once("data", (d) => res(JSON.parse(String(d)))));
  assert.equal(existsSync(dir), true);
  const ended = new Promise((res) => p.once("exit", (code, signal) => res({ code, signal })));
  p.kill("SIGTERM");
  assert.deepEqual(await ended, { code: null, signal: "SIGTERM" });
  assert.equal(existsSync(dir), false, dir);
});

test("SB_KEEP_TMP keeps them", async () => {
  const dirs = child({ SB_KEEP_TMP: "1" });
  for (const d of dirs) assert.equal(existsSync(d), true, d);
  const { rmSync, chmodSync } = await import("node:fs");
  const { join } = await import("node:path");
  try { chmodSync(join(dirs[1], "ro"), 0o700); } catch {}
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

test("the guard, stopped by SIGTERM, passes it to the test command and waits: its directories are gone before the guard ends", { skip: process.platform === "win32" }, async () => {
  const { spawn } = await import("node:child_process");
  const guard = fileURLToPath(new URL("../scripts/tmp-guard.mjs", import.meta.url));
  const src = `import { tmpDir } from ${JSON.stringify(helper)}; console.log(JSON.stringify(tmpDir("sb-tmpdirs-guard-"))); setInterval(() => {}, 1000);`;
  // (this test's own guard process, by its pid: no other process is signalled)
  const g = spawn(process.execPath, [guard, "--", process.execPath, "--input-type=module", "-e", src], { stdio: ["ignore", "pipe", "pipe"], env: envWith() });
  const dir = await new Promise((res) => g.stdout.once("data", (d) => res(JSON.parse(String(d).split("\n")[0]))));
  assert.equal(existsSync(dir), true);
  const ended = new Promise((res) => g.once("exit", (code, signal) => res({ code, signal })));
  g.kill("SIGTERM");
  const { code } = await ended;
  assert.equal(code, 128 + 15);
  assert.equal(existsSync(dir), false, dir);
});

test("the guard, stopped by SIGHUP while node --test runs a worker, stops the worker too: no directory is left or made after", { skip: process.platform === "win32" }, async () => {
  const { spawn } = await import("node:child_process");
  const { readFileSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpDir } = await import(helper);
  const guard = fileURLToPath(new URL("../scripts/tmp-guard.mjs", import.meta.url));
  // (a test file in this test's own directory: one test that makes a directory, writes its path to a file (node --test
  // holds a worker's output until the test ends), then waits)
  const here = tmpDir("sb-tmpdirs-hup-file-"), file = join(here, "hang.test.mjs"), note = join(here, "dir");
  writeFileSync(file, `import test from "node:test"; import { writeFileSync } from "node:fs"; import { tmpDir } from ${JSON.stringify(helper)};
test("hangs", async () => { writeFileSync(${JSON.stringify(note)}, tmpDir("sb-tmpdirs-hup-")); await new Promise(() => {}); });`);
  // (this test's own guard process, by its pid: no other process is signalled)
  const g = spawn(process.execPath, [guard, "--", process.execPath, "--test", file], { stdio: "ignore", env: envWith() });
  const ended = new Promise((res) => g.once("exit", (code, signal) => res({ code, signal })));
  let dir = "";
  for (let i = 0; i < 300 && !dir; i++) {
    try { dir = readFileSync(note, "utf8"); } catch {}
    if (!dir) await new Promise((r) => setTimeout(r, 50));
  }
  assert.ok(dir && existsSync(dir), "the worker made its directory");
  g.kill("SIGHUP");
  const { code } = await ended;
  assert.notEqual(code, 0);
  assert.equal(existsSync(dir), false, dir);
  await new Promise((r) => setTimeout(r, 500));
  assert.equal(existsSync(dir), false, "nothing writes after the guard ends");
});

test("SB_KEEP_TMP keeps them only when it is 1: SB_KEEP_TMP=0 removes them as usual", () => {
  for (const d of child({ SB_KEEP_TMP: "0" })) assert.equal(existsSync(d), false, d);
});

test("the guard fails a command that leaves an sb-* directory, naming its prefix, and removes it with the run's temporary directory", async () => {
  const { spawnSync: run } = await import("node:child_process");
  const { rmSync } = await import("node:fs");
  const guard = fileURLToPath(new URL("../scripts/tmp-guard.mjs", import.meta.url));
  const src = `import { mkdtempSync } from "node:fs"; import { tmpdir } from "node:os"; import { join } from "node:path"; console.log(mkdtempSync(join(tmpdir(), "sb-tmpdirs-leak-")));`;
  const r = run(process.execPath, [guard, "--", process.execPath, "--input-type=module", "-e", src], { encoding: "utf8", env: envWith() });
  const dir = r.stdout.split("\n")[0];
  try {
    assert.equal(r.status, 1, r.stdout + r.stderr);
    assert.match(r.stderr, /^ +1 +sb-tmpdirs-leak$/m);
    assert.ok(dir && !existsSync(dir), dir);
  } finally {
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

test("the guard, stopped as it starts (before or just after making its directory), leaves no directory of its own", { skip: process.platform === "win32" }, async () => {
  const { spawn, spawnSync: run } = await import("node:child_process");
  const { readdirSync } = await import("node:fs");
  const { tmpDir } = await import(helper);
  const guard = fileURLToPath(new URL("../scripts/tmp-guard.mjs", import.meta.url));
  // (the guards' temporary directory is this test's own, so only theirs are counted; a Node that ignores TMPDIR can't
  // show it)
  const base = tmpDir("sb-tmpdirs-start-");
  const env = { ...envWith(), TMPDIR: base };
  if (run(process.execPath, ["-e", "process.stdout.write(require('os').tmpdir())"], { encoding: "utf8", env }).stdout !== base) return;
  for (let i = 0; i < 20; i++) {
    // (this test's own guard process, by its pid: no other process is signalled)
    const g = spawn(process.execPath, [guard, "--", process.execPath, "-e", "setTimeout(() => {}, 5000)"], { stdio: "ignore", env });
    const ended = new Promise((res) => g.once("exit", res));
    // (as soon as its directory appears, or at once: before it is made)
    for (let t = 0; i % 4 && t < 4000 && !readdirSync(base).some((n) => n.startsWith("sb-guard-")); t++) await new Promise((r) => setImmediate(r));
    g.kill(["SIGTERM", "SIGINT", "SIGHUP"][i % 3]);
    await ended;
  }
  assert.deepEqual(readdirSync(base).filter((n) => n.startsWith("sb-guard-")), []);
});

test("the guard, stopped, signals the command's whole process group: a grandchild the command started ends too, and the guard ends as its signal would", { skip: process.platform === "win32" }, async () => {
  const { spawn } = await import("node:child_process");
  const { readFileSync, writeFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpDir } = await import(helper);
  const guard = fileURLToPath(new URL("../scripts/tmp-guard.mjs", import.meta.url));
  const note = join(tmpDir("sb-tmpdirs-group-"), "pid");
  // (the command: a shell that starts a grandchild, writes its pid, and waits)
  const g = spawn(process.execPath, [guard, "--", "sh", "-c", `sleep 60 & echo $! > ${JSON.stringify(note)}; wait`], { stdio: "ignore", env: envWith() });
  const ended = new Promise((res) => g.once("exit", (code) => res(code)));
  let pid = 0;
  for (let t = 0; t < 300 && !pid; t++) {
    try { pid = Number(readFileSync(note, "utf8")); } catch {}
    if (!pid) await new Promise((r) => setTimeout(r, 20));
  }
  assert.ok(pid > 0, "the grandchild started");
  const alive = () => { try { process.kill(pid, 0); return true; } catch { return false; } };
  // (this test's own guard process, by its pid; the grandchild is only probed, with signal 0)
  g.kill("SIGINT");
  const code = await Promise.race([ended, new Promise((r) => setTimeout(() => r("timeout"), 10000))]);
  assert.equal(code, 128 + 2, "the guard ends within 10 s, as SIGINT would");
  assert.equal(alive(), false, "the grandchild ended with the group");
});

test("the guard names new sb-* entries by prefix, most first, and none when nothing is new", () => {
  assert.equal(prefixOf("sb-codes-attach-00ErBS"), "sb-codes-attach");
  assert.deepEqual(leaks(["sb-x-aaaaaa"], ["sb-x-aaaaaa", "sb-x-bbbbbb", "sb-x-cccccc", "sb-y-dddddd"]), [["sb-x", 2], ["sb-y", 1]]);
  assert.deepEqual(leaks(["sb-x-aaaaaa"], ["sb-x-aaaaaa"]), []);
});
