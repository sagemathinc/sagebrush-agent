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

test("the guard names new sb-* entries by prefix, most first, and none when nothing is new", () => {
  assert.equal(prefixOf("sb-codes-attach-00ErBS"), "sb-codes-attach");
  assert.deepEqual(leaks(["sb-x-aaaaaa"], ["sb-x-aaaaaa", "sb-x-bbbbbb", "sb-x-cccccc", "sb-y-dddddd"]), [["sb-x", 2], ["sb-y", 1]]);
  assert.deepEqual(leaks(["sb-x-aaaaaa"], ["sb-x-aaaaaa"]), []);
});
