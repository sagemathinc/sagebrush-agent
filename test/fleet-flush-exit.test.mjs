// lib/fleet/flush-exit.mjs: a CLI's output written into a pipe its reader isn't draining yet is all delivered before the
// process exits (Codex at agent#268 5d1b412: `host pair --no-tty` exited with its JSON lines still queued and lost).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const FLUSH = fileURLToPath(new URL("../lib/fleet/flush-exit.mjs", import.meta.url));
const skip = process.platform === "win32" ? "POSIX pipes" : false;
const N = 4 * 1024 * 1024; // (far over a pipe's buffer)

/** Run a child that writes N bytes and a final JSON line to stdout, then exits by `how`; read stdout only after 300 ms. */
function child(how) {
  const src = `import { flushAndExit } from ${JSON.stringify(FLUSH)};
    process.stdout.write("x".repeat(${N}) + "\\n");
    process.stdout.write(JSON.stringify({ v: 1, paired: true }) + "\\n");
    ${how === "flush" ? "await flushAndExit(0);" : "process.exit(0);"}`;
  return new Promise((resolve) => {
    const ch = spawn(process.execPath, ["--input-type=module", "-e", src], { stdio: ["ignore", "pipe", "inherit"] });
    ch.stdout.pause();
    const chunks = [];
    setTimeout(() => { ch.stdout.on("data", (d) => chunks.push(d)); ch.stdout.resume(); }, 300);
    ch.on("close", (code) => resolve({ code, out: Buffer.concat(chunks).toString() })); // (after exit AND stdout's end)
  });
}

test("flushAndExit: every byte, the last JSON line included, reaches a reader that drains the pipe only later", { skip }, async () => {
  const r = await child("flush");
  assert.equal(r.code, 0);
  assert.equal(r.out.length, N + 1 + JSON.stringify({ v: 1, paired: true }).length + 1);
  assert.ok(r.out.endsWith('{"v":1,"paired":true}\n'));
});

test("the control: process.exit right after the writes loses the queued output (what flushAndExit prevents)", { skip }, async () => {
  const r = await child("exit");
  assert.ok(!r.out.endsWith('{"v":1,"paired":true}\n'), `lost: got ${r.out.length} of ${N + 23} bytes`);
});
