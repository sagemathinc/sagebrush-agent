// A message to a running Codex turn joins it and never cancels the command it is running (William, Dec 10 2026:
// "It will be very important that sagebrush's inter-agent messaging doesn't have this same bug!"; Codex guidance:
// "Guidance is a critical basic feature, and codex tends to have very long turns"). The REAL pinned Codex app-server,
// with a REAL model turn: opt-in only (SAGEBRUSH_TEST_CODEX_REAL_TURN=1; skipped otherwise, and so in CI). It uses the
// person's own Codex login (CODEX_HOME, default ~/.codex): nothing here reads, copies or prints it.
// The turn runs a ~20 s shell command; while it runs, a message is sent with steer: true (as Pair chat's steer is).
// Pass: the steer is `steering` then `delivered` while the command is still running; the command runs to its own end
// (its output TOOL-END-124 is timeout's own exit code, not a kill); the turn completes, never interrupted; the reply
// carries the steer's marker; no second turn starts.
//   SAGEBRUSH_TEST_CODEX_REAL_TURN=1 node --test test/codex-steer-real.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { rmSync } from "node:fs";
import { permissionDigest } from "../lib/canon.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const BIN = fileURLToPath(new URL("../bin/sagebrush-agent.mjs", import.meta.url));
const skip = process.env.SAGEBRUSH_TEST_CODEX_REAL_TURN !== "1" ? "opt-in: SAGEBRUSH_TEST_CODEX_REAL_TURN=1 (a real, signed-in Codex turn)"
  : process.platform === "win32" ? "Codex isn't run on Windows" : false;
const COMMAND = "timeout 20 tail -f /dev/null; echo TOOL-END-$?";
const MARK = "KIWI-42";

test("real Codex: a steer during a running command joins the turn; the command runs to its own end, nothing is interrupted", { skip, timeout: 600_000 }, async () => {
  const cwd = tmpDir("codex-steer-real-");
  const env = { ...process.env };
  delete env.SAGEBRUSH_AGENT_FAKE;
  const p = spawn(process.execPath, [BIN, "--codex", "--stdio"], { cwd, env, stdio: ["pipe", "pipe", "pipe"] });
  const lines = [];
  let buf = "", err = "";
  p.stdout.on("data", (d) => { buf += d.toString("utf8"); let nl; while ((nl = buf.indexOf("\n")) >= 0) { lines.push(JSON.parse(buf.slice(0, nl))); buf = buf.slice(nl + 1); } });
  p.stderr.on("data", (d) => { err = (err + d.toString("utf8")).slice(-2000); });
  const send = (o) => p.stdin.write(JSON.stringify(o) + "\n");
  const events = () => lines.filter((m) => m.method === "turn.event" && m.params.conversation === "c1").map((m) => m.params.event);
  const receipts = (id) => lines.filter((m) => m.method === "chat.receipt" && m.params.id === id).map((m) => m.params.state);
  const permitted = new Set();
  // (a command Codex asks about: allowed by its own card's digest, as the person's Allow is)
  const permitAsks = async () => {
    for (const e of events().filter((x) => x.type === "attention" && x.state === "open" && !permitted.has(x.request_id))) {
      permitted.add(e.request_id);
      const digest = await permissionDigest({ child: e.child, conversation: e.conversation, request: e.request_id, tool: e.action.tool, input: e.action.input });
      send({ jsonrpc: "2.0", method: "chat.permission", params: { request_id: e.request_id, behavior: "allow", digest } });
    }
  };
  const until = async (pred, what, ms = 300_000) => {
    const end = Date.now() + ms;
    for (;;) {
      await permitAsks();
      if (pred()) return;
      if (p.exitCode !== null) throw new Error(`the agent exited waiting for ${what}; stderr: ${err.slice(-400)}`);
      if (Date.now() > end) throw new Error(`timed out waiting for ${what}; stderr: ${err.slice(-400)}`);
      await new Promise((r) => setTimeout(r, 100));
    }
  };
  try {
    send({ relay: { start: { frame: 64 * 1024, protocol: 1, epoch: 0 } } });
    send({ jsonrpc: "2.0", method: "grant.changed", params: { folders: [cwd], write: true, native: true } });
    send({ jsonrpc: "2.0", method: "chat.message", params: { conversation: "c1", id: "m1", author: "person",
      text: `Run exactly this one shell command and wait for it to finish (it takes about 20 seconds): ${COMMAND}\nThen reply in one short line with its output. Run nothing else.` } });
    const running = () => events().some((e) => e.type === "tool_call_started" && JSON.stringify(e).includes("tail -f /dev/null"));
    const toolEnded = () => events().some((e) => e.type === "tool_call_finished" && JSON.stringify(e).includes("TOOL-END-"));
    await until(running, "the command running");
    assert.ok(!toolEnded(), "the command was still running when the steer was sent");
    send({ jsonrpc: "2.0", method: "chat.message", params: { conversation: "c1", id: "s1", author: "person", steer: true, text: `Also end your final reply with the word ${MARK}.` } });
    await until(() => receipts("s1").includes("delivered") || receipts("s1").some((r) => r !== "steering"), "the steer's answer");
    assert.deepEqual(receipts("s1"), ["steering", "delivered"], "Codex took the steer into the running turn");
    assert.ok(!toolEnded(), "delivered while the command was still running");
    await until(() => events().some((e) => e.type === "turn_finished"), "the turn's end");
    const finished = events().find((e) => e.type === "turn_finished");
    assert.equal(finished.outcome, "completed", "the turn completed, never interrupted");
    const tool = events().find((e) => e.type === "tool_call_finished" && JSON.stringify(e).includes("TOOL-END-"));
    assert.match(JSON.stringify(tool), /TOOL-END-124/, "the command ran to its own end (timeout's exit code 124, not a kill)");
    const text = events().filter((e) => e.type === "text_delta").map((e) => e.text).join("");
    assert.ok(text.includes(MARK), `the reply carries the steer's marker: ${text.slice(-300)}`);
    assert.ok(!/interrupted by user|doesn't want to proceed|turn\/interrupt/i.test(JSON.stringify(lines)), "nothing says the turn was interrupted");
    assert.equal(events().filter((e) => e.type === "turn_finished").length, 1, "the steer ran no turn of its own");
    console.log(`# real Codex steer: receipts ${receipts("s1").join(" -> ")}; reply: ${text.trim().slice(-200)}`);
  } finally {
    try { p.kill("SIGTERM"); } catch {}
    await new Promise((r) => (p.exitCode !== null ? r() : p.once("exit", r)));
    rmSync(cwd, { recursive: true, force: true });
  }
});
