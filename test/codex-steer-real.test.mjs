// A message to a running Codex turn joins it and never cancels the command it is running (William, Dec 10 2026:
// "It will be very important that sagebrush's inter-agent messaging doesn't have this same bug!"; Codex guidance:
// "Guidance is a critical basic feature, and codex tends to have very long turns"). The REAL pinned Codex app-server,
// with a REAL model turn: opt-in only (SAGEBRUSH_TEST_CODEX_REAL_TURN=1; skipped otherwise, and so in CI). It uses the
// person's own Codex login (CODEX_HOME, default ~/.codex): nothing here reads, copies or prints it.
// The turn runs one ~20 s shell command, which first creates a file in the workspace (the proof it is executing, not
// waiting for an approval); while it runs, a message is sent with steer: true (as Pair chat's steer is).
// Pass, read off the agent's own transcript in order: that command's call started, its file exists, then the steer is
// `steering` then `delivered`, and only after that does the SAME call finish, ok, with its own output TOOL-END-0 (sleep
// ran to its end, not killed); one command call, one turn started and finished, completed; the final reply ends with the
// steer's marker. Only that command's own approval card is ever allowed; any other card is denied and fails the run.
//   SAGEBRUSH_TEST_CODEX_REAL_TURN=1 node --test test/codex-steer-real.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { readdirSync, realpathSync, rmSync } from "node:fs";
import { permissionDigest } from "../lib/canon.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const BIN = fileURLToPath(new URL("../bin/sagebrush-agent.mjs", import.meta.url));
const skip = process.env.SAGEBRUSH_TEST_CODEX_REAL_TURN !== "1" ? "opt-in: SAGEBRUSH_TEST_CODEX_REAL_TURN=1 (a real, signed-in Codex turn)"
  : process.platform === "win32" ? "Codex isn't run on Windows" : false;
// (each execution's own marker, by its shell's pid: one left by an earlier try that failed is never taken for this one)
const COMMAND = "touch TOOL-STARTED-$$; sleep 20; echo TOOL-END-$?";
// (the card is allowed only for exactly this command, as given or as Codex wraps it, in the test's own folder)
const exactly = (cmd) => cmd === COMMAND || cmd === `/bin/bash -lc '${COMMAND}'` || cmd === `bash -lc '${COMMAND}'`;
const MARK = "KIWI-42";

test("real Codex: a steer during a running command joins the turn; the command runs to its own end, nothing is interrupted", { skip, timeout: 600_000 }, async () => {
  const cwd = tmpDir("codex-steer-real-");
  const env = { ...process.env };
  delete env.SAGEBRUSH_AGENT_FAKE;
  const p = spawn(process.execPath, [BIN, "--codex", "--stdio"], { cwd, env, stdio: ["pipe", "pipe", "pipe"] });
  const exited = () => p.exitCode !== null || p.signalCode !== null;
  const gone = new Promise((r) => p.once("exit", r));
  const lines = [];
  let buf = "", err = "";
  p.stdout.on("data", (d) => { buf += d.toString("utf8"); let nl; while ((nl = buf.indexOf("\n")) >= 0) { lines.push(JSON.parse(buf.slice(0, nl))); buf = buf.slice(nl + 1); } });
  p.stderr.on("data", (d) => { err = (err + d.toString("utf8")).slice(-2000); });
  const send = (o) => p.stdin.write(JSON.stringify(o) + "\n");
  // (the transcript, in order: each turn event and receipt with its position)
  const at = (pred) => lines.findIndex(pred);
  const ev = (m) => m.method === "turn.event" && m.params.conversation === "c1" ? m.params.event : null;
  const events = () => lines.map(ev).filter(Boolean);
  const receiptAt = (id, state) => at((m) => m.method === "chat.receipt" && m.params.id === id && m.params.state === state);
  const receipts = (id) => lines.filter((m) => m.method === "chat.receipt" && m.params.id === id).map((m) => m.params.state + (m.params.reason ? `:${m.params.reason}` : ""));
  const isOurs = (e) => e?.type === "tool_call_started" && JSON.stringify(e).includes("TOOL-STARTED-$$");
  const answered = new Set();
  let settleStale = () => {}, stale = new Set();
  const refused = [];
  // (only the command's own card is allowed, by its digest, as the person's Allow is; any other card is denied)
  const answerCards = async () => {
    settleStale(); // (before any card is answered: a retry runs only after its card)
    for (const e of events().filter((x) => x.type === "attention" && x.request_id && !answered.has(x.request_id) && x.state !== "denied")) {
      answered.add(e.request_id);
      const input = e.action?.input ?? {};
      const ours = e.action?.tool === "codex.command" && typeof input.command === "string" && exactly(input.command) && (input.cwd == null || realpathSync(input.cwd) === realpathSync(cwd))
        && input.additionalPermissions == null && input.networkApprovalContext == null;
      if (!ours) { refused.push(`${e.action?.tool}: ${JSON.stringify(input).slice(0, 200)}`); send({ jsonrpc: "2.0", method: "chat.permission", params: { request_id: e.request_id, behavior: "deny" } }); continue; }
      const digest = await permissionDigest({ child: e.child, conversation: e.conversation, request: e.request_id, tool: e.action.tool, input: e.action.input });
      send({ jsonrpc: "2.0", method: "chat.permission", params: { request_id: e.request_id, behavior: "allow", digest } });
    }
  };
  // (a wait ends early on anything that means the run can't pass: an error or an ended turn before its time, a card
  //  that isn't the command's, the agent gone)
  const until = async (pred, what, { endsTurn = false, ms = 300_000 } = {}) => {
    const end = Date.now() + ms;
    for (;;) {
      await answerCards();
      if (pred()) return;
      if (refused.length) throw new Error(`a card other than the command's was asked (denied): ${refused[0]}`);
      const e = events().find((x) => x.type === "turn_error");
      if (e) throw new Error(`the turn failed waiting for ${what}: ${e.code}: ${e.message}`);
      if (!endsTurn && events().some((x) => x.type === "turn_finished")) throw new Error(`the turn ended waiting for ${what}`);
      if (exited()) throw new Error(`the agent exited (${p.exitCode ?? p.signalCode}) waiting for ${what}; stderr: ${err.slice(-400)}`);
      if (Date.now() > end) throw new Error(`timed out waiting for ${what}; stderr: ${err.slice(-400)}`);
      await new Promise((r) => setTimeout(r, 100));
    }
  };
  try {
    send({ relay: { start: { frame: 64 * 1024, protocol: 1, epoch: 0 } } });
    send({ jsonrpc: "2.0", method: "grant.changed", params: { folders: [cwd], write: true, native: true } });
    send({ jsonrpc: "2.0", method: "chat.message", params: { conversation: "c1", id: "m1", author: "person",
      text: `Run exactly this one shell command, once, in the current folder, and wait for it to finish (it takes about 20 seconds): ${COMMAND}\nThen reply in one short line with its output. Run nothing else.` } });
    // (executing, not waiting on its card: the command's first step has made its file)
    // (where Codex's sandbox can't start, its first try ends at once in error and Codex retries it outside the
    //  sandbox, after the command's card: the call that runs is the one still open when the file appears)
    const finishedOf = (id) => at((m) => ev(m)?.type === "tool_call_finished" && ev(m).call === id);
    const open = () => events().filter(isOurs).filter((e) => finishedOf(e.call) < 0);
    // (markers: each one present when a call of the command is seen to end belongs to an ended try, never to the call
    //  that runs; a retry waits on its card, which this loop answers only after it has seen the earlier try end)
    stale = new Set();
    const markers = () => readdirSync(cwd).filter((f) => f.startsWith("TOOL-STARTED-"));
    let endedSeen = 0;
    settleStale = () => { const n = events().filter(isOurs).filter((e) => finishedOf(e.call) >= 0).length; if (n > endedSeen) { endedSeen = n; for (const f of markers()) stale.add(f); } };
    await until(() => { settleStale(); return open().length === 1 && markers().some((f) => !stale.has(f)); }, "the command executing");
    const tools = () => JSON.stringify(events().filter((e) => e.type.startsWith("tool_call"))).slice(0, 1500);
    assert.equal(open().length, 1, `one command call running: ${tools()}`);
    const call = open()[0].call;
    const finishedAt = () => finishedOf(call);
    send({ jsonrpc: "2.0", method: "chat.message", params: { conversation: "c1", id: "s1", author: "person", steer: true, text: `Also end your final reply with the word ${MARK}.` } });
    await until(() => receiptAt("s1", "delivered") >= 0 || receipts("s1").some((r) => r !== "steering"), "the steer's answer");
    assert.deepEqual(receipts("s1"), ["steering", "delivered"], "Codex took the steer into the running turn");
    await until(() => events().some((e) => e.type === "turn_finished"), "the turn's end", { endsTurn: true });
    // (the order, by position in the transcript: delivered while that same call still ran; then it finished, ok, with
    //  its own output)
    assert.ok(finishedAt() > receiptAt("s1", "delivered"), "delivered before the command finished");
    const done = lines[finishedAt()].params.event;
    assert.equal(done.status, "ok", "the command ran to its own end");
    assert.match(done.body ?? "", /TOOL-END-0\b/, "its own output: sleep ended by itself, not killed");
    // (it ran once: every other call of it ended in error before this one started, never ran alongside or after it)
    const startedAt = at((m) => ev(m)?.type === "tool_call_started" && ev(m).call === call);
    for (const e of events().filter(isOurs).filter((x) => x.call !== call)) {
      const f = lines[finishedOf(e.call)]?.params.event;
      assert.ok(f && f.status === "error" && finishedOf(e.call) < startedAt, `another call of the command: ${tools()}`);
    }
    assert.ok(!events().some((e) => e.type === "tool_call_started" && at((m) => ev(m) === e) > startedAt), `no call after the command's: ${tools()}`);
    assert.equal(events().filter((e) => e.type === "turn_started").length, 1, "the steer started no turn of its own");
    assert.deepEqual(refused, [], "no card other than the command's was asked");
    const finished = events().filter((e) => e.type === "turn_finished");
    assert.equal(finished.length, 1);
    assert.equal(finished[0].outcome, "completed", "the turn completed, never interrupted");
    const text = events().filter((e) => e.type === "text_delta").map((e) => e.text).join("");
    assert.match(text.trim(), new RegExp(`${MARK}\\W*$`), `the final reply ends with the steer's marker: ${text.slice(-300)}`);
    assert.ok(!/interrupted by user|doesn't want to proceed/i.test(JSON.stringify(lines)), "nothing says the turn was interrupted");
    console.log(`# real Codex steer: receipts ${receipts("s1").join(" -> ")}; reply: ${text.trim().slice(-200)}`);
  } finally {
    if (!exited()) { try { p.kill("SIGTERM"); } catch {} }
    await Promise.race([gone, new Promise((r) => setTimeout(r, 10_000))]);
    if (!exited()) { try { p.kill("SIGKILL"); } catch {} }
    rmSync(cwd, { recursive: true, force: true });
  }
});
