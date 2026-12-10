// A message to a running Claude Code turn never cancels the tool it is running (William, Dec 10 2026: "It will be very
// important that sagebrush's inter-agent messaging doesn't have this same bug!"). The real pinned Claude Code (CLI
// mode, against the fake Messages API, as claude-cli-real.test.mjs): the model calls a slow tool; while the tool runs,
// a message is written into the turn's input with priority "next", as Pair chat's steer is (server.mjs userMessage).
// The tool runs to its end, its own result goes back to the model, the message reaches the model after it, and no
// "interrupted by user" wording reaches the model or the stream. Skipped where this platform has no pinned binary.
import assert from "node:assert/strict";
import { test } from "node:test";
import { join } from "node:path";
import { z } from "zod";
import { claudeBinary, cliCreateServer, cliQuery } from "../lib/claude-cli.mjs";
import { fakeAnthropic, toolResults } from "./fake-anthropic.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const BIN = claudeBinary();
const skip = !BIN || process.platform === "win32" ? "no pinned Claude Code binary here" : false;
const INTERRUPTED = /interrupted by user|doesn't want to proceed|Request interrupted/i;

function freshEnv(api) {
  const home = tmpDir("sb-cli-home-");
  return { PATH: process.env.PATH, HOME: home, CLAUDE_CONFIG_DIR: join(home, ".claude"), ANTHROPIC_API_KEY: "test-key-not-a-credential", ANTHROPIC_BASE_URL: api.url, DISABLE_AUTOUPDATER: "1", CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1" };
}

/** One turn: the model calls `slow` once; the tool's handler waits until the message has been written (and a little
 *  longer), then returns "slow done". The message is written with `priority` while the handler runs. */
async function run(priority) {
  let started, finish;
  const inTool = new Promise((r) => (started = r)), toolMayEnd = new Promise((r) => (finish = r));
  const ran = { started: 0, ended: 0, aborted: 0 };
  const server = cliCreateServer({ name: "sagebrush", version: "1", tools: [["slow", "A slow tool", { n: z.number() }, async (_a, extra) => {
    ran.started++;
    extra?.signal?.addEventListener?.("abort", () => ran.aborted++);
    started();
    await toolMayEnd;
    ran.ended++;
    return { content: [{ type: "text", text: "slow done" }] };
  }]] });
  const api = await fakeAnthropic((body) => {
    const offered = (body.tools ?? []).some((t) => t.name === "mcp__sagebrush__slow");
    const results = toolResults(body);
    const sawSteer = JSON.stringify(body.messages).includes("STEER-TEXT");
    if (sawSteer) return [{ type: "text", text: "got the steer" }];
    if (results.length) return [{ type: "text", text: `result: ${results.map((r) => (r.error ? "ERROR " : "") + r.text).join(" | ")}` }];
    return offered ? [{ type: "tool_use", name: "mcp__sagebrush__slow", input: { n: 1 } }] : [{ type: "text", text: "no tool" }];
  });
  const env = freshEnv(api);
  let push, end;
  const input = (async function* () {
    yield { type: "user", message: { role: "user", content: "run the slow tool" }, parent_tool_use_id: null, session_id: "", uuid: "11111111-1111-4111-8111-111111111111" };
    yield await new Promise((r) => (push = r));
    await new Promise((r) => (end = r));
  })();
  const q = cliQuery({ prompt: input, options: { includePartialMessages: true, settingSources: [], strictMcpConfig: true, tools: [], permissionMode: "default", persistSession: true, cwd: env.HOME, mcpServers: { sagebrush: server }, canUseTool: async (_n, input2) => ({ behavior: "allow", updatedInput: input2 }) } }, { bin: BIN, env });
  const msgs = [];
  // (the message, written while the tool runs; the tool released 1.5 s later)
  void inTool.then(() => { push({ type: "user", message: { role: "user", content: "STEER-TEXT please also say hi" }, parent_tool_use_id: null, session_id: "", uuid: "22222222-2222-4222-8222-222222222222", ...(priority ? { priority } : {}) }); setTimeout(finish, 1500); });
  const deadline = setTimeout(() => { finish(); end?.(); }, 60_000);
  for await (const m of q) {
    msgs.push(m);
    if (msgs.filter((x) => x.type === "result").length >= 1 && api.requests.some((r) => JSON.stringify(r.body.messages).includes("STEER-TEXT"))) end?.();
    if (msgs.filter((x) => x.type === "result").length >= 2) end?.();
  }
  clearTimeout(deadline);
  await api.close();
  const bodies = api.requests.map((r) => JSON.stringify(r.body.messages));
  const toolResult = api.requests.map((r) => toolResults(r.body)).find((x) => x.length)?.[0] ?? null;
  return { ran, msgs, bodies, toolResult, streamText: JSON.stringify(msgs) };
}

for (const priority of ["next", undefined]) {
  test(`claude: a message written mid-tool with priority ${priority ?? "(none: the default)"} never cancels the running tool`, { skip, timeout: 120_000 }, async () => {
    const r = await run(priority);
    assert.equal(r.ran.started, 1, "the tool started once");
    assert.equal(r.ran.ended, 1, "the tool ran to its end");
    assert.ok(r.toolResult && !r.toolResult.error && r.toolResult.text === "slow done", `its own result went back to the model: ${JSON.stringify(r.toolResult)}`);
    assert.ok(r.bodies.some((b) => b.includes("STEER-TEXT")), "the message reached the model");
    assert.ok(!r.bodies.some((b) => INTERRUPTED.test(b)), "no 'interrupted by user' wording reached the model");
    assert.ok(!INTERRUPTED.test(r.streamText), "nor the stream");
  });
}

// (the control: "now" does cancel the running tool, so this test can see the bug it guards against)
test("claude: the control: a message mid-tool with priority \"now\" cancels the running tool (what the runtime never sends)", { skip, timeout: 120_000 }, async () => {
  const r = await run("now");
  assert.ok(r.ran.ended === 0 || r.ran.aborted > 0 || (r.toolResult && r.toolResult.error), `the tool was cut off: ${JSON.stringify({ ran: r.ran, toolResult: r.toolResult })}`);
});
