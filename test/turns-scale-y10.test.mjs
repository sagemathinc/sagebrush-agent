// Codex's Y10 F2 (agent hosts at scale: William's "hundreds of agents"): completed tool calls release their inputs, in
// both turn adapters. (Outside the fleet-* tests: the adapters need the package's dependencies, which the dependency-free
// fleet job doesn't install.)
//   node --test test/turns-scale-y10.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { Turn } from "../lib/turns.mjs";
import { CodexTurn } from "../lib/codex-turns.mjs";

test("F2: 2,000 completed tool calls with 4 KiB inputs leave no retained calls, in both adapters", () => {
  const big = "x".repeat(4096);
  const t = new Turn("t1", () => 1000);
  for (let i = 0; i < 2000; i++) {
    const id = `toolu_${i}`;
    t.feed({ type: "stream_event", event: { type: "content_block_start", index: 0, content_block: { type: "tool_use", id, name: "Bash" } } });
    t.feed({ type: "stream_event", event: { type: "content_block_delta", index: 0, delta: { type: "input_json_delta", partial_json: JSON.stringify({ command: big }) } } });
    t.feed({ type: "stream_event", event: { type: "content_block_stop", index: 0 } });
    const out = t.feed({ type: "user", message: { content: [{ type: "tool_result", tool_use_id: id, content: "ok" }] } });
    assert.equal(out.filter((e) => e.type === "tool_call_finished").length, 1);
  }
  assert.equal(t.calls.size, 0, "the Claude adapter keeps no completed call");
  // a duplicate result for a finished call says nothing, as an unknown id always did
  assert.deepEqual(t.feed({ type: "user", message: { content: [{ type: "tool_result", tool_use_id: "toolu_1", content: "again" }] } }), []);
  const c = new CodexTurn("t2", () => 1000);
  const base = { threadId: "th", turnId: "tu" };
  for (let i = 0; i < 2000; i++) {
    const item = { type: "commandExecution", id: `c${i}`, command: big, status: "completed", exitCode: 0, aggregatedOutput: "ok\n", durationMs: 1 };
    c.feed("item/started", { ...base, item });
    assert.equal(c.feed("item/completed", { ...base, item }).filter((e) => e.type === "tool_call_finished").length, 1);
  }
  assert.equal(c.calls.size, 0, "the Codex adapter keeps no completed call");
  assert.ok(c.done.size <= 4096);
  // a late duplicate start or completion of a finished call is ignored, not shown again
  const item = { type: "commandExecution", id: "c5", command: "ls", status: "completed", exitCode: 0, durationMs: 1 };
  assert.deepEqual(c.feed("item/started", { ...base, item }), []);
  assert.deepEqual(c.feed("item/completed", { ...base, item }), []);
});
