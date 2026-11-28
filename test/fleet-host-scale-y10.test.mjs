// Codex's Y10 (agent hosts at scale: William's "hundreds of agents"), F1, F2 and F4; F3 is in fleet-host-pool.test.mjs.
//   node --test test/fleet-host-scale-y10.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { b64, keyFromSeed, newId, refuse } from "../lib/fleet/index.mjs";
import { auditAdapters, openAuditStream } from "../lib/fleet/host/audit-stream.mjs";
import { planGrant } from "../lib/fleet/host/plan.mjs";
import { Turn } from "../lib/turns.mjs";
import { CodexTurn } from "../lib/codex-turns.mjs";

// ---- F1: the audit stream's queue is bounded before the pump
const key = keyFromSeed(new Uint8Array(32).fill(7));
const CERT = b64(new Uint8Array(32).fill(1));
const ident = () => ({ fleet: newId(), aud: "https://dev.sagebrush.space", host: newId(), cert: CERT, chainSeq: () => 5, signer: key,
  keyFor: (c) => (c === CERT ? key.raw : refuse("bad_signature", "another certificate")) });

test("F1: with the writer paused, the queue stays at its budget; narrowing overflow is held (bounded), widening overflow counted lost", async () => {
  const dir = join(mkdtempSync(join(tmpdir(), "sb-audit-y10-")), "audit");
  let hang = false; const hung = [];
  const io = {
    open: (p, f, m) => import("node:fs").then((fs) => fs.promises.open(p, f, m)),
    write: (fh, b) => (hang ? new Promise((r) => hung.push(() => r(fh.write(b, 0, b.length, null)))) : fh.write(b, 0, b.length, null)),
    fsync: (fh) => fh.datasync(), close: (fh) => fh.close(),
  };
  const s = await openAuditStream(ident(), { dir, io, limits: { reserve: 4096, cap: 64 * 1024 * 1024, queueMax: 100, heldMax: 200 } });
  const a = auditAdapters(s);
  hang = true;
  for (let i = 0; i < 8000; i++) a.audit({ kind: "agent.pause", agent: newId(), phase: "succeeded" }); // narrowing: never awaited
  const h = s.health();
  assert.ok(h.queued <= 100, `queued ${h.queued} <= 100`);
  assert.ok(h.held <= 200, `held ${h.held} <= heldMax`);
  assert.ok(h.counters.queue_overflow >= 8000 - 100 - 1, "the overflow is counted");
  assert.ok(h.counters.dropped > 0 && h.state !== "ok", "past the held area too: dropped, counted, and the host isn't ok");
  // a widening terminal past the budget is counted lost
  const lostBefore = h.counters.lost_terminals;
  s.record({ op: "agent.start", op_id: newId(), phase: "succeeded", agent: newId() }, { narrowing: false });
  assert.equal(s.health().counters.lost_terminals, lostBefore + 1);
  hang = false; for (const r of hung.splice(0)) r();
  await s.close();
});

// ---- F2: completed tool calls release their inputs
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

// ---- F4: an unchanged grant with hundreds of agents sharing one tag plans in linear time
test("F4: an unchanged grant with 4,096 agents sharing one tag changes nothing, quickly (each tag's membership compared once)", () => {
  const grant = { agents: Array.from({ length: 4096 }, () => ({ agent: newId(), tags: ["shared"] })) };
  const registry = { agent: () => ({ state: "running", start_failed: null }) };
  const t0 = performance.now();
  const r = planGrant(grant, grant, registry);
  const ms = performance.now() - t0;
  assert.deepEqual([r.changed, r.added, r.removed], [[], [], []]);
  assert.ok(ms < 1000, `planned in ${ms.toFixed(0)} ms (the quadratic form took seconds at this size)`);
});
