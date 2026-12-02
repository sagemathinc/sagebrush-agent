// Codex's Y10 (agent hosts at scale: William's "hundreds of agents"), F1 and F4. F2 (the turn adapters, which need the
// package's dependencies) is in turns-scale-y10.test.mjs, and F3 in fleet-host-pool.test.mjs.
//   node --test test/fleet-host-scale-y10.test.mjs
import assert from "node:assert/strict";
import { test } from "node:test";
import { test as hostTest } from "./host-linux-only.mjs";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { b64, keyFromSeed, newId, refuse } from "../lib/fleet/index.mjs";
import { auditAdapters, openAuditStream } from "../lib/fleet/host/audit-stream.mjs";
import { planGrant } from "../lib/fleet/host/plan.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

// ---- F1: the audit stream's queue is bounded before the pump
const key = keyFromSeed(new Uint8Array(32).fill(7));
const CERT = b64(new Uint8Array(32).fill(1));
const ident = () => ({ fleet: newId(), aud: "https://dev.sagebrush.space", host: newId(), cert: CERT, chainSeq: () => 5, signer: key,
  keyFor: (c) => (c === CERT ? key.raw : refuse("bad_signature", "another certificate")) });

hostTest("F1: with the writer paused, the queue stays at its budget; narrowing overflow is held (bounded), widening overflow counted lost", async () => {
  const dir = join(tmpDir("sb-audit-y10-"), "audit");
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
