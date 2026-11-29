// Audit B08 F2: a host-state lookup copies what it reads, not the whole state. Registry.agent(id) copied the whole
// lifetime registry per call, and planGrant calls it three times per listed agent: 2,077 listed agents of 10,000
// lifetime records were 6,231 whole-registry copies (62 million record copies, 92 s of synchronous planning). Through
// DurableState.pick, every selective getter copies only its answer, under the same lock and poison guard as get().
//   node --test test/fleet-host-scale-b08.test.mjs
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { FleetError, idOfBytes } from "../lib/fleet/index.mjs";
import { GRANT_AGENTS_MAX } from "../lib/fleet/host/host-bounds.mjs";
import { REGISTRY_MAX_AGENTS } from "../lib/fleet/host/host-bounds.mjs";
import { planGrant } from "../lib/fleet/host/plan.mjs";
import { Registry } from "../lib/fleet/host/registry.mjs";
import { DurableState } from "../lib/fleet/host/store.mjs";

const id = (n) => { const b = new Uint8Array(16); new DataView(b.buffer).setUint32(12, n); return idOfBytes(b); };
const held = () => ({ closed: false, held: () => true });

/** A registry of `lifetime` records, the first `listed` running and the rest deleted tombstones. */
function registryOf(listed, lifetime, lock = held()) {
  const dir = mkdtempSync(join(tmpdir(), "fleet-b08-"));
  const state = { v: 1, next_uid: 70000 + lifetime, next_gid: 80000, tags: {}, agents: {} };
  for (let i = 0; i < lifetime; i++) state.agents[id(i + 1)] = { uid: 70000 + i, state: i < listed ? "running" : "deleted", life: 0, gen: 1, tags: [], start_failed: null };
  writeFileSync(join(dir, "registry.json"), `${JSON.stringify(state)}\n`);
  return { dir, registry: Registry.attach(dir, lock), lock };
}

/** Run `f` counting what structuredClone copies: calls, whole-registry copies, and the JSON bytes of every input. */
function copies(f) {
  const original = globalThis.structuredClone;
  const seen = { calls: 0, whole: 0, bytes: 0 };
  globalThis.structuredClone = (v, ...rest) => {
    seen.calls++;
    if (v && typeof v === "object" && Object.hasOwn(v, "agents") && Object.hasOwn(v, "next_uid")) seen.whole++;
    seen.bytes += JSON.stringify(v ?? null).length;
    return original(v, ...rest);
  };
  try { return { out: f(), ...seen }; } finally { globalThis.structuredClone = original; }
}

test("planGrant at the host's bounds (2,077 listed of 10,000 lifetime records): no whole-registry copy, each lookup copies one record", () => {
  assert.equal(GRANT_AGENTS_MAX, 2077);
  assert.equal(REGISTRY_MAX_AGENTS, 10_000);
  const { dir, registry } = registryOf(GRANT_AGENTS_MAX, REGISTRY_MAX_AGENTS);
  try {
    const body = { agents: Array.from({ length: GRANT_AGENTS_MAX }, (_, i) => ({ agent: id(i + 1), tags: [], config: { value: 0 } })) };
    const record = JSON.stringify(registry.agent(id(1))).length;
    const c = copies(() => planGrant(body, body, registry));
    assert.deepEqual(c.out, { steps: ["broker-gen", "map"], added: [], changed: [], removed: [] });
    assert.equal(c.whole, 0, "no lookup copies the whole registry");
    // (three lookups per listed agent, each copying one record: before, each copied all 10,000)
    assert.equal(c.calls, 3 * GRANT_AGENTS_MAX);
    assert.ok(c.bytes <= 3 * GRANT_AGENTS_MAX * record, `copied ${c.bytes} bytes, at most ${3 * GRANT_AGENTS_MAX * record}`);
    // the same plan as a once-only detached snapshot gives
    const snap = registry.snapshot();
    assert.deepEqual(c.out, planGrant(body, body, { agent: (a) => snap.agents[a] ?? null }));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("a changed grant at the bounds plans the same as before, and the registry's other readers copy no whole state", () => {
  const { dir, registry } = registryOf(GRANT_AGENTS_MAX, REGISTRY_MAX_AGENTS);
  try {
    const prev = { agents: Array.from({ length: GRANT_AGENTS_MAX }, (_, i) => ({ agent: id(i + 1), tags: [], config: { value: 0 } })) };
    // one changed, one removed (the last listed), one deleted tombstone listed again (fixed: never runs), one new
    const next = { agents: [...prev.agents.slice(0, GRANT_AGENTS_MAX - 1), { agent: id(GRANT_AGENTS_MAX + 5), tags: [], config: { value: 0 } }, { agent: id(REGISTRY_MAX_AGENTS + 7), tags: [], config: { value: 0 } }] };
    next.agents[0] = { ...next.agents[0], config: { value: 1 } };
    const c = copies(() => planGrant(prev, next, registry));
    assert.equal(c.whole, 0);
    assert.deepEqual(c.out.changed, [id(1)]);
    assert.deepEqual(c.out.removed, [id(GRANT_AGENTS_MAX)]);
    assert.deepEqual(c.out.added, [id(REGISTRY_MAX_AGENTS + 7)]);
    for (const read of [() => registry.ids(), () => registry.agentIds(), () => registry.runnable(), () => registry.fresh(), () => registry.tag(id(1))]) {
      assert.equal(copies(read).whole, 0);
    }
    assert.equal(registry.runnable().length, GRANT_AGENTS_MAX);
    assert.equal(registry.ids().length, REGISTRY_MAX_AGENTS);
    assert.equal(registry.fresh(), false);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("a lookup is still a detached copy: changing what it returned changes nothing stored", () => {
  const { dir, registry } = registryOf(3, 5);
  try {
    const a = registry.agent(id(1));
    a.state = "deleted"; a.tags.push(id(99));
    assert.equal(registry.agent(id(1)).state, "running");
    assert.deepEqual(registry.agent(id(1)).tags, []);
    const ids = registry.ids(); ids.length = 0;
    assert.equal(registry.ids().length, 5);
    assert.equal(registry.agent(id(42)), null);
    assert.equal(registry.agent("__proto__"), null); // (an own record only, never an inherited property)
    assert.equal(registry.tag("toString"), null);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("pick is refused exactly as get is: a lost lock, a closed store", () => {
  for (const [name, lock, code] of [["a lost lock", { closed: false, held: () => false }, "outcome_unknown"], ["a closed store", { closed: true, held: () => true }, "in_progress"]]) {
    const dir = mkdtempSync(join(tmpdir(), "fleet-b08-"));
    try {
      let up = true;
      const s = DurableState.attach(dir, "x.json", { check: () => {}, initial: () => ({ a: { b: 1 } }), lock: { get closed() { return up ? false : lock.closed; }, held: () => (up ? true : lock.held()) } });
      assert.deepEqual(s.pick((st) => st.a), { b: 1 });
      up = false;
      const refused = (f) => assert.throws(f, (e) => e instanceof FleetError && e.code === code, name);
      refused(() => s.get());
      refused(() => s.pick((st) => st.a));
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }
});
