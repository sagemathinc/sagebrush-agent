// Audit B08 F2: a host-state lookup copies what it reads, not the whole state. Registry.agent(id) copied the whole
// lifetime registry per call, and planGrant calls it three times per listed agent: 2,077 listed agents of 10,000
// lifetime records were 6,231 whole-registry copies (62 million record copies, 92 s of synchronous planning). Through
// DurableState.pick, every selective getter copies only its answer, under the same lock and poison guard as get().
//   node --test test/fleet-host-scale-b08.test.mjs
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { FleetError, idOfBytes } from "../lib/fleet/index.mjs";
import { GRANT_AGENTS_MAX } from "../lib/fleet/host/host-bounds.mjs";
import { REGISTRY_MAX_AGENTS } from "../lib/fleet/host/host-bounds.mjs";
import { planGrant } from "../lib/fleet/host/plan.mjs";
import { Registry } from "../lib/fleet/host/registry.mjs";
import { DurableState } from "../lib/fleet/host/store.mjs";
import { DeprovisionRecords } from "../lib/fleet/host/deprovision-record.mjs";
import { GrantState } from "../lib/fleet/host/grant.mjs";
import { ProvisionedRecords } from "../lib/fleet/host/provisioned.mjs";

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
    // (a whole state: a store file's root, which every one of these carries as its version field `v`)
    if (v && typeof v === "object" && Object.hasOwn(v, "v")) seen.whole++;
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

/**
 * A store at scale, built the cheap way: one real record made through the module's own API, then that record
 * replicated under `n` ids in its state file, and the store attached again (its own check validates the whole file).
 */
function replicated(file, attach, makeOne, n) {
  const dir = mkdtempSync(join(tmpdir(), "fleet-b08-"));
  makeOne(attach(dir));
  const st = JSON.parse(readFileSync(join(dir, file), "utf8"));
  const [one] = Object.values(st.agents ?? st.records);
  const all = {};
  for (let i = 0; i < n; i++) all[id(i + 1)] = structuredClone(one);
  if (st.agents) st.agents = all; else st.records = all;
  writeFileSync(join(dir, file), `${JSON.stringify(st)}\n`);
  return { dir, store: attach(dir) };
}

test("the deprovision and provisioned records at the registry's bound: a per-agent lookup copies one record, never the whole store", () => {
  const reg = { state: "deleted", life: 0, gen: 1, uid: 70000 };
  const dep = replicated("deprovision.json", (d) => DeprovisionRecords.attach(d, held()), (s) => s.restoredDone(id(1), reg), REGISTRY_MAX_AGENTS);
  const o = (x = {}) => ({ type: "dir", mode: 0o700, uid: 70001, gid: 70001, dev: [8, 1], ino: 12, gen: 7, mnt_id: 30, projid: 70001, inherit: true, ...x });
  const head = { epoch: { boot_id: "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", mnt_id: 30 }, fsid: "0000abcd00001234" };
  const home = { ...head, dir: o({ uid: 0, gid: 0, mode: 0o755, ino: 11, projid: 0, inherit: false }), entries: { home: o(), "var-tmp": o({ ino: 13 }), sessions: o({ ino: 14 }) } };
  const config = { ...head, dir: o({ uid: 0, gid: 0, ino: 20 }), entries: { "gen-1": o({ uid: 0, gid: 0, mode: 0o755, ino: 21 }) } };
  const prov = replicated("provisioned.json", (d) => ProvisionedRecords.attach(d, held()), (s) => s.adopt(id(1), 70001, true, home, config), REGISTRY_MAX_AGENTS);
  try {
    // (the executor's sweep of deleted agents and deprovisioning look up every agent's record, one by one)
    for (const [name, store] of [["deprovision", dep.store], ["provisioned", prov.store]]) {
      const one = JSON.stringify(store.record(id(1))).length;
      // (a short burst first: a whole-store copy per lookup fails here at once, not after 10,000 of them)
      assert.equal(copies(() => { for (let i = 1; i <= 20; i++) store.record(id(i)); }).whole, 0, `${name}: no lookup copies the whole store`);
      const c = copies(() => { let n = 0; for (let i = 1; i <= REGISTRY_MAX_AGENTS; i++) if (store.record(id(i)) !== null) n++; return n; });
      assert.equal(c.out, REGISTRY_MAX_AGENTS, name);
      assert.equal(c.whole, 0, `${name}: no lookup copies the whole store`);
      assert.ok(c.bytes <= REGISTRY_MAX_AGENTS * one, `${name}: copied ${c.bytes} bytes, at most ${REGISTRY_MAX_AGENTS * one}`);
      assert.equal(store.record(id(REGISTRY_MAX_AGENTS + 1)), null);
      assert.equal(store.record("__proto__"), null);
    }
    assert.equal(copies(() => dep.store.pending()).whole, 0);
    assert.deepEqual(dep.store.pending(), []);
  } finally { for (const x of [dep, prov]) rmSync(x.dir, { recursive: true, force: true }); }
});

test("the grant state at the host's agent bound: record(agent), steps() and the other per-call readers copy no whole state", () => {
  const dir = mkdtempSync(join(tmpdir(), "fleet-b08-"));
  try {
    GrantState.attach(dir, held());
    const st = JSON.parse(readFileSync(join(dir, "state.json"), "utf8"));
    const D = "A".repeat(43);
    st.gen = 1; st.digest = D; st.hash = D; st.phase = "applying";
    st.plan = Array.from({ length: GRANT_AGENTS_MAX }, (_, i) => ({ step: `start:${id(i + 1)}`, done: false }));
    for (let i = 0; i < GRANT_AGENTS_MAX; i++) st.records[id(i + 1)] = { entry: D, entry_gen: 1, listed_since: 1 };
    writeFileSync(join(dir, "state.json"), `${JSON.stringify(st)}\n`);
    const g = GrantState.attach(dir, held());
    // (the apply path reads each listed agent's record, twice per agent)
    const c = copies(() => { let n = 0; for (let k = 0; k < 2; k++) for (let i = 1; i <= GRANT_AGENTS_MAX; i++) if (g.record(id(i))?.listed_since === 1) n++; return n; });
    assert.equal(c.out, 2 * GRANT_AGENTS_MAX);
    assert.equal(c.whole, 0, "no record lookup copies the whole grant state");
    assert.equal(g.record(id(GRANT_AGENTS_MAX + 1)), null);
    for (const [name, read] of [["steps", () => g.steps()], ["highwater", () => g.highwater], ["pending", () => g.pending()], ["ack", () => g.ack],
      ["pendingProofs", () => g.pendingProofs()], ["reconcileIntent", () => g.reconcileIntent(1)], ["hashAt", () => g.hashAt(1)]]) {
      assert.equal(copies(read).whole, 0, `${name} copies no whole state`);
    }
    assert.equal(g.steps().length, GRANT_AGENTS_MAX);
    assert.deepEqual(g.highwater, { gen: 1, digest: D });
    assert.equal(g.pending().remaining.length, GRANT_AGENTS_MAX);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("a selector can't change the committed state: not in the call, not through a reference it keeps, not after the lock is lost or the store closes (#216 SEC hold)", () => {
  for (const [name, end] of [["a lost lock", (l) => { l.held = () => false; }], ["a closed store", (l) => { l.closed = true; }]]) {
    const dir = mkdtempSync(join(tmpdir(), "fleet-b08-"));
    try {
      const lock = { closed: false, held: () => true };
      const s = DurableState.attach(dir, "x.json", { check: () => {}, initial: () => ({ n: 0, deep: { list: [1] } }), lock });
      const disk = () => readFileSync(join(dir, "x.json"), "utf8");
      let kept = null;
      // (in the call: every write into the committed state throws, and nothing changed)
      assert.throws(() => s.pick((st) => { st.n = 7; return st.n; }), TypeError, name);
      assert.throws(() => s.pick((st) => { st.deep.list.push(2); return null; }), TypeError, name);
      assert.throws(() => s.pick((st) => { delete st.deep; return null; }), TypeError, name);
      assert.equal(s.pick((st) => { kept = st; return st.n; }), 0);
      // (through the kept reference, later)
      assert.throws(() => { kept.n = 9; }, TypeError);
      assert.throws(() => { kept.deep.list[0] = 5; }, TypeError);
      assert.deepEqual(s.get(), { n: 0, deep: { list: [1] } });
      // (a commit still works: it edits a copy, and what it returns is a mutable copy)
      const after = s.commit((st) => { st.n = 1; st.deep.list.push(2); });
      after.n = 99; after.deep.list.length = 0;
      assert.deepEqual(s.get(), { n: 1, deep: { list: [1, 2] } });
      assert.deepEqual(JSON.parse(disk()), { n: 1, deep: { list: [1, 2] } });
      assert.equal(kept.n, 0, "the kept reference is the old, still frozen, state");
      s.pick((st) => { kept = st; return null; });
      // (after the lock is lost or the store closes: the kept state is still frozen, and the store refuses)
      end(lock);
      assert.throws(() => { kept.n = 9; }, TypeError);
      assert.throws(() => s.get(), (e) => e instanceof FleetError);
      assert.throws(() => s.pick((st) => st.n), (e) => e instanceof FleetError);
      assert.deepEqual(JSON.parse(disk()), { n: 1, deep: { list: [1, 2] } });
      assert.deepEqual(kept, { n: 1, deep: { list: [1, 2] } });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }
});

test("a reloaded state is frozen too, and the registry's own lookups still return mutable copies", () => {
  const { dir, registry } = registryOf(3, 5);
  try {
    registry.reload();
    const a = registry.agent(id(1));
    a.state = "deleted";
    assert.equal(registry.agent(id(1)).state, "running");
    const ids = registry.ids(); ids.push("x");
    assert.equal(registry.ids().length, 5);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("what a commit publishes is what it wrote: a grafted shallow-frozen object, a Date or a Map leaves no mutable reference into the committed state (#217 SEC)", () => {
  const dir = mkdtempSync(join(tmpdir(), "fleet-b08-"));
  try {
    const lock = { closed: false, held: () => true };
    const s = DurableState.attach(dir, "x.json", { check: () => {}, initial: () => ({ n: 0 }), lock });
    const disk = () => JSON.parse(readFileSync(join(dir, "x.json"), "utf8"));
    // (1) a mutator grafts a shallow-frozen object and keeps it: a write to its child afterwards changes nothing stored
    const kept = Object.freeze({ inner: { n: 1 } });
    s.commit((st) => { st.x = kept; });
    kept.inner.n = 99;
    assert.deepEqual(s.get(), { n: 0, x: { inner: { n: 1 } } });
    assert.deepEqual(disk(), { n: 0, x: { inner: { n: 1 } } });
    assert.throws(() => s.pick((st) => { st.x.inner.n = 5; return null; }), TypeError, "the grafted child is frozen in the committed state");
    // (2) a Date and a Map: the committed state is their JSON form (a string, {}), the same as the disk, and frozen
    const d = new Date(1_800_000_000_000), m = new Map([["k", 1]]);
    s.commit((st) => { st.when = d; st.map = m; });
    d.setTime(0); m.set("k", 2);
    assert.deepEqual(s.get(), disk());
    assert.equal(s.pick((st) => st.when), "2027-01-15T08:00:00.000Z");
    assert.deepEqual(s.pick((st) => st.map), {});
    assert.equal(s.pick((st) => st.when instanceof Date || st.map instanceof Map), false);
    // (3) the shape check sees what will be stored, not the caller's object: a check that wants a string `when`
    // accepts a Date (stored as its ISO string), and one that wants a number refuses it
    const dir2 = mkdtempSync(join(tmpdir(), "fleet-b08-"));
    try {
      const want = (type) => (st) => { if (Object.hasOwn(st, "when") && typeof st.when !== type) throw new FleetError("bad_form", "y: when"); };
      const t = DurableState.attach(dir2, "y.json", { check: want("string"), initial: () => ({ n: 0 }), lock });
      t.commit((st) => { st.when = new Date(5); });
      assert.deepEqual(t.get(), { n: 0, when: "1970-01-01T00:00:00.005Z" });
      const u = DurableState.attach(join(dir2, "u"), "z.json", { check: want("number"), initial: () => ({ n: 0 }), lock });
      assert.throws(() => u.commit((st) => { st.when = new Date(5); }), (e) => e instanceof FleetError && e.code === "bad_form");
      assert.deepEqual(u.get(), { n: 0 });
      // (the first commit too: an initial state with a Date is checked and published as its stored form)
      const v = DurableState.attach(join(dir2, "v"), "w.json", { check: want("string"), initial: () => ({ when: new Date(5) }), lock });
      assert.deepEqual(v.get(), { when: "1970-01-01T00:00:00.005Z" });
    } finally { rmSync(dir2, { recursive: true, force: true }); }
    // (4) commit's return is a mutable copy of what was stored
    const r = s.commit((st) => { st.n = 2; });
    r.n = 7;
    assert.equal(s.get().n, 2);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("an existing file's state is frozen when it's loaded: at attach (every restart) and at reload (#217 TESTS)", () => {
  const dir = mkdtempSync(join(tmpdir(), "fleet-b08-"));
  try {
    const lock = { closed: false, held: () => true };
    const opts = { check: () => {}, initial: () => ({ n: 0, deep: { list: [1] } }), lock };
    DurableState.attach(dir, "x.json", opts).commit((st) => { st.n = 3; });
    const disk = () => JSON.parse(readFileSync(join(dir, "x.json"), "utf8"));
    for (const [name, open] of [["attach of an existing file", () => DurableState.attach(dir, "x.json", opts)], ["reload", () => { const s = DurableState.attach(dir, "x.json", opts); s.reload(); return s; }]]) {
      const s = open();
      assert.throws(() => s.pick((st) => { st.deep.list.push(2); return 0; }), TypeError, name);
      assert.throws(() => s.pick((st) => { st.n = 9; return 0; }), TypeError, name);
      const kept = s.pick((st) => { const k = st.deep; return k; });
      kept.list.push(5); // (pick's answer is a copy)
      let live = null;
      s.pick((st) => { live = st.deep; return 0; });
      assert.throws(() => { live.list.push(6); }, TypeError, `${name}: a kept reference can't be written`);
      assert.deepEqual(s.get(), { n: 3, deep: { list: [1] } });
      assert.deepEqual(disk(), { n: 3, deep: { list: [1] } });
      s.commit((st) => { st.n = 3; });
    }
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
