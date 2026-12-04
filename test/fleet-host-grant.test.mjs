// Host supervisor freeze r3.1 §3.2–§3.4: verifying a signed host grant for this host, and the durable grant state:
// intent before highwater, the generation rule with byte-identical re-apply, plan steps, recovery and AU07.
import assert from "node:assert/strict";
import { mkdtempSync, existsSync, readFileSync, rmSync, writeFileSync, readdirSync } from "node:fs";
import { realIo } from "../lib/fleet/host/store.mjs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "./host-linux-only.mjs";
import { FleetError, newId, keyFromSeed, seal, sha256b64 } from "../lib/fleet/index.mjs";
import { verifyGrant } from "../lib/fleet/host/grant.mjs";
import { HostStore } from "../lib/fleet/host/host-store.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const refused = (fn, code) => assert.throws(fn, (e) => e instanceof FleetError && e.code === code, code);
const rejects = (p, code) => assert.rejects(p, (e) => e instanceof FleetError && e.code === code, code);

const AUD = "https://dev.sagebrush.space";
const fleet = newId(), host = newId(), device = newId(), agent = newId(), tag = newId();
const dev = keyFromSeed(new Uint8Array(32).fill(3));
const other = keyFromSeed(new Uint8Array(32).fill(4));
const cert = sha256b64(new Uint8Array([9]));
const signer = (k = dev) => ({ kind: "device", id: device, alg: "ed25519", key: k.key });
const resolveKey = (s) => { if (s.key === dev.key) return dev.raw; throw new FleetError("device_unknown"); };

const config = () => ({
  files: { rw: [], ro: [] }, network: { mode: "none", allow: [], lan_allow: [] }, programs: "run", mcp_allow: null, gpu: false,
  resources: { memory_max_mb: 1024, tasks_max: 1024, cpu_weight: 100, cpu_quota_pct: null, io_weight: 100, disk_gb: 10, nofile: 65536 },
  wakes: [], turns: { per_day: 10, wall_s: 7200 },
});
const body = (over = {}) => ({
  fleet, aud: AUD, host, gen: 1, cert, chain_seq: 1, at_ms: 1000, not_before_ms: 1000, not_after_ms: 10_000, auth_time_ms: 1000,
  agents: [{ agent, name: "worker-1", client: "claude", root: false, tags: [tag], workspace: [{ path: "/Course", access: "write" }],
    broker: ["messages"], spend_cap_cents: 0, config_schema: 1, config: config() }],
  tags: [{ tag, name: "course-1" }], subscriptions: [{ sub: newId(), provider: "codex", use: [agent], home: false }],
  offline: { revocation_check_s: 900, horizon_s: 3600 }, ...over,
});
const grant = (over, k = dev, type = "sb.host-grant.v1") => seal(type, signer(k), body(over), k);
const ctx = (over = {}) => ({ aud: AUD, fleet, host, cert, now: 5000, resolveKey, hostInfo: { ramMb: 8192, cpus: 4 }, ...over });

test("a valid grant for this host verifies, with its digest", () => {
  const bytes = grant();
  const { body: b, digest } = verifyGrant(bytes, ctx());
  assert.equal(b.gen, 1);
  assert.equal(digest, sha256b64(bytes));
  assert.equal(verifyGrant(grant({ not_after_ms: null, no_expiry_ack: true }), ctx()).body.not_after_ms, null);
});

test("refused: wrong signer, audience, fleet, type, host, host key, time window, expiry ack", () => {
  refused(() => verifyGrant(grant({}, other), ctx()), "device_unknown");
  refused(() => verifyGrant(grant(), ctx({ aud: "https://sagebrush.space" })), "bad_audience");
  refused(() => verifyGrant(grant(), ctx({ fleet: newId() })), "bad_form");
  refused(() => verifyGrant(grant({ host: newId() }), ctx()), "not_granted");
  refused(() => verifyGrant(grant({ cert: sha256b64(new Uint8Array([8])) }), ctx()), "not_granted");
  refused(() => verifyGrant(grant(), ctx({ now: 999 })), "grant_expired");
  refused(() => verifyGrant(grant({ not_after_ms: null }), ctx()), "bad_form");
  refused(() => verifyGrant(grant({ no_expiry_ack: true }), ctx()), "bad_form");
  const revocation = seal("sb.revocation.v1", signer(), { fleet, aud: AUD, what: "agent", id: agent, host, gen: 1, chain_seq: 1, at_ms: 1 }, dev);
  refused(() => verifyGrant(revocation, ctx()), "bad_form");
  // A grant body signed under another device-signed type must not pass as a grant (the type is in the signature).
  refused(() => verifyGrant(grant({}, dev, "sb.host-op.v1"), ctx()), "bad_form");
  const tampered = Buffer.from(grant()); tampered[tampered.indexOf("worker-1") + 7] = "2".charCodeAt(0);
  refused(() => verifyGrant(tampered, ctx()), "bad_signature");
});

test("exact time boundaries: in force while not_before <= now < not_after", () => {
  assert.ok(verifyGrant(grant(), ctx({ now: 1000 })));     // not_before
  assert.ok(verifyGrant(grant(), ctx({ now: 9_999 })));    // not_after - 1
  refused(() => verifyGrant(grant(), ctx({ now: 999 })), "grant_expired");
  refused(() => verifyGrant(grant(), ctx({ now: 10_000 })), "grant_expired"); // not_after
  refused(() => verifyGrant(grant(), ctx({ now: 10_001 })), "grant_expired");
});

test("refused: cross-field rules and every agent's config_schema 1", () => {
  const b = body();
  refused(() => verifyGrant(grant({ agents: [{ ...b.agents[0], tags: [newId()] }] }), ctx()), "bad_form");
  refused(() => verifyGrant(grant({ agents: [b.agents[0], b.agents[0]] }), ctx()), "bad_form");
  refused(() => verifyGrant(grant({ tags: [b.tags[0], b.tags[0]] }), ctx()), "bad_form");
  refused(() => verifyGrant(grant({ subscriptions: [{ sub: newId(), provider: "codex", use: [newId()], home: false }] }), ctx()), "bad_form");
  // (no Claude subscription in a grant: Claude logins are host-local)
  refused(() => verifyGrant(grant({ subscriptions: [{ ...b.subscriptions[0], provider: "claude" }] }), ctx()), "bad_form");
  // (nor a claude-subscription right: the host-local pool is the only authority)
  refused(() => verifyGrant(grant({ agents: [{ ...b.agents[0], broker: ["claude-subscription"] }] }), ctx()), "bad_form");
  refused(() => verifyGrant(grant({ agents: [{ ...b.agents[0], config: { ...config(), extra: 1 } }] }), ctx()), "bad_form");
  refused(() => verifyGrant(grant({ agents: [{ ...b.agents[0], config: { ...config(), files: { rw: ["/etc/x"], ro: [] } } }] }), ctx()), "bad_form");
  refused(() => verifyGrant(grant({ agents: [{ ...b.agents[0], config: {} }] }), ctx()), "bad_form");
  refused(() => verifyGrant(grant(), ctx({ hostInfo: { ramMb: 512 } })), "bad_form");
});

test("a grant naming a Claude subscription is refused whole: the pool is host-local policy; Codex entries are unchanged", () => {
  const b = body();
  const agent = b.agents[0].agent;
  for (const use of [[agent], []]) {
    for (const home of [false, true]) {
      refused(() => verifyGrant(grant({ subscriptions: [{ sub: newId(), provider: "claude", use, home }] }), ctx()), "bad_form");
      // A Claude entry among valid Codex ones refuses the whole grant too.
      refused(() => verifyGrant(grant({ subscriptions: [{ sub: newId(), provider: "codex", use: [agent], home: true }, { sub: newId(), provider: "claude", use, home }] }), ctx()), "bad_form");
    }
  }
  for (const home of [false, true]) assert.equal(verifyGrant(grant({ subscriptions: [{ sub: newId(), provider: "codex", use: [agent], home }] }), ctx()).body.subscriptions[0].provider, "codex");
  assert.deepEqual(verifyGrant(grant({ subscriptions: [] }), ctx()).body.subscriptions, []);
});

test("a grant giving any agent the claude-subscription right is refused whole; the other rights verify", () => {
  const b = body();
  for (const broker of [["claude-subscription"], ["messages", "claude-subscription"]]) {
    refused(() => verifyGrant(grant({ agents: [{ ...b.agents[0], broker }] }), ctx()), "bad_form");
  }
  for (const broker of [[], ["messages"], ["browser"], ["browser", "messages"], ["codex-access-token", "messages", "memory", "workspace", "browser"]]) {
    assert.deepEqual(verifyGrant(grant({ agents: [{ ...b.agents[0], broker }] }), ctx()).body.agents[0].broker, broker);
  }
});

const fresh = () => join(tmpDir("sb-grant-"), "state");
const okIntent = () => { const log = []; const f = async (r) => { log.push(r); }; f.log = log; return f; };
const stateFile = (root) => join(root, "grant", "state.json");
/** begin's records input: these grants list no agents. */
const E = { entries: {}, hash: sha256b64(Buffer.from("the signed bytes")) };
const stateOnDisk = (root) => JSON.parse(readFileSync(stateFile(root), "utf8"));
/** Open the host store and return its grant view, with close() closing the store. */
const GrantState = { open: async (root, opts) => { const h = await HostStore.open(root, opts); const g = h.grants; g.close = () => h.close(); g.store = h; return g; } };
const g = (gen, over = {}) => { const bytes = grant({ gen, ...over }); return { bytes, digest: sha256b64(bytes) }; };

test("begin: the intent first; then grant bytes; then ONE atomic state commit; steps; applied(N)", async () => {
  const dir = fresh();
  const s = await GrantState.open(dir);
  const { bytes, digest } = g(1);
  const intent = okIntent();
  await s.begin(1, bytes, digest, ["broker-gen", "start:a"], intent, E);
  assert.equal(intent.log.length, 1);
  assert.equal(intent.log[0].gen, 1);
  assert.deepEqual(stateOnDisk(dir), { v: 2, gen: 1, digest, hash: E.hash, phase: "applying", plan: [{ step: "broker-gen", done: false }, { step: "start:a", done: false }], ack: null, proof: {}, records: {} });
  assert.deepEqual(s.steps(), ["broker-gen", "start:a"]);
  assert.equal(s.ack, null);
  s.done(0);
  assert.deepEqual(s.pending(), { phase: "applying", gen: 1, remaining: [1] });
  refused(() => s.finish({ narrowed: false, restarted: [] }), "bad_form");
  s.done(1);
  for (const bad of [null, { narrowed: 1, restarted: [] }, { narrowed: true, restarted: ["a"] }, { narrowed: true }]) refused(() => s.finish(bad), "bad_form");
  const A = "abcdefghijklmnopqrstuvwxya";
  s.finish({ narrowed: true, restarted: [A] });
  await s.close();
  const again = await GrantState.open(dir);
  assert.deepEqual(again.pending(), { phase: "applied", gen: 1, remaining: [] });
  assert.deepEqual(again.ack, { narrowed: true, restarted: [A] }, "the acknowledgement survives a restart");
  assert.deepEqual(again.steps(), []);
  assert.deepEqual([...again.currentBytes()], [...bytes]);
  await again.close();
});

test("a failed intent changes nothing: no highwater, no grant file, N not accepted", async () => {
  const dir = fresh();
  const s = await GrantState.open(dir);
  const { bytes, digest } = g(1);
  await rejects(s.begin(1, bytes, digest, ["x"], async () => { throw new FleetError("audit_unavailable"); }, E), "audit_unavailable");
  assert.equal(s.highwater.gen, 0);
  assert.deepEqual(readdirSync(join(dir, "grant", "grants")), []);
  assert.equal(s.reconcileIntent(1), "failed_no_effect");
  await s.close();
});

test("the generation rule: lower or equal-but-different refused; byte-identical is a re-apply with no effects", async () => {
  const s = await GrantState.open(fresh());
  const g2 = g(2);
  await s.begin(2, g2.bytes, g2.digest, ["a"], okIntent(), E);
  s.done(0); s.finish({ narrowed: false, restarted: [] });
  assert.deepEqual(s.admit(2, g2.digest), { reapply: true });
  refused(() => s.admit(2, g(2, { at_ms: 1001 }).digest), "stale_generation");
  refused(() => s.admit(1, g(1).digest), "stale_generation");
  assert.deepEqual(s.admit(3, "x"), { reapply: false });
  await rejects(s.begin(2, g2.bytes, g2.digest, ["a"], okIntent(), E), "bad_form");
  await rejects(s.begin(1, g(1).bytes, g(1).digest, ["a"], okIntent(), E), "stale_generation");
  await rejects(s.begin(3, g(3).bytes, "not-the-digest", ["a"], okIntent(), E), "bad_form");
  await rejects(s.begin(3, g(3).bytes, g(3, { at_ms: 1002 }).digest, ["a"], okIntent(), E), "bad_form"); // well-formed, but of other bytes
  assert.equal(s.highwater.gen, 2);
  await s.close();
});

test("highwater only increases: the tests review's sequence (gen 2 intent held, gen 3 begun, gen 2 released)", async () => {
  const dir = fresh();
  const s = await GrantState.open(dir);
  let release;
  const held = new Promise((r) => { release = r; });
  const g2 = g(2), g3 = g(3);
  const p2 = s.begin(2, g2.bytes, g2.digest, ["a"], async () => { await held; }, E);
  await rejects(s.begin(3, g3.bytes, g3.digest, ["a"], okIntent(), E), "in_progress"); // admission is serialized
  release();
  await p2;
  assert.equal(stateOnDisk(dir).gen, 2);
  s.done(0); s.finish({ narrowed: false, restarted: [] });
  await s.begin(3, g3.bytes, g3.digest, ["a"], okIntent(), E);
  assert.equal(stateOnDisk(dir).gen, 3);
  await rejects(s.begin(2, g2.bytes, g2.digest, ["a"], okIntent(), E), "stale_generation"); // a stale release never lowers it
  assert.equal(stateOnDisk(dir).gen, 3);
  await s.close();
});

test("supersede: a held applying(N) is replaced by N+1 only when asked; the generation rule still holds", async () => {
  const dir = fresh();
  const s = await GrantState.open(dir);
  const g1 = g(1), g2 = g(2), g3 = g(3);
  await s.begin(1, g1.bytes, g1.digest, ["broker-gen", "map"], okIntent(), E);
  await rejects(s.begin(2, g2.bytes, g2.digest, ["map"], okIntent(), E), "in_progress");
  await rejects(s.begin(1, g1.bytes, g1.digest, ["map"], okIntent(), { supersede: true, ...E }), "bad_form"); // a re-apply has no effects
  await s.begin(2, g2.bytes, g2.digest, ["map"], okIntent(), { supersede: true, ...E });
  assert.deepEqual(s.pending(), { phase: "applying", gen: 2, remaining: [0] });
  assert.deepEqual(s.steps(), ["map"]);
  await rejects(s.begin(2, g3.bytes, g3.digest, ["map"], okIntent(), { supersede: true, ...E }), "stale_generation");
  s.done(0); s.finish({ narrowed: false, restarted: [] });
  await s.begin(3, g3.bytes, g3.digest, ["map"], okIntent(), { supersede: true, ...E }); // nothing to supersede: an ordinary begin
  assert.equal(s.highwater.gen, 3);
  await s.close();
});

test("a new generation can't begin while another is applying", async () => {
  const s = await GrantState.open(fresh());
  const g1 = g(1), g2 = g(2);
  await s.begin(1, g1.bytes, g1.digest, ["a"], okIntent(), E);
  const intent = okIntent();
  await rejects(s.begin(2, g2.bytes, g2.digest, ["a"], intent, E), "in_progress");
  assert.equal(intent.log.length, 0); // refused before any intent is written
  await s.close();
});

test("AU07: an intent whose state commit never happened reconciles failed_no_effect; after it, accepted", async () => {
  const s = await GrantState.open(fresh());
  assert.equal(s.reconcileIntent(1), "failed_no_effect");
  const g1 = g(1);
  await s.begin(1, g1.bytes, g1.digest, ["a"], okIntent(), E);
  assert.equal(s.reconcileIntent(1), "accepted");
  await s.close();
});

// ---- failures at each step: the instance is poisoned; after a reload memory equals disk and the plan is recoverable

const failAt = (step, after = 0) => {
  let dirOpen = false, n = 0;
  // (the attach's own directory fsync, its subdirectories' entries, comes first: counted past it)
  const skip = step === "dirfsync" ? after + 1 : after;
  const hit = (k) => k === step && n++ >= skip;
  const boom = () => { throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" }); };
  return {
    ...realIo,
    open: (p, f, m) => { if (f.startsWith("w") && hit("open")) boom(); dirOpen = f === "r"; return realIo.open(p, f, m); },
    write: (fd, b, o, l) => { if (hit("write")) boom(); return realIo.write(fd, b, o, l); },
    fsync: (fd) => { if (!dirOpen && hit("fsync")) boom(); if (dirOpen && hit("dirfsync")) boom(); return realIo.fsync(fd); },
    rename: (a, b) => { if (hit("rename")) boom(); return realIo.rename(a, b); },
  };
};

for (const step of ["open", "write", "fsync", "rename", "dirfsync"]) {
  test(`a failure at ${step} while committing begin: poisoned; disk holds the old state or the whole new one`, async () => {
    const dir = fresh();
    // Skip creating the initial registry and grant state and writing the grant bytes (which has no rename, being an
    // exclusive create): the failure hits the state commit.
    const s = await GrantState.open(dir, { io: failAt(step, step === "rename" ? 2 : 3) });
    const g1 = g(1);
    await assert.rejects(s.begin(1, g1.bytes, g1.digest, ["a", "b"], okIntent(), E), /ENOSPC/);
    assert.equal(s.poisoned, true);
    refused(() => s.pending(), "outcome_unknown");
    s.reload();
    const st = stateOnDisk(dir);
    assert.deepEqual(s.pending(), { phase: st.phase, gen: st.gen, remaining: st.plan.map((_, i) => i) });
    if (step === "dirfsync") assert.deepEqual([st.gen, st.phase], [1, "applying"]); // renamed: durable, all steps pending
    else assert.deepEqual([st.gen, st.phase], [0, "applied"]);                       // not renamed: N not accepted
    assert.equal(s.reconcileIntent(1), step === "dirfsync" ? "accepted" : "failed_no_effect");
    await s.close();
  });

  if (step !== "rename") test(`a failure at ${step} while writing the grant bytes: nothing accepted, nothing poisoned`, async () => {
    const dir = fresh();
    const s = await GrantState.open(dir, { io: failAt(step, 2) });
    const g1 = g(1);
    await assert.rejects(s.begin(1, g1.bytes, g1.digest, ["a"], okIntent(), E), /ENOSPC/);
    assert.equal(s.poisoned, false);
    assert.deepEqual(s.pending(), { phase: "applied", gen: 0, remaining: [] });
    assert.deepEqual(stateOnDisk(dir), { v: 2, gen: 0, digest: null, hash: null, phase: "applied", plan: [], ack: null, proof: {}, records: {} });
    assert.deepEqual(readdirSync(join(dir, "grant", "grants")), []); // no partial file left to block a retry
    await s.close();
    const again = await GrantState.open(dir);
    await again.begin(1, g1.bytes, g1.digest, ["a"], okIntent(), E);
    assert.deepEqual([...again.currentBytes()], [...g1.bytes]);
    await again.close();
  });

  test(`a failure at ${step} while marking a step done: poisoned; the step stays pending after reload`, async () => {
    const dir = fresh();
    { const s = await GrantState.open(dir); const g1 = g(1); await s.begin(1, g1.bytes, g1.digest, ["a", "b"], okIntent(), E); await s.close(); }
    const s = await GrantState.open(dir, { io: failAt(step) });
    assert.throws(() => s.done(0), /ENOSPC/);
    refused(() => s.pending(), "outcome_unknown");
    refused(() => s.finish({ narrowed: false, restarted: [] }), "outcome_unknown");
    s.reload();
    assert.deepEqual(s.pending().remaining, step === "dirfsync" ? [1] : [0, 1]);
    await s.close();
  });
}

test("one host store: registry and grant state open together; commit both; crash; reload; a second supervisor refused", async () => {
  const dir = fresh();
  const h = await HostStore.open(dir);
  const a = newId();
  h.registry.addAgent(a, 1); h.registry.setState(a, "running");
  const g1 = g(1);
  await h.grants.begin(1, g1.bytes, g1.digest, ["start:a"], okIntent(), E);
  await rejects(HostStore.open(dir), "in_progress");   // a second supervisor
  // "Crash": a new process opens after this one is gone (simulated by closing without finishing the plan).
  await h.close();
  const h2 = await HostStore.open(dir);
  assert.deepEqual(h2.registry.runnable(), [a]);
  assert.deepEqual(h2.grants.pending(), { phase: "applying", gen: 1, remaining: [0] });
  h2.grants.done(0); h2.grants.finish({ narrowed: false, restarted: [] });
  await h2.close();
});

test("a held intent across lock loss: the begin's commit refuses; highwater is unchanged on disk", async () => {
  const dir = fresh();
  const s = await GrantState.open(dir);
  let release;
  const held = new Promise((r) => { release = r; });
  const g1 = g(1);
  const p = s.begin(1, g1.bytes, g1.digest, ["a"], async () => { await held; }, E);
  const { execFileSync } = await import("node:child_process");
  for (const pid of String(execFileSync("pgrep", ["-f", join(dir, ".lock")])).trim().split("\n").filter(Boolean)) {
    try { process.kill(Number(pid), "SIGKILL"); } catch {}
  }
  for (let i = 0; i < 50 && !s.poisoned; i++) await new Promise((r) => setTimeout(r, 50));
  release();
  await rejects(p, "outcome_unknown");
  assert.equal(stateOnDisk(dir).gen, 0);
  refused(() => s.pending(), "outcome_unknown");
});

test("anything but the exact closed state is refused at load and left as found", async () => {
  const d43 = "A".repeat(43);
  const variants = [
    "{",
    { v: 2, gen: 7, digest: null, hash: d43, phase: "applied", plan: [] , ack: { narrowed: false, restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applying", plan: [{ step: "a", done: "false" }] , ack: null, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applying", plan: [{ step: "a", done: "yes" }] , ack: null, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applying", plan: [{ step: 12, done: false }] , ack: null, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applying", plan: [{ step: "a", done: false, extra: 1 }] , ack: null, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applying", plan: [{ step: "", done: false }] , ack: null, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [{ step: "a", done: true }] , ack: { narrowed: false, restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 0, digest: null, hash: null, phase: "applying", plan: [] , ack: null, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [], extra: 1 , ack: { narrowed: false, restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: "short", hash: d43, phase: "applied", plan: [] , ack: { narrowed: false, restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: null, phase: "applied", plan: [] , ack: { narrowed: false, restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: "short", phase: "applied", plan: [] , ack: { narrowed: false, restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [] , ack: { narrowed: false, restarted: [] }, proof: {} },
    { v: 2, gen: -1, digest: null, hash: null, phase: "applied", plan: [] , ack: { narrowed: false, restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "done", plan: [] , ack: { narrowed: false, restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [] },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [], ack: null, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applying", plan: [], ack: { narrowed: false, restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [], ack: { narrowed: "no", restarted: [] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [], ack: { narrowed: false, restarted: ["x"] }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [], ack: { narrowed: false, restarted: [], extra: 1 }, proof: {}, records: {} },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [], ack: { narrowed: false, restarted: [] } },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [], ack: { narrowed: false, restarted: [] }, proof: [] },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [], ack: { narrowed: false, restarted: [] }, proof: { x: "not_empty" } },
    { v: 2, gen: 1, digest: d43, hash: d43, phase: "applied", plan: [], ack: { narrowed: false, restarted: [] }, proof: { abcdefghijklmnopqrstuvwxya: "maybe" } },
  ];
  for (const v of variants) {
    const dir = fresh();
    await (await GrantState.open(dir)).close();
    const text = typeof v === "string" ? v : JSON.stringify(v);
    writeFileSync(stateFile(dir), text);
    await rejects(GrantState.open(dir), "bad_form");
    assert.equal(readFileSync(stateFile(dir), "utf8"), text);
  }
});

test("the tests review's interleaving: a stale begin across lock loss can't touch a replacement's accepted grant bytes", async () => {
  const dir = fresh();
  const old = await GrantState.open(dir);
  let release;
  const held = new Promise((r) => { release = r; });
  const A = g(1, { at_ms: 1001 }), B = g(1, { at_ms: 1002 });
  const p = old.begin(1, A.bytes, A.digest, ["a"], async () => { await held; }, E);
  const { execFileSync } = await import("node:child_process");
  for (const pid of String(execFileSync("pgrep", ["-f", join(dir, ".lock")])).trim().split("\n").filter(Boolean)) { try { process.kill(Number(pid), "SIGKILL"); } catch {} }
  let rep;
  for (let i = 0; i < 50 && !rep; i++) { try { rep = await GrantState.open(dir); } catch { await new Promise((r) => setTimeout(r, 100)); } }
  assert.ok(rep, "a replacement opened");
  await rep.begin(1, B.bytes, B.digest, ["a"], okIntent(), E);
  rep.done(0); rep.finish({ narrowed: false, restarted: [] });
  release();
  await rejects(p, "outcome_unknown");
  // Fresh-disk oracle: the accepted state and its bytes are B's, and the replacement is healthy.
  const st = stateOnDisk(dir);
  assert.equal(st.digest, B.digest);
  assert.equal(rep.poisoned, false);
  assert.deepEqual([...rep.currentBytes()], [...B.bytes]);
  assert.equal(readdirSync(join(dir, "grant", "grants")).some((f) => f.endsWith(A.digest)), false); // the stale begin wrote nothing
  await rep.close();
});

test("accepted bytes that don't match their digest are refused, not returned", async () => {
  const dir = fresh();
  const s = await GrantState.open(dir);
  const g1 = g(1);
  await s.begin(1, g1.bytes, g1.digest, ["a"], okIntent(), E);
  writeFileSync(join(dir, "grant", "grants", `1-${g1.digest}`), "tampered");
  refused(() => s.currentBytes(), "outcome_unknown");
  await s.close();
});

test("grant bytes are created exclusively: an existing different file under the name refuses; the same bytes are fine", async () => {
  const dir = fresh();
  const s = await GrantState.open(dir);
  const g1 = g(1);
  writeFileSync(join(dir, "grant", "grants", `1-${g1.digest}`), "something else");
  await assert.rejects(s.begin(1, g1.bytes, g1.digest, ["a"], okIntent(), E), /different file/);
  assert.equal(stateOnDisk(dir).gen, 0);
  writeFileSync(join(dir, "grant", "grants", `1-${g1.digest}`), Buffer.from(g1.bytes));
  await s.begin(1, g1.bytes, g1.digest, ["a"], okIntent(), E); // the same bytes already there: accepted
  assert.deepEqual([...s.currentBytes()], [...g1.bytes]);
  await s.close();
});

test("crash-retry: the same bytes already present are fsynced (file and directory) before the state is accepted", async () => {
  const dir = fresh();
  const g1 = g(1);
  // An earlier attempt left the exact bytes but crashed before its fsyncs; the state was never accepted.
  { const s = await GrantState.open(dir); await s.close(); }
  writeFileSync(join(dir, "grant", "grants", `1-${g1.digest}`), Buffer.from(g1.bytes));
  const synced = [];
  let fileSyncedBeforeState = false, dirSyncedBeforeState = false;
  const path = join(dir, "grant", "grants", `1-${g1.digest}`);
  const fds = new Map();
  const io = {
    ...realIo,
    open: (p, f, m) => { const fd = realIo.open(p, f, m); fds.set(fd, p); return fd; },
    fsync: (fd) => { synced.push(fds.get(fd)); return realIo.fsync(fd); },
    rename: (a, b) => {
      if (b.endsWith("state.json")) { fileSyncedBeforeState = synced.includes(path); dirSyncedBeforeState = synced.includes(join(dir, "grant", "grants")); }
      return realIo.rename(a, b);
    },
  };
  const s = await GrantState.open(dir, { io });
  await s.begin(1, g1.bytes, g1.digest, ["a"], okIntent(), E);
  assert.equal(fileSyncedBeforeState, true, "the existing blob was fsynced before state.json was renamed in");
  assert.equal(dirSyncedBeforeState, true, "grants/ was fsynced before state.json was renamed in");
  assert.deepEqual([...s.currentBytes()], [...g1.bytes]);
  await s.close();
});

test("crash-retry: if fsyncing the existing blob fails, the state is not accepted", async () => {
  const dir = fresh();
  const g1 = g(1);
  { const s = await GrantState.open(dir); await s.close(); }
  const path = join(dir, "grant", "grants", `1-${g1.digest}`);
  writeFileSync(path, Buffer.from(g1.bytes));
  const fds = new Map();
  const io = {
    ...realIo,
    open: (p, f, m) => { const fd = realIo.open(p, f, m); fds.set(fd, p); return fd; },
    fsync: (fd) => { if (fds.get(fd) === path) throw Object.assign(new Error("EIO"), { code: "EIO" }); return realIo.fsync(fd); },
  };
  const s = await GrantState.open(dir, { io });
  await assert.rejects(s.begin(1, g1.bytes, g1.digest, ["a"], okIntent(), E), /EIO/);
  assert.equal(stateOnDisk(dir).gen, 0);
  await s.close();
});

test("pending proofs: durable, host-level; finish refuses while any is pending; cleared one by one", async () => {
  const dir = fresh();
  const s = await GrantState.open(dir);
  const A = "abcdefghijklmnopqrstuvwxya", B = "bbbbbbbbbbbbbbbbbbbbbbbbbe";
  for (const [id, why] of [["x", "not_empty"], [A, "maybe"]]) refused(() => s.markProof(id, why), "bad_form");
  const { bytes, digest } = g(1);
  await s.begin(1, bytes, digest, ["map"], okIntent(), E);
  s.markProof(A); s.markProof(B); s.markProof(A);
  assert.deepEqual(s.pendingProofs(), [A, B].sort());
  s.done(0);
  refused(() => s.finish({ narrowed: false, restarted: [] }), "in_progress");
  await s.close();
  const again = await GrantState.open(dir);
  assert.deepEqual(again.pendingProofs(), [A, B].sort(), "durable across a restart");
  again.clearProof(A); again.clearProof(A);
  refused(() => again.finish({ narrowed: false, restarted: [] }), "in_progress");
  again.clearProof(B);
  again.finish({ narrowed: false, restarted: [] });
  assert.deepEqual(again.pendingProofs(), []);
  await again.close();
});

test("supersede marker: superseding a held applying(1) writes superseded/1 (its hash) before 2 is accepted, so superseded(1); an ordinary begin marks nothing; a marker a crash left for the gen still pending doesn't count, and is removed when that gen finishes", async () => {
  const root = fresh();
  const s = await GrantState.open(root);
  const dir = join(root, "grant"), H = (n) => sha256b64(Buffer.from(`signed ${n}`));
  const g1 = g(1), g2 = g(2), g3 = g(3), g4 = g(4);
  await s.begin(1, g1.bytes, g1.digest, ["map"], okIntent(), { ...E, hash: H(1) });
  await s.begin(2, g2.bytes, g2.digest, ["map"], okIntent(), { supersede: true, ...E, hash: H(2) });
  assert.equal(readFileSync(join(dir, "superseded", "1"), "utf8"), H(1));
  assert.deepEqual([s.superseded(1), s.superseded(2)], [true, false]);
  s.done(0); s.finish({ narrowed: false, restarted: [] });
  await s.begin(3, g3.bytes, g3.digest, ["map"], okIntent(), { ...E, hash: H(3) });
  assert.equal(s.superseded(2), false, "applied, then an ordinary begin");
  // (as a crash between the marker and the acceptance of 4 leaves it)
  writeFileSync(join(dir, "superseded", "3"), H(3));
  assert.equal(s.superseded(3), false, "3 is still the accepted generation");
  s.done(0); s.finish({ narrowed: false, restarted: [] });
  assert.equal(existsSync(join(dir, "superseded", "3")), false, "3 finished: its stale marker removed");
  await s.begin(4, g4.bytes, g4.digest, ["map"], okIntent(), { ...E, hash: H(4) });
  assert.equal(s.superseded(3), false);
  await s.close();
});

// ---- the Codex hold at 0b7c359

test("hold 1 (0b7c359): existing state with gen 1 applying and no superseded/ yet, then gen 2 superseding it: the superseded/ entry is durable (its parent fsynced) before the state's rename", async () => {
  const root = fresh();
  const H = (n) => sha256b64(Buffer.from(`signed ${n}`));
  const g1 = g(1), g2 = g(2);
  { const s = await GrantState.open(root); await s.begin(1, g1.bytes, g1.digest, ["map"], okIntent(), { ...E, hash: H(1) }); await s.close(); }
  const gdir = join(root, "grant");
  rmSync(join(gdir, "superseded"), { recursive: true, force: true }); // (as a state from before the marker)
  const log = [], paths = new Map();
  const io = {
    ...realIo,
    open: (p, f, m) => { const fd = realIo.open(p, f, m); paths.set(fd, p); return fd; },
    fsync: (fd) => { log.push(`fsync ${paths.get(fd)}`); return realIo.fsync(fd); },
    close: (fd) => { paths.delete(fd); return realIo.close(fd); },
    rename: (a, b) => { log.push(`rename ${b}`); return realIo.rename(a, b); },
  };
  const s = await GrantState.open(root, { io });
  await s.begin(2, g2.bytes, g2.digest, ["map"], okIntent(), { supersede: true, ...E, hash: H(2) });
  const renamed = log.indexOf(`rename ${join(gdir, "state.json")}`);
  assert.ok(renamed >= 0, JSON.stringify(log));
  assert.ok(log.slice(0, renamed).includes(`fsync ${gdir}`), `the superseded/ entry's parent fsynced before the rename: ${JSON.stringify(log)}`);
  assert.ok(log.slice(0, renamed).includes(`fsync ${join(gdir, "superseded")}`), "the marker's own entry too");
  assert.equal(s.superseded(1), true);
  await s.close();
});

test("hold 2 (0b7c359): a marker write interrupted (superseded/1 empty, or a prefix of its hash) is completed by the retry, which advances; accepted/1 the same; a marker with other full bytes still refuses", async () => {
  const H = (n) => sha256b64(Buffer.from(`signed ${n}`));
  for (const [where, torn] of [["superseded", ""], ["superseded", "prefix"], ["accepted", ""]]) {
    const root = fresh();
    const g1 = g(1), g2 = g(2);
    { const s = await GrantState.open(root); await s.begin(1, g1.bytes, g1.digest, ["map"], okIntent(), { ...E, hash: H(1) }); await s.close(); }
    const f = join(root, "grant", where, "1");
    writeFileSync(f, torn === "prefix" ? H(1).slice(0, 10) : "", { mode: 0o600 }); // (as a crash right after the create leaves it)
    const s = await GrantState.open(root);
    await s.begin(2, g2.bytes, g2.digest, ["map"], okIntent(), { supersede: true, ...E, hash: H(2) });
    assert.deepEqual([s.highwater.gen, readFileSync(f, "utf8")], [2, H(1)], `${where} ${torn || "empty"}`);
    await s.close();
  }
  // other full bytes: refused, nothing accepted
  const root = fresh();
  const g1 = g(1), g2 = g(2);
  { const s = await GrantState.open(root); await s.begin(1, g1.bytes, g1.digest, ["map"], okIntent(), { ...E, hash: H(1) }); await s.close(); }
  writeFileSync(join(root, "grant", "superseded", "1"), H(9), { mode: 0o600 });
  const s = await GrantState.open(root);
  await assert.rejects(s.begin(2, g2.bytes, g2.digest, ["map"], okIntent(), { supersede: true, ...E, hash: H(2) }), /EEXIST|different/);
  assert.equal(s.highwater.gen, 1);
  await s.close();
});

test("a grant's networks, in the host's own verifier (the same checkNetworks every grant verifier runs): a star needs its hub, a full network has none; a hub on this host is one of its agents in that network; a hub on another host is checked for its form only", () => {
  const net = (t, over = {}) => grant({ tags: [{ tag, name: "course-1", ...t }], ...over });
  const here = { host, agent }, away = { host: newId(), agent: newId() };
  // (the controls: full by default, full by name, a star with its hub here, a star with its hub on another host)
  for (const t of [{}, { topology: "full" }, { topology: "star", hub: here }, { topology: "star", hub: away }]) assert.ok(verifyGrant(net(t), ctx()).body, JSON.stringify(t));
  refused(() => verifyGrant(net({ topology: "star" }), ctx()), "bad_form");
  refused(() => verifyGrant(net({ topology: "full", hub: here }), ctx()), "bad_form");
  refused(() => verifyGrant(net({ hub: here }), ctx()), "bad_form");
  refused(() => verifyGrant(net({ topology: "star", hub: { host, agent: newId() } }), ctx()), "bad_form");
  const outside = newId();
  const second = { ...body().agents[0], agent: outside, name: "worker-2", tags: [] };
  refused(() => verifyGrant(net({ topology: "star", hub: { host, agent: outside } }, { agents: [body().agents[0], second] }), ctx()), "bad_form");
  // (the schema's own refusals: a topology it doesn't know, a bare-id hub)
  refused(() => verifyGrant(net({ topology: "ring", hub: here }), ctx()), "bad_form");
  refused(() => verifyGrant(net({ topology: "star", hub: agent }), ctx()), "bad_form");
});
