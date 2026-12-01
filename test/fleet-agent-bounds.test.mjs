// The agent bounds, derived and demonstrated (Z02): what one grant names is bounded by what one signed grant can carry,
// and that bound is reached; what a host's registry holds is bounded by the registry's uid range, which it enforces.
// Every list sized by either takes that bound, in the JS and the launcher alike.
//   node --test test/fleet-agent-bounds.test.mjs
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { test as hostTest } from "./host-linux-only.mjs";
import { FleetError, keyFromSeed, newId, seal, sha256b64 } from "../lib/fleet/index.mjs";
import { canonText, SIGNED_MAX } from "../lib/fleet/core/canonical.mjs";
import { CHAIN_ENTRY_MAX } from "../lib/fleet/core/chain-service.mjs";
import { GRANT_AGENT_MIN_BYTES, GRANT_AGENTS_MAX, GRANT_SIGNED_EMPTY_MIN_BYTES, HOST_MAX_AGENTS } from "../lib/fleet/core/agent-bounds.mjs";
import { REGISTRY_MAX_AGENTS } from "../lib/fleet/host/host-bounds.mjs";
import { checkGrantState, MAX_CARRIED, MAX_CARRIED_UNREGISTERED, MAX_PROOFS, MAX_STEPS, verifyGrant } from "../lib/fleet/host/grant.mjs";
import { planGrant } from "../lib/fleet/host/plan.mjs";
import { checkRegistry, UID_RANGE } from "../lib/fleet/host/registry.mjs";
import { HostStore } from "../lib/fleet/host/host-store.mjs";
import { MAX_UIDS, ownersOf } from "../lib/fleet/host/restore-fill.mjs";
import { MAX_MEMBERS } from "../lib/fleet/host/restore-inputs.mjs";
import { MAX_AGENTS as JOURNAL_MAX_AGENTS } from "../lib/fleet/host/backup-journal.mjs";
import { tmpDir } from "./tmp-dirs.mjs";

const F = JSON.parse(readFileSync(new URL("../schema/fleet/fleet.schema.json", import.meta.url), "utf8"));
const H = JSON.parse(readFileSync(new URL("../schema/fleet/host-config.schema.json", import.meta.url), "utf8"));
const len = (v) => Buffer.byteLength(JSON.stringify(v));
const shortest = (xs) => [...xs].sort((a, b) => len(a) - len(b))[0];

/** A value of schema `s` at its shortest: every required key of a closed object, each value at its shortest (an
 * integer at its minimum, a boolean `true`, the shortest enum member or branch). Strings are only fixed-length ids,
 * digests and the few the caller sets, so they come back as their minimum length in "x". */
function witness(s, doc) {
  if (s.$ref) return witness(doc.$defs[s.$ref.split("#/$defs/")[1]], doc);
  if ("const" in s) return s.const;
  if (s.enum) return shortest(s.enum);
  if (s.oneOf) return shortest(s.oneOf.map((b) => witness(b, doc)));
  switch (s.type) {
    case "object": return Object.fromEntries((s.required ?? []).map((k) => [k, witness(s.properties[k], doc)]));
    case "array": return Array.from({ length: s.minItems ?? 0 }, () => witness(s.items, doc));
    case "string": return "x".repeat(s.minLength ?? 0);
    case "integer": return s.minimum ?? 0;
    case "boolean": return true;
    case "null": return null;
  }
  throw new Error(`no witness for ${JSON.stringify(s).slice(0, 80)}`);
}

// The shortest grant_agent: the fleet schema's entry with the verifier's own config (host-config.schema.json) and the
// shortest name and scope its patterns allow. Its id is any id (they are all 26 characters).
const CONFIG = witness(H.$defs.config, H);
const shape = witness(F.$defs.grant_agent, F);
const agent = () => ({ ...shape, agent: newId(), name: "a", workspace: [{ ...shape.workspace[0], path: "/" }], config: structuredClone(CONFIG) });

const dev = keyFromSeed(new Uint8Array(32).fill(3));
const signer = { kind: "device", id: newId(), alg: "ed25519", key: dev.key };
const fleet = newId(), host = newId(), cert = sha256b64(new Uint8Array([9]));
const AUD = shortest(F.$defs.aud.enum);
// The shortest body: every integer at its minimum, a one-digit expiry (shorter than null with no_expiry_ack), no tags
// or subscriptions, and the offline windows at their minimum.
const body = (agents) => ({ ...witness(F.$defs["host-grant"], F), fleet, aud: AUD, host, cert, not_before_ms: 0, not_after_ms: 9, at_ms: 0, auth_time_ms: 0, agents });
const ctx = { aud: AUD, fleet, host, cert, now: 5, resolveKey: () => dev.raw, hostInfo: { ramMb: 65536, cpus: 16, gpu: true, gpus: 1 } };
const sealed = (agents) => seal("sb.host-grant.v1", signer, body(agents), dev);
const ok = (bytes) => { verifyGrant(bytes, ctx); return true; };
const many = (n) => Array.from({ length: n }, agent);

test("the grant's minimum sizes are what the schemas allow, and the bound follows from SIGNED_MAX", () => {
  assert.equal(Buffer.byteLength(canonText(agent(), 1e9)), GRANT_AGENT_MIN_BYTES, "the shortest entry");
  assert.equal(sealed([]).length, GRANT_SIGNED_EMPTY_MIN_BYTES, "the shortest signed grant with no agents");
  // n entries add n bytes each plus n - 1 commas
  assert.equal(sealed(many(2)).length, GRANT_SIGNED_EMPTY_MIN_BYTES + 2 * GRANT_AGENT_MIN_BYTES + 1);
  assert.equal(GRANT_AGENTS_MAX, Math.floor((SIGNED_MAX - GRANT_SIGNED_EMPTY_MIN_BYTES + 1) / (GRANT_AGENT_MIN_BYTES + 1)));
  assert.equal(GRANT_AGENTS_MAX, 2077);
  assert.equal(HOST_MAX_AGENTS, GRANT_AGENTS_MAX, "the host's bound is what one grant carries");
  // the schema's counts are the same bound: never tighter than the bytes
  assert.equal(F.$defs["host-grant"].properties.agents.maxItems, GRANT_AGENTS_MAX);
  assert.equal(F.$defs["grant-ack"].properties.restarted.maxItems, GRANT_AGENTS_MAX);
});

test("the bound is reached: a grant of exactly GRANT_AGENTS_MAX shortest agents seals and verifies; one more is past SIGNED_MAX", () => {
  const at = sealed(many(GRANT_AGENTS_MAX));
  assert.ok(at.length <= SIGNED_MAX, `${at.length}`);
  assert.equal(ok(at), true);
  assert.throws(() => sealed(many(GRANT_AGENTS_MAX + 1)), (e) => e instanceof FleetError && e.code === "limit");
});

test("4,096 agents across hosts: 50 hosts of 81-82 each, 9 of about 500, and 2 at the bound (one full, one of the rest), every grant verifies", () => {
  const atBound = [GRANT_AGENTS_MAX, 4096 - GRANT_AGENTS_MAX];
  for (const [label, sizes] of [["50 hosts", [...Array(46).fill(82), ...Array(4).fill(81)]], ["9 hosts", [...Array(8).fill(500), 96]], ["2 hosts", atBound]]) {
    assert.equal(sizes.reduce((a, b) => a + b, 0), 4096, label);
    for (const n of new Set(sizes)) assert.equal(ok(sealed(many(n))), true, `${label}: a host of ${n}`);
  }
});

const applied = (restarted) => ({ v: 2, gen: 1, digest: cert, hash: cert, phase: "applied", plan: [], ack: { narrowed: false, restarted }, proof: {}, records: {} });
const refusedForm = (f) => { try { f(); return false; } catch (e) { return e instanceof FleetError && e.code === "bad_form"; } };

test("an acknowledgement restarts up to the grant's agents: GRANT_AGENTS_MAX kept, one more refused", () => {
  const ids = Array.from({ length: GRANT_AGENTS_MAX + 1 }, newId);
  assert.equal(checkGrantState(applied(ids.slice(0, GRANT_AGENTS_MAX))), true);
  assert.ok(refusedForm(() => checkGrantState(applied(ids))));
});

test("MAX_STEPS: the planner's worst plan (every previous agent removed, every new one changed) plus the full carry fits; one more step is refused", () => {
  const M = GRANT_AGENTS_MAX;
  const prev = { agents: many(M) }, next = { agents: many(M) };
  const known = { agent: () => ({ state: "running", start_failed: null }) };
  const p = planGrant(prev, next, known);
  assert.deepEqual([p.removed.length, p.changed.length, p.added.length], [M, M, 0]);
  assert.equal(p.steps.length, 7 * M + 3, "3 + 3 per removed + 4 per changed");
  // the other shapes are no longer: all added (3M + 3), all changed (4M + 3), removed plus added (6M + 3)
  const fresh = { agent: () => null };
  assert.equal(planGrant(null, next, fresh).steps.length, 3 * M + 3);
  assert.equal(planGrant(next, next, known, { all: true }).steps.length, 4 * M + 3);
  assert.equal(MAX_CARRIED_UNREGISTERED, M, "a carry's unregistered ids: one grant's agents (the executor enforces it)");
  assert.equal(MAX_CARRIED, REGISTRY_MAX_AGENTS + MAX_CARRIED_UNREGISTERED, "a carry: every registry agent, plus its unregistered ids");
  assert.equal(MAX_STEPS, MAX_CARRIED + 1 + 7 * M + 3, "the carried proofs and unexpire in front");
  const plan = (n) => ({ v: 2, gen: 1, digest: cert, hash: cert, phase: "applying", plan: Array.from({ length: n }, () => ({ step: "map", done: false })), ack: null, proof: {}, records: {} });
  assert.equal(checkGrantState(plan(MAX_STEPS)), true);
  assert.ok(refusedForm(() => checkGrantState(plan(MAX_STEPS + 1))));
});

test("pending proofs: every registry agent, plus the unregistered ids a plan can mark (its carried ones and the ones it adds); one more is refused", () => {
  assert.equal(MAX_PROOFS, REGISTRY_MAX_AGENTS + MAX_CARRIED_UNREGISTERED + GRANT_AGENTS_MAX);
  const proofs = (n) => Object.fromEntries(Array.from({ length: n }, () => [newId(), "not_empty"]));
  const st = (n) => ({ ...applied([]), proof: proofs(n) });
  assert.equal(checkGrantState(st(4097)), true, "the old literal 4,096 refused this");
  assert.equal(checkGrantState(st(REGISTRY_MAX_AGENTS + 1)), true, "a full registry's proofs plus a carried unregistered id's (Codex)");
  assert.equal(checkGrantState(st(MAX_PROOFS)), true);
  assert.ok(refusedForm(() => checkGrantState(st(MAX_PROOFS + 1))));
});

const registryOf = (n, tag) => ({
  v: 1, next_uid: UID_RANGE[0] + n, next_gid: 80001, tags: { [tag]: { gid: 80000 } },
  agents: Object.fromEntries(Array.from({ length: n }, (_, i) => [newId(), { uid: UID_RANGE[0] + i, state: "running", life: 0, gen: 1, tags: [tag], start_failed: null }])),
});

hostTest("the registry enforces its bound: 10,000 agents load; a 10,001st is refused uid_exhausted, and no file can hold more", async () => {
  assert.equal(REGISTRY_MAX_AGENTS, UID_RANGE[1] - UID_RANGE[0] + 1);
  assert.equal(REGISTRY_MAX_AGENTS, 10_000);
  const tag = newId();
  const full = registryOf(REGISTRY_MAX_AGENTS, tag);
  assert.equal(checkRegistry(full), true);
  // a 10,001st record can't be written into a file either: its uid is past next_uid or repeats one
  const extra = (uid) => ({ ...full, agents: { ...full.agents, [newId()]: { uid, state: "running", life: 0, gen: 1, tags: [], start_failed: null } } });
  assert.ok(refusedForm(() => checkRegistry(extra(UID_RANGE[1] + 1))));
  assert.ok(refusedForm(() => checkRegistry(extra(UID_RANGE[0]))));
  assert.ok(refusedForm(() => checkRegistry({ ...full, next_uid: UID_RANGE[1] + 2 })));
  const root = tmpDir("sb-bounds-");
  const h = await HostStore.open(root);
  try {
    h.registry.addAgent(newId(), 1); // (the store creates its registry file; it is replaced by a full one below)
  } finally { await h.close(); }
  writeFileSync(join(root, "registry", "registry.json"), `${JSON.stringify(full)}\n`);
  const h2 = await HostStore.open(root);
  try {
    assert.throws(() => h2.registry.addAgent(newId(), 1), (e) => e instanceof FleetError && e.code === "uid_exhausted");
  } finally { await h2.close(); }
});

test("a tag's live members reach the registry's bound in restore-fill, the restore input, the backup run and the launcher", () => {
  assert.equal(MAX_UIDS, REGISTRY_MAX_AGENTS);
  assert.equal(MAX_MEMBERS, REGISTRY_MAX_AGENTS);
  assert.equal(JOURNAL_MAX_AGENTS, REGISTRY_MAX_AGENTS);
  const rs = readFileSync(new URL("../launcher/src/restore.rs", import.meta.url), "utf8");
  const m = /^pub const MAX_UIDS: usize = ([0-9_]+);$/m.exec(rs);
  assert.ok(m, "launcher/src/restore.rs declares MAX_UIDS");
  assert.equal(Number(m[1].replaceAll("_", "")), REGISTRY_MAX_AGENTS, "the launcher's owner bound is the registry's");
  const tag = newId(), reg = registryOf(REGISTRY_MAX_AGENTS, tag);
  const o = ownersOf("tag", tag, reg);
  assert.equal(o.uids.length, REGISTRY_MAX_AGENTS, "every live member of a full registry");
  assert.deepEqual(o.uids, [...o.uids].sort((a, b) => a - b), "ascending, as the launcher requires");
});

// The most canonical bytes a value of schema `s` can have: every property of a closed object, arrays at maxItems,
// strings at maxLength (1 byte a character when the whole pattern is ASCII literals, ASCII classes and quantifiers,
// so it can match nothing else; otherwise 6, an escaped control character), integers at their widest. Infinity when
// the schema leaves any of them unbounded.
const asciiOnly = (pattern) => /^[\^$()|[\]A-Za-z0-9_{},?-]+$/.test(pattern) && !pattern.includes("[^");
function maxBytes(s) {
  if (s.$ref) return maxBytes(F.$defs[s.$ref.split("#/$defs/")[1]]);
  if ("const" in s) return len(s.const);
  if (s.enum) return Math.max(...s.enum.map(len));
  if (s.oneOf) return Math.max(...s.oneOf.map(maxBytes));
  switch (s.type) {
    case "object": {
      if (s.additionalProperties !== false) return Infinity;
      const ks = Object.keys(s.properties ?? {});
      return 2 + ks.reduce((n, k) => n + len(k) + 1 + maxBytes(s.properties[k]), 0) + Math.max(0, ks.length - 1);
    }
    case "array": return s.maxItems === undefined ? Infinity : 2 + s.maxItems * maxBytes(s.items) + Math.max(0, s.maxItems - 1);
    case "string": return s.maxLength === undefined ? Infinity : 2 + s.maxLength * (s.pattern && asciiOnly(s.pattern) ? 1 : 6);
    case "integer": return Math.max(String(s.maximum ?? 2 ** 53 - 1).length, s.minimum < 0 ? String(s.minimum).length : 0);
    case "boolean": return 5;
    case "null": return 4;
  }
  return Infinity;
}

test("CHAIN_ENTRY_MAX is the device-chain envelope's maximum from the schema (SEC C1): far under SIGNED_MAX", () => {
  const body = maxBytes(F.$defs["device-chain"]);
  assert.equal(body, 8656, "the body at its maximum");
  // (the envelope: its longest signer kind for this type, a 26-character id, a 22-character key id, sig and sig2)
  const envelope = len({ v: 1, type: "sb.device-chain.v1", signer: { kind: "recovery", id: "x".repeat(26), alg: "ed25519", key: "x".repeat(22) }, body: "", sig: "x".repeat(86), sig2: "x".repeat(86) }) - 2;
  assert.equal(envelope, 344);
  assert.equal(CHAIN_ENTRY_MAX, body + envelope);
  assert.ok(CHAIN_ENTRY_MAX * 100 < SIGNED_MAX);
});
