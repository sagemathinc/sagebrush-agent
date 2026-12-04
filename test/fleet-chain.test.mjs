// The device chain (r2.3 §2, §1.7): tiers from the enrolled entry, the recovery key as native, recovery carrying its
// rotation, removal, policy, the predecessor rule for history, pins, forks and rollbacks, the removal rule for
// objects outside the chain, and service keys over half-open intervals.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  FleetError, b64, newId, idOfBytes, sha256b64, keyFromSeed, seal, sealAdd, applyChainEntry as apply, deviceKey, replayChain as replay, requireTier,
  serviceKeyAt, newRecoveryCode, readCode, recoveryKey, showCode, repoBinding, repoStatus, checkRepoKey,
} from "../lib/fleet/index.mjs";
import { seal as sealAsync, signedBytes } from "../lib/fleet/core/envelope.mjs";
import { canonText } from "../lib/fleet/core/canonical.mjs";

const AUD = "https://dev.sagebrush.space";
const code = async (fn) => { try { await fn(); } catch (e) { if (e instanceof FleetError) return e.code; throw e; } return "ok"; };
let n = 1;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++));

/** A small chain builder: each call signs the next entry against the current head. */
function chain() {
  const fleet = newId(), ctx = { aud: AUD, fleet };
  const entries = [];
  let state = null;
  const devs = new Map();
  const dev = (tier, name = tier) => { const k = key(); return { id: newId(), k, tier, entry: { id: null, alg: "ed25519", key: b64(k.raw), name, tier } }; };
  const body = (op, extra) => ({ fleet, aud: AUD, seq: state ? state.seq + 1 : 0, prev: state ? state.head : "", op, at_ms: 1000, auth_time_ms: 1000, ...extra });
  const signerOf = (d) => ({ kind: "device", id: d.id, alg: "ed25519", key: d.k.key });
  const push = async (bytes) => { const r = await apply(state, bytes, ctx); state = r.state; entries.push(bytes); return r; };
  const t = {
    fleet, ctx, entries, get state() { return state; }, devs,
    dev(tier) { const d = dev(tier); d.entry.id = d.id; return d; },
    genesis(d, rec) { devs.set(d.id, d); return push(seal("sb.device-chain.v1", signerOf(d), body("genesis", { device: d.entry, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }), d.k)); },
    sign(by, op, extra) { return seal("sb.device-chain.v1", signerOf(by), body(op, extra), by.k); },
    // (the core's async seal: a recovery key from recoveryKey() signs through the backend)
    signRecovery(rec, op, extra) { return sealAsync("sb.device-chain.v1", { kind: "recovery", id: fleet, alg: "ed25519", key: rec.key }, body(op, extra), rec); },
    add(by, d, { badSig2 = false } = {}) {
      const nk = badSig2 ? key() : d.k;
      return sealAdd(signerOf(by), body("add", { device: d.entry }), by.k, nk);
    },
    push, signerOf,
  };
  return t;
}

test("recovery code: one form, normalized input, a deterministic key per fleet", async () => {
  const c = newRecoveryCode();
  assert.equal(readCode(showCode(c).toUpperCase().replace(/-/g, " - ")), c);
  const fleet = newId();
  assert.equal((await recoveryKey(c, fleet)).key, (await recoveryKey(showCode(c), fleet)).key);
  assert.notEqual((await recoveryKey(c, fleet)).key, (await recoveryKey(c, newId())).key, "the fleet id salts it");
  assert.equal(await code(() => readCode("not a code")), "bad_form");
  // a known answer, code 0x07 x 16 for the fixtures' fleet (fleet-webcrypto.test.mjs pins the same for WebCrypto)
  const known = await recoveryKey(idOfBytes(new Uint8Array(16).fill(7)), "d4tc2nb3ijevav26mvwhg6ubra");
  assert.deepEqual([known.key, b64(known.raw)], ["QIgcRL3kWMdpVNtbHP7lkw", "8f8Zi-ibteyHFwp-PnAVfGC6-_75Je6BNI9mNkG6PM0"]);
});

test("browser genesis, browser adds browser; a browser can't add a native device; the countersignature is checked", async () => {
  const c = chain(), b1 = c.dev("browser"), rec = key();
  await c.genesis(b1, rec);
  const b2 = c.dev("browser");
  await c.push(c.add(b1, b2));
  const nat = c.dev("native");
  assert.equal(await code(() => apply(c.state, c.add(b1, nat), c.ctx)), "device_tier");
  const b3 = c.dev("browser");
  assert.equal(await code(() => apply(c.state, c.add(b1, b3, { badSig2: true }), c.ctx)), "bad_signature");
  assert.equal(await code(() => apply(c.state, c.add(b1, b2), c.ctx)), "bad_form", "a device id twice");
});

test("genesis: the signer's key id must be its device key's, or the entry is refused before its signature counts", async () => {
  const c = chain(), d = c.dev("native"), rec = key(), other = key();
  const body = { fleet: c.fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1000, auth_time_ms: 1000, device: d.entry, recovery_key: { alg: "ed25519", key: b64(rec.raw) } };
  // (signed by the device's own key, but naming another key's id as the signer's)
  const bytes = seal("sb.device-chain.v1", { ...c.signerOf(d), key: other.key }, body, d.k);
  assert.equal(await code(() => apply(null, bytes, c.ctx)), "bad_signature");
  assert.equal(await code(() => apply(null, seal("sb.device-chain.v1", c.signerOf(d), body, d.k), c.ctx)), "ok");
});

test("recovery: signed by the recovery key, enrolls a native device, carries its rotation; the old key is spent", async () => {
  const c = chain(), b1 = c.dev("browser"), rec = await recoveryKey(newRecoveryCode(), c.fleet);
  await c.genesis(b1, rec);
  const nat = c.dev("native"), rec2 = key();
  await c.push(await c.signRecovery(rec, "recover", { device: nat.entry, recovery_key: { alg: "ed25519", key: b64(rec2.raw) } }));
  assert.equal(c.state.devices.get(nat.id).tier, "native");
  // the old key again: refused
  const nat2 = c.dev("native"), rec3 = key();
  assert.equal(await code(async () => apply(c.state, await c.signRecovery(rec, "recover", { device: nat2.entry, recovery_key: { alg: "ed25519", key: b64(rec3.raw) } }), c.ctx)), "recovery_key_mismatch");
  // without a rotation: the schema refuses it; naming the same key: refused
  const bodyless = await c.signRecovery(rec2, "recover", { device: nat2.entry });
  assert.equal(await code(() => apply(c.state, bodyless, c.ctx)), "bad_form");
  assert.equal(await code(async () => apply(c.state, await c.signRecovery(rec2, "recover", { device: nat2.entry, recovery_key: { alg: "ed25519", key: b64(rec2.raw) } }), c.ctx)), "bad_form");
  // a browser recovery keeps the browser tier; a later rotate-recovery by that browser device is refused
  const b9 = c.dev("browser"), rec4 = key();
  await c.push(await c.signRecovery(rec2, "recover", { device: b9.entry, recovery_key: { alg: "ed25519", key: b64(rec4.raw) } }));
  assert.equal(c.state.devices.get(b9.id).tier, "browser");
  assert.equal(await code(() => apply(c.state, c.sign(b9, "rotate-recovery", { recovery_key: { alg: "ed25519", key: b64(key().raw) } }), c.ctx)), "device_tier");
  await c.push(c.sign(nat, "rotate-recovery", { recovery_key: { alg: "ed25519", key: b64(key().raw) } }));
  // only the recovery key signs a recover: an enrolled device (even native) can't enroll through it
  const nat3 = c.dev("native");
  assert.equal(await code(() => apply(c.state, c.sign(nat, "recover", { device: nat3.entry, recovery_key: { alg: "ed25519", key: b64(key().raw) } }), c.ctx)), "recovery_key_mismatch");
});

test("removal and policy: tiers rule; no self-removal; a removed device signs nothing more; history still replays", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  const b1 = c.dev("browser");
  await c.push(c.add(nat, b1));
  assert.equal(await code(() => apply(c.state, c.sign(b1, "remove", { remove: nat.id, regrants: [] }), c.ctx)), "device_tier");
  assert.equal(await code(() => apply(c.state, c.sign(b1, "remove", { remove: b1.id, regrants: [] }), c.ctx)), "bad_form");
  await c.push(c.sign(b1, "policy", { policy: { require_native_for_widening: true } }));
  assert.equal(await code(() => apply(c.state, c.sign(b1, "policy", { policy: { require_native_for_widening: false } }), c.ctx)), "device_tier");
  const regrant = { kind: "grant", host: newId(), gen: 7, sha256: sha256b64(new Uint8Array([9])) };
  const r = await c.push(c.sign(nat, "remove", { remove: b1.id, regrants: [regrant] }));
  assert.deepEqual(r.entry.regrants, [regrant]);
  assert.equal(await code(() => apply(c.state, c.sign(b1, "policy", { policy: { require_native_for_widening: true } }), c.ctx)), "device_unknown");
  // the removed device's own earlier entries still verify: history is checked at each predecessor
  assert.equal((await replay(c.entries, c.ctx)).seq, c.state.seq);
  await c.push(c.sign(nat, "policy", { policy: { require_native_for_widening: false } }));
});

test("objects outside the chain: enrolled at chain_seq and still at the head; removal revokes at once; tier policy", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  const b1 = c.dev("browser");
  await c.push(c.add(nat, b1));
  const atAdd = c.state.seq;
  assert.equal(deviceKey(c.state, c.signerOf(b1), atAdd).tier, "browser");
  assert.equal(await code(() => deviceKey(c.state, c.signerOf(b1), atAdd - 1)), "device_unknown", "not yet enrolled then");
  assert.equal(await code(() => deviceKey(c.state, c.signerOf(b1), atAdd + 5)), "device_unknown", "fetch first");
  assert.equal(await code(() => requireTier(c.state, c.state.devices.get(b1.id), true)), "ok", "policy off");
  await c.push(c.sign(nat, "policy", { policy: { require_native_for_widening: true } }));
  assert.equal(await code(() => requireTier(c.state, c.state.devices.get(b1.id), true)), "device_tier");
  assert.equal(await code(() => requireTier(c.state, c.state.devices.get(b1.id), false)), "ok", "narrowing needs no tier");
  await c.push(c.sign(nat, "remove", { remove: b1.id, regrants: [] }));
  assert.equal(await code(() => deviceKey(c.state, c.signerOf(b1), atAdd)), "device_removed", "a grant signed before the removal loses its force");
});

test("pins: a fork, a rollback, a skipped seq and a wrong prev are chain_fork; genesis first and once", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  await c.push(c.sign(nat, "policy", { policy: { require_native_for_widening: true } }));
  const pin = { seq: 1, hash: c.state.head };
  await c.push(c.sign(nat, "policy", { policy: { require_native_for_widening: false } }));
  assert.equal((await replay(c.entries, c.ctx, pin)).seq, 2);
  assert.equal(await code(() => replay(c.entries.slice(0, 1), c.ctx, pin)), "chain_fork", "rollback");
  // another entry at seq 1 (signed honestly, but a different body): a fork against the pin
  const c2 = { ...c };
  const forked = [c.entries[0]];
  let st = (await apply(null, c.entries[0], c.ctx)).state;
  const alt = seal("sb.device-chain.v1", c.signerOf(nat), { fleet: c.fleet, aud: AUD, seq: 1, prev: st.head, op: "policy", at_ms: 2000, auth_time_ms: 2000, policy: { require_native_for_widening: true } }, nat.k);
  forked.push(alt);
  assert.equal(await code(() => replay(forked, c.ctx, pin)), "chain_fork");
  const skip = seal("sb.device-chain.v1", c.signerOf(nat), { fleet: c.fleet, aud: AUD, seq: 5, prev: c.state.head, op: "policy", at_ms: 1, auth_time_ms: 1, policy: { require_native_for_widening: true } }, nat.k);
  assert.equal(await code(() => apply(c.state, skip, c.ctx)), "chain_fork");
  const wrongPrev = seal("sb.device-chain.v1", c.signerOf(nat), { fleet: c.fleet, aud: AUD, seq: 3, prev: pin.hash, op: "policy", at_ms: 1, auth_time_ms: 1, policy: { require_native_for_widening: true } }, nat.k);
  assert.equal(await code(() => apply(c.state, wrongPrev, c.ctx)), "chain_fork");
  assert.equal(await code(() => apply(null, c.entries[1], c.ctx)), "bad_form", "a chain starts with genesis");
  void c2;
});

test("service keys: half-open intervals by chain_seq; historical acks stay verifiable; a replaced key signs no newer ack", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  const s1 = key(), s2 = key(), id1 = newId(), id2 = newId();
  await c.push(c.sign(nat, "service-key", { service_key: { id: id1, alg: "ed25519", key: b64(s1.raw) } }));
  const k1seq = c.state.seq;
  await c.push(c.sign(nat, "policy", { policy: { require_native_for_widening: true } }));
  await c.push(c.sign(nat, "service-key", { service_key: { id: id2, alg: "ed25519", key: b64(s2.raw) } }));
  const k2seq = c.state.seq;
  const sv = (id, k) => ({ kind: "service", id, alg: "ed25519", key: k.key });
  // before and after the rotation (positive), an old ack after the rotation (positive)
  assert.deepEqual(serviceKeyAt(c.state, sv(id1, s1), k1seq + 1), s1.raw);
  assert.deepEqual(serviceKeyAt(c.state, sv(id2, s2), k2seq), s2.raw);
  assert.deepEqual(serviceKeyAt(c.state, sv(id1, s1), k1seq), s1.raw, "historical, after K2 came in");
  // the old key on an ack past its replacement (refused); before any key; a wrong id; past the head
  assert.equal(await code(() => serviceKeyAt(c.state, sv(id1, s1), k2seq)), "bad_signature");
  assert.equal(await code(() => serviceKeyAt(c.state, sv(id1, s1), k1seq - 1)), "bad_signature");
  assert.equal(await code(() => serviceKeyAt(c.state, sv(newId(), s2), k2seq)), "bad_signature");
  assert.equal(await code(() => serviceKeyAt(c.state, sv(id2, s2), k2seq + 1)), "device_unknown");
});

test("the service's auth_time check: a sign-in more than 5 minutes old is stale_auth", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  const e = c.sign(nat, "policy", { policy: { require_native_for_widening: true } });
  assert.equal(await code(() => apply(c.state, e, { ...c.ctx, checkAuthTime: true, now: 1000 + 5 * 60_000 })), "ok");
  assert.equal(await code(() => apply(c.state, e, { ...c.ctx, checkAuthTime: true, now: 1001 + 5 * 60_000 })), "stale_auth");
});

test("a chain is bound to its own fleet and audience: another context can't extend it, and the state is unchanged", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  const before = c.state;
  for (const other of [{ aud: AUD, fleet: newId() }, { aud: "https://sagebrush.space", fleet: c.fleet }]) {
    // a validly signed entry, made for the other context, extending this chain's head
    const body = { fleet: other.fleet, aud: other.aud, seq: 1, prev: before.head, op: "policy", at_ms: 1, auth_time_ms: 1, policy: { require_native_for_widening: true } };
    const bytes = seal("sb.device-chain.v1", c.signerOf(nat), body, nat.k);
    const got = await code(() => apply(before, bytes, other));
    assert.ok(got === "bad_audience" || got === "bad_form", got);
    assert.equal(before.seq, 0, "the state is unchanged");
    assert.equal(before.fleet, c.fleet);
  }
  // the matching context still extends it
  await c.push(c.sign(nat, "policy", { policy: { require_native_for_widening: true } }));
  assert.equal(c.state.seq, 1);
  // a pin of another chain refuses a replay
  assert.equal(await code(() => replay(c.entries, c.ctx, { fleet: newId(), aud: AUD, seq: 0, hash: c.state.hashes[0] })), "chain_fork");
  assert.equal(await code(() => replay(c.entries, c.ctx, { fleet: c.fleet, aud: "https://sagebrush.space", seq: 0, hash: c.state.hashes[0] })), "chain_fork");
  assert.equal((await replay(c.entries, c.ctx, { fleet: c.fleet, aud: AUD, seq: 1, hash: c.state.head })).seq, 1);
});

// ---- the repo op's end and never-reuse (pod-e2e-backup.md K1, repo-key-op.md): repo-end, seq_ended, repoIds, repoStatus
const rid = (i) => i.toString(16).padStart(2, "0").repeat(32);
const fp = (i) => sha256b64(new Uint8Array([i]));
/** A repo or repo-end body's own fields, for one (project, machine). */
const repoBody = (project, machine, repo_id, key_fp, replaces) => ({ project, machine, repo_id, key_fp, ...(replaces === undefined ? {} : { replaces }) });
const endBody = (project, machine, repo_id) => ({ project, machine, repo_id });
const repoOf = (state, project, machine) => state.repos.get(`${project}/${machine}`);

test("repo: bind, re-key, rotate, end, with repos, repoIds and repoStatus at each step; replay gives the same; read-only", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  const b1 = c.dev("browser");
  await c.push(c.add(nat, b1));
  const P = newId(), M = newId();
  assert.equal(repoStatus(c.state, P, M), "never", "an untouched slot");
  assert.equal(repoBinding(c.state, P, M), null);
  assert.equal(checkRepoKey(c.state, P, M, null), "unbound");
  await c.push(c.sign(b1, "repo", repoBody(P, M, rid(1), fp(1))));
  const s1 = c.state.seq;
  assert.deepEqual(repoOf(c.state, P, M), { repo_id: rid(1), key_fp: fp(1), seq: s1, seq_ended: null });
  assert.deepEqual([...c.state.repoIds], [rid(1)]);
  assert.deepEqual(repoStatus(c.state, P, M), { binding: { repo_id: rid(1), key_fp: fp(1), seq: s1 } });
  const afterBind = c.state;
  // a re-key: the same repo_id, a new key_fp, replacing the live binding by its seq
  await c.push(c.sign(nat, "repo", repoBody(P, M, rid(1), fp(2), s1)));
  assert.deepEqual(repoOf(c.state, P, M), { repo_id: rid(1), key_fp: fp(2), seq: s1 + 1, seq_ended: null });
  assert.deepEqual([...c.state.repoIds], [rid(1)]);
  assert.deepEqual(repoStatus(c.state, P, M), { binding: { repo_id: rid(1), key_fp: fp(2), seq: s1 + 1 } });
  assert.equal(repoOf(afterBind, P, M).key_fp, fp(1), "apply copies: the earlier state is unchanged");
  assert.equal(afterBind.repoIds.size, 1);
  // a rotate: a new repo_id replacing the live one
  await c.push(c.sign(b1, "repo", repoBody(P, M, rid(2), fp(3), s1 + 1)));
  assert.deepEqual(repoOf(c.state, P, M), { repo_id: rid(2), key_fp: fp(3), seq: s1 + 2, seq_ended: null });
  assert.deepEqual([...c.state.repoIds], [rid(1), rid(2)]);
  assert.deepEqual(repoStatus(c.state, P, M), { binding: { repo_id: rid(2), key_fp: fp(3), seq: s1 + 2 } });
  assert.equal(checkRepoKey(c.state, P, M, { repo_id: rid(2), key_fp: fp(3) }), "bound");
  // the end: the record stays, ended at this seq; the readers fail closed
  await c.push(c.sign(b1, "repo-end", endBody(P, M, rid(2))));
  assert.deepEqual(repoOf(c.state, P, M), { repo_id: rid(2), key_fp: fp(3), seq: s1 + 2, seq_ended: s1 + 3 });
  assert.ok(Object.isFrozen(repoOf(c.state, P, M)));
  assert.deepEqual([...c.state.repoIds], [rid(1), rid(2)]);
  assert.equal(repoStatus(c.state, P, M), "ended");
  assert.equal(repoBinding(c.state, P, M), null, "an ended record is no binding");
  assert.equal(await code(() => checkRepoKey(c.state, P, M, null)), "not_granted", "an ended record: no fresh init");
  assert.equal(await code(() => checkRepoKey(c.state, P, M, { repo_id: rid(2), key_fp: fp(3) })), "not_granted", "nor the ended repo");
  assert.equal(repoStatus(c.state, P, newId()), "never", "another machine of the project");
  // after an end, a new repository names no replaces
  await c.push(c.sign(nat, "repo", repoBody(P, M, rid(3), fp(4))));
  assert.deepEqual(repoOf(c.state, P, M), { repo_id: rid(3), key_fp: fp(4), seq: s1 + 4, seq_ended: null });
  assert.deepEqual(repoStatus(c.state, P, M), { binding: { repo_id: rid(3), key_fp: fp(4), seq: s1 + 4 } });
  // replay from genesis gives the same repos and repoIds
  const again = await replay(c.entries, c.ctx);
  assert.deepEqual([...again.repos], [...c.state.repos]);
  assert.deepEqual([...again.repoIds], [...c.state.repoIds]);
  // read-only: a published state's repos and repoIds can't change in place
  assert.throws(() => c.state.repos.set(`${P}/${M}`, {}), TypeError);
  assert.throws(() => c.state.repos.delete(`${P}/${M}`), TypeError);
  assert.throws(() => c.state.repos.clear(), TypeError);
  assert.throws(() => c.state.repoIds.add(rid(9)), TypeError);
  assert.throws(() => c.state.repoIds.delete(rid(1)), TypeError);
  assert.throws(() => c.state.repoIds.clear(), TypeError);
  assert.deepEqual([...c.state.repoIds], [rid(1), rid(2), rid(3)]);
  // (genesis starts both empty)
  const g = await replay(c.entries.slice(0, 1), c.ctx);
  assert.deepEqual([g.repos.size, g.repoIds.size], [0, 0]);
  assert.throws(() => g.repoIds.add(rid(9)), TypeError);
});

test("repo: replaces only while live; a repo_id is never reused, on any machine, live or ended; the same binding again", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  const P = newId(), M = newId(), M2 = newId();
  const tried = (extra, op = "repo") => code(() => apply(c.state, c.sign(nat, op, extra), c.ctx));
  await c.push(c.sign(nat, "repo", repoBody(P, M, rid(1), fp(1))));
  const s1 = c.state.seq;
  await c.push(c.sign(nat, "repo", repoBody(P, M2, rid(2), fp(2))));
  assert.equal(await tried(repoBody(P, M, rid(1), fp(1), s1)), "bad_form", "the same repo_id and key_fp");
  assert.equal(await tried(repoBody(P, M, rid(2), fp(5), s1)), "bad_form", "another machine's live repo_id, as a move");
  assert.equal(await tried(repoBody(P, newId(), rid(1), fp(5))), "bad_form", "another machine's live repo_id, on a new machine");
  assert.equal(await tried(repoBody(newId(), M, rid(1), fp(5))), "bad_form", "a repo_id bound in another project");
  assert.equal(await tried(repoBody(P, M, rid(5), fp(5), s1)), "ok", "control: a new repo_id");
  // rotate away from rid(1): it never comes back, as a move here or elsewhere
  await c.push(c.sign(nat, "repo", repoBody(P, M, rid(3), fp(3), s1)));
  const s3 = c.state.seq;
  assert.equal(await tried(repoBody(P, M, rid(1), fp(6), s3)), "bad_form", "a replaced repo_id bound again");
  assert.equal(await tried(repoBody(P, newId(), rid(1), fp(6))), "bad_form", "a replaced repo_id on a new machine");
  await c.push(c.sign(nat, "repo-end", endBody(P, M, rid(3))));
  // the record ended: replaces is refused, and its absence is required
  assert.equal(await tried(repoBody(P, M, rid(4), fp(7), s3)), "bad_form", "replaces naming the ended record's seq");
  assert.equal(await tried(repoBody(P, M, rid(3), fp(7))), "bad_form", "the ended repo_id re-keyed back to life");
  assert.equal(await tried(repoBody(P, M, rid(3), fp(3))), "bad_form", "the ended repo_id and key again");
  assert.equal(await tried(repoBody(P, M, rid(3), fp(7), s3)), "bad_form", "the ended repo_id, replacing the ended seq");
  assert.equal(await tried(repoBody(P, newId(), rid(3), fp(7))), "bad_form", "the ended repo_id on another machine");
  assert.equal(await tried(repoBody(P, M, rid(1), fp(7))), "bad_form", "an earlier repo_id of the machine");
  assert.equal(await tried(repoBody(P, M, rid(2), fp(7))), "bad_form", "the other machine's repo_id");
  assert.equal(await tried(repoBody(P, M, rid(4), fp(7))), "ok", "a new repository after the end, without replaces");
  await c.push(c.sign(nat, "repo", repoBody(P, M, rid(4), fp(7))));
  assert.deepEqual(repoStatus(c.state, P, M), { binding: { repo_id: rid(4), key_fp: fp(7), seq: c.state.seq } });
  // live again: replaces is required again, and names the new seq
  assert.equal(await tried(repoBody(P, M, rid(6), fp(8))), "bad_form", "a live binding, no replaces");
  assert.equal(await tried(repoBody(P, M, rid(6), fp(8), s3)), "bad_form", "a live binding, the ended record's seq");
  assert.equal(await tried(repoBody(P, M, rid(6), fp(8), c.state.seq)), "ok");
});

test("repo-end: only the live binding of that slot, by its repo_id; ended, wrong and empty slots are refused", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  const P = newId(), M = newId(), M2 = newId();
  const end = (p, m, r) => code(() => apply(c.state, c.sign(nat, "repo-end", endBody(p, m, r)), c.ctx));
  assert.equal(await end(P, M, rid(1)), "bad_form", "an empty slot");
  await c.push(c.sign(nat, "repo", repoBody(P, M, rid(1), fp(1))));
  await c.push(c.sign(nat, "repo", repoBody(P, M2, rid(2), fp(2))));
  await c.push(c.sign(nat, "repo", repoBody(P, M, rid(3), fp(3), c.state.seq - 1)));
  assert.equal(await end(P, M, rid(1)), "bad_form", "a replaced repo_id");
  assert.equal(await end(P, M, rid(2)), "bad_form", "another machine's repo_id");
  assert.equal(await end(newId(), M, rid(3)), "bad_form", "the same machine id in another project");
  assert.equal(await end(P, M, rid(9)), "bad_form", "an unknown repo_id");
  await c.push(c.sign(nat, "repo-end", endBody(P, M, rid(3))));
  assert.equal(repoOf(c.state, P, M).seq_ended, c.state.seq, "seq_ended is the repo-end's own seq");
  assert.equal(await end(P, M, rid(3)), "bad_form", "an ended record");
  assert.equal(repoOf(c.state, P, M2).seq_ended, null, "the other machine's binding is untouched");
  assert.deepEqual(repoStatus(c.state, P, M2), { binding: { repo_id: rid(2), key_fp: fp(2), seq: 2 } });
  // (the body is closed: no key_fp, no replaces, a 64-hex repo_id, an id without a slash)
  for (const [what, x] of [["a key_fp", { ...endBody(P, M2, rid(2)), key_fp: fp(2) }], ["a replaces", { ...endBody(P, M2, rid(2)), replaces: 2 }],
    ["a 63-hex repo_id", endBody(P, M2, rid(2).slice(1))], ["no repo_id", { project: P, machine: M2 }], ["a machine with a slash", endBody(P, "a/b", rid(2))]])
    assert.equal(await code(() => apply(c.state, c.sign(nat, "repo-end", x), c.ctx)), "bad_form", what);
  assert.equal(await end(P, M2, rid(2)), "ok");
});

test("repo-end: signed by a live device only (not the recovery key, a bound key, a service key or a removed device); removal leaves the record live", async () => {
  const c = chain(), nat = c.dev("native"), rec = await recoveryKey(newRecoveryCode(), c.fleet);
  await c.genesis(nat, rec);
  const b1 = c.dev("browser");
  await c.push(c.add(nat, b1));
  const P = newId(), M = newId();
  await c.push(c.sign(b1, "repo", repoBody(P, M, rid(1), fp(1))));
  const s1 = c.state.seq;
  // the recovery key is not a device
  assert.equal(await code(async () => apply(c.state, await c.signRecovery(rec, "repo-end", endBody(P, M, rid(1))), c.ctx)), "device_unknown");
  // a bound (public-origin) key and a service key are never chain signers: envelopes made by hand, since seal() won't make them
  const byHand = (kind) => {
    const k = key(), s = { kind, id: newId(), alg: "ed25519", key: k.key };
    const b = { fleet: c.fleet, aud: AUD, seq: c.state.seq + 1, prev: c.state.head, op: "repo-end", at_ms: 1000, auth_time_ms: 1000, ...endBody(P, M, rid(1)) };
    return new TextEncoder().encode(canonText({ v: 1, type: "sb.device-chain.v1", signer: s, body: b, sig: b64(k.sign(signedBytes("sb.device-chain.v1", s, b))) }));
  };
  assert.equal(await code(() => apply(c.state, byHand("bound"), c.ctx)), "bad_signature");
  assert.equal(await code(() => apply(c.state, byHand("service"), c.ctx)), "bad_signature");
  // the binding's own signer removed: the record stays live, and the removed device signs no repo-end
  await c.push(c.sign(nat, "remove", { remove: b1.id, regrants: [] }));
  assert.deepEqual(repoOf(c.state, P, M), { repo_id: rid(1), key_fp: fp(1), seq: s1, seq_ended: null });
  assert.deepEqual(repoStatus(c.state, P, M), { binding: { repo_id: rid(1), key_fp: fp(1), seq: s1 } });
  assert.equal(checkRepoKey(c.state, P, M, { repo_id: rid(1), key_fp: fp(1) }), "bound");
  assert.equal(await code(() => apply(c.state, c.sign(b1, "repo-end", endBody(P, M, rid(1))), c.ctx)), "device_unknown");
  await c.push(c.sign(nat, "repo-end", endBody(P, M, rid(1))));
  assert.equal(repoStatus(c.state, P, M), "ended");
  const again = await replay(c.entries, c.ctx);
  assert.deepEqual([...again.repos], [...c.state.repos]);
  assert.deepEqual([...again.repoIds], [...c.state.repoIds]);
});
