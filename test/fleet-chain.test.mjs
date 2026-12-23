// The device chain (r2.3 §2, §1.7): tiers from the enrolled entry, the recovery key as native, recovery carrying its
// rotation, removal, policy, the predecessor rule for history, pins, forks and rollbacks, the removal rule for
// objects outside the chain, and service keys over half-open intervals.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  FleetError, b64, newId, idOfBytes, sha256b64, keyFromSeed, seal, sealAdd, applyChainEntry as apply, deviceKey, replayChain as replay, requireTier,
  serviceKeyAt, newRecoveryCode, readCode, recoveryKey, showCode,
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

test("the service's auth_time check: a sign-in more than 15 minutes old, or more than 5 minutes ahead, is stale_auth", async () => {
  const c = chain(), nat = c.dev("native"), rec = key();
  await c.genesis(nat, rec);
  const e = c.sign(nat, "policy", { policy: { require_native_for_widening: true } });
  assert.equal(await code(() => apply(c.state, e, { ...c.ctx, checkAuthTime: true, now: 1000 + 15 * 60_000 })), "ok");
  assert.equal(await code(() => apply(c.state, e, { ...c.ctx, checkAuthTime: true, now: 1001 + 15 * 60_000 })), "stale_auth");
  // (the future side is the 5-minute clock skew, not the 15-minute age)
  assert.equal(await code(() => apply(c.state, e, { ...c.ctx, checkAuthTime: true, now: 1000 - 5 * 60_000 })), "ok");
  assert.equal(await code(() => apply(c.state, e, { ...c.ctx, checkAuthTime: true, now: 999 - 5 * 60_000 })), "stale_auth");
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

// ---- what a newer client writes: unsupported_op (update), never bad_form (damaged), and only once the entry is known to
// be signed by the chain's own keys at its next position

const POLICY = { policy: { require_native_for_widening: true } };
/** A fleet of a native device (which signs), a browser one, and a removed one; its recovery key. */
async function fleetOf() {
  const c = chain(), nat = c.dev("native"), b1 = c.dev("browser"), gone = c.dev("browser"), rec = key();
  await c.genesis(nat, rec);
  await c.push(c.add(nat, b1));
  await c.push(c.add(nat, gone));
  await c.push(c.sign(nat, "remove", { remove: gone.id, regrants: [] }));
  const get = (bytes, ctx = c.ctx) => code(() => apply(c.state, bytes, ctx));
  return { c, nat, b1, gone, rec, get };
}
/** An entry's hash, as the next one's `prev` names it (over what its signature covers, not its bytes). */
const hashOf = (bytes) => { const { signer, body } = JSON.parse(new TextDecoder().decode(bytes)); return sha256b64(signedBytes("sb.device-chain.v1", signer, body)); };
const edit = (bytes, fn) => { const e = JSON.parse(new TextDecoder().decode(bytes)); fn(e); return new TextEncoder().encode(canonText(e)); };

test("an unknown op: unsupported_op from any current device or the current recovery key, whatever its fields; the chain doesn't advance", async () => {
  const { c, nat, b1, rec, get } = await fleetOf();
  const before = c.state, bytes = c.sign(nat, "promote", { level: { any: ["thing"] }, device: null });
  assert.equal(await get(bytes), "unsupported_op");
  assert.equal(await get(c.sign(b1, "promote", {})), "unsupported_op", "a browser device");
  assert.equal(await get(await c.signRecovery(rec, "promote", {})), "unsupported_op", "the recovery key");
  assert.equal(await get(c.sign(nat, "constructor", {})), "unsupported_op", "a well-formed name, never an object's own property");
  // (never skipped: a chain holding it is refused whole, with or without a pin before it, and what follows doesn't apply)
  const after = seal("sb.device-chain.v1", c.signerOf(nat), { fleet: c.fleet, aud: AUD, seq: before.seq + 2, prev: hashOf(bytes), op: "policy", at_ms: 1, auth_time_ms: 1, ...POLICY }, nat.k);
  for (const pin of [null, { seq: before.seq, hash: before.head }]) assert.equal(await code(() => replay([...c.entries, bytes, after], c.ctx, pin)), "unsupported_op");
  assert.equal(await get(after), "chain_fork");
  assert.equal(c.state, before);
  assert.deepEqual([before.seq, before.hashes.length], [3, 4]);
  await c.push(c.sign(nat, "policy", POLICY)); // (the state it was refused against still extends)
});

test("an unknown op whose signer, signature or place doesn't check says nothing about a version", async () => {
  const { c, nat, b1, gone, get } = await fleetOf();
  const good = c.sign(nat, "promote", {});
  assert.equal(await get(edit(good, (e) => { e.sig = b64(new Uint8Array(64)); })), "bad_signature");
  assert.equal(await get(edit(good, (e) => { e.body.level = 2; })), "bad_signature", "changed after signing");
  assert.equal(await get(c.sign({ id: nat.id, k: { ...b1.k, key: nat.k.key } }, "promote", {})), "bad_signature", "another key in the device's name");
  assert.equal(await get(c.sign(gone, "promote", {})), "device_unknown", "a removed device");
  assert.equal(await get(c.sign(c.dev("native"), "promote", {})), "device_unknown", "a device never enrolled");
  assert.equal(await get(await c.signRecovery(key(), "promote", {})), "recovery_key_mismatch", "another recovery key");
  assert.equal(await get(c.sign(nat, "promote", { seq: c.state.seq + 2 })), "chain_fork");
  assert.equal(await get(c.sign(nat, "promote", { seq: c.state.seq })), "chain_fork");
  assert.equal(await get(c.sign(nat, "promote", { prev: c.state.hashes[0] })), "chain_fork");
  // (the service's sign-in check holds for it too)
  assert.equal(await get(good, { ...c.ctx, checkAuthTime: true, now: 1001 + 15 * 60_000 }), "stale_auth");
  assert.equal(await get(good, { ...c.ctx, checkAuthTime: true, now: 1000 }), "unsupported_op");
});

test("an op that couldn't be one, or an unknown op without the fields every op has, is a damaged entry", async () => {
  const { c, nat, get } = await fleetOf();
  for (const op of ["__proto__", "hasOwnProperty", "Promote", "", " promote", "promote\n", "9x", "a".repeat(33), 7, null, true, ["policy"], {}]) assert.equal(await get(c.sign(nat, op, {})), "bad_form", JSON.stringify(op));
  assert.equal(await get(c.sign(nat, "a".repeat(32), {})), "unsupported_op");
  for (const f of ["op", "seq", "prev", "at_ms", "auth_time_ms"]) {
    const { [f]: _, ...body } = JSON.parse(new TextDecoder().decode(c.sign(nat, "promote", {}))).body;
    assert.equal(await get(seal("sb.device-chain.v1", c.signerOf(nat), body, nat.k)), "bad_form", `no ${f}`);
  }
  for (const bad of [{ seq: "4" }, { seq: -1 }, { prev: 7 }, { at_ms: "1000" }, { auth_time_ms: -1 }]) assert.equal(await get(c.sign(nat, "promote", bad)), "bad_form", JSON.stringify(bad));
});

test("an unknown field beside a known op's own: unsupported_op; a missing, bad or misplaced known field stays bad_form", async () => {
  const { c, nat, b1, gone, rec, get } = await fleetOf();
  const before = c.state;
  assert.equal(await get(c.sign(nat, "policy", { ...POLICY, why: 1 })), "unsupported_op");
  assert.equal(await get(c.sign(nat, "policy", { ...POLICY, constructor: 1 })), "unsupported_op");
  assert.equal(await get(edit(c.sign(nat, "policy", { ...POLICY, why: 1 }), (e) => { e.body.why = 2; })), "bad_signature");
  assert.equal(await get(c.sign(gone, "policy", { ...POLICY, why: 1 })), "device_unknown");
  assert.equal(await get(c.sign(nat, "policy", { ...POLICY, why: 1, seq: 9 })), "chain_fork");
  assert.equal(await get(c.sign(nat, "policy", { why: 1 })), "bad_form", "its own field missing");
  assert.equal(await get(c.sign(nat, "policy", { policy: { require_native_for_widening: 1 }, why: 1 })), "bad_form", "its own field malformed");
  assert.equal(await get(c.sign(nat, "policy", { ...POLICY, remove: b1.id })), "bad_form", "another op's field");
  assert.equal(await get(c.sign(nat, "policy", { ...POLICY, remove: b1.id, why: 1 })), "bad_form", "another op's field beside an unknown one");
  assert.equal(await get(c.sign(nat, "policy", { policy: { ...POLICY.policy, why: 1 } })), "bad_form", "inside a known field");
  assert.equal(await get(c.sign(nat, "genesis", { device: nat.entry, recovery_key: { alg: "ed25519", key: b64(rec.raw) }, why: 1 })), "bad_form", "one genesis");
  // (a known op keeps its signer kind, and an add its second signature)
  const nd = c.dev("browser"), recover = { device: nd.entry, recovery_key: { alg: "ed25519", key: b64(key().raw) }, why: 1 };
  assert.equal(await get(await c.signRecovery(rec, "policy", { ...POLICY, why: 1 })), "device_unknown");
  assert.equal(await get(await c.signRecovery(rec, "recover", recover)), "unsupported_op");
  assert.equal(await get(c.sign(nat, "recover", recover)), "recovery_key_mismatch");
  const body = { ...JSON.parse(new TextDecoder().decode(c.add(nat, nd))).body, why: 1 };
  assert.equal(await get(sealAdd(c.signerOf(nat), body, nat.k, nd.k)), "unsupported_op");
  assert.equal(await get(sealAdd(c.signerOf(nat), body, nat.k, b1.k)), "bad_signature");
  assert.equal(c.state, before);
});

test("genesis: a chain never starts with an unknown op; an unknown field on a genesis is unsupported_op once its device's signature holds", async () => {
  const c = chain(), d = c.dev("native"), rec = key(), first = (op, extra, k = d.k) => seal("sb.device-chain.v1", c.signerOf(d),
    { fleet: c.fleet, aud: AUD, seq: 0, prev: "", op, at_ms: 1000, auth_time_ms: 1000, device: d.entry, recovery_key: { alg: "ed25519", key: b64(rec.raw) }, ...extra }, k);
  const get = (bytes) => code(() => apply(null, bytes, c.ctx));
  assert.equal(await get(first("genesis", {})), "ok");
  assert.equal(await get(first("promote", {})), "bad_form");
  assert.equal(await get(first("genesis", { why: 1 })), "unsupported_op");
  assert.equal(await get(first("genesis", { why: 1 }, key())), "bad_signature");
  assert.equal(await get(first("genesis", { why: 1, seq: 1 })), "chain_fork");
  assert.equal(await get(first("genesis", { why: 1, recovery_key: null })), "bad_form");
  assert.equal(await get(first("genesis", { why: 1, recovery_key: null }, key())), "bad_form", "its form is checked before the key it names is used");
  assert.equal(await get(first("genesis", { remove: d.id })), "bad_form");
});

// ---- the pin comes before what this version can't read: a fork or a rollback is never reported as "update"

test("a pin: unsupported_op only when the pinned entry is on the chain shown; else chain_fork, with what the chain has there", async () => {
  const { c, nat } = await fleetOf();
  const at = (seq, prev, op, extra = {}) => seal("sb.device-chain.v1", c.signerOf(nat), { fleet: c.fleet, aud: AUD, seq, prev, op, at_ms: 2000, auth_time_ms: 2000, ...extra }, nat.k);
  const seen = async (entries, pin) => { try { await replay(entries, c.ctx, pin); return "ok"; } catch (e) { return e.seen ? [e.code, e.seen.seq, e.seen.hash] : e.code; } };
  const H = c.state.hashes, other = "A".repeat(43), newer = at(4, H[3], "promote"), nh = hashOf(newer), after = at(5, nh, "policy", POLICY), all = [...c.entries, newer, after];
  // the pin before the entry
  for (let seq = 0; seq <= 3; seq++) {
    assert.equal(await seen(all, { seq, hash: H[seq] }), "unsupported_op", `pinned at ${seq}`);
    assert.deepEqual(await seen(all, { seq, hash: other }), ["chain_fork", seq, H[seq]], `another entry pinned at ${seq}`);
  }
  // the pin at it, and past it
  assert.equal(await seen(all, { seq: 4, hash: nh }), "unsupported_op");
  assert.equal(await seen(all, { seq: 5, hash: hashOf(after) }), "unsupported_op");
  assert.deepEqual(await seen(all, { seq: 4, hash: H[3] }), ["chain_fork", 4, nh]);
  assert.deepEqual(await seen(all, { seq: 5, hash: other }), ["chain_fork", 5, hashOf(after)]);
  // the pin not reached: a rollback
  assert.deepEqual(await seen(all, { seq: 6, hash: other }), ["chain_fork", 5, hashOf(after)]);
  assert.deepEqual(await seen(all.slice(0, 5), { seq: 5, hash: hashOf(after) }), ["chain_fork", 4, nh]);
  // the pinned entries put back after a rewrite don't follow it; there's no other entry at the pin to record
  const early = at(2, H[1], "promote"), eh = hashOf(early);
  assert.equal(await seen([...c.entries.slice(0, 2), early, c.entries[3]], { seq: 3, hash: H[3] }), "chain_fork");
  assert.deepEqual(await seen([...c.entries.slice(0, 2), early], { seq: 3, hash: H[3] }), ["chain_fork", 2, eh]);
  // an entry that can't be parsed hides no fork before it, and stays damage after the pin
  const bad = [...c.entries, new TextEncoder().encode("{}")];
  assert.deepEqual(await seen(bad, { seq: 3, hash: other }), ["chain_fork", 3, H[3]]);
  assert.equal(await seen(bad, { seq: 3, hash: H[3] }), "bad_form");
  // the plain fork and rollback say what they saw too
  assert.deepEqual(await seen(c.entries, { seq: 1, hash: other }), ["chain_fork", 1, H[1]]);
  assert.deepEqual(await seen(c.entries.slice(0, 2), { seq: 3, hash: H[3] }), ["chain_fork", 1, H[1]]);
});

test("a pin at a genesis of a newer version's: unsupported_op for the pinned one, chain_fork for any other", async () => {
  const c = chain(), rec = key(), first = (d) => seal("sb.device-chain.v1", c.signerOf(d), { fleet: c.fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1000, auth_time_ms: 1000, device: { ...d.entry, tier: "mobile" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, d.k);
  const mine = first(c.dev("native")), theirs = first(c.dev("native")), pin = { seq: 0, hash: hashOf(mine) };
  assert.equal(await code(() => replay([mine], c.ctx, pin)), "unsupported_op");
  assert.equal(await code(() => replay([theirs], c.ctx, pin)), "chain_fork");
  assert.equal(await code(() => replay([theirs], c.ctx)), "unsupported_op");
});

test("an unknown device tier: unsupported_op, whoever signs; it never enters a state, and the rest of the entry still holds", async () => {
  const { c, nat, b1, rec, get } = await fleetOf();
  const before = c.state, nd = c.dev("browser"), rk = { alg: "ed25519", key: b64(key().raw) };
  const body = (by, device) => ({ ...JSON.parse(new TextDecoder().decode(c.add(by, nd))).body, device });
  const add = (by, tier, k = nd.k, more = {}) => sealAdd(c.signerOf(by), body(by, { ...nd.entry, tier, ...more }), by.k, k);
  assert.equal(await get(add(nat, "browser")), "ok");
  for (const tier of ["mobile", "constructor", "a".repeat(32)]) for (const by of [nat, b1]) assert.equal(await get(add(by, tier)), "unsupported_op", tier);
  for (const tier of ["Mobile", "", "__proto__", "hasOwnProperty", " native", "native ", "a".repeat(33), 1, null, true, ["native"], {}]) assert.equal(await get(add(nat, tier)), "bad_form", JSON.stringify(tier));
  const { tier: _, ...none } = nd.entry;
  assert.equal(await get(sealAdd(c.signerOf(nat), body(nat, none), nat.k, nd.k)), "bad_form", "no tier");
  assert.equal(await get(add(nat, "mobile", nat.k)), "bad_signature", "not countersigned by the new device");
  assert.equal(await get(add(nat, "mobile", nd.k, { alg: "p256" })), "bad_form");
  assert.equal(await get(add(nat, "mobile", nd.k, { why: 1 })), "bad_form");
  const recover = { device: { ...nd.entry, tier: "mobile" }, recovery_key: rk };
  assert.equal(await get(await c.signRecovery(rec, "recover", recover)), "unsupported_op");
  assert.equal(await get(c.sign(nat, "recover", recover)), "recovery_key_mismatch");
  assert.equal(await get(await c.signRecovery(rec, "recover", { device: recover.device })), "bad_form", "its recovery key missing");
  assert.equal(c.state, before);
  assert.deepEqual([...before.devices.values()].map((d) => d.tier), ["native", "browser", "browser"]);
});

test("an unknown key purpose in a bind: unsupported_op, and nothing is bound; an unknown alg or a malformed key stays bad_form", async () => {
  const { c, nat, get } = await fleetOf();
  const before = c.state, k1 = { purpose: "channel-sign", alg: "ed25519", key: b64(key().raw) }, k2 = { purpose: "approve", alg: "ed25519", key: b64(key().raw) };
  const bind = (bound, more = {}) => get(c.sign(nat, "bind", { binding: newId(), device: nat.id, bound, not_after_ms: 2000, request: b64(key().raw), ...more }));
  assert.equal(await bind([k1]), "ok");
  for (const bound of [[k2], [k1, k2], [k2, k1], [{ ...k2, alg: "x25519" }], [{ ...k2, purpose: "constructor" }], [k1, k2, { ...k2, purpose: "other" }]]) assert.equal(await bind(bound), "unsupported_op", JSON.stringify(bound));
  for (const purpose of ["Approve", "", "__proto__", "hasOwnProperty", "approve ", "a".repeat(33), 1, null, ["approve"]]) assert.equal(await bind([k1, { ...k2, purpose }]), "bad_form", JSON.stringify(purpose));
  const { purpose: _, ...none } = k2;
  for (const bad of [none, { ...k2, alg: "p256" }, { ...k2, key: "x" }, { ...k2, why: 1 }, null, "approve"]) assert.equal(await bind([k1, bad]), "bad_form", JSON.stringify(bad));
  assert.equal(await bind([k2, { ...k1, key: "x" }]), "bad_form", "a malformed key beside it");
  assert.equal(await bind([k1, k2, k2, k2]), "bad_form", "four keys");
  assert.equal(await bind([k2], { request: "x" }), "bad_form", "another field malformed");
  assert.equal(c.state, before);
  assert.equal(before.bindings.size, 0);
});
