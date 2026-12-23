// Builds test/fixtures/fleet-fixtures.json: the shared vectors every fleet-protocol implementation (this package, the
// page's mirror, the Python verifier) must pass (design agent-autonomous-schemas.md r2.4 §9). Deterministic: fixed
// seeds, ids and times, so a rebuild is byte-identical; test/fleet-fixtures.test.mjs checks that and runs every case.
//
//   node test/make-fleet-fixtures.mjs > test/fixtures/fleet-fixtures.json
//
// Each case gives its inputs as exact bytes or JSON, and its expected result: "ok" or a reason code from
// schema/fleet/reasons.json. Stateful cases carry everything a verifier needs (the chain entries, the context).

import { b64, enc, idOfBytes, canonText, keyFromSeed, seal, sealAdd, signedBytes, FREEZE, hostFingerprint, fleetFingerprint, showFingerprint, preimageHash, sha256b64,
  deriveKeyPair, hpkeSeal, sealHostCandidates, pairAllowed } from "../lib/fleet/index.mjs";

import { createHash } from "node:crypto";

const AUD = "https://dev.sagebrush.space";
const NOW = 1_800_000_000_000;
const txt = (bytes) => new TextDecoder().decode(bytes);
const id = (n) => idOfBytes(Uint8Array.from({ length: 16 }, (_, i) => (n * 31 + i * 7) & 255));
const seed = (n) => Uint8Array.from({ length: 32 }, (_, i) => (n * 13 + i) & 255);
const hex = (s) => Uint8Array.from(Buffer.from(s, "hex"));

export async function build() {
  const keys = {};
  const key = (name, s) => {
    const k = keyFromSeed(s);
    keys[name] = { seed: Buffer.from(s).toString("hex"), public: b64(k.raw), key_id: k.key };
    return k;
  };
  const rfc = key("rfc8032-1", hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
  const N = key("device-native", seed(1)), B = key("device-browser", seed(2)), R = key("recovery", seed(3)), R2 = key("recovery-2", seed(4));
  const N2 = key("device-native-2", seed(5)), H = key("host", seed(6)), S1 = key("service-1", seed(7)), S2 = key("service-2", seed(8));
  const fleet = id(1), nId = id(2), bId = id(3), n2Id = id(4), host = id(5), agent = id(6), tag = id(7), s1Id = id(8), s2Id = id(9);
  const ids = { fleet, device_native: nId, device_browser: bId, device_native_2: n2Id, host, agent, tag, service_1: s1Id, service_2: s2Id };
  const ctx = { aud: AUD, fleet };
  const dev = (k, did, tier) => ({ id: did, alg: "ed25519", key: b64(k.raw), name: tier, tier });
  const signer = (k, did) => ({ kind: "device", id: did, alg: "ed25519", key: k.key });

  // ---- 1. canonical bytes (§1.2): received bytes must be exactly canon(JSON.parse(bytes))
  const canonical = [
    ["sorted keys", '{"a":1,"b":"x"}', "ok"],
    ["UTF-16 key order (astral before U+FFFF)", '{"😀":2,"￿":1}', "ok"],
    ["safe-integer endpoints", `{"a":${2 ** 53 - 1},"b":${-(2 ** 53 - 1)}}`, "ok"],
    ["supplementary-plane text", '{"a":"😀𝄞"}', "ok"],
    ["unsorted keys", '{"b":"x","a":1}', "bad_form"],
    ["whitespace", '{"a":1, "b":"x"}', "bad_form"],
    ["duplicate key", '{"a":1,"a":2}', "bad_form"],
    ["duplicate key by escape", '{"a":1,"\\u0061":2}', "bad_form"],
    ["a float", '{"a":1.5}', "bad_form"],
    ["an integer written as a float", '{"a":1.0}', "bad_form"],
    ["an exponent", '{"a":1e0}', "bad_form"],
    ["minus zero", '{"a":-0}', "bad_form"],
    ["one past the safe integers", `{"a":${2 ** 53}}`, "bad_form"],
    ["an escaped plain character", '{"a":"\\u00e9"}', "bad_form"],
    ["a lone surrogate", '{"a":"\\ud800"}', "bad_form"],
  ].map(([name, text, expect]) => ({ name, bytes_b64: b64(enc(text)), expect }));
  canonical.push({ name: "invalid UTF-8", bytes_b64: b64(Uint8Array.from([0x7b, 0x22, 0x61, 0x22, 0x3a, 0x22, 0xff, 0x22, 0x7d])), expect: "bad_form" });
  canonical.push({ name: "a byte-order mark", bytes_b64: b64(Uint8Array.from([0xef, 0xbb, 0xbf, ...enc('{"a":1}')])), expect: "bad_form" });

  // ---- 2. base64url and ids (§1.1, §1.2)
  const base64url = [
    { name: "32 bytes", value: "A".repeat(43), len: 32, expect: "ok" },
    { name: "a non-zero pad bit", value: "A".repeat(42) + "B", len: 32, expect: "bad_form" },
    { name: "padding", value: "A".repeat(43) + "=", len: 32, expect: "bad_form" },
    { name: "too long", value: "A".repeat(44), len: 32, expect: "bad_form" },
    { name: "standard base64", value: "A".repeat(42) + "+", len: 32, expect: "bad_form" },
    { name: "64 bytes", value: "A".repeat(86), len: 64, expect: "ok" },
    { name: "64 bytes, a non-zero pad bit", value: "A".repeat(85) + "B", len: 64, expect: "bad_form" },
    { name: "16 bytes", value: "A".repeat(22), len: 16, expect: "ok" },
  ];
  const idCases = [
    { value: "a".repeat(26), expect: "ok" }, { value: "7".repeat(25) + "4", expect: "ok" }, { value: id(42), expect: "ok" },
    { value: "a".repeat(25) + "b", expect: "bad_form" }, { value: "A".repeat(26), expect: "bad_form" }, { value: "a".repeat(27), expect: "bad_form" },
  ];

  // ---- 3. Ed25519 (§1.4): strict, the same answer on every runtime
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;
  const sig0 = rfc.sign(new Uint8Array(0));
  let S = 0n; for (let i = 63; i >= 32; i--) S = (S << 8n) | BigInt(sig0[i]);
  const big = Uint8Array.from(sig0); { let n = S + L; for (let i = 32; i < 64; i++) { big[i] = Number(n & 255n); n >>= 8n; } }
  const ident = new Uint8Array(32); ident[0] = 1;
  const forged = new Uint8Array(64); forged.set(ident, 0);
  const pNoncanon = Uint8Array.from(new Uint8Array(32).fill(255)); pNoncanon[31] = 0x7f; pNoncanon[0] = 0xed; // (y = p: not canonical)
  const badR = Uint8Array.from(sig0); badR.set(pNoncanon, 0);
  const ed25519 = [
    { name: "RFC 8032 test 1", public: keys["rfc8032-1"].public, msg_b64: "", sig: b64(sig0), expect: true },
    { name: "S + L", public: keys["rfc8032-1"].public, msg_b64: "", sig: b64(big), expect: false },
    { name: "a small-order key's forgery (Node 20/22 accept it alone)", public: b64(ident), msg_b64: b64(enc("any message")), sig: b64(forged), expect: false },
    { name: "a non-canonical R", public: keys["rfc8032-1"].public, msg_b64: "", sig: b64(badR), expect: false },
    { name: "a non-canonical key (y = p)", public: b64(pNoncanon), msg_b64: "", sig: b64(sig0), expect: false },
    { name: "another message", public: keys["rfc8032-1"].public, msg_b64: b64(enc("x")), sig: b64(sig0), expect: false },
  ];

  // ---- 4. the device chain (§2): one honest chain, then refused extensions of it
  const entries = [];
  let head = "", seq = 0;
  const body = (op, extra) => ({ fleet, aud: AUD, seq, prev: head, op, at_ms: NOW, auth_time_ms: NOW, ...extra });
  const push = (bytes) => { entries.push(txt(bytes)); head = sha256b64(signedBytes("sb.device-chain.v1", JSON.parse(txt(bytes)).signer, JSON.parse(txt(bytes)).body)); seq++; return bytes; };
  push(seal("sb.device-chain.v1", signer(B, bId), body("genesis", { device: dev(B, bId, "browser"), recovery_key: { alg: "ed25519", key: b64(R.raw) } }), B));
  push(seal("sb.device-chain.v1", { kind: "recovery", id: fleet, alg: "ed25519", key: R.key }, body("recover", { device: dev(N, nId, "native"), recovery_key: { alg: "ed25519", key: b64(R2.raw) } }), R));
  push(sealAdd(signer(N, nId), body("add", { device: dev(N2, n2Id, "native") }), N, N2));
  push(seal("sb.device-chain.v1", signer(N, nId), body("service-key", { service_key: { id: s1Id, alg: "ed25519", key: b64(S1.raw) } }), N));
  const s1Seq = seq - 1;
  push(seal("sb.device-chain.v1", signer(N, nId), body("policy", { policy: { require_native_for_widening: true } }), N));
  push(seal("sb.device-chain.v1", signer(N, nId), body("service-key", { service_key: { id: s2Id, alg: "ed25519", key: b64(S2.raw) } }), N));
  const s2Seq = seq - 1;
  const honest = [...entries];
  const headAt = { seq: seq - 1, hash: head };
  const next = (by, byId, op, extra, kind = "device") => txt(seal("sb.device-chain.v1",
    kind === "recovery" ? { kind: "recovery", id: fleet, alg: "ed25519", key: by.key } : signer(by, byId), body(op, extra), by));
  const chain = [
    { name: "the honest chain replays", entries: honest, expect: "ok" },
    { name: "a browser device adds a native one", entries: honest, append: txt(sealAdd(signer(B, bId), body("add", { device: dev(key("x1", seed(20)), id(20), "native") }), B, keyFromSeed(seed(20)))), expect: "device_tier" },
    { name: "a browser device rotates the recovery key", entries: honest, append: next(B, bId, "rotate-recovery", { recovery_key: { alg: "ed25519", key: b64(keyFromSeed(seed(21)).raw) } }), expect: "device_tier" },
    { name: "a browser device turns the native policy off", entries: honest, append: next(B, bId, "policy", { policy: { require_native_for_widening: false } }), expect: "device_tier" },
    { name: "a browser device removes a native one", entries: honest, append: next(B, bId, "remove", { remove: nId, regrants: [] }), expect: "device_tier" },
    { name: "a device removes itself", entries: honest, append: next(N, nId, "remove", { remove: nId, regrants: [] }), expect: "bad_form" },
    { name: "the spent recovery key signs a recover", entries: honest, append: next(R, null, "recover", { device: dev(keyFromSeed(seed(22)), id(22), "native"), recovery_key: { alg: "ed25519", key: b64(keyFromSeed(seed(23)).raw) } }, "recovery"), expect: "recovery_key_mismatch" },
    { name: "a device signs a recover", entries: honest, append: next(N, nId, "recover", { device: dev(keyFromSeed(seed(24)), id(24), "native"), recovery_key: { alg: "ed25519", key: b64(keyFromSeed(seed(25)).raw) } }), expect: "recovery_key_mismatch" },
    { name: "a native device removes the browser one", entries: honest, append: next(N, nId, "remove", { remove: bId, regrants: [] }), expect: "ok" },
    { name: "a rollback behind the pin", entries: honest.slice(0, 3), pin: { fleet, aud: AUD, ...headAt }, expect: "chain_fork" },
    { name: "a pin of another fleet", entries: honest, pin: { fleet: id(99), aud: AUD, ...headAt }, expect: "chain_fork" },
    { name: "the matching pin", entries: honest, pin: { fleet, aud: AUD, ...headAt }, expect: "ok" },
  ];
  // (a skipped seq: an entry signed for seq + 1)
  { const save = seq; seq = save + 1; chain.push({ name: "a skipped seq", entries: honest, append: next(N, nId, "policy", { policy: { require_native_for_widening: true } }), expect: "chain_fork" }); seq = save; }
  // (what only a newer client writes: unsupported_op once its signer, signature and place are checked, else as any entry)
  {
    const own = { policy: { require_native_for_widening: true } };
    const forged = (t) => { const e = JSON.parse(t); e.sig = b64(new Uint8Array(64)); return canonText(e); };
    const add = (name, append, expect) => chain.push({ name, entries: honest, append, expect });
    add("an unknown op by a current device", next(N, nId, "promote", { level: 1 }), "unsupported_op");
    add("an unknown op by the recovery key", next(R2, null, "promote", {}, "recovery"), "unsupported_op");
    add("an unknown op by the spent recovery key", next(R, null, "promote", {}, "recovery"), "recovery_key_mismatch");
    add("an unknown op by a device not in the chain", next(H, id(26), "promote", {}), "device_unknown");
    add("an unknown op with a bad signature", forged(next(N, nId, "promote", {})), "bad_signature");
    add("an unknown op on another predecessor", next(N, nId, "promote", { prev: "A".repeat(43) }), "chain_fork");
    add("an unknown op named like an object's own property", next(N, nId, "constructor", {}), "unsupported_op");
    add("an op that couldn't be one", next(N, nId, "__proto__", {}), "bad_form");
    add("an op that isn't a string", next(N, nId, ["policy"], own), "bad_form");
    add("an unknown op without a sign-in time", next(N, nId, "promote", { auth_time_ms: null }), "bad_form");
    add("an unknown field on a known op", next(N, nId, "policy", { ...own, why: 1 }), "unsupported_op");
    add("an unknown field on a known op, its own field missing", next(N, nId, "policy", { why: 1 }), "bad_form");
    add("another op's field on a known op", next(N, nId, "policy", { ...own, remove: bId }), "bad_form");
    add("an unknown field on a device's op, by the recovery key", next(R2, null, "policy", { ...own, why: 1 }, "recovery"), "device_unknown");
    add("an unknown field on an add the new device didn't countersign", txt(sealAdd(signer(N, nId), body("add", { device: dev(keyFromSeed(seed(27)), id(27), "native"), why: 1 }), N, N2)), "bad_signature");
    // (a device tier this version doesn't know, in the three ops that enroll a device)
    const K = keyFromSeed(seed(28)), of = (tier, more = {}) => ({ device: { ...dev(K, id(28), "native"), tier, ...more } }), rk = { recovery_key: { alg: "ed25519", key: b64(keyFromSeed(seed(29)).raw) } };
    const adds = (by, byId, extra, co = K) => txt(sealAdd(signer(by, byId), body("add", extra), by, co));
    add("an add of an unknown device tier", adds(N, nId, of("mobile")), "unsupported_op");
    add("an add of an unknown device tier, by a browser device", adds(B, bId, of("mobile")), "unsupported_op");
    add("an add of an unknown device tier the new device didn't countersign", adds(N, nId, of("mobile"), N2), "bad_signature");
    add("an add of an unknown device tier, by the recovery key", txt(sealAdd({ kind: "recovery", id: fleet, alg: "ed25519", key: R2.key }, body("add", of("mobile")), R2, K)), "device_unknown");
    add("a recovery to an unknown device tier", next(R2, null, "recover", { ...of("mobile"), ...rk }, "recovery"), "unsupported_op");
    add("a device tier named like an object's own property", adds(N, nId, of("constructor")), "unsupported_op");
    for (const [what, tier] of [["in capitals", "Native"], ["empty", ""], ["a number", 2], ["null", null], ["a list", ["native"]], ["__proto__", "__proto__"]]) add(`a device tier that couldn't be one: ${what}`, adds(N, nId, of(tier)), "bad_form");
    add("an unknown device tier beside an unknown field of the device", adds(N, nId, of("mobile", { why: 1 })), "bad_form");
    add("an unknown device tier beside a malformed name", adds(N, nId, of("mobile", { name: "" })), "bad_form");
  }
  // (the pin comes first: unsupported_op only when the pinned entry is on the chain shown, else the fork or rollback it is)
  {
    const hashOf = (t) => sha256b64(signedBytes("sb.device-chain.v1", JSON.parse(t).signer, JSON.parse(t).body));
    const at = (s, h, by, byId, op, extra) => { const save = [seq, head]; [seq, head] = [s, h]; const t = next(by, byId, op, extra); [seq, head] = save; return t; };
    const hashes = honest.map(hashOf), n = honest.length, other = "A".repeat(43), on = { require_native_for_widening: true };
    const newer = next(N, nId, "promote", {}), after = at(n + 1, hashOf(newer), N, nId, "policy", { policy: on });
    const early = at(3, hashes[2], N, nId, "promote", {}), spoiled = honest[n - 1] + " ";
    const X = keyFromSeed(seed(30)), xId = id(30), xg = (extra) => at(0, "", X, xId, "genesis", { device: dev(X, xId, "native"), recovery_key: { alg: "ed25519", key: b64(X.raw) }, ...extra });
    const own = xg({}), ownNewer = at(1, hashOf(own), X, xId, "promote", {}), tiered = xg({ device: dev(X, xId, "mobile") });
    const pin = (s, h) => ({ fleet, aud: AUD, seq: s, hash: h }), top = pin(n - 1, hashes[n - 1]);
    const add = (name, es, p, expect) => chain.push({ name: `pin: ${name}`, entries: es, ...(p ? { pin: p } : {}), expect });
    add("a newer entry after the pinned head", [...honest, newer], top, "unsupported_op");
    add("a newer entry after an earlier pin", [...honest, newer], pin(2, hashes[2]), "unsupported_op");
    add("a newer entry after a fork", [...honest, newer], pin(n - 1, other), "chain_fork");
    add("a newer entry after an earlier fork", [...honest, newer], pin(2, other), "chain_fork");
    add("a malformed entry after a fork", [...honest.slice(0, n - 1), spoiled], pin(2, other), "chain_fork");
    add("a malformed entry after the pin", [...honest.slice(0, n - 1), spoiled], pin(2, hashes[2]), "bad_form");
    add("a rollback with a newer entry before the pin", [...honest.slice(0, 3), early], top, "chain_fork");
    add("a rollback with a newer entry, filled up with the pinned entries", [...honest.slice(0, 3), early, ...honest.slice(4)], top, "chain_fork");
    add("on a newer entry (a newer version verified it)", [...honest, newer], pin(n, hashOf(newer)), "unsupported_op");
    add("on a newer entry, another one shown there", [...honest, newer], pin(n, other), "chain_fork");
    add("past a newer entry", [...honest, newer, after], pin(n + 1, hashOf(after)), "unsupported_op");
    add("past a newer entry, another hash there", [...honest, newer, after], pin(n + 1, hashOf(newer)), "chain_fork");
    add("past a newer entry, a chain that stops short", [...honest, newer], pin(n + 1, hashOf(after)), "chain_fork");
    add("a chain of the server's own making with its own newer entry", [own, ownNewer], pin(0, hashes[0]), "chain_fork");
    add("a chain of the server's own making with its own newer entry, shorter than the pin", [own, ownNewer], top, "chain_fork");
    add("a chain of the server's own making with its own newer entry, with no pin to tell", [own, ownNewer], null, "unsupported_op");
    add("a genesis of the server's own of a newer tier", [tiered], pin(0, hashes[0]), "chain_fork");
    add("a genesis of the server's own of a newer tier, under a later pin", [tiered], top, "chain_fork");
    add("a genesis of the server's own of a newer tier, with no pin to tell", [tiered], null, "unsupported_op");
  }

  // ---- 5. service keys over half-open intervals (§1.7)
  const sv = (sid, k) => ({ kind: "service", id: sid, alg: "ed25519", key: k.key });
  const service_keys = [
    { name: "key 1 inside its interval", chain_seq: s1Seq + 1, signer: sv(s1Id, S1), expect: "ok" },
    { name: "key 2 after the rotation", chain_seq: s2Seq, signer: sv(s2Id, S2), expect: "ok" },
    { name: "an old ack after the rotation", chain_seq: s1Seq, signer: sv(s1Id, S1), expect: "ok" },
    { name: "the old key past its replacement", chain_seq: s2Seq, signer: sv(s1Id, S1), expect: "bad_signature" },
    { name: "before any key", chain_seq: s1Seq - 1, signer: sv(s1Id, S1), expect: "bad_signature" },
    { name: "past the pinned head", chain_seq: s2Seq + 1, signer: sv(s2Id, S2), expect: "device_unknown" },
  ];

  // ---- 5b. lease keys (r2.5 §1.7a): native devices only, never a service key's material or id, half-open as §1.7.
  // A chain of its own (the honest chain plus three entries), built without moving the honest chain's seq or head.
  const L1 = key("lease-1", seed(40)), L2 = key("lease-2", seed(41));
  const l1Id = id(40), l2Id = id(41);
  Object.assign(ids, { lease_1: l1Id, lease_2: l2Id });
  const saved = { seq, head, n: entries.length };
  const lk = (by, byId, lid, k) => seal("sb.device-chain.v1", signer(by, byId), body("lease-key", { lease_key: { id: lid, alg: "ed25519", key: b64(k.raw) } }), by);
  const sk = (lid, k) => next(N, nId, "service-key", { service_key: { id: lid, alg: "ed25519", key: b64(k.raw) } });
  const lease_chain = [
    // (on the honest chain, before any lease key)
    { name: "a browser device pins the first lease key", entries: honest, append: txt(lk(B, bId, id(42), keyFromSeed(seed(42)))), expect: "device_tier" },
    { name: "a native device pins the first lease key", entries: honest, append: txt(lk(N, nId, id(42), keyFromSeed(seed(42)))), expect: "ok" },
  ];
  push(lk(N, nId, l1Id, L1));
  const l1Seq = seq - 1;
  push(seal("sb.device-chain.v1", signer(N, nId), body("policy", { policy: { require_native_for_widening: true } }), N));
  push(lk(N2, n2Id, l2Id, L2));
  const l2Seq = seq - 1;
  const leased = [...entries];
  lease_chain.push(
    { name: "the leased chain replays", entries: leased, expect: "ok" },
    { name: "a browser device rotates a native-pinned lease key", entries: leased, append: txt(lk(B, bId, id(43), keyFromSeed(seed(43)))), expect: "device_tier" },
    { name: "a native device rotates the lease key", entries: leased, append: txt(lk(N, nId, id(43), keyFromSeed(seed(43)))), expect: "ok" },
    { name: "the recovery key signs a lease-key entry", entries: leased, append: txt(seal("sb.device-chain.v1", { kind: "recovery", id: fleet, alg: "ed25519", key: R2.key }, body("lease-key", { lease_key: { id: id(43), alg: "ed25519", key: b64(keyFromSeed(seed(43)).raw) } }), R2)), expect: "device_unknown" },
    { name: "a lease key that is a pinned service key", entries: leased, append: txt(lk(N, nId, id(44), S1)), expect: "bad_form" },
    { name: "a service key that is a pinned lease key", entries: leased, append: sk(id(45), L1), expect: "bad_form" },
    { name: "a lease key under a service key's id", entries: leased, append: txt(lk(N, nId, s1Id, keyFromSeed(seed(46)))), expect: "bad_form" },
    { name: "a service key under a lease key's id", entries: leased, append: sk(l1Id, keyFromSeed(seed(47))), expect: "bad_form" },
    { name: "a lease key id twice", entries: leased, append: txt(lk(N, nId, l2Id, keyFromSeed(seed(48)))), expect: "bad_form" },
  );
  const lv = (lid, k, kind = "lease") => ({ kind, id: lid, alg: "ed25519", key: k.key });
  const lease_keys = [
    { name: "key 1 inside its interval", lookup: "lease", chain_seq: l1Seq + 1, signer: lv(l1Id, L1), expect: "ok" },
    { name: "key 2 after the rotation", lookup: "lease", chain_seq: l2Seq, signer: lv(l2Id, L2), expect: "ok" },
    { name: "an old lease after the rotation", lookup: "lease", chain_seq: l1Seq, signer: lv(l1Id, L1), expect: "ok" },
    { name: "the old key past its replacement", lookup: "lease", chain_seq: l2Seq, signer: lv(l1Id, L1), expect: "bad_signature" },
    { name: "before any lease key", lookup: "lease", chain_seq: l1Seq - 1, signer: lv(l1Id, L1), expect: "bad_signature" },
    { name: "past the pinned head", lookup: "lease", chain_seq: l2Seq + 1, signer: lv(l2Id, L2), expect: "device_unknown" },
    { name: "signer kind service naming the lease key", lookup: "lease", chain_seq: l2Seq, signer: lv(l2Id, L2, "service"), expect: "bad_signature" },
    { name: "signer kind lease naming the service key", lookup: "lease", chain_seq: l2Seq, signer: lv(s2Id, S2), expect: "bad_signature" },
    { name: "the lease lookup before any lease key, naming the service key then in force", lookup: "lease", chain_seq: l1Seq - 1, signer: lv(s2Id, S2), expect: "bad_signature" },
    { name: "the service lookup never sees a lease key", lookup: "service", chain_seq: l2Seq, signer: lv(l2Id, L2, "service"), expect: "bad_signature" },
    { name: "the service key stays in force beside the lease keys", lookup: "service", chain_seq: l2Seq, signer: lv(s2Id, S2, "service"), expect: "ok" },
  ];
  entries.length = saved.n; seq = saved.seq; head = saved.head;

  // ---- 6. envelopes and objects outside the chain (§1.3, §3, §4), against the honest chain
  const encRaw = new Uint8Array(32).fill(9);
  const certBody = { fleet, aud: AUD, chain_seq: headAt.seq, host, sign_key: b64(H.raw), enc_key: b64(encRaw), fingerprint: b64(await hostFingerprint(host, H.raw, encRaw)), name: "lab-box", at_ms: NOW };
  const cert = txt(seal("sb.host-cert.v1", signer(N, nId), certBody, N));
  const grantBody = (extra = {}) => ({
    fleet, aud: AUD, chain_seq: headAt.seq, host, gen: 1, cert: null, at_ms: NOW - 1000, not_before_ms: NOW - 1000, not_after_ms: NOW + 3_600_000, auth_time_ms: NOW,
    agents: [{ agent, name: "worker", client: "claude", root: false, tags: [tag], workspace: [{ path: "/Algebra", access: "write" }], broker: ["messages"], spend_cap_cents: 0, config_schema: 1, config: {} }],
    tags: [{ tag, name: "course" }], subscriptions: [], offline: { revocation_check_s: 900, horizon_s: 3600 }, ...extra,
  });
  const certHash = sha256b64(signedBytes("sb.host-cert.v1", signer(N, nId), certBody));
  const grant = (k, kid, extra) => txt(seal("sb.host-grant.v1", signer(k, kid), { ...grantBody(extra), cert: certHash }, k));
  const g1 = grant(N, nId, {});
  const a0 = grantBody().agents[0];
  const grants = [
    { name: "a grant", bytes: g1, current: null, expect: "ok" },
    { name: "the same bytes again", bytes: g1, current: { gen: 1, bytes: g1 }, expect: "ok" },
    { name: "the same generation, other bytes", bytes: grant(N, nId, { at_ms: NOW - 999 }), current: { gen: 1, bytes: g1 }, expect: "stale_generation" },
    { name: "an older generation", bytes: g1, current: { gen: 2, bytes: grant(N, nId, { gen: 2 }) }, expect: "stale_generation" },
    { name: "expired at exactly not_after", bytes: grant(N, nId, { not_after_ms: NOW }), current: null, expect: "grant_expired" },
    { name: "no expiry without the acknowledgement", bytes: grant(N, nId, { not_after_ms: null }), current: null, expect: "bad_form" },
    { name: "/.agents as a scope", bytes: grant(N, nId, { agents: [{ ...a0, workspace: [{ path: "/.agents", access: "read" }] }] }), current: null, expect: "not_granted" },
    { name: "a dot-dot alias into /.agents", bytes: grant(N, nId, { agents: [{ ...a0, workspace: [{ path: "/x/../.agents", access: "read" }] }] }), current: null, expect: "bad_form" },
    { name: "a double slash", bytes: grant(N, nId, { agents: [{ ...a0, workspace: [{ path: "//.agents", access: "read" }] }] }), current: null, expect: "bad_form" },
    { name: "a browser device widens under the native policy", bytes: grant(B, bId, {}), current: null, expect: "device_tier" },
    { name: "a tag the grant doesn't name", bytes: grant(N, nId, { agents: [{ ...a0, tags: [id(77)] }] }), current: null, expect: "bad_form" },
  ];
  // a lineage under the native policy (§3.2, the fleet page's anchored walk): the native first grant g1, then two
  // successive browser-signed narrowings, each verified against the one before it, as the host accepted them; on its
  // own (current null) a narrowing is a widening and refused; then a browser-signed widening of the last
  const n2 = grant(B, bId, { gen: 2, agents: [{ ...a0, workspace: [{ path: "/Algebra", access: "read" }] }] });
  const n3 = grant(B, bId, { gen: 3, not_after_ms: NOW + 1_800_000, agents: [{ ...a0, workspace: [{ path: "/Algebra", access: "read" }] }] });
  const w4 = grant(B, bId, { gen: 4, not_after_ms: NOW + 1_800_000, agents: [{ ...a0, workspace: [{ path: "/Algebra", access: "write" }] }] });
  grants.push(
    { name: "a lineage: a browser narrowing of the native first grant", bytes: n2, current: { gen: 1, bytes: g1 }, expect: "ok" },
    { name: "a lineage: a second browser narrowing, of the first narrowing", bytes: n3, current: { gen: 2, bytes: n2 }, expect: "ok" },
    { name: "a lineage: the first browser narrowing on its own", bytes: n2, current: null, expect: "device_tier" },
    { name: "a lineage: the second browser narrowing on its own", bytes: n3, current: null, expect: "device_tier" },
    { name: "a lineage: a browser widening of the second narrowing", bytes: w4, current: { gen: 3, bytes: n3 }, expect: "device_tier" },
  );
  // the agent's client and optional model: opencode is a client; model (1 to 128 ASCII bytes, the runtime's own form)
  // is allowed for every client and is display and config only
  const withAgent = (over) => grant(N, nId, { agents: [{ ...a0, ...over }] });
  grants.push(
    { name: "an opencode agent without a model", bytes: withAgent({ client: "opencode" }), current: null, expect: "ok" },
    { name: "an opencode agent with a model", bytes: withAgent({ client: "opencode", model: "ollama/qwen2.5:7b" }), current: null, expect: "ok" },
    { name: "a claude agent with a model", bytes: withAgent({ model: "claude-sonnet-4-5" }), current: null, expect: "ok" },
    { name: "a codex agent with a model", bytes: withAgent({ client: "codex", model: "gpt-5-codex" }), current: null, expect: "ok" },
    { name: "a model of exactly 128 bytes", bytes: withAgent({ client: "opencode", model: "openrouter/" + "m".repeat(117) }), current: null, expect: "ok" },
    { name: "a model of 129 bytes", bytes: withAgent({ client: "opencode", model: "openrouter/" + "m".repeat(118) }), current: null, expect: "bad_form" },
    { name: "an empty model", bytes: withAgent({ client: "opencode", model: "" }), current: null, expect: "bad_form" },
    { name: "a model with a space", bytes: withAgent({ client: "opencode", model: "ollama/qwen 7b" }), current: null, expect: "bad_form" },
    { name: "a non-ASCII model", bytes: withAgent({ client: "opencode", model: "ollama/qw\u00e9n" }), current: null, expect: "bad_form" },
    { name: "a model with a leading slash", bytes: withAgent({ client: "opencode", model: "/ollama/qwen2.5:7b" }), current: null, expect: "bad_form" },
    { name: "an unknown client", bytes: withAgent({ client: "opencode2" }), current: null, expect: "bad_form" },
  );
  // the model's grammar (ruled): components of letters, digits and _:@-, separated by "." or "/", each starting
  // with a letter or digit
  const models = [
    ["anthropic/claude-sonnet-5-5", "ok"], ["openrouter/qwen/qwen3-235b-a22b", "ok"], ["gpt-5.1-codex", "ok"],
    ["-x", "bad_form"], ["--config=y", "bad_form"], ["/x", "bad_form"], [".x", "bad_form"], ["a/../../x", "bad_form"],
    ["http://x", "bad_form"], ["a+b", "bad_form"], ["a/", "bad_form"], ["a/./b", "bad_form"],
  ];
  for (const [model, expect] of models) grants.push({ name: `the model ${JSON.stringify(model)}`, bytes: withAgent({ client: "opencode", model }), current: null, expect });
  // a model change is never a narrowing, either way: a browser device's grant that adds or drops the model is a
  // widening under the native policy; the same model again, as a control, narrows
  const gm = withAgent({ model: "ollama/qwen2.5:7b" });
  grants.push(
    { name: "a browser grant keeping the earlier grant's model", bytes: grant(B, bId, { gen: 2, agents: [{ ...a0, model: "ollama/qwen2.5:7b" }] }), current: { gen: 1, bytes: gm }, expect: "ok" },
    { name: "a browser grant dropping the earlier grant's model", bytes: grant(B, bId, { gen: 2 }), current: { gen: 1, bytes: gm }, expect: "device_tier" },
    { name: "a browser grant adding a model the earlier grant didn't name", bytes: grant(B, bId, { gen: 2, agents: [{ ...a0, model: "ollama/qwen2.5:7b" }] }), current: { gen: 1, bytes: g1 }, expect: "device_tier" },
  );
  // a component after a separator starts with a letter or digit too
  for (const model of ["provider/-x", "provider/--config", "a.-x", "a/-.-x"]) grants.push({ name: `the model ${JSON.stringify(model)}`, bytes: withAgent({ client: "opencode", model }), current: null, expect: "bad_form" });
  // the browser right (the agent may be reached from the browser over the end-to-end channel): a right like the
  // others, in any order, unique; adding it widens and removing it narrows
  const withBroker = (k, kid, broker, extra = {}) => grant(k, kid, { ...extra, agents: [{ ...a0, broker }] });
  const gb = withBroker(N, nId, ["messages", "browser"]);
  grants.push(
    { name: "the browser right alone", bytes: withBroker(N, nId, ["browser"]), current: null, expect: "ok" },
    { name: "the browser right after messages", bytes: gb, current: null, expect: "ok" },
    { name: "the browser right before messages", bytes: withBroker(N, nId, ["browser", "messages"]), current: null, expect: "ok" },
    { name: "the browser right twice", bytes: withBroker(N, nId, ["browser", "browser"]), current: null, expect: "bad_form" },
    { name: "an unknown right", bytes: withBroker(N, nId, ["browserx"]), current: null, expect: "bad_form" },
    { name: "a browser grant adding the browser right", bytes: withBroker(B, bId, ["messages", "browser"], { gen: 2 }), current: { gen: 1, bytes: g1 }, expect: "device_tier" },
    { name: "a browser grant removing the browser right", bytes: withBroker(B, bId, ["messages"], { gen: 2 }), current: { gen: 1, bytes: gb }, expect: "ok" },
    { name: "a native grant adding the browser right", bytes: withBroker(N, nId, ["messages", "browser"], { gen: 2 }), current: { gen: 1, bytes: g1 }, expect: "ok" },
  );
  // host_engine (the person's host-scope streams: kernel, terminal, files), absent meaning false: turning it on widens,
  // turning it off (false or absent) narrows
  const ge = grant(N, nId, { host_engine: true });
  grants.push(
    { name: "host_engine true", bytes: ge, current: null, expect: "ok" },
    { name: "host_engine false", bytes: grant(N, nId, { host_engine: false }), current: null, expect: "ok" },
    { name: "host_engine not a boolean", bytes: grant(N, nId, { host_engine: 1 }), current: null, expect: "bad_form" },
    { name: "a browser grant turning host_engine on, under the native policy", bytes: grant(B, bId, { gen: 2, host_engine: true }), current: { gen: 1, bytes: g1 }, expect: "device_tier" },
    { name: "a browser grant turning host_engine from false to true", bytes: grant(B, bId, { gen: 2, host_engine: true }), current: { gen: 1, bytes: grant(N, nId, { host_engine: false }) }, expect: "device_tier" },
    { name: "a browser grant turning host_engine off (false)", bytes: grant(B, bId, { gen: 2, host_engine: false }), current: { gen: 1, bytes: ge }, expect: "ok" },
    { name: "a browser grant turning host_engine off (absent)", bytes: grant(B, bId, { gen: 2 }), current: { gen: 1, bytes: ge }, expect: "ok" },
    { name: "a browser grant keeping host_engine on", bytes: grant(B, bId, { gen: 2, host_engine: true }), current: { gen: 1, bytes: ge }, expect: "ok" },
  );
  // a network's topology (amended Dec 3 2026): "full" (or absent) or "star" with its hub, named by host AND agent; hub
  // exactly with star. A hub on this host is one of this grant's agents in that network; a hub on another host is
  // checked for its form only. Full to star narrows; star to full, another hub (host or agent), or a new star tag widens
  const net = (t, extra = {}) => grant(N, nId, { tags: [{ tag, name: "course", ...t }], ...extra });
  const netB = (t, extra = {}) => grant(B, bId, { gen: 2, tags: [{ tag, name: "course", ...t }], ...extra });
  const here = { host, agent }, away = { host: id(162), agent: id(160) };
  const star = net({ topology: "star", hub: here });
  grants.push(
    { name: "a full network, said", bytes: net({ topology: "full" }), current: null, expect: "ok" },
    { name: "a star network with its hub on this host", bytes: star, current: null, expect: "ok" },
    { name: "a star network whose hub is on another host", bytes: net({ topology: "star", hub: away }), current: null, expect: "ok" },
    { name: "a star whose hub names this host and an agent this grant doesn't have", bytes: net({ topology: "star", hub: { host, agent: id(160) } }), current: null, expect: "bad_form" },
    { name: "a star whose hub on this host isn't in that network", bytes: net({ topology: "star", hub: { host, agent: id(163) } }, { agents: [a0, { ...a0, agent: id(163), tags: [] }] }), current: null, expect: "bad_form" },
    { name: "a star network without a hub", bytes: net({ topology: "star" }), current: null, expect: "bad_form" },
    { name: "a full network with a hub", bytes: net({ topology: "full", hub: here }), current: null, expect: "bad_form" },
    { name: "a hub without a topology", bytes: net({ hub: here }), current: null, expect: "bad_form" },
    { name: "an unknown topology", bytes: net({ topology: "ring", hub: here }), current: null, expect: "bad_form" },
    { name: "a hub that is a bare agent id", bytes: net({ topology: "star", hub: agent }), current: null, expect: "bad_form" },
    { name: "a hub without its host", bytes: net({ topology: "star", hub: { agent } }), current: null, expect: "bad_form" },
    { name: "a hub with another field", bytes: net({ topology: "star", hub: { ...here, role: "master" } }), current: null, expect: "bad_form" },
    { name: "a hub whose agent isn't an id", bytes: net({ topology: "star", hub: { host, agent: "x" } }), current: null, expect: "bad_form" },
    { name: "a browser grant turning a full network into a star (narrows)", bytes: netB({ topology: "star", hub: here }), current: { gen: 1, bytes: g1 }, expect: "ok" },
    { name: "a browser grant keeping a star and its hub", bytes: netB({ topology: "star", hub: here }), current: { gen: 1, bytes: star }, expect: "ok" },
    { name: "a browser grant turning a star into a full network (widens)", bytes: netB({ topology: "full" }), current: { gen: 1, bytes: star }, expect: "device_tier" },
    { name: "a browser grant dropping a star's topology (full: widens)", bytes: netB({}), current: { gen: 1, bytes: star }, expect: "device_tier" },
    { name: "a browser grant moving a star's hub to another host (widens)", bytes: netB({ topology: "star", hub: away }), current: { gen: 1, bytes: star }, expect: "device_tier" },
    { name: "a browser grant moving a star's hub to the same agent id on another host (widens)", bytes: netB({ topology: "star", hub: { host: id(162), agent } }), current: { gen: 1, bytes: star }, expect: "device_tier" },
    { name: "a browser grant moving a star's hub to another of its agents (widens)", bytes: netB({ topology: "star", hub: { host, agent: id(163) } }, { agents: [a0, { ...a0, agent: id(163) }] }), current: { gen: 1, bytes: grant(N, nId, { tags: [{ tag, name: "course", topology: "star", hub: here }], agents: [a0, { ...a0, agent: id(163) }] }) }, expect: "device_tier" },
    { name: "a browser grant adding a star network (widens)", bytes: grant(B, bId, { gen: 2, tags: [{ tag, name: "course" }, { tag: id(161), name: "lab", topology: "star", hub: away }] }), current: { gen: 1, bytes: g1 }, expect: "device_tier" },
    { name: "a native grant turning host_engine on", bytes: grant(N, nId, { gen: 2, host_engine: true }), current: { gen: 1, bytes: g1 }, expect: "ok" },
  );
  const op = (k, kid, o, extra = {}) => txt(seal("sb.host-op.v1", signer(k, kid), { fleet, aud: AUD, chain_seq: headAt.seq, op_id: id(60 + Object.keys(extra).length), op: o, host, agent: "all", gen: 3, at_ms: NOW, not_after_ms: NOW + 600_000, ...extra }, k));
  const host_ops = [
    { name: "a pause", bytes: op(B, bId, "pause"), current_gen: 3, expect: "ok" },
    { name: "a resume from a browser device under the native policy", bytes: op(B, bId, "resume"), current_gen: 3, expect: "device_tier" },
    { name: "a resume from a native device", bytes: op(N, nId, "resume"), current_gen: 3, expect: "ok" },
    { name: "an old generation", bytes: op(N, nId, "stop", { gen: 2 }), current_gen: 3, expect: "stale_generation" },
    { name: "a life over 10 minutes", bytes: op(N, nId, "stop", { not_after_ms: NOW + 600_001 }), current_gen: 3, expect: "bad_form" },
  ];
  const subject = { agent, host, paths_hash: await preimageHash(["/tmp/a", "/tmp/b"]), count: 2 };
  const approval = (k, kid, extra = {}) => txt(seal("sb.approval.v1", signer(k, kid), {
    fleet, aud: AUD, chain_seq: headAt.seq, approval: id(80), kind: "delete-outside", requester: { host, agent }, gen: 4, life: 2, question: id(81),
    subject, subject_hash: sha256b64(enc(canonText(subject))), at_ms: NOW, not_after_ms: NOW + 600_000, auth_time_ms: NOW, ...extra,
  }, k));
  const expectA = { kind: "delete-outside", subject, requester: { host, agent } };
  const approvals = [
    { name: "an approval", bytes: approval(N, nId), expect_op: expectA, current: { gen: 4, life: 2 }, used: [], expect: "ok" },
    { name: "used before", bytes: approval(N, nId), expect_op: expectA, current: { gen: 4, life: 2 }, used: [id(80)], expect: "approval_used" },
    { name: "a newer generation", bytes: approval(N, nId), expect_op: expectA, current: { gen: 5, life: 2 }, used: [], expect: "approval_stale" },
    { name: "a revoke-and-resume since", bytes: approval(N, nId), expect_op: expectA, current: { gen: 4, life: 3 }, used: [], expect: "approval_stale" },
    { name: "another operation", bytes: approval(N, nId), expect_op: { ...expectA, subject: { ...subject, count: 3 } }, current: { gen: 4, life: 2 }, used: [], expect: "approval_mismatch" },
    { name: "a subject_hash of another subject", bytes: approval(N, nId, { subject_hash: sha256b64(enc(canonText({ ...subject, count: 3 }))) }), expect_op: { ...expectA, subject: { ...subject, count: 3 } }, current: { gen: 4, life: 2 }, used: [], expect: "approval_mismatch" },
    { name: "a browser device under the native policy", bytes: approval(B, bId), expect_op: expectA, current: { gen: 4, life: 2 }, used: [], expect: "device_tier" },
  ];
  // a host's acknowledgement of its grant (§3.3), against the certificate above, at current_gen 3
  const hostSigner = { kind: "host", id: host, alg: "ed25519", key: H.key };
  const ackBody = (extra = {}) => ({ fleet, aud: AUD, host, gen: 3, at_ms: NOW, narrowed: false, restarted: [], ...extra });
  const ack = (type, sg, body, k) => txt(seal(type, sg, body, k));
  const ack0 = ack("sb.grant-ack.v1", hostSigner, ackBody(), H);
  const grant_acks = [
    { name: "an ack of the current generation", bytes: ack0, current_gen: 3, expect: "ok" },
    { name: "an ack of an older generation", bytes: ack("sb.grant-ack.v1", hostSigner, ackBody({ gen: 2 }), H), current_gen: 3, expect: "ok" },
    { name: "an ack of the first grant", bytes: ack("sb.grant-ack.v1", hostSigner, ackBody({ gen: 1 }), H), current_gen: 1, expect: "ok" },
    { name: "an ack ahead of the grant", bytes: ack("sb.grant-ack.v1", hostSigner, ackBody({ gen: 4 }), H), current_gen: 3, expect: "stale_generation" },
    { name: "signed by a key other than the certified host's", bytes: ack("sb.grant-ack.v1", hostSigner, ackBody(), N2), current_gen: 3, expect: "bad_signature" },
    { name: "another host", bytes: ack("sb.grant-ack.v1", { ...hostSigner, id: agent }, ackBody({ host: agent }), H), current_gen: 3, expect: "bad_signature" },
    { name: "a device as an ack's signer (still well-formed; acks are signed by hosts)", bytes: txt(enc(canonText({ ...JSON.parse(ack0), signer: signer(N, nId) }))), current_gen: 3, expect: "bad_signature" },
    { name: "an ack's body under another type", bytes: ack("sb.audit-event.v1", hostSigner, ackBody(), H), current_gen: 3, expect: "bad_form" },
  ];
  const envelopes = [
    { name: "a host op, as signed", bytes: host_ops[0].bytes, expect: "ok" },
    { name: "another audience", bytes: host_ops[0].bytes, ctx: { aud: "https://sagebrush.space", fleet }, expect: "bad_audience" },
    { name: "the type swapped (still well-formed; the signature no longer verifies)", bytes: txt(enc(canonText({ ...JSON.parse(host_ops[0].bytes), type: "sb.revocation.v1" }))), expect: "bad_signature" },
    { name: "an extra field", bytes: txt(enc(canonText({ ...JSON.parse(host_ops[0].bytes), extra: 1 }))), expect: "bad_form" },
    { name: "a host signing a grant", bytes: txt(enc(canonText({ ...JSON.parse(g1), signer: { kind: "host", id: host, alg: "ed25519", key: H.key } }))), expect: "bad_signature" },
  ];

  // ---- 6b. agent messages (agent-messages r6 §2, with r7 to r10): a person->agent message signed by any enrolled
  // device of the fleet (no tier), and the host's signed records answering it; checked by verifyAgentMessage (against
  // the honest chain) and verifyAgentReply (against the certificate above). body_sha256 is over a ciphertext the
  // service never opens: here a fixed stand-in.
  const ct = sha256b64(enc("a sealed body"));
  const msgBody = (extra = {}) => ({ fleet, aud: AUD, host, agent, thread: id(90), id: id(91), in_reply_to: null, at_ms: NOW, chain_seq: headAt.seq, body_sha256: ct, ...extra });
  const msg = (k, sg, extra) => txt(seal("sb.agent-message.v1", sg, msgBody(extra), k));
  const repBody = (extra = {}) => ({ fleet, aud: AUD, host, agent, thread: id(90), id: id(92), in_reply_to: id(91), covers: [id(91)], turn: id(93), kind: "reply", reason: null, answer: null, at_ms: NOW, chain_seq: headAt.seq, body_sha256: ct, ...extra });
  const rep = (extra) => txt(seal("sb.agent-reply.v1", hostSigner, repBody(extra), H));
  // (a signer of a kind the type doesn't allow: seal() refuses to make one, so it is signed by hand, as an attacker would)
  const forge = async (type, sg, body, k) => txt(enc(canonText({ v: 1, type, signer: sg, body, sig: b64(await k.sign(signedBytes(type, sg, body))) })));
  const m0 = msg(B, signer(B, bId));
  const agent_messages = [
    { name: "a message from a browser device", bytes: m0, expect: "ok" },
    { name: "a message from a native device", bytes: msg(N, signer(N, nId)), expect: "ok" },
    { name: "a message answering another", bytes: msg(B, signer(B, bId), { in_reply_to: id(92) }), expect: "ok" },
    { name: "a message answering itself", bytes: msg(B, signer(B, bId), { in_reply_to: id(91) }), expect: "bad_form" },
    { name: "a message to another audience", bytes: m0, ctx: { aud: "https://sagebrush.space", fleet }, expect: "bad_audience" },
    { name: "a message with an extra field (a subject)", bytes: msg(B, signer(B, bId), { subject: "x" }), expect: "bad_form" },
    { name: "a message id that isn't a fleet id (B22-shaped)", bytes: msg(B, signer(B, bId), { id: "A".repeat(21) + "A" }), expect: "bad_form" },
    { name: "a message for another agent", bytes: msg(B, signer(B, bId), { agent: id(94) }), expect: "not_granted" },
    { name: "a message for another host", bytes: msg(B, signer(B, bId), { host: id(94) }), expect: "not_granted" },
    // (the device key's rules, on this type: enrolled at the record's chain_seq, not removed by then, and no chain_seq
    // past the head; chain "removed" is the transfers' chain_removed, the browser device removed at the next seq)
    { name: "a message from a device enrolled only after its chain_seq", bytes: msg(N2, signer(N2, n2Id), { chain_seq: 1 }), expect: "device_unknown" },
    { name: "a message from a device removed at or before its chain_seq", bytes: msg(B, signer(B, bId), { chain_seq: headAt.seq + 1 }), chain: "removed", expect: "device_unknown" },
    { name: "a message from a device enrolled at its chain_seq but removed by the head", bytes: msg(B, signer(B, bId)), chain: "removed", expect: "device_removed" },
    { name: "a message whose chain_seq is past the head", bytes: msg(B, signer(B, bId), { chain_seq: headAt.seq + 5 }), expect: "device_unknown" },
    { name: "a message signed by a host", bytes: await forge("sb.agent-message.v1", hostSigner, msgBody(), H), expect: "bad_signature" },
    { name: "a message's signer swapped to another device (the signature no longer verifies)", bytes: txt(enc(canonText({ ...JSON.parse(m0), signer: signer(N, nId) }))), expect: "bad_signature" },
  ];
  const agent_replies = [
    { name: "a reply", bytes: rep(), expect: "ok" },
    { name: "a reply covering three, in_reply_to the last", bytes: rep({ covers: [id(95), id(96), id(91)] }), expect: "ok" },
    { name: "a reply whose in_reply_to isn't the last of covers", bytes: rep({ covers: [id(91), id(95)] }), expect: "bad_form" },
    { name: "covers with a repeat", bytes: rep({ covers: [id(91), id(91)] }), expect: "bad_form" },
    { name: "covers of 64", bytes: rep({ covers: [...Array.from({ length: 63 }, (_, i) => id(100 + i)), id(91)] }), expect: "ok" },
    { name: "covers of 65", bytes: rep({ covers: [...Array.from({ length: 64 }, (_, i) => id(100 + i)), id(91)] }), expect: "bad_form" },
    { name: "a reply without a body", bytes: rep({ body_sha256: null }), expect: "bad_form" },
    { name: "a reply with a reason", bytes: rep({ reason: "crashed" }), expect: "bad_form" },
    { name: "a turn_failed: no body, a closed reason", bytes: rep({ kind: "turn_failed", reason: "crashed", body_sha256: null }), expect: "ok" },
    { name: "a turn_failed for a lost answer (C1)", bytes: rep({ kind: "turn_failed", reason: "answer_lost", body_sha256: null }), expect: "ok" },
    { name: "a turn_failed with a refused record's reason", bytes: rep({ kind: "turn_failed", reason: "replayed", body_sha256: null }), expect: "bad_form" },
    { name: "a turn_failed with a body", bytes: rep({ kind: "turn_failed", reason: "stalled" }), expect: "bad_form" },
    { name: "a refused record: no turn, no covers, no body", bytes: rep({ kind: "refused", reason: "not_granted", turn: null, covers: null, body_sha256: null }), expect: "ok" },
    { name: "a refused record with covers", bytes: rep({ kind: "refused", reason: "replayed", turn: null, body_sha256: null }), expect: "bad_form" },
    { name: "a refused record with a turn_failed's reason", bytes: rep({ kind: "refused", reason: "budget", turn: null, covers: null, body_sha256: null }), expect: "bad_form" },
    { name: "a covered record", bytes: rep({ kind: "covered", body_sha256: null }), expect: "ok" },
    { name: "a covered record naming the answer in another thread", bytes: rep({ kind: "covered", body_sha256: null, answer: { thread: id(97), id: id(98) } }), expect: "ok" },
    { name: "a covered record with a body", bytes: rep({ kind: "covered" }), expect: "bad_form" },
    { name: "an answer on a reply", bytes: rep({ answer: { thread: id(97), id: id(98) } }), expect: "bad_form" },
    { name: "a reply of kind message", bytes: rep({ kind: "message" }), expect: "bad_form" },
    { name: "a reason outside every closed set", bytes: rep({ kind: "turn_failed", reason: "because", body_sha256: null }), expect: "bad_form" },
    { name: "a reply signed by a device", bytes: await forge("sb.agent-reply.v1", signer(N, nId), repBody(), N), expect: "bad_signature" },
    { name: "a reply signed by a key other than the certified host's", bytes: txt(seal("sb.agent-reply.v1", hostSigner, repBody(), N2)), expect: "bad_signature" },
    { name: "the certified host's signature under another key id", bytes: txt(seal("sb.agent-reply.v1", { ...hostSigner, key: N2.key }, repBody(), H)), expect: "bad_signature" },
    { name: "the certified host's signature over a body naming another host", bytes: rep({ host: id(94) }), expect: "bad_signature" },
    { name: "a refused record with a turn but no covers", bytes: rep({ kind: "refused", reason: "replayed", covers: null, body_sha256: null }), expect: "bad_form" },
    { name: "a covered record without covers", bytes: rep({ kind: "covered", body_sha256: null, covers: null }), expect: "bad_form" },
    { name: "a turn_failed without a turn", bytes: rep({ kind: "turn_failed", reason: "crashed", body_sha256: null, turn: null }), expect: "bad_form" },
    { name: "answer_lost on a refused record (r11)", bytes: rep({ kind: "refused", reason: "answer_lost", turn: null, covers: null, body_sha256: null }), expect: "bad_form" },
    { name: "not_granted on a turn_failed (r11)", bytes: rep({ kind: "turn_failed", reason: "not_granted", body_sha256: null }), expect: "bad_form" },
    { name: "an answer on a turn_failed", bytes: rep({ kind: "turn_failed", reason: "crashed", body_sha256: null, answer: { thread: id(97), id: id(98) } }), expect: "bad_form" },
    { name: "an answer on a refused record", bytes: rep({ kind: "refused", reason: "replayed", turn: null, covers: null, body_sha256: null, answer: { thread: id(97), id: id(98) } }), expect: "bad_form" },
  ];

  // ---- 7. moving an agent (r2.4 §3.7): the receipt pair (checks 1-3), then the new host's own (checks 4-6)
  const tSigned = (type, sg, b) => sha256b64(signedBytes(type, sg, b));
  const g1Env = JSON.parse(g1);
  const grantHash = tSigned("sb.host-grant.v1", g1Env.signer, g1Env.body);
  const nonceT = b64(Uint8Array.from({ length: 16 }, (_, i) => 200 + i));
  const fromHost = id(30);
  const tBody = (extra = {}) => ({ fleet, aud: AUD, agent, from_host: fromHost, to_host: host, to_host_key: certBody.fingerprint, gen: 3, grant: grantHash, nonce: nonceT,
    chain_seq: headAt.seq, at_ms: NOW, not_after_ms: NOW + 600_000, auth_time_ms: NOW, ...extra });
  const tEnv = (k, sg, b, type = "sb.agent-transfer.v1") => ({ text: txt(seal(type, sg, b, k)), hash: tSigned(type, sg, b) });
  const T0 = tEnv(N, signer(N, nId), tBody());
  const rBody = (tHash, extra = {}) => ({ fleet, aud: AUD, agent, from_host: fromHost, to_host: host, to_host_key: certBody.fingerprint, gen: 3, nonce: nonceT,
    transfer: tHash, chain_seq: s2Seq, at_ms: NOW, ...extra });
  const rcpt = (k, sg, b, type = "sb.agent-transfer-receipt.v1") => txt(seal(type, sg, b, k));
  const R0 = rcpt(S2, sv(s2Id, S2), rBody(T0.hash));
  const withT = (t, extraR = {}) => ({ transfer: t.text, receipt: rcpt(S2, sv(s2Id, S2), rBody(t.hash, extraR)) });
  const removedChain = [...honest, next(N, nId, "remove", { remove: bId, regrants: [] })];
  const late = tEnv(N, signer(N, nId), tBody({ at_ms: NOW - 7_200_000, not_after_ms: NOW - 6_600_000, auth_time_ms: NOW - 7_200_000 }));
  const transfer_receipts = [
    { name: "a transfer and its receipt", ...withT(T0), expect: "ok" },
    { name: "the new key at the rotation's boundary", transfer: T0.text, receipt: R0, expect: "ok" },
    { name: "a receipt signed before the rotation, verified after it", transfer: T0.text, receipt: rcpt(S1, sv(s1Id, S1), rBody(T0.hash, { chain_seq: s1Seq })), expect: "ok" },
    { name: "the old key at the new key's chain_seq", transfer: T0.text, receipt: rcpt(S1, sv(s1Id, S1), rBody(T0.hash)), expect: "bad_signature" },
    { name: "a receipt past the pinned head", transfer: T0.text, receipt: rcpt(S2, sv(s2Id, S2), rBody(T0.hash, { chain_seq: s2Seq + 1 })), expect: "device_unknown" },
    { name: "a receipt for another fleet", transfer: T0.text, receipt: rcpt(S2, sv(s2Id, S2), rBody(T0.hash, { fleet: id(99) })), expect: "bad_form" },
    { name: "a receipt for another audience", transfer: T0.text, receipt: rcpt(S2, sv(s2Id, S2), rBody(T0.hash, { aud: "https://sagebrush.space" })), expect: "bad_audience" },
    { name: "a device as a receipt's signer (still well-formed; receipts are the service's)", transfer: T0.text, receipt: txt(enc(canonText({ ...JSON.parse(R0), signer: signer(N, nId) }))), expect: "bad_signature" },
    { name: "a receipt's body under another type", transfer: T0.text, receipt: rcpt(S2, sv(s2Id, S2), rBody(T0.hash), "sb.audit-ack.v1"), expect: "bad_form" },
    { name: "the service as a transfer's signer (still well-formed; transfers are a device's)", transfer: txt(enc(canonText({ ...JSON.parse(T0.text), signer: sv(s2Id, S2) }))), receipt: R0, expect: "bad_signature" },
    { name: "a transfer whose signer wasn't enrolled at its chain_seq", ...withT(tEnv(N2, signer(N2, n2Id), tBody({ chain_seq: 1 }))), expect: "device_unknown" },
    { name: "a transfer whose signer was removed at the pinned head", chain: "removed", ...withT(tEnv(B, signer(B, bId), tBody())), expect: "device_removed" },
    { name: "a browser device under the native policy (a transfer widens)", ...withT(tEnv(B, signer(B, bId), tBody())), expect: "device_tier" },
    { name: "a transfer past its not_after_ms at the resume (the window is the service's check)", ...withT(late), expect: "ok" },
    { name: "a transfer's body under another type", ...withT(tEnv(N, signer(N, nId), tBody(), "sb.host-op.v1")), expect: "bad_form" },
    { name: "the receipt names another transfer", transfer: T0.text, receipt: rcpt(S2, sv(s2Id, S2), rBody(late.hash)), expect: "bad_form" },
    ...["agent", "from_host", "to_host", "to_host_key", "gen", "nonce"].map((k) => ({
      name: `the receipt's ${k} differs, both signatures valid`, transfer: T0.text,
      receipt: rcpt(S2, sv(s2Id, S2), rBody(T0.hash, { [k]: k === "gen" ? 4 : k === "nonce" ? b64(new Uint8Array(16).fill(1)) : k === "to_host_key" ? b64(new Uint8Array(32).fill(2)) : id(40) })), expect: "bad_form" })),
  ];
  // checks 4-6 over the host's records (JSON: grants by gen with their hash and agents; listed_since, entry_gen,
  // accepted and nonces by key), for the verified pair above
  const pair0 = { transfer: tBody(), transferHash: T0.hash };
  const rec = (over = {}) => ({ id: host, fingerprint: certBody.fingerprint, grants: { 3: { hash: grantHash, agents: [agent] } }, listed_since: { [agent]: 3 },
    entry_gen: { [agent]: 3 }, accepted: {}, nonces: {}, ...over });
  const otherHash = b64(new Uint8Array(32).fill(5));
  const transfer_hosts = [
    { name: "the first acceptance", pair: pair0, host: rec(), expect: "ok", first: true },
    { name: "the accepted pair again (a resume retried)", pair: pair0, host: rec({ accepted: { [agent]: { gen: 3, nonce: nonceT, transfer: T0.hash } }, nonces: { [nonceT]: T0.hash } }), expect: "ok", first: false },
    { name: "to another host", pair: { ...pair0, transfer: tBody({ to_host: id(31) }) }, host: rec(), expect: "not_granted" },
    { name: "a to_host_key that isn't this host's fingerprint", pair: pair0, host: rec({ fingerprint: otherHash }), expect: "not_granted" },
    { name: "a grant hash this host never accepted", pair: pair0, host: rec({ grants: { 3: { hash: otherHash, agents: [agent] } } }), expect: "not_granted" },
    { name: "no grant accepted at that generation", pair: pair0, host: rec({ grants: {} }), expect: "not_granted" },
    { name: "a grant that doesn't list the agent", pair: pair0, host: rec({ grants: { 3: { hash: grantHash, agents: [] } } }), expect: "not_granted" },
    { name: "the agent not in the current grant", pair: pair0, host: rec({ listed_since: {}, entry_gen: {} }), expect: "not_granted" },
    { name: "the agent dropped and re-added after gen", pair: pair0, host: rec({ listed_since: { [agent]: 5 }, entry_gen: { [agent]: 5 } }), expect: "stale_generation" },
    { name: "an entry generation below gen", pair: pair0, host: rec({ entry_gen: { [agent]: 2 } }), expect: "stale_generation" },
    { name: "an entry that moved up since (the person edited it)", pair: pair0, host: rec({ entry_gen: { [agent]: 6 } }), expect: "ok", first: true },
    { name: "an unrelated later grant", pair: pair0, host: rec({ grants: { 3: { hash: grantHash, agents: [agent] }, 4: { hash: otherHash, agents: [agent, id(33)] } } }), expect: "ok", first: true },
    { name: "the next transfer of a multi-agent restore", pair: pair0, host: rec({ accepted: { [id(32)]: { gen: 3, nonce: b64(new Uint8Array(16).fill(3)), transfer: otherHash } } }), expect: "ok", first: true },
    { name: "a gen not above the transfer this host accepted", pair: pair0, host: rec({ accepted: { [agent]: { gen: 3, nonce: b64(new Uint8Array(16).fill(4)), transfer: otherHash } } }), expect: "stale_generation" },
    { name: "a newer move than the one accepted", pair: pair0, host: rec({ accepted: { [agent]: { gen: 2, nonce: b64(new Uint8Array(16).fill(4)), transfer: otherHash } } }), expect: "ok", first: true },
    { name: "a nonce this host saw for another transfer", pair: pair0, host: rec({ nonces: { [nonceT]: otherHash } }), expect: "replay" },
    { name: "the nonce seen for this same transfer", pair: pair0, host: rec({ nonces: { [nonceT]: T0.hash } }), expect: "ok", first: true },
  ];

  // ---- 8. execution-lease renewal (r2.5 §3.8.3), on the leased chain (§1.7a's keys), with the objects' host
  const hs = { kind: "host", id: host, alg: "ed25519", key: H.key };
  // (an envelope seal() refuses to make, for a signer kind the type doesn't accept)
  const rawSeal = (type, s, b, k) => txt(enc(canonText({ v: 1, type, signer: s, body: b, sig: b64(k.sign(signedBytes(type, s, b))) })));
  const BOOT = "0f6c2b5e-8d3a-4c1e-9b7f-2a4d6e8f0a1c";
  const lNonce = b64(new Uint8Array(16).fill(9));
  const reqBody = (extra = {}) => ({ fleet, aud: AUD, agent, host, gen: 3, nonce: lNonce, boot_id: BOOT, at_ms: NOW, ...extra });
  const rq = reqBody();
  const reqBytes = txt(seal("sb.lease-request.v1", hs, rq, H));
  const reqHash = sha256b64(signedBytes("sb.lease-request.v1", hs, rq));
  const H2 = keyFromSeed(seed(50));
  const lease_requests = [
    { name: "a request", bytes: reqBytes, expect: "ok", hash: reqHash },
    { name: "signed by a device", bytes: rawSeal("sb.lease-request.v1", signer(N, nId), rq, N), expect: "bad_signature" },
    { name: "signed by another host key under this host's id", bytes: txt(seal("sb.lease-request.v1", { ...hs, key: H2.key }, rq, H2)), expect: "bad_signature" },
    { name: "the certified key id with another key's signature", bytes: txt(seal("sb.lease-request.v1", hs, rq, H2)), expect: "bad_signature" },
    { name: "this host's signature under another key id", bytes: rawSeal("sb.lease-request.v1", { ...hs, key: H2.key }, rq, H), expect: "bad_signature" },
    { name: "a body naming another host, signed by this one", bytes: txt(seal("sb.lease-request.v1", hs, reqBody({ host: id(51) }), H)), expect: "bad_signature" },
    { name: "for another host id", bytes: txt(seal("sb.lease-request.v1", { ...hs, id: id(51) }, reqBody({ host: id(51) }), H)), expect: "bad_signature" },
    { name: "another fleet", bytes: txt(seal("sb.lease-request.v1", hs, reqBody({ fleet: id(52) }), H)), expect: "bad_form" },
    { name: "another audience", bytes: txt(seal("sb.lease-request.v1", hs, reqBody({ aud: "https://sagebrush.space" }), H)), expect: "bad_audience" },
    { name: "gen 0", bytes: txt(seal("sb.lease-request.v1", hs, reqBody({ gen: 0 }), H)), expect: "bad_form" },
    { name: "an extra field", bytes: txt(seal("sb.lease-request.v1", hs, reqBody({ ttl_ms: 1 }), H)), expect: "bad_form" },
  ];
  const ls = (k, lid, kind = "lease") => ({ kind, id: lid, alg: "ed25519", key: k.key });
  const leaseBody = (extra = {}) => ({ fleet, aud: AUD, agent, host, host_key: certBody.fingerprint, gen: 3, lease_id: id(53), ttl_ms: 600_000,
    nonce: lNonce, boot_id: BOOT, request: reqHash, chain_seq: l2Seq, ...extra });
  const lease = (extra, k = L2, s = ls(L2, l2Id)) => txt(seal("sb.execution-lease.v1", s, leaseBody(extra), k));
  const outstanding = { request: reqHash, agent, gen: 3, nonce: lNonce, boot_id: BOOT };
  const envelopeHash = sha256b64(enc(reqBytes));
  const leases = [
    { name: "a lease", bytes: lease({}), expect: "ok" },
    { name: "a lease under the old key, signed before the rotation", bytes: lease({ chain_seq: l1Seq + 1 }, L1, ls(L1, l1Id)), expect: "ok" },
    { name: "ttl_ms at its bound", bytes: lease({ ttl_ms: 600_000 }), expect: "ok" },
    { name: "the old key at the rotation's seq", bytes: lease({}, L1, ls(L1, l1Id)), expect: "bad_signature" },
    { name: "chain_seq past the pinned head", bytes: lease({ chain_seq: l2Seq + 1 }), expect: "device_unknown" },
    { name: "signed by the service key", bytes: txt(seal("sb.execution-lease.v1", { kind: "lease", id: s2Id, alg: "ed25519", key: S2.key }, leaseBody(), S2)), expect: "bad_signature" },
    { name: "signer kind service", bytes: rawSeal("sb.execution-lease.v1", ls(L2, l2Id, "service"), leaseBody(), L2), expect: "bad_signature" },
    { name: "signer kind host", bytes: rawSeal("sb.execution-lease.v1", hs, leaseBody(), H), expect: "bad_signature" },
    { name: "another fleet", bytes: lease({ fleet: id(54) }), expect: "bad_form" },
    { name: "another audience", bytes: lease({ aud: "https://sagebrush.space" }), expect: "bad_audience" },
    { name: "another host", bytes: lease({ host: id(55) }), expect: "not_granted" },
    { name: "another host key", bytes: lease({ host_key: b64(new Uint8Array(32).fill(7)) }), expect: "not_granted" },
    { name: "another request", bytes: lease({ request: b64(new Uint8Array(32).fill(8)) }), expect: "not_granted" },
    { name: "the request's envelope hash, not its signed bytes'", bytes: lease({ request: envelopeHash }), expect: "not_granted" },
    { name: "another agent", bytes: lease({ agent: id(56) }), expect: "not_granted" },
    { name: "another gen", bytes: lease({ gen: 4 }), expect: "not_granted" },
    { name: "another nonce", bytes: lease({ nonce: b64(new Uint8Array(16).fill(10)) }), expect: "not_granted" },
    { name: "another boot", bytes: lease({ boot_id: "1f6c2b5e-8d3a-4c1e-9b7f-2a4d6e8f0a1c" }), expect: "not_granted" },
    { name: "no request outstanding", bytes: lease({}), outstanding: null, expect: "not_granted" },
    { name: "ttl_ms 0", bytes: lease({ ttl_ms: 0 }), expect: "bad_form" },
    { name: "ttl_ms one past its bound", bytes: lease({ ttl_ms: 600_001 }), expect: "bad_form" },
  ].map((c) => ({ ...c, outstanding: c.outstanding === undefined ? outstanding : c.outstanding }));

  // ---- 9. the old host's fence acknowledgement (r2.4 §3.7.4): the envelope's check, by the host's certified key
  const fbody = (extra = {}) => ({ fleet, aud: AUD, agent, host, gen: 3, transfer: b64(new Uint8Array(32).fill(11)), boot_id: BOOT, proven_empty: true, at_ms: NOW, ...extra });
  const fb = fbody();
  const fence_acks = [
    { name: "an acknowledgement", bytes: txt(seal("sb.agent-fence-ack.v1", hs, fb, H)), expect: "ok", hash: sha256b64(signedBytes("sb.agent-fence-ack.v1", hs, fb)) },
    { name: "signed by a device", bytes: rawSeal("sb.agent-fence-ack.v1", signer(N, nId), fb, N), expect: "bad_signature" },
    { name: "another host key under this host's id", bytes: txt(seal("sb.agent-fence-ack.v1", { ...hs, key: H2.key }, fb, H2)), expect: "bad_signature" },
    { name: "this host's signature under another key id", bytes: rawSeal("sb.agent-fence-ack.v1", { ...hs, key: H2.key }, fb, H), expect: "bad_signature" },
    { name: "a body naming another host", bytes: txt(seal("sb.agent-fence-ack.v1", hs, fbody({ host: id(57) }), H)), expect: "bad_signature" },
    { name: "proven_empty false", bytes: txt(seal("sb.agent-fence-ack.v1", hs, fbody({ proven_empty: false }), H)), expect: "bad_form" },
    { name: "another fleet", bytes: txt(seal("sb.agent-fence-ack.v1", hs, fbody({ fleet: id(58) }), H)), expect: "bad_form" },
    { name: "another audience", bytes: txt(seal("sb.agent-fence-ack.v1", hs, fbody({ aud: "https://sagebrush.space" }), H)), expect: "bad_audience" },
    { name: "an extra field", bytes: txt(seal("sb.agent-fence-ack.v1", hs, fbody({ reason: "x" }), H)), expect: "bad_form" },
  ];

  // ---- 10. device bindings (device-binding-and-browser-channel-d1.md §2): "bind" and "unbind" device-chain entries
  // and their chain rules, then browser-session records signed by a bound channel-sign key, through openByBound against
  // the chain state. The bound chain is the honest chain plus five bindings and an unbind; its variants add a removal of
  // the browser device (ending its binding) or a renewal (ending the first binding). An X25519 key is any 32 bytes but
  // zero, so the e2e-kem keys are fixed bytes here.
  const DAY = 24 * 3600_000;
  const C = key("bound-channel-native", seed(60)), C2 = key("bound-channel-browser", seed(61)), E2 = key("bound-e2e-sign-browser", seed(62));
  const C3 = key("bound-channel-native-2", seed(63)), C4 = key("bound-channel-expired", seed(64)), E3 = key("bound-e2e-sign-native", seed(65));
  const C5 = key("bound-spare", seed(66));
  const kemB = b64(new Uint8Array(32).fill(12)), kemN = b64(new Uint8Array(32).fill(15));
  const [b1, b2, b3, b4, b5, b6] = [110, 111, 112, 113, 114, 115].map(id);
  const account = id(116);
  Object.assign(ids, { binding_1: b1, binding_2: b2, binding_3: b3, binding_4: b4, binding_5: b5, binding_6: b6, account });
  const bindRq = (n) => sha256b64(enc(`a binding request ${n}`));
  const CS = (k) => ({ purpose: "channel-sign", alg: "ed25519", key: b64(k.raw) });
  const ES = (k) => ({ purpose: "e2e-sign", alg: "ed25519", key: b64(k.raw) });
  const EK = (raw64) => ({ purpose: "e2e-kem", alg: "x25519", key: raw64 });
  // (a field given as undefined is left out: an entry or record without it)
  const DROP = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined));
  const bindAt = (did, bid, bound, extra = {}) => DROP({ binding: bid, device: did, bound, at_ms: NOW - DAY, not_after_ms: NOW + 7 * DAY, request: bindRq(bid), ...extra });
  // (the entries, pushed onto the honest chain; each variant restores the honest chain's seq and head, as 5b does)
  const saved10 = { seq, head, n: entries.length };
  const restore = () => { entries.length = saved10.n; seq = saved10.seq; head = saved10.head; };
  const pushNext = (...a) => push(enc(next(...a)));
  pushNext(N, nId, "bind", bindAt(nId, b1, [CS(C)]));
  pushNext(B, bId, "bind", bindAt(bId, b2, [CS(C2), ES(E2), EK(kemB)], { account }));
  pushNext(N2, n2Id, "bind", bindAt(n2Id, b3, [CS(C3)]));
  pushNext(B, bId, "unbind", { binding: b3 });
  pushNext(N, nId, "bind", bindAt(nId, b4, [CS(C4)], { at_ms: NOW - 10 * DAY, not_after_ms: NOW - DAY }));
  pushNext(N, nId, "bind", bindAt(nId, b5, [ES(E3), EK(kemN)], { account }));
  const boundChain = [...entries];
  const onBound = (name, by, byId, op, extra, expect, kind) => ({ name, entries: boundChain, append: next(by, byId, op, extra, kind), expect });
  const bindChain = [
    { name: "bind: the bound chain replays (five bindings, an unbind)", entries: boundChain, expect: "ok" },
    onBound("bind: a binding id used before", N, nId, "bind", bindAt(nId, b1, [CS(C5)], { request: bindRq(200) }), "bad_form"),
    onBound("bind: a request digest bound before (replay)", N, nId, "bind", bindAt(nId, id(117), [CS(C5)], { request: bindRq(b1) }), "replay"),
    onBound("bind: a live binding's key again, not a renewal", N, nId, "bind", bindAt(nId, id(117), [CS(C)]), "bad_form"),
    onBound("bind: a channel-sign key bound again for e2e-sign", N, nId, "bind", bindAt(nId, id(117), [ES(C)], { account }), "bad_form"),
    onBound("bind: another device's bound key, the same purpose", N, nId, "bind", bindAt(nId, id(117), [CS(C2)]), "bad_form"),
    onBound("bind: an ended binding's key again, not a renewal", N2, n2Id, "bind", bindAt(n2Id, id(117), [CS(C3)]), "bad_form"),
    onBound("bind: a renewal reusing its key for the same purpose", N, nId, "bind", bindAt(nId, b6, [CS(C)], { supersedes: b1 }), "ok"),
    onBound("bind: a renewal with a new key", N, nId, "bind", bindAt(nId, b6, [CS(C5)], { supersedes: b1 }), "ok"),
    onBound("bind: a renewal reusing a key for another purpose", N, nId, "bind", bindAt(nId, b6, [ES(C)], { supersedes: b1, account }), "bad_form"),
    onBound("bind: a renewal of another device's binding", N, nId, "bind", bindAt(nId, b6, [CS(C5)], { supersedes: b2 }), "bad_form"),
    onBound("bind: a renewal of an ended binding", N2, n2Id, "bind", bindAt(n2Id, b6, [CS(C5)], { supersedes: b3 }), "bad_form"),
    onBound("bind: a renewal of an unknown binding", N, nId, "bind", bindAt(nId, b6, [CS(C5)], { supersedes: id(118) }), "bad_form"),
    onBound("bind: a renewal of the e2e binding, same keys, same account", N, nId, "bind", bindAt(nId, b6, [ES(E3), EK(kemN)], { supersedes: b5, account }), "ok"),
    onBound("bind: a renewal of the e2e binding, same keys, another account", N, nId, "bind", bindAt(nId, b6, [ES(E3), EK(kemN)], { supersedes: b5, account: id(119) }), "bad_form"),
    onBound("unbind: a browser device unbinds a native device's binding (no tier: a narrowing)", B, bId, "unbind", { binding: b1 }, "ok"),
    onBound("unbind: an unknown binding", N, nId, "unbind", { binding: id(118) }, "bad_form"),
    onBound("unbind: a binding already ended", N, nId, "unbind", { binding: b3 }, "bad_form"),
    onBound("unbind: by the recovery key", R2, null, "unbind", { binding: b1 }, "device_unknown", "recovery"),
    onBound("unbind: no binding named", N, nId, "unbind", {}, "bad_form"),
  ];
  pushNext(N, nId, "remove", { remove: bId, regrants: [] });
  const boundRemoved = [...entries];
  bindChain.push(
    { name: "remove: a renewal of the removed device's binding, by the removed device, reusing its key", entries: boundRemoved, append: next(B, bId, "bind", bindAt(bId, id(117), [CS(C2)], { supersedes: b2 })), expect: "device_unknown" },
    { name: "remove: a renewal of the removed device's binding, by another device", entries: boundRemoved, append: next(N, nId, "bind", bindAt(nId, id(117), [CS(C5)], { supersedes: b2 })), expect: "bad_form" },
    { name: "remove: removing the browser device ends its binding (the chain replays)", entries: boundRemoved, expect: "ok" },
    { name: "remove: an unbind of the removed device's binding, already ended", entries: boundRemoved, append: next(N, nId, "unbind", { binding: b2 }), expect: "bad_form" },
    { name: "remove: the removed device unbinds", entries: boundRemoved, append: next(B, bId, "unbind", { binding: b1 }), expect: "device_unknown" },
    { name: "remove: the removed device binds", entries: boundRemoved, append: next(B, bId, "bind", bindAt(bId, id(117), [CS(C5)])), expect: "device_unknown" },
  );
  restore();
  boundChain.slice(saved10.n).forEach((e) => push(enc(e)));
  pushNext(N, nId, "bind", bindAt(nId, b6, [CS(C)], { supersedes: b1 }));
  const boundRenewed = [...entries];
  bindChain.push(
    { name: "renewal: the renewed chain replays", entries: boundRenewed, expect: "ok" },
    { name: "renewal: an unbind of the superseded binding, already ended", entries: boundRenewed, append: next(N, nId, "unbind", { binding: b1 }), expect: "bad_form" },
    { name: "renewal: a second renewal of the superseded binding", entries: boundRenewed, append: next(N, nId, "bind", bindAt(nId, id(117), [CS(C5)], { supersedes: b1 })), expect: "bad_form" },
    { name: "renewal: a renewal of the renewal, reusing the key again", entries: boundRenewed, append: next(N, nId, "bind", bindAt(nId, id(117), [CS(C)], { supersedes: b6 })), expect: "ok" },
  );
  restore();
  // (a revoked or superseded key never comes back: on the bound chain, a binding X of key C6 unbound, then A (C7)
  // renewed by B (C8); a renewal brings back a key only from the binding it supersedes)
  const C6 = key("bound-revoked", seed(67)), C7 = key("bound-renewal-a", seed(68)), C8 = key("bound-renewal-b", seed(69));
  const [bX, bA, bB] = [122, 123, 124].map(id);
  boundChain.slice(saved10.n).forEach((e) => push(enc(e)));
  pushNext(N, nId, "bind", bindAt(nId, bX, [CS(C6)]));
  pushNext(B, bId, "unbind", { binding: bX });
  pushNext(N, nId, "bind", bindAt(nId, bA, [CS(C7)]));
  pushNext(N, nId, "bind", bindAt(nId, bB, [CS(C8)], { supersedes: bA }));
  // (P: a channel-sign key K and an e2e-kem key, with the account, so a renewal that moves K to e2e-sign meets every
  // other rule: only the purpose check refuses it)
  const K = key("bound-purpose-k", seed(70)), kemP = b64(new Uint8Array(32).fill(17)), bP = id(126);
  pushNext(N, nId, "bind", bindAt(nId, bP, [CS(K), EK(kemP)], { account }));
  const boundRevoked = [...entries];
  bindChain.push(
    { name: "reuse: the revoked chain replays", entries: boundRevoked, expect: "ok" },
    { name: "reuse: an unbound binding's key, brought back by renewing another live binding", entries: boundRevoked, append: next(N, nId, "bind", bindAt(nId, id(125), [CS(C6)], { supersedes: b1 })), expect: "bad_form" },
    { name: "reuse: a key only the older superseded binding had (A -> B, renewing B with A's key)", entries: boundRevoked, append: next(N, nId, "bind", bindAt(nId, id(125), [CS(C7)], { supersedes: bB })), expect: "bad_form" },
    { name: "reuse: renewing B with its own key", entries: boundRevoked, append: next(N, nId, "bind", bindAt(nId, id(125), [CS(C8)], { supersedes: bB })), expect: "ok" },
    { name: "reuse: a renewal of its own binding moving K from channel-sign to e2e-sign (the account kept)", entries: boundRevoked, append: next(N, nId, "bind", bindAt(nId, id(125), [ES(K), EK(kemP)], { supersedes: bP, account })), expect: "bad_form" },
    { name: "reuse: the same renewal keeping K as channel-sign", entries: boundRevoked, append: next(N, nId, "bind", bindAt(nId, id(125), [CS(K), EK(kemP)], { supersedes: bP, account })), expect: "ok" },
    { name: "reuse: another live binding's key, brought in by renewing a third", entries: boundRevoked, append: next(N, nId, "bind", bindAt(nId, id(125), [CS(C8)], { supersedes: b1 })), expect: "bad_form" },
  );
  restore();
  // (on the honest chain: every rule of one bind entry)
  const onHonest = (name, by, byId, op, extra, expect, kind) => ({ name, entries: honest, append: next(by, byId, op, extra, kind), expect });
  const ident32 = b64(ident);
  bindChain.push(
    onHonest("bind: a native device binds a channel-sign key", N, nId, "bind", bindAt(nId, b1, [CS(C)]), "ok"),
    onHonest("bind: a browser device binds its keys for all three purposes (no tier)", B, bId, "bind", bindAt(bId, b2, [CS(C2), ES(E2), EK(kemB)], { account }), "ok"),
    onHonest("bind: the keys of another device", N, nId, "bind", bindAt(bId, b1, [CS(C)]), "bad_form"),
    onHonest("bind: by the recovery key", R2, null, "bind", bindAt(nId, b1, [CS(C)]), "device_unknown", "recovery"),
    onHonest("bind: no bound key", N, nId, "bind", bindAt(nId, b1, []), "bad_form"),
    onHonest("bind: four bound keys", N, nId, "bind", bindAt(nId, b1, [CS(C), ES(E2), EK(kemB), ES(E3)], { account }), "bad_form"),
    onHonest("bind: a purpose twice", N, nId, "bind", bindAt(nId, b1, [CS(C), CS(C5)]), "bad_form"),
    onHonest("bind: channel-sign with alg x25519", N, nId, "bind", bindAt(nId, b1, [{ ...CS(C), alg: "x25519" }]), "bad_form"),
    onHonest("bind: e2e-kem with alg ed25519 (a KEM key never signs)", N, nId, "bind", bindAt(nId, b1, [CS(C), { ...EK(b64(C5.raw)), alg: "ed25519" }], { account }), "bad_form"),
    onHonest("bind: one key for channel-sign and e2e-sign in one entry", N, nId, "bind", bindAt(nId, b1, [CS(C), ES(C)], { account }), "bad_form"),
    onHonest("bind: one key for e2e-sign and e2e-kem in one entry", N, nId, "bind", bindAt(nId, b1, [ES(E3), EK(b64(E3.raw))], { account }), "bad_form"),
    onHonest("bind: a small-order channel-sign key", N, nId, "bind", bindAt(nId, b1, [{ ...CS(C), key: ident32 }]), "bad_signature"),
    onHonest("bind: an e2e-kem key of zero", N, nId, "bind", bindAt(nId, b1, [CS(C), EK(b64(new Uint8Array(32)))], { account }), "bad_form"),
    onHonest("bind: an unknown purpose", N, nId, "bind", bindAt(nId, b1, [CS(C), { purpose: "approve", alg: "ed25519", key: b64(C5.raw) }]), "unsupported_op"),
    onHonest("bind: a purpose that couldn't be one", N, nId, "bind", bindAt(nId, b1, [CS(C), { purpose: "Approve", alg: "ed25519", key: b64(C5.raw) }]), "bad_form"),
    onHonest("bind: an unknown purpose of an unknown alg", N, nId, "bind", bindAt(nId, b1, [CS(C), { purpose: "approve", alg: "p256", key: b64(C5.raw) }]), "bad_form"),
    onHonest("bind: an unknown purpose beside a malformed key", N, nId, "bind", bindAt(nId, b1, [{ ...CS(C), key: "x" }, { purpose: "approve", alg: "ed25519", key: b64(C5.raw) }]), "bad_form"),
    onHonest("bind: an unknown purpose, by the recovery key", R2, null, "bind", bindAt(nId, b1, [{ ...CS(C), purpose: "approve" }]), "device_unknown", "recovery"),
    onHonest("bind: not_after_ms exactly 30 days after at_ms", N, nId, "bind", bindAt(nId, b1, [CS(C)], { not_after_ms: NOW - DAY + 30 * DAY }), "ok"),
    onHonest("bind: not_after_ms past 30 days after at_ms", N, nId, "bind", bindAt(nId, b1, [CS(C)], { not_after_ms: NOW - DAY + 30 * DAY + 1 }), "bad_form"),
    onHonest("bind: not_after_ms at at_ms (an empty lifetime)", N, nId, "bind", bindAt(nId, b1, [CS(C)], { not_after_ms: NOW - DAY }), "bad_form"),
    onHonest("bind: an e2e purpose without the account", N, nId, "bind", bindAt(nId, b1, [CS(C), ES(E3)]), "bad_form"),
    onHonest("bind: the account without an e2e purpose", N, nId, "bind", bindAt(nId, b1, [CS(C)], { account }), "bad_form"),
    onHonest("bind: no request digest", N, nId, "bind", bindAt(nId, b1, [CS(C)], { request: undefined }), "bad_form"),
    onHonest("bind: d1.1's chain_seq and chain_hash (removed forms)", N, nId, "bind", bindAt(nId, b1, [CS(C)], { chain_seq: headAt.seq, chain_hash: headAt.hash }), "unsupported_op"),
  );
  // (the removed device on the transfers' removed chain: the browser device removed at the honest chain's next seq)
  push(enc(removedChain[removedChain.length - 1]));
  bindChain.push({ name: "bind: by a removed device", entries: removedChain, append: next(B, bId, "bind", bindAt(bId, b1, [CS(C)])), expect: "device_unknown" });
  restore();
  chain.push(...bindChain);

  // ---- 10b. backup repo bindings (pod-e2e-backup.md K1): "repo" device-chain entries, one live binding per
  // (project, machine), replaced only by naming the live binding's seq; then the lookups a host makes (checkRepoKey)
  // and the key fingerprint's exact bytes. The repo chain is the honest chain plus three bindings and one replacement.
  const saved10b = { seq, head, n: entries.length };
  const restore10b = () => { entries.length = saved10b.n; seq = saved10b.seq; head = saved10b.head; };
  const RP = "proj_7", RM1 = "machine-a", RM2 = "machine-b";
  const repoId = (n) => createHash("sha256").update(`a rustic repo ${n}`).digest("hex");
  const repoKeyBytes = (n) => new Uint8Array(32).fill(n);
  // (the fingerprint, computed here from the design's formula, independently of chain.mjs's repoKeyFp)
  const repoFp = (proj, mach, k) => b64(createHash("sha256").update(Buffer.concat([Buffer.from(`sagebrush.fp.v1\nrepo-key\n${fleet}\n${proj}\n${mach}\n`), Buffer.from(k)])).digest());
  const fpA = repoFp(RP, RM1, repoKeyBytes(31)), fpB = repoFp(RP, RM2, repoKeyBytes(32)), fpA2 = repoFp(RP, RM1, repoKeyBytes(33));
  const repoAt = (mach, n, fp, extra = {}) => DROP({ project: RP, machine: mach, repo_id: repoId(n), key_fp: fp, ...extra });
  pushNext(B, bId, "repo", repoAt(RM1, 1, fpA));
  const seqA1 = seq - 1; // (machine a's first binding: `seq` is the next entry's)
  pushNext(N, nId, "repo", repoAt(RM2, 2, fpB));
  const repoChainFirst = [...entries];
  pushNext(B, bId, "repo", repoAt(RM1, 3, fpA2, { replaces: seqA1 }));
  const seqA2 = seq - 1; // (machine a's live binding on the repo chain)
  const repoChain = [...entries];
  const repoHeadSeq = seq - 1;
  const backToRepoChain = () => { entries.length = repoChain.length; seq = seqA2 + 1; head = sha256b64(signedBytes("sb.device-chain.v1", JSON.parse(repoChain.at(-1)).signer, JSON.parse(repoChain.at(-1)).body)); };
  // (and a re-key of machine a: the same repo, a new key, replacing the live binding)
  pushNext(N, nId, "repo", repoAt(RM1, 3, repoFp(RP, RM1, repoKeyBytes(37)), { replaces: seqA2 }));
  const repoRekeyed = [...entries];
  backToRepoChain();
  // (and a move of machine a to another repo that keeps its key: the binding changes, its key_fp doesn't)
  pushNext(N, nId, "repo", repoAt(RM1, 7, fpA2, { replaces: seqA2 }));
  const seqA3 = seq - 1;
  const repoSameKey = [...entries];
  // (the appends at that chain's head, made before going back)
  const sameKeyStale = next(N, nId, "repo", repoAt(RM1, 8, repoFp(RP, RM1, repoKeyBytes(38)), { replaces: seqA2 }));
  const sameKeyLive = next(N, nId, "repo", repoAt(RM1, 8, repoFp(RP, RM1, repoKeyBytes(38)), { replaces: seqA3 }));
  backToRepoChain();
  const onRepo = (name, by, byId, extra, expect, kind) => ({ name, entries: repoChain, append: next(by, byId, "repo", extra, kind), expect });
  chain.push(
    { name: "repo: the repo chain replays (two machines of one project, one replaced)", entries: repoChain, expect: "ok" },
    onRepo("repo: a third machine, by a browser device (no tier)", B, bId, repoAt("machine-c", 4, repoFp(RP, "machine-c", repoKeyBytes(34))), "ok"),
    onRepo("repo: the same machine in another project", N, nId, { ...repoAt(RM1, 5, repoFp("proj_8", RM1, repoKeyBytes(35))), project: "proj_8" }, "ok"),
    onRepo("repo: a bound machine again, without replaces (a 'first key' over a live binding)", N, nId, repoAt(RM1, 6, repoFp(RP, RM1, repoKeyBytes(36))), "bad_form"),
    onRepo("repo: replacing a stale binding (the one before the live one)", N, nId, repoAt(RM1, 6, repoFp(RP, RM1, repoKeyBytes(36)), { replaces: seqA1 }), "bad_form"),
    onRepo("repo: replacing the live binding by its seq", N, nId, repoAt(RM1, 6, repoFp(RP, RM1, repoKeyBytes(36)), { replaces: seqA2 }), "ok"),
    onRepo("repo: replaces naming a key_fp, not a seq", N, nId, repoAt(RM1, 6, repoFp(RP, RM1, repoKeyBytes(36)), { replaces: fpA2 }), "bad_form"),
    onRepo("repo: replaces naming another machine's binding", N, nId, repoAt(RM1, 6, repoFp(RP, RM1, repoKeyBytes(36)), { replaces: seqA2 - 1 }), "bad_form"),
    onRepo("repo: the same binding again, replacing itself", N, nId, repoAt(RM1, 3, fpA2, { replaces: seqA2 }), "bad_form"),
    onRepo("repo: a new key for the same repo (a re-key)", N, nId, repoAt(RM1, 3, repoFp(RP, RM1, repoKeyBytes(37)), { replaces: seqA2 }), "ok"),
    onRepo("repo: replaces on a machine with no binding", N, nId, repoAt("machine-c", 4, repoFp(RP, "machine-c", repoKeyBytes(34)), { replaces: seqA1 }), "bad_form"),
    // (the binding moved to another repo and kept its key: a device still replacing the binding it saw before is
    //  stale, though the key_fp it would have named is unchanged)
    { name: "repo: after a move that kept the key, replacing the binding before it", entries: repoSameKey, append: sameKeyStale, expect: "bad_form" },
    { name: "repo: after a move that kept the key, replacing the live binding", entries: repoSameKey, append: sameKeyLive, expect: "ok" },
    onRepo("repo: by the recovery key", R2, null, repoAt("machine-c", 4, repoFp(RP, "machine-c", repoKeyBytes(34))), "device_unknown", "recovery"),
    onRepo("repo: no machine", N, nId, repoAt(undefined, 4, fpA), "bad_form"),
    onRepo("repo: a machine id with a slash", N, nId, repoAt("m/x", 4, fpA), "bad_form"),
    onRepo("repo: a machine id of 65 characters", N, nId, repoAt("m".repeat(65), 4, fpA), "bad_form"),
    onRepo("repo: a machine id of 64 characters", N, nId, repoAt("m".repeat(64), 4, fpA), "ok"),
    onRepo("repo: an empty project id", N, nId, { ...repoAt("machine-c", 4, fpA), project: "" }, "bad_form"),
    onRepo("repo: a repo id in upper-case hex", N, nId, { ...repoAt("machine-c", 4, fpA), repo_id: repoId(4).toUpperCase() }, "bad_form"),
    onRepo("repo: a repo id of 63 hex digits", N, nId, { ...repoAt("machine-c", 4, fpA), repo_id: repoId(4).slice(1) }, "bad_form"),
    onRepo("repo: a key_fp that isn't 32 bytes", N, nId, { ...repoAt("machine-c", 4, fpA), key_fp: fpA.slice(1) }, "bad_form"),
    onRepo("repo: an extra field", N, nId, repoAt("machine-c", 4, fpA, { key: b64(repoKeyBytes(34)) }), "unsupported_op"),
    // (the control plane's case: a service key signs no chain entry, so it can neither set nor replace a binding)
    { name: "repo: signed with a service key", entries: repoChain, append: rawSeal("sb.device-chain.v1", { kind: "service", id: s1Id, alg: "ed25519", key: S1.key },
      body("repo", repoAt(RM1, 6, repoFp(RP, RM1, repoKeyBytes(36)), { replaces: seqA2 })), S1), expect: "bad_signature" },
  );
  restore10b();
  // (the removed device on the transfers' removed chain, as the bindings' row does)
  push(enc(removedChain[removedChain.length - 1]));
  chain.push({ name: "repo: by a removed device", entries: removedChain, append: next(B, bId, "repo", repoAt("machine-c", 4, fpA)), expect: "device_unknown" });
  restore10b();
  // ---- 10c. the repo statements (pod-e2e-backup.md K1, K2), each verified against the repo chain: a device's release
  // of a machine's key to this host (sb.repo-key.v1, verifyRepoKey), and the host's offer of a new repo
  // (sb.repo-offer.v1, verifyRepoOffer). The 32-byte key travels beside each; its fingerprint must be key_fp.
  const RHS = { kind: "host", id: host, alg: "ed25519", key: H.key };
  const fpC = repoFp(RP, "machine-c", repoKeyBytes(39));
  const rkBody = (extra = {}) => DROP({ fleet, aud: AUD, host, project: RP, machine: RM1, repo_id: repoId(3), key_fp: fpA2, chain_seq: repoHeadSeq, at_ms: NOW - 1000, not_after_ms: NOW + 5 * 60_000, ...extra });
  const roBody = (extra = {}) => DROP({ fleet, aud: AUD, host, project: RP, machine: "machine-c", repo_id: repoId(9), key_fp: fpC, at_ms: NOW - 1000, not_after_ms: NOW + 5 * 60_000, ...extra });
  const rk = (by, byId, b) => txt(seal("sb.repo-key.v1", signer(by, byId), b, by));
  const ro = (b, s = RHS, k = H) => rawSeal("sb.repo-offer.v1", s, b, k);
  const k33 = b64(repoKeyBytes(33)), k39 = b64(repoKeyBytes(39));
  const repo_statements = {
    chain: repoChain, host_cert: cert, host,
    keys: [
      { name: "a browser device releases the bound key to this host", bytes: rk(B, bId, rkBody()), key: k33, expect: "ok" },
      { name: "a native device releases it", bytes: rk(N, nId, rkBody()), key: k33, expect: "ok" },
      { name: "a release to another host", bytes: rk(N, nId, rkBody({ host: id(57) })), key: k33, expect: "not_granted" },
      { name: "the replaced binding's repo and key", bytes: rk(N, nId, rkBody({ repo_id: repoId(1), key_fp: fpA })), key: b64(repoKeyBytes(31)), expect: "not_granted" },
      { name: "the bound binding, another key beside it", bytes: rk(N, nId, rkBody()), key: b64(repoKeyBytes(34)), expect: "not_granted" },
      { name: "a machine the chain binds no repo for (a first key)", bytes: rk(N, nId, rkBody({ machine: "machine-c", repo_id: repoId(9), key_fp: fpC })), key: k39, expect: "not_granted" },
      { name: "a 16-byte key beside it", bytes: rk(N, nId, rkBody()), key: b64(new Uint8Array(16).fill(33)), expect: "bad_form" },
      { name: "lives exactly 10 minutes", bytes: rk(N, nId, rkBody({ not_after_ms: NOW - 1000 + 10 * 60_000 })), key: k33, expect: "ok" },
      { name: "lives past 10 minutes", bytes: rk(N, nId, rkBody({ not_after_ms: NOW - 1000 + 10 * 60_000 + 1 })), key: k33, expect: "bad_form" },
      { name: "expired", bytes: rk(N, nId, rkBody({ at_ms: NOW - 6 * 60_000, not_after_ms: NOW })), key: k33, expect: "grant_expired" },
      { name: "at_ms exactly 5 minutes ahead", bytes: rk(N, nId, rkBody({ at_ms: NOW + 5 * 60_000, not_after_ms: NOW + 10 * 60_000 })), key: k33, expect: "ok" },
      { name: "at_ms more than 5 minutes ahead", bytes: rk(N, nId, rkBody({ at_ms: NOW + 5 * 60_000 + 1, not_after_ms: NOW + 10 * 60_000 })), key: k33, expect: "grant_expired" },
      { name: "a chain_seq past the head", bytes: rk(N, nId, rkBody({ chain_seq: repoHeadSeq + 1 })), key: k33, expect: "device_unknown" },
      { name: "signed by the host", bytes: rawSeal("sb.repo-key.v1", RHS, rkBody(), H), key: k33, expect: "bad_signature" },
      { name: "signed with a service key", bytes: rawSeal("sb.repo-key.v1", { kind: "service", id: s1Id, alg: "ed25519", key: S1.key }, rkBody(), S1), key: k33, expect: "bad_signature" },
      { name: "an extra field (the key inside)", bytes: rk(N, nId, rkBody({ key: k33 })), key: k33, expect: "bad_form" },
    ],
    // (each asked about machine-c unless it names another machine; bound: the chain already names exactly this offer)
    offers: [
      { name: "a new repo for a machine the chain binds nothing for", bytes: ro(roBody()), key: k39, expect: "ok", bound: false },
      { name: "a bound machine's own repo and key again", machine: RM1, bytes: ro(roBody({ machine: RM1, repo_id: repoId(3), key_fp: fpA2 })), key: k33, expect: "ok", bound: true },
      { name: "a new repo over a bound machine", machine: RM1, bytes: ro(roBody({ machine: RM1, key_fp: repoFp(RP, RM1, repoKeyBytes(39)) })), key: k39, expect: "not_granted" },
      { name: "an offer for another machine than asked", bytes: ro(roBody({ machine: "machine-d", key_fp: repoFp(RP, "machine-d", repoKeyBytes(39)) })), key: k39, expect: "not_granted" },
      { name: "another key beside it", bytes: ro(roBody()), key: b64(repoKeyBytes(40)), expect: "not_granted" },
      { name: "signed by another host's key", bytes: ro(roBody(), RHS, H2), key: k39, expect: "bad_signature" },
      { name: "signed by the certified key, another key id in signer.key", bytes: ro(roBody(), { ...RHS, key: H2.key }, H), key: k39, expect: "bad_signature" },
      { name: "naming another host", bytes: ro(roBody({ host: id(57) })), key: k39, expect: "bad_signature" },
      { name: "signed by a device", bytes: rawSeal("sb.repo-offer.v1", signer(N, nId), roBody(), N), key: k39, expect: "bad_signature" },
      { name: "lives past 10 minutes", bytes: ro(roBody({ not_after_ms: NOW - 1000 + 10 * 60_000 + 1 })), key: k39, expect: "bad_form" },
      { name: "expired", bytes: ro(roBody({ at_ms: NOW - 6 * 60_000, not_after_ms: NOW })), key: k39, expect: "grant_expired" },
      { name: "at_ms exactly 5 minutes ahead", bytes: ro(roBody({ at_ms: NOW + 5 * 60_000, not_after_ms: NOW + 10 * 60_000 })), key: k39, expect: "ok", bound: false },
      { name: "at_ms more than 5 minutes ahead", bytes: ro(roBody({ at_ms: NOW + 5 * 60_000 + 1, not_after_ms: NOW + 10 * 60_000 })), key: k39, expect: "grant_expired" },
    ],
  };
  // (the lookups: on the repo chain, on its first two entries, and on the honest chain, which names no repo)
  const repo_bindings = {
    chains: { honest, first: repoChainFirst, repo: repoChain, rekeyed: repoRekeyed },
    project: RP,
    lookups: [
      { name: "a bound machine, the live repo and key", chain: "repo", machine: RM1, offer: { repo_id: repoId(3), key_fp: fpA2 }, expect: "ok", answer: "bound" },
      { name: "a bound machine, the replaced key", chain: "repo", machine: RM1, offer: { repo_id: repoId(1), key_fp: fpA }, expect: "not_granted" },
      { name: "a bound machine, the live key with another repo", chain: "repo", machine: RM1, offer: { repo_id: repoId(1), key_fp: fpA2 }, expect: "not_granted" },
      { name: "a bound machine, the other machine's repo and key", chain: "repo", machine: RM1, offer: { repo_id: repoId(2), key_fp: fpB }, expect: "not_granted" },
      { name: "a bound machine, no offer (a first key or an init)", chain: "repo", machine: RM1, offer: null, expect: "not_granted" },
      { name: "the second machine, its own repo and key", chain: "repo", machine: RM2, offer: { repo_id: repoId(2), key_fp: fpB }, expect: "ok", answer: "bound" },
      { name: "a machine the chain names no repo for", chain: "repo", machine: "machine-c", offer: null, expect: "ok", answer: "unbound" },
      { name: "the honest chain names no repo", chain: "honest", machine: RM1, offer: null, expect: "ok", answer: "unbound" },
      { name: "before the replacement, the first key", chain: "first", machine: RM1, offer: { repo_id: repoId(1), key_fp: fpA }, expect: "ok", answer: "bound" },
      { name: "before the replacement, the later key", chain: "first", machine: RM1, offer: { repo_id: repoId(3), key_fp: fpA2 }, expect: "not_granted" },
      { name: "after a re-key, the live repo with the replaced key_fp", chain: "rekeyed", machine: RM1, offer: { repo_id: repoId(3), key_fp: fpA2 }, expect: "not_granted" },
      { name: "after a re-key, the live repo with the new key_fp", chain: "rekeyed", machine: RM1, offer: { repo_id: repoId(3), key_fp: repoFp(RP, RM1, repoKeyBytes(37)) }, expect: "ok", answer: "bound" },
      { name: "a machine id with a slash", chain: "repo", machine: "machine-a/x", offer: null, expect: "bad_form" },
      { name: "an empty machine id", chain: "repo", machine: "", offer: null, expect: "bad_form" },
    ],
    // (repoKeyFp: each key's fingerprint, or the refusal)
    fingerprints: [
      { name: "machine a's first key", project: RP, machine: RM1, key: b64(repoKeyBytes(31)), expect: "ok", fp: fpA },
      { name: "machine b's key", project: RP, machine: RM2, key: b64(repoKeyBytes(32)), expect: "ok", fp: fpB },
      { name: "the same key on another machine differs", project: RP, machine: RM2, key: b64(repoKeyBytes(31)), expect: "ok", fp: repoFp(RP, RM2, repoKeyBytes(31)) },
      { name: "a 16-byte key", project: RP, machine: RM1, key: b64(new Uint8Array(16).fill(31)), expect: "bad_form" },
      { name: "a project id with a newline", project: "proj\n7", machine: RM1, key: b64(repoKeyBytes(31)), expect: "bad_form" },
    ],
  };

  // (bound browser-session records, each opened against a named chain: bound, removed, renewed or honest)
  const bsBody = (extra = {}) => DROP({ fleet, aud: AUD, at_ms: NOW - 1000, not_before_ms: NOW - 1000, not_after_ms: NOW + 3_600_000, session: id(120), host, agent,
    browser_gen: 1, host_gen: 3, chain_seq: headAt.seq, app_session_pub: b64(new Uint8Array(32).fill(14)), account_origins_manifest_sha256: b64(new Uint8Array(32).fill(1)),
    exceptions_sha256: b64(new Uint8Array(32).fill(2)), suite: "aesgcm", ...extra });
  const boundSigner = (bid, k) => ({ kind: "bound", id: bid, alg: "ed25519", key: k.key });
  const brec = (bid, k, extra, signWith = k) => txt(seal("sb.browser-session.v1", boundSigner(bid, k), bsBody(extra), signWith));
  const bound_records = [
    { name: "a record signed by a live binding's channel-sign key", bytes: brec(b1, C), expect: "ok" },
    { name: "a record naming no suite", bytes: brec(b1, C, { suite: undefined }), expect: "ok" },
    { name: "a record by the browser device's binding (with an account)", bytes: brec(b2, C2), expect: "ok" },
    { name: "a record by the renewal's binding", bytes: brec(b6, C), chain: "renewed", expect: "ok" },
    { name: "a record by a binding a renewal ended", bytes: brec(b1, C), chain: "renewed", expect: "device_removed" },
    { name: "a record by an unknown binding", bytes: brec(id(118), C), expect: "device_unknown" },
    { name: "a record by a binding on a chain without bindings", bytes: brec(b1, C), chain: "honest", expect: "device_unknown" },
    { name: "a record by an unbound binding", bytes: brec(b3, C3), expect: "device_removed" },
    { name: "a record by a binding whose root was removed", bytes: brec(b2, C2), chain: "removed", expect: "device_removed" },
    { name: "a key id that isn't the binding's channel-sign key", bytes: brec(b1, C2), expect: "bad_signature" },
    { name: "the e2e-sign key of a binding with channel-sign signing", bytes: brec(b2, E2), expect: "bad_signature" },
    { name: "a binding without a channel-sign key", bytes: brec(b5, E3), expect: "bad_signature" },
    { name: "a bad signature (another key under the channel-sign key's id)", bytes: brec(b1, C, {}, C5), expect: "bad_signature" },
    { name: "a record's window ending after its binding's", bytes: brec(b1, C, { not_after_ms: NOW + 7 * DAY + 1 }), expect: "grant_expired" },
    { name: "a record's window ending with its binding's", bytes: brec(b1, C, { not_after_ms: NOW + 7 * DAY }), expect: "ok" },
    { name: "a record's window starting before its binding's at_ms", bytes: brec(b1, C, { not_before_ms: NOW - DAY - 1 }), expect: "grant_expired" },
    { name: "now past the binding's window, the record's inside it", bytes: brec(b4, C4, { at_ms: NOW - 2 * DAY, not_before_ms: NOW - 2 * DAY, not_after_ms: NOW - DAY }), expect: "grant_expired" },
    { name: "now 1 ms before the record's not_before_ms, inside the binding's window", bytes: brec(b1, C, { not_before_ms: NOW + 1, not_after_ms: NOW + 3_600_000 }), expect: "grant_expired" },
    { name: "now at the record's not_before_ms", bytes: brec(b1, C, { not_before_ms: NOW, not_after_ms: NOW + 3_600_000 }), expect: "ok" },
    { name: "now past the record's window, inside the binding's", bytes: brec(b1, C, { not_before_ms: NOW - 7_200_000, not_after_ms: NOW - 3_600_000 }), expect: "grant_expired" },
    { name: "now at the record's not_after_ms", bytes: brec(b1, C, { not_after_ms: NOW }), expect: "grant_expired" },
    { name: "a record with an unknown suite", bytes: brec(b1, C, { suite: "aes" }), expect: "bad_form" },
    { name: "a record with an extra field", bytes: brec(b1, C, { extra: 1 }), expect: "bad_form" },
    { name: "a record for another audience", bytes: brec(b1, C, { aud: "https://sagebrush.space" }), expect: "bad_audience" },
    { name: "a record for another fleet", bytes: brec(b1, C, { fleet: id(121) }), expect: "bad_form" },
    { name: "a device-signed record opened as a bound one", bytes: txt(seal("sb.browser-session.v1", signer(N, nId), bsBody(), N)), expect: "bad_signature" },
    { name: "a bound signer on a host op", bytes: await forge("sb.host-op.v1", boundSigner(b1, C), JSON.parse(host_ops[0].bytes).body, C), type: "sb.host-op.v1", schema: "host-op", expect: "bad_signature" },
    { name: "a bound signer on a chain entry", bytes: await forge("sb.device-chain.v1", boundSigner(b1, C), JSON.parse(boundChain[boundChain.length - 1]).body, C), type: "sb.device-chain.v1", schema: "device-chain", expect: "bad_signature" },
  ];

  // (browser-session records through openBrowserSession, by a device or a binding on the bound chain: the record's mode
  // and scope. Absent mode is drive; absent scope is agent, and only in a drive record; agent is present iff scope is
  // agent; scope host only with mode streams. `opened` is the result's mode, scope and session key when ok)
  const drec = (extra) => txt(seal("sb.browser-session.v1", signer(N, nId), bsBody(extra), N));
  const HOSTS = { scope: "host", mode: "streams", agent: undefined };
  // (a legacy record's text reserialized as a host-scope streams record under its old signature: the signature covers
  // the canonical body, so the new bytes don't verify)
  const reserialize = (text) => { const e = JSON.parse(text); return canonText({ ...e, body: DROP({ ...e.body, ...HOSTS }) }); };
  const browser_sessions = [
    { name: "a device record without mode or scope (as before): drive, agent", bytes: drec(), expect: "ok", opened: `drive agent ${agent}` },
    { name: "a bound record without mode or scope (as before): drive, agent", bytes: brec(b1, C), expect: "ok", opened: `drive agent ${agent}` },
    { name: "mode drive named, no scope: agent", bytes: drec({ mode: "drive" }), expect: "ok", opened: `drive agent ${agent}` },
    { name: "mode drive, scope agent, both named", bytes: drec({ mode: "drive", scope: "agent" }), expect: "ok", opened: `drive agent ${agent}` },
    { name: "mode streams, scope agent", bytes: drec({ mode: "streams", scope: "agent" }), expect: "ok", opened: `streams agent ${agent}` },
    { name: "a bound record: mode streams, scope agent", bytes: brec(b1, C, { mode: "streams", scope: "agent" }), expect: "ok", opened: `streams agent ${agent}` },
    { name: "scope host, mode streams, no agent (the key is @host)", bytes: drec(HOSTS), expect: "ok", opened: "streams host @host" },
    { name: "a bound record: scope host, mode streams, no agent", bytes: brec(b1, C, HOSTS), expect: "ok", opened: "streams host @host" },
    { name: "scope host naming an agent", bytes: drec({ ...HOSTS, agent }), expect: "bad_form" },
    { name: "scope agent without an agent", bytes: drec({ scope: "agent", agent: undefined }), expect: "bad_form" },
    { name: "no scope (agent) without an agent", bytes: drec({ agent: undefined }), expect: "bad_form" },
    { name: "scope host, mode drive", bytes: drec({ ...HOSTS, mode: "drive" }), expect: "bad_form" },
    { name: "scope host, no mode (drive)", bytes: drec({ ...HOSTS, mode: undefined }), expect: "bad_form" },
    { name: "a bound record: scope host, mode drive", bytes: brec(b1, C, { ...HOSTS, mode: "drive" }), expect: "bad_form" },
    { name: "mode streams without a scope, with an agent (an absent scope never upgrades)", bytes: drec({ mode: "streams" }), expect: "bad_form" },
    { name: "mode streams without a scope or an agent", bytes: drec({ mode: "streams", agent: undefined }), expect: "bad_form" },
    { name: "an unknown mode", bytes: drec({ mode: "watch", scope: "agent" }), expect: "bad_form" },
    { name: "an unknown scope", bytes: drec({ mode: "streams", scope: "fleet" }), expect: "bad_form" },
    { name: "a mode that isn't a string", bytes: drec({ mode: 1 }), expect: "bad_form" },
    { name: "a legacy device record reserialized as scope host, mode streams, under its old signature", bytes: reserialize(drec()), expect: "bad_signature" },
    { name: "a legacy bound record reserialized as scope host, mode streams, under its old signature", bytes: reserialize(brec(b1, C)), expect: "bad_signature" },
    { name: "a record whose suite isn't the one used (chachapoly)", bytes: drec(HOSTS), suite: "chachapoly", expect: "bad_form" },
  ];

  // ---- the fleet fingerprint (host pairing's trust anchor): over the fleet id and the genesis entry's exact bytes
  const fp = async (name, f, genesis) => { const full = await fleetFingerprint(f, enc(genesis)); return { name, fleet: f, genesis, full: b64(full), shown: showFingerprint(full) }; };
  const fingerprints = [
    await fp("the honest chain's genesis", fleet, honest[0]),
    await fp("the same genesis under another fleet id", id(59), honest[0]),
    await fp("one byte more after the genesis's text: other bytes, another fingerprint", fleet, honest[0] + " "),
  ];

  // ---- 11. a host's candidate list (sb.host-candidates.v1, fleet reachability r2 §4): signed by the objects' host
  // under its certificate above; browser entries in plaintext, host entries sealed per peer to an X25519 key from
  // deriveKeyPair(enc_ikm). Each case opens as its ctx says: `self` names the reading peer ("p2-as-p1": peer 2's key
  // reading peer 1's section), `current` the list held before, `revoked` the certificate's state.
  const HC = await buildHostCandidates({ fleet, host, H, H2, N, nId, signer, certHash, keyFromSeed, seed, id });
  // ---- 12. an agent's message to an agent on another host (sb.host-message.v1, fleet reachability r2 §3): signed by
  // the objects' host under its certificate, checked by the receiving host (to_host) under the grants it holds
  const HM = buildHostMessages({ fleet, host, H, H2, N, nId, signer, agent, tag, honest, id });
  // ---- 13. the Worker's freshness receipt (sb.fleet-head.v1, the freshness rule) against the honest chain's service keys, and
  // the host's freshness timer as event sequences on a monotonic clock
  // (two fetched chains past the honest head, for the second phase of an ahead receipt: two policy entries, or a
  // service-key rotation to S3 and a policy entry)
  const policyOn = () => enc(next(N, nId, "policy", { policy: { require_native_for_widening: true } }));
  restore();
  push(policyOn()); push(policyOn());
  const fetchedPlain = [...entries];
  restore();
  const S3 = keyFromSeed(seed(80));
  push(enc(next(N, nId, "service-key", { service_key: { id: id(170), alg: "ed25519", key: b64(S3.raw) } }))); push(policyOn());
  const fetchedRotated = [...entries];
  restore();
  // (and a rotation AFTER the first new entry: a policy entry, the rotation to S3, a policy entry)
  push(policyOn());
  push(enc(next(N, nId, "service-key", { service_key: { id: id(170), alg: "ed25519", key: b64(S3.raw) } }))); push(policyOn());
  const fetchedRotatedLater = [...entries];
  restore();
  const FH = buildFleetHeads({ fleet, host, N, nId, signer, S1, S2, s1Id, s2Id, s1Seq, s2Seq, headAt, id, keyFromSeed, seed, fetchedPlain, fetchedRotated, fetchedRotatedLater, S3 });

  return {
    $comment: "Shared fleet-protocol vectors (agent-autonomous-schemas.md r2.5 §9, §3.7.5, §3.8.3). Built by test/make-fleet-fixtures.mjs; every implementation must agree with every case. Mock data only: no real key, device or host.",
    freeze: FREEZE.sha256,
    aud: AUD, now_ms: NOW, ids, keys,
    canonical, base64url, ids_cases: idCases, ed25519,
    chain: { entries_note: "envelope texts, in order", cases: chain },
    service_keys: { chain: honest, cases: service_keys },
    lease_keys: { chain: leased, chain_cases: lease_chain, cases: lease_keys },
    fence_acks: { chain: honest, host_cert: cert, cases: fence_acks },
    leases: { chain: leased, host_cert: cert, host: host, host_key: certBody.fingerprint, requests: lease_requests, leases },
    objects: { chain: honest, host_cert: cert, grants, grant_acks, host_ops, approvals, envelopes, agent_messages, agent_replies },
    transfers: { chain: honest, chain_removed: removedChain, receipts: transfer_receipts, hosts: transfer_hosts },
    fleet_fingerprints: fingerprints,
    bindings: { chains: { honest, bound: boundChain, removed: boundRemoved, renewed: boundRenewed }, records: bound_records },
    // (each through openBrowserSession on the bindings' bound chain, in the suite named, aesgcm when absent)
    browser_sessions,
    // the agent's model bound, pinned (the schema's grant_agent.model must match it exactly)
    model_bounds: { pattern: "^[A-Za-z0-9][A-Za-z0-9_:@-]*([./][A-Za-z0-9][A-Za-z0-9_:@-]*)*$", minLength: 1, maxLength: 128 },
    // the broker rights, pinned (the schema's $defs/right must list exactly these, in this order)
    broker_rights: ["codex-access-token", "messages", "memory", "workspace", "browser"],
    host_candidates: { chain: honest, host_cert: cert, ...HC },
    host_messages: { chain: honest, host_cert: cert, ...HM },
    fleet_heads: { chain: honest, ...FH },
    repo_bindings,
    repo_statements,
  };
}

// (section 13, the freshness receipts and the timer)
function buildFleetHeads({ fleet, host, N, nId, signer, S1, S2, s1Id, s2Id, s1Seq, s2Seq, headAt, id, keyFromSeed, seed, fetchedPlain, fetchedRotated, fetchedRotatedLater, S3 }) {
  const sv = (sid, k) => ({ kind: "service", id: sid, alg: "ed25519", key: k.key });
  const d = (n) => b64(new Uint8Array(32).fill(n));
  const nonce = d(41), other = d(42);
  const known = { chain_seq: headAt.seq, head_hash: headAt.hash, grant_gen: 3, grant_digest: d(43) };
  const body = (extra = {}) => ({ fleet, aud: AUD, host, nonce, ...known, issued_at_ms: NOW - 1000, expires_at_ms: NOW + 29_000, ...extra });
  const head = (extra, k = S2, sg = sv(s2Id, S2)) => txt(seal("sb.fleet-head.v1", sg, body(extra), k));
  const h0 = head();
  const cases = [];
  // (expect is "ok" or a reason code; an accepted receipt's status is "equal" or "ahead")
  const add = (name, bytes, expect, ctx = {}) => cases.push(expect === "equal" || expect === "ahead" ? { name, bytes, ctx, expect: "ok", status: expect } : { name, bytes, ctx, expect });
  add("an equal receipt", h0, "equal");
  add("a receipt with the chain ahead", head({ chain_seq: headAt.seq + 2, head_hash: d(44) }), "ahead");
  add("a receipt with the grant ahead", head({ grant_gen: 4, grant_digest: d(45) }), "ahead");
  add("a receipt before the host's first grant (both null, known null)", head({ grant_gen: null, grant_digest: null }), "equal", { known: { ...known, grant_gen: null, grant_digest: null } });
  add("a first grant against a known null", h0, "ahead", { known: { ...known, grant_gen: null, grant_digest: null } });
  add("a replayed receipt (another nonce than the one just sent)", h0, "replay", { nonce: other });
  add("a reused nonce", h0, "replay", { seen: [nonce] });
  add("the right nonce with a lower seq", head({ chain_seq: s1Seq, head_hash: d(46) }, S1, sv(s1Id, S1)), "chain_fork");
  add("an equal seq with another hash (a fork)", head({ head_hash: d(47) }), "chain_fork");
  add("an equal gen with another digest (a substitution)", head({ grant_digest: d(48) }), "stale_generation");
  add("a lower grant gen", head({ grant_gen: 2, grant_digest: d(49) }), "stale_generation");
  add("no grant against a known one", head({ grant_gen: null, grant_digest: null }), "stale_generation");
  add("grant_gen without a digest", head({ grant_digest: null }), "bad_form");
  add("a wrong service key (another key under the service key's id)", head({}, keyFromSeed(seed(51)), sv(s2Id, keyFromSeed(seed(51)))), "bad_signature");
  add("the service key's id, another key's signature", head({}, keyFromSeed(seed(51))), "bad_signature");
  add("a key replaced before the receipt's seq", head({}, S1, sv(s1Id, S1)), "bad_signature");
  add("a device's signature", txt(enc(canonText({ v: 1, type: "sb.fleet-head.v1", signer: signer(N, nId), body: body(), sig: b64(N.sign(signedBytes("sb.fleet-head.v1", signer(N, nId), body()))) }))), "bad_signature");
  add("a receipt for another host", head({ host: id(160) }), "not_granted");
  add("another fleet", head({ fleet: id(161) }), "bad_form");
  add("another audience", head({ aud: "https://sagebrush.space" }), "bad_audience");
  add("an extra field", head({ version: 1 }), "bad_form");
  add("a lifetime of exactly 60 s", head({ issued_at_ms: NOW - 1000, expires_at_ms: NOW + 59_000 }), "equal");
  add("a lifetime of 61 s", head({ issued_at_ms: NOW - 1000, expires_at_ms: NOW + 60_000 }), "bad_form");
  add("a lifetime of 0", head({ issued_at_ms: NOW, expires_at_ms: NOW }), "bad_form");
  add("issued_at at now + 30 s", head({ issued_at_ms: NOW + 30_000, expires_at_ms: NOW + 60_000 }), "equal");
  add("issued_at at now + 31 s", head({ issued_at_ms: NOW + 31_000, expires_at_ms: NOW + 61_000 }), "clock_skew");
  add("far in the future, though not expired", head({ issued_at_ms: NOW + 3_600_000, expires_at_ms: NOW + 3_660_000 }), "clock_skew");
  add("now at expires_at + 30 s", head({ issued_at_ms: NOW - 50_000, expires_at_ms: NOW - 30_000 }), "equal");
  add("now at expires_at + 31 s", head({ issued_at_ms: NOW - 51_000, expires_at_ms: NOW - 31_000 }), "clock_skew");
  add("an arrival age of 90 s", head({ issued_at_ms: NOW - 90_000, expires_at_ms: NOW - 30_000 }), "equal");
  add("an arrival age of 91 s", head({ issued_at_ms: NOW - 91_000, expires_at_ms: NOW - 31_000 }), "clock_skew");
  // (the same boundaries to the millisecond)
  add("a lifetime of 60 000 ms", head({ issued_at_ms: NOW - 1000, expires_at_ms: NOW + 59_000 }), "equal");
  add("a lifetime of 60 001 ms", head({ issued_at_ms: NOW - 1000, expires_at_ms: NOW + 59_001 }), "bad_form");
  add("issued_at at now + 30 000 ms", head({ issued_at_ms: NOW + 30_000, expires_at_ms: NOW + 30_001 }), "equal");
  add("issued_at at now + 30 001 ms", head({ issued_at_ms: NOW + 30_001, expires_at_ms: NOW + 30_002 }), "clock_skew");
  add("now at expires_at + 30 000 ms", head({ issued_at_ms: NOW - 30_001, expires_at_ms: NOW - 30_000 }), "equal");
  add("now at expires_at + 30 001 ms", head({ issued_at_ms: NOW - 30_002, expires_at_ms: NOW - 30_001 }), "clock_skew");
  add("an arrival age of 90 000 ms", head({ issued_at_ms: NOW - 90_000, expires_at_ms: NOW - 30_000 }), "equal");
  add("an arrival age of 90 001 ms (with a 60 s life, also 30 001 ms past expiry: the age bound follows from the others)", head({ issued_at_ms: NOW - 90_001, expires_at_ms: NOW - 30_001 }), "clock_skew");

  // the timer: each sequence starts from freshInit(pins) and checks { admit, live } (and fetch, pins) after each step.
  // A receipt is verifyFleetHead's result; `wall` is the wall clock, which the timer never reads.
  const r = (n, status = "equal", p = known) => ({ status, ahead: { chain: status === "ahead", grant: false }, nonce: n, ...p });
  const higher = { ...known, chain_seq: known.chain_seq + 1, head_hash: d(52) };
  const RUN = { admit: true, live: "run" }, SUSPEND = { admit: false, live: "suspend" };
  const step = (mono, event, expect) => ({ mono, event, expect });
  const freshness = [
    { name: "at boot: suspended until the first verified success, through invalid answers", steps: [
      step(0, { kind: "poll-invalid" }, SUSPEND), step(1000, { kind: "poll-sent", nonce: d(60) }, SUSPEND), step(2000, { kind: "poll-invalid" }, SUSPEND),
      step(3000, { kind: "poll-ok-equal", receipt: r(d(60)) }, RUN)] },
    { name: "5 minutes of only invalid answers suspend; the next valid one resumes", steps: [
      step(0, { kind: "poll-sent", nonce: d(61) }, SUSPEND), step(1000, { kind: "poll-ok-equal", receipt: r(d(61)) }, RUN),
      step(60_000, { kind: "poll-sent", nonce: d(62) }, RUN), step(61_000, { kind: "poll-invalid" }, RUN), step(300_999, { kind: "poll-invalid" }, RUN),
      step(301_000, { kind: "poll-invalid" }, SUSPEND), step(302_000, { kind: "poll-sent", nonce: d(63) }, SUSPEND),
      step(303_000, { kind: "poll-ok-equal", receipt: r(d(63)) }, RUN)] },
    { name: "a receipt relayed by a peer (another nonce) never resumes", steps: [
      step(0, { kind: "poll-sent", nonce: d(64) }, SUSPEND), step(1000, { kind: "poll-ok-equal", receipt: r(d(65)) }, SUSPEND),
      step(2000, { kind: "poll-ok-equal", receipt: r(d(64)) }, RUN)] },
    { name: "a nonce counts once: the same receipt again doesn't reset the deadline", steps: [
      step(0, { kind: "poll-sent", nonce: d(66) }, SUSPEND), step(1000, { kind: "poll-ok-equal", receipt: r(d(66)) }, RUN),
      step(200_000, { kind: "poll-ok-equal", receipt: r(d(66)) }, RUN), step(301_000, { kind: "poll-invalid" }, SUSPEND)] },
    { name: "suspended, then a pushed newer head verifies: run, and the pins move", steps: [
      step(0, { kind: "poll-sent", nonce: d(67) }, SUSPEND), step(1000, { kind: "poll-ok-equal", receipt: r(d(67)) }, RUN),
      step(301_000, { kind: "poll-invalid" }, SUSPEND), step(302_000, { kind: "push", pins: higher }, { ...RUN, pins: higher })] },
    { name: "an equal or older push is ignored, and doesn't reset the deadline", steps: [
      step(0, { kind: "poll-sent", nonce: d(68) }, SUSPEND), step(1000, { kind: "poll-ok-equal", receipt: r(d(68)) }, RUN),
      step(100_000, { kind: "push", pins: known }, { ...RUN, pins: known }),
      step(200_000, { kind: "push", pins: { ...known, chain_seq: known.chain_seq - 1, head_hash: d(53) } }, { ...RUN, pins: known }),
      step(250_000, { kind: "push", pins: { ...known, head_hash: d(54) } }, { ...RUN, pins: known }),
      step(301_000, { kind: "poll-invalid" }, SUSPEND)] },
    { name: "a peer's claim above the pins: fetch, never persisted", steps: [
      step(0, { kind: "poll-sent", nonce: d(69) }, SUSPEND), step(1000, { kind: "poll-ok-equal", receipt: r(d(69)) }, RUN),
      step(2000, { kind: "peer-claim", claim: { ...known, chain_seq: known.chain_seq + 7, head_hash: d(55) } }, { ...RUN, fetch: true, pins: known }),
      step(3000, { kind: "peer-claim", claim: { ...known, grant_gen: 9, grant_digest: d(56) } }, { ...RUN, fetch: true, pins: known }),
      step(4000, { kind: "peer-claim", claim: { ...known, head_hash: d(57) } }, { ...RUN, fetch: true, pins: known }),
      step(5000, { kind: "peer-claim", claim: known }, { ...RUN, fetch: false, pins: known }),
      step(6000, { kind: "peer-claim", claim: { ...known, chain_seq: known.chain_seq - 1, head_hash: d(58) } }, { ...RUN, fetch: false, pins: known })] },
    { name: "an ahead receipt counts only once the fetch verifies", steps: [
      step(0, { kind: "poll-sent", nonce: d(70) }, SUSPEND), step(1000, { kind: "poll-ok-equal", receipt: r(d(70), "ahead", higher) }, SUSPEND),
      step(2000, { kind: "poll-ok-ahead-verified", receipt: { ...r(d(70), "ahead", higher), pins: higher } }, SUSPEND),
      step(3000, { kind: "poll-ok-ahead-verified", receipt: { ...r(d(70), "ahead", higher), finalized: true, finalized_at_ms: NOW, pins: higher } }, { ...RUN, pins: higher })] },
    { name: "a fetch that didn't reach the receipt's head counts for nothing", steps: [
      step(0, { kind: "poll-sent", nonce: d(71) }, SUSPEND),
      step(1000, { kind: "poll-ok-ahead-verified", receipt: { ...r(d(71), "ahead", { ...higher, chain_seq: higher.chain_seq + 1, head_hash: d(59) }), finalized: true, finalized_at_ms: NOW, pins: higher } }, { ...SUSPEND, pins: known })] },
    { name: "the deadline tracks the monotonic clock, not wall time", steps: [
      { ...step(0, { kind: "poll-sent", nonce: d(72) }, SUSPEND), wall: NOW },
      { ...step(1000, { kind: "poll-ok-equal", receipt: r(d(72)) }, RUN), wall: NOW + 1000 },
      { ...step(299_999, { kind: "poll-invalid" }, RUN), wall: NOW - 3_600_000 },
      { ...step(301_000, { kind: "poll-invalid" }, SUSPEND), wall: NOW - 3_500_000 }] },
    { name: "a push between a poll and its receipt: the push resumes; the receipt, now below the pins, doesn't reset", steps: [
      step(0, { kind: "poll-sent", nonce: d(75) }, SUSPEND), step(1000, { kind: "push", pins: higher }, { ...RUN, pins: higher }),
      step(2000, { kind: "poll-ok-equal", receipt: r(d(75)) }, { ...RUN, pins: higher }), step(301_000, { kind: "poll-invalid" }, SUSPEND)] },
    { name: "a finalized result without its finalize instant, or for another nonce, never resumes", steps: [
      step(0, { kind: "poll-sent", nonce: d(77) }, SUSPEND),
      step(1000, { kind: "poll-ok-ahead-verified", receipt: { ...r(d(77), "ahead", higher), finalized: true, pins: higher } }, { ...SUSPEND, pins: known }),
      step(2000, { kind: "poll-ok-ahead-verified", receipt: { ...r(d(78), "ahead", higher), finalized: true, finalized_at_ms: NOW, pins: higher } }, { ...SUSPEND, pins: known }),
      step(3000, { kind: "poll-ok-ahead-verified", receipt: { ...r(d(77), "ahead", higher), finalized: true, finalized_at_ms: NOW, pins: higher } }, { ...RUN, pins: higher })] },
  ];
  // the second phase: each receipt is ahead at the honest pin (verifyFleetHead), then finalized against a fetched chain
  // (finalizeFleetHead) and, when it is, fed to the timer as poll-ok-ahead-verified; `resumes` is the timer's answer
  const chainHash = (entries, n) => { const x = JSON.parse(entries[n]); return sha256b64(signedBytes(x.type, x.signer, x.body)); };
  const top = fetchedPlain.length - 1;
  const fin = [];
  const addFin = (name, bytes, fetched, expect, resumes) => fin.push({ name, bytes, fetched, expect, resumes });
  addFin("the same key still in force at the claimed seq: finalized, and it resumes", head({ chain_seq: top, head_hash: chainHash(fetchedPlain, top) }), "plain", "ok", true);
  addFin("a seq inside the fetched chain, below its head: finalized, and it resumes", head({ chain_seq: top - 1, head_hash: chainHash(fetchedPlain, top - 1) }), "plain", "ok", true);
  addFin("an old key, replaced before the claimed seq on the fetched chain: refused, and it doesn't resume", head({ chain_seq: top, head_hash: chainHash(fetchedRotated, top) }), "rotated", "bad_signature", false);
  addFin("the new key at the claimed seq: finalized, and it resumes", head({ chain_seq: top, head_hash: chainHash(fetchedRotated, top) }, S3, sv(id(170), S3)), "rotated", "ok", true);
  addFin("a head the fetched chain doesn't have at that seq: refused", head({ chain_seq: top, head_hash: d(73) }), "plain", "chain_fork", false);
  addFin("a seq past the fetched head: refused", head({ chain_seq: top + 1, head_hash: d(74) }), "plain", "device_unknown", false);
  // (the freshness and grant checks at finalize: `now_ms` is the wall clock when the fetch completes, `nonce_seen`
  // whether another success consumed the nonce meanwhile, `grant` the fetched grant when it isn't the pinned one)
  const ok7 = head({ chain_seq: top, head_hash: chainHash(fetchedPlain, top) });
  fin.push(
    { name: "finalized 20 s after verify, inside the receipt's window: it resumes", bytes: ok7, fetched: "plain", now_ms: NOW + 20_000, expect: "ok", resumes: true },
    { name: "fresh at verify, expired by finalize (an hour later): refused, the timer stays suspended", bytes: ok7, fetched: "plain", now_ms: NOW + 3_600_000, expect: "clock_skew", resumes: false },
    { name: "the nonce consumed during the fetch (another success first): refused", bytes: ok7, fetched: "plain", nonce_seen: true, expect: "replay", resumes: false },
    { name: "the fetched chain matches, the fetched grant has another digest: refused", bytes: ok7, fetched: "plain", grant: { gen: known.grant_gen, digest: d(76) }, expect: "stale_generation", resumes: false },
    { name: "the fetched chain matches, the fetched grant has another gen: refused", bytes: ok7, fetched: "plain", grant: { gen: known.grant_gen + 1, digest: known.grant_digest }, expect: "stale_generation", resumes: false },
    { name: "a key rotated after the receipt's seq, before the fetched head: the old key holds at the receipt's seq, and it resumes",
      bytes: head({ chain_seq: headAt.seq + 1, head_hash: chainHash(fetchedRotatedLater, headAt.seq + 1) }), fetched: "rotatedLater", expect: "ok", resumes: true },
  );
  const finalize = { chains: { plain: fetchedPlain, rotated: fetchedRotated, rotatedLater: fetchedRotatedLater }, cases: fin };
  return { host, nonce, known, now_ms: NOW, cases, freshness, finalize, deadline_ms: 300_000, control_events: ["poll-ok-equal", "poll-ok-ahead-verified", "push"] };
}

// (section 12, the host messages)
function buildHostMessages({ fleet, host, H, H2, N, nId, signer, agent, tag, honest, id }) {
  const hs = { kind: "host", id: host, alg: "ed25519", key: H.key };
  const hashes = honest.map((e) => { const x = JSON.parse(e); return sha256b64(signedBytes(x.type, x.signer, x.body)); });
  const head = hashes.length - 1;
  const to = id(150), toAgent = id(151), tag2 = id(152);
  const channel = b64(new Uint8Array(32).fill(21));
  const digest = (n) => b64(new Uint8Array(32).fill(n));
  const window = { not_before_ms: NOW - 1000, not_after_ms: NOW + 3_600_000 };
  // (each grant lists its networks, as a verified grant does: every tag its agents carry, "full" unless `nets` says)
  const g = (h, agents, extra = {}, nets = {}) => ({ host: h, ...window, agents, tags: [...new Set(agents.flatMap((a) => a.tags))].map((t) => ({ tag: t, name: "n", ...(nets[t] ?? {}) })), ...extra });
  const st = (hub) => ({ [tag]: { topology: "star", hub } });
  const hubSender = { host, agent }, hubRecipient = { host: to, agent: toAgent }, hubElsewhere = { host: id(162), agent: id(160) };
  const grants = {
    sender: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }]) },
    recipient: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }]) },
    sender_no_messages: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: [], tags: [tag] }]) },
    sender_every_other_right: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["codex-access-token", "memory", "workspace", "browser"], tags: [tag] }]) },
    recipient_no_messages: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["browser"], tags: [tag] }]) },
    recipient_other_tags: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages"], tags: [tag2] }]) },
    sender_expired: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }], { not_after_ms: NOW }) },
    sender_other_host: { gen: 3, digest: digest(31), body: g(id(153), [{ agent, broker: ["messages"], tags: [tag] }]) },
    // (the network `tag` as a star in each host's grant, its hub named by host and agent)
    sender_star_elsewhere: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }], {}, st(hubElsewhere)) },
    recipient_star_elsewhere: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }], {}, st(hubElsewhere)) },
    sender_star_sender: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }], {}, st(hubSender)) },
    recipient_star_sender: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }], {}, st(hubSender)) },
    sender_star_recipient: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }], {}, st(hubRecipient)) },
    recipient_star_recipient: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }], {}, st(hubRecipient)) },
    // (the recipient's agent id as hub, but on another host: a reused id never stands in for the hub)
    sender_star_reused: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }], {}, st({ host: id(162), agent: toAgent })) },
    recipient_star_reused: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }], {}, st({ host: id(162), agent: toAgent })) },
    // (the same hub agent on another host, and another agent on the same host: hub-host and hub-agent mismatches)
    recipient_star_recipient_other_host: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }], {}, st({ host: id(162), agent: toAgent })) },
    recipient_star_other_agent: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }], {}, st({ host: to, agent: id(160) })) },
    sender_star_hub_extra: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }], {}, st({ ...hubSender, role: "master" })) },
    recipient_star_hub_extra: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }], {}, st({ ...hubSender, role: "master" })) },
    // (the sender's grant listing the network twice, full and a star, in each order: ambiguous, so nothing)
    sender_twice_full_first: { gen: 3, digest: digest(31), body: { ...g(host, [{ agent, broker: ["messages"], tags: [tag] }]), tags: [{ tag, name: "n" }, { tag, name: "n", topology: "star", hub: hubElsewhere }] } },
    sender_twice_star_first: { gen: 3, digest: digest(31), body: { ...g(host, [{ agent, broker: ["messages"], tags: [tag] }]), tags: [{ tag, name: "n", topology: "star", hub: hubElsewhere }, { tag, name: "n" }] } },
    sender_full_said: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }], {}, { [tag]: { topology: "full" } }) },
    sender_full_with_hub: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }], {}, { [tag]: { topology: "full", hub: hubSender } }) },
    recipient_full_with_hub: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }], {}, { [tag]: { topology: "full", hub: hubSender } }) },
    recipient_unknown_topology: { gen: 7, digest: digest(32), body: g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }], {}, { [tag]: { topology: "ring" } }) },
    sender_unknown_topology: { gen: 3, digest: digest(31), body: g(host, [{ agent, broker: ["messages"], tags: [tag] }], {}, { [tag]: { topology: "ring" } }) },
    recipient_no_networks: { gen: 7, digest: digest(32), body: { ...g(to, [{ agent: toAgent, broker: ["messages", "workspace"], tags: [tag2, tag] }]), tags: [] } },
    sender_no_networks: { gen: 3, digest: digest(31), body: { ...g(host, [{ agent, broker: ["messages"], tags: [tag] }]), tags: [] } },
  };
  const body = (extra = {}) => ({ fleet, aud: AUD, from_host: host, from_agent: agent, to_host: to, to_agent: toAgent, id: id(154), at_ms: NOW - 1000,
    not_after_ms: NOW + 600_000, channel, chain_seq: head, head_hash: hashes[head], grant_gen: 3, grant_digest: digest(31), text: "the lattice run finished: 42 reduced bases", ...extra });
  const msg = (extra, k = H, sg = hs) => txt(seal("sb.host-message.v1", sg, body(extra), k));
  const m0 = msg();
  const cases = [];
  // (expect is "ok" or a reason code; an accepted message's outcome is "deliver", or "fetch" and what to fetch first)
  const OUTCOMES = /^(deliver|fetch( chain)?( grant)?)$/;
  const add = (name, bytes, expect, ctx = {}) => cases.push(OUTCOMES.test(expect) ? { name, bytes, ctx, expect: "ok", outcome: expect } : { name, bytes, ctx, expect });
  add("a message", m0, "deliver");
  add("a message from an agent at the rate's last slot", m0, "deliver", { sent: 59 });
  add("a message over the rate", m0, "rate", { sent: 60 });
  add("signed by a device", txt(enc(canonText({ v: 1, type: "sb.host-message.v1", signer: signer(N, nId), body: body(), sig: b64(N.sign(signedBytes("sb.host-message.v1", signer(N, nId), body()))) }))), "bad_signature");
  add("another host's key under the sender's id", msg({}, H2, { ...hs, key: H2.key }), "bad_signature");
  add("the sender's key id, another key's signature", msg({}, H2), "bad_signature");
  add("a body naming another sending host", msg({ from_host: id(155) }), "bad_signature");
  add("the sending host's certificate revoked", m0, "host_revoked", { revoked: true });
  add("another fleet", msg({ fleet: id(156) }), "bad_form");
  add("another audience", msg({ aud: "https://sagebrush.space" }), "bad_audience");
  add("an extra field (a right)", msg({ rights: ["memory"] }), "bad_form");
  add("a message for another host", msg({ to_host: id(157) }), "not_granted");
  add("a message to the sending host itself", msg({ to_host: host }), "bad_form", { host });
  add("a message bound to another channel", m0, "not_granted", { channel: b64(new Uint8Array(32).fill(22)) });
  add("a lifetime of exactly 1 hour", msg({ not_after_ms: NOW - 1000 + 3_600_000 }), "deliver");
  add("a lifetime over 1 hour", msg({ not_after_ms: NOW - 1000 + 3_600_001 }), "bad_form");
  add("an expired message", msg({ at_ms: NOW - 600_000, not_after_ms: NOW }), "grant_expired");
  add("a message from the future", msg({ at_ms: NOW + 300_001, not_after_ms: NOW + 600_000 }), "grant_expired");
  add("a text of exactly 32 KiB", msg({ text: "\u00e9".repeat(16384) }), "deliver");
  add("a text one byte over 32 KiB", msg({ text: "\u00e9".repeat(16384) + "x" }), "limit");
  add("a message id already delivered (a replay)", m0, "replay", { seen: [id(154)] });
  add("a chain ahead of this host's: fetch first, never delivered on the claim", msg({ chain_seq: head + 1, head_hash: digest(33) }), "fetch chain");
  add("the same chain seq, another head (a fork)", msg({ head_hash: digest(33) }), "chain_fork");
  add("an older chain seq on this host's chain", msg({ chain_seq: head - 2, head_hash: hashes[head - 2] }), "deliver");
  add("an older chain seq with another hash (a fork)", msg({ chain_seq: head - 2, head_hash: hashes[head - 1] }), "chain_fork");
  add("a sender grant ahead of the one held: fetch first", msg({ grant_gen: 4, grant_digest: digest(34) }), "fetch grant");
  add("both ahead: fetch both", msg({ chain_seq: head + 3, head_hash: digest(33), grant_gen: 9, grant_digest: digest(34) }), "fetch chain grant");
  add("the same grant gen, another digest (a substitution)", msg({ grant_digest: digest(34) }), "stale_generation");
  add("an older sender grant than the one held", msg({ grant_gen: 2, grant_digest: digest(35) }), "deliver");
  add("a sender without the messages right", m0, "not_granted", { sender: "sender_no_messages" });
  add("a sender with every other right but messages (none implies it)", m0, "not_granted", { sender: "sender_every_other_right" });
  add("a recipient that hasn't opted in", m0, "not_granted", { recipient: "recipient_no_messages" });
  add("agents sharing no tag", m0, "not_granted", { recipient: "recipient_other_tags" });
  // (networks: a star admits a pair only through its hub, host and agent; both hosts' grants must define it alike)
  add("two spokes of a star (its hub an agent of a third host)", m0, "not_granted", { sender: "sender_star_elsewhere", recipient: "recipient_star_elsewhere" });
  add("a spoke to the star's hub on the recipient's host", m0, "deliver", { sender: "sender_star_recipient", recipient: "recipient_star_recipient" });
  add("the star's hub on the sender's host to a spoke", m0, "deliver", { sender: "sender_star_sender", recipient: "recipient_star_sender" });
  add("the recipient's agent id as hub but on another host (a reused id never stands in)", m0, "not_granted", { sender: "sender_star_reused", recipient: "recipient_star_reused" });
  add("a network full by name on one host, full by default on the other", m0, "deliver", { sender: "sender_full_said" });
  add("a topology mismatch: full on the sender's host, a star on the recipient's", m0, "not_granted", { recipient: "recipient_star_sender" });
  add("a topology mismatch: a star on the sender's host, full on the recipient's", m0, "not_granted", { sender: "sender_star_sender" });
  add("a hub-host mismatch (the same hub agent, another host)", m0, "not_granted", { sender: "sender_star_recipient", recipient: "recipient_star_recipient_other_host" });
  add("a hub-agent mismatch (the same hub host, another agent)", m0, "not_granted", { sender: "sender_star_recipient", recipient: "recipient_star_other_agent" });
  add("a topology mismatch with the same hub named (a star on the sender's host, full naming that hub on the recipient's)", m0, "not_granted", { sender: "sender_star_sender", recipient: "recipient_full_with_hub" });
  add("a star whose hub carries another key (both hosts): admits nothing", m0, "not_granted", { sender: "sender_star_hub_extra", recipient: "recipient_star_hub_extra" });
  add("a grant listing the network twice, full first then a star: ambiguous, admits nothing", m0, "not_granted", { sender: "sender_twice_full_first" });
  add("a grant listing the network twice, a star first then full: ambiguous, admits nothing", m0, "not_granted", { sender: "sender_twice_star_first" });
  add("a full network naming a hub (both hosts): admits nothing", m0, "not_granted", { sender: "sender_full_with_hub", recipient: "recipient_full_with_hub" });
  add("a topology this code doesn't know (both hosts): admits nothing", m0, "not_granted", { sender: "sender_unknown_topology", recipient: "recipient_unknown_topology" });
  add("the sender's grant not listing the network its agent carries", m0, "not_granted", { sender: "sender_no_networks" });
  add("the recipient's grant not listing the network its agent carries", m0, "not_granted", { recipient: "recipient_no_networks" });
  add("a recipient that isn't active", m0, "not_granted", { active: false });
  add("a recipient not in this host's grant", msg({ to_agent: id(158) }), "not_granted");
  add("the sender's grant expired", m0, "grant_expired", { sender: "sender_expired" });
  add("a sender grant of another host", m0, "not_granted", { sender: "sender_other_host" });
  add("the same id delivered before from another host: not a replay (seen is keyed by the sending host)", m0, "deliver", { seen: [id(154)], seen_host: id(159) });
  // (the pair rule itself, pairAllowed / pair_allowed, over network definitions as the two grants hold them,
  //  malformed ones included: the schema refuses those, and the helpers must agree on them anyway: nothing admitted)
  const pH = id(170), pA = id(171), pB = id(172), pC = id(173), pT = "lab", pT2 = "lab2";
  const pa = { host: pH, agent: pA }, pb = { host: pH, agent: pB };
  const both = (def, extra = []) => [{ host: pH, tags: [def, ...extra] }, { host: pH, tags: [def, ...extra] }];
  const hubA = { host: pH, agent: pA };
  const pairs = [];
  const pair = (name, tag, from, to, grantList, allowed) => {
    if (pairAllowed(tag, from, to, grantList) !== allowed) throw new Error(`fixture pair "${name}": pairAllowed disagrees`);
    pairs.push({ name, tag, from, to, grants: grantList, allowed });
  };
  pair("full by default", pT, pa, pb, both({ tag: pT }), true);
  pair("full by name", pT, pa, pb, both({ tag: pT, topology: "full" }), true);
  pair("full by name on one grant, by default on the other", pT, pa, pb, [{ host: pH, tags: [{ tag: pT, topology: "full" }] }, { host: pH, tags: [{ tag: pT }] }], true);
  pair("a star, the sender its hub", pT, pa, pb, both({ tag: pT, topology: "star", hub: hubA }), true);
  pair("a star, the recipient its hub", pT, pb, pa, both({ tag: pT, topology: "star", hub: hubA }), true);
  pair("a star, neither side its hub", pT, pb, { host: pH, agent: pC }, both({ tag: pT, topology: "star", hub: hubA }), false);
  pair("malformed: topology null", pT, pa, pb, both({ tag: pT, topology: null }), false);
  pair("malformed: no topology and hub null", pT, pa, pb, both({ tag: pT, hub: null }), false);
  pair("malformed: full naming a hub", pT, pa, pb, both({ tag: pT, topology: "full", hub: hubA }), false);
  pair("malformed: a star whose hub is a bare id", pT, pa, pb, both({ tag: pT, topology: "star", hub: pA }), false);
  pair("malformed: a star whose hub has no agent", pT, pa, pb, both({ tag: pT, topology: "star", hub: { host: pH } }), false);
  pair("malformed: a star without a hub", pT, pa, pb, both({ tag: pT, topology: "star" }), false);
  pair("malformed: a star whose hub's agent isn't an id, the sender's the same", pT, { host: pH, agent: "x" }, pb, both({ tag: pT, topology: "star", hub: { host: pH, agent: "x" } }), false);
  pair("malformed: a star whose hub's host isn't an id", pT, { host: "x", agent: pA }, pb, both({ tag: pT, topology: "star", hub: { host: "x", agent: pA } }), false);
  pair("malformed: a topology this code doesn't know", pT, pa, pb, both({ tag: pT, topology: "mesh" }), false);
  pair("malformed: topology null on one grant only", pT, pa, pb, [{ host: pH, tags: [{ tag: pT, topology: null }] }, { host: pH, tags: [{ tag: pT }] }], false);
  pair("a malformed star (bare-id hub) admits nothing for its own network", pT, pa, pb, both({ tag: pT, topology: "star", hub: pA }, [{ tag: pT2 }]), false);
  pair("while a second, well-formed full network still admits the pair", pT2, pa, pb, both({ tag: pT, topology: "star", hub: pA }, [{ tag: pT2 }]), true);
  pair("a grant not listing the network", pT, pa, pb, [{ host: pH, tags: [{ tag: pT }] }, { host: pH, tags: [] }], false);
  pair("a grant whose tags aren't a list", pT, pa, pb, [{ host: pH, tags: [{ tag: pT }] }, { host: pH, tags: "lab" }], false);
  pair("a network entry that isn't an object", pT, pa, pb, [{ host: pH, tags: [{ tag: pT }] }, { host: pH, tags: [pT] }], false);
  pair("no grants", pT, pa, pb, [], false);
  return { host: to, channel, grants, cases, pairs };
}

// (section 11, the candidate lists: its own function, so the sections above keep their bytes)
async function buildHostCandidates({ fleet, host, H, H2, N, nId, signer, certHash, keyFromSeed, seed, id }) {
  const hs = { kind: "host", id: host, alg: "ed25519", key: H.key };
  const hex = (b) => Buffer.from(b).toString("hex");
  const ikm = (n) => Uint8Array.from({ length: 32 }, (_, i) => (n * 17 + i * 3) & 255);
  const peers = {};
  const peerKeys = {};
  for (const [name, n] of [["p1", 1], ["p2", 2], ["p3", 3]]) {
    const k = await deriveKeyPair(ikm(n));
    peers[name] = { host: id(130 + n), enc_ikm: hex(ikm(n)) };
    peerKeys[name] = k;
  }
  const P1 = peers.p1.host, P2 = peers.p2.host;
  const ephemeral = (to) => deriveKeyPair(Uint8Array.from({ length: 32 }, (_, i) => (to.charCodeAt(i % 26) * 7 + i) & 255));
  const header = (extra = {}) => ({ fleet, aud: AUD, host, cert: certHash, rev: 5, at_ms: NOW - 60_000, not_after_ms: NOW + 3_600_000, ...extra });
  const tunnel = { audience: "browser", kind: "tunnel", addr: "wss://h1.agents.sagebrush.dev", proto: "wss" };
  const url = { audience: "browser", kind: "url", addr: "wss://agents.example.org/fleet", proto: "wss" };
  const NET_N = "gcp:projects/lab/networks/default", NET_M = "lan:3f9a0c27d1b4";
  const hostList = [
    { audience: "host", kind: "private", addr: "ws://10.128.0.5:7780", net: NET_N, proto: "wss+noise" },
    { audience: "host", kind: "private", addr: "ws://192.168.1.20:7780", net: NET_M, proto: "wss+noise" },
    { audience: "host", kind: "private", addr: "ws://[fd00:12::5]:7780", net: NET_N, proto: "wss+noise" },
    { audience: "host", kind: "tailnet", addr: "wss://box.tail1234.ts.net", proto: "wss+noise" },
    { audience: "host", kind: "tailnet", addr: "tcp://100.101.102.103:7780", proto: "tcp+noise" },
    { audience: "host", kind: "tunnel", addr: "wss://h1.agents.sagebrush.dev", proto: "wss" },
  ];
  // (sealed by hand, so a refused section can be signed as an attacker would)
  const section = async (b, to, list, encRaw = peerKeys[to === P1 ? "p1" : to === P2 ? "p2" : "p3"].raw) => {
    const info = enc("sagebrush.host-candidates.v1\n" + canonText({ fleet: b.fleet, aud: b.aud, host: b.host, cert: b.cert, rev: b.rev, to }));
    const { enc: e, ct } = await hpkeSeal(encRaw, info, new Uint8Array(0), enc(canonText(list)), await ephemeral(to));
    return { to, enc: b64(e), ct: b64(ct) };
  };
  const signed = (b, k = H, sg = hs) => txt(seal("sb.host-candidates.v1", sg, b, k));
  const list = async (browser, toP1 = null, extra = {}, more = []) => {
    const b = { ...header(extra), candidates: browser, sealed: [] };
    if (toP1) b.sealed.push(await section(b, P1, toP1));
    for (const [to, l] of more) b.sealed.push(await section(b, to, l));
    return b;
  };
  const full = txt(await sealHostCandidates(header(), [tunnel, url], [{ to: P1, encRaw: peerKeys.p1.raw, candidates: hostList }, { to: P2, encRaw: peerKeys.p2.raw, candidates: hostList.slice(3) }], hs, H, { ephemeral }));
  const tunnelOnly = txt(await sealHostCandidates(header(), [tunnel], [], hs, H));
  const addrs = (l) => l.map((c) => c.addr);
  const one = (c) => list([c]);
  const inP1 = async (c, extra) => signed(await list([tunnel], [c], extra));
  const cases = [];
  const add = (name, bytes, expect, ctx = {}, out = {}) => cases.push({ name, bytes, ctx: { self: "p1", ...ctx }, expect, ...out });
  // valid
  add("a tunnel-only list", tunnelOnly, "ok", {}, { browser: [tunnel.addr], host: [] });
  add("a full list, opened by a peer it is sealed to", full, "ok", {}, { browser: addrs([tunnel, url]), host: addrs(hostList) });
  add("a full list, opened by the second peer (its own section)", full, "ok", { self: "p2" }, { browser: addrs([tunnel, url]), host: addrs(hostList.slice(3)) });
  add("a full list, opened by a peer outside the recipient list: no host candidates", full, "ok", { self: "p3" }, { browser: addrs([tunnel, url]), host: [] });
  add("a full list, opened by a browser (no self)", full, "ok", { self: null }, { browser: addrs([tunnel, url]), host: [] });
  add("a host can't open another host's section (peer 2's key on peer 1's section)", full, "bad_form", { self: "p2-as-p1" });
  add("the same bytes again", full, "ok", { current: { rev: 5, bytes: full } });
  add("a newer list than the one held", full, "ok", { current: { rev: 4, bytes: tunnelOnly } });
  add("an older list than the one held (a replay)", full, "stale_generation", { current: { rev: 6, bytes: tunnelOnly } });
  add("the same rev, other bytes", full, "stale_generation", { current: { rev: 5, bytes: tunnelOnly } });
  // an organization's VPN: a url may be an internal name or a private address under the organization's own CA
  add("a url on an internal name and port (wss://agents.corp.internal:8443)", signed(await one({ ...url, addr: "wss://agents.corp.internal:8443" })), "ok");
  add("a url on a private address (wss://10.1.2.3)", signed(await one({ ...url, addr: "wss://10.1.2.3" })), "ok");
  add("a url on a loopback address (wss://127.0.0.1)", signed(await one({ ...url, addr: "wss://127.0.0.1" })), "bad_form");
  // loopback is never a signed candidate, in any kind
  add("loopback in a tunnel (wss://localhost)", signed(await one({ ...tunnel, addr: "wss://localhost" })), "bad_form");
  add("loopback in a sealed private candidate (ws://127.0.0.1:7780)", await inP1({ ...hostList[0], addr: "ws://127.0.0.1:7780" }), "bad_form");
  add("loopback in a sealed tailnet candidate (wss://[::1])", await inP1({ ...hostList[3], addr: "wss://[::1]" }), "bad_form");
  add("loopback in a sealed tunnel candidate (wss://agents.localhost)", await inP1({ ...hostList[5], addr: "wss://agents.localhost" }), "bad_form");
  // each candidate rule
  add("a private address without a net", await inP1((({ net, ...c }) => c)(hostList[0])), "bad_form");
  add("a net on a tailnet candidate", await inP1({ ...hostList[3], net: NET_N }), "bad_form");
  add("a private candidate on a public address", await inP1({ ...hostList[0], addr: "ws://8.8.8.8:7780" }), "bad_form");
  add("a private candidate on a link-local address", await inP1({ ...hostList[0], addr: "ws://169.254.1.1:7780" }), "bad_form");
  add("a private candidate on an IPv4-mapped address", await inP1({ ...hostList[0], addr: "ws://[::ffff:a00:5]:7780" }), "bad_form");
  add("a private IPv6 literal not in RFC 5952 form", await inP1({ ...hostList[2], addr: "ws://[fd00:12:0::5]:7780" }), "bad_form");
  add("a ws tunnel", signed(await one({ ...tunnel, addr: "ws://h1.agents.sagebrush.dev" })), "bad_form");
  add("a ws tunnel for hosts", await inP1({ ...hostList[5], addr: "ws://h1.agents.sagebrush.dev", proto: "wss+noise" }), "bad_form");
  add("a userinfo URL", signed(await one({ ...tunnel, addr: "wss://user@h1.agents.sagebrush.dev" })), "bad_form");
  add("a query URL", signed(await one({ ...url, addr: "wss://agents.example.org/fleet?x=1" })), "bad_form");
  add("a fragment URL", signed(await one({ ...url, addr: "wss://agents.example.org/fleet#x" })), "bad_form");
  add("the default port written out", signed(await one({ ...tunnel, addr: "wss://h1.agents.sagebrush.dev:443" })), "bad_form");
  add("an uppercase host", signed(await one({ ...tunnel, addr: "wss://H1.agents.sagebrush.dev" })), "bad_form");
  add("a numeric last label", signed(await one({ ...tunnel, addr: "wss://h1.2.3" })), "bad_form");
  add("a dot-dot path segment", signed(await one({ ...url, addr: "wss://agents.example.org/../x" })), "bad_form");
  const long = (n) => "wss://agents.example.org/" + "a".repeat(n - "wss://agents.example.org/".length);
  add("an addr of exactly 256 bytes", signed(await one({ ...url, addr: long(256) })), "ok");
  add("an addr of 257 bytes", signed(await one({ ...url, addr: long(257) })), "bad_form");
  const many = (n) => Array.from({ length: n }, (_, i) => ({ ...url, addr: `wss://agents.example.org/${i}` }));
  add("16 candidates", signed(await list(many(16))), "ok");
  add("17 candidates", signed(await list(many(17))), "bad_form");
  add("a duplicate addr", signed(await list([tunnel, url, tunnel])), "bad_form");
  add("a duplicate addr in a sealed section", signed(await list([tunnel], [hostList[3], hostList[3]])), "bad_form");
  add("a host candidate in the plaintext section", signed(await one(hostList[3])), "bad_form");
  add("a browser candidate in a sealed section", await inP1(tunnel), "bad_form");
  add("a tcp+noise candidate for browsers", signed(await one({ ...tunnel, addr: "tcp://h1.agents.sagebrush.dev:7000", proto: "tcp+noise" })), "bad_form");
  add("a tcp+noise url for hosts", await inP1({ audience: "host", kind: "url", addr: "tcp://agents.example.org:7000", proto: "tcp+noise" }), "bad_form");
  add("a tailnet candidate for browsers", signed(await one({ ...hostList[3], audience: "browser", proto: "wss" })), "bad_form");
  add("no audience (the old `for` left empty)", signed(await one((({ audience, ...c }) => c)(tunnel))), "bad_form");
  add("an audience list instead of one value", signed(await one({ ...tunnel, audience: ["browser"] })), "bad_form");
  add("an unknown kind (forward)", signed(await one({ ...tunnel, kind: "forward" })), "bad_form");
  add("an unknown kind (relay)", signed(await one({ ...tunnel, kind: "relay" })), "bad_form");
  add("a device scope (dropped: forwards live in the browser only)", signed(await one({ ...tunnel, device: nId })), "bad_form");
  add("an unknown proto", signed(await one({ ...tunnel, proto: "https" })), "bad_form");
  // the window, the peers, the signer and the certificate
  add("not_after exactly 24 h after at_ms", signed(await list([tunnel], null, { not_after_ms: NOW - 60_000 + 24 * 3600_000 })), "ok");
  add("not_after over 24 h after at_ms", signed(await list([tunnel], null, { not_after_ms: NOW - 60_000 + 24 * 3600_000 + 1 })), "bad_form");
  add("an expired list", signed(await list([tunnel], null, { at_ms: NOW - 7_200_000, not_after_ms: NOW })), "grant_expired");
  add("a list from the future", signed(await list([tunnel], null, { at_ms: NOW + 300_001, not_after_ms: NOW + 3_600_000 })), "grant_expired");
  {
    const b = await list([tunnel], hostList);
    b.sealed.push(await section(b, P1, hostList));
    add("a peer twice", signed(b), "bad_form");
    add("a section sealed to the host itself", signed({ ...b, sealed: [await section(b, host, hostList, peerKeys.p3.raw)] }), "bad_form");
    const thirtyThree = Array.from({ length: 33 }, (_, i) => ({ to: id(140 + i), enc: b.sealed[0].enc, ct: b.sealed[0].ct }));
    add("33 sealed sections", signed({ ...b, sealed: thirtyThree }), "bad_form");
  }
  {
    const e = JSON.parse(full);
    const ct = e.body.sealed[0].ct;
    const flipped = (ct[5] === "A" ? "B" : "A");
    e.body.sealed[0].ct = ct.slice(0, 5) + flipped + ct.slice(6);
    add("a tampered sealed ct (the signature no longer verifies)", txt(enc(canonText(e))), "bad_signature");
  }
  add("signed by another host's key under this host's id", signed(await list([tunnel]), H2, { ...hs, key: H2.key }), "bad_signature");
  add("this host's id and key id, another key's signature", signed(await list([tunnel]), H2), "bad_signature");
  add("a list naming another host, signed by this one", signed({ ...(await list([tunnel])), host: P1 }), "bad_signature");
  add("signed by a device", txt(enc(canonText({ v: 1, type: "sb.host-candidates.v1", signer: signer(N, nId), body: await list([tunnel]), sig: b64(N.sign(signedBytes("sb.host-candidates.v1", signer(N, nId), await list([tunnel])))) }))), "bad_signature");
  add("under another certificate", signed(await list([tunnel], null, { cert: b64(new Uint8Array(32).fill(3)) })), "not_granted");
  add("the host's certificate revoked", full, "host_revoked", { revoked: true });
  add("another fleet", signed(await list([tunnel], null, { fleet: id(139) })), "bad_form");
  add("another audience", signed(await list([tunnel], null, { aud: "https://sagebrush.space" })), "bad_audience");
  add("an extra field", signed({ ...(await list([tunnel])), host_gen: 1 }), "bad_form");
  add("rev 0", signed(await list([tunnel], null, { rev: 0 })), "bad_form");
  add("a sealed host url on a private address (wss://10.1.2.3:8443): a host literal is kind private", await inP1({ audience: "host", kind: "url", addr: "wss://10.1.2.3:8443", proto: "wss+noise" }), "bad_form");
  // (an address class in the wrong kind: a browser url may carry a private address, a tunnel never)
  add("a tunnel on a private address (wss://10.1.2.3)", signed(await one({ ...tunnel, addr: "wss://10.1.2.3" })), "bad_form");
  add("a tailnet on a public address", await inP1({ ...hostList[4], addr: "tcp://8.8.8.8:7780" }), "bad_form");
  add("a private candidate on a DNS name", await inP1({ ...hostList[0], addr: "ws://box.example.org:7780" }), "bad_form");
  add("a private candidate on fc00::/8 (RFC 4193 is the whole /7)", await inP1({ ...hostList[0], addr: "ws://[fc00::5]:7780" }), "ok", {}, { host: ["ws://[fc00::5]:7780"] });
  add("a sealed host url on a CGNAT address", await inP1({ audience: "host", kind: "url", addr: "tcp://100.100.100.100:7780", proto: "tcp+noise" }), "bad_form");

  // which candidates one dialer tries, from the full list as peer 1 opened it (and as a browser sees it)
  const opened = { browser: [tunnel, url], host: hostList };
  const reordered = { browser: [url, tunnel], host: [hostList[5], hostList[3], hostList[0], hostList[4]] };
  const extraPrivate = { browser: [], host: [
    { ...hostList[0], addr: "ws://10.128.0.7:7781" }, { ...hostList[0], addr: "ws://10.200.0.5:7780" }, hostList[0], { ...hostList[0], addr: "wss://10.128.0.9:7780" },
  ] };
  const usable = [
    { name: "a browser sees only the wss entries, never a private or tailnet address", list: opened, opts: { role: "browser" }, expect: addrs([tunnel, url]) },
    { name: "a host on net N sees N's private candidates (inside its CIDRs), not net M's", list: opened, opts: { role: "host", net: NET_N, cidrs: ["10.128.0.0/20", "fd00:12::/64"] },
      expect: addrs([hostList[0], hostList[2], hostList[3], hostList[4], hostList[5]]) },
    { name: "a host on net M sees M's private candidate, not net N's", list: opened, opts: { role: "host", net: NET_M, cidrs: ["192.168.1.0/24"] },
      expect: addrs([hostList[1], hostList[3], hostList[4], hostList[5]]) },
    { name: "a host without a network identity sees no private candidate", list: opened, opts: { role: "host" }, expect: addrs(hostList.slice(3)) },
    { name: "a host on net N without that CIDR sees none of N's private candidates", list: opened, opts: { role: "host", net: NET_N, cidrs: ["10.129.0.0/16"] }, expect: addrs(hostList.slice(3)) },
    { name: "a private candidate off the fleet port, or outside the CIDR, is skipped", list: extraPrivate, opts: { role: "host", net: NET_N, cidrs: ["10.128.0.0/16"] },
      expect: ["ws://10.128.0.5:7780", "wss://10.128.0.9:7780"] },
    { name: "the browser order is kept", list: reordered, opts: { role: "browser" }, expect: addrs([url, tunnel]) },
    { name: "the host order is kept", list: reordered, opts: { role: "host", net: NET_N, cidrs: ["10.128.0.0/20"] }, expect: addrs([hostList[5], hostList[3], hostList[0], hostList[4]]) },
    { name: "an unknown role", list: opened, opts: { role: "relay" }, expect: "bad_form" },
    { name: "a CIDR that isn't one", list: opened, opts: { role: "host", net: NET_N, cidrs: ["10.128.0.0"] }, expect: "bad_form" },
  ];
  // the SSRF rule follows the address class, not the kind: a tailnet literal only inside the tailnet's ranges and on
  // the fleet port; a private-class literal under any other kind only on the dialer's net and CIDRs
  const tn = (addr) => ({ audience: "host", kind: "tailnet", addr, proto: addr.startsWith("tcp") ? "tcp+noise" : "wss+noise" });
  usable.push(
    { name: "tailnet literals: off the fleet port, or outside the tailnet's ranges, are skipped", list: { browser: [], host: [
      tn("tcp://[fd00::1]:22"), tn("tcp://100.100.100.100:6379"), tn("tcp://[fd00::1]:7780"), tn("tcp://100.100.100.100:7780"), tn("tcp://[fd7a:115c:a1e0::5]:7780"), tn("wss://box.tail1234.ts.net"),
    ] }, opts: { role: "host", net: NET_N, cidrs: ["10.0.0.0/8", "fd00::/8"] }, expect: ["tcp://100.100.100.100:7780", "tcp://[fd7a:115c:a1e0::5]:7780", "wss://box.tail1234.ts.net"] },
    { name: "two nets sharing one CIDR: a host on N gets only N's candidate", list: { browser: [], host: [
      { ...hostList[1], net: NET_N, addr: "ws://192.168.1.20:7780" }, { ...hostList[1], addr: "ws://192.168.1.21:7780" },
    ] }, opts: { role: "host", net: NET_N, cidrs: ["192.168.1.0/24"] }, expect: ["ws://192.168.1.20:7780"] },
    { name: "a private candidate on fc00::/8, inside the dialer's CIDR", list: { browser: [], host: [{ ...hostList[0], addr: "ws://[fc00::5]:7780" }] },
      opts: { role: "host", net: NET_N, cidrs: ["fc00::/8"] }, expect: ["ws://[fc00::5]:7780"] },
    { name: "a host url on a private address, handed in raw: held to the net and CIDRs", list: { browser: [], host: [{ audience: "host", kind: "url", addr: "wss://10.1.2.3:8443", proto: "wss+noise" }] },
      opts: { role: "host", net: "other", cidrs: [] }, expect: [] },
  );
  // dialAllowed on the address a host actually connects to, after resolution (allowed: the answer)
  const tun = (addr) => ({ audience: "host", kind: "tunnel", addr, proto: addr.startsWith("tcp") ? "tcp+noise" : "wss" });
  const dial = [];
  const addDial = (name, candidate, ip, allowed, opts = {}) => dial.push({ name, candidate, ip, opts, expect: "ok", allowed });
  addDial("a tunnel name resolving to a public address", tun("wss://h1.agents.sagebrush.dev"), "151.101.1.1", true);
  addDial("a tunnel name resolving to a public IPv6 address", tun("wss://h1.agents.sagebrush.dev"), "2606:4700::1", true);
  addDial("a tunnel name resolving to 127.0.0.1", tun("wss://h1.agents.sagebrush.dev"), "127.0.0.1", false);
  addDial("a name resolving to the metadata address (wss://metadata.google.internal)", tun("wss://metadata.google.internal"), "169.254.169.254", false);
  addDial("a name resolving to 10.0.0.5 on port 22 (tcp://evil.example:22)", tun("tcp://evil.example:22"), "10.0.0.5", false, { net: NET_N, cidrs: ["10.0.0.0/8"] });
  addDial("a name resolving to NAT64 loopback [64:ff9b::7f00:1]", tun("wss://h1.agents.sagebrush.dev"), "64:ff9b::7f00:1", false);
  addDial("a name resolving to 6to4 loopback [2002:7f00:1::]", tun("wss://h1.agents.sagebrush.dev"), "2002:7f00:1::", false);
  addDial("a name resolving to an IPv4-mapped address", tun("wss://h1.agents.sagebrush.dev"), "::ffff:a00:5", false);
  addDial("a name resolving to link-local IPv6", tun("wss://h1.agents.sagebrush.dev"), "fe80::1", false);
  addDial("a name resolving to multicast", tun("wss://h1.agents.sagebrush.dev"), "224.0.0.1", false);
  addDial("a name resolving to the unspecified address", tun("wss://h1.agents.sagebrush.dev"), "0.0.0.0", false);
  addDial("a tunnel name on the fleet port resolving to a private address (no net to match)", tun("wss://agents.example.org:7780"), "10.128.0.5", false, { net: NET_N, cidrs: ["10.128.0.0/20"] });
  addDial("a tailnet name on the default port resolving into the tailnet", tn("wss://box.tail1234.ts.net"), "100.101.102.103", false);
  addDial("a tailnet name on the fleet port resolving into the tailnet", tn("tcp://box.tail1234.ts.net:7780"), "100.101.102.103", true);
  addDial("a tailnet name on the fleet port resolving to the tailnet's IPv6 range", tn("tcp://box.tail1234.ts.net:7780"), "fd7a:115c:a1e0::5", true);
  addDial("a tailnet name on the fleet port resolving to other RFC 4193 space", tn("tcp://box.tail1234.ts.net:7780"), "fd00::1", false);
  addDial("a tailnet literal tcp://[fd00::1]:22, at itself", tn("tcp://[fd00::1]:22"), "fd00::1", false);
  addDial("a tailnet literal tcp://100.100.100.100:6379, at itself", tn("tcp://100.100.100.100:6379"), "100.100.100.100", false);
  addDial("a literal resolved to another address than itself", tn("tcp://100.101.102.103:7780"), "100.101.102.104", false);
  addDial("a private literal on the dialer's net and CIDR, at itself", hostList[0], "10.128.0.5", true, { net: NET_N, cidrs: ["10.128.0.0/20"] });
  addDial("the same private literal from another net", hostList[0], "10.128.0.5", false, { net: NET_M, cidrs: ["10.128.0.0/20"] });
  return { peers, listen_port: 7780, cases, usable, dial };
}

if (import.meta.url === `file://${process.argv[1]}`) process.stdout.write(canonText(await build(), 4 << 20) + "\n");
