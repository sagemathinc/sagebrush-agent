// Chain-replay vectors for sb cloud's keyring (docs/keyring-plan.md), generated from the TS reference itself
// (web/workspace/e2e/core: sealEntry, applyChainEntry, replayFrom, epochCommit, sealKeyring, walkBack; e2e/keys.ts:
// deriveEpochKeys) with fixed seeds, so the file is the same on every run. Independently, Node's own crypto checks
// what can be checked from the spec alone (the oracle): Ed25519 public keys from the seeds, key ids, every signature
// and countersignature over the signed bytes, each head hash, each epoch commitment, each keyring (decrypted with its
// HKDF key and AAD), and K_wrap. Run: node gen-chain.mjs <bundle.mjs> > chain-replay.json
// argv[2]: an ESM bundle (esbuild --bundle --format=esm --platform=node) of an entry exporting deriveEpochKeys and
// LABELS (as PR1_LABELS) from e2e/keys.ts and labels.ts; concat (as cat), name, u64, utf8, hex from e2e/bytes.ts;
// hpke from e2e/hpke.ts; fleetCore from fleet/install.ts; e2e/core/index.mjs as E; keyFromSeed and keyId from
// fleet/core/ed25519.mjs; seal (as envSeal) from e2e/core/envelope.mjs; b64, idOfBytes, sha256b64 from fleet/core/bytes.mjs; canonText from fleet/core/canonical.mjs.
import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, verify } from "node:crypto";
import { pathToFileURL } from "node:url";
const R = await import(pathToFileURL(process.argv[2]).href);
const { E, envSeal, deriveEpochKeys, PR1_LABELS, cat, name, u64, utf8, hex, hpke, fleetCore, keyFromSeed, keyId, b64, idOfBytes, canonText } = R;
const core = fleetCore();

// (fixed randomness: every byte the reference draws (a keyring's nonce) comes from SHA-256(label || counter), and each
// proof-of-possession challenge's ephemeral key is HPKE's DeriveKeyPair of fixed bytes)
const sha = (b) => new Uint8Array(createHash("sha256").update(b).digest());
let drbg = 0;
globalThis.crypto.getRandomValues = (b) => {
  for (let i = 0; i < b.length; i += 32) b.set(sha(utf8(`sb-cloud chain vectors drbg ${drbg++}`)).subarray(0, Math.min(32, b.length - i)), i);
  return b;
};
const seed = (label) => sha(utf8(`sb-cloud chain vectors: ${label}`));
let popN = 0;
const fixedHpke = { ...hpke, sendExport: async (pk, info, ctx, n) => core.hpkeSendExport(pk, info, ctx, n, await core.deriveKeyPair(seed(`pop ephemeral ${popN++}`))) };

const AUD = "https://dev.sagebrush.space";
const account = idOfBytes(seed("account").subarray(0, 16));
const ctx = { aud: AUD, account };
const B64 = (b) => Buffer.from(b).toString("base64url");
const unB64 = (s) => new Uint8Array(Buffer.from(s, "base64url"));

// ---- the keys, all from fixed seeds
async function device(label, nm, kind) {
  const signSeed = seed(`${label} sign`), kemSeed = seed(`${label} kem`);
  const sign = await keyFromSeed(signSeed);
  const kem = await E.kemFromSeed(kemSeed);
  const id = idOfBytes(seed(`${label} id`).subarray(0, 16));
  return { label, id, sign, kem, signSeed, kemSeed, rec: { id, name: nm, kind, sign: b64(sign.raw), kem: b64(kem.publicRaw) }, signer: E.deviceSigner(id, sign) };
}
const A = await device("A", "laptop", "browser");
const Bd = await device("B", "sb-cloud on a workstation", "cli");
const C = await device("C", "build vm", "vm");
const D = await device("D", "new laptop", "browser");
const recSeeds = [seed("recovery 0"), seed("recovery 1")];
const rk = [await E.recoveryKeys(recSeeds[0], account, AUD), await E.recoveryKeys(recSeeds[1], account, AUD)];
const recRec = (k) => ({ sign: b64(k.sign.raw), kem: b64(k.kem.publicRaw) });

// ---- the chain: genesis (A), add B (by A), epoch 1 (by A), add C (by B), remove C with epoch 2 (by A),
// recover with D, a new recovery key and epoch 3 (by the recovery key)
const secrets = [0, 1, 2, 3].map((n) => seed(`epoch secret ${n}`));
const rings = [];
let state = null;
const entries = [];
async function epoch(n, prevState) {
  let keyring = null;
  if (n > 0) {
    const r = await E.sealKeyring({ S: secrets[n], account, meta: { epoch: n, generation: prevState.generation, suite: 1, prev: prevState.head, prev_ring: prevState.epoch.keyring?.hash ?? "" }, secret: secrets[n - 1] });
    rings[n] = r;
    keyring = { hash: r.hash };
  }
  return { n, suite: 1, commit: await E.epochCommit(secrets[n], account, n), keyring };
}
async function push(bytes) {
  const r = await E.applyChainEntry(state, bytes, ctx);
  state = r.state;
  entries.push({ bytes, state });
}
async function add(by, nd) {
  const draft = E.nextBody(state, ctx, "add", { device: nd.rec, pop: null });
  const pre = await E.preEntryHash(draft);
  const ch = await E.challenge(fixedHpke, nd.kem.publicRaw, pre);
  const mac = await E.respond(hpke, nd.kem, ch.enc, pre);
  await E.checkResponse(ch.secret, ch.enc, pre, mac);
  return E.sealEntry(by.signer, { ...draft, pop: { enc: b64(ch.enc), mac: b64(mac) } }, by.sign, { device: nd.sign });
}
await push(await E.sealEntry(A.signer, E.nextBody(null, ctx, "genesis", { device: A.rec, recovery: recRec(rk[0]), epoch: await epoch(0, null) }), A.sign, { recovery: rk[0].sign }));
await push(await add(A, Bd));
await push(await E.sealEntry(A.signer, E.nextBody(state, ctx, "epoch", { epoch: await epoch(1, state) }), A.sign));
await push(await add(Bd, C));
await push(await E.sealEntry(A.signer, E.nextBody(state, ctx, "remove", { remove: C.id, epoch: await epoch(2, state) }), A.sign));
await push(await E.sealEntry(E.recoverySigner(account, rk[0].sign), E.nextBody(state, ctx, "recover", { device: D.rec, recovery: recRec(rk[1]), epoch: await epoch(3, state) }), rk[0].sign, { device: D.sign, recovery: rk[1].sign }));
const text = (b) => new TextDecoder().decode(b);
const final = await E.replayChain(entries.map((e) => e.bytes), ctx);
if (final.head !== state.head) throw new Error("replay and apply differ");

// ---- the walk back: from epoch 3 (its secret, its keyring hash from the signed chain) to epoch 0
const rowOf = (k) => ({ ...rings[k].meta, bytes: rings[k].bytes });
const walked = await E.walkBack({ S: secrets[3], n: 3, expect: final.epoch.keyring.hash, to: 0, account, row: async (k) => rowOf(k), commit: (k) => final.epochs[k]?.commit });
if (hex(walked) !== hex(secrets[0])) throw new Error("the walk back didn't reach S[0]");

// ---- a volume-key wrap under epoch 3's K_wrap (the reference's deriveEpochKeys), as volume-key-wrap.json
const VOLUME_KEY_WRAP = "sagebrush.e2e.volume.key-wrap.v1";
const vw = { volume: "vol_chainvectors0000000000", keyId: "k1", epoch: 3, nonce: seed("wrap nonce").subarray(0, 12), mk: cat(seed("mk encrypt"), seed("mk mac")) };
const vAad = cat(utf8(VOLUME_KEY_WRAP), name(account, "a"), name(vw.volume, "v"), name(vw.keyId, "k"), u64(vw.epoch));
const ek = await deriveEpochKeys(secrets[3], account, 3);
const vWrapped = cat(vw.nonce, new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: vw.nonce, additionalData: vAad }, ek.wrap, vw.mk)));

// ---- the oracle: Node's crypto from the spec alone
const ED_PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");
const X_PKCS8 = Buffer.from("302e020100300506032b656e04220420", "hex");
const edPub = (s) => new Uint8Array(createPublicKey(createPrivateKey({ key: Buffer.concat([ED_PKCS8, s]), format: "der", type: "pkcs8" })).export({ format: "der", type: "spki" }).subarray(12));
const xPub = (s) => new Uint8Array(createPublicKey(createPrivateKey({ key: Buffer.concat([X_PKCS8, s]), format: "der", type: "pkcs8" })).export({ format: "der", type: "spki" }).subarray(12));
const kid = (alg, raw) => B64(sha(Buffer.concat([Buffer.from(`sagebrush.key.v1\n${alg}\n`), raw])).subarray(0, 16));
const sortedJson = (v) => Array.isArray(v) ? `[${v.map(sortedJson).join(",")}]` : v && typeof v === "object" ? `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${sortedJson(v[k])}`).join(",")}}` : JSON.stringify(v);
const edVerify = (raw, msg, sig) => verify(null, msg, createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), raw]), format: "der", type: "spki" }), sig);
const SALT = Buffer.from("sagebrush.e2e.v1");
const infoOf = (label, n) => Buffer.from(`${label}\n${account}\n${n}`);
for (const d of [A, Bd, C, D]) {
  if (B64(edPub(d.signSeed)) !== d.rec.sign || B64(xPub(d.kemSeed)) !== d.rec.kem) throw new Error("oracle: a device's public keys");
  if (kid("ed25519", unB64(d.rec.sign)) !== d.signer.key) throw new Error("oracle: a key id");
}
const keyOf = new Map([[A.id, A.rec.sign], [Bd.id, Bd.rec.sign], [C.id, C.rec.sign], [D.id, D.rec.sign]]);
const recKeys = rk.map((k) => b64(k.sign.raw));
for (const [i, e] of entries.entries()) {
  const env = JSON.parse(text(e.bytes));
  if (sortedJson(env) !== text(e.bytes)) throw new Error("oracle: an entry isn't sorted-key compact JSON");
  const signed = Buffer.from(`sagebrush.e2e.chain.v1\n${sortedJson(env.signer)}\n${sortedJson(env.body)}`);
  const signerKey = env.signer.kind === "recovery" ? recKeys[0] : keyOf.get(env.signer.id);
  if (!edVerify(unB64(signerKey), signed, unB64(env.sig))) throw new Error(`oracle: entry ${i}'s signature`);
  for (const [role, sig] of Object.entries(env.co ?? {})) {
    const k = role === "device" ? env.body.device.sign : env.body.recovery.sign;
    if (!edVerify(unB64(k), signed, unB64(sig))) throw new Error(`oracle: entry ${i}'s ${role} countersignature`);
  }
  if (B64(sha(signed)) !== e.state.head) throw new Error(`oracle: entry ${i}'s head`);
  if (env.body.prev !== (i ? entries[i - 1].state.head : "")) throw new Error(`oracle: entry ${i}'s prev`);
}
for (const n of [0, 1, 2, 3]) {
  if (B64(hkdfSync("sha256", secrets[n], SALT, infoOf("sagebrush.e2e.epoch-commit.v1", n), 32)) !== final.epochs[n].commit) throw new Error("oracle: a commit");
  if (n === 0) continue;
  const r = rings[n];
  if (B64(sha(r.bytes)) !== r.hash || final.epochs[n].keyring.hash !== r.hash) throw new Error("oracle: a keyring hash");
  const aad = Buffer.from(`sagebrush.keyring.v1\n${sortedJson({ v: 2, account, generation: r.meta.generation, epoch: n, suite: 1, prev: r.meta.prev, prev_ring: r.meta.prev_ring })}`);
  const dc = createDecipheriv("aes-256-gcm", Buffer.from(hkdfSync("sha256", secrets[n], SALT, infoOf("sagebrush.keyring.v1", n), 32)), r.bytes.subarray(0, 12));
  dc.setAAD(aad); dc.setAuthTag(r.bytes.subarray(44));
  if (hex(Buffer.concat([dc.update(r.bytes.subarray(12, 44)), dc.final()])) !== hex(secrets[n - 1])) throw new Error("oracle: a keyring's secret");
}
const kWrap = (n) => new Uint8Array(hkdfSync("sha256", secrets[n], new Uint8Array(0), cat(utf8(PR1_LABELS.epochWrap), name(account, "a"), u64(n)), 32));
{
  const ci = createCipheriv("aes-256-gcm", kWrap(3), vw.nonce); ci.setAAD(vAad);
  if (hex(cat(vw.nonce, ci.update(vw.mk), ci.final(), ci.getAuthTag())) !== hex(vWrapped)) throw new Error("oracle: the volume-key wrap");
}

// (the oracle opens B's wrappers with RFC 9180 base mode from the spec: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
// AES-256-GCM; info = "sagebrush.e2e.wrap.v1\n" + canon(body without enc and ct), aad = "sagebrush.e2e.wrap.v1")
const hmac = (k, d) => createHmac("sha256", k).update(d).digest();
const expand = (prk, info, L) => { let t = Buffer.alloc(0), o = Buffer.alloc(0); for (let i = 1; o.length < L; i++) { t = hmac(prk, Buffer.concat([t, info, Buffer.of(i)])); o = Buffer.concat([o, t]); } return o.subarray(0, L); };
const KEM_ID = Buffer.from("KEM\x00\x20", "latin1"), HPKE_ID = Buffer.from("HPKE\x00\x20\x00\x01\x00\x02", "latin1"), V1 = Buffer.from("HPKE-v1");
const lx = (sid, salt, label, ikm) => hmac(salt, Buffer.concat([V1, sid, Buffer.from(label), ikm]));
const le_ = (sid, prk, label, info, L) => expand(prk, Buffer.concat([Buffer.of(L >> 8, L & 255), V1, sid, Buffer.from(label), info]), L);
function hpkeOpenOracle(skSeed, pkR, encap, info, aad, ct) {
  const dh = diffieHellman({ privateKey: createPrivateKey({ key: Buffer.concat([X_PKCS8, skSeed]), format: "der", type: "pkcs8" }), publicKey: createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b656e032100", "hex"), encap]), format: "der", type: "spki" }) });
  const ss = le_(KEM_ID, lx(KEM_ID, Buffer.alloc(0), "eae_prk", dh), "shared_secret", Buffer.concat([encap, pkR]), 32);
  const ksc = Buffer.concat([Buffer.of(0), lx(HPKE_ID, Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0)), lx(HPKE_ID, Buffer.alloc(0), "info_hash", info)]);
  const secret = lx(HPKE_ID, ss, "secret", Buffer.alloc(0));
  const d = createDecipheriv("aes-256-gcm", le_(HPKE_ID, secret, "key", ksc, 32), le_(HPKE_ID, secret, "base_nonce", ksc, 12));
  d.setAAD(aad); d.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
}
const oracleWrappers = (ws) => {
  for (const w of ws) {
    const env = JSON.parse(w.text);
    if (sortedJson(env) !== w.text) throw new Error("oracle: a wrapper isn't sorted-key compact JSON");
    const signed = Buffer.from(`sagebrush.e2e.wrap.v1\n${sortedJson(env.signer)}\n${sortedJson(env.body)}`);
    if (!edVerify(unB64(keyOf.get(env.signer.id)), signed, unB64(env.sig))) throw new Error("oracle: a wrapper's signature");
    const { enc: e_, ct: c_, ...rest } = env.body;
    const S = hpkeOpenOracle(Bd.kemSeed, Bd.kem.publicRaw, unB64(e_), Buffer.from(`sagebrush.e2e.wrap.v1\n${sortedJson(rest)}`), Buffer.from("sagebrush.e2e.wrap.v1"), unB64(c_));
    if (hex(S) !== hex(secrets[w.epoch])) throw new Error("oracle: a wrapper's secret");
  }
};

// ---- negatives: each a chain (a prefix of the good one, then changed or extra entries) that replay must refuse
const good = entries.map((e) => text(e.bytes));
const at = (k) => entries[k].state;
const negatives = [];
async function refuse(note, list, expect, opts = {}) {
  let code = null;
  try { await E.replayFrom(list.map((t) => utf8(t)), opts.ctx ?? ctx, { pin: opts.pin ?? null }); } catch (e) { code = e.code; }
  if (code !== expect) throw new Error(`negative "${note}": got ${code}, want ${expect}`);
  const row = { note, expect };
  const k = list.findIndex((t, i) => t !== good[i]);
  const prefix = k === -1 ? list.length : k;
  row.prefix = prefix;
  if (prefix < list.length) row.then = list.slice(prefix);
  if (opts.ctx) row.aud = opts.ctx.aud;
  if (opts.pin) row.pin = opts.pin;
  negatives.push(row);
}
const flipSig = (t) => { const env = JSON.parse(t); const s = unB64(env.sig); s[0] ^= 1; env.sig = b64(s); return sortedJson(env); };
const sealT = async (...a) => text(await E.sealEntry(...a));
await refuse("entry 1's signature, first byte flipped", [good[0], flipSig(good[1])], "bad_signature");
await refuse("entry 4's body changed after signing (the removed device swapped)", [...good.slice(0, 4), (() => { const env = JSON.parse(good[4]); env.body.remove = Bd.id; return sortedJson(env); })()], "bad_signature");
await refuse("entries 1 and 2 swapped", [good[0], good[2], good[1]], "chain_fork");
await refuse("entry 2 left out", [good[0], good[1], good[3]], "chain_fork");
await refuse("another audience", good, "bad_audience", { ctx: { aud: "https://sagebrush.space", account } });
await refuse("not canonical (a space after the first brace)", [good[0].replace("{", "{ ")], "bad_form");
await refuse("an epoch entry by C after C's removal", [...good.slice(0, 5), await sealT(C.signer, E.nextBody(at(4), ctx, "epoch", { epoch: { n: 3, suite: 1, commit: b64(seed("x commit")), keyring: { hash: b64(seed("x ring")) } } }), C.sign)], "device_unknown");
await refuse("an epoch entry skipping epoch 2", [...good.slice(0, 4), await sealT(A.signer, E.nextBody(at(3), ctx, "epoch", { epoch: { n: 3, suite: 1, commit: b64(seed("y commit")), keyring: { hash: b64(seed("y ring")) } } }), A.sign)], "bad_epoch");
await refuse("an epoch entry signed by the recovery key", [...good.slice(0, 2), await sealT(E.recoverySigner(account, rk[0].sign), E.nextBody(at(1), ctx, "epoch", { epoch: { n: 1, suite: 1, commit: b64(seed("z commit")), keyring: { hash: b64(seed("z ring")) } } }), rk[0].sign)], "bad_signature");
await refuse("a recover signed by the replaced recovery key", [...good, await sealT(E.recoverySigner(account, rk[0].sign), E.nextBody(final, ctx, "recover", { device: (await device("E", "e", "browser")).rec, recovery: recRec(await E.recoveryKeys(seed("recovery 2"), account, AUD)), epoch: { n: 4, suite: 1, commit: b64(seed("w commit")), keyring: { hash: b64(seed("w ring")) } } }), rk[0].sign, {})], "bad_signature");
{
  const E2 = await device("E2", "reuses B's kem key", "browser");
  E2.rec.kem = Bd.rec.kem;
  const saved = state; state = at(1);
  const t = text(await add(A, { ...E2, kem: Bd.kem }));
  state = saved;
  await refuse("an add reusing B's X25519 key", [good[0], good[1], t], "key_reused");
}
await refuse("a device removing itself", [...good.slice(0, 4), await sealT(A.signer, E.nextBody(at(3), ctx, "remove", { remove: A.id, epoch: { n: 2, suite: 1, commit: b64(seed("v commit")), keyring: { hash: b64(seed("v ring")) } } }), A.sign)], "bad_form");
const pin = (k) => ({ seq: at(k).seq, hash: at(k).head, generation: at(k).generation });
await refuse("a pin past the head (a rollback)", good.slice(0, 3), "chain_fork", { pin: pin(4) });
await refuse("a pin with another hash at its position (a fork)", good, "chain_fork", { pin: { ...pin(2), hash: at(3).head } });
await refuse("a pin of another generation", good, "chain_reset", { pin: { ...pin(2), generation: idOfBytes(seed("other generation").subarray(0, 16)) } });

// ---- keyring negatives (walkBack must refuse)
const ringNeg = [];
async function ringRefuse(note, args, expect) {
  let code = null;
  try { await E.walkBack({ S: secrets[3], n: 3, expect: final.epoch.keyring.hash, to: 0, account, row: async (k) => rowOf(k), commit: (k) => final.epochs[k]?.commit, ...args }); } catch (e) { code = e.code; }
  if (code !== expect) throw new Error(`ring negative "${note}": got ${code}, want ${expect}`);
  ringNeg.push({ note, expect });
}
await ringRefuse("the walk starts from epoch 2's keyring hash", { expect: final.epochs[2].keyring.hash }, "bad_keyring");
await ringRefuse("keyring 2's prev changed", { row: async (k) => (k === 2 ? { ...rowOf(2), prev: at(1).head } : rowOf(k)) }, "bad_keyring");
await ringRefuse("epoch 1's commitment doesn't match what keyring 2 gave", { commit: (k) => (k === 1 ? final.epochs[0].commit : final.epochs[k]?.commit) }, "bad_keyring");
ringNeg[0].start = { epoch: 3, expect: final.epochs[2].keyring.hash };
ringNeg[1].row = { epoch: 2, prev: at(1).head };
ringNeg[2].commit = { epoch: 1, commit: final.epochs[0].commit };

// ---- wrappers (wrapEpoch / openWrapper): how a headless device gets S[e], from its OWN wrapper. Each HPKE seal's
// ephemeral key is DeriveKeyPair of fixed bytes, and each wrapper id comes from the fixed DRBG.
let wrapN = 0;
const sealHpke = { ...hpke, seal: async (pk, info, aad, pt) => core.hpkeSeal(pk, info, aad, pt, await core.deriveKeyPair(seed(`wrap ephemeral ${wrapN++}`))) };
const W = async (k, sender, recipientDev, n) => text(await E.wrapEpoch({ hpke: sealHpke, state: at(k), ctx, sender, recipient: { kind: "device", id: recipientDev.id }, n, S: secrets[n] }));
const wrappers = [
  { note: "B's wrapper for epoch 0, from A with B's add (seq 1)", recipient: "B", sender: "A", epoch: 0, chainSeq: 1, text: await W(1, A, Bd, 0) },
  { note: "B's wrapper for epoch 1, from A with the epoch entry (seq 2)", recipient: "B", sender: "A", epoch: 1, chainSeq: 2, text: await W(2, A, Bd, 1) },
  { note: "B's wrapper for epoch 3, from D (the recovering device) with the recover entry (seq 5)", recipient: "B", sender: "D", epoch: 3, chainSeq: 5, text: await W(5, D, Bd, 3) },
];
const seenNone = async () => false;
const meB = { kind: "device", id: Bd.id, recipient: Bd.kem };
for (const w of wrappers) {
  const r = await E.openWrapper({ hpke, state: final, ctx, bytes: utf8(w.text), me: meB, seen: seenNone });
  if (r.n !== w.epoch || hex(r.S) !== hex(secrets[w.epoch])) throw new Error("a wrapper didn't open to its secret");
  w.id = r.id;
}
// (negatives: each opened by B, against the chain replayed through `stateSeq`; each must refuse with `expect`)
const wrapNeg = [];
async function wrapRefuse(note, t, stateSeq, expect) {
  let code = null;
  try { await E.openWrapper({ hpke, state: at(stateSeq), ctx, bytes: utf8(t), me: meB, seen: seenNone }); } catch (e) { code = e.code; }
  if (code !== expect) throw new Error(`wrapper negative "${note}": got ${code}, want ${expect}`);
  wrapNeg.push({ note, stateSeq, expect, text: t });
}
const cWrap = await W(3, Bd, C, 1);
await wrapRefuse("C's wrapper (epoch 1, from B at seq 3), opened by B while C is current", cWrap, 3, "bad_form");
await wrapRefuse("C's wrapper, opened by B at the head (C removed)", cWrap, 5, "device_unknown");
// (a hand-made wrapper, signed by its sender, with any body fields changed: what wrapEpoch itself refuses to make)
async function handWrap(k, sender, n, S, change = {}) {
  const st = at(k);
  const body = { aud: ctx.aud, account, generation: st.generation, id: idOfBytes(seed(`hand wrapper ${wrapN}`).subarray(0, 16)), purpose: "epoch", epoch: n,
    chain_seq: st.seq, sender: { id: sender.id, key: sender.sign.key }, recipient: { kind: "device", id: Bd.id, kem: kid("x25519", Bd.kem.publicRaw) }, ...change };
  const sealed = await sealHpke.seal(Bd.kem.publicRaw, E.contextOf(body), utf8("sagebrush.e2e.wrap.v1"), S);
  return { body, sealed, sign: (b) => envSeal("sb.e2e-wrap.v1", { kind: "device", id: sender.id, alg: "ed25519", key: sender.sign.key }, b, sender.sign) };
}
{
  const h = await handWrap(2, A, 0, secrets[0]);
  await wrapRefuse("a wrapper naming epoch 0 at seq 2 (where epoch 1 is current), signed by A", text(await h.sign({ ...h.body, enc: b64(h.sealed.enc), ct: b64(h.sealed.ct) })), 5, "bad_epoch");
}
{
  const h = await handWrap(2, A, 1, secrets[0]);
  await wrapRefuse("a wrapper for epoch 1 holding S[0] (another epoch's secret), signed by A", text(await h.sign({ ...h.body, enc: b64(h.sealed.enc), ct: b64(h.sealed.ct) })), 5, "bad_wrapper");
}
{
  const env = JSON.parse(wrappers[1].text);
  const ct = unB64(env.body.ct); ct[0] ^= 1;
  env.body.ct = b64(ct);
  await wrapRefuse("B's epoch-1 wrapper, first ct byte flipped (the signature no longer holds)", sortedJson(env), 5, "bad_signature");
  await wrapRefuse("B's epoch-1 wrapper, first ct byte flipped and re-signed by A (HPKE doesn't open)", text(await envSeal("sb.e2e-wrap.v1", env.signer, env.body, A.sign)), 5, "bad_wrapper");
}

oracleWrappers(wrappers);

// ---- the file
const devOut = (d) => ({ label: d.label, id: d.id, name: d.rec.name, kind: d.rec.kind, signSeed: hex(d.signSeed), kemSeed: hex(d.kemSeed), sign: d.rec.sign, kem: d.rec.kem, signKey: d.signer.key, kemKey: kid("x25519", d.kem.publicRaw) });
const summary = (s) => ({
  seq: s.seq, head: s.head, generation: s.generation, epoch: s.epoch.n, minSuite: s.minSuite, recoverySignKey: s.recovery.signKey,
  devices: [...s.devices.values()].map((d) => ({ id: d.id, kind: d.kind, signKey: d.signKey, kemKey: d.kemKey, added: d.added, removed: d.removed })),
});
const out = {
  version: 1,
  description: "sb cloud chain-replay vectors, from web/workspace/e2e/core with fixed seeds. entries[i].text is the exact UTF-8 of each sb.e2e-chain.v1 envelope; replaying entries[0..=i] under {aud, account} must give entries[i].state; pin = {seq, hash: head, generation}. Each epoch's commit = b64url(HKDF-SHA256(S[n], salt 'sagebrush.e2e.v1', info 'sagebrush.e2e.epoch-commit.v1\\n' account '\\n' n)); keyring n (n >= 1) = nonce(12) || AES-256-GCM(HKDF(S[n], same salt, info 'sagebrush.keyring.v1\\n' account '\\n' n), S[n-1], aad 'sagebrush.keyring.v1\\n' canon({v:2, account, generation, epoch, suite, prev, prev_ring})), its hash = b64url(SHA-256(bytes)). kWrap[n] as in volume-key-wrap.json. negatives: replay good entries[0..prefix] then `then` (under `aud` if given, with `pin` if given); each must refuse with `expect`. keyringNegatives: the walk from epoch 3 to 0 with one change; each must refuse. wrappers: B's own sb.e2e-wrap.v1 envelopes; openWrapper with B's kem key against the whole chain must give S[epoch] (HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; info = 'sagebrush.e2e.wrap.v1\\n' canon(body without enc, ct); aad = 'sagebrush.e2e.wrap.v1'). wrapperNegatives: opened by B against the chain through stateSeq; each must refuse with expect.",
  aud: AUD, account,
  devices: [A, Bd, C, D].map(devOut),
  recovery: rk.map((k, i) => ({ seed: hex(recSeeds[i]), note: "a site recovery seed; the keys are its e2e-recovery-sign and e2e-recovery-kem purposes (recovery.mjs)", sign: b64(k.sign.raw), kem: b64(k.kem.publicRaw), signKey: k.sign.key, kemKey: kid("x25519", k.kem.publicRaw) })),
  epochs: [0, 1, 2, 3].map((n) => ({ n, secret: hex(secrets[n]), commit: final.epochs[n].commit, seq: final.epochs[n].seq, kWrap: hex(kWrap(n)),
    keyring: n ? { meta: rings[n].meta, bytes: B64(rings[n].bytes), hash: rings[n].hash } : null })),
  entries: entries.map((e, i) => ({ seq: i, op: JSON.parse(good[i]).body.op, text: good[i], state: summary(e.state) })),
  pin: { seq: final.seq, hash: final.head, generation: final.generation },
  volumeKeyWrap: { account, volume: vw.volume, keyId: vw.keyId, epoch: vw.epoch, kWrap: hex(kWrap(3)), mk: hex(vw.mk), nonce: hex(vw.nonce), aad: hex(vAad), wrapped: hex(vWrapped) },
  negatives,
  keyringNegatives: ringNeg,
  wrappers,
  wrapperNegatives: wrapNeg,
};
console.log(JSON.stringify(out, null, 2));
