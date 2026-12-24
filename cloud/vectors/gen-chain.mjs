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
// (the reference's K_wrap can't be read out: it must encrypt as the oracle's does)
for (const n of secrets.keys()) {
  const iv = new Uint8Array(12), msg = utf8("K_wrap"), c = createCipheriv("aes-256-gcm", kWrap(n), iv);
  const ref = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, (await deriveEpochKeys(secrets[n], account, n)).wrap, msg);
  if (hex(cat(c.update(msg), c.final(), c.getAuthTag())) !== hex(new Uint8Array(ref))) throw new Error(`oracle: epoch ${n}'s K_wrap`);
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
{
  const h = await handWrap(2, A, 1, secrets[1], { sender: { id: D.id, key: D.sign.key } });
  await wrapRefuse("a wrapper that names another sender inside, signed by A", text(await h.sign({ ...h.body, enc: b64(h.sealed.enc), ct: b64(h.sealed.ct) })), 5, "bad_form");
}
for (const [what, change, key] of [
  ["of another generation", { generation: idOfBytes(seed("another generation").subarray(0, 16)) }],
  ["for this device, as the recovery key's", { purpose: "recovery" }],
  ["for another X25519 key than this device's", { recipient: { kind: "device", id: Bd.id, kem: kid("x25519", A.kem.publicRaw) } }],
  ["under another key's id", {}, D.sign.key],
]) {
  const h = await handWrap(2, A, 1, secrets[1], change), body = { ...h.body, enc: b64(h.sealed.enc), ct: b64(h.sealed.ct) };
  const t = key ? text(await envSeal("sb.e2e-wrap.v1", { ...A.signer, key }, body, A.sign)) : text(await h.sign(body));
  await wrapRefuse(`a wrapper ${what}, signed by A`, t, 5, key ? "device_unknown" : "bad_form");
}
{
  const h = await handWrap(4, D, 2, secrets[2]);
  await wrapRefuse("a wrapper by D from before D was a device", text(await h.sign({ ...h.body, enc: b64(h.sealed.enc), ct: b64(h.sealed.ct) })), 5, "device_unknown");
}
{
  const h = await handWrap(5, D, 3, secrets[3], { sender: { id: account, key: rk[1].sign.key } });
  const body = { ...h.body, enc: b64(h.sealed.enc), ct: b64(h.sealed.ct) }, signer = E.recoverySigner(account, rk[1].sign);
  const signed = utf8(`sagebrush.e2e.wrap.v1\n${canonText(signer)}\n${canonText(body)}`);
  await wrapRefuse("a wrapper by the recovery key", canonText({ v: 1, type: "sb.e2e-wrap.v1", signer, body, sig: b64(await rk[1].sign.sign(signed)) }), 5, "bad_signature");
}

oracleWrappers(wrappers);

// ---- how the file shows them
const devOut = (d) => ({ label: d.label, id: d.id, name: d.rec.name, kind: d.rec.kind, signSeed: hex(d.signSeed), kemSeed: hex(d.kemSeed), sign: d.rec.sign, kem: d.rec.kem, signKey: d.signer.key, kemKey: kid("x25519", d.kem.publicRaw) });
const summary = (s) => ({
  seq: s.seq, head: s.head, generation: s.generation, epoch: s.epoch.n, minSuite: s.minSuite, recoverySignKey: s.recovery.signKey,
  devices: [...s.devices.values()].map((d) => ({ id: d.id, kind: d.kind, signKey: d.signKey, kemKey: d.kemKey, added: d.added, removed: d.removed })),
});
// ---- a second chain, for what the first has none of: a provisioned machine's add, a new recovery key, and a reset (after
// which the store may drop every earlier entry: the chain is then read from the reset, under an anchor)
// (it comes after everything above, whose fixed randomness it must not change)
const more = await (async () => {
  const S2 = [0, 1, 2, 3].map((n) => seed(`second chain: epoch secret ${n}`)), rings2 = [];
  const F = await device("F", "phone", "browser"), M = await device("M", "a gpu machine", "provisioned"), H = await device("H", "another workstation", "cli");
  const rec2 = [];
  for (const n of [0, 1, 2]) rec2.push(await E.recoveryKeys(seed(`second chain: recovery ${n}`), account, AUD));
  const labels = { reservation: "res-1", instance: "gpu.example:1", retire_on: "reservation-retired", approved: "start" };
  const bytesOf = (t) => utf8(t), list = [], states = [];
  let st = null;
  const take = async (bytes) => { st = (await E.applyChainEntry(st, bytes, ctx)).state; list.push(text(bytes)); states.push(st); };
  const body = (s, op, fields) => E.nextBody(s, ctx, op, fields);
  const ep = async (s, n, generation = s?.generation, suite = 1) => {
    if (n > 0 && !rings2[n]) rings2[n] = await E.sealKeyring({ S: S2[n], account, meta: { epoch: n, generation, suite: 1, prev: s.head, prev_ring: s.epoch.keyring?.hash ?? "" }, secret: S2[n - 1] });
    return { n, suite, commit: await E.epochCommit(S2[n], account, n), keyring: n > 0 ? { hash: rings2[n].hash } : null };
  };
  // (an entry sealed as it is given, whatever it says)
  const raw = async (signer, b, key, co) => text(await E.sealEntry(signer, b, key, co));
  const pop = { enc: b64(seed("a proof's enc")), mac: b64(seed("a proof's mac")) }; // (only who asked for a proof can check it)
  const addOf = (s, d, extra = {}) => raw(F.signer, body(s, "add", { device: d.rec, pop, ...extra }), F.sign, { device: d.sign });
  const byRec = (k) => E.recoverySigner(account, k.sign);

  await take(bytesOf(await raw(F.signer, body(null, "genesis", { device: F.rec, recovery: recRec(rec2[0]), epoch: await ep(null, 0) }), F.sign, { recovery: rec2[0].sign })));
  await take(bytesOf(await addOf(st, M, { provisioned: labels })));
  await take(bytesOf(await addOf(st, H)));
  await take(bytesOf(await raw(F.signer, body(st, "replace-recovery", { recovery: recRec(rec2[1]), pop }), F.sign, { recovery: rec2[1].sign })));
  await take(bytesOf(await raw(F.signer, body(st, "epoch", { epoch: await ep(st, 1) }), F.sign)));
  const generation = idOfBytes(seed("second chain: the reset's generation").subarray(0, 16));
  const D2 = await device("D2", "the only one after the reset", "browser");
  const resetOf = (s, change = {}, co = { device: D2.sign, recovery: rec2[2].sign }) => (async () => raw(byRec(rec2[1]), body(s, "reset", { generation, device: D2.rec, recovery: recRec(rec2[2]), epoch: await ep(s, 2, generation), min_suite: 1, ...change }), rec2[1].sign, co))();
  await take(bytesOf(await resetOf(st)));
  // (after a reset the same keys and id may join again: here H's)
  await take(bytesOf(await raw(D2.signer, body(st, "add", { device: H.rec, pop }), D2.sign, { device: H.sign })));
  await take(bytesOf(await raw(D2.signer, body(st, "epoch", { epoch: await ep(st, 3) }), D2.sign)));

  // (read from the reset on: the same head, devices and epochs)
  const RESET = 5, posOf = (k) => ({ seq: states[k].seq, hash: states[k].head, generation: states[k].generation });
  const anchorOf = (p) => ({ account, aud: AUD, ...p });
  const short = await E.replayFrom(list.slice(RESET).map(bytesOf), ctx, { anchor: anchorOf(posOf(RESET)) });
  if (short.head !== st.head || JSON.stringify(summary(short)) !== JSON.stringify(summary(st))) throw new Error("the anchored chain differs");
  const back = await E.walkBack({ S: S2[3], n: 3, expect: short.epoch.keyring.hash, to: 0, account, row: async (k) => ({ ...rings2[k].meta, bytes: rings2[k].bytes }), commit: (k) => short.epochs.find((e) => e.n === k)?.commit });
  if (hex(back) !== hex(S2[0])) throw new Error("the walk back across the reset");

  // negatives: entries[from..prefix], then `then`; `anchor` and `pin` as given
  const neg = [];
  const bad = async (note, expect, prefix, then, { from = 0, anchor = null, pin: pn = null } = {}) => {
    let code = null;
    try { await E.replayFrom([...list.slice(from, prefix), ...then].map(bytesOf), ctx, { anchor: anchor && anchorOf(anchor), pin: pn }); } catch (e) { code = e.code; }
    if (code !== expect) throw new Error(`second chain, "${note}": got ${code}, want ${expect}`);
    neg.push({ note, expect, from, prefix, then, ...(anchor && { anchor }), ...(pn && { pin: pn }) });
  };
  const s0 = states[0], s1 = states[1], s4 = states[4];
  const genesis = async (d) => raw(d.signer, body(null, "genesis", { device: d.rec, recovery: recRec(rec2[0]), epoch: await ep(null, 0) }), d.sign, { recovery: rec2[0].sign });
  await bad("a genesis by a command line", "bad_form", 0, [await genesis(H)]);
  await bad("a genesis by a provisioned machine", "bad_form", 0, [await genesis(M)]);
  await bad("a genesis signed by its recovery key", "bad_form", 0, [await raw(byRec(rec2[0]), JSON.parse(list[0]).body, rec2[0].sign, { recovery: rec2[0].sign })]);
  await bad("a second genesis", "bad_form", 1, [list[0]]);
  await bad("an epoch by a provisioned machine", "provisioned_signer", 2, [await raw(M.signer, body(s1, "epoch", { epoch: await ep(s1, 1) }), M.sign)]);
  await bad("a provisioned machine without its labels", "bad_form", 1, [await addOf(s0, M)]);
  await bad("labels on another kind of device", "bad_form", 1, [await addOf(s0, H, { provisioned: labels })]);
  await bad("an add at Start without the policy", "bad_form", 1, [await addOf(s0, M, { provisioned: { ...labels, retire_on: null } })]);
  await bad("an add approved some other way", "bad_form", 1, [await addOf(s0, M, { provisioned: { ...labels, approved: "yes" } })]);
  await bad("a label with a space", "bad_form", 1, [await addOf(s0, M, { provisioned: { ...labels, reservation: "res 1" } })]);
  for (const [what, name] of [["empty", ""], ["of 65 characters", "x".repeat(65)], ["with a line's end", "a\nb"], ["with a character that turns the text around", "a\u202eb"]])
    await bad(`a device's name: ${what}`, "bad_form", 1, [await addOf(s0, { ...H, rec: { ...H.rec, name } })]);
  await bad("an add without its countersignature", "bad_form", 1, [await raw(F.signer, body(s0, "add", { device: H.rec, pop }), F.sign)]);
  await bad("an add countersigned by another key", "bad_signature", 1, [await raw(F.signer, body(s0, "add", { device: H.rec, pop }), F.sign, { device: M.sign })]);
  await bad("an add with a countersignature too many", "bad_form", 1, [await raw(F.signer, body(s0, "add", { device: H.rec, pop }), F.sign, { device: H.sign, recovery: rec2[0].sign })]);
  await bad("a device's id used again", "key_reused", 2, [await addOf(s1, { ...H, rec: { ...H.rec, id: M.id } })]);
  const le = (n) => { const b = new Uint8Array(32); b[0] = n; return b; };
  await bad("an X25519 key of low order", "bad_key", 1, [await addOf(s0, { ...H, rec: { ...H.rec, kem: b64(le(1)) } })]);
  await bad("an Ed25519 key of small order", "bad_signature", 1, [await addOf(s0, { ...H, rec: { ...H.rec, sign: b64(le(0)) } })]);
  await bad("a recovery key used again", "key_reused", 3, [await raw(F.signer, body(states[2], "replace-recovery", { recovery: recRec(rec2[0]), pop }), F.sign, { recovery: rec2[0].sign })]);
  await bad("a minimum suite that doesn't rise", "bad_suite", 1, [await raw(F.signer, body(s0, "min-suite", { min_suite: 1 }), F.sign)]);
  await bad("a minimum suite that nobody knows", "bad_suite", 1, [await raw(F.signer, body(s0, "min-suite", { min_suite: 2 }), F.sign)]);
  await bad("an epoch of an unknown suite", "bad_suite", 1, [await raw(F.signer, body(s0, "epoch", { epoch: await ep(s0, 1, undefined, 2) }), F.sign)]);
  const recover = async (s, d, k, next) => raw(byRec(k), body(s, "recover", { device: d.rec, recovery: recRec(next), epoch: await ep(s, 2) }), k.sign, { device: d.sign, recovery: next.sign });
  await bad("a recovery that lets a command line in", "bad_form", 5, [await recover(s4, { ...H, rec: { ...H.rec, id: idOfBytes(seed("another id").subarray(0, 16)) } }, rec2[1], rec2[2])]);
  await bad("a recovery by a device", "bad_signature", 5, [await raw(F.signer, JSON.parse(await recover(s4, D2, rec2[1], rec2[2])).body, F.sign, { device: D2.sign, recovery: rec2[2].sign })]);
  await bad("a reset by a recovery key that was replaced", "bad_signature", 5, [await raw(byRec(rec2[0]), JSON.parse(list[RESET]).body, rec2[0].sign, { device: D2.sign, recovery: rec2[2].sign })]);
  await bad("a reset to the generation there is", "bad_form", 5, [await resetOf(s4, { generation: s4.generation })]);
  await bad("a reset with another minimum suite", "bad_suite", 5, [await resetOf(s4, { min_suite: 2 })]);
  await bad("a reset that lets a command line in", "bad_form", 5, [await resetOf(s4, { device: H.rec }, { device: H.sign, recovery: rec2[2].sign })]);
  await bad("a reset without its new recovery key's countersignature", "bad_form", 5, [await resetOf(s4, {}, { device: D2.sign })]);
  await bad("a device from before the reset", "device_unknown", 6, [await raw(F.signer, body(states[5], "epoch", { epoch: await ep(states[5], 3) }), F.sign)]);
  await bad("a pin from before the reset", "chain_reset", 8, [], { pin: posOf(4) });
  await bad("an entry of another account", "bad_form", 1, [await raw(F.signer, { ...JSON.parse(list[1]).body, account: M.id }, F.sign, { device: M.sign })]);
  await bad("the right place after another entry", "chain_fork", 3, [await raw(F.signer, { ...body(states[2], "epoch", { epoch: await ep(states[2], 1) }), prev: s1.head }, F.sign)]);
  await bad("another place after the right entry", "chain_fork", 3, [await raw(F.signer, { ...body(states[2], "epoch", { epoch: await ep(states[2], 1) }), seq: 4 }, F.sign)]);
  await bad("a genesis under another key's id", "bad_signature", 0, [await raw({ ...F.signer, key: H.signer.key }, JSON.parse(list[0]).body, F.sign, { recovery: rec2[0].sign })]);
  await bad("a device under another key's id", "device_unknown", 3, [await raw({ ...F.signer, key: H.signer.key }, body(states[2], "epoch", { epoch: await ep(states[2], 1) }), F.sign)]);
  await bad("the recovery key under another account's id", "bad_signature", 5, [await raw({ ...byRec(rec2[1]), id: M.id }, JSON.parse(list[RESET]).body, rec2[1].sign, { device: D2.sign, recovery: rec2[2].sign })]);
  await bad("a new recovery key countersigned by the old one", "bad_signature", 3, [await raw(F.signer, JSON.parse(list[3]).body, F.sign, { recovery: rec2[0].sign })]);
  await bad("an add without a proof", "bad_form", 1, [await raw(F.signer, body(s0, "add", { device: H.rec, pop: null }), F.sign, { device: H.sign })]);
  {
    const removal = async (s, n) => raw(F.signer, body(s, "remove", { remove: H.id, epoch: await ep(s, n) }), F.sign);
    const first = await removal(s4, 2), then = (await E.applyChainEntry(s4, bytesOf(first), ctx)).state;
    await bad("a device removed twice", "device_unknown", 5, [first, await removal(then, 3)]);
  }
  await bad("a reset that leaves out an epoch", "bad_epoch", 5, [await resetOf(s4, { epoch: await ep(s4, 3) })]);
  await bad("a second reset to the first one's generation", "bad_form", 6, [await raw(byRec(rec2[2]), body(states[5], "reset", { generation, device: F.rec, recovery: recRec(rec2[0]), epoch: await ep(states[5], 3), min_suite: 1 }), rec2[2].sign, { device: F.sign, recovery: rec2[0].sign })]);
  const A5 = posOf(RESET);
  await bad("read from the reset on, with no anchor", "chain_unanchored", 8, [], { from: RESET });
  await bad("an anchor of another hash", "chain_unanchored", 8, [], { from: RESET, anchor: { ...A5, hash: states[4].head } });
  await bad("an anchor of another position", "chain_unanchored", 8, [], { from: RESET, anchor: { ...A5, seq: 6 } });
  await bad("an anchor of another generation", "chain_unanchored", 8, [], { from: RESET, anchor: { ...A5, generation: states[4].generation } });
  for (const role of ["device", "recovery"]) {
    // (the anchor names what was signed, not the signatures)
    const env = JSON.parse(list[RESET]), sig = unB64(env.co[role]);
    sig[0] ^= 1; env.co[role] = b64(sig);
    await bad(`the anchored reset, its ${role}'s countersignature changed`, "bad_signature", RESET, [sortedJson(env)], { from: RESET, anchor: A5 });
  }
  await bad("read from an entry that is no reset", "bad_form", 8, [], { from: RESET + 1, anchor: posOf(RESET + 1) });
  return {
    entries: list.map((t, i) => ({ seq: i, op: JSON.parse(t).body.op, text: t, state: summary(states[i]) })), reset: RESET, anchor: A5, pin: posOf(7),
    epochs: S2.map((x, n) => ({ n, secret: hex(x), keyring: n ? { meta: rings2[n].meta, bytes: B64(rings2[n].bytes), hash: rings2[n].hash } : null })),
    negatives: neg,
  };
})();

// ---- the file
const out = {
  version: 1,
  description: "sb cloud chain-replay vectors, from web/workspace/e2e/core with fixed seeds. entries[i].text is the exact UTF-8 of each sb.e2e-chain.v1 envelope; replaying entries[0..=i] under {aud, account} must give entries[i].state; pin = {seq, hash: head, generation}. Each epoch's commit = b64url(HKDF-SHA256(S[n], salt 'sagebrush.e2e.v1', info 'sagebrush.e2e.epoch-commit.v1\\n' account '\\n' n)); keyring n (n >= 1) = nonce(12) || AES-256-GCM(HKDF(S[n], same salt, info 'sagebrush.keyring.v1\\n' account '\\n' n), S[n-1], aad 'sagebrush.keyring.v1\\n' canon({v:2, account, generation, epoch, suite, prev, prev_ring})), its hash = b64url(SHA-256(bytes)). kWrap[n] as in volume-key.json. negatives: replay good entries[0..prefix] then `then` (under `aud` if given, with `pin` if given); each must refuse with `expect`. keyringNegatives: the walk from epoch 3 to 0 with one change; each must refuse. wrappers: B's own sb.e2e-wrap.v1 envelopes; openWrapper with B's kem key against the whole chain must give S[epoch] (HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; info = 'sagebrush.e2e.wrap.v1\\n' canon(body without enc, ct); aad = 'sagebrush.e2e.wrap.v1'). wrapperNegatives: opened by B against the chain through stateSeq; each must refuse with expect. second: a chain with a provisioned machine, a new recovery key and a reset (entry `reset`); entries[reset..] under `anchor` must give the same last state. Its negatives: entries[from..prefix] then `then`, under `anchor` and with `pin` if given; each must refuse with expect.",
  aud: AUD, account,
  devices: [A, Bd, C, D].map(devOut),
  recovery: rk.map((k, i) => ({ seed: hex(recSeeds[i]), note: "a site recovery seed; the keys are its e2e-recovery-sign and e2e-recovery-kem purposes (recovery.mjs)", sign: b64(k.sign.raw), kem: b64(k.kem.publicRaw), signKey: k.sign.key, kemKey: kid("x25519", k.kem.publicRaw) })),
  epochs: [0, 1, 2, 3].map((n) => ({ n, secret: hex(secrets[n]), commit: final.epochs[n].commit, seq: final.epochs[n].seq, kWrap: hex(kWrap(n)),
    keyring: n ? { meta: rings[n].meta, bytes: B64(rings[n].bytes), hash: rings[n].hash } : null })),
  entries: entries.map((e, i) => ({ seq: i, op: JSON.parse(good[i]).body.op, text: good[i], state: summary(e.state) })),
  pin: { seq: final.seq, hash: final.head, generation: final.generation },
  negatives,
  keyringNegatives: ringNeg,
  wrappers,
  wrapperNegatives: wrapNeg,
  second: more,
};
console.log(JSON.stringify(out, null, 2));
