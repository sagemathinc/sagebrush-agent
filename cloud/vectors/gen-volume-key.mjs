// Vectors for sb cloud's volume-key wrap (docs/keyring-plan.md), generated from the TS reference itself:
// deriveEpochKeys (web/workspace/e2e/keys.ts) with fixed epoch secrets, then AES-256-GCM under its K_wrap[e] with a
// fixed nonce and the agreed AAD. Independently, the same bytes from Node's own HKDF + AES-GCM (the oracle), so the
// file pins both. Run: node gen-volume-key.mjs <bundle.mjs> (see argv below)
import { createCipheriv, hkdfSync } from "node:crypto";
import { pathToFileURL } from "node:url";
// argv[2]: an ESM bundle of web/workspace/e2e/{keys,labels,bytes}.ts (esbuild --bundle --format=esm --platform=node)
const { deriveEpochKeys, LABELS, concat, name, u64, utf8, hex } = await import(pathToFileURL(process.argv[2]).href);

const VOLUME_KEY_WRAP = "sagebrush.e2e.volume.key-wrap.v1";
const fill = (n, f) => Uint8Array.from({ length: n }, (_, i) => f(i) & 0xff);
const cases = [
  { account: "acct_0123456789abcdefghjk", volume: "vol_0123456789abcdefghjk", keyId: "k1", epoch: 0,
    S: fill(32, (i) => i), nonce: fill(12, (i) => 0xa0 + i),
    MK: { encrypt: fill(32, (i) => 0x10 + i), macK: fill(16, (i) => 0x40 + i), macR: fill(16, (i) => 0x60 + i) } },
  { account: "acct_0123456789abcdefghjk", volume: "vol_ZZZZZZZZZZZZZZZZZZZZ", keyId: "key-2026-12", epoch: 7,
    S: fill(32, (i) => 255 - i), nonce: fill(12, (i) => 3 * i),
    MK: { encrypt: fill(32, (i) => 7 * i), macK: fill(16, (i) => 11 * i), macR: fill(16, (i) => 13 * i) } },
];
const out = { version: 1, description: "sb cloud volume-key wrap: MK = encrypt(32) || mac.k(16) || mac.r(16); wrapped = nonce(12) || AES-256-GCM(K_wrap[e], nonce, MK, aad); aad = utf8(label) || field(account) || field(volume) || field(keyId) || u64(epoch); K_wrap[e] = HKDF-SHA256(S[e], salt empty, info = utf8(LABELS.epochWrap) || field(account) || u64(e)), 32 bytes", label: VOLUME_KEY_WRAP, epochWrapLabel: LABELS.epochWrap, cases: [] };
for (const c of cases) {
  const mk = concat(c.MK.encrypt, c.MK.macK, c.MK.macR);
  const aad = concat(utf8(VOLUME_KEY_WRAP), name(c.account, "a"), name(c.volume, "v"), name(c.keyId, "k"), u64(c.epoch));
  // (the reference: deriveEpochKeys' non-extractable K_wrap, used directly with the fixed nonce)
  const keys = await deriveEpochKeys(c.S, c.account, c.epoch);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: c.nonce, additionalData: aad }, keys.wrap, mk));
  const wrapped = concat(c.nonce, ct);
  // (the oracle: Node's HKDF and AES-GCM from the spec alone)
  const info = concat(utf8(LABELS.epochWrap), name(c.account, "a"), u64(c.epoch));
  const kwrap = new Uint8Array(hkdfSync("sha256", c.S, new Uint8Array(0), info, 32));
  const ci = createCipheriv("aes-256-gcm", kwrap, c.nonce); ci.setAAD(aad);
  const oracle = concat(c.nonce, ci.update(mk), ci.final(), ci.getAuthTag());
  if (hex(oracle) !== hex(wrapped)) throw new Error("reference and oracle differ for " + c.volume);
  out.cases.push({ account: c.account, volume: c.volume, keyId: c.keyId, epoch: c.epoch, epochSecret: hex(c.S),
    kWrap: hex(kwrap), mkEncrypt: hex(c.MK.encrypt), mkMacK: hex(c.MK.macK), mkMacR: hex(c.MK.macR), mk: hex(mk),
    nonce: hex(c.nonce), aad: hex(aad), wrapped: hex(wrapped) });
}
// (a name of exactly 256 UTF-8 bytes is accepted: a positive case; 257 is refused by name() before any crypto)
{
  const c = { account: "a".repeat(256), volume: "vol_0123456789abcdefghjk", keyId: "k1", epoch: 3, S: fill(32, (i) => 5 * i), nonce: fill(12, (i) => i),
    MK: { encrypt: fill(32, (i) => i), macK: fill(16, (i) => i), macR: fill(16, (i) => i) } };
  const mk = concat(c.MK.encrypt, c.MK.macK, c.MK.macR);
  const aad = concat(utf8(VOLUME_KEY_WRAP), name(c.account, "a"), name(c.volume, "v"), name(c.keyId, "k"), u64(c.epoch));
  const keys = await deriveEpochKeys(c.S, c.account, c.epoch);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: c.nonce, additionalData: aad }, keys.wrap, mk));
  const info = concat(utf8(LABELS.epochWrap), name(c.account, "a"), u64(c.epoch));
  const kwrap = new Uint8Array(hkdfSync("sha256", c.S, new Uint8Array(0), info, 32));
  out.cases.push({ note: "account of exactly 256 UTF-8 bytes (the limit): accepted", account: c.account, volume: c.volume, keyId: c.keyId, epoch: c.epoch,
    epochSecret: hex(c.S), kWrap: hex(kwrap), mkEncrypt: hex(c.MK.encrypt), mkMacK: hex(c.MK.macK), mkMacR: hex(c.MK.macR), mk: hex(mk),
    nonce: hex(c.nonce), aad: hex(aad), wrapped: hex(concat(c.nonce, ct)) });
  let refused = false;
  try { name("a".repeat(257), "a"); } catch { refused = true; }
  if (!refused) throw new Error("name() accepted 257 bytes");
}
// (negatives: case 0's wrapped bytes against a changed place, a flipped tag byte, a short wrap: each must fail)
{
  const c = out.cases[0];
  const aadFor = (account, volume, keyId, epoch) => hex(concat(utf8(VOLUME_KEY_WRAP), name(account, "a"), name(volume, "v"), name(keyId, "k"), u64(epoch)));
  const w = c.wrapped;
  const flipped = w.slice(0, -2) + ((parseInt(w.slice(-2), 16) ^ 0x01).toString(16).padStart(2, "0"));
  const S = Uint8Array.from(Buffer.from(c.epochSecret, "hex"));
  const infoNext = concat(utf8(LABELS.epochWrap), name(c.account, "a"), u64(c.epoch + 1));
  const kWrapNext = hex(new Uint8Array(hkdfSync("sha256", S, new Uint8Array(0), infoNext, 32)));
  // (the reference agrees: deriveEpochKeys(S, account, e+1).wrap must not open case 0's wrap under either aad)
  const refNext = await deriveEpochKeys(S, c.account, c.epoch + 1);
  for (const a of [c.aad, aadFor(c.account, c.volume, c.keyId, c.epoch + 1)]) {
    let opened = true;
    try { await crypto.subtle.decrypt({ name: "AES-GCM", iv: Buffer.from(w.slice(0, 24), "hex"), additionalData: Buffer.from(a, "hex") }, refNext.wrap, Buffer.from(w.slice(24), "hex")); } catch { opened = false; }
    if (opened) throw new Error("K_wrap[e+1] opened epoch e's wrap");
  }
  out.negatives = [
    { note: "account changed", kWrap: c.kWrap, wrapped: w, aad: aadFor("acct_other", c.volume, c.keyId, c.epoch), expect: "fail" },
    { note: "volume changed", kWrap: c.kWrap, wrapped: w, aad: aadFor(c.account, "vol_other", c.keyId, c.epoch), expect: "fail" },
    { note: "keyId changed", kWrap: c.kWrap, wrapped: w, aad: aadFor(c.account, c.volume, "k2", c.epoch), expect: "fail" },
    { note: "epoch + 1", kWrap: c.kWrap, wrapped: w, aad: aadFor(c.account, c.volume, c.keyId, c.epoch + 1), expect: "fail" },
    // (K_wrap[e+1], derived from the same S[e] with epoch e+1 in the HKDF info: pins the info binding, not just the aad)
    { note: "K_wrap derived for epoch + 1, aad for epoch + 1", kWrapFrom: { epochSecret: c.epochSecret, account: c.account, epoch: c.epoch + 1 }, kWrap: kWrapNext, wrapped: w, aad: aadFor(c.account, c.volume, c.keyId, c.epoch + 1), expect: "fail" },
    { note: "K_wrap derived for epoch + 1, base aad", kWrapFrom: { epochSecret: c.epochSecret, account: c.account, epoch: c.epoch + 1 }, kWrap: kWrapNext, wrapped: w, aad: c.aad, expect: "fail" },
    { note: "last tag byte flipped", kWrap: c.kWrap, wrapped: flipped, aad: c.aad, expect: "fail" },
    { note: "91-byte wrap (one byte short)", kWrap: c.kWrap, wrapped: w.slice(0, -2), aad: c.aad, expect: "fail" },
  ];
  out.nameRefusals = [
    { note: "account of 257 UTF-8 bytes", account: "a".repeat(257), expect: "refuse" },
    { note: "empty keyId", keyId: "", expect: "refuse" },
    { note: "volume with a NUL", volume: "vol\u0000x", expect: "refuse" },
  ];
}
console.log(JSON.stringify(out, null, 2));
