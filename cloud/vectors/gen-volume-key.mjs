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
const out = { description: "sb cloud volume-key wrap: MK = encrypt(32) || mac.k(16) || mac.r(16); wrapped = nonce(12) || AES-256-GCM(K_wrap[e], nonce, MK, aad); aad = utf8(label) || field(account) || field(volume) || field(keyId) || u64(epoch); K_wrap[e] = HKDF-SHA256(S[e], salt empty, info = utf8(LABELS.epochWrap) || field(account) || u64(e)), 32 bytes", label: VOLUME_KEY_WRAP, epochWrapLabel: LABELS.epochWrap, cases: [] };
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
// (a negative: the first case's wrap must not open under another volume, key id or epoch)
out.negatives = ["the same wrapped bytes with volume, keyId or epoch changed in the aad must fail to open"];
console.log(JSON.stringify(out, null, 2));
