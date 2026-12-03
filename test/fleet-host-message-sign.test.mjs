// signHostMessage (core/host-message.mjs), the sending host's side of sb.host-message.v1: what it seals, the receiver's
// verifyHostMessage opens; and it refuses a body whose own form a receiver must refuse (the signer, the same host, the
// life, the text bound, the schema), so a sender never builds one.
import assert from "node:assert/strict";
import { test } from "node:test";
import { b64, newId, keyFromSeed, seal, applyChainEntry as apply, hostFingerprint, verifyHostCert, signHostMessage, verifyHostMessage, MESSAGE_LIFE_MS, MESSAGE_TEXT_MAX } from "../lib/fleet/index.mjs";
import { x25519Generate } from "../lib/fleet/channel/noise.mjs";

const AUD = "https://dev.sagebrush.space";
let n = 160;
const key = () => keyFromSeed(new Uint8Array(32).fill(n++ % 250));

async function fleetOf() {
  const fleet = newId(), ctx = { aud: AUD, fleet };
  const N = key(), nId = newId(), rec = key();
  const sN = { kind: "device", id: nId, alg: "ed25519", key: N.key };
  const chain = (await apply(null, seal("sb.device-chain.v1", sN, { fleet, aud: AUD, seq: 0, prev: "", op: "genesis", at_ms: 1, auth_time_ms: 1,
    device: { id: nId, alg: "ed25519", key: b64(N.raw), name: "mac", tier: "native" }, recovery_key: { alg: "ed25519", key: b64(rec.raw) } }, N), ctx)).state;
  const mkHost = async () => {
    const host = newId(), H = key(), encKey = x25519Generate();
    const fp = await hostFingerprint(host, H.raw, encKey.raw);
    const bytes = seal("sb.host-cert.v1", sN, { fleet, aud: AUD, chain_seq: 0, host, sign_key: b64(H.raw), enc_key: b64(encKey.raw), fingerprint: b64(fp), name: "box", at_ms: 1 }, N);
    return { host, H, cert: await verifyHostCert(bytes, { aud: AUD, fleet, chain }), signer: { kind: "host", id: host, alg: "ed25519", key: H.key } };
  };
  return { fleet, chain, mkHost };
}

const bodyOf = (F, a, b, extra = {}) => {
  const now = Date.now();
  return { fleet: F.fleet, aud: AUD, from_host: a.host, from_agent: newId(), to_host: b.host, to_agent: newId(), id: newId(), at_ms: now, not_after_ms: now + 600_000,
    channel: b64(new Uint8Array(32).fill(3)), chain_seq: F.chain.seq, head_hash: F.chain.hashes[F.chain.seq], grant_gen: 1, grant_digest: b64(new Uint8Array(32).fill(9)), text: "the lattice run finished", ...extra };
};

test("signHostMessage seals what verifyHostMessage opens: the same body, signed by the sending host's certified key", async () => {
  const F = await fleetOf();
  const a = await F.mkHost(), b = await F.mkHost();
  const body = bodyOf(F, a, b);
  const bytes = await signHostMessage(body, a.signer, a.H);
  const { body: got, hash } = await verifyHostMessage(bytes, { aud: AUD, fleet: F.fleet, cert: a.cert, hostRevoked: () => false });
  assert.deepEqual(got, body);
  assert.equal(typeof hash, "string");
  // (a full 32 KiB text and a life of exactly MESSAGE_LIFE_MS are both within bounds)
  const edge = bodyOf(F, a, b, { text: "x".repeat(MESSAGE_TEXT_MAX), not_after_ms: Date.now() + MESSAGE_LIFE_MS });
  edge.not_after_ms = edge.at_ms + MESSAGE_LIFE_MS;
  await verifyHostMessage(await signHostMessage(edge, a.signer, a.H), { aud: AUD, fleet: F.fleet, cert: a.cert, hostRevoked: () => false });
});

test("signHostMessage with another key than the certified one: the receiver refuses it (bad_signature), as it would any forgery", async () => {
  const F = await fleetOf();
  const a = await F.mkHost(), b = await F.mkHost();
  const other = key();
  const bytes = await signHostMessage(bodyOf(F, a, b), { ...a.signer, key: other.key }, other);
  await assert.rejects(verifyHostMessage(bytes, { aud: AUD, fleet: F.fleet, cert: a.cert, hostRevoked: () => false }), (e) => e.code === "bad_signature");
});

test("signHostMessage refuses a body a receiver must refuse for its form: another signer, the same host, an over-long or empty life, text over 32 KiB, a schema miss", async () => {
  const F = await fleetOf();
  const a = await F.mkHost(), b = await F.mkHost();
  const refused = async (body, signer, code, why) => assert.rejects(signHostMessage(body, signer, a.H), (e) => e.code === code, why);
  await refused(bodyOf(F, a, b), b.signer, "bad_form", "signed by a host that isn't from_host");
  await refused(bodyOf(F, a, b), { ...a.signer, kind: "device" }, "bad_form", "a device signer");
  await refused(bodyOf(F, a, b), null, "bad_form", "no signer");
  await refused(bodyOf(F, a, a), a.signer, "bad_form", "to the same host");
  const long = bodyOf(F, a, b); long.not_after_ms = long.at_ms + MESSAGE_LIFE_MS + 1;
  await refused(long, a.signer, "bad_form", "a life over an hour");
  const none = bodyOf(F, a, b); none.not_after_ms = none.at_ms;
  await refused(none, a.signer, "bad_form", "no life at all");
  await refused(bodyOf(F, a, b, { text: "é".repeat(MESSAGE_TEXT_MAX / 2 + 1) }), a.signer, "limit", "text over 32 KiB of UTF-8");
  const { text: _t, ...noText } = bodyOf(F, a, b);
  await refused(noText, a.signer, "bad_form", "the schema: no text");
  await refused(bodyOf(F, a, b, { extra: 1 }), a.signer, "bad_form", "the schema: an unknown field");
});
