// The node:crypto adapter for noise-core.mjs (channel-8a API §4): SHA-256, HMAC, ChaCha20-Poly1305 and AES-256-GCM, and
// X25519 keys held as node:crypto KeyObjects. Used on a host and in the app's net sidecar.

import { createCipheriv, createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync } from "node:crypto";
import { cat, nonceOf } from "./noise-core.mjs";

const TAG = 16;
const sha256 = (...parts) => { const h = createHash("sha256"); for (const p of parts) h.update(p); return new Uint8Array(h.digest()); };
const hmac = (key, ...parts) => { const h = createHmac("sha256", key); for (const p of parts) h.update(p); return new Uint8Array(h.digest()); };

const CIPHER = Object.freeze({ chachapoly: "chacha20-poly1305", aesgcm: "aes-256-gcm" });
// (Bun's node:crypto has no ChaCha20-Poly1305: there the suite runs on @noble/ciphers, the same pinned code browsers
//  use; loaded only when the runtime lacks the cipher, so a Node install doesn't need it)
const hasChacha = (() => { try { createCipheriv("chacha20-poly1305", new Uint8Array(32), new Uint8Array(12), { authTagLength: TAG }); return true; } catch { return false; } })();
const nobleChacha = hasChacha ? null : (await import("@noble/ciphers/chacha.js")).chacha20poly1305;
function aead(suite, encrypt, k, n, ad, data) {
  const nonce = nonceOf(suite, n);
  if (suite === "chachapoly" && nobleChacha) {
    if (!encrypt && data.length < TAG) return null;
    try { const c = nobleChacha(k, nonce, ad); return encrypt ? c.encrypt(data) : c.decrypt(data); } catch { return null; }
  }
  if (encrypt) {
    const e = createCipheriv(CIPHER[suite], k, nonce, { authTagLength: TAG });
    e.setAAD(ad);
    return cat(e.update(data), e.final(), e.getAuthTag());
  }
  if (data.length < TAG) return null;
  try {
    const d = createDecipheriv(CIPHER[suite], k, nonce, { authTagLength: TAG });
    d.setAAD(ad);
    d.setAuthTag(data.subarray(data.length - TAG));
    return cat(d.update(data.subarray(0, data.length - TAG)), d.final());
  } catch { return null; }
}

// ---- X25519 keys: { raw (32 bytes), dh(peerRaw) -> 32 bytes or null }

const PKCS8_X = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20]);
const xPublic = (raw) => createPublicKey({ key: { kty: "OKP", crv: "X25519", x: Buffer.from(raw).toString("base64url") }, format: "jwk" });

/** An X25519 key from a node:crypto private KeyObject (the net sidecar's session key, the host's stored key). */
export function x25519Key(privateKey) {
  if (privateKey?.asymmetricKeyType !== "x25519" || privateKey.type !== "private") throw new Error("an X25519 private KeyObject");
  const raw = new Uint8Array(Buffer.from(createPublicKey(privateKey).export({ format: "jwk" }).x, "base64url"));
  return Object.freeze({
    raw,
    dh(peer) {
      try { return new Uint8Array(diffieHellman({ privateKey, publicKey: xPublic(peer) })); } catch { return null; }
    },
  });
}

/** An X25519 key from its 32 private bytes (the fixtures and the Noise vectors). */
export function x25519KeyFromPrivate(sk) {
  const der = cat(PKCS8_X, sk);
  try { return x25519Key(createPrivateKey({ key: Buffer.from(der), format: "der", type: "pkcs8" })); } finally { der.fill(0); }
}

export const x25519Generate = () => x25519Key(generateKeyPairSync("x25519").privateKey);

export const nodeCrypto = Object.freeze({ sha256, hmac, aead, generate: x25519Generate });
