//! Step 4 (docs/keyring-plan.md): the volume-key wrap, byte-compatible with the web client's E2E crypto
//! (web/workspace/e2e/keys.ts, doc-cek.ts). Pinned by vectors/volume-key-wrap.json, generated from the TS reference
//! and checked there against Node's HKDF/AES-GCM. Not wired into the CLI yet (needs the server routes and enrollment).
#![allow(dead_code)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

pub const VOLUME_KEY_WRAP: &str = "sagebrush.e2e.volume.key-wrap.v1";
pub const EPOCH_WRAP: &str = "sagebrush.e2e.epoch.wrap.v1";
pub const WRAPPED_LEN: usize = 12 + 64 + 16;

fn field(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

/// K_wrap[e] = HKDF-SHA256(S[e], no salt, LABELS.epochWrap || field(account) || u64(e)), 32 bytes.
pub fn epoch_wrap_key(secret: &[u8; 32], account: &str, epoch: u64) -> [u8; 32] {
    let mut info = EPOCH_WRAP.as_bytes().to_vec();
    info.extend(field(account.as_bytes())); // (the TS name() also refuses a bad account; aad() checks it first)
    info.extend(epoch.to_be_bytes());
    let mut out = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, secret).expand(&info, &mut out).expect("32 bytes is a valid HKDF length");
    out
}

/// The web client's `name()` (e2e/bytes.ts): a non-empty string of at most 256 UTF-8 bytes with no NUL, as a field.
/// (Rust strings are always well-formed UTF-8, so the TS check for lone surrogates has nothing to refuse here.)
pub fn name(s: &str) -> Option<Vec<u8>> {
    (!s.is_empty() && !s.contains('\0') && s.len() <= 256).then(|| field(s.as_bytes()))
}

/// aad = LABELS.volumeKeyWrap || field(account) || field(volume) || field(keyId) || u64(epoch); None if a name is
/// refused.
pub fn aad(account: &str, volume: &str, key_id: &str, epoch: u64) -> Option<Vec<u8>> {
    let mut a = VOLUME_KEY_WRAP.as_bytes().to_vec();
    for s in [account, volume, key_id] {
        a.extend(name(s)?);
    }
    a.extend(epoch.to_be_bytes());
    Some(a)
}

/// wrapped = nonce(12) || AES-256-GCM(K_wrap[e], nonce, MK, aad); MK = encrypt(32) || mac.k(16) || mac.r(16).
pub fn wrap(kwrap: &[u8; 32], nonce: &[u8; 12], mk: &[u8; 64], aad: &[u8]) -> Vec<u8> {
    let c = Aes256Gcm::new_from_slice(kwrap).unwrap();
    let ct = c.encrypt(Nonce::from_slice(nonce), Payload { msg: mk, aad }).expect("AES-GCM encrypt");
    [nonce.as_slice(), &ct].concat()
}

/// The MK, or None if the wrap doesn't open for exactly this (account, volume, keyId, epoch).
pub fn unwrap(kwrap: &[u8; 32], wrapped: &[u8], aad: &[u8]) -> Option<[u8; 64]> {
    if wrapped.len() != WRAPPED_LEN {
        return None;
    }
    let c = Aes256Gcm::new_from_slice(kwrap).ok()?;
    let mk = c.decrypt(Nonce::from_slice(&wrapped[..12]), Payload { msg: &wrapped[12..], aad }).ok()?;
    mk.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    #[test]
    fn vectors_match_the_web_reference() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../vectors/volume-key-wrap.json")).unwrap();
        assert_eq!(v["version"], 1);
        assert_eq!(v["label"], VOLUME_KEY_WRAP);
        assert_eq!(v["epochWrapLabel"], EPOCH_WRAP);
        for c in v["cases"].as_array().unwrap() {
            let s = |k: &str| c[k].as_str().unwrap().to_string();
            let epoch = c["epoch"].as_u64().unwrap();
            let kw = epoch_wrap_key(&h(&s("epochSecret")), &s("account"), epoch);
            assert_eq!(hex::encode(kw), s("kWrap"));
            let a = aad(&s("account"), &s("volume"), &s("keyId"), epoch).expect("names accepted");
            assert_eq!(hex::encode(&a), s("aad"));
            let mk: [u8; 64] = h(&s("mk"));
            assert_eq!(hex::encode(&mk[..32]), s("mkEncrypt"));
            let w = wrap(&kw, &h(&s("nonce")), &mk, &a);
            assert_eq!(hex::encode(&w), s("wrapped"));
            assert_eq!(unwrap(&kw, &w, &a), Some(mk));
        }
        for n in v["negatives"].as_array().unwrap() {
            let kw: [u8; 32] = h(n["kWrap"].as_str().unwrap());
            let w = hex::decode(n["wrapped"].as_str().unwrap()).unwrap();
            let a = hex::decode(n["aad"].as_str().unwrap()).unwrap();
            if let Some(f) = n.get("kWrapFrom") {
                let s: [u8; 32] = h(f["epochSecret"].as_str().unwrap());
                assert_eq!(epoch_wrap_key(&s, f["account"].as_str().unwrap(), f["epoch"].as_u64().unwrap()), kw, "{}", n["note"]);
            }
            assert_eq!(n["expect"], "fail");
            assert_eq!(unwrap(&kw, &w, &a), None, "{}", n["note"]);
        }
        for r in v["nameRefusals"].as_array().unwrap() {
            let (acct, vol, kid) = (r["account"].as_str().unwrap_or("acct"), r["volume"].as_str().unwrap_or("vol"), r["keyId"].as_str().unwrap_or("k"));
            assert_eq!(aad(acct, vol, kid, 0), None, "{}", r["note"]);
        }
        assert!(name(&"a".repeat(256)).is_some() && name(&"a".repeat(257)).is_none());
    }

    // (chain-replay.json: the parts this crate implements so far, K_wrap per epoch and the volume-key wrap under the
    // chain's last epoch; the replay itself is checked here once its Rust port lands)
    #[test]
    fn chain_vectors_epoch_keys() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../vectors/chain-replay.json")).unwrap();
        assert_eq!(v["version"], 1);
        let account = v["account"].as_str().unwrap();
        let mut keys = Vec::new();
        for e in v["epochs"].as_array().unwrap() {
            let kw = epoch_wrap_key(&h(e["secret"].as_str().unwrap()), account, e["n"].as_u64().unwrap());
            assert_eq!(hex::encode(kw), e["kWrap"].as_str().unwrap());
            keys.push(kw);
        }
        let w = &v["volumeKeyWrap"];
        let s = |k: &str| w[k].as_str().unwrap();
        let epoch = w["epoch"].as_u64().unwrap();
        let a = aad(s("account"), s("volume"), s("keyId"), epoch).unwrap();
        assert_eq!(hex::encode(&a), s("aad"));
        let kw = keys[epoch as usize];
        let wrapped = hex::decode(s("wrapped")).unwrap();
        assert_eq!(unwrap(&kw, &wrapped, &a).map(hex::encode).as_deref(), Some(s("mk")));
        for (n, k) in keys.iter().enumerate() {
            if n != epoch as usize { assert_eq!(unwrap(k, &wrapped, &a), None, "epoch {n}'s key"); }
        }
    }
}
