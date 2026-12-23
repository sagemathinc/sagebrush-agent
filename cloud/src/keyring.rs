//! Step 4 (docs/keyring-plan.md): a volume's key as the site stores it, sealed for an epoch of the account's key chain. The
//! format and the refusals are those of the web client (sagebrush: web/workspace/e2e/volume-key.mjs and volume-wrap.ts,
//! host/src/protocol.ts), pinned by vectors/volume-key.json, a copy of the file that the page and the host pin too. In one
//! thing this is stricter: a row that isn't in the known format refuses the whole answer, also when it is another epoch's,
//! which the page passes over. Not wired into the CLI yet (needs the sign-in).
#![allow(dead_code)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::{general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{Digest, Sha256};

pub const EPOCH_WRAP: &str = "sagebrush.e2e.epoch.wrap.v1";
pub const VOLUME_KEY_COMMIT: &str = "sagebrush.e2e.volume.key-commit.v1";
/// The one key generation there is: a second one needs a signed chain entry that names it, which doesn't exist yet.
pub const GENERATION: u32 = 1;
/// The wrap's format, AES-256-GCM: the first byte of the sealed key, and a column of its row.
pub const ALG: u8 = 1;
/// The format byte, the nonce, the 64-byte key and the tag.
pub const SEALED_LEN: usize = 1 + 12 + 64 + 16;

fn field(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

/// K_wrap[e] = HKDF-SHA256(S[e], no salt, EPOCH_WRAP || field(account) || u64(e)), 32 bytes.
pub fn epoch_wrap_key(secret: &[u8; 32], account: &str, epoch: u64) -> [u8; 32] {
    let mut info = EPOCH_WRAP.as_bytes().to_vec();
    info.extend(field(account.as_bytes()));
    info.extend(epoch.to_be_bytes());
    let mut out = [0u8; 32];
    hkdf::Hkdf::<Sha256>::new(None, secret).expand(&info, &mut out).expect("32 bytes is a valid HKDF length");
    out
}

/// Why a volume's key wasn't opened. None of them ever means "this volume is empty".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Why {
    /// an account, volume id or epoch that isn't one
    BadInput,
    /// a row of another key generation: no signed record names one
    OtherGeneration,
    /// two different keys in one answer, or another than this device saw first
    OtherCommitment,
    /// the volume isn't sealed for this epoch
    NoRowForEpoch,
    /// not for the current epoch, and this device never opened the volume: whoever was removed when the older epoch ended
    /// still has its keys, and with the server could have put a key of their own there
    OlderEpochUnseen,
    UnknownFormat,
    WontOpen,
    /// it opens, but isn't the key that its commitment names
    WrongKey,
}

/// A row as the server gives it.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Row {
    pub key_gen: u64,
    pub recipient_kind: String,
    pub recipient_id: String,
    pub alg: u64,
    pub commitment: String,
    pub sealed: String,
}

/// 26 lowercase base32 characters.
pub fn volume_id(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

/// What a wrap is bound to: each part as a 2-byte length and its bytes, in this order. None for an account, a volume or an
/// epoch that the site takes none of.
pub fn aad(account: &str, vid: &str, epoch: u64) -> Option<Vec<u8>> {
    // (the site's limits: an account of 1 to 256 UTF-16 units without control characters, an epoch of at most 15 digits)
    let account_ok = !account.is_empty() && account.encode_utf16().count() <= 256 && !account.bytes().any(|b| b < 0x20 || b == 0x7f);
    if !account_ok || !volume_id(vid) || epoch > 999_999_999_999_999 {
        return None;
    }
    let (one, generation, epoch) = (1u32.to_be_bytes(), GENERATION.to_be_bytes(), epoch.to_string());
    let parts: [&[u8]; 10] = [b"sagebrush.wrap", &[ALG], b"volume-key", &one, account.as_bytes(), b"volume", vid.as_bytes(), &generation, b"account-epoch", epoch.as_bytes()];
    let mut out = vec![];
    for p in parts {
        out.extend((p.len() as u16).to_be_bytes());
        out.extend(p);
    }
    Some(out)
}

/// The key's commitment, the same in every row of it: base64url of SHA-256(VOLUME_KEY_COMMIT || field(account) || field(vid) ||
/// field(the generation, as decimal text) || MK).
pub fn commitment(account: &str, vid: &str, mk: &[u8; 64]) -> String {
    let mut h = Sha256::new();
    h.update(VOLUME_KEY_COMMIT);
    for s in [account, vid, &GENERATION.to_string()] {
        h.update(field(s.as_bytes()));
    }
    h.update(mk);
    URL_SAFE_NO_PAD.encode(h.finalize())
}

/// sealed = ALG || nonce(12) || AES-256-GCM(K_wrap[e], nonce, MK, aad); MK = encrypt(32) || mac.k(16) || mac.r(16). Only for the
/// tests: the CLI stores no volume key.
#[cfg(test)]
fn seal(kwrap: &[u8; 32], nonce: &[u8; 12], mk: &[u8; 64], aad: &[u8]) -> Vec<u8> {
    let c = Aes256Gcm::new_from_slice(kwrap).unwrap();
    let ct = c.encrypt(Nonce::from_slice(nonce), Payload { msg: mk, aad }).expect("AES-GCM encrypt");
    [&[ALG], nonce.as_slice(), &ct].concat()
}

fn known_format(sealed: &[u8]) -> bool {
    sealed.len() == SEALED_LEN && sealed[0] == ALG
}

/// The MK, or None if the wrap isn't in the one format, or doesn't open for exactly this account, volume and epoch.
pub fn unseal(kwrap: &[u8; 32], sealed: &[u8], aad: &[u8]) -> Option<[u8; 64]> {
    if !known_format(sealed) {
        return None;
    }
    let c = Aes256Gcm::new_from_slice(kwrap).ok()?;
    let mk = c.decrypt(Nonce::from_slice(&sealed[1..13]), Payload { msg: &sealed[13..], aad }).ok()?;
    mk.try_into().ok()
}

/// An epoch's place in the account's verified key chain, and its K_wrap.
pub struct Epoch<'a> {
    pub account: &'a str,
    pub n: u64,
    /// the chain's current epoch, `n` or a later one
    pub current: u64,
    pub kwrap: &'a [u8; 32],
}

/// The volume's key, from all the rows that the server gives for it. `first`: the commitment that this device saw first for
/// the volume, if any. The caller keeps the returned key's [`commitment`] when there was none.
pub fn open_volume_key(e: &Epoch, vid: &str, rows: &[Row], first: Option<&str>) -> Result<[u8; 64], Why> {
    let aad = aad(e.account, vid, e.n).filter(|_| e.n <= e.current).ok_or(Why::BadInput)?;
    let sealed = |r: &Row| {
        let b = URL_SAFE_NO_PAD.decode(&r.sealed).map_err(|_| Why::UnknownFormat)?;
        if r.alg == u64::from(ALG) && known_format(&b) { Ok(b) } else { Err(Why::UnknownFormat) }
    };
    // (every row first, not only the one that will be opened: an answer that holds one to refuse is refused. The format of a
    //  row for another kind of recipient isn't this device's to judge)
    for r in rows {
        if r.key_gen != u64::from(GENERATION) {
            return Err(Why::OtherGeneration);
        }
        if r.commitment != rows[0].commitment || first.is_some_and(|f| f != r.commitment) {
            return Err(Why::OtherCommitment);
        }
        if r.recipient_kind == "account-epoch" {
            sealed(r)?;
        }
    }
    if e.n < e.current && first.is_none() {
        return Err(Why::OlderEpochUnseen);
    }
    let id = e.n.to_string();
    let row = rows.iter().find(|r| r.recipient_kind == "account-epoch" && r.recipient_id == id).ok_or(Why::NoRowForEpoch)?;
    let mk = unseal(e.kwrap, &sealed(row)?, &aad).ok_or(Why::WontOpen)?;
    if commitment(e.account, vid, &mk) != row.commitment {
        return Err(Why::WrongKey);
    }
    Ok(mk)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }
    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../vectors/volume-key.json")).unwrap()
    }
    fn t<'a>(c: &'a serde_json::Value, k: &str) -> &'a str {
        c[k].as_str().unwrap()
    }
    fn row(c: &serde_json::Value) -> Row {
        Row { key_gen: 1, recipient_kind: "account-epoch".into(), recipient_id: c["epoch"].to_string(), alg: 1, commitment: t(c, "commitment").into(),
            sealed: URL_SAFE_NO_PAD.encode(hex::decode(t(c, "sealed")).unwrap()) }
    }

    #[test]
    fn vectors_match_the_web_reference() {
        let v = vectors();
        assert_eq!((&v["version"], t(&v, "epochWrapLabel"), t(&v, "commitLabel")), (&serde_json::json!(1), EPOCH_WRAP, VOLUME_KEY_COMMIT));
        for c in v["cases"].as_array().unwrap() {
            let (account, vid, epoch) = (t(c, "account"), t(c, "vid"), c["epoch"].as_u64().unwrap());
            let kw = epoch_wrap_key(&h(t(c, "epochSecret")), account, epoch);
            assert_eq!(hex::encode(kw), t(c, "kWrap"));
            let a = aad(account, vid, epoch).unwrap();
            assert_eq!(hex::encode(&a), t(c, "aad"));
            let mk: [u8; 64] = h(t(c, "mk"));
            assert_eq!(hex::encode(seal(&kw, &h(t(c, "nonce")), &mk, &a)), t(c, "sealed"));
            assert_eq!(commitment(account, vid, &mk), t(c, "commitment"));
            let e = Epoch { account, n: epoch, current: epoch, kwrap: &kw };
            assert_eq!(open_volume_key(&e, vid, &[row(c)], None), Ok(mk));
            assert_eq!(open_volume_key(&e, vid, &[row(c)], Some(t(c, "commitment"))), Ok(mk));
        }
        let c = &v["cases"][0];
        let (kw, a) = (h(t(c, "kWrap")), hex::decode(t(c, "aad")).unwrap());
        let negatives = v["negatives"].as_array().unwrap();
        assert_eq!(negatives.len(), 11);
        for n in negatives {
            assert_eq!(unseal(&kw, &hex::decode(t(n, "sealed")).unwrap(), &a), None, "{}", n["note"]);
        }
    }

    #[test]
    fn a_volume_key_is_refused_as_the_page_refuses_it() {
        let v = vectors();
        let (c0, c7) = (&v["cases"][0], &v["cases"][1]); // (one volume's key, sealed for epoch 0 and for epoch 7)
        let (account, vid) = (t(c0, "account"), t(c0, "vid"));
        let (k0, k7) = (h(t(c0, "kWrap")), h(t(c7, "kWrap")));
        let (r0, r7, mk) = (row(c0), row(c7), h::<64>(t(c0, "mk")));
        let at = |n, current, kwrap| Epoch { account, n, current, kwrap };
        let seen = Some(t(c0, "commitment"));
        let edit = |f: &dyn Fn(&mut Row)| { let mut r = r7.clone(); f(&mut r); r };
        let other = commitment(account, vid, &[9; 64]);
        let resealed = |mk: &[u8; 64]| edit(&|r| r.sealed = URL_SAFE_NO_PAD.encode(seal(&k7, &[5; 12], mk, &aad(account, vid, 7).unwrap())));
        let both = [r0.clone(), r7.clone()];
        for (what, e, vid, rows, first, want) in [
            ("both rows, the current one opens", at(7, 7, &k7), vid, &both[..], None, Ok(mk)),
            ("the older epoch, by a device that opened the volume before", at(0, 7, &k0), vid, &both[..1], seen, Ok(mk)),
            ("the older epoch, by one that never did", at(0, 7, &k0), vid, &both[..1], None, Err(Why::OlderEpochUnseen)),
            ("no row for the current epoch", at(7, 7, &k7), vid, &both[..1], None, Err(Why::NoRowForEpoch)),
            ("no rows", at(7, 7, &k7), vid, &[], None, Err(Why::NoRowForEpoch)),
            ("an epoch after the current one", at(7, 6, &k7), vid, &both[..], None, Err(Why::BadInput)),
            ("not a volume id", at(7, 7, &k7), "vol_0123", &both[..], None, Err(Why::BadInput)),
            ("another volume's rows", at(7, 7, &k7), "aaaaaaaaaaaaaaaaaaaaaaaaaa", &both[..], None, Err(Why::WontOpen)),
            ("another epoch's key", at(7, 7, &k0), vid, &both[..], None, Err(Why::WontOpen)),
            ("another key than the one seen first", at(7, 7, &k7), vid, &both[..], Some(other.as_str()), Err(Why::OtherCommitment)),
            ("a second key generation, in the other row", at(7, 7, &k7), vid, &[r7.clone(), Row { key_gen: 2, ..r0.clone() }], None, Err(Why::OtherGeneration)),
            ("a generation that only ends in ours", at(7, 7, &k7), vid, &[edit(&|r| r.key_gen = 257)], None, Err(Why::OtherGeneration)),
            ("two keys in one answer", at(7, 7, &k7), vid, &[r7.clone(), Row { commitment: other.clone(), ..r0.clone() }], None, Err(Why::OtherCommitment)),
            ("a commitment that isn't the key's", at(7, 7, &k7), vid, &[edit(&|r| r.commitment = other.clone())], None, Err(Why::WrongKey)),
            ("another key under the first one's commitment", at(7, 7, &k7), vid, &[resealed(&[9; 64])], seen, Err(Why::WrongKey)),
            ("the same key, sealed again", at(7, 7, &k7), vid, &[resealed(&mk)], seen, Ok(mk)),
            ("another format's number", at(7, 7, &k7), vid, &[edit(&|r| r.alg = 2)], None, Err(Why::UnknownFormat)),
            ("a format's number that only ends in ours", at(7, 7, &k7), vid, &[edit(&|r| r.alg = 257)], None, Err(Why::UnknownFormat)),
            ("a padded text", at(7, 7, &k7), vid, &[edit(&|r| r.sealed.push('='))], None, Err(Why::UnknownFormat)),
            ("a wrap cut short, in the other row", at(7, 7, &k7), vid, &[r7.clone(), Row { sealed: r0.sealed[..100].into(), ..r0.clone() }], None, Err(Why::UnknownFormat)),
            ("a row for another kind of recipient isn't opened", at(7, 7, &k7), vid, &[edit(&|r| r.recipient_kind = "vm".into())], None, Err(Why::NoRowForEpoch)),
            ("nor is its format judged", at(7, 7, &k7), vid, &[r7.clone(), edit(&|r| { r.recipient_kind = "vm".into(); r.alg = 9; r.sealed = "?".into() })], None, Ok(mk)),
        ] {
            assert_eq!(open_volume_key(&e, vid, rows, first), want, "{what}");
        }
        for bad in ["", "a\nb", "a\u{7f}", &"a".repeat(257)] {
            assert_eq!(aad(bad, vid, 0), None, "{bad:?}");
        }
        assert!(aad(&"é".repeat(256), vid, 999_999_999_999_999).is_some() && aad(account, vid, 1_000_000_000_000_000).is_none());
        assert!(aad(account, &vid.to_uppercase(), 0).is_none() && aad(account, &vid[1..], 0).is_none());
    }

    // (chain-replay.json: the part this crate implements so far, K_wrap per epoch; the replay itself is checked here once
    // its Rust port lands)
    #[test]
    fn chain_vectors_epoch_keys() {
        let v: serde_json::Value = serde_json::from_str(include_str!("../vectors/chain-replay.json")).unwrap();
        assert_eq!(v["version"], 1);
        let epochs = v["epochs"].as_array().unwrap();
        assert_eq!(epochs.len(), 4);
        for e in epochs {
            assert_eq!(hex::encode(epoch_wrap_key(&h(t(e, "secret")), t(&v, "account"), e["n"].as_u64().unwrap())), t(e, "kWrap"));
        }
    }
}
