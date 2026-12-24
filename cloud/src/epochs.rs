//! Step 4 (docs/keyring-plan.md): an epoch's secret, from this device's own wrapper, and older ones from the keyrings. The
//! formats and the names of the refusals are those of the web client (sagebrush: web/workspace/e2e/core/wrap.mjs, keyring.mjs
//! and web/workspace/fleet/core/hpke.mjs), pinned by vectors/chain-replay.json. Not wired into the CLI yet (needs the sign-in).
#![allow(dead_code)]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use serde_json::{json, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::chain::{b64, canon, check_kem_key, envelope, exact, is_id, key_id, no, sha256, unb64, unb64n, verify, Ctx, Res, State, WRAP};

/// An epoch's secret, or a key made from it: nothing prints it, and its bytes are overwritten when it is dropped. (Copies that
/// the ciphers' own state holds aren't.)
#[derive(Clone, Default)]
pub struct Secret(Zeroizing<[u8; 32]>);
impl Secret {
    pub fn new(b: [u8; 32]) -> Secret {
        Secret(Zeroizing::new(b))
    }
}
impl std::ops::Deref for Secret {
    type Target = [u8; 32];
    fn deref(&self) -> &[u8; 32] {
        &self.0
    }
}
impl std::ops::DerefMut for Secret {
    fn deref_mut(&mut self) -> &mut [u8; 32] {
        &mut self.0
    }
}

const SALT: &[u8] = b"sagebrush.e2e.v1";

fn derive(secret: &[u8; 32], label: &str, account: &str, n: u64) -> Secret {
    let mut out = Secret::default();
    Hkdf::<Sha256>::new(Some(SALT), secret).expand(format!("{label}\n{account}\n{n}").as_bytes(), &mut *out).expect("32 bytes is a valid HKDF length");
    out
}

/// What the chain's entry says of epoch `n`'s secret: it gives nothing of the secret away.
pub fn epoch_commit(secret: &[u8; 32], account: &str, n: u64) -> String {
    b64(&*derive(secret, "sagebrush.e2e.epoch-commit.v1", account, n))
}

fn open_gcm(key: &[u8; 32], nonce: &[u8], aad: &[u8], ct: &[u8]) -> Option<Secret> {
    let c = Aes256Gcm::new_from_slice(key).ok()?;
    let pt = Zeroizing::new(c.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad }).ok()?);
    let mut out = Secret::default();
    (pt.len() == 32).then(|| out.copy_from_slice(&pt))?;
    Some(out)
}

// ---- keyrings: epoch n's holds the secret of epoch n - 1

/// A keyring as the server gives it.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct Ring {
    pub epoch: u64,
    pub generation: String,
    pub suite: u64,
    /// the entry before the one that started the epoch, and the hash of the keyring before this one ("" for epoch 1's)
    pub prev: String,
    pub prev_ring: String,
    pub bytes: Vec<u8>,
}

/// The most keyrings that one walk opens.
const WALK_MAX: u64 = 4096;
/// The nonce, the secret and the tag.
const RING_LEN: usize = 12 + 32 + 16;

/// Open one, whose bytes have the hash `expect`, with its epoch's secret: the secret of the epoch before.
fn open_ring(secret: &[u8; 32], account: &str, r: &Ring, expect: &str) -> Res<Secret> {
    let bad = "a bad keyring row";
    let before_ok = if r.epoch == 1 { r.prev_ring.is_empty() } else { unb64n::<32>(&r.prev_ring.as_str().into()).is_ok() };
    if r.epoch < 1 || r.suite != 1 || r.generation.is_empty() || !before_ok {
        return no("bad_keyring", bad);
    }
    if r.bytes.len() != RING_LEN || b64(&sha256(&r.bytes)) != expect {
        return no("bad_keyring", "not this epoch's keyring");
    }
    let meta = json!({ "v": 2, "account": account, "generation": r.generation, "epoch": r.epoch, "suite": r.suite, "prev": r.prev, "prev_ring": r.prev_ring });
    let aad = format!("sagebrush.keyring.v1\n{}", canon(&meta).or(no("bad_keyring", bad))?);
    let key = derive(secret, "sagebrush.keyring.v1", account, r.epoch);
    open_gcm(&key, &r.bytes[..12], aad.as_bytes(), &r.bytes[12..]).map_or(no("bad_keyring", "not this epoch's keyring"), Ok)
}

/// The secret of epoch `to`, from the current epoch's: one keyring after another, from the one that the chain names. `ring(n)`:
/// epoch n's, from the server; what it gives is checked before it is used, and the next one's hash is taken only from it.
/// `secret` must be the current epoch's: a wrapper can hold an older one (`Opened::epoch`), which a removed device has too.
pub fn walk_back(state: &State, secret: &[u8; 32], to: u64, mut ring: impl FnMut(u64) -> Option<Ring>) -> Res<Secret> {
    let now = state.epoch();
    if to > now.n {
        return no("bad_form", "a bad walk");
    }
    if epoch_commit(secret, state.account(), now.n) != now.commit {
        return no("bad_epoch", "not the current epoch's secret");
    }
    if now.n - to > WALK_MAX {
        return no("limit", "the walk is past its budget");
    }
    let mut cur = Secret::new(*secret);
    let mut want = now.keyring.clone().unwrap_or_default();
    for n in (to + 1..=now.n).rev() {
        let Some(r) = ring(n).filter(|r| r.epoch == n) else { return no("bad_keyring", "not this epoch's keyring") };
        cur = open_ring(&cur, state.account(), &r, &want)?;
        if state.epoch_n(n - 1).is_some_and(|e| e.commit != epoch_commit(&cur, state.account(), n - 1)) {
            return no("bad_keyring", "a secret that isn't its epoch's");
        }
        want = r.prev_ring;
    }
    Ok(cur)
}

// ---- HPKE (RFC 9180), base mode, one message: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM

const KEM_ID: &[u8] = b"KEM\0\x20";
const HPKE_ID: &[u8] = b"HPKE\0\x20\0\x01\0\x02";

fn extract(suite: &[u8], salt: &[u8], label: &str, ikm: &[u8]) -> Secret {
    let input = Zeroizing::new([b"HPKE-v1", suite, label.as_bytes(), ikm].concat());
    Secret::new(Hkdf::<Sha256>::extract(Some(salt), &input).0.into())
}
fn expand(suite: &[u8], prk: &[u8; 32], label: &str, info: &[u8], out: &mut [u8]) {
    let len = (out.len() as u16).to_be_bytes();
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("32 bytes is a valid key");
    hk.expand(&[&len, b"HPKE-v1".as_slice(), suite, label.as_bytes(), info].concat(), out).expect("a valid HKDF length");
}

/// This device's X25519 key.
pub struct KemKey(x25519_dalek::StaticSecret);
impl KemKey {
    pub fn new(secret: &[u8; 32]) -> KemKey {
        KemKey((*secret).into())
    }
    pub fn public(&self) -> [u8; 32] {
        x25519_dalek::PublicKey::from(&self.0).to_bytes()
    }
    /// The shared secret of a message to this key, from which its keys come: (the secret, their context). None: `enc` gives none.
    fn shared(&self, enc: &[u8; 32], info: &[u8]) -> Option<(Secret, Vec<u8>)> {
        let dh = self.0.diffie_hellman(&(*enc).into());
        if !dh.was_contributory() {
            return None;
        }
        let mut shared = Secret::default();
        expand(KEM_ID, &extract(KEM_ID, b"", "eae_prk", dh.as_bytes()), "shared_secret", &[*enc, self.public()].concat(), &mut *shared);
        let context = [&[0u8][..], &*extract(HPKE_ID, b"", "psk_id_hash", b""), &*extract(HPKE_ID, b"", "info_hash", info)].concat();
        Some((extract(HPKE_ID, &*shared, "secret", b""), context))
    }
    /// Open a message to this key; None if it doesn't open, or isn't 32 bytes.
    fn open(&self, enc: &[u8; 32], info: &[u8], aad: &[u8], ct: &[u8]) -> Option<Secret> {
        let (secret, context) = self.shared(enc, info)?;
        let (mut key, mut nonce) = (Secret::default(), [0u8; 12]);
        expand(HPKE_ID, &secret, "key", &context, &mut *key);
        expand(HPKE_ID, &secret, "base_nonce", &context, &mut nonce);
        open_gcm(&key, &nonce, aad, ct)
    }
    /// The secret that a message to this key gives both sides for `purpose`.
    pub fn export(&self, enc: &[u8; 32], info: &[u8], purpose: &[u8]) -> Option<Secret> {
        let (secret, context) = self.shared(enc, info)?;
        let (mut exporter, mut out) = (Secret::default(), Secret::default());
        expand(HPKE_ID, &secret, "exp", &context, &mut *exporter);
        expand(HPKE_ID, &exporter, "sec", purpose, &mut *out);
        Some(out)
    }
}

// ---- wrappers: an epoch's secret, sealed by one of the account's devices to another's key

pub struct Opened {
    /// the wrapper's id: whoever installs the secret records it first, and takes no wrapper twice
    pub id: String,
    /// which epoch's it is: the one at the wrapper's position on the chain, which can be older than the chain's current one
    pub epoch: u64,
    pub secret: Secret,
}

/// Open the wrapper that the server gave this device (`me`, with `key`), against the verified chain `state`: a current device
/// signed it, for this device's key, and the secret in it is the one that the chain names for its epoch.
pub fn open_wrapper(state: &State, ctx: Ctx, bytes: &[u8], me: &str, key: &KemKey, seen: impl FnOnce(&str) -> bool) -> Res<Opened> {
    let p = envelope(bytes, ctx, WRAP)?;
    let bad = "a bad wrapper";
    let mut body = Value::Object(p.body);
    let b = exact(&body, &["aud", "account", "generation", "id", "purpose", "epoch", "chain_seq", "sender", "recipient", "enc", "ct"], bad)?;
    let to = exact(&b["recipient"], &["kind", "id", "kem"], bad)?;
    let from = exact(&b["sender"], &["id", "key"], bad)?;
    let Some(id) = b["id"].as_str().filter(|s| is_id(s)).map(String::from) else { return no("bad_form", bad) };
    if b["generation"] != state.generation() {
        return no("bad_form", "a wrapper of another generation");
    }
    // (its sender: a device of the account now, and already one at the position it names)
    let sender = state.device(&p.signer.id).filter(|d| d.sign_key == p.signer.key);
    let (Some(d), Some(at)) = (sender, b["chain_seq"].as_u64()) else { return no("device_unknown", "not a current device") };
    if at < d.added || at > state.seq() {
        return no("device_unknown", "not a current device");
    }
    if !verify(&d.sign, &p.signed, &p.sig) {
        return no("bad_signature", "the signature");
    }
    if from["id"] != p.signer.id.as_str() || from["key"] != p.signer.key.as_str() {
        return no("bad_form", "the context names another sender");
    }
    // (who it is for: this device, by its key in the chain. The web client looks the recipient up first, so another device's
    // wrapper is refused under the same name here as there.)
    let kem_key = match to["kind"].as_str() {
        Some("recovery") if b["purpose"] == "recovery" && to["id"] == state.account() => &state.recovery().kem_key,
        Some("device") if b["purpose"] == "epoch" => match state.device(to["id"].as_str().unwrap_or_default()) {
            Some(d) => &d.kem_key,
            None => return no("device_unknown", "not a current device"),
        },
        _ => return no("bad_form", bad),
    };
    if to["kem"] != kem_key.as_str() {
        return no("bad_form", "not the recipient's current key");
    }
    let Some(e) = state.epoch_at(at).filter(|e| b["epoch"].as_u64() == Some(e.n)) else { return no("bad_epoch", "not the epoch current at that position") };
    let (enc, ct) = (unb64n::<32>(&b["enc"])?, unb64(&b["ct"])?);
    if to["kind"] != "device" || to["id"] != me || key_id("x25519", &key.public()) != *kem_key {
        return no("bad_form", "not addressed to this key");
    }
    if seen(&id) {
        return no("replayed", "a wrapper already processed");
    }
    // (what it is sealed under says all of the above again: nothing of it can be moved into another envelope)
    if let Some(b) = body.as_object_mut() {
        b.retain(|k, _| k != "enc" && k != "ct");
    }
    let info = format!("sagebrush.e2e.wrap.v1\n{}", canon(&body)?);
    let secret = check_kem_key(enc).ok().and_then(|enc| key.open(&enc, info.as_bytes(), b"sagebrush.e2e.wrap.v1", &ct));
    match secret {
        None => no("bad_wrapper", "the wrapper doesn't open"),
        Some(s) if epoch_commit(&s, state.account(), e.n) != e.commit => no("bad_wrapper", "not this epoch's secret"),
        Some(secret) => Ok(Opened { id, epoch: e.n, secret }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::tests::{ctx, entries, list, text, vectors};
    use crate::chain::{apply, replay, Pin};

    fn bytes(v: &Value) -> [u8; 32] {
        hex::decode(text(v)).unwrap().try_into().unwrap()
    }
    fn chain(v: &Value, all: &Value, through: usize) -> State {
        replay(entries(v)[..=through].iter().copied(), ctx(all), None).unwrap()
    }
    fn ring(v: &Value, n: u64) -> Option<Ring> {
        let k = list(&v["epochs"]).get(n as usize)?.get("keyring")?;
        let mut meta = k["meta"].clone();
        meta["bytes"] = unb64(&k["bytes"]).unwrap().into();
        serde_json::from_value(meta).ok()
    }
    fn code<T>(r: Res<T>) -> Result<(), &'static str> {
        r.map(|_| ()).map_err(|r| r.code)
    }

    #[test]
    fn older_epochs_from_the_keyrings() {
        let all = vectors();
        for (v, last) in [(&all, 5), (&all["second"], 7)] {
            let state = chain(v, &all, last);
            let secret = |n: usize| bytes(&list(&v["epochs"])[n]["secret"]);
            for n in 0..=3 {
                assert_eq!(*walk_back(&state, &secret(3), n as u64, |k| ring(v, k)).unwrap(), secret(n), "epoch {n}");
                assert!(state.epoch_n(n as u64).is_none_or(|e| e.commit == epoch_commit(&secret(n), state.account(), n as u64)));
            }
            let walk = |s: [u8; 32], to, f: &dyn Fn(u64, Ring) -> Option<Ring>| code(walk_back(&state, &s, to, |k| ring(v, k).and_then(|r| f(k, r))));
            assert_eq!(walk(secret(3), 0, &|_, r| Some(r)), Ok(()));
            assert_eq!(walk(secret(3), 4, &|_, r| Some(r)), Err("bad_form"));
            // (each case: one keyring of the three is another than it was)
            let edits: [(&str, &dyn Fn(&mut Ring)); 10] = [
                ("its epoch", &|r| r.epoch += 1), ("its generation", &|r| r.generation.push('x')), ("no generation", &|r| r.generation.clear()), ("its suite", &|r| r.suite = 2),
                ("the entry before it", &|r| r.prev.push('x')), ("the keyring before it", &|r| r.prev_ring = b64(&[1; 32])), ("no hash of one", &|r| r.prev_ring.push('x')), ("no keyring before it", &|r| r.prev_ring.clear()),
                ("its bytes", &|r| r.bytes[20] ^= 1), ("a byte more", &|r| r.bytes.push(0)),
            ];
            for at in 1..=3 {
                assert_eq!(walk(secret(3), 0, &|k, r| (k != at).then_some(r)), Err("bad_keyring"), "keyring {at} missing");
                for (what, edit) in &edits {
                    if at == 1 && *what == "no keyring before it" {
                        continue; // (it says so itself)
                    }
                    let r = walk(secret(3), 0, &|k, mut r| { if k == at { edit(&mut r) } Some(r) });
                    assert_eq!(r, Err("bad_keyring"), "keyring {at}: {what}");
                }
            }
            for to in 0..=3 {
                assert_eq!(walk(secret(2), to, &|_, r| Some(r)), Err("bad_epoch"), "an older epoch's secret, to {to}");
            }
        }
        assert_eq!(list(&all["keyringNegatives"]).len(), 3); // (the site's own, each one of the cases here)
    }

    #[test]
    fn one_walk_opens_4096_keyrings_and_no_more() {
        let all = vectors();
        let state = chain(&all, &all, 2);
        let secret = |n: u64| { let mut s = [7; 32]; s[..8].copy_from_slice(&n.to_be_bytes()); s };
        const LAST: u64 = 4097;
        let (mut rings, mut before): (Vec<Ring>, String) = (vec![], String::new());
        for n in 1..=LAST {
            let meta = json!({ "v": 2, "account": state.account(), "generation": "g", "epoch": n, "suite": 1, "prev": "p", "prev_ring": before });
            let key = derive(&secret(n), "sagebrush.keyring.v1", state.account(), n);
            let aad = format!("sagebrush.keyring.v1\n{}", canon(&meta).unwrap());
            let ct = Aes256Gcm::new_from_slice(&*key).unwrap().encrypt(Nonce::from_slice(&[1; 12]), Payload { msg: &secret(n - 1), aad: aad.as_bytes() }).unwrap();
            let bytes = [&[1; 12][..], &ct].concat();
            let hash = b64(&sha256(&bytes));
            rings.push(Ring { epoch: n, generation: "g".into(), suite: 1, prev: "p".into(), prev_ring: std::mem::replace(&mut before, hash), bytes });
        }
        let commit = epoch_commit(&secret(LAST), state.account(), LAST);
        let state = state.in_epoch(LAST, commit, before);
        let mut asked = 0;
        let got = walk_back(&state, &secret(LAST), 1, |n| { asked += 1; rings.get(n as usize - 1).cloned() }).unwrap();
        assert_eq!((*got, asked), (secret(1), 4096));
        // (one more is refused before any keyring is asked for)
        assert_eq!(code(walk_back(&state, &secret(LAST), 0, |_| panic!("a keyring was asked for"))), Err("limit"));
    }

    #[test]
    fn a_secret_that_isnt_the_chains() {
        // (a chain whose epoch 1 has another commitment than what keyring 2 gives: made of the second chain's rings)
        let all = vectors();
        let secret = bytes(&list(&all["epochs"])[1]["secret"]);
        let state = chain(&all, &all, 2);
        assert_eq!(*walk_back(&state, &secret, 0, |k| ring(&all, k)).unwrap(), bytes(&list(&all["epochs"])[0]["secret"]));
        // (a ring that opens under the right key and hash, but holds a secret that isn't epoch 0's)
        let r = ring(&all, 1).unwrap();
        assert!(state.epoch().n == 1);
        let meta = json!({ "v": 2, "account": state.account(), "generation": r.generation, "epoch": 1, "suite": 1, "prev": r.prev, "prev_ring": "" });
        let key = derive(&secret, "sagebrush.keyring.v1", state.account(), 1);
        let ct = Aes256Gcm::new_from_slice(&*key).unwrap().encrypt(Nonce::from_slice(&[1; 12]), Payload { msg: &[9; 32], aad: format!("sagebrush.keyring.v1\n{}", canon(&meta).unwrap()).as_bytes() }).unwrap();
        let forged = Ring { bytes: [&[1; 12][..], &ct].concat(), ..r };
        let hash = b64(&sha256(&forged.bytes));
        assert_eq!(*open_ring(&secret, state.account(), &forged, &hash).unwrap(), [9; 32]);
        assert_eq!(code(open_ring(&secret, state.account(), &forged, &state.epoch().keyring.clone().unwrap())), Err("bad_keyring"), "not the one the chain names");
        // (one of a later epoch that names no hash for the keyring before it: it opens, but the site takes none like it)
        for (prev_ring, ok) in [(b64(&[1; 32]), true), ("x".into(), false), (String::new(), false)] {
            let meta = json!({ "v": 2, "account": state.account(), "generation": forged.generation, "epoch": 2, "suite": 1, "prev": forged.prev, "prev_ring": prev_ring });
            let key = derive(&secret, "sagebrush.keyring.v1", state.account(), 2);
            let ct = Aes256Gcm::new_from_slice(&*key).unwrap().encrypt(Nonce::from_slice(&[1; 12]), Payload { msg: &[9; 32], aad: format!("sagebrush.keyring.v1\n{}", canon(&meta).unwrap()).as_bytes() }).unwrap();
            let r = Ring { epoch: 2, prev_ring, bytes: [&[1; 12][..], &ct].concat(), ..forged.clone() };
            assert_eq!(open_ring(&secret, state.account(), &r, &b64(&sha256(&r.bytes))).is_ok(), ok, "{}", r.prev_ring);
        }
        let named = state.with_keyring(hash);
        assert_eq!(code(walk_back(&named, &secret, 0, |_| Some(forged.clone()))), Err("bad_keyring"));
    }

    #[test]
    fn a_devices_own_wrapper() {
        let all = vectors();
        let me = list(&all["devices"]).iter().find(|d| d["label"] == "B").unwrap();
        let (id, key) = (text(&me["id"]), KemKey::new(&bytes(&me["kemSeed"])));
        assert_eq!(b64(&key.public()), text(&me["kem"]));
        let state = chain(&all, &all, 5);
        let open = |state: &State, w: &str, id: &str, key: &KemKey, seen: bool| open_wrapper(state, ctx(&all), w.as_bytes(), id, key, |_| seen);
        assert_eq!((list(&all["wrappers"]).len(), list(&all["wrapperNegatives"]).len()), (3, 13));
        for w in list(&all["wrappers"]) {
            let o = open(&state, text(&w["text"]), id, &key, false).unwrap();
            assert_eq!((o.id.as_str(), o.epoch, *o.secret), (text(&w["id"]), w["epoch"].as_u64().unwrap(), bytes(&list(&all["epochs"])[o.epoch as usize]["secret"])));
            assert_eq!(code(open(&state, text(&w["text"]), id, &key, true)), Err("replayed"));
            assert_eq!(code(open(&state, text(&w["text"]), id, &KemKey::new(&[1; 32]), false)), Err("bad_form"), "another key of this device");
            assert_eq!(code(open(&state, text(&w["text"]), text(&list(&all["devices"])[0]["id"]), &key, false)), Err("bad_form"), "another device");
        }
        for n in list(&all["wrapperNegatives"]) {
            let at = chain(&all, &all, n["stateSeq"].as_u64().unwrap() as usize);
            assert_eq!(code(open(&at, text(&n["text"]), id, &key, false)), Err(text(&n["expect"])), "{}", n["note"]);
        }
        // (the chain as it was before the wrapper's position, and an entry instead of a wrapper)
        assert_eq!(code(open(&chain(&all, &all, 1), text(&list(&all["wrappers"])[1]["text"]), id, &key, false)), Err("device_unknown"));
        assert_eq!(code(open(&state, std::str::from_utf8(entries(&all)[1]).unwrap(), id, &key, false)), Err("bad_form"));
    }

    #[test]
    fn a_device_joins_and_opens_the_accounts_epoch() {
        // (what `sb cloud login` does at its end: the chain goes on from the head it was shown, with its own add)
        let all = vectors();
        let good = entries(&all);
        let before = chain(&all, &all, 0);
        let shown: Pin = before.pin();
        let after = apply(Some(before), good[1], ctx(&all)).unwrap();
        after.check_pin(&shown).unwrap();
        let me = list(&all["devices"]).iter().find(|d| d["label"] == "B").unwrap();
        let d = after.device(text(&me["id"])).unwrap();
        assert_eq!((d.kind.as_str(), b64(&d.sign).as_str(), b64(&d.kem).as_str(), d.added), ("cli", text(&me["sign"]), text(&me["kem"]), 1));
        let o = open_wrapper(&after, ctx(&all), text(&list(&all["wrappers"])[0]["text"]).as_bytes(), text(&me["id"]), &KemKey::new(&bytes(&me["kemSeed"])), |_| false).unwrap();
        assert_eq!(crate::keyring::epoch_wrap_key(&o.secret, after.account(), o.epoch), bytes(&list(&all["epochs"])[0]["kWrap"]));
    }
}
