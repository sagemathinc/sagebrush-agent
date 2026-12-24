//! Step 4 (docs/keyring-plan.md): how this command line becomes one of the account's devices, without the network. One of the
//! account's browsers gives a one-time code, which the person pastes; five messages then go through a mailbox on the server,
//! each under a MAC whose key only the code's two ends have. The formats are the web client's (sagebrush:
//! web/workspace/e2e/cli-join.mjs, enroll-wire.ts, cli-token.mjs), pinned by vectors/cli-join.json, a copy of its file.
//! Not wired into the CLI yet (needs the server's half switched on).
#![allow(dead_code)]

use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::chain::{apply, b64, canon, check_kem_key, check_sign_key, exact, is_id, key_id, no, parse_canonical, replay, sha256, unb64n, Ctx, Pin, Res, State, AUDIENCES, CHAIN_SIGNED};
use crate::epochs::{KemKey, Secret};

// ---- the code

const B32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// A message's envelope at most, and the message in it, in bytes.
const ENVELOPE_MAX: usize = 10 << 10;
const MESSAGE_MAX: usize = 4096;

fn base32(b: &[u8]) -> String {
    let (mut acc, mut bits, mut out) = (0u32, 0, String::new());
    for x in b {
        acc = acc << 8 | u32::from(*x);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[(acc >> bits & 31) as usize].into());
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(B32[(acc << (5 - bits) & 31) as usize].into());
    }
    out
}
/// `n` bytes from their one spelling.
fn unbase32(s: &str, n: usize) -> Option<Zeroizing<Vec<u8>>> {
    let (mut acc, mut bits, mut out) = (0u32, 0, Zeroizing::new(Vec::with_capacity(n)));
    for c in s.bytes() {
        acc = acc << 5 | B32.iter().position(|x| *x == c)? as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (out.len() == n && base32(&out) == s).then_some(out)
}

/// The id that an account has on its key chain, from the site's own.
pub fn chain_account(account: &str) -> String {
    base32(&sha256(format!("sagebrush-account\n{account}").as_bytes())[..16])
}

/// A pasted code, read. Whoever has the code can take the browser's place at the terminal, so nothing prints one.
pub struct Code {
    /// the site it is for
    pub aud: &'static str,
    /// the account, by the site's own id
    pub account: String,
    /// the mailbox's id
    pub session: String,
    /// what opens the mailbox, once
    pub access: Zeroizing<String>,
    auth: Secret,
}

/// What a pasted code says. White space around it is dropped; what isn't exactly a code is refused, and none of it repeated.
/// (Its secrets are overwritten when they are dropped, but not what HKDF and HMAC keep while they work, nor the text that the
/// caller read.)
pub fn read_code(text: &str) -> Res<Code> {
    let bad = "that isn't a whole Sagebrush code: copy it again from the browser";
    let text = text.trim_matches(|c: char| c.is_ascii_whitespace());
    let (prefix, rest) = match text.split_once('-') {
        Some((p @ ("sb1" | "sbdev1"), r)) if r.len() == 62 && r.is_ascii() => (p, r),
        _ => return no("bad_code", bad),
    };
    let (body, check) = rest.split_at(58);
    let Some(bytes) = unbase32(body, 36) else { return no("bad_code", bad) };
    let checked = Zeroizing::new(format!("sagebrush.e2e.cli-code.v1\n{prefix}\n{body}"));
    if base32(&sha256(checked.as_bytes()))[..4] != *check {
        return no("bad_code", bad);
    }
    let aud = AUDIENCES[usize::from(prefix == "sbdev1")];
    let h = hex::encode(&bytes[..16]);
    let account = [&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]].join("-");
    let hk = hkdf::Hkdf::<Sha256>::new(Some(b"sagebrush.e2e.cli-invite.v1"), &bytes[16..]);
    let derive = |what: &str, out: &mut [u8]| -> Res<()> {
        let info = canon(&json!({ "account": account, "aud": aud, "use": what }))?;
        hk.expand(info.as_bytes(), out).or(no("bad_code", bad))
    };
    let (mut session, mut access, mut auth) = ([0; 16], Secret::default(), Secret::default());
    derive("session", &mut session)?;
    derive("access", &mut *access)?;
    derive("auth", &mut *auth)?;
    Ok(Code { aud, session: base32(&session), access: Zeroizing::new(b64(&*access)), auth, account })
}

// ---- the envelopes

/// This side of the exchange: messages 1, 3 and 5 are its own, 2 and 4 the browser's. Each MAC covers the site, the account,
/// the mailbox, the message's number and sender, its text, and every envelope before it.
struct Channel {
    key: ring::hmac::Key,
    /// the site, the account and the mailbox
    at: Map<String, Value>,
    n: u64,
    prev: String,
}
fn sender(n: u64) -> &'static str {
    if n % 2 == 1 { "device" } else { "browser" }
}
impl Channel {
    fn new(code: &Code) -> Channel {
        let mut at = Map::new();
        for (k, v) in [("account", code.account.as_str()), ("aud", code.aud), ("session", &code.session)] {
            at.insert(k.into(), v.into());
        }
        Channel { key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &*code.auth), at, n: 0, prev: String::new() }
    }
    fn covered(&self, n: u64, msg: &str) -> Res<Vec<u8>> {
        let mut o = self.at.clone();
        o.insert("from".into(), sender(n).into());
        o.insert("msg".into(), msg.into());
        o.insert("n".into(), n.into());
        o.insert("prev".into(), self.prev.as_str().into());
        Ok(format!("sagebrush.e2e.cli-join-mac.v1\n{}", canon(&Value::Object(o))?).into_bytes())
    }
    fn took(&mut self, text: &str) -> Res<()> {
        self.prev = b64(&sha256(format!("sagebrush.e2e.cli-join-prev.v1\n{}", canon(&json!({ "envelope": text, "prev": self.prev }))?).as_bytes()));
        self.n += 1;
        Ok(())
    }
    /// This side's next message, sealed. (Sent again if need be, never sealed again.)
    fn seal(&mut self, msg: &Value) -> Res<String> {
        let (n, msg) = (self.n + 1, canon(msg)?);
        let mac = ring::hmac::sign(&self.key, &self.covered(n, &msg)?);
        let text = canon(&json!({ "from": sender(n), "mac": b64(mac.as_ref()), "msg": msg, "n": n, "v": 1 }))?;
        self.took(&text)?;
        Ok(text)
    }
    /// The browser's next message. (One that is refused changes nothing here. [`Asked`] and [`Shown`] are gone after one
    /// all the same: the exchange ends, and a new code begins another.)
    fn open(&mut self, text: &str) -> Res<Value> {
        let bad = "not a message of this exchange";
        let n = self.n + 1;
        let e = (text.len() <= ENVELOPE_MAX).then(|| parse_canonical(text.as_bytes()).ok()).flatten().unwrap_or_default();
        let (Ok(o), Ok(mac)) = (exact(&e, &["from", "mac", "msg", "n", "v"], bad), unb64n::<32>(&e["mac"])) else { return no("bad_message", bad) };
        let Some(msg) = o["msg"].as_str().filter(|_| o["v"].as_u64() == Some(1)) else { return no("bad_message", bad) };
        if o["n"].as_u64() != Some(n) || o["from"] != sender(n) || ring::hmac::verify(&self.key, &self.covered(n, msg)?, &mac).is_err() {
            return no("bad_mac", "a message that the browser didn't send, or not here: stop, and start again with a new code");
        }
        let m = (msg.len() <= MESSAGE_MAX).then(|| parse_canonical(msg.as_bytes()).ok()).flatten().unwrap_or_default();
        if m["v"].as_u64() != Some(1) {
            return no("bad_message", "not version 1");
        }
        self.took(text)?;
        Ok(m)
    }
}

// ---- this device's keys

pub struct Keys {
    pub id: String,
    sign: Ed25519KeyPair,
    kem: KemKey,
}
impl Keys {
    /// From the device's id and the two secrets that its file holds.
    pub fn new(id: &str, sign: &[u8; 32], kem: &[u8; 32]) -> Res<Keys> {
        let Ok(pair) = Ed25519KeyPair::from_seed_unchecked(sign) else { return no("bad_key", "a bad key") };
        if !is_id(id) {
            return no("bad_form", "not a device's id");
        }
        let k = Keys { id: id.into(), sign: pair, kem: KemKey::new(kem) };
        check_sign_key(k.sign_public())?;
        check_kem_key(k.kem.public())?;
        Ok(k)
    }
    pub fn sign_public(&self) -> [u8; 32] {
        self.sign.public_key().as_ref().try_into().expect("an Ed25519 key is 32 bytes")
    }
    pub fn kem(&self) -> &KemKey {
        &self.kem
    }
    fn sign(&self, msg: &[u8]) -> String {
        b64(self.sign.sign(msg).as_ref())
    }
    /// Its record, as the key chain will hold it.
    fn record(&self, name: &str) -> Value {
        json!({ "id": self.id, "name": name, "kind": "cli", "sign": b64(&self.sign_public()), "kem": b64(&self.kem.public()) })
    }
    /// The answer to the server's challenge for a token, and to nothing else: what this signs can't be chosen by who asks.
    pub fn answer(&self, ctx: Ctx, challenge: &str) -> Res<String> {
        let parts: Vec<&str> = challenge.split('.').collect();
        let digits = |s: &str| (1..=16).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0');
        let base32 = |s: &str| s.len() == 26 && s.bytes().all(|b| B32.contains(&b));
        let mac = |s: &str| s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        match parts[..] {
            [expires, id, m] if digits(expires) && base32(id) && mac(m) => {
                let text = canon(&json!({ "account": ctx.account, "aud": ctx.aud, "challenge": challenge, "expires": expires, "signer": self.id }))?;
                Ok(self.sign(format!("sagebrush.e2e.cli-token.v1\n{text}").as_bytes()))
            }
            _ => no("bad_form", "not a command-line device's challenge"),
        }
    }
}

// ---- the exchange, one step after another

fn framed(parts: &[&[u8]]) -> [u8; 32] {
    let mut all = vec![];
    for p in parts {
        all.extend((p.len() as u32).to_be_bytes());
        all.extend(*p);
    }
    sha256(&all)
}
fn keys_of(d: &Value) -> Res<String> {
    canon(&match d.get("kem") {
        Some(kem) => json!({ "id": d["id"], "sign": d["sign"], "kem": kem }),
        None => json!({ "id": d["id"], "sign": d["sign"] }),
    })
}
/// The six digits that both sides show.
fn digits(session: &str, device: &Value, browser: &Value, ours: &[u8; 32], theirs: &[u8; 32]) -> Res<String> {
    let h = framed(&[b"sb.e2e-enroll.v1/sas", session.as_bytes(), keys_of(device)?.as_bytes(), keys_of(browser)?.as_bytes(), ours, theirs]);
    Ok(format!("{:06}", u64::from_be_bytes(h[..8].try_into().expect("8 bytes")) % 1_000_000))
}

/// Message 1 is out: waiting for the browser.
pub struct Asked {
    code: Code,
    keys: Keys,
    record: Value,
    nonce: [u8; 32],
    channel: Channel,
}
/// The digits are shown: waiting for the person to compare them, in the browser, and to say yes there.
pub struct Shown {
    pub digits: String,
    keys: Keys,
    record: Value,
    aud: &'static str,
    /// the account as the site and as its key chain names it
    site_account: String,
    account: String,
    browser: Value,
    head: (u64, String),
    channel: Channel,
}
/// Everything is checked but one thing that only the person knows: that the account is theirs. (A code that somebody else sent
/// them adds this device to the other one's account, and what they push goes there.)
pub struct Ready {
    /// the account that the code is for, by the site's own id. The person is shown it, with the e-mail address that the server
    /// gives for it
    pub site_account: String,
    answer: String,
    joining: Joining,
}
/// This device while its add isn't on the key chain yet. Every part of it is in the device's file before the answer goes out, so
/// that another run can finish it: nothing else may use the file until [`Joining::joined`] said yes.
pub struct Joining {
    pub keys: Keys,
    /// what the device calls itself
    pub name: String,
    pub aud: String,
    /// the account, as its key chain names it
    pub account: String,
    /// the chain's head that was checked: this device's add is the entry after it
    pub pin: Pin,
}

/// Begin: message 1. `nonce`: 32 random bytes. `name`: what the device calls itself, in the account's list.
pub fn ask(code: Code, keys: Keys, name: &str, nonce: [u8; 32]) -> Res<(Asked, String)> {
    let record = keys.record(name);
    crate::chain::check_device(&record)?;
    let commit = framed(&[b"sb.e2e-enroll.v1/commit", keys_of(&record)?.as_bytes(), &nonce]);
    let mut channel = Channel::new(&code);
    let m = channel.seal(&json!({ "v": 1, "account": chain_account(&code.account), "device": record, "commit": b64(&commit) }))?;
    Ok((Asked { code, keys, record, nonce, channel }, m))
}

impl Asked {
    pub fn code(&self) -> &Code {
        &self.code
    }
    /// The browser's message 2: message 3, and the digits to show.
    pub fn shown(mut self, message2: &str) -> Res<(Shown, String)> {
        let bad = "a bad message 2";
        let m = self.channel.open(message2)?;
        let o = exact(&m, &["v", "device", "head", "nE"], bad)?;
        let browser = exact(&o["device"], &["id", "sign"], bad)?;
        let head = exact(&o["head"], &["seq", "hash"], bad)?;
        let (Some(id), Some(seq)) = (browser["id"].as_str(), head["seq"].as_u64()) else { return no("bad_message", bad) };
        if !is_id(id) {
            return no("bad_message", bad);
        }
        unb64n::<32>(&browser["sign"])?;
        let head = (seq, b64(&unb64n::<32>(&head["hash"])?));
        let digits = digits(&self.code.session, &self.record, &o["device"], &self.nonce, &unb64n(&o["nE"])?)?;
        let m3 = self.channel.seal(&json!({ "v": 1, "nN": b64(&self.nonce) }))?;
        let account = chain_account(&self.code.account);
        Ok((Shown { digits, keys: self.keys, record: self.record, aud: self.code.aud, site_account: self.code.account.clone(), account, browser: o["device"].clone(), head, channel: self.channel }, m3))
    }
}

impl Shown {
    /// The browser's message 4, after the person's yes, with the account's whole key chain from the server. The chain must
    /// verify, have the head that message 2 named and that browser as a current device, and the browser's draft must be this
    /// device's own add at that head, and nothing else.
    pub fn ready<'a>(mut self, message4: &str, entries: impl IntoIterator<Item = &'a [u8]>) -> Res<Ready> {
        let bad = "a bad message 4";
        let ctx = Ctx { aud: self.aud, account: &self.account };
        let m = self.channel.open(message4)?;
        let o = exact(&m, &["v", "draft", "enc"], bad)?;
        let enc = unb64n::<32>(&o["enc"])?;
        let known = Pin { seq: self.head.0, hash: self.head.1, generation: None };
        let state = replay(entries, ctx, Some(&known))?;
        if state.seq() != known.seq {
            return no("chain_fork", "the account's key chain changed meanwhile, or isn't the browser's: start again");
        }
        let id = self.browser["id"].as_str().unwrap_or_default();
        let Some(browser) = state.device(id).filter(|d| self.browser["sign"] == b64(&d.sign)) else { return no("device_unknown", "the browser isn't one of the account's devices") };
        let mut entry = json!({ "aud": self.aud, "account": self.account, "seq": state.seq() + 1, "prev": state.head(), "op": "add", "device": self.record, "pop": null });
        if o["draft"] != entry {
            return no("bad_message", "the browser would add something else than this device");
        }
        // (the proof that this device has the private half of its X25519 key, for the browser that asked)
        let mut rest = entry.clone();
        rest.as_object_mut().map(|r| r.remove("pop"));
        let pre = sha256(format!("sagebrush.e2e.pre-entry.v1\n{}", canon(&rest)?).as_bytes());
        let info = [b"sagebrush.kem-pop.v1\n".as_slice(), &pre].concat();
        let Some(secret) = check_kem_key(enc).ok().and_then(|enc| self.keys.kem.export(&enc, &info, b"pop")) else { return no("bad_message", bad) };
        let mac = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &*secret), &[pre, enc].concat());
        entry["pop"] = json!({ "enc": b64(&enc), "mac": b64(mac.as_ref()) });
        // (the browser signs the entry, and this device countersigns the same bytes)
        let signer = json!({ "kind": "device", "id": id, "alg": "ed25519", "key": key_id("ed25519", &browser.sign) });
        let cosig = self.keys.sign(&crate::chain::signed(CHAIN_SIGNED, &signer, &entry)?);
        let answer = self.channel.seal(&json!({ "v": 1, "mac": b64(mac.as_ref()), "cosig": cosig }))?;
        let name = self.record["name"].as_str().unwrap_or_default().to_string();
        let joining = Joining { keys: self.keys, name, aud: self.aud.into(), account: self.account, pin: state.pin() };
        Ok(Ready { site_account: self.site_account, answer, joining })
    }
}

impl Ready {
    /// The person said yes to `account` ([`Ready::site_account`]): what to store, and then message 5, the answer.
    pub fn confirmed(self, account: &str) -> Res<(Joining, String)> {
        if account != self.site_account {
            return no("bad_account", "the code is for another account");
        }
        Ok((self.joining, self.answer))
    }
}

impl Joining {
    /// Whether this device is on the account's whole key chain, which the server gives: None while the chain still ends at the
    /// head that was checked. It must go on from there with this device's own add, exactly, and still have the device. An
    /// error is for good: the device isn't on that chain, and won't be.
    pub fn joined<'a>(&self, entries: impl IntoIterator<Item = &'a [u8]>) -> Res<Option<State>> {
        let state = replay(entries, Ctx { aud: &self.aud, account: &self.account }, Some(&self.pin))?;
        if state.seq() == self.pin.seq {
            return Ok(None);
        }
        let (id, record) = (&self.keys.id, self.keys.record(&self.name));
        let ours = state.devices().get(id).filter(|d| {
            d.added == self.pin.seq + 1 && json!({ "id": id, "name": d.name, "kind": d.kind, "sign": b64(&d.sign), "kem": b64(&d.kem) }) == record
        });
        match ours {
            None => no("chain_fork", "the account's key chain changed meanwhile, and this device wasn't added: start again"),
            Some(d) if d.removed.is_some() => no("removed", "this device was removed from the account again"),
            Some(_) => Ok(Some(state)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::tests::{ctx, entries, list, text, vectors as chain_vectors};
    use crate::chain::unb64;
    use crate::epochs::open_wrapper;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../vectors/cli-join.json")).unwrap()
    }
    fn code_of<T>(r: Res<T>) -> Result<(), &'static str> {
        r.map(|_| ()).map_err(|r| r.code)
    }
    /// The browser's end: the same envelopes, for its numbers.
    fn envelope(c: &Channel, n: u64, from: &str, msg: &str) -> String {
        let mut o = c.at.clone();
        for (k, v) in [("from", from.into()), ("msg", msg.into()), ("n", n.into()), ("prev", Value::from(c.prev.as_str()))] {
            o.insert(k.into(), v);
        }
        let covered = format!("sagebrush.e2e.cli-join-mac.v1\n{}", canon(&Value::Object(o)).unwrap());
        let mac = b64(ring::hmac::sign(&c.key, covered.as_bytes()).as_ref());
        canon(&json!({ "from": from, "mac": mac, "msg": msg, "n": n, "v": 1 })).unwrap()
    }

    #[test]
    fn a_code_says_what_the_site_says() {
        let v = vectors();
        for spaced in [text(&v["code"]).to_string(), format!(" {}\r\n", text(&v["code"]))] {
            let c = read_code(&spaced).unwrap();
            assert_eq!((c.aud, c.account.as_str(), c.session.as_str()), (text(&v["aud"]), text(&v["account"]), text(&v["session"])));
            assert_eq!((c.access.as_str(), b64(&*c.auth).as_str()), (text(&v["access"]), text(&v["auth"])));
            assert_eq!(b64(&sha256(&unb64(&v["access"]).unwrap())), text(&v["access_hash"]));
            assert_eq!(chain_account(&c.account), text(&v["account_e2e"]));
        }
        let p = read_code(text(&v["production_code"])).unwrap();
        assert_eq!((p.aud, p.session.as_str()), ("https://sagebrush.space", text(&v["production_session"])));

        // (every one-character change, every cut, the other site's prefix; a text that isn't ASCII doesn't stop it)
        let code = text(&v["code"]);
        for i in 0..code.len() {
            for c in ["a", "7", "-", "A", "1", "\u{e9}", ""] {
                let t = format!("{}{c}{}", &code[..i], &code[i + 1..]);
                assert_eq!(read_code(&t).is_ok(), t == code, "{t}");
            }
            assert!(read_code(&code[..i]).is_err());
        }
        assert!(read_code(&code.replace("sbdev1", "sb1")).is_err() && read_code(&format!("{code}a")).is_err());
        // (the unused bits of the secret's last character: another spelling of the same bytes, its own check right)
        let (body, _) = code.split_once('-').unwrap().1.split_at(58);
        for last in "bcd".chars() {
            let other = format!("{}{}", &body[..57], B32[(B32.iter().position(|x| *x == body.as_bytes()[57]).unwrap() & !3) + " bcd".find(last).unwrap()] as char);
            let check = base32(&sha256(format!("sagebrush.e2e.cli-code.v1\nsbdev1\n{other}").as_bytes()));
            assert_eq!(read_code(&format!("sbdev1-{other}{}", &check[..4])).is_ok(), other == body, "{other}");
        }
    }

    #[test]
    fn the_envelopes_are_the_sites() {
        let v = vectors();
        let (msgs, envs) = (list(&v["messages"]), list(&v["envelopes"]));
        let start = || Channel::new(&read_code(text(&v["code"])).unwrap());
        let mut c = start();
        for (i, (m, e)) in msgs.iter().zip(envs).enumerate() {
            let m: Value = serde_json::from_str(text(m)).unwrap();
            if i % 2 == 0 {
                assert_eq!(c.seal(&m).unwrap(), text(e), "message {}", i + 1);
                continue;
            }
            // (what isn't the browser's next message changes nothing: the true one still opens)
            let good = text(e);
            let env: Value = serde_json::from_str(good).unwrap();
            for (key, to) in [("from", json!("device")), ("n", json!(i)), ("msg", json!("{\"v\":1}")), ("mac", json!(b64(&[0; 32])))] {
                let mut bad = env.clone();
                bad[key] = to;
                assert_eq!(code_of(c.open(&canon(&bad).unwrap())), Err("bad_mac"), "message {}: {key}", i + 1);
            }
            for bad in [good.replacen('{', "{ ", 1), "".into(), "{}".into(), "x".repeat(ENVELOPE_MAX + 1), good.replace("\"v\":1}", "\"v\":2}"), good.replace("\"n\":", "\"m\":")] {
                assert_eq!(code_of(c.open(&bad)), Err("bad_message"));
            }
            assert_eq!(code_of(c.open(text(&envs[(i + 2) % 4]))), Err("bad_mac"), "another one of the exchange");
            assert_eq!(c.open(good).unwrap(), m);
            assert!(c.open(good).is_err(), "twice");
        }
        // (true to the MAC, but too long, or not of version 1)
        let mut c = start();
        c.seal(&json!({ "v": 1 })).unwrap();
        for (msg, ok) in [(format!("{{\"v\":1,\"x\":\"{}\"}}", "x".repeat(MESSAGE_MAX - 14)), true), (format!("{{\"v\":1,\"x\":\"{}\"}}", "x".repeat(MESSAGE_MAX - 13)), false), ("{\"v\":2}".into(), false), ("1".into(), false), ("{ \"v\":1}".into(), false)] {
            let e = envelope(&c, 2, "browser", &msg);
            let r = Channel { key: c.key.clone(), at: c.at.clone(), n: c.n, prev: c.prev.clone() }.open(&e);
            assert_eq!(code_of(r), if ok { Ok(()) } else { Err("bad_message") }, "{} bytes", msg.len());
        }
    }

    #[test]
    fn the_digits_and_the_commitment_are_the_sites() {
        let v = vectors();
        let m = |i: usize| serde_json::from_str::<Value>(text(&list(&v["messages"])[i])).unwrap();
        let (n, b) = (unb64n(&v["nonce_device"]).unwrap(), unb64n(&v["nonce_browser"]).unwrap());
        assert_eq!(digits(text(&v["session"]), &m(0)["device"], &m(1)["device"], &n, &b).unwrap(), text(&v["digits"]));
        assert_eq!(b64(&framed(&[b"sb.e2e-enroll.v1/commit", keys_of(&m(0)["device"]).unwrap().as_bytes(), &n])), text(&m(0)["commit"]));
    }

    /// The whole of it, against the first chain's own add of its command line (B, by A, at position 1): with the browser's
    /// messages as given, the terminal must come to the very proof and countersignature that the chain has.
    struct Whole {
        chain: Value,
        code: Code,
        add: Value,
    }
    impl Whole {
        fn new() -> Whole {
            let chain = chain_vectors();
            // (a code is for the site's id of an account, the vectors' chain for a made-up one)
            let mut code = read_code(text(&vectors()["code"])).unwrap();
            code.account = "11111111-2222-4333-8444-555555555555".into();
            let add = serde_json::from_slice(entries(&chain)[1]).unwrap();
            Whole { chain, code, add }
        }
    }

    #[test]
    fn a_device_joins() {
        let w = Whole::new();
        let v = &w.chain;
        let dev = |l: &str| list(&v["devices"]).iter().find(|d| d["label"] == l).unwrap();
        let seed = |d: &Value, k: &str| -> [u8; 32] { hex::decode(text(&d[k])).unwrap().try_into().unwrap() };
        let (me, a) = (dev("B"), dev("A"));
        let keys = || Keys::new(text(&me["id"]), &seed(me, "signSeed"), &seed(me, "kemSeed")).unwrap();
        assert_eq!((b64(&keys().sign_public()), b64(&keys().kem.public())), (text(&me["sign"]).into(), text(&me["kem"]).into()));
        let good = entries(v);
        let account = text(&v["account"]).to_string();
        let head = json!({ "seq": 0, "hash": list(&v["entries"])[0]["state"]["head"] });
        let message2 = json!({ "v": 1, "device": { "id": a["id"], "sign": a["sign"] }, "head": head, "nE": b64(&[22; 32]) });
        let mut draft = w.add["body"].clone();
        draft["pop"] = Value::Null;
        let message4 = json!({ "v": 1, "draft": draft, "enc": w.add["body"]["pop"]["enc"] });
        let code = || Code { aud: w.code.aud, account: w.code.account.clone(), session: w.code.session.clone(), access: w.code.access.clone(), auth: w.code.auth.clone() };

        // `m2`, `m4`: what the browser says; `chain`: what the server gives
        let run = |m2: &Value, m4: &Value, chain: &[&[u8]]| -> Res<Ready> {
            let said = |e: &str| serde_json::from_str::<Value>(serde_json::from_str::<Value>(e).unwrap()["msg"].as_str().unwrap()).unwrap();
            let (asked, m1) = ask(code(), keys(), text(&me["name"]), [21; 32])?;
            let us = keys_of(&w.add["body"]["device"]).unwrap();
            let commit = b64(&framed(&[b"sb.e2e-enroll.v1/commit", us.as_bytes(), &[21; 32]]));
            assert_eq!(said(&m1), json!({ "v": 1, "account": chain_account(&w.code.account), "device": w.add["body"]["device"], "commit": commit }));
            let e2 = envelope(&asked.channel, 2, "browser", &canon(m2)?);
            let (mut shown, m3) = asked.shown(&e2)?;
            assert_eq!(said(&m3), json!({ "v": 1, "nN": b64(&[21; 32]) }));
            assert_eq!(shown.digits, digits(&w.code.session, &w.add["body"]["device"], &m2["device"], &[21; 32], &[22; 32]).unwrap());
            assert_eq!((shown.site_account.as_str(), shown.account.as_str()), (w.code.account.as_str(), chain_account(&w.code.account).as_str()));
            shown.account = account.clone();
            let e4 = envelope(&shown.channel, 4, "browser", &canon(m4)?);
            shown.ready(&e4, chain.iter().copied())
        };
        let ready = run(&message2, &message4, &good[..1]).unwrap();
        let answer: Value = serde_json::from_str(serde_json::from_str::<Value>(&ready.answer).unwrap()["msg"].as_str().unwrap()).unwrap();
        assert_eq!(answer, json!({ "v": 1, "mac": w.add["body"]["pop"]["mac"], "cosig": w.add["co"]["device"] }));

        // (nothing goes out before the person said yes to the account that the code is for)
        assert_eq!(ready.site_account, w.code.account);
        assert_eq!(code_of(run(&message2, &message4, &good[..1]).unwrap().confirmed("another")), Err("bad_account"));
        let sealed = ready.answer.clone();
        let (joining, sent) = ready.confirmed(&w.code.account).unwrap();
        assert_eq!((sent, joining.pin.hash.as_str(), joining.pin.seq), (sealed, text(&head["hash"]), 0));

        // (then it waits for its own add, on the chain that goes on from the head it checked; also from what its file holds)
        let from_file = || Joining { keys: keys(), name: text(&me["name"]).into(), aud: text(&v["aud"]).into(), account: account.clone(), pin: joining.pin.clone() };
        assert_eq!((from_file().name, from_file().aud, from_file().account), (joining.name.clone(), joining.aud.clone(), joining.account.clone()));
        assert!(joining.joined(good[..1].iter().copied()).unwrap().is_none() && from_file().joined(good[..1].iter().copied()).unwrap().is_none());
        assert!(joining.joined([]).is_err());
        let state = from_file().joined(good.iter().copied()).unwrap().unwrap();
        assert_eq!(state.pin().hash, text(&v["pin"]["hash"]));
        let o = open_wrapper(&state, ctx(v), text(&list(&v["wrappers"])[2]["text"]).as_bytes(), &joining.keys.id, joining.keys.kem(), |_| false).unwrap();
        assert_eq!(o.epoch, state.epoch().n);
        assert!(joining.joined(entries(&v["second"])).is_err(), "another chain");
        for other in [Joining { name: "x".into(), ..from_file() }, Joining { keys: Keys::new(text(&me["id"]), &seed(me, "signSeed"), &[9; 32]).unwrap(), ..from_file() }] {
            assert_eq!(code_of(other.joined(good.iter().copied())), Err("chain_fork"), "its id with another name or key");
        }
        // (a chain that doesn't have the head it checked, and one on which this device was there before that head)
        let before = replay(good[..2].iter().copied(), ctx(v), None).unwrap().pin();
        for pin in [Pin { hash: b64(&[1; 32]), ..joining.pin.clone() }, before] {
            assert_eq!(code_of(Joining { pin, ..from_file() }.joined(good.iter().copied())), Err("chain_fork"), "not the add that it waits for");
        }

        // (entries by the browser's device that verify, but aren't this device's add: another one, or its removal just after)
        let by_a = |state: &State, op: &str, more: Value| {
            let pair = Ed25519KeyPair::from_seed_unchecked(&seed(a, "signSeed")).unwrap();
            let mut body = json!({ "aud": v["aud"], "account": v["account"], "seq": state.seq() + 1, "prev": state.head(), "op": op,
                "epoch": { "n": 1, "suite": 1, "commit": b64(&[1; 32]), "keyring": { "hash": b64(&[2; 32]) } } });
            body.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            let signer = json!({ "kind": "device", "id": a["id"], "alg": "ed25519", "key": a["signKey"] });
            let sig = b64(pair.sign(&crate::chain::signed(CHAIN_SIGNED, &signer, &body).unwrap()).as_ref());
            canon(&json!({ "v": 1, "type": crate::chain::CHAIN, "signer": signer, "body": body, "sig": sig })).unwrap()
        };
        let added = replay(good[..2].iter().copied(), ctx(v), None).unwrap();
        let first = replay(good[..1].iter().copied(), ctx(v), None).unwrap();
        let (another, gone) = (by_a(&first, "epoch", json!({})), by_a(&added, "remove", json!({ "remove": joining.keys.id })));
        assert_eq!(code_of(joining.joined([good[0], another.as_bytes()])), Err("chain_fork"));
        assert!(joining.joined([good[0], another.as_bytes(), good[1]]).is_err());
        assert_eq!(code_of(joining.joined([good[0], good[1], gone.as_bytes()])), Err("removed"));
        assert!(joining.joined([good[0], good[1]]).unwrap().is_some());

        // what must stop it before it answers
        let with = |m: &Value, path: &str, to: Value| { let mut m = m.clone(); *m.pointer_mut(path).unwrap() = to; m };
        let more = |m: &Value, path: &str| { let mut m = m.clone(); m.pointer_mut(path).unwrap().as_object_mut().unwrap().insert("x".into(), 1.into()); m };
        let other = b64(&[1; 32]);
        let later = json!({ "seq": 1, "hash": list(&v["entries"])[1]["state"]["head"] });
        for (what, m2, m4, chain, want) in [
            ("a head that isn't the chain's", with(&message2, "/head/hash", other.clone().into()), message4.clone(), &good[..1], "chain_fork"),
            ("the chain went on meanwhile", message2.clone(), message4.clone(), &good[..2], "chain_fork"),
            ("a chain that is shorter than the head", with(&message2, "/head", later), message4.clone(), &good[..1], "chain_fork"),
            ("no chain", message2.clone(), message4.clone(), &good[..0], "bad_form"),
            ("a browser that the account doesn't have", with(&message2, "/device/id", dev("C")["id"].clone()), message4.clone(), &good[..1], "device_unknown"),
            ("a browser with another key", with(&message2, "/device/sign", dev("C")["sign"].clone()), message4.clone(), &good[..1], "device_unknown"),
            ("a draft with another name", message2.clone(), with(&message4, "/draft/device/name", "x".into()), &good[..1], "bad_message"),
            ("a draft of another device", message2.clone(), with(&message4, "/draft/device/id", dev("C")["id"].clone()), &good[..1], "bad_message"),
            ("a draft with this id and another key", message2.clone(), with(&message4, "/draft/device/sign", dev("C")["sign"].clone()), &good[..1], "bad_message"),
            ("a draft with this id and another key to encrypt to", message2.clone(), with(&message4, "/draft/device/kem", dev("C")["kem"].clone()), &good[..1], "bad_message"),
            ("message 2 with something more", more(&message2, ""), message4.clone(), &good[..1], "bad_form"),
            ("a browser with something more", more(&message2, "/device"), message4.clone(), &good[..1], "bad_form"),
            ("a head with something more", more(&message2, "/head"), message4.clone(), &good[..1], "bad_form"),
            ("message 4 with something more", message2.clone(), more(&message4, ""), &good[..1], "bad_form"),
            ("a draft with something more", message2.clone(), more(&message4, "/draft"), &good[..1], "bad_message"),
            ("a draft of something else", message2.clone(), with(&message4, "/draft/op", "epoch".into()), &good[..1], "bad_message"),
            ("a draft at another place", message2.clone(), with(&message4, "/draft/seq", 2.into()), &good[..1], "bad_message"),
            ("a draft with a proof in it", message2.clone(), with(&message4, "/draft/pop", w.add["body"]["pop"].clone()), &good[..1], "bad_message"),
            ("a challenge of low order", message2.clone(), with(&message4, "/enc", b64(&[0; 32]).into()), &good[..1], "bad_message"),
            ("message 2 without a browser's id", with(&message2, "/device/id", "x".into()), message4.clone(), &good[..1], "bad_message"),
            ("message 2 without a nonce", with(&message2, "/nE", "".into()), message4.clone(), &good[..1], "bad_form"),
            ("message 2 with a negative head", with(&message2, "/head/seq", (-1).into()), message4.clone(), &good[..1], "bad_message"),
        ] {
            assert_eq!(code_of(run(&m2, &m4, chain)), Err(want), "{what}");
        }
        assert_eq!(code_of(ask(code(), keys(), "a\u{202e}b", [0; 32])), Err("bad_form"));
        assert!(Keys::new("x", &[1; 32], &[1; 32]).is_err());
    }

    #[test]
    fn a_token_is_asked_for_with_the_servers_challenge_only() {
        let k = Keys::new("aeaqcaibaeaqcaibaeaqcaibae", &[3; 32], &[4; 32]).unwrap();
        let v = chain_vectors();
        let (id, mac) = ("a".repeat(26), "0".repeat(64));
        let good = format!("1766530000000.{id}.{mac}");
        let sig: [u8; 64] = unb64n(&k.answer(ctx(&v), &good).unwrap().into()).unwrap();
        let signed = format!("sagebrush.e2e.cli-token.v1\n{{\"account\":\"{}\",\"aud\":\"{}\",\"challenge\":\"{good}\",\"expires\":\"1766530000000\",\"signer\":\"{}\"}}", ctx(&v).account, ctx(&v).aud, k.id);
        assert!(crate::chain::verify(&k.sign_public(), signed.as_bytes(), &sig));
        for bad in ["", "sagebrush.e2e.chain.v1\n{}", &format!("0.{id}.{mac}"), &format!("01.{id}.{mac}"), &format!(".{id}.{mac}"), &format!("{}.{id}.{mac}", "1".repeat(17)), &format!("1.{id}.{mac}0"),
            &format!("1.{id}1.{mac}"), &format!("1.{id}.{}", "A".repeat(64)), &format!("1.{id}.{mac}.1"), &format!("1.{}.{mac}", "1".repeat(26)), &format!("{good}\n")] {
            assert_eq!(k.answer(ctx(&v), bad), no("bad_form", "not a command-line device's challenge"), "{bad}");
        }
    }
}
