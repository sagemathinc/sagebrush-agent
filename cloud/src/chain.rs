//! Step 4 (docs/keyring-plan.md): the account's key chain, checked entry by entry. It is an append-only signed log of the
//! account's devices, its recovery key and its epochs; the server stores it and can't forge it. The rules and the names of
//! the refusals are those of the web client (sagebrush: web/workspace/e2e/core/chain.mjs, envelope.mjs, x25519.mjs and
//! web/workspace/fleet/core/canon.mjs, ed25519.mjs), pinned by vectors/chain-replay.json, which that code made. This side
//! only reads a chain. Not wired into the CLI yet (needs the sign-in).
#![allow(dead_code)]

use std::collections::{BTreeMap, HashSet};

use base64::engine::{general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// The two sites. A command line has them built in and takes no other.
pub const AUDIENCES: [&str; 2] = ["https://sagebrush.space", "https://dev.sagebrush.space"];
/// One signed object at most, in bytes, and how deep it nests.
pub const SIGNED_MAX: usize = 1_000_000;
const DEPTH: usize = 32;
/// The largest integer that every side reads the same.
const SAFE: u64 = (1 << 53) - 1;
pub const CHAIN: &str = "sb.e2e-chain.v1";
pub const WRAP: &str = "sb.e2e-wrap.v1";
/// What the signed bytes of a chain's entry begin with.
pub const CHAIN_SIGNED: &str = "sagebrush.e2e.chain.v1";

/// Why something was refused: the web client's name for it, and what it was, never with anything received in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    pub code: &'static str,
    pub what: &'static str,
}
impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.what)
    }
}
impl std::error::Error for Refused {}
pub type Res<T> = Result<T, Refused>;
pub fn no<T>(code: &'static str, what: &'static str) -> Res<T> {
    Err(Refused { code, what })
}

// ---- the canonical bytes of a signed object: sorted keys (by UTF-16 unit), no white space, whole numbers only

/// The canonical text of `v`. (A string here never holds a lone surrogate, which the web client refuses.)
pub fn canon(v: &Value) -> Res<String> {
    let mut out = String::new();
    write_canon(v, 0, &mut out)?;
    if out.len() > SIGNED_MAX { no("limit", "too large") } else { Ok(out) }
}

fn write_canon(v: &Value, depth: usize, out: &mut String) -> Res<()> {
    if depth >= DEPTH && (v.is_array() || v.is_object()) {
        return no("bad_form", "nested too deeply");
    }
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => match n.as_i64().filter(|i| i.unsigned_abs() <= SAFE) {
            Some(i) => out.push_str(&i.to_string()),
            None => return no("bad_form", "a number that isn't a safe integer"),
        },
        Value::String(s) => write_string(s, out),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canon(x, depth + 1, out)?;
            }
            out.push(']');
        }
        Value::Object(o) => {
            let mut keys: Vec<&String> = o.keys().collect();
            keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                write_canon(&o[k], depth + 1, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Received bytes that must be exactly the canonical text of what they say. (So a key given twice, of which a parser keeps
/// one, is refused too.)
pub fn parse_canonical(bytes: &[u8]) -> Res<Value> {
    if bytes.len() > SIGNED_MAX {
        return no("limit", "too large");
    }
    let Ok(text) = std::str::from_utf8(bytes) else { return no("bad_form", "not UTF-8") };
    let Ok(v) = serde_json::from_str::<Value>(text) else { return no("bad_form", "not JSON") };
    if canon(&v)? != text { no("bad_form", "not canonical") } else { Ok(v) }
}

// ---- small forms

/// An object with exactly these keys.
pub fn exact<'a>(v: &'a Value, keys: &[&str], what: &'static str) -> Res<&'a Map<String, Value>> {
    match v.as_object() {
        Some(o) if o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)) => Ok(o),
        _ => no("bad_form", what),
    }
}

/// An id: 16 bytes in lowercase base32, in their one spelling.
pub fn is_id(s: &str) -> bool {
    s.len() == 26 && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7')) && b"aeimquy4".contains(&s.as_bytes()[25])
}

pub fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

/// base64url in its one spelling (no padding, the unused bits zero).
pub fn unb64(v: &Value) -> Res<Vec<u8>> {
    match v.as_str().map(|s| URL_SAFE_NO_PAD.decode(s)) {
        Some(Ok(b)) => Ok(b),
        _ => no("bad_form", "not base64url"),
    }
}
/// The same, of exactly N bytes.
pub fn unb64n<const N: usize>(v: &Value) -> Res<[u8; N]> {
    unb64(v)?.try_into().or(no("bad_form", "a binary value of the wrong length"))
}

/// A whole number from 0 on, that every side reads the same.
fn whole(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| *n <= SAFE)
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

/// A public key's id.
pub fn key_id(alg: &str, raw: &[u8; 32]) -> String {
    let mut b = format!("sagebrush.key.v1\n{alg}\n").into_bytes();
    b.extend_from_slice(raw);
    b64(&sha256(&b)[..16])
}

/// Suite 1 is the only one there is.
fn known_suite(v: &Value) -> Option<u64> {
    v.as_u64().filter(|n| *n == 1)
}

/// A device's name: 1 to 64 characters, no control or format character.
fn is_name(s: &str) -> bool {
    (1..=64).contains(&s.chars().count()) && !s.chars().any(|c| c.is_control() || is_format(c))
}
/// Unicode's format characters (category Cf).
fn is_format(c: char) -> bool {
    matches!(c as u32,
        0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x890..=0x891 | 0x8e2 | 0x180e | 0x200b..=0x200f | 0x202a..=0x202e | 0x2060..=0x2064
        | 0x2066..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0x110bd | 0x110cd | 0x13430..=0x1343f | 0x1bca0..=0x1bca3 | 0x1d173..=0x1d17a | 0xe0001
        | 0xe0020..=0xe007f)
}
/// A label our service gave a machine.
fn is_label(v: &Value) -> bool {
    v.as_str().is_some_and(|s| (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b)))
}

// ---- public keys and signatures: the strict rules, checked here and never left to a library, because libraries differ

/// Little-endian comparison.
fn below(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().rev().lt(b.iter().rev())
}
/// 2^255 - 19, less `k`.
const fn p_less(k: u8) -> [u8; 32] {
    let mut p = [0xff; 32];
    p[0] = 0xed - k;
    p[31] = 0x7f;
    p
}
const P: [u8; 32] = p_less(0);
const P1: [u8; 32] = p_less(1);
const ZERO: [u8; 32] = [0; 32];
const ONE: [u8; 32] = {
    let mut b = [0; 32];
    b[0] = 1;
    b
};
/// The order of Ed25519's group.
const L: [u8; 32] = *b"\xed\xd3\xf5\x5c\x1a\x63\x12\x58\xd6\x9c\xf7\xa2\xde\xf9\xde\x14\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x10";
/// The y of Ed25519's points of order 8.
const Y8: [[u8; 32]; 2] = [
    *b"\x26\xe8\x95\x8f\xc2\xb2\x27\xb0\x45\xc3\xf4\x89\xf2\xef\x98\xf0\xd5\xdf\xac\x05\xd3\xc6\x33\x39\xb1\x38\x02\x88\x6d\x53\xfc\x05",
    *b"\xc7\x17\x6a\x70\x3d\x4d\xd8\x4f\xba\x3c\x0b\x76\x0d\x10\x67\x0f\x2a\x20\x53\xfa\x2c\x39\xcc\xc6\x4e\xc7\xfd\x77\x92\xac\x03\x7a",
];
/// The u of X25519's points of order 8.
const U8: [[u8; 32]; 2] = [
    *b"\xe0\xeb\x7a\x7c\x3b\x41\xb8\xae\x16\x56\xe3\xfa\xf1\x9f\xc4\x6a\xda\x09\x8d\xeb\x9c\x32\xb1\xfd\x86\x62\x05\x16\x5f\x49\xb8\x00",
    *b"\x5f\x9c\x95\xbc\xa3\x50\x8c\x24\xb1\xd0\xb1\x55\x9c\x83\xef\x5b\x04\x44\x5c\xc4\x58\x1c\x8e\x86\xd8\x22\x4e\xdd\xd0\x9f\x11\x57",
];

/// A point's y, and whether its encoding is the one spelling: y below p, and a sign only where x can be other than 0.
fn y_of(point: &[u8; 32]) -> ([u8; 32], bool) {
    let mut y = *point;
    y[31] &= 0x7f;
    let sign = point[31] >> 7 == 1;
    (y, below(&y, &P) && !(sign && (y == ONE || y == P1)))
}

/// An Ed25519 public key that this protocol takes: in its one spelling, and not of small order.
pub fn check_sign_key(raw: [u8; 32]) -> Res<[u8; 32]> {
    let (y, canonical) = y_of(&raw);
    if !canonical || [ZERO, ONE, P1].contains(&y) || Y8.contains(&y) {
        return no("bad_signature", "an unacceptable public key");
    }
    Ok(raw)
}
/// An X25519 public key that this protocol takes: below p, and not one that makes every shared secret zero.
pub fn check_kem_key(raw: [u8; 32]) -> Res<[u8; 32]> {
    if !below(&raw, &P) || [ZERO, ONE, P1].contains(&raw) || U8.contains(&raw) {
        return no("bad_key", "an unacceptable X25519 key");
    }
    Ok(raw)
}

pub fn verify(key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let r: [u8; 32] = sig[..32].try_into().expect("32 bytes");
    let s: [u8; 32] = sig[32..].try_into().expect("32 bytes");
    check_sign_key(*key).is_ok() && y_of(&r).1 && below(&s, &L) && ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key).verify(msg, sig).is_ok()
}

// ---- the signed envelope

/// Whose chain: the site and the account's id.
#[derive(Debug, Clone, Copy)]
pub struct Ctx<'a> {
    pub aud: &'a str,
    pub account: &'a str,
}

pub struct Signer {
    pub recovery: bool,
    pub id: String,
    pub key: String,
}
pub struct Envelope {
    pub signer: Signer,
    pub body: Map<String, Value>,
    /// what every signature in it is over
    pub signed: Vec<u8>,
    pub sig: [u8; 64],
    co_device: Option<[u8; 64]>,
    co_recovery: Option<[u8; 64]>,
}

/// The bytes that whoever signs an envelope signs, and who countersigns it too.
pub fn signed(prefix: &str, signer: &Value, body: &Value) -> Res<Vec<u8>> {
    Ok(format!("{prefix}\n{}\n{}", canon(signer)?, canon(body)?).into_bytes())
}

/// An envelope of the type `kind`: its form, its site and its account, before any signature is checked.
pub fn envelope(bytes: &[u8], ctx: Ctx, kind: &str) -> Res<Envelope> {
    let env = parse_canonical(bytes)?;
    let has_co = env.get("co").is_some();
    let keys = ["v", "type", "signer", "body", "sig", "co"];
    exact(&env, &keys[..if has_co { 6 } else { 5 }], "not an envelope")?;
    let Some(typ) = env["type"].as_str().filter(|_| env["v"].as_u64() == Some(1)) else { return no("bad_form", "not an envelope") };
    let prefix = match typ {
        CHAIN => CHAIN_SIGNED,
        WRAP => "sagebrush.e2e.wrap.v1",
        _ => return no("bad_form", "an unknown type"),
    };
    let s = exact(&env["signer"], &["kind", "id", "alg", "key"], "a bad signer")?;
    let Some(id) = s["id"].as_str().filter(|id| is_id(id) && s["alg"] == "ed25519") else { return no("bad_form", "a bad signer") };
    let recovery = match s["kind"].as_str() {
        Some("device") => false,
        Some("recovery") if typ == CHAIN => true,
        _ => return no("bad_signature", "this type isn't signed by that kind of signer"),
    };
    unb64n::<16>(&s["key"])?;
    let signer = Signer { recovery, id: id.into(), key: s["key"].as_str().unwrap_or_default().into() };
    let Some(body) = env["body"].as_object() else { return no("bad_form", "a body is an object") };
    if body.get("aud").and_then(Value::as_str) != Some(ctx.aud) || !AUDIENCES.contains(&ctx.aud) {
        return no("bad_audience", "another audience");
    }
    if body.get("account").and_then(Value::as_str) != Some(ctx.account) || !is_id(ctx.account) {
        return no("bad_form", "another account");
    }
    let (mut co_device, mut co_recovery) = (None, None);
    if has_co {
        let Some(co) = env["co"].as_object().filter(|c| !c.is_empty()) else { return no("bad_form", "bad countersignatures") };
        for (role, sig) in co {
            match role.as_str() {
                "device" => co_device = Some(unb64n(sig)?),
                "recovery" => co_recovery = Some(unb64n(sig)?),
                _ => return no("bad_form", "an unknown countersigner role"),
            }
        }
    }
    let signed = signed(prefix, &env["signer"], &env["body"])?;
    let sig = unb64n(&env["sig"])?;
    if typ != kind {
        return no("bad_form", if kind == CHAIN { "not a chain entry" } else { "not a wrapper" });
    }
    Ok(Envelope { signer, body: body.clone(), signed, sig, co_device, co_recovery })
}

// ---- the chain

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// text that the device chose itself: never print it as it is
    pub name: String,
    pub kind: String,
    pub sign: [u8; 32],
    pub sign_key: String,
    pub kem: [u8; 32],
    pub kem_key: String,
    /// the positions of the entries that added and removed it
    pub added: u64,
    pub removed: Option<u64>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    pub sign: [u8; 32],
    pub sign_key: String,
    pub kem: [u8; 32],
    pub kem_key: String,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Epoch {
    pub n: u64,
    pub suite: u64,
    /// the commitment to its secret, and its keyring's hash (none for epoch 0)
    pub commit: String,
    pub keyring: Option<String>,
    /// the position of the entry that started it
    pub seq: u64,
}
/// A position on a chain that is known from elsewhere than the server: this device's own record, or what another device said.
/// A chain that isn't an extension of it is refused. Its hash stands for every entry up to it, since each names the one before.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub seq: u64,
    pub hash: String,
    /// (another device may not have said it: the hash decides without it, and only the reason for a refusal is less exact)
    #[serde(default)]
    pub generation: Option<String>,
}

/// A verified chain. Only `replay` and `apply` make one.
#[derive(Debug, Clone)]
pub struct State {
    aud: String,
    account: String,
    seq: u64,
    head: String,
    generation: String,
    devices: BTreeMap<String, Device>,
    recovery: Recovery,
    /// every epoch since the first entry, the last one the current
    epochs: Vec<Epoch>,
    min_suite: u64,
    /// every key there was in this generation
    used: HashSet<String>,
    /// the first entry's position, and every entry's hash from there on
    base: u64,
    hashes: Vec<String>,
}

const KINDS: [&str; 6] = ["browser", "app", "cli", "vm", "computer", "provisioned"];

struct Enrolled {
    id: String,
    name: String,
    kind: String,
    sign: [u8; 32],
    kem: [u8; 32],
}
/// A device's record. A command line and a provisioned machine join only by an `add`: a device that the account had let them in.
fn device(v: &Value, by_add: bool) -> Res<Enrolled> {
    let bad = "a bad device";
    let d = exact(v, &["id", "name", "kind", "sign", "kem"], bad)?;
    let text = |k: &str| d[k].as_str().unwrap_or_default().to_string();
    let (id, name, kind) = (text("id"), text("name"), text("kind"));
    if !is_id(&id) || !is_name(&name) || !KINDS.contains(&kind.as_str()) {
        return no("bad_form", bad);
    }
    if !by_add && ["provisioned", "cli"].contains(&kind.as_str()) {
        return no("bad_form", "a device of that kind joins only by an add");
    }
    Ok(Enrolled { id, name, kind, sign: check_sign_key(unb64n(&d["sign"])?)?, kem: check_kem_key(unb64n(&d["kem"])?)? })
}
/// Whether `v` is a device's record that an add may have.
pub fn check_device(v: &Value) -> Res<()> {
    device(v, true).map(|_| ())
}
fn recovery(v: &Value) -> Res<([u8; 32], [u8; 32])> {
    let r = exact(v, &["sign", "kem"], "a bad recovery key")?;
    Ok((check_sign_key(unb64n(&r["sign"])?)?, check_kem_key(unb64n(&r["kem"])?)?))
}
fn proof(v: &Value) -> Res<()> {
    let p = exact(v, &["enc", "mac"], "a bad proof of possession")?;
    unb64n::<32>(&p["enc"])?;
    unb64n::<32>(&p["mac"])?;
    Ok(())
}
/// What a provisioned machine's add says about it besides.
fn provisioned(v: &Value) -> Res<()> {
    let bad = "a bad provisioned add";
    let p = exact(v, &["reservation", "instance", "retire_on", "approved"], bad)?;
    let retires = p["retire_on"] == "reservation-retired";
    if !is_label(&p["reservation"]) || !(p["instance"].is_null() || is_label(&p["instance"])) || !(p["retire_on"].is_null() || retires) {
        return no("bad_form", bad);
    }
    match p["approved"].as_str() {
        Some("card") => Ok(()),
        Some("start") if retires => Ok(()),
        Some("start") => no("bad_form", "an add at Start carries the retirement policy"),
        _ => no("bad_form", bad),
    }
}
/// The epoch that an entry starts. `n`: which one it must be; None: any from 1 on (a reset read without what was before it).
fn epoch(v: &Value, n: Option<u64>, min_suite: u64, seq: u64) -> Res<Epoch> {
    let e = exact(v, &["n", "suite", "commit", "keyring"], "a bad epoch")?;
    let Some(n) = whole(&e["n"]).filter(|x| n.map_or(*x >= 1, |n| n == *x)) else { return no("bad_epoch", "not the next epoch") };
    let Some(suite) = known_suite(&e["suite"]) else { return no("bad_suite", "an unknown suite") };
    if suite < min_suite {
        return no("bad_suite", "below the account's minimum suite");
    }
    let commit = b64(&unb64n::<32>(&e["commit"])?);
    let keyring = match n {
        0 if e["keyring"].is_null() => None,
        0 => return no("bad_form", "epoch 0 has no keyring"),
        _ => Some(b64(&unb64n::<32>(&exact(&e["keyring"], &["hash"], "a bad keyring")?["hash"])?)),
    };
    Ok(Epoch { n, suite, commit, keyring, seq })
}

/// Each entry's own fields.
fn fields(op: &str) -> Option<&'static [&'static str]> {
    Some(match op {
        "genesis" | "recover" => &["device", "recovery", "epoch"],
        "add" => &["device", "pop"],
        "remove" => &["remove", "epoch"],
        "epoch" => &["epoch"],
        "replace-recovery" => &["recovery", "pop"],
        "min-suite" => &["min_suite"],
        "reset" => &["generation", "device", "recovery", "epoch", "min_suite"],
        _ => return None,
    })
}
fn entry_form(body: &Map<String, Value>, op: &str, extra: &[&str]) -> Res<()> {
    let bad = no("bad_form", "a bad entry");
    let Some(own) = fields(op) else { return bad };
    let mut want = ["aud", "account", "seq", "prev", "op"].iter().chain(own).chain(extra);
    if body.len() == 5 + own.len() + extra.len() && want.all(|k| body.contains_key(*k)) { Ok(()) } else { bad }
}
/// The countersignatures that an entry must have, exactly: each by the key it introduces.
fn countersigned(p: &Envelope, op: &str) -> Res<()> {
    let (by_device, by_recovery) = match op {
        "genesis" | "replace-recovery" => (false, true),
        "add" => (true, false),
        "recover" | "reset" => (true, true),
        _ => (false, false),
    };
    if p.co_device.is_some() != by_device || p.co_recovery.is_some() != by_recovery {
        return no("bad_form", "the wrong countersignatures");
    }
    if let Some(sig) = &p.co_device {
        if !verify(&device(&p.body["device"], op == "add")?.sign, &p.signed, sig) {
            return no("bad_signature", "a countersignature");
        }
    }
    if let Some(sig) = &p.co_recovery {
        if !verify(&recovery(&p.body["recovery"])?.0, &p.signed, sig) {
            return no("bad_signature", "a countersignature");
        }
    }
    Ok(())
}

impl State {
    pub fn seq(&self) -> u64 {
        self.seq
    }
    pub fn head(&self) -> &str {
        &self.head
    }
    pub fn generation(&self) -> &str {
        &self.generation
    }
    pub fn account(&self) -> &str {
        &self.account
    }
    pub fn recovery(&self) -> &Recovery {
        &self.recovery
    }
    /// The current epoch.
    pub fn epoch(&self) -> &Epoch {
        self.epochs.last().expect("a chain has an epoch")
    }
    /// The epoch current at position `seq`.
    pub fn epoch_at(&self, seq: u64) -> Option<&Epoch> {
        self.epochs.iter().rev().find(|e| e.seq <= seq)
    }
    /// Epoch `n`, while the entry that started it is in the chain.
    pub fn epoch_n(&self, n: u64) -> Option<&Epoch> {
        self.epochs.iter().find(|e| e.n == n)
    }
    /// Every device there was, by its id.
    pub fn devices(&self) -> &BTreeMap<String, Device> {
        &self.devices
    }
    /// A device that is the account's at the head.
    pub fn device(&self, id: &str) -> Option<&Device> {
        self.devices.get(id).filter(|d| d.removed.is_none())
    }
    /// The same chain, but for the current epoch's keyring: a chain that no honest device makes.
    #[cfg(test)]
    pub fn with_keyring(mut self, hash: String) -> State {
        self.epochs.last_mut().expect("a chain has an epoch").keyring = Some(hash);
        self
    }
    /// The same account in a later epoch, with none of those before it on the chain, as when it begins at a reset.
    #[cfg(test)]
    pub fn in_epoch(mut self, n: u64, commit: String, keyring: String) -> State {
        self.epochs = vec![Epoch { n, suite: 1, commit, keyring: Some(keyring), seq: self.seq }];
        self
    }
    pub fn pin(&self) -> Pin {
        Pin { seq: self.seq, hash: self.head.clone(), generation: Some(self.generation.clone()) }
    }

    /// Refuse a chain that isn't an extension of `pin`.
    pub fn check_pin(&self, pin: &Pin) -> Res<()> {
        if pin.generation.as_ref().is_some_and(|g| *g != self.generation) {
            return no("chain_reset", "the chain was reset since this pin");
        }
        if pin.seq > self.seq {
            return no("chain_fork", "a rollback");
        }
        let at = pin.seq.checked_sub(self.base).and_then(|i| self.hashes.get(i as usize));
        if at == Some(&pin.hash) { Ok(()) } else { no("chain_fork", "a fork") }
    }

    fn fresh(&mut self, alg: &str, id: &str) -> Res<()> {
        if self.used.insert(format!("{alg}:{id}")) { Ok(()) } else { no("key_reused", "a key this account has used before") }
    }
    fn enroll(&mut self, d: Enrolled, seq: u64) -> Res<()> {
        if self.devices.contains_key(&d.id) {
            return no("key_reused", "a device id this account has used before");
        }
        let (sign_key, kem_key) = (key_id("ed25519", &d.sign), key_id("x25519", &d.kem));
        self.fresh("ed25519", &sign_key)?;
        self.fresh("x25519", &kem_key)?;
        self.devices.insert(d.id, Device { name: d.name, kind: d.kind, sign: d.sign, sign_key, kem: d.kem, kem_key, added: seq, removed: None });
        Ok(())
    }
    fn set_recovery(&mut self, (sign, kem): ([u8; 32], [u8; 32])) -> Res<()> {
        let (sign_key, kem_key) = (key_id("ed25519", &sign), key_id("x25519", &kem));
        self.fresh("ed25519", &sign_key)?;
        self.fresh("x25519", &kem_key)?;
        self.recovery = Recovery { sign, sign_key, kem, kem_key };
        Ok(())
    }
    /// A chain's beginning, at a genesis or a reset, before what its first entry says is taken in.
    fn empty(ctx: Ctx, base: u64, generation: String, min_suite: u64) -> State {
        let recovery = Recovery { sign: ZERO, sign_key: String::new(), kem: ZERO, kem_key: String::new() };
        State {
            aud: ctx.aud.into(), account: ctx.account.into(), seq: base, head: String::new(), generation, devices: BTreeMap::new(), recovery, epochs: vec![], min_suite,
            used: HashSet::new(), base, hashes: vec![],
        }
    }
    fn begin(&mut self, body: &Map<String, Value>, n: Option<u64>, seq: u64) -> Res<()> {
        self.enroll(device(&body["device"], false)?, seq)?;
        self.set_recovery(recovery(&body["recovery"])?)?;
        self.epochs.push(epoch(&body["epoch"], n, self.min_suite, seq)?);
        Ok(())
    }
}

/// Check one entry against the chain so far (None: it is the first), and take it in. A refusal gives up the chain.
pub fn apply(state: Option<State>, bytes: &[u8], ctx: Ctx) -> Res<State> {
    if state.as_ref().is_some_and(|s| s.aud != ctx.aud || s.account != ctx.account) {
        return no("bad_form", "not this chain");
    }
    let p = envelope(bytes, ctx, CHAIN)?;
    let body = &p.body;
    let op = body.get("op").and_then(Value::as_str).unwrap_or_default();
    let machine = op == "add" && body.get("device").is_some_and(|d| d["kind"] == "provisioned");
    entry_form(body, op, if machine { &["provisioned"] } else { &[] })?;
    if state.is_some() == (op == "genesis") {
        return no("bad_form", if state.is_some() { "one genesis" } else { "a chain starts with genesis" });
    }
    let seq = state.as_ref().map_or(0, |s| s.seq + 1);
    if whole(&body["seq"]) != Some(seq) || body["prev"] != state.as_ref().map_or("", |s| s.head()) {
        return no("chain_fork", "not the next entry");
    }

    // (who signed it, by the chain just before this entry)
    let by_recovery = ["recover", "reset"].contains(&op);
    let raw = match &state {
        None => {
            if p.signer.recovery || body["device"]["id"] != p.signer.id.as_str() {
                return no("bad_form", "genesis is signed by its device");
            }
            device(&body["device"], false)?.sign
        }
        Some(s) if p.signer.recovery => {
            if !by_recovery {
                return no("bad_signature", "the recovery key signs only a recovery or a reset");
            }
            if p.signer.id != s.account || p.signer.key != s.recovery.sign_key {
                return no("bad_signature", "not the current recovery key");
            }
            s.recovery.sign
        }
        Some(s) => {
            if by_recovery {
                return no("bad_signature", "only the recovery key signs a recovery or a reset");
            }
            let Some(d) = s.device(&p.signer.id).filter(|d| d.sign_key == p.signer.key) else { return no("device_unknown", "not a current device") };
            if d.kind == "provisioned" {
                return no("provisioned_signer", "a provisioned device signs no chain entry");
            }
            d.sign
        }
    };
    if p.signer.key != key_id("ed25519", &raw) {
        return no("bad_signature", "the signer's key id");
    }
    if !verify(&raw, &p.signed, &p.sig) {
        return no("bad_signature", "the signature");
    }
    countersigned(&p, op)?;

    let head = b64(&sha256(&p.signed));
    let mut next = match state {
        None => {
            let mut s = State::empty(ctx, 0, head.clone(), 1);
            s.begin(body, Some(0), 0)?;
            s
        }
        Some(s) if op == "reset" => {
            let Some(generation) = body["generation"].as_str().filter(|g| is_id(g) && *g != s.generation) else { return no("bad_form", "a reset names a fresh generation") };
            if whole(&body["min_suite"]) != Some(s.min_suite) {
                return no("bad_suite", "a reset carries the minimum suite exactly");
            }
            // (a new beginning: no old device, and the positions and the epochs' numbers go on)
            let mut r = State::empty(ctx, seq, generation.into(), s.min_suite);
            r.begin(body, Some(s.epoch().n + 1), seq)?;
            r
        }
        Some(mut s) => {
            let n = Some(s.epoch().n + 1);
            match op {
                "add" => {
                    proof(&body["pop"])?;
                    if machine {
                        provisioned(&body["provisioned"])?;
                    }
                    s.enroll(device(&body["device"], true)?, seq)?;
                }
                "remove" => {
                    let id = body["remove"].as_str().unwrap_or_default();
                    let Some(d) = s.devices.get_mut(id).filter(|d| d.removed.is_none()) else { return no("device_unknown", "not a current device") };
                    if id == p.signer.id {
                        return no("bad_form", "a device can't remove itself");
                    }
                    d.removed = Some(seq);
                    s.epochs.push(epoch(&body["epoch"], n, s.min_suite, seq)?);
                }
                "epoch" => s.epochs.push(epoch(&body["epoch"], n, s.min_suite, seq)?),
                "recover" => s.begin(body, n, seq)?,
                "replace-recovery" => {
                    proof(&body["pop"])?;
                    s.set_recovery(recovery(&body["recovery"])?)?;
                }
                _ => match known_suite(&body["min_suite"]) {
                    Some(m) if m > s.min_suite && m <= s.epoch().suite => s.min_suite = m,
                    _ => return no("bad_suite", "the minimum suite only rises, to a suite in use"),
                },
            }
            s
        }
    };
    next.seq = seq;
    next.hashes.push(head.clone());
    next.head = head;
    Ok(next)
}

/// A chain's beginning whose first entry is a reset, the ones before it gone. Who signed it can't be checked any more (the
/// recovery key before it), so it is worth nothing until a known position on the chain says that it is the account's.
fn from_reset(bytes: &[u8], ctx: Ctx) -> Res<State> {
    let p = envelope(bytes, ctx, CHAIN)?;
    let bad = no("bad_form", "not a reset");
    if entry_form(&p.body, "reset", &[]).is_err() || !p.signer.recovery || p.signer.id != ctx.account || !p.body["prev"].is_string() {
        return bad;
    }
    let (Some(seq), Some(generation)) = (whole(&p.body["seq"]).filter(|n| *n >= 1), p.body["generation"].as_str().filter(|g| is_id(g))) else { return bad };
    countersigned(&p, "reset")?;
    let Some(min_suite) = known_suite(&p.body["min_suite"]) else { return no("bad_suite", "an unknown suite") };
    let mut s = State::empty(ctx, seq, generation.into(), min_suite);
    s.begin(&p.body, None, seq)?;
    s.head = b64(&sha256(&p.signed));
    s.hashes.push(s.head.clone());
    Ok(s)
}

/// Check a whole chain, from its genesis or from a reset on. `known`: a position that must be on it. Without one (this device
/// has seen no chain of the account, and nobody told it of one) any chain that verifies is taken, also one that the server made
/// up; and one that begins at a reset is refused.
pub fn replay<'a>(entries: impl IntoIterator<Item = &'a [u8]>, ctx: Ctx, known: Option<&Pin>) -> Res<State> {
    let mut entries = entries.into_iter();
    let Some(first) = entries.next() else { return no("bad_form", "an empty chain") };
    let mut state = if envelope(first, ctx, CHAIN)?.body.get("op").is_some_and(|o| o == "reset") {
        if known.is_none() {
            return no("chain_unanchored", "a chain without its beginning, and nothing to know it by");
        }
        from_reset(first, ctx)?
    } else {
        apply(None, first, ctx)?
    };
    for e in entries {
        state = apply(Some(state), e, ctx)?;
    }
    if let Some(known) = known {
        state.check_pin(known)?;
    }
    Ok(state)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn vectors() -> Value {
        serde_json::from_str(include_str!("../vectors/chain-replay.json")).unwrap()
    }
    pub fn text(v: &Value) -> &str {
        v.as_str().unwrap()
    }
    pub fn list(v: &Value) -> &[Value] {
        v.as_array().unwrap()
    }
    pub fn ctx(v: &Value) -> Ctx<'_> {
        Ctx { aud: text(&v["aud"]), account: text(&v["account"]) }
    }
    pub fn entries(v: &Value) -> Vec<&[u8]> {
        list(&v["entries"]).iter().map(|e| text(&e["text"]).as_bytes()).collect()
    }
    fn pin(v: &Value) -> Option<Pin> {
        serde_json::from_value(v.clone()).unwrap()
    }
    /// What the vectors say of a state.
    fn summary(s: &State) -> Value {
        let mut devices: Vec<_> = s.devices.iter().collect();
        devices.sort_by_key(|(_, d)| d.added);
        let devices: Vec<Value> = devices.iter().map(|(id, d)| serde_json::json!({ "id": id, "kind": d.kind, "signKey": d.sign_key, "kemKey": d.kem_key, "added": d.added, "removed": d.removed })).collect();
        serde_json::json!({ "seq": s.seq, "head": s.head, "generation": s.generation, "epoch": s.epoch().n, "minSuite": s.min_suite, "recoverySignKey": s.recovery.sign_key, "devices": devices })
    }

    #[test]
    fn a_chain_replays_to_what_the_site_says() {
        let all = vectors();
        for (v, count) in [(&all, 6), (&all["second"], 8)] {
            let mut state = None;
            let entries = list(&v["entries"]);
            assert_eq!(entries.len(), count);
            for e in entries {
                let s = apply(state, text(&e["text"]).as_bytes(), ctx(&all)).unwrap_or_else(|r| panic!("{}: {r:?}", e["op"]));
                assert_eq!(summary(&s), e["state"], "after {}", e["op"]);
                state = Some(s);
            }
            assert_eq!(state.unwrap().pin(), pin(&v["pin"]).unwrap());
        }
    }

    #[test]
    fn what_the_site_refuses_is_refused_for_the_same_reason() {
        let all = vectors();
        for (v, count) in [(&all, 15), (&all["second"], 51)] {
            let good = entries(v);
            assert_eq!(list(&v["negatives"]).len(), count);
            for n in list(&v["negatives"]) {
                let (from, prefix) = (n["from"].as_u64().unwrap_or(0) as usize, n["prefix"].as_u64().unwrap() as usize);
                let then = n["then"].as_array().map(Vec::as_slice).unwrap_or_default().iter().map(|t| text(t).as_bytes());
                let ctx = Ctx { aud: n["aud"].as_str().unwrap_or(ctx(&all).aud), ..ctx(&all) };
                let known = pin(&n["anchor"]).or(pin(&n["pin"]));
                let r = replay(good[from..prefix].iter().copied().chain(then), ctx, known.as_ref()).map(|s| s.seq).map_err(|r| r.code);
                // (the site has one name for an anchor that isn't the reset's own place: here it is a known position like any other)
                let want = match text(&n["note"]) {
                    "an anchor of another hash" | "an anchor of another position" => "chain_fork",
                    "an anchor of another generation" => "chain_reset",
                    _ => text(&n["expect"]),
                };
                assert_eq!(r, Err(want), "{}", n["note"]);
            }
        }
    }

    #[test]
    fn a_chain_read_from_its_reset_on() {
        let all = vectors();
        let v = &all["second"];
        let good = entries(v);
        let reset = v["reset"].as_u64().unwrap() as usize;
        let last = &list(&v["entries"]).last().unwrap()["state"];
        let whole = replay(good.iter().copied(), ctx(&all), None).unwrap();
        assert_eq!(summary(&whole), *last);
        // (known by the reset's own place, or by any after it, with its generation or without)
        for (i, h) in whole.hashes.iter().enumerate() {
            for generation in [Some(whole.generation.clone()), None] {
                let known = Pin { seq: whole.base + i as u64, hash: h.clone(), generation };
                assert_eq!(summary(&replay(good[reset..].iter().copied(), ctx(&all), Some(&known)).unwrap()), *last, "{known:?}");
                assert_eq!(summary(&replay(good.iter().copied(), ctx(&all), Some(&known)).unwrap()), *last, "{known:?}");
                // (a chain that somebody else made up doesn't have it: here the vectors' other one)
                assert!(replay(entries(&all), ctx(&all), Some(&known)).is_err(), "{known:?}");
                let changed = Pin { hash: b64(&[1; 32]), ..known };
                assert_eq!(replay(good[reset..].iter().copied(), ctx(&all), Some(&changed)).map(|_| ()), no("chain_fork", "a fork"));
            }
        }
        // (a place before the reset can't be found on a chain that begins there)
        let before = replay(good[..reset].iter().copied(), ctx(&all), None).unwrap().pin();
        assert_eq!(replay(good[reset..].iter().copied(), ctx(&all), Some(&before)).map_err(|r| r.code).map(|_| ()), Err("chain_reset"));
        assert_eq!(replay(good[reset..].iter().copied(), ctx(&all), Some(&Pin { generation: None, ..before })).map(|_| ()), no("chain_fork", "a fork"));
        assert_eq!(replay([], ctx(&all), None).map(|_| ()), no("bad_form", "an empty chain"));
    }

    #[test]
    fn an_entry_of_another_chain_isnt_taken() {
        let all = vectors();
        let good = entries(&all);
        let s = apply(None, good[0], ctx(&all)).unwrap();
        let other = Ctx { aud: AUDIENCES[0], ..ctx(&all) };
        assert_eq!(apply(Some(s), good[1], other).map(|_| ()), no("bad_form", "not this chain"));
        // (a wrapper is signed by a device too, but is no entry)
        let s = apply(None, good[0], ctx(&all)).unwrap();
        assert_eq!(apply(Some(s), text(&list(&all["wrappers"])[0]["text"]).as_bytes(), ctx(&all)).map(|_| ()), no("bad_form", "not a chain entry"));
    }

    #[test]
    fn one_spelling_only() {
        let nested = |n: usize| [vec!["["; n], vec!["]"; n]].concat().concat();
        for ok in ["null", "true", "0", "-1", "9007199254740991", r#""\"\\\b\t\n\f\r\u0001\u001f/ é😀""#, "\"\u{7f}\u{2028}\"", r#"{"a":[1,"",{}],"b":null}"#, "{\"\u{10000}\":1,\"\u{e000}\":2}", &nested(32)] {
            assert_eq!(parse_canonical(ok.as_bytes()).and_then(|v| canon(&v)).as_deref(), Ok(ok));
        }
        for bad in ["", " 1", "1 ", "1.0", "1e2", "-0", "01", "9007199254740992", "-9007199254740992", "18446744073709551616", r#""\u0041""#, r#""\u001F""#, r#""\/""#, r#""\ud800""#, r#"{"b":1,"a":2}"#,
            r#"{"a":1,"a":1}"#, r#"{"a":1,"a":2}"#, r#"{"a": 1}"#, "\u{feff}1", "{\"\u{e000}\":1,\"\u{10000}\":2}", "nul", &nested(33)] {
            assert_eq!(parse_canonical(bad.as_bytes()).map_err(|r| r.code), Err("bad_form"), "{bad}");
        }
        assert_eq!(parse_canonical(b"\"\xff\"").map_err(|r| r.code), Err("bad_form"));
        let long = |n: usize| format!("\"{}\"", "x".repeat(n - 2));
        assert!(parse_canonical(long(SIGNED_MAX).as_bytes()).is_ok());
        assert_eq!(parse_canonical(long(SIGNED_MAX + 1).as_bytes()).map_err(|r| r.code), Err("limit"));
        for (s, ok) in [("AA", true), ("AB", false), ("AA==", false), ("A", false), ("+A", false), ("_w", true)] {
            assert_eq!(unb64(&s.into()).is_ok(), ok, "{s}");
        }
        for (s, ok) in [("aaaaaaaaaaaaaaaaaaaaaaaaaa", true), ("aaaaaaaaaaaaaaaaaaaaaaaaab", false), ("aaaaaaaaaaaaaaaaaaaaaaaaa", false), ("Aaaaaaaaaaaaaaaaaaaaaaaaaa", false), ("1aaaaaaaaaaaaaaaaaaaaaaaaa", false)] {
            assert_eq!(is_id(s), ok, "{s}");
        }
    }

    #[test]
    fn the_strict_rules_for_keys_and_signatures() {
        let with_sign = |mut b: [u8; 32]| { b[31] |= 0x80; b };
        for y in [ZERO, ONE, P1, Y8[0], Y8[1], P] {
            for k in [y, with_sign(y)] {
                assert!(check_sign_key(k).is_err(), "{k:?}");
            }
        }
        // (at y = 1 and p - 1 a set sign is a second spelling, and y >= p always is one)
        for (y, ok) in [(ONE, true), (with_sign(ONE), false), (P1, true), (with_sign(P1), false), (P, false), ([0xff; 32], false), (ZERO, true), (with_sign(ZERO), true)] {
            assert_eq!(y_of(&y).1, ok, "{y:?}");
        }
        for u in [ZERO, ONE, P1, U8[0], U8[1], P, with_sign(p_less(2)), [0xff; 32]] {
            assert!(check_kem_key(u).is_err(), "{u:?}");
        }
        assert!(check_kem_key(p_less(2)).is_ok() && check_kem_key([9; 32]).is_ok());
        // (each constant is what it says: the library finds every one of the u's to give no shared secret)
        for u in [ZERO, ONE, P1, U8[0], U8[1]] {
            assert!(!x25519_dalek::StaticSecret::from([7; 32]).diffie_hellman(&u.into()).was_contributory(), "{u:?}");
        }

        use ring::signature::KeyPair;
        let k = ring::signature::Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let (key, sig): ([u8; 32], [u8; 64]) = (k.public_key().as_ref().try_into().unwrap(), k.sign(b"m").as_ref().try_into().unwrap());
        assert!(verify(&key, b"m", &sig) && !verify(&key, b"n", &sig));
        // (S + L: the same equation, in a second spelling)
        let mut more = sig;
        let mut carry = 0u16;
        for (s, l) in more[32..].iter_mut().zip(L) {
            carry += u16::from(*s) + u16::from(l);
            *s = carry as u8;
            carry >>= 8;
        }
        assert!(!verify(&key, b"m", &more));
        assert!(!below(&L, &L) && below(&ZERO, &L));
        // (a key of small order takes R = 0, S = 0 for any message, by some libraries)
        let mut forged = [0; 64];
        forged[0] = 1;
        assert!(!verify(&ONE, b"m", &forged));
    }
}
