//! Sealing parts and naming objects.
//!
//! Production uses the rustic_core fork's `seal_extension` (zstd, then AES-256-CTR with Poly1305-AES under the volume's
//! master key) and `extension_mac` (an HMAC subkey per domain). They are not yet on the fork revision `cloud/` pins,
//! so phase 1 uses [`TestSealer`], which has the same interface and the same failure behaviour: a part that doesn't
//! open (a wrong key, a flipped bit, truncation) is an error, never bytes.
//!
//! **Plaintext caps.** Production compresses before it encrypts, so a key holder can seal a tiny part that expands to
//! gigabytes (a decompression bomb), or to millions of identical records. `open` therefore takes the largest plaintext
//! the caller accepts and must refuse anything larger WITHOUT producing more than that (a bounded decoder, never "decompress,
//! then check"). [`CompressingSealer`] is the test stand-in for that path.

#[cfg(any(test, feature = "test-sealer"))]
use hmac::{Hmac, Mac};
#[cfg(any(test, feature = "test-sealer"))]
use sha2::{Digest, Sha256};
use std::fmt;

#[cfg(any(test, feature = "test-sealer"))]
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealError;

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a sealed part failed to open (bad MAC, wrong key or truncated)")
    }
}

impl std::error::Error for SealError {}

/// What a sealed object is and where it belongs: the context it is sealed under. The production sealer derives its key
/// from the context (the fork's `seal_extension(context, ..)`), and the test sealers bind it into the MAC, so an object
/// opens only under the context it was sealed with:
/// - the manifest: `sbx/search/manifest`;
/// - a segment's footer: `sbx/search/footer\0<segment name>`;
/// - a segment's part: `sbx/search/part\0<segment name>\0<offset>` (its byte offset in the segment, in decimal).
///
/// So a part opens only at its own offset in its own segment, and a segment copied under another name fails its
/// footer's MAC. Contexts are canonical: a segment name is checked to be exactly `seg/` and 64 lowercase hex digits
/// (no `\0`, nothing ambiguous) and an offset is a u64 in decimal, so two different (name, offset) pairs never make
/// the same context.
///
/// What this does NOT cover: a key holder (a VM, any writer) can seal a valid object under any context. Binding stops
/// swaps by the storage provider and accidental mix-ups; a hostile key holder is bounded by the decoder's limits and,
/// for the manifest, by the plans doc's Q4. It also relies on segment names never being reused (they are MACs of fresh
/// random ids, and retention must keep it so).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SealContext(String);

impl SealContext {
    pub fn manifest() -> SealContext {
        SealContext("sbx/search/manifest".to_string())
    }

    /// A segment's footer; None if `segment` isn't a valid segment name.
    pub fn footer(segment: &str) -> Option<SealContext> {
        crate::manifest::valid_segment_name(segment).then(|| SealContext(format!("sbx/search/footer\0{segment}")))
    }

    /// A segment's part at byte `offset`; None if `segment` isn't a valid segment name.
    pub fn part(segment: &str, offset: u64) -> Option<SealContext> {
        crate::manifest::valid_segment_name(segment)
            .then(|| SealContext(format!("sbx/search/part\0{segment}\0{offset}")))
    }

    /// The context string (what the production sealer passes to the fork as `context`).
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub trait Sealer {
    /// Encrypts and authenticates one object under `ctx`.
    fn seal(&self, ctx: &SealContext, plain: &[u8]) -> Vec<u8>;
    /// Checks (under `ctx`), decrypts and decompresses one object, refusing (without producing more) any plaintext
    /// over `max_plain`. An object sealed under another context fails, like a wrong key.
    fn open(&self, ctx: &SealContext, sealed: &[u8], max_plain: usize) -> Result<Vec<u8>, SealError>;
    /// A keyed name: reveals nothing about `data` to anyone without the key.
    fn name_mac(&self, domain: &str, data: &[u8]) -> [u8; 32];
}

/// A test-only sealer: an HMAC-SHA256 keystream and an HMAC-SHA256 tag (encrypt-then-MAC). NOT the production format,
/// and its IV is deterministic, so it exists only in tests and behind the off-by-default `test-sealer` feature.
#[cfg(any(test, feature = "test-sealer"))]
pub struct TestSealer {
    key: [u8; 32],
}

#[cfg(any(test, feature = "test-sealer"))]
const VERSION: u8 = 2;
#[cfg(any(test, feature = "test-sealer"))]
const IV: usize = 16;
#[cfg(any(test, feature = "test-sealer"))]
const TAG: usize = 16;

#[cfg(any(test, feature = "test-sealer"))]
impl TestSealer {
    pub fn new(key: [u8; 32]) -> TestSealer {
        TestSealer { key }
    }

    fn subkey(&self, domain: &str) -> [u8; 32] {
        let mut m = HmacSha256::new_from_slice(&self.key).unwrap();
        m.update(b"sb cloud extension key v1\0");
        m.update(domain.as_bytes());
        m.finalize().into_bytes().into()
    }

    fn keystream(&self, iv: &[u8], n: usize) -> Vec<u8> {
        let k = self.subkey("test-seal-enc");
        let mut out = Vec::with_capacity(n + 32);
        let mut ctr = 0u64;
        while out.len() < n {
            let mut m = HmacSha256::new_from_slice(&k).unwrap();
            m.update(iv);
            m.update(&ctr.to_le_bytes());
            out.extend_from_slice(&m.finalize().into_bytes());
            ctr += 1;
        }
        out.truncate(n);
        out
    }

    fn tag(&self, ctx: &SealContext, iv_ct: &[u8]) -> [u8; TAG] {
        // (the context goes into the MAC's key, as the production sealer derives its key from it)
        let mut m = HmacSha256::new_from_slice(&self.subkey(&format!("test-seal-mac\0{}", ctx.as_str()))).unwrap();
        m.update(iv_ct);
        m.finalize().into_bytes()[..TAG].try_into().unwrap()
    }
}

#[cfg(any(test, feature = "test-sealer"))]
impl Sealer for TestSealer {
    fn seal(&self, ctx: &SealContext, plain: &[u8]) -> Vec<u8> {
        // (a deterministic IV from the plaintext: fine for a test sealer, where nothing is secret)
        let iv: [u8; IV] = Sha256::digest(plain)[..IV].try_into().unwrap();
        let mut out = Vec::with_capacity(1 + IV + plain.len() + TAG);
        out.push(VERSION);
        out.extend_from_slice(&iv);
        out.extend(plain.iter().zip(self.keystream(&iv, plain.len())).map(|(p, k)| p ^ k));
        let tag = self.tag(ctx, &out[1..]);
        out.extend_from_slice(&tag);
        out
    }

    fn open(&self, ctx: &SealContext, sealed: &[u8], max_plain: usize) -> Result<Vec<u8>, SealError> {
        if sealed.len() < 1 + IV + TAG || sealed[0] != VERSION || sealed.len() - 1 - IV - TAG > max_plain {
            return Err(SealError);
        }
        let (body, tag) = sealed.split_at(sealed.len() - TAG);
        // (constant time doesn't matter for a test sealer)
        if self.tag(ctx, &body[1..]) != tag {
            return Err(SealError);
        }
        let (iv, ct) = body[1..].split_at(IV);
        Ok(ct.iter().zip(self.keystream(iv, ct.len())).map(|(c, k)| c ^ k).collect())
    }

    fn name_mac(&self, domain: &str, data: &[u8]) -> [u8; 32] {
        let mut m = HmacSha256::new_from_slice(&self.subkey(domain)).unwrap();
        m.update(data);
        m.finalize().into_bytes().into()
    }
}

/// A test-only stand-in for production's compress-then-encrypt: TestSealer's encryption over a tiny LZ-style stream
/// of tokens, `0 len bytes` (a literal) and `1 dist count` (copy `count` bytes from `dist` back, overlapping allowed),
/// varints throughout. `seal` writes literals; [`CompressingSealer::seal_stream`] seals any stream, so a test can build
/// a bomb (a repeat of 4 GiB) or a block of a million identical records in a few bytes, exactly as a key holder could
/// with zstd. `open` decodes with the cap enforced on every token: it never produces more than `max_plain`.
#[cfg(any(test, feature = "test-sealer"))]
pub struct CompressingSealer {
    inner: TestSealer,
}

#[cfg(any(test, feature = "test-sealer"))]
impl CompressingSealer {
    pub fn new(key: [u8; 32]) -> CompressingSealer {
        CompressingSealer { inner: TestSealer::new(key) }
    }

    /// Seals a raw token stream (a test builds bombs with this).
    pub fn seal_stream(&self, ctx: &SealContext, stream: &[u8]) -> Vec<u8> {
        self.inner.seal(ctx, stream)
    }
}

#[cfg(any(test, feature = "test-sealer"))]
fn stream_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for k in 0..10 {
        let byte = *b.get(*i)?;
        *i += 1;
        v |= ((byte & 0x7f) as u64).checked_shl(7 * k)?;
        if byte & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

#[cfg(any(test, feature = "test-sealer"))]
impl Sealer for CompressingSealer {
    fn seal(&self, ctx: &SealContext, plain: &[u8]) -> Vec<u8> {
        let mut stream = vec![0u8];
        crate::format::put_varint(&mut stream, plain.len() as u64);
        stream.extend_from_slice(plain);
        self.inner.seal(ctx, &stream)
    }

    fn open(&self, ctx: &SealContext, sealed: &[u8], max_plain: usize) -> Result<Vec<u8>, SealError> {
        // the sealed stream itself is at most a sealed part's size; the cap is on what it expands to
        let stream = self.inner.open(ctx, sealed, usize::MAX)?;
        let mut out: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < stream.len() {
            let tag = stream[i];
            i += 1;
            match tag {
                0 => {
                    let n = stream_varint(&stream, &mut i).ok_or(SealError)? as usize;
                    let lit = stream.get(i..i.checked_add(n).ok_or(SealError)?).ok_or(SealError)?;
                    if out.len() + lit.len() > max_plain {
                        return Err(SealError);
                    }
                    out.extend_from_slice(lit);
                    i += n;
                }
                1 => {
                    let dist = stream_varint(&stream, &mut i).ok_or(SealError)? as usize;
                    let count = stream_varint(&stream, &mut i).ok_or(SealError)?;
                    // the cap first: a bomb is refused before a byte of it is produced
                    if dist == 0 || dist > out.len() || count > (max_plain - out.len()) as u64 {
                        return Err(SealError);
                    }
                    let start = out.len() - dist;
                    for k in 0..count as usize {
                        out.push(out[start + k]);
                    }
                }
                _ => return Err(SealError),
            }
        }
        Ok(out)
    }

    fn name_mac(&self, domain: &str, data: &[u8]) -> [u8; 32] {
        self.inner.name_mac(domain, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper() {
        let (s, c) = (TestSealer::new([7; 32]), SealContext::manifest());
        let sealed = s.seal(&c, b"hello part");
        assert_eq!(s.open(&c, &sealed, 1 << 20).unwrap(), b"hello part");
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(s.open(&c, &bad, 1 << 20), Err(SealError), "flipped byte {i}");
        }
        assert_eq!(s.open(&c, &sealed[..sealed.len() - 1], 1 << 20), Err(SealError));
        assert_eq!(TestSealer::new([8; 32]).open(&c, &sealed, 1 << 20), Err(SealError));
        assert_eq!(s.open(&c, &sealed, 9), Err(SealError), "over the plaintext cap");
        assert_eq!(s.open(&c, &sealed, 10).unwrap(), b"hello part");
    }

    #[test]
    fn compressing_sealer_round_trips_and_refuses_bombs_at_the_cap() {
        let (s, c) = (CompressingSealer::new([7; 32]), SealContext::manifest());
        assert_eq!(s.open(&c, &s.seal(&c, b"plain part"), 1 << 20).unwrap(), b"plain part");
        // one 35-byte record, then a repeat of it: 1,000 records in a few bytes
        let mut st = vec![0u8, 35];
        st.extend_from_slice(&[9u8; 35]);
        st.extend_from_slice(&[1, 35]);
        crate::format::put_varint(&mut st, 35 * 999);
        let sealed = s.seal_stream(&c, &st);
        assert!(sealed.len() < 100);
        assert_eq!(s.open(&c, &sealed, 35_000).unwrap().len(), 35_000);
        assert_eq!(s.open(&c, &sealed, 34_999), Err(SealError), "one byte over the cap");
        // a 4 GiB bomb in 50 bytes, refused at a 1 MiB cap without producing it
        let mut st = vec![0u8, 1, b'x', 1, 1];
        crate::format::put_varint(&mut st, 4 << 30);
        assert_eq!(s.open(&c, &s.seal_stream(&c, &st), 1 << 20), Err(SealError));
        // a back-reference before the start, a zero distance, an unknown token
        assert_eq!(s.open(&c, &s.seal_stream(&c, &[1, 5, 1]), 100), Err(SealError));
        assert_eq!(s.open(&c, &s.seal_stream(&c, &[0, 1, b'a', 1, 0, 1]), 100), Err(SealError));
        assert_eq!(s.open(&c, &s.seal_stream(&c, &[7]), 100), Err(SealError));
    }

    #[test]
    fn contexts_are_canonical_and_bind_what_they_name() {
        let a = format!("seg/{}", "ab".repeat(32));
        let b = format!("seg/{}", "cd".repeat(32));
        // invalid names make no context (so no \0 or other ambiguity can reach one)
        for bad in ["seg/../manifest", "seg/AB", "", "manifest", &format!("{a}\0"), &format!("seg/{}", "ab".repeat(33))] {
            assert!(SealContext::footer(bad).is_none() && SealContext::part(bad, 0).is_none(), "{bad:?}");
        }
        // distinct (kind, name, offset) give distinct contexts
        let all = [
            SealContext::manifest(),
            SealContext::footer(&a).unwrap(),
            SealContext::footer(&b).unwrap(),
            SealContext::part(&a, 0).unwrap(),
            SealContext::part(&a, 10).unwrap(),
            SealContext::part(&a, 1).unwrap(),
            SealContext::part(&b, 0).unwrap(),
        ];
        let set: std::collections::BTreeSet<&str> = all.iter().map(|c| c.as_str()).collect();
        assert_eq!(set.len(), all.len());
        assert_eq!(SealContext::part(&a, 10).unwrap().as_str(), format!("sbx/search/part\0{a}\010"));
        // an object opens only under the context it was sealed with
        for s in [&TestSealer::new([7; 32]) as &dyn Sealer, &CompressingSealer::new([7; 32])] {
            for (i, c) in all.iter().enumerate() {
                let sealed = s.seal(c, b"x");
                for (j, d) in all.iter().enumerate() {
                    assert_eq!(s.open(d, &sealed, 16).is_ok(), i == j, "{c:?} opened as {d:?}");
                }
            }
        }
    }
}
