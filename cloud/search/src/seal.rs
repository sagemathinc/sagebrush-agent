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

pub trait Sealer {
    /// Encrypts and authenticates one part.
    fn seal(&self, plain: &[u8]) -> Vec<u8>;
    /// Checks, decrypts and decompresses one part, refusing (without producing more) any plaintext over `max_plain`.
    fn open(&self, sealed: &[u8], max_plain: usize) -> Result<Vec<u8>, SealError>;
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

    fn tag(&self, iv_ct: &[u8]) -> [u8; TAG] {
        let mut m = HmacSha256::new_from_slice(&self.subkey("test-seal-mac")).unwrap();
        m.update(iv_ct);
        m.finalize().into_bytes()[..TAG].try_into().unwrap()
    }
}

#[cfg(any(test, feature = "test-sealer"))]
impl Sealer for TestSealer {
    fn seal(&self, plain: &[u8]) -> Vec<u8> {
        // (a deterministic IV from the plaintext: fine for a test sealer, where nothing is secret)
        let iv: [u8; IV] = Sha256::digest(plain)[..IV].try_into().unwrap();
        let mut out = Vec::with_capacity(1 + IV + plain.len() + TAG);
        out.push(VERSION);
        out.extend_from_slice(&iv);
        out.extend(plain.iter().zip(self.keystream(&iv, plain.len())).map(|(p, k)| p ^ k));
        let tag = self.tag(&out[1..]);
        out.extend_from_slice(&tag);
        out
    }

    fn open(&self, sealed: &[u8], max_plain: usize) -> Result<Vec<u8>, SealError> {
        if sealed.len() < 1 + IV + TAG || sealed[0] != VERSION || sealed.len() - 1 - IV - TAG > max_plain {
            return Err(SealError);
        }
        let (body, tag) = sealed.split_at(sealed.len() - TAG);
        // (constant time doesn't matter for a test sealer)
        if self.tag(&body[1..]) != tag {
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
    pub fn seal_stream(&self, stream: &[u8]) -> Vec<u8> {
        self.inner.seal(stream)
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
    fn seal(&self, plain: &[u8]) -> Vec<u8> {
        let mut stream = vec![0u8];
        crate::format::put_varint(&mut stream, plain.len() as u64);
        stream.extend_from_slice(plain);
        self.inner.seal(&stream)
    }

    fn open(&self, sealed: &[u8], max_plain: usize) -> Result<Vec<u8>, SealError> {
        // the sealed stream itself is at most a sealed part's size; the cap is on what it expands to
        let stream = self.inner.open(sealed, usize::MAX)?;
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
        let s = TestSealer::new([7; 32]);
        let sealed = s.seal(b"hello part");
        assert_eq!(s.open(&sealed, 1 << 20).unwrap(), b"hello part");
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(s.open(&bad, 1 << 20), Err(SealError), "flipped byte {i}");
        }
        assert_eq!(s.open(&sealed[..sealed.len() - 1], 1 << 20), Err(SealError));
        assert_eq!(TestSealer::new([8; 32]).open(&sealed, 1 << 20), Err(SealError));
        assert_eq!(s.open(&sealed, 9), Err(SealError), "over the plaintext cap");
        assert_eq!(s.open(&sealed, 10).unwrap(), b"hello part");
    }

    #[test]
    fn compressing_sealer_round_trips_and_refuses_bombs_at_the_cap() {
        let s = CompressingSealer::new([7; 32]);
        assert_eq!(s.open(&s.seal(b"plain part"), 1 << 20).unwrap(), b"plain part");
        // one 35-byte record, then a repeat of it: 1,000 records in a few bytes
        let mut st = vec![0u8, 35];
        st.extend_from_slice(&[9u8; 35]);
        st.extend_from_slice(&[1, 35]);
        crate::format::put_varint(&mut st, 35 * 999);
        let sealed = s.seal_stream(&st);
        assert!(sealed.len() < 100);
        assert_eq!(s.open(&sealed, 35_000).unwrap().len(), 35_000);
        assert_eq!(s.open(&sealed, 34_999), Err(SealError), "one byte over the cap");
        // a 4 GiB bomb in 50 bytes, refused at a 1 MiB cap without producing it
        let mut st = vec![0u8, 1, b'x', 1, 1];
        crate::format::put_varint(&mut st, 4 << 30);
        assert_eq!(s.open(&s.seal_stream(&st), 1 << 20), Err(SealError));
        // a back-reference before the start, a zero distance, an unknown token
        assert_eq!(s.open(&s.seal_stream(&[1, 5, 1]), 100), Err(SealError));
        assert_eq!(s.open(&s.seal_stream(&[0, 1, b'a', 1, 0, 1]), 100), Err(SealError));
        assert_eq!(s.open(&s.seal_stream(&[7]), 100), Err(SealError));
    }
}
