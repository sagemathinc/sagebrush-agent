//! Sealing parts and naming objects.
//!
//! Production uses the rustic_core fork's `seal_extension` (zstd, then AES-256-CTR with Poly1305-AES under the volume's
//! master key) and `extension_mac` (an HMAC subkey per domain). They are not yet on the fork revision `cloud/` pins,
//! so phase 1 uses [`TestSealer`], which has the same interface and the same failure behaviour: a part that doesn't
//! open (a wrong key, a flipped bit, truncation) is an error, never bytes.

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
    /// Checks and decrypts one part.
    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError>;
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

    fn open(&self, sealed: &[u8]) -> Result<Vec<u8>, SealError> {
        if sealed.len() < 1 + IV + TAG || sealed[0] != VERSION {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_tamper() {
        let s = TestSealer::new([7; 32]);
        let sealed = s.seal(b"hello part");
        assert_eq!(s.open(&sealed).unwrap(), b"hello part");
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert_eq!(s.open(&bad), Err(SealError), "flipped byte {i}");
        }
        assert_eq!(s.open(&sealed[..sealed.len() - 1]), Err(SealError));
        assert_eq!(TestSealer::new([8; 32]).open(&sealed), Err(SealError));
    }
}
