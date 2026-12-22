//! The manifest: which segments are live, in push order, and which snapshot their content covers.
//!
//! It is one sealed object, `manifest` (under the volume's `sbx/search/`), moved only by compare-and-swap, like HEAD.
//! - `segments`, in push order: a segment's position is the order its rows fold in (a later push wins for a path).
//! - `covers_snapshot`: every file content of that snapshot is offered to the index by some live segment. A search on
//!   a snapshot S also scans directly whatever differs between `covers_snapshot` and S.
//! - `gaps`: paths a push couldn't index (e.g. a path over the row limit). Reported, never silently skipped.
//!
//! A segment is appended only if `covers_snapshot` is still the snapshot the push indexed against; otherwise the push
//! is stale and recomputes, as a push against a moved HEAD does. Merges replace a contiguous run of segments with one,
//! keeping its position, and never change `covers_snapshot`. Nothing here ever deletes an object.

use crate::format::{put_varint, Corrupt, Cursor, MANIFEST_CAP, MAX_PATH};
use crate::seal::{SealContext, Sealer};
use crate::search::IndexError;
use crate::store::{Store, StoreError};
use std::collections::BTreeSet;
use std::fmt;

/// The manifest's object name (under the volume's `sbx/search/`).
pub const MANIFEST: &str = "manifest";

const MAGIC: &[u8; 4] = b"SBXM";
const VERSION: u8 = 1;
/// How many times a commit re-reads and retries after losing a compare-and-swap.
const TRIES: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegmentEntry {
    pub name: String,
    pub docs: u32,
    pub rows: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Manifest {
    pub segments: Vec<SegmentEntry>,
    pub covers_snapshot: Vec<u8>,
    pub gaps: BTreeSet<Vec<u8>>,
}

/// A segment name is exactly `seg/` and 64 lowercase hex digits: a manifest can't point a reader anywhere else.
pub fn valid_segment_name(name: &str) -> bool {
    name.len() == 68
        && name.starts_with("seg/")
        && name[4..].bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn get_bytes<'a>(c: &mut Cursor<'a>, max: usize) -> Result<&'a [u8], Corrupt> {
    let n = c.varint()? as usize;
    if n > max {
        return Err(Corrupt("manifest field too long"));
    }
    c.bytes(n)
}

impl Manifest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(VERSION);
        put_bytes(&mut out, &self.covers_snapshot);
        put_varint(&mut out, self.segments.len() as u64);
        for s in &self.segments {
            put_bytes(&mut out, s.name.as_bytes());
            put_varint(&mut out, s.docs as u64);
            put_varint(&mut out, s.rows as u64);
        }
        put_varint(&mut out, self.gaps.len() as u64);
        for g in &self.gaps {
            put_bytes(&mut out, g);
        }
        out
    }

    pub fn decode(b: &[u8]) -> Result<Manifest, Corrupt> {
        let mut c = Cursor::new(b);
        if c.bytes(4)? != MAGIC || c.u8()? != VERSION {
            return Err(Corrupt("not a search manifest"));
        }
        let covers_snapshot = get_bytes(&mut c, 256)?.to_vec();
        let n = c.varint()? as usize;
        if n > b.len() {
            return Err(Corrupt("segment count"));
        }
        let mut segments = Vec::with_capacity(n);
        let mut names = BTreeSet::new();
        for _ in 0..n {
            let name = String::from_utf8(get_bytes(&mut c, 68)?.to_vec()).map_err(|_| Corrupt("segment name"))?;
            if !valid_segment_name(&name) || !names.insert(name.clone()) {
                return Err(Corrupt("segment name"));
            }
            segments.push(SegmentEntry { name, docs: c.varint_u32()?, rows: c.varint_u32()? });
        }
        let n = c.varint()? as usize;
        if n > b.len() {
            return Err(Corrupt("gap count"));
        }
        let mut gaps = BTreeSet::new();
        for _ in 0..n {
            gaps.insert(get_bytes(&mut c, MAX_PATH * 2)?.to_vec());
        }
        if !c.done() {
            return Err(Corrupt("trailing bytes in the manifest"));
        }
        Ok(Manifest { segments, covers_snapshot, gaps })
    }
}

/// The manifest and its version tag; `None` when the volume has no index yet.
pub fn read_manifest(store: &dyn Store, sealer: &dyn Sealer) -> Result<Option<(Manifest, String)>, IndexError> {
    match store.get_tagged(MANIFEST) {
        Ok((sealed, tag)) => {
            let plain = sealer.open(&SealContext::manifest(), &sealed, crate::search::plain_cap(sealed.len(), MANIFEST_CAP))
                .map_err(|_| IndexError::BadMac)?;
            Ok(Some((Manifest::decode(&plain)?, tag)))
        }
        Err(StoreError::NotFound) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommitError {
    /// `covers_snapshot` moved since the push indexed against it: recompute the segment against the new one.
    Stale,
    /// Lost the compare-and-swap too many times in a row.
    Contended,
    Index(IndexError),
}

impl fmt::Display for CommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommitError::Stale => write!(f, "the index moved since this push read it"),
            CommitError::Contended => write!(f, "the manifest kept changing; try again"),
            CommitError::Index(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for CommitError {}

impl From<IndexError> for CommitError {
    fn from(e: IndexError) -> CommitError {
        CommitError::Index(e)
    }
}

/// Reads the manifest, applies `change` (which may refuse with an error, e.g. Stale), and compare-and-swaps it;
/// on a lost swap, re-reads and re-applies. Returns the committed manifest.
pub fn commit(store: &dyn Store, sealer: &dyn Sealer,
              mut change: impl FnMut(&mut Manifest) -> Result<(), CommitError>) -> Result<Manifest, CommitError> {
    for _ in 0..TRIES {
        let (mut m, tag) = match read_manifest(store, sealer)? {
            Some((m, t)) => (m, Some(t)),
            None => (Manifest::default(), None),
        };
        change(&mut m)?;
        match store.put_if(MANIFEST, &sealer.seal(&SealContext::manifest(), &m.encode()), tag.as_deref()) {
            Ok(_) => return Ok(m),
            Err(StoreError::Conflict) => continue,
            Err(e) => return Err(IndexError::from(e).into()),
        }
    }
    Err(CommitError::Contended)
}

/// A push's commit: appends its segment (if any) and moves `covers_snapshot` from `base` to `covers`, only if the
/// manifest still covers `base`. `indexed` are the paths this push indexed (their old gaps clear); `gaps` the ones it
/// couldn't.
pub fn append_segment(store: &dyn Store, sealer: &dyn Sealer, base: &[u8], segment: Option<SegmentEntry>,
                      covers: &[u8], indexed: &BTreeSet<Vec<u8>>, gaps: &BTreeSet<Vec<u8>>)
                      -> Result<Manifest, CommitError> {
    commit(store, sealer, |m| {
        if m.covers_snapshot != base {
            return Err(CommitError::Stale);
        }
        if let Some(s) = &segment {
            m.segments.push(s.clone());
        }
        m.covers_snapshot = covers.to_vec();
        m.gaps.retain(|g| !indexed.contains(g));
        m.gaps.extend(gaps.iter().cloned());
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_name_checks() {
        let m = Manifest {
            segments: vec![SegmentEntry { name: format!("seg/{}", "ab".repeat(32)), docs: 3, rows: 2 }],
            covers_snapshot: b"snap1".to_vec(),
            gaps: [b"a/b".to_vec()].into(),
        };
        assert_eq!(Manifest::decode(&m.encode()).unwrap(), m);
        for bad in ["seg/../manifest", "seg/AB", "data/xx", &format!("seg/{}", "AB".repeat(32)),
                    &format!("seg/{}", "ab".repeat(33))] {
            let mut m2 = m.clone();
            m2.segments[0].name = bad.to_string();
            assert!(Manifest::decode(&m2.encode()).is_err(), "{bad}");
        }
        // a manifest that expands to 4 GiB is refused at its cap, without being produced
        let sealer = crate::seal::CompressingSealer::new([5; 32]);
        let store = crate::store::MemStore::new();
        let mut st = vec![0u8, 1, b'x', 1, 1];
        put_varint(&mut st, 4 << 30);
        store.put_if(MANIFEST, &sealer.seal_stream(&SealContext::manifest(), &st), None).unwrap();
        assert_eq!(read_manifest(&store, &sealer).err(), Some(IndexError::BadMac));
        let mut dup = m.clone();
        dup.segments.push(dup.segments[0].clone());
        assert!(Manifest::decode(&dup.encode()).is_err(), "a segment listed twice");
    }
}
