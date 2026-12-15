//! Reading a segment: from a trigram query to candidate docs, fetching only what the query needs.
//!
//! A query costs one tail read (the footer), then the dictionary pages holding its trigrams, then the posting blocks
//! holding their lists. Any failure (the object missing, a part that doesn't open, bytes that don't add up) is an
//! [`IndexError`]: the caller reports the whole segment's content as not covered. It is never an empty answer.

use crate::docs::{DocClass, DocKey};
use crate::format::{get_doc, get_entry, get_postings, Corrupt, Cursor, Entry, Footer, PartRef, TAIL_FETCH};
use crate::plan::{Query, Trigram};
use crate::seal::Sealer;
use crate::store::{Store, StoreError};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexError {
    /// The segment object isn't in the store.
    Missing,
    /// A part (or the footer) didn't open: a bad MAC, the wrong key, or damage.
    BadMac,
    /// The bytes opened but don't add up.
    Corrupt(&'static str),
    Store(StoreError),
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IndexError::Missing => write!(f, "segment missing"),
            IndexError::BadMac => write!(f, "segment damaged (a part failed authentication)"),
            IndexError::Corrupt(why) => write!(f, "segment corrupt: {why}"),
            IndexError::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for IndexError {}

impl From<Corrupt> for IndexError {
    fn from(c: Corrupt) -> IndexError {
        IndexError::Corrupt(c.0)
    }
}

impl From<StoreError> for IndexError {
    fn from(e: StoreError) -> IndexError {
        match e {
            StoreError::NotFound => IndexError::Missing,
            e => IndexError::Store(e),
        }
    }
}

/// One doc of a segment, as its doc table records it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DocInfo {
    pub num: u32,
    pub key: DocKey,
    pub class: DocClass,
    pub len: u64,
}

pub struct SegmentReader<'a> {
    store: &'a dyn Store,
    sealer: &'a dyn Sealer,
    name: String,
    footer: Footer,
}

/// Opens a segment: one tail read, plus one more only if the footer is larger than the tail.
pub fn open_segment<'a>(store: &'a dyn Store, sealer: &'a dyn Sealer, name: &str)
                        -> Result<SegmentReader<'a>, IndexError> {
    let (tail, total) = store.get_suffix(name, TAIL_FETCH)?;
    if tail.len() < 4 {
        return Err(Corrupt("object too short").into());
    }
    let flen = u32::from_le_bytes(tail[tail.len() - 4..].try_into().unwrap()) as u64;
    let body_len = total.checked_sub(4 + flen).ok_or(Corrupt("footer length"))?;
    let sealed = if flen + 4 <= tail.len() as u64 {
        tail[tail.len() - 4 - flen as usize..tail.len() - 4].to_vec()
    } else {
        store.get_range(name, body_len, flen)?
    };
    let plain = sealer.open(&sealed).map_err(|_| IndexError::BadMac)?;
    let footer = Footer::decode(&plain, body_len)?;
    Ok(SegmentReader { store, sealer, name: name.to_string(), footer })
}

impl SegmentReader<'_> {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Text docs are numbered 0..n_text; only they have postings.
    pub fn n_text(&self) -> u32 {
        self.footer.n_text
    }

    pub fn n_docs(&self) -> u32 {
        self.footer.n_docs
    }

    fn part(&self, r: &PartRef) -> Result<Vec<u8>, IndexError> {
        let sealed = self.store.get_range(&self.name, r.offset, r.len)?;
        self.sealer.open(&sealed).map_err(|_| IndexError::BadMac)
    }

    /// The text docs the query can't rule out, ascending.
    pub fn candidates(&self, q: &Query) -> Result<Vec<u32>, IndexError> {
        let lists = self.postings(&q.trigrams())?;
        Ok(eval(q, &lists, self.footer.n_text))
    }

    /// Each wanted trigram's doc list (absent trigrams: empty).
    fn postings(&self, want: &BTreeSet<Trigram>) -> Result<HashMap<Trigram, Vec<u32>>, IndexError> {
        let pages = &self.footer.dict_pages;
        let mut by_page: BTreeMap<usize, Vec<Trigram>> = BTreeMap::new();
        for t in want {
            // the last page whose first trigram is <= t; none means t sorts before every entry, so it is absent
            let i = pages.partition_point(|(first, _)| first <= t);
            if i > 0 {
                by_page.entry(i - 1).or_default().push(*t);
            }
        }
        let mut found: Vec<Entry> = Vec::new();
        for (i, ts) in by_page {
            let plain = self.part(&pages[i].1)?;
            let entries = decode_page(&plain, pages[i].0, pages.get(i + 1).map(|p| p.0))?;
            for t in ts {
                if let Ok(j) = entries.binary_search_by(|e| e.tri.cmp(&t)) {
                    found.push(entries[j]);
                }
            }
        }
        let pb = self.footer.posting_block as u64;
        let mut blocks: HashMap<usize, Vec<u8>> = HashMap::new();
        let mut out = HashMap::new();
        for e in found {
            let end = e.offset.checked_add(e.len).filter(|&x| x <= self.footer.posting_len)
                .ok_or(Corrupt("posting range past the stream"))?;
            let mut bytes = Vec::with_capacity(e.len as usize);
            let (first, last) = ((e.offset / pb) as usize, (end.saturating_sub(1) / pb) as usize);
            if e.len > 0 {
                for k in first..=last {
                    if !blocks.contains_key(&k) {
                        let r = self.footer.posting_blocks.get(k).ok_or(Corrupt("posting block index"))?;
                        let b = self.part(r)?;
                        let want_len = pb.min(self.footer.posting_len - k as u64 * pb);
                        if b.len() as u64 != want_len {
                            return Err(Corrupt("posting block length").into());
                        }
                        blocks.insert(k, b);
                    }
                    let b = &blocks[&k];
                    let base = k as u64 * pb;
                    let lo = e.offset.max(base) - base;
                    let hi = end.min(base + pb) - base;
                    bytes.extend_from_slice(&b[lo as usize..hi as usize]);
                }
            }
            out.insert(e.tri, get_postings(&bytes, e.count, self.footer.n_text)?);
        }
        Ok(out)
    }

    /// The doc table rows for these doc numbers.
    pub fn docs(&self, nums: &[u32]) -> Result<Vec<DocInfo>, IndexError> {
        let dpb = self.footer.docs_per_block;
        let mut by_block: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for &n in nums {
            if n >= self.footer.n_docs {
                return Err(Corrupt("doc number out of range").into());
            }
            by_block.entry(n / dpb).or_default().push(n);
        }
        let mut out = Vec::with_capacity(nums.len());
        for (k, ns) in by_block {
            let rows = self.doc_block(k)?;
            for n in ns {
                let (key, class, len) = rows[(n - k * dpb) as usize];
                out.push(DocInfo { num: n, key, class, len });
            }
        }
        Ok(out)
    }

    fn doc_block(&self, k: u32) -> Result<Vec<(DocKey, DocClass, u64)>, IndexError> {
        let f = &self.footer;
        let plain = self.part(&f.doc_blocks[k as usize])?;
        let first = k * f.docs_per_block;
        let count = f.docs_per_block.min(f.n_docs - first);
        let mut c = Cursor::new(&plain);
        let mut rows = Vec::with_capacity(count as usize);
        for i in 0..count {
            let row = get_doc(&mut c)?;
            // text docs are exactly 0..n_text
            if (row.1 == DocClass::Text) != (first + i < f.n_text) {
                return Err(Corrupt("doc class doesn't match its number").into());
            }
            rows.push(row);
        }
        if !c.done() {
            return Err(Corrupt("doc block length").into());
        }
        Ok(rows)
    }

    /// The docs this segment recorded but didn't index (binary, long lines): what a search must report.
    pub fn not_indexed(&self) -> Result<Vec<DocInfo>, IndexError> {
        let nums: Vec<u32> = (self.footer.n_text..self.footer.n_docs).collect();
        self.docs(&nums)
    }
}

/// A page's entries, checked: strictly increasing, the first equal to the page index's key, all below the next page's.
fn decode_page(plain: &[u8], first: Trigram, next: Option<Trigram>) -> Result<Vec<Entry>, Corrupt> {
    let mut c = Cursor::new(plain);
    let mut out: Vec<Entry> = Vec::new();
    while !c.done() {
        let e = get_entry(&mut c)?;
        if out.last().map_or(e.tri != first, |p| p.tri >= e.tri) || next.is_some_and(|n| e.tri >= n) {
            return Err(Corrupt("dictionary page out of order"));
        }
        out.push(e);
    }
    if out.is_empty() {
        return Err(Corrupt("empty dictionary page"));
    }
    Ok(out)
}

/// Evaluates the query as set algebra over doc lists. Equal, doc by doc, to `Query::eval` on each doc's trigrams.
fn eval(q: &Query, lists: &HashMap<Trigram, Vec<u32>>, n_text: u32) -> Vec<u32> {
    match q {
        Query::All => (0..n_text).collect(),
        Query::None => Vec::new(),
        Query::Tri(t) => lists.get(t).cloned().unwrap_or_default(),
        Query::And(qs) => {
            let mut sets: Vec<Vec<u32>> = qs.iter().map(|q| eval(q, lists, n_text)).collect();
            sets.sort_by_key(|s| s.len());
            let mut it = sets.into_iter();
            let mut acc = it.next().unwrap_or_else(|| (0..n_text).collect());
            for s in it {
                acc = intersect(&acc, &s);
            }
            acc
        }
        Query::Or(qs) => {
            let mut acc = Vec::new();
            for q in qs {
                acc = union(&acc, &eval(q, lists, n_text));
            }
            acc
        }
    }
}

fn intersect(a: &[u32], b: &[u32]) -> Vec<u32> {
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn union(a: &[u32], b: &[u32]) -> Vec<u32> {
    let (mut i, mut j, mut out) = (0, 0, Vec::with_capacity(a.len() + b.len()));
    while i < a.len() || j < b.len() {
        if j == b.len() || (i < a.len() && a[i] < b[j]) {
            out.push(a[i]);
            i += 1;
        } else if i == a.len() || b[j] < a[i] {
            out.push(b[j]);
            j += 1;
        } else {
            out.push(a[i]);
            i += 1;
            j += 1;
        }
    }
    out
}
