//! Reading a segment: from a trigram query to candidate docs or file rows, and from blob ids to the rows of the files
//! holding them, fetching only what the query needs.
//!
//! A query costs one tail read (the footer), then the dictionary pages holding its keys, then the posting blocks
//! holding their lists. Any failure (the object missing, a part that doesn't open, bytes that don't add up) is an
//! [`IndexError`]: the caller reports the whole segment's content as not covered. It is never an empty answer.

use crate::docs::{BlobId, DocClass, DocKey};
use crate::format::{doc_key_hash, get_doc, get_entry, get_part, get_postings, get_row, Corrupt, Cursor, DictFooter, Entry,
                    Footer, PartRef, Row, RowOp, DICT_BLOBS, DICT_CONTENT, DICT_DOCS, DICT_NAMES, FOOTER_CAP, KEY_WIDTH, PART_CAP,
                    TAIL_FETCH};
use crate::plan::Query;
use crate::seal::{SealContext, Sealer};
use crate::store::{Store, StoreError};
use std::collections::hash_map::Entry as Slot;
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
    body_len: u64,
}

/// The most plaintext a sealed part of `sealed_len` bytes may open to: at most `RATIO` times its size (honest parts,
/// mostly random ids and varints, compress about 3x), at least `FLOOR` (tiny honest parts), never past `cap`. So the
/// plaintext a reader ever handles is proportional to the bytes really stored: a key holder's bombs (tiny parts that
/// expand to the cap) can't multiply a small object into gigabytes.
pub(crate) fn plain_cap(sealed_len: usize, cap: usize) -> usize {
    const RATIO: usize = 64;
    const FLOOR: usize = 4096;
    sealed_len.saturating_mul(RATIO).max(FLOOR).min(cap)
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
    // (a name that isn't a segment name has no context: refused like a bad MAC)
    let ctx = SealContext::footer(name).ok_or(IndexError::BadMac)?;
    let plain = sealer.open(&ctx, &sealed, plain_cap(sealed.len(), FOOTER_CAP)).map_err(|_| IndexError::BadMac)?;
    let footer = Footer::decode(&plain, body_len)?;
    Ok(SegmentReader { store, sealer, name: name.to_string(), footer, body_len })
}

impl SegmentReader<'_> {
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Text docs are numbered 0..n_text; only they have content postings.
    pub fn n_text(&self) -> u32 {
        self.footer.n_text
    }

    pub fn n_docs(&self) -> u32 {
        self.footer.n_docs
    }

    pub fn n_rows(&self) -> u32 {
        self.footer.n_rows
    }

    fn part(&self, r: &PartRef) -> Result<Vec<u8>, IndexError> {
        let sealed = self.store.get_range(&self.name, r.offset, r.len)?;
        let ctx = SealContext::part(&self.name, r.offset).ok_or(IndexError::BadMac)?;
        self.sealer.open(&ctx, &sealed, plain_cap(sealed.len(), PART_CAP)).map_err(|_| IndexError::BadMac)
    }

    /// The text docs the query can't rule out, ascending. Nothing here allocates from a count in the footer: an ALL
    /// answer is read from the doc blocks themselves, so it grows only with records that really decode.
    pub fn candidates(&self, q: &Query) -> Result<Vec<u32>, IndexError> {
        let lists = self.postings(DICT_CONTENT, &tri_keys(q))?;
        match eval(q, &lists) {
            Set::List(v) => Ok(v),
            Set::All => Ok(self.all_docs_while(|n| n < self.footer.n_text)?.into_iter().map(|d| d.num).collect()),
        }
    }

    /// The rows whose PATH the query can't rule out (filename search), ascending. Del rows are never candidates.
    pub fn name_candidates(&self, q: &Query) -> Result<Vec<u32>, IndexError> {
        let lists = self.postings(DICT_NAMES, &tri_keys(q))?;
        match eval(q, &lists) {
            Set::List(v) => Ok(v),
            // ALL: every Add row, read from the row blocks (an empty or 2-byte path has no trigrams, but may match)
            Set::All => Ok(self.all_rows()?.into_iter().filter(|r| r.row.op == RowOp::Add).map(|r| r.num).collect()),
        }
    }

    /// Every doc, block by block, while `keep(number)` holds (numbers ascend). Output grows only with records that
    /// decode; each block decodes exactly the records the footer says it holds, or is Corrupt.
    pub(crate) fn all_docs_while(&self, keep: impl Fn(u32) -> bool) -> Result<Vec<DocInfo>, IndexError> {
        let dpb = self.footer.docs_per_block;
        let mut out = Vec::new();
        for k in 0..self.footer.doc_blocks.len() as u32 {
            let first = k * dpb;
            if !keep(first) {
                break;
            }
            for (i, (key, class, len)) in self.doc_block(k)?.into_iter().enumerate() {
                let num = first + i as u32;
                if keep(num) {
                    out.push(DocInfo { num, key, class, len });
                }
            }
        }
        Ok(out)
    }

    /// Every doc of the segment (merges and verification), block by block.
    pub fn all_docs(&self) -> Result<Vec<DocInfo>, IndexError> {
        self.all_docs_while(|_| true)
    }

    /// Every row of the segment, block by block.
    pub fn all_rows(&self) -> Result<Vec<RowInfo>, IndexError> {
        let blocks = &self.footer.row_blocks;
        let mut out = Vec::new();
        for (k, (first, part)) in blocks.iter().enumerate() {
            let end = blocks.get(k + 1).map_or(self.footer.n_rows, |b| b.0);
            let plain = self.part(part)?;
            let mut c = Cursor::new(&plain);
            for n in *first..end {
                out.push(RowInfo { num: n, row: get_row(&mut c)? });
            }
            if !c.done() {
                return Err(Corrupt("row block length").into());
            }
        }
        Ok(out)
    }

    /// For each wanted blob id or content id, the rows of the files holding it in this segment's push.
    pub fn rows_holding(&self, keys: &BTreeSet<BlobId>) -> Result<HashMap<BlobId, Vec<u32>>, IndexError> {
        let want: BTreeSet<Vec<u8>> = keys.iter().map(|k| k.to_vec()).collect();
        Ok(self.postings(DICT_BLOBS, &want)?.into_iter().map(|(k, v)| (k.try_into().unwrap(), v)).collect())
    }

    /// Which of these docs this segment holds, and their numbers: the docs dictionary's pages and lists only.
    pub fn holds_docs(&self, keys: &BTreeSet<DocKey>) -> Result<HashMap<DocKey, u32>, IndexError> {
        let by_hash: HashMap<Vec<u8>, DocKey> = keys.iter().map(|k| (doc_key_hash(k).to_vec(), *k)).collect();
        let want: BTreeSet<Vec<u8>> = by_hash.keys().cloned().collect();
        let mut out = HashMap::new();
        for (h, list) in self.postings(DICT_DOCS, &want)? {
            if list.len() != 1 {
                return Err(Corrupt("a doc key with more than one doc").into());
            }
            out.insert(by_hash[&h], list[0]);
        }
        Ok(out)
    }

    /// What a query would cost, before any posting list or file is fetched: an upper bound on its candidates, from the
    /// dictionary's doc counts (dictionary pages only). `uses_index` is false when the plan is ALL: the search can't
    /// narrow anything and must say so, with the scan's size, before doing it.
    pub fn estimate(&self, q: &Query) -> Result<Estimate, IndexError> {
        let counts: HashMap<Vec<u8>, u32> =
            self.entries(DICT_CONTENT, &tri_keys(q))?.0.into_iter().map(|e| (e.key, e.count)).collect();
        Ok(Estimate { uses_index: *q != Query::All, candidates_at_most: bound(q, &counts, self.footer.n_text) })
    }

    /// Page `i` of dictionary `d`: its entries, and where the posting blocks they use are.
    fn page(&self, d: usize, i: usize) -> Result<(Vec<Entry>, HashMap<u64, PartRef>), IndexError> {
        let pages = &self.footer.dicts[d].pages;
        let plain = self.part(&pages[i].1)?;
        let next = pages.get(i + 1).map(|p| p.0.as_slice());
        Ok(decode_page(&plain, &pages[i].0, next, self.body_len, &self.footer.dicts[d], KEY_WIDTH[d],
                       self.footer.limit(d))?)
    }

    /// The entries of dictionary `d` for the wanted keys it has, and their posting blocks' locations.
    fn entries(&self, d: usize, want: &BTreeSet<Vec<u8>>) -> Result<(Vec<Entry>, HashMap<u64, PartRef>), IndexError> {
        let pages = &self.footer.dicts[d].pages;
        let mut by_page: BTreeMap<usize, Vec<&Vec<u8>>> = BTreeMap::new();
        for k in want {
            // the last page whose first key is <= k; none means k sorts before every entry, so it is absent
            let i = pages.partition_point(|(first, _)| first <= k);
            if i > 0 {
                by_page.entry(i - 1).or_default().push(k);
            }
        }
        let mut found: Vec<Entry> = Vec::new();
        let mut refs = HashMap::new();
        for (i, ks) in by_page {
            let (entries, r) = self.page(d, i)?;
            refs.extend(r);
            for k in ks {
                if let Ok(j) = entries.binary_search_by(|e| e.key.cmp(k)) {
                    found.push(entries[j].clone());
                }
            }
        }
        Ok((found, refs))
    }

    /// Each wanted key's list in dictionary `d` (absent keys: no entry).
    fn postings(&self, d: usize, want: &BTreeSet<Vec<u8>>) -> Result<HashMap<Vec<u8>, Vec<u32>>, IndexError> {
        let (found, refs) = self.entries(d, want)?;
        self.lists(d, found, &refs)
    }

    fn lists(&self, d: usize, found: Vec<Entry>, refs: &HashMap<u64, PartRef>)
             -> Result<HashMap<Vec<u8>, Vec<u32>>, IndexError> {
        let df = &self.footer.dicts[d];
        let pb = df.posting_block as u64;
        let mut blocks: HashMap<u64, Vec<u8>> = HashMap::new();
        let mut out = HashMap::new();
        for e in found {
            // (decode_page checked the range against the stream and the page's blocks, and len <= 5 * count <= 5 *
            // limit, so the bytes gathered here are bounded by the segment's real size; nothing is pre-allocated from
            // a claimed length, and only blocks this entry still needs are kept)
            let end = e.offset + e.len;
            let first = e.offset / pb;
            blocks.retain(|&k, _| k >= first);
            let mut bytes = Vec::new();
            for k in first..=(end - 1) / pb {
                if let Slot::Vacant(slot) = blocks.entry(k) {
                    let r = refs.get(&k).ok_or(Corrupt("posting block not located by its page"))?;
                    let b = self.part(r)?;
                    let want_len = pb.min(df.posting_len - k * pb);
                    if b.len() as u64 != want_len {
                        return Err(Corrupt("posting block length").into());
                    }
                    slot.insert(b);
                }
                let b = &blocks[&k];
                let base = k * pb;
                let lo = e.offset.max(base) - base;
                let hi = end.min(base + pb) - base;
                bytes.extend_from_slice(&b[lo as usize..hi as usize]);
            }
            let list = get_postings(&bytes, e.count, self.footer.limit(d))?;
            out.insert(e.key, list);
        }
        Ok(out)
    }

    /// Every key and list of dictionary `d`, in key order (reads the whole dictionary: for merges and verification).
    pub(crate) fn all_lists(&self, d: usize) -> Result<Lists, IndexError> {
        let mut out = Vec::new();
        for i in 0..self.footer.dicts[d].pages.len() {
            let (entries, refs) = self.page(d, i)?;
            let keys: Vec<Vec<u8>> = entries.iter().map(|e| e.key.clone()).collect();
            let mut lists = self.lists(d, entries, &refs)?;
            out.extend(keys.into_iter().map(|k| {
                let l = lists.remove(&k).unwrap_or_default();
                (k, l)
            }));
        }
        Ok(out)
    }

    /// Reads and checks every part: the doc table, the rows, and every page and posting list of all three
    /// dictionaries. For `--verify-index` and for merges, which read a whole segment; a query reads only what it needs.
    pub fn check(&self) -> Result<(), IndexError> {
        self.all_docs()?;
        self.all_rows()?;
        for d in 0..KEY_WIDTH.len() {
            let mut used = BTreeSet::new();
            for i in 0..self.footer.dicts[d].pages.len() {
                let (entries, refs) = self.page(d, i)?;
                used.extend(refs.keys().copied());
                self.lists(d, entries, &refs)?;
            }
            let n_blocks = self.footer.dicts[d].n_blocks();
            if used.len() as u64 != n_blocks || used.last().is_some_and(|&l| l + 1 != n_blocks) {
                return Err(Corrupt("posting blocks not all located").into());
            }
        }
        Ok(())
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
        let mut rows = Vec::with_capacity((count as usize).min(plain.len()));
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

    /// The file rows for these row numbers.
    pub fn rows(&self, nums: &[u32]) -> Result<Vec<RowInfo>, IndexError> {
        let blocks = &self.footer.row_blocks;
        let mut by_block: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
        for &n in nums {
            if n >= self.footer.n_rows {
                return Err(Corrupt("row number out of range").into());
            }
            by_block.entry(blocks.partition_point(|(first, _)| *first <= n) - 1).or_default().push(n);
        }
        let mut out = Vec::with_capacity(nums.len());
        for (k, ns) in by_block {
            let first = blocks[k].0;
            let end = blocks.get(k + 1).map_or(self.footer.n_rows, |b| b.0);
            let plain = self.part(&blocks[k].1)?;
            let mut c = Cursor::new(&plain);
            let mut rows = Vec::new();
            for _ in first..end {
                rows.push(get_row(&mut c)?);
            }
            if !c.done() {
                return Err(Corrupt("row block length").into());
            }
            for n in ns {
                out.push(RowInfo { num: n, row: rows[(n - first) as usize].clone() });
            }
        }
        Ok(out)
    }

    /// The docs this segment recorded but didn't index (binary, long lines): what a search must report.
    pub fn not_indexed(&self) -> Result<Vec<DocInfo>, IndexError> {
        // (block by block from the first block holding a non-text doc: never a vector sized by a count)
        let dpb = self.footer.docs_per_block;
        let mut out = Vec::new();
        for k in self.footer.n_text / dpb..self.footer.doc_blocks.len() as u32 {
            for (i, (key, class, len)) in self.doc_block(k)?.into_iter().enumerate() {
                let num = k * dpb + i as u32;
                if num >= self.footer.n_text {
                    out.push(DocInfo { num, key, class, len });
                }
            }
        }
        Ok(out)
    }
}

/// A whole dictionary: each key and its list, in key order.
pub(crate) type Lists = Vec<(Vec<u8>, Vec<u32>)>;

/// One file row of a segment, with its number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowInfo {
    pub num: u32,
    pub row: Row,
}

/// A query's trigrams as dictionary keys.
fn tri_keys(q: &Query) -> BTreeSet<Vec<u8>> {
    q.trigrams().into_iter().map(|t| t.to_vec()).collect()
}

/// A query's cost bound in one segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Estimate {
    /// False when the plan is ALL: every text doc is a candidate, so the search is a full scan.
    pub uses_index: bool,
    pub candidates_at_most: u32,
}

/// An upper bound on `eval`'s size from doc counts alone.
fn bound(q: &Query, counts: &HashMap<Vec<u8>, u32>, n_text: u32) -> u32 {
    match q {
        Query::All => n_text,
        Query::None => 0,
        Query::Tri(t) => counts.get(t.as_slice()).copied().unwrap_or(0).min(n_text),
        Query::And(qs) => qs.iter().map(|q| bound(q, counts, n_text)).min().unwrap_or(n_text),
        Query::Or(qs) => qs.iter().map(|q| bound(q, counts, n_text)).fold(0u32, |a, b| a.saturating_add(b)).min(n_text),
    }
}

/// A page's posting-block locations and entries, checked: the entries strictly increasing, the first equal to the
/// page index's key, all below the next page's, each list inside the stream and inside the page's blocks.
fn decode_page(plain: &[u8], first: &[u8], next: Option<&[u8]>, body_len: u64, f: &DictFooter, width: usize, limit: u32)
               -> Result<(Vec<Entry>, HashMap<u64, PartRef>), Corrupt> {
    let mut c = Cursor::new(plain);
    let first_block = c.varint()?;
    let n = c.varint()?;
    if first_block.checked_add(n).is_none_or(|end| end > f.n_blocks()) || n == 0 {
        return Err(Corrupt("page's posting blocks out of range"));
    }
    let mut refs = HashMap::new();
    for k in first_block..first_block + n {
        refs.insert(k, get_part(&mut c, body_len)?);
    }
    let pb = f.posting_block as u64;
    let mut out: Vec<Entry> = Vec::new();
    while !c.done() {
        let e = get_entry(&mut c, width)?;
        // a list holds at most `limit` numbers, each at most a 5-byte varint (gaps below 2^32)
        if e.count > limit || e.len > 5 * e.count as u64 {
            return Err(Corrupt("posting list size"));
        }
        if out.last().map_or(e.key != first, |p| p.key >= e.key) || next.is_some_and(|n| e.key.as_slice() >= n) {
            return Err(Corrupt("dictionary page out of order"));
        }
        let end = e.offset.checked_add(e.len).filter(|&x| x <= f.posting_len && e.len > 0 && e.count > 0)
            .ok_or(Corrupt("posting range"))?;
        if e.offset / pb < first_block || (end - 1) / pb >= first_block + n {
            return Err(Corrupt("posting range outside the page's blocks"));
        }
        out.push(e);
    }
    if out.is_empty() {
        return Err(Corrupt("empty dictionary page"));
    }
    Ok((out, refs))
}

/// A query's answer: every doc (resolved by the caller from the blocks themselves), or a list.
enum Set {
    All,
    List(Vec<u32>),
}

/// Evaluates the query as set algebra over doc lists. Equal, doc by doc, to `Query::eval` on each doc's trigrams.
/// ALL stays symbolic: nothing here allocates from a count.
fn eval(q: &Query, lists: &HashMap<Vec<u8>, Vec<u32>>) -> Set {
    match q {
        Query::All => Set::All,
        Query::None => Set::List(Vec::new()),
        Query::Tri(t) => Set::List(lists.get(t.as_slice()).cloned().unwrap_or_default()),
        Query::And(qs) => {
            let mut sets: Vec<Vec<u32>> = qs.iter().filter_map(|q| match eval(q, lists) {
                Set::All => None,
                Set::List(v) => Some(v),
            }).collect();
            sets.sort_by_key(|s| s.len());
            let mut it = sets.into_iter();
            let Some(mut acc) = it.next() else { return Set::All };
            for s in it {
                acc = intersect(&acc, &s);
            }
            Set::List(acc)
        }
        Query::Or(qs) => {
            let mut acc = Vec::new();
            for q in qs {
                match eval(q, lists) {
                    Set::All => return Set::All,
                    Set::List(v) => acc = union(&acc, &v),
                }
            }
            Set::List(acc)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::build::{Params, SegmentBuilder};
    use crate::seal::TestSealer;
    use crate::store::MemStore;
    use crate::format::put_varint;

    /// A real segment, its footer decoded, and a way to put a changed footer back (sealed with the right key).
    fn segment() -> (MemStore, TestSealer, String, Vec<u8>, Footer) {
        let sealer = TestSealer::new([3; 32]);
        let store = MemStore::new();
        let mut b = SegmentBuilder::new(Params::default());
        for i in 0..5u8 {
            let doc = format!("doc {i} alpha beta\n").into_bytes();
            b.add_blob([i; 32], &doc);
            b.add_file(RowOp::Add, format!("f{i}.txt").as_bytes(), [i + 50; 32], &[[i; 32]]);
        }
        let built = b.finish(&sealer, [1; 16]);
        let bytes = built.bytes;
        let flen = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap()) as usize;
        let body = bytes[..bytes.len() - 4 - flen].to_vec();
        let fctx = SealContext::footer(&built.name).unwrap();
        let footer = Footer::decode(&sealer.open(&fctx, &bytes[body.len()..bytes.len() - 4], FOOTER_CAP).unwrap(),
                                    body.len() as u64).unwrap();
        (store, sealer, built.name, body, footer)
    }

    fn put(store: &MemStore, sealer: &TestSealer, name: &str, body: &[u8], f: &Footer) {
        let sealed = sealer.seal(&SealContext::footer(name).unwrap(), &f.encode());
        let mut obj = body.to_vec();
        obj.extend_from_slice(&sealed);
        obj.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        store.remove(name);
        store.put_new(name, &obj).unwrap();
    }

    /// The three witnesses from the Codex narrow on #1035, as rows: each must be a bounded `Corrupt` from the guard
    /// named, before anything is allocated from the claimed count.
    #[test]
    fn codex_1035_witness_1_row_block_count_is_refused_before_allocating() {
        // a footer declaring 131,072 row blocks while holding one: refused by the footer-bytes bound
        let mut b = Vec::new();
        b.extend_from_slice(crate::format::MAGIC);
        b.push(crate::format::FORMAT_VERSION);
        for v in [0u64, 0, 1, 0, 131_072, 131_072, 0, 0, 10] {
            put_varint(&mut b, v);
        }
        assert_eq!(Footer::decode(&b, 1 << 20), Err(Corrupt("row block count")));
    }

    #[test]
    fn codex_1035_witness_2_rows_claimed_in_one_block_are_refused() {
        // 131,072 rows claimed in one single-row block: refused at open (rows backed by bytes), so a filename query
        // or check never sees the count
        let (store, sealer, name, body, good) = segment();
        let mut f = good.clone();
        f.n_rows = 131_072;
        f.row_blocks.truncate(1);
        put(&store, &sealer, &name, &body, &f);
        assert_eq!(open_segment(&store, &sealer, &name).err(),
                   Some(IndexError::Corrupt("more rows than their blocks can hold")));
    }

    #[test]
    fn codex_1035_witness_3_a_huge_posting_backed_by_one_byte_is_refused() {
        // a 2 MiB name posting backed by one byte: refused as the page decodes (len at most 5 per number, numbers at
        // most the limit), before the posting bytes are gathered
        let f = DictFooter { posting_block: 1, posting_len: 2 << 20, pages: vec![] };
        let mut p = Vec::new();
        put_varint(&mut p, 0);
        put_varint(&mut p, 1);
        crate::format::put_part(&mut p, &PartRef { offset: 0, len: 10 });
        p.extend_from_slice(b"abc");
        put_varint(&mut p, 1);
        put_varint(&mut p, 0);
        put_varint(&mut p, 2 << 20);
        assert_eq!(decode_page(&p, b"abc", None, 100, &f, 3, 5).err(), Some(Corrupt("posting list size")));
    }

    /// Gate 3, structured: an authentic footer whose counts are huge but consistent with each other reaches the
    /// block decoders, which must not allocate from those counts (a crash here is a finding) nor accept them.
    #[test]
    fn huge_consistent_counts_are_refused_without_allocating() {
        let (store, sealer, name, body, good) = segment();
        let huge = u32::MAX / 2;
        let mut cases: Vec<Footer> = Vec::new();
        // one doc block claiming ~2^31 docs
        let mut f = good.clone();
        f.n_docs = huge;
        f.n_text = huge;
        f.docs_per_block = huge;
        f.doc_blocks.truncate(1);
        cases.push(f);
        // one row block claiming ~2^31 rows
        let mut f = good.clone();
        f.n_rows = huge;
        f.row_blocks.truncate(1);
        cases.push(f);
        // dictionaries claiming huge posting streams
        let mut f = good.clone();
        for d in &mut f.dicts {
            d.posting_len = u64::MAX / 4;
        }
        cases.push(f);
        for (i, f) in cases.iter().enumerate() {
            put(&store, &sealer, &name, &body, f);
            let s = match open_segment(&store, &sealer, &name) {
                Ok(s) => s,
                Err(e) => {
                    // the doc and row cases must be refused at the footer, before anything allocates from them
                    assert!(i == 2 || matches!(e, IndexError::Corrupt(_)), "case {i}: {e}");
                    continue;
                }
            };
            assert_eq!(i, 2, "case {i}: a footer claiming ~2^31 records opened");
            assert!(s.check().is_err(), "case {i}: an inconsistent footer passed check()");
            let _ = s.docs(&[0]);
            let _ = s.rows(&[0]);
            let _ = s.not_indexed();
            let _ = s.candidates(&Query::All);
            let _ = s.candidates(&crate::plan::plan_pattern("alpha", false).unwrap().1);
            let _ = s.holds_docs(&[DocKey::Blob([0; 32])].into());
        }
    }
}

#[cfg(test)]
mod compressible {
    //! Gate 3 in a compressible form: production compresses before it encrypts, so a key holder's identical records
    //! and decompression bombs cost almost no sealed bytes. Through [`CompressingSealer`] (the stand-in), each cap and
    //! bound is shown to hold on its own.
    use super::*;
    use crate::build::{Params, SegmentBuilder};
    use crate::format::{put_doc, put_varint, MIN_DOC_RECORD};
    use crate::seal::CompressingSealer;
    use crate::store::MemStore;

    struct Fixture {
        store: MemStore,
        sealer: CompressingSealer,
        name: String,
        body: Vec<u8>,
        footer: Footer,
    }

    fn fixture() -> Fixture {
        let sealer = CompressingSealer::new([4; 32]);
        let store = MemStore::new();
        let mut b = SegmentBuilder::new(Params::default());
        for i in 0..3u8 {
            b.add_blob([i; 32], format!("doc {i} alpha\n").as_bytes());
        }
        let built = b.finish(&sealer, [1; 16]);
        let bytes = built.bytes;
        let flen = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap()) as usize;
        let body = bytes[..bytes.len() - 4 - flen].to_vec();
        let fctx = SealContext::footer(&built.name).unwrap();
        let footer = Footer::decode(&sealer.open(&fctx, &bytes[body.len()..bytes.len() - 4], FOOTER_CAP).unwrap(),
                                    body.len() as u64).unwrap();
        Fixture { store, sealer, name: built.name, body, footer }
    }

    /// Appends a sealed part (from a raw token stream) and returns where it is.
    fn append(fx: &mut Fixture, stream: &[u8]) -> PartRef {
        let ctx = SealContext::part(&fx.name, fx.body.len() as u64).unwrap();
        let sealed = fx.sealer.seal_stream(&ctx, stream);
        let r = PartRef { offset: fx.body.len() as u64, len: sealed.len() as u64 };
        fx.body.extend_from_slice(&sealed);
        r
    }

    fn install(fx: &Fixture, f: &Footer) {
        let sealed = fx.sealer.seal(&SealContext::footer(&fx.name).unwrap(), &f.encode());
        let mut obj = fx.body.clone();
        obj.extend_from_slice(&sealed);
        obj.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        fx.store.remove(&fx.name);
        fx.store.put_new(&fx.name, &obj).unwrap();
    }

    /// A doc block of `n` identical text records, as a few bytes of stream (one literal record, then a repeat).
    fn identical_records(n: usize) -> Vec<u8> {
        let mut rec = Vec::new();
        put_doc(&mut rec, &DocKey::Blob([0; 32]), DocClass::Text, 1);
        assert_eq!(rec.len(), MIN_DOC_RECORD);
        let mut st = vec![0u8];
        put_varint(&mut st, rec.len() as u64);
        st.extend_from_slice(&rec);
        st.push(1);
        put_varint(&mut st, rec.len() as u64);
        put_varint(&mut st, (rec.len() * (n - 1)) as u64);
        st
    }

    #[test]
    fn a_bomb_part_is_refused_at_the_cap() {
        let mut fx = fixture();
        // a doc block that expands to 4 GiB: refused by open() at PART_CAP, before it is produced
        let mut st = vec![0u8, 1, b'x', 1, 1];
        put_varint(&mut st, 4 << 30);
        let p = append(&mut fx, &st);
        let mut f = fx.footer.clone();
        f.doc_blocks[0] = p;
        install(&fx, &f);
        let s = open_segment(&fx.store, &fx.sealer, &fx.name).unwrap();
        assert_eq!(s.docs(&[0]).unwrap_err(), IndexError::BadMac);
        assert!(s.check().is_err());
    }

    #[test]
    fn a_bomb_footer_is_refused_at_the_cap() {
        let fx = fixture();
        let mut st = vec![0u8, 1, b'x', 1, 1];
        put_varint(&mut st, 4 << 30);
        let sealed = fx.sealer.seal_stream(&SealContext::footer(&fx.name).unwrap(), &st);
        let mut obj = fx.body.clone();
        obj.extend_from_slice(&sealed);
        obj.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        fx.store.remove(&fx.name);
        fx.store.put_new(&fx.name, &obj).unwrap();
        assert_eq!(open_segment(&fx.store, &fx.sealer, &fx.name).err(), Some(IndexError::BadMac));
    }

    #[test]
    fn a_part_past_the_ratio_cap_is_refused() {
        // 512 KiB of identical records from a few sealed bytes: under PART_CAP, but far over 64x its sealed size,
        // so open() refuses it (honest parts compress about 3x)
        let mut fx = fixture();
        let n = (512 << 10) / MIN_DOC_RECORD;
        let p = append(&mut fx, &identical_records(n));
        assert!(p.len < 200 && plain_cap(p.len as usize, PART_CAP) < 512 << 10);
        let mut f = fx.footer.clone();
        f.doc_blocks[0] = p;
        install(&fx, &f);
        let s = open_segment(&fx.store, &fx.sealer, &fx.name).unwrap();
        assert_eq!(s.docs(&[0]).unwrap_err(), IndexError::BadMac);
    }

    #[test]
    fn posting_entries_must_be_self_consistent() {
        // a page whose one entry claims more numbers than the dictionary may hold, or more bytes than its numbers
        let f = DictFooter { posting_block: 16, posting_len: 64, pages: vec![] };
        let page = |count: u64, len: u64| {
            let mut p = Vec::new();
            put_varint(&mut p, 0);
            put_varint(&mut p, 1);
            crate::format::put_part(&mut p, &PartRef { offset: 0, len: 10 });
            p.extend_from_slice(b"abc");
            put_varint(&mut p, count);
            put_varint(&mut p, 0);
            put_varint(&mut p, len);
            p
        };
        assert!(decode_page(&page(3, 15), b"abc", None, 100, &f, 3, 10).is_ok());
        assert_eq!(decode_page(&page(11, 15), b"abc", None, 100, &f, 3, 10).err(), Some(Corrupt("posting list size")));
        assert_eq!(decode_page(&page(2, 11), b"abc", None, 100, &f, 3, 10).err(), Some(Corrupt("posting list size")));
    }

    #[test]
    fn identical_records_cant_back_a_huge_count() {
        let mut fx = fixture();
        let per_block = PART_CAP / MIN_DOC_RECORD; // 29,959 records fill the cap
        let p = append(&mut fx, &identical_records(per_block));
        assert!(p.len < 200, "~30k records in {} sealed bytes", p.len);
        // a footer claiming ~2^31 docs in that block: refused (per-block cap)
        let mut f = fx.footer.clone();
        f.doc_blocks = vec![p];
        f.n_docs = u32::MAX / 2;
        f.n_text = f.n_docs;
        f.docs_per_block = f.n_docs;
        install(&fx, &f);
        assert!(matches!(open_segment(&fx.store, &fx.sealer, &fx.name).err(), Some(IndexError::Corrupt(_))));
        // claiming exactly what the block decodes to (within the per-block cap): refused by the sealed-length bound,
        // since ~30k records can't honestly fit in ~100 sealed bytes
        f.n_docs = per_block as u32;
        f.n_text = f.n_docs;
        f.docs_per_block = f.n_docs;
        install(&fx, &f);
        assert!(matches!(open_segment(&fx.store, &fx.sealer, &fx.name).err(), Some(IndexError::Corrupt(_))));
    }
}

/// Identity binding (PR A1; cloud-cli's rows): every part is sealed under its segment's name and its own offset, the
/// footer under the name, the manifest under its own context. Each swap row runs twice: refused with the binding,
/// and ACCEPTED (silently, with the wrong bytes) by a control sealer that ignores contexts, so the binding is what
/// refuses it.
#[cfg(test)]
mod binding {
    use super::*;
    use crate::build::{Params, SegmentBuilder};
    use crate::seal::{SealContext, TestSealer};
    use crate::store::MemStore;

    /// The control: a sealer that ignores the context (as sealing did before binding).
    struct Unbound(TestSealer);

    impl Sealer for Unbound {
        fn seal(&self, _: &SealContext, plain: &[u8]) -> Vec<u8> {
            self.0.seal(&SealContext::manifest(), plain)
        }
        fn open(&self, _: &SealContext, sealed: &[u8], max: usize) -> Result<Vec<u8>, crate::seal::SealError> {
            self.0.open(&SealContext::manifest(), sealed, max)
        }
        fn name_mac(&self, domain: &str, data: &[u8]) -> [u8; 32] {
            self.0.name_mac(domain, data)
        }
    }

    /// A segment of five blob docs, one doc per block (so its doc blocks are equal-sized parts), ids from `base`.
    fn built(sealer: &dyn Sealer, id: u8, base: u8) -> (String, Vec<u8>, Footer) {
        let mut b = SegmentBuilder::new(Params { docs_per_block: 1, ..Params::default() });
        for i in 0..5u8 {
            b.add_blob([base + i; 32], format!("doc {i} alpha\n").as_bytes());
        }
        let built = b.finish(sealer, [id; 16]);
        let bytes = built.bytes;
        let flen = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap()) as usize;
        let body = bytes.len() - 4 - flen;
        let fctx = SealContext::footer(&built.name).unwrap();
        let footer = Footer::decode(&sealer.open(&fctx, &bytes[body..bytes.len() - 4], FOOTER_CAP).unwrap(),
                                    body as u64).unwrap();
        (built.name, bytes, footer)
    }

    fn sealers() -> [(&'static str, Box<dyn Sealer>); 2] {
        [("bound", Box::new(TestSealer::new([5; 32]))), ("unbound", Box::new(Unbound(TestSealer::new([5; 32]))))]
    }

    #[test]
    fn own_parts_open() {
        for (what, s) in sealers() {
            let store = MemStore::new();
            let (name, bytes, _) = built(&*s, 1, 0);
            store.put_new(&name, &bytes).unwrap();
            let seg = open_segment(&store, &*s, &name).unwrap();
            assert!(seg.check().is_ok(), "{what}");
            assert_eq!(seg.docs(&[3]).unwrap()[0].key, DocKey::Blob([3; 32]), "{what}");
        }
    }

    #[test]
    fn a_part_from_another_segment_at_the_same_offset_is_refused() {
        for (what, s) in sealers() {
            let store = MemStore::new();
            let (a, mut bytes, fa) = built(&*s, 1, 0);
            let (_, other, fb) = built(&*s, 2, 100);
            let (ra, rb) = (fa.doc_blocks[0], fb.doc_blocks[0]);
            assert_eq!((ra.offset, ra.len), (rb.offset, rb.len), "same layout");
            let (o, l) = (ra.offset as usize, ra.len as usize);
            bytes[o..o + l].copy_from_slice(&other[o..o + l]);
            store.put_new(&a, &bytes).unwrap();
            let seg = open_segment(&store, &*s, &a).unwrap();
            match what {
                "bound" => assert_eq!(seg.docs(&[0]).unwrap_err(), IndexError::BadMac),
                // (the control opens it: segment B's doc stands in for A's, silently)
                _ => assert_eq!(seg.docs(&[0]).unwrap()[0].key, DocKey::Blob([100; 32])),
            }
        }
    }

    #[test]
    fn a_part_moved_to_another_offset_is_refused() {
        for (what, s) in sealers() {
            let store = MemStore::new();
            let (a, mut bytes, f) = built(&*s, 1, 0);
            let (r0, r1) = (f.doc_blocks[0], f.doc_blocks[1]);
            assert_eq!(r0.len, r1.len, "equal-sized parts");
            let part0 = bytes[r0.offset as usize..(r0.offset + r0.len) as usize].to_vec();
            bytes[r1.offset as usize..(r1.offset + r1.len) as usize].copy_from_slice(&part0);
            store.put_new(&a, &bytes).unwrap();
            let seg = open_segment(&store, &*s, &a).unwrap();
            match what {
                "bound" => assert_eq!(seg.docs(&[1]).unwrap_err(), IndexError::BadMac),
                // (the control: doc 1's slot silently holds doc 0)
                _ => assert_eq!(seg.docs(&[1]).unwrap()[0].key, DocKey::Blob([0; 32])),
            }
        }
    }

    #[test]
    fn a_segment_under_another_name_is_refused() {
        for (what, s) in sealers() {
            let store = MemStore::new();
            let (_, bytes, _) = built(&*s, 1, 0);
            let (b, _, _) = built(&*s, 2, 100);
            store.put_new(&b, &bytes).unwrap();
            let r = open_segment(&store, &*s, &b);
            match what {
                "bound" => assert_eq!(r.err(), Some(IndexError::BadMac)),
                _ => assert!(r.is_ok(), "the control opens A's bytes as segment B"),
            }
        }
    }

    #[test]
    fn cross_kind_and_cross_volume_are_refused() {
        let s = TestSealer::new([5; 32]);
        let store = MemStore::new();
        let (a, bytes, f) = built(&s, 1, 0);
        store.put_new(&a, &bytes).unwrap();
        // a segment's footer stored as the manifest
        let flen = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap()) as usize;
        let footer_sealed = &bytes[bytes.len() - 4 - flen..bytes.len() - 4];
        let ms = MemStore::new();
        ms.put_if(crate::manifest::MANIFEST, footer_sealed, None).unwrap();
        assert_eq!(crate::manifest::read_manifest(&ms, &s).err(), Some(IndexError::BadMac));
        // a part opened as a footer, and as the manifest
        let r = f.doc_blocks[0];
        let part = &bytes[r.offset as usize..(r.offset + r.len) as usize];
        assert!(s.open(&SealContext::footer(&a).unwrap(), part, PART_CAP).is_err());
        assert!(s.open(&SealContext::manifest(), part, PART_CAP).is_err());
        // a manifest stored as a segment (its sealed bytes as the footer)
        let m = s.seal(&SealContext::manifest(), &crate::manifest::Manifest::default().encode());
        let mut obj = m.clone();
        obj.extend_from_slice(&(m.len() as u32).to_le_bytes());
        let (b, _, _) = built(&s, 2, 100);
        store.put_new(&b, &obj).unwrap();
        assert_eq!(open_segment(&store, &s, &b).err(), Some(IndexError::BadMac));
        // another volume's key
        assert_eq!(open_segment(&store, &TestSealer::new([6; 32]), &a).err(), Some(IndexError::BadMac));
    }
}
