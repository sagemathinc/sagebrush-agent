//! The segment object's byte layout.
//!
//! ```text
//! [sealed part]...[sealed part][sealed footer][footer length: u32 LE]
//! ```
//! Parts are sealed one by one, so a part is the unit of fetch and of authentication. The footer locates every part,
//! directly or through a dictionary page. Every part is at most 64 KiB.
//! - **Doc blocks:** `docs_per_block` doc records each, in doc-number order. Text docs come first (0..n_text) and are
//!   the only ones with content postings; the rest are recorded for coverage.
//! - **Row blocks:** file rows `(op, path, content id)`, one per file node a push added, changed or removed, packed
//!   up to [`ROW_BLOCK`] bytes. The footer keeps each block's first row number.
//! - **Three dictionaries**, one format, different keys:
//!   - *content*: a folded trigram (3 bytes) -> text doc numbers;
//!   - *blobs*: a blob id or a file content id (32 bytes) -> the row numbers of the files holding it;
//!   - *names*: a folded trigram of a path (3 bytes) -> row numbers;
//!   - *docs*: the hash of a doc key (32 bytes, [`doc_key_hash`]) -> that doc's number: "is this doc indexed here?",
//!     answered from dictionary pages, without reading the doc table.
//!
//!   Each has dictionary pages (a header locating the posting blocks the page's entries use, then the entries: key,
//!   count, offset and length in that dictionary's posting stream, sorted by key) and posting blocks (the stream,
//!   delta+varint, cut into `posting_block`-byte pieces). The footer keeps each page's first key. Block locations
//!   live in the pages, so the footer grows only with the number of pages.
//!
//! Keys, paths and ids are stored raw: every part is sealed, so the store never sees them. Every decoder checks what it
//! reads: anything inconsistent is [`Corrupt`], never a shorter answer.

use crate::docs::{BlobId, DocClass, DocKey, Extractor};

pub(crate) const MAGIC: &[u8; 4] = b"SBXS";
pub(crate) const FORMAT_VERSION: u8 = 1;
/// The tail a reader fetches first: normally the whole footer.
pub(crate) const TAIL_FETCH: u64 = 16 * 1024;
/// The largest plaintext a part may open to (a sealed part is at most about 64 KiB; zstd can't make an honest one
/// expand 16 times). `Sealer::open` refuses more, so a decompression bomb is refused at this size.
pub const PART_CAP: usize = 1 << 20;
/// The same for a segment's footer, and for the manifest.
pub const FOOTER_CAP: usize = 4 << 20;
pub const MANIFEST_CAP: usize = 16 << 20;
/// The smallest a doc record or a row can be (kind, class, a 1-byte length, a 32-byte id; op, a 1-byte path length,
/// an empty path, a 32-byte content id): with [`PART_CAP`], it bounds how many records a block can really hold.
pub(crate) const MIN_DOC_RECORD: usize = 35;
pub(crate) const MIN_ROW_RECORD: usize = 34;
/// The most doc records a doc block may claim (the builder writes 896).
pub(crate) const MAX_DOCS_PER_BLOCK: u32 = (PART_CAP / MIN_DOC_RECORD) as u32;
/// A row block closes before it would pass this many plaintext bytes.
pub(crate) const ROW_BLOCK: usize = 60 * 1024;
/// The longest path a row holds; a longer one isn't indexed (the builder says so, and the push records a gap).
pub const MAX_PATH: usize = 32 * 1024;

/// The three dictionaries, by index, and their key widths.
pub(crate) const DICT_CONTENT: usize = 0;
pub(crate) const DICT_BLOBS: usize = 1;
pub(crate) const DICT_NAMES: usize = 2;
pub(crate) const DICT_DOCS: usize = 3;
pub(crate) const KEY_WIDTH: [usize; 4] = [3, 32, 3, 32];

/// A doc key's fixed-width name in the docs dictionary: SHA-256 over the key's encoding (kind, ids, extractor and
/// version), so a seam's 64 bytes and a derived doc's 36 fit one key width. Sealed with the rest; never in a name.
pub fn doc_key_hash(key: &DocKey) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut enc = Vec::with_capacity(80);
    put_doc(&mut enc, key, DocClass::Text, 0);
    // (the class and length bytes are fixed above, so the hash depends on the key alone)
    Sha256::digest(&enc).into()
}

/// Something in a segment doesn't add up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Corrupt(pub &'static str);

pub(crate) fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Cursor<'a> {
        Cursor { b, pos: 0 }
    }

    pub(crate) fn done(&self) -> bool {
        self.pos == self.b.len()
    }

    pub(crate) fn bytes(&mut self, n: usize) -> Result<&'a [u8], Corrupt> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.b.len()).ok_or(Corrupt("truncated"))?;
        let s = &self.b[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Corrupt> {
        Ok(self.bytes(1)?[0])
    }

    pub(crate) fn varint(&mut self) -> Result<u64, Corrupt> {
        let mut v = 0u64;
        for i in 0..10 {
            let byte = self.u8()?;
            let bits = (byte & 0x7f) as u64;
            if i == 9 && bits > 1 {
                return Err(Corrupt("varint overflow"));
            }
            v |= bits << (7 * i);
            if byte & 0x80 == 0 {
                return Ok(v);
            }
        }
        Err(Corrupt("varint too long"))
    }

    pub(crate) fn varint_u32(&mut self) -> Result<u32, Corrupt> {
        u32::try_from(self.varint()?).map_err(|_| Corrupt("value too large"))
    }

    pub(crate) fn id(&mut self) -> Result<[u8; 32], Corrupt> {
        Ok(self.bytes(32)?.try_into().unwrap())
    }
}

/// Where a sealed part sits in the object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PartRef {
    pub offset: u64,
    pub len: u64,
}

pub(crate) fn put_part(out: &mut Vec<u8>, p: &PartRef) {
    put_varint(out, p.offset);
    put_varint(out, p.len);
}

pub(crate) fn get_part(c: &mut Cursor, body_len: u64) -> Result<PartRef, Corrupt> {
    let p = PartRef { offset: c.varint()?, len: c.varint()? };
    match p.offset.checked_add(p.len) {
        Some(end) if end <= body_len => Ok(p),
        _ => Err(Corrupt("part outside the object")),
    }
}

/// One dictionary's place in the footer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DictFooter {
    pub posting_block: u32,
    pub posting_len: u64,
    /// Each page's first key, and where the page is.
    pub pages: Vec<(Vec<u8>, PartRef)>,
}

impl DictFooter {
    pub(crate) fn n_blocks(&self) -> u64 {
        self.posting_len.div_ceil(self.posting_block as u64)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Footer {
    pub n_text: u32,
    pub n_docs: u32,
    pub docs_per_block: u32,
    pub doc_blocks: Vec<PartRef>,
    pub n_rows: u32,
    /// Each row block's first row number, and where the block is.
    pub row_blocks: Vec<(u32, PartRef)>,
    /// Content, blobs, names, docs (see [`DICT_CONTENT`] and the others).
    pub dicts: Vec<DictFooter>,
}

impl Footer {
    /// What posting lists in dictionary `d` may hold: doc numbers below n_text, or row numbers below n_rows.
    pub(crate) fn limit(&self, d: usize) -> u32 {
        match d {
            DICT_CONTENT => self.n_text,
            DICT_DOCS => self.n_docs,
            _ => self.n_rows,
        }
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(FORMAT_VERSION);
        for v in [self.n_text, self.n_docs, self.docs_per_block] {
            put_varint(&mut out, v as u64);
        }
        put_varint(&mut out, self.doc_blocks.len() as u64);
        self.doc_blocks.iter().for_each(|p| put_part(&mut out, p));
        put_varint(&mut out, self.n_rows as u64);
        put_varint(&mut out, self.row_blocks.len() as u64);
        for (first, p) in &self.row_blocks {
            put_varint(&mut out, *first as u64);
            put_part(&mut out, p);
        }
        for d in &self.dicts {
            put_varint(&mut out, d.posting_block as u64);
            put_varint(&mut out, d.posting_len);
            put_varint(&mut out, d.pages.len() as u64);
            for (k, p) in &d.pages {
                out.extend_from_slice(k);
                put_part(&mut out, p);
            }
        }
        out
    }

    /// Decodes and checks a footer; `body_len` is the object's length before the sealed footer.
    pub(crate) fn decode(b: &[u8], body_len: u64) -> Result<Footer, Corrupt> {
        let mut c = Cursor::new(b);
        if c.bytes(4)? != MAGIC {
            return Err(Corrupt("not a search segment"));
        }
        if c.u8()? != FORMAT_VERSION {
            return Err(Corrupt("unknown segment version"));
        }
        let n_text = c.varint_u32()?;
        let n_docs = c.varint_u32()?;
        let docs_per_block = c.varint_u32()?;
        if n_text > n_docs || docs_per_block == 0 {
            return Err(Corrupt("bad counts"));
        }
        let n = c.varint()? as usize;
        // (every list below is bounded by the footer's own bytes before anything is allocated for it: a doc block's
        // location takes at least 2 bytes, a row block's at least 3)
        if n != (n_docs as usize).div_ceil(docs_per_block as usize) || n > b.len() / 2 {
            return Err(Corrupt("doc block count"));
        }
        let doc_blocks = (0..n).map(|_| get_part(&mut c, body_len)).collect::<Result<Vec<_>, _>>()?;
        // counts must be backed by bytes. Two bounds, since production compresses (a key holder's identical ids cost
        // almost no sealed bytes): a block opens to at most PART_CAP, so it holds at most PART_CAP / MIN_DOC_RECORD
        // docs; and, the tighter bound for honest data (random 32-byte ids don't compress), no more docs than sealed
        // bytes. Readers also never allocate from a count (they decode block by block); these refuse the lie early.
        if docs_per_block > MAX_DOCS_PER_BLOCK || n_docs as u64 > doc_blocks.iter().map(|p| p.len).sum::<u64>() {
            return Err(Corrupt("more docs than their blocks can hold"));
        }
        let n_rows = c.varint_u32()?;
        let n = c.varint()? as usize;
        if (n == 0) != (n_rows == 0) || n > n_rows as usize || n > b.len() / 3 {
            return Err(Corrupt("row block count"));
        }
        let mut row_blocks: Vec<(u32, PartRef)> = Vec::with_capacity(n);
        for i in 0..n {
            let first = c.varint_u32()?;
            let ok = if i == 0 { first == 0 } else { first > row_blocks[i - 1].0 && first < n_rows };
            if !ok {
                return Err(Corrupt("row blocks out of order"));
            }
            row_blocks.push((first, get_part(&mut c, body_len)?));
        }
        // (the same for rows)
        if n_rows as u64 > row_blocks.iter().map(|(_, p)| p.len).sum::<u64>()
            || n_rows as u64 > row_blocks.len() as u64 * (PART_CAP / MIN_ROW_RECORD) as u64 {
            return Err(Corrupt("more rows than their blocks can hold"));
        }
        let mut dicts = Vec::with_capacity(KEY_WIDTH.len());
        for width in KEY_WIDTH {
            let posting_block = c.varint_u32()?;
            let posting_len = c.varint()?;
            if posting_block == 0 || posting_block as usize > PART_CAP {
                return Err(Corrupt("bad posting block size"));
            }
            let n = c.varint()? as usize;
            // each page costs at least its key and two varints in this footer: a claimed count can't outrun the bytes
            if n > b.len() / (width + 2) {
                return Err(Corrupt("dictionary page count"));
            }
            let mut pages: Vec<(Vec<u8>, PartRef)> = Vec::with_capacity(n);
            for _ in 0..n {
                let k = c.bytes(width)?.to_vec();
                if pages.last().is_some_and(|(prev, _)| *prev >= k) {
                    return Err(Corrupt("dictionary pages out of order"));
                }
                pages.push((k, get_part(&mut c, body_len)?));
            }
            if pages.is_empty() != (posting_len == 0) {
                return Err(Corrupt("dictionary without postings"));
            }
            dicts.push(DictFooter { posting_block, posting_len, pages });
        }
        if !c.done() {
            return Err(Corrupt("trailing bytes in the footer"));
        }
        Ok(Footer { n_text, n_docs, docs_per_block, doc_blocks, n_rows, row_blocks, dicts })
    }
}

/// Test-only structured mutation (gate 3's generator): a footer plaintext with its counts set huge but CONSISTENT
/// with each other, so it passes the cheap cross-checks and reaches the bounds and the block decoders. `pick` chooses
/// the lie. None if `plain` isn't a footer.
#[cfg(any(test, feature = "test-sealer"))]
pub fn forge_footer_counts(plain: &[u8], pick: u64) -> Option<Vec<u8>> {
    let mut f = Footer::decode(plain, u64::MAX).ok()?;
    let huge = (u32::MAX / 2) - (pick >> 8) as u32 % 1000;
    match pick % 5 {
        0 if !f.doc_blocks.is_empty() => {
            // ~2^31 docs in one block
            f.n_docs = huge;
            f.n_text = huge;
            f.docs_per_block = huge;
            f.doc_blocks.truncate(1);
        }
        1 if !f.row_blocks.is_empty() => {
            f.n_rows = huge;
            f.row_blocks.truncate(1);
        }
        2 => f.dicts.iter_mut().for_each(|d| d.posting_len = u64::MAX / 4),
        3 if !f.doc_blocks.is_empty() => {
            // the most docs per block the cap allows, every block "full": consistent, and within the per-block cap
            f.docs_per_block = MAX_DOCS_PER_BLOCK;
            f.n_docs = MAX_DOCS_PER_BLOCK.saturating_mul(f.doc_blocks.len() as u32);
            f.n_text = f.n_docs;
        }
        _ => f.n_text = f.n_docs,
    }
    Some(f.encode())
}

pub(crate) fn put_doc(out: &mut Vec<u8>, key: &DocKey, class: DocClass, len: u64) {
    match key {
        DocKey::Blob(id) => {
            out.push(0);
            out.push(class.code());
            put_varint(out, len);
            out.extend_from_slice(id);
        }
        DocKey::Seam(a, b) => {
            out.push(1);
            out.push(class.code());
            put_varint(out, len);
            out.extend_from_slice(a);
            out.extend_from_slice(b);
        }
        DocKey::Derived(id, ex, ver) => {
            out.push(2);
            out.push(class.code());
            put_varint(out, len);
            out.extend_from_slice(id);
            out.extend_from_slice(&ex.code().to_le_bytes());
            out.extend_from_slice(&ver.to_le_bytes());
        }
    }
}

pub(crate) fn get_doc(c: &mut Cursor) -> Result<(DocKey, DocClass, u64), Corrupt> {
    let kind = c.u8()?;
    let class = DocClass::from_code(c.u8()?).ok_or(Corrupt("unknown doc class"))?;
    let len = c.varint()?;
    let key = match kind {
        0 => DocKey::Blob(c.id()?),
        1 => DocKey::Seam(c.id()?, c.id()?),
        2 => {
            let id = c.id()?;
            let ex = u16::from_le_bytes(c.bytes(2)?.try_into().unwrap());
            let ver = u16::from_le_bytes(c.bytes(2)?.try_into().unwrap());
            DocKey::Derived(id, Extractor::from_code(ex).ok_or(Corrupt("unknown extractor"))?, ver)
        }
        _ => return Err(Corrupt("unknown doc kind")),
    };
    Ok((key, class, len))
}

/// What a push did to a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RowOp {
    /// Added or changed: the path holds `content_id` from this push on.
    Add,
    /// Removed (or renamed away) in this push.
    Del,
}

/// A file row: what a push did to one path.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Row {
    pub op: RowOp,
    pub path: Vec<u8>,
    pub content_id: BlobId,
}

pub(crate) fn put_row(out: &mut Vec<u8>, r: &Row) {
    out.push(match r.op {
        RowOp::Add => 0,
        RowOp::Del => 1,
    });
    put_varint(out, r.path.len() as u64);
    out.extend_from_slice(&r.path);
    out.extend_from_slice(&r.content_id);
}

pub(crate) fn get_row(c: &mut Cursor) -> Result<Row, Corrupt> {
    let op = match c.u8()? {
        0 => RowOp::Add,
        1 => RowOp::Del,
        _ => return Err(Corrupt("unknown row op")),
    };
    let n = c.varint()? as usize;
    if n > MAX_PATH {
        return Err(Corrupt("path too long"));
    }
    let path = c.bytes(n)?.to_vec();
    Ok(Row { op, path, content_id: c.id()? })
}

/// A dictionary entry: a key's posting list is `len` bytes at `offset` in its dictionary's stream, `count` numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub key: Vec<u8>,
    pub count: u32,
    pub offset: u64,
    pub len: u64,
}

pub(crate) fn put_entry(out: &mut Vec<u8>, e: &Entry) {
    out.extend_from_slice(&e.key);
    put_varint(out, e.count as u64);
    put_varint(out, e.offset);
    put_varint(out, e.len);
}

pub(crate) fn get_entry(c: &mut Cursor, width: usize) -> Result<Entry, Corrupt> {
    Ok(Entry { key: c.bytes(width)?.to_vec(), count: c.varint_u32()?, offset: c.varint()?, len: c.varint()? })
}

/// Encodes a strictly increasing list: the first number, then each gap minus one.
pub(crate) fn put_postings(out: &mut Vec<u8>, nums: &[u32]) {
    let mut prev: Option<u32> = None;
    for &d in nums {
        put_varint(out, match prev {
            None => d as u64,
            Some(p) => (d - p - 1) as u64,
        });
        prev = Some(d);
    }
}

/// Decodes exactly `count` numbers from `b` (all of it), each below `limit`.
pub(crate) fn get_postings(b: &[u8], count: u32, limit: u32) -> Result<Vec<u32>, Corrupt> {
    // every number takes at least one byte: a claimed count can't outrun the bytes
    if count as usize > b.len() {
        return Err(Corrupt("posting count"));
    }
    let mut c = Cursor::new(b);
    let mut out = Vec::with_capacity(count as usize);
    let mut next: u64 = 0;
    for _ in 0..count {
        let d = next.checked_add(c.varint()?).ok_or(Corrupt("posting overflow"))?;
        if d >= limit as u64 {
            return Err(Corrupt("posting past the end"));
        }
        out.push(d as u32);
        next = d + 1;
    }
    if !c.done() {
        return Err(Corrupt("posting list length"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_round_trip() {
        for v in [0, 1, 127, 128, 300, u32::MAX as u64, u64::MAX] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            let mut c = Cursor::new(&b);
            assert_eq!(c.varint().unwrap(), v);
            assert!(c.done());
        }
        assert!(Cursor::new(&[0xff; 11]).varint().is_err());
        assert!(Cursor::new(&[0x80]).varint().is_err());
    }

    #[test]
    fn postings_round_trip_and_checks() {
        let docs = [0, 1, 5, 200, 70_000];
        let mut b = Vec::new();
        put_postings(&mut b, &docs);
        assert_eq!(get_postings(&b, 5, 70_001).unwrap(), docs);
        assert!(get_postings(&b, 5, 70_000).is_err(), "a doc past the limit");
        assert!(get_postings(&b, 4, 70_001).is_err(), "bytes left over");
        assert!(get_postings(&b, 6, 70_001).is_err(), "too few bytes");
        assert!(get_postings(&b, u32::MAX, u32::MAX).is_err(), "a huge claimed count is refused before allocating");
    }

    fn part(offset: u64, len: u64) -> PartRef {
        PartRef { offset, len }
    }

    /// A consistent footer: 5 docs in blocks of 2 (3 blocks), 3 rows in 2 blocks, and three dictionaries.
    fn good() -> Footer {
        let dict = |pages: Vec<(Vec<u8>, PartRef)>| DictFooter { posting_block: 16, posting_len: 20, pages };
        Footer {
            n_text: 4,
            n_docs: 5,
            docs_per_block: 2,
            doc_blocks: vec![part(0, 10), part(10, 10), part(20, 10)],
            n_rows: 3,
            row_blocks: vec![(0, part(30, 10)), (2, part(40, 10))],
            dicts: vec![dict(vec![(b"abc".to_vec(), part(50, 10)), (b"abd".to_vec(), part(60, 10))]),
                        dict(vec![(vec![1; 32], part(70, 10))]),
                        dict(vec![(b"xyz".to_vec(), part(80, 10))]),
                        dict(vec![(vec![2; 32], part(90, 10))])],
        }
    }

    fn decode(f: &Footer) -> Result<Footer, Corrupt> {
        Footer::decode(&f.encode(), 100)
    }

    // Each footer check, reached directly (in a real segment the footer is sealed, so only a key holder could write
    // these): every one is an error, never a footer that decodes.
    #[test]
    fn footer_checks_each_refuse() {
        assert_eq!(decode(&good()).unwrap(), good());
        let bad = |f: &dyn Fn(&mut Footer), why: &str| {
            let mut x = good();
            f(&mut x);
            assert_eq!(decode(&x).map_err(|e| e.0), Err(why), "{why}");
        };
        bad(&|f| f.n_text = 6, "bad counts");
        bad(&|f| f.docs_per_block = 0, "bad counts");
        bad(&|f| f.doc_blocks.pop().map(|_| ()).unwrap(), "doc block count");
        bad(&|f| f.doc_blocks.push(part(0, 1)), "doc block count");
        bad(&|f| f.doc_blocks[1] = part(95, 10), "part outside the object");
        bad(&|f| f.row_blocks.clear(), "row block count");
        bad(&|f| f.n_rows = 0, "row block count");
        bad(&|f| f.row_blocks[0].0 = 1, "row blocks out of order");
        bad(&|f| f.row_blocks[1].0 = 0, "row blocks out of order");
        bad(&|f| f.row_blocks[1].0 = 3, "row blocks out of order");
        bad(&|f| f.dicts[0].pages.swap(0, 1), "dictionary pages out of order");
        bad(&|f| f.dicts[0].pages[1].0 = b"abc".to_vec(), "dictionary pages out of order");
        bad(&|f| f.dicts[1].posting_block = 0, "bad posting block size");
        bad(&|f| f.dicts[1].posting_block = PART_CAP as u32 + 1, "bad posting block size");
        bad(&|f| f.dicts[2].posting_len = 0, "dictionary without postings");
        bad(&|f| f.dicts[2].pages.clear(), "dictionary without postings");
        bad(&|f| {
            f.docs_per_block = MAX_DOCS_PER_BLOCK + 1;
            f.doc_blocks = vec![part(0, 30)];
        }, "more docs than their blocks can hold");
        bad(&|f| {
            f.n_docs = 31;
            f.n_text = 31;
            f.docs_per_block = 31;
            f.doc_blocks = vec![part(0, 30)];
        }, "more docs than their blocks can hold");
        bad(&|f| {
            f.n_rows = 21;
            f.row_blocks = vec![(0, part(30, 20))];
        }, "more rows than their blocks can hold");
        bad(&|f| {
            f.n_rows = (PART_CAP / MIN_ROW_RECORD) as u32 + 1;
            f.row_blocks = vec![(0, part(0, 100))];
            f.doc_blocks = vec![part(0, 10), part(10, 10), part(20, 10)];
        }, "more rows than their blocks can hold");
        // GB4 alone: enough sealed bytes for the rows, but more rows than one block can hold under PART_CAP
        let mut f = good();
        f.n_rows = (PART_CAP / MIN_ROW_RECORD) as u32 + 1;
        f.row_blocks = vec![(0, part(0, 100_000))];
        assert_eq!(Footer::decode(&f.encode(), 200_000).map_err(|e| e.0), Err("more rows than their blocks can hold"));
        let mut b = good().encode();
        b.push(0);
        assert_eq!(Footer::decode(&b, 100), Err(Corrupt("trailing bytes in the footer")));
        let mut b = good().encode();
        b[4] = 99;
        assert_eq!(Footer::decode(&b, 100), Err(Corrupt("unknown segment version")));
        assert_eq!(Footer::decode(b"XXXX", 100), Err(Corrupt("not a search segment")));
        // a page count the footer's bytes can't hold is refused before allocating
        let mut f = good();
        f.dicts.truncate(3);
        let mut b = f.encode();
        for v in [16, 20, u32::MAX as u64] {
            put_varint(&mut b, v);
        }
        assert_eq!(Footer::decode(&b, 100), Err(Corrupt("dictionary page count")));
    }

    #[test]
    fn rows_round_trip_and_checks() {
        let r = Row { op: RowOp::Del, path: b"a/b\xffc".to_vec(), content_id: [7; 32] };
        let mut b = Vec::new();
        put_row(&mut b, &r);
        let mut c = Cursor::new(&b);
        assert_eq!(get_row(&mut c).unwrap(), r);
        assert!(c.done());
        let mut long = vec![0u8];
        put_varint(&mut long, (MAX_PATH + 1) as u64);
        assert_eq!(get_row(&mut Cursor::new(&long)), Err(Corrupt("path too long")));
    }
}
