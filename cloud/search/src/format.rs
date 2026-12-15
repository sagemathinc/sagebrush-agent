//! The segment object's byte layout.
//!
//! ```text
//! [sealed part]...[sealed part][sealed footer][footer length: u32 LE]
//! ```
//! Parts are sealed one by one, so a part is the unit of fetch and of authentication. The footer locates every part.
//! - **Doc blocks:** `docs_per_block` doc records each, in doc-number order. Text docs come first (0..n_text) and are
//!   the only ones with postings; the rest are recorded for coverage.
//! - **Dictionary pages:** a header locating the posting blocks the page's entries use, then the entries (trigram,
//!   doc count, offset and length in the posting stream), sorted by trigram. The footer keeps each page's first
//!   trigram. Block locations live in the pages, not the footer, so the footer grows with the dictionary's page count
//!   only: a query on a large merged segment still reads a small footer.
//! - **Posting blocks:** the posting stream (each trigram's doc numbers, delta+varint), cut into `posting_block`-byte
//!   pieces.
//!
//! Trigrams are stored raw (ASCII-folded): every part is sealed, so they're never visible to the store.
//! Every decoder checks what it reads: anything inconsistent is [`Corrupt`], never a shorter answer.

use crate::docs::{DocClass, DocKey, Extractor};
use crate::plan::Trigram;

pub(crate) const MAGIC: &[u8; 4] = b"SBXS";
pub(crate) const FORMAT_VERSION: u8 = 1;
/// The tail a reader fetches first: normally the whole footer.
pub(crate) const TAIL_FETCH: u64 = 16 * 1024;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Footer {
    pub n_text: u32,
    pub n_docs: u32,
    pub docs_per_block: u32,
    pub posting_block: u32,
    pub posting_len: u64,
    pub doc_blocks: Vec<PartRef>,
    pub dict_pages: Vec<(Trigram, PartRef)>,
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

impl Footer {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.push(FORMAT_VERSION);
        for v in [self.n_text as u64, self.n_docs as u64, self.docs_per_block as u64, self.posting_block as u64,
                  self.posting_len] {
            put_varint(&mut out, v);
        }
        put_varint(&mut out, self.doc_blocks.len() as u64);
        self.doc_blocks.iter().for_each(|p| put_part(&mut out, p));
        put_varint(&mut out, self.dict_pages.len() as u64);
        for (t, p) in &self.dict_pages {
            out.extend_from_slice(t);
            put_part(&mut out, p);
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
        let posting_block = c.varint_u32()?;
        let posting_len = c.varint()?;
        if n_text > n_docs || docs_per_block == 0 || posting_block == 0 {
            return Err(Corrupt("bad counts"));
        }
        let n = c.varint()? as usize;
        if n != (n_docs as usize).div_ceil(docs_per_block as usize) {
            return Err(Corrupt("doc block count"));
        }
        let doc_blocks = (0..n).map(|_| get_part(&mut c, body_len)).collect::<Result<Vec<_>, _>>()?;
        let n = c.varint()? as usize;
        let mut dict_pages = Vec::with_capacity(n.min(1 << 20));
        for _ in 0..n {
            let t: Trigram = c.bytes(3)?.try_into().unwrap();
            if dict_pages.last().is_some_and(|(prev, _)| *prev >= t) {
                return Err(Corrupt("dictionary pages out of order"));
            }
            dict_pages.push((t, get_part(&mut c, body_len)?));
        }
        if !c.done() {
            return Err(Corrupt("trailing bytes in the footer"));
        }
        Ok(Footer { n_text, n_docs, docs_per_block, posting_block, posting_len, doc_blocks, dict_pages })
    }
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

/// A dictionary entry: a trigram's posting list is `len` bytes at `offset` in the posting stream, `count` docs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub tri: Trigram,
    pub count: u32,
    pub offset: u64,
    pub len: u64,
}

pub(crate) fn put_entry(out: &mut Vec<u8>, e: &Entry) {
    out.extend_from_slice(&e.tri);
    put_varint(out, e.count as u64);
    put_varint(out, e.offset);
    put_varint(out, e.len);
}

pub(crate) fn get_entry(c: &mut Cursor) -> Result<Entry, Corrupt> {
    Ok(Entry { tri: c.bytes(3)?.try_into().unwrap(), count: c.varint_u32()?, offset: c.varint()?, len: c.varint()? })
}

/// Encodes a strictly increasing doc list: the first number, then each gap minus one.
pub(crate) fn put_postings(out: &mut Vec<u8>, docs: &[u32]) {
    let mut prev: Option<u32> = None;
    for &d in docs {
        put_varint(out, match prev {
            None => d as u64,
            Some(p) => (d - p - 1) as u64,
        });
        prev = Some(d);
    }
}

/// Decodes exactly `count` doc numbers from `b` (all of it), each below `limit`.
pub(crate) fn get_postings(b: &[u8], count: u32, limit: u32) -> Result<Vec<u32>, Corrupt> {
    let mut c = Cursor::new(b);
    let mut out = Vec::with_capacity(count.min(1 << 20) as usize);
    let mut next: u64 = 0;
    for _ in 0..count {
        let d = next.checked_add(c.varint()?).ok_or(Corrupt("posting overflow"))?;
        if d >= limit as u64 {
            return Err(Corrupt("posting past the last text doc"));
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
    }
}
