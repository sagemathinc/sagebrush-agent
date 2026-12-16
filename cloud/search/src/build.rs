//! Building a segment: documents in, one sealed object out.

use crate::docs::{is_binary, seam, BlobId, DocClass, DocKey, Extractor};
use crate::format::{put_doc, put_entry, put_part, put_postings, put_varint, Entry, Footer, PartRef};
use crate::plan::fold;
use crate::seal::Sealer;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug)]
/// Part sizes. The defaults keep every part at or under 64 KiB, so a reader can always fetch a whole part with one
/// GET (the fallback where ranged reads aren't available): 896 doc records of at most 73 bytes, 64 KiB posting
/// blocks, and dictionary pages of about 32 KiB of entries plus at most 512 block locations.
pub struct Params {
    pub docs_per_block: u32,
    /// Plaintext bytes per posting block.
    pub posting_block: u32,
    /// Plaintext bytes after which a dictionary page is closed.
    pub dict_page: u32,
}

impl Default for Params {
    fn default() -> Params {
        Params { docs_per_block: 896, posting_block: 64 * 1024, dict_page: 32 * 1024 }
    }
}

/// A dictionary page locates at most about this many posting blocks (one list longer than that gets its own page).
const MAX_PAGE_BLOCKS: u64 = 512;

/// A finished segment: its keyed object name (relative to the volume's `sbx/search/`) and its bytes.
pub struct Built {
    pub name: String,
    pub bytes: Vec<u8>,
    pub n_text: u32,
    pub n_docs: u32,
}

#[derive(Default)]
pub struct SegmentBuilder {
    params: Params,
    seen: HashSet<DocKey>,
    text: Vec<(DocKey, u64)>,
    other: Vec<(DocKey, DocClass, u64)>,
    postings: HashMap<u32, Vec<u32>>,
}

fn pack(t: &[u8]) -> u32 {
    (t[0] as u32) << 16 | (t[1] as u32) << 8 | t[2] as u32
}

impl SegmentBuilder {
    pub fn new(params: Params) -> SegmentBuilder {
        SegmentBuilder { params, ..Default::default() }
    }

    pub fn contains(&self, key: &DocKey) -> bool {
        self.seen.contains(key)
    }

    /// A data chunk. Returns false if this blob is already in the segment.
    pub fn add_blob(&mut self, id: BlobId, bytes: &[u8]) -> bool {
        let class = if is_binary(bytes) { DocClass::Binary } else { DocClass::Text };
        self.add(DocKey::Blob(id), class, bytes)
    }

    /// The seam between adjacent chunks `a` (bytes `a_bytes`) and `b` of one file.
    pub fn add_seam(&mut self, a: BlobId, b: BlobId, a_bytes: &[u8], b_bytes: &[u8]) -> bool {
        let key = DocKey::Seam(a, b);
        if self.seen.contains(&key) {
            return false;
        }
        let (class, text) = seam(a_bytes, b_bytes);
        self.add(key, class, &text)
    }

    /// A derived doc: an extractor's output for a whole file, or why there is none. `Err(class)` must be
    /// `DerivedFailed` or `DerivedCapped`; the doc is then recorded, unindexed, so a search reports it.
    pub fn add_derived(&mut self, content_id: BlobId, extractor: Extractor, version: u16,
                       output: Result<&[u8], DocClass>) -> bool {
        let key = DocKey::Derived(content_id, extractor, version);
        match output {
            Ok(text) => {
                let class = if is_binary(text) { DocClass::Binary } else { DocClass::Text };
                self.add(key, class, text)
            }
            Err(class) => {
                assert!(matches!(class, DocClass::DerivedFailed | DocClass::DerivedCapped), "not a derived failure");
                self.add(key, class, &[])
            }
        }
    }

    fn add(&mut self, key: DocKey, class: DocClass, bytes: &[u8]) -> bool {
        if !self.seen.insert(key) {
            return false;
        }
        if class != DocClass::Text {
            self.other.push((key, class, bytes.len() as u64));
            return true;
        }
        let doc = self.text.len() as u32;
        self.text.push((key, bytes.len() as u64));
        let folded = fold(bytes);
        let mut tris: Vec<u32> = folded.windows(3).map(pack).collect();
        tris.sort_unstable();
        tris.dedup();
        for t in tris {
            self.postings.entry(t).or_default().push(doc);
        }
        true
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Seals the segment. `random_id` makes the object's name; the caller draws it from a CSPRNG.
    pub fn finish(self, sealer: &dyn Sealer, random_id: [u8; 16]) -> Built {
        let p = self.params;
        let mut obj = Vec::new();
        let part = |obj: &mut Vec<u8>, plain: &[u8]| {
            let sealed = sealer.seal(plain);
            let r = PartRef { offset: obj.len() as u64, len: sealed.len() as u64 };
            obj.extend_from_slice(&sealed);
            r
        };

        let n_text = self.text.len() as u32;
        let docs: Vec<(DocKey, DocClass, u64)> = self.text.iter().map(|&(k, l)| (k, DocClass::Text, l))
            .chain(self.other.iter().copied()).collect();
        let n_docs = docs.len() as u32;
        let mut doc_blocks = Vec::new();
        for block in docs.chunks(p.docs_per_block as usize) {
            let mut plain = Vec::new();
            for (k, c, l) in block {
                put_doc(&mut plain, k, *c, *l);
            }
            doc_blocks.push(part(&mut obj, &plain));
        }

        let mut tris: Vec<(u32, Vec<u32>)> = self.postings.into_iter().collect();
        tris.sort_unstable_by_key(|(t, _)| *t);
        let mut stream = Vec::new();
        let mut entries = Vec::with_capacity(tris.len());
        for (t, list) in &tris {
            let offset = stream.len() as u64;
            put_postings(&mut stream, list);
            entries.push(Entry {
                tri: [(t >> 16) as u8, (t >> 8) as u8, *t as u8],
                count: list.len() as u32,
                offset,
                len: stream.len() as u64 - offset,
            });
        }

        // posting blocks first: each dictionary page records where the blocks its entries use are
        let posting_blocks: Vec<PartRef> = stream.chunks(p.posting_block as usize).map(|b| part(&mut obj, b)).collect();
        let pb = p.posting_block as u64;
        let mut groups: Vec<&[Entry]> = Vec::new();
        let (mut start, mut size) = (0usize, 0usize);
        for (i, e) in entries.iter().enumerate() {
            let mut enc = Vec::new();
            put_entry(&mut enc, e);
            size += enc.len();
            // a page also closes once its entries span MAX_PAGE_BLOCKS posting blocks, so its header stays small
            let span = (e.offset + e.len - 1) / pb - entries[start].offset / pb + 1;
            if size >= p.dict_page as usize || span >= MAX_PAGE_BLOCKS {
                groups.push(&entries[start..=i]);
                start = i + 1;
                size = 0;
            }
        }
        if start < entries.len() {
            groups.push(&entries[start..]);
        }
        let mut dict_pages = Vec::new();
        for g in groups {
            let first_block = g[0].offset / pb;
            let last_block = g.iter().map(|e| (e.offset + e.len - 1) / pb).max().unwrap();
            let mut page = Vec::new();
            put_varint(&mut page, first_block);
            put_varint(&mut page, last_block - first_block + 1);
            for k in first_block..=last_block {
                put_part(&mut page, &posting_blocks[k as usize]);
            }
            g.iter().for_each(|e| put_entry(&mut page, e));
            dict_pages.push((g[0].tri, part(&mut obj, &page)));
        }

        let footer = Footer {
            n_text,
            n_docs,
            docs_per_block: p.docs_per_block,
            posting_block: p.posting_block,
            posting_len: stream.len() as u64,
            doc_blocks,
            dict_pages,
        };
        let sealed = sealer.seal(&footer.encode());
        obj.extend_from_slice(&sealed);
        obj.extend_from_slice(&(sealed.len() as u32).to_le_bytes());

        let mac = sealer.name_mac("search-segment", &random_id);
        let mut name = String::from("seg/");
        for b in mac {
            name.push_str(&format!("{b:02x}"));
        }
        Built { name, bytes: obj, n_text, n_docs }
    }
}
