//! Building a segment: documents in, one sealed object out.

use crate::docs::{is_binary, seam, BlobId, DocClass, DocKey};
use crate::format::{put_doc, put_entry, put_postings, Entry, Footer, PartRef};
use crate::plan::fold;
use crate::seal::Sealer;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug)]
pub struct Params {
    pub docs_per_block: u32,
    /// Plaintext bytes per posting block.
    pub posting_block: u32,
    /// Plaintext bytes after which a dictionary page is closed.
    pub dict_page: u32,
}

impl Default for Params {
    fn default() -> Params {
        Params { docs_per_block: 4096, posting_block: 64 * 1024, dict_page: 32 * 1024 }
    }
}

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

    /// A notebook's decoded cell sources, keyed by the file's content id.
    pub fn add_notebook(&mut self, content_id: BlobId, decoded: &[u8]) -> bool {
        let class = if is_binary(decoded) { DocClass::Binary } else { DocClass::Text };
        self.add(DocKey::Notebook(content_id), class, decoded)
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

        let mut dict_pages = Vec::new();
        let mut page = Vec::new();
        let mut first = None;
        for e in &entries {
            first.get_or_insert(e.tri);
            put_entry(&mut page, e);
            if page.len() >= p.dict_page as usize {
                dict_pages.push((first.take().unwrap(), part(&mut obj, &page)));
                page.clear();
            }
        }
        if let Some(f) = first {
            dict_pages.push((f, part(&mut obj, &page)));
        }

        let posting_blocks = stream.chunks(p.posting_block as usize).map(|b| part(&mut obj, b)).collect();

        let footer = Footer {
            n_text,
            n_docs,
            docs_per_block: p.docs_per_block,
            posting_block: p.posting_block,
            posting_len: stream.len() as u64,
            doc_blocks,
            dict_pages,
            posting_blocks,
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
