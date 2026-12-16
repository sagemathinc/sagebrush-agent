//! Building a segment: documents and file rows in, one sealed object out.

use crate::docs::{is_binary, seam, BlobId, DocClass, DocKey, Extractor};
use crate::format::{doc_key_hash, put_doc, put_entry, put_part, put_postings, put_row, put_varint, DictFooter, Entry,
                    Footer, PartRef, Row, RowOp, MAX_PATH, ROW_BLOCK};
use crate::plan::fold;
use crate::seal::{SealContext, Sealer};
use std::collections::{BTreeSet, HashMap, HashSet};

#[derive(Clone, Copy, Debug)]
/// Part sizes. The defaults keep every part at or under 64 KiB, so a reader can always fetch a whole part with one
/// GET (the fallback where ranged reads aren't available): 896 doc records of at most 73 bytes, row blocks of at most
/// 60 KiB, 64 KiB posting blocks, and dictionary pages of about 32 KiB of entries plus at most 512 block locations.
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
    pub n_rows: u32,
}

#[derive(Default)]
pub struct SegmentBuilder {
    params: Params,
    seen: HashSet<DocKey>,
    text: Vec<(DocKey, u64)>,
    other: Vec<(DocKey, DocClass, u64)>,
    content: HashMap<u32, Vec<u32>>,
    rows: Vec<Row>,
    blobs: HashMap<BlobId, Vec<u32>>,
    names: HashMap<u32, Vec<u32>>,
    /// (test-only forgeries of the docs dictionary)
    aliases: Vec<(DocKey, DocKey)>,
}

pub(crate) fn pack(t: &[u8]) -> u32 {
    (t[0] as u32) << 16 | (t[1] as u32) << 8 | t[2] as u32
}

fn unpack(t: u32) -> Vec<u8> {
    vec![(t >> 16) as u8, (t >> 8) as u8, t as u8]
}

/// The distinct folded trigrams of some bytes, packed.
pub(crate) fn trigram_set(bytes: &[u8]) -> Vec<u32> {
    let folded = fold(bytes);
    let mut tris: Vec<u32> = folded.windows(3).map(pack).collect();
    tris.sort_unstable();
    tris.dedup();
    tris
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

    /// A doc whose trigram set is already known (a merge copies docs between segments without their bytes).
    pub(crate) fn add_with_trigrams(&mut self, key: DocKey, class: DocClass, len: u64, tris: &[u32]) -> bool {
        if !self.seen.insert(key) {
            return false;
        }
        if class != DocClass::Text {
            self.other.push((key, class, len));
            return true;
        }
        let doc = self.text.len() as u32;
        self.text.push((key, len));
        for &t in tris {
            self.content.entry(t).or_default().push(doc);
        }
        true
    }

    /// A row whose blob keys are already known (a merge carries them over from the source segments).
    pub(crate) fn add_row_with_keys(&mut self, row: Row, keys: &BTreeSet<BlobId>) {
        let r = self.rows.len() as u32;
        if row.op == RowOp::Add {
            for k in keys {
                self.blobs.entry(*k).or_default().push(r);
            }
            for t in trigram_set(&row.path) {
                self.names.entry(t).or_default().push(r);
            }
        }
        self.rows.push(row);
    }

    /// Test-only forgery: make the docs dictionary say `alias` is the doc `target` (a hostile writer holding the key
    /// could), for the `verify_index` rows.
    #[cfg(any(test, feature = "test-sealer"))]
    pub fn forge_doc_alias(&mut self, alias: DocKey, target: DocKey) {
        self.aliases.push((alias, target));
    }

    /// Test-only forgery: drop every posting of one trigram, as a hostile writer holding the key could (for the
    /// `--verify-index` rows).
    #[cfg(any(test, feature = "test-sealer"))]
    pub fn forge_drop_trigram(&mut self, t: [u8; 3]) {
        self.content.remove(&pack(&t));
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
        for t in trigram_set(bytes) {
            self.content.entry(t).or_default().push(doc);
        }
        true
    }

    /// A file row: what this push did to `path`. For [`RowOp::Add`], `blobs` is the file's chunk list. The row makes
    /// every one of those blobs (and the content id) lead to this path, and the path's name searchable; that holds
    /// even when the blobs' docs are already indexed by an earlier segment (a copy, a rename). Returns false, adding
    /// nothing, for a path longer than [`MAX_PATH`]: the caller records it as a gap.
    pub fn add_file(&mut self, op: RowOp, path: &[u8], content_id: BlobId, blobs: &[BlobId]) -> bool {
        if path.len() > MAX_PATH {
            return false;
        }
        let r = self.rows.len() as u32;
        self.rows.push(Row { op, path: path.to_vec(), content_id });
        if op == RowOp::Add {
            let mut keys: Vec<BlobId> = blobs.iter().copied().chain(std::iter::once(content_id)).collect();
            keys.sort_unstable();
            keys.dedup();
            for k in keys {
                self.blobs.entry(k).or_default().push(r);
            }
            for t in trigram_set(path) {
                self.names.entry(t).or_default().push(r);
            }
        }
        true
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty() && self.rows.is_empty()
    }

    /// Seals the segment. `random_id` makes the object's name; the caller draws it from a CSPRNG.
    pub fn finish(self, sealer: &dyn Sealer, random_id: [u8; 16]) -> Built {
        let p = self.params;
        // (the name first: every part is sealed under its segment's name and its own offset, the footer under the
        //  name, so a part opens only where it was written)
        let mac = sealer.name_mac("search-segment", &random_id);
        let mut name = String::from("seg/");
        for b in mac {
            name.push_str(&format!("{b:02x}"));
        }
        let mut obj = Vec::new();
        let part = |obj: &mut Vec<u8>, plain: &[u8]| {
            let ctx = SealContext::part(&name, obj.len() as u64).expect("a name this builder made");
            let sealed = sealer.seal(&ctx, plain);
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

        let n_rows = self.rows.len() as u32;
        let mut row_blocks = Vec::new();
        let (mut plain, mut first) = (Vec::new(), 0u32);
        for (i, r) in self.rows.iter().enumerate() {
            let mut enc = Vec::new();
            put_row(&mut enc, r);
            if !plain.is_empty() && plain.len() + enc.len() > ROW_BLOCK {
                row_blocks.push((first, part(&mut obj, &plain)));
                plain.clear();
                first = i as u32;
            }
            plain.extend_from_slice(&enc);
        }
        if !plain.is_empty() {
            row_blocks.push((first, part(&mut obj, &plain)));
        }

        let content = self.content.into_iter().map(|(t, l)| (unpack(t), l)).collect();
        let blobs = self.blobs.into_iter().map(|(k, l)| (k.to_vec(), l)).collect();
        let names = self.names.into_iter().map(|(t, l)| (unpack(t), l)).collect();
        // every doc, by its key's hash, to its number (text docs first, as numbered above)
        let mut docs_by_key: Vec<(Vec<u8>, Vec<u32>)> =
            docs.iter().enumerate().map(|(n, (k, _, _))| (doc_key_hash(k).to_vec(), vec![n as u32])).collect();
        for (alias, target) in &self.aliases {
            if let Some(n) = docs.iter().position(|(k, _, _)| k == target) {
                docs_by_key.push((doc_key_hash(alias).to_vec(), vec![n as u32]));
            }
        }
        let dicts = [content, blobs, names, docs_by_key].into_iter()
            .map(|lists| write_dict(&mut obj, &part, lists, &p)).collect();

        let footer = Footer { n_text, n_docs, docs_per_block: p.docs_per_block, doc_blocks, n_rows, row_blocks, dicts };
        let sealed = sealer.seal(&SealContext::footer(&name).expect("a name this builder made"), &footer.encode());
        obj.extend_from_slice(&sealed);
        obj.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        Built { name, bytes: obj, n_text, n_docs, n_rows }
    }
}

/// Writes one dictionary: its posting blocks, then its pages (each locating the blocks its entries use).
fn write_dict(obj: &mut Vec<u8>, part: &dyn Fn(&mut Vec<u8>, &[u8]) -> PartRef, mut lists: Vec<(Vec<u8>, Vec<u32>)>,
              p: &Params) -> DictFooter {
    lists.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let mut stream = Vec::new();
    let mut entries = Vec::with_capacity(lists.len());
    for (key, list) in lists {
        let offset = stream.len() as u64;
        put_postings(&mut stream, &list);
        entries.push(Entry { key, count: list.len() as u32, offset, len: stream.len() as u64 - offset });
    }
    let blocks: Vec<PartRef> = stream.chunks(p.posting_block as usize).map(|b| part(obj, b)).collect();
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
    let mut pages = Vec::new();
    for g in groups {
        let first_block = g[0].offset / pb;
        let last_block = g.iter().map(|e| (e.offset + e.len - 1) / pb).max().unwrap();
        let mut page = Vec::new();
        put_varint(&mut page, first_block);
        put_varint(&mut page, last_block - first_block + 1);
        for k in first_block..=last_block {
            put_part(&mut page, &blocks[k as usize]);
        }
        g.iter().for_each(|e| put_entry(&mut page, e));
        pages.push((g[0].key.clone(), part(obj, &page)));
    }
    DictFooter { posting_block: p.posting_block, posting_len: stream.len() as u64, pages }
}
