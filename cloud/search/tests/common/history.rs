//! A volume's history for tests: files, a snapshot over them, and pushes that each write one segment.
#![allow(dead_code)]

use super::{chunks, id, sample, Rng, LETTERS};
use sb_cloud_search::*;
use std::collections::{BTreeMap, HashSet};

pub type Files = BTreeMap<Vec<u8>, Vec<u8>>;

pub fn node(bytes: &[u8]) -> FileNode {
    let blobs: Vec<BlobId> = chunks(bytes).iter().map(|c| id(c)).collect();
    FileNode { content_id: id(&blobs.concat()), blobs }
}

pub struct Snap<'a>(pub &'a Files);

impl Snapshot for Snap<'_> {
    fn file(&self, path: &[u8]) -> Option<FileNode> {
        self.0.get(path).map(|b| node(b))
    }
}

/// One push: rows for every path that changed from `prev` to `next`, and docs for content no segment indexed yet.
pub fn push(prev: &Files, next: &Files, indexed: &mut HashSet<DocKey>, params: Params, sealer: &TestSealer,
        store: &MemStore, k: u8) -> SegmentEntry {
    push_with(prev, next, indexed, params, sealer, store, k)
}

/// [`push`] over any sealer.
pub fn push_with(prev: &Files, next: &Files, indexed: &mut HashSet<DocKey>, params: Params, sealer: &dyn Sealer,
                 store: &MemStore, k: u8) -> SegmentEntry {
    let mut b = SegmentBuilder::new(params);
    for (p, bytes) in next {
        if prev.get(p) == Some(bytes) {
            continue;
        }
        let n = node(bytes);
        assert!(b.add_file(RowOp::Add, p, n.content_id, &n.blobs));
        let cs = chunks(bytes);
        for c in &cs {
            if indexed.insert(DocKey::Blob(id(c))) {
                b.add_blob(id(c), c);
            }
        }
        for w in cs.windows(2) {
            if indexed.insert(DocKey::Seam(id(w[0]), id(w[1]))) {
                b.add_seam(id(w[0]), id(w[1]), w[0], w[1]);
            }
        }
    }
    for (p, bytes) in prev {
        if !next.contains_key(p) {
            assert!(b.add_file(RowOp::Del, p, node(bytes).content_id, &[]));
        }
    }
    let built = b.finish(sealer, [k; 16]);
    store.put_new(&built.name, &built.bytes).unwrap();
    SegmentEntry { name: built.name, docs: built.n_docs, rows: built.n_rows }
}

pub const DIRS: &[&str] = &["d1", "d2", "d1/sub", "notes"];
pub const NAMES: &[&str] = &["a.txt", "b.md", "c.rs", "Data.TXT", "gen_x.rs", "x"];

pub fn random_path(r: &mut Rng) -> Vec<u8> {
    format!("{}/{}", r.pick(DIRS), r.pick(NAMES)).into_bytes()
}

pub fn content(r: &mut Rng, hir: &regex_syntax::hir::Hir) -> Vec<u8> {
    let mut d = Vec::new();
    for _ in 0..r.below(30) {
        match r.below(10) {
            0 | 1 => d.push(b'\n'),
            2 => sample(hir, r, &mut d),
            3 if r.below(10) == 0 => d.push(0),
            _ => d.extend_from_slice(r.pick(LETTERS).as_bytes()),
        }
    }
    d
}

/// The next state of the volume: a few adds, edits, copies, renames and deletes.
pub fn mutate(r: &mut Rng, files: &Files, hir: &regex_syntax::hir::Hir) -> Files {
    let mut next = files.clone();
    for _ in 0..1 + r.below(4) {
        let keys: Vec<Vec<u8>> = next.keys().cloned().collect();
        match r.below(6) {
            0 | 1 => {
                next.insert(random_path(r), content(r, hir));
            }
            2 if !keys.is_empty() => {
                let p = r.pick(&keys).clone();
                let mut b = next[&p].clone();
                b.extend(content(r, hir));
                next.insert(p, b);
            }
            3 if !keys.is_empty() => {
                let b = next[r.pick(&keys)].clone();
                next.insert(random_path(r), b);
            }
            4 if !keys.is_empty() => {
                let p = r.pick(&keys).clone();
                let b = next.remove(&p).unwrap();
                next.insert(random_path(r), b);
            }
            5 if !keys.is_empty() => {
                next.remove(r.pick(&keys));
            }
            _ => {}
        }
    }
    next
}

pub const FILTERS: &[(Option<&str>, &[&str])] = &[
    (None, &[]),
    (Some("d1"), &[]),
    (None, &["*.txt"]),
    (None, &["!*.md"]),
    (None, &["d2/**"]),
    (Some("d1"), &["*.rs", "!gen_*.rs"]),
];


impl SnapshotData for Snap<'_> {
    fn blob(&self, want: &BlobId) -> Option<Vec<u8>> {
        self.0.values().flat_map(|b| chunks(b).into_iter()).find(|c| id(c) == *want).map(|c| c.to_vec())
    }
}

/// A snapshot that owns its files (for closures that must be 'static, like a store hook).
pub struct OwnedSnap(pub Files);

impl Snapshot for OwnedSnap {
    fn file(&self, path: &[u8]) -> Option<FileNode> {
        Snap(&self.0).file(path)
    }
}

impl SnapshotData for OwnedSnap {
    fn blob(&self, id: &BlobId) -> Option<Vec<u8>> {
        Snap(&self.0).blob(id)
    }
}

/// A merge check over every file of a state the index covers (nothing changed since).
pub struct Check {
    snap: OwnedSnap,
    sample: Vec<Vec<u8>>,
    changed: std::collections::BTreeSet<Vec<u8>>,
}

impl Check {
    pub fn all(files: &Files) -> Check {
        Check { sample: files.keys().cloned().collect(), snap: OwnedSnap(files.clone()), changed: Default::default() }
    }

    pub fn view(&self) -> MergeCheck<'_> {
        MergeCheck { snap: &self.snap, sample: &self.sample, changed: &self.changed }
    }
}
