//! `--verify-index`: re-derive what the index should say about sampled files from their real bytes, and compare.
//!
//! The index is never trusted over the files, but a writer holding the volume key could forge one: a segment that
//! omits postings, or a manifest that drops a segment while advancing `covers_snapshot`. Either would hide matches
//! without coverage noticing. Sampling catches both. For each sampled file unchanged since `covers_snapshot`, every
//! chunk and seam must be:
//! - a doc in some live segment, of the right class;
//! - if text, a candidate for the AND of all its trigrams (so no posting is missing);
//!
//! and the file's path must be reachable from its content id through some segment's rows.

use crate::build::trigram_set;
use crate::docs::{is_binary, seam, BlobId, DocClass, DocKey};
use crate::plan::Query;
use crate::resolve::{FileNode, Snapshot};
use crate::search::{DocInfo, IndexError, SegmentReader};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A snapshot that can also hand out a chunk's bytes.
pub trait SnapshotData: Snapshot {
    fn blob(&self, id: &BlobId) -> Option<Vec<u8>>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    /// A segment couldn't be read in full.
    Unreadable(usize, IndexError),
    /// A chunk of the file couldn't be read: nothing to compare.
    MissingBlob { path: Vec<u8> },
    /// No live segment has this doc.
    MissingDoc { path: Vec<u8>, key: DocKey },
    WrongClass { path: Vec<u8>, key: DocKey, found: DocClass, want: DocClass },
    /// The doc is there, but some of its trigrams' postings are not.
    MissingPostings { path: Vec<u8>, key: DocKey },
    /// No live segment's rows lead from the file's content id to its path.
    MissingRow { path: Vec<u8> },
}

/// Checks `sample` (paths of `snap`) against the live segments. An empty result means every sampled file is fully
/// and correctly covered.
pub fn verify_index(segs: &[SegmentReader], snap: &dyn SnapshotData, sample: &[Vec<u8>],
                    changed: &BTreeSet<Vec<u8>>) -> Vec<Finding> {
    let mut out = Vec::new();
    // what every sampled file should have in the index, from its real bytes
    struct Want {
        path: Vec<u8>,
        content_id: BlobId,
        docs: BTreeMap<DocKey, (DocClass, Vec<u8>)>,
    }
    let mut wants = Vec::new();
    for path in sample {
        if changed.contains(path) {
            continue;
        }
        let Some(FileNode { content_id, blobs }) = snap.file(path) else { continue };
        let Some(bytes) = blobs.iter().map(|b| snap.blob(b)).collect::<Option<Vec<_>>>() else {
            out.push(Finding::MissingBlob { path: path.clone() });
            continue;
        };
        let mut docs: BTreeMap<DocKey, (DocClass, Vec<u8>)> = BTreeMap::new();
        for (id, b) in blobs.iter().zip(&bytes) {
            let class = if is_binary(b) { DocClass::Binary } else { DocClass::Text };
            docs.insert(DocKey::Blob(*id), (class, b.clone()));
        }
        for i in 1..blobs.len() {
            docs.insert(DocKey::Seam(blobs[i - 1], blobs[i]), seam(&bytes[i - 1], &bytes[i]));
        }
        wants.push(Want { path: path.clone(), content_id, docs });
    }
    // where each wanted doc is: the docs dictionaries (pages and lists only), then just those doc records
    let mut found: HashMap<DocKey, (usize, DocInfo)> = HashMap::new();
    let mut readable = Vec::new();
    let mut rest: BTreeSet<DocKey> = wants.iter().flat_map(|w| w.docs.keys().copied()).collect();
    for (i, s) in segs.iter().enumerate() {
        let located = s.holds_docs(&rest).and_then(|m| {
            let nums: Vec<u32> = m.values().copied().collect();
            s.docs(&nums).map(|infos| (m, infos))
        });
        match located {
            Ok((m, infos)) => {
                readable.push(i);
                let by_num: HashMap<u32, DocInfo> = infos.into_iter().map(|d| (d.num, d)).collect();
                for (key, num) in m {
                    let d = by_num[&num];
                    if d.key != key {
                        // the docs dictionary points at another doc: the index lies about this one
                        out.push(Finding::Unreadable(i, IndexError::Corrupt("docs dictionary points elsewhere")));
                        continue;
                    }
                    found.insert(key, (i, d));
                    rest.remove(&key);
                }
            }
            Err(e) => out.push(Finding::Unreadable(i, e)),
        }
    }
    for Want { path, content_id, docs } in wants {
        let path = &path;
        for (key, (want, text)) in docs {
            let Some((seg, info)) = found.get(&key) else {
                out.push(Finding::MissingDoc { path: path.clone(), key });
                continue;
            };
            if info.class != want {
                out.push(Finding::WrongClass { path: path.clone(), key, found: info.class, want });
                continue;
            }
            let tris = trigram_set(&text);
            if want != DocClass::Text || tris.is_empty() {
                continue;
            }
            let q = Query::And(tris.iter().map(|t| Query::Tri([(t >> 16) as u8, (t >> 8) as u8, *t as u8])).collect());
            match segs[*seg].candidates(&q) {
                Ok(c) if c.binary_search(&info.num).is_ok() => {}
                Ok(_) => out.push(Finding::MissingPostings { path: path.clone(), key }),
                Err(e) => out.push(Finding::Unreadable(*seg, e)),
            }
        }
        let keys: BTreeSet<BlobId> = [content_id].into();
        let reachable = readable.iter().any(|&i| {
            let s = &segs[i];
            s.rows_holding(&keys).ok().and_then(|m| m.get(&content_id).cloned())
                .and_then(|nums| s.rows(&nums).ok())
                .is_some_and(|rows| rows.iter().any(|r| r.row.path == *path))
        });
        if !reachable {
            out.push(Finding::MissingRow { path: path.clone() });
        }
    }
    out
}
