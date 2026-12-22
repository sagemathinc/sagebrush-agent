//! A search over a whole volume: the manifest's live segments, resolved against a snapshot, with coverage.

use crate::docs::DocKey;
use crate::manifest::{read_manifest, Manifest};
use crate::plan::Query;
use crate::resolve::{resolve_content, ContentPaths, Filter, Snapshot};
use crate::seal::Sealer;
use crate::search::{open_segment, IndexError, SegmentReader};
use crate::store::Store;
use std::collections::BTreeSet;

/// What a search could not vouch for.
///
/// `complete_per_index` is true when, PER THE INDEX, nothing was skipped: every live segment read, no gap under the
/// filter, nothing found unindexed. It is not a proof. A writer holding the volume key can make the index lie (drop a
/// segment from the manifest, or omit postings from a segment) without anything here noticing; `--verify-index`, which
/// re-derives sampled files' docs from their real bytes ([`crate::verify_index`]), is the check, and every merge runs
/// it. Say "complete per the index", never "no matches anywhere".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coverage {
    pub complete_per_index: bool,
    /// The snapshot the index covers; files differing from it were scanned directly.
    pub covers_snapshot: Vec<u8>,
    /// Live segments that couldn't be read (missing, damaged): their content isn't covered.
    pub unreadable_segments: usize,
    /// Paths a push couldn't index, under the filter.
    pub gaps: BTreeSet<Vec<u8>>,
}

pub struct VolumeSearch {
    pub paths: ContentPaths,
    pub coverage: Coverage,
}

/// Opens the manifest's live segments, in order; one that doesn't open is counted, not fatal.
pub fn open_live<'a>(store: &'a dyn Store, sealer: &'a dyn Sealer, m: &Manifest) -> (Vec<SegmentReader<'a>>, usize) {
    let mut segs = Vec::new();
    let mut failed = 0;
    for e in &m.segments {
        match open_segment(store, sealer, &e.name) {
            Ok(s) => segs.push(s),
            Err(_) => failed += 1,
        }
    }
    (segs, failed)
}

/// Searches the volume's index for `q` against `snap`. `changed(covers_snapshot)` must return every path that differs
/// between the index's snapshot and `snap` (the tree diff), plus the page's local changes. Without a manifest the
/// volume has no index: [`IndexError::Missing`], and the caller scans everything.
pub fn search_volume(store: &dyn Store, sealer: &dyn Sealer, q: &Query, filter: &Filter, snap: &dyn Snapshot,
                     changed: &dyn Fn(&[u8]) -> BTreeSet<Vec<u8>>) -> Result<VolumeSearch, IndexError> {
    let Some((m, _)) = read_manifest(store, sealer)? else { return Err(IndexError::Missing) };
    let (segs, failed) = open_live(store, sealer, &m);
    let ch = changed(&m.covers_snapshot);
    let paths = resolve_content(&segs, q, filter, snap, &ch);
    let gaps: BTreeSet<Vec<u8>> =
        m.gaps.iter().filter(|g| filter.allows(g) && !ch.contains(*g) && snap.file(g).is_some()).cloned().collect();
    let unreadable_segments = failed + paths.unreadable.len();
    let complete_per_index = unreadable_segments == 0 && gaps.is_empty() && paths.not_indexed.is_empty();
    Ok(VolumeSearch { coverage: Coverage { complete_per_index, covers_snapshot: m.covers_snapshot, unreadable_segments, gaps },
                      paths })
}

/// Which of `keys` some readable live segment already holds as a doc: what a push needn't index again. A segment that
/// can't be read counts as holding nothing (so its docs are indexed again: wasteful, never a gap).
pub fn indexed_docs(segs: &[SegmentReader], keys: &BTreeSet<DocKey>) -> BTreeSet<DocKey> {
    let mut out = BTreeSet::new();
    for s in segs {
        let rest: BTreeSet<DocKey> = keys.difference(&out).copied().collect();
        if rest.is_empty() {
            break;
        }
        if let Ok(found) = s.holds_docs(&rest) {
            out.extend(found.into_keys());
        }
    }
    out
}
