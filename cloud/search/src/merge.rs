//! Merging segments: fewer, larger segments, so a query visits at most [`MAX_LIVE`] of them.
//!
//! - **Which:** size-tiered. A segment's tier is $\lfloor \log_8(\text{docs} + \text{rows}) \rfloor$; four consecutive
//!   segments of one tier merge. Above [`MAX_LIVE`] segments, the smallest consecutive run merges regardless.
//! - **How:** a merged segment holds every doc of its inputs (deduplicated by key, never dropped: a later, unmerged
//!   segment may reuse a blob without re-indexing it), and their rows folded by POSITION in the manifest: for a path,
//!   the latest push's row wins. A run at the start of the manifest drops Del rows (nothing earlier can hold an Add
//!   for them).
//! - **Verify:** before committing, every merge runs `verify_index` on sampled files against the view it would leave;
//!   any finding refuses the merge (a forged or broken index is never folded into a bigger one).
//! - **Commit:** the merged segment is written create-only, then the manifest is compare-and-swapped with the run
//!   replaced in place. A lost swap leaves the new segment unreferenced (retention collects it); the inputs stay
//!   referenced or are only unreferenced. A merge never deletes or overwrites any object, so it runs with credentials
//!   that can't (GPU VMs).

use crate::build::{pack, Params, SegmentBuilder};
use crate::docs::BlobId;
use crate::format::{Row, RowOp, DICT_BLOBS, DICT_CONTENT};
use crate::manifest::{read_manifest, SegmentEntry, MANIFEST};
use crate::search::{open_segment, IndexError, SegmentReader};
use crate::seal::{SealContext, Sealer};
use crate::store::{Store, StoreError};
use crate::verify::{verify_index, Finding, SnapshotData};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Range;

/// The most live segments a query visits.
pub const MAX_LIVE: usize = 16;
/// How many consecutive segments of one tier merge.
const RUN: usize = 4;

fn tier(e: &SegmentEntry) -> u32 {
    let n = (e.docs as u64 + e.rows as u64).max(1);
    (63 - n.leading_zeros()) / 3
}

/// The run of segments to merge next, if any.
pub fn plan_merge(segs: &[SegmentEntry]) -> Option<Range<usize>> {
    if segs.len() > MAX_LIVE {
        let w = (segs.len() - MAX_LIVE + 1).max(RUN).min(segs.len());
        let size = |r: &Range<usize>| segs[r.clone()].iter().map(|e| e.docs as u64 + e.rows as u64).sum::<u64>();
        return (0..=segs.len() - w).map(|i| i..i + w).min_by_key(size);
    }
    (0..segs.len().saturating_sub(RUN - 1)).map(|i| i..i + RUN).find(|r| {
        let t = tier(&segs[r.start]);
        segs[r.clone()].iter().all(|e| tier(e) == t)
    })
}

/// Merges `segs` (a contiguous run, in manifest order) into one segment. `at_start`: the run begins the manifest.
pub fn merge_segments(segs: &[SegmentReader], params: Params, sealer: &dyn Sealer, random_id: [u8; 16],
                      at_start: bool) -> Result<crate::build::Built, IndexError> {
    let mut b = SegmentBuilder::new(params);
    let mut folded: BTreeMap<Vec<u8>, (usize, u32, Row)> = BTreeMap::new();
    let mut keys: HashMap<(usize, u32), BTreeSet<BlobId>> = HashMap::new();
    for (i, s) in segs.iter().enumerate() {
        // (sized by records that really decode, never by a count in the footer)
        let docs = s.all_docs()?;
        let mut tris: HashMap<u32, Vec<u32>> = HashMap::new();
        for (k, list) in s.all_lists(DICT_CONTENT)? {
            let t = pack(&k);
            for d in list {
                tris.entry(d).or_default().push(t);
            }
        }
        for d in docs {
            let t = tris.get(&d.num).map(|v| v.as_slice()).unwrap_or(&[]);
            b.add_with_trigrams(d.key, d.class, d.len, t);
        }
        for r in s.all_rows()? {
            // a later segment's row for the same path replaces an earlier one: push order, not time
            folded.insert(r.row.path.clone(), (i, r.num, r.row));
        }
        for (k, list) in s.all_lists(DICT_BLOBS)? {
            let k: BlobId = k.try_into().map_err(|_| IndexError::Corrupt("blob key width"))?;
            for r in list {
                keys.entry((i, r)).or_default().insert(k);
            }
        }
    }
    let none = BTreeSet::new();
    for (_, (i, n, row)) in folded {
        if row.op == RowOp::Del && at_start {
            continue;
        }
        let k = keys.get(&(i, n)).unwrap_or(&none);
        b.add_row_with_keys(row, k);
    }
    Ok(b.finish(sealer, random_id))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// No index, or nothing to merge.
    Nothing,
    /// The run was replaced by `name` in the manifest.
    Merged { range: Range<usize>, name: String },
    /// Another writer moved the manifest first; the merged segment is left unreferenced. Try again.
    Lost,
    /// `verify_index` found the index lying about sampled files (a forgery, or a bug): nothing is committed.
    Refused { findings: Vec<Finding> },
}

/// What every merge verifies before it commits: `verify_index` over `sample` (paths of `snap`, which the merging
/// client holds), against the view the merge would leave. `changed` lists the paths of `snap` that differ from the
/// manifest's `covers_snapshot`; they aren't the index's to vouch for. The caller samples (say 32 random files).
pub struct MergeCheck<'a> {
    pub snap: &'a dyn SnapshotData,
    pub sample: &'a [Vec<u8>],
    pub changed: &'a BTreeSet<Vec<u8>>,
}

/// One merge, if the manifest calls for one: build, write create-only, verify the resulting view against sampled
/// files, then compare-and-swap the manifest.
pub fn merge_step(store: &dyn Store, sealer: &dyn Sealer, params: Params, random_id: [u8; 16], check: &MergeCheck)
                  -> Result<MergeOutcome, IndexError> {
    let Some((m, tag)) = read_manifest(store, sealer)? else { return Ok(MergeOutcome::Nothing) };
    let Some(range) = plan_merge(&m.segments) else { return Ok(MergeOutcome::Nothing) };
    // every input must read in full: a merge never drops a segment it can't read
    let segs = m.segments[range.clone()].iter().map(|e| open_segment(store, sealer, &e.name))
        .collect::<Result<Vec<_>, _>>()?;
    let built = merge_segments(&segs, params, sealer, random_id, range.start == 0)?;
    store.put_new(&built.name, &built.bytes)?;
    // the view this merge would leave: everything before the run, the merged segment, everything after
    let mut view = Vec::with_capacity(m.segments.len() - range.len() + 1);
    let mut findings = Vec::new();
    for (i, e) in m.segments.iter().enumerate() {
        if i == range.start {
            view.push(open_segment(store, sealer, &built.name)?);
        }
        if !range.contains(&i) {
            match open_segment(store, sealer, &e.name) {
                Ok(s) => view.push(s),
                Err(err) => findings.push(Finding::Unreadable(i, err)),
            }
        }
    }
    findings.extend(verify_index(&view, check.snap, check.sample, check.changed));
    if !findings.is_empty() {
        return Ok(MergeOutcome::Refused { findings });
    }
    let mut next = m.clone();
    next.segments.splice(range.clone(), [SegmentEntry { name: built.name.clone(), docs: built.n_docs, rows: built.n_rows }]);
    match store.put_if(MANIFEST, &sealer.seal(&SealContext::manifest(), &next.encode()), Some(&tag)) {
        Ok(_) => Ok(MergeOutcome::Merged { range, name: built.name }),
        Err(StoreError::Conflict) => Ok(MergeOutcome::Lost),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(docs: u32) -> SegmentEntry {
        SegmentEntry { name: String::new(), docs, rows: 0 }
    }

    #[test]
    fn tiers_and_runs() {
        assert_eq!(tier(&e(1)), 0);
        assert_eq!(tier(&e(7)), 0);
        assert_eq!(tier(&e(8)), 1);
        assert_eq!(tier(&e(64)), 2);
        assert_eq!(plan_merge(&[e(5), e(5), e(5)]), None);
        assert_eq!(plan_merge(&[e(100), e(5), e(5), e(5), e(5)]), Some(1..5));
        assert_eq!(plan_merge(&[e(5), e(5), e(100), e(5), e(5)]), None, "a run must be consecutive and one tier");
        let many: Vec<SegmentEntry> = (0..20).map(|i| e(1000 + i * 1000)).collect();
        let r = plan_merge(&many).unwrap();
        assert_eq!(r.len(), 5, "20 live segments: merge 5 to get back to 16");
        assert_eq!(r.start, 0, "the smallest run");
    }
}
