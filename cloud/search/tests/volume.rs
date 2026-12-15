//! A volume end to end: pushes append segments to the manifest by compare-and-swap, merges fold them, and searches
//! go through `search_volume` with coverage.
//!
//! - V1 (property): through random histories with merges at random points and the index possibly one push behind,
//!   scanning candidates, changed and not-indexed paths finds exactly what a scan of every file finds, before and
//!   after merging (M1). Merges never remove or overwrite an object (M2).
//! - M3: two merges race (the loser's swap fails; nothing is lost); a push races a merge (the merge loses, the push
//!   stays).
//! - C1v: a live segment gone makes the search incomplete, never "no matches".
//! - C3: a forged manifest (a segment dropped, `covers_snapshot` kept) and a forged segment (a trigram's postings
//!   dropped) both hide matches from search, and `verify_index` reports both; an honest index has no findings.
//! - Stale, gaps, and a volume without an index.

mod common;

use common::history::*;
use common::{regex, Rng};
use regex_automata::meta::Regex;
use sb_cloud_search::*;
use std::collections::{BTreeSet, HashSet};

fn snap_id(i: usize) -> Vec<u8> {
    format!("snap-{i}").into_bytes()
}

/// A volume: its store, its states (state i = after push i), and the paths each push indexed.
struct Vol {
    store: MemStore,
    sealer: TestSealer,
    states: Vec<Files>,
    indexed: HashSet<DocKey>,
    written: Vec<String>,
}

impl Vol {
    fn new() -> Vol {
        Vol { store: MemStore::new(), sealer: TestSealer::new([11; 32]), states: vec![Files::new()],
              indexed: HashSet::new(), written: vec![] }
    }

    /// Pushes `next`: a segment (with `params`), then the manifest commit from the previous snapshot.
    fn push(&mut self, next: Files, params: Params) {
        let i = self.states.len();
        let prev = self.states.last().unwrap();
        let e = push(prev, &next, &mut self.indexed, params, &self.sealer, &self.store, i as u8);
        self.written.push(e.name.clone());
        let base = if i == 1 { vec![] } else { snap_id(i - 1) };
        append_segment(&self.store, &self.sealer, &base, Some(e), &snap_id(i), &BTreeSet::new(), &BTreeSet::new())
            .unwrap();
        self.states.push(next);
    }

    fn merge_all(&mut self, seed: u8) -> usize {
        let mut n = 0;
        loop {
            match merge_step(&self.store, &self.sealer, Params::default(), [200u8.wrapping_add(seed).wrapping_add(n as u8); 16])
                .unwrap() {
                MergeOutcome::Merged { name, .. } => {
                    self.written.push(name);
                    n += 1;
                }
                MergeOutcome::Nothing => return n,
                MergeOutcome::Lost => panic!("no competing writer here"),
            }
        }
    }

    /// Search `fin` (a state at or after the index's): scanning candidates ∪ changed ∪ not-indexed, as matches.
    fn found(&self, re: &Regex, q: &Query, filter: &Filter, fin: &Files) -> (BTreeSet<(Vec<u8>, usize, usize)>, Coverage) {
        let changed = |covers: &[u8]| -> BTreeSet<Vec<u8>> {
            let i = self.states.iter().enumerate().position(|(i, _)| i > 0 && snap_id(i) == covers).unwrap_or(0);
            let cov = &self.states[i];
            fin.keys().chain(cov.keys()).filter(|p| fin.get(*p) != cov.get(*p)).cloned().collect()
        };
        let res = search_volume(&self.store, &self.sealer, q, filter, &Snap(fin), &changed).unwrap();
        let p = &res.paths;
        let scanned: BTreeSet<&Vec<u8>> = p.candidates.keys().chain(&p.scan_directly).chain(p.not_indexed.keys())
            .chain(&res.coverage.gaps).collect();
        let found = scanned.into_iter().filter(|p| !fin[*p].is_empty())
            .flat_map(|p| re.find_iter(&fin[p][..]).map(move |m| (p.clone(), m.start(), m.end()))).collect();
        (found, res.coverage)
    }
}

fn reference(re: &Regex, filter: &Filter, fin: &Files) -> BTreeSet<(Vec<u8>, usize, usize)> {
    fin.iter().filter(|(p, b)| filter.allows(p) && !b.is_empty())
        .flat_map(|(p, b)| re.find_iter(&b[..]).map(move |m| (p.clone(), m.start(), m.end()))).collect()
}

#[test]
fn v1_m1_m2_search_is_exact_before_and_after_merges() {
    let cases = std::env::var("V1_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(300u64);
    let (mut merges, mut matches) = (0usize, 0usize);
    for seed in 0..cases {
        let mut r = Rng::new(seed + 90_000);
        let pattern = regex(&mut r, 2);
        let Ok((hir, q)) = plan_pattern(&pattern, r.below(4) == 0) else { continue };
        let re = Regex::builder().build_from_hir(&hir).unwrap();
        let params = if r.below(2) == 0 { Params { docs_per_block: 3, posting_block: 16, dict_page: 24 } }
                     else { Params::default() };
        let mut v = Vol::new();
        let pushes = 4 + r.below(6);
        let mut fin = Files::new();
        for k in 0..pushes {
            fin = mutate(&mut r, &fin, &hir);
            // the last push may not have reached the index (lagging covers_snapshot)
            if k + 1 < pushes || r.below(2) == 0 {
                v.push(fin.clone(), params);
                if r.below(3) == 0 {
                    merges += v.merge_all(k as u8);
                }
            }
        }
        let (prefix, globs) = FILTERS[r.below(FILTERS.len())];
        let filter = Filter::new(prefix.map(str::as_bytes), globs).unwrap();
        let want = reference(&re, &filter, &fin);
        let (got, cov) = v.found(&re, &q, &filter, &fin);
        assert_eq!(got, want, "seed {seed}: before the final merges ({pattern:?})");
        assert_eq!(cov.unreadable_segments, 0);
        merges += v.merge_all(99);
        let (got2, _) = v.found(&re, &q, &filter, &fin);
        assert_eq!(got2, want, "M1 seed {seed}: a merge changed the answer ({pattern:?})");
        // M2: merges only ever add objects
        assert_eq!(v.store.stats().overwrites, 0);
        for n in &v.written {
            assert!(v.store.contains(n), "M2 seed {seed}: an object was removed");
        }
        let (m, _) = read_manifest(&v.store, &v.sealer).unwrap().unwrap();
        assert!(m.segments.len() <= MAX_LIVE && plan_merge(&m.segments).is_none());
        matches += want.len();
    }
    eprintln!("v1: {cases} histories, {matches} matches, {merges} merges");
    assert!(merges as u64 > cases / 4 && matches as u64 > cases);
}

/// Four small pushes: the manifest then calls for a merge.
fn four_pushes() -> (Vol, Files) {
    let mut v = Vol::new();
    let mut fin = Files::new();
    for i in 0..4 {
        fin.insert(format!("f{i}.txt").into_bytes(), format!("line {i}\nmarker-{i} here\n").into_bytes());
        v.push(fin.clone(), Params::default());
    }
    (v, fin)
}

fn all_markers_found(v: &Vol, fin: &Files, n: usize) {
    for i in 0..n {
        let (hir, q) = plan_pattern(&format!("marker-{i}"), false).unwrap();
        let re = Regex::builder().build_from_hir(&hir).unwrap();
        let (got, _) = v.found(&re, &q, &Filter::all(), fin);
        assert_eq!(got.len(), 1, "marker-{i}");
    }
}

#[test]
fn m3_two_merges_race_and_nothing_is_lost() {
    let (mut v, fin) = four_pushes();
    // merger A has built its segment and is about to swap the manifest; merger B runs to completion first
    v.store.before_next_cas(|st| {
        let b = merge_step(st, &TestSealer::new([11; 32]), Params::default(), [103; 16]).unwrap();
        assert!(matches!(b, MergeOutcome::Merged { .. }), "B merges first");
    });
    assert_eq!(merge_step(&v.store, &v.sealer, Params::default(), [104; 16]).unwrap(), MergeOutcome::Lost, "A loses");
    let (m, _) = read_manifest(&v.store, &v.sealer).unwrap().unwrap();
    assert_eq!(m.segments.len(), 1, "B's merge stands");
    assert_eq!(v.store.stats().overwrites, 0);
    for n in &v.written {
        assert!(v.store.contains(n), "the inputs are still there");
    }
    all_markers_found(&v, &fin, 4);
    // a retry of A finds nothing left to merge
    assert_eq!(v.merge_all(1), 0);
}

#[test]
fn m3_a_push_racing_a_merge_wins_and_is_kept() {
    let (mut v, mut fin) = four_pushes();
    fin.insert(b"late.txt".to_vec(), b"marker-4 late\n".to_vec());
    // the push's segment is written; its manifest commit lands while the merge is about to swap
    let mut indexed = v.indexed.clone();
    let e = push(v.states.last().unwrap(), &fin, &mut indexed, Params::default(), &v.sealer, &v.store, 9);
    v.store.before_next_cas(move |st| {
        append_segment(st, &TestSealer::new([11; 32]), &snap_id(4), Some(e.clone()), &snap_id(5), &BTreeSet::new(),
                       &BTreeSet::new()).unwrap();
    });
    assert_eq!(merge_step(&v.store, &v.sealer, Params::default(), [105; 16]).unwrap(), MergeOutcome::Lost);
    let (m, _) = read_manifest(&v.store, &v.sealer).unwrap().unwrap();
    assert_eq!((m.segments.len(), m.covers_snapshot.clone()), (5, snap_id(5)), "the push's commit is in");
    v.states.push(fin.clone());
    v.indexed = indexed;
    assert!(v.merge_all(7) >= 1, "the merge succeeds on retry");
    all_markers_found(&v, &fin, 5);
}

#[test]
fn c1v_a_missing_segment_makes_the_search_incomplete() {
    let (v, fin) = four_pushes();
    let (m, _) = read_manifest(&v.store, &v.sealer).unwrap().unwrap();
    v.store.remove(&m.segments[2].name);
    let (hir, q) = plan_pattern("marker-2", false).unwrap();
    let re = Regex::builder().build_from_hir(&hir).unwrap();
    let (got, cov) = v.found(&re, &q, &Filter::all(), &fin);
    assert!(got.is_empty(), "the segment holding it is gone");
    assert!(!cov.complete && cov.unreadable_segments == 1, "and the search says so: {cov:?}");
    // and a merge refuses to fold around it
    assert!(merge_step(&v.store, &v.sealer, Params::default(), [9; 16]).is_err());
}

#[test]
fn c3_verify_index_catches_a_forged_manifest_and_a_forged_segment() {
    let (v, fin) = four_pushes();
    let all: Vec<Vec<u8>> = fin.keys().cloned().collect();
    let (m, _) = read_manifest(&v.store, &v.sealer).unwrap().unwrap();
    let (segs, _) = open_live(&v.store, &v.sealer, &m);
    assert_eq!(verify_index(&segs, &Snap(&fin), &all, &BTreeSet::new()), vec![], "an honest index: no findings");

    // a key holder drops segment 2 from the manifest, keeping covers_snapshot
    commit(&v.store, &v.sealer, |m| {
        m.segments.remove(2);
        Ok(())
    }).unwrap();
    let (hir, q) = plan_pattern("marker-2", false).unwrap();
    let re = Regex::builder().build_from_hir(&hir).unwrap();
    let (got, cov) = v.found(&re, &q, &Filter::all(), &fin);
    // the forgery hides the match, and coverage can't tell: no unreadable segment, no gap
    assert!(got.is_empty() && cov.unreadable_segments == 0 && cov.gaps.is_empty(), "{cov:?}");
    let (m, _) = read_manifest(&v.store, &v.sealer).unwrap().unwrap();
    let (segs, _) = open_live(&v.store, &v.sealer, &m);
    let f = verify_index(&segs, &Snap(&fin), &all, &BTreeSet::new());
    assert!(f.iter().any(|x| matches!(x, Finding::MissingDoc { path, .. } if path == b"f2.txt")), "{f:?}");
    assert!(f.iter().any(|x| matches!(x, Finding::MissingRow { path } if path == b"f2.txt")), "{f:?}");

    // a forged segment: every posting of one trigram dropped
    let sealer = TestSealer::new([12; 32]);
    let store = MemStore::new();
    let mut b = SegmentBuilder::new(Params::default());
    let files: Files = [(b"x.txt".to_vec(), b"hello forged world\n".to_vec())].into();
    let n = node(&files[&b"x.txt".to_vec()]);
    b.add_file(RowOp::Add, b"x.txt", n.content_id, &n.blobs);
    let bytes = &files[&b"x.txt".to_vec()];
    for c in common::chunks(bytes) {
        b.add_blob(common::id(c), c);
    }
    for w in common::chunks(bytes).windows(2) {
        b.add_seam(common::id(w[0]), common::id(w[1]), w[0], w[1]);
    }
    b.forge_drop_trigram(*b"org");
    let built = b.finish(&sealer, [1; 16]);
    store.put_new(&built.name, &built.bytes).unwrap();
    let segs = vec![open_segment(&store, &sealer, &built.name).unwrap()];
    let q = plan_pattern("forged", false).unwrap().1;
    let res = resolve_content(&segs, &q, &Filter::all(), &Snap(&files), &BTreeSet::new());
    assert!(res.candidates.is_empty(), "the forged segment hides the match");
    let f = verify_index(&segs, &Snap(&files), &[b"x.txt".to_vec()], &BTreeSet::new());
    assert!(f.iter().any(|x| matches!(x, Finding::MissingPostings { .. })), "{f:?}");
}

#[test]
fn stale_gaps_and_no_index() {
    let (v, fin) = four_pushes();
    // a push computed against an older covers_snapshot is refused
    assert_eq!(append_segment(&v.store, &v.sealer, &snap_id(2), None, &snap_id(9), &BTreeSet::new(), &BTreeSet::new()),
               Err(CommitError::Stale));
    // a gap is reported, and clears when a later push indexes the path
    let gap: BTreeSet<Vec<u8>> = [b"f1.txt".to_vec()].into();
    append_segment(&v.store, &v.sealer, &snap_id(4), None, &snap_id(5), &BTreeSet::new(), &gap).unwrap();
    let q = plan_pattern("anything", false).unwrap().1;
    let res = search_volume(&v.store, &v.sealer, &q, &Filter::all(), &Snap(&fin), &|_| BTreeSet::new()).unwrap();
    assert!(!res.coverage.complete && res.coverage.gaps == gap);
    append_segment(&v.store, &v.sealer, &snap_id(5), None, &snap_id(6), &gap, &BTreeSet::new()).unwrap();
    let res = search_volume(&v.store, &v.sealer, &q, &Filter::all(), &Snap(&fin), &|_| BTreeSet::new()).unwrap();
    assert!(res.coverage.gaps.is_empty());
    // no manifest: no index, and the caller must scan everything
    let empty = MemStore::new();
    assert_eq!(search_volume(&empty, &v.sealer, &q, &Filter::all(), &Snap(&fin), &|_| BTreeSet::new()).err(),
               Some(IndexError::Missing));
}

#[test]
fn c2v_a_damaged_part_makes_the_search_incomplete() {
    // the segment opens (its footer is fine) but a part a query needs fails authentication
    let (v, fin) = four_pushes();
    let (m, _) = read_manifest(&v.store, &v.sealer).unwrap().unwrap();
    let name = &m.segments[1].name;
    v.store.mutate(name, |b| b[0] ^= 1);
    let (hir, q) = plan_pattern("marker-1", false).unwrap();
    let re = Regex::builder().build_from_hir(&hir).unwrap();
    let (_, cov) = v.found(&re, &q, &Filter::all(), &fin);
    assert!(!cov.complete && cov.unreadable_segments == 1, "{cov:?}");
}
