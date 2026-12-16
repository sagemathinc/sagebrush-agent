//! Segments end to end: random files cut by a content-defined test chunker, indexed as blobs and seams across
//! several segments, then searched.
//!
//! - I1 (index soundness): every line-mode match in every file lies in a doc the index returns as a candidate, or in
//!   one it reports as not indexed. A match found nowhere would be a silently missed result.
//! - I2 (set algebra): a segment's candidates are exactly the text docs whose trigrams satisfy the plan.
//! - I3 (estimate): the cost bound is never below the real candidate count; ALL says it can't use the index.
//! - C1/C2 (damage): a missing, truncated or bit-flipped segment gives an error or the undamaged answer, never a
//!   different answer.
//! - K2 (cost): a selective query reads the tail, one dictionary page and one posting block, not the segment.
//! - N1 (names): a segment's name is a keyed MAC of a random id, unrelated to its content.

mod common;

use common::{regex, sample, Rng, LETTERS};
use regex_automata::meta::Regex;
use sb_cloud_search::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

fn id(bytes: &[u8]) -> BlobId {
    Sha256::digest(bytes).into()
}

/// A content-defined test chunker with tiny chunks (4 to 24 bytes), so boundaries fall everywhere, inside words and
/// lines, and identical content dedups.
fn chunks(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let (mut start, mut h) = (0usize, 0u32);
    for i in 0..data.len() {
        h = h.wrapping_mul(31).wrapping_add(data[i] as u32);
        let len = i + 1 - start;
        if (len >= 4 && (h >> 3) % 8 == 0) || len >= 24 {
            out.push(&data[start..=i]);
            start = i + 1;
            h = 0;
        }
    }
    if start < data.len() {
        out.push(&data[start..]);
    }
    out
}

fn small_params() -> Params {
    Params { docs_per_block: 3, posting_block: 16, dict_page: 24 }
}

struct Volume {
    files: Vec<Vec<u8>>,
    /// every text doc's bytes, by key (for I2)
    text: HashMap<DocKey, Vec<u8>>,
    segments: Vec<String>,
}

fn file(r: &mut Rng, hir: Option<&regex_syntax::hir::Hir>) -> Vec<u8> {
    let mut d = Vec::new();
    for _ in 0..r.below(30) {
        match r.below(10) {
            0 | 1 => d.push(b'\n'),
            2 if hir.is_some() => sample(hir.unwrap(), r, &mut d),
            3 if r.below(10) == 0 => d.push(0),
            _ => d.extend_from_slice(r.pick(LETTERS).as_bytes()),
        }
    }
    d
}

fn build_volume(r: &mut Rng, store: &MemStore, sealer: &TestSealer, hir: Option<&regex_syntax::hir::Hir>,
                params: Params) -> Volume {
    let mut files: Vec<Vec<u8>> = (0..2 + r.below(6)).map(|_| file(r, hir)).collect();
    // copies: identical content under another path dedups to the same docs
    if r.below(2) == 0 && !files.is_empty() {
        let f = files[r.below(files.len())].clone();
        files.push(f);
    }
    let nseg = 1 + r.below(3);
    let mut builders: Vec<SegmentBuilder> = (0..nseg).map(|_| SegmentBuilder::new(params)).collect();
    let mut text = HashMap::new();
    for (i, f) in files.iter().enumerate() {
        let b = &mut builders[i % nseg];
        let cs = chunks(f);
        for c in &cs {
            b.add_blob(id(c), c);
            if !c.contains(&0) {
                text.insert(DocKey::Blob(id(c)), c.to_vec());
            }
        }
        for w in cs.windows(2) {
            b.add_seam(id(w[0]), id(w[1]), w[0], w[1]);
            if let (DocClass::Text, t) = seam(w[0], w[1]) {
                text.insert(DocKey::Seam(id(w[0]), id(w[1])), t);
            }
        }
    }
    let mut segments = Vec::new();
    for (k, b) in builders.into_iter().enumerate() {
        let built = b.finish(sealer, [k as u8 + 1; 16]);
        store.put_new(&built.name, &built.bytes).unwrap();
        segments.push(built.name);
    }
    Volume { files, text, segments }
}

/// Where a match at [s, e) must be found: the chunk holding it, or a seam it crosses.
fn match_docs(f: &[u8], s: usize, e: usize) -> Vec<DocKey> {
    let cs = chunks(f);
    let mut starts = Vec::with_capacity(cs.len());
    let mut off = 0;
    for c in &cs {
        starts.push(off);
        off += c.len();
    }
    let at = |p: usize| starts.partition_point(|&x| x <= p) - 1;
    let i = at(s.min(f.len() - 1));
    let j = if e > s { at(e - 1) } else { i };
    if i == j {
        vec![DocKey::Blob(id(cs[i]))]
    } else {
        (i..j).map(|k| DocKey::Seam(id(cs[k]), id(cs[k + 1]))).collect()
    }
}

#[test]
fn i1_i2_i3_every_match_is_a_candidate_or_reported() {
    let cases = std::env::var("I1_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(3000u64);
    let sealer = TestSealer::new([3; 32]);
    let (mut matches, mut via_seam, mut via_report, mut narrowed) = (0u64, 0u64, 0u64, 0u64);
    for seed in 0..cases {
        let mut r = Rng::new(seed + 1000);
        let pattern = regex(&mut r, 2);
        let ci = r.below(4) == 0;
        let Ok((hir, q)) = plan_pattern(&pattern, ci) else { continue };
        let store = MemStore::new();
        let params = if r.below(2) == 0 { small_params() } else { Params::default() };
        let vol = build_volume(&mut r, &store, &sealer, Some(&hir), params);
        let mut candidates = HashSet::new();
        let mut reported = HashSet::new();
        for name in &vol.segments {
            let seg = open_segment(&store, &sealer, name).unwrap();
            let c = seg.candidates(&q).unwrap();
            let est = seg.estimate(&q).unwrap();
            // I3
            assert!(est.candidates_at_most as usize >= c.len(), "estimate below candidates (seed {seed})");
            assert_eq!(est.uses_index, q != Query::All);
            let infos = seg.docs(&c).unwrap();
            // I2: exactly the text docs whose trigrams satisfy the plan
            let all: Vec<u32> = (0..seg.n_text()).collect();
            for d in seg.docs(&all).unwrap() {
                let t = trigrams(&vol.text[&d.key]);
                assert_eq!(c.binary_search(&d.num).is_ok(), q.eval(&|x| t.contains(x)),
                           "set algebra differs from eval (seed {seed}, pattern {pattern:?}, plan {q})");
            }
            if c.len() < seg.n_text() as usize {
                narrowed += 1;
            }
            candidates.extend(infos.iter().map(|d| d.key));
            reported.extend(seg.not_indexed().unwrap().iter().map(|d| d.key));
        }
        let re = Regex::builder().build_from_hir(&hir).unwrap();
        for f in &vol.files {
            if f.is_empty() {
                continue;
            }
            for m in re.find_iter(&f[..]) {
                matches += 1;
                let docs = match_docs(f, m.start(), m.end());
                let hit = docs.iter().any(|k| candidates.contains(k));
                let rep = docs.iter().any(|k| reported.contains(k));
                assert!(hit || rep,
                        "MISSED (seed {seed}): pattern {pattern:?} ci={ci} plan {q}\n  match {:?} at {}..{} in {:?}",
                        String::from_utf8_lossy(&f[m.start()..m.end()]), m.start(), m.end(),
                        String::from_utf8_lossy(f));
                if hit && matches!(docs[0], DocKey::Seam(..)) {
                    via_seam += 1;
                }
                if !hit {
                    via_report += 1;
                }
            }
        }
    }
    eprintln!("i1: {cases} cases, {matches} matches checked ({via_seam} found through seams, {via_report} only \
               through coverage), {narrowed} segment queries narrowed");
    assert!(matches > cases && via_seam > cases / 20 && via_report > 0 && narrowed > cases / 4,
            "the test isn't exercising what it claims");
}

/// Per query: the candidate docs, and the docs reported as not indexed.
type Answers = Vec<(Vec<DocInfo>, Vec<DocInfo>)>;

fn answers(store: &MemStore, sealer: &TestSealer, name: &str, qs: &[Query]) -> Result<Answers, IndexError> {
    let seg = open_segment(store, sealer, name)?;
    qs.iter().map(|q| Ok((seg.docs(&seg.candidates(q)?)?, seg.not_indexed()?))).collect()
}

fn damage_fixture() -> (MemStore, TestSealer, String, Vec<Query>) {
    let sealer = TestSealer::new([5; 32]);
    let store = MemStore::new();
    let mut r = Rng::new(77);
    let vol = build_volume(&mut r, &store, &sealer, None, small_params());
    let name = vol.segments[0].clone();
    let qs: Vec<Query> = ["abc", "a.*b", "(?i)k", "x|s", "ab|é", r"\w\w\w"]
        .iter().map(|p| plan_pattern(p, false).unwrap().1).chain([Query::All]).collect();
    (store, sealer, name, qs)
}

#[test]
fn c1_missing_segment_is_an_error() {
    let (store, sealer, name, qs) = damage_fixture();
    store.remove(&name);
    assert_eq!(answers(&store, &sealer, &name, &qs).unwrap_err(), IndexError::Missing);
}

#[test]
fn c2_damage_is_an_error_or_the_same_answer() {
    let (store, sealer, name, qs) = damage_fixture();
    let good = answers(&store, &sealer, &name, &qs).unwrap();
    open_segment(&store, &sealer, &name).unwrap().check().unwrap();
    let len = store.len_of(&name).unwrap();
    let mut original = Vec::new();
    store.mutate(&name, |b| original = b.clone());
    let (mut answered_same, mut caught) = (0, 0);
    for pos in 0..len {
        let s2 = MemStore::new();
        let mut bytes = original.clone();
        bytes[pos] ^= 0x40;
        s2.put_new(&name, &bytes).unwrap();
        // a query reads only the parts it needs: an error, or exactly the undamaged answer
        match answers(&s2, &sealer, &name, &qs) {
            Err(_) => caught += 1,
            Ok(a) => {
                assert_eq!(a, good, "a flipped byte at {pos} of {len} changed the answer");
                answered_same += 1;
            }
        }
        // a full check reads every part: every flip is caught
        let checked = open_segment(&s2, &sealer, &name).and_then(|s| s.check());
        assert!(checked.is_err(), "a flipped byte at {pos} of {len} passed check()");
    }
    eprintln!("c2: {len} flips: {caught} caught by queries, {answered_same} in parts no query read; all caught by check()");
    for cut in [1, 3, 4, 5, len / 2, len - 1] {
        let s2 = MemStore::new();
        s2.put_new(&name, &original[..len - cut]).unwrap();
        assert!(answers(&s2, &sealer, &name, &qs).is_err(), "truncated by {cut} bytes and still answered");
    }
}

#[test]
fn c2_wrong_key_is_an_error() {
    let (store, _, name, qs) = damage_fixture();
    assert_eq!(answers(&store, &TestSealer::new([6; 32]), &name, &qs).unwrap_err(), IndexError::BadMac);
}

/// A segment of `n` docs of common words, with one rare word in one doc; the reads a query for it costs.
fn selective_query_cost(n: u32) -> (usize, Stats) {
    let sealer = TestSealer::new([9; 32]);
    let store = MemStore::new();
    let mut b = SegmentBuilder::new(Params::default());
    let mut r = Rng::new(5);
    let words = ["alpha", "beta", "gamma", "delta", "modular", "symbol", "newform", "curve", "class", "group"];
    for i in 0..n {
        let mut doc = Vec::new();
        for _ in 0..40 {
            doc.extend_from_slice(r.pick(&words).as_bytes());
            doc.push(if r.below(8) == 0 { b'\n' } else { b' ' });
        }
        if i == n / 2 {
            doc.extend_from_slice(b"zqxjvk");
        }
        doc.extend_from_slice(&i.to_le_bytes().map(|x| b'a' + x % 26));
        b.add_blob(id(&doc), &doc);
    }
    let built = b.finish(&sealer, [1; 16]);
    store.put_new(&built.name, &built.bytes).unwrap();
    store.reset_stats();
    let seg = open_segment(&store, &sealer, &built.name).unwrap();
    let q = plan_pattern("zqxjvk", false).unwrap().1;
    assert_eq!(seg.candidates(&q).unwrap().len(), 1);
    (built.bytes.len(), store.stats())
}

#[test]
fn k2_a_selective_query_costs_the_same_on_a_bigger_segment() {
    let (len1, s1) = selective_query_cost(2_000);
    let (len2, s2) = selective_query_cost(20_000);
    eprintln!("k2: {len1} B segment: {} reads, {} B; {len2} B segment: {} reads, {} B",
              s1.gets, s1.bytes_read, s2.gets, s2.bytes_read);
    // the tail, then for 4 trigrams at most 2 dictionary pages and 2 posting blocks
    assert!(s1.gets <= 5 && s2.gets <= 5, "{s1:?} {s2:?}");
    // 10x the segment, not 10x the reads: a fixed bound (the 16 KiB tail; 2 pages of about 32 KiB of entries plus a
    // header of at most 512 block locations; 2 blocks of 64 KiB)
    let bound = 16 * 1024 + 2 * (33 + 5) * 1024 + 2 * 65 * 1024 + 4 * 1024;
    assert!(s2.bytes_read <= bound && s1.bytes_read <= bound, "{s1:?} {s2:?}");
    assert!(s2.bytes_read * 10 < len2 as u64);
}

#[test]
fn n1_names_are_keyed_and_unrelated_to_content() {
    let sealer = TestSealer::new([1; 32]);
    let mk = |doc: &[u8], rid: [u8; 16]| {
        let mut b = SegmentBuilder::new(Params::default());
        b.add_blob(id(doc), doc);
        b.finish(&sealer, rid).name
    };
    let a = mk(b"secret content", [1; 16]);
    assert_eq!(a, mk(b"other content", [1; 16]), "the name must not depend on content");
    assert_ne!(a, mk(b"secret content", [2; 16]));
    assert_ne!(a, {
        let mut b = SegmentBuilder::new(Params::default());
        b.add_blob(id(b"x"), b"x");
        b.finish(&TestSealer::new([2; 32]), [1; 16]).name
    }, "the name must depend on the key");
    let hex = a.strip_prefix("seg/").expect("names live under seg/");
    assert!(hex.len() == 64 && hex.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    let content_hash: String = id(b"secret content").iter().map(|b| format!("{b:02x}")).collect();
    assert!(!a.contains(&content_hash[..8]));
}

#[test]
fn derived_failures_are_reported() {
    let sealer = TestSealer::new([4; 32]);
    let store = MemStore::new();
    let mut b = SegmentBuilder::new(Params::default());
    b.add_derived([1; 32], Extractor::Notebook, 1, Ok(b"print('cell one')\nx = 2"));
    b.add_derived([2; 32], Extractor::Notebook, 1, Err(DocClass::DerivedCapped));
    b.add_derived([3; 32], Extractor::Notebook, 1, Err(DocClass::DerivedFailed));
    assert!(!b.add_derived([1; 32], Extractor::Notebook, 1, Ok(b"again")), "same key twice");
    let built = b.finish(&sealer, [1; 16]);
    store.put_new(&built.name, &built.bytes).unwrap();
    let seg = open_segment(&store, &sealer, &built.name).unwrap();
    let c = seg.docs(&seg.candidates(&plan_pattern("cell one", false).unwrap().1).unwrap()).unwrap();
    assert_eq!(c.iter().map(|d| d.key).collect::<Vec<_>>(), [DocKey::Derived([1; 32], Extractor::Notebook, 1)]);
    let mut rep: Vec<(DocKey, DocClass)> = seg.not_indexed().unwrap().iter().map(|d| (d.key, d.class)).collect();
    rep.sort_by_key(|x| x.0);
    assert_eq!(rep, [(DocKey::Derived([2; 32], Extractor::Notebook, 1), DocClass::DerivedCapped),
                     (DocKey::Derived([3; 32], Extractor::Notebook, 1), DocClass::DerivedFailed)]);
}

#[test]
fn a_segment_is_written_once() {
    let store = MemStore::new();
    store.put_new("seg/x", b"1").unwrap();
    assert_eq!(store.put_new("seg/x", b"2"), Err(StoreError::Exists));
}

#[test]
fn an_empty_segment_answers_nothing() {
    let sealer = TestSealer::new([4; 32]);
    let store = MemStore::new();
    let built = SegmentBuilder::new(Params::default()).finish(&sealer, [1; 16]);
    store.put_new(&built.name, &built.bytes).unwrap();
    let seg = open_segment(&store, &sealer, &built.name).unwrap();
    assert_eq!(seg.candidates(&Query::All).unwrap(), Vec::<u32>::new());
    assert!(seg.not_indexed().unwrap().is_empty());
}

/// A segment with every kind of doc and long posting lists, under the given parts.
fn big_segment(params: Params) -> (MemStore, TestSealer, String) {
    let sealer = TestSealer::new([12; 32]);
    let store = MemStore::new();
    let mut b = SegmentBuilder::new(params);
    let mut r = Rng::new(9);
    let words = ["alpha", "beta", "gamma", "delta", "modular", "symbol", "newform", "curve", "class", "group"];
    let mut prev: Option<Vec<u8>> = None;
    for i in 0..3000u32 {
        let mut doc = Vec::new();
        for _ in 0..30 {
            doc.extend_from_slice(r.pick(&words).as_bytes());
            doc.push(if r.below(6) == 0 { b'\n' } else { b' ' });
        }
        doc.extend_from_slice(&i.to_le_bytes().map(|x| b'a' + x % 26));
        b.add_blob(id(&doc), &doc);
        if let Some(p) = &prev {
            b.add_seam(id(p), id(&doc), p, &doc);
        }
        b.add_derived(id(&doc), Extractor::Notebook, 1, if i % 7 == 0 { Err(DocClass::DerivedCapped) } else { Ok(&doc) });
        prev = Some(doc);
    }
    let built = b.finish(&sealer, [3; 16]);
    store.put_new(&built.name, &built.bytes).unwrap();
    (store, sealer, built.name)
}

#[test]
fn every_part_fits_one_64k_get() {
    // gpu3: the browser may only be able to GET whole parts; the defaults keep each part at or under 64 KiB
    let (store, sealer, name) = big_segment(Params::default());
    let seg = open_segment(&store, &sealer, &name).unwrap();
    store.reset_stats();
    seg.check().unwrap();
    let s = store.stats();
    eprintln!("parts: {} reads, the largest {} bytes", s.gets, s.max_read);
    assert!(s.max_read <= 64 * 1024 + 64, "{s:?}");
}

#[test]
fn a_dictionary_page_locates_at_most_512_blocks() {
    // tiny posting blocks: a page of about 32 KiB of entries would otherwise span thousands of blocks, and every
    // query on that page would read all their locations
    let (store, sealer, name) = big_segment(Params { docs_per_block: 896, posting_block: 16, dict_page: 32 * 1024 });
    let seg = open_segment(&store, &sealer, &name).unwrap();
    seg.check().unwrap();
    // estimate() reads dictionary pages only (no postings, no doc table)
    let q = plan_pattern("alpha|beta|gamma|delta|modular|symbol|newform|curve|class|group", false).unwrap().1;
    store.reset_stats();
    seg.estimate(&q).unwrap();
    let s = store.stats();
    eprintln!("pages: {} reads, the largest {} bytes", s.gets, s.max_read);
    // a page: at most 32 KiB of entries (plus one), and about 512 locations (plus one list's) of at most 10 bytes
    assert!(s.gets >= 2 && s.max_read <= 33 * 1024 + 2 * 512 * 10, "{s:?}");
}
