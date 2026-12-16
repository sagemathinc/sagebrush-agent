//! Paths end to end: a volume's history of pushes (adds, edits, copies, renames, deletes), one segment per push,
//! each indexing only content no earlier segment indexed, then searched against the final snapshot.
//!
//! - P1-paths (property): with the index's snapshot possibly one push behind, scanning the candidate, changed and
//!   not-indexed paths finds exactly the matches a plain line-mode scan of every file finds, under random filters;
//!   every candidate path exists in the snapshot and passes the filter; filename search equals the regex over the
//!   snapshot's paths.
//! - R1-R3: a copy (no new blob) is found; a deleted path never is; a renamed file only at its new name.
//! - R4: a file of 10,000 chunks resolves, and every part stays at or under 64 KiB.
//! - N2: a name added after the index's snapshot is found.
//! - F1-rg: path globs agree with a real `rg --files -g`, when rg is installed (CI uses the table in resolve.rs).

mod common;

use common::{chunks, id, regex, sample, Rng, LETTERS};
use regex_automata::meta::Regex;
use sb_cloud_search::*;
use std::collections::{BTreeMap, BTreeSet, HashSet};

type Files = BTreeMap<Vec<u8>, Vec<u8>>;

fn node(bytes: &[u8]) -> FileNode {
    let blobs: Vec<BlobId> = chunks(bytes).iter().map(|c| id(c)).collect();
    FileNode { content_id: id(&blobs.concat()), blobs }
}

struct Snap<'a>(&'a Files);

impl Snapshot for Snap<'_> {
    fn file(&self, path: &[u8]) -> Option<FileNode> {
        self.0.get(path).map(|b| node(b))
    }
}

/// One push: rows for every path that changed from `prev` to `next`, and docs for content no segment indexed yet.
fn push(prev: &Files, next: &Files, indexed: &mut HashSet<DocKey>, params: Params, sealer: &TestSealer,
        store: &MemStore, k: u8) -> String {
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
    built.name
}

const DIRS: &[&str] = &["d1", "d2", "d1/sub", "notes"];
const NAMES: &[&str] = &["a.txt", "b.md", "c.rs", "Data.TXT", "gen_x.rs", "x"];

fn random_path(r: &mut Rng) -> Vec<u8> {
    format!("{}/{}", r.pick(DIRS), r.pick(NAMES)).into_bytes()
}

fn content(r: &mut Rng, hir: &regex_syntax::hir::Hir) -> Vec<u8> {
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
fn mutate(r: &mut Rng, files: &Files, hir: &regex_syntax::hir::Hir) -> Files {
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

const FILTERS: &[(Option<&str>, &[&str])] = &[
    (None, &[]),
    (Some("d1"), &[]),
    (None, &["*.txt"]),
    (None, &["!*.md"]),
    (None, &["d2/**"]),
    (Some("d1"), &["*.rs", "!gen_*.rs"]),
];

const NAME_PATTERNS: &[&str] = &["a", r"\.txt$", "sub/", "^d2", r"b.*md", r"(?i)DATA\.txt", "gen_", "x$", "notes/c"];

#[test]
fn p1_paths_search_equals_a_scan_of_every_file() {
    let cases = std::env::var("P1_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(1500u64);
    let sealer = TestSealer::new([7; 32]);
    let (mut matches, mut via_changed, mut via_unindexed, mut names_checked) = (0u64, 0u64, 0u64, 0u64);
    for seed in 0..cases {
        let mut r = Rng::new(seed + 50_000);
        let pattern = regex(&mut r, 2);
        let Ok((hir, q)) = plan_pattern(&pattern, r.below(4) == 0) else { continue };
        let re = Regex::builder().build_from_hir(&hir).unwrap();
        let params = if r.below(2) == 0 { Params { docs_per_block: 3, posting_block: 16, dict_page: 24 } }
                     else { Params::default() };
        // history: pushes 1..=n; the index covers the first n - lag of them
        let store = MemStore::new();
        let mut states = vec![Files::new()];
        for _ in 0..2 + r.below(4) {
            let next = mutate(&mut r, states.last().unwrap(), &hir);
            states.push(next);
        }
        let lag = r.below(2);
        let covered = states.len() - 1 - lag;
        let mut indexed = HashSet::new();
        let names: Vec<String> = (1..=covered)
            .map(|i| push(&states[i - 1], &states[i], &mut indexed, params, &sealer, &store, i as u8)).collect();
        let segs: Vec<SegmentReader> = names.iter().map(|n| open_segment(&store, &sealer, n).unwrap()).collect();
        let fin = states.last().unwrap();
        let cov = &states[covered];
        let changed: BTreeSet<Vec<u8>> = fin.keys().chain(cov.keys())
            .filter(|p| fin.get(*p) != cov.get(*p)).cloned().collect();
        let (prefix, globs) = FILTERS[r.below(FILTERS.len())];
        let filter = Filter::new(prefix.map(str::as_bytes), globs).unwrap();
        let snap = Snap(fin);

        let res = resolve_content(&segs, &q, &filter, &snap, &changed).unwrap();
        for p in res.candidates.keys() {
            assert!(fin.contains_key(p) && filter.allows(p) && !changed.contains(p),
                    "seed {seed}: candidate {:?} isn't a searched file", String::from_utf8_lossy(p));
        }
        let scanned: BTreeSet<&Vec<u8>> =
            res.candidates.keys().chain(&res.scan_directly).chain(res.not_indexed.keys()).collect();
        let find = |paths: &mut dyn Iterator<Item = &Vec<u8>>| -> BTreeSet<(Vec<u8>, usize, usize)> {
            paths.flat_map(|p| re.find_iter(&fin[p][..]).map(move |m| (p.clone(), m.start(), m.end()))).collect()
        };
        // as rg: an empty file has no lines, so nothing matches in it (not even an empty pattern)
        let reference = find(&mut fin.keys().filter(|p| filter.allows(p) && !fin[*p].is_empty()));
        let found = find(&mut scanned.iter().copied().filter(|p| !fin[*p].is_empty()));
        assert_eq!(found, reference,
                   "seed {seed}: pattern {pattern:?} plan {q} filter {prefix:?} {globs:?} lag {lag}\n{res:#?}");
        matches += reference.len() as u64;
        via_changed += reference.iter().filter(|m| res.scan_directly.contains(&m.0)).count() as u64;
        via_unindexed += reference.iter()
            .filter(|m| !res.candidates.contains_key(&m.0) && res.not_indexed.contains_key(&m.0)).count() as u64;

        // filename search
        let np = NAME_PATTERNS[r.below(NAME_PATTERNS.len())];
        let (nhir, nq) = plan_pattern(np, false).unwrap();
        let nre = Regex::builder().build_from_hir(&nhir).unwrap();
        let got = resolve_names(&segs, &nq, &|p| nre.is_match(p), &filter, &snap, &changed).unwrap();
        let want: BTreeSet<Vec<u8>> = fin.keys().filter(|p| filter.allows(p) && nre.is_match(&p[..])).cloned().collect();
        assert_eq!(got, want, "seed {seed}: names {np:?} filter {prefix:?} {globs:?} lag {lag}");
        names_checked += want.len() as u64;
    }
    eprintln!("p1-paths: {cases} histories, {matches} matches ({via_changed} in changed files, {via_unindexed} only \
               through not-indexed reports), {names_checked} names");
    assert!(matches > cases && via_changed > 0 && via_unindexed > 0 && names_checked > cases / 10);
}

/// A volume built push by push, fully indexed.
struct History {
    store: MemStore,
    sealer: TestSealer,
    names: Vec<String>,
    states: Vec<Files>,
    indexed: HashSet<DocKey>,
}

impl History {
    fn new() -> History {
        History { store: MemStore::new(), sealer: TestSealer::new([8; 32]), names: vec![], states: vec![Files::new()],
                  indexed: HashSet::new() }
    }

    fn push(&mut self, f: impl FnOnce(&mut Files)) {
        let mut next = self.states.last().unwrap().clone();
        f(&mut next);
        let k = self.states.len() as u8;
        let name = push(self.states.last().unwrap(), &next, &mut self.indexed, Params::default(), &self.sealer,
                        &self.store, k);
        self.names.push(name);
        self.states.push(next);
    }

    /// Candidate paths (to verify), and paths reported as holding unindexed content (reported for any query).
    fn search_both(&self, pattern: &str) -> (Vec<String>, Vec<String>) {
        let segs: Vec<SegmentReader> =
            self.names.iter().map(|n| open_segment(&self.store, &self.sealer, n).unwrap()).collect();
        let q = plan_pattern(pattern, false).unwrap().1;
        let res = resolve_content(&segs, &q, &Filter::all(), &Snap(self.states.last().unwrap()), &BTreeSet::new())
            .unwrap();
        let s = |m: Vec<&Vec<u8>>| m.into_iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect();
        (s(res.candidates.keys().collect()), s(res.not_indexed.keys().collect()))
    }

    fn search(&self, pattern: &str) -> Vec<String> {
        self.search_both(pattern).0
    }
}

#[test]
fn r1_r2_r3_copies_deletes_renames() {
    let mut h = History::new();
    h.push(|f| {
        f.insert(b"a.txt".to_vec(), b"one\nthe secret line\ntwo\n".to_vec());
    });
    assert_eq!(h.search("secret"), ["a.txt"]);
    h.push(|f| {
        let b = f[&b"a.txt".to_vec()].clone();
        f.insert(b"copy/b.txt".to_vec(), b);
    });
    let seg2 = open_segment(&h.store, &h.sealer, &h.names[1]).unwrap();
    assert_eq!(seg2.n_text(), 0, "the copy indexes no content");
    assert_eq!(h.search("secret"), ["a.txt", "copy/b.txt"], "R1: the copy is found");
    h.push(|f| {
        f.remove(&b"copy/b.txt".to_vec());
    });
    assert_eq!(h.search("secret"), ["a.txt"], "R2: the deleted copy is gone");
    h.push(|f| {
        let b = f.remove(&b"a.txt".to_vec()).unwrap();
        f.insert(b"moved/c.txt".to_vec(), b);
    });
    assert_eq!(h.search("secret"), ["moved/c.txt"], "R3: found at the new name only");
    h.push(|f| {
        f.insert(b"moved/c.txt".to_vec(), b"no longer\n".to_vec());
    });
    assert!(h.search("secret").is_empty(), "rewritten: the old content's hit doesn't stand");
}

#[test]
fn r4_a_file_of_10k_chunks_resolves_within_64k_parts() {
    let mut h = History::new();
    let mut big = Vec::new();
    let mut r = Rng::new(3);
    while chunks(&big).len() < 10_000 {
        for _ in 0..200 {
            big.extend_from_slice(r.pick(&LETTERS[..14]).as_bytes());
            if r.below(9) == 0 {
                big.push(b'\n');
            }
        }
    }
    big.extend_from_slice(b"\nneedle at the very end\n");
    h.push(|f| {
        f.insert(b"logs/huge.log".to_vec(), big.clone());
        f.insert(b"logs/copy.log".to_vec(), big);
    });
    // with 4-24-byte test chunks, the needle's line may hold a chunk with no newline: its seam is then reported, not
    // indexed; either way both copies must be found
    let (c, rep) = h.search_both("needle at the");
    let both: BTreeSet<String> = c.into_iter().chain(rep).collect();
    assert_eq!(both, BTreeSet::from(["logs/copy.log".to_string(), "logs/huge.log".to_string()]));
    let seg = open_segment(&h.store, &h.sealer, &h.names[0]).unwrap();
    h.store.reset_stats();
    seg.check().unwrap();
    let s = h.store.stats();
    eprintln!("r4: {} chunks; check(): {} reads, the largest {} bytes", chunks(&h.states[1][&b"logs/huge.log".to_vec()]).len(),
              s.gets, s.max_read);
    assert!(s.max_read <= 64 * 1024 + 64, "{s:?}");
}

#[test]
fn n2_a_name_added_after_the_index_is_found() {
    let mut h = History::new();
    h.push(|f| {
        f.insert(b"old/a.txt".to_vec(), b"x\n".to_vec());
    });
    let mut fin = h.states.last().unwrap().clone();
    fin.insert(b"new/brand_new.txt".to_vec(), b"y\n".to_vec());
    let changed: BTreeSet<Vec<u8>> = [b"new/brand_new.txt".to_vec()].into();
    let segs = vec![open_segment(&h.store, &h.sealer, &h.names[0]).unwrap()];
    let (hir, q) = plan_pattern("brand_new", false).unwrap();
    let re = Regex::builder().build_from_hir(&hir).unwrap();
    let got = resolve_names(&segs, &q, &|p| re.is_match(p), &Filter::all(), &Snap(&fin), &changed).unwrap();
    assert_eq!(got, [b"new/brand_new.txt".to_vec()].into());
}

#[test]
fn f1_globs_agree_with_rg_when_installed() {
    let Ok(rg) = which_rg() else {
        eprintln!("f1-rg: rg not installed; the glob table in resolve.rs pins rg's semantics instead");
        return;
    };
    let paths = ["src/main.rs", "src/gen_a.rs", "src/sub/deep.rs", "README.md", "docs/a.md", "target/debug/x.rs",
                 "lib/src/y.rs", "paper/a.tex", "notes/n.txt", "Data.TXT"];
    let dir = std::env::temp_dir().join(format!("sbsearch-f1-{}", std::process::id()));
    for p in paths {
        let f = dir.join(p);
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, "x\n").unwrap();
    }
    let cases: &[&[&str]] = &[&["*.rs"], &["!*.md"], &["src/**"], &["!target/"], &["*.rs", "!gen_*.rs"],
                              &["*.{tex,md}"], &["**/sub/*"], &["*.txt"], &["!src/"]];
    for globs in cases {
        let mut cmd = std::process::Command::new(&rg);
        cmd.current_dir(&dir).args(["--files", "--hidden", "--no-ignore"]);
        for g in *globs {
            cmd.args(["-g", g]);
        }
        let out = cmd.output().unwrap();
        let want: BTreeSet<String> = String::from_utf8_lossy(&out.stdout).lines()
            .map(|l| l.trim_start_matches("./").to_string()).collect();
        let f = Filter::new(None, globs).unwrap();
        let got: BTreeSet<String> = paths.iter().filter(|p| f.allows(p.as_bytes())).map(|p| p.to_string()).collect();
        assert_eq!(got, want, "globs {globs:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

fn which_rg() -> Result<std::path::PathBuf, ()> {
    std::env::var_os("PATH").and_then(|ps| std::env::split_paths(&ps).map(|d| d.join("rg")).find(|p| p.is_file()))
        .ok_or(())
}

#[test]
fn r5_a_derived_doc_resolves_by_content_id() {
    // a notebook's decoded cells are keyed by the file's content id: the row's content id leads to its path
    let sealer = TestSealer::new([9; 32]);
    let store = MemStore::new();
    let raw = br#"{"cells":[{"source":["print(\"decoded cell\")"]}]}"#.to_vec();
    let n = node(&raw);
    let mut b = SegmentBuilder::new(Params::default());
    assert!(b.add_file(RowOp::Add, b"nb/a.ipynb", n.content_id, &n.blobs));
    b.add_derived(n.content_id, Extractor::Notebook, 1, Ok(b"print(\"decoded cell\")"));
    let built = b.finish(&sealer, [1; 16]);
    store.put_new(&built.name, &built.bytes).unwrap();
    let segs = vec![open_segment(&store, &sealer, &built.name).unwrap()];
    let files: Files = [(b"nb/a.ipynb".to_vec(), raw)].into();
    let q = plan_pattern(r#"print\("decoded"#, false).unwrap().1;
    let res = resolve_content(&segs, &q, &Filter::all(), &Snap(&files), &BTreeSet::new()).unwrap();
    assert_eq!(res.candidates.keys().collect::<Vec<_>>(), [&b"nb/a.ipynb".to_vec()]);
    assert!(res.candidates[&b"nb/a.ipynb".to_vec()].contains(&DocKey::Derived(n.content_id, Extractor::Notebook, 1)));
}

#[test]
fn r6_a_rewritten_file_is_not_a_candidate_for_its_old_content() {
    // precision: a path whose content changed must not stay a candidate through the old row (it would be verified
    // for nothing). A one-chunk file, so the old content is one blob doc, not a seam.
    let text = (0..2000).map(|i| format!("{i} secret\n").into_bytes()).find(|t| chunks(t).len() == 1).unwrap();
    let mut h = History::new();
    h.push(|f| {
        f.insert(b"s.txt".to_vec(), text.clone());
    });
    assert_eq!(h.search("secret"), ["s.txt"]);
    h.push(|f| {
        f.insert(b"s.txt".to_vec(), b"plain\n".to_vec());
    });
    assert!(h.search("secret").is_empty(), "the old row's blob no longer confirms");
}

#[test]
fn r7_rows_across_many_row_blocks() {
    // 3,000 rows of long paths span several 60 KiB row blocks: every row resolves, by content and by name
    let sealer = TestSealer::new([10; 32]);
    let store = MemStore::new();
    let mut b = SegmentBuilder::new(Params::default());
    let mut files = Files::new();
    for i in 0..3000u32 {
        let path = format!("deep/{}/file-{i:05}-with-a-fairly-long-name.txt", "sub/".repeat(4)).into_bytes();
        let bytes = format!("needle-{i:05}\n").into_bytes();
        let n = node(&bytes);
        assert!(b.add_file(RowOp::Add, &path, n.content_id, &n.blobs));
        for c in chunks(&bytes) {
            b.add_blob(id(c), c);
        }
        for w in chunks(&bytes).windows(2) {
            b.add_seam(id(w[0]), id(w[1]), w[0], w[1]);
        }
        files.insert(path, bytes);
    }
    let built = b.finish(&sealer, [1; 16]);
    store.put_new(&built.name, &built.bytes).unwrap();
    let segs = vec![open_segment(&store, &sealer, &built.name).unwrap()];
    segs[0].check().unwrap();
    for i in [0u32, 1, 499, 1234, 2999] {
        let q = plan_pattern(&format!("needle-{i:05}"), false).unwrap().1;
        let res = resolve_content(&segs, &q, &Filter::all(), &Snap(&files), &BTreeSet::new()).unwrap();
        let want = format!("deep/{}/file-{i:05}-with-a-fairly-long-name.txt", "sub/".repeat(4)).into_bytes();
        let got: BTreeSet<&Vec<u8>> = res.candidates.keys().chain(res.not_indexed.keys()).collect();
        assert!(got.contains(&want), "row {i}");
        let (hir, q) = plan_pattern(&format!("file-{i:05}"), false).unwrap();
        let re = Regex::builder().build_from_hir(&hir).unwrap();
        let names = resolve_names(&segs, &q, &|p| re.is_match(p), &Filter::all(), &Snap(&files), &BTreeSet::new())
            .unwrap();
        assert_eq!(names, [want].into(), "name {i}");
    }
}
