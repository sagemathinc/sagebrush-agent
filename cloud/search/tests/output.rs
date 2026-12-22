//! Verification and output.
//!
//! - O1 (property): `collect` in line mode with no caps reports exactly the lines rg would. The reference is
//!   independent: one regex pass over each whole file, whose first match per line is kept, ignoring the phantom line
//!   after a final `\n` and empty files.
//! - O2: against a real `rg -n --column`, when rg is installed (CI uses O1).
//! - O3: every cap cuts what it should and says so (files, per-file matches, line bytes, context, result bytes, time).
//! - O4: `-l` and `-c` agree with line mode.
//! - O5 (property): a notebook's matches are exactly a per-cell scan of its decoded sources, with cells and lines
//!   within cells; outputs aren't searched; a broken notebook falls back to its raw text and is listed.
//! - N3: end to end, a pattern found only in a notebook's decoded form (`"key"`, which the raw JSON writes `\"key\"`)
//!   is a candidate through the derived doc and verified in its cell.

mod common;

use common::history::*;
use common::{chunks, id, regex, sample, Rng, LETTERS};
use regex_automata::meta::Regex;
use sb_cloud_search::*;
use std::collections::{BTreeMap, BTreeSet};

fn never() -> bool {
    false
}

/// Independent reference: (line, column) of the first match on each line, from one pass over the whole file.
fn reference_lines(re: &Regex, bytes: &[u8]) -> BTreeSet<(u64, u64)> {
    let mut out: BTreeMap<u64, u64> = BTreeMap::new();
    let phantom = bytes.is_empty() || bytes.ends_with(b"\n");
    for m in re.find_iter(bytes) {
        if phantom && m.start() == bytes.len() {
            continue;
        }
        let before = &bytes[..m.start()];
        let line = before.iter().filter(|&&c| c == b'\n').count() as u64 + 1;
        let col = (m.start() - before.iter().rposition(|&c| c == b'\n').map_or(0, |i| i + 1)) as u64 + 1;
        out.entry(line).or_insert(col);
    }
    out.into_iter().collect()
}

fn file_of(r: &mut Rng, hir: &regex_syntax::hir::Hir) -> Vec<u8> {
    let mut d = Vec::new();
    for _ in 0..r.below(40) {
        match r.below(10) {
            0 | 1 => d.push(b'\n'),
            2 => d.extend_from_slice(b"\r\n"),
            3 | 4 => sample(hir, r, &mut d),
            _ => d.extend_from_slice(r.pick(LETTERS).as_bytes()),
        }
    }
    d
}

#[test]
fn o1_lines_equal_an_independent_reference() {
    let cases = std::env::var("O1_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(3000u64);
    let mut lines_checked = 0u64;
    for seed in 0..cases {
        let mut r = Rng::new(seed + 7_000);
        let pattern = regex(&mut r, 2);
        let opts = PatternOpts { case_insensitive: r.below(4) == 0, fixed: false };
        let Ok(p) = compile(&[&pattern], opts) else { continue };
        let re = Regex::builder().build_from_hir(p.hir()).unwrap();
        let files: BTreeMap<Vec<u8>, Vec<u8>> =
            (0..1 + r.below(4)).map(|i| (format!("f{i}.txt").into_bytes(), file_of(&mut r, p.hir()))).collect();
        let paths: Vec<Vec<u8>> = files.keys().cloned().collect();
        let res = collect(&p, &paths, &mut |q| files.get(q).cloned(), Mode::Lines, &Caps::none(), &never);
        assert!(res.truncated_by.is_empty() && res.not_searched.is_empty());
        for (path, bytes) in &files {
            let want = reference_lines(&re, bytes);
            let got: BTreeSet<(u64, u64)> = res.files.iter().filter(|f| &f.path == path)
                .flat_map(|f| f.matches.iter().map(|m| (m.line, m.column))).collect();
            assert_eq!(got, want, "seed {seed}: {pattern:?} on {:?}", String::from_utf8_lossy(bytes));
            lines_checked += want.len() as u64;
            for f in res.files.iter().filter(|f| &f.path == path) {
                let ls = lines(bytes);
                for m in &f.matches {
                    assert_eq!(m.text, ls[m.line as usize - 1], "the reported text is the whole line");
                }
            }
        }
    }
    eprintln!("o1: {cases} patterns, {lines_checked} matching lines checked");
    assert!(lines_checked > cases);
}

#[test]
fn o2_lines_agree_with_rg_when_installed() {
    let Some(rg) = std::env::var_os("PATH").and_then(|ps| std::env::split_paths(&ps).map(|d| d.join("rg"))
        .find(|p| p.is_file())) else {
        eprintln!("o2: rg not installed; O1's independent reference stands in");
        return;
    };
    let dir = std::env::temp_dir().join(format!("sbsearch-o2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let files = [("a.txt", "alpha beta\nBETA gamma\n\nend beta"), ("b.txt", "x\r\nbeta\r\n"), ("c.txt", ""),
                 ("d.txt", "\n\n"), ("e.txt", "naïve café\nKelvin \u{212A}\n")];
    for (n, c) in files {
        std::fs::write(dir.join(n), c).unwrap();
    }
    for (pat, ci) in [("beta", false), ("beta", true), ("^$", false), (r"\bbeta\b", false), ("a$", false),
                      ("caf.", false), ("kelvin", true), (r"\r$", false), ("^", false)] {
        let mut cmd = std::process::Command::new(&rg);
        cmd.current_dir(&dir).args(["-n", "--column", "--no-heading", "-H", "--no-ignore", "-e", pat]);
        if ci {
            cmd.arg("-i");
        }
        let out = String::from_utf8_lossy(&cmd.output().unwrap().stdout).into_owned();
        let want: BTreeSet<(String, u64, u64)> = out.lines().map(|l| {
            let mut it = l.splitn(4, ':');
            let f = it.next().unwrap().trim_start_matches("./").to_string();
            (f, it.next().unwrap().parse().unwrap(), it.next().unwrap().parse().unwrap())
        }).collect();
        let p = compile(&[pat], PatternOpts { case_insensitive: ci, fixed: false }).unwrap();
        let paths: Vec<Vec<u8>> = files.iter().map(|(n, _)| n.as_bytes().to_vec()).collect();
        let res = collect(&p, &paths, &mut |q| std::fs::read(dir.join(String::from_utf8_lossy(q).as_ref())).ok(),
                          Mode::Lines, &Caps::none(), &never);
        let got: BTreeSet<(String, u64, u64)> = res.files.iter().flat_map(|f| f.matches.iter()
            .map(|m| (String::from_utf8_lossy(&f.path).into_owned(), m.line, m.column))).collect();
        assert_eq!(got, want, "pattern {pat:?} -i={ci}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

type Paths = Vec<Vec<u8>>;
type Contents = BTreeMap<Vec<u8>, Vec<u8>>;

fn text_files(n: usize, lines_each: usize) -> (Paths, Contents) {
    let files: BTreeMap<Vec<u8>, Vec<u8>> = (0..n).map(|i| {
        let body: String = (0..lines_each).map(|j| format!("hit {i}-{j} {}\n", "x".repeat(j % 7))).collect();
        (format!("f{i:03}.txt").into_bytes(), body.into_bytes())
    }).collect();
    (files.keys().cloned().collect(), files)
}

#[test]
fn o3_every_cap_cuts_and_says_so() {
    let p = compile(&["hit"], PatternOpts::default()).unwrap();
    let (paths, files) = text_files(10, 5);
    let mut read = |q: &[u8]| files.get(q).cloned();
    // max files
    let caps = Caps { max_files: 3, ..Caps::none() };
    let r = collect(&p, &paths, &mut read, Mode::Lines, &caps, &never);
    assert_eq!(r.files.len(), 3);
    assert_eq!(r.not_searched, paths[3..].to_vec());
    assert_eq!(r.truncated_by, [Truncation::MaxFiles].into());
    // matches per file
    let caps = Caps { max_matches_per_file: 2, ..Caps::none() };
    let r = collect(&p, &paths, &mut read, Mode::Lines, &caps, &never);
    assert!(r.files.iter().all(|f| f.matches.len() == 2 && f.more == 3 && f.count == 5));
    assert_eq!(r.truncated_by, [Truncation::MaxMatchesPerFile].into());
    // line bytes and context
    let long = format!("{}needle{}\nbefore\n", "a".repeat(500), "b".repeat(500)).into_bytes();
    let lf: BTreeMap<Vec<u8>, Vec<u8>> =
        [(b"l.txt".to_vec(), [b"one\ntwo\n".as_slice(), &long, b"after1\nafter2\nafter3\n"].concat())].into();
    let pn = compile(&["needle"], PatternOpts::default()).unwrap();
    let caps = Caps { max_line_bytes: 60, context: 2, ..Caps::none() };
    let r = collect(&pn, &[b"l.txt".to_vec()], &mut |q| lf.get(q).cloned(), Mode::Lines, &caps, &never);
    let m = &r.files[0].matches[0];
    assert!(m.text_cut && m.text.len() == 60 && String::from_utf8_lossy(&m.text).contains("needle"));
    assert_eq!((m.line, m.column), (3, 501));
    assert_eq!(m.before, vec![b"one".to_vec(), b"two".to_vec()]);
    assert_eq!(m.after, vec![b"before".to_vec(), b"after1".to_vec()]);
    // result bytes
    let caps = Caps { max_result_bytes: 2000, ..Caps::none() };
    let r = collect(&p, &paths, &mut read, Mode::Lines, &caps, &never);
    let total: usize = r.files.iter().map(|f| f.matches.len()).sum();
    assert!(total > 0 && total < 50 && r.truncated_by.contains(&Truncation::MaxResultBytes), "{total}");
    assert!(!r.not_searched.is_empty());
    // time
    let calls = std::cell::Cell::new(0);
    let late = || {
        calls.set(calls.get() + 1);
        calls.get() > 4
    };
    let r = collect(&p, &paths, &mut read, Mode::Lines, &Caps::none(), &late);
    assert_eq!(r.files.len(), 4);
    assert_eq!(r.truncated_by, [Truncation::Time].into());
    assert_eq!(r.not_searched, paths[4..].to_vec());
    // an unreadable file is listed, and the rest still searched
    let r = collect(&p, &paths, &mut |q| if q == paths[1].as_slice() { None } else { files.get(q).cloned() },
                    Mode::Lines, &Caps::none(), &never);
    assert_eq!((r.files.len(), r.not_searched.clone()), (9, vec![paths[1].clone()]));
}

#[test]
fn o4_files_with_matches_and_counts_agree_with_lines() {
    let p = compile(&[r"hit \d-[02]"], PatternOpts::default()).unwrap();
    let (paths, files) = text_files(6, 5);
    let mut read = |q: &[u8]| files.get(q).cloned();
    let lines_mode = collect(&p, &paths, &mut read, Mode::Lines, &Caps::none(), &never);
    let l = collect(&p, &paths, &mut read, Mode::FilesWithMatches, &Caps::none(), &never);
    let c = collect(&p, &paths, &mut read, Mode::Count, &Caps::none(), &never);
    let names = |r: &Results| r.files.iter().map(|f| f.path.clone()).collect::<Vec<_>>();
    assert_eq!(names(&l), names(&lines_mode));
    assert!(l.files.iter().all(|f| f.count == 1 && f.matches.is_empty()));
    assert_eq!(c.files.iter().map(|f| f.count).collect::<Vec<_>>(),
               lines_mode.files.iter().map(|f| f.matches.len() as u64).collect::<Vec<_>>());
    assert!(c.files.iter().all(|f| f.matches.is_empty()));
}

/// A random notebook: cells of sampled lines (some with quotes and backslashes, which JSON escapes), outputs holding
/// a marker that must never be found, sources as a string or a list of lines.
fn notebook(r: &mut Rng, hir: &regex_syntax::hir::Hir) -> (Vec<u8>, Vec<String>) {
    let mut cells = Vec::new();
    let mut json_cells = Vec::new();
    for _ in 0..1 + r.below(4) {
        let mut src = String::new();
        for _ in 0..r.below(4) {
            let mut l = Vec::new();
            match r.below(3) {
                0 => sample(hir, r, &mut l),
                1 => l.extend_from_slice(br#"x = "key" \ y"#),
                _ => l.extend_from_slice(r.pick(LETTERS).as_bytes()),
            }
            src.push_str(&String::from_utf8_lossy(&l));
            src.push('\n');
        }
        let source = if r.below(2) == 0 {
            serde_json::to_string(&src).unwrap()
        } else {
            let parts: Vec<String> = src.split_inclusive('\n').map(|s| serde_json::to_string(s).unwrap()).collect();
            format!("[{}]", parts.join(","))
        };
        json_cells.push(format!(r#"{{"cell_type":"code","source":{source},"outputs":[{{"text":"OUTPUT-ONLY-xyzzy"}}]}}"#));
        cells.push(src);
    }
    (format!(r#"{{"nbformat":4,"cells":[{}]}}"#, json_cells.join(",")).into_bytes(), cells)
}

#[test]
fn o5_notebooks_match_their_decoded_cells() {
    let cases = std::env::var("O5_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(1500u64);
    let mut checked = 0;
    for seed in 0..cases {
        let mut r = Rng::new(seed + 31_000);
        let pattern = regex(&mut r, 2);
        let Ok(p) = compile(&[&pattern], PatternOpts::default()) else { continue };
        let re = Regex::builder().build_from_hir(p.hir()).unwrap();
        let (raw, cells) = notebook(&mut r, p.hir());
        let path = b"nb/t.ipynb".to_vec();
        let res = collect(&p, std::slice::from_ref(&path), &mut |_| Some(raw.clone()), Mode::Lines, &Caps::none(), &never);
        assert!(res.extractor_failed.is_empty());
        let want: BTreeSet<(usize, u64, u64)> = cells.iter().enumerate()
            .flat_map(|(c, src)| reference_lines(&re, src.as_bytes()).into_iter().map(move |(l, col)| (c, l, col)))
            .collect();
        let got: BTreeSet<(usize, u64, u64)> = res.files.iter()
            .flat_map(|f| f.matches.iter().map(|m| (m.cell.unwrap(), m.line, m.column))).collect();
        assert_eq!(got, want, "seed {seed}: {pattern:?}");
        assert!(res.files.iter().all(|f| f.kind == FileKind::Notebook));
        checked += want.len();
    }
    eprintln!("o5: {cases} notebooks, {checked} matching cell lines");
    let p = compile(&["OUTPUT-ONLY"], PatternOpts::default()).unwrap();
    let mut r = Rng::new(1);
    let (raw, _) = notebook(&mut r, compile(&["a"], PatternOpts::default()).unwrap().hir());
    let res = collect(&p, &[b"n.ipynb".to_vec()], &mut |_| Some(raw.clone()), Mode::Lines, &Caps::none(), &never);
    assert!(res.files.is_empty(), "outputs aren't searched");
    // a broken notebook: searched as raw text, and listed
    let res = collect(&p, &[b"bad.ipynb".to_vec()], &mut |_| Some(b"{oops OUTPUT-ONLY".to_vec()), Mode::Lines,
                      &Caps::none(), &never);
    assert_eq!(res.extractor_failed, vec![b"bad.ipynb".to_vec()]);
    assert_eq!(res.files[0].kind, FileKind::Text);
    assert_eq!(res.files[0].matches[0].line, 1);
}

#[test]
fn n3_a_decoded_only_match_is_found_through_the_derived_doc() {
    let sealer = TestSealer::new([13; 32]);
    let store = MemStore::new();
    let raw = br#"{"cells":[{"source":["print(\"key\")"]}]}"#.to_vec();
    let n = node(&raw);
    let mut b = SegmentBuilder::new(Params::default());
    b.add_file(RowOp::Add, b"nb/a.ipynb", n.content_id, &n.blobs);
    for c in chunks(&raw) {
        b.add_blob(id(c), c);
    }
    for w in chunks(&raw).windows(2) {
        b.add_seam(id(w[0]), id(w[1]), w[0], w[1]);
    }
    let e = extract_notebook(&raw).unwrap();
    b.add_derived(n.content_id, Extractor::Notebook, NOTEBOOK_VERSION, Ok(&e.text));
    let built = b.finish(&sealer, [1; 16]);
    store.put_new(&built.name, &built.bytes).unwrap();
    let segs = vec![open_segment(&store, &sealer, &built.name).unwrap()];
    let files: Files = [(b"nb/a.ipynb".to_vec(), raw.clone())].into();
    let p = compile(&[r#"print("key")"#], PatternOpts { fixed: true, ..Default::default() }).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains(r#"print("key")"#), "the raw JSON doesn't contain it");
    let res = resolve_content(&segs, p.query(), &Filter::all(), &Snap(&files), &BTreeSet::new());
    let derived = DocKey::Derived(n.content_id, Extractor::Notebook, NOTEBOOK_VERSION);
    assert!(res.candidates[&b"nb/a.ipynb".to_vec()].contains(&derived), "{res:?}");
    let paths: Vec<Vec<u8>> = res.candidates.keys().cloned().collect();
    let out = collect(&p, &paths, &mut |q| files.get(q).cloned(), Mode::Lines, &Caps::default(), &never);
    let m = &out.files[0].matches[0];
    assert_eq!((m.cell, m.line, m.column), (Some(0), 1, 1));
}
