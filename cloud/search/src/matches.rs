//! Verification and output: running the pattern over the real bytes of the files a search resolved, as rg does.
//!
//! - **Patterns:** one or more (`-e A -e B` is their alternation), each a Rust regex or, with `fixed` (rg's `-F`), a
//!   literal. They are parsed in line mode ([`parse_line_mode`]); the planner's query and the verifier's regex come
//!   from the same HIR, so they can't disagree.
//! - **Lines, as rg:** a file is split on `\n`; there is no line after a final `\n`, and an empty file has none, so
//!   nothing matches in it. `\r` stays part of a line (rg without `--crlf`). One result per matching line, at its first
//!   match.
//! - **Notebooks** (`.ipynb`): matched in their decoded cell sources ([`crate::extract`]), reported with the cell and the
//!   line within it; outputs aren't searched. If decoding fails or hits a cap, the raw file is searched as text and the
//!   path is listed in `extractor_failed`.
//! - **Modes:** matching lines, files with matches (`-l`, one file stops at its first), or counts of matching lines
//!   (`-c`).
//! - **Caps:** files, matches per file, bytes per line (cut around the match), context lines, the result's total bytes,
//!   and time. The time limit is a closure (`out_of_time`), since a clock isn't portable to wasm. Every cap that cuts
//!   anything says so in `truncated_by`, and the files never reached are listed in `not_searched`.

use crate::extract::{extract_notebook, is_notebook};
use crate::plan::{parse_line_mode, plan, PlanError, Query};
use regex_automata::meta::Regex;
use regex_syntax::hir::Hir;
use std::collections::BTreeSet;

/// How patterns are read.
#[derive(Clone, Copy, Debug, Default)]
pub struct PatternOpts {
    /// Literal strings (rg `-F`).
    pub fixed: bool,
    /// rg `-i`.
    pub case_insensitive: bool,
}

/// A compiled search: the planner's query and the verifier's regex, from one HIR.
pub struct Pattern {
    hir: Hir,
    query: Query,
    re: Regex,
}

/// Compiles one or more patterns (their alternation).
pub fn compile(patterns: &[&str], o: PatternOpts) -> Result<Pattern, PlanError> {
    if patterns.is_empty() {
        return Err(PlanError::Syntax("no pattern".into()));
    }
    let hirs = patterns.iter().map(|p| {
        let p = if o.fixed { regex_syntax::escape(p) } else { p.to_string() };
        parse_line_mode(&p, o.case_insensitive)
    }).collect::<Result<Vec<_>, _>>()?;
    let hir = if hirs.len() == 1 { hirs.into_iter().next().unwrap() } else { Hir::alternation(hirs) };
    let re = Regex::builder().build_from_hir(&hir).map_err(|e| PlanError::Syntax(e.to_string()))?;
    Ok(Pattern { query: plan(&hir), hir, re })
}

impl Pattern {
    /// The trigram query the index evaluates.
    pub fn query(&self) -> &Query {
        &self.query
    }

    pub fn hir(&self) -> &Hir {
        &self.hir
    }

    /// The start of the first match in one line (no `\n` in it), if any.
    pub fn find_in_line(&self, line: &[u8]) -> Option<usize> {
        self.re.find(line).map(|m| m.start())
    }

    /// Whether a path matches (filename search).
    pub fn is_match(&self, bytes: &[u8]) -> bool {
        self.re.is_match(bytes)
    }
}

/// A file's lines, as rg sees them: split on `\n`, with no line after a final `\n`.
pub fn lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    body.split(|&c| c == b'\n').collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Matching lines (rg's default).
    Lines,
    /// Files with at least one match (rg `-l`).
    FilesWithMatches,
    /// The number of matching lines per file (rg `-c`).
    Count,
}

#[derive(Clone, Copy, Debug)]
pub struct Caps {
    pub max_files: usize,
    pub max_matches_per_file: usize,
    pub max_line_bytes: usize,
    pub context: usize,
    /// An approximate bound on the whole answer's size (paths, line texts and context).
    pub max_result_bytes: usize,
}

impl Default for Caps {
    fn default() -> Caps {
        Caps { max_files: 50, max_matches_per_file: 20, max_line_bytes: 300, context: 2, max_result_bytes: 64 * 1024 }
    }
}

impl Caps {
    /// No limits (tests, `--no-caps`).
    pub fn none() -> Caps {
        Caps { max_files: usize::MAX, max_matches_per_file: usize::MAX, max_line_bytes: usize::MAX, context: 0,
               max_result_bytes: usize::MAX }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Truncation {
    MaxFiles,
    MaxMatchesPerFile,
    MaxResultBytes,
    Time,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    Text,
    Notebook,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineMatch {
    /// 1-based; within the cell for a notebook.
    pub line: u64,
    /// 1-based byte column of the line's first match.
    pub column: u64,
    pub text: Vec<u8>,
    /// The line was longer than `max_line_bytes`: `text` is a window around the match.
    pub text_cut: bool,
    pub before: Vec<Vec<u8>>,
    pub after: Vec<Vec<u8>>,
    /// The notebook cell (its index in the notebook).
    pub cell: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileMatches {
    pub path: Vec<u8>,
    pub kind: FileKind,
    /// Empty in `-l` and `-c` modes.
    pub matches: Vec<LineMatch>,
    /// Matching lines in the file (in `-l` mode: 1).
    pub count: u64,
    /// Matching lines left out by `max_matches_per_file`.
    pub more: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Results {
    pub files: Vec<FileMatches>,
    pub truncated_by: BTreeSet<Truncation>,
    /// Files a cap or the time limit stopped before they were searched (or that couldn't be read).
    pub not_searched: Vec<Vec<u8>>,
    /// Notebooks whose decoding failed or hit a cap: searched as raw text instead.
    pub extractor_failed: Vec<Vec<u8>>,
}

/// A line cut to `max` bytes around the match at `col`.
fn cut(line: &[u8], col: usize, max: usize) -> (Vec<u8>, bool) {
    if line.len() <= max {
        return (line.to_vec(), false);
    }
    let start = col.saturating_sub(max / 3).min(line.len() - max);
    (line[start..start + max].to_vec(), true)
}

/// What every text of one search shares.
struct Run<'a> {
    p: &'a Pattern,
    mode: Mode,
    caps: &'a Caps,
}

/// One text (a file, or one notebook cell): its matching lines. True when the result budget ran out.
fn search_text(run: &Run, text: &[u8], cell: Option<usize>, fm: &mut FileMatches, budget: &mut usize,
               truncated: &mut BTreeSet<Truncation>) -> bool {
    let (p, mode, caps) = (run.p, run.mode, run.caps);
    let ls = lines(text);
    for (i, line) in ls.iter().enumerate() {
        let Some(col) = p.find_in_line(line) else { continue };
        fm.count += 1;
        match mode {
            Mode::FilesWithMatches => return false,
            Mode::Count => continue,
            Mode::Lines => {}
        }
        if fm.matches.len() >= caps.max_matches_per_file {
            fm.more += 1;
            truncated.insert(Truncation::MaxMatchesPerFile);
            continue;
        }
        let ctx = |r: std::ops::Range<usize>| -> Vec<Vec<u8>> {
            ls[r].iter().map(|l| cut(l, 0, caps.max_line_bytes).0).collect()
        };
        let (t, text_cut) = cut(line, col, caps.max_line_bytes);
        let before = ctx(i.saturating_sub(caps.context)..i);
        let after = ctx(i + 1..(i + 1 + caps.context).min(ls.len()));
        let size = 48 + t.len() + before.iter().chain(&after).map(|l| l.len() + 4).sum::<usize>();
        if size > *budget {
            truncated.insert(Truncation::MaxResultBytes);
            fm.more += 1;
            return true;
        }
        *budget -= size;
        fm.matches.push(LineMatch { line: i as u64 + 1, column: col as u64 + 1, text: t, text_cut, before, after,
                                    cell });
    }
    false
}

/// Searches `paths` in order, reading each with `read`. Returns the matches, and what the caps left out.
pub fn collect(p: &Pattern, paths: &[Vec<u8>], read: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>, mode: Mode,
               caps: &Caps, out_of_time: &dyn Fn() -> bool) -> Results {
    let mut out = Results::default();
    let mut budget = caps.max_result_bytes;
    let run = Run { p, mode, caps };
    for (i, path) in paths.iter().enumerate() {
        let stop = if out_of_time() {
            Some(Truncation::Time)
        } else if out.files.len() >= caps.max_files {
            Some(Truncation::MaxFiles)
        } else if budget == 0 {
            Some(Truncation::MaxResultBytes)
        } else {
            None
        };
        if let Some(t) = stop {
            out.truncated_by.insert(t);
            out.not_searched.extend(paths[i..].iter().cloned());
            break;
        }
        let Some(bytes) = read(path) else {
            out.not_searched.push(path.clone());
            continue;
        };
        let mut fm = FileMatches { path: path.clone(), kind: FileKind::Text, matches: vec![], count: 0, more: 0 };
        budget = budget.saturating_sub(path.len() + 16);
        let mut over = false;
        let notebook = if is_notebook(path) {
            match extract_notebook(&bytes) {
                Ok(e) => Some(e),
                Err(_) => {
                    out.extractor_failed.push(path.clone());
                    None
                }
            }
        } else {
            None
        };
        match &notebook {
            Some(e) => {
                fm.kind = FileKind::Notebook;
                for c in 0..e.cells.len() {
                    let before = fm.count;
                    over = search_text(&run, e.cell_text(c), Some(e.cells[c].0), &mut fm, &mut budget,
                                       &mut out.truncated_by);
                    if over || (mode == Mode::FilesWithMatches && fm.count > before) {
                        break;
                    }
                }
            }
            None => over = search_text(&run, &bytes, None, &mut fm, &mut budget, &mut out.truncated_by),
        }
        // (in -l mode the search stopped at the first match, so count is 1)
        if fm.count > 0 {
            out.files.push(fm);
        }
        if over {
            out.not_searched.extend(paths[i + 1..].iter().cloned());
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_as_rg() {
        assert!(lines(b"").is_empty());
        assert_eq!(lines(b"\n"), vec![b"".as_slice()]);
        assert_eq!(lines(b"a\nb"), vec![b"a".as_slice(), b"b"]);
        assert_eq!(lines(b"a\nb\n"), vec![b"a".as_slice(), b"b"]);
        assert_eq!(lines(b"a\r\n"), vec![b"a\r".as_slice()]);
    }

    #[test]
    fn fixed_and_multiple_patterns() {
        let p = compile(&["a.b(c)"], PatternOpts { fixed: true, ..Default::default() }).unwrap();
        assert_eq!(p.find_in_line(b"xx a.b(c)"), Some(3));
        assert_eq!(p.find_in_line(b"aXb(c)"), None, "-F: the dot is literal");
        let p = compile(&["foo", "ba+r"], PatternOpts::default()).unwrap();
        assert_eq!(p.find_in_line(b"..baaar"), Some(2));
        let q = compile(&["foo", "quux"], PatternOpts::default()).unwrap();
        let has = |doc: &[u8]| {
            let t = crate::plan::trigrams(doc);
            q.query().eval(&|x| t.contains(x))
        };
        assert!(has(b"xx foo") && has(b"a quux b") && !has(b"nothing here"), "the plan is the OR of both");
        assert!(matches!(compile(&["a\nb"], PatternOpts { fixed: true, ..Default::default() }),
                         Err(PlanError::Multiline)), "a literal newline can't match a line");
        assert!(compile(&[], PatternOpts::default()).is_err());
    }

    #[test]
    fn cut_windows_around_the_match() {
        let line = b"0123456789abcdefghij";
        assert_eq!(cut(line, 15, 30), (line.to_vec(), false));
        let (t, c) = cut(line, 15, 6);
        assert!(c && t.len() == 6 && t.contains(&b'f'));
        assert_eq!(cut(line, 0, 6).0, b"012345");
        assert_eq!(cut(line, 19, 6).0, b"efghij");
    }
}
