//! The query planner: a regex becomes a boolean query over byte trigrams.
//!
//! **What it promises (soundness).** For every document `d` (a chunk, a seam or a notebook's decoded cells): if the
//! line-mode regex matches anywhere in `d`, then `plan(regex).eval(trigrams(d))` is true. The index may therefore
//! skip a document only when the query is false for it. The query may be true for documents that don't match
//! (candidates); verification on the real bytes removes those. Every rule below may lose precision, never
//! soundness; `tests/planner_soundness.rs` checks the promise on random regexes and documents.
//!
//! **How (Cox 2012, section "Analysis").** Each regex node gets an [`Info`]:
//! - `emptyable`: it can match the empty string;
//! - `exact`: when known, the complete set of strings it matches;
//! - otherwise `prefix` (every match starts with one of these), `suffix` (every match ends with one of these) and
//!   `m` (a query every match satisfies).
//!
//! The rules combine children's infos; sets that grow past small bounds move their information into `m` and are
//! cut back. All strings are ASCII-case-folded, as the index folds documents, so a case-sensitive query only gains
//! candidates. Non-ASCII case variants (`(?i)é`, the Kelvin sign) come from the regex parser's own case folding,
//! as classes, which are expanded like any other small class.
//!
//! **Line mode (rg's default).** A match never contains `\n`: classes lose `\n` and a literal `\n` is refused
//! ([`PlanError::Multiline`]). This is what makes seam documents enough at chunk boundaries.

use regex_syntax::hir::{Capture, Class, ClassBytes, ClassBytesRange, ClassUnicode, ClassUnicodeRange, Hir, HirKind,
                        Repetition};
use regex_syntax::ParserBuilder;
use std::collections::BTreeSet;
use std::fmt;

/// A byte trigram, ASCII-case-folded.
pub type Trigram = [u8; 3];

/// The largest exact set kept; a bigger one becomes prefix, suffix and match.
const MAX_EXACT: usize = 16;
/// The largest prefix or suffix set kept before it is cut back.
const MAX_SET: usize = 16;
/// The longest prefix or suffix string kept before it is cut back.
const MAX_AFFIX_LEN: usize = 32;
/// A class is expanded into its members only if it has at most this many characters (before folding)...
const MAX_CLASS_SCAN: u32 = 256;
/// ...and at most this many distinct folded strings.
const MAX_CLASS: usize = 16;
/// The largest suffix x prefix product turned into boundary trigrams in a concatenation.
const MAX_CROSS: usize = 64;
/// An OR with more children than this becomes ALL (no constraint).
const MAX_OR: usize = 128;
/// An exact repetition `x{n}` with n up to this is expanded into a concatenation.
const MAX_REPEAT_EXPAND: u32 = 4;

/// A boolean query over the trigrams present in a document.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Query {
    /// True for every document: the index can't narrow this search.
    All,
    /// True for no document: the regex can't match anything.
    None,
    /// The document contains this trigram.
    Tri(Trigram),
    And(Vec<Query>),
    Or(Vec<Query>),
}

impl Query {
    /// Evaluates the query given which trigrams a document contains.
    pub fn eval(&self, has: &dyn Fn(&Trigram) -> bool) -> bool {
        match self {
            Query::All => true,
            Query::None => false,
            Query::Tri(t) => has(t),
            Query::And(qs) => qs.iter().all(|q| q.eval(has)),
            Query::Or(qs) => qs.iter().any(|q| q.eval(has)),
        }
    }

    /// Every trigram the query mentions (what a search must look up in the dictionary).
    pub fn trigrams(&self) -> BTreeSet<Trigram> {
        let mut out = BTreeSet::new();
        self.collect(&mut out);
        out
    }

    fn collect(&self, out: &mut BTreeSet<Trigram>) {
        match self {
            Query::Tri(t) => {
                out.insert(*t);
            }
            Query::And(qs) | Query::Or(qs) => qs.iter().for_each(|q| q.collect(out)),
            Query::All | Query::None => {}
        }
    }

    fn and(a: Query, b: Query) -> Query {
        Query::and_all(vec![a, b])
    }

    fn and_all(qs: Vec<Query>) -> Query {
        let mut out = BTreeSet::new();
        for q in qs {
            match q {
                Query::All => {}
                Query::None => return Query::None,
                Query::And(inner) => out.extend(inner),
                q => {
                    out.insert(q);
                }
            }
        }
        match out.len() {
            0 => Query::All,
            1 => out.into_iter().next().unwrap(),
            _ => Query::And(out.into_iter().collect()),
        }
    }

    fn or_all(qs: Vec<Query>) -> Query {
        let mut out = BTreeSet::new();
        for q in qs {
            match q {
                Query::All => return Query::All,
                Query::None => {}
                Query::Or(inner) => out.extend(inner),
                q => {
                    out.insert(q);
                }
            }
        }
        if out.len() > MAX_OR {
            // Dropping an OR's constraint is a weakening: sound, only less selective.
            return Query::All;
        }
        match out.len() {
            0 => Query::None,
            1 => out.into_iter().next().unwrap(),
            _ => Query::Or(out.into_iter().collect()),
        }
    }
}

impl fmt::Display for Query {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Query::All => write!(f, "ALL"),
            Query::None => write!(f, "NONE"),
            Query::Tri(t) => write!(f, "{:?}", String::from_utf8_lossy(t)),
            Query::And(qs) | Query::Or(qs) => {
                let op = if matches!(self, Query::And(_)) { " AND " } else { " OR " };
                write!(f, "(")?;
                for (i, q) in qs.iter().enumerate() {
                    if i > 0 {
                        write!(f, "{op}")?;
                    }
                    write!(f, "{q}")?;
                }
                write!(f, ")")
            }
        }
    }
}

/// ASCII case folding, as the index applies it to every document.
pub fn fold(bytes: &[u8]) -> Vec<u8> {
    bytes.to_ascii_lowercase()
}

/// The distinct folded trigrams of a document (what the index records for it).
pub fn trigrams(doc: &[u8]) -> BTreeSet<Trigram> {
    let folded = fold(doc);
    folded.windows(3).map(|w| [w[0], w[1], w[2]]).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanError {
    /// The pattern doesn't parse.
    Syntax(String),
    /// The pattern needs to match a line terminator; multi-line search is out of scope (full scan only).
    Multiline,
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PlanError::Syntax(e) => write!(f, "regex: {e}"),
            PlanError::Multiline => write!(f, "the pattern can only match across a line break; multi-line search isn't indexed"),
        }
    }
}

impl std::error::Error for PlanError {}

/// Parses a pattern the way a line-oriented search (rg's default) means it: `^` and `$` at line boundaries, no
/// match containing `\n`. Verification compiles the returned HIR, so the planner and the verifier agree exactly.
pub fn parse_line_mode(pattern: &str, case_insensitive: bool) -> Result<Hir, PlanError> {
    let hir = ParserBuilder::new()
        .utf8(false)
        .multi_line(true)
        .case_insensitive(case_insensitive)
        .build()
        .parse(pattern)
        .map_err(|e| PlanError::Syntax(e.to_string()))?;
    strip_newlines(&hir)
}

/// rg's line-mode rewrite: `\n` leaves every class; a literal `\n` can't be honoured.
fn strip_newlines(hir: &Hir) -> Result<Hir, PlanError> {
    Ok(match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => hir.clone(),
        HirKind::Literal(lit) => {
            if lit.0.contains(&b'\n') {
                return Err(PlanError::Multiline);
            }
            hir.clone()
        }
        HirKind::Class(Class::Unicode(c)) => {
            let mut c = c.clone();
            c.difference(&ClassUnicode::new([ClassUnicodeRange::new('\n', '\n')]));
            Hir::class(Class::Unicode(c))
        }
        HirKind::Class(Class::Bytes(c)) => {
            let mut c = c.clone();
            c.difference(&ClassBytes::new([ClassBytesRange::new(b'\n', b'\n')]));
            Hir::class(Class::Bytes(c))
        }
        HirKind::Repetition(r) => {
            Hir::repetition(Repetition { min: r.min, max: r.max, greedy: r.greedy, sub: Box::new(strip_newlines(&r.sub)?) })
        }
        HirKind::Capture(c) => {
            Hir::capture(Capture { index: c.index, name: c.name.clone(), sub: Box::new(strip_newlines(&c.sub)?) })
        }
        HirKind::Concat(hs) => Hir::concat(hs.iter().map(strip_newlines).collect::<Result<_, _>>()?),
        HirKind::Alternation(hs) => Hir::alternation(hs.iter().map(strip_newlines).collect::<Result<_, _>>()?),
    })
}

/// Parses in line mode and plans: the usual entry point.
pub fn plan_pattern(pattern: &str, case_insensitive: bool) -> Result<(Hir, Query), PlanError> {
    let hir = parse_line_mode(pattern, case_insensitive)?;
    let q = plan(&hir);
    Ok((hir, q))
}

/// The trigram query every unanchored match of `hir` satisfies (see the module docs).
pub fn plan(hir: &Hir) -> Query {
    let info = analyze(hir);
    match &info.exact {
        Some(set) => match_any(set),
        None => Query::and_all(vec![info.m.clone(), match_any(&info.prefix), match_any(&info.suffix)]),
    }
}

type Set = BTreeSet<Vec<u8>>;

#[derive(Clone, Debug)]
struct Info {
    emptyable: bool,
    /// The complete set of (folded) strings matched, when known. When set, `prefix`, `suffix` and `m` are unused.
    exact: Option<Set>,
    prefix: Set,
    suffix: Set,
    m: Query,
}

/// The query "contains every trigram of s" (ALL when s is shorter than 3 bytes).
fn match_all_of(s: &[u8]) -> Query {
    Query::and_all(s.windows(3).map(|w| Query::Tri([w[0], w[1], w[2]])).collect())
}

/// The query "contains every trigram of one of these strings" (NONE for an empty set).
fn match_any(set: &Set) -> Query {
    Query::or_all(set.iter().map(|s| match_all_of(s)).collect())
}

fn single(s: Vec<u8>) -> Set {
    std::iter::once(s).collect()
}

fn cross(a: &Set, b: &Set) -> Set {
    let mut out = Set::new();
    for x in a {
        for y in b {
            let mut s = x.clone();
            s.extend_from_slice(y);
            out.insert(s);
        }
    }
    out
}

impl Info {
    fn exact(set: Set) -> Info {
        Info { emptyable: set.contains(&Vec::new()), exact: Some(set), prefix: Set::new(), suffix: Set::new(), m: Query::All }
            .simplify()
    }

    /// Matches anything (of unknown content); `emptyable` as given.
    fn anything(emptyable: bool) -> Info {
        Info { emptyable, exact: None, prefix: single(Vec::new()), suffix: single(Vec::new()), m: Query::All }
    }

    fn as_prefix(&self) -> Set {
        self.exact.clone().unwrap_or_else(|| self.prefix.clone())
    }

    fn as_suffix(&self) -> Set {
        self.exact.clone().unwrap_or_else(|| self.suffix.clone())
    }

    fn as_match(&self) -> Query {
        match &self.exact {
            Some(set) => match_any(set),
            None => self.m.clone(),
        }
    }

    /// Keeps the sets small. Every step moves information into `m` before dropping it, or only weakens.
    fn simplify(mut self) -> Info {
        if let Some(set) = &self.exact {
            if set.len() > MAX_EXACT {
                let set = self.exact.take().unwrap();
                self.m = match_any(&set);
                self.prefix = set.clone();
                self.suffix = set;
            }
        }
        if self.exact.is_none() {
            let too_long = |s: &Set| s.iter().any(|x| x.len() > MAX_AFFIX_LEN);
            if self.prefix.len() > MAX_SET || too_long(&self.prefix) {
                self.m = Query::and(self.m, match_any(&self.prefix));
                self.prefix = self.prefix.iter().map(|p| p[..p.len().min(2)].to_vec()).collect();
                if self.prefix.len() > MAX_SET {
                    self.prefix = single(Vec::new());
                }
            }
            if self.suffix.len() > MAX_SET || too_long(&self.suffix) {
                self.m = Query::and(self.m, match_any(&self.suffix));
                self.suffix = self.suffix.iter().map(|s| s[s.len().saturating_sub(2)..].to_vec()).collect();
                if self.suffix.len() > MAX_SET {
                    self.suffix = single(Vec::new());
                }
            }
        }
        self
    }

    fn concat(a: Info, b: Info) -> Info {
        if let (Some(x), Some(y)) = (&a.exact, &b.exact) {
            if x.len() * y.len() <= MAX_EXACT {
                return Info::exact(cross(x, y));
            }
        }
        // Every match is s = s_a s_b with s_a matched by a and s_b by b.
        let mut m = Query::and(a.as_match(), b.as_match());
        // s_a ends with some x and s_b starts with some p, so s contains some x p: the trigrams across the join.
        let (sa, pb) = (a.as_suffix(), b.as_prefix());
        if sa.len() * pb.len() <= MAX_CROSS {
            m = Query::and(m, match_any(&cross(&sa, &pb)));
        }
        let prefix = match &a.exact {
            Some(x) if x.len() * pb.len() <= MAX_SET * MAX_SET => cross(x, &pb),
            Some(x) => x.clone(),
            None => a.prefix.clone(),
        };
        let suffix = match &b.exact {
            Some(y) if sa.len() * y.len() <= MAX_SET * MAX_SET => cross(&sa, y),
            Some(y) => y.clone(),
            None => b.suffix.clone(),
        };
        Info { emptyable: a.emptyable && b.emptyable, exact: None, prefix, suffix, m }.simplify()
    }

    fn alternate(a: Info, b: Info) -> Info {
        if let (Some(x), Some(y)) = (&a.exact, &b.exact) {
            if x.len() + y.len() <= MAX_EXACT {
                return Info::exact(x.union(y).cloned().collect());
            }
        }
        Info {
            emptyable: a.emptyable || b.emptyable,
            exact: None,
            prefix: a.as_prefix().union(&b.as_prefix()).cloned().collect(),
            suffix: a.as_suffix().union(&b.as_suffix()).cloned().collect(),
            m: Query::or_all(vec![a.as_match(), b.as_match()]),
        }
        .simplify()
    }

    /// Two infos both true of every match of one node: keep both constraints.
    fn both(p: Info, s: Info) -> Info {
        Info {
            emptyable: p.emptyable && s.emptyable,
            exact: None,
            prefix: p.as_prefix(),
            suffix: s.as_suffix(),
            m: Query::and(p.as_match(), s.as_match()),
        }
        .simplify()
    }
}

fn analyze(hir: &Hir) -> Info {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Info::exact(single(Vec::new())),
        HirKind::Literal(lit) => Info::exact(single(fold(&lit.0))),
        HirKind::Class(class) => match class_members(class) {
            Some(set) => Info::exact(set),
            None => Info::anything(false),
        },
        HirKind::Capture(c) => analyze(&c.sub),
        HirKind::Concat(hs) => {
            hs.iter().map(analyze).reduce(Info::concat).unwrap_or_else(|| Info::exact(single(Vec::new())))
        }
        HirKind::Alternation(hs) => {
            hs.iter().map(analyze).reduce(Info::alternate).unwrap_or_else(|| Info::exact(Set::new()))
        }
        HirKind::Repetition(r) => repetition(r),
    }
}

fn repetition(r: &Repetition) -> Info {
    let x = analyze(&r.sub);
    match (r.min, r.max) {
        // x{0} matches only the empty string.
        (0, Some(0)) => Info::exact(single(Vec::new())),
        // x? = (|x)
        (0, Some(1)) => Info::alternate(Info::exact(single(Vec::new())), x),
        // x*, x{0,n}: nothing is known.
        (0, _) => Info::anything(true),
        // x{n} for small n: n copies.
        (n, Some(max)) if n == max && n <= MAX_REPEAT_EXPAND => {
            (1..n).fold(x.clone(), |acc, _| Info::concat(acc, x.clone()))
        }
        // x{n,...}, n >= 1: every match is x followed by more, and also more followed by x.
        (_, _) => {
            let rest = Info::anything(true);
            Info::both(Info::concat(x.clone(), rest.clone()), Info::concat(rest, x))
        }
    }
}

/// A small class's members as folded strings; None for a class too big to expand.
fn class_members(class: &Class) -> Option<Set> {
    let mut out = Set::new();
    match class {
        Class::Unicode(c) => {
            let count: u32 = c.ranges().iter().map(|r| r.end() as u32 - r.start() as u32 + 1).sum();
            if count > MAX_CLASS_SCAN {
                return None;
            }
            for r in c.ranges() {
                for cp in r.start() as u32..=r.end() as u32 {
                    if let Some(ch) = char::from_u32(cp) {
                        let mut buf = [0u8; 4];
                        out.insert(fold(ch.encode_utf8(&mut buf).as_bytes()));
                    }
                }
            }
        }
        Class::Bytes(c) => {
            let count: u32 = c.ranges().iter().map(|r| r.end() as u32 - r.start() as u32 + 1).sum();
            if count > MAX_CLASS_SCAN {
                return None;
            }
            for r in c.ranges() {
                for b in r.start()..=r.end() {
                    out.insert(fold(&[b]));
                }
            }
        }
    }
    (out.len() <= MAX_CLASS).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(p: &str) -> String {
        plan_pattern(p, false).unwrap().1.to_string()
    }

    fn qi(p: &str) -> String {
        plan_pattern(p, true).unwrap().1.to_string()
    }

    // Precision rows: soundness alone can't catch a rule that silently gives up (returns ALL); these pin what each
    // rule extracts.

    #[test]
    fn literal_is_all_its_trigrams() {
        assert_eq!(q("abcd"), r#"("abc" AND "bcd")"#);
    }

    #[test]
    fn literal_is_folded() {
        assert_eq!(q("ABcD"), q("abcd"));
    }

    #[test]
    fn short_literal_is_all() {
        assert_eq!(q("ab"), "ALL");
    }

    #[test]
    fn alternation_is_or() {
        assert_eq!(q("abc|def"), r#"("abc" OR "def")"#);
    }

    #[test]
    fn concat_of_exact_sets_is_cross_product() {
        assert_eq!(q("(ab|cd)ef"), r#"(("abe" AND "bef") OR ("cde" AND "def"))"#);
    }

    #[test]
    fn star_between_literals_keeps_both_sides() {
        assert_eq!(q("abc.*def"), r#"("abc" AND "def")"#);
    }

    #[test]
    fn star_alone_gives_nothing() {
        assert_eq!(q("(abc)*"), "ALL");
    }

    #[test]
    fn plus_keeps_its_body() {
        assert_eq!(q("(abc)+"), r#""abc""#);
    }

    #[test]
    fn question_is_optional() {
        assert_eq!(q("abc?d"), r#"("abd" OR ("abc" AND "bcd"))"#);
    }

    #[test]
    fn small_class_expands() {
        assert_eq!(q("a[bc]d"), r#"("abd" OR "acd")"#);
    }

    #[test]
    fn large_class_is_unknown_but_neighbours_count() {
        assert_eq!(q(r"abc\d+xyz"), r#"("abc" AND "xyz")"#);
    }

    #[test]
    fn concat_keeps_an_inner_groups_match() {
        // The group's own trigrams sit in its `m` (not its prefix or suffix): the concatenation must keep them.
        assert_eq!(q(r"a(\d+bcde\d+)"), r#"("bcd" AND "cde")"#);
    }

    #[test]
    fn no_trigrams_is_all() {
        assert_eq!(q(r"\d+"), "ALL");
        assert_eq!(q(r"\w+@\w+"), "ALL");
    }

    #[test]
    fn exact_repeat_expands() {
        assert_eq!(q("(ab){2}"), r#"("aba" AND "bab")"#);
    }

    #[test]
    fn empty_class_matches_nothing() {
        assert_eq!(q(r"[^\x00-\x{10FFFF}]"), "NONE");
    }

    #[test]
    fn anchors_and_boundaries_are_transparent() {
        assert_eq!(q(r"^abc\bdef$"), r#"("abc" AND "bcd" AND "cde" AND "def")"#);
    }

    #[test]
    fn a_long_alternation_moves_into_the_match() {
        // 20 alternatives overflow the exact set; each one's trigrams still constrain.
        let p: Vec<String> = (0..20).map(|i| format!("w{i:02}x")).collect();
        let s = q(&p.join("|"));
        assert!(s.contains(r#""w00""#) && s.contains(r#""19x""#), "{s}");
    }

    // Case folding (F1 in the design notes): (?i) and case-sensitive plans are both sound over folded documents.

    #[test]
    fn ascii_case_insensitive_matches_folded_plan() {
        assert_eq!(qi("PaTh/To"), q("path/to"));
    }

    #[test]
    fn case_insensitive_s_keeps_the_long_s() {
        // (?i)s also matches U+017F (long s), so "ſecret" is a match the plan must not exclude.
        let (_, query) = plan_pattern("Secret", true).unwrap();
        let t = trigrams("ſecret".as_bytes());
        assert!(query.eval(&|x| t.contains(x)), "{query}");
        assert_ne!(query.to_string(), q("secret"));
    }

    // F2: non-ASCII case variants from the parser's own case folding are kept.

    #[test]
    fn unicode_case_variants_are_alternatives() {
        let s = qi("éxyz");
        assert!(s.contains("éx") && s.contains("Éx"), "{s}");
        // The Kelvin sign K (U+212A) folds with k.
        let (_, query) = plan_pattern("kelvin", true).unwrap();
        let doc = "\u{212A}elvin".as_bytes();
        let t = trigrams(doc);
        assert!(query.eval(&|x| t.contains(x)), "{query}");
    }

    // Line mode.

    #[test]
    fn literal_newline_is_refused() {
        assert_eq!(plan_pattern("a\\nb", false).unwrap_err(), PlanError::Multiline);
    }

    #[test]
    fn classes_lose_newline() {
        // \s would include \n; in line mode it can't, so a\sb has only the two-byte gaps.
        let hir = parse_line_mode(r"a\sb", false).unwrap();
        assert!(!format!("{hir:?}").contains("'\\n'"));
    }

    #[test]
    fn syntax_error_is_reported() {
        assert!(matches!(plan_pattern("(", false), Err(PlanError::Syntax(_))));
    }

    #[test]
    fn eval_uses_the_tree() {
        let (_, query) = plan_pattern("abc|xyz", false).unwrap();
        let t = trigrams(b"..XYZ..");
        assert!(query.eval(&|x| t.contains(x)));
        let t = trigrams(b"..ab c..");
        assert!(!query.eval(&|x| t.contains(x)));
    }
}
