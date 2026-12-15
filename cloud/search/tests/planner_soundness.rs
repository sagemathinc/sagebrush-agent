//! P2: the planner's soundness on random regexes and documents.
//!
//! For each case: a random regex (literals with ASCII and non-ASCII letters, the Kelvin sign, classes, `.`, `\d`,
//! `\w`, `\s`, groups, alternations, every repetition form, anchors, word boundaries, sometimes `(?i)`), and a
//! document built from random filler plus strings sampled from the regex itself, so matches are common. The oracle
//! is rg's regex engine (regex-automata) compiled from the very HIR the planner read. Whenever the oracle finds a
//! match, the plan must be true on the document's folded trigrams. A plan that is false there would let the index
//! skip a matching chunk: a silently missed result.
//!
//! Deterministic (a fixed seed per case), so CI and a mutant run see the same cases.

use regex_automata::meta::Regex;
use regex_syntax::hir::{Class, Hir, HirKind};
use sb_cloud_search::{parse_line_mode, plan, trigrams};

/// xorshift64*: enough randomness for test generation, no dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

const LETTERS: &[&str] = &["a", "b", "c", "x", "A", "B", "K", "k", "s", "S", "é", "É", "ß", "\u{212A}", "0", "7", "-", "_",
                           " ", ".", "\""];

fn atom(r: &mut Rng, depth: u32) -> String {
    let choice = if depth == 0 { r.below(6) } else { r.below(10) };
    match choice {
        0..=2 => {
            let s = *r.pick(LETTERS);
            if s == "." { r"\.".to_string() } else { s.to_string() }
        }
        3 => r.pick(&[".", r"\d", r"\w", r"\s", r"\S", "[abc]", "[^a]", "[a-c]", "[xX]", "[éß]", "[0-9a-f]"]).to_string(),
        4 => r.pick(&["^", "$", r"\b", r"\B", ""]).to_string(),
        5 => {
            // a short literal word, the common case in real searches
            let n = 2 + r.below(5);
            (0..n).map(|_| *r.pick(&LETTERS[..14])).collect()
        }
        6 | 7 => format!("({})", regex(r, depth - 1)),
        8 => format!("(?:{}|{})", regex(r, depth - 1), regex(r, depth - 1)),
        _ => format!("(?i:{})", regex(r, depth - 1)),
    }
}

fn regex(r: &mut Rng, depth: u32) -> String {
    let n = 1 + r.below(4);
    let mut out = String::new();
    for _ in 0..n {
        let a = atom(r, depth);
        if a.is_empty() || a == "^" || a == "$" || a.starts_with('\\') && a.len() == 2 && a.ends_with('b')
            || a == r"\B" {
            out.push_str(&a);
            continue;
        }
        let rep = r.pick(&["", "", "", "*", "+", "?", "{2}", "{1,3}", "{0,2}", "{3}", "{2,}", "{0}"]);
        if rep.is_empty() {
            out.push_str(&a);
        } else {
            out.push_str(&format!("(?:{a}){rep}"));
        }
    }
    if r.below(5) == 0 {
        out.push('|');
        out.push_str(&regex(r, depth.saturating_sub(1)));
    }
    out
}

/// A random string in the HIR's language (looks are ignored, so it may not match; the oracle decides).
fn sample(h: &Hir, r: &mut Rng, out: &mut Vec<u8>) {
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => {}
        HirKind::Literal(l) => out.extend_from_slice(&l.0),
        HirKind::Class(Class::Unicode(c)) => {
            if c.ranges().is_empty() {
                return;
            }
            let rg = r.pick(c.ranges());
            let span = rg.end() as u32 - rg.start() as u32 + 1;
            let cp = rg.start() as u32 + (r.next() % span as u64) as u32;
            if let Some(ch) = char::from_u32(cp) {
                let mut buf = [0; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
        HirKind::Class(Class::Bytes(c)) => {
            if c.ranges().is_empty() {
                return;
            }
            let rg = r.pick(c.ranges());
            let span = rg.end() as u32 - rg.start() as u32 + 1;
            out.push(rg.start() + (r.next() % span as u64) as u8);
        }
        HirKind::Repetition(rep) => {
            let max = rep.max.unwrap_or(rep.min + 3).min(rep.min + 3);
            let n = rep.min + (r.next() % (max - rep.min + 1) as u64) as u32;
            for _ in 0..n {
                sample(&rep.sub, r, out);
            }
        }
        HirKind::Capture(c) => sample(&c.sub, r, out),
        HirKind::Concat(hs) => hs.iter().for_each(|x| sample(x, r, out)),
        HirKind::Alternation(hs) => sample(r.pick(hs), r, out),
    }
}

fn document(h: &Hir, r: &mut Rng) -> Vec<u8> {
    let mut d = Vec::new();
    for _ in 0..1 + r.below(4) {
        match r.below(4) {
            0 => sample(h, r, &mut d),
            1 => d.push(b'\n'),
            _ => {
                for _ in 0..r.below(6) {
                    d.extend_from_slice(r.pick(LETTERS).as_bytes());
                }
            }
        }
    }
    d
}

#[test]
fn p2_plan_is_true_on_every_matching_document() {
    let cases = std::env::var("P2_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(20_000u64);
    let (mut matched, mut planned_narrow, mut refused) = (0u64, 0u64, 0u64);
    for seed in 0..cases {
        let mut r = Rng::new(seed + 1);
        let pattern = regex(&mut r, 2);
        let ci = r.below(4) == 0;
        let hir = match parse_line_mode(&pattern, ci) {
            Ok(h) => h,
            Err(_) => {
                refused += 1;
                continue;
            }
        };
        let query = plan(&hir);
        if query != sb_cloud_search::Query::All {
            planned_narrow += 1;
        }
        let re = Regex::builder().build_from_hir(&hir).expect("oracle builds from the planner's HIR");
        for _ in 0..8 {
            let doc = document(&hir, &mut r);
            if re.is_match(&doc[..]) {
                matched += 1;
                let t = trigrams(&doc);
                assert!(
                    query.eval(&|x| t.contains(x)),
                    "UNSOUND (seed {seed}): pattern {pattern:?} case_insensitive={ci}\n  plan: {query}\n  document: {:?}",
                    String::from_utf8_lossy(&doc)
                );
            }
        }
    }
    eprintln!("p2: {cases} regexes, {refused} refused, {planned_narrow} with a narrowing plan, {matched} matching documents checked");
    // The test means something only if many plans narrow and many documents match.
    assert!(matched > cases * 2, "too few matching documents: {matched}");
    assert!(planned_narrow > cases / 4, "too few narrowing plans: {planned_narrow}");
}
