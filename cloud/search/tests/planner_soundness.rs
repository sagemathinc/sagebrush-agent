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
mod common;

use common::{document, regex, Rng};
use sb_cloud_search::{parse_line_mode, plan, trigrams};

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
