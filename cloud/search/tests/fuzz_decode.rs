//! Gate 3: every decoder, fed AUTHENTIC but malformed plaintext (what a writer holding the volume key could produce),
//! must return an error or an answer: never panic, never allocate from a claimed count it hasn't checked, never hang.
//!
//! A `TamperSealer` opens parts with the real key, then mutates the plaintext (bit flips, giant varints, truncation,
//! appended and inserted bytes, duplicated regions, emptiness) before handing it to the decoder, so every read path
//! sees it: the manifest, segment footers, pages, posting blocks, doc and row blocks, and through them search, filename
//! search, check, holds_docs, rows, verify_index and merging. Each case runs under catch_unwind, a time limit and a
//! peak-allocation limit (a counting allocator: the parts are kilobytes, so a large allocation means an unchecked
//! count). `FUZZ_CASES` sets the number of cases (CI's default is small; the gate run is long, on a spot VM).

mod common;

use common::history::*;
use common::{regex, Rng};
use sb_cloud_search::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static IN_TRAP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// With FUZZ_TRAP set: print where any single allocation over 100 MB comes from (debugging a finding).
fn trap(size: usize) {
    if size > 100 << 20 && std::env::var_os("FUZZ_TRAP").is_some() && !IN_TRAP.with(|t| t.replace(true)) {
        eprintln!("TRAP: allocation of {size} bytes at:\n{}", std::backtrace::Backtrace::force_capture());
        IN_TRAP.with(|t| t.set(false));
    }
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        trap(l.size());
        let now = CURRENT.fetch_add(l.size(), Ordering::Relaxed) + l.size();
        PEAK.fetch_max(now, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        CURRENT.fetch_sub(l.size(), Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        trap(n);
        if n > l.size() {
            let now = CURRENT.fetch_add(n - l.size(), Ordering::Relaxed) + (n - l.size());
            PEAK.fetch_max(now, Ordering::Relaxed);
        } else {
            CURRENT.fetch_sub(l.size() - n, Ordering::Relaxed);
        }
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// Opens with the real key, then (sometimes) mutates the authentic plaintext: bytes, or (for a footer) its counts,
/// set huge but consistent. The inner sealer is the plain test sealer or the compressing stand-in.
struct TamperSealer {
    inner: Box<dyn Sealer>,
    seed: u64,
    opened: AtomicU64,
    /// Opens before the first tampering: cases reach every depth (the manifest, a footer, a page, a block...).
    skip: u64,
}

impl Sealer for TamperSealer {
    fn seal(&self, ctx: &SealContext, plain: &[u8]) -> Vec<u8> {
        self.inner.seal(ctx, plain)
    }

    fn open(&self, ctx: &SealContext, sealed: &[u8], max_plain: usize) -> Result<Vec<u8>, SealError> {
        let mut p = self.inner.open(ctx, sealed, max_plain)?;
        let n = self.opened.fetch_add(1, Ordering::Relaxed);
        let mut r = Rng::new(self.seed.wrapping_mul(1_000_003).wrapping_add(n));
        if n < self.skip || r.below(3) != 0 {
            return Ok(p);
        }
        // structured: a footer whose counts lie consistently (byte flips almost never make such a lie)
        if r.below(2) == 0 {
            if let Some(f) = forge_footer_counts(&p, r.next()) {
                return Ok(f);
            }
        }
        for _ in 0..1 + r.below(3) {
            let len = p.len();
            match r.below(8) {
                0 if len > 0 => {
                    let i = r.below(len);
                    p[i] ^= 1 << r.below(8);
                }
                1 if len > 0 => {
                    let i = r.below(len);
                    p[i] = r.next() as u8;
                }
                2 => {
                    // a giant varint: continuation bytes, then a large final byte
                    let i = if len == 0 { 0 } else { r.below(len) };
                    let k = 1 + r.below(10);
                    let end = (i + k).min(len);
                    p.splice(i..end, std::iter::repeat_n(0xffu8, k - 1).chain([0x7f]));
                }
                3 if len > 0 => p.truncate(r.below(len)),
                4 => {
                    for _ in 0..1 + r.below(16) {
                        p.push(r.next() as u8);
                    }
                }
                5 if len > 0 => {
                    let i = r.below(len);
                    let ins: Vec<u8> = (0..1 + r.below(8)).map(|_| r.next() as u8).collect();
                    p.splice(i..i, ins);
                }
                6 if len > 1 => {
                    let a = r.below(len);
                    let b = (a + 1 + r.below(len - a)).min(len);
                    let dup = p[a..b].to_vec();
                    p.splice(a..a, dup);
                }
                _ => p.clear(),
            }
        }
        // (a real sealer never returns more than the cap: past it, the part is refused)
        if p.len() > max_plain {
            return Err(SealError);
        }
        Ok(p)
    }

    fn name_mac(&self, domain: &str, data: &[u8]) -> [u8; 32] {
        self.inner.name_mac(domain, data)
    }
}

const KEY: [u8; 32] = [21; 32];

/// With FUZZ_DEBUG set: how much each step allocated at its peak.
fn step(name: &str) {
    if std::env::var_os("FUZZ_DEBUG").is_some() {
        eprintln!("  {name}: peak {}", PEAK.swap(CURRENT.load(Ordering::Relaxed), Ordering::Relaxed));
    }
}

/// Every read path, under one tampering sealer.
fn exercise(store: &MemStore, t: &TamperSealer, fin: &Files, r: &mut Rng) {
    let pattern = regex(r, 1);
    let Ok((hir, q)) = plan_pattern(&pattern, false) else { return };
    let _ = search_volume(store, t, &q, &Filter::all(), &Snap(fin), &|_| BTreeSet::new());
    step("search_volume");
    let Ok(Some((m, _))) = read_manifest(store, t) else { return };
    let (segs, _) = open_live(store, t, &m);
    let re = regex_automata::meta::Regex::builder().build_from_hir(&hir).unwrap();
    let _ = resolve_names(&segs, &q, &|p| re.is_match(p), &Filter::all(), &Snap(fin), &BTreeSet::new());
    step("resolve_names");
    for s in &segs {
        let _ = s.check();
        step("check");
        let _ = s.not_indexed();
        step("not_indexed");
        let all: Vec<u32> = (0..s.n_rows().min(64)).collect();
        let _ = s.rows(&all);
        step("rows");
        let keys: BTreeSet<DocKey> = fin.values().flat_map(|b| common::chunks(b).into_iter())
            .map(|c| DocKey::Blob(common::id(c))).take(32).collect();
        let _ = s.holds_docs(&keys);
        step("holds_docs");
        let _ = s.estimate(&q);
        step("estimate");
    }
    let sample: Vec<Vec<u8>> = fin.keys().take(4).cloned().collect();
    let _ = verify_index(&segs, &Snap(fin), &sample, &BTreeSet::new());
    step("verify_index");
    let none = BTreeSet::new();
    let snap = Snap(fin);
    let check = MergeCheck { snap: &snap, sample: &sample, changed: &none };
    let _ = merge_step(store, t, Params::default(), [r.next() as u8; 16], &check);
    step("merge_step");
}

/// Seeds that found real allocation bugs in the spot-VM runs (Dec 16): footer lists sized from a claimed count, and
/// posting reads sized from a claimed length. Each stays a regression row.
const FOUND: &[u64] = &[10418904, 12185016, 10222661, 10923756, 11631400, 12660186, 12488463, 12385365, 11061844];

#[test]
fn gate3_regression_seeds() {
    for &seed in FOUND {
        run_cases(seed, 1);
    }
}

#[test]
fn gate3_decoders_survive_authentic_malformed_input() {
    let cases = std::env::var("FUZZ_CASES").ok().and_then(|s| s.parse().ok()).unwrap_or(300u64);
    // (shards of a long run take disjoint seeds)
    let first = std::env::var("FUZZ_SEED_BASE").ok().and_then(|s| s.parse().ok()).unwrap_or(0u64);
    run_cases(first, cases);
}

fn run_cases(first: u64, cases: u64) {
    let (mut slowest, mut biggest) = (Duration::ZERO, 0usize);
    for seed in first..first + cases {
        let mut r = Rng::new(seed + 123_456);
        // half the cases through the compressing stand-in (production compresses before it encrypts)
        let compress = r.below(2) == 0;
        let make = |k| -> Box<dyn Sealer> {
            if compress { Box::new(CompressingSealer::new(k)) } else { Box::new(TestSealer::new(k)) }
        };
        let honest = make(KEY);
        // a small volume, written honestly
        let store = MemStore::new();
        let hir = plan_pattern("ab|cd", false).unwrap().0;
        let mut indexed = std::collections::HashSet::new();
        let mut prev = Files::new();
        let params = if r.below(2) == 0 { Params::default() }
                     else { Params { docs_per_block: 3, posting_block: 16, dict_page: 24 } };
        for k in 0..2 + r.below(3) {
            let next = mutate(&mut r, &prev, &hir);
            let e = push_with(&prev, &next, &mut indexed, params, honest.as_ref(), &store, k as u8 + 1);
            let base = if k == 0 { vec![] } else { format!("s{k}").into_bytes() };
            append_segment(&store, honest.as_ref(), &base, Some(e), format!("s{}", k + 1).as_bytes(), &BTreeSet::new(),
                           &BTreeSet::new()).unwrap();
            prev = next;
        }
        let t = TamperSealer { inner: make(KEY), seed, opened: AtomicU64::new(0), skip: r.below(12) as u64 };
        let base = CURRENT.load(Ordering::Relaxed);
        PEAK.store(base, Ordering::Relaxed);
        let start = Instant::now();
        let outcome = catch_unwind(AssertUnwindSafe(|| exercise(&store, &t, &prev, &mut r)));
        let took = start.elapsed();
        let grew = PEAK.load(Ordering::Relaxed).saturating_sub(base);
        assert!(outcome.is_ok(), "seed {seed}: a decoder PANICKED on authentic malformed input");
        assert!(took < Duration::from_secs(2), "seed {seed}: took {took:?} (an unbounded loop?)");
        assert!(grew < 64 << 20, "seed {seed}: allocated {grew} bytes beyond the start (an unchecked count?)");
        slowest = slowest.max(took);
        biggest = biggest.max(grew);
    }
    eprintln!("gate3: {cases} cases from seed {first}; slowest {slowest:?}; largest allocation growth {biggest} bytes");
}
