//! Gate 3, the notebook extractor (from the review of #1042): its peak allocation is at most a small multiple of the
//! input, and never grows with how many cells or strings a hostile notebook declares. A counting allocator measures the
//! peak growth while `extract_notebook` runs.
//!
//! - millions of empty cells: refused at the cell-count cap (DerivedCapped), without building millions of cells;
//! - one cell of millions of empty strings: decoded straight into the output (nothing to keep), without a `Vec<String>`;
//! - one escaped string as large as the input: serde_json decodes it whole into its scratch buffer before the
//!   per-string output check (up to 2x the input with the buffer's growth);
//! - deeply nested skipped metadata: serde_json's skipping keeps one scratch byte per open bracket (no recursion limit
//!   applies to skipped values).
//!
//! The last two are bounded by the input (itself capped at `MAX_NOTEBOOK_INPUT`): at most `INPUT_MULTIPLE` times it.

use sb_cloud_search::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let now = CURRENT.fetch_add(l.size(), Ordering::Relaxed) + l.size();
        PEAK.fetch_max(now, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        CURRENT.fetch_sub(l.size(), Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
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

/// The peak allocation growth while `f` runs. The counters are global, so the rows run in sequence from one `#[test]`.
fn peak_growth<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = CURRENT.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let out = f();
    (out, PEAK.load(Ordering::Relaxed).saturating_sub(base))
}

/// What the extractor may keep for these inputs (no text): a cell table at the cell-count cap, 16 bytes a cell, up to
/// 2x for the table's growth, plus slack. The old typed parse peaked at 186 MB and 268 MB on these.
const BOUND: usize = 4 * 16 * MAX_CELLS;

/// Peak allocation relative to the input, for shapes whose scratch grows with it.
const INPUT_MULTIPLE: usize = 3;

#[test]
fn peak_allocation_rows() {
    millions_of_empty_cells_are_capped_without_building_them();
    one_cell_of_millions_of_empty_strings_keeps_nothing();
    one_escaped_string_as_large_as_the_input();
    deeply_nested_skipped_metadata();
}

fn within_input_multiple(what: &str, raw: &[u8], expect: Result<usize, DocClass>) {
    let (r, grew) = peak_growth(|| extract_notebook(raw));
    eprintln!("{what}: input {} bytes, {:?}, peak growth {grew} bytes ({:.2}x the input)", raw.len(),
              r.as_ref().map(|e| e.text.len()), grew as f64 / raw.len() as f64);
    assert_eq!(r.map(|e| e.text.len()), expect, "{what}");
    assert!(grew <= INPUT_MULTIPLE * raw.len(), "{what}: allocated {grew} bytes for a {}-byte input", raw.len());
}

fn one_escaped_string_as_large_as_the_input() {
    // one escape up front makes serde_json copy the whole string into its scratch buffer; past the output cap
    let n = 60 << 20;
    let mut raw = Vec::with_capacity(n + 64);
    raw.extend_from_slice(br#"{"cells":[{"source":"\n"#);
    raw.resize(raw.len() + n, b'a');
    raw.extend_from_slice(br#""}]}"#);
    assert!(raw.len() <= MAX_NOTEBOOK_INPUT);
    within_input_multiple("one 60 MiB escaped string", &raw, Err(DocClass::DerivedCapped));
    // and under the output cap, decoded and kept
    let n = 15 << 20;
    let mut raw = Vec::with_capacity(n + 64);
    raw.extend_from_slice(br#"{"cells":[{"source":"\n"#);
    raw.resize(raw.len() + n, b'a');
    raw.extend_from_slice(br#""}]}"#);
    within_input_multiple("one 15 MiB escaped string", &raw, Ok(n + 1));
}

fn deeply_nested_skipped_metadata() {
    let n = 30 << 20;
    let mut raw = Vec::with_capacity(2 * n + 64);
    raw.extend_from_slice(br#"{"metadata":"#);
    raw.resize(raw.len() + n, b'[');
    raw.resize(raw.len() + n, b']');
    raw.extend_from_slice(br#","cells":[{"source":"x"}]}"#);
    assert!(raw.len() <= MAX_NOTEBOOK_INPUT);
    within_input_multiple("metadata nested 30M deep", &raw, Ok(1));
}

fn millions_of_empty_cells_are_capped_without_building_them() {
    let n = 3_000_000;
    let mut raw = String::with_capacity(n * 3 + 16);
    raw.push_str(r#"{"cells":["#);
    for i in 0..n {
        if i > 0 {
            raw.push(',');
        }
        raw.push_str("{}");
    }
    raw.push_str("]}");
    let (r, grew) = peak_growth(|| extract_notebook(raw.as_bytes()));
    eprintln!("3M empty cells: {:?}, peak growth {grew} bytes", r.as_ref().map(|e| e.cells.len()));
    assert_eq!(r.err(), Some(DocClass::DerivedCapped), "past the cell-count cap");
    assert!(grew < BOUND, "allocated {grew} bytes for empty cells");
}

fn one_cell_of_millions_of_empty_strings_keeps_nothing() {
    let n = 3_000_000;
    let mut raw = String::with_capacity(n * 3 + 32);
    raw.push_str(r#"{"cells":[{"source":["#);
    for i in 0..n {
        if i > 0 {
            raw.push(',');
        }
        raw.push_str(r#""""#);
    }
    raw.push_str("]}]}");
    let (r, grew) = peak_growth(|| extract_notebook(raw.as_bytes()));
    eprintln!("3M empty strings: {:?}, peak growth {grew} bytes", r.as_ref().map(|e| e.text.len()));
    let e = r.expect("an empty source is fine");
    assert_eq!((e.text.len(), e.cells.len()), (0, 1));
    assert!(grew < BOUND, "allocated {grew} bytes for empty strings");
}
