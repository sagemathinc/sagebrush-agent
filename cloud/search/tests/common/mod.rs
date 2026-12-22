//! Shared test generators: a seeded RNG, random regexes, strings sampled from a regex's HIR, and documents.
#![allow(dead_code)]

pub mod history;

use regex_syntax::hir::{Class, Hir, HirKind};

/// xorshift64*: enough randomness for test generation, no dependency.
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
}

pub const LETTERS: &[&str] = &["a", "b", "c", "x", "A", "B", "K", "k", "s", "S", "é", "É", "ß", "\u{212A}", "0", "7", "-", "_",
                           " ", ".", "\""];

pub fn atom(r: &mut Rng, depth: u32) -> String {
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

pub fn regex(r: &mut Rng, depth: u32) -> String {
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
pub fn sample(h: &Hir, r: &mut Rng, out: &mut Vec<u8>) {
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

pub fn document(h: &Hir, r: &mut Rng) -> Vec<u8> {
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


pub fn id(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

/// A content-defined test chunker with tiny chunks (4 to 24 bytes), so boundaries fall everywhere, inside words and
/// lines, and identical content dedups.
pub fn chunks(data: &[u8]) -> Vec<&[u8]> {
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
