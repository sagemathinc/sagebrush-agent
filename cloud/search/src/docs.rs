//! What the index covers: documents keyed by content, never by path.
//!
//! - A **blob** doc is one data chunk (a content-defined chunk of a file), keyed by its blob id.
//! - A **seam** doc covers the line that crosses the boundary between two adjacent chunks A and B of a file, keyed by
//!   the pair (A, B): from just after the last `\n` in A to just before the first `\n` in B. In line mode a match never
//!   contains `\n`, so a match that crosses the boundary lies inside that line, hence inside the seam.
//! - A **derived** doc holds text an extractor produced from a whole file (a notebook's decoded cell sources first;
//!   later gzip, JSON strings, UTF-16, PDF text), keyed by (the file's content id, the extractor, its version).
//!   Extractors read untrusted bytes, so each is capped (output size, expansion ratio, time, memory); a failure or a
//!   cap hit is recorded as a class, and reported.
//!
//! A doc that can't be indexed is still recorded, with a class saying why, so a search reports it as not covered.

/// A blob id (SHA-256 of the blob's plaintext), or a file's content id.
pub type BlobId = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DocKey {
    Blob(BlobId),
    Seam(BlobId, BlobId),
    Derived(BlobId, Extractor, u16),
}

/// The extractors a derived doc can come from. A new one needs its own SEC review.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Extractor {
    /// `.ipynb`: the cell sources, decoded from JSON and joined with `\n`.
    Notebook,
}

impl Extractor {
    pub(crate) fn code(self) -> u16 {
        match self {
            Extractor::Notebook => 1,
        }
    }

    pub(crate) fn from_code(c: u16) -> Option<Extractor> {
        match c {
            1 => Some(Extractor::Notebook),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DocClass {
    /// Indexed: its trigrams are in the segment.
    Text,
    /// A NUL byte: not indexed (`--scan-binaries`).
    Binary,
    /// A seam whose line is longer than [`SEAM_CAP`], or has no line start in A: not indexed (`--scan-unindexed`).
    LongLine,
    /// A derived doc whose extractor failed (malformed input): not indexed; the raw chunks still are.
    DerivedFailed,
    /// A derived doc whose extractor hit a cap (output size, expansion, time, memory): not indexed.
    DerivedCapped,
}

impl DocClass {
    pub(crate) fn code(self) -> u8 {
        match self {
            DocClass::Text => 0,
            DocClass::Binary => 1,
            DocClass::LongLine => 2,
            DocClass::DerivedFailed => 3,
            DocClass::DerivedCapped => 4,
        }
    }

    pub(crate) fn from_code(c: u8) -> Option<DocClass> {
        Some(match c {
            0 => DocClass::Text,
            1 => DocClass::Binary,
            2 => DocClass::LongLine,
            3 => DocClass::DerivedFailed,
            4 => DocClass::DerivedCapped,
            _ => return None,
        })
    }
}

/// The longest seam indexed. A longer line crossing a chunk boundary is reported, not indexed.
pub const SEAM_CAP: usize = 64 * 1024;

/// A chunk is binary if it holds a NUL byte anywhere.
pub fn is_binary(bytes: &[u8]) -> bool {
    bytes.contains(&0)
}

/// The seam between adjacent chunks `a` and `b`: the bytes to index and their class.
///
/// Why this is enough (with coverage): a line-mode match crossing the A|B boundary lies in the line around it.
/// - If A has a `\n`, the line starts after A's last one. If A has none, the line also crosses the previous boundary
///   (or A is a file's first chunk, which then has a successor, so it is at least the chunker's minimum size, far
///   above the cap): LongLine.
/// - The line ends at B's first `\n`, or B's end. If B has none and isn't the last chunk, a match may continue into
///   the next chunk; it then also crosses B's own boundary, where B has no `\n`, so that seam is LongLine and the
///   match is reported there.
pub fn seam(a: &[u8], b: &[u8]) -> (DocClass, Vec<u8>) {
    let Some(nl) = a.iter().rposition(|&c| c == b'\n') else {
        return (DocClass::LongLine, Vec::new());
    };
    let head = &a[nl + 1..];
    let end = b.iter().position(|&c| c == b'\n').unwrap_or(b.len());
    if head.len() + end > SEAM_CAP {
        return (DocClass::LongLine, Vec::new());
    }
    let mut out = Vec::with_capacity(head.len() + end);
    out.extend_from_slice(head);
    out.extend_from_slice(&b[..end]);
    if is_binary(&out) {
        return (DocClass::Binary, Vec::new());
    }
    (DocClass::Text, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seam_is_the_crossing_line() {
        assert_eq!(seam(b"one\ntwo th", b"ree\nfour"), (DocClass::Text, b"two three".to_vec()));
    }

    #[test]
    fn seam_starts_after_the_last_newline() {
        assert_eq!(seam(b"a\nb\nc d", b"e\nf"), (DocClass::Text, b"c de".to_vec()));
    }

    #[test]
    fn seam_to_the_end_of_a_last_chunk() {
        assert_eq!(seam(b"x\nab", b"cd"), (DocClass::Text, b"abcd".to_vec()));
    }

    #[test]
    fn seam_without_a_line_start_is_long() {
        assert_eq!(seam(b"no newline here", b"x\n").0, DocClass::LongLine);
    }

    #[test]
    fn seam_over_the_cap_is_long() {
        let a = [b"\n".as_slice(), &vec![b'a'; SEAM_CAP]].concat();
        assert_eq!(seam(&a, b"b\n").0, DocClass::LongLine);
        let a = [b"\n".as_slice(), &vec![b'a'; SEAM_CAP - 1]].concat();
        assert_eq!(seam(&a, b"b\n").0, DocClass::Text);
    }

    #[test]
    fn seam_with_a_nul_is_binary() {
        assert_eq!(seam(b"\na\0", b"b\n").0, DocClass::Binary);
    }
}
