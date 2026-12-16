//! Derived text: what a whole file says once decoded. The first (and so far only) extractor is `.ipynb`.
//!
//! Extractors read untrusted bytes, so each is bounded and never silent:
//! - an input over [`MAX_NOTEBOOK_INPUT`], or an output over [`MAX_NOTEBOOK_OUTPUT`], is `DerivedCapped`;
//! - malformed input, including nesting deeper than the JSON parser's recursion limit, is `DerivedFailed`;
//! - either way the file's raw chunks are still indexed and searched, and coverage reports the derived doc's class.
//!
//! - more than [`MAX_CELLS`] cells is `DerivedCapped`.
//!
//! Pure Rust (serde_json), so it builds for wasm. Decoding streams: source strings go straight into the output, and
//! outputs and every other field are skipped without being built, so nothing grows with how many cells or strings the
//! file declares. Peak allocation is at most a small multiple of the input (itself capped): what is kept (the output
//! and the cell table), plus serde_json's scratch buffer, which holds one escaped string whole before the per-string
//! output check, or one byte per open bracket while skipping a nested value. `tests/extract_memory.rs` pins it at 3x.

use crate::docs::DocClass;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::fmt;

/// Notebooks larger than this aren't decoded (their raw text is still searched).
pub const MAX_NOTEBOOK_INPUT: usize = 64 << 20;
/// Decoded cell sources larger than this aren't kept.
pub const MAX_NOTEBOOK_OUTPUT: usize = 16 << 20;
/// The extractor's version: part of the derived doc's key, so a change re-indexes.
pub const NOTEBOOK_VERSION: u16 = 1;

/// A notebook's cell sources, joined with `\n`, and where each cell starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extracted {
    pub text: Vec<u8>,
    /// For each cell, in order: its index in the notebook and the byte offset where its source starts in `text`.
    pub cells: Vec<(usize, usize)>,
}

impl Extracted {
    /// Cell `i`'s source (by position in `cells`).
    pub fn cell_text(&self, i: usize) -> &[u8] {
        let start = self.cells[i].1;
        // each cell but the last is followed by the joining "\n"
        let end = self.cells.get(i + 1).map_or(self.text.len(), |c| c.1 - 1);
        &self.text[start..end]
    }
}

/// Notebooks with more cells than this aren't decoded (their raw text is still searched): the cell table is the one
/// thing the extractor keeps per cell, so this bounds it (16 bytes a cell).
pub const MAX_CELLS: usize = 100_000;

/// The decoder's state: what it has kept so far, and whether it stopped at a cap (rather than at malformed input).
struct State {
    out: Extracted,
    capped: bool,
}

impl State {
    fn cap<E: de::Error>(&mut self) -> E {
        self.capped = true;
        E::custom("over a notebook cap")
    }

    /// Appends decoded text, refusing it if the output would pass its cap.
    fn push<E: de::Error>(&mut self, s: &[u8]) -> Result<(), E> {
        if s.len() > MAX_NOTEBOOK_OUTPUT - self.out.text.len() {
            return Err(self.cap());
        }
        self.out.text.extend_from_slice(s);
        Ok(())
    }
}

/// A map key, compared in place to one name (never built as a `String`).
struct KeyIs(&'static str);

impl<'de> DeserializeSeed<'de> for KeyIs {
    type Value = bool;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_identifier(self)
    }
}

impl<'de> Visitor<'de> for KeyIs {
    type Value = bool;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a key")
    }
    fn visit_str<E: de::Error>(self, k: &str) -> Result<bool, E> {
        Ok(k == self.0)
    }
}

/// Walks a map, handing the value of key `name` (at most once) to `value`, and skipping every other value unbuilt.
fn walk_map<'de, A: MapAccess<'de>>(mut m: A, name: &'static str,
                                    mut value: impl FnMut(&mut A) -> Result<(), A::Error>) -> Result<(), A::Error> {
    let mut seen = false;
    while let Some(is) = m.next_key_seed(KeyIs(name))? {
        if !is {
            m.next_value::<IgnoredAny>()?;
        } else if std::mem::replace(&mut seen, true) {
            return Err(de::Error::duplicate_field(name));
        } else {
            value(&mut m)?;
        }
    }
    Ok(())
}

/// The top level: a map whose `cells` is decoded; everything else (metadata, ...) is skipped.
struct NotebookSeed<'s>(&'s mut State);

impl<'de> DeserializeSeed<'de> for NotebookSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for NotebookSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a notebook")
    }
    fn visit_map<A: MapAccess<'de>>(self, m: A) -> Result<(), A::Error> {
        let st = self.0;
        walk_map(m, "cells", |m| m.next_value_seed(CellsSeed(&mut *st)))
    }
}

/// `cells`: a list, each cell decoded as it is read (no list of cells is built).
struct CellsSeed<'s>(&'s mut State);

impl<'de> DeserializeSeed<'de> for CellsSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for CellsSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a list of cells")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
        let st = self.0;
        let mut i = 0;
        while s.next_element_seed(CellSeed(&mut *st, i))?.is_some() {
            i += 1;
        }
        Ok(())
    }
}

/// One cell (the `i`th): a map whose `source` is decoded; outputs and everything else are skipped.
struct CellSeed<'s>(&'s mut State, usize);

impl<'de> DeserializeSeed<'de> for CellSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        let (st, i) = (self.0, self.1);
        if i >= MAX_CELLS {
            return Err(st.cap());
        }
        if i > 0 {
            st.push(b"\n")?;
        }
        st.out.cells.push((i, st.out.text.len()));
        d.deserialize_map(CellSeed(st, i))
    }
}

impl<'de> Visitor<'de> for CellSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a cell")
    }
    fn visit_map<A: MapAccess<'de>>(self, m: A) -> Result<(), A::Error> {
        let st = self.0;
        walk_map(m, "source", |m| m.next_value_seed(SourceSeed(&mut *st)))
    }
}

/// `source`: null, a string, or a list of strings, each appended to the output as it is read.
struct SourceSeed<'s>(&'s mut State);

impl<'de> DeserializeSeed<'de> for SourceSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for SourceSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a cell source")
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: de::Error>(self, s: &str) -> Result<(), E> {
        self.0.push(s.as_bytes())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
        let st = self.0;
        while s.next_element_seed(LineSeed(&mut *st))?.is_some() {}
        Ok(())
    }
}

/// One line of a list source: a string, appended as it is read.
struct LineSeed<'s>(&'s mut State);

impl<'de> DeserializeSeed<'de> for LineSeed<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for LineSeed<'_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a source line")
    }
    fn visit_str<E: de::Error>(self, s: &str) -> Result<(), E> {
        self.0.push(s.as_bytes())
    }
}

/// Decodes an `.ipynb`'s cell sources (code, markdown and raw cells; never outputs).
///
/// It streams: each source string goes straight into the output, checked against [`MAX_NOTEBOOK_OUTPUT`] as it goes,
/// and the cell table stops at [`MAX_CELLS`]. Peak allocation is at most a small multiple of `raw.len()` (see the
/// module docs).
pub fn extract_notebook(raw: &[u8]) -> Result<Extracted, DocClass> {
    if raw.len() > MAX_NOTEBOOK_INPUT {
        return Err(DocClass::DerivedCapped);
    }
    let mut st = State { out: Extracted { text: Vec::new(), cells: Vec::new() }, capped: false };
    let mut d = serde_json::Deserializer::from_slice(raw);
    match NotebookSeed(&mut st).deserialize(&mut d).and_then(|()| d.end()) {
        Ok(()) => Ok(st.out),
        Err(_) if st.capped => Err(DocClass::DerivedCapped),
        Err(_) => Err(DocClass::DerivedFailed),
    }
}

/// Whether a path is a notebook (by extension, as Jupyter does).
pub fn is_notebook(path: &[u8]) -> bool {
    path.len() >= 6 && path[path.len() - 6..].eq_ignore_ascii_case(b".ipynb")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_decoded_outputs_skipped() {
        let raw = r##"{"cells":[
            {"cell_type":"code","source":["x = \"key\"\n","print(x)"],"outputs":[{"text":"OUTPUT-ONLY"}]},
            {"cell_type":"markdown","source":"# Title é"},
            {"cell_type":"code"}
        ],"metadata":{"kernelspec":{}}}"##;
        let e = extract_notebook(raw.as_bytes()).unwrap();
        assert_eq!(e.text, "x = \"key\"\nprint(x)\n# Title é\n".as_bytes());
        assert_eq!(e.cells, vec![(0, 0), (1, 19), (2, 30)]);
        assert_eq!(e.cell_text(1), "# Title é".as_bytes());
        assert_eq!(e.cell_text(2), b"");
        assert!(!String::from_utf8_lossy(&e.text).contains("OUTPUT-ONLY"));
    }

    #[test]
    fn malformed_deep_and_large_inputs_are_classed() {
        assert_eq!(extract_notebook(b"{not json"), Err(DocClass::DerivedFailed));
        assert_eq!(extract_notebook(br#"{"cells":[{"source":42}]}"#), Err(DocClass::DerivedFailed));
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(extract_notebook(format!(r#"{{"cells":{deep}}}"#).as_bytes()), Err(DocClass::DerivedFailed),
                   "deep nesting fails cleanly (no stack overflow)");
        let big = vec![b' '; MAX_NOTEBOOK_INPUT + 1];
        assert_eq!(extract_notebook(&big), Err(DocClass::DerivedCapped));
        let src = "a".repeat(1 << 20);
        let many: Vec<String> = (0..17).map(|_| format!(r#"{{"source":"{src}"}}"#)).collect();
        let raw = format!(r#"{{"cells":[{}]}}"#, many.join(","));
        assert_eq!(extract_notebook(raw.as_bytes()), Err(DocClass::DerivedCapped), "output over 16 MiB");
        assert_eq!(extract_notebook(b"{}").unwrap().text, b"", "no cells");
        assert_eq!(extract_notebook(br#"{"cells":[{"source":null}]}"#).unwrap().cells, vec![(0, 0)], "null source");
        for bad in [&br#"{"cells":[{"source":["a",1]}]}"#[..], br#"{"cells":[{"source":[null]}]}"#,
                    br#"{"cells":[],"cells":[]}"#, br#"{"cells":[{"source":"a","source":"b"}]}"#, br#"{"cells":[1]}"#,
                    br#"{"cells":{}}"#, br#"[]"#, br#"{} {}"#, br#"{"cells":[]} x"#] {
            assert_eq!(extract_notebook(bad), Err(DocClass::DerivedFailed), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn caps_are_exact() {
        let cells = |n: usize| format!(r#"{{"cells":[{}]}}"#, vec!["{}"; n].join(","));
        assert_eq!(extract_notebook(cells(MAX_CELLS).as_bytes()).unwrap().cells.len(), MAX_CELLS);
        assert_eq!(extract_notebook(cells(MAX_CELLS + 1).as_bytes()), Err(DocClass::DerivedCapped));
        // the output cap counts the joining "\n"s too, and is checked within a cell's list of lines
        let at = |n: usize| format!(r#"{{"cells":[{{"source":["{}","{}"]}},{{}}]}}"#, "a".repeat(n), "b".repeat(1 << 20));
        let fits = MAX_NOTEBOOK_OUTPUT - (1 << 20) - 1;
        assert_eq!(extract_notebook(at(fits).as_bytes()).unwrap().text.len(), MAX_NOTEBOOK_OUTPUT);
        assert_eq!(extract_notebook(at(fits + 1).as_bytes()), Err(DocClass::DerivedCapped));
        // a cap reached after malformed input never happens: malformed input stops first
        assert_eq!(extract_notebook(format!(r#"{{"cells":[1,{}]}}"#, "{},".repeat(MAX_CELLS)).as_bytes()),
                   Err(DocClass::DerivedFailed));
    }

    #[test]
    fn notebook_paths() {
        assert!(is_notebook(b"a/b.ipynb") && is_notebook(b"X.IPYNB"));
        assert!(!is_notebook(b"ipynb") && !is_notebook(b"a.ipynb.bak"));
    }
}
