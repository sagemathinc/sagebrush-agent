//! Derived text: what a whole file says once decoded. The first (and so far only) extractor is `.ipynb`.
//!
//! Extractors read untrusted bytes, so each is bounded and never silent:
//! - an input over [`MAX_NOTEBOOK_INPUT`], or an output over [`MAX_NOTEBOOK_OUTPUT`], is `DerivedCapped`;
//! - malformed input, including nesting deeper than the JSON parser's recursion limit, is `DerivedFailed`;
//! - either way the file's raw chunks are still indexed and searched, and coverage reports the derived doc's class.
//!
//! Pure Rust (serde_json), so it builds for wasm. Parsing is typed: outputs and every other field are skipped without
//! being built in memory.

use crate::docs::DocClass;
use serde::Deserialize;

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

#[derive(Deserialize)]
struct Notebook {
    #[serde(default)]
    cells: Vec<Cell>,
}

#[derive(Deserialize)]
struct Cell {
    #[serde(default)]
    source: Source,
}

#[derive(Deserialize, Default)]
#[serde(untagged)]
enum Source {
    #[default]
    None,
    One(String),
    Lines(Vec<String>),
}

/// Decodes an `.ipynb`'s cell sources (code, markdown and raw cells; never outputs).
pub fn extract_notebook(raw: &[u8]) -> Result<Extracted, DocClass> {
    if raw.len() > MAX_NOTEBOOK_INPUT {
        return Err(DocClass::DerivedCapped);
    }
    let nb: Notebook = serde_json::from_slice(raw).map_err(|_| DocClass::DerivedFailed)?;
    let mut out = Extracted { text: Vec::new(), cells: Vec::with_capacity(nb.cells.len()) };
    for (i, c) in nb.cells.into_iter().enumerate() {
        if i > 0 {
            out.text.push(b'\n');
        }
        out.cells.push((i, out.text.len()));
        match c.source {
            Source::None => {}
            Source::One(s) => out.text.extend_from_slice(s.as_bytes()),
            Source::Lines(v) => v.iter().for_each(|s| out.text.extend_from_slice(s.as_bytes())),
        }
        if out.text.len() > MAX_NOTEBOOK_OUTPUT {
            return Err(DocClass::DerivedCapped);
        }
    }
    Ok(out)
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
    }

    #[test]
    fn notebook_paths() {
        assert!(is_notebook(b"a/b.ipynb") && is_notebook(b"X.IPYNB"));
        assert!(!is_notebook(b"ipynb") && !is_notebook(b"a.ipynb.bak"));
    }
}
