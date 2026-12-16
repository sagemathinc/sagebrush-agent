//! From candidates to paths: which files of a snapshot a search must verify, scan or report.
//!
//! A candidate doc is content (a blob, a seam, a derived doc), not a path. Each segment's blob dictionary leads from a
//! blob id (or a content id) to the rows of the files its push added or changed holding it, and every row's path is
//! then CONFIRMED in the target snapshot: the file must exist there and still hold that doc. So:
//! - a copy or a rename, which adds no blob, is still found: its push wrote a row, and every segment's blob
//!   dictionary is consulted for every candidate, not just the segment that indexed the doc;
//! - a deleted, renamed-away or rewritten path is never reported: confirmation fails;
//! - files changed since the index's snapshot (`changed`: the tree diff from `covers_snapshot`, plus the page's
//!   `localChanges()`) are not trusted to the index at all: their index hits are dropped and they are scanned in full.
//!
//! Directories have no rows: a search finds a directory's name only through its files' paths, and never finds an
//! empty directory.

use crate::docs::{BlobId, DocClass, DocKey};
use crate::format::RowOp;
use crate::plan::Query;
use crate::search::{IndexError, SegmentReader};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A file in the snapshot being searched: what confirmation checks a candidate against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileNode {
    pub content_id: BlobId,
    /// The file's chunks, in order.
    pub blobs: Vec<BlobId>,
}

/// The snapshot a search targets. Phase 2 implements it over the repository's trees (a lookup is O(depth)); the
/// browser, over its sync core.
pub trait Snapshot {
    /// The regular file at `path` (relative, `/`-separated), or None (absent, a directory, a symlink).
    fn file(&self, path: &[u8]) -> Option<FileNode>;
}

/// Which paths a search covers: an optional path prefix (`--path`), and globs with rg's `-g` semantics.
pub struct Filter {
    prefix: Option<Vec<u8>>,
    globs: Option<ignore::overrides::Override>,
}

impl Filter {
    /// Everything.
    pub fn all() -> Filter {
        Filter { prefix: None, globs: None }
    }

    /// `prefix`: only paths at or under it. `globs`: as rg's `-g` (gitignore syntax; `!` excludes; with any
    /// non-`!` glob, only files matching one are searched; a pattern without `/` matches at any depth).
    pub fn new(prefix: Option<&[u8]>, globs: &[&str]) -> Result<Filter, String> {
        let prefix = prefix.map(|p| p.strip_suffix(b"/").unwrap_or(p).to_vec()).filter(|p| !p.is_empty());
        if globs.is_empty() {
            return Ok(Filter { prefix, globs: None });
        }
        let mut b = ignore::overrides::OverrideBuilder::new("");
        for g in globs {
            b.add(g).map_err(|e| e.to_string())?;
        }
        Ok(Filter { prefix, globs: Some(b.build().map_err(|e| e.to_string())?) })
    }

    /// Whether a file at `path` is searched. As rg's walk: a directory excluded by a glob excludes everything in it.
    pub fn allows(&self, path: &[u8]) -> bool {
        if let Some(p) = &self.prefix {
            if !(path == p.as_slice() || (path.starts_with(p) && path.get(p.len()) == Some(&b'/'))) {
                return false;
            }
        }
        let Some(o) = &self.globs else { return true };
        // (matched on the raw bytes, as rg matches the OS's bytes: a name that isn't UTF-8 must not be widened by a
        //  lossy conversion, which would turn one byte into a 3-byte U+FFFD that `?` doesn't match)
        for (i, _) in path.iter().enumerate().filter(|&(_, &c)| c == b'/') {
            if o.matched(raw_path(&path[..i]), true).is_ignore() {
                return false;
            }
        }
        !o.matched(raw_path(path), false).is_ignore()
    }
}

/// A path's bytes as a `Path`: exactly the bytes on unix; elsewhere (wasm, where paths are strings) a lossy
/// conversion, which only differs for names that aren't UTF-8.
#[cfg(unix)]
fn raw_path(b: &[u8]) -> std::borrow::Cow<'_, std::path::Path> {
    use std::os::unix::ffi::OsStrExt;
    std::borrow::Cow::Borrowed(std::path::Path::new(std::ffi::OsStr::from_bytes(b)))
}

#[cfg(not(unix))]
fn raw_path(b: &[u8]) -> std::borrow::Cow<'_, std::path::Path> {
    std::borrow::Cow::Owned(std::path::PathBuf::from(String::from_utf8_lossy(b).into_owned()))
}

/// What a content search must do, path by path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContentPaths {
    /// Files to verify, each with the candidate docs that led to it.
    pub candidates: BTreeMap<Vec<u8>, BTreeSet<DocKey>>,
    /// Files changed since the index's snapshot: scanned in full, never trusted to the index.
    pub scan_directly: BTreeSet<Vec<u8>>,
    /// Files holding content the index recorded but didn't index, by class: reported (and scanned on request).
    pub not_indexed: BTreeMap<Vec<u8>, BTreeSet<DocClass>>,
    /// Segments (by position in `segs`) that failed: missing, damaged, or inconsistent. Their content isn't covered,
    /// so the search is incomplete. Never silently empty.
    pub unreadable: BTreeMap<usize, IndexError>,
}

/// What a filename search found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NamePaths {
    pub paths: BTreeSet<Vec<u8>>,
    /// Segments that failed, as in [`ContentPaths`].
    pub unreadable: BTreeMap<usize, IndexError>,
}

/// The key a doc is found under in the blob dictionary.
fn lookup_key(d: &DocKey) -> BlobId {
    match d {
        DocKey::Blob(x) => *x,
        DocKey::Seam(a, _) => *a,
        DocKey::Derived(cid, ..) => *cid,
    }
}

/// Whether the file still holds the doc.
fn holds(node: &FileNode, d: &DocKey) -> bool {
    match d {
        DocKey::Blob(x) => node.blobs.contains(x),
        DocKey::Seam(a, b) => node.blobs.windows(2).any(|w| w[0] == *a && w[1] == *b),
        DocKey::Derived(cid, ..) => node.content_id == *cid,
    }
}

/// Every Add row's path holding each key, across all readable segments. A segment that fails is recorded and skipped.
fn paths_holding(segs: &[SegmentReader], keys: &BTreeSet<BlobId>, unreadable: &mut BTreeMap<usize, IndexError>)
                 -> HashMap<BlobId, BTreeSet<Vec<u8>>> {
    let mut out: HashMap<BlobId, BTreeSet<Vec<u8>>> = HashMap::new();
    if keys.is_empty() {
        return out;
    }
    for (i, s) in segs.iter().enumerate() {
        if unreadable.contains_key(&i) {
            continue;
        }
        let found = (|| {
            let by_key = s.rows_holding(keys)?;
            let nums: BTreeSet<u32> = by_key.values().flatten().copied().collect();
            let rows: HashMap<u32, _> = s.rows(&nums.into_iter().collect::<Vec<_>>())?.into_iter()
                .map(|r| (r.num, r.row)).collect();
            Ok::<_, IndexError>((by_key, rows))
        })();
        match found {
            Ok((by_key, rows)) => {
                for (k, ns) in by_key {
                    for n in ns {
                        let row = &rows[&n];
                        if row.op == RowOp::Add {
                            out.entry(k).or_default().insert(row.path.clone());
                        }
                    }
                }
            }
            Err(e) => {
                unreadable.insert(i, e);
            }
        }
    }
    out
}

/// Resolves a content search over `segs` (a volume's live segments) into paths of `snap`.
pub fn resolve_content(segs: &[SegmentReader], q: &Query, filter: &Filter, snap: &dyn Snapshot,
                       changed: &BTreeSet<Vec<u8>>) -> ContentPaths {
    let mut out = ContentPaths::default();
    let mut docs: BTreeSet<DocKey> = BTreeSet::new();
    let mut unindexed: BTreeMap<DocKey, DocClass> = BTreeMap::new();
    for (i, s) in segs.iter().enumerate() {
        let found = (|| Ok::<_, IndexError>((s.docs(&s.candidates(q)?)?, s.not_indexed()?)))();
        match found {
            Ok((c, n)) => {
                docs.extend(c.into_iter().map(|d| d.key));
                unindexed.extend(n.into_iter().map(|d| (d.key, d.class)));
            }
            Err(e) => {
                out.unreadable.insert(i, e);
            }
        }
    }
    let keys: BTreeSet<BlobId> = docs.iter().chain(unindexed.keys()).map(lookup_key).collect();
    let paths = paths_holding(segs, &keys, &mut out.unreadable);
    let mut nodes: HashMap<Vec<u8>, Option<FileNode>> = HashMap::new();
    let mut confirmed = |path: &Vec<u8>, d: &DocKey| -> bool {
        if changed.contains(path) || !filter.allows(path) {
            return false;
        }
        nodes.entry(path.clone()).or_insert_with(|| snap.file(path)).as_ref().is_some_and(|n| holds(n, d))
    };
    for d in &docs {
        for p in paths.get(&lookup_key(d)).into_iter().flatten() {
            if confirmed(p, d) {
                out.candidates.entry(p.clone()).or_default().insert(*d);
            }
        }
    }
    for (d, class) in &unindexed {
        for p in paths.get(&lookup_key(d)).into_iter().flatten() {
            if confirmed(p, d) {
                out.not_indexed.entry(p.clone()).or_default().insert(*class);
            }
        }
    }
    out.scan_directly = changed.iter().filter(|p| filter.allows(p) && snap.file(p).is_some()).cloned().collect();
    out
}

/// Resolves a filename search: the paths of `snap` (files only) that `is_match` accepts, using `q` (the plan of the
/// same pattern) to narrow the rows. Paths changed since the index's snapshot are matched directly, so a new name is
/// never missed.
pub fn resolve_names(segs: &[SegmentReader], q: &Query, is_match: &dyn Fn(&[u8]) -> bool, filter: &Filter,
                     snap: &dyn Snapshot, changed: &BTreeSet<Vec<u8>>) -> NamePaths {
    let mut out = NamePaths::default();
    let ok = |p: &[u8]| filter.allows(p) && is_match(p) && snap.file(p).is_some();
    for (i, s) in segs.iter().enumerate() {
        match s.name_candidates(q).and_then(|c| s.rows(&c)) {
            Ok(rows) => {
                for r in rows {
                    let p = &r.row.path;
                    if r.row.op == RowOp::Add && !changed.contains(p) && ok(p) {
                        out.paths.insert(p.clone());
                    }
                }
            }
            Err(e) => {
                out.unreadable.insert(i, e);
            }
        }
    }
    out.paths.extend(changed.iter().filter(|p| ok(p)).cloned());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allows(globs: &[&str], path: &str) -> bool {
        Filter::new(None, globs).unwrap().allows(path.as_bytes())
    }

    // F1: rg's -g semantics (ripgrep's guide and its override behaviour; tests/paths.rs also compares against a real
    // rg when one is installed)
    #[test]
    fn globs_follow_rg() {
        assert!(allows(&["*.rs"], "src/main.rs"), "a pattern without / matches at any depth");
        assert!(!allows(&["*.rs"], "README.md"), "with a whitelist glob, other files are excluded");
        assert!(allows(&["!*.md"], "src/main.rs"), "only negations: everything else is searched");
        assert!(!allows(&["!*.md"], "docs/a.md"));
        assert!(allows(&["src/**"], "src/a/b.rs"));
        assert!(!allows(&["src/**"], "lib/src/a.rs"), "a pattern with / is anchored at the root");
        assert!(!allows(&["!target/"], "target/debug/x.rs"), "an excluded directory excludes its contents");
        assert!(allows(&["*.rs", "!gen_*.rs"], "src/main.rs"));
        assert!(!allows(&["*.rs", "!gen_*.rs"], "src/gen_x.rs"), "the later negation wins");
        assert!(allows(&["*.{tex,md}"], "paper/a.tex"), "brace alternation");
    }

    // #1046: names that aren't UTF-8 are matched on their bytes, as rg does (`?` is one byte there)
    #[cfg(unix)]
    #[test]
    fn globs_match_raw_bytes() {
        let f = |g: &[&str]| Filter::new(None, g).unwrap();
        assert!(f(&["x?.rs"]).allows(b"x\xff.rs"));
        assert!(f(&["x?.rs"]).allows(b"d/x\xff.rs"));
        assert!(!f(&["x??.rs"]).allows(b"x\xff.rs"), "one byte, not the 3 of a lossy U+FFFD");
        assert!(f(&["*.rs"]).allows(b"\xfe\xff/a.rs"));
        assert!(!f(&["!d?/"]).allows(b"d\xff/a.rs"), "an excluded directory whose name isn't UTF-8");
        assert!(f(&["!d?/"]).allows(b"dd\xff/a.rs"));
    }

    #[test]
    fn prefix_is_component_wise() {
        let f = Filter::new(Some(b"notes/"), &[]).unwrap();
        assert!(f.allows(b"notes/a.md") && f.allows(b"notes"));
        assert!(!f.allows(b"notes2/a.md"));
    }
}
