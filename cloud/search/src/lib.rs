//! sb cloud's client-side search index.
//!
//! Volumes are end-to-end encrypted, so the index is built and queried only on clients. It narrows a regex search to
//! the documents that may match: data chunks, the seams between adjacent chunks, and text derived from whole files (notebooks' decoded cells first). Every
//! match is then verified on the real bytes, so the index never decides a result on its own, and anything it didn't
//! index is reported, never silently skipped.
//!
//! - [`plan`]: a regex becomes a boolean trigram query (Russ Cox, "Regular Expression Matching with a Trigram
//!   Index", 2012, written from the paper).
//! - [`docs`]: what is indexed, and the seam rule.
//! - [`build`]: documents in, one sealed segment object out.
//! - [`search`]: a query against a segment, fetching only the parts it needs.
//! - [`resolve`]: from candidates to the paths of a snapshot, with filters; filename search.
//! - [`manifest`], [`volume`]: the live segments and what they cover; a whole-volume search with coverage.
//! - [`matches`], [`extract`]: verification on the real bytes with rg's line semantics, output modes and caps; the
//!   `.ipynb` extractor.
//! - [`merge`]: size-tiered merging, folded by push order, never deleting.
//! - [`verify`]: `--verify-index`, sampling files against the index.
//! - [`seal`], [`store`]: the sealing and storage interfaces, with test implementations.

pub mod build;
pub mod docs;
pub mod extract;
mod format;
pub mod manifest;
pub mod matches;
pub mod merge;
pub mod plan;
pub mod resolve;
pub mod seal;
pub mod search;
pub mod store;
pub mod verify;
pub mod volume;

pub use build::{Built, Params, SegmentBuilder};
pub use extract::{extract_notebook, is_notebook, Extracted, MAX_CELLS, MAX_NOTEBOOK_INPUT, MAX_NOTEBOOK_OUTPUT,
                  NOTEBOOK_VERSION};
pub use matches::{collect, compile, lines, Caps, FileKind, FileMatches, LineMatch, Mode, Pattern, PatternOpts, Results,
                  Truncation};
pub use docs::{seam, BlobId, DocClass, DocKey, Extractor, SEAM_CAP};
pub use plan::{fold, parse_line_mode, plan, plan_pattern, trigrams, PlanError, Query, Trigram};
pub use seal::{SealContext, SealError, Sealer};
#[cfg(any(test, feature = "test-sealer"))]
pub use seal::{CompressingSealer, TestSealer};
pub use format::{doc_key_hash, Row, RowOp, FOOTER_CAP, MANIFEST_CAP, MAX_PATH, PART_CAP};
#[cfg(any(test, feature = "test-sealer"))]
pub use format::forge_footer_counts;
pub use manifest::{append_segment, commit, read_manifest, CommitError, Manifest, SegmentEntry, MANIFEST};
pub use resolve::{resolve_content, resolve_names, ContentPaths, FileNode, Filter, NamePaths, Snapshot};
pub use search::{open_segment, DocInfo, Estimate, IndexError, RowInfo, SegmentReader};
pub use merge::{merge_segments, merge_step, plan_merge, MergeCheck, MergeOutcome, MAX_LIVE};
pub use store::{MemStore, Stats, Store, StoreError};
pub use verify::{verify_index, Finding, SnapshotData};
pub use volume::{indexed_docs, open_live, search_volume, Coverage, VolumeSearch};
