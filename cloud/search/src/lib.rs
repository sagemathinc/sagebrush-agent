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
//! - [`seal`], [`store`]: the sealing and storage interfaces, with test implementations.

pub mod build;
pub mod docs;
mod format;
pub mod plan;
pub mod resolve;
pub mod seal;
pub mod search;
pub mod store;

pub use build::{Built, Params, SegmentBuilder};
pub use docs::{seam, BlobId, DocClass, DocKey, Extractor, SEAM_CAP};
pub use plan::{fold, parse_line_mode, plan, plan_pattern, trigrams, PlanError, Query, Trigram};
pub use seal::{SealError, Sealer};
#[cfg(any(test, feature = "test-sealer"))]
pub use seal::TestSealer;
pub use format::{Row, RowOp, MAX_PATH};
pub use resolve::{resolve_content, resolve_names, ContentPaths, FileNode, Filter, Snapshot};
pub use search::{open_segment, DocInfo, Estimate, IndexError, RowInfo, SegmentReader};
pub use store::{MemStore, Stats, Store, StoreError};
