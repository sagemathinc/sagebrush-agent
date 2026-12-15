//! sb cloud's client-side search index.
//!
//! Volumes are end-to-end encrypted, so the index is built and queried only on clients. It narrows a regex search to
//! the data chunks that may match; every match is then verified on the real bytes, so the index never decides a
//! result on its own. Phase 1 starts with the query planner ([`plan`]): a regex becomes a boolean query over byte
//! trigrams, following Russ Cox, "Regular Expression Matching with a Trigram Index" (2012), written from the paper.

pub mod plan;

pub use plan::{fold, parse_line_mode, plan, plan_pattern, trigrams, PlanError, Query, Trigram};
