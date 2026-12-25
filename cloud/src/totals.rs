//! What a tree holds, as HEAD declares it (`declared_bytes`, `declared_files`), so a client can size a disk or a pull
//! without reading a tree.
//!
//! - **Bytes** are the sizes of the regular files, as the tree records them: a sparse file at its full length, a hard link
//!   at each of its names. **Files** are the entries that aren't directories, links and special files included.
//! - A push takes both from its backup, which counts every entry it stores, a file at the size that was read.
//! - An edit (`rm`, `restore`, a sub-path push, a merge) adds its [`Change`] to what HEAD declared: only the trees that
//!   differ are read. A HEAD that declares nothing has its tree read once.
//! - What can't be told is left out of HEAD, and a reader must take a missing number as unknown, never as 0.

use anyhow::{anyhow, Result};
use rustic_core::repofile::{Node, NodeType};
use rustic_core::{Repository, TreeId};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Totals {
    pub bytes: u64,
    pub files: u64,
}

impl Totals {
    fn add(&mut self, n: &Node) {
        if n.is_file() {
            self.bytes = self.bytes.saturating_add(n.meta.size);
        }
        self.files += 1;
    }
}

/// What an edit took out of a tree and put into it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Change {
    pub removed: Totals,
    pub added: Totals,
}

impl Change {
    /// What a tree that held `t` holds after the change. None: it takes out more than `t`, so `t` was wrong.
    pub(crate) fn applied_to(self, t: Totals) -> Option<Totals> {
        let one = |have: u64, less: u64, more: u64| have.checked_sub(less)?.checked_add(more);
        Some(Totals { bytes: one(t.bytes, self.removed.bytes, self.added.bytes)?, files: one(t.files, self.removed.files, self.added.files)? })
    }
}

/// A directory node for tree `tree`, for [`change`].
pub(crate) fn root(tree: TreeId) -> Node {
    let mut n = Node::new_node(std::ffi::OsStr::new(""), NodeType::Dir, Default::default());
    n.subtree = Some(tree);
    n
}

/// Tests: SBCLOUD_TEST_HOOK_COUNT_FAIL names what can't be counted: an edit's `change`, or a `walk` of a whole tree.
#[cfg(feature = "test-index-hooks")]
fn fail_count(what: &str) -> Result<()> {
    match std::env::var("SBCLOUD_TEST_HOOK_COUNT_FAIL") {
        Ok(v) if v == what => Err(anyhow!("couldn't count (test hook)")),
        _ => Ok(()),
    }
}

/// What a tree holds, by reading all of it. (Not by its snapshot's summary: an older client's counted a file that changed while it
/// was read at another size than the tree has, so an edit that takes the file out would leave too small a number.)
pub(crate) fn of_tree<S: rustic_core::IndexedTree>(repo: &Repository<S>, tree: TreeId) -> Result<Totals> {
    #[cfg(feature = "test-index-hooks")]
    fail_count("walk")?;
    Ok(change(repo, None, Some(&root(tree)))?.added)
}

/// The change from what `old` holds to what `new` holds (None: nothing). A subtree that is the same in both isn't read; the
/// files of a folder that differs are counted on both sides, changed or not.
pub(crate) fn change<S: rustic_core::IndexedTree>(repo: &Repository<S>, old: Option<&Node>, new: Option<&Node>) -> Result<Change> {
    #[cfg(feature = "test-index-hooks")]
    fail_count("change")?;
    let entries = |n: &Node| -> Result<Vec<Node>> {
        match n.subtree {
            Some(id) => Ok(repo.get_tree(&id).map_err(|e| anyhow!("{e}"))?.nodes),
            None => Err(anyhow!("a directory without a tree")),
        }
    };
    let mut c = Change::default();
    let mut todo = vec![(old.cloned(), new.cloned())];
    while let Some((old, new)) = todo.pop() {
        let (old_dir, new_dir) = (old.as_ref().filter(|n| n.is_dir()), new.as_ref().filter(|n| n.is_dir()));
        if let (Some(a), Some(b)) = (old_dir, new_dir) {
            if a.subtree.is_some() && a.subtree == b.subtree {
                continue;
            }
        }
        if let Some(n) = old.as_ref().filter(|n| !n.is_dir()) {
            c.removed.add(n);
        }
        if let Some(n) = new.as_ref().filter(|n| !n.is_dir()) {
            c.added.add(n);
        }
        let mut before: HashMap<_, _> = match old_dir {
            Some(d) => entries(d)?.into_iter().map(|n| (n.name().to_os_string(), n)).collect(),
            None => HashMap::new(),
        };
        if let Some(d) = new_dir {
            for n in entries(d)? {
                todo.push((before.remove(&n.name().to_os_string()), Some(n)));
            }
        }
        todo.extend(before.into_values().map(|n| (Some(n), None)));
    }
    Ok(c)
}

/// A total as HEAD has it. One that isn't a whole number (another writer's mistake) is unknown: it doesn't make HEAD unreadable.
pub(crate) fn lenient<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    Ok(<serde_json::Value as serde::Deserialize>::deserialize(d)?.as_u64())
}
