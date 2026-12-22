//! Where segments live: an object store seen through ranged reads and create-only writes.
//!
//! The index never deletes (GPU VMs hold credentials that can't), and never overwrites a segment: segments are
//! immutable and written only if absent. Phase 2 implements this over the S3 backend; [`MemStore`] is the test store,
//! with fault injection and request accounting.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    NotFound,
    /// A create-only write found the object already there.
    Exists,
    /// A conditional write lost: the object changed (or appeared) since it was read.
    Conflict,
    /// The store refused the operation (permissions), or failed.
    Failed(String),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::NotFound => write!(f, "object not found"),
            StoreError::Exists => write!(f, "object already exists"),
            StoreError::Conflict => write!(f, "object changed since it was read"),
            StoreError::Failed(e) => write!(f, "store: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

pub trait Store {
    /// The last `n` bytes of an object (all of it if shorter), and the object's total length.
    fn get_suffix(&self, name: &str, n: u64) -> Result<(Vec<u8>, u64), StoreError>;
    /// Bytes `[offset, offset + len)`; an error if the object is shorter.
    fn get_range(&self, name: &str, offset: u64, len: u64) -> Result<Vec<u8>, StoreError>;
    /// Writes a new object; [`StoreError::Exists`] if the name is taken.
    fn put_new(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError>;
    /// The whole object and its version tag (an etag).
    fn get_tagged(&self, name: &str) -> Result<(Vec<u8>, String), StoreError>;
    /// Compare-and-swap: writes only if the object's tag is still `expect` (`None`: only if it doesn't exist), and
    /// returns the new tag; [`StoreError::Conflict`] otherwise. On S3/R2: `If-Match` / `If-None-Match: *`.
    fn put_if(&self, name: &str, bytes: &[u8], expect: Option<&str>) -> Result<String, StoreError>;
}

/// An in-memory store for tests: counts requests and bytes, and can lose or damage objects.
#[derive(Default)]
pub struct MemStore {
    objects: Mutex<HashMap<String, Vec<u8>>>,
    tags: Mutex<HashMap<String, u64>>,
    stats: Mutex<Stats>,
    /// Test hook: called just before a conditional write commits (to interleave a competing writer).
    #[allow(clippy::type_complexity)]
    before_cas: Mutex<Option<Box<dyn FnMut(&MemStore) + Send>>>,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    pub gets: u64,
    pub bytes_read: u64,
    pub puts: u64,
    /// The largest single read.
    pub max_read: u64,
    /// Objects removed or replaced: the index never does either to a segment.
    pub overwrites: u64,
}

impl MemStore {
    pub fn new() -> MemStore {
        MemStore::default()
    }

    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.objects.lock().unwrap().keys().cloned().collect();
        v.sort();
        v
    }

    pub fn stats(&self) -> Stats {
        *self.stats.lock().unwrap()
    }

    pub fn reset_stats(&self) {
        *self.stats.lock().unwrap() = Stats::default();
    }

    /// Test hook: run `f` once, just before the next conditional write checks its tag.
    pub fn before_next_cas(&self, f: impl FnMut(&MemStore) + Send + 'static) {
        *self.before_cas.lock().unwrap() = Some(Box::new(f));
    }

    /// Test fault: the object disappears.
    pub fn remove(&self, name: &str) {
        self.objects.lock().unwrap().remove(name);
    }

    pub fn contains(&self, name: &str) -> bool {
        self.objects.lock().unwrap().contains_key(name)
    }

    /// Test fault: change the object's bytes in place.
    pub fn mutate(&self, name: &str, f: impl FnOnce(&mut Vec<u8>)) {
        f(self.objects.lock().unwrap().get_mut(name).expect("object exists"));
    }

    pub fn len_of(&self, name: &str) -> Option<usize> {
        self.objects.lock().unwrap().get(name).map(|b| b.len())
    }

    fn count_get(&self, n: usize) {
        let mut s = self.stats.lock().unwrap();
        s.gets += 1;
        s.bytes_read += n as u64;
        s.max_read = s.max_read.max(n as u64);
    }
}

impl Store for MemStore {
    fn get_suffix(&self, name: &str, n: u64) -> Result<(Vec<u8>, u64), StoreError> {
        let objects = self.objects.lock().unwrap();
        let b = objects.get(name).ok_or(StoreError::NotFound)?;
        let start = b.len().saturating_sub(n as usize);
        let out = b[start..].to_vec();
        let total = b.len() as u64;
        drop(objects);
        self.count_get(out.len());
        Ok((out, total))
    }

    fn get_range(&self, name: &str, offset: u64, len: u64) -> Result<Vec<u8>, StoreError> {
        let objects = self.objects.lock().unwrap();
        let b = objects.get(name).ok_or(StoreError::NotFound)?;
        let end = offset.checked_add(len).ok_or_else(|| StoreError::Failed("range overflow".into()))?;
        if end > b.len() as u64 {
            return Err(StoreError::Failed("range past the end".into()));
        }
        let out = b[offset as usize..end as usize].to_vec();
        drop(objects);
        self.count_get(out.len());
        Ok(out)
    }

    fn put_new(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        let mut objects = self.objects.lock().unwrap();
        if objects.contains_key(name) {
            return Err(StoreError::Exists);
        }
        objects.insert(name.to_string(), bytes.to_vec());
        self.stats.lock().unwrap().puts += 1;
        Ok(())
    }

    fn get_tagged(&self, name: &str) -> Result<(Vec<u8>, String), StoreError> {
        let objects = self.objects.lock().unwrap();
        let b = objects.get(name).ok_or(StoreError::NotFound)?.clone();
        let tag = self.tags.lock().unwrap().get(name).copied().unwrap_or(0);
        drop(objects);
        self.count_get(b.len());
        Ok((b, tag.to_string()))
    }

    fn put_if(&self, name: &str, bytes: &[u8], expect: Option<&str>) -> Result<String, StoreError> {
        // (take the hook out first: the guard must not be held while it runs, since it may write too)
        let hook = self.before_cas.lock().unwrap().take();
        if let Some(mut f) = hook {
            f(self);
        }
        let mut objects = self.objects.lock().unwrap();
        let mut tags = self.tags.lock().unwrap();
        let current = objects.contains_key(name).then(|| tags.get(name).copied().unwrap_or(0).to_string());
        if current.as_deref() != expect {
            return Err(StoreError::Conflict);
        }
        let next = tags.get(name).copied().unwrap_or(0) + 1;
        tags.insert(name.to_string(), next);
        let mut s = self.stats.lock().unwrap();
        s.puts += 1;
        if objects.insert(name.to_string(), bytes.to_vec()).is_some() && !name.ends_with("manifest") {
            s.overwrites += 1;
        }
        Ok(next.to_string())
    }
}
