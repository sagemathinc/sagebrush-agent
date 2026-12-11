//! The local file index: per synced folder, a record of each file as it was when a pull last proved it equal to
//! HEAD's version: its inode, ctime, size and mtime. A later pull trusts a file without reading it only if HEAD didn't
//! change it and all four still equal the record. The kernel sets ctime on every change to a file's content or
//! metadata, and only root or a clock change can set it, so an equal record means the bytes are the recorded ones.
//!
//! The index is a SQLite database keyed by the file's path bytes, so a pull updates only the rows of the files it
//! touched (O(changes)). It is a cache: deleting it is always safe. A missing, unreadable, corrupt or other-version
//! index is treated as empty (every file is read, and the pull says so), then rebuilt by that pull's records.

use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};

/// Bumped whenever the table's meaning changes: an index of another version is discarded.
const VERSION: i64 = 1;
/// Records written per transaction.
const BATCH: usize = 10_000;

/// A file as recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rec {
    pub ino: u64,
    pub ctime_ns: i64,
    pub size: u64,
    pub mtime_ns: i64,
}

impl Rec {
    /// The record of a file's current metadata (unix: inode, ctime, size, mtime, to the nanosecond).
    #[cfg(unix)]
    pub fn of(md: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            ino: md.ino(),
            ctime_ns: md.ctime().saturating_mul(1_000_000_000).saturating_add(md.ctime_nsec()),
            size: md.len(),
            mtime_ns: md.mtime().saturating_mul(1_000_000_000).saturating_add(md.mtime_nsec()),
        }
    }
}

/// Where the index of folder `dir` (canonical) of volume `name` lives: under `state_dir`, named by a hash of the
/// folder's path, so that folders never share one.
pub fn path_for(state_dir: &Path, name: &str, dir: &Path) -> PathBuf {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(path_bytes(dir));
    let hex: String = h.iter().take(12).map(|b| format!("{b:02x}")).collect();
    state_dir.join("index").join(format!("{name}-{hex}.db"))
}

/// A path's bytes, exactly (unix); elsewhere its lossless-as-possible UTF-8.
pub fn path_bytes(p: &Path) -> Vec<u8> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        p.as_os_str().as_bytes().to_vec()
    }
    #[cfg(not(unix))]
    {
        p.to_string_lossy().as_bytes().to_vec()
    }
}

pub struct Index {
    conn: Connection,
    pending: usize,
}

impl Index {
    /// Open the index at `path` for reading and updating. Err(why) when there is no usable index there: missing,
    /// unreadable, not a database, corrupt, or another version. The caller then reads every file and starts a new
    /// one with [`Index::create`].
    pub fn open(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Err("no local index yet".into());
        }
        let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .map_err(|e| format!("the local index can't be opened ({e})"))?;
        let v: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| format!("the local index is unreadable ({e})"))?;
        if v != VERSION {
            return Err(format!("the local index is of another version ({v}, not {VERSION})"));
        }
        // (one probe of the table: a damaged header or schema fails here, damage elsewhere fails on the lookups
        //  that reach it, which the caller treats as "not trusted")
        conn.query_row("SELECT count(*) FROM files WHERE path = x''", [], |r| r.get::<_, i64>(0))
            .map_err(|e| format!("the local index is damaged ({e})"))?;
        Self::tune(&conn).map_err(|e| format!("the local index is unreadable ({e})"))?;
        Ok(Self { conn, pending: 0 })
    }

    /// A new, empty index at `path`, replacing whatever was there.
    pub fn create(path: &Path) -> rusqlite::Result<Self> {
        if let Some(d) = path.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        for ext in ["", "-journal", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", path.display()));
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE files (path BLOB PRIMARY KEY, ino INTEGER NOT NULL, ctime_ns INTEGER NOT NULL, \
             size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL) WITHOUT ROWID;",
        )?;
        conn.pragma_update(None, "user_version", VERSION)?;
        Self::tune(&conn)?;
        Ok(Self { conn, pending: 0 })
    }

    fn tune(conn: &Connection) -> rusqlite::Result<()> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Ok(())
    }

    /// The record of `path`, if any. An error (a damaged page) is an error: the caller doesn't trust the file.
    pub fn get(&self, path: &Path) -> rusqlite::Result<Option<Rec>> {
        let mut st = self.conn.prepare_cached("SELECT ino, ctime_ns, size, mtime_ns FROM files WHERE path = ?1")?;
        st.query_row(params![path_bytes(path)], |r| {
            Ok(Rec {
                ino: u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                ctime_ns: r.get(1)?,
                size: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                mtime_ns: r.get(3)?,
            })
        })
        .optional()
    }

    fn begin_if_needed(&mut self) -> rusqlite::Result<()> {
        if self.pending == 0 {
            self.conn.execute_batch("BEGIN")?;
        }
        self.pending += 1;
        if self.pending >= BATCH {
            self.commit()?;
        }
        Ok(())
    }

    /// Record `path` as `rec` (in a batch; [`Index::commit`] makes it durable).
    pub fn put(&mut self, path: &Path, rec: Rec) -> rusqlite::Result<()> {
        self.begin_if_needed()?;
        let mut st = self.conn.prepare_cached(
            "INSERT OR REPLACE INTO files (path, ino, ctime_ns, size, mtime_ns) VALUES (?1, ?2, ?3, ?4, ?5)",
        )?;
        st.execute(params![
            path_bytes(path),
            i64::try_from(rec.ino).unwrap_or(-1),
            rec.ctime_ns,
            i64::try_from(rec.size).unwrap_or(-1),
            rec.mtime_ns
        ])?;
        Ok(())
    }

    /// Forget `path` (the next pull reads it).
    pub fn remove(&mut self, path: &Path) -> rusqlite::Result<()> {
        self.begin_if_needed()?;
        self.conn.prepare_cached("DELETE FROM files WHERE path = ?1")?.execute(params![path_bytes(path)])?;
        Ok(())
    }

    /// Make the pending records durable.
    pub fn commit(&mut self) -> rusqlite::Result<()> {
        if self.pending > 0 {
            self.pending = 0;
            self.conn.execute_batch("COMMIT")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("sbcloud-index-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn rec(n: u64) -> Rec {
        Rec { ino: n, ctime_ns: 10 + n as i64, size: 100 + n, mtime_ns: 1000 + n as i64 }
    }

    #[test]
    fn records_survive_reopening_and_paths_are_exact_bytes() {
        let d = tmp("roundtrip");
        let p = d.join("i.db");
        assert!(Index::open(&p).err().unwrap().contains("no local index"));
        let mut ix = Index::create(&p).unwrap();
        let a = PathBuf::from("d/a");
        #[cfg(unix)]
        let odd = {
            use std::os::unix::ffi::OsStrExt;
            PathBuf::from(std::ffi::OsStr::from_bytes(b"d/n\xff"))
        };
        #[cfg(not(unix))]
        let odd = PathBuf::from("d/n\u{fffd}");
        ix.put(&a, rec(1)).unwrap();
        ix.put(&odd, rec(2)).unwrap();
        ix.commit().unwrap();
        drop(ix);
        let mut ix = Index::open(&p).unwrap();
        assert_eq!(ix.get(&a).unwrap(), Some(rec(1)));
        assert_eq!(ix.get(&odd).unwrap(), Some(rec(2)));
        assert_eq!(ix.get(Path::new("d/n")).unwrap(), None);
        ix.put(&a, rec(3)).unwrap();
        ix.remove(&odd).unwrap();
        ix.commit().unwrap();
        assert_eq!(ix.get(&a).unwrap(), Some(rec(3)));
        assert_eq!(ix.get(&odd).unwrap(), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn uncommitted_records_are_lost_not_half_kept() {
        let d = tmp("uncommitted");
        let p = d.join("i.db");
        let mut ix = Index::create(&p).unwrap();
        ix.put(Path::new("kept"), rec(1)).unwrap();
        ix.commit().unwrap();
        ix.put(Path::new("lost"), rec(2)).unwrap();
        drop(ix); // (a killed pull: the open transaction rolls back)
        let ix = Index::open(&p).unwrap();
        assert_eq!(ix.get(Path::new("kept")).unwrap(), Some(rec(1)));
        assert_eq!(ix.get(Path::new("lost")).unwrap(), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_damaged_or_foreign_index_is_refused_and_can_be_replaced() {
        let d = tmp("damaged");
        let p = d.join("i.db");
        // random bytes
        std::fs::write(&p, (0..8192u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect::<Vec<_>>())
            .unwrap();
        assert!(Index::open(&p).is_err());
        // a truncated database
        let mut ix = Index::create(&p).unwrap();
        for i in 0..20_000u64 {
            ix.put(&PathBuf::from(format!("f{i:06}")), rec(i)).unwrap();
        }
        ix.commit().unwrap();
        drop(ix);
        let _ = std::fs::remove_file(format!("{}-wal", p.display()));
        let len = std::fs::metadata(&p).unwrap().len();
        let f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.set_len(len / 3).unwrap();
        drop(f);
        let broken = match Index::open(&p) {
            Err(_) => true,
            // (if the probe survives, a lookup past the cut must fail, never return a record)
            Ok(ix) => (0..20_000u64).any(|i| ix.get(&PathBuf::from(format!("f{i:06}"))).is_err()),
        };
        assert!(broken, "a truncated index was read as whole");
        // another version
        let ix = Index::create(&p).unwrap();
        ix.conn.pragma_update(None, "user_version", VERSION + 1).unwrap();
        drop(ix);
        assert!(Index::open(&p).err().unwrap().contains("another version"));
        // not a SQLite file at all, but empty
        std::fs::write(&p, b"").unwrap();
        assert!(Index::open(&p).is_err());
        // replaced
        let mut ix = Index::create(&p).unwrap();
        ix.put(Path::new("x"), rec(1)).unwrap();
        ix.commit().unwrap();
        assert_eq!(Index::open(&p).unwrap().get(Path::new("x")).unwrap(), Some(rec(1)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn folders_get_distinct_index_files() {
        let s = Path::new("/state");
        let a = path_for(s, "vol", Path::new("/home/u/a"));
        let b = path_for(s, "vol", Path::new("/home/u/b"));
        assert_ne!(a, b);
        assert_eq!(a, path_for(s, "vol", Path::new("/home/u/a")));
        assert!(a.starts_with("/state/index"));
        assert_ne!(a, path_for(s, "other", Path::new("/home/u/a")));
    }
}
