//! The local file index: per synced folder, a record of each file as it was when a pull last proved it equal to
//! HEAD's version: its inode, ctime, size and mtime, and the content (blob ids) it was proved equal to. A later pull
//! trusts a file without reading it only if HEAD didn't change it, all four still equal the record, and HEAD's node
//! has the recorded content. The kernel sets ctime on every change to a file's content or
//! metadata, and only root or a clock change can set it, so an equal record means the bytes are the recorded ones.
//!
//! The index is a SQLite database keyed by the file's path bytes, so a pull updates only the rows of the files it
//! touched (O(changes)). It is a cache: deleting it is always safe. A missing, unreadable, corrupt or other-version
//! index is treated as empty (every file is read, and the pull says so), then rebuilt by that pull's records.

use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};

/// Bumped whenever the table's meaning changes: an index of another version is discarded.
const VERSION: i64 = 2;
/// Records written per transaction.
const BATCH: usize = 10_000;

/// A file as recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rec {
    pub ino: u64,
    pub ctime_ns: i64,
    pub size: u64,
    pub mtime_ns: i64,
    /// A hash of the content (the node's blob ids, in order) the file was proved to hold: a record vouches only for
    /// that content, so records left ahead of the folder's base (a pull killed between committing them and recording
    /// its base) can't vouch for another version.
    pub content: [u8; 32],
}

/// The key of a node's content: SHA-256 over its blob ids, in order.
pub fn content_key(node: &rustic_core::repofile::Node) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(node.meta.size.to_le_bytes());
    for id in node.content.iter().flatten() {
        h.update(id.to_hex().as_bytes());
    }
    h.finalize().into()
}

impl Rec {
    /// The record of a file's current metadata (unix: inode, ctime, size, mtime, to the nanosecond) holding `node`'s
    /// content.
    #[cfg(unix)]
    pub fn of(md: &std::fs::Metadata, node: &rustic_core::repofile::Node) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            ino: md.ino(),
            ctime_ns: md.ctime().saturating_mul(1_000_000_000).saturating_add(md.ctime_nsec()),
            size: md.len(),
            mtime_ns: md.mtime().saturating_mul(1_000_000_000).saturating_add(md.mtime_nsec()),
            content: content_key(node),
        }
    }
}

/// Whether `p` (a directory, or the index file) is safe to trust: not a symlink, owned by this user, and not
/// writable by group or others. Err(why) otherwise.
#[cfg(unix)]
fn safe(p: &Path, what: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(p).map_err(|e| format!("{what} can't be read ({e})"))?;
    // SAFETY: geteuid has no preconditions and can't fail.
    let me = unsafe { libc::geteuid() };
    if md.file_type().is_symlink() {
        return Err(format!("{what} is a symlink"));
    }
    if md.uid() != me {
        return Err(format!("{what} belongs to another user"));
    }
    if md.mode() & 0o022 != 0 {
        return Err(format!("{what} is writable by others"));
    }
    Ok(())
}
#[cfg(not(unix))]
fn safe(_: &Path, _: &str) -> Result<(), String> {
    Ok(())
}

/// The index directory (and the state directory above it) must be this user's alone.
fn safe_dirs(path: &Path) -> Result<(), String> {
    let dir = path.parent().ok_or("the local index has no directory")?;
    safe(dir, "the local index's directory")?;
    if let Some(state) = dir.parent() {
        safe(state, "the state directory")?;
    }
    Ok(())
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
        if std::fs::symlink_metadata(path).is_err() {
            return Err("no local index yet".into());
        }
        safe_dirs(path)?;
        safe(path, "the local index")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if std::fs::symlink_metadata(path).map(|m| m.mode() & 0o077).unwrap_or(1) != 0 {
                return Err("the local index is readable by others".into());
            }
        }
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let conn = Connection::open_with_flags(path, flags).map_err(|e| format!("the local index can't be opened ({e})"))?;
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
    pub fn create(path: &Path) -> Result<Self, String> {
        let d = path.parent().ok_or("the local index has no directory")?;
        // (this user's alone: 0700, and the state directory above it must not be someone else's)
        {
            let mut b = std::fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
            b.create(d).map_err(|e| format!("can't create {} ({e})", d.display()))?;
            // (an existing directory of ours that is open to others is made private)
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                // SAFETY: geteuid has no preconditions and can't fail.
                let me = unsafe { libc::geteuid() };
                if let Ok(md) = std::fs::symlink_metadata(d) {
                    if md.is_dir() && md.uid() == me && md.mode() & 0o777 != 0o700 {
                        let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
                    }
                }
            }
        }
        safe_dirs(path)?;
        for ext in ["", "-journal", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", path.display()));
        }
        // (0600, never through a symlink: create_new fails on anything already there)
        {
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
            o.open(path).map_err(|e| format!("can't create {} ({e})", path.display()))?;
        }
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NOFOLLOW;
        let e = |e: rusqlite::Error| format!("can't create the local index ({e})");
        let conn = Connection::open_with_flags(path, flags).map_err(e)?;
        conn.execute_batch(
            "CREATE TABLE files (path BLOB PRIMARY KEY, ino INTEGER NOT NULL, ctime_ns INTEGER NOT NULL, \
             size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, content BLOB NOT NULL) WITHOUT ROWID;",
        )
        .map_err(e)?;
        conn.pragma_update(None, "user_version", VERSION).map_err(e)?;
        Self::tune(&conn).map_err(e)?;
        Ok(Self { conn, pending: 0 })
    }

    fn tune(conn: &Connection) -> rusqlite::Result<()> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Ok(())
    }

    /// The record of `path`, if any. An error (a damaged page) is an error: the caller doesn't trust the file.
    pub fn get(&self, path: &Path) -> rusqlite::Result<Option<Rec>> {
        let mut st = self.conn.prepare_cached("SELECT ino, ctime_ns, size, mtime_ns, content FROM files WHERE path = ?1")?;
        st.query_row(params![path_bytes(path)], |r| {
            let c: Vec<u8> = r.get(4)?;
            Ok(Rec {
                ino: u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                ctime_ns: r.get(1)?,
                size: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                mtime_ns: r.get(3)?,
                // (a malformed content field matches nothing)
                content: c.try_into().unwrap_or([0xff; 32]),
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
            "INSERT OR REPLACE INTO files (path, ino, ctime_ns, size, mtime_ns, content) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        st.execute(params![
            path_bytes(path),
            i64::try_from(rec.ino).unwrap_or(-1),
            rec.ctime_ns,
            i64::try_from(rec.size).unwrap_or(-1),
            rec.mtime_ns,
            rec.content.to_vec()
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
        // (a private state directory, as ~/.sb-cloud is; the index goes in its index/)
        let d = std::env::temp_dir().join(format!("sbcloud-index-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("index")).unwrap();
        #[cfg(unix)]
        for p in [&d, &d.join("index")] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        d.join("index")
    }

    fn rec(n: u64) -> Rec {
        Rec { ino: n, ctime_ns: 10 + n as i64, size: 100 + n, mtime_ns: 1000 + n as i64, content: [n as u8; 32] }
    }

    #[test]
    fn records_survive_reopening_and_paths_are_exact_bytes() {
        let d = tmp("roundtrip");
        let _ = &d;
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
        // a record with another content key is another record
        let mut ix = Index::create(&p).unwrap();
        ix.put(Path::new("x"), rec(1)).unwrap();
        ix.commit().unwrap();
        assert_ne!(ix.get(Path::new("x")).unwrap(), Some(Rec { content: [9; 32], ..rec(1) }));
        drop(ix);
        // replaced
        let mut ix = Index::create(&p).unwrap();
        ix.put(Path::new("x"), rec(1)).unwrap();
        ix.commit().unwrap();
        assert_eq!(Index::open(&p).unwrap().get(Path::new("x")).unwrap(), Some(rec(1)));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn the_index_is_private_and_never_followed_through_a_symlink() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let d = tmp("private");
        let p = d.join("i.db");
        let mut ix = Index::create(&p).unwrap();
        ix.put(Path::new("x"), rec(1)).unwrap();
        ix.commit().unwrap();
        drop(ix);
        assert_eq!(std::fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
        assert!(Index::open(&p).is_ok());
        // readable or writable by others: refused (a full read, then create() replaces it)
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Index::open(&p).err().unwrap().contains("others"));
        // an index directory others can write to: open() refuses it; create() (ours) makes it private, then a new index
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Index::open(&p).is_err());
        let _ = Index::create(&p).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().mode() & 0o777, 0o700);
        // a state directory others can write to (above the index directory): refused by both
        let state = d.parent().unwrap();
        std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(Index::open(&p).is_err());
        assert!(Index::create(&p).is_err());
        std::fs::set_permissions(state, std::fs::Permissions::from_mode(0o700)).unwrap();
        // a symlink in the index's place: refused, and create() replaces the link itself, not its target
        let target = d.join("elsewhere.db");
        std::fs::write(&target, b"not touched").unwrap();
        let _ = std::fs::remove_file(&p);
        std::os::unix::fs::symlink(&target, &p).unwrap();
        assert!(Index::open(&p).err().unwrap().contains("symlink"));
        let _ = Index::create(&p).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"not touched");
        assert!(!std::fs::symlink_metadata(&p).unwrap().file_type().is_symlink());
        // an existing index directory of ours, open to others, is made 0700 by create()
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = Index::create(&p).unwrap();
        assert_eq!(std::fs::metadata(&d).unwrap().mode() & 0o777, 0o700);
        // a directory create() makes is 0700
        let fresh = d.parent().unwrap().join("index2");
        let _ = Index::create(&fresh.join("i.db")).unwrap();
        assert_eq!(std::fs::metadata(&fresh).unwrap().mode() & 0o777, 0o700);
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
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
