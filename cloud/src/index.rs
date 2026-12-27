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
const VERSION: i64 = 3;
/// A record vouches only for a file whose ctime and mtime are this much older than the record's proof: on a
/// filesystem with coarse timestamps (1 s, or ext4 before Linux 6.13), a same-size rewrite in the same tick as the
/// file's last change keeps them (git's racy-index rule).
pub const RACY_NS: i64 = 2_000_000_000;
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
    /// When the proof behind the record began (ns since the epoch, taken just before the stat it records; 0 for a
    /// stat not yet recorded). Not compared by [`Rec::vouches`]; it gates it.
    pub recorded_ns: i64,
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
            recorded_ns: 0,
        }
    }

    /// The record of a file as a backup read it (`local`: its node, with inode, ctime, size and mtime) holding
    /// `parent`'s content: what [`Rec::vouches`] compares when a backup asks whether a pull wrote this file.
    pub fn of_nodes(local: &rustic_core::repofile::Node, parent: &rustic_core::repofile::Node) -> Self {
        let ns = |t: Option<jiff::Timestamp>| t.and_then(|t| i64::try_from(t.as_nanosecond()).ok()).unwrap_or(i64::MAX);
        Self {
            ino: local.meta.inode,
            ctime_ns: ns(local.meta.ctime),
            size: local.meta.size,
            mtime_ns: ns(local.meta.mtime),
            content: content_key(parent),
            recorded_ns: 0,
        }
    }

    /// Whether this record vouches for a file whose current stat is `now` (holding the same node): the same inode,
    /// ctime, size, mtime and content, and both times older than the record's proof by more than [`RACY_NS`] (so a
    /// change after the proof can't have kept them).
    pub fn vouches(&self, now: &Rec) -> bool {
        self.ino == now.ino
            && self.ctime_ns == now.ctime_ns
            && self.size == now.size
            && self.mtime_ns == now.mtime_ns
            && self.content == now.content
            && self.recorded_ns > 0
            && now.ctime_ns < self.recorded_ns - RACY_NS
            && now.mtime_ns < self.recorded_ns - RACY_NS
    }
}

/// Whether a file the restore only verified is proved by that read, so it can be recorded without a second read: its
/// stat now (`now`) is the one it had just before the read began (`pre`), so nothing changed it since (a write moves
/// ctime, whatever the clocks say), and both its times are older than `t0` (the filesystem's own clock, read before
/// any verifying read) by the racy window, so a rewrite in the same timestamp tick, on a filesystem with coarse
/// timestamps, would show too (#871 HOLD: a client-side `t0` and no stat comparison lost an edit under clock skew).
pub fn proven_by_read(pre: &rustic_core::FileStat, now: &Rec, t0: i64) -> bool {
    pre.ino == now.ino
        && pre.ctime_ns == now.ctime_ns
        && pre.mtime_ns == now.mtime_ns
        && pre.size == now.size
        && pre.ctime_ns < t0 - RACY_NS
        && pre.mtime_ns < t0 - RACY_NS
}

/// The time now, in ns since the epoch. (With the test hooks built in, `SBCLOUD_TEST_CLOCK_OFFSET_MS` moves this
/// machine's clock against the filesystem's, as on NFS or SMB with a skewed server.)
pub fn now_ns() -> i64 {
    let now: i64 = jiff::Timestamp::now().as_nanosecond().try_into().unwrap_or(i64::MAX);
    #[cfg(feature = "test-index-hooks")]
    if let Some(ms) = std::env::var("SBCLOUD_TEST_CLOCK_OFFSET_MS").ok().and_then(|v| v.parse::<i64>().ok()) {
        return now.saturating_add(ms.saturating_mul(1_000_000));
    }
    now
}

/// Whether `p` (a directory, or the index file) is safe to trust: not a symlink, owned by this user, and not
/// writable by group or others. Err(why) otherwise.
#[cfg(unix)]
fn safe(p: &Path, what: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let md = std::fs::symlink_metadata(p).map_err(|e| format!("{what} can't be read ({e})"))?;
    // SAFETY: geteuid has no preconditions and can't fail.
    let me = unsafe { libc::geteuid() };
    // (CoCalc's hub relies on this for the state directory: with a HOME whose .sb-cloud is a link, it restores without a local index
    //  where there is little room. It must know before this changes)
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

/// `path` as SQLite is given it: its directory resolved (every symlink above the file followed), its file name kept.
/// SQLite's NOFOLLOW refuses a symlink anywhere in the path, and some systems' standard directories are symlinks
/// (macOS: /var is /private/var, so every temporary directory; a home directory can be one too). The index directory
/// and the state directory are checked first, as given, by [`safe_dirs`] (neither may be a symlink); the file itself
/// is still never followed (NOFOLLOW).
fn resolved(path: &Path) -> Result<PathBuf, String> {
    let dir = path.parent().ok_or("the local index has no directory")?;
    let name = path.file_name().ok_or("the local index has no file name")?;
    let dir = std::fs::canonicalize(dir).map_err(|e| format!("the local index's directory can't be resolved ({e})"))?;
    Ok(dir.join(name))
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
        let conn = Connection::open_with_flags(resolved(path)?, flags).map_err(|e| format!("the local index can't be opened ({e})"))?;
        let v: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(|e| format!("the local index is unreadable ({e})"))?;
        if v != VERSION {
            return Err(format!("the local index is of another version ({v}, not {VERSION})"));
        }
        // (one probe of the table: a damaged header or schema fails here, damage elsewhere fails on the lookups
        //  that reach it, which the caller treats as "not trusted")
        for table in ["files", "pending"] {
            conn.query_row(&format!("SELECT count(*) FROM {table} WHERE path = x''"), [], |r| r.get::<_, i64>(0))
                .map_err(|e| format!("the local index is damaged ({e})"))?;
        }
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
        let conn = Connection::open_with_flags(resolved(path)?, flags).map_err(e)?;
        conn.execute_batch(
            "CREATE TABLE files (path BLOB PRIMARY KEY, ino INTEGER NOT NULL, ctime_ns INTEGER NOT NULL, \
             size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL, content BLOB NOT NULL, recorded_ns INTEGER NOT NULL) WITHOUT ROWID; \
             CREATE TABLE pending (path BLOB PRIMARY KEY, node BLOB NOT NULL) WITHOUT ROWID;",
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
        let mut st = self.conn.prepare_cached("SELECT ino, ctime_ns, size, mtime_ns, content, recorded_ns FROM files WHERE path = ?1")?;
        st.query_row(params![path_bytes(path)], |r| {
            let c: Vec<u8> = r.get(4)?;
            Ok(Rec {
                ino: u64::try_from(r.get::<_, i64>(0)?).unwrap_or(0),
                ctime_ns: r.get(1)?,
                size: u64::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                mtime_ns: r.get(3)?,
                // (a malformed content field matches nothing)
                content: c.try_into().unwrap_or([0xff; 32]),
                recorded_ns: r.get(5)?,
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

    /// Record `path` as `rec`, `rec.recorded_ns` included (in a batch; [`Index::commit`] makes it durable).
    pub fn put(&mut self, path: &Path, rec: Rec) -> rusqlite::Result<()> {
        self.begin_if_needed()?;
        let mut st = self.conn.prepare_cached(
            "INSERT OR REPLACE INTO files (path, ino, ctime_ns, size, mtime_ns, content, recorded_ns) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        st.execute(params![
            path_bytes(path),
            i64::try_from(rec.ino).unwrap_or(-1),
            rec.ctime_ns,
            i64::try_from(rec.size).unwrap_or(-1),
            rec.mtime_ns,
            rec.content.to_vec(),
            rec.recorded_ns
        ])?;
        Ok(())
    }

    /// Forget `path` (the next pull reads it).
    pub fn remove(&mut self, path: &Path) -> rusqlite::Result<()> {
        self.begin_if_needed()?;
        self.conn.prepare_cached("DELETE FROM files WHERE path = ?1")?.execute(params![path_bytes(path)])?;
        Ok(())
    }

    /// Mark `path` to be proved after the restore (its record is made then, if its bytes are `node`'s): `node`,
    /// serialized.
    pub fn add_pending(&mut self, path: &Path, node: &[u8]) -> rusqlite::Result<()> {
        self.begin_if_needed()?;
        self.conn
            .prepare_cached("INSERT OR REPLACE INTO pending (path, node) VALUES (?1, ?2)")?
            .execute(params![path_bytes(path), node])?;
        Ok(())
    }

    /// Forget one pending path (it was proved without waiting).
    pub fn remove_pending(&mut self, path: &[u8]) -> rusqlite::Result<()> {
        self.begin_if_needed()?;
        self.conn.prepare_cached("DELETE FROM pending WHERE path = ?1")?.execute(params![path])?;
        Ok(())
    }

    /// Up to `n` pending paths after `after` (path order), with their nodes: read in chunks, so nothing per file is
    /// held for the whole folder.
    pub fn pending_after(&self, after: &[u8], n: usize) -> rusqlite::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut st = self.conn.prepare_cached("SELECT path, node FROM pending WHERE path > ?1 ORDER BY path LIMIT ?2")?;
        let rows = st.query_map(params![after, i64::try_from(n).unwrap_or(i64::MAX)], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect()
    }

    /// Forget every pending path (a new pull starts; one that was killed left some).
    pub fn clear_pending(&mut self) -> rusqlite::Result<()> {
        self.begin_if_needed()?;
        self.conn.execute_batch("DELETE FROM pending")?;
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

    /// (a record without its commit stamp, to compare with `rec`)
    fn unstamped(r: Rec) -> Rec {
        Rec { recorded_ns: 0, ..r }
    }

    #[test]
    fn pending_paths_are_read_back_in_chunks_and_cleared() {
        let d = tmp("pending");
        let mut ix = Index::create(&d.join("i.db")).unwrap();
        for i in 0..25 {
            ix.add_pending(&PathBuf::from(format!("p{i:02}")), format!("node{i}").as_bytes()).unwrap();
        }
        ix.commit().unwrap();
        let (mut after, mut seen) = (Vec::new(), Vec::new());
        loop {
            let chunk = ix.pending_after(&after, 10).unwrap();
            if chunk.is_empty() {
                break;
            }
            after = chunk.last().unwrap().0.clone();
            seen.extend(chunk);
        }
        assert_eq!(seen.len(), 25);
        assert_eq!(seen[7], (b"p07".to_vec(), b"node7".to_vec()));
        ix.clear_pending().unwrap();
        ix.commit().unwrap();
        assert!(ix.pending_after(&[], 10).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
    }

    #[test]
    fn a_record_vouches_only_for_the_same_stat_older_than_its_commit_by_the_racy_window() {
        let t = 100 * RACY_NS;
        let stat = Rec { ino: 7, ctime_ns: t - 3 * RACY_NS, size: 5, mtime_ns: t - 4 * RACY_NS, content: [1; 32], recorded_ns: 0 };
        let record = Rec { recorded_ns: t, ..stat };
        assert!(record.vouches(&stat));
        // (a ctime or an mtime within the racy window of the commit: a same-tick rewrite can keep them)
        let late_c = Rec { ctime_ns: t - RACY_NS + 1, ..stat };
        assert!(!Rec { recorded_ns: t, ..late_c }.vouches(&late_c));
        let late_m = Rec { mtime_ns: t - RACY_NS, ..stat };
        assert!(!Rec { recorded_ns: t, ..late_m }.vouches(&late_m));
        let after = Rec { ctime_ns: t + 1, ..stat };
        assert!(!Rec { recorded_ns: t, ..after }.vouches(&after));
        // (an uncommitted record vouches for nothing)
        assert!(!stat.vouches(&stat));
        // (any field differing)
        for other in [
            Rec { ino: 8, ..stat },
            Rec { ctime_ns: stat.ctime_ns + 1, ..stat },
            Rec { size: 6, ..stat },
            Rec { mtime_ns: stat.mtime_ns + 1, ..stat },
            Rec { content: [2; 32], ..stat },
        ] {
            assert!(!record.vouches(&other));
        }
    }

    fn rec(n: u64) -> Rec {
        Rec { ino: n, ctime_ns: 10 + n as i64, size: 100 + n, mtime_ns: 1000 + n as i64, content: [n as u8; 32], recorded_ns: 0 }
    }

    #[test]
    fn a_verified_file_is_proved_by_its_read_only_with_its_pre_read_stat_and_older_than_t0_by_the_racy_window() {
        let t0 = 100 * RACY_NS;
        let pre = rustic_core::FileStat { ino: 7, ctime_ns: t0 - 3 * RACY_NS, mtime_ns: t0 - 4 * RACY_NS, size: 5 };
        let now = Rec { ino: 7, ctime_ns: pre.ctime_ns, size: 5, mtime_ns: pre.mtime_ns, content: [1; 32], recorded_ns: 0 };
        assert!(proven_by_read(&pre, &now, t0));
        // (any change of the stat since the read began: not proved)
        assert!(!proven_by_read(&pre, &Rec { ino: 8, ..now }, t0));
        assert!(!proven_by_read(&pre, &Rec { ctime_ns: now.ctime_ns + 1, ..now }, t0));
        assert!(!proven_by_read(&pre, &Rec { mtime_ns: now.mtime_ns + 1, ..now }, t0));
        assert!(!proven_by_read(&pre, &Rec { size: 6, ..now }, t0));
        // (times within the racy window of t0, even unchanged: not proved; just outside it: proved)
        let at = |c: i64, m: i64| {
            let pre = rustic_core::FileStat { ctime_ns: c, mtime_ns: m, ..pre };
            proven_by_read(&pre, &Rec { ctime_ns: c, mtime_ns: m, ..now }, t0)
        };
        assert!(!at(t0 - RACY_NS, pre.mtime_ns));
        assert!(!at(t0 - RACY_NS + 1, pre.mtime_ns));
        assert!(at(t0 - RACY_NS - 1, pre.mtime_ns));
        assert!(!at(pre.ctime_ns, t0 - RACY_NS));
        assert!(at(pre.ctime_ns, t0 - RACY_NS - 1));
        assert!(!at(t0 - RACY_NS * 3 / 4, pre.mtime_ns));
        assert!(!at(pre.ctime_ns, t0 - RACY_NS * 3 / 4));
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
        assert_eq!(ix.get(&a).unwrap().map(unstamped), Some(rec(1)));
        assert_eq!(ix.get(&odd).unwrap().map(unstamped), Some(rec(2)));
        assert_eq!(ix.get(Path::new("d/n")).unwrap(), None);
        ix.put(&a, rec(3)).unwrap();
        ix.remove(&odd).unwrap();
        ix.commit().unwrap();
        assert_eq!(ix.get(&a).unwrap().map(unstamped), Some(rec(3)));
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
        assert_eq!(ix.get(Path::new("kept")).unwrap().map(unstamped), Some(rec(1)));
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
        assert_eq!(Index::open(&p).unwrap().get(Path::new("x")).unwrap().map(unstamped), Some(rec(1)));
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

    /// A symlink above the state directory is followed (macOS: /var is /private/var, so every temporary directory),
    /// while the state and index directories themselves still may not be symlinks, nor the index file.
    #[cfg(unix)]
    #[test]
    fn a_symlink_above_the_state_directory_is_followed_not_refused() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("sbcloud-index-test-{}-ancestor", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let real = base.join("real");
        std::fs::create_dir_all(real.join("state/index")).unwrap();
        for p in [real.join("state"), real.join("state/index")] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let p = link.join("state/index/i.db");
        let mut ix = Index::create(&p).expect("create through a symlinked ancestor");
        ix.put(Path::new("x"), rec(1)).unwrap();
        ix.commit().unwrap();
        drop(ix);
        assert!(Index::open(&p).expect("open through a symlinked ancestor").get(Path::new("x")).unwrap().is_some());
        // (the state directory itself a symlink, or the index directory: still refused)
        let state_link = base.join("state-link");
        std::os::unix::fs::symlink(real.join("state"), &state_link).unwrap();
        assert!(Index::open(&state_link.join("index/i.db")).err().unwrap().contains("symlink"));
        let via = base.join("via");
        std::fs::create_dir_all(&via).unwrap();
        std::fs::set_permissions(&via, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(real.join("state/index"), via.join("index")).unwrap();
        assert!(Index::open(&via.join("index/i.db")).err().unwrap().contains("symlink"));
        let _ = std::fs::remove_dir_all(&base);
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
