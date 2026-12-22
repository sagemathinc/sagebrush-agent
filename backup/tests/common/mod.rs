//! The integration tests' directories: all of one test process's under one fresh, private root in the system temp
//! dir, removed when the process exits (an atexit handler: the harness ends through `exit`, by returning from main or
//! by `std::process::exit`). The root is made new and exclusively (mode 0700, never an existing path, whatever is
//! there: a directory, a file or a link), under a name no other run uses; at exit, it is removed only if the path is
//! still that very directory (same device, inode and owner), never anything put in its place. Nothing else in the
//! temp dir is ever touched: a run that dies before its handler runs leaves its root for the job or the OS to clean.

use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        OnceLock,
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// The root, with the identity it was made with: (path, device, inode, owner).
static ROOT: OnceLock<(PathBuf, u64, u64, u32)> = OnceLock::new();

extern "C" fn remove_root() {
    if let Some((path, dev, ino, uid)) = ROOT.get() {
        remove_if_same(path, *dev, *ino, *uid);
    }
}

/// Remove the directory at `path` only if it is still the one with this identity (an lstat: a link or any other
/// entry put in its place is left alone).
pub fn remove_if_same(path: &Path, dev: u64, ino: u64, uid: u32) {
    let Ok(m) = fs::symlink_metadata(path) else { return };
    if m.file_type().is_dir() && m.dev() == dev && m.ino() == ino && m.uid() == uid {
        let _ = fs::remove_dir_all(path);
    }
}

/// A fresh name for a root: `sbb-run-<pid>-<16 hex digits>`, the digits mixing the time, a counter and the pid.
fn fresh_name() -> String {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
    let c = COUNT.fetch_add(1, Ordering::Relaxed);
    let mixed = n ^ c.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (u64::from(std::process::id()) << 32);
    format!("sbb-run-{}-{mixed:016x}", std::process::id())
}

/// Make a new private directory under `base`, named by `name()`: created exclusively (mode 0700), so a name already
/// taken, by anything, is skipped and never used or changed; returns the path and its identity.
pub fn make_root(base: &Path, mut name: impl FnMut() -> String) -> std::io::Result<(PathBuf, u64, u64, u32)> {
    for _ in 0..64 {
        let r = base.join(name());
        match fs::DirBuilder::new().mode(0o700).create(&r) {
            Ok(()) => {
                let m = fs::symlink_metadata(&r)?;
                return Ok((r, m.dev(), m.ino(), m.uid()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no free name for a test root after 64 tries"))
}

fn root() -> &'static Path {
    &ROOT
        .get_or_init(|| {
            let made = make_root(&std::env::temp_dir(), fresh_name).unwrap_or_else(|e| panic!("can't make a test root: {e}"));
            // SAFETY: registers a plain function of no arguments, run once at exit; it removes only this root.
            unsafe { libc::atexit(remove_root) };
            made
        })
        .0
}

/// This process's root (made on first use).
#[allow(dead_code)]
pub fn this_root() -> PathBuf {
    root().to_path_buf()
}

/// A new directory for one test, `<root>/<tag>-<count>-<nanoseconds>`.
#[allow(dead_code)]
pub fn tmpdir(tag: &str) -> PathBuf {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let c = COUNT.fetch_add(1, Ordering::Relaxed);
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = root().join(format!("{tag}-{c}-{n}"));
    fs::create_dir_all(&d).unwrap();
    d
}
