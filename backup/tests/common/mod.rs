//! The integration tests' directories: all of one test process's under one root in the system temp dir
//! (`sbb-run-<pid>`), removed when the process exits (an atexit handler: the harness ends through `exit`, by returning
//! from main or by `std::process::exit`). A root left by a run that died before its handler ran (its process gone) is
//! removed by the next run's first call, and only a root this code made: its name exactly `sbb-run-` and a pid in
//! canonical decimal (no sign, no leading zero), a directory itself (never a symlink, never followed), holding the
//! ownership marker this code writes into every root. Anything else in the temp dir is never touched, and a root
//! whose process is alive (or can't be checked) is kept.

use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

const PREFIX: &str = "sbb-run-";
/// The marker file in every root, with its exact contents (the root's own name): proof this code made the directory.
const MARKER: &str = ".sbb-test-root";
static ROOT: OnceLock<PathBuf> = OnceLock::new();

extern "C" fn remove_root() {
    if let Some(r) = ROOT.get() {
        let _ = fs::remove_dir_all(r);
    }
}

fn root() -> &'static Path {
    ROOT.get_or_init(|| {
        let base = std::env::temp_dir();
        sweep_dead_roots(&base);
        let name = format!("{PREFIX}{}", std::process::id());
        // (a root with this process's name already there is a leftover of an earlier process with the same pid: one
        //  this code made is removed and made again; anything else stops the run rather than being written into)
        let r = match make_root(&base, &name) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && owned_root(&base.join(&name), &name) => {
                fs::remove_dir_all(base.join(&name)).unwrap();
                make_root(&base, &name)
            }
            other => other,
        }
        .unwrap_or_else(|e| panic!("can't make the test root {}: {e} (remove it if it's a leftover)", base.join(&name).display()));
        // SAFETY: registers a plain function of no arguments, run once at exit; it only removes this process's root.
        unsafe { libc::atexit(remove_root) };
        r
    })
}

/// Make the root `base/name`: a NEW directory (create_dir: one already there, of any kind, is refused), and in it the
/// marker, created new and never through a link (create_new, O_NOFOLLOW), holding the root's name.
pub fn make_root(base: &Path, name: &str) -> std::io::Result<PathBuf> {
    let r = base.join(name);
    fs::create_dir(&r)?;
    let mut f = fs::OpenOptions::new().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW).open(r.join(MARKER))?;
    f.write_all(name.as_bytes())?;
    Ok(r)
}

/// Whether `path` is a root this code made under `name`: a real directory (lstat), holding the marker as a regular
/// file (lstat) whose contents are exactly `name`.
fn owned_root(path: &Path, name: &str) -> bool {
    let is_dir = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir());
    let marker = path.join(MARKER);
    is_dir && fs::symlink_metadata(&marker).is_ok_and(|m| m.file_type().is_file()) && fs::read_to_string(&marker).is_ok_and(|t| t == name)
}

/// The pid in `name` if it is exactly `sbb-run-<pid>` with the pid in canonical decimal (what `root` makes), else None.
pub fn root_pid(name: &str) -> Option<i32> {
    let digits = name.strip_prefix(PREFIX)?;
    let pid = digits.parse::<i32>().ok().filter(|&p| p > 0)?;
    (pid.to_string() == digits).then_some(pid)
}

/// Remove every root under `base` that this code made and whose process is gone (see the module's doc).
pub fn sweep_dead_roots(base: &Path) {
    let Ok(entries) = fs::read_dir(base) else { return };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(pid) = root_pid(name) else { continue };
        if pid as u32 == std::process::id() {
            continue;
        }
        let path = e.path();
        // (lstat on the root and its marker: a symlink, or anything but a real directory holding the marker this code
        //  wrote with the root's own name, is never followed or removed)
        if !owned_root(&path, name) {
            continue;
        }
        // SAFETY: signal 0 sends nothing; it only asks whether the process exists.
        let alive = unsafe { libc::kill(pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
        if !alive {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// A new directory for one test, `<root>/<tag>-<count>-<nanoseconds>`.
#[allow(dead_code)]
pub fn tmpdir(tag: &str) -> PathBuf {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let c = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = root().join(format!("{tag}-{c}-{n}"));
    fs::create_dir_all(&d).unwrap();
    d
}
