//! The integration tests' directories: all of one test process's under one root in the system temp dir
//! (`sbb-run-<pid>`), removed when the process exits (an atexit handler: the harness ends through `exit`, by returning
//! from main or by `std::process::exit`). A root left by a run that died before its handler ran (its process gone) is
//! removed by the next run's first call. Nothing else in the temp dir is touched, and a root whose process is alive
//! (or can't be checked) is kept.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

const PREFIX: &str = "sbb-run-";
static ROOT: OnceLock<PathBuf> = OnceLock::new();

extern "C" fn remove_root() {
    if let Some(r) = ROOT.get() {
        let _ = fs::remove_dir_all(r);
    }
}

fn root() -> &'static Path {
    ROOT.get_or_init(|| {
        sweep_dead_roots();
        let r = std::env::temp_dir().join(format!("{PREFIX}{}", std::process::id()));
        fs::create_dir_all(&r).unwrap();
        // SAFETY: registers a plain function of no arguments, run once at exit; it only removes this process's root.
        unsafe { libc::atexit(remove_root) };
        r
    })
}

/// Remove every `sbb-run-<pid>` root whose process is gone.
fn sweep_dead_roots() {
    let Ok(entries) = fs::read_dir(std::env::temp_dir()) else { return };
    for e in entries.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.strip_prefix(PREFIX)).and_then(|p| p.parse::<i32>().ok()) else { continue };
        if pid <= 0 || pid as u32 == std::process::id() {
            continue;
        }
        // SAFETY: signal 0 sends nothing; it only asks whether the process exists.
        let alive = unsafe { libc::kill(pid, 0) } == 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH);
        let is_dir = e.file_type().map(|t| t.is_dir() && !t.is_symlink()).unwrap_or(false);
        if !alive && is_dir {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

/// A new directory for one test, `<root>/<tag>-<count>-<nanoseconds>`.
pub fn tmpdir(tag: &str) -> PathBuf {
    static COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let c = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = root().join(format!("{tag}-{c}-{n}"));
    fs::create_dir_all(&d).unwrap();
    d
}
