//! `--progress`: JSON lines on stderr while a command runs (#1007), so `--json`'s single object on stdout is unchanged.
//!
//! - One line when a phase starts: `{"phase": "<name>"}`.
//! - Within a phase, at most about one line a second: `{"phase", "bytes_done", "bytes_total", "files_done",
//!   "files_total", "bytes_per_second"}`, each total left out until it is known, `bytes_per_second` smoothed (an
//!   exponential moving average over the last few seconds).
//! - One line when a phase ends, with its final counts.
//! - A final line from `main`: `{"phase": "done", "exit_code", "bytes", "files"?, "head"?}` (`head`: `{generation,
//!   snapshot}` of the HEAD the command ended with: the new one after a push or sync, the one found on a refusal).
//!
//! The phases come from the CLI itself (`plan`, `commit`) and from rustic_core's progress bars, named by their prefix:
//! restoring file contents is `restore`, setting metadata `metadata`, backing up `upload`, `repair-head`'s checks
//! `verify`, index and snapshot reads `read`. Nothing is written unless `--progress` was given.
//!
//! Whether or not `--progress` was given, every bar also collects the files a backup couldn't read (rustic_core's
//! `RusticProgress::error` hook): their paths and a fixed class each, never the error's own text (#1082). A push or sync
//! that had any reports them (`--json` `unreadable`) and commits nothing. No progress line ever names a path.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustic_core::{Progress, ProgressBars, ProgressType, RusticProgress};
use serde::Serialize;
use serde_json::{json, Map, Value};

static ON: AtomicBool = AtomicBool::new(false);
static TOTALS: OnceLock<Mutex<(u64, u64)>> = OnceLock::new();
/// The last HEAD this command read: what a refusal (exit 3, stale) names in the final line.
static SEEN: OnceLock<Mutex<Option<(u64, String)>>> = OnceLock::new();

/// The HEAD the command read (its generation and snapshot).
pub fn saw_head(generation: u64, snapshot: &str) {
    *SEEN.get_or_init(|| Mutex::new(None)).lock().unwrap_or_else(|e| e.into_inner()) = Some((generation, snapshot.to_string()));
}

/// The time between two update lines within a phase.
const EVERY: Duration = Duration::from_secs(1);

pub fn enable() {
    ON.store(true, Ordering::Relaxed);
}

pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

fn totals() -> &'static Mutex<(u64, u64)> {
    TOTALS.get_or_init(|| Mutex::new((0, 0)))
}

/// One JSON line on stderr (the whole line in one write, so lines from threads never interleave).
fn emit(v: Value) {
    if !on() {
        return;
    }
    let mut line = v.to_string();
    line.push('\n');
    let _ = std::io::stderr().lock().write_all(line.as_bytes());
}

/// A phase of the CLI's own (`plan`, `commit`): its start line.
pub fn phase(name: &str) {
    emit(json!({ "phase": name }));
}

/// The final line: the exit code, the bytes and files every phase counted, and `head` ({generation, snapshot}): the
/// HEAD the command ended with (`ended`, the new one after a push or sync), else the last one it read (a refusal's).
pub fn done(exit_code: i32, ended: Option<(u64, String)>) {
    let (bytes, files) = *totals().lock().unwrap_or_else(|e| e.into_inner());
    let mut v = json!({ "phase": "done", "exit_code": exit_code, "bytes": bytes });
    // (files only where a phase counted them: a restore and a backup count bytes)
    if files > 0 {
        if let Some(m) = v.as_object_mut() {
            m.insert("files".into(), json!(files));
        }
    }
    let seen = SEEN.get().and_then(|m| m.lock().unwrap_or_else(|e| e.into_inner()).clone());
    if let (Some((generation, snapshot)), Some(m)) = (ended.or(seen), v.as_object_mut()) {
        m.insert("head".into(), json!({ "generation": generation, "snapshot": snapshot }));
    }
    emit(v);
}

// ---------- the files a backup couldn't read (#1082) ----------

/// The entries a report keeps (in `--json`); the total counts every one.
pub const REPORT_CAP: usize = 100;

/// Why a file wasn't in a backup: a fixed set, so no error text (an OS message, a path inside one) ever reaches the
/// output. Anything not known for sure is `io`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    /// EACCES or EPERM: the file or folder can't be read by this user.
    Permission,
    /// ENOENT: it was listed, then gone before it was read (removed or renamed during the backup).
    Vanished,
    /// Any other failure, or one whose cause isn't known.
    Io,
    /// Not something a backup can read as a file or folder: ENOTDIR, EISDIR, ENXIO (a socket or device), ELOOP, or a
    /// filesystem loop.
    NotAFile,
    /// Larger than `push --skip-larger-than`.
    TooLarge,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Permission => "permission",
            Class::Vanished => "vanished",
            Class::Io => "io",
            Class::NotAFile => "not-a-file",
            Class::TooLarge => "too-large",
        }
    }
    /// The class of an OS error number.
    pub fn of_errno(errno: i32) -> Class {
        match errno {
            libc::EACCES | libc::EPERM => Class::Permission,
            libc::ENOENT => Class::Vanished,
            libc::ENOTDIR | libc::EISDIR | libc::ENXIO | libc::ELOOP => Class::NotAFile,
            _ => Class::Io,
        }
    }
    /// The class of a failure rustic_core reported: the OS error number it carries (`(os error N)`, std's form, which
    /// rustic's message keeps from its cause), else a filesystem loop (the walker's own error, no number), else `io`.
    /// The message is only looked at here; it is never kept.
    pub fn of_message(message: &str) -> Class {
        // (a file push --skip-larger-than kept at HEAD's version that the backup would read after all, or that is gone
        //  or replaced. The push records these by path when it refuses them (`note_refused`), which `record_error`
        //  looks up first; this is the fallback for an error seen without that record. The marker starts a line of the
        //  message: the error's own text, which rustic_core may render after its own lines (`display_log`'s "Error: ",
        //  `Display`'s header and "Message:" lines, the archiver's "Failed to open ReadSourceOpen at `<path>`" line).
        //  A marker inside a line, such as in a path, is never taken for one)
        let marked = |marker: &str| message.lines().any(|l| l.strip_prefix("Error: ").unwrap_or(l).starts_with(marker));
        if marked(crate::KEPT_UNREADABLE) {
            return Class::TooLarge;
        }
        if marked(crate::KEPT_VANISHED) {
            return Class::Vanished;
        }
        if marked(crate::KEPT_REPLACED) {
            return Class::NotAFile;
        }
        // (the last number given: the innermost cause)
        if let Some(n) = message.rmatch_indices("(os error ").find_map(|(i, m)| {
            let rest = &message[i + m.len()..];
            let end = rest.find(')')?;
            rest[..end].parse::<i32>().ok()
        }) {
            return Class::of_errno(n);
        }
        if message.contains("File system loop found") {
            return Class::NotAFile;
        }
        Class::Io
    }
}

/// One file a report names: its path relative to the folder (`.` for the folder itself; `None` when rustic named no
/// path) and its class. Both are values: a path is never an object key (the #1081 guard).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Entry {
    pub path: Option<String>,
    pub class: Class,
}

/// The first `REPORT_CAP` entries and the count of all.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub entries: Vec<Entry>,
    pub total: u64,
}

impl Report {
    pub fn add(&mut self, e: Entry) {
        self.total += 1;
        if self.entries.len() < REPORT_CAP {
            self.entries.push(e);
        }
    }
    /// The kept entries in path order (workers report in any order).
    pub fn sorted(mut self) -> Report {
        self.entries.sort();
        self
    }
}

/// The folder a backup reads (as given and canonical), whose prefix is dropped from the paths it reports; and the
/// report so far.
struct Collect {
    roots: Vec<PathBuf>,
    report: Report,
    /// The files the push refused on purpose since the backup started, with their class, by the path their error
    /// names (the `path` rustic_core reports them under).
    refused: std::collections::HashMap<String, Class>,
}

static FAILED: OnceLock<Mutex<Collect>> = OnceLock::new();

/// Unit tests that run a backup, or use the collected report, hold this: the report (and push's size limit) are
/// per process.
#[cfg(test)]
pub static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn failed() -> &'static Mutex<Collect> {
    FAILED.get_or_init(|| Mutex::new(Collect { roots: vec![], report: Report::default(), refused: Default::default() }))
}

/// A backup of `root` starts: an empty report.
pub fn collect_start(root: &Path) {
    let mut roots = vec![root.to_path_buf()];
    if let Ok(c) = std::fs::canonicalize(root) {
        if c != root {
            roots.push(c);
        }
    }
    *failed().lock().unwrap_or_else(|e| e.into_inner()) = Collect { roots, report: Report::default(), refused: Default::default() };
}

/// The report since `collect_start`, emptied.
pub fn collect_take() -> Report {
    std::mem::take(&mut failed().lock().unwrap_or_else(|e| e.into_inner()).report).sorted()
}

/// `item` (a path rustic_core reported) relative to one of `roots`; the path itself when it is under none.
fn relative(roots: &[PathBuf], item: &str) -> String {
    let p = Path::new(item);
    for r in roots {
        if let Ok(rel) = p.strip_prefix(r) {
            let s = rel.to_string_lossy();
            return if s.is_empty() { ".".into() } else { s.into_owned() };
        }
    }
    item.to_string()
}

/// The push refuses the file at `path` on purpose, as `class`: the class it is reported with, whatever the shape of
/// the message rustic_core wraps the refusal in.
pub fn note_refused(path: &str, class: Class) {
    failed().lock().unwrap_or_else(|e| e.into_inner()).refused.insert(path.to_string(), class);
}

/// rustic_core's report of a file it couldn't read: kept as {path, class}, the message dropped. A file the push
/// refused on purpose keeps the class it was refused with.
fn record_error(item: Option<&str>, message: &str) {
    let mut c = failed().lock().unwrap_or_else(|e| e.into_inner());
    let class = item.and_then(|i| c.refused.get(i).copied()).unwrap_or_else(|| Class::of_message(message));
    let path = item.map(|i| relative(&c.roots, i));
    c.report.add(Entry { path, class });
}

/// A bar that shows nothing (no `--progress`) but still collects the files a backup couldn't read.
#[derive(Clone, Copy, Debug)]
struct Silent;

impl RusticProgress for Silent {
    fn is_hidden(&self) -> bool {
        true
    }
    fn set_length(&self, _len: u64) {}
    fn set_title(&self, _title: &str) {}
    fn inc(&self, _inc: u64) {}
    fn finish(&self) {}
    fn error(&self, item: Option<&str>, _during: &str, message: &str) {
        record_error(item, message);
    }
}

/// The phase a rustic_core progress bar stands for, by its prefix.
fn phase_of(prefix: &str) -> &'static str {
    match prefix {
        p if p.starts_with("restoring file contents") => "restore",
        p if p.starts_with("setting metadata") => "metadata",
        p if p.starts_with("backing up") => "upload",
        p if p.starts_with("verifying") => "verify",
        _ => "read",
    }
}

/// rustic_core's progress bars as `--progress` lines.
#[derive(Clone, Copy, Debug)]
pub struct JsonBars;

impl ProgressBars for JsonBars {
    fn progress(&self, progress_type: ProgressType, prefix: &str) -> Progress {
        if !on() {
            return Progress::new(Silent);
        }
        let phase = phase_of(prefix);
        emit(json!({ "phase": phase }));
        Progress::new(JsonProgress { phase, bytes: matches!(progress_type, ProgressType::Bytes), st: Arc::new(Mutex::new(State::new())) })
    }
}

#[derive(Debug)]
struct State {
    total: Option<u64>,
    done: u64,
    last_line: Instant,
    last_rate: (Instant, u64),
    rate: Option<f64>,
    finished: bool,
}

impl State {
    fn new() -> Self {
        let now = Instant::now();
        State { total: None, done: 0, last_line: now, last_rate: (now, 0), rate: None, finished: false }
    }
}

#[derive(Debug, Clone)]
struct JsonProgress {
    phase: &'static str,
    /// Counts bytes (else files or other items).
    bytes: bool,
    st: Arc<Mutex<State>>,
}

impl JsonProgress {
    fn line(&self, s: &State) -> Value {
        let mut m = Map::new();
        m.insert("phase".into(), json!(self.phase));
        let (done, total) = if self.bytes { ("bytes_done", "bytes_total") } else { ("files_done", "files_total") };
        m.insert(done.into(), json!(s.done));
        if let Some(t) = s.total {
            m.insert(total.into(), json!(t));
        }
        if let (true, Some(r)) = (self.bytes, s.rate) {
            m.insert("bytes_per_second".into(), json!(r.round() as u64));
        }
        Value::Object(m)
    }
}

impl RusticProgress for JsonProgress {
    fn is_hidden(&self) -> bool {
        false
    }
    fn set_length(&self, len: u64) {
        let mut s = self.st.lock().unwrap_or_else(|e| e.into_inner());
        s.total = Some(len);
    }
    fn set_title(&self, _title: &str) {}
    // (collected, never written as a progress line: a path is the person's data)
    fn error(&self, item: Option<&str>, _during: &str, message: &str) {
        record_error(item, message);
    }
    fn inc(&self, inc: u64) {
        let mut s = self.st.lock().unwrap_or_else(|e| e.into_inner());
        s.done += inc;
        let now = Instant::now();
        // (the rate: bytes since the last sample over its time, folded into a moving average, about a second apart)
        let (t0, b0) = s.last_rate;
        let dt = now.duration_since(t0).as_secs_f64();
        if self.bytes && dt >= 0.5 {
            let r = (s.done - b0) as f64 / dt;
            s.rate = Some(match s.rate { Some(old) => 0.7 * old + 0.3 * r, None => r });
            s.last_rate = (now, s.done);
        }
        if now.duration_since(s.last_line) >= EVERY {
            s.last_line = now;
            emit(self.line(&s));
        }
    }
    fn finish(&self) {
        let mut s = self.st.lock().unwrap_or_else(|e| e.into_inner());
        if s.finished {
            return;
        }
        s.finished = true;
        let mut t = totals().lock().unwrap_or_else(|e| e.into_inner());
        if self.bytes { t.0 += s.done } else if self.phase != "read" { t.1 += s.done }
        drop(t);
        let mut line = self.line(&s);
        if let Some(m) = line.as_object_mut() {
            m.insert("end".into(), json!(true));
        }
        emit(line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_map_to_fixed_classes_by_errno() {
        assert_eq!(Class::of_errno(libc::EACCES), Class::Permission);
        assert_eq!(Class::of_errno(libc::EPERM), Class::Permission);
        assert_eq!(Class::of_errno(libc::ENOENT), Class::Vanished);
        for e in [libc::ENOTDIR, libc::EISDIR, libc::ENXIO, libc::ELOOP] {
            assert_eq!(Class::of_errno(e), Class::NotAFile);
        }
        assert_eq!(Class::of_errno(libc::EIO), Class::Io);
        assert_eq!(Class::of_errno(libc::ENOSPC), Class::Io);
        // (rustic's messages, as its display_log writes them)
        let msg = |os: &str| format!("Error: Failed to open file at `/v/a`. (kind: related to input/output): caused by: {os}");
        assert_eq!(Class::of_message(&msg("Permission denied (os error 13)")), Class::Permission);
        assert_eq!(Class::of_message(&msg("No such file or directory (os error 2)")), Class::Vanished);
        assert_eq!(Class::of_message(&msg("Input/output error (os error 5)")), Class::Io);
        assert_eq!(Class::of_message("Error: Failed to read source path. File system loop found: /a/b points to an ancestor /a"), Class::NotAFile);
        // (no number: io; a path that looks like a number isn't taken for one)
        assert_eq!(Class::of_message("Error: something else (os error x)"), Class::Io);
        assert_eq!(Class::of_message(""), Class::Io);
        // (the innermost cause wins)
        assert_eq!(Class::of_message("a (os error 5): caused by: b (os error 13)"), Class::Permission);
    }

    #[test]
    fn a_file_named_like_a_marker_keeps_its_own_class() {
        // (the markers count only at the start of the error's own text, never inside a path it names)
        for m in [crate::KEPT_UNREADABLE, crate::KEPT_VANISHED, crate::KEPT_REPLACED] {
            let msg = format!("Error: Failed to open file at `/v/d/{m}`. (kind: related to input/output): caused by: Permission denied (os error 13)");
            assert_eq!(Class::of_message(&msg), Class::Permission, "{msg}");
        }
        assert_eq!(Class::of_message(&format!("Error: {} x (kind: related to input/output)", crate::KEPT_UNREADABLE)), Class::TooLarge);
        assert_eq!(Class::of_message(&format!("Error: {} x (kind: related to input/output)", crate::KEPT_VANISHED)), Class::Vanished);
        assert_eq!(Class::of_message(&format!("Error: {} x (kind: related to input/output)", crate::KEPT_REPLACED)), Class::NotAFile);
    }

    /// A refusal as the collector receives it: rustic_core's archiver wraps the error from `open` with its own line.
    fn wrapped(message: String, path: &str) -> Box<rustic_core::RusticError> {
        rustic_core::RusticError::new(rustic_core::ErrorKind::InputOutput, message)
            .attach_context("path", path)
            .overwrite_kind(rustic_core::ErrorKind::InputOutput)
            .prepend_guidance_line("Failed to open ReadSourceOpen at `{path}`")
            .attach_context("path", path)
    }

    #[test]
    fn a_wrapped_rustic_error_with_a_marker_is_classified_in_every_rendering() {
        for (m, class) in [
            (crate::KEPT_UNREADABLE, Class::TooLarge),
            (crate::KEPT_VANISHED, Class::Vanished),
            (crate::KEPT_REPLACED, Class::NotAFile),
        ] {
            let e = wrapped(format!("{m} the reason"), "/v/d/big");
            let log = e.display_log();
            assert!(log.starts_with("Error: Failed to open ReadSourceOpen at `/v/d/big`\n"), "{log}");
            assert_eq!(Class::of_message(&log), class, "{log}");
            assert_eq!(Class::of_message(&format!("{e}")), class, "{e}");
            let plain = rustic_core::RusticError::new(rustic_core::ErrorKind::InputOutput, format!("{m} the reason"));
            assert_eq!(Class::of_message(&plain.display_log()), class);
            assert_eq!(Class::of_message(&format!("{plain}")), class);
        }
        // (a marker inside a path the message names is not at a line start, so it is not taken for one)
        let p = format!("/v/d/{}", crate::KEPT_UNREADABLE);
        let e = wrapped("Input/output error (os error 5)".into(), &p);
        assert_eq!(Class::of_message(&e.display_log()), Class::Io);
        assert_eq!(Class::of_message(&format!("{e}")), Class::Io);
    }

    #[test]
    fn a_refused_file_keeps_its_class_whatever_the_message() {
        let _g = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        collect_start(Path::new("/v"));
        note_refused("/v/d/big", Class::TooLarge);
        note_refused("/v/d/gone", Class::Vanished);
        record_error(Some("/v/d/big"), "Error: something rustic said (kind: related to input/output operations)");
        record_error(Some("/v/d/gone"), "Error: Permission denied (os error 13)");
        record_error(Some("/v/d/other"), "Error: Permission denied (os error 13)");
        let e = |p: &str, class| Entry { path: Some(p.into()), class };
        assert_eq!(collect_take().entries, vec![e("d/big", Class::TooLarge), e("d/gone", Class::Vanished), e("d/other", Class::Permission)]);
        // (a new backup forgets the old refusals)
        collect_start(Path::new("/v"));
        record_error(Some("/v/d/big"), "Error: Input/output error (os error 5)");
        assert_eq!(collect_take().entries, vec![e("d/big", Class::Io)]);
    }

    #[test]
    fn classes_serialize_as_the_fixed_names() {
        for (c, n) in [(Class::Permission, "permission"), (Class::Vanished, "vanished"), (Class::Io, "io"), (Class::NotAFile, "not-a-file"), (Class::TooLarge, "too-large")] {
            assert_eq!(serde_json::to_value(c).unwrap(), json!(n));
            assert_eq!(c.as_str(), n);
        }
    }

    #[test]
    fn a_report_keeps_the_first_entries_and_counts_all() {
        let mut r = Report::default();
        for i in 0..(REPORT_CAP + 50) {
            r.add(Entry { path: Some(format!("f{i:04}")), class: Class::Io });
        }
        assert_eq!(r.total, (REPORT_CAP + 50) as u64);
        assert_eq!(r.entries.len(), REPORT_CAP);
        assert_eq!(r.entries[0].path.as_deref(), Some("f0000"));
    }

    #[test]
    fn the_hook_keeps_relative_paths_and_classes_but_never_the_message() {
        let _serial = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        collect_start(Path::new("/no/such/root"));
        let bars = JsonBars;
        let p = bars.progress(ProgressType::Bytes, "backing up...");
        p.error(Some("/no/such/root/b/secret.txt"), "archival", "Error: Failed to open file at `/no/such/root/b/secret.txt` MESSAGE-TEXT (os error 13)");
        p.error(Some("/no/such/root/a"), "scan", "gone (os error 2)");
        p.error(Some("/no/such/root"), "scan", "x");
        p.error(None, "scan", "y");
        let r = collect_take();
        assert_eq!(r.total, 4);
        let v = serde_json::to_string(&r.entries).unwrap();
        assert!(!v.contains("MESSAGE-TEXT") && !v.contains("/no/such"), "{v}");
        assert_eq!(r.entries, vec![
            Entry { path: None, class: Class::Io },
            Entry { path: Some(".".into()), class: Class::Io },
            Entry { path: Some("a".into()), class: Class::Vanished },
            Entry { path: Some("b/secret.txt".into()), class: Class::Permission },
        ]);
        // (taken: the next backup starts empty)
        assert_eq!(collect_take().total, 0);
    }

    #[test]
    fn rustic_progress_bars_map_to_phases() {
        assert_eq!(phase_of("restoring file contents..."), "restore");
        assert_eq!(phase_of("setting metadata..."), "metadata");
        assert_eq!(phase_of("backing up..."), "upload");
        assert_eq!(phase_of("verifying pack data..."), "verify");
        assert_eq!(phase_of("getting snapshots..."), "read");
        assert_eq!(phase_of(""), "read");
    }

    #[test]
    fn a_line_has_the_totals_it_knows_and_a_rate_only_for_bytes() {
        let p = JsonProgress { phase: "restore", bytes: true, st: Arc::new(Mutex::new(State::new())) };
        let mut s = State::new();
        s.done = 10;
        assert_eq!(p.line(&s), json!({ "phase": "restore", "bytes_done": 10 }));
        s.total = Some(40);
        s.rate = Some(5.4);
        assert_eq!(p.line(&s), json!({ "phase": "restore", "bytes_done": 10, "bytes_total": 40, "bytes_per_second": 5 }));
        let c = JsonProgress { phase: "read", bytes: false, st: Arc::new(Mutex::new(State::new())) };
        assert_eq!(c.line(&s), json!({ "phase": "read", "files_done": 10, "files_total": 40 }));
    }
}
