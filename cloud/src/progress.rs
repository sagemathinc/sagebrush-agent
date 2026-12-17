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

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustic_core::{Progress, ProgressBars, ProgressType, RusticProgress};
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
    let _ = std::io::stderr().lock().write_all(render(&v).as_bytes());
}

/// One progress line as written: scrubbed of every registered secret like every other output (a HEAD that names a
/// registered value as its snapshot must not show it in the final record, #1055, #1038).
fn render(v: &Value) -> String {
    let mut v = v.clone();
    crate::scrub_value(&mut v);
    let mut line = v.to_string();
    line.push('\n');
    line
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
            return Progress::hidden();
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
    fn a_progress_line_is_scrubbed_of_registered_secrets() {
        crate::redact::register("FAKEPROGTOK7Q");
        let v = json!({ "phase": "done", "exit_code": 5, "head": { "generation": 1, "snapshot": "FAKEPROGTOK7Q" } });
        let line = render(&v);
        assert!(!line.contains("FAKEPROGTOK7Q"), "{line}");
        assert!(line.ends_with('\n') && line.contains("[redacted]"), "{line}");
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
