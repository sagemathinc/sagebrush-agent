//! The library's log, kept off stdout (which carries only the one JSON result): warnings and errors go to stderr,
//! bounded, and a cache-write failure is noticed so the result can report `cache_full` (host backup design r3.3 §6: a full cache
//! is a warning, not an abort; read-back still decides success).

use std::{
    io::Write,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use log::{Level, LevelFilter, Log, Metadata, Record};

static CACHE_FULL: AtomicBool = AtomicBool::new(false);
static LINES: AtomicUsize = AtomicUsize::new(0);
/// Lines of library log written to stderr, at most.
const MAX_LINES: usize = 200;

struct Capture;

impl Log for Capture {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        m.level() <= Level::Warn
    }

    fn log(&self, r: &Record<'_>) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let text = r.args().to_string();
        if text.contains("cache backend") {
            CACHE_FULL.store(true, Ordering::Relaxed);
        }
        if LINES.fetch_add(1, Ordering::Relaxed) < MAX_LINES {
            let _ = writeln!(std::io::stderr(), "{}", crate::redact::scrub(&format!("[{}] {}", r.level(), line_of(&text)))); // scrub-gate: engine-log
        }
    }

    fn flush(&self) {}
}

/// A log line as written: no destination secret (redact.rs), removed before the line is cut to 400 characters, so a
/// cut can't leave part of one; and one line, whatever the record holds: a control character (a newline in an echoed
/// error body) is written escaped, so no part of a record can stand on stderr as a line of its own and be read as the
/// progress line (ops.rs Progress), and none of its text is lost.
fn line_of(text: &str) -> String {
    crate::redact::scrub(text)
        .chars()
        .flat_map(|c| -> Box<dyn Iterator<Item = char>> { if c.is_control() { Box::new(c.escape_default()) } else { Box::new(std::iter::once(c)) } })
        .take(400)
        .collect()
}

pub fn init() {
    static LOGGER: Capture = Capture;
    if log::set_logger(&LOGGER).is_ok() {
        log::set_max_level(LevelFilter::Warn);
    }
}

/// Record that the cache can't be used (an unwritable or full cache directory is noticed before opening, since the
/// library drops an unusable cache silently).
pub fn mark_cache_full() {
    CACHE_FULL.store(true, Ordering::Relaxed);
}

pub fn cache_full() -> bool {
    CACHE_FULL.load(Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_log_line_holds_no_destination_secret_even_where_the_cut_falls_inside_one() {
        crate::redact::register("LOGsecret-0123456789");
        assert_eq!(line_of("retry: 403 x-amz-security-token: LOGsecret-0123456789"), "retry: 403 x-amz-security-token: [redacted]");
        // (the secret straddles character 400: redacted whole first, so no prefix of it survives the cut)
        let text = format!("{}LOGsecret-0123456789 tail", "a".repeat(392));
        assert_eq!(line_of(&text), format!("{}[redacte", "a".repeat(392)), "exactly: no character of the secret survives");
    }

    #[test]
    fn a_record_with_newlines_is_one_line_and_no_part_of_it_reads_as_progress() {
        // (a warning echoing a body with a progress-shaped line: escaped in place, nothing dropped)
        let text = "cache write failed:\n{\"v\":1,\"progress\":{\"done_bytes\":7}}\r\nend\tok\u{1b}";
        let line = line_of(text);
        assert_eq!(line, r#"cache write failed:\n{"v":1,"progress":{"done_bytes":7}}\r\nend\tok\u{1b}"#);
        assert!(!line.chars().any(char::is_control));
        assert!(line_of(&"\n".repeat(500)).chars().all(|c| c == '\\' || c == 'n') && line_of(&"\n".repeat(500)).chars().count() == 400);
    }
}
