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
            let _ = writeln!(std::io::stderr(), "[{}] {}", r.level(), line_of(&text));
        }
    }

    fn flush(&self) {}
}

/// A log line as written: no destination secret (redact.rs), removed before the line is cut to 400 characters, so a
/// cut can't leave part of one.
fn line_of(text: &str) -> String {
    crate::redact::scrub(text).chars().take(400).collect()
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
        let line = line_of(&text);
        assert!(!line.contains("LOGsecret"), "{line}");
        assert_eq!(line.chars().count(), 400);
    }
}
