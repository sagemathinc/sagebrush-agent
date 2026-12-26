//! `sagebrush-agent-backup`: the host's backup engine (host backup design r3.3).
//!
//!     sagebrush-agent-backup --state <dir> --secrets <dir> [--cache <dir>] [--parent-pid <pid>]  < request.json  > result.json
//!
//! One JSON request on stdin (at most 64 KiB), one JSON result on stdout: `{"ok":true,...}` with exit 0, or
//! `{"ok":false,"error":{"code","message"}}` with exit 1. Argv carries only directories; the destination, its
//! credential and the repository password are read from root-owned files by handle, never from argv or the
//! environment. The process binds itself to its parent first (parent.rs): `--parent-pid`, or a SIGKILL death signal its
//! parent already set (the launcher's restore stage).

mod caps;
mod config;
mod digests;
mod error;
mod logcap;
mod ops;
mod parent;
mod redact;
mod s3;

use std::{
    io::{Read, Write},
    path::PathBuf,
    process::ExitCode,
};

use error::{Fail, Result};
use serde_json::{json, Value};

const MAX_REQUEST: u64 = 64 * 1024;

struct Args {
    state: PathBuf,
    secrets: PathBuf,
    cache: Option<PathBuf>,
    parent_pid: Option<i32>,
}

fn args() -> Result<Args> {
    let mut it = std::env::args_os().skip(1);
    let (mut state, mut secrets, mut cache, mut parent_pid) = (None, None, None, None);
    while let Some(flag) = it.next() {
        if flag.to_str() == Some("--parent-pid") {
            // A closed decimal process id, once: 1 to i32::MAX, no sign, no leading zero.
            let v = it.next().and_then(|v| v.into_string().ok());
            match v.as_deref() {
                Some(d) if parent_pid.is_none() && !d.is_empty() && d.len() <= 10 && d.bytes().all(|b| b.is_ascii_digit()) && !d.starts_with('0') => {
                    parent_pid = Some(d.parse::<i32>().map_err(|_| Fail::new("usage", "--parent-pid takes one process id, once"))?);
                }
                _ => return Err(Fail::new("usage", "--parent-pid takes one process id, once")),
            }
            continue;
        }
        let value = it.next().map(PathBuf::from);
        let slot = match flag.to_str() {
            Some("--state") => &mut state,
            Some("--secrets") => &mut secrets,
            Some("--cache") => &mut cache,
            _ => return Err(Fail::new("usage", "usage: sagebrush-agent-backup --state DIR --secrets DIR [--cache DIR] [--parent-pid PID] < request.json")),
        };
        match value {
            Some(v) if v.is_absolute() && slot.is_none() => *slot = Some(v),
            _ => return Err(Fail::new("usage", "each flag takes one absolute directory, once")),
        }
    }
    match (state, secrets) {
        (Some(state), Some(secrets)) => Ok(Args { state, secrets, cache, parent_pid }),
        _ => Err(Fail::new("usage", "--state and --secrets are required")),
    }
}

fn main_inner() -> Result<Value> {
    let a = args()?;
    // Bound to the parent before anything else is read or done.
    parent::bind(a.parent_pid)?;
    let mut raw = Vec::new();
    std::io::stdin()
        .take(MAX_REQUEST + 1)
        .read_to_end(&mut raw)
        .map_err(|e| Fail::new("request_invalid", format!("stdin: {e}")))?;
    if raw.len() as u64 > MAX_REQUEST {
        return Err(Fail::new("request_invalid", "the request is larger than 64 KiB"));
    }
    let req: ops::Request = serde_json::from_slice(&raw).map_err(|e| Fail::new("request_invalid", e.to_string()))?;
    let ctx = ops::Ctx { state: config::State::new(&a.state, &a.secrets), cache: a.cache };
    ops::run(&ctx, req)
}

/// What a panic prints (before the scrubber): its message and where (`panicked at <file>:<line>:<col>:`).
fn panic_text(info: &std::panic::PanicHookInfo<'_>) -> String {
    format!("internal error: {info}")
}

/// The panic line when the scrubber can't be had (a panic while it was held): no message, so nothing unscrubbed.
const PANIC_WITHHELD: &str = "internal error (its message is withheld: the scrubber was busy)";

fn main() -> ExitCode {
    // (first, before anything can panic: a panic's message and where, through the scrubber like every other line)
    std::panic::set_hook(Box::new(|info| {
        let _ = writeln!(std::io::stderr(), "{}", redact::scrub_or(&panic_text(info), PANIC_WITHHELD)); // scrub-gate: engine-panic
    }));
    logcap::init();
    let (out, code) = match main_inner() {
        Ok(mut v) => {
            if let Value::Object(m) = &mut v {
                m.insert("ok".into(), Value::Bool(true));
            }
            (v, ExitCode::SUCCESS)
        }
        // (no destination secret in the message: redact.rs)
        Err(f) => (json!({ "ok": false, "error": { "code": f.code, "message": redact::scrub(&f.message) } }), ExitCode::FAILURE),
    };
    let mut scrubbed_out = std::io::stdout().lock(); // scrub-gate: engine-result
    let _ = writeln!(scrubbed_out, "{}", redact::scrub_json(&out));
    let _ = scrubbed_out.flush();
    code
}

#[cfg(test)]
mod panic_tests {
    use std::sync::Mutex;

    /// A panic's line carries its message and where it happened, and a registered secret in the message reaches stderr
    /// only as `[redacted]`: the hook in `main` writes exactly `redact::scrub_or(&panic_text(info), PANIC_WITHHELD)`,
    /// which this hook records instead (the real binary's own hook: tests/s3.rs, `a_panic_*`).
    #[test]
    fn a_panic_line_carries_the_message_and_where_with_no_secret() {
        static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());
        crate::redact::register("PANICsecret-41x");
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|info| SEEN.lock().unwrap_or_else(|e| e.into_inner()).push(crate::redact::scrub_or(&super::panic_text(info), super::PANIC_WITHHELD))));
        // (other tests in this binary take the scrubber's lock too, and a debug build's long-secret test can hold it past scrub_or's
        //  wait: the line then has no message, as it should. So the panic is repeated until the lock is had)
        for _ in 0..100 {
            let r = std::panic::catch_unwind(|| panic!("boom PANICsecret-41x boom"));
            assert!(r.is_err());
            if SEEN.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|l| l.contains("boom")) {
                break;
            }
        }
        std::panic::set_hook(prev);
        let seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
        let line = seen.iter().find(|l| l.contains("boom")).unwrap_or_else(|| panic!("no line has the message; the hook's lines: {seen:?}"));
        assert!(line.starts_with("internal error: "), "{line}");
        assert!(line.contains("boom [redacted] boom"), "the message, its secret redacted: {line}");
        assert!(line.contains("main.rs:"), "where it panicked: {line}");
        assert!(!line.contains("PANICsecret-41x"), "{line}");
    }
}
