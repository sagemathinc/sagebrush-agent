//! The destination's secret values (the secret access key, a temporary credential's session token) kept out of
//! everything the binary prints. An S3 error body is copied into a failure's message and into the library's log, and an
//! endpoint (or anything between) may echo the request's headers into it: AWS's SignatureDoesNotMatch echoes the
//! canonical request, token included. So every secret is replaced by `[redacted]`, exactly, in the result's message
//! (main.rs) and in each log line (logcap.rs), before either is cut to length.

use std::sync::Mutex;

static SECRETS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Keep `secret` out of the output from now on, in any encoding a URL or an echo may give it (`scrub`).
pub fn register(secret: &str) {
    if secret.is_empty() {
        return;
    }
    let mut s = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
    if !s.iter().any(|x| x == secret) {
        s.push(secret.to_string());
    }
    // (the longest first, so a secret that contains another is replaced whole)
    s.sort_by_key(|f| std::cmp::Reverse(f.len()));
}

/// `text` with every registered secret replaced by `[redacted]`: each of its bytes as written or percent-encoded, the
/// two hex digits in either case (RFC 3986 §2.1: `%2f` and `%2F` are the same byte), so a raw, an encoded, a
/// lowercase-encoded or a partly encoded copy are all caught. Every copy of every secret is found first, at every
/// offset, and copies that overlap or touch are merged into one span, replaced once: replacing one copy before finding
/// the next would cut an overlapping copy short and leave its tail showing (`abcd` and `defg` in `abcdefg`; `xyx` twice
/// in `xyxyx`).
pub fn scrub(text: &str) -> String {
    let s = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
    scrub_with(&s, text)
}

/// `scrub(text)`, or `fallback` when the secrets can't be had: for a panic hook, which may run while this thread
/// holds the lock (a panic inside `scrub` or `register`), where `scrub` would wait for itself forever. The lock is
/// tried for a little while (another thread holding it lets go soon), then given up on; `fallback` is a constant
/// that carries none of `text`.
pub fn scrub_or(text: &str, fallback: &str) -> String {
    for _ in 0..50 {
        match SECRETS.try_lock() {
            Ok(s) => return scrub_with(&s, text),
            Err(std::sync::TryLockError::Poisoned(e)) => return scrub_with(&e.into_inner(), text),
            Err(std::sync::TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(2)),
        }
    }
    fallback.to_string()
}

/// Run `f` while holding the secrets' lock: the test hooks' way to panic inside the scrubber (a hooks build only).
#[allow(dead_code)]
pub fn with_secrets_held<R>(f: impl FnOnce() -> R) -> R {
    let _held = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
    f()
}

fn scrub_with(s: &[String], text: &str) -> String {
    let t = text.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for i in 0..t.len() {
        let end = s.iter().filter_map(|secret| match_at(&t[i..], secret.as_bytes())).max();
        if let Some(n) = end {
            spans.push((i, i + n));
        }
    }
    // (spans come in order of their start; each one that overlaps or touches the last merged span extends it)
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (a, b) in spans {
        match merged.last_mut() {
            Some(last) if a <= last.1 => last.1 = last.1.max(b),
            _ => merged.push((a, b)),
        }
    }
    let mut out = Vec::with_capacity(t.len());
    let mut i = 0;
    for (a, b) in merged {
        out.extend_from_slice(&t[i..a]);
        out.extend_from_slice(b"[redacted]");
        i = b;
    }
    out.extend_from_slice(&t[i..]);
    // (a span starts and ends on a character boundary: a secret is UTF-8, and an encoded byte is ASCII text)
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// `v` as JSON text with every string in it, object keys too, scrubbed (`scrub`); numbers, booleans and null as they
/// are. Scrubbing the JSON text whole instead could replace part of a number and leave invalid JSON (a bare
/// `[redacted]`), or reach across a string's quotes; this keeps the output valid JSON of the same shape. (A string's
/// secret is found in its own value, before it is escaped for JSON; two keys that scrub to the same text are one.)
pub fn scrub_json(v: &serde_json::Value) -> String {
    fn walk(v: &serde_json::Value) -> serde_json::Value {
        use serde_json::Value;
        match v {
            Value::String(s) => Value::String(scrub(s)),
            Value::Array(a) => Value::Array(a.iter().map(walk).collect()),
            Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (scrub(k), walk(x))).collect()),
            other => other.clone(),
        }
    }
    walk(v).to_string()
}

/// The length of a copy of `secret` at the start of `t`, the longest when there are several. Each byte of the secret may
/// be written as itself; percent-encoded (`%` and two hex digits of either case, RFC 3986 §2.1); or JSON-escaped, since
/// an error body is often JSON (`\/`, `\"` and `\\` for those three bytes, `\u00` and two hex digits of either case
/// for any ASCII byte, RFC 8259 §7). Every way is followed, not just the first: a secret's own `%` may be written raw or
/// as `%25`, and taking the raw `%` must not shut out `%25` (the offsets reachable after each byte, a small set; no
/// recursion, so a long secret can't exhaust the stack).
fn match_at(t: &[u8], secret: &[u8]) -> Option<usize> {
    let hex = |c: Option<&u8>| c.and_then(|&c| (c as char).to_digit(16));
    let mut at = vec![0usize];
    for &b in secret {
        let mut next = Vec::with_capacity(at.len() * 2);
        for &i in &at {
            if t.get(i) == Some(&b) {
                next.push(i + 1);
            }
            if t.get(i) == Some(&b'%') && matches!((hex(t.get(i + 1)), hex(t.get(i + 2))), (Some(h), Some(l)) if h * 16 + l == u32::from(b)) {
                next.push(i + 3);
            }
            if t.get(i) == Some(&b'\\') {
                if matches!(b, b'/' | b'"' | b'\\') && t.get(i + 1) == Some(&b) {
                    next.push(i + 2);
                }
                let code = (2..6).try_fold(0u32, |acc, k| hex(t.get(i + k)).map(|d| acc * 16 + d));
                if t.get(i + 1) == Some(&b'u') && b.is_ascii() && code == Some(u32::from(b)) {
                    next.push(i + 6);
                }
            }
        }
        next.sort_unstable();
        next.dedup();
        if next.is_empty() {
            return None;
        }
        at = next;
    }
    at.last().copied()
}

#[cfg(test)]
mod scrub_or_tests {
    use super::*;

    /// Free: scrubbed as `scrub` would. Held by this very thread (a panic inside the scrubber): the fallback, at once
    /// rather than a deadlock, and nothing of the text. (Other tests in this binary take the lock too, and a debug
    /// build's long-secret test can hold it past scrub_or's wait: so the free case is asked until the lock is had.)
    #[test]
    fn scrub_or_scrubs_and_falls_back_when_this_thread_holds_the_lock() {
        register("HELDsecret-77q");
        let free = (0..100).map(|_| scrub_or("a HELDsecret-77q b", "F")).find(|s| s != "F");
        assert_eq!(free.as_deref(), Some("a [redacted] b"));
        // (timed from when this thread has the lock: it may have to wait for another test's first)
        let (got, took) = with_secrets_held(|| {
            let t0 = std::time::Instant::now();
            (scrub_or("a HELDsecret-77q b", "FALLBACK"), t0.elapsed())
        });
        assert_eq!(got, "FALLBACK");
        assert!(took < std::time::Duration::from_secs(2), "gave up promptly, not after {took:?}");
    }
}

#[cfg(test)]
mod json_tests {
    use super::*;

    /// Strings and keys at any depth scrubbed; numbers, booleans and null kept, even a number whose digits are a secret;
    /// the result parses as JSON of the same shape.
    #[test]
    fn scrub_json_scrubs_strings_and_keys_and_keeps_numbers() {
        register("JSONsecret-93z");
        register("4242424242");
        let v = serde_json::json!({
            "id": "snap JSONsecret-93z", "n": 4242424242u64, "ok": true, "none": null,
            "JSONsecret-93z": [1, "x/JSONsecret-93z/y", {"deep": "JSONsecret-93z"}],
        });
        let out = scrub_json(&v);
        assert!(!out.contains("JSONsecret-93z"), "{out}");
        let back: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
        assert_eq!(back["n"], 4242424242u64, "a number stays a number: {out}");
        assert_eq!(back["id"], "snap [redacted]");
        assert_eq!(back["ok"], true);
        assert!(back["none"].is_null());
        assert_eq!(back["[redacted]"][1], "x/[redacted]/y");
        assert_eq!(back["[redacted]"][2]["deep"], "[redacted]");
        // (scrubbing the text whole is what this replaces: it would break the number)
        assert!(serde_json::from_str::<serde_json::Value>(&scrub(&v.to_string())).is_err());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registered_secret_is_redacted_as_written_and_percent_encoded_and_nothing_else_changes() {
        register("jwt/AB+c=");
        register("sk-SECRET");
        assert_eq!(scrub("token jwt/AB+c= in a header"), "token [redacted] in a header");
        assert_eq!(scrub("?X-Amz-Security-Token=jwt%2FAB%2Bc%3D&x"), "?X-Amz-Security-Token=[redacted]&x");
        // (hex digits of either case, and a copy only partly encoded, or with an unreserved byte encoded too)
        assert_eq!(scrub("lower jwt%2fAB%2bc%3d."), "lower [redacted].");
        assert_eq!(scrub("mixed jwt%2fAB%2Bc%3D."), "mixed [redacted].");
        assert_eq!(scrub("partly jwt/AB%2bc=."), "partly [redacted].");
        assert_eq!(scrub("all %6A%77%74%2F%41%42%2B%63%3D."), "all [redacted].");
        assert_eq!(scrub("not it: jwt/AB%2bd= or jwt%2gAB+c="), "not it: jwt/AB%2bd= or jwt%2gAB+c=");
        assert_eq!(scrub("jwt%2FAB%2Cc="), "jwt%2FAB%2Cc=", "an escape must decode to the secret's byte (%2C is ',', not '+')");
        assert_eq!(scrub("JWT/ab+C="), "JWT/ab+C=", "the secret's own letters keep their case");
        assert_eq!(scrub("ünïcode around jwt/AB+c= stays"), "ünïcode around [redacted] stays");
        assert_eq!(scrub("sk-SECRET twice sk-SECRET"), "[redacted] twice [redacted]");
        assert_eq!(scrub("nothing secret here"), "nothing secret here");
        register("");
        assert_eq!(scrub("an empty secret matches nothing"), "an empty secret matches nothing");
    }

    #[test]
    fn a_secret_with_its_own_percent_is_caught_raw_as_25_and_mixed() {
        // (a raw `%` in the text matches the secret's `%` and so does `%25`: both ways are followed)
        register("dummy%Sample%2F");
        assert_eq!(scrub("raw dummy%Sample%2F."), "raw [redacted].");
        assert_eq!(scrub("encoded dummy%25Sample%252F."), "encoded [redacted].");
        assert_eq!(scrub("mixed dummy%Sample%252F."), "mixed [redacted].");
        assert_eq!(scrub("mixed dummy%25Sample%2F."), "mixed [redacted].");
        assert_eq!(scrub("all %64%75%6d%6d%79%25%53ample%25%32%46."), "all [redacted].");
        assert_eq!(scrub("not it: dummy%2Sample%2F dummy%Sample/"), "not it: dummy%2Sample%2F dummy%Sample/");
        // (a long run of `%`s doesn't blow up: the reachable offsets stay few)
        let long = "%".repeat(5000);
        register(&long);
        assert_eq!(scrub(&"%25".repeat(5000)), "[redacted]");
    }

    #[test]
    fn overlapping_copies_are_redacted_as_one_span_and_leave_no_tail() {
        // (two secrets overlapping, one secret overlapping itself, and copies that only touch)
        register("abcdOV");
        register("dOVefg");
        assert_eq!(scrub("<abcdOVefg>"), "<[redacted]>");
        register("xQyx");
        assert_eq!(scrub("<xQyxQyx>"), "<[redacted]>");
        register("TOUCH1");
        register("TOUCH2");
        assert_eq!(scrub("<TOUCH1TOUCH2>"), "<[redacted]>");
        // (an overlap through an encoded byte: the second copy starts inside the first's escape-free part)
        assert_eq!(scrub("<abcd%4FVefg>"), "<[redacted]>");
        assert_eq!(scrub("apart: abcdOV, dOVefg."), "apart: [redacted], [redacted].");
        // (at one offset the longest copy wins: a shorter secret that is a prefix of a longer one mustn't end the span)
        register("PRE");
        register("PREfix-long");
        assert_eq!(scrub("<PREfix-long>"), "<[redacted]>");
    }

    #[test]
    fn a_json_escaped_copy_is_caught() {
        // (an error body in JSON may escape `/` as `\/`, `"` and `\` likewise, and any ASCII byte as `\u00XX`)
        register("jwt/J\"S\\N.x");
        assert_eq!(scrub("{\"m\":\"jwt\\/J\\\"S\\\\N.x\"}"), "{\"m\":\"[redacted]\"}");
        assert_eq!(scrub("u: \\u006a\\u0077\\u0074\\u002F\\u004a\\u0022S\\u005cN\\u002e\\u0078."), "u: [redacted].");
        assert_eq!(scrub("mixed jwt\\u002fJ\"S\\\\N.x."), "mixed [redacted].");
        assert_eq!(scrub("not it: jwt\\/J\\\"S\\N.y jwt\\u002gJ"), "not it: jwt\\/J\\\"S\\N.y jwt\\u002gJ");
    }

    #[test]
    fn a_secret_inside_a_longer_one_doesn_t_leave_the_longer_one_s_ends() {
        // (the longer is replaced first: a shorter-first order would leave "x[redacted]y", the longer one's ends)
        register("Qab");
        register("xQaby");
        assert_eq!(scrub("xQaby"), "[redacted]");
    }
}
