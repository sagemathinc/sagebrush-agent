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

/// [`scrub`], without waiting: `None` when the registry is locked (a panic while it was held, in this thread or
/// another). For a panic hook, which must never block on the lock a panicking scrub may hold.
#[allow(dead_code)] // (the sb-cloud CLI's panic hook calls it; the backup binary doesn't)
pub fn try_scrub(text: &str) -> Option<String> {
    match SECRETS.try_lock() {
        Ok(s) => Some(scrub_with(&s, text)),
        Err(std::sync::TryLockError::Poisoned(p)) => Some(scrub_with(&p.into_inner(), text)),
        Err(std::sync::TryLockError::WouldBlock) => None,
    }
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
mod tests {
    use super::*;

    #[test]
    fn try_scrub_never_waits_on_a_held_registry() {
        register("FAKETRYSCRUB7Q");
        let held = SECRETS.lock().unwrap();
        // (another thread, as a panic hook would run while the registry is held)
        let r = std::thread::spawn(|| try_scrub("x FAKETRYSCRUB7Q")).join().unwrap();
        assert_eq!(r, None, "try_scrub waited or ignored the lock");
        drop(held);
        // (other tests take the shared registry too, in parallel threads: once it is free, try_scrub answers, so retry
        //  until no one else holds it rather than expect it free on the first try)
        let r = (0..100_000).find_map(|_| try_scrub("x FAKETRYSCRUB7Q").or_else(|| { std::thread::yield_now(); None }));
        assert_eq!(r.as_deref(), Some("x [redacted]"));
    }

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
