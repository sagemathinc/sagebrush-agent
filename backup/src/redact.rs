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
/// lowercase-encoded or a partly encoded copy are all caught.
pub fn scrub(text: &str) -> String {
    let s = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = text.to_string();
    for secret in s.iter() {
        out = replace_all(&out, secret.as_bytes());
    }
    out
}

/// The length of a copy of `secret` at the start of `t`, each byte either itself or `%` and two hex digits for it.
fn match_at(t: &[u8], secret: &[u8]) -> Option<usize> {
    let hex = |c: Option<&u8>| c.and_then(|&c| (c as char).to_digit(16));
    let mut i = 0;
    for &b in secret {
        if t.get(i) == Some(&b) {
            i += 1;
        } else if t.get(i) == Some(&b'%') && matches!((hex(t.get(i + 1)), hex(t.get(i + 2))), (Some(h), Some(l)) if h * 16 + l == u32::from(b)) {
            i += 3;
        } else {
            return None;
        }
    }
    Some(i)
}

/// `text` with every copy of `secret` (match_at) replaced by `[redacted]`. A copy starts and ends on a character
/// boundary (the secret is UTF-8, and an encoded byte is ASCII text), so the result is UTF-8 too.
fn replace_all(text: &str, secret: &[u8]) -> String {
    let t = text.as_bytes();
    let mut out = Vec::with_capacity(t.len());
    let mut i = 0;
    while i < t.len() {
        match match_at(&t[i..], secret) {
            Some(n) => {
                out.extend_from_slice(b"[redacted]");
                i += n;
            }
            None => {
                out.push(t[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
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
    fn a_secret_inside_a_longer_one_doesn_t_leave_the_longer_one_s_ends() {
        // (the longer is replaced first: a shorter-first order would leave "x[redacted]y", the longer one's ends)
        register("Qab");
        register("xQaby");
        assert_eq!(scrub("xQaby"), "[redacted]");
    }
}
