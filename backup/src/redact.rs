//! The destination's secret values (the secret access key, a temporary credential's session token) kept out of
//! everything the binary prints. An S3 error body is copied into a failure's message and into the library's log, and an
//! endpoint (or anything between) may echo the request's headers into it: AWS's SignatureDoesNotMatch echoes the
//! canonical request, token included. So every secret is replaced by `[redacted]`, exactly, in the result's message
//! (main.rs) and in each log line (logcap.rs), before either is cut to length.

use std::sync::Mutex;

static SECRETS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Keep `secret` out of the output from now on, as written and percent-encoded (a token's `/`, `+` and `=` are encoded
/// wherever it travels in a URL).
pub fn register(secret: &str) {
    if secret.is_empty() {
        return;
    }
    let mut s = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
    for form in [secret.to_string(), percent_encoded(secret)] {
        if !s.contains(&form) {
            s.push(form);
        }
    }
    // (the longest first, so a secret that contains another is replaced whole)
    s.sort_by_key(|f| std::cmp::Reverse(f.len()));
}

/// `text` with every registered secret replaced by `[redacted]`.
pub fn scrub(text: &str) -> String {
    let s = SECRETS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = text.to_string();
    for secret in s.iter() {
        if out.contains(secret.as_str()) {
            out = out.replace(secret.as_str(), "[redacted]");
        }
    }
    out
}

/// RFC 3986 percent-encoding of everything but the unreserved characters.
fn percent_encoded(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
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
