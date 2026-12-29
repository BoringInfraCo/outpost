//! Deterministic fingerprint helper.
//!
//! Fingerprint = SHA-256(rule_id | rule_version | condition_identity). It is
//! stable across scans and excludes timestamps, severity and evidence text.

use sha2::{Digest, Sha256};

/// Compute the versioned fingerprint for a rule condition.
pub fn fingerprint(rule_id: &str, rule_version: u32, identity: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(rule_version.to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(identity.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Sanitize a bounded metadata label for evidence. Returns `None` for values
/// that look like absolute/home paths or contain control characters.
pub fn sanitize_label(label: &str) -> Option<String> {
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    if trimmed.starts_with('/') || trimmed.starts_with('~') || trimmed.starts_with('\\') {
        return None;
    }
    if trimmed.contains("..") || trimmed.contains('\\') || trimmed.contains("//") {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/' | '@' | ':' | '+'))
    {
        return None;
    }
    // Defense in depth: never pass through tokens that look like secret
    // material or synthetic canaries if a caller mislabels one as metadata.
    let lower = trimmed.to_ascii_lowercase();
    for marker in [
        "canary",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "bearer",
        "private_key",
        "begin",
        "sk-",
        "ghp_",
        "github_pat_",
    ] {
        if lower.contains(marker) {
            return None;
        }
    }
    Some(trimmed.to_string())
}

/// Sanitize bounded free-text (title/summary/advisory ids) by stripping control
/// characters and capping length. Never intended for untrusted display HTML.
pub fn sanitize_text(value: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in value.chars() {
        if ch.is_control() {
            continue;
        }
        if out.len() + ch.len_utf8() > max_bytes {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_changes_with_version_and_identity() {
        let a = fingerprint("rule.a", 1, "identity");
        let b = fingerprint("rule.a", 2, "identity");
        let c = fingerprint("rule.a", 1, "other");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a, fingerprint("rule.a", 1, "identity"));
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn sanitize_label_rejects_paths() {
        assert!(sanitize_label("project_root_0/.env").is_some());
        assert!(sanitize_label("ssh.id_ed25519").is_some());
        assert!(sanitize_label("/Users/dev/.ssh/id_rsa").is_none());
        assert!(sanitize_label("~/project/.env").is_none());
        assert!(sanitize_label("../secret").is_none());
        assert!(sanitize_label("bad\u{0007}label").is_none());
        assert!(sanitize_label("has space").is_none());
        assert!(sanitize_label(&"a".repeat(200)).is_none());
    }
}
