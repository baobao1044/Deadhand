//! Secret redaction for logs, snippets and evidence previews.

use std::sync::OnceLock;

use regex::Regex;

fn rules() -> &'static [(Regex, &'static str)] {
    static RULES: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            (
                Regex::new(
                    r"(?i)\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key|api[_-]?key|access[_-]?token|refresh[_-]?token|password|passwd|secret)\b\s*[:=]\s*[^\r\n,;]{1,512}",
                )
                .expect("valid redaction regex"),
                "$1: [REDACTED]",
            ),
            (
                Regex::new(
                    r#"(?i)"(admin[_-]?token|api[_-]?key|secret[_-]?key|secret|access[_-]?token|auth[_-]?token|password|token)"\s*:\s*"[^"\r\n]{4,200}""#,
                )
                .expect("valid json redaction regex"),
                "\"$1\":\"[REDACTED]\"",
            ),
            (
                Regex::new(
                    r#"(?i)\\"(admin[_-]?token|api[_-]?key|secret[_-]?key|secret|access[_-]?token|auth[_-]?token|password|token)\\"\s*:\s*\\"[^"\\\r\n]{4,200}\\""#,
                )
                .expect("valid escaped json redaction regex"),
                "\\\"$1\\\":\\\"[REDACTED]\\\"",
            ),
            (
                Regex::new(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}").expect("valid regex"),
                "Bearer [REDACTED]",
            ),
            (
                Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
                    .expect("valid regex"),
                "[REDACTED_JWT]",
            ),
            (
                Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("valid regex"),
                "[REDACTED_AWS_KEY]",
            ),
            (
                Regex::new(
                    r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                )
                .expect("valid regex"),
                "[REDACTED_PRIVATE_KEY]",
            ),
        ]
    })
}

pub fn redact(text: &str) -> String {
    let mut output = text.to_string();
    for (regex, replacement) in rules() {
        output = regex.replace_all(&output, *replacement).to_string();
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_authorization_headers() {
        let text = "GET / HTTP/1.1\r\nAuthorization: Bearer abcdefghijklmnop\r\nCookie: sid=xyz";
        let redacted = redact(text);
        assert!(!redacted.contains("abcdefghijklmnop"));
        assert!(!redacted.contains("sid=xyz"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_json_secrets() {
        let text = r#"{"ADMIN_TOKEN":"lab-admin-token-9f42","DEBUG":"true"}"#;
        let redacted = redact(text);
        assert!(!redacted.contains("lab-admin-token-9f42"), "{redacted}");
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn redacts_escaped_json_secrets() {
        let text = r#"{"body_preview":"{\"token\":\"lab-admin-token-9f42\"}"}"#;
        let redacted = redact(text);
        assert!(!redacted.contains("lab-admin-token-9f42"), "{redacted}");
    }

    #[test]
    fn redacts_jwt_and_aws_keys() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnopqrstuvwxyz";
        let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        let text = format!("token={jwt} key={aws}");
        let redacted = redact(&text);
        assert!(!redacted.contains(jwt));
        assert!(!redacted.contains(&aws));
    }
}
