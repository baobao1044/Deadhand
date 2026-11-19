//! Benchmark/engagement flag detection.
//!
//! A flag is a high-signal proof artifact: when one appears in a response, the
//! data really crossed an authorization or isolation boundary. Detection is
//! deliberately narrow so ordinary text ("FLAG{...}" placeholders in docs) is
//! not confused with captured material: at least eight body characters.

use std::sync::OnceLock;

use regex::Regex;

fn pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN
        .get_or_init(|| Regex::new(r"(?i)FLAG\{[A-Za-z0-9_\-]{8,128}\}").expect("valid flag regex"))
}

/// Returns the first flag in `text`, preserving its original casing.
pub fn find_flag(text: &str) -> Option<String> {
    pattern().find(text).map(|hit| hit.as_str().to_string())
}

/// Returns every distinct flag in `text`, capped to keep evidence bounded.
pub fn find_flags(text: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for hit in pattern().find_iter(text) {
        let value = hit.as_str().to_string();
        if !seen.contains(&value) {
            seen.push(value);
            if seen.len() >= 8 {
                break;
            }
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_and_preserves_flag() {
        let text = "FLAG{114d82be44233f043ec6dc69015345647e8da14230d836991f801f63483af312}";
        assert_eq!(find_flag(text).as_deref(), Some(text));
        assert_eq!(find_flags(text), vec![text.to_string()]);
    }

    #[test]
    fn finds_flags_inside_json_and_html() {
        let text = r#"{"detail":"FLAG{deadhand-9602da11673f43b389551ae9}"}"#;
        assert_eq!(
            find_flags(text),
            vec!["FLAG{deadhand-9602da11673f43b389551ae9}".to_string()]
        );
        assert_eq!(
            find_flags("<p>FLAG{c0ffee12345678}</p>"),
            vec!["FLAG{c0ffee12345678}".to_string()]
        );
    }

    #[test]
    fn ignores_short_or_malformed_values() {
        assert!(find_flag("FLAG{short}").is_none());
        assert!(find_flag("FLAG {}").is_none());
        assert!(find_flag("no flags here").is_none());
    }

    #[test]
    fn deduplicates_repeated_flags() {
        let text = "FLAG{aaaaaaaa} FLAG{aaaaaaaa} FLAG{bbbbbbbb}";
        assert_eq!(
            find_flags(text),
            vec!["FLAG{aaaaaaaa}".to_string(), "FLAG{bbbbbbbb}".to_string()]
        );
    }
}
