//! Deterministic response distillation and anomaly scoring.
//!
//! The distiller is the replacement for a local language model: it turns
//! large HTTP responses into a compact structural summary plus a small
//! anomaly snippet. It never calls a model and never needs a GPU.

pub mod redact;
pub mod signatures;
pub mod simhash;

use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

use regex::Regex;
use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::redact::redact;
use crate::signatures::{detect_error, error_offset};
use crate::simhash::{normalized_distance, simhash64};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentKind {
    Json,
    Html,
    Text,
    Binary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Anomaly {
    pub kind: String,
    pub detail: String,
    pub weight: f32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Distilled {
    pub kind: ContentKind,
    pub status: u16,
    pub title: Option<String>,
    pub summary: String,
    pub snippet: String,
    pub schema_keys: Vec<String>,
    pub simhash: u64,
    pub length: usize,
    pub entropy: f32,
    pub error_signature: Option<String>,
    pub anomalies: Vec<Anomaly>,
    pub score: f32,
    pub bytes_in: usize,
    pub bytes_out: usize,
    pub token_estimate: usize,
}

pub struct Distiller {
    max_snippet_chars: usize,
    max_summary_chars: usize,
}

impl Default for Distiller {
    fn default() -> Self {
        Self::new()
    }
}

impl Distiller {
    pub fn new() -> Self {
        Self {
            max_snippet_chars: 1024,
            max_summary_chars: 4096,
        }
    }

    pub fn with_limits(max_snippet_chars: usize, max_summary_chars: usize) -> Self {
        Self {
            max_snippet_chars,
            max_summary_chars,
        }
    }

    pub fn distill(&self, status: u16, headers: &[(String, String)], body: &[u8]) -> Distilled {
        self.distill_with_baseline(status, headers, body, None)
    }

    pub fn distill_with_baseline(
        &self,
        status: u16,
        headers: &[(String, String)],
        body: &[u8],
        baseline: Option<&Distilled>,
    ) -> Distilled {
        let content_type = header_value(headers, "content-type").unwrap_or_default();
        let kind = detect_kind(&content_type, body);
        let bytes_in = body.len();

        let (title, text, summary, schema_keys) = match kind {
            ContentKind::Json => self.summarize_json(body),
            ContentKind::Html => self.summarize_html(body),
            ContentKind::Text => self.summarize_text(body),
            ContentKind::Binary => summarize_binary(body),
        };

        let summary = truncate_chars(&redact(&summary), self.max_summary_chars);
        let error = detect_error(&text);
        let snippet_raw = match error_offset(&text) {
            Some(offset) => snippet_around(&text, offset, self.max_snippet_chars / 2),
            None => truncate_chars(&text, self.max_snippet_chars),
        };
        let snippet = truncate_chars(&redact(&snippet_raw), self.max_snippet_chars);

        let mut anomalies = Vec::new();
        if let Some((name, matched)) = &error {
            anomalies.push(Anomaly {
                kind: "error_signature".to_string(),
                detail: format!("{name}: {matched}"),
                weight: 0.45,
            });
        }

        if let Some(base) = baseline {
            if base.kind != kind {
                anomalies.push(Anomaly {
                    kind: "content_type_changed".to_string(),
                    detail: format!("{:?} -> {:?}", base.kind, kind),
                    weight: 0.2,
                });
            }
            if base.status != status {
                anomalies.push(Anomaly {
                    kind: "status_changed".to_string(),
                    detail: format!("{} -> {status}", base.status),
                    weight: 0.25,
                });
            }
            let known: BTreeSet<&str> = base.schema_keys.iter().map(String::as_str).collect();
            let new_keys: Vec<&str> = schema_keys
                .iter()
                .map(String::as_str)
                .filter(|key| !known.contains(key))
                .take(12)
                .collect();
            if !new_keys.is_empty() {
                anomalies.push(Anomaly {
                    kind: "new_structure".to_string(),
                    detail: new_keys.join(", "),
                    weight: (0.08 * new_keys.len() as f32).min(0.35),
                });
            }
            let distance = normalized_distance(base.simhash, simhash64(&text));
            if distance > 0.2 {
                anomalies.push(Anomaly {
                    kind: "content_shift".to_string(),
                    detail: format!("simhash distance {distance:.2}"),
                    weight: (distance * 0.5).min(0.3),
                });
            }
            let ratio = (bytes_in as f32 + 1.0) / (base.length as f32 + 1.0);
            if ratio > 1.6 || ratio < 0.62 {
                anomalies.push(Anomaly {
                    kind: "length_shift".to_string(),
                    detail: format!("{:.2}x baseline", ratio),
                    weight: 0.12,
                });
            }
            if let Some((name, _)) = &error {
                let known_error = base
                    .error_signature
                    .as_deref()
                    .map(|existing| existing == *name)
                    .unwrap_or(false);
                if !known_error {
                    anomalies.push(Anomaly {
                        kind: "new_error".to_string(),
                        detail: name.to_string(),
                        weight: 0.2,
                    });
                }
            }
        }

        let raw_score = anomalies.iter().map(|a| a.weight).sum::<f32>();
        let score = if raw_score.is_finite() && raw_score > 0.0 {
            raw_score.min(1.0)
        } else {
            0.0
        };

        Distilled {
            kind,
            status,
            title,
            summary: summary.clone(),
            snippet: snippet.clone(),
            schema_keys,
            simhash: simhash64(&text),
            length: bytes_in,
            entropy: shannon_entropy(body),
            error_signature: error.map(|(name, _)| name.to_string()),
            anomalies,
            score,
            bytes_in,
            bytes_out: summary.len() + snippet.len(),
            token_estimate: (summary.len() + snippet.len()) / 4,
        }
    }

    fn summarize_json(&self, body: &[u8]) -> (Option<String>, String, String, Vec<String>) {
        let value: Value = match serde_json::from_slice(body) {
            Ok(value) => value,
            Err(_) => return self.summarize_text(body),
        };
        let mut shape = String::new();
        let mut keys = Vec::new();
        json_shape(&value, 0, &mut shape, &mut keys, "$");
        let mut samples = Vec::new();
        json_samples(&value, "$", &mut samples, 25);
        let title = value
            .get("title")
            .or_else(|| value.get("name"))
            .and_then(|v| v.as_str())
            .map(|s| truncate_chars(s, 120));
        let text = format!("{shape} {}", samples.join(" | "));
        let summary = format!(
            "JSON {} keys\nshape: {}\nsamples: {}",
            keys.len(),
            truncate_chars(&shape, 1600),
            samples.join(" | ")
        );
        (title, text, summary, keys)
    }

    fn summarize_html(&self, body: &[u8]) -> (Option<String>, String, String, Vec<String>) {
        let raw = String::from_utf8_lossy(body);
        let raw_document = Html::parse_document(&raw);
        let cleaned = strip_scripts(&raw);
        let document = Html::parse_document(&cleaned);

        let title = select_first_text(&document, "title").map(|s| truncate_chars(&s, 160));
        let text = normalize_ws(&document.root_element().text().collect::<Vec<_>>().join(" "));
        let text = truncate_chars(&text, 20_000);

        let mut forms = Vec::new();
        let mut keys = Vec::new();
        if let Some(form_sel) = selector("form") {
            for form in document.select(&form_sel).take(20) {
                let action = form.value().attr("action").unwrap_or("");
                let method = form
                    .value()
                    .attr("method")
                    .unwrap_or("GET")
                    .to_ascii_uppercase();
                let mut inputs = Vec::new();
                if let Some(input_sel) = selector("input,select,textarea") {
                    for input in form.select(&input_sel).take(30) {
                        if let Some(name) = input.value().attr("name").filter(|n| !n.is_empty()) {
                            inputs.push(name.to_string());
                        }
                    }
                }
                keys.push(format!("form:{method} {action}"));
                forms.push(format!(
                    "{method} {} inputs=[{}]",
                    if action.is_empty() { "(self)" } else { action },
                    inputs.join(",")
                ));
            }
        }

        let mut links = Vec::new();
        if let Some(link_sel) = selector("a[href]") {
            for link in document.select(&link_sel) {
                if let Some(href) = link.value().attr("href") {
                    if !href.starts_with('#') && !href.is_empty() {
                        links.push(truncate_chars(href, 160));
                    }
                }
                if links.len() >= 30 {
                    break;
                }
            }
        }
        for link in &links {
            keys.push(format!("link:{link}"));
        }

        let mut scripts = Vec::new();
        if let Some(script_sel) = selector("script[src]") {
            for script in raw_document.select(&script_sel) {
                if let Some(src) = script.value().attr("src") {
                    scripts.push(truncate_chars(src, 160));
                }
            }
        }
        for src in &scripts {
            keys.push(format!("script:{src}"));
        }

        let summary = format!(
            "HTML title={:?}\nforms: {}\nscripts: {}\nlinks: {}\ntext: {}",
            title.as_deref().unwrap_or(""),
            forms.join(" | "),
            scripts.join(" | "),
            links.len(),
            truncate_chars(&text, 1800)
        );
        let text_for_hash = format!("{text} {} {}", forms.join(" "), links.join(" "));
        (title, text_for_hash, summary, keys)
    }

    fn summarize_text(&self, body: &[u8]) -> (Option<String>, String, String, Vec<String>) {
        let raw = String::from_utf8_lossy(body);
        let text = normalize_ws(&raw);
        let terms = top_terms(&text, 10);
        let keys = terms
            .iter()
            .map(|(term, count)| format!("term:{term}={count}"))
            .collect();
        let summary = format!(
            "text {} bytes, entropy {:.2}\nterms: {}\n{}",
            body.len(),
            shannon_entropy(body),
            terms
                .iter()
                .map(|(term, count)| format!("{term}({count})"))
                .collect::<Vec<_>>()
                .join(" "),
            truncate_chars(&text, 1800)
        );
        (None, text, summary, keys)
    }
}

fn summarize_binary(body: &[u8]) -> (Option<String>, String, String, Vec<String>) {
    let magic: String = body
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let ascii: String = body
        .iter()
        .take(256)
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            }
        })
        .collect();
    let summary = format!(
        "binary {} bytes\nmagic: {magic}\nascii: {}",
        body.len(),
        truncate_chars(&ascii, 240)
    );
    (
        None,
        summary.clone(),
        summary,
        vec![format!("magic:{magic}")],
    )
}

fn detect_kind(content_type: &str, body: &[u8]) -> ContentKind {
    let content_type = content_type.to_ascii_lowercase();
    if content_type.contains("json") || looks_like_json(body) {
        return ContentKind::Json;
    }
    if content_type.contains("html") || content_type.contains("xml") {
        return ContentKind::Html;
    }
    if content_type.starts_with("text/")
        || content_type.contains("javascript")
        || content_type.contains("x-www-form-urlencoded")
    {
        return ContentKind::Text;
    }
    if content_type.starts_with("image/")
        || content_type.contains("octet-stream")
        || content_type.contains("pdf")
        || body.iter().take(512).any(|byte| *byte == 0)
    {
        return ContentKind::Binary;
    }
    if body.iter().take(256).any(|byte| *byte == 0) {
        ContentKind::Binary
    } else {
        ContentKind::Text
    }
}

fn looks_like_json(body: &[u8]) -> bool {
    let trimmed = body
        .iter()
        .skip_while(|byte| byte.is_ascii_whitespace())
        .take(8)
        .copied()
        .collect::<Vec<_>>();
    matches!(trimmed.first().copied(), Some(b'{' | b'['))
        && serde_json::from_slice::<Value>(body).is_ok()
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.clone())
}

fn selector(value: &str) -> Option<Selector> {
    Selector::parse(value).ok()
}

fn select_first_text(document: &Html, css: &str) -> Option<String> {
    let selector = selector(css)?;
    let element = document.select(&selector).next()?;
    Some(normalize_ws(&element.text().collect::<Vec<_>>().join(" ")))
}

fn json_shape(value: &Value, depth: usize, out: &mut String, keys: &mut Vec<String>, path: &str) {
    if depth > 5 || out.len() > 2400 {
        out.push_str("...");
        return;
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(_) => out.push_str("bool"),
        Value::Number(_) => out.push_str("num"),
        Value::String(s) => {
            out.push_str("str");
            if !s.is_empty() && out.len() < 600 {
                out.push('(');
                out.push_str(&truncate_chars(s, 24));
                out.push(')');
            }
        }
        Value::Array(items) => {
            out.push('[');
            out.push_str(&items.len().to_string());
            out.push(']');
            out.push('<');
            if let Some(first) = items.first() {
                json_shape(first, depth + 1, out, keys, &format!("{path}[]"));
            }
            out.push('>');
            for item in items.iter().take(50) {
                json_shape(item, depth + 1, out, keys, &format!("{path}[]"));
            }
        }
        Value::Object(map) => {
            out.push('{');
            for (written, (key, child)) in map.iter().enumerate() {
                if written >= 40 {
                    out.push_str(",...");
                    break;
                }
                if written > 0 {
                    out.push(',');
                }
                out.push_str(key);
                out.push(':');
                keys.push(format!("{path}.{key}"));
                json_shape(child, depth + 1, out, keys, &format!("{path}.{key}"));
            }
            out.push('}');
        }
    }
}

fn json_samples(value: &Value, path: &str, out: &mut Vec<String>, limit: usize) {
    if out.len() >= limit {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, child) in map.iter().take(20) {
                json_samples(child, &format!("{path}.{key}"), out, limit);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().take(5).enumerate() {
                json_samples(child, &format!("{path}[{index}]"), out, limit);
            }
        }
        Value::String(s) => out.push(format!("{path}={}", truncate_chars(s, 80))),
        Value::Number(n) => out.push(format!("{path}={n}")),
        Value::Bool(b) => out.push(format!("{path}={b}")),
        Value::Null => out.push(format!("{path}=null")),
    }
}

fn strip_scripts(html: &str) -> String {
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    let regex = SCRIPT_RE.get_or_init(|| {
        Regex::new(
            r"(?is)<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>|<noscript\b[^>]*>.*?</noscript\s*>",
        )
        .expect("valid script regex")
    });
    regex.replace_all(html, " ").to_string()
}

fn normalize_ws(text: &str) -> String {
    static WS_RE: OnceLock<Regex> = OnceLock::new();
    let regex = WS_RE.get_or_init(|| Regex::new(r"\s+").expect("valid whitespace regex"));
    regex.replace_all(text, " ").trim().to_string()
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

fn snippet_around(text: &str, offset: usize, radius: usize) -> String {
    let radius = radius.max(64);
    let mut start = offset.saturating_sub(radius);
    while start > 0 && !text.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (offset + radius).min(text.len());
    while end < text.len() && !text.is_char_boundary(end) {
        end += 1;
    }
    text[start..end].to_string()
}

fn shannon_entropy(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for byte in bytes {
        counts[*byte as usize] += 1;
    }
    let total = bytes.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let probability = count as f64 / total;
            entropy -= probability * probability.log2();
        }
    }
    (entropy / 8.0) as f32
}

fn top_terms(text: &str, limit: usize) -> Vec<(String, u32)> {
    let mut counts: HashMap<String, u32> = HashMap::new();
    for token in text.split(|c: char| !c.is_alphanumeric()) {
        let token = token.to_lowercase();
        if token.len() < 3 || STOP_WORDS.contains(&token.as_str()) {
            continue;
        }
        *counts.entry(token).or_insert(0) += 1;
    }
    let mut terms: Vec<(String, u32)> = counts.into_iter().collect();
    terms.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    terms.truncate(limit);
    terms
}

const STOP_WORDS: &[&str] = &[
    "the", "and", "for", "with", "that", "this", "from", "your", "you", "are", "was", "were",
    "have", "has", "not", "but", "all", "can", "will", "our", "their", "they", "http", "https",
    "div", "span", "class", "href", "src", "true", "false", "null",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(content_type: &str) -> Vec<(String, String)> {
        vec![("content-type".to_string(), content_type.to_string())]
    }

    #[test]
    fn json_is_compacted_and_structured() {
        let mut users = Vec::new();
        for index in 0..200 {
            users.push(serde_json::json!({
                "id": index,
                "name": format!("user {index}"),
                "email": format!("user{index}@example.com"),
                "roles": ["user", "viewer"]
            }));
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "users": users,
            "total": 200,
            "page": 1
        }))
        .unwrap();
        let distilled = Distiller::new().distill(200, &headers("application/json"), &body);
        assert_eq!(distilled.kind, ContentKind::Json);
        assert!(distilled.schema_keys.iter().any(|k| k.contains("users")));
        assert!(distilled.bytes_out < distilled.bytes_in / 2);
        assert!(distilled.summary.contains("total"));
    }

    #[test]
    fn html_extracts_forms_and_drops_scripts() {
        let body = br#"<html><head><title>Login</title><script>evil()</script><script src="/app.js"></script></head>
            <body><form action="/login" method="post">
            <input name="username"><input name="password" type="password">
            </form><a href="/home">Home</a><p>Welcome back</p></body></html>"#;
        let distilled = Distiller::new().distill(200, &headers("text/html"), body);
        assert_eq!(distilled.kind, ContentKind::Html);
        assert_eq!(distilled.title.as_deref(), Some("Login"));
        assert!(distilled.summary.contains("username"));
        assert!(distilled.summary.contains("/login"));
        assert!(!distilled.summary.contains("evil()"));
        assert!(distilled
            .schema_keys
            .iter()
            .any(|key| key.contains("script:")));
        assert!(distilled.snippet.contains("Welcome back"));
    }

    #[test]
    fn new_json_key_is_an_anomaly() {
        let distiller = Distiller::new();
        let base = distiller.distill(200, &headers("application/json"), br#"{"a":1,"b":2}"#);
        let changed = distiller.distill_with_baseline(
            200,
            &headers("application/json"),
            br#"{"a":1,"b":2,"admin":true}"#,
            Some(&base),
        );
        assert!(changed.anomalies.iter().any(|a| a.kind == "new_structure"));
        assert!(changed.score > 0.0);
    }

    #[test]
    fn error_signature_is_detected_and_redacted() {
        let body = b"Traceback (most recent call last):\n  File \"app.py\", line 3\nAuthorization: Bearer supersecrettoken123";
        let distilled = Distiller::new().distill(500, &headers("text/plain"), body);
        assert_eq!(
            distilled.error_signature.as_deref(),
            Some("python_traceback")
        );
        assert!(!distilled.snippet.contains("supersecrettoken123"));
        assert!(distilled.snippet.contains("[REDACTED]"));
    }

    #[test]
    fn binary_body_is_previewed_not_dumped() {
        let body = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let distilled = Distiller::new().distill(200, &headers("image/png"), body);
        assert_eq!(distilled.kind, ContentKind::Binary);
        assert!(distilled.summary.contains("magic:"));
        assert!(distilled.bytes_out < 500);
    }
}
