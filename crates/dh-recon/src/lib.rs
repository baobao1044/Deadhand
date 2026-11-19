//! AST-first reconnaissance: JavaScript/TypeScript and HTML surface extraction.
//!
//! The analyzer never sends source code to a model. It extracts routes, params,
//! sources, sinks, taint flows and secrets into ranked `Lead` records.

pub mod html;
pub mod js;

use std::time::Instant;

use chrono::Utc;
use serde_json::Value;
use sha2::{Digest, Sha256};

use dh_core::ids::{EngagementId, LeadId};
use dh_core::types::{Lead, LeadKind, SourceLoc};

#[derive(Debug, Clone)]
pub struct ReconReport {
    pub leads: Vec<Lead>,
    pub parse_error: Option<String>,
    pub bytes: usize,
    pub elapsed_ms: u64,
    pub language: String,
}

#[derive(Debug, Clone)]
pub(crate) struct LeadSpec {
    pub kind: LeadKind,
    pub value: String,
    pub offset: u32,
    pub confidence: f32,
    pub attrs: Value,
}

impl LeadSpec {
    pub(crate) fn new(
        kind: LeadKind,
        value: impl Into<String>,
        offset: u32,
        confidence: f32,
    ) -> Self {
        Self {
            kind,
            value: value.into(),
            offset,
            confidence,
            attrs: Value::Null,
        }
    }

    pub(crate) fn with_attrs(mut self, attrs: Value) -> Self {
        self.attrs = attrs;
        self
    }
}

pub fn analyze_js(engagement_id: EngagementId, source: &str, file: &str) -> ReconReport {
    let started = Instant::now();
    let (leads, parse_error) = js::analyze(engagement_id, source, file);
    ReconReport {
        leads,
        parse_error,
        bytes: source.len(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        language: if file.ends_with(".ts") || file.ends_with(".tsx") {
            "typescript".to_string()
        } else {
            "javascript".to_string()
        },
    }
}

pub fn analyze_html(engagement_id: EngagementId, html: &str, url: &str) -> ReconReport {
    let started = Instant::now();
    let (leads, parse_error) = html::analyze(engagement_id, html, url);
    ReconReport {
        leads,
        parse_error,
        bytes: html.len(),
        elapsed_ms: started.elapsed().as_millis() as u64,
        language: "html".to_string(),
    }
}

pub fn rank_leads(leads: &mut [Lead]) {
    leads.sort_by(|a, b| {
        let left = a.confidence * kind_weight(a.kind);
        let right = b.confidence * kind_weight(b.kind);
        right
            .partial_cmp(&left)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
}

fn kind_weight(kind: LeadKind) -> f32 {
    match kind {
        LeadKind::TaintFlow => 1.0,
        LeadKind::Secret => 0.95,
        LeadKind::Sink => 0.85,
        LeadKind::Parser => 0.75,
        LeadKind::StateFlow => 0.7,
        LeadKind::Route => 0.6,
        LeadKind::Param => 0.45,
        LeadKind::NativeService => 0.6,
        LeadKind::Tech => 0.25,
        LeadKind::Other => 0.3,
    }
}

pub(crate) fn build_lead(
    engagement_id: EngagementId,
    spec: LeadSpec,
    source: &str,
    file: &str,
) -> Lead {
    let location = source_loc(source, spec.offset, file);
    let value = truncate(&spec.value, 500);
    let dedupe_hash = dedupe_hash(spec.kind, &value, file, location.line, location.column);
    Lead {
        id: LeadId::new(),
        engagement_id,
        kind: spec.kind,
        value,
        location: Some(location),
        confidence: spec.confidence.clamp(0.0, 1.0),
        dedupe_hash,
        attrs: spec.attrs,
        created_at: Utc::now(),
    }
}

pub(crate) fn source_loc(source: &str, offset: u32, file: &str) -> SourceLoc {
    let offset = (offset as usize).min(source.len());
    let mut safe_offset = offset;
    while safe_offset > 0 && !source.is_char_boundary(safe_offset) {
        safe_offset -= 1;
    }
    let prefix = &source[..safe_offset];
    let line = prefix.bytes().filter(|byte| *byte == b'\n').count() as u32 + 1;
    let column = prefix
        .rsplit('\n')
        .next()
        .map(|line| line.chars().count() as u32 + 1)
        .unwrap_or(1);
    let start = safe_offset.saturating_sub(60);
    let mut start = start;
    while start > 0 && !source.is_char_boundary(start) {
        start -= 1;
    }
    let end = (safe_offset + 100).min(source.len());
    let mut end = end;
    while end < source.len() && !source.is_char_boundary(end) {
        end += 1;
    }
    SourceLoc {
        file: file.to_string(),
        line,
        column,
        snippet: source[start..end].replace('\n', " "),
    }
}

pub(crate) fn dedupe_hash(
    kind: LeadKind,
    value: &str,
    file: &str,
    line: u32,
    column: u32,
) -> String {
    let material = format!("{kind:?}|{value}|{file}|{line}|{column}");
    hex::encode(Sha256::digest(material.as_bytes()))
}

pub(crate) fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dh_core::types::LeadKind;

    #[test]
    fn extracts_fetch_route_and_body_parameter() {
        let source = r#"
            const id = new URLSearchParams(location.search).get("id");
            fetch(`/api/users/${id}`, {
                method: "POST",
                headers: {"Authorization": "Bearer abcdefghijklmnop"},
                body: JSON.stringify({name: "x"})
            });
        "#;
        let report = analyze_js(EngagementId::new(), source, "app.js");
        assert!(report.parse_error.is_none(), "{:?}", report.parse_error);
        assert!(report
            .leads
            .iter()
            .any(|lead| lead.kind == LeadKind::Route && lead.value.contains("/api/users/")));
        assert!(report
            .leads
            .iter()
            .any(|lead| lead.kind == LeadKind::Param && lead.value == "name"));
        assert!(report
            .leads
            .iter()
            .any(|lead| lead.kind == LeadKind::Secret));
    }

    #[test]
    fn extracts_dom_xss_sink_and_taint_flow() {
        let source = r#"
            const params = new URLSearchParams(location.search);
            const name = params.get("name");
            document.getElementById("out").innerHTML = name;
        "#;
        let report = analyze_js(EngagementId::new(), source, "inline.js");
        assert!(report.parse_error.is_none());
        assert!(report
            .leads
            .iter()
            .any(|lead| lead.kind == LeadKind::Sink && lead.value.contains("innerHTML")));
        assert!(report
            .leads
            .iter()
            .any(|lead| lead.kind == LeadKind::TaintFlow));
    }

    #[test]
    fn extracts_inline_script_from_html() {
        let html = r#"
            <html><head><title>App</title></head>
            <body>
              <form action="/login" method="post">
                <input name="username"><input name="password" type="password">
              </form>
              <script src="/static/app.js"></script>
              <script>fetch("/api/orders", {method: "POST"});</script>
              <button onclick="doThing()">go</button>
            </body></html>
        "#;
        let report = analyze_html(EngagementId::new(), html, "http://127.0.0.1:8088/");
        assert!(report
            .leads
            .iter()
            .any(|lead| lead.kind == LeadKind::Route && lead.value.contains("/login")));
        assert!(report
            .leads
            .iter()
            .any(|lead| lead.kind == LeadKind::Route && lead.value.contains("/static/app.js")));
        assert!(report
            .leads
            .iter()
            .any(|lead| lead.kind == LeadKind::Route && lead.value.contains("/api/orders")));
        assert!(report
            .leads
            .iter()
            .any(|lead| lead.kind == LeadKind::Sink && lead.value.contains("onclick")));
    }
}
