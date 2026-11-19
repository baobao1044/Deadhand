use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};

use dh_core::types::{Lead, LeadKind};
use dh_distill::redact::redact;
use dh_recon::{analyze_html, analyze_js, rank_leads};

use crate::context::{ToolContext, ToolError, ToolOutput, ToolResult};
use crate::http::HttpSpec;
use crate::registry::Tool;

pub fn recon_tools() -> Vec<Arc<dyn Tool>> {
    vec![
        Arc::new(AstJsAnalyzeTool) as Arc<dyn Tool>,
        Arc::new(HtmlExtractTool) as Arc<dyn Tool>,
        Arc::new(LeadQueryTool) as Arc<dyn Tool>,
    ]
}

// ---------------------------------------------------------------------------
// ast_js_analyze
// ---------------------------------------------------------------------------

struct AstJsAnalyzeTool;

#[async_trait]
impl Tool for AstJsAnalyzeTool {
    fn name(&self) -> &'static str {
        "ast_js_analyze"
    }

    fn description(&self) -> &'static str {
        "Parse JavaScript/TypeScript with SWC and extract routes, parameters, sources, DOM sinks, taint flows, secrets and framework fingerprints. Provide either a URL to fetch or inline source. Returns ranked leads; raw source never reaches the model."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Script URL to fetch and analyze"},
                "source": {"type": "string", "description": "Inline JavaScript source"},
                "file": {"type": "string", "description": "File label for inline source"}
            }
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        analyze(ctx, args, AnalysisKind::JavaScript).await
    }
}

// ---------------------------------------------------------------------------
// html_extract
// ---------------------------------------------------------------------------

struct HtmlExtractTool;

#[async_trait]
impl Tool for HtmlExtractTool {
    fn name(&self) -> &'static str {
        "html_extract"
    }

    fn description(&self) -> &'static str {
        "Parse an HTML document (URL or inline source) and extract forms, parameters, links, script sources, inline event handlers, file-upload inputs and inline JavaScript leads. Returns ranked leads, not raw HTML."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Page URL to fetch and analyze"},
                "source": {"type": "string", "description": "Inline HTML source"},
                "file": {"type": "string", "description": "File label for inline source"}
            }
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        analyze(ctx, args, AnalysisKind::Html).await
    }
}

// ---------------------------------------------------------------------------
// lead_query
// ---------------------------------------------------------------------------

struct LeadQueryTool;

#[async_trait]
impl Tool for LeadQueryTool {
    fn name(&self) -> &'static str {
        "lead_query"
    }

    fn description(&self) -> &'static str {
        "Query stored reconnaissance leads, optionally filtered by kind (route, param, secret, sink, taint_flow, tech, other)."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "kind": {"type": "string"},
                "limit": {"type": "integer", "default": 50}
            }
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let limit = args
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(50)
            .clamp(1, 200) as usize;
        let kind_filter = match args.get("kind").and_then(Value::as_str) {
            Some(raw) => Some(
                serde_json::from_value::<LeadKind>(json!(raw))
                    .map_err(|error| ToolError::InvalidArgs(format!("kind: {error}")))?,
            ),
            None => None,
        };
        let leads = ctx.store.list_leads(ctx.engagement_id, limit * 3)?;
        let filtered: Vec<&Lead> = leads
            .iter()
            .filter(|lead| kind_filter.map(|kind| kind == lead.kind).unwrap_or(true))
            .take(limit)
            .collect();
        let json_leads: Vec<Value> = filtered.iter().copied().map(lead_json).collect();
        let summary = format!(
            "{} leads{}:\n{}",
            json_leads.len(),
            kind_filter
                .map(|kind| format!(" (kind {})", kind_label(kind)))
                .unwrap_or_default(),
            json_leads
                .iter()
                .take(12)
                .map(|lead| {
                    format!(
                        "- [{}] {}",
                        lead["kind"].as_str().unwrap_or("?"),
                        lead["value"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        );
        Ok(ToolOutput::ok(
            truncate(&summary, 4200),
            json!({"leads": json_leads, "count": json_leads.len()}),
        ))
    }
}

// ---------------------------------------------------------------------------
// Shared analysis
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum AnalysisKind {
    JavaScript,
    Html,
}

async fn analyze(ctx: &ToolContext, args: Value, kind: AnalysisKind) -> ToolResult<ToolOutput> {
    ctx.ensure_active()?;
    let inline = optional_str(&args, "source");
    let url = optional_str(&args, "url");
    let file = optional_str(&args, "file");

    let (source, label) = match (inline, url) {
        (Some(source), _) => {
            let label = file.unwrap_or_else(|| match kind {
                AnalysisKind::JavaScript => "inline.js".to_string(),
                AnalysisKind::Html => "inline.html".to_string(),
            });
            (source, label)
        }
        (None, Some(url)) => {
            let outcome = ctx.http.execute(ctx, &HttpSpec::get(url.clone())).await?;
            (outcome.body_text(), outcome.final_url)
        }
        (None, None) => {
            return Err(ToolError::InvalidArgs(
                "provide either url or source".to_string(),
            ))
        }
    };

    if source.trim().is_empty() {
        return Err(ToolError::InvalidArgs("empty source".to_string()));
    }

    let mut report = match kind {
        AnalysisKind::JavaScript => analyze_js(ctx.engagement_id, &source, &label),
        AnalysisKind::Html => analyze_html(ctx.engagement_id, &source, &label),
    };

    let mut inserted = 0_usize;
    for lead in &report.leads {
        if ctx.store.insert_lead(lead)? {
            inserted += 1;
        }
    }

    rank_leads(&mut report.leads);
    let counts = kind_counts(&report.leads);
    let top: Vec<Value> = report.leads.iter().take(25).map(lead_json).collect();

    let summary = format!(
        "{} analysis: {} leads ({} new) in {} ms, {} bytes{}\n{}\n{}",
        language_label(kind, &label),
        report.leads.len(),
        inserted,
        report.elapsed_ms,
        report.bytes,
        report
            .parse_error
            .as_ref()
            .map(|error| format!(", parse_error={}", truncate(error, 160)))
            .unwrap_or_default(),
        counts
            .iter()
            .map(|(kind, count)| format!("{kind}={count}"))
            .collect::<Vec<_>>()
            .join(" "),
        top.iter()
            .take(14)
            .map(|lead| {
                format!(
                    "- [{}] {} @ {} (conf {:.2})",
                    lead["kind"].as_str().unwrap_or("?"),
                    lead["value"].as_str().unwrap_or(""),
                    lead["location"].as_str().unwrap_or("?"),
                    lead["confidence"].as_f64().unwrap_or(0.0)
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    );

    ctx.store.append_event(
        ctx.engagement_id,
        &ctx.agent,
        "ast_analysis",
        &json!({
            "language": language_label(kind, &label),
            "file": label,
            "leads": report.leads.len(),
            "inserted": inserted,
            "counts": counts,
            "parse_error": report.parse_error,
            "elapsed_ms": report.elapsed_ms,
        }),
    )?;

    Ok(ToolOutput::ok(
        truncate(&summary, 4200),
        json!({
            "inserted": inserted,
            "leads": top,
            "counts": counts,
            "parse_error": report.parse_error,
            "elapsed_ms": report.elapsed_ms,
            "bytes": report.bytes,
        }),
    ))
}

fn language_label(kind: AnalysisKind, file: &str) -> &'static str {
    match kind {
        AnalysisKind::JavaScript if file.ends_with(".ts") || file.ends_with(".tsx") => "typescript",
        AnalysisKind::JavaScript => "javascript",
        AnalysisKind::Html => "html",
    }
}

fn kind_counts(leads: &[Lead]) -> serde_json::Map<String, Value> {
    let mut counts = serde_json::Map::new();
    for lead in leads {
        let key = kind_label(lead.kind).to_string();
        let current = counts.get(&key).and_then(Value::as_u64).unwrap_or(0);
        counts.insert(key, json!(current + 1));
    }
    counts
}

fn kind_label(kind: LeadKind) -> &'static str {
    match kind {
        LeadKind::Route => "route",
        LeadKind::Param => "param",
        LeadKind::Secret => "secret",
        LeadKind::Sink => "sink",
        LeadKind::TaintFlow => "taint_flow",
        LeadKind::NativeService => "native_service",
        LeadKind::Parser => "parser",
        LeadKind::StateFlow => "state_flow",
        LeadKind::Tech => "tech",
        LeadKind::Other => "other",
    }
}

fn lead_json(lead: &Lead) -> Value {
    let location = lead
        .location
        .as_ref()
        .map(|location| format!("{}:{}:{}", location.file, location.line, location.column));
    let (value, attrs) = if lead.kind == LeadKind::Secret {
        (
            mask_secret(&lead.value),
            json!({
                "pattern": lead.attrs.get("pattern").cloned().unwrap_or(Value::Null),
                "sensitive": true,
            }),
        )
    } else {
        (truncate(&lead.value, 300), lead.attrs.clone())
    };
    json!({
        "kind": kind_label(lead.kind),
        "value": value,
        "confidence": lead.confidence,
        "location": location,
        "snippet": lead
            .location
            .as_ref()
            .map(|location| truncate(&redact(&location.snippet), 200)),
        "attrs": attrs,
        "lead_id": lead.id,
    })
}

fn mask_secret(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    if chars.len() <= 8 {
        "[REDACTED]".to_string()
    } else {
        format!(
            "{}...{}",
            chars[..3].iter().collect::<String>(),
            chars[chars.len() - 2..].iter().collect::<String>()
        )
    }
}

fn optional_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|value| !value.trim().is_empty())
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}
