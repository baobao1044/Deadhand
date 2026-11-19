use std::str::FromStr;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};

use dh_core::types::{EvidenceKind, ParamLocation};
use dh_exec::RateLimiter;
use dh_fuzz::payloads::ProbeClass;
use dh_fuzz::request::{ParamTarget, RequestTemplate};
use dh_fuzz::{FuzzEngine, ProbeSpec};

use crate::context::{ToolContext, ToolError, ToolOutput, ToolResult};
use crate::registry::Tool;

pub fn fuzz_tools() -> Vec<Arc<dyn Tool>> {
    vec![Arc::new(ParamFuzzTool) as Arc<dyn Tool>]
}

struct ParamFuzzTool;

#[async_trait]
impl Tool for ParamFuzzTool {
    fn name(&self) -> &'static str {
        "param_fuzz"
    }

    fn description(&self) -> &'static str {
        "Run a deterministic differential micro-fuzz against one parameter: baseline sampling, payload matrix, status/length/timing/similarity/reflection deltas, repeatability gating and a strong-signal hint. This replaces sending individual payloads through the model."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Request URL, including any fixed parameters"},
                "method": {"type": "string", "default": "GET"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"type": "string"},
                "param": {"type": "string", "description": "Parameter to fuzz"},
                "location": {
                    "type": "string",
                    "enum": ["query", "body", "json", "header", "cookie", "path"],
                    "default": "query"
                },
                "class": {
                    "type": "string",
                    "enum": ["sql_bool", "sql_time", "sql_error", "xss", "traversal", "ssti", "cmd", "nosql", "redirect", "ssrf", "authz_object", "authz_function"]
                },
                "trials": {"type": "integer", "default": 5},
                "concurrency": {"type": "integer", "default": 16}
            },
            "required": ["url", "param", "class"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let url = required_str(&args, "url")?;
        let method = optional_str(&args, "method").unwrap_or_else(|| "GET".to_string());
        let param = required_str(&args, "param")?;
        let class_raw = required_str(&args, "class")?;
        let class = ProbeClass::from_str(&class_raw)
            .map_err(|error| ToolError::InvalidArgs(format!("class: {error}")))?;
        let location = match optional_str(&args, "location")
            .unwrap_or_else(|| "query".to_string())
            .to_ascii_lowercase()
            .as_str()
        {
            "query" => ParamLocation::Query,
            "body" => ParamLocation::Body,
            "json" => ParamLocation::Json,
            "header" => ParamLocation::Header,
            "cookie" => ParamLocation::Cookie,
            "path" => ParamLocation::Path,
            other => {
                return Err(ToolError::InvalidArgs(format!(
                    "unknown parameter location: {other}"
                )))
            }
        };
        let headers = parse_headers(args.get("headers"))?;
        let body = optional_str(&args, "body");
        let trials = args
            .get("trials")
            .and_then(Value::as_u64)
            .map(|value| value as u8)
            .unwrap_or(ctx.fuzz.trials);
        let concurrency = args
            .get("concurrency")
            .and_then(Value::as_u64)
            .map(|value| value as usize)
            .unwrap_or(ctx.fuzz.concurrency);

        let template = RequestTemplate {
            method,
            url,
            headers,
            body,
        };
        let target = ParamTarget::new(param.clone(), location);
        let mut spec = ProbeSpec::new(template, target, class)
            .with_trials(trials)
            .with_concurrency(concurrency)
            .with_oob(ctx.oob.is_some());
        spec.max_requests = ctx.fuzz.max_requests_per_tool;
        spec.budget_ms = ctx.fuzz.budget_ms;

        let limiter = Arc::new(RateLimiter::new(ctx.fuzz.requests_per_second));
        let mut engine = FuzzEngine::new(
            ctx.scope.clone(),
            limiter,
            ctx.budget.clone(),
            ctx.fuzz.clone(),
        )
        .map_err(|error| ToolError::Internal(format!("fuzz engine: {error}")))?;
        if let Some(oob) = &ctx.oob {
            engine = engine.with_oob(oob.clone());
        }

        let report = engine
            .probe(ctx.engagement_id, &spec)
            .await
            .map_err(|error| ToolError::Internal(format!("probe failed: {error}")))?;

        let evidence = ctx.store_evidence(
            EvidenceKind::HttpTranscript,
            "probe",
            json!({
                "class": report.class.label(),
                "vuln_class": report.vuln_class,
                "requests": report.requests,
                "top_signal": report.top_signals.first().map(|signal| signal.kind.clone()),
            }),
            &serde_json::to_value(&report)
                .map_err(|error| ToolError::Internal(error.to_string()))?,
            None,
        )?;

        ctx.store.append_event(
            ctx.engagement_id,
            &ctx.agent,
            "probe_completed",
            &json!({
                "class": report.class.label(),
                "param": param,
                "requests": report.requests,
                "signals": report.top_signals,
                "oracle_hint": report.oracle_hint,
                "elapsed_ms": report.elapsed_ms,
            }),
        )?;

        let mut text = report.summary();
        text.push_str(&format!("\nevidence: {}", evidence.path));

        let variants: Vec<Value> = report
            .variants
            .iter()
            .take(40)
            .map(|variant| {
                json!({
                    "payload_id": variant.payload_id,
                    "pair_id": variant.pair_id,
                    "truth": variant.truth,
                    "status": variant.status,
                    "length": variant.length,
                    "time_ms": variant.time_ms.round(),
                    "repeatability": variant.repeatability,
                    "signals": variant.signals.iter().map(|signal| json!({
                        "kind": signal.kind,
                        "score": signal.score,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();

        let data = json!({
            "class": report.class.label(),
            "vuln_class": report.vuln_class,
            "baseline": report.baseline,
            "top_signals": report.top_signals,
            "oracle_hint": report.oracle_hint,
            "variants": variants,
            "notes": report.notes,
            "requests": report.requests,
            "elapsed_ms": report.elapsed_ms,
            "evidence": evidence.path,
        });

        Ok(ToolOutput::ok(truncate(&text, 4200), data).with_evidence(evidence))
    }
}

fn parse_headers(value: Option<&Value>) -> ToolResult<Vec<(String, String)>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(map) = value.as_object() else {
        return Err(ToolError::InvalidArgs(
            "headers must be an object".to_string(),
        ));
    };
    let mut headers = Vec::with_capacity(map.len());
    for (name, value) in map {
        let value = value
            .as_str()
            .ok_or_else(|| ToolError::InvalidArgs(format!("header {name} must be a string")))?;
        headers.push((name.clone(), value.to_string()));
    }
    Ok(headers)
}

fn required_str(args: &Value, key: &str) -> ToolResult<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| ToolError::InvalidArgs(format!("missing string field '{key}'")))
}

fn optional_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|value| !value.is_empty())
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}
