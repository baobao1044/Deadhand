use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use futures::stream::{self, StreamExt};
use serde_json::{json, Value};
use tokio::net::TcpStream;

use dh_core::cvss::Cvss31;
use dh_core::ids::{EndpointId, FindingId};
use dh_core::types::{
    AssetKind, EvidenceKind, Finding, FindingStatus, Param, ParamLocation, Severity, VulnClass,
};
use dh_distill::redact::redact;
use dh_exec::{find_on_path, CommandDecision, CommandSpec};

use crate::context::{ToolContext, ToolError, ToolOutput, ToolResult};
use crate::http::HttpSpec;
use crate::registry::Tool;

pub fn all_tools() -> Vec<Arc<dyn Tool>> {
    let mut tools: Vec<Arc<dyn Tool>> = vec![
        Arc::new(HttpRequestTool) as Arc<dyn Tool>,
        Arc::new(HttpBatchTool) as Arc<dyn Tool>,
        Arc::new(ListEndpointsTool) as Arc<dyn Tool>,
        Arc::new(DnsLookupTool) as Arc<dyn Tool>,
        Arc::new(PortScanTool) as Arc<dyn Tool>,
        Arc::new(ShellTool) as Arc<dyn Tool>,
        Arc::new(RecordEndpointTool) as Arc<dyn Tool>,
        Arc::new(GraphNoteTool) as Arc<dyn Tool>,
        Arc::new(SubmitHypothesisTool) as Arc<dyn Tool>,
        Arc::new(FinishTool) as Arc<dyn Tool>,
    ];
    tools.extend(crate::recon::recon_tools());
    tools.extend(crate::graph_tool::graph_tools());
    tools.extend(crate::fuzz_tool::fuzz_tools());
    tools
}

// ---------------------------------------------------------------------------
// http_request
// ---------------------------------------------------------------------------

struct HttpRequestTool;

#[async_trait]
impl Tool for HttpRequestTool {
    fn name(&self) -> &'static str {
        "http_request"
    }

    fn description(&self) -> &'static str {
        "Send an HTTP request to an in-scope URL. Maintains a shared cookie jar across calls (multi-step login), returns status, headers, elapsed time, a bounded body preview, a structural summary, anomaly score, and a captured flag when present."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "method": {"type": "string", "description": "HTTP method", "default": "GET"},
                "url": {"type": "string", "description": "Absolute URL inside the engagement scope"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"type": "string", "description": "Request body"},
                "follow_redirects": {"type": "boolean", "default": false, "description": "Follow 3xx responses; leave false to inspect Location and Set-Cookie"},
                "use_session": {"type": "boolean", "default": true, "description": "Send and update the shared cookie jar"},
                "body_limit": {"type": "integer", "default": 4000, "description": "Maximum body characters to return (max 20000)"},
                "record_evidence": {"type": "boolean", "default": true}
            },
            "required": ["url"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let url = required_str(&args, "url")?;
        let method = optional_str(&args, "method")
            .unwrap_or_else(|| "GET".to_string())
            .to_ascii_uppercase();
        if ctx.mode == dh_core::types::RunMode::ReadOnly
            && !matches!(method.as_str(), "GET" | "HEAD" | "OPTIONS")
        {
            return Err(ToolError::Denied(format!(
                "{method} is not allowed in readonly mode"
            )));
        }
        let mut headers = parse_headers(args.get("headers"))?;
        let body = body_bytes(args.get("body"));
        let follow_redirects = args
            .get("follow_redirects")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let use_session = args
            .get("use_session")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let body_limit = args
            .get("body_limit")
            .and_then(Value::as_u64)
            .unwrap_or(4_000)
            .min(20_000) as usize;
        if use_session {
            jar_absorb_headers(&ctx.cookies, &headers);
            if !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            {
                if let Some(cookie) = jar_header(&ctx.cookies) {
                    headers.push(("cookie".to_string(), cookie));
                }
            }
        }
        let record_evidence = args
            .get("record_evidence")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let spec = HttpSpec {
            method: method.clone(),
            url: url.clone(),
            headers,
            body,
            follow_redirects,
            record_evidence,
        };
        let outcome = ctx.http.execute(ctx, &spec).await?;

        let summary_text = truncate(&outcome.distilled.summary, 2800);
        let snippet =
            if outcome.distilled.score >= 0.15 || outcome.distilled.error_signature.is_some() {
                truncate(&outcome.distilled.snippet, 900)
            } else {
                String::new()
            };
        let header_values: Vec<Value> = outcome
            .headers
            .iter()
            .take(40)
            .map(|(name, value)| {
                json!({
                    "name": name,
                    "value": truncate(&redact(value), 200)
                })
            })
            .collect();
        let evidence_path = outcome.evidence.as_ref().map(|e| e.path.clone());
        if use_session {
            jar_absorb_set_cookie(&ctx.cookies, &outcome.headers);
        }
        let body_text = String::from_utf8_lossy(&outcome.body).to_string();
        let captured_flag = dh_core::flag::find_flag(&body_text);
        if let Some(flag) = &captured_flag {
            let _ = ctx.store.append_event(
                ctx.engagement_id,
                &ctx.agent,
                "flag_captured",
                &json!({
                    "flag": flag,
                    "url": &outcome.final_url,
                    "method": &method,
                    "source": "http_request",
                }),
            );
        }
        let body_preview = truncate(&redact(&body_text), body_limit);
        let cookies = jar_snapshot(&ctx.cookies);

        let data = json!({
            "status": outcome.status,
            "final_url": &outcome.final_url,
            "location": header_lookup(&outcome.headers, "location"),
            "elapsed_ms": outcome.elapsed_ms,
            "body_bytes": outcome.body.len(),
            "body_truncated": outcome.truncated,
            "content_type": header_lookup(&outcome.headers, "content-type"),
            "headers": header_values,
            "cookies": cookies,
            "summary": &summary_text,
            "snippet": &snippet,
            "body_preview": &body_preview,
            "flag": captured_flag,
            "anomaly_score": outcome.distilled.score,
            "anomalies": &outcome.distilled.anomalies,
            "error_signature": &outcome.distilled.error_signature,
            "evidence": evidence_path,
        });

        let mut text = format!(
            "HTTP {} {} ({} ms, {} bytes{}) score={:.2}",
            outcome.status,
            outcome.final_url,
            outcome.elapsed_ms,
            outcome.body.len(),
            if outcome.truncated { ", truncated" } else { "" },
            outcome.distilled.score
        );
        if let Some(signature) = &outcome.distilled.error_signature {
            text.push_str(&format!("\nerror_signature: {signature}"));
        }
        text.push('\n');
        text.push_str(&summary_text);
        if !snippet.is_empty() {
            text.push_str("\nsnippet:\n");
            text.push_str(&snippet);
        }
        if let Some(flag) = &captured_flag {
            text.push_str("\nFLAG CAPTURED: ");
            text.push_str(flag);
        }
        if let Some(cookie) = jar_header(&ctx.cookies) {
            text.push_str("\ncookies: ");
            text.push_str(&truncate(&cookie, 1_200));
        }
        if !body_preview.is_empty() {
            text.push_str("\nbody_preview:\n");
            text.push_str(&body_preview);
        }

        let mut output = ToolOutput::ok(truncate(&text, 7_000), data);
        if let Some(evidence) = outcome.evidence {
            output = output.with_evidence(evidence);
        }
        Ok(output)
    }
}

// ---------------------------------------------------------------------------
// http_batch
// ---------------------------------------------------------------------------

struct HttpBatchTool;

#[async_trait]
impl Tool for HttpBatchTool {
    fn name(&self) -> &'static str {
        "http_batch"
    }

    fn description(&self) -> &'static str {
        "Send up to 20 HTTP requests sequentially to in-scope URLs, sharing the cookie jar. Returns a compact status/length/flag/body-preview row per request. Use for id enumeration, payload lists, and multi-step flows."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "requests": {
                    "type": "array",
                    "maxItems": 20,
                    "items": {
                        "type": "object",
                        "properties": {
                            "method": {"type": "string", "default": "GET"},
                            "url": {"type": "string"},
                            "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                            "body": {"type": "string"}
                        },
                        "required": ["url"]
                    }
                },
                "follow_redirects": {"type": "boolean", "default": false},
                "body_limit": {"type": "integer", "default": 300}
            },
            "required": ["requests"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let requests = args
            .get("requests")
            .and_then(Value::as_array)
            .ok_or_else(|| ToolError::InvalidArgs("requests array is required".into()))?;
        let follow_redirects = args
            .get("follow_redirects")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let body_limit = args
            .get("body_limit")
            .and_then(Value::as_u64)
            .unwrap_or(300)
            .min(2_000) as usize;
        let mut rows = Vec::new();
        let mut text = String::new();
        for (index, request) in requests.iter().take(20).enumerate() {
            if ctx.cancel.is_cancelled() {
                break;
            }
            let url = request.get("url").and_then(Value::as_str).unwrap_or("");
            if url.is_empty() {
                continue;
            }
            let method = request
                .get("method")
                .and_then(Value::as_str)
                .unwrap_or("GET")
                .to_ascii_uppercase();
            let mut headers = parse_headers(request.get("headers"))?;
            jar_absorb_headers(&ctx.cookies, &headers);
            if !headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("cookie"))
            {
                if let Some(cookie) = jar_header(&ctx.cookies) {
                    headers.push(("cookie".to_string(), cookie));
                }
            }
            let spec = HttpSpec {
                method,
                url: url.to_string(),
                headers,
                body: body_bytes(request.get("body")),
                follow_redirects,
                record_evidence: false,
            };
            match ctx.http.execute(ctx, &spec).await {
                Ok(outcome) => {
                    jar_absorb_set_cookie(&ctx.cookies, &outcome.headers);
                    let body = String::from_utf8_lossy(&outcome.body).to_string();
                    let flag = dh_core::flag::find_flag(&body);
                    if let Some(flag) = &flag {
                        let _ = ctx.store.append_event(
                            ctx.engagement_id,
                            &ctx.agent,
                            "flag_captured",
                            &json!({"flag": flag, "url": outcome.final_url, "source": "http_batch"}),
                        );
                    }
                    let preview = truncate(&redact(&body), body_limit);
                    rows.push(json!({
                        "index": index,
                        "status": outcome.status,
                        "elapsed_ms": outcome.elapsed_ms,
                        "bytes": outcome.body.len(),
                        "location": header_lookup(&outcome.headers, "location"),
                        "flag": flag,
                        "body_preview": preview,
                    }));
                    text.push_str(&format!(
                        "#{} {} {} -> {} {}b {}ms{}\n",
                        index,
                        spec.method,
                        url,
                        outcome.status,
                        outcome.body.len(),
                        outcome.elapsed_ms,
                        flag.as_ref().map(|f| format!(" FLAG={f}")).unwrap_or_default()
                    ));
                }
                Err(error) => {
                    rows.push(json!({"index": index, "error": error.to_string()}));
                    text.push_str(&format!("#{index} {} {} -> error {error}\n", spec.method, url));
                }
            }
        }
        let data = json!({"results": rows, "cookies": jar_snapshot(&ctx.cookies)});
        Ok(ToolOutput::ok(truncate(&text, 8_000), data))
    }
}

// ---------------------------------------------------------------------------
// list_endpoints
// ---------------------------------------------------------------------------

struct ListEndpointsTool;

#[async_trait]
impl Tool for ListEndpointsTool {
    fn name(&self) -> &'static str {
        "list_endpoints"
    }

    fn description(&self) -> &'static str {
        "List observed assets, endpoints (path, method, parameters with samples), validated findings, and the current cookie jar. Use this to choose the next request instead of guessing."
    }

    fn parameters(&self) -> Value {
        json!({"type": "object", "properties": {}})
    }

    async fn call(&self, ctx: &ToolContext, _args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let mut endpoints = Vec::new();
        for endpoint in ctx.store.list_endpoints(ctx.engagement_id)? {
            let params: Vec<Value> = endpoint
                .params
                .iter()
                .map(|param| {
                    json!({
                        "name": param.name,
                        "location": format!("{:?}", param.location).to_ascii_lowercase(),
                        "sample": param.sample,
                    })
                })
                .collect();
            endpoints.push(json!({
                "method": endpoint.method,
                "path": endpoint.path,
                "params": params,
                "status": endpoint.status_code,
                "content_type": endpoint.content_type,
            }));
        }
        let findings = ctx
            .store
            .list_findings(ctx.engagement_id)?
            .into_iter()
            .map(|finding| {
                json!({
                    "class": finding.class.as_str(),
                    "title": finding.title,
                    "param": finding.param,
                    "confidence": finding.confidence,
                    "status": format!("{:?}", finding.status),
                })
            })
            .collect::<Vec<_>>();
        let assets = ctx
            .store
            .list_assets(ctx.engagement_id)?
            .into_iter()
            .map(|asset| json!({"kind": format!("{:?}", asset.kind), "value": asset.value}))
            .collect::<Vec<_>>();
        let data = json!({
            "assets": assets,
            "endpoints": endpoints,
            "findings": findings,
            "cookies": jar_snapshot(&ctx.cookies),
        });
        let text = format!(
            "{} assets, {} endpoints, {} findings. Cookies: {}",
            data["assets"].as_array().map(Vec::len).unwrap_or(0),
            data["endpoints"].as_array().map(Vec::len).unwrap_or(0),
            data["findings"].as_array().map(Vec::len).unwrap_or(0),
            jar_header(&ctx.cookies).unwrap_or_else(|| "(empty)".to_string())
        );
        Ok(ToolOutput::ok(text, data))
    }
}

// ---------------------------------------------------------------------------
// dns_lookup
// ---------------------------------------------------------------------------

struct DnsLookupTool;

#[async_trait]
impl Tool for DnsLookupTool {
    fn name(&self) -> &'static str {
        "dns_lookup"
    }

    fn description(&self) -> &'static str {
        "Resolve an in-scope hostname to A/AAAA addresses and verify the resolved addresses against the scope."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Hostname or IP address"}
            },
            "required": ["host"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let host = normalize_host(&required_str(&args, "host")?);
        ctx.scope.check_host(&host)?;
        ctx.limiter.acquire(&host).await;
        ctx.budget.try_consume_requests(1)?;

        let addresses: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), 80))
            .await
            .map_err(|error| ToolError::Http(format!("DNS resolution failed: {error}")))?
            .map(|socket| socket.ip())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        if addresses.is_empty() {
            return Err(ToolError::Http(format!("no addresses for {host}")));
        }
        ctx.scope.check_resolved(&host, &addresses)?;

        let summary = format!(
            "{host} -> {}",
            addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
        Ok(ToolOutput::ok(
            summary,
            json!({
                "host": host,
                "addresses": addresses,
            }),
        ))
    }
}

// ---------------------------------------------------------------------------
// port_scan
// ---------------------------------------------------------------------------

struct PortScanTool;

const DEFAULT_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049, 3000,
    3306, 3389, 5432, 5900, 6379, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9200, 27017,
];

#[async_trait]
impl Tool for PortScanTool {
    fn name(&self) -> &'static str {
        "port_scan"
    }

    fn description(&self) -> &'static str {
        "Perform an in-process TCP connect scan against an in-scope host. Returns open ports; no external scanner is required."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "host": {"type": "string"},
                "ports": {"type": "array", "items": {"type": "integer"}},
                "timeout_ms": {"type": "integer", "default": 700}
            },
            "required": ["host"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let host = normalize_host(&required_str(&args, "host")?);
        let mut ports: Vec<u16> = match args.get("ports").and_then(Value::as_array) {
            Some(values) => values
                .iter()
                .filter_map(Value::as_u64)
                .filter_map(|value| u16::try_from(value).ok())
                .filter(|port| *port > 0)
                .collect(),
            None => DEFAULT_PORTS.to_vec(),
        };
        ports.sort_unstable();
        ports.dedup();
        if ports.is_empty() {
            return Err(ToolError::InvalidArgs("no valid ports".to_string()));
        }
        let timeout_ms = args
            .get("timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(700)
            .clamp(50, 10_000);

        ctx.scope.check_host(&host)?;
        ctx.limiter.acquire(&host).await;
        ctx.budget.try_consume_requests(ports.len() as u64)?;

        let addresses: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), 80))
            .await
            .map_err(|error| ToolError::Http(format!("DNS resolution failed: {error}")))?
            .map(|socket| socket.ip())
            .collect();
        if addresses.is_empty() {
            return Err(ToolError::Http(format!("no addresses for {host}")));
        }
        ctx.scope.check_resolved(&host, &addresses)?;
        let ip = addresses[0];

        let open_ports: Vec<u16> = stream::iter(ports.into_iter().map(|port| {
            let timeout = Duration::from_millis(timeout_ms);
            async move {
                let address = SocketAddr::new(ip, port);
                match tokio::time::timeout(timeout, TcpStream::connect(address)).await {
                    Ok(Ok(_stream)) => Some(port),
                    _ => None,
                }
            }
        }))
        .buffer_unordered(64)
        .filter_map(|port| async move { port })
        .collect()
        .await;

        let mut open_ports = open_ports;
        open_ports.sort_unstable();
        let summary = if open_ports.is_empty() {
            format!("no open TCP ports on {host} ({ip})")
        } else {
            format!(
                "open TCP ports on {host} ({ip}): {}",
                open_ports
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        Ok(ToolOutput::ok(
            summary,
            json!({
                "host": host,
                "ip": ip,
                "open_ports": open_ports,
            }),
        ))
    }
}

// ---------------------------------------------------------------------------
// shell
// ---------------------------------------------------------------------------

struct ShellTool;

#[async_trait]
impl Tool for ShellTool {
    fn name(&self) -> &'static str {
        "shell"
    }

    fn description(&self) -> &'static str {
        "Run a native shell command with scope checks, a destructive-command policy, approval gates in supervised mode, and a hard timeout. Use only when no structured tool fits."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "timeout_secs": {"type": "integer", "default": 60},
                "cwd": {"type": "string"}
            },
            "required": ["command"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        if ctx.mode == dh_core::types::RunMode::ReadOnly {
            return Err(ToolError::Denied(
                "shell is disabled in readonly mode".to_string(),
            ));
        }
        let command = required_str(&args, "command")?;
        ctx.scope.check_command_text(&command)?;
        let timeout_secs = args
            .get("timeout_secs")
            .and_then(Value::as_u64)
            .unwrap_or(60)
            .clamp(1, 600);
        let (program, shell_args) = shell_command(&command);
        let mut spec = CommandSpec::new(program)
            .args(shell_args)
            .timeout(Duration::from_secs(timeout_secs));
        if let Some(cwd) = optional_str(&args, "cwd") {
            spec = spec.cwd(cwd);
        }

        let outcome = match ctx.executor.policy(&spec) {
            CommandDecision::Deny(reason) => return Err(ToolError::Denied(reason)),
            CommandDecision::RequireApproval(reason) => {
                if ctx.mode == dh_core::types::RunMode::Auto {
                    ctx.executor.run_approved(&spec).await?
                } else {
                    return Err(ToolError::ApprovalRequired(reason));
                }
            }
            CommandDecision::Allow => ctx.executor.run(&spec).await?,
        };

        let stdout = truncate(&outcome.stdout, 3000);
        let stderr = truncate(&outcome.stderr, 1500);
        let summary = format!(
            "exit={:?} success={} timed_out={} duration={}ms\nstdout:\n{}\nstderr:\n{}",
            outcome.status, outcome.success, outcome.timed_out, outcome.duration_ms, stdout, stderr
        );
        Ok(ToolOutput::ok(
            truncate(&summary, 4200),
            json!({
                "command": command,
                "status": outcome.status,
                "success": outcome.success,
                "timed_out": outcome.timed_out,
                "duration_ms": outcome.duration_ms,
                "stdout": stdout,
                "stderr": stderr,
                "truncated": outcome.truncated,
            }),
        ))
    }
}

fn shell_command(command: &str) -> (String, Vec<String>) {
    if let Some(bash) = find_on_path("bash") {
        (
            bash.display().to_string(),
            vec!["-lc".to_string(), command.to_string()],
        )
    } else if cfg!(windows) {
        (
            "powershell".to_string(),
            vec![
                "-NoProfile".to_string(),
                "-Command".to_string(),
                command.to_string(),
            ],
        )
    } else {
        (
            "sh".to_string(),
            vec!["-lc".to_string(), command.to_string()],
        )
    }
}

// ---------------------------------------------------------------------------
// record_endpoint
// ---------------------------------------------------------------------------

struct RecordEndpointTool;

#[async_trait]
impl Tool for RecordEndpointTool {
    fn name(&self) -> &'static str {
        "record_endpoint"
    }

    fn description(&self) -> &'static str {
        "Record an observed HTTP endpoint in the attack-surface graph. Only record endpoints that were actually requested or observed; never invent paths."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Observed absolute URL"},
                "method": {"type": "string", "default": "GET"},
                "params": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "location": {"type": "string", "enum": ["query", "body", "json", "header", "path", "cookie"]},
                            "sample": {"type": "string"}
                        },
                        "required": ["name"]
                    }
                },
                "auth_required": {"type": "boolean"},
                "tech": {"type": "array", "items": {"type": "string"}},
                "status_code": {"type": "integer"},
                "content_type": {"type": "string"}
            },
            "required": ["url"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let raw_url = required_str(&args, "url")?;
        let url = url::Url::parse(&raw_url)
            .map_err(|error| ToolError::InvalidArgs(format!("invalid URL: {error}")))?;
        ctx.scope.check_url(&url)?;
        let method = optional_str(&args, "method")
            .unwrap_or_else(|| "GET".to_string())
            .to_ascii_uppercase();
        let mut params = parse_params(args.get("params"))?;
        if params.is_empty() {
            for (name, value) in url.query_pairs() {
                params.push(Param {
                    name: name.to_string(),
                    location: ParamLocation::Query,
                    sample: Some(value.to_string()),
                });
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        params.retain(|param| seen.insert((param.name.clone(), format!("{:?}", param.location))));

        let mut origin = url.clone();
        origin.set_path("");
        origin.set_query(None);
        origin.set_fragment(None);
        let origin = origin.as_str().trim_end_matches('/').to_string();

        let tech: Vec<String> = args
            .get("tech")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let status_code = args
            .get("status_code")
            .and_then(Value::as_u64)
            .and_then(|value| u16::try_from(value).ok());
        let auth_required = args.get("auth_required").and_then(Value::as_bool);
        let content_type = optional_str(&args, "content_type");

        let asset = ctx.store.upsert_asset(
            ctx.engagement_id,
            AssetKind::Url,
            &origin,
            &json!({"source": "recon"}),
        )?;
        let endpoint = ctx.store.upsert_endpoint(
            ctx.engagement_id,
            asset.id,
            &method,
            url.path(),
            &params,
            auth_required,
            &tech,
            status_code,
            content_type.as_deref(),
        )?;

        ctx.store.append_event(
            ctx.engagement_id,
            &ctx.agent,
            "endpoint_recorded",
            &json!({
                "endpoint_id": endpoint.id,
                "method": endpoint.method,
                "path": endpoint.path,
                "params": endpoint.params.len(),
            }),
        )?;

        Ok(ToolOutput::ok(
            format!(
                "endpoint recorded: {} {} ({} params) id={}",
                endpoint.method,
                endpoint.path,
                endpoint.params.len(),
                endpoint.id
            ),
            json!({
                "endpoint_id": endpoint.id,
                "asset_id": asset.id,
                "method": endpoint.method,
                "path": endpoint.path,
                "params": endpoint.params.len(),
            }),
        ))
    }
}

// ---------------------------------------------------------------------------
// graph_note
// ---------------------------------------------------------------------------

struct GraphNoteTool;

#[async_trait]
impl Tool for GraphNoteTool {
    fn name(&self) -> &'static str {
        "graph_note"
    }

    fn description(&self) -> &'static str {
        "Record a durable note, decision or observation in the engagement event log."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "kind": {"type": "string"},
                "text": {"type": "string"},
                "data": {"type": "object"}
            },
            "required": ["text"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let text = required_str(&args, "text")?;
        let kind = optional_str(&args, "kind").unwrap_or_else(|| "note".to_string());
        let data = args.get("data").cloned().unwrap_or(Value::Null);
        ctx.store.append_event(
            ctx.engagement_id,
            &ctx.agent,
            "graph_note",
            &json!({"kind": kind, "text": text, "data": data}),
        )?;
        Ok(ToolOutput::ok(
            format!("note recorded: {text}"),
            json!({"recorded": true}),
        ))
    }
}

// ---------------------------------------------------------------------------
// submit_hypothesis
// ---------------------------------------------------------------------------

struct SubmitHypothesisTool;

#[async_trait]
impl Tool for SubmitHypothesisTool {
    fn name(&self) -> &'static str {
        "submit_hypothesis"
    }

    fn description(&self) -> &'static str {
        "Record a vulnerability hypothesis for independent validation. This does not mark a finding as validated; the validator must reproduce it with a deterministic oracle."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "class": {"type": "string"},
                "endpoint_id": {"type": "string"},
                "param": {"type": "string"},
                "confidence": {"type": "number"},
                "cvss": {"type": "string"},
                "impact": {"type": "string"},
                "remediation": {"type": "string"},
                "evidence": {"type": "string"}
            },
            "required": ["title", "class"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let title = required_str(&args, "title")?;
        let class_raw = required_str(&args, "class")?;
        let class = VulnClass::from_str(&class_raw)
            .map_err(|error| ToolError::InvalidArgs(format!("class: {error}")))?;

        let endpoint_id = match optional_str(&args, "endpoint_id") {
            Some(raw) => {
                let id: EndpointId = raw
                    .parse()
                    .map_err(|error| ToolError::InvalidArgs(format!("endpoint_id: {error}")))?;
                ctx.store
                    .get_endpoint(id)
                    .map_err(|_| ToolError::InvalidArgs(format!("endpoint not found: {id}")))?;
                Some(id)
            }
            None => None,
        };

        let cvss_raw = optional_str(&args, "cvss");
        let (severity, cvss_vector, cvss_score) = match &cvss_raw {
            Some(vector) => {
                let parsed = Cvss31::parse(vector)
                    .map_err(|error| ToolError::InvalidArgs(format!("cvss: {error}")))?;
                (
                    parsed.severity,
                    Some(parsed.vector.clone()),
                    Some(parsed.base_score),
                )
            }
            None => (Severity::Medium, None, None),
        };
        let confidence = args
            .get("confidence")
            .and_then(Value::as_f64)
            .unwrap_or(0.6)
            .clamp(0.0, 1.0) as f32;

        let now = Utc::now();
        let cwe = class.cwe();
        let finding = Finding {
            id: FindingId::new(),
            engagement_id: ctx.engagement_id,
            title: title.clone(),
            class,
            cwe: if cwe.is_empty() {
                None
            } else {
                Some(cwe.to_string())
            },
            endpoint_id,
            param: optional_str(&args, "param"),
            severity,
            cvss_vector,
            cvss_score,
            confidence,
            status: FindingStatus::Hypothesis,
            impact: optional_str(&args, "impact"),
            remediation: optional_str(&args, "remediation"),
            evidence: Vec::new(),
            created_by: ctx.agent.clone(),
            validated_by: None,
            created_at: now,
            updated_at: now,
        };
        ctx.store.insert_finding(&finding)?;

        if let Some(text) = optional_str(&args, "evidence") {
            let content = json!({"text": text});
            ctx.store_evidence(
                EvidenceKind::Other,
                "hypothesis",
                json!({"class": class.as_str(), "title": title}),
                &content,
                Some(finding.id),
            )?;
        }

        ctx.store.append_event(
            ctx.engagement_id,
            &ctx.agent,
            "hypothesis",
            &json!({
                "finding_id": finding.id,
                "title": title,
                "class": class.as_str(),
                "confidence": confidence,
            }),
        )?;

        Ok(ToolOutput::ok(
            format!(
                "hypothesis recorded for validation: {title} [{}] id={}",
                finding.class.as_str(),
                finding.id
            ),
            json!({
                "finding_id": finding.id,
                "status": "hypothesis",
                "severity": finding.severity.as_str(),
            }),
        ))
    }
}

// ---------------------------------------------------------------------------
// finish
// ---------------------------------------------------------------------------

struct FinishTool;

#[async_trait]
impl Tool for FinishTool {
    fn name(&self) -> &'static str {
        "finish"
    }

    fn description(&self) -> &'static str {
        "End the current mission and return a concise summary of what was learned."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "summary": {"type": "string"}
            },
            "required": ["summary"]
        })
    }

    async fn call(&self, ctx: &ToolContext, args: Value) -> ToolResult<ToolOutput> {
        ctx.ensure_active()?;
        let summary = required_str(&args, "summary")?;
        Ok(ToolOutput::finished(
            summary.clone(),
            json!({"finish": true, "summary": summary}),
        ))
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn jar_absorb_headers(
    jar: &Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>,
    headers: &[(String, String)],
) {
    let Ok(mut jar) = jar.lock() else {
        return;
    };
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in value.split(';') {
            if let Some((key, val)) = pair.trim().split_once('=') {
                jar.insert(key.trim().to_string(), val.trim().to_string());
            }
        }
    }
}

fn jar_absorb_set_cookie(
    jar: &Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>,
    headers: &[(String, String)],
) {
    let Ok(mut jar) = jar.lock() else {
        return;
    };
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let Some(pair) = value.split(';').next() else {
            continue;
        };
        let Some((key, val)) = pair.trim().split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let val = val.trim();
        if val.is_empty() || val.eq_ignore_ascii_case("deleted") {
            jar.remove(key);
        } else {
            jar.insert(key.to_string(), val.to_string());
        }
    }
}

fn jar_header(
    jar: &Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>,
) -> Option<String> {
    let jar = jar.lock().ok()?;
    if jar.is_empty() {
        return None;
    }
    Some(
        jar.iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("; "),
    )
}

fn jar_snapshot(
    jar: &Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>,
) -> Value {
    let jar = jar.lock().ok();
    let mut object = serde_json::Map::new();
    if let Some(jar) = jar {
        for (key, value) in jar.iter() {
            object.insert(key.clone(), Value::String(truncate(value, 500)));
        }
    }
    Value::Object(object)
}

fn required_str(args: &Value, key: &str) -> ToolResult<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ToolError::InvalidArgs(format!("missing string field '{key}'")))
}

fn optional_str(args: &Value, key: &str) -> Option<String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
        .filter(|value| !value.is_empty())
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

fn body_bytes(value: Option<&Value>) -> Option<Vec<u8>> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.as_bytes().to_vec()),
        Some(other) => Some(other.to_string().into_bytes()),
    }
}

fn parse_params(value: Option<&Value>) -> ToolResult<Vec<Param>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(ToolError::InvalidArgs(
            "params must be an array".to_string(),
        ));
    };
    let mut params = Vec::with_capacity(items.len());
    for item in items {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .ok_or_else(|| ToolError::InvalidArgs("param is missing a name".to_string()))?;
        let location = match item
            .get("location")
            .and_then(Value::as_str)
            .unwrap_or("query")
            .to_ascii_lowercase()
            .as_str()
        {
            "query" => ParamLocation::Query,
            "body" => ParamLocation::Body,
            "json" => ParamLocation::Json,
            "header" => ParamLocation::Header,
            "path" => ParamLocation::Path,
            "cookie" => ParamLocation::Cookie,
            other => {
                return Err(ToolError::InvalidArgs(format!(
                    "unknown param location: {other}"
                )))
            }
        };
        params.push(Param {
            name: name.to_string(),
            location,
            sample: item
                .get("sample")
                .and_then(Value::as_str)
                .map(str::to_string),
        });
    }
    Ok(params)
}

fn normalize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains("://") {
        if let Ok(url) = url::Url::parse(trimmed) {
            if let Some(host) = url.host_str() {
                return host.trim_matches(['[', ']']).to_ascii_lowercase();
            }
        }
    }
    trimmed
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn header_lookup<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}
