use std::net::IpAddr;
use std::time::{Duration, Instant};

use futures::StreamExt;
use reqwest::header::HeaderMap;
use reqwest::redirect::Policy;
use reqwest::Method;
use serde_json::json;
use sha2::{Digest, Sha256};
use url::Url;

use dh_core::types::EvidenceKind;
use dh_distill::redact::redact;
use dh_distill::Distilled;

use crate::context::{EvidenceRef, ToolContext, ToolError, ToolResult};

#[derive(Debug, Clone)]
pub struct HttpSpec {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
    pub follow_redirects: bool,
    pub record_evidence: bool,
}

impl HttpSpec {
    pub fn get(url: impl Into<String>) -> Self {
        Self {
            method: "GET".to_string(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
            follow_redirects: true,
            record_evidence: true,
        }
    }

    pub fn post(url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self {
            method: "POST".to_string(),
            url: url.into(),
            headers: Vec::new(),
            body: Some(body.into()),
            follow_redirects: true,
            record_evidence: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HttpOutcome {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub final_url: String,
    pub elapsed_ms: u64,
    pub distilled: Distilled,
    pub evidence: Option<EvidenceRef>,
}

impl HttpOutcome {
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

#[derive(Clone)]
pub struct HttpClient {
    client: reqwest::Client,
}

impl HttpClient {
    pub fn new() -> ToolResult<Self> {
        let client = reqwest::Client::builder()
            .user_agent(format!("deadhand/{}", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(10))
            .redirect(Policy::none())
            .cookie_store(true)
            .build()
            .map_err(|error| ToolError::Http(error.to_string()))?;
        Ok(Self { client })
    }

    pub async fn execute(&self, ctx: &ToolContext, spec: &HttpSpec) -> ToolResult<HttpOutcome> {
        let mut url = Url::parse(&spec.url)
            .map_err(|error| ToolError::InvalidArgs(format!("invalid URL: {error}")))?;
        let mut method = Method::from_bytes(spec.method.to_ascii_uppercase().as_bytes())
            .map_err(|error| ToolError::InvalidArgs(format!("invalid method: {error}")))?;
        let mut body = spec.body.clone();
        let mut redirects = 0;

        loop {
            ctx.ensure_active()?;
            let host = url
                .host_str()
                .ok_or_else(|| ToolError::InvalidArgs("URL has no host".to_string()))?
                .trim_matches(['[', ']'])
                .to_string();
            ctx.scope.check_url(&url)?;

            let port = url.port_or_known_default().unwrap_or(80);
            let addresses: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|error| {
                    ToolError::Http(format!("DNS resolution failed for {host}: {error}"))
                })?
                .map(|socket| socket.ip())
                .collect();
            if addresses.is_empty() {
                return Err(ToolError::Http(format!(
                    "DNS resolution returned no addresses for {host}"
                )));
            }
            ctx.scope.check_resolved(&host, &addresses)?;
            ctx.limiter.acquire(&host).await;
            ctx.budget.try_consume_requests(1)?;

            let mut builder = self.client.request(method.clone(), url.clone());
            if !spec.headers.is_empty() {
                let mut headers = HeaderMap::new();
                for (name, value) in &spec.headers {
                    let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                        .map_err(|error| ToolError::InvalidArgs(format!("header name: {error}")))?;
                    let value = reqwest::header::HeaderValue::from_str(value).map_err(|error| {
                        ToolError::InvalidArgs(format!("header value: {error}"))
                    })?;
                    headers.append(name, value);
                }
                builder = builder.headers(headers);
            }
            if let Some(data) = &body {
                builder = builder.body(data.clone());
            }

            let started = Instant::now();
            let response = builder
                .send()
                .await
                .map_err(|error| ToolError::Http(format!("request failed: {error}")))?;
            let elapsed_ms = started.elapsed().as_millis() as u64;
            let status = response.status();
            let headers = collect_headers(response.headers());

            if spec.follow_redirects && status.is_redirection() && redirects < 5 {
                if let Some(location) = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                {
                    let next = url.join(location).map_err(|error| {
                        ToolError::Http(format!("invalid redirect target: {error}"))
                    })?;
                    redirects += 1;
                    if status == reqwest::StatusCode::SEE_OTHER
                        || ((status == reqwest::StatusCode::MOVED_PERMANENTLY
                            || status == reqwest::StatusCode::FOUND)
                            && method != Method::GET
                            && method != Method::HEAD)
                    {
                        method = Method::GET;
                        body = None;
                    }
                    url = next;
                    continue;
                }
            }

            let (body_bytes, truncated) = read_body(response, ctx.max_body_bytes).await?;
            let distilled = ctx
                .distiller
                .distill(status.as_u16(), &headers, &body_bytes);

            let mut outcome = HttpOutcome {
                status: status.as_u16(),
                headers,
                body: body_bytes,
                truncated,
                final_url: url.to_string(),
                elapsed_ms,
                distilled,
                evidence: None,
            };

            if spec.record_evidence {
                outcome.evidence = Some(record_http_evidence(ctx, spec, &outcome)?);
            }
            return Ok(outcome);
        }
    }
}

fn collect_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("<binary>").to_string(),
            )
        })
        .collect()
}

async fn read_body(response: reqwest::Response, max: usize) -> ToolResult<(Vec<u8>, bool)> {
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| ToolError::Http(error.to_string()))?;
        if body.len() < max {
            let take = (max - body.len()).min(chunk.len());
            body.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                truncated = true;
            }
        } else if !chunk.is_empty() {
            truncated = true;
        }
    }
    Ok((body, truncated))
}

fn record_http_evidence(
    ctx: &ToolContext,
    spec: &HttpSpec,
    outcome: &HttpOutcome,
) -> ToolResult<EvidenceRef> {
    let request_headers: Vec<String> = spec
        .headers
        .iter()
        .map(|(name, value)| redact(&format!("{name}: {value}")))
        .collect();
    let response_headers: Vec<String> = outcome
        .headers
        .iter()
        .map(|(name, value)| redact(&format!("{name}: {value}")))
        .collect();
    let request_preview = spec
        .body
        .as_deref()
        .map(|body| redact(&truncate(&String::from_utf8_lossy(body), 64 * 1024)))
        .unwrap_or_default();
    let response_preview = redact(&truncate(&outcome.body_text(), 256 * 1024));
    let content = json!({
        "request": {
            "method": &spec.method,
            "url": &spec.url,
            "final_url": &outcome.final_url,
            "headers": request_headers,
            "body_preview": request_preview,
        },
        "response": {
            "status": outcome.status,
            "headers": response_headers,
            "body_length": outcome.body.len(),
            "body_truncated": outcome.truncated,
            "body_preview": response_preview,
            "body_sha256": hex::encode(Sha256::digest(&outcome.body)),
        },
        "distilled": {
            "summary": &outcome.distilled.summary,
            "snippet": &outcome.distilled.snippet,
            "score": outcome.distilled.score,
            "anomalies": &outcome.distilled.anomalies,
            "error_signature": &outcome.distilled.error_signature,
        }
    });
    ctx.store_evidence(
        EvidenceKind::HttpTranscript,
        "http",
        json!({
            "method": &spec.method,
            "url": &spec.url,
            "status": outcome.status,
        }),
        &content,
        None,
    )
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_builders_set_methods() {
        let get = HttpSpec::get("http://127.0.0.1:8088/");
        assert_eq!(get.method, "GET");
        let post = HttpSpec::post("http://127.0.0.1:8088/login", "a=1");
        assert_eq!(post.method, "POST");
        assert_eq!(post.body.as_deref(), Some(b"a=1".as_slice()));
    }
}
