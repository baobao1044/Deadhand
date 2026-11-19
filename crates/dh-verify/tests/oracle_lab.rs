use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use dh_core::budget::{BudgetLimits, BudgetTracker};
use dh_core::config::FuzzConfig;
use dh_core::ids::EngagementId;
use dh_core::scope::Scope;
use dh_core::types::{ParamLocation, VulnClass};
use dh_exec::RateLimiter;
use dh_fuzz::payloads::ProbeClass;
use dh_fuzz::request::{ParamTarget, RequestTemplate};
use dh_fuzz::{FuzzEngine, ProbeSpec};
use dh_verify::Oracle;
use url::Url;

async fn spawn_lab() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buffer = vec![0_u8; 8192];
                let read = stream.read(&mut buffer).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                let target = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("/");
                let url = Url::parse(&format!("http://lab{target}")).expect("url");
                let mut query = std::collections::HashMap::new();
                for (key, value) in url.query_pairs() {
                    query.insert(key.into_owned(), value.into_owned());
                }

                let (status, content_type, body) = if url.path() == "/search" {
                    let q = query.get("q").cloned().unwrap_or_default();
                    if q.contains("'1'='1") {
                        (200, "text/html; charset=utf-8", "row ".repeat(80))
                    } else if q.contains("1'='2") || q.contains("1=2") {
                        (200, "text/html; charset=utf-8", "no rows".to_string())
                    } else if q.contains('\'') || q.contains('"') {
                        (
                            500,
                            "text/html; charset=utf-8",
                            "SQL error: near \"'\": syntax error".to_string(),
                        )
                    } else {
                        (200, "application/json", "{\"results\":[]}".to_string())
                    }
                } else if url.path() == "/profile" {
                    let name = query.get("name").cloned().unwrap_or_default();
                    (
                        200,
                        "text/html; charset=utf-8",
                        format!("<html><body><p>Hello, {name}</p></body></html>"),
                    )
                } else if url.path() == "/api/echo" {
                    let q = query.get("q").cloned().unwrap_or_default();
                    (200, "application/json", format!("{{\"q\":\"{q}\"}}"))
                } else {
                    (
                        200,
                        "text/html; charset=utf-8",
                        "<html><body>safe static page</body></html>".to_string(),
                    )
                };

                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    (port, handle)
}

fn build(port: u16) -> (Arc<FuzzEngine>, Arc<Scope>) {
    let scope =
        Arc::new(Scope::from_strings(&[format!("http://127.0.0.1:{port}")]).expect("scope"));
    let engine = FuzzEngine::new(
        scope.clone(),
        Arc::new(RateLimiter::new(0)),
        Arc::new(BudgetTracker::new(BudgetLimits::default())),
        FuzzConfig::default(),
    )
    .expect("engine");
    (Arc::new(engine), scope)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_validates_sql_error_and_rejects_safe_endpoint() {
    let (port, handle) = spawn_lab().await;
    let (engine, _scope) = build(port);
    let oracle = Oracle::new(engine);
    let engagement = EngagementId::new();

    let sql_spec = ProbeSpec::new(
        RequestTemplate::new("GET", format!("http://127.0.0.1:{port}/search?q=hello")),
        ParamTarget::new("q", ParamLocation::Query),
        ProbeClass::SqlError,
    )
    .with_trials(3)
    .with_concurrency(2)
    .with_oob(false);
    let verdict = oracle
        .verify(engagement, &sql_spec, VulnClass::SqlInjection)
        .await
        .expect("verify");
    assert!(verdict.validated, "reason: {}", verdict.reason);
    assert!(verdict.confidence >= 0.7);
    assert!(!verdict.evidence.is_empty());

    let safe_spec = ProbeSpec::new(
        RequestTemplate::new("GET", format!("http://127.0.0.1:{port}/safe?q=hello")),
        ParamTarget::new("q", ParamLocation::Query),
        ProbeClass::SqlError,
    )
    .with_trials(3)
    .with_concurrency(2)
    .with_oob(false);
    let safe_verdict = oracle
        .verify(engagement, &safe_spec, VulnClass::SqlInjection)
        .await
        .expect("verify safe");
    assert!(
        !safe_verdict.validated,
        "false positive: {}",
        safe_verdict.reason
    );

    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_validates_reflected_xss() {
    let (port, handle) = spawn_lab().await;
    let (engine, _scope) = build(port);
    let oracle = Oracle::new(engine);
    let spec = ProbeSpec::new(
        RequestTemplate::new("GET", format!("http://127.0.0.1:{port}/profile?name=guest")),
        ParamTarget::new("name", ParamLocation::Query),
        ProbeClass::Xss,
    )
    .with_trials(3)
    .with_concurrency(2)
    .with_oob(false);
    let verdict = oracle
        .verify(EngagementId::new(), &spec, VulnClass::Xss)
        .await
        .expect("verify");
    assert!(verdict.validated, "reason: {}", verdict.reason);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oracle_rejects_json_reflection_as_xss() {
    let (port, handle) = spawn_lab().await;
    let (engine, _scope) = build(port);
    let spec = ProbeSpec::new(
        RequestTemplate::new("GET", format!("http://127.0.0.1:{port}/api/echo?q=guest")),
        ParamTarget::new("q", ParamLocation::Query),
        ProbeClass::Xss,
    )
    .with_trials(3)
    .with_concurrency(2)
    .with_oob(false);
    let oracle = Oracle::new(engine);
    let verdict = oracle
        .verify(EngagementId::new(), &spec, VulnClass::Xss)
        .await
        .expect("verify");
    assert!(
        !verdict.validated,
        "json reflection must not validate as XSS"
    );
    assert!(
        verdict.reason.contains("not executable HTML"),
        "{}",
        verdict.reason
    );
    handle.abort();
}
