use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use dh_core::budget::{BudgetLimits, BudgetTracker};
use dh_core::config::FuzzConfig;
use dh_core::ids::EngagementId;
use dh_core::scope::Scope;
use dh_core::types::ParamLocation;
use dh_exec::RateLimiter;
use dh_fuzz::payloads::ProbeClass;
use dh_fuzz::request::{ParamTarget, RequestTemplate};
use dh_fuzz::{FuzzEngine, ProbeSpec};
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

                let (status, body) = if url.path() == "/search" {
                    let q = query.get("q").cloned().unwrap_or_default();
                    if q.contains("'1'='1") {
                        (200, "row ".repeat(80))
                    } else if q.contains("1=2") || q.contains("1'='2") || q.contains("'1'='2") {
                        (200, "no rows".to_string())
                    } else if q.contains('\'') || q.contains('"') || q.contains('\\') {
                        (500, "SQL error: near \"'\": syntax error".to_string())
                    } else {
                        (200, "{\"results\":[]}".to_string())
                    }
                } else if url.path() == "/profile" {
                    let name = query.get("name").cloned().unwrap_or_default();
                    (
                        200,
                        format!("<html><body><p>Hello, {name}</p></body></html>"),
                    )
                } else {
                    (200, "ok".to_string())
                };

                let response = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });
    (port, handle)
}

fn engine(port: u16) -> FuzzEngine {
    let scope =
        Arc::new(Scope::from_strings(&[format!("http://127.0.0.1:{port}")]).expect("scope"));
    FuzzEngine::new(
        scope,
        Arc::new(RateLimiter::new(0)),
        Arc::new(BudgetTracker::new(BudgetLimits::default())),
        FuzzConfig::default(),
    )
    .expect("engine")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detects_sql_error_signature() {
    let (port, handle) = spawn_lab().await;
    let spec = ProbeSpec::new(
        RequestTemplate::new("GET", format!("http://127.0.0.1:{port}/search?q=hello")),
        ParamTarget::new("q", ParamLocation::Query),
        ProbeClass::SqlError,
    )
    .with_trials(3)
    .with_concurrency(4)
    .with_oob(false);
    let report = engine(port)
        .probe(EngagementId::new(), &spec)
        .await
        .expect("probe");
    assert!(
        report
            .top_signals
            .iter()
            .any(|signal| signal.kind == "error_signature" && signal.score >= 0.8),
        "signals: {:?}",
        report.top_signals
    );
    assert!(report.oracle_hint.is_some());
    assert!(!report.evidence.is_empty());
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detects_reflected_xss_context() {
    let (port, handle) = spawn_lab().await;
    let spec = ProbeSpec::new(
        RequestTemplate::new("GET", format!("http://127.0.0.1:{port}/profile?name=guest")),
        ParamTarget::new("name", ParamLocation::Query),
        ProbeClass::Xss,
    )
    .with_trials(3)
    .with_concurrency(4)
    .with_oob(false);
    let report = engine(port)
        .probe(EngagementId::new(), &spec)
        .await
        .expect("probe");
    let reflection = report
        .top_signals
        .iter()
        .find(|signal| signal.kind == "reflection")
        .expect("reflection signal");
    assert!(reflection.score >= 0.8, "score {}", reflection.score);
    handle.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detects_boolean_differential() {
    let (port, handle) = spawn_lab().await;
    let spec = ProbeSpec::new(
        RequestTemplate::new("GET", format!("http://127.0.0.1:{port}/search?q=hello")),
        ParamTarget::new("q", ParamLocation::Query),
        ProbeClass::SqlBoolean,
    )
    .with_trials(3)
    .with_concurrency(4)
    .with_oob(false);
    let report = engine(port)
        .probe(EngagementId::new(), &spec)
        .await
        .expect("probe");
    assert!(
        report
            .top_signals
            .iter()
            .any(|signal| signal.kind == "boolean_differential"),
        "signals: {:?}",
        report.top_signals
    );
    handle.abort();
}
