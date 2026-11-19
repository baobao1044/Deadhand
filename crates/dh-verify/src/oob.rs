use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use axum::Router;
use chrono::Utc;
use parking_lot::Mutex;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use dh_core::config::OobConfig;
use dh_core::ids::EngagementId;
use dh_core::oob::{OobArm, OobHit, OobProvider};

#[derive(Debug, Error)]
pub enum OobError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("oob configuration error: {0}")]
    Config(String),
}

struct TokenState {
    engagement_id: EngagementId,
    kind: String,
    created_at: chrono::DateTime<Utc>,
    hit: Option<OobHit>,
    notify: Arc<Notify>,
}

struct Inner {
    tokens: Mutex<HashMap<String, TokenState>>,
    advertised_host: String,
    port: u16,
    canary_domain: String,
}

pub struct OobServer {
    inner: Arc<Inner>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl OobServer {
    pub async fn start(config: &OobConfig) -> Result<Self, OobError> {
        let listener = TcpListener::bind(&config.http_bind)
            .await
            .map_err(OobError::Io)?;
        let address = listener.local_addr().map_err(OobError::Io)?;
        let advertised_host = config
            .advertised_host
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .trim_end_matches('/')
            .to_string();
        if advertised_host.is_empty() {
            return Err(OobError::Config(
                "oob.advertised_host must not be empty".to_string(),
            ));
        }
        let inner = Arc::new(Inner {
            tokens: Mutex::new(HashMap::new()),
            advertised_host,
            port: address.port(),
            canary_domain: config.canary_domain.clone(),
        });

        let app = Router::new()
            .route("/oob/{token}", any(hit_handler))
            .with_state(inner.clone());
        let shutdown = CancellationToken::new();
        let task_shutdown = shutdown.clone();
        let task = tokio::spawn(async move {
            let server = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move { task_shutdown.cancelled().await });
            let _ = server.await;
        });

        Ok(Self {
            inner,
            shutdown,
            task,
        })
    }

    pub fn base_url(&self) -> String {
        format!(
            "http://{}:{}",
            host_for_url(&self.inner.advertised_host),
            self.inner.port
        )
    }

    fn arm_sync(&self, engagement_id: EngagementId, kind: &str) -> OobArm {
        let token = Uuid::new_v4().simple().to_string();
        let mut tokens = self.inner.tokens.lock();
        let now = Utc::now();
        tokens
            .retain(|_, state| (now - state.created_at).num_seconds() < 900 && state.hit.is_none());
        if tokens.len() >= 10_000 {
            tokens.clear();
        }
        tokens.insert(
            token.clone(),
            TokenState {
                engagement_id,
                kind: kind.to_string(),
                created_at: now,
                hit: None,
                notify: Arc::new(Notify::new()),
            },
        );
        OobArm {
            url: format!("{}/oob/{}", self.base_url(), token),
            dns_name: format!("{token}.{}", self.inner.canary_domain),
            token,
            kind: kind.to_string(),
        }
    }
}

impl Drop for OobServer {
    fn drop(&mut self) {
        self.shutdown.cancel();
        self.task.abort();
    }
}

#[async_trait]
impl OobProvider for OobServer {
    async fn arm(&self, engagement_id: EngagementId, kind: &str) -> Result<OobArm, String> {
        Ok(self.arm_sync(engagement_id, kind))
    }

    async fn wait(&self, token: &str, timeout: Duration) -> Option<OobHit> {
        let notify = {
            let tokens = self.inner.tokens.lock();
            tokens.get(token).map(|state| state.notify.clone())
        }?;

        let notified = notify.notified();
        if let Some(hit) = self
            .inner
            .tokens
            .lock()
            .get(token)
            .and_then(|state| state.hit.clone())
        {
            return Some(hit);
        }
        let _ = tokio::time::timeout(timeout, notified).await;
        self.inner
            .tokens
            .lock()
            .get(token)
            .and_then(|state| state.hit.clone())
    }
}

async fn hit_handler(
    State(inner): State<Arc<Inner>>,
    Path(token): Path<String>,
    ConnectInfo(address): ConnectInfo<SocketAddr>,
    method: Method,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> impl IntoResponse {
    let header_pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("<binary>").to_string(),
            )
        })
        .collect();
    let preview = String::from_utf8_lossy(&body[..body.len().min(4096)]).to_string();

    let notify = {
        let mut tokens = inner.tokens.lock();
        match tokens.get_mut(&token) {
            Some(state) => {
                state.hit = Some(OobHit {
                    token: token.clone(),
                    engagement_id: state.engagement_id,
                    kind: state.kind.clone(),
                    proto: "http".to_string(),
                    remote_addr: address.ip().to_string(),
                    method: Some(method.to_string()),
                    path: Some(format!("/oob/{token}")),
                    headers: header_pairs,
                    body_preview: preview,
                    ts: Utc::now(),
                });
                Some(state.notify.clone())
            }
            None => None,
        }
    };

    match notify {
        Some(notify) => {
            notify.notify_waiters();
            (StatusCode::OK, "ok").into_response()
        }
        None => (StatusCode::NOT_FOUND, "unknown token").into_response(),
    }
}

fn host_for_url(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oob_http_hit_is_correlated() {
        let config = OobConfig {
            http_bind: "127.0.0.1:0".to_string(),
            advertised_host: "127.0.0.1".to_string(),
            ..OobConfig::default()
        };
        let server = OobServer::start(&config).await.expect("start oob");
        let arm = server.arm(EngagementId::new(), "ssrf").await.expect("arm");
        assert!(arm.url.contains("/oob/"));

        let waiter = {
            let token = arm.token.clone();
            async move { server.wait(&token, Duration::from_secs(3)).await }
        };
        let request = reqwest::get(&arm.url).await.expect("callback");
        assert_eq!(request.status().as_u16(), 200);
        let hit = waiter.await.expect("hit");
        assert_eq!(hit.token, arm.token);
        assert_eq!(hit.proto, "http");
        assert_eq!(hit.remote_addr, "127.0.0.1");
    }
}
