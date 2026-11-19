use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use dh_core::budget::BudgetTracker;
use dh_core::scope::{Scope, ScopeError};
use dh_core::CoreError;

#[derive(Debug, Error)]
pub enum AccessControlError {
    #[error("http error: {0}")]
    Http(String),

    #[error("scope error: {0}")]
    Scope(#[from] ScopeError),

    #[error("budget error: {0}")]
    Budget(#[from] CoreError),

    #[error("invalid URL: {0}")]
    InvalidUrl(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct ObjectTranscript {
    pub url: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub body_preview: String,
    pub body_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdorResult {
    pub urls: Vec<String>,
    pub transcripts: Vec<ObjectTranscript>,
    pub control_url: String,
    pub control_status: u16,
    pub sensitive_fields: Vec<String>,
    pub distinct_bodies: usize,
}

pub struct AccessControlOracle {
    client: reqwest::Client,
    scope: Arc<Scope>,
    budget: Arc<BudgetTracker>,
}

impl AccessControlOracle {
    pub fn new(scope: Arc<Scope>, budget: Arc<BudgetTracker>) -> Result<Self, AccessControlError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("deadhand/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| AccessControlError::Http(error.to_string()))?;
        Ok(Self {
            client,
            scope,
            budget,
        })
    }

    /// Requires two or more concrete objects to be readable without
    /// authentication, with distinct bodies containing sensitive fields, and
    /// a non-existent control object to return 404.
    pub async fn check(
        &self,
        urls: &[String],
        control_url: &str,
    ) -> Result<Option<IdorResult>, AccessControlError> {
        if urls.len() < 2 {
            return Ok(None);
        }
        let control = self.fetch(control_url).await?;
        if control.status != 404 {
            return Ok(None);
        }

        let mut transcripts = Vec::new();
        let mut hashes = std::collections::BTreeSet::new();
        let mut sensitive = std::collections::BTreeSet::new();
        for url in urls {
            let transcript = self.fetch(url).await?;
            if transcript.status != 200 {
                return Ok(None);
            }
            let content_type = transcript.content_type.clone().unwrap_or_default();
            let looks_json = content_type.contains("json")
                || transcript.body_preview.trim_start().starts_with('{')
                || transcript.body_preview.trim_start().starts_with('[');
            if !looks_json {
                return Ok(None);
            }
            for field in sensitive_fields(&transcript.body_preview) {
                sensitive.insert(field);
            }
            hashes.insert(transcript.body_sha256.clone());
            transcripts.push(transcript);
        }
        if hashes.len() < 2 || sensitive.is_empty() {
            return Ok(None);
        }

        Ok(Some(IdorResult {
            urls: urls.to_vec(),
            transcripts,
            control_url: control_url.to_string(),
            control_status: control.status,
            sensitive_fields: sensitive.into_iter().map(str::to_string).collect(),
            distinct_bodies: hashes.len(),
        }))
    }

    async fn fetch(&self, raw_url: &str) -> Result<ObjectTranscript, AccessControlError> {
        let url = Url::parse(raw_url)
            .map_err(|error| AccessControlError::InvalidUrl(format!("{raw_url}: {error}")))?;
        self.scope.check_url(&url)?;
        let host = url
            .host_str()
            .ok_or_else(|| AccessControlError::InvalidUrl("URL has no host".to_string()))?
            .trim_matches(['[', ']'])
            .to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let ips: Vec<std::net::IpAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| AccessControlError::Http(format!("DNS: {error}")))?
            .map(|socket| socket.ip())
            .collect();
        self.scope.check_resolved(&host, &ips)?;
        self.budget.try_consume_requests(1)?;

        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|error| AccessControlError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let body = response
            .bytes()
            .await
            .map_err(|error| AccessControlError::Http(error.to_string()))?;
        let preview = String::from_utf8_lossy(&body[..body.len().min(131_072)]).to_string();
        Ok(ObjectTranscript {
            url: raw_url.to_string(),
            status,
            content_type,
            body_preview: preview.chars().take(4_096).collect(),
            body_sha256: hex::encode(Sha256::digest(&body)),
        })
    }
}

fn sensitive_fields(body: &str) -> Vec<&'static str> {
    const FIELDS: &[&str] = &[
        "email",
        "role",
        "token",
        "password",
        "phone",
        "address",
        "ssn",
        "credit_card",
        "apikey",
        "api_key",
        "secret",
    ];
    let lower = body.to_ascii_lowercase();
    FIELDS
        .iter()
        .copied()
        .filter(|field| lower.contains(&format!("\"{field}\"")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sensitive_fields() {
        let body = r#"{"id":1,"email":"a@example.test","role":"admin"}"#;
        let fields = sensitive_fields(body);
        assert!(fields.contains(&"email"));
        assert!(fields.contains(&"role"));
    }

    #[test]
    fn ignores_benign_fields() {
        assert!(sensitive_fields(r#"{"status":"ok","version":"1"}"#).is_empty());
    }
}
