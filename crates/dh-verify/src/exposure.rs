use std::sync::{Arc, OnceLock};
use std::time::Duration;

use regex::Regex;
use serde::Serialize;
use thiserror::Error;
use url::Url;

use dh_core::budget::BudgetTracker;
use dh_core::scope::{Scope, ScopeError};
use dh_core::CoreError;

#[derive(Debug, Error)]
pub enum ExposureError {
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
pub struct Exposure {
    pub url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
    pub key: String,
    pub value: String,
    pub pattern: String,
    pub header_name: String,
}

#[derive(Debug, Clone)]
struct SecretMatch {
    key: String,
    value: String,
    pattern: String,
}

struct Fetched {
    status: u16,
    headers: Vec<(String, String)>,
    body: String,
}

pub struct ExposureOracle {
    client: reqwest::Client,
    scope: Arc<Scope>,
    budget: Arc<BudgetTracker>,
}

impl ExposureOracle {
    pub fn new(scope: Arc<Scope>, budget: Arc<BudgetTracker>) -> Result<Self, ExposureError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("deadhand/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| ExposureError::Http(error.to_string()))?;
        Ok(Self {
            client,
            scope,
            budget,
        })
    }

    pub async fn check(&self, url: &str) -> Result<Option<Exposure>, ExposureError> {
        let first = self.fetch(url).await?;
        if first.status != 200 {
            return Ok(None);
        }
        let Some(secret) = detect_secret(&first.body) else {
            return Ok(None);
        };

        let second = self.fetch(url).await?;
        if second.status != 200 {
            return Ok(None);
        }
        let Some(second_secret) = detect_secret(&second.body) else {
            return Ok(None);
        };
        if second_secret.value != secret.value || second_secret.key != secret.key {
            return Ok(None);
        }

        Ok(Some(Exposure {
            url: url.to_string(),
            status: first.status,
            headers: first.headers,
            body: first.body.chars().take(256 * 1024).collect(),
            header_name: header_name_from_key(&secret.key),
            key: secret.key,
            value: secret.value,
            pattern: secret.pattern,
        }))
    }

    async fn fetch(&self, raw_url: &str) -> Result<Fetched, ExposureError> {
        let url = Url::parse(raw_url)
            .map_err(|error| ExposureError::InvalidUrl(format!("{raw_url}: {error}")))?;
        self.scope.check_url(&url)?;
        let host = url
            .host_str()
            .ok_or_else(|| ExposureError::InvalidUrl("URL has no host".to_string()))?
            .trim_matches(['[', ']'])
            .to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let addresses: Vec<std::net::IpAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| ExposureError::Http(format!("DNS failed: {error}")))?
            .map(|socket| socket.ip())
            .collect();
        self.scope.check_resolved(&host, &addresses)?;
        self.budget.try_consume_requests(1)?;

        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|error| ExposureError::Http(error.to_string()))?;
        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    value.to_str().unwrap_or("<binary>").to_string(),
                )
            })
            .collect();
        let body = response
            .text()
            .await
            .map_err(|error| ExposureError::Http(error.to_string()))?;
        Ok(Fetched {
            status,
            headers,
            body,
        })
    }
}

fn detect_secret(body: &str) -> Option<SecretMatch> {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    let patterns = PATTERNS.get_or_init(|| {
        vec![
            (
                "json_secret",
                Regex::new(
                    r#"(?i)"(admin[_-]?token|api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|password)"\s*:\s*"([^"\r\n]{8,200})""#,
                )
                .expect("json secret regex"),
            ),
            (
                "env_secret",
                Regex::new(
                    r"(?im)^([A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD)[A-Z0-9_]*)\s*=\s*([A-Za-z0-9_\-\.]{8,200})",
                )
                .expect("env secret regex"),
            ),
            (
                "aws_access_key",
                Regex::new(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b").expect("aws regex"),
            ),
            (
                "jwt",
                Regex::new(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
                    .expect("jwt regex"),
            ),
            (
                "private_key",
                Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").expect("private key regex"),
            ),
        ]
    });

    for (pattern, regex) in patterns {
        let Some(captures) = regex.captures(body) else {
            continue;
        };
        let (key, value) = if captures.len() >= 3 {
            (
                captures
                    .get(1)
                    .map(|value| value.as_str())
                    .unwrap_or(pattern),
                captures.get(2).map(|value| value.as_str()).unwrap_or(""),
            )
        } else {
            (
                *pattern,
                captures.get(0).map(|value| value.as_str()).unwrap_or(""),
            )
        };
        if !plausible_secret(value) {
            continue;
        }
        return Some(SecretMatch {
            key: key.to_string(),
            value: value.to_string(),
            pattern: (*pattern).to_string(),
        });
    }
    None
}

fn plausible_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if value.len() < 8 || value.len() > 200 {
        return false;
    }
    if [
        "changeme",
        "example",
        "placeholder",
        "your_token",
        "your-token",
        "true",
        "false",
        "null",
        "none",
        "undefined",
        "xxxxxxxx",
    ]
    .iter()
    .any(|placeholder| lower.contains(placeholder))
    {
        return false;
    }
    let unique: std::collections::BTreeSet<char> = value.chars().collect();
    unique.len() >= 4
}

fn header_name_from_key(key: &str) -> String {
    let cleaned = key.trim().trim_matches('"').replace("_", "-");
    let named: Vec<String> = cleaned
        .split('-')
        .filter(|part| !part.is_empty())
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => format!(
                    "{}{}",
                    first.to_ascii_uppercase(),
                    chars.as_str().to_ascii_lowercase()
                ),
                None => String::new(),
            }
        })
        .collect();
    let joined = named.join("-");
    if joined.to_ascii_lowercase().starts_with("x-") {
        joined
    } else {
        format!("X-{joined}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_admin_token_from_json() {
        let body = r#"{"ADMIN_TOKEN":"lab-admin-token-9f42","DEBUG":"true"}"#;
        let secret = detect_secret(body).expect("secret");
        assert_eq!(secret.key, "ADMIN_TOKEN");
        assert_eq!(secret.value, "lab-admin-token-9f42");
        assert_eq!(header_name_from_key(&secret.key), "X-Admin-Token");
    }

    #[test]
    fn ignores_benign_json() {
        assert!(detect_secret(r#"{"status":"ok","version":"1.0"}"#).is_none());
    }

    #[test]
    fn extracts_env_style_secret() {
        let body = "API_KEY=abcdef1234567890\nDEBUG=true";
        let secret = detect_secret(body).expect("secret");
        assert_eq!(secret.key, "API_KEY");
        assert_eq!(header_name_from_key(&secret.key), "X-Api-Key");
    }
}
