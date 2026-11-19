use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ids::EngagementId;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OobHit {
    pub token: String,
    pub engagement_id: EngagementId,
    pub kind: String,
    pub proto: String,
    pub remote_addr: String,
    pub method: Option<String>,
    pub path: Option<String>,
    pub headers: Vec<(String, String)>,
    pub body_preview: String,
    pub ts: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OobArm {
    pub token: String,
    pub url: String,
    pub dns_name: String,
    pub kind: String,
}

/// Embedded out-of-band interaction service. Implemented by dh-verify.
#[async_trait]
pub trait OobProvider: Send + Sync {
    async fn arm(&self, engagement_id: EngagementId, kind: &str) -> Result<OobArm, String>;

    async fn wait(&self, token: &str, timeout: Duration) -> Option<OobHit>;
}
