use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use dh_core::budget::BudgetTracker;
use dh_core::config::FuzzConfig;
use dh_core::ids::{EngagementId, EvidenceId, FindingId};
use dh_core::oob::OobProvider;
use dh_core::scope::{Scope, ScopeError};
use dh_core::types::{Evidence, EvidenceKind, RunMode};
use dh_core::CoreError;
use dh_distill::Distiller;
use dh_exec::{ExecError, LocalExecutor, RateLimiter};
use dh_store::{Store, StoreError};

use crate::http::HttpClient;

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("invalid arguments: {0}")]
    InvalidArgs(String),

    #[error("scope violation: {0}")]
    Scope(#[from] ScopeError),

    #[error("command error: {0}")]
    Exec(#[from] ExecError),

    #[error("http error: {0}")]
    Http(String),

    #[error("storage error: {0}")]
    Store(#[from] StoreError),

    #[error("budget error: {0}")]
    Budget(#[from] CoreError),

    #[error("approval required: {0}")]
    ApprovalRequired(String),

    #[error("operation denied: {0}")]
    Denied(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("operation cancelled")]
    Cancelled,

    #[error("internal error: {0}")]
    Internal(String),
}

pub type ToolResult<T> = Result<T, ToolError>;

#[derive(Debug, Clone)]
pub struct EvidenceRef {
    pub id: EvidenceId,
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct ToolOutput {
    pub summary: String,
    pub data: Value,
    pub evidence: Option<EvidenceRef>,
    pub finish: bool,
}

impl ToolOutput {
    pub fn ok(summary: impl Into<String>, data: Value) -> Self {
        Self {
            summary: summary.into(),
            data,
            evidence: None,
            finish: false,
        }
    }

    pub fn with_evidence(mut self, evidence: EvidenceRef) -> Self {
        self.evidence = Some(evidence);
        self
    }

    pub fn finished(summary: impl Into<String>, data: Value) -> Self {
        Self {
            summary: summary.into(),
            data,
            evidence: None,
            finish: true,
        }
    }
}

pub struct ToolContext {
    pub engagement_id: EngagementId,
    pub agent: String,
    pub scope: Arc<Scope>,
    pub store: Arc<Store>,
    pub executor: Arc<LocalExecutor>,
    pub limiter: Arc<RateLimiter>,
    pub http: HttpClient,
    pub distiller: Arc<Distiller>,
    pub evidence_dir: PathBuf,
    pub budget: Arc<BudgetTracker>,
    pub cancel: CancellationToken,
    pub mode: RunMode,
    pub max_body_bytes: usize,
    pub fuzz: FuzzConfig,
    pub oob: Option<Arc<dyn OobProvider>>,
    /// Cookies learned from earlier requests in this engagement. The agent
    /// tools share this jar so multi-step login flows work without the model
    /// having to copy Set-Cookie values manually.
    pub cookies: Arc<Mutex<BTreeMap<String, String>>>,
}

impl ToolContext {
    pub fn ensure_active(&self) -> ToolResult<()> {
        if self.cancel.is_cancelled() {
            return Err(ToolError::Cancelled);
        }
        self.budget.check()?;
        Ok(())
    }

    pub fn store_evidence(
        &self,
        kind: EvidenceKind,
        label: &str,
        meta: Value,
        content: &Value,
        finding_id: Option<FindingId>,
    ) -> ToolResult<EvidenceRef> {
        std::fs::create_dir_all(&self.evidence_dir)?;
        let id = EvidenceId::new();
        let label = sanitize_label(label);
        let path = self.evidence_dir.join(format!("{label}-{id}.json"));
        let bytes = serde_json::to_vec(content)
            .map_err(|error| ToolError::InvalidArgs(format!("evidence serialization: {error}")))?;
        std::fs::write(&path, &bytes)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let evidence = Evidence {
            id,
            finding_id,
            kind,
            path: path.display().to_string(),
            sha256: sha256.clone(),
            meta,
            created_at: Utc::now(),
        };
        self.store.insert_evidence(&evidence)?;
        Ok(EvidenceRef {
            id,
            path: evidence.path,
            sha256,
        })
    }
}

fn sanitize_label(label: &str) -> String {
    let cleaned: String = label
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "evidence".to_string()
    } else {
        cleaned.chars().take(48).collect()
    }
}
