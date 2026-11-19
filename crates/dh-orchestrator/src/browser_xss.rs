use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use dh_core::ids::{AssetId, EngagementId, EvidenceId, FindingId};
use dh_core::scope::Scope;
use dh_core::types::{Evidence, EvidenceKind, FindingStatus, VulnClass};
use dh_store::{Store, StoreError};
use dh_verify::{BrowserError, BrowserOracle, XssExecution};

#[derive(Debug, Error)]
pub enum BrowserXssError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("browser error: {0}")]
    Browser(#[from] BrowserError),

    #[error("scope error: {0}")]
    Scope(#[from] dh_core::scope::ScopeError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub struct BrowserXssInput {
    pub engagement_id: EngagementId,
    pub store: Arc<Store>,
    pub evidence_dir: PathBuf,
    pub scope: Arc<Scope>,
}

#[derive(Debug, Clone, Default)]
pub struct BrowserXssSummary {
    pub attempted: usize,
    pub confirmed: usize,
    pub notes: Vec<String>,
}

const PAYLOADS: &[&str] = &[
    r#""><img src=x onerror="window.__dh_xss=1">"#,
    r#"<script>window.__dh_xss=1</script>"#,
    r#""><svg onload="window.__dh_xss=1">"#,
];

pub async fn run(input: BrowserXssInput) -> Result<BrowserXssSummary, BrowserXssError> {
    if std::env::var_os("DEADHAND_DISABLE_BROWSER").is_some() {
        return Ok(BrowserXssSummary {
            notes: vec!["browser confirmation disabled by DEADHAND_DISABLE_BROWSER".to_string()],
            ..Default::default()
        });
    }
    let findings = input.store.list_findings(input.engagement_id)?;
    let xss_findings: Vec<_> = findings
        .into_iter()
        .filter(|finding| {
            finding.status == FindingStatus::Validated && finding.class == VulnClass::Xss
        })
        .collect();
    if xss_findings.is_empty() {
        return Ok(BrowserXssSummary::default());
    }

    let assets = input.store.list_assets(input.engagement_id)?;
    let origins: std::collections::BTreeMap<AssetId, String> = assets
        .into_iter()
        .map(|asset| (asset.id, asset.value))
        .collect();
    let endpoints = input.store.list_endpoints(input.engagement_id)?;

    let Some(oracle) = BrowserOracle::launch().await? else {
        return Ok(BrowserXssSummary {
            attempted: 0,
            confirmed: 0,
            notes: vec!["Chrome/Edge not found; browser confirmation skipped".to_string()],
        });
    };

    let mut summary = BrowserXssSummary::default();
    for finding in &xss_findings {
        let (Some(endpoint_id), Some(param)) = (finding.endpoint_id, finding.param.as_deref())
        else {
            continue;
        };
        let Some(endpoint) = endpoints.iter().find(|endpoint| endpoint.id == endpoint_id) else {
            continue;
        };
        let Some(origin) = origins.get(&endpoint.asset_id) else {
            continue;
        };
        let url = format!("{}{}", origin.trim_end_matches('/'), endpoint.path);
        if Url::parse(&url).is_err() {
            continue;
        }
        summary.attempted += 1;
        let mut confirmed_execution: Option<XssExecution> = None;
        for payload in PAYLOADS {
            input
                .scope
                .check_url(&Url::parse(&url).expect("validated"))?;
            match oracle.check_reflected_xss(&url, param, payload).await {
                Ok(execution) if execution.executed => {
                    confirmed_execution = Some(execution);
                    break;
                }
                Ok(_) => {}
                Err(error) => summary.notes.push(format!(
                    "browser check failed for {}: {error}",
                    endpoint.path
                )),
            }
        }

        let Some(execution) = confirmed_execution else {
            input.store.append_event(
                input.engagement_id,
                "browser-oracle",
                "xss_browser_not_confirmed",
                &json!({"finding_id": finding.id, "path": endpoint.path}),
            )?;
            continue;
        };

        input.store.update_finding_confidence(finding.id, 0.99)?;
        write_execution_evidence(&input.store, &input.evidence_dir, finding.id, &execution)?;
        input.store.append_event(
            input.engagement_id,
            "browser-oracle",
            "xss_browser_confirmed",
            &json!({
                "finding_id": finding.id,
                "path": endpoint.path,
                "payload": execution.payload,
                "url": execution.url,
            }),
        )?;
        summary.confirmed += 1;
    }

    oracle.close().await;
    Ok(summary)
}

fn write_execution_evidence(
    store: &Store,
    evidence_dir: &std::path::Path,
    finding_id: FindingId,
    execution: &XssExecution,
) -> Result<(), BrowserXssError> {
    std::fs::create_dir_all(evidence_dir)?;
    let content = json!({
        "url": execution.url,
        "payload": execution.payload,
        "executed": execution.executed,
        "user_agent": execution.user_agent,
        "oracle": "chrome-cdp",
    });
    let bytes = serde_json::to_vec_pretty(&content)?;
    let path = evidence_dir.join(format!("browser-xss-{finding_id}.json"));
    std::fs::write(&path, &bytes)?;
    store.insert_evidence(&Evidence {
        id: EvidenceId::new(),
        finding_id: Some(finding_id),
        kind: EvidenceKind::BrowserExecution,
        path: path.display().to_string(),
        sha256: hex::encode(Sha256::digest(&bytes)),
        meta: json!({"oracle": "chrome-cdp", "executed": true}),
        created_at: Utc::now(),
    })?;
    Ok(())
}
