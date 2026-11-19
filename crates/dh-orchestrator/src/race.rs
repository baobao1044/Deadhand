use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use serde_json::json;
use sha2::{Digest, Sha256};
use thiserror::Error;

use dh_core::budget::BudgetTracker;
use dh_core::config::RaceConfig;
use dh_core::cvss::Cvss31;
use dh_core::ids::{AssetId, EndpointId, EngagementId, EvidenceId, FindingId};
use dh_core::scope::Scope;
use dh_core::types::{Evidence, EvidenceKind, Finding, FindingStatus, ParamLocation, VulnClass};
use dh_core::CoreError;
use dh_race::{RaceEngine, RaceInvariant, RaceMode, RaceSpec};
use dh_store::{Store, StoreError};

#[derive(Debug, Error)]
pub enum RaceStepError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("race error: {0}")]
    Race(#[from] dh_race::RaceError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("race setup error: {0}")]
    Setup(String),
}

pub struct RaceInput {
    pub engagement_id: EngagementId,
    pub store: Arc<Store>,
    pub evidence_dir: PathBuf,
    pub scope: Arc<Scope>,
    pub budget: Arc<BudgetTracker>,
    pub config: RaceConfig,
}

#[derive(Debug, Clone, Default)]
pub struct RaceSummary {
    pub attempted: usize,
    pub violated: usize,
    pub finding_ids: Vec<FindingId>,
    pub notes: Vec<String>,
}

/// Runs last-byte synchronized races against state-changing endpoints and
/// validates a state invariant when sibling state/reset endpoints exist.
pub async fn run_races(input: RaceInput) -> Result<RaceSummary, RaceStepError> {
    let engine = RaceEngine::new(input.scope.clone(), input.budget.clone())?;
    let assets = input.store.list_assets(input.engagement_id)?;
    let origin_by_asset: HashMap<AssetId, String> = assets
        .into_iter()
        .map(|asset| (asset.id, asset.value))
        .collect();
    let endpoints = input.store.list_endpoints(input.engagement_id)?;
    let mut existing: HashSet<(String, Option<EndpointId>)> = input
        .store
        .list_findings(input.engagement_id)?
        .into_iter()
        .filter(|finding| {
            finding.status == FindingStatus::Validated && finding.class == VulnClass::RaceCondition
        })
        .map(|finding| (finding.class.as_str().to_string(), finding.endpoint_id))
        .collect();

    let mut summary = RaceSummary::default();
    for endpoint in &endpoints {
        if !endpoint.method.eq_ignore_ascii_case("POST") || endpoint.params.is_empty() {
            continue;
        }
        let lower = endpoint.path.to_ascii_lowercase();
        if !["checkout", "coupon", "order", "race"]
            .iter()
            .any(|keyword| lower.contains(keyword))
        {
            continue;
        }
        let base_path = endpoint.path.trim_end_matches('/');
        let state_path = format!("{base_path}/state");
        let reset_path = format!("{base_path}/reset");
        let state_endpoint = endpoints.iter().find(|candidate| {
            candidate.method.eq_ignore_ascii_case("GET") && candidate.path == state_path
        });
        let reset_endpoint = endpoints.iter().find(|candidate| {
            candidate.method.eq_ignore_ascii_case("POST") && candidate.path == reset_path
        });
        let (Some(state_endpoint), Some(reset_endpoint)) = (state_endpoint, reset_endpoint) else {
            summary.notes.push(format!(
                "race skipped for {}: missing state or reset endpoint",
                endpoint.path
            ));
            continue;
        };
        let Some(origin) = origin_by_asset.get(&endpoint.asset_id) else {
            continue;
        };

        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for param in endpoint
            .params
            .iter()
            .filter(|param| matches!(param.location, ParamLocation::Body | ParamLocation::Json))
        {
            serializer.append_pair(&param.name, param.sample.as_deref().unwrap_or("1"));
        }
        let body = serializer.finish();
        if body.is_empty() {
            continue;
        }

        let origin = origin.trim_end_matches('/');
        let mut spec = RaceSpec::new(format!("{origin}{}", endpoint.path));
        spec.method = "POST".to_string();
        spec.body = body.clone().into_bytes();
        spec.headers.push((
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        ));
        spec.connections = input.config.connections;
        spec.trials = input.config.trials;
        spec.mode = input.config.mode.parse().unwrap_or(RaceMode::H1);
        spec.state_url = Some(format!("{origin}{}", state_endpoint.path));
        spec.reset_url = Some(format!("{origin}{}", reset_endpoint.path));
        spec.invariant = if body.to_ascii_lowercase().contains("coupon") {
            RaceInvariant::CouponUsesAtMost(1)
        } else {
            RaceInvariant::BalanceAtLeast(0)
        };

        summary.attempted += 1;
        let report = match engine.run(&spec).await {
            Ok(report) => report,
            Err(error) => {
                summary
                    .notes
                    .push(format!("race failed for {}: {error}", endpoint.path));
                continue;
            }
        };
        input.store.append_event(
            input.engagement_id,
            "race-oracle",
            "race_attempt",
            &json!({
                "endpoint_id": endpoint.id,
                "path": endpoint.path,
                "violated": report.violated,
                "trials": report.trials.len(),
                "summary": report.summary(),
            }),
        )?;
        if !report.violated {
            continue;
        }

        let key = (
            VulnClass::RaceCondition.as_str().to_string(),
            Some(endpoint.id),
        );
        if existing.contains(&key) {
            continue;
        }
        let first_violation = report
            .trials
            .iter()
            .find(|trial| !trial.invariant_held)
            .map(|trial| trial.invariant_detail.clone())
            .unwrap_or_else(|| "invariant violated".to_string());
        let vector = "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N";
        let parsed = Cvss31::parse(vector)
            .map_err(|error| RaceStepError::Setup(format!("invalid CVSS vector: {error}")))?;
        let now = Utc::now();
        let finding = Finding {
            id: FindingId::new(),
            engagement_id: input.engagement_id,
            title: format!(
                "race_condition in {} {} ({})",
                endpoint.method, endpoint.path, first_violation
            ),
            class: VulnClass::RaceCondition,
            cwe: Some("CWE-362".to_string()),
            endpoint_id: Some(endpoint.id),
            param: None,
            severity: parsed.severity,
            cvss_vector: Some(vector.to_string()),
            cvss_score: Some(parsed.base_score),
            confidence: 0.95,
            status: FindingStatus::Validated,
            impact: Some(
                "Concurrent requests bypass a check-and-consume invariant, allowing duplicate redemption or state corruption."
                    .to_string(),
            ),
            remediation: Some(
                "Make the check and state transition atomic with a transaction, row lock, or idempotency key."
                    .to_string(),
            ),
            evidence: Vec::new(),
            created_by: "race-oracle".to_string(),
            validated_by: Some("race-oracle".to_string()),
            created_at: now,
            updated_at: now,
        };
        input.store.insert_finding(&finding)?;

        std::fs::create_dir_all(&input.evidence_dir)?;
        let bytes = serde_json::to_vec_pretty(&report)?;
        let path = input.evidence_dir.join(format!("race-{}.json", finding.id));
        std::fs::write(&path, &bytes)?;
        input.store.insert_evidence(&Evidence {
            id: EvidenceId::new(),
            finding_id: Some(finding.id),
            kind: EvidenceKind::RaceTranscript,
            path: path.display().to_string(),
            sha256: hex::encode(Sha256::digest(&bytes)),
            meta: json!({
                "invariant": first_violation,
                "connections": report.connections,
                "trials": report.trials.len(),
                "confidence": 0.95,
            }),
            created_at: Utc::now(),
        })?;
        input.store.append_event(
            input.engagement_id,
            "race-oracle",
            "finding_validated",
            &json!({
                "finding_id": finding.id,
                "title": finding.title,
                "class": finding.class.as_str(),
                "severity": finding.severity.as_str(),
                "confidence": 0.95,
            }),
        )?;
        existing.insert(key);
        summary.violated += 1;
        summary.finding_ids.push(finding.id);
    }

    Ok(summary)
}
