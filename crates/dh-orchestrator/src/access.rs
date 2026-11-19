use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use dh_core::budget::BudgetTracker;
use dh_core::cvss::Cvss31;
use dh_core::ids::{AssetId, EndpointId, EngagementId, EvidenceId, FindingId};
use dh_core::scope::Scope;
use dh_core::types::{Evidence, EvidenceKind, Finding, FindingStatus, ParamLocation, VulnClass};
use dh_core::CoreError;
use dh_store::{Store, StoreError};
use dh_verify::{AccessControlError, AccessControlOracle, CredentialError, CredentialsOracle};

#[derive(Debug, Error)]
pub enum AccessError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("credential error: {0}")]
    Credential(#[from] CredentialError),

    #[error("access-control error: {0}")]
    AccessControl(#[from] AccessControlError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("setup error: {0}")]
    Setup(String),
}

pub struct CredentialsInput {
    pub engagement_id: EngagementId,
    pub store: Arc<Store>,
    pub evidence_dir: PathBuf,
    pub scope: Arc<Scope>,
    pub budget: Arc<BudgetTracker>,
}

#[derive(Debug, Clone, Default)]
pub struct CredentialsSummary {
    pub attempted: usize,
    pub finding_id: Option<FindingId>,
    pub headers: Vec<(String, String)>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub landing_url: Option<String>,
    pub flag: Option<String>,
    pub notes: Vec<String>,
}

pub async fn run_credentials(input: CredentialsInput) -> Result<CredentialsSummary, AccessError> {
    let oracle = CredentialsOracle::new(input.scope.clone(), input.budget.clone())?;
    let assets = input.store.list_assets(input.engagement_id)?;
    let origin_by_asset: BTreeMap<AssetId, String> = assets
        .into_iter()
        .map(|asset| (asset.id, asset.value))
        .collect();
    let endpoints = input.store.list_endpoints(input.engagement_id)?;
    let existing: HashSet<Option<EndpointId>> = input
        .store
        .list_findings(input.engagement_id)?
        .into_iter()
        .filter(|finding| {
            finding.status == FindingStatus::Validated
                && finding.class == VulnClass::DefaultCredentials
        })
        .map(|finding| finding.endpoint_id)
        .collect();

    let mut summary = CredentialsSummary::default();
    for endpoint in &endpoints {
        if !endpoint.method.eq_ignore_ascii_case("POST") {
            continue;
        }
        let lower = endpoint.path.to_ascii_lowercase();
        let username_field = endpoint.params.iter().find_map(|param| {
            let name = param.name.to_ascii_lowercase();
            ["username", "user", "email", "login", "userid"]
                .contains(&name.as_str())
                .then(|| param.name.clone())
        });
        let password_field = endpoint.params.iter().find_map(|param| {
            let name = param.name.to_ascii_lowercase();
            ["password", "pass", "pwd"]
                .contains(&name.as_str())
                .then(|| param.name.clone())
        });
        let looks_like_login = lower.contains("login")
            || lower.contains("signin")
            || lower.contains("auth")
            || lower.contains("session")
            || (username_field.is_some()
                && (password_field.is_some() || endpoint.params.len() == 1));
        if !looks_like_login {
            continue;
        }
        let Some(username_field) = username_field else {
            continue;
        };
        let Some(origin) = origin_by_asset.get(&endpoint.asset_id) else {
            continue;
        };
        let url = format!("{}{}", origin.trim_end_matches('/'), endpoint.path);
        let extra: Vec<(String, String)> = endpoint
            .params
            .iter()
            .filter(|param| {
                matches!(param.location, ParamLocation::Body | ParamLocation::Json)
                    && param.name != username_field
                    && password_field.as_deref() != Some(param.name.as_str())
            })
            .map(|param| {
                let lower = param.name.to_ascii_lowercase();
                // A hidden/role field is meant to be server-side state; try
                // submitting the privileged value.
                let value = if ["role", "is_admin", "admin", "isadmin", "user_type"]
                    .contains(&lower.as_str())
                {
                    if lower.contains("admin") {
                        "true".to_string()
                    } else {
                        "admin".to_string()
                    }
                } else {
                    param.sample.clone().unwrap_or_else(|| "test".to_string())
                };
                (param.name.clone(), value)
            })
            .collect();

        summary.attempted += 6;
        let mut attempt = None;
        if let Some(password_field) = &password_field {
            match oracle
                .check(&url, &username_field, password_field, &extra)
                .await
            {
                Ok(result) => attempt = result,
                Err(error) => summary.notes.push(format!(
                    "one-step credential check failed for {}: {error}",
                    endpoint.path
                )),
            }
        }
        if attempt.is_none() {
            match oracle.check_multistep(&url, &username_field, &extra).await {
                Ok(result) => attempt = result,
                Err(error) => summary.notes.push(format!(
                    "multi-step credential check failed for {}: {error}",
                    endpoint.path
                )),
            }
        }
        let Some(mut attempt) = attempt else {
            continue;
        };
        if attempt.landing_url.is_none() && !attempt.headers.is_empty() {
            attempt.landing_url = Some(format!("{}/", origin.trim_end_matches('/')));
        }
        if existing.contains(&Some(endpoint.id)) {
            summary.headers = attempt.headers;
            summary.username = Some(attempt.username);
            summary.password = Some(attempt.password);
            summary.landing_url = attempt.landing_url;
            summary.flag = attempt.flag;
            continue;
        }

        let vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        let parsed = Cvss31::parse(vector).map_err(|error| {
            AccessError::Setup(format!("invalid built-in CVSS vector: {error}"))
        })?;
        let now = Utc::now();
        let finding = Finding {
            id: FindingId::new(),
            engagement_id: input.engagement_id,
            title: format!(
                "default_credentials in {} {} ({}/{})",
                endpoint.method, endpoint.path, attempt.username, attempt.password
            ),
            class: VulnClass::DefaultCredentials,
            cwe: Some("CWE-1392".to_string()),
            endpoint_id: Some(endpoint.id),
            param: Some(username_field.clone()),
            severity: parsed.severity,
            cvss_vector: Some(vector.to_string()),
            cvss_score: Some(parsed.base_score),
            confidence: 0.95,
            status: FindingStatus::Validated,
            impact: Some(
                "A default credential pair authenticates successfully and yields a session or token."
                    .to_string(),
            ),
            remediation: Some(
                "Remove default accounts, force a credential change on first use, and enforce MFA."
                    .to_string(),
            ),
            evidence: Vec::new(),
            created_by: "access-oracle".to_string(),
            validated_by: Some("access-oracle".to_string()),
            created_at: now,
            updated_at: now,
        };
        input.store.insert_finding(&finding)?;
        write_evidence(
            &input.store,
            &input.evidence_dir,
            finding.id,
            "credentials",
            &serde_json::to_value(&attempt)?,
            json!({
                "username": attempt.username,
                "reason": attempt.reason,
                "header_names": attempt.headers.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>(),
            }),
        )?;
        input.store.append_event(
            input.engagement_id,
            "access-oracle",
            "finding_validated",
            &json!({
                "finding_id": finding.id,
                "title": finding.title,
                "class": finding.class.as_str(),
                "severity": finding.severity.as_str(),
                "confidence": 0.95,
            }),
        )?;
        summary.finding_id = Some(finding.id);
        summary.headers = attempt.headers;
        summary.username = Some(attempt.username);
        summary.password = Some(attempt.password);
        summary.landing_url = attempt.landing_url;
        summary.flag = attempt.flag;
        break;
    }
    Ok(summary)
}

pub struct IdorInput {
    pub engagement_id: EngagementId,
    pub store: Arc<Store>,
    pub evidence_dir: PathBuf,
    pub scope: Arc<Scope>,
    pub budget: Arc<BudgetTracker>,
    pub max_groups: usize,
}

#[derive(Debug, Clone, Default)]
pub struct IdorSummary {
    pub attempted: usize,
    pub findings: usize,
    pub finding_ids: Vec<FindingId>,
    pub notes: Vec<String>,
}

pub async fn run_idor(input: IdorInput) -> Result<IdorSummary, AccessError> {
    let oracle = AccessControlOracle::new(input.scope.clone(), input.budget.clone())?;
    let assets = input.store.list_assets(input.engagement_id)?;
    let origin_by_asset: BTreeMap<AssetId, String> = assets
        .into_iter()
        .map(|asset| (asset.id, asset.value))
        .collect();
    let endpoints = input.store.list_endpoints(input.engagement_id)?;
    let mut existing: HashSet<String> = input
        .store
        .list_findings(input.engagement_id)?
        .into_iter()
        .filter(|finding| {
            finding.status == FindingStatus::Validated && finding.class == VulnClass::Idor
        })
        .filter_map(|finding| finding.title.split(' ').nth(3).map(str::to_string))
        .collect();

    type IdorMember = (EndpointId, String, String);
    type IdorGroups = BTreeMap<(AssetId, String), Vec<IdorMember>>;
    let mut groups: IdorGroups = BTreeMap::new();
    for endpoint in &endpoints {
        if !endpoint.method.eq_ignore_ascii_case("GET") || !endpoint.params.is_empty() {
            continue;
        }
        if endpoint.path.contains('{') {
            continue;
        }
        let Some((pattern, _numbers)) = pattern_path(&endpoint.path) else {
            continue;
        };
        let Some(origin) = origin_by_asset.get(&endpoint.asset_id) else {
            continue;
        };
        groups
            .entry((endpoint.asset_id, pattern))
            .or_default()
            .push((
                endpoint.id,
                endpoint.path.clone(),
                format!("{}{}", origin.trim_end_matches('/'), endpoint.path),
            ));
    }

    let mut summary = IdorSummary::default();
    for ((_asset_id, pattern), members) in groups {
        if summary.attempted >= input.max_groups.max(1) {
            break;
        }
        let mut seen = BTreeSet::new();
        let members: Vec<_> = members
            .into_iter()
            .filter(|(_, path, _)| seen.insert(path.clone()))
            .collect();
        if members.len() < 2 {
            continue;
        }
        summary.attempted += 1;
        let urls: Vec<String> = members.iter().map(|(_, _, url)| url.clone()).collect();
        let control = control_url(&members[0].2, &members[0].1);
        let result = match oracle.check(&urls, &control).await {
            Ok(result) => result,
            Err(error) => {
                summary
                    .notes
                    .push(format!("idor check failed for {pattern}: {error}"));
                continue;
            }
        };
        let Some(result) = result else {
            continue;
        };
        let pattern_key = pattern.clone();
        if existing.contains(&pattern_key) {
            continue;
        }

        let vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N";
        let parsed = Cvss31::parse(vector).map_err(|error| {
            AccessError::Setup(format!("invalid built-in CVSS vector: {error}"))
        })?;
        let now = Utc::now();
        let finding = Finding {
            id: FindingId::new(),
            engagement_id: input.engagement_id,
            title: format!(
                "idor in GET {} ({} objects readable without authorization)",
                pattern,
                result.distinct_bodies
            ),
            class: VulnClass::Idor,
            cwe: Some("CWE-639".to_string()),
            endpoint_id: Some(members[0].0),
            param: None,
            severity: parsed.severity,
            cvss_vector: Some(vector.to_string()),
            cvss_score: Some(parsed.base_score),
            confidence: 0.9,
            status: FindingStatus::Validated,
            impact: Some(
                "Multiple object identifiers are readable without authentication, exposing other users' records."
                    .to_string(),
            ),
            remediation: Some(
                "Enforce object-level authorization on every request and return 404/403 for objects outside the caller's scope."
                    .to_string(),
            ),
            evidence: Vec::new(),
            created_by: "access-oracle".to_string(),
            validated_by: Some("access-oracle".to_string()),
            created_at: now,
            updated_at: now,
        };
        input.store.insert_finding(&finding)?;
        write_evidence(
            &input.store,
            &input.evidence_dir,
            finding.id,
            "idor",
            &serde_json::to_value(&result)?,
            json!({
                "pattern": pattern,
                "sensitive_fields": result.sensitive_fields,
                "objects": result.distinct_bodies,
            }),
        )?;
        input.store.append_event(
            input.engagement_id,
            "access-oracle",
            "finding_validated",
            &json!({
                "finding_id": finding.id,
                "title": finding.title,
                "class": finding.class.as_str(),
                "severity": finding.severity.as_str(),
                "confidence": 0.9,
            }),
        )?;
        existing.insert(pattern_key);
        summary.findings += 1;
        summary.finding_ids.push(finding.id);
    }
    Ok(summary)
}

fn write_evidence(
    store: &Store,
    evidence_dir: &std::path::Path,
    finding_id: FindingId,
    label: &str,
    content: &Value,
    meta: Value,
) -> Result<(), AccessError> {
    std::fs::create_dir_all(evidence_dir)?;
    let bytes = serde_json::to_vec_pretty(content)?;
    let path = evidence_dir.join(format!("{label}-{finding_id}.json"));
    std::fs::write(&path, &bytes)?;
    store.insert_evidence(&Evidence {
        id: EvidenceId::new(),
        finding_id: Some(finding_id),
        kind: EvidenceKind::HttpTranscript,
        path: path.display().to_string(),
        sha256: hex::encode(Sha256::digest(&bytes)),
        meta,
        created_at: Utc::now(),
    })?;
    Ok(())
}

fn pattern_path(path: &str) -> Option<(String, Vec<u64>)> {
    let mut pattern = Vec::new();
    let mut numbers = Vec::new();
    for part in path.split('/') {
        if !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()) {
            pattern.push("{id}".to_string());
            if let Ok(number) = part.parse::<u64>() {
                numbers.push(number);
            }
        } else {
            pattern.push(part.to_string());
        }
    }
    if numbers.is_empty() {
        None
    } else {
        Some((pattern.join("/"), numbers))
    }
}

fn control_url(sample_url: &str, path: &str) -> String {
    let mut parts: Vec<String> = path.split('/').map(str::to_string).collect();
    if let Some(index) = parts
        .iter()
        .rposition(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()))
    {
        if let Ok(number) = parts[index].parse::<u64>() {
            parts[index] = (number + 10_000).to_string();
        }
    }
    let base = sample_url
        .rsplit_once(path)
        .map(|(base, _)| base)
        .unwrap_or("");
    format!("{base}{}", parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_numeric_paths() {
        let (pattern, numbers) = pattern_path("/api/users/1").expect("pattern");
        assert_eq!(pattern, "/api/users/{id}");
        assert_eq!(numbers, vec![1]);
        assert!(pattern_path("/api/users").is_none());
    }

    #[test]
    fn control_uses_a_far_away_object() {
        let control = control_url("http://127.0.0.1:8088/api/users/1", "/api/users/1");
        assert_eq!(control, "http://127.0.0.1:8088/api/users/10001");
    }
}
