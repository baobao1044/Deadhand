//! Case-file and engagement report rendering.

pub mod model;
pub mod render;

pub use model::{ReportBundle, ReportModel};

use std::collections::HashMap;
use std::path::Path;

use chrono::Utc;
use serde_json::Value;
use thiserror::Error;

use dh_core::ids::{AssetId, EndpointId, EngagementId};
use dh_core::types::{Evidence, EvidenceKind, FindingStatus};
use dh_distill::redact::redact;
use dh_store::{Store, StoreError};

use crate::model::{EventView, EvidenceView, FindingView, ReportSummary};

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

pub fn generate(
    store: &Store,
    engagement_id: EngagementId,
    out_dir: impl AsRef<Path>,
) -> Result<ReportBundle, ReportError> {
    let out_dir = out_dir.as_ref();
    std::fs::create_dir_all(out_dir.join("findings"))?;

    let engagement = store.get_engagement(engagement_id)?;
    let assets = store.list_assets(engagement_id)?;
    let endpoints = store.list_endpoints(engagement_id)?;
    let findings = store.list_findings(engagement_id)?;
    let chains = store.list_chains(engagement_id)?;
    let stored_events = store.list_events(engagement_id, 0, 20_000)?;

    let asset_by_id: HashMap<AssetId, String> = assets
        .iter()
        .map(|asset| (asset.id, asset.value.clone()))
        .collect();
    let endpoint_by_id: HashMap<EndpointId, &dh_core::types::Endpoint> = endpoints
        .iter()
        .map(|endpoint| (endpoint.id, endpoint))
        .collect();

    let mut finding_views = Vec::with_capacity(findings.len());
    for finding in &findings {
        let endpoint = finding
            .endpoint_id
            .and_then(|id| endpoint_by_id.get(&id).copied());
        let endpoint_label =
            endpoint.map(|endpoint| format!("{} {}", endpoint.method, endpoint.path));
        let url = endpoint.and_then(|endpoint| {
            asset_by_id
                .get(&endpoint.asset_id)
                .map(|origin| format!("{}{}", origin.trim_end_matches('/'), endpoint.path))
        });

        let mut evidence_views = Vec::with_capacity(finding.evidence.len());
        let mut reproduction = None;
        for evidence in &finding.evidence {
            let view = evidence_view(evidence);
            if reproduction.is_none() {
                reproduction = view.reproduction.clone();
            }
            evidence_views.push(view);
        }

        let chain_titles = chains
            .iter()
            .filter(|chain| {
                chain.steps.iter().any(|step| {
                    step.endpoint_id == finding.endpoint_id || step.finding_id == Some(finding.id)
                })
            })
            .map(|chain| chain.title.clone())
            .collect();

        finding_views.push(FindingView {
            finding: finding.clone(),
            endpoint_label,
            url,
            evidence: evidence_views,
            reproduction,
            chain_titles,
        });
    }

    let mut severity_counts = std::collections::BTreeMap::new();
    for finding in &findings {
        *severity_counts
            .entry(finding.severity.as_str().to_string())
            .or_insert(0) += 1;
    }
    let summary = ReportSummary {
        total_findings: findings.len(),
        validated_findings: findings
            .iter()
            .filter(|finding| finding.status == FindingStatus::Validated)
            .count(),
        severity_counts,
        assets: assets.len(),
        endpoints: endpoints.len(),
        chains: chains.len(),
    };
    let events = stored_events
        .into_iter()
        .map(|event| EventView {
            seq: event.seq,
            ts: event.ts,
            agent: event.agent,
            kind: event.kind,
            payload: event.payload,
        })
        .collect();

    let model = ReportModel {
        generated_at: Utc::now(),
        engagement,
        summary,
        findings: finding_views,
        chains,
        assets,
        endpoints,
        events,
    };

    let markdown = render::render_markdown(&model);
    let html = render::render_html(&model);
    let sarif = serde_json::to_string_pretty(&render::render_sarif(&model))?;
    let json = serde_json::to_string_pretty(&model)?;

    let markdown_path = out_dir.join("report.md");
    let html_path = out_dir.join("report.html");
    let json_path = out_dir.join("report.json");
    let sarif_path = out_dir.join("report.sarif");
    std::fs::write(&markdown_path, &markdown)?;
    std::fs::write(&html_path, &html)?;
    std::fs::write(&json_path, &json)?;
    std::fs::write(&sarif_path, &sarif)?;

    let mut case_files = Vec::new();
    for view in &model.findings {
        let path = out_dir
            .join("findings")
            .join(format!("{}.md", view.finding.id));
        let mut case = format!(
            "# [{}] {}\n\nEngagement: **{}**  \nTarget: `{}`  \nGenerated: {}\n\n",
            view.finding.severity.as_str().to_ascii_uppercase(),
            view.finding.title,
            model.engagement.name,
            model.engagement.target,
            model.generated_at.to_rfc3339()
        );
        case.push_str(&render::render_finding_markdown(view));
        std::fs::write(&path, case)?;
        case_files.push(path.display().to_string());
    }

    Ok(ReportBundle {
        dir: out_dir.display().to_string(),
        markdown: markdown_path.display().to_string(),
        html: html_path.display().to_string(),
        json: json_path.display().to_string(),
        sarif: sarif_path.display().to_string(),
        case_files,
    })
}

fn evidence_view(evidence: &Evidence) -> EvidenceView {
    let raw = std::fs::read_to_string(&evidence.path).unwrap_or_default();
    let value: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
    let preview = redact(&extract_preview(&value));
    EvidenceView {
        kind: evidence_kind_label(evidence.kind).to_string(),
        path: evidence.path.clone(),
        sha256: evidence.sha256.clone(),
        preview,
        reproduction: extract_reproduction(&value),
    }
}

fn extract_preview(value: &Value) -> String {
    if let Some(first) = value
        .get("evidence")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
    {
        if let Some(preview) = first
            .get("response")
            .and_then(|response| response.get("body_preview"))
            .and_then(Value::as_str)
        {
            return preview.to_string();
        }
    }
    if let Some(preview) = value
        .get("response")
        .and_then(|response| response.get("body_preview"))
        .and_then(Value::as_str)
    {
        return preview.to_string();
    }
    if let Some(body) = value.get("body").and_then(Value::as_str) {
        return body.to_string();
    }
    if let Some(stdout) = value.get("stdout").and_then(Value::as_str) {
        return stdout.to_string();
    }
    truncate(&value.to_string(), 4_000)
}

fn extract_reproduction(value: &Value) -> Option<String> {
    if let Some(first) = value
        .get("evidence")
        .and_then(Value::as_array)
        .and_then(|items| items.first())
    {
        if let Some(request) = first.get("request") {
            if let Some(curl) = curl_from_request(request) {
                return Some(curl);
            }
        }
    }
    if let Some(request) = value.get("request") {
        if let Some(curl) = curl_from_request(request) {
            return Some(curl);
        }
    }
    value
        .get("url")
        .and_then(Value::as_str)
        .map(|url| format!("curl -i -sS '{}'", shell_escape(url)))
}

fn curl_from_request(request: &Value) -> Option<String> {
    let url = request.get("url").and_then(Value::as_str)?;
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    let mut command = format!("curl -i -sS -X {method} '{}'", shell_escape(url));
    if let Some(headers) = request.get("headers") {
        if let Some(object) = headers.as_object() {
            for (name, value) in object {
                if let Some(value) = value.as_str() {
                    command.push_str(&format!(
                        " -H '{}'",
                        shell_escape(&format!("{name}: {value}"))
                    ));
                }
            }
        } else if let Some(items) = headers.as_array() {
            for item in items {
                if let Some(text) = item.as_str() {
                    command.push_str(&format!(" -H '{}'", shell_escape(text)));
                } else if let (Some(name), Some(value)) = (
                    item.get("name").and_then(Value::as_str),
                    item.get("value").and_then(Value::as_str),
                ) {
                    command.push_str(&format!(
                        " -H '{}'",
                        shell_escape(&format!("{name}: {value}"))
                    ));
                }
            }
        }
    }
    if let Some(body) = request.get("body").and_then(Value::as_str) {
        if !body.is_empty() {
            command.push_str(&format!(
                " --data-raw '{}'",
                shell_escape(&truncate(body, 4_000))
            ));
        }
    }
    Some(command)
}

fn shell_escape(value: &str) -> String {
    value.replace('\'', "'\\''")
}

fn evidence_kind_label(kind: EvidenceKind) -> &'static str {
    match kind {
        EvidenceKind::HttpTranscript => "http_transcript",
        EvidenceKind::Screenshot => "screenshot",
        EvidenceKind::BrowserExecution => "browser_execution",
        EvidenceKind::CrashInput => "crash_input",
        EvidenceKind::AsanTrace => "asan_trace",
        EvidenceKind::RaceTranscript => "race_transcript",
        EvidenceKind::OobHit => "oob_hit",
        EvidenceKind::FsmWitness => "fsm_witness",
        EvidenceKind::SmtModel => "smt_model",
        EvidenceKind::Report => "report",
        EvidenceKind::Other => "other",
    }
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use serde_json::json;

    use dh_core::ids::{EvidenceId, FindingId};
    use dh_core::scope::Scope;
    use dh_core::types::{
        AssetKind, EvidenceKind, Finding, FindingStatus, Param, ParamLocation, Severity, VulnClass,
    };

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }

    #[test]
    fn generates_all_report_formats_and_case_file() {
        let db_path = std::env::temp_dir().join(format!("deadhand-report-{}.db", uuid_like()));
        let store = Store::open(&db_path).expect("store");
        let now = Utc::now();
        let engagement = dh_core::types::Engagement {
            id: EngagementId::new(),
            name: "report-test".to_string(),
            target: "http://127.0.0.1:8088".to_string(),
            scope: Scope::from_strings(&["http://127.0.0.1:8088"]).unwrap(),
            mode: dh_core::types::RunMode::Auto,
            phase: dh_core::types::Phase::Triage,
            status: dh_core::types::RunStatus::Completed,
            created_at: now,
            updated_at: now,
        };
        store.insert_engagement(&engagement).unwrap();
        let asset = store
            .upsert_asset(
                engagement.id,
                AssetKind::Url,
                "http://127.0.0.1:8088",
                &json!({}),
            )
            .unwrap();
        let endpoint = store
            .upsert_endpoint(
                engagement.id,
                asset.id,
                "GET",
                "/search",
                &[Param {
                    name: "q".to_string(),
                    location: ParamLocation::Query,
                    sample: Some("hello".to_string()),
                }],
                Some(false),
                &["axum".to_string()],
                Some(200),
                Some("text/html"),
            )
            .unwrap();
        let finding = Finding {
            id: FindingId::new(),
            engagement_id: engagement.id,
            title: "SQL injection in GET /search parameter 'q'".to_string(),
            class: VulnClass::SqlInjection,
            cwe: Some("CWE-89".to_string()),
            endpoint_id: Some(endpoint.id),
            param: Some("q".to_string()),
            severity: Severity::High,
            cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N".to_string()),
            cvss_score: Some(7.5),
            confidence: 0.85,
            status: FindingStatus::Validated,
            impact: Some("database query influenced".to_string()),
            remediation: Some("parameterized queries".to_string()),
            evidence: Vec::new(),
            created_by: "oracle".to_string(),
            validated_by: Some("oracle".to_string()),
            created_at: now,
            updated_at: now,
        };
        store.insert_finding(&finding).unwrap();

        let evidence_dir =
            std::env::temp_dir().join(format!("deadhand-report-evidence-{}", uuid_like()));
        std::fs::create_dir_all(&evidence_dir).unwrap();
        let evidence_path = evidence_dir.join("probe.json");
        let evidence_body = json!({
            "evidence": [{
                "payload_id": "sql_error-02",
                "kind": "http",
                "request": {
                    "method": "GET",
                    "url": "http://127.0.0.1:8088/search?q=%27",
                    "headers": [{"name": "accept", "value": "*/*"}],
                    "body": ""
                },
                "response": {
                    "status": 500,
                    "body_preview": "SQL error: near \"'\": syntax error"
                }
            }],
            "top_signals": [{"kind": "error_signature", "score": 0.85}]
        });
        std::fs::write(
            &evidence_path,
            serde_json::to_vec_pretty(&evidence_body).unwrap(),
        )
        .unwrap();
        store
            .insert_evidence(&Evidence {
                id: EvidenceId::new(),
                finding_id: Some(finding.id),
                kind: EvidenceKind::HttpTranscript,
                path: evidence_path.display().to_string(),
                sha256: "abc".to_string(),
                meta: json!({}),
                created_at: now,
            })
            .unwrap();

        let out_dir = std::env::temp_dir().join(format!("deadhand-report-out-{}", uuid_like()));
        let bundle = generate(&store, engagement.id, &out_dir).expect("generate");
        assert!(std::path::Path::new(&bundle.markdown).exists());
        assert!(std::path::Path::new(&bundle.html).exists());
        assert!(std::path::Path::new(&bundle.json).exists());
        assert!(std::path::Path::new(&bundle.sarif).exists());
        assert_eq!(bundle.case_files.len(), 1);

        let markdown = std::fs::read_to_string(&bundle.markdown).unwrap();
        assert!(markdown.contains("SQL injection"));
        assert!(markdown.contains("/search"));
        let sarif: Value =
            serde_json::from_str(&std::fs::read_to_string(&bundle.sarif).unwrap()).unwrap();
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 1);
        let html = std::fs::read_to_string(&bundle.html).unwrap();
        assert!(html.contains("Deadhand Engagement Report"));

        cleanup(&db_path);
        let _ = std::fs::remove_dir_all(&evidence_dir);
        let _ = std::fs::remove_dir_all(&out_dir);
    }

    fn uuid_like() -> String {
        format!(
            "{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )
    }
}
