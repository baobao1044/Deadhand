use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use dh_core::types::{Asset, ChainCandidate, Endpoint, Engagement, Finding};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportModel {
    pub generated_at: DateTime<Utc>,
    pub engagement: Engagement,
    pub summary: ReportSummary,
    pub findings: Vec<FindingView>,
    pub chains: Vec<ChainCandidate>,
    pub assets: Vec<Asset>,
    pub endpoints: Vec<Endpoint>,
    pub events: Vec<EventView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportSummary {
    pub total_findings: usize,
    pub validated_findings: usize,
    pub severity_counts: BTreeMap<String, usize>,
    pub assets: usize,
    pub endpoints: usize,
    pub chains: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingView {
    pub finding: Finding,
    pub endpoint_label: Option<String>,
    pub url: Option<String>,
    pub evidence: Vec<EvidenceView>,
    pub reproduction: Option<String>,
    pub chain_titles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceView {
    pub kind: String,
    pub path: String,
    pub sha256: String,
    pub preview: String,
    pub reproduction: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventView {
    pub seq: i64,
    pub ts: DateTime<Utc>,
    pub agent: String,
    pub kind: String,
    pub payload: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportBundle {
    pub dir: String,
    pub markdown: String,
    pub html: String,
    pub json: String,
    pub sarif: String,
    pub case_files: Vec<String>,
}

impl ReportSummary {
    pub fn severity(&self, name: &str) -> usize {
        self.severity_counts.get(name).copied().unwrap_or(0)
    }
}
