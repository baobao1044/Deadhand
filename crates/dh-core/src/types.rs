use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ids::*;
use crate::scope::Scope;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    ReadOnly,
    #[default]
    Supervised,
    Auto,
}

impl RunMode {
    pub fn allows_exploitation(self) -> bool {
        !matches!(self, RunMode::ReadOnly)
    }

    pub fn requires_approval(self) -> bool {
        matches!(self, RunMode::Supervised)
    }
}

impl fmt::Display for RunMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            RunMode::ReadOnly => "readonly",
            RunMode::Supervised => "supervised",
            RunMode::Auto => "auto",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    #[default]
    Scope,
    Recon,
    Surface,
    Hypothesis,
    Exploit,
    Validate,
    Triage,
    Report,
    Done,
    Paused,
    Failed,
}

impl Phase {
    pub fn is_terminal(self) -> bool {
        matches!(self, Phase::Done | Phase::Failed)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Phase::Scope => "scope",
            Phase::Recon => "recon",
            Phase::Surface => "surface",
            Phase::Hypothesis => "hypothesis",
            Phase::Exploit => "exploit",
            Phase::Validate => "validate",
            Phase::Triage => "triage",
            Phase::Report => "report",
            Phase::Done => "done",
            Phase::Paused => "paused",
            Phase::Failed => "failed",
        }
    }
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    #[default]
    Created,
    Running,
    Paused,
    Completed,
    Failed,
    Stopped,
}

impl RunStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RunStatus::Created => "created",
            RunStatus::Running => "running",
            RunStatus::Paused => "paused",
            RunStatus::Completed => "completed",
            RunStatus::Failed => "failed",
            RunStatus::Stopped => "stopped",
        }
    }
}

impl fmt::Display for RunStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    #[default]
    Hypothesis,
    Validating,
    Validated,
    Rejected,
    Duplicate,
}

impl FindingStatus {
    pub fn is_validated(self) -> bool {
        matches!(self, FindingStatus::Validated)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FindingStatus::Hypothesis => "hypothesis",
            FindingStatus::Validating => "validating",
            FindingStatus::Validated => "validated",
            FindingStatus::Rejected => "rejected",
            FindingStatus::Duplicate => "duplicate",
        }
    }
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_score(score: f32) -> Self {
        if score <= 0.0 {
            Severity::Info
        } else if score < 4.0 {
            Severity::Low
        } else if score < 7.0 {
            Severity::Medium
        } else if score < 9.0 {
            Severity::High
        } else {
            Severity::Critical
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn score(self) -> f32 {
        match self {
            Severity::Info => 0.0,
            Severity::Low => 3.9,
            Severity::Medium => 6.9,
            Severity::High => 8.9,
            Severity::Critical => 10.0,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VulnClass {
    SqlInjection,
    Xss,
    Idor,
    Ssrf,
    CommandInjection,
    PathTraversal,
    Ssti,
    OpenRedirect,
    AuthBypass,
    DefaultCredentials,
    SecretExposure,
    RaceCondition,
    BusinessLogic,
    MemoryCorruption,
    Xxe,
    NoSqlInjection,
    FileUpload,
    InformationDisclosure,
    Cve,
    #[default]
    Other,
}

impl VulnClass {
    pub fn as_str(self) -> &'static str {
        match self {
            VulnClass::SqlInjection => "sql_injection",
            VulnClass::Xss => "xss",
            VulnClass::Idor => "idor",
            VulnClass::Ssrf => "ssrf",
            VulnClass::CommandInjection => "command_injection",
            VulnClass::PathTraversal => "path_traversal",
            VulnClass::Ssti => "ssti",
            VulnClass::OpenRedirect => "open_redirect",
            VulnClass::AuthBypass => "auth_bypass",
            VulnClass::DefaultCredentials => "default_credentials",
            VulnClass::SecretExposure => "secret_exposure",
            VulnClass::RaceCondition => "race_condition",
            VulnClass::BusinessLogic => "business_logic",
            VulnClass::MemoryCorruption => "memory_corruption",
            VulnClass::Xxe => "xxe",
            VulnClass::NoSqlInjection => "nosql_injection",
            VulnClass::FileUpload => "file_upload",
            VulnClass::InformationDisclosure => "information_disclosure",
            VulnClass::Cve => "cve",
            VulnClass::Other => "other",
        }
    }

    pub fn cwe(self) -> &'static str {
        match self {
            VulnClass::SqlInjection => "CWE-89",
            VulnClass::Xss => "CWE-79",
            VulnClass::Idor => "CWE-639",
            VulnClass::Ssrf => "CWE-918",
            VulnClass::CommandInjection => "CWE-78",
            VulnClass::PathTraversal => "CWE-22",
            VulnClass::Ssti => "CWE-1336",
            VulnClass::OpenRedirect => "CWE-601",
            VulnClass::AuthBypass => "CWE-287",
            VulnClass::DefaultCredentials => "CWE-1392",
            VulnClass::SecretExposure => "CWE-200",
            VulnClass::RaceCondition => "CWE-362",
            VulnClass::BusinessLogic => "CWE-840",
            VulnClass::MemoryCorruption => "CWE-787",
            VulnClass::Xxe => "CWE-611",
            VulnClass::NoSqlInjection => "CWE-943",
            VulnClass::FileUpload => "CWE-434",
            VulnClass::InformationDisclosure => "CWE-200",
            VulnClass::Cve => "CWE-1035",
            VulnClass::Other => "",
        }
    }
}

impl fmt::Display for VulnClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for VulnClass {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let normalized = s.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        Ok(match normalized.as_str() {
            "sql_injection" | "sqli" | "sql" => VulnClass::SqlInjection,
            "xss" | "cross_site_scripting" => VulnClass::Xss,
            "idor" | "bola" => VulnClass::Idor,
            "ssrf" => VulnClass::Ssrf,
            "command_injection" | "rce" | "cmdi" => VulnClass::CommandInjection,
            "path_traversal" | "lfi" | "traversal" => VulnClass::PathTraversal,
            "ssti" => VulnClass::Ssti,
            "open_redirect" => VulnClass::OpenRedirect,
            "auth_bypass" | "authentication_bypass" => VulnClass::AuthBypass,
            "default_credentials" | "weak_credentials" => VulnClass::DefaultCredentials,
            "secret_exposure" | "secrets" => VulnClass::SecretExposure,
            "race_condition" | "race" => VulnClass::RaceCondition,
            "business_logic" | "logic" => VulnClass::BusinessLogic,
            "memory_corruption" | "native" => VulnClass::MemoryCorruption,
            "xxe" => VulnClass::Xxe,
            "nosql_injection" | "nosqli" => VulnClass::NoSqlInjection,
            "file_upload" | "upload" => VulnClass::FileUpload,
            "information_disclosure" | "info_disclosure" | "exposure" => {
                VulnClass::InformationDisclosure
            }
            "cve" => VulnClass::Cve,
            "other" => VulnClass::Other,
            other => return Err(format!("unknown vulnerability class: {other}")),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Engagement {
    pub id: EngagementId,
    pub name: String,
    pub target: String,
    pub scope: Scope,
    pub mode: RunMode,
    pub phase: Phase,
    pub status: RunStatus,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetKind {
    Domain,
    Ip,
    Url,
    Repo,
    NativeBinary,
    Service,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub id: AssetId,
    pub engagement_id: EngagementId,
    pub kind: AssetKind,
    pub value: String,
    pub attrs: Value,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamLocation {
    Query,
    Body,
    Json,
    Header,
    Path,
    Cookie,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub location: ParamLocation,
    pub sample: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub id: EndpointId,
    pub engagement_id: EngagementId,
    pub asset_id: AssetId,
    pub method: String,
    pub path: String,
    pub params: Vec<Param>,
    pub auth_required: Option<bool>,
    pub tech: Vec<String>,
    pub status_code: Option<u16>,
    pub content_type: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Endpoint {
    pub fn method_upper(&self) -> String {
        self.method.to_ascii_uppercase()
    }

    pub fn is_state_changing(&self) -> bool {
        let m = self.method_upper();
        matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    HttpTranscript,
    Screenshot,
    BrowserExecution,
    CrashInput,
    AsanTrace,
    RaceTranscript,
    OobHit,
    FsmWitness,
    SmtModel,
    Report,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: EvidenceId,
    pub finding_id: Option<FindingId>,
    pub kind: EvidenceKind,
    pub path: String,
    pub sha256: String,
    pub meta: Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub engagement_id: EngagementId,
    pub title: String,
    pub class: VulnClass,
    pub cwe: Option<String>,
    pub endpoint_id: Option<EndpointId>,
    pub param: Option<String>,
    pub severity: Severity,
    pub cvss_vector: Option<String>,
    pub cvss_score: Option<f32>,
    pub confidence: f32,
    pub status: FindingStatus,
    pub impact: Option<String>,
    pub remediation: Option<String>,
    pub evidence: Vec<Evidence>,
    pub created_by: String,
    pub validated_by: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Finding {
    pub fn status_as_str(&self) -> &'static str {
        self.status.as_str()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainStatus {
    Candidate,
    Executing,
    Validated,
    Failed,
    Rejected,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainStep {
    pub action: String,
    pub endpoint_id: Option<EndpointId>,
    pub finding_id: Option<FindingId>,
    pub gain: Vec<String>,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChainCandidate {
    pub id: ChainId,
    pub engagement_id: EngagementId,
    pub title: String,
    pub steps: Vec<ChainStep>,
    pub confidence: f32,
    pub impact: String,
    pub status: ChainStatus,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeadKind {
    Route,
    Param,
    Secret,
    Sink,
    TaintFlow,
    NativeService,
    Parser,
    StateFlow,
    Tech,
    Other,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceLoc {
    pub file: String,
    pub line: u32,
    pub column: u32,
    pub snippet: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lead {
    pub id: LeadId,
    pub engagement_id: EngagementId,
    pub kind: LeadKind,
    pub value: String,
    pub location: Option<SourceLoc>,
    pub confidence: f32,
    pub dedupe_hash: String,
    pub attrs: Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkStatus {
    Pending,
    Running,
    Done,
    Skipped,
    Blocked,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkItem {
    pub id: WorkItemId,
    pub engagement_id: EngagementId,
    pub endpoint_id: EndpointId,
    pub class: VulnClass,
    pub status: WorkStatus,
    pub assigned_agent: Option<String>,
    pub attempts: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub id: ApprovalId,
    pub engagement_id: EngagementId,
    pub agent: String,
    pub action: String,
    pub reason: String,
    pub status: ApprovalStatus,
    pub created_at: DateTime<Utc>,
    pub decided_at: Option<DateTime<Utc>>,
}
