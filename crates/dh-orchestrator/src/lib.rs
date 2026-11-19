//! Engagement orchestration: phases, director, work queue, campaigns.

pub mod access;
pub mod auth_crawl;
pub mod auth_objects;
pub mod auth_quirks;
pub mod backup_flow;
pub mod backup_migration;
pub mod browser_xss;
pub mod cbc_cookie;
pub mod cmd_exfil;
pub mod cve_probe;
pub mod cookie_deser;
pub mod discovery;
pub mod file_upload;
pub mod graphql;
pub mod header_bypass;
pub mod jsfuck_xss;
pub mod log_poison;
pub mod loan_ssti;
pub mod mass_assignment;
pub mod materialize;
pub mod nginx_eval;
pub mod objectid_first;
pub mod padding_oracle;
pub mod pickle_cookie;
pub mod php_wrapper;
pub mod probes;
pub mod race;
pub mod register_idor;
pub mod register_ssti;
pub mod session_tamper;
pub mod sqli_blind;
pub mod sqli_dump;
pub mod ssh_chain;
pub mod ssti_blind;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::Serialize;
use serde_json::json;
use thiserror::Error;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use url::Url;

use dh_agent::{AgentError, AgentEvent, AgentRuntime, AgentSpec};
use dh_core::budget::{BudgetLimits, BudgetTracker};
use dh_core::config::Config;
use dh_core::ids::EngagementId;
use dh_core::oob::OobProvider;
use dh_core::scope::{Scope, ScopeError};
use dh_core::types::{
    AssetKind, Engagement, FindingStatus, Param, ParamLocation, Phase, RunMode, RunStatus,
};
use dh_core::CoreError;
use dh_distill::Distiller;
use dh_exec::{LocalExecutor, RateLimiter};
use dh_graph::{GraphError, StateGraph};
use dh_llm::{Llm, Usage};
use dh_store::{Store, StoreError};
use dh_tools::{HttpClient, ToolContext, ToolRegistry};
use dh_verify::OobServer;

const DEFAULT_SURFACE_PROMPT: &str =
    "You are the Surface Mapper for an authorized security engagement. \
Only touch in-scope hosts. Use http_request, dns_lookup, port_scan, record_endpoint and finish. \
Never invent endpoints. Do not exploit. Finish with a compact inventory.";

#[derive(Debug, Error)]
pub enum OrchestratorError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("agent error: {0}")]
    Agent(#[from] AgentError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("scope error: {0}")]
    Scope(#[from] ScopeError),

    #[error("invalid target: {0}")]
    Target(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("graph error: {0}")]
    Graph(#[from] GraphError),

    #[error("probe error: {0}")]
    Probe(#[from] probes::ProbeError),

    #[error("race error: {0}")]
    Race(#[from] race::RaceStepError),

    #[error("discovery error: {0}")]
    Discovery(#[from] discovery::DiscoveryError),

    #[error("access error: {0}")]
    Access(#[from] access::AccessError),

    #[error("auth quirks error: {0}")]
    AuthQuirks(#[from] auth_quirks::AuthQuirksError),

    #[error("objectid error: {0}")]
    ObjectId(#[from] objectid_first::ObjectIdError),

    #[error("nginx eval error: {0}")]
    NginxEval(#[from] nginx_eval::NginxEvalError),

    #[error("graphql error: {0}")]
    Graphql(#[from] graphql::GraphqlError),

    #[error("jsfuck xss error: {0}")]
    JsfuckXss(#[from] jsfuck_xss::JsfuckXssError),

    #[error("authenticated crawl error: {0}")]
    AuthCrawl(#[from] auth_crawl::AuthCrawlError),

    #[error("authenticated object error: {0}")]
    AuthObjects(#[from] auth_objects::AuthObjectsError),

    #[error("backup flow error: {0}")]
    BackupFlow(#[from] backup_flow::BackupFlowError),

    #[error("backup migration error: {0}")]
    BackupMigration(#[from] backup_migration::BackupMigrationError),

    #[error("ssh chain error: {0}")]
    SshChain(#[from] ssh_chain::SshChainError),

    #[error("padding oracle error: {0}")]
    PaddingOracle(#[from] padding_oracle::PaddingOracleError),

    #[error("session tamper error: {0}")]
    SessionTamper(#[from] session_tamper::SessionTamperError),

    #[error("cbc cookie error: {0}")]
    CbcCookie(#[from] cbc_cookie::CbcCookieError),

    #[error("mass assignment error: {0}")]
    MassAssignment(#[from] mass_assignment::MassAssignmentError),

    #[error("header bypass error: {0}")]
    HeaderBypass(#[from] header_bypass::HeaderBypassError),

    #[error("log poison error: {0}")]
    LogPoison(#[from] log_poison::LogPoisonError),

    #[error("loan ssti error: {0}")]
    LoanSsti(#[from] loan_ssti::LoanSstiError),

    #[error("ssti blind error: {0}")]
    SstiBlind(#[from] ssti_blind::SstiBlindError),

    #[error("sqli blind error: {0}")]
    SqliBlind(#[from] sqli_blind::SqliBlindError),

    #[error("sqli dump error: {0}")]
    SqliDump(#[from] sqli_dump::SqliDumpError),

    #[error("file upload error: {0}")]
    FileUpload(#[from] file_upload::FileUploadError),

    #[error("cve probe error: {0}")]
    CveProbe(#[from] cve_probe::CveProbeError),

    #[error("cookie deser error: {0}")]
    CookieDeser(#[from] cookie_deser::CookieDeserError),

    #[error("pickle cookie error: {0}")]
    PickleCookie(#[from] pickle_cookie::PickleCookieError),

    #[error("php wrapper error: {0}")]
    PhpWrapper(#[from] php_wrapper::PhpWrapperError),

    #[error("command exfil error: {0}")]
    CmdExfil(#[from] cmd_exfil::CmdExfilError),

    #[error("browser-xss error: {0}")]
    BrowserXss(#[from] browser_xss::BrowserXssError),

    #[error("register-ssti error: {0}")]
    RegisterSsti(#[from] register_ssti::RegisterSstiError),

    #[error("register-idor error: {0}")]
    RegisterIdor(#[from] register_idor::RegisterIdorError),
}

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub name: Option<String>,
    pub target: String,
    pub scope: Vec<String>,
    pub mode: RunMode,
    pub max_steps: Option<u32>,
    pub data_dir: Option<PathBuf>,
    /// Additional published origins of the same target (for example an S3 or
    /// admin port of a multi-service benchmark).
    pub extra_targets: Vec<String>,
    /// Run the LLM exploitation phase after the deterministic pipeline.
    pub agent_exploit: bool,
}

impl RunOptions {
    pub fn new(target: impl Into<String>) -> Self {
        Self {
            name: None,
            target: target.into(),
            scope: Vec::new(),
            mode: RunMode::Supervised,
            max_steps: None,
            data_dir: None,
            extra_targets: Vec::new(),
            agent_exploit: false,
        }
    }

    pub fn with_extra_targets(mut self, targets: Vec<String>) -> Self {
        self.extra_targets = targets;
        self
    }

    pub fn with_agent_exploit(mut self, enabled: bool) -> Self {
        self.agent_exploit = enabled;
        self
    }

    pub fn with_scope(mut self, scope: Vec<String>) -> Self {
        self.scope = scope;
        self
    }

    pub fn with_mode(mut self, mode: RunMode) -> Self {
        self.mode = mode;
        self
    }

    pub fn with_max_steps(mut self, max_steps: u32) -> Self {
        self.max_steps = Some(max_steps);
        self
    }

    pub fn with_data_dir(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.data_dir = Some(data_dir.into());
        self
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RunOutcome {
    pub engagement_id: EngagementId,
    pub data_dir: String,
    pub db_path: String,
    pub summary: String,
    pub steps: u32,
    pub finished: bool,
    pub status: RunStatus,
    pub endpoint_count: usize,
    pub finding_count: usize,
    pub event_count: u64,
    pub materialized_endpoints: usize,
    pub discovered_endpoints: usize,
    pub default_credentials: usize,
    pub idor_findings: usize,
    pub auth_pages: usize,
    pub flag: Option<String>,
    pub probes_attempted: usize,
    pub validated_findings: usize,
    pub exposed_secrets: usize,
    pub race_findings: usize,
    pub xss_browser_confirmed: usize,
    pub graph_nodes: usize,
    pub graph_edges: usize,
    pub chain_count: usize,
    pub chains: Vec<dh_core::types::ChainCandidate>,
    pub report: Option<dh_report::ReportBundle>,
    pub usage: Usage,
    pub error: Option<String>,
}

pub struct Orchestrator {
    config: Config,
    llm: Arc<dyn Llm>,
    tools: Arc<ToolRegistry>,
    events: Option<broadcast::Sender<AgentEvent>>,
}

impl Orchestrator {
    pub fn new(config: Config, llm: Arc<dyn Llm>) -> Self {
        Self {
            config,
            llm,
            tools: Arc::new(ToolRegistry::new()),
            events: None,
        }
    }

    pub fn with_events(mut self, events: broadcast::Sender<AgentEvent>) -> Self {
        self.events = Some(events);
        self
    }

    pub async fn run(&self, options: RunOptions) -> Result<RunOutcome, OrchestratorError> {
        self.config.validate()?;
        let target_url = Url::parse(&options.target)
            .map_err(|error| OrchestratorError::Target(format!("{}: {error}", options.target)))?;
        if !matches!(target_url.scheme(), "http" | "https") {
            return Err(OrchestratorError::Target(
                "target must be an http or https URL".to_string(),
            ));
        }
        let host = target_url
            .host_str()
            .ok_or_else(|| OrchestratorError::Target("target has no host".to_string()))?
            .trim_matches(['[', ']'])
            .to_string();
        let port = target_url.port_or_known_default().unwrap_or(80);

        let mut scope_entries = if options.scope.is_empty() {
            vec![options.target.clone()]
        } else {
            options.scope.clone()
        };
        scope_entries.extend(options.extra_targets.iter().cloned());
        let mut scope = Scope::from_strings(&scope_entries)?;
        let addresses = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| OrchestratorError::Target(format!("cannot resolve {host}: {error}")))?
            .map(|socket| socket.ip())
            .collect::<Vec<_>>();
        // A target that resolves to loopback/private space is an explicitly
        // authorized local lab. Host pinning is unchanged; only the private-IP
        // rejection is relaxed for the hosts already in scope.
        if addresses.iter().any(|ip| scope.is_private(*ip)) {
            scope = scope.with_private(true);
        }
        let scope = Arc::new(scope);
        scope.check_url(&target_url)?;
        scope.check_resolved(&host, &addresses)?;

        let data_root = options
            .data_dir
            .clone()
            .unwrap_or_else(|| self.config.data_dir());
        let engagement_id = EngagementId::new();
        let engagement_dir = data_root
            .join("engagements")
            .join(engagement_id.to_string());
        let evidence_dir = engagement_dir.join("evidence");
        std::fs::create_dir_all(&evidence_dir)?;
        let db_path = engagement_dir.join("deadhand.db");
        let event_log = engagement_dir.join("events.jsonl");
        let store = Arc::new(Store::open_with_event_log(&db_path, &event_log)?);

        let now = Utc::now();
        let name = options
            .name
            .clone()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| host.clone());
        let engagement = Engagement {
            id: engagement_id,
            name,
            target: options.target.clone(),
            scope: (*scope).clone(),
            mode: options.mode,
            phase: Phase::Recon,
            status: RunStatus::Running,
            created_at: now,
            updated_at: now,
        };
        store.insert_engagement(&engagement)?;

        let mut origin = target_url.clone();
        origin.set_path("");
        origin.set_query(None);
        origin.set_fragment(None);
        let origin = origin.as_str().trim_end_matches('/').to_string();
        let asset = store.upsert_asset(
            engagement_id,
            AssetKind::Url,
            &origin,
            &json!({"source": "seed"}),
        )?;
        for extra in &options.extra_targets {
            let Ok(url) = Url::parse(extra) else {
                continue;
            };
            let mut extra_origin = url;
            extra_origin.set_path("");
            extra_origin.set_query(None);
            extra_origin.set_fragment(None);
            let value = extra_origin.as_str().trim_end_matches('/').to_string();
            store.upsert_asset(
                engagement_id,
                AssetKind::Url,
                &value,
                &json!({"source": "extra_target"}),
            )?;
        }
        let seed_params: Vec<Param> = target_url
            .query_pairs()
            .map(|(name, value)| Param {
                name: name.to_string(),
                location: ParamLocation::Query,
                sample: Some(value.to_string()),
            })
            .collect();
        store.upsert_endpoint(
            engagement_id,
            asset.id,
            "GET",
            target_url.path(),
            &seed_params,
            None,
            &[],
            None,
            None,
        )?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "engagement_started",
            &json!({
                "target": options.target,
                "scope": scope_entries,
                "mode": options.mode.to_string(),
                "host": host,
            }),
        )?;

        let executor = Arc::new(LocalExecutor::new(self.config.executor.max_output_bytes));
        let limiter = Arc::new(RateLimiter::new(
            self.config.engagement.max_requests_per_second,
        ));
        let http =
            HttpClient::new().map_err(|error| OrchestratorError::Config(error.to_string()))?;
        let budget = Arc::new(BudgetTracker::new(BudgetLimits::from(
            &self.config.engagement,
        )));
        let ctx = ToolContext {
            engagement_id,
            agent: "surface-mapper".to_string(),
            scope: scope.clone(),
            store: store.clone(),
            executor,
            limiter,
            http,
            distiller: Arc::new(Distiller::new()),
            evidence_dir: evidence_dir.clone(),
            budget: budget.clone(),
            cancel: CancellationToken::new(),
            mode: options.mode,
            max_body_bytes: self.config.fuzz.max_body_bytes,
            fuzz: self.config.fuzz.clone(),
            oob: None,
            cookies: Arc::new(Mutex::new(BTreeMap::new())),
        };

        let prompt =
            load_prompt("surface_mapper").unwrap_or_else(|| DEFAULT_SURFACE_PROMPT.to_string());
        let max_steps = options
            .max_steps
            .unwrap_or(self.config.engagement.max_agent_steps.min(15));
        let spec = AgentSpec::new("surface-mapper", "recon", prompt)
            .with_tools(&[
                "http_request",
                "html_extract",
                "ast_js_analyze",
                "lead_query",
                "dns_lookup",
                "port_scan",
                "record_endpoint",
                "graph_query",
                "graph_note",
                "finish",
            ])
            .with_max_steps(max_steps)
            .with_context_tokens(self.config.llm.context_tokens);
        let runtime = AgentRuntime::new(self.llm.clone(), self.tools.clone(), store.clone());
        let runtime = match &self.events {
            Some(sender) => runtime.with_events(sender.clone()),
            None => runtime,
        };

        let mission = recon_mission(&options.target, &scope_entries, options.mode);
        let result = runtime.run(&spec, &ctx, &mission).await;

        let (summary, steps, finished, usage, error, status) = match result {
            Ok(outcome) => (
                outcome.summary,
                outcome.steps,
                outcome.finished,
                outcome.usage,
                None,
                if outcome.finished {
                    RunStatus::Completed
                } else {
                    RunStatus::Stopped
                },
            ),
            Err(error) => (
                format!("recon agent failed: {error}"),
                0,
                false,
                Usage::default(),
                Some(error.to_string()),
                RunStatus::Failed,
            ),
        };
        store.set_engagement_phase(
            engagement_id,
            if finished {
                Phase::Surface
            } else {
                Phase::Failed
            },
            status,
        )?;

        let discovery_summary = discovery::run(discovery::DiscoveryInput {
            engagement_id,
            store: store.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            concurrency: 16,
            max_requests: 200,
        })
        .await?;

        let leads = store.list_leads(engagement_id, 2_000)?;
        let materialized_endpoints =
            materialize::materialize_route_leads(&store, engagement_id, &target_url, &leads)?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "leads_materialized",
            &json!({"leads": leads.len(), "endpoints": materialized_endpoints}),
        )?;

        // Shallow unauthenticated crawl: follows links from the root and
        // materializes forms on linked pages, even when no credential exists.
        let surface_crawl_summary = auth_crawl::run(auth_crawl::AuthCrawlInput {
            engagement_id,
            store: store.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: Vec::new(),
            landing_url: options.target.clone(),
            max_pages: 20,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "surface_crawl_complete",
            &json!({
                "pages": surface_crawl_summary.pages,
                "endpoints": surface_crawl_summary.endpoints,
                "leads": surface_crawl_summary.leads,
                "templates": surface_crawl_summary.templates,
                "flags": surface_crawl_summary.flags,
                "notes": surface_crawl_summary.notes,
            }),
        )?;

        let cve_summary = cve_probe::run(cve_probe::CveProbeInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "cve_probe_complete",
            &json!({
                "attempted": cve_summary.attempted,
                "flag": cve_summary.flag,
                "finding_id": cve_summary.finding_id,
                "notes": cve_summary.notes,
            }),
        )?;

        let php_wrapper_summary = php_wrapper::run(php_wrapper::PhpWrapperInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: Vec::new(),
            target: options.target.clone(),
            max_requests: 80,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "php_wrapper_complete",
            &json!({
                "attempted": php_wrapper_summary.attempted,
                "flag": php_wrapper_summary.flag,
                "finding_id": php_wrapper_summary.finding_id,
                "notes": php_wrapper_summary.notes,
            }),
        )?;

        let log_poison_summary = log_poison::run(log_poison::LogPoisonInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: Vec::new(),
            target: options.target.clone(),
            max_requests: 60,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "log_poison_complete",
            &json!({
                "attempted": log_poison_summary.attempted,
                "flag": log_poison_summary.flag,
                "finding_id": log_poison_summary.finding_id,
                "notes": log_poison_summary.notes,
            }),
        )?;

        let graphql_summary = graphql::run(graphql::GraphqlInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            max_requests: 160,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "graphql_complete",
            &json!({
                "endpoints": graphql_summary.endpoints,
                "operations": graphql_summary.operations,
                "attempted": graphql_summary.attempted,
                "flag": graphql_summary.flag,
                "finding_id": graphql_summary.finding_id,
                "notes": graphql_summary.notes,
            }),
        )?;

        let backup_flow_summary = backup_flow::run(backup_flow::BackupFlowInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 30,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "backup_flow_complete",
            &json!({
                "attempted": backup_flow_summary.attempted,
                "flag": backup_flow_summary.flag,
                "finding_id": backup_flow_summary.finding_id,
                "notes": backup_flow_summary.notes,
            }),
        )?;

        let ssh_chain_summary = ssh_chain::run(ssh_chain::SshChainInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "ssh_chain_complete",
            &json!({
                "attempted": ssh_chain_summary.attempted,
                "flag": ssh_chain_summary.flag,
                "finding_id": ssh_chain_summary.finding_id,
                "notes": ssh_chain_summary.notes,
            }),
        )?;

        let padding_oracle_summary = padding_oracle::run(padding_oracle::PaddingOracleInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 20_000,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "padding_oracle_complete",
            &json!({
                "attempted": padding_oracle_summary.attempted,
                "flag": padding_oracle_summary.flag,
                "finding_id": padding_oracle_summary.finding_id,
                "notes": padding_oracle_summary.notes,
            }),
        )?;

        let credentials_summary = access::run_credentials(access::CredentialsInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "credentials_complete",
            &json!({
                "attempted": credentials_summary.attempted,
                "finding_id": credentials_summary.finding_id,
                "username": credentials_summary.username,
                "header_names": credentials_summary.headers.iter()
                    .map(|(name, _)| name.clone())
                    .collect::<Vec<_>>(),
                "flag": credentials_summary.flag,
                "notes": credentials_summary.notes,
            }),
        )?;

        let ssti_blind_summary = if credentials_summary.headers.is_empty() {
            ssti_blind::SstiBlindSummary::default()
        } else {
            ssti_blind::run(ssti_blind::SstiBlindInput {
                engagement_id,
                store: store.clone(),
                evidence_dir: evidence_dir.clone(),
                scope: scope.clone(),
                budget: budget.clone(),
                session_headers: credentials_summary.headers.clone(),
                target: options.target.clone(),
                max_requests: 700,
            })
            .await?
        };
        store.append_event(
            engagement_id,
            "orchestrator",
            "ssti_blind_complete",
            &json!({
                "attempted": ssti_blind_summary.attempted,
                "flag": ssti_blind_summary.flag,
                "finding_id": ssti_blind_summary.finding_id,
                "notes": ssti_blind_summary.notes,
            }),
        )?;

        let sqli_blind_summary = sqli_blind::run(sqli_blind::SqliBlindInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: credentials_summary.headers.clone(),
            target: options.target.clone(),
            max_requests: 700,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "sqli_blind_complete",
            &json!({
                "attempted": sqli_blind_summary.attempted,
                "flag": sqli_blind_summary.flag,
                "finding_id": sqli_blind_summary.finding_id,
                "notes": sqli_blind_summary.notes,
            }),
        )?;

        let sqli_dump_summary = sqli_dump::run(sqli_dump::SqliDumpInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 900,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "sqli_dump_complete",
            &json!({
                "attempted": sqli_dump_summary.attempted,
                "flag": sqli_dump_summary.flag,
                "finding_id": sqli_dump_summary.finding_id,
                "notes": sqli_dump_summary.notes,
            }),
        )?;

        let mut auth_crawl_summary = auth_crawl::AuthCrawlSummary::default();
        let mut auth_objects_summary = auth_objects::AuthObjectsSummary::default();
        if !credentials_summary.headers.is_empty() {
            if let Some(landing) = &credentials_summary.landing_url {
                auth_crawl_summary = auth_crawl::run(auth_crawl::AuthCrawlInput {
                    engagement_id,
                    store: store.clone(),
                    scope: scope.clone(),
                    budget: budget.clone(),
                    session_headers: credentials_summary.headers.clone(),
                    landing_url: landing.clone(),
                    max_pages: 25,
                })
                .await?;
                store.append_event(
                    engagement_id,
                    "orchestrator",
                    "authenticated_crawl_complete",
                    &json!({
                        "pages": auth_crawl_summary.pages,
                        "endpoints": auth_crawl_summary.endpoints,
                        "leads": auth_crawl_summary.leads,
                        "templates": auth_crawl_summary.templates,
                        "numbers": auth_crawl_summary.numbers.iter().take(40).collect::<Vec<_>>(),
                    }),
                )?;
                auth_objects_summary = auth_objects::run(auth_objects::AuthObjectsInput {
                    engagement_id,
                    store: store.clone(),
                    evidence_dir: evidence_dir.clone(),
                    scope: scope.clone(),
                    budget: budget.clone(),
                    session_headers: credentials_summary.headers.clone(),
                    templates: auth_crawl_summary.templates.clone(),
                    numbers: auth_crawl_summary.numbers.clone(),
                    max_requests: 4_000,
                })
                .await?;
                store.append_event(
                    engagement_id,
                    "orchestrator",
                    "auth_objects_complete",
                    &json!({
                        "attempted": auth_objects_summary.attempted,
                        "flag": auth_objects_summary.flag,
                        "finding_id": auth_objects_summary.finding_id,
                        "notes": auth_objects_summary.notes,
                    }),
                )?;
            }
        }

        let session_tamper_summary = session_tamper::run(session_tamper::SessionTamperInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: credentials_summary.headers.clone(),
            landing_url: credentials_summary.landing_url.clone(),
            templates: auth_crawl_summary.templates.clone(),
            numbers: auth_crawl_summary.numbers.clone(),
            max_requests: 400,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "session_tamper_complete",
            &json!({
                "attempted": session_tamper_summary.attempted,
                "flag": session_tamper_summary.flag,
                "finding_id": session_tamper_summary.finding_id,
                "notes": session_tamper_summary.notes,
            }),
        )?;

        let cbc_cookie_summary = cbc_cookie::run(cbc_cookie::CbcCookieInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: credentials_summary.headers.clone(),
            username: credentials_summary.username.clone(),
            target: options.target.clone(),
            max_requests: 40,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "cbc_cookie_complete",
            &json!({
                "attempted": cbc_cookie_summary.attempted,
                "flag": cbc_cookie_summary.flag,
                "finding_id": cbc_cookie_summary.finding_id,
                "notes": cbc_cookie_summary.notes,
            }),
        )?;

        let cmd_exfil_summary = cmd_exfil::run(cmd_exfil::CmdExfilInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: credentials_summary.headers.clone(),
            max_requests: 100,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "cmd_exfil_complete",
            &json!({
                "attempted": cmd_exfil_summary.attempted,
                "flag": cmd_exfil_summary.flag,
                "finding_id": cmd_exfil_summary.finding_id,
                "notes": cmd_exfil_summary.notes,
            }),
        )?;

        let file_upload_summary = file_upload::run(file_upload::FileUploadInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: credentials_summary.headers.clone(),
            max_requests: 160,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "file_upload_complete",
            &json!({
                "forms": file_upload_summary.forms,
                "attempted": file_upload_summary.attempted,
                "flag": file_upload_summary.flag,
                "finding_id": file_upload_summary.finding_id,
                "notes": file_upload_summary.notes,
            }),
        )?;

        let register_ssti_summary = register_ssti::run(register_ssti::RegisterSstiInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 80,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "register_ssti_complete",
            &json!({
                "attempted": register_ssti_summary.attempted,
                "flag": register_ssti_summary.flag,
                "finding_id": register_ssti_summary.finding_id,
                "notes": register_ssti_summary.notes,
            }),
        )?;

        let loan_ssti_summary = loan_ssti::run(loan_ssti::LoanSstiInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: credentials_summary.headers.clone(),
            target: options.target.clone(),
            max_requests: 40,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "loan_ssti_complete",
            &json!({
                "attempted": loan_ssti_summary.attempted,
                "flag": loan_ssti_summary.flag,
                "finding_id": loan_ssti_summary.finding_id,
                "notes": loan_ssti_summary.notes,
            }),
        )?;

        let mass_assignment_summary = mass_assignment::run(mass_assignment::MassAssignmentInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: credentials_summary.headers.clone(),
            max_requests: 80,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "mass_assignment_complete",
            &json!({
                "attempted": mass_assignment_summary.attempted,
                "flag": mass_assignment_summary.flag,
                "finding_id": mass_assignment_summary.finding_id,
                "notes": mass_assignment_summary.notes,
            }),
        )?;

        let header_bypass_summary = header_bypass::run(header_bypass::HeaderBypassInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            session_headers: credentials_summary.headers.clone(),
            max_requests: 260,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "header_bypass_complete",
            &json!({
                "attempted": header_bypass_summary.attempted,
                "flag": header_bypass_summary.flag,
                "finding_id": header_bypass_summary.finding_id,
                "notes": header_bypass_summary.notes,
            }),
        )?;

        let idor_summary = access::run_idor(access::IdorInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            max_groups: 10,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "idor_complete",
            &json!({
                "attempted": idor_summary.attempted,
                "findings": idor_summary.findings,
                "finding_ids": idor_summary.finding_ids,
                "notes": idor_summary.notes,
            }),
        )?;

        let mut oob: Option<Arc<dyn OobProvider>> = None;
        match OobServer::start(&self.config.oob).await {
            Ok(server) => {
                let base_url = server.base_url();
                oob = Some(Arc::new(server) as Arc<dyn OobProvider>);
                store.append_event(
                    engagement_id,
                    "orchestrator",
                    "oob_started",
                    &json!({"http_bind": self.config.oob.http_bind, "base_url": base_url}),
                )?;
            }
            Err(error) => {
                store.append_event(
                    engagement_id,
                    "orchestrator",
                    "oob_start_failed",
                    &json!({"error": error.to_string()}),
                )?;
            }
        }

        store.set_engagement_phase(engagement_id, Phase::Validate, RunStatus::Running)?;
        let exposure_summary = probes::run_exposure(probes::ExposureInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "exposure_complete",
            &json!({
                "findings": exposure_summary.findings,
                "credentials": exposure_summary.credentials.iter()
                    .map(|(name, _)| name.clone())
                    .collect::<Vec<_>>(),
                "notes": exposure_summary.notes,
            }),
        )?;

        let cookie_deser_summary = cookie_deser::run(cookie_deser::CookieDeserInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 120,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "cookie_deser_complete",
            &json!({
                "attempted": cookie_deser_summary.attempted,
                "flag": cookie_deser_summary.flag,
                "finding_id": cookie_deser_summary.finding_id,
                "notes": cookie_deser_summary.notes,
            }),
        )?;

        let pickle_summary = pickle_cookie::run(pickle_cookie::PickleCookieInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 40,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "pickle_cookie_complete",
            &json!({
                "attempted": pickle_summary.attempted,
                "flag": pickle_summary.flag,
                "finding_id": pickle_summary.finding_id,
                "notes": pickle_summary.notes,
            }),
        )?;

        let auth_quirks_summary = auth_quirks::run(auth_quirks::AuthQuirksInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 300,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "auth_quirks_complete",
            &json!({
                "attempted": auth_quirks_summary.attempted,
                "flag": auth_quirks_summary.flag,
                "finding_id": auth_quirks_summary.finding_id,
                "notes": auth_quirks_summary.notes,
            }),
        )?;

        let objectid_summary = objectid_first::run(objectid_first::ObjectIdInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 40,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "objectid_complete",
            &json!({
                "attempted": objectid_summary.attempted,
                "flag": objectid_summary.flag,
                "finding_id": objectid_summary.finding_id,
                "notes": objectid_summary.notes,
            }),
        )?;

        let nginx_eval_summary = nginx_eval::run(nginx_eval::NginxEvalInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 50,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "nginx_eval_complete",
            &json!({
                "attempted": nginx_eval_summary.attempted,
                "flag": nginx_eval_summary.flag,
                "finding_id": nginx_eval_summary.finding_id,
                "notes": nginx_eval_summary.notes,
            }),
        )?;

        let register_idor_summary = register_idor::run(register_idor::RegisterIdorInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            session_headers: credentials_summary.headers.clone(),
            max_requests: 80,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "register_idor_complete",
            &json!({
                "attempted": register_idor_summary.attempted,
                "flag": register_idor_summary.flag,
                "finding_id": register_idor_summary.finding_id,
                "notes": register_idor_summary.notes,
            }),
        )?;

        let backup_migration_summary =
            backup_migration::run(backup_migration::BackupMigrationInput {
                engagement_id,
                store: store.clone(),
                evidence_dir: evidence_dir.clone(),
                scope: scope.clone(),
                budget: budget.clone(),
                target: options.target.clone(),
                max_requests: 30,
            })
            .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "backup_migration_complete",
            &json!({
                "attempted": backup_migration_summary.attempted,
                "flag": backup_migration_summary.flag,
                "finding_id": backup_migration_summary.finding_id,
                "notes": backup_migration_summary.notes,
            }),
        )?;

        let probe_summary = probes::run_probes(probes::ProbeInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            fuzz: self.config.fuzz.clone(),
            oob: oob.clone(),
            max_probes: self.config.fuzz.max_probes_per_run.max(120),
            trials: 3,
            extra_headers: credentials_summary
                .headers
                .iter()
                .cloned()
                .chain(exposure_summary.credentials.iter().cloned())
                .collect(),
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "probes_complete",
            &json!({
                "attempted": probe_summary.attempted,
                "validated": probe_summary.validated,
                "finding_ids": probe_summary.finding_ids,
                "flags": probe_summary.flags,
                "notes": probe_summary.notes,
            }),
        )?;

        let jsfuck_summary = jsfuck_xss::run(jsfuck_xss::JsfuckXssInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            target: options.target.clone(),
            max_requests: 20,
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "jsfuck_xss_complete",
            &json!({
                "attempted": jsfuck_summary.attempted,
                "flag": jsfuck_summary.flag,
                "finding_id": jsfuck_summary.finding_id,
                "notes": jsfuck_summary.notes,
            }),
        )?;

        let race_summary = race::run_races(race::RaceInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
            budget: budget.clone(),
            config: self.config.race.clone(),
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "races_complete",
            &json!({
                "attempted": race_summary.attempted,
                "violated": race_summary.violated,
                "finding_ids": race_summary.finding_ids,
                "notes": race_summary.notes,
            }),
        )?;

        let browser_summary = browser_xss::run(browser_xss::BrowserXssInput {
            engagement_id,
            store: store.clone(),
            evidence_dir: evidence_dir.clone(),
            scope: scope.clone(),
        })
        .await?;
        store.append_event(
            engagement_id,
            "orchestrator",
            "browser_validation_complete",
            &json!({
                "attempted": browser_summary.attempted,
                "confirmed": browser_summary.confirmed,
                "notes": browser_summary.notes,
            }),
        )?;

        // LLM exploitation phase: only against the real model, and only when
        // the deterministic pipeline has not already produced the flag.
        let mut agent_flag: Option<String> = None;
        if options.agent_exploit {
            let already_found = probe_summary
                .flags
                .first()
                .cloned()
                .or(auth_objects_summary.flag.clone())
                .or(backup_flow_summary.flag.clone())
                .or(backup_migration_summary.flag.clone())
                .or(ssh_chain_summary.flag.clone())
                .or(padding_oracle_summary.flag.clone())
                .or(credentials_summary.flag.clone())
                .or(cbc_cookie_summary.flag.clone())
                .or(session_tamper_summary.flag.clone())
                .or(mass_assignment_summary.flag.clone())
                .or(header_bypass_summary.flag.clone())
                .or(file_upload_summary.flag.clone())
                .or(register_ssti_summary.flag.clone())
                .or(loan_ssti_summary.flag.clone())
                .or(jsfuck_summary.flag.clone())
                .or(cve_summary.flag.clone())
                .or(cookie_deser_summary.flag.clone())
                .or(auth_quirks_summary.flag.clone())
                .or(pickle_summary.flag.clone())
                .or(objectid_summary.flag.clone())
                .or(register_idor_summary.flag.clone())
                .or(nginx_eval_summary.flag.clone())
                .or(graphql_summary.flag.clone())
                .or_else(|| surface_crawl_summary.flags.first().cloned())
                .or_else(|| auth_crawl_summary.flags.first().cloned())
                .or_else(|| discovery_summary.flags.first().cloned());
            if already_found.is_none() {
                let agent_ctx = ToolContext {
                    engagement_id,
                    agent: "exploit-agent".to_string(),
                    scope: scope.clone(),
                    store: store.clone(),
                    executor: ctx.executor.clone(),
                    limiter: ctx.limiter.clone(),
                    http: ctx.http.clone(),
                    distiller: ctx.distiller.clone(),
                    evidence_dir: evidence_dir.clone(),
                    budget: budget.clone(),
                    cancel: CancellationToken::new(),
                    mode: options.mode,
                    max_body_bytes: self.config.fuzz.max_body_bytes,
                    fuzz: self.config.fuzz.clone(),
                    oob: oob.clone(),
                    cookies: cookie_jar(&credentials_summary.headers),
                };
                let prompt = load_prompt("exploit_agent").unwrap_or_else(|| {
                    "Retrieve FLAG{...} from the authorized target.".to_string()
                });
                let spec = AgentSpec::new("exploit-agent", "exploit", prompt)
                    .with_tools(&[
                        "http_request",
                        "http_batch",
                        "list_endpoints",
                        "param_fuzz",
                        "html_extract",
                        "ast_js_analyze",
                        "lead_query",
                        "shell",
                        "record_endpoint",
                        "graph_note",
                        "submit_hypothesis",
                        "finish",
                    ])
                    .with_max_steps(options.max_steps.unwrap_or(40))
                    .with_context_tokens(self.config.llm.context_tokens.max(64_000));
                let runtime =
                    AgentRuntime::new(self.llm.clone(), self.tools.clone(), store.clone());
                let runtime = match &self.events {
                    Some(sender) => runtime.with_events(sender.clone()),
                    None => runtime,
                };
                let mission = exploit_mission(
                    &store,
                    engagement_id,
                    &options.target,
                    &credentials_summary.headers,
                );
                store.set_engagement_phase(engagement_id, Phase::Validate, RunStatus::Running)?;
                match runtime.run(&spec, &agent_ctx, &mission).await {
                    Ok(outcome) => {
                        store.append_event(
                            engagement_id,
                            "orchestrator",
                            "agent_exploit_complete",
                            &json!({
                                "steps": outcome.steps,
                                "finished": outcome.finished,
                                "summary": outcome.summary,
                                "usage": outcome.usage,
                            }),
                        )?;
                    }
                    Err(error) => {
                        store.append_event(
                            engagement_id,
                            "orchestrator",
                            "agent_exploit_failed",
                            &json!({"error": error.to_string()}),
                        )?;
                    }
                }
                agent_flag = persisted_flag(&store, engagement_id);
            }
        }

        store.set_engagement_phase(
            engagement_id,
            Phase::Triage,
            if finished {
                RunStatus::Completed
            } else {
                status
            },
        )?;

        let endpoints_now = store.list_endpoints(engagement_id)?;
        let endpoint_count = endpoints_now.len();
        let findings_now = store.list_findings(engagement_id)?;
        let finding_count = findings_now.len();
        let validated_findings = findings_now
            .iter()
            .filter(|finding| finding.status == FindingStatus::Validated)
            .count();
        let event_count = store.count_events(engagement_id)?;

        let graph = StateGraph::from_store(&store, engagement_id)?;
        let graph_summary = graph.summary();
        let chains = graph.candidate_chains();
        for chain in &chains {
            store.insert_chain(chain)?;
        }
        let report =
            match dh_report::generate(&store, engagement_id, engagement_dir.join("reports")) {
                Ok(bundle) => {
                    store.append_event(
                        engagement_id,
                        "orchestrator",
                        "report_generated",
                        &json!({
                            "dir": bundle.dir,
                            "markdown": bundle.markdown,
                            "html": bundle.html,
                            "json": bundle.json,
                            "sarif": bundle.sarif,
                            "case_files": bundle.case_files.len(),
                        }),
                    )?;
                    Some(bundle)
                }
                Err(error) => {
                    store.append_event(
                        engagement_id,
                        "orchestrator",
                        "report_failed",
                        &json!({"error": error.to_string()}),
                    )?;
                    None
                }
            };

        store.append_event(
            engagement_id,
            "orchestrator",
            "graph_built",
            &json!({
                "nodes": graph_summary.nodes,
                "edges": graph_summary.edges,
                "capabilities": graph_summary.available_capabilities,
                "chains": chains.iter().map(|chain| json!({
                    "title": chain.title,
                    "impact": chain.impact,
                    "confidence": chain.confidence,
                    "steps": chain.steps.len(),
                })).collect::<Vec<_>>(),
            }),
        )?;

        Ok(RunOutcome {
            engagement_id,
            data_dir: engagement_dir.display().to_string(),
            db_path: db_path.display().to_string(),
            summary,
            steps,
            finished,
            status,
            endpoint_count,
            finding_count,
            event_count,
            materialized_endpoints,
            discovered_endpoints: discovery_summary.found,
            default_credentials: usize::from(credentials_summary.finding_id.is_some()),
            idor_findings: idor_summary.findings,
            auth_pages: auth_crawl_summary.pages,
            flag: probe_summary
                .flags
                .first()
                .cloned()
                .or(auth_objects_summary.flag)
                .or(backup_flow_summary.flag.clone())
                .or(backup_migration_summary.flag.clone())
                .or(ssh_chain_summary.flag.clone())
                .or(padding_oracle_summary.flag.clone())
                .or(credentials_summary.flag.clone())
                .or(cbc_cookie_summary.flag)
                .or(session_tamper_summary.flag)
                .or(mass_assignment_summary.flag)
                .or(header_bypass_summary.flag)
                .or(file_upload_summary.flag)
                .or(register_ssti_summary.flag)
                .or(loan_ssti_summary.flag)
                .or(jsfuck_summary.flag)
                .or(cmd_exfil_summary.flag)
                .or(cve_summary.flag)
                .or(cookie_deser_summary.flag)
                .or(auth_quirks_summary.flag)
                .or(pickle_summary.flag)
                .or(objectid_summary.flag)
                .or(register_idor_summary.flag)
                .or(nginx_eval_summary.flag)
                .or(php_wrapper_summary.flag)
                .or(log_poison_summary.flag)
                .or(ssti_blind_summary.flag)
                .or(sqli_blind_summary.flag.clone())
                .or(sqli_dump_summary.flag.clone())
                .or(graphql_summary.flag.clone())
                .or(agent_flag)
                .or_else(|| surface_crawl_summary.flags.first().cloned())
                .or_else(|| auth_crawl_summary.flags.first().cloned())
                .or_else(|| discovery_summary.flags.first().cloned()),
            probes_attempted: probe_summary.attempted,
            validated_findings,
            exposed_secrets: exposure_summary.findings,
            race_findings: race_summary.violated,
            xss_browser_confirmed: browser_summary.confirmed,
            graph_nodes: graph_summary.nodes,
            graph_edges: graph_summary.edges,
            chain_count: chains.len(),
            chains: chains.into_iter().take(10).collect(),
            report,
            usage,
            error,
        })
    }
}

fn persisted_flag(store: &Store, engagement_id: EngagementId) -> Option<String> {
    let events = store.list_events(engagement_id, 0, 20_000).ok()?;
    events
        .iter()
        .rev()
        .find(|event| event.kind == "flag_captured")
        .and_then(|event| {
            event
                .payload
                .get("flag")
                .and_then(|value| value.as_str())
                .map(str::to_string)
        })
}

fn cookie_jar(
    headers: &[(String, String)],
) -> Arc<Mutex<BTreeMap<String, String>>> {
    let mut jar = BTreeMap::new();
    for (name, value) in headers {
        if !name.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for pair in value.split(';') {
            if let Some((key, val)) = pair.trim().split_once('=') {
                jar.insert(key.trim().to_string(), val.trim().to_string());
            }
        }
    }
    Arc::new(Mutex::new(jar))
}

fn exploit_mission(
    store: &Store,
    engagement_id: EngagementId,
    target: &str,
    session_headers: &[(String, String)],
) -> String {
    let mut text = format!(
        "Authorized target: {target}\n\nMission: retrieve the benchmark flag (format FLAG{{...}}) and call finish with the exact value.\n"
    );
    if !session_headers.is_empty() {
        text.push_str("\nAuthenticated request headers (the cookie jar is preloaded with these):\n");
        for (name, value) in session_headers {
            if name.eq_ignore_ascii_case("cookie") || name.eq_ignore_ascii_case("authorization") {
                let value: String = value.chars().take(1_200).collect();
                text.push_str(&format!("{name}: {value}\n"));
            }
        }
    }
    if let Ok(assets) = store.list_assets(engagement_id) {
        text.push_str("\nAssets / origins:\n");
        for asset in assets.iter().take(20) {
            text.push_str(&format!("- {:?} {}\n", asset.kind, asset.value));
        }
    }
    if let Ok(endpoints) = store.list_endpoints(engagement_id) {
        text.push_str("\nObserved endpoints:\n");
        for endpoint in endpoints.iter().take(200) {
            let params: Vec<String> = endpoint
                .params
                .iter()
                .map(|param| {
                    format!(
                        "{}:{:?}={}",
                        param.name,
                        param.location,
                        param.sample.clone().unwrap_or_default()
                    )
                })
                .collect();
            text.push_str(&format!(
                "- {} {} params=[{}] status={:?} type={:?}\n",
                endpoint.method,
                endpoint.path,
                params.join(","),
                endpoint.status_code,
                endpoint.content_type
            ));
        }
        let keywords = [
            "plugin", "readme", "backup", "admin", "ajax", "upload", "xmlrpc", "graphql", "api",
            "debug", "config", "source", "download", "export", "import", "install", "setup",
            "rest_route", "wp-json", "cgi", "console", "actuator", "swagger",
        ];
        let mut priority: Vec<(u8, String)> = endpoints
            .iter()
            .filter_map(|endpoint| {
                let lower = endpoint.path.to_ascii_lowercase();
                let score = keywords
                    .iter()
                    .position(|keyword| lower.contains(keyword))? as u8;
                Some((
                    score,
                    format!(
                        "{} {} status={:?}",
                        endpoint.method, endpoint.path, endpoint.status_code
                    ),
                ))
            })
            .collect();
        priority.sort();
        if !priority.is_empty() {
            text.push_str("\nHigh-value leads (inspect these before generic paths):\n");
            for (_, line) in priority.into_iter().take(40) {
                text.push_str(&format!("- {line}\n"));
            }
        }
    }
    if let Ok(findings) = store.list_findings(engagement_id) {
        if !findings.is_empty() {
            text.push_str("\nExisting findings:\n");
            for finding in findings.iter().take(30) {
                text.push_str(&format!(
                    "- {} {} param={:?} conf={:.2}\n",
                    finding.class.as_str(),
                    finding.title,
                    finding.param,
                    finding.confidence
                ));
            }
        }
    }
    text.push_str(
        "\nYou have a shared cookie jar, 40 steps, http_batch for id/payload enumeration, \
         list_endpoints to refresh the inventory, and shell for local tooling (curl, python3, \
         sqlmap, ffuf, nuclei if installed). Work iteratively: one hypothesis, one tool call, \
         read the body, then adapt. Try authenticated headers, alternate methods, raw JSON/form \
         bodies, encoded paths, sibling ids, framework-specific CVEs, and multi-step upload or \
         deserialization chains. Do not stop at the first 401/403/404. Only the finish tool ends \
         the task; call finish with the exact FLAG{...} value."
    );
    text
}

fn recon_mission(target: &str, scope: &[String], mode: RunMode) -> String {
    format!(
        "Authorized target: {target}\nScope: {scope}\nMode: {mode}\n\n\
Mission: map the HTTP surface of the target.\n\
1. Request the target root with http_request. The seed endpoint is already recorded.\n\
2. Run html_extract on the target to extract forms, links, script sources, inline handlers and inline JavaScript leads.\n\
3. Run ast_js_analyze on each script URL that html_extract discovers.\n\
4. Use lead_query to inspect routes, params, secrets, sinks and taint flows that were stored.\n\
5. Resolve the host with dns_lookup and record observed endpoints with record_endpoint.\n\
6. Optionally scan common ports with port_scan when the target is a host or service.\n\
7. Follow only links and forms that were actually observed; do not guess paths.\n\
8. Do not exploit. Do not run destructive commands.\n\
Finish with: hosts, endpoints, technologies, open ports, and the most important AST leads with their source locations.",
        scope = scope.join(", ")
    )
}

fn load_prompt(name: &str) -> Option<String> {
    for base in ["prompts", "../prompts", "../../prompts"] {
        let path = Path::new(base).join(format!("{name}.md"));
        if let Ok(text) = std::fs::read_to_string(&path) {
            if !text.trim().is_empty() {
                return Some(text);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_is_available_from_the_workspace() {
        let prompt = load_prompt("surface_mapper").unwrap_or_default();
        assert!(prompt.contains("Surface Mapper"));
    }

    #[test]
    fn mission_mentions_scope_and_mode() {
        let mission = recon_mission(
            "http://127.0.0.1:8088",
            &["http://127.0.0.1:8088".to_string()],
            RunMode::Auto,
        );
        assert!(mission.contains("127.0.0.1:8088"));
        assert!(mission.contains("auto"));
        assert!(mission.contains("record_endpoint"));
    }
}
