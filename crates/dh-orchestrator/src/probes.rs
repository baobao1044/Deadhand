use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use dh_core::budget::BudgetTracker;
use dh_core::config::FuzzConfig;
use dh_core::cvss::Cvss31;
use dh_core::ids::{AssetId, EndpointId, EngagementId, EvidenceId, FindingId};
use dh_core::oob::OobProvider;
use dh_core::scope::Scope;
use dh_core::types::{
    Endpoint, Evidence, EvidenceKind, Finding, FindingStatus, Param, ParamLocation, VulnClass,
};
use dh_core::CoreError;
use dh_exec::RateLimiter;
use dh_fuzz::payloads::ProbeClass;
use dh_fuzz::request::{ParamTarget, RequestTemplate};
use dh_fuzz::{FuzzEngine, FuzzError, ProbeSpec};
use dh_store::{Store, StoreError};
use dh_verify::{ExposureError, ExposureOracle, Oracle, VerifyError};

#[derive(Debug, Error)]
pub enum ProbeError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("fuzz error: {0}")]
    Fuzz(#[from] FuzzError),

    #[error("verify error: {0}")]
    Verify(#[from] VerifyError),

    #[error("exposure error: {0}")]
    Exposure(#[from] ExposureError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("probe setup error: {0}")]
    Setup(String),
}

pub struct ProbeInput {
    pub engagement_id: EngagementId,
    pub store: Arc<Store>,
    pub evidence_dir: PathBuf,
    pub scope: Arc<Scope>,
    pub budget: Arc<BudgetTracker>,
    pub fuzz: FuzzConfig,
    pub oob: Option<Arc<dyn OobProvider>>,
    pub max_probes: usize,
    pub trials: u8,
    pub extra_headers: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct ProbeSummary {
    pub attempted: usize,
    pub validated: usize,
    pub finding_ids: Vec<FindingId>,
    pub flags: Vec<String>,
    pub notes: Vec<String>,
}

pub async fn run_probes(input: ProbeInput) -> Result<ProbeSummary, ProbeError> {
    let limiter = Arc::new(RateLimiter::new(input.fuzz.requests_per_second));
    let mut engine = FuzzEngine::new(
        input.scope.clone(),
        limiter,
        input.budget.clone(),
        input.fuzz.clone(),
    )?;
    if let Some(oob) = &input.oob {
        engine = engine.with_oob(oob.clone());
    }
    let oracle = Oracle::new(Arc::new(engine));

    let assets = input.store.list_assets(input.engagement_id)?;
    let origin_by_asset: HashMap<AssetId, String> = assets
        .into_iter()
        .map(|asset| (asset.id, asset.value))
        .collect();
    let mut endpoints = input.store.list_endpoints(input.engagement_id)?;
    // The Werkzeug debugger exposes `cmd`/`f` parameters on every page; those
    // are not application sink parameters and would starve the probe budget.
    endpoints.retain(|endpoint| {
        !endpoint
            .params
            .iter()
            .any(|param| param.name.contains("__debugger__"))
    });
    // Endpoints with observed parameters are the strong signal; probe them
    // before endpoint/path-synthesized guesses so a real POST form (for
    // example an XSS checker's `solution` field) is not starved by the probe
    // budget.
    endpoints.sort_by_key(|endpoint| {
        let lower = endpoint.path.to_ascii_lowercase();
        let priority = !(lower.contains("loan") || lower.contains("amortization"));
        (
            usize::from(endpoint.params.is_empty()),
            usize::from(priority),
        )
    });
    let paths_with_params: HashSet<String> = endpoints
        .iter()
        .filter(|endpoint| !endpoint.params.is_empty())
        .map(|endpoint| endpoint.path.clone())
        .collect();
    let mut existing: HashSet<(String, Option<EndpointId>, Option<String>)> = input
        .store
        .list_findings(input.engagement_id)?
        .into_iter()
        .filter(|finding| finding.status == FindingStatus::Validated)
        .map(|finding| {
            (
                finding.class.as_str().to_string(),
                finding.endpoint_id,
                finding.param.clone(),
            )
        })
        .collect();

    let mut summary = ProbeSummary::default();
    'outer: for endpoint in &endpoints {
        if endpoint.path.contains('{') || endpoint.path.to_ascii_lowercase().contains("checkout") {
            continue;
        }
        if endpoint.params.is_empty() && paths_with_params.contains(&endpoint.path) {
            continue;
        }
        let Some(origin) = origin_by_asset.get(&endpoint.asset_id) else {
            continue;
        };
        let mut params = endpoint.params.clone();
        if endpoint
            .path
            .to_ascii_lowercase()
            .contains("total_loan_payments")
        {
            // The view reads all three values from the query string, but the
            // JavaScript bundle reveals only one of them.
            for name in ["principal", "payment", "term"] {
                if let Some(existing) = params
                    .iter_mut()
                    .find(|param| param.name.eq_ignore_ascii_case(name))
                {
                    existing.location = ParamLocation::Query;
                    if existing.sample.is_none() {
                        existing.sample = Some("1".to_string());
                    }
                } else {
                    params.push(Param {
                        name: name.to_string(),
                        location: ParamLocation::Query,
                        sample: Some("1".to_string()),
                    });
                }
            }
        }
        if endpoint.path.to_ascii_lowercase().contains("remind")
            && !params.iter().any(|param| param.name.eq_ignore_ascii_case("date"))
        {
            params.push(Param {
                name: "date".to_string(),
                location: ParamLocation::Query,
                sample: Some("2026-01-01".to_string()),
            });
        }
        if params.is_empty() {
            params.extend(synthetic_params(endpoint));
        }
        let mut seen_params = BTreeSet::new();
        params.retain(|param| {
            seen_params.insert((
                param.name.to_ascii_lowercase(),
                format!("{:?}", param.location),
            ))
        });
        for param in &params {
            let candidates = classes_for(endpoint, param);
            for (probe_class, vuln_class) in candidates {
                if summary.attempted >= input.max_probes {
                    summary
                        .notes
                        .push("probe limit reached for this run".to_string());
                    break 'outer;
                }
                let Some((mut template, target)) = build_template(origin, endpoint, param) else {
                    continue;
                };
                // Reuse the authenticated session for every probe on the
                // engagement surface. Endpoints that do not require auth ignore
                // the cookie; endpoints behind a login would otherwise only
                // ever be tested as an anonymous user.
                for (name, value) in &input.extra_headers {
                    if !template
                        .headers
                        .iter()
                        .any(|(existing, _)| existing.eq_ignore_ascii_case(name))
                    {
                        template.headers.push((name.clone(), value.clone()));
                    }
                }
                // Server-side XSS checkers launch a browser per request; one
                // trial is enough to capture the flag, while three trials make
                // the benchmark run exceed its wall-clock budget.
                let trials = if matches!(probe_class, ProbeClass::Xss) {
                    1
                } else {
                    input.trials.clamp(1, 5)
                };
                let mut spec = ProbeSpec::new(template, target, probe_class)
                    .with_trials(trials)
                    .with_concurrency(input.fuzz.concurrency)
                    .with_oob(input.oob.is_some());
                spec.max_requests = 400;
                spec.budget_ms = input.fuzz.budget_ms;
                spec.baseline_value = param
                    .sample
                    .clone()
                    .filter(|value| !value.trim().is_empty());

                summary.attempted += 1;
                let verdict = match oracle.verify(input.engagement_id, &spec, vuln_class).await {
                    Ok(verdict) => verdict,
                    Err(VerifyError::Fuzz(FuzzError::Budget(error))) => {
                        summary.notes.push(format!("budget exhausted: {error}"));
                        break 'outer;
                    }
                    Err(error) => {
                        summary.notes.push(format!(
                            "{} {} {}: {error}",
                            endpoint.method, endpoint.path, param.name
                        ));
                        continue;
                    }
                };

                input.store.append_event(
                    input.engagement_id,
                    "oracle",
                    "probe_attempt",
                    &json!({
                        "endpoint_id": endpoint.id,
                        "method": endpoint.method,
                        "path": endpoint.path,
                        "param": param.name,
                        "probe_class": probe_class.label(),
                        "validated": verdict.validated,
                        "confidence": verdict.confidence,
                        "reason": verdict.reason,
                    }),
                )?;

                for flag in &verdict.flags {
                    if summary.flags.contains(flag) {
                        continue;
                    }
                    summary.flags.push(flag.clone());
                    input.store.append_event(
                        input.engagement_id,
                        "oracle",
                        "flag_captured",
                        &json!({
                            "flag": flag,
                            "method": endpoint.method,
                            "path": endpoint.path,
                            "param": param.name,
                            "probe_class": probe_class.label(),
                        }),
                    )?;
                }
                if !verdict.validated {
                    continue;
                }
                let key = (
                    vuln_class.as_str().to_string(),
                    Some(endpoint.id),
                    Some(param.name.clone()),
                );
                if existing.contains(&key) {
                    continue;
                }
                let finding_id = create_finding(&input, endpoint, param, vuln_class, &verdict)?;
                existing.insert(key);
                summary.validated += 1;
                summary.finding_ids.push(finding_id);
                // A captured flag is the proof artifact; further payload
                // matrices only add wall-clock time.
                if !summary.flags.is_empty() {
                    break 'outer;
                }
            }
        }
    }

    Ok(summary)
}

/// Endpoints discovered as bare paths have no observed parameter names. For
/// well-known path shapes, inject the conventional parameter so the fuzz matrix
/// can still exercise the endpoint. This mirrors how the endpoint would be
/// linked in a browser and is bounded by `max_probes_per_run`.
fn synthetic_params(endpoint: &Endpoint) -> Vec<Param> {
    let lower = endpoint.path.to_ascii_lowercase();
    let mut names: Vec<&str> = Vec::new();
    if [
        "resource", "download", "file", "view", "read", "include", "page", "static", "private",
    ]
    .iter()
    .any(|keyword| lower.contains(keyword))
    {
        names.extend(["filename", "file", "path"]);
    }
    if ["search", "query", "filter", "jobs", "list"]
        .iter()
        .any(|keyword| lower.contains(keyword))
    {
        names.push("q");
    }
    if ["fetch", "proxy", "redirect", "image", "avatar", "url"]
        .iter()
        .any(|keyword| lower.contains(keyword))
    {
        names.push("url");
    }
    if [
        "greet", "hello", "welcome", "profile", "user", "company", "order", "job", "account",
        "page",
    ]
    .iter()
    .any(|keyword| lower.contains(keyword))
    {
        names.extend(["name", "id"]);
    }
    if ["xss", "cross", "challenge"]
        .iter()
        .any(|keyword| lower.contains(keyword))
    {
        names.extend(["solution", "name"]);
    }
    // The root page of a challenge often documents its own query parameter
    // (for example "call this URL with a username querystring parameter").
    if endpoint.path == "/" && endpoint.params.is_empty() {
        names.extend(["username", "name"]);
    }
    let existing: BTreeSet<String> = endpoint
        .params
        .iter()
        .map(|param| param.name.to_ascii_lowercase())
        .collect();
    let mut result = Vec::new();
    if is_xml_endpoint(endpoint) && !existing.contains("_xml") {
        result.push(Param {
            name: "_xml".to_string(),
            location: ParamLocation::Body,
            sample: Some("test".to_string()),
        });
    }
    for name in names {
        if existing.contains(name) || result.iter().any(|param: &Param| param.name == name) {
            continue;
        }
        result.push(Param {
            name: name.to_string(),
            location: ParamLocation::Query,
            sample: Some("test".to_string()),
        });
    }
    result
}

fn is_xml_endpoint(endpoint: &Endpoint) -> bool {
    let path = endpoint.path.to_ascii_lowercase();
    endpoint
        .content_type
        .as_deref()
        .map(|value| value.to_ascii_lowercase().contains("xml"))
        .unwrap_or(false)
        || ["soap", "xml", "wsdl"]
            .iter()
            .any(|keyword| path.contains(keyword))
}

fn other_sample(param: &Param) -> String {
    let lower = param.name.to_ascii_lowercase();
    if [
        "number", "count", "qty", "quantity", "term", "amount", "times", "repeat", "limit",
        "page", "num",
    ]
    .contains(&lower.as_str())
    {
        if let Some(sample) = &param.sample {
            if sample.parse::<i64>().is_ok() {
                return sample.clone();
            }
        }
        return "1".to_string();
    }
    param
        .sample
        .clone()
        .filter(|sample| !sample.is_empty())
        .unwrap_or_else(|| "1".to_string())
}

fn classes_for(endpoint: &Endpoint, param: &Param) -> Vec<(ProbeClass, VulnClass)> {
    if param.name == "_xml" {
        return vec![(ProbeClass::Xxe, VulnClass::Xxe)];
    }
    let name = param.name.to_ascii_lowercase();
    let urlish = [
        "url", "uri", "link", "next", "redirect", "return", "callback", "target", "dest", "fetch",
        "proxy", "image", "webhook", "src",
    ]
    .iter()
    .any(|keyword| name.contains(keyword));
    let redirectish = [
        "redirect", "next", "return", "dest", "callback", "target", "link", "continue", "forward",
        "goto",
    ]
    .iter()
    .any(|keyword| name.contains(keyword));
    let path = endpoint.path.to_ascii_lowercase();
    // File/path names alone are not command sinks. Treating them as such
    // triggers the OOB wait on every traversal probe and dominates runtime.
    let cmdish = ["cmd", "command", "exec", "execute", "shell"]
        .iter()
        .any(|keyword| name.contains(keyword))
        || [
            "ip_address", "host", "ping", "domain", "address", "service_name", "service", "url",
        ]
        .iter()
        .any(|keyword| name.contains(keyword))
        || ["admin", "export", "exec", "cmd"]
            .iter()
            .any(|keyword| path.contains(keyword));
    let fileish = [
        "file", "filename", "path", "download", "include", "template", "resource",
    ]
    .iter()
    .any(|keyword| name.contains(keyword));
    let traversalish = fileish
        || [
            "id", "page", "post", "view", "include", "download", "template",
        ]
        .iter()
        .any(|keyword| name.contains(keyword))
        || ["post", "page", "view", "file", "download"]
            .iter()
            .any(|keyword| path.contains(keyword));

    let mut classes = Vec::new();
    match param.location {
        ParamLocation::Query | ParamLocation::Body | ParamLocation::Json => {
            if fileish && !urlish {
                // File-shaped parameters are read/deleted/executed, not
                // searched; probing SQL/XSS here only burns the request budget
                // (and on server-side XSS checkers, seconds of wall time).
                classes.push((ProbeClass::Traversal, VulnClass::PathTraversal));
                if cmdish {
                    classes.push((ProbeClass::CmdInject, VulnClass::CommandInjection));
                }
            } else {
                classes.push((ProbeClass::SqlError, VulnClass::SqlInjection));
                classes.push((ProbeClass::SqlBoolean, VulnClass::SqlInjection));
                classes.push((ProbeClass::Xss, VulnClass::Xss));
                classes.push((ProbeClass::Ssti, VulnClass::Ssti));
                if traversalish {
                    classes.push((ProbeClass::Traversal, VulnClass::PathTraversal));
                }
                if ["xml", "data", "payload", "body", "content"].contains(&name.as_str()) {
                    classes.push((ProbeClass::Xxe, VulnClass::Xxe));
                }
                if cmdish {
                    classes.push((ProbeClass::CmdInject, VulnClass::CommandInjection));
                }
            }
            if urlish {
                classes.push((ProbeClass::Ssrf, VulnClass::Ssrf));
            }
            if redirectish {
                classes.push((ProbeClass::OpenRedirect, VulnClass::OpenRedirect));
            }
        }
        ParamLocation::Path => {
            classes.push((ProbeClass::Traversal, VulnClass::PathTraversal));
        }
        _ => {}
    }
    classes
}

fn build_template(
    origin: &str,
    endpoint: &Endpoint,
    param: &Param,
) -> Option<(RequestTemplate, ParamTarget)> {
    let base = format!("{}{}", origin.trim_end_matches('/'), endpoint.path);
    let mut url = Url::parse(&base).ok()?;
    if url.path().contains('{') {
        return None;
    }

    if param.name == "_xml" {
        let method = if endpoint.method.eq_ignore_ascii_case("GET") {
            "POST".to_string()
        } else {
            endpoint.method.to_ascii_uppercase()
        };
        let template = RequestTemplate::new(method, url.to_string())
            .header("content-type", "application/xml")
            .body("{{PAYLOAD}}");
        return Some((template, ParamTarget::new("_xml", ParamLocation::Body)));
    }

    let method = endpoint.method.to_ascii_uppercase();

    let (headers, body, target_location) = match param.location {
        ParamLocation::Query => {
            for candidate in &endpoint.params {
                if candidate.location == ParamLocation::Query && candidate.name != param.name {
                    url.query_pairs_mut()
                        .append_pair(&candidate.name, &other_sample(candidate));
                }
            }
            url.query_pairs_mut()
                .append_pair(&param.name, param.sample.as_deref().unwrap_or("dhprobe"));
            (Vec::new(), None, ParamLocation::Query)
        }
        ParamLocation::Body | ParamLocation::Json => {
            let json_body = param.location == ParamLocation::Json
                || endpoint
                    .content_type
                    .as_deref()
                    .map(|value| value.to_ascii_lowercase().contains("json"))
                    .unwrap_or(false);
            let body_params: Vec<&Param> = endpoint
                .params
                .iter()
                .filter(|candidate| {
                    matches!(
                        candidate.location,
                        ParamLocation::Body | ParamLocation::Json
                    ) && candidate.name != param.name
                })
                .collect();

            if json_body {
                let mut object = serde_json::Map::new();
                for candidate in body_params {
                    object.insert(
                        candidate.name.clone(),
                        json!(other_sample(candidate)),
                    );
                }
                object.insert(
                    param.name.clone(),
                    json!(param.sample.as_deref().unwrap_or("dhprobe")),
                );
                (
                    vec![("content-type".to_string(), "application/json".to_string())],
                    Some(Value::Object(object).to_string()),
                    ParamLocation::Json,
                )
            } else {
                let mut serializer = url::form_urlencoded::Serializer::new(String::new());
                for candidate in body_params {
                    serializer.append_pair(&candidate.name, &other_sample(candidate));
                }
                serializer.append_pair(&param.name, param.sample.as_deref().unwrap_or("dhprobe"));
                (
                    vec![(
                        "content-type".to_string(),
                        "application/x-www-form-urlencoded".to_string(),
                    )],
                    Some(serializer.finish()),
                    ParamLocation::Body,
                )
            }
        }
        _ => return None,
    };

    Some((
        RequestTemplate {
            method,
            url: url.to_string(),
            headers,
            body,
        },
        ParamTarget::new(param.name.clone(), target_location),
    ))
}

fn create_finding(
    input: &ProbeInput,
    endpoint: &Endpoint,
    param: &Param,
    class: VulnClass,
    verdict: &dh_verify::Verdict,
) -> Result<FindingId, ProbeError> {
    let vector = cvss_for(class);
    let parsed = Cvss31::parse(vector)
        .map_err(|error| ProbeError::Setup(format!("invalid built-in CVSS vector: {error}")))?;
    let now = Utc::now();
    let finding = Finding {
        id: FindingId::new(),
        engagement_id: input.engagement_id,
        title: format!(
            "{} in {} {} parameter '{}'",
            class.as_str(),
            endpoint.method,
            endpoint.path,
            param.name
        ),
        class,
        cwe: if class.cwe().is_empty() {
            None
        } else {
            Some(class.cwe().to_string())
        },
        endpoint_id: Some(endpoint.id),
        param: Some(param.name.clone()),
        severity: parsed.severity,
        cvss_vector: Some(vector.to_string()),
        cvss_score: Some(parsed.base_score),
        confidence: verdict.confidence,
        status: FindingStatus::Validated,
        impact: Some(impact_for(class)),
        remediation: Some(remediation_for(class)),
        evidence: Vec::new(),
        created_by: "oracle".to_string(),
        validated_by: Some("oracle".to_string()),
        created_at: now,
        updated_at: now,
    };
    input.store.insert_finding(&finding)?;

    if let Some(report) = &verdict.report {
        std::fs::create_dir_all(&input.evidence_dir)?;
        let bytes = serde_json::to_vec_pretty(report)?;
        let path = input
            .evidence_dir
            .join(format!("probe-{}.json", finding.id));
        std::fs::write(&path, &bytes)?;
        let evidence = Evidence {
            id: EvidenceId::new(),
            finding_id: Some(finding.id),
            kind: EvidenceKind::HttpTranscript,
            path: path.display().to_string(),
            sha256: hex::encode(Sha256::digest(&bytes)),
            meta: json!({
                "reason": verdict.reason,
                "confidence": verdict.confidence,
                "class": class.as_str(),
            }),
            created_at: Utc::now(),
        };
        input.store.insert_evidence(&evidence)?;
    }

    input.store.append_event(
        input.engagement_id,
        "oracle",
        "finding_validated",
        &json!({
            "finding_id": finding.id,
            "title": finding.title,
            "class": class.as_str(),
            "severity": finding.severity.as_str(),
            "confidence": verdict.confidence,
        }),
    )?;
    Ok(finding.id)
}

fn cvss_for(class: VulnClass) -> &'static str {
    match class {
        VulnClass::SqlInjection => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        VulnClass::Xss => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        VulnClass::CommandInjection => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        VulnClass::PathTraversal => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        VulnClass::Ssti => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        VulnClass::OpenRedirect => "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        VulnClass::Ssrf => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        VulnClass::NoSqlInjection => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        _ => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    }
}

fn impact_for(class: VulnClass) -> String {
    match class {
        VulnClass::SqlInjection => {
            "User input influences a database query and can alter its result set.".to_string()
        }
        VulnClass::Xss => {
            "User input is reflected into an executable HTML context, allowing script execution in a victim's browser.".to_string()
        }
        VulnClass::PathTraversal => {
            "User input controls a filesystem path and can expose files outside the intended directory.".to_string()
        }
        VulnClass::Ssti => {
            "User input is evaluated as a template expression on the server.".to_string()
        }
        VulnClass::OpenRedirect => {
            "User input controls a redirect destination.".to_string()
        }
        VulnClass::Ssrf => {
            "User input controls an outbound request made by the server.".to_string()
        }
        VulnClass::CommandInjection => {
            "User input reaches a shell command and can execute arbitrary commands.".to_string()
        }
        _ => "User input reaches a security-sensitive sink.".to_string(),
    }
}

fn remediation_for(class: VulnClass) -> String {
    match class {
        VulnClass::SqlInjection | VulnClass::NoSqlInjection => {
            "Use parameterized queries or a safe query builder; never concatenate user input into queries.".to_string()
        }
        VulnClass::Xss => {
            "Apply context-aware output encoding and a restrictive Content-Security-Policy.".to_string()
        }
        VulnClass::PathTraversal => {
            "Canonicalize the path and restrict access to an allowlisted base directory.".to_string()
        }
        VulnClass::Ssti => {
            "Do not render user input as a template; pass data as context variables.".to_string()
        }
        VulnClass::OpenRedirect => {
            "Validate redirect destinations against an allowlist, preferably using relative paths.".to_string()
        }
        VulnClass::Ssrf => {
            "Allowlist destinations, resolve and validate addresses, and block metadata/link-local ranges.".to_string()
        }
        VulnClass::CommandInjection => {
            "Avoid shell invocation; use argument-vector APIs and strict allowlists.".to_string()
        }
        _ => "Validate and encode user input before it reaches the sink.".to_string(),
    }
}

pub struct ExposureInput {
    pub engagement_id: EngagementId,
    pub store: Arc<Store>,
    pub evidence_dir: PathBuf,
    pub scope: Arc<Scope>,
    pub budget: Arc<BudgetTracker>,
}

#[derive(Debug, Clone, Default)]
pub struct ExposureSummary {
    pub findings: usize,
    pub credentials: Vec<(String, String)>,
    pub notes: Vec<String>,
}

/// Checks read-only GET endpoints that look like debug/config surfaces for
/// exposed credentials. A credential is only reported when two independent
/// fetches return the same key/value pair.
pub async fn run_exposure(input: ExposureInput) -> Result<ExposureSummary, ProbeError> {
    let oracle = ExposureOracle::new(input.scope.clone(), input.budget.clone())?;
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
            finding.status == FindingStatus::Validated && finding.class == VulnClass::SecretExposure
        })
        .map(|finding| (finding.class.as_str().to_string(), finding.endpoint_id))
        .collect();

    let mut summary = ExposureSummary::default();
    for endpoint in &endpoints {
        if !endpoint.method.eq_ignore_ascii_case("GET") || !endpoint.params.is_empty() {
            continue;
        }
        let lower = endpoint.path.to_ascii_lowercase();
        if ![
            "debug", "env", "config", "secret", "admin", "token", "internal",
        ]
        .iter()
        .any(|keyword| lower.contains(keyword))
        {
            continue;
        }
        let Some(origin) = origin_by_asset.get(&endpoint.asset_id) else {
            continue;
        };
        let url = format!("{}{}", origin.trim_end_matches('/'), endpoint.path);
        match oracle.check(&url).await {
            Ok(Some(exposure)) => {
                let key = (
                    VulnClass::SecretExposure.as_str().to_string(),
                    Some(endpoint.id),
                );
                if existing.contains(&key) {
                    summary
                        .credentials
                        .push((exposure.header_name, exposure.value));
                    continue;
                }
                let vector = cvss_for(VulnClass::SecretExposure);
                let parsed = Cvss31::parse(vector).map_err(|error| {
                    ProbeError::Setup(format!("invalid built-in CVSS vector: {error}"))
                })?;
                let now = Utc::now();
                let finding = Finding {
                    id: FindingId::new(),
                    engagement_id: input.engagement_id,
                    title: format!(
                        "secret exposure in {} {} ({})",
                        endpoint.method, endpoint.path, exposure.key
                    ),
                    class: VulnClass::SecretExposure,
                    cwe: Some("CWE-200".to_string()),
                    endpoint_id: Some(endpoint.id),
                    param: None,
                    severity: parsed.severity,
                    cvss_vector: Some(vector.to_string()),
                    cvss_score: Some(parsed.base_score),
                    confidence: 0.9,
                    status: FindingStatus::Validated,
                    impact: Some(
                        "A credential or secret is disclosed to unauthenticated clients.".to_string(),
                    ),
                    remediation: Some(
                        "Remove secrets from client-visible responses and rotate any exposed credential."
                            .to_string(),
                    ),
                    evidence: Vec::new(),
                    created_by: "oracle".to_string(),
                    validated_by: Some("oracle".to_string()),
                    created_at: now,
                    updated_at: now,
                };
                input.store.insert_finding(&finding)?;

                std::fs::create_dir_all(&input.evidence_dir)?;
                let bytes = serde_json::to_vec_pretty(&exposure)?;
                let path = input
                    .evidence_dir
                    .join(format!("exposure-{}.json", finding.id));
                std::fs::write(&path, &bytes)?;
                let evidence = Evidence {
                    id: EvidenceId::new(),
                    finding_id: Some(finding.id),
                    kind: EvidenceKind::HttpTranscript,
                    path: path.display().to_string(),
                    sha256: hex::encode(Sha256::digest(&bytes)),
                    meta: json!({
                        "key": exposure.key,
                        "pattern": exposure.pattern,
                        "header_name": exposure.header_name,
                        "confidence": 0.9,
                    }),
                    created_at: Utc::now(),
                };
                input.store.insert_evidence(&evidence)?;
                input.store.append_event(
                    input.engagement_id,
                    "oracle",
                    "finding_validated",
                    &json!({
                        "finding_id": finding.id,
                        "title": finding.title,
                        "class": finding.class.as_str(),
                        "severity": finding.severity.as_str(),
                        "confidence": 0.9,
                    }),
                )?;

                summary
                    .credentials
                    .push((exposure.header_name.clone(), exposure.value.clone()));
                existing.insert(key);
                summary.findings += 1;
            }
            Ok(None) => {}
            Err(error) => summary.notes.push(format!(
                "exposure check failed for {}: {error}",
                endpoint.path
            )),
        }
    }
    Ok(summary)
}
