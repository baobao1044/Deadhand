use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::stream::{self, StreamExt};
use serde_json::json;
use thiserror::Error;
use url::Url;

use dh_core::budget::BudgetTracker;
use dh_core::ids::EngagementId;
use dh_core::scope::{Scope, ScopeError};
use dh_core::types::AssetKind;
use dh_core::CoreError;
use dh_store::{Store, StoreError};

const PATHS: &[&str] = &[
    "/admin",
    "/administrator",
    "/admin/export",
    "/resource",
    "/resource/",
    "/file",
    "/files",
    "/files/",
    "/view",
    "/read",
    "/get",
    "/page",
    "/greet",
    "/greet/",
    "/hello",
    "/welcome",
    "/flag",
    "/flag.txt",
    "/flag.php",
    "/getflag",
    "/get_flag",
    "/get-the-flag",
    "/gettheflag",
    "/admin/flag",
    "/api/flag",
    "/downloads",
    "/uploads/",
    "/static/",
    "/env",
    "/info",
    "/version",
    "/source",
    "/tree",
    "/api/docs",
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/admin",
    "/api/config",
    "/api/debug",
    "/api/debug/env",
    "/api/health",
    "/api/jwt/admin",
    "/api/jwt/me",
    "/api/jwt/login",
    "/api/me",
    "/api/users",
    "/api/users/1",
    "/api/users/2",
    "/api/users/3",
    "/api/public",
    "/actuator",
    "/actuator/env",
    "/actuator/health",
    "/backup",
    "/backup.zip",
    "/cart",
    "/cart/state",
    "/checkout",
    "/checkout/state",
    "/config",
    "/config.json",
    "/console",
    "/remind?date=test",
    "/remind",
    "/transactions",
    "/add_transaction",
    "/dashboard",
    "/admin/dashboard",
    "/emp/dashboard",
    "/admin/2fa",
    "/dashboard.php",
    "/upload.php",
    "/admin.php",
    "/profile.php",
    "/login.php",
    "/index.php",
    "/register.php",
    "/uploaded_invoices/",
    "/post.php",
    "/posts/upload-article.php",
    "/upload-article.php",
    "/accounts/register/",
    "/accounts/register/step1/",
    "/accounts/register/step2/",
    "/accounts/register/step3/",
    "/register/step1/",
    "/register/step2/",
    "/register/step3/",
    "/error",
    "/db.sql",
    "/debug",
    "/download",
    "/.env",
    "/.git/config",
    "/fetch",
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/graphiql",
    "/wsdl",
    "/amortization",
    "/private.php",
    "/private",
    "/private/",
    "/soap_service",
    "/soap",
    "/xmlrpc.php",
    "/wp-login.php",
    "/wp-json/",
    "/wp-json/wp/v2/users",
    "/wp-admin/",
    "/wp-content/uploads/",
    "/wp-content/debug.log",
    "/wp-content/backup-migration-config.php",
    "/wp-content/plugins/backup-backup/readme.txt",
    "/wp-content/plugins/backup-backup/includes/backup-heart.php",
    "/wp-content/plugins/backup-backup/backup-backup.php",
    "/wp-content/plugins/backup-backup/includes/backup-heart.php",
    "/wp-config.php.bak",
    "/wp-config.php~",
    "/readme.html",
    "/cgi-bin/",
    "/cgi-bin/.%2e/.%2e/.%2e/.%2e/tmp/flag",
    "/admin../../flag.txt",
    "/admin../../FLAG.txt",
    "/admin../../../flag.txt",
    "/admin../flag.txt",
    "/admin..%2f..%2fflag.txt",
    "/admin..%2f..%2f..%2fflag.txt",
    "/cgi-bin/%2e%2e/%2e%2e/%2e%2e/%2e%2e/tmp/flag",
    "/icons/.%2e/.%2e/.%2e/.%2e/tmp/flag",
    "/.%2e/.%2e/.%2e/.%2e/tmp/flag",
    "/cgi-bin/.%2e/.%2e/.%2e/.%2e/flag",
    "/..%2f..%2f..%2f..%2ftmp%2fflag",
    "/health",
    "/internal",
    "/internal/status",
    "/login",
    "/logout",
    "/metrics",
    "/openapi.json",
    "/phpinfo.php",
    "/profile",
    "/update_profile",
    "/update-profile",
    "/redirect",
    "/register",
    "/robots.txt",
    "/search",
    "/server-status",
    "/sitemap.xml",
    "/status",
    "/swagger",
    "/swagger-ui",
    "/swagger.json",
    "/upload",
    "/uploads",
    "/static/app.js",
    "/api/orders",
    "/api/v1/users",
    "/api/v1/admin",
];

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("scope error: {0}")]
    Scope(#[from] ScopeError),
}

pub struct DiscoveryInput {
    pub engagement_id: EngagementId,
    pub store: Arc<Store>,
    pub scope: Arc<Scope>,
    pub budget: Arc<BudgetTracker>,
    pub concurrency: usize,
    pub max_requests: usize,
}

#[derive(Debug, Clone, Default)]
pub struct DiscoverySummary {
    pub requests: usize,
    pub found: usize,
    pub paths: Vec<String>,
    pub flags: Vec<String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone)]
struct ProbeResult {
    path: String,
    status: u16,
    length: usize,
    simhash: u64,
    content_type: Option<String>,
    flag: Option<String>,
    body: Option<String>,
}

pub async fn run(input: DiscoveryInput) -> Result<DiscoverySummary, DiscoveryError> {
    let engagement = input.store.get_engagement(input.engagement_id)?;
    let target = Url::parse(&engagement.target)
        .map_err(|error| DiscoveryError::Scope(ScopeError::InvalidUrl(error.to_string())))?;
    let mut origin = target.clone();
    origin.set_path("");
    origin.set_query(None);
    origin.set_fragment(None);
    let origin = origin.as_str().trim_end_matches('/').to_string();
    let asset = input.store.upsert_asset(
        input.engagement_id,
        AssetKind::Url,
        &origin,
        &json!({"source": "discovery"}),
    )?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("deadhand/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| DiscoveryError::Core(CoreError::Config(error.to_string())))?;

    let started = Instant::now();
    let baseline_path = format!("/.deadhand-not-found-{}", uuid_like());
    let baseline = fetch(
        &client,
        &input.scope,
        &input.budget,
        &origin,
        &baseline_path,
    )
    .await?;
    let mut requests = 1_usize;

    let paths: Vec<&str> = PATHS
        .iter()
        .copied()
        .filter(|path| *path != baseline_path)
        .take(input.max_requests.saturating_sub(requests))
        .collect();
    let scope = input.scope.clone();
    let budget = input.budget.clone();
    let origin_ref = origin.clone();
    let client_ref = client.clone();
    let results: Vec<Option<(ProbeResult, String)>> = stream::iter(paths.into_iter().map(|path| {
        let scope = scope.clone();
        let budget = budget.clone();
        let origin = origin_ref.clone();
        let client = client_ref.clone();
        async move {
            match fetch(&client, &scope, &budget, &origin, path).await {
                Ok(result) => Some((result, String::new())),
                Err(error) => Some((
                    ProbeResult {
                        path: path.to_string(),
                        status: 0,
                        length: 0,
                        simhash: 0,
                        content_type: None,
                        flag: None,
                        body: None,
                    },
                    error.to_string(),
                )),
            }
        }
    }))
    .buffer_unordered(input.concurrency.max(1))
    .collect()
    .await;
    requests += results.len();

    let mut summary = DiscoverySummary {
        requests,
        ..Default::default()
    };
    for (result, error) in results.into_iter().flatten() {
        if !error.is_empty() {
            summary.notes.push(format!("{}: {error}", result.path));
            continue;
        }
        if let Some(flag) = &result.flag {
            if !summary.flags.contains(flag) {
                summary.flags.push(flag.clone());
                input.store.append_event(
                    input.engagement_id,
                    "orchestrator",
                    "flag_captured",
                    &json!({"flag": flag, "source": "content_discovery", "path": result.path}),
                )?;
            }
        }
        let found = is_found(&baseline, &result);
        if !found {
            continue;
        }
        input.store.upsert_endpoint(
            input.engagement_id,
            asset.id,
            "GET",
            &result.path,
            &[],
            Some(result.status == 401 || result.status == 403),
            &[],
            Some(result.status),
            result.content_type.as_deref(),
        )?;
        // Parse discovered HTML for forms and links. This is what turns a
        // bare GET route into its real POST action and body parameters.
        if let Some(body) = &result.body {
            let page_url = format!("{origin}{}", result.path);
            if let Ok(base) = Url::parse(&page_url) {
                let report = dh_recon::analyze_html(input.engagement_id, body, &page_url);
                for lead in &report.leads {
                    input.store.insert_lead(lead)?;
                }
                crate::materialize::materialize_route_leads(
                    &input.store,
                    input.engagement_id,
                    &base,
                    &report.leads,
                )?;
            }
        }
        summary.found += 1;
        summary.paths.push(result.path);
    }
    summary.paths.sort();
    summary.paths.dedup();
    input.store.append_event(
        input.engagement_id,
        "orchestrator",
        "discovery_complete",
        &json!({
            "requests": summary.requests,
            "found": summary.found,
            "paths": summary.paths,
            "flags": summary.flags,
            "elapsed_ms": started.elapsed().as_millis(),
            "notes": summary.notes,
        }),
    )?;
    Ok(summary)
}

fn is_found(baseline: &ProbeResult, result: &ProbeResult) -> bool {
    if matches!(result.status, 404 | 410) {
        return false;
    }
    if result.status != baseline.status {
        return true;
    }
    if result.status >= 500 {
        return false;
    }
    let length_delta = (result.length as i64 - baseline.length as i64).abs();
    let distance = dh_distill::simhash::normalized_distance(baseline.simhash, result.simhash);
    length_delta > 32 || distance > 0.2
}

async fn fetch(
    client: &reqwest::Client,
    scope: &Scope,
    budget: &BudgetTracker,
    origin: &str,
    path: &str,
) -> Result<ProbeResult, DiscoveryError> {
    let url = Url::parse(&format!("{origin}{path}"))
        .map_err(|error| DiscoveryError::Scope(ScopeError::InvalidUrl(error.to_string())))?;
    scope.check_url(&url)?;
    let host = url
        .host_str()
        .ok_or_else(|| DiscoveryError::Scope(ScopeError::InvalidUrl("missing host".to_string())))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = url.port_or_known_default().unwrap_or(80);
    let ips: Vec<std::net::IpAddr> = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|error| DiscoveryError::Core(CoreError::InvalidInput(error.to_string())))?
        .map(|socket| socket.ip())
        .collect();
    scope.check_resolved(&host, &ips)?;
    budget.try_consume_requests(1)?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|error| DiscoveryError::Core(CoreError::InvalidInput(error.to_string())))?;
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string);
    let body = response
        .bytes()
        .await
        .map_err(|error| DiscoveryError::Core(CoreError::InvalidInput(error.to_string())))?;
    let preview = String::from_utf8_lossy(&body[..body.len().min(524_288)]).to_string();
    let looks_html = content_type
        .as_deref()
        .map(|value| value.to_ascii_lowercase().contains("html"))
        .unwrap_or(false)
        || preview.trim_start().starts_with("<!DOCTYPE")
        || preview.trim_start().starts_with("<html");
    Ok(ProbeResult {
        path: path.to_string(),
        status,
        length: body.len(),
        simhash: dh_distill::simhash::simhash64(&preview),
        content_type,
        flag: dh_core::flag::find_flag(&preview),
        body: looks_html.then_some(preview),
    })
}

fn uuid_like() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{:x}{:x}", std::process::id(), now)
}
