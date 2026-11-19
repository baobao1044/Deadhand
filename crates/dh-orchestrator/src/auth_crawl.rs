use std::collections::{BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use regex::Regex;
use serde_json::json;
use thiserror::Error;
use url::Url;

use dh_core::budget::BudgetTracker;
use dh_core::ids::EngagementId;
use dh_core::scope::{Scope, ScopeError};
use dh_core::types::{AssetKind, LeadKind, Param, ParamLocation};
use dh_core::CoreError;
use dh_recon::analyze_html;
use dh_store::{Store, StoreError};

#[derive(Debug, Error)]
pub enum AuthCrawlError {
    #[error("store error: {0}")]
    Store(#[from] StoreError),

    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("scope error: {0}")]
    Scope(#[from] ScopeError),

    #[error("invalid URL: {0}")]
    InvalidUrl(String),
}

pub struct AuthCrawlInput {
    pub engagement_id: EngagementId,
    pub store: Arc<Store>,
    pub scope: Arc<Scope>,
    pub budget: Arc<BudgetTracker>,
    pub session_headers: Vec<(String, String)>,
    pub landing_url: String,
    pub max_pages: usize,
}

#[derive(Debug, Clone, Default)]
pub struct AuthCrawlSummary {
    pub pages: usize,
    pub endpoints: usize,
    pub leads: usize,
    pub templates: Vec<String>,
    pub numbers: Vec<u64>,
    pub flags: Vec<String>,
    pub notes: Vec<String>,
}

pub async fn run(input: AuthCrawlInput) -> Result<AuthCrawlSummary, AuthCrawlError> {
    let landing = Url::parse(&input.landing_url)
        .map_err(|error| AuthCrawlError::InvalidUrl(error.to_string()))?;
    let mut origin = landing.clone();
    origin.set_path("");
    origin.set_query(None);
    origin.set_fragment(None);
    let origin_string = origin.as_str().trim_end_matches('/').to_string();
    let asset = input.store.upsert_asset(
        input.engagement_id,
        AssetKind::Url,
        &origin_string,
        &json!({"source": "authenticated_crawl"}),
    )?;

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(format!("deadhand/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| AuthCrawlError::Core(CoreError::Config(error.to_string())))?;

    let mut queue = VecDeque::new();
    queue.push_back(landing.clone());
    // Revisit known endpoints with the authenticated session: many handlers
    // only expose their real page (and their forms) once a session exists.
    for endpoint in input
        .store
        .list_endpoints(input.engagement_id)?
        .into_iter()
        .take(250)
    {
        if endpoint.path.contains('{') {
            continue;
        }
        let path = if endpoint.path.starts_with('/') {
            endpoint.path.clone()
        } else {
            format!("/{}", endpoint.path)
        };
        let Ok(url) = Url::parse(&format!("{origin_string}{path}")) else {
            continue;
        };
        if same_origin(&landing, &url) {
            queue.push_back(url);
        }
    }
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut templates: BTreeSet<String> = BTreeSet::new();
    let mut numbers: BTreeSet<u64> = BTreeSet::new();
    let number_regex = Regex::new(r"\b\d{3,12}\b").expect("number regex");
    let mut summary = AuthCrawlSummary::default();

    while let Some(url) = queue.pop_front() {
        if summary.pages >= input.max_pages || visited.contains(url.as_str()) {
            continue;
        }
        if !same_origin(&landing, &url) {
            continue;
        }
        visited.insert(url.to_string());
        summary.pages += 1;

        input.scope.check_url(&url)?;
        let host = url
            .host_str()
            .ok_or_else(|| AuthCrawlError::InvalidUrl("URL has no host".to_string()))?
            .trim_matches(['[', ']'])
            .to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let ips: Vec<std::net::IpAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| AuthCrawlError::Core(CoreError::InvalidInput(error.to_string())))?
            .map(|socket| socket.ip())
            .collect();
        input.scope.check_resolved(&host, &ips)?;
        input.budget.try_consume_requests(1)?;

        let mut builder = client.get(url.clone());
        for (name, value) in &input.session_headers {
            builder = builder.header(name, value);
        }
        let response = match builder.send().await {
            Ok(response) => response,
            Err(error) => {
                summary.notes.push(format!("{url}: {error}"));
                continue;
            }
        };
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string);
        let body = response.bytes().await.unwrap_or_default();
        let text = String::from_utf8_lossy(&body).to_string();
        if let Some(flag) = dh_core::flag::find_flag(&text) {
            if !summary.flags.contains(&flag) {
                summary.flags.push(flag.clone());
                input.store.append_event(
                    input.engagement_id,
                    "orchestrator",
                    "flag_captured",
                    &json!({"flag": flag, "source": "authenticated_crawl", "url": url.as_str()}),
                )?;
            }
        }
        let path = if url.path().is_empty() {
            "/"
        } else {
            url.path()
        };
        let params: Vec<Param> = url
            .query_pairs()
            .map(|(name, value)| Param {
                name: name.to_string(),
                location: ParamLocation::Query,
                sample: Some(value.to_string()),
            })
            .collect();
        input.store.upsert_endpoint(
            input.engagement_id,
            asset.id,
            "GET",
            path,
            &params,
            Some(true),
            &[],
            Some(status),
            content_type.as_deref(),
        )?;
        summary.endpoints += 1;

        // Any numeric path segment is an object reference. Turn the observed
        // URL into an enumeration template and seed the nearby ids so the
        // authenticated object sweep can test sibling tenants immediately.
        if let Some(template) = numeric_template(&origin_string, path) {
            for segment in path.split('/') {
                if let Ok(number) = segment.parse::<u64>() {
                    if (1..=9_999_999_999).contains(&number) {
                        numbers.insert(number);
                    }
                }
            }
            templates.insert(template);
        }

        let looks_html = content_type
            .as_deref()
            .map(|value| value.contains("html"))
            .unwrap_or(false)
            || text.trim_start().starts_with("<!DOCTYPE")
            || text.trim_start().starts_with("<html");
        if !looks_html {
            continue;
        }

        for capture in number_regex.find_iter(&text) {
            if let Ok(number) = capture.as_str().parse::<u64>() {
                if (1_000..=9_999_999_999).contains(&number) {
                    numbers.insert(number);
                }
            }
        }

        let report = analyze_html(input.engagement_id, &text, url.as_str());
        crate::materialize::materialize_route_leads(
            &input.store,
            input.engagement_id,
            &url,
            &report.leads,
        )?;
        for lead in &report.leads {
            input.store.insert_lead(lead)?;
            summary.leads += 1;
            if lead.kind != LeadKind::Route {
                continue;
            }
            if lead.value.contains('{') {
                let template =
                    if lead.value.starts_with("http://") || lead.value.starts_with("https://") {
                        lead.value.clone()
                    } else {
                        format!("{}/{}", origin_string, lead.value.trim_start_matches('/'))
                    };
                templates.insert(template);
                continue;
            }
            let lower = lead.value.to_ascii_lowercase();
            if lower.starts_with("javascript:")
                || lower.starts_with("mailto:")
                || lower.starts_with("tel:")
                || lead.value.starts_with('#')
                || lower.contains("logout")
                || is_asset(&lower)
            {
                continue;
            }
            if let Ok(next) = url.join(&lead.value) {
                if same_origin(&landing, &next) && !visited.contains(next.as_str()) {
                    queue.push_back(next);
                }
            }
        }
    }

    summary.templates = templates.into_iter().collect();
    summary.numbers = numbers.into_iter().take(400).collect();
    input.store.append_event(
        input.engagement_id,
        "orchestrator",
        "authenticated_crawl_complete",
        &json!({
            "pages": summary.pages,
            "endpoints": summary.endpoints,
            "leads": summary.leads,
            "templates": summary.templates,
            "numbers": summary.numbers.iter().take(40).collect::<Vec<_>>(),
            "flags": summary.flags,
            "notes": summary.notes,
        }),
    )?;
    Ok(summary)
}

fn numeric_template(origin: &str, path: &str) -> Option<String> {
    let mut replaced = false;
    let segments: Vec<String> = path
        .split('/')
        .map(|segment| {
            if !segment.is_empty()
                && segment.len() <= 18
                && segment.chars().all(|character| character.is_ascii_digit())
            {
                replaced = true;
                "{param}".to_string()
            } else {
                segment.to_string()
            }
        })
        .collect();
    replaced.then(|| format!("{origin}{}", segments.join("/")))
}

fn same_origin(base: &Url, other: &Url) -> bool {
    base.scheme() == other.scheme()
        && base.host_str() == other.host_str()
        && base.port_or_known_default() == other.port_or_known_default()
}

fn is_asset(lower: &str) -> bool {
    [
        ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map",
        ".pdf",
    ]
    .iter()
    .any(|extension| lower.ends_with(extension))
}
