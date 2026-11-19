//! Differential micro-fuzzing engine.
//!
//! A specialist agent submits one `ProbeSpec`; the Rust engine fires the full
//! payload matrix, measures status/length/timing/similarity/reflection deltas,
//! and returns a compact report. The model never drives individual payloads.

pub mod delta;
pub mod payloads;
pub mod request;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::StreamExt;
use reqwest::header::HeaderMap;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use dh_core::budget::BudgetTracker;
use dh_core::config::FuzzConfig;
use dh_core::flag::find_flag;
use dh_core::ids::EngagementId;
use dh_core::oob::{OobArm, OobHit, OobProvider};
use dh_core::scope::{Scope, ScopeError};
use dh_core::CoreError;
use dh_distill::redact::redact;
use dh_distill::signatures::detect_error;
use dh_distill::simhash::normalized_distance;
use dh_exec::RateLimiter;

use crate::delta::{
    detect_reflection, header_delta, median, BaselineStats, HeaderDelta, RawExchange, Reflection,
};
use crate::payloads::{Expectation, Payload, ProbeClass};
use crate::request::{ParamTarget, PreparedRequest, RequestRecord, RequestTemplate};

#[derive(Debug, Error)]
pub enum FuzzError {
    #[error("invalid probe spec: {0}")]
    InvalidSpec(String),

    #[error("http error: {0}")]
    Http(String),

    #[error("scope error: {0}")]
    Scope(#[from] ScopeError),

    #[error("budget error: {0}")]
    Budget(#[from] CoreError),

    #[error("oob error: {0}")]
    Oob(String),

    #[error("probe cancelled")]
    Cancelled,
}

pub type FuzzResult<T> = Result<T, FuzzError>;

#[derive(Debug, Clone)]
pub struct ProbeSpec {
    pub template: RequestTemplate,
    pub target: ParamTarget,
    pub class: ProbeClass,
    pub trials: u8,
    pub concurrency: usize,
    pub max_requests: u32,
    pub budget_ms: u64,
    pub use_oob: bool,
    pub baseline_value: Option<String>,
}

impl ProbeSpec {
    pub fn new(template: RequestTemplate, target: ParamTarget, class: ProbeClass) -> Self {
        Self {
            template,
            target,
            class,
            trials: 5,
            concurrency: 16,
            max_requests: 300,
            budget_ms: 30_000,
            use_oob: true,
            baseline_value: None,
        }
    }

    pub fn with_trials(mut self, trials: u8) -> Self {
        self.trials = trials.clamp(1, 10);
        self
    }

    pub fn with_concurrency(mut self, concurrency: usize) -> Self {
        self.concurrency = concurrency.clamp(1, 64);
        self
    }

    pub fn with_oob(mut self, use_oob: bool) -> Self {
        self.use_oob = use_oob;
        self
    }

    fn validate(&self) -> FuzzResult<()> {
        Url::parse(&self.template.url)
            .map_err(|error| FuzzError::InvalidSpec(format!("invalid URL: {error}")))?;
        if self.target.name.trim().is_empty() {
            return Err(FuzzError::InvalidSpec("empty parameter name".to_string()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signal {
    pub kind: String,
    pub score: f32,
    pub detail: String,
    pub payload_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OracleHint {
    pub strong: bool,
    pub confidence: f32,
    pub reason: String,
    pub payload_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseRecord {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body_preview: String,
    pub body_length: usize,
    pub truncated: bool,
    pub body_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeEvidence {
    pub payload_id: String,
    pub kind: String,
    pub request: RequestRecord,
    pub response: ResponseRecord,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VariantResult {
    pub payload_id: String,
    pub payload: String,
    pub pair_id: Option<String>,
    pub truth: Option<bool>,
    pub status: u16,
    pub length: usize,
    pub time_ms: f64,
    pub simhash_distance: f32,
    pub status_delta: i32,
    pub length_z: f64,
    pub time_z: f64,
    pub simhash: u64,
    pub reflection: Option<Reflection>,
    pub error_signature: Option<String>,
    pub header_delta: Vec<HeaderDelta>,
    pub repeatability: u8,
    pub trials: u8,
    pub signals: Vec<Signal>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeReport {
    pub class: ProbeClass,
    pub vuln_class: String,
    pub baseline: BaselineStats,
    pub variants: Vec<VariantResult>,
    pub top_signals: Vec<Signal>,
    pub oracle_hint: Option<OracleHint>,
    /// Flags observed in any probe response. Their presence is proof that a
    /// real boundary was crossed, independent of the class heuristic.
    pub flags: Vec<String>,
    pub evidence: Vec<ProbeEvidence>,
    pub notes: Vec<String>,
    pub elapsed_ms: u64,
    pub requests: u32,
}

impl ProbeReport {
    pub fn summary(&self) -> String {
        let mut text = format!(
            "{} probe: {} payload variants, {} requests, {} ms\nbaseline: status={} len={}B time={:.1}ms\n",
            self.class.label(),
            self.variants.len(),
            self.requests,
            self.elapsed_ms,
            self.baseline.status,
            self.baseline.length_median.round() as i64,
            self.baseline.time_median_ms
        );
        if self.top_signals.is_empty() {
            text.push_str("no deterministic signal above threshold");
        } else {
            for signal in &self.top_signals {
                text.push_str(&format!(
                    "- {} score={:.2} payload={} ({})\n",
                    signal.kind, signal.score, signal.payload_id, signal.detail
                ));
            }
        }
        if let Some(hint) = &self.oracle_hint {
            text.push_str(&format!(
                "oracle hint: strong={} confidence={:.2} {}",
                hint.strong, hint.confidence, hint.reason
            ));
        }
        if !self.notes.is_empty() {
            text.push_str(&format!("\nnotes: {}", self.notes.join(" | ")));
        }
        text
    }
}

#[derive(Debug, Clone)]
struct TrialObservation {
    status: u16,
    length: usize,
    time_ms: f64,
    simhash: u64,
    reflection: Option<Reflection>,
    error_signature: Option<String>,
    header_delta: Vec<HeaderDelta>,
    signals: Vec<Signal>,
    flag: Option<String>,
}

pub struct FuzzEngine {
    client: reqwest::Client,
    scope: Arc<Scope>,
    limiter: Arc<RateLimiter>,
    budget: Arc<BudgetTracker>,
    config: FuzzConfig,
    oob: Option<Arc<dyn OobProvider>>,
}

impl FuzzEngine {
    pub fn new(
        scope: Arc<Scope>,
        limiter: Arc<RateLimiter>,
        budget: Arc<BudgetTracker>,
        config: FuzzConfig,
    ) -> FuzzResult<Self> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(20))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("deadhand/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| FuzzError::Http(error.to_string()))?;
        Ok(Self {
            client,
            scope,
            limiter,
            budget,
            config,
            oob: None,
        })
    }

    pub fn with_oob(mut self, oob: Arc<dyn OobProvider>) -> Self {
        self.oob = Some(oob);
        self
    }

    pub async fn probe(
        &self,
        engagement_id: EngagementId,
        spec: &ProbeSpec,
    ) -> FuzzResult<ProbeReport> {
        spec.validate()?;
        let started = Instant::now();
        let nonce = uuid::Uuid::new_v4().simple().to_string()[..10].to_string();
        let mut notes = Vec::new();
        let mut requests = 0_u32;

        let control_value = spec
            .baseline_value
            .clone()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| format!("dhctrl{nonce}"));
        let baseline_samples = self.config.baseline_samples.max(1) as usize;
        let mut baseline_exchanges = Vec::new();
        for _index in 0..baseline_samples {
            let prepared = request::prepare(&spec.template, &spec.target, &control_value)?;
            let exchange = self.send_prepared(prepared).await?;
            baseline_exchanges.push(exchange);
            requests += 1;
        }
        let baseline = BaselineStats::from_exchanges(&baseline_exchanges);
        if baseline.status_unstable {
            notes.push("baseline status changed between samples".to_string());
        }
        let baseline_error = baseline_exchanges
            .first()
            .and_then(|exchange| detect_error(&exchange.text()))
            .map(|(name, _)| name.to_string());

        let mut payloads = payloads::generate(spec.class, &nonce);
        if !spec.use_oob || self.oob.is_none() {
            if payloads.iter().any(|payload| payload.needs_oob) {
                notes.push("OOB payloads skipped: no OOB provider".to_string());
            }
            payloads.retain(|payload| !payload.needs_oob);
        }
        if payloads.is_empty() {
            return Err(FuzzError::InvalidSpec(
                "no payloads available for this class".to_string(),
            ));
        }

        let mut arms: HashMap<String, OobArm> = HashMap::new();
        if let Some(oob) = &self.oob {
            for payload in payloads.iter().filter(|payload| payload.needs_oob) {
                match oob.arm(engagement_id, spec.class.label()).await {
                    Ok(arm) => {
                        arms.insert(payload.id.clone(), arm);
                    }
                    Err(error) => {
                        notes.push(format!("OOB arm failed for {}: {error}", payload.id));
                    }
                }
            }
        }

        let trials = spec.trials.max(1) as usize;
        let mut observations: HashMap<String, Vec<TrialObservation>> = HashMap::new();
        let mut first_exchanges: HashMap<String, RawExchange> = HashMap::new();
        let mut first_requests: HashMap<String, RequestRecord> = HashMap::new();

        for _trial in 0..trials {
            if requests >= spec.max_requests
                || started.elapsed().as_millis() as u64 > spec.budget_ms
            {
                notes.push("probe stopped by request or time budget".to_string());
                break;
            }

            let mut jobs: Vec<(Payload, PreparedRequest, String)> = Vec::new();
            for payload in &payloads {
                if requests + jobs.len() as u32 >= spec.max_requests {
                    break;
                }
                let value = substitute_oob(&payload.value, arms.get(&payload.id));
                match request::prepare(&spec.template, &spec.target, &value) {
                    Ok(prepared) => {
                        if !first_requests.contains_key(&payload.id) {
                            first_requests.insert(payload.id.clone(), prepared.record());
                        }
                        jobs.push((payload.clone(), prepared, value));
                    }
                    Err(error) => notes.push(format!("prepare failed for {}: {error}", payload.id)),
                }
            }

            if spec.class.is_timing() {
                for (payload, prepared, _value) in jobs {
                    let exchange = self.send_prepared(prepared).await?;
                    requests += 1;
                    record_observation(
                        &mut observations,
                        &mut first_exchanges,
                        &payload,
                        &exchange,
                        &baseline,
                        baseline_error.as_deref(),
                    );
                }
            } else {
                let engine = self;
                let concurrency = spec.concurrency.max(1);
                let results: Vec<(Payload, FuzzResult<RawExchange>)> = futures::stream::iter(
                    jobs.into_iter()
                        .map(|(payload, prepared, _value)| async move {
                            (payload, engine.send_prepared(prepared).await)
                        }),
                )
                .buffer_unordered(concurrency)
                .collect()
                .await;
                for (payload, result) in results {
                    requests += 1;
                    match result {
                        Ok(exchange) => record_observation(
                            &mut observations,
                            &mut first_exchanges,
                            &payload,
                            &exchange,
                            &baseline,
                            baseline_error.as_deref(),
                        ),
                        Err(error) => {
                            notes.push(format!("request failed for {}: {error}", payload.id))
                        }
                    }
                }
            }

            // One control request per trial detects drift or rate limiting.
            let prepared = request::prepare(&spec.template, &spec.target, &control_value)?;
            let control = self.send_prepared(prepared).await?;
            requests += 1;
            if control.status != baseline.status || baseline.length_z(control.length()).abs() > 6.0
            {
                notes.push(format!(
                    "control drift at trial: status {} len {}",
                    control.status,
                    control.length()
                ));
            }
        }

        if observations.is_empty() {
            return Err(FuzzError::Http(
                "no successful probe requests were recorded".to_string(),
            ));
        }

        let mut variants: Vec<VariantResult> = Vec::new();
        let mut variant_signals: HashMap<String, Vec<Signal>> = HashMap::new();
        for payload in &payloads {
            let Some(trial_observations) = observations.get(&payload.id) else {
                continue;
            };
            if trial_observations.is_empty() {
                continue;
            }
            let variant = build_variant(payload, trial_observations, &baseline, trials as u8);
            variant_signals.insert(payload.id.clone(), variant.signals.clone());
            variants.push(variant);
        }

        let mut extra_signals = apply_pair_differential(&mut variants, &baseline);

        let mut oob_hits: Vec<(String, OobHit)> = Vec::new();
        if !arms.is_empty() {
            if let Some(oob) = &self.oob {
                let mut waits = Vec::new();
                for (payload_id, arm) in &arms {
                    let oob = oob.clone();
                    let token = arm.token.clone();
                    let packet_id = payload_id.clone();
                    waits.push(async move {
                        (
                            packet_id,
                            oob.wait(
                                &token,
                                Duration::from_millis(self.config.oob_wait_ms.max(500)),
                            )
                            .await,
                        )
                    });
                }
                let hits = futures::future::join_all(waits).await;
                for (payload_id, hit) in hits {
                    if let Some(hit) = hit {
                        let signal = Signal {
                            kind: "oob_hit".to_string(),
                            score: 1.0,
                            detail: format!(
                                "{} {} from {}",
                                hit.proto,
                                hit.path.clone().unwrap_or_default(),
                                hit.remote_addr
                            ),
                            payload_id: payload_id.clone(),
                        };
                        extra_signals.push(signal.clone());
                        if let Some(signals) = variant_signals.get_mut(&payload_id) {
                            signals.push(signal);
                        }
                        oob_hits.push((payload_id, hit));
                    }
                }
            }
        }

        for variant in &mut variants {
            if let Some(signals) = variant_signals.get(&variant.payload_id) {
                variant.signals = merge_signals(&variant.signals, signals);
            }
        }

        let mut all_signals: Vec<Signal> = variants
            .iter()
            .flat_map(|variant| variant.signals.clone())
            .chain(extra_signals)
            .collect();
        all_signals.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        all_signals.dedup_by(|a, b| a.kind == b.kind && a.payload_id == b.payload_id);
        all_signals.truncate(5);

        let oracle_hint = all_signals.first().and_then(|signal| {
            if signal.score >= 0.8 {
                Some(OracleHint {
                    strong: true,
                    confidence: signal.score,
                    reason: format!("{}: {}", signal.kind, signal.detail),
                    payload_id: signal.payload_id.clone(),
                })
            } else {
                None
            }
        });

        let mut evidence = Vec::new();
        if let Some(exchange) = baseline_exchanges.first() {
            evidence.push(evidence_from("baseline", exchange));
        }
        for signal in &all_signals {
            if evidence.len() >= 4 {
                break;
            }
            if let Some(exchange) = first_exchanges.get(&signal.payload_id) {
                if !evidence
                    .iter()
                    .any(|item: &ProbeEvidence| item.payload_id == signal.payload_id)
                {
                    evidence.push(evidence_from(&signal.payload_id, exchange));
                }
            }
        }
        for (payload_id, hit) in &oob_hits {
            if let Some(request) = first_requests.get(payload_id) {
                evidence.push(evidence_from_oob(payload_id, request, hit));
            }
        }

        let mut flags: Vec<String> = observations
            .values()
            .flat_map(|trials| trials.iter().filter_map(|trial| trial.flag.clone()))
            .collect();
        flags.sort();
        flags.dedup();

        Ok(ProbeReport {
            class: spec.class,
            vuln_class: spec.class.vuln_class().as_str().to_string(),
            baseline,
            variants,
            top_signals: all_signals,
            oracle_hint,
            flags,
            evidence,
            notes,
            elapsed_ms: started.elapsed().as_millis() as u64,
            requests,
        })
    }

    async fn send_prepared(&self, prepared: PreparedRequest) -> FuzzResult<RawExchange> {
        self.budget.check()?;
        let url = Url::parse(&prepared.url)
            .map_err(|error| FuzzError::InvalidSpec(format!("invalid URL: {error}")))?;
        let host = url
            .host_str()
            .ok_or_else(|| FuzzError::InvalidSpec("URL has no host".to_string()))?
            .trim_matches(['[', ']'])
            .to_string();
        self.scope.check_url(&url)?;
        let port = url.port_or_known_default().unwrap_or(80);
        let addresses: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|error| FuzzError::Http(format!("DNS resolution failed: {error}")))?
            .map(|socket| socket.ip())
            .collect();
        self.scope.check_resolved(&host, &addresses)?;
        self.limiter.acquire(&host).await;
        self.budget.try_consume_requests(1)?;

        let request_record = prepared.record();
        let method = Method::from_bytes(prepared.method.as_bytes())
            .map_err(|error| FuzzError::InvalidSpec(format!("invalid method: {error}")))?;
        let mut builder = self.client.request(method, url);
        if !prepared.headers.is_empty() {
            let mut headers = HeaderMap::new();
            for (name, value) in &prepared.headers {
                let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|error| FuzzError::InvalidSpec(format!("header name: {error}")))?;
                let value = reqwest::header::HeaderValue::from_str(value)
                    .map_err(|error| FuzzError::InvalidSpec(format!("header value: {error}")))?;
                headers.append(name, value);
            }
            builder = builder.headers(headers);
        }
        if let Some(body) = &prepared.body {
            builder = builder.body(body.clone());
        }

        let started = Instant::now();
        let response = builder
            .send()
            .await
            .map_err(|error| FuzzError::Http(error.to_string()))?;
        let time_ms = started.elapsed().as_secs_f64() * 1000.0;
        let status = response.status().as_u16();
        let headers = collect_headers(response.headers());
        let (body, truncated) = read_body(response, self.config.max_body_bytes).await?;

        Ok(RawExchange {
            request: request_record,
            status,
            headers,
            body,
            time_ms,
            truncated,
        })
    }
}

fn record_observation(
    observations: &mut HashMap<String, Vec<TrialObservation>>,
    first_exchanges: &mut HashMap<String, RawExchange>,
    payload: &Payload,
    exchange: &RawExchange,
    baseline: &BaselineStats,
    baseline_error: Option<&str>,
) {
    let text = exchange.text();
    let reflection = payload
        .marker
        .as_deref()
        .and_then(|marker| detect_reflection(&text, marker));
    let error_signature = detect_error(&text).map(|(name, _)| name.to_string());
    let headers_delta = header_delta(&baseline.headers, &exchange.headers);
    let signals = signals_for_result(
        payload,
        baseline,
        baseline_error,
        exchange,
        reflection.as_ref(),
        error_signature.as_deref(),
        &headers_delta,
    );

    observations
        .entry(payload.id.clone())
        .or_default()
        .push(TrialObservation {
            status: exchange.status,
            length: exchange.length(),
            time_ms: exchange.time_ms,
            simhash: exchange.simhash(),
            reflection,
            error_signature,
            header_delta: headers_delta,
            signals,
            flag: find_flag(&text),
        });

    if !first_exchanges.contains_key(&payload.id) {
        first_exchanges.insert(
            payload.id.clone(),
            truncate_exchange(exchange.clone(), 65_536),
        );
    }
}

fn signals_for_result(
    payload: &Payload,
    baseline: &BaselineStats,
    baseline_error: Option<&str>,
    exchange: &RawExchange,
    reflection: Option<&Reflection>,
    error_signature: Option<&str>,
    headers_delta: &[HeaderDelta],
) -> Vec<Signal> {
    let mut signals = Vec::new();
    let text = exchange.text();
    if let Some(flag) = find_flag(&text) {
        signals.push(Signal {
            kind: "flag".to_string(),
            score: 1.0,
            detail: flag,
            payload_id: payload.id.clone(),
        });
    }
    let length_z = baseline.length_z(exchange.length());
    let time_z = baseline.time_z(exchange.time_ms);
    let distance = normalized_distance(baseline.simhash, exchange.simhash());

    if exchange.status != baseline.status {
        signals.push(Signal {
            kind: "status_change".to_string(),
            score: 0.2,
            detail: format!("{} -> {}", baseline.status, exchange.status),
            payload_id: payload.id.clone(),
        });
    }
    if length_z.abs() > 3.0 && (exchange.length() as i64 - baseline.length_median as i64).abs() > 32
    {
        signals.push(Signal {
            kind: "length_delta".to_string(),
            score: 0.25,
            detail: format!("z={length_z:.1} len={}", exchange.length()),
            payload_id: payload.id.clone(),
        });
    }
    if distance > 0.25 {
        signals.push(Signal {
            kind: "content_shift".to_string(),
            score: (distance * 0.6).min(0.3),
            detail: format!("simhash_distance={distance:.2}"),
            payload_id: payload.id.clone(),
        });
    }
    if let Some(name) = error_signature {
        if baseline_error != Some(name) {
            signals.push(Signal {
                kind: "error_signature".to_string(),
                score: 0.85,
                detail: name.to_string(),
                payload_id: payload.id.clone(),
            });
        }
    }
    if let Some(reflection) = reflection {
        let score = match reflection.context.as_str() {
            "js" => 0.9,
            "attribute" | "url" => 0.8,
            _ => 0.35,
        };
        signals.push(Signal {
            kind: "reflection".to_string(),
            score,
            detail: format!(
                "context={} count={} executable={}",
                reflection.context, reflection.count, reflection.executable
            ),
            payload_id: payload.id.clone(),
        });
    }

    match &payload.expected {
        Expectation::Contains(needle) => {
            if text.contains(needle)
                && !baseline.sample.contains(needle)
                && !text.contains(payload.value.trim())
            {
                signals.push(Signal {
                    kind: "expected_marker".to_string(),
                    score: 0.9,
                    detail: format!("response contains {needle}"),
                    payload_id: payload.id.clone(),
                });
            }
        }
        Expectation::DelayMs(delay) => {
            if exchange.time_ms >= *delay as f64 && time_z > 4.0 {
                signals.push(Signal {
                    kind: "time_delay".to_string(),
                    score: 0.9,
                    detail: format!("{:.0}ms (z={time_z:.1})", exchange.time_ms),
                    payload_id: payload.id.clone(),
                });
            }
        }
        Expectation::FileMarker => {
            if (text.contains("root:x:") || text.contains("daemon:x:") || text.contains("[fonts]"))
                && !baseline.sample.contains("root:x:")
            {
                signals.push(Signal {
                    kind: "file_marker".to_string(),
                    score: 0.9,
                    detail: "file content marker reflected".to_string(),
                    payload_id: payload.id.clone(),
                });
            }
        }
        Expectation::Redirect => {
            let location = exchange.header("location").unwrap_or("");
            if location.contains("example.org") || location.starts_with("//") {
                signals.push(Signal {
                    kind: "open_redirect".to_string(),
                    score: 0.9,
                    detail: format!("Location: {location}"),
                    payload_id: payload.id.clone(),
                });
            }
        }
        Expectation::None => {}
    }

    if let Some(marker) = &payload.marker {
        if text.contains(marker) && payload.expected == Expectation::None {
            signals.push(Signal {
                kind: "marker_reflected".to_string(),
                score: 0.6,
                detail: "unique marker appears in response".to_string(),
                payload_id: payload.id.clone(),
            });
        }
    }
    if payload.class_is_command()
        && time_z > 5.0
        && exchange.time_ms - baseline.time_median_ms > 1_000.0
    {
        signals.push(Signal {
            kind: "time_delay".to_string(),
            score: 0.75,
            detail: format!("{:.0}ms", exchange.time_ms),
            payload_id: payload.id.clone(),
        });
    }
    if let Some(delta) = headers_delta
        .iter()
        .find(|delta| delta.name == "location" && delta.baseline != delta.response)
    {
        signals.push(Signal {
            kind: "location_change".to_string(),
            score: 0.3,
            detail: format!("{:?} -> {:?}", delta.baseline, delta.response),
            payload_id: payload.id.clone(),
        });
    }

    signals
}

fn build_variant(
    payload: &Payload,
    observations: &[TrialObservation],
    baseline: &BaselineStats,
    trials: u8,
) -> VariantResult {
    let status = most_common(observations.iter().map(|observation| observation.status));
    let length = median(
        &observations
            .iter()
            .map(|observation| observation.length as f64)
            .collect::<Vec<_>>(),
    ) as usize;
    let time_ms = median(
        &observations
            .iter()
            .map(|observation| observation.time_ms)
            .collect::<Vec<_>>(),
    );
    let simhash = observations[0].simhash;
    let reflection = observations
        .iter()
        .find_map(|observation| observation.reflection.clone());
    let error_signature = observations
        .iter()
        .find_map(|observation| observation.error_signature.clone());
    let header_delta = observations[0].header_delta.clone();

    let mut counts: BTreeMap<String, (u32, f32, String)> = BTreeMap::new();
    for observation in observations {
        for signal in &observation.signals {
            let entry = counts
                .entry(signal.kind.clone())
                .or_insert((0, 0.0, String::new()));
            entry.0 += 1;
            entry.1 = entry.1.max(signal.score);
            entry.2 = signal.detail.clone();
        }
    }
    let minimum = 3_u32.min(trials as u32);
    let mut signals = Vec::new();
    let mut repeatability = 0_u8;
    for (kind, (count, score, detail)) in &counts {
        if *count >= minimum || *score >= 0.9 {
            signals.push(Signal {
                kind: kind.clone(),
                score: *score,
                detail: detail.clone(),
                payload_id: payload.id.clone(),
            });
            repeatability = repeatability.max((*count).min(255) as u8);
        }
    }

    VariantResult {
        payload_id: payload.id.clone(),
        payload: payload.value.clone(),
        pair_id: payload.pair.as_ref().map(|pair| pair.id.clone()),
        truth: payload.pair.as_ref().map(|pair| pair.truth),
        status,
        length,
        time_ms,
        simhash_distance: normalized_distance(baseline.simhash, simhash),
        status_delta: status as i32 - baseline.status as i32,
        length_z: baseline.length_z(length),
        time_z: baseline.time_z(time_ms),
        simhash,
        reflection,
        error_signature,
        header_delta,
        repeatability,
        trials,
        signals,
    }
}

fn apply_pair_differential(
    variants: &mut [VariantResult],
    _baseline: &BaselineStats,
) -> Vec<Signal> {
    let mut extra = Vec::new();
    let mut pair_map: HashMap<String, (Vec<usize>, Vec<usize>)> = HashMap::new();
    for (index, variant) in variants.iter().enumerate() {
        if let (Some(pair_id), Some(truth)) = (&variant.pair_id, variant.truth) {
            let entry = pair_map.entry(pair_id.clone()).or_default();
            if truth {
                entry.0.push(index);
            } else {
                entry.1.push(index);
            }
        }
    }
    for (pair_id, (truth_indices, false_indices)) in pair_map {
        let Some(&truth_index) = truth_indices.first() else {
            continue;
        };
        let Some(&false_index) = false_indices.first() else {
            continue;
        };
        let truth_length = variants[truth_index].length;
        let false_length = variants[false_index].length;
        let truth_status = variants[truth_index].status;
        let false_status = variants[false_index].status;
        let truth_simhash = variants[truth_index].simhash;
        let false_simhash = variants[false_index].simhash;
        let truth_payload_id = variants[truth_index].payload_id.clone();
        let false_payload_id = variants[false_index].payload_id.clone();
        let length_delta = (truth_length as i64 - false_length as i64).abs();
        let distance = normalized_distance(truth_simhash, false_simhash);
        let status_diff = truth_status != false_status;
        if length_delta > 64 || distance > 0.2 || status_diff {
            let detail = format!(
                "pair {pair_id}: len {} vs {}, status {} vs {}, distance {distance:.2}",
                truth_length, false_length, truth_status, false_status
            );
            let signal = Signal {
                kind: "boolean_differential".to_string(),
                score: 0.9,
                detail,
                payload_id: truth_payload_id,
            };
            variants[truth_index].signals.push(signal.clone());
            variants[false_index].signals.push(Signal {
                payload_id: false_payload_id,
                ..signal.clone()
            });
            extra.push(signal);
        }
    }
    extra
}

fn merge_signals(existing: &[Signal], incoming: &[Signal]) -> Vec<Signal> {
    let mut merged: Vec<Signal> = existing.to_vec();
    for signal in incoming {
        if !merged
            .iter()
            .any(|current| current.kind == signal.kind && current.payload_id == signal.payload_id)
        {
            merged.push(signal.clone());
        }
    }
    merged.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    merged
}

fn most_common<T: Ord + Copy>(items: impl Iterator<Item = T>) -> T {
    let mut counts = BTreeMap::new();
    for item in items {
        *counts.entry(item).or_insert(0_u32) += 1;
    }
    counts
        .into_iter()
        .max_by_key(|(_, count)| *count)
        .map(|(item, _)| item)
        .expect("non-empty observations")
}

fn substitute_oob(value: &str, arm: Option<&OobArm>) -> String {
    match arm {
        Some(arm) => value
            .replace("{{OOB_URL}}", &arm.url)
            .replace("{{OOB_HOST}}", &arm.dns_name),
        None => value.to_string(),
    }
}

fn evidence_from(payload_id: &str, exchange: &RawExchange) -> ProbeEvidence {
    ProbeEvidence {
        payload_id: payload_id.to_string(),
        kind: "http".to_string(),
        request: exchange.request.clone(),
        response: ResponseRecord {
            status: exchange.status,
            headers: exchange
                .headers
                .iter()
                .map(|(name, value)| (name.clone(), redact(value)))
                .collect(),
            body_preview: truncate(&redact(&exchange.text()), 16_384),
            body_length: exchange.body.len(),
            truncated: exchange.truncated,
            body_sha256: hex::encode(Sha256::digest(&exchange.body)),
        },
    }
}

fn evidence_from_oob(payload_id: &str, request: &RequestRecord, hit: &OobHit) -> ProbeEvidence {
    let body = serde_json::to_string(hit).unwrap_or_default();
    ProbeEvidence {
        payload_id: payload_id.to_string(),
        kind: "oob".to_string(),
        request: request.clone(),
        response: ResponseRecord {
            status: 200,
            headers: hit.headers.clone(),
            body_preview: truncate(&body, 4_096),
            body_length: body.len(),
            truncated: false,
            body_sha256: hex::encode(Sha256::digest(body.as_bytes())),
        },
    }
}

fn truncate_exchange(mut exchange: RawExchange, cap: usize) -> RawExchange {
    if exchange.body.len() > cap {
        exchange.body.truncate(cap);
        exchange.truncated = true;
    }
    exchange
}

fn collect_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("<binary>").to_string(),
            )
        })
        .collect()
}

async fn read_body(response: reqwest::Response, max: usize) -> FuzzResult<(Vec<u8>, bool)> {
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|error| FuzzError::Http(error.to_string()))?;
        if body.len() < max {
            let take = (max - body.len()).min(chunk.len());
            body.extend_from_slice(&chunk[..take]);
            if take < chunk.len() {
                truncated = true;
            }
        } else if !chunk.is_empty() {
            truncated = true;
        }
    }
    Ok((body, truncated))
}

fn truncate(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        text.to_string()
    } else {
        text.chars().take(max_chars).collect()
    }
}

impl Payload {
    fn class_is_command(&self) -> bool {
        self.id.starts_with("cmd-")
    }
}
