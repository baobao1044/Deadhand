//! Last-byte synchronized race engine and state-invariant oracle.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::future::join_all;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Barrier;
use url::Url;

use dh_core::budget::BudgetTracker;
use dh_core::scope::{Scope, ScopeError};
use dh_core::CoreError;

#[derive(Debug, Error)]
pub enum RaceError {
    #[error("http error: {0}")]
    Http(String),

    #[error("scope error: {0}")]
    Scope(#[from] ScopeError),

    #[error("budget error: {0}")]
    Budget(#[from] CoreError),

    #[error("invalid race spec: {0}")]
    Invalid(String),

    #[error("unsupported race mode: {0}")]
    Unsupported(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RaceMode {
    H1,
    H2,
}

impl FromStr for RaceMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "h1" | "http1" | "last-byte" => Ok(RaceMode::H1),
            "h2" | "http2" | "single-packet" => Ok(RaceMode::H2),
            other => Err(format!("unknown race mode: {other}")),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum RaceInvariant {
    CouponUsesAtMost(u64),
    BalanceAtLeast(i64),
    OrdersAtMost(u64),
    None,
}

impl RaceInvariant {
    pub fn check(&self, state: &Value) -> (bool, String) {
        match self {
            RaceInvariant::CouponUsesAtMost(limit) => {
                let uses = state
                    .get("coupon_uses")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                (uses <= *limit, format!("coupon_uses={uses} limit={limit}"))
            }
            RaceInvariant::BalanceAtLeast(limit) => {
                let balance = state.get("balance").and_then(Value::as_i64).unwrap_or(0);
                (
                    balance >= *limit,
                    format!("balance={balance} minimum={limit}"),
                )
            }
            RaceInvariant::OrdersAtMost(limit) => {
                let orders = state.get("orders").and_then(Value::as_u64).unwrap_or(0);
                (orders <= *limit, format!("orders={orders} limit={limit}"))
            }
            RaceInvariant::None => (true, "no invariant".to_string()),
        }
    }
}

impl FromStr for RaceInvariant {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized = raw.trim().to_ascii_lowercase().replace(' ', "");
        if normalized == "none" || normalized.is_empty() {
            return Ok(RaceInvariant::None);
        }
        if let Some((name, value)) = normalized.split_once("<=") {
            let value: u64 = value.parse().map_err(|_| "invalid limit".to_string())?;
            return match name {
                "coupon_uses" => Ok(RaceInvariant::CouponUsesAtMost(value)),
                "orders" => Ok(RaceInvariant::OrdersAtMost(value)),
                other => Err(format!("unknown invariant: {other}")),
            };
        }
        if let Some((name, value)) = normalized.split_once(">=") {
            let value: i64 = value.parse().map_err(|_| "invalid limit".to_string())?;
            return match name {
                "balance" => Ok(RaceInvariant::BalanceAtLeast(value)),
                other => Err(format!("unknown invariant: {other}")),
            };
        }
        Err(format!("invalid invariant expression: {raw}"))
    }
}

#[derive(Debug, Clone)]
pub struct RaceSpec {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub connections: usize,
    pub trials: u8,
    pub mode: RaceMode,
    pub state_url: Option<String>,
    pub reset_url: Option<String>,
    pub invariant: RaceInvariant,
}

impl RaceSpec {
    pub fn new(url: impl Into<String>) -> Self {
        Self {
            method: "POST".to_string(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
            connections: 20,
            trials: 5,
            mode: RaceMode::H1,
            state_url: None,
            reset_url: None,
            invariant: RaceInvariant::None,
        }
    }

    fn validate(&self) -> Result<(), RaceError> {
        Url::parse(&self.url)
            .map_err(|error| RaceError::Invalid(format!("invalid URL: {error}")))?;
        if self.connections < 2 || self.connections > 100 {
            return Err(RaceError::Invalid(
                "connections must be between 2 and 100".to_string(),
            ));
        }
        if !matches!(self.invariant, RaceInvariant::None) && self.state_url.is_none() {
            return Err(RaceError::Invalid(
                "an invariant requires a state_url".to_string(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RaceTrial {
    pub trial: u8,
    pub responses: Vec<u16>,
    pub status_counts: BTreeMap<String, usize>,
    pub jitter_us: i64,
    pub state_before: Value,
    pub state_after: Value,
    pub invariant_held: bool,
    pub invariant_detail: String,
    pub note: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RaceReport {
    pub url: String,
    pub method: String,
    pub connections: usize,
    pub mode: RaceMode,
    pub invariant: RaceInvariant,
    pub trials: Vec<RaceTrial>,
    pub violated: bool,
    pub notes: Vec<String>,
}

impl RaceReport {
    pub fn summary(&self) -> String {
        let mut text = format!(
            "race {} {} ({} connections, {} trials, {:?})\n",
            self.method,
            self.url,
            self.connections,
            self.trials.len(),
            self.mode
        );
        for trial in &self.trials {
            text.push_str(&format!(
                "- trial {}: statuses {:?}, jitter {}us, invariant {}",
                trial.trial,
                trial.status_counts,
                trial.jitter_us,
                if trial.invariant_held {
                    "held"
                } else {
                    "VIOLATED"
                }
            ));
            if !trial.invariant_held {
                text.push_str(&format!(" ({})", trial.invariant_detail));
            }
            text.push('\n');
        }
        if self.violated {
            text.push_str("verdict: race condition validated\n");
        } else {
            text.push_str("verdict: no invariant violation observed\n");
        }
        text
    }
}

pub struct RaceEngine {
    scope: Arc<Scope>,
    budget: Arc<BudgetTracker>,
    client: reqwest::Client,
}

impl RaceEngine {
    pub fn new(scope: Arc<Scope>, budget: Arc<BudgetTracker>) -> Result<Self, RaceError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("deadhand/{}", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| RaceError::Http(error.to_string()))?;
        Ok(Self {
            scope,
            budget,
            client,
        })
    }

    pub async fn run(&self, spec: &RaceSpec) -> Result<RaceReport, RaceError> {
        spec.validate()?;
        let mut trials = Vec::new();
        let mut violated = false;
        for trial in 1..=spec.trials.clamp(1, 10) {
            let trial_started = Instant::now();
            if let Some(reset_url) = &spec.reset_url {
                self.simple_request("POST", reset_url).await.ok();
            }
            let state_before = match &spec.state_url {
                Some(url) => self.fetch_state(url).await?,
                None => Value::Null,
            };
            let (responses, jitter_us, note) = match spec.mode {
                RaceMode::H1 => self.race_trial(spec).await?,
                RaceMode::H2 => self.race_trial_h2(spec).await?,
            };
            let state_after = match &spec.state_url {
                Some(url) => self.fetch_state(url).await?,
                None => Value::Null,
            };
            let (invariant_held, invariant_detail) = spec.invariant.check(&state_after);
            if !invariant_held {
                violated = true;
            }
            let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
            for status in &responses {
                *status_counts.entry(status.to_string()).or_insert(0) += 1;
            }
            trials.push(RaceTrial {
                trial,
                responses,
                status_counts,
                jitter_us,
                state_before,
                state_after,
                invariant_held,
                invariant_detail,
                note,
                elapsed_ms: trial_started.elapsed().as_millis() as u64,
            });
        }
        let mut notes = Vec::new();
        match spec.mode {
            RaceMode::H1 => notes.push(
                "H1 mode uses last-byte synchronization across parallel connections".to_string(),
            ),
            RaceMode::H2 => notes.push(
                "H2 mode multiplexes one single-packet release of final DATA frames".to_string(),
            ),
        }
        Ok(RaceReport {
            url: spec.url.clone(),
            method: spec.method.clone(),
            connections: spec.connections,
            mode: spec.mode,
            invariant: spec.invariant.clone(),
            trials,
            violated,
            notes,
        })
    }

    async fn race_trial(&self, spec: &RaceSpec) -> Result<(Vec<u16>, i64, String), RaceError> {
        let started = Instant::now();
        let url = self.prepare_url(&spec.url)?;
        let host = url
            .host_str()
            .ok_or_else(|| RaceError::Invalid("URL has no host".to_string()))?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let address = self.resolve_address(&host, port).await?;
        self.budget.try_consume_requests(spec.connections as u64)?;

        let path = if let Some(query) = url.query() {
            format!("{}?{}", url.path(), query)
        } else {
            url.path().to_string()
        };
        let host_header = if url.port().is_some() {
            format!("{host}:{port}")
        } else {
            host.clone()
        };
        let request =
            build_request_bytes(&spec.method, &path, &host_header, &spec.headers, &spec.body);
        if request.len() < 2 {
            return Err(RaceError::Invalid("empty request".to_string()));
        }
        let split = request.len() - 1;
        let request = Arc::new(request);
        let barrier = Arc::new(Barrier::new(spec.connections + 1));
        let base = Instant::now();
        let mut tasks = Vec::with_capacity(spec.connections);
        for _ in 0..spec.connections {
            let request = request.clone();
            let barrier = barrier.clone();
            let host_header = host_header.clone();
            tasks.push(tokio::spawn(async move {
                let mut stream = TcpStream::connect(address)
                    .await
                    .map_err(|error| format!("connect: {error}"))?;
                let _ = stream.set_nodelay(true);
                stream
                    .write_all(&request[..split])
                    .await
                    .map_err(|error| format!("pre-send: {error}"))?;
                barrier.wait().await;
                let write_at = base.elapsed().as_micros() as i64;
                stream
                    .write_all(&request[split..])
                    .await
                    .map_err(|error| format!("final-byte: {error}"))?;
                let status = read_status(&mut stream).await?;
                let _ = host_header;
                Ok::<_, String>((status, write_at))
            }));
        }
        barrier.wait().await;
        let joined = join_all(tasks).await;
        let mut responses = Vec::with_capacity(joined.len());
        let mut write_times = Vec::with_capacity(joined.len());
        let mut failures = Vec::new();
        for result in joined {
            match result {
                Ok(Ok((status, write_at))) => {
                    responses.push(status);
                    write_times.push(write_at);
                }
                Ok(Err(error)) => failures.push(error),
                Err(error) => failures.push(format!("task join: {error}")),
            }
        }
        let jitter_us = if write_times.len() >= 2 {
            write_times.iter().max().unwrap_or(&0) - write_times.iter().min().unwrap_or(&0)
        } else {
            0
        };
        let note = if failures.is_empty() {
            format!(
                "{} responses in {}ms",
                responses.len(),
                started.elapsed().as_millis()
            )
        } else {
            format!(
                "{} responses, {} failures: {}",
                responses.len(),
                failures.len(),
                failures.join("; ")
            )
        };
        Ok((responses, jitter_us, note))
    }

    async fn fetch_state(&self, raw_url: &str) -> Result<Value, RaceError> {
        let url = self.prepare_url(raw_url)?;
        self.budget.try_consume_requests(1)?;
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|error| RaceError::Http(error.to_string()))?;
        let status = response.status();
        let text = response.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(RaceError::Http(format!(
                "state endpoint returned {status}: {}",
                text.chars().take(200).collect::<String>()
            )));
        }
        serde_json::from_str(&text).map_err(|error| RaceError::Http(format!("state JSON: {error}")))
    }

    async fn simple_request(&self, method: &str, raw_url: &str) -> Result<(), RaceError> {
        let url = self.prepare_url(raw_url)?;
        self.budget.try_consume_requests(1)?;
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|error| RaceError::Invalid(error.to_string()))?;
        self.client
            .request(method, url)
            .send()
            .await
            .map_err(|error| RaceError::Http(error.to_string()))?;
        Ok(())
    }

    fn prepare_url(&self, raw_url: &str) -> Result<Url, RaceError> {
        let url = Url::parse(raw_url)
            .map_err(|error| RaceError::Invalid(format!("{raw_url}: {error}")))?;
        self.scope.check_url(&url)?;
        Ok(url)
    }

    async fn resolve_address(&self, host: &str, port: u16) -> Result<SocketAddr, RaceError> {
        let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|error| RaceError::Http(format!("DNS failed: {error}")))?
            .collect();
        let ips: Vec<std::net::IpAddr> = addresses.iter().map(|address| address.ip()).collect();
        self.scope.check_resolved(host, &ips)?;
        addresses
            .into_iter()
            .next()
            .ok_or_else(|| RaceError::Http(format!("no addresses for {host}")))
    }

    async fn race_trial_h2(&self, spec: &RaceSpec) -> Result<(Vec<u16>, i64, String), RaceError> {
        let started = Instant::now();
        let url = self.prepare_url(&spec.url)?;
        if url.scheme() != "http" {
            return Err(RaceError::Unsupported(
                "H2 race currently supports cleartext HTTP/2 (h2c) only".to_string(),
            ));
        }
        if spec.body.is_empty() {
            return Err(RaceError::Invalid(
                "H2 race requires a non-empty body".to_string(),
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| RaceError::Invalid("URL has no host".to_string()))?
            .to_string();
        let port = url.port_or_known_default().unwrap_or(80);
        let address = self.resolve_address(&host, port).await?;
        self.budget.try_consume_requests(spec.connections as u64)?;

        let authority = if url.port().is_some() {
            format!("{host}:{port}")
        } else {
            host.clone()
        };
        let path = if let Some(query) = url.query() {
            format!("{}?{}", url.path(), query)
        } else {
            url.path().to_string()
        };
        let mut header_pairs: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (
                b":method".to_vec(),
                spec.method.to_ascii_uppercase().into_bytes(),
            ),
            (b":scheme".to_vec(), b"http".to_vec()),
            (b":authority".to_vec(), authority.into_bytes()),
            (b":path".to_vec(), path.into_bytes()),
        ];
        for (name, value) in &spec.headers {
            if name.eq_ignore_ascii_case("host")
                || name.eq_ignore_ascii_case("connection")
                || name.eq_ignore_ascii_case("content-length")
                || name.eq_ignore_ascii_case("transfer-encoding")
            {
                continue;
            }
            header_pairs.push((
                name.to_ascii_lowercase().into_bytes(),
                value.clone().into_bytes(),
            ));
        }
        if !header_pairs
            .iter()
            .any(|(name, _)| name == b"content-length")
        {
            header_pairs.push((
                b"content-length".to_vec(),
                spec.body.len().to_string().into_bytes(),
            ));
        }

        let mut stream = TcpStream::connect(address)
            .await
            .map_err(|error| RaceError::Http(format!("h2 connect: {error}")))?;
        let _ = stream.set_nodelay(true);
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .await
            .map_err(|error| RaceError::Http(format!("h2 preface: {error}")))?;
        stream
            .write_all(&h2_frame(4, 0, 0, &[]))
            .await
            .map_err(|error| RaceError::Http(format!("h2 settings: {error}")))?;

        let mut encoder = hpack::Encoder::new();
        let mut stream_ids = Vec::with_capacity(spec.connections);
        let mut final_frames = Vec::new();
        for index in 0..spec.connections {
            let stream_id = 1 + (index as u32) * 2;
            let block = encoder.encode(
                header_pairs
                    .iter()
                    .map(|(name, value)| (name.as_slice(), value.as_slice())),
            );
            stream
                .write_all(&h2_frame(1, 0x4, stream_id, &block))
                .await
                .map_err(|error| RaceError::Http(format!("h2 headers: {error}")))?;
            let body_len = spec.body.len();
            if body_len > 1 {
                stream
                    .write_all(&h2_frame(0, 0, stream_id, &spec.body[..body_len - 1]))
                    .await
                    .map_err(|error| RaceError::Http(format!("h2 data: {error}")))?;
            }
            final_frames.extend(h2_frame(0, 0x1, stream_id, &spec.body[body_len - 1..]));
            stream_ids.push(stream_id);
        }

        let write_start = Instant::now();
        stream
            .write_all(&final_frames)
            .await
            .map_err(|error| RaceError::Http(format!("h2 final packet: {error}")))?;
        let jitter_us = write_start.elapsed().as_micros() as i64;
        let statuses = read_h2_statuses(&mut stream, &stream_ids, Duration::from_secs(3)).await?;
        Ok((
            statuses,
            jitter_us,
            format!(
                "{} h2 streams in {}ms",
                stream_ids.len(),
                started.elapsed().as_millis()
            ),
        ))
    }
}

fn build_request_bytes(
    method: &str,
    path: &str,
    host: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let mut request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
        method.to_ascii_uppercase(),
        path,
        host,
        body.len()
    );
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    let mut bytes = request.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

async fn read_status(stream: &mut TcpStream) -> Result<u16, String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if Instant::now() >= deadline {
            break;
        }
        match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(read)) => {
                buffer.extend_from_slice(&chunk[..read]);
                if buffer.len() > 256 * 1024 {
                    break;
                }
                if buffer.windows(4).any(|window| window == b"\r\n\r\n") && read < 4096 {
                    break;
                }
            }
            _ => break,
        }
    }
    let text = String::from_utf8_lossy(&buffer);
    let first = text.lines().next().unwrap_or("");
    first
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| format!("malformed status line: {first}"))
}

fn h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let length = payload.len();
    let stream_id = stream_id & 0x7fff_ffff;
    let mut frame = Vec::with_capacity(9 + length);
    frame.push((length >> 16) as u8);
    frame.push((length >> 8) as u8);
    frame.push(length as u8);
    frame.push(frame_type);
    frame.push(flags);
    frame.extend_from_slice(&stream_id.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn strip_header_payload(payload: &[u8], flags: u8) -> Vec<u8> {
    let mut start = 0usize;
    let mut end = payload.len();
    if flags & 0x8 != 0 {
        if payload.is_empty() {
            return Vec::new();
        }
        let padding = payload[0] as usize;
        start = 1;
        end = end.saturating_sub(padding);
    }
    if flags & 0x20 != 0 {
        start = start.saturating_add(5);
    }
    if start >= end {
        Vec::new()
    } else {
        payload[start..end].to_vec()
    }
}

async fn read_exact_timeout(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    duration: Duration,
) -> Result<bool, RaceError> {
    match tokio::time::timeout(duration, stream.read_exact(buffer)).await {
        Ok(Ok(_)) => Ok(true),
        Ok(Err(_)) => Ok(false),
        Err(_) => Ok(false),
    }
}

async fn read_h2_statuses(
    stream: &mut TcpStream,
    stream_ids: &[u32],
    timeout: Duration,
) -> Result<Vec<u16>, RaceError> {
    let mut statuses: HashMap<u32, u16> = HashMap::new();
    let mut pending: HashMap<u32, Vec<u8>> = HashMap::new();
    let mut decoder = hpack::Decoder::new();
    let deadline = Instant::now() + timeout;

    while statuses.len() < stream_ids.len() && Instant::now() < deadline {
        let mut header = [0u8; 9];
        if !read_exact_timeout(stream, &mut header, Duration::from_millis(700)).await? {
            break;
        }
        let length =
            ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
        let frame_type = header[3];
        let flags = header[4];
        let stream_id =
            u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
        let mut payload = vec![0u8; length];
        if length > 0
            && !read_exact_timeout(stream, &mut payload, Duration::from_millis(700)).await?
        {
            break;
        }

        match frame_type {
            4 if flags & 0x1 == 0 => {
                let _ = stream.write_all(&h2_frame(4, 0x1, 0, &[])).await;
            }
            1 => {
                let block = strip_header_payload(&payload, flags);
                pending.entry(stream_id).or_default().extend(block);
                if flags & 0x4 != 0 {
                    if let Some(block) = pending.remove(&stream_id) {
                        if let Some(status) = decode_status(&mut decoder, &block)? {
                            statuses.insert(stream_id, status);
                        }
                    }
                }
            }
            9 => {
                pending.entry(stream_id).or_default().extend(payload);
                if flags & 0x4 != 0 {
                    if let Some(block) = pending.remove(&stream_id) {
                        if let Some(status) = decode_status(&mut decoder, &block)? {
                            statuses.insert(stream_id, status);
                        }
                    }
                }
            }
            3 => {
                statuses.insert(stream_id, 0);
                pending.remove(&stream_id);
            }
            6 if flags & 0x1 == 0 => {
                let _ = stream.write_all(&h2_frame(6, 0x1, 0, &payload)).await;
            }
            7 => break,
            _ => {}
        }
    }

    Ok(stream_ids
        .iter()
        .map(|stream_id| statuses.get(stream_id).copied().unwrap_or(0))
        .collect())
}

fn decode_status(decoder: &mut hpack::Decoder, block: &[u8]) -> Result<Option<u16>, RaceError> {
    let headers = decoder
        .decode(block)
        .map_err(|error| RaceError::Http(format!("hpack decode: {error:?}")))?;
    for (name, value) in headers {
        if name == b":status" {
            if let Ok(text) = std::str::from_utf8(&value) {
                if let Ok(status) = text.parse::<u16>() {
                    return Ok(Some(status));
                }
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_bytes_include_host_and_final_byte() {
        let bytes = build_request_bytes(
            "POST",
            "/checkout",
            "127.0.0.1:8088",
            &[("content-type".to_string(), "text/plain".to_string())],
            b"coupon=SAVE10",
        );
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("Host: 127.0.0.1:8088"));
        assert!(text.contains("Content-Length: 13"));
        assert!(text.ends_with("coupon=SAVE10"));
        assert!(bytes.len() > 1);
    }

    #[test]
    fn invariant_parser() {
        assert!(matches!(
            "coupon_uses<=1".parse::<RaceInvariant>().unwrap(),
            RaceInvariant::CouponUsesAtMost(1)
        ));
        assert!(matches!(
            "balance>=0".parse::<RaceInvariant>().unwrap(),
            RaceInvariant::BalanceAtLeast(0)
        ));
    }

    #[test]
    fn hpack_block_round_trips() {
        let headers: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (b":method".to_vec(), b"POST".to_vec()),
            (b":scheme".to_vec(), b"http".to_vec()),
            (b":authority".to_vec(), b"127.0.0.1:8088".to_vec()),
            (b":path".to_vec(), b"/checkout".to_vec()),
            (
                b"content-type".to_vec(),
                b"application/x-www-form-urlencoded".to_vec(),
            ),
            (b"content-length".to_vec(), b"18".to_vec()),
        ];
        let mut encoder = hpack::Encoder::new();
        let block = encoder.encode(
            headers
                .iter()
                .map(|(name, value)| (name.as_slice(), value.as_slice())),
        );
        let mut decoder = hpack::Decoder::new();
        let decoded = decoder.decode(&block).expect("decode");
        assert_eq!(decoded.len(), headers.len());
        assert!(decoded
            .iter()
            .any(|(name, value)| name == b":path" && value == b"/checkout"));
    }

    #[test]
    fn invariant_check_detects_violation() {
        let invariant = RaceInvariant::CouponUsesAtMost(1);
        assert!(invariant.check(&serde_json::json!({"coupon_uses": 1})).0);
        assert!(!invariant.check(&serde_json::json!({"coupon_uses": 2})).0);
    }
}
